'use strict';
/* ============================================================================
   obf/arm64.js - native AArch64 code reader.

   Turns the .text and .plt sections of an ELF image into a readable, one-word-
   per-line disassembly with annotations:
     - function entries from the symbol table and .eh_frame FDEs
     - branch destinations resolved to functions / PLT stubs
     - ADRP + ADD / LDR address pairs resolved to strings and imports
     - .rela.plt mapped back to dynamic symbol names
   Small images are rendered once to a static .asm.txt file; huge images stay
   addressable on demand (line N maps directly to a 4-byte word) so a 74 MB
   .text never has to be materialised as a gigabyte of text.
   ========================================================================== */

const fs = require('fs');
const os = require('os');
const path = require('path');

const STATIC_TEXT_LIMIT = 4 * 1024 * 1024; // bytes of .text rendered to a real file
const WASM_CHUNK = 16 * 1024;             // bytes per capstone call (keeps wasm happy)
const MAX_WORDS_PER_READ = 5000;

let capstonePromise = null;
let cs = null;

function fmtInt(n) {
  return typeof n === 'number' ? n.toLocaleString('en-US') : String(n);
}

function ensureCapstone() {
  if (!capstonePromise) {
    capstonePromise = (async () => {
      const mod = require('capstone-wasm');
      await mod.loadCapstone();
      const C = mod.Const;
      cs = new mod.Capstone(C.CS_ARCH_ARM64, C.CS_MODE_LITTLE_ENDIAN);
      return true;
    })();
  }
  return capstonePromise;
}

/* ------------------------------------------------------------------ ELF bits */

function secBytes(buf, sec) {
  if (!sec || sec.size <= 0 || sec.offset < 0 || sec.offset >= buf.length) return null;
  return buf.subarray(sec.offset, Math.min(buf.length, sec.offset + sec.size));
}

function cstr(buf, start, max) {
  let end = start;
  const stop = Math.min(buf.length, start + max);
  while (end < stop && buf[end] !== 0) end++;
  return buf.toString('utf8', start, end);
}

/** Dynamic symbol table in index order (elf.js drops the unnamed entries). */
function dynsymNames(buf, info) {
  const names = [];
  const sec = info.sections.find(s => s.type === 11); // SHT_DYNSYM
  if (!sec) return names;
  const str = info.sections[sec.link];
  const is64 = info.header.bits === 64;
  const ent = sec.entsize || (is64 ? 24 : 16);
  const end = Math.min(buf.length, sec.offset + sec.size);
  for (let o = sec.offset; o + ent <= end; o += ent) {
    const nameOff = buf.readUInt32LE(o);
    names.push(str && nameOff < str.size ? cstr(buf, str.offset + nameOff, str.size - nameOff) : '');
  }
  return names;
}

/** GOT slot address -> imported symbol name, from .rela.plt / .rela.dyn. */
function relocImports(buf, info, symNames) {
  const map = new Map();
  if (!info.header.little) return map;
  const is64 = info.header.bits === 64;
  for (const sec of info.sections) {
    if (!/^\.rela?\.(plt|dyn)$/.test(sec.name)) continue;
    const rela = sec.name.startsWith('.rela');
    const ent = sec.entsize || (is64 ? (rela ? 24 : 16) : (rela ? 12 : 8));
    const end = Math.min(buf.length, sec.offset + sec.size);
    const pltSec = sec.name.includes('plt');
    for (let o = sec.offset; o + ent <= end; o += ent) {
      let rOffset, rInfo;
      if (is64) {
        rOffset = Number(buf.readBigUInt64LE(o));
        rInfo = buf.readBigUInt64LE(o + 8);
        const sym = Number(rInfo >> 32n);
        const type = Number(rInfo & 0xffffffffn);
        if (!pltSec && type !== 1026) continue; // AARCH64_JUMP_SLOT
      } else {
        rOffset = buf.readUInt32LE(o);
        rInfo = buf.readUInt32LE(o + 4);
        const sym = rInfo >>> 8;
        const type = rInfo & 0xff;
        if (!pltSec && type !== 21 && type !== 7) continue; // ARM / x86 JUMP_SLOT
      }
      const symIndex = is64 ? Number(rInfo >> 32n) : (rInfo >>> 8);
      const name = symNames[symIndex];
      if (name) map.set(rOffset, name);
    }
  }
  return map;
}

/** FDE entry points from .eh_frame_hdr (pcrel|sdata4 table, the common layout). */
function ehFrameStarts(buf, info) {
  const hdr = info.section('.eh_frame_hdr');
  if (!hdr || hdr.offset + 12 > buf.length) return [];
  const off = hdr.offset;
  if (buf[off] !== 1) return [];
  const countEnc = buf[off + 2];
  const tableEnc = buf[off + 3];
  if (countEnc !== 0x03 || tableEnc !== 0x3b) return []; // udata4 count + datarel sdata4 table
  const count = buf.readUInt32LE(off + 8);
  const tableOff = off + 12;
  if (count <= 0 || count > 5000000 || tableOff + count * 8 > hdr.offset + hdr.size) return [];
  const starts = [];
  for (let i = 0; i < count; i++) {
    const fieldOff = tableOff + i * 8;
    const delta = buf.readInt32LE(fieldOff);
    const fieldAddr = hdr.addr + (fieldOff - hdr.offset);
    starts.push((fieldAddr + delta) >>> 0);
  }
  return starts;
}

/* ------------------------------------------------------------ disassembler */

/**
 * Decode `wordCount` words starting at `firstWord` inside `region`.
 * Returns one record per word: { data:true, raw } or { data:false, mn, ops }.
 * Undecodable words become .word data rows (4-byte fixed AArch64 width).
 */
function decodeSpan(ctx, region, firstWord, wordCount) {
  const out = new Array(wordCount);
  const buf = ctx.buf;
  const relStart = region.offset;
  const avail = Math.max(0, Math.min(buf.length - relStart, region.size));
  const fullBytes = avail - (avail % 4);
  let w = 0;
  while (w < wordCount) {
    const relByte = (firstWord + w) * 4;
    if (relByte + 4 > fullBytes) {
      const remain = Math.max(0, Math.min(4, avail - relByte));
      const hex = remain > 0 ? buf.toString('hex', relStart + relByte, relStart + relByte + remain) : '';
      out[w++] = { data: true, partial: true, hex };
      continue;
    }
    const spanWords = Math.min(wordCount - w, WASM_CHUNK / 4);
    const slice = buf.subarray(relStart + relByte, relStart + relByte + spanWords * 4);
    let ins = null;
    try { ins = cs.disasm(slice, { address: BigInt(region.addr + relByte) }); } catch (e) { ins = null; }
    if (!ins || !ins.length) {
      out[w++] = { data: true, raw: buf.readUInt32LE(relStart + relByte) };
      continue;
    }
    let covered = 0;
    for (const i of ins) {
      if (w >= wordCount) break;
      out[w++] = { data: false, mn: i.mnemonic, ops: String(i.opStr || '').trim() };
      covered += 4;
      if (covered >= slice.length) break;
    }
    if (covered < slice.length && w < wordCount) {
      out[w++] = { data: true, raw: buf.readUInt32LE(relStart + relByte + covered) };
    }
  }
  return out;
}

/* --------------------------------------------------------------- annotations */

const STRING_SECTIONS = new Set([
  '.rodata', '.dynstr', '.data.rel.ro', '.data', '.interp', '.note.package',
  '.comment', '.note.android.ident', '.strtab',
]);

function stringSections(info) {
  const out = [];
  for (const s of info.sections) {
    if (!STRING_SECTIONS.has(s.name) || !s.size || !s.addr) continue;
    out.push({ name: s.name, addr: s.addr, offset: s.offset, size: s.size });
  }
  return out;
}

function stringAt(ctx, addr) {
  for (const s of ctx.strSections) {
    if (addr < s.addr || addr >= s.addr + s.size) continue;
    const off = s.offset + (addr - s.addr);
    const max = Math.min(120, s.offset + s.size - off, ctx.buf.length - off);
    if (max < 3) return null;
    const first = ctx.buf[off];
    if (first < 0x20 || first > 0x7e) return null;
    let end = off;
    const stop = off + max;
    while (end < stop) {
      const b = ctx.buf[end];
      if (b === 0) break;
      if (b < 0x20 || b > 0x7e) return null;
      end++;
    }
    const len = end - off;
    if (len < 3) return null;
    const text = ctx.buf.toString('utf8', off, end);
    return '"' + (text.length > 110 ? text.slice(0, 110) + '...' : text).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }
  return null;
}

/** Largest function whose start <= addr, or null. */
function findFunction(ctx, addr) {
  const addrs = ctx.funcAddrs;
  let lo = 0, hi = addrs.length - 1, best = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (addrs[mid] <= addr) { best = mid; lo = mid + 1; } else hi = mid - 1;
  }
  if (best < 0) return null;
  const f = ctx.functions[best];
  if (addr < f.addr + f.size) return f;
  return null;
}

function annotateAddr(ctx, addr) {
  const imp = ctx.gotImports.get(addr);
  if (imp) return `import ${imp}`;
  const stub = ctx.pltNames.get(addr);
  if (stub) return `plt stub -> ${stub}`;
  const str = stringAt(ctx, addr);
  if (str) return str;
  const fnAt = ctx.funcStartMap.get(addr);
  if (fnAt) return `<${fnAt}>`;
  const fn = findFunction(ctx, addr);
  if (fn) return `<${fn.name}+0x${(addr - fn.addr).toString(16)}>`;
  return null;
}

function branchTarget(ctx, target) {
  const stub = ctx.pltNames.get(target);
  if (stub) return `-> ${stub} (plt)`;
  const exact = ctx.funcStartMap.get(target);
  if (exact) return `-> <${exact}>`;
  const fn = findFunction(ctx, target);
  if (fn) return `-> <${fn.name}+0x${(target - fn.addr).toString(16)}>`;
  const imp = ctx.gotImports.get(target);
  if (imp) return `-> import ${imp}`;
  return null;
}

function parseHexToken(s) {
  if (s == null) return null;
  const neg = s[0] === '-';
  const body = neg ? s.slice(1) : s;
  const v = parseInt(body, 16);
  if (!Number.isFinite(v)) return null;
  return neg ? -v : v;
}

const BRANCH_RE = /^(b|bl|b\.[a-z]+|cbz|cbnz|tbz|tbnz)$/;

function formatLine(addr, rec, comment) {
  const a = addr.toString(16).padStart(16, '0');
  let body;
  if (rec.data) {
    body = rec.partial ? `${a}  .byte   ${rec.hex}` : `${a}  .word   0x${rec.raw.toString(16).padStart(8, '0')}`;
  } else {
    body = (a + '  ' + rec.mn.padEnd(7) + (rec.ops ? ' ' + rec.ops : '')).replace(/\s+$/, '');
  }
  if (!comment) return body;
  return body.length >= 64 ? `${body}  ; ${comment}` : `${body.padEnd(64)}  ; ${comment}`;
}

/**
 * Render words [w0, w1) of a region into formatted lines.
 * Decodes one word before w0 when present so an ADRP/ADD pair is not split.
 */
function renderRegionSlice(ctx, region, w0, w1) {
  const n = w1 - w0;
  if (n <= 0) return [];
  const out = new Array(n);
  let startWord = w0 > 0 ? w0 - 1 : 0;
  const recs = decodeSpan(ctx, region, startWord, w1 - startWord);
  let pending = null; // { reg, page } from the immediately preceding adrp
  for (let w = startWord; w < w1; w++) {
    const rec = recs[w - startWord];
    const addr = region.addr + w * 4;
    let ann = null;
    if (!rec.data) {
      const mn = rec.mn;
      const ops = rec.ops;
      if (mn === 'adrp') {
        const m = /^([a-z0-9]+),\s*#(-?0x[0-9a-f]+)/i.exec(ops);
        pending = m ? { reg: m[1], page: parseHexToken(m[2]) } : null;
      } else {
        const prev = pending;
        pending = null;
        if (prev) {
          let target = null;
          if (mn === 'add') {
            const m = /^([a-z0-9]+),\s*([a-z0-9]+),\s*#(-?0x[0-9a-f]+)/i.exec(ops);
            if (m && m[2] === prev.reg) target = prev.page + parseHexToken(m[3]);
          } else if (/^ldr/.test(mn) && ops.indexOf('[') >= 0 && ops.indexOf('],') < 0 && !/!$/.test(ops)) {
            const m = /\[([a-z0-9]+)(?:,\s*#(-?0x[0-9a-f]+))?\]/i.exec(ops);
            if (m && m[1] === prev.reg) target = prev.page + (m[2] ? parseHexToken(m[2]) : 0);
          }
          if (target != null) ann = annotateAddr(ctx, target);
        }
        if (BRANCH_RE.test(mn)) {
          const m = /#(-?0x[0-9a-f]+)\s*$/i.exec(ops);
          if (m) ann = branchTarget(ctx, parseHexToken(m[1]) >>> 0) || ann;
        } else if (mn === 'adr') {
          const m = /,\s*#(-?0x[0-9a-f]+)\s*$/i.exec(ops);
          if (m) ann = annotateAddr(ctx, parseHexToken(m[1]) >>> 0) || ann;
        } else if (/^ldr/.test(mn) && ops.indexOf('[') < 0) {
          const m = /#(-?0x[0-9a-f]+)\s*$/i.exec(ops);
          if (m) ann = annotateAddr(ctx, parseHexToken(m[1]) >>> 0) || ann;
        }
      }
    } else {
      pending = null;
    }
    if (w < w0) continue;
    const fnName = ctx.funcStartMap.get(addr);
    let comment = '';
    if (fnName) comment = `<${fnName}>`;
    if (ann) comment = comment ? comment + '  ' + ann : ann;
    out[w - w0] = formatLine(addr, rec, comment);
  }
  return out;
}

/** Render any 1-based inclusive line range (header lines + region words). */
function renderRange(ctx, startLine, endLine) {
  const first = Math.max(1, startLine);
  const last = Math.min(ctx.totalLines, endLine);
  if (last < first) return [];
  const out = new Array(last - first + 1);
  for (let n = first; n <= last; n++) {
    if (n <= ctx.header.length) { out[n - first] = ctx.header[n - 1]; continue; }
    // Find the region containing line n.
    let filled = false;
    for (const r of ctx.regions) {
      if (n < r.startLine || n > r.endLine) continue;
      const w0 = n - r.startLine;
      const spanEnd = Math.min(r.endLine, last);
      const w1 = spanEnd - r.startLine + 1;
      const lines = renderRegionSlice(ctx, r, w0, w1);
      for (let i = 0; i < lines.length; i++) out[n - first + i] = lines[i];
      n = spanEnd;
      filled = true;
      break;
    }
    if (!filled && out[n - first] == null) out[n - first] = '';
  }
  return out;
}

/* ------------------------------------------------------------ analysis core */

function lineOfAddr(ctx, addr) {
  for (const r of ctx.regions) {
    if (addr >= r.addr && addr < r.addr + r.size) return r.startLine + Math.floor((addr - r.addr) / 4);
  }
  return 0;
}

function resolvePltStubs(buf, info, pltRegion, gotImports) {
  // stub addr -> import name, plus stub -> got addr for the index file.
  const pltNames = new Map();
  const gotByStub = new Map();
  if (!pltRegion || !gotImports.size) return { pltNames, gotByStub };
  const tmpCtx = { buf };
  const totalWords = Math.ceil(pltRegion.size / 4);
  const recs = decodeSpan(tmpCtx, pltRegion, 0, totalWords);
  let pending = null;
  for (let w = 0; w < recs.length; w++) {
    const rec = recs[w];
    const addr = pltRegion.addr + w * 4;
    if (rec.data) { pending = null; continue; }
    if (rec.mn === 'adrp') {
      const m = /^([a-z0-9]+),\s*#(-?0x[0-9a-f]+)/i.exec(rec.ops);
      pending = m ? { reg: m[1], page: parseHexToken(m[2]) } : null;
      continue;
    }
    if (pending && /^ldr/.test(rec.mn)) {
      const m = /\[([a-z0-9]+)(?:,\s*#(-?0x[0-9a-f]+))?\]/i.exec(rec.ops);
      if (m && m[1] === pending.reg) {
        const got = pending.page + (m[2] ? parseHexToken(m[2]) : 0);
        const name = gotImports.get(got);
        if (name) {
          const off = addr - pltRegion.addr;
          let stub;
          if (off >= 32) stub = pltRegion.addr + 32 + Math.floor((off - 32) / 16) * 16;
          else stub = pltRegion.addr;
          pltNames.set(stub, name);
          gotByStub.set(stub, got);
        }
      }
    }
    pending = null;
  }
  return { pltNames, gotByStub };
}

function collectFunctions(info, buf, textRegion) {
  const byAddr = new Map();
  let fromSymbols = 0;
  let fromEh = 0;
  const inText = a => a >= textRegion.addr && a < textRegion.addr + textRegion.size;
  for (const s of info.symbols || []) {
    if (!s.defined || (s.type !== 2 && s.type !== 10)) continue;
    if (!inText(s.value)) continue;
    if (byAddr.has(s.value)) continue;
    byAddr.set(s.value, { addr: s.value, name: s.name });
    fromSymbols++;
  }
  if (!byAddr.has(textRegion.addr)) {
    byAddr.set(textRegion.addr, { addr: textRegion.addr, name: 'sub_' + textRegion.addr.toString(16) });
    fromSymbols++;
  }
  for (const a of ehFrameStarts(buf, info)) {
    if (!inText(a) || byAddr.has(a)) continue;
    byAddr.set(a, { addr: a, name: 'sub_' + a.toString(16) });
    fromEh++;
  }
  const functions = Array.from(byAddr.values()).sort((a, b) => a.addr - b.addr);
  const textEnd = textRegion.addr + textRegion.size;
  for (let i = 0; i < functions.length; i++) {
    const end = i + 1 < functions.length ? functions[i + 1].addr : textEnd;
    functions[i].size = Math.max(4, end - functions[i].addr);
  }
  return { functions, fromSymbols, fromEh };
}

/**
 * Analyse an ELF image and build the rendering context.
 * Returns null when there is nothing to disassemble.
 */
async function analyzeElf(buf, info, virt, opts) {
  const o = opts || {};
  const text = info.section && info.section('.text');
  if (!text || !text.size || text.offset + 4 > buf.length) return null;
  await ensureCapstone();
  const regions = [{
    name: '.text', addr: text.addr, offset: text.offset,
    size: Math.min(text.size, buf.length - text.offset),
  }];
  const plt = info.section('.plt');
  if (plt && plt.size >= 16 && plt.offset + 4 <= buf.length) {
    regions.push({ name: '.plt', addr: plt.addr, offset: plt.offset, size: Math.min(plt.size, buf.length - plt.offset) });
  }
  const symNames = dynsymNames(buf, info);
  const gotImports = relocImports(buf, info, symNames);
  const pltRegion = regions.length > 1 ? regions[1] : null;
  const { pltNames, gotByStub } = resolvePltStubs(buf, info, pltRegion, gotImports);
  const { functions, fromSymbols, fromEh } = collectFunctions(info, buf, regions[0]);
  const totalWords = regions.reduce((n, r) => n + Math.ceil(r.size / 4), 0);

  const header = [];
  header.push(`; Native AArch64 disassembly — ${virt}`);
  header.push(`; ELF ${info.header.bits}-bit LE AArch64; ${regions.map(r => `${r.name} ${fmtInt(r.size)} bytes`).join(', ')}; ${fmtInt(totalWords)} words`);
  header.push(`; functions ${fmtInt(functions.length)} (${fmtInt(fromSymbols)} from symbols, ${fmtInt(fromEh)} from .eh_frame); PLT imports ${fmtInt(pltNames.size)}`);
  if (o.virtual) {
    header.push('; on-demand listing: lines are generated from the binary when viewed; function index is in the sibling .functions.txt');
  } else {
    header.push('; complete static listing: every word of .text and .plt is on the lines below');
  }
  // 4 lines pushed above, this line is #5, the annotations line is #6: code starts on line 7.
  header.push(`; layout: one 4-byte word per line, first word on line ${header.length + 3}; columns: address  instruction  ; annotation`);
  header.push('; annotations: <function> at entry · -> <target> branch destination · "text" string literal · -> stub:name PLT call');

  const ctx = {
    virt, buf, info,
    header,
    headerBytes: Buffer.byteLength(header.join('\n') + '\n'),
    regions,
    functions,
    fromSymbols, fromEh,
    pltNames, gotByStub, gotImports,
    strSections: stringSections(info),
    funcStartMap: new Map(functions.map(f => [f.addr, f.name])),
    funcAddrs: functions.map(f => f.addr),
    totalLines: 0,
  };
  let line = header.length + 1;
  for (const r of regions) {
    r.startLine = line;
    r.words = Math.ceil(r.size / 4);
    r.endLine = line + r.words - 1;
    line = r.endLine + 1;
  }
  ctx.totalLines = line - 1;
  return ctx;
}

/** Render the complete static listing, header included, trailing newline. */
function renderAll(ctx) {
  return renderRange(ctx, 1, ctx.totalLines).join('\n') + '\n';
}

/** Function index listing (readable, searchable, line numbers into the asm). */
function functionsIndex(ctx, virt, listingRel) {
  const lines = [];
  lines.push(`# Native functions — ${virt}`);
  lines.push(`# listing: ${listingRel} (${fmtInt(ctx.totalLines)} lines, one 4-byte word per line)`);
  lines.push(`# functions: ${fmtInt(ctx.functions.length)} (${fmtInt(ctx.fromSymbols)} from symbols, ${fmtInt(ctx.fromEh)} from .eh_frame), PLT imports: ${fmtInt(ctx.pltNames.size)}`);
  lines.push('# columns: address  size  listing-line  name');
  for (const f of ctx.functions) {
    const l = lineOfAddr(ctx, f.addr);
    lines.push(`${f.addr.toString(16).padStart(16, '0')}  ${String(f.size).padStart(8)}  L${l}  ${f.name}`);
  }
  if (ctx.pltNames.size) {
    lines.push('');
    lines.push('# PLT imports: stub-address  got-address  symbol');
    const stubs = Array.from(ctx.pltNames.keys()).sort((a, b) => a - b);
    for (const stub of stubs) {
      const got = ctx.gotByStub.get(stub);
      lines.push(`${stub.toString(16).padStart(16, '0')}  ${got != null ? '0x' + got.toString(16) : '-'}  ${ctx.pltNames.get(stub)}`);
    }
  }
  return lines.join('\n') + '\n';
}

/* ------------------------------------------------- on-demand native registry */

const registry = new Map(); // `${outDir}|${rel}` -> ctx

function dropVirtual(ctx) {
  try { if (ctx && ctx.imagePath) fs.rmSync(path.dirname(ctx.imagePath), { recursive: true, force: true }); } catch (e) { /* noop */ }
}

function registerVirtual(outDir, ctx, rel) {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'semenu-native-'));
  const imagePath = path.join(cacheDir, 'image.elf');
  fs.writeFileSync(imagePath, ctx.buf);
  ctx.imagePath = imagePath;
  ctx.buf = null; // reloaded on demand; the source buffer belongs to the caller
  ctx.virtual = true;
  const key = outDir.replace(/\\/g, '/') + '|' + rel;
  registry.delete(key);
  registry.set(key, ctx);
  while (registry.size > 4) {
    const oldest = registry.keys().next().value;
    const old = registry.get(oldest);
    registry.delete(oldest);
    dropVirtual(old);
  }
  return { key, cacheDir, imagePath };
}

// The cached ELF copies live only for this process; erase them on exit.
if (!process.__semenuNativeExitHook) {
  process.__semenuNativeExitHook = true;
  process.once('exit', () => {
    for (const ctx of registry.values()) dropVirtual(ctx);
    registry.clear();
  });
}

function isVirtualRel(rel) {
  return /^native\/.+\.asm\.txt$/i.test(String(rel || ''));
}

async function readNativeLines(outDir, rel, opts) {
  const key = outDir.replace(/\\/g, '/') + '|' + rel;
  const ctx = registry.get(key);
  if (!ctx) return { ok: false, error: 'no on-demand native listing registered for ' + rel + ' (view it in the run that produced this folder)' };
  if (!ctx.buf) {
    try { ctx.buf = fs.readFileSync(ctx.imagePath); }
    catch (e) { return { ok: false, error: 'native image cache missing: ' + e.message }; }
  }
  await ensureCapstone();
  const o = opts || {};
  const startLine = Math.max(1, parseInt(o.startLine, 10) || 1);
  const maxLines = Math.min(MAX_WORDS_PER_READ, Math.max(1, parseInt(o.maxLines, 10) || 1600));
  const totalLines = ctx.totalLines;
  const endLine = Math.min(totalLines, startLine - 1 + maxLines);
  const texts = renderRange(ctx, startLine, endLine);
  const lines = [];
  for (let n = startLine; n <= endLine; n++) lines.push({ n, text: texts[n - startLine] });
  return {
    ok: true, rel, totalLines, totalBytes: ctx.headerBytes + totalLines * 44, onDemand: true,
    startLine, endLine, hasMore: endLine < totalLines, lines,
  };
}

module.exports = {
  analyzeElf, renderAll, functionsIndex, registerVirtual, isVirtualRel, readNativeLines,
  STATIC_TEXT_LIMIT, _decodeSpan: decodeSpan,
};
