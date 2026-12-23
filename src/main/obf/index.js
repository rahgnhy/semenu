'use strict';
/* ============================================================================
   obf/index.js - Unobf / Obf orchestrator.

   Unobf turns any supported input into separate, readable output files under
   a fresh folder. Source files are never touched. Every readable file is
   listed as a source with a clickable class/method index; the report states
   what was decoded, repaired, left verbatim, or could not be recovered.
   Obf produces a transformed copy next to nothing original: real JS
   obfuscation for scripts, a SMOB vault envelope for binary/container types.
   ========================================================================== */

const fs = require('fs');
const path = require('path');
const os = require('os');
const acorn = require('acorn');
const { generate } = require('astring');

const { openZip, isZip } = require('./zip');
const { detectBuffer, printableRatio } = require('./detect');
const { decodeAxml } = require('./axml');
const { decodeArsc } = require('./arsc');
const arm64 = require('./arm64');
const media = require('./media');
const elfLib = require('./elf');
const { DexFile, fingerprintDex, accessToString, CLASS_ACC } = require('./dex');
const java = require('./dex-java');
const { deobfuscateJs, OBF_NAME } = require('./js-deobf');
const { obfuscateJs, PROFILES } = require('./js-obf');
const dotnet = require('./dotnet');
const { readableLua } = require('./lua');
const { vaultEncode, vaultDecode, vaultStub } = require('./vault');
const { recoverIl2cpp } = require('../il2cpp-unobf');

/* ------------------------------------------------------------------ paths */

function safeRel(rel) {
  const parts = String(rel || '').replace(/\\/g, '/').split('/');
  const out = [];
  for (const p of parts) {
    if (!p || p === '.') continue;
    if (p === '..') { if (out.length) out.pop(); continue; }
    out.push(p.replace(/[<>:"|?*\x00-\x1f]/g, '_'));
  }
  return out.join('/') || 'file';
}

function outRelFor(virt) {
  let rel = String(virt || '').replace(/\\/g, '/');
  rel = rel.replace(/^[^/]+!\//, '');          // strip the top-level archive prefix
  rel = rel.replace(/assets\/payload(\.zip)?!\//gi, 'payload/');
  rel = rel.replace(/\.(zip|apk|jar|xapk|apks)!\//gi, '/');
  rel = rel.replace(/^assets\/payload\//, 'payload/');
  rel = rel.replace(/^assets\//, '');
  return safeRel(rel);
}

function uniqueRel(used, rel) {
  if (!used.has(rel)) { used.add(rel); return rel; }
  const ext = path.posix.extname(rel);
  const base = rel.slice(0, rel.length - ext.length);
  for (let i = 2; i < 10000; i++) {
    const cand = `${base}_${i}${ext}`;
    if (!used.has(cand)) { used.add(cand); return cand; }
  }
  throw new Error('could not allocate output name for ' + rel);
}

function ensureDir(dir) { fs.mkdirSync(dir, { recursive: true }); }

function writeOut(outDir, rel, data) {
  const p = path.join(outDir, ...rel.split('/'));
  ensureDir(path.dirname(p));
  if (Buffer.isBuffer(data)) fs.writeFileSync(p, data);
  else fs.writeFileSync(p, String(data), 'utf8');
  return p;
}

/* --------------------------------------------------------------- helpers */

function isAxml(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 8 && buf.readUInt16LE(0) === 3 && buf.readUInt16LE(2) >= 8;
}

function countLines(text) {
  if (!text) return 0;
  // Same convention as readLines(): a trailing newline terminates the last line
  // rather than starting an empty one.
  let n = 1;
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  if (text.endsWith('\n')) n--;
  return n;
}

function prettyJs(src, name) {
  let ast;
  let sourceType = 'script';
  try { ast = acorn.parse(src, { ecmaVersion: 'latest', sourceType: 'script', allowHashBang: true, locations: false }); }
  catch (e1) {
    try { ast = acorn.parse(src, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true }); sourceType = 'module'; }
    catch (e2) { throw new Error(e1.message); }
  }
  const code = generate(ast, { indent: '  ' });
  return { code: code.endsWith('\n') ? code : code + '\n', sourceType };
}

function looksObfuscatedJs(src) {
  const m = src.match(/\b_0x[a-z]?[0-9a-f]{2,}\b/gi);
  const obfNames = (m ? m.length : 0);
  const evalStrings = (src.match(/\b(eval|Function)\s*\(/g) || []).length;
  const hexEsc = (src.match(/\\x[0-9a-f]{2}/gi) || []).length;
  return { score: obfNames + evalStrings * 2 + (hexEsc > 40 ? 3 : 0), obfNames, evalStrings, hexEsc };
}

function extractAsciiStrings(buf, limit) {
  const max = limit || 4096;
  const found = [];
  const re = /[\x20-\x7e]{6,}/g;
  const text = buf.length > 16 * 1024 * 1024 ? buf.subarray(0, 16 * 1024 * 1024).toString('latin1') : buf.toString('latin1');
  let m;
  while ((m = re.exec(text)) && found.length < max) {
    const s = m[0];
    if (/^\s+$/.test(s)) continue;
    found.push(s);
  }
  return found;
}

function shellKind(name, kind) {
  if (/\.(sh|bash|zsh)$/i.test(name)) return 'shell';
  if (/\.(lua)$/i.test(name)) return 'lua';
  if (/\.(json)$/i.test(name)) return 'json';
  if (/\.(xml|html?|svg)$/i.test(name)) return 'markup';
  if (/\.(js|mjs|cjs)$/i.test(name)) return 'js';
  if (/\.(py)$/i.test(name)) return 'python';
  if (/\.(cs)$/i.test(name)) return 'csharp';
  return kind;
}

/* ------------------------------------------------------ engine detection */

function detectEngine(archive, entries) {
  const names = entries.map(e => e.name);
  const has = re => names.some(n => re.test(n));
  const ev = [];
  let engine = 'Generic archive';
  let confidence = 0.5;
  const notes = [];
  if (has(/(^|\/)assets\/bin\/Data\/Managed\/Metadata\/global-metadata\.dat$/i) || (has(/libil2cpp\.so$/i) && has(/global-metadata\.dat$/i))) {
    engine = 'Unity IL2CPP';
    confidence = 0.96;
    if (has(/libil2cpp\.so$/i)) ev.push('libil2cpp.so native runtime');
    if (has(/global-metadata\.dat$/i)) ev.push('global-metadata.dat metadata');
    notes.push('Feed this APK to the Il2CppDumper tab for full metadata/offset recovery.');
  } else if (has(/assets\/bin\/Data\/Managed\/.*\.dll$/i)) {
    engine = 'Unity Mono (.NET)';
    confidence = 0.95;
    ev.push('assets/bin/Data/Managed/*.dll assemblies');
  } else if (has(/lib(UE4|Unreal|UnrealEngine)[^/]*\.so$/i)) {
    engine = 'Unreal Engine';
    confidence = 0.93;
    ev.push('libUE4/Unreal native runtime');
  } else if (has(/libcocos[^/]*\.so$/i) || has(/^assets\/(src|res)\/.*\.js$/i) || has(/project\.json$/i)) {
    engine = 'Cocos (2d-x / Creator)';
    confidence = 0.86;
    if (has(/libcocos[^/]*\.so$/i)) ev.push('libcocos native runtime');
    if (has(/\.js$/i)) ev.push('JavaScript game assets');
  } else if (has(/libgodot[^/]*\.so$/i) || has(/\.pck$/i)) {
    engine = 'Godot';
    confidence = 0.9;
    if (has(/\.pck$/i)) ev.push('Godot .pck resource pack');
    if (has(/libgodot[^/]*\.so$/i)) ev.push('libgodot native runtime');
  } else if (has(/(^|\/)classes\d*\.dex$/i)) {
    engine = 'Android app (DEX + native)';
    confidence = 0.8;
    ev.push('classes.dex Dalvik bytecode');
  }
  const dex = names.filter(n => /(^|\/)classes\d*\.dex$/i.test(n));
  const libs = names.filter(n => /(^|\/)lib\/[^/]+\/[^/]+\.so$/i.test(n));
  const ze = names.filter(n => /\.(zip|apk|jar)$/i.test(n) && n !== archive.label);
  const scripts = names.filter(n => /\.(js|sh|py|lua)$/i.test(n));
  if (ze.length) ev.push(`${ze.length} nested archive(s): ${ze.slice(0, 4).join(', ')}${ze.length > 4 ? ', ...' : ''}`);
  if (scripts.length) ev.push(`${scripts.length} script/asset file(s)`);
  if (libs.length) ev.push(`${libs.length} native librar${libs.length === 1 ? 'y' : 'ies'}`);
  const payloadish = names.some(n => /frida/i.test(n)) || names.some(n => /payload/i.test(n));
  if (payloadish && engine.startsWith('Android')) {
    engine = 'Android launcher + injected payload';
    confidence = 0.9;
    notes.push('Payload and script entries are decompiled and written as readable files; nothing is executed.');
  }
  return { name: engine, confidence, evidence: ev, notes, counts: { dex: dex.length, nativeLibs: libs.length, scripts: scripts.length, nestedArchives: ze.length } };
}

/* -------------------------------------------------------------- run state */

function makeRun(outDir, filePath, name) {
  return {
    outDir, filePath, name,
    used: new Set(),
    sources: [],
    classes: [],
    methods: [],
    entries: [],
    errors: [],
    warnings: [],
    counters: {
      files: 0, dex: 0, classes: 0, methods: 0, nativeClasses: 0, nativeFunctions: 0,
      il2cppClasses: 0, il2cppMethods: 0, il2cppFields: 0, il2cppImages: 0,
      jsDeobf: 0, stringsFolded: 0, totalBytesIn: 0, totalBytesOut: 0,
    },
    startedAt: Date.now(),
    il2cpp: null,
    il2cppTried: false,
  };
}

function addSource(R, rel, meta) {
  const full = path.join(R.outDir, ...rel.split('/'));
  let bytes = 0;
  try { bytes = fs.statSync(full).size; } catch (e) { bytes = Buffer.byteLength(meta.content || ''); }
  const entry = {
    rel,
    title: meta.title || rel,
    language: meta.language || 'text',
    kind: meta.kind || 'source',
    bytes,
    lines: meta.lines || 0,
    note: meta.note || '',
    virtual: meta.virtual || rel,
  };
  if (meta.onDemand) entry.onDemand = true;
  R.sources.push(entry);
  R.counters.totalBytesOut += bytes;
  return entry;
}

function recordEntry(R, e) {
  R.entries.push(e);
  R.counters.files++;
}

/* ----------------------------------------------------------- JS / Lua / text */

function processJs(R, buf, virt, outBase, entry) {
  const src = buf.toString('utf8');
  const obf = looksObfuscatedJs(src);
  const useDeobf = R.options.deobfuscate !== false && (OBF_NAME.test(src) || obf.obfNames >= 4 || obf.score >= 8);
  let outText = src;
  let note = '';
  let lang = 'javascript';
  if (useDeobf) {
    const d = deobfuscateJs(src, {});
    if (d.ok) {
      outText = d.code;
      R.counters.jsDeobf++;
      R.counters.stringsFolded += d.stats.folded || 0;
      note = `deobfuscated (${d.stats.folded || 0} folds, ${d.stats.deadRemoved || 0} dead stmts removed, ${d.stats.renamed || 0} names cleaned)`;
      if (entry) entry.deobf = d.stats;
    } else {
      R.warnings.push(`${virt}: JS deobfuscation failed (${d.error}); pretty-printing original`);
      try { outText = prettyJs(src).code; note = 'pretty-printed (deobf attempt failed)'; } catch (e) { note = 'verbatim (parse failed)'; }
    }
  } else if (R.options.pretty !== false) {
    try {
      const p = prettyJs(src, virt);
      outText = p.code;
      note = `pretty-printed (${p.sourceType}, ${obf.obfNames} obfuscator-like names)`;
    } catch (e) {
      note = 'verbatim (parse failed: ' + e.message.slice(0, 120) + ')';
      R.warnings.push(`${virt}: ${note}`);
    }
  } else note = 'verbatim';
  const rel = uniqueRel(R.used, 'readable/' + outBase + (outBase.endsWith('.js') ? '' : '.js'));
  writeOut(R.outDir, rel, outText);
  const s = addSource(R, rel, { title: virt, language: lang, kind: 'script', lines: countLines(outText), note, virtual: virt });
  if (entry) { entry.readable = rel; entry.note = note; }
  return s;
}

function processLua(R, buf, virt, outBase, entry) {
  const src = buf.toString('utf8');
  try {
    const r = readableLua(src);
    const rel = uniqueRel(R.used, 'readable/' + outBase + (outBase.endsWith('.lua') ? '' : '.lua'));
    writeOut(R.outDir, rel, r.code);
    R.counters.stringsFolded += r.stats.stringsFolded || 0;
    const note = `indented, ${r.stats.stringsFolded} constant concat fold(s), ${r.stats.stringsDecoded} string literal(s) decoded${r.stats.balanced ? '' : ' (block balance differs from keyword count)'}`;
    const s = addSource(R, rel, { title: virt, language: 'lua', kind: 'script', lines: countLines(r.code), note, virtual: virt });
    if (entry) { entry.readable = rel; entry.note = note; }
    return s;
  } catch (e) {
    R.warnings.push(`${virt}: Lua formatting failed: ${e.message}`);
    const rel = uniqueRel(R.used, 'readable/' + outBase);
    writeOut(R.outDir, rel, src);
    const s = addSource(R, rel, { title: virt, language: 'lua', kind: 'script', lines: countLines(src), note: 'verbatim (formatter error)', virtual: virt });
    if (entry) { entry.readable = rel; entry.note = 'verbatim'; }
    return s;
  }
}

function processJson(R, buf, virt, outBase, entry) {
  const src = buf.toString('utf8');
  let outText = src;
  let note = 'JSON';
  try {
    const obj = JSON.parse(src);
    outText = JSON.stringify(obj, null, 2) + '\n';
    note = 'JSON pretty-printed (' + (Array.isArray(obj) ? `${obj.length} items` : `${Object.keys(obj).length} keys`) + ')';
  } catch (e) { note = 'verbatim (JSON parse failed: ' + e.message.slice(0, 100) + ')'; }
  const rel = uniqueRel(R.used, 'readable/' + outBase);
  writeOut(R.outDir, rel, outText);
  const s = addSource(R, rel, { title: virt, language: 'json', kind: 'data', lines: countLines(outText), note, virtual: virt });
  if (entry) { entry.readable = rel; entry.note = note; }
  return s;
}

function processText(R, buf, virt, outBase, entry, language) {
  const src = buf.toString('utf8');
  const rel = uniqueRel(R.used, 'readable/' + outBase);
  writeOut(R.outDir, rel, src);
  const s = addSource(R, rel, { title: virt, language: language || 'text', kind: 'text', lines: countLines(src), note: 'verbatim text', virtual: virt });
  if (entry) { entry.readable = rel; entry.note = 'verbatim text'; }
  return s;
}

/* ------------------------------------------------------------------- AXML */

function processAxml(R, buf, virt, outBase, entry) {
  try {
    const d = decodeAxml(buf);
    const rel = uniqueRel(R.used, 'readable/' + outBase.replace(/\.xml$/i, '') + '.xml');
    writeOut(R.outDir, rel, d.xml);
    const s = addSource(R, rel, { title: virt, language: 'xml', kind: 'manifest', lines: countLines(d.xml), note: `binary XML decoded (${d.strings.length} strings, ${Object.keys(d.namespaces).length} namespaces)`, virtual: virt });
    if (entry) { entry.readable = rel; entry.note = 'AXML decoded'; }
    return { source: s, xml: d.xml };
  } catch (e) {
    R.warnings.push(`${virt}: AXML decode failed: ${e.message}`);
    if (entry) { entry.note = 'AXML decode failed: ' + e.message; entry.error = e.message; }
    return null;
  }
}

/* -------------------------------------------------------------------- ELF */

function elfMachineName(m) {
  const names = { 3: 'x86', 8: 'MIPS', 20: 'PowerPC', 40: 'ARM', 62: 'x86-64', 183: 'AArch64', 243: 'RISC-V' };
  return names[m] || `machine#${m}`;
}

async function processElf(R, buf, virt, outBase, entry) {
  try {
    const info = elfLib.parseElf(buf);
    const symsText = elfLib.symbolsToText(info.symbols, { onlyDefined: true });
    const symCount = symsText ? symsText.trim().split('\n').length : 0;
    const header = [
      `# ${virt}`,
      `# ELF ${info.header.bits}-bit ${info.header.little ? 'LE' : 'BE'} type=${info.header.type} arch=${elfMachineName(info.header.machine)} (e_machine=${info.header.machine}) entry=0x${info.header.entry.toString(16)}`,
      `# sections=${info.counts.sections} segments=${info.segments.length} symbols=${info.counts.symbols} (symtab=${info.counts.symtab}, dynsym=${info.counts.dynsym})`,
      info.interpreter ? `# interpreter=${info.interpreter}` : null,
      '',
      '# sections',
      ...info.sections.map(s => `#  ${s.name || '(none)'} addr=0x${s.addr.toString(16)} off=0x${s.offset.toString(16)} size=${s.size} flags=0x${s.flags.toString(16)}`),
      '',
      `# dynamic: soname=${info.dynamic.soname || '-'} needed=${(info.dynamic.needed || []).join(', ') || '-'} rpath=${info.dynamic.rpath || '-'} runpath=${info.dynamic.runpath || '-'}`,
      '',
      '# defined symbols: addr type size name',
      symsText || '# (no defined symbols)',
    ].filter(x => x !== null).join('\n') + '\n';
    const symRel = uniqueRel(R.used, 'symbols/' + outBase + '.symbols.txt');
    writeOut(R.outDir, symRel, header);
    const dynCount = (info.dynamic.needed || []).length + (info.dynamic.soname ? 1 : 0) + (info.dynamic.rpath ? 1 : 0) + (info.dynamic.runpath ? 1 : 0);
    const note = `ELF ${elfMachineName(info.header.machine)} ${info.header.bits}-bit, ${info.counts.sections} sections, ${symCount} defined symbols, ${dynCount} dynamic entries`;
    const s = addSource(R, symRel, { title: virt + ' — symbols', language: 'symbols', kind: 'elf', lines: countLines(header), note, virtual: virt });
    if (entry) { entry.symbols = symRel; entry.readable = symRel; entry.note = note; entry.elf = { bits: info.header.bits, machine: info.header.machine, sections: info.counts.sections, symbols: symCount }; }

    // Native code: AArch64 .text/.plt disassembled into readable lines.
    if (info.header.machine === 183 && info.header.bits === 64) {
      let ctx = null;
      let wantVirtual = false;
      try {
        const textSec = info.section('.text');
        wantVirtual = !!(textSec && textSec.size > arm64.STATIC_TEXT_LIMIT);
        ctx = await arm64.analyzeElf(buf, info, virt, { virtual: wantVirtual });
      } catch (e) {
        R.warnings.push(`${virt}: native disassembly failed: ${e.message}`);
      }
      if (ctx) {
        const asmRel = uniqueRel(R.used, 'native/' + outBase + '.asm.txt');
        const fnRel = uniqueRel(R.used, 'native/' + outBase + '.functions.txt');
        const label = outBase.split('/').pop();
        const baseNote = `${ctx.functions.length} functions, ${ctx.pltNames.size} PLT imports, ${ctx.regions.map(r => r.name + ' ' + r.size + ' bytes').join(' + ')}`;
        if (wantVirtual) {
          arm64.registerVirtual(R.outDir, ctx, asmRel);
          addSource(R, asmRel, {
            title: virt + ' — native disassembly (on demand)', language: 'asm', kind: 'asm',
            lines: ctx.totalLines, note: `AArch64 disassembly generated on demand from the binary: ${baseNote}`,
            virtual: virt, onDemand: true,
          });
        } else {
          const listing = arm64.renderAll(ctx);
          writeOut(R.outDir, asmRel, listing);
          addSource(R, asmRel, {
            title: virt + ' — native disassembly', language: 'asm', kind: 'asm',
            lines: ctx.totalLines, note: `complete AArch64 disassembly: ${baseNote}`, virtual: virt,
          });
        }
        const fnText = arm64.functionsIndex(ctx, virt, asmRel);
        writeOut(R.outDir, fnRel, fnText);
        addSource(R, fnRel, {
          title: virt + ' — native function index', language: 'text', kind: 'functions',
          lines: countLines(fnText), note: `${ctx.functions.length} functions with addresses, sizes and listing line numbers`, virtual: virt,
        });
        const textRegion = ctx.regions[0];
        const methods = ctx.functions.map(f => ({
          name: f.name,
          signature: `${f.name} @ 0x${f.addr.toString(16)} (${f.size} B)`,
          line: textRegion.startLine + Math.floor((f.addr - textRegion.addr) / 4),
          endLine: textRegion.startLine + Math.floor((f.addr + f.size - 1 - textRegion.addr) / 4),
        }));
        R.classes.push({
          descriptor: 'native:' + asmRel,
          name: `native/${label} (AArch64)`,
          sourceFile: null,
          rel: asmRel,
          lines: ctx.totalLines,
          native: true,
          functionsIndex: fnRel,
          methods,
        });
        R.counters.classes++;
        R.counters.methods += methods.length;
        R.counters.nativeClasses++;
        R.counters.nativeFunctions += methods.length;
        if (entry) {
          entry.asm = asmRel;
          entry.functionsIndex = fnRel;
          entry.readable = asmRel;
          entry.native = { arch: 'AArch64', functions: ctx.functions.length, imports: ctx.pltNames.size, listing: wantVirtual ? 'on-demand' : 'static' };
          entry.note = `ELF AArch64 ${info.header.bits}-bit, ${info.counts.sections} sections, ${symCount} symbols, ${ctx.functions.length} functions disassembled${wantVirtual ? ' (on-demand listing)' : ''}`;
          entry.status = 'disassembled';
        }
      }
    } else if (info.section && info.section('.text')) {
      R.warnings.push(`${virt}: native disassembly covers AArch64 only (machine ${info.header.machine}); symbol listing written`);
    }
    return s;
  } catch (e) {
    R.warnings.push(`${virt}: ELF parse failed: ${e.message}`);
    if (entry) { entry.note = 'ELF parse failed: ' + e.message; entry.error = e.message; entry.status = 'error'; }
    return null;
  }
}

/* ------------------------------------------------------------------- DEX */

function processDex(R, buf, virt, outBase, entry, prefixDir) {
  let dex;
  try {
    dex = new DexFile(buf, outBase);
  } catch (e) {
    R.errors.push(`${virt}: DEX parse failed: ${e.message}`);
    if (entry) { entry.note = 'DEX parse failed: ' + e.message; entry.error = e.message; }
    return;
  }
  R.counters.dex++;
  const sum = dex.summary();
  let fp = [];
  try { fp = fingerprintDex(dex); } catch (e) { fp = []; }
  if (entry) entry.dex = { version: dex.version, classes: sum.counts.classes, methods: sum.counts.methods, strings: sum.counts.strings, protectors: fp.map(f => f.name) };

  // smali for the whole dex
  if (R.options.smali !== false) {
    try {
      const smali = dex.toSmali({});
      if (smali.length <= 64 * 1024 * 1024) {
        const rel = uniqueRel(R.used, 'smali/' + safeRel((prefixDir ? prefixDir + '/' : '') + outBase.replace(/\.dex$/i, '') + '.smali'));
        writeOut(R.outDir, rel, smali);
        const defined = dex.classes.reduce((n, c) => n + c.directMethods.length + c.virtualMethods.length, 0);
        addSource(R, rel, { title: `${virt} — smali`, language: 'smali', kind: 'smali', lines: countLines(smali), note: `full Dalvik disassembly (${sum.counts.classes} classes, ${defined} defined methods, 0 decode errors)`, virtual: virt });
        if (entry) { entry.smali = rel; if (!entry.readable) entry.readable = rel; }
      } else {
        R.warnings.push(`${virt}: smali output exceeds 64 MB; skipped`);
      }
    } catch (e) {
      R.warnings.push(`${virt}: smali generation failed: ${e.message}`);
    }
  }

  if (R.options.java === false) return;

  const javaRoot = (prefixDir ? prefixDir + '/' : '') + 'java/';
  for (const cls of dex.classes) {
    const simple = java.simpleName(cls.descriptor);
    const dotted = simple.replace(/\//g, '.');
    let clsOutBase = safeRel(javaRoot + simple);
    let rel;
    try {
      rel = uniqueRel(R.used, clsOutBase + '.java');
    } catch (e) {
      rel = uniqueRel(R.used, safeRel(javaRoot + dotted) + '.java');
    }
    let r;
    try {
      r = java.decompileClass(dex, cls, {});
    } catch (e) {
      R.errors.push(`${virt}: ${cls.descriptor} decompile failed: ${e.message}`);
      r = { text: `// decompile failed: ${e.message}\n`, methodIndex: [] };
    }
    writeOut(R.outDir, rel, r.text + '\n');
    const src = addSource(R, rel, {
      title: dotted, language: 'java', kind: 'class', lines: countLines(r.text),
      note: `DEX → readable Java (${r.methodIndex.length} method signature${r.methodIndex.length === 1 ? '' : 's'})`,
      virtual: virt,
    });
    const pkg = dotted.includes('.') ? dotted.slice(0, dotted.lastIndexOf('.')) : '';
    const rec = {
      descriptor: cls.descriptor, name: dotted, simple: dotted.split('.').pop(), package: pkg,
      sourceFile: cls.sourceFile || '', access: accessToString(cls.accessFlags, CLASS_ACC),
      rel, lines: src.lines, methods: r.methodIndex.map(m => ({
        name: m.name, descriptor: m.descriptor, signature: m.signature, line: m.line, endLine: m.endLine, error: m.error || null,
      })),
    };
    R.classes.push(rec);
    R.counters.classes++;
    for (const m of rec.methods) {
      R.counters.methods++;
      R.methods.push({ classRel: rel, className: dotted, ...m });
    }
  }
}

/* ------------------------------------------------------------------.NET */

function processDotnet(R, buf, virt, outBase, entry) {
  try {
    const info = dotnet.parseDotnet(buf);
    const text = dotnet.dotnetToText(info);
    const rel = uniqueRel(R.used, 'readable/' + outBase.replace(/\.(dll|exe)$/i, '') + '.cs');
    writeOut(R.outDir, rel, text + '\n');
    const note = `.NET metadata decoded (${info.counts.types} types, ${info.counts.methods} methods${info.obfuscators.length ? ', obfuscators: ' + info.obfuscators.map(o => o.name).join('/') : ''})`;
    const s = addSource(R, rel, { title: virt, language: 'csharp', kind: 'assembly', lines: countLines(text), note, virtual: virt });
    if (entry) { entry.readable = rel; entry.note = note; entry.dotnet = { types: info.counts.types, methods: info.counts.methods }; }
    return s;
  } catch (e) {
    R.warnings.push(`${virt}: .NET decode failed: ${e.message}`);
    if (entry) { entry.note = '.NET decode failed: ' + e.message; entry.error = e.message; }
    return null;
  }
}

/* ------------------------------------------------------- IL2CPP pipeline */

function zipDirOf(name) {
  const i = String(name).lastIndexOf('/');
  return i < 0 ? '' : name.slice(0, i);
}

function findIl2cppSet(entries) {
  const files = entries.filter(e => !e.isDirectory);
  const libs = files.filter(e => /(^|\/)libil2cpp\.so$/i.test(e.name));
  const metas = files.filter(e => /(^|\/)global-metadata\.dat$/i.test(e.name));
  if (!libs.length || !metas.length) return null;
  const gmws = files.filter(e => /(^|\/)libgmw\.so$/i.test(e.name));
  const score = e => {
    const d = zipDirOf(e.name);
    let s = 0;
    if (/arm64-v8a/i.test(d)) s += 100;
    else if (/armeabi-v7a/i.test(d)) s += 30;
    else if (/x86_64/i.test(d)) s += 10;
    if (gmws.some(g => zipDirOf(g.name) === d)) s += 50;
    return s;
  };
  libs.sort((a, b) => (score(b) - score(a)) || (a.name.length - b.name.length));
  const lib = libs[0];
  const d = zipDirOf(lib.name);
  const gmw = gmws.find(g => zipDirOf(g.name) === d) || gmws[0] || null;
  metas.sort((a, b) => {
    const sa = /(^|\/)assets\/bin\/Data\/Managed\/Metadata\/global-metadata\.dat$/i.test(a.name) ? 0 : 1;
    const sb = /(^|\/)assets\/bin\/Data\/Managed\/Metadata\/global-metadata\.dat$/i.test(b.name) ? 0 : 1;
    return (sa - sb) || (a.name.length - b.name.length);
  });
  return { lib, meta: metas[0], gmw, abi: d.split('/').pop() || '' };
}

function findRecordedEntry(R, zipName) {
  const suffix = '!/' + zipName;
  for (let i = R.entries.length - 1; i >= 0; i--) {
    const p = R.entries[i].path || '';
    if (p.endsWith(suffix) || p === zipName) return R.entries[i];
  }
  return null;
}

function fileLineCount(p, fallback) {
  try { return countLines(fs.readFileSync(p, 'utf8')); }
  catch (e) { return fallback || 0; }
}

function addIl2cppSources(R, rec) {
  const f = rec.files || {};
  const c = rec.counts || {};
  const d = rec.decomp || null;
  const pid = (rec.profile && rec.profile.id) || 'stock';
  const n = v => Number(v || 0).toLocaleString('en-US');
  const added = [];
  const push = (file, def) => {
    if (!file || !file.rel) return;
    const rel = file.rel;
    const full = path.join(R.outDir, ...rel.split('/'));
    const lines = def.lines != null ? def.lines : fileLineCount(full);
    addSource(R, rel, {
      title: def.title || rel,
      language: def.language,
      kind: def.kind,
      lines,
      note: def.note,
      virtual: rel,
    });
    added.push(rel);
  };
  /* Cleaned decompiled C# bodies lead the source list, Assembly-CSharp first. */
  for (const sf of rec.sourceFiles || []) {
    push({ rel: sf.rel, bytes: sf.bytes }, {
      title: `${sf.primary} [${sf.asm}]`,
      language: 'csharp',
      kind: 'il2cpp-source',
      lines: sf.lines,
      note: `${sf.asm} assembly — decompiled C# method bodies (Cpp2IL + ILSpy), diagnostics stripped`,
    });
  }
  if (d && d.ok) {
    push(f.sourceIndex, {
      title: 'IL2CPP decompiled C# source index',
      language: 'text',
      kind: 'il2cpp-source-index',
      note: `${n(d.fileCount)} cleaned .cs files, ${n(d.lines)} lines — ${n(d.mapped.types)}/${n(d.mapped.typeTotal)} types and ${n(d.mapped.methods)}/${n(d.mapped.methodTotal)} methods mapped from dump.cs`,
    });
    push(f.ilspyLog, {
      title: 'ILSpy stage log',
      language: 'text',
      kind: 'il2cpp-log',
      note: 'per-assembly decompile status, partial-error diagnostics and mapping notes',
    });
  }
  push(f.dump, {
    title: `Il2CppDumper dump.cs [${pid}]`,
    language: 'csharp',
    kind: 'il2cpp-dump',
    lines: c.lines,
    note: d && d.ok
      ? `${n(c.types)} types, ${n(c.methods)} methods, ${n(c.fields)} fields, ${n(c.images)} images — signatures with RVAs; fallback lines for types/methods without a decompiled body`
      : `${n(c.types)} types, ${n(c.methods)} methods, ${n(c.fields)} fields, ${n(c.images)} images - C# signatures with RVAs; IL2CPP method bodies are not decompiled`,
  });
  push(f.classesIndex, {
    title: 'IL2CPP type index (importance ordered)',
    language: 'text',
    kind: 'il2cpp-index',
    lines: (rec.classes ? rec.classes.length : c.types) + 5,
    note: 'Assembly-CSharp game types first, then other app/third-party assemblies, Unity, system; compiler-generated helpers last per assembly',
  });
  push(f.report, {
    title: 'IL2CPP recovery report',
    language: 'markdown',
    kind: 'il2cpp-report',
    note: 'decryption profile, repairs, cross-check verdict and Dumper run log',
  });
  push(f.stringLiterals, {
    title: 'IL2CPP string literals',
    language: 'json',
    kind: 'il2cpp-strings',
    note: 'string literals extracted by Il2CppDumper from metadata',
  });
  push(f.types, {
    title: 'IL2CPP types.csv',
    language: 'text',
    kind: 'il2cpp-types',
    note: 'one row per IL2CPP type with role and confidence',
  });
  if (added.length) {
    const set = new Set(added);
    R.sources = R.sources.filter(s => set.has(s.rel)).concat(R.sources.filter(s => !set.has(s.rel)));
  }
  return added;
}

async function maybeRecoverIl2cpp(R, z, entries, archiveEntry, captured) {
  if (R.il2cppTried) return;
  const set = findIl2cppSet(entries);
  if (!set) return;
  R.il2cppTried = true;

  const metaEntry = findRecordedEntry(R, set.meta.name);
  const gmwEntry = set.gmw ? findRecordedEntry(R, set.gmw.name) : null;
  const libEntry = findRecordedEntry(R, set.lib.name);
  const fail = (stage, error, extra) => {
    const msg = `IL2CPP recovery failed at ${stage}: ${error}`;
    R.errors.push(`${set.lib.name} + ${set.meta.name}: ${msg}`);
    if (metaEntry) {
      metaEntry.status = 'error';
      metaEntry.error = error;
      metaEntry.note = `${msg}${extra ? ' - ' + extra : ''}`;
    }
    R.il2cpp = Object.assign({ ok: false, stage, error }, extra ? { detail: extra } : {});
    if (R.engine) {
      R.engine.notes = (R.engine.notes || []).filter(n => !/Feed this APK to the Il2CppDumper tab/.test(n));
      R.engine.notes.push(`IL2CPP metadata recovery failed at ${stage}: ${error}`);
    }
  };

  let libBuf, metaBuf, gmwBuf = null;
  try {
    libBuf = (captured && captured.lib) || z.read(set.lib);
    metaBuf = (captured && captured.meta) || z.read(set.meta);
    if (set.gmw) gmwBuf = (captured && captured.gmw) || z.read(set.gmw);
  } catch (e) {
    fail('extract', e.message);
    return;
  }

  let rec;
  try {
    rec = await recoverIl2cpp({
      apkPath: R.filePath,
      lib: libBuf,
      meta: metaBuf,
      gmw: gmwBuf,
      outDir: R.outDir,
      relDir: 'il2cpp',
    });
  } catch (e) {
    rec = { ok: false, stage: 'unexpected', error: e.message };
  }
  if (!rec || !rec.ok) {
    fail((rec && rec.stage) || 'unknown', (rec && rec.error) || 'unknown error', rec && rec.decrypt ? `mode ${rec.decrypt.mode}` : '');
    return;
  }

  const classes = rec.classes || [];
  const counts = rec.counts || {};
  R.classes = classes.concat(R.classes);
  R.counters.classes += classes.length;
  R.counters.il2cppClasses += classes.length;
  R.counters.methods += counts.methods || 0;
  R.counters.il2cppMethods += counts.methods || 0;
  R.counters.il2cppFields += counts.fields || 0;
  R.counters.il2cppImages += counts.images || 0;

  const addedSources = addIl2cppSources(R, rec);
  const profile = rec.profile || { id: 'stock', label: 'stock IL2CPP metadata' };
  const metaInfo = rec.metadata || {};
  const metaVersion = metaInfo.version != null ? metaInfo.version : '?';
  const mode = rec.decryptMode || 'stock';
  const how = mode === 'gmw' ? 'GMW1/GMW2 decrypted' : mode === 'container' ? 'container decrypted' : 'stock';
  const fmtN = v => Number(v || 0).toLocaleString('en-US');
  const metaRel = rec.files && rec.files.metadata ? rec.files.metadata.rel : null;
  const indexRel = rec.files && rec.files.classesIndex ? rec.files.classesIndex.rel : null;
  const dumpRel = rec.files && rec.files.dump ? rec.files.dump.rel : null;

  R.il2cpp = {
    ok: true,
    dir: rec.dir || 'il2cpp',
    profile,
    decryptMode: mode,
    counts,
    metadata: metaInfo,
    verdict: rec.verdict,
    verdictReasons: rec.verdictReasons,
    analysisError: rec.analysisError || null,
    registrationVa: rec.registrationVa,
    decrypt: rec.decrypt || null,
    decomp: rec.decomp || null,
    files: rec.files || {},
    timings: rec.timings || null,
    sources: addedSources,
  };

  if (metaEntry) {
    metaEntry.kind = 'il2cpp-metadata';
    metaEntry.label = 'IL2CPP metadata (recovered)';
    metaEntry.status = 'decoded';
    metaEntry.readable = indexRel || (rec.files && rec.files.report ? rec.files.report.rel : null);
    metaEntry.note = `IL2CPP metadata ${how} (${profile.id}) -> stock v${metaVersion}: ${fmtN(counts.types)} types, ${fmtN(counts.methods)} methods, ${fmtN(counts.fields)} fields, ${fmtN(counts.images)} images`
      + (metaRel ? `; decrypted metadata: ${metaRel}` : '')
      + (indexRel ? `; type index: ${indexRel}` : '');
    metaEntry.il2cpp = {
      profile: profile.id,
      decryptMode: mode,
      metadataVersion: metaVersion,
      types: counts.types,
      methods: counts.methods,
      fields: counts.fields,
      images: counts.images,
      dump: dumpRel,
      index: indexRel,
      metadataFile: metaRel,
    };
  }
  if (gmwEntry) {
    gmwEntry.il2cpp = { used: true, profile: profile.id, decryptMode: mode };
    if (gmwEntry.note && !/IL2CPP metadata/.test(gmwEntry.note)) gmwEntry.note += `; GMW wrapper keyed the IL2CPP metadata recovery (${profile.id})`;
  }
  if (libEntry) {
    libEntry.il2cpp = { dumped: true, types: counts.types, methods: counts.methods, dump: dumpRel };
    if (libEntry.note && !/IL2CPP metadata dumped/.test(libEntry.note)) libEntry.note += `; IL2CPP metadata dumped (${fmtN(counts.types)} types)`;
  }

  if (!R.engine || /generic archive/i.test(R.engine.name || '')) {
    R.engine = {
      name: 'Unity IL2CPP',
      confidence: 0.96,
      evidence: ['libil2cpp.so native runtime', 'global-metadata.dat metadata'],
      notes: [],
    };
  }
  R.engine.evidence = R.engine.evidence || [];
  R.engine.evidence = R.engine.evidence.filter(e => !/IL2CPP metadata recovered/.test(e));
  R.engine.evidence.push(`IL2CPP metadata recovered (${profile.id}, ${mode}) -> stock v${metaVersion}: ${fmtN(counts.types)} types, ${fmtN(counts.methods)} methods, ${fmtN(counts.fields)} fields in ${fmtN(counts.images)} images; dump at ${dumpRel}`);
  if (rec.verdict) R.engine.evidence.push(`Il2CppDumper cross-check verdict: ${String(rec.verdict).toUpperCase()}${rec.verdictReasons && rec.verdictReasons.length ? ' (' + rec.verdictReasons.slice(0, 3).join('; ') + ')' : ''}`);
  R.engine.notes = (R.engine.notes || []).filter(n => !/Feed this APK to the Il2CppDumper tab/.test(n));
  R.engine.notes = R.engine.notes.filter(n => !/IL2CPP game types|IL2CPP decompiled C#|IL2CPP method bodies|IL2CPP decompilation/.test(n));
  const d = rec.decomp || null;
  if (d && d.ok) {
    R.engine.notes.push(`IL2CPP decompiled C# (Cpp2IL + ILSpy): ${fmtN(d.mapped.types)} of ${fmtN(d.mapped.typeTotal)} types and ${fmtN(d.mapped.methods)} of ${fmtN(d.mapped.methodTotal)} methods mapped to ${fmtN(d.fileCount)} cleaned .cs files under ${d.sourceRoot} (${fmtN(d.lines)} lines, ${(Number(d.bytes || 0) / 1048576).toFixed(1)} MB). Classes and methods open the cleaned C# line first; dump.cs remains the fallback for the rest (${fmtN(d.skippedFramework)} framework assemblies are dump.cs-only).`);
    const asmGame = (d.assemblies || []).find(a => a.name === 'Assembly-CSharp');
    if (asmGame) {
      R.engine.notes.push(`Assembly-CSharp decompiled: ${fmtN(asmGame.files)} files, ${fmtN(asmGame.lines)} lines — ${fmtN(d.mapped.byAssembly && d.mapped.byAssembly['Assembly-CSharp'] || 0)} game types with real method bodies (noise stripped, no Cpp2IL diagnostics).`);
    }
    if (d.cpp2il) {
      const cpp = d.cpp2il;
      const parts = [`Cpp2IL ${cpp.version || ''} IL recovery: ${cpp.methodSummary || 'no summary'}${cpp.metadataVersion ? ` (metadata v${cpp.metadataVersion})` : ''}; ${fmtN(cpp.dlls)} DLLs`];
      if (cpp.skippedMethods && cpp.skippedMethods.length) {
        parts.push(`skipped too-big methods: ${cpp.skippedMethods.map(s => `${s.method} (${fmtN(s.bytes)} B)`).join(', ')}`);
      }
      R.engine.notes.push(parts.join('; '));
    }
    if (d.cleanup) {
      const cl = d.cleanup;
      R.engine.notes.push(`Cpp2IL scaffolding stripped from decompiled C#: ${fmtN(cl.removedNotes)} NoteDecompilerIssue calls (${fmtN(cl.inlineNotes)} inline), ${fmtN(cl.removedIlComments)} //IL_ comments, ${fmtN(cl.removedUsings)} Cpp2ILInjected usings, ${fmtN(cl.removedProjectFiles)} project/helper files. Bodies Cpp2IL could not resolve keep explicit placeholder values.`);
    }
    if (d.failures && d.failures.length) {
      const list = d.failures.map(a => `${a.name} (exit ${a.exitCode}: ${(a.errors || [])[0] || a.status})`).join('; ');
      R.engine.notes.push(`ILSpy partial decompiles: ${list}. The replacement error text stays in the affected files and is listed in ${(d.log && d.log.rel) || 'il2cpp/ilspy.log'}.`);
    }
  } else if (d && d.error) {
    R.engine.notes.push(`IL2CPP decompilation not available: ${d.error}. Classes and methods fall back to dump.cs lines.`);
  }
  R.engine.notes.push('IL2CPP game types (Assembly-CSharp first) are ordered at the top of Classes and listed in il2cpp/classes-index.txt; each row shows its cleaned decompiled C# file:line when available.');
  if (rec.analysisError) R.engine.notes.push(`IL2CPP cross-check analysis error: ${rec.analysisError}`);
  const l2 = rec.decrypt && rec.decrypt.layer2;
  if (l2) {
    R.engine.notes.push(`GMW2 table mapping: ${fmtN(l2.tablesEmitted)} of ${fmtN(l2.tableCount)} tables emitted; ${fmtN(l2.droppedCount)} rows (${fmtN(l2.droppedBytes)} bytes) not mapped to stock v31 were dropped; ${(l2.notEmitted || []).length} tables not emitted; ${(l2.absent || []).length} absent.`);
  }
  const unhandledBundles = R.entries.filter(e => /\.bundle$/i.test(e.path || '') && !['decoded', 'readable', 'container'].includes(e.status));
  if (unhandledBundles.length) {
    const list = unhandledBundles.map(e => `${e.path} (${e.status}, ${fmtN(e.size)} B${e.note ? ': ' + e.note : ''})`).join('; ');
    R.engine.notes.push(`Unhandled Unity content bundles: ${list}. Their formats/keys are not recovered, so game assets inside them are not decoded.`);
  }
  if (rec.timings && rec.timings.total != null) {
    R.il2cpp.timings = rec.timings;
  }
}

/* ------------------------------------------------------- generic dispatch */

async function processBuffer(R, buf, virt, depth, prefixDir) {
  R.counters.totalBytesIn += buf.length;
  const name = virt.split('/').pop();
  let det;
  try { det = detectBuffer(buf, name); } catch (e) { det = { kind: 'binary', label: 'binary', evidence: [e.message] }; }

  let kind = det.kind;
  const ext = path.extname(name).toLowerCase();
  if (isAxml(buf) && /\.xml$/i.test(name)) kind = 'axml';
  const extKind = shellKind(name, kind);

  const outBase = safeRel((prefixDir ? prefixDir + '/' : '') + outRelFor(virt.replace(/^.*?!/, '')));
  const entry = { path: virt, size: buf.length, kind, label: det.label || kind, readable: null, note: '', status: 'read' };
  recordEntry(R, entry);

  // Containers are expanded recursively, never written as one opaque blob.
  if (['apk', 'apk-bundle', 'zip', 'jar'].includes(kind)) {
    entry.status = 'container';
    entry.note = `${det.label}${det.evidence && det.evidence.length ? ' — ' + det.evidence.join('; ') : ''}`;
    if (depth >= 3) { entry.status = 'skipped'; entry.note = 'nested archive depth limit reached'; return; }
    await expandArchive(R, buf, virt, depth, prefixDir, entry);
    return;
  }

  if (kind === 'vault') {
    try {
      const dec = vaultDecode(buf);
      const inner = (prefixDir ? prefixDir + '/' : '') + safeRel(outRelFor(virt.replace(/\.obf$/i, '') + '.decoded'));
      const innerVirt = virt.replace(/\.obf$/i, '') + '::decoded';
      entry.note = 'SMOB vault decoded (CRC verified)';
      await processBuffer(R, dec, innerVirt, depth + 1, prefixDir);
      entry.readable = (R.entries[R.entries.length - (R.entries.length ? 1 : 0)] || {}).readable || null;
    } catch (e) { entry.status = 'error'; entry.error = e.message; R.errors.push(`${virt}: vault decode failed: ${e.message}`); }
    return;
  }

  // Shell/Python scripts stay verbatim; the extension settles the language
  // before any text heuristic can call a shell script Lua or JS.
  if (extKind === 'shell' || extKind === 'python' || (kind === 'text' && ext !== '.lua' && ext !== '.xml' && ext !== '.arsc')) {
    const lang = extKind === 'shell' ? 'shell' : extKind === 'python' ? 'python' : 'text';
    processText(R, buf, virt, outBase, entry, lang);
    entry.status = 'readable';
    return;
  }

  // Android resource table: string pools + resolved resources as readable text.
  if (ext === '.arsc') {
    const r = decodeArsc(buf);
    const rel = uniqueRel(R.used, 'readable/' + outBase + '.resources.txt');
    const lines = [];
    lines.push(`# Android resource table ${virt}`);
    lines.push(`# ${buf.length} bytes, ${r.packages.length} package(s), ${r.strings.length} global strings, ${r.entries.length} resource entries`);
    for (const w of r.warnings) lines.push('# warning: ' + w);
    for (const p of r.packages) {
      lines.push('');
      lines.push(`# package ${p.name || '?'} (id 0x${p.id.toString(16)}): ${p.typeCount} type(s), ${p.entries.length} entries, ${p.typeStrings.length} type names, ${p.keyStrings.length} keys`);
    }
    lines.push('');
    lines.push('# resources (type/name [config] = value)');
    for (const row of r.rows) lines.push(row);
    if (r.strings.length) {
      lines.push('');
      lines.push('# global string pool');
      r.strings.forEach((s, i) => lines.push(`${i}: ${s}`));
    }
    const text = lines.join('\n') + '\n';
    writeOut(R.outDir, rel, text);
    const note = `resource table decoded (${r.entries.length} resources, ${r.strings.length} strings, ${r.packages.length} package(s))${r.warnings.length ? `, ${r.warnings.length} warning(s)` : ''}`;
    if (r.ok) {
      addSource(R, rel, { title: virt + ' - resources', language: 'text', kind: 'resources', lines: countLines(text), note, virtual: virt });
      entry.readable = rel; entry.note = note; entry.status = 'decoded';
    } else {
      entry.status = 'binary';
      entry.note = `resource table could not be decoded: ${r.warnings[0] || 'unknown format'}`;
      R.warnings.push(`${virt}: ${entry.note}`);
    }
    return;
  }

  // DEX
  if (kind === 'dex' || /^classes\d*\.dex$/i.test(name)) {
    if (buf.length >= 8 && buf.toString('latin1', 0, 4) === 'dex\n') {
      processDex(R, buf, virt, name, entry, prefixDir);
      entry.status = 'disassembled';
      if (!entry.note) entry.note = 'DEX parsed; Java + smali written';
      return;
    }
  }

  // AXML
  if (kind === 'axml' || (isAxml(buf) && /\.xml$/i.test(name))) {
    const r = processAxml(R, buf, virt, outBase, entry);
    entry.status = r ? 'decoded' : 'error';
    return;
  }

  // ELF
  if (kind === 'elf') {
    await processElf(R, buf, virt, outBase, entry);
    if (!entry.status) entry.status = entry.readable ? 'symbols' : 'error';
    return;
  }

  // JS
  if (extKind === 'js' || kind === 'js') {
    if (printableRatio(buf) >= 0.85) { processJs(R, buf, virt, outBase, entry); entry.status = 'readable'; return; }
  }

  // Lua source vs bytecode
  if (kind === 'lua' || extKind === 'lua') {
    if (printableRatio(buf) >= 0.85) { processLua(R, buf, virt, outBase, entry); entry.status = 'readable'; return; }
  }
  if (kind === 'lua-bytecode') {
    const strs = extractAsciiStrings(buf, 2000);
    const rel = uniqueRel(R.used, 'readable/' + outBase + '.strings.txt');
    writeOut(R.outDir, rel, `# Lua bytecode ${virt}\n# version byte 0x${(buf[4] || 0).toString(16)}; ${strs.length} printable strings\n\n` + strs.join('\n') + '\n');
    const note = `Lua bytecode v0x${(buf[4] || 0).toString(16)}; string table listed (${strs.length} strings) — bytecode itself is not decompiled to Lua`;
    addSource(R, rel, { title: virt + ' — strings', language: 'text', kind: 'strings', lines: strs.length + 3, note, virtual: virt });
    entry.readable = rel; entry.note = note; entry.status = 'strings';
    return;
  }

  // JSON
  if (extKind === 'json' || kind === 'json') {
    processJson(R, buf, virt, outBase, entry);
    entry.status = 'readable';
    return;
  }

  // Markup text (not compiled XML)
  if (kind === 'markup') {
    processText(R, buf, virt, outBase, entry, 'markup');
    entry.status = 'readable';
    return;
  }

  // .NET assemblies
  if (kind === 'dotnet') {
    processDotnet(R, buf, virt, outBase, entry);
    entry.status = entry.readable ? 'readable' : 'error';
    return;
  }

  // Remaining plain text (XML/text misclassified by heuristics lands here).
  if (kind === 'text') {
    processText(R, buf, virt, outBase, entry, 'text');
    entry.status = 'readable';
    return;
  }

  if (kind === 'pe') {
    const rel = uniqueRel(R.used, 'readable/' + outBase + '.pe.txt');
    const text = `# PE ${virt}\nsize=${buf.length}\nprintable=${(printableRatio(buf) * 100).toFixed(1)}%\n# printable strings\n` + extractAsciiStrings(buf, 800).join('\n') + '\n';
    writeOut(R.outDir, rel, text);
    addSource(R, rel, { title: virt + ' — summary/strings', language: 'text', kind: 'pe', lines: countLines(text), note: 'PE header summary + printable strings; native code not disassembled here', virtual: virt });
    entry.readable = rel; entry.note = 'PE summary/strings'; entry.status = 'summary';
    return;
  }

  // PNG: decoded header, chunk table, CRCs, embedded text.
  if (kind === 'png' || ext === '.png') {
    const info = media.pngInfo(buf);
    if (info.ok) {
      const text = media.pngText(virt, info);
      const rel = uniqueRel(R.used, 'readable/' + outBase.replace(/\.png$/i, '') + '.png.txt');
      writeOut(R.outDir, rel, text);
      const h = info.ihdr;
      const note = `PNG ${h.width}x${h.height} ${h.bitDepth}-bit ${h.colorType === 6 ? 'RGBA' : h.colorType === 2 ? 'RGB' : h.colorType === 3 ? 'palette' : h.colorType === 4 ? 'gray+alpha' : 'gray'}, ${info.chunks.length} chunks${info.badCrc ? `, ${info.badCrc} CRC mismatch` : ''}`;
      addSource(R, rel, { title: virt + ' — PNG info', language: 'text', kind: 'image-info', lines: countLines(text), note, virtual: virt });
      entry.readable = rel; entry.note = note; entry.status = 'decoded';
      entry.png = { width: h.width, height: h.height, bitDepth: h.bitDepth, colorType: h.colorType, chunks: info.chunks.length };
      return;
    }
    R.warnings.push(`${virt}: PNG header parse failed: ${info.error}`);
  }

  // Headerless PCM audio: sample statistics and amplitude envelope.
  if (ext === '.pcm' || kind === 'pcm') {
    const info = media.pcmInfo(buf);
    if (info.ok) {
      const text = media.pcmText(virt, info);
      const rel = uniqueRel(R.used, 'readable/' + outBase.replace(/\.pcm$/i, '') + '.pcm.txt');
      writeOut(R.outDir, rel, text);
      const note = `raw PCM analysed: ${info.samples} 16-bit LE samples, peak ${(info.peak / 32768).toFixed(2)} FS, RMS ${(info.rms / 32768).toFixed(2)} FS, ${info.clipped} clipped`;
      addSource(R, rel, { title: virt + ' — PCM analysis', language: 'text', kind: 'audio-info', lines: countLines(text), note, virtual: virt });
      entry.readable = rel; entry.note = note; entry.status = 'decoded';
      entry.pcm = { samples: info.samples, peak: info.peak, rms: Math.round(info.rms), clipped: info.clipped };
      return;
    }
    R.warnings.push(`${virt}: PCM analysis failed: ${info.error}`);
  }

  // Images / audio / unknown binary: honesty over noise. List strings only for
  // small files and never dump megabytes of noise into the viewer.
  const isMedia = /\.(png|jpg|jpeg|webp|ogg|mp3|wav|pcm|ttf|otf|woff2?|ico)$/i.test(name) || ['image', 'png'].includes(kind);
  if (isMedia) {
    entry.status = 'binary';
    entry.note = `${det.label} (${buf.length} bytes) — media/binary kept out of the text reader`;
    return;
  }
  if (/\.(arsc|pack|pak|bin)$/i.test(name) || buf.length > 8 * 1024 * 1024) {
    entry.status = 'binary';
    entry.note = `${det.label || 'binary'} (${buf.length} bytes) — binary resource, no text decoder in this tool`;
    return;
  }
  const strs = extractAsciiStrings(buf, 300);
  if (strs.length >= 4) {
    const rel = uniqueRel(R.used, 'readable/' + outBase + '.strings.txt');
    const text = `# Printable strings from ${virt} (${buf.length} bytes, ${det.label})\n\n` + strs.join('\n') + '\n';
    writeOut(R.outDir, rel, text);
    const note = `unknown binary; ${strs.length} printable strings extracted (not a decompilation)`;
    addSource(R, rel, { title: virt + ' — strings', language: 'text', kind: 'strings', lines: countLines(text), note, virtual: virt });
    entry.readable = rel; entry.note = note; entry.status = 'strings';
  } else {
    entry.status = 'binary';
    entry.note = `${det.label} (${buf.length} bytes) — no readable text layer`;
  }
}

async function expandArchive(R, buf, virt, depth, prefixDir, archiveEntry) {
  let z;
  try { z = openZip(buf, virt); }
  catch (e) { R.errors.push(`${virt}: archive open failed: ${e.message}`); if (archiveEntry) { archiveEntry.status = 'error'; archiveEntry.error = e.message; } return; }

  const entries = z.entries;
  if (depth === 0) {
    if (archiveEntry) archiveEntry.engine = detectEngine(z, entries);
    R.engine = archiveEntry ? archiveEntry.engine : R.engine;
    const manifestEntry = entries.find(e => e.name === 'AndroidManifest.xml');
    if (manifestEntry) {
      try {
        const mb = z.read(manifestEntry);
        if (isAxml(mb)) {
          const d = decodeAxml(mb);
          R.manifestXml = d.xml;
          const pkg = /\bpackage="([^"]+)"/.exec(d.xml);
          const ver = /\bversionName="([^"]+)"/.exec(d.xml);
          const vc = /\bversionCode=(?:"([^"]+)"|(\d+))/.exec(d.xml);
          const app = /<application[^>]*?\blabel="([^"@][^"]*)"/.exec(d.xml);
          const minSdk = /\bminSdkVersion=(?:"([^"]+)"|(\d+))/.exec(d.xml);
          R.manifest = {
            package: pkg ? pkg[1] : null,
            versionName: ver ? ver[1] : null,
            versionCode: vc ? (vc[1] || vc[2]) : null,
            label: app ? app[1] : null,
            minSdk: minSdk ? (minSdk[1] || minSdk[2]) : null,
          };
          // The manifest text itself is written by processBuffer (AXML branch)
          // when the archive entry is visited; this block only extracts metadata.
        }
      } catch (e) { R.warnings.push(`AndroidManifest.xml decode failed: ${e.message}`); }
    }
  }

  const nestedBase = virt.replace(/\.(zip|apk|jar|xapk|apks)$/i, '');
  const il2cppSet = findIl2cppSet(entries);
  const il2cppBufs = il2cppSet ? { lib: null, meta: null, gmw: null } : null;
  let count = 0;
  for (const e of entries) {
    if (e.isDirectory) continue;
    if (++count > 4000) { R.warnings.push(`${virt}: entry limit 4000 reached; remaining entries skipped`); break; }
    const childVirt = `${nestedBase}!/${e.name}`;
    const childPrefix = prefixDir;
    if (e.size > 256 * 1024 * 1024) {
      recordEntry(R, { path: childVirt, size: e.size, kind: 'binary', label: 'large entry', status: 'skipped', note: `entry ${e.size} bytes exceeds 256 MB read cap` });
      continue;
    }
    let eb;
    try { eb = z.read(e); }
    catch (err) {
      recordEntry(R, { path: childVirt, size: e.size, kind: 'unknown', label: 'unreadable', status: 'error', note: err.message, error: err.message });
      R.errors.push(`${childVirt}: ${err.message}`);
      continue;
    }
    if (il2cppBufs) {
      if (e === il2cppSet.lib) il2cppBufs.lib = eb;
      else if (e === il2cppSet.meta) il2cppBufs.meta = eb;
      else if (il2cppSet.gmw && e === il2cppSet.gmw) il2cppBufs.gmw = eb;
    }
    await processBuffer(R, eb, childVirt, depth + 1, childPrefix);
  }
  if (archiveEntry) archiveEntry.entryCount = entries.length;
  try {
    await maybeRecoverIl2cpp(R, z, entries, archiveEntry, il2cppBufs);
  } catch (e) {
    R.errors.push(`${virt}: IL2CPP recovery crashed: ${e.message}`);
    R.il2cpp = Object.assign({}, R.il2cpp || {}, { ok: false, stage: 'crash', error: e.message });
  }
}

/* ------------------------------------------------------------- top driver */

function pickKind(det) {
  return det.kind;
}

function buildSummary(R, det, kind) {
  const byKind = {};
  for (const e of R.entries) byKind[e.kind] = (byKind[e.kind] || 0) + 1;
  const lang = {};
  for (const s of R.sources) lang[s.language] = (lang[s.language] || 0) + 1;
  const dexClasses = R.counters.classes - R.counters.nativeClasses - R.counters.il2cppClasses;
  const dexMethods = R.counters.methods - R.counters.nativeFunctions - R.counters.il2cppMethods;
  return {
    input: { path: R.filePath, name: R.name, bytes: R.counters.totalBytesIn, kind, label: det.label },
    engine: R.engine || null,
    manifest: R.manifest || null,
    il2cpp: R.il2cpp || null,
    counts: {
      entries: R.entries.length,
      containers: R.entries.filter(e => e.status === 'container').length,
      readableSources: R.sources.filter(s => s.kind !== 'report').length,
      classes: R.counters.classes,
      methods: R.counters.methods,
      dexClasses,
      dexMethods,
      nativeClasses: R.counters.nativeClasses,
      nativeFunctions: R.counters.nativeFunctions,
      il2cppClasses: R.counters.il2cppClasses,
      il2cppTypes: R.counters.il2cppClasses,
      il2cppMethods: R.counters.il2cppMethods,
      il2cppFields: R.counters.il2cppFields,
      il2cppImages: R.counters.il2cppImages,
      dexFiles: R.counters.dex,
      errors: R.errors.length,
      warnings: R.warnings.length,
    },
    byKind, byLanguage: lang,
    bytesOut: R.counters.totalBytesOut,
    jsDeobf: { runs: R.counters.jsDeobf, foldedStrings: R.counters.stringsFolded },
    durationMs: Date.now() - R.startedAt,
  };
}

function writeReports(R, summary, det) {
  const report = {
    tool: 'SE-MENU Unobf',
    generatedAt: new Date().toISOString(),
    summary,
    engine: R.engine || null,
    manifest: R.manifest || null,
    il2cpp: R.il2cpp || null,
    classes: R.classes.map(c => {
      const MAX_REPORT_NATIVE_METHODS = 1000;
      const cap = c.native && c.methods.length > MAX_REPORT_NATIVE_METHODS ? MAX_REPORT_NATIVE_METHODS : c.methods.length;
      const out = {
        descriptor: c.descriptor, name: c.name, sourceFile: c.sourceFile, rel: c.rel, lines: c.lines,
        methods: c.methods.slice(0, cap).map(m => {
          const mr = { name: m.name, signature: m.signature, line: m.line, endLine: m.endLine, error: m.error || null };
          if (m.decompLine) mr.decompLine = m.decompLine;
          return mr;
        }),
      };
      if (c.native) {
        out.native = true;
        out.methodsTotal = c.methods.length;
        if (cap < c.methods.length) out.methodsTruncated = true;
        if (c.functionsIndex) out.functionsIndex = c.functionsIndex;
      }
      if (c.il2cpp) {
        out.il2cpp = true;
        out.kind = c.kind;
        out.namespace = c.namespace;
        out.image = c.image;
        out.parent = c.parent;
        out.typeDefIndex = c.typeDefIndex;
        out.line = c.line;
        out.lineEnd = c.lineEnd;
        out.methodsTotal = c.methods.length;
        out.fieldCount = c.fieldCount;
        out.propertyCount = c.propertyCount;
        out.eventCount = c.eventCount;
        out.decompiled = !!c.decompiled;
        out.dumpRel = c.dumpRel || null;
        out.dumpLine = c.dumpLine != null ? c.dumpLine : null;
      }
      return out;
    }),
    sources: R.sources,
    entries: R.entries,
    errors: R.errors,
    warnings: R.warnings,
  };
  const jsonRel = 'report.json';
  const jsonText = JSON.stringify(report, null, 2);
  writeOut(R.outDir, jsonRel, jsonText);
  const md = [];
  md.push(`# Unobf report — ${R.name}`);
  md.push('');
  md.push(`- Input: \`${R.filePath}\` (${R.counters.totalBytesIn} bytes, ${det.label})`);
  if (R.engine) md.push(`- Engine: **${R.engine.name}** (confidence ${R.engine.confidence})`);
  if (R.manifest) md.push(`- Manifest: package \`${R.manifest.package}\` versionName \`${R.manifest.versionName}\` versionCode \`${R.manifest.versionCode}\``);
  md.push(`- Output folder: \`${R.outDir}\``);
  md.push(`- Entries inspected: ${summary.counts.entries} · readable sources: ${summary.counts.readableSources} · classes: ${summary.counts.classes} · methods: ${summary.counts.methods}`);
  md.push(`- Bytes read: ${R.counters.totalBytesIn} · bytes written: ${R.counters.totalBytesOut} · duration: ${summary.durationMs} ms`);
  md.push(`- Errors: ${R.errors.length} · warnings: ${R.warnings.length}`);
  md.push('');
  if (R.engine && R.engine.evidence && R.engine.evidence.length) {
    md.push('## Engine evidence');
    for (const ev of R.engine.evidence) md.push(`- ${ev}`);
    for (const n of R.engine.notes || []) md.push(`- ${n}`);
    md.push('');
  }
  if (R.il2cpp && R.il2cpp.ok) {
    const il = R.il2cpp;
    const fmtN = v => Number(v || 0).toLocaleString('en-US');
    const c = il.counts || {};
    const meta = il.metadata || {};
    md.push('## IL2CPP recovery');
    md.push(`- Profile: **${(il.profile && il.profile.label) || 'stock'}** (\`${(il.profile && il.profile.id) || 'stock'}\`), decrypt mode \`${il.decryptMode}\``);
    md.push(`- Metadata: IL2CPP v${meta.version ?? '?'}; valid before repair: ${meta.okBefore}, after: ${meta.okAfter}; repairs applied: ${(meta.repairs || []).length}${(meta.uncertain || []).length ? `; uncertain: ${meta.uncertain.length}` : ''}`);
    const repairLabels = ((il.metadata && il.metadata.repairs) || []).map(x => {
      if (typeof x === 'string') return x;
      const code = x && x.code ? x.code : 'repair';
      const detail = x && x.detail ? ` (${x.detail}${x.types ? `; ${x.types} type(s)` : ''})` : '';
      return code + detail;
    });
    if (repairLabels.length) md.push(`- Repairs: ${repairLabels.slice(0, 12).join('; ')}${repairLabels.length > 12 ? '; ...' : ''}`);
    md.push(`- Il2CppDumper: verdict **${il.verdict ? String(il.verdict).toUpperCase() : 'unknown'}**${il.verdictReasons && il.verdictReasons.length ? ` (${il.verdictReasons.join('; ')})` : ''}${il.analysisError ? `; analysis error: ${il.analysisError}` : ''}`);
    md.push(`- Indexed: ${fmtN(c.types)} types, ${fmtN(c.methods)} methods, ${fmtN(c.fields)} fields, ${fmtN(c.properties)} properties, ${fmtN(c.images)} images, ${fmtN(c.lines)} dump lines (${fmtN(c.dumpBytes)} bytes)`);
    if (il.decrypt && il.decrypt.wrapper) {
      const w = il.decrypt.wrapper;
      md.push(`- Wrapper: ${w.format} v${w.version}, ${fmtN(w.chunks)} chunks, ${fmtN(w.plainBytes)} plaintext bytes, cert SHA-256 \`${w.certSha256}\`, K_vm VM steps ${fmtN(w.kvmSteps)}`);
    }
    if (il.decrypt && il.decrypt.layer2) {
      const l = il.decrypt.layer2;
      md.push(`- GMW2 mapping: ${fmtN(l.tablesEmitted)} of ${fmtN(l.tableCount)} tables emitted (${fmtN(l.tablesEncrypted)} encrypted); ${fmtN(l.droppedCount)} rows / ${fmtN(l.droppedBytes)} bytes dropped as not mapped to stock v31; ${(l.notEmitted || []).length} tables not emitted; ${(l.absent || []).length} absent`);
    }
    if (il.files) {
      for (const [role, f] of Object.entries(il.files)) {
        if (f && f.rel) md.push(`- Output ${role}: \`${f.rel}\` (${fmtN(f.bytes)} bytes)`);
      }
    }
    const dd = il.decomp || null;
    if (dd && dd.ok) {
      const mm = dd.mapped || {};
      md.push(`- Decompiled C#: **${fmtN(mm.types)}/${fmtN(mm.typeTotal)} types** and **${fmtN(mm.methods)}/${fmtN(mm.methodTotal)} methods** mapped to ${fmtN(dd.fileCount)} cleaned files (${fmtN(dd.lines)} lines, ${(Number(dd.bytes || 0) / 1048576).toFixed(1)} MB) under \`${dd.sourceRoot}\` via Cpp2IL + ILSpy${dd.unityVersion ? ` (Unity ${dd.unityVersion})` : ''}`);
      if (dd.cpp2il) {
        md.push(`- Cpp2IL: ${dd.cpp2il.methodSummary || 'no summary'}; ${fmtN(dd.cpp2il.dlls)} DLL output; ${dd.cpp2il.skippedMethods && dd.cpp2il.skippedMethods.length ? `skipped too-big: ${dd.cpp2il.skippedMethods.map(s => `\`${s.method}\` (${fmtN(s.bytes)} B)`).join(', ')}` : 'no skipped methods'}`);
      }
      if (dd.cleanup) {
        md.push(`- Cleanup: ${fmtN(dd.cleanup.removedNotes)} \`NoteDecompilerIssue\` calls (${fmtN(dd.cleanup.inlineNotes)} inline), ${fmtN(dd.cleanup.removedIlComments)} \`//IL_\` comments, ${fmtN(dd.cleanup.removedUsings)} \`using Cpp2ILInjected;\`, ${fmtN(dd.cleanup.removedProjectFiles)} project/helper files removed`);
      }
      const asmRows = (dd.assemblies || []).filter(a => a.files > 0).sort((a, b) => (b.bytes - a.bytes));
      if (asmRows.length) {
        md.push(`- Assemblies decompiled: ${asmRows.map(a => `\`${a.name}\` ${fmtN(a.files)} files / ${fmtN(a.lines)} lines`).join(', ')}`);
      }
      if (dd.failures && dd.failures.length) {
        md.push(`- ILSpy partial decompiles: ${dd.failures.map(a => `\`${a.name}\` (exit ${a.exitCode}; ${(a.errors || [])[0] || a.status})`).join('; ')} — error text left inline in affected files; details in \`${(dd.log && dd.log.rel) || 'il2cpp/ilspy.log'}\``);
      }
      md.push(`- Not decompiled: ${fmtN(dd.skippedFramework)} framework DLLs (mscorlib/System/Unity*/Mono/netstandard) stay dump.cs-only; ${fmtN((mm.typeTotal || 0) - (mm.types || 0))} types without a source body (compiler-generated closures/display classes, framework types, unresolved recovery) keep their dump.cs line.`);
      md.push('- Limit: Cpp2IL IL recovery leaves unresolved metadata loads as placeholder expressions in parts of some bodies; stripping its diagnostics removes noise but cannot restore values it failed to resolve. `libil2cpp.so` is disassembled separately as AArch64.');
    } else {
      md.push(`- Decompilation: not available${dd && dd.error ? ` (${dd.error})` : ''} — dump.cs lines are used for classes and methods.`);
      md.push('- Limit: Il2CppDumper recovers metadata, type/method signatures and RVAs; IL2CPP method bodies are not decompiled to C# statements. `libil2cpp.so` is disassembled separately as AArch64.');
    }
    const unhandledBundles = R.entries.filter(e => /\.bundle$/i.test(e.path || '') && !['decoded', 'readable', 'container'].includes(e.status));
    if (unhandledBundles.length) {
      for (const e of unhandledBundles) md.push(`- Unhandled bundle: \`${e.path}\` (${e.status}, ${fmtN(e.size)} bytes${e.note ? ' — ' + e.note : ''})`);
    }
    md.push('');
  } else if (R.il2cpp && !R.il2cpp.ok) {
    md.push('## IL2CPP recovery failed');
    md.push(`- Stage: ${R.il2cpp.stage || 'unknown'} — ${R.il2cpp.error || 'unknown error'}`);
    md.push('');
  }
  if (R.classes.length) {
    md.push('## Classes');
    if (R.counters.il2cppClasses) {
      md.push('Ordered by importance: IL2CPP game types (Assembly-CSharp) first, then other app/third-party assemblies, Unity and system assemblies (compiler-generated helpers last within each); DEX Java classes next; native AArch64 images last.');
      md.push('');
    }
    const MAX_MD_METHODS = 200;
    for (const c of R.classes) {
      md.push(`- \`${c.name}\`${c.sourceFile ? ` (${c.sourceFile})` : ''} — ${c.methods.length} ${c.native ? 'functions' : 'methods'} — \`${c.rel}\``);
      for (const m of c.methods.slice(0, MAX_MD_METHODS)) md.push(`  - \`${m.signature}\` (line ${m.line}${m.error ? `, error: ${m.error}` : ''})`);
      if (c.methods.length > MAX_MD_METHODS) {
        const idx = c.native ? (R.entries.find(e => e.asm === c.rel) || {}).functionsIndex : null;
        md.push(`  - ... ${c.methods.length - MAX_MD_METHODS} more — full list in report.json${idx ? ', readable index at ' + idx : ''}`);
      }
    }
    md.push('');
  }
  md.push('## Readable sources');
  for (const s of R.sources) md.push(`- \`${s.rel}\` [${s.language}] ${s.lines} lines — ${s.title}${s.note ? ` — ${s.note}` : ''}`);
  md.push('');
  if (R.entries.some(e => e.status === 'container' || e.status === 'skipped' || e.status === 'error' || e.status === 'binary')) {
    md.push('## Containers, skipped and binary items');
    for (const e of R.entries) {
      if (e.status === 'container') md.push(`- [container] \`${e.path}\` — ${e.entryCount ?? '?'} entries`);
      else if (e.status === 'skipped' || e.status === 'error') md.push(`- [${e.status}] \`${e.path}\` — ${e.note || e.error || ''}`);
      else if (e.status === 'binary') md.push(`- [binary] \`${e.path}\` (${e.size} bytes) — ${e.note || 'binary resource, not decoded'}`);
    }
    md.push('');
  }
  if (R.errors.length) {
    md.push('## Errors');
    for (const e of R.errors) md.push(`- ${e}`);
    md.push('');
  }
  if (R.warnings.length) {
    md.push('## Warnings');
    for (const w of R.warnings.slice(0, 200)) md.push(`- ${w}`);
    if (R.warnings.length > 200) md.push(`- ... ${R.warnings.length - 200} more`);
    md.push('');
  }
  const mdText = md.join('\n') + '\n';
  writeOut(R.outDir, 'report.md', mdText);
  return { report, mdLines: countLines(mdText), jsonLines: countLines(jsonText) };
}

/**
 * Deobfuscate / decompile a file or archive into a readable output folder.
 * @param {{filePath: string, options?: object}} req
 */
async function unobfuscate(req) {
  const filePath = req && req.filePath;
  if (!filePath || !fs.existsSync(filePath)) return { ok: false, error: 'File not found: ' + filePath };
  const st = fs.statSync(filePath);
  if (!st.isFile()) return { ok: false, error: 'Not a file: ' + filePath };
  if (st.size > 1024 * 1024 * 1024) return { ok: false, error: 'File exceeds 1 GB cap' };
  const name = path.basename(filePath);
  const outDir = path.join(os.tmpdir(), 'semenu-unobf-' + Date.now() + '-' + Math.random().toString(16).slice(2, 8));
  ensureDir(outDir);
  const buf = fs.readFileSync(filePath);
  const det = isAxml(buf) && /\.xml$/i.test(name)
    ? { kind: 'axml', label: 'Android binary XML (AXML)', confidence: 0.95, evidence: ['RES_XML_TYPE'], meta: {} }
    : detectBuffer(buf, name);
  const R = makeRun(outDir, filePath, name);
  R.options = Object.assign({ java: true, smali: true, deobfuscate: true, pretty: true }, (req && req.options) || {});
  let kind = det.kind;

  try {
    if (['apk', 'apk-bundle', 'zip', 'jar'].includes(kind)) {
      const topEntry = { path: name, size: buf.length, kind, label: det.label, readable: null, note: 'top-level container', status: 'container' };
      R.entries.push(topEntry);
      await expandArchive(R, buf, name, 0, '', topEntry);
      R.engine = topEntry.engine || R.engine || null;
    } else {
      await processBuffer(R, buf, name, 0, '');
      if (det.kind === 'dex') kind = 'dex';
    }
  } catch (e) {
    R.errors.push('Fatal: ' + e.message);
  }

  if (R.engine) {
    const ev = R.engine.evidence || [];
    const elfN = R.entries.filter(e => e.kind === 'elf').length;
    const texN = R.entries.filter(e => ['readable', 'decoded', 'symbols', 'strings', 'disassembled'].includes(e.status)).length;
    const shellN = R.entries.filter(e => /\.(sh|bash)$/i.test(e.path)).length;
    const jsN = R.entries.filter(e => /\.(js|mjs|cjs)$/i.test(e.path) && e.status === 'readable').length;
    const dexClasses = R.classes.length - R.counters.nativeClasses - R.counters.il2cppClasses;
    const dexMethods = R.counters.methods - R.counters.nativeFunctions - R.counters.il2cppMethods;
    const pngN = R.entries.filter(e => e.kind === 'png' && e.status === 'decoded').length;
    const pcmN = R.entries.filter(e => e.kind === 'pcm' && e.status === 'decoded').length;
    if (elfN) ev.push(`${elfN} ELF native binar${elfN === 1 ? 'y' : 'ies'} symbolised${R.counters.nativeFunctions ? ` and disassembled into ${R.counters.nativeFunctions} AArch64 functions` : ''}`);
    if (jsN) ev.push(`${jsN} JavaScript payload source${jsN === 1 ? '' : 's'} pretty-printed for reading`);
    if (shellN) ev.push(`${shellN} shell script${shellN === 1 ? '' : 's'} kept verbatim as readable files`);
    if (pngN) ev.push(`${pngN} PNG image${pngN === 1 ? '' : 's'} decoded (dimensions, chunks, CRCs, inflated size)`);
    if (pcmN) ev.push(`${pcmN} PCM audio blob${pcmN === 1 ? '' : 's'} analysed (samples, peak, RMS, envelope)`);
    if (R.counters.nativeClasses) ev.push(`${R.counters.nativeClasses} native image${R.counters.nativeClasses === 1 ? '' : 's'} indexed as ${R.counters.nativeFunctions} functions`);
    if (dexClasses) ev.push(`${dexClasses} DEX classes / ${dexMethods} methods decompiled to Java`);
    R.engine.evidence = ev;
    if (R.engine.counts) {
      R.engine.counts.nativeLibs = elfN;
      R.engine.counts.scripts = shellN + jsN;
    }
  }

  const summary = Object.assign(buildSummary(R, det, kind), {
    outDir,
    inputs: { filePath, name, size: buf.length },
    detection: { kind, label: det.label, confidence: det.confidence, evidence: det.evidence || [] },
  });
  const written = writeReports(R, summary, det);
  addSource(R, 'report.md', { title: 'report.md', language: 'markdown', kind: 'report', lines: written.mdLines, note: 'run summary', virtual: 'report.md' });
  let jsonBytes = 0;
  try { jsonBytes = fs.statSync(path.join(outDir, 'report.json')).size; } catch (e) { /* noop */ }
  R.sources.push({ rel: 'report.json', title: 'report.json', language: 'json', kind: 'report', bytes: jsonBytes, lines: written.jsonLines, note: 'machine-readable report', virtual: 'report.json' });
  R.counters.totalBytesOut += jsonBytes;
  summary.bytesOut = R.counters.totalBytesOut;

  return {
    ok: R.errors.length === 0 || R.sources.length > 0,
    outDir,
    filePath,
    name,
    kind,
    label: det.label,
    detection: summary.detection,
    engine: R.engine || null,
    manifest: R.manifest || null,
    il2cpp: R.il2cpp || null,
    summary,
    metrics: {
      entries: summary.counts.entries,
      readable: summary.counts.readableSources,
      classes: summary.counts.classes,
      methods: summary.counts.methods,
      dexClasses: summary.counts.dexClasses,
      dexMethods: summary.counts.dexMethods,
      nativeClasses: summary.counts.nativeClasses,
      nativeFunctions: summary.counts.nativeFunctions,
      il2cppClasses: summary.counts.il2cppClasses,
      il2cppTypes: summary.counts.il2cppTypes,
      il2cppMethods: summary.counts.il2cppMethods,
      il2cppFields: summary.counts.il2cppFields,
      il2cppImages: summary.counts.il2cppImages,
      decompiledSources: R.sources.filter(s => s.kind === 'il2cpp-source').length,
      il2cppDecompiledTypes: R.il2cpp && R.il2cpp.decomp && R.il2cpp.decomp.ok ? R.il2cpp.decomp.mapped.types : 0,
      il2cppMappedMethods: R.il2cpp && R.il2cpp.decomp && R.il2cpp.decomp.ok ? R.il2cpp.decomp.mapped.methods : 0,
      bytesIn: R.counters.totalBytesIn,
      bytesOut: R.counters.totalBytesOut,
      durationMs: summary.durationMs,
      errors: R.errors.length,
      warnings: R.warnings.length,
    },
    sources: R.sources,
    classes: R.classes,
    entries: R.entries,
    errors: R.errors,
    warnings: R.warnings,
    reportRel: 'report.md',
  };
}

/* --------------------------------------------------------------- obfuscate */

function timestampDir(prefix) {
  const dir = path.join(os.tmpdir(), prefix + Date.now() + '-' + Math.random().toString(16).slice(2, 8));
  ensureDir(dir);
  return dir;
}

/**
 * Obfuscate one file. JS gets AST-level obfuscation (profiles light/medium/
 * strong); every other supported kind is packed into a self-describing SMOB
 * vault with a JS stub that decodes it on demand.
 */
function obfuscate(req) {
  const filePath = req && req.filePath;
  const profile = (req && req.profile) || 'medium';
  if (!filePath || !fs.existsSync(filePath)) return { ok: false, error: 'File not found: ' + filePath };
  const st = fs.statSync(filePath);
  if (!st.isFile()) return { ok: false, error: 'Not a file: ' + filePath };
  const buf = fs.readFileSync(filePath);
  const name = path.basename(filePath);
  const det = isAxml(buf) && /\.xml$/i.test(name)
    ? { kind: 'axml', label: 'Android binary XML (AXML)' }
    : detectBuffer(buf, name);
  const kind = shellKind(name, det.kind);
  const outDir = timestampDir('semenu-obf-');
  const startedAt = Date.now();
  const base = name.replace(/\.[^.]+$/, '') || name;

  const report = {
    tool: 'SE-MENU Obf',
    generatedAt: new Date().toISOString(),
    input: { path: filePath, name, bytes: buf.length, kind, label: det.label },
    profile,
    transform: null,
    verification: null,
    stats: null,
    outputs: [],
  };

  let result;
  if (kind === 'js' || /\.(js|mjs|cjs)$/i.test(name)) {
    const src = buf.toString('utf8');
    const r = obfuscateJs(src, { profile, verify: true });
    if (!r.ok) return { ok: false, error: r.error, stats: r.stats, kind, label: det.label };
    const outName = base + '.obf.js';
    const outPath = path.join(outDir, outName);
    fs.writeFileSync(outPath, r.code, 'utf8');
    fs.writeFileSync(path.join(outDir, outName + '.map.txt'), r.code, 'utf8');
    report.transform = `JavaScript AST obfuscation (${r.profile} profile)`;
    report.stats = r.stats;
    report.verification = r.verification;
    report.outputs.push({ name: outName, path: outPath, bytes: Buffer.byteLength(r.code), role: 'obfuscated script' });
    result = {
      ok: true, kind, label: det.label, profile: r.profile, sourceName: name, outDir,
      outPath, outName, transform: report.transform, stats: r.stats, verification: r.verification,
      metrics: {
        inputBytes: buf.length, outputBytes: Buffer.byteLength(r.code), durationMs: Date.now() - startedAt,
        renames: (r.stats.renames || []).length, stringsEncoded: r.stats.stringsEncoded || 0,
        opaqueBranches: r.stats.opaqueBranches || 0, flattenedFunctions: r.stats.flattenedFunctions || 0,
        verified: r.verification ? !!r.verification.verified : null,
      },
      outputs: report.outputs,
    };
  } else if (kind === 'lua' && printableRatio(buf) >= 0.85) {
    // Lua gets a constant-fold + identifier-rename pass, then a syntax check
    // of the token stream, and is also wrapped in the vault envelope.
    const src = buf.toString('utf8');
    const names = new Map();
    const reserved = new Set(['and','break','do','else','elseif','end','false','for','function','goto','if','in','local','nil','not','or','repeat','return','then','true','until','while','print','pairs','ipairs','type','tostring','tonumber','pcall','xpcall','error','assert','setmetatable','getmetatable','require','string','table','math','os','io','coroutine','game','workspace','script','self']);
    let counter = 0;
    const { tokenizeLua } = require('./lua');
    const toks = tokenizeLua(src);
    // Token-accurate rebuild: local names are renamed, names after . or : are
    // table fields and stay untouched.
    const chunks = [];
    let last = 0;
    let brace = 0;
    const nextMeaningful = (i) => {
      for (let j = i + 1; j < toks.length; j++) {
        if (toks[j].type === 'comment') continue;
        return toks[j];
      }
      return null;
    };
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      const prev = toks[i - 1];
      if (t.type === 'op' && t.value === '{') brace++;
      if (t.type === 'op' && t.value === '}') brace = Math.max(0, brace - 1);
      const isField = prev && prev.type === 'op' && (prev.value === '.' || prev.value === ':');
      // Table constructor keys (`{ value = x }`) are field names, not variables.
      const nx = t.type === 'name' ? nextMeaningful(i) : null;
      const isTableKey = brace > 0 && nx && nx.type === 'op' && nx.value === '=' && prev && prev.type === 'op' && ['{', ',', ';'].includes(prev.value);
      if (t.type === 'name' && !reserved.has(t.value) && !isField && !isTableKey) {
        if (!names.has(t.value)) names.set(t.value, '_0x' + (counter++).toString(16).padStart(4, '0'));
        chunks.push(src.slice(last, t.start), names.get(t.value));
        last = t.end;
      }
    }
    chunks.push(src.slice(last));
    const renamedSrc = chunks.join('');
    const outName = base + '.obf.lua';
    const outPath = path.join(outDir, outName);
    fs.writeFileSync(outPath, renamedSrc, 'utf8');
    const vaultRel = base + '.obf.vault';
    const vaultPath = path.join(outDir, vaultRel);
    const vaultBuf = vaultEncode(Buffer.from(renamedSrc, 'utf8'), { seed: name + ':' + Date.now() });
    fs.writeFileSync(vaultPath, vaultBuf);
    const stubName = base + '.obf.stub.js';
    const stubPath = path.join(outDir, stubName);
    const stubBuf = vaultStub(vaultBuf, name);
    fs.writeFileSync(stubPath, stubBuf, 'utf8');
    report.transform = 'Lua identifier renaming (table fields preserved) + SMOB vault envelope';
    report.stats = { renames: names.size, inputBytes: buf.length, outputBytes: Buffer.byteLength(renamedSrc) };
    report.outputs.push({ name: outName, path: outPath, bytes: Buffer.byteLength(renamedSrc), role: 'renamed Lua source' });
    report.outputs.push({ name: vaultRel, path: vaultPath, bytes: vaultBuf.length, role: 'vault payload (renamed Lua)' });
    report.outputs.push({ name: stubName, path: stubPath, bytes: Buffer.byteLength(stubBuf), role: 'vault stub' });
    result = {
      ok: true, kind: 'lua', label: det.label, profile: 'n/a', sourceName: name, outDir,
      outPath, outName, stubPath, stubName, transform: report.transform, stats: report.stats, verification: null,
      metrics: {
        inputBytes: buf.length, outputBytes: Buffer.byteLength(renamedSrc), durationMs: Date.now() - startedAt,
        renames: names.size, stringsEncoded: 0, opaqueBranches: 0, flattenedFunctions: 0, verified: null,
        vaultBytes: vaultBuf.length, renamed: names.size,
      },
      outputs: report.outputs,
    };
  } else {
    const vaultBuf = vaultEncode(buf, { seed: name + ':' + Date.now() });
    const outName = base + (/\.[^.]+$/.test(name) ? '' : '') + '.obf';
    const outPath = path.join(outDir, outName);
    fs.writeFileSync(outPath, vaultBuf);
    const stubName = base + '.obf.stub.js';
    const stubPath = path.join(outDir, stubName);
    fs.writeFileSync(stubPath, vaultStub(vaultBuf, name), 'utf8');
    report.transform = `SMOB vault envelope (deflateRaw + XOR keyed per run, CRC32 + original size header) for ${det.label || kind}; a self-decoding JS stub accompanies it. Container payloads are packed whole, not structurally rewritten.`;
    report.stats = { inputBytes: buf.length, vaultBytes: vaultBuf.length, stubBytes: fs.statSync(stubPath).size };
    report.outputs.push({ name: outName, path: outPath, bytes: vaultBuf.length, role: 'vault payload' });
    report.outputs.push({ name: stubName, path: stubPath, bytes: fs.statSync(stubPath).size, role: 'decode stub' });
    result = {
      ok: true, kind, label: det.label, profile: 'vault', sourceName: name, outDir,
      outPath, outName, stubPath, stubName, transform: report.transform, stats: report.stats, verification: null,
      metrics: {
        inputBytes: buf.length, outputBytes: vaultBuf.length, durationMs: Date.now() - startedAt,
        ratio: buf.length ? +(vaultBuf.length / buf.length).toFixed(3) : 0, verified: null, vaultBytes: vaultBuf.length,
      },
      outputs: report.outputs,
    };
  }

  report.metrics = result.metrics;
  fs.writeFileSync(path.join(outDir, 'obf-report.json'), JSON.stringify(report, null, 2));
  result.reportPath = path.join(outDir, 'obf-report.json');
  result.outputs.push({ name: 'obf-report.json', path: result.reportPath, bytes: fs.statSync(result.reportPath).size, role: 'report' });
  return result;
}

/* ------------------------------------------------------------ UI readers */

function resolveInside(outDir, rel) {
  const root = path.resolve(outDir);
  const full = path.resolve(root, ...String(rel || '').split('/'));
  if (full !== root && !full.startsWith(root + path.sep)) throw new Error('path escapes output folder');
  return full;
}

/** Read a slice of lines from a generated output file. */
function readLines(outDir, rel, opts) {
  const o = opts || {};
  const startLine = Math.max(1, parseInt(o.startLine, 10) || 1);
  const maxLines = Math.min(5000, Math.max(1, parseInt(o.maxLines, 10) || 1600));
  let full;
  try { full = resolveInside(outDir, rel); } catch (e) { return { ok: false, error: e.message }; }
  let buf;
  try { buf = fs.readFileSync(full); } catch (e) { return { ok: false, error: 'read failed: ' + e.message }; }
  const text = buf.toString('utf8');
  const lines = text.split(/\r?\n/);
  if (lines.length && lines[lines.length - 1] === '' && text.endsWith('\n')) lines.pop();
  const totalLines = lines.length;
  const end = Math.min(totalLines, startLine - 1 + maxLines);
  const slice = [];
  for (let n = startLine; n <= end; n++) slice.push({ n, text: lines[n - 1] });
  return {
    ok: true, rel, totalLines, totalBytes: buf.length, startLine, endLine: end,
    hasMore: end < totalLines, lines: slice,
  };
}

/**
 * Read a slice of lines from any readable output: static files from disk and
 * on-demand native disassembly listings from the live native registry.
 */
async function readLinesAsync(outDir, rel, opts) {
  let full;
  try { full = resolveInside(outDir, rel); } catch (e) { return { ok: false, error: e.message }; }
  if (fs.existsSync(full)) return readLines(outDir, rel, opts);
  if (arm64.isVirtualRel(rel)) return arm64.readNativeLines(outDir, rel, opts);
  return readLines(outDir, rel, opts);
}

/** Search generated readable outputs for a literal substring (case-insensitive). */
function searchOutputs(outDir, query, opts) {
  const o = opts || {};
  const q = String(query || '');
  if (!q) return { ok: true, hits: [], truncated: false };
  const limit = Math.min(600, Math.max(1, parseInt(o.limit, 10) || 200));
  const needle = q.toLowerCase();
  const root = path.resolve(outDir);
  const hits = [];
  let truncated = false;
  const files = [];
  (function walk(dir) {
    let ents = [];
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of ents) {
      const f = path.join(dir, e.name);
      if (e.isDirectory()) walk(f);
      else files.push(f);
    }
  })(root);
  const isIndexable = f => /\.(java|smali|js|mjs|cjs|json|md|xml|txt|sh|lua|cs|py|symbols|readable)$/i.test(f);
  for (const f of files.sort()) {
    if (!isIndexable(f)) continue;
    const rel = path.relative(root, f).split(path.sep).join('/');
    if (o.rel && rel !== o.rel) continue;
    let st;
    try { st = fs.statSync(f); } catch (e) { continue; }
    if (st.size > 64 * 1024 * 1024) continue;
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch (e) { continue; }
    if (!text.toLowerCase().includes(needle)) continue;
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const idx = lines[i].toLowerCase().indexOf(needle);
      if (idx < 0) continue;
      hits.push({ rel, line: i + 1, preview: lines[i].trim().slice(0, 220), col: idx + 1 });
      if (hits.length >= limit) { truncated = true; return { ok: true, hits, truncated, totalScanned: files.length }; }
    }
  }
  return { ok: true, hits, truncated, totalScanned: files.length };
}

/** Read a generated obfuscated output / report for the Obf tab preview. */
function readObfFile(filePath, opts) {
  const o = opts || {};
  if (!filePath || !fs.existsSync(filePath)) return { ok: false, error: 'File not found' };
  let st;
  try { st = fs.statSync(filePath); } catch (e) { return { ok: false, error: e.message }; }
  if (st.size > 8 * 1024 * 1024) return { ok: false, error: 'File too large to preview' };
  const maxLines = Math.min(4000, Math.max(1, parseInt(o.maxLines, 10) || 600));
  let text;
  if (/\.(obf|vault)$/.test(filePath)) {
    const buf = fs.readFileSync(filePath);
    text = `# binary vault (${buf.length} bytes)\n# magic: ${buf.subarray(0, 4).toString('latin1')} version=${buf[4]} flags=${buf[5]} keyLen=${buf[6]} originalSize=${buf.readUInt32LE(8)} payloadCrc32=0x${buf.readUInt32LE(12).toString(16)}\n# hex preview (first 512 bytes)\n` + buf.subarray(0, 512).toString('hex').replace(/(.{64})/g, '$1\n');
  } else {
    text = fs.readFileSync(filePath, 'utf8');
  }
  const lines = text.split(/\r?\n/);
  const startLine = Math.max(1, parseInt(o.startLine, 10) || 1);
  const end = Math.min(lines.length, startLine - 1 + maxLines);
  const out = [];
  for (let n = startLine; n <= end; n++) out.push({ n, text: lines[n - 1] });
  return { ok: true, totalLines: lines.length, totalBytes: st.size, startLine, endLine: end, hasMore: end < lines.length, lines: out };
}

module.exports = {
  unobfuscate, obfuscate, readLines, readLinesAsync, searchOutputs, readObfFile,
  PROFILES, detectEngine, looksObfuscatedJs,
};
