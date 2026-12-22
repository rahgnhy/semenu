/* ============================================================================
   obf/detect.js - what is this file?

   Format detection reads magic, container entries and a bounded text sample
   and returns a verdict with the evidence that produced it. Extensions are
   hints, never proof: a game often ships JavaScript as .bytes or Lua as .txt.
   ========================================================================== */
'use strict';

const path = require('path');
const { openZip, isZip } = require('./zip');

const ELF_MACHINES = {
  2: 'sparc', 3: 'x86', 8: 'mips', 20: 'ppc', 21: 'ppc64', 40: 'arm', 42: 'superh',
  50: 'ia64', 62: 'x86_64', 183: 'aarch64', 243: 'riscv', 258: 'loongarch',
};

const LABELS = {
  apk: 'Android package (APK)',
  'apk-bundle': 'APK bundle (APKS/XAPK)',
  jar: 'Java archive (JAR)',
  zip: 'ZIP archive',
  dex: 'Dalvik executable (DEX)',
  elf: 'ELF native library',
  dotnet: '.NET assembly',
  pe: 'Windows PE executable',
  js: 'JavaScript source',
  'lua-bytecode': 'Lua bytecode',
  lua: 'Lua source',
  python: 'Python source',
  pyc: 'Python bytecode',
  'il2cpp-dump': 'IL2CPP dump.cs listing',
  json: 'JSON document',
  markup: 'Markup / HTML',
  text: 'Plain text',
  binary: 'Binary blob',
  vault: 'SE-MENU vault (.obf)',
  image: 'Image',
  png: 'PNG image',
  pcm: 'Raw PCM audio',
};

function extOf(name) {
  return path.extname(String(name || '')).toLowerCase();
}

function textSample(buf, max = 64 * 1024) {
  const s = buf.subarray(0, Math.min(buf.length, max)).toString('utf8');
  return s;
}

function printableRatio(buf) {
  if (!buf.length) return 1;
  const n = Math.min(buf.length, 4096);
  let ok = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 0xc2) ok++;
  }
  return ok / n;
}

function looksUtf16(buf) {
  if (buf.length < 16) return false;
  const n = Math.min(buf.length, 2048);
  let zerosOdd = 0, zerosEven = 0;
  for (let i = 0; i < n - 1; i += 2) {
    if (buf[i] === 0) zerosEven++;
    if (buf[i + 1] === 0) zerosOdd++;
  }
  const half = n / 4;
  return zerosOdd > half || zerosEven > half;
}

/* --------------------------------------------------------------- ELF / PE */

function parseElfHeader(buf) {
  if (buf.length < 52 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;
  const bits = buf[4] === 2 ? 64 : buf[4] === 1 ? 32 : 0;
  const little = buf[5] === 1;
  const r16 = o => little ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  const r32 = o => little ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const type = r16(16);
  const machine = r16(18);
  return {
    bits,
    little,
    type: ({ 1: 'rel', 2: 'exec', 3: 'dyn', 4: 'core' })[type] || String(type),
    machine,
    arch: ELF_MACHINES[machine] || `machine-${machine}`,
    entry: bits === 64 && buf.length >= 32 ? (little ? buf.readUInt32LE(24) : buf.readUInt32BE(24)) : r32(24),
    elfClass: bits === 64 ? 'ELF64' : 'ELF32',
  };
}

function peCliDirectory(buf) {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const pe = buf.readUInt32LE(0x3c);
  if (pe + 24 > buf.length || buf.readUInt32LE(pe) !== 0x00004550) return null;
  const machine = buf.readUInt16LE(pe + 4);
  const sections = buf.readUInt16LE(pe + 6);
  const optSize = buf.readUInt16LE(pe + 20);
  const opt = pe + 24;
  if (opt + 2 > buf.length) return { machine, sections, cli: false };
  const magic = buf.readUInt16LE(opt);
  const pe32plus = magic === 0x20b;
  const dirOff = opt + (pe32plus ? 112 : 96);
  const dirs = dirOff + 4 <= buf.length ? buf.readUInt32LE(dirOff - 4) : 0;
  let cli = false;
  if (dirs > 14 && dirOff + 15 * 8 <= buf.length) {
    const cliRva = buf.readUInt32LE(dirOff + 14 * 8);
    const cliSize = buf.readUInt32LE(dirOff + 14 * 8 + 4);
    cli = cliRva !== 0 && cliSize !== 0;
  }
  return { machine, sections, pe32plus, cli };
}

/* -------------------------------------------------------------------- text */

function textHeuristics(sample, ext) {
  const s = sample;
  const scores = { js: 0, lua: 0, python: 0, json: 0, html: 0 };
  const evidence = [];

  const jsPatterns = [
    [/\bfunction\s+[\w$]*\s*\(/g, 2], [/=>\s*[{(\w"'`\[]/g, 2], [/\b(const|let|var)\s+[\w$]+\s*=/g, 1],
    [/\bconsole\.(log|error|warn)\s*\(/g, 2], [/\bmodule\.exports\b/g, 2], [/\brequire\s*\(\s*['"]/g, 2],
    [/\bdocument\.\w+/g, 1], [/\bwindow\.\w+/g, 1], [/\.prototype\.\w+/g, 2], [/^#!.*\bnode\b/m, 3],
  ];
  let jsHits = 0;
  for (const [re, w] of jsPatterns) jsHits += Math.min(4, (s.match(re) || []).length) * w;
  scores.js = jsHits;

  const luaPatterns = [
    [/\blocal\s+[\w_]+\s*=/g, 2], [/\bfunction\s+[\w_.:]*\s*\(/g, 2], [/\bif\b[^\n]*\bthen\b/g, 2],
    [/\belseif\b/g, 2], [/\bend\b/g, 0.5], [/\buntil\b/g, 2], [/\bthen\b(?!\s*\d)/g, 1], [/--\[\[/g, 2],
    [/:WaitForChild\s*\(/g, 3], [/:Connect\s*\(/g, 2], [/\bself\.\w+/g, 1], [/~=|\bnot\b/g, 1],
  ];
  let luaHits = 0;
  for (const [re, w] of luaPatterns) luaHits += Math.min(4, (s.match(re) || []).length) * w;
  scores.lua = luaHits;

  const pyPatterns = [
    [/^\s*def\s+[\w]+\s*\([^)]*\)\s*:/gm, 3], [/^\s*(import|from)\s+[\w.]+\b/gm, 2], [/^\s*class\s+\w+(\([^)]*\))?\s*:/gm, 3],
    [/^\s*(elif|else)\b.*:\s*$/gm, 2], [/^\s*if\s+__name__\s*==\s*['"]__main__['"]\s*:/gm, 3], [/\bself\.\w+/g, 1],
    [/\bprint\s*\(/g, 0.5], [/^\s*#.*$/gm, 0.2],
  ];
  let pyHits = 0;
  for (const [re, w] of pyPatterns) pyHits += Math.min(4, (s.match(re) || []).length) * w;
  scores.python = pyHits;

  const trimmed = s.trim();
  if (/^[\[{]/.test(trimmed)) {
    scores.json = 2;
    try { JSON.parse(trimmed); scores.json = 20; } catch (e) {
      // truncated or invalid JSON: score on shape only
      if (/"[^"]+"\s*:/.test(trimmed)) scores.json = 4;
    }
  }
  if (/^\s*(<!doctype html|<html\b)/i.test(s) || /<\/(div|body|html|script)>/i.test(s)) scores.html = 6;

  // Extension nudges (a hint, weak enough for content to override).
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.jsx') scores.js += 6;
  if (ext === '.lua' || ext === '.luau') scores.lua += 6;
  if (ext === '.py') scores.python += 6;
  if (ext === '.json') scores.json += 6;
  if (ext === '.html' || ext === '.htm' || ext === '.xml' || ext === '.svg') scores.html += 6;

  const ranked = Object.entries(scores).sort((a, b) => b[1] - a[1]);
  const [top, topScore] = ranked[0];
  const second = ranked[1][1];
  return { top, topScore, second, scores };
}

function detectIl2cppDump(sample) {
  const hasNs = /\/\/\s*Namespace:/m.test(sample);
  const hasRva = /\bRVA:\s*0x[0-9A-Fa-f]+/.test(sample);
  const hasClass = /\b(public|internal|private)\s+(sealed\s+|abstract\s+)?(class|struct|enum|interface)\b/.test(sample);
  if (hasNs && hasClass) return { ok: true, hasRva };
  // Unity's Mono dump scripts do not carry Namespace comments.
  if (/\/\/ Namespace:/.test(sample) && /: MonoBehaviour|: System\./.test(sample)) return { ok: true, hasRva };
  return { ok: false };
}

function detectZipKind(buf, name) {
  let z;
  try { z = openZip(buf, name || 'zip'); } catch (e) {
    return { kind: 'binary', label: LABELS.binary, confidence: 0.5, evidence: [`ZIP signature but archive unreadable: ${e.message}`], meta: {} };
  }
  const names = z.names();
  const hasManifest = names.some(n => /(^|\/)AndroidManifest\.xml$/.test(n));
  const dexes = names.filter(n => /(^|\/)classes\d*\.dex$/.test(n));
  const apks = names.filter(n => /\.apk$/i.test(n));
  const classes = names.filter(n => /\.class$/.test(n));
  const libs = names.filter(n => /(^|\/)lib\/[^/]+\/lib.+\.so$/.test(n));
  const meta = { entryCount: names.length };

  if (hasManifest || dexes.length) {
    meta.dexCount = dexes.length;
    meta.abis = [...new Set(names.map(n => (/^lib\/([^/]+)\//.exec(n) || [])[1]).filter(Boolean))];
    meta.hasIl2Cpp = names.some(n => /(^|\/)libil2cpp\.so$/.test(n));
    meta.hasGlobalMetadata = names.some(n => /(^|\/)global-metadata\.dat$/.test(n));
    meta.hasManaged = names.some(n => /(^|\/)assets\/bin\/Data\/Managed\/[^/]+\.dll$/.test(n));
    const ev = [];
    if (hasManifest) ev.push('AndroidManifest.xml');
    if (dexes.length) ev.push(`${dexes.length} dex (${dexes.slice(0, 3).join(', ')})`);
    if (meta.abis.length) ev.push(`ABIs: ${meta.abis.join(', ')}`);
    if (meta.hasIl2Cpp) ev.push('libil2cpp.so');
    if (meta.hasGlobalMetadata) ev.push('global-metadata.dat');
    return { kind: 'apk', label: LABELS.apk, confidence: 1, evidence: ev, meta };
  }
  if (apks.length) {
    meta.bundleApks = apks;
    return { kind: 'apk-bundle', label: LABELS['apk-bundle'], confidence: 0.95, evidence: [`${apks.length} nested APK(s)`], meta };
  }
  if (classes.length || names.some(n => n === 'META-INF/MANIFEST.MF')) {
    return { kind: 'jar', label: LABELS.jar, confidence: 0.9, evidence: [`${classes.length} .class entries`], meta };
  }
  return { kind: 'zip', label: LABELS.zip, confidence: 0.9, evidence: [`${names.length} entries`], meta: { ...meta, sample: names.slice(0, 20) } };
}

/**
 * Identify a file from its bytes (and optionally its name).
 * @param {Buffer} buf
 * @param {string} [name]
 */
function detectBuffer(buf, name) {
  if (!Buffer.isBuffer(buf)) throw new Error('detectBuffer expects a Buffer');
  const ext = extOf(name);
  const head = buf.subarray(0, 512);

  // Magic-prefixed formats first.
  if (head.length >= 4 && head.toString('latin1', 0, 4) === 'SMOB') {
    return { kind: 'vault', label: LABELS.vault, confidence: 1, evidence: ['SMOB magic'], meta: {} };
  }
  if (head.length >= 8 && head.toString('latin1', 0, 4) === 'dex\n' && head[7] === 0) {
    const ver = head.toString('latin1', 4, 7);
    return { kind: 'dex', label: `${LABELS.dex} ${ver}`, confidence: 1, evidence: [`magic dex\\n${ver}`], meta: { version: ver } };
  }
  if (head.length >= 8 && /^dex\n0\d\d\0/.test(head.toString('latin1', 0, 8))) {
    const ver = head.toString('latin1', 4, 7);
    return { kind: 'dex', label: `${LABELS.dex} ${ver}`, confidence: 1, evidence: [`magic dex\\n${ver}`], meta: { version: ver } };
  }
  const elf = parseElfHeader(buf);
  if (elf) {
    return { kind: 'elf', label: `${LABELS.elf} · ${elf.arch} ${elf.bits}-bit`, confidence: 1, evidence: [`ELF${elf.bits} ${elf.type} ${elf.arch}`], meta: elf };
  }
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const pe = peCliDirectory(buf);
    if (pe) {
      if (pe.cli) {
        return { kind: 'dotnet', label: LABELS.dotnet, confidence: 0.98, evidence: ['PE header + CLI data directory', `machine 0x${pe.machine.toString(16)}`], meta: pe };
      }
      return { kind: 'pe', label: LABELS.pe, confidence: 0.95, evidence: [`PE machine 0x${pe.machine.toString(16)}`, `${pe.sections} sections`], meta: pe };
    }
    return { kind: 'binary', label: 'DOS/MZ blob', confidence: 0.6, evidence: ['MZ signature without PE header'], meta: {} };
  }
  if (head.length >= 4 && head[0] === 0x1b && head.toString('latin1', 1, 4) === 'Lua') {
    return { kind: 'lua-bytecode', label: LABELS['lua-bytecode'], confidence: 1, evidence: [`\\x1bLua version byte 0x${(head[4] || 0).toString(16)}`], meta: { version: head[4] } };
  }
  if (head.length >= 8 && head[0] === 0x89 && head.toString('latin1', 1, 4) === 'PNG') {
    return { kind: 'png', label: LABELS.png, confidence: 1, evidence: ['PNG signature'], meta: {} };
  }
  if (ext === '.pcm') {
    return { kind: 'pcm', label: LABELS.pcm, confidence: 0.7, evidence: ['headerless .pcm extension'], meta: {} };
  }
  if (head.length >= 3 && head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) {
    return { kind: 'image', label: 'JPEG image', confidence: 1, evidence: ['JPEG SOI'], meta: {} };
  }
  if (isZip(buf)) {
    return detectZipKind(buf, name);
  }
  if (buf.length >= 4 && (buf.readUInt32BE(0) === 0x504b0506 || buf.readUInt32BE(0) === 0x504b0708)) {
    return { kind: 'zip', label: 'ZIP (empty or spanned)', confidence: 0.7, evidence: ['ZIP byte signature'], meta: {} };
  }

  // Not a container or executable. Decide if it is text and score languages.
  const ratio = printableRatio(buf);
  const utf16 = looksUtf16(buf);
  if (ratio >= 0.88 && !utf16) {
    const sample = textSample(buf);
    if (detectIl2cppDump(sample).ok) {
      return { kind: 'il2cpp-dump', label: LABELS['il2cpp-dump'], confidence: 0.95, evidence: ['// Namespace: comments + class declarations'], meta: {} };
    }
    // Shell scripts: `if ...; then` and `function` match Lua heuristics, so
    // catch them by shebang / extension before language scoring runs.
    if (/^#!\s*(?:\/usr\/bin\/env\s+)?(?:\/bin\/|\/system\/bin\/)?(?:ba|z|k|da)?sh\b/.test(sample) || ['.sh', '.bash', '.zsh'].includes(ext)) {
      return { kind: 'text', label: 'Shell script', confidence: 0.9, evidence: ['shell shebang or extension'], meta: {} };
    }
    const h = textHeuristics(sample, ext);
    const need = 3;
    if (h.top === 'json' && h.topScore >= 4) {
      return { kind: 'json', label: LABELS.json, confidence: h.topScore >= 20 ? 0.98 : 0.7, evidence: ['JSON shape' + (h.topScore >= 20 ? ' (parses)' : ' (does not fully parse)')], meta: {} };
    }
    if (h.top === 'js' && h.topScore >= need && h.topScore > h.second) {
      return { kind: 'js', label: LABELS.js, confidence: Math.min(0.97, 0.55 + h.topScore / 40), evidence: [`js signals score ${h.topScore.toFixed(1)}`], meta: { scores: h.scores } };
    }
    if (h.top === 'lua' && h.topScore >= need && h.topScore > h.second) {
      return { kind: 'lua', label: LABELS.lua, confidence: Math.min(0.95, 0.5 + h.topScore / 40), evidence: [`lua signals score ${h.topScore.toFixed(1)}`], meta: { scores: h.scores } };
    }
    if (h.top === 'python' && h.topScore >= need && h.topScore > h.second) {
      return { kind: 'python', label: LABELS.python, confidence: Math.min(0.95, 0.5 + h.topScore / 40), evidence: [`python signals score ${h.topScore.toFixed(1)}`], meta: { scores: h.scores } };
    }
    if (h.top === 'html' && h.topScore >= need) {
      return { kind: 'markup', label: LABELS.markup, confidence: 0.8, evidence: ['HTML/XML tags'], meta: {} };
    }
    if (ext === '.pyc' || (buf.length > 4 && buf[2] === 0x0d && buf[3] === 0x0a)) {
      return { kind: 'pyc', label: LABELS.pyc, confidence: 0.8, evidence: ['pyc header marker 0d0a'], meta: { magic: buf.subarray(0, 4).toString('hex') } };
    }
    return { kind: 'text', label: LABELS.text, confidence: 0.7, evidence: [`${(ratio * 100).toFixed(1)}% printable`], meta: {} };
  }
  if (utf16) {
    return { kind: 'text', label: 'UTF-16 text', confidence: 0.6, evidence: ['alternating zero bytes'], meta: { utf16: true } };
  }
  return { kind: 'binary', label: LABELS.binary, confidence: 0.7, evidence: [`${(ratio * 100).toFixed(1)}% printable, no known magic`], meta: { entropy: null } };
}

module.exports = { detectBuffer, parseElfHeader, LABELS, printableRatio };
