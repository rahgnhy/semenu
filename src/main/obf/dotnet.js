/* ============================================================================
   obf/dotnet.js - .NET (PE/CLI) metadata reader.

   Reads the CLI header, the BSJB metadata root, heaps (#~, #Strings, #US,
   #Blob, #GUID) and the core tables (Module, TypeRef, TypeDef, Field,
   MethodDef, Param, MemberRef, CustomAttribute, Assembly). Row sizes are
   computed from heap flags and coded-index widths, so trimmed/mixed builds
   parse correctly. Obfuscator fingerprints and a sanitized rename plan are
   produced from the real names - nothing is guessed.
   ========================================================================== */
'use strict';

const crypto = require('crypto');

const TABLE = {
  Module: 0x00, TypeRef: 0x01, TypeDef: 0x02, FieldPtr: 0x03, Field: 0x04, MethodPtr: 0x05,
  MethodDef: 0x06, ParamPtr: 0x07, Param: 0x08, InterfaceImpl: 0x09, MemberRef: 0x0a,
  Constant: 0x0b, CustomAttribute: 0x0c, FieldMarshal: 0x0d, DeclSecurity: 0x0e,
  ClassLayout: 0x0f, FieldLayout: 0x10, StandAloneSig: 0x11, EventMap: 0x12, EventPtr: 0x13,
  Event: 0x14, PropertyMap: 0x15, PropertyPtr: 0x16, Property: 0x17, MethodSemantics: 0x18,
  MethodImpl: 0x19, ModuleRef: 0x1a, TypeSpec: 0x1b, ImplMap: 0x1c, FieldRVA: 0x1d,
  EncLog: 0x1e, EncMap: 0x1f, Assembly: 0x20, AssemblyProcessor: 0x21, AssemblyOS: 0x22,
  AssemblyRef: 0x23, AssemblyRefProcessor: 0x24, AssemblyRefOS: 0x25, File: 0x26,
  ExportedType: 0x27, ManifestResource: 0x28, NestedClass: 0x29, GenericParam: 0x2a,
  MethodSpec: 0x2b, GenericParamConstraint: 0x2c,
};
const TABLE_NAMES = Object.fromEntries(Object.entries(TABLE).map(([k, v]) => [v, k]));

// Column kinds: 'u8','u16','u32', 'str','guid','blob', or [tableIndex, ...] coded index
const SCHEMA = {
  Module: [['u16', 'Generation'], ['str', 'Name'], ['guid', 'Mvid'], ['guid', 'EncId'], ['guid', 'EncBaseId']],
  TypeRef: [['coded:ResolutionScope', 'ResolutionScope'], ['str', 'Name'], ['str', 'Namespace']],
  TypeDef: [['u32', 'Flags'], ['str', 'Name'], ['str', 'Namespace'], ['coded:TypeDefOrRef', 'Extends'], ['idx:Field', 'FieldList'], ['idx:MethodDef', 'MethodList']],
  Field: [['u16', 'Flags'], ['str', 'Name'], ['blob', 'Signature']],
  MethodDef: [['u32', 'RVA'], ['u16', 'ImplFlags'], ['u16', 'Flags'], ['str', 'Name'], ['blob', 'Signature'], ['idx:Param', 'ParamList']],
  Param: [['u16', 'Flags'], ['u16', 'Sequence'], ['str', 'Name']],
  InterfaceImpl: [['idx:TypeDef', 'Class'], ['coded:TypeDefOrRef', 'Interface']],
  MemberRef: [['coded:MemberRefParent', 'Class'], ['str', 'Name'], ['blob', 'Signature']],
  Constant: [['u16', 'Type'], ['coded:HasConstant', 'Parent'], ['blob', 'Value']],
  CustomAttribute: [['coded:HasCustomAttribute', 'Parent'], ['coded:CustomAttributeType', 'Type'], ['blob', 'Value']],
  ClassLayout: [['u16', 'PackingSize'], ['u32', 'ClassSize'], ['idx:TypeDef', 'Parent']],
  FieldLayout: [['u32', 'Offset'], ['idx:Field', 'Field']],
  StandAloneSig: [['blob', 'Signature']],
  EventMap: [['idx:TypeDef', 'Parent'], ['idx:Event', 'EventList']],
  Event: [['u16', 'EventFlags'], ['str', 'Name'], ['coded:TypeDefOrRef', 'EventType']],
  PropertyMap: [['idx:TypeDef', 'Parent'], ['idx:Property', 'PropertyList']],
  Property: [['u16', 'Flags'], ['str', 'Name'], ['blob', 'Type']],
  MethodSemantics: [['u16', 'Semantics'], ['idx:MethodDef', 'Method'], ['coded:HasSemantics', 'Association']],
  MethodImpl: [['idx:TypeDef', 'Class'], ['coded:MethodDefOrRef', 'MethodBody'], ['coded:MethodDefOrRef', 'MethodDeclaration']],
  ModuleRef: [['str', 'Name']],
  TypeSpec: [['blob', 'Signature']],
  ImplMap: [['u16', 'MappingFlags'], ['coded:MemberForwarded', 'MemberForwarded'], ['str', 'ImportName'], ['idx:ModuleRef', 'ImportScope']],
  FieldRVA: [['u32', 'RVA'], ['idx:Field', 'Field']],
  Assembly: [['u32', 'HashAlgId'], ['u16', 'Major'], ['u16', 'Minor'], ['u16', 'Build'], ['u16', 'Revision'], ['u32', 'Flags'], ['blob', 'PublicKey'], ['str', 'Name'], ['str', 'Culture']],
  AssemblyRef: [['u16', 'Major'], ['u16', 'Minor'], ['u16', 'Build'], ['u16', 'Revision'], ['u32', 'Flags'], ['blob', 'PublicKeyOrToken'], ['str', 'Name'], ['str', 'Culture'], ['blob', 'HashValue']],
  File: [['u32', 'Flags'], ['str', 'Name'], ['blob', 'HashValue']],
  ExportedType: [['u32', 'Flags'], ['u32', 'TypeDefId'], ['str', 'Name'], ['str', 'Namespace'], ['coded:Implementation', 'Implementation']],
  ManifestResource: [['u32', 'Offset'], ['u32', 'Flags'], ['str', 'Name'], ['coded:Implementation', 'Implementation']],
  NestedClass: [['idx:TypeDef', 'NestedClass'], ['idx:TypeDef', 'EnclosingClass']],
  GenericParam: [['u16', 'Number'], ['u16', 'Flags'], ['coded:TypeOrMethodDef', 'Owner'], ['str', 'Name']],
  MethodSpec: [['coded:MethodDefOrRef', 'Method'], ['blob', 'Instantiation']],
  GenericParamConstraint: [['idx:GenericParam', 'Owner'], ['coded:TypeDefOrRef', 'Constraint']],
};

const CODED = {
  TypeDefOrRef: { tables: ['TypeDef', 'TypeRef', 'TypeSpec'], bits: 2 },
  HasConstant: { tables: ['Field', 'Param', 'Property'], bits: 2 },
  HasCustomAttribute: { tables: ['MethodDef', 'Field', 'TypeRef', 'TypeDef', 'Param', 'InterfaceImpl', 'MemberRef', 'Module', 'DeclSecurity', 'Property', 'Event', 'StandAloneSig', 'ModuleRef', 'TypeSpec', 'Assembly', 'AssemblyRef', 'File', 'ExportedType', 'ManifestResource', 'GenericParam', 'GenericParamConstraint', 'MethodSpec'], bits: 5 },
  HasFieldMarshal: { tables: ['Field', 'Param'], bits: 1 },
  HasDeclSecurity: { tables: ['TypeDef', 'MethodDef', 'Assembly'], bits: 2 },
  MemberRefParent: { tables: ['TypeDef', 'TypeRef', 'ModuleRef', 'MethodDef', 'TypeSpec'], bits: 3 },
  HasSemantics: { tables: ['Event', 'Property'], bits: 1 },
  MethodDefOrRef: { tables: ['MethodDef', 'MemberRef'], bits: 1 },
  MemberForwarded: { tables: ['Field', 'MethodDef'], bits: 1 },
  Implementation: { tables: ['File', 'AssemblyRef', 'ExportedType'], bits: 2 },
  CustomAttributeType: { tables: ['MethodDef', 'MemberRef'], bits: 3, tagMap: [2, 3] },
  ResolutionScope: { tables: ['Module', 'ModuleRef', 'AssemblyRef', 'TypeRef'], bits: 2 },
  TypeOrMethodDef: { tables: ['TypeDef', 'MethodDef'], bits: 1 },
};

function readCompressedUInt(buf, pos) {
  const b0 = buf[pos];
  if ((b0 & 0x80) === 0) return { value: b0, size: 1 };
  if ((b0 & 0xc0) === 0x80) return { value: ((b0 & 0x3f) << 8) | buf[pos + 1], size: 2 };
  return { value: ((b0 & 0x1f) << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3], size: 4 };
}

function readBlob(heap, index) {
  if (!index || index >= heap.length) return '';
  const len = readCompressedUInt(heap, index);
  const start = index + len.size;
  return heap.subarray(start, start + len.value);
}

function parsePe(buf) {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) throw new Error('.NET: not an MZ/PE file');
  const pe = buf.readUInt32LE(0x3c);
  if (pe + 24 > buf.length || buf.readUInt32LE(pe) !== 0x00004550) throw new Error('.NET: missing PE signature');
  const machine = buf.readUInt16LE(pe + 4);
  const sectionCount = buf.readUInt16LE(pe + 6);
  const optSize = buf.readUInt16LE(pe + 20);
  const opt = pe + 24;
  const magic = buf.readUInt16LE(opt);
  const pe32plus = magic === 0x20b;
  const imageBase = pe32plus ? Number(buf.readBigUInt64LE(opt + 24)) : buf.readUInt32LE(opt + 28);
  const dirCount = buf.readUInt32LE(opt + (pe32plus ? 108 : 92));
  const dirBase = opt + (pe32plus ? 112 : 96);
  if (dirCount < 15) throw new Error('.NET: PE has no CLI data directory');
  const cliRva = buf.readUInt32LE(dirBase + 14 * 8);
  const cliSize = buf.readUInt32LE(dirBase + 14 * 8 + 4);
  const sections = [];
  const secBase = opt + optSize;
  for (let i = 0; i < sectionCount; i++) {
    const o = secBase + i * 40;
    if (o + 40 > buf.length) break;
    sections.push({
      name: buf.toString('latin1', o, o + 8).replace(/\0.*$/, ''),
      vsize: buf.readUInt32LE(o + 8),
      vaddr: buf.readUInt32LE(o + 12),
      rawSize: buf.readUInt32LE(o + 16),
      rawPtr: buf.readUInt32LE(o + 20),
    });
  }
  const rvaToOff = (rva) => {
    for (const s of sections) {
      if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) {
        return s.rawPtr + (rva - s.vaddr);
      }
    }
    return -1;
  };
  const cliOff = rvaToOff(cliRva);
  if (cliOff < 0 || cliOff + 72 > buf.length) throw new Error('.NET: CLI header RVA is outside the image');
  const cli = {
    cb: buf.readUInt32LE(cliOff),
    major: buf.readUInt16LE(cliOff + 4),
    minor: buf.readUInt16LE(cliOff + 6),
    metadataRva: buf.readUInt32LE(cliOff + 8),
    metadataSize: buf.readUInt32LE(cliOff + 12),
    flags: buf.readUInt32LE(cliOff + 16),
    entryPointToken: buf.readUInt32LE(cliOff + 20),
  };
  const metaOff = rvaToOff(cli.metadataRva);
  if (metaOff < 0) throw new Error('.NET: metadata RVA is outside the image');
  return { pe: { machine, pe32plus, imageBase, sections, cliRva, cliSize }, cli, metaOff, rvaToOff };
}

function parseMetadata(buf, metaOff) {
  const signature = buf.readUInt32LE(metaOff);
  if (signature !== 0x424a5342) throw new Error('.NET: bad BSJB signature');
  const major = buf.readUInt16LE(metaOff + 4);
  const minor = buf.readUInt16LE(metaOff + 6);
  const versionLen = buf.readUInt32LE(metaOff + 12);
  const version = buf.toString('utf8', metaOff + 16, metaOff + 16 + Math.min(versionLen, 256)).replace(/\0.*$/, '');
  let p = metaOff + 16 + versionLen;
  p += 2; // flags
  const streams = buf.readUInt16LE(p); p += 2;
  const heaps = {};
  for (let i = 0; i < streams; i++) {
    const off = buf.readUInt32LE(p);
    const size = buf.readUInt32LE(p + 4);
    let q = p + 8;
    let name = '';
    while (buf[q] !== 0) name += String.fromCharCode(buf[q++]);
    q++;
    q = p + 8 + Math.ceil((q - (p + 8)) / 4) * 4;
    heaps[name] = { off: metaOff + off, size };
    p = q;
  }
  if (!heaps['#~'] && !heaps['#-']) throw new Error('.NET: no metadata table stream (#~ / #-)');
  return { major, minor, version, heaps };
}

function parseTables(buf, heap) {
  const off = heap.off;
  const reserved = buf.readUInt32LE(off);
  const major = buf.readUInt8(off + 4);
  const minor = buf.readUInt8(off + 5);
  const heapSizes = buf.readUInt8(off + 6);
  const valid = buf.readBigUInt64LE(off + 8);
  const sorted = buf.readBigUInt64LE(off + 16);
  let p = off + 24;
  const rows = new Array(64).fill(0);
  for (let i = 0; i < 64; i++) {
    if ((valid >> BigInt(i)) & 1n) { rows[i] = buf.readUInt32LE(p); p += 4; }
  }
  const strIdx = (heapSizes & 1) ? 4 : 2;
  const guidIdx = (heapSizes & 2) ? 4 : 2;
  const blobIdx = (heapSizes & 4) ? 4 : 2;
  const codedSize = (coded) => {
    const c = CODED[coded];
    let max = 0;
    for (const t of c.tables) max = Math.max(max, rows[TABLE[t]] || 0);
    return max < (1 << (16 - c.bits)) ? 2 : 4;
  };
  const tableSize = (name) => rows[TABLE[name]] < 0x10000 ? 2 : 4;
  const colSize = (kind) => {
    if (kind === 'u8') return 1;
    if (kind === 'u16') return 2;
    if (kind === 'u32') return 4;
    if (kind === 'str') return strIdx;
    if (kind === 'guid') return guidIdx;
    if (kind === 'blob') return blobIdx;
    if (kind.startsWith('idx:')) return tableSize(kind.slice(4));
    if (kind.startsWith('coded:')) return codedSize(kind.slice(6));
    throw new Error('.NET: unknown column kind ' + kind);
  };
  const rowSizes = {};
  for (const [name, cols] of Object.entries(SCHEMA)) {
    let size = 0;
    for (const [kind] of cols) size += colSize(kind);
    rowSizes[name] = size;
  }
  const tables = {};
  for (let i = 0; i < 64; i++) {
    if (!((valid >> BigInt(i)) & 1n)) continue;
    const name = TABLE_NAMES[i];
    const count = rows[i];
    if (!name || !SCHEMA[name]) {
      p += count * (rowSizes[TABLE_NAMES[i]] || 0);
      continue;
    }
    const cols = SCHEMA[name];
    const rowSize = rowSizes[name];
    const list = [];
    for (let r = 0; r < count; r++) {
      const row = {};
      let q = p;
      for (const [kind, col] of cols) {
        const size = colSize(kind);
        let value;
        if (size === 1) value = buf.readUInt8(q);
        else if (size === 2) value = buf.readUInt16LE(q);
        else value = buf.readUInt32LE(q);
        row[col] = value;
        q += size;
      }
      list.push(row);
      p += rowSize;
    }
    tables[name] = list;
  }
  return { major, minor, heapSizes, valid, sorted, rows, tables };
}

function stringAt(buf, heap, idx) {
  if (!idx) return '';
  const start = heap.off + idx;
  let end = start;
  const max = heap.off + heap.size;
  while (end < max && buf[end] !== 0) end++;
  return buf.toString('utf8', start, end);
}

function parseDotnet(buf) {
  const peInfo = parsePe(buf);
  const meta = parseMetadata(buf, peInfo.metaOff);
  const tables = parseTables(buf, meta.heaps['#~'] || meta.heaps['#-']);
  const strings = meta.heaps['#Strings'];
  const blobs = meta.heaps['#Blob'];
  const t = tables.tables;
  const assemblyRow = (t.Assembly && t.Assembly[0]) || null;
  const assembly = assemblyRow ? {
    name: stringAt(buf, strings, assemblyRow.Name),
    version: `${assemblyRow.Major}.${assemblyRow.Minor}.${assemblyRow.Build}.${assemblyRow.Revision}`,
    culture: stringAt(buf, strings, assemblyRow.Culture),
    flags: assemblyRow.Flags,
  } : null;
  const types = (t.TypeDef || []).map((row, i) => ({
    index: i + 1,
    name: stringAt(buf, strings, row.Name),
    namespace: stringAt(buf, strings, row.Namespace),
    flags: row.Flags,
    fullName: (stringAt(buf, strings, row.Namespace) ? stringAt(buf, strings, row.Namespace) + '.' : '') + stringAt(buf, strings, row.Name),
    fieldStart: row.FieldList,
    methodStart: row.MethodList,
  }));
  const fields = (t.Field || []).map(row => ({ name: stringAt(buf, strings, row.Name), flags: row.Flags }));
  const methods = (t.MethodDef || []).map((row, i) => ({
    index: i + 1,
    name: stringAt(buf, strings, row.Name),
    rva: row.RVA,
    flags: row.Flags,
    implFlags: row.ImplFlags,
    signature: readBlob(blobs, row.Signature).toString('hex').slice(0, 64),
  }));
  // Attach members to types using the list columns.
  for (let i = 0; i < types.length; i++) {
    const type = types[i];
    const fieldEnd = i + 1 < types.length ? types[i + 1].fieldStart : fields.length + 1;
    const methodEnd = i + 1 < types.length ? types[i + 1].methodStart : methods.length + 1;
    type.fields = fields.slice(type.fieldStart - 1, fieldEnd - 1);
    type.methods = methods.slice(type.methodStart - 1, methodEnd - 1);
  }
  return {
    pe: peInfo.pe, cli: peInfo.cli, metadata: { version: meta.version, major: meta.major, minor: meta.minor },
    assembly, types, fields, methods,
    tables: Object.fromEntries(Object.entries(t).map(([k, v]) => [k, v.length])),
    hashes: { sha256: crypto.createHash('sha256').update(buf).digest('hex') },
  };
}

const OBFUSCATOR_SIGNS = [
  { name: 'ConfuserEx', patterns: [/ConfusedByAttribute/, /ConfuserEx/, /Ki\./] },
  { name: '.NET Reactor', patterns: [/\.reactor/i, /NeoAttribute/, /Ebn1001/] },
  { name: 'Eazfuscator.NET', patterns: [/Eazfuscator/, /Eazfuscator\.NET/] },
  { name: 'SmartAssembly', patterns: [/SmartAssembly/, /PoweredByAttribute/] },
  { name: 'Dotfuscator', patterns: [/Dotfuscator/, /ObfuscatedByDotfuscator/] },
  { name: 'Babel', patterns: [/BabelAttribute/, /BabelObfuscator/] },
  { name: 'Agile.NET', patterns: [/AgileDotNet/, /CliSecure/] },
  { name: 'Themida/WinLicense', patterns: [/Themida/, /WinLicense/] },
];

function isSuspiciousName(name) {
  if (!name) return true;
  if (name.length <= 1 && !/^[A-Za-z]$/.test(name)) return true;
  if (/[\u0000-\u001f\ufffd]/.test(name)) return true;
  if (/[^\x20-\x7e]/.test(name)) return true;
  if (/^[A-Za-z]$/.test(name) && name !== 'Main') return true;
  return false;
}

function analyzeDotnet(buf, label) {
  const info = parseDotnet(buf);
  const allNames = [...info.types.map(t => t.name), ...info.methods.map(m => m.name), ...info.fields.map(f => f.name)];
  const suspicious = allNames.filter(isSuspiciousName);
  const signs = [];
  const typeNames = info.types.map(t => t.fullName).join('\n');
  for (const sig of OBFUSCATOR_SIGNS) {
    for (const p of sig.patterns) {
      if (p.test(typeNames)) { signs.push({ name: sig.name, evidence: p.source }); break; }
    }
  }
  if (suspicious.length > allNames.length * 0.15 && allNames.length > 10) {
    signs.push({ name: 'Name mangling', evidence: `${suspicious.length}/${allNames.length} type/member names are unreadable` });
  }
  const used = new Set(['Program', 'Main', 'Startup']);
  let n = 0;
  const renameMap = [];
  const rename = (kind, old) => {
    if (!isSuspiciousName(old)) return old;
    let next;
    do { next = `${kind}_${String(++n).padStart(4, '0')}`; } while (used.has(next));
    used.add(next);
    renameMap.push({ kind, from: old, to: next });
    return next;
  };
  for (const type of info.types) {
    type.readableName = rename('Type', type.fullName.replace(/\./g, '_'));
    type.methods.forEach(m => { m.readableName = rename('Method', m.name); });
    type.fields.forEach(f => { f.readableName = rename('Field', f.name); });
  }
  return {
    label: label || 'assembly',
    assembly: info.assembly,
    metadata: info.metadata,
    pe: { machine: info.pe.machine, pe32plus: info.pe.pe32plus, sections: info.pe.sections.length, cliFlags: info.cli.flags, entryPointToken: info.cli.entryPointToken },
    counts: { types: info.types.length, methods: info.methods.length, fields: info.fields.length, tables: info.tables },
    types: info.types,
    obfuscators: signs,
    renameMap,
    suspiciousNames: suspicious.length,
    hashes: info.hashes,
  };
}

function dotnetToText(info) {
  const lines = [];
  lines.push(`// ${info.label}`);
  if (info.assembly) lines.push(`// Assembly: ${info.assembly.name} ${info.assembly.version}`);
  lines.push(`// Metadata: ${info.metadata.version} (${info.metadata.major}.${info.metadata.minor})`);
  lines.push(`// Types: ${info.counts.types}  Methods: ${info.counts.methods}  Fields: ${info.counts.fields}`);
  if (info.obfuscators.length) lines.push(`// Obfuscator signs: ${info.obfuscators.map(o => o.name).join(', ')}`);
  lines.push('');
  for (const t of info.types) {
    const access = (t.flags & 0x7) === 1 ? 'public' : (t.flags & 0x7) === 2 ? 'private' : 'internal';
    lines.push(`${access} class ${t.readableName || t.fullName} {`);
    for (const f of t.fields) lines.push(`  field ${f.readableName || f.name};`);
    for (const m of t.methods) lines.push(`  method ${m.readableName || m.name}();`);
    lines.push('}');
    lines.push('');
  }
  if (info.renameMap.length) {
    lines.push('// Sanitized rename map (suggestion, original assembly not modified)');
    for (const r of info.renameMap.slice(0, 500)) lines.push(`// ${r.kind} ${JSON.stringify(r.from)} -> ${r.to}`);
    if (info.renameMap.length > 500) lines.push(`// ... ${info.renameMap.length - 500} more`);
  }
  return lines.join('\n');
}

module.exports = { parseDotnet, analyzeDotnet, dotnetToText, parsePe, isSuspiciousName };
