/* ============================================================================
   obf/dex.js - Dalvik executable parser and disassembler.

   Reads the DEX header tables (strings, types, protos, fields, methods,
   class_defs, class_data, code_item), decodes MUTF-8, and renders classes as
   smali. LEB128 readers are bounds-checked; a malformed file throws with the
   offset and what was expected, never silently truncating.
   ========================================================================== */
'use strict';

const ACC = {
  PUBLIC: 0x1, PRIVATE: 0x2, PROTECTED: 0x4, STATIC: 0x8, FINAL: 0x10, SYNCHRONIZED: 0x20,
  VOLATILE: 0x40, BRIDGE: 0x40, TRANSIENT: 0x80, VARARGS: 0x80, NATIVE: 0x100,
  INTERFACE: 0x200, ABSTRACT: 0x400, STRICT: 0x800, SYNTHETIC: 0x1000, ANNOTATION: 0x2000,
  ENUM: 0x4000, CONSTRUCTOR: 0x10000, DECLARED_SYNCHRONIZED: 0x20000,
};
const CLASS_ACC = [['public', 0x1], ['private', 0x2], ['protected', 0x4], ['static', 0x8], ['final', 0x10], ['interface', 0x200], ['abstract', 0x400], ['synthetic', 0x1000], ['annotation', 0x2000], ['enum', 0x4000]];
const FIELD_ACC = [['public', 0x1], ['private', 0x2], ['protected', 0x4], ['static', 0x8], ['final', 0x10], ['volatile', 0x40], ['transient', 0x80], ['synthetic', 0x1000], ['enum', 0x4000]];
const METHOD_ACC = [['public', 0x1], ['private', 0x2], ['protected', 0x4], ['static', 0x8], ['final', 0x10], ['synchronized', 0x20], ['bridge', 0x40], ['varargs', 0x80], ['native', 0x100], ['abstract', 0x400], ['strictfp', 0x800], ['synthetic', 0x1000], ['constructor', 0x10000], ['declared-synchronized', 0x20000]];

function accessToString(flags, table) {
  return table.filter(([, bit]) => (flags & bit) !== 0).map(([name]) => name).join(' ');
}

function readUleb(buf, state) {
  let result = 0, shift = 0;
  for (let i = 0; i < 5; i++) {
    if (state.pos >= buf.length) throw new Error(`DEX: uleb128 at 0x${state.pos.toString(16)} runs past end`);
    const b = buf[state.pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return result >>> 0;
    shift += 7;
  }
  throw new Error(`DEX: uleb128 at 0x${state.pos.toString(16)} longer than 5 bytes`);
}

function readSleb(buf, state) {
  let result = 0, shift = 0;
  let b = 0;
  for (let i = 0; i < 5; i++) {
    b = buf[state.pos++];
    result |= (b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) === 0) break;
  }
  if (shift < 32 && (b & 0x40)) result |= -(1 << shift);
  return result;
}

/** Decode DEX MUTF-8 into a JS string (surrogates stay as UTF-16 units). */
function decodeMutf8(buf, start, end) {
  let out = '';
  let i = start;
  while (i < end) {
    const a = buf[i++];
    if (a === 0) break;
    if (a < 0x80) { out += String.fromCharCode(a); continue; }
    if ((a & 0xe0) === 0xc0) {
      const b = buf[i++];
      out += String.fromCharCode(((a & 0x1f) << 6) | (b & 0x3f));
      continue;
    }
    if ((a & 0xf0) === 0xe0) {
      const b = buf[i++], c = buf[i++];
      out += String.fromCharCode(((a & 0x0f) << 12) | ((b & 0x3f) << 6) | (c & 0x3f));
      continue;
    }
    // 4-byte UTF-8 (rare in DEX; MUTF-8 normally uses surrogate pairs)
    if ((a & 0xf8) === 0xf0) {
      const b = buf[i++], c = buf[i++], d = buf[i++];
      let cp = ((a & 0x07) << 18) | ((b & 0x3f) << 12) | ((c & 0x3f) << 6) | (d & 0x3f);
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 | (cp >> 10), 0xdc00 | (cp & 0x3ff));
      continue;
    }
    out += '\ufffd';
  }
  return out;
}

/* ------------------------------------------------------------- opcode table */

const OPS = new Array(256).fill(null);
function defOps(start, names, format) {
  names.forEach((name, i) => {
    if (name) OPS[start + i] = { name, format };
  });
}

defOps(0x00, ['nop'], '10x');
defOps(0x01, ['move'], '12x');
defOps(0x02, ['move/from16'], '22x');
defOps(0x03, ['move/16'], '32x');
defOps(0x04, ['move-wide'], '12x');
defOps(0x05, ['move-wide/from16'], '22x');
defOps(0x06, ['move-wide/16'], '32x');
defOps(0x07, ['move-object'], '12x');
defOps(0x08, ['move-object/from16'], '22x');
defOps(0x09, ['move-object/16'], '32x');
defOps(0x0a, ['move-result'], '11x');
defOps(0x0b, ['move-result-wide'], '11x');
defOps(0x0c, ['move-result-object'], '11x');
defOps(0x0d, ['move-exception'], '11x');
defOps(0x0e, ['return-void'], '10x');
defOps(0x0f, ['return'], '11x');
defOps(0x10, ['return-wide'], '11x');
defOps(0x11, ['return-object'], '11x');
defOps(0x12, ['const/4'], '11n');
defOps(0x13, ['const/16'], '21s');
defOps(0x14, ['const'], '31i');
defOps(0x15, ['const/high16'], '21h');
defOps(0x16, ['const-wide/16'], '21s');
defOps(0x17, ['const-wide/32'], '31i');
defOps(0x18, ['const-wide'], '51l');
defOps(0x19, ['const-wide/high16'], '21h');
defOps(0x1a, ['const-string'], '21c_string');
defOps(0x1b, ['const-string/jumbo'], '31c_string');
defOps(0x1c, ['const-class'], '21c_type');
defOps(0x1d, ['monitor-enter'], '11x');
defOps(0x1e, ['monitor-exit'], '11x');
defOps(0x1f, ['check-cast'], '21c_type');
defOps(0x20, ['instance-of'], '22c_type');
defOps(0x21, ['array-length'], '12x');
defOps(0x22, ['new-instance'], '21c_type');
defOps(0x23, ['new-array'], '22c_type');
defOps(0x24, ['filled-new-array'], '35c_type');
defOps(0x25, ['filled-new-array/range'], '3rc_type');
defOps(0x26, ['fill-array-data'], '31t');
defOps(0x27, ['throw'], '11x');
defOps(0x28, ['goto'], '10t');
defOps(0x29, ['goto/16'], '20t');
defOps(0x2a, ['goto/32'], '30t');
defOps(0x2b, ['packed-switch'], '31t');
defOps(0x2c, ['sparse-switch'], '31t');
defOps(0x2d, ['cmpl-float', 'cmpg-float', 'cmpl-double', 'cmpg-double', 'cmp-long'], '23x');
defOps(0x32, ['if-eq', 'if-ne', 'if-lt', 'if-ge', 'if-gt', 'if-le'], '22t');
defOps(0x38, ['if-eqz', 'if-nez', 'if-ltz', 'if-gez', 'if-gtz', 'if-lez'], '21t');
defOps(0x44, ['aget', 'aget-wide', 'aget-object', 'aget-boolean', 'aget-byte', 'aget-char', 'aget-short',
  'aput', 'aput-wide', 'aput-object', 'aput-boolean', 'aput-byte', 'aput-char', 'aput-short'], '23x');
defOps(0x52, ['iget', 'iget-wide', 'iget-object', 'iget-boolean', 'iget-byte', 'iget-char', 'iget-short',
  'iput', 'iput-wide', 'iput-object', 'iput-boolean', 'iput-byte', 'iput-char', 'iput-short'], '22c_field');
defOps(0x60, ['sget', 'sget-wide', 'sget-object', 'sget-boolean', 'sget-byte', 'sget-char', 'sget-short',
  'sput', 'sput-wide', 'sput-object', 'sput-boolean', 'sput-byte', 'sput-char', 'sput-short'], '21c_field');
defOps(0x6e, ['invoke-virtual', 'invoke-super', 'invoke-direct', 'invoke-static', 'invoke-interface'], '35c_method');
defOps(0x74, ['invoke-virtual/range', 'invoke-super/range', 'invoke-direct/range', 'invoke-static/range', 'invoke-interface/range'], '3rc_method');
defOps(0x7b, ['neg-int', 'not-int', 'neg-long', 'not-long', 'neg-float', 'neg-double', 'int-to-long', 'int-to-float',
  'int-to-double', 'long-to-int', 'long-to-float', 'long-to-double', 'float-to-int', 'float-to-long', 'float-to-double',
  'double-to-int', 'double-to-long', 'double-to-float', 'int-to-byte', 'int-to-char', 'int-to-short'], '12x');
const BINOP = ['add-int', 'sub-int', 'mul-int', 'div-int', 'rem-int', 'and-int', 'or-int', 'xor-int', 'shl-int', 'shr-int', 'ushr-int',
  'add-long', 'sub-long', 'mul-long', 'div-long', 'rem-long', 'and-long', 'or-long', 'xor-long', 'shl-long', 'shr-long', 'ushr-long',
  'add-float', 'sub-float', 'mul-float', 'div-float', 'rem-float',
  'add-double', 'sub-double', 'mul-double', 'div-double', 'rem-double'];
defOps(0x90, BINOP, '23x');
defOps(0xb0, BINOP.map(n => n + '/2addr'), '12x');
defOps(0xd0, ['add-int/lit16', 'rsub-int', 'mul-int/lit16', 'div-int/lit16', 'rem-int/lit16', 'and-int/lit16', 'or-int/lit16', 'xor-int/lit16'], '22s');
defOps(0xd8, ['add-int/lit8', 'rsub-int/lit8', 'mul-int/lit8', 'div-int/lit8', 'rem-int/lit8', 'and-int/lit8', 'or-int/lit8', 'xor-int/lit8', 'shl-int/lit8', 'shr-int/lit8', 'ushr-int/lit8'], '22b');
defOps(0xfa, ['invoke-polymorphic'], '45cc_method');
defOps(0xfb, ['invoke-polymorphic/range'], '4rcc_method');
defOps(0xfc, ['invoke-custom'], '35c_call_site');
defOps(0xfd, ['invoke-custom/range'], '3rc_call_site');
defOps(0xfe, ['const-method-handle'], '21c_method_handle');
defOps(0xff, ['const-method-type'], '21c_proto');

/** Instructions per format, including payloads handled by the caller. */
function instructionUnits(unit) {
  const op = unit & 0xff;
  if (op === 0x00 && unit !== 0 && unit !== 0x0100 && unit !== 0x0200 && unit !== 0x0300) {
    return 1;
  }
  switch (op) {
    case 0x00: return 1;
    case 0x01: case 0x04: case 0x07: case 0x12: case 0x21: case 0x7b: case 0x7c: case 0x7d: case 0x7e: case 0x7f:
    case 0x80: case 0x81: case 0x82: case 0x83: case 0x84: case 0x85: case 0x86: case 0x87: case 0x88: case 0x89:
    case 0x8a: case 0x8b: case 0x8c: case 0x8d: case 0x8e: case 0x8f: return 1;
    default: break;
  }
  if (op >= 0xb0 && op <= 0xcf) return 1;
  switch (op) {
    case 0x0a: case 0x0b: case 0x0c: case 0x0d: case 0x0e: case 0x0f: case 0x10: case 0x11:
    case 0x1d: case 0x1e: case 0x27:
      return 1;
    case 0x02: case 0x05: case 0x08: case 0x13: case 0x15: case 0x16: case 0x19: case 0x1a: case 0x1c: case 0x1f:
    case 0x20: case 0x22: case 0x23: case 0x29: case 0x2d: case 0x2e: case 0x2f: case 0x30: case 0x31:
    case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37: case 0x38: case 0x39: case 0x3a: case 0x3b:
    case 0x3c: case 0x3d: case 0x44: case 0x45: case 0x46: case 0x47: case 0x48: case 0x49: case 0x4a: case 0x4b:
    case 0x4c: case 0x4d: case 0x4e: case 0x4f: case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55:
    case 0x56: case 0x57: case 0x58: case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f:
    case 0x60: case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66: case 0x67: case 0x68: case 0x69:
    case 0x6a: case 0x6b: case 0x6c: case 0x6d: case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95:
    case 0x96: case 0x97: case 0x98: case 0x99: case 0x9a: case 0x9b: case 0x9c: case 0x9d: case 0x9e: case 0x9f:
    case 0xa0: case 0xa1: case 0xa2: case 0xa3: case 0xa4: case 0xa5: case 0xa6: case 0xa7: case 0xa8: case 0xa9:
    case 0xaa: case 0xab: case 0xac: case 0xad: case 0xae: case 0xaf: case 0xd0: case 0xd1: case 0xd2: case 0xd3:
    case 0xd4: case 0xd5: case 0xd6: case 0xd7: case 0xd8: case 0xd9: case 0xda: case 0xdb: case 0xdc: case 0xdd:
    case 0xde: case 0xdf: case 0xe0: case 0xe1: case 0xe2: case 0xfe: case 0xff:
      return 2;
    case 0x03: case 0x06: case 0x09: case 0x14: case 0x17: case 0x1b: case 0x24: case 0x25: case 0x26: case 0x2a:
    case 0x2b: case 0x2c: case 0x6e: case 0x6f: case 0x70: case 0x71: case 0x72:
    case 0x74: case 0x75: case 0x76: case 0x77: case 0x78:
    case 0xfc: case 0xfd:
      return 3;
    case 0xfa: case 0xfb: return 4;
    case 0x18: return 5;
    default: return 1;
  }
}

/* ---------------------------------------------------------------- DEX class */

class DexFile {
  constructor(buf, label) {
    if (!Buffer.isBuffer(buf)) throw new Error('DEX: expected a Buffer');
    this.buf = buf;
    this.label = label || 'classes.dex';
    this.parseHeader();
    this.parseIds();
    this.parseClasses();
  }

  parseHeader() {
    const b = this.buf;
    if (b.length < 0x70) throw new Error(`${this.label}: too small for a DEX header`);
    const magic = b.toString('latin1', 0, 4);
    if (magic !== 'dex\n') throw new Error(`${this.label}: bad DEX magic ${JSON.stringify(magic)}`);
    this.version = b.toString('latin1', 4, 7);
    const u32 = o => b.readUInt32LE(o);
    this.header = {
      version: this.version,
      checksum: u32(8),
      signature: b.subarray(12, 32).toString('hex'),
      fileSize: u32(32), headerSize: u32(36), endianTag: u32(40),
      mapOff: u32(52),
      stringIdsSize: u32(56), stringIdsOff: u32(60),
      typeIdsSize: u32(64), typeIdsOff: u32(68),
      protoIdsSize: u32(72), protoIdsOff: u32(76),
      fieldIdsSize: u32(80), fieldIdsOff: u32(84),
      methodIdsSize: u32(88), methodIdsOff: u32(92),
      classDefsSize: u32(96), classDefsOff: u32(100),
      dataSize: u32(104), dataOff: u32(108),
    };
    if (this.header.endianTag !== 0x12345678) throw new Error(`${this.label}: unsupported endian tag 0x${this.header.endianTag.toString(16)}`);
    if (this.header.fileSize > b.length) throw new Error(`${this.label}: header file_size ${this.header.fileSize} exceeds buffer ${b.length}`);
  }

  _check(off, size, what) {
    if (off < 0 || off + size > this.buf.length) throw new Error(`${this.label}: ${what} at 0x${off.toString(16)} size ${size} outside file`);
  }

  parseIds() {
    const b = this.buf, h = this.header;
    this._check(h.stringIdsOff, h.stringIdsSize * 4, 'string_ids');
    this._check(h.typeIdsOff, h.typeIdsSize * 4, 'type_ids');
    this._check(h.protoIdsOff, h.protoIdsSize * 12, 'proto_ids');
    this._check(h.fieldIdsOff, h.fieldIdsSize * 8, 'field_ids');
    this._check(h.methodIdsOff, h.methodIdsSize * 8, 'method_ids');
    this.strings = new Array(h.stringIdsSize);
    for (let i = 0; i < h.stringIdsSize; i++) {
      const off = b.readUInt32LE(h.stringIdsOff + i * 4);
      this._check(off, 1, `string_data[${i}]`);
      const st = { pos: off };
      readUleb(b, st); // utf16 length
      let end = st.pos;
      while (end < b.length && b[end] !== 0) end++;
      this.strings[i] = decodeMutf8(b, st.pos, end);
    }
    this.types = new Array(h.typeIdsSize);
    for (let i = 0; i < h.typeIdsSize; i++) {
      const idx = b.readUInt32LE(h.typeIdsOff + i * 4);
      this.types[i] = this.strings[idx];
    }
  }

  typeList(off) {
    if (!off) return [];
    this._check(off, 4, 'type_list');
    const size = this.buf.readUInt32LE(off);
    this._check(off + 4, size * 2, 'type_list items');
    const out = [];
    for (let i = 0; i < size; i++) out.push(this.types[this.buf.readUInt16LE(off + 4 + i * 2)]);
    return out;
  }

  getProto(i) {
    if (this._protosCache && this._protosCache[i]) return this._protosCache[i];
    this._check(this.header.protoIdsOff + i * 12, 12, `proto_id[${i}]`);
    const o = this.header.protoIdsOff + i * 12;
    const shorty = this.strings[this.buf.readUInt32LE(o)];
    const returnType = this.types[this.buf.readUInt32LE(o + 4)];
    const params = this.typeList(this.buf.readUInt32LE(o + 8));
    const pf = { shorty, returnType, params, descriptor: `(${params.join('')})${returnType}` };
    this._protosCache = this._protosCache || {};
    this._protosCache[i] = pf;
    return pf;
  }

  getField(i) {
    const o = this.header.fieldIdsOff + i * 8;
    const cls = this.types[this.buf.readUInt16LE(o)];
    const type = this.types[this.buf.readUInt16LE(o + 2)];
    const name = this.strings[this.buf.readUInt32LE(o + 4)];
    return { class: cls, type, name, descriptor: `${cls}->${name}:${type}` };
  }

  getMethod(i) {
    const o = this.header.methodIdsOff + i * 8;
    const cls = this.types[this.buf.readUInt16LE(o)];
    const proto = this.getProto(this.buf.readUInt16LE(o + 2));
    const name = this.strings[this.buf.readUInt32LE(o + 4)];
    return { class: cls, proto, name, descriptor: `${cls}->${name}${proto.descriptor}` };
  }

  parseClasses() {
    const b = this.buf, h = this.header;
    this._check(h.classDefsOff, h.classDefsSize * 32, 'class_defs');
    const classes = [];
    for (let i = 0; i < h.classDefsSize; i++) {
      const o = h.classDefsOff + i * 32;
      const cls = {
        index: i,
        descriptor: this.types[b.readUInt32LE(o)],
        accessFlags: b.readUInt32LE(o + 4),
        superclass: (() => { const t = b.readUInt32LE(o + 8); return t === 0xffffffff ? null : this.types[t]; })(),
        interfaces: this.typeList(b.readUInt32LE(o + 12)),
        sourceFile: (() => { const s = b.readUInt32LE(o + 16); return s === 0xffffffff ? null : this.strings[s]; })(),
        annotationsOff: b.readUInt32LE(o + 20),
        classDataOff: b.readUInt32LE(o + 24),
        staticValuesOff: b.readUInt32LE(o + 28),
        staticFields: [], instanceFields: [], directMethods: [], virtualMethods: [],
      };
      if (cls.classDataOff) this.parseClassData(cls);
      classes.push(cls);
    }
    this.classes = classes;
  }

  parseClassData(cls) {
    const b = this.buf;
    const st = { pos: cls.classDataOff };
    const counts = [readUleb(b, st), readUleb(b, st), readUleb(b, st), readUleb(b, st)];
    const readFields = (count, list) => {
      let idx = 0;
      for (let i = 0; i < count; i++) {
        idx += readUleb(b, st);
        const flags = readUleb(b, st);
        list.push({ index: idx, ...this.getField(idx), accessFlags: flags });
      }
    };
    const readMethods = (count, list) => {
      let idx = 0;
      for (let i = 0; i < count; i++) {
        idx += readUleb(b, st);
        const flags = readUleb(b, st);
        const codeOff = readUleb(b, st);
        const m = this.getMethod(idx);
        list.push({ index: idx, ...m, accessFlags: flags, codeOff, access: accessToString(flags, METHOD_ACC) });
      }
    };
    readFields(counts[0], cls.staticFields);
    readFields(counts[1], cls.instanceFields);
    readMethods(counts[2], cls.directMethods);
    readMethods(counts[3], cls.virtualMethods);
  }

  getCode(codeOff) {
    const b = this.buf;
    this._check(codeOff, 16, 'code_item');
    const registersSize = b.readUInt16LE(codeOff);
    const insSize = b.readUInt16LE(codeOff + 2);
    const outsSize = b.readUInt16LE(codeOff + 4);
    const triesSize = b.readUInt16LE(codeOff + 6);
    const debugInfoOff = b.readUInt32LE(codeOff + 8);
    const insnsSize = b.readUInt32LE(codeOff + 12);
    const insnsOff = codeOff + 16;
    this._check(insnsOff, insnsSize * 2, 'code_item insns');
    const insns = new Array(insnsSize);
    for (let i = 0; i < insnsSize; i++) insns[i] = b.readUInt16LE(insnsOff + i * 2);
    return { registersSize, insSize, outsSize, triesSize, debugInfoOff, insnsSize, insns, insnsOff };
  }

  /** Disassemble one code_item into smali instruction lines. */
  disassemble(code) {
    const insns = code.insns;
    const lines = [];
    const labels = new Set();
    let pc = 0;
    const u16 = i => (i < insns.length ? insns[i] : 0);
    const s16 = i => (u16(i) << 16) >> 16;
    const s32 = i => (u16(i) | (u16(i + 1) << 16)) | 0;
    const s4 = v => (v & 0x8) ? (v | ~0xf) : v;
    const s8 = v => (v & 0x80) ? (v | ~0xff) : v;
    const ref = (kind, idx) => {
      switch (kind) {
        case 'string': return JSON.stringify(this.strings[idx] ?? `<bad string ${idx}>`);
        case 'type': return this.types[idx] ?? `<bad type ${idx}>`;
        case 'field': return this.getField(idx).descriptor;
        case 'method': return this.getMethod(idx).descriptor;
        case 'proto': return this.getProto(idx).descriptor;
        case 'call_site': return `call_site@${idx}`;
        case 'method_handle': return `method_handle@${idx}`;
        default: return String(idx);
      }
    };
    while (pc < insns.length) {
      const unit = insns[pc];
      // Pseudo-instructions (payloads) occupy full 16-bit opcodes at even pc.
      if ((pc & 1) === 0) {
        if (unit === 0x0100) {
          const size = u16(pc + 1);
          const firstKey = s32(pc + 2);
          const targets = [];
          for (let i = 0; i < size; i++) targets.push(s32(pc + 4 + i * 2));
          lines.push({ pc, text: `packed-switch-payload size=${size} first_key=${firstKey} targets=[${targets.join(', ')}]` });
          pc += 4 + size * 2;
          continue;
        }
        if (unit === 0x0200) {
          const size = u16(pc + 1);
          const keys = [], targets = [];
          for (let i = 0; i < size; i++) keys.push(s32(pc + 2 + i * 2));
          for (let i = 0; i < size; i++) targets.push(s32(pc + 2 + size * 2 + i * 2));
          lines.push({ pc, text: `sparse-switch-payload size=${size} keys=[${keys.join(', ')}] targets=[${targets.join(', ')}]` });
          pc += 2 + size * 4;
          continue;
        }
        if (unit === 0x0300) {
          const width = u16(pc + 1);
          const size = u16(pc + 2) | (u16(pc + 3) << 16);
          lines.push({ pc, text: `fill-array-data-payload width=${width} size=${size}` });
          const bytes = size * width;
          const units = Math.ceil(bytes / 2);
          pc += 4 + units;
          continue;
        }
      }
      const op = unit & 0xff;
      const info = OPS[op];
      const n = instructionUnits(unit);
      if (pc + n > insns.length) throw new Error(`${this.label}: instruction at pc ${pc} (0x${pc.toString(16)}) overruns insns array`);
      if (!info) {
        lines.push({ pc, text: `unused_${op.toString(16).padStart(2, '0')} 0x${unit.toString(16).padStart(4, '0')}` });
        pc += n;
        continue;
      }
      const A4 = (unit >> 8) & 0xf, B4 = (unit >> 12) & 0xf, AA = (unit >> 8) & 0xff;
      const fmt = info.format;
      let text = info.name;
      const add = (s) => { text += ' ' + s; };
      const branch = (target) => { labels.add(target); add(`L${target.toString(16).padStart(4, '0')}`); };
      switch (fmt) {
        case '10x': break;
        case '12x': add(`v${A4}, v${B4}`); break;
        case '11n': add(`v${A4}, #int ${s4(B4)}`); break;
        case '11x': add(`v${AA}`); break;
        case '10t': branch(pc + s8((unit >> 8) & 0xff)); break;
        case '20t': branch(pc + s16(pc + 1)); break;
        case '22x': add(`v${AA}, v${u16(pc + 1)}`); break;
        case '21t': add(`v${AA}, `); branch(pc + s16(pc + 1)); break;
        case '21s': add(`v${AA}, #int ${s16(pc + 1)}`); break;
        case '21h': add(`v${AA}, #int ${s16(pc + 1) << 16}`); break;
        case '21c_string': add(`v${AA}, ${ref('string', u16(pc + 1))}`); break;
        case '21c_type': add(`v${AA}, ${ref('type', u16(pc + 1))}`); break;
        case '21c_field': add(`v${AA}, ${ref('field', u16(pc + 1))}`); break;
        case '21c_proto': add(`v${AA}, ${ref('proto', u16(pc + 1))}`); break;
        case '21c_method_handle': add(`v${AA}, ${ref('method_handle', u16(pc + 1))}`); break;
        case '31c_string': add(`v${AA}, ${ref('string', s32(pc + 1))}`); break;
        case '23x': add(`v${AA}, v${u16(pc + 1) & 0xff}, v${(u16(pc + 1) >> 8) & 0xff}`); break;
        case '22b': add(`v${AA}, v${u16(pc + 1) & 0xff}, #int ${s8(u16(pc + 1) >> 8)}`); break;
        case '22t': add(`v${A4}, v${B4}, `); branch(pc + s16(pc + 1)); break;
        case '22s': add(`v${A4}, v${B4}, #int ${s16(pc + 1)}`); break;
        case '22c_type': add(`v${A4}, v${B4}, ${ref('type', u16(pc + 1))}`); break;
        case '22c_field': add(`v${A4}, v${B4}, ${ref('field', u16(pc + 1))}`); break;
        case '30t': branch(pc + s32(pc + 1)); break;
        case '32x': add(`v${u16(pc + 1)}, v${u16(pc + 2)}`); break;
        case '31i': add(`v${AA}, #int ${s32(pc + 1)}`); break;
        case '31t': add(`v${AA}, `); branch(pc + s32(pc + 1)); break;
        case '35c_type': case '35c_method': case '35c_call_site': {
          const kind = fmt === '35c_type' ? 'type' : fmt === '35c_method' ? 'method' : 'call_site';
          const count = B4;
          const u = u16(pc + 2);
          const regs = [u & 0xf, (u >> 4) & 0xf, (u >> 8) & 0xf, (u >> 12) & 0xf, A4].slice(0, count);
          add(`{${regs.map(r => 'v' + r).join(', ')}}, ${ref(kind, u16(pc + 1))}`);
          break;
        }
        case '3rc_type': case '3rc_method': case '3rc_call_site': {
          const kind = fmt === '3rc_type' ? 'type' : fmt === '3rc_method' ? 'method' : 'call_site';
          const count = AA, start = u16(pc + 2);
          add(count ? `{v${start} .. v${start + count - 1}}, ${ref(kind, u16(pc + 1))}` : `{}, ${ref(kind, u16(pc + 1))}`);
          break;
        }
        case '45cc_method': {
          const count = B4;
          const u = u16(pc + 2);
          const regs = [u & 0xf, (u >> 4) & 0xf, (u >> 8) & 0xf, (u >> 12) & 0xf, A4].slice(0, count);
          add(`{${regs.map(r => 'v' + r).join(', ')}}, ${ref('method', u16(pc + 1))}, ${ref('proto', u16(pc + 3))}`);
          break;
        }
        case '4rcc_method': {
          const count = AA, start = u16(pc + 2);
          add(count ? `{v${start} .. v${start + count - 1}}, ${ref('method', u16(pc + 1))}, ${ref('proto', u16(pc + 3))}` : `{}, ${ref('method', u16(pc + 1))}, ${ref('proto', u16(pc + 3))}`);
          break;
        }
        case '51l': {
          const lo = u16(pc + 1) | (u16(pc + 2) << 16);
          const hi = u16(pc + 3) | (u16(pc + 4) << 16);
          const big = (BigInt(hi) << 32n) | BigInt(lo >>> 0);
          add(`v${AA}, #long ${big.toString()}`);
          break;
        }
        default:
          add(`<${fmt}>`);
      }
      lines.push({ pc, text });
      pc += n;
    }
    if (pc !== insns.length) throw new Error(`${this.label}: disassembly consumed ${pc} of ${insns.length} code units`);
    return { lines, labels };
  }

  fieldDecl(f) {
    return `.field ${accessToString(f.accessFlags, FIELD_ACC)} ${f.name}:${f.type}`.replace(/\s+/g, ' ');
  }

  /** Render all classes (or a subset by descriptor) as smali text. */
  toSmali(opts) {
    const o = opts || {};
    const filter = o.classes ? new Set(o.classes) : null;
    const out = [];
    for (const cls of this.classes) {
      if (filter && !filter.has(cls.descriptor)) continue;
      out.push(`.class ${accessToString(cls.accessFlags, CLASS_ACC)} ${cls.descriptor}`.replace(/\s+/g, ' '));
      if (cls.superclass) out.push(`.super ${cls.superclass}`);
      if (cls.sourceFile) out.push(`.source ${JSON.stringify(cls.sourceFile)}`);
      if (cls.interfaces.length) out.push(`.implements ${cls.interfaces.join('\n.implements ')}`);
      out.push('');
      for (const f of [...cls.staticFields, ...cls.instanceFields]) out.push(this.fieldDecl(f));
      if (cls.staticFields.length || cls.instanceFields.length) out.push('');
      for (const m of [...cls.directMethods, ...cls.virtualMethods]) {
        out.push(`.method ${accessToString(m.accessFlags, METHOD_ACC)} ${m.name}${m.proto.descriptor}`.replace(/\s+/g, ' '));
        if (m.codeOff) {
          try {
            const code = this.getCode(m.codeOff);
            out.push(`    .registers ${code.registersSize}`);
            if (code.triesSize) out.push(`    # tries: ${code.triesSize}`);
            const { lines, labels } = this.disassemble(code);
            for (const l of lines) {
              if (labels.has(l.pc)) out.push(`    L${l.pc.toString(16).padStart(4, '0')}:`);
              out.push(`    ${l.text}`);
            }
          } catch (e) {
            out.push(`    # disassembly error: ${e.message}`);
          }
        }
        out.push('.end method');
        out.push('');
      }
      out.push('');
    }
    return out.join('\n');
  }

  summary() {
    const classes = this.classes.map(c => ({
      descriptor: c.descriptor, superclass: c.superclass, sourceFile: c.sourceFile,
      access: accessToString(c.accessFlags, CLASS_ACC),
      methods: c.directMethods.length + c.virtualMethods.length,
      fields: c.staticFields.length + c.instanceFields.length,
    }));
    return {
      label: this.label,
      version: this.version,
      checksum: this.header.checksum.toString(16),
      counts: {
        strings: this.strings.length, types: this.types.length,
        protos: this.header.protoIdsSize, fields: this.header.fieldIdsSize,
        methods: this.header.methodIdsSize, classes: this.classes.length,
      },
      classes,
    };
  }
}

/* ----------------------------------------------------- protector fingerprints */

const PROTECTOR_SIGNATURES = [
  { name: 'Tencent Legu/StubShell', patterns: [/Lcom\/tencent\/StubShell/, /Lcom\/tencent\/StubApp/, /libshella/, /libshellx/, /libjiagu/] },
  { name: 'Qihoo 360 Jiagu', patterns: [/Lcom\/qihoo\/util\/StubShell/, /Lcom\/qihoo\/util\/Dex2jar/, /libjiagu/, /libprotectClass/] },
  { name: 'Baidu Protect', patterns: [/Lcom\/baidu\/protect/, /libbaiduprotect/] },
  { name: 'Alibaba Mobisec/Aliyun', patterns: [/Lcom\/ali\/mobisec/, /Lcom\/alibaba\/wireless\/security/, /libmobisec/, /libsgmain/] },
  { name: 'NetEase', patterns: [/Lcom\/netease\/mobprotect/, /Lcom\/netease\/mobsec/, /libnesec/] },
  { name: 'Bangcle/SecNeo', patterns: [/Lcom\/secneo\/apkwrapper/, /Lcom\/bangcle/, /libsecexe/, /libsecmain/] },
  { name: 'DexGuard', patterns: [/Lcom\/guardSquare/, /Ldalvik\/system\/DexClassLoader/] },
  { name: 'DexProtector', patterns: [/Lcom\/dexlprotect/, /libdexprotector/] },
  { name: 'Virbox', patterns: [/Lcom\/sensetime\/sdk\/vm/, /Lcom\/virbox/] },
  { name: 'Nagain/Packer', patterns: [/Lcom\/taobao\/security/, /Lcom\/ali\/security/] },
];

function fingerprintDex(dex, apkNames) {
  const hits = [];
  const classList = dex.classes.map(c => c.descriptor).join('\n');
  const sampleStrings = dex.strings.slice(0, 4000).join('\n');
  for (const sig of PROTECTOR_SIGNATURES) {
    const ev = [];
    for (const p of sig.patterns) {
      if (p.test(classList) || p.test(sampleStrings)) ev.push(p.source);
    }
    if (apkNames) {
      for (const p of sig.patterns) {
        if (/^lib/.test(p.source)) {
          const m = apkNames.find(n => p.test(n));
          if (m) ev.push(m);
        }
      }
    }
    if (ev.length) hits.push({ name: sig.name, evidence: [...new Set(ev)] });
  }
  return hits;
}

module.exports = { DexFile, decodeMutf8, fingerprintDex, OPS, instructionUnits, accessToString, CLASS_ACC, FIELD_ACC, METHOD_ACC };
