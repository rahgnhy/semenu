/* ============================================================================
   obf/dex-java.js - readable Java rendering of Dalvik code.

   Decodes every instruction into a structured form, then folds register
   expressions and recovers if/else/loop/try structure into Java-like source.
   Anything that cannot be expressed (irreducible gotos, raw monitor ops,
   switch bodies) is kept as an explicit comment plus the real instruction in
   the attached smali listing. Nothing is invented: every line maps to decoded
   bytecode.
   ========================================================================== */
'use strict';

const { OPS, instructionUnits, accessToString, CLASS_ACC } = require('./dex');

/* ------------------------------------------------------------- descriptors */

const PRIM = {
  V: 'void', Z: 'boolean', B: 'byte', S: 'short', C: 'char', I: 'int',
  J: 'long', F: 'float', D: 'double',
};

/** Descriptor to simple Java type name. */
function javaType(desc) {
  if (!desc) return 'void';
  let d = desc, dims = 0;
  while (d.startsWith('[')) { dims++; d = d.slice(1); }
  let base;
  if (PRIM[d]) base = PRIM[d];
  else if (d.startsWith('L') && d.endsWith(';')) {
    const inner = d.slice(1, -1);
    base = inner.slice(inner.lastIndexOf('/') + 1);
  } else base = d;
  return base + '[]'.repeat(dims);
}

function simpleName(desc) {
  if (!desc) return '';
  if (desc.startsWith('L') && desc.endsWith(';')) return desc.slice(1, -1);
  return desc;
}

function fieldTypeToJava(desc) {
  return javaType(desc);
}

/* --------------------------------------------------------- try/catch parse */

function readUleb(b, st) {
  let result = 0, shift = 0, byte;
  do { byte = b[st.pos++]; result |= (byte & 0x7f) << shift; shift += 7; } while (byte & 0x80);
  return result >>> 0;
}
function readSleb(b, st) {
  let result = 0, shift = 0, byte;
  do { byte = b[st.pos++]; result |= (byte & 0x7f) << shift; shift += 7; } while (byte & 0x80);
  if (shift < 32 && (byte & 0x40)) result |= -(1 << shift);
  return result;
}

function parseTries(dex, code) {
  if (!code.triesSize) return [];
  const b = dex.buf;
  const triesOff = code.insnsOff + code.insnsSize * 2 + ((code.insnsSize & 1) ? 2 : 0);
  const handlersBase = triesOff + code.triesSize * 8;
  if (handlersBase > b.length) return [];
  const st = { pos: handlersBase };
  const listSize = readUleb(b, st);
  const listStart = handlersBase; // handler_off is relative to the list start
  const tries = [];
  for (let i = 0; i < code.triesSize; i++) {
    const o = triesOff + i * 8;
    if (o + 8 > b.length) break;
    const startPc = b.readUInt32LE(o);
    const count = b.readUInt16LE(o + 4);
    const handlerOff = b.readUInt16LE(o + 6);
    const t = { startPc, endPc: startPc + count, handlers: [], catchAllPc: null };
    const hs = { pos: listStart + handlerOff };
    if (hs.pos < b.length) {
      let size = readSleb(b, hs);
      const catchAll = size <= 0;
      const n = Math.abs(size);
      for (let k = 0; k < n; k++) {
        const typeIdx = readUleb(b, hs);
        const addr = readUleb(b, hs);
        t.handlers.push({ type: dex.types[typeIdx] || 'Ljava/lang/Throwable;', pc: addr });
      }
      if (catchAll) t.catchAllPc = readUleb(b, hs);
    }
    tries.push(t);
  }
  return tries;
}

/* ------------------------------------------------------- instruction decode */

function decodeAll(dex, code) {
  const insns = code.insns;
  const out = [];
  const u16 = i => (i < insns.length ? insns[i] : 0);
  const s16 = i => (u16(i) << 16) >> 16;
  const s32 = i => (u16(i) | (u16(i + 1) << 16)) | 0;
  const s4 = v => (v & 0x8) ? (v | ~0xf) : v;
  const s8 = v => (v & 0x80) ? (v | ~0xff) : v;
  let pc = 0;
  while (pc < insns.length) {
    const unit = insns[pc];
    if ((pc & 1) === 0 && (unit === 0x0100 || unit === 0x0200 || unit === 0x0300)) {
      if (unit === 0x0100) {
        const size = u16(pc + 1);
        const firstKey = s32(pc + 2);
        const targets = [];
        for (let i = 0; i < size; i++) targets.push(s32(pc + 4 + i * 2));
        out.push({ pc, size: 4 + size * 2, payload: { kind: 'packed', size, firstKey, targets } });
        pc += 4 + size * 2;
      } else if (unit === 0x0200) {
        const size = u16(pc + 1);
        const keys = [], targets = [];
        for (let i = 0; i < size; i++) keys.push(s32(pc + 2 + i * 2));
        for (let i = 0; i < size; i++) targets.push(s32(pc + 2 + size * 2 + i * 2));
        out.push({ pc, size: 2 + size * 4, payload: { kind: 'sparse', size, keys, targets } });
        pc += 2 + size * 4;
      } else {
        const width = u16(pc + 1);
        const size = u16(pc + 2) | (u16(pc + 3) << 16);
        const units = Math.ceil(size * width / 2);
        out.push({ pc, size: 4 + units, payload: { kind: 'array', width, size, units } });
        pc += 4 + units;
      }
      continue;
    }
    const op = unit & 0xff;
    const info = OPS[op];
    const n = instructionUnits(unit);
    if (!info) throw new Error(`${dex.label}: unused opcode 0x${op.toString(16)} at pc ${pc}`);
    if (pc + n > insns.length) throw new Error(`${dex.label}: instruction at pc ${pc} overruns insns array`);
    const A4 = (unit >> 8) & 0xf, B4 = (unit >> 12) & 0xf, AA = (unit >> 8) & 0xff;
    const fmt = info.format;
    const d = { pc, size: n, op, name: info.name, fmt };
    switch (fmt) {
      case '10x': break;
      case '12x': d.A = A4; d.B = B4; break;
      case '11n': d.A = A4; d.lit = s4(B4); break;
      case '11x': d.A = AA; break;
      case '10t': d.target = pc + s8((unit >> 8) & 0xff); break;
      case '20t': d.target = pc + s16(pc + 1); break;
      case '22x': d.A = AA; d.B = u16(pc + 1); break;
      case '21t': d.A = AA; d.target = pc + s16(pc + 1); break;
      case '21s': d.A = AA; d.lit = s16(pc + 1); break;
      case '21h': d.A = AA; d.lit = fmt === '21h' && info.name === 'const-wide/high16' ? null : (s16(pc + 1) << 16); d.hi16 = s16(pc + 1); break;
      case '21c_string': d.A = AA; d.ref = { kind: 'string', value: dex.strings[u16(pc + 1)] }; break;
      case '21c_type': d.A = AA; d.ref = { kind: 'type', value: dex.types[u16(pc + 1)] }; break;
      case '21c_field': d.A = AA; d.ref = { kind: 'field', value: dex.getField(u16(pc + 1)) }; break;
      case '21c_proto': d.A = AA; d.ref = { kind: 'proto', value: dex.getProto(u16(pc + 1)) }; break;
      case '21c_method_handle': d.A = AA; d.ref = { kind: 'method_handle', value: u16(pc + 1) }; break;
      case '31c_string': d.A = AA; d.ref = { kind: 'string', value: dex.strings[s32(pc + 1)] }; break;
      case '23x': d.A = AA; d.B = u16(pc + 1) & 0xff; d.C = (u16(pc + 1) >> 8) & 0xff; break;
      case '22b': d.A = AA; d.B = u16(pc + 1) & 0xff; d.lit = s8(u16(pc + 1) >> 8); break;
      case '22t': d.A = A4; d.B = B4; d.target = pc + s16(pc + 1); break;
      case '22s': d.A = A4; d.B = B4; d.lit = s16(pc + 1); break;
      case '22c_type': d.A = A4; d.B = B4; d.ref = { kind: 'type', value: dex.types[u16(pc + 1)] }; break;
      case '22c_field': d.A = A4; d.B = B4; d.ref = { kind: 'field', value: dex.getField(u16(pc + 1)) }; break;
      case '30t': d.target = pc + s32(pc + 1); break;
      case '32x': d.A = u16(pc + 1); d.B = u16(pc + 2); break;
      case '31i': d.A = AA; d.lit = s32(pc + 1); break;
      case '31t': d.A = AA; d.target = pc + s32(pc + 1); break;
      case '35c_type': case '35c_method': case '35c_call_site': {
        const kind = fmt === '35c_type' ? 'type' : fmt === '35c_method' ? 'method' : 'call_site';
        const count = B4, u = u16(pc + 2);
        d.regs = [u & 0xf, (u >> 4) & 0xf, (u >> 8) & 0xf, (u >> 12) & 0xf, A4].slice(0, count);
        const idx = u16(pc + 1);
        d.ref = kind === 'type' ? { kind: 'type', value: dex.types[idx] }
          : kind === 'method' ? { kind: 'method', value: dex.getMethod(idx) }
            : { kind: 'call_site', value: idx };
        break;
      }
      case '3rc_type': case '3rc_method': case '3rc_call_site': {
        const kind = fmt === '3rc_type' ? 'type' : fmt === '3rc_method' ? 'method' : 'call_site';
        const count = AA, start = u16(pc + 2);
        d.regs = [];
        for (let r = 0; r < count; r++) d.regs.push(start + r);
        const idx = u16(pc + 1);
        d.ref = kind === 'type' ? { kind: 'type', value: dex.types[idx] }
          : kind === 'method' ? { kind: 'method', value: dex.getMethod(idx) }
            : { kind: 'call_site', value: idx };
        break;
      }
      case '45cc_method': {
        const count = B4, u = u16(pc + 2);
        d.regs = [u & 0xf, (u >> 4) & 0xf, (u >> 8) & 0xf, (u >> 12) & 0xf, A4].slice(0, count);
        d.ref = { kind: 'method', value: dex.getMethod(u16(pc + 1)) };
        d.ref2 = { kind: 'proto', value: dex.getProto(u16(pc + 3)) };
        break;
      }
      case '4rcc_method': {
        const count = AA, start = u16(pc + 2);
        d.regs = [];
        for (let r = 0; r < count; r++) d.regs.push(start + r);
        d.ref = { kind: 'method', value: dex.getMethod(u16(pc + 1)) };
        d.ref2 = { kind: 'proto', value: dex.getProto(u16(pc + 3)) };
        break;
      }
      case '51l': {
        const lo = u16(pc + 1) | (u16(pc + 2) << 16);
        const hi = u16(pc + 3) | (u16(pc + 4) << 16);
        d.A = AA;
        d.lit = ((BigInt.asIntN(32, BigInt(hi >>> 0)) << 32n) | BigInt(lo >>> 0)).toString();
        break;
      }
      default: break;
    }
    out.push(d);
    pc += n;
  }
  if (pc !== insns.length) throw new Error(`${dex.label}: decoded ${pc} of ${insns.length} code units`);
  return out;
}

/* ------------------------------------------------------------ ops tables */

const NEG_COND = {
  'if-eq': '!=', 'if-ne': '==', 'if-lt': '>=', 'if-ge': '<', 'if-gt': '<=', 'if-le': '>',
  'if-eqz': '!= 0', 'if-nez': '== 0', 'if-ltz': '>= 0', 'if-gez': '< 0', 'if-gtz': '<= 0', 'if-lez': '> 0',
};
const POS_COND = {
  'if-eq': '==', 'if-ne': '!=', 'if-lt': '<', 'if-ge': '>=', 'if-gt': '>', 'if-le': '<=',
  'if-eqz': '== 0', 'if-nez': '!= 0', 'if-ltz': '< 0', 'if-gez': '>= 0', 'if-gtz': '> 0', 'if-lez': '<= 0',
};
const BIN_JAVA = {
  'add-int': '+', 'sub-int': '-', 'mul-int': '*', 'div-int': '/', 'rem-int': '%',
  'and-int': '&', 'or-int': '|', 'xor-int': '^', 'shl-int': '<<', 'shr-int': '>>', 'ushr-int': '>>>',
  'add-long': '+', 'sub-long': '-', 'mul-long': '*', 'div-long': '/', 'rem-long': '%',
  'and-long': '&', 'or-long': '|', 'xor-long': '^', 'shl-long': '<<', 'shr-long': '>>', 'ushr-long': '>>>',
  'add-float': '+', 'sub-float': '-', 'mul-float': '*', 'div-float': '/', 'rem-float': '%',
  'add-double': '+', 'sub-double': '-', 'mul-double': '*', 'div-double': '/', 'rem-double': '%',
};
const UNARY_JAVA = {
  'neg-int': '-', 'not-int': '~', 'neg-long': '-', 'not-long': '~', 'neg-float': '-', 'neg-double': '-',
};
const CONV_CAST = {
  'int-to-long': 'long', 'int-to-float': 'float', 'int-to-double': 'double',
  'long-to-int': 'int', 'long-to-float': 'float', 'long-to-double': 'double',
  'float-to-int': 'int', 'float-to-long': 'long', 'float-to-double': 'double',
  'double-to-int': 'int', 'double-to-long': 'long', 'double-to-float': 'float',
  'int-to-byte': 'byte', 'int-to-char': 'char', 'int-to-short': 'short',
};
const IF_OPS = new Set([0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d]);

/** Registers read and written by one decoded instruction. */
function operandRegs(d) {
  const r = [], w = [];
  const n = d.name;
  if (d.payload) return { r, w };
  if (/^invoke-/.test(n)) {
    if (!n.startsWith('invoke-static') && !n.startsWith('invoke-polymorphic')) { /* receiver is in regs */ }
    for (const x of d.regs || []) r.push(x);
    return { r, w };
  }
  if (/^if-/.test(n)) { r.push(d.A); if (d.B !== undefined) r.push(d.B); return { r, w }; }
  if (/^(return|throw|monitor-|packed-switch|sparse-switch|fill-array-data)/.test(n)) { if (d.A !== undefined) r.push(d.A); return { r, w }; }
  if (/^move-result|^move-exception/.test(n)) { w.push(d.A); return { r, w }; }
  if (/^move(-wide|-object)?(\/from16|\/16)?$/.test(n)) { r.push(d.B); w.push(d.A); return { r, w }; }
  if (/^const/.test(n) || n === 'new-instance' || n === 'new-array') { w.push(d.A); return { r, w }; }
  if (n === 'check-cast') { r.push(d.A); w.push(d.A); return { r, w }; }
  if (/^(aget|iget|sget|cmp|neg-|not-|.*-to-|array-length|instance-of)/.test(n)) {
    if (d.B !== undefined) r.push(d.B);
    if (d.C !== undefined) r.push(d.C);
    w.push(d.A);
    return { r, w };
  }
  if (/^(aput|iput)/.test(n)) { r.push(d.A, d.B); if (d.C !== undefined) r.push(d.C); return { r, w }; }
  if (/^sput/.test(n)) { r.push(d.A); return { r, w }; }
  if (/2addr$/.test(n)) { r.push(d.A, d.B); w.push(d.A); return { r, w }; }
  if (d.A !== undefined) {
    // binary ops / lit ops
    r.push(d.A);
    if (d.B !== undefined) r.push(d.B);
    if (d.C !== undefined) r.push(d.C);
    w.push(d.A);
  }
  return { r, w };
}

/* ------------------------------------------------------------- decompiler */

function isGotoInstr(d) {
  return d && (d.op === 0x28 || d.op === 0x29 || d.op === 0x2a);
}

function javaString(s) {
  return JSON.stringify(String(s));
}

function numLit(v) {
  if (typeof v === 'string') return v;
  if (typeof v === 'bigint') return `${v}L`;
  if (Object.is(v, -0)) return '0';
  if (Number.isInteger(v) && !Number.isSafeInteger(v)) return String(v);
  return String(v);
}

class MethodDecompiler {
  constructor(dex, cls, method) {
    this.dex = dex;
    this.cls = cls;
    this.method = method;
    this.isStatic = (method.accessFlags & 0x8) !== 0;
    this.lines = [];
    this.depth = 0;
    this.expr = new Map();      // register -> immutable expression text
    this.fresh = new Map();     // register -> allocated type descriptor
    this.declared = new Set();  // register names declared once
    this.pending = null;        // { text, isResult }
    this.catchNames = 0;
  }

  regName(r) {
    const code = this.code;
    const limit = code.registersSize - code.insSize;
    if (r >= limit) {
      const p = r - limit;
      if (!this.isStatic && p === 0) return 'this';
      if (this.paramAsLocal && this.paramAsLocal.has(r)) return 'v' + r;
      const n = this.isStatic ? p + 1 : p;
      return 'p' + n;
    }
    return 'v' + r;
  }

  r(r) {
    const e = this.expr.get(r);
    return e !== undefined ? e : this.regName(r);
  }

  emit(text, mapLine) {
    const prefix = '  '.repeat(this.depth);
    this.lines.push({ text: prefix + text, pc: mapLine || null });
  }

  materialize(reg) {
    if (!this.expr.has(reg)) return;
    const e = this.expr.get(reg);
    this.expr.delete(reg);
    const name = this.regName(reg);
    if (!this.declared.has(name) && name !== 'this' && !/^p\d+$/.test(name)) {
      this.declared.add(name);
      this.emit(`var ${name} = ${e};`);
    } else {
      this.emit(`${name} = ${e};`);
    }
  }

  /** Same as materialize but maps the line to a bytecode pc. */
  materializeAt(reg, pc) {
    if (!this.expr.has(reg)) return;
    const before = this.lines.length;
    this.materialize(reg);
    if (this.lines.length > before) this.lines[this.lines.length - 1].pc = pc;
  }

  flushPending() {
    if (this.pending && !this.pending.consumed) this.emit(`${this.pending.text};`);
    this.pending = null;
  }

  /** Materialize every cached register expression into assignments. */
  flushExprs() {
    const regs = [...this.expr.keys()].filter(r => this.regName(r) !== 'this');
    for (const r of regs) this.materialize(r);
  }

  /**
   * Materialize and drop cached register expressions at control-flow join
   * points so every register the code later reads has an assigned value.
   */
  clearLocals() {
    this.flushExprs();
    this.fresh.clear();
  }

  /* ---------------------------------------------------- field / call text */

  fieldBase(field) {
    const own = field.class === this.cls.descriptor;
    return own ? '' : javaType(field.class) + '.';
  }

  isFieldRef(d) { return d.name === 'sget' || d.name === 'sput'; }

  /* --------------------------------------------------------- try handling */

  collectTries() {
    let tries = [];
    try { tries = parseTries(this.dex, this.code); } catch (e) { tries = []; }
    // Handler bodies are emitted inside their catch clause and skipped in the
    // linear walk. Determine each handler's extent: from handler pc until the
    // first terminal instruction (return/throw/goto).
    const byPc = this.byPc;
    const ranges = [];
    for (const t of tries) {
      const hs = [...t.handlers.map(h => ({ type: h.type, pc: h.pc })), ...(t.catchAllPc !== null ? [{ type: null, pc: t.catchAllPc }] : [])];
      for (const h of hs) {
        const i = byPc.get(h.pc);
        if (i === undefined) continue;
        // Handler body runs from its entry pc to the first terminal
        // instruction (return/throw/goto), inclusive.
        let e = i;
        while (e < this.instrs.length) {
          const d = this.instrs[e];
          e++;
          if (d.terminal) break;
        }
        if (e <= i) continue;
        ranges.push({ start: this.instrs[i].pc, end: this.instrs[e - 1].pc + this.instrs[e - 1].size, pcIdx: i, endIdx: e, handler: h });
        h.range = ranges[ranges.length - 1];
      }
      t.handlerList = hs;
    }
    this.tries = tries;
    this.handlerRanges = ranges;
    this.renderedHandlers = new Set();
    this.handlerEndByIdx = new Map();
    for (const r of ranges) {
      const prev = this.handlerEndByIdx.get(r.pcIdx);
      if (prev === undefined || prev < r.endIdx) this.handlerEndByIdx.set(r.pcIdx, r.endIdx);
    }
  }

  /* ---------------------------------------------------------- main walk */

  decompile() {
    const method = this.method;
    if (!method.codeOff) return this.signatureOnly();
    this.code = this.dex.getCode(method.codeOff);
    try {
      this.instrs = decodeAll(this.dex, this.code);
    } catch (e) {
      this.error = e.message;
      return this.signatureOnly();
    }
    for (const d of this.instrs) d.endPc = d.pc + d.size;
    for (const d of this.instrs) {
      d.terminal = /^(return|throw)/.test(d.name || '') || (d.name || '').startsWith('goto');
    }
    this.byPc = new Map(this.instrs.map((d, i) => [d.pc, i]));
    this.byPc.set(this.code.insnsSize, this.instrs.length);
    this.findOverwrittenParams();
    this.loops = this.findLoops();
    this.collectTries();
    this.walk(0, this.instrs.length, {});
    // Any handler that was not attached to its try (unusual nesting) is still
    // emitted so no bytecode goes missing.
    for (const r of this.handlerRanges) {
      if (this.renderedHandlers.has(r.handler.pc)) continue;
      this.pending = null;
      this.emit(`// handler ${r.handler.type ? javaType(r.handler.type) : 'catch-all'} at L${r.handler.pc.toString(16).padStart(4, '0')}:`);
      this.depth++;
      const savedCatch = this.currentCatch;
      this.currentCatch = { name: 'e' + (++this.catchNames), type: r.handler.type || 'Throwable' };
      this.walk(r.pcIdx, r.endIdx, { isHandler: true });
      this.currentCatch = savedCatch;
      this.depth--;
    }
    this.flushPending();
    return this.lines;
  }

  /**
   * Param registers that are written before ever being read hold a local, not
   * the argument (javac reuses slots). Name them v<slot> instead of pN.
   */
  findOverwrittenParams() {
    const code = this.code;
    const limit = code.registersSize - code.insSize;
    const reads = new Set(), writes = new Set();
    const firstStart = this.isStatic ? limit : limit + 1;
    const firstEvent = new Map(); // reg -> 'read' | 'write'
    const note = (r, kind) => {
      if (r < firstStart) return;
      if (!firstEvent.has(r)) firstEvent.set(r, kind);
    };
    for (const d of this.instrs) {
      const { r, w } = operandRegs(d);
      for (const x of r) note(x, 'read');
      for (const x of w) note(x, 'write');
    }
    this.paramAsLocal = new Set();
    for (const [reg, kind] of firstEvent) if (kind === 'write') this.paramAsLocal.add(reg);
  }

  /** Header line for methods without code. */
  signatureOnly() {
    this.emit(`// ${this.method.access} ${this.method.name}${this.method.proto.descriptor} has no code` + (this.error ? ` (${this.error})` : ''));
    return this.lines;
  }

  /** Backward branches grouped by head give loop regions [headIdx, endIdx). */
  findLoops() {
    const instrs = this.instrs;
    const byPc = this.byPc;
    const loops = [];
    for (let i = 0; i < instrs.length; i++) {
      const d = instrs[i];
      if (d.target === undefined || d.target >= d.pc) continue;
      const headIdx = byPc.get(d.target);
      if (headIdx === undefined || headIdx > i) continue;
      let lp = loops.find(l => l.headIdx === headIdx);
      if (!lp) { lp = { headIdx, headPc: d.target, endIdx: i + 1, breaks: new Set() }; loops.push(lp); }
      else lp.endIdx = Math.max(lp.endIdx, i + 1);
    }
    for (const lp of loops) {
      lp.breaks = new Set();
      for (let i = lp.headIdx; i < lp.endIdx; i++) {
        const d = instrs[i];
        if (d.target === undefined) continue;
        const ti = byPc.get(d.target);
        if (ti !== undefined && ti >= lp.endIdx) lp.breaks.add(ti);
      }
    }
    loops.sort((a, b) => a.headIdx - b.headIdx || b.endIdx - a.endIdx);
    return loops;
  }

  renderCatch(t, emitStmt) {
    this.clearLocals();
    this.pending = null;
    let any = false;
    for (const h of t.handlerList) {
      const name = 'e' + (++this.catchNames);
      const type = h.type ? javaType(h.type) : 'Throwable';
      const line = `} catch (${type} ${name}) {`;
      this.lines.push({ text: '  '.repeat(this.depth) + line, pc: null });
      any = true;
      this.depth++;
      if (h.range) {
        this.renderedHandlers.add(h.pc);
        const savedCatch = this.currentCatch;
        this.currentCatch = { name, type };
        this.walk(h.range.pcIdx, h.range.endIdx, { isHandler: true });
        this.currentCatch = savedCatch;
      } else {
        this.lines.push({ text: '  '.repeat(this.depth) + `// handler at L${h.pc.toString(16).padStart(4, '0')} not in decoded range`, pc: null });
      }
      this.depth--;
      this.clearLocals();
      this.pending = null;
    }
    this.lines.push({ text: '  '.repeat(this.depth) + '}', pc: null });
  }

  walk(startIdx, endIdx, ctx) {
    const c = ctx || {};
    const followIdx = c.followIdx === undefined ? null : c.followIdx;
    const inLoop = c.inLoop || null;
    const instrs = this.instrs;
    const byPc = this.byPc;
    const emitStmt = (text, pc) => this.emit(text, pc);
    const hex = (v) => 'L' + v.toString(16).padStart(4, '0');

    const triesHere = (c.isHandler ? [] : this.tries).filter(t => {
      const si = byPc.get(t.startPc), ei = byPc.get(t.endPc);
      return si !== undefined && ei !== undefined && si >= startIdx && ei <= endIdx;
    });
    const tryAt = new Map(), tryEndAt = new Map();
    for (const t of triesHere) {
      if (!tryAt.has(t.startPc)) tryAt.set(t.startPc, []);
      tryAt.get(t.startPc).push(t);
      if (!tryEndAt.has(t.endPc)) tryEndAt.set(t.endPc, []);
      tryEndAt.get(t.endPc).push(t);
    }
    const openTries = [];

    let i = startIdx;
    while (i < endIdx) {
      const d = instrs[i];
      const pc = d.pc;

      if (this.pending && !/^move-result/.test(d.name)) this.flushPending();

      // --- a try region ends here: close it and render its handlers inline
      if (tryEndAt.has(pc)) {
        for (const t of tryEndAt.get(pc)) {
          const oi = openTries.indexOf(t);
          if (oi < 0) continue;
          openTries.splice(oi, 1);
          this.depth = Math.max(0, this.depth - 1);
          this.renderCatch(t, emitStmt);
        }
      }

      // --- handler bodies are rendered by renderCatch, not in the linear walk
      if (!c.isHandler && this.handlerEndByIdx.has(i)) {
        i = this.handlerEndByIdx.get(i);
        continue;
      }

      // --- loop head
      if (!c.isHandler) {
        const lp = this.loops.find(l => l.headIdx === i && l.endIdx <= endIdx && l !== inLoop);
        if (lp) {
          this.flushExprs();
          emitStmt(`${hex(lp.headPc)}: while (true) {`, pc);
          this.depth++;
          this.clearLocals();
          this.walk(lp.headIdx, lp.endIdx, { inLoop: lp, followIdx: lp.endIdx });
          this.clearLocals();
          this.depth--;
          emitStmt('}');
          i = lp.endIdx;
          continue;
        }
      }

      // --- try start
      if (tryAt.has(pc)) {
        for (const t of tryAt.get(pc)) {
          emitStmt('try {', pc);
          this.depth++;
          openTries.push(t);
        }
      }

      if (d.payload) { i++; continue; }

      // --- switch tables
      if (d.name === 'packed-switch' || d.name === 'sparse-switch') {
        this.flushExprs();
        const payload = instrs.find(x => x.pc === d.target && x.payload);
        const sw = this.r(d.A);
        if (payload && payload.payload.kind === (d.name === 'packed-switch' ? 'packed' : 'sparse')) {
          const p = payload.payload;
          emitStmt(`switch (${sw}) { // ${d.name} on ${sw}`, pc);
          this.depth++;
          for (let k = 0; k < p.size; k++) {
            const key = p.kind === 'packed' ? p.firstKey + k : p.keys[k];
            emitStmt(`case ${key}: // -> ${hex(pc + p.targets[k])}`);
          }
          emitStmt(`default: // -> ${hex(pc + d.size)}`);
          this.depth--;
          emitStmt('}');
        } else {
          emitStmt(`// ${d.name} ${sw} -> ${hex(d.target)}`, pc);
        }
        i++; continue;
      }

      // --- conditional branches
      if (IF_OPS.has(d.op)) {
        const isZero = d.name.endsWith('z');
        const pos = isZero ? `${this.r(d.A)} ${POS_COND[d.name]}` : `${this.r(d.A)} ${POS_COND[d.name]} ${this.r(d.B)}`;
        const neg = isZero ? `${this.r(d.A)} ${NEG_COND[d.name]}` : `${this.r(d.A)} ${NEG_COND[d.name]} ${this.r(d.B)}`;
        const ti = byPc.get(d.target);
        if (ti !== undefined) this.flushExprs();
        if (ti === undefined) { emitStmt(`// ${d.name} (${pos}) -> ${hex(d.target)} (outside code)`, pc); i++; continue; }
        if (ti === i + 1) { i++; continue; }
        if (ti <= i) {
          if (inLoop && ti >= inLoop.headIdx && ti <= inLoop.endIdx) emitStmt(`if (${pos}) continue;`, pc);
          else emitStmt(`// ${d.name} (${pos}) -> ${hex(d.target)}`, pc);
          i++; continue;
        }
        if (inLoop && (ti === inLoop.endIdx || inLoop.breaks.has(ti))) {
          emitStmt(ti === inLoop.endIdx ? `if (${pos}) break;` : `if (${pos}) break; // jumps to ${hex(d.target)}`, pc);
          i++; continue;
        }
        if (ti === endIdx) {
          emitStmt(`if (${neg}) {`, pc);
          this.depth++;
          this.walk(i + 1, endIdx, { inLoop, followIdx: ti, isHandler: c.isHandler });
          this.clearLocals();
          this.depth--;
          emitStmt('}');
          i = endIdx;
          break;
        }
        // then-block [i+1, ti). A trailing goto past the else-block makes it
        // an if/else whose else-block is [ti, elseEnd).
        let elseEnd = null;
        const last = instrs[ti - 1];
        if (isGotoInstr(last)) {
          const ei = byPc.get(last.target);
          if (ei !== undefined && ei > ti && ei <= endIdx) elseEnd = ei;
        }
        const suppressAt = elseEnd !== null ? ti - 1 : (isGotoInstr(last) && byPc.get(last.target) === ti ? ti - 1 : -1);
        const thenIsEmpty = elseEnd !== null && isGotoInstr(instrs[i + 1]) && i + 2 === ti;
        if (thenIsEmpty) {
          // if (cond) goto T; goto E; T: body  =>  if (cond) { body }
          emitStmt(`if (${pos}) {`, pc);
          this.depth++;
          this.walk(ti, elseEnd, { inLoop, followIdx, isHandler: c.isHandler });
          this.clearLocals();
          this.depth--;
          emitStmt('}');
          i = elseEnd;
          continue;
        }
        emitStmt(`if (${neg}) {`, pc);
        this.depth++;
        this.walk(i + 1, ti, { inLoop, followIdx: elseEnd !== null ? elseEnd : ti, suppressGotoAt: suppressAt, isHandler: c.isHandler });
        this.clearLocals();
        this.depth--;
        if (elseEnd !== null) {
          emitStmt('} else {');
          this.depth++;
          this.walk(ti, elseEnd, { inLoop, followIdx, isHandler: c.isHandler });
          this.clearLocals();
          this.depth--;
          emitStmt('}');
          i = elseEnd;
        } else {
          emitStmt('}');
          i = ti;
        }
        continue;
      }

      // --- unconditional goto
      if (isGotoInstr(d)) {
        const ti = byPc.get(d.target);
        this.flushExprs();
        if (c.suppressGotoAt === i) { i++; continue; }
        if (ti !== undefined && ti === followIdx) { i++; continue; }
        if (inLoop && ti !== undefined && ti === inLoop.endIdx) { emitStmt('break;', pc); i++; continue; }
        if (inLoop && ti !== undefined && inLoop.breaks.has(ti)) { emitStmt(`break; // jumps to ${hex(d.target)}`, pc); i++; continue; }
        if (inLoop && ti !== undefined && ti <= i && ti >= inLoop.headIdx) { emitStmt('continue;', pc); i++; continue; }
        if (ti !== undefined && ti === endIdx) { i++; continue; }
        emitStmt(`// goto ${hex(d.target)}${ti === undefined ? ' (outside range)' : ''}`, pc);
        i++; continue;
      }

      this.statement(d, emitStmt);
      i++;
    }

    // A call whose result nobody consumed belongs to this block, not the
    // enclosing one: flush it before the caller closes its brace.
    if (this.pending) this.flushPending();
    this.flushExprs();

    while (openTries.length) {
      openTries.pop();
      this.depth = Math.max(0, this.depth - 1);
      this.lines.push({ text: '  '.repeat(this.depth) + '}', pc: null });
    }
  }

  /* ------------------------------------------------------- statements */

  statement(d, emitStmt) {
    const name = d.name;
    const pc = d.pc;

    const isMove = /^move(-wide|-object)?(\/from16|\/16)?$/.test(name);
    if (isMove) {
      const src = this.expr.get(d.B);
      if (src !== undefined) this.expr.set(d.A, src);
      else {
        this.expr.delete(d.A);
        // Self move is a no-op
        if (d.A !== d.B) {
          const dst = this.regName(d.A);
          this.emitDeclOrAssign(dst, this.r(d.B), emitStmt, pc);
        }
      }
      return;
    }
    if (name === 'nop') return;
    if (name === 'move-result' || name === 'move-result-wide' || name === 'move-result-object') {
      this.expr.delete(d.A);
      this.fresh.delete(d.A);
      if (this.pending) {
        this.pending.consumed = true;
        const text = this.pending.text;
        this.pending = null;
        this.emitDeclOrAssign(this.regName(d.A), text, emitStmt, pc);
      } else {
        this.emitDeclOrAssign(this.regName(d.A), '/* result */', emitStmt, pc);
      }
      return;
    }
    if (name === 'move-exception') {
      const exName = this.currentCatch ? this.currentCatch.name : 'e';
      this.expr.delete(d.A);
      this.fresh.delete(d.A);
      this.emitDeclOrAssign(this.regName(d.A), exName, emitStmt, pc);
      return;
    }
    if (name === 'return-void') { emitStmt('return;', pc); return; }
    if (name === 'return' || name === 'return-wide' || name === 'return-object') { emitStmt(`return ${this.r(d.A)};`, pc); return; }
    if (name === 'throw') { emitStmt(`throw ${this.r(d.A)};`, pc); return; }
    if (name === 'monitor-enter') { emitStmt(`/* monitor-enter ${this.r(d.A)} */`, pc); return; }
    if (name === 'monitor-exit') { emitStmt(`/* monitor-exit ${this.r(d.A)} */`, pc); return; }

    const isConst = /^const(\/4|\/16|\/high16)?$/.test(name) || name === 'const-string' || name === 'const-string/jumbo' || name === 'const-class';
    if (isConst) {
      const dst = this.regName(d.A);
      // materialize an existing pending expression on this register
      this.expr.delete(d.A);
      let value;
      if (name === 'const-string' || name === 'const-string/jumbo') value = javaString(d.ref.value);
      else if (name === 'const-class') value = javaType(d.ref.value) + '.class';
      else value = numLit(d.lit ?? 0);
      // Assign constants eagerly: a register read in another branch must see
      // a real assignment, never a constant inlined at its use site.
      this.emitDeclOrAssign(dst, value, emitStmt, pc);
      return;
    }
    if (/^const-wide/.test(name)) {
      let value;
      if (name === 'const-wide/high16') value = (BigInt(d.hi16) << 48n).toString() + 'L';
      else value = /^-?\d+$/.test(String(d.lit)) ? d.lit + 'L' : numLit(d.lit);
      this.expr.delete(d.A);
      this.emitDeclOrAssign(this.regName(d.A), value, emitStmt, pc);
      return;
    }

    if (name === 'new-instance') {
      this.fresh.set(d.A, d.ref.value);
      this.expr.delete(d.A);
      return;
    }
    if (name === 'new-array') {
      const type = javaType(d.ref.value).replace(/\[\]$/, '');
      this.emitDeclOrAssign(this.regName(d.A), `new ${type}[${this.r(d.B)}]`, emitStmt, pc);
      return;
    }
    if (name === 'filled-new-array' || name === 'filled-new-array/range') {
      const type = javaType(d.ref.value).replace(/\[\]$/, '');
      const args = d.regs.map(r => this.r(r)).join(', ');
      this.pending = { text: `new ${type}[]{${args}}` };
      return;
    }
    if (name === 'fill-array-data') {
      emitStmt(`/* fill-array-data ${this.r(d.A)} */`, pc);
      return;
    }
    if (name === 'array-length') {
      this.emitDeclOrAssign(this.regName(d.A), `${this.r(d.B)}.length`, emitStmt, pc);
      return;
    }
    if (name === 'check-cast') {
      // cast applies to the register's current value; keep it as a pure expr
      const cast = `((${javaType(d.ref.value)}) ${this.r(d.A)})`;
      this.expr.set(d.A, cast);
      return;
    }
    if (name === 'instance-of') {
      const dst = this.regName(d.A);
      const e = `(${this.r(d.B)} instanceof ${javaType(d.ref.value)})`;
      this.expr.delete(d.A);
      if (!this.declared.has(dst) && !/^p\d+$/.test(dst)) {
        this.declared.add(dst);
        emitStmt(`var ${dst} = ${e};`, pc);
      } else emitStmt(`${dst} = ${e};`, pc);
      return;
    }
    if (/^(aget|aput)/.test(name)) {
      const op = name.startsWith('aget') ? 'get' : 'put';
      const elem = `${this.r(d.B)}[${this.r(d.C)}]`;
      if (op === 'get') {
        this.expr.delete(d.A);
        this.emitDeclOrAssign(this.regName(d.A), elem, emitStmt, pc);
      } else emitStmt(`${elem} = ${this.r(d.A)};`, pc);
      return;
    }
    if (/^i(get|put)/.test(name)) {
      const field = d.ref.value;
      const isGet = name.startsWith('iget');
      const base = this.r(d.B);
      const access = `${base}.${field.name}`;
      if (isGet) {
        this.expr.delete(d.A);
        this.emitDeclOrAssign(this.regName(d.A), access, emitStmt, pc);
      } else {
        emitStmt(`${access} = ${this.r(d.A)};`, pc);
      }
      return;
    }
    if (/^s(get|put)/.test(name)) {
      const field = d.ref.value;
      const isGet = name.startsWith('sget');
      const access = `${this.fieldBase(field)}${field.name}`;
      if (isGet) {
        this.expr.delete(d.A);
        this.emitDeclOrAssign(this.regName(d.A), access, emitStmt, pc);
      } else {
        emitStmt(`${access} = ${this.r(d.A)};`, pc);
      }
      return;
    }
    const invokeMatch = /^invoke-(virtual|super|direct|static|interface)(\/range)?$/.test(name);
    if (invokeMatch || name === 'invoke-polymorphic' || name === 'invoke-polymorphic/range' || name === 'invoke-custom') {
      this.invoke(d, emitStmt);
      return;
    }
    if (name === 'invoke-custom' || name === 'invoke-custom/range') {
      emitStmt(`// invoke-custom (call site ${d.ref.value})`, pc);
      return;
    }
    if (BIN_JAVA[name] || BIN_JAVA[name.replace(/\/2addr$/, '')] || /lit8|lit16|rsub/.test(name)) {
      this.binop(d, emitStmt);
      return;
    }
    if (UNARY_JAVA[name] || CONV_CAST[name]) {
      const op = UNARY_JAVA[name];
      let e;
      if (op) e = `${op}${this.r(d.B)}`;
      else e = `((${CONV_CAST[name]}) ${this.r(d.B)})`;
      this.expr.delete(d.A);
      this.emitDeclOrAssign(this.regName(d.A), e, emitStmt, pc);
      return;
    }
    if (name.startsWith('cmp')) {
      const a = this.r(d.B), b = this.r(d.C);
      const e = name.includes('cmpl') ? `(${a} < ${b} ? -1 : (${a} == ${b} ? 0 : 1))` : `(${a} > ${b} ? 1 : (${a} == ${b} ? 0 : -1))`;
      this.expr.delete(d.A);
      this.emitDeclOrAssign(this.regName(d.A), e, emitStmt, pc);
      return;
    }
    emitStmt(`/* ${name} */`, pc);
  }

  isSimple(text) {
    return /^(this|p\d+|v\d+|-?\d+[lLfFdD]?|".*"|[A-Z][A-Za-z0-9_$]*\.[A-Za-z0-9_$]+)$/.test(text);
  }

  emitDeclOrAssign(dstName, value, emitStmt, pc) {
    if (!this.declared.has(dstName) && dstName !== 'this' && !/^p\d+$/.test(dstName)) {
      this.declared.add(dstName);
      emitStmt(`var ${dstName} = ${value};`, pc);
    } else {
      emitStmt(`${dstName} = ${value};`, pc);
    }
  }

  binop(d, emitStmt) {
    let name = d.name;
    const twoAddr = name.endsWith('/2addr');
    const base = name.replace(/\/2addr$/, '');
    let op, a, b, c;
    if (/lit8|lit16|rsub/.test(base)) {
      const m = base.match(/^(rsub-int|rsub-int\/lit8|add-int\/lit8|add-int\/lit16|sub-int\/lit8|mul-int\/lit8|div-int\/lit8|rem-int\/lit8|and-int\/lit16|or-int\/lit16|xor-int\/lit16|shl-int\/lit8|shr-int\/lit8|ushr-int\/lit8|mul-int\/lit16|div-int\/lit16|rem-int\/lit16|and-int\/lit8|or-int\/lit8|xor-int\/lit8)$/);
      const opName = m ? m[1] : base;
      op = opName.startsWith('rsub') ? '-' : BIN_JAVA[opName.replace(/\/lit(8|16)$/, '').replace('rsub-int', 'sub-int')];
      a = this.r(d.A); b = this.r(d.B); c = numLit(d.lit);
      if (opName.startsWith('rsub')) {
        // rsub-int vA, vB, #lit  =>  vA = lit - vB
        const e = `(${c} - ${b})`;
        this.expr.delete(d.A);
        this.emitDeclOrAssign(this.regName(d.A), e, emitStmt, d.pc);
        return;
      }
      if (d.B === d.A) { a = this.r(d.A); b = this.r(d.B); }
      // fold constants
      const ea = this.expr.get(d.A), eb = this.expr.get(d.B);
      if (/^-?\d+$/.test(String(ea)) && /^-?\d+$/.test(String(eb)) && (op === '+' || op === '-' || op === '*' || op === '&' || op === '|' || op === '^' || op === '<<' || op === '>>' || op === '>>>')) {
        const A = Number(ea), B = Number(eb);
        let v;
        if (op === '+') v = A + B; else if (op === '-') v = A - B; else if (op === '*') v = A * B;
        else if (op === '&') v = A & B; else if (op === '|') v = A | B; else if (op === '^') v = A ^ B;
        else if (op === '<<') v = A << B; else if (op === '>>') v = A >> B; else v = A >>> B;
        this.expr.delete(d.A);
        if (v === 0 || v === 1) this.expr.set(d.A, String(v));
        else this.emitDeclOrAssign(this.regName(d.A), String(v | 0), emitStmt, d.pc);
        return;
      }
      const e = `(${a} ${op} ${c})`;
      this.expr.delete(d.A);
      this.emitDeclOrAssign(this.regName(d.A), e, emitStmt, d.pc);
      return;
    }
    op = BIN_JAVA[base];
    if (!op) { emitStmt(`/* ${name} */`, d.pc); return; }
    if (twoAddr) { a = this.r(d.A); b = this.r(d.A); c = this.r(d.B); }
    else { a = this.r(d.B); b = this.r(d.C); c = null; }
    // constant folding for int binops
    const ea = this.expr.get(twoAddr ? d.A : d.B), eb = this.expr.get(twoAddr ? d.B : d.C);
    if (!twoAddr && /^-?\d+$/.test(String(ea)) && /^-?\d+$/.test(String(eb)) && base.endsWith('-int') && ['+', '-', '*', '&', '|', '^', '<<', '>>', '>>>'].includes(op)) {
      const A = Number(ea), B = Number(eb);
      let v;
      if (op === '+') v = A + B; else if (op === '-') v = A - B; else if (op === '*') v = A * B;
      else if (op === '&') v = A & B; else if (op === '|') v = A | B; else if (op === '^') v = A ^ B;
      else if (op === '<<') v = A << B; else if (op === '>>') v = A >> B; else v = A >>> B;
      this.expr.delete(d.A);
      if (v === 0 || v === 1) this.expr.set(d.A, String(v));
      else this.emitDeclOrAssign(this.regName(d.A), String(v | 0), emitStmt, d.pc);
      return;
    }
    const e = twoAddr ? `(${a} ${op} ${c})` : `(${a} ${op} ${b})`;
    this.expr.delete(d.A);
    this.emitDeclOrAssign(this.regName(d.A), e, emitStmt, d.pc);
  }

  /** Render one call expression and set this.pending for its result. */
  invoke(d, emitStmt) {
    const name = d.name;
    let target, args, receiver = null, callName;
    if (name === 'invoke-polymorphic' || name === 'invoke-polymorphic/range') {
      const proto = d.proto || d.ref?.value;
      const owner = d.ref && d.ref.value;
      callName = owner ? owner.name : 'invokePolymorphic';
      target = owner ? javaType(owner.class) : null;
      args = (d.regs || []).slice(1).map(r => this.r(r));
      if (owner && owner.class === this.cls.descriptor) {
        if (this.isStatic) target = null;
      }
    } else if (name === 'invoke-custom') {
      this.emit(`// invoke-custom (call site ${d.ref ? d.ref.value : '?'})`, d.pc);
      return;
    } else {
      const m = d.ref && d.ref.value;
      if (!m) { this.emit(`// ${name} (unresolved)`, d.pc); return; }
      callName = m.name === '<init>' ? null : m.name;
      const isStaticCall = name.startsWith('invoke-static');
      const isSuper = name.startsWith('invoke-super');
      const all = d.regs || [];
      let argRegs = all;
      if (!isStaticCall) {
        receiver = all[0];
        argRegs = all.slice(1);
      }
      args = argRegs.map(r => this.r(r));
      const cls = javaType(m.class);
      if (m.class === 'Ljava/lang/StringBuilder;' && callName === 'toString') {
        // keep as plain expression text
      }
      if (callName === null) {
        // constructor invocation: `this(...)` chains, everything else on the
        // receiver's own class or an invoke-super is the superclass call.
        if (receiver !== undefined && this.regName(receiver) === 'this') {
          if (m.class === this.cls.descriptor) this.emit(`this(${args.slice(1).join(', ')});`, d.pc);
          else this.emit(`super(${args.slice(1).join(', ')});`, d.pc);
          return;
        }
        if (isSuper) {
          this.emit(`super(${args.slice(1).join(', ')});`, d.pc);
          return;
        }
        if (this.fresh.has(receiver)) {
          const t = javaType(this.fresh.get(receiver));
          const rn = this.regName(receiver);
          this.fresh.delete(receiver);
          this.emitDeclOrAssign(rn, `new ${t}(${args.join(', ')})`, emitStmt, d.pc);
          return;
        }
        this.emit(`${this.r(receiver)}.<init>(${args.join(', ')});`, d.pc);
        return;
      }
      if (isStaticCall) {
        target = m.class === this.cls.descriptor ? null : `${cls}.`;
      } else {
        const recvText = this.r(receiver);
        target = `${recvText}.`;
      }
      callName = callName || m.name;
    }

    const call = `${target || ''}${callName}(${args.join(', ')})`;
    if (target && !name.startsWith('invoke-static')) {
      // receiver already used; result assigned on move-result
    }
    this.pending = { text: call };
  }
}

/* ---------------------------------------------------------- class render */

function methodSignature(cls, m) {
  const isStatic = (m.accessFlags & 0x8) !== 0;
  const isCtor = m.name === '<init>' || m.name === 'constructor';
  const isClinit = m.name === '<clinit>';
  const acc = m.access
    .replace('constructor', '')
    .replace('declared-synchronized', 'synchronized')
    .replace(/\s+/g, ' ').trim();
  if (isClinit) return 'static';
  const ret = isCtor ? '' : javaType(m.proto.returnType) + ' ';
  const params = [];
  let p = 1;
  const paramDescs = m.proto.params;
  let slot = isStatic ? 1 : 1; // p index starts at 1 for the first explicit param in both cases
  for (let i = 0; i < paramDescs.length; i++) {
    const t = paramDescs[i];
    const name = 'p' + (i + 1);
    params.push(`${javaType(t)} ${name}`);
  }
  const name = isCtor ? (simpleName(cls.descriptor).replace(/^.*\$/, '') || 'init') : (isClinit ? '' : m.name);
  if (isCtor) {
    const t = javaType(cls.descriptor);
    const inner = t.includes('$') ? t.slice(t.lastIndexOf('$') + 1) : t;
    const ctorName = /^\d+$/.test(inner) ? 'init' : inner;
    return `${acc} ${ctorName}(${params.join(', ')})`.replace(/\s+/g, ' ').trim();
  }
  if (isClinit) return 'static';
  return `${acc} ${ret}${name}(${params.join(', ')})`.replace(/\s+/g, ' ').trim();
}

function decompileMethod(dex, cls, method, opts) {
  const o = opts || {};
  const sig = methodSignature(cls, method);
  const md = new MethodDecompiler(dex, cls, method);
  let lines = [];
  let error = null;
  try {
    lines = md.decompile();
    if (md.error) error = md.error;
  } catch (e) {
    error = e.message;
    lines = [{ text: `  // decompiler error: ${e.message}`, pc: null }];
  }
  return { signature: sig, lines, error };
}

function decompileClass(dex, cls, opts) {
  const o = opts || {};
  const out = [];
  const acc = accessToString(cls.accessFlags, CLASS_ACC).replace(/\s+/g, ' ').trim();
  const name = simpleName(cls.descriptor).split('/').pop();
  const ext = cls.superclass && cls.superclass !== 'Ljava/lang/Object;' && !cls.interfaces.length ? ` extends ${javaType(cls.superclass)}` : (cls.superclass && cls.superclass !== 'Ljava/lang/Object;' ? ` extends ${javaType(cls.superclass)}` : '');
  const impl = cls.interfaces.length ? ` implements ${cls.interfaces.map(t => javaType(t)).join(', ')}` : '';
  out.push(`// ${simpleName(cls.descriptor)}${cls.sourceFile ? `  (source: ${cls.sourceFile})` : ''}`);
  out.push(`${acc ? acc + ' ' : ''}class ${name}${ext}${impl} {`);
  out.push('');
  for (const f of [...cls.staticFields, ...cls.instanceFields]) {
    const facc = f.accessFlags;
    const parts = [];
    for (const [n, bit] of [['public', 1], ['private', 2], ['protected', 4], ['static', 8], ['final', 0x10], ['volatile', 0x40], ['transient', 0x80]]) if (facc & bit) parts.push(n);
    out.push(`  ${(parts.join(' ') + ' ' + javaType(f.type) + ' ' + f.name + ';').trim()}`);
  }
  if (cls.staticFields.length || cls.instanceFields.length) out.push('');
  const methodIndex = [];
  for (const m of [...cls.directMethods, ...cls.virtualMethods]) {
    const r = decompileMethod(dex, cls, m, o);
    const startLine = out.length + 1;
    out.push(`  ${r.signature} {`);
    for (const l of r.lines) out.push('  ' + l.text);
    out.push('  }');
    out.push('');
    methodIndex.push({
      name: m.name, descriptor: m.descriptor, signature: r.signature,
      line: startLine, endLine: out.length, error: r.error || null,
    });
  }
  out.push('}');
  return {
    text: out.join('\n'),
    methods: [...cls.directMethods, ...cls.virtualMethods].map(m => ({ name: m.name, descriptor: m.descriptor })),
    methodIndex,
  };
}

/** Render every class in a DexFile as Java-like source. */
function toJava(dex, opts) {
  const o = opts || {};
  const filter = o.classes ? new Set(o.classes) : null;
  const classes = [];
  for (const cls of dex.classes) {
    if (filter && !filter.has(cls.descriptor)) continue;
    const r = decompileClass(dex, cls, o);
    classes.push({ descriptor: cls.descriptor, sourceFile: cls.sourceFile, text: r.text });
  }
  return classes;
}

module.exports = {
  decodeAll, parseTries, decompileMethod, decompileClass, toJava, javaType, simpleName, methodSignature, MethodDecompiler,
};
