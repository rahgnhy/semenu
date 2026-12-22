/* ============================================================================
   obf/elf.js - ELF32/ELF64 reader for native libraries.

   Android native code is where the interesting symbols live: JNI exports
   (Java_*), engine entry points, and the UE4/Unity/Godot runtime surface. This
   reads section headers, the symbol tables (.symtab and .dynsym), the dynamic
   entries (NEEDED/SONAME/RUNPATH) and PT_INTERP. No assumptions about arch
   beyond endianness and class.
   ========================================================================== */
'use strict';

const SHT = { NULL: 0, PROGBITS: 1, SYMTAB: 2, STRTAB: 3, DYNAMIC: 6, DYNSYM: 11 };
const STB = { LOCAL: 0, GLOBAL: 1, WEAK: 2, GNU_UNIQUE: 10 };
const STT = { NOTYPE: 0, OBJECT: 1, FUNC: 2, SECTION: 3, FILE: 4, COMMON: 5, TLS: 6, GNU_IFUNC: 10 };

function parseElf(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 52) throw new Error('ELF: file too small');
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) throw new Error('ELF: bad magic');
  const bits = buf[4] === 2 ? 64 : buf[4] === 1 ? 32 : 0;
  if (!bits) throw new Error('ELF: unknown class');
  const little = buf[5] === 1;
  if (!little && buf[5] !== 2) throw new Error('ELF: unknown endianness');

  const u16 = o => little ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  const u32 = o => little ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const u64 = o => {
    if (bits === 32) return u32(o);
    const lo = u32(o + (little ? 0 : 4));
    const hi = u32(o + (little ? 4 : 0));
    return hi * 0x100000000 + lo;
  };

  const header = {
    bits,
    little,
    class: bits === 64 ? 'ELF64' : 'ELF32',
    type: u16(16),
    machine: u16(18),
    version: u32(20),
    entry: bits === 64 ? u64(24) : u32(24),
    phoff: bits === 64 ? u64(32) : u32(28),
    shoff: bits === 64 ? u64(40) : u32(32),
    flags: bits === 64 ? u32(48) : u32(36),
    ehsize: u16(bits === 64 ? 52 : 40),
    phentsize: u16(bits === 64 ? 54 : 42),
    phnum: u16(bits === 64 ? 56 : 44),
    shentsize: u16(bits === 64 ? 58 : 46),
    shnum: u16(bits === 64 ? 60 : 48),
    shstrndx: u16(bits === 64 ? 62 : 50),
  };

  const sections = [];
  if (header.shoff && header.shoff + header.shnum * header.shentsize <= buf.length && header.shnum < 65535) {
    const raw = [];
    for (let i = 0; i < header.shnum; i++) {
      const o = header.shoff + i * header.shentsize;
      if (bits === 64) {
        raw.push({
          nameOff: u32(o), type: u32(o + 4), flags: u64(o + 8), addr: u64(o + 16),
          offset: u64(o + 24), size: u64(o + 32), link: u32(o + 40), info: u32(o + 44),
          addralign: u64(o + 48), entsize: u64(o + 56),
        });
      } else {
        raw.push({
          nameOff: u32(o), type: u32(o + 4), flags: u32(o + 8), addr: u32(o + 12),
          offset: u32(o + 16), size: u32(o + 20), link: u32(o + 24), info: u32(o + 28),
          addralign: u32(o + 32), entsize: u32(o + 36),
        });
      }
    }
    const shstr = raw[header.shstrndx];
    const strAt = (sec, off) => {
      if (!sec || off >= sec.size) return '';
      const start = sec.offset + off;
      let end = start;
      const max = Math.min(buf.length, sec.offset + sec.size);
      while (end < max && buf[end] !== 0) end++;
      return buf.toString('utf8', start, end);
    };
    for (const r of raw) {
      sections.push({
        name: shstr ? strAt(shstr, r.nameOff) : '',
        type: r.type, flags: r.flags, addr: r.addr, offset: r.offset, size: r.size,
        link: r.link, info: r.info, entsize: r.entsize,
      });
    }
  }

  // Program headers (PT_INTERP, PT_LOAD for vaddr mapping).
  const segments = [];
  if (header.phoff && header.phnum && header.phoff + header.phnum * header.phentsize <= buf.length) {
    for (let i = 0; i < Math.min(header.phnum, 512); i++) {
      const o = header.phoff + i * header.phentsize;
      if (bits === 64) {
        segments.push({ type: u32(o), flags: u32(o + 4), offset: u64(o + 8), vaddr: u64(o + 16), filesz: u64(o + 32), memsz: u64(o + 40) });
      } else {
        segments.push({ type: u32(o), offset: u32(o + 4), vaddr: u32(o + 8), filesz: u32(o + 16), memsz: u32(o + 20), flags: u32(o + 24) });
      }
    }
  }
  const PT_LOAD = 1, PT_INTERP = 3;
  let interpreter = '';
  for (const s of segments) {
    if (s.type === PT_INTERP && s.offset + s.filesz <= buf.length) {
      const raw = buf.toString('latin1', s.offset, s.offset + s.filesz);
      interpreter = raw.replace(/\0.*$/, '');
    }
  }
  const vaddrToOff = (addr) => {
    for (const s of segments) {
      if (s.type === PT_LOAD && addr >= s.vaddr && addr < s.vaddr + s.filesz) return s.offset + (addr - s.vaddr);
    }
    return -1;
  };

  // Symbol tables.
  const symbols = [];
  let dynamic = { needed: [], soname: '', rpath: '', runpath: '' };
  const readStr = (sec, off) => {
    if (!sec || off >= sec.size) return '';
    const start = sec.offset + off;
    let end = start;
    const max = Math.min(buf.length, sec.offset + sec.size);
    while (end < max && buf[end] !== 0) end++;
    return buf.toString('utf8', start, end);
  };
  let symtabCount = 0, dynsymCount = 0;
  for (const sec of sections) {
    if (sec.type === SHT.DYNAMIC) {
      const strSec = sections[sec.link];
      const entsize = sec.entsize || (bits === 64 ? 16 : 8);
      const is64 = bits === 64;
      for (let o = sec.offset; o + entsize <= sec.offset + sec.size && o + entsize <= buf.length; o += entsize) {
        let tag, val;
        if (is64) {
          tag = little ? buf.readBigInt64LE(o) : buf.readBigInt64BE(o);
          val = little ? buf.readBigUInt64LE(o + 8) : buf.readBigUInt64BE(o + 8);
          tag = Number(tag); val = Number(val);
        } else {
          tag = little ? buf.readInt32LE(o) : buf.readInt32BE(o);
          val = little ? buf.readUInt32LE(o + 4) : buf.readUInt32BE(o + 4);
        }
        if (tag === 0) break;
        if (tag === 1) dynamic.needed.push(readStr(strSec, val));
        else if (tag === 14) dynamic.soname = readStr(strSec, val);
        else if (tag === 15) dynamic.rpath = readStr(strSec, val);
        else if (tag === 29) dynamic.runpath = readStr(strSec, val);
      }
      continue;
    }
    if (sec.type !== SHT.SYMTAB && sec.type !== SHT.DYNSYM) continue;
    const strSec = sections[sec.link];
    const is64 = bits === 64;
    const defaultEnt = is64 ? 24 : 16;
    const entsize = sec.entsize || defaultEnt;
    if (sec.size > 64 * 1024 * 1024) continue; // defensive
    for (let o = sec.offset; o + entsize <= sec.offset + sec.size && o + entsize <= buf.length; o += entsize) {
      let nameOff, info, other, shndx, value, size;
      if (is64) {
        nameOff = u32(o); info = buf[o + 4]; other = buf[o + 5]; shndx = u16(o + 6);
        value = u64(o + 8); size = u64(o + 16);
      } else {
        nameOff = u32(o); value = u32(o + 4); size = u32(o + 8);
        info = buf[o + 12]; other = buf[o + 13]; shndx = u16(o + 14);
      }
      if (!nameOff && !value) continue;
      const name = readStr(strSec, nameOff);
      if (!name) continue;
      const bind = info >> 4;
      const type = info & 0xf;
      symbols.push({
        name, value, size, bind, type, shndx,
        table: sec.type === SHT.SYMTAB ? 'symtab' : 'dynsym',
        defined: shndx !== 0,
      });
      if (sec.type === SHT.SYMTAB) symtabCount++; else dynsymCount++;
    }
  }

  const bindName = b => STB[b] ? Object.keys(STB)[Object.values(STB).indexOf(b)] : String(b);
  const typeName = t => STT[t] ? Object.keys(STT)[Object.values(STT).indexOf(t)] : String(t);
  for (const s of symbols) { s.bindName = bindName(s.bind); s.typeName = typeName(s.type); }
  // Most interesting first for listings: defined code, address ascending.
  symbols.sort((a, b) => (a.value - b.value) || a.name.localeCompare(b.name));

  return {
    header, sections, segments, symbols, dynamic, interpreter,
    vaddrToOff,
    section(name) { return sections.find(s => s.name === name); },
    counts: { sections: sections.length, symbols: symbols.length, symtab: symtabCount, dynsym: dynsymCount },
  };
}

/** Render a symbol table as `addr bind type size name`, like nm -D. */
function symbolsToText(symbols, opts) {
  const o = opts || {};
  const onlyDefined = o.onlyDefined !== false;
  const onlyCode = !!o.onlyCode;
  const lines = [];
  for (const s of symbols) {
    if (onlyDefined && !s.defined) continue;
    if (onlyCode && s.type !== STT.FUNC && s.type !== STT.GNU_IFUNC) continue;
    const t = s.type === STT.FUNC || s.type === STT.GNU_IFUNC ? 'T' : s.type === STT.OBJECT ? 'D' : s.type === STT.NOTYPE ? 'N' : '?';
    lines.push(`${s.value.toString(16).padStart(16, '0')} ${t} ${String(s.size).padStart(8)} ${s.name}`);
  }
  return lines.join('\n') + (lines.length ? '\n' : '');
}

module.exports = { parseElf, symbolsToText, STB, STT };
