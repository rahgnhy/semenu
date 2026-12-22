/* ============================================================================
   obf/zip.js - pure-Node ZIP/APK/JAR reader.

   The dumper's old extractor shelled out to PowerShell only because
   Expand-Archive refuses .apk. Reading the central directory directly is
   faster, needs no external process, lets us inflate exactly one entry at a
   time, and works for APK, APKS/XAPK bundles, JAR and plain ZIP alike.
   ========================================================================== */
'use strict';

const fs = require('fs');
const zlib = require('zlib');

const SIG_EOCD = 0x06054b50;
const SIG_EOCD64_LOCATOR = 0x07064b50;
const SIG_EOCD64 = 0x06064b50;
const SIG_CD = 0x02014b50;
const SIG_LOCAL = 0x04034b50;

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** Parse a ZIP64 extended-information extra field into the fields the
 *  central directory marked as 0xFFFFFFFF, in the spec's fixed order. */
function zip64Extra(extra, entry) {
  let p = 0;
  while (p + 4 <= extra.length) {
    const id = extra.readUInt16LE(p);
    const len = extra.readUInt16LE(p + 2);
    if (id === 0x0001) {
      let q = p + 4;
      const end = Math.min(p + 4 + len, extra.length);
      if (entry.size === 0xffffffff && q + 8 <= end) { entry.size = readU64(extra, q); q += 8; }
      if (entry.compressedSize === 0xffffffff && q + 8 <= end) { entry.compressedSize = readU64(extra, q); q += 8; }
      if (entry.localOffset === 0xffffffff && q + 8 <= end) { entry.localOffset = readU64(extra, q); q += 8; }
      if (entry.diskStart === 0xffff && q + 4 <= end) { entry.diskStart = extra.readUInt32LE(q); q += 4; }
      return;
    }
    p += 4 + len;
  }
}

function readU64(buf, off) {
  const lo = buf.readUInt32LE(off);
  const hi = buf.readUInt32LE(off + 4);
  const n = hi * 0x100000000 + lo;
  if (!Number.isSafeInteger(n)) throw new Error('zip64 value exceeds safe integer range');
  return n;
}

class ZipArchive {
  constructor(buf, label) {
    this.buf = buf;
    this.label = label || 'zip';
    this.entries = [];
    this.byName = new Map();
    this.parse();
  }

  parse() {
    const buf = this.buf;
    if (buf.length < 22) throw new Error(`${this.label}: file too small to be a zip`);
    // EOCD is at the end, followed by at most a 65535-byte comment.
    const minPos = Math.max(0, buf.length - 22 - 0xffff);
    let eocd = -1;
    for (let p = buf.length - 22; p >= minPos; p--) {
      if (buf.readUInt32LE(p) === SIG_EOCD) {
        const commentLen = buf.readUInt16LE(p + 20);
        if (p + 22 + commentLen === buf.length) { eocd = p; break; }
      }
    }
    if (eocd < 0) throw new Error(`${this.label}: not a zip (no end-of-central-directory record)`);

    let total = buf.readUInt16LE(eocd + 10);
    let cdSize = buf.readUInt32LE(eocd + 12);
    let cdOffset = buf.readUInt32LE(eocd + 16);

    if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      const loc = eocd - 20;
      if (loc >= 0 && buf.readUInt32LE(loc) === SIG_EOCD64_LOCATOR) {
        const eocd64Off = readU64(buf, loc + 8);
        if (eocd64Off + 56 <= buf.length && buf.readUInt32LE(eocd64Off) === SIG_EOCD64) {
          total = readU64(buf, eocd64Off + 32);
          cdSize = readU64(buf, eocd64Off + 40);
          cdOffset = readU64(buf, eocd64Off + 48);
        }
      }
    }
    if (cdOffset + cdSize > buf.length) throw new Error(`${this.label}: central directory runs past end of file`);

    let p = cdOffset;
    for (let i = 0; i < total; i++) {
      if (p + 46 > buf.length || buf.readUInt32LE(p) !== SIG_CD) {
        throw new Error(`${this.label}: bad central directory entry at ${p}`);
      }
      const nameLen = buf.readUInt16LE(p + 28);
      const extraLen = buf.readUInt16LE(p + 30);
      const commentLen = buf.readUInt16LE(p + 32);
      const entry = {
        name: buf.toString('utf8', p + 46, p + 46 + nameLen),
        flags: buf.readUInt16LE(p + 8),
        method: buf.readUInt16LE(p + 10),
        crc32: buf.readUInt32LE(p + 16),
        compressedSize: buf.readUInt32LE(p + 20),
        size: buf.readUInt32LE(p + 24),
        diskStart: buf.readUInt16LE(p + 34),
        internalAttr: buf.readUInt16LE(p + 36),
        externalAttr: buf.readUInt32LE(p + 38),
        localOffset: buf.readUInt32LE(p + 42),
        index: i,
      };
      if (extraLen) zip64Extra(buf.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen), entry);
      entry.isDirectory = entry.name.endsWith('/');
      this.entries.push(entry);
      // First name wins, matching how zip tools resolve duplicate entries
      // (an APK's later duplicate would be ignored on extract).
      if (!this.byName.has(entry.name)) this.byName.set(entry.name, entry);
      p += 46 + nameLen + extraLen + commentLen;
    }
    // Some writers put a data descriptor and leave the CD method ambiguous;
    // keep only what we can actually decode.
  }

  names() { return this.entries.map(e => e.name); }

  has(name) { return this.byName.has(name); }

  /** Raw (still compressed) bytes plus the payload offset for an entry. */
  rawEntry(entry) {
    const buf = this.buf;
    const off = entry.localOffset;
    if (off + 30 > buf.length || buf.readUInt32LE(off) !== SIG_LOCAL) {
      throw new Error(`${this.label}: bad local header for ${entry.name}`);
    }
    const nameLen = buf.readUInt16LE(off + 26);
    const extraLen = buf.readUInt16LE(off + 28);
    const start = off + 30 + nameLen + extraLen;
    const end = start + entry.compressedSize;
    if (end > buf.length) throw new Error(`${this.label}: ${entry.name} runs past end of file`);
    return buf.subarray(start, end);
  }

  /** Decompress one entry and verify its size and CRC. */
  read(name) {
    const entry = typeof name === 'string' ? this.byName.get(name) : name;
    if (!entry) throw new Error(`${this.label}: no entry ${name}`);
    return this.readEntry(entry);
  }

  readEntry(entry) {
    if (entry.isDirectory) return Buffer.alloc(0);
    if (entry.flags & 0x1) throw new Error(`${this.label}: ${entry.name} is encrypted`);
    const raw = this.rawEntry(entry);
    let out;
    if (entry.method === 0) out = Buffer.from(raw);
    else if (entry.method === 8) out = zlib.inflateRawSync(raw);
    else throw new Error(`${this.label}: ${entry.name} uses unsupported compression method ${entry.method}`);
    if (out.length !== entry.size) {
      throw new Error(`${this.label}: ${entry.name} inflated to ${out.length} bytes, header says ${entry.size}`);
    }
    const crc = crc32(out);
    if (crc !== entry.crc32) {
      throw new Error(`${this.label}: ${entry.name} CRC mismatch (${crc.toString(16)} != ${entry.crc32.toString(16)})`);
    }
    return out;
  }
}

/** Open a zip from a path or an in-memory Buffer. */
function openZip(input, label) {
  if (Buffer.isBuffer(input)) return new ZipArchive(input, label || 'zip');
  if (typeof input === 'string') {
    const buf = fs.readFileSync(input);
    return new ZipArchive(buf, label || input);
  }
  throw new Error('openZip expects a path or Buffer');
}

/** Sniff the ZIP signature without reading the whole archive. */
function isZip(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 4 && buf.readUInt32LE(0) === SIG_LOCAL;
}

/** Write a minimal ZIP (deflate or store per entry) - used by tests and fixtures. */
function createZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, 'utf8');
    const data = Buffer.isBuffer(e.data) ? e.data : Buffer.from(String(e.data), 'utf8');
    const method = e.store ? 0 : 8;
    const body = method === 8 ? zlib.deflateRawSync(data) : data;
    const crc = crc32(data);

    const local = Buffer.alloc(30 + name.length);
    local.writeUInt32LE(SIG_LOCAL, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0x21, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    name.copy(local, 30);

    const central = Buffer.alloc(46 + name.length);
    central.writeUInt32LE(SIG_CD, 0);
    central.writeUInt16LE(0x031e, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x21, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(body.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    name.copy(central, 46);

    locals.push(local, body);
    centrals.push(central);
    offset += local.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(SIG_EOCD, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...locals, cd, eocd]);
}

module.exports = { openZip, createZip, isZip, crc32, ZipArchive };
