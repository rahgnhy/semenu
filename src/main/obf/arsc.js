'use strict';
// Android resources.arsc reader. Extracts the string pools, package/type/key
// names and the resolved resource table (type, config, key, value) so a
// compiled resource table can be read as text. Every offset is bounds-checked.

const RES_STRING_POOL_TYPE = 0x0001;
const RES_TABLE_TYPE = 0x0002;
const RES_TABLE_PACKAGE_TYPE = 0x0200;
const RES_TABLE_TYPE_TYPE = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE = 0x0202;
const RES_TABLE_LIBRARY_TYPE = 0x0203;

const TYPE_NAMES = {
  0x00: 'null', 0x01: 'reference', 0x02: 'attribute', 0x03: 'string', 0x04: 'float',
  0x05: 'dimension', 0x06: 'fraction', 0x07: 'dynamic_ref', 0x08: 'dynamic_attr',
  0x10: 'int_dec', 0x11: 'int_hex', 0x12: 'int_boolean', 0x1c: 'int_color_argb8',
  0x1d: 'int_color_rgb8', 0x1e: 'int_color_argb4', 0x1f: 'int_color_rgb4',
};

function readU16(buf, off) {
  if (off < 0 || off + 2 > buf.length) return 0;
  return buf.readUInt16LE(off);
}
function readU32(buf, off) {
  if (off < 0 || off + 4 > buf.length) return 0;
  return buf.readUInt32LE(off);
}

/** Decode a ResStringPool chunk that starts at `base`. */
function parseStringPool(buf, base) {
  const type = readU16(buf, base);
  if (type !== RES_STRING_POOL_TYPE) throw new Error(`not a string pool at 0x${base.toString(16)}`);
  const headerSize = readU16(buf, base + 2);
  const chunkSize = readU32(buf, base + 4);
  const stringCount = readU32(buf, base + 8);
  const styleCount = readU32(buf, base + 12);
  const flags = readU32(buf, base + 16);
  const stringsStart = readU32(buf, base + 20);
  const stylesStart = readU32(buf, base + 24);
  const utf8 = (flags & 0x100) !== 0;
  const end = Math.min(buf.length, base + chunkSize);
  const offsetsAt = base + headerSize;
  const strings = [];
  let truncated = false;
  for (let i = 0; i < stringCount; i++) {
    const rel = readU32(buf, offsetsAt + i * 4);
    let p = base + stringsStart + rel;
    if (p < 0 || p >= end) { strings.push(''); truncated = true; continue; }
    if (utf8) {
      let len = buf[p++];
      if (len & 0x80) len = ((len & 0x7f) << 8) | buf[p++];
      let byteLen = buf[p++];
      if (byteLen & 0x80) byteLen = ((byteLen & 0x7f) << 8) | buf[p++];
      const stop = Math.min(end, p + byteLen);
      strings.push(buf.toString('utf8', p, stop));
    } else {
      let len = readU16(buf, p); p += 2;
      if (len & 0x8000) { len = ((len & 0x7fff) << 16) | readU16(buf, p); p += 2; }
      const stop = Math.min(end, p + len * 2);
      strings.push(buf.toString('utf16le', p, stop));
    }
  }
  return { headerSize, chunkSize, stringCount, styleCount, flags, utf8, strings, truncated, stylesStart };
}

function formatConfig(buf, off) {
  const size = readU32(buf, off);
  if (size < 4) return 'default';
  const get = (o, n) => buf.subarray(off + o, Math.min(off + o + n, off + size));
  const parts = [];
  if (size >= 8) {
    const mcc = readU16(buf, off + 4); const mnc = readU16(buf, off + 6);
    if (mcc) parts.push(`mcc${mcc}`);
    if (mnc) parts.push(`mnc${mnc}`);
  }
  if (size >= 12) {
    const lang = get(8, 2).toString('latin1').replace(/\0/g, '');
    const country = get(10, 2).toString('latin1').replace(/\0/g, '');
    if (/^[a-z]{2}$/.test(lang)) parts.push(country && /^[A-Za-z0-9]{2,3}$/.test(country) ? `${lang}-r${country}` : lang);
  }
  if (size >= 14) {
    const orient = buf[off + 12];
    const orientNames = { 1: 'port', 2: 'land', 3: 'square' };
    if (orientNames[orient]) parts.push(orientNames[orient]);
  }
  if (size >= 16) {
    const dens = readU16(buf, off + 14);
    const densNames = { 120: 'ldpi', 160: 'mdpi', 213: 'tvdpi', 240: 'hdpi', 320: 'xhdpi', 480: 'xxhdpi', 640: 'xxxhdpi', 65534: 'anydpi', 65535: 'nodpi' };
    if (dens) parts.push(densNames[dens] || `${dens}dpi`);
  }
  if (size >= 20) {
    const kbd = buf[off + 16], nav = buf[off + 17];
    if (kbd) parts.push(`kbd${kbd}`);
    if (nav) parts.push(`nav${nav}`);
  }
  if (size >= 26) {
    const sdk = readU16(buf, off + 24);
    if (sdk) parts.push(`v${sdk}`);
  }
  if (size >= 30) {
    const scrW = readU16(buf, off + 30);
    if (scrW) parts.push(`sw${scrW}dp`);
  }
  if (size >= 34) {
    const scrH = readU16(buf, off + 32);
    if (scrH) parts.push(`${scrH}dp`);
  }
  return parts.length ? parts.join('-') : 'default';
}

function formatValue(buf, globalStrings, dataType, data) {
  switch (dataType) {
    case 0x00: return data === 0 ? '@null' : '@empty';
    case 0x03: return globalStrings[data] != null ? JSON.stringify(globalStrings[data]) : `@string/${data}`;
    case 0x01: return `@0x${(data >>> 0).toString(16).padStart(8, '0')}`;
    case 0x02: return `?0x${(data >>> 0).toString(16).padStart(8, '0')}`;
    case 0x12: return data ? 'true' : 'false';
    case 0x10: return String(data | 0);
    case 0x11: return `0x${(data >>> 0).toString(16)}`;
    case 0x1c: case 0x1d: case 0x1e: case 0x1f: return `#${(data >>> 0).toString(16).padStart(8, '0')}`;
    case 0x04: {
      const f = Buffer.alloc(4); f.writeUInt32LE(data >>> 0, 0);
      return String(f.readFloatLE(0));
    }
    case 0x05: {
      const unit = data & 0xf;
      const units = ['px', 'dp', 'sp', 'pt', 'in', 'mm'];
      return `${(data & 0xffffff00) / 256}${units[unit] || 'px'}`;
    }
    default:
      return `${TYPE_NAMES[dataType] || 'type_0x' + dataType.toString(16)}:0x${(data >>> 0).toString(16)}`;
  }
}

/**
 * Parse a resources.arsc buffer.
 * @returns {{ ok:boolean, package:string, packages:Array, strings:Array, entries:Array, rows:string[], warnings:string[] }}
 */
function decodeArsc(buf) {
  const warnings = [];
  const out = { ok: false, package: '', packages: [], strings: [], entries: [], rows: [], warnings };
  if (!Buffer.isBuffer(buf) || buf.length < 12) { warnings.push('buffer too small for a resource table'); return out; }
  const tableType = readU16(buf, 0);
  if (tableType !== RES_TABLE_TYPE) { warnings.push(`unexpected top-level chunk type 0x${tableType.toString(16)}`); return out; }
  const tableHeader = readU16(buf, 2);
  const tableSize = Math.min(buf.length, readU32(buf, 4));
  const packageCount = readU32(buf, 8);
  let pos = tableHeader;
  let globalStrings = [];
  let stringPoolSeen = false;
  while (pos + 8 <= tableSize) {
    const type = readU16(buf, pos);
    const headerSize = readU16(buf, pos + 2);
    const chunkSize = readU32(buf, pos + 4);
    if (chunkSize < 8 || pos + chunkSize > buf.length) { warnings.push(`chunk 0x${type.toString(16)} at 0x${pos.toString(16)} has invalid size ${chunkSize}`); break; }
    if (type === RES_STRING_POOL_TYPE && !stringPoolSeen) {
      try {
        const pool = parseStringPool(buf, pos);
        globalStrings = pool.strings;
        stringPoolSeen = true;
        if (pool.truncated) warnings.push('some string pool offsets pointed past the chunk');
      } catch (e) { warnings.push('global string pool: ' + e.message); }
    } else if (type === RES_TABLE_PACKAGE_TYPE) {
      const pkg = parsePackage(buf, pos, headerSize, chunkSize, globalStrings, warnings);
      if (pkg) {
        out.packages.push(pkg);
        if (!out.package) out.package = pkg.name;
        for (const e of pkg.entries) out.entries.push(e);
      }
    } else {
      // Other top-level chunks (overlays, staged aliases) are skipped by size.
    }
    pos += chunkSize;
  }
  out.strings = globalStrings;
  out.rows = renderRows(out.entries, globalStrings);
  out.ok = stringPoolSeen || out.packages.length > 0;
  if (packageCount && out.packages.length !== packageCount) {
    warnings.push(`header declares ${packageCount} package(s), parsed ${out.packages.length}`);
  }
  return out;
}

function parsePackage(buf, base, headerSize, chunkSize, globalStrings, warnings) {
  const id = readU32(buf, base + 8);
  let name = '';
  try { name = buf.toString('utf16le', base + 12, base + 12 + 256).replace(/\0.*$/, ''); } catch (e) { /* noop */ }
  // Layout: header(8) + id(4) + name(256) -> typeStrings@268, lastPublicType@272,
  // keyStrings@276, lastPublicKey@280, [typeIdOffset@284].
  const typeStringsOff = readU32(buf, base + 268);
  const keyStringsOff = readU32(buf, base + 276);
  let typeStrings = [];
  let keyStrings = [];
  try { if (typeStringsOff) typeStrings = parseStringPool(buf, base + typeStringsOff).strings; }
  catch (e) { warnings.push(`package ${name || id}: type strings: ${e.message}`); }
  try { if (keyStringsOff) keyStrings = parseStringPool(buf, base + keyStringsOff).strings; }
  catch (e) { warnings.push(`package ${name || id}: key strings: ${e.message}`); }
  const pkg = { id, name, typeStrings, keyStrings, entries: [], typeCount: 0 };
  const end = base + chunkSize;
  let pos = base + headerSize;
  while (pos + 8 <= end) {
    const type = readU16(buf, pos);
    const chHeader = readU16(buf, pos + 2);
    const chSize = readU32(buf, pos + 4);
    if (chSize < 8 || pos + chSize > end) {
      warnings.push(`package ${name || id}: chunk 0x${type.toString(16)} at +0x${(pos - base).toString(16)} has invalid size ${chSize}`);
      break;
    }
    if (type === RES_TABLE_TYPE_TYPE) {
      try { parseType(buf, pos, chHeader, chSize, pkg, typeStrings, keyStrings, globalStrings, warnings); }
      catch (e) { warnings.push(`package ${name || id}: type chunk: ${e.message}`); }
    } else if (type === RES_TABLE_TYPE_SPEC_TYPE) {
      pkg.typeCount++;
    }
    pos += chSize;
  }
  return pkg;
}

function parseType(buf, base, headerSize, chunkSize, pkg, typeStrings, keyStrings, globalStrings, warnings) {
  const typeId = buf[base + 8];
  const flags = buf[base + 9];
  const entryCount = readU32(buf, base + 12);
  const entriesStart = readU32(buf, base + 16);
  const config = formatConfig(buf, base + 20);
  const typeName = typeStrings[typeId - 1] || `type${typeId}`;
  const entryOffsetsAt = base + headerSize;
  const entriesBase = base + entriesStart;
  const end = base + chunkSize;
  const isSparse = (flags & 0x01) !== 0;
  const is16BitOffsets = (flags & 0x02) !== 0;
  let unresolved = 0;
  for (let i = 0; i < entryCount; i++) {
    let entryIndex = i;
    let rel = 0xffffffff;
    if (isSparse) {
      const p = entryOffsetsAt + i * 4;
      if (p + 4 > end) break;
      entryIndex = readU16(buf, p);
      rel = readU16(buf, p + 2) * 4;
    } else if (is16BitOffsets) {
      const p = entryOffsetsAt + i * 2;
      if (p + 2 > end) break;
      rel = readU16(buf, p) * 4;
    } else {
      const p = entryOffsetsAt + i * 4;
      if (p + 4 > end) break;
      rel = readU32(buf, p);
    }
    if (rel === 0xffffffff) continue;
    const e = entriesBase + rel;
    if (e + 8 > end) { unresolved++; continue; }
    const entrySize = readU16(buf, e);
    const entryFlags = readU16(buf, e + 2);
    const keyIndex = readU32(buf, e + 4);
    const key = keyStrings[keyIndex] != null ? keyStrings[keyIndex] : `key${keyIndex}`;
    const fullKey = `${typeName}/${key}`;
    if (entryFlags & 0x0001) {
      // Complex (bag) entry: map of parent -> value pairs.
      let p = e + entrySize;
      const parent = readU32(buf, e + 8);
      const count = readU32(buf, e + 12);
      const pairs = [];
      p = e + entrySize + 12;
      for (let k = 0; k < count && p + 12 <= end; k++, p += 12) {
        const mapName = readU32(buf, p);
        const mapType = buf[p + 7];
        const mapData = readU32(buf, p + 8);
        const attrName = mapName === 0x01000000 ? 'parent' : `0x${(mapName >>> 0).toString(16)}`;
        pairs.push(`${attrName}=${formatValue(buf, globalStrings, mapType, mapData)}`);
      }
      pkg.entries.push({ key: fullKey, type: typeName, name: key, config, kind: 'complex', value: `{${pairs.join(', ')}}`, entryIndex });
    } else {
      const v = e + entrySize;
      if (v + 8 > end) { unresolved++; continue; }
      const dataType = buf[v + 3];
      const data = readU32(buf, v + 4);
      const value = formatValue(buf, globalStrings, dataType, data);
      pkg.entries.push({ key: fullKey, type: typeName, name: key, config, kind: TYPE_NAMES[dataType] || 'value', value, entryIndex });
    }
  }
  if (unresolved) warnings.push(`package ${pkg.name || pkg.id}: ${unresolved} ${typeName} entr${unresolved === 1 ? 'y' : 'ies'} pointed outside the chunk`);
}

function renderRows(entries) {
  // Group by type then key; default config first.
  const sorted = entries.slice().sort((a, b) => (a.type + '/' + a.name).localeCompare(b.type + '/' + b.name) || (a.config === 'default' ? -1 : b.config === 'default' ? 1 : a.config.localeCompare(b.config)));
  return sorted.map(e => `${e.key}${e.config === 'default' ? '' : ' [' + e.config + ']'} = ${e.value}`);
}

module.exports = { decodeArsc, formatConfig, formatValue, parseStringPool };
