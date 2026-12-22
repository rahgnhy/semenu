/* ============================================================================
   obf/axml.js - Android binary XML (AXML) decoder.

   AndroidManifest.xml and compiled resource XML ship in the chunked binary
   format (string pool, resource map, elements, attributes). This reads it and
   renders real XML, preserving namespaces and typed values (reference,
   boolean, int, color, dimension, raw string).
   ========================================================================== */
'use strict';

const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_TYPE = 0x0003;
const RES_XML_START_NAMESPACE = 0x0100;
const RES_XML_END_NAMESPACE = 0x0101;
const RES_XML_START_ELEMENT = 0x0102;
const RES_XML_END_ELEMENT = 0x0103;
const RES_XML_CDATA = 0x0104;
const RES_XML_RESOURCE_MAP = 0x0180;

function readStringPool(buf, start) {
  const headerSize = buf.readUInt16LE(start + 2);
  const stringCount = buf.readUInt32LE(start + 8);
  const styleCount = buf.readUInt32LE(start + 12);
  const flags = buf.readUInt32LE(start + 16);
  const stringsStart = buf.readUInt32LE(start + 20);
  const utf8 = (flags & 0x100) !== 0;
  const offsetsStart = start + headerSize;
  const stringsBase = start + stringsStart;
  const strings = [];
  for (let i = 0; i < stringCount; i++) {
    const off = buf.readUInt32LE(offsetsStart + i * 4);
    let p = stringsBase + off;
    if (utf8) {
      let len = buf[p++];
      if (len & 0x80) len = ((len & 0x7f) << 8) | buf[p++];
      let blen = buf[p++];
      if (blen & 0x80) blen = ((blen & 0x7f) << 8) | buf[p++];
      strings.push(buf.toString('utf8', p, p + blen));
    } else {
      let len = buf.readUInt16LE(p); p += 2;
      if (len & 0x8000) { len = ((len & 0x7fff) << 16) | buf.readUInt16LE(p); p += 2; }
      strings.push(buf.toString('utf16le', p, p + len * 2));
    }
  }
  return { strings, styleCount, flags, utf8, headerSize };
}

function typeName(t) {
  switch (t) {
    case 0x00: return 'null';
    case 0x01: return 'reference';
    case 0x02: return 'attribute';
    case 0x03: return 'string';
    case 0x04: return 'float';
    case 0x05: return 'dimension';
    case 0x06: return 'fraction';
    case 0x10: return 'int';
    case 0x11: return 'hex';
    case 0x12: return 'boolean';
    case 0x1c: return 'color';
    case 0x1d: return 'color';
    default: return `type-0x${t.toString(16)}`;
  }
}

function renderTypedValue(dataType, data, raw, strings) {
  switch (dataType) {
    case 0x00: return 'null';
    case 0x01: return `@0x${(data >>> 0).toString(16).padStart(8, '0')}`;
    case 0x02: return `?0x${(data >>> 0).toString(16).padStart(8, '0')}`;
    case 0x03: return JSON.stringify(strings[data] ?? '');
    case 0x04: {
      const b = Buffer.alloc(4); b.writeUInt32LE(data >>> 0);
      return String(b.readFloatLE(0));
    }
    case 0x05: return String(data >>> 0);
    case 0x06: return String(data >>> 0);
    case 0x10: return String(data | 0);
    case 0x11: return `0x${(data >>> 0).toString(16)}`;
    case 0x12: return data !== 0 ? 'true' : 'false';
    case 0x1c: case 0x1d: return `#${(data >>> 0).toString(16).padStart(8, '0')}`;
    default:
      if (raw !== 0xffffffff) return JSON.stringify(strings[raw] ?? '');
      return `0x${(data >>> 0).toString(16)}`;
  }
}

/** Decode a compiled Android XML buffer into text. */
function decodeAxml(buf, opts) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) throw new Error('AXML: file too small');
  if (buf.readUInt16LE(0) !== RES_XML_TYPE) throw new Error(`AXML: unexpected root chunk 0x${buf.readUInt16LE(0).toString(16)}`);
  const total = Math.min(buf.readUInt32LE(4), buf.length);
  let p = buf.readUInt16LE(2);
  let strings = [];
  let resMap = [];
  const nsByUri = new Map();
  const root = { type: 'root', children: [] };
  let cur = root;
  const o = opts || {};

  while (p + 8 <= total) {
    const type = buf.readUInt16LE(p);
    const headerSize = buf.readUInt16LE(p + 2);
    const size = buf.readUInt32LE(p + 4);
    if (size < 8 || p + size > buf.length) throw new Error(`AXML: chunk 0x${type.toString(16)} at 0x${p.toString(16)} has bad size ${size}`);
    if (type === RES_STRING_POOL_TYPE) {
      strings = readStringPool(buf, p).strings;
    } else if (type === RES_XML_RESOURCE_MAP) {
      resMap = [];
      for (let q = p + headerSize; q + 4 <= p + size; q += 4) resMap.push(buf.readUInt32LE(q));
    } else if (type === RES_XML_START_NAMESPACE) {
      const prefixIdx = buf.readUInt32LE(p + 16);
      const uriIdx = buf.readUInt32LE(p + 20);
      nsByUri.set(strings[uriIdx] || '', strings[prefixIdx] || '');
    } else if (type === RES_XML_END_NAMESPACE) {
      const uriIdx = buf.readUInt32LE(p + 20);
      nsByUri.delete(strings[uriIdx] || '');
    } else if (type === RES_XML_START_ELEMENT) {
      const nsIdx = buf.readUInt32LE(p + 16);
      const nameIdx = buf.readUInt32LE(p + 20);
      const attrStart = buf.readUInt16LE(p + 24);
      const attrSize = buf.readUInt16LE(p + 26);
      const attrCount = buf.readUInt16LE(p + 28);
      const node = {
        type: 'element',
        nsUri: nsIdx === 0xffffffff ? '' : (strings[nsIdx] || ''),
        name: strings[nameIdx] || `@${nameIdx}`,
        attrs: [],
        children: [],
      };
      // attrExt begins after the 16-byte node header (line, comment, ns, name).
      const q = p + 16 + attrStart;
      for (let i = 0; i < attrCount; i++) {
        const base = q + i * attrSize;
        const ansIdx = buf.readUInt32LE(base);
        const anameIdx = buf.readUInt32LE(base + 4);
        const rawIdx = buf.readUInt32LE(base + 8);
        const dataType = buf.readUInt8(base + 15);
        const data = buf.readUInt32LE(base + 16);
        const resId = i < resMap.length ? resMap[i] : 0;
        node.attrs.push({
          nsUri: ansIdx === 0xffffffff ? '' : (strings[ansIdx] || ''),
          name: strings[anameIdx] || `@${anameIdx}`,
          value: renderTypedValue(dataType, data, rawIdx, strings),
          raw: rawIdx === 0xffffffff ? null : (strings[rawIdx] ?? null),
          type: typeName(dataType),
          resId,
        });
      }
      cur.children.push(node);
      node.parent = cur;
      cur = node;
    } else if (type === RES_XML_END_ELEMENT) {
      cur = cur.parent || root;
    } else if (type === RES_XML_CDATA) {
      const dataIdx = buf.readUInt32LE(p + 16);
      cur.children.push({ type: 'text', value: strings[dataIdx] || '' });
    }
    p += size;
  }

  const prefixOf = (uri) => nsByUri.get(uri) || '';
  const lines = [];
  const indent = d => '  '.repeat(d);
  const render = (node, depth) => {
    if (node.type === 'text') {
      lines.push(`${indent(depth)}<!-- ${node.value} -->`);
      return;
    }
    const elems = node.children.filter(c => c.type === 'element');
    const texts = node.children.filter(c => c.type === 'text');
    if (node.type === 'element') {
      const prefix = node.nsUri ? prefixOf(node.nsUri) : '';
      const tag = prefix ? `${prefix}:${node.name}` : node.name;
      const attrs = node.attrs.map(a => {
        const ap = a.nsUri ? prefixOf(a.nsUri) : '';
        return ` ${ap ? ap + ':' : ''}${a.name}=${a.value}`;
      }).join('');
      if (!elems.length && !texts.length) {
        lines.push(`${indent(depth)}<${tag}${attrs} />`);
        return;
      }
      lines.push(`${indent(depth)}<${tag}${attrs}>`);
      for (const t of texts) render(t, depth + 1);
      for (const c of elems) render(c, depth + 1);
      lines.push(`${indent(depth)}</${tag}>`);
      return;
    }
    for (const c of node.children) render(c, depth);
  };
  render(root, 0);
  return { xml: lines.join('\n') + (lines.length ? '\n' : ''), strings, resourceMap: resMap, namespaces: Object.fromEntries(nsByUri) };
}

module.exports = { decodeAxml, readStringPool, RES_XML_TYPE };
