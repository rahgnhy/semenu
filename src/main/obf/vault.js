/* ============================================================================
   obf/vault.js - SE-MENU vault (.obf): one-file protected package.

   Layout:  "SMOB" | version u8 | flags u8 | keyLen u8 | reserved u8 |
            originalSize u32 | payloadCrc32 u32 | key[keyLen] | payload
   Payload = deflateRaw( xor(original, key) ). The stub written next to a
   packaged file decodes it on demand - it never auto-executes.
   ========================================================================== */
'use strict';

const fs = require('fs');
const zlib = require('zlib');
const path = require('path');
const crypto = require('crypto');
const { crc32 } = require('./zip');

const MAGIC = Buffer.from('SMOB', 'latin1');
const VERSION = 1;
const FLAG_DEFLATE = 1;
const FLAG_XOR = 2;

function xorBuf(buf, key) {
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ key[i % key.length];
  return out;
}

function makeKey(seed) {
  const h = crypto.createHash('sha256').update(String(seed)).digest();
  return h.subarray(0, 32);
}

/** Pack a buffer (or file) into a vault buffer. */
function vaultEncode(input, opts) {
  const o = opts || {};
  const data = Buffer.isBuffer(input) ? input : fs.readFileSync(input);
  const key = o.key ? Buffer.from(o.key) : makeKey(o.seed || crypto.randomBytes(16).toString('hex'));
  if (!key.length || key.length > 255) throw new Error('vault: key must be 1..255 bytes');
  const xored = xorBuf(data, key);
  const payload = zlib.deflateRawSync(xored, { level: 9 });
  const header = Buffer.alloc(16 + key.length);
  MAGIC.copy(header, 0);
  header[4] = VERSION;
  header[5] = FLAG_DEFLATE | FLAG_XOR;
  header[6] = key.length;
  header[7] = 0;
  header.writeUInt32LE(data.length, 8);
  header.writeUInt32LE(crc32(data), 12);
  key.copy(header, 16);
  return Buffer.concat([header, payload]);
}

function vaultDecode(buf) {
  if (!Buffer.isBuffer(buf)) buf = fs.readFileSync(buf);
  if (buf.length < 17 || buf.toString('latin1', 0, 4) !== 'SMOB') throw new Error('vault: bad magic');
  const version = buf[4];
  if (version !== VERSION) throw new Error(`vault: unsupported version ${version}`);
  const flags = buf[5];
  const keyLen = buf[6];
  const size = buf.readUInt32LE(8);
  const wantCrc = buf.readUInt32LE(12);
  const key = buf.subarray(16, 16 + keyLen);
  const payload = buf.subarray(16 + keyLen);
  let data = (flags & FLAG_DEFLATE) ? zlib.inflateRawSync(payload) : Buffer.from(payload);
  if (flags & FLAG_XOR) data = xorBuf(data, key);
  if (data.length !== size) throw new Error(`vault: size mismatch (${data.length} != ${size})`);
  const got = crc32(data);
  if (got !== wantCrc) throw new Error(`vault: crc mismatch (${got.toString(16)} != ${wantCrc.toString(16)})`);
  return data;
}

/** Self-decoding stub; the payload stays inert until the host calls decode(). */
function vaultStub(vaultBuf, name) {
  const b64 = vaultBuf.toString('base64');
  return `/* SE-MENU vault stub for ${JSON.stringify(name || 'payload')}
   The original file is deflate+XOR packed. decode() returns a Buffer;
   Node callers can write it to disk and open it. Nothing runs on load. */
'use strict';
var __SMOB_DATA = ${JSON.stringify(b64)};
function decode() {
  var zlib = require('zlib');
  var buf = Buffer.from(__SMOB_DATA, 'base64');
  if (buf.toString('latin1', 0, 4) !== 'SMOB') throw new Error('not a SE-MENU vault');
  var keyLen = buf[6];
  var key = buf.subarray(16, 16 + keyLen);
  var flags = buf[5];
  var size = buf.readUInt32LE(8);
  var payload = buf.subarray(16 + keyLen);
  var data = (flags & 1) ? zlib.inflateRawSync(payload) : payload;
  if (flags & 2) {
    var out = Buffer.alloc(data.length);
    for (var i = 0; i < data.length; i++) out[i] = data[i] ^ key[i % key.length];
    data = out;
  }
  if (data.length !== size) throw new Error('vault size mismatch');
  return data;
}
module.exports = { decode: decode, data: __SMOB_DATA };
`;
}

module.exports = { vaultEncode, vaultDecode, vaultStub, MAGIC };
