/* ============================================================================
   il2cpp-gmw.js - recover stock IL2CPP v31 metadata from a Gilla GMW build.

   Two layers sit between the APK and the metadata Il2CppDumper can read:

   GMW1 (the file in the APK, magic "GMW1"):
     a 0x34-byte header (chunk size, plaintext length, chunk count, 24-byte
     salt), then the plaintext split into ChaCha20-Poly1305 chunks. Each chunk
     uses nonce = 0x00000000 || le32(i) || 0x00000000 and a 60-byte AAD made of
     the 0x34-byte header, le32(i) and four zero bytes; a final tag
     authenticates an empty plaintext with nonce le32(chunkCount)@4 and the
     header as AAD. The 32-byte key is bound to the APK signing certificate:

       K_vm   = 32 bytes produced by a bytecode VM in libgmw.so (the rodata
                program is XORed with a 16-byte key table and interpreted
                against two 256-byte substitution tables)
       ctx    = HKDF-SHA256(ikm = K_vm,  salt = sha256(cert DER),
                            info = "GillaMetaWrap cert-bind v1")
       subkey = HKDF-SHA256(ikm = ctx,   salt = header salt,
                            info = "GillaMetaWrap v1")

   GMW2 (the GMW1 plaintext):
     a 0x318-byte encrypted header of 66 {count, offset, size} descriptors,
     then tables encrypted with a xorshift64 keystream plus an S-box read from
     libil2cpp.so. Table offsets carry a per-table bias; encrypted tables use
     per-table seeds. Rows are stock IL2CPP v31 structures with narrowed index
     fields, so the converter widens them back into stock v31 sections.

   Both profiles are pinned to the observed Gilla build. Every step that
   depends on a pinned constant checks the data it produces; if a check fails
   the converter throws with the files and bytes that disagreed, never a
   partial or guessed metadata file.
   ========================================================================== */
'use strict';

const fs = require('fs');
const crypto = require('crypto');
const { parseElf } = require('./obf/elf');
const { assemble, STOCK_ORDER } = require('./il2cpp-decrypt');

/* ----------------------------------------------------------- GMW1 profile */

const GMW1_PROFILE = {
  id: 'gilla-gmw1',
  label: 'Gilla GMW1 metadata wrapper (cert-bound ChaCha20-Poly1305 chunks)',
  magic: 'GMW1',
  headerSize: 0x34,
  saltSize: 24,
  tagSize: 16,
  infoCtx: 'GillaMetaWrap cert-bind v1',
  infoSubkey: 'GillaMetaWrap v1',
  /* libgmw.so read-only image (VA == file offset for this 25,000-byte lib;
     addresses are read through the ELF program headers, not assumed). */
  vm: {
    keyTable: { va: 0xd50, size: 16 },
    jumpTable: { va: 0x12a4, size: 24 },
    jumpBase: 0x12a4,
    program: { va: 0x12bc, size: 0x905 },
    sub0: { va: 0x1bc4, size: 256 },
    sub1: { va: 0x1cc4, size: 256 },
    opMap: { va: 0x1dc4, size: 256 },
  },
};

function isGmw1Wrapper(meta) {
  return Buffer.isBuffer(meta) && meta.length >= GMW1_PROFILE.headerSize &&
    meta[0] === 0x47 && meta[1] === 0x4d && meta[2] === 0x57 && meta[3] === 0x31;
}

function readU64At(fd, offset, len) {
  const b = Buffer.alloc(len);
  let done = 0;
  while (done < len) {
    const n = fs.readSync(fd, b, done, len - done, offset + done);
    if (!n) throw new Error('unexpected end of APK while reading offset ' + (offset + done));
    done += n;
  }
  return b;
}

function lpAt(block, off, limit, what) {
  if (off + 4 > limit) throw new Error('APK signing block truncated at ' + what);
  const len = block.readUInt32LE(off);
  if (off + 4 + len > limit) throw new Error('APK signing block ' + what + ' overruns its parent (' + len + ' bytes)');
  return { start: off + 4, len, next: off + 4 + len };
}

function firstCertificate(block, valueOff, valueLen) {
  const end = valueOff + valueLen;
  const signers = lpAt(block, valueOff, end, 'signers');
  const signer = lpAt(block, signers.start, signers.start + signers.len, 'signer');
  const signerEnd = signer.start + signer.len;
  const signedData = lpAt(block, signer.start, signerEnd, 'signedData');
  const sdEnd = signedData.start + signedData.len;
  const digests = lpAt(block, signedData.start, sdEnd, 'digests');
  const certs = lpAt(block, digests.next, sdEnd, 'certificates');
  const cert = lpAt(block, certs.start, certs.start + certs.len, 'certificate');
  if (!cert.len) throw new Error('APK signing block carries an empty certificate');
  return Buffer.from(block.subarray(cert.start, cert.start + cert.len));
}

/**
 * Read the first APK signing certificate from the v2 (or v3) scheme block.
 * @param {string} apkPath
 * @returns {{cert:Buffer, certSha256:string, scheme:string, blockSize:number, pairs:object[]}}
 */
function readApkSigningCert(apkPath) {
  const fd = fs.openSync(apkPath, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    if (size < 22) throw new Error('APK is too small to hold an EOCD record');
    const tailLen = Math.min(size, 0x10015);
    const tail = readU64At(fd, size - tailLen, tailLen);
    let eocd = -1;
    for (let i = tailLen - 22; i >= 0; i--) {
      if (tail[i] === 0x50 && tail[i + 1] === 0x4b && tail[i + 2] === 0x05 && tail[i + 3] === 0x06) {
        const commentLen = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLen <= tailLen) { eocd = i; break; }
      }
    }
    if (eocd < 0) throw new Error('APK has no ZIP end-of-central-directory record');
    const cdSize = tail.readUInt32LE(eocd + 12);
    const cdOffset = tail.readUInt32LE(eocd + 16);
    const eocdAbs = size - tailLen + eocd;
    if (cdOffset + cdSize > eocdAbs) throw new Error('APK central directory overlaps the EOCD record');
    if (cdOffset < 32) throw new Error('APK has no APK Signing Block before its central directory');
    const foot = readU64At(fd, cdOffset - 24, 24);
    const magic = foot.subarray(8, 24).toString('latin1');
    if (magic !== 'APK Sig Block 42') throw new Error('APK has no APK Signing Block (footer magic missing)');
    const blockSize = Number(foot.readBigUInt64LE(0));
    if (!Number.isSafeInteger(blockSize) || blockSize < 24 || blockSize > 64 * 1024 * 1024 || blockSize + 8 > cdOffset) {
      throw new Error('APK Signing Block has an invalid size: ' + blockSize);
    }
    const blockStart = cdOffset - blockSize - 8;
    const block = readU64At(fd, blockStart, blockSize + 8);
    if (Number(block.readBigUInt64LE(0)) !== blockSize) throw new Error('APK Signing Block size fields disagree');
    const pairs = [];
    const pairsEnd = blockSize + 8 - 24;
    let off = 8;
    while (off + 12 <= pairsEnd) {
      const len = Number(block.readBigUInt64LE(off));
      if (!Number.isSafeInteger(len) || len < 4 || off + 8 + len > pairsEnd) break;
      pairs.push({ id: block.readUInt32LE(off + 8) >>> 0, start: off + 12, len: len - 4 });
      off += 8 + len;
    }
    const v2 = pairs.find(p => p.id === 0x7109871a);
    const v3 = pairs.find(p => p.id === 0xf05368c0);
    const chosen = v2 ? { p: v2, name: 'v2' } : v3 ? { p: v3, name: 'v3' } : null;
    if (!chosen) {
      throw new Error('APK Signing Block carries no v2/v3 signature (found: ' +
        pairs.map(p => '0x' + p.id.toString(16)).join(', ') + ')');
    }
    const cert = firstCertificate(block, chosen.p.start, chosen.p.len);
    return {
      cert,
      certSha256: crypto.createHash('sha256').update(cert).digest('hex'),
      scheme: chosen.name,
      blockSize,
      pairs: pairs.map(p => ({ id: '0x' + p.id.toString(16), bytes: p.len })),
    };
  } finally {
    fs.closeSync(fd);
  }
}

function readRegion(lib, info, region, name) {
  const off = info.vaddrToOff(region.va);
  if (!(off >= 0) || off + region.size > lib.length) {
    throw new Error(`GMW1 VM profile: ${name} at VA 0x${region.va.toString(16)} (${region.size} B) is not backed by libgmw.so — libgmw.so does not match the pinned profile`);
  }
  return lib.subarray(off, off + region.size);
}

/**
 * Execute the libgmw.so bytecode VM and return the 32-byte K_vm.
 * The VM has 8 byte registers and 32 output bytes; instruction bytes are XORed
 * with a repeating 16-byte key table and dispatched through a 256-byte op map.
 * @param {Buffer} libGmw
 */
function deriveGmw1Key(libGmw) {
  let info;
  try { info = parseElf(libGmw); }
  catch (e) { throw new Error('libgmw.so is not a readable ELF: ' + e.message); }
  if (info.header && info.header.machine !== 0xb7) throw new Error('libgmw.so is not AArch64 (e_machine ' + Number(info.header && info.header.machine).toString(16) + ')');
  const vmp = GMW1_PROFILE.vm;
  const keyTab = readRegion(libGmw, info, vmp.keyTable, 'key table');
  const jumpTab = readRegion(libGmw, info, vmp.jumpTable, 'jump table');
  const prog = readRegion(libGmw, info, vmp.program, 'program');
  const sub0 = readRegion(libGmw, info, vmp.sub0, 'substitution table A');
  const sub1 = readRegion(libGmw, info, vmp.sub1, 'substitution table B');
  const opMap = readRegion(libGmw, info, vmp.opMap, 'op map');
  const jt = [];
  for (let i = 0; i < 6; i++) jt.push(jumpTab.readInt32LE(i * 4));
  const V = new Uint8Array(8);
  const OUT = new Uint8Array(32);
  const pbyte = (i) => (i < prog.length ? prog[i] : 0);
  const counts = { steps: 0, reads: 0, xors: 0, sub0: 0, sub1: 0, rots: 0, stores: 0 };
  let halted = false;
  outer:
  for (let x8 = 0; x8 < prog.length; x8 += 4) {
    const b0 = pbyte(x8) ^ keyTab[x8 & 0xc];
    const b1 = pbyte(x8 + 1) ^ keyTab[(x8 + 1) & 0xd];
    const b2 = pbyte(x8 + 2) ^ keyTab[(x8 + 2) & 0xe];
    const b3 = pbyte(x8 + 3) ^ keyTab[(x8 + 3) & 0xf];
    const op = opMap[b0 & 0xff];
    counts.steps++;
    if (op === 7) { halted = true; break outer; }
    if (op === 1) {
      if (b1 <= 5 && b2 <= 0x1f && b3 <= 7) {
        const va = vmp.jumpBase + jt[b1] + b2;
        const off = info.vaddrToOff(va);
        if (!(off >= 0) || off >= libGmw.length) throw new Error('GMW1 VM data read at 0x' + va.toString(16) + ' leaves libgmw.so');
        V[b3] = libGmw[off];
        counts.reads++;
      }
    } else if (op === 2) {
      if (b1 <= 7 && b2 <= 7 && b3 <= 7) { V[b3] = V[b1] ^ V[b2]; counts.xors++; }
    } else if (op === 3) {
      if (b1 <= 7 && b3 <= 7) { V[b3] = sub0[V[b1]]; counts.sub0++; }
    } else if (op === 4) {
      if (b1 <= 7 && b3 <= 7) { V[b3] = sub1[V[b1]]; counts.sub1++; }
    } else if (op === 5) {
      if (b1 <= 7 && b3 <= 7) {
        const r = b2 & 7;
        V[b3] = r === 0 ? V[b1] : (((V[b1] << r) | (V[b1] >>> (8 - r))) & 0xff);
        counts.rots++;
      }
    } else if (op === 6) {
      if (b1 <= 0x1f && b2 <= 7) { OUT[b1] = V[b2]; counts.stores++; }
    }
  }
  if (!halted) {
    throw new Error('libgmw.so VM did not reach its halt opcode within the pinned ' + prog.length + '-byte program (libgmw.so does not match the GMW1 profile)');
  }
  return { key: Buffer.from(OUT), steps: counts.steps, ops: counts };
}

function hkdfSha256(ikm, salt, info, len) {
  const prk = crypto.createHmac('sha256', salt).update(ikm).digest();
  const blocks = [];
  let prev = Buffer.alloc(0);
  let remaining = len;
  let counter = 1;
  while (remaining > 0) {
    prev = crypto.createHmac('sha256', prk).update(Buffer.concat([prev, Buffer.from(info, 'latin1'), Buffer.from([counter++])])).digest();
    blocks.push(prev);
    remaining -= prev.length;
  }
  return Buffer.concat(blocks).subarray(0, len);
}

/* ChaCha20-Poly1305 (RFC 8439). Electron's Node build uses a BoringSSL crypto
   layer that exposes no chacha20-poly1305 cipher ("Unknown cipher"), so the
   AEAD is implemented here in plain JS. Node builds that do have the cipher
   take the native fast path; SEMENU_GMW_PURE_AEAD=1 forces the JS path so both
   can be cross-checked against each other. */
function chachaQr(s, a, b, c, d) {
  let x = (s[a] + s[b]) >>> 0; s[a] = x; s[d] = ((s[d] ^ x) << 16 | (s[d] ^ x) >>> 16) >>> 0;
  x = (s[c] + s[d]) >>> 0; s[c] = x; s[b] = ((s[b] ^ x) << 12 | (s[b] ^ x) >>> 20) >>> 0;
  x = (s[a] + s[b]) >>> 0; s[a] = x; s[d] = ((s[d] ^ x) << 8 | (s[d] ^ x) >>> 24) >>> 0;
  x = (s[c] + s[d]) >>> 0; s[c] = x; s[b] = ((s[b] ^ x) << 7 | (s[b] ^ x) >>> 25) >>> 0;
}

function chachaWords(key, nonce, counter, s, x, out) {
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4);
  s[12] = counter >>> 0;
  s[13] = nonce.readUInt32LE(0); s[14] = nonce.readUInt32LE(4); s[15] = nonce.readUInt32LE(8);
  for (let i = 0; i < 16; i++) x[i] = s[i];
  for (let r = 0; r < 10; r++) {
    chachaQr(x, 0, 4, 8, 12); chachaQr(x, 1, 5, 9, 13); chachaQr(x, 2, 6, 10, 14); chachaQr(x, 3, 7, 11, 15);
    chachaQr(x, 0, 5, 10, 15); chachaQr(x, 1, 6, 11, 12); chachaQr(x, 2, 7, 8, 13); chachaQr(x, 3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) out[i] = (x[i] + s[i]) >>> 0;
}

function chacha20Xor(key, nonce, counter, input) {
  const out = Buffer.allocUnsafe(input.length);
  const s = new Uint32Array(16), x = new Uint32Array(16), w = new Uint32Array(16);
  let pos = 0, ctr = counter >>> 0;
  while (pos + 64 <= input.length) {
    chachaWords(key, nonce, ctr++, s, x, w);
    for (let i = 0; i < 16; i++) out.writeUInt32LE((input.readUInt32LE(pos + i * 4) ^ w[i]) >>> 0, pos + i * 4);
    pos += 64;
  }
  if (pos < input.length) {
    chachaWords(key, nonce, ctr, s, x, w);
    for (let i = 0; pos + i < input.length; i++) out[pos + i] = input[pos + i] ^ ((w[i >> 2] >>> ((i & 3) * 8)) & 0xff);
  }
  return out;
}

function poly1305(key, chunks) {
  const rb = new Uint8Array(18);
  for (let i = 0; i < 16; i++) rb[i] = key[i];
  rb[3] &= 15; rb[7] &= 15; rb[11] &= 15; rb[15] &= 15;
  rb[4] &= 252; rb[8] &= 252; rb[12] &= 252;
  const r = new Array(10);
  for (let i = 0; i < 10; i++) {
    const bit = i * 13, bi = bit >> 3, sh = bit & 7;
    r[i] = ((rb[bi] | (rb[bi + 1] << 8) | (rb[bi + 2] << 16)) >>> sh) & 0x1fff;
  }
  const h = new Array(10).fill(0);
  const t = new Array(19);
  const blk = new Uint8Array(16);

  function absorb(hibit) {
    const limbs = new Array(10);
    for (let i = 0; i < 10; i++) {
      const bit = i * 13, bi = bit >> 3, sh = bit & 7;
      limbs[i] = ((blk[bi] | ((bi + 1 < 16 ? blk[bi + 1] : 0) << 8) | ((bi + 2 < 16 ? blk[bi + 2] : 0) << 16)) >>> sh) & 0x1fff;
      h[i] += limbs[i];
    }
    if (hibit) h[9] += 0x800;
    for (let i = 0; i < 19; i++) t[i] = 0;
    for (let i = 0; i < 10; i++) {
      const hi = h[i];
      if (!hi) continue;
      for (let j = 0; j < 10; j++) t[i + j] += hi * r[j];
    }
    for (let k = 18; k >= 10; k--) t[k - 10] += t[k] * 5;
    for (let i = 0; i < 10; i++) h[i] = t[i];
    for (let pass = 0; pass < 3; pass++) {
      let c = 0;
      for (let i = 0; i < 10; i++) {
        const v = h[i] + c;
        c = Math.floor(v / 8192);
        h[i] = v - c * 8192;
      }
      if (!c) break;
      h[0] += c * 5;
    }
  }

  let bp = 0;
  for (const ch of chunks) {
    for (let i = 0; i < ch.length; i++) {
      blk[bp++] = ch[i];
      if (bp === 16) { absorb(true); bp = 0; }
    }
  }
  if (bp !== 0) {
    for (let i = bp; i < 16; i++) blk[i] = 0;
    blk[bp] = 1;
    absorb(false);
  }

  /* Final reduction: h = h mod (2^130 - 5), then add the encrypted nonce s. */
  const g = h.slice();
  g[0] += 5;
  let geP = false;
  for (let pass = 0; pass < 3; pass++) {
    let c = 0;
    for (let i = 0; i < 10; i++) {
      const v = g[i] + c;
      c = Math.floor(v / 8192);
      g[i] = v - c * 8192;
    }
    if (pass === 0) geP = c === 1;
    if (!c) break;
    g[0] += c * 5;
  }
  const use = geP ? g : h;
  let hb = 0n;
  for (let i = 9; i >= 0; i--) hb = (hb << 13n) | BigInt(use[i]);
  let sb = 0n;
  for (let i = 15; i >= 0; i--) sb = (sb << 8n) | BigInt(key[16 + i]);
  let tagv = (hb + sb) & ((1n << 128n) - 1n);
  const out = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) { out[i] = Number(tagv & 0xffn); tagv >>= 8n; }
  return out;
}

function aeadOpenJs(key, nonce, aad, ct, tag) {
  const s = new Uint32Array(16), x = new Uint32Array(16), w = new Uint32Array(16);
  chachaWords(key, nonce, 0, s, x, w);
  const otk = Buffer.allocUnsafe(32);
  for (let i = 0; i < 8; i++) otk.writeUInt32LE(w[i], i * 4);
  const zeros = Buffer.alloc(16);
  const lens = Buffer.alloc(16);
  lens.writeUInt32LE(aad.length >>> 0, 0);
  lens.writeUInt32LE(Math.floor(aad.length / 0x100000000), 4);
  lens.writeUInt32LE(ct.length >>> 0, 8);
  lens.writeUInt32LE(Math.floor(ct.length / 0x100000000), 12);
  const mac = poly1305(otk, [
    aad, zeros.subarray(0, (16 - (aad.length % 16)) % 16),
    ct, zeros.subarray(0, (16 - (ct.length % 16)) % 16),
    lens,
  ]);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= mac[i] ^ tag[i];
  if (diff !== 0) throw new Error('authentication failed (tag mismatch)');
  return chacha20Xor(key, nonce, 1, ct);
}

const HAVE_NATIVE_CHACHA = (() => {
  if (process.env.SEMENU_GMW_PURE_AEAD === '1') return false;
  try {
    crypto.createDecipheriv('chacha20-poly1305', Buffer.alloc(32), Buffer.alloc(12), { authTagLength: 16 });
    return true;
  } catch (e) { return false; }
})();

function chachaOpen(key, nonce, aad, ct, tag) {
  if (!HAVE_NATIVE_CHACHA) return aeadOpenJs(key, nonce, aad, ct, tag);
  const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

/**
 * Unwrap a GMW1-wrapped global-metadata.dat.
 * @param {Buffer} meta     file beginning with "GMW1"
 * @param {Buffer} libGmw   libgmw.so from the same APK
 * @param {Buffer} certDer  DER signing certificate from the APK's v2/v3 block
 * @returns {{data:Buffer, report:object}}
 */
function unwrapGmw1(meta, libGmw, certDer) {
  if (!isGmw1Wrapper(meta)) throw new Error('not a GMW1 metadata file (magic is not GMW1)');
  const version = meta.readUInt16LE(4);
  if (version !== 1) throw new Error('unsupported GMW1 version ' + version + ' (only version 1 is pinned)');
  const chunkSize = meta.readUInt32LE(8);
  const plainLen = Number(meta.readBigUInt64LE(0xc));
  const chunkCount = meta.readUInt32LE(0x14);
  if (!chunkSize || chunkSize > 64 * 1024 * 1024) throw new Error('GMW1 chunk size is invalid: ' + chunkSize);
  if (!Number.isSafeInteger(plainLen) || plainLen < 0) throw new Error('GMW1 plaintext length is not a safe integer');
  const expectedChunks = plainLen === 0 ? 0 : Math.ceil(plainLen / chunkSize);
  if (chunkCount !== expectedChunks) throw new Error('GMW1 header disagrees with itself: ' + chunkCount + ' chunks declared, ' + expectedChunks + ' needed for ' + plainLen + ' bytes');
  const expectedLen = 0x34 + plainLen + chunkCount * 16 + 16;
  if (meta.length !== expectedLen) throw new Error('GMW1 file length ' + meta.length + ' does not match header total ' + expectedLen);
  const salt = meta.subarray(0x1c, 0x34);
  const hdr = meta.subarray(0, 0x34);

  const t0 = Date.now();
  const vm = deriveGmw1Key(libGmw);
  const certHash = crypto.createHash('sha256').update(certDer).digest();
  const ctx = hkdfSha256(vm.key, certHash, GMW1_PROFILE.infoCtx, 32);
  const subkey = hkdfSha256(ctx, salt, GMW1_PROFILE.infoSubkey, 32);
  const nonceFor = (i) => { const n = Buffer.alloc(12); n.writeUInt32LE(i >>> 0, 4); return n; };
  const aadChunk = (i) => { const a = Buffer.alloc(60); hdr.copy(a, 0, 0, 0x34); a.writeUInt32LE(i >>> 0, 0x34); return a; };

  const parts = [];
  let p = 0x34;
  for (let i = 0; i < chunkCount; i++) {
    const len = Math.min(chunkSize, plainLen - i * chunkSize);
    const ct = meta.subarray(p, p + len);
    const tag = meta.subarray(p + len, p + len + 16);
    if (ct.length !== len || tag.length !== 16) throw new Error('GMW1 file truncated at chunk ' + i);
    try {
      parts.push(chachaOpen(subkey, nonceFor(i), aadChunk(i), ct, tag));
    } catch (e) {
      throw new Error('GMW1 chunk ' + i + ' failed authentication (certificate or libgmw.so does not match this APK): ' + e.message);
    }
    p += len + 16;
  }
  const finalTag = meta.subarray(p, p + 16);
  try {
    chachaOpen(subkey, nonceFor(chunkCount), hdr, Buffer.alloc(0), finalTag);
  } catch (e) {
    throw new Error('GMW1 final authentication tag failed (stream truncated or header altered): ' + e.message);
  }
  const data = Buffer.concat(parts, plainLen);
  if (data.length !== plainLen) throw new Error('GMW1 plaintext length mismatch after decryption');
  return {
    data,
    report: {
      format: 'GMW1',
      version,
      chunkSize,
      chunks: chunkCount,
      plainBytes: plainLen,
      salt: salt.toString('hex'),
      certScheme: null,
      certBytes: certDer.length,
      certSha256: certHash.toString('hex'),
      kvm: vm.key.toString('hex'),
      kvmSteps: vm.steps,
      kvmOps: vm.ops,
      cipher: 'ChaCha20-Poly1305 (16-byte tag per chunk, final tag over empty plaintext)',
      kdf: 'HKDF-SHA256(K_vm, salt=sha256(cert DER), "' + GMW1_PROFILE.infoCtx + '") -> HKDF-SHA256(ctx, salt=header salt, "' + GMW1_PROFILE.infoSubkey + '")',
      ms: Date.now() - t0,
    },
  };
}

/* ----------------------------------------------------------- GMW2 profile */

const M64 = 0xffffffffffffffffn;

const GMW2_PROFILE = {
  id: 'gilla-gmw2',
  label: 'Gilla GMW2 metadata layer (xorshift64 + S-box table cipher, 66 descriptor rows)',
  headerSize: 0x318,
  descriptors: 66,
  descriptorCount: 66,
  headerSeed: 0x35e8477484630767n,
  sboxVa: 0x1921bb3,
  /* descriptor index -> bias added to the descriptor offset to get the physical
     file offset of the table */
  raw: {
    54: -0x1b60, 56: -0x1568, 12: 0x121c, 36: -0x17e0, 32: -0x1c28,
    16: 0xdec, 47: -0xfb4, 40: -0x10a8, 39: -0x1c44, 28: -0x17ac,
    7: 0x1554, 6: 0x36c, 5: -0x7e0, 20: 0x1138, 62: -0x1498, 29: -0x1a38,
    65: 0xa30,
  },
  /* encrypted tables: {bias, seed} */
  encrypted: {
    38: { bias: 0x158, seed: 0x021a65c884616ea7n },
    8: { bias: 0x1e04, seed: 0x3e08327df2b33229n },
    42: { bias: -0x159c, seed: 0xa0c9fdedd840ad64n },
    46: { bias: -0x1c7c, seed: 0x713d1c550e3045ffn },
    60: { bias: -0xc18, seed: 0x43fc18b81e76d519n },
    61: { bias: 0x488, seed: 0xf25e2452c7347797n },
    19: { bias: -0x748, seed: 0x8178bef5c8f7d9c3n },
  },
  /* descriptor index -> stock role, row stride in GMW2, row stride in stock v31 */
  tables: {
    54: { role: 'typeDefinitions', gmwStride: 66, stockStride: 88 },
    19: { role: 'methods', gmwStride: 30, stockStride: 36 },
    61: { role: 'properties', gmwStride: 20, stockStride: 20 },
    56: { role: 'events', gmwStride: 22, stockStride: 24 },
    60: { role: 'fields', gmwStride: 10, stockStride: 12 },
    12: { role: 'parameters', gmwStride: 10, stockStride: 12 },
    36: { role: 'genericContainers', gmwStride: 9, stockStride: 16 },
    32: { role: 'genericParameters', gmwStride: 14, stockStride: 16 },
    16: { role: 'genericParameterConstraints', gmwStride: 2, stockStride: 4 },
    47: { role: 'nestedTypes', gmwStride: 4, stockStride: 4 },
    40: { role: 'interfaces', gmwStride: 2, stockStride: 4 },
    28: { role: 'vtableMethods', gmwStride: 4, stockStride: 4 },
    39: { role: 'interfaceOffsets', gmwStride: 6, stockStride: 8 },
    7: { role: 'images', gmwStride: 36, stockStride: 40 },
    46: { role: 'assemblies', gmwStride: 68, stockStride: 64 },
    62: { role: 'fieldDefaultValues', gmwStride: 10, stockStride: 12 },
    29: { role: 'parameterDefaultValues', gmwStride: 10, stockStride: 12 },
    65: { role: 'fieldMarshaledSizes', gmwStride: 10, stockStride: 12 },
    20: { role: 'fieldAndParameterDefaultValueData', gmwStride: 1, stockStride: 1 },
    38: { role: 'string', gmwStride: 1, stockStride: 1 },
    8: { role: 'stringLiteralData', gmwStride: 1, stockStride: 1 },
    42: { role: 'stringLiteral', gmwStride: 4, stockStride: 8, note: 'u32 offsets into stringLiteralData -> stock {length, dataIndex}' },
    5: { role: 'attributeData', gmwStride: 1, stockStride: 1, note: 'blobs translated to stock v29+ attribute layout' },
    6: { role: 'attributeDataRange', gmwStride: 8, stockStride: 8, note: 'ctor tokens rewritten from 0x60000000|(idx<<1)|1 to int32 method index' },
  },
  emptyDescriptors: [0, 15, 43],
};

const ELF_CACHE = new WeakMap();
function elfFor(lib) {
  let info = ELF_CACHE.get(lib);
  if (!info) {
    info = parseElf(lib);
    ELF_CACHE.set(lib, info);
  }
  return info;
}

function readGmw2Sbox(lib) {
  let off;
  try { off = elfFor(lib).vaddrToOff(GMW2_PROFILE.sboxVa); }
  catch (e) { throw new Error('libil2cpp.so is not a readable ELF: ' + e.message); }
  if (!(off >= 0) || off + 256 > lib.length) {
    throw new Error('GMW2 S-box VA 0x' + GMW2_PROFILE.sboxVa.toString(16) + ' is not mapped in libil2cpp.so (pinned profile does not match this build)');
  }
  const sbox = Buffer.from(lib.subarray(off, off + 256));
  const seen = new Uint8Array(256);
  let ok = true;
  for (const b of sbox) { if (seen[b]) { ok = false; break; } seen[b] = 1; }
  if (!ok) throw new Error('bytes at libil2cpp.so 0x' + GMW2_PROFILE.sboxVa.toString(16) + ' are not a 256-byte permutation (GMW2 S-box VA does not match this build)');
  return sbox;
}

/**
 * xorshift64 keystream + S-box XOR. One call per table from its seed.
 * @param {Buffer} data
 * @param {bigint} seed
 * @param {Buffer} sbox 256-byte permutation
 */
function gmw2Decrypt(data, seed, sbox) {
  let x = BigInt(seed) & M64;
  const out = Buffer.allocUnsafe(data.length);
  for (let i = 0; i < data.length; i++) {
    x = (x ^ (x << 13n)) & M64;
    const y = (x ^ (x >> 7n)) & M64;
    x = (y ^ (y << 17n)) & M64;
    const idx = (Number((x >> 16n) & 0xffn) ^ Number((x >> 8n) & 0xffn) ^
      Number((x >> 24n) & 0xffn) ^ Number(y & 0xffn)) & 0xff;
    out[i] = data[i] ^ sbox[idx];
  }
  return out;
}

function readDescriptors(header) {
  const desc = [];
  for (let i = 0; i < GMW2_PROFILE.descriptors; i++) {
    desc.push({
      index: i,
      count: header.readUInt32LE(i * 12),
      off: header.readUInt32LE(i * 12 + 4),
      size: header.readUInt32LE(i * 12 + 8),
    });
  }
  return desc;
}

function biasOf(i) {
  if (GMW2_PROFILE.encrypted[i]) return GMW2_PROFILE.encrypted[i].bias;
  if (GMW2_PROFILE.raw[i] !== undefined) return GMW2_PROFILE.raw[i];
  return null;
}

/**
 * Decide whether an unwrapped buffer is a GMW2 layer, and prove it from the
 * descriptor table: fixed-stride rows must have count*stride == size, every
 * pinned table must land inside the file, and the three known-empty rows must
 * be empty.
 * @returns {{ok:boolean, problems:string[], header:Buffer|null, sbox:Buffer|null, desc:object[]}}
 */
function detectGmw2(unwrapped, lib) {
  const problems = [];
  if (!Buffer.isBuffer(unwrapped) || unwrapped.length <= GMW2_PROFILE.headerSize) {
    return { ok: false, problems: ['buffer is too short for a GMW2 header'], header: null, sbox: null, desc: [] };
  }
  let sbox;
  try { sbox = readGmw2Sbox(lib); }
  catch (e) { return { ok: false, problems: [e.message], header: null, sbox: null, desc: [] }; }
  const header = gmw2Decrypt(unwrapped.subarray(0, GMW2_PROFILE.headerSize), GMW2_PROFILE.headerSeed, sbox);
  const desc = readDescriptors(header);
  for (const i of GMW2_PROFILE.emptyDescriptors) {
    if (desc[i].count !== 0 || desc[i].size !== 0) {
      problems.push('descriptor ' + i + ' should be empty but is ' + desc[i].count + '/' + desc[i].size + ' B');
    }
  }
  const mapped = new Set([...Object.keys(GMW2_PROFILE.raw), ...Object.keys(GMW2_PROFILE.encrypted)].map(Number));
  for (const i of mapped) {
    const d = desc[i];
    const t = GMW2_PROFILE.tables[i];
    if (t && t.gmwStride > 1 && d.size !== d.count * t.gmwStride) {
      problems.push('descriptor ' + i + ' (' + t.role + '): ' + d.count + ' rows x ' + t.gmwStride + ' B != ' + d.size + ' B');
    }
    const phys = (d.off + biasOf(i)) >>> 0;
    if (phys < GMW2_PROFILE.headerSize || phys + d.size > unwrapped.length) {
      problems.push('descriptor ' + i + ' (' + (t ? t.role : 'mapped') + '): physical range 0x' + phys.toString(16) + '..0x' + (phys + d.size).toString(16) + ' is outside ' + unwrapped.length + ' B');
    }
  }
  if (mapped.size !== 24) problems.push('internal: profile maps ' + mapped.size + ' tables, expected 24');
  return { ok: problems.length === 0, problems, header, sbox, desc };
}

/* ---------------- GMW2 attribute blob translation (exported for tests) ---------------- */

function translateAttributeBlobs(ranges, blobs, typeDefs, methods) {
  const MODES = ['c', '8', '2', '1'];
  const rows = ranges.length / 8;
  const tdCount = typeDefs.length;
  const mdCount = methods.length;
  const byval = new Map();
  for (let td = 0; td < tdCount; td++) byval.set(typeDefs[td].byvalTypeIndex, td);

  function rcu(b, p) {
    if (p >= b.length) throw new Error('eof');
    const x = b[p];
    if ((x & 0x80) === 0) return [x, p + 1];
    if ((x & 0xc0) === 0x80) { if (p + 1 >= b.length) throw new Error('eof'); return [((x & 0x3f) << 8) | b[p + 1], p + 2]; }
    if ((x & 0xe0) === 0xc0) { if (p + 3 >= b.length) throw new Error('eof'); return [((x & 0x1f) << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3], p + 4]; }
    if (x === 0xf0) { if (p + 4 >= b.length) throw new Error('eof'); return [b.readUInt32LE(p + 1), p + 5]; }
    if (x === 0xfe) return [0xfffffffe, p + 1];
    if (x === 0xff) return [0xffffffff, p + 1];
    throw new Error('bad compressed byte 0x' + x.toString(16));
  }
  function rci(b, p) {
    const [e, np] = rcu(b, p);
    if (e === 0xffffffff) return [-2147483648, np];
    const neg = (e & 1) !== 0;
    const v = e >>> 1;
    return [neg ? -(v + 1) : v, np];
  }
  function rcuEnc(v) {
    if (v < 0x80) return Buffer.from([v]);
    if (v < 0x4000) return Buffer.from([0x80 | (v >> 8), v & 0xff]);
    if (v < 0x20000000) return Buffer.from([0xc0 | (v >>> 24), (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
    const b = Buffer.alloc(5);
    b[0] = 0xf0;
    b.writeUInt32LE(v >>> 0, 1);
    return b;
  }

  function attempt(b, assign) {
    const rewrites = [];
    let needEnum = null;
    function readEncType(st) {
      if (st.p >= b.length) throw new Error('type eof');
      const t = b[st.p++];
      if (t === 0x55) {
        const [ei, np] = rci(b, st.p);
        st.p = np;
        if (ei < 0 || ei >= 0x7fffffff) throw new Error('enum type index');
        if (!assign.has(ei)) { needEnum = ei; throw new Error('need enum'); }
        return { enumMode: assign.get(ei) };
      }
      return { type: t };
    }
    function skipPrimitive(st, type) {
      switch (type) {
        case 0x02: case 0x04: case 0x05: st.p += 1; break;
        case 0x03: case 0x06: case 0x07: st.p += 2; break;
        case 0x08: case 0x09: st.p = rci(b, st.p)[1]; break;
        case 0x0a: case 0x0b: case 0x18: case 0x19: st.p += 8; break;
        case 0x0c: st.p += 4; break;
        case 0x0d: st.p += 8; break;
        case 0x0e: {
          const [len, np] = rci(b, st.p); st.p = np;
          if (len === -1) break;
          if (len < 0) throw new Error('string length');
          st.p += len;
          break;
        }
        case 0xff: st.p = rci(b, st.p)[1]; break;
        default: break; // stock reader consumes nothing for unknown tags
      }
      if (st.p > b.length) throw new Error('value eof');
    }
    function skipEnum(st, mode) {
      if (mode === 'c') st.p = rci(b, st.p)[1];
      else st.p += mode === '8' ? 8 : mode === '2' ? 2 : 1;
      if (st.p > b.length) throw new Error('enum value eof');
    }
    function readValue(st) {
      const ty = readEncType(st);
      if (ty.enumMode) { skipEnum(st, ty.enumMode); return; }
      if (ty.type !== 0x1d) { skipPrimitive(st, ty.type); return; }
      const [len, np] = rci(b, st.p);
      st.p = np;
      if (len === -1) return;
      if (len < 0 || len > 100000) throw new Error('array length ' + len);
      const el = readEncType(st);
      if (st.p >= b.length) throw new Error('array diff eof');
      const diff = b[st.p++];
      if (diff > 1) throw new Error('array diff ' + diff);
      for (let k = 0; k < len; k++) {
        const et = diff === 1 ? readEncType(st) : el;
        if (et.enumMode) skipEnum(st, et.enumMode); else skipPrimitive(st, et.type);
      }
    }
    function named(st, typeDef, kind) {
      const [mi, np] = rci(b, st.p);
      st.p = np;
      let declaring = typeDef;
      let idx = mi;
      if (mi < 0) {
        idx = -(mi + 1);
        const start = st.p;
        const [raw, np2] = rcu(b, st.p);
        st.p = np2;
        declaring = byval.get(raw);
        if (declaring === undefined) throw new Error('named arg declaring type ' + raw + ' is not a byvalTypeIndex');
        rewrites.push({ start, end: np2, bytes: rcuEnc(declaring) });
      }
      const td = typeDefs[declaring];
      const cnt = kind === 'f' ? td.counts[2] : td.counts[1];
      if (idx < 0 || idx >= cnt) throw new Error('named ' + kind + ' index ' + idx + ' out of ' + declaring + ' (' + cnt + ')');
    }
    try {
      if (b.length === 0) throw new Error('empty blob');
      const [count, np] = rcu(b, 0);
      if (count === 0 || count > 1000) throw new Error('attribute count ' + count);
      let p = np;
      const ctors = [];
      for (let k = 0; k < count; k++) {
        if (p + 4 > b.length) throw new Error('ctor eof');
        const v = b.readUInt32LE(p);
        p += 4;
        if ((v >>> 29) !== 3 || (v & 1) !== 1) throw new Error('ctor marker ' + v.toString(16));
        const idx = (v & 0x1fffffff) >>> 1;
        if (idx >= mdCount) throw new Error('ctor index ' + idx);
        ctors.push(idx);
      }
      const st = { p };
      for (let a = 0; a < count; a++) {
        const typeDef = methods[ctors[a]].declaringType;
        if (typeDef < 0 || typeDef >= tdCount) throw new Error('ctor declaringType ' + typeDef);
        let r = rcu(b, st.p); st.p = r[1]; const argc = r[0];
        r = rcu(b, st.p); st.p = r[1]; const fc = r[0];
        r = rcu(b, st.p); st.p = r[1]; const pc = r[0];
        if (argc > 1000 || fc > 1000 || pc > 1000) throw new Error('argument counts ' + [argc, fc, pc].join('/'));
        for (let k = 0; k < argc; k++) readValue(st);
        for (let k = 0; k < fc; k++) { readValue(st); named(st, typeDef, 'f'); }
        for (let k = 0; k < pc; k++) { readValue(st); named(st, typeDef, 'p'); }
      }
      if (st.p !== b.length) throw new Error('trailing ' + (b.length - st.p) + ' bytes');
      return { ok: true, rewrites, ctors, count };
    } catch (e) {
      return { ok: false, needEnum, err: e.message };
    }
  }

  function solve(b, fixed) {
    const assign = new Map(fixed);
    function dfs() {
      const r = attempt(b, assign);
      if (r.ok) return { assign: new Map(assign), rewrites: r.rewrites, ctors: r.ctors, count: r.count };
      if (r.needEnum !== null) {
        const ei = r.needEnum;
        for (const m of MODES) {
          assign.set(ei, m);
          const res = dfs();
          assign.delete(ei);
          if (res) return res;
        }
      }
      return null;
    }
    return dfs();
  }

  if (ranges.length % 8 !== 0) throw new Error('attributeDataRange size is not a multiple of 8');
  const lastStart = rows > 0 ? ranges.readUInt32LE((rows - 1) * 8 + 4) : 0;
  if (lastStart !== blobs.length) throw new Error('attributeDataRange ends at ' + lastStart + ' but attributeData is ' + blobs.length + ' B');

  const enumWidths = new Map();
  const parts = [];
  const rewritten = Buffer.allocUnsafe(rows * 8);
  let total = 0;
  let ctorsTotal = 0;
  let namedRewrites = 0;
  let maxDepth = 0;
  for (let i = 0; i < rows; i++) {
    const tok = ranges.readUInt32LE(i * 8);
    const st = ranges.readUInt32LE(i * 8 + 4);
    const nx = i + 1 < rows ? ranges.readUInt32LE((i + 1) * 8 + 4) : blobs.length;
    if (nx < st || nx > blobs.length) throw new Error('attributeDataRange row ' + i + ' is invalid (' + st + '..' + nx + ')');
    rewritten.writeUInt32LE(tok, i * 8);
    rewritten.writeUInt32LE(total, i * 8 + 4);
    if (i === rows - 1) break;
    const src = blobs.subarray(st, nx);
    let sol = attempt(src, enumWidths);
    if (!sol.ok) {
      const fastErr = sol.err;
      sol = solve(src, enumWidths);
      if (!sol) throw new Error('GMW2 attribute row ' + i + ' (token 0x' + tok.toString(16) + ') did not parse: ' + (fastErr || 'no enum-width assignment fits'));
      for (const [ei, m] of sol.assign) {
        if (enumWidths.has(ei) && enumWidths.get(ei) !== m) {
          throw new Error('enum type ' + ei + ' width conflict: ' + enumWidths.get(ei) + ' vs ' + m + ' at row ' + i);
        }
        enumWidths.set(ei, m);
      }
      sol = attempt(src, enumWidths);
      if (!sol.ok) throw new Error('internal: re-parse failed at row ' + i + ': ' + sol.err);
    }
    // Rebuild: compressed count verbatim, plain int32 ctor method indices, blob with rewritten typeDef indices
    const count = sol.count;
    const [countRead, np] = rcu(src, 0);
    if (countRead !== count) throw new Error('internal: attribute count changed at row ' + i);
    const p = np + count * 4;
    const chunks = [src.subarray(0, np)];
    const ctorBuf = Buffer.allocUnsafe(count * 4);
    for (let k = 0; k < count; k++) ctorBuf.writeInt32LE(sol.ctors[k], k * 4);
    chunks.push(ctorBuf);
    if (sol.rewrites.length === 0) {
      chunks.push(src.subarray(p));
    } else {
      const rw = sol.rewrites.slice().sort((x, y) => x.start - y.start);
      let q = p;
      for (const r of rw) {
        if (r.start < q) throw new Error('internal: overlapping attribute rewrite at row ' + i);
        chunks.push(src.subarray(q, r.start));
        chunks.push(r.bytes);
        q = r.end;
      }
      chunks.push(src.subarray(q));
    }
    const outBuf = Buffer.concat(chunks);
    parts.push(outBuf);
    total += outBuf.length;
    ctorsTotal += count;
    namedRewrites += sol.rewrites.length;
    if (src.length > maxDepth) maxDepth = src.length;
  }
  const widthList = [...enumWidths].map(([typeIndex, width]) => ({ typeIndex, width }));
  return {
    data: Buffer.concat(parts, total),
    ranges: rewritten,
    stats: {
      rangeRows: rows,
      blobs: rows - 1,
      constructors: ctorsTotal,
      namedArgTypeRewrites: namedRewrites,
      dataBytes: total,
      enumWidths: widthList,
      enumWidthNote: 'Enum-typed values are stored as their underlying primitive. Widths are inferred per enum type from the blob stream (preferring compressed int, i.e. I4/U4) and held consistent across every row; for this build only 30670 (EventKeywords) is 8 bytes. Values are copied verbatim.',
    },
  };
}

/* ------------------------------------------------------- GMW2 -> stock v31 */

/**
 * Convert an unwrapped GMW2 buffer into a stock IL2CPP v31 metadata file.
 * @param {Buffer} unwrapped GMW1 plaintext
 * @param {Buffer} lib il2cpp.so (S-box source)
 * @returns {{data:Buffer, report:object}}
 */
function convertGmw2(unwrapped, lib) {
  const started = Date.now();
  const timings = {};
  const tDetect = Date.now();
  const det = detectGmw2(unwrapped, lib);
  timings.detect = Date.now() - tDetect;
  if (!det.ok) {
    const err = new Error('buffer is not a recognised GMW2 layer: ' + det.problems.slice(0, 4).join('; '));
    err.diagnostics = det.problems;
    throw err;
  }
  const meta = unwrapped;
  const desc = det.desc;
  const sbox = det.sbox;

  const tTables = Date.now();
  const T = {};
  const readPhysical = (i) => {
    const d = desc[i];
    const phys = (d.off + biasOf(i)) >>> 0;
    if (phys < GMW2_PROFILE.headerSize || phys + d.size > meta.length) {
      throw new Error('GMW2 descriptor ' + i + ' physical range is outside the file');
    }
    return meta.subarray(phys, phys + d.size);
  };
  for (const i of Object.keys(GMW2_PROFILE.raw).map(Number)) T['d' + i] = readPhysical(i);
  for (const i of Object.keys(GMW2_PROFILE.encrypted).map(Number)) {
    T['d' + i] = gmw2Decrypt(readPhysical(i), GMW2_PROFILE.encrypted[i].seed, sbox);
  }
  const heap = T.d38;
  const heapStr = (off) => {
    if (off < 0 || off >= heap.length) return null;
    let e = off;
    while (e < heap.length && heap[e]) e++;
    return heap.toString('utf8', off, e);
  };
  const strideCheck = (key, i) => {
    const t = GMW2_PROFILE.tables[i];
    const d = desc[i];
    if (t && t.gmwStride > 1 && T[key].length !== d.count * t.gmwStride) {
      throw new Error('GMW2 descriptor ' + i + ' (' + t.role + ') is ' + T[key].length + ' B, expected ' + d.count + ' x ' + t.gmwStride);
    }
  };
  for (const i of Object.keys(GMW2_PROFILE.tables).map(Number)) {
    if (T['d' + i]) strideCheck('d' + i, i);
  }
  timings.decryptTables = Date.now() - tTables;

  const tDecode = Date.now();
  const W = [2, 2, 2, 2, 4, 2, 2, 2, 2, 4, 4, 4];
  const ru = (b, o, w) => (w === 1 ? b[o] : w === 2 ? b.readUInt16LE(o) : b.readUInt32LE(o));
  const ri = (b, o, w) => {
    const v = ru(b, o, w);
    const max = w === 1 ? 0xff : w === 2 ? 0xffff : 0xffffffff;
    return v === max ? -1 : v;
  };
  const s32 = (v) => (v >= 0x80000000 ? v - 0x100000000 : v);

  const typeDefs = [];
  {
    const b = T.d54;
    const n = desc[54].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 66, i * 66 + 66);
      const nameIndex = r.readUInt32LE(0);
      const namespaceIndex = r.readUInt32LE(4);
      let p = 8;
      let v;
      v = ri(r, p, W[0]); p += W[0]; const byvalTypeIndex = v;
      v = ri(r, p, W[0]); p += W[0]; const declaringTypeIndex = v;
      v = ri(r, p, W[0]); p += W[0]; const parentIndex = v;
      v = ri(r, p, W[2]); p += W[2]; const genericContainerIndex = v;
      const flags = r.readUInt32LE(p); p += 4;
      v = ri(r, p, W[9]); p += W[9]; const fieldStart = v;
      v = ri(r, p, W[11]); p += W[11]; const methodStart = v;
      v = ri(r, p, W[6]); p += W[6]; const eventStart = v;
      v = ri(r, p, W[7]); p += W[7]; const propertyStart = v;
      v = ri(r, p, W[8]); p += W[8]; const nestedTypesStart = v;
      v = ri(r, p, W[5]); p += W[5]; const interfacesStart = v;
      const vtableStart = ri(r, p, 4); p += 4;
      v = ri(r, p, W[5]); p += W[5]; const interfaceOffsetsStart = v;
      const counts = [];
      for (let c = 0; c < 8; c++) { counts.push(r.readUInt16LE(p)); p += 2; }
      const bitfield = r.readUInt32LE(p); p += 4;
      const token = r.readUInt32LE(p); p += 4;
      if (p !== 66) throw new Error('GMW2 typeDefinition row size ' + p);
      typeDefs.push({
        nameIndex, namespaceIndex, byvalTypeIndex, declaringTypeIndex, parentIndex,
        genericContainerIndex, flags, fieldStart, methodStart, eventStart, propertyStart,
        nestedTypesStart, interfacesStart, vtableStart, interfaceOffsetsStart, counts, bitfield, token,
      });
    }
  }
  const methods = [];
  {
    const b = T.d19;
    const n = desc[19].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 30, i * 30 + 30);
      methods.push({
        nameIndex: r.readUInt32LE(0),
        declaringType: ri(r, 4, W[3]),
        returnType: ri(r, 6, W[0]),
        returnParameterToken: r.readUInt32LE(8),
        parameterStart: ri(r, 12, W[4]),
        genericContainerIndex: ri(r, 16, W[2]),
        token: r.readUInt32LE(18),
        flags: r.readUInt16LE(22), iflags: r.readUInt16LE(24), slot: r.readUInt16LE(26), parameterCount: r.readUInt16LE(28),
      });
    }
  }
  const props = [];
  {
    const b = T.d61;
    const n = desc[61].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 20, i * 20 + 20);
      props.push({ nameIndex: r.readUInt32LE(0), get: ri(r, 4, W[11]), set: ri(r, 8, W[11]), attrs: r.readUInt32LE(12), token: r.readUInt32LE(16) });
    }
  }
  const events = [];
  {
    const b = T.d56;
    const n = desc[56].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 22, i * 22 + 22);
      events.push({
        nameIndex: r.readUInt32LE(0), typeIndex: ri(r, 4, W[0]),
        add: ri(r, 6, W[11]), remove: ri(r, 10, W[11]), raise: ri(r, 14, W[11]), token: r.readUInt32LE(18),
      });
    }
  }
  const fields = [];
  {
    const b = T.d60;
    const n = desc[60].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 10, i * 10 + 10);
      fields.push({ nameIndex: r.readUInt32LE(0), typeIndex: ri(r, 4, W[0]), token: r.readUInt32LE(6) });
    }
  }
  const params = [];
  {
    const b = T.d12;
    const n = desc[12].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 10, i * 10 + 10);
      params.push({ nameIndex: r.readUInt32LE(0), token: r.readUInt32LE(4), typeIndex: ri(r, 8, W[0]) });
    }
  }
  const gcs = [];
  {
    const b = T.d36;
    const n = desc[36].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 9, i * 9 + 9);
      gcs.push({ ownerIndex: r.readUInt32LE(0), argc: r.readUInt16LE(4), isMethod: r[6], genericParameterStart: ri(r, 7, W[1]) });
    }
  }
  const gps = [];
  {
    const b = T.d32;
    const n = desc[32].count;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 14, i * 14 + 14);
      gps.push({
        containerIndex: ri(r, 0, W[2]), nameIndex: r.readUInt32LE(2),
        constraintsStart: r.readInt16LE(6), constraintsCount: r.readUInt16LE(8),
        num: r.readUInt16LE(10), flags: r.readUInt16LE(12),
      });
    }
  }
  const decode10 = (b, n) => {
    const a = [];
    for (let i = 0; i < n; i++) {
      const o = i * 10;
      a.push({ idx: b.readUInt32LE(o), typeIndex: b.readUInt16LE(o + 4), val: b.readUInt32LE(o + 6) });
    }
    return a;
  };
  const fieldDefaults = decode10(T.d62, desc[62].count);
  const paramDefaults = decode10(T.d29, desc[29].count);
  const marshaled = decode10(T.d65, desc[65].count);
  timings.decodeRows = Date.now() - tDecode;

  const tBuild = Date.now();
  const out = {};
  // string literals: offset array -> stock {length, dataIndex} rows
  {
    const rows = T.d42;
    const lit = T.d8;
    const count = desc[42].count;
    const buf = Buffer.allocUnsafe(count * 8);
    let prev = -1;
    for (let i = 0; i < count; i++) {
      const at = rows.readUInt32LE(i * 4);
      const end = i + 1 < count ? rows.readUInt32LE((i + 1) * 4) : lit.length;
      if (at < prev) throw new Error('GMW2 stringLiteral offsets are not monotonic at row ' + i);
      if (at > lit.length || end < at || end > lit.length) throw new Error('GMW2 string literal ' + i + ' range ' + at + '..' + end + ' exceeds the ' + lit.length + '-byte blob');
      buf.writeUInt32LE(end - at, i * 8);
      buf.writeInt32LE(at, i * 8 + 4);
      prev = at;
    }
    out.stringLiteral = buf;
    out.stringLiteralData = lit;
  }
  out.string = heap;
  {
    const buf = Buffer.allocUnsafe(events.length * 24);
    events.forEach((e, i) => {
      const w = i * 24;
      buf.writeUInt32LE(e.nameIndex, w);
      buf.writeInt32LE(e.typeIndex, w + 4);
      buf.writeInt32LE(e.add, w + 8);
      buf.writeInt32LE(e.remove, w + 12);
      buf.writeInt32LE(e.raise, w + 16);
      buf.writeUInt32LE(e.token, w + 20);
    });
    out.events = buf;
  }
  {
    const buf = Buffer.allocUnsafe(props.length * 20);
    props.forEach((p, i) => {
      const w = i * 20;
      buf.writeUInt32LE(p.nameIndex, w);
      buf.writeInt32LE(p.get, w + 4);
      buf.writeInt32LE(p.set, w + 8);
      buf.writeUInt32LE(p.attrs, w + 12);
      buf.writeUInt32LE(p.token, w + 16);
    });
    out.properties = buf;
  }
  {
    const buf = Buffer.allocUnsafe(methods.length * 36);
    methods.forEach((m, i) => {
      const w = i * 36;
      buf.writeUInt32LE(m.nameIndex, w);
      buf.writeInt32LE(m.declaringType, w + 4);
      buf.writeInt32LE(m.returnType, w + 8);
      buf.writeUInt32LE(m.returnParameterToken, w + 12);
      buf.writeInt32LE(m.parameterStart, w + 16);
      buf.writeInt32LE(m.genericContainerIndex, w + 20);
      buf.writeUInt32LE(m.token, w + 24);
      buf.writeUInt16LE(m.flags, w + 28);
      buf.writeUInt16LE(m.iflags, w + 30);
      buf.writeUInt16LE(m.slot, w + 32);
      buf.writeUInt16LE(m.parameterCount, w + 34);
    });
    out.methods = buf;
  }
  const defaults12 = (arr) => {
    const buf = Buffer.allocUnsafe(arr.length * 12);
    arr.forEach((r, i) => {
      const w = i * 12;
      buf.writeInt32LE(s32(r.idx), w);
      buf.writeInt32LE(s32(r.typeIndex), w + 4);
      buf.writeInt32LE(s32(r.val), w + 8);
    });
    return buf;
  };
  out.parameterDefaultValues = defaults12(paramDefaults);
  out.fieldDefaultValues = defaults12(fieldDefaults);
  out.fieldAndParameterDefaultValueData = T.d20;
  out.fieldMarshaledSizes = defaults12(marshaled);
  {
    const buf = Buffer.allocUnsafe(params.length * 12);
    params.forEach((p, i) => {
      const w = i * 12;
      buf.writeUInt32LE(p.nameIndex, w);
      buf.writeUInt32LE(p.token, w + 4);
      buf.writeInt32LE(p.typeIndex, w + 8);
    });
    out.parameters = buf;
  }
  {
    const buf = Buffer.allocUnsafe(fields.length * 12);
    fields.forEach((f, i) => {
      const w = i * 12;
      buf.writeUInt32LE(f.nameIndex, w);
      buf.writeInt32LE(f.typeIndex, w + 4);
      buf.writeUInt32LE(f.token, w + 8);
    });
    out.fields = buf;
  }
  {
    const buf = Buffer.allocUnsafe(gps.length * 16);
    gps.forEach((g, i) => {
      const w = i * 16;
      /* Stock v31: genericParameters[].ownerIndex is the index of the owning
         generic *container* (genericContainers[]), not the type/method index
         that container stores in its own ownerIndex. GMW2 carries the
         container index in the parameter row; emit that. */
      const owner = g.containerIndex >= 0 && g.containerIndex < gcs.length ? g.containerIndex : -1;
      buf.writeInt32LE(owner, w);
      buf.writeUInt32LE(g.nameIndex, w + 4);
      buf.writeInt16LE(g.constraintsStart, w + 8);
      buf.writeInt16LE(g.constraintsCount, w + 10);
      buf.writeUInt16LE(g.num, w + 12);
      buf.writeUInt16LE(g.flags, w + 14);
    });
    out.genericParameters = buf;
  }
  {
    const n = desc[16].count;
    const buf = Buffer.allocUnsafe(n * 4);
    for (let i = 0; i < n; i++) buf.writeInt32LE(T.d16.readUInt16LE(i * 2), i * 4);
    out.genericParameterConstraints = buf;
  }
  {
    const buf = Buffer.allocUnsafe(gcs.length * 16);
    gcs.forEach((g, i) => {
      const w = i * 16;
      buf.writeInt32LE(s32(g.ownerIndex), w);
      buf.writeInt32LE(g.argc, w + 4);
      buf.writeInt32LE(g.isMethod, w + 8);
      buf.writeInt32LE(g.genericParameterStart, w + 12);
    });
    out.genericContainers = buf;
  }
  out.nestedTypes = Buffer.from(T.d47);
  {
    const n = desc[40].count;
    const buf = Buffer.allocUnsafe(n * 4);
    for (let i = 0; i < n; i++) buf.writeInt32LE(T.d40.readUInt16LE(i * 2), i * 4);
    out.interfaces = buf;
  }
  out.vtableMethods = Buffer.from(T.d28);
  {
    const n = desc[39].count;
    const buf = Buffer.allocUnsafe(n * 8);
    for (let i = 0; i < n; i++) {
      buf.writeInt32LE(T.d39.readUInt16LE(i * 6), i * 8);
      buf.writeInt32LE(T.d39.readUInt32LE(i * 6 + 2), i * 8 + 4);
    }
    out.interfaceOffsets = buf;
  }
  let enumBase = -1;
  for (const t of typeDefs) {
    if (heapStr(t.nameIndex) === 'Enum' && heapStr(t.namespaceIndex) === 'System') { enumBase = t.byvalTypeIndex; break; }
  }
  if (enumBase < 0) throw new Error('GMW2 metadata has no System.Enum type definition');
  let enumCount = 0;
  let enumValueFields = 0;
  let enumValueTypeDiffers = 0;
  let zeroedExportedRanges = 0;
  {
    const buf = Buffer.allocUnsafe(typeDefs.length * 88);
    typeDefs.forEach((t, i) => {
      const w = i * 88;
      const isEnum = ((t.bitfield >> 1) & 1) === 1;
      if (isEnum) {
        enumCount++;
        if (t.parentIndex < 0) throw new Error('GMW2 enum typeDef ' + i + ' has no parent (underlying) type index');
        /* Stock v31 stores parentIndex = System.Enum's type index and
           elementTypeIndex = the underlying primitive's type index, which is
           what GMW2 keeps in its parent slot. The value__ field holds a
           separate Il2CppType entry with field attributes attached, so its
           type index legitimately differs; only count that here. */
        const f = t.fieldStart >= 0 && t.fieldStart < fields.length ? fields[t.fieldStart] : null;
        if (f && heapStr(f.nameIndex) === 'value__') {
          enumValueFields++;
          if (f.typeIndex !== t.parentIndex) enumValueTypeDiffers++;
        }
      }
      buf.writeUInt32LE(t.nameIndex, w);
      buf.writeUInt32LE(t.namespaceIndex, w + 4);
      buf.writeInt32LE(t.byvalTypeIndex, w + 8);
      buf.writeInt32LE(t.declaringTypeIndex, w + 12);
      buf.writeInt32LE(isEnum ? enumBase : t.parentIndex, w + 16);
      buf.writeInt32LE(isEnum ? t.parentIndex : -1, w + 20);
      buf.writeInt32LE(t.genericContainerIndex, w + 24);
      buf.writeUInt32LE(t.flags, w + 28);
      buf.writeInt32LE(t.fieldStart, w + 32);
      buf.writeInt32LE(t.methodStart, w + 36);
      buf.writeInt32LE(t.eventStart, w + 40);
      buf.writeInt32LE(t.propertyStart, w + 44);
      buf.writeInt32LE(t.nestedTypesStart, w + 48);
      buf.writeInt32LE(t.interfacesStart, w + 52);
      buf.writeInt32LE(t.vtableStart, w + 56);
      buf.writeInt32LE(t.interfaceOffsetsStart, w + 60);
      for (let c = 0; c < 8; c++) buf.writeUInt16LE(t.counts[c], w + 64 + c * 2);
      buf.writeUInt32LE(t.bitfield, w + 80);
      buf.writeUInt32LE(t.token, w + 84);
    });
    const seen = new Uint8Array(typeDefs.length);
    let rec = 0;
    gcs.forEach((g, ci) => {
      if (g.isMethod) return;
      if (g.ownerIndex < 0 || g.ownerIndex >= typeDefs.length) return;
      if (seen[g.ownerIndex]) return;
      seen[g.ownerIndex] = 1;
      buf.writeInt32LE(ci, g.ownerIndex * 88 + 24);
      rec++;
    });
    out.typeDefinitions = buf;
    var containersRecovered = rec;
  }
  {
    const n = desc[7].count;
    const buf = Buffer.allocUnsafe(n * 40);
    for (let i = 0; i < n; i++) {
      const o = i * 36;
      const w = i * 40;
      buf.writeUInt32LE(T.d7.readUInt32LE(o), w);
      buf.writeInt32LE(s32(T.d7.readUInt32LE(o + 4)), w + 4);
      buf.writeInt32LE(T.d7.readUInt16LE(o + 8), w + 8);
      buf.writeInt32LE(T.d7.readUInt16LE(o + 10), w + 12);
      /* exportedTypeStart/Count index exportedTypeDefinitions, which GMW2 does
         not carry (absent from stock output). Leaving the counts pointing at an
         empty table crashes tools that enumerate exported types (Cpp2IL does),
         so zero both fields and account for every zeroed row. */
      const exStart = T.d7.readUInt16LE(o + 12);
      const exCount = T.d7.readUInt16LE(o + 14);
      if ((exStart !== 0 && exStart !== 0xffff) || (exCount !== 0 && exCount !== 0xffff)) zeroedExportedRanges++;
      buf.writeInt32LE(0, w + 16);
      buf.writeInt32LE(0, w + 20);
      buf.writeUInt32LE(T.d7.readUInt32LE(o + 16), w + 24);
      buf.writeUInt32LE(T.d7.readUInt32LE(o + 24), w + 28);
      buf.writeInt32LE(T.d7.readUInt32LE(o + 28), w + 32);
      buf.writeInt32LE(T.d7.readUInt32LE(o + 32), w + 36);
    }
    out.images = buf;
  }
  {
    const n = desc[46].count;
    const buf = Buffer.allocUnsafe(n * 64);
    for (let i = 0; i < n; i++) {
      const o = i * 68;
      const w = i * 64;
      const rstart = T.d46.readUInt32LE(o + 12) >>> 0;
      buf.writeInt32LE(s32(T.d46.readUInt32LE(o)), w);
      buf.writeUInt32LE(T.d46.readUInt32LE(o + 4), w + 4);
      buf.writeInt32LE(rstart === 0xffffffff ? 0 : s32(rstart), w + 8);
      buf.writeInt32LE(s32(T.d46.readUInt32LE(o + 16)), w + 12);
      buf.writeUInt32LE(T.d46.readUInt32LE(o + 20), w + 16);
      buf.writeUInt32LE(T.d46.readUInt32LE(o + 24), w + 20);
      buf.writeUInt32LE(T.d46.readUInt32LE(o + 28), w + 24);
      buf.writeUInt32LE(T.d46.readUInt32LE(o + 32), w + 28);
      buf.writeInt32LE(s32(T.d46.readUInt32LE(o + 36)), w + 32);
      buf.writeUInt32LE(T.d46.readUInt32LE(o + 40), w + 36);
      buf.writeInt32LE(T.d46.readUInt32LE(o + 44), w + 40);
      buf.writeInt32LE(T.d46.readUInt32LE(o + 48), w + 44);
      buf.writeInt32LE(T.d46.readUInt32LE(o + 52), w + 48);
      buf.writeInt32LE(T.d46.readUInt32LE(o + 56), w + 52);
      T.d46.copy(buf, w + 56, o + 60, o + 68);
    }
    out.assemblies = buf;
  }
  const attr = translateAttributeBlobs(T.d6, T.d5, typeDefs, methods);
  out.attributeData = attr.data;
  out.attributeDataRange = attr.ranges;
  timings.build = Date.now() - tBuild;

  const tAssemble = Date.now();
  const { blob, placed } = assemble(out);
  timings.assemble = Date.now() - tAssemble;

  const counts = {};
  for (const [key, stride] of [
    ['events', 24], ['properties', 20], ['methods', 36], ['parameters', 12],
    ['fields', 12], ['genericParameters', 16], ['genericContainers', 16],
    ['genericParameterConstraints', 4], ['nestedTypes', 4], ['interfaces', 4],
    ['vtableMethods', 4], ['interfaceOffsets', 8], ['typeDefinitions', 88],
    ['images', 40], ['assemblies', 64], ['fieldRefs', 8],
  ]) counts[key] = out[key] ? (out[key].length / stride) | 0 : 0;
  counts.fieldDefaultValues = fieldDefaults.length;
  counts.parameterDefaultValues = paramDefaults.length;
  counts.fieldMarshaledSizes = marshaled.length;
  counts.stringLiteral = desc[42].count;
  counts.attributeDataRange = desc[6].count;
  counts.string = heap.length;
  counts.stringLiteralData = T.d8.length;
  counts.attributeData = attr.data.length;

  let validation = null;
  try {
    const { validateMetadata } = require('./il2cpp-metadata');
    const v = validateMetadata(blob);
    validation = {
      ok: v.ok,
      issues: (v.issues || []).map(i => ({ severity: i.severity, code: i.code, detail: i.detail })),
    };
  } catch (e) {
    validation = { ok: false, issues: [{ severity: 'error', code: 'validator-failed', detail: e.message }] };
  }

  /* Layer-2 descriptor ledger: every non-empty row with its physical offset,
     byte count, seed (if enciphered) and whether a stock v31 section consumed it. */
  const layer2Rows = [];
  for (let i = 0; i < desc.length; i++) {
    const d = desc[i];
    if (!d.count && !d.size) continue;
    const t = GMW2_PROFILE.tables[i];
    const enc = GMW2_PROFILE.encrypted[i] || null;
    const bias = biasOf(i);
    layer2Rows.push({
      index: i,
      role: t ? t.role : null,
      count: d.count,
      bytes: d.size,
      descriptorOffset: d.off,
      physicalOffset: bias === null ? null : (d.off + bias) >>> 0,
      storedOffset: d.off,
      bias: bias === null ? null : bias,
      encrypted: !!enc,
      seed: enc ? '0x' + enc.seed.toString(16).padStart(16, '0') : null,
      emitted: !!t,
      note: t && t.note ? t.note : null,
    });
  }
  const mappedRoles = new Set(Object.values(GMW2_PROFILE.tables).map(t => t.role));
  const absent = STOCK_ORDER.filter(name => !out[name] || !out[name].length);
  const notEmitted = [...mappedRoles].filter(role => !out[role] || !out[role].length);
  const dropped = layer2Rows.filter(r => !r.emitted).map(r => ({
    index: r.index,
    count: r.count,
    bytes: r.bytes,
    note: 'carried by the GMW2 layer but matches no stock v31 section; not emitted',
  }));

  timings.total = Date.now() - started;
  return {
    data: blob,
    report: {
      profile: { id: GMW2_PROFILE.id, label: GMW2_PROFILE.label },
      headerSeed: '0x' + GMW2_PROFILE.headerSeed.toString(16),
      headerBytes: GMW2_PROFILE.headerSize,
      descriptorRows: GMW2_PROFILE.descriptors,
      sbox: { va: '0x' + GMW2_PROFILE.sboxVa.toString(16), source: 'libil2cpp.so', fileOffset: elfFor(lib).vaddrToOff(GMW2_PROFILE.sboxVa) },
      tables: layer2Rows,
      counts,
      placed,
      rewrites: {
        genericContainersRecovered: containersRecovered,
        enumParentIndex: enumCount,
        enumBaseTypeIndex: enumBase,
        enumValueFieldEntries: enumValueFields,
        enumValueFieldTypeIndexDiffers: enumValueTypeDiffers,
        attributeConstructorTokens: attr.stats.constructors,
        attributeNamedArgTypeIndexes: attr.stats.namedArgTypeRewrites,
        imageExportedTypeRangesZeroed: zeroedExportedRanges,
      },
      attributes: attr.stats,
      dropped,
      notEmitted,
      absent,
      validation,
      timings,
    },
  };
}

/* --------------------------------------------------------------- recovery */

/**
 * Recover a stock v31 metadata buffer from a GMW1-wrapped input, including the
 * GMW2 layer when present. The caller is expected to pass libgmw.so and the
 * APK path (or certificate DER).
 * @param {{meta:Buffer, lib:Buffer, libGmw:Buffer, apkPath?:string, certDer?:Buffer}} opts
 * @returns {{data:Buffer, report:object}}
 */
function recoverGmwMetadata(opts) {
  const started = Date.now();
  const { meta, lib, libGmw, apkPath, certDer } = opts || {};
  if (!isGmw1Wrapper(meta)) throw new Error('metadata is not a GMW1 wrapper');
  if (!Buffer.isBuffer(libGmw)) throw new Error('libgmw.so was not extracted from the APK; the GMW1 key is derived from it');
  if (!Buffer.isBuffer(lib)) throw new Error('libil2cpp.so was not extracted from the APK; the GMW2 S-box is read from it');
  let cert = certDer || null;
  let certInfo = null;
  if (!cert) {
    if (!apkPath || !fs.existsSync(apkPath)) throw new Error('APK path is required to read the signing certificate that binds the GMW1 key');
    certInfo = readApkSigningCert(apkPath);
    cert = certInfo.cert;
  }
  const t0 = Date.now();
  const unwrap = unwrapGmw1(meta, libGmw, cert);
  const tWrapper = Date.now() - t0;
  const wrapper = { ...unwrap.report };
  if (certInfo) {
    wrapper.certScheme = certInfo.scheme;
    wrapper.signingBlockBytes = certInfo.blockSize;
    wrapper.signingBlockIds = certInfo.pairs;
  }
  let inner = unwrap.data;
  const layers = [{ id: 'gmw1', label: GMW1_PROFILE.label, outputBytes: inner.length }];
  if (inner.length >= 4 && inner.readUInt32LE(0) === 0xfab11baf) {
    return {
      data: inner,
      report: {
        mode: 'gmw',
        profile: { id: 'gilla-gmw1', label: 'Gilla GMW1 wrapper (plaintext is stock v31)' },
        inputSize: meta.length,
        outputSize: inner.length,
        timings: { wrapper: tWrapper, total: Date.now() - started },
        wrapper,
        layer2: null,
        validation: null,
      },
    };
  }
  const t1 = Date.now();
  const conv = convertGmw2(inner, lib);
  const tLayer2 = Date.now() - t1;
  layers.push({ id: 'gmw2', label: GMW2_PROFILE.label, outputBytes: conv.data.length });
  return {
    data: conv.data,
    report: {
      mode: 'gmw',
      profile: { id: 'gilla-gmw1+gmw2', label: 'Gilla GMW1 wrapper + GMW2 table layer -> stock IL2CPP v31' },
      inputSize: meta.length,
      outputSize: conv.data.length,
      timings: { wrapper: tWrapper, layer2: tLayer2, total: Date.now() - started },
      layers,
      wrapper,
      layer2: conv.report,
      counts: conv.report.counts,
      validation: conv.report.validation,
    },
  };
}

module.exports = {
  isGmw1Wrapper,
  recoverGmwMetadata,
  unwrapGmw1,
  deriveGmw1Key,
  readApkSigningCert,
  gmw2Decrypt,
  detectGmw2,
  convertGmw2,
  translateAttributeBlobs,
  GMW1_PROFILE,
  GMW2_PROFILE,
};
