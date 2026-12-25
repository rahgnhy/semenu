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
     an encrypted header of {count, offset, size} or {size, offset, count}
     descriptors (66 rows in the older build, 116 in the newer one), then
     tables encrypted with a xorshift64 keystream plus an S-box read from
     libil2cpp.so. Table offsets carry a per-table bias; encrypted tables use
     per-table seeds. Rows are stock IL2CPP v31 structures with narrowed index
     fields, so the converter widens them back into stock v31 sections.

   Both layers validate every build-specific constant against the data it
   produces (header shape, row strides, physical ranges, empty rows). Build
   specific VM addresses, S-boxes, biases and seeds live in the profile entries
   below; the GMW1 VM layout itself is discovered from libgmw.so's .rodata.
   If a check fails the converter throws with the files and bytes that disagreed,
   never a partial or guessed metadata file.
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
    throw new Error(`GMW1 VM: ${name} at VA 0x${region.va.toString(16)} (${region.size} B) is not backed by libgmw.so`);
  }
  return lib.subarray(off, off + region.size);
}

/* The VM data block sits at the end of libgmw.so .rodata: a 24-byte jump table
   immediately before a region made of one 0x908-byte program and three 256-byte
   lookup tables (two substitution permutations and an op map), in build-specific
   order. The 16-byte instruction key table is one of the two 16-byte slots next
   to the ChaCha sigma. Everything is discovered from .rodata and proven by
   simulating the candidates. */
const GMW1_VM = {
  sigma: Buffer.from('expand 32-byte k', 'latin1'),
  programSize: 0x908,
  tableSize: 0x100,
  jumpTableSize: 24,
};

function findPermWindows(lib, ro) {
  const out = [];
  const end = ro.offset + ro.size;
  for (let o = ro.offset; o + 0x100 <= end; o++) {
    const seen = new Uint8Array(256);
    let ok = true;
    for (let i = 0; i < 0x100; i++) {
      const v = lib[o + i];
      if (seen[v]) { ok = false; break; }
      seen[v] = 1;
    }
    if (ok) out.push({ va: ro.addr + (o - ro.offset), size: 0x100 });
  }
  return out;
}

function findOpMapWindows(lib, ro) {
  const out = [];
  const end = ro.offset + ro.size;
  for (let o = ro.offset; o + 0x100 <= end; o++) {
    const seen = new Uint8Array(8);
    let ok = true;
    for (let i = 0; i < 0x100; i++) {
      const v = lib[o + i];
      if (v > 7) { ok = false; break; }
      seen[v] = 1;
    }
    if (ok && seen.every(Boolean)) out.push({ va: ro.addr + (o - ro.offset), size: 0x100 });
  }
  return out;
}

function discoverGmw1Vm(libGmw, info) {
  const ro = (info.sections || []).find(s => s && s.name === '.rodata');
  if (!ro || !(ro.size > 0)) throw new Error('GMW1 VM: libgmw.so has no .rodata section');
  const end = ro.offset + ro.size;
  const roVaEnd = ro.addr + ro.size;
  const sigma = [];
  for (let at = ro.offset; at + GMW1_VM.sigma.length <= end;) {
    const idx = libGmw.indexOf(GMW1_VM.sigma, at);
    if (idx < 0 || idx + GMW1_VM.sigma.length > end) break;
    sigma.push(idx);
    at = idx + 1;
  }
  if (sigma.length !== 1) {
    throw new Error('GMW1 VM: expected exactly one ChaCha sigma in libgmw.so .rodata, found ' + sigma.length);
  }
  const sigmaVa = ro.addr + (sigma[0] - ro.offset);
  const perms = findPermWindows(libGmw, ro);
  const opMaps = findOpMapWindows(libGmw, ro);
  if (perms.length !== 2) {
    throw new Error('GMW1 VM: expected exactly 2 substitution tables (256-byte permutations) in libgmw.so .rodata, found ' + perms.length);
  }
  if (opMaps.length !== 1) {
    throw new Error('GMW1 VM: expected exactly 1 op map (256-byte 0..7 table) in libgmw.so .rodata, found ' + opMaps.length);
  }
  const regionSize = GMW1_VM.programSize + 3 * GMW1_VM.tableSize;
  const regionVa = roVaEnd - regionSize;
  if (regionVa < ro.addr) throw new Error('GMW1 VM: .rodata is too small to hold the VM data region');
  if (sigmaVa < ro.addr || sigmaVa + 16 > regionVa) {
    throw new Error('GMW1 VM: ChaCha sigma at VA 0x' + sigmaVa.toString(16) + ' is not before the VM data region at 0x' + regionVa.toString(16));
  }
  const blocks = [
    { kind: 'substitution table A', ...perms[0] },
    { kind: 'substitution table B', ...perms[1] },
    { kind: 'op map', ...opMaps[0] },
  ].sort((a, b) => a.va - b.va);
  for (const b of blocks) {
    if (b.va < regionVa || b.va + b.size > roVaEnd) {
      throw new Error('GMW1 VM: ' + b.kind + ' at VA 0x' + b.va.toString(16) + ' lies outside the VM data region 0x' + regionVa.toString(16) + '..0x' + roVaEnd.toString(16));
    }
  }
  const gaps = [];
  let cur = regionVa;
  for (const b of blocks) {
    if (b.va < cur) throw new Error('GMW1 VM: ' + b.kind + ' at VA 0x' + b.va.toString(16) + ' overlaps another VM table');
    if (b.va > cur) gaps.push({ va: cur, size: b.va - cur });
    cur = b.va + b.size;
  }
  if (cur < roVaEnd) gaps.push({ va: cur, size: roVaEnd - cur });
  if (gaps.length !== 1 || gaps[0].size !== GMW1_VM.programSize) {
    const detail = gaps.length ? gaps.map(g => g.size + ' B at 0x' + g.va.toString(16)).join(', ') : 'none';
    throw new Error('GMW1 VM: expected one ' + GMW1_VM.programSize + '-byte program gap between the VM tables, found ' + detail);
  }
  const sub0 = { va: perms[0].va, size: 0x100 };
  const sub1 = { va: perms[1].va, size: 0x100 };
  const opMap = { va: opMaps[0].va, size: 0x100 };
  const jumpTable = { va: regionVa - GMW1_VM.jumpTableSize, size: GMW1_VM.jumpTableSize };
  if (jumpTable.va < ro.addr) throw new Error('GMW1 VM: jump table at VA 0x' + jumpTable.va.toString(16) + ' falls before .rodata');
  const program = { va: gaps[0].va, size: GMW1_VM.programSize };
  const keyCandidates = [];
  for (const va of [sigmaVa - 16, sigmaVa + 16]) {
    if (va >= ro.addr && va + 16 <= regionVa) keyCandidates.push({ va, size: 16 });
  }
  if (!keyCandidates.length) {
    throw new Error('GMW1 VM: no 16-byte key table slot next to the sigma at VA 0x' + sigmaVa.toString(16));
  }
  return { sigmaVa, regionVa, keyCandidates, jumpTable, program, sub0, sub1, opMap };
}

function runGmw1Vm(libGmw, info, layout) {
  const keyTab = readRegion(libGmw, info, layout.keyTable, 'key table');
  const jumpTab = readRegion(libGmw, info, layout.jumpTable, 'jump table');
  const prog = readRegion(libGmw, info, layout.program, 'program');
  const sub0 = readRegion(libGmw, info, layout.sub0, 'substitution table A');
  const sub1 = readRegion(libGmw, info, layout.sub1, 'substitution table B');
  const opMap = readRegion(libGmw, info, layout.opMap, 'op map');
  const jt = [];
  for (let i = 0; i < 6; i++) jt.push(jumpTab.readInt32LE(i * 4));
  const V = new Uint8Array(8);
  const OUT = new Uint8Array(32);
  const ops = { reads: 0, xors: 0, sub0: 0, sub1: 0, rots: 0, stores: 0, invalid: 0 };
  let steps = 0;
  let halted = false;
  for (let x8 = 0; x8 + 4 <= prog.length; x8 += 4) {
    steps++;
    const b0 = prog[x8] ^ keyTab[x8 & 0xc];
    const b1 = prog[x8 + 1] ^ keyTab[(x8 + 1) & 0xd];
    const b2 = prog[x8 + 2] ^ keyTab[(x8 + 2) & 0xe];
    const b3 = prog[x8 + 3] ^ keyTab[(x8 + 3) & 0xf];
    const op = opMap[b0 & 0xff];
    if (op === 7) { halted = true; break; }
    if (op === 1) {
      if (b1 <= 5 && b2 <= 0x1f && b3 <= 7) {
        const va = layout.jumpTable.va + jt[b1] + b2;
        const off = info.vaddrToOff(va);
        if (!(off >= 0) || off >= libGmw.length) ops.invalid++;
        else { V[b3] = libGmw[off]; ops.reads++; }
      } else ops.invalid++;
    } else if (op === 2) {
      if (b1 <= 7 && b2 <= 7 && b3 <= 7) { V[b3] = V[b1] ^ V[b2]; ops.xors++; }
      else ops.invalid++;
    } else if (op === 3) {
      if (b1 <= 7 && b3 <= 7) { V[b3] = sub0[V[b1]]; ops.sub0++; }
      else ops.invalid++;
    } else if (op === 4) {
      if (b1 <= 7 && b3 <= 7) { V[b3] = sub1[V[b1]]; ops.sub1++; }
      else ops.invalid++;
    } else if (op === 5) {
      if (b1 <= 7 && b3 <= 7) {
        const r = b2 & 7;
        V[b3] = r === 0 ? V[b1] : (((V[b1] << r) | (V[b1] >>> (8 - r))) & 0xff);
        ops.rots++;
      } else ops.invalid++;
    } else if (op === 6) {
      if (b1 <= 0x1f && b2 <= 7) { OUT[b1] = V[b2]; ops.stores++; }
      else ops.invalid++;
    } else ops.invalid++;
  }
  return { key: Buffer.from(OUT), steps, halted, invalid: ops.invalid, ops };
}

/**
 * Discover the libgmw.so bytecode VM layout from .rodata, execute it and return
 * the 32-byte K_vm. The VM has 8 byte registers and 32 output bytes; instruction
 * bytes are XORed with a repeating 16-byte key table and dispatched through a
 * 256-byte op map. The key table slot, table order, program gap and jump table
 * are derived per build and the winning slot must halt on the program's final
 * instruction with zero invalid operand encodings.
 * @param {Buffer} libGmw
 */
function deriveGmw1Key(libGmw) {
  let info;
  try { info = parseElf(libGmw); }
  catch (e) { throw new Error('libgmw.so is not a readable ELF: ' + e.message); }
  if (info.header && info.header.machine !== 0xb7) throw new Error('libgmw.so is not AArch64 (e_machine ' + Number(info.header && info.header.machine).toString(16) + ')');
  const discovered = discoverGmw1Vm(libGmw, info);
  const lastStep = discovered.program.size / 4;
  const accepted = [];
  const failures = [];
  for (const keyTable of discovered.keyCandidates) {
    const layout = {
      keyTable,
      jumpTable: discovered.jumpTable,
      program: discovered.program,
      sub0: discovered.sub0,
      sub1: discovered.sub1,
      opMap: discovered.opMap,
    };
    let run;
    try { run = runGmw1Vm(libGmw, info, layout); }
    catch (e) { failures.push('slot 0x' + keyTable.va.toString(16) + ': ' + e.message); continue; }
    if (run.halted && run.invalid === 0 && run.steps === lastStep) {
      accepted.push({ layout, run });
    } else {
      const why = run.halted
        ? (run.invalid ? run.invalid + ' invalid instruction(s)' : 'halted at step ' + run.steps + ' instead of ' + lastStep)
        : 'did not halt within ' + discovered.program.size + ' B';
      failures.push('slot 0x' + keyTable.va.toString(16) + ': ' + why);
    }
  }
  if (accepted.length !== 1) {
    throw new Error('GMW1 VM: expected one key table next to the sigma at VA 0x' + discovered.sigmaVa.toString(16) +
      ' to run the ' + discovered.program.size + '-byte program cleanly, accepted ' + accepted.length +
      (failures.length ? ' (' + failures.join('; ') + ')' : ''));
  }
  const { layout, run } = accepted[0];
  return {
    key: run.key,
    steps: run.steps,
    ops: {
      reads: run.ops.reads,
      xors: run.ops.xors,
      sub0: run.ops.sub0,
      sub1: run.ops.sub1,
      rots: run.ops.rots,
      stores: run.ops.stores,
    },
    layout: {
      sigmaVa: discovered.sigmaVa,
      keyTableVa: layout.keyTable.va,
      jumpTableVa: layout.jumpTable.va,
      programVa: layout.program.va,
      programBytes: layout.program.size,
      sub0Va: layout.sub0.va,
      sub1Va: layout.sub1.va,
      opMapVa: layout.opMap.va,
    },
  };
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
      kvmLayout: vm.layout,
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

/* Newer Gilla builds (Unity 6000.5) use a 116-row header with the descriptor
   fields ordered {size, off, count}, a different header seed and S-box VA, and
   a larger set of narrowed tables (including a populated fieldRefs table). */
const GMW2_PROFILE_V2 = {
  id: 'gilla-gmw2-v2',
  label: 'Gilla GMW2 metadata layer v2 (xorshift64 + S-box table cipher, 116 descriptor rows)',
  headerSize: 0x570,
  descriptors: 116,
  descriptorCount: 116,
  descriptorLayout: 'size-off-count',
  headerSeed: 0x14610601a8afeb00n,
  sboxVa: 0x192b9a3,
  raw: {
    0: -0x29c, 23: -0x1d60, 36: -0x1fac, 37: 0x1bc0, 38: 0x5e8,
    44: 0x1634, 46: -0x1c6c, 48: 0x824, 74: -0x13b8, 82: -0x244,
    84: 0x27c, 94: 0x730, 97: 0x1aa4, 98: 0x1160, 102: 0x728,
    106: 0x1578, 107: -0x1d50, 115: -0x894,
  },
  encrypted: {
    1: { bias: 0x324, seed: 0x0bb8457636cc54a4n },
    6: { bias: 0xdf8, seed: 0x466d69c9dcaac3ebn },
    21: { bias: -0xb0c, seed: 0x0ff391d79de076e8n },
    33: { bias: -0xed8, seed: 0x949a7dc0785abedbn },
    73: { bias: -0x1990, seed: 0x306cd1029f72a101n },
    87: { bias: -0x1604, seed: 0x39a0666587626151n },
    105: { bias: -0x18f0, seed: 0x1aa0a41290421a48n },
  },
  tables: {
    0: { role: 'interfaceOffsets', gmwStride: 6, stockStride: 8 },
    1: { role: 'stringLiteralData', gmwStride: 1, stockStride: 1 },
    6: { role: 'fields', gmwStride: 10, stockStride: 12 },
    21: { role: 'assemblies', gmwStride: 68, stockStride: 64 },
    23: { role: 'genericParameterConstraints', gmwStride: 2, stockStride: 4 },
    33: { role: 'stringLiteral', gmwStride: 4, stockStride: 8, note: 'u32 offsets into stringLiteralData -> stock {length, dataIndex}' },
    36: { role: 'fieldAndParameterDefaultValueData', gmwStride: 1, stockStride: 1 },
    37: { role: 'images', gmwStride: 36, stockStride: 40 },
    38: { role: 'interfaces', gmwStride: 2, stockStride: 4 },
    44: { role: 'fieldMarshaledSizes', gmwStride: 10, stockStride: 12 },
    46: { role: 'parameters', gmwStride: 10, stockStride: 12 },
    48: { role: 'attributeData', gmwStride: 1, stockStride: 1, note: 'blobs translated to stock v29+ attribute layout' },
    73: { role: 'string', gmwStride: 1, stockStride: 1 },
    74: { role: 'events', gmwStride: 22, stockStride: 24 },
    82: { role: 'fieldRefs', gmwStride: 6, stockStride: 8, note: 'narrowed {u16 typeIndex, u32 fieldIndex} widened to stock v31 8-byte rows' },
    84: { role: 'typeDefinitions', gmwStride: 66, stockStride: 88 },
    87: { role: 'methods', gmwStride: 30, stockStride: 36 },
    94: { role: 'genericParameters', gmwStride: 14, stockStride: 16 },
    97: { role: 'parameterDefaultValues', gmwStride: 10, stockStride: 12 },
    98: { role: 'fieldDefaultValues', gmwStride: 10, stockStride: 12 },
    102: { role: 'attributeDataRange', gmwStride: 8, stockStride: 8, note: 'ctor tokens rewritten from 0x60000000|(idx<<1)|1 to int32 method index' },
    105: { role: 'properties', gmwStride: 20, stockStride: 20 },
    106: { role: 'vtableMethods', gmwStride: 4, stockStride: 4 },
    107: { role: 'genericContainers', gmwStride: 9, stockStride: 16 },
    115: { role: 'nestedTypes', gmwStride: 4, stockStride: 4 },
  },
  emptyDescriptors: [29, 50, 62],
};

const GMW2_PROFILE_V3 = {
  id: 'gilla-gmw2-v3',
  label: 'Gilla GMW2 metadata layer v3 (xorshift64 + S-box table cipher, 100 descriptor rows)',
  headerSize: 0x4b0,
  descriptors: 100,
  descriptorCount: 100,
  descriptorLayout: 'off-count-size',
  headerSeed: 0x0f8aa1019c32bf88n,
  sboxVa: 0x19670eb,
  raw: {
    1: -0xf50, 10: -0x1a94, 14: -0x113c, 18: 0xe54, 19: -0x1ef8,
    20: 0x19d4, 27: -0x1e70, 29: -0xbf4, 30: -0x1e04, 37: -0xc3c,
    41: -0x1f1c, 46: -0x1858, 53: 0x15a4, 58: -0x1e5c, 64: 0x1544,
    68: 0x1f6c, 72: -0x904, 76: 0xbb8, 84: -0x514, 91: -0x9d4,
    95: -0x1b14, 98: -0x1040,
  },
  encrypted: {
    8: { bias: -0x8fc, seed: 0x6f6aa9b483ecb013n },
    13: { bias: -0x16b0, seed: 0xaa8d2fa20ff05184n },
    24: { bias: -0x1648, seed: 0xfae5d0428192b024n },
    34: { bias: 0x554, seed: 0x2feb668a864449c3n },
    63: { bias: -0x9c4, seed: 0x19de213972c5ab99n },
    85: { bias: -0x1f48, seed: 0x4bef3fe859eb8c1cn },
    89: { bias: 0x1064, seed: 0xfe1abdd6d513209dn },
  },
  tables: {
    1: { role: 'referencedAssemblies', gmwStride: 4, stockStride: 4 },
    8: { role: 'stringLiteralData', gmwStride: 1, stockStride: 1 },
    10: { role: 'nestedTypes', gmwStride: 4, stockStride: 4 },
    13: { role: 'fields', gmwStride: 10, stockStride: 12 },
    14: { role: 'events', gmwStride: 22, stockStride: 24 },
    18: { role: 'interfaceOffsets', gmwStride: 6, stockStride: 8 },
    19: { role: 'unresolvedVirtualCallParameterTypes', gmwStride: 2, stockStride: 4, note: 'narrowed u16 type indices widened to stock u32 rows' },
    20: { role: 'genericContainers', gmwStride: 9, stockStride: 16 },
    24: { role: 'methods', gmwStride: 30, stockStride: 36 },
    27: { role: 'images', gmwStride: 36, stockStride: 40 },
    29: { role: 'genericParameterConstraints', gmwStride: 2, stockStride: 4 },
    30: { role: 'parameterDefaultValues', gmwStride: 10, stockStride: 12 },
    34: { role: 'string', gmwStride: 1, stockStride: 1 },
    37: { role: 'genericParameters', gmwStride: 14, stockStride: 16 },
    41: { role: 'parameters', gmwStride: 10, stockStride: 12 },
    46: { role: 'attributeData', gmwStride: 1, stockStride: 1, note: 'blobs translated to stock v29+ attribute layout' },
    53: { role: 'fieldRefs', gmwStride: 6, stockStride: 8, note: 'narrowed {u16 typeIndex, u32 fieldIndex} widened to stock v31 8-byte rows' },
    58: { role: 'unresolvedVirtualCallParameterRanges', gmwStride: 8, stockStride: 8 },
    63: { role: 'properties', gmwStride: 20, stockStride: 20 },
    64: { role: 'fieldMarshaledSizes', gmwStride: 10, stockStride: 12 },
    68: { role: 'attributeDataRange', gmwStride: 8, stockStride: 8, note: 'ctor tokens rewritten from 0x60000000|(idx<<1)|1 to int32 method index' },
    72: { role: 'fieldDefaultValues', gmwStride: 10, stockStride: 12 },
    76: { role: 'typeDefinitions', gmwStride: 66, stockStride: 88 },
    84: { role: 'exportedTypeDefinitions', gmwStride: 4, stockStride: 4 },
    85: { role: 'assemblies', gmwStride: 68, stockStride: 64 },
    89: { role: 'stringLiteral', gmwStride: 4, stockStride: 8, note: 'u32 offsets into stringLiteralData -> stock {length, dataIndex}' },
    91: { role: 'interfaces', gmwStride: 2, stockStride: 4 },
    95: { role: 'fieldAndParameterDefaultValueData', gmwStride: 1, stockStride: 1 },
    98: { role: 'vtableMethods', gmwStride: 4, stockStride: 4 },
  },
  emptyDescriptors: [39, 44, 52],
};

const GMW2_PROFILES = [GMW2_PROFILE, GMW2_PROFILE_V2, GMW2_PROFILE_V3];

const ELF_CACHE = new WeakMap();
function elfFor(lib) {
  let info = ELF_CACHE.get(lib);
  if (!info) {
    info = parseElf(lib);
    ELF_CACHE.set(lib, info);
  }
  return info;
}

function readGmw2Sbox(lib, profile) {
  let off;
  try { off = elfFor(lib).vaddrToOff(profile.sboxVa); }
  catch (e) { throw new Error('libil2cpp.so is not a readable ELF: ' + e.message); }
  if (!(off >= 0) || off + 256 > lib.length) {
    throw new Error('GMW2 S-box VA 0x' + profile.sboxVa.toString(16) + ' (' + profile.id + ') is not mapped in libil2cpp.so (profile does not match this build)');
  }
  const sbox = Buffer.from(lib.subarray(off, off + 256));
  const seen = new Uint8Array(256);
  let ok = true;
  for (const b of sbox) { if (seen[b]) { ok = false; break; } seen[b] = 1; }
  if (!ok) throw new Error('bytes at libil2cpp.so 0x' + profile.sboxVa.toString(16) + ' (' + profile.id + ') are not a 256-byte permutation (GMW2 S-box VA does not match this build)');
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

function readDescriptors(header, profile) {
  const desc = [];
  const order = profile.descriptorLayout === 'size-off-count' ? ['size', 'off', 'count']
    : profile.descriptorLayout === 'off-count-size' ? ['off', 'count', 'size']
      : ['count', 'off', 'size'];
  for (let i = 0; i < profile.descriptors; i++) {
    const d = { index: i };
    for (let k = 0; k < 3; k++) d[order[k]] = header.readUInt32LE(i * 12 + k * 4);
    desc.push(d);
  }
  return desc;
}

function biasOf(profile, i) {
  if (profile.encrypted[i]) return profile.encrypted[i].bias;
  if (profile.raw[i] !== undefined) return profile.raw[i];
  return null;
}

const SEED_POOL_CACHE = new WeakMap();
function gmw2SeedPool(lib) {
  const hit = SEED_POOL_CACHE.get(lib);
  if (hit) return hit;
  let words;
  if (((lib.byteOffset || 0) & 3) === 0 && (lib.length & 3) === 0) {
    words = new Uint32Array(lib.buffer, lib.byteOffset, lib.length >>> 2);
  } else {
    const copy = Buffer.from(lib.subarray(0, lib.length & ~3));
    words = new Uint32Array(copy.buffer, copy.byteOffset, copy.length >>> 2);
  }
  const out = [];
  const seen = new Set();
  const n = words.length;
  for (let i = 0; i < n; i++) {
    const w0 = words[i];
    if (((w0 & 0xff800000) >>> 0) !== 0xd2800000) continue; // MOVZ 64-bit
    if (((w0 >>> 21) & 3) !== 0) continue;
    const rd = w0 & 0x1f;
    const parts = [(w0 >>> 5) & 0xffff, 0, 0, 0];
    let got = 1;
    const limit = Math.min(i + 11, n);
    for (let j = i + 1; j < limit && got < 4; j++) {
      const w = words[j];
      if (((w & 0xff800000) >>> 0) !== 0xf2800000) continue; // MOVK 64-bit
      if ((w & 0x1f) !== rd) continue;
      const hw = (w >>> 21) & 3;
      if (hw === 0) continue;
      parts[hw] = (w >>> 5) & 0xffff;
      got++;
    }
    if (got !== 4) continue;
    const lo = (parts[0] | (parts[1] << 16)) >>> 0;
    const hi = (parts[2] | (parts[3] << 16)) >>> 0;
    const key = hi.toString(16) + ':' + lo.toString(16);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push((BigInt(hi) << 32n) | BigInt(lo));
  }
  SEED_POOL_CACHE.set(lib, out);
  return out;
}

const PERM_CACHE = new WeakMap();
function gmw2PermutationWindows(lib) {
  if (PERM_CACHE.has(lib)) return PERM_CACHE.get(lib);
  const out = [];
  let info;
  try { info = elfFor(lib); } catch (e) { PERM_CACHE.set(lib, out); return out; }
  const ro = (info.sections || []).find(s => s && s.name === '.rodata');
  if (ro && ro.size >= 0x100) out.push(...findPermWindows(lib, ro));
  PERM_CACHE.set(lib, out);
  return out;
}

function evaluateGmw2Profile(unwrapped, lib, profile, opts) {
  const ov = opts || {};
  const eff = { ...profile, ...(ov.headerSeed !== undefined ? { headerSeed: ov.headerSeed } : {}),
    ...(ov.sboxVa !== undefined ? { sboxVa: ov.sboxVa } : {}),
    ...(ov.descriptorLayout ? { descriptorLayout: ov.descriptorLayout } : {}) };
  if (!Buffer.isBuffer(unwrapped) || unwrapped.length <= eff.headerSize) {
    return { ok: false, problems: ['buffer is too short for the ' + eff.id + ' GMW2 header (' + eff.headerSize + ' B)'], header: null, sbox: null, desc: [], profile: eff };
  }
  let sbox;
  try { sbox = ov.sbox || readGmw2Sbox(lib, eff); }
  catch (e) { return { ok: false, problems: [e.message], header: null, sbox: null, desc: [], profile: eff }; }
  const header = gmw2Decrypt(unwrapped.subarray(0, eff.headerSize), eff.headerSeed, sbox);
  const desc = readDescriptors(header, eff);
  const problems = [];
  for (const i of eff.emptyDescriptors) {
    if (desc[i].count !== 0 || desc[i].size !== 0) {
      problems.push('descriptor ' + i + ' should be empty but is ' + desc[i].count + '/' + desc[i].size + ' B');
    }
  }
  const mapped = new Set([...Object.keys(eff.raw), ...Object.keys(eff.encrypted)].map(Number));
  for (const i of mapped) {
    const d = desc[i];
    const t = eff.tables[i];
    if (!t) { problems.push('descriptor ' + i + ' has no profile role'); continue; }
    if (t.gmwStride > 1 && d.size !== d.count * t.gmwStride) {
      problems.push('descriptor ' + i + ' (' + t.role + '): ' + d.count + ' rows x ' + t.gmwStride + ' B != ' + d.size + ' B');
    }
    const phys = (d.off + biasOf(eff, i)) >>> 0;
    if (phys < eff.headerSize || phys + d.size > unwrapped.length) {
      problems.push('descriptor ' + i + ' (' + t.role + '): physical range 0x' + phys.toString(16) + '..0x' + (phys + d.size).toString(16) + ' is outside ' + unwrapped.length + ' B');
    }
  }
  const declared = Object.keys(eff.tables).length;
  if (mapped.size !== declared) problems.push('internal: profile maps ' + mapped.size + ' tables, expected ' + declared);
  return { ok: problems.length === 0, problems, header, sbox, desc, profile: eff };
}

/* Auto-discovery fallback for a build whose S-box VA and/or header seed moved:
   scan libil2cpp.so .rodata for 256-byte permutation windows, pool every 64-bit
   MOVZ/MOVK constant from the image, and try each profile shape against every
   (S-box, seed) pair. The pinned profiles are always tried first. */
function discoverGmw2Profile(unwrapped, lib) {
  const windows = gmw2PermutationWindows(lib);
  if (!windows.length) return null;
  let seeds;
  try { seeds = [null, ...gmw2SeedPool(lib)]; }
  catch (e) { seeds = [null]; }
  const layouts = ['count-off-size', 'size-off-count', 'off-count-size'];
  for (const profile of GMW2_PROFILES) {
    for (const w of windows) {
      let sbox;
      try {
        const off = elfFor(lib).vaddrToOff(w.va);
        if (!(off >= 0) || off + 256 > lib.length) continue;
        sbox = Buffer.from(lib.subarray(off, off + 256));
      } catch (e) { continue; }
      for (const seed of seeds) {
        for (const layout of layouts) {
          const opts = { sbox, sboxVa: w.va, descriptorLayout: layout };
          if (seed !== null) opts.headerSeed = seed;
          const r = evaluateGmw2Profile(unwrapped, lib, profile, opts);
          if (r.ok) return r;
        }
      }
    }
  }
  return null;
}

/**
 * Decide whether an unwrapped buffer is a GMW2 layer, and prove it from the
 * descriptor table: fixed-stride rows must have count*stride == size, every
 * pinned table must land inside the file, and the known-empty rows must be
 * empty. Each known profile is tried with its own S-box VA, header seed and
 * descriptor field order; exactly one profile must prove out.
 * @returns {{ok:boolean, problems:string[], header:Buffer|null, sbox:Buffer|null, desc:object[], profile:object|null}}
 */
function detectGmw2(unwrapped, lib) {
  const matches = [];
  const failures = [];
  for (const profile of GMW2_PROFILES) {
    const r = evaluateGmw2Profile(unwrapped, lib, profile);
    if (r.ok) matches.push(r);
    else failures.push(profile.id + ': ' + r.problems.slice(0, 3).join('; '));
  }
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) {
    return {
      ok: false,
      problems: ['buffer matches more than one GMW2 profile: ' + matches.map(m => m.profile.id).join(', ')],
      header: null, sbox: null, desc: [], profile: null,
    };
  }
  const discovered = discoverGmw2Profile(unwrapped, lib);
  if (discovered) return discovered;
  return { ok: false, problems: failures, header: null, sbox: null, desc: [], profile: null };
}

/* ---------------- GMW2 attribute blob translation (exported for tests) ---------------- */

function buildEnumWidthNote(enumWidths, typeDefs, heap) {
  const byval = new Map();
  for (const t of typeDefs) byval.set(t.byvalTypeIndex, t);
  const cstr = (off) => {
    if (!Buffer.isBuffer(heap) || off < 0 || off >= heap.length) return '';
    let e = off;
    while (e < heap.length && heap[e]) e++;
    return heap.toString('utf8', off, e);
  };
  const label = (typeIndex) => {
    const t = byval.get(typeIndex);
    if (!t) return String(typeIndex);
    const name = cstr(t.nameIndex);
    return name ? typeIndex + ' (' + name + ')' : String(typeIndex);
  };
  const groups = { '8': [], '2': [], '1': [] };
  for (const e of enumWidths || []) {
    if (groups[e.width]) groups[e.width].push(e.typeIndex);
  }
  const parts = [];
  for (const w of ['8', '2', '1']) {
    const list = groups[w];
    if (!list.length) continue;
    const bytes = w + ' byte' + (w === '1' ? '' : 's');
    if (list.length <= 4) {
      parts.push(list.map(label).join(', ') + (list.length === 1 ? ' is ' : ' are ') + bytes);
    } else {
      parts.push(list.slice(0, 4).map(label).join(', ') + ' and ' + (list.length - 4) + ' more are ' + bytes);
    }
  }
  const intro = 'Enum-typed values are stored as their underlying primitive. Widths are inferred per enum type from the blob stream (preferring compressed int, i.e. I4/U4) and held consistent across every row;';
  let tail;
  if (!parts.length) {
    tail = ' for this build every inferred enum value fits the compressed int width.';
  } else if (parts.length === 1 && groups['8'].length === 1) {
    tail = ' for this build only ' + parts[0] + '.';
  } else {
    tail = ' for this build ' + parts.join('; ') + '.';
  }
  return intro + tail + ' Values are copied verbatim.';
}

function translateAttributeBlobs(ranges, blobs, typeDefs, methods, heap) {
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
      enumWidthNote: buildEnumWidthNote(widthList, typeDefs, heap),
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
  const profile = det.profile;

  const tTables = Date.now();
  const T = {};
  const readPhysical = (i) => {
    const d = desc[i];
    const phys = (d.off + biasOf(profile, i)) >>> 0;
    if (phys < profile.headerSize || phys + d.size > meta.length) {
      throw new Error('GMW2 descriptor ' + i + ' physical range is outside the file');
    }
    return meta.subarray(phys, phys + d.size);
  };
  for (const i of Object.keys(profile.raw).map(Number)) T['d' + i] = readPhysical(i);
  for (const i of Object.keys(profile.encrypted).map(Number)) {
    T['d' + i] = gmw2Decrypt(readPhysical(i), profile.encrypted[i].seed, sbox);
  }
  const strideCheck = (key, i) => {
    const t = profile.tables[i];
    const d = desc[i];
    if (t && t.gmwStride > 1 && T[key].length !== d.count * t.gmwStride) {
      throw new Error('GMW2 descriptor ' + i + ' (' + t.role + ') is ' + T[key].length + ' B, expected ' + d.count + ' x ' + t.gmwStride);
    }
  };
  for (const i of Object.keys(profile.tables).map(Number)) {
    if (T['d' + i]) strideCheck('d' + i, i);
  }
  const R = {};
  const C = {};
  for (const i of Object.keys(profile.tables).map(Number)) {
    const t = profile.tables[i];
    if (!T['d' + i]) throw new Error('GMW2 descriptor ' + i + ' (' + t.role + ') has no raw/encrypted profile entry');
    R[t.role] = T['d' + i];
    C[t.role] = desc[i].count;
  }
  const heap = R.string;
  const heapStr = (off) => {
    if (off < 0 || off >= heap.length) return null;
    let e = off;
    while (e < heap.length && heap[e]) e++;
    return heap.toString('utf8', off, e);
  };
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
    const b = R.typeDefinitions;
    const n = C.typeDefinitions;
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
    const b = R.methods;
    const n = C.methods;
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
    const b = R.properties;
    const n = C.properties;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 20, i * 20 + 20);
      props.push({ nameIndex: r.readUInt32LE(0), get: ri(r, 4, W[11]), set: ri(r, 8, W[11]), attrs: r.readUInt32LE(12), token: r.readUInt32LE(16) });
    }
  }
  const events = [];
  {
    const b = R.events;
    const n = C.events;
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
    const b = R.fields;
    const n = C.fields;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 10, i * 10 + 10);
      fields.push({ nameIndex: r.readUInt32LE(0), typeIndex: ri(r, 4, W[0]), token: r.readUInt32LE(6) });
    }
  }
  const params = [];
  {
    const b = R.parameters;
    const n = C.parameters;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 10, i * 10 + 10);
      params.push({ nameIndex: r.readUInt32LE(0), token: r.readUInt32LE(4), typeIndex: ri(r, 8, W[0]) });
    }
  }
  const gcs = [];
  {
    const b = R.genericContainers;
    const n = C.genericContainers;
    for (let i = 0; i < n; i++) {
      const r = b.subarray(i * 9, i * 9 + 9);
      gcs.push({ ownerIndex: r.readUInt32LE(0), argc: r.readUInt16LE(4), isMethod: r[6], genericParameterStart: ri(r, 7, W[1]) });
    }
  }
  const gps = [];
  {
    const b = R.genericParameters;
    const n = C.genericParameters;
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
  const fieldDefaults = decode10(R.fieldDefaultValues, C.fieldDefaultValues);
  const paramDefaults = decode10(R.parameterDefaultValues, C.parameterDefaultValues);
  const marshaled = decode10(R.fieldMarshaledSizes, C.fieldMarshaledSizes);
  timings.decodeRows = Date.now() - tDecode;

  const tBuild = Date.now();
  const out = {};
  // string literals: offset array -> stock {length, dataIndex} rows
  {
    const rows = R.stringLiteral;
    const lit = R.stringLiteralData;
    const count = C.stringLiteral;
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
  out.fieldAndParameterDefaultValueData = R.fieldAndParameterDefaultValueData;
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
    const n = C.genericParameterConstraints;
    const buf = Buffer.allocUnsafe(n * 4);
    for (let i = 0; i < n; i++) buf.writeInt32LE(R.genericParameterConstraints.readUInt16LE(i * 2), i * 4);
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
  out.nestedTypes = Buffer.from(R.nestedTypes);
  {
    const n = C.interfaces;
    const buf = Buffer.allocUnsafe(n * 4);
    for (let i = 0; i < n; i++) buf.writeInt32LE(R.interfaces.readUInt16LE(i * 2), i * 4);
    out.interfaces = buf;
  }
  out.vtableMethods = Buffer.from(R.vtableMethods);
  {
    const n = C.interfaceOffsets;
    const buf = Buffer.allocUnsafe(n * 8);
    for (let i = 0; i < n; i++) {
      buf.writeInt32LE(R.interfaceOffsets.readUInt16LE(i * 6), i * 8);
      buf.writeInt32LE(R.interfaceOffsets.readUInt32LE(i * 6 + 2), i * 8 + 4);
    }
    out.interfaceOffsets = buf;
  }
  if (R.fieldRefs) {
    const n = C.fieldRefs;
    const buf = Buffer.allocUnsafe(n * 8);
    for (let i = 0; i < n; i++) {
      const o = i * 6;
      buf.writeUInt32LE(R.fieldRefs.readUInt16LE(o), i * 8);
      buf.writeUInt32LE(R.fieldRefs.readUInt32LE(o + 2), i * 8 + 4);
    }
    out.fieldRefs = buf;
  }
  if (R.referencedAssemblies) out.referencedAssemblies = Buffer.from(R.referencedAssemblies);
  if (R.exportedTypeDefinitions) out.exportedTypeDefinitions = Buffer.from(R.exportedTypeDefinitions);
  if (R.unresolvedVirtualCallParameterTypes) {
    const n = C.unresolvedVirtualCallParameterTypes;
    const buf = Buffer.allocUnsafe(n * 4);
    for (let i = 0; i < n; i++) buf.writeInt32LE(R.unresolvedVirtualCallParameterTypes.readUInt16LE(i * 2), i * 4);
    out.unresolvedVirtualCallParameterTypes = buf;
  }
  if (R.unresolvedVirtualCallParameterRanges) out.unresolvedVirtualCallParameterRanges = Buffer.from(R.unresolvedVirtualCallParameterRanges);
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
    const n = C.images;
    const buf = Buffer.allocUnsafe(n * 40);
    for (let i = 0; i < n; i++) {
      const o = i * 36;
      const w = i * 40;
      buf.writeUInt32LE(R.images.readUInt32LE(o), w);
      buf.writeInt32LE(s32(R.images.readUInt32LE(o + 4)), w + 4);
      buf.writeInt32LE(R.images.readUInt16LE(o + 8), w + 8);
      buf.writeInt32LE(R.images.readUInt16LE(o + 10), w + 12);
      /* exportedTypeStart/Count index exportedTypeDefinitions, which GMW2 does
         not carry (absent from stock output). Leaving the counts pointing at an
         empty table crashes tools that enumerate exported types (Cpp2IL does),
         so zero both fields and account for every zeroed row. */
      const exStart = R.images.readUInt16LE(o + 12);
      const exCount = R.images.readUInt16LE(o + 14);
      if ((exStart !== 0 && exStart !== 0xffff) || (exCount !== 0 && exCount !== 0xffff)) zeroedExportedRanges++;
      buf.writeInt32LE(0, w + 16);
      buf.writeInt32LE(0, w + 20);
      buf.writeUInt32LE(R.images.readUInt32LE(o + 16), w + 24);
      buf.writeUInt32LE(R.images.readUInt32LE(o + 24), w + 28);
      buf.writeInt32LE(R.images.readUInt32LE(o + 28), w + 32);
      buf.writeInt32LE(R.images.readUInt32LE(o + 32), w + 36);
    }
    out.images = buf;
  }
  {
    const n = C.assemblies;
    const buf = Buffer.allocUnsafe(n * 64);
    for (let i = 0; i < n; i++) {
      const o = i * 68;
      const w = i * 64;
      const rstart = R.assemblies.readUInt32LE(o + 12) >>> 0;
      buf.writeInt32LE(s32(R.assemblies.readUInt32LE(o)), w);
      buf.writeUInt32LE(R.assemblies.readUInt32LE(o + 4), w + 4);
      buf.writeInt32LE(rstart === 0xffffffff ? 0 : s32(rstart), w + 8);
      buf.writeInt32LE(s32(R.assemblies.readUInt32LE(o + 16)), w + 12);
      buf.writeUInt32LE(R.assemblies.readUInt32LE(o + 20), w + 16);
      buf.writeUInt32LE(R.assemblies.readUInt32LE(o + 24), w + 20);
      buf.writeUInt32LE(R.assemblies.readUInt32LE(o + 28), w + 24);
      buf.writeUInt32LE(R.assemblies.readUInt32LE(o + 32), w + 28);
      buf.writeInt32LE(s32(R.assemblies.readUInt32LE(o + 36)), w + 32);
      buf.writeUInt32LE(R.assemblies.readUInt32LE(o + 40), w + 36);
      buf.writeInt32LE(R.assemblies.readUInt32LE(o + 44), w + 40);
      buf.writeInt32LE(R.assemblies.readUInt32LE(o + 48), w + 44);
      buf.writeInt32LE(R.assemblies.readUInt32LE(o + 52), w + 48);
      buf.writeInt32LE(R.assemblies.readUInt32LE(o + 56), w + 52);
      R.assemblies.copy(buf, w + 56, o + 60, o + 68);
    }
    out.assemblies = buf;
  }
  if (C.attributeData > R.attributeData.length) {
    throw new Error('GMW2 attributeData count ' + C.attributeData + ' exceeds its ' + R.attributeData.length + '-byte table');
  }
  const attr = translateAttributeBlobs(R.attributeDataRange, R.attributeData.subarray(0, C.attributeData), typeDefs, methods, heap);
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
    ['referencedAssemblies', 4], ['unresolvedVirtualCallParameterTypes', 4],
    ['unresolvedVirtualCallParameterRanges', 8], ['exportedTypeDefinitions', 4],
  ]) counts[key] = out[key] ? (out[key].length / stride) | 0 : 0;
  counts.fieldDefaultValues = fieldDefaults.length;
  counts.parameterDefaultValues = paramDefaults.length;
  counts.fieldMarshaledSizes = marshaled.length;
  counts.stringLiteral = C.stringLiteral;
  counts.attributeDataRange = C.attributeDataRange;
  counts.string = heap.length;
  counts.stringLiteralData = R.stringLiteralData.length;
  counts.attributeData = attr.data.length;
  counts.fieldAndParameterDefaultValueData = R.fieldAndParameterDefaultValueData ? R.fieldAndParameterDefaultValueData.length : 0;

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
    const t = profile.tables[i];
    const enc = profile.encrypted[i] || null;
    const bias = biasOf(profile, i);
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
  const mappedRoles = new Set(Object.values(profile.tables).map(t => t.role));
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
      profile: { id: profile.id, label: profile.label },
      headerSeed: '0x' + profile.headerSeed.toString(16),
      headerBytes: profile.headerSize,
      descriptorRows: profile.descriptors,
      descriptorFields: profile.descriptorLayout || 'count-off-size',
      sbox: { va: '0x' + profile.sboxVa.toString(16), source: 'libil2cpp.so', fileOffset: elfFor(lib).vaddrToOff(profile.sboxVa) },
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
  layers.push({ id: 'gmw2', label: conv.report.profile.label, outputBytes: conv.data.length });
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
  GMW2_PROFILES,
};
