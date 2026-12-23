#!/usr/bin/env node
/* ============================================================================
   test-il2cpp-gmw.js - GMW1/GMW2 metadata recovery tests on the real Gilla
   build. Uses cached extracted payloads when present, otherwise extracts them
   from Gilla.apk; skips the real-payload checks when neither is on disk.

   usage: node scripts/test-il2cpp-gmw.js [--keep]
   ========================================================================== */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const gmw = require('../src/main/il2cpp-gmw');
const { validateMetadata, repairMetadata } = require('../src/main/il2cpp-metadata');
const { extractIl2CppPayloads } = require('../src/main/il2cpp-extract');

const APK_CANDIDATES = [
  'C:\\Users\\rayan\\Downloads\\Gilla.apk',
  'C:\\Users\\rayan\\Downloads\\gilla dump\\gilla-latest.apk',
];
const APK = APK_CANDIDATES.find(p => fs.existsSync(p)) || APK_CANDIDATES[0];
const NEW_APK = APK_CANDIDATES[1];
const CACHE = 'C:\\Users\\rayan\\AppData\\Local\\Temp\\opencode\\gilla-apk-payloads';
const NEW_CACHE = 'C:\\Users\\rayan\\AppData\\Local\\Temp\\opencode\\gilla2-payloads';
const REF = 'C:\\Users\\rayan\\AppData\\Local\\Temp\\opencode\\gilla-stock-v31.dat';

let fails = 0;
let checks = 0;
function check(label, ok, detail) {
  checks++;
  if (!ok) fails++;
  console.log(`  ${label.padEnd(56)} ${ok ? 'ok' : 'FAIL'}${detail != null && detail !== '' ? '  ' + String(detail).slice(0, 120) : ''}`);
}
function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

function payloads() {
  const cached = {
    lib: path.join(CACHE, 'lib/arm64-v8a/libil2cpp.so'),
    libGmw: path.join(CACHE, 'lib/arm64-v8a/libgmw.so'),
    meta: path.join(CACHE, 'assets/bin/Data/Managed/Metadata/global-metadata.dat'),
  };
  if (fs.existsSync(cached.lib) && fs.existsSync(cached.libGmw) && fs.existsSync(cached.meta)) return cached;
  if (!fs.existsSync(APK)) return null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'semenu-gmw-payloads-'));
  const found = extractIl2CppPayloads(APK, dir);
  if (!found.libPath || !found.gmwPath || !found.metaPath) return null;
  return { lib: found.libPath, libGmw: found.gmwPath, meta: found.metaPath, tmp: dir };
}

function newPayloads() {
  const cached = {
    lib: path.join(NEW_CACHE, 'lib/arm64-v8a/libil2cpp.so'),
    libGmw: path.join(NEW_CACHE, 'lib/arm64-v8a/libgmw.so'),
    meta: path.join(NEW_CACHE, 'assets/bin/Data/Managed/Metadata/global-metadata.dat'),
  };
  if (fs.existsSync(cached.lib) && fs.existsSync(cached.libGmw) && fs.existsSync(cached.meta)) return cached;
  if (!fs.existsSync(NEW_APK)) return null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'semenu-gmw-payloads-new-'));
  const found = extractIl2CppPayloads(NEW_APK, dir);
  if (!found.libPath || !found.gmwPath || !found.metaPath) return null;
  return { lib: found.libPath, libGmw: found.gmwPath, meta: found.metaPath, tmp: dir };
}

function main() {
  console.log('\n=== module surface ===');
  check('exports isGmw1Wrapper', typeof gmw.isGmw1Wrapper === 'function');
  check('exports recoverGmwMetadata', typeof gmw.recoverGmwMetadata === 'function');
  check('exports unwrapGmw1', typeof gmw.unwrapGmw1 === 'function');
  check('exports detectGmw2 / convertGmw2', typeof gmw.detectGmw2 === 'function' && typeof gmw.convertGmw2 === 'function');
  check('isGmw1Wrapper rejects stock magic', gmw.isGmw1Wrapper(Buffer.from([0xaf, 0x1b, 0xb1, 0xfa, 0, 0, 0, 0])) === false);
  check('isGmw1Wrapper rejects short buffer', gmw.isGmw1Wrapper(Buffer.from('GMW')) === false);

  const p = payloads();
  if (!p) {
    console.log('\n=== real Gilla payloads ===\n  skipped (no cached payloads and no Gilla.apk)');
    summary();
    return;
  }

  const meta = fs.readFileSync(p.meta);
  const lib = fs.readFileSync(p.lib);
  const libGmw = fs.readFileSync(p.libGmw);

  console.log('\n=== GMW1 wrapper ===');
  check('GMW1 magic detected', gmw.isGmw1Wrapper(meta), meta.subarray(0, 4).toString('latin1'));
  const t0 = Date.now();
  const res = gmw.recoverGmwMetadata({ meta, lib, libGmw, apkPath: APK });
  const ms = Date.now() - t0;
  const r = res.report;
  check('recovered bytes length 17,873,612', res.data.length === 17873612, res.data.length);
  check('metadata magic is stock 0xFAB11BAF', res.data.readUInt32LE(0) === 0xfab11baf, '0x' + res.data.readUInt32LE(0).toString(16));
  check('report mode is gmw', r.mode === 'gmw' && r.profile && r.profile.id === 'gilla-gmw1+gmw2', r.profile && r.profile.id);
  check('K_vm from libgmw.so VM', r.wrapper.kvm === '9febc627062c679c3e6a8f26e95e194d83c60eed998177589c28c4429cc6018c', r.wrapper.kvm && r.wrapper.kvm.slice(0, 16));
  check('VM steps = 578', r.wrapper.kvmSteps === 578, r.wrapper.kvmSteps);
  check('16 wrapper chunks, 15,954,324 plain bytes', r.wrapper.chunks === 16 && r.wrapper.plainBytes === 15954324, `${r.wrapper.chunks}/${r.wrapper.plainBytes}`);
  check('cert v2 sha256 bound', r.wrapper.certScheme === 'v2' && r.wrapper.certSha256 === '87e810c6e92c3f285d3782cad3c64589afbcddb132576a70c62c43fbf60a6158');
  check('both layers reported', Array.isArray(r.layers) && r.layers.length === 2, r.layers && r.layers.map(x => x.id).join('+'));

  console.log('\n=== GMW2 table layer ===');
  const l2 = r.layer2;
  check('66 descriptor rows, 24 tables emitted', l2.descriptorRows === 66 && l2.tables.filter(t => t.emitted).length === 24, l2.tables.filter(t => t.emitted).length);
  check('typeDefinitions = 18,773', l2.counts.typeDefinitions === 18773 && r.counts.typeDefinitions === 18773);
  check('methods = 133,792 / fields = 89,967', l2.counts.methods === 133792 && l2.counts.fields === 89967);
  check('generic containers recovered = 1,138', l2.rewrites.genericContainersRecovered === 1138);
  check('2081 enums rewritten to System.Enum base', l2.rewrites.enumParentIndex === 2081 && l2.rewrites.enumBaseTypeIndex === 30519);
  check('65,986 attr ctor tokens + 839 named-arg rewrites', l2.rewrites.attributeConstructorTokens === 65986 && l2.rewrites.attributeNamedArgTypeIndexes === 839, `${l2.rewrites.attributeConstructorTokens}/${l2.rewrites.attributeNamedArgTypeIndexes}`);
  check('attribute blobs 48,818 / data 1,213,838 B', l2.attributes.blobs === 48818 && l2.attributes.dataBytes === 1213838);
  check('39 unmapped rows reported as dropped', l2.dropped.length === 39, l2.dropped.length);
  check('7 absent tables listed', l2.absent.length === 7 && l2.absent.includes('fieldRefs'), l2.absent.join(','));
  check('rebuilt metadata validates (1 warning)', l2.validation.ok === true && l2.validation.issues.length === 1 && l2.validation.issues[0].code === 'typedef-empty-range');
  check('6 bogus image exported-type ranges zeroed and reported', l2.rewrites.imageExportedTypeRangesZeroed === 6, l2.rewrites.imageExportedTypeRangesZeroed);

  console.log('\n=== emitted metadata: Cpp2IL compatibility fixes ===');
  {
    const hdr = require('../src/main/il2cpp-metadata').readHeader(res.data);
    const sec = name => hdr.sections.find(s => s.name === name);
    const gpS = sec('genericParameters'), gcS = sec('genericContainers'), imgS = sec('images');
    const gpCount = gpS.size / 16, gcCount = gcS.size / 16, imgCount = imgS.size / 40;
    let invalidOwner = 0, maxOwner = -1;
    for (let i = 0; i < gpCount; i++) {
      const v = res.data.readInt32LE(gpS.offset + i * 16);
      if (v < 0 || v >= gcCount) invalidOwner++;
      else if (v > maxOwner) maxOwner = v;
    }
    check('all 5,432 generic parameters own a valid container index', gpCount === 5432 && invalidOwner === 0 && maxOwner < gcCount, `${gpCount} rows, invalid=${invalidOwner}, max=${maxOwner}/${gcCount}`);
    const claimed = new Uint8Array(gpCount);
    let rangeMismatch = 0, rangeOob = 0;
    for (let ci = 0; ci < gcCount; ci++) {
      const o = gcS.offset + ci * 16;
      const argc = res.data.readInt32LE(o + 4);
      const start = res.data.readInt32LE(o + 12);
      for (let k = 0; k < argc; k++) {
        const pi = start + k;
        if (pi < 0 || pi >= gpCount) { rangeOob++; continue; }
        claimed[pi] = 1;
        if (res.data.readInt32LE(gpS.offset + pi * 16) !== ci) rangeMismatch++;
      }
    }
    let unclaimed = 0;
    for (let i = 0; i < gpCount; i++) if (!claimed[i]) unclaimed++;
    check('every container range covers exactly its own parameters', rangeMismatch === 0 && rangeOob === 0 && unclaimed === 0, `mismatch=${rangeMismatch} oob=${rangeOob} unclaimed=${unclaimed}`);
    let withExported = 0;
    for (let i = 0; i < imgCount; i++) {
      const o = imgS.offset + i * 40;
      if (res.data.readInt32LE(o + 16) !== 0 || res.data.readInt32LE(o + 20) !== 0) withExported++;
    }
    check('0 of 102 images advertise a missing exported-types table', imgCount === 102 && withExported === 0, `${withExported}/${imgCount}`);
  }
  if (fs.existsSync(REF)) {
    const ref = fs.readFileSync(REF);
    const hdr = require('../src/main/il2cpp-metadata').readHeader(res.data);
    const fixedSections = new Set(['genericParameters', 'images']);
    const otherDiffs = hdr.sections.filter(s => !fixedSections.has(s.name) && !res.data.subarray(s.offset, s.offset + s.size).equals(ref.subarray(s.offset, s.offset + s.size))).map(s => s.name);
    const gpS = hdr.sections.find(s => s.name === 'genericParameters');
    const imgS = hdr.sections.find(s => s.name === 'images');
    let gpRowsDiff = 0, gpMetaDiff = 0;
    for (let i = 0; i < gpS.size / 16; i++) {
      const o = gpS.offset + i * 16;
      if (res.data.readUInt32LE(o) !== ref.readUInt32LE(o)) gpRowsDiff++;
      if (!res.data.subarray(o + 4, o + 16).equals(ref.subarray(o + 4, o + 16))) gpMetaDiff++;
    }
    const imgChangedRows = [];
    for (let i = 0; i < imgS.size / 40; i++) {
      const o = imgS.offset + i * 40;
      if (!res.data.subarray(o, o + 40).equals(ref.subarray(o, o + 40))) imgChangedRows.push(i);
    }
    /* Legacy v1.0.9 snapshot: identical everywhere except the two documented
       emission fixes (all 5,432 ownerIndex values; 6 exported-type ranges). */
    check('only the two fixed sections differ from the v1.0.9 snapshot', otherDiffs.length === 0, otherDiffs.join(','));
    check('genericParameters differ only in ownerIndex (all 5,432 rows)', gpRowsDiff === 5432 && gpMetaDiff === 0, `${gpRowsDiff}/${gpMetaDiff}`);
    check('images differ only in the 6 exported-type range rows', imgChangedRows.length === 6 && imgChangedRows.join(',') === '9,17,32,34,39,57' && [9, 17, 32, 34, 39, 57].every(i => ref.readUInt32LE(imgS.offset + i * 40 + 16) === 0 && ref.readUInt32LE(imgS.offset + i * 40 + 20) !== 0), imgChangedRows.join(','));
  }

  console.log('\n=== pure-JS ChaCha20-Poly1305 path (Electron has no native cipher) ===');
  const pure = spawnSync(process.execPath, ['-e', `
    const fs = require('fs');
    const crypto = require('crypto');
    const gmw = require(${JSON.stringify(path.resolve(__dirname, '..', 'src/main/il2cpp-gmw'))});
    const res = gmw.recoverGmwMetadata({
      meta: fs.readFileSync(${JSON.stringify(p.meta)}),
      lib: fs.readFileSync(${JSON.stringify(p.lib)}),
      libGmw: fs.readFileSync(${JSON.stringify(p.libGmw)}),
      apkPath: ${JSON.stringify(APK)},
    });
    process.stdout.write(JSON.stringify({ len: res.data.length, sha: crypto.createHash('sha256').update(res.data).digest('hex'), kvm: res.report.wrapper.kvm }));
  `], { env: { ...process.env, SEMENU_GMW_PURE_AEAD: '1' }, encoding: 'utf8', timeout: 120000 });
  let pureRes = null;
  try { pureRes = JSON.parse(pure.stdout || ''); } catch (e) { /* reported below */ }
  check('pure path recovers identical bytes', !!pureRes && pureRes.len === res.data.length && pureRes.sha === sha256(res.data), pureRes ? pureRes.sha.slice(0, 16) : (pure.stderr || '').slice(0, 80));
  check('pure path derives same K_vm', !!pureRes && pureRes.kvm === r.wrapper.kvm);

  console.log('\n=== tamper rejection ===');
  function reject(label, mutate) {
    const bad = mutate();
    let msg = '';
    try { gmw.recoverGmwMetadata({ meta: bad.meta || meta, lib: bad.lib || lib, libGmw: bad.libGmw || libGmw, apkPath: APK }); }
    catch (e) { msg = e.message; }
    check(label, !!msg, msg.slice(0, 90));
  }
  reject('corrupted ciphertext byte is rejected', () => { const b = Buffer.from(meta); b[0x40] ^= 0x01; return { meta: b }; });
  reject('corrupted final tag is rejected', () => { const b = Buffer.from(meta); b[b.length - 1] ^= 0x01; return { meta: b }; });
  reject('corrupted header salt is rejected', () => { const b = Buffer.from(meta); b[0x20] ^= 0x01; return { meta: b }; });
  reject('other libgmw.so is rejected', () => { const b = Buffer.from(libGmw); b[0xd50] ^= 0x01; return { libGmw: b }; });
  reject('truncated metadata is rejected', () => ({ meta: meta.subarray(0, meta.length - 16) }));
  reject('non-GMW1 input throws cleanly', () => ({ meta: Buffer.concat([Buffer.from('NOPE'), Buffer.alloc(128)]) }));

  console.log('\n=== validate + repair ===');
  const v = validateMetadata(res.data);
  check('validateMetadata ok before repair', v.ok === true && v.version === 31 && v.issues.length === 1, `v${v.version} issues=${v.issues.length}`);
  const rep = repairMetadata(res.data);
  check('repair adds 1 element-type-derived set for 2081 enums', rep.repairs.length === 1 && rep.repairs[0].code === 'element-type-derived' && rep.repairs[0].types === 2081, rep.repairs.map(x => x.code + ':' + x.types).join(','));
  check('valid after repair, nothing uncertain', rep.report.ok === true && rep.uncertain.length === 0);

  console.log('\n=== new Gilla build (gilla-latest.apk, GMW2 v2 profile) ===');
  const np = newPayloads();
  if (!np) {
    check('new build payloads available', false, 'no cached new payloads and no gilla-latest.apk');
  } else {
    const nMeta = fs.readFileSync(np.meta);
    const nLib = fs.readFileSync(np.lib);
    const nLibGmw = fs.readFileSync(np.libGmw);
    check('GMW1 magic detected (new)', gmw.isGmw1Wrapper(nMeta), nMeta.subarray(0, 4).toString('latin1'));
    const nres = gmw.recoverGmwMetadata({ meta: nMeta, lib: nLib, libGmw: nLibGmw, apkPath: NEW_APK });
    const nr = nres.report;
    const nw = nr.wrapper;
    const nl2 = nr.layer2;
    check('VM key discovered from new libgmw.so (slot 0xd40)', nw.kvm === '6c57c833e5868407a0b933ad209a4e47af0e68258b2418e615a9d351b7e190cd' && nw.kvmSteps === 578, nw.kvm && nw.kvm.slice(0, 16));
    check('VM op counts match the old build', JSON.stringify(nw.kvmOps) === JSON.stringify({ reads: 225, xors: 224, sub0: 32, sub1: 32, rots: 32, stores: 32 }), JSON.stringify(nw.kvmOps));
    check('VM layout discovered from new .rodata', !!nw.kvmLayout && nw.kvmLayout.keyTableVa === 0xd40 && nw.kvmLayout.opMapVa === 0x12bc && nw.kvmLayout.programVa === 0x13bc && nw.kvmLayout.sub0Va === 0x1cc4 && nw.kvmLayout.sub1Va === 0x1dc4, JSON.stringify(nw.kvmLayout));
    check('16 wrapper chunks, 15,975,872 plain bytes (new)', nw.chunks === 16 && nw.plainBytes === 15975872, `${nw.chunks}/${nw.plainBytes}`);
    check('cert v2 sha256 bound (new)', nw.certScheme === 'v2' && nw.certSha256 === '87e810c6e92c3f285d3782cad3c64589afbcddb132576a70c62c43fbf60a6158');
    check('new profile gilla-gmw2-v2 proven from its own S-box/header', !!nl2 && nl2.profile.id === 'gilla-gmw2-v2' && nl2.descriptorRows === 116 && nl2.headerBytes === 0x570 && nl2.headerSeed === '0x14610601a8afeb00' && nl2.descriptorFields === 'size-off-count' && nl2.sbox.va === '0x192b9a3', nl2 && `${nl2.profile.id}/${nl2.descriptorRows}/${nl2.sbox.va}`);
    check('recovered bytes length 17,908,744', nres.data.length === 17908744 && nr.outputSize === 17908744, nres.data.length);
    check('metadata magic is stock 0xFAB11BAF (new)', nres.data.readUInt32LE(0) === 0xfab11baf, '0x' + nres.data.readUInt32LE(0).toString(16));
    check('top-level profile still gilla-gmw1+gmw2', nr.profile.id === 'gilla-gmw1+gmw2' && nr.layers.length === 2, nr.layers.map(x => x.id).join('+'));
    check('25 tables emitted including fieldRefs', nl2.tables.filter(t => t.emitted).length === 25 && nl2.tables.some(t => t.role === 'fieldRefs' && t.emitted && t.count === 1092), nl2.tables.filter(t => t.emitted).length);
    check('typeDefinitions = 18,801', nl2.counts.typeDefinitions === 18801 && nr.counts.typeDefinitions === 18801, nl2.counts.typeDefinitions);
    check('methods = 133,997 / fields = 90,217 / fieldRefs = 1,092', nl2.counts.methods === 133997 && nl2.counts.fields === 90217 && nl2.counts.fieldRefs === 1092, `${nl2.counts.methods}/${nl2.counts.fields}/${nl2.counts.fieldRefs}`);
    check('generic containers recovered = 1,138 (new)', nl2.rewrites.genericContainersRecovered === 1138);
    check('2083 enums rewritten to System.Enum base (new)', nl2.rewrites.enumParentIndex === 2083 && nl2.rewrites.enumBaseTypeIndex === 30542, `${nl2.rewrites.enumParentIndex}/${nl2.rewrites.enumBaseTypeIndex}`);
    check('65,050 attr ctor tokens + 839 named-arg rewrites (new)', nl2.rewrites.attributeConstructorTokens === 66050 && nl2.rewrites.attributeNamedArgTypeIndexes === 839, `${nl2.rewrites.attributeConstructorTokens}/${nl2.rewrites.attributeNamedArgTypeIndexes}`);
    check('attribute blobs 48,867 / data 1,214,651 B (count-sliced)', nl2.attributes.rangeRows === 48868 && nl2.attributes.blobs === 48867 && nl2.attributes.dataBytes === 1214651, `${nl2.attributes.blobs}/${nl2.attributes.dataBytes}`);
    check('enum width note is derived from this build', /only 30693 \(EventKeywords\) is 8 bytes/.test(nl2.attributes.enumWidthNote), nl2.attributes.enumWidthNote);
    check('88 unmapped rows reported as dropped (new)', nl2.dropped.length === 88, nl2.dropped.length);
    check('6 absent tables listed, fieldRefs no longer absent', nl2.absent.length === 6 && !nl2.absent.includes('fieldRefs') && nl2.absent.includes('exportedTypeDefinitions'), nl2.absent.join(','));
    check('new metadata validates (1 warning)', nl2.validation.ok === true && nl2.validation.issues.length === 1 && nl2.validation.issues[0].code === 'typedef-empty-range');
    check('6 bogus image exported-type ranges zeroed (new)', nl2.rewrites.imageExportedTypeRangesZeroed === 6, nl2.rewrites.imageExportedTypeRangesZeroed);

    const nhdr = require('../src/main/il2cpp-metadata').readHeader(nres.data);
    const nsec = name => nhdr.sections.find(s => s.name === name);
    const gpS = nsec('genericParameters'), gcS = nsec('genericContainers'), imgS = nsec('images');
    const gpCount = gpS.size / 16, gcCount = gcS.size / 16, imgCount = imgS.size / 40;
    let invalidOwner = 0;
    for (let i = 0; i < gpCount; i++) {
      const v = nres.data.readInt32LE(gpS.offset + i * 16);
      if (v < 0 || v >= gcCount) invalidOwner++;
    }
    const claimed = new Uint8Array(gpCount);
    let rangeMismatch = 0, rangeOob = 0;
    for (let ci = 0; ci < gcCount; ci++) {
      const o = gcS.offset + ci * 16;
      const argc = nres.data.readInt32LE(o + 4);
      const start = nres.data.readInt32LE(o + 12);
      for (let k = 0; k < argc; k++) {
        const pi = start + k;
        if (pi < 0 || pi >= gpCount) { rangeOob++; continue; }
        claimed[pi] = 1;
        if (nres.data.readInt32LE(gpS.offset + pi * 16) !== ci) rangeMismatch++;
      }
    }
    let unclaimed = 0;
    for (let i = 0; i < gpCount; i++) if (!claimed[i]) unclaimed++;
    check('new generic parameters all own a valid container index', gpCount === 5432 && invalidOwner === 0 && rangeMismatch === 0 && rangeOob === 0 && unclaimed === 0, `${gpCount} rows, invalid=${invalidOwner}, mismatch=${rangeMismatch}, oob=${rangeOob}, unclaimed=${unclaimed}`);
    let withExported = 0;
    for (let i = 0; i < imgCount; i++) {
      const o = imgS.offset + i * 40;
      if (nres.data.readInt32LE(o + 16) !== 0 || nres.data.readInt32LE(o + 20) !== 0) withExported++;
    }
    check('0 of 102 new images advertise a missing exported-types table', imgCount === 102 && withExported === 0, `${withExported}/${imgCount}`);

    const nv = validateMetadata(nres.data);
    check('validateMetadata ok before repair (new)', nv.ok === true && nv.version === 31 && nv.issues.length === 1, `v${nv.version} issues=${nv.issues.length}`);
    const nrep = repairMetadata(nres.data);
    check('new repair writes 2,083 enum element types, no fieldRefs detach', nrep.repairs.length === 1 && nrep.repairs[0].code === 'element-type-derived' && nrep.repairs[0].types === 2083 && !nrep.repairs.some(r => r.code === 'fieldrefs-detached') && nrep.report.ok === true && nrep.uncertain.length === 0, nrep.repairs.map(r => r.code + ':' + (r.types || r.entries || '')).join(','));
    const nFr = require('../src/main/il2cpp-metadata').readHeader(nrep.data).sections.find(s => s.name === 'fieldRefs');
    check('new fieldRefs table survives repair intact (1,092 rows)', nFr.size === 8736 && nrep.data.subarray(nFr.offset, nFr.offset + nFr.size).equals(nres.data.subarray(nFr.offset, nFr.offset + nFr.size)), `${nFr.size} B`);

    function nreject(label, mutate) {
      const bad = mutate();
      let msg = '';
      try { gmw.recoverGmwMetadata({ meta: bad.meta || nMeta, lib: bad.lib || nLib, libGmw: bad.libGmw || nLibGmw, apkPath: NEW_APK }); }
      catch (e) { msg = e.message; }
      check(label, !!msg, msg.slice(0, 90));
    }
    nreject('new: wrong S-box byte is rejected', () => { const b = Buffer.from(nLib); b[0x192b9a3] ^= 0x01; return { lib: b }; });
    nreject('new: corrupted VM key-table slot is rejected', () => { const b = Buffer.from(nLibGmw); b[0xd40] ^= 0x01; return { libGmw: b }; });
    nreject('new: corrupted VM op map is rejected', () => { const b = Buffer.from(nLibGmw); b[0x12bc] ^= 0xff; return { libGmw: b }; });
    nreject('new: swapped substitution tables are rejected', () => {
      const b = Buffer.from(nLibGmw);
      const a = Buffer.from(b.subarray(0x1cc4, 0x1dc4));
      b.subarray(0x1dc4, 0x1ec4).copy(b, 0x1cc4);
      a.copy(b, 0x1dc4);
      return { libGmw: b };
    });
    nreject('new: other (old) libgmw.so is rejected', () => ({ libGmw }));
    nreject('new: truncated metadata is rejected', () => ({ meta: nMeta.subarray(0, nMeta.length - 16) }));
  }
  if (np && np.tmp) { try { fs.rmSync(np.tmp, { recursive: true, force: true }); } catch (e) { /* noop */ } }

  if (p.tmp) { try { fs.rmSync(p.tmp, { recursive: true, force: true }); } catch (e) { /* noop */ } }
  summary();
}

function summary() {
  console.log(`\n${checks - fails}/${checks} checks passed${fails ? ` - ${fails} FAILED` : ''}\n`);
  process.exit(fails ? 1 : 0);
}

main();
