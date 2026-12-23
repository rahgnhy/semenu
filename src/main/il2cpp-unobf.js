/* ============================================================================
   il2cpp-unobf.js - IL2CPP recovery + dump for the Unobf pipeline.

   Unobf already walks every entry of an APK. When it sees a Unity IL2CPP
   payload set (global-metadata.dat + libil2cpp.so, optionally libgmw.so) this
   module takes the captured bytes, unwraps/repairs the metadata, runs the
   bundled Il2CppDumper asynchronously into a scratch folder, validates the
   result with the same analysis as the Dumper workspace, and copies the
   readable outputs (dump.cs, stringliteral.json, analysis report, type CSV)
   plus a game-first type index into outDir/il2cpp.

   It never shells out to PowerShell and never mutates the source APK.
   ========================================================================== */
'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');

const { isStockMetadata, decryptMetadata } = require('./il2cpp-decrypt');
const { isGmw1Wrapper, recoverGmwMetadata } = require('./il2cpp-gmw');
const { validateMetadata, repairMetadata } = require('./il2cpp-metadata');
const { analyse: analyseDump, writeReports } = require('./il2cpp-report');
const { parseDump, fqName } = require('./il2cpp-dump-index');
const {
  findDecompilerTools, detectUnityVersion, startCpp2il, runIlspyStage,
  decodeCsIdent, methodLineFor,
} = require('./il2cpp-decomp');

const GENERATED_RE = /^<Module>$|^<|\.<>|DisplayClass|<.*>d__|AnonymousType|PrivateImplementationDetails/;
const FRAMEWORK_RE = /^(mscorlib|System(\.|$)|Mono\.|Unity\.|UnityEngine|UnityEditor|netstandard|Microsoft\.|Newtonsoft\.|nunit\.|ExCSS|I18N|Xamarin\.)/i;

function dumperDir() {
  const candidates = [];
  if (process.resourcesPath) candidates.push(path.join(process.resourcesPath, 'assets', 'tools', 'il2cppdumper'));
  candidates.push(path.join(__dirname, '..', '..', 'assets', 'tools', 'il2cppdumper'));
  for (const dir of candidates) {
    try {
      if (fs.existsSync(path.join(dir, 'Il2CppDumper.exe'))) return dir;
    } catch (e) { /* noop */ }
  }
  return null;
}

function spawnDumper(opts) {
  return new Promise((resolve) => {
    const child = spawn(opts.exe, [opts.libPath, opts.metaPath, opts.outDir], { cwd: opts.cwd, windowsHide: true });
    let stdout = '', stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', d => { if (stdout.length < 64 * 1024 * 1024) stdout += d; });
    child.stderr.on('data', d => { if (stderr.length < 16 * 1024 * 1024) stderr += d; });
    const timer = setTimeout(() => { try { child.kill(); } catch (e) { /* noop */ } }, opts.timeoutMs || 10 * 60 * 1000);
    child.on('error', error => { clearTimeout(timer); resolve({ error, stdout, stderr }); });
    child.on('close', status => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

/** Compact the parts of a decrypt report that belong in Unobf's summary. */
function summariseDecrypt(report) {
  if (!report) {
    return {
      mode: 'stock',
      profile: { id: 'stock', label: 'stock IL2CPP metadata (no wrapper)' },
    };
  }
  const out = {
    mode: report.mode,
    profile: report.profile,
    inputSize: report.inputSize,
    outputSize: report.outputSize,
    timings: report.timings || null,
  };
  if (report.wrapper) {
    const w = report.wrapper;
    out.wrapper = {
      format: w.format, version: w.version, chunkSize: w.chunkSize, chunks: w.chunks,
      plainBytes: w.plainBytes, salt: w.salt, cipher: w.cipher, kdf: w.kdf,
      certScheme: w.certScheme, certBytes: w.certBytes, certSha256: w.certSha256,
      kvm: w.kvm, kvmSteps: w.kvmSteps, kvmLayout: w.kvmLayout || null, ms: w.ms,
    };
  }
  if (report.layer2) {
    const l = report.layer2;
    const tables = l.tables || [];
    const dropped = l.dropped || [];
    out.layer2 = {
      profile: l.profile,
      headerSeed: l.headerSeed,
      headerBytes: l.headerBytes,
      descriptorRows: l.descriptorRows,
      descriptorFields: l.descriptorFields || null,
      sbox: l.sbox,
      tableCount: tables.length,
      tablesEmitted: tables.filter(t => t.emitted).length,
      tablesEncrypted: tables.filter(t => t.encrypted).length,
      emits: tables.filter(t => t.emitted).map(t => ({ index: t.index, role: t.role, count: t.count, bytes: t.bytes, encrypted: !!t.encrypted })),
      droppedCount: dropped.length,
      droppedBytes: dropped.reduce((n, d) => n + (d.bytes || 0), 0),
      droppedSamples: dropped.slice(0, 8),
      notEmitted: l.notEmitted || [],
      absent: l.absent || [],
      rewrites: l.rewrites || null,
      attributes: l.attributes || null,
      validation: l.validation || null,
    };
  }
  return out;
}

/**
 * Compact account of the decompilation stage: what Cpp2IL recovered, what
 * ILSpy decompiled, what was cleaned, and how many dump types/methods now
 * point at a decompiled C# line (the rest keep their dump.cs fallback).
 */
function summariseDecomp(ilspy, classes, cppResult, unityVersion, error) {
  const mapped = { types: 0, typeTotal: 0, methods: 0, methodTotal: 0, byAssembly: {} };
  for (const c of classes || []) {
    if (!c.il2cpp) continue;
    mapped.typeTotal++;
    if (c.decompiled) {
      mapped.types++;
      mapped.byAssembly[c.decompAsm] = (mapped.byAssembly[c.decompAsm] || 0) + 1;
    }
    for (const m of c.methods || []) {
      mapped.methodTotal++;
      if (m.decompLine) mapped.methods++;
    }
  }
  const out = {
    ok: !!ilspy,
    error: ilspy ? null : (error || null),
    unityVersion: unityVersion || null,
    mapped,
  };
  if (cppResult) {
    out.cpp2il = {
      ok: !!cppResult.ok,
      error: cppResult.ok ? null : (cppResult.error || null),
      version: cppResult.version || '',
      metadataVersion: cppResult.metadataVersion || '',
      methodSummary: cppResult.methodSummary || '',
      skippedMethods: cppResult.skippedMethods || [],
      dlls: (cppResult.dlls || []).length,
      dllBytes: (cppResult.dlls || []).reduce((n, d) => n + (d.bytes || 0), 0),
      exitCode: cppResult.exitCode,
      ms: cppResult.ms || 0,
      timedOut: !!cppResult.timedOut,
    };
  }
  if (ilspy) {
    const s = ilspy.summary;
    out.ms = s.ms;
    out.ilspyMs = s.ilspyMs;
    out.workers = s.workers;
    out.sourceRoot = s.sourceRoot;
    out.fileCount = s.fileCount;
    out.lines = s.lines;
    out.bytes = s.bytes;
    out.assemblies = s.assemblies;
    out.failures = s.failures;
    out.skippedFramework = s.skippedFramework;
    out.cleanup = s.cleanup;
    out.ambiguousTypes = s.ambiguousTypes;
    out.indexedTypeNames = s.indexedTypeNames;
    out.sourceIndex = s.sourceIndex;
    out.log = s.log;
  }
  return out;
}

function imageTables(index) {
  if (!index.images || !index.images.length) return [{ index: 0, name: 'image0', typeStart: 0 }];
  return index.images.slice().sort((a, b) => (a.typeStart - b.typeStart) || (a.index - b.index));
}

function imageForType(t, slot, images) {
  const def = t.typeDefIndex >= 0 ? t.typeDefIndex : slot;
  let lo = 0, hi = images.length - 1, pick = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (images[mid].typeStart <= def) { pick = mid; lo = mid + 1; }
    else hi = mid - 1;
  }
  return images[pick];
}

function assemblyRank(image) {
  const n = String(image.name || '');
  if (image.index === 0 || /^Assembly-CSharp\.dll$/i.test(n)) return 0;
  if (/^Assembly-CSharp/i.test(n)) return 1;
  if (/^__Generated/i.test(n)) return 5;
  if (!FRAMEWORK_RE.test(n)) return 2;
  if (/^Unity/i.test(n)) return 3;
  return 4;
}

/**
 * Turn a parsed dump into Unobf class records ordered by importance:
 * Assembly-CSharp game types first, then other app/third-party assemblies,
 * Unity and system assemblies; compiler-generated helpers last within each
 * assembly. When Cpp2IL+ILSpy output exists, each class and method points at
 * its cleaned decompiled C# line; anything without a decompiled body keeps
 * its dump.cs line as the fallback target.
 */
function buildIl2cppClasses(index, dumpRel, decomp) {
  const images = imageTables(index);
  const methodsByType = new Map();
  for (const m of index.methods) {
    if (!methodsByType.has(m.type)) methodsByType.set(m.type, []);
    methodsByType.get(m.type).push(m);
  }
  const types = decomp && decomp.types ? decomp.types : null;
  const decompOf = t => {
    if (!types) return null;
    const fq = fqName(t);
    return types.get(fq) || types.get(decodeCsIdent(fq)) || null;
  };
  const rows = [];
  for (let slot = 0; slot < index.types.length; slot++) {
    const t = index.types[slot];
    const image = imageForType(t, slot, images);
    const generated = GENERATED_RE.test(t.name) || GENERATED_RE.test(fqName(t));
    rows.push({ t, slot, image, generated, rank: [assemblyRank(image), image.index || 0, generated ? 1 : 0, t.typeDefIndex >= 0 ? t.typeDefIndex : slot, slot] });
  }
  rows.sort((a, b) => {
    for (let i = 0; i < a.rank.length; i++) {
      if (a.rank[i] !== b.rank[i]) return a.rank[i] - b.rank[i];
    }
    return 0;
  });
  const classes = [];
  for (const row of rows) {
    const t = row.t;
    const dumpMethods = methodsByType.get(row.slot) || (t.typeDefIndex >= 0 ? methodsByType.get(t.typeDefIndex) : null) || [];
    const dumpLine = t.lineStart || 1;
    const dumpEndLine = t.lineEnd || dumpLine;
    const dt = decompOf(t);
    const methods = dumpMethods.map(m => {
      const rec = { name: m.name, signature: m.signature, line: m.line, decompLine: 0 };
      if (dt) rec.decompLine = methodLineFor(dt, m) || 0;
      return rec;
    });
    classes.push({
      descriptor: `il2cpp:${t.typeDefIndex >= 0 ? t.typeDefIndex : 'slot' + row.slot}:${row.slot}`,
      name: fqName(t),
      simpleName: t.name,
      namespace: t.namespace || '',
      kind: t.kind,
      parent: t.parent || '',
      image: row.image.name,
      imageIndex: row.image.index,
      typeDefIndex: t.typeDefIndex,
      sourceFile: row.image.name,
      rel: dt ? dt.rel : dumpRel,
      line: dt ? dt.line : dumpLine,
      lineEnd: dt ? dt.endLine : dumpEndLine,
      lines: dt ? Math.max(1, dt.endLine - dt.line + 1) : Math.max(1, dumpEndLine - dumpLine + 1),
      dumpRel,
      dumpLine,
      dumpLineEnd: dumpEndLine,
      decompiled: !!dt,
      decompAsm: dt ? dt.asm : '',
      fieldCount: t.fieldCount || 0,
      propertyCount: t.propertyCount || 0,
      eventCount: t.eventCount || 0,
      methodsTotal: methods.length,
      methods,
      il2cpp: true,
    });
  }
  return classes;
}

function renderClassesIndex(classes, meta) {
  const out = [];
  const n = v => Number(v || 0).toLocaleString('en-US');
  out.push(`# IL2CPP type index — ${meta.title || 'dump.cs'}`);
  out.push(`# profile: ${meta.profileId || 'stock'} · ${(meta.types || classes.length).toLocaleString('en-US')} types · ${(meta.methods || 0).toLocaleString('en-US')} methods · ${(meta.fields || 0).toLocaleString('en-US')} fields · ${meta.images || 0} images`);
  if (meta.decomp && meta.decomp.ok) {
    const m = meta.decomp.mapped;
    out.push(`# decompiled C#: ${n(m.types)}/${n(m.typeTotal)} types and ${n(m.methods)}/${n(m.methodTotal)} methods mapped to ${meta.decomp.sourceRoot} (${n(meta.decomp.fileCount)} files, ${n(meta.decomp.lines)} lines) — each row ends with the cleaned C# file and line`);
  } else if (meta.decomp && meta.decomp.error) {
    out.push(`# decompiled C#: not available (${meta.decomp.error}) — rows fall back to dump.cs lines`);
  }
  out.push('# order: Assembly-CSharp classes first, then other app/third-party assemblies, Unity, system; compiler-generated types last within each assembly');
  out.push('# dump line · kind · methods · fields · image · type [TypeDefIndex] · decompiled C# file:line');
  out.push('');
  for (const c of classes) {
    const dumpLine = c.dumpLine != null ? c.dumpLine : c.line;
    const target = c.decompiled ? `  C# ${c.rel}:${c.line}` : '';
    out.push(`${String(dumpLine).padStart(7)}  ${String(c.kind).padEnd(9)} ${String(c.methodsTotal).padStart(5)}m ${String(c.fieldCount).padStart(5)}f  ${String(c.image).padEnd(42)} ${c.name} [${c.typeDefIndex}]${target}`);
  }
  return out.join('\n') + '\n';
}

/**
 * Recover IL2CPP metadata, run the dumper, analyse the dump and write the
 * readable Unobf outputs under outDir/<relDir>/.
 *
 * @param {{
 *   apkPath?:string, lib:Buffer, meta:Buffer, gmw?:Buffer,
 *   outDir:string, relDir?:string, workRoot?:string, timeoutMs?:number
 * }} opts
 * @returns {Promise<object>} ok:false with `error`/`stage` instead of throwing
 */
async function recoverIl2cpp(opts) {
  const o = opts || {};
  const libBuf = o.lib;
  const metaBuf = o.meta;
  const gmwBuf = o.gmw && o.gmw.length ? o.gmw : null;
  const relDir = o.relDir || 'il2cpp';
  const targetDir = path.join(o.outDir, ...relDir.split('/'));
  const started = Date.now();
  const timings = { total: 0, decrypt: 0, dumper: 0, analysis: 0, index: 0, decompile: 0, cpp2il: 0, ilspy: 0, write: 0 };
  let workRoot = '';
  let stage = 'setup';
  let decryptReport = null;
  let metaBefore = null;
  let repairReport = null;
  let td = Date.now();
  try {
    if (!o.outDir) throw new Error('output folder is required');
    if (!Buffer.isBuffer(libBuf) || !libBuf.length) throw new Error('libil2cpp.so bytes are required');
    if (!Buffer.isBuffer(metaBuf) || !metaBuf.length) throw new Error('global-metadata.dat bytes are required');
    const toolDir = dumperDir();
    if (!toolDir) throw new Error('bundled Il2CppDumper tool not found (assets/tools/il2cppdumper/Il2CppDumper.exe)');
    const exe = path.join(toolDir, 'Il2CppDumper.exe');

    workRoot = o.workRoot || path.join(os.tmpdir(), 'semenu-unobf-il2cpp-' + Date.now() + '-' + Math.random().toString(16).slice(2, 8));
    const dumpDir = path.join(workRoot, 'dumper');
    fs.mkdirSync(dumpDir, { recursive: true });

    stage = 'extract';
    const libPath = path.join(workRoot, 'libil2cpp.so');
    const metaPath = path.join(workRoot, 'global-metadata.dat');
    const gmwPath = path.join(workRoot, 'libgmw.so');
    fs.writeFileSync(libPath, libBuf);
    fs.writeFileSync(metaPath, metaBuf);
    if (gmwBuf) fs.writeFileSync(gmwPath, gmwBuf);

    stage = 'decrypt';
    let metaToUse = metaPath;
    let currentMeta = metaBuf;
    let decryptedByUs = false;
    if (isStockMetadata(metaBuf)) {
      decryptReport = null;
    } else if (isGmw1Wrapper(metaBuf)) {
      if (!gmwBuf) throw new Error('metadata is GMW1-wrapped but libgmw.so is missing from the same APK/ABI');
      const { data, report } = recoverGmwMetadata({ meta: metaBuf, lib: libBuf, libGmw: gmwBuf, apkPath: o.apkPath });
      metaToUse = path.join(dumpDir, 'global-metadata.dec.dat');
      fs.writeFileSync(metaToUse, data);
      currentMeta = data;
      decryptedByUs = true;
      decryptReport = { mode: 'gmw', ...report };
    } else {
      const { data, report } = decryptMetadata(metaBuf, libBuf);
      metaToUse = path.join(dumpDir, 'global-metadata.dec.dat');
      fs.writeFileSync(metaToUse, data);
      currentMeta = data;
      decryptedByUs = true;
      decryptReport = { mode: 'container', ...report };
    }

    stage = 'validate';
    metaBefore = validateMetadata(currentMeta);
    const repaired = repairMetadata(currentMeta);
    if (repaired.data && (repaired.repairs.length || !metaBefore.ok)) {
      metaToUse = decryptedByUs ? path.join(dumpDir, 'global-metadata.dec.dat') : path.join(dumpDir, 'global-metadata.repaired.dat');
      fs.writeFileSync(metaToUse, repaired.data);
      repairReport = {
        applied: repaired.repairs,
        uncertain: repaired.uncertain,
        okAfter: repaired.report.ok,
        issuesAfter: repaired.report.issues,
      };
      currentMeta = repaired.data;
    }
    timings.decrypt = Date.now() - td;

    stage = 'dumper';
    td = Date.now();
    /* Cpp2IL + ILSpy are optional bundled tools. When present they run from
       the same decrypted metadata so both the dump and the decompiled C# come
       from identical bytes; Cpp2IL overlaps Il2CppDumper and the cross-check. */
    const tools = findDecompilerTools();
    const unityVersion = tools.cpp2il && tools.ilspy ? detectUnityVersion(libBuf, currentMeta) : null;
    const canDecompile = !!(tools.cpp2il && tools.ilspy && unityVersion);
    let cpp = null;
    if (canDecompile) {
      cpp = startCpp2il({
        exe: tools.cpp2il,
        libPath,
        metaPath: metaToUse,
        unityVersion,
        outDir: path.join(workRoot, 'cpp2il', 'dlls'),
        timeoutMs: o.timeoutMs ? Math.max(o.timeoutMs, 2 * 60 * 1000) : 10 * 60 * 1000,
      });
    }
    const r = await spawnDumper({ exe, cwd: toolDir, libPath, metaPath: metaToUse, outDir: dumpDir, timeoutMs: o.timeoutMs });
    timings.dumper = Date.now() - td;
    const dumperLog = `${r.stdout || ''}${r.stderr || ''}${r.error ? '\nspawn error: ' + r.error.message : ''}`;
    try { fs.writeFileSync(path.join(dumpDir, 'il2cppdumper.log'), dumperLog); } catch (e) { /* noop */ }
    const dumpPath = path.join(dumpDir, 'dump.cs');
    if (!fs.existsSync(dumpPath)) {
      if (cpp) {
        cpp.cancel();
        try { await cpp.promise; } catch (e) { /* cancelled by the failed dump */ }
      }
      return {
        ok: false, stage: 'dumper',
        error: 'Il2CppDumper did not produce dump.cs. ' + (dumperLog || '').slice(-600),
        decrypt: summariseDecrypt(decryptReport),
        meta: metaBefore ? { version: metaBefore.version, okBefore: metaBefore.ok, okAfter: repairReport ? repairReport.okAfter : metaBefore.ok, repairs: repairReport ? repairReport.applied : [], uncertain: metaBefore.uncertain || [] } : null,
        log: dumperLog.slice(-4000),
      };
    }
    let registrationVa = 0;
    const reg = /MetadataRegistration\s*:\s*([0-9a-f]+)/i.exec(dumperLog);
    if (reg) registrationVa = parseInt(reg[1], 16);

    stage = 'analysis';
    let analysis = null;
    let analysisError = null;
    td = Date.now();
    const analysisPromise = analyseDump({
      metaPath: metaToUse,
      dumpPath,
      libPath,
      registrationVa,
      cacheDir: path.join(workRoot, 'cache'),
      preRepair: repairReport ? { before: metaBefore, repair: repairReport } : undefined,
      decrypt: decryptReport,
    }).then(a => {
      try { writeReports(a.report, dumpDir, { index: a.index, roleMap: a.roleMap }); }
      catch (e) { return { analysis: a, error: 'writeReports: ' + e.message }; }
      return { analysis: a, error: null };
    }).catch(e => ({ analysis: null, error: e.message }));
    let cppResult = null;
    if (cpp) {
      try { cppResult = await cpp.promise; } catch (e) { cppResult = { ok: false, error: e.message, dlls: [], ms: 0 }; }
      timings.cpp2il = cppResult.ms || 0;
    }
    const analysisResult = await analysisPromise;
    analysis = analysisResult.analysis;
    if (analysisResult.error) analysisError = analysisResult.error;
    timings.analysis = Date.now() - td;

    stage = 'index';
    td = Date.now();
    const index = analysis && analysis.index ? analysis.index : await parseDump(dumpPath);
    timings.index = Date.now() - td;
    const dumpRel = relDir + '/dump.cs';
    const dumpBytes = fs.statSync(dumpPath).size;

    stage = 'decompile';
    td = Date.now();
    let ilspy = null;
    let decompError = null;
    if (!canDecompile) {
      decompError = tools.cpp2il && tools.ilspy
        ? 'Unity version string not found in libil2cpp.so or metadata'
        : 'bundled Cpp2IL/ILSpy tools not found';
    } else if (!cppResult) {
      decompError = 'Cpp2IL did not produce a result';
    } else if (!cppResult.ok) {
      decompError = cppResult.error || 'Cpp2IL failed';
    } else {
      try {
        ilspy = await runIlspyStage({
          cpp: cppResult,
          ilspyExe: tools.ilspy,
          targetDir,
          relDir,
          concurrency: 6,
          timeoutMs: o.timeoutMs ? Math.max(o.timeoutMs, 5 * 60 * 1000) : 5 * 60 * 1000,
        });
        if (!ilspy.summary.ok) {
          decompError = 'ILSpy produced no decompiled C# files';
          ilspy = null;
        }
      } catch (e) {
        decompError = 'ILSpy stage failed: ' + e.message;
        ilspy = null;
        try { fs.rmSync(path.join(targetDir, 'source'), { recursive: true, force: true }); } catch (e2) { /* noop */ }
        for (const f of ['source-index.txt', 'ilspy.log']) {
          try { fs.unlinkSync(path.join(targetDir, f)); } catch (e2) { /* noop */ }
        }
      }
      timings.ilspy = ilspy ? ilspy.summary.ms : 0;
    }
    timings.decompile = Date.now() - td;

    const classes = buildIl2cppClasses(index, dumpRel, ilspy);
    const decomp = summariseDecomp(ilspy, classes, cppResult, unityVersion, decompError);
    const summary = {
      ok: true,
      dir: relDir,
      profile: decryptReport && decryptReport.profile ? decryptReport.profile : { id: 'stock', label: 'stock IL2CPP metadata (no wrapper)' },
      decryptMode: decryptReport ? decryptReport.mode : 'stock',
      decrypt: summariseDecrypt(decryptReport),
      decomp,
      sourceFiles: ilspy ? ilspy.files : [],
      counts: {
        types: index.types.length,
        classes: classes.length,
        methods: index.methods.length,
        fields: index.fields.length,
        properties: index.properties.length,
        events: index.events.length,
        images: index.images.length,
        lines: index.lines,
        dumpBytes,
        decompiledTypes: decomp.mapped.types,
        decompiledTypeTotal: decomp.mapped.typeTotal,
        mappedMethods: decomp.mapped.methods,
        sourceFiles: ilspy ? ilspy.summary.fileCount : 0,
        sourceLines: ilspy ? ilspy.summary.lines : 0,
        sourceBytes: ilspy ? ilspy.summary.bytes : 0,
      },
      metadata: metaBefore ? {
        version: metaBefore.version,
        okBefore: metaBefore.ok,
        okAfter: repairReport ? repairReport.okAfter : metaBefore.ok,
        repairs: repairReport ? repairReport.applied : [],
        repairCount: repairReport ? repairReport.applied.length : 0,
        uncertain: [...(metaBefore.uncertain || []), ...(repairReport ? repairReport.uncertain : [])],
        stockBytes: currentMeta.length,
        issuesBefore: (metaBefore.issues || []).slice(0, 20),
        issuesAfter: repairReport ? (repairReport.issuesAfter || []).slice(0, 20) : (metaBefore.issues || []).slice(0, 20),
      } : null,
      verdict: analysis ? analysis.report.verdict : null,
      verdictReasons: analysis ? analysis.report.verdictReasons : null,
      analysisError,
      registrationVa,
      classes,
      files: {},
    };

    stage = 'write';
    td = Date.now();
    fs.mkdirSync(targetDir, { recursive: true });
    const copy = (from, name) => {
      if (!from || !fs.existsSync(from)) return null;
      const to = path.join(targetDir, name);
      fs.copyFileSync(from, to);
      return { rel: relDir + '/' + name, bytes: fs.statSync(to).size };
    };
    const dumpFile = copy(dumpPath, 'dump.cs');
    const stringsFile = copy(path.join(dumpDir, 'stringliteral.json'), 'stringliteral.json');
    const reportFile = copy(path.join(dumpDir, 'report.md'), 'report.md');
    const typesFile = copy(path.join(dumpDir, 'types.csv'), 'types.csv');
    const metadataFile = decryptedByUs ? copy(metaToUse, 'global-metadata.decrypted.dat') : null;
    const indexText = renderClassesIndex(classes, {
      title: 'il2cpp/dump.cs',
      profileId: summary.profile.id,
      types: summary.counts.types,
      methods: summary.counts.methods,
      fields: summary.counts.fields,
      images: summary.counts.images,
      decomp,
    });
    const indexRel = relDir + '/classes-index.txt';
    fs.writeFileSync(path.join(targetDir, 'classes-index.txt'), indexText, 'utf8');
    const indexFile = { rel: indexRel, bytes: Buffer.byteLength(indexText) };

    summary.files = {
      dump: dumpFile,
      classesIndex: indexFile,
      report: reportFile,
      types: typesFile,
      stringLiterals: stringsFile,
      metadata: metadataFile,
      sourceIndex: ilspy ? ilspy.summary.sourceIndex : null,
      ilspyLog: ilspy ? ilspy.summary.log : null,
    };
    timings.write = Date.now() - td;
    timings.total = Date.now() - started;
    summary.timings = timings;
    return summary;
  } catch (e) {
    return {
      ok: false, stage,
      error: e.message,
      decrypt: summariseDecrypt(decryptReport),
      meta: metaBefore ? { version: metaBefore.version, okBefore: metaBefore.ok, okAfter: repairReport ? repairReport.okAfter : metaBefore.ok, repairs: repairReport ? repairReport.applied : [] } : null,
    };
  } finally {
    if (workRoot) {
      try { fs.rmSync(workRoot, { recursive: true, force: true }); } catch (e) { /* scratch cleanup is best effort */ }
    }
  }
}

module.exports = {
  recoverIl2cpp,
  buildIl2cppClasses,
  renderClassesIndex,
  summariseDecrypt,
  dumperDir,
};
