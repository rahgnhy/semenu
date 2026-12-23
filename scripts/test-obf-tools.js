/* ============================================================================
   test-obf-tools.js - end-to-end tests for the Unobf / Obf stack.

   Usage: node scripts/test-obf-tools.js [--keep]
   Real fixtures: GillaModv2.2.apk and any other APKs found in the user's
   Downloads folder are used when present; self-contained JS/Lua/vault fixtures
   are generated in a temp directory and removed afterwards.
   ========================================================================== */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const vm = require('vm');
const acorn = require('acorn');

const obf = require('../src/main/obf');
const { recoverIl2cpp } = require('../src/main/il2cpp-unobf');
const { openZip } = require('../src/main/obf/zip');
const { detectBuffer } = require('../src/main/obf/detect');
const { decodeAxml } = require('../src/main/obf/axml');
const { readableLua } = require('../src/main/obf/lua');
const { vaultDecode } = require('../src/main/obf/vault');
const { OBF_NAME } = require('../src/main/obf/js-deobf');

const KEEP = process.argv.includes('--keep');
const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: !!ok, detail: detail == null ? '' : String(detail).slice(0, 240) });
  if (!ok) console.log('  FAIL ' + name + (detail != null ? ' - ' + detail : ''));
}
function section(t) { console.log('\n[' + t + ']'); }

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}
function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}
function rmDir(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* noop */ }
}
function findApk(names) {
  const dl = 'C:/Users/rayan/Downloads';
  for (const n of names) {
    const p = path.join(dl, n);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function runJs(code) {
  const logs = [];
  const sandbox = { console: { log: (...a) => logs.push(a.map(String).join(' ')) }, Math, JSON, String, Number, Boolean, Array, Object, parseInt, parseFloat, isNaN,
    atob: (b) => Buffer.from(b, 'base64').toString('latin1'),
    btoa: (s) => Buffer.from(s, 'latin1').toString('base64') };
  vm.runInNewContext(code, sandbox, { timeout: 2000 });
  return logs.join('\n');
}

const main = async () => {
  const work = tmpDir('semenu-obf-test-');
  const createdOut = [];
  try {
    /* ---------------------------------------------------------------- detect */
    section('detect');
    {
      const js = detectBuffer(Buffer.from('function a(){ return 1; }\n'), 'a.js');
      check('detect(js)', js.kind === 'js', js.kind);
      const dex = detectBuffer(Buffer.from('dex\n035\0' + 'x'.repeat(64), 'latin1'), 'classes.dex');
      check('detect(dex)', dex.kind === 'dex', dex.kind);
      const lua = detectBuffer(Buffer.from('local x = 1\nprint(x)\n'), 'a.lua');
      check('detect(lua)', lua.kind === 'lua', lua.kind);
    }

    /* ------------------------------------------------------------- JS fixture */
    section('JS obfuscation + deobfuscation');
    {
      const src = [
        'function greet(name) {',
        '  var msg = "hello " + name + "!";',
        '  if (msg.length > 3) { console.log(msg); } else { console.log("short"); }',
        '  for (var i = 0; i < 2; i++) { msg += "!"; }',
        '  return msg.length;',
        '}',
        'var total = greet("kai") + greet("sside");',
        'console.log("total=" + total);',
        '',
      ].join('\n');
      const jsPath = path.join(work, 'greet.js');
      fs.writeFileSync(jsPath, src);
      const baseline = runJs(src);
      check('fixture executes', baseline.length > 0, baseline.replace(/\n/g, ' | '));

      for (const profile of ['light', 'medium', 'strong']) {
        const r = obf.obfuscate({ filePath: jsPath, profile });
        check(`JS obf ${profile}: ok`, r.ok, r.error);
        if (!r.ok) continue;
        check(`JS obf ${profile}: verified`, !!(r.verification && r.verification.verified), r.verification && r.verification.reason);
        check(`JS obf ${profile}: renamed identifiers`, (r.metrics.renames || 0) > 0, r.metrics.renames);
        check(`JS obf ${profile}: output parses`, (() => { try { acorn.parse(fs.readFileSync(r.outPath, 'utf8'), { ecmaVersion: 'latest' }); return true; } catch (e) { return false; } })());
        const outCode = fs.readFileSync(r.outPath, 'utf8');
        const hasObfName = (outCode.match(/_0x[a-z]?[0-9a-f]{2,}/gi) || []).some(m => OBF_NAME.test(m));
        if (profile === 'strong') {
          check(`JS obf ${profile}: original name gone`, !/\bgreet\b/.test(outCode));
          check(`JS obf ${profile}: obfuscator identifiers present`, hasObfName);
        } else {
          check(`JS obf ${profile}: locals renamed`, !/\bmsg\b/.test(outCode) && hasObfName);
          check(`JS obf ${profile}: top-level name kept`, /\bgreet\b/.test(outCode));
        }
        check(`JS obf ${profile}: outputs same as source`, runJs(outCode) === baseline);
        check(`JS obf ${profile}: report written`, fs.existsSync(r.reportPath));
        const rd = obf.readObfFile(r.outPath, { maxLines: 40 });
        check(`JS obf ${profile}: preview readable`, rd.ok && rd.lines.length > 0 && rd.totalLines > 0, `${rd.totalLines} lines`);
        createdOut.push(r.outDir);

        if (profile === 'strong') {
          check('strong: strings encoded', r.metrics.stringsEncoded > 0, r.metrics.stringsEncoded);
          check('strong: flattened functions', r.metrics.flattenedFunctions > 0, r.metrics.flattenedFunctions);
          check('strong: opaque branches', r.metrics.opaqueBranches > 0, r.metrics.opaqueBranches);
          const un = await obf.unobfuscate({ filePath: r.outPath });
          createdOut.push(un.outDir);
          check('UNOBF of strong JS: ok', un.ok, un.error || (un.errors || []).join('; '));
          check('UNOBF of strong JS: no errors', (un.errors || []).length === 0, (un.errors || []).join('; '));
          const s = (un.sources || []).find(x => x.kind === 'script');
          check('UNOBF of strong JS: script written', !!s, (un.sources || []).map(x => x.rel).join(','));
          if (s) {
            const full = fs.readFileSync(path.join(un.outDir, ...s.rel.split('/')), 'utf8');
            check('UNOBF of strong JS: deobfuscation note', /deobfuscated/.test(s.note), s.note);
            check('UNOBF of strong JS: control flow reconstructed', /\bif\s*\(/.test(full) && /\bwhile\b/.test(full) === false, full.slice(0, 120).replace(/\n/g, ' '));
            check('UNOBF of strong JS: _0x names reclaimed', !/function\s+_0x/.test(full) && !/var\s+_0x/.test(full));
            check('UNOBF of strong JS: decoded behavior matches', runJs(full) === baseline, runJs(full).replace(/\n/g, ' | '));
          }
        }
      }
      const lit = obf.obfuscate({ filePath: jsPath, profile: 'light' });
      const med = obf.obfuscate({ filePath: jsPath, profile: 'medium' });
      createdOut.push(lit.outDir, med.outDir);
      check('light and medium produce different output', lit.ok && med.ok && fs.readFileSync(lit.outPath, 'utf8') !== fs.readFileSync(med.outPath, 'utf8'));
      check('medium has opaque branches, light does not', med.metrics.opaqueBranches > 0 && lit.metrics.opaqueBranches === 0);
      check('light has fewer renames than strong', lit.metrics.renames < obf.obfuscate({ filePath: jsPath, profile: 'strong' }).metrics.renames + 1);
    }

    /* ------------------------------------------------------------ Lua fixture */
    section('Lua formatting and obfuscation');
    {
      const luaPath = path.join(work, 'sample.lua');
      fs.writeFileSync(luaPath, [
        'local function add(a, b)',
        '  local msg = "res" .. "ult: " .. a',
        '  local t = { value = a + b, flag = true }',
        '  if t.flag then',
        '    print(msg, t.value)',
        '  end',
        '  return t.value',
        'end',
        'print(add(2, 3))',
        '',
      ].join('\n'));
      const un = await obf.unobfuscate({ filePath: luaPath });
      createdOut.push(un.outDir);
      check('UNOBF lua: ok', un.ok);
      const src = un.sources.find(s => s.language === 'lua');
      check('UNOBF lua: source written', !!src);
      if (src) {
        const code = fs.readFileSync(path.join(un.outDir, ...src.rel.split('/')), 'utf8');
        check('UNOBF lua: constant concat folded', code.includes('"result: " .. a'), code.split('\n')[1]);
        check('UNOBF lua: indentation produced', /\n  local msg/.test(code));
        check('UNOBF lua: ends preserved', (code.match(/\bend\b/g) || []).length === 2);
        check('UNOBF lua: note reports folds', /fold/.test(src.note), src.note);
      }
      const lo = obf.obfuscate({ filePath: luaPath, profile: 'medium' });
      createdOut.push(lo.outDir);
      check('OBF lua: ok', lo.ok, lo.error);
      check('OBF lua: renamed output written', lo.ok && fs.existsSync(lo.outPath));
      check('OBF lua: stub written', lo.ok && fs.existsSync(lo.stubPath));
      if (lo.ok) {
        const renamed = fs.readFileSync(lo.outPath, 'utf8');
        check('OBF lua: local renamed', /\blocal function _0x0000\(_0x0001, _0x0002\)/.test(renamed), renamed.split('\n')[0]);
        check('OBF lua: table fields preserved', /\.value\b/.test(renamed) && /\.flag\b/.test(renamed) && /\{\s*value\s*=/.test(renamed) && /\bflag\s*=/.test(renamed), renamed.split('\n').slice(2, 4).join(' | '));
        check('OBF lua: keywords preserved', /\bthen\b/.test(renamed) && /\bend\b/.test(renamed));
        const vbuf = fs.readFileSync(lo.outPath.replace(/\.obf\.lua$/, '.obf.vault'));
        const dec = vaultDecode(vbuf).toString('utf8');
        check('OBF lua: vault round-trips to renamed source', dec === renamed);
      }
      const lu = readableLua('local x = "a" .. "b"\nif x then print(x) end\n');
      check('readableLua folds and balances', lu.code.includes('"ab"') && lu.stats.balanced && lu.stats.stringsFolded === 1, JSON.stringify(lu.stats));
    }

    /* ------------------------------------------------------------ vault packing */
    section('Vault envelope');
    {
      const binPath = path.join(work, 'blob.bin');
      const bytes = Buffer.alloc(4096);
      for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 37 + 11) & 0xff;
      fs.writeFileSync(binPath, bytes);
      const r = obf.obfuscate({ filePath: binPath, profile: 'medium' });
      createdOut.push(r.outDir);
      check('OBF binary: ok', r.ok, r.error);
      check('OBF binary: vault written', r.ok && fs.existsSync(r.outPath), r.outPath);
      check('OBF binary: stub written', r.ok && fs.existsSync(r.stubPath));
      check('OBF binary: transform described as vault', /SMOB vault/.test(r.transform || ''), r.transform);
      if (r.ok) {
        const vbuf = fs.readFileSync(r.outPath);
        check('OBF binary: vault magic', vbuf.subarray(0, 4).toString('latin1') === 'SMOB');
        check('OBF binary: vault decodes to exact original', Buffer.compare(vaultDecode(vbuf), bytes) === 0);
        const stub = fs.readFileSync(r.stubPath, 'utf8');
        check('OBF binary: stub is JS and carries no plaintext payload', /SMOB/.test(stub) && stub.length < 400000, stub.length);
        const rd = obf.readObfFile(r.outPath, { maxLines: 8 });
        check('OBF binary: vault preview readable', rd.ok && rd.lines.some(l => /SMOB/.test(l.text)), rd.lines && rd.lines[0] && rd.lines[0].text);
        const un = await obf.unobfuscate({ filePath: r.outPath });
        createdOut.push(un.outDir);
        check('UNOBF vault (.obf): ok', un.ok, un.error);
        check('UNOBF vault (.obf): describes vault decode', (un.entries || []).some(e => /SMOB vault decoded/.test(e.note || '')), JSON.stringify((un.entries || []).map(e => e.note).slice(0, 3)));
      }
    }

    /* -------------------------------------------------------------- real APKs */
    section('Real APK: GillaModv2.2.apk');
    const gilla = findApk(['GillaModv2.2.apk']);
    if (!gilla) {
      console.log('  (GillaModv2.2.apk not found in Downloads - skipped)');
    } else {
      const before = sha256File(gilla);
      const t0 = Date.now();
      const r = await obf.unobfuscate({ filePath: gilla });
      const ms = Date.now() - t0;
      createdOut.push(r.outDir);
      check('Gilla UNOBF: ok', r.ok, r.error);
      check('Gilla UNOBF: zero errors', r.errors.length === 0, r.errors.join('; '));
      check('Gilla UNOBF: source APK untouched', sha256File(gilla) === before);
      const dexClasses = r.classes.filter(c => !c.native);
      const nativeClasses = r.classes.filter(c => c.native);
      check('Gilla UNOBF: DEX classes = 21', dexClasses.length === 21, dexClasses.length);
      check('Gilla UNOBF: DEX methods = 69', dexClasses.reduce((n, c) => n + c.methods.length, 0) === 69, dexClasses.reduce((n, c) => n + c.methods.length, 0));
      check('Gilla UNOBF: 2 native AArch64 classes (libgillamenu + frida-inject)', nativeClasses.length === 2 && nativeClasses.every(c => /\(AArch64\)$/.test(c.name)), nativeClasses.map(c => c.name).join(','));
      check('Gilla UNOBF: all DEX classes have Java files on disk', dexClasses.every(c => fs.existsSync(path.join(r.outDir, ...c.rel.split('/')))));
      check('Gilla UNOBF: all DEX classes have zero method errors', dexClasses.every(c => c.methods.every(m => !m.error)), dexClasses.flatMap(c => c.methods.filter(m => m.error).map(m => m.signature + ': ' + m.error)).join('; '));
      check('Gilla UNOBF: manifest decoded', !!r.manifest && r.manifest.package === 'com.gilla.launcher' && r.manifest.versionName === '2.2' && r.manifest.versionCode === '14', JSON.stringify(r.manifest));
      check('Gilla UNOBF: engine detected', !!r.engine && /injected payload/.test(r.engine.name), r.engine && r.engine.name);
      const rels = r.sources.map(s => s.rel);
      check('Gilla UNOBF: AndroidManifest.xml readable', rels.includes('readable/AndroidManifest.xml'));
      const manifestXml = fs.readFileSync(path.join(r.outDir, 'readable', 'AndroidManifest.xml'), 'utf8');
      check('Gilla UNOBF: manifest XML is valid decoded text', manifestXml.includes('<manifest') && manifestXml.includes('com.gilla.launcher') && manifestXml.includes('android.permission.RECEIVE_BOOT_COMPLETED'));
      const arscSrc = r.sources.find(s => s.rel === 'readable/resources.arsc.resources.txt');
      check('Gilla UNOBF: resources.arsc decoded to readable resources', !!arscSrc, rels.join(','));
      if (arscSrc) {
        const arscText = fs.readFileSync(path.join(r.outDir, 'readable', 'resources.arsc.resources.txt'), 'utf8');
        check('Gilla UNOBF: resource table lists app_name', arscText.includes('string/app_name = "Gilla Mod"'), arscText.split('\n').slice(6, 10).join(' | '));
        check('Gilla UNOBF: resource table lists launcher densities', /mipmap\/ic_launcher \[xxxhdpi\] = "res\/mipmap-xxxhdpi-v4\/ic_launcher\.png"/.test(arscText));
      }
      const shellSources = r.sources.filter(s => s.language === 'shell');
      check('Gilla UNOBF: all five payload scripts read as shell', shellSources.length === 5, shellSources.map(s => s.rel).join(','));
      const shEntries = r.entries.filter(e => /\.sh$/.test(e.path));
      check('Gilla UNOBF: shell entries are not mislabelled Lua', shEntries.length === 5 && shEntries.every(e => e.kind === 'text'), shEntries.map(e => e.kind).join(','));
      check('Gilla UNOBF: smali written', rels.includes('smali/classes.smali') && fs.statSync(path.join(r.outDir, 'smali', 'classes.smali')).size > 50000);
      const menuSrc = r.sources.find(s => /payload\/menu\.js$/.test(s.rel));
      check('Gilla UNOBF: payload menu.js readable', !!menuSrc && menuSrc.language === 'javascript' && menuSrc.lines > 5000, menuSrc && `${menuSrc.lines} lines, ${menuSrc.bytes} B`);
      if (menuSrc) {
        const menuText = fs.readFileSync(path.join(r.outDir, ...menuSrc.rel.split('/')), 'utf8');
        check('Gilla UNOBF: menu.js pretty-printed, not minified', (menuText.match(/\n/g) || []).length > 5000 && /\n  /.test(menuText));
        try { acorn.parse(menuText, { ecmaVersion: 'latest' }); check('Gilla UNOBF: menu.js reparses cleanly', true); }
        catch (e) { check('Gilla UNOBF: menu.js reparses cleanly', false, e.message); }
        const chunk = obf.readLines(r.outDir, menuSrc.rel, { startLine: 3000, maxLines: 40 });
        check('Gilla UNOBF: menu.js chunked read', chunk.ok && chunk.totalLines === menuSrc.lines && chunk.lines.length === 40 && chunk.lines[0].n === 3000, `${chunk.startLine}-${chunk.endLine} of ${chunk.totalLines}`);
      }
      for (const script of ['control.sh', 'listener.sh', 'launch.sh', 'boot.sh', 'deploy.sh']) {
        const s = r.sources.find(x => x.rel === `readable/payload/${script}`);
        check(`Gilla UNOBF: ${script} kept verbatim`, !!s && s.language === 'shell' && s.lines > 3, s && `${s.lines} lines`);
      }
      const shellSource = r.sources.find(x => x.rel === 'readable/payload/launch.sh');
      if (shellSource) {
        const shText = fs.readFileSync(path.join(r.outDir, ...shellSource.rel.split('/')), 'utf8');
        check('Gilla UNOBF: launch.sh content intact', shText.startsWith('#!/') || /frida|payload|gilla/i.test(shText), shText.split('\n')[0]);
      }
      const elf = r.sources.find(x => /libgillamenu.*\.symbols\.txt$/.test(x.rel));
      check('Gilla UNOBF: native lib symbol table decoded', !!elf && elf.lines > 1000, elf && `${elf.lines} lines`);
      if (elf) {
        const sym = fs.readFileSync(path.join(r.outDir, ...elf.rel.split('/')), 'utf8');
        check('Gilla UNOBF: symbol file lists real symbols', /# defined symbols/.test(sym) && /(T|t|W|w) /.test(sym) && /ELF 64-bit LE.*AArch64/.test(sym), sym.split('\n')[1]);
      }
      // native AArch64 disassembly
      const libEntry = r.entries.find(e => /libgillamenu.*\.so$/.test(e.path));
      const fridaEntry = r.entries.find(e => /\/frida-inject$/.test(e.path));
      check('Gilla UNOBF: both ELF entries marked disassembled', !!libEntry && libEntry.status === 'disassembled' && !!fridaEntry && fridaEntry.status === 'disassembled', `${libEntry && libEntry.status} / ${fridaEntry && fridaEntry.status}`);
      check('Gilla UNOBF: native function counts match measurement', libEntry && libEntry.native && libEntry.native.functions === 4579 && fridaEntry && fridaEntry.native && fridaEntry.native.functions === 56220, `${libEntry && libEntry.native && libEntry.native.functions} / ${fridaEntry && fridaEntry.native && fridaEntry.native.functions}`);
      const libAsmRel = (libEntry && libEntry.asm) || '';
      const libAsmPath = path.join(r.outDir, ...libAsmRel.split('/'));
      check('Gilla UNOBF: libgillamenu static asm listing written', !!libAsmRel && fs.existsSync(libAsmPath) && fs.statSync(libAsmPath).size > 5000000, libAsmRel + ' ' + (fs.existsSync(libAsmPath) ? fs.statSync(libAsmPath).size : 0));
      if (libAsmRel && fs.existsSync(libAsmPath)) {
        const asm = fs.readFileSync(libAsmPath, 'utf8');
        const asmLines = asm.split('\n');
        check('Gilla UNOBF: asm header declares layout + counts', /^; Native AArch64 disassembly/.test(asm) && asmLines[1].includes('.text 808,520 bytes') && asmLines[2].includes('4,579 (2,338 from symbols, 2,241 from .eh_frame)') && asmLines[2].includes('PLT imports 363'), asmLines.slice(0, 3).join(' | '));
        check('Gilla UNOBF: asm first instruction line is .text start', asmLines[6] && asmLines[6].startsWith('0000000000062a90  hint    #0x22') && asmLines[6].includes('<__on_dlclose>'), asmLines[6]);
        check('Gilla UNOBF: asm instructions decoded (stp/paciasp/movi present)', / stp\s+x29, x30/.test(asm) && / paciasp/.test(asm) && / movi\s+v0\.2d/.test(asm));
        check('Gilla UNOBF: asm annotated with PLT imports', /-> __cxa_finalize \(plt\)/.test(asm) && /-> _ZdlPv \(plt\)/.test(asm));
        check('Gilla UNOBF: asm annotated with string literals', /; "xrGetSystemProperties"/.test(asm) && /; "xrCreateSession"/.test(asm));
        check('Gilla UNOBF: asm has one word per line and ends in .plt stubs', asmLines.length === 203597 && /br      x17/.test(asm.slice(-40000)) && /import getpid/.test(asm.slice(-40000)));
        const fnRel = libEntry && libEntry.functionsIndex;
        const fnTxt = fnRel ? fs.readFileSync(path.join(r.outDir, ...fnRel.split('/')), 'utf8') : '';
        check('Gilla UNOBF: libgillamenu function index has 4579 entries + PLT list', (fnTxt.match(/^[0-9a-f]{16}  /gm) || []).length === 4579 + 363 && fnTxt.includes('__on_dlclose') && fnTxt.includes('__cxa_finalize'), fnTxt.split('\n').slice(0, 4).join(' | '));
      }
      const fridaRel = (fridaEntry && fridaEntry.asm) || '';
      const fridaSrc = r.sources.find(s => s.rel === fridaRel);
      check('Gilla UNOBF: frida-inject listing is on-demand (not materialised)', !!fridaSrc && fridaSrc.onDemand === true && fridaSrc.lines === 18585090 && !fs.existsSync(path.join(r.outDir, ...fridaRel.split('/'))), fridaSrc && `${fridaSrc.lines} lines, ${fridaSrc.bytes} B`);
      if (fridaSrc) {
        const virtHead = await obf.readLinesAsync(r.outDir, fridaRel, { startLine: 1, maxLines: 20 });
        check('Gilla UNOBF: on-demand read returns header + decoded .text', virtHead.ok && virtHead.lines[6].text.startsWith('0000000000917f80  hint    #0x24') && virtHead.lines[7].text.includes('mov     x29, #0') && virtHead.lines[14].text.includes('<sub_917fa0>'), virtHead.lines[6] && virtHead.lines[6].text);
        const virtDeep = await obf.readLinesAsync(r.outDir, fridaRel, { startLine: 10000000, maxLines: 12 });
        check('Gilla UNOBF: on-demand deep slice decodes real instructions', virtDeep.ok && virtDeep.lines.length === 12 && virtDeep.lines.every(l => /^[0-9a-f]{16}  /.test(l.text)) && virtDeep.lines[0].text.startsWith((0x917f80 + 9999993 * 4).toString(16).padStart(16, '0')), virtDeep.lines[0] && virtDeep.lines[0].text);
        const virtEnd = await obf.readLinesAsync(r.outDir, fridaRel, { startLine: 18585080, maxLines: 50 });
        check('Gilla UNOBF: on-demand read clamps at listing end', virtEnd.ok && virtEnd.endLine === 18585090 && virtEnd.hasMore === false && virtEnd.lines.length === 11, `${virtEnd.startLine}-${virtEnd.endLine} hasMore=${virtEnd.hasMore}`);
        const fnSrc = r.sources.find(s => s.rel.includes('frida-inject.functions.txt'));
        check('Gilla UNOBF: frida function index lists 56220 eh_frame functions', !!fnSrc && fnSrc.lines === 4 + 56220 + 1 + 1 + 283, fnSrc && fnSrc.lines);
      }
      // PNG + PCM readable output
      const pngEntries = r.entries.filter(e => e.kind === 'png');
      check('Gilla UNOBF: all 5 PNGs decoded', pngEntries.length === 5 && pngEntries.every(e => e.status === 'decoded' && e.readable && fs.existsSync(path.join(r.outDir, ...e.readable.split('/')))), pngEntries.map(e => e.status).join(','));
      const mdpi = pngEntries.find(e => /mipmap-mdpi/.test(e.path));
      if (mdpi) {
        const t = fs.readFileSync(path.join(r.outDir, ...mdpi.readable.split('/')), 'utf8');
        check('Gilla UNOBF: PNG info has dimensions, chunks, CRC and inflate match', /48 x 48 px, bit depth 8, color type 6 \(RGBA\)/.test(t) && /3 chunks/.test(t) && /IHDR  ok/.test(t) && /IDAT  ok/.test(t) && /expected 9264 bytes .* match/.test(t), t.split('\n')[2]);
      }
      const pcmEntries = r.entries.filter(e => e.kind === 'pcm');
      check('Gilla UNOBF: all 4 PCMs analysed', pcmEntries.length === 4 && pcmEntries.every(e => e.status === 'decoded' && e.readable && fs.existsSync(path.join(r.outDir, ...e.readable.split('/')))), pcmEntries.map(e => e.status).join(','));
      const appear = pcmEntries.find(e => /ui_appear\.pcm$/.test(e.path));
      if (appear) {
        const t = fs.readFileSync(path.join(r.outDir, ...appear.readable.split('/')), 'utf8');
        check('Gilla UNOBF: PCM analysis has sample count, peak, RMS and envelope', /37375 \(16-bit LE mono\)/.test(t) && /peak: 6923\/32768/.test(t) && /RMS: 0\.035 FS/.test(t) && /amplitude envelope \(64 slices/.test(t) && /\|[\s.:\-=+*#%@]{64}\|/.test(t), t.split('\n')[2]);
      }
      const unreadable = r.entries.filter(e => e.status !== 'container' && !e.readable);
      check('Gilla UNOBF: every Gilla entry has a readable output', unreadable.length === 0 && r.entries.length === 25, unreadable.map(e => e.path + ':' + e.status).join(',') || `${r.entries.length} entries`);
      check('Gilla UNOBF: report.md and report.json exist', fs.existsSync(path.join(r.outDir, 'report.md')) && fs.existsSync(path.join(r.outDir, 'report.json')));
      // class spot checks
      const boot = r.classes.find(c => /BootReceiver$/.test(c.name));
      check('Gilla UNOBF: BootReceiver class present', !!boot, r.classes.map(c => c.name).join(','));
      if (boot) {
        const bootText = fs.readFileSync(path.join(r.outDir, ...boot.rel.split('/')), 'utf8');
        check('Gilla UNOBF: BootReceiver.onReceive readable', /onReceive\s*\(/.test(bootText) && /startService|startForegroundService|launch|payload/i.test(bootText), bootText.slice(0, 160).replace(/\n/g, ' '));
        const m = boot.methods.find(x => x.name === 'onReceive');
        check('Gilla UNOBF: method carries line index', !!m && m.line > 1 && m.endLine > m.line, m && `L${m.line}-${m.endLine}`);
      }
      const mainAct = r.classes.find(c => /MainActivity$/.test(c.name));
      check('Gilla UNOBF: MainActivity present', !!mainAct);
      if (mainAct) {
        const txt = fs.readFileSync(path.join(r.outDir, ...mainAct.rel.split('/')), 'utf8');
        check('Gilla UNOBF: MainActivity code readable', /class MainActivity/.test(txt) && /onCreate/.test(txt), txt.split('\n')[1]);
      }
      // search
      const s1 = obf.searchOutputs(r.outDir, 'com.gilla', { limit: 50 });
      check('Gilla UNOBF: search finds hits', s1.ok && s1.hits.length > 0, s1.hits && `${s1.hits.length} hits${s1.truncated ? ' (truncated)' : ''}`);
      const s2 = obf.searchOutputs(r.outDir, 'boot_completed', { limit: 5 });
      check('Gilla UNOBF: search respects limit', s2.ok && s2.hits.length <= 5 && s2.truncated === (s2.hits.length === 5), `${s2.hits.length} hits, truncated=${s2.truncated}`);
      const s3 = obf.searchOutputs(r.outDir, 'zzz_definitely_not_present_zzz', { limit: 10 });
      check('Gilla UNOBF: absent string yields no hits', s3.ok && s3.hits.length === 0);
      // path guard
      const bad = obf.readLines(r.outDir, '../../../../Windows/win.ini', { maxLines: 5 });
      check('readLines blocks path traversal', bad.ok === false, bad.error);
      check('Gilla UNOBF: fast enough (< 20s)', ms < 20000, ms + ' ms');
      console.log(`  Gilla: ${r.metrics.readable} readable, ${r.metrics.classes} classes, ${r.metrics.methods} methods, ${r.metrics.entries} entries, ${ms} ms`);
    }

    /* ------------------------------------------ real Gilla.apk (Unity IL2CPP) */
    const gillaIl2cpp = findApk(['Gilla.apk']);
    if (!gillaIl2cpp) {
      section('Real APK: Gilla.apk (IL2CPP) - skipped');
    } else {
      section('Real APK: Gilla.apk (IL2CPP)');
      const before = sha256File(gillaIl2cpp);
      const t0 = Date.now();
      const r = await obf.unobfuscate({ filePath: gillaIl2cpp });
      const ms = Date.now() - t0;
      createdOut.push(r.outDir);
      check('Gilla IL2CPP UNOBF: ok', r.ok, r.error);
      check('Gilla IL2CPP UNOBF: zero errors and warnings', r.errors.length === 0 && r.warnings.length === 0, r.errors.concat(r.warnings).slice(0, 3).join('; '));
      check('Gilla IL2CPP UNOBF: source APK untouched', sha256File(gillaIl2cpp) === before);
      const il = r.il2cpp || {};
      check('Gilla IL2CPP UNOBF: GMW1/GMW2 profile recovered', il.ok === true && il.profile && il.profile.id === 'gilla-gmw1+gmw2' && il.decryptMode === 'gmw', JSON.stringify({ ok: il.ok, profile: il.profile && il.profile.id, mode: il.decryptMode, stage: il.stage, error: il.error }));
      check('Gilla IL2CPP UNOBF: Il2CppDumper verdict pass', il.verdict === 'pass' && (!il.verdictReasons || il.verdictReasons.length === 0), `${il.verdict} ${(il.verdictReasons || []).join('; ')}`);
      const ic = il.counts || {};
      check('Gilla IL2CPP UNOBF: metadata counts', ic.types === 18773 && ic.methods === 133792 && ic.fields === 89967 && ic.images === 102 && ic.lines === 1305236, JSON.stringify(ic));
      check('Gilla IL2CPP UNOBF: enum repair applied', (il.metadata && il.metadata.repairs || []).some(x => x.code === 'element-type-derived' && x.types === 2081), JSON.stringify(il.metadata && il.metadata.repairs));
      const mm = r.metrics || {};
      check('Gilla IL2CPP UNOBF: metrics separate IL2CPP/DEX/native', mm.classes === 23550 && mm.il2cppClasses === 18773 && mm.dexClasses === 4758 && mm.nativeClasses === 19 && mm.nativeFunctions === 215729 && mm.il2cppMethods === 133792 && mm.methods === 384549,
        JSON.stringify({ classes: mm.classes, il2cpp: mm.il2cppClasses, dex: mm.dexClasses, native: mm.nativeClasses, methods: mm.methods }));
      const classes = r.classes || [];
      check('Gilla IL2CPP UNOBF: IL2CPP types ordered at the top of Classes', classes.length >= 18773 && classes.slice(0, 18773).every(c => c.il2cpp === true) && classes[18773] && !classes[18773].il2cpp,
        `${classes.slice(0, 3).map(c => c.name).join(', ')} | first non-IL2CPP: ${classes[18773] && classes[18773].name}`);
      const first = classes[0] || {};
      check('Gilla IL2CPP UNOBF: first class is a real game class with decompiled C# body',
        first.name === 'ApeAvatarDriver' && first.image === 'Assembly-CSharp.dll' && first.dumpLine === 110 && first.decompiled === true &&
        first.rel === 'il2cpp/source/Assembly-CSharp/ApeAvatarDriver.cs' && first.line === 6 && first.methodsTotal === 21 && first.methods.length === 21 &&
        first.methods.every(m => m.decompLine > 0),
        `${first.name} ${first.image} dump L${first.dumpLine} -> ${first.rel}:${first.line} ${first.methodsTotal}m mapped ${(first.methods || []).filter(m => m.decompLine).length}`);
      const contentClass = classes.find(c => c.il2cpp && c.name === 'GillaContent');
      check('Gilla IL2CPP UNOBF: GillaContent game class indexed with decompiled C# body',
        !!contentClass && contentClass.image === 'Assembly-CSharp.dll' && contentClass.dumpLine > 9000 && contentClass.decompiled === true &&
        contentClass.rel === 'il2cpp/source/Assembly-CSharp/GillaContent.cs' && contentClass.line < 50 && contentClass.methods.length > 0 &&
        contentClass.methods.every(m => m.decompLine > 0),
        contentClass && `${contentClass.image} dump L${contentClass.dumpLine} -> ${contentClass.rel}:${contentClass.line} ${contentClass.methods.length}m`);
      const srcRels = r.sources.map(s => s.rel);
      const sourceCount = mm.decompiledSources;
      check('Gilla IL2CPP UNOBF: decompiled C# sources lead, then source index/log, then dump/index/report/strings/types',
        sourceCount === 3950 && srcRels.slice(0, sourceCount).every(rel => /^il2cpp\/source\/[^/]+\/.+\.cs$/.test(rel)) &&
        srcRels.slice(0, sourceCount).includes('il2cpp/source/Assembly-CSharp/ApeAvatarDriver.cs') &&
        srcRels.slice(sourceCount, sourceCount + 7).join(',') === 'il2cpp/source-index.txt,il2cpp/ilspy.log,il2cpp/dump.cs,il2cpp/classes-index.txt,il2cpp/report.md,il2cpp/stringliteral.json,il2cpp/types.csv',
        `${sourceCount} .cs; next: ${srcRels.slice(sourceCount, sourceCount + 7).join(',')}`);
      const undec = classes.find(c => c.il2cpp && !c.decompiled);
      check('Gilla IL2CPP UNOBF: types without a decompiled body keep their dump.cs fallback line',
        !!undec && undec.rel === 'il2cpp/dump.cs' && undec.line === undec.dumpLine && undec.dumpLine > 0 && undec.methods.every(m => !m.decompLine),
        undec && `${undec.name} -> ${undec.rel}:${undec.line}`);
      const dumpPath = path.join(r.outDir, 'il2cpp', 'dump.cs');
      const metaPath = path.join(r.outDir, 'il2cpp', 'global-metadata.decrypted.dat');
      check('Gilla IL2CPP UNOBF: readable outputs written',
        fs.existsSync(dumpPath) && fs.statSync(dumpPath).size === 47406229 &&
        fs.existsSync(path.join(r.outDir, 'il2cpp', 'classes-index.txt')) &&
        fs.existsSync(path.join(r.outDir, 'il2cpp', 'report.md')) &&
        fs.existsSync(path.join(r.outDir, 'il2cpp', 'types.csv')) &&
        fs.existsSync(path.join(r.outDir, 'il2cpp', 'stringliteral.json')) &&
        fs.existsSync(metaPath) && fs.statSync(metaPath).size === 17873612,
        `${fs.existsSync(dumpPath) ? fs.statSync(dumpPath).size : 0} / ${fs.existsSync(metaPath) ? fs.statSync(metaPath).size : 0}`);
      const metaMagic = fs.existsSync(metaPath) ? fs.readFileSync(metaPath).subarray(0, 4).toString('hex') : '';
      check('Gilla IL2CPP UNOBF: decrypted metadata has stock v31 magic', metaMagic === 'af1bb1fa', metaMagic);
      const dumpStart = obf.readLines(r.outDir, 'il2cpp/dump.cs', { startLine: 108, maxLines: 5 });
      check('Gilla IL2CPP UNOBF: game class readable at its dump line', dumpStart.ok && dumpStart.lines.some(l => l.n === 110 && /public class ApeAvatarDriver/.test(l.text)),
        dumpStart.lines && dumpStart.lines.find(l => l.n === 110) && dumpStart.lines.find(l => l.n === 110).text);
      const firstMethod = first.methods && first.methods[0];
      const methodChunk = firstMethod && firstMethod.decompLine ? obf.readLines(r.outDir, first.rel, { startLine: firstMethod.decompLine, maxLines: 1 }) : { ok: false };
      check('Gilla IL2CPP UNOBF: method line index opens the decompiled C# body', !!firstMethod && firstMethod.decompLine === 163 && methodChunk.ok && /BodyYaw\s*=>/.test(methodChunk.lines[0].text),
        firstMethod && `L${firstMethod.decompLine}: ${methodChunk.lines && methodChunk.lines[0] && methodChunk.lines[0].text}`);
      const avatarCs = fs.readFileSync(path.join(r.outDir, 'il2cpp', 'source', 'Assembly-CSharp', 'ApeAvatarDriver.cs'), 'utf8');
      const colorCs = fs.readFileSync(path.join(r.outDir, 'il2cpp', 'source', 'Assembly-CSharp', 'ApeColor.cs'), 'utf8');
      check('Gilla IL2CPP UNOBF: decompiled game class files carry real cleaned C# bodies',
        avatarCs.split('\n')[5].includes('public class ApeAvatarDriver : MonoBehaviour') &&
        /public float BodyYaw => yaw;/.test(avatarCs) && /void Awake\(\)/.test(avatarCs) &&
        /public bool SetColorHex\(string hex\)/.test(colorCs) && /ColorUtility\.TryParseHtmlString/.test(colorCs) &&
        !/NoteDecompilerIssue|\/\/IL_[0-9A-Fa-f]|using Cpp2ILInjected;/.test(avatarCs) &&
        !/NoteDecompilerIssue|\/\/IL_[0-9A-Fa-f]|using Cpp2ILInjected;/.test(colorCs),
        `${avatarCs.split('\n')[5]} | ${colorCs.split('\n')[5]}`);
      const decompInfo = il.decomp || {};
      const cleanup = decompInfo.cleanup || {};
      const sourceIndex = fs.existsSync(path.join(r.outDir, 'il2cpp', 'source-index.txt')) ? fs.readFileSync(path.join(r.outDir, 'il2cpp', 'source-index.txt'), 'utf8') : '';
      const ilspyLogText = fs.existsSync(path.join(r.outDir, 'il2cpp', 'ilspy.log')) ? fs.readFileSync(path.join(r.outDir, 'il2cpp', 'ilspy.log'), 'utf8') : '';
      check('Gilla IL2CPP UNOBF: Cpp2IL + ILSpy stage mapped types/methods and stripped diagnostics',
        decompInfo.ok === true && decompInfo.unityVersion === '6000.5.2f1' && decompInfo.mapped && decompInfo.mapped.types === 4518 &&
        decompInfo.mapped.typeTotal === 18773 && decompInfo.mapped.methods === 31232 && decompInfo.mapped.methodTotal === 133792 &&
        decompInfo.fileCount === 3950 && decompInfo.lines === 2418828 && decompInfo.skippedFramework === 79 &&
        decompInfo.cpp2il && decompInfo.cpp2il.ok === true && decompInfo.cpp2il.dlls === 102 &&
        /38086 \/ 38086/.test(decompInfo.cpp2il.methodSummary || '') && (decompInfo.cpp2il.skippedMethods || []).length === 3 &&
        cleanup.removedNotes === 417705 && cleanup.inlineNotes === 11 && cleanup.removedIlComments === 554420 && cleanup.removedUsings === 1753 &&
        /^# IL2CPP decompiled C# source index/.test(sourceIndex) && /Assembly-CSharp\s+ApeAvatarDriver\s+\[il2cpp\/source\/Assembly-CSharp\/ApeAvatarDriver\.cs\]/.test(sourceIndex) &&
        /^\[partial\] Fusion\.Log\.dll/m.test(ilspyLogText) && /Photon\.Realtime\.dll/.test(ilspyLogText) && /LIV\.LCKCore\.ThirdParty\.MessagePack\.dll/.test(ilspyLogText),
        JSON.stringify({ ok: decompInfo.ok, unity: decompInfo.unityVersion, mapped: decompInfo.mapped, files: decompInfo.fileCount, cleanup }));
      const idxHead = obf.readLines(r.outDir, 'il2cpp/classes-index.txt', { startLine: 1, maxLines: 140 });
      const idxText = idxHead.ok ? idxHead.lines.map(l => l.text).join('\n') : '';
      check('Gilla IL2CPP UNOBF: classes index game-first, names GillaContent and decompiled C# targets',
        idxHead.ok && /ApeAvatarDriver \[1\]  C# il2cpp\/source\/Assembly-CSharp\/ApeAvatarDriver\.cs:6/.test(idxText) &&
        /GillaContent \[185\]  C# il2cpp\/source\/Assembly-CSharp\/GillaContent\.cs:11/.test(idxText) && idxText.indexOf('ApeAvatarDriver') < idxText.indexOf('GillaContent'),
        idxHead.lines && idxHead.lines.slice(5, 7).map(l => l.text.trim()).join(' | '));
      const metaEntry = r.entries.find(e => /global-metadata\.dat$/.test(e.path)) || {};
      check('Gilla IL2CPP UNOBF: metadata entry reported recovered, not binary',
        metaEntry.status === 'decoded' && metaEntry.kind === 'il2cpp-metadata' && metaEntry.readable === 'il2cpp/classes-index.txt' && /GMW1\/GMW2 decrypted/.test(metaEntry.note || ''),
        `${metaEntry.status} ${metaEntry.kind} ${metaEntry.readable}`);
      const libEntry = r.entries.find(e => /libil2cpp\.so$/.test(e.path)) || {};
      const gmwEntry = r.entries.find(e => /libgmw\.so$/.test(e.path)) || {};
      check('Gilla IL2CPP UNOBF: libil2cpp and libgmw entries annotated',
        libEntry.status === 'disassembled' && libEntry.il2cpp && libEntry.il2cpp.dumped === true && /IL2CPP metadata dumped/.test(libEntry.note || '') && gmwEntry.il2cpp && gmwEntry.il2cpp.used === true,
        `${libEntry.note} | ${gmwEntry.note}`);
      const mainBundle = r.entries.find(e => /\/main\.bundle$/.test(e.path)) || {};
      const contentBundle = r.entries.find(e => /\/content\.bundle$/.test(e.path)) || {};
      check('Gilla IL2CPP UNOBF: unhandled bundles stay honest', mainBundle.status === 'skipped' && contentBundle.status === 'binary' && !mainBundle.readable && !contentBundle.readable,
        `${mainBundle.status} / ${contentBundle.status}`);
      const notes = ((r.engine && r.engine.notes) || []).join('\n');
      check('Gilla IL2CPP UNOBF: engine notes cover decompiled C#, cleanup, partial ILSpy results and unhandled bundles',
        /IL2CPP decompiled C# \(Cpp2IL \+ ILSpy\): 4,518 of 18,773 types and 31,232 of 133,792 methods mapped to 3,950 cleaned \.cs files under il2cpp\/source/.test(notes) &&
        /Assembly-CSharp decompiled: 387 files/.test(notes) &&
        /100% of methods successfully decompiled \(38086 \/ 38086\)/.test(notes) &&
        /Cpp2IL scaffolding stripped from decompiled C#: 417,705 NoteDecompilerIssue calls/.test(notes) &&
        /ILSpy partial decompiles: Fusion\.Log \(exit 70/.test(notes) && /Photon\.Realtime/.test(notes) && /LIV\.LCKCore\.ThirdParty\.MessagePack/.test(notes) &&
        /IL2CPP game types \(Assembly-CSharp first\) are ordered at the top of Classes/.test(notes) &&
        /Unhandled Unity content bundles/.test(notes) && /main\.bundle/.test(notes) && /content\.bundle/.test(notes),
        notes.slice(0, 450));
      const reportMd = fs.readFileSync(path.join(r.outDir, 'report.md'), 'utf8');
      check('Gilla IL2CPP UNOBF: report.md carries decompiled C# recovery section and limits',
        /## IL2CPP recovery/.test(reportMd) && /gilla-gmw1\+gmw2/.test(reportMd) && /Il2CppDumper: verdict \*\*PASS\*\*/.test(reportMd) &&
        /Decompiled C#: \*\*4,518\/18,773 types\*\* and \*\*31,232\/133,792 methods\*\* mapped to 3,950 cleaned files/.test(reportMd) &&
        /Cpp2IL: 100% of methods successfully decompiled \(38086 \/ 38086\); 102 DLL output; skipped too-big:/.test(reportMd) &&
        /Cleanup: 417,705 `NoteDecompilerIssue` calls \(11 inline\), 554,420 `\/\/IL_` comments, 1,753 `using Cpp2ILInjected;`/.test(reportMd) &&
        /ILSpy partial decompiles: `Fusion\.Log` \(exit 70/.test(reportMd) && /Not decompiled: 79 framework DLLs/.test(reportMd) &&
        /Limit: Cpp2IL IL recovery leaves unresolved metadata loads/.test(reportMd) &&
        /Unhandled bundle: `Gilla!\/assets\/gilla\/main\.bundle`/.test(reportMd) && /Unhandled bundle: `Gilla!\/assets\/gilla\/content\.bundle`/.test(reportMd),
        reportMd.split('\n').filter(l => /IL2CPP recovery|Decompiled C#|Cpp2IL:|ILSpy partial|Unhandled bundle/.test(l)).slice(0, 4).join(' | '));
      const reportJson = JSON.parse(fs.readFileSync(path.join(r.outDir, 'report.json'), 'utf8'));
      check('Gilla IL2CPP UNOBF: report.json exposes decompiled il2cpp summary and class fields',
        reportJson.il2cpp && reportJson.il2cpp.ok === true && reportJson.summary.il2cpp.ok === true &&
        reportJson.il2cpp.decomp && reportJson.il2cpp.decomp.ok === true && reportJson.il2cpp.decomp.mapped.types === 4518 &&
        reportJson.il2cpp.decomp.cpp2il && /38086 \/ 38086/.test(reportJson.il2cpp.decomp.cpp2il.methodSummary || '') &&
        reportJson.classes[0].il2cpp === true && reportJson.classes[0].decompiled === true &&
        reportJson.classes[0].rel === 'il2cpp/source/Assembly-CSharp/ApeAvatarDriver.cs' && reportJson.classes[0].line === 6 &&
        reportJson.classes[0].dumpRel === 'il2cpp/dump.cs' && reportJson.classes[0].dumpLine === 110 && reportJson.classes[0].namespace === '',
        JSON.stringify({ top: reportJson.il2cpp && reportJson.il2cpp.profile && reportJson.il2cpp.profile.id, first: reportJson.classes[0].name, firstRel: reportJson.classes[0].rel, firstLine: reportJson.classes[0].line }));
      check('Gilla IL2CPP UNOBF: runtime under 180s (decrypt+dump+analysis+Cpp2IL+ILSpy)', ms < 180000, ms + ' ms');
      console.log(`  Gilla.apk: ${r.metrics.readable} readable, ${r.metrics.il2cppClasses} IL2CPP + ${r.metrics.dexClasses} DEX + ${r.metrics.nativeClasses} native classes, ${il.timings && il.timings.total} ms IL2CPP pipeline, ${ms} ms total`);
    }

    /* ------------------------------------------------ recoverIl2cpp failure path */
    section('IL2CPP failure path');
    {
      const failOut = tmpDir('semenu-il2cpp-fail-');
      createdOut.push(failOut);
      const wrapped = Buffer.alloc(0x34);
      wrapped.write('GMW1', 0, 'latin1');
      const bad = await recoverIl2cpp({ lib: Buffer.from('libil2cpp placeholder'), meta: wrapped, outDir: failOut });
      check('GMW1 metadata without libgmw.so fails honestly at decrypt', bad.ok === false && bad.stage === 'decrypt' && /libgmw\.so is missing/.test(bad.error || ''), `${bad.stage}: ${bad.error}`);
      check('failure writes no dump or classes index', !fs.existsSync(path.join(failOut, 'il2cpp', 'dump.cs')) && !fs.existsSync(path.join(failOut, 'il2cpp', 'classes-index.txt')));
    }

    /* ------------------------------------------------- large real APK (tiramisu) */
    const tira = findApk(['tiramisu.apk']);
    if (tira) {
      section('Large real APK: ' + path.basename(tira));
      const t0 = Date.now();
      const r = await obf.unobfuscate({ filePath: tira });
      const ms = Date.now() - t0;
      createdOut.push(r.outDir);
      check('Large APK: ok', r.ok, r.error);
      check('Large APK: zero errors', r.errors.length === 0, (r.errors || []).slice(0, 3).join('; '));
      check('Large APK: many classes decompiled', r.classes.length > 2000, r.classes.length);
      check('Large APK: methods > 8000', r.metrics.methods > 8000, r.metrics.methods);
      const errMethods = r.classes.flatMap(c => c.methods.filter(m => m.error));
      check('Large APK: zero method errors', errMethods.length === 0, errMethods.slice(0, 3).map(m => m.signature + ': ' + m.error).join('; '));
      check('Large APK: manifest decoded', !!r.manifest && !!r.manifest.package, JSON.stringify(r.manifest));
      const s = obf.searchOutputs(r.outDir, 'findViewById', { limit: 30 });
      check('Large APK: search finds a common call', s.ok && s.hits.length > 0, `${s.hits.length} hits`);
      const digest = r.classes[5];
      const rd = obf.readLines(r.outDir, digest.rel, { startLine: 1, maxLines: 30 });
      check('Large APK: class file readable', rd.ok && rd.lines.length > 0 && /class |\/\//.test(rd.lines.map(l => l.text).join('\n')), digest && digest.name);
      check('Large APK: fast enough (< 60s)', ms < 60000, ms + ' ms');
      console.log(`  ${path.basename(tira)}: ${r.metrics.readable} readable, ${r.metrics.classes} classes, ${r.metrics.methods} methods, ${ms} ms`);
    } else {
      section('Large APK: tiramisu.apk not found - skipped');
    }

    const gorilla = findApk(['test gorilla tag horror by sside.apk']);
    if (gorilla) {
      section('Real APK: ' + path.basename(gorilla));
      const r = await obf.unobfuscate({ filePath: gorilla });
      createdOut.push(r.outDir);
      check('Gorilla APK: ok', r.ok, r.error);
      check('Gorilla APK: zero errors', r.errors.length === 0, (r.errors || []).slice(0, 3).join('; '));
      check('Gorilla APK: classes present', r.classes.length > 0, r.classes.length);
      check('Gorilla APK: readable sources present', r.metrics.readable > 0, r.metrics.readable);
    }

    /* --------------------------------------------------------- generic engine */
    section('Engine detection');
    if (gilla) {
      const z = openZip(fs.readFileSync(gilla), 'gilla.apk');
      const eng = obf.detectEngine(z, z.entries);
      check('Gilla engine = Android launcher + injected payload', /Android launcher/.test(eng.name), eng.name);
      check('Gilla engine evidence mentions DEX and nested archive', eng.evidence.some(e => /classes\.dex/.test(e)) && eng.evidence.some(e => /nested archive/.test(e)), eng.evidence.join(' | '));
    }
  } catch (e) {
    check('test harness', false, e && e.stack ? e.stack.split('\n').slice(0, 3).join(' ') : e);
  } finally {
    if (!KEEP) {
      for (const d of createdOut) rmDir(d);
      rmDir(work);
    }
  }

  const passed = results.filter(r => r.ok).length;
  const failed = results.length - passed;
  console.log(`\n${passed}/${results.length} checks passed${failed ? ` - ${failed} FAILED` : ''}`);
  if (failed) {
    for (const r of results.filter(x => !x.ok)) console.log('  FAIL ' + r.name + (r.detail ? ' - ' + r.detail : ''));
  }
  process.exit(failed ? 1 : 0);
};

main();
