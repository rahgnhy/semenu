/* ============================================================================
   il2cpp-decomp.js - decompiled C# stage for Unobf's IL2CPP recovery.

   Cpp2IL (bundled, self-contained) turns a decrypted stock IL2CPP metadata file
   + libil2cpp.so into DLLs with recovered IL bodies; ILSpy (bundled, single
   file) decompiles every non-framework assembly to a C# project per assembly.
   Cpp2IL's diagnostic scaffolding (Cpp2ILHelpers.NoteDecompilerIssue calls,
   //IL_xxxx comments, the injected using) is stripped in place and the cleaned
   tree is indexed so the dumper's type/method rows can point at decompiled
   source lines. Nothing here invents code: failed IL recovery and hidden
   compiler-generated types simply stay absent and are reported honestly.
   ========================================================================== */
'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');

/* Unity/IL2CPP framework assemblies stay dump.cs-only; everything else is a
   candidate for decompilation (Assembly-CSharp, game SDKs, third-party libs). */
const FRAMEWORK_DLL_RE = /^(mscorlib|System(\.|$)|Mono\.|UnityEngine(\..*)?$|Unity\.|UnityEditor|netstandard)/i;

const NOTE_LINE_RE = /^\s*Cpp2ILHelpers\.NoteDecompilerIssue\("((?:\\.|[^"\\])*)"\);\s*$/;
const IL_COMMENT_RE = /^\s*\/\/IL_[0-9A-Fa-f]+:.*$/;
const CPP2IL_USING_RE = /^using Cpp2ILInjected;\s*$/;

const TYPE_DECL_RE = /^(\t*)((?:(?:public|private|protected|internal|static|sealed|abstract|readonly|unsafe|partial|ref|new)\s+)*)(class|struct|interface|enum|record(?:\s+(?:class|struct))?)\s+([^\s:<{]+(?:<[^<>]*>)?)/;
const DELEGATE_DECL_RE = /^(\t*)((?:(?:public|private|protected|internal|static|sealed|abstract|readonly|unsafe|partial|ref|new)\s+)*)delegate\s+.+?\s+([^\s(<{]+)\s*(?:<[^<>]*>)?\s*\(/;
const METHOD_MODS = '(?:(?:public|private|protected|internal|static|sealed|abstract|readonly|unsafe|partial|ref|new|extern|virtual|override|async)\\s+)*';

const OP_SYMBOL = {
  op_Equality: '==', op_Inequality: '!=', op_LessThan: '<', op_GreaterThan: '>',
  op_LessThanOrEqual: '<=', op_GreaterThanOrEqual: '>=',
  op_Addition: '+', op_Subtraction: '-', op_Multiply: '*', op_Division: '/', op_Modulus: '%',
  op_BitwiseAnd: '&', op_BitwiseOr: '|', op_ExclusiveOr: '^', op_LeftShift: '<<', op_RightShift: '>>',
  op_UnaryNegation: '-', op_UnaryPlus: '+', op_LogicalNot: '!', op_OnesComplement: '~',
  op_Increment: '++', op_Decrement: '--', op_True: 'true', op_False: 'false',
  op_Implicit: 'implicit', op_Explicit: 'explicit', op_Assign: '=',
  op_AdditionAssignment: '+=', op_SubtractionAssignment: '-=', op_MultiplicationAssignment: '*=',
  op_DivisionAssignment: '/=', op_ModulusAssignment: '%=', op_BitwiseAndAssignment: '&=',
  op_BitwiseOrAssignment: '|=', op_ExclusiveOrAssignment: '^=', op_LeftShiftAssignment: '<<=',
  op_RightShiftAssignment: '>>=', op_UnsignedRightShift: '>>>', op_UnsignedRightShiftAssignment: '>>>=',
};

function isFrameworkAssembly(name) {
  return FRAMEWORK_DLL_RE.test(String(name || '').replace(/\.dll$/i, ''));
}

/** Locate the bundled Cpp2IL + ILSpy executables (packaged resources first, then repo assets). */
function findDecompilerTools() {
  const roots = [];
  if (process.resourcesPath) roots.push(path.join(process.resourcesPath, 'assets', 'tools'));
  roots.push(path.join(__dirname, '..', '..', 'assets', 'tools'));
  const pick = (...parts) => {
    for (const root of roots) {
      const p = path.join(root, ...parts);
      try { if (fs.existsSync(p)) return p; } catch (e) { /* keep looking */ }
    }
    return null;
  };
  return {
    cpp2il: pick('cpp2il', 'Cpp2IL.exe'),
    ilspy: pick('ilspycmd', 'ilspycmd.exe'),
  };
}

/**
 * Read the Unity version from libil2cpp.so (falling back to metadata): Cpp2IL
 * needs `--force-unity-version` when it is not given a game path. Pick the
 * most frequent match; Gilla carries "6000.5.2f1" in its il2cpp source path.
 */
function detectUnityVersion(libBuf, metaBuf) {
  for (const buf of [libBuf, metaBuf]) {
    if (!Buffer.isBuffer(buf) || !buf.length) continue;
    const text = buf.toString('latin1');
    const re = /\b(\d{4}\.\d+\.\d+[abfp]\d+)\b/g;
    const counts = new Map();
    let m;
    while ((m = re.exec(text)) !== null) {
      counts.set(m[1], (counts.get(m[1]) || 0) + 1);
    }
    if (!counts.size) continue;
    let best = null, bestN = 0;
    for (const [v, n] of counts) {
      if (n > bestN) { best = v; bestN = n; }
    }
    return best;
  }
  return null;
}

function appendCapped(current, chunk, cap) {
  if (current.length >= cap) return current;
  return current + String(chunk).slice(0, cap - current.length);
}

function runTool(exe, args, opts) {
  const o = opts || {};
  const started = Date.now();
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(exe, args, { cwd: o.cwd, windowsHide: true });
    } catch (error) {
      resolve({ code: null, signal: null, error, stdout: '', stderr: '', timedOut: false, ms: Date.now() - started });
      return;
    }
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const maxOut = o.maxStdout || 4 * 1024 * 1024;
    const maxErr = o.maxStderr || 1024 * 1024;
    if (child.stdout) {
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', d => { stdout = appendCapped(stdout, d, maxOut); });
    }
    if (child.stderr) {
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', d => { stderr = appendCapped(stderr, d, maxErr); });
    }
    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill(); } catch (e) { /* already gone */ }
    }, o.timeoutMs || 300000);
    child.on('error', error => {
      clearTimeout(timer);
      resolve({ code: null, signal: null, error, stdout, stderr, timedOut, ms: Date.now() - started });
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal: signal || null, error: null, stdout, stderr, timedOut, ms: Date.now() - started });
    });
  });
}

function parseCpp2ilLog(log) {
  const text = String(log || '');
  let version = '';
  let metadataVersion = '';
  let methodSummary = '';
  const skippedMethods = [];
  let m = /^Version\s+(\S+)/m.exec(text);
  if (m) version = m[1];
  m = /Using actual IL2CPP Metadata version\s+(\S+)/.exec(text);
  if (m) metadataVersion = m[1];
  m = /\[DllOutput\]\s*([^\r\n]*methods successfully decompiled[^\r\n]*)/.exec(text);
  if (m) methodSummary = m[1].trim();
  const reSkip = /\[Warn\] \[Program\] Method (.+?) is too big \((\d+) bytes\), skipping analysis\./g;
  while ((m = reSkip.exec(text)) !== null) {
    skippedMethods.push({ method: m[1], bytes: parseInt(m[2], 10) });
  }
  return { version, metadataVersion, methodSummary, skippedMethods };
}

function listDlls(dir) {
  let names = [];
  try { names = fs.readdirSync(dir).filter(f => /\.dll$/i.test(f)); } catch (e) { return []; }
  return names.map(name => {
    const full = path.join(dir, name);
    let bytes = 0;
    try { bytes = fs.statSync(full).size; } catch (e) { /* noop */ }
    return { name, path: full, bytes };
  });
}

/* Re-implement startCpp2il with direct child capture so cancel() actually
   reaches the running process (runTool above does not expose the child). */
function startCpp2il(opts) {
  const outDir = opts.outDir;
  const args = [
    '--force-binary-path', opts.libPath,
    '--force-metadata-path', opts.metaPath,
    '--force-unity-version', opts.unityVersion,
    '--output-as', 'dll_il_recovery',
    '--output-to', outDir,
  ];
  try { fs.rmSync(outDir, { recursive: true, force: true }); } catch (e) { /* fresh scratch dir */ }
  try { fs.mkdirSync(outDir, { recursive: true }); } catch (e) { /* spawn/result reports failure */ }
  const started = Date.now();
  let cancelled = false;
  let settled = false;
  let child = null;
  let resolveFn = null;
  const promise = new Promise(resolve => { resolveFn = resolve; });
  const finish = r => {
    if (settled) return;
    settled = true;
    const log = `${r.stdout || ''}${r.stderr ? (r.stdout ? '\n' : '') + r.stderr : ''}${r.error ? '\nspawn error: ' + r.error.message : ''}`;
    const parsed = parseCpp2ilLog(log);
    const dlls = listDlls(outDir);
    let error = null;
    if (r.error) error = 'Cpp2IL spawn failed: ' + r.error.message;
    else if (r.timedOut) error = `Cpp2IL timed out after ${Math.round(r.ms / 1000)}s`;
    else if (r.code !== 0) error = `Cpp2IL exited with code ${r.code}`;
    else if (!dlls.length) error = 'Cpp2IL produced no DLL output';
    else if (!parsed.methodSummary && !/Done\. Total execution time/.test(log)) error = 'Cpp2IL output did not finish';
    resolveFn({
      ok: !error && !cancelled,
      cancelled,
      error: cancelled ? 'Cpp2IL cancelled' : error,
      exitCode: r.code,
      signal: r.signal || null,
      timedOut: !!r.timedOut,
      ms: r.ms,
      unityVersion: opts.unityVersion,
      outDir,
      dlls,
      version: parsed.version,
      metadataVersion: parsed.metadataVersion,
      methodSummary: parsed.methodSummary,
      skippedMethods: parsed.skippedMethods,
      log,
    });
  };
  try {
    child = spawn(opts.exe, args, { cwd: path.dirname(opts.exe), windowsHide: true });
  } catch (error) {
    finish({ code: null, error, stdout: '', stderr: '', timedOut: false, ms: Date.now() - started });
    return { promise, cancel: () => {} };
  }
  let stdout = '';
  let stderr = '';
  let timedOut = false;
  if (child.stdout) {
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', d => { stdout = appendCapped(stdout, d, 4 * 1024 * 1024); });
  }
  if (child.stderr) {
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', d => { stderr = appendCapped(stderr, d, 1024 * 1024); });
  }
  const timer = setTimeout(() => {
    timedOut = true;
    try { child.kill(); } catch (e) { /* noop */ }
  }, opts.timeoutMs || 10 * 60 * 1000);
  child.on('error', error => {
    clearTimeout(timer);
    finish({ code: null, error, stdout, stderr, timedOut, ms: Date.now() - started });
  });
  child.on('close', (code, signal) => {
    clearTimeout(timer);
    finish({ code, signal, error: null, stdout, stderr, timedOut, ms: Date.now() - started });
  });
  return {
    promise,
    cancel: () => {
      cancelled = true;
      try { if (child) child.kill(); } catch (e) { /* noop */ }
    },
  };
}

/** Strip Cpp2IL's diagnostic scaffolding from one ILSpy-decompiled C# file. */
function cleanDecompiledSource(text) {
  const stats = {
    removedNotes: 0, removedIlComments: 0, removedUsings: 0, inlineNotes: 0,
    kinds: {},
  };
  const kindOf = msg => {
    const s = String(msg || '').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    return s.split(':')[0].replace(/ @.*$/, ' @…').trim() || 'issue';
  };
  const removeInline = (line, keepComma) => line
    .replace(/Cpp2ILHelpers\.NoteDecompilerIssue\("((?:\\.|[^"\\])*)"\),\s*/g, (m, msg) => {
      stats.removedNotes++; stats.inlineNotes++;
      const k = kindOf(msg); stats.kinds[k] = (stats.kinds[k] || 0) + 1;
      return '';
    })
    .replace(/,\s*Cpp2ILHelpers\.NoteDecompilerIssue\("((?:\\.|[^"\\])*)"\)/g, (m, msg) => {
      stats.removedNotes++; stats.inlineNotes++;
      const k = kindOf(msg); stats.kinds[k] = (stats.kinds[k] || 0) + 1;
      return '';
    })
    .replace(/Cpp2ILHelpers\.NoteDecompilerIssue\("((?:\\.|[^"\\])*)"\)/g, (m, msg) => {
      stats.removedNotes++; stats.inlineNotes++;
      const k = kindOf(msg); stats.kinds[k] = (stats.kinds[k] || 0) + 1;
      return '';
    });
  const lines = String(text || '').split(/\r?\n/);
  const out = [];
  for (let line of lines) {
    if (CPP2IL_USING_RE.test(line)) { stats.removedUsings++; continue; }
    if (IL_COMMENT_RE.test(line)) { stats.removedIlComments++; continue; }
    const mn = NOTE_LINE_RE.exec(line);
    if (mn) {
      stats.removedNotes++;
      const k = kindOf(mn[1]);
      stats.kinds[k] = (stats.kinds[k] || 0) + 1;
      continue;
    }
    if (line.includes('Cpp2ILHelpers.NoteDecompilerIssue')) line = removeInline(line);
    out.push(line);
  }
  const collapsed = [];
  for (const l of out) {
    if (l === '' && collapsed.length && collapsed[collapsed.length - 1] === '') continue;
    collapsed.push(l);
  }
  while (collapsed.length && collapsed[collapsed.length - 1] === '') collapsed.pop();
  return { text: collapsed.join('\n') + '\n', lines: collapsed, stats };
}

function decodeCsIdent(s) {
  return String(s || '').replace(/_([0-9A-Fa-f]{4})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
}

function stripGenerics(name) {
  return String(name || '').replace(/<.*>$/, '');
}

function countParams(text) {
  const s = String(text || '').trim();
  if (!s) return 0;
  let angle = 0, bracket = 0, paren = 0, quote = null, n = 1;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === '\\') { i++; continue; }
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; continue; }
    if (c === '<') angle++;
    else if (c === '>' && angle > 0) angle--;
    else if (c === '[') bracket++;
    else if (c === ']' && bracket > 0) bracket--;
    else if (c === '(') paren++;
    else if (c === ')' && paren > 0) paren--;
    else if (c === ',' && !angle && !bracket && !paren) n++;
  }
  return n;
}

function dumpParamCount(signature) {
  const s = String(signature || '');
  const open = s.indexOf('(');
  if (open < 0) return 0;
  let depth = 0, close = -1;
  for (let i = open; i < s.length; i++) {
    if (s[i] === '(') depth++;
    else if (s[i] === ')') {
      depth--;
      if (depth === 0) { close = i; break; }
    }
  }
  return countParams(close > open ? s.slice(open + 1, close) : s.slice(open + 1));
}

/** Params text starting at the method's opening '('; joins wrapped lines if needed. */
function paramsAt(rawLine, openIdx, lines, lineIdx) {
  let combined = rawLine.slice(openIdx);
  let close = -1;
  for (let step = 0; step < 16; step++) {
    let depth = 0, quote = null;
    for (let i = 0; i < combined.length; i++) {
      const c = combined[i];
      if (quote) {
        if (c === '\\') { i++; continue; }
        if (c === quote) quote = null;
        continue;
      }
      if (c === '"' || c === "'") { quote = c; continue; }
      if (c === '(') depth++;
      else if (c === ')') {
        depth--;
        if (depth === 0) { close = i; break; }
      }
    }
    if (close >= 0) break;
    if (lineIdx + step + 1 >= lines.length) break;
    combined += ' ' + lines[lineIdx + step + 1].trim();
  }
  const inner = close > 0 ? combined.slice(1, close) : combined.slice(1);
  return countParams(inner);
}

function parseMemberMethod(rawLine, type, ctorName, lines, lineIdx) {
  const modMatch = new RegExp('^' + METHOD_MODS).exec(rawLine);
  const mods = modMatch ? modMatch[0] : '';
  const rest = rawLine.slice(mods.length);
  const isStatic = /\bstatic\b/.test(mods);

  /* operators: (implicit|explicit) operator <type>(...) or operator <sym>(...) */
  const om = /^(?:(implicit|explicit)\s+)?operator\b\s*(.*?)\s*\(/.exec(rest);
  if (om) {
    const openIdx = mods.length + om[0].lastIndexOf('(');
    const opRaw = (om[2] || '').trim();
    const opKey = om[1] || opRaw.replace(/\s+/g, ' ');
    const params = paramsAt(rawLine, openIdx, lines, lineIdx);
    return { name: 'operator', opKey, params, line: lineIdx + 1, isStatic, isCtor: false, isOperator: true };
  }

  /* normal method / constructor: <mods> <return?> <name>[<T>](...) */
  const mm = new RegExp('^' + METHOD_MODS + '(.*?)\\b([A-Za-z_][A-Za-z0-9_]*)\\s*(<[^<>]*>)?\\s*\\(').exec(rawLine);
  if (!mm) return null;
  const openIdx = mm[0].length - 1;
  const prefix = rawLine.slice(0, openIdx);
  if (/=>/.test(prefix) || /(^|[^=!<>])=(?!=)/.test(prefix) || /[;{}]/.test(prefix)) return null;
  const name = mm[2];
  const params = paramsAt(rawLine, openIdx, lines, lineIdx);
  const isCtor = name === ctorName && !mm[1].trim();
  return { name, params, line: lineIdx + 1, isStatic, isCtor, isOperator: false };
}

/**
 * Parse a cleaned ILSpy project file into type records with member line maps.
 * Indentation is ILSpy's tab per nesting level; a type at N tabs belongs to the
 * nearest preceding type at < N tabs. Handles namespaces, nested types,
 * delegates, constructors, operators, properties, indexers and events.
 */
function parseDecompiledSourceLines(lines, meta) {
  let ns = '';
  const rawTypes = [];
  const stack = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!ns) {
      const nsm = /^namespace\s+([^;{]+)\s*[;{]/.exec(line);
      if (nsm) { ns = nsm[1].trim(); continue; }
    }
    let tabs = 0, kind = '', rawName = '', dm = null;
    const tm = TYPE_DECL_RE.exec(line);
    if (tm) {
      tabs = tm[1].length;
      kind = tm[3].startsWith('record') ? 'record' : tm[3];
      rawName = tm[4];
    } else if ((dm = DELEGATE_DECL_RE.exec(line))) {
      tabs = dm[1].length;
      kind = 'delegate';
      rawName = dm[3];
    } else continue;
    const name = stripGenerics(rawName);
    while (stack.length && stack[stack.length - 1].tabs >= tabs) stack.pop();
    const parent = stack[stack.length - 1] || null;
    const chain = parent ? parent.chain.concat([name]) : [name];
    const full = (ns ? ns + '.' : '') + chain.join('.');
    const entry = {
      rel: meta.rel, asm: meta.asm, file: meta.file,
      tabs, kind, rawName, name, chain, namespace: ns,
      full, decodedFull: decodeCsIdent(full),
      line: i + 1, endLine: i + 1,
      methods: [], operators: [], props: new Map(), events: new Map(),
      indexerLine: 0,
    };
    rawTypes.push(entry);
    stack.push({ tabs, chain, entry });
  }

  for (const t of rawTypes) {
    if (t.kind === 'delegate') {
      let e = t.line;
      while (e < lines.length && !/;\s*$/.test(lines[e - 1])) e++;
      t.endLine = e;
      continue;
    }
    /* `{N}` closes on a bare }, the type's own closing brace is the escaped \}. */
    const closeRe = new RegExp('^\\t{' + t.tabs + '}\\}\\s*;?\\s*$');
    let e = t.line;
    for (let i = t.line; i < lines.length; i++) {
      if (closeRe.test(lines[i])) { e = i + 1; break; }
    }
    t.endLine = e || lines.length;
  }

  for (const t of rawTypes) {
    if (t.kind === 'delegate') continue;
    const prefix = '\t'.repeat(t.tabs + 1);
    const ctorName = stripGenerics(t.rawName);
    const memberMods = new RegExp('^' + METHOD_MODS);
    const eventRe = new RegExp('^' + METHOD_MODS + 'event\\s+.+?\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*(?:;|\\{|=>)');
    for (let i = t.line; i < t.endLine - 1 && i < lines.length; i++) {
      const line = lines[i];
      if (!line.startsWith(prefix)) continue;
      if (line.length > prefix.length && line[prefix.length] === '\t') continue;
      const raw = line.slice(prefix.length);
      const s = raw.trimEnd();
      if (!s || s.startsWith('[') || s.startsWith('//') || s.startsWith('#') || s.startsWith('}')) continue;
      if (TYPE_DECL_RE.test(line) || DELEGATE_DECL_RE.test(line)) continue;

      const mm = parseMemberMethod(raw, t, ctorName, lines, i);
      if (mm) {
        if (mm.isOperator) t.operators.push(mm);
        else t.methods.push(mm);
        continue;
      }
      const em = eventRe.exec(s);
      if (em) { t.events.set(em[1], i + 1); continue; }
      if (/\bthis\s*\[/.test(s) && /(?:\{|=>)/.test(s)) {
        if (!t.indexerLine) t.indexerLine = i + 1;
        continue;
      }
      const brace = s.search(/(?:\{|=>)/);
      if (brace > 0) {
        const before = s.slice(0, brace).trim();
        if (before && !/[=;()]/.test(before)) {
          const pm = /(?:^|[\s.])([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(before);
          if (pm) { t.props.set(pm[1], i + 1); continue; }
        }
      }
      const bareProp = new RegExp('^' + METHOD_MODS + '(?:[\\w.<>,\\[\\]?]+\\s+)+[A-Za-z_][A-Za-z0-9_.]*$');
      if (bareProp.test(s)) {
        const next = (lines[i + 1] || '').trim();
        if (next === '{') {
          const pm = /([A-Za-z_][A-Za-z0-9_]*)$/.exec(s);
          if (pm) t.props.set(pm[1], i + 1);
        }
      }
    }
  }
  return rawTypes;
}

function pickMethod(cands, paramCount) {
  if (!cands || !cands.length) return 0;
  if (cands.length === 1) return cands[0].line;
  const exact = cands.filter(x => x.params === paramCount);
  return (exact.length ? exact[0] : cands[0]).line;
}

/** Best-effort line of a dump method inside its decompiled type (0 = not found). */
function methodLineFor(t, dumpMethod) {
  const name = dumpMethod.name || '';
  const params = dumpParamCount(dumpMethod.signature || '');
  if (name === '.ctor' || name === '.cctor') {
    const wantStatic = name === '.cctor';
    return pickMethod(t.methods.filter(x => x.isCtor && x.isStatic === wantStatic), params);
  }
  let m = /^(get|set)_(.+)$/.exec(name);
  if (m) {
    if (m[2] === 'Item' && t.indexerLine) return t.indexerLine;
    if (t.props.has(m[2])) return t.props.get(m[2]);
    return pickMethod(t.methods.filter(x => !x.isCtor && x.name === name), params);
  }
  m = /^(add|remove)_(.+)$/.exec(name);
  if (m) {
    if (t.events.has(m[2])) return t.events.get(m[2]);
    if (t.props.has(m[2])) return t.props.get(m[2]);
    return pickMethod(t.methods.filter(x => !x.isCtor && x.name === name), params);
  }
  if (OP_SYMBOL[name]) {
    return pickMethod(t.operators.filter(x => x.opKey === OP_SYMBOL[name]), params);
  }
  const cands = t.methods.filter(x => !x.isCtor && (x.name === name || decodeCsIdent(x.name) === name || x.name === decodeCsIdent(name)));
  return pickMethod(cands, params);
}

function parseIlspyErrors(stderr, code, spawnError, timedOut) {
  const out = [];
  if (spawnError) out.push('spawn failed: ' + spawnError.message);
  if (timedOut) out.push('timed out');
  const text = String(stderr || '').trim();
  if (text) {
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const summary = lines.find(l => /error\(s\) occurred/.test(l));
    if (summary) out.push(summary);
    for (const l of lines) {
      if (/^Error decompiling\b/.test(l) || /DecompilerException/.test(l)) {
        if (!out.includes(l)) out.push(l.slice(0, 400));
      }
      if (out.length >= 16) break;
    }
  }
  if (!out.length && code !== 0 && code != null) out.push(`ILSpy exited with code ${code}`);
  return out;
}

function listFilesRecursive(dir, out) {
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return out; }
  ents.sort((a, b) => a.name.localeCompare(b.name));
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) listFilesRecursive(p, out);
    else out.push(p);
  }
  return out;
}

function removeIfEmpty(dir) {
  try { if (fs.existsSync(dir) && fs.readdirSync(dir).length === 0) fs.rmdirSync(dir); } catch (e) { /* noop */ }
}

/**
 * Decompile every non-framework DLL with ILSpy (parallel workers), clean and
 * index the C# tree under outDir/source, and write source-index.txt.
 */
async function runIlspyStage(opts) {
  const started = Date.now();
  const cpp = opts.cpp || {};
  const relDir = opts.relDir || 'il2cpp';
  const targetDir = opts.targetDir;
  const sourceRoot = path.join(targetDir, 'source');
  const relPrefix = relDir + '/source';
  fs.rmSync(sourceRoot, { recursive: true, force: true });
  fs.mkdirSync(sourceRoot, { recursive: true });

  const allDlls = cpp.dlls || [];
  const dlls = allDlls.filter(d => !FRAMEWORK_DLL_RE.test(d.name));
  const skippedFramework = allDlls.length - dlls.length;
  dlls.sort((a, b) => {
    const aa = /^Assembly-CSharp\.dll$/i.test(a.name) ? 0 : 1;
    const bb = /^Assembly-CSharp\.dll$/i.test(b.name) ? 0 : 1;
    return (aa - bb) || a.name.localeCompare(b.name);
  });

  const cpus = os.cpus().length || 2;
  const workers = Math.max(1, Math.min(opts.concurrency || 4, cpus, Math.max(1, dlls.length)));
  const assemblies = [];
  const queue = dlls.slice();
  const worker = async () => {
    while (queue.length) {
      const dll = queue.shift();
      const asm = dll.name.replace(/\.dll$/i, '');
      const outDir = path.join(sourceRoot, asm);
      fs.mkdirSync(outDir, { recursive: true });
      const r = await runTool(opts.ilspyExe, ['-p', '--disable-updatecheck', '-o', outDir, dll.path], {
        cwd: path.dirname(dll.path),
        timeoutMs: opts.timeoutMs || 5 * 60 * 1000,
        maxStdout: 1024 * 1024,
        maxStderr: 2 * 1024 * 1024,
      });
      const errors = parseIlspyErrors(r.stderr, r.code, r.error, r.timedOut);
      const status = r.error || r.timedOut ? 'failed' : r.code === 0 ? 'ok' : r.code === 70 ? 'partial' : 'failed';
      assemblies.push({
        name: asm, dllBytes: dll.bytes, exitCode: r.code, ms: r.ms,
        timedOut: !!r.timedOut, status, errors, stderr: status === 'ok' ? '' : String(r.stderr || '').slice(0, 4000),
      });
    }
  };
  await Promise.all(Array.from({ length: workers }, worker));
  assemblies.sort((a, b) => {
    const aa = a.name === 'Assembly-CSharp' ? 0 : 1;
    const bb = b.name === 'Assembly-CSharp' ? 0 : 1;
    return (aa - bb) || a.name.localeCompare(b.name);
  });
  const ilspyMs = Date.now() - started;

  const cleanup = {
    removedIlComments: 0, removedNotes: 0, removedUsings: 0, inlineNotes: 0,
    removedProjectFiles: 0, kinds: {},
  };
  const asmByName = new Map(assemblies.map(a => [a.name, a]));
  for (const a of assemblies) { a.files = 0; a.lines = 0; a.bytes = 0; a.types = 0; }

  /* Drop ILSpy's project scaffolding: csproj, Properties/AssemblyInfo.cs, Cpp2ILInjected/Cpp2ILHelpers.cs */
  for (const a of assemblies) {
    const dir = path.join(sourceRoot, a.name);
    if (!fs.existsSync(dir)) continue;
    for (const suffix of ['Properties/AssemblyInfo.cs', 'Cpp2ILInjected/Cpp2ILHelpers.cs']) {
      const junk = path.join(dir, ...suffix.split('/'));
      try { if (fs.existsSync(junk)) { fs.unlinkSync(junk); cleanup.removedProjectFiles++; } } catch (e) { /* noop */ }
    }
    removeIfEmpty(path.join(dir, 'Properties'));
    removeIfEmpty(path.join(dir, 'Cpp2ILInjected'));
    try {
      for (const f of fs.readdirSync(dir)) {
        if (/\.csproj$/i.test(f)) { fs.unlinkSync(path.join(dir, f)); cleanup.removedProjectFiles++; }
      }
    } catch (e) { /* missing dir handled by assembly stats */ }
  }

  const files = [];
  const typeMap = new Map();
  const ambiguousTypes = new Set();
  let totalLines = 0, totalBytes = 0;
  const allCs = listFilesRecursive(sourceRoot, []).filter(f => /\.cs$/i.test(f));
  for (const full of allCs) {
    const relInSource = path.relative(sourceRoot, full).split(path.sep).join('/');
    const asm = relInSource.split('/')[0];
    const raw = fs.readFileSync(full, 'utf8');
    const cleaned = cleanDecompiledSource(raw);
    const st = cleaned.stats;
    cleanup.removedIlComments += st.removedIlComments;
    cleanup.removedNotes += st.removedNotes;
    cleanup.removedUsings += st.removedUsings;
    cleanup.inlineNotes += st.inlineNotes;
    for (const [k, v] of Object.entries(st.kinds)) cleanup.kinds[k] = (cleanup.kinds[k] || 0) + v;
    fs.writeFileSync(full, cleaned.text, 'utf8');
    const lines = cleaned.lines;
    const lineCount = lines.length;
    const bytes = Buffer.byteLength(cleaned.text);
    totalLines += lineCount;
    totalBytes += bytes;
    const rel = relPrefix + '/' + relInSource;
    const meta = { rel, asm, file: relInSource, namespace: '' };
    const types = parseDecompiledSourceLines(lines, meta);
    let primary = '';
    for (const t of types) {
      if (!primary && t.tabs === 0) primary = t.decodedFull || t.full;
    }
    if (!primary && types.length) primary = types[0].decodedFull || types[0].full;
    if (!primary) primary = stripGenerics(path.basename(relInSource, '.cs'));
    files.push({ rel, asm, file: relInSource, lines: lineCount, bytes, primary, typeCount: types.length });
    const stats = asmByName.get(asm);
    if (stats) { stats.files++; stats.lines += lineCount; stats.bytes += bytes; stats.types += types.length; }
    const rank = asm === 'Assembly-CSharp' ? 0 : 1;
    for (const t of types) {
      for (const key of new Set([t.full, t.decodedFull])) {
        const prev = typeMap.get(key);
        if (!prev) { typeMap.set(key, t); continue; }
        const prevRank = prev.asm === 'Assembly-CSharp' ? 0 : 1;
        if (prevRank === rank && prev.rel !== t.rel) ambiguousTypes.add(key);
        if (rank < prevRank) typeMap.set(key, t);
      }
    }
  }

  /* source-index.txt: Assembly-CSharp classes first, then other assemblies alphabetically */
  const indexRows = files.slice().sort((a, b) => {
    const aa = a.asm === 'Assembly-CSharp' ? 0 : 1;
    const bb = b.asm === 'Assembly-CSharp' ? 0 : 1;
    return (aa - bb) || a.asm.localeCompare(b.asm) || a.primary.localeCompare(b.primary) || a.rel.localeCompare(b.rel);
  });
  const n = v => Number(v || 0).toLocaleString('en-US');
  const outLines = [];
  outLines.push('# IL2CPP decompiled C# source index — Cpp2IL + ILSpy');
  outLines.push(`# ${n(assemblies.length)} assemblies · ${n(files.length)} files · ${n(totalLines)} lines · ${(totalBytes / 1048576).toFixed(1)} MB · ${n(typeMap.size)} type names indexed`);
  outLines.push(`# cleanup: ${n(cleanup.removedIlComments)} //IL_ comments, ${n(cleanup.removedNotes)} Cpp2ILHelpers.NoteDecompilerIssue calls (${n(cleanup.removedNotes - cleanup.inlineNotes)} statements + ${n(cleanup.inlineNotes)} inline), ${n(cleanup.removedUsings)} using Cpp2ILInjected lines removed`);
  outLines.push('# order: Assembly-CSharp (game mod) first, then app/third-party assemblies; alphabetical by type name within an assembly');
  outLines.push('#    lines      bytes  assembly                               type  [path]');
  for (const f of indexRows) {
    outLines.push(`${String(f.lines).padStart(9)}  ${String(f.bytes).padStart(9)}  ${f.asm.padEnd(38)}  ${f.primary}  [${f.rel}]`);
  }
  const indexText = outLines.join('\n') + '\n';
  const sourceIndexRel = relDir + '/source-index.txt';
  fs.writeFileSync(path.join(targetDir, 'source-index.txt'), indexText, 'utf8');

  /* ilspy.log: per-assembly status + captured stderr for non-clean runs */
  const logLines = [];
  logLines.push(`# ILSpy stage — ${assemblies.length} assemblies in ${ilspyMs} ms (${workers} worker${workers === 1 ? '' : 's'})`);
  logLines.push(`# ${dlls.length} non-framework DLLs decompiled, ${skippedFramework} framework DLLs skipped (indexed in dump.cs only)`);
  for (const a of assemblies) {
    logLines.push(`[${a.status}] ${a.name}.dll: ${a.files} files, ${a.lines} lines, ${a.bytes} bytes, exit ${a.exitCode ?? 'null'}, ${a.ms} ms${a.errors.length ? ' — ' + a.errors.join('; ') : ''}`);
    if (a.stderr) logLines.push(a.stderr.replace(/^/gm, '    '));
  }
  const ilspyLog = logLines.join('\n') + '\n';
  const logRel = relDir + '/ilspy.log';
  fs.writeFileSync(path.join(targetDir, 'ilspy.log'), ilspyLog, 'utf8');

  const failures = assemblies.filter(a => a.status !== 'ok' || !a.files).map(a => ({ name: a.name, status: a.status, exitCode: a.exitCode, errors: a.errors }));
  const summary = {
    ok: files.length > 0,
    ms: Date.now() - started,
    ilspyMs,
    workers,
    sourceRoot: relPrefix,
    fileCount: files.length,
    lines: totalLines,
    bytes: totalBytes,
    assemblies: assemblies.map(a => ({
      name: a.name, dllBytes: a.dllBytes, files: a.files, lines: a.lines, bytes: a.bytes,
      types: a.types, status: a.status, exitCode: a.exitCode, ms: a.ms, errors: a.errors.slice(0, 8),
    })),
    failures,
    skippedFramework,
    cleanup,
    ambiguousTypes: ambiguousTypes.size,
    indexedTypeNames: typeMap.size,
    sourceIndex: { rel: sourceIndexRel, bytes: Buffer.byteLength(indexText) },
    log: { rel: logRel, bytes: Buffer.byteLength(ilspyLog) },
  };
  return { summary, types: typeMap, files, ilspyLog };
}

module.exports = {
  findDecompilerTools,
  detectUnityVersion,
  isFrameworkAssembly,
  startCpp2il,
  runIlspyStage,
  cleanDecompiledSource,
  parseDecompiledSourceLines,
  methodLineFor,
  dumpParamCount,
  decodeCsIdent,
};
