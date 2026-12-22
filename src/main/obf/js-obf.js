/* ============================================================================
   obf/js-obf.js - JavaScript obfuscation pipeline.

   Profiles:
     light   local rename + string array (base64 + rotation) + hex numbers
     medium  light + boolean/no-number encoding + opaque dead branches
     strong  medium + top-level rename + XOR'd string array +
             control-flow flattening + split number literals

   Every transform is scope-aware and the result is re-parsed before it is
   returned. `verify: true` additionally runs the original and the obfuscated
   code in a sandboxed vm with a timeout and compares console output; it is
   skipped (reported as unverified) when the script needs host globals.
   ========================================================================== */
'use strict';

const vm = require('vm');
const { parseJs, generateJs, isNode } = require('./js-core');
const { analyzeScopes, eachChild } = require('./js-scope');

const PROFILES = {
  light: { renameLocals: true, renameTopLevel: false, strings: true, xor: false, booleans: false, numbers: 'hex', opaque: false, flatten: false, minStringLength: 2 },
  medium: { renameLocals: true, renameTopLevel: false, strings: true, xor: false, booleans: true, numbers: 'hex', opaque: true, flatten: false, minStringLength: 1 },
  strong: { renameLocals: true, renameTopLevel: true, strings: true, xor: true, booleans: true, numbers: 'split', opaque: true, flatten: true, minStringLength: 1 },
};

function hashSeed(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function makeRng(seed) {
  let s = seed >>> 0 || 0x9e3779b9;
  return () => {
    s ^= s << 13; s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5; s >>>= 0;
    return s >>> 0;
  };
}

function walkAst(node, fn, parent, key) {
  if (!node || typeof node.type !== 'string') return;
  const res = fn(node, parent, key);
  if (res === false) return;
  eachChild(node, (child, k) => walkAst(child, fn, node, k));
}

function isDirective(stmt) {
  return stmt && stmt.type === 'ExpressionStatement' && stmt.directive != null;
}

/* --------------------------------------------------------- rename helpers */

function patternsContain(pattern, idNode) {
  if (!pattern) return false;
  if (pattern === idNode) return true;
  if (pattern.type === 'AssignmentPattern') return patternsContain(pattern.left, idNode) || patternsContain(pattern.right, idNode);
  if (pattern.type === 'RestElement') return patternsContain(pattern.argument, idNode);
  if (pattern.type === 'ArrayPattern') return pattern.elements.some(e => patternsContain(e, idNode));
  if (pattern.type === 'ObjectPattern') return pattern.properties.some(p => patternsContain(p.type === 'RestElement' ? p.argument : p.value, idNode));
  return false;
}

function clearShorthandFor(ast) {
  walkAst(ast, (node) => {
    if (node.type === 'Property' && node.shorthand) {
      const v = node.value.type === 'AssignmentPattern' ? node.value.left : node.value;
      const vname = v && v.type === 'Identifier' ? v.name : null;
      const kname = node.key.type === 'Identifier' ? node.key.name : null;
      if (vname !== kname) node.shorthand = false;
    }
  });
}

function renameIdentifiers(ast, opts, seed) {
  const scopes = analyzeScopes(ast);
  const used = new Set(scopes.allNames);
  const rng = makeRng(seed ^ 0x51ed270b);
  let counter = 0x100 + (rng() % 0x800);
  const fresh = (role) => {
    for (;;) {
      const n = `_0x${role}${(counter++).toString(16).padStart(2, '0')}`;
      if (!used.has(n)) { used.add(n); return n; }
    }
  };
  const renames = [];
  for (const b of scopes.bindings) {
    if (b.exported) continue;
    if (b.kind === 'import') continue;
    if (scopes.isScopeUnsafe(b.scope)) continue;
    const isTop = b.scope === scopes.root;
    if (isTop && !opts.renameTopLevel) continue;
    if (!isTop && !opts.renameLocals) continue;
    if (b.name === 'arguments') continue;
    const role = b.kind === 'param' ? 'p' : b.kind === 'function' ? 'f' : b.kind === 'class' ? 'c' : 'v';
    const next = fresh(role);
    b.declNode.name = next;
    for (const r of b.refs) r.node.name = next;
    renames.push({ from: b.name, to: next, kind: b.kind });
  }
  clearShorthandFor(ast);
  return renames;
}

/* --------------------------------------------------------- string encoding */

function topLevelInsertIndex(body) {
  let i = 0;
  while (i < body.length && isDirective(body[i])) i++;
  return i;
}

function encodeStringArray(ast, opts, rng, stats) {
  const strings = [];
  const index = new Map();
  const decName = `_0xdec`;
  const arrName = `_0xarr`;
  let decNameFinal = decName, arrNameFinal = arrName;
  // Ensure helper names do not collide with existing top-level names.
  const existing = new Set();
  walkAst(ast, (n) => {
    if (n.type === 'Identifier') existing.add(n.name);
  });
  let suffix = 0;
  while (existing.has(decNameFinal)) decNameFinal = `${decName}${(++suffix).toString(16)}`;
  suffix = 0;
  while (existing.has(arrNameFinal)) arrNameFinal = `${arrName}${(++suffix).toString(16)}`;

  const qualifying = (node, parent, key) => {
    if (node.type !== 'Literal' || typeof node.value !== 'string') return false;
    if (node.value.length < opts.minStringLength) return false;
    if (!parent) return true;
    if (parent.type === 'ExpressionStatement' && parent.directive != null && key === 'expression') return false;
    if (parent.type === 'Property' && key === 'key' && !parent.computed) return false;
    if ((parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') && key === 'key' && !parent.computed) return false;
    if (parent.type === 'MemberExpression' && key === 'property' && !parent.computed) return false;
    if (parent.type === 'ImportDeclaration' || parent.type === 'ExportNamedDeclaration' || parent.type === 'ExportAllDeclaration') return false;
    if (parent.type === 'ImportSpecifier' || parent.type === 'ExportSpecifier') return false;
    if (parent.type === 'LabeledStatement' && key === 'label') return false;
    return true;
  };

  // The replacement pass below walks the whole tree; nested nodes are reached
  // through eachChild in visit().
  const visit = (node, parent, key) => {
    if (!node || typeof node.type !== 'string') return node;
    if (node.type === 'Literal' && qualifying(node, parent, key)) {
      let idx = index.get(node.value);
      if (idx === undefined) { idx = strings.length; index.set(node.value, idx); strings.push(node.value); }
      return {
        type: 'CallExpression', optional: false,
        callee: { type: 'Identifier', name: decNameFinal },
        arguments: [{ type: 'Literal', value: idx }],
      };
    }
    eachChild(node, (c, k, arr, i) => {
      const next = visit(c, node, k);
      if (next !== c) {
        if (Array.isArray(arr)) arr[i] = next; else node[k] = next;
      }
    });
    return node;
  };
  ast.body = ast.body.map(s => visit(s, ast, 'body'));

  if (!strings.length) { stats.stringsEncoded = 0; return; }

  // Verify no eligible literal was missed by the same predicate.
  let remaining = 0;
  walkAst(ast, (node, parent, key) => {
    if (node.type === 'Literal' && qualifying(node, parent, key)) remaining++;
  });

  const len = strings.length;
  const rot = len > 1 ? 1 + (rng() % (len - 1)) : 0;
  const xorKey = opts.xor ? 1 + (rng() % 254) : 0;

  const encodeOne = (s) => {
    const bytes = Buffer.from(s, 'utf8');
    if (!xorKey) return bytes.toString('base64');
    const x = Buffer.alloc(bytes.length);
    for (let i = 0; i < bytes.length; i++) x[i] = bytes[i] ^ xorKey;
    return x.toString('base64');
  };

  // Runtime array = rotateBy(arr0, rot): runtime[(p - rot + len) % len] = arr0[p]
  // Decoder call index = runtime index.
  const encoded = strings.map(encodeOne);
  // Reassign call indices to rotated positions.
  const rotatedIndex = new Map();
  for (let p = 0; p < len; p++) rotatedIndex.set(p, (p - rot + len) % len);
  walkAst(ast, (node, parent, key) => {
    if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === decNameFinal
      && node.arguments.length === 1 && node.arguments[0].type === 'Literal' && typeof node.arguments[0].value === 'number') {
      const p = node.arguments[0].value;
      if (rotatedIndex.has(p)) node.arguments[0].value = rotatedIndex.get(p);
    }
  });

  const parseSnippet = (src) => parseJs(src, { sourceType: 'script' }).body;
  const arrDecl = parseSnippet(`var ${arrNameFinal} = ${JSON.stringify(encoded)};`)[0];

  const stmts = [];
  stmts.push(arrDecl);
  if (rot > 0) {
    // Rotation IIFE: pushes/shifts the array rot times.
    const rotStmt = parseSnippet(`(function(a, n) { var k = n; while (k-- > 0) { a.push(a.shift()); } })(${arrNameFinal}, ${rot});`)[0];
    stmts.push(rotStmt);
  }
  const decoderSrc = xorKey
    ? `function ${decNameFinal}(i) {
         var s = atob(${arrNameFinal}[i]);
         var o = "";
         for (var j = 0; j < s.length; j++) { o += String.fromCharCode(s.charCodeAt(j) ^ ${xorKey}); }
         return decodeURIComponent(escape(o));
       }`
    : `function ${decNameFinal}(i) {
         return decodeURIComponent(escape(atob(${arrNameFinal}[i])));
       }`;
  stmts.push(...parseSnippet(decoderSrc));

  const at = topLevelInsertIndex(ast.body);
  ast.body.splice(at, 0, ...stmts);
  stats.stringsEncoded = strings.length;
  stats.stringArrayLength = len;
  stats.stringRotation = rot;
  stats.stringXorKey = xorKey || null;
  stats.stringsMissed = remaining;
}

/* --------------------------------------------------- boolean / number enc */

function eligibleValuePosition(parent, key) {
  if (!parent) return true;
  if (parent.type === 'Property' && key === 'key' && !parent.computed) return false;
  if ((parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') && key === 'key' && !parent.computed) return false;
  if (parent.type === 'ExpressionStatement' && parent.directive != null && key === 'expression') return false;
  if (parent.type === 'ImportDeclaration' || parent.type === 'ExportNamedDeclaration' || parent.type === 'ExportAllDeclaration') return false;
  if ((parent.type === 'ImportSpecifier' || parent.type === 'ExportSpecifier') && key !== 'local') return false;
  return true;
}

function encodeLiterals(ast, opts, rng, stats) {
  let bools = 0, nums = 0;
  const visit = (node, parent, key) => {
    if (!node || typeof node.type !== 'string') return node;
    eachChild(node, (c, k, arr, i) => {
      const next = visit(c, node, k);
      if (next !== c) { if (Array.isArray(arr)) arr[i] = next; else node[k] = next; }
    });
    if (node.type === 'Literal' && typeof node.value === 'boolean' && opts.booleans && eligibleValuePosition(parent, key)) {
      bools++;
      return node.value
        ? { type: 'UnaryExpression', operator: '!', prefix: true, argument: { type: 'UnaryExpression', operator: '!', prefix: true, argument: { type: 'ArrayExpression', elements: [] } } }
        : { type: 'UnaryExpression', operator: '!', prefix: true, argument: { type: 'ArrayExpression', elements: [] } };
    }
    if (node.type === 'Literal' && typeof node.value === 'number' && Number.isInteger(node.value) && eligibleValuePosition(parent, key)
      && !(parent && parent.type === 'UnaryExpression' && parent.operator === '-' && key === 'argument' && node.value < 0)) {
      const n = node.value;
      if (n < 0 || n > 0x7fffffff) return node;
      if (opts.numbers === 'hex' && n > 9) {
        nums++;
        return { type: 'Literal', value: n, raw: '0x' + n.toString(16) };
      }
      if (opts.numbers === 'split' && n > 3) {
        nums++;
        const mask = 1 + (rng() % 0xffff);
        const a = (n ^ mask) >>> 0;
        const b = mask;
        // (a ^ b) === n for 32-bit ints
        return {
          type: 'BinaryExpression', operator: '^',
          left: { type: 'Literal', value: a, raw: '0x' + a.toString(16) },
          right: { type: 'Literal', value: b, raw: '0x' + b.toString(16) },
        };
      }
    }
    return node;
  };
  ast.body = ast.body.map(s => visit(s, ast, 'body'));
  stats.booleansEncoded = bools;
  stats.numbersEncoded = nums;
}

/* ---------------------------------------------------------- opaque dead code */

function addOpaqueDeadCode(ast, rng, stats) {
  let injected = 0;
  const makeDeadBranch = () => {
    const k = 0x10 + (rng() % 0x7000);
    const other = k ^ 0x5a5a;
    const tag = `_0xdead${(rng() % 0xffff).toString(16)}`;
    return parseJs(`if ((${k} ^ ${other}) === 0) { var ${tag} = ${JSON.stringify('never')}; }`, { sourceType: 'script' }).body[0];
  };
  const injectIntoBody = (block) => {
    const list = block.body;
    if (list.length < 2) return;
    const pos = 1 + (rng() % (list.length - 1));
    list.splice(pos, 0, makeDeadBranch());
    injected++;
  };
  walkAst(ast, (node) => {
    if ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression')
      && node.body && node.body.type === 'BlockStatement' && node.body.body.length >= 2) {
      injectIntoBody(node.body);
    }
  });
  if (ast.body.length >= 2) {
    const at = topLevelInsertIndex(ast.body);
    if (at < ast.body.length) { ast.body.splice(at, 0, makeDeadBranch()); injected++; }
  }
  stats.opaqueBranches = injected;
}

/* -------------------------------------------------- control-flow flatten */

function canFlattenBody(bodyStmts) {
  if (bodyStmts.length < 4) return false;
  for (const s of bodyStmts) {
    if (s.type === 'FunctionDeclaration' || s.type === 'ClassDeclaration') return false;
    if (s.type === 'VariableDeclaration' && s.kind !== 'var') return false;
    if (isDirective(s)) return false;
  }
  const last = bodyStmts[bodyStmts.length - 1];
  return true;
}

function flattenFunctions(ast, rng, stats) {
  let flattened = 0;
  const usedNames = new Set();
  walkAst(ast, (n) => { if (n.type === 'Identifier') usedNames.add(n.name); });
  let stateCounter = 0;
  const stateName = () => {
    for (;;) {
      const n = `_0xs${(++stateCounter).toString(16)}`;
      if (!usedNames.has(n)) { usedNames.add(n); return n; }
    }
  };
  const transform = (node) => {
    if (!node || typeof node.type !== 'string') return;
    eachChild(node, (c, k, arr, i) => {
      if (c && (c.type === 'FunctionDeclaration' || c.type === 'FunctionExpression' || c.type === 'ArrowFunctionExpression')) transform(c);
    });
    if ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression')
      && node.body && node.body.type === 'BlockStatement') {
      const stmts = node.body.body;
      if (!canFlattenBody(stmts)) return;
      const st = stateName();
      const cases = [];
      for (let i = 0; i < stmts.length; i++) {
        const isLast = i === stmts.length - 1;
        const consequent = [stmts[i]];
        if (!isLast) {
          consequent.push(parseJs(`${st} = ${i + 2};`, { sourceType: 'script' }).body[0]);
          consequent.push({ type: 'BreakStatement', label: null });
        } else {
          const isTerm = stmts[i].type === 'ReturnStatement' || stmts[i].type === 'ThrowStatement';
          if (!isTerm) consequent.push({ type: 'ReturnStatement', argument: null });
        }
        cases.push({ type: 'SwitchCase', test: { type: 'Literal', value: i + 1, raw: '0x' + (i + 1).toString(16) }, consequent });
      }
      const init = parseJs(`var ${st} = 1;`, { sourceType: 'script' }).body[0];
      const loop = {
        type: 'WhileStatement',
        test: { type: 'Literal', value: true },
        body: {
          type: 'BlockStatement',
          body: [{ type: 'SwitchStatement', discriminant: { type: 'Identifier', name: st }, cases }],
        },
      };
      node.body.body = [init, loop];
      flattened++;
    }
  };
  transform(ast);
  stats.flattenedFunctions = flattened;
}

/* --------------------------------------------------------------- verify */

function runSandboxed(code) {
  const logs = [];
  const sandbox = {
    console: { log: (...a) => logs.push(a.map(String).join(' ')), error: (...a) => logs.push('ERR:' + a.map(String).join(' ')), warn: (...a) => logs.push('WARN:' + a.map(String).join(' ')) },
    atob: s => Buffer.from(String(s), 'base64').toString('latin1'),
    btoa: s => Buffer.from(String(s), 'latin1').toString('base64'),
  };
  sandbox.globalThis = sandbox;
  try {
    const script = new vm.Script(code, { filename: 'semenu-verify.js' });
    script.runInNewContext(sandbox, { timeout: 800 });
    return { ran: true, logs, error: null };
  } catch (e) {
    return { ran: false, logs, error: e && e.message ? e.message : String(e) };
  }
}

function verifyEquivalent(original, obfuscated) {
  const a = runSandboxed(original);
  const b = runSandboxed(obfuscated);
  if (!a.ran && !b.ran) {
    return { verified: false, reason: 'script does not run standalone in sandbox', originalError: a.error, obfuscatedError: b.error };
  }
  if (!a.ran || !b.ran) {
    return { verified: false, reason: 'one side failed to run', originalError: a.error, obfuscatedError: b.error };
  }
  const same = JSON.stringify(a.logs) === JSON.stringify(b.logs);
  return { verified: same, reason: same ? 'console output identical' : 'console output differs', originalLogs: a.logs, obfuscatedLogs: b.logs };
}

/* ----------------------------------------------------------------- driver */

function obfuscateJs(source, opts) {
  const o = opts || {};
  const profileName = PROFILES[o.profile] ? o.profile : 'medium';
  const cfg = { ...PROFILES[profileName], ...(o.options || {}) };
  const seed = hashSeed(source) ^ (o.seed >>> 0 || 0);
  const rng = makeRng(seed);
  const stats = {
    profile: profileName,
    inputBytes: Buffer.byteLength(source, 'utf8'),
    outputBytes: 0,
    renames: [],
    stringsEncoded: 0, stringArrayLength: 0, stringRotation: 0, stringXorKey: null,
    booleansEncoded: 0, numbersEncoded: 0, opaqueBranches: 0, flattenedFunctions: 0,
  };
  let ast;
  try {
    ast = parseJs(source);
  } catch (e) {
    return { ok: false, error: 'JavaScript parse failed: ' + e.message, stats };
  }
  const isModule = ast.sourceType === 'module';
  const hasImportExport = ast.body.some(s => /^(Import|Export)/.test(s.type));
  if (hasImportExport) cfg.renameTopLevel = false; // exported names must stay stable

  try {
    if (cfg.strings) encodeStringArray(ast, cfg, rng, stats);
    if (cfg.booleans || cfg.numbers) encodeLiterals(ast, cfg, rng, stats);
    if (cfg.opaque) addOpaqueDeadCode(ast, rng, stats);
    if (cfg.flatten) flattenFunctions(ast, rng, stats);
    const renames = renameIdentifiers(ast, cfg, seed);
    stats.renames = renames;
    stats.renamed = renames.length;
  } catch (e) {
    return { ok: false, error: 'obfuscation pass failed: ' + e.message, stats };
  }

  let code;
  try {
    code = generateJs(ast);
  } catch (e) {
    return { ok: false, error: 'JavaScript print failed: ' + e.message, stats };
  }
  try {
    parseJs(code);
  } catch (e) {
    return { ok: false, error: 'obfuscated output does not re-parse: ' + e.message, stats };
  }
  stats.outputBytes = Buffer.byteLength(code, 'utf8');
  let verification = null;
  if (o.verify) verification = verifyEquivalent(source, code);
  return { ok: true, code, stats, verification, profile: profileName, isModule };
}

module.exports = { obfuscateJs, PROFILES, verifyEquivalent, runSandboxed, _internals: { renameIdentifiers, encodeStringArray, encodeLiterals, addOpaqueDeadCode, flattenFunctions } };
