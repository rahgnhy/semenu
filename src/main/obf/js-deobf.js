/* ============================================================================
   obf/js-deobf.js - JavaScript deobfuscation pipeline.

   Written against the shapes javascript-obfuscator / obfuscator.io produce, and
   general enough for hand-rolled layers:
     1. unwrap top-level IIFEs (zero-arg function wrappers, .call(this))
     2. evaluate pure expressions and decoder calls inside a bounded AST
        interpreter (no host code is run; see js-core.js)
     3. un-flatten linear while/switch state machines
     4. drop dead branches, unreachable statements, debugger, empty blocks
     5. remove decoder helpers that became unused
     6. rename leftover _0x identifiers to role-based names
   Every pass reports what it changed. The output is re-parsed to prove it is
   still valid JavaScript.
   ========================================================================== */
'use strict';

const { parseJs, generateJs, Interp, literalNode, JsAbort } = require('./js-core');
const { analyzeScopes } = require('./js-scope');

const SKIP_KEYS = new Set(['type', 'start', 'end', 'loc', 'range']);
const OBF_NAME = /^_0x[a-z]?[0-9a-f]{2,}(?:_[0-9a-f]+)?$/i;

function eachChildNode(node, fn) {
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        const c = v[i];
        if (c && typeof c === 'object' && typeof c.type === 'string') fn(c, key, v, i);
      }
    } else if (v && typeof v === 'object' && typeof v.type === 'string') {
      fn(v, key, node, key);
    }
  }
}

function isPrimitive(v) {
  return typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || v === null;
}

/* ----------------------------------------------------------- pass 1: IIFE */

function containsLexicalOrReturn(fnNode) {
  // Top-level return with a value changes control flow if unwrapped.
  for (const s of fnNode.body.body) {
    if (s.type === 'ReturnStatement' && s.argument) return 'return';
  }
  return null;
}

function usesThisOrArguments(fnNode) {
  let found = false;
  const visit = (n) => {
    if (found || !n || typeof n !== 'object' || typeof n.type !== 'string') return;
    if (n.type === 'ThisExpression' || (n.type === 'Identifier' && n.name === 'arguments')) { found = true; return; }
    if (n !== fnNode && /Function(Declaration|Expression)$/.test(n.type)) return; // nested functions have their own this/arguments
    eachChildNode(n, c => visit(c));
  };
  visit(fnNode.body);
  return found;
}

function unwrapIifes(ast, stats) {
  let total = 0;
  for (let round = 0; round < 8; round++) {
    let changed = false;
    const body = ast.body;
    for (let i = 0; i < body.length; i++) {
      const stmt = body[i];
      if (stmt.type !== 'ExpressionStatement') continue;
      let expr = stmt.expression;
      let fn = null;
      let zeroArg = false;
      // !function(){}() / void function(){}() / (function(){}())
      let call = expr;
      if (call.type === 'UnaryExpression' && (call.operator === '!' || call.operator === 'void') && call.argument.type === 'CallExpression') call = call.argument;
      if (call.type !== 'CallExpression') continue;
      let callee = call.callee;
      if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier' && (callee.property.name === 'call' || callee.property.name === 'apply') && callee.object.type === 'FunctionExpression') {
        // (function(){}).call(this) / .apply(this, [])
        const onlyThis = callee.property.name === 'call'
          ? call.arguments.every(a => a.type === 'ThisExpression')
          : call.arguments.length === 2 && call.arguments[0].type === 'ThisExpression' && call.arguments[1].type === 'ArrayExpression' && call.arguments[1].elements.length === 0;
        if (onlyThis && callee.object.params.length === 0) { fn = callee.object; zeroArg = true; }
      } else if (callee.type === 'FunctionExpression' && callee.params.length === 0 && call.arguments.length === 0) {
        fn = callee; zeroArg = true;
      }
      if (!fn || !zeroArg || fn.body.type !== 'BlockStatement') continue;
      if (containsLexicalOrReturn(fn) || usesThisOrArguments(fn)) continue;
      const inner = fn.body.body.slice();
      // Preserve a "use strict" directive by keeping the wrapper, not unwrapping.
      if (inner.length && inner[0].type === 'ExpressionStatement' && inner[0].expression.type === 'Literal' && inner[0].expression.value === 'use strict' && fn.body.directives && fn.body.directives.some(d => d.value && d.value.value === 'use strict')) continue;
      body.splice(i, 1, ...inner);
      total++;
      changed = true;
      break;
    }
    if (!changed) break;
  }
  stats.unwrappedIifes = total;
  return ast;
}

/* ---------------------------------------------------- pass 2: fold / eval */

function isAssignmentTarget(node, parent, key) {
  if (!parent) return false;
  if (parent.type === 'AssignmentExpression' && key === 'left') return true;
  if (parent.type === 'UpdateExpression' && key === 'argument') return true;
  if ((parent.type === 'ForInStatement' || parent.type === 'ForOfStatement') && key === 'left') return true;
  if (parent.type === 'UnaryExpression' && parent.operator === 'delete') return true;
  return false;
}

const FOLDABLE = new Set([
  'CallExpression', 'BinaryExpression', 'UnaryExpression', 'LogicalExpression',
  'ConditionalExpression', 'TemplateLiteral', 'MemberExpression', 'ChainExpression', 'SequenceExpression',
]);

function foldPass(ast, interp, stats) {
  let changed = 0;
  const counts = { strings: 0, numbers: 0, booleans: 0, other: 0 };
  const transform = (node, parent, key) => {
    if (!node || typeof node.type !== 'string') return node;
    eachChildNode(node, (c, k, arr, idx) => {
      const next = transform(c, node, k);
      if (Array.isArray(arr)) arr[idx] = next; else node[k] = next;
    });
    if (!FOLDABLE.has(node.type)) return node;
    if (isAssignmentTarget(node, parent, key)) return node;
    if (parent && parent.type === 'CallExpression' && key === 'callee') return node;
    if (parent && parent.type === 'TaggedTemplateExpression') return node;
    if (node.type === 'MemberExpression' && parent && parent.type === 'CallExpression' && key === 'callee') return node;
    if (node.type === 'SequenceExpression' && parent && /Statement$/.test(parent.type)) return node; // leave statement sequences
    if (node.type === 'UnaryExpression' && node.operator === 'typeof' && node.argument.type === 'Identifier' && !(node.argument.name in interp.global)) return node;

    interp.steps = 0;
    let value;
    try {
      value = interp.evalExpr(node, interp.global);
    } catch (e) {
      return node;
    }
    if (!isPrimitive(value)) return node;
    // Do not turn a computed call into a literal if it is already a literal.
    if (node.type === 'UnaryExpression' && node.operator === 'void') return node;
    changed++;
    if (typeof value === 'string') counts.strings++;
    else if (typeof value === 'number') counts.numbers++;
    else if (typeof value === 'boolean') counts.booleans++;
    else counts.other++;
    return literalNode(value);
  };
  ast.body.forEach((s, i) => { ast.body[i] = transform(s, ast, 'body'); });
  stats.folded = (stats.folded || 0) + changed;
  stats.foldKinds = stats.foldKinds || counts;
  for (const k of Object.keys(counts)) stats.foldKinds[k] = (stats.foldKinds[k] || 0) + counts[k];
  return changed;
}

/* --------------------------------------------- pass 3: control-flow flatten */

function litValue(node) {
  return node && node.type === 'Literal' && !node.regex && !node.bigint ? node.value : undefined;
}

function isTruthyLiteral(node) {
  if (!node) return false;
  if (node.type === 'Literal') return !!node.value;
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    const v = isTruthyLiteral(node.argument);
    if (node.argument.type === 'Literal' || node.argument.type === 'ArrayExpression') return !v;
  }
  if (node.type === 'ArrayExpression') return true; // !![] is true
  return false;
}

function patternHasIdentifier(pattern, name) {
  let found = false;
  const visit = (p) => {
    if (!p || found || typeof p !== 'object') return;
    if (p.type === 'Identifier') { if (p.name === name) found = true; return; }
    if (p.type === 'AssignmentPattern') { visit(p.left); return; }
    if (p.type === 'RestElement') { visit(p.argument); return; }
    if (p.type === 'ArrayPattern') { p.elements.forEach(visit); return; }
    if (p.type === 'ObjectPattern') { p.properties.forEach(pr => visit(pr.type === 'RestElement' ? pr.argument : pr.value)); return; }
  };
  visit(pattern);
  return found;
}

function declDeclares(stateName, stmt) {
  if (stmt.type !== 'VariableDeclaration') return false;
  return stmt.declarations.some(d => patternHasIdentifier(d.id, stateName));
}

function findInitValue(stmts, index, stateName) {
  for (let j = index - 1; j >= 0; j--) {
    const s = stmts[j];
    if (s.type === 'VariableDeclaration') {
      for (const d of s.declarations) {
        if (d.id.type === 'Identifier' && d.id.name === stateName) {
          return d.init && d.init.type === 'Literal' ? { index: j, value: d.init.value, declarator: d, stmt: s } : { index: j, value: undefined, declarator: d, stmt: s };
        }
      }
    }
    if (s.type === 'ExpressionStatement' && s.expression.type === 'AssignmentExpression' && s.expression.left.type === 'Identifier' && s.expression.left.name === stateName) {
      return { index: j, value: litValue(s.expression.right), declarator: null, stmt: s };
    }
  }
  return null;
}

function tryDeflatten(stmts, stats) {
  for (let i = 0; i < stmts.length; i++) {
    const loop = stmts[i];
    if (loop.type !== 'WhileStatement' || !isTruthyLiteral(loop.test)) continue;
    if (loop.body.type !== 'BlockStatement' || loop.body.body.length !== 1) continue;
    const sw = loop.body.body[0];
    if (sw.type !== 'SwitchStatement' || sw.discriminant.type !== 'Identifier') continue;
    const stateName = sw.discriminant.name;
    const init = findInitValue(stmts, i, stateName);
    if (!init || init.value === undefined) continue;

    const cases = new Map();
    let valid = true;
    for (const c of sw.cases) {
      if (!c.test || c.test.type !== 'Literal') { valid = false; break; }
      const key = String(c.test.value);
      if (cases.has(key)) { valid = false; break; }
      const body = c.consequent.slice();
      const last = body[body.length - 1];
      let nextState = null;
      // Strip trailing `state = literal;` (with optional break after it).
      let end = body.length;
      if (end > 0 && body[end - 1].type === 'BreakStatement') end--;
      const tail = end > 0 ? body[end - 1] : null;
      if (tail && tail.type === 'ExpressionStatement' && tail.expression.type === 'AssignmentExpression'
          && tail.expression.operator === '=' && tail.expression.left.type === 'Identifier' && tail.expression.left.name === stateName
          && tail.expression.right.type === 'Literal') {
        nextState = String(tail.expression.right.value);
        end--;
      } else if (last && (last.type === 'BreakStatement') && !nextState) {
        // bare break with no state change: ends the machine
        end = body.length - 1;
      }
      const kept = body.slice(0, end);
      const exits = kept.length && /ReturnStatement|ThrowStatement/.test(kept[kept.length - 1].type);
      if (!nextState && !exits && !(last && last.type === 'BreakStatement')) { valid = false; break; }
      cases.set(key, { kept, nextState, exits });
    }
    if (!valid || cases.size === 0) continue;

    // Walk the chain from the initial state. Every case must be visited once.
    const order = [];
    const seen = new Set();
    let cur = String(init.value);
    let ok = true;
    for (;;) {
      if (seen.has(cur)) { ok = false; break; }
      const c = cases.get(cur);
      if (!c) { ok = false; break; }
      seen.add(cur);
      order.push(c);
      if (c.exits) break;
      if (c.nextState == null) break;
      cur = c.nextState;
    }
    if (!ok || seen.size !== cases.size) continue;

    const flat = [];
    for (const c of order) flat.push(...c.kept);

    // Remove the state initializer from its declaration (or the whole stmt).
    let removedInit = false;
    if (init.stmt.type === 'VariableDeclaration') {
      const remaining = init.stmt.declarations.filter(d => !(d.id.type === 'Identifier' && d.id.name === stateName && d.init && d.init.type === 'Literal'));
      if (remaining.length === 0) {
        const idx = stmts.indexOf(init.stmt);
        if (idx >= 0) stmts.splice(idx, 1);
        // the loop may have shifted left
        const li = stmts.indexOf(loop);
        if (li >= 0) stmts.splice(li, 1, ...flat);
      } else {
        init.stmt.declarations = remaining;
        stmts.splice(i, 1, ...flat);
      }
      removedInit = true;
    } else {
      const idx = stmts.indexOf(init.stmt);
      if (idx >= 0) stmts.splice(idx, 1);
      const li = stmts.indexOf(loop);
      if (li >= 0) stmts.splice(li, 1, ...flat);
      removedInit = true;
    }
    if (!removedInit) continue;
    stats.flattenedBlocks = (stats.flattenedBlocks || 0) + 1;
    return true;
  }
  return false;
}

/* ------------------------------------------------ pass 4: dead code cleanup */

function blockHasLexical(block) {
  return block.body.some(s => (s.type === 'VariableDeclaration' && s.kind !== 'var') || s.type === 'ClassDeclaration' || s.type === 'FunctionDeclaration');
}

function statementTerminates(s) {
  return s.type === 'ReturnStatement' || s.type === 'ThrowStatement' || s.type === 'BreakStatement' || s.type === 'ContinueStatement';
}

function simplifyStmts(list, stats) {
  const out = [];
  for (let stmt of list) {
    if (!stmt) continue;
    stmt = simplifyNode(stmt, stats);
    if (!stmt) continue;
    if (stmt.type === 'EmptyStatement' || stmt.type === 'DebuggerStatement') { stats.deadRemoved++; continue; }
    if (stmt.type === 'BlockStatement' && !blockHasLexical(stmt)) {
      const inner = simplifyStmts(stmt.body, stats);
      out.push(...inner);
      continue;
    }
    out.push(stmt);
  }
  // Drop unreachable statements after a terminator (keep hoisted functions).
  const finalList = [];
  let dead = false;
  for (const s of out) {
    if (dead && s.type !== 'FunctionDeclaration') { stats.deadRemoved++; continue; }
    finalList.push(s);
    if (statementTerminates(s) && s.type !== 'BreakStatement' && s.type !== 'ContinueStatement') dead = true;
  }
  return finalList;
}

function simplifyNode(node, stats) {
  if (!node || typeof node.type !== 'string') return node;
  if (node.type === 'BlockStatement') {
    node.body = simplifyStmts(node.body, stats);
    return node;
  }
  if (node.type === 'IfStatement') {
    node.test = simplifyNode(node.test, stats);
    node.consequent = simplifyNode(node.consequent, stats);
    if (node.alternate) node.alternate = simplifyNode(node.alternate, stats);
    if (node.test.type === 'Literal') {
      stats.deadRemoved++;
      const truthy = !!node.test.value;
      const branch = truthy ? node.consequent : node.alternate;
      if (!branch) return { type: 'EmptyStatement' };
      if (branch.type === 'BlockStatement' && blockHasLexical(branch)) return branch;
      if (branch.type === 'BlockStatement') return { type: 'BlockStatement', body: simplifyStmts(branch.body, stats) };
      return branch;
    }
    if (!node.alternate) node.alternate = null;
    if (node.consequent.type === 'EmptyStatement' && !node.alternate) {
      // `if (cond) {}` with no else: keep condition evaluation (it was pure only if test pure). Keep.
      return node;
    }
    return node;
  }
  if (node.type === 'WhileStatement' || node.type === 'DoWhileStatement') {
    node.test = simplifyNode(node.test, stats);
    node.body = simplifyNode(node.body, stats);
    if (node.type === 'WhileStatement' && node.test.type === 'Literal' && !node.test.value) { stats.deadRemoved++; return { type: 'EmptyStatement' }; }
    return node;
  }
  if (node.type === 'ForStatement') {
    if (node.init) node.init = simplifyNode(node.init, stats);
    if (node.test) node.test = simplifyNode(node.test, stats);
    if (node.update) node.update = simplifyNode(node.update, stats);
    node.body = simplifyNode(node.body, stats);
    if (node.test && node.test.type === 'Literal' && !node.test.value) { stats.deadRemoved++; return { type: 'EmptyStatement' }; }
    return node;
  }
  if (node.type === 'ForInStatement' || node.type === 'ForOfStatement') {
    node.left = simplifyNode(node.left, stats);
    node.right = simplifyNode(node.right, stats);
    node.body = simplifyNode(node.body, stats);
    return node;
  }
  if (node.type === 'SwitchStatement') {
    node.discriminant = simplifyNode(node.discriminant, stats);
    for (const c of node.cases) {
      if (c.test) c.test = simplifyNode(c.test, stats);
      c.consequent = simplifyStmts(c.consequent, stats);
    }
    return node;
  }
  if (node.type === 'TryStatement') {
    node.block = simplifyNode(node.block, stats);
    if (node.handler) node.handler.body = simplifyNode(node.handler.body, stats);
    if (node.finalizer) node.finalizer = simplifyNode(node.finalizer, stats);
    return node;
  }
  if (node.type === 'LabeledStatement') {
    node.body = simplifyNode(node.body, stats);
    return node;
  }
  if (/_?Function(Declaration|Expression)$/.test(node.type) && node.body && node.body.type === 'BlockStatement') {
    node.body.body = simplifyStmts(node.body.body, stats);
    return node;
  }
  if (node.type === 'ArrowFunctionExpression' && node.body.type === 'BlockStatement') {
    node.body.body = simplifyStmts(node.body.body, stats);
    return node;
  }
  // Generic: descend into any nested functions/expressions carrying statements.
  eachChildNode(node, (c, k, arr, i) => {
    const next = simplifyDeep(c, stats);
    if (next !== c) {
      if (Array.isArray(arr)) arr[i] = next; else node[k] = next;
    }
  });
  return node;
}

function simplifyDeep(node, stats) {
  if (!node || typeof node.type !== 'string') return node;
  if (/Statement$|Declaration$|BlockStatement|Program|CatchClause|SwitchCase/.test(node.type) && node.type !== 'VariableDeclarator') {
    return simplifyNode(node, stats);
  }
  eachChildNode(node, (c, k, arr, i) => {
    const next = simplifyDeep(c, stats);
    if (next !== c) {
      if (Array.isArray(arr)) arr[i] = next; else node[k] = next;
    }
  });
  return node;
}

/* -------------------------------------- pass 5: remove unused decoder decls */

function patternsContain(pattern, idNode) {
  if (!pattern) return false;
  if (pattern === idNode) return true;
  if (pattern.type === 'AssignmentPattern') return patternsContain(pattern.left, idNode) || patternsContain(pattern.right, idNode);
  if (pattern.type === 'RestElement') return patternsContain(pattern.argument, idNode);
  if (pattern.type === 'ArrayPattern') return pattern.elements.some(e => patternsContain(e, idNode));
  if (pattern.type === 'ObjectPattern') return pattern.properties.some(p => patternsContain(p.type === 'RestElement' ? p.argument : p.value, idNode));
  return false;
}

function initPure(node) {
  if (!node) return true;
  if (node.type === 'Literal' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') return true;
  if (node.type === 'ArrayExpression') return node.elements.every(e => !e || e.type === 'Literal' || e.type === 'UnaryExpression' || e.type === 'ArrayExpression' || e.type === 'ObjectExpression');
  if (node.type === 'UnaryExpression') return node.argument.type === 'Literal';
  return false;
}

const PURE_GLOBAL_NAMES = new Set([
  'undefined', 'NaN', 'Infinity', 'atob', 'btoa', 'decodeURIComponent', 'encodeURIComponent',
  'encodeURI', 'decodeURI', 'escape', 'unescape', 'parseInt', 'parseFloat', 'isNaN', 'isFinite',
  'String', 'Number', 'Boolean', 'Array', 'Object', 'Math', 'JSON',
]);

function collectStatementRefs(stmt, scopes) {
  const rootRefs = new Map();
  const freeNames = new Set();
  const visit = (node, parent, key) => {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'Identifier') {
      if (parent) {
        if (parent.type === 'MemberExpression' && key === 'property' && !parent.computed) return;
        if (parent.type === 'Property' && key === 'key' && !parent.computed) return;
        if ((parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') && key === 'key' && !parent.computed) return;
        if (parent.type === 'LabeledStatement' && key === 'label') return;
        if ((parent.type === 'BreakStatement' || parent.type === 'ContinueStatement') && key === 'label') return;
        if (parent.type === 'MetaProperty') return;
      }
      const b = scopes.nodeBinding.get(node);
      if (b) {
        if (b.declNode === node) return;
        if (b.scope === scopes.root) rootRefs.set(b, (rootRefs.get(b) || 0) + 1);
      } else if (!PURE_GLOBAL_NAMES.has(node.name)) {
        freeNames.add(node.name);
      }
      return;
    }
    eachChildNode(node, (c, k) => visit(c, node, k));
  };
  visit(stmt, null, null);
  return { rootRefs, freeNames };
}

function iifeCall(stmt) {
  if (!stmt || stmt.type !== 'ExpressionStatement') return null;
  let e = stmt.expression;
  if (e.type === 'UnaryExpression' && (e.operator === '!' || e.operator === 'void')) e = e.argument;
  if (e.type !== 'CallExpression') return null;
  if (e.callee.type === 'FunctionExpression' || e.callee.type === 'ArrowFunctionExpression') return e;
  return null;
}

function removeUnusedDecls(ast, touched, stats) {
  let removed = 0;
  for (let round = 0; round < 6; round++) {
    const scopes = analyzeScopes(ast);
    const dead = new Set();
    for (const b of scopes.bindings) {
      if (b.scope !== scopes.root) continue;
      if (b.exported || b.refs.length > 0) continue;
      if (touched.has(b.name) || OBF_NAME.test(b.name)) dead.add(b);
    }
    // Drop IIFEs whose only effect is mutating generated top-level data that
    // nothing else references (e.g. the string-array rotation).
    const doomedIifes = new Set();
    for (const stmt of ast.body) {
      if (!iifeCall(stmt)) continue;
      const { rootRefs, freeNames } = collectStatementRefs(stmt, scopes);
      if (freeNames.size > 0 || rootRefs.size === 0) continue;
      let ok = true;
      for (const [b, count] of rootRefs) {
        if (dead.has(b)) continue;
        const pureData = b.decl && b.decl.type === 'VariableDeclaration' && b.decl.kind === 'var' && b.refs.length === count
          && (() => {
            for (const d of b.decl.declarations) {
              if (patternsContain(d.id, b.declNode)) return d.init && (d.init.type === 'ArrayExpression' || d.init.type === 'ObjectExpression' || d.init.type === 'Literal');
            }
            return false;
          })()
          && (touched.has(b.name) || OBF_NAME.test(b.name));
        if (!pureData) { ok = false; break; }
      }
      if (ok) doomedIifes.add(stmt);
    }
    if (!dead.size && !doomedIifes.size) break;
    const nextBody = [];
    let changed = false;
    for (const stmt of ast.body) {
      if (doomedIifes.has(stmt)) { removed++; changed = true; continue; }
      if (stmt.type === 'FunctionDeclaration' && stmt.id) {
        if ([...dead].some(b => b.declNode === stmt.id)) { removed++; changed = true; continue; }
      }
      if (stmt.type === 'VariableDeclaration') {
        const keep = [];
        for (const d of stmt.declarations) {
          const deadDecl = [...dead].some(b => patternsContain(d.id, b.declNode) && initPure(d.init));
          if (deadDecl) { removed++; changed = true; } else keep.push(d);
        }
        if (!keep.length) continue;
        stmt.declarations = keep;
      }
      nextBody.push(stmt);
    }
    ast.body = nextBody;
    if (!changed) break;
  }
  stats.deadDeclsRemoved = removed;
}

/* ------------------------------------------------------- pass 6: renaming */

function roleName(binding) {
  if (binding.kind === 'param') return 'arg';
  if (binding.kind === 'function') return 'fn';
  if (binding.kind === 'class') return 'cls';
  let init = null;
  if (binding.decl && binding.decl.type === 'VariableDeclaration') {
    for (const d of binding.decl.declarations) {
      if (patternsContain(d.id, binding.declNode)) { init = d.init; break; }
    }
  }
  if (init) {
    if (init.type === 'FunctionExpression' || init.type === 'ArrowFunctionExpression') return 'fn';
    if (init.type === 'ArrayExpression') return 'arr';
    if (init.type === 'ObjectExpression') return 'obj';
    if (init.type === 'ClassExpression') return 'cls';
  }
  return 'v';
}

function fixShorthand(ast) {
  const visit = (n) => {
    if (!n || typeof n !== 'object' || typeof n.type !== 'string') return;
    if (n.type === 'Property' && n.shorthand) {
      const v = n.value.type === 'AssignmentPattern' ? n.value.left : n.value;
      const vname = v && v.type === 'Identifier' ? v.name : null;
      const kname = n.key.type === 'Identifier' ? n.key.name : null;
      if (vname !== kname) n.shorthand = false;
    }
    eachChildNode(n, c => visit(c));
  };
  ast.body.forEach(visit);
}

function renameObfuscated(ast, stats) {
  const scopes = analyzeScopes(ast);
  const used = new Set(scopes.allNames);
  const renames = [];
  let n = 0;
  const bindings = scopes.bindings
    .filter(b => OBF_NAME.test(b.name) && !b.exported)
    .sort((a, b) => a.id - b.id);
  for (const b of bindings) {
    const role = roleName(b);
    let name;
    do { name = `${role}_${++n}`; } while (used.has(name));
    used.add(name);
    b.declNode.name = name;
    for (const r of b.refs) {
      r.node.name = name;
      if (r.parent && r.parent.type === 'Property' && r.parent.shorthand && r.key === 'value') r.parent.shorthand = false;
    }
    renames.push({ from: b.name, to: name, kind: b.kind });
  }
  fixShorthand(ast);
  stats.renamed = renames.length;
  stats.renames = renames;
  return renames.length;
}

/* ----------------------------------------------------------------- driver */

function deobfuscateJs(source, opts) {
  const o = opts || {};
  const stats = {
    inputBytes: Buffer.byteLength(source, 'utf8'),
    unwrappedIifes: 0, folded: 0, foldKinds: { strings: 0, numbers: 0, booleans: 0, other: 0 },
    flattenedBlocks: 0, deadRemoved: 0, deadDeclsRemoved: 0, renamed: 0, renames: [],
  };
  let ast;
  try {
    ast = parseJs(source);
  } catch (e) {
    return { ok: false, error: 'JavaScript parse failed: ' + e.message, stats };
  }

  // The interpreter loads the program's pure top-level declarations once, so
  // decoder calls can be folded across passes. Re-load after unwrapping.
  unwrapIifes(ast, stats);
  let interp = new Interp();
  let touched = new Set();
  const loadEnv = () => {
    const it = new Interp();
    const orig = it.evalExpr.bind(it);
    it.evalExpr = function (node, env) {
      if (node && node.type === 'Identifier' && Object.prototype.hasOwnProperty.call(it.global, node.name)) touched.add(node.name);
      return orig(node, env);
    };
    try { it.loadProgram(ast); } catch (e) { /* partial env is fine */ }
    return it;
  };
  // Deflatten inside blocks and function bodies too.
  const scan = (node) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      while (tryDeflatten(node, stats)) { /* keep going through this list */ }
      for (const s of node) scan(s);
      return;
    }
    if (node.type === 'BlockStatement') { scan(node.body); return; }
    if (/Function(Declaration|Expression)$/.test(node.type) || node.type === 'ArrowFunctionExpression') {
      if (node.body && node.body.type === 'BlockStatement') scan(node.body.body);
      return;
    }
    if (node.type === 'Program') { scan(node.body); return; }
    eachChildNode(node, c => scan(c));
  };
  // Reconstruct flattened bodies BEFORE loading the pure environment: the
  // interpreter then evaluates the original control flow, not the switch maze.
  scan(ast);
  interp = loadEnv();

  for (let round = 0; round < 5; round++) {
    let changed = 0;
    changed += foldPass(ast, interp, stats);
    const beforeFlat = stats.flattenedBlocks || 0;
    scan(ast);
    if ((stats.flattenedBlocks || 0) > beforeFlat) changed += (stats.flattenedBlocks - beforeFlat);
    const beforeDead = stats.deadRemoved;
    ast.body = simplifyStmts(ast.body, stats);
    if (stats.deadRemoved > beforeDead) changed++;
    if (changed === 0) break;
    if (round > 0) { interp = loadEnv(); }
  }

  removeUnusedDecls(ast, touched, stats);
  renameObfuscated(ast, stats);
  fixShorthand(ast);

  let code;
  try {
    code = generateJs(ast);
  } catch (e) {
    return { ok: false, error: 'JavaScript print failed: ' + e.message, stats };
  }
  // Prove the output still parses.
  try {
    parseJs(code);
  } catch (e) {
    return { ok: false, error: 'deobfuscated output no longer parses: ' + e.message, stats };
  }
  stats.outputBytes = Buffer.byteLength(code, 'utf8');
  return { ok: true, code, stats };
}

module.exports = { deobfuscateJs, OBF_NAME, isTruthyLiteral, _internals: { tryDeflatten } };
