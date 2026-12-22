/* ============================================================================
   obf/js-scope.js - lexical scope analysis for JS renaming.

   Builds a scope tree (program / function / block / loop / catch), declares
   every binding with its declaration node, and resolves every identifier
   reference to the binding it names. Used by:
     - the obfuscator's scope-aware identifier renaming
     - the deobfuscator's unused-decoder cleanup
   ========================================================================== */
'use strict';

const SKIP_KEYS = new Set(['type', 'start', 'end', 'loc', 'range']);

function eachChild(node, fn) {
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

function isFunctionNode(node) {
  return node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression';
}

function analyzeScopes(ast) {
  const nodeScopes = new Map();
  const nodeBinding = new Map();
  const bindings = [];
  const allNames = new Set();
  const globals = new Set();
  let nextId = 1;

  function createScope(type, parent, node) {
    const s = {
      id: nextId++, type, parent, node, bindings: new Map(), children: [],
      varScope: type === 'function' || type === 'program' ? null : null,
      unsafe: false,
    };
    if (type === 'function' || type === 'program') s.varScope = s;
    else s.varScope = parent ? parent.varScope : s;
    if (parent) parent.children.push(s);
    if (node) nodeScopes.set(node, s);
    return s;
  }

  function declare(scope, idNode, kind, declNode) {
    allNames.add(idNode.name);
    const existing = scope.bindings.get(idNode.name);
    if (existing) return existing; // duplicate declaration in one scope
    const b = {
      name: idNode.name, kind, scope, declNode: idNode, decl: declNode || idNode,
      refs: [], writes: 0, exported: false, reassigned: false, id: bindings.length,
    };
    scope.bindings.set(idNode.name, b);
    scope.node.bindingsList = scope.node.bindingsList || [];
    nodeBinding.set(idNode, b);
    bindings.push(b);
    return b;
  }

  function declarePattern(pattern, scope, kind, declNode) {
    if (!pattern) return;
    switch (pattern.type) {
      case 'Identifier': declare(scope, pattern, kind, declNode); break;
      case 'AssignmentPattern': declarePattern(pattern.left, scope, kind, declNode); break;
      case 'RestElement': declarePattern(pattern.argument, scope, kind, declNode); break;
      case 'ArrayPattern': for (const el of pattern.elements) if (el) declarePattern(el, scope, kind, declNode); break;
      case 'ObjectPattern':
        for (const p of pattern.properties) {
          if (p.type === 'RestElement') declarePattern(p.argument, scope, kind, declNode);
          else declarePattern(p.value, scope, kind, declNode);
        }
        break;
      default: break;
    }
  }

  /* ------------------------------------------------ pass 1: declarations */

  const root = createScope('program', null, ast);

  function walkDecl(node, scope, varTarget) {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'Identifier') { allNames.add(node.name); return; }
    switch (node.type) {
      case 'Program':
        for (const s of node.body) walkDecl(s, scope, scope);
        return;
      case 'BlockStatement': {
        const inner = createScope('block', scope, node);
        for (const s of node.body) walkDecl(s, inner, varTarget);
        return;
      }
      case 'VariableDeclaration': {
        const target = node.kind === 'var' ? varTarget : scope;
        for (const d of node.declarations) {
          declarePattern(d.id, target, node.kind, node);
          if (d.init) walkDecl(d.init, scope, varTarget);
        }
        return;
      }
      case 'FunctionDeclaration': {
        if (node.id) declare(scope, node.id, 'function', node);
        const fn = createScope('function', scope, node);
        for (const p of node.params) declarePattern(p, fn, 'param', node);
        if (node.body.type === 'BlockStatement') {
          // Walk the body statements directly in the function scope's child
          // block: create the block scope so top-level let/const are separate.
          const bodyScope = createScope('block', fn, node.body);
          for (const s of node.body.body) walkDecl(s, bodyScope, fn);
        } else {
          walkDecl(node.body, fn, fn);
        }
        return;
      }
      case 'FunctionExpression':
      case 'ArrowFunctionExpression': {
        const fn = createScope('function', scope, node);
        if (node.id) declare(fn, node.id, 'function', node);
        for (const p of node.params) declarePattern(p, fn, 'param', node);
        if (node.body.type === 'BlockStatement') {
          const bodyScope = createScope('block', fn, node.body);
          for (const s of node.body.body) walkDecl(s, bodyScope, fn);
        } else {
          walkDecl(node.body, fn, fn);
        }
        return;
      }
      case 'ClassDeclaration': {
        if (node.id) declare(scope, node.id, 'class', node);
        if (node.superClass) walkDecl(node.superClass, scope, varTarget);
        walkDecl(node.body, scope, varTarget);
        return;
      }
      case 'ClassExpression': {
        const cs = createScope('block', scope, node);
        if (node.id) declare(cs, node.id, 'class', node);
        if (node.superClass) walkDecl(node.superClass, cs, varTarget);
        walkDecl(node.body, cs, varTarget);
        return;
      }
      case 'ClassBody':
        for (const m of node.body) walkDecl(m, scope, varTarget);
        return;
      case 'MethodDefinition':
      case 'PropertyDefinition':
        if (node.computed) walkDecl(node.key, scope, varTarget);
        if (node.value) walkDecl(node.value, scope, varTarget);
        return;
      case 'StaticBlock': {
        const sb = createScope('block', scope, node);
        for (const s of node.body) walkDecl(s, sb, varTarget);
        return;
      }
      case 'ForStatement': {
        const loop = createScope('block', scope, node);
        if (node.init) walkDecl(node.init, loop, varTarget);
        if (node.test) walkDecl(node.test, loop, varTarget);
        if (node.update) walkDecl(node.update, loop, varTarget);
        walkDecl(node.body, loop, varTarget);
        return;
      }
      case 'ForInStatement':
      case 'ForOfStatement': {
        const loop = createScope('block', scope, node);
        walkDecl(node.left, loop, varTarget);
        walkDecl(node.right, loop, varTarget);
        walkDecl(node.body, loop, varTarget);
        return;
      }
      case 'CatchClause': {
        const cs = createScope('catch', scope, node);
        if (node.param) declarePattern(node.param, cs, 'param', node);
        walkDecl(node.body, cs, varTarget);
        return;
      }
      case 'ImportDeclaration':
        for (const sp of node.specifiers) {
          if (sp.local) { declare(scope, sp.local, 'import', node); }
        }
        return;
      case 'ExportNamedDeclaration': {
        if (node.declaration) walkDecl(node.declaration, scope, varTarget);
        return;
      }
      case 'ExportDefaultDeclaration': {
        if (node.declaration) walkDecl(node.declaration, scope, varTarget);
        return;
      }
      case 'BreakStatement':
      case 'ContinueStatement':
      case 'ThisExpression':
      case 'Super':
      case 'MetaProperty':
      case 'Literal':
      case 'TemplateElement':
      case 'EmptyStatement':
      case 'DebuggerStatement':
        return;
      default:
        eachChild(node, c => walkDecl(c, scope, varTarget));
    }
  }

  walkDecl(ast, root, root);

  /* -------------------------------------------------- pass 2: references */

  const scopeOf = (node, scope) => {
    const s = nodeScopes.get(node);
    return s && s !== scope ? s : scope;
  };

  function resolve(scope, name) {
    let s = scope;
    while (s) {
      const b = s.bindings.get(name);
      if (b) return b;
      s = s.parent;
    }
    return null;
  }

  function visitPattern(pattern, scope, write) {
    if (!pattern) return;
    switch (pattern.type) {
      case 'Identifier': return;
      case 'AssignmentPattern':
        visitPattern(pattern.left, scope, write);
        visit(pattern.right, pattern.right, 'right', scope);
        return;
      case 'RestElement': visitPattern(pattern.argument, scope, write); return;
      case 'ArrayPattern':
        for (const el of pattern.elements) if (el) visitPattern(el, scope, write);
        return;
      case 'ObjectPattern':
        for (const p of pattern.properties) {
          if (p.type === 'RestElement') { visitPattern(p.argument, scope, write); continue; }
          if (p.computed) visit(p.key, p, 'key', scope);
          visitPattern(p.value, scope, write);
        }
        return;
      case 'MemberExpression':
        // Destructuring assignment to a member: object is a reference.
        visit(pattern.object, pattern, 'object', scope);
        if (pattern.computed) visit(pattern.property, pattern, 'property', scope);
        return;
      default:
        visit(pattern, null, null, scope);
    }
  }

  function reference(idNode, parent, key, scope) {
    allNames.add(idNode.name);
    const b = resolve(scope, idNode.name);
    if (b) {
      b.refs.push({ node: idNode, parent, key });
      nodeBinding.set(idNode, b);
      if (parent) {
        if (parent.type === 'AssignmentExpression' && key === 'left') {
          b.writes++;
          b.reassigned = true;
          if (parent.parentIsShorthand) { /* noop */ }
        }
        if (parent.type === 'UpdateExpression') { b.writes++; b.reassigned = true; }
      }
    } else if (!(idNode.name in { undefined: 1, NaN: 1, Infinity: 1, arguments: 1 })) {
      globals.add(idNode.name);
    }
  }

  function markUnsafe(scope) {
    let s = scope;
    while (s) { s.unsafe = true; s = s.parent; }
  }

  function visit(node, parent, key, scope) {
    if (!node || typeof node.type !== 'string') return;
    scope = scopeOf(node, scope);

    switch (node.type) {
      case 'Identifier': {
        if (parent) {
          // Binding positions are handled by their owners.
          if (parent.type === 'VariableDeclarator' && key === 'id') return;
          if (isFunctionNode(parent) && (key === 'id' || key === 'params')) return;
          if (parent.type === 'ClassDeclaration' && key === 'id') return;
          if (parent.type === 'ClassExpression' && key === 'id') return;
          if (parent.type === 'CatchClause' && key === 'param') return;
          if (parent.type === 'MemberExpression' && key === 'property' && !parent.computed) return;
          if (parent.type === 'Property' && key === 'key' && !parent.computed) return;
          if ((parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') && key === 'key' && !parent.computed) return;
          if (parent.type === 'LabeledStatement' && key === 'label') return;
          if ((parent.type === 'BreakStatement' || parent.type === 'ContinueStatement') && key === 'label') return;
          if (parent.type === 'MetaProperty') return;
          if (parent.type === 'ImportSpecifier' || parent.type === 'ImportDefaultSpecifier' || parent.type === 'ImportNamespaceSpecifier') return;
          if (parent.type === 'ExportSpecifier') return;
          if (parent.type === 'ExportAllDeclaration') return;
        }
        reference(node, parent, key, scope);
        return;
      }
      case 'VariableDeclarator':
        visitPattern(node.id, scope, false);
        if (node.init) visit(node.init, node, 'init', scope);
        return;
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression': {
        for (const p of node.params) visitPattern(p, scope, false);
        visit(node.body, node, 'body', scope);
        return;
      }
      case 'ClassDeclaration':
      case 'ClassExpression':
        if (node.superClass) visit(node.superClass, node, 'superClass', scope);
        visit(node.body, node, 'body', scope);
        return;
      case 'MethodDefinition':
      case 'PropertyDefinition':
        if (node.computed) visit(node.key, node, 'key', scope);
        if (node.value) visit(node.value, node, 'value', scope);
        return;
      case 'CatchClause':
        if (node.param) visitPattern(node.param, scope, false);
        visit(node.body, node, 'body', scope);
        return;
      case 'ImportDeclaration':
        return;
      case 'ExportNamedDeclaration':
        if (node.declaration) visit(node.declaration, node, 'declaration', scope);
        for (const sp of node.specifiers || []) {
          const local = sp.local;
          if (local) {
            const b = resolve(scope, local.name);
            if (b) { b.exported = true; b.refs.push({ node: local, parent: sp, key: 'local' }); }
            allNames.add(local.name);
          }
          if (sp.exported) allNames.add(sp.exported.name || String(sp.exported.value));
        }
        return;
      case 'ExportDefaultDeclaration': {
        const d = node.declaration;
        if (d && d.type === 'Identifier') {
          const b = resolve(scope, d.name);
          if (b) { b.exported = true; b.refs.push({ node: d, parent: node, key: 'declaration' }); }
        } else if (d) visit(d, node, 'declaration', scope);
        return;
      }
      case 'CallExpression':
      case 'NewExpression': {
        if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === 'eval') markUnsafe(scope);
        visit(node.callee, node, 'callee', scope);
        for (const a of node.arguments) visit(a, node, 'arguments', scope);
        return;
      }
      case 'WithStatement':
        markUnsafe(scope);
        visit(node.object, node, 'object', scope);
        visit(node.body, node, 'body', scope);
        return;
      case 'MemberExpression':
        visit(node.object, node, 'object', scope);
        if (node.computed) visit(node.property, node, 'property', scope);
        return;
      case 'Property':
        if (node.computed) visit(node.key, node, 'key', scope);
        // shorthand `{a}`: key and value are distinct nodes; value is the reference.
        visit(node.value, node, 'value', scope);
        return;
      case 'AssignmentExpression':
        if (node.left.type === 'Identifier') {
          reference(node.left, node, 'left', scope);
          // Mark it reassigned (resolve above may have failed for globals).
          const b = resolve(scope, node.left.name);
          if (b) { b.reassigned = true; }
        } else if (node.left.type === 'ObjectPattern' || node.left.type === 'ArrayPattern') {
          visitAssignmentPattern(node.left, scope);
        } else {
          visitPattern(node.left, scope, true);
        }
        visit(node.right, node, 'right', scope);
        return;
      case 'UpdateExpression':
        if (node.argument.type === 'Identifier') {
          reference(node.argument, node, 'argument', scope);
          const b = resolve(scope, node.argument.name);
          if (b) { b.reassigned = true; b.writes++; }
        } else visit(node.argument, node, 'argument', scope);
        return;
      case 'LabeledStatement':
        visit(node.body, node, 'body', scope);
        return;
      case 'BreakStatement':
      case 'ContinueStatement':
        return;
      case 'Literal':
      case 'ThisExpression':
      case 'Super':
      case 'MetaProperty':
      case 'TemplateElement':
      case 'EmptyStatement':
      case 'DebuggerStatement':
      case 'ImportSpecifier':
      case 'ImportDefaultSpecifier':
      case 'ImportNamespaceSpecifier':
      case 'ExportSpecifier':
        return;
      default:
        eachChild(node, (c, k) => visit(c, node, k, scope));
    }
  }

  function visitAssignmentPattern(pattern, scope) {
    // Assignment destructuring: identifiers are writes to existing bindings.
    const walk = (p) => {
      if (!p) return;
      switch (p.type) {
        case 'Identifier': reference(p, null, null, scope); {
          const b = resolve(scope, p.name);
          if (b) { b.reassigned = true; b.writes++; }
        } return;
        case 'AssignmentPattern': walk(p.left); visit(p.right, p, 'right', scope); return;
        case 'RestElement': walk(p.argument); return;
        case 'ArrayPattern': for (const el of p.elements) if (el) walk(el); return;
        case 'ObjectPattern':
          for (const pr of p.properties) {
            if (pr.type === 'RestElement') { walk(pr.argument); continue; }
            if (pr.computed) visit(pr.key, pr, 'key', scope);
            walk(pr.value);
          }
          return;
        case 'MemberExpression':
          visit(p.object, p, 'object', scope);
          if (p.computed) visit(p.property, p, 'property', scope);
          return;
        default: return;
      }
    };
    walk(pattern);
  }

  visit(ast, null, null, root);

  // A binding is "safe" to rename only when no unsafe scope (eval/with) sits
  // on the path from its scope up to the root.
  function isScopeUnsafe(scope) {
    let s = scope;
    while (s) { if (s.unsafe) return true; s = s.parent; }
    return false;
  }

  return { root, nodeScopes, nodeBinding, bindings, allNames, globals, isScopeUnsafe };
}

module.exports = { analyzeScopes, eachChild };
