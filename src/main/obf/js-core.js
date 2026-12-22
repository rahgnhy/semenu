/* ============================================================================
   obf/js-core.js - parse, print, and a bounded pure-expression evaluator.

   Deobfuscating string arrays means actually running the decoder the file
   carries. This module runs it inside an AST interpreter with:
     - a step budget (no infinite loops),
     - no host bindings (no require/process/Function),
     - a member blacklist (no constructor/__proto__/prototype escapes),
     - a whitelist of pure builtins (atob, String.fromCharCode, string methods).

   The interpreter is intentionally small: statements and expressions used by
   string decoders and constant expressions, not the whole language.
   ========================================================================== */
'use strict';

const acorn = require('acorn');
const astring = require('astring');

const MAX_STEPS = 400000;

function parseJs(source, opts) {
  const o = opts || {};
  const base = {
    ecmaVersion: o.ecmaVersion || 'latest',
    allowHashBang: true,
    allowAwaitOutsideFunction: false,
  };
  if (o.allowReturnOutsideFunction) base.allowReturnOutsideFunction = true;
  const attempts = o.sourceType
    ? [{ sourceType: o.sourceType }]
    : [{ sourceType: 'script' }, { sourceType: 'script', allowReturnOutsideFunction: true }, { sourceType: 'module' }];
  let firstError = null;
  for (const extra of attempts) {
    try {
      return acorn.parse(source, { ...base, ...extra });
    } catch (e) {
      if (!firstError) firstError = e;
    }
  }
  throw firstError;
}

function generateJs(ast, opts) {
  return astring.generate(ast, opts || {});
}

function isNode(v) { return v && typeof v === 'object' && typeof v.type === 'string'; }

/* ------------------------------------------------------------ interpreter */

class JsThrow {
  constructor(value) { this.type = 'throw'; this.value = value; }
}
class JsAbort {
  constructor(reason) { this.type = 'abort'; this.reason = reason; }
}

const FORBIDDEN_PROPS = new Set([
  'constructor', '__proto__', 'prototype', '__defineGetter__', '__defineSetter__',
  '__lookupGetter__', '__lookupSetter__', 'caller', 'callee', 'arguments',
]);

const ALLOWED_HOST = new Set();
function allow(fn) { ALLOWED_HOST.add(fn); return fn; }

for (const proto of [String.prototype, Array.prototype, Number.prototype]) {
  for (const k of Object.getOwnPropertyNames(proto)) {
    if (k === 'constructor') continue;
    const d = Object.getOwnPropertyDescriptor(proto, k);
    if (d && typeof d.value === 'function') ALLOWED_HOST.add(d.value);
  }
}
allow(Math.floor); allow(Math.ceil); allow(Math.round); allow(Math.abs); allow(Math.min); allow(Math.max);
const MUTATORS = new Set([
  Array.prototype.push, Array.prototype.pop, Array.prototype.shift, Array.prototype.unshift,
  Array.prototype.splice, Array.prototype.sort, Array.prototype.reverse, Array.prototype.fill,
  Array.prototype.copyWithin,
]);
const ENV_ARR = Symbol('env-array');
allow(Math.pow); allow(Math.sqrt); allow(Math.trunc); allow(Math.sign); allow(Math.imul); allow(Math.clz32);
allow(Math.log); allow(Math.exp); allow(Math.sin); allow(Math.cos); allow(Math.atan2);
const objHasOwn = Object.prototype.hasOwnProperty; allow(objHasOwn);

function makeClosure(node, env, isArrow) {
  return { __closure: true, node, env, isArrow: !!isArrow };
}

class Interp {
  constructor(opts) {
    this.steps = 0;
    this.maxSteps = (opts && opts.maxSteps) || MAX_STEPS;
    this.global = Object.create(null);
    this.installBuiltins();
  }

  installBuiltins() {
    const g = this.global;
    g.undefined = undefined;
    g.NaN = NaN;
    g.Infinity = Infinity;
    g.atob = allow(s => {
      const str = String(s);
      return Buffer.from(str, 'base64').toString('latin1');
    });
    g.btoa = allow(s => Buffer.from(String(s), 'latin1').toString('base64'));
    g.decodeURIComponent = allow(decodeURIComponent);
    g.encodeURIComponent = allow(encodeURIComponent);
    g.decodeURI = allow(decodeURI);
    g.encodeURI = allow(encodeURI);
    g.escape = allow(escape);
    g.unescape = allow(unescape);
    g.parseInt = allow(parseInt);
    g.parseFloat = allow(parseFloat);
    g.isNaN = allow(isNaN);
    g.isFinite = allow(isFinite);
    g.String = allow(String);
    g.String.fromCharCode = allow(String.fromCharCode);
    g.String.fromCodePoint = allow(String.fromCodePoint);
    g.Number = allow(Number);
    g.Boolean = allow(Boolean);
    g.Array = allow(function (...args) {
      if (args.length === 1 && typeof args[0] === 'number') return new Array(args[0]);
      return args.slice();
    });
    g.Array.isArray = allow(Array.isArray);
    g.Math = {
      floor: allow(Math.floor), ceil: allow(Math.ceil), round: allow(Math.round),
      abs: allow(Math.abs), min: allow(Math.min), max: allow(Math.max),
      pow: allow(Math.pow), sqrt: allow(Math.sqrt), trunc: allow(Math.trunc),
      imul: allow(Math.imul),
    };
    g.JSON = { parse: allow(JSON.parse), stringify: allow(JSON.stringify) };
    g.Object = {
      keys: allow(o => Object.keys(o)),
      values: allow(o => Object.values(o)),
      entries: allow(o => Object.entries(o)),
      assign: allow((t, ...srcs) => Object.assign(t, ...srcs)),
      freeze: allow(o => o),
    };
  }

  step() {
    if (++this.steps > this.maxSteps) throw new JsAbort('step budget exhausted');
  }

  /* ---------------------------------------------------------- declarations */

  hoistVar(stmts, env) {
    const visit = (node) => {
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node)) { for (const n of node) visit(n); return; }
      if (node.type === 'VariableDeclaration' && node.kind === 'var') {
        for (const d of node.declarations) this.bindPattern(d.id, env, undefined, true);
      }
      // Do not descend into nested functions/classes.
      if (/Function|Class/.test(node.type)) return;
      for (const k of Object.keys(node)) {
        if (k === 'type' || k === 'start' || k === 'end') continue;
        const v = node[k];
        if (v && typeof v === 'object') visit(v);
      }
    };
    visit(stmts);
  }

  hoistFunctions(stmts, env) {
    for (const s of stmts) {
      if (s.type === 'FunctionDeclaration' && s.id) {
        env[s.id.name] = makeClosure(s, env, false);
      }
    }
  }

  /** Assignment to an existing binding: find the env that owns the name on
   *  the prototype chain (var hoisting / outer scope) instead of shadowing it
   *  on the current block env. Falls back to the program global (sloppy mode). */
  setExisting(env, name, value) {
    let e = env;
    while (e) {
      if (Object.prototype.hasOwnProperty.call(e, name)) { e[name] = value; return; }
      e = Object.getPrototypeOf(e);
    }
    this.global[name] = value;
  }

  /** Remove a failed binding so identifier lookup throws instead of yielding undefined. */
  unbindPattern(pattern, env) {
    if (!pattern) return;
    if (pattern.type === 'Identifier') { delete env[pattern.name]; return; }
    if (pattern.type === 'AssignmentPattern') { this.unbindPattern(pattern.left, env); return; }
    if (pattern.type === 'ArrayPattern') { for (const el of pattern.elements) if (el) this.unbindPattern(el, env); return; }
    if (pattern.type === 'ObjectPattern') { for (const p of pattern.properties) this.unbindPattern(p.type === 'RestElement' ? p.argument : p.value, env); return; }
    if (pattern.type === 'RestElement') this.unbindPattern(pattern.argument, env);
  }

  bindPattern(pattern, env, value, isVar) {
    if (!pattern) return;
    switch (pattern.type) {
      case 'Identifier':
        env[pattern.name] = value; return;
      case 'AssignmentPattern':
        this.bindPattern(pattern.left, env, value === undefined ? this.evalExpr(pattern.right, env) : value, isVar); return;
      case 'ArrayPattern':
        pattern.elements.forEach((el, i) => {
          if (!el) return;
          this.bindPattern(el, env, Array.isArray(value) ? value[i] : undefined, isVar);
        });
        return;
      case 'ObjectPattern':
        for (const p of pattern.properties) {
          if (p.type === 'RestElement') { this.bindPattern(p.argument, env, {}, isVar); continue; }
          const key = p.computed ? this.evalExpr(p.key, env) : (p.key.type === 'Identifier' ? p.key.name : p.key.value);
          this.bindPattern(p.value, env, value == null ? undefined : value[key], isVar);
        }
        return;
      case 'RestElement':
        this.bindPattern(pattern.argument, env, value, isVar); return;
      default:
        throw new JsAbort('unsupported pattern ' + pattern.type);
    }
  }

  /* ------------------------------------------------------------- execution */

  execBlock(stmts, env) {
    for (const s of stmts) {
      const sig = this.execStmt(s, env);
      if (sig) return sig;
    }
    return null;
  }

  execStmt(node, env) {
    this.step();
    switch (node.type) {
      case 'EmptyStatement': return null;
      case 'ExpressionStatement': this.evalExpr(node.expression, env); return null;
      case 'VariableDeclaration': {
        for (const d of node.declarations) {
          if (d.init) {
            const v = this.evalExpr(d.init, env);
            if (node.kind === 'var') {
              this.assignPattern(d.id, env, v, true);
            } else {
              this.bindPattern(d.id, env, v, false);
            }
          } else if (node.kind !== 'var') {
            this.bindPattern(d.id, env, undefined, false);
          }
        }
        return null;
      }
      case 'FunctionDeclaration': return null; // hoisted
      case 'ReturnStatement':
        return { type: 'return', value: node.argument ? this.evalExpr(node.argument, env) : undefined };
      case 'IfStatement': {
        const t = this.evalExpr(node.test, env);
        if (t) return this.execStmt(node.consequent, env);
        if (node.alternate) return this.execStmt(node.alternate, env);
        return null;
      }
      case 'BlockStatement': {
        const inner = Object.create(env);
        this.hoistFunctions(node.body, inner);
        return this.execBlock(node.body, inner);
      }
      case 'ForStatement': {
        const inner = Object.create(env);
        if (node.init) {
          if (node.init.type === 'VariableDeclaration') this.execStmt(node.init, inner);
          else this.evalExpr(node.init, inner);
        }
        for (;;) {
          this.step();
          if (node.test && !this.evalExpr(node.test, inner)) break;
          const sig = this.execStmt(node.body, inner);
          if (sig) {
            if (sig.type === 'break') { if (sig.label) return sig; break; }
            if (sig.type === 'continue') { if (sig.label) return sig; }
            else return sig;
          }
          if (node.update) this.evalExpr(node.update, inner);
        }
        return null;
      }
      case 'WhileStatement': {
        for (;;) {
          this.step();
          if (!this.evalExpr(node.test, env)) break;
          const sig = this.execStmt(node.body, env);
          if (sig) {
            if (sig.type === 'break') { if (sig.label) return sig; break; }
            if (sig.type === 'continue') { if (sig.label) return sig; continue; }
            return sig;
          }
        }
        return null;
      }
      case 'DoWhileStatement': {
        do {
          this.step();
          const sig = this.execStmt(node.body, env);
          if (sig) {
            if (sig.type === 'break') { if (sig.label) return sig; break; }
            if (sig.type === 'continue') { if (sig.label) return sig; }
            else return sig;
          }
        } while (this.evalExpr(node.test, env));
        return null;
      }
      case 'ForInStatement':
      case 'ForOfStatement': {
        const iterable = this.evalExpr(node.right, env);
        let items;
        if (node.type === 'ForInStatement') items = iterable == null ? [] : Object.keys(Object(iterable));
        else if (typeof iterable === 'string') items = [...iterable];
        else if (Array.isArray(iterable)) items = iterable.slice();
        else throw new JsAbort('for-of over non-array');
        for (const item of items) {
          this.step();
          const inner = Object.create(env);
          if (node.left.type === 'VariableDeclaration') {
            const decl = node.left.declarations[0];
            if (node.left.kind === 'var') this.assignPattern(decl.id, inner, item, true);
            else this.bindPattern(decl.id, inner, item, false);
          } else {
            this.assignPattern(node.left, env, item);
          }
          const sig = this.execStmt(node.body, inner);
          if (sig) {
            if (sig.type === 'break') { if (sig.label) return sig; break; }
            if (sig.type === 'continue') { if (sig.label) return sig; continue; }
            return sig;
          }
        }
        return null;
      }
      case 'SwitchStatement': {
        const disc = this.evalExpr(node.discriminant, env);
        let matched = false;
        for (const c of node.cases) {
          if (!matched) {
            if (c.test == null) { /* default deferred */ } else if (this.evalExpr(c.test, env) === disc) { matched = true; } else continue;
          }
          if (!matched && c.test == null) continue;
          const sig = this.execBlock(c.consequent, env);
          if (sig) {
            if (sig.type === 'break' && !sig.label) return null;
            return sig;
          }
        }
        // No case matched: run default if present (only when nothing matched before it).
        if (!matched) {
          const def = node.cases.find(c => c.test == null);
          if (def) {
            let start = false;
            for (const c of node.cases) {
              if (c === def) start = true;
              if (!start) continue;
              const sig = this.execBlock(c.consequent, env);
              if (sig) {
                if (sig.type === 'break' && !sig.label) return null;
                return sig;
              }
            }
          }
        }
        return null;
      }
      case 'BreakStatement': return { type: 'break', label: node.label ? node.label.name : null };
      case 'ContinueStatement': return { type: 'continue', label: node.label ? node.label.name : null };
      case 'LabeledStatement': {
        const sig = this.execStmt(node.body, env);
        if (sig && sig.type === 'break' && sig.label === node.label.name) return null;
        return sig;
      }
      case 'ThrowStatement': throw new JsThrow(this.evalExpr(node.argument, env));
      case 'TryStatement': {
        try {
          const inner = Object.create(env);
          const sig = this.execStmt(node.block, inner);
          if (sig) return sig;
          if (node.finalizer) return this.execStmt(node.finalizer, env);
          return null;
        } catch (e) {
          if (e instanceof JsAbort) throw e;
          if (node.handler) {
            const inner = Object.create(env);
            if (node.handler.param) this.bindPattern(node.handler.param, inner, e instanceof JsThrow ? e.value : e, false);
            let sig = this.execStmt(node.handler.body, inner);
            if (!sig && node.finalizer) sig = this.execStmt(node.finalizer, env);
            return sig || null;
          }
          if (node.finalizer) this.execStmt(node.finalizer, env);
          throw e;
        }
      }
      case 'DebuggerStatement': return null;
      default:
        throw new JsAbort('unsupported statement ' + node.type);
    }
  }

  assignPattern(pattern, env, value, existing) {
    if (pattern.type === 'Identifier') {
      if (existing) this.setExisting(env, pattern.name, value);
      else env[pattern.name] = value;
      return;
    }
    if (existing) {
      if (pattern.type === 'ArrayPattern') {
        pattern.elements.forEach((el, i) => { if (el) this.assignPattern(el, env, Array.isArray(value) ? value[i] : undefined, true); });
        return;
      }
      if (pattern.type === 'ObjectPattern') {
        for (const p of pattern.properties) {
          if (p.type === 'RestElement') continue;
          const key = p.computed ? this.evalExpr(p.key, env) : (p.key.type === 'Identifier' ? p.key.name : p.key.value);
          this.assignPattern(p.value, env, value == null ? undefined : value[key], true);
        }
        return;
      }
      if (pattern.type === 'AssignmentPattern') { this.assignPattern(pattern.left, env, value, true); return; }
    }
    if (pattern.type === 'MemberExpression') {
      const obj = this.evalExpr(pattern.object, env);
      const key = pattern.computed ? this.evalExpr(pattern.property, env) : pattern.property.name;
      if (FORBIDDEN_PROPS.has(String(key))) throw new JsAbort('forbidden assignment ' + key);
      obj[key] = value;
      return;
    }
    if (pattern.type === 'AssignmentPattern') { this.assignPattern(pattern.left, env, value); return; }
    if (pattern.type === 'ArrayPattern') {
      pattern.elements.forEach((el, i) => { if (el) this.assignPattern(el, env, Array.isArray(value) ? value[i] : undefined); });
      return;
    }
    if (pattern.type === 'ObjectPattern') {
      for (const p of pattern.properties) {
        if (p.type === 'RestElement') continue;
        const key = p.computed ? this.evalExpr(p.key, env) : (p.key.type === 'Identifier' ? p.key.name : p.key.value);
        this.assignPattern(p.value, env, value == null ? undefined : value[key]);
      }
      return;
    }
    throw new JsAbort('unsupported assignment target ' + pattern.type);
  }

  /* ----------------------------------------------------------- expressions */

  evalExpr(node, env) {
    this.step();
    switch (node.type) {
      case 'Literal':
        if (node.regex) throw new JsAbort('regexp literal');
        if (node.bigint) throw new JsAbort('bigint literal');
        return node.value;
      case 'Identifier': {
        if (node.name === 'undefined') return undefined;
        if (node.name === 'NaN') return NaN;
        if (node.name === 'Infinity') return Infinity;
        if (node.name in env) return env[node.name];
        throw new JsAbort('unbound identifier ' + node.name);
      }
      case 'TemplateLiteral': {
        let out = '';
        for (let i = 0; i < node.quasis.length; i++) {
          out += node.quasis[i].value.cooked;
          if (i < node.expressions.length) out += String(this.evalExpr(node.expressions[i], env));
        }
        return out;
      }
      case 'TaggedTemplateExpression': throw new JsAbort('tagged template');
      case 'ThisExpression': throw new JsAbort('this');
      case 'ArrayExpression': {
        const out = [];
        for (const el of node.elements) {
          if (el == null) { out.length++; continue; }
          if (el.type === 'SpreadElement') {
            const v = this.evalExpr(el.argument, env);
            if (!Array.isArray(v) && typeof v !== 'string') throw new JsAbort('spread non-iterable');
            out.push(...v);
          } else out.push(this.evalExpr(el, env));
        }
        return out;
      }
      case 'ObjectExpression': {
        const out = {};
        for (const p of node.properties) {
          if (p.type !== 'Property' || p.kind !== 'init' || p.method) throw new JsAbort('unsupported object member');
          const key = p.computed ? this.evalExpr(p.key, env) : (p.key.type === 'Identifier' ? p.key.name : p.key.value);
          if (FORBIDDEN_PROPS.has(String(key))) throw new JsAbort('forbidden key');
          out[key] = this.evalExpr(p.value, env);
        }
        return out;
      }
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        return makeClosure(node, env, node.type === 'ArrowFunctionExpression');
      case 'UnaryExpression': {
        if (node.operator === 'typeof' && node.argument.type === 'Identifier') {
          if (!(node.argument.name in env) && !(node.argument.name in this.global)) return 'undefined';
          return typeof this.evalExpr(node.argument, env);
        }
        if (node.operator === 'delete') throw new JsAbort('delete');
        const v = this.evalExpr(node.argument, env);
        switch (node.operator) {
          case '-': return -v;
          case '+': return +v;
          case '!': return !v;
          case '~': return ~v;
          case 'typeof': return typeof v;
          case 'void': return undefined;
          default: throw new JsAbort('unary ' + node.operator);
        }
      }
      case 'UpdateExpression': {
        if (node.argument.type === 'Identifier') {
          const old = Number(this.evalExpr(node.argument, env));
          const next = node.operator === '++' ? old + 1 : old - 1;
          this.setExisting(env, node.argument.name, next);
          return node.prefix ? next : old;
        }
        if (node.argument.type === 'MemberExpression') {
          const obj = this.evalExpr(node.argument.object, env);
          const key = node.argument.computed ? this.evalExpr(node.argument.property, env) : node.argument.property.name;
          if (FORBIDDEN_PROPS.has(String(key))) throw new JsAbort('forbidden update');
          const old = Number(obj[key]);
          const next = node.operator === '++' ? old + 1 : old - 1;
          obj[key] = next;
          return node.prefix ? next : old;
        }
        throw new JsAbort('update target');
      }
      case 'BinaryExpression': {
        const l = this.evalExpr(node.left, env);
        const r = this.evalExpr(node.right, env);
        return applyBinary(node.operator, l, r);
      }
      case 'LogicalExpression': {
        const l = this.evalExpr(node.left, env);
        if (node.operator === '&&') return l ? this.evalExpr(node.right, env) : l;
        if (node.operator === '||') return l ? l : this.evalExpr(node.right, env);
        if (node.operator === '??') return l == null ? this.evalExpr(node.right, env) : l;
        throw new JsAbort('logical ' + node.operator);
      }
      case 'ConditionalExpression':
        return this.evalExpr(node.test, env) ? this.evalExpr(node.consequent, env) : this.evalExpr(node.alternate, env);
      case 'SequenceExpression': {
        let v;
        for (const e of node.expressions) v = this.evalExpr(e, env);
        return v;
      }
      case 'AssignmentExpression': {
        const right = node.right; let v;
        if (node.operator === '=') {
          v = this.evalExpr(right, env);
        } else {
          const cur = this.evalExpr(node.left, env);
          v = applyBinary(node.operator.slice(0, -1), cur, this.evalExpr(right, env));
        }
        this.assignPattern(node.left, env, v, node.left.type === 'Identifier');
        return v;
      }
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const obj = this.evalExpr(node.object, env);
        if (obj == null) {
          if (node.optional || node.type === 'OptionalMemberExpression') return undefined;
          throw new JsThrow(new TypeError('Cannot read properties of ' + obj));
        }
        const key = node.computed ? this.evalExpr(node.property, env) : node.property.name;
        if (FORBIDDEN_PROPS.has(String(key))) return undefined;
        const v = obj[key];
        return typeof v === 'function' ? { __method: true, fn: v, self: obj } : v;
      }
      case 'ChainExpression':
        return this.evalExpr(node.expression, env);
      case 'CallExpression':
      case 'OptionalCallExpression': {
        let fnVal, self;
        if (node.callee.type === 'MemberExpression' || node.callee.type === 'OptionalMemberExpression') {
          const obj = this.evalExpr(node.callee.object, env);
          if (obj == null) {
            if (node.optional || node.callee.optional) return undefined;
            throw new JsThrow(new TypeError('Cannot read properties of ' + obj));
          }
          const key = node.callee.computed ? this.evalExpr(node.callee.property, env) : node.callee.property.name;
          if (FORBIDDEN_PROPS.has(String(key))) throw new JsAbort('forbidden method ' + key);
          const raw = obj[key];
          if (typeof raw !== 'function') throw new JsThrow(new TypeError(String(key) + ' is not a function'));
          fnVal = raw; self = obj;
        } else {
          fnVal = this.evalExpr(node.callee, env);
          self = undefined;
        }
        const args = [];
        for (const a of node.arguments) {
          if (a.type === 'SpreadElement') {
            const v = this.evalExpr(a.argument, env);
            if (!Array.isArray(v) && typeof v !== 'string') throw new JsAbort('spread non-iterable');
            args.push(...v);
          } else args.push(this.evalExpr(a, env));
        }
        if (fnVal && typeof fnVal === 'object' && fnVal.__method) { self = fnVal.self; fnVal = fnVal.fn; }
        return this.callValue(fnVal, self, args);
      }
      case 'NewExpression': {
        const callee = node.callee;
        if (callee.type === 'Identifier' && callee.name === 'Array') {
          const args = node.arguments.map(a => this.evalExpr(a, env));
          if (args.length === 1 && typeof args[0] === 'number') return new Array(args[0]);
          return args;
        }
        throw new JsAbort('new ' + (callee.name || callee.type));
      }
      case 'ParenthesizedExpression':
        return this.evalExpr(node.expression, env);
      default:
        throw new JsAbort('unsupported expression ' + node.type);
    }
  }

  callValue(fnVal, self, args) {
    if (fnVal && typeof fnVal === 'object' && fnVal.__closure) {
      const fn = fnVal.node;
      const scope = Object.create(fnVal.env);
      scope.arguments = args;
      // Named function expression binds its own name inside its scope.
      if (fn.type === 'FunctionExpression' && fn.id) scope[fn.id.name] = fnVal;
      const params = fn.params;
      for (let i = 0; i < params.length; i++) {
        const p = params[i];
        if (p.type === 'RestElement') { this.bindPattern(p.argument, scope, args.slice(i), false); break; }
        this.bindPattern(p, scope, args[i], false);
      }
      if (fn.type === 'ArrowFunctionExpression' && fn.expression) {
        return this.evalExpr(fn.body, scope);
      }
      const body = fn.body;
      if (body.type === 'BlockStatement') {
        const inner = Object.create(scope);
        this.hoistVar(body.body, inner);
        this.hoistFunctions(body.body, inner);
        const sig = this.execBlock(body.body, inner);
        return sig && sig.type === 'return' ? sig.value : undefined;
      }
      return this.evalExpr(body, scope);
    }
    if (typeof fnVal === 'function' && ALLOWED_HOST.has(fnVal)) {
      // Decoders may build local arrays freely, but must not mutate an array
      // that belongs to the program environment during a fold: the env is
      // reused across every replacement and must stay as declared.
      if (MUTATORS.has(fnVal) && self && typeof self === 'object' && self[ENV_ARR]) {
        throw new JsAbort('mutation of program array during fold');
      }
      return fnVal.apply(self, args);
    }
    throw new JsAbort('call to non-whitelisted value');
  }

  /** Evaluate a standalone expression in the interpreter's global env. */
  evalInGlobal(node) {
    return this.evalExpr(node, this.global);
  }

  /**
   * Load the program's top-level declarations into the global environment:
   * functions, var/let/const with literal/function/array/object initialisers,
   * and top-level IIFE/assignment statements that only touch those bindings.
   * Anything that fails is skipped rather than aborting the load.
   */
  loadProgram(ast) {
    const body = ast.body;
    this.hoistVar(body.filter(s => s.type === 'VariableDeclaration'), this.global);
    this.hoistFunctions(body, this.global);
    for (const s of body) {
      try {
        if (s.type === 'VariableDeclaration') {
          for (const d of s.declarations) {
            if (!d.init) continue;
            if (d.init.type === 'FunctionExpression' || d.init.type === 'ArrowFunctionExpression') {
              this.bindPattern(d.id, this.global, makeClosure(d.init, this.global, d.init.type === 'ArrowFunctionExpression'), false);
            } else {
              // Per-declarator: an initialiser that cannot be evaluated leaves the
              // binding UNBOUND (not undefined) so folds never see a fake value.
              try {
                const v = this.evalExpr(d.init, this.global);
                this.assignPattern(d.id, this.global, v);
              } catch (err) {
                this.unbindPattern(d.id, this.global);
                throw err;
              }
            }
          }
        } else if (s.type === 'ExpressionStatement') {
          const e = s.expression;
          // Rotation IIFEs and state assignments at top level.
          const isIife = e.type === 'CallExpression' && (e.callee.type === 'FunctionExpression' || e.callee.type === 'ArrowFunctionExpression' || (e.callee.type === 'UnaryExpression' && e.callee.argument.type === 'FunctionExpression'));
          if (isIife) this.evalExpr(e, this.global);
          else if (e.type === 'AssignmentExpression' && e.left.type === 'Identifier') this.evalExpr(e, this.global);
        }
      } catch (err) {
        // A statement that needs the host (document, window, ...) is simply
        // not part of the pure environment. Keep the bindings we already have.
      }
    }
    // Tag arrays owned by the environment so folding cannot mutate them.
    for (const key of Object.keys(this.global)) {
      const v = this.global[key];
      if (Array.isArray(v)) {
        try { Object.defineProperty(v, ENV_ARR, { value: true, enumerable: false }); } catch (e) { /* frozen */ }
      }
    }
    return this.global;
  }
}

function applyBinary(op, l, r) {
  switch (op) {
    case '+': return l + r;
    case '-': return l - r;
    case '*': return l * r;
    case '/': return l / r;
    case '%': return l % r;
    case '**': return l ** r;
    case '<<': return l << r;
    case '>>': return l >> r;
    case '>>>': return l >>> r;
    case '&': return l & r;
    case '|': return l | r;
    case '^': return l ^ r;
    case '==': return l == r; // eslint-disable-line eqeqeq
    case '!=': return l != r; // eslint-disable-line eqeqeq
    case '===': return l === r;
    case '!==': return l !== r;
    case '<': return l < r;
    case '<=': return l <= r;
    case '>': return l > r;
    case '>=': return l >= r;
    case 'in': return l in Object(r);
    case 'instanceof': return false;
    default: throw new JsAbort('binary ' + op);
  }
}

/** Is a node a primitive literal (safe to print back as a literal)? */
function isPrimitiveLiteral(node) {
  if (!node || node.type !== 'Literal') return false;
  if (node.regex || node.bigint) return false;
  return typeof node.value === 'string' || typeof node.value === 'number' || typeof node.value === 'boolean' || node.value === null;
}

function literalNode(value) {
  if (typeof value === 'number' && !Number.isFinite(value)) {
    if (Number.isNaN(value)) return { type: 'Identifier', name: 'NaN' };
    return { type: 'UnaryExpression', operator: '-', prefix: true, argument: { type: 'Identifier', name: 'Infinity' } };
  }
  if (value === undefined) return { type: 'UnaryExpression', operator: 'void', prefix: true, argument: { type: 'Literal', value: 0 } };
  return { type: 'Literal', value };
}

function nodeHasSideEffects(node) {
  let bad = false;
  const check = (n) => {
    if (!n || typeof n !== 'object' || bad) return;
    if (n.type === 'CallExpression' || n.type === 'NewExpression' || n.type === 'AssignmentExpression' || n.type === 'UpdateExpression' || n.type === 'AwaitExpression' || n.type === 'YieldExpression' || n.type === 'TaggedTemplateExpression') { bad = true; return; }
    for (const k of Object.keys(n)) {
      if (k === 'type' || k === 'start' || k === 'end') continue;
      const v = n[k];
      if (v && typeof v === 'object') check(v);
    }
  };
  check(node);
  return bad;
}

module.exports = {
  parseJs, generateJs, Interp, JsThrow, JsAbort, MAX_STEPS,
  isPrimitiveLiteral, literalNode, isNode, nodeHasSideEffects, applyBinary,
};
