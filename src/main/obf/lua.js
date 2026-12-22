'use strict';
// Lua source reader: normalizes layout, decodes string escapes in a side
// reading aid, and folds constant `..` string concatenations. It never
// invents statements and reports what it could not fold.

const KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function', 'goto', 'if',
  'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while',
]);

function tokenizeLua(src) {
  const toks = [];
  let i = 0;
  const n = src.length;
  let line = 1;
  const isName = c => /[A-Za-z_\u0080-\uffff]/.test(c);
  const isNamePart = c => /[A-Za-z0-9_\u0080-\uffff]/.test(c);
  const longBracket = (p) => {
    if (src[p] !== '[') return null;
    let q = p + 1;
    while (src[q] === '=') q++;
    if (src[q] !== '[') return null;
    const eq = q - p - 1;
    const close = ']' + '='.repeat(eq) + ']';
    const end = src.indexOf(close, q + 1);
    return { eq, bodyStart: q + 1, end: end < 0 ? n : end, after: end < 0 ? n : end + close.length };
  };
  while (i < n) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v') { i++; continue; }
    if (c === '-' && src[i + 1] === '-') {
      const lb = longBracket(i + 2);
      if (lb) {
        for (let k = i; k < lb.after; k++) if (src[k] === '\n') line++;
        toks.push({ type: 'comment', value: src.slice(i, lb.after), start: i, end: lb.after, line });
        i = lb.after;
        continue;
      }
      let e = src.indexOf('\n', i);
      if (e < 0) e = n;
      toks.push({ type: 'comment', value: src.slice(i, e), start: i, end: e, line });
      i = e;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      let raw = '';
      let closed = false;
      while (j < n) {
        const d = src[j];
        if (d === '\\') {
          if (src[j + 1] === '\n') line++;
          raw += d + (src[j + 1] || '');
          j += 2;
          continue;
        }
        if (d === c) { closed = true; j++; break; }
        if (d === '\n') break;
        raw += d;
        j++;
      }
      toks.push({ type: closed ? 'string' : 'unknown', quote: c, raw, start: i, end: j, line });
      i = j;
      continue;
    }
    if (c === '[') {
      const lb = longBracket(i);
      if (lb) {
        const raw = src.slice(lb.bodyStart, lb.end);
        for (let k = i; k < lb.after; k++) if (src[k] === '\n') line++;
        toks.push({ type: 'longstring', raw, start: i, end: lb.after, line });
        i = lb.after;
        continue;
      }
    }
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] || ''))) {
      const m = /^(0[xX][0-9a-fA-F]*(?:\.[0-9a-fA-F]*)?(?:[pP][+-]?\d+)?|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)/.exec(src.slice(i));
      const v = m ? m[0] : c;
      toks.push({ type: 'number', value: v, start: i, end: i + v.length, line });
      i += v.length;
      continue;
    }
    if (isName(c)) {
      let j = i + 1;
      while (j < n && isNamePart(src[j])) j++;
      const v = src.slice(i, j);
      toks.push({ type: KEYWORDS.has(v) ? 'keyword' : 'name', value: v, start: i, end: j, line });
      i = j;
      continue;
    }
    const three = src.slice(i, i + 3);
    const two = src.slice(i, i + 2);
    if (['...', '..=', '//=', '<<=', '>>='].includes(three.slice(0, 3)) && src.slice(i, i + 3).length === 3 && (three === '...' || three === '..=')) {
      toks.push({ type: 'op', value: three, start: i, end: i + 3, line });
      i += 3;
      continue;
    }
    if (['..', '==', '~=', '<=', '>=', '::', '//', '<<', '>>', '+=' , '-=', '*=', '/=', '%=', '^=', '&='].includes(two)) {
      toks.push({ type: 'op', value: two, start: i, end: i + 2, line });
      i += 2;
      continue;
    }
    toks.push({ type: 'op', value: c, start: i, end: i + 1, line });
    i++;
  }
  return toks;
}

function decodeLuaString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c !== '\\') { out += c; continue; }
    const d = raw[++i];
    if (d === undefined) break;
    const simple = { a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', '"': '"', "'": "'", '\n': '\n' };
    if (Object.prototype.hasOwnProperty.call(simple, d)) { out += simple[d]; continue; }
    if (d === 'x') {
      const h = raw.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(h)) { out += String.fromCharCode(parseInt(h, 16)); i += 2; continue; }
    }
    if (d === 'z') {
      while (i + 1 < raw.length && /\s/.test(raw[i + 1])) i++;
      continue;
    }
    if (d === 'u') {
      const m = /^\{([0-9a-fA-F]+)\}/.exec(raw.slice(i + 1));
      if (m) { out += String.fromCodePoint(parseInt(m[1], 16)); i += m[0].length; continue; }
    }
    if (/[0-9]/.test(d)) {
      const m = /^\d{1,3}/.exec(raw.slice(i));
      const code = parseInt(m[0], 10);
      out += String.fromCharCode(code & 0xff);
      i += m[0].length - 1;
      continue;
    }
    out += '\\' + d;
  }
  return out;
}

function luaQuote(s) {
  return JSON.stringify(s).replace(/\\u2028/g, '\\u2028').replace(/\\u2029/g, '\\u2029');
}

/**
 * Render Lua source as readable, indented code. Constant string `..` chains
 * are folded when every operand is a literal; everything else stays verbatim.
 */
function readableLua(source) {
  const toks = tokenizeLua(String(source || ''));
  const stats = { tokens: toks.length, stringsDecoded: 0, stringsFolded: 0, comments: 0, balanced: true };
  const code = [];
  // Fold adjacent string .. string tokens (comments between are kept aside).
  const out = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (t.type === 'comment') { stats.comments++; out.push(t); continue; }
    if (t.type === 'string' || t.type === 'longstring') {
      let value = t.type === 'string' ? decodeLuaString(t.raw) : (t.raw[0] === '\n' ? t.raw.slice(1) : t.raw);
      if (t.type === 'string') stats.stringsDecoded++;
      let j = i + 1;
      let kept = [];
      let count = 0;
      while (j < toks.length) {
        const op = toks[j];
        if (op.type !== 'op' || op.value !== '..') break;
        const nx = toks[j + 1];
        if (!nx || (nx.type !== 'string' && nx.type !== 'longstring')) break;
        value += nx.type === 'string' ? decodeLuaString(nx.raw) : (nx.raw[0] === '\n' ? nx.raw.slice(1) : nx.raw);
        if (nx.type === 'string') stats.stringsDecoded++;
        count++;
        j += 2;
      }
      if (count) stats.stringsFolded += count;
      out.push({ type: 'string', folded: count > 0, value, line: t.line });
      if (kept.length) { /* comments are emitted in order; folding skips only pure tokens */ }
      i = j - 1;
      continue;
    }
    out.push(t);
  }

  let depth = 0;
  let lineBuf = '';
  let paren = 0;
  let funcHeader = false;
  let prev = null;
  const flush = () => {
    if (lineBuf.trim()) code.push('  '.repeat(Math.max(0, depth)) + lineBuf.trim());
    lineBuf = '';
  };
  const noSpaceBefore = new Set([')', ']', '}', ',', ';', ':', '.', '(', '[']);
  const noSpaceAfter = new Set(['(', '[', '.', ':', '#']);
  const spaceAfter = new Set([',']);
  const starts = new Set(['local', 'if', 'for', 'while', 'return', 'break', 'goto', 'repeat', 'function', 'do', '::']);
  const continuation = new Set([')', ']', '}', ',', ';', '.', ':', '[', '(', 'end', 'else', 'elseif', 'until']);
  const append = (t, text) => {
    if (!lineBuf) { lineBuf = text; return; }
    const w = t.type === 'op' || t.type === 'keyword' ? t.value : null;
    const pw = prev && (prev.type === 'op' || prev.type === 'keyword') ? prev.value : null;
    const needSpace = !(t.type === 'op' && noSpaceBefore.has(w)) &&
      !(pw && noSpaceAfter.has(pw)) &&
      !(t.type === 'op' && w === ',') &&
      !(t.type === 'op' && w === ';');
    const forceSpace = pw && spaceAfter.has(pw);
    lineBuf += ((needSpace || forceSpace) ? ' ' : '') + text;
  };
  for (let idx = 0; idx < out.length; idx++) {
    const t = out[idx];
    const w = t.value;
    if (t.type === 'comment') {
      flush();
      code.push('  '.repeat(Math.max(0, depth)) + t.value);
      prev = null;
      continue;
    }
    // A line holding only `end` finishes before the next statement starts.
    if (/^(end|until\s.+)$/.test(lineBuf.trim()) && !(t.type === 'op' && continuation.has(w)) && !(t.type === 'keyword' && continuation.has(w))) {
      flush();
    }
    if (w === 'end' || w === 'until') {
      flush();
      depth = Math.max(0, depth - 1);
      lineBuf = w;
      prev = t;
      continue;
    }
    if (w === 'else' || w === 'elseif') {
      flush();
      depth = Math.max(0, depth - 1);
      lineBuf = w;
      prev = t;
      if (w === 'else') { flush(); depth++; prev = null; }
      continue;
    }
    if (t.type === 'keyword' && starts.has(w)) {
      const allowInline = w === 'function' && (
        lineBuf === 'local' || lineBuf.trim().endsWith('=') || (prev && ['=', ',', '(', '{', 'return'].includes(prev.value)));
      if (w === 'function' && allowInline) {
        append(t, 'function');
        funcHeader = true;
        prev = t;
        continue;
      }
      if (w === 'do' && !/^(for|while)\b/.test(lineBuf.trim())) {
        // standalone `do ... end` block
        flush();
        lineBuf = 'do';
        flush();
        depth++;
        prev = null;
        continue;
      }
      if (w === 'function' && lineBuf.trim() && !/(=|,|\()$/.test(lineBuf.trim())) flush();
      else if (w !== 'function' && lineBuf.trim()) flush();
      append(t, w);
      if (w === 'function') funcHeader = true;
      if (w === 'repeat') { flush(); depth++; prev = null; continue; }
      prev = t;
      continue;
    }
    if (t.type === 'op') {
      if (w === '(') paren++;
      if (w === ')') paren = Math.max(0, paren - 1);
      if (w === ';') {
        if (lineBuf.trim()) flush();
        prev = null;
        continue;
      }
      append(t, w);
      if (w === ')' && funcHeader && paren === 0) {
        flush();
        depth++;
        funcHeader = false;
        prev = null;
        continue;
      }
      prev = t;
      continue;
    }
    if (t.type === 'keyword' && (w === 'then' || w === 'do')) {
      append(t, w);
      flush();
      depth++;
      prev = null;
      continue;
    }
    append(t, t.type === 'string' ? luaQuote(t.value) : (t.type === 'longstring' ? '[[' + t.value + ']]' : w));
    prev = t;
  }
  if (lineBuf.trim()) flush();
  // Balance check on block keywords counted by the formatter.
  let opens = 0, closes = 0;
  for (const t of out) {
    if (t.type !== 'keyword') continue;
    if (t.value === 'function' || t.value === 'then' || t.value === 'do' || t.value === 'repeat') opens++;
    if (t.value === 'end' || t.value === 'until') closes++;
  }
  if (opens !== closes) stats.balanced = false;
  return { code: code.join('\n') + '\n', stats };
}

module.exports = { readableLua, tokenizeLua, decodeLuaString };
