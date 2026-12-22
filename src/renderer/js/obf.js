/* ============================================================================
   obf.js - Obf tab: protect any supported file.

   JavaScript gets AST-level obfuscation with light/medium/strong profiles
   (scope-aware renaming, encoded string arrays, boolean/number encoding,
   opaque dead branches, control-flow flattening) and optional sandboxed
   equivalence verification. Lua gets identifier renaming. Every other
   supported kind is packed into a SMOB vault (deflateRaw + keyed XOR + CRC32)
   with a self-decoding stub. Outputs land in a fresh folder; sources are
   never modified.
   ========================================================================== */
(function (P) {
  'use strict';

  const M = (P.modules = P.modules || {});
  const { h, $, $$, toast, icon } = P.dom;

  const CHUNK = 800;

  const PROFILE_TEXT = {
    light: 'Renames locals, encodes string literals into a plain lookup array and writes numbers in hex. Control flow is untouched.',
    medium: 'Adds boolean encoding and opaque dead branches around the encoded string array.',
    strong: 'Renames top-level names too, XOR-encodes the rotated string array, splits number literals and flattens function bodies into a switch dispatcher.',
  };

  const S = {
    mounted: false,
    root: null,
    filePath: null,
    fileName: null,
    profile: 'medium',
    state: 'idle', // idle | running | done | error
    result: null,
    activeOut: null,
    viewer: { name: null, totalLines: 0, endLine: 0, loading: false, seq: 0 },
  };

  const STATE_LABEL = { idle: 'IDLE', running: 'OBFUSCATING', done: 'DONE', error: 'ERROR' };

  /* --------------------------------------------------------------- helpers */

  function fmtInt(n) {
    return typeof n === 'number' ? n.toLocaleString('en-US') : (n == null ? '-' : String(n));
  }

  function fmtSize(b) {
    if (b == null) return '-';
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  }

  function setState(state, msg) {
    S.state = state;
    const pill = S.root ? $('#obf-status', S.root) : null;
    if (pill) {
      pill.textContent = STATE_LABEL[state] || String(state).toUpperCase();
      pill.dataset.state = state;
    }
    const text = S.root ? $('#obf-status-text', S.root) : null;
    if (text && msg) text.textContent = msg;
  }

  /* ------------------------------------------------------------------- UI */

  function buildUI(root) {
    root.innerHTML = '';
    const page = h('div', { class: 'obf-page' });

    /* ---- hero ---- */
    page.appendChild(h('header', { class: 'obf-hero' },
      h('div', { class: 'obf-hero-main' },
        h('div', { class: 'obf-eyebrow' },
          h('span', { class: 'obf-eyebrow-dot' }),
          h('span', { text: 'OBFUSCATE \u00b7 ENCODE \u00b7 VERIFY' }),
        ),
        h('h1', { class: 'obf-title' },
          h('span', { text: 'O' }),
          h('span', { class: 'accent', text: 'bf' }),
        ),
        h('p', { class: 'obf-lede', text: 'Make a file hard to read back. JavaScript is rewritten at the AST level with scope-aware renaming, encoded strings, opaque branches and flattened control flow, then verified by executing both versions in a sandboxed interpreter. Lua gets renamed identifiers. Containers and binaries are sealed into a SMOB vault with a self-decoding stub.' }),
      ),
      h('div', { class: 'obf-hero-side' },
        h('span', { class: 'obf-status', id: 'obf-status', dataset: { state: 'idle' }, text: 'IDLE' }),
        h('div', { class: 'obf-status-text', id: 'obf-status-text', text: 'Drop a file or click Browse to begin.' }),
      ),
    ));

    /* ---- run card ---- */
    page.appendChild(h('section', { class: 'card obf-run' },
      h('div', { class: 'obf-run-grid' },
        h('div', { class: 'obf-source' },
          h('div', { class: 'obf-block-head' },
            h('div', { class: 'card-icon', html: icon('lock', 15) }),
            h('div', { class: 'obf-block-head-text' },
              h('div', { class: 'card-title', text: 'Source file' }),
              h('div', { class: 'card-sub', text: 'JS/MJS/CJS and Lua get source transforms; every other kind becomes a vault' }),
            ),
            h('div', { class: 'obf-block-actions' },
              h('button', { class: 'btn btn-sm btn-primary', id: 'obf-browse' },
                h('span', { html: icon('folder', 13) }),
                h('span', { text: 'Browse' }),
              ),
              h('button', { class: 'btn btn-sm btn-ghost', id: 'obf-clear' },
                h('span', { html: icon('trash', 13) }),
                h('span', { text: 'Clear' }),
              ),
            ),
          ),
          h('div', { class: 'obf-drop', id: 'obf-drop' },
            h('div', { class: 'obf-drop-icon', html: icon('file-text', 26) }),
            h('div', { class: 'obf-drop-text' },
              h('div', { class: 'obf-drop-title', id: 'obf-drop-title', text: 'Drop any file here' }),
              h('div', { class: 'obf-drop-sub', id: 'obf-drop-sub', text: 'or click Browse above' }),
            ),
            h('div', { class: 'obf-drop-name', id: 'obf-file-name', text: 'No file selected' }),
          ),
          h('div', { class: 'obf-profiles' },
            h('div', { class: 'obf-profiles-head', text: 'JavaScript profile' }),
            h('div', { class: 'obf-profile-row', id: 'obf-profile-row' },
              ...['light', 'medium', 'strong'].map(p => h('button', {
                class: 'obf-profile-btn' + (p === S.profile ? ' active' : ''),
                dataset: { profile: p },
                text: p,
                onclick: () => selectProfile(p),
              })),
            ),
            h('div', { class: 'obf-profile-note', id: 'obf-profile-note', text: PROFILE_TEXT[S.profile] }),
          ),
          h('div', { class: 'obf-hint', text: 'Vault packaging rewrites nothing inside a binary or archive; it wraps the whole file. Output goes to a new temp folder and originals are never modified.' }),
          h('div', { class: 'obf-run-actions' },
            h('button', { class: 'btn btn-primary', id: 'obf-run' },
              h('span', { html: icon('play', 13) }),
              h('span', { text: 'Obfuscate' }),
            ),
            h('button', { class: 'btn btn-ghost', id: 'obf-open-folder', disabled: true },
              h('span', { html: icon('folder', 13) }),
              h('span', { text: 'Open output folder' }),
            ),
          ),
        ),
        h('aside', { class: 'obf-flow' },
          h('div', { class: 'obf-flow-title', text: 'Pipeline' }),
          h('ol', { class: 'obf-flow-list', id: 'obf-flow' }),
          h('div', { class: 'obf-flow-note', text: 'A JavaScript run is only marked verified when the original and the obfuscated program produce identical sandboxed output.' }),
        ),
      ),
    ));

    /* ---- metrics ---- */
    page.appendChild(h('section', { class: 'obf-metrics', id: 'obf-metrics' }));

    /* ---- detected / transform ---- */
    page.appendChild(h('section', { class: 'card obf-detect' },
      h('div', { class: 'obf-block-head' },
        h('div', { class: 'card-icon', html: icon('layers', 15) }),
        h('div', { class: 'obf-block-head-text' },
          h('div', { class: 'card-title', text: 'Transform and verification' }),
          h('div', { class: 'card-sub', text: 'What was changed and how it was checked' }),
        ),
      ),
      h('div', { class: 'obf-detect-body', id: 'obf-info' },
        h('div', { class: 'obf-hint', text: 'Nothing transformed yet.' }),
      ),
    ));

    /* ---- output ---- */
    page.appendChild(h('section', { class: 'card obf-output' },
      h('div', { class: 'obf-block-head' },
        h('div', { class: 'card-icon', html: icon('code', 15) }),
        h('div', { class: 'obf-block-head-text' },
          h('div', { class: 'card-title', text: 'Output' }),
          h('div', { class: 'card-sub', text: 'Preview every generated file' }),
        ),
      ),
      h('div', { class: 'obf-work' },
        h('div', { class: 'obf-outlist', id: 'obf-outlist' }, emptyList()),
        h('div', { class: 'obf-viewer', id: 'obf-viewer' }, emptyViewer()),
      ),
      h('div', { class: 'obf-outdir', id: 'obf-outdir', text: 'No output folder yet.' }),
    ));

    root.appendChild(page);
    S.root = root;
    renderFlow(null);
    renderMetrics(null);
    wire();
  }

  function emptyList() {
    return h('div', { class: 'obf-empty obf-empty-sm' },
      h('div', { class: 'obf-empty-icon', html: icon('box', 20) }),
      h('div', { class: 'obf-empty-title', text: 'No outputs yet' }),
      h('div', { class: 'obf-empty-sub', text: 'Run Obfuscate to generate protected files.' }),
    );
  }

  function emptyViewer() {
    return h('div', { class: 'obf-empty' },
      h('div', { class: 'obf-empty-icon', html: icon('lock', 22) }),
      h('div', { class: 'obf-empty-title', text: 'Nothing open' }),
      h('div', { class: 'obf-empty-sub', text: 'Select an output file on the left to read it here.' }),
    );
  }

  function wire() {
    const drop = $('#obf-drop', S.root);
    if (drop) {
      drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('drag'); });
      drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
      drop.addEventListener('drop', e => {
        e.preventDefault();
        drop.classList.remove('drag');
        const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (!f) return;
        const p = (window.seMenu && window.seMenu.getPathForFile) ? window.seMenu.getPathForFile(f) : (f.path || '');
        if (!p) {
          toast({ type: 'info', title: 'Use Browse', message: 'Could not read the dropped file path. Please use Browse.', timeout: 4000 });
          return;
        }
        acceptFile(p, f.name);
      });
    }
    $('#obf-browse', S.root).addEventListener('click', browse);
    $('#obf-clear', S.root).addEventListener('click', clearAll);
    $('#obf-run', S.root).addEventListener('click', runObf);
    $('#obf-open-folder', S.root).addEventListener('click', openFolder);
  }

  function selectProfile(p) {
    if (!PROFILE_TEXT[p]) return;
    S.profile = p;
    if (!S.root) return;
    for (const b of $$('.obf-profile-btn', S.root)) b.classList.toggle('active', b.dataset.profile === p);
    const note = $('#obf-profile-note', S.root);
    if (note) note.textContent = PROFILE_TEXT[p];
  }

  /* ------------------------------------------------------------------ flow */

  function flowList(steps) {
    const list = S.root ? $('#obf-flow', S.root) : null;
    if (!list) return;
    list.innerHTML = '';
    for (const step of steps) {
      list.appendChild(h('li', { class: 'obf-flow-step', dataset: { state: step.state } },
        h('span', { class: 'obf-flow-dot' }),
        h('span', { class: 'obf-flow-label', text: step.label }),
        h('span', { class: 'obf-flow-value', text: step.value, title: step.value }),
      ));
    }
  }

  function renderFlow(res) {
    if (!res) {
      flowList([
        { label: 'Detect', state: 'pending', value: 'format of the source' },
        { label: 'Transform', state: 'pending', value: 'AST obfuscation or vault' },
        { label: 'Verify', state: 'pending', value: 'sandbox equivalence' },
        { label: 'Report', state: 'pending', value: 'outputs and stats' },
      ]);
      return;
    }
    const k = res.kind;
    const jsLike = k === 'js' || k === 'javascript' || (res.transform || '').startsWith('JavaScript');
    const luaLike = k === 'lua' && (res.transform || '').indexOf('Lua') === 0;
    const ver = res.verification;
    flowList([
      { label: 'Detect', state: 'ok', value: `${res.label || k}` },
      { label: 'Transform', state: 'ok', value: jsLike ? `AST obfuscation (${res.profile})` : luaLike ? 'Lua rename + vault' : 'SMOB vault envelope' },
      { label: 'Verify', state: jsLike ? (ver && ver.verified ? 'ok' : (ver ? 'err' : 'warn')) : 'skip', value: jsLike ? (ver ? (ver.verified ? 'verified - identical output' : 'not identical: ' + (ver.reason || 'see report')) : 'not verified') : 'not applicable' },
      { label: 'Report', state: 'ok', value: `${(res.outputs || []).length} output file${(res.outputs || []).length === 1 ? '' : 's'} written` },
    ]);
  }

  function metricTile(label, value, sub, tone) {
    return h('div', { class: 'obf-metric', dataset: tone ? { tone } : {} },
      h('div', { class: 'obf-metric-label', text: label }),
      h('div', { class: 'obf-metric-value', text: value == null ? '-' : String(value), title: value == null ? '' : String(value) }),
      h('div', { class: 'obf-metric-sub', text: sub || '' }),
    );
  }

  function renderMetrics(res) {
    const box = S.root ? $('#obf-metrics', S.root) : null;
    if (!box) return;
    box.innerHTML = '';
    if (!res) {
      for (const l of ['Input', 'Output', 'Ratio', 'Renames', 'Strings', 'Verify']) box.appendChild(metricTile(l, '-', ''));
      return;
    }
    const m = res.metrics || {};
    const st = res.stats || {};
    const ratio = (m.inputBytes && m.outputBytes) ? (m.outputBytes / m.inputBytes).toFixed(2) + 'x' : (m.ratio ? m.ratio + 'x' : '-');
    const ver = res.verification;
    const verTone = ver ? (ver.verified ? 'ok' : 'err') : null;
    box.appendChild(metricTile('Input', fmtSize(m.inputBytes), res.sourceName || 'source'));
    box.appendChild(metricTile('Output', fmtSize(m.outputBytes), `${fmtInt(m.durationMs)} ms`));
    box.appendChild(metricTile('Ratio', ratio, 'output / input'));
    box.appendChild(metricTile('Renames', fmtInt(m.renames || 0), 'identifiers renamed'));
    box.appendChild(metricTile('Strings', fmtInt(m.stringsEncoded || 0), `${fmtInt(st.stringArrayLength || 0)} array slots`));
    box.appendChild(metricTile('Verify', ver ? (ver.verified ? 'PASS' : 'FAIL') : 'n/a', ver ? (ver.reason || 'sandboxed run') : 'not a JS run', verTone));
  }

  function renderInfo(res) {
    const box = S.root ? $('#obf-info', S.root) : null;
    if (!box) return;
    box.innerHTML = '';
    if (!res) { box.appendChild(h('div', { class: 'obf-hint', text: 'Nothing transformed yet.' })); return; }
    const st = res.stats || {};
    const rows = [
      ['input', `${res.sourceName} (${fmtSize(res.metrics.inputBytes)})`],
      ['kind', res.label || res.kind],
      ['profile', res.profile],
      ['transform', res.transform || '-'],
    ];
    if (res.verification) {
      rows.push(['verification', `${res.verification.verified ? 'verified' : 'not verified'} \u2014 ${res.verification.reason || 'no reason recorded'}`]);
    } else {
      rows.push(['verification', 'not applicable to this transform']);
    }
    if (st.stringXorKey != null) rows.push(['string array', `${st.stringArrayLength || 0} entries, rotated by ${st.stringRotation || 0}, XOR key 0x${Number(st.stringXorKey).toString(16)}`]);
    else if (st.stringArrayLength != null) rows.push(['string array', `${st.stringArrayLength} entries, rotated by ${st.stringRotation || 0}`]);
    rows.push(['stats', `${fmtInt(st.booleansEncoded || 0)} booleans, ${fmtInt(st.numbersEncoded || 0)} numbers, ${fmtInt(st.opaqueBranches || 0)} opaque branches, ${fmtInt(st.flattenedFunctions || 0)} flattened functions`]);
    if (st.outputBytes != null) rows.push(['sizes', `input ${fmtInt(st.inputBytes)} B, output ${fmtInt(st.outputBytes)} B`]);
    if (st.vaultBytes != null) rows.push(['vault', `${fmtInt(st.vaultBytes)} B vault payload`]);
    const grid = h('div', { class: 'obf-detect-grid' });
    for (const [k, v] of rows) {
      grid.appendChild(h('div', { class: 'obf-detect-k', text: k }));
      grid.appendChild(h('div', { class: 'obf-detect-v', text: v }));
    }
    box.appendChild(grid);
  }

  /* ------------------------------------------------------------------- run */

  function acceptFile(p, name) {
    S.filePath = p;
    S.fileName = name || p.split(/[\\/]/).pop();
    const drop = $('#obf-drop', S.root);
    if (drop) drop.classList.add('has-file');
    const title = $('#obf-drop-title', S.root);
    if (title) title.textContent = 'File ready';
    const sub = $('#obf-drop-sub', S.root);
    if (sub) sub.textContent = 'Pick a profile for JS, then click Obfuscate';
    const label = $('#obf-file-name', S.root);
    if (label) label.textContent = S.fileName;
    setState('idle', `Selected: ${S.fileName}. Click Obfuscate.`);
  }

  async function browse() {
    if (!window.seMenu || !window.seMenu.obf) return;
    try {
      const res = await window.seMenu.obf.pick();
      if (res && res.path) acceptFile(res.path, res.name);
    } catch (e) {
      toast({ type: 'error', title: 'Browse failed', message: e.message, timeout: 5000 });
    }
  }

  function clearAll() {
    S.filePath = null;
    S.fileName = null;
    S.result = null;
    S.activeOut = null;
    S.viewer = { name: null, totalLines: 0, endLine: 0, loading: false, seq: S.viewer.seq + 1 };
    if (!S.root) return;
    const drop = $('#obf-drop', S.root);
    if (drop) drop.classList.remove('has-file');
    const title = $('#obf-drop-title', S.root);
    if (title) title.textContent = 'Drop any file here';
    const sub = $('#obf-drop-sub', S.root);
    if (sub) sub.textContent = 'or click Browse above';
    const label = $('#obf-file-name', S.root);
    if (label) label.textContent = 'No file selected';
    const list = $('#obf-outlist', S.root);
    if (list) { list.innerHTML = ''; list.appendChild(emptyList()); }
    const viewer = $('#obf-viewer', S.root);
    if (viewer) { viewer.innerHTML = ''; viewer.appendChild(emptyViewer()); }
    const outdir = $('#obf-outdir', S.root);
    if (outdir) outdir.textContent = 'No output folder yet.';
    const ofb = $('#obf-open-folder', S.root);
    if (ofb) { ofb.disabled = true; ofb.dataset.path = ''; }
    renderFlow(null);
    renderMetrics(null);
    renderInfo(null);
    setState('idle', 'Drop a file or click Browse to begin.');
  }

  async function runObf() {
    if (!S.filePath) {
      toast({ type: 'error', title: 'No file', message: 'Drop a file or click Browse first.', timeout: 4000 });
      return;
    }
    const btn = $('#obf-run', S.root);
    if (btn) btn.disabled = true;
    try {
      setState('running', `Obfuscating ${S.fileName} with the ${S.profile} profile.`);
      await new Promise(r => setTimeout(r, 60));
      const res = await window.seMenu.obf.run({ filePath: S.filePath, profile: S.profile });
      if (!res || res.ok === false) {
        setState('error', (res && res.error) || 'obfuscation failed');
        toast({ type: 'error', title: 'Obfuscation failed', message: (res && res.error) || 'unknown error', timeout: 8000 });
        return;
      }
      open(res);
      if (res.verification && res.verification.verified === false) {
        toast({ type: 'warning', title: 'Verification failed', message: res.verification.reason || 'sandboxed output differs - try a lighter profile.', timeout: 7000 });
      }
    } catch (e) {
      setState('error', e.message);
      toast({ type: 'error', title: 'Obfuscation failed', message: e.message, timeout: 8000 });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function open(res) {
    if (!res || res.ok === false || !res.outDir) return;
    S.result = res;
    S.activeOut = null;
    S.viewer = { name: null, totalLines: 0, endLine: 0, loading: false, seq: S.viewer.seq + 1 };
    const ver = res.verification;
    setState('done', `Done. ${(res.outputs || []).length} files in ${fmtInt(res.metrics.durationMs)} ms${ver ? (ver.verified ? ' - verified.' : ' - verification failed.') : '.'}`);
    renderFlow(res);
    renderMetrics(res);
    renderInfo(res);
    const outdir = $('#obf-outdir', S.root);
    if (outdir) outdir.textContent = res.outDir;
    const ofb = $('#obf-open-folder', S.root);
    if (ofb) { ofb.disabled = false; ofb.dataset.path = res.outDir; }
    renderOutputs(res);
  }

  /* --------------------------------------------------------------- outputs */

  function outIcon(name) {
    if (/report\.json$/i.test(name)) return 'braces';
    if (/\.js$/i.test(name)) return 'code';
    if (/\.lua$/i.test(name)) return 'code';
    if (/\.(obf|vault)$/i.test(name)) return 'lock';
    return 'file-text';
  }

  function renderOutputs(res) {
    const list = S.root ? $('#obf-outlist', S.root) : null;
    if (!list) return;
    list.innerHTML = '';
    const outs = res.outputs || [];
    if (!outs.length) { list.appendChild(emptyList()); return; }
    for (const o of outs) {
      list.appendChild(h('div', {
        class: 'obf-outitem' + (S.activeOut === o.name ? ' active' : ''),
        dataset: { name: o.name },
        tabindex: '0',
        role: 'button',
        onclick: () => selectOutput(o),
        onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectOutput(o); } },
      },
        h('span', { class: 'obf-outicon', html: icon(outIcon(o.name), 13) }),
        h('span', { class: 'obf-outtext' },
          h('span', { class: 'obf-outname', text: o.name, title: o.name }),
          h('span', { class: 'obf-outmeta', text: `${o.role || 'output'} \u00b7 ${fmtSize(o.bytes)}` }),
        ),
      ));
    }
    const first = outs.find(o => /\.js$/i.test(o.name) && !/stub/.test(o.name)) || outs.find(o => !/report\.json$/.test(o.name)) || outs[0];
    if (first) selectOutput(first);
  }

  function markActiveOutput(name) {
    if (!S.root) return;
    for (const el of $$('.obf-outitem', S.root)) el.classList.toggle('active', el.dataset.name === name);
  }

  function selectOutput(o) {
    S.activeOut = o.name;
    markActiveOutput(o.name);
    S.viewer = { name: o.name, totalLines: 0, endLine: 0, loading: false, seq: S.viewer.seq + 1 };
    const box = S.root ? $('#obf-viewer', S.root) : null;
    if (!box) return;
    box.innerHTML = '';
    const bar = h('div', { class: 'obf-viewbar' },
      h('div', { class: 'obf-viewbar-left' },
        h('span', { class: 'obf-viewbar-icon', html: icon(outIcon(o.name), 14) }),
        h('div', { class: 'obf-viewbar-text' },
          h('div', { class: 'obf-viewbar-name', text: o.name, title: o.name }),
          h('div', { class: 'obf-viewbar-meta', text: `${o.role || 'output'} \u00b7 ${fmtSize(o.bytes)}` }),
        ),
      ),
      h('div', { class: 'obf-viewbar-actions' },
        h('button', { class: 'btn btn-xs btn-ghost', id: 'obf-copy-view' }, h('span', { html: icon('copy', 12) }), h('span', { text: 'Copy' })),
        h('button', { class: 'btn btn-xs btn-ghost', id: 'obf-save-as' }, h('span', { html: icon('save', 12) }), h('span', { text: 'Save as' })),
      ),
    );
    const body = h('div', { class: 'obf-vbody', id: 'obf-vbody' });
    const foot = h('div', { class: 'obf-vfoot', id: 'obf-vfoot', text: 'Loading...' });
    box.appendChild(bar);
    box.appendChild(body);
    box.appendChild(foot);
    $('#obf-copy-view', box).addEventListener('click', copyView);
    $('#obf-save-as', box).addEventListener('click', () => saveAsOutput(o));
    loadChunk(o, 1, { replace: true });
  }

  async function loadChunk(o, startLine, opts) {
    const op = opts || {};
    const body = S.root ? $('#obf-vbody', S.root) : null;
    const foot = S.root ? $('#obf-vfoot', S.root) : null;
    if (!body) return;
    const seq = S.viewer.seq;
    S.viewer.loading = true;
    if (op.replace) body.innerHTML = '';
    try {
      const res = await window.seMenu.obf.read({ path: o.path, startLine, maxLines: CHUNK });
      if (seq !== S.viewer.seq) return;
      if (!res || res.ok === false) {
        if (op.replace) body.appendChild(h('div', { class: 'obf-hint', style: 'padding:14px;', text: (res && res.error) || 'could not read file' }));
        if (foot) foot.textContent = (res && res.error) || 'read failed';
        return;
      }
      const frag = document.createDocumentFragment();
      for (const ln of (res.lines || [])) {
        frag.appendChild(h('div', { class: 'obf-vrow' },
          h('span', { class: 'obf-vline-n', text: String(ln.n) }),
          h('span', { class: 'obf-vline', text: ln.text === '' ? ' ' : ln.text }),
        ));
      }
      body.appendChild(frag);
      S.viewer.totalLines = res.totalLines || 0;
      S.viewer.endLine = res.endLine || 0;
      if (foot) {
        foot.innerHTML = '';
        foot.appendChild(h('span', { class: 'obf-vfoot-text', text: `Lines ${fmtInt(res.startLine)}-${fmtInt(res.endLine)} of ${fmtInt(res.totalLines)} \u00b7 ${fmtSize(res.totalBytes)}` }));
        if (res.hasMore) {
          foot.appendChild(h('button', {
            class: 'btn btn-xs btn-primary',
            text: `Load next ${CHUNK} lines`,
            onclick: () => { if (!S.viewer.loading) loadChunk(o, S.viewer.endLine + 1, { replace: false }); },
          }));
        }
      }
    } catch (e) {
      if (seq !== S.viewer.seq) return;
      if (foot) foot.textContent = 'read failed: ' + e.message;
    } finally {
      if (seq === S.viewer.seq) S.viewer.loading = false;
    }
  }

  async function copyView() {
    const body = S.root ? $('#obf-vbody', S.root) : null;
    if (!body) return;
    const rows = Array.from(body.querySelectorAll('.obf-vrow'));
    if (!rows.length) { toast({ type: 'info', title: 'Nothing to copy', message: 'No lines loaded.', timeout: 3000 }); return; }
    const text = rows.map(r => r.querySelector('.obf-vline').textContent).join('\n');
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        try { await navigator.clipboard.writeText(text); }
        catch (e) { fallbackCopy(text); }
      } else fallbackCopy(text);
      toast({ type: 'success', title: 'Copied', message: `${rows.length} lines copied.`, timeout: 2500 });
    } catch (e) {
      toast({ type: 'error', title: 'Copy failed', message: e.message, timeout: 4000 });
    }
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    if (!ok) throw new Error('clipboard unavailable');
  }

  async function saveAsOutput(o) {
    try {
      const res = await window.seMenu.obf.saveAs({ path: o.path, name: o.name });
      if (res && res.ok) toast({ type: 'success', title: 'Saved', message: res.savedTo, timeout: 4000 });
      else if (res && res.canceled) { /* user cancelled */ }
      else toast({ type: 'error', title: 'Save failed', message: (res && res.error) || 'unknown error', timeout: 4000 });
    } catch (e) {
      toast({ type: 'error', title: 'Save failed', message: e.message, timeout: 4000 });
    }
  }

  async function openFolder() {
    const btn = S.root ? $('#obf-open-folder', S.root) : null;
    const p = btn && btn.dataset.path;
    if (!p) return;
    try { await window.seMenu.obf.openFolder({ path: p }); }
    catch (e) { toast({ type: 'error', title: 'Open failed', message: e.message, timeout: 4000 }); }
  }

  /* ------------------------------------------------------------- lifecycle */

  function mount(container) {
    S.mounted = true;
    buildUI(container);
  }

  function unmount() {
    S.viewer.seq++;
    S.mounted = false;
    S.root = null;
  }

  M.obf = { mount, unmount, open, accept: (p, name) => acceptFile(p, name), profile: p => selectProfile(p) };

  /* ----------------------------------------------------------------- styles */

  const style = document.createElement('style');
  style.textContent = `
    .obf-page { display: flex; flex-direction: column; gap: var(--gap-section); }

    /* ---- hero ---- */
    .obf-hero { display: flex; align-items: flex-end; justify-content: space-between; gap: 24px; padding: 2px 2px 6px; flex-wrap: wrap; }
    .obf-hero-main { min-width: 0; }
    .obf-eyebrow { display: flex; align-items: center; gap: 7px; font-family: var(--font-mono); font-size: 0.58rem; letter-spacing: 0.16em; color: var(--text-3); text-transform: uppercase; }
    .obf-eyebrow-dot { width: 5px; height: 5px; border-radius: 50%; background: var(--acc-2); box-shadow: 0 0 10px var(--acc-2); }
    .obf-title { font-size: 1.95rem; font-weight: 700; letter-spacing: -0.035em; line-height: 1.02; margin: 7px 0 6px; }
    .obf-title .accent { background: var(--grad); -webkit-background-clip: text; background-clip: text; color: transparent; }
    .obf-lede { margin: 0; max-width: 660px; font-size: 0.74rem; line-height: 1.55; color: var(--text-2); }
    .obf-hero-side { display: flex; flex-direction: column; align-items: flex-end; gap: 7px; }
    .obf-status { font-family: var(--font-mono); font-size: 0.58rem; letter-spacing: 0.12em; text-transform: uppercase; padding: 4px 9px; border-radius: 999px; border: 1px solid var(--stroke-2); color: var(--text-2); background: rgba(255,255,255,0.03); white-space: nowrap; }
    .obf-status[data-state="done"], .obf-status[data-state="ok"] { border-color: rgba(99,180,141,0.42); color: #b7e3cd; background: rgba(99,180,141,0.10); }
    .obf-status[data-state="warn"] { border-color: rgba(207,167,94,0.45); color: #ecd9ae; background: rgba(207,167,94,0.10); }
    .obf-status[data-state="error"], .obf-status[data-state="err"] { border-color: rgba(212,127,127,0.45); color: #efc8c8; background: rgba(212,127,127,0.10); }
    .obf-status[data-state="running"] { border-color: var(--acc-line); color: var(--acc-3); background: var(--acc-soft); }
    .obf-status-text { font-family: var(--font-mono); font-size: 0.62rem; color: var(--text-3); max-width: 420px; text-align: right; line-height: 1.5; }

    /* ---- run card ---- */
    .obf-run .obf-run-grid { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(260px, 1fr); gap: 20px; padding: var(--space-card); }
    .obf-source { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
    .obf-block-head { display: flex; align-items: center; gap: 9px; padding: 11px var(--space-card) 8px; }
    .obf-run .obf-block-head { padding: 0; }
    .obf-block-head-text { min-width: 0; }
    .obf-block-actions { margin-left: auto; display: flex; gap: 7px; align-items: center; flex-wrap: wrap; }
    .obf-drop { display: flex; align-items: center; gap: 14px; padding: 18px; border: 1.5px dashed var(--stroke-2); border-radius: var(--r-lg); background: rgba(255,255,255,0.018); transition: border-color var(--t-fast) var(--ease), background var(--t-fast) var(--ease); cursor: default; }
    .obf-drop.drag { border-color: var(--acc-2); background: var(--acc-soft); }
    .obf-drop.has-file { border-style: solid; border-color: rgba(99,180,141,0.45); background: rgba(99,180,141,0.06); }
    .obf-drop-icon { display: grid; place-items: center; width: 46px; height: 46px; flex-shrink: 0; border-radius: 12px; border: 1px solid var(--stroke); background: rgba(255,255,255,0.035); color: var(--text-2); }
    .obf-drop.has-file .obf-drop-icon { color: #a7e0c0; border-color: rgba(99,180,141,0.35); }
    .obf-drop-text { min-width: 0; }
    .obf-drop-title { font-size: 0.84rem; font-weight: 620; letter-spacing: -0.01em; }
    .obf-drop-sub { font-size: 0.68rem; color: var(--text-3); margin-top: 2px; }
    .obf-drop-name { margin-left: auto; font-family: var(--font-mono); font-size: 0.66rem; color: var(--text-3); max-width: 38%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .obf-drop.has-file .obf-drop-name { color: #a7e0c0; }

    .obf-profiles { display: flex; flex-direction: column; gap: 7px; border: 1px solid var(--stroke); border-radius: var(--r-md); padding: 9px 11px; background: rgba(255,255,255,0.014); }
    .obf-profiles-head { font-size: 0.56rem; letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-3); }
    .obf-profile-row { display: flex; gap: 5px; }
    .obf-profile-btn { flex: 1; padding: 6px 10px; border-radius: 7px; border: 1px solid var(--stroke); background: rgba(255,255,255,0.025); color: var(--text-2); font-family: var(--font-mono); font-size: 0.64rem; letter-spacing: 0.06em; text-transform: uppercase; cursor: pointer; }
    .obf-profile-btn:hover { color: var(--text-1); }
    .obf-profile-btn.active { color: var(--acc-3); border-color: var(--acc-line); background: var(--acc-soft); }
    .obf-profile-note { font-size: 0.64rem; color: var(--text-3); line-height: 1.5; min-height: 2.9em; }
    .obf-hint { font-size: 0.68rem; color: var(--text-3); line-height: 1.55; }
    .obf-run-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: auto; }

    .obf-flow { border-left: 1px solid var(--stroke); padding-left: 18px; display: flex; flex-direction: column; gap: 10px; min-width: 0; }
    .obf-flow-title { font-size: 0.58rem; letter-spacing: 0.14em; text-transform: uppercase; color: var(--text-3); }
    .obf-flow-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px; }
    .obf-flow-step { display: grid; grid-template-columns: 12px 70px minmax(0, 1fr); align-items: center; gap: 8px; padding: 5px 0; font-size: 0.68rem; border-bottom: 1px solid rgba(255,255,255,0.035); }
    .obf-flow-step:last-child { border-bottom: none; }
    .obf-flow-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--stroke-3); justify-self: center; }
    .obf-flow-step[data-state="ok"] .obf-flow-dot { background: var(--ok); box-shadow: 0 0 8px rgba(99,180,141,0.55); }
    .obf-flow-step[data-state="warn"] .obf-flow-dot { background: var(--warn); box-shadow: 0 0 8px rgba(207,167,94,0.5); }
    .obf-flow-step[data-state="err"] .obf-flow-dot { background: var(--err); box-shadow: 0 0 8px rgba(212,127,127,0.5); }
    .obf-flow-step[data-state="skip"] .obf-flow-dot { background: transparent; border: 1px solid var(--stroke-3); }
    .obf-flow-label { color: var(--text-2); font-family: var(--font-mono); font-size: 0.62rem; letter-spacing: 0.04em; }
    .obf-flow-value { color: var(--text-1); font-family: var(--font-mono); font-size: 0.62rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .obf-flow-step[data-state="pending"] .obf-flow-value { color: var(--text-3); }
    .obf-flow-note { font-size: 0.62rem; line-height: 1.55; color: var(--text-3); margin-top: auto; border-top: 1px solid var(--stroke); padding-top: 10px; }

    /* ---- metrics ---- */
    .obf-metrics { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; }
    .obf-metric { border: 1px solid var(--stroke); border-radius: var(--r-md); padding: 10px 12px; background: linear-gradient(160deg, rgba(255,255,255,0.045), rgba(255,255,255,0.012)); min-width: 0; }
    .obf-metric-label { font-size: 0.55rem; letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-3); }
    .obf-metric-value { font-family: var(--font-mono); font-size: 1.05rem; font-weight: 600; letter-spacing: -0.02em; margin-top: 3px; font-variant-numeric: tabular-nums; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .obf-metric-sub { font-size: 0.6rem; color: var(--text-3); margin-top: 1px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .obf-metric[data-tone="ok"] .obf-metric-value { color: #a7e0c0; }
    .obf-metric[data-tone="warn"] .obf-metric-value { color: #ecd9ae; }
    .obf-metric[data-tone="err"] .obf-metric-value { color: #efc8c8; }

    /* ---- detected ---- */
    .obf-detect-body { padding: 0 var(--space-card) var(--space-card); display: flex; flex-direction: column; gap: 9px; }
    .obf-detect-grid { display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: 1px; background: var(--stroke); border: 1px solid var(--stroke); border-radius: var(--r-md); overflow: hidden; }
    .obf-detect-k { background: rgba(255,255,255,0.025); padding: 7px 11px; font-family: var(--font-mono); font-size: 0.64rem; color: var(--text-3); }
    .obf-detect-v { background: rgba(10,12,16,0.55); padding: 7px 11px; font-family: var(--font-mono); font-size: 0.64rem; color: var(--text-1); overflow-wrap: anywhere; }

    /* ---- output ---- */
    .obf-work { display: grid; grid-template-columns: 300px minmax(0, 1fr); border-top: 1px solid var(--stroke); height: 560px; }
    .obf-outlist { border-right: 1px solid var(--stroke); overflow-y: auto; padding: 7px; display: flex; flex-direction: column; gap: 1px; }
    .obf-outitem { display: flex; align-items: center; gap: 8px; padding: 7px 8px; border-radius: 7px; cursor: pointer; border: 1px solid transparent; outline: none; }
    .obf-outitem:hover { background: rgba(255,255,255,0.045); }
    .obf-outitem:focus-visible { border-color: var(--acc-line); }
    .obf-outitem.active { background: var(--acc-soft); border-color: var(--acc-line); }
    .obf-outicon { color: var(--text-3); display: grid; place-items: center; flex-shrink: 0; }
    .obf-outitem.active .obf-outicon { color: var(--acc-2); }
    .obf-outtext { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 1px; }
    .obf-outname { font-family: var(--font-mono); font-size: 0.64rem; color: var(--text-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .obf-outmeta { font-family: var(--font-mono); font-size: 0.54rem; color: var(--text-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .obf-viewer { display: flex; flex-direction: column; min-width: 0; min-height: 0; background: rgba(6,7,10,0.35); position: relative; }
    .obf-viewbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 7px 10px; border-bottom: 1px solid var(--stroke); background: rgba(10,12,16,0.7); flex-shrink: 0; }
    .obf-viewbar-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
    .obf-viewbar-icon { color: var(--acc-2); display: grid; place-items: center; flex-shrink: 0; }
    .obf-viewbar-text { min-width: 0; }
    .obf-viewbar-name { font-family: var(--font-mono); font-size: 0.66rem; color: var(--text-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .obf-viewbar-meta { font-family: var(--font-mono); font-size: 0.55rem; color: var(--text-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-top: 1px; }
    .obf-viewbar-actions { display: flex; gap: 5px; flex-shrink: 0; }
    .obf-vbody { flex: 1; overflow: auto; padding: 8px 0; min-height: 0; }
    .obf-vrow { display: flex; align-items: flex-start; gap: 12px; padding: 0 14px; font-family: var(--font-mono); font-size: 0.66rem; line-height: 1.6; white-space: pre; }
    .obf-vrow:hover { background: rgba(255,255,255,0.028); }
    .obf-vline-n { width: 48px; flex-shrink: 0; text-align: right; color: var(--text-3); user-select: none; font-variant-numeric: tabular-nums; }
    .obf-vline { color: #cfd6e2; }
    .obf-vfoot { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 6px 10px; border-top: 1px solid var(--stroke); background: rgba(10,12,16,0.55); font-family: var(--font-mono); font-size: 0.58rem; color: var(--text-3); flex-shrink: 0; min-height: 18px; }
    .obf-outdir { padding: 7px var(--space-card) 9px; border-top: 1px solid var(--stroke); font-family: var(--font-mono); font-size: 0.58rem; color: var(--text-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

    /* ---- empty states ---- */
    .obf-empty { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; gap: 6px; padding: 34px 24px; flex: 1; min-height: 220px; }
    .obf-empty-sm { min-height: 180px; padding: 22px 14px; }
    .obf-empty-icon { width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center; border: 1px solid var(--stroke); background: rgba(255,255,255,0.03); color: var(--text-3); margin-bottom: 4px; }
    .obf-empty-title { font-size: 0.78rem; font-weight: 600; }
    .obf-empty-sub { font-size: 0.66rem; color: var(--text-3); max-width: 320px; line-height: 1.55; }

    /* ---- responsive ---- */
    @media (max-width: 1080px) {
      .obf-run .obf-run-grid { grid-template-columns: minmax(0, 1fr); }
      .obf-flow { border-left: none; border-top: 1px solid var(--stroke); padding-left: 0; padding-top: 12px; }
      .obf-metrics { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .obf-work { grid-template-columns: minmax(0, 1fr); height: auto; }
      .obf-outlist { border-right: none; border-bottom: 1px solid var(--stroke); max-height: 200px; }
      .obf-viewer { min-height: 420px; height: 520px; }
    }
    @media (max-width: 760px) {
      .obf-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
  `;
  document.head.appendChild(style);

})(window.SEMENU);
