/* ============================================================================
   unobf.js - Unobf tab: decode any supported file into readable output.

   Drop an APK, DEX, JS, Lua, JSON, XML, ELF, .NET assembly or script. The main
   process writes repaired/decompiled copies into a fresh output folder (source
   files are never touched), and this tab renders every readable item: DEX
   classes and methods as Java, smali, decoded manifests, pretty-printed JS,
   Lua, symbol tables, scripts and reports. Nothing is executed.
   ========================================================================== */
(function (P) {
  'use strict';

  const M = (P.modules = P.modules || {});
  const { h, $, $$, toast, icon } = P.dom;

  const CHUNK = 700;

  const S = {
    mounted: false,
    root: null,
    filePath: null,
    fileName: null,
    state: 'idle', // idle | running | done | error
    result: null,
    activeList: 'sources', // sources | classes | entries | search
    activeSource: null,
    filter: '',
    expanded: new Set(),
    viewer: { rel: null, totalLines: 0, endLine: 0, loading: false, seq: 0 },
    searchSeq: 0,
    searchTimer: null,
    lastQuery: '',
  };

  const STATE_LABEL = { idle: 'IDLE', running: 'WORKING', done: 'DONE', error: 'ERROR' };

  const LANG_ICON = {
    java: 'code', smali: 'terminal', javascript: 'braces', xml: 'file-text', json: 'braces',
    lua: 'code', shell: 'terminal', python: 'code', csharp: 'code', symbols: 'hash',
    markdown: 'file-text', text: 'file-text', markup: 'file-text', asm: 'cpu',
  };

  /* ---------------------------------------------------------------- status */

  function setState(state, msg) {
    S.state = state;
    const pill = S.root ? $('#unobf-status', S.root) : null;
    if (pill) {
      pill.textContent = STATE_LABEL[state] || String(state).toUpperCase();
      pill.dataset.state = state;
    }
    const statusText = S.root ? $('#unobf-status-text', S.root) : null;
    if (statusText && msg) statusText.textContent = msg;
    renderProgress();
  }

  function renderProgress() {
    const wrap = S.root ? $('#unobf-progress', S.root) : null;
    if (!wrap) return;
    const active = S.state === 'running';
    wrap.classList.toggle('active', active);
    wrap.classList.toggle('done', S.state === 'done');
    const bar = $('#unobf-progress-bar', S.root);
    if (bar) bar.style.width = active || S.state === 'done' ? '100%' : '0%';
  }

  function fmtInt(n) {
    return typeof n === 'number' ? n.toLocaleString('en-US') : (n == null ? '-' : String(n));
  }

  function fmtSize(b) {
    if (b == null) return '-';
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
    return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  /* --------------------------------------------------------------- helpers */

  function successBadge(s) {
    if (s === 'container') return { text: 'container', tone: 'acc' };
    if (s === 'decoded' || s === 'readable') return { text: s, tone: 'ok' };
    if (s === 'symbols') return { text: 'symbols', tone: 'ok' };
    if (s === 'strings' || s === 'summary') return { text: s, tone: 'warn' };
    if (s === 'disassembled') return { text: s, tone: 'ok' };
    if (s === 'error') return { text: 'error', tone: 'err' };
    if (s === 'skipped') return { text: 'skipped', tone: 'warn' };
    if (s === 'binary') return { text: 'binary', tone: 'muted' };
    return { text: s || 'read', tone: 'muted' };
  }

  /* ------------------------------------------------------------------- UI */

  function buildUI(root) {
    root.innerHTML = '';
    const page = h('div', { class: 'unobf-page' });

    /* ---- hero ---- */
    page.appendChild(h('header', { class: 'unobf-hero' },
      h('div', { class: 'unobf-hero-main' },
        h('div', { class: 'unobf-eyebrow' },
          h('span', { class: 'unobf-eyebrow-dot' }),
          h('span', { text: 'DEOBFUSCATE \u00b7 DECOMPILE \u00b7 READ' }),
        ),
        h('h1', { class: 'unobf-title' },
          h('span', { text: 'Un' }),
          h('span', { class: 'accent', text: 'obf' }),
        ),
        h('p', { class: 'unobf-lede', text: 'Turn an obfuscated or packed file into readable code. APK and DEX become Java, smali and a decoded manifest; JavaScript is unminified and deobfuscated when an obfuscator is detected; Lua, JSON, XML, ELF symbols, scripts and nested archives are all decoded into separate files you can browse and search here.' }),
      ),
      h('div', { class: 'unobf-hero-side' },
        h('span', { class: 'unobf-status', id: 'unobf-status', dataset: { state: 'idle' }, text: 'IDLE' }),
        h('div', { class: 'unobf-status-text', id: 'unobf-status-text', text: 'Drop a file or click Browse to begin.' }),
      ),
    ));

    /* ---- run card ---- */
    page.appendChild(h('section', { class: 'card unobf-run' },
      h('div', { class: 'unobf-run-grid' },
        h('div', { class: 'unobf-source' },
          h('div', { class: 'unobf-block-head' },
            h('div', { class: 'card-icon', html: icon('upload', 15) }),
            h('div', { class: 'unobf-block-head-text' },
              h('div', { class: 'card-title', text: 'Source file' }),
              h('div', { class: 'card-sub', text: 'APK, XAPK, ZIP, JAR, DEX, JS, Lua, JSON, XML, SO, DLL, EXE, PY, SH' }),
            ),
            h('div', { class: 'unobf-block-actions' },
              h('button', { class: 'btn btn-sm btn-primary', id: 'unobf-browse' },
                h('span', { html: icon('folder', 13) }),
                h('span', { text: 'Browse' }),
              ),
              h('button', { class: 'btn btn-sm btn-ghost', id: 'unobf-clear' },
                h('span', { html: icon('trash', 13) }),
                h('span', { text: 'Clear' }),
              ),
            ),
          ),
          h('div', { class: 'unobf-drop', id: 'unobf-drop' },
            h('div', { class: 'unobf-drop-icon', html: icon('file-text', 26) }),
            h('div', { class: 'unobf-drop-text' },
              h('div', { class: 'unobf-drop-title', id: 'unobf-drop-title', text: 'Drop any file here' }),
              h('div', { class: 'unobf-drop-sub', id: 'unobf-drop-sub', text: 'or click Browse above' }),
            ),
            h('div', { class: 'unobf-drop-name', id: 'unobf-file-name', text: 'No file selected' }),
          ),
          h('div', { class: 'unobf-progress', id: 'unobf-progress' },
            h('div', { class: 'unobf-progress-bar', id: 'unobf-progress-bar' }),
          ),
          h('div', { class: 'unobf-opts' },
            h('label', { class: 'unobf-opt' },
              h('input', { type: 'checkbox', id: 'unobf-opt-java', checked: true }),
              h('span', { text: 'DEX \u2192 Java classes' }),
            ),
            h('label', { class: 'unobf-opt' },
              h('input', { type: 'checkbox', id: 'unobf-opt-smali', checked: true }),
              h('span', { text: 'Smali disassembly' }),
            ),
            h('label', { class: 'unobf-opt' },
              h('input', { type: 'checkbox', id: 'unobf-opt-deobf', checked: true }),
              h('span', { text: 'Deobfuscate JS when detected' }),
            ),
            h('label', { class: 'unobf-opt' },
              h('input', { type: 'checkbox', id: 'unobf-opt-nested', checked: true }),
              h('span', { text: 'Expand nested archives' }),
            ),
          ),
          h('div', { class: 'unobf-hint', text: 'Output is written to a new folder under the system temp directory. Original files are never modified and extracted code is never executed.' }),
          h('div', { class: 'unobf-run-actions' },
            h('button', { class: 'btn btn-primary', id: 'unobf-run' },
              h('span', { html: icon('play', 13) }),
              h('span', { text: 'Unobfuscate everything' }),
            ),
            h('button', { class: 'btn btn-ghost', id: 'unobf-open-folder', disabled: true },
              h('span', { html: icon('folder', 13) }),
              h('span', { text: 'Open output folder' }),
            ),
          ),
        ),
        h('aside', { class: 'unobf-flow' },
          h('div', { class: 'unobf-flow-title', text: 'Pipeline' }),
          h('ol', { class: 'unobf-flow-list', id: 'unobf-flow' }),
          h('div', { class: 'unobf-flow-note', text: 'Every result is tied to a written file. Decoders that cannot read a section say so; nothing is invented.' }),
        ),
      ),
    ));

    /* ---- metrics ---- */
    page.appendChild(h('section', { class: 'unobf-metrics', id: 'unobf-metrics' }));

    /* ---- detected / engine ---- */
    page.appendChild(h('section', { class: 'card unobf-detect' },
      h('div', { class: 'unobf-block-head' },
        h('div', { class: 'card-icon', html: icon('layers', 15) }),
        h('div', { class: 'unobf-block-head-text' },
          h('div', { class: 'card-title', text: 'Detected' }),
          h('div', { class: 'card-sub', text: 'Format, engine, manifest and what the run found' }),
        ),
      ),
      h('div', { class: 'unobf-detect-body', id: 'unobf-engine' },
        h('div', { class: 'unobf-hint', text: 'Nothing scanned yet.' }),
      ),
    ));

    /* ---- output ---- */
    page.appendChild(h('section', { class: 'card unobf-output' },
      h('div', { class: 'unobf-block-head' },
        h('div', { class: 'card-icon', html: icon('code', 15) }),
        h('div', { class: 'unobf-block-head-text' },
          h('div', { class: 'card-title', text: 'Readable output' }),
          h('div', { class: 'card-sub', text: 'Classes, sources and entries - click any item to read the decoded code' }),
        ),
        h('div', { class: 'unobf-block-actions' },
          h('button', { class: 'btn btn-sm btn-ghost', id: 'unobf-zip-all', disabled: true },
            h('span', { html: icon('download', 13) }),
            h('span', { text: 'Download zip' }),
          ),
        ),
      ),
      h('div', { class: 'unobf-searchbar' },
        h('span', { class: 'unobf-searchbar-icon', html: icon('search', 15) }),
        h('input', { id: 'unobf-search-input', class: 'unobf-searchbar-input', type: 'text', placeholder: 'search all decoded output for a string (class, method, key, URL)', spellcheck: 'false', disabled: true }),
        h('span', { class: 'unobf-searchbar-key', text: '/' }),
      ),
      h('div', { class: 'unobf-search-meta', id: 'unobf-search-meta', text: 'No query.' }),
      h('div', { class: 'unobf-work' },
        h('div', { class: 'unobf-side' },
          h('div', { class: 'unobf-listtabs', id: 'unobf-listtabs' },
            h('button', { class: 'unobf-listtab active', dataset: { list: 'sources' }, onclick: () => setActiveList('sources') }, h('span', { text: 'Sources' }), h('span', { class: 'unobf-tabcount', id: 'unobf-count-sources', text: '0' })),
            h('button', { class: 'unobf-listtab', dataset: { list: 'classes' }, onclick: () => setActiveList('classes') }, h('span', { text: 'Classes' }), h('span', { class: 'unobf-tabcount', id: 'unobf-count-classes', text: '0' })),
            h('button', { class: 'unobf-listtab', dataset: { list: 'entries' }, onclick: () => setActiveList('entries') }, h('span', { text: 'Entries' }), h('span', { class: 'unobf-tabcount', id: 'unobf-count-entries', text: '0' })),
            h('button', { class: 'unobf-listtab', dataset: { list: 'search' }, onclick: () => setActiveList('search') }, h('span', { text: 'Hits' }), h('span', { class: 'unobf-tabcount', id: 'unobf-count-hits', text: '0' })),
          ),
          h('div', { class: 'unobf-listfilter' },
            h('input', { id: 'unobf-list-filter', type: 'text', placeholder: 'filter this list', spellcheck: 'false', disabled: true }),
          ),
          h('div', { class: 'unobf-list', id: 'unobf-list' }, emptyList()),
        ),
        h('div', { class: 'unobf-viewer', id: 'unobf-viewer' }, emptyViewer()),
      ),
      h('div', { class: 'unobf-outdir', id: 'unobf-outdir', text: 'No output folder yet.' }),
    ));

    root.appendChild(page);
    S.root = root;
    renderFlow(null);
    renderMetrics(null);
    wire();
  }

  function emptyList() {
    return h('div', { class: 'unobf-empty unobf-empty-sm' },
      h('div', { class: 'unobf-empty-icon', html: icon('list', 20) }),
      h('div', { class: 'unobf-empty-title', text: 'Nothing to list yet' }),
      h('div', { class: 'unobf-empty-sub', text: 'Run Unobfuscate to fill sources, classes and entries.' }),
    );
  }

  function emptyViewer() {
    return h('div', { class: 'unobf-empty' },
      h('div', { class: 'unobf-empty-icon', html: icon('code', 22) }),
      h('div', { class: 'unobf-empty-title', text: 'No file open' }),
      h('div', { class: 'unobf-empty-sub', text: 'Pick a source, class or search hit on the left and the decoded code appears here with line numbers.' }),
    );
  }

  function wire() {
    const drop = $('#unobf-drop', S.root);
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
    $('#unobf-browse', S.root).addEventListener('click', browse);
    $('#unobf-clear', S.root).addEventListener('click', clearAll);
    $('#unobf-run', S.root).addEventListener('click', runUnobf);
    $('#unobf-open-folder', S.root).addEventListener('click', openFolder);
    $('#unobf-zip-all', S.root).addEventListener('click', zipAll);

    const search = $('#unobf-search-input', S.root);
    if (search) {
      search.addEventListener('input', () => {
        clearTimeout(S.searchTimer);
        S.searchTimer = setTimeout(() => runSearch(search.value), 260);
      });
      search.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { clearTimeout(S.searchTimer); runSearch(search.value); }
        if (e.key === 'Escape') { search.value = ''; runSearch(''); }
      });
    }
    const filter = $('#unobf-list-filter', S.root);
    if (filter) {
      filter.addEventListener('input', () => { S.filter = filter.value.trim().toLowerCase(); renderList(); });
    }
  }

  /* ------------------------------------------------------------------ flow */

  function flowList(steps) {
    const list = S.root ? $('#unobf-flow', S.root) : null;
    if (!list) return;
    list.innerHTML = '';
    for (const step of steps) {
      list.appendChild(h('li', { class: 'unobf-flow-step', dataset: { state: step.state } },
        h('span', { class: 'unobf-flow-dot' }),
        h('span', { class: 'unobf-flow-label', text: step.label }),
        h('span', { class: 'unobf-flow-value', text: step.value, title: step.value }),
      ));
    }
  }

  function renderFlow(res) {
    if (!res) {
      flowList([
        { label: 'Detect', state: 'pending', value: 'format and container' },
        { label: 'Unpack', state: 'pending', value: 'archives and nesting' },
        { label: 'Decode', state: 'pending', value: 'dex, js, lua, xml, elf' },
        { label: 'Index', state: 'pending', value: 'classes and methods' },
        { label: 'Report', state: 'pending', value: 'files and counts' },
      ]);
      return;
    }
    const m = res.metrics || {};
    let indexValue = 'no classes';
    if (m.classes) {
      if (m.il2cppClasses) {
        indexValue = `${fmtInt(m.il2cppClasses)} IL2CPP types + ${fmtInt(m.dexClasses)} DEX + ${fmtInt(m.nativeClasses)} native, ${fmtInt(m.methods)} methods`;
      } else {
        indexValue = `${fmtInt(m.dexClasses != null ? m.dexClasses : m.classes)} classes${m.nativeClasses ? ` + ${fmtInt(m.nativeClasses)} native` : ''}, ${fmtInt(m.methods)} methods`;
      }
    }
    flowList([
      { label: 'Detect', state: 'ok', value: `${res.label || res.kind || 'file'}` },
      { label: 'Unpack', state: 'ok', value: `${fmtInt(m.entries)} entries inspected` },
      { label: 'Decode', state: m.readable ? 'ok' : 'warn', value: `${fmtInt(m.readable)} readable source${m.readable === 1 ? '' : 's'} written${m.decompiledSources ? ` (incl. ${fmtInt(m.decompiledSources)} decompiled IL2CPP C# files)` : (m.il2cppClasses ? ' (incl. IL2CPP dump)' : '')}` },
      { label: 'Index', state: m.classes ? 'ok' : 'skip', value: indexValue },
      { label: 'Report', state: m.errors ? 'warn' : 'ok', value: `${fmtInt(m.errors)} error${m.errors === 1 ? '' : 's'}, ${fmtInt(m.warnings)} warning${m.warnings === 1 ? '' : 's'}` },
    ]);
  }

  function metricTile(label, value, sub, tone) {
    return h('div', { class: 'unobf-metric', dataset: tone ? { tone } : {} },
      h('div', { class: 'unobf-metric-label', text: label }),
      h('div', { class: 'unobf-metric-value', text: value == null ? '-' : String(value), title: value == null ? '' : String(value) }),
      h('div', { class: 'unobf-metric-sub', text: sub || '' }),
    );
  }

  function renderMetrics(res) {
    const box = S.root ? $('#unobf-metrics', S.root) : null;
    if (!box) return;
    box.innerHTML = '';
    const m = res ? (res.metrics || {}) : {};
    const eng = res && res.engine;
    box.appendChild(metricTile('Entries', res ? fmtInt(m.entries) : '-', 'inspected'));
    box.appendChild(metricTile('Readable', res ? fmtInt(m.readable) : '-', res && m.decompiledSources ? `decoded sources incl. ${fmtInt(m.decompiledSources)} decompiled C# files` : (res && m.il2cppClasses ? 'decoded sources + IL2CPP dump' : 'decoded sources')));
    const classSub = res && m.il2cppClasses
      ? `${fmtInt(m.il2cppClasses)} IL2CPP \u00b7 ${fmtInt(m.dexClasses)} DEX \u00b7 ${fmtInt(m.nativeClasses)} native`
      : (res && m.nativeClasses ? `${fmtInt(m.dexClasses)} DEX + ${fmtInt(m.nativeClasses)} native AArch64` : (res && m.methods != null ? `${fmtInt(m.methods)} methods` : 'from DEX'));
    box.appendChild(metricTile('Classes', res ? fmtInt(m.classes) : '-', classSub));
    box.appendChild(metricTile('Engine', eng ? eng.name : '-', eng ? `confidence ${eng.confidence}` : 'not detected'));
    box.appendChild(metricTile('Output', res ? fmtSize(m.bytesOut) : '-', res ? `from ${fmtSize(m.bytesIn)}` : 'written'));
    box.appendChild(metricTile('Run', res ? `${fmtInt(m.durationMs)} ms` : '-', res ? `${fmtInt(m.errors)} errors \u00b7 ${fmtInt(m.warnings)} warnings` : 'not run', res ? (m.errors ? 'warn' : 'ok') : null));
  }

  /* ---------------------------------------------------------------- engine */

  function renderEngine(res) {
    const box = S.root ? $('#unobf-engine', S.root) : null;
    if (!box) return;
    box.innerHTML = '';
    if (!res) {
      box.appendChild(h('div', { class: 'unobf-hint', text: 'Nothing scanned yet.' }));
      return;
    }
    const eng = res.engine;
    const man = res.manifest;
    const det = res.detection || {};
    const sum = res.summary || {};
    const byLang = sum.byLanguage || {};
    const langText = Object.keys(byLang).sort().map(k => `${k} ${byLang[k]}`).join(' \u00b7 ') || 'none';
    const rows = [
      ['input', `${res.name} (${fmtSize(res.metrics.bytesIn)})`],
      ['kind', `${res.label || res.kind}${det.confidence != null ? ` (confidence ${det.confidence})` : ''}`],
      ['engine', eng ? `${eng.name} (confidence ${eng.confidence})` : 'generic archive'],
    ];
    if (res.il2cpp) {
      const il = res.il2cpp;
      if (il.ok) {
        const c = il.counts || {};
        rows.push(['il2cpp', `${il.profile ? il.profile.id : 'stock'} (${il.decryptMode || 'stock'}) \u00b7 ${fmtInt(c.types)} types \u00b7 ${fmtInt(c.methods)} methods \u00b7 ${fmtInt(c.fields)} fields \u00b7 ${fmtInt(c.images)} images \u00b7 verdict ${il.verdict || 'unknown'}`]);
        const f = il.files || {};
        rows.push(['il2cpp output', `${f.dump ? f.dump.rel + ' (' + fmtSize(f.dump.bytes) + ')' : 'no dump'} \u00b7 index ${f.classesIndex ? f.classesIndex.rel : '-'}${f.metadata ? ' \u00b7 metadata ' + f.metadata.rel : ''}`]);
        const d = il.decomp;
        if (d && d.ok) {
          rows.push(['il2cpp C#', `${fmtInt(d.mapped.types)}/${fmtInt(d.mapped.typeTotal)} types \u00b7 ${fmtInt(d.mapped.methods)}/${fmtInt(d.mapped.methodTotal)} methods \u2192 ${fmtInt(d.fileCount)} cleaned files (${fmtSize(d.bytes)}) \u00b7 ${d.sourceRoot}${f.sourceIndex ? ' \u00b7 index ' + f.sourceIndex.rel : ''}`]);
        } else if (d && d.error) {
          rows.push(['il2cpp C#', `not decompiled: ${d.error}`]);
        }
      } else {
        rows.push(['il2cpp', `failed at ${il.stage || 'unknown'}: ${il.error || 'unknown error'}`]);
      }
    }
    rows.push(
      ['manifest', man && man.package ? `${man.package} \u00b7 ${man.versionName || '?'} (versionCode ${man.versionCode || '?'}) \u00b7 minSdk ${man.minSdk || '?'}` : 'not present'],
      ['sources by language', langText],
      ['evidence', (eng && eng.evidence && eng.evidence.length) ? eng.evidence.join('; ') : ((det.evidence || []).join('; ') || 'none')],
    );
    const grid = h('div', { class: 'unobf-detect-grid' });
    for (const [k, v] of rows) {
      grid.appendChild(h('div', { class: 'unobf-detect-k', text: k }));
      grid.appendChild(h('div', { class: 'unobf-detect-v', text: v }));
    }
    box.appendChild(grid);
    const notes = ((eng && eng.notes) || []).concat(res.warnings || []).concat(res.errors || []);
    if (notes.length) {
      const ul = h('div', { class: 'unobf-notes' });
      for (const n of notes.slice(0, 8)) ul.appendChild(h('div', { class: 'unobf-note-line', text: n }));
      if (notes.length > 8) ul.appendChild(h('div', { class: 'unobf-note-line', text: `... ${notes.length - 8} more in report.md` }));
      box.appendChild(ul);
    }
  }

  /* ------------------------------------------------------------------- run */

  function acceptFile(p, name) {
    S.filePath = p;
    S.fileName = name || p.split(/[\\/]/).pop();
    const drop = $('#unobf-drop', S.root);
    if (drop) drop.classList.add('has-file');
    const title = $('#unobf-drop-title', S.root);
    if (title) title.textContent = 'File ready';
    const sub = $('#unobf-drop-sub', S.root);
    if (sub) sub.textContent = 'Click Unobfuscate everything to start';
    const label = $('#unobf-file-name', S.root);
    if (label) label.textContent = S.fileName;
    setState('idle', `Selected: ${S.fileName}. Click Unobfuscate everything.`);
  }

  async function browse() {
    if (!window.seMenu || !window.seMenu.unobf) return;
    try {
      const res = await window.seMenu.unobf.pick();
      if (res && res.path) acceptFile(res.path, res.name);
    } catch (e) {
      toast({ type: 'error', title: 'Browse failed', message: e.message, timeout: 5000 });
    }
  }

  function clearAll() {
    S.filePath = null;
    S.fileName = null;
    S.result = null;
    S.activeSource = null;
    S.activeList = 'sources';
    S.filter = '';
    S.expanded.clear();
    S.lastQuery = '';
    S.viewer = { rel: null, totalLines: 0, endLine: 0, loading: false, seq: S.viewer.seq + 1 };
    if (!S.root) return;
    const drop = $('#unobf-drop', S.root);
    if (drop) drop.classList.remove('has-file');
    const title = $('#unobf-drop-title', S.root);
    if (title) title.textContent = 'Drop any file here';
    const sub = $('#unobf-drop-sub', S.root);
    if (sub) sub.textContent = 'or click Browse above';
    const label = $('#unobf-file-name', S.root);
    if (label) label.textContent = 'No file selected';
    const search = $('#unobf-search-input', S.root);
    if (search) { search.value = ''; search.disabled = true; }
    const sm = $('#unobf-search-meta', S.root);
    if (sm) sm.textContent = 'No query.';
    const filter = $('#unobf-list-filter', S.root);
    if (filter) { filter.value = ''; filter.disabled = true; }
    const list = $('#unobf-list', S.root);
    if (list) { list.innerHTML = ''; list.appendChild(emptyList()); }
    const viewer = $('#unobf-viewer', S.root);
    if (viewer) { viewer.innerHTML = ''; viewer.appendChild(emptyViewer()); }
    const outdir = $('#unobf-outdir', S.root);
    if (outdir) outdir.textContent = 'No output folder yet.';
    const ofb = $('#unobf-open-folder', S.root);
    if (ofb) { ofb.disabled = true; ofb.dataset.path = ''; }
    const zip = $('#unobf-zip-all', S.root);
    if (zip) zip.disabled = true;
    for (const id of ['unobf-count-sources', 'unobf-count-classes', 'unobf-count-entries', 'unobf-count-hits']) {
      const el = $('#' + id, S.root);
      if (el) el.textContent = '0';
    }
    renderFlow(null);
    renderMetrics(null);
    renderEngine(null);
    setState('idle', 'Drop a file or click Browse to begin.');
  }

  async function runUnobf() {
    if (!S.filePath) {
      toast({ type: 'error', title: 'No file', message: 'Drop a file or click Browse first.', timeout: 4000 });
      return;
    }
    const btn = $('#unobf-run', S.root);
    if (btn) btn.disabled = true;
    try {
      const options = {
        java: $('#unobf-opt-java', S.root) ? $('#unobf-opt-java', S.root).checked : true,
        smali: $('#unobf-opt-smali', S.root) ? $('#unobf-opt-smali', S.root).checked : true,
        deobfuscate: $('#unobf-opt-deobf', S.root) ? $('#unobf-opt-deobf', S.root).checked : true,
        pretty: true,
        nested: $('#unobf-opt-nested', S.root) ? $('#unobf-opt-nested', S.root).checked : true,
      };
      setState('running', `Decoding ${S.fileName}: unpacking, decompiling and writing readable files.`);
      await new Promise(r => setTimeout(r, 60));
      const res = await window.seMenu.unobf.run({ filePath: S.filePath, options });
      if (!res || res.ok === false) {
        setState('error', (res && res.error) || 'unobf failed');
        toast({ type: 'error', title: 'Unobf failed', message: (res && res.error) || 'unknown error', timeout: 8000 });
        return;
      }
      open(res);
      if (res.errors && res.errors.length) {
        toast({ type: 'warning', title: 'Finished with errors', message: `${res.errors.length} item(s) failed - see the report.`, timeout: 6000 });
      }
    } catch (e) {
      setState('error', e.message);
      toast({ type: 'error', title: 'Unobf failed', message: e.message, timeout: 8000 });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function open(res) {
    if (!res || res.ok === false || !res.outDir) return;
    S.result = res;
    S.activeSource = null;
    S.activeList = 'sources';
    S.filter = '';
    S.expanded.clear();
    S.lastQuery = '';
    S.viewer = { rel: null, totalLines: 0, endLine: 0, loading: false, seq: S.viewer.seq + 1 };
    const filter = $('#unobf-list-filter', S.root);
    if (filter) { filter.value = ''; filter.disabled = false; }
    const search = $('#unobf-search-input', S.root);
    if (search) { search.value = ''; search.disabled = false; }
    const sm = $('#unobf-search-meta', S.root);
    if (sm) sm.textContent = 'No query.';
    setState('done', `Done. ${fmtInt(res.metrics.readable)} readable sources from ${fmtInt(res.metrics.entries)} entries in ${fmtInt(res.metrics.durationMs)} ms.`);
    renderFlow(res);
    renderMetrics(res);
    renderEngine(res);
    const outdir = $('#unobf-outdir', S.root);
    if (outdir) outdir.textContent = res.outDir;
    const ofb = $('#unobf-open-folder', S.root);
    if (ofb) { ofb.disabled = false; ofb.dataset.path = res.outDir; }
    const zip = $('#unobf-zip-all', S.root);
    if (zip) zip.disabled = false;
    updateCounts();
    setActiveList('sources');
    const first = pickFirstSource(res);
    if (first) openSource(first.rel, first.line > 1 ? { line: first.line } : {});
  }

  function pickFirstSource(res) {
    const src = res.sources || [];
    const classes = res.classes || [];
    const ilClass = classes.find(c => c.il2cpp && c.decompiled && c.rel) || classes.find(c => c.il2cpp && c.rel);
    if (ilClass) return { rel: ilClass.rel, line: ilClass.line || 1 };
    if (res.metrics && res.metrics.il2cppClasses) {
      const ilSrc = src.find(s => s.kind === 'il2cpp-index' || s.kind === 'il2cpp-dump');
      if (ilSrc) return { rel: ilSrc.rel, line: 1 };
    }
    const cls = classes.find(c => c.rel);
    if (cls) return { rel: cls.rel, line: 1 };
    const pref = ['java', 'xml', 'javascript', 'lua', 'json', 'markdown'];
    for (const lang of pref) {
      const s = src.find(x => x.language === lang && x.kind !== 'report');
      if (s) return { rel: s.rel, line: 1 };
    }
    const s = src.find(x => x.kind !== 'report');
    return s ? { rel: s.rel, line: 1 } : null;
  }

  function updateCounts() {
    const r = S.result;
    if (!r || !S.root) return;
    const set = (id, n) => { const el = $('#' + id, S.root); if (el) el.textContent = fmtInt(n); };
    set('unobf-count-sources', (r.sources || []).filter(s => s.kind !== 'report').length);
    set('unobf-count-classes', (r.classes || []).length);
    set('unobf-count-entries', (r.entries || []).length);
  }

  /* ----------------------------------------------------------------- lists */

  function setActiveList(tab) {
    S.activeList = tab;
    const tabs = S.root ? $$('.unobf-listtab', S.root) : [];
    for (const b of tabs) b.classList.toggle('active', b.dataset.list === tab);
    renderList();
  }

  function srcIcon(language) {
    return LANG_ICON[language] || 'file-text';
  }

  function listItem(opts) {
    return h('div', {
      class: 'unobf-item' + (opts.active ? ' active' : '') + (opts.sub ? ' has-sub' : ''),
      dataset: opts.dataset || {},
      tabindex: '0',
      role: 'button',
      onclick: opts.onclick,
      onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); opts.onclick(); } },
    }, opts.children);
  }

  function renderList() {
    const list = S.root ? $('#unobf-list', S.root) : null;
    if (!list) return;
    list.innerHTML = '';
    const r = S.result;
    if (!r) { list.appendChild(emptyList()); return; }
    const f = S.filter;
    const tab = S.activeList;

    if (tab === 'sources') {
      const sources = (r.sources || []).filter(s => s.kind !== 'report').filter(s => !f ||
        s.rel.toLowerCase().includes(f) || s.language.toLowerCase().includes(f) || (s.title || '').toLowerCase().includes(f) || (s.note || '').toLowerCase().includes(f));
      if (!sources.length) { list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:12px;', text: f ? 'No source matches the filter.' : 'No readable sources were produced.' })); return; }
      for (const s of sources) {
        list.appendChild(listItem({
          active: S.activeSource === s.rel,
          dataset: { rel: s.rel },
          onclick: () => openSource(s.rel, {}),
          children: [
            h('span', { class: 'unobf-item-icon', html: icon(srcIcon(s.language), 13) }),
            h('span', { class: 'unobf-item-text' },
              h('span', { class: 'unobf-item-title', text: s.rel, title: s.rel }),
              h('span', { class: 'unobf-item-sub', text: `${s.language} \u00b7 ${fmtInt(s.lines)} lines \u00b7 ${s.onDemand ? 'generated on demand' : fmtSize(s.bytes)}` }),
            ),
          ],
        }));
      }
      return;
    }

    if (tab === 'classes') {
      // Flat decode listing (no DEX classes) still needs a useful view.
      const classes = r.classes || [];
      if (!classes.length) {
        list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:12px;', text: 'No classes in this input. Sources, scripts and symbols are on the Sources tab.' }));
        return;
      }
      const methodMatches = (c, q) => (c.methods || []).some(m => (m.signature || '').toLowerCase().includes(q) || (m.name || '').toLowerCase().includes(q));
      const matched = f
        ? classes.filter(c => c.name.toLowerCase().includes(f) || (c.sourceFile || '').toLowerCase().includes(f) || methodMatches(c, f))
        : classes;
      if (!matched.length) { list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:12px;', text: 'No class or function matches the filter.' })); return; }
      const CAP = 500;
      const METHOD_CAP = 400;
      const shown = matched.slice(0, CAP);
      for (const c of shown) {
        const nameHit = !f || c.name.toLowerCase().includes(f) || (c.sourceFile || '').toLowerCase().includes(f);
        const allMethods = c.methods || [];
        const methods = f ? allMethods.filter(m => nameHit || (m.signature || '').toLowerCase().includes(f) || (m.name || '').toLowerCase().includes(f)) : allMethods;
        const open = S.expanded.has(c.descriptor) || (!nameHit && methods.length > 0 && matched.length <= 50);
        const openAt = c.il2cpp && c.line ? { line: c.line } : {};
        const head = h('div', {
          class: 'unobf-class-head' + (S.activeSource === c.rel ? ' active' : ''),
          tabindex: '0',
          role: 'button',
          onclick: () => {
            if (S.expanded.has(c.descriptor)) S.expanded.delete(c.descriptor); else S.expanded.add(c.descriptor);
            renderList();
            openSource(c.rel, openAt);
          },
          onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); S.expanded.has(c.descriptor) ? S.expanded.delete(c.descriptor) : S.expanded.add(c.descriptor); renderList(); openSource(c.rel, openAt); } },
        },
          h('span', { class: 'unobf-class-caret', html: icon(open ? 'chevron-down' : 'chevron-right', 12) }),
          h('span', { class: 'unobf-item-text' },
            h('span', { class: 'unobf-item-title', text: c.name, title: c.name }),
            h('span', { class: 'unobf-item-sub', text: c.il2cpp
              ? `${c.decompiled ? 'C# body \u00b7 ' : ''}${fmtInt(allMethods.length)} methods${c.image ? ' \u00b7 ' + c.image : ''}${c.namespace ? ' \u00b7 ' + c.namespace : ''}${f && !nameHit ? ` \u00b7 ${fmtInt(methods.length)} match filter` : ''}`
              : `${fmtInt(allMethods.length)} ${c.native ? 'functions' : 'methods'}${c.sourceFile ? ' \u00b7 ' + c.sourceFile : ''}${f && !nameHit ? ` \u00b7 ${fmtInt(methods.length)} match filter` : ''}` }),
          ),
        );
        const wrap = h('div', { class: 'unobf-class' + (open ? ' open' : '') }, head);
        if (open) {
          const mlist = h('div', { class: 'unobf-methods' });
          for (const m of methods.slice(0, METHOD_CAP)) {
            /* Decompiled C# line when mapped; otherwise the dump.cs method line. */
            const target = (c.decompiled && m.decompLine)
              ? { rel: c.rel, line: m.decompLine, kind: 'decompiled C#' }
              : { rel: c.dumpRel || c.rel, line: m.line, kind: 'dump.cs' };
            mlist.appendChild(h('button', {
              class: 'unobf-method',
              title: `line ${target.line} (${target.kind})`,
              onclick: (e) => { e.stopPropagation(); openSource(target.rel, { line: target.line }); },
            },
              h('span', { class: 'unobf-method-sig', text: m.signature || m.name }),
              h('span', { class: 'unobf-method-line', text: `L${target.line}` }),
            ));
          }
          if (methods.length > METHOD_CAP) {
            const fullRef = c.native
              ? ' (full index: ' + c.rel.replace(/^native\//, 'native/').replace(/\.asm\.txt$/, '.functions.txt') + ')'
              : (c.il2cpp ? ' (full class in ' + c.rel + ')' : '');
            mlist.appendChild(h('div', { class: 'unobf-hint', style: 'padding:8px;', text: `Showing first ${fmtInt(METHOD_CAP)} of ${fmtInt(methods.length)} - type in the filter to narrow${fullRef}.` }));
          }
          wrap.appendChild(mlist);
        }
        list.appendChild(wrap);
      }
      if (matched.length > shown.length) {
        list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:10px;', text: `Showing first ${CAP} of ${matched.length} classes - type in the filter to narrow.` }));
      }
      return;
    }

    if (tab === 'entries') {
      const entries = (r.entries || []).filter(e => !f || e.path.toLowerCase().includes(f) || (e.kind || '').toLowerCase().includes(f) || (e.label || '').toLowerCase().includes(f) || (e.status || '').toLowerCase().includes(f));
      if (!entries.length) { list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:12px;', text: f ? 'No entry matches the filter.' : 'No entries.' })); return; }
      const CAP = 600;
      for (const e of entries.slice(0, CAP)) {
        const b = successBadge(e.status);
        const src = e.readable ? (r.sources || []).find(s => s.rel === e.readable) : null;
        const label = e.path.replace(/^[^/]*\.(apk|xapk|apks|zip|jar)!\//i, '');
        list.appendChild(listItem({
          dataset: { path: e.path },
          onclick: () => { if (e.readable) openSource(e.readable, {}); },
          children: [
            h('span', { class: 'unobf-item-icon', html: icon(e.status === 'binary' ? 'box' : 'file-text', 13) }),
            h('span', { class: 'unobf-item-text' },
              h('span', { class: 'unobf-item-title', text: label, title: e.path }),
              h('span', { class: 'unobf-item-sub', text: `${b.text} \u00b7 ${e.label || e.kind} \u00b7 ${fmtSize(e.size)}${e.note ? ' \u00b7 ' + e.note : ''}` }),
            ),
          ],
        }));
      }
      if (entries.length > CAP) list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:10px;', text: `Showing first ${CAP} of ${entries.length} entries - type in the filter to narrow.` }));
      return;
    }

    if (tab === 'search') {
      if (!S.lastQuery) { list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:12px;', text: 'Type a query in the search bar above to scan every decoded output file.' })); return; }
      if (!S.hits || !S.hits.length) { list.appendChild(h('div', { class: 'unobf-hint', style: 'padding:12px;', text: `No hits for "${S.lastQuery}".` })); return; }
      for (const hit of S.hits) {
        list.appendChild(listItem({
          dataset: { rel: hit.rel, line: String(hit.line) },
          onclick: () => openSource(hit.rel, { line: hit.line }),
          children: [
            h('span', { class: 'unobf-hit-loc' },
              h('span', { class: 'unobf-hit-file', text: hit.rel.split('/').pop(), title: hit.rel }),
              h('span', { class: 'unobf-hit-line', text: `:${hit.line}` }),
            ),
            h('span', { class: 'unobf-hit-preview', text: hit.preview || '', title: hit.preview || '' }),
          ],
        }));
      }
    }
  }

  /* ---------------------------------------------------------------- search */

  async function runSearch(q) {
    const query = String(q || '').trim();
    const meta = S.root ? $('#unobf-search-meta', S.root) : null;
    if (!S.result) return;
    if (!query) {
      S.lastQuery = '';
      S.hits = [];
      updateHitsCount(0);
      if (meta) meta.textContent = 'No query.';
      if (S.activeList === 'search') setActiveList('sources');
      return;
    }
    const seq = ++S.searchSeq;
    if (meta) meta.textContent = `Searching for "${query}"...`;
    try {
      const res = await window.seMenu.unobf.search({ outDir: S.result.outDir, query, limit: 400 });
      if (seq !== S.searchSeq) return;
      S.lastQuery = query;
      S.hits = (res && res.hits) || [];
      updateHitsCount(S.hits.length);
      if (meta) {
        meta.textContent = res && res.ok
          ? `${fmtInt(S.hits.length)} hit${S.hits.length === 1 ? '' : 's'} for "${query}"${res.truncated ? ' (truncated - refine the query)' : ''}`
          : `Search failed: ${(res && res.error) || 'unknown error'}`;
      }
      setActiveList('search');
    } catch (e) {
      if (seq !== S.searchSeq) return;
      if (meta) meta.textContent = 'Search failed: ' + e.message;
      toast({ type: 'error', title: 'Search failed', message: e.message, timeout: 5000 });
    }
  }

  function updateHitsCount(n) {
    const el = S.root ? $('#unobf-count-hits', S.root) : null;
    if (el) el.textContent = fmtInt(n);
  }

  /* ---------------------------------------------------------------- viewer */

  function sourceMeta(rel) {
    const r = S.result;
    if (!r) return null;
    return (r.sources || []).find(s => s.rel === rel) || { rel, title: rel, language: 'text', lines: 0, bytes: 0, note: '' };
  }

  function markActive(rel) {
    if (!S.root) return;
    for (const el of $$('.unobf-item.active, .unobf-class-head.active', S.root)) el.classList.remove('active');
    const esc = (window.CSS && CSS.escape) ? CSS.escape(rel) : String(rel).replace(/"/g, '\\"');
    const item = S.root.querySelector(`.unobf-item[data-rel="${esc}"]`);
    if (item) {
      item.classList.add('active');
      if (item.scrollIntoView) item.scrollIntoView({ block: 'nearest' });
    }
    const cls = S.result && (S.result.classes || []).find(c => c.rel === rel);
    if (cls) {
      for (const head of $$('.unobf-class-head', S.root)) {
        const wrap = head.parentNode;
        const active = wrap && wrap.querySelector('.unobf-item-title') && wrap.querySelector('.unobf-item-title').textContent === cls.name;
        head.classList.toggle('active', !!active);
      }
    }
  }

  async function openSource(rel, opts) {
    if (!S.result || !rel) return;
    const o = opts || {};
    const meta = sourceMeta(rel);
    S.activeSource = rel;
    markActive(rel);
    S.viewer = { rel, totalLines: 0, endLine: 0, loading: false, seq: S.viewer.seq + 1 };
    const box = S.root ? $('#unobf-viewer', S.root) : null;
    if (!box) return;
    box.innerHTML = '';
    const lang = (meta && meta.language) || 'text';
    const bar = h('div', { class: 'unobf-viewbar' },
      h('div', { class: 'unobf-viewbar-left' },
        h('span', { class: 'unobf-viewbar-icon', html: icon(srcIcon(lang), 14) }),
        h('div', { class: 'unobf-viewbar-text' },
          h('div', { class: 'unobf-viewbar-name', text: rel, title: rel }),
          h('div', { class: 'unobf-viewbar-meta', id: 'unobf-viewer-meta', text: meta ? `${lang} \u00b7 ${meta.onDemand ? fmtInt(meta.lines) + ' lines (on demand)' : fmtSize(meta.bytes)}${meta.note ? ' \u00b7 ' + meta.note : ''}` : lang }),
        ),
      ),
      h('div', { class: 'unobf-viewbar-actions' },
        h('button', { class: 'btn btn-xs btn-ghost', id: 'unobf-wrap', title: 'Toggle line wrap' }, h('span', { text: 'Wrap' })),
        h('button', { class: 'btn btn-xs btn-ghost', id: 'unobf-copy-view' }, h('span', { html: icon('copy', 12) }), h('span', { text: 'Copy' })),
        h('button', { class: 'btn btn-xs btn-ghost', id: 'unobf-jump-top', title: 'Back to the top' }, h('span', { html: icon('upload', 12) })),
      ),
    );
    const body = h('div', { class: 'unobf-vbody', id: 'unobf-vbody' });
    const foot = h('div', { class: 'unobf-vfoot', id: 'unobf-vfoot', text: 'Loading...' });
    box.appendChild(bar);
    box.appendChild(body);
    box.appendChild(foot);

    $('#unobf-copy-view', box).addEventListener('click', copyView);
    $('#unobf-wrap', box).addEventListener('click', () => body.classList.toggle('wrap'));
    $('#unobf-jump-top', box).addEventListener('click', () => { if (S.activeSource) openSource(S.activeSource, {}); });

    const startLine = o.line ? Math.max(1, o.line - 40) : 1;
    await loadChunk(rel, startLine, { replace: true, targetLine: o.line || 0 });
  }

  async function loadChunk(rel, startLine, opts) {
    const o = opts || {};
    const body = S.root ? $('#unobf-vbody', S.root) : null;
    const foot = S.root ? $('#unobf-vfoot', S.root) : null;
    if (!body || !S.result) return;
    const seq = S.viewer.seq;
    S.viewer.loading = true;
    if (o.replace) body.innerHTML = '';
    try {
      const res = await window.seMenu.unobf.read({ outDir: S.result.outDir, rel, startLine, maxLines: CHUNK });
      if (seq !== S.viewer.seq) return;
      if (!res || res.ok === false) {
        if (o.replace) body.appendChild(h('div', { class: 'unobf-hint', style: 'padding:14px;', text: (res && res.error) || 'could not read file' }));
        if (foot) foot.textContent = (res && res.error) || 'read failed';
        return;
      }
      appendLines(body, res.lines || [], o.targetLine || 0);
      S.viewer.totalLines = res.totalLines || 0;
      S.viewer.endLine = res.endLine || 0;
      if (foot) renderFooter(foot, res);
    } catch (e) {
      if (seq !== S.viewer.seq) return;
      if (foot) foot.textContent = 'read failed: ' + e.message;
    } finally {
      if (seq === S.viewer.seq) S.viewer.loading = false;
    }
  }

  function appendLines(body, lines, targetLine) {
    const frag = document.createDocumentFragment();
    for (const ln of lines) {
      const row = h('div', { class: 'unobf-vrow' + (targetLine && ln.n === targetLine ? ' target' : ''), dataset: { n: String(ln.n) } },
        h('span', { class: 'unobf-vline-n', text: String(ln.n) }),
        h('span', { class: 'unobf-vline', text: ln.text === '' ? ' ' : ln.text }),
      );
      frag.appendChild(row);
    }
    body.appendChild(frag);
    if (targetLine) {
      const esc = (window.CSS && CSS.escape) ? CSS.escape(String(targetLine)) : String(targetLine);
      const row = body.querySelector(`.unobf-vrow[data-n="${esc}"]`);
      if (row && row.scrollIntoView) row.scrollIntoView({ block: 'center' });
    }
  }

  function renderFooter(foot, res) {
    foot.innerHTML = '';
    foot.appendChild(h('span', {
      class: 'unobf-vfoot-text',
      text: `Lines ${fmtInt(res.startLine)}-${fmtInt(res.endLine)} of ${fmtInt(res.totalLines)} \u00b7 ${fmtSize(res.totalBytes)}`,
    }));
    if (res.hasMore) {
      foot.appendChild(h('button', {
        class: 'btn btn-xs btn-primary',
        text: `Load next ${CHUNK} lines`,
        onclick: () => {
          if (S.viewer.loading || !S.viewer.rel) return;
          loadChunk(S.viewer.rel, S.viewer.endLine + 1, { replace: false });
        },
      }));
    }
  }

  async function copyView() {
    const body = S.root ? $('#unobf-vbody', S.root) : null;
    if (!body) return;
    const rows = Array.from(body.querySelectorAll('.unobf-vrow'));
    if (!rows.length) { toast({ type: 'info', title: 'Nothing to copy', message: 'No lines loaded.', timeout: 3000 }); return; }
    const text = rows.map(r => r.querySelector('.unobf-vline').textContent).join('\n');
    try {
      await copyText(text);
      toast({ type: 'success', title: 'Copied', message: `${rows.length} lines copied.`, timeout: 2500 });
    } catch (e) {
      toast({ type: 'error', title: 'Copy failed', message: e.message, timeout: 4000 });
    }
  }

  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try { await navigator.clipboard.writeText(text); return; } catch (e) { /* fall through */ }
    }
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

  /* -------------------------------------------------------------- folder */

  async function openFolder() {
    const btn = S.root ? $('#unobf-open-folder', S.root) : null;
    const p = btn && btn.dataset.path;
    if (!p) return;
    try { await window.seMenu.unobf.openFolder({ path: p }); }
    catch (e) { toast({ type: 'error', title: 'Open failed', message: e.message, timeout: 4000 }); }
  }

  async function zipAll() {
    if (!S.result) return;
    try {
      const res = await window.seMenu.unobf.zipAll({ outDir: S.result.outDir });
      if (res && res.ok) toast({ type: 'success', title: 'Zip saved', message: res.savedTo, timeout: 5000 });
      else toast({ type: 'error', title: 'Zip failed', message: (res && res.error) || 'unknown error', timeout: 5000 });
    } catch (e) {
      toast({ type: 'error', title: 'Zip failed', message: e.message, timeout: 5000 });
    }
  }

  /* ------------------------------------------------------------ lifecycle */

  function mount(container) {
    S.mounted = true;
    buildUI(container);
  }

  function unmount() {
    clearTimeout(S.searchTimer);
    S.searchSeq++;
    S.viewer.seq++;
    S.mounted = false;
    S.root = null;
  }

  M.unobf = { mount, unmount, open, accept: (p, name) => acceptFile(p, name) };

  /* ----------------------------------------------------------------- styles */

  const style = document.createElement('style');
  style.textContent = `
    .unobf-page { display: flex; flex-direction: column; gap: var(--gap-section); }

    /* ---- hero ---- */
    .unobf-hero { display: flex; align-items: flex-end; justify-content: space-between; gap: 24px; padding: 2px 2px 6px; flex-wrap: wrap; }
    .unobf-hero-main { min-width: 0; }
    .unobf-eyebrow { display: flex; align-items: center; gap: 7px; font-family: var(--font-mono); font-size: 0.58rem; letter-spacing: 0.16em; color: var(--text-3); text-transform: uppercase; }
    .unobf-eyebrow-dot { width: 5px; height: 5px; border-radius: 50%; background: var(--acc-2); box-shadow: 0 0 10px var(--acc-2); }
    .unobf-title { font-size: 1.95rem; font-weight: 700; letter-spacing: -0.035em; line-height: 1.02; margin: 7px 0 6px; }
    .unobf-title .accent { background: var(--grad); -webkit-background-clip: text; background-clip: text; color: transparent; }
    .unobf-lede { margin: 0; max-width: 660px; font-size: 0.74rem; line-height: 1.55; color: var(--text-2); }
    .unobf-hero-side { display: flex; flex-direction: column; align-items: flex-end; gap: 7px; }
    .unobf-status { font-family: var(--font-mono); font-size: 0.58rem; letter-spacing: 0.12em; text-transform: uppercase; padding: 4px 9px; border-radius: 999px; border: 1px solid var(--stroke-2); color: var(--text-2); background: rgba(255,255,255,0.03); white-space: nowrap; }
    .unobf-status[data-state="done"], .unobf-status[data-state="ok"] { border-color: rgba(99,180,141,0.42); color: #b7e3cd; background: rgba(99,180,141,0.10); }
    .unobf-status[data-state="warn"] { border-color: rgba(207,167,94,0.45); color: #ecd9ae; background: rgba(207,167,94,0.10); }
    .unobf-status[data-state="error"], .unobf-status[data-state="err"] { border-color: rgba(212,127,127,0.45); color: #efc8c8; background: rgba(212,127,127,0.10); }
    .unobf-status[data-state="running"] { border-color: var(--acc-line); color: var(--acc-3); background: var(--acc-soft); }
    .unobf-status-text { font-family: var(--font-mono); font-size: 0.62rem; color: var(--text-3); max-width: 420px; text-align: right; line-height: 1.5; }

    /* ---- run card ---- */
    .unobf-run .unobf-run-grid { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(260px, 1fr); gap: 20px; padding: var(--space-card); }
    .unobf-source { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
    .unobf-block-head { display: flex; align-items: center; gap: 9px; padding: 11px var(--space-card) 8px; }
    .unobf-run .unobf-block-head { padding: 0; }
    .unobf-block-head-text { min-width: 0; }
    .unobf-block-actions { margin-left: auto; display: flex; gap: 7px; align-items: center; flex-wrap: wrap; }
    .unobf-drop { display: flex; align-items: center; gap: 14px; padding: 18px; border: 1.5px dashed var(--stroke-2); border-radius: var(--r-lg); background: rgba(255,255,255,0.018); transition: border-color var(--t-fast) var(--ease), background var(--t-fast) var(--ease); cursor: default; }
    .unobf-drop.drag { border-color: var(--acc-2); background: var(--acc-soft); }
    .unobf-drop.has-file { border-style: solid; border-color: rgba(99,180,141,0.45); background: rgba(99,180,141,0.06); }
    .unobf-drop-icon { display: grid; place-items: center; width: 46px; height: 46px; flex-shrink: 0; border-radius: 12px; border: 1px solid var(--stroke); background: rgba(255,255,255,0.035); color: var(--text-2); }
    .unobf-drop.has-file .unobf-drop-icon { color: #a7e0c0; border-color: rgba(99,180,141,0.35); }
    .unobf-drop-text { min-width: 0; }
    .unobf-drop-title { font-size: 0.84rem; font-weight: 620; letter-spacing: -0.01em; }
    .unobf-drop-sub { font-size: 0.68rem; color: var(--text-3); margin-top: 2px; }
    .unobf-drop-name { margin-left: auto; font-family: var(--font-mono); font-size: 0.66rem; color: var(--text-3); max-width: 38%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .unobf-drop.has-file .unobf-drop-name { color: #a7e0c0; }
    .unobf-progress { height: 3px; border-radius: 999px; background: rgba(255,255,255,0.06); overflow: hidden; }
    .unobf-progress-bar { height: 100%; width: 0%; border-radius: inherit; background: var(--grad); transition: width var(--t-med) var(--ease); }
    .unobf-progress.active .unobf-progress-bar { width: 100% !important; animation: unobf-indet 1.3s ease-in-out infinite; background-size: 200% 100%; }
    .unobf-progress.done .unobf-progress-bar { background: linear-gradient(90deg, #63b48d, #8fd4b4); }
    @keyframes unobf-indet { 0% { transform: translateX(-100%); } 100% { transform: translateX(100%); } }
    .unobf-opts { display: flex; flex-wrap: wrap; gap: 6px 14px; }
    .unobf-opt { display: flex; align-items: center; gap: 6px; font-size: 0.68rem; color: var(--text-2); cursor: pointer; }
    .unobf-opt input { accent-color: var(--acc-2); }
    .unobf-hint { font-size: 0.68rem; color: var(--text-3); line-height: 1.55; }
    .unobf-run-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: auto; }

    .unobf-flow { border-left: 1px solid var(--stroke); padding-left: 18px; display: flex; flex-direction: column; gap: 10px; min-width: 0; }
    .unobf-flow-title { font-size: 0.58rem; letter-spacing: 0.14em; text-transform: uppercase; color: var(--text-3); }
    .unobf-flow-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px; }
    .unobf-flow-step { display: grid; grid-template-columns: 12px 62px minmax(0, 1fr); align-items: center; gap: 8px; padding: 5px 0; font-size: 0.68rem; border-bottom: 1px solid rgba(255,255,255,0.035); }
    .unobf-flow-step:last-child { border-bottom: none; }
    .unobf-flow-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--stroke-3); justify-self: center; }
    .unobf-flow-step[data-state="ok"] .unobf-flow-dot { background: var(--ok); box-shadow: 0 0 8px rgba(99,180,141,0.55); }
    .unobf-flow-step[data-state="warn"] .unobf-flow-dot { background: var(--warn); box-shadow: 0 0 8px rgba(207,167,94,0.5); }
    .unobf-flow-step[data-state="err"] .unobf-flow-dot { background: var(--err); box-shadow: 0 0 8px rgba(212,127,127,0.5); }
    .unobf-flow-step[data-state="skip"] .unobf-flow-dot { background: transparent; border: 1px solid var(--stroke-3); }
    .unobf-flow-label { color: var(--text-2); font-family: var(--font-mono); font-size: 0.62rem; letter-spacing: 0.04em; }
    .unobf-flow-value { color: var(--text-1); font-family: var(--font-mono); font-size: 0.62rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .unobf-flow-step[data-state="pending"] .unobf-flow-value { color: var(--text-3); }
    .unobf-flow-note { font-size: 0.62rem; line-height: 1.55; color: var(--text-3); margin-top: auto; border-top: 1px solid var(--stroke); padding-top: 10px; }

    /* ---- metrics ---- */
    .unobf-metrics { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; }
    .unobf-metric { border: 1px solid var(--stroke); border-radius: var(--r-md); padding: 10px 12px; background: linear-gradient(160deg, rgba(255,255,255,0.045), rgba(255,255,255,0.012)); min-width: 0; }
    .unobf-metric-label { font-size: 0.55rem; letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-3); }
    .unobf-metric-value { font-family: var(--font-mono); font-size: 1.05rem; font-weight: 600; letter-spacing: -0.02em; margin-top: 3px; font-variant-numeric: tabular-nums; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .unobf-metric-sub { font-size: 0.6rem; color: var(--text-3); margin-top: 1px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .unobf-metric[data-tone="ok"] .unobf-metric-value { color: #a7e0c0; }
    .unobf-metric[data-tone="warn"] .unobf-metric-value { color: #ecd9ae; }
    .unobf-metric[data-tone="err"] .unobf-metric-value { color: #efc8c8; }

    /* ---- detected ---- */
    .unobf-detect-body { padding: 0 var(--space-card) var(--space-card); display: flex; flex-direction: column; gap: 9px; }
    .unobf-detect-grid { display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: 1px; background: var(--stroke); border: 1px solid var(--stroke); border-radius: var(--r-md); overflow: hidden; }
    .unobf-detect-k { background: rgba(255,255,255,0.025); padding: 7px 11px; font-family: var(--font-mono); font-size: 0.64rem; color: var(--text-3); }
    .unobf-detect-v { background: rgba(10,12,16,0.55); padding: 7px 11px; font-family: var(--font-mono); font-size: 0.64rem; color: var(--text-1); overflow-wrap: anywhere; }
    .unobf-notes { display: flex; flex-direction: column; gap: 3px; }
    .unobf-note-line { font-size: 0.64rem; color: var(--text-3); line-height: 1.5; padding-left: 10px; border-left: 2px solid var(--stroke-2); overflow-wrap: anywhere; }

    /* ---- output ---- */
    .unobf-searchbar { display: flex; align-items: center; gap: 9px; margin: 0 var(--space-card) 8px; padding: 0 11px; border: 1px solid var(--stroke-2); border-radius: var(--r-md); background: rgba(255,255,255,0.025); transition: border-color var(--t-fast); }
    .unobf-searchbar:focus-within { border-color: var(--acc-line); box-shadow: 0 0 0 3px rgba(139,124,246,0.09); }
    .unobf-searchbar-icon { color: var(--text-3); display: grid; place-items: center; }
    .unobf-searchbar-input { flex: 1; min-width: 0; border: none; background: transparent; color: var(--text-1); font-family: var(--font-mono); font-size: 0.74rem; padding: 9px 0; outline: none; }
    .unobf-searchbar-input::placeholder { color: var(--text-3); }
    .unobf-searchbar-key { font-family: var(--font-mono); font-size: 0.6rem; color: var(--text-3); border: 1px solid var(--stroke); border-radius: 4px; padding: 1px 5px; }
    .unobf-search-meta { padding: 0 var(--space-card) 8px; font-family: var(--font-mono); font-size: 0.6rem; color: var(--text-3); }

    .unobf-work { display: grid; grid-template-columns: minmax(300px, 380px) minmax(0, 1fr); border-top: 1px solid var(--stroke); height: 640px; }
    .unobf-side { border-right: 1px solid var(--stroke); display: flex; flex-direction: column; min-width: 0; min-height: 0; }
    .unobf-listtabs { display: flex; gap: 4px; padding: 8px 8px 6px; border-bottom: 1px solid var(--stroke); flex-wrap: wrap; }
    .unobf-listtab { display: flex; align-items: center; gap: 5px; padding: 5px 9px; border-radius: 7px; border: 1px solid transparent; background: transparent; color: var(--text-3); font-family: var(--font-mono); font-size: 0.62rem; cursor: pointer; }
    .unobf-listtab:hover { color: var(--text-1); background: rgba(255,255,255,0.04); }
    .unobf-listtab.active { color: var(--acc-3); border-color: var(--acc-line); background: var(--acc-soft); }
    .unobf-tabcount { font-size: 0.52rem; color: var(--text-3); border: 1px solid var(--stroke); border-radius: 999px; padding: 0 5px; }
    .unobf-listtab.active .unobf-tabcount { color: var(--acc-3); border-color: var(--acc-line); }
    .unobf-listfilter { padding: 7px 8px 6px; border-bottom: 1px solid var(--stroke); }
    .unobf-listfilter input { width: 100%; box-sizing: border-box; border: 1px solid var(--stroke); border-radius: 7px; background: rgba(255,255,255,0.03); color: var(--text-1); font-family: var(--font-mono); font-size: 0.64rem; padding: 6px 9px; outline: none; }
    .unobf-listfilter input:focus { border-color: var(--acc-line); }
    .unobf-listfilter input::placeholder { color: var(--text-3); }
    .unobf-list { flex: 1; overflow-y: auto; padding: 6px; display: flex; flex-direction: column; gap: 1px; min-height: 0; }

    .unobf-item { display: flex; align-items: center; gap: 8px; padding: 6px 8px; border-radius: 7px; cursor: pointer; border: 1px solid transparent; outline: none; }
    .unobf-item:hover { background: rgba(255,255,255,0.045); }
    .unobf-item:focus-visible { border-color: var(--acc-line); }
    .unobf-item.active { background: var(--acc-soft); border-color: var(--acc-line); }
    .unobf-item-icon { color: var(--text-3); display: grid; place-items: center; flex-shrink: 0; }
    .unobf-item.active .unobf-item-icon { color: var(--acc-2); }
    .unobf-item-text { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 1px; text-align: left; }
    .unobf-item-title { font-family: var(--font-mono); font-size: 0.65rem; color: var(--text-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .unobf-item-sub { font-family: var(--font-mono); font-size: 0.54rem; color: var(--text-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

    .unobf-class { border-radius: 7px; }
    .unobf-class.open { background: rgba(255,255,255,0.018); border: 1px solid var(--stroke); margin: 1px 0; }
    .unobf-class-head { display: flex; align-items: center; gap: 6px; padding: 6px 7px; border-radius: 7px; cursor: pointer; border: 1px solid transparent; outline: none; }
    .unobf-class-head:hover { background: rgba(255,255,255,0.045); }
    .unobf-class-head:focus-visible { border-color: var(--acc-line); }
    .unobf-class-head.active { background: var(--acc-soft); border-color: var(--acc-line); }
    .unobf-class-caret { color: var(--text-3); display: grid; place-items: center; flex-shrink: 0; }
    .unobf-methods { display: flex; flex-direction: column; gap: 1px; padding: 2px 6px 7px 22px; }
    .unobf-method { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; width: 100%; text-align: left; padding: 4px 7px; border: none; border-radius: 6px; background: transparent; color: var(--text-2); cursor: pointer; font-family: var(--font-mono); font-size: 0.59rem; }
    .unobf-method:hover { background: rgba(255,255,255,0.05); color: var(--text-1); }
    .unobf-method-sig { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
    .unobf-method-line { color: var(--text-3); font-size: 0.52rem; flex-shrink: 0; }

    .unobf-hit-loc { display: flex; align-items: baseline; gap: 0; flex-shrink: 0; max-width: 44%; }
    .unobf-hit-file { font-family: var(--font-mono); font-size: 0.6rem; color: var(--acc-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .unobf-hit-line { font-family: var(--font-mono); font-size: 0.56rem; color: var(--text-3); }
    .unobf-hit-preview { font-family: var(--font-mono); font-size: 0.57rem; color: var(--text-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; flex: 1; }
    .unobf-item[data-line] { align-items: baseline; gap: 6px; }

    /* ---- viewer ---- */
    .unobf-viewer { display: flex; flex-direction: column; min-width: 0; min-height: 0; background: rgba(6,7,10,0.35); position: relative; }
    .unobf-viewbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 7px 10px; border-bottom: 1px solid var(--stroke); background: rgba(10,12,16,0.7); flex-shrink: 0; }
    .unobf-viewbar-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
    .unobf-viewbar-icon { color: var(--acc-2); display: grid; place-items: center; flex-shrink: 0; }
    .unobf-viewbar-text { min-width: 0; }
    .unobf-viewbar-name { font-family: var(--font-mono); font-size: 0.66rem; color: var(--text-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .unobf-viewbar-meta { font-family: var(--font-mono); font-size: 0.55rem; color: var(--text-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-top: 1px; }
    .unobf-viewbar-actions { display: flex; gap: 5px; flex-shrink: 0; }
    .unobf-vbody { flex: 1; overflow: auto; padding: 8px 0; min-height: 0; }
    .unobf-vrow { display: flex; align-items: flex-start; gap: 12px; padding: 0 14px; font-family: var(--font-mono); font-size: 0.66rem; line-height: 1.6; white-space: pre; }
    .unobf-vrow:hover { background: rgba(255,255,255,0.028); }
    .unobf-vrow.target { background: rgba(139,124,246,0.14); box-shadow: inset 2px 0 0 var(--acc-2); }
    .unobf-vline-n { width: 48px; flex-shrink: 0; text-align: right; color: var(--text-3); user-select: none; font-variant-numeric: tabular-nums; }
    .unobf-vline { color: #cfd6e2; }
    .unobf-vbody.wrap .unobf-vrow { white-space: pre-wrap; }
    .unobf-vbody.wrap .unobf-vline { white-space: pre-wrap; word-break: break-word; overflow-wrap: anywhere; min-width: 0; }
    .unobf-vfoot { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 6px 10px; border-top: 1px solid var(--stroke); background: rgba(10,12,16,0.55); font-family: var(--font-mono); font-size: 0.58rem; color: var(--text-3); flex-shrink: 0; min-height: 18px; }
    .unobf-outdir { padding: 7px var(--space-card) 9px; border-top: 1px solid var(--stroke); font-family: var(--font-mono); font-size: 0.58rem; color: var(--text-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

    /* ---- empty states ---- */
    .unobf-empty { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; gap: 6px; padding: 34px 24px; flex: 1; min-height: 220px; }
    .unobf-empty-sm { min-height: 180px; padding: 22px 14px; }
    .unobf-empty-icon { width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center; border: 1px solid var(--stroke); background: rgba(255,255,255,0.03); color: var(--text-3); margin-bottom: 4px; }
    .unobf-empty-title { font-size: 0.78rem; font-weight: 600; }
    .unobf-empty-sub { font-size: 0.66rem; color: var(--text-3); max-width: 330px; line-height: 1.55; }

    /* ---- responsive ---- */
    @media (max-width: 1080px) {
      .unobf-run .unobf-run-grid { grid-template-columns: minmax(0, 1fr); }
      .unobf-flow { border-left: none; border-top: 1px solid var(--stroke); padding-left: 0; padding-top: 12px; }
      .unobf-metrics { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .unobf-work { grid-template-columns: minmax(0, 1fr); height: auto; }
      .unobf-side { border-right: none; border-bottom: 1px solid var(--stroke); max-height: 320px; }
      .unobf-viewer { min-height: 420px; height: 520px; }
    }
    @media (max-width: 760px) {
      .unobf-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
  `;
  document.head.appendChild(style);

})(window.SEMENU);
