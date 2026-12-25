# SE-MENU

A compact liquid-glass utility console for Windows. Animated glass background,
five workspaces, real measurements.

![stack](https://img.shields.io/badge/Electron-33-8b7cf6) ![platform](https://img.shields.io/badge/Windows-11-9ba3af) ![version](https://img.shields.io/badge/version-1.0.12-a78bfa)

---

## What it is

SE-MENU is a small floating glass window with five workspaces:

| Tab | Contents |
|---|---|
| **OpenCode Reset Tokens** | launches the OpenCode Infinite launcher and resets its token state |
| **Il2CppDumper** | IL2CPP metadata decrypt and repair - container seeds and Gilla GMW1/GMW2 wrappers - Il2CppDumper run, generic decode for non-IL2CPP APKs, dump index and search, naming analysis, run log |
| **Unobf** | deobfuscates and decompiles APK, DEX, JS, Lua, JSON, XML, ELF (including annotated AArch64 disassembly), .NET, scripts, PNG and PCM audio into separate readable files with a class/method explorer, chunked code viewer and literal search |
| **Obf** | AST-level JavaScript obfuscation (light / medium / strong, sandbox-verified), Lua identifier renaming, and a self-decoding SMOB vault for every other file type |
| **Settings** | Background animation picker with live previews, speed/intensity/blur/brightness/opacity/quality controls · UI scale, glass transparency and blur, accent colour, compact mode · updates and about |

The animated background renders on its own canvas inside the window and sits
behind every frosted panel, so the glass refracts whatever is moving.

## Run it

```bash
npm install
npm start          # launch from source
npm run selftest   # smoke checks + report
npm run test:il2cpp -- --dump   # IL2CPP pipeline acceptance test
npm run test:obf   # Unobf / Obf suite (real APKs when present, JS + Lua round trips)
npm run test:gmw   # GMW1/GMW2 recovery tests on the Gilla build
npm run dist       # build the installer and portable executable
```

Pre-built binaries live in `dist/`:

- `semenu-v1.0.12-Setup.exe` - NSIS installer
- `semenu-v1.0.12.exe` - single-file portable build

## Background animations

Six render styles, all drawn on one canvas behind the glass:

| Style | Look |
|---|---|
| **Liquid Glass** | slow reflective light fields with drifting specular streaks |
| **Dark Waves** | layered silver wave ribbons |
| **Atmospheric** | drifting fog banks and ambient light |
| **Particles** | depth-sorted floating dust with bokeh |
| **Aurora** | swaying vertical light curtains |
| **Abstract** | rotating ring and rounded-rect outlines |

Every style responds to the speed, intensity, blur, brightness, opacity and
quality settings in the Settings tab, and the selection persists across
restarts.

## Liquid glass

Panels use a layered recipe rather than a flat transparent fill:

* `backdrop-filter: blur(20px) saturate(150%)` over the live canvas
* three-stop translucent gradient (top-lit glass falloff)
* 1px inner hairline highlight on the top edge
* diagonal specular sheen overlay on cards and panels
* soft outer shadow for separation

Glass transparency and blur are both user-adjustable in Settings.

## IL2CPP workspace

For Unity games built with IL2CPP. Point it at an APK, or at an extracted
`libil2cpp.so` plus `global-metadata.dat`, and it walks the whole chain:

- **Decrypt** — the container's S-box and per-section seeds are derived from the
  matching `libil2cpp.so`. The reader is profile-driven: header layout, row roles,
  per-row biases and seeds are data, so a different build format decrypts without
  changing the reader. Every section is verified field by field before anything
  is written; a section the container carries in a non-stock form is passed
  through and listed as not proven, never scored as verified. When no hypothesis
  passes, the pair is detached and the scores are reported instead of a guess.
- **GMW1 / GMW2 (Gilla)** - metadata wrapped by libgmw.so is unwrapped in two
  layers. The GMW1 header points at ChaCha20-Poly1305 chunks; the key is derived
  by running libgmw.so's bytecode VM (K_vm), bound by HKDF to the SHA-256 of the
  APK's v2/v3 signing certificate and the header salt. The VM layout is read
  from libgmw.so `.rodata` on every run (ChaCha sigma, key-table slot, jump
  table, program and the substitution tables plus op map in build order); a
  candidate key table is accepted only after it runs the whole program to its
  halt opcode with zero invalid encodings. Every chunk tag and the final tag
  must authenticate before anything is written. The inner GMW2 layer is a
  descriptor table store encrypted with a xorshift64 stream and an S-box read
  from the matching libil2cpp.so. Three header layouts are proven against the
  file before use: 66 descriptors `{count, off, size}` in the older build, 116
  descriptors `{size, off, count}` in the v2 build, and 100 descriptors
  `{off, count, size}` in the newest Gilla build (7 encrypted tables, 22 raw).
  A build only proceeds when its descriptor field order, strides, physical
  ranges and empty rows all agree. Tables are mapped to stock v31 sections
  (the v2 build adds `fieldRefs`; the newest build adds `fieldRefs` plus
  `referencedAssemblies`, `exportedTypeDefinitions`,
  `unresolvedVirtualCallParameterTypes` and
  `unresolvedVirtualCallParameterRanges`), enum parent/element types and
  attribute blobs are translated (the attribute blob slice uses the descriptor
  count, not its padded byte size), and rows that match no stock section are
  listed as dropped rather than guessed. When a build's S-box VA or header seed
  moves, the detector also scans libil2cpp.so `.rodata` permutation windows and
  the image's MOVZ/MOVK 64-bit constant pool before giving up. `report.md`
  records the VM steps, K_vm, discovered VM layout, cert hash, GMW2 profile,
  header seed, S-box VA, table count and every rewrite. Electron ships no
  native ChaCha20-Poly1305 cipher, so the AEAD has a pure-JS RFC 8439
  implementation that Node's native cipher cross-checks.
- **Repair** - container defects are corrected and logged: `genericContainerIndex`
  restored to its stock slot, `elementTypeIndex` derived per enum from its own
  `value__`, `fieldRefs` retargeted from type-definition indices or resolved
  through byval type indices when already stock-shaped (detached only when
  rows still address no field), `stringLiteral` widened from the container's
  4-byte offset array to stock `{length, dataIndex}` pairs. Repair
  runs even when the file validates, because a cross-table defect can leave every
  row in range and still stop the dumper.
- **Dump** — the bundled Il2CppDumper writes `dump.cs`, `il2cpp.h`, `script.json`,
  `stringliteral.json` and `DummyDll`.
- **Analyse** — the dump is indexed and searched in place, and 23 naming signals
  are measured against what a normal Unity assembly produces. Suggested renames
  are a worklist with evidence attached; nothing is applied to the dump.
- **Report** — `report.md` and `report.json` are a run log: what was read, what
  changed, what could not be recovered, what was not checked, and every output
  with its real size. `types.csv` carries one row per type with its role.
- **Non-IL2CPP APKs** — when `libil2cpp.so` or `global-metadata.dat` is absent
  the same button runs the generic decode pipeline and shows the readable files
  in the same workspace, without changing the layout.

## Unobf and Obf

Both tabs write to a fresh folder under the system temp directory. Input files
are never modified and decoded code is never executed.

**Unobf** turns any supported input into separate readable files:

- APK / XAPK / ZIP / JAR / DEX are unpacked recursively (nested payload
  archives included). DEX classes become Java files and one full smali listing;
  `AndroidManifest.xml` is decoded from binary AXML; `resources.arsc` is decoded
  into a readable resource table with its global string pool.
- **Unity IL2CPP APKs** — when an archive carries `libil2cpp.so` plus
  `global-metadata.dat` (and `libgmw.so` for a GMW1 wrapper), Unobf runs the
  same asynchronous recovery as the Dumper workspace: GMW1/GMW2 or container
  decryption, metadata validation/repair and the bundled Il2CppDumper, while
  the bundled Cpp2IL runs IL recovery from the same decrypted metadata in
  parallel with the dumper (Unity version read from `libil2cpp.so`) and ILSpy
  decompiles the recovered DLLs into cleaned C#. It writes `il2cpp/dump.cs`,
  `il2cpp/source/<Assembly>/*.cs` (3,955 files on `gilla-latest.apk`, 2.44 M
  lines, `Assembly-CSharp` first), `il2cpp/source-index.txt`,
  `il2cpp/ilspy.log`,
  `il2cpp/classes-index.txt`, `il2cpp/report.md`, `il2cpp/stringliteral.json`,
  `il2cpp/types.csv` and, when decryption was needed,
  `il2cpp/global-metadata.decrypted.dat`. Cleanup rewrites the C# in place:
  `using Cpp2ILInjected;` lines, `Cpp2ILHelpers.NoteDecompilerIssue(...)` calls
  and `//IL_<hex>:` comments are stripped, and project scaffolding files
  (`*.csproj`, `AssemblyInfo.cs`, `Cpp2ILHelpers.cs`) are removed. IL2CPP types
  and those sources are prepended in importance order: `Assembly-CSharp` game
  types first, then other app/third-party assemblies, Unity and system
  assemblies (compiler-generated helpers last within each assembly), followed
  by DEX classes and native images. Clicking an IL2CPP type or method opens its
  cleaned C# file at the mapped line; types and methods without a decompiled
  body fall back to `il2cpp/dump.cs`. Limits stay explicit in the summary and
  report: Cpp2IL IL recovery leaves unresolved metadata loads as placeholder
  values in parts of some bodies, ILSpy reports partial-decompile errors on a
  few assemblies (the error text stays in the affected files and
  `il2cpp/ilspy.log`), 79 framework DLLs stay `dump.cs`-only, too-big methods
  skipped by Cpp2IL are listed, `libil2cpp.so` is disassembled separately as
  AArch64, and encrypted content bundles that have no recovered format/key
  remain listed as unhandled — on `gilla-latest.apk` that is
  `assets/gilla/main.bundle` (639 MB, over the 256 MB entry cap) and
  `assets/gilla/content.bundle` (209 MB, binary). On the new build 4,540 of
  18,801 types and 31,409 of 133,997 methods map to decompiled C# bodies; the
  rest keep the `dump.cs` fallback.
- JavaScript is pretty-printed, and deobfuscated when `_0x…` identifiers are
  present (IIFE unwrap, constant folding in a bounded side-effect-free
  interpreter, switch-state deflatten, dead-code and decoder removal, readable
  renaming).
- Lua is indented with constant `..` chains folded; JSON is pretty-printed;
  .NET assemblies get a type and method listing; shell scripts and text stay
  verbatim.
- AArch64 ELF binaries get section and symbol listings **plus a full native
  disassembly** of `.text` and `.plt` (capstone engine, 4-byte word per line,
  `.word` placeholders where bytes are data). Functions come from defined
  `FUNC` symbols and `.eh_frame_hdr` FDEs, so stripped/local functions are
  listed as `sub_<addr>`; sizes run to the next function. PLT stubs are mapped
  to import names through `.rela.plt` + `.plt`; `b`/`bl`/`b.cond`/`cbz`/`tbz`
  targets, `adr` and `adrp`+`add`/`ldr` address pairs are annotated inline with
  function names, `<func+0xoff>`, PLT imports, GOT imports and string literals
  from `.rodata`/`.data`. `.text` up to 4 MB is written as one static
  `native/<name>.asm.txt`; larger images (for example a 74 MB `.text`) are
  indexed and rendered on demand — line N maps directly to the N-th word of the
  image — with the complete function/PLT list in `native/<name>.functions.txt`.
  Each native binary also appears in the Classes tab as a pseudo-class whose
  functions jump to their listing lines (filter matches function names; lists
  are capped with a note pointing at the full index).
- PNG images decode to a readable info file (IHDR dimensions, bit depth, colour
  type, chunk table with CRCs, embedded text, inflated IDAT size checked against
  the scanline layout). Headerless `.pcm` audio is analysed as 16-bit LE mono:
  sample count, peak, RMS, DC mean, clipping, zero crossings and a 64-slice
  amplitude envelope (duration/pitch at 44.1/48 kHz are labelled as what-if).
- Unknown binaries report printable strings where available; media/binary blobs
  are listed as such. Every entry, source, class and method carries real counts,
  and decoders that cannot read a section say so in the report.
- The output section has Sources, Classes (expandable method lists that jump to
  source lines), Entries and Hits (literal search across every decoded file)
  tabs, a chunked line-numbered viewer with load-more, copy, open folder and
  zip-all. On-demand native listings are generated when viewed in the same app
  session and are not stored on disk.

**Obf** protects a file:

- JavaScript: scope-aware renaming, encoded string array (rotated, XOR key for
  strong), boolean and number encoding, opaque dead branches, and control-flow
  flattening with a switch dispatcher in the strong profile. The original and
  obfuscated programs run in a sandboxed interpreter; the run is marked verified
  only when their output is identical.
- Lua: identifier renaming with table fields preserved, plus a vault.
- Every other kind: a SMOB vault envelope (`SMOB` magic, deflateRaw, per-run
  keyed XOR, CRC32 and original-size header) with a self-decoding JS stub.
- Outputs are previewed in-tab with copy, save-as and open-folder actions.

## Architecture

```
src/
  main/
    main.js      window, IPC, tray, dialogs, benchmark/stress workers, self-test
    system.js    OS telemetry: os.cpus() deltas + one PowerShell CIM snapshot
    net.js       ping, HTTP throughput, DNS, traceroute, raw HTTP, interfaces
    updater.js   version compare, manifest parsing, resumable download, SHA-256, install
    il2cpp-extract.js     APK unzip and lib/metadata discovery
    il2cpp-decrypt.js     container S-box + seed recovery, section verify, convert
    il2cpp-gmw.js         Gilla GMW1 wrapper (VM key, cert-bound ChaCha20-Poly1305) + GMW2 table layer -> stock v31
    il2cpp-metadata.js    v31 validator and repairer
    il2cpp-binary.js      ELF relocations and Il2CppType table
    il2cpp-dump-index.js  dump.cs index and cache
    il2cpp-crosscheck.js  metadata vs dump.cs vs binary
    il2cpp-obfuscation.js 23 naming signals, role propagation, rename worklist
    il2cpp-report.js      run log, report.md/json, types.csv, rename map
    il2cpp-query.js       search, type detail, re-analysis of an output folder
    il2cpp-unobf.js       shared async IL2CPP recover/dump/index pipeline for Unobf
    il2cpp-decomp.js      Cpp2IL + ILSpy decompilation, C# cleanup, source index and type/method line mapping
    obf/
      index.js       Unobf / Obf orchestrator, source index, readers, search
      zip.js         pure-Node ZIP reader
      detect.js      magic/format detection and text-language scoring
      elf.js         ELF header, sections and symbol listings
      arm64.js       AArch64 disassembler (capstone), functions, PLT imports, annotations
      media.js       PNG info decoder and raw PCM analyser
      axml.js        binary AndroidManifest.xml decoder
      arsc.js        Android resource table decoder (string pools + resources)
      dex.js         DEX parser and Dalvik disassembler
      dex-java.js    DEX to readable Java decompiler with method line index
      dotnet.js      .NET metadata type/method lister
      lua.js         Lua tokenizer, formatter and constant folder
      js-core.js     bounded AST interpreter for folding and verification
      js-scope.js    scope analysis and identifier renaming
      js-deobf.js    JavaScript deobfuscation passes
      js-obf.js      JavaScript obfuscation profiles
      vault.js       SMOB vault encode/decode and decode stub
  preload/
    preload.js   the only bridge to the renderer (contextBridge, no nodeIntegration)
  renderer/
    index.html     shell + tab templates
    styles/        design system (tokens, glass recipe, motion)
    js/
      app.js       bootstrap, tab registry, title bar, window size memory
      dom.js       DOM builder, icon set, toasts, tooltips, modals, bus
      background.js animated background engine (six styles)
      charts.js    canvas LineChart / Gauge / Spark
      netlab.js    Network Lab
      sysmon.js    System Monitor
      timelab.js   Time Lab
      animlab.js   Animation Lab
      perf.js      Performance Bench
      devtools.js  Developer Console
      playground.js Component Playground
      utilities.js Utility Bench
      il2cpp-dumper.js IL2CPP workspace
      unobf.js     Unobf workspace
      obf.js       Obf workspace
      updater-ui.js update banner, modal and status blocks
      settings.js  Settings tab
      selftest.js  automated checks
```

Security: `contextIsolation` on, `nodeIntegration` off, sandboxed preload with a
single namespaced bridge, CSP restricted to `self` plus the measurement
endpoints.

## Configuration

Settings live in `%APPDATA%\se-menu\config.json`, update settings in
`%APPDATA%\se-menu\update-config.json`. Both survive application updates
because they live outside the install directory. The window also remembers its
size, position and maximised state.

## Updates

Publish a release and point SE-MENU at it — full instructions, the manifest
format and the integrity model are in [UPDATE_SERVER.md](UPDATE_SERVER.md).

```json
{
  "version": "1.2.0",
  "downloadUrl": "https://example.com/semenu-v1.2.0-Setup.exe",
  "sha256": "…",
  "notes": "What changed"
}
```

## Credits

Made by **sside**.

## License

MIT.
