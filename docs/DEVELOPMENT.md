# Developing ByteCheck

## Prerequisites

| Tool | Why | Install |
|---|---|---|
| **MSVC C++ build tools** | Rust's Windows linker and the Windows SDK | Visual Studio 2022 Build Tools **or** any Visual Studio 2022/2026 edition with the *Desktop development with C++* workload |
| **Rust (stable, MSVC)** | Compiler and Cargo | rustup |
| WebView2 runtime | The desktop app's UI | Already on Windows 11 |

Not needed: **Node.js/npm** (the UI has no build step) and **conda/Python** (nothing in
ByteCheck uses Python).

`.cargo/config.toml` adds two Windows linker settings to every build: a static C runtime, and
`/DEPENDENTLOADFLAG:0x800` so imported DLLs load only from System32. Keep them; they stop DLL
planting.

Check dependencies for known vulnerabilities with:
```
cargo install cargo-audit --locked
```
```
cargo audit
```

```
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```
```
winget install --id Rustlang.Rustup -e
```
Then open a new terminal:
```
rustup default stable-x86_64-pc-windows-msvc
```

Last verified with Rust 1.100 and Visual Studio 2026 Community 18.12 on Windows 11.

## Build, test, run

```
cargo test --workspace                        # all tests (59, a few seconds)
cargo test -p bytecheck-deps -- --ignored     # live OSV.dev query (needs internet)
cargo run -p bytecheck-app                    # desktop app (debug)
cargo run -p bytecheck-cli -- scan --explain  # CLI (debug)
cargo run -p bytecheck-cli -- deps .          # library check of this repository
cargo build --release                         # both, optimised, into target\release
```

| | Time on the reference machine |
|---|---|
| First build (downloads crates, compiles YARA-X + wasmtime + Tauri) | about 5 minutes |
| Incremental debug build after editing core | 10–30 seconds |
| Release build | about 3.5 minutes |

The `dev` profile compiles dependencies at `opt-level = 2`, so debug builds scan at a realistic speed.

**Without YARA** (faster builds, much smaller binaries, no pattern rules):

```
cargo build -p bytecheck-cli --no-default-features
```

Release binaries are about 35 MB (app) and 27 MB (CLI), mostly YARA-X's WebAssembly runtime.

### Installer

```
cargo install tauri-cli --version "^2" --locked
cd app\src-tauri
cargo tauri build
```

This produces an NSIS setup `.exe` and an `.msi` under `target\release\bundle\` (targets set in
`tauri.conf.json`). The Tauri CLI downloads the NSIS and WiX toolsets on first use. **Not yet
verified for this project**, and the binaries are unsigned, so SmartScreen will warn. Sign them
before distributing.

## Repository layout

```
Cargo.toml                       workspace (core, deps, cli, app)
crates/
  bytecheck-core/                the engine; no UI code
    src/
      scan.rs                    orchestration: parallel walk, per-file pipeline, enrichment
      finding.rs                 data model shared by every front end
      knowledge.rs               explanation lookup (hierarchical rule ids)
      locations.rs               well-known folders, location classes, protected paths
      platform.rs                Win32: attributes, ADS, Authenticode, version info, MOTW, ShellExecute
      actions.rs                 quarantine/recycle/delete/clean/uninstall/disable/Defender/reveal
      quarantine.rs              reversible storage + registry backups
      allowlist.rs               "Ignore" persistence
      util.rs                    entropy, header sniffing, extension lists, %VAR% expansion
      detectors/
        hashdb.rs  yara.rs  heuristics.rs  junk.rs  duplicates.rs
        lnk.rs  persistence.rs  programs.rs
    data/
      explanations.toml          plain-language text for every rule id
      rules/builtin.yar          built-in YARA rules
      hashes/builtin.txt         built-in hash list
    tests/end_to_end.rs          scan → explain → quarantine → restore on a temp folder
  bytecheck-deps/                library check; the only crate with network code
    src/
      lib.rs                     scan(): discover → query → details → verify fixes → report
      lockfiles.rs               discovery and one parser per lockfile / environment format
      osv.rs                     OSV.dev client (batch query, advisory cache), VulnDb trait
      advice.rs                  classification, severity, merging, fix choice, commands, explanations
      version.rs                 version ordering per ecosystem (SemVer, PEP 440, generic)
  bytecheck-cli/                 `bytecheck` (clap)
app/
  src-tauri/                     Tauri 2 back end: commands in src/main.rs, config, icons
  ui/                            front end: index.html, styles.css, app.js (no build step)
docs/                            user guide, detection reference, this file
```

## How a scan works

```
ScanOptions ─► roots() ─► walkdir (no symlink follow, exclusions pruned)
                             │  par_bridge → rayon fold (one accumulator per worker)
                             ▼
                      process_file(path, metadata)
                        ├─ junk rule match (globset, age check) ─► grouped later
                        ├─ large-file / duplicate candidate
                        ├─ alternate data streams ─► heuristics::assess_stream
                        └─ read 4 KB header ─► content-worthy?
                              ├─ SHA-256 ─► HashDb
                              ├─ YARA-X (thread-local Scanner)
                              └─ if neither matched ─► heuristics::assess (score ≥ 40)
                             ▼
             reduce ─► junk groups, duplicates::find, persistence::scan, programs::scan
                             ▼
             enrich (signature, version info, Mark-of-the-Web) for threat/suspicious/startup
                             ▼
             finalize: drop ignored items, attach actions + explanations, sort, assign ids
```

A helper thread calls the progress callback every 250 ms. Cancellation stops the directory
walk, and in-flight files finish.

## How the library check works

```
discover(root) ─► lockfiles + Python environments ─► parse (never execute) ─► Package list
                                                         ▼
                 OSV /v1/querybatch (distinct ecosystem+name+version, 1,000 per request)
                                                         ▼
                 /v1/vulns/{id} for each hit (8 threads, cached in %LOCALAPPDATA%\ByteCheck\osv-cache)
                                                         ▼
     advice: classify → merge aliases → severity → fix candidate per package
                                                         ▼
     verify: query OSV for each candidate; if still affected, move up (≤ 4 rounds)
                                                         ▼
     DepFinding { kind, severity, fix, steps (commands), explanation, found_in } → DepsReport
```

`scan()` takes a `&dyn VulnDb`. The tests use a fake database, so they don't need the network;
only `osv::tests::live_osv_query` (ignored by default) talks to OSV.dev. The description of every
rule is in [DETECTION.md](DETECTION.md#code-libraries).

## Conventions

### Rule ids and explanations

Every finding has a `rule_id` such as `heur.double_extension` or `yara.builtin.Cryptominer`.
`knowledge::explain()` looks it up in `data/explanations.toml`, falling back to parent ids
(`yara.user_x.Rule` → `yara.user_x` → `yara`). **Every new rule id needs an explanation**, or a
parent that covers it. `knowledge::tests` checks the core ids. Explanations have five fields:
`summary`, `why_flagged`, `if_kept`, `if_removed`, `recommendation`. Write them for a
non-technical reader, and be honest about what removing the item costs.

### Evidence

`Finding.evidence` holds specific, human-readable reasons for *this* item, strongest first.
Prefix reassuring evidence with `(reassuring) ` and the UI shows it in green.

### Built-in YARA rules must not match ByteCheck itself

The rule source is compiled into ByteCheck's binaries. Write every literal as a regex with a
one-character class, for example `/p[o]wershell/ nocase` rather than `"powershell"`. The text in the
binary is then `p[o]wershell`, which the rule can't match. `yara::tests` verifies the rules
don't match their own source. The test marker is likewise assembled at run time
(`bytecheck_core::test_marker()`).

### Safety rules for actions

The threat model is in [SECURITY.md](../SECURITY.md): assume malware running as the same user
will try to make an elevated ByteCheck act for it.

- Front ends act on **finding IDs**, never on paths supplied by the UI. The Tauri commands
  re-read the finding from the stored report.
- **Delete and read files only through `platform::RemovableFile`.** It refuses paths that now
  lead through a link and deletes through the verified handle. Never call `fs::remove_file`
  on a scan result.
- Every destructive action calls `Locations::protection_reason()` at the moment it runs,
  on the real (resolved) path.
- **Treat everything under `%LOCALAPPDATA%\ByteCheck` as untrusted input** (quarantine
  metadata, the allowlist, user rules). Validate it before any privileged use. Registry
  restores are limited by `quarantine::registry_restore_allowed()`.
- Prefer reversible actions: Quarantine for threats, the Recycle Bin for user files. Permanent
  deletion is only for regenerable caches, or when the user picks it explicitly.
- Registry changes store a backup in the quarantine before modifying anything, and discard that
  backup if the change itself fails.
- **The library check treats lockfiles and OSV.dev responses as untrusted input.** It parses and
  never executes them, caps file and response sizes, and validates advisory ids
  (`osv::valid_id`) before using them in a URL or a cache file name. It only builds commands
  from names and versions that pass `advice::safe_token`. It never runs a package manager, and
  the app opens advisories by id, not by a URL the UI supplies.

## Adding a detector

1. Add a module under `crates/bytecheck-core/src/detectors/` and register it in `detectors/mod.rs`
   (`#[cfg(windows)]` if it uses the registry or Win32).
2. Produce `Finding`s with a new `rule_id`, a title, evidence, and `path`/`items`.
3. Call it from `scan::run` (file-based: inside `process_file`; system-wide: next to
   `persistence::scan`), behind a `ScanOptions` flag if it's optional.
4. Add explanations to `data/explanations.toml`.
5. If it needs new actions, extend `ActionKind`, `Finding::assign_default_actions`,
   `actions.rs`, the Tauri `act` command, and `ACTIONS` in `app/ui/app.js`.
6. Add unit tests, and update [DETECTION.md](DETECTION.md).

## Working on the UI

`app/ui` is plain HTML/CSS/JavaScript served from inside the app binary. After editing it, rebuild
(`cargo run -p bytecheck-app`); there's no hot reload.

- Talk to the back end only through `invoke()` with the commands registered in
  `app/src-tauri/src/main.rs`.
- **Escape everything** that comes from the file system or registry with `esc()`. File names can
  contain HTML, and the WebView can call back-end commands.
- The Content-Security-Policy (`tauri.conf.json`) allows only local scripts and styles. Don't
  add CDNs.
- Colours are CSS variables with a dark-mode override. Use the variables, never raw colours.

To debug the real app window with Chrome DevTools, start it with:

```
set WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222
target\debug\bytecheck-app.exe
```

Then open `edge://inspect` in Edge, which discovers port 9222 by default. This works with
**debug builds only**: release builds clear all `WEBVIEW2_*` environment overrides at startup,
so other programs can't switch remote debugging on (see [SECURITY.md](../SECURITY.md)).

## Testing notes

- `cargo test` never modifies the system. The persistence and programs tests only **read**
  the registry (smoke tests). Quarantine tests use temporary folders.
- Manually tested on a real machine: Quick scan, the folder-scan → quarantine → restore flow in
  the app, Defender's "clean" verdict, live progress, and protected-path handling.
- **Not yet tested end to end:** uninstall, disabling a startup entry or service on a real
  system, Defender's "threat found" path (Defender deletes test samples on write), Full scan
  timing, the installer, and Windows 10.
- The library check was tested against live OSV.dev with a fixture project:
  - `package-lock.json` with `event-stream` 3.3.6, `flatmap-stream` and `lodash`.
  - `requirements.txt` with Django 3.2.0 and urllib3.
  - `go.mod` with `golang.org/x/text` 0.3.0.
  - `Cargo.lock` with `smallvec` 1.6.0.

  It was also run on this repository's `Cargo.lock`. The other lockfile formats are covered by
  unit tests on sample files only.
