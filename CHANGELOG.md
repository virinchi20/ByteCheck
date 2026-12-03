# Changelog

All notable changes to ByteCheck are recorded here.

## 0.2.0 (2026-12-03): code libraries

### Added

- **Code libraries check**, in the app (a new **Code libraries** page) and the CLI
  (`bytecheck deps`):
  - Finds malicious, vulnerable and unmaintained third-party packages in a project, using
    OSV.dev and the OpenSSF malicious-packages list.
  - Gives the version to update to, checked against OSV.dev so the update doesn't bring in other
    known problems, and copy-ready commands for the project's package manager.
  - Reads `Cargo.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
    `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements*.txt`,
    `constraints*.txt`, `go.mod`, `Gemfile.lock`, `composer.lock`, `packages.lock.json`,
    `gradle.lockfile`, and Python virtual and conda environments.
  - `bytecheck deps` options: `--no-dev`, `--no-notices`, `--fail-on`, `--explain`, `--json`.
- New crate `bytecheck-deps`. Network code is kept out of the file-scanning engine.

### Changed

- **The library check is ByteCheck's first network feature.** It runs only when you start it,
  and it sends package names, versions and ecosystem to OSV.dev. Everything else still works
  offline.
- **CLI exit codes:** errors now exit with `2` (previously `1`). `1` now means `bytecheck deps`
  found problems, so scripts can tell the two apart.

## 0.1.1 (2026-11-30): security hardening

Fixes found in a security review after the repository was made public. All of them concern a
program already running as you trying to misuse ByteCheck, especially when ByteCheck is run as
administrator. See [SECURITY.md](SECURITY.md).

- **Link-swap redirection (high):** Clean, Delete, Quarantine and Recycle could be redirected to
  a different file if a folder on the path was replaced by a junction after the scan. Files are now
  verified and deleted through one handle.
- **DLL planting (high):** a DLL placed next to the `.exe` (for example `version.dll` in Downloads)
  was loaded into ByteCheck. Binaries now load imported DLLs from System32 only, and the C
  runtime is linked statically.
- **Planted quarantine entries (high):** restoring a planted entry could write a file or registry
  value anywhere. Restores now refuse protected locations and links, and registry restores are
  limited to the autostart locations ByteCheck changes.
- **WebView2 environment overrides (high):** environment variables could enable remote
  debugging of the app. Release builds now ignore them.
- **Rigged uninstallers (medium):** an elevated ByteCheck could launch a per-user uninstaller that
  any program running as you can edit. It now refuses.
- **Hiding via the ignore list (medium):** malware could add itself to the ignore list. Threats can
  no longer be ignored, and ignored files reappear when their contents change.
- **Memory exhaustion (low):** an oversized "downloaded from" (Zone.Identifier) stream could exhaust
  memory. Reads are capped at 64 KB.
- **Dependency:** `cookie` 0.18.2 → 0.18.3 (RUSTSEC-2026-0594; not exploitable on Windows).
- Added `SECURITY.md` with a private reporting channel and the threat model.

## 0.1.0 (2026-11-30)

First version.

### Scanning

- Quick, Full (every fixed drive) and folder scans. They run in parallel, include hidden files,
  and skip cloud-only OneDrive files.
- **Threats:** known-malware SHA-256 lists and YARA-X rules (7 built in; more can be added in
  `%LOCALAPPDATA%\ByteCheck\rules`).
- **Suspicious:** explainable heuristic scoring, technique YARA rules, and programs hidden in
  NTFS alternate data streams.
- **Startup items:** Run/RunOnce and policy Run keys, Startup folders (shortcut targets parsed),
  services in user folders, Winlogon overrides, IFEO debugger hijacks.
- **Programs:** installed software from the registry, with possibly-unwanted categories, leftover
  entries and missing publishers flagged.
- **Junk:** temp folders, browser caches (Chrome, Edge, Brave, Vivaldi, Firefox), crash dumps,
  error reports, thumbnail cache, Windows Update cache, package-manager caches, old installers,
  Office lock files.
- **Duplicates** (size → partial hash → SHA-256) and **large files**.

### Explanations

- Every finding carries its specific evidence, plus a plain-language explanation (what it is, why
  it's flagged, if kept, if removed, recommendation) for 35 rule types.
- Findings are enriched with the publisher and product from version info, signature status,
  download source (Mark-of-the-Web) and dates.

### Actions

- Quarantine with fingerprint-checked restore, Recycle Bin, clean, permanent delete, uninstall
  (the vendor's own uninstaller), disabling startup entries with a backup you can restore,
  a Microsoft Defender second opinion, show in Explorer, and ignore.
- Protected paths (the Windows folder, Store apps, drive roots, the profile root, ByteCheck
  itself) are refused at the moment an action runs.

### Apps

- Desktop app (Tauri 2, plain HTML/JS, light and dark themes) with bulk actions, a Quarantine
  page, Settings (rules, ignored items) and JSON report export.
- `bytecheck` CLI: `scan`, `quarantine`, `programs`, `startup`, `explain`, `defender`, `rules`,
  `selftest`.
