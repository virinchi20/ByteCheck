# Changelog

All notable changes to ByteCheck are recorded here.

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
