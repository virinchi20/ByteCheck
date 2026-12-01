# ByteCheck

**Finds malicious, suspicious and unneeded files and software on Windows, and explains every
finding before you act on it.**

![ByteCheck results](docs/images/results.png)

ByteCheck scans your PC (or chosen folders) for malware, disguised and hidden programs, things
that start automatically, possibly-unwanted software, junk files, duplicates and very large
files. Every finding shows the **specific evidence** for that item, plus a plain-language
explanation of **what it is, what happens if you keep it, and what happens if you remove it**.
Nothing is changed until you choose to, and most actions can be undone.

It comes as a desktop app and a command-line tool built on the same Rust engine.

> **ByteCheck complements an antivirus; it doesn't replace one.** It has no real-time
> protection, and its built-in malware database is deliberately small. A clean result means
> nothing matched ByteCheck's rules, not that the PC is clean. Every finding has a
> **Check with Defender** button for a second opinion. See [Known gaps](docs/DETECTION.md#known-gaps).

## Features

- **Quick, Full or folder scans.** Hidden and system files are always included, plus programs
  hidden inside NTFS alternate data streams.
- **Detection:**
  - Known-malware hashes.
  - [YARA](https://virustotal.github.io/yara-x/) pattern rules; add your own.
  - Explainable heuristics: disguised and double-extension names, fake Windows processes,
    broken signatures, packed code, risky locations.
- **Startup items:** Run keys, Startup folders, services, Winlogon and debugger hijacks, with
  one-click disable that you can undo.
- **Installed programs:** possibly-unwanted ones flagged; uninstall with the program's own
  uninstaller.
- **Clean-up:** browser caches, temp files, crash dumps, old installers, duplicates, large files.
- **Reversible actions:**
  - Quarantine with exact restore.
  - Recycle Bin for your own files.
  - Startup changes backed up before they're made.
  - System folders refused outright.
- **Private:** no network access at all.

## Quick start

1. Install the build tools once (see [Prerequisites](docs/DEVELOPMENT.md#prerequisites)):
   Visual Studio C++ build tools and Rust.
2. Build:
   ```
   cargo build --release
   ```
3. Run the desktop app, `target\release\bytecheck-app.exe`, or the CLI:
   ```
   target\release\bytecheck.exe scan --explain
   ```

To try it safely, use **Choose folders → Create test folder** in the app (or `bytecheck selftest`).
It creates two harmless files that ByteCheck flags, so you can practise quarantine and restore.

## Documentation

| Document | For |
|---|---|
| [User guide](docs/USER_GUIDE.md) | Using the app and CLI: scans, results, every action, quarantine, troubleshooting, privacy |
| [What ByteCheck detects](docs/DETECTION.md) | The exact rules, scores and thresholds, and the known gaps |
| [Developing ByteCheck](docs/DEVELOPMENT.md) | Building, architecture, conventions, adding detectors, the UI, testing |
| [Security policy](SECURITY.md) | Reporting vulnerabilities privately, the threat model, safe use as administrator |
| [Changelog](CHANGELOG.md) | What changed in each version |

## How it's built

| Part | Technology | Why |
|---|---|---|
| Engine (`crates/bytecheck-core`) | Rust, `walkdir` + `rayon`, `windows-sys`, `winreg` | Fast parallel scanning, memory-safe parsing of untrusted files, direct Win32 access for signatures, streams and the registry |
| Pattern rules | YARA-X (pure Rust) | The industry-standard rule language, with no C library to build |
| Desktop app (`app/`) | Tauri 2 with plain HTML/CSS/JS | Native WebView2 UI in a single executable; no npm, so a small supply chain for a security tool |
| CLI (`crates/bytecheck-cli`) | clap | Scriptable, with JSON output |

There is no conda or Python: rustup and Cargo manage everything, and `Cargo.lock` pins every
dependency.

## Status

Version 0.1.1, Windows 11.

**Verified:**
- 36 automated tests pass.
- On a real machine: a Quick scan of 92,000 files in about 50 seconds, with no false-positive
  threats.
- The scan → quarantine → restore flow in the app.

**Not yet verified:**
- Uninstall, startup-disable and Defender's "threat found" path on a live system.
- Full-scan timing, the installer, and Windows 10.

Details are in [DEVELOPMENT.md](docs/DEVELOPMENT.md#testing-notes).

## Roadmap

- **Close the detection gaps:**
  - Always verify signatures of programs in user-writable folders.
  - Score encoded PowerShell startup entries higher.
  - Scheduled tasks and browser extensions.
  - Optional community rule and hash feeds.
- **Deeper explanations:**
  - Signer names.
  - Optional AI-written explanations for unfamiliar files, from metadata only, opt-in.
- **`bytecheck deps`:** scan codebases for compromised and vulnerable libraries:
  - Read lockfiles: `Cargo.lock`, `package-lock.json`, `poetry.lock`, `go.sum`, and more.
  - Query [OSV.dev](https://osv.dev), which covers both known vulnerabilities and the OpenSSF
    malicious-packages list.
  - Suggest the smallest safe upgrade, with output for the terminal, JSON or SARIF.
- **Distribution:** signed installer, delete-on-reboot for locked files.

## License

Not chosen yet. The Cargo manifests declare `MIT` as a placeholder. Add a `LICENSE` file before
publishing.
