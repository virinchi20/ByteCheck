# ByteCheck

**Finds malicious, suspicious and unneeded files and software on Windows, and explains every
finding before you act on it.**

![ByteCheck results](docs/images/results.png)

ByteCheck scans your PC (or chosen folders) for malware, disguised and hidden programs, things
that start automatically, possibly-unwanted software, junk files, duplicates and very large
files. Every finding shows the **specific evidence** for that item, plus a plain-language
explanation of **what it is, what happens if you keep it, and what happens if you remove it**.
Nothing is changed until you choose to, and most actions can be undone.

It also checks software projects: point it at a codebase and it reads the lockfiles and Python
environments, flags **libraries that are known to be malicious or vulnerable**, and tells you which
version to update to, with the command to do it.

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
- **Code libraries:** checks a project's third-party packages against [OSV.dev](https://osv.dev),
  which includes the OpenSSF list of malicious packages:
  - Rust, JavaScript, Python, Go, Ruby, PHP, .NET and Gradle lockfiles, plus Python virtual
    and conda environments.
  - Sorts packages into malicious, vulnerable and notices (unmaintained), and gives each one the
    version to update to. ByteCheck checks that version too, so the update doesn't bring in
    another known problem.
  - Gives copy-ready commands for the project's package manager. ByteCheck never runs them.
- **Reversible actions:**
  - Quarantine with exact restore.
  - Recycle Bin for your own files.
  - Startup changes backed up before they're made.
  - System folders refused outright.
- **Private:** file scans, explanations and quarantine never use the network. Only the library
  check does, when you start it, and it sends package names and versions to OSV.dev. Your code
  and file names are not sent.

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
   target\release\bytecheck.exe deps C:\path\to\project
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
| Library check (`crates/bytecheck-deps`) | `ureq` with Windows' own TLS, `semver`, `toml` | Lockfiles are parsed, never executed. TLS goes through the Windows certificate store, so it works behind corporate TLS inspection. Network code stays out of the file-scanning engine |
| CLI (`crates/bytecheck-cli`) | clap | Scriptable, with JSON output and exit codes for CI |

There is no conda or Python: rustup and Cargo manage everything, and `Cargo.lock` pins every
dependency.

## Status

Version 0.2.0, Windows 11.

**Verified:**
- 59 automated tests pass, plus one live OSV.dev test that runs on request.
- The library check:
  - On a test project with known malicious and vulnerable npm, PyPI, Go and Rust packages, in the
    CLI and the app.
  - On ByteCheck's own `Cargo.lock`: 673 packages checked in under 2 seconds.
- On a real machine: a Quick scan of 92,000 files in about 50 seconds, with no false-positive
  threats.
- The scan → quarantine → restore flow in the app.

**Not yet verified:**
- Uninstall, startup-disable and Defender's "threat found" path on a live system.
- Full-scan timing, the installer, and Windows 10.
- Real projects using yarn, pnpm, Poetry, uv, Pipenv, Bundler, Composer, NuGet or Gradle
  lockfiles. Unit tests cover these formats with sample files only.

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
- **Code libraries, next:**
  - SARIF output for code-scanning tools, and a CI example.
  - Maven `pom.xml`, `bun.lock` and non-Python conda packages.
  - Also show the smallest update on your current release line, next to the version that fixes
    everything.
- **Distribution:** signed installer, delete-on-reboot for locked files.

## License

Not chosen yet. The Cargo manifests declare `MIT` as a placeholder. Add a `LICENSE` file before
publishing.
