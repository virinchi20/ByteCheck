# Security policy

## Reporting a vulnerability

Report security problems **privately** through GitHub: open the repository's **Security** tab
and click **Report a vulnerability**. Please don't open a public issue or pull request that
describes the problem before it is fixed.

Helpful details: the version or commit, Windows version, whether ByteCheck was running as
administrator, and the steps to reproduce.

Only the latest commit on `main` is supported.

## Threat model

ByteCheck deletes, moves and restores files and registry values, and it is sometimes run as
administrator. That makes it a target in its own right. The design assumes:

| Attacker | In scope? | What ByteCheck does |
|---|---|---|
| A malicious **file** being scanned (crafted names, shortcuts, PE headers, streams) | Yes | Every parser is bounds-checked. YARA rules run in YARA-X's sandbox with a 10 s timeout. Reads are size-capped. Every UI string is HTML-escaped |
| **Malware running as you** trying to make an **administrator** ByteCheck act for it (privilege escalation) | Yes | See *Hardening* below |
| Malware running as you trying to **hide** from ByteCheck | Partly | Threats can't be ignored; ignored files reappear if their contents change. Malware that can edit your files can still interfere with any user-level tool. Keep real-time antivirus on |
| Malware already running as **administrator or in the kernel** | No | It controls the machine; no user-space scanner can be trusted against it. Use Microsoft Defender Offline scan |

## Hardening in place

- **Link-swap protection.** Clean, Delete and Quarantine open the file without following a link
  at the end of the path, read its real location back from the open handle, refuse if any folder on
  the way was replaced by a link (junction/symlink) since the scan, and delete **through that
  same handle**. Nothing can be swapped in between check and delete. Recycle Bin moves
  are verified immediately before handing over.
- **Protected locations are re-checked against the real path** at the moment of every action:
  the Windows folder, `WindowsApps`, drive roots, the profile root, ByteCheck itself.
- **Quarantine restores are treated as untrusted input**, because the quarantine lives in your
  profile and other programs running as you can write there:
  - Files are never restored into protected locations, through links, or over existing files.
  - Registry backups are only restored to the exact autostart keys and values ByteCheck itself
    changes.
- **Uninstallers of per-user programs (HKCU) are not launched from an elevated ByteCheck**,
  because any program running as you can edit those commands.
- **WebView2 environment overrides are ignored** in release builds. Variables such as
  `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` could otherwise enable remote debugging or load a
  different browser runtime.
- **No DLL planting.** Binaries are linked with `/DEPENDENTLOADFLAG:0x800`, so imported DLLs load
  only from `System32`, and the C runtime is linked statically.
- **The desktop UI can't name paths to act on.** Commands take scan-result IDs, not paths, and
  the WebView loads only bundled files under a strict Content-Security-Policy.
- **No network access**, so there is nothing to intercept or spoof.

## Using ByteCheck safely as administrator

- Put the `.exe` in a folder that only administrators can change, such as
  `C:\Program Files\ByteCheck\`, before using **Restart as administrator**. Elevating a program
  that sits in Downloads lets anything that can replace the file in Downloads run as administrator.
  This is true of every Windows program.
- Read a Quarantine entry's original location before restoring it.
- Unsigned builds trigger SmartScreen. Only run binaries you built yourself or got from a source
  you trust.
