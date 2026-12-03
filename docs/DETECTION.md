# What ByteCheck detects, and how

This is the exact logic in version 0.2.0, taken from the source code. If you change a rule, update
this page in the same commit.

- [Which files are inspected](#which-files-are-inspected)
- [Threats (malicious)](#threats-malicious)
- [Suspicious](#suspicious)
- [Startup items](#startup-items)
- [Programs](#programs)
- [Junk files](#junk-files)
- [Duplicates and large files](#duplicates-and-large-files)
- [What is never touched](#what-is-never-touched)
- [Code libraries](#code-libraries)
- [Known gaps](#known-gaps)

## Which files are inspected

Every file in the scanned folders is **listed**, including hidden and system files. Each file is
then checked in up to three ways:

| Check | Applies to |
|---|---|
| **Name and location rules** (junk, large files, duplicate candidates) | Every file |
| **Header sniff:** the first 4 KB are read | Every file between 1 byte and 32 MB (`--max-size-mb`), except cloud-only OneDrive files |
| **Full content inspection:** SHA-256 hash, YARA rules, heuristics | Files that start with a Windows program (`PE`) or shortcut (`LNK`) header, **or** have one of the extensions below |

Extensions that always get full inspection:

- **Programs:** `exe dll scr com pif sys cpl ocx msi msp drv efi`
- **Scripts:** `ps1 psm1 psd1 vbs vbe js jse wsf wsh hta bat cmd reg scf`
- **Other risky formats:** `lnk jar docm xlsm pptm dotm xlam iso img vhd vhdx zip 7z rar cab chm url library-ms settingcontent-ms appref-ms msc xll`

Reading the header of every file is what catches a program renamed to `photo.jpg`. It is also
why Full scans take a while.

**Hidden data streams.** When enabled, every file's NTFS alternate data streams are listed.
Normal ones are ignored: `Zone.Identifier` (the "downloaded from the internet" marker),
`SmartScreen`, `encryptable`, `favicon`, Office/macOS/Dropbox metadata and similar. Streams
under 2 bytes are also ignored.

## Threats (malicious)

A file is a **Threat** only on hard evidence. If both checks match, the result is one finding
listing both.

| Trigger | Severity | Built in | You can add |
|---|---|---|---|
| **SHA-256 hash** is in a known-malware list | Critical | 1 entry: the EICAR antivirus test file | Any number of lists in `%LOCALAPPDATA%\ByteCheck\hashes\` |
| **YARA rule** marked `category = "threat"` (or high/critical with no category) matches | From the rule | `Credential_Dumping_Tool`, and the harmless `ByteCheck_Test_Marker` | Any `.yar` file in `%LOCALAPPDATA%\ByteCheck\rules\` |

`Credential_Dumping_Tool` needs **two or more** of these command strings, written as plain text
or UTF-16: `sekurlsa::logonpasswords`, `lsadump::sam`, `sekurlsa::pth`, `lsadump::dcsync`,
`privilege::debug`. These are the commands of well-known Windows password-stealing tools.

When a file matches a hash or a YARA rule, the heuristics below are skipped for it.

## Suspicious

### A. YARA technique rules (built in)

| Rule | Matches when | Severity |
|---|---|---|
| `PowerShell_Hidden_Download_Cradle` | File under 256 KB mentions PowerShell, **and** a hidden window or encoded command (`-w hidden`, `-enc <long base64>`, `-nop … -enc`), **and** a download or eval (`DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `Net.WebClient`, `Start-BitsTransfer`, `IEX`, `Invoke-Expression`, `FromBase64String`) | High |
| `WSH_Downloader` | File under 512 KB uses `WScript.Shell`/`Shell.Application` **and** `.Run`/`ShellExecute` **and** `XMLHTTP`/`WinHttpRequest` **and** `ADODB.Stream` (download, save, run) | High |
| `HTA_Command_Launcher` | `.hta` content (`<hta:application`) under 2 MB that uses `WScript.Shell`, PowerShell or `cmd /c` | Medium |
| `Shortcut_Runs_Hidden_Script` | `.lnk` under 64 KB that names PowerShell, mshta, wscript or cscript **and** `-enc`, `hidden`, a URL, `javascript:` or `FromBase64` | Medium |
| `Cryptominer` | A `stratum+tcp/ssl/tls://` mining-pool address **and** a miner setting (`--donate-level`, `randomx`, `cryptonight`, `--cpu-priority`) | Medium |

All matching is case-insensitive.

### B. Heuristic score (programs and scripts)

This applies to files that are Windows programs (by header) or have a program/script
extension. It is skipped for anything inside the Windows folder, and for any path containing
`\Windows\System32\`, `\SysWOW64\` or `\WinSxS\` (OS copies inside images and containers), or
`Windows.old` / `$WINDOWS.~BT` upgrade folders.

| Sign | Points | Applies to |
|---|---|---|
| Right-to-left override character (U+202E) in the name | +60 | All |
| Name of a core Windows process outside the Windows folder¹ | +50 | Programs |
| Double extension: a document/media extension before a program or script one (`invoice.pdf.exe`, `scan.jpg   .js`) | +45 | All |
| Program contents under a document/media extension² | +45 | Programs |
| Lives in a **Startup** folder | +30 | All |
| Lives **directly** in `%APPDATA%`, `%LOCALAPPDATA%` or `%PROGRAMDATA%` (not a subfolder) | +25 program / +20 script | All |
| Lives in a **temp** folder | +20 program / +15 script | All |
| Lives in the **Recycle Bin** | +20 | All |
| Lives in `C:\Users\Public` | +20 program / +15 script | All |
| **Hidden** attribute (not counted under Program Files) | +20 program / +25 script | All |
| …and also the **system** attribute | +10 | All |
| Entropy ≥ 7.2 bits/byte, meaning packed or encrypted code (files ≥ 4 KB) | +10 | Programs |
| **Digital signature**³: broken (tampered/revoked/distrusted) | +45 | Programs |
| Digital signature: none | +15 | Programs |
| Digital signature: untrusted certificate | +10 | Programs |
| Digital signature: **valid** | **−50** | Programs |

¹ `svchost lsass csrss winlogon services smss wininit spoolsv taskhostw dllhost conhost rundll32 explorer lsm dwm sihost ctfmon searchindexer taskmgr regsvr32` (`.exe`)
² `pdf doc docx xls xlsx ppt pptx txt rtf csv odt jpg jpeg png gif bmp webp heic mp3 mp4 m4a wav avi mkv mov wmv html htm`
³ The signature is only checked when the file already has 15+ points or sits in a high-risk
location (Startup, temp, top level of AppData/ProgramData, Public, Recycle Bin). See
[Known gaps](#known-gaps).

**Flagged at 40 points.** 40–59 is Low, 60–79 Medium and 80+ High. The finding's rule (and so
its explanation) comes from the strongest named sign: `heur.rtlo`, `heur.masquerade`,
`heur.double_extension`, `heur.extension_mismatch` or `heur.invalid_signature`, falling back to
`heur.suspicious_executable` / `heur.suspicious_script`.

Worked examples:

| File | Points | Result |
|---|---|---|
| Unsigned `svchost.exe`, hidden, directly in `%APPDATA%`, packed | 50 + 25 + 20 + 15 + 10 = 120 | **High** |
| `invoice.pdf.js` in Downloads | 45 | **Low** |
| Unsigned program directly in `%APPDATA%` | 25 + 15 = 40 | **Low** |
| Unsigned program in `%TEMP%` | 20 + 15 = 35 | Not flagged |
| Signed program directly in `%APPDATA%` | 25 − 50 | Not flagged |
| Unsigned program in `%APPDATA%\SomeApp\` | 0 (signature not even checked) | Not flagged |

### C. Hidden data streams

| Stream contents (first 4 KB) | Severity |
|---|---|
| A Windows program header | High |
| Script markers: `powershell`, `wscript`, `<script`, `createobject(`, `cmd /c`, `mshta`, `invoke-expression` | Medium |

Rule: `heur.ads_executable`.

## Startup items

Sources checked:

- **Run / RunOnce** keys in HKCU and HKLM (64- and 32-bit).
- **Policy Run** keys (`…\Policies\Explorer\Run`).
- Your **Startup folder** and the all-users one. Shortcut targets and arguments are read from the
  `.lnk` file.
- **Services:** Win32 services that aren't disabled. These are only reported when flagged.
- **Winlogon** `Shell` and `Userinit`.
- **Image File Execution Options** `Debugger` redirects.

Every Run-key and Startup-folder entry is listed (as Info when nothing is wrong). Each command
is scored:

| Sign | Points |
|---|---|
| Starts a script host (`powershell pwsh wscript cscript mshta cmd rundll32 regsvr32 conhost`) with suspicious arguments⁴ | +40, +10 per extra kind (max +60) |
| The program, or a script/DLL it runs, is in temp, the top level of AppData/ProgramData, Public or the Recycle Bin | +30 each |
| The program or its script is hidden | +20 |
| Entry is in a Policy Run key | +15 |
| A program or script placed directly in a Startup folder (not a shortcut) | +20 |
| The Startup-folder item itself is hidden | +20 |
| Target `.exe` (outside Windows) is **validly signed** | −30 |
| Target `.exe` is unsigned **and** in your profile, Downloads or a high-risk folder | +15 |
| Target `.exe` has a broken signature | +45 |
| **Service** program lives in your profile, Downloads or a high-risk folder | +50 |

⁴ Suspicious-argument kinds: encoded command (`-enc`, `-encodedcommand`), hidden window,
`FromBase64String`, `DownloadString`, `DownloadFile`, `Invoke-WebRequest`,
`Invoke-Expression`/`iex`, a URL, `javascript:`, `vbscript:`, `--headless`.

| Result | Rule | Severity |
|---|---|---|
| 40+ points | `startup.suspicious` (`startup.service_user_path` for services in user folders) | 40–59 Low, 60–79 Medium, 80+ High |
| Target program missing | `startup.orphaned` | Low |
| Winlogon `Shell` isn't `explorer.exe`, `Userinit` isn't `userinit.exe`, or a per-user `Shell` exists | `startup.winlogon` | High |
| Any IFEO `Debugger` value | `startup.ifeo` | Medium or higher |
| Anything else | `startup.entry` | Info |

When a startup item runs a script through a host like PowerShell, **Check with Defender** and
**Quarantine** act on the script, never on `powershell.exe`.

## Programs

Read from the registry Uninstall keys (per-machine 64-bit and 32-bit, and per-user). System
components, updates and hotfixes are skipped. Microsoft Store apps are not listed.

| Flag | Rule | Severity |
|---|---|---|
| Name or publisher contains a category keyword⁵ | `program.pup_category` | Medium |
| Uninstaller or install folder no longer exists | `program.orphaned` | Low |
| No publisher recorded | `program.no_publisher` | Low |
| None of the above | `program.installed` | Info |

⁵ `toolbar`, `search protect`, `searchprotect`, `search assistant`, `browser helper`,
`driver updater`, `driver update utility`, `registry cleaner`, `registry fixer`,
`registry repair`, `pc optimizer`, `pc speed`, `speed up my pc`, `speedup`, `system optimizer`,
`pc cleaner`, `coupon`, `deal finder`, `shopping assistant`, `web companion`.
These are categories, not product names: a match means "worth a look", not "bad".

## Junk files

A file belongs to the first rule it matches. The age limit uses the last-modified date.

| Rule | Locations | Min. age | Removal |
|---|---|---|---|
| `junk.crash_dumps` | `%LOCALAPPDATA%\CrashDumps`, `%WINDIR%\Minidump`, `%WINDIR%\MEMORY.DMP`, `%WINDIR%\LiveKernelReports\**\*.dmp` | — | Delete |
| `junk.error_reports` | `%PROGRAMDATA%\Microsoft\Windows\WER\ReportArchive` and `ReportQueue`, `%LOCALAPPDATA%\Microsoft\Windows\WER` | — | Delete |
| `junk.browser.chrome` / `.edge` / `.brave` / `.vivaldi` | `…\User Data\<profile>\Cache`, `Code Cache`, `GPUCache`, `Service Worker\CacheStorage` and `ScriptCache`, `ShaderCache`, `GrShaderCache` | — | Delete |
| `junk.browser.firefox` | `…\Firefox\Profiles\*\cache2`, `startupCache`, `thumbnails` | — | Delete |
| `junk.thumbnail_cache` | `%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db` | — | Delete |
| `junk.dev_caches` | npm `_cacache`, pip cache, Yarn cache, NuGet `v3-cache` under `%LOCALAPPDATA%` | — | Delete |
| `junk.windows_update` | `%WINDIR%\SoftwareDistribution\Download` | 7 days | Delete (admin) |
| `junk.temp.user` | `%TEMP%` | 2 days | Delete |
| `junk.temp.windows` | `%WINDIR%\Temp` | 2 days | Delete (admin) |
| `junk.old_installers` | `.exe` `.msi` `.msix` directly in Downloads | 30 days | Recycle Bin |
| `junk.office_lock_files` | `~$*.doc(x/m)`, `.xls(x/m)`, `.ppt(x/m)` anywhere | 2 days | Recycle Bin |
| `junk.memory_dumps` | `*.dmp` anywhere else | 7 days | Recycle Bin |

Files that are in use are skipped during cleaning. Folders left empty inside temp folders are removed.

## Duplicates and large files

- **Duplicates:** files of 1 MB or more are grouped by size, then by a hash of their first and
  last 64 KB, then confirmed with a full SHA-256. Cloud-only files are skipped. The oldest copy is
  listed first.
- **Large files:** any file at or above the threshold (1 GB by default).

## What is never touched

- **Not scanned:** `C:\Windows\WinSxS` (Windows' component store), `System Volume Information`,
  ByteCheck's own quarantine and program file. Symbolic links and junctions are not followed, so
  nothing is scanned twice.
- **Never modified, even if flagged:** drive roots; the Windows folder (except `Temp`,
  `SoftwareDistribution\Download`, `Minidump`, `LiveKernelReports` and `MEMORY.DMP`);
  `WindowsApps`; `System Volume Information`; your profile folder itself; ByteCheck's quarantine;
  ByteCheck itself. For flagged files in these places, ByteCheck offers only
  **Check with Defender**, **Show in Explorer** and **Ignore**.

## Code libraries

The library check (`crates/bytecheck-deps`) is separate from the file scan. It doesn't open the
installed packages; it compares the exact versions in lockfiles and Python environments with
[OSV.dev](https://osv.dev).

**Discovery.** ByteCheck walks the chosen folder (links aren't followed; at most 40 levels deep;
files over 64 MB are skipped). It skips `node_modules`, `.git`, `target`, `__pycache__`, `.tox`
and similar folders, and reads the formats listed in the
[user guide](USER_GUIDE.md#10-checking-a-projects-code-libraries). A folder with `pyvenv.cfg` is
a virtual environment, and a folder with `conda-meta` is a conda environment. In both, the
installed packages come from `site-packages` metadata.

These entries are counted as "not checked" because no public database covers them:

- Cargo packages from git or a private registry.
- npm and Yarn packages from git, local files or links.
- Python packages from git, local folders or URLs, and requirements without an exact `==`
  version.
- Go modules swapped by a `replace` directive, and Ruby gems from git or paths.

**Lookup.** Distinct (ecosystem, name, version) triples go to OSV.dev's batch API, 1,000 per
request. PyPI names are normalised (PEP 503) first. ByteCheck downloads the full advisories,
8 at a time, and caches them by their `modified` date.

**Classification**, per advisory:

| Kind | When |
|---|---|
| **Malicious** | The id or an alias starts with `MAL-` (the OpenSSF malicious-packages list); or the advisory is tagged CWE-506 (embedded malicious code); or its title starts "Malicious package", "Malicious code in", "Embedded malicious code" or "Malware in", or says the package "contains malware" or "contains malicious code" |
| **Notice** | RustSec marks it `informational` (unmaintained, unsound) |
| **Vulnerable** | Everything else. Withdrawn advisories are dropped |

When several databases describe the same issue (GHSA, PYSEC, RUSTSEC, GO and CVE aliases),
ByteCheck merges them into one. It keeps the most informative entry: malicious first, then
rated, then GitHub's, then one with a fixed version.

**Severity.** Malicious entries are always **Critical**, and notices are **Info**. Otherwise
ByteCheck uses the database's own rating (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`) if there is one.
If not, it computes the CVSS v3 base score from the vector: 9.0+ Critical, 7.0+ High, 4.0+ Medium,
above 0 Low. With neither, the advisory shows as **unrated**, ranked between Low and Medium. A
package takes the severity of its worst advisory. When two databases disagree, the more serious
rating wins: `glib` 0.18 is *moderate* in GitHub's database but only informational in RustSec, so
ByteCheck reports it as vulnerable.

**The version to update to:**

1. For each advisory, take the smallest `fixed` version greater than the current one. Version
   order follows each ecosystem's rules: SemVer for npm, crates.io and Go, PEP 440 for PyPI,
   and numeric order for the others.
2. The candidate is the highest of those, so it fixes every advisory that has a fix.
3. ByteCheck asks OSV.dev about the candidate itself. If that version is affected by another
   advisory, it moves to that advisory's fix and checks again, up to 4 rounds.
4. The result is **Update to X**, or **No fix yet** (no advisory lists a fixed version), or, for
   malicious packages with no clean version, **Remove**. If some advisories have no fix, the
   update says which ones stay open.

An update **may need code changes** if it changes the major version, or the minor version of a
0.x release in npm, crates.io or Go.

**Commands** are built only from names and versions that consist of letters, digits and
`.-_@/+~:`. Anything else gets no command. They depend on the file the package was found in: for
example, `cargo update --precise`, `npm install` (or an `overrides` entry for indirect packages),
`go get`, `pip install`, `poetry add`, `uv add`, `bundle update`, `composer require`,
`dotnet add package`.

## Known gaps

Read these before trusting a clean result.

1. **The built-in malware database is tiny.** One hash (EICAR) and one real threat rule. Real
   coverage comes from the lists and rule sets you add, and from **Check with Defender**.
2. **Unsigned programs in AppData subfolders score zero.** Programs in
   `%APPDATA%\SomeName\`, the most common place for persistent malware, get no location points.
   Their signature is only checked if something else already looks wrong, so a plain unsigned
   dropper there is not flagged.
3. **A valid signature outweighs most signs** (−50). Malware signed with a stolen certificate
   can slip under the threshold.
4. **Encoded PowerShell startup entries can come out as only Low.** `-w hidden -enc …` is two
   kinds of suspicious argument, which scores 50. Only a third kind, or another sign, pushes it
   to Medium.
5. **Files over 32 MB are not inspected.** Padding malware to a large size is a known evasion trick.
6. **Catalog-signed Windows files report as unsigned.** Only embedded signatures are verified.
   This rarely matters because the Windows folder isn't scored.
7. **Not checked yet:** scheduled tasks, WMI event subscriptions, browser extensions, running
   processes and memory, alternate data streams on folders, and Microsoft Store apps in the
   Programs list.
8. **"Possibly unwanted" is a keyword match** on the name and publisher. It is neither a list of
   known bad products nor a measure of whether you use the program.
9. **The library check only knows what OSV.dev knows.** Malware is usually listed hours to days
   after it's published, and there are no listings at all for packages from private registries.
   It also doesn't read Maven `pom.xml`, `bun.lock`, non-Python conda packages, or
   `package.json`/`pyproject.toml` ranges without a lockfile. `Cargo.lock` includes other
   platforms' dependencies, so some Rust findings may not apply to a Windows build.
