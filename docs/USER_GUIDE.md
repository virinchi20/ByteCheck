# ByteCheck user guide

ByteCheck looks through your PC for malware, suspicious programs, things that start
automatically, junk files and duplicates. It explains every finding in plain language and
removes nothing until you choose to. It can also check a software project's libraries for
malicious and vulnerable versions.

> **ByteCheck is a second line of defence, not an antivirus.** It does not run in the
> background or block anything as it happens. Keep Microsoft Defender (or your antivirus) on.
> A scan that finds nothing means nothing matched ByteCheck's rules. It does not prove the PC
> is clean. See [What ByteCheck can and can't detect](DETECTION.md).

**Contents**

1. [Getting ByteCheck](#1-getting-bytecheck)
2. [Running it, and administrator rights](#2-running-it-and-administrator-rights)
3. [Choosing a scan](#3-choosing-a-scan)
4. [Reading the results](#4-reading-the-results)
5. [Taking action](#5-taking-action)
6. [Quarantine: undoing a removal](#6-quarantine-undoing-a-removal)
7. [Ignoring false alarms](#7-ignoring-false-alarms)
8. [Trying ByteCheck safely](#8-trying-bytecheck-safely)
9. [Adding detection rules and malware lists](#9-adding-detection-rules-and-malware-lists)
10. [Checking a project's code libraries](#10-checking-a-projects-code-libraries)
11. [The command-line tool](#11-the-command-line-tool)
12. [Troubleshooting and FAQ](#12-troubleshooting-and-faq)
13. [Privacy and where ByteCheck keeps its data](#13-privacy-and-where-bytecheck-keeps-its-data)

---

## 1. Getting ByteCheck

ByteCheck runs on **Windows 11** (tested). Windows 10 should work but hasn't been tested.
There is no installer download yet, so you build it
from source once. [DEVELOPMENT.md](DEVELOPMENT.md#prerequisites) lists the two tools you need.
Then, in a terminal in the ByteCheck folder:

```
cargo build --release
```

This takes a few minutes the first time and produces two programs:

| File | What it is |
|---|---|
| `target\release\bytecheck-app.exe` | The desktop app. Double-click it to start. |
| `target\release\bytecheck.exe` | The command-line tool, for scripts and power users. |

Both are self-contained: you can copy either one anywhere, such as a USB stick or another PC.
The app needs Microsoft Edge WebView2, which every Windows 11 PC already has.

## 2. Running it, and administrator rights

Start `bytecheck-app.exe`. It runs **without administrator rights** by default, which is the
safe choice. In that mode:

- Your own files, AppData and startup items are fully checked.
- Some system folders and other users' files are skipped. The results page says how many
  items could not be read.
- Machine-wide changes (disabling a service, a machine-wide startup entry or the Windows sign-in
  settings, and cleaning `C:\Windows\Temp`) will fail with "access denied".

To check everything, click **Restart as administrator** in the bottom-left corner (or on the
results page). Windows will ask you to confirm. Current results are not kept, so scan again
afterwards.

> **Before running as administrator,** move `bytecheck-app.exe` to a folder only administrators
> can change, such as `C:\Program Files\ByteCheck\`. Elevating a program that sits in Downloads
> lets anything able to replace it there run as administrator. As a precaution, an elevated
> ByteCheck also won't start uninstallers of programs installed only for your account; uninstall
> those from ByteCheck running normally. See [SECURITY.md](../SECURITY.md).

## 3. Choosing a scan

![The Scan page](images/scan.png)

| Scan | What it covers | Time |
|---|---|---|
| **Quick scan** | Downloads, Desktop, Documents, AppData (Roaming and Local), temp folders, `C:\Users\Public`, `C:\ProgramData`, the Startup folders, `C:\Windows\Temp`, plus startup items and installed programs | About a minute (measured: 92,000 files in 50 seconds on an SSD) |
| **Full scan** | Every file on every internal drive, including hidden and system files | Much longer; it grows with the number of files on your drives |
| **Choose folders** | Only the folders you add. Also finds duplicates and very large files | Depends on the folders |

Open **What to look for** to switch individual checks on or off:

| Check | Default on for | What it finds |
|---|---|---|
| Malware and suspicious files | All scans | Known malware, attack patterns, disguised programs |
| Hidden data streams | All scans | Programs hidden inside other files (NTFS alternate data streams) |
| Startup items | Quick, Full | Everything that starts when you sign in, plus hijacked system settings |
| Installed programs | Quick, Full | Every installed program, with possibly-unwanted ones flagged |
| Junk files | All scans | Temp files, browser caches, crash dumps, old installers |
| Duplicate files | Choose folders | Identical copies of files 1 MB or larger |
| Large files | Full, Choose folders | Files over the size you set (1 GB by default) |

**Hidden files are always included.** ByteCheck reads every file, whether or not File Explorer
shows it, and marks hidden ones with a **hidden** tag.

**OneDrive files that live only in the cloud are counted but not opened**, because opening them
would download them all. Set OneDrive to "Always keep on this device" if you want them inspected.

While a scan runs you can see how many files it has checked, and you can **Cancel**. A cancelled
scan still shows what it found so far.

## 4. Reading the results

![The Results page](images/results.png)

The cards along the top are the **categories**. Click one to see its items.

| Category | Means | Usually |
|---|---|---|
| **Threats** | Matched known malware or a high-confidence attack pattern | Act on it |
| **Suspicious** | Several warning signs add up, but this is not proof | Look closer, check with Defender |
| **Startup items** | Programs that run automatically, with suspicious ones flagged | Review; disable what you don't need |
| **Programs** | Everything installed, with possibly-unwanted ones flagged | Uninstall what you don't use |
| **Junk files** | Caches and leftovers that apps recreate | Safe to clean |
| **Duplicates** | Byte-for-byte identical copies | Remove the extra copies |
| **Large files** | Files over the size limit | Review; reclaim space |

Each item has a **severity**:

| Severity | Meaning |
|---|---|
| **Critical** | Exact match to known malware |
| **High** | Strong evidence of something malicious or deliberately hidden |
| **Medium** | Several warning signs, or a reliable "possibly unwanted" match |
| **Low** | Worth a look; often harmless |
| **Info** | Listed for review only; nothing wrong was found |

On the **Startup items** and **Programs** tabs, tick **Flagged only** to hide the Info items.

### The details panel

Select any item to see, from top to bottom:

1. **Tags:** hidden, signature status (valid / not signed / broken), size, and whether it was
   downloaded from the internet.
2. **Location**, with a **Copy** button.
3. **Actions** for this item. The recommended one is highlighted.
4. **Why it was flagged:** the exact evidence for *this* file. Lines in green are reassuring
   evidence, such as a valid digital signature.
5. **Files:** for junk groups, the files involved (largest first). For duplicates, a checkbox
   per copy.
6. **What this means:** a plain-language explanation of *this kind* of finding: what it is,
   why ByteCheck flags it, what happens if you keep it, what happens if you remove it, and a
   recommendation.
7. **Details:** publisher and product (from the file's version information), where it was
   downloaded from, dates, SHA-256 fingerprint, and the rule that matched. Programs also show
   the version, install date and uninstall command; startup items show the command and the
   registry location.

Read section 4 ("Why it was flagged") and the "If you remove it" line before acting. That is
what they are for.

## 5. Taking action

![Every action asks first, and repeats what removing the item means](images/confirm.png)

Every action that changes something asks for confirmation first, and the dialog repeats the
"If you remove it" explanation.

| Action | What happens | Can I undo it? |
|---|---|---|
| **Quarantine** | Moves the file into ByteCheck's quarantine, stored disabled so it can't run | **Yes.** Restore from the Quarantine page |
| **Move to Recycle Bin** | Sends the file(s) to the Windows Recycle Bin | **Yes,** until you empty the Recycle Bin |
| **Clean** | Permanently deletes every file in a junk group. Files in use are skipped | No, but apps recreate caches as needed |
| **Delete permanently** | Deletes the file, bypassing the Recycle Bin and quarantine | **No** |
| **Uninstall…** | Starts the program's own uninstaller. Follow its prompts, then scan again | Reinstall from the publisher |
| **Disable at startup** | Removes the startup entry (or sets a service to Disabled). The program stays installed | **Yes.** A backup is kept in Quarantine |
| **Check with Defender** | Asks Microsoft Defender to scan this one file. Nothing is removed | Nothing to undo |
| **Show in Explorer** | Opens File Explorer with the file selected | Nothing to undo |
| **Ignore** | Hides this item from future scans in this category. Not offered for Threats | **Yes.** Settings → Ignored items |

**Which to choose:**

- **Threats:** Quarantine. Then run a full Microsoft Defender scan, and change passwords used
  on this PC if the file was ever run.
- **Suspicious:** start with **Check with Defender** and the publisher/download details. Quarantine
  if you don't recognise it. Quarantine is reversible, so you lose nothing by being cautious.
- **Junk:** Clean. Close your browser first so its cache isn't locked. Groups that may contain
  files you care about (old installers in Downloads, leftover Office lock files, old `.dmp`
  files) offer **Move to Recycle Bin** instead of Clean.
- **Duplicates:** the oldest copy is listed first and left unticked. Tick the copies you want
  gone, then **Move to Recycle Bin**.
- **Delete permanently:** only when you are certain. ByteCheck always offers a reversible option
  as well.

**Acting on several items at once:** tick the checkboxes in the list, and a bar appears with
the actions every selected item supports.

**ByteCheck will refuse** to remove anything inside the Windows folder (except its temp, update
cache and crash-dump folders), Microsoft Store app folders, drive roots, your profile folder
itself, or its own files. If a threat is found in a protected place, use Microsoft Defender's
offline scan (Windows Security → Virus & threat protection → Scan options → Microsoft Defender
Antivirus (offline scan)).

## 6. Quarantine: undoing a removal

The **Quarantine** page lists everything ByteCheck has moved out of the way:

- **Files** you quarantined, with their original location and date.
- **Startup entry backups**, created whenever you used *Disable at startup* on a registry entry.

**Restore** puts the item back exactly where it was. ByteCheck checks the file's fingerprint
first, so the restored file is identical to the original. Restore never overwrites: if a file
with the same name now exists, move it away first.

Because the quarantine folder is inside your profile, other programs could plant fake entries in
it. ByteCheck therefore refuses to restore into protected places (such as the Windows folder) or
through folder links, and only restores registry backups to the startup locations it changes
itself. Check an entry's original location before restoring it.

**Delete permanently** erases the quarantined copy for good.

Quarantined files are stored scrambled, so they can't run by accident and your antivirus won't
keep re-detecting them. Alternate data streams attached to a file are not kept.

## 7. Ignoring false alarms

Heuristics sometimes flag legitimate software, such as an unsigned in-house tool or an old
utility. Click **Ignore** and ByteCheck stops showing that item **in that category**:

- A file you ignored as *Suspicious* still appears if it ever matches *known malware*.
- Known malware (the Threats category) can't be ignored at all.
- If an ignored file's contents change, it is flagged again, so malware can't hide by swapping
  itself in under a name you trusted.

Review or undo ignores under **Settings → Ignored items**.

## 8. Trying ByteCheck safely

Use **Choose folders → Create test folder**, then **Start scan**. ByteCheck creates two harmless
files in your temp folder:

- `bytecheck-test-file.ps1`: contains a test marker that ByteCheck reports as a **threat**.
- `invoice.pdf.js`: a double-extension name that ByteCheck reports as **suspicious**.

Use them to try Quarantine, Restore, Ignore and Check with Defender without risk. Defender will
(correctly) say they are clean.

## 9. Adding detection rules and malware lists

ByteCheck ships with a deliberately small set of rules. You can add more:

| Add | Put files in | Format |
|---|---|---|
| **YARA rules** | `%LOCALAPPDATA%\ByteCheck\rules\` | `.yar` / `.yara` files, for example a community rule set such as YARA-Forge "core" |
| **Known-malware hash lists** | `%LOCALAPPDATA%\ByteCheck\hashes\` | `.txt` / `.csv`. The first 64-character SHA-256 on each line is used, so MalwareBazaar exports work as they are |

Then click **Settings → Reload rules**. The **Settings** page shows how many rules and hashes
are loaded, and warns about any rule file that failed to load (the others still load).

ByteCheck reads these optional metadata fields from YARA rules:

| Field | Values | Effect |
|---|---|---|
| `description` | text | Shown as evidence |
| `severity` | `info`, `low`, `medium`, `high`, `critical` | Severity of the finding |
| `score` | 0–100 | Used for severity when `severity` is missing (≥80 high, ≥60 medium, ≥40 low) |
| `category` | `threat` / `malware`, or anything else | `threat`/`malware` → Threats tab. Anything else → Suspicious. Missing → Threats if high or critical, otherwise Suspicious |

## 10. Checking a project's code libraries

**Code libraries** checks the third-party packages that a software project uses. It finds
versions known to be **malicious** (published as malware, or a release taken over by an attacker)
or **vulnerable**, and tells you which version to update to.

1. Open **Code libraries**, click **Choose project folder…** and pick the project's top folder.
   Sub-folders are included, so a folder holding several projects works too.
2. Leave **Include development-only libraries** on unless you only care about what you ship. Test
   and build tools run on your computer, so a malicious one can do just as much harm.
3. Click **Check libraries**.

**What it reads.** ByteCheck reads lockfiles and Python environments. It never runs your code, a
build or a package manager.

| Language | Files |
|---|---|
| Rust | `Cargo.lock` (crates.io packages) |
| JavaScript | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classic and Berry), `pnpm-lock.yaml` |
| Python | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements*.txt` and `constraints*.txt` (exact `==` versions only), virtual environments and conda environments |
| Go | `go.mod` |
| Ruby | `Gemfile.lock` |
| PHP | `composer.lock` |
| .NET | `packages.lock.json` |
| Java | `gradle.lockfile` |

ByteCheck skips folders such as `node_modules`, `.git` and `target`. If a project has no lockfile, create one with its package
manager (for example `npm install` or `poetry lock`) and check again. Packages from git, local
folders or a private Cargo registry can't be looked up, so ByteCheck counts them as "not checked".

**The results** fall into three groups:

| Group | Meaning | What to do |
|---|---|---|
| **Malicious** | This version contains malware | Act now. Update or remove it, delete installed copies, and change the passwords, API keys and tokens that were on the computer. Then run a Full scan |
| **Vulnerable** | This version has a published security bug | Update to the version shown |
| **Notices** | Unmaintained or unsound packages (mostly Rust) that aren't vulnerabilities | Plan a replacement; nothing urgent |

Select a package to see:

- **The version to update to.** It's the lowest version that fixes every known issue in that
  package. ByteCheck checks that version with OSV.dev too, so you don't update into a different
  known problem. **May need code changes** means a major version jump (or, for Rust, JavaScript
  and Go, a jump from 0.x to 0.y), so read the release notes first.
- **How to fix it:** the command for the package manager that the project uses, with a
  **Copy** button. ByteCheck never runs these commands. If another package pulls this one in,
  you also get the command that shows which package that is.
- **What this means:** a plain-language explanation of the risk and of what updating changes.
- **Advisories:** every advisory that applies, with its severity and the version that fixes it.
  Click an advisory's id to open it on osv.dev.
- **Found in:** the files that list it.

Click **Packages checked** to see which files were read and what wasn't checked. **Export report**
saves everything as JSON.

> **A clean result means that no published advisory matches these versions.** It doesn't prove
> the code is safe. New malware is often found days after it's published, and bugs nobody has
> reported aren't listed anywhere. Check again before releases and after changing dependencies.

**What is sent:** ecosystem, package names and versions go to [OSV.dev](https://osv.dev),
Google's open vulnerability database, and only when you start a check. Your code, file names and
folder names are not sent. The names of **private packages** (for example
`@yourcompany/billing` in `package-lock.json`) are package names too, so they are sent. That lets
ByteCheck notice if someone publishes malware under the same name, but avoid the check if
the names themselves are confidential.

## 11. The command-line tool

`bytecheck.exe` uses the same engine as the app.

```
bytecheck scan                                # Quick scan
bytecheck scan --full                         # every internal drive
bytecheck scan "D:\Downloads" "E:\Projects"   # specific folders (adds duplicates + large files)
bytecheck scan --explain                      # include plain-language explanations
bytecheck scan --min-severity info            # also list informational items
bytecheck scan --json report.json             # save the full report
bytecheck scan --clean-junk                   # scan, then clean junk (asks first)
bytecheck scan --quarantine-threats           # scan, then quarantine threats (asks first)

bytecheck startup                             # list autostart entries
bytecheck programs --all                      # list every installed program
bytecheck explain                             # list every rule
bytecheck explain heur.double_extension       # explain one rule
bytecheck defender "C:\path\file.exe"         # Microsoft Defender second opinion
bytecheck rules                               # loaded rules and where to add more
bytecheck selftest                            # create the harmless test file

bytecheck deps                                # check the libraries of the project in this folder
bytecheck deps "D:\code\shop"                  # a project folder, or a single lockfile
bytecheck deps --explain                      # every advisory, plus what it means
bytecheck deps --json report.json             # save the full report

bytecheck quarantine list
bytecheck quarantine add "C:\path\file.exe"
bytecheck quarantine restore <id>
bytecheck quarantine purge <id>
```

**All `scan` options:**

| Option | Meaning |
|---|---|
| `PATHS…` | Folders to scan; omit for a Quick scan |
| `--full` | Scan every fixed drive |
| `--no-threats`, `--no-junk`, `--no-startup`, `--no-programs`, `--no-streams` | Turn individual checks off |
| `--large-files`, `--large-mb N` | Report files larger than N MB (default 1024) |
| `--duplicates` | Look for duplicates (on by default for folder scans) |
| `--max-size-mb N` | Don't inspect the contents of files larger than N MB (default 32) |
| `--min-severity LEVEL` | Hide findings below `info`/`low`/`medium`/`high`/`critical` (default `low`) |
| `--explain` | Print explanations under each finding |
| `--json FILE` | Write the full report as JSON |
| `--clean-junk`, `--quarantine-threats` | Act after the scan, with confirmation |
| `-y`, `--yes` | Skip confirmation (for scripts; use with care) |

Press **Ctrl+C** during a scan to stop it cleanly and see partial results.

**All `deps` options:**

| Option | Meaning |
|---|---|
| `PATH` | Project folder or lockfile; omit for the current folder |
| `--no-dev` | Leave out development-only packages |
| `--no-notices` | Hide notices (unmaintained or unsound packages) |
| `--fail-on LEVEL` | Exit with code 1 if a vulnerable package is at least `low`/`medium`/`high`/`critical` (default `low`), or never (`none`). Malicious packages always count. Vulnerabilities without a severity rating count from `low` but not from `medium` |
| `--explain` | Print every advisory and the plain-language explanation |
| `--json FILE` | Write the full report as JSON; `--json -` prints only the JSON, for scripts |

**Exit codes:** `0` finished; `1` (`deps` only) malicious packages, or vulnerable ones at or above
`--fail-on`; `2` error. Use `bytecheck deps --fail-on high` in a CI pipeline to fail builds on
serious problems only.

## 12. Troubleshooting and FAQ

**"The file is in use by a running program."**
The program that owns the file is running. Close it (check the system tray), or restart Windows
and try again before opening anything. If it is malware that keeps itself running, use Microsoft
Defender's offline scan.

**"…a folder on its path was replaced by a link after the scan" / "is now a link".**
Something changed the folder between the scan and your click, which is how an attacker would try
to redirect a deletion. Nothing was changed. Run a new scan and try again. If it keeps happening
for the same folder, treat that as suspicious.

**"Access denied" / "run ByteCheck as administrator".**
The item belongs to the whole machine (a service, `C:\Windows\Temp`, a machine-wide startup entry).
Use **Restart as administrator**.

**"Defender check unavailable".**
Microsoft Defender is usually switched off when another antivirus is installed. Use that product
to scan the file instead.

**Cleaning junk freed less space than shown.**
Files in use (an open browser's cache, Explorer's active thumbnail cache) are skipped. Close
those programs and clean again.

**A program I trust is flagged as Suspicious.**
Read "Why it was flagged". The usual causes are no digital signature, an unusual location, or
being hidden. Check with Defender; if you are confident, click **Ignore**.

**The scan found nothing. Am I safe?**
Not necessarily. ByteCheck's built-in rules are few. Add rule sets and hash lists
([section 9](#9-adding-detection-rules-and-malware-lists)), keep Defender on, and read
[DETECTION.md](DETECTION.md) for what is and isn't covered.

**A full scan is slow.**
ByteCheck opens every file to read its first few kilobytes, which is how it catches programs
disguised as documents. Use Quick scan day to day, and Full scan occasionally.

**ByteCheck flagged itself / its own rules.**
It shouldn't: ByteCheck skips its own program file and its built-in rules are written so they
can't match ByteCheck's own code. If it happens, please report it.

**The library check says "No lockfiles or Python environments".**
Pick the project's own folder (the one with `package.json`, `pyproject.toml`, `Cargo.toml` and so
on) and make sure a lockfile exists. A bare `package.json` or `pyproject.toml` lists ranges, not
exact versions, so it can't be checked.

**The library check can't reach OSV.dev.**
It needs internet access to `api.osv.dev` over HTTPS. Behind a company proxy that inspects TLS,
ByteCheck uses the certificates Windows trusts, so it works if your browser does. The other
features don't need the network.

**The suggested update is a big jump (for example Django 3.2 → 5.2).**
The version shown fixes *every* known issue. Older release lines often stop getting fixes, so
the only fully fixed version can be a major upgrade. Each advisory lists the version that fixes
that issue alone. Use those if you need a smaller step now, and plan the bigger upgrade.

**A Rust package is flagged but I don't build for that platform.**
`Cargo.lock` lists the dependencies for every platform, including Linux- and macOS-only
crates. Run the `cargo tree --target all -i <name>` command shown to see why it's there; if only
another platform uses it, the risk to your Windows build is low.

## 13. Privacy and where ByteCheck keeps its data

Scans, explanations, quarantine and reports **never use the network** and stay on your PC.
Digital-signature checks use only what Windows already has cached. The one exception is the
**library check**, and only when you start one: it sends package names, versions and ecosystem
to OSV.dev ([details](#10-checking-a-projects-code-libraries)).

| Data | Location |
|---|---|
| Quarantined files and startup backups | `%LOCALAPPDATA%\ByteCheck\Quarantine\` |
| Your extra YARA rules | `%LOCALAPPDATA%\ByteCheck\rules\` |
| Your hash lists | `%LOCALAPPDATA%\ByteCheck\hashes\` |
| Ignored items | `%LOCALAPPDATA%\ByteCheck\allowlist.json` |
| Cached OSV.dev advisories (safe to delete) | `%LOCALAPPDATA%\ByteCheck\osv-cache\` |
| Exported reports | Wherever you save them |

**Removing ByteCheck:** first **restore** anything in Quarantine that you want back, because
deleting the quarantine folder deletes those files for good. Then delete the two `.exe` files
and the `%LOCALAPPDATA%\ByteCheck` folder.
