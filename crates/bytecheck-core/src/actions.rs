//! What happens when someone clicks a button. Every destructive action re-checks the
//! protected-path rules at the moment it runs, not just at scan time.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::finding::{Finding, FindingStatus, StartupSource};
use crate::locations::locations;
use crate::platform::{self, RemovableFile};
use crate::quarantine::{friendly_io_error, Quarantine};
use crate::util::{dir_prefix, human_bytes, norm};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub succeeded: u64,
    pub failed: u64,
    pub bytes: u64,
    /// One line per failure (first 50), so people can see what was skipped and why.
    pub errors: Vec<String>,
    pub message: String,
    pub new_status: Option<FindingStatus>,
}

impl ActionOutcome {
    fn fail(&mut self, path: &Path, why: String) {
        self.failed += 1;
        if self.errors.len() < 50 {
            self.errors.push(format!("{}: {why}", path.display()));
        }
    }

    fn summarize(&mut self, verb: &str, done: FindingStatus) {
        self.message = if self.failed == 0 {
            format!("{verb} {} file(s), {}", self.succeeded, human_bytes(self.bytes))
        } else {
            format!(
                "{verb} {} file(s) ({}); {} could not be processed",
                self.succeeded,
                human_bytes(self.bytes),
                self.failed
            )
        };
        self.new_status = Some(if self.succeeded == 0 {
            FindingStatus::Open
        } else if self.failed == 0 {
            done
        } else {
            FindingStatus::PartiallyCleaned
        });
    }
}

/// Files an action applies to: the selected members of a group, all members, or the
/// single primary path.
pub fn targets(f: &Finding, selection: Option<&[usize]>) -> Vec<PathBuf> {
    if f.items.is_empty() {
        return f.path.iter().cloned().collect();
    }
    match selection {
        Some(idx) => idx.iter().filter_map(|&i| f.items.get(i)).map(|i| i.path.clone()).collect(),
        None => f.items.iter().map(|i| i.path.clone()).collect(),
    }
}

pub fn quarantine(f: &Finding, q: &Quarantine) -> Result<ActionOutcome> {
    let mut out = ActionOutcome::default();
    for p in targets(f, None) {
        match q.add_file(&p, &f.rule_id, &f.title) {
            Ok(e) => {
                out.succeeded += 1;
                out.bytes += e.size;
            }
            Err(e) => {
                out.failed += 1;
                out.errors.push(e.to_string());
            }
        }
    }
    out.summarize("Quarantined", FindingStatus::Quarantined);
    if out.succeeded == 0 {
        bail!(out.errors.first().cloned().unwrap_or_else(|| "nothing to quarantine".into()));
    }
    Ok(out)
}

pub fn recycle(paths: &[PathBuf]) -> ActionOutcome {
    let mut out = ActionOutcome::default();
    for p in paths {
        if let Some(reason) = locations().protection_reason(p) {
            out.fail(p, reason.into());
            continue;
        }
        // The Recycle Bin API works by path, so verify the path still leads to the file
        // the scan saw (no folder swapped for a link) immediately before handing it over.
        let size = match RemovableFile::open(p, false) {
            Ok(f) => f.len,
            Err(why) => {
                out.fail(p, why);
                continue;
            }
        };
        match trash::delete(p) {
            Ok(()) => {
                out.succeeded += 1;
                out.bytes += size;
            }
            Err(e) => out.fail(p, e.to_string()),
        }
    }
    out.summarize("Moved to Recycle Bin:", FindingStatus::Recycled);
    out
}

pub fn delete_permanently(paths: &[PathBuf], done: FindingStatus) -> ActionOutcome {
    let mut out = ActionOutcome::default();
    let mut parents: Vec<PathBuf> = Vec::new();
    for p in paths {
        if let Some(reason) = locations().protection_reason(p) {
            out.fail(p, reason.into());
            continue;
        }
        // Verify and delete through one handle: no gap for a folder to be swapped for a link.
        let file = match RemovableFile::open(p, false) {
            Ok(f) => f,
            Err(why) => {
                out.fail(p, why);
                continue;
            }
        };
        let size = file.len;
        match file.delete() {
            Ok(()) => {
                out.succeeded += 1;
                out.bytes += size;
                if let Some(parent) = p.parent() {
                    parents.push(parent.to_path_buf());
                }
            }
            Err(e) => out.fail(p, friendly_io_error(&e)),
        }
    }
    prune_empty_temp_dirs(parents);
    out.summarize("Deleted", done);
    out
}

/// Remove folders emptied by a clean-up, but only strictly inside a temp folder.
fn prune_empty_temp_dirs(mut dirs: Vec<PathBuf>) {
    let l = locations();
    let roots: Vec<String> = [l.temp.clone(), l.windir.as_ref().map(|w| w.join("Temp"))]
        .into_iter()
        .flatten()
        .map(|p| dir_prefix(&p))
        .collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    dirs.dedup();
    for d in dirs {
        let mut cur = Some(d.as_path());
        while let Some(dir) = cur {
            let dp = dir_prefix(dir);
            if !roots.iter().any(|r| dp.starts_with(r.as_str()) && dp.len() > r.len()) {
                break;
            }
            if std::fs::remove_dir(dir).is_err() {
                break; // not empty, or in use
            }
            cur = dir.parent();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum DefenderVerdict {
    Clean { output: String },
    Threat { name: String, output: String },
    Unavailable { reason: String },
}

#[cfg(windows)]
fn find_mpcmdrun() -> Option<PathBuf> {
    let l = locations();
    if let Some(pd) = &l.program_data {
        let platform_dir = pd.join("Microsoft\\Windows Defender\\Platform");
        if let Ok(rd) = std::fs::read_dir(&platform_dir) {
            let mut versions: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.join("MpCmdRun.exe").exists()).collect();
            versions.sort();
            if let Some(v) = versions.pop() {
                return Some(v.join("MpCmdRun.exe"));
            }
        }
    }
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from)?;
    let p = pf.join("Windows Defender\\MpCmdRun.exe");
    p.exists().then_some(p)
}

/// Ask Microsoft Defender to scan one file without removing anything.
#[cfg(windows)]
pub fn verify_with_defender(path: &Path) -> DefenderVerdict {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(exe) = find_mpcmdrun() else {
        return DefenderVerdict::Unavailable { reason: "Microsoft Defender command-line scanner (MpCmdRun.exe) was not found".into() };
    };
    if !path.exists() {
        return DefenderVerdict::Unavailable { reason: "the file no longer exists (Defender may already have removed it)".into() };
    }
    let out = std::process::Command::new(exe)
        .args(["-Scan", "-ScanType", "3", "-File"])
        .arg(path)
        .arg("-DisableRemediation")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) => return DefenderVerdict::Unavailable { reason: e.to_string() },
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    match out.status.code() {
        Some(0) => DefenderVerdict::Clean { output: text },
        Some(2) => {
            let name = text
                .lines()
                .find(|l| l.trim_start().starts_with("Threat ") && l.contains(':'))
                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
                .unwrap_or_else(|| "unnamed threat".into());
            DefenderVerdict::Threat { name, output: text }
        }
        code => DefenderVerdict::Unavailable {
            reason: format!(
                "Defender returned code {} (it may be turned off because another antivirus is installed). {}",
                code.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                text.lines().last().unwrap_or_default()
            ),
        },
    }
}

#[cfg(not(windows))]
pub fn verify_with_defender(_path: &Path) -> DefenderVerdict {
    DefenderVerdict::Unavailable { reason: "Microsoft Defender is only available on Windows".into() }
}

#[cfg(windows)]
pub fn uninstall(f: &Finding) -> Result<String> {
    let info = f.program.as_ref().context("not a program finding")?;
    // Per-user uninstall entries live in HKCU, which any program running as you can edit.
    // Launching one from an elevated ByteCheck would hand that command administrator rights.
    if info.scope == "user" && platform::is_elevated() {
        bail!(
            "{} is installed for your account only. To keep its uninstaller from running with administrator rights, \
             uninstall it from ByteCheck started normally (not as administrator) or from Windows Settings > Apps",
            info.display_name
        );
    }
    let (prog, args) = crate::detectors::programs::uninstall_command(info).context("this program has no uninstaller registered")?;
    platform::shell_execute(&prog, &args, None)?;
    Ok(format!(
        "Started the uninstaller for {}. Follow its prompts, then rescan to confirm it is gone.",
        info.display_name
    ))
}

#[cfg(not(windows))]
pub fn uninstall(_f: &Finding) -> Result<String> {
    bail!("uninstalling is only supported on Windows")
}

/// Disable an autostart entry, backing it up to quarantine first.
#[cfg(windows)]
pub fn remove_startup_entry(f: &Finding, q: &Quarantine) -> Result<String> {
    use crate::detectors::persistence::hkey_for;
    use crate::quarantine::RegistryBackup;
    use winreg::enums::*;

    let s = f.startup.as_ref().context("not a startup finding")?;
    let admin_hint = |e: std::io::Error| {
        if e.raw_os_error() == Some(5) {
            anyhow::anyhow!("access denied: this entry is machine-wide, so run ByteCheck as administrator")
        } else {
            anyhow::anyhow!(e)
        }
    };

    // (hive, key, value, replacement) — replacement None means delete the value.
    enum Change {
        Delete,
        SetString(String),
        SetDword(u32),
    }
    let (hive, key, value, change) = match &s.source {
        StartupSource::StartupFolder { file } => {
            q.add_file(file, &f.rule_id, &f.title)?;
            return Ok(format!("Moved {} out of the Startup folder into quarantine", file.display()));
        }
        StartupSource::RegistryValue { hive, key, value } => (hive.clone(), key.clone(), value.clone(), Change::Delete),
        StartupSource::Ifeo { image } => (
            "HKLM".to_string(),
            format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{image}"),
            "Debugger".to_string(),
            Change::Delete,
        ),
        StartupSource::Winlogon { value } => {
            let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon".to_string();
            if s.location.starts_with("HKCU") {
                ("HKCU".to_string(), key, value.clone(), Change::Delete)
            } else if value.eq_ignore_ascii_case("Shell") {
                ("HKLM".to_string(), key, value.clone(), Change::SetString("explorer.exe".into()))
            } else {
                let windir = locations().windir.clone().unwrap_or_else(|| PathBuf::from("C:\\Windows"));
                let ui = format!("{},", windir.join("system32\\userinit.exe").display());
                ("HKLM".to_string(), key, value.clone(), Change::SetString(ui))
            }
        }
        StartupSource::Service { name } => (
            "HKLM".to_string(),
            format!(r"SYSTEM\CurrentControlSet\Services\{name}"),
            "Start".to_string(),
            Change::SetDword(4),
        ),
    };

    let k = hkey_for(&hive)
        .open_subkey_with_flags(&key, KEY_READ | KEY_SET_VALUE)
        .map_err(admin_hint)?;
    let raw = k.get_raw_value(&value).map_err(|e| anyhow::anyhow!("reading {value}: {e}"))?;
    let backup = RegistryBackup {
        hive: hive.clone(),
        key: key.clone(),
        value: value.clone(),
        data: if raw.vtype == REG_SZ || raw.vtype == REG_EXPAND_SZ { k.get_value::<String, _>(&value).ok() } else { None },
        dword: if raw.vtype == REG_DWORD { k.get_value::<u32, _>(&value).ok() } else { None },
        expand: raw.vtype == REG_EXPAND_SZ,
        overwritten: !matches!(change, Change::Delete),
    };
    let entry = q.add_registry(backup, &f.rule_id, &f.title)?;
    let result = match change {
        Change::Delete => k.delete_value(&value),
        Change::SetString(s) => k.set_value(&value, &s),
        Change::SetDword(d) => k.set_value(&value, &d),
    };
    if let Err(e) = result {
        let _ = q.purge(&entry.id);
        return Err(admin_hint(e));
    }
    Ok(format!("Removed startup entry \"{}\" (backed up; restore it from Quarantine)", s.name))
}

#[cfg(not(windows))]
pub fn remove_startup_entry(_f: &Finding, _q: &Quarantine) -> Result<String> {
    bail!("startup entries are only managed on Windows")
}

pub fn reveal(f: &Finding) -> Result<()> {
    let p = f
        .path
        .clone()
        .or_else(|| f.items.first().map(|i| i.path.clone()))
        .or_else(|| f.startup.as_ref().and_then(|s| s.target.clone()))
        .context("this item has no location on disk")?;
    platform::reveal(&p)
}

/// Is `path` one of the locations a finding points at? Used by front ends to
/// refuse acting on paths that were not part of the scan result.
pub fn finding_contains(f: &Finding, path: &Path) -> bool {
    let n = norm(path);
    f.path.as_ref().map(|p| norm(p) == n).unwrap_or(false) || f.items.iter().any(|i| norm(&i.path) == n)
}
