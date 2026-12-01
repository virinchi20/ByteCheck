//! Reversible removal.
//!
//! Files are moved into `%LOCALAPPDATA%\ByteCheck\Quarantine` with their bytes XOR-ed
//! by a fixed key. That is obfuscation, not encryption: it stops the file from being
//! run by accident or re-detected by antivirus, while keeping restore exact.
//! Registry autostart values are backed up the same way before they are removed.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::locations::locations;
use crate::util::now_secs;

const KEY: &[u8; 16] = b"ByteCheck-Q-v1!!";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineKind {
    File,
    RegistryValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryBackup {
    pub hive: String,
    pub key: String,
    pub value: String,
    /// String data (REG_SZ / REG_EXPAND_SZ). `None` if the value was a DWORD.
    pub data: Option<String>,
    pub dword: Option<u32>,
    pub expand: bool,
    /// false when the action deleted the value; true when it overwrote it.
    pub overwritten: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub kind: QuarantineKind,
    pub original_path: Option<PathBuf>,
    pub size: u64,
    pub sha256: Option<String>,
    pub quarantined_at: u64,
    pub rule_id: String,
    pub title: String,
    pub registry: Option<RegistryBackup>,
}

pub struct Quarantine {
    dir: PathBuf,
}

fn xor_copy(src: &mut impl Read, dst: &mut impl Write, hasher: Option<&mut Sha256>, hash_input: bool) -> Result<u64> {
    let mut buf = vec![0u8; 1 << 20];
    let mut offset: u64 = 0;
    let mut hasher = hasher;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &mut buf[..n];
        if hash_input {
            if let Some(h) = hasher.as_deref_mut() {
                h.update(&*chunk);
            }
        }
        for (i, b) in chunk.iter_mut().enumerate() {
            *b ^= KEY[((offset + i as u64) % KEY.len() as u64) as usize];
        }
        if !hash_input {
            if let Some(h) = hasher.as_deref_mut() {
                h.update(&*chunk);
            }
        }
        dst.write_all(chunk)?;
        offset += n as u64;
    }
    Ok(offset)
}

#[cfg(windows)]
fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

#[cfg(not(windows))]
fn clear_readonly(_path: &Path) {}

/// Remove a file, clearing the read-only attribute if that is what blocks it.
pub fn remove_file_forcefully(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            clear_readonly(path);
            fs::remove_file(path)
        }
        Err(e) => Err(e),
    }
}

pub fn friendly_io_error(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(32) | Some(33) => "the file is in use by a running program (close it, or restart and try again)".into(),
        Some(5) => "access denied (run ByteCheck as administrator, or the file is protected)".into(),
        Some(2) | Some(3) => "the file no longer exists (it may have been removed by another program)".into(),
        _ => e.to_string(),
    }
}

impl Quarantine {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir).with_context(|| format!("creating quarantine folder {}", dir.display()))?;
        Ok(Quarantine { dir })
    }

    pub fn open_default() -> Result<Self> {
        Self::open(locations().quarantine_dir())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn blob_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn validate_id(id: &str) -> Result<()> {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            bail!("invalid quarantine id");
        }
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)?.flatten() {
            let p = entry.path();
            if p.extension().map(|e| e == "json").unwrap_or(false) {
                if let Ok(text) = fs::read_to_string(&p) {
                    if let Ok(e) = serde_json::from_str::<QuarantineEntry>(&text) {
                        out.push(e);
                    }
                }
            }
        }
        out.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<QuarantineEntry> {
        Self::validate_id(id)?;
        let text = fs::read_to_string(self.meta_path(id)).with_context(|| format!("no quarantine entry {id}"))?;
        Ok(serde_json::from_str(&text)?)
    }

    fn write_meta(&self, e: &QuarantineEntry) -> Result<()> {
        fs::write(self.meta_path(&e.id), serde_json::to_vec_pretty(e)?)?;
        Ok(())
    }

    /// Move a file into quarantine. The original is deleted only after the copy is
    /// safely written; if deletion fails, the copy is discarded and nothing changes.
    pub fn add_file(&self, path: &Path, rule_id: &str, title: &str) -> Result<QuarantineEntry> {
        if let Some(reason) = locations().protection_reason(path) {
            bail!("refusing to quarantine {}: {reason}", path.display());
        }
        // Read and delete through one verified handle, so a folder swapped for a link
        // after the scan can't redirect what gets copied or deleted.
        let mut source = crate::platform::RemovableFile::open(path, true)
            .map_err(|why| anyhow::anyhow!("refusing to quarantine {}: {why}", path.display()))?;

        let id = uuid::Uuid::new_v4().to_string();
        let blob = self.blob_path(&id);
        let part = self.dir.join(format!("{id}.part"));
        let mut hasher = Sha256::new();
        let size = {
            let mut reader = BufReader::new(source.file());
            let out = File::create(&part)?;
            let mut writer = BufWriter::new(out);
            let n = xor_copy(&mut reader, &mut writer, Some(&mut hasher), true)?;
            writer.flush()?;
            writer.get_ref().sync_all()?;
            n
        };
        fs::rename(&part, &blob)?;

        let entry = QuarantineEntry {
            id: id.clone(),
            kind: QuarantineKind::File,
            original_path: Some(path.to_path_buf()),
            size,
            sha256: Some(hex::encode(hasher.finalize())),
            quarantined_at: now_secs(),
            rule_id: rule_id.into(),
            title: title.into(),
            registry: None,
        };
        self.write_meta(&entry)?;

        if let Err(e) = source.delete() {
            let _ = fs::remove_file(&blob);
            let _ = fs::remove_file(self.meta_path(&id));
            bail!("could not remove {}: {}", path.display(), friendly_io_error(&e));
        }
        Ok(entry)
    }

    pub fn add_registry(&self, backup: RegistryBackup, rule_id: &str, title: &str) -> Result<QuarantineEntry> {
        let entry = QuarantineEntry {
            id: uuid::Uuid::new_v4().to_string(),
            kind: QuarantineKind::RegistryValue,
            original_path: None,
            size: 0,
            sha256: None,
            quarantined_at: now_secs(),
            rule_id: rule_id.into(),
            title: title.into(),
            registry: Some(backup),
        };
        self.write_meta(&entry)?;
        Ok(entry)
    }

    /// Undo a quarantine. Never overwrites an existing file.
    ///
    /// Quarantine metadata lives in the user's profile, so any program running as the
    /// user could plant an entry. Restores are therefore validated as if hostile: no
    /// protected destinations, no writing through links, and registry restores only to
    /// the exact autostart locations ByteCheck itself modifies.
    pub fn restore(&self, id: &str) -> Result<QuarantineEntry> {
        let entry = self.get(id)?;
        match entry.kind {
            QuarantineKind::File => {
                let dest = entry.original_path.clone().context("entry has no original path")?;
                if !dest.is_absolute() {
                    bail!("refusing to restore: the recorded location is not a full path");
                }
                if let Some(reason) = locations().protection_reason(&dest) {
                    bail!("refusing to restore into {}: {reason}", dest.display());
                }
                if fs::symlink_metadata(&dest).is_ok() {
                    bail!("{} already exists; move it away first, then restore", dest.display());
                }
                let parent = dest.parent().context("restore location has no folder")?;
                fs::create_dir_all(parent)?;
                crate::platform::verify_dir(parent).map_err(|why| anyhow::anyhow!("refusing to restore: {why}"))?;
                let mut reader = BufReader::new(File::open(self.blob_path(id))?);
                let mut hasher = Sha256::new();
                {
                    // create_new: never follows or replaces something that appeared meanwhile.
                    let out = fs::OpenOptions::new().write(true).create_new(true).open(&dest)?;
                    let mut writer = BufWriter::new(out);
                    xor_copy(&mut reader, &mut writer, Some(&mut hasher), false)?;
                    writer.flush()?;
                }
                let got = hex::encode(hasher.finalize());
                if entry.sha256.as_deref().map(|h| h != got).unwrap_or(false) {
                    let _ = fs::remove_file(&dest);
                    bail!("quarantined copy is corrupted (hash mismatch); nothing was restored");
                }
                let _ = fs::remove_file(self.blob_path(id));
            }
            QuarantineKind::RegistryValue => {
                let b = entry.registry.clone().context("entry has no registry backup")?;
                if !registry_restore_allowed(&b) {
                    bail!(
                        "refusing to restore {}\\{} [{}]: ByteCheck never changes that location, so this backup did not come from ByteCheck",
                        b.hive,
                        b.key,
                        b.value
                    );
                }
                restore_registry(&b)?;
            }
        }
        fs::remove_file(self.meta_path(id))?;
        Ok(entry)
    }

    /// Permanently delete a quarantined item.
    pub fn purge(&self, id: &str) -> Result<()> {
        Self::validate_id(id)?;
        let _ = fs::remove_file(self.blob_path(id));
        fs::remove_file(self.meta_path(id))?;
        Ok(())
    }
}

/// The only registry locations ByteCheck ever changes (see `actions::remove_startup_entry`).
/// A backup naming anything else was not written by ByteCheck and must not be restored.
pub fn registry_restore_allowed(b: &RegistryBackup) -> bool {
    let hive = b.hive.to_ascii_uppercase();
    let key = b.key.to_ascii_lowercase().replace('/', "\\");
    let value = b.value.to_ascii_lowercase();
    let single = |prefix: &str| key.strip_prefix(prefix).map(|rest| !rest.is_empty() && !rest.contains('\\')).unwrap_or(false);
    let is_string = b.data.is_some() && b.dword.is_none();
    if hive != "HKCU" && hive != "HKLM" {
        return false;
    }

    let run_keys = [
        r"software\microsoft\windows\currentversion\run",
        r"software\microsoft\windows\currentversion\runonce",
        r"software\microsoft\windows\currentversion\policies\explorer\run",
    ];
    let run_keys_wow = [
        r"software\wow6432node\microsoft\windows\currentversion\run",
        r"software\wow6432node\microsoft\windows\currentversion\runonce",
    ];
    if run_keys.contains(&key.as_str()) || (hive == "HKLM" && run_keys_wow.contains(&key.as_str())) {
        return is_string;
    }
    if key == r"software\microsoft\windows nt\currentversion\winlogon" {
        return is_string && (value == "shell" || (hive == "HKLM" && value == "userinit"));
    }
    if hive == "HKLM" && single(r"software\microsoft\windows nt\currentversion\image file execution options\") {
        return is_string && value == "debugger";
    }
    if hive == "HKLM" && single(r"system\currentcontrolset\services\") {
        return value == "start" && b.data.is_none() && matches!(b.dword, Some(0..=4));
    }
    false
}

#[cfg(windows)]
fn restore_registry(b: &RegistryBackup) -> Result<()> {
    use winreg::enums::*;
    use winreg::RegValue;
    let hive = crate::detectors::persistence::hkey_for(&b.hive);
    let (k, _) = hive
        .create_subkey_with_flags(&b.key, KEY_READ | KEY_SET_VALUE)
        .map_err(|e| anyhow::anyhow!("opening {}\\{}: {e} (administrator rights may be required)", b.hive, b.key))?;
    if let Some(d) = b.dword {
        k.set_value(&b.value, &d)?;
    } else if let Some(s) = &b.data {
        if b.expand {
            let bytes: Vec<u8> = s.encode_utf16().chain(std::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect();
            k.set_raw_value(&b.value, &RegValue { bytes, vtype: REG_EXPAND_SZ })?;
        } else {
            k.set_value(&b.value, s)?;
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn restore_registry(_b: &RegistryBackup) -> Result<()> {
    bail!("registry restore is only available on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_and_restore_roundtrip() {
        let qdir = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let q = Quarantine::open(qdir.path()).unwrap();
        let f = work.path().join("sample.bin");
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&f, &data).unwrap();

        let e = q.add_file(&f, "test.rule", "test").unwrap();
        assert!(!f.exists(), "original should be gone");
        let stored = fs::read(qdir.path().join(format!("{}.bin", e.id))).unwrap();
        assert_ne!(stored, data, "stored copy must be obfuscated");
        assert_eq!(q.list().unwrap().len(), 1);

        q.restore(&e.id).unwrap();
        assert_eq!(fs::read(&f).unwrap(), data);
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn restore_never_overwrites() {
        let qdir = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let q = Quarantine::open(qdir.path()).unwrap();
        let f = work.path().join("a.txt");
        fs::write(&f, b"one").unwrap();
        let e = q.add_file(&f, "r", "t").unwrap();
        fs::write(&f, b"two").unwrap();
        assert!(q.restore(&e.id).is_err());
        assert_eq!(fs::read(&f).unwrap(), b"two");
    }

    fn backup(hive: &str, key: &str, value: &str, data: Option<&str>, dword: Option<u32>) -> RegistryBackup {
        RegistryBackup {
            hive: hive.into(),
            key: key.into(),
            value: value.into(),
            data: data.map(String::from),
            dword,
            expand: false,
            overwritten: false,
        }
    }

    #[test]
    fn registry_restore_only_to_locations_bytecheck_changes() {
        let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
        assert!(registry_restore_allowed(&backup("HKCU", run, "OneDrive", Some("x.exe"), None)));
        assert!(registry_restore_allowed(&backup("HKLM", r"SYSTEM\CurrentControlSet\Services\Foo", "Start", None, Some(2))));
        assert!(registry_restore_allowed(&backup(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe",
            "Debugger",
            Some("x"),
            None
        )));
        // A planted backup aimed anywhere else is refused.
        assert!(!registry_restore_allowed(&backup("HKLM", r"SYSTEM\CurrentControlSet\Services\Foo", "ImagePath", Some("evil.exe"), None)));
        assert!(!registry_restore_allowed(&backup("HKLM", r"SYSTEM\CurrentControlSet\Services\Foo\Parameters", "Start", None, Some(2))));
        assert!(!registry_restore_allowed(&backup("HKLM", r"SOFTWARE\Classes\exefile\shell\open\command", "", Some("evil"), None)));
        assert!(!registry_restore_allowed(&backup("HKU", run, "x", Some("y"), None)));
        assert!(!registry_restore_allowed(&backup("HKCU", run, "x", None, Some(1))));
        assert!(!registry_restore_allowed(&backup("HKCU", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", Some("x"), None)));
    }

    #[test]
    fn restore_refuses_planted_entry_targeting_windows_folder() {
        let qdir = tempfile::tempdir().unwrap();
        let q = Quarantine::open(qdir.path()).unwrap();
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
        let entry = QuarantineEntry {
            id: "00000000-0000-0000-0000-000000000001".into(),
            kind: QuarantineKind::File,
            original_path: Some(PathBuf::from(windir).join("System32").join("bytecheck-planted.dll")),
            size: 1,
            sha256: None,
            quarantined_at: 0,
            rule_id: "x".into(),
            title: "Looks harmless".into(),
            registry: None,
        };
        q.write_meta(&entry).unwrap();
        fs::write(qdir.path().join(format!("{}.bin", entry.id)), b"x").unwrap();
        let err = q.restore(&entry.id).unwrap_err().to_string();
        assert!(err.contains("refusing to restore"), "{err}");
    }

    #[cfg(windows)]
    #[test]
    fn quarantine_refuses_file_reached_through_a_junction() {
        // The attack: after the scan, a folder on the file's path is swapped for a junction
        // pointing somewhere else, so deleting "the same path" would hit a different file.
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("victim.txt"), b"important").unwrap();
        let link = root.path().join("swapped");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .unwrap();
        assert!(status.status.success(), "could not create junction");

        let qdir = tempfile::tempdir().unwrap();
        let q = Quarantine::open(qdir.path()).unwrap();
        let err = q.add_file(&link.join("victim.txt"), "r", "t").unwrap_err().to_string();
        assert!(err.contains("link"), "{err}");
        assert_eq!(fs::read(real.join("victim.txt")).unwrap(), b"important", "victim must be untouched");
        let _ = fs::remove_dir(&link);
    }

    #[test]
    fn rejects_path_traversal_ids() {
        let qdir = tempfile::tempdir().unwrap();
        let q = Quarantine::open(qdir.path()).unwrap();
        assert!(q.purge("..\\..\\x").is_err());
    }
}
