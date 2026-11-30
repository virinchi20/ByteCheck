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
        let meta = fs::symlink_metadata(path).map_err(|e| anyhow::anyhow!("{}: {}", path.display(), friendly_io_error(&e)))?;
        if meta.file_type().is_symlink() {
            bail!("{} is a link, not a file; remove the link manually", path.display());
        }
        if !meta.is_file() {
            bail!("{} is not a file", path.display());
        }

        let id = uuid::Uuid::new_v4().to_string();
        let blob = self.blob_path(&id);
        let part = self.dir.join(format!("{id}.part"));
        let mut hasher = Sha256::new();
        let size = {
            let src = File::open(path).map_err(|e| anyhow::anyhow!("{}: {}", path.display(), friendly_io_error(&e)))?;
            let mut reader = BufReader::new(src);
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

        if let Err(e) = remove_file_forcefully(path) {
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
    pub fn restore(&self, id: &str) -> Result<QuarantineEntry> {
        let entry = self.get(id)?;
        match entry.kind {
            QuarantineKind::File => {
                let dest = entry.original_path.clone().context("entry has no original path")?;
                if dest.exists() {
                    bail!("{} already exists; move it away first, then restore", dest.display());
                }
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut reader = BufReader::new(File::open(self.blob_path(id))?);
                let mut hasher = Sha256::new();
                {
                    let mut writer = BufWriter::new(File::create(&dest)?);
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

    #[test]
    fn rejects_path_traversal_ids() {
        let qdir = tempfile::tempdir().unwrap();
        let q = Quarantine::open(qdir.path()).unwrap();
        assert!(q.purge("..\\..\\x").is_err());
    }
}
