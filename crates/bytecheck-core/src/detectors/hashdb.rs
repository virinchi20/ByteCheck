//! Known-bad SHA-256 fingerprints.
//!
//! Accepts plain lists (one hash per line) and CSV exports such as MalwareBazaar's:
//! the first 64-character hex token on each line is taken as the hash.

use std::collections::HashSet;
use std::path::Path;

#[derive(Default)]
pub struct HashDb {
    set: HashSet<[u8; 32]>,
}

impl HashDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_builtin() -> Self {
        let mut db = Self::new();
        db.load_text(include_str!("../../data/hashes/builtin.txt"));
        db
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub fn insert(&mut self, h: [u8; 32]) {
        self.set.insert(h);
    }

    pub fn contains(&self, h: &[u8; 32]) -> bool {
        self.set.contains(h)
    }

    /// Returns how many hashes were added.
    pub fn load_text(&mut self, text: &str) -> usize {
        let before = self.set.len();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(h) = first_sha256(line) {
                self.set.insert(h);
            }
        }
        self.set.len() - before
    }

    /// Load every `.txt` / `.csv` file in a directory. Missing directories are fine.
    pub fn load_dir(&mut self, dir: &Path, warnings: &mut Vec<String>) -> usize {
        let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
        let mut added = 0;
        for entry in rd.flatten() {
            let p = entry.path();
            let ext = crate::util::extension_lower(&p);
            if ext != "txt" && ext != "csv" {
                continue;
            }
            match std::fs::read(&p) {
                Ok(bytes) => added += self.load_text(&String::from_utf8_lossy(&bytes)),
                Err(e) => warnings.push(format!("could not read hash list {}: {e}", p.display())),
            }
        }
        added
    }
}

fn first_sha256(line: &str) -> Option<[u8; 32]> {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_hexdigit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start == 64 {
                let mut out = [0u8; 32];
                if hex::decode_to_slice(&line[start..i], &mut out).is_ok() {
                    return Some(out);
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_csv_lines() {
        let mut db = HashDb::new();
        let h = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let n = db.load_text(&format!(
            "# comment\n{h}\n\"2024-01-01 00:00:00\", \"{}\", \"md5\"\nnot-a-hash\n",
            "a".repeat(64)
        ));
        assert_eq!(n, 2);
        let mut raw = [0u8; 32];
        hex::decode_to_slice(h, &mut raw).unwrap();
        assert!(db.contains(&raw));
    }

    #[test]
    fn builtin_list_loads() {
        assert!(HashDb::with_builtin().len() >= 1);
    }
}
