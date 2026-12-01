//! "Ignore" decisions, persisted so false positives stay quiet on later scans.
//!
//! An ignore applies to one item *in one category*: ignoring a file flagged as
//! Suspicious does not hide it if it later matches a known-malware hash (Threat).
//!
//! The list lives in the user's profile, where malware running as the user could add
//! itself. So: Threats can never be hidden, and an ignored file stays ignored only while
//! its contents (SHA-256) are unchanged.

use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::finding::{Category, Finding};
use crate::locations::locations;
use crate::util::{norm, now_secs};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowEntry {
    pub key: String,
    pub category: Category,
    pub title: String,
    pub added_at: u64,
    /// Fingerprint of the file when it was ignored; a changed file is flagged again.
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Allowlist {
    pub entries: Vec<AllowEntry>,
    #[serde(skip)]
    path: PathBuf,
}

pub fn key_for(f: &Finding) -> String {
    if let Some(s) = &f.startup {
        return format!("startup:{}|{}", s.location.to_lowercase(), s.name.to_lowercase());
    }
    if let Some(p) = &f.program {
        return format!("program:{}", p.registry_key.to_lowercase());
    }
    if f.category == crate::finding::Category::Junk {
        return format!("junk:{}", f.rule_id);
    }
    if let Some(p) = &f.path {
        return format!("path:{}", norm(p));
    }
    format!("title:{}", f.title.to_lowercase())
}

impl Allowlist {
    pub fn load_default() -> Self {
        Self::load(locations().data_dir.join("allowlist.json"))
    }

    pub fn load(path: PathBuf) -> Self {
        let mut a: Allowlist = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        a.path = path;
        a
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn contains(&self, f: &Finding) -> bool {
        if f.category == Category::Threat {
            return false;
        }
        let k = key_for(f);
        self.entries.iter().any(|e| {
            e.category == f.category
                && e.key == k
                && match (&e.sha256, &f.sha256) {
                    (Some(ignored), Some(now)) => ignored.eq_ignore_ascii_case(now),
                    (Some(_), None) => false,
                    (None, _) => true,
                }
        })
    }

    pub fn add(&mut self, f: &Finding) {
        if f.category != Category::Threat && !self.contains(f) {
            self.entries.push(AllowEntry {
                key: key_for(f),
                category: f.category,
                title: f.title.clone(),
                added_at: now_secs(),
                sha256: f.sha256.clone(),
            });
        }
    }

    pub fn remove(&mut self, key: &str, category: Category) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !(e.key == key && e.category == category));
        before != self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn finding(cat: Category, sha: Option<&str>) -> Finding {
        let mut f = Finding::new(cat, Severity::Medium, "r", "t").with_path("C:\\x\\a.exe");
        f.sha256 = sha.map(String::from);
        f
    }

    #[test]
    fn threats_can_never_be_hidden() {
        let mut a = Allowlist::default();
        // Simulate malware writing its own entry into the user's allowlist.json.
        a.entries.push(AllowEntry {
            key: key_for(&finding(Category::Threat, None)),
            category: Category::Threat,
            title: "planted".into(),
            added_at: 0,
            sha256: None,
        });
        assert!(!a.contains(&finding(Category::Threat, Some("aa"))));
        a.add(&finding(Category::Threat, Some("aa")));
        assert_eq!(a.entries.len(), 1, "threats are not added");
    }

    #[test]
    fn ignored_file_reappears_when_its_contents_change() {
        let mut a = Allowlist::default();
        a.add(&finding(Category::Suspicious, Some("aa")));
        assert!(a.contains(&finding(Category::Suspicious, Some("AA"))));
        assert!(!a.contains(&finding(Category::Suspicious, Some("bb"))), "swapped file must show again");
    }
}
