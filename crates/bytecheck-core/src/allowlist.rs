//! "Ignore" decisions, persisted so false positives stay quiet on later scans.
//!
//! An ignore applies to one item *in one category*: ignoring a file flagged as
//! Suspicious does not hide it if it later matches a known-malware hash (Threat).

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
        let k = key_for(f);
        self.entries.iter().any(|e| e.category == f.category && e.key == k)
    }

    pub fn add(&mut self, f: &Finding) {
        if !self.contains(f) {
            self.entries.push(AllowEntry {
                key: key_for(f),
                category: f.category,
                title: f.title.clone(),
                added_at: now_secs(),
            });
        }
    }

    pub fn remove(&mut self, key: &str, category: Category) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !(e.key == key && e.category == category));
        before != self.entries.len()
    }
}
