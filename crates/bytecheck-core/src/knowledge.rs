//! Plain-language explanations for every rule, so people can decide before they delete.
//!
//! Explanations live in `data/explanations.toml` (embedded at build time). Lookup is
//! hierarchical: `yara.builtin.Foo` falls back to `yara.builtin`, then `yara`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Explanation {
    /// What this kind of item is.
    pub summary: String,
    /// Why ByteCheck flags it.
    pub why_flagged: String,
    /// What can happen if it stays.
    pub if_kept: String,
    /// What can happen if it is removed.
    pub if_removed: String,
    /// What we suggest doing.
    pub recommendation: String,
}

#[derive(Deserialize)]
struct KbFile {
    rules: HashMap<String, Explanation>,
}

static KB: OnceLock<HashMap<String, Explanation>> = OnceLock::new();

fn kb() -> &'static HashMap<String, Explanation> {
    KB.get_or_init(|| {
        let raw = include_str!("../data/explanations.toml");
        match toml::from_str::<KbFile>(raw) {
            Ok(f) => f.rules,
            Err(e) => {
                // A malformed knowledge base must never stop a scan; tests catch this.
                eprintln!("bytecheck: explanations.toml failed to parse: {e}");
                HashMap::new()
            }
        }
    })
}

/// Find the most specific explanation for a rule id.
pub fn explain(rule_id: &str) -> Option<Explanation> {
    let kb = kb();
    let mut key = rule_id;
    loop {
        if let Some(e) = kb.get(key) {
            return Some(e.clone());
        }
        match key.rfind('.') {
            Some(i) => key = &key[..i],
            None => return None,
        }
    }
}

pub fn all_rule_ids() -> Vec<String> {
    let mut v: Vec<String> = kb().keys().cloned().collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knowledge_base_parses_and_has_core_rules() {
        let ids = all_rule_ids();
        assert!(ids.len() > 20, "expected a populated knowledge base, got {}", ids.len());
        for id in [
            "hash.known_malware",
            "yara",
            "heur.suspicious_executable",
            "heur.ads_executable",
            "junk.temp.user",
            "startup.entry",
            "program.installed",
            "duplicate.files",
            "large.file",
        ] {
            assert!(explain(id).is_some(), "missing explanation for {id}");
        }
    }

    #[test]
    fn falls_back_to_parent_rule() {
        assert!(explain("yara.user.SomeCommunityRule").is_some());
    }
}
