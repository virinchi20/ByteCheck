//! YARA-X rule engine wrapper.
//!
//! Rules are compiled once and leaked to `'static` so each rayon worker can keep its
//! own `Scanner` in a thread-local instead of rebuilding one per file.

use std::path::PathBuf;

use crate::finding::{Category, Severity};

#[derive(Debug, Clone)]
pub struct YaraMatch {
    pub namespace: String,
    pub rule: String,
    pub description: Option<String>,
    pub severity: Severity,
    pub category: Category,
}

impl YaraMatch {
    pub fn rule_id(&self) -> String {
        format!("yara.{}.{}", self.namespace, self.rule)
    }
}

pub const BUILTIN_RULES: &str = include_str!("../../data/rules/builtin.yar");

#[cfg(feature = "yara")]
mod imp {
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

    thread_local! {
        static SCANNER: RefCell<Option<(usize, yara_x::Scanner<'static>)>> = const { RefCell::new(None) };
    }

    pub struct YaraEngine {
        rules: &'static yara_x::Rules,
        id: usize,
        pub rule_count: usize,
    }

    impl YaraEngine {
        pub fn compile(user_dirs: &[PathBuf], warnings: &mut Vec<String>) -> anyhow::Result<Self> {
            let mut compiler = yara_x::Compiler::new();
            compiler.new_namespace("builtin");
            compiler
                .add_source(BUILTIN_RULES)
                .map_err(|e| anyhow::anyhow!("built-in YARA rules failed to compile: {e}"))?;

            for dir in user_dirs {
                let Ok(rd) = std::fs::read_dir(dir) else { continue };
                let mut files: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| matches!(crate::util::extension_lower(p).as_str(), "yar" | "yara"))
                    .collect();
                files.sort();
                for file in files {
                    let src = match std::fs::read_to_string(&file) {
                        Ok(s) => s,
                        Err(e) => {
                            warnings.push(format!("could not read {}: {e}", file.display()));
                            continue;
                        }
                    };
                    // Validate alone first so one bad file cannot poison the whole rule set.
                    if let Err(e) = yara_x::compile(src.as_str()) {
                        let first = e.to_string().lines().next().unwrap_or_default().to_string();
                        warnings.push(format!("skipped YARA file {}: {first}", file.display()));
                        continue;
                    }
                    let stem = file
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "rules".into());
                    let ns: String = format!("user_{stem}")
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                        .collect();
                    compiler.new_namespace(&ns);
                    if let Err(e) = compiler.add_source(src.as_str()) {
                        warnings.push(format!("skipped YARA file {}: {e}", file.display()));
                    }
                }
            }

            let rules = compiler.build();
            let rule_count = rules.iter().count();
            Ok(YaraEngine {
                rules: Box::leak(Box::new(rules)),
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                rule_count,
            })
        }

        pub fn scan(&self, data: &[u8]) -> Vec<YaraMatch> {
            SCANNER.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.as_ref().map(|(id, _)| *id != self.id).unwrap_or(true) {
                    let mut s = yara_x::Scanner::new(self.rules);
                    s.set_timeout(Duration::from_secs(10));
                    *slot = Some((self.id, s));
                }
                let (_, scanner) = slot.as_mut().expect("scanner initialised above");
                let Ok(results) = scanner.scan(data) else { return Vec::new() };
                results
                    .matching_rules()
                    .map(|r| {
                        let mut description = None;
                        let mut severity = None;
                        let mut category = None;
                        let mut score: Option<i64> = None;
                        for (key, value) in r.metadata() {
                            let text = match &value {
                                yara_x::MetaValue::String(s) => Some(s.to_string()),
                                _ => None,
                            };
                            match key.to_ascii_lowercase().as_str() {
                                "description" => description = text,
                                "severity" => severity = text.as_deref().and_then(Severity::parse),
                                "category" => category = text.map(|t| t.to_ascii_lowercase()),
                                "score" => {
                                    if let yara_x::MetaValue::Integer(i) = &value {
                                        score = Some(*i);
                                    }
                                }
                                _ => {}
                            }
                        }
                        let severity = severity
                            .or_else(|| score.map(|s| Severity::from_score(s as i32)))
                            .unwrap_or(Severity::Medium);
                        let category = match category.as_deref() {
                            Some("threat") | Some("malware") => Category::Threat,
                            Some(_) => Category::Suspicious,
                            None if severity >= Severity::High => Category::Threat,
                            None => Category::Suspicious,
                        };
                        YaraMatch {
                            namespace: r.namespace().to_string(),
                            rule: r.identifier().to_string(),
                            description,
                            severity,
                            category,
                        }
                    })
                    .collect()
            })
        }
    }
}

#[cfg(not(feature = "yara"))]
mod imp {
    use super::*;

    pub struct YaraEngine {
        pub rule_count: usize,
    }

    impl YaraEngine {
        pub fn compile(_user_dirs: &[PathBuf], warnings: &mut Vec<String>) -> anyhow::Result<Self> {
            warnings.push("YARA support was not compiled in (build with --features yara)".into());
            Ok(YaraEngine { rule_count: 0 })
        }

        pub fn scan(&self, _data: &[u8]) -> Vec<YaraMatch> {
            Vec::new()
        }
    }
}

pub use imp::YaraEngine;

pub fn enabled() -> bool {
    cfg!(feature = "yara")
}

#[cfg(all(test, feature = "yara"))]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile_and_match_marker_only() {
        let mut w = Vec::new();
        let e = YaraEngine::compile(&[], &mut w).unwrap();
        assert!(e.rule_count >= 5);
        let marker = format!("hello {}{} world", "BYTECHECK-TEST-", "MARKER-7F3A9C");
        let m = e.scan(marker.as_bytes());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "ByteCheck_Test_Marker");
        assert_eq!(m[0].category, Category::Threat);
        // The rule source itself must never self-match.
        assert!(e.scan(BUILTIN_RULES.as_bytes()).is_empty());
    }
}
