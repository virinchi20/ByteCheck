//! Junk-file rules: regenerable caches, temp files, dumps, leftovers.
//!
//! Rules are glob patterns anchored at known folders. Rule order is priority: a file
//! matching several rules belongs to the first one.

use std::path::Path;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::locations::locations;

#[derive(Debug, Clone)]
pub struct JunkRule {
    pub id: &'static str,
    pub title: &'static str,
    /// Only files untouched for at least this many days are included.
    pub min_age_days: u64,
    /// true: delete permanently (pure cache). false: send to the Recycle Bin.
    pub permanent: bool,
}

pub struct JunkMatcher {
    set: GlobSet,
    owners: Vec<usize>,
    rules: Vec<JunkRule>,
}

/// Turn a real folder into a glob prefix: forward slashes, metacharacters escaped.
fn base(p: &Path) -> String {
    let mut out = String::new();
    for ch in p.to_string_lossy().trim_end_matches(['\\', '/']).chars() {
        match ch {
            '\\' => out.push('/'),
            '[' | ']' | '{' | '}' | '*' | '?' => {
                out.push('[');
                out.push(ch);
                out.push(']');
            }
            c => out.push(c),
        }
    }
    out
}

impl JunkMatcher {
    pub fn build() -> Self {
        let l = locations();
        let mut rules: Vec<(JunkRule, Vec<String>)> = Vec::new();
        let mut rule = |id, title, min_age_days, permanent, pats: Vec<String>| {
            if !pats.is_empty() {
                rules.push((JunkRule { id, title, min_age_days, permanent }, pats));
            }
        };

        let local = l.local_app_data.as_deref().map(base);
        let windir = l.windir.as_deref().map(base);
        let progdata = l.program_data.as_deref().map(base);

        let mut v = Vec::new();
        if let Some(la) = &local {
            v.push(format!("{la}/CrashDumps/**"));
        }
        if let Some(w) = &windir {
            v.push(format!("{w}/Minidump/**"));
            v.push(format!("{w}/MEMORY.DMP"));
            v.push(format!("{w}/LiveKernelReports/**/*.dmp"));
        }
        rule("junk.crash_dumps", "Crash dumps", 0, true, v);

        let mut v = Vec::new();
        if let Some(pd) = &progdata {
            v.push(format!("{pd}/Microsoft/Windows/WER/ReportArchive/**"));
            v.push(format!("{pd}/Microsoft/Windows/WER/ReportQueue/**"));
        }
        if let Some(la) = &local {
            v.push(format!("{la}/Microsoft/Windows/WER/**"));
        }
        rule("junk.error_reports", "Windows error reports", 0, true, v);

        if let Some(la) = &local {
            let chromium = [
                ("junk.browser.chrome", "Google Chrome cache", "Google/Chrome/User Data"),
                ("junk.browser.edge", "Microsoft Edge cache", "Microsoft/Edge/User Data"),
                ("junk.browser.brave", "Brave cache", "BraveSoftware/Brave-Browser/User Data"),
                ("junk.browser.vivaldi", "Vivaldi cache", "Vivaldi/User Data"),
            ];
            for (id, title, dir) in chromium {
                let root = format!("{la}/{dir}");
                rule(
                    id,
                    title,
                    0,
                    true,
                    vec![
                        format!("{root}/*/Cache/**"),
                        format!("{root}/*/Code Cache/**"),
                        format!("{root}/*/GPUCache/**"),
                        format!("{root}/*/Service Worker/CacheStorage/**"),
                        format!("{root}/*/Service Worker/ScriptCache/**"),
                        format!("{root}/ShaderCache/**"),
                        format!("{root}/GrShaderCache/**"),
                    ],
                );
            }
            rule(
                "junk.browser.firefox",
                "Firefox cache",
                0,
                true,
                vec![
                    format!("{la}/Mozilla/Firefox/Profiles/*/cache2/**"),
                    format!("{la}/Mozilla/Firefox/Profiles/*/startupCache/**"),
                    format!("{la}/Mozilla/Firefox/Profiles/*/thumbnails/**"),
                ],
            );
            rule(
                "junk.thumbnail_cache",
                "Thumbnail cache",
                0,
                true,
                vec![format!("{la}/Microsoft/Windows/Explorer/thumbcache_*.db")],
            );
            rule(
                "junk.dev_caches",
                "Package manager caches",
                0,
                true,
                vec![
                    format!("{la}/npm-cache/_cacache/**"),
                    format!("{la}/pip/cache/**"),
                    format!("{la}/Yarn/Cache/**"),
                    format!("{la}/NuGet/v3-cache/**"),
                ],
            );
        }

        if let Some(w) = &windir {
            rule(
                "junk.windows_update",
                "Windows Update download cache",
                7,
                true,
                vec![format!("{w}/SoftwareDistribution/Download/**")],
            );
        }

        if let Some(t) = l.temp.as_deref() {
            rule("junk.temp.user", "Your temporary files", 2, true, vec![format!("{}/**", base(t))]);
        }
        if let Some(w) = &windir {
            rule("junk.temp.windows", "Windows temporary files", 2, true, vec![format!("{w}/Temp/**")]);
        }
        if let Some(d) = l.downloads.as_deref() {
            let d = base(d);
            rule(
                "junk.old_installers",
                "Old installers in Downloads",
                30,
                false,
                vec![format!("{d}/*.exe"), format!("{d}/*.msi"), format!("{d}/*.msix")],
            );
        }
        rule(
            "junk.office_lock_files",
            "Leftover Office lock files",
            2,
            false,
            vec!["**/~$*.{doc,docx,docm,xls,xlsx,xlsm,ppt,pptx,pptm}".into()],
        );
        rule("junk.memory_dumps", "Old memory dump files", 7, false, vec!["**/*.dmp".into()]);

        let mut builder = GlobSetBuilder::new();
        let mut owners = Vec::new();
        let mut kept = Vec::new();
        for (r, pats) in rules {
            let idx = kept.len();
            let mut any = false;
            for pat in pats {
                match GlobBuilder::new(&pat).case_insensitive(true).literal_separator(true).build() {
                    Ok(g) => {
                        builder.add(g);
                        owners.push(idx);
                        any = true;
                    }
                    Err(e) => eprintln!("bytecheck: bad junk pattern {pat}: {e}"),
                }
            }
            if any {
                kept.push(r);
            }
        }
        let set = builder.build().unwrap_or_else(|_| GlobSet::empty());
        JunkMatcher { set, owners, rules: kept }
    }

    pub fn rules(&self) -> &[JunkRule] {
        &self.rules
    }

    pub fn rule(&self, idx: usize) -> &JunkRule {
        &self.rules[idx]
    }

    /// Index of the first rule matching this file, honouring the rule's age limit.
    pub fn match_file(&self, path: &Path, modified: Option<u64>, now: u64) -> Option<usize> {
        if !self.set.is_match(path) {
            return None;
        }
        let idx = self.set.matches(path).into_iter().map(|g| self.owners[g]).min()?;
        let rule = &self.rules[idx];
        if rule.min_age_days > 0 {
            let m = modified?;
            if now.saturating_sub(m) < rule.min_age_days * 86_400 {
                return None;
            }
        }
        Some(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_temp_and_respects_age() {
        let m = JunkMatcher::build();
        let tmp = std::env::temp_dir().join("sub").join("x.tmp");
        let now = 10 * 86_400;
        let idx = m.match_file(&tmp, Some(0), now).expect("old temp file should match");
        assert_eq!(m.rule(idx).id, "junk.temp.user");
        assert!(m.match_file(&tmp, Some(now - 3600), now).is_none(), "fresh temp files are skipped");
        assert!(m.match_file(&tmp, None, now).is_none(), "unknown age is skipped");
    }

    #[test]
    fn office_lock_and_dumps_anywhere() {
        let m = JunkMatcher::build();
        let now = 100 * 86_400;
        let lock = Path::new("D:\\Work\\Reports\\~$budget.xlsx");
        assert_eq!(m.rule(m.match_file(lock, Some(0), now).unwrap()).id, "junk.office_lock_files");
        let dmp = Path::new("D:\\Work\\app.dmp");
        assert_eq!(m.rule(m.match_file(dmp, Some(0), now).unwrap()).id, "junk.memory_dumps");
        assert!(m.match_file(Path::new("D:\\Work\\budget.xlsx"), Some(0), now).is_none());
    }
}
