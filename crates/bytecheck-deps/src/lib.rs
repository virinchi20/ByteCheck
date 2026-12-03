//! ByteCheck's code-library check: finds malicious and vulnerable third-party packages in
//! a codebase and recommends the version to update to.
//!
//! It reads lockfiles and Python environments (never running a package manager or any
//! project code), asks [OSV.dev](https://osv.dev) which of those exact versions have
//! advisories, works out the smallest version that fixes them, and confirms that version
//! with OSV.dev before recommending it. Only package names, ecosystems and versions leave
//! the computer, and only when a check is run.
//!
//! ```no_run
//! use std::sync::atomic::AtomicBool;
//! use bytecheck_deps::{scan, DepsOptions, OsvClient};
//! let db = OsvClient::new(None).unwrap();
//! let report = scan(".".as_ref(), &DepsOptions::default(), &db, &|_p| {}, &AtomicBool::new(false)).unwrap();
//! for f in &report.findings {
//!     println!("{} {} {}: {:?}", f.kind.label(), f.name, f.version, f.fix);
//! }
//! ```

pub mod advice;
pub mod lockfiles;
pub mod osv;
pub mod version;

use std::cmp::Reverse;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

pub use advice::{Advisory, DepExplanation, DepFinding, Fix, FixStep, FoundIn, Kind, Severity};
pub use lockfiles::{Package, SourceFile, SourceKind};
pub use osv::{OsvClient, OsvVuln, Query, VulnDb, VulnRef};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Ecosystem {
    #[serde(rename = "crates.io")]
    CratesIo,
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "PyPI")]
    PyPI,
    #[serde(rename = "Go")]
    Go,
    #[serde(rename = "RubyGems")]
    RubyGems,
    #[serde(rename = "Packagist")]
    Packagist,
    #[serde(rename = "NuGet")]
    NuGet,
    #[serde(rename = "Maven")]
    Maven,
}

impl Ecosystem {
    /// The name OSV.dev uses.
    pub fn osv_name(self) -> &'static str {
        match self {
            Ecosystem::CratesIo => "crates.io",
            Ecosystem::Npm => "npm",
            Ecosystem::PyPI => "PyPI",
            Ecosystem::Go => "Go",
            Ecosystem::RubyGems => "RubyGems",
            Ecosystem::Packagist => "Packagist",
            Ecosystem::NuGet => "NuGet",
            Ecosystem::Maven => "Maven",
        }
    }

    pub fn language(self) -> &'static str {
        match self {
            Ecosystem::CratesIo => "Rust",
            Ecosystem::Npm => "JavaScript",
            Ecosystem::PyPI => "Python",
            Ecosystem::Go => "Go",
            Ecosystem::RubyGems => "Ruby",
            Ecosystem::Packagist => "PHP",
            Ecosystem::NuGet => ".NET",
            Ecosystem::Maven => "Java",
        }
    }

    /// A package name as the registry compares it.
    pub fn normalize(self, name: &str) -> String {
        match self {
            // PEP 503: case-insensitive, and runs of - _ . are equivalent.
            Ecosystem::PyPI => {
                let mut out = String::with_capacity(name.len());
                let mut sep = false;
                for c in name.chars() {
                    if matches!(c, '-' | '_' | '.') {
                        sep = true;
                    } else {
                        if sep && !out.is_empty() {
                            out.push('-');
                        }
                        sep = false;
                        out.push(c.to_ascii_lowercase());
                    }
                }
                out
            }
            Ecosystem::NuGet | Ecosystem::Packagist => name.to_ascii_lowercase(),
            _ => name.to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepsOptions {
    /// Also check packages used only for development (tests, build tools).
    pub include_dev: bool,
}

impl Default for DepsOptions {
    fn default() -> Self {
        DepsOptions { include_dev: true }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Reading,
    Checking,
    Details,
    Verifying,
    Done,
}

#[derive(Clone, Debug, Serialize)]
pub struct Progress {
    pub phase: Phase,
    pub done: usize,
    pub total: usize,
    pub current: String,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepsReport {
    pub root: PathBuf,
    pub started_at: u64,
    pub finished_at: u64,
    pub elapsed_ms: u64,
    pub sources: Vec<SourceFile>,
    /// Distinct package versions checked with OSV.dev.
    pub packages_checked: usize,
    /// Development-only packages left out because `include_dev` was off.
    pub dev_skipped: usize,
    pub findings: Vec<DepFinding>,
    pub errors: Vec<String>,
    pub cancelled: bool,
    pub data_source: String,
}

impl DepsReport {
    pub fn count(&self, kind: Kind) -> usize {
        self.findings.iter().filter(|f| f.kind == kind).count()
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

struct Entry {
    pkg: Package,
    sources: Vec<usize>,
}

struct Draft {
    entry: usize,
    advisories: Vec<Advisory>,
    candidate: Option<String>,
    unfixed: Vec<String>,
    verified: bool,
    still_open: Vec<String>,
}

/// Rounds of "is the recommended version itself clean?" before giving up.
const VERIFY_ROUNDS: usize = 4;

/// Checks every lockfile and Python environment under `root` (or the single lockfile
/// `root`) against `db`.
pub fn scan(
    root: &Path,
    opts: &DepsOptions,
    db: &dyn VulnDb,
    progress: &(dyn Fn(&Progress) + Sync),
    cancel: &AtomicBool,
) -> Result<DepsReport> {
    let t0 = Instant::now();
    let started_at = now_secs();
    let report_progress = |phase: Phase, done: usize, total: usize, current: String| {
        progress(&Progress { phase, done, total, current, elapsed_ms: t0.elapsed().as_millis() as u64 });
    };
    report_progress(Phase::Reading, 0, 0, root.display().to_string());

    let found = lockfiles::discover(root, cancel, &|p| report_progress(Phase::Reading, 0, 0, p.display().to_string()));
    let mut errors = found.errors;

    // One entry per distinct package version, remembering every file it appears in.
    let mut entries: Vec<Entry> = Vec::new();
    let mut index: HashMap<(Ecosystem, String, String), usize> = HashMap::new();
    let mut dev_skipped = 0;
    for (src, p) in found.packages {
        if !opts.include_dev && p.dev == Some(true) {
            dev_skipped += 1;
            continue;
        }
        let key = (p.ecosystem, p.ecosystem.normalize(&p.name), p.version.clone());
        match index.get(&key) {
            Some(&i) => {
                let e = &mut entries[i];
                e.pkg.direct = lockfiles::any_true(e.pkg.direct, p.direct);
                e.pkg.dev = lockfiles::all_true(e.pkg.dev, p.dev);
                if !e.sources.contains(&src) {
                    e.sources.push(src);
                }
            }
            None => {
                index.insert(key, entries.len());
                entries.push(Entry { pkg: p, sources: vec![src] });
            }
        }
    }

    let mut report = DepsReport {
        root: root.to_path_buf(),
        started_at,
        finished_at: 0,
        elapsed_ms: 0,
        sources: found.sources,
        packages_checked: entries.len(),
        dev_skipped,
        findings: Vec::new(),
        errors: Vec::new(),
        cancelled: false,
        data_source: "OSV.dev".into(),
    };
    let finish = |mut r: DepsReport, errors: Vec<String>, cancelled: bool| {
        r.errors = errors;
        r.cancelled = cancelled;
        r.finished_at = now_secs();
        r.elapsed_ms = t0.elapsed().as_millis() as u64;
        r
    };
    if entries.is_empty() || cancel.load(Ordering::Relaxed) {
        return Ok(finish(report, errors, cancel.load(Ordering::Relaxed)));
    }

    // 1. Which package versions have advisories?
    report_progress(Phase::Checking, 0, entries.len(), format!("{} packages", entries.len()));
    let queries: Vec<Query> = entries.iter().map(|e| Query::new(e.pkg.ecosystem, &e.pkg.name, &e.pkg.version)).collect();
    let hits = db.query(&queries)?;

    // 2. Download each advisory once.
    let mut vulns: HashMap<String, OsvVuln> = HashMap::new();
    let wanted: Vec<VulnRef> = hits.iter().flatten().cloned().collect();
    fetch(db, &wanted, &mut vulns, &mut errors, &report_progress, cancel);
    if cancel.load(Ordering::Relaxed) {
        return Ok(finish(report, errors, true));
    }

    // 3. Work out a fix for each affected package.
    let mut drafts: Vec<Draft> = Vec::new();
    for (i, refs) in hits.iter().enumerate().filter(|(_, r)| !r.is_empty()) {
        let p = &entries[i].pkg;
        let (got, missing) = split_known(refs, &vulns);
        let advisories = advice::advisories_for(p.ecosystem, &p.name, &p.version, &got, &missing);
        if advisories.is_empty() {
            continue;
        }
        let (candidate, unfixed) = advice::first_candidate(p.ecosystem, &advisories);
        drafts.push(Draft { entry: i, advisories, candidate, unfixed, verified: false, still_open: Vec::new() });
    }

    // 4. Ask OSV.dev about each recommended version; if it's affected too, move to that
    //    advisory's fix and ask again.
    for _ in 0..VERIFY_ROUNDS {
        let todo: Vec<usize> = (0..drafts.len()).filter(|&d| drafts[d].candidate.is_some() && !drafts[d].verified).collect();
        if todo.is_empty() || cancel.load(Ordering::Relaxed) {
            break;
        }
        report_progress(Phase::Verifying, 0, todo.len(), "recommended versions".into());
        let qs: Vec<Query> = todo
            .iter()
            .map(|&d| {
                let p = &entries[drafts[d].entry].pkg;
                Query::new(p.ecosystem, &p.name, drafts[d].candidate.as_deref().unwrap_or(""))
            })
            .collect();
        let results = db.query(&qs)?;
        let wanted: Vec<VulnRef> = results.iter().flatten().cloned().collect();
        fetch(db, &wanted, &mut vulns, &mut errors, &report_progress, cancel);
        for (&d, refs) in todo.iter().zip(&results) {
            let p = &entries[drafts[d].entry].pkg;
            let draft = &mut drafts[d];
            let cand = draft.candidate.clone().unwrap_or_default();
            let (got, missing) = split_known(refs, &vulns);
            let at_candidate: Vec<Advisory> = advice::advisories_for(p.ecosystem, &p.name, &cand, &got, &missing)
                .into_iter()
                .filter(|a| a.kind != Kind::Notice)
                .collect();
            if at_candidate.is_empty() {
                draft.verified = true;
                continue;
            }
            let (next, _) = advice::first_candidate(p.ecosystem, &at_candidate);
            match next {
                Some(n) if version::compare(p.ecosystem, &n, &cand) == std::cmp::Ordering::Greater => draft.candidate = Some(n),
                _ => {
                    draft.verified = true;
                    draft.still_open = at_candidate.iter().map(|a| a.id.clone()).collect();
                }
            }
        }
    }

    // 5. Findings, most serious first.
    let mut findings: Vec<DepFinding> = drafts
        .into_iter()
        .map(|d| {
            let e = &entries[d.entry];
            let p = &e.pkg;
            let (kind, severity) = advice::rank(&d.advisories);
            let fix = match (kind, d.candidate) {
                (Kind::Notice, _) => Fix::NoAction,
                (_, Some(v)) => {
                    let mut open: Vec<String> = d.unfixed.into_iter().chain(d.still_open).collect();
                    open.sort();
                    open.dedup();
                    Fix::Upgrade {
                        breaking: version::is_breaking(p.ecosystem, &p.version, &v),
                        fixes_all: d.verified && open.is_empty(),
                        still_open: open,
                        version: v,
                    }
                }
                (Kind::Malicious, None) => Fix::Remove,
                (_, None) => Fix::NoFix,
            };
            let found_in: Vec<FoundIn> = e
                .sources
                .iter()
                .filter_map(|&s| report.sources.get(s))
                .map(|s| FoundIn { path: s.path.clone(), kind: s.kind })
                .collect();
            let steps = advice::steps_for(kind, &fix, &p.name, &p.version, p.direct, p.dev, &found_in);
            let explanation = advice::explain(p.ecosystem, &p.name, &p.version, kind, severity, p.direct, p.dev, &d.advisories, &fix);
            DepFinding {
                id: 0,
                ecosystem: p.ecosystem,
                name: p.name.clone(),
                version: p.version.clone(),
                kind,
                severity,
                direct: p.direct,
                dev: p.dev,
                found_in,
                advisories: d.advisories,
                fix,
                steps,
                explanation,
            }
        })
        .collect();
    findings.sort_by(|a, b| {
        (a.kind, Reverse(a.severity), a.name.to_ascii_lowercase(), a.ecosystem, &a.version)
            .cmp(&(b.kind, Reverse(b.severity), b.name.to_ascii_lowercase(), b.ecosystem, &b.version))
    });
    for (i, f) in findings.iter_mut().enumerate() {
        f.id = i as u64 + 1;
    }
    report.findings = findings;
    report_progress(Phase::Done, 0, 0, String::new());
    let cancelled = cancel.load(Ordering::Relaxed);
    Ok(finish(report, errors, cancelled))
}

/// Advisories already downloaded, and ids that aren't.
fn split_known<'a>(refs: &[VulnRef], vulns: &'a HashMap<String, OsvVuln>) -> (Vec<&'a OsvVuln>, Vec<String>) {
    let mut got = Vec::new();
    let mut missing = Vec::new();
    for r in refs {
        match vulns.get(&r.id) {
            Some(v) => got.push(v),
            None => missing.push(r.id.clone()),
        }
    }
    (got, missing)
}

/// Downloads advisories not already in `have`, eight at a time.
fn fetch(
    db: &dyn VulnDb,
    wanted: &[VulnRef],
    have: &mut HashMap<String, OsvVuln>,
    errors: &mut Vec<String>,
    progress: &(dyn Fn(Phase, usize, usize, String) + Sync),
    cancel: &AtomicBool,
) {
    let mut todo: Vec<&VulnRef> = Vec::new();
    for r in wanted {
        if !have.contains_key(&r.id) && !todo.iter().any(|t| t.id == r.id) {
            todo.push(r);
        }
    }
    if todo.is_empty() {
        return;
    }
    let total = todo.len();
    let done = AtomicUsize::new(0);
    let run = || -> Vec<(String, Result<OsvVuln>)> {
        todo.par_iter()
            .map(|r| {
                if cancel.load(Ordering::Relaxed) {
                    return (r.id.clone(), Err(anyhow::anyhow!("cancelled")));
                }
                let v = db.vuln(&r.id, r.modified.as_deref());
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                progress(Phase::Details, n, total, r.id.clone());
                (r.id.clone(), v)
            })
            .collect()
    };
    let results = match rayon::ThreadPoolBuilder::new().num_threads(8).build() {
        Ok(pool) => pool.install(run),
        Err(_) => run(),
    };
    for (id, r) in results {
        match r {
            Ok(v) => {
                have.insert(id, v);
            }
            Err(e) if !cancel.load(Ordering::Relaxed) && errors.len() < 100 => errors.push(format!("{id}: {e:#}")),
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::{OsvAffected, OsvEvent, OsvPackage, OsvRange};
    use std::sync::Mutex;

    /// An in-memory advisory database: each advisory affects [introduced, fixed) of one package.
    struct FakeDb {
        vulns: Vec<OsvVuln>,
        queries: Mutex<Vec<String>>,
    }

    fn adv(id: &str, eco: &str, name: &str, introduced: &str, fixed: Option<&str>) -> OsvVuln {
        let mut events = vec![OsvEvent { introduced: Some(introduced.into()), ..Default::default() }];
        if let Some(f) = fixed {
            events.push(OsvEvent { fixed: Some(f.into()), ..Default::default() });
        }
        OsvVuln {
            id: id.into(),
            summary: Some(format!("problem {id}")),
            modified: Some("2024-01-01T00:00:00Z".into()),
            database_specific: Some(serde_json::json!({"severity": "HIGH"})),
            affected: Some(vec![OsvAffected {
                package: Some(OsvPackage { name: name.into(), ecosystem: eco.into() }),
                ranges: Some(vec![OsvRange { kind: "ECOSYSTEM".into(), events: Some(events) }]),
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    impl VulnDb for FakeDb {
        fn query(&self, queries: &[Query]) -> Result<Vec<Vec<VulnRef>>> {
            Ok(queries
                .iter()
                .map(|q| {
                    self.queries.lock().unwrap().push(format!("{}@{}", q.package.name, q.version));
                    let eco = match q.package.ecosystem.as_str() {
                        "npm" => Ecosystem::Npm,
                        "PyPI" => Ecosystem::PyPI,
                        _ => Ecosystem::CratesIo,
                    };
                    self.vulns
                        .iter()
                        .filter(|v| {
                            v.affected.iter().flatten().any(|a| {
                                let p = a.package.as_ref().unwrap();
                                if eco.normalize(&p.name) != eco.normalize(&q.package.name) {
                                    return false;
                                }
                                let ev = a.ranges.as_ref().unwrap()[0].events.as_ref().unwrap();
                                let intro = ev[0].introduced.as_deref().unwrap();
                                let fixed = ev.get(1).and_then(|e| e.fixed.as_deref());
                                version::compare(eco, &q.version, intro) != std::cmp::Ordering::Less
                                    && fixed.is_none_or(|f| version::compare(eco, &q.version, f) == std::cmp::Ordering::Less)
                            })
                        })
                        .map(|v| VulnRef { id: v.id.clone(), modified: v.modified.clone() })
                        .collect()
                })
                .collect())
        }

        fn vuln(&self, id: &str, _: Option<&str>) -> Result<OsvVuln> {
            self.vulns.iter().find(|v| v.id == id).cloned().ok_or_else(|| anyhow::anyhow!("404"))
        }
    }

    #[test]
    fn end_to_end_with_reintroduced_bug_and_malware() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"*","event-stream":"*"}},
                "node_modules/lodash":{"version":"4.17.15"},
                "node_modules/event-stream":{"version":"3.3.6"},
                "node_modules/flatmap-stream":{"version":"0.1.1"},
                "node_modules/left-pad":{"version":"1.3.0","dev":true}}}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("requirements.txt"), "Django==3.2.0\n").unwrap();

        let mut mal = adv("MAL-1", "npm", "flatmap-stream", "0", None);
        mal.database_specific = None;
        let mut es = adv("GHSA-es", "npm", "event-stream", "3.3.6", Some("4.0.0"));
        es.database_specific = Some(serde_json::json!({"cwe_ids": ["CWE-506"]}));
        let db = FakeDb {
            vulns: vec![
                adv("GHSA-l1", "npm", "lodash", "0", Some("4.17.19")),
                adv("GHSA-l2", "npm", "lodash", "4.0.0", Some("4.17.21")),
                // 4.17.21 is fine; this one only affects later versions.
                adv("GHSA-l3", "npm", "lodash", "4.17.22", Some("4.17.23")),
                // Django: the first fix (3.2.5) is itself affected by another issue fixed in 3.2.9.
                adv("GHSA-d1", "PyPI", "django", "3.2", Some("3.2.5")),
                adv("GHSA-d2", "PyPI", "django", "3.2.4", Some("3.2.9")),
                es,
                mal,
            ],
            queries: Mutex::new(Vec::new()),
        };
        let r = scan(dir.path(), &DepsOptions::default(), &db, &|_| {}, &AtomicBool::new(false)).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(r.packages_checked, 5);
        let names: Vec<String> = r.findings.iter().map(|f| format!("{:?} {}", f.kind, f.name)).collect();
        assert_eq!(names, ["Malicious event-stream", "Malicious flatmap-stream", "Vulnerable Django", "Vulnerable lodash"]);

        let get = |n: &str| r.findings.iter().find(|f| f.name == n).unwrap();
        assert_eq!(get("flatmap-stream").fix, Fix::Remove);
        assert!(matches!(&get("event-stream").fix, Fix::Upgrade { version, breaking: true, .. } if version == "4.0.0"));
        assert!(matches!(&get("lodash").fix, Fix::Upgrade { version, fixes_all: true, breaking: false, .. } if version == "4.17.21"));
        // Only GHSA-d1 applies to 3.2.0; its fix 3.2.5 is hit by GHSA-d2, so the advice moves on to 3.2.9.
        assert!(matches!(&get("Django").fix, Fix::Upgrade { version, fixes_all: true, .. } if version == "3.2.9"));
        assert_eq!(get("lodash").steps[0].command.as_deref(), Some("npm install lodash@4.17.21"));
        assert!(get("Django").steps[0].command.as_deref().unwrap().contains("django==3.2.9") || get("Django").steps[0].command.as_deref().unwrap().contains("Django==3.2.9"));

        let without_dev = scan(dir.path(), &DepsOptions { include_dev: false }, &db, &|_| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!(without_dev.packages_checked, 4);
        assert_eq!(without_dev.dev_skipped, 1);
    }

    #[test]
    fn nothing_is_sent_when_there_are_no_lockfiles() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main.py"), "print('hi')\n").unwrap();
        let db = FakeDb { vulns: vec![], queries: Mutex::new(Vec::new()) };
        let r = scan(dir.path(), &DepsOptions::default(), &db, &|_| {}, &AtomicBool::new(false)).unwrap();
        assert!(r.sources.is_empty() && r.findings.is_empty());
        assert!(db.queries.lock().unwrap().is_empty());
    }

    #[test]
    fn missing_details_still_produce_a_finding() {
        struct Flaky;
        impl VulnDb for Flaky {
            fn query(&self, q: &[Query]) -> Result<Vec<Vec<VulnRef>>> {
                Ok(q.iter().map(|_| vec![VulnRef { id: "GHSA-x".into(), modified: None }]).collect())
            }
            fn vuln(&self, _: &str, _: Option<&str>) -> Result<OsvVuln> {
                anyhow::bail!("timed out")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("requirements.txt"), "requests==2.0.0\n").unwrap();
        let r = scan(dir.path(), &DepsOptions::default(), &Flaky, &|_| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].severity, Severity::Unknown);
        assert_eq!(r.findings[0].fix, Fix::NoFix);
        assert!(!r.errors.is_empty());
    }
}
