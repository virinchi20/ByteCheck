//! Turns OSV advisories into findings: how serious each one is, the version to update to,
//! the commands that do it, and a plain-language explanation.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::lockfiles::SourceKind;
use crate::osv::{OsvAffected, OsvVuln};
use crate::{version, Ecosystem};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    /// The advisory doesn't rate itself. Ranked between low and medium.
    Unknown,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Unknown => "unrated",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "unknown" | "unrated" => Severity::Unknown,
            "medium" | "moderate" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }

    fn from_score(score: f32) -> Self {
        match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            _ => Severity::Low,
        }
    }
}

/// Ordered most serious first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Published as malware, or a release taken over by an attacker.
    Malicious,
    /// A security bug.
    Vulnerable,
    /// Not a vulnerability: unmaintained, unsound or similar warnings.
    Notice,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Malicious => "Malicious",
            Kind::Vulnerable => "Vulnerable",
            Kind::Notice => "Notice",
        }
    }
}

/// One advisory about one package version. Copies of the same issue from different
/// databases (a GHSA and a PYSEC entry for the same CVE, say) are merged into one.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub details: String,
    pub kind: Kind,
    pub severity: Severity,
    /// CVSS v3 base score, when the advisory has one.
    pub cvss: Option<f32>,
    /// The first version after the one in use that fixes this issue.
    pub fixed_in: Option<String>,
    /// When no fix is listed: the last version known to be affected.
    pub last_affected: Option<String>,
    pub published: Option<String>,
    pub url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Fix {
    /// Update to `version`. `fixes_all` is false when some advisories have no fix yet, or
    /// OSV.dev still lists one for that version; `still_open` names them.
    Upgrade { version: String, breaking: bool, fixes_all: bool, still_open: Vec<String> },
    /// No fixed version has been published.
    NoFix,
    /// Every version is malicious: remove the package.
    Remove,
    /// A notice only; nothing needs to change.
    NoAction,
}

/// One thing to do, with the command that does it when there is one.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FixStep {
    pub note: String,
    #[serde(default)]
    pub command: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepExplanation {
    pub summary: String,
    pub risk: String,
    pub if_updated: String,
    pub recommendation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FoundIn {
    pub path: PathBuf,
    pub kind: SourceKind,
}

/// A package version with at least one advisory.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepFinding {
    pub id: u64,
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub kind: Kind,
    pub severity: Severity,
    pub direct: Option<bool>,
    pub dev: Option<bool>,
    pub found_in: Vec<FoundIn>,
    pub advisories: Vec<Advisory>,
    pub fix: Fix,
    pub steps: Vec<FixStep>,
    pub explanation: DepExplanation,
}

// ------------------------------------------------------------------ advisories

/// Builds the advisories for one package version from OSV entries, dropping withdrawn ones
/// and merging duplicates. `missing` are ids whose details couldn't be downloaded; they're
/// kept as placeholders so a vulnerable package is never silently dropped.
pub fn advisories_for(eco: Ecosystem, name: &str, version: &str, vulns: &[&OsvVuln], missing: &[String]) -> Vec<Advisory> {
    let mut list: Vec<Advisory> = vulns.iter().filter(|v| v.withdrawn.is_none()).map(|v| to_advisory(eco, name, version, v)).collect();
    for id in missing {
        list.push(Advisory {
            id: id.clone(),
            aliases: Vec::new(),
            summary: "Details couldn't be downloaded from OSV.dev; open the advisory to read it".into(),
            details: String::new(),
            kind: if id.starts_with("MAL-") { Kind::Malicious } else { Kind::Vulnerable },
            severity: if id.starts_with("MAL-") { Severity::Critical } else { Severity::Unknown },
            cvss: None,
            fixed_in: None,
            last_affected: None,
            published: None,
            url: advisory_url(id),
        });
    }
    merge_duplicates(list)
}

pub fn advisory_url(id: &str) -> String {
    format!("https://osv.dev/vulnerability/{id}")
}

fn to_advisory(eco: Ecosystem, name: &str, version: &str, v: &OsvVuln) -> Advisory {
    let wanted = eco.normalize(name);
    let affected: Vec<&OsvAffected> = v
        .affected
        .iter()
        .flatten()
        .filter(|a| {
            a.package.as_ref().is_some_and(|p| {
                p.ecosystem.split(':').next() == Some(eco.osv_name()) && eco.normalize(&p.name) == wanted
            })
        })
        .collect();
    let kind = classify(v, &affected);
    let (fixed_in, last_affected) = fix_after(eco, version, &affected);
    let cvss = v
        .severity
        .iter()
        .flatten()
        .filter(|s| s.kind == "CVSS_V3")
        .filter_map(|s| cvss3_base_score(&s.score))
        .fold(None, |acc: Option<f32>, s| Some(acc.map_or(s, |a| a.max(s))));
    let severity = match kind {
        Kind::Malicious => Severity::Critical,
        Kind::Notice => Severity::Info,
        Kind::Vulnerable => db_severity(v).or(cvss.map(Severity::from_score)).unwrap_or(Severity::Unknown),
    };
    let details = v.details.clone().unwrap_or_default();
    let summary = v
        .summary
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| details.lines().find(|l| !l.trim().is_empty()).unwrap_or("").to_string());
    let mut aliases: Vec<String> = v.aliases.clone().unwrap_or_default();
    aliases.sort();
    aliases.dedup();
    Advisory {
        id: v.id.clone(),
        aliases,
        summary: truncate(summary.trim(), 300),
        details: truncate(details.trim(), 4000),
        kind,
        severity,
        cvss,
        fixed_in,
        last_affected,
        published: v.published.clone(),
        url: advisory_url(&v.id),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn classify(v: &OsvVuln, affected: &[&OsvAffected]) -> Kind {
    let summary = v.summary.as_deref().unwrap_or("").to_ascii_lowercase();
    let cwes = str_list(v.database_specific.as_ref().and_then(|d| d.get("cwe_ids")));
    let malicious = v.id.starts_with("MAL-")
        || v.aliases.iter().flatten().any(|a| a.starts_with("MAL-"))
        // CWE-506: embedded malicious code. GitHub's malware advisories use it.
        || cwes.iter().any(|c| c == "CWE-506")
        // GitHub's malware advisories are titled like this. A vulnerability that merely mentions
        // malware ("lets malware bypass the upload filter") must not count: calling a package
        // malicious tells people to rotate every secret.
        || ["malicious package", "malicious code in", "embedded malicious code", "malware in "].iter().any(|p| summary.starts_with(p))
        || summary.contains(" contains malware")
        || summary.contains(" contains malicious code");
    if malicious {
        return Kind::Malicious;
    }
    // RustSec marks unmaintained and unsound crates as "informational".
    let informational = |d: Option<&Value>| d.and_then(|d| d.get("informational")).is_some_and(|x| !x.is_null());
    if informational(v.database_specific.as_ref()) || affected.iter().any(|a| informational(a.database_specific.as_ref())) {
        return Kind::Notice;
    }
    Kind::Vulnerable
}

fn db_severity(v: &OsvVuln) -> Option<Severity> {
    let s = v.database_specific.as_ref()?.get("severity")?.as_str()?;
    Severity::parse(s).filter(|s| *s != Severity::Info && *s != Severity::Unknown)
}

/// The smallest fixed version after `current`, and the highest last-affected version at or
/// after it, from the affected ranges. OSV.dev has already said `current` is affected.
fn fix_after(eco: Ecosystem, current: &str, affected: &[&OsvAffected]) -> (Option<String>, Option<String>) {
    let mut fix: Option<String> = None;
    let mut last: Option<String> = None;
    for a in affected {
        for r in a.ranges.iter().flatten().filter(|r| r.kind != "GIT") {
            for e in r.events.iter().flatten() {
                if let Some(f) = e.fixed.as_deref().filter(|f| version::compare(eco, f, current) == Ordering::Greater) {
                    if fix.as_deref().is_none_or(|b| version::compare(eco, f, b) == Ordering::Less) {
                        fix = Some(f.to_string());
                    }
                }
                if let Some(l) = e.last_affected.as_deref().filter(|l| version::compare(eco, l, current) != Ordering::Less) {
                    if last.as_deref().is_none_or(|b| version::compare(eco, l, b) == Ordering::Greater) {
                        last = Some(l.to_string());
                    }
                }
            }
        }
    }
    (fix, last)
}

/// Merges advisories that share an id or alias, keeping the most informative as the
/// representative.
fn merge_duplicates(list: Vec<Advisory>) -> Vec<Advisory> {
    let mut groups: Vec<Advisory> = Vec::new();
    'next: for a in list {
        for g in groups.iter_mut() {
            let same = g.id == a.id
                || g.aliases.contains(&a.id)
                || a.aliases.contains(&g.id)
                || g.aliases.iter().any(|x| a.aliases.contains(x));
            if same {
                let rank = |x: &Advisory| (x.kind == Kind::Malicious, x.severity != Severity::Unknown, x.id.starts_with("GHSA-"), x.fixed_in.is_some());
                let (mut keep, other) = if rank(&a) > rank(g) { (a, g.clone()) } else { (g.clone(), a) };
                let mut aliases: BTreeSet<String> = keep.aliases.iter().chain(other.aliases.iter()).cloned().collect();
                aliases.insert(other.id.clone());
                aliases.remove(&keep.id);
                keep.aliases = aliases.into_iter().collect();
                keep.kind = keep.kind.min(other.kind);
                keep.severity = keep.severity.max(other.severity);
                keep.cvss = match (keep.cvss, other.cvss) {
                    (Some(x), Some(y)) => Some(x.max(y)),
                    (x, y) => x.or(y),
                };
                if keep.summary.is_empty() {
                    keep.summary = other.summary.clone();
                }
                if keep.details.is_empty() {
                    keep.details = other.details.clone();
                }
                keep.fixed_in = keep.fixed_in.or(other.fixed_in);
                keep.last_affected = keep.last_affected.or(other.last_affected);
                *g = keep;
                continue 'next;
            }
        }
        groups.push(a);
    }
    groups.sort_by(|x, y| x.kind.cmp(&y.kind).then(y.severity.cmp(&x.severity)).then(x.id.cmp(&y.id)));
    groups
}

/// The package's overall kind and severity from its advisories.
pub fn rank(advisories: &[Advisory]) -> (Kind, Severity) {
    let kind = advisories.iter().map(|a| a.kind).min().unwrap_or(Kind::Notice);
    let severity = advisories.iter().filter(|a| a.kind == kind).map(|a| a.severity).max().unwrap_or(Severity::Info);
    (kind, severity)
}

/// First guess at the version to update to: the latest of the per-advisory fixes. Returns it
/// with the ids that have no fix at all.
pub fn first_candidate(eco: Ecosystem, advisories: &[Advisory]) -> (Option<String>, Vec<String>) {
    let relevant = advisories.iter().filter(|a| a.kind != Kind::Notice);
    let mut candidate: Option<String> = None;
    let mut unfixed = Vec::new();
    for a in relevant {
        match &a.fixed_in {
            Some(f) => {
                candidate = Some(match candidate {
                    Some(c) => version::later(eco, &c, f).to_string(),
                    None => f.clone(),
                })
            }
            None => unfixed.push(a.id.clone()),
        }
    }
    (candidate, unfixed)
}

// ------------------------------------------------------------------ CVSS

/// CVSS v3.x base score from a vector such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
pub fn cvss3_base_score(vector: &str) -> Option<f32> {
    if !vector.starts_with("CVSS:3.") {
        return None;
    }
    let metric = |name: &str| vector.split('/').skip(1).find_map(|p| p.strip_prefix(name)?.strip_prefix(':'));
    let changed = metric("S")? == "C";
    let av = match metric("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match metric("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (metric("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match metric("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |m: &str| -> Option<f64> {
        Some(match metric(m)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02f64).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if changed { (1.08 * (impact + exploitability)).min(10.0) } else { (impact + exploitability).min(10.0) };
    Some(round_up(raw) as f32)
}

/// CVSS v3.1's "round up to one decimal", done in integers to avoid float error.
fn round_up(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 {
        i as f64 / 100_000.0
    } else {
        ((i / 10_000) as f64 + 1.0) / 10.0
    }
}

// ------------------------------------------------------------------ fix steps

/// Package names and versions come from files in the scanned folder, and fixed versions
/// from OSV.dev. Only plain tokens are put into copyable commands, so a crafted name can't
/// smuggle in shell syntax.
pub fn safe_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 214 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-@/+~:".contains(c)) && !s.starts_with('-')
}

fn step(note: impl Into<String>, command: Option<String>) -> FixStep {
    FixStep { note: note.into(), command }
}

/// The command that shows which dependency pulls `name` in.
fn why_command(kind: SourceKind, name: &str, version: &str) -> Option<String> {
    Some(match kind {
        SourceKind::CargoLock => format!("cargo tree --target all -i {name}@{version}"),
        SourceKind::NpmLock => format!("npm ls {name}"),
        SourceKind::YarnLock => format!("yarn why {name}"),
        SourceKind::PnpmLock => format!("pnpm why {name}"),
        SourceKind::PoetryLock => "poetry show --tree".to_string(),
        SourceKind::UvLock => format!("uv tree --invert --package {name}"),
        SourceKind::PipfileLock => "pipenv graph --reverse".to_string(),
        SourceKind::Requirements | SourceKind::PythonEnv | SourceKind::CondaEnv => format!("python -m pip show {name}"),
        SourceKind::GoMod => format!("go mod why -m {name}"),
        SourceKind::GemfileLock => format!("gem dependency {name} --reverse-dependencies"),
        SourceKind::ComposerLock => format!("composer why {name}"),
        SourceKind::NugetLock => "dotnet list package --include-transitive".to_string(),
        SourceKind::GradleLock => format!("./gradlew dependencyInsight --dependency {}", name.rsplit(':').next().unwrap_or(name)),
    })
}

#[allow(clippy::too_many_arguments)]
fn upgrade_steps(kind: SourceKind, name: &str, cur: &str, to: &str, breaking: bool, direct: Option<bool>, dev: Option<bool>, file: &str) -> Vec<FixStep> {
    let transitive = direct == Some(false);
    match kind {
        SourceKind::CargoLock => {
            if !breaking {
                vec![step("Update the lockfile:", Some(format!("cargo update -p {name}@{cur} --precise {to}")))]
            } else if transitive {
                vec![step(
                    format!("Version {to} is outside the range Cargo treats as compatible, so it arrives when the crate that uses {name} updates. Update that crate, or replace it."),
                    None,
                )]
            } else {
                vec![step(
                    format!("Version {to} may need code changes. Change {name}'s version in Cargo.toml to \"{to}\", check its changelog, then run:"),
                    Some(format!("cargo update -p {name}")),
                )]
            }
        }
        SourceKind::NpmLock => {
            if transitive {
                vec![
                    step("Try updating it within the allowed versions:", Some(format!("npm update {name}"))),
                    step(
                        format!("If it stays on {cur}, add this to package.json, then run npm install:"),
                        Some(format!("\"overrides\": {{ \"{name}\": \"{to}\" }}")),
                    ),
                ]
            } else {
                let flag = if dev == Some(true) { " --save-dev" } else { "" };
                vec![step("Update it:", Some(format!("npm install {name}@{to}{flag}")))]
            }
        }
        SourceKind::YarnLock => {
            if transitive || direct.is_none() {
                vec![
                    step(
                        format!("If your package.json lists {name}, update it:"),
                        Some(format!("yarn add {name}@{to}")),
                    ),
                    step(
                        "Otherwise, add this to package.json, then run yarn install:",
                        Some(format!("\"resolutions\": {{ \"{name}\": \"{to}\" }}")),
                    ),
                ]
            } else {
                vec![step("Update it:", Some(format!("yarn add {name}@{to}")))]
            }
        }
        SourceKind::PnpmLock => vec![
            step(format!("If your package.json lists {name}, update it:"), Some(format!("pnpm add {name}@{to}"))),
            step(
                "Otherwise, add this to package.json, then run pnpm install:",
                Some(format!("\"pnpm\": {{ \"overrides\": {{ \"{name}\": \"{to}\" }} }}")),
            ),
        ],
        SourceKind::PoetryLock => vec![
            step("Update it within your version limits:", Some(format!("poetry update {name}"))),
            step(format!("If it stays on {cur}, raise the limit:"), Some(format!("poetry add \"{name}>={to}\""))),
        ],
        SourceKind::UvLock => vec![
            step("Update it within your version limits:", Some(format!("uv lock --upgrade-package {name}"))),
            step(format!("If it stays on {cur}, raise the limit:"), Some(format!("uv add \"{name}>={to}\""))),
        ],
        SourceKind::PipfileLock => vec![
            step("Update it within your version limits:", Some(format!("pipenv update {name}"))),
            step(format!("If it stays on {cur}, raise the limit:"), Some(format!("pipenv install \"{name}>={to}\""))),
        ],
        SourceKind::Requirements => vec![step(
            format!("In {file}, change the line to {name}=={to}, then install it:"),
            Some(format!("python -m pip install \"{name}=={to}\"")),
        )],
        SourceKind::PythonEnv | SourceKind::CondaEnv => {
            let mut v = vec![step(
                "With that environment activated:",
                Some(format!("python -m pip install --upgrade \"{name}>={to}\"")),
            )];
            if kind == SourceKind::CondaEnv {
                v.push(step(format!("If conda installed it, use conda instead: conda update {name}"), None));
            }
            v
        }
        SourceKind::GoMod => vec![
            step("Update the module:", Some(format!("go get {name}@v{to}"))),
            step("Then tidy go.mod and go.sum:", Some("go mod tidy".to_string())),
        ],
        SourceKind::GemfileLock => {
            let note = if breaking {
                format!("Version {to} may need code changes: raise {name}'s version in the Gemfile first, then run:")
            } else {
                "Update it:".to_string()
            };
            vec![step(note, Some(format!("bundle update {name} --conservative")))]
        }
        SourceKind::ComposerLock => vec![
            step("Update it within your version limits:", Some(format!("composer update {name} --with-dependencies"))),
            step(format!("If it stays on {cur}, raise the limit:"), Some(format!("composer require \"{name}:^{to}\""))),
        ],
        SourceKind::NugetLock => vec![step("Update it (this also pins it if it was indirect):", Some(format!("dotnet add package {name} --version {to}")))],
        SourceKind::GradleLock => vec![step(
            format!("Raise {name} to {to} in your Gradle build (a dependency constraint works for indirect ones), then refresh the lockfile:"),
            Some("./gradlew dependencies --write-locks".to_string()),
        )],
    }
}

fn remove_command(kind: SourceKind, name: &str) -> Option<String> {
    Some(match kind {
        SourceKind::CargoLock => format!("cargo remove {name}"),
        SourceKind::NpmLock => format!("npm uninstall {name}"),
        SourceKind::YarnLock => format!("yarn remove {name}"),
        SourceKind::PnpmLock => format!("pnpm remove {name}"),
        SourceKind::PoetryLock => format!("poetry remove {name}"),
        SourceKind::UvLock => format!("uv remove {name}"),
        SourceKind::PipfileLock => format!("pipenv uninstall {name}"),
        SourceKind::Requirements | SourceKind::PythonEnv | SourceKind::CondaEnv => format!("python -m pip uninstall {name}"),
        SourceKind::GemfileLock => format!("bundle remove {name}"),
        SourceKind::ComposerLock => format!("composer remove {name}"),
        SourceKind::NugetLock => format!("dotnet remove package {name}"),
        SourceKind::GoMod | SourceKind::GradleLock => return None,
    })
}

/// Concrete steps for one finding, for each kind of file it was found in.
pub fn steps_for(
    kind: Kind,
    fix: &Fix,
    name: &str,
    version: &str,
    direct: Option<bool>,
    dev: Option<bool>,
    found_in: &[FoundIn],
) -> Vec<FixStep> {
    let target = match fix {
        Fix::Upgrade { version, .. } => Some(version.as_str()),
        _ => None,
    };
    if !safe_token(name) || !safe_token(version) || target.is_some_and(|t| !safe_token(t)) {
        return vec![step("The package's name or version contains unusual characters, so no command is suggested. Check it by hand.", None)];
    }
    let mut kinds: Vec<(SourceKind, String)> = Vec::new();
    for f in found_in {
        if !kinds.iter().any(|(k, _)| *k == f.kind) {
            let file = f.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            kinds.push((f.kind, file));
        }
    }
    let multiple = kinds.len() > 1;
    let mut out = Vec::new();
    for (sk, file) in kinds.iter().take(3) {
        let mut steps = match fix {
            Fix::Upgrade { version: to, breaking, .. } => upgrade_steps(*sk, name, version, to, *breaking, direct, dev, file),
            Fix::Remove if direct == Some(true) => match remove_command(*sk, name) {
                Some(cmd) => vec![step("Remove it:", Some(cmd))],
                None => vec![step(format!("Remove {name} from the project."), None)],
            },
            _ => Vec::new(),
        };
        if direct != Some(true) || matches!(fix, Fix::NoFix | Fix::NoAction) {
            if let Some(cmd) = why_command(*sk, name, version) {
                let note = match fix {
                    Fix::Remove => "Find the package that pulls it in, then remove or replace that package:",
                    _ if direct == Some(false) => "To see which dependency pulls it in:",
                    _ => "To see what depends on it:",
                };
                steps.push(step(note, Some(cmd)));
            }
        }
        if multiple {
            for s in &mut steps {
                s.note = format!("[{}] {}", sk.label(), s.note);
            }
        }
        out.extend(steps);
    }
    if kind == Kind::Malicious {
        let mut places: Vec<&str> = Vec::new();
        for (sk, _) in &kinds {
            let place = installed_copies(*sk);
            if !places.contains(&place) {
                places.push(place);
            }
        }
        out.push(step(
            format!(
                "Then clean up: delete installed copies ({}) and reinstall from the fixed lockfile, and change passwords, API keys and tokens that were on this computer.",
                places.join(", ")
            ),
            None,
        ));
    }
    out
}

/// Where a package manager keeps the installed copies that must be deleted after a malicious package.
fn installed_copies(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::NpmLock | SourceKind::YarnLock | SourceKind::PnpmLock => "node_modules",
        SourceKind::PoetryLock
        | SourceKind::UvLock
        | SourceKind::PipfileLock
        | SourceKind::Requirements
        | SourceKind::PythonEnv
        | SourceKind::CondaEnv => "the virtual environment",
        SourceKind::CargoLock => "the target folder",
        SourceKind::GoMod => "the Go module cache",
        SourceKind::GemfileLock => "installed gems",
        SourceKind::ComposerLock => "the vendor folder",
        SourceKind::NugetLock => "the bin and obj folders",
        SourceKind::GradleLock => "the build folders and Gradle cache",
    }
}

// ------------------------------------------------------------------ explanations

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[allow(clippy::too_many_arguments)]
pub fn explain(eco: Ecosystem, name: &str, version: &str, kind: Kind, severity: Severity, direct: Option<bool>, dev: Option<bool>, advisories: &[Advisory], fix: &Fix) -> DepExplanation {
    let top = advisories.iter().find(|a| a.kind == kind).or(advisories.first());
    let top_summary = top.map(|a| a.summary.clone()).unwrap_or_default();
    let usage = match (direct, dev) {
        (_, Some(true)) => "It's only used while developing (tests or build tools), so it doesn't ship with your app, but it does run on your computer.",
        (Some(true), _) => "Your project lists it directly.",
        (Some(false), _) => "Your project doesn't list it directly: another package pulls it in.",
        _ => "",
    };
    match kind {
        Kind::Malicious => {
            let (if_updated, recommendation) = match fix {
                Fix::Upgrade { version: to, .. } => (
                    format!("Version {to} doesn't contain the malicious code. Updating removes it, but doesn't undo anything it already did."),
                    format!("Update to {to} now (or remove it), then clean up: delete installed copies, reinstall, and change passwords, API keys and tokens that were on this computer. Run a ByteCheck Full scan too."),
                ),
                _ => (
                    "Every version is malicious, so there's nothing to update to. This is often a fake package whose name is a typo of a popular one.".to_string(),
                    "Remove it now. If you meant a different package, install the real one. Then delete installed copies, reinstall, and change passwords, API keys and tokens that were on this computer. Run a ByteCheck Full scan too.".to_string(),
                ),
            };
            DepExplanation {
                summary: format!("{name} {version} on {} contains malicious code: it was published as malware, or an attacker took over a release. {top_summary}", eco.osv_name()),
                risk: format!(
                    "Malicious packages usually act as soon as they're installed or built: they steal passwords, tokens, SSH keys and crypto wallets, or install a backdoor. If this version was ever installed on this computer, assume its code already ran. {usage}"
                ),
                if_updated,
                recommendation,
            }
        }
        Kind::Vulnerable => {
            let vulns: Vec<&Advisory> = advisories.iter().filter(|a| a.kind == Kind::Vulnerable).collect();
            let summary = format!(
                "{name} {version} has {}. The most serious is rated {}: {top_summary}",
                plural(vulns.len(), "known vulnerability", "known vulnerabilities"),
                severity.label()
            );
            let risk = format!(
                "Whether you're actually exposed depends on whether your code uses the affected feature; each advisory says which. {usage}"
            );
            let (if_updated, recommendation) = match fix {
                Fix::Upgrade { version: to, breaking, fixes_all, still_open } => {
                    let scope = if *fixes_all && vulns.len() == 1 {
                        format!("Version {to} fixes it.")
                    } else if *fixes_all {
                        format!("Version {to} fixes all of them.")
                    } else {
                        format!("Version {to} fixes what can be fixed today; {} no fix yet.", plural(still_open.len(), "advisory has", "advisories have"))
                    };
                    let compat = if *breaking {
                        " It can include breaking changes (a new major version, or a new 0.x version), so check the package's release notes: your code may need changes."
                    } else {
                        " It's a compatible update in the same major version, so it shouldn't need code changes."
                    };
                    (format!("{scope}{compat}"), format!("Update to {to}."))
                }
                _ => (
                    "No fixed version has been published yet.".to_string(),
                    "Check whether your code uses the affected feature and whether the advisory suggests a workaround. Consider a replacement package, and check again later.".to_string(),
                ),
            };
            DepExplanation { summary, risk, if_updated, recommendation }
        }
        Kind::Notice => DepExplanation {
            summary: format!("{name} {version}: {top_summary}"),
            risk: "This isn't a known vulnerability. It's a warning, usually that nobody maintains the package any more, so future security problems may never be fixed.".to_string(),
            if_updated: "Updating usually doesn't help; the notice covers every version.".to_string(),
            recommendation: "No urgent action. Plan to replace it with a maintained alternative when convenient.".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::{OsvEvent, OsvPackage, OsvRange, OsvSeverity};

    pub fn vuln(id: &str, eco: &str, name: &str, events: &[(&str, &str)]) -> OsvVuln {
        OsvVuln {
            id: id.into(),
            summary: Some(format!("issue {id}")),
            affected: Some(vec![OsvAffected {
                package: Some(OsvPackage { name: name.into(), ecosystem: eco.into() }),
                ranges: Some(vec![OsvRange {
                    kind: "SEMVER".into(),
                    events: Some(
                        events
                            .iter()
                            .map(|(k, v)| match *k {
                                "introduced" => OsvEvent { introduced: Some(v.to_string()), ..Default::default() },
                                "fixed" => OsvEvent { fixed: Some(v.to_string()), ..Default::default() },
                                _ => OsvEvent { last_affected: Some(v.to_string()), ..Default::default() },
                            })
                            .collect(),
                    ),
                }]),
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    #[test]
    fn cvss_scores_match_the_spec() {
        assert_eq!(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"), Some(5.3));
        assert_eq!(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"), Some(5.4));
        assert_eq!(cvss3_base_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss3_base_score("CVSS:4.0/AV:N"), None);
    }

    #[test]
    fn picks_the_smallest_fix_after_the_current_version() {
        let mut v = vuln("GHSA-1", "npm", "lodash", &[("introduced", "0"), ("fixed", "3.10.2"), ("introduced", "4.0.0"), ("fixed", "4.17.21")]);
        v.severity = Some(vec![OsvSeverity { kind: "CVSS_V3".into(), score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into() }]);
        let a = advisories_for(Ecosystem::Npm, "lodash", "4.17.15", &[&v], &[]);
        assert_eq!(a[0].fixed_in.as_deref(), Some("4.17.21"));
        assert_eq!(a[0].severity, Severity::Critical);
        let a = advisories_for(Ecosystem::Npm, "lodash", "3.0.0", &[&v], &[]);
        assert_eq!(a[0].fixed_in.as_deref(), Some("3.10.2"));
    }

    #[test]
    fn classifies_malware_notices_and_merges_aliases() {
        let mut mal = vuln("GHSA-mal", "npm", "event-stream", &[("introduced", "3.3.6"), ("fixed", "4.0.0")]);
        mal.database_specific = Some(serde_json::json!({"cwe_ids": ["CWE-506"], "severity": "CRITICAL"}));
        let mut notice = vuln("RUSTSEC-2024-0436", "crates.io", "paste", &[("introduced", "0")]);
        notice.affected.as_mut().unwrap()[0].database_specific = Some(serde_json::json!({"informational": "unmaintained"}));
        let mut ghsa = vuln("GHSA-aaaa", "PyPI", "Django", &[("introduced", "3.2"), ("fixed", "3.2.5")]);
        ghsa.aliases = Some(vec!["CVE-2021-1".into()]);
        ghsa.database_specific = Some(serde_json::json!({"severity": "HIGH"}));
        let mut pysec = vuln("PYSEC-2021-9", "PyPI", "django", &[("introduced", "3.2"), ("fixed", "3.2.5")]);
        pysec.aliases = Some(vec!["CVE-2021-1".into()]);
        let mut withdrawn = vuln("GHSA-gone", "PyPI", "django", &[("introduced", "0")]);
        withdrawn.withdrawn = Some("2024-01-01T00:00:00Z".into());

        assert_eq!(advisories_for(Ecosystem::Npm, "event-stream", "3.3.6", &[&mal], &[])[0].kind, Kind::Malicious);
        let mut titled = vuln("GHSA-mal2", "npm", "typo-pkg", &[("introduced", "0")]);
        titled.summary = Some("Malware in typo-pkg".into());
        assert_eq!(advisories_for(Ecosystem::Npm, "typo-pkg", "1.0.0", &[&titled], &[])[0].kind, Kind::Malicious);
        let mut mentions = vuln("GHSA-upl", "npm", "uploader", &[("introduced", "0"), ("fixed", "2.0.0")]);
        mentions.summary = Some("Upload filter lets malware bypass the extension check".into());
        assert_eq!(advisories_for(Ecosystem::Npm, "uploader", "1.0.0", &[&mentions], &[])[0].kind, Kind::Vulnerable);
        assert_eq!(advisories_for(Ecosystem::CratesIo, "paste", "1.0.15", &[&notice], &[])[0].kind, Kind::Notice);
        let merged = advisories_for(Ecosystem::PyPI, "Django", "3.2.0", &[&pysec, &ghsa, &withdrawn], &[]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "GHSA-aaaa");
        assert_eq!(merged[0].severity, Severity::High);
        assert_eq!(merged[0].aliases, ["CVE-2021-1", "PYSEC-2021-9"]);
    }

    #[test]
    fn candidate_is_the_latest_fix_and_unfixed_ids_are_reported() {
        let a = vuln("A", "npm", "x", &[("introduced", "0"), ("fixed", "1.2.0")]);
        let b = vuln("B", "npm", "x", &[("introduced", "0"), ("fixed", "1.10.0")]);
        let c = vuln("C", "npm", "x", &[("introduced", "0")]);
        let advs = advisories_for(Ecosystem::Npm, "x", "1.0.0", &[&a, &b, &c], &[]);
        let (cand, unfixed) = first_candidate(Ecosystem::Npm, &advs);
        assert_eq!(cand.as_deref(), Some("1.10.0"));
        assert_eq!(unfixed, ["C"]);
    }

    #[test]
    fn unsafe_names_get_no_commands() {
        let found = [FoundIn { path: "package-lock.json".into(), kind: SourceKind::NpmLock }];
        let fix = Fix::Upgrade { version: "2.0.0".into(), breaking: false, fixes_all: true, still_open: vec![] };
        let s = steps_for(Kind::Vulnerable, &fix, "evil;rm -rf ~", "1.0.0", Some(true), None, &found);
        assert!(s.iter().all(|s| s.command.is_none()));
        let bad_version = Fix::Upgrade { version: "2.0.0 && calc".into(), breaking: false, fixes_all: true, still_open: vec![] };
        assert!(steps_for(Kind::Vulnerable, &bad_version, "ok", "1.0.0", Some(true), None, &found).iter().all(|s| s.command.is_none()));
        let s = steps_for(Kind::Vulnerable, &fix, "@scope/pkg", "1.0.0", Some(true), Some(true), &found);
        assert_eq!(s[0].command.as_deref(), Some("npm install @scope/pkg@2.0.0 --save-dev"));
    }

    #[test]
    fn malicious_findings_end_with_cleanup_advice() {
        let found = [FoundIn { path: "Cargo.lock".into(), kind: SourceKind::CargoLock }];
        let s = steps_for(Kind::Malicious, &Fix::Remove, "typosquat", "0.1.0", Some(false), None, &found);
        assert_eq!(s[0].command.as_deref(), Some("cargo tree --target all -i typosquat@0.1.0"));
        assert!(s.last().unwrap().note.contains("change passwords"));
    }
}
