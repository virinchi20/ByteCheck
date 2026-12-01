//! The data model shared by the scanner, the CLI and the desktop app.
//!
//! Every finding carries its own evidence (why *this* file was flagged) and an
//! explanation from the knowledge base (what this *kind* of finding means), so a
//! person can make an informed decision before acting on it.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::knowledge::Explanation;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Matched a known-malware hash or a high-confidence YARA rule.
    Threat,
    /// Heuristics add up to "this looks wrong" — needs a human decision.
    Suspicious,
    /// Programs and scripts that start automatically with Windows.
    Startup,
    /// Installed software (flagged or not), with uninstall support.
    Program,
    /// Regenerable clutter: temp files, caches, crash dumps.
    Junk,
    /// Identical copies of the same file.
    Duplicate,
    /// Very large files, listed so people can reclaim space deliberately.
    LargeFile,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Threat => "Threats",
            Category::Suspicious => "Suspicious",
            Category::Startup => "Startup items",
            Category::Program => "Programs",
            Category::Junk => "Junk files",
            Category::Duplicate => "Duplicates",
            Category::LargeFile => "Large files",
        }
    }

    pub const ALL: [Category; 7] = [
        Category::Threat,
        Category::Suspicious,
        Category::Startup,
        Category::Program,
        Category::Junk,
        Category::Duplicate,
        Category::LargeFile,
    ];
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }

    /// Map a heuristic score (sum of weighted signals) to a severity.
    pub fn from_score(score: i32) -> Severity {
        match score {
            s if s >= 80 => Severity::High,
            s if s >= 60 => Severity::Medium,
            s if s >= 40 => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Move into ByteCheck's quarantine (reversible).
    Quarantine,
    /// Move to the Windows Recycle Bin (reversible).
    Recycle,
    /// Delete permanently (not reversible).
    Delete,
    /// Permanently delete every file in a grouped junk finding.
    Clean,
    /// Launch the program's own uninstaller.
    Uninstall,
    /// Remove an autostart entry (backed up to quarantine first).
    RemoveStartupEntry,
    /// Ask Microsoft Defender for a second opinion on the file.
    VerifyDefender,
    /// Open File Explorer with the file selected.
    OpenLocation,
    /// Never flag this item again.
    Ignore,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Quarantined,
    Recycled,
    Deleted,
    Cleaned,
    PartiallyCleaned,
    UninstallStarted,
    Removed,
    Ignored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileItem {
    pub path: PathBuf,
    pub size: u64,
    /// Last-modified time, seconds since the Unix epoch.
    pub modified: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Valid Authenticode signature chaining to a trusted root.
    Signed,
    /// No embedded signature. (Catalog-signed Windows files also report this.)
    Unsigned,
    /// A signature is present but broken: the file was modified after signing,
    /// or the certificate is revoked or explicitly distrusted.
    Invalid,
    /// Signed, but by a certificate Windows does not trust.
    Untrusted,
    /// Could not be checked (access denied, not a PE file, non-Windows host).
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileInfo {
    pub signature: Option<SignatureStatus>,
    pub company: Option<String>,
    pub product: Option<String>,
    pub description: Option<String>,
    pub original_filename: Option<String>,
    /// Where the file was downloaded from (Mark-of-the-Web `HostUrl`), if recorded.
    pub origin_url: Option<String>,
    pub referrer_url: Option<String>,
    /// Mark-of-the-Web zone: 3 = Internet, 4 = Restricted.
    pub zone: Option<u32>,
    pub modified: Option<u64>,
    pub created: Option<u64>,
    pub entropy: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramInfo {
    pub display_name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<PathBuf>,
    /// YYYYMMDD as recorded by the installer.
    pub install_date: Option<String>,
    pub estimated_size_kb: Option<u64>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    /// "machine", "machine (32-bit)" or "user".
    pub scope: String,
    pub registry_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StartupSource {
    /// A value under a Run / RunOnce key.
    RegistryValue { hive: String, key: String, value: String },
    /// A file in a Startup folder.
    StartupFolder { file: PathBuf },
    /// A Windows service.
    Service { name: String },
    /// Winlogon Shell / Userinit override.
    Winlogon { value: String },
    /// Image File Execution Options "Debugger" hijack.
    Ifeo { image: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupInfo {
    pub source: StartupSource,
    /// Human-readable location, e.g. `HKCU\...\Run`.
    pub location: String,
    pub name: String,
    pub command: String,
    pub target: Option<PathBuf>,
    pub target_exists: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: u64,
    pub category: Category,
    pub severity: Severity,
    /// Stable identifier of the rule that produced this, e.g. `heur.double_extension`.
    pub rule_id: String,
    pub title: String,
    /// Primary path (the file, the program folder, or the startup target).
    pub path: Option<PathBuf>,
    /// Member files for grouped findings (junk groups, duplicate sets).
    pub items: Vec<FileItem>,
    pub size_bytes: u64,
    pub file_count: u64,
    pub hidden: bool,
    /// Concrete reasons this item was flagged, most important first.
    pub evidence: Vec<String>,
    pub score: i32,
    pub sha256: Option<String>,
    pub file_info: Option<FileInfo>,
    pub program: Option<ProgramInfo>,
    pub startup: Option<StartupInfo>,
    pub actions: Vec<ActionKind>,
    pub recommended: Option<ActionKind>,
    pub explanation: Option<Explanation>,
    pub status: FindingStatus,
}

impl Finding {
    pub fn new(category: Category, severity: Severity, rule_id: impl Into<String>, title: impl Into<String>) -> Self {
        Finding {
            id: 0,
            category,
            severity,
            rule_id: rule_id.into(),
            title: title.into(),
            path: None,
            items: Vec::new(),
            size_bytes: 0,
            file_count: 0,
            hidden: false,
            evidence: Vec::new(),
            score: 0,
            sha256: None,
            file_info: None,
            program: None,
            startup: None,
            actions: Vec::new(),
            recommended: None,
            explanation: None,
            status: FindingStatus::Open,
        }
    }

    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self.file_count = 1;
        self
    }

    pub fn evidence(mut self, e: impl Into<String>) -> Self {
        self.evidence.push(e.into());
        self
    }

    /// Fill `actions` and `recommended` from the category and what the finding points at.
    pub fn assign_default_actions(&mut self) {
        use ActionKind::*;
        let mut a: Vec<ActionKind> = Vec::new();
        let rec;
        match self.category {
            Category::Threat => {
                // No Ignore: known malware can't be silenced (see allowlist.rs).
                a.extend([Quarantine, VerifyDefender, OpenLocation, Delete]);
                rec = Some(Quarantine);
            }
            Category::Suspicious => {
                a.extend([Quarantine, VerifyDefender, OpenLocation, Delete, Ignore]);
                rec = if self.severity >= Severity::Medium {
                    Some(Quarantine)
                } else {
                    Some(VerifyDefender)
                };
            }
            Category::Startup => {
                a.push(RemoveStartupEntry);
                if self.path.is_some() {
                    a.extend([VerifyDefender, OpenLocation, Quarantine]);
                }
                a.push(Ignore);
                rec = if self.severity >= Severity::Medium { Some(RemoveStartupEntry) } else { None };
            }
            Category::Program => {
                if self.program.as_ref().and_then(|p| p.uninstall_string.as_ref()).is_some() {
                    a.push(Uninstall);
                }
                if self.path.is_some() {
                    a.push(OpenLocation);
                }
                a.push(Ignore);
                rec = if self.severity >= Severity::Medium { Some(Uninstall) } else { None };
            }
            Category::Junk => {
                a.extend([Clean, Ignore]);
                rec = Some(Clean);
            }
            Category::Duplicate => {
                a.extend([Recycle, Ignore]);
                rec = None;
            }
            Category::LargeFile => {
                a.extend([OpenLocation, Recycle, Delete, Ignore]);
                rec = None;
            }
        }
        // Don't offer removal of files ByteCheck will refuse to touch (e.g. inside
        // the Windows folder); point people at a second opinion instead.
        let protected = self
            .path
            .as_ref()
            .map(|p| crate::locations::locations().protection_reason(p).is_some())
            .unwrap_or(false);
        let mut rec = rec;
        if protected && self.items.is_empty() {
            a.retain(|x| !matches!(x, Quarantine | Delete | Recycle));
            if matches!(rec, Some(Quarantine | Delete | Recycle)) {
                rec = a.contains(&VerifyDefender).then_some(VerifyDefender);
            }
            self.evidence
                .push("This file is in a protected Windows location, so ByteCheck will not remove it. Use Microsoft Defender's offline scan if it is a threat".into());
        }
        self.actions = a;
        self.recommended = rec;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub files_seen: u64,
    pub dirs_seen: u64,
    pub bytes_seen: u64,
    pub content_scanned: u64,
    pub hidden_files: u64,
    pub cloud_placeholders_skipped: u64,
    pub access_errors: u64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineInfo {
    pub yara_enabled: bool,
    pub yara_rules: usize,
    pub known_hashes: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
    pub roots: Vec<PathBuf>,
    pub started_at: u64,
    pub finished_at: u64,
    pub elevated: bool,
    pub cancelled: bool,
    /// A sample of directories that could not be read (permissions, in use).
    pub skipped: Vec<String>,
    pub engine: EngineInfo,
}

impl ScanReport {
    pub fn count(&self, cat: Category) -> usize {
        self.findings.iter().filter(|f| f.category == cat).count()
    }

    pub fn get(&self, id: u64) -> Option<&Finding> {
        self.findings.iter().find(|f| f.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Finding> {
        self.findings.iter_mut().find(|f| f.id == id)
    }
}
