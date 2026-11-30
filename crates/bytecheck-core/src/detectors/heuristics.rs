//! Explainable heuristic scoring for executables and scripts.
//!
//! Each independent warning sign adds (or, for a valid signature, subtracts) points.
//! A finding is raised at 40 points, and every contributing sign becomes a line of
//! evidence, so the person reviewing it sees exactly why.

use std::path::Path;

use crate::finding::{Category, Finding, SignatureStatus, Severity};
use crate::locations::{locations, LocationClass};
use crate::platform;
use crate::util::{self, Magic, DOCUMENT_EXTS};

pub const THRESHOLD: i32 = 40;

const SYSTEM_NAMES: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe",
    "explorer.exe", "lsm.exe", "dwm.exe", "sihost.exe", "ctfmon.exe", "searchindexer.exe",
    "taskmgr.exe", "regsvr32.exe",
];

pub struct FileCtx<'a> {
    pub path: &'a Path,
    pub size: u64,
    pub hidden: bool,
    pub system: bool,
    pub magic: Magic,
    pub location: LocationClass,
    /// Full contents when read; used for entropy.
    pub data: Option<&'a [u8]>,
}

struct Signal {
    points: i32,
    rule: &'static str,
    text: String,
}

pub struct Assessment {
    pub finding: Option<Finding>,
    pub signature: Option<SignatureStatus>,
    pub entropy: Option<f64>,
}

pub fn assess(ctx: &FileCtx) -> Assessment {
    let name = ctx
        .path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let name_lower = name.to_lowercase();
    let ext = util::extension_lower(ctx.path);
    let is_pe = ctx.magic == Magic::Pe;
    let is_script = util::is_script_ext(&ext);
    let is_exec_ext = util::is_executable_ext(&ext);
    let mut out = Assessment { finding: None, signature: None, entropy: None };

    if !(is_pe || is_script || is_exec_ext) {
        return out;
    }
    // Genuine OS files, including OS copies inside images and containers.
    let lower_path = util::norm(ctx.path);
    let in_os_tree = ctx.location == LocationClass::System
        || lower_path.contains("\\windows\\system32\\")
        || lower_path.contains("\\windows\\syswow64\\")
        || lower_path.contains("\\windows\\winsxs\\");

    let mut signals: Vec<Signal> = Vec::new();
    let mut add = |points: i32, rule: &'static str, text: String| signals.push(Signal { points, rule, text });

    // --- naming tricks
    if name.contains('\u{202E}') {
        add(60, "heur.rtlo", "File name contains a hidden right-to-left override character that disguises its real extension".into());
    }
    if let Some(inner) = inner_extension(&name_lower) {
        if (is_exec_ext || is_script) && DOCUMENT_EXTS.contains(&inner.as_str()) {
            add(45, "heur.double_extension", format!("Double extension: looks like a .{inner} file but is actually .{ext}"));
        }
    }
    if is_pe && DOCUMENT_EXTS.contains(&ext.as_str()) {
        add(45, "heur.extension_mismatch", format!("Named as a .{ext} file but contains a Windows program"));
    }
    if is_pe && !in_os_tree && SYSTEM_NAMES.contains(&name_lower.as_str()) {
        add(50, "heur.masquerade", format!("Uses the name of a core Windows component ({name}) but is outside the Windows folder"));
    }

    // --- where it lives
    if !in_os_tree {
        let loc_points = match (ctx.location, is_script) {
            (LocationClass::StartupFolder, _) => 30,
            (LocationClass::AppDataRoot, false) => 25,
            (LocationClass::AppDataRoot, true) => 20,
            (LocationClass::Temp, false) => 20,
            (LocationClass::Temp, true) => 15,
            (LocationClass::RecycleBin, _) => 20,
            (LocationClass::Public, false) => 20,
            (LocationClass::Public, true) => 15,
            _ => 0,
        };
        if loc_points > 0 {
            add(loc_points, "", format!("Located in {}", ctx.location.describe()));
        }
        if ctx.hidden && ctx.location != LocationClass::ProgramFiles {
            add(if is_script { 25 } else { 20 }, "", "Marked hidden, so File Explorer does not show it".into());
            if ctx.system {
                add(10, "", "Also marked as a system file, which hides it even when 'show hidden files' is on".into());
            }
        }
    }

    // --- code traits (PE only)
    if is_pe && !in_os_tree {
        if let Some(data) = ctx.data {
            if data.len() >= 4096 {
                let e = util::entropy(data);
                out.entropy = Some(e);
                if e >= 7.2 {
                    add(10, "", format!("Very high entropy ({e:.2} bits/byte): code is packed or encrypted, which hides it from inspection"));
                }
            }
        }
    }

    let pre_score: i32 = signals.iter().map(|s| s.points).sum();

    // --- signature (only worth the cost when something already looks off)
    if is_pe && !in_os_tree && (pre_score >= 15 || ctx.location.is_high_risk()) {
        let sig = platform::signature_status(ctx.path);
        out.signature = Some(sig);
        let mut add = |points: i32, rule: &'static str, text: String| signals.push(Signal { points, rule, text });
        match sig {
            SignatureStatus::Signed => add(-50, "", "Has a valid digital signature from a trusted publisher".into()),
            SignatureStatus::Unsigned => add(15, "", "Not digitally signed, so its publisher cannot be verified".into()),
            SignatureStatus::Invalid => add(45, "heur.invalid_signature", "Digital signature is broken: the file was changed after signing, or the certificate was revoked".into()),
            SignatureStatus::Untrusted => add(10, "", "Signed with a certificate Windows does not trust".into()),
            SignatureStatus::Unknown => {}
        }
    }

    let score: i32 = signals.iter().map(|s| s.points).sum();
    if score < THRESHOLD {
        return out;
    }

    // The strongest named signal decides the rule; fall back to the generic one.
    let rule_id = signals
        .iter()
        .filter(|s| !s.rule.is_empty())
        .max_by_key(|s| s.points)
        .map(|s| s.rule)
        .unwrap_or(if is_script && !is_pe { "heur.suspicious_script" } else { "heur.suspicious_executable" });

    let kind = if is_script && !is_pe { "script" } else { "program" };
    let mut f = Finding::new(Category::Suspicious, Severity::from_score(score), rule_id, format!("Suspicious {kind}: {name}"))
        .with_path(ctx.path);
    f.score = score;
    f.size_bytes = ctx.size;
    f.hidden = ctx.hidden;
    signals.sort_by(|a, b| b.points.cmp(&a.points));
    f.evidence = signals
        .into_iter()
        .map(|s| if s.points < 0 { format!("(reassuring) {}", s.text) } else { s.text })
        .collect();
    f.evidence.push(format!("Heuristic score {score} (flag threshold {THRESHOLD})"));
    out.finding = Some(f);
    out
}

/// For `invoice.pdf.exe` returns `pdf`; trims padding spaces used to push the real
/// extension out of view (`invoice.pdf      .exe`).
fn inner_extension(name_lower: &str) -> Option<String> {
    let mut parts = name_lower.rsplitn(3, '.');
    let _last = parts.next()?;
    let inner = parts.next()?;
    let stem = parts.next()?; // must have a stem before the inner extension
    if stem.trim().is_empty() {
        return None;
    }
    let inner = inner.trim();
    if inner.is_empty() || inner.len() > 5 {
        return None;
    }
    Some(inner.to_string())
}

/// Assess an alternate data stream's leading bytes.
pub fn assess_stream(host: &Path, stream: &str, size: u64, head: &[u8]) -> Option<Finding> {
    let magic = util::sniff(head);
    let text = String::from_utf8_lossy(&head[..head.len().min(4096)]).to_lowercase();
    let script_markers = ["powershell", "wscript", "<script", "createobject(", "cmd /c", "mshta", "invoke-expression"];
    let kind = if magic == Magic::Pe {
        "a Windows program"
    } else if script_markers.iter().any(|m| text.contains(m)) {
        "script code"
    } else {
        return None;
    };
    let host_name = host.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let mut f = Finding::new(
        Category::Suspicious,
        if magic == Magic::Pe { Severity::High } else { Severity::Medium },
        "heur.ads_executable",
        format!("Hidden {kind} inside {host_name}:{stream}"),
    )
    .with_path(host);
    f.hidden = true;
    f.size_bytes = size;
    f.score = if magic == Magic::Pe { 80 } else { 60 };
    f.evidence.push(format!("Alternate data stream '{stream}' ({}) contains {kind}", util::human_bytes(size)));
    f.evidence.push("Alternate data streams are invisible in File Explorer and in normal directory listings".into());
    Some(f)
}

/// Used by the persistence detector to grade an autostart target.
pub fn location_of(path: &Path) -> LocationClass {
    locations().classify(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inner_extension_rules() {
        assert_eq!(inner_extension("invoice.pdf.exe").as_deref(), Some("pdf"));
        assert_eq!(inner_extension("invoice.pdf     .exe").as_deref(), Some("pdf"));
        assert_eq!(inner_extension("setup.exe"), None);
        assert_eq!(inner_extension(".pdf.exe"), None);
    }

    #[test]
    fn double_extension_script_is_flagged() {
        let p = Path::new("C:\\Users\\someone\\Downloads\\invoice.pdf.js");
        let ctx = FileCtx {
            path: p,
            size: 10,
            hidden: false,
            system: false,
            magic: Magic::Other,
            location: LocationClass::Downloads,
            data: None,
        };
        let a = assess(&ctx);
        let f = a.finding.expect("should flag");
        assert_eq!(f.rule_id, "heur.double_extension");
    }

    #[test]
    fn plain_document_is_ignored() {
        let p = Path::new("C:\\Users\\someone\\Documents\\notes.txt");
        let ctx = FileCtx {
            path: p,
            size: 10,
            hidden: true,
            system: false,
            magic: Magic::Other,
            location: LocationClass::UserProfile,
            data: None,
        };
        assert!(assess(&ctx).finding.is_none());
    }

    #[test]
    fn ads_with_pe_is_flagged() {
        let mut head = vec![0u8; 0x100];
        head[0] = b'M';
        head[1] = b'Z';
        head[0x3c] = 0x80;
        head[0x80..0x84].copy_from_slice(b"PE\0\0");
        let f = assess_stream(Path::new("C:\\x\\a.txt"), "payload", 4096, &head).unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(assess_stream(Path::new("C:\\x\\a.txt"), "meta", 10, b"just some text").is_none());
    }
}
