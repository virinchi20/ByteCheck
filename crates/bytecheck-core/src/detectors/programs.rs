//! Installed programs from the registry's Uninstall keys (per-machine 64/32-bit and
//! per-user). Microsoft Store apps are not listed here.

use std::collections::HashSet;
use std::path::PathBuf;

use winreg::enums::*;
use winreg::RegKey;

use crate::detectors::persistence::{resolve_program, split_command};
use crate::finding::{Category, Finding, ProgramInfo, Severity};

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// Category keywords for software that is frequently bundled or nagging. These
/// describe kinds of product, not specific vendors, and only raise a flag for review.
const PUP_KEYWORDS: &[&str] = &[
    "toolbar",
    "search protect",
    "searchprotect",
    "search assistant",
    "browser helper",
    "driver updater",
    "driver update utility",
    "registry cleaner",
    "registry fixer",
    "registry repair",
    "pc optimizer",
    "pc speed",
    "speed up my pc",
    "speedup",
    "system optimizer",
    "pc cleaner",
    "coupon",
    "deal finder",
    "shopping assistant",
    "web companion",
];

pub fn scan() -> Vec<Finding> {
    let sources: [(isize, u32, &str); 3] = [
        (0, KEY_WOW64_64KEY, "machine"),
        (0, KEY_WOW64_32KEY, "machine (32-bit)"),
        (1, 0, "user"),
    ];
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out = Vec::new();

    for (which, flags, scope) in sources {
        let (hive, hive_name) = if which == 0 {
            (RegKey::predef(HKEY_LOCAL_MACHINE), "HKLM")
        } else {
            (RegKey::predef(HKEY_CURRENT_USER), "HKCU")
        };
        let Ok(root) = hive.open_subkey_with_flags(UNINSTALL, KEY_READ | flags) else { continue };
        for sub in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey_with_flags(&sub, KEY_READ) else { continue };
            let s = |name: &str| k.get_value::<String, _>(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
            let Some(name) = s("DisplayName") else { continue };
            if k.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 || s("ParentKeyName").is_some() {
                continue;
            }
            if let Some(rt) = s("ReleaseType") {
                if ["update", "hotfix", "security update", "servicepack"].contains(&rt.to_lowercase().as_str()) {
                    continue;
                }
            }
            let version = s("DisplayVersion");
            if !seen.insert((name.to_lowercase(), version.clone().unwrap_or_default())) {
                continue;
            }
            let publisher = s("Publisher");
            let install_location = s("InstallLocation").map(|p| PathBuf::from(p.trim_matches('"')));
            let uninstall_string = s("UninstallString");
            let icon_dir = s("DisplayIcon").and_then(|i| {
                let (prog, _) = split_command(i.split(',').next().unwrap_or(&i));
                let p = PathBuf::from(prog);
                p.parent().map(|d| d.to_path_buf())
            });
            let size_kb = k.get_value::<u32, _>("EstimatedSize").ok().map(u64::from);

            let info = ProgramInfo {
                display_name: name.clone(),
                publisher: publisher.clone(),
                version: version.clone(),
                install_location: install_location.clone(),
                install_date: s("InstallDate"),
                estimated_size_kb: size_kb,
                uninstall_string: uninstall_string.clone(),
                quiet_uninstall_string: s("QuietUninstallString"),
                scope: scope.into(),
                registry_key: format!("{hive_name}\\{UNINSTALL}\\{sub}"),
            };

            let haystack = format!("{} {}", name.to_lowercase(), publisher.clone().unwrap_or_default().to_lowercase());
            let pup = PUP_KEYWORDS.iter().find(|kw| haystack.contains(*kw));
            let uninstaller_missing = uninstall_string
                .as_deref()
                .map(|u| {
                    let lower = u.to_lowercase();
                    if lower.contains("msiexec") {
                        return false;
                    }
                    let (prog, _) = split_command(u);
                    let p = resolve_program(&prog);
                    p.is_absolute() && !p.exists()
                })
                .unwrap_or(false);
            let location_missing = install_location.as_ref().map(|p| !p.as_os_str().is_empty() && !p.exists()).unwrap_or(false);

            let label = match &version {
                Some(v) => format!("{name} {v}"),
                None => name.clone(),
            };
            let mut f = if let Some(kw) = pup {
                Finding::new(Category::Program, Severity::Medium, "program.pup_category", format!("Possibly unwanted: {label}"))
                    .evidence(format!("Name or publisher contains \"{kw}\", a category often bundled with free downloads"))
            } else if uninstaller_missing || location_missing {
                let mut f = Finding::new(Category::Program, Severity::Low, "program.orphaned", format!("Leftover entry: {label}"));
                if uninstaller_missing {
                    f.evidence.push("Its uninstaller no longer exists".into());
                }
                if location_missing {
                    f.evidence.push("Its install folder no longer exists".into());
                }
                f
            } else if publisher.is_none() {
                Finding::new(Category::Program, Severity::Low, "program.no_publisher", label.clone())
                    .evidence("No publisher is recorded for this program")
            } else {
                Finding::new(Category::Program, Severity::Info, "program.installed", label.clone())
            };

            f.evidence.push(match &publisher {
                Some(p) => format!("Publisher: {p}"),
                None => "Publisher: (not recorded)".into(),
            });
            if let Some(d) = &info.install_date {
                if d.len() == 8 {
                    f.evidence.push(format!("Installed {}-{}-{}", &d[..4], &d[4..6], &d[6..]));
                }
            }
            f.evidence.push(format!("Installed for: {scope}"));
            f.path = install_location.filter(|p| p.exists()).or(icon_dir.filter(|p| p.exists()));
            f.size_bytes = size_kb.unwrap_or(0) * 1024;
            f.program = Some(info);
            out.push(f);
        }
    }
    out
}

/// Turn an UninstallString into (program, arguments) suitable for ShellExecute.
/// MSI entries registered with /I (repair/modify) are switched to /X (remove).
pub fn uninstall_command(info: &ProgramInfo) -> Option<(String, String)> {
    let raw = info.uninstall_string.as_deref()?.trim();
    let lower = raw.to_lowercase();
    if lower.starts_with("msiexec") {
        if let (Some(start), Some(end)) = (raw.find('{'), raw.find('}')) {
            if start < end {
                return Some(("msiexec.exe".into(), format!("/x {}", &raw[start..=end])));
            }
        }
    }
    let (prog, args) = split_command(raw);
    Some((prog, args))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(u: &str) -> ProgramInfo {
        ProgramInfo {
            display_name: "x".into(),
            publisher: None,
            version: None,
            install_location: None,
            install_date: None,
            estimated_size_kb: None,
            uninstall_string: Some(u.into()),
            quiet_uninstall_string: None,
            scope: "user".into(),
            registry_key: String::new(),
        }
    }

    #[test]
    fn msi_modify_becomes_remove() {
        let (p, a) = uninstall_command(&info("MsiExec.exe /I{12345678-1234-1234-1234-123456789ABC}")).unwrap();
        assert_eq!(p, "msiexec.exe");
        assert_eq!(a, "/x {12345678-1234-1234-1234-123456789ABC}");
    }

    #[test]
    fn quoted_uninstaller_keeps_args() {
        let (p, a) = uninstall_command(&info("\"C:\\Program Files\\App\\unins000.exe\" /SILENT")).unwrap();
        assert_eq!(p, "C:\\Program Files\\App\\unins000.exe");
        assert_eq!(a, "/SILENT");
    }

    #[test]
    fn live_scan_lists_programs() {
        let _ = scan();
    }
}
