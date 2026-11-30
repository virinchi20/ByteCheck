//! Autostart ("persistence") locations: Run keys, Startup folders, services,
//! Winlogon overrides and IFEO debugger hijacks.

use std::path::{Path, PathBuf};

use winreg::enums::*;
use winreg::RegKey;

use crate::detectors::lnk;
use crate::finding::{Category, Finding, SignatureStatus, Severity, StartupInfo, StartupSource};
use crate::locations::{locations, LocationClass};
use crate::platform;
use crate::util::{expand_env, extension_lower};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_WOW: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_WOW: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";
const POLICY_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";

const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe",
    "rundll32.exe", "regsvr32.exe", "conhost.exe",
];
const SUSPICIOUS_ARGS: &[(&str, &str)] = &[
    ("-enc", "an encoded (obfuscated) command"),
    ("-encodedcommand", "an encoded (obfuscated) command"),
    ("hidden", "a hidden window"),
    ("frombase64string", "Base64-decoded content"),
    ("downloadstring", "code downloaded from the internet"),
    ("downloadfile", "a file downloaded from the internet"),
    ("invoke-webrequest", "content downloaded from the internet"),
    ("invoke-expression", "dynamically evaluated code"),
    ("iex ", "dynamically evaluated code"),
    ("http://", "a web address"),
    ("https://", "a web address"),
    ("javascript:", "inline JavaScript"),
    ("vbscript:", "inline VBScript"),
    ("--headless", "a hidden console"),
];

pub fn hkey_for(hive: &str) -> RegKey {
    if hive.eq_ignore_ascii_case("HKLM") {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    }
}

/// Split a command line into (program, arguments), expanding %VARS% and the
/// service-style `\SystemRoot\` and `\??\` prefixes.
pub fn split_command(cmd: &str) -> (String, String) {
    let mut c = expand_env(cmd.trim());
    let windir = locations().windir.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "C:\\Windows".into());
    if c.to_lowercase().starts_with("\\systemroot\\") {
        c = format!("{windir}{}", &c["\\systemroot".len()..]);
    }
    if let Some(rest) = c.strip_prefix("\\??\\") {
        c = rest.to_string();
    }
    if let Some(rest) = c.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
        return (rest.to_string(), String::new());
    }
    let lower = c.to_lowercase();
    for ext in [".exe", ".com", ".bat", ".cmd", ".scr"] {
        if let Some(i) = lower.find(ext) {
            let end = i + ext.len();
            if end == c.len() || c[end..].starts_with(' ') || c[end..].starts_with(',') {
                return (c[..end].to_string(), c[end..].trim_start_matches(',').trim().to_string());
            }
        }
    }
    match c.find(' ') {
        Some(i) => (c[..i].to_string(), c[i + 1..].trim().to_string()),
        None => (c, String::new()),
    }
}

/// Resolve bare names (`rundll32.exe`) and Windows-relative paths (`system32\x.exe`).
pub fn resolve_program(program: &str) -> PathBuf {
    let p = PathBuf::from(program);
    if p.is_absolute() {
        return p;
    }
    let l = locations();
    if let Some(w) = &l.windir {
        for base in [w.join("System32"), w.clone()] {
            let cand = base.join(&p);
            if cand.exists() {
                return cand;
            }
            if p.extension().is_none() {
                let cand = base.join(format!("{program}.exe"));
                if cand.exists() {
                    return cand;
                }
            }
        }
    }
    if p.components().count() == 1 {
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let cand = dir.join(&p);
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    p
}

fn script_targets(args: &str) -> Vec<PathBuf> {
    args.split(|c: char| c == '"' || c == ' ' || c == ',')
        .map(|t| t.trim())
        .filter(|t| {
            let e = extension_lower(Path::new(t));
            matches!(e.as_str(), "ps1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "hta" | "bat" | "cmd" | "dll" | "exe")
        })
        .map(|t| PathBuf::from(expand_env(t)))
        .filter(|p| p.is_absolute())
        .collect()
}

struct Graded {
    score: i32,
    evidence: Vec<String>,
    target: Option<PathBuf>,
    target_exists: bool,
    hidden: bool,
    /// The file worth acting on: the script a host like powershell.exe runs, or the
    /// target itself. Checking powershell.exe with Defender would wrongly reassure.
    primary: Option<PathBuf>,
}

fn grade(command: &str, extra_points: i32, extra_reason: Option<&str>) -> Graded {
    let (program, args) = split_command(command);
    let target = resolve_program(&program);
    let target_exists = target.exists();
    let name = target.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut g = Graded {
        score: extra_points,
        evidence: Vec::new(),
        target: Some(target.clone()),
        target_exists,
        hidden: false,
        primary: Some(target.clone()).filter(|_| target_exists),
    };
    if let Some(r) = extra_reason {
        g.evidence.push(r.to_string());
    }

    let mut checked: Vec<PathBuf> = vec![target.clone()];
    if SCRIPT_HOSTS.contains(&name.as_str()) {
        // Only the script/DLL it runs is worth checking or quarantining.
        g.primary = script_targets(&args).into_iter().find(|p| p.exists());
        let args_l = format!("{} ", args.to_lowercase());
        let mut hits: Vec<&str> = Vec::new();
        for (needle, what) in SUSPICIOUS_ARGS {
            if args_l.contains(needle) && !hits.contains(what) {
                hits.push(what);
            }
        }
        if !hits.is_empty() {
            g.score += 40 + 10 * (hits.len() as i32 - 1).min(2);
            g.evidence.push(format!("Starts {name} with {}", hits.join(", ")));
        }
        checked.extend(script_targets(&args));
    }

    for path in &checked {
        let class = locations().classify(path);
        if class.is_high_risk() && class != LocationClass::StartupFolder {
            g.score += 30;
            g.evidence.push(format!("Runs {} from {}", path.display(), class.describe()));
        }
        if let Ok(meta) = std::fs::metadata(path) {
            if platform::is_hidden(&meta) && class != LocationClass::System {
                g.score += 20;
                g.hidden = true;
                g.evidence.push(format!("{} is marked hidden", path.display()));
            }
        }
    }

    let class = locations().classify(&target);
    if target_exists && class != LocationClass::System && extension_lower(&target) == "exe" {
        match platform::signature_status(&target) {
            SignatureStatus::Signed => {
                g.score -= 30;
                g.evidence.push("(reassuring) Program has a valid digital signature".into());
            }
            SignatureStatus::Unsigned if matches!(class, LocationClass::UserProfile | LocationClass::Downloads) || class.is_high_risk() => {
                g.score += 15;
                g.evidence.push("Program is not digitally signed".into());
            }
            SignatureStatus::Invalid => {
                g.score += 45;
                g.evidence.push("Program's digital signature is broken (modified after signing)".into());
            }
            _ => {}
        }
    }
    g
}

fn make_finding(info: StartupInfo, g: Graded, flagged_rule: &str, always_list: bool) -> Option<Finding> {
    let (rule, severity) = if g.score >= 40 {
        (flagged_rule, Severity::from_score(g.score).max(Severity::Low))
    } else if !g.target_exists && !info.command.trim().is_empty() {
        ("startup.orphaned", Severity::Low)
    } else if always_list {
        ("startup.entry", Severity::Info)
    } else {
        return None;
    };
    let title = match rule {
        "startup.orphaned" => format!("Broken startup entry: {}", info.name),
        "startup.entry" => format!("Starts with Windows: {}", info.name),
        _ => format!("Suspicious autostart: {}", info.name),
    };
    let mut f = Finding::new(Category::Startup, severity, rule, title);
    f.path = g.primary.clone();
    f.file_count = u64::from(f.path.is_some());
    f.score = g.score;
    f.hidden = g.hidden;
    f.evidence = g.evidence;
    f.evidence.insert(0, format!("Registered in {} as \"{}\"", info.location, info.name));
    f.evidence.insert(1, format!("Command: {}", info.command));
    if !g.target_exists {
        if let Some(t) = &g.target {
            f.evidence.push(format!("Target {} does not exist", t.display()));
        }
    }
    f.startup = Some(StartupInfo { target: g.target, target_exists: g.target_exists, ..info });
    Some(f)
}

fn run_keys(out: &mut Vec<Finding>) {
    let sources: &[(&str, &str, u32)] = &[
        ("HKCU", RUN, 0),
        ("HKCU", RUN_ONCE, 0),
        ("HKLM", RUN, KEY_WOW64_64KEY),
        ("HKLM", RUN_ONCE, KEY_WOW64_64KEY),
        ("HKLM", RUN_WOW, 0),
        ("HKLM", RUN_ONCE_WOW, 0),
        ("HKCU", POLICY_RUN, 0),
        ("HKLM", POLICY_RUN, 0),
    ];
    for &(hive, key, flags) in sources {
        let Ok(k) = hkey_for(hive).open_subkey_with_flags(key, KEY_READ | flags) else { continue };
        for (name, _) in k.enum_values().flatten() {
            let Ok(command) = k.get_value::<String, _>(&name) else { continue };
            let policy = key == POLICY_RUN;
            let g = grade(
                &command,
                if policy { 15 } else { 0 },
                policy.then_some("Uses the rarely used policy Run key, which ordinary installers do not touch"),
            );
            let info = StartupInfo {
                source: StartupSource::RegistryValue { hive: hive.into(), key: key.into(), value: name.clone() },
                location: format!("{hive}\\{key}"),
                name: if name.is_empty() { "(Default)".into() } else { name.clone() },
                command,
                target: None,
                target_exists: false,
            };
            out.extend(make_finding(info, g, "startup.suspicious", true));
        }
    }
}

fn startup_folders(out: &mut Vec<Finding>) {
    let l = locations();
    for dir in [&l.startup_user, &l.startup_common].into_iter().flatten() {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.eq_ignore_ascii_case("desktop.ini") || path.is_dir() {
                continue;
            }
            let command = if extension_lower(&path) == "lnk" {
                std::fs::read(&path)
                    .ok()
                    .and_then(|d| lnk::parse(&d))
                    .map(|i| i.command_line())
                    .filter(|c| !c.trim().is_empty())
                    .unwrap_or_else(|| path.display().to_string())
            } else {
                format!("\"{}\"", path.display())
            };
            let mut g = grade(&command, 0, None);
            if extension_lower(&path) != "lnk" {
                // A program or script placed directly in Startup, rather than a shortcut.
                g.score += 20;
                g.evidence.push("A program or script placed directly in the Startup folder (installers normally add shortcuts)".into());
            }
            if let Ok(meta) = entry.metadata() {
                if platform::is_hidden(&meta) {
                    g.score += 20;
                    g.hidden = true;
                    g.evidence.push("The Startup item itself is hidden".into());
                }
            }
            let info = StartupInfo {
                source: StartupSource::StartupFolder { file: path.clone() },
                location: dir.display().to_string(),
                name: fname,
                command,
                target: None,
                target_exists: false,
            };
            out.extend(make_finding(info, g, "startup.suspicious", true));
        }
    }
}

fn services(out: &mut Vec<Finding>) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(svcs) = hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ) else { return };
    for name in svcs.enum_keys().flatten() {
        let Ok(k) = svcs.open_subkey_with_flags(&name, KEY_READ) else { continue };
        let ty: u32 = k.get_value("Type").unwrap_or(0);
        let start: u32 = k.get_value("Start").unwrap_or(4);
        if ty & 0x30 == 0 || start == 4 {
            continue; // drivers, or disabled
        }
        let Ok(image) = k.get_value::<String, _>("ImagePath") else { continue };
        let (program, _) = split_command(&image);
        let target = resolve_program(&program);
        let class = locations().classify(&target);
        let user_writable = class.is_high_risk() || matches!(class, LocationClass::UserProfile | LocationClass::Downloads);
        let mut g = grade(&image, if user_writable { 50 } else { 0 }, None);
        if user_writable {
            g.evidence.insert(0, format!("Service program lives in {} instead of Program Files or Windows", class.describe()));
        }
        if g.score < 40 {
            continue;
        }
        let info = StartupInfo {
            source: StartupSource::Service { name: name.clone() },
            location: format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}"),
            name: k.get_value::<String, _>("DisplayName").ok().filter(|d| !d.starts_with('@')).unwrap_or(name.clone()),
            command: image,
            target: None,
            target_exists: false,
        };
        let rule = if user_writable { "startup.service_user_path" } else { "startup.suspicious" };
        out.extend(make_finding(info, g, rule, false));
    }
}

fn winlogon(out: &mut Vec<Finding>) {
    let path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let checks: [(&str, &str, fn(&str) -> bool); 2] = [
        ("HKLM", "Shell", |v| v.trim().trim_end_matches(',').trim().eq_ignore_ascii_case("explorer.exe")),
        ("HKLM", "Userinit", |v| {
            let v = expand_env(v).to_lowercase();
            let parts: Vec<&str> = v.split(',').map(|p| p.trim()).filter(|p| !p.is_empty()).collect();
            parts.len() == 1 && (parts[0].ends_with("\\system32\\userinit.exe") || parts[0] == "userinit.exe")
        }),
    ];
    for (hive, value, is_default) in checks {
        let Ok(k) = hkey_for(hive).open_subkey_with_flags(path, KEY_READ) else { continue };
        let Ok(v) = k.get_value::<String, _>(value) else { continue };
        if is_default(&v) {
            continue;
        }
        let g = Graded {
            score: 80,
            evidence: vec![format!("Winlogon {value} is \"{v}\" instead of the Windows default")],
            target: None,
            target_exists: false,
            hidden: false,
            primary: None,
        };
        let info = StartupInfo {
            source: StartupSource::Winlogon { value: value.into() },
            location: format!("{hive}\\{path}"),
            name: value.into(),
            command: v,
            target: None,
            target_exists: false,
        };
        out.extend(make_finding(info, g, "startup.winlogon", false));
    }
    // A per-user shell override is unusual on any normal PC.
    if let Ok(k) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_READ) {
        if let Ok(v) = k.get_value::<String, _>("Shell") {
            if !v.trim().is_empty() {
                let g = Graded {
                    score: 80,
                    evidence: vec![format!("A per-user Winlogon Shell override is set to \"{v}\"")],
                    target: None,
                    target_exists: false,
                    hidden: false,
                    primary: None,
                };
                let info = StartupInfo {
                    source: StartupSource::Winlogon { value: "Shell".into() },
                    location: format!("HKCU\\{path}"),
                    name: "Shell (per-user)".into(),
                    command: v,
                    target: None,
                    target_exists: false,
                };
                out.extend(make_finding(info, g, "startup.winlogon", false));
            }
        }
    }
}

fn ifeo(out: &mut Vec<Finding>) {
    let path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ) else { return };
    for image in root.enum_keys().flatten() {
        let Ok(k) = root.open_subkey_with_flags(&image, KEY_READ) else { continue };
        let Ok(dbg) = k.get_value::<String, _>("Debugger") else { continue };
        if dbg.trim().is_empty() {
            continue;
        }
        let mut g = grade(&dbg, 60, None);
        g.evidence.insert(0, format!("Launching {image} actually starts \"{dbg}\""));
        g.score = g.score.max(60);
        let info = StartupInfo {
            source: StartupSource::Ifeo { image: image.clone() },
            location: format!("HKLM\\{path}\\{image}"),
            name: image,
            command: dbg,
            target: None,
            target_exists: false,
        };
        out.extend(make_finding(info, g, "startup.ifeo", false));
    }
}

pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    run_keys(&mut out);
    startup_folders(&mut out);
    services(&mut out);
    winlogon(&mut out);
    ifeo(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_common_command_shapes() {
        assert_eq!(
            split_command("\"C:\\Program Files\\App\\app.exe\" --tray"),
            ("C:\\Program Files\\App\\app.exe".into(), "--tray".into())
        );
        assert_eq!(
            split_command("C:\\Program Files\\App\\app.exe /background"),
            ("C:\\Program Files\\App\\app.exe".into(), "/background".into())
        );
        let (p, a) = split_command("rundll32.exe shell32.dll,Control_RunDLL");
        assert_eq!(p, "rundll32.exe");
        assert_eq!(a, "shell32.dll,Control_RunDLL");
        let (p, _) = split_command("\\SystemRoot\\System32\\svchost.exe -k netsvcs");
        assert!(p.to_lowercase().ends_with("\\system32\\svchost.exe"));
    }

    #[test]
    fn encoded_powershell_scores_high() {
        let g = grade("powershell.exe -NoP -W Hidden -Enc SQBFAFgA", 0, None);
        assert!(g.score >= 50, "score was {}", g.score);
        assert!(g.target_exists, "powershell.exe should resolve via System32 or PATH");
    }

    #[test]
    fn live_scan_runs() {
        // Smoke test against the real registry of the machine running the tests.
        let _ = scan();
    }
}
