//! Well-known folders: where scans start, which places are suspicious for programs,
//! and which places ByteCheck refuses to modify.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::util::{dir_prefix, norm};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationClass {
    /// Inside the Windows folder (or an upgrade/backup copy of it).
    System,
    /// Program Files / Program Files (x86) / WindowsApps.
    ProgramFiles,
    Temp,
    StartupFolder,
    RecycleBin,
    /// Directly inside %APPDATA%, %LOCALAPPDATA% or %PROGRAMDATA% (not a subfolder).
    AppDataRoot,
    Public,
    Downloads,
    /// Elsewhere under the user profile (including AppData subfolders).
    UserProfile,
    Other,
}

impl LocationClass {
    /// Places any user (or a dropper running as the user) can write to, where
    /// installed software rarely puts executables.
    pub fn is_high_risk(self) -> bool {
        matches!(
            self,
            LocationClass::Temp
                | LocationClass::StartupFolder
                | LocationClass::RecycleBin
                | LocationClass::AppDataRoot
                | LocationClass::Public
        )
    }

    pub fn describe(self) -> &'static str {
        match self {
            LocationClass::System => "the Windows folder",
            LocationClass::ProgramFiles => "Program Files",
            LocationClass::Temp => "a temporary-files folder",
            LocationClass::StartupFolder => "a Startup folder (runs at sign-in)",
            LocationClass::RecycleBin => "the Recycle Bin",
            LocationClass::AppDataRoot => "the top level of an AppData/ProgramData folder",
            LocationClass::Public => "the shared Public folder",
            LocationClass::Downloads => "the Downloads folder",
            LocationClass::UserProfile => "your user profile",
            LocationClass::Other => "another folder",
        }
    }
}

#[derive(Debug, Default)]
pub struct Locations {
    pub windir: Option<PathBuf>,
    pub program_data: Option<PathBuf>,
    pub app_data: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub temp: Option<PathBuf>,
    pub user_profile: Option<PathBuf>,
    pub public: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
    pub desktop: Option<PathBuf>,
    pub documents: Option<PathBuf>,
    pub startup_user: Option<PathBuf>,
    pub startup_common: Option<PathBuf>,
    pub data_dir: PathBuf,

    system_prefixes: Vec<String>,
    /// Path fragments that indicate an OS backup/upgrade copy (`\windows.old\`).
    system_fragments: Vec<String>,
    program_prefixes: Vec<String>,
    temp_prefixes: Vec<String>,
    startup_prefixes: Vec<String>,
    appdata_roots: Vec<String>,
    public_prefix: Option<String>,
    downloads_prefix: Option<String>,
    profile_prefix: Option<String>,
    /// Folders inside the Windows folder that hold regenerable data we may clean.
    windows_cleanable: Vec<String>,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

static LOCATIONS: OnceLock<Locations> = OnceLock::new();

pub fn locations() -> &'static Locations {
    LOCATIONS.get_or_init(Locations::detect)
}

impl Locations {
    fn detect() -> Self {
        let windir = env_path("WINDIR").or_else(|| env_path("SystemRoot")).or_else(|| {
            if cfg!(windows) {
                Some(PathBuf::from("C:\\Windows"))
            } else {
                None
            }
        });
        let program_data = env_path("ProgramData");
        let app_data = env_path("APPDATA").or_else(dirs::config_dir);
        let local_app_data = env_path("LOCALAPPDATA").or_else(dirs::data_local_dir);
        let temp = Some(std::env::temp_dir());
        let user_profile = env_path("USERPROFILE").or_else(dirs::home_dir);
        let public = env_path("PUBLIC");
        let downloads = dirs::download_dir();
        let desktop = dirs::desktop_dir();
        let documents = dirs::document_dir();
        let startup_user = app_data
            .as_ref()
            .map(|a| a.join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
        let startup_common = program_data
            .as_ref()
            .map(|p| p.join("Microsoft\\Windows\\Start Menu\\Programs\\StartUp"));
        let data_dir = local_app_data
            .clone()
            .unwrap_or_else(std::env::temp_dir)
            .join("ByteCheck");

        let mut l = Locations {
            windir,
            program_data,
            app_data,
            local_app_data,
            temp,
            user_profile,
            public,
            downloads,
            desktop,
            documents,
            startup_user,
            startup_common,
            data_dir,
            ..Default::default()
        };

        if let Some(w) = &l.windir {
            l.system_prefixes.push(dir_prefix(w));
            for c in ["Temp", "SoftwareDistribution\\Download", "Minidump", "LiveKernelReports"] {
                l.windows_cleanable.push(dir_prefix(&w.join(c)));
            }
        }
        // Upgrade leftovers and OS backups contain genuine system binaries.
        for frag in ["\\windows.old\\", "\\$windows.~bt\\", "\\$windows.~ws\\", "\\$winreagent\\"] {
            l.system_fragments.push(frag.to_string());
        }
        for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
            if let Some(p) = env_path(var) {
                let pre = dir_prefix(&p);
                if !l.program_prefixes.contains(&pre) {
                    l.program_prefixes.push(pre);
                }
            }
        }
        if let Some(t) = &l.temp {
            l.temp_prefixes.push(dir_prefix(t));
        }
        if let Some(la) = &l.local_app_data {
            let p = dir_prefix(&la.join("Temp"));
            if !l.temp_prefixes.contains(&p) {
                l.temp_prefixes.push(p);
            }
        }
        if let Some(w) = &l.windir {
            l.temp_prefixes.push(dir_prefix(&w.join("Temp")));
        }
        for s in [&l.startup_user, &l.startup_common].into_iter().flatten() {
            l.startup_prefixes.push(dir_prefix(s));
        }
        for r in [&l.app_data, &l.local_app_data, &l.program_data].into_iter().flatten() {
            l.appdata_roots.push(dir_prefix(r));
        }
        l.public_prefix = l.public.as_ref().map(|p| dir_prefix(p));
        l.downloads_prefix = l.downloads.as_ref().map(|p| dir_prefix(p));
        l.profile_prefix = l.user_profile.as_ref().map(|p| dir_prefix(p));
        l
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.data_dir.join("Quarantine")
    }

    pub fn user_rules_dir(&self) -> PathBuf {
        self.data_dir.join("rules")
    }

    pub fn user_hashes_dir(&self) -> PathBuf {
        self.data_dir.join("hashes")
    }

    pub fn classify(&self, path: &Path) -> LocationClass {
        let p = norm(path);
        let starts = |list: &[String]| list.iter().any(|pre| p.starts_with(pre.as_str()));
        let contains = |list: &[String]| list.iter().any(|frag| p.contains(frag.as_str()));

        if p.contains("\\$recycle.bin\\") {
            return LocationClass::RecycleBin;
        }
        if starts(&self.startup_prefixes) {
            return LocationClass::StartupFolder;
        }
        if starts(&self.temp_prefixes) {
            return LocationClass::Temp;
        }
        if starts(&self.system_prefixes) || contains(&self.system_fragments) {
            return LocationClass::System;
        }
        if starts(&self.program_prefixes) || p.contains("\\windowsapps\\") {
            return LocationClass::ProgramFiles;
        }
        for root in &self.appdata_roots {
            if let Some(rest) = p.strip_prefix(root.as_str()) {
                if !rest.is_empty() && !rest.contains('\\') {
                    return LocationClass::AppDataRoot;
                }
            }
        }
        if let Some(pre) = &self.public_prefix {
            if p.starts_with(pre.as_str()) {
                return LocationClass::Public;
            }
        }
        if let Some(pre) = &self.downloads_prefix {
            if p.starts_with(pre.as_str()) {
                return LocationClass::Downloads;
            }
        }
        if let Some(pre) = &self.profile_prefix {
            if p.starts_with(pre.as_str()) {
                return LocationClass::UserProfile;
            }
        }
        LocationClass::Other
    }

    pub fn is_in_windows_dir(&self, path: &Path) -> bool {
        self.classify(path) == LocationClass::System
    }

    /// Paths ByteCheck must never quarantine or delete, with the reason.
    pub fn protection_reason(&self, path: &Path) -> Option<&'static str> {
        let p = norm(path);
        if path.parent().is_none() || p.len() <= 3 {
            return Some("drive roots are never modified");
        }
        let qdir = dir_prefix(&self.quarantine_dir());
        if p.starts_with(&qdir) {
            return Some("this is inside ByteCheck's own quarantine; use the Quarantine view instead");
        }
        if let Ok(exe) = std::env::current_exe() {
            if norm(&exe) == p {
                return Some("this is ByteCheck itself");
            }
        }
        if let Some(w) = &self.windir {
            let wp = dir_prefix(w);
            if p == wp.trim_end_matches('\\') {
                return Some("the Windows folder is never modified");
            }
            let cleanable = self.windows_cleanable.iter().any(|c| p.starts_with(c.as_str()))
                || p == norm(&w.join("MEMORY.DMP"));
            if p.starts_with(&wp) && !cleanable {
                return Some(
                    "files inside the Windows folder are protected; removing them can stop Windows from starting. \
                     Use Microsoft Defender's offline scan for threats here",
                );
            }
        }
        if p.contains("\\windowsapps\\") {
            return Some("Microsoft Store app files are managed by Windows; uninstall the app instead");
        }
        if p.contains("\\system volume information\\") {
            return Some("System Volume Information is managed by Windows");
        }
        if let Some(home) = &self.user_profile {
            if p == norm(home) {
                return Some("your user profile folder itself is never removed");
            }
        }
        None
    }

    /// Folders scanned by a Quick scan: where downloads, droppers and autostarts live.
    pub fn quick_scan_roots(&self) -> Vec<PathBuf> {
        let mut roots: Vec<PathBuf> = [
            &self.downloads,
            &self.desktop,
            &self.documents,
            &self.app_data,
            &self.local_app_data,
            &self.temp,
            &self.public,
            &self.program_data,
            &self.startup_user,
            &self.startup_common,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
        if let Some(w) = &self.windir {
            roots.push(w.join("Temp"));
        }
        dedupe_roots(roots)
    }
}

/// Drop roots that don't exist or are inside another root.
pub fn dedupe_roots(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut existing: Vec<PathBuf> = roots.into_iter().filter(|r| r.exists()).collect();
    existing.sort_by_key(|r| norm(r).len());
    let mut out: Vec<PathBuf> = Vec::new();
    for r in existing {
        let rp = dir_prefix(&r);
        if !out.iter().any(|o| rp.starts_with(&dir_prefix(o))) {
            out.push(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupe_drops_nested_roots() {
        let base = std::env::temp_dir();
        let nested = base.join("bytecheck-dedupe-test");
        std::fs::create_dir_all(&nested).unwrap();
        let out = dedupe_roots(vec![nested.clone(), base.clone()]);
        assert_eq!(out.len(), 1);
        assert_eq!(norm(&out[0]), norm(&base));
        let _ = std::fs::remove_dir(&nested);
    }

    #[cfg(windows)]
    #[test]
    fn windows_folder_is_protected_but_temp_is_not() {
        let l = locations();
        let w = l.windir.clone().unwrap();
        assert!(l.protection_reason(&w.join("System32\\kernel32.dll")).is_some());
        assert!(l.protection_reason(&w.join("Temp\\x.tmp")).is_none());
        assert!(l.protection_reason(Path::new("C:\\")).is_some());
        assert_eq!(l.classify(&w.join("System32\\svchost.exe")), LocationClass::System);
    }
}
