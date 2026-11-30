//! Operating-system specifics: file attributes, alternate data streams, Authenticode,
//! version resources, Mark-of-the-Web, drives, elevation and shell launching.
//!
//! Windows is the primary target. Other platforms get conservative fallbacks so the
//! core still compiles there.

use std::fs::Metadata;
use std::path::{Path, PathBuf};

use crate::finding::SignatureStatus;

#[derive(Debug, Clone, Default)]
pub struct VersionInfo {
    pub company: Option<String>,
    pub product: Option<String>,
    pub description: Option<String>,
    pub original_filename: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ZoneInfo {
    pub zone: Option<u32>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StreamInfo {
    /// Stream name without the leading ':' and trailing ':$DATA'.
    pub name: String,
    pub size: u64,
}

/// Mark-of-the-Web and similar streams that are normal on Windows systems.
pub const BENIGN_STREAMS: &[&str] = &[
    "zone.identifier",
    "smartscreen",
    "encryptable",
    "favicon",
    "ms-properties",
    "afp_afpinfo",
    "afp_resource",
    "com.dropbox.attrs",
    "com.dropbox.attributes",
    "oecustomproperty",
    "win32app_1",
    "\u{5}summaryinformation",
    "\u{5}documentsummaryinformation",
    "{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}",
    "$kernel.purge.esbcache",
    "$kernel.purge.apprxblob",
];

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::ptr::null_mut;

    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x40000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x400000;
    const DRIVE_FIXED: u32 = 3;
    const SW_SHOWNORMAL: i32 = 1;

    pub fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn attributes(meta: &Metadata) -> u32 {
        meta.file_attributes()
    }

    pub fn is_hidden(meta: &Metadata) -> bool {
        meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0
    }

    pub fn is_system(meta: &Metadata) -> bool {
        meta.file_attributes() & FILE_ATTRIBUTE_SYSTEM != 0
    }

    /// OneDrive / cloud "files on demand": reading the contents would download them.
    pub fn is_cloud_placeholder(meta: &Metadata) -> bool {
        meta.file_attributes()
            & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
            != 0
    }

    pub fn fixed_drives() -> Vec<PathBuf> {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let root = format!("{letter}:\\");
            let w = wide(OsStr::new(&root));
            if unsafe { GetDriveTypeW(w.as_ptr()) } == DRIVE_FIXED {
                out.push(PathBuf::from(root));
            }
        }
        out
    }

    pub fn is_elevated() -> bool {
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }

    pub fn alternate_streams(path: &Path) -> Vec<StreamInfo> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
        };
        let w = wide(path.as_os_str());
        let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
        let h = unsafe {
            FindFirstStreamW(w.as_ptr(), FindStreamInfoStandard, &mut data as *mut _ as *mut c_void, 0)
        };
        if h == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let mut out = Vec::new();
        loop {
            let len = data.cStreamName.iter().position(|&c| c == 0).unwrap_or(data.cStreamName.len());
            let raw = String::from_utf16_lossy(&data.cStreamName[..len]);
            // Raw form is ":name:$DATA"; the default stream is "::$DATA".
            let name = raw.trim_start_matches(':').trim_end_matches(":$DATA").to_string();
            if !name.is_empty() && name != "$DATA" {
                out.push(StreamInfo { name, size: data.StreamSize.max(0) as u64 });
            }
            if unsafe { FindNextStreamW(h, &mut data as *mut _ as *mut c_void) } == 0 {
                break;
            }
        }
        unsafe { FindClose(h) };
        out
    }

    pub fn signature_status(path: &Path) -> SignatureStatus {
        use windows_sys::Win32::Security::WinTrust::{
            WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
            WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
            WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        };
        let w = wide(path.as_os_str());
        let mut file_info: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = w.as_ptr();

        let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file_info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        // Never go to the network from a scan.
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe { WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut c_void) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe { WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut c_void) };

        match status as u32 {
            0 => SignatureStatus::Signed,
            0x800B0100 /* TRUST_E_NOSIGNATURE */
            | 0x800B0003 /* TRUST_E_SUBJECT_FORM_UNKNOWN */
            | 0x800B0001 /* TRUST_E_PROVIDER_UNKNOWN */ => SignatureStatus::Unsigned,
            0x80096010 /* TRUST_E_BAD_DIGEST */
            | 0x800B010C /* CERT_E_REVOKED */
            | 0x800B0111 /* TRUST_E_EXPLICIT_DISTRUST */ => SignatureStatus::Invalid,
            0x800B0109 /* CERT_E_UNTRUSTEDROOT */
            | 0x800B0101 /* CERT_E_EXPIRED */
            | 0x800B010A /* CERT_E_CHAINING */
            | 0x800B0004 /* TRUST_E_SUBJECT_NOT_TRUSTED */ => SignatureStatus::Untrusted,
            _ => SignatureStatus::Unknown,
        }
    }

    pub fn version_info(path: &Path) -> Option<VersionInfo> {
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        };
        let w = wide(path.as_os_str());
        let mut dummy = 0u32;
        let size = unsafe { GetFileVersionInfoSizeW(w.as_ptr(), &mut dummy) };
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if unsafe { GetFileVersionInfoW(w.as_ptr(), 0, size, buf.as_mut_ptr() as *mut c_void) } == 0 {
            return None;
        }

        let query = |sub: &str| -> Option<(*mut c_void, u32)> {
            let ws = wide(OsStr::new(sub));
            let mut ptr: *mut c_void = null_mut();
            let mut len = 0u32;
            let ok = unsafe { VerQueryValueW(buf.as_ptr() as *const c_void, ws.as_ptr(), &mut ptr, &mut len) };
            if ok == 0 || ptr.is_null() || len == 0 {
                None
            } else {
                Some((ptr, len))
            }
        };

        // Prefer the file's own translation; fall back to US English / Unicode.
        let mut langs: Vec<String> = Vec::new();
        if let Some((ptr, len)) = query("\\VarFileInfo\\Translation") {
            let pairs = unsafe { std::slice::from_raw_parts(ptr as *const u16, (len / 2) as usize) };
            for pair in pairs.chunks_exact(2) {
                langs.push(format!("{:04x}{:04x}", pair[0], pair[1]));
            }
        }
        langs.push("040904b0".into());
        langs.push("040904e4".into());

        let get = |key: &str| -> Option<String> {
            for lang in &langs {
                if let Some((ptr, len)) = query(&format!("\\StringFileInfo\\{lang}\\{key}")) {
                    let chars = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize) };
                    let end = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
                    let s = String::from_utf16_lossy(&chars[..end]).trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            None
        };

        Some(VersionInfo {
            company: get("CompanyName"),
            product: get("ProductName"),
            description: get("FileDescription"),
            original_filename: get("OriginalFilename"),
        })
    }

    pub fn zone_info(path: &Path) -> Option<ZoneInfo> {
        let mut s = path.as_os_str().to_os_string();
        s.push(":Zone.Identifier");
        let text = std::fs::read_to_string(PathBuf::from(s)).ok()?;
        let mut z = ZoneInfo::default();
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("ZoneId=") {
                z.zone = v.trim().parse().ok();
            } else if let Some(v) = line.strip_prefix("HostUrl=") {
                z.host_url = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("ReferrerUrl=") {
                z.referrer_url = Some(v.trim().to_string());
            }
        }
        Some(z)
    }

    /// Read the first `max` bytes of a named alternate stream.
    pub fn read_stream_head(path: &Path, stream: &str, max: usize) -> Option<Vec<u8>> {
        use std::io::Read;
        let mut s = path.as_os_str().to_os_string();
        s.push(":");
        s.push(stream);
        let mut f = std::fs::File::open(PathBuf::from(s)).ok()?;
        let mut buf = vec![0u8; max];
        let n = f.read(&mut buf).ok()?;
        buf.truncate(n);
        Some(buf)
    }

    /// Launch via the shell so installers/uninstallers can raise their own UAC prompt.
    pub fn shell_execute(file: &str, params: &str, verb: Option<&str>) -> anyhow::Result<()> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let wf = wide(OsStr::new(file));
        let wp = wide(OsStr::new(params));
        let wv = verb.map(|v| wide(OsStr::new(v)));
        let r = unsafe {
            ShellExecuteW(
                null_mut(),
                wv.as_ref().map(|v| v.as_ptr()).unwrap_or(std::ptr::null()),
                wf.as_ptr(),
                if params.is_empty() { std::ptr::null() } else { wp.as_ptr() },
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if r <= 32 {
            anyhow::bail!("Windows could not start '{file}' (ShellExecute code {r})");
        }
        Ok(())
    }

    pub fn reveal(path: &Path) -> anyhow::Result<()> {
        use std::os::windows::process::CommandExt;
        let target = if path.exists() { path.to_path_buf() } else { path.parent().unwrap_or(path).to_path_buf() };
        std::process::Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{}\"", target.display()))
            .spawn()?;
        Ok(())
    }

    pub fn relaunch_elevated(args: &str) -> anyhow::Result<()> {
        let exe = std::env::current_exe()?;
        shell_execute(&exe.to_string_lossy(), args, Some("runas"))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn attributes(_meta: &Metadata) -> u32 {
        0
    }
    pub fn is_hidden(_meta: &Metadata) -> bool {
        false
    }
    pub fn is_system(_meta: &Metadata) -> bool {
        false
    }
    pub fn is_cloud_placeholder(_meta: &Metadata) -> bool {
        false
    }
    pub fn fixed_drives() -> Vec<PathBuf> {
        vec![PathBuf::from("/")]
    }
    pub fn is_elevated() -> bool {
        std::env::var("USER").map(|u| u == "root").unwrap_or(false)
    }
    pub fn alternate_streams(_path: &Path) -> Vec<StreamInfo> {
        Vec::new()
    }
    pub fn signature_status(_path: &Path) -> SignatureStatus {
        SignatureStatus::Unknown
    }
    pub fn version_info(_path: &Path) -> Option<VersionInfo> {
        None
    }
    pub fn zone_info(_path: &Path) -> Option<ZoneInfo> {
        None
    }
    pub fn read_stream_head(_path: &Path, _stream: &str, _max: usize) -> Option<Vec<u8>> {
        None
    }
    pub fn shell_execute(file: &str, params: &str, _verb: Option<&str>) -> anyhow::Result<()> {
        std::process::Command::new(file).args(params.split_whitespace()).spawn()?;
        Ok(())
    }
    pub fn reveal(path: &Path) -> anyhow::Result<()> {
        let dir = path.parent().unwrap_or(path);
        let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
        std::process::Command::new(opener).arg(dir).spawn()?;
        Ok(())
    }
    pub fn relaunch_elevated(_args: &str) -> anyhow::Result<()> {
        anyhow::bail!("relaunching elevated is only supported on Windows")
    }
}

pub use imp::*;

/// A file is "hidden" on Windows by attribute and on Unix by a leading dot.
pub fn is_hidden_entry(path: &Path, meta: &Metadata) -> bool {
    if is_hidden(meta) {
        return true;
    }
    !cfg!(windows)
        && path
            .file_name()
            .map(|n| n.to_string_lossy().starts_with('.'))
            .unwrap_or(false)
}

pub fn is_benign_stream(name: &str) -> bool {
    let n = name.to_lowercase();
    BENIGN_STREAMS.iter().any(|b| n == *b) || n.starts_with("kaspersky") || n.starts_with("$kernel.")
}
