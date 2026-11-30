use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn to_secs(t: std::io::Result<SystemTime>) -> Option<u64> {
    t.ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Lower-case, backslash-separated form of a path for case-insensitive prefix checks.
pub fn norm(p: &Path) -> String {
    let s = p.to_string_lossy().to_lowercase();
    if cfg!(windows) {
        s.replace('/', "\\")
    } else {
        s
    }
}

/// Normalised directory prefix with a trailing separator, so `c:\windows\` does
/// not match `c:\windowsapps`.
pub fn dir_prefix(p: &Path) -> String {
    let mut s = norm(p);
    let sep = if cfg!(windows) { '\\' } else { '/' };
    if !s.ends_with(sep) {
        s.push(sep);
    }
    s
}

/// Shannon entropy in bits per byte (0.0 – 8.0). Packed or encrypted code is close to 8.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Magic {
    /// Windows PE executable / DLL / driver.
    Pe,
    /// Windows shortcut (.lnk).
    Lnk,
    Elf,
    Other,
}

pub fn sniff(head: &[u8]) -> Magic {
    if head.len() >= 2 && &head[..2] == b"MZ" {
        // Confirm a PE header when it is within the sniffed window; tolerate short reads.
        if head.len() >= 0x40 {
            let off = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
            if off + 4 <= head.len() {
                return if &head[off..off + 4] == b"PE\0\0" { Magic::Pe } else { Magic::Other };
            }
        }
        return Magic::Pe;
    }
    if head.len() >= 20 && head[..4] == [0x4c, 0, 0, 0] && head[4..8] == [0x01, 0x14, 0x02, 0x00] {
        return Magic::Lnk;
    }
    if head.len() >= 4 && &head[..4] == b"\x7fELF" {
        return Magic::Elf;
    }
    Magic::Other
}

pub fn extension_lower(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// Extensions Windows will execute directly or via a built-in script host.
pub const EXECUTABLE_EXTS: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "sys", "cpl", "ocx", "msi", "msp", "drv", "efi",
];
pub const SCRIPT_EXTS: &[&str] = &[
    "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "reg", "scf",
];
/// Other formats worth hashing and pattern-scanning.
pub const CONTENT_EXTS: &[&str] = &[
    "lnk", "jar", "docm", "xlsm", "pptm", "dotm", "xlam", "iso", "img", "vhd", "vhdx", "zip", "7z",
    "rar", "cab", "chm", "url", "library-ms", "settingcontent-ms", "appref-ms", "msc", "xll",
];
/// Document/media extensions under which an executable is deceptive.
pub const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "odt", "jpg", "jpeg",
    "png", "gif", "bmp", "webp", "heic", "mp3", "mp4", "m4a", "wav", "avi", "mkv", "mov", "wmv",
    "html", "htm",
];

pub fn is_executable_ext(ext: &str) -> bool {
    EXECUTABLE_EXTS.contains(&ext)
}
pub fn is_script_ext(ext: &str) -> bool {
    SCRIPT_EXTS.contains(&ext)
}
pub fn is_content_ext(ext: &str) -> bool {
    is_executable_ext(ext) || is_script_ext(ext) || CONTENT_EXTS.contains(&ext)
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Expand `%VAR%` references using the current environment (Windows-style).
pub fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[]), 0.0);
        assert!(entropy(&[7u8; 1000]) < 0.01);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn sniff_detects_pe_and_lnk() {
        let mut pe = vec![0u8; 0x100];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(sniff(&pe), Magic::Pe);
        assert_eq!(sniff(b"hello world"), Magic::Other);
        let mut lnk = vec![0u8; 0x4c];
        lnk[..8].copy_from_slice(&[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0x00]);
        assert_eq!(sniff(&lnk), Magic::Lnk);
    }

    #[test]
    fn env_expansion_leaves_unknown_vars() {
        std::env::set_var("BYTECHECK_TEST_VAR", "x");
        assert_eq!(expand_env("a%BYTECHECK_TEST_VAR%b"), "axb");
        assert_eq!(expand_env("%NOPE_NOT_SET_123%\\y"), "%NOPE_NOT_SET_123%\\y");
        assert_eq!(expand_env("100%"), "100%");
    }
}
