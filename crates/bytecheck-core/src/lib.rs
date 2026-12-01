//! ByteCheck core: find malicious, suspicious and unneeded files and software, explain
//! each finding, and remove things reversibly.
//!
//! ```no_run
//! use std::sync::atomic::AtomicBool;
//! let engine = bytecheck_core::Engine::load().unwrap();
//! let opts = bytecheck_core::ScanOptions::quick();
//! let report = bytecheck_core::scan::run(&opts, &engine, &|_p| {}, &AtomicBool::new(false)).unwrap();
//! for f in &report.findings {
//!     println!("[{}] {}", f.severity.label(), f.title);
//! }
//! ```

pub mod actions;
pub mod allowlist;
pub mod detectors;
pub mod finding;
pub mod knowledge;
pub mod locations;
pub mod platform;
pub mod quarantine;
pub mod scan;
pub mod util;

pub use finding::{ActionKind, Category, Finding, FindingStatus, ScanReport, Severity};
pub use quarantine::Quarantine;
pub use scan::{Engine, Progress, ScanMode, ScanOptions};

/// Text that the built-in `ByteCheck_Test_Marker` rule detects. Assembled at run time
/// so ByteCheck's own binaries never contain the marker and never flag themselves.
pub fn test_marker() -> String {
    let parts = ["BYTECHECK", "-TEST-", "MARKER", "-7F3A9C"];
    parts.concat()
}

/// Write a harmless file that ByteCheck reports as a threat, for trying out the
/// scan → quarantine → restore flow without real malware.
pub fn write_test_file(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir)?;
    // The folder sits in %TEMP%; another program could pre-create it as a link to
    // somewhere sensitive. Refuse to write through it.
    let is_link = std::fs::symlink_metadata(dir).map(|m| m.file_type().is_symlink()).unwrap_or(true);
    if is_link {
        return Err(std::io::Error::other(format!("{} is a link, not a folder; refusing to write there", dir.display())));
    }
    platform::verify_dir(dir).map_err(std::io::Error::other)?;
    let p = dir.join("bytecheck-test-file.ps1");
    std::fs::write(
        &p,
        format!(
            "# This file is harmless. It exists to test ByteCheck.\r\n# {}\r\nWrite-Output 'hello'\r\n",
            test_marker()
        ),
    )?;
    Ok(p)
}
