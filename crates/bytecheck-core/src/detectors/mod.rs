pub mod duplicates;
pub mod hashdb;
pub mod heuristics;
pub mod junk;
pub mod lnk;
pub mod yara;

#[cfg(windows)]
pub mod persistence;
#[cfg(windows)]
pub mod programs;
