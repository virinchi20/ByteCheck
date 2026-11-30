//! Duplicate detection: group by size, then by a cheap partial hash, then confirm
//! with a full SHA-256. Only files at or above a minimum size are considered.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::finding::{Category, FileItem, Finding, Severity};
use crate::util::human_bytes;

const PARTIAL: u64 = 64 * 1024;

fn partial_hash(path: &PathBuf, size: u64) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    h.update(size.to_le_bytes());
    let mut buf = vec![0u8; PARTIAL as usize];
    let n = f.read(&mut buf).ok()?;
    h.update(&buf[..n]);
    if size > PARTIAL * 2 {
        f.seek(SeekFrom::End(-(PARTIAL as i64))).ok()?;
        let n = f.read(&mut buf).ok()?;
        h.update(&buf[..n]);
    }
    Some(h.finalize().into())
}

pub fn full_hash(path: &PathBuf) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().into())
}

fn regroup<F>(groups: Vec<Vec<FileItem>>, cancel: &AtomicBool, key: F) -> Vec<Vec<FileItem>>
where
    F: Fn(&FileItem) -> Option<[u8; 32]> + Sync,
{
    groups
        .into_par_iter()
        .flat_map_iter(|group| {
            let mut by: HashMap<[u8; 32], Vec<FileItem>> = HashMap::new();
            if !cancel.load(Ordering::Relaxed) {
                for item in group {
                    if let Some(k) = key(&item) {
                        by.entry(k).or_default().push(item);
                    }
                }
            }
            by.into_values().filter(|g| g.len() > 1)
        })
        .collect()
}

pub fn find(candidates: Vec<FileItem>, cancel: &AtomicBool) -> Vec<Finding> {
    let mut by_size: HashMap<u64, Vec<FileItem>> = HashMap::new();
    for c in candidates {
        by_size.entry(c.size).or_default().push(c);
    }
    let groups: Vec<Vec<FileItem>> = by_size.into_values().filter(|g| g.len() > 1).collect();
    let groups = regroup(groups, cancel, |i| partial_hash(&i.path, i.size));
    let groups = regroup(groups, cancel, |i| full_hash(&i.path));

    groups
        .into_iter()
        .map(|mut items| {
            // Oldest first: most likely the original.
            items.sort_by_key(|i| (i.modified.unwrap_or(u64::MAX), i.path.clone()));
            let size = items[0].size;
            let n = items.len() as u64;
            let name = items[0]
                .path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let mut f = Finding::new(
                Category::Duplicate,
                Severity::Info,
                "duplicate.files",
                format!("{n} identical copies of {name}"),
            );
            f.path = Some(items[0].path.clone());
            f.size_bytes = size * (n - 1);
            f.file_count = n;
            f.evidence.push(format!(
                "{n} files with identical contents ({} each); removing the extra copies frees {}",
                human_bytes(size),
                human_bytes(size * (n - 1))
            ));
            f.evidence.push("The oldest copy is listed first and is unselected by default".into());
            f.items = items;
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_identical_files_only() {
        let dir = tempfile::tempdir().unwrap();
        let data = vec![7u8; 300 * 1024];
        let mut other = data.clone();
        other[150 * 1024] = 8; // same size, same head/tail, different middle
        let paths: Vec<PathBuf> = ["a.bin", "b.bin", "c.bin"].iter().map(|n| dir.path().join(n)).collect();
        std::fs::write(&paths[0], &data).unwrap();
        std::fs::write(&paths[1], &data).unwrap();
        std::fs::write(&paths[2], &other).unwrap();
        let items = paths
            .iter()
            .map(|p| FileItem { path: p.clone(), size: data.len() as u64, modified: None })
            .collect();
        let found = find(items, &AtomicBool::new(false));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].file_count, 2);
    }
}
