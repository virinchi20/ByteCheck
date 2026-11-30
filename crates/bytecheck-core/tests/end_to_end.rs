//! Scans a temporary folder seeded with harmless look-alikes and checks the whole
//! pipeline: detection, explanation, quarantine and restore.

use std::sync::atomic::AtomicBool;

use bytecheck_core::detectors::hashdb::sha256;
use bytecheck_core::{Category, Engine, Quarantine, ScanOptions};

#[test]
fn scan_explain_quarantine_restore() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. A file whose hash we add to the known-bad list.
    let hash_hit = root.join("known-bad.bin");
    let hash_data = b"pretend this is malware; it is just bytes".to_vec();
    std::fs::write(&hash_hit, &hash_data).unwrap();
    let hash_dir = tempfile::tempdir().unwrap();
    std::fs::write(hash_dir.path().join("list.txt"), hex::encode(sha256(&hash_data))).unwrap();
    // .bin is not a content extension; give it one that is.
    let hash_hit_exe = root.join("known-bad.scr");
    std::fs::rename(&hash_hit, &hash_hit_exe).unwrap();

    // 2. The YARA test marker.
    let marker = bytecheck_core::write_test_file(root).unwrap();

    // 3. A double-extension script.
    let double = root.join("invoice.pdf.js");
    std::fs::write(&double, b"// harmless").unwrap();

    // 4. A clean document.
    std::fs::write(root.join("notes.txt"), b"nothing to see").unwrap();

    let engine = Engine::load_from(&[], &[hash_dir.path().to_path_buf()]).unwrap();
    let mut opts = ScanOptions::custom(vec![root.to_path_buf()]);
    opts.duplicates = false;
    let report = bytecheck_core::scan::run(&opts, &engine, &|_| {}, &AtomicBool::new(false)).unwrap();

    let find = |p: &std::path::Path| report.findings.iter().find(|f| f.path.as_deref() == Some(p));

    let h = find(&hash_hit_exe).expect("hash match should be reported");
    assert_eq!(h.category, Category::Threat);
    assert_eq!(h.rule_id, "hash.known_malware");
    assert!(h.explanation.is_some(), "every finding needs an explanation");

    if cfg!(feature = "yara") {
        let m = find(&marker).expect("test marker should be reported");
        assert_eq!(m.category, Category::Threat);
        assert!(m.rule_id.ends_with("ByteCheck_Test_Marker"), "rule was {}", m.rule_id);
    }

    let d = find(&double).expect("double extension should be reported");
    assert_eq!(d.rule_id, "heur.double_extension");

    assert!(find(&root.join("notes.txt")).is_none(), "clean files must not be flagged");
    assert!(report.findings.iter().all(|f| f.explanation.is_some()));
    assert!(report.findings.iter().all(|f| !f.actions.is_empty()));

    // Quarantine and restore the double-extension script.
    let qdir = tempfile::tempdir().unwrap();
    let q = Quarantine::open(qdir.path()).unwrap();
    let out = bytecheck_core::actions::quarantine(d, &q).unwrap();
    assert_eq!(out.succeeded, 1);
    assert!(!double.exists());
    let entries = q.list().unwrap();
    assert_eq!(entries.len(), 1);
    q.restore(&entries[0].id).unwrap();
    assert!(double.exists());
}

#[test]
fn binaries_do_not_contain_the_marker() {
    // The rules and the marker helper must never put the literal marker in a binary.
    let rules = bytecheck_core::detectors::yara::BUILTIN_RULES;
    assert!(!rules.contains(&bytecheck_core::test_marker()));
}
