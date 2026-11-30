//! Scan orchestration: walk the file system in parallel, run every detector, then
//! gather registry-based results and enrich findings for review.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::allowlist::Allowlist;
use crate::detectors::hashdb::{sha256, HashDb};
use crate::detectors::heuristics::{self, FileCtx};
use crate::detectors::junk::JunkMatcher;
use crate::detectors::yara::{self, YaraEngine};
use crate::detectors::{duplicates, lnk};
use crate::finding::*;
use crate::knowledge;
use crate::locations::{dedupe_roots, locations};
use crate::platform;
use crate::util::{self, human_bytes, norm, now_secs, sniff, to_secs, Magic};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    /// Downloads, Desktop, Documents, AppData, temp folders and autostarts.
    Quick,
    /// Every fixed drive.
    Full,
    /// Only the folders given.
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub mode: ScanMode,
    /// Folders for a Custom scan (ignored otherwise).
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    pub threats: bool,
    pub junk: bool,
    pub startup: bool,
    pub programs: bool,
    pub large_files: bool,
    pub duplicates: bool,
    /// Scan NTFS alternate data streams for hidden executables.
    pub hidden_streams: bool,
    /// Files above this size are not read for content scanning.
    pub max_content_mb: u64,
    pub large_file_mb: u64,
    pub duplicate_min_kb: u64,
    #[serde(default)]
    pub exclude: Vec<PathBuf>,
}

impl ScanOptions {
    pub fn quick() -> Self {
        ScanOptions {
            mode: ScanMode::Quick,
            paths: Vec::new(),
            threats: true,
            junk: true,
            startup: true,
            programs: true,
            large_files: false,
            duplicates: false,
            hidden_streams: true,
            max_content_mb: 32,
            large_file_mb: 1024,
            duplicate_min_kb: 1024,
            exclude: Vec::new(),
        }
    }

    pub fn full() -> Self {
        ScanOptions { mode: ScanMode::Full, large_files: true, ..Self::quick() }
    }

    pub fn custom(paths: Vec<PathBuf>) -> Self {
        ScanOptions {
            mode: ScanMode::Custom,
            paths,
            startup: false,
            programs: false,
            large_files: true,
            duplicates: true,
            ..Self::quick()
        }
    }

    pub fn roots(&self) -> Vec<PathBuf> {
        match self.mode {
            ScanMode::Quick => locations().quick_scan_roots(),
            ScanMode::Full => platform::fixed_drives(),
            ScanMode::Custom => dedupe_roots(self.paths.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Preparing,
    Files,
    Duplicates,
    Startup,
    Programs,
    Reviewing,
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    pub phase: Phase,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub content_scanned: u64,
    pub findings: u64,
    pub errors: u64,
    pub current: String,
    pub elapsed_ms: u64,
}

/// Loaded detection content. Build once; reuse across scans.
pub struct Engine {
    pub hashes: HashDb,
    pub yara: YaraEngine,
    pub junk: JunkMatcher,
    pub info: EngineInfo,
}

impl Engine {
    /// Built-in rules plus anything in `%LOCALAPPDATA%\ByteCheck\{rules,hashes}`.
    pub fn load() -> anyhow::Result<Engine> {
        let l = locations();
        Self::load_from(&[l.user_rules_dir()], &[l.user_hashes_dir()])
    }

    pub fn load_from(rule_dirs: &[PathBuf], hash_dirs: &[PathBuf]) -> anyhow::Result<Engine> {
        let mut warnings = Vec::new();
        let mut hashes = HashDb::with_builtin();
        for d in hash_dirs {
            hashes.load_dir(d, &mut warnings);
        }
        let yara = YaraEngine::compile(rule_dirs, &mut warnings)?;
        let info = EngineInfo {
            yara_enabled: yara::enabled(),
            yara_rules: yara.rule_count,
            known_hashes: hashes.len(),
            warnings,
        };
        Ok(Engine { hashes, yara, junk: JunkMatcher::build(), info })
    }
}

struct Counters {
    files: AtomicU64,
    dirs: AtomicU64,
    bytes: AtomicU64,
    content: AtomicU64,
    findings: AtomicU64,
    errors: AtomicU64,
    hidden: AtomicU64,
    placeholders: AtomicU64,
    current: Mutex<String>,
}

#[derive(Default)]
struct JunkGroup {
    count: u64,
    bytes: u64,
    items: Vec<FileItem>,
}

#[derive(Default)]
struct Acc {
    findings: Vec<Finding>,
    junk: HashMap<usize, JunkGroup>,
    dup_candidates: Vec<FileItem>,
}

impl Acc {
    fn merge(mut self, other: Acc) -> Acc {
        self.findings.extend(other.findings);
        for (k, g) in other.junk {
            let e = self.junk.entry(k).or_default();
            e.count += g.count;
            e.bytes += g.bytes;
            e.items.extend(g.items);
        }
        self.dup_candidates.extend(other.dup_candidates);
        self
    }
}

const HEAD: usize = 4096;
/// Never hold more than this many member paths per junk group in memory.
const MAX_JUNK_ITEMS: usize = 200_000;

fn read_head(path: &Path) -> Option<Vec<u8>> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; HEAD];
    let mut n = 0;
    while n < HEAD {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return None,
        }
    }
    buf.truncate(n);
    Some(buf)
}

struct Ctx<'a> {
    opts: &'a ScanOptions,
    engine: &'a Engine,
    counters: &'a Counters,
    now: u64,
    own_exe: Option<String>,
}

fn process_file(ctx: &Ctx, acc: &mut Acc, path: &Path, meta: &std::fs::Metadata) {
    let c = ctx.counters;
    let n = c.files.fetch_add(1, Ordering::Relaxed);
    let size = meta.len();
    c.bytes.fetch_add(size, Ordering::Relaxed);
    if n % 97 == 0 {
        if let Ok(mut cur) = c.current.try_lock() {
            *cur = path.display().to_string();
        }
    }
    let hidden = platform::is_hidden_entry(path, meta);
    if hidden {
        c.hidden.fetch_add(1, Ordering::Relaxed);
    }
    let modified = to_secs(meta.modified());
    let placeholder = platform::is_cloud_placeholder(meta);

    // --- junk
    if ctx.opts.junk {
        if let Some(idx) = ctx.engine.junk.match_file(path, modified, ctx.now) {
            let g = acc.junk.entry(idx).or_default();
            g.count += 1;
            g.bytes += size;
            if g.items.len() < MAX_JUNK_ITEMS {
                g.items.push(FileItem { path: path.to_path_buf(), size, modified });
            }
        }
    }

    // --- space
    if ctx.opts.large_files && size >= ctx.opts.large_file_mb * 1024 * 1024 {
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let mut f = Finding::new(Category::LargeFile, Severity::Info, "large.file", format!("{name} ({})", human_bytes(size)))
            .with_path(path);
        f.size_bytes = size;
        f.hidden = hidden;
        f.evidence.push(format!("{} on disk", human_bytes(size)));
        if let Some(m) = modified {
            let days = ctx.now.saturating_sub(m) / 86_400;
            f.evidence.push(format!("Last modified {days} day(s) ago"));
        }
        f.file_info = Some(FileInfo { modified, ..Default::default() });
        acc.findings.push(f);
    }
    if ctx.opts.duplicates && size >= ctx.opts.duplicate_min_kb * 1024 && !placeholder {
        acc.dup_candidates.push(FileItem { path: path.to_path_buf(), size, modified });
    }

    if !ctx.opts.threats {
        return;
    }
    if placeholder {
        c.placeholders.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if let Some(own) = &ctx.own_exe {
        if norm(path) == *own {
            return;
        }
    }

    // --- hidden alternate data streams
    if ctx.opts.hidden_streams && cfg!(windows) {
        for s in platform::alternate_streams(path) {
            if platform::is_benign_stream(&s.name) || s.size < 2 {
                continue;
            }
            if let Some(head) = platform::read_stream_head(path, &s.name, HEAD) {
                if let Some(f) = heuristics::assess_stream(path, &s.name, s.size, &head) {
                    acc.findings.push(f);
                }
            }
        }
    }

    // --- content
    let ext = util::extension_lower(path);
    let max = ctx.opts.max_content_mb * 1024 * 1024;
    if size == 0 || size > max {
        return;
    }
    let Some(head) = read_head(path) else {
        c.errors.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let magic = sniff(&head);
    let interesting = util::is_content_ext(&ext) || matches!(magic, Magic::Pe | Magic::Lnk);
    if !interesting {
        return;
    }
    let data = if (size as usize) <= head.len() {
        head
    } else {
        match std::fs::read(path) {
            Ok(d) => d,
            Err(_) => {
                c.errors.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    };
    c.content.fetch_add(1, Ordering::Relaxed);
    let digest = sha256(&data);
    let digest_hex = hex::encode(digest);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();

    // Hash and YARA results for the same file become one finding.
    let mut threat: Option<Finding> = None;
    if ctx.engine.hashes.contains(&digest) {
        let mut f = Finding::new(Category::Threat, Severity::Critical, "hash.known_malware", format!("Known malware: {name}"))
            .with_path(path)
            .evidence("SHA-256 matches an entry in the known-malware hash list");
        f.score = 100;
        threat = Some(f);
    }
    let matches = ctx.engine.yara.scan(&data);
    if !matches.is_empty() {
        let f = threat.get_or_insert_with(|| {
            let top = matches.iter().max_by_key(|m| m.severity).expect("non-empty");
            let category =
                if matches.iter().any(|m| m.category == Category::Threat) { Category::Threat } else { Category::Suspicious };
            let label = if category == Category::Threat { "Malicious pattern" } else { "Suspicious pattern" };
            let mut f = Finding::new(category, top.severity, top.rule_id(), format!("{label}: {name}")).with_path(path);
            f.score = 70;
            f
        });
        for m in &matches {
            f.evidence.push(match &m.description {
                Some(d) => format!("YARA rule {} matched: {d}", m.rule),
                None => format!("YARA rule {} matched", m.rule),
            });
        }
    }
    if let Some(mut f) = threat {
        f.sha256 = Some(digest_hex);
        f.size_bytes = size;
        f.hidden = hidden;
        if hidden {
            f.evidence.push("The file is marked hidden".into());
        }
        acc.findings.push(f);
    } else {
        let location = locations().classify(path);
        let fctx = FileCtx {
            path,
            size,
            hidden,
            system: platform::is_system(meta),
            magic,
            location,
            data: Some(&data),
        };
        let a = heuristics::assess(&fctx);
        if let Some(mut f) = a.finding {
            f.sha256 = Some(digest_hex);
            f.file_info = Some(FileInfo { signature: a.signature, entropy: a.entropy, ..Default::default() });
            if magic == Magic::Lnk {
                if let Some(info) = lnk::parse(&data) {
                    f.evidence.push(format!("Shortcut runs: {}", info.command_line()));
                }
            }
            acc.findings.push(f);
        }
    }
}

fn junk_findings(engine: &Engine, groups: HashMap<usize, JunkGroup>) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, g) in groups {
        if g.count == 0 {
            continue;
        }
        let rule = engine.junk.rule(idx);
        let mut f = Finding::new(
            Category::Junk,
            Severity::Info,
            rule.id,
            format!("{} — {} in {} file(s)", rule.title, human_bytes(g.bytes), g.count),
        );
        f.size_bytes = g.bytes;
        f.file_count = g.count;
        if rule.min_age_days > 0 {
            f.evidence.push(format!("Only files untouched for at least {} day(s) are included", rule.min_age_days));
        }
        if !rule.permanent {
            f.evidence.push("Files go to the Recycle Bin, so this can be undone".into());
        }
        if g.items.len() < g.count as usize {
            f.evidence.push(format!("Showing the first {} files", g.items.len()));
        }
        let mut items = g.items;
        items.sort_by(|a, b| b.size.cmp(&a.size));
        f.path = common_parent(&items);
        f.items = items;
        f.assign_default_actions();
        if !rule.permanent {
            f.actions = vec![ActionKind::Recycle, ActionKind::Ignore];
            f.recommended = Some(ActionKind::Recycle);
        }
        out.push(f);
    }
    out
}

fn common_parent(items: &[FileItem]) -> Option<PathBuf> {
    let mut iter = items.iter();
    let mut prefix: PathBuf = iter.next()?.path.parent()?.to_path_buf();
    for i in iter.take(5000) {
        while !i.path.starts_with(&prefix) {
            prefix = prefix.parent()?.to_path_buf();
        }
    }
    Some(prefix)
}

/// Fill in who made the file, where it came from and whether it is signed.
fn enrich(f: &mut Finding) {
    let Some(path) = f.path.clone() else { return };
    if !path.is_file() {
        return;
    }
    let mut info = f.file_info.take().unwrap_or_default();
    if let Ok(meta) = std::fs::metadata(&path) {
        info.modified = info.modified.or(to_secs(meta.modified()));
        info.created = to_secs(meta.created());
    }
    if let Some(v) = platform::version_info(&path) {
        info.company = v.company;
        info.product = v.product;
        info.description = v.description;
        info.original_filename = v.original_filename;
    }
    let is_pe = std::fs::File::open(&path)
        .ok()
        .and_then(|mut fh| {
            let mut b = [0u8; 2];
            fh.read_exact(&mut b).ok().map(|_| &b == b"MZ")
        })
        .unwrap_or(false);
    if info.signature.is_none() && is_pe {
        info.signature = Some(platform::signature_status(&path));
    }
    if let Some(z) = platform::zone_info(&path) {
        info.zone = z.zone;
        info.origin_url = z.host_url.clone();
        info.referrer_url = z.referrer_url.clone();
        if let Some(url) = &z.host_url {
            f.evidence.push(format!("Downloaded from {url}"));
        }
    }
    if let (Some(orig), Some(name)) = (&info.original_filename, path.file_name()) {
        let name = name.to_string_lossy().to_string();
        if is_pe && !orig.is_empty() && !orig.eq_ignore_ascii_case(&name) {
            f.evidence.push(format!("Its publisher built it as \"{orig}\", but it has been renamed to \"{name}\""));
        }
    }
    f.file_info = Some(info);
}

fn finalize(mut findings: Vec<Finding>, allow: &Allowlist) -> Vec<Finding> {
    findings.retain(|f| !allow.contains(f));
    for f in findings.iter_mut() {
        if f.actions.is_empty() {
            f.assign_default_actions();
        }
        if f.explanation.is_none() {
            f.explanation = knowledge::explain(&f.rule_id);
        }
    }
    findings.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then(b.severity.cmp(&a.severity))
            .then(b.size_bytes.cmp(&a.size_bytes))
            .then(a.title.cmp(&b.title))
    });
    for (i, f) in findings.iter_mut().enumerate() {
        f.id = i as u64 + 1;
    }
    findings
}

/// Run a scan. `progress` is called about four times a second from a helper thread.
pub fn run(
    opts: &ScanOptions,
    engine: &Engine,
    progress: &(dyn Fn(&Progress) + Sync),
    cancel: &AtomicBool,
) -> anyhow::Result<ScanReport> {
    let started = Instant::now();
    let started_at = now_secs();
    let roots = opts.roots();
    if roots.is_empty() {
        anyhow::bail!("none of the folders to scan exist");
    }
    let counters = Counters {
        files: AtomicU64::new(0),
        dirs: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        content: AtomicU64::new(0),
        findings: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        hidden: AtomicU64::new(0),
        placeholders: AtomicU64::new(0),
        current: Mutex::new(String::new()),
    };
    let phase = Mutex::new(Phase::Preparing);
    let skipped: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let done = AtomicBool::new(false);

    let l = locations();
    let mut excluded: Vec<String> = opts.exclude.iter().map(|p| util::dir_prefix(p)).collect();
    excluded.push(util::dir_prefix(&l.quarantine_dir()));
    if let Some(w) = &l.windir {
        // Component store: hundreds of thousands of hard-linked OS files.
        excluded.push(util::dir_prefix(&w.join("WinSxS")));
    }
    let ctx = Ctx {
        opts,
        engine,
        counters: &counters,
        now: now_secs(),
        own_exe: std::env::current_exe().ok().map(|p| norm(&p)),
    };

    let snapshot = |counters: &Counters| Progress {
        phase: *phase.lock().unwrap(),
        files: counters.files.load(Ordering::Relaxed),
        dirs: counters.dirs.load(Ordering::Relaxed),
        bytes: counters.bytes.load(Ordering::Relaxed),
        content_scanned: counters.content.load(Ordering::Relaxed),
        findings: counters.findings.load(Ordering::Relaxed),
        errors: counters.errors.load(Ordering::Relaxed),
        current: counters.current.lock().map(|c| c.clone()).unwrap_or_default(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    };

    let mut findings: Vec<Finding> = Vec::new();
    std::thread::scope(|s| {
        s.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                progress(&snapshot(&counters));
                std::thread::sleep(Duration::from_millis(250));
            }
        });

        *phase.lock().unwrap() = Phase::Files;
        let excluded_ref: &Vec<String> = &excluded;
        let walker = roots.iter().flat_map(move |root| {
            WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_entry(move |e| {
                    if e.depth() == 0 || !e.file_type().is_dir() {
                        return true;
                    }
                    let p = util::dir_prefix(e.path());
                    let name = e.file_name().to_string_lossy().to_lowercase();
                    name != "system volume information" && !excluded_ref.iter().any(|x| p.starts_with(x.as_str()))
                })
        });
        let acc = walker
            .take_while(|_| !cancel.load(Ordering::Relaxed))
            .filter_map(|r| match r {
                Ok(e) => Some(e),
                Err(e) => {
                    counters.errors.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut sk) = skipped.lock() {
                        if sk.len() < 200 {
                            let p = e.path().map(|p| p.display().to_string()).unwrap_or_default();
                            let why = e
                                .io_error()
                                .map(crate::quarantine::friendly_io_error)
                                .unwrap_or_else(|| e.to_string());
                            sk.push(format!("{p}: {why}"));
                        }
                    }
                    None
                }
            })
            .par_bridge()
            .fold(Acc::default, |mut acc, entry| {
                if cancel.load(Ordering::Relaxed) {
                    return acc;
                }
                if entry.file_type().is_dir() {
                    counters.dirs.fetch_add(1, Ordering::Relaxed);
                    return acc;
                }
                if !entry.file_type().is_file() {
                    return acc; // links and other reparse points are not followed
                }
                let Ok(meta) = entry.metadata() else {
                    counters.errors.fetch_add(1, Ordering::Relaxed);
                    return acc;
                };
                let before = acc.findings.len();
                process_file(&ctx, &mut acc, entry.path(), &meta);
                counters.findings.fetch_add((acc.findings.len() - before) as u64, Ordering::Relaxed);
                acc
            })
            .reduce(Acc::default, Acc::merge);

        findings = acc.findings;
        findings.extend(junk_findings(engine, acc.junk));

        if opts.duplicates && !cancel.load(Ordering::Relaxed) {
            *phase.lock().unwrap() = Phase::Duplicates;
            findings.extend(duplicates::find(acc.dup_candidates, cancel));
        }

        #[cfg(windows)]
        {
            if opts.startup && !cancel.load(Ordering::Relaxed) {
                *phase.lock().unwrap() = Phase::Startup;
                findings.extend(crate::detectors::persistence::scan());
            }
            if opts.programs && !cancel.load(Ordering::Relaxed) {
                *phase.lock().unwrap() = Phase::Programs;
                findings.extend(crate::detectors::programs::scan());
            }
        }

        *phase.lock().unwrap() = Phase::Reviewing;
        counters.findings.store(findings.len() as u64, Ordering::Relaxed);
        findings
            .par_iter_mut()
            .filter(|f| matches!(f.category, Category::Threat | Category::Suspicious | Category::Startup))
            .for_each(enrich);

        *phase.lock().unwrap() = Phase::Done;
        progress(&snapshot(&counters));
        done.store(true, Ordering::Relaxed);
    });

    let allow = Allowlist::load_default();
    let findings = finalize(findings, &allow);
    let stats = ScanStats {
        files_seen: counters.files.load(Ordering::Relaxed),
        dirs_seen: counters.dirs.load(Ordering::Relaxed),
        bytes_seen: counters.bytes.load(Ordering::Relaxed),
        content_scanned: counters.content.load(Ordering::Relaxed),
        hidden_files: counters.hidden.load(Ordering::Relaxed),
        cloud_placeholders_skipped: counters.placeholders.load(Ordering::Relaxed),
        access_errors: counters.errors.load(Ordering::Relaxed),
        elapsed_ms: started.elapsed().as_millis() as u64,
    };
    Ok(ScanReport {
        findings,
        stats,
        roots,
        started_at,
        finished_at: now_secs(),
        elevated: platform::is_elevated(),
        cancelled: cancel.load(Ordering::Relaxed),
        skipped: skipped.into_inner().unwrap_or_default(),
        engine: engine.info.clone(),
    })
}
