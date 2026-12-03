use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use bytecheck_core::actions::{self, DefenderVerdict};
use bytecheck_core::finding::{Category, Finding, FindingStatus, ScanReport, Severity};
use bytecheck_core::util::human_bytes;
use bytecheck_core::{knowledge, locations::locations, Engine, Quarantine, ScanOptions};
use bytecheck_deps::{DepFinding, DepsOptions, Fix, Kind as DepKind, OsvClient, Phase, Severity as DepSeverity};
use clap::{Args, Parser, Subcommand};
use console::style;
use indicatif::{ProgressBar, ProgressStyle};

#[derive(Parser)]
#[command(name = "bytecheck", version, about = "Find malicious, suspicious and unneeded files and software, with an explanation for every finding")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan the computer or specific folders.
    Scan(ScanArgs),
    /// Manage quarantined items.
    #[command(subcommand)]
    Quarantine(QCmd),
    /// List installed programs (flagged ones by default).
    Programs {
        /// Show every installed program, not only flagged ones.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// List programs that start automatically.
    Startup {
        #[arg(long)]
        json: bool,
    },
    /// Explain a rule, e.g. `bytecheck explain heur.double_extension`.
    Explain { rule_id: Option<String> },
    /// Ask Microsoft Defender for a second opinion on one file.
    Defender { file: PathBuf },
    /// Show loaded detection rules and where to add your own.
    Rules,
    /// Write a harmless file that ByteCheck reports, to test the whole flow.
    Selftest { dir: Option<PathBuf> },
    /// Check a codebase's libraries for malicious and vulnerable versions, and get the
    /// version to update to. Sends package names and versions to OSV.dev.
    Deps(DepsArgs),
}

#[derive(Args)]
struct DepsArgs {
    /// Project folder or lockfile to check (default: the current folder).
    path: Option<PathBuf>,
    /// Leave out packages used only for development (tests, build tools).
    #[arg(long)]
    no_dev: bool,
    /// Hide notices (unmaintained or unsound packages that aren't vulnerabilities).
    #[arg(long)]
    no_notices: bool,
    /// Exit with code 1 if a vulnerable package is at least this severe: low, medium, high,
    /// critical, or none. Malicious packages always count.
    #[arg(long, default_value = "low")]
    fail_on: String,
    /// Show every advisory and the plain-language explanation.
    #[arg(long)]
    explain: bool,
    /// Write the full report as JSON to this file. Use - for standard output (nothing else is printed).
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Args)]
struct ScanArgs {
    /// Folders to scan. Omit for a Quick scan.
    paths: Vec<PathBuf>,
    /// Scan every fixed drive (slow; run as administrator for full coverage).
    #[arg(long, conflicts_with = "paths")]
    full: bool,
    /// Skip malware and suspicious-file detection (hashes, YARA, heuristics).
    #[arg(long)]
    no_threats: bool,
    /// Skip junk-file detection.
    #[arg(long)]
    no_junk: bool,
    /// Skip startup items (Run keys, Startup folders, services, Winlogon, IFEO).
    #[arg(long)]
    no_startup: bool,
    /// Skip the installed-programs list.
    #[arg(long)]
    no_programs: bool,
    /// Skip NTFS alternate-data-stream checks.
    #[arg(long)]
    no_streams: bool,
    /// Report files larger than --large-mb.
    #[arg(long)]
    large_files: bool,
    #[arg(long, default_value_t = 1024)]
    large_mb: u64,
    /// Look for duplicate files (on by default for folder scans).
    #[arg(long)]
    duplicates: bool,
    /// Do not read files larger than this for content scanning.
    #[arg(long, default_value_t = 32)]
    max_size_mb: u64,
    /// Hide findings below this severity (info, low, medium, high, critical).
    #[arg(long, default_value = "low")]
    min_severity: String,
    /// Include the plain-language explanation under each finding.
    #[arg(long)]
    explain: bool,
    /// Write the full report as JSON.
    #[arg(long)]
    json: Option<PathBuf>,
    /// After the scan, quarantine everything in the Threats category.
    #[arg(long)]
    quarantine_threats: bool,
    /// After the scan, clean junk files.
    #[arg(long)]
    clean_junk: bool,
    /// Do not ask for confirmation before acting.
    #[arg(long, short)]
    yes: bool,
}

#[derive(Subcommand)]
enum QCmd {
    /// List quarantined items.
    List,
    /// Put a file in quarantine.
    Add { file: PathBuf },
    /// Restore an item to where it came from.
    Restore { id: String },
    /// Permanently delete a quarantined item.
    Purge { id: String },
}

/// Exit codes: 0 success, 1 `deps` found packages at or above --fail-on, 2 error.
fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("{} {e:#}", style("error:").red().bold());
            std::process::exit(2);
        }
    }
}

fn run(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Cmd::Deps(a) => deps(a),
        other => run_other(other).map(|_| 0),
    }
}

fn run_other(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Deps(_) => unreachable!(),
        Cmd::Scan(a) => scan(a),
        Cmd::Quarantine(q) => quarantine(q),
        Cmd::Programs { all, json } => programs(all, json),
        Cmd::Startup { json } => startup(json),
        Cmd::Explain { rule_id } => explain(rule_id),
        Cmd::Defender { file } => defender(&file),
        Cmd::Rules => rules(),
        Cmd::Selftest { dir } => {
            let dir = dir.unwrap_or_else(|| std::env::temp_dir().join("bytecheck-selftest"));
            let p = bytecheck_core::write_test_file(&dir)?;
            println!("Wrote harmless test file {}", p.display());
            println!("Now run: bytecheck scan \"{}\"", dir.display());
            Ok(())
        }
    }
}

fn sev_style(s: Severity) -> console::StyledObject<&'static str> {
    let label = match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH    ",
        Severity::Medium => "MEDIUM  ",
        Severity::Low => "LOW     ",
        Severity::Info => "INFO    ",
    };
    match s {
        Severity::Critical | Severity::High => style(label).red().bold(),
        Severity::Medium => style(label).yellow().bold(),
        Severity::Low => style(label).cyan(),
        Severity::Info => style(label).dim(),
    }
}

fn confirm(prompt: &str, yes: bool) -> bool {
    if yes {
        return true;
    }
    print!("{prompt} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

fn load_engine() -> Result<Engine> {
    let engine = Engine::load()?;
    for w in &engine.info.warnings {
        eprintln!("{} {w}", style("warning:").yellow());
    }
    Ok(engine)
}

fn scan(a: ScanArgs) -> Result<()> {
    let min = Severity::parse(&a.min_severity).context("unknown --min-severity")?;
    let mut opts = if a.full {
        ScanOptions::full()
    } else if a.paths.is_empty() {
        ScanOptions::quick()
    } else {
        ScanOptions::custom(a.paths.clone())
    };
    opts.threats = !a.no_threats;
    opts.junk = !a.no_junk;
    if a.no_startup {
        opts.startup = false;
    }
    if a.no_programs {
        opts.programs = false;
    }
    opts.hidden_streams = !a.no_streams;
    opts.large_files |= a.large_files;
    opts.large_file_mb = a.large_mb;
    opts.duplicates |= a.duplicates;
    opts.max_content_mb = a.max_size_mb;

    let engine = load_engine()?;
    let roots = opts.roots();
    let mode = match opts.mode {
        bytecheck_core::ScanMode::Quick => "Quick scan",
        bytecheck_core::ScanMode::Full => "Full scan",
        bytecheck_core::ScanMode::Custom => "Folder scan",
    };
    println!(
        "{} {} — {mode} of {} location(s){}",
        style("ByteCheck").bold(),
        env!("CARGO_PKG_VERSION"),
        roots.len(),
        if bytecheck_core::platform::is_elevated() { "" } else { " (not elevated: some system folders will be skipped)" }
    );
    for r in &roots {
        println!("  {}", style(r.display()).dim());
    }

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let c = cancel.clone();
        let _ = ctrlc_handler(move || c.store(true, Ordering::Relaxed));
    }
    let pb = ProgressBar::new_spinner();
    pb.set_style(ProgressStyle::with_template("{spinner} {msg}").unwrap());
    pb.enable_steady_tick(Duration::from_millis(120));
    let report = bytecheck_core::scan::run(
        &opts,
        &engine,
        &|p| {
            let cur: String = p.current.chars().rev().take(60).collect::<Vec<_>>().into_iter().rev().collect();
            pb.set_message(format!(
                "{:?} · {} files · {} inspected · {} findings · …{}",
                p.phase, p.files, p.content_scanned, p.findings, cur
            ));
        },
        &cancel,
    )?;
    pb.finish_and_clear();

    print_report(&report, min, a.explain);

    if let Some(path) = &a.json {
        std::fs::write(path, serde_json::to_vec_pretty(&report)?)?;
        println!("Report written to {}", path.display());
    }

    let mut report = report;
    if a.quarantine_threats {
        let threats: Vec<u64> = report.findings.iter().filter(|f| f.category == Category::Threat).map(|f| f.id).collect();
        if !threats.is_empty() && confirm(&format!("Quarantine {} threat(s)?", threats.len()), a.yes) {
            let q = Quarantine::open_default()?;
            for id in threats {
                let f = report.get(id).unwrap().clone();
                match actions::quarantine(&f, &q) {
                    Ok(o) => {
                        println!("  {} {} ({})", style("quarantined").green(), f.title, o.message);
                        if let Some(f) = report.get_mut(id) {
                            f.status = FindingStatus::Quarantined;
                        }
                    }
                    Err(e) => println!("  {} {}: {e}", style("failed").red(), f.title),
                }
            }
        }
    }
    if a.clean_junk {
        let junk: Vec<Finding> = report.findings.iter().filter(|f| f.category == Category::Junk).cloned().collect();
        let total: u64 = junk.iter().map(|f| f.size_bytes).sum();
        if !junk.is_empty() && confirm(&format!("Clean {} junk group(s), {}?", junk.len(), human_bytes(total)), a.yes) {
            for f in junk {
                let paths = actions::targets(&f, None);
                let o = if f.actions.contains(&bytecheck_core::ActionKind::Clean) {
                    actions::delete_permanently(&paths, FindingStatus::Cleaned)
                } else {
                    actions::recycle(&paths)
                };
                println!("  {}: {}", f.title, o.message);
            }
        }
    }
    Ok(())
}

fn print_report(r: &ScanReport, min: Severity, explain: bool) {
    let s = &r.stats;
    println!(
        "Scanned {} files ({}) in {:.1}s · {} inspected in depth · {} hidden · {} unreadable{}",
        s.files_seen,
        human_bytes(s.bytes_seen),
        s.elapsed_ms as f64 / 1000.0,
        s.content_scanned,
        s.hidden_files,
        s.access_errors,
        if r.cancelled { " · CANCELLED (partial results)" } else { "" }
    );
    if s.cloud_placeholders_skipped > 0 {
        println!("{} cloud-only files were not downloaded for content scanning", s.cloud_placeholders_skipped);
    }
    println!();

    let mut shown_any = false;
    for cat in Category::ALL {
        let items: Vec<&Finding> = r.findings.iter().filter(|f| f.category == cat && f.severity >= min).collect();
        let hidden_low = r.findings.iter().filter(|f| f.category == cat && f.severity < min).count();
        if items.is_empty() && hidden_low == 0 {
            continue;
        }
        shown_any = true;
        let extra = match cat {
            Category::Junk | Category::Duplicate => {
                let total: u64 = r.findings.iter().filter(|f| f.category == cat).map(|f| f.size_bytes).sum();
                format!(" — {} reclaimable", human_bytes(total))
            }
            _ => String::new(),
        };
        println!("{} ({}){extra}", style(cat.label().to_uppercase()).bold().underlined(), items.len() + hidden_low);
        for f in &items {
            println!("  #{:<4} {} {}", f.id, sev_style(f.severity), f.title);
            if let Some(p) = &f.path {
                println!("        {}", style(p.display()).dim());
            }
            for e in f.evidence.iter().take(if explain { 20 } else { 3 }) {
                println!("        - {e}");
            }
            if explain {
                if let Some(x) = &f.explanation {
                    println!("        {} {}", style("What it is:").bold(), x.summary);
                    println!("        {} {}", style("If you remove it:").bold(), x.if_removed);
                    println!("        {} {}", style("Recommendation:").bold(), x.recommendation);
                }
            }
        }
        if hidden_low > 0 {
            println!("  {}", style(format!("+ {hidden_low} lower-severity item(s); use --min-severity info to list them")).dim());
        }
        println!();
    }
    if !shown_any {
        println!("{}", style("Nothing found.").green().bold());
    }
    if !r.elevated && !r.skipped.is_empty() {
        println!("{}", style("Some folders could not be read. Run as administrator for complete coverage.").yellow());
    }
    if !explain {
        println!("{}", style("Tip: add --explain to see what each finding means before acting on it.").dim());
    }
}

fn quarantine(cmd: QCmd) -> Result<()> {
    let q = Quarantine::open_default()?;
    match cmd {
        QCmd::List => {
            let list = q.list()?;
            if list.is_empty() {
                println!("Quarantine is empty ({})", q.dir().display());
            }
            for e in list {
                let what = e
                    .original_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .or_else(|| e.registry.as_ref().map(|r| format!("{}\\{} [{}]", r.hive, r.key, r.value)))
                    .unwrap_or_default();
                println!("{}  {}  {}", style(&e.id).cyan(), e.title, style(what).dim());
            }
        }
        QCmd::Add { file } => {
            let e = q.add_file(&file, "manual", "Added manually")?;
            println!("Quarantined {} as {}", file.display(), e.id);
        }
        QCmd::Restore { id } => {
            let e = q.restore(&id)?;
            println!("Restored {}", e.title);
        }
        QCmd::Purge { id } => {
            if confirm("Permanently delete this quarantined item? This cannot be undone.", false) {
                q.purge(&id)?;
                println!("Deleted {id}");
            }
        }
    }
    Ok(())
}

fn registry_only_scan(programs: bool, startup: bool) -> Result<ScanReport> {
    let engine = Engine::load_from(&[], &[])?;
    // Walk an empty folder: only the registry detectors matter here.
    let empty = std::env::temp_dir().join("bytecheck-empty");
    std::fs::create_dir_all(&empty)?;
    let mut opts = ScanOptions::custom(vec![empty]);
    opts.threats = false;
    opts.junk = false;
    opts.large_files = false;
    opts.duplicates = false;
    opts.hidden_streams = false;
    opts.programs = programs;
    opts.startup = startup;
    bytecheck_core::scan::run(&opts, &engine, &|_| {}, &AtomicBool::new(false))
}

fn programs(all: bool, json: bool) -> Result<()> {
    let r = registry_only_scan(true, false)?;
    let list: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.category == Category::Program && (all || f.severity > Severity::Info))
        .collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    let total = r.count(Category::Program);
    for f in &list {
        let p = f.program.as_ref().unwrap();
        println!(
            "{} {}  {}",
            sev_style(f.severity),
            f.title,
            style(p.publisher.clone().unwrap_or_default()).dim()
        );
        for e in f.evidence.iter().take(1) {
            println!("         - {e}");
        }
    }
    println!("{} of {total} installed programs shown{}", list.len(), if all { "" } else { " (flagged only; --all for everything)" });
    Ok(())
}

fn startup(json: bool) -> Result<()> {
    let r = registry_only_scan(false, true)?;
    let list: Vec<&Finding> = r.findings.iter().filter(|f| f.category == Category::Startup).collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    for f in &list {
        let s = f.startup.as_ref().unwrap();
        println!("{} {}", sev_style(f.severity), f.title);
        println!("         {}", style(&s.command).dim());
        for e in f.evidence.iter().skip(2).take(3) {
            println!("         - {e}");
        }
    }
    println!("{} startup item(s)", list.len());
    Ok(())
}

fn explain(rule: Option<String>) -> Result<()> {
    let Some(rule) = rule else {
        println!("Known rules:");
        for id in knowledge::all_rule_ids() {
            println!("  {id}");
        }
        return Ok(());
    };
    let x = knowledge::explain(&rule).with_context(|| format!("no explanation for {rule}"))?;
    println!("{}\n", style(&rule).bold());
    println!("{}\n  {}\n", style("What it is").bold(), x.summary);
    println!("{}\n  {}\n", style("Why ByteCheck flags it").bold(), x.why_flagged);
    println!("{}\n  {}\n", style("If you keep it").bold(), x.if_kept);
    println!("{}\n  {}\n", style("If you remove it").bold(), x.if_removed);
    println!("{}\n  {}", style("Recommendation").bold(), x.recommendation);
    Ok(())
}

fn defender(file: &PathBuf) -> Result<()> {
    println!("Asking Microsoft Defender about {} …", file.display());
    match actions::verify_with_defender(file) {
        DefenderVerdict::Clean { .. } => println!("{}", style("Defender found no threats in this file.").green()),
        DefenderVerdict::Threat { name, .. } => println!("{} {name}", style("Defender detected:").red().bold()),
        DefenderVerdict::Unavailable { reason } => bail!("Defender check unavailable: {reason}"),
    }
    Ok(())
}

fn rules() -> Result<()> {
    let engine = load_engine()?;
    let l = locations();
    println!("YARA engine:    {}", if engine.info.yara_enabled { "enabled" } else { "not compiled in" });
    println!("YARA rules:     {}", engine.info.yara_rules);
    println!("Known hashes:   {}", engine.info.known_hashes);
    println!("Explanations:   {}", knowledge::all_rule_ids().len());
    println!();
    println!("Add YARA rules (.yar/.yara) to:   {}", l.user_rules_dir().display());
    println!("Add hash lists (.txt/.csv) to:    {}", l.user_hashes_dir().display());
    println!("Quarantine lives in:              {}", l.quarantine_dir().display());
    Ok(())
}

// ------------------------------------------------------------------ deps

/// Text from lockfiles and OSV.dev is untrusted: drop control characters (including
/// terminal escape sequences) before printing it.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn deps_sev_style(f: &DepFinding) -> console::StyledObject<String> {
    let label = format!("{:<9}", f.severity.label().to_uppercase());
    match (f.kind, f.severity) {
        (DepKind::Malicious, _) | (_, DepSeverity::Critical | DepSeverity::High) => style(label).red().bold(),
        (_, DepSeverity::Medium) => style(label).yellow().bold(),
        (DepKind::Notice, _) => style(label).dim(),
        _ => style(label).cyan(),
    }
}

fn shown_path(root: &Path, p: &Path) -> String {
    let rel = p.strip_prefix(root).unwrap_or(p);
    let s = if rel.as_os_str().is_empty() { p.file_name().map(PathBuf::from).unwrap_or_default() } else { rel.to_path_buf() };
    clean(&s.display().to_string())
}

fn deps(a: DepsArgs) -> Result<i32> {
    let fail_on = match a.fail_on.to_ascii_lowercase().as_str() {
        "none" => None,
        s => Some(DepSeverity::parse(s).context("unknown --fail-on (use low, medium, high, critical or none)")?),
    };
    let given = a.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let root = std::fs::canonicalize(&given).with_context(|| format!("{} doesn't exist", given.display()))?;
    let root = bytecheck_core::platform::strip_verbatim(&root);
    let quiet = a.json.as_deref() == Some(Path::new("-"));

    if !quiet {
        println!("{} {} — checking code libraries in {}", style("ByteCheck").bold(), env!("CARGO_PKG_VERSION"), root.display());
        println!("{}", style("Package names and versions are sent to OSV.dev; your code and file names are not.").dim());
    }
    let db = OsvClient::new(Some(locations().data_dir.join("osv-cache")))?;
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let c = cancel.clone();
        let _ = ctrlc_handler(move || c.store(true, Ordering::Relaxed));
    }
    let pb = if quiet { ProgressBar::hidden() } else { ProgressBar::new_spinner() };
    pb.set_style(ProgressStyle::with_template("{spinner} {msg}").unwrap());
    pb.enable_steady_tick(Duration::from_millis(120));
    let report = bytecheck_deps::scan(
        &root,
        &DepsOptions { include_dev: !a.no_dev },
        &db,
        &|p| {
            let msg = match p.phase {
                Phase::Reading => {
                    let cur: String = p.current.chars().rev().take(70).collect::<Vec<_>>().into_iter().rev().collect();
                    format!("Looking for lockfiles · {}", clean(&cur))
                }
                Phase::Checking => format!("Checking {} packages with OSV.dev", p.total),
                Phase::Details => format!("Downloading advisories {}/{}", p.done, p.total),
                Phase::Verifying => "Checking the recommended versions".to_string(),
                Phase::Done => String::new(),
            };
            pb.set_message(msg);
        },
        &cancel,
    );
    pb.finish_and_clear();
    let report = report?;

    if let Some(path) = &a.json {
        let json = serde_json::to_string_pretty(&report)?;
        if quiet {
            println!("{json}");
        } else {
            std::fs::write(path, json)?;
        }
    }
    if !quiet {
        print_deps(&report, &root, &a);
        if let Some(path) = a.json.as_ref() {
            println!("Report written to {}", path.display());
        }
    }
    let failing = report.findings.iter().any(|f| {
        f.kind == DepKind::Malicious || (f.kind == DepKind::Vulnerable && fail_on.is_some_and(|t| f.severity >= t))
    });
    Ok(if failing { 1 } else { 0 })
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn print_deps(r: &bytecheck_deps::DepsReport, root: &Path, a: &DepsArgs) {
    if r.sources.is_empty() {
        println!("\nNo lockfiles or Python environments found.");
        println!(
            "{}",
            style("ByteCheck reads Cargo.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, uv.lock, Pipfile.lock, requirements*.txt, go.mod, Gemfile.lock, composer.lock, packages.lock.json, gradle.lockfile and Python virtual or conda environments.").dim()
        );
        return;
    }
    println!("\nRead {}:", count(r.sources.len(), "file or environment", "files and environments"));
    for s in &r.sources {
        let skipped = if s.skipped > 0 { format!(" · {} not checked", s.skipped) } else { String::new() };
        println!("  {:<48} {}{skipped}", shown_path(root, &s.path), count(s.packages, "package", "packages"));
        for n in &s.notes {
            println!("    {}", style(clean(n)).dim());
        }
    }
    let dev = if r.dev_skipped > 0 { format!(" ({} development-only left out)", r.dev_skipped) } else { String::new() };
    println!(
        "Checked {} in {:.1}s{dev}{}",
        count(r.packages_checked, "distinct package version", "distinct package versions"),
        r.elapsed_ms as f64 / 1000.0,
        if r.cancelled { " · CANCELLED (partial results)" } else { "" }
    );

    for (kind, title) in [(DepKind::Malicious, "MALICIOUS"), (DepKind::Vulnerable, "VULNERABLE"), (DepKind::Notice, "NOTICES")] {
        let list: Vec<&DepFinding> = r.findings.iter().filter(|f| f.kind == kind).collect();
        if list.is_empty() || (kind == DepKind::Notice && a.no_notices) {
            continue;
        }
        println!("\n{} ({})", style(title).bold().underlined(), list.len());
        for f in list {
            print_dep(f, root, a.explain);
        }
    }

    println!();
    let (m, v, n) = (r.count(DepKind::Malicious), r.count(DepKind::Vulnerable), r.count(DepKind::Notice));
    if m + v == 0 {
        println!("{}", style(format!("No known malicious or vulnerable packages among {} checked.", r.packages_checked)).green().bold());
    } else {
        let mut parts = Vec::new();
        if m > 0 {
            parts.push(style(format!("{m} malicious")).red().bold().to_string());
        }
        if v > 0 {
            parts.push(style(format!("{v} vulnerable")).yellow().bold().to_string());
        }
        println!("{} among {} packages checked.", parts.join(", "), r.packages_checked);
    }
    if n > 0 {
        println!("{}", style(format!("{} about unmaintained or unsound packages{}.", count(n, "notice", "notices"), if a.no_notices { " (hidden)" } else { "" })).dim());
    }
    for e in r.errors.iter().take(5) {
        println!("{} {}", style("warning:").yellow(), clean(e));
    }
    println!("{}", style("Data: OSV.dev. A clean result means no published advisory matches these versions, not that the code is safe.").dim());
    if !a.explain && m + v > 0 {
        println!("{}", style("Tip: add --explain for every advisory and what it means for you.").dim());
    }
}

fn print_dep(f: &DepFinding, root: &Path, explain: bool) {
    let fix = match &f.fix {
        Fix::Upgrade { version, breaking, fixes_all, still_open } => {
            let mut s = format!("→ update to {}", clean(version));
            if *breaking {
                s.push_str(" (may need code changes)");
            }
            if !fixes_all && !still_open.is_empty() {
                s.push_str(&format!(" · {} still unfixed", still_open.len()));
            }
            style(s).green().to_string()
        }
        Fix::NoFix => style("→ no fixed version yet").yellow().to_string(),
        Fix::Remove => style("→ remove it: every version is malicious").red().bold().to_string(),
        Fix::NoAction => String::new(),
    };
    println!(
        "  {} {} {} {}  {fix}",
        deps_sev_style(f),
        style(clean(&f.name)).bold(),
        clean(&f.version),
        style(format!("({})", f.ecosystem.osv_name())).dim()
    );
    let shown = if explain { f.advisories.len() } else { 2 };
    for adv in f.advisories.iter().take(shown) {
        let fixed = match (&adv.fixed_in, explain) {
            (Some(v), true) => format!(" [fixed in {}]", clean(v)),
            _ => String::new(),
        };
        println!("            {} {}{fixed}", style(clean(&adv.id)).cyan(), clean(&adv.summary));
    }
    if f.advisories.len() > shown {
        println!("            {}", style(format!("+ {}", count(f.advisories.len() - shown, "more advisory", "more advisories"))).dim());
    }
    let usage = match (f.direct, f.dev) {
        (_, Some(true)) => " · development only",
        (Some(true), _) => " · listed by your project",
        (Some(false), _) => " · pulled in by another package",
        _ => "",
    };
    let files: Vec<String> = f.found_in.iter().take(3).map(|s| shown_path(root, &s.path)).collect();
    let more = if f.found_in.len() > 3 { format!(" and {} more", f.found_in.len() - 3) } else { String::new() };
    println!("            {}", style(format!("in {}{more}{usage}", files.join(", "))).dim());
    if explain {
        let x = &f.explanation;
        println!("            {} {}", style("What it is:").bold(), clean(&x.summary));
        println!("            {} {}", style("Risk:").bold(), clean(&x.risk));
        println!("            {} {}", style("If you update:").bold(), clean(&x.if_updated));
        println!("            {} {}", style("Recommendation:").bold(), clean(&x.recommendation));
    }
    for s in &f.steps {
        println!("            {}", style(clean(&s.note)).dim());
        if let Some(c) = &s.command {
            println!("              {}", style(clean(c)).bold());
        }
    }
}

/// Ctrl+C cancels the scan gracefully instead of killing the process mid-write.
fn ctrlc_handler<F: Fn() + Send + 'static>(f: F) -> Result<()> {
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        static HANDLER: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();
        let f = std::sync::Mutex::new(f);
        let _ = HANDLER.set(Box::new(move || (f.lock().unwrap())()));
        extern "system" fn on_ctrl(_ctrl_type: u32) -> i32 {
            if let Some(h) = HANDLER.get() {
                h();
            }
            1
        }
        extern "system" {
            fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
        }
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = f;
    }
    Ok(())
}
