use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use bytecheck_core::actions::{self, DefenderVerdict};
use bytecheck_core::finding::{Category, Finding, FindingStatus, ScanReport, Severity};
use bytecheck_core::util::human_bytes;
use bytecheck_core::{knowledge, locations::locations, Engine, Quarantine, ScanOptions};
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

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("{} {e:#}", style("error:").red().bold());
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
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
