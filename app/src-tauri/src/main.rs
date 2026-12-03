// Hide the console window in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytecheck_core::actions::{self, ActionOutcome, DefenderVerdict};
use bytecheck_core::allowlist::{AllowEntry, Allowlist};
use bytecheck_core::finding::{ActionKind, Category, Finding, FindingStatus, ScanReport};
use bytecheck_core::locations::locations;
use bytecheck_core::quarantine::QuarantineEntry;
use bytecheck_core::{platform, Engine, Quarantine, ScanOptions};
use bytecheck_deps::{DepsOptions, DepsReport, OsvClient};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

/// Grouped findings can hold many thousands of paths; the UI only needs a preview.
const ITEM_PREVIEW: usize = 300;

#[derive(Default)]
struct AppState {
    engine: Mutex<Option<Arc<Engine>>>,
    report: Mutex<Option<ScanReport>>,
    cancel: Arc<AtomicBool>,
    scanning: AtomicBool,
    deps_report: Mutex<Option<DepsReport>>,
    deps_cancel: Arc<AtomicBool>,
    deps_running: AtomicBool,
}

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    format!("{e:#}")
}

fn engine(state: &AppState) -> CmdResult<Arc<Engine>> {
    let mut slot = state.engine.lock().map_err(err)?;
    if slot.is_none() {
        *slot = Some(Arc::new(Engine::load().map_err(err)?));
    }
    Ok(slot.as_ref().unwrap().clone())
}

fn preview(f: &Finding) -> Finding {
    let mut v = f.clone();
    v.items.truncate(ITEM_PREVIEW);
    v
}

fn report_view(r: &ScanReport) -> ScanReport {
    ScanReport {
        findings: r.findings.iter().map(preview).collect(),
        stats: r.stats.clone(),
        roots: r.roots.clone(),
        started_at: r.started_at,
        finished_at: r.finished_at,
        elevated: r.elevated,
        cancelled: r.cancelled,
        skipped: r.skipped.clone(),
        engine: r.engine.clone(),
    }
}

#[derive(Serialize)]
struct Environment {
    version: &'static str,
    elevated: bool,
    windows: bool,
    yara_enabled: bool,
    yara_rules: usize,
    known_hashes: usize,
    explanations: usize,
    warnings: Vec<String>,
    quick_roots: Vec<String>,
    rules_dir: String,
    hashes_dir: String,
    quarantine_dir: String,
}

#[tauri::command]
async fn get_environment(app: AppHandle) -> CmdResult<Environment> {
    tauri::async_runtime::spawn_blocking(move || -> CmdResult<Environment> {
        let state = app.state::<AppState>();
        let e = engine(&state)?;
        let l = locations();
        Ok(Environment {
            version: env!("CARGO_PKG_VERSION"),
            elevated: platform::is_elevated(),
            windows: cfg!(windows),
            yara_enabled: e.info.yara_enabled,
            yara_rules: e.info.yara_rules,
            known_hashes: e.info.known_hashes,
            explanations: bytecheck_core::knowledge::all_rule_ids().len(),
            warnings: e.info.warnings.clone(),
            quick_roots: l.quick_scan_roots().iter().map(|p| p.display().to_string()).collect(),
            rules_dir: l.user_rules_dir().display().to_string(),
            hashes_dir: l.user_hashes_dir().display().to_string(),
            quarantine_dir: l.quarantine_dir().display().to_string(),
        })
    })
    .await
    .map_err(err)?
}

#[tauri::command]
async fn reload_rules(app: AppHandle) -> CmdResult<Environment> {
    {
        let state = app.state::<AppState>();
        *state.engine.lock().map_err(err)? = None;
    }
    get_environment(app).await
}

#[tauri::command]
async fn start_scan(app: AppHandle, options: ScanOptions) -> CmdResult<ScanReport> {
    {
        let state = app.state::<AppState>();
        if state.scanning.swap(true, Ordering::SeqCst) {
            return Err("a scan is already running".into());
        }
        state.cancel.store(false, Ordering::SeqCst);
    }
    let app2 = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || -> CmdResult<ScanReport> {
        let state = app2.state::<AppState>();
        let engine = engine(&state)?;
        let emitter = app2.clone();
        let report = bytecheck_core::scan::run(
            &options,
            &engine,
            &|p| {
                let _ = emitter.emit("scan-progress", p);
            },
            &state.cancel,
        )
        .map_err(err)?;
        let view = report_view(&report);
        *state.report.lock().map_err(err)? = Some(report);
        Ok(view)
    })
    .await
    .map_err(err);
    app.state::<AppState>().scanning.store(false, Ordering::SeqCst);
    result?
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn get_report(state: State<'_, AppState>) -> CmdResult<Option<ScanReport>> {
    Ok(state.report.lock().map_err(err)?.as_ref().map(report_view))
}

#[derive(Serialize)]
struct ActResult {
    message: String,
    finding: Option<Finding>,
    outcome: Option<ActionOutcome>,
    defender: Option<DefenderVerdict>,
}

fn act_blocking(state: &AppState, id: u64, action: ActionKind, selection: Option<Vec<usize>>) -> CmdResult<ActResult> {
    let finding = {
        let guard = state.report.lock().map_err(err)?;
        let report = guard.as_ref().ok_or("no scan results yet")?;
        report.get(id).cloned().ok_or("that item is no longer in the results")?
    };
    if !finding.actions.contains(&action) {
        return Err(format!("{action:?} is not available for this item"));
    }
    if finding.status != FindingStatus::Open && finding.status != FindingStatus::PartiallyCleaned && action != ActionKind::OpenLocation {
        return Err("this item has already been handled".into());
    }

    let mut result = ActResult { message: String::new(), finding: None, outcome: None, defender: None };
    let mut new_status: Option<FindingStatus> = None;
    let mut removed_items: Vec<PathBuf> = Vec::new();

    match action {
        ActionKind::Quarantine => {
            let q = Quarantine::open_default().map_err(err)?;
            let o = actions::quarantine(&finding, &q).map_err(err)?;
            result.message = format!("{}. You can restore it from the Quarantine page.", o.message);
            new_status = o.new_status;
            result.outcome = Some(o);
        }
        ActionKind::Recycle | ActionKind::Delete | ActionKind::Clean => {
            let sel = if action == ActionKind::Clean { None } else { selection.as_deref() };
            let paths = actions::targets(&finding, sel);
            if paths.is_empty() {
                return Err("nothing selected".into());
            }
            let o = match action {
                ActionKind::Recycle => actions::recycle(&paths),
                ActionKind::Clean => actions::delete_permanently(&paths, FindingStatus::Cleaned),
                _ => actions::delete_permanently(&paths, FindingStatus::Deleted),
            };
            if o.succeeded > 0 {
                removed_items = paths.into_iter().filter(|p| !p.exists()).collect();
            }
            result.message = o.message.clone();
            // Removing some copies of a duplicate set leaves it partially handled.
            new_status = match (finding.category, o.new_status) {
                (Category::Duplicate, Some(FindingStatus::Recycled)) if sel.is_some() => Some(FindingStatus::PartiallyCleaned),
                (_, s) => s,
            };
            result.outcome = Some(o);
        }
        ActionKind::Uninstall => {
            result.message = actions::uninstall(&finding).map_err(err)?;
            new_status = Some(FindingStatus::UninstallStarted);
        }
        ActionKind::RemoveStartupEntry => {
            let q = Quarantine::open_default().map_err(err)?;
            result.message = actions::remove_startup_entry(&finding, &q).map_err(err)?;
            new_status = Some(FindingStatus::Removed);
        }
        ActionKind::VerifyDefender => {
            let path = finding.path.clone().ok_or("this item has no file to check")?;
            let v = actions::verify_with_defender(&path);
            result.message = match &v {
                DefenderVerdict::Clean { .. } => "Microsoft Defender found no threats in this file.".into(),
                DefenderVerdict::Threat { name, .. } => format!("Microsoft Defender detected: {name}"),
                DefenderVerdict::Unavailable { reason } => format!("Defender check unavailable: {reason}"),
            };
            result.defender = Some(v);
        }
        ActionKind::OpenLocation => {
            actions::reveal(&finding).map_err(err)?;
            result.message = "Opened in File Explorer".into();
        }
        ActionKind::Ignore => {
            let mut allow = Allowlist::load_default();
            allow.add(&finding);
            allow.save().map_err(err)?;
            result.message = "ByteCheck will not flag this item again. Undo this under Settings → Ignored items.".into();
            new_status = Some(FindingStatus::Ignored);
        }
    }

    let mut guard = state.report.lock().map_err(err)?;
    if let Some(f) = guard.as_mut().and_then(|r| r.get_mut(id)) {
        if let Some(s) = new_status {
            if s != FindingStatus::Open {
                f.status = s;
            }
        }
        if !removed_items.is_empty() {
            let gone: std::collections::HashSet<PathBuf> = removed_items.into_iter().collect();
            f.items.retain(|i| !gone.contains(&i.path));
            f.file_count = f.file_count.saturating_sub(gone.len() as u64);
        }
        result.finding = Some(preview(f));
    }
    Ok(result)
}

#[tauri::command]
async fn act(app: AppHandle, id: u64, action: ActionKind, selection: Option<Vec<usize>>) -> CmdResult<ActResult> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        act_blocking(&state, id, action, selection)
    })
    .await
    .map_err(err)?
}

#[tauri::command]
fn list_quarantine() -> CmdResult<Vec<QuarantineEntry>> {
    Quarantine::open_default().and_then(|q| q.list()).map_err(err)
}

#[tauri::command]
fn restore_quarantine(id: String) -> CmdResult<String> {
    let q = Quarantine::open_default().map_err(err)?;
    let e = q.restore(&id).map_err(err)?;
    Ok(format!("Restored {}", e.title))
}

#[tauri::command]
fn purge_quarantine(id: String) -> CmdResult<()> {
    Quarantine::open_default().and_then(|q| q.purge(&id)).map_err(err)
}

#[tauri::command]
fn list_ignored() -> Vec<AllowEntry> {
    Allowlist::load_default().entries
}

#[tauri::command]
fn unignore(key: String, category: Category) -> CmdResult<bool> {
    let mut a = Allowlist::load_default();
    let changed = a.remove(&key, category);
    a.save().map_err(err)?;
    Ok(changed)
}

#[tauri::command]
async fn pick_folder(app: AppHandle) -> CmdResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("Choose a folder to scan")
            .blocking_pick_folder()
            .and_then(|p| p.into_path().ok())
            .map(|p| p.display().to_string())
    })
    .await
    .map_err(err)
}

#[tauri::command]
async fn export_report(app: AppHandle) -> CmdResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || -> CmdResult<Option<String>> {
        let state = app.state::<AppState>();
        let json = {
            let guard = state.report.lock().map_err(err)?;
            let r = guard.as_ref().ok_or("no scan results yet")?;
            serde_json::to_vec_pretty(r).map_err(err)?
        };
        let Some(path) = app
            .dialog()
            .file()
            .set_title("Save scan report")
            .set_file_name("bytecheck-report.json")
            .add_filter("JSON", &["json"])
            .blocking_save_file()
            .and_then(|p| p.into_path().ok())
        else {
            return Ok(None);
        };
        std::fs::write(&path, json).map_err(err)?;
        Ok(Some(path.display().to_string()))
    })
    .await
    .map_err(err)?
}

/// Opens one of ByteCheck's own data folders. Takes a name, not a path, so the UI
/// cannot be used to open arbitrary locations.
#[tauri::command]
fn open_data_folder(which: String) -> CmdResult<()> {
    let l = locations();
    let dir = match which.as_str() {
        "rules" => l.user_rules_dir(),
        "hashes" => l.user_hashes_dir(),
        "quarantine" => l.quarantine_dir(),
        _ => return Err("unknown folder".into()),
    };
    std::fs::create_dir_all(&dir).map_err(err)?;
    std::process::Command::new(if cfg!(windows) { "explorer.exe" } else { "xdg-open" })
        .arg(&dir)
        .spawn()
        .map_err(err)?;
    Ok(())
}

#[tauri::command]
fn create_test_file() -> CmdResult<String> {
    let dir = std::env::temp_dir().join("bytecheck-selftest");
    bytecheck_core::write_test_file(&dir).map_err(err)?;
    // A harmless double-extension file exercises the heuristics too.
    std::fs::write(dir.join("invoice.pdf.js"), b"// harmless ByteCheck test file\r\n").map_err(err)?;
    Ok(dir.display().to_string())
}

// ------------------------------------------------------------------ code libraries

/// Checks a project folder's libraries with OSV.dev. This is the only part of ByteCheck
/// that uses the network, and only when the user starts it.
#[tauri::command]
async fn start_deps_scan(app: AppHandle, path: String, include_dev: bool) -> CmdResult<DepsReport> {
    let root = PathBuf::from(&path);
    if !root.is_absolute() || !root.exists() {
        return Err("choose a folder that exists".into());
    }
    {
        let state = app.state::<AppState>();
        if state.deps_running.swap(true, Ordering::SeqCst) {
            return Err("a library check is already running".into());
        }
        state.deps_cancel.store(false, Ordering::SeqCst);
    }
    let app2 = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || -> CmdResult<DepsReport> {
        let state = app2.state::<AppState>();
        let db = OsvClient::new(Some(locations().data_dir.join("osv-cache"))).map_err(err)?;
        let emitter = app2.clone();
        let report = bytecheck_deps::scan(
            &root,
            &DepsOptions { include_dev },
            &db,
            &|p| {
                let _ = emitter.emit("deps-progress", p);
            },
            &state.deps_cancel,
        )
        .map_err(err)?;
        *state.deps_report.lock().map_err(err)? = Some(report.clone());
        Ok(report)
    })
    .await
    .map_err(err);
    app.state::<AppState>().deps_running.store(false, Ordering::SeqCst);
    result?
}

#[tauri::command]
fn cancel_deps_scan(state: State<'_, AppState>) {
    state.deps_cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn get_deps_report(state: State<'_, AppState>) -> CmdResult<Option<DepsReport>> {
    Ok(state.deps_report.lock().map_err(err)?.clone())
}

#[tauri::command]
async fn export_deps_report(app: AppHandle) -> CmdResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || -> CmdResult<Option<String>> {
        let state = app.state::<AppState>();
        let json = {
            let guard = state.deps_report.lock().map_err(err)?;
            let r = guard.as_ref().ok_or("no library check results yet")?;
            serde_json::to_vec_pretty(r).map_err(err)?
        };
        let Some(path) = app
            .dialog()
            .file()
            .set_title("Save library report")
            .set_file_name("bytecheck-libraries.json")
            .add_filter("JSON", &["json"])
            .blocking_save_file()
            .and_then(|p| p.into_path().ok())
        else {
            return Ok(None);
        };
        std::fs::write(&path, json).map_err(err)?;
        Ok(Some(path.display().to_string()))
    })
    .await
    .map_err(err)?
}

/// Opens an advisory on osv.dev in the default browser. Takes an advisory id, not a URL,
/// so the page can't be used to open arbitrary links or programs.
#[tauri::command]
fn open_advisory(id: String) -> CmdResult<()> {
    if !bytecheck_deps::osv::valid_id(&id) {
        return Err("not an advisory id".into());
    }
    platform::shell_execute(&bytecheck_deps::advice::advisory_url(&id), "", Some("open")).map_err(err)
}

#[tauri::command]
fn relaunch_as_admin(app: AppHandle) -> CmdResult<()> {
    platform::relaunch_elevated("").map_err(err)?;
    app.exit(0);
    Ok(())
}

/// WebView2 reads these from the environment, which any program running as the user can
/// set. They can enable remote debugging (letting another process drive ByteCheck, with
/// administrator rights if it was elevated) or load a different browser runtime.
/// Release builds ignore them; debug builds keep them for development.
#[cfg(not(debug_assertions))]
const WEBVIEW2_OVERRIDES: &[&str] = &[
    "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
    "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
    "WEBVIEW2_USER_DATA_FOLDER",
    "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
    "WEBVIEW2_CHANNEL_SEARCH_KIND",
    "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
    "WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER",
];

fn main() {
    #[cfg(not(debug_assertions))]
    for var in WEBVIEW2_OVERRIDES {
        // Runs before any other thread exists.
        std::env::remove_var(var);
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_environment,
            reload_rules,
            start_scan,
            cancel_scan,
            get_report,
            act,
            list_quarantine,
            restore_quarantine,
            purge_quarantine,
            list_ignored,
            unignore,
            pick_folder,
            export_report,
            open_data_folder,
            create_test_file,
            relaunch_as_admin,
            start_deps_scan,
            cancel_deps_scan,
            get_deps_report,
            export_deps_report,
            open_advisory,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ByteCheck");
}
