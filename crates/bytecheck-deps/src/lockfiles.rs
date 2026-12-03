//! Finds lockfiles and Python environments under a folder and reads the exact package
//! versions they pin. Files are only read and parsed as text: no package manager, build
//! script or project code is ever run, so a hostile repository can't execute anything.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use walkdir::WalkDir;

use crate::Ecosystem;

/// Lockfiles above this size are skipped rather than read into memory.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Folders that hold installed or generated copies, never the project's own lockfiles.
const SKIP_DIRS: &[&str] = &[
    "node_modules", "bower_components", ".git", ".hg", ".svn", "target", "__pycache__", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle", ".idea", ".vs", ".next", ".nuxt", ".cargo",
    ".rustup", ".terraform", ".yarn",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    /// Listed by the project itself, rather than pulled in by another package. None when the
    /// lockfile doesn't say.
    pub direct: Option<bool>,
    /// Only needed for development (tests, build tools). None when the lockfile doesn't say.
    pub dev: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    CargoLock,
    NpmLock,
    YarnLock,
    PnpmLock,
    PoetryLock,
    UvLock,
    PipfileLock,
    Requirements,
    PythonEnv,
    CondaEnv,
    GoMod,
    GemfileLock,
    ComposerLock,
    NugetLock,
    GradleLock,
}

impl SourceKind {
    pub fn label(self) -> &'static str {
        match self {
            SourceKind::CargoLock => "Cargo.lock",
            SourceKind::NpmLock => "npm lockfile",
            SourceKind::YarnLock => "yarn.lock",
            SourceKind::PnpmLock => "pnpm-lock.yaml",
            SourceKind::PoetryLock => "poetry.lock",
            SourceKind::UvLock => "uv.lock",
            SourceKind::PipfileLock => "Pipfile.lock",
            SourceKind::Requirements => "requirements file",
            SourceKind::PythonEnv => "Python virtual environment",
            SourceKind::CondaEnv => "Conda environment",
            SourceKind::GoMod => "go.mod",
            SourceKind::GemfileLock => "Gemfile.lock",
            SourceKind::ComposerLock => "composer.lock",
            SourceKind::NugetLock => "NuGet packages.lock.json",
            SourceKind::GradleLock => "Gradle lockfile",
        }
    }

    pub fn ecosystem(self) -> Ecosystem {
        match self {
            SourceKind::CargoLock => Ecosystem::CratesIo,
            SourceKind::NpmLock | SourceKind::YarnLock | SourceKind::PnpmLock => Ecosystem::Npm,
            SourceKind::PoetryLock
            | SourceKind::UvLock
            | SourceKind::PipfileLock
            | SourceKind::Requirements
            | SourceKind::PythonEnv
            | SourceKind::CondaEnv => Ecosystem::PyPI,
            SourceKind::GoMod => Ecosystem::Go,
            SourceKind::GemfileLock => Ecosystem::RubyGems,
            SourceKind::ComposerLock => Ecosystem::Packagist,
            SourceKind::NugetLock => Ecosystem::NuGet,
            SourceKind::GradleLock => Ecosystem::Maven,
        }
    }
}

/// One lockfile or environment that was read.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceFile {
    pub path: PathBuf,
    pub kind: SourceKind,
    pub ecosystem: Ecosystem,
    /// Distinct package versions read from it.
    pub packages: usize,
    /// Entries that couldn't be checked (git or local sources, unpinned requirements, ...).
    pub skipped: usize,
    pub notes: Vec<String>,
}

/// What one file yielded.
#[derive(Default, Debug)]
pub struct Parsed {
    pub packages: Vec<Package>,
    pub skipped: usize,
    pub notes: Vec<String>,
    index: HashMap<(String, String), usize>,
}

impl Parsed {
    /// Adds a package, merging repeats of the same name and version.
    pub fn push(&mut self, p: Package) -> usize {
        let key = (p.ecosystem.normalize(&p.name), p.version.clone());
        if let Some(&i) = self.index.get(&key) {
            let e = &mut self.packages[i];
            e.direct = any_true(e.direct, p.direct);
            e.dev = all_true(e.dev, p.dev);
            return i;
        }
        self.packages.push(p);
        self.index.insert(key, self.packages.len() - 1);
        self.packages.len() - 1
    }

    fn add(&mut self, ecosystem: Ecosystem, name: &str, version: &str, direct: Option<bool>, dev: Option<bool>) -> usize {
        self.push(Package { ecosystem, name: name.to_string(), version: version.to_string(), direct, dev })
    }
}

/// Merges "is it direct?" across repeats: direct anywhere means direct.
pub fn any_true(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        _ => None,
    }
}

/// Merges "dev only?" across repeats: needed outside development anywhere means not dev-only.
pub fn all_true(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), _) | (_, Some(true)) => Some(true),
        _ => None,
    }
}

/// Everything found under a folder.
#[derive(Default, Debug)]
pub struct Discovered {
    pub sources: Vec<SourceFile>,
    /// Packages with the index of the source they came from.
    pub packages: Vec<(usize, Package)>,
    pub errors: Vec<String>,
}

impl Discovered {
    fn add(&mut self, path: &Path, kind: SourceKind, result: Result<Parsed>) {
        match result {
            Ok(p) => {
                let idx = self.sources.len();
                self.sources.push(SourceFile {
                    path: path.to_path_buf(),
                    kind,
                    ecosystem: kind.ecosystem(),
                    packages: p.packages.len(),
                    skipped: p.skipped,
                    notes: p.notes,
                });
                self.packages.extend(p.packages.into_iter().map(|pkg| (idx, pkg)));
            }
            Err(e) => self.error(format!("{}: {e:#}", path.display())),
        }
    }

    fn error(&mut self, e: String) {
        if self.errors.len() < 100 {
            self.errors.push(e);
        }
    }
}

/// The kind of lockfile at `path`, judged by its name.
pub fn kind_for(path: &Path) -> Option<SourceKind> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    let parent = path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
    Some(match name.as_str() {
        "cargo.lock" => SourceKind::CargoLock,
        "package-lock.json" | "npm-shrinkwrap.json" => SourceKind::NpmLock,
        "yarn.lock" => SourceKind::YarnLock,
        "pnpm-lock.yaml" => SourceKind::PnpmLock,
        "poetry.lock" => SourceKind::PoetryLock,
        "uv.lock" => SourceKind::UvLock,
        "pipfile.lock" => SourceKind::PipfileLock,
        "go.mod" => SourceKind::GoMod,
        "gemfile.lock" => SourceKind::GemfileLock,
        "composer.lock" => SourceKind::ComposerLock,
        "packages.lock.json" => SourceKind::NugetLock,
        "gradle.lockfile" => SourceKind::GradleLock,
        n if n.ends_with(".txt") && (n.starts_with("requirements") || n.starts_with("constraints") || parent == "requirements") => {
            SourceKind::Requirements
        }
        n if n.ends_with(".lockfile") && parent == "dependency-locks" => SourceKind::GradleLock,
        _ => return None,
    })
}

/// A Python environment rooted at `dir`, if it is one.
fn python_env_kind(dir: &Path) -> Option<SourceKind> {
    if dir.join("pyvenv.cfg").is_file() {
        Some(SourceKind::PythonEnv)
    } else if dir.join("conda-meta").is_dir() {
        Some(SourceKind::CondaEnv)
    } else {
        None
    }
}

/// Walks `root` (a folder, or a single lockfile) and reads every lockfile and Python
/// environment in it. Links and junctions are not followed.
pub fn discover(root: &Path, cancel: &AtomicBool, on_item: &dyn Fn(&Path)) -> Discovered {
    let mut d = Discovered::default();
    if root.is_file() {
        match kind_for(root) {
            Some(k) => {
                on_item(root);
                d.add(root, k, parse_file(root, k));
            }
            None => d.error(format!("{} isn't a lockfile ByteCheck can read", root.display())),
        }
        return d;
    }
    if !root.is_dir() {
        d.error(format!("{} doesn't exist", root.display()));
        return d;
    }
    let mut it = WalkDir::new(root).follow_links(false).max_depth(40).into_iter();
    while let Some(entry) = it.next() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                d.error(e.to_string());
                continue;
            }
        };
        let path = entry.path();
        if entry.file_type().is_dir() {
            if entry.depth() > 0 {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if SKIP_DIRS.contains(&name.as_str()) {
                    it.skip_current_dir();
                    continue;
                }
            }
            if let Some(kind) = python_env_kind(path) {
                on_item(path);
                d.add(path, kind, parse_python_env(path, kind));
                // A conda installation keeps its other environments under envs\.
                if kind == SourceKind::CondaEnv {
                    for sub in std::fs::read_dir(path.join("envs")).into_iter().flatten().flatten() {
                        let p = sub.path();
                        let is_dir = sub.file_type().map(|t| t.is_dir()).unwrap_or(false);
                        if let (true, Some(k)) = (is_dir, python_env_kind(&p)) {
                            on_item(&p);
                            d.add(&p, k, parse_python_env(&p, k));
                        }
                    }
                }
                it.skip_current_dir();
            }
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        if let Some(kind) = kind_for(path) {
            on_item(path);
            d.add(path, kind, parse_file(path, kind));
        }
    }
    d
}

/// Reads one lockfile.
pub fn parse_file(path: &Path, kind: SourceKind) -> Result<Parsed> {
    let len = std::fs::metadata(path)?.len();
    if len > MAX_FILE_BYTES {
        bail!("larger than 64 MB, so it wasn't read");
    }
    let bytes = std::fs::read(path)?;
    let text = String::from_utf8_lossy(&bytes);
    parse_text(kind, text.trim_start_matches('\u{feff}'))
}

/// Parses lockfile text of the given kind.
pub fn parse_text(kind: SourceKind, text: &str) -> Result<Parsed> {
    match kind {
        SourceKind::CargoLock => cargo(text),
        SourceKind::NpmLock => npm(text),
        SourceKind::YarnLock => Ok(yarn(text)),
        SourceKind::PnpmLock => Ok(pnpm(text)),
        SourceKind::PoetryLock => poetry(text),
        SourceKind::UvLock => uv(text),
        SourceKind::PipfileLock => pipfile(text),
        SourceKind::Requirements => Ok(requirements(text)),
        SourceKind::GoMod => Ok(gomod(text)),
        SourceKind::GemfileLock => Ok(gemfile(text)),
        SourceKind::ComposerLock => composer(text),
        SourceKind::NugetLock => nuget(text),
        SourceKind::GradleLock => Ok(gradle(text)),
        SourceKind::PythonEnv | SourceKind::CondaEnv => bail!("environments are folders, not files"),
    }
}

/// A version string a registry could have published: starts with a digit, no paths or URLs.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn looks_like_version(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit()) && !v.contains(['/', ':', ' ', '\\'])
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '"' || c == '\'')
}

// ------------------------------------------------------------------ Rust

fn cargo(text: &str) -> Result<Parsed> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Pkg>,
    }
    #[derive(Deserialize)]
    struct Pkg {
        name: String,
        version: String,
        source: Option<String>,
        #[serde(default)]
        dependencies: Vec<String>,
    }
    let lock: Lock = toml::from_str(text).context("not a valid Cargo.lock")?;
    // Packages without a source are the workspace's own crates; what they list is direct.
    let direct: HashSet<&str> = lock
        .package
        .iter()
        .filter(|p| p.source.is_none())
        .flat_map(|p| p.dependencies.iter().map(|d| d.split(' ').next().unwrap_or(d)))
        .collect();
    let mut out = Parsed::default();
    let mut other = 0;
    for p in &lock.package {
        match p.source.as_deref() {
            None => {}
            Some(s) if s == "registry+https://github.com/rust-lang/crates.io-index" || s == "sparse+https://index.crates.io/" => {
                out.add(Ecosystem::CratesIo, &p.name, &p.version, Some(direct.contains(p.name.as_str())), None);
            }
            Some(_) => other += 1,
        }
    }
    if other > 0 {
        out.skipped += other;
        out.notes.push(format!("Not checked: {} from git or a private registry (OSV.dev only covers crates.io)", count(other, "crate", "crates")));
    }
    Ok(out)
}

// ------------------------------------------------------------------ JavaScript

fn npm(text: &str) -> Result<Parsed> {
    let v: Value = serde_json::from_str(text).context("not valid JSON")?;
    let mut out = Parsed::default();
    if let Some(pkgs) = v.get("packages").and_then(Value::as_object) {
        let root = pkgs.get("");
        let mut direct = HashSet::new();
        for key in ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] {
            if let Some(o) = root.and_then(|r| r.get(key)).and_then(Value::as_object) {
                direct.extend(o.keys().cloned());
            }
        }
        for (key, info) in pkgs {
            // Only installed packages; the root and workspace folders have no node_modules/.
            let Some(at) = key.rfind("node_modules/") else { continue };
            if info.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let name = info.get("name").and_then(Value::as_str).unwrap_or(&key[at + 13..]).to_string();
            let version = info.get("version").and_then(Value::as_str).unwrap_or("");
            let resolved = info.get("resolved").and_then(Value::as_str);
            if !looks_like_version(version) || !npm_registry(resolved) {
                out.skipped += 1;
                continue;
            }
            let dev = info.get("dev").and_then(Value::as_bool).unwrap_or(false)
                || info.get("devOptional").and_then(Value::as_bool).unwrap_or(false);
            let top_level = at == 0;
            out.add(Ecosystem::Npm, &name, version, Some(top_level && direct.contains(&name)), Some(dev));
        }
    } else if let Some(deps) = v.get("dependencies").and_then(Value::as_object) {
        npm_v1(deps, &mut out, 0);
    } else {
        bail!("no packages listed");
    }
    Ok(out)
}

fn npm_v1(deps: &serde_json::Map<String, Value>, out: &mut Parsed, depth: usize) {
    if depth > 200 {
        return;
    }
    for (name, info) in deps {
        let raw = info.get("version").and_then(Value::as_str).unwrap_or("");
        // Aliases look like "npm:real-name@1.2.3".
        let (name, version) = match raw.strip_prefix("npm:").and_then(|r| r.get(1..).and_then(|t| t.rfind('@')).map(|i| r.split_at(i + 1))) {
            Some((n, v)) => (n.to_string(), &v[1..]),
            None => (name.clone(), raw),
        };
        if looks_like_version(version) && npm_registry(info.get("resolved").and_then(Value::as_str)) {
            let dev = info.get("dev").and_then(Value::as_bool).unwrap_or(false);
            out.add(Ecosystem::Npm, &name, version, None, Some(dev));
        } else {
            out.skipped += 1;
        }
        if let Some(sub) = info.get("dependencies").and_then(Value::as_object) {
            npm_v1(sub, out, depth + 1);
        }
    }
}

/// False for git, local-file and linked packages, which aren't the registry's copy.
fn npm_registry(resolved: Option<&str>) -> bool {
    match resolved {
        None => true,
        Some(r) => !(r.starts_with("git") || r.starts_with("file:") || r.starts_with("link:") || r.contains("codeload.github.com")),
    }
}

/// `@scope/name@range` → (`@scope/name`, `range`).
fn split_at_version(spec: &str) -> Option<(&str, &str)> {
    let at = spec.get(1..)?.find('@')? + 1;
    Some((&spec[..at], &spec[at + 1..]))
}

fn yarn(text: &str) -> Parsed {
    let berry = text.lines().any(|l| l.trim_end() == "__metadata:");
    let mut out = Parsed::default();
    let mut block = YarnBlock::default();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            std::mem::take(&mut block).finish(berry, &mut out);
            block.header = Some(line.trim_end().trim_end_matches(':').to_string());
            continue;
        }
        let t = line.trim();
        if let Some(v) = t.strip_prefix("version:").or_else(|| t.strip_prefix("version ")) {
            block.version = Some(unquote(v).to_string());
        } else if let Some(v) = t.strip_prefix("resolution:") {
            block.resolution = Some(unquote(v).to_string());
        } else if let Some(v) = t.strip_prefix("resolved ") {
            block.resolved = Some(unquote(v).to_string());
        }
    }
    block.finish(berry, &mut out);
    out
}

#[derive(Default)]
struct YarnBlock {
    header: Option<String>,
    version: Option<String>,
    resolution: Option<String>,
    resolved: Option<String>,
}

impl YarnBlock {
    fn finish(self, berry: bool, out: &mut Parsed) {
        let (Some(header), Some(version)) = (self.header, self.version) else { return };
        if header == "__metadata" {
            return;
        }
        let name = if berry {
            // resolution: "@scope/name@npm:1.2.3" (or @patch: for patched npm packages).
            let Some(res) = self.resolution else { return };
            match res.find("@npm:").or_else(|| res.find("@patch:")) {
                Some(i) if i > 0 => res[..i].to_string(),
                _ => {
                    if !res.contains("@workspace:") {
                        out.skipped += 1;
                    }
                    return;
                }
            }
        } else {
            let first = unquote(header.split(',').next().unwrap_or(""));
            let Some((name, range)) = split_at_version(first) else { return };
            let local = range.starts_with("file:") || range.starts_with("link:") || range.starts_with("git") || range.contains("github:");
            if local || !npm_registry(self.resolved.as_deref()) {
                out.skipped += 1;
                return;
            }
            // Aliases: "alias@npm:real-name@^1.0.0".
            match range.strip_prefix("npm:").and_then(split_at_version) {
                Some((real, _)) => real.to_string(),
                None => name.to_string(),
            }
        };
        if looks_like_version(&version) {
            out.add(Ecosystem::Npm, &name, &version, None, None);
        } else {
            out.skipped += 1;
        }
    }
}

fn pnpm(text: &str) -> Parsed {
    let lock_version = text
        .lines()
        .find_map(|l| l.strip_prefix("lockfileVersion:"))
        .map(|v| unquote(v).to_string())
        .unwrap_or_default();
    let v5 = matches!(lock_version.chars().next(), Some('3' | '4' | '5'));
    let mut out = Parsed::default();
    let mut in_packages = false;
    let mut last: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            last = None;
            continue;
        }
        if !in_packages {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if indent == 2 && t.ends_with(':') {
            last = match pnpm_key(t.trim_end_matches(':'), v5) {
                Some((name, version)) => Some(out.add(Ecosystem::Npm, &name, &version, None, None)),
                None => {
                    out.skipped += 1;
                    None
                }
            };
        } else if indent == 4 {
            if let Some(i) = last {
                match t {
                    "dev: true" => out.packages[i].dev = all_true(out.packages[i].dev, Some(true)),
                    "dev: false" => out.packages[i].dev = Some(false),
                    _ => {}
                }
            }
        }
    }
    out
}

fn pnpm_key(key: &str, v5: bool) -> Option<(String, String)> {
    let k = unquote(key);
    let k = k.strip_prefix('/').unwrap_or(k);
    let k = k.split('(').next()?;
    let (name, version) = if v5 {
        let (n, v) = k.rsplit_once('/')?;
        (n, v.split('_').next()?)
    } else {
        let at = k.get(1..)?.rfind('@')? + 1;
        (&k[..at], &k[at + 1..])
    };
    (looks_like_version(version) && !name.is_empty()).then(|| (name.to_string(), version.to_string()))
}

// ------------------------------------------------------------------ Python

fn poetry(text: &str) -> Result<Parsed> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Pkg>,
    }
    #[derive(Deserialize)]
    struct Pkg {
        name: String,
        version: String,
        category: Option<String>,
        source: Option<Src>,
    }
    #[derive(Deserialize)]
    struct Src {
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    let lock: Lock = toml::from_str(text).context("not a valid poetry.lock")?;
    let mut out = Parsed::default();
    for p in lock.package {
        let local = p.source.and_then(|s| s.kind).is_some_and(|k| matches!(k.as_str(), "git" | "directory" | "file" | "url"));
        if local || !looks_like_version(&p.version) {
            out.skipped += 1;
            continue;
        }
        out.add(Ecosystem::PyPI, &p.name, &p.version, None, p.category.map(|c| c == "dev"));
    }
    Ok(out)
}

fn uv(text: &str) -> Result<Parsed> {
    let doc: toml::Table = toml::from_str(text).context("not a valid uv.lock")?;
    let pkgs = doc.get("package").and_then(|p| p.as_array()).cloned().unwrap_or_default();
    let source_has = |p: &toml::Value, keys: &[&str]| {
        p.get("source").and_then(|s| s.as_table()).is_some_and(|t| keys.iter().any(|k| t.contains_key(*k)))
    };
    let names = |v: Option<&toml::Value>| -> Vec<String> {
        v.and_then(|d| d.as_array())
            .map(|a| a.iter().filter_map(|d| d.get("name").and_then(|n| n.as_str()).map(str::to_string)).collect())
            .unwrap_or_default()
    };
    let local_keys = ["editable", "virtual", "directory", "path"];
    let mut direct = HashSet::new();
    let mut dev_direct = HashSet::new();
    for p in pkgs.iter().filter(|p| source_has(p, &local_keys)) {
        direct.extend(names(p.get("dependencies")));
        for key in ["dev-dependencies", "optional-dependencies"] {
            if let Some(groups) = p.get(key).and_then(|g| g.as_table()) {
                for deps in groups.values() {
                    let list = names(Some(deps));
                    if key == "dev-dependencies" {
                        dev_direct.extend(list);
                    } else {
                        direct.extend(list);
                    }
                }
            }
        }
    }
    let mut out = Parsed::default();
    for p in &pkgs {
        if source_has(p, &local_keys) {
            continue;
        }
        let (Some(name), Some(version)) = (p.get("name").and_then(|v| v.as_str()), p.get("version").and_then(|v| v.as_str())) else {
            out.skipped += 1;
            continue;
        };
        if !source_has(p, &["registry"]) || !looks_like_version(version) {
            out.skipped += 1;
            continue;
        }
        let is_direct = direct.contains(name) || dev_direct.contains(name);
        let dev = (dev_direct.contains(name) && !direct.contains(name)).then_some(true);
        out.add(Ecosystem::PyPI, name, version, Some(is_direct), dev);
    }
    Ok(out)
}

fn pipfile(text: &str) -> Result<Parsed> {
    let v: Value = serde_json::from_str(text).context("not valid JSON")?;
    let mut out = Parsed::default();
    for (section, dev) in [("default", false), ("develop", true)] {
        let Some(list) = v.get(section).and_then(Value::as_object) else { continue };
        for (name, info) in list {
            let local = ["git", "path", "file", "editable"].iter().any(|k| info.get(*k).is_some());
            let version = info.get("version").and_then(Value::as_str).map(|s| s.trim_start_matches('='));
            match version {
                Some(ver) if !local && looks_like_version(ver) => {
                    out.add(Ecosystem::PyPI, name, ver, None, Some(dev));
                }
                _ => out.skipped += 1,
            }
        }
    }
    Ok(out)
}

fn requirements(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut unpinned = 0;
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    for raw in joined.lines() {
        // A '#' starts a comment at the beginning of a line or after whitespace.
        let mut line = raw;
        if let Some(i) = raw.find('#').filter(|&i| i == 0 || raw[..i].ends_with([' ', '\t'])) {
            line = &raw[..i];
        }
        let mut line = line.trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some(i) = line.find(" -").or_else(|| line.find("\t-")) {
            line = line[..i].trim();
        }
        let line = line.split(';').next().unwrap_or("").trim();
        if line.contains("://") || line.contains(" @ ") || line.starts_with(['.', '/', '\\']) || line.contains('\\') {
            out.skipped += 1;
            continue;
        }
        let end = line.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))).unwrap_or(line.len());
        let (name, mut rest) = (&line[..end], line[end..].trim());
        if name.is_empty() {
            continue;
        }
        if rest.starts_with('[') {
            rest = rest.find(']').map(|i| rest[i + 1..].trim()).unwrap_or("");
        }
        let pinned = rest
            .split(',')
            .find_map(|s| {
                let s = s.trim();
                s.strip_prefix("===").or_else(|| s.strip_prefix("==")).map(str::trim)
            })
            .filter(|v| !v.contains('*') && looks_like_version(v));
        match pinned {
            Some(v) => {
                out.add(Ecosystem::PyPI, name, v, None, None);
            }
            None => unpinned += 1,
        }
    }
    if unpinned > 0 {
        out.skipped += unpinned;
        out.notes.push(format!("Not checked: {} without an exact == version", count(unpinned, "requirement", "requirements")));
    }
    out
}

fn parse_python_env(env: &Path, kind: SourceKind) -> Result<Parsed> {
    let mut sites = vec![env.join("Lib").join("site-packages")];
    for e in std::fs::read_dir(env.join("lib")).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().starts_with("python") {
            sites.push(e.path().join("site-packages"));
        }
    }
    let mut out = Parsed::default();
    for site in sites {
        for e in std::fs::read_dir(&site).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let meta = if name.ends_with(".dist-info") {
                e.path().join("METADATA")
            } else if name.ends_with(".egg-info") {
                if e.path().is_dir() {
                    e.path().join("PKG-INFO")
                } else {
                    e.path()
                }
            } else {
                continue;
            };
            match read_core_metadata(&meta).or_else(|| name_from_dist_dir(&name)) {
                Some((n, v)) if looks_like_version(&v) => {
                    out.add(Ecosystem::PyPI, &n, &v, None, None);
                }
                _ => out.skipped += 1,
            }
        }
    }
    if kind == SourceKind::CondaEnv {
        out.notes.push("Only Python packages are checked: OSV.dev has no data for conda's own packages".into());
    }
    Ok(out)
}

/// Name and version from a METADATA or PKG-INFO file's headers.
fn read_core_metadata(path: &Path) -> Option<(String, String)> {
    let mut text = String::new();
    std::fs::File::open(path).ok()?.take(64 * 1024).read_to_string(&mut text).ok()?;
    let (mut name, mut version) = (None, None);
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(v) = line.strip_prefix("Name:") {
            name = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Version:") {
            version = Some(v.trim().to_string());
        }
    }
    Some((name?, version?))
}

/// "requests-2.31.0.dist-info" → ("requests", "2.31.0").
fn name_from_dist_dir(dir: &str) -> Option<(String, String)> {
    let stem = dir.strip_suffix(".dist-info").or_else(|| dir.strip_suffix(".egg-info"))?;
    let (n, v) = stem.split_once('-')?;
    Some((n.to_string(), v.split('-').next()?.to_string()))
}

// ------------------------------------------------------------------ Go, Ruby, PHP, .NET, Java

fn gomod(text: &str) -> Parsed {
    let mut block: Option<&str> = None;
    let mut reqs: Vec<(String, String, bool)> = Vec::new();
    let mut replaced = HashSet::new();
    let mut handle = |kw: &str, code: &str, comment: &str, reqs: &mut Vec<(String, String, bool)>| {
        if kw == "require" {
            let mut t = code.split_whitespace();
            if let (Some(m), Some(v)) = (t.next(), t.next()) {
                reqs.push((m.to_string(), v.to_string(), comment.contains("indirect")));
            }
        } else if let Some(m) = code.split("=>").next().and_then(|l| l.split_whitespace().next()) {
            replaced.insert(m.to_string());
        }
    };
    for raw in text.lines() {
        let line = raw.trim();
        let (code, comment) = match line.split_once("//") {
            Some((c, m)) => (c.trim(), m.trim()),
            None => (line, ""),
        };
        if let Some(kw) = block {
            if code == ")" {
                block = None;
            } else if !code.is_empty() {
                handle(kw, code, comment, &mut reqs);
            }
            continue;
        }
        for kw in ["require", "replace"] {
            if let Some(rest) = code.strip_prefix(kw) {
                if rest.trim() == "(" {
                    block = Some(kw);
                } else if rest.starts_with([' ', '\t']) {
                    handle(kw, rest.trim(), comment, &mut reqs);
                }
            }
        }
    }
    let mut out = Parsed::default();
    let mut swapped = 0;
    for (module, version, indirect) in reqs {
        if replaced.contains(&module) {
            swapped += 1;
            continue;
        }
        let v = version.trim_start_matches('v').trim_end_matches("+incompatible");
        if looks_like_version(v) {
            out.add(Ecosystem::Go, &module, v, Some(!indirect), None);
        } else {
            out.skipped += 1;
        }
    }
    if swapped > 0 {
        out.skipped += swapped;
        out.notes.push(format!("Not checked: {} swapped for another copy by a replace directive", count(swapped, "module", "modules")));
    }
    out
}

fn gemfile(text: &str) -> Parsed {
    let mut section = "";
    let mut in_specs = false;
    let mut direct = HashSet::new();
    let mut gems = Vec::new();
    let mut other = 0;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            section = line.trim();
            in_specs = false;
            continue;
        }
        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        match section {
            "GEM" if in_specs && indent == 4 => {
                let t = line.trim();
                if let Some((name, rest)) = t.split_once(" (") {
                    let v = rest.trim_end_matches(')');
                    // Platform builds look like "1.13.0-x86_64-linux".
                    gems.push((name.to_string(), v.split('-').next().unwrap_or(v).to_string()));
                }
            }
            "GIT" | "PATH" if in_specs && indent == 4 => other += 1,
            "DEPENDENCIES" if indent == 2 => {
                if let Some(n) = line.split_whitespace().next() {
                    direct.insert(n.trim_end_matches('!').to_string());
                }
            }
            _ => {}
        }
    }
    let mut out = Parsed::default();
    for (name, version) in gems {
        if looks_like_version(&version) {
            let d = Some(direct.contains(&name));
            out.add(Ecosystem::RubyGems, &name, &version, d, None);
        } else {
            out.skipped += 1;
        }
    }
    if other > 0 {
        out.skipped += other;
        out.notes.push(format!("Not checked: {} from git or local paths", count(other, "gem", "gems")));
    }
    out
}

fn composer(text: &str) -> Result<Parsed> {
    let v: Value = serde_json::from_str(text).context("not valid JSON")?;
    let mut out = Parsed::default();
    for (section, dev) in [("packages", false), ("packages-dev", true)] {
        for p in v.get(section).and_then(Value::as_array).into_iter().flatten() {
            let name = p.get("name").and_then(Value::as_str).unwrap_or("");
            let version = p.get("version").and_then(Value::as_str).unwrap_or("").trim_start_matches('v');
            if name.is_empty() || !looks_like_version(version) {
                out.skipped += 1;
                continue;
            }
            out.add(Ecosystem::Packagist, name, version, None, Some(dev));
        }
    }
    Ok(out)
}

fn nuget(text: &str) -> Result<Parsed> {
    let v: Value = serde_json::from_str(text).context("not valid JSON")?;
    let frameworks = v.get("dependencies").and_then(Value::as_object).context("no dependencies listed")?;
    let mut out = Parsed::default();
    for pkgs in frameworks.values().filter_map(Value::as_object) {
        for (name, info) in pkgs {
            let kind = info.get("type").and_then(Value::as_str).unwrap_or("");
            if kind == "Project" {
                continue;
            }
            match info.get("resolved").and_then(Value::as_str) {
                Some(ver) if looks_like_version(ver) => {
                    out.add(Ecosystem::NuGet, name, ver, Some(kind == "Direct"), None);
                }
                _ => out.skipped += 1,
            }
        }
    }
    Ok(out)
}

fn gradle(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("empty=") {
            continue;
        }
        let (coord, configs) = t.split_once('=').unwrap_or((t, ""));
        let parts: Vec<&str> = coord.split(':').collect();
        if parts.len() < 3 || !looks_like_version(parts[2]) {
            out.skipped += 1;
            continue;
        }
        let test_only = !configs.is_empty() && configs.split(',').all(|c| c.to_ascii_lowercase().contains("test"));
        out.add(Ecosystem::Maven, &format!("{}:{}", parts[0], parts[1]), parts[2], None, Some(test_only));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(p: &Parsed) -> Vec<String> {
        let mut v: Vec<String> = p.packages.iter().map(|p| format!("{}@{}", p.name, p.version)).collect();
        v.sort();
        v
    }

    fn find<'a>(p: &'a Parsed, name: &str) -> &'a Package {
        p.packages.iter().find(|x| x.name == name).unwrap_or_else(|| panic!("{name} missing"))
    }

    #[test]
    fn cargo_lock() {
        let text = r#"
version = 4
[[package]]
name = "myapp"
version = "0.1.0"
dependencies = ["serde", "rand 0.8.5"]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "rand"
version = "0.8.5"
source = "sparse+https://index.crates.io/"

[[package]]
name = "libc"
version = "0.2.150"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "forked"
version = "1.0.0"
source = "git+https://example.com/forked#abc"
"#;
        let p = cargo(text).unwrap();
        assert_eq!(names(&p), ["libc@0.2.150", "rand@0.8.5", "serde@1.0.200"]);
        assert_eq!(find(&p, "serde").direct, Some(true));
        assert_eq!(find(&p, "libc").direct, Some(false));
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn npm_lock_v3_and_v1() {
        let v3 = r#"{"lockfileVersion":3,"packages":{
            "":{"name":"app","dependencies":{"lodash":"^4.17.0"},"devDependencies":{"jest":"^29"}},
            "node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
            "node_modules/jest":{"version":"29.0.0","dev":true},
            "node_modules/a/node_modules/lodash":{"version":"4.17.15"},
            "node_modules/@scope/pkg":{"version":"1.0.0"},
            "node_modules/sw-cjs":{"name":"string-width","version":"4.2.3"},
            "node_modules/fromgit":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/y.git#abc"},
            "packages/local":{"version":"1.0.0"},
            "node_modules/local":{"resolved":"packages/local","link":true}}}"#;
        let p = npm(v3).unwrap();
        assert_eq!(names(&p), ["@scope/pkg@1.0.0", "jest@29.0.0", "lodash@4.17.15", "string-width@4.2.3"]);
        assert_eq!(find(&p, "lodash").direct, Some(true));
        assert_eq!(find(&p, "jest").dev, Some(true));
        assert_eq!(find(&p, "lodash").dev, Some(false));
        assert_eq!(p.skipped, 1);

        let v1 = r#"{"lockfileVersion":1,"dependencies":{
            "event-stream":{"version":"3.3.6","dependencies":{"flatmap-stream":{"version":"0.1.1"}}},
            "alias":{"version":"npm:left-pad@1.3.0"}}}"#;
        let p = npm(v1).unwrap();
        assert_eq!(names(&p), ["event-stream@3.3.6", "flatmap-stream@0.1.1", "left-pad@1.3.0"]);
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = r#"# yarn lockfile v1

"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
  version "7.12.13"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.13.tgz"

lodash@^4.17.15:
  version "4.17.15"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz"

"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz"

mine@git+https://example.com/mine.git:
  version "1.0.0"
  resolved "git+https://example.com/mine.git#abc"
"#;
        let p = yarn(classic);
        assert_eq!(names(&p), ["@babel/code-frame@7.12.13", "lodash@4.17.15", "string-width@4.2.3"]);
        assert_eq!(p.skipped, 1);

        let berry = r#"__metadata:
  version: 6

"lodash@npm:^4.17.15":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"

"@types/node@npm:*":
  version: 20.1.0
  resolution: "@types/node@npm:20.1.0"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
"#;
        let p = yarn(berry);
        assert_eq!(names(&p), ["@types/node@20.1.0", "lodash@4.17.15"]);
        assert_eq!(p.skipped, 0);
    }

    #[test]
    fn pnpm_versions() {
        let v9 = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n        version: 4.17.15\n\npackages:\n\n  lodash@4.17.15:\n    resolution: {integrity: sha512-x}\n\n  '@babel/core@7.0.0':\n    resolution: {integrity: sha512-y}\n\nsnapshots:\n\n  lodash@4.17.15: {}\n";
        assert_eq!(names(&pnpm(v9)), ["@babel/core@7.0.0", "lodash@4.17.15"]);
        let v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /react-dom@18.2.0(react@18.2.0):\n    resolution: {integrity: x}\n    dev: true\n";
        let p = pnpm(v6);
        assert_eq!(names(&p), ["react-dom@18.2.0"]);
        assert_eq!(p.packages[0].dev, Some(true));
        let v5 = "lockfileVersion: 5.4\n\npackages:\n\n  /@babel/core/7.0.0:\n    dev: false\n  /react-dom/18.2.0_react@18.2.0:\n    dev: true\n";
        assert_eq!(names(&pnpm(v5)), ["@babel/core@7.0.0", "react-dom@18.2.0"]);
    }

    #[test]
    fn python_lockfiles() {
        let poetry_lock = r#"
[[package]]
name = "Django"
version = "3.2.0"
category = "main"

[[package]]
name = "pytest"
version = "7.0.0"
category = "dev"

[[package]]
name = "mylib"
version = "0.1.0"
[package.source]
type = "git"
url = "https://example.com/mylib.git"
"#;
        let p = poetry(poetry_lock).unwrap();
        assert_eq!(names(&p), ["Django@3.2.0", "pytest@7.0.0"]);
        assert_eq!(find(&p, "pytest").dev, Some(true));

        let uv_lock = r#"
version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "requests"
version = "2.19.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "7.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "urllib3"
version = "1.24.1"
source = { registry = "https://pypi.org/simple" }
"#;
        let p = uv(uv_lock).unwrap();
        assert_eq!(names(&p), ["pytest@7.0.0", "requests@2.19.0", "urllib3@1.24.1"]);
        assert_eq!(find(&p, "requests").direct, Some(true));
        assert_eq!(find(&p, "urllib3").direct, Some(false));
        assert_eq!(find(&p, "pytest").dev, Some(true));

        let pip = r#"{"default":{"requests":{"version":"==2.19.0"},"mine":{"git":"https://x","ref":"abc"}},"develop":{"pytest":{"version":"==7.0.0"}}}"#;
        let p = pipfile(pip).unwrap();
        assert_eq!(names(&p), ["pytest@7.0.0", "requests@2.19.0"]);
        assert_eq!(p.skipped, 1);

        let req = "# pinned\nDjango==3.2.0  # web\nrequests[security] == 2.19.0 ; python_version > '3'\nflask>=2.0\nnumpy==1.*\n-r other.txt\n-e .\nurllib3==1.24.1 \\\n    --hash=sha256:abc\ngit+https://example.com/x.git#egg=x\n";
        let p = requirements(req);
        assert_eq!(names(&p), ["Django@3.2.0", "requests@2.19.0", "urllib3@1.24.1"]);
        assert_eq!(p.skipped, 3);
    }

    #[test]
    fn go_ruby_php_dotnet_java() {
        let gomod_text = "module example.com/app\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/text v0.3.0\n\tgithub.com/pkg/errors v0.9.1 // indirect\n\tgithub.com/old/thing v1.0.0+incompatible\n\tgithub.com/swapped/mod v1.0.0\n)\n\nrequire github.com/single/one v2.1.0\n\nreplace github.com/swapped/mod => ../mod\n";
        let p = gomod(gomod_text);
        assert_eq!(
            names(&p),
            ["github.com/old/thing@1.0.0", "github.com/pkg/errors@0.9.1", "github.com/single/one@2.1.0", "golang.org/x/text@0.3.0"]
        );
        assert_eq!(find(&p, "github.com/pkg/errors").direct, Some(false));
        assert_eq!(find(&p, "golang.org/x/text").direct, Some(true));
        assert_eq!(p.skipped, 1);

        let gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.13.0-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.6.0)\n    rails (6.0.0)\n\nGIT\n  remote: https://example.com/x.git\n  specs:\n    mine (0.1.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (= 6.0.0)\n  nokogiri!\n";
        let p = gemfile(gem);
        assert_eq!(names(&p), ["nokogiri@1.13.0", "racc@1.6.0", "rails@6.0.0"]);
        assert_eq!(find(&p, "racc").direct, Some(false));
        assert_eq!(find(&p, "nokogiri").direct, Some(true));
        assert_eq!(p.skipped, 1);

        let comp = r#"{"packages":[{"name":"symfony/http-kernel","version":"v5.4.0"},{"name":"me/dev","version":"dev-main"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"}]}"#;
        let p = composer(comp).unwrap();
        assert_eq!(names(&p), ["phpunit/phpunit@9.5.0", "symfony/http-kernel@5.4.0"]);

        let nu = r#"{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.3"},"System.Text.Json":{"type":"Transitive","resolved":"6.0.0"},"MyLib":{"type":"Project"}},"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.3"}}}}"#;
        let p = nuget(nu).unwrap();
        assert_eq!(names(&p), ["Newtonsoft.Json@12.0.3", "System.Text.Json@6.0.0"]);

        let gl = "# Gradle lockfile\ncom.fasterxml.jackson.core:jackson-databind:2.9.8=compileClasspath,runtimeClasspath\njunit:junit:4.12=testCompileClasspath,testRuntimeClasspath\nempty=annotationProcessor\n";
        let p = gradle(gl);
        assert_eq!(names(&p), ["com.fasterxml.jackson.core:jackson-databind@2.9.8", "junit:junit@4.12"]);
        assert_eq!(find(&p, "junit:junit").dev, Some(true));
    }

    #[test]
    fn discovery_skips_installed_copies_and_reads_environments() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("requirements.txt"), "django==3.2.0\n").unwrap();
        std::fs::create_dir_all(root.join("web/node_modules/x")).unwrap();
        std::fs::write(root.join("web/package-lock.json"), r#"{"packages":{"node_modules/lodash":{"version":"4.17.15"}}}"#).unwrap();
        std::fs::write(root.join("web/node_modules/x/package-lock.json"), r#"{"packages":{"node_modules/evil":{"version":"1.0.0"}}}"#).unwrap();
        let site = root.join(".venv/Lib/site-packages");
        std::fs::create_dir_all(site.join("requests-2.19.0.dist-info")).unwrap();
        std::fs::write(root.join(".venv/pyvenv.cfg"), "home = x\n").unwrap();
        std::fs::write(site.join("requests-2.19.0.dist-info/METADATA"), "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n\nBody\n").unwrap();
        std::fs::create_dir_all(site.join("urllib3-1.24.1.dist-info")).unwrap();
        // A lockfile inside the environment belongs to an installed package, not the project.
        std::fs::write(site.join("requirements.txt"), "flask==0.1\n").unwrap();

        let d = discover(root, &AtomicBool::new(false), &|_| {});
        assert!(d.errors.is_empty(), "{:?}", d.errors);
        let mut kinds: Vec<SourceKind> = d.sources.iter().map(|s| s.kind).collect();
        kinds.sort();
        assert_eq!(kinds, [SourceKind::NpmLock, SourceKind::Requirements, SourceKind::PythonEnv]);
        let mut all: Vec<String> = d.packages.iter().map(|(_, p)| format!("{}@{}", p.name, p.version)).collect();
        all.sort();
        assert_eq!(all, ["django@3.2.0", "lodash@4.17.15", "requests@2.19.0", "urllib3@1.24.1"]);
    }
}
