//! JavaScript: build node_modules from package-lock.json using the shared store.
//!
//! The lockfile already lists every package, the exact folder it goes in ("node_modules/a",
//! "node_modules/a/node_modules/b"), its tarball URL and an integrity hash. Installing means:
//!   1. make sure each tarball's files are in the store (download + verify only if missing)
//!   2. clone each package's ready-made folder into node_modules, exactly where npm puts it
//!   3. create node_modules/.bin links for the commands packages provide
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use base64::Engine;
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use sha2::Digest;

use crate::link::{self, Method};
use crate::lockfile::JsPackage;
use crate::net::Net;
use crate::scripts::{self, ScriptRun};
use crate::security::{is_name, is_version};
use crate::store::{Index, Store};
use crate::util::{self, safe_rel};

const HASHES: [&str; 4] = ["sha1", "sha256", "sha384", "sha512"]; // weakest to strongest

/// npm only ever changes the lock for usdk. git stays off: a project's .npmrc can name any program
/// as its "git", and npm would run it for a git dependency (which usdk can't install yet anyway).
pub const LOCK_ONLY: [&str; 7] = [
    "--package-lock-only",
    "--ignore-scripts",
    "--allow-git=none", // since npm 11.9
    "--git=git",
    "--no-audit",
    "--no-fund",
    "--loglevel=error",
];

pub struct Package {
    pub path: String,
    pub name: String,
    pub version: String,
    url: String,
    algo: String,
    digest: Vec<u8>,
    pub key: String,
    has_script: bool,
}

#[derive(Serialize)]
pub struct Report {
    pub project: String,
    pub store: String,
    pub modules_dir: Option<String>,
    pub lock: String,
    pub link_method: Method,
    pub packages: usize,
    pub downloaded: usize,
    pub from_store: usize,
    pub other_platform_skipped: usize,
    pub files: usize,
    pub commands: Vec<String>,
    pub install_scripts_not_run: Vec<String>,
    pub install_scripts_run: Vec<ScriptRun>,
    pub downloaded_bytes: u64,
    pub store_files_added: u64,
    pub store_files_reused: u64,
    pub fetch_seconds: f64,
    pub link_seconds: f64,
    pub seconds: f64,
}

impl Report {
    pub fn print(&self) {
        println!(
            "  js      {} packages ({} downloaded, {} already in the store), {} files, {} commands in node_modules/.bin  [{:.2}s]",
            self.packages, self.downloaded, self.from_store, self.files, self.commands.len(), self.seconds
        );
        println!(
            "          lock: {}; link method: {:?}",
            self.lock, self.link_method
        );
        if self.other_platform_skipped > 0 {
            println!(
                "          skipped {} builds meant for other operating systems or CPUs",
                self.other_platform_skipped
            );
        }
        if !self.install_scripts_not_run.is_empty() {
            println!(
                "          install scripts not run (off by default): {}",
                self.install_scripts_not_run.join(", ")
            );
        }
        for run in &self.install_scripts_run {
            let place = if run.sandboxed {
                "in the sandbox (no network, writes only to its folder)"
            } else {
                "WITHOUT a sandbox"
            };
            if run.ok {
                println!(
                    "          ran {} for {} {place} [{:.2}s]",
                    run.events.join(", "),
                    run.package,
                    run.seconds
                );
            } else {
                println!(
                    "          FAILED: {} script of {} {place}; log: {}",
                    run.events.last().map(String::as_str).unwrap_or("install"),
                    run.package,
                    run.log
                );
                for line in run
                    .output_tail
                    .lines()
                    .rev()
                    .take(6)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                {
                    println!("            {line}");
                }
            }
        }
        if let Some(dir) = &self.modules_dir {
            println!("          node_modules lives in {dir} (linked into the project)");
        }
        println!(
            "          downloaded {:.1} MB; the store gained {} files and reused {} identical ones",
            self.downloaded_bytes as f64 / 1e6,
            self.store_files_added,
            self.store_files_reused
        );
    }
}

fn parse_integrity(sri: &str) -> Result<(String, Vec<u8>)> {
    let mut best: Option<(usize, String, Vec<u8>)> = None;
    for item in sri.split_whitespace() {
        let Some((algo, b64)) = item.split_once('-') else {
            continue;
        };
        let Some(rank) = HASHES.iter().position(|h| *h == algo) else {
            continue;
        };
        let digest = base64::engine::general_purpose::STANDARD
            .decode(b64.split('?').next().unwrap_or(b64))
            .with_context(|| format!("bad integrity value {sri}"))?;
        if best.as_ref().is_none_or(|(r, _, _)| rank > *r) {
            best = Some((rank, algo.to_string(), digest));
        }
    }
    best.map(|(_, algo, digest)| (algo, digest))
        .with_context(|| format!("unsupported integrity value {sri}"))
}

fn hash(algo: &str, data: &[u8]) -> Vec<u8> {
    match algo {
        "sha512" => sha2::Sha512::digest(data).to_vec(),
        "sha384" => sha2::Sha384::digest(data).to_vec(),
        "sha256" => sha2::Sha256::digest(data).to_vec(),
        _ => sha1::Sha1::digest(data).to_vec(),
    }
}

fn node_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    }
}

fn node_cpu() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    }
}

/// npm's os/cpu fields: ["darwin"] is an allow-list, ["!win32"] a deny-list.
fn platform_ok(values: &[String], current: &str) -> bool {
    if values.iter().any(|v| v.strip_prefix('!') == Some(current)) {
        return false;
    }
    let allowed: Vec<&String> = values.iter().filter(|v| !v.starts_with('!')).collect();
    allowed.is_empty() || allowed.iter().any(|v| v.as_str() == current)
}

fn strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(s) => vec![s.clone()],
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

/// Find the lockfile to install from. Without a package-lock.json (yarn or pnpm projects),
/// npm resolves one in a temporary folder (guided by yarn.lock if present); the project
/// itself is never changed.
fn find_lock(project: &Path, store: &Store) -> Result<(PathBuf, String, Option<PathBuf>)> {
    let lock = project.join("package-lock.json");
    if lock.exists() {
        return Ok((lock, "package-lock.json".into(), None));
    }
    if !project.join("package.json").exists() {
        bail!("no package.json in {}", project.display());
    }
    let tmp = store.tmp_path();
    fs::create_dir_all(&tmp)?;
    let mut note = "package.json (versions resolved by npm)".to_string();
    for name in ["package.json", "yarn.lock", ".npmrc"] {
        if project.join(name).exists() {
            fs::copy(project.join(name), tmp.join(name))?;
            if name == "yarn.lock" {
                note = "yarn.lock (converted by npm)".into();
            }
        }
    }
    if project.join("pnpm-lock.yaml").exists() && note.starts_with("package.json") {
        note = "package.json ranges (pnpm-lock.yaml isn't read yet)".into();
    }
    let status = Command::new("npm")
        .env("USDK_SHIM_BYPASS", "1")
        .arg("install")
        .args(LOCK_ONLY)
        .current_dir(&tmp)
        .stdout(Stdio::null())
        .status()
        .context("running npm to create a lockfile")?;
    if !status.success() {
        bail!(
            "npm could not resolve the dependencies of {}",
            project.display()
        );
    }
    Ok((tmp.join("package-lock.json"), note, Some(tmp)))
}

/// The other package manager whose lock file this project uses, when it has no package-lock.json.
pub fn other_tool(project: &Path) -> Option<&'static str> {
    let has = |name: &str| project.join(name).exists();
    if has("package-lock.json") {
        return None;
    }
    let tools = [
        ("yarn.lock", "yarn"),
        ("pnpm-lock.yaml", "pnpm"),
        ("bun.lock", "bun"),
    ];
    tools
        .iter()
        .find(|(file, _)| has(file))
        .map(|(_, tool)| *tool)
}

/// One place where package-lock.json puts a package.
pub struct Placed {
    pub path: String,
    /// The folder's name. It differs from the package's name for an alias ("x": "npm:y@1").
    pub folder: String,
    pub name: String,
    pub version: String,
}

/// Every copy of every package in package-lock.json; none when there is no such file.
pub fn copies(project: &Path) -> Vec<Placed> {
    let lock: Value = fs::read(project.join("package-lock.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null);
    let packages = lock["packages"].as_object();
    packages
        .into_iter()
        .flatten()
        .filter_map(|(path, entry)| {
            let folder = path.rsplit_once("node_modules/")?.1.to_string();
            Some(Placed {
                path: path.clone(),
                name: entry["name"].as_str().unwrap_or(&folder).to_string(),
                version: entry["version"].as_str().unwrap_or("?").to_string(),
                folder,
            })
        })
        .filter(|c| is_name(&c.folder) && is_name(&c.name) && is_version(&c.version))
        .collect()
}

/// Every package entry of a package-lock.json, for all platforms (filtering happens at install).
pub fn entries_from_package_lock(path: &Path) -> Result<Vec<JsPackage>> {
    let lock: Value = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    )?;
    let Some(entries) = lock["packages"].as_object() else {
        bail!("package-lock.json must be lockfileVersion 2 or 3 (written by npm 7 or newer)");
    };
    let mut out = Vec::new();
    for (path, meta) in entries {
        if path.is_empty() || meta["inBundle"] == Value::Bool(true) {
            continue; // the project itself / shipped inside its parent's tarball
        }
        if path.chars().any(char::is_control) {
            bail!("package-lock.json has a folder name with a line break or another control character; refusing to use it");
        }
        if meta["link"] == Value::Bool(true) {
            bail!("{path}: npm workspaces (linked packages) are not supported yet");
        }
        let (Some(url), Some(integrity)) = (meta["resolved"].as_str(), meta["integrity"].as_str())
        else {
            bail!("{path}: the lockfile entry needs a tarball URL and an integrity hash");
        };
        if !url.starts_with("https://") && !url.starts_with("http://") {
            bail!("{path}: only registry tarballs are supported yet (found {url})");
        }
        out.push(JsPackage {
            path: path.clone(),
            name: meta["name"].as_str().map(String::from).unwrap_or_else(|| {
                path.rsplit("node_modules/")
                    .next()
                    .unwrap_or(path)
                    .to_string()
            }),
            version: meta["version"].as_str().unwrap_or("?").to_string(),
            url: url.to_string(),
            integrity: integrity.to_string(),
            os: strings(&meta["os"]),
            cpu: strings(&meta["cpu"]),
            install_script: meta["hasInstallScript"] == Value::Bool(true),
        });
    }
    Ok(out)
}

/// A lock entry says which folder its package goes in. Lock files travel with the project, so
/// a folder outside node_modules ("../../.ssh", "/tmp/x") is refused, never followed.
fn check_path(path: &str) -> Result<()> {
    if !util::is_safe_rel(path) || !path.starts_with("node_modules/") {
        bail!("the lock places a package at {path:?}, which is not a folder inside node_modules; refusing to install from it");
    }
    Ok(())
}

/// The lock entries that apply to this machine, ready to install.
fn select(entries: &[JsPackage]) -> Result<(Vec<Package>, usize)> {
    let (os, cpu) = (node_os(), node_cpu());
    let (mut packages, mut skipped) = (Vec::new(), 0);
    for entry in entries {
        check_path(&entry.path)?;
        if !platform_ok(&entry.os, os) || !platform_ok(&entry.cpu, cpu) {
            skipped += 1; // e.g. the Windows or Linux build of a native tool
            continue;
        }
        let (algo, digest) = parse_integrity(&entry.integrity)?;
        packages.push(Package {
            key: format!("{algo}-{}", util::hex(&digest)),
            path: entry.path.clone(),
            name: entry.name.clone(),
            version: entry.version.clone(),
            url: entry.url.clone(),
            algo,
            digest,
            has_script: entry.install_script,
        });
    }
    Ok((packages, skipped))
}

/// The lock entries for a JS project: its package-lock.json, or one npm resolves for it.
pub fn lock_entries(project: &Path, store: &Store) -> Result<(Vec<JsPackage>, String)> {
    let (path, note, temp) = find_lock(project, store)?;
    let entries = entries_from_package_lock(&path);
    if let Some(temp) = temp {
        let _ = fs::remove_dir_all(temp);
    }
    Ok((entries?, note))
}

/// Read the "bin" field of package.json: the commands this package provides.
fn read_bins(name: &str, manifest: Option<&[u8]>) -> BTreeMap<String, String> {
    let mut bins = BTreeMap::new();
    let Some(meta) = manifest.and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok()) else {
        return bins;
    };
    let short = name.rsplit('/').next().unwrap_or(name).to_string();
    let pairs: Vec<(String, String)> = match &meta["bin"] {
        Value::String(target) => vec![(short, target.clone())],
        Value::Object(map) => map
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|t| (k.clone(), t.to_string())))
            .collect(),
        _ => Vec::new(),
    };
    for (command, target) in pairs {
        if command.is_empty()
            || command.contains('/')
            || command.contains('\\')
            || command == "."
            || command == ".."
        {
            continue;
        }
        if let Some(rel) = safe_rel(&target, 0) {
            bins.insert(command, rel);
        }
    }
    bins
}

/// Download one tarball, check its integrity hash, and add its files to the store.
fn ingest(store: &Store, net: &Net, pkg: &Package) -> Result<()> {
    let blob = net.get(&pkg.url)?;
    if hash(&pkg.algo, &blob) != pkg.digest {
        bail!(
            "integrity check failed for {}@{}; refusing to install it",
            pkg.name,
            pkg.version
        );
    }
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&blob[..]));
    let mut contents: BTreeMap<String, (Vec<u8>, bool)> = BTreeMap::new();
    for entry in archive
        .entries()
        .with_context(|| format!("reading {}", pkg.url))?
    {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue; // like npm: ignore symlinks, hard links and devices
        }
        let raw = entry.path()?.to_string_lossy().into_owned();
        let Some(rel) = safe_rel(&raw, 1) else {
            continue;
        }; // drop the top folder ("package/")
        let executable = entry
            .header()
            .mode()
            .map(|m| m & 0o111 != 0)
            .unwrap_or(false);
        // The size in the header is only a hint: a wrong one must not reserve gigabytes.
        let mut data = Vec::with_capacity((entry.size() as usize).min(1 << 24));
        entry.read_to_end(&mut data)?;
        contents.insert(rel, (data, executable));
    }
    let bins = read_bins(
        &pkg.name,
        contents
            .get("package.json")
            .map(|(data, _)| data.as_slice()),
    );
    let targets: HashSet<&String> = bins.values().collect();
    let mut files = Vec::with_capacity(contents.len());
    for (rel, (data, executable)) in &contents {
        let executable = *executable || targets.contains(rel); // npm makes command targets executable
        files.push((
            rel.clone(),
            store.add_bytes(data, executable)?,
            data.len() as u64,
            executable as u8,
        ));
    }
    let index = Index {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        source: pkg.url.clone(),
        filename: None,
        bins,
        files,
    };
    store.write_index("npm", &pkg.key, &index)
}

/// Put one package at `dest`: one folder clone when possible, otherwise file by file.
fn link_package(
    store: &Store,
    method: Method,
    index: &Index,
    tree: Option<&Path>,
    dest: &Path,
) -> Result<usize> {
    if let (Method::Clone, Some(tree)) = (method, tree) {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        match link::clone_path(tree, dest) {
            Ok(()) => return Ok(index.files.len()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {} // merge file by file below
            Err(e) => return Err(e).with_context(|| format!("cloning into {}", dest.display())),
        }
    }
    let mut made = HashSet::new();
    for (rel, digest, _size, exec) in &index.files {
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            if made.insert(parent.to_path_buf()) {
                fs::create_dir_all(parent)?;
            }
        }
        link::place(
            method,
            &store.file_path(digest, *exec == 1),
            &target,
            *exec == 1,
        )
        .with_context(|| format!("placing {}", target.display()))?;
    }
    Ok(index.files.len())
}

/// node_modules/.bin/vite -> ../vite/bin/vite.js, so `npm run` and npx find the commands.
fn link_bins(
    home: &Path,
    packages: &[Package],
    indexes: &HashMap<String, Index>,
) -> Result<Vec<String>> {
    let mut ordered: Vec<&Package> = packages.iter().collect();
    ordered.sort_by_key(|p| p.path.matches("node_modules/").count()); // direct dependencies win
    let mut created = Vec::new();
    for pkg in ordered {
        let Some(cut) = pkg
            .path
            .rfind("node_modules/")
            .map(|i| i + "node_modules/".len())
        else {
            continue;
        };
        let bin_dir = home.join(&pkg.path[..cut]).join(".bin");
        for (command, rel) in &indexes[&pkg.key].bins {
            let link = bin_dir.join(command);
            if fs::symlink_metadata(&link).is_ok() {
                continue;
            }
            fs::create_dir_all(&bin_dir)?;
            std::os::unix::fs::symlink(Path::new("..").join(&pkg.path[cut..]).join(rel), &link)?;
            created.push(command.clone());
        }
    }
    Ok(created)
}

#[allow(clippy::too_many_arguments)]
pub fn install(
    project: &Path,
    home: &Path,
    store: &Store,
    entries: &[JsPackage],
    lock_note: &str,
    link_mode: &str,
    jobs: usize,
    allow_scripts: &[String],
    undo: Option<&util::Undo>,
    quiet: bool,
) -> Result<Report> {
    let started = Instant::now();
    let (packages, skipped) = select(entries)?;
    let mut unique: BTreeMap<&str, &Package> = BTreeMap::new();
    for pkg in &packages {
        unique.entry(pkg.key.as_str()).or_insert(pkg); // the same tarball can sit at several paths
    }
    let keys: Vec<String> = unique.keys().map(|k| k.to_string()).collect();
    let node_modules = home.join("node_modules");
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs.max(1))
        .build()?;
    // What the store has under this very name and version. A lock could give the hash of another
    // package; then the download has to show what belongs to that hash.
    let mut indexes: HashMap<String, Index> = pool.install(|| {
        unique
            .par_iter()
            .filter_map(|(key, pkg)| {
                let found = store.read_index("npm", key).transpose()?;
                let same = |i: &Index| i.name == pkg.name && i.version == pkg.version;
                match found {
                    Ok(index) if !same(&index) => None,
                    found => Some(found.map(|index| (key.to_string(), index))),
                }
            })
            .collect::<Result<_>>()
    })?;
    let missing: Vec<&Package> = unique
        .values()
        .filter(|p| !indexes.contains_key(&p.key))
        .copied()
        .collect();

    let net = Net::new();
    if !missing.is_empty() && !quiet {
        eprintln!(
            "js: downloading {} of {} packages into the store...",
            missing.len(),
            unique.len()
        );
    }
    pool.install(|| {
        missing
            .par_iter()
            .try_for_each(|pkg| ingest(store, &net, pkg))
    })?;
    let fetched = Instant::now();

    // Everything that can fail for reasons outside the project (downloads, a damaged store) comes
    // before the old node_modules is removed, so a failed install leaves the project as it was.
    let state_dir = util::own_dir(home)?;
    let probe = store.probe_file()?;
    let method = link::choose(link_mode, &probe, &state_dir);
    let _ = fs::remove_file(&probe);
    for pkg in &missing {
        let index = store
            .read_index("npm", &pkg.key)?
            .with_context(|| format!("store is missing the index for {}", pkg.key))?;
        indexes.insert(pkg.key.clone(), index);
    }
    let trees: HashMap<String, PathBuf> = if method == Method::Clone {
        pool.install(|| {
            keys.par_iter()
                .map(|key| -> Result<(String, PathBuf)> {
                    Ok((key.clone(), store.ensure_tree("npm", key, &indexes[key])?))
                })
                .collect::<Result<HashMap<_, _>>>()
        })?
    } else {
        HashMap::new()
    };
    util::clear(&project.join("node_modules"), undo)?; // start clean, like `npm ci`
    util::clear(&node_modules, undo)?;
    fs::create_dir_all(&node_modules)?;
    // Parents before children: node_modules/a must exist before node_modules/a/node_modules/b.
    let mut by_depth: BTreeMap<usize, Vec<&Package>> = BTreeMap::new();
    for pkg in &packages {
        by_depth
            .entry(pkg.path.matches("node_modules/").count())
            .or_default()
            .push(pkg);
    }
    let mut files = 0;
    for group in by_depth.values() {
        let counts = pool.install(|| {
            group
                .par_iter()
                .map(|pkg| {
                    link_package(
                        store,
                        method,
                        &indexes[&pkg.key],
                        trees.get(&pkg.key).map(|t| t.as_path()),
                        &home.join(&pkg.path),
                    )
                })
                .collect::<Result<Vec<usize>>>()
        })?;
        files += counts.iter().sum::<usize>();
    }
    let commands = link_bins(home, &packages, &indexes)?;
    util::link_into_project(project, home, "node_modules")?;
    store.register_project(project, "npm", &keys)?;

    // Install scripts: off unless allow-listed, and then only inside the sandbox. Deeper
    // packages first, so dependencies are built before the packages that use them.
    let (mut allowed, blocked): (Vec<&Package>, Vec<&Package>) = packages
        .iter()
        .filter(|p| p.has_script)
        .partition(|p| allow_scripts.iter().any(|a| a == &p.name));
    allowed.sort_by_key(|p| {
        (
            std::cmp::Reverse(p.path.matches("node_modules/").count()),
            p.path.clone(),
        )
    });
    let path_env = format!(
        "{}:{}",
        node_modules.join(".bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut script_runs = Vec::new();
    for pkg in allowed {
        let dir = home.join(&pkg.path);
        if method == Method::Hardlink {
            scripts::make_private(&dir)?;
        }
        if !quiet {
            eprintln!(
                "js: running the install scripts of {} in the sandbox...",
                pkg.name
            );
        }
        script_runs.push(scripts::run(
            &dir,
            &pkg.name,
            &pkg.version,
            project,
            &path_env,
            &node_modules.join(".usdk-scripts"),
        )?);
    }
    let done = Instant::now();

    let mut scripts: Vec<String> = blocked.iter().map(|p| p.name.clone()).collect();
    scripts.sort();
    scripts.dedup();
    Ok(Report {
        project: project.to_string_lossy().to_string(),
        store: store.root.to_string_lossy().to_string(),
        modules_dir: (home != project).then(|| home.to_string_lossy().to_string()),
        lock: lock_note.to_string(),
        link_method: method,
        packages: packages.len(),
        downloaded: missing.len(),
        from_store: unique.len() - missing.len(),
        other_platform_skipped: skipped,
        files,
        commands,
        install_scripts_not_run: scripts,
        install_scripts_run: script_runs,
        downloaded_bytes: net.bytes.load(Ordering::Relaxed),
        store_files_added: store.new_files.load(Ordering::Relaxed),
        store_files_reused: store.reused_files.load(Ordering::Relaxed),
        fetch_seconds: (fetched - started).as_secs_f64(),
        link_seconds: (done - fetched).as_secs_f64(),
        seconds: (done - started).as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_filters_follow_npm_rules() {
        let list = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(platform_ok(&list(&["darwin"]), "darwin"));
        assert!(!platform_ok(&list(&["linux"]), "darwin"));
        assert!(!platform_ok(&list(&["!darwin"]), "darwin"));
        assert!(platform_ok(&[], "darwin"));
    }

    #[test]
    fn integrity_uses_the_strongest_hash() {
        let sri = format!("sha1-AAAA sha512-{}==", "A".repeat(86));
        assert_eq!(parse_integrity(&sri).unwrap().0, "sha512");
    }

    #[test]
    fn lock_entries_must_stay_inside_node_modules() {
        let entry = |path: &str| JsPackage {
            path: path.into(),
            name: "x".into(),
            version: "1.0.0".into(),
            url: "https://registry.npmjs.org/x/-/x-1.0.0.tgz".into(),
            integrity: format!("sha512-{}==", "A".repeat(86)),
            os: vec![],
            cpu: vec![],
            install_script: false,
        };
        for good in [
            "node_modules/x",
            "node_modules/@scope/x",
            "node_modules/a/node_modules/x",
        ] {
            assert!(select(&[entry(good)]).is_ok(), "{good}");
        }
        for bad in [
            "../escaped",
            "node_modules/../../escaped",
            "/tmp/escaped",
            "node_modules",
            "x",
            "node_modules//x",
        ] {
            assert!(select(&[entry(bad)]).is_err(), "{bad}");
        }
    }

    #[test]
    fn bins_are_sanitized() {
        let bins = read_bins(
            "@scope/tool",
            Some(br#"{"bin": {"tool": "./bin/t.js", "../evil": "x.js", "esc": "../../x"}}"#),
        );
        assert_eq!(bins.len(), 1);
        assert_eq!(bins["tool"], "bin/t.js");
        let single = read_bins("@scope/tool", Some(br#"{"bin": "cli.js"}"#));
        assert_eq!(single["tool"], "cli.js");
    }
}
