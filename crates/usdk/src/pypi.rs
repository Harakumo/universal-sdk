//! Python: build a .venv from pinned requirements using the shared store.
//!
//! A wheel (.whl) is a zip of files that belong in site-packages. Installing one means:
//!   1. pick the right wheel for this Python, OS and CPU (tags.rs)
//!   2. make sure its files are in the store (download + verify only if missing)
//!   3. clone the wheel's top-level folders into .venv/lib/pythonX.Y/site-packages
//!   4. write launchers in .venv/bin for its commands (uvicorn, pytest, ...)
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::link::{self, Method};
use crate::lockfile::PyPackage;
use crate::net::Net;
use crate::store::{Index, Store};
use crate::tags::{self, Interp};
use crate::util::{self, safe_rel};
use crate::uv;

/// Run inside the target interpreter to learn its version, platform and install folders.
const INFO: &str = r#"
import json, platform, sys, sysconfig
print(json.dumps({
    "version": list(sys.version_info[:2]),
    "impl": sys.implementation.name,
    "platform": sysconfig.get_platform(),
    "machine": platform.machine(),
    "mac_ver": platform.mac_ver()[0],
    "gil_disabled": bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
    "glibc": platform.libc_ver()[1] if sys.platform.startswith("linux") else "",
    "paths": sysconfig.get_paths(),
}))
"#;

type FileEntry = (String, String, u64, u8);

pub struct Requirement {
    pub name: String,
    pub version: String,
    pub hashes: HashSet<String>,
}

#[derive(Serialize)]
pub struct Report {
    pub python: String,
    pub requirements: String,
    pub link_method: Method,
    pub wheels: usize,
    pub downloaded: usize,
    pub from_store: usize,
    pub files: usize,
    pub commands: Vec<String>,
    pub fetch_seconds: f64,
    pub link_seconds: f64,
    pub seconds: f64,
}

impl Report {
    pub fn print(&self) {
        println!(
            "  python  {} wheels for Python {} ({} downloaded, {} already in the store), {} files, {} commands in .venv/bin  [{:.2}s]",
            self.wheels, self.python, self.downloaded, self.from_store, self.files, self.commands.len(), self.seconds
        );
        println!(
            "          requirements: {}; link method: {:?}",
            self.requirements, self.link_method
        );
    }
}

struct Venv {
    python: PathBuf,
    purelib: PathBuf,
    platlib: PathBuf,
    scripts: PathBuf,
    data: PathBuf,
    version: String,
}

/// PyPI treats Foo_Bar, foo-bar and foo.bar as the same project.
pub fn normalize(name: &str) -> String {
    let mut out = String::new();
    let mut separator = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
        } else {
            if separator && !out.is_empty() {
                out.push('-');
            }
            separator = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// Read pinned "name==version" lines (with optional --hash), as `uv pip compile` writes them.
pub fn read_requirements(text: &str) -> Result<Vec<Requirement>> {
    let mut reqs = Vec::new();
    for raw in text.replace("\\\n", " ").lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('-') {
            bail!(
                "requirements option {} isn't supported yet",
                line.split_whitespace().next().unwrap_or(line)
            );
        }
        if line.contains(';') {
            bail!("environment markers aren't supported yet: {line}");
        }
        let mut tokens = line.split_whitespace();
        let spec = tokens.next().unwrap_or("");
        let Some((name_part, version)) = spec.split_once("==") else {
            bail!("{spec:?} is not pinned; usdk needs exact name==version lines (uv pip compile writes them)");
        };
        let name = name_part.split('[').next().unwrap_or(name_part);
        if name.is_empty() || version.is_empty() || version.contains(['<', '>', '=', ',', '*']) {
            bail!("{spec:?} is not an exact pin");
        }
        let name = normalize(name);
        check_pin(&name, version)?;
        let mut hashes = HashSet::new();
        for token in tokens {
            match token
                .strip_prefix("--hash=")
                .map(|h| h.strip_prefix("sha256:"))
            {
                Some(Some(hex)) => {
                    hashes.insert(hex.to_string());
                }
                Some(None) => {
                    bail!("{name}=={version}: only sha256 hashes are supported (found {token})")
                }
                None => {}
            }
        }
        reqs.push(Requirement {
            name,
            version: version.to_string(),
            hashes,
        });
    }
    Ok(reqs)
}

/// Names and versions become parts of URLs and of cache paths, and they arrive in files that
/// travel with a project: only the characters PyPI itself allows, so "../" can't appear.
fn check_pin(name: &str, version: &str) -> Result<()> {
    let name_ok = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let version_ok = version.chars().any(|c| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '!' | '-' | '_'));
    if !name_ok || !version_ok {
        bail!("{name:?}=={version:?} is not a valid package name and version");
    }
    Ok(())
}

/// A Python version request for `uv python find`, such as "3.13", "cpython@3.12" or ">=3.11".
/// It comes from files in the project (.python-version, usdk.toml), so anything that could be
/// read as a path to a program or as an option is refused.
pub fn version_request(text: &str) -> Option<&str> {
    let text = text.trim();
    let ok = !text.is_empty()
        && text.len() <= 64
        && !text.starts_with('-')
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '.' | '@' | '+' | '-' | '<' | '>' | '=' | '!' | '~' | ',' | '*'
                )
        });
    ok.then_some(text)
}

fn run(command: &mut Command, what: &str) -> Result<()> {
    let status = command
        .stdout(Stdio::null())
        .status()
        .with_context(|| format!("running {what}"))?;
    if !status.success() {
        bail!("{what} failed");
    }
    Ok(())
}

/// Does this folder declare Python dependencies usdk can install?
pub fn has_python(project: &Path) -> bool {
    ["requirements.txt", "requirements.in", "uv.lock"]
        .iter()
        .any(|f| project.join(f).exists())
        || fs::read_to_string(project.join("pyproject.toml"))
            .map(|t| t.contains("[project]"))
            .unwrap_or(false)
}

/// The interpreter for the venv: --python, $USDK_PYTHON, .python-version (found by uv), or python3.
pub fn find_python(project: &Path, requested: Option<&str>) -> String {
    if let Some(python) = requested {
        return python.to_string();
    }
    if let Ok(python) = std::env::var("USDK_PYTHON") {
        return python;
    }
    if let Ok(text) = fs::read_to_string(project.join(".python-version")) {
        match version_request(text.lines().next().unwrap_or("")) {
            Some(wanted) => {
                if let Some(found) = uv::find(wanted) {
                    return found;
                }
            }
            None => {
                eprintln!("usdk: ignoring .python-version: it must hold a version such as 3.13")
            }
        }
    }
    "python3".to_string()
}

/// Is pyproject.toml the file that lists this project's dependencies? With `dynamic =
/// ["dependencies"]` only the project's build code knows them. usdk doesn't run that, but it nearly
/// always takes them from the requirements file next to it.
fn lists_dependencies(project: &Path) -> bool {
    let text = fs::read_to_string(project.join("pyproject.toml")).unwrap_or_default();
    let file: toml::Table = toml::from_str(&text).unwrap_or_default();
    let dynamic = file
        .get("project")
        .and_then(|p| p.get("dynamic")?.as_array())
        .is_some_and(|fields| fields.iter().any(|f| f.as_str() == Some("dependencies")));
    let requirements = ["requirements.txt", "requirements.in"]
        .iter()
        .any(|name| project.join(name).exists());
    text.contains("[project]") && !(dynamic && requirements)
}

/// Pinned requirements for this machine. A pinned requirements.txt is used as is; uv.lock,
/// pyproject.toml or loose requirements are pinned by uv in a temporary folder (resolution is
/// delegated to uv, as decided in docs/spec.md). The project itself is never changed.
fn requirements_for(project: &Path, python: &str, store: &Store) -> Result<(String, String)> {
    let req = project.join("requirements.txt");
    if req.exists() {
        let text = fs::read_to_string(&req)?;
        if read_requirements(&text).is_ok() {
            return Ok((text, "requirements.txt".into()));
        }
    }
    let tmp = store.tmp_path();
    fs::create_dir_all(&tmp)?;
    let out = tmp.join("requirements.txt");
    let uv = uv::Uv::new(python)?;
    let compile = |input: &Path| -> Result<()> {
        let mut command = uv.read(project, &["pip", "compile", "--generate-hashes"]);
        let hint = match input.ends_with("pyproject.toml") {
            true => format!(
                ". If this project needs that and you trust it, first run `uv pip compile \
                 pyproject.toml --generate-hashes -o requirements.txt` yourself, in {}",
                project.display()
            ),
            false => String::new(),
        };
        run(command.arg("-o").arg(&out).arg(input), "uv pip compile")
            .with_context(|| format!("uv could not pin the versions. {}{hint}", uv::RULE))
    };
    let note = if project.join("uv.lock").exists() {
        let universal = tmp.join("universal.txt");
        let mut export = uv.read(
            project,
            &[
                "export",
                "--frozen",
                "--no-emit-project",
                "--no-emit-local",
                "--no-hashes",
                "--format",
                "requirements-txt",
            ],
        );
        run(export.arg("-o").arg(&universal), "uv export")?;
        compile(&universal)?;
        "uv.lock (pinned for this machine by uv)"
    } else if lists_dependencies(project) {
        compile(Path::new("pyproject.toml"))?;
        "pyproject.toml (resolved by uv)"
    } else if req.exists() {
        compile(Path::new("requirements.txt"))?;
        "requirements.txt (pinned by uv)"
    } else {
        compile(Path::new("requirements.in"))?;
        "requirements.in (pinned by uv)"
    };
    let text = fs::read_to_string(&out)?;
    let _ = fs::remove_dir_all(&tmp);
    Ok((text, note.into()))
}

fn interpreter(python: &Path) -> Result<(Interp, HashMap<String, PathBuf>)> {
    let ask = |compat: bool| -> Result<Value> {
        let mut command = Command::new(python);
        command.args(["-I", "-c", INFO]);
        if compat {
            command.env("SYSTEM_VERSION_COMPAT", "0"); // old-SDK builds report macOS 10.16
        }
        let out = command.output().context("asking Python about itself")?;
        if !out.status.success() {
            bail!(
                "{} didn't run: {}",
                python.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    let mut info = ask(false)?;
    if info["mac_ver"].as_str().unwrap_or("").starts_with("10.16") {
        info = ask(true)?;
    }
    let version = info["version"].as_array().context("no version")?;
    let field = |key: &str| info[key].as_str().unwrap_or("").to_string();
    let interp = Interp {
        major: version.first().and_then(|v| v.as_u64()).unwrap_or(3) as u32,
        minor: version.get(1).and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        implementation: field("impl"),
        platform: field("platform"),
        machine: field("machine"),
        mac_ver: field("mac_ver"),
        gil_disabled: info["gil_disabled"].as_bool().unwrap_or(false),
        glibc: field("glibc"),
    };
    let paths = info["paths"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|p| (k.clone(), PathBuf::from(p))))
                .collect()
        })
        .unwrap_or_default();
    Ok((interp, paths))
}

/// Which files PyPI has for name==version. Cached in the store: releases don't change.
fn release_files(
    store: &Store,
    net: &Net,
    req: &Requirement,
) -> Result<Vec<(String, String, String)>> {
    let rel = format!("pypi/{}/{}.json", req.name, req.version);
    let files = match store.read_meta(&rel) {
        Some(cached) => cached,
        None => {
            let data: Value = serde_json::from_slice(&net.get(&format!(
                "https://pypi.org/pypi/{}/{}/json",
                req.name, req.version
            ))?)?;
            let files: Vec<Value> = data["urls"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|u| json!({"filename": u["filename"], "url": u["url"], "sha256": u["digests"]["sha256"]}))
                .collect();
            let files = Value::Array(files);
            store.write_meta(&rel, &files)?;
            files
        }
    };
    Ok(files
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|f| {
                    Some((
                        f["filename"].as_str()?.to_string(),
                        f["url"].as_str()?.to_string(),
                        f["sha256"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Choose a wheel: (sha256, filename, url to download or None if already stored).
fn pick(
    store: &Store,
    net: &Net,
    req: &Requirement,
    rank: &HashMap<String, usize>,
) -> Result<(String, String, Option<String>)> {
    let mut best: Option<(usize, String, String, Option<String>)> = None;
    for sha in &req.hashes {
        // A locked wheel may already be in the store: then no network at all.
        if let Some(Index {
            filename: Some(name),
            ..
        }) = store.read_index("pypi", sha)?
        {
            // The lock could give the hash of another package. Then PyPI's list of files decides.
            let (named, version) = name_version(&name);
            let same = normalize(&named) == normalize(&req.name) && version == req.version;
            if let Some(r) = tags::wheel_rank(&name, rank).filter(|_| same) {
                if best.as_ref().is_none_or(|b| r < b.0) {
                    best = Some((r, sha.clone(), name, None));
                }
            }
        }
    }
    if let Some((_, sha, name, _)) = best {
        return Ok((sha, name, None));
    }
    let mut not_locked = 0;
    for (name, url, sha) in release_files(store, net, req)? {
        if !name.ends_with(".whl") {
            continue;
        }
        if let Some(r) = tags::wheel_rank(&name, rank) {
            if !req.hashes.is_empty() && !req.hashes.contains(&sha) {
                not_locked += 1; // e.g. a wheel uploaded after the lock was written: never a candidate
                continue;
            }
            if best.as_ref().is_none_or(|b| r < b.0) {
                best = Some((r, sha, name, Some(url)));
            }
        }
    }
    let Some((_, sha, name, url)) = best else {
        if not_locked > 0 {
            bail!("{}=={}: PyPI has wheels for this Python and platform, but none of them match the hashes in the lock; refusing to install", req.name, req.version);
        }
        bail!("{}=={}: no wheel for this Python and platform (building from source isn't supported yet)", req.name, req.version);
    };
    if !req.hashes.is_empty() && !req.hashes.contains(&sha) {
        bail!("{name} doesn't match the hashes in the lock; refusing to install it");
    }
    let url = if store.has_index("pypi", &sha) {
        None
    } else {
        url
    };
    Ok((sha, name, url))
}

fn name_version(filename: &str) -> (String, String) {
    let mut parts = filename.split('-');
    (
        parts.next().unwrap_or("").to_string(),
        parts.next().unwrap_or("").to_string(),
    )
}

/// Download a wheel, check its sha256, and add its files to the store.
fn ingest(store: &Store, net: &Net, sha: &str, filename: &str, url: &str) -> Result<()> {
    let blob = net.get(url)?;
    if util::hex(&Sha256::digest(&blob)) != sha {
        bail!("sha256 mismatch for {filename}; refusing to install it");
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(&blob[..]))
        .with_context(|| format!("opening {filename}"))?;
    let mut files = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry
            .name()
            .with_context(|| format!("reading a file name in {filename}"))?;
        let Some(rel) = safe_rel(&name, 0) else {
            continue;
        };
        drop(name);
        let executable = entry.unix_mode().map(|m| m & 0o111 != 0).unwrap_or(false);
        let mut data = Vec::with_capacity((entry.size() as usize).min(1 << 24));
        entry.read_to_end(&mut data)?;
        files.push((
            rel,
            store.add_bytes(&data, executable)?,
            data.len() as u64,
            executable as u8,
        ));
    }
    let (name, version) = name_version(filename);
    let index = Index {
        name,
        version,
        source: url.to_string(),
        filename: Some(filename.to_string()),
        bins: BTreeMap::new(),
        files,
    };
    store.write_index("pypi", sha, &index)
}

fn shebang(python: &Path) -> String {
    let p = python.to_string_lossy();
    if p.contains(' ') || p.len() > 120 {
        format!("#!/bin/sh\n'''exec' \"{p}\" \"$0\" \"$@\"\n' '''") // long or spaced paths: re-exec via sh
    } else {
        format!("#!{p}")
    }
}

fn place_file(store: &Store, method: Method, file: &FileEntry, target: &Path) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    link::place(
        method,
        &store.file_path(&file.1, file.3 == 1),
        target,
        file.3 == 1,
    )
    .with_context(|| format!("placing {}", target.display()))
}

/// Scripts shipped in <name>.data/scripts get their "#!python" line pointed at this venv.
fn write_script(store: &Store, file: &FileEntry, target: &Path, python: &Path) -> Result<()> {
    let mut content = fs::read(store.file_path(&file.1, file.3 == 1))?;
    if content.starts_with(b"#!python") {
        let rest = content
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| content[i + 1..].to_vec())
            .unwrap_or_default();
        content = format!("{}\n", shebang(python)).into_bytes();
        content.extend(rest);
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    util::remove_path(target)?;
    fs::write(target, content)?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// Write .venv/bin/<command> for each console script, as pip and uv do.
fn write_launchers(entry_points: &Path, bin: &Path, python: &Path) -> Result<Vec<String>> {
    let text = fs::read_to_string(entry_points)?;
    let (mut section, mut written) = (String::new(), Vec::new());
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if section != "console_scripts" && section != "gui_scripts" {
            continue;
        }
        let Some((command, spec)) = line.split_once('=') else {
            continue;
        };
        let (command, spec) = (command.trim(), spec.split('[').next().unwrap_or("").trim());
        let Some((module, attr)) = spec.split_once(':') else {
            continue;
        };
        let (module, attr) = (module.trim(), attr.trim());
        if command.is_empty() || command.contains('/') || module.is_empty() || attr.is_empty() {
            continue;
        }
        let import = attr.split('.').next().unwrap_or(attr);
        let script = format!(
            "{}\n# -*- coding: utf-8 -*-\nimport re\nimport sys\nfrom {module} import {import}\nif __name__ == \"__main__\":\n    sys.argv[0] = re.sub(r\"(-script\\.pyw|\\.exe)?$\", \"\", sys.argv[0])\n    sys.exit({attr}())\n",
            shebang(python)
        );
        let path = bin.join(command);
        util::remove_path(&path)?;
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        written.push(command.to_string());
    }
    Ok(written)
}

/// The entries a wheel writes straight into site-packages: its top-level folders and files, and
/// the first path component of anything under `<name>.data/purelib` or `<name>.data/platlib`.
fn site_tops(index: &Index) -> BTreeSet<&str> {
    let (name, version) = name_version(index.filename.as_deref().unwrap_or(""));
    let data_dir = format!("{name}-{version}.data");
    let mut tops = BTreeSet::new();
    for file in &index.files {
        let mut parts = file.0.split('/');
        let top = parts.next().unwrap_or("");
        if top != data_dir {
            tops.insert(top);
        } else if matches!(parts.next(), Some("purelib" | "platlib")) {
            tops.extend(parts.next());
        }
    }
    tops
}

/// Site-packages entries that more than one wheel of this install writes into: namespace packages
/// such as zope/, google/ or ruamel/. Wheels are placed in parallel, and a folder can only be
/// cloned whole while nothing else puts files in it, so these are merged file by file instead.
fn shared_tops<'a>(indexes: impl IntoIterator<Item = &'a Index>) -> HashSet<String> {
    let mut wheels: HashMap<&str, usize> = HashMap::new();
    for index in indexes {
        for top in site_tops(index) {
            *wheels.entry(top).or_default() += 1;
        }
    }
    wheels
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(top, _)| top.to_string())
        .collect()
}

/// Put one wheel into the venv: clone each top-level folder in one call when possible.
fn place_wheel(
    store: &Store,
    method: Method,
    index: &Index,
    tree: Option<&Path>,
    venv: &Venv,
    shared: &HashSet<String>,
) -> Result<(usize, Vec<String>)> {
    let (name, version) = name_version(index.filename.as_deref().unwrap_or(""));
    let data_dir = format!("{name}-{version}.data");
    let mut tops: BTreeMap<&str, Vec<&FileEntry>> = BTreeMap::new();
    for file in &index.files {
        tops.entry(file.0.split('/').next().unwrap_or(""))
            .or_default()
            .push(file);
    }
    let (mut count, mut entry_points, mut dist_info) = (0, None, None);
    for (top, files) in &tops {
        if *top == data_dir {
            continue;
        }
        let dest = venv.purelib.join(top);
        if top.ends_with(".dist-info") {
            dist_info = Some(dest.clone());
            if let Some(f) = files
                .iter()
                .find(|f| f.0 == format!("{top}/entry_points.txt"))
            {
                entry_points = Some(store.file_path(&f.1, f.3 == 1));
            }
        }
        let cloned = match (method, tree) {
            (Method::Clone, Some(tree))
                if !shared.contains(*top) && fs::symlink_metadata(&dest).is_err() =>
            {
                match link::clone_path(&tree.join(top), &dest) {
                    Ok(()) => true,
                    // Something else created it in the meantime: merge file by file below.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
                    Err(e) => {
                        return Err(e).with_context(|| format!("cloning into {}", dest.display()))
                    }
                }
            }
            _ => false,
        };
        if !cloned {
            for file in files {
                place_file(store, method, file, &venv.purelib.join(&file.0))?; // shared namespace folders
            }
        }
        count += files.len();
    }
    if let Some(files) = tops.get(data_dir.as_str()) {
        for file in files {
            let rest = &file.0[data_dir.len() + 1..];
            let Some((scheme, sub)) = rest.split_once('/') else {
                continue;
            };
            let target = match scheme {
                "purelib" => venv.purelib.join(sub),
                "platlib" => venv.platlib.join(sub),
                "data" => venv.data.join(sub),
                "headers" => venv
                    .data
                    .join("include")
                    .join("site")
                    .join(format!("python{}", venv.version))
                    .join(&name)
                    .join(sub),
                "scripts" => {
                    write_script(store, file, &venv.scripts.join(sub), &venv.python)?;
                    count += 1;
                    continue;
                }
                _ => continue,
            };
            place_file(store, method, file, &target)?;
            count += 1;
        }
    }
    let commands = match entry_points {
        Some(path) => write_launchers(&path, &venv.scripts, &venv.python)?,
        None => Vec::new(),
    };
    if let Some(dist) = dist_info {
        let installer = dist.join("INSTALLER"); // who installed it, as pip records (a new file)
        util::remove_path(&installer)?;
        fs::write(installer, "usdk\n")?;
    }
    Ok((count, commands))
}

/// The pinned Python packages of a project, for usdk.lock or a direct install.
pub fn lock_requirements(
    project: &Path,
    python: &str,
    store: &Store,
) -> Result<(Vec<PyPackage>, String)> {
    let (text, source) = requirements_for(project, python, store)?;
    let packages = read_requirements(&text)?
        .into_iter()
        .map(|r| {
            let mut hashes: Vec<String> = r
                .hashes
                .into_iter()
                .map(|h| format!("sha256:{h}"))
                .collect();
            hashes.sort();
            PyPackage {
                name: r.name,
                version: r.version,
                hashes,
            }
        })
        .collect();
    Ok((packages, source))
}

pub fn python_version(python: &str) -> Result<String> {
    let out = Command::new(python)
        .args([
            "-I",
            "-c",
            "import sys; print('%d.%d' % sys.version_info[:2])",
        ])
        .output()
        .context("running Python")?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn install(
    project: &Path,
    home: &Path,
    store: &Store,
    packages: &[PyPackage],
    source: &str,
    link_mode: &str,
    jobs: usize,
    python: &str,
    compile: bool,
    undo: Option<&util::Undo>,
    quiet: bool,
) -> Result<Report> {
    let started = Instant::now();
    let mut reqs = Vec::with_capacity(packages.len());
    for p in packages {
        let name = normalize(&p.name);
        check_pin(&name, &p.version)?;
        reqs.push(Requirement {
            name,
            version: p.version.clone(),
            hashes: p
                .hashes
                .iter()
                .map(|h| h.strip_prefix("sha256:").unwrap_or(h).to_string())
                .collect(),
        });
    }
    let venv_dir = home.join(".venv");
    // Which wheels fit is a property of the interpreter, so ask it before touching the old .venv.
    // Everything that can fail for reasons outside the project (downloads, a damaged store) then
    // happens while the old environment is still in place.
    let (interp, _) = interpreter(Path::new(python))?;
    let rank = tags::ranking(&interp)?;
    let net = Net::new();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs.max(1))
        .build()?;
    let picks = pool.install(|| {
        reqs.par_iter()
            .map(|r| pick(store, &net, r, &rank))
            .collect::<Result<Vec<_>>>()
    })?;
    let mut missing: Vec<(String, String, String)> = picks
        .iter()
        .filter_map(|(sha, name, url)| url.as_ref().map(|u| (sha.clone(), name.clone(), u.clone())))
        .collect();
    missing.sort();
    missing.dedup();
    if !missing.is_empty() && !quiet {
        eprintln!(
            "python: downloading {} of {} wheels into the store...",
            missing.len(),
            picks.len()
        );
    }
    pool.install(|| {
        missing
            .par_iter()
            .try_for_each(|(sha, name, url)| ingest(store, &net, sha, name, url))
    })?;
    let fetched = Instant::now();

    let state_dir = util::own_dir(home)?;
    let probe = store.probe_file()?;
    let method = link::choose(link_mode, &probe, &state_dir);
    let _ = fs::remove_file(&probe);
    let keys: Vec<String> = picks
        .iter()
        .map(|p| p.0.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let indexes: HashMap<String, Index> = pool.install(|| {
        keys.par_iter()
            .map(|key| -> Result<(String, Index)> {
                Ok((
                    key.clone(),
                    store
                        .read_index("pypi", key)?
                        .with_context(|| format!("store is missing wheel {key}"))?,
                ))
            })
            .collect::<Result<HashMap<_, _>>>()
    })?;
    let trees: HashMap<String, PathBuf> = if method == Method::Clone {
        pool.install(|| {
            keys.par_iter()
                .map(|key| -> Result<(String, PathBuf)> {
                    Ok((key.clone(), store.ensure_tree("pypi", key, &indexes[key])?))
                })
                .collect::<Result<HashMap<_, _>>>()
        })?
    } else {
        HashMap::new()
    };
    util::clear(&project.join(".venv"), undo)?; // start clean
    util::clear(&venv_dir, undo)?;
    // A venv is a folder with a link to the interpreter, pyvenv.cfg and an empty site-packages.
    // -I: without it Python looks for its modules in the current folder first, so a venv.py in the
    // project would run.
    run(
        Command::new(python)
            .args(["-I", "-m", "venv", "--without-pip"])
            .arg(&venv_dir),
        "python -m venv",
    )?;
    let venv_python = venv_dir.join("bin").join("python");
    let (_, paths) = interpreter(&venv_python)?;
    let path = |key: &str| {
        paths
            .get(key)
            .cloned()
            .with_context(|| format!("Python didn't report its {key} folder"))
    };
    let venv = Venv {
        python: venv_python.clone(),
        purelib: path("purelib")?,
        platlib: path("platlib")?,
        scripts: path("scripts")?,
        data: path("data")?,
        version: format!("{}.{}", interp.major, interp.minor),
    };
    fs::create_dir_all(&venv.purelib)?;
    let shared = shared_tops(keys.iter().map(|key| &indexes[key]));
    let placed = pool.install(|| {
        keys.par_iter()
            .map(|key| {
                place_wheel(
                    store,
                    method,
                    &indexes[key],
                    trees.get(key).map(|t| t.as_path()),
                    &venv,
                    &shared,
                )
            })
            .collect::<Result<Vec<_>>>()
    })?;
    if compile {
        run(
            Command::new(&venv_python)
                .args(["-I", "-S", "-m", "compileall", "-q"]) // -S: and no .pth file of a package
                .arg(&venv.purelib),
            "compiling bytecode",
        )?;
    }
    util::link_into_project(project, home, ".venv")?;
    store.register_project(project, "pypi", &keys)?;
    let done = Instant::now();
    let mut commands: Vec<String> = placed.iter().flat_map(|(_, c)| c.clone()).collect();
    commands.sort();
    Ok(Report {
        python: venv.version.clone(),
        requirements: source.to_string(),
        link_method: method,
        wheels: picks.len(),
        downloaded: missing.len(),
        from_store: picks.len() - missing.len(),
        files: placed.iter().map(|(n, _)| n).sum(),
        commands,
        fetch_seconds: (fetched - started).as_secs_f64(),
        link_seconds: (done - fetched).as_secs_f64(),
        seconds: (done - started).as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_with_hashes_and_comments() {
        let reqs = read_requirements("# header\nTyping_Extensions==4.16.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\n    # via pydantic\n").unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].name, "typing-extensions");
        assert_eq!(reqs[0].version, "4.16.0");
        assert_eq!(reqs[0].hashes.len(), 2);
        assert!(read_requirements("requests>=2\n").is_err());
        assert!(read_requirements("foo==1.0 ; python_version < '3.11'\n").is_err());
    }

    #[test]
    fn names_and_versions_cannot_carry_paths_or_options() {
        assert!(read_requirements("numpy==2.5.5\nfoo-bar==1.0.post1+cpu\n").is_ok());
        // A version is used in a URL and in a cache path: "../" must never get that far.
        assert!(read_requirements("foo==../../../../tmp/x/../../pypi/requests/2.32.3\n").is_err());
        assert!(read_requirements("foo/bar==1.0\n").is_err());
        assert!(read_requirements("foo==..\n").is_err());
        // Only sha256 is checked, so another algorithm must not pass as "no hashes".
        assert!(read_requirements("foo==1.0 --hash=sha512:abc\n").is_err());
        assert_eq!(version_request(" 3.13\n"), Some("3.13"));
        assert_eq!(version_request("cpython@3.12"), Some("cpython@3.12"));
        assert_eq!(version_request(">=3.11,<3.14"), Some(">=3.11,<3.14"));
        for bad in [
            "./tools/python",
            "/usr/bin/python3",
            "--directory=/tmp",
            "3.13 --system",
            "",
        ] {
            assert_eq!(version_request(bad), None, "{bad}");
        }
    }

    fn wheel(filename: &str, paths: &[&str]) -> Index {
        Index {
            name: String::new(),
            version: String::new(),
            source: String::new(),
            filename: Some(filename.to_string()),
            bins: BTreeMap::new(),
            files: paths
                .iter()
                .map(|p| (p.to_string(), String::new(), 0, 0))
                .collect(),
        }
    }

    #[test]
    fn folders_that_several_wheels_fill_are_merged_not_cloned() {
        let interface = wheel(
            "zope_interface-8.7-cp313-cp313-macosx_11_0_arm64.whl",
            &[
                "zope/interface/__init__.py",
                "zope_interface-8.7.dist-info/METADATA",
            ],
        );
        let event = wheel(
            "zope_event-6.2-py3-none-any.whl",
            &[
                "zope/event/__init__.py",
                "zope_event-6.2.dist-info/METADATA",
            ],
        );
        // A wheel can also reach a folder through its .data part; scripts and headers go elsewhere.
        let extra = wheel(
            "extra-1.0-py3-none-any.whl",
            &[
                "extra-1.0.data/purelib/six.py",
                "extra-1.0.data/scripts/tool",
                "extra-1.0.dist-info/METADATA",
            ],
        );
        let six = wheel(
            "six-1.17.0-py2.py3-none-any.whl",
            &["six.py", "six-1.17.0.dist-info/METADATA"],
        );
        assert_eq!(
            site_tops(&extra),
            BTreeSet::from(["extra-1.0.dist-info", "six.py"])
        );
        let shared = shared_tops([&interface, &event, &extra, &six]);
        assert_eq!(
            shared,
            HashSet::from(["zope".to_string(), "six.py".to_string()])
        );
        assert!(shared_tops([&interface, &six]).is_empty());
    }
}
