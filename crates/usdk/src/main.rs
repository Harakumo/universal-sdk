//! usdk: one content-addressed package store per machine, linked into projects instead of
//! copied. JavaScript and Python; see docs/spec.md.
mod fix;
mod link;
mod lockfile;
mod mcp;
mod native;
mod net;
mod npm;
mod pypi;
mod scripts;
mod security;
mod shims;
mod store;
mod tags;
mod util;
mod uv;
mod why;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};

#[derive(Parser)]
#[command(
    name = "usdk",
    version,
    about = "One package store per machine for JavaScript and Python, linked into projects instead of copied"
)]
struct Cli {
    /// Store folder (default: $USDK_STORE or ~/.usdk/store/v1)
    #[arg(long, global = true)]
    store: Option<PathBuf>,
    /// Print a JSON report instead of a summary (for scripts and AI agents)
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Args, Clone)]
struct InstallOpts {
    /// How to put store files into the project (default: usdk.toml's link-mode, or auto)
    #[arg(long, value_parser = ["auto", "clone", "hardlink", "copy"])]
    link_mode: Option<String>,
    /// Keep node_modules and .venv in this local folder and symlink them into the project
    #[arg(long, env = "USDK_MODULES_DIR")]
    modules_dir: Option<PathBuf>,
    /// Parallel downloads and links
    #[arg(long, default_value_t = 16)]
    jobs: usize,
    /// Install only one ecosystem
    #[arg(long, value_parser = ["js", "python"])]
    only: Option<String>,
    /// Python for .venv (default: usdk.toml's python-version, $USDK_PYTHON, .python-version, python3)
    #[arg(long)]
    python: Option<String>,
    /// Compile Python bytecode at install time, as pip does
    #[arg(long)]
    compile: bool,
    /// Let these packages run their install scripts, inside the sandbox (comma-separated;
    /// adds to usdk.toml's allow-scripts)
    #[arg(long, value_delimiter = ',')]
    allow_scripts: Vec<String>,
    /// Install even when a locked version has a known vulnerability at or above the block level
    #[arg(long)]
    allow_vulnerable: bool,
}

#[derive(Clone, ValueEnum)]
enum ShimAction {
    Install,
    Uninstall,
}

#[derive(Subcommand)]
enum Cmd {
    /// Install a project's JS and Python dependencies from the store (usdk.lock first if present)
    Install {
        #[arg(default_value = ".")]
        project: PathBuf,
        #[command(flatten)]
        opts: InstallOpts,
    },
    /// Write usdk.lock: one lock pinning the project's JS and Python packages
    Lock {
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Python used to pin the Python side
        #[arg(long)]
        python: Option<String>,
    },
    /// Add JS packages (npm picks the versions), then install
    Add {
        #[arg(required = true)]
        packages: Vec<String>,
        /// Add them as devDependencies
        #[arg(short = 'D', long)]
        dev: bool,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[command(flatten)]
        opts: InstallOpts,
    },
    /// Remove JS packages, then install
    Remove {
        #[arg(required = true)]
        packages: Vec<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[command(flatten)]
        opts: InstallOpts,
    },
    /// Check the locked packages: vulnerabilities and malware (OSV), provenance, look-alike names
    Audit {
        #[arg(default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        python: Option<String>,
    },
    /// Upgrade packages, run your tests, and roll everything back if they fail
    Upgrade {
        /// Packages, optionally with a version: lodash, lodash@4.17.21, torch==2.15.0. One that other
        /// packages bring in moves as far as they allow; package.json stays as it is
        #[arg(required = true)]
        packages: Vec<String>,
        /// Command run from the project folder after the upgrade, e.g. "npm test"
        #[arg(long)]
        test: Option<String>,
        /// Which ecosystem the package is from (default: wherever the project uses it)
        #[arg(long, value_parser = ["js", "python"])]
        ecosystem: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[command(flatten)]
        opts: InstallOpts,
    },
    /// Explain why a package is in the project: the chain of dependencies that pulls it in
    Why {
        package: String,
        #[arg(long, default_value = ".")]
        project: PathBuf,
    },
    /// Serve usdk to AI agents over the Model Context Protocol (stdio JSON-RPC)
    Mcp,
    /// Turn identical files in Pods, Gradle caches, DerivedData or build folders into APFS clones
    Dedupe {
        #[arg(required = true)]
        folders: Vec<PathBuf>,
        /// Only measure; change nothing
        #[arg(long)]
        dry_run: bool,
        /// Ignore files smaller than this many bytes
        #[arg(long, default_value_t = 16384)]
        min_size: u64,
    },
    /// Write requirements.txt back out from usdk.lock, for tools that need it
    Export {
        #[arg(default_value = ".")]
        project: PathBuf,
    },
    /// Install or remove the npm and pip shims (~/.usdk/shims)
    Shims {
        action: ShimAction,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Show what the store holds
    Store,
    /// Delete packages that no registered project uses any more
    Gc {
        #[arg(long)]
        dry_run: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let json_output = cli.json;
    match run(cli) {
        Ok(value) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).unwrap_or_default()
                );
            }
            if value["ok"] == Value::Bool(false) {
                std::process::exit(1); // e.g. an install the security policy stopped
            }
        }
        Err(error) => {
            if json_output {
                println!("{}", json!({"ok": false, "error": format!("{error:#}")}));
            } else {
                eprintln!("usdk: error: {error:#}");
            }
            std::process::exit(1);
        }
    }
}

fn run(cli: Cli) -> Result<Value> {
    let quiet = cli.json;
    if let Cmd::Shims { action, dir } = &cli.command {
        return shim_command(
            action,
            dir.clone().unwrap_or_else(shims::default_dir),
            quiet,
        );
    }
    if let Cmd::Mcp = cli.command {
        mcp::serve()?;
        return Ok(json!({"ok": true}));
    }
    if let Cmd::Dedupe {
        folders,
        dry_run,
        min_size,
    } = &cli.command
    {
        let report = native::dedupe(folders, *dry_run, *min_size)?;
        if !quiet {
            report.print();
        }
        return Ok(serde_json::to_value(report)?);
    }
    let store = store::Store::open(cli.store)?;
    match cli.command {
        Cmd::Install { project, opts } => {
            install(&store, &project, &opts, None, &fix::Asked::Nothing, quiet)
        }
        Cmd::Lock { project, python } => lock(&store, &project, python.as_deref(), quiet),
        Cmd::Add {
            packages,
            dev,
            project,
            mut opts,
        } => {
            opts.only.get_or_insert_with(|| "js".into()); // add/remove only touch JS
            let names: Vec<String> = packages.iter().map(|spec| spec_name(spec)).collect();
            let warnings = security::check_names("npm", &names);
            if !quiet {
                security::print_name_warnings(&warnings);
            }
            let mut out = edit_and_install(&store, &project, &opts, Some(&names), quiet, |js| {
                let save = if dev { "--save-dev" } else { "--save" };
                npm_lock(js, &["install", save], &packages)
            })?;
            out["name_warnings"] = serde_json::to_value(&warnings)?;
            Ok(out)
        }
        Cmd::Remove {
            packages,
            project,
            mut opts,
        } => {
            opts.only.get_or_insert_with(|| "js".into());
            edit_and_install(&store, &project, &opts, None, quiet, |js| {
                npm_lock(js, &["uninstall"], &packages)
            })
        }
        Cmd::Audit { project, python } => audit(&store, &project, python.as_deref(), quiet),
        Cmd::Upgrade {
            packages,
            test,
            ecosystem,
            project,
            opts,
        } => upgrade(
            &store,
            &project,
            &packages,
            test.as_deref(),
            ecosystem.as_deref(),
            &opts,
            quiet,
        ),
        Cmd::Why { package, project } => why_command(&project, &package, quiet),
        Cmd::Mcp | Cmd::Dedupe { .. } => unreachable!(),
        Cmd::Export { project } => export(&project, quiet),
        Cmd::Shims { .. } => unreachable!(),
        Cmd::Store => {
            let stats = store.stats()?;
            if !quiet {
                println!(
                    "store: {}\n  {} npm packages and {} wheels, used by {} projects\n  {} unique files, {:.1} MB (without file-level dedupe: {:.1} MB)",
                    stats.store,
                    stats.packages.get("npm").unwrap_or(&0),
                    stats.packages.get("pypi").unwrap_or(&0),
                    stats.projects,
                    stats.files,
                    stats.bytes as f64 / 1e6,
                    stats.bytes_without_file_dedup as f64 / 1e6
                );
            }
            Ok(serde_json::to_value(stats)?)
        }
        Cmd::Gc { dry_run } => {
            let report = store.gc(dry_run)?;
            if !quiet {
                println!(
                    "gc: kept {} projects; {} {} packages and {} files ({:.1} MB)",
                    report.projects_kept,
                    if dry_run { "would remove" } else { "removed" },
                    report.packages_removed,
                    report.files_removed,
                    report.bytes_removed as f64 / 1e6
                );
            }
            Ok(serde_json::to_value(report)?)
        }
    }
}

/// Where the JS and Python parts of a project live (usdk.toml can point at subfolders).
struct Folders {
    root: PathBuf,
    js: PathBuf,
    py: PathBuf,
    config: lockfile::Config,
}

fn folders(project: &Path) -> Result<Folders> {
    let root = fs::canonicalize(project)
        .with_context(|| format!("{} is not a folder", project.display()))?;
    let config = lockfile::read_config(&root)?;
    // usdk.toml travels with the project, so the folders it names must stay inside it: a cloned
    // repository must not be able to point an install at some other folder on the disk.
    let inside = |key: &str, dir: &Option<String>| -> Result<PathBuf> {
        let Some(given) = dir.as_deref() else {
            return Ok(root.clone());
        };
        let d = given.trim_end_matches('/');
        let d = d.strip_prefix("./").unwrap_or(d);
        if d.is_empty() || d == "." {
            return Ok(root.clone());
        }
        let outside = || {
            anyhow!("usdk.toml: [project] {key} = {given:?} must be a folder inside the project")
        };
        if !util::is_safe_rel(d) {
            return Err(outside());
        }
        let path = root.join(d);
        match fs::canonicalize(&path) {
            Ok(real) if !real.starts_with(&root) => Err(outside()), // a link that leads out
            _ => Ok(path),
        }
    };
    let js = inside("js", &config.project.js)?;
    let py = inside("python", &config.project.python)?;
    Ok(Folders {
        root,
        js,
        py,
        config,
    })
}

fn python_for(f: &Folders, requested: Option<&str>) -> String {
    if let Some(python) = requested {
        return python.to_string();
    }
    if let Some(version) = &f.config.project.python_version {
        match pypi::version_request(version) {
            Some(wanted) => {
                if let Some(found) = uv::find(wanted) {
                    return found;
                }
            }
            None => eprintln!(
                "usdk: ignoring [project] python-version in usdk.toml: it must be a version such as 3.13"
            ),
        }
    }
    pypi::find_python(&f.py, None)
}

/// What an install will put in place: from usdk.lock, or from each ecosystem's own lock.
struct Plan {
    js: Option<(PathBuf, Vec<lockfile::JsPackage>, String)>,
    py: Option<(PathBuf, Vec<lockfile::PyPackage>, String, String)>,
    from_usdk_lock: bool,
}

impl Plan {
    fn js_entries(&self) -> &[lockfile::JsPackage] {
        self.js.as_ref().map(|j| j.1.as_slice()).unwrap_or(&[])
    }
    fn py_packages(&self) -> &[lockfile::PyPackage] {
        self.py.as_ref().map(|p| p.1.as_slice()).unwrap_or(&[])
    }
}

fn plan(
    store: &store::Store,
    f: &Folders,
    only: Option<&str>,
    python: Option<&str>,
) -> Result<Plan> {
    let lock = lockfile::read_lock(&f.root)?;
    let locked_js = lock.as_ref().and_then(|l| l.js.as_ref());
    let locked_py = lock.as_ref().and_then(|l| l.python.as_ref());
    let do_js =
        only != Some("python") && (locked_js.is_some() || f.js.join("package.json").exists());
    let do_py = only != Some("js") && (locked_py.is_some() || pypi::has_python(&f.py));
    if !do_js && !do_py {
        bail!("nothing to install in {}: no usdk.lock, package.json, requirements, pyproject.toml or uv.lock", f.root.display());
    }
    let js = match (do_js, locked_js) {
        (false, _) => None,
        (true, Some(js)) => Some((
            f.js.clone(),
            js.package.clone(),
            format!("usdk.lock ({} entries)", js.package.len()),
        )),
        (true, None) => {
            let (entries, note) = npm::lock_entries(&f.js, store)?;
            Some((f.js.clone(), entries, note))
        }
    };
    let py = if do_py {
        let python = python_for(f, python);
        Some(match locked_py {
            Some(py) => (
                f.py.clone(),
                py.package.clone(),
                format!("usdk.lock ({} packages)", py.package.len()),
                python,
            ),
            None => {
                let (packages, note) = pypi::lock_requirements(&f.py, &python, store)?;
                (f.py.clone(), packages, note, python)
            }
        })
    } else {
        None
    };
    Ok(Plan {
        js,
        py,
        from_usdk_lock: lock.is_some(),
    })
}

/// `undo` keeps the old node_modules or .venv, for commands that may have to put it back.
fn install(
    store: &store::Store,
    project: &Path,
    opts: &InstallOpts,
    undo: Option<&util::Undo>,
    asked: &fix::Asked,
    quiet: bool,
) -> Result<Value> {
    let f = folders(project)?;
    let plan = plan(store, &f, opts.only.as_deref(), opts.python.as_deref())?;
    let link_mode = opts
        .link_mode
        .clone()
        .or_else(|| f.config.install.link_mode.clone())
        .unwrap_or_else(|| "auto".into());
    if !quiet {
        let from = if plan.from_usdk_lock {
            " | from usdk.lock"
        } else {
            ""
        };
        println!(
            "usdk {} | store: {}{from}",
            env!("CARGO_PKG_VERSION"),
            store.root.display()
        );
    }
    let mut out = json!({"ok": true, "project": f.root.to_string_lossy(), "from_usdk_lock": plan.from_usdk_lock});

    // Security first: nothing is downloaded when a locked version is known malware or has an
    // advisory at or above the block level.
    let policy = security::Policy::from_config(&f.config.security)?;
    let vulns = security::check_vulnerabilities(
        store,
        &security::queries(plan.js_entries(), plan.py_packages())?,
        &policy,
    );
    if !quiet {
        vulns.print();
    }
    let blocked = vulns.blocked;
    out["audit"] = serde_json::to_value(&vulns)?;
    if blocked > 0 && !opts.allow_vulnerable {
        // A folder from $USDK_MODULES_DIR is there for the next command too.
        let from_env = std::env::var_os("USDK_MODULES_DIR").map(PathBuf::from);
        let modules_dir = opts.modules_dir.as_deref();
        let modules_dir = modules_dir.filter(|dir| from_env.as_deref() != Some(dir));
        let advice = fix::advice(project, &f.js, &f.py, modules_dir, &vulns, asked);
        let mut lines = vec![format!(
            "install stopped before downloading anything: {blocked} {} at or above the block level ({})",
            if blocked == 1 { "advisory" } else { "advisories" },
            format!("{:?}", policy.block_at).to_ascii_lowercase()
        )];
        lines.extend(advice.lines());
        if !quiet {
            eprintln!("usdk: {}", lines.join("\n      "));
        }
        out["ok"] = json!(false);
        out["error"] = json!(lines.join("; "));
        out["fix"] = json!(advice.fixes);
        return Ok(out);
    }
    if blocked > 0 && !quiet {
        eprintln!("usdk: warning: installing {blocked} blocked advisories anyway, because of --allow-vulnerable");
    }

    let mut allow = f.config.install.allow_scripts.clone();
    allow.extend(opts.allow_scripts.iter().cloned());
    if let Some((dir, entries, note)) = &plan.js {
        let home = util::modules_home(dir, opts.modules_dir.as_deref())?;
        let report = npm::install(
            dir, &home, store, entries, note, &link_mode, opts.jobs, &allow, undo, quiet,
        )?;
        if !quiet {
            report.print();
        }
        out["js"] = serde_json::to_value(&report)?;
    }
    if let Some((dir, packages, note, python)) = &plan.py {
        let home = util::modules_home(dir, opts.modules_dir.as_deref())?;
        let report = pypi::install(
            dir,
            &home,
            store,
            packages,
            note,
            &link_mode,
            opts.jobs,
            python,
            opts.compile,
            undo,
            quiet,
        )?;
        if !quiet {
            report.print();
        }
        out["python"] = serde_json::to_value(&report)?;
    }
    Ok(out)
}

/// The files `add`, `remove` and `upgrade` change, saved so a failed or blocked change can be undone.
struct Snapshot(Vec<Saved>);

struct Saved {
    path: PathBuf,
    /// Where it points, if it is a link.
    link: Option<PathBuf>,
    data: Option<Vec<u8>>,
}

impl Snapshot {
    fn take(f: &Folders) -> Result<Snapshot> {
        let mut paths = vec![f.root.join(lockfile::LOCK)];
        // npm keeps a yarn.lock or npm-shrinkwrap.json in step as well.
        for name in [
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "yarn.lock",
        ] {
            paths.push(f.js.join(name));
        }
        for name in [
            "requirements.txt",
            "requirements.in",
            "pyproject.toml",
            "uv.lock",
        ] {
            paths.push(f.py.join(name));
        }
        // Which store packages the project uses, for gc. usdk never makes a link here, so one that
        // came with the project goes away unread.
        for folder in [&f.js, &f.py] {
            let own = folder.join(".usdk");
            util::drop_link(&own)?;
            util::drop_link(&own.join("state.json"))?;
            paths.push(own.join("state.json"));
        }
        paths.sort();
        paths.dedup();
        let save = |path: PathBuf| Saved {
            link: fs::read_link(&path).ok(),
            data: fs::read(&path).ok(),
            path,
        };
        Ok(Snapshot(paths.into_iter().map(save).collect()))
    }

    fn restore(&self) -> Result<()> {
        for Saved { path, link, data } in &self.0 {
            if fs::read_link(path).ok() != *link {
                // usdk.lock was a link: writing its old text here would copy a file from elsewhere.
                util::remove_path(path)?;
                if let Some(to) = link {
                    std::os::unix::fs::symlink(to, path)?;
                }
            }
            if fs::read(path).ok() == *data {
                continue; // a write would make editors and dev servers reload it
            }
            match data {
                Some(bytes) => fs::write(path, bytes)?,
                None => util::remove_path(path)?,
            }
        }
        Ok(())
    }
}

/// Undo a change: the manifests and locks from the snapshot, the installed folders as they were.
/// Nothing is reinstalled: that would need the security block switched off, and a project that was
/// blocked may never have been installed.
fn put_back(f: &Folders, snapshot: &Snapshot, undo: &util::Undo) -> Result<()> {
    let files = snapshot.restore();
    undo.restore().context("putting the installed files back")?;
    for folder in [&f.js, &f.py] {
        let _ = fs::remove_dir(folder.join(".usdk")); // empty, so this run made it
    }
    files
}

/// Change the manifests (npm resolves), then install. If that fails or is blocked, everything goes
/// back the way it was. Only a blocked `remove` (`added` is None) keeps its change: a project with
/// two blocked packages needs one step at a time, and each step alone is still blocked.
fn edit_and_install(
    store: &store::Store,
    project: &Path,
    opts: &InstallOpts,
    added: Option<&[String]>,
    quiet: bool,
    edit: impl FnOnce(&Path) -> Result<()>,
) -> Result<Value> {
    let f = folders(project)?;
    let snapshot = Snapshot::take(&f)?;
    let undo = util::Undo::default();
    let before = npm::copies(&f.js);
    let result = (|| -> Result<Value> {
        edit(&f.js)?;
        relock_if_present(store, project, opts.python.as_deref())?;
        let asked = added.map_or(fix::Asked::Nothing, |names| fix::Asked::Add(names, &before));
        install(store, project, opts, Some(&undo), &asked, quiet)
    })();
    let blocked = matches!(&result, Ok(out) if out["ok"] == Value::Bool(false));
    if result.is_ok() && !blocked {
        let _ = undo.discard(); // the next install clears what is left
        return result;
    }
    if blocked && added.is_none() {
        if !quiet {
            eprintln!("usdk: package.json and the lock files keep the removal; the installed files stay as they are until an install goes through");
        }
        return result;
    }
    put_back(&f, &snapshot, &undo)?;
    match result {
        Ok(mut out) => {
            if !quiet {
                eprintln!("usdk: nothing changed: package.json, package-lock.json and usdk.lock are back the way they were");
            }
            out["restored"] = json!(true);
            Ok(out)
        }
        Err(error) => Err(error
            .context("nothing changed: the manifests, locks and installed files were put back")),
    }
}

/// "react@19" -> "react", "@types/node@20" -> "@types/node".
fn spec_name(spec: &str) -> String {
    let at = match spec.strip_prefix('@') {
        Some(rest) => rest.find('@').map(|i| i + 1),
        None => spec.find('@'),
    };
    at.map_or(spec, |i| &spec[..i]).to_string()
}

fn direct_js(dir: &Path) -> Vec<String> {
    let manifest: Value = fs::read(dir.join("package.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let mut names: Vec<String> = ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .filter_map(|k| manifest[*k].as_object())
        .flat_map(|m| m.keys().cloned())
        .filter(|name| security::is_name(name))
        .collect();
    names.sort();
    names.dedup();
    names
}

fn direct_python(dir: &Path) -> Vec<String> {
    let lead = |line: &str| -> Option<String> {
        let name: String = line
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
            .collect();
        (!name.is_empty()).then_some(name)
    };
    let from_lines = |text: String| -> Vec<String> {
        text.lines()
            .map(|l| l.split('#').next().unwrap_or(""))
            .filter(|l| !l.trim_start().starts_with('-'))
            .filter_map(lead)
            .collect()
    };
    let pyproject = || -> Option<Vec<String>> {
        let table: toml::Table = fs::read_to_string(dir.join("pyproject.toml"))
            .ok()?
            .parse()
            .ok()?;
        let deps = table.get("project")?.get("dependencies")?.as_array()?;
        Some(
            deps.iter()
                .filter_map(|d| d.as_str())
                .filter_map(lead)
                .collect(),
        )
    };
    let mut names = if let Ok(text) = fs::read_to_string(dir.join("requirements.in")) {
        from_lines(text)
    } else if let Some(names) = pyproject() {
        names
    } else {
        fs::read_to_string(dir.join("requirements.txt"))
            .map(from_lines)
            .unwrap_or_default()
    };
    names.sort();
    names.dedup();
    names
}

fn why_command(project: &Path, package: &str, quiet: bool) -> Result<Value> {
    let f = folders(project)?;
    let mut found = why::npm(&f.js, package)?;
    found.extend(why::python(&f.py, package)?);
    if found.is_empty() {
        bail!("{package} is not in this project's package-lock.json, requirements.txt or uv.lock");
    }
    if !quiet {
        for (i, w) in found.iter().enumerate() {
            if i > 0 {
                println!();
            }
            w.print();
        }
    }
    Ok(json!({"ok": true, "package": package, "found": found}))
}

/// The versions of a package in the project's lock right now: the one the project lists, and all of
/// them ("6.0.5, 7.0.6": a copy inside another package can differ).
fn locked_versions(f: &Folders, ecosystem: &str, name: &str) -> (Option<String>, Option<String>) {
    if ecosystem == "python" {
        let found = why::python(&f.py, name).unwrap_or_default();
        let version = found.into_iter().next().map(|w| w.version);
        return (version.clone(), version);
    }
    let mut copies = npm::copies(&f.js);
    copies.retain(|c| c.name == name || c.folder == name);
    let listed = direct_js(&f.js).iter().any(|n| n == name);
    let own = format!("node_modules/{name}");
    let own = copies.iter().find(|c| listed && c.path == own);
    let own = own.map(|c| c.version.clone());
    let mut all: Vec<String> = copies.into_iter().map(|c| c.version).collect();
    all.sort_by_key(|v| security::version_key(v));
    all.dedup();
    let all = (!all.is_empty()).then(|| all.join(", "));
    (own.or_else(|| all.clone()), all)
}

/// A package to upgrade, and the version to go to if one was given.
struct Target {
    name: String,
    version: Option<String>,
}

fn target(spec: &str) -> Target {
    if let Some((name, version)) = spec.split_once("==") {
        return Target {
            name: name.to_string(),
            version: Some(version.to_string()),
        };
    }
    let name = spec_name(spec);
    let version = spec.get(name.len() + 1..).filter(|v| !v.is_empty());
    Target {
        version: version.map(String::from),
        name,
    }
}

/// Let npm change package.json and package-lock.json (`update`: only the lock); usdk installs.
fn npm_lock(dir: &Path, args: &[&str], packages: &[String]) -> Result<()> {
    // npm notes what is installed in this file, and updates it even when it only changes the lock.
    // Nothing is installed yet, and may never be, so the note goes back.
    let note = dir.join("node_modules/.package-lock.json");
    let before = fs::read(&note).and_then(|text| Ok((text, fs::metadata(&note)?.modified()?)));
    let status = Command::new("npm")
        .env("USDK_SHIM_BYPASS", "1") // never route usdk's own npm calls back through the shim
        .args(args)
        .args(npm::LOCK_ONLY)
        .arg("--") // names can come from a lock file: never read them as options
        .args(packages)
        .current_dir(dir)
        .stdout(Stdio::null())
        .status()
        .context("running npm (it resolves package versions for usdk)");
    match before {
        Ok((text, modified)) => {
            fs::write(&note, text)?;
            let file = fs::File::options().write(true).open(&note)?;
            file.set_modified(modified)?; // npm trusts the note only if it is new enough
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = fs::remove_file(&note);
        }
        Err(_) => {}
    }
    if !status?.success() {
        bail!("npm {} failed for {}", args[0], packages.join(" "));
    }
    Ok(())
}

/// A package the project lists goes to the latest version, or the one given. One that only other
/// packages bring in moves as far as they allow, and package.json stays as it is.
fn npm_upgrade(dir: &Path, targets: &[Target]) -> Result<()> {
    let manifest: Value = serde_json::from_slice(&fs::read(dir.join("package.json"))?)?;
    let range_of = |name: &str| {
        ["dependencies", "devDependencies", "optionalDependencies"]
            .iter()
            .find_map(|kind| manifest[*kind][name].as_str())
    };
    let copies = npm::copies(dir);
    let mut inner: Vec<String> = Vec::new();
    // Packages such as react and react-dom only fit as a pair, so npm gets them in one call. Exact
    // pins ("1.2.3") need their own, to stay exact.
    let (mut ranges, mut pins) = (Vec::new(), Vec::new());
    for t in targets {
        let named = copies
            .iter()
            .filter(|c| c.name == t.name || c.folder == t.name);
        let folders: Vec<String> = named.map(|c| c.folder.clone()).collect();
        let Some(range) = range_of(&t.name) else {
            if t.version.is_some() {
                bail!(
                    "{0} isn't in package.json: other packages bring it in and decide its version. \
                     `usdk upgrade {0}` moves it as far as they allow",
                    t.name
                );
            }
            inner.extend(folders);
            continue;
        };
        if folders.len() > 1 {
            inner.extend(folders); // the copies inside other packages too
        }
        let version = t.version.as_deref().unwrap_or("latest");
        // "react-17": "npm:react@17" stays an alias: the registry's own react-17 is someone else's.
        let (spec, range) = match range.strip_prefix("npm:") {
            Some(real) => {
                let name = spec_name(real);
                let range = real.get(name.len() + 1..).unwrap_or("");
                (format!("{}@npm:{name}@{version}", t.name), range)
            }
            None => (format!("{}@{version}", t.name), range),
        };
        if range.contains([':', '/']) {
            bail!(
                "{} comes from {range}, not from the npm registry: change it in package.json",
                t.name
            );
        }
        let pinned = range.starts_with(|c: char| c.is_ascii_digit());
        if pinned { &mut pins } else { &mut ranges }.push(spec);
    }
    inner.sort();
    inner.dedup();
    if let Some(odd) = inner.iter().find(|name| !fix::plain_name(name)) {
        bail!("{odd:?} in package-lock.json isn't a normal package name");
    }
    if !inner.is_empty() {
        npm_lock(dir, &["update", "--no-save"], &inner)?;
    }
    if !ranges.is_empty() {
        npm_lock(dir, &["install", "--save"], &ranges)?;
    }
    if !pins.is_empty() {
        npm_lock(dir, &["install", "--save", "--save-exact"], &pins)?;
    }
    Ok(())
}

fn py_upgrade(dir: &Path, targets: &[Target], python: &str) -> Result<()> {
    let compiled = dir.join("requirements.in").exists();
    if !compiled && !dir.join("uv.lock").exists() {
        bail!(
            "upgrading a Python package needs requirements.in (compiled with uv) or uv.lock in {}",
            dir.display()
        );
    }
    let mut specs = Vec::new();
    for t in targets {
        specs.push("--upgrade-package".to_string());
        specs.push(match &t.version {
            Some(v) => format!("{}=={v}", t.name),
            None => t.name.clone(),
        });
    }
    let date = uv::unseen_date();
    let (trial, change): (&[&str], &[&str]) = if compiled {
        (
            &["pip", "compile", "requirements.in"],
            &[
                "pip",
                "compile",
                "requirements.in",
                "-o",
                "requirements.txt",
                "--generate-hashes",
            ],
        )
    } else {
        (&["lock", "--dry-run", "--exclude-newer", &date], &["lock"])
    };
    let uv = uv::Uv::new(python)?;
    let run = |command: &mut Command| command.status().context("running uv");
    // The upgrade has to let uv start a program (Python). A trial that can't, and that changes
    // nothing, shows first that uv needs no code of the project.
    if !run(&mut uv.read(dir, trial))?.success() {
        bail!(
            "uv could not resolve this project. {}. If this project needs that and you trust it, run \
             `uv {} {}` yourself, in {}, then `usdk install`",
            uv::RULE,
            change.join(" "),
            specs.join(" "),
            dir.display()
        );
    }
    if !run(uv.upgrade(dir, change).args(&specs))?.success() {
        bail!("uv could not do {}", specs.join(" "));
    }
    Ok(())
}

/// Run the user's test command with the project's tools on PATH; returns (passed, output tail).
fn run_test(f: &Folders, command: &str) -> Result<(bool, String)> {
    let path = format!(
        "{}:{}:{}",
        f.js.join("node_modules/.bin").display(),
        f.py.join(".venv/bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new("/bin/sh")
        .args(["-c", command])
        .current_dir(&f.root)
        .env("PATH", path)
        .env("USDK_SHIM_BYPASS", "1")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running the test command: {command}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    let tail: String = text
        .chars()
        .rev()
        .take(1500)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    Ok((out.status.success(), tail.trim().to_string()))
}

/// Which ecosystem all of these packages are from: the one given, else wherever the project has them.
fn ecosystem_of(f: &Folders, targets: &[Target], given: Option<&str>) -> Result<&'static str> {
    let listed = direct_js(&f.js);
    let has = |eco: &str, t: &Target| {
        locked_versions(f, eco, &t.name).1.is_some() || (eco == "js" && listed.contains(&t.name))
    };
    let choices: &[&'static str] = match given {
        Some("js") => &["js"],
        Some(_) => &["python"],
        None => &["js", "python"],
    };
    if let Some(eco) = choices
        .iter()
        .find(|eco| targets.iter().all(|t| has(eco, t)))
    {
        return Ok(eco);
    }
    if let Some(t) = targets
        .iter()
        .find(|t| !choices.iter().any(|eco| has(eco, t)))
    {
        let place = given.map_or(String::new(), |eco| format!(" ({eco})"));
        if let Some(tool) = npm::other_tool(&f.js).filter(|_| choices.contains(&"js")) {
            bail!(
                "{} isn't listed by this project{place}, and usdk can't change {tool}'s lock file: \
                 update it with {tool}",
                t.name
            );
        }
        bail!(
            "{} isn't in this project{place}; use `usdk add` for new packages",
            t.name
        );
    }
    bail!("some of these are JavaScript packages and some are Python: run one `usdk upgrade` for each")
}

fn upgrade(
    store: &store::Store,
    project: &Path,
    specs: &[String],
    test: Option<&str>,
    ecosystem: Option<&str>,
    opts: &InstallOpts,
    quiet: bool,
) -> Result<Value> {
    let f = folders(project)?;
    let targets: Vec<Target> = specs.iter().map(|spec| target(spec)).collect();
    let eco = ecosystem_of(&f, &targets, ecosystem)?;
    let versions = || -> Vec<(Option<String>, Option<String>)> {
        targets
            .iter()
            .map(|t| locked_versions(&f, eco, &t.name))
            .collect()
    };
    let before = versions();
    let mut opts = opts.clone();
    opts.only = Some(eco.into());
    let python = python_for(&f, opts.python.as_deref());
    let snapshot = Snapshot::take(&f)?;
    let undo = util::Undo::default();
    let mut out = json!({"ecosystem": eco, "test": Value::Null, "rolled_back": false});
    let roll_back = |out: &mut Value, reason: &str| -> Result<()> {
        put_back(&f, &snapshot, &undo)?;
        out["ok"] = json!(false);
        out["rolled_back"] = json!(true);
        out["reason"] = json!(reason);
        if !quiet {
            println!("usdk: {reason}; rolled back: manifests, locks and installed files are as they were");
        }
        Ok(())
    };
    let step = (|| -> Result<Value> {
        if eco == "js" {
            npm_upgrade(&f.js, &targets)?;
        } else {
            py_upgrade(&f.py, &targets, &python)?;
        }
        relock_if_present(store, project, opts.python.as_deref())?;
        let asked = fix::Asked::Upgrade(specs);
        install(store, project, &opts, Some(&undo), &asked, quiet)
    })();
    let mut moves = Vec::new();
    for (t, (before, after)) in targets.iter().zip(before.into_iter().zip(versions())) {
        // If the listed one stays, a copy inside another package may have moved.
        let (from, to) = if before.0 == after.0 {
            (before.1, after.1)
        } else {
            (before.0, after.0)
        };
        moves.push(json!({"package": t.name, "from": from, "to": to}));
    }
    if let [only] = moves.as_slice() {
        for key in ["package", "from", "to"] {
            out[key] = only[key].clone();
        }
    }
    out["packages"] = json!(moves);
    let installed = match step {
        Ok(v) => v,
        Err(error) => {
            roll_back(&mut out, &format!("the upgrade failed ({error:#})"))?;
            return Ok(out);
        }
    };
    out["install"] = installed.clone();
    if installed["ok"] == Value::Bool(false) {
        out["error"] = installed["error"].clone();
        out["fix"] = installed["fix"].clone();
        roll_back(&mut out, "the install is blocked")?;
        return Ok(out);
    }
    if let Some(command) = test {
        if !quiet {
            println!("usdk: testing with: {command}");
        }
        let (passed, tail) =
            run_test(&f, command).unwrap_or_else(|error| (false, format!("{error:#}")));
        out["test"] = json!({"command": command, "passed": passed, "output_tail": tail});
        if !passed {
            roll_back(&mut out, "the tests failed")?;
            return Ok(out);
        }
    }
    let _ = undo.discard(); // the next install clears what is left
    out["ok"] = json!(true);
    if !quiet {
        for m in &moves {
            let [name, from, to] = ["package", "from", "to"].map(|k| m[k].as_str().unwrap_or("?"));
            if from == to {
                println!("usdk: {name} stays at {to}: nothing newer fits");
            } else {
                println!("usdk: upgraded {name} {from} -> {to}");
            }
        }
        if test.is_some() {
            println!("usdk: the tests pass");
        }
    }
    Ok(out)
}

fn audit(store: &store::Store, project: &Path, python: Option<&str>, quiet: bool) -> Result<Value> {
    let f = folders(project)?;
    let plan = plan(store, &f, None, python)?;
    let policy = security::Policy::from_config(&f.config.security)?;
    let vulns = security::check_vulnerabilities(
        store,
        &security::queries(plan.js_entries(), plan.py_packages())?,
        &policy,
    );
    let advice = fix::advice(project, &f.js, &f.py, None, &vulns, &fix::Asked::Nothing);
    let provenance = security::check_provenance(store, plan.js_entries(), plan.py_packages());
    let mut names = Vec::new();
    if plan.js.is_some() {
        names.extend(security::check_names("npm", &direct_js(&f.js)));
    }
    if plan.py.is_some() {
        names.extend(security::check_names("PyPI", &direct_python(&f.py)));
    }
    if !quiet {
        println!("usdk audit | {}", f.root.display());
        vulns.print();
        if vulns.blocked > 0 {
            for line in advice.lines() {
                println!("  fix     {line}");
            }
        }
        provenance.print();
        if names.is_empty() {
            println!("  names   no look-alike, brand-new or missing direct dependencies");
        }
        for w in &names {
            println!("  names   {} ({}): {}", w.name, w.ecosystem, w.detail);
        }
    }
    Ok(json!({
        "ok": vulns.blocked == 0,
        "project": f.root.to_string_lossy(),
        "vulnerabilities": vulns,
        "fix": advice.fixes,
        "provenance": provenance,
        "names": names,
    }))
}

fn lock(store: &store::Store, project: &Path, python: Option<&str>, quiet: bool) -> Result<Value> {
    let f = folders(project)?;
    let rel = |p: &Path| {
        p.strip_prefix(&f.root)
            .ok()
            .map(|r| r.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ".".into())
    };
    let js = if f.js.join("package.json").exists() {
        let (package, source) = npm::lock_entries(&f.js, store)?;
        Some(lockfile::JsSection {
            folder: rel(&f.js),
            source,
            package,
        })
    } else {
        None
    };
    let py = if pypi::has_python(&f.py) {
        let python = python_for(&f, python);
        let (package, source) = pypi::lock_requirements(&f.py, &python, store)?;
        Some(lockfile::PySection {
            folder: rel(&f.py),
            source,
            python: pypi::python_version(&python)?,
            package,
        })
    } else {
        None
    };
    if js.is_none() && py.is_none() {
        bail!(
            "nothing to lock in {}: no package.json, requirements, pyproject.toml or uv.lock",
            f.root.display()
        );
    }
    let lock = lockfile::UsdkLock {
        version: 1,
        generated_by: format!("usdk {}", env!("CARGO_PKG_VERSION")),
        js,
        python: py,
    };
    lockfile::write_lock(&f.root, &lock)?;
    let (n_js, n_py) = (
        lock.js.as_ref().map_or(0, |j| j.package.len()),
        lock.python.as_ref().map_or(0, |p| p.package.len()),
    );
    if !quiet {
        println!(
            "wrote {} ({n_js} JS entries, {n_py} Python packages)",
            f.root.join(lockfile::LOCK).display()
        );
    }
    Ok(
        json!({"ok": true, "lock": f.root.join(lockfile::LOCK).to_string_lossy(), "js_entries": n_js, "python_packages": n_py}),
    )
}

fn relock_if_present(store: &store::Store, project: &Path, python: Option<&str>) -> Result<()> {
    if folders(project)?.root.join(lockfile::LOCK).exists() {
        lock(store, project, python, true)?;
    }
    Ok(())
}

fn export(project: &Path, quiet: bool) -> Result<Value> {
    let f = folders(project)?;
    let Some(lock) = lockfile::read_lock(&f.root)? else {
        bail!(
            "no usdk.lock in {}; run `usdk lock` first",
            f.root.display()
        );
    };
    let mut written = Vec::new();
    if let Some(py) = &lock.python {
        let target = if f.py.join("requirements.txt").exists() {
            f.py.join("requirements.usdk.txt")
        } else {
            f.py.join("requirements.txt")
        };
        let mut text = String::from("# Exported from usdk.lock by `usdk export`.\n");
        for p in &py.package {
            text.push_str(&format!("{}=={}", p.name, p.version));
            for hash in &p.hashes {
                text.push_str(&format!(" \\\n    --hash={hash}"));
            }
            text.push('\n');
        }
        util::drop_link(&target)?;
        fs::write(&target, text)?;
        written.push(target.to_string_lossy().to_string());
    }
    if !quiet {
        for path in &written {
            println!("wrote {path}");
        }
        if let Some(js) = &lock.js {
            println!(
                "JS stays pinned by package-lock.json in {} (npm resolves the versions)",
                js.folder
            );
        }
    }
    Ok(json!({"ok": true, "written": written}))
}

fn shim_command(action: &ShimAction, dir: PathBuf, quiet: bool) -> Result<Value> {
    let (verb, names) = match action {
        ShimAction::Install => ("installed", shims::install(&dir)?),
        ShimAction::Uninstall => ("removed", shims::uninstall(&dir)?),
    };
    if !quiet {
        println!("{verb} shims for {} in {}", names.join(", "), dir.display());
        if matches!(action, ShimAction::Install) {
            println!(
                "to use them, put this line in your shell profile (usdk never edits it for you):"
            );
            println!("  export PATH=\"{}:$PATH\"", dir.display());
        }
    }
    Ok(json!({"ok": true, "action": verb, "shims": names, "dir": dir.to_string_lossy()}))
}
