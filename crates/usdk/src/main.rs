//! usdk: one content-addressed package store per machine, linked into projects instead of
//! copied. JavaScript and Python; see docs/spec.md.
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
    /// Upgrade one package, run your tests, and roll everything back if they fail
    Upgrade {
        /// The package, optionally with a version: lodash, lodash@4.17.21, torch==2.15.0
        package: String,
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
        Cmd::Install { project, opts } => install(&store, &project, &opts, quiet),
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
            let mut out = edit_and_install(&store, &project, &opts, quiet, |js| {
                npm_edit(js, "install", &packages, dev)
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
            edit_and_install(&store, &project, &opts, quiet, |js| {
                npm_edit(js, "uninstall", &packages, false)
            })
        }
        Cmd::Audit { project, python } => audit(&store, &project, python.as_deref(), quiet),
        Cmd::Upgrade {
            package,
            test,
            ecosystem,
            project,
            opts,
        } => upgrade(
            &store,
            &project,
            &package,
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
                if let Ok(out) = Command::new("uv")
                    .args(["python", "find", wanted])
                    .output()
                {
                    let found = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if out.status.success() && !found.is_empty() {
                        return found;
                    }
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

fn install(store: &store::Store, project: &Path, opts: &InstallOpts, quiet: bool) -> Result<Value> {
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
        &security::queries(plan.js_entries(), plan.py_packages()),
        &policy,
    );
    if !quiet {
        vulns.print();
    }
    let blocked = vulns.blocked;
    out["audit"] = serde_json::to_value(&vulns)?;
    if blocked > 0 && !opts.allow_vulnerable {
        let message = format!(
            "install stopped before downloading anything: {blocked} advisories at or above the block level ({:?}). \
             Upgrade those packages, list advisory IDs you have reviewed under [security] ignore in usdk.toml, \
             or rerun with --allow-vulnerable.",
            policy.block_at
        );
        if !quiet {
            eprintln!("usdk: {message}");
        }
        out["ok"] = json!(false);
        out["error"] = json!(message);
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
            dir, &home, store, entries, note, &link_mode, opts.jobs, &allow, quiet,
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
struct Snapshot(Vec<(PathBuf, Option<Vec<u8>>)>);

impl Snapshot {
    fn take(f: &Folders) -> Snapshot {
        let mut paths = vec![
            f.js.join("package.json"),
            f.js.join("package-lock.json"),
            f.root.join(lockfile::LOCK),
        ];
        for name in [
            "requirements.txt",
            "requirements.in",
            "pyproject.toml",
            "uv.lock",
        ] {
            paths.push(f.py.join(name));
        }
        paths.sort();
        paths.dedup();
        Snapshot(
            paths
                .into_iter()
                .map(|p| {
                    let data = fs::read(&p).ok();
                    (p, data)
                })
                .collect(),
        )
    }

    fn restore(&self) -> Result<()> {
        for (path, data) in &self.0 {
            match data {
                Some(bytes) => fs::write(path, bytes)?,
                None => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        Ok(())
    }
}

/// Change the manifests (npm resolves), then install; on failure or a security block, put the
/// manifests back so the project is exactly as it was.
fn edit_and_install(
    store: &store::Store,
    project: &Path,
    opts: &InstallOpts,
    quiet: bool,
    edit: impl FnOnce(&Path) -> Result<()>,
) -> Result<Value> {
    let f = folders(project)?;
    let snapshot = Snapshot::take(&f);
    let had_modules = f.js.join("node_modules").exists();
    let reached_install = std::cell::Cell::new(false);
    let result = (|| -> Result<Value> {
        edit(&f.js)?;
        relock_if_present(store, project, opts.python.as_deref())?;
        reached_install.set(true);
        install(store, project, opts, quiet)
    })();
    match result {
        Ok(out) if out["ok"] != Value::Bool(false) => Ok(out),
        Ok(mut out) => {
            snapshot.restore()?;
            if !quiet {
                eprintln!("usdk: nothing changed: package.json, package-lock.json and usdk.lock are back the way they were");
            }
            out["restored"] = json!(true);
            Ok(out)
        }
        Err(error) => {
            snapshot.restore()?;
            let mut note = "nothing changed: the manifests and locks were put back";
            if had_modules && reached_install.get() {
                // The failed install may have got as far as replacing node_modules: rebuild it
                // from the restored lock, so the installed files are back as well.
                let mut back = opts.clone();
                back.allow_vulnerable = true; // restoring the old state must not be blocked
                let rebuilt = install(store, project, &back, true)
                    .is_ok_and(|v| v["ok"] == Value::Bool(true));
                note = if rebuilt {
                    "nothing changed: the manifests and locks were put back and node_modules was reinstalled from them"
                } else {
                    "the manifests and locks were put back, but node_modules could not be reinstalled: run `usdk install`"
                };
            }
            Err(error.context(note))
        }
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

/// The version the project's lock pins right now.
fn pinned_version(f: &Folders, ecosystem: &str, name: &str) -> Option<String> {
    if ecosystem == "js" {
        let lock: Value =
            serde_json::from_slice(&fs::read(f.js.join("package-lock.json")).ok()?).ok()?;
        return lock["packages"][format!("node_modules/{name}")]["version"]
            .as_str()
            .map(String::from);
    }
    let want = name.to_ascii_lowercase().replace(['_', '.'], "-");
    why::python(&f.py, &want)
        .ok()?
        .into_iter()
        .next()
        .map(|w| w.version)
}

fn npm_upgrade(dir: &Path, name: &str, version: Option<&str>) -> Result<()> {
    let manifest: Value = serde_json::from_slice(&fs::read(dir.join("package.json"))?)?;
    let dev = manifest["devDependencies"].get(name).is_some();
    let current = manifest["dependencies"]
        .get(name)
        .or_else(|| manifest["devDependencies"].get(name));
    let exact = current
        .and_then(|v| v.as_str())
        .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()));
    let mut command = Command::new("npm");
    command
        .env("USDK_SHIM_BYPASS", "1")
        .args([
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--loglevel=error",
        ])
        .arg(format!("{name}@{}", version.unwrap_or("latest")));
    if dev {
        command.arg("--save-dev");
    }
    if exact {
        command.arg("--save-exact"); // keep the project's pinning style
    }
    let status = command
        .current_dir(dir)
        .stdout(Stdio::null())
        .status()
        .context("running npm")?;
    if !status.success() {
        bail!(
            "npm could not resolve {name}@{}",
            version.unwrap_or("latest")
        );
    }
    Ok(())
}

fn py_upgrade(dir: &Path, name: &str, version: Option<&str>, python: &str) -> Result<()> {
    let spec = match version {
        Some(v) => format!("{name}=={v}"),
        None => name.to_string(),
    };
    let mut command = Command::new("uv");
    if dir.join("requirements.in").exists() {
        command.args([
            "pip",
            "compile",
            "requirements.in",
            "-o",
            "requirements.txt",
            "--generate-hashes",
            "--quiet",
            "--python",
            python,
        ]);
        command.args(["--upgrade-package", &spec]);
    } else if dir.join("uv.lock").exists() {
        command.args(["lock", "--quiet", "--upgrade-package", &spec]);
    } else {
        bail!(
            "upgrading a Python package needs requirements.in (compiled with uv) or uv.lock in {}",
            dir.display()
        );
    }
    let status = command
        .current_dir(dir)
        .stdout(Stdio::null())
        .status()
        .context("running uv (it resolves Python versions for usdk)")?;
    if !status.success() {
        bail!("uv could not resolve {spec}");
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

fn upgrade(
    store: &store::Store,
    project: &Path,
    spec: &str,
    test: Option<&str>,
    ecosystem: Option<&str>,
    opts: &InstallOpts,
    quiet: bool,
) -> Result<Value> {
    let f = folders(project)?;
    let (name, version) = match spec.split_once("==") {
        Some((n, v)) => (n.to_string(), Some(v.to_string())),
        None => {
            let name = spec_name(spec);
            let version = spec
                .get(name.len() + 1..)
                .filter(|v| !v.is_empty())
                .map(String::from);
            (name, version)
        }
    };
    let eco = match ecosystem {
        Some(e) => e.to_string(),
        None if direct_js(&f.js).contains(&name) || pinned_version(&f, "js", &name).is_some() => {
            "js".into()
        }
        None if pinned_version(&f, "python", &name).is_some() => "python".into(),
        None => bail!("{name} isn't in this project; use `usdk add` for new packages"),
    };
    let from = pinned_version(&f, &eco, &name);
    let mut opts = opts.clone();
    opts.only = Some(eco.clone());
    let python = python_for(&f, opts.python.as_deref());
    let snapshot = Snapshot::take(&f);
    let mut out = json!({"package": name, "ecosystem": eco, "from": from, "test": Value::Null, "rolled_back": false});
    // Put manifests, locks and installed files back exactly as they were.
    let roll_back = |out: &mut Value, reason: &str| -> Result<()> {
        snapshot.restore()?;
        let mut back = opts.clone();
        back.allow_vulnerable = true; // restoring the old state must not be blocked
        let reinstalled = install(store, project, &back, true)
            .map(|v| v["ok"] == Value::Bool(true))
            .unwrap_or(false);
        out["ok"] = json!(false);
        out["rolled_back"] = json!(true);
        out["reinstalled"] = json!(reinstalled);
        out["reason"] = json!(reason);
        if !quiet {
            let was = from.clone().unwrap_or_else(|| "?".into());
            println!("usdk: {reason}; rolled back {name} to {was} (manifests, locks and installed files)");
        }
        Ok(())
    };
    let step = (|| -> Result<Value> {
        if eco == "js" {
            npm_upgrade(&f.js, &name, version.as_deref())?;
        } else {
            py_upgrade(&f.py, &name, version.as_deref(), &python)?;
        }
        relock_if_present(store, project, opts.python.as_deref())?;
        install(store, project, &opts, quiet)
    })();
    let installed = match step {
        Ok(v) => v,
        Err(error) => {
            roll_back(&mut out, &format!("the upgrade failed ({error:#})"))?;
            return Ok(out);
        }
    };
    out["install"] = installed.clone();
    if installed["ok"] == Value::Bool(false) {
        roll_back(&mut out, "the security policy blocked the new version")?;
        return Ok(out);
    }
    let to = pinned_version(&f, &eco, &name);
    out["to"] = json!(to);
    if let Some(command) = test {
        if !quiet {
            println!(
                "usdk: testing {name} {} with: {command}",
                to.clone().unwrap_or_default()
            );
        }
        let (passed, tail) = run_test(&f, command)?;
        out["test"] = json!({"command": command, "passed": passed, "output_tail": tail});
        if !passed {
            roll_back(&mut out, "the tests failed")?;
            return Ok(out);
        }
    }
    out["ok"] = json!(true);
    if !quiet {
        let was = from.unwrap_or_else(|| "?".into());
        let tested = if test.is_some() {
            " and the tests pass"
        } else {
            ""
        };
        println!(
            "usdk: upgraded {name} {was} -> {}{tested}",
            to.unwrap_or_else(|| "?".into())
        );
    }
    Ok(out)
}

fn audit(store: &store::Store, project: &Path, python: Option<&str>, quiet: bool) -> Result<Value> {
    let f = folders(project)?;
    let plan = plan(store, &f, None, python)?;
    let policy = security::Policy::from_config(&f.config.security)?;
    let vulns = security::check_vulnerabilities(
        store,
        &security::queries(plan.js_entries(), plan.py_packages()),
        &policy,
    );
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

/// add/remove: npm resolves the versions and updates package.json and package-lock.json
/// (decided in docs/spec.md); usdk then installs from the store.
fn npm_edit(project: &Path, verb: &str, packages: &[String], dev: bool) -> Result<()> {
    let mut command = Command::new("npm");
    command.env("USDK_SHIM_BYPASS", "1"); // never route usdk's own npm calls back through the shim
    command.args([
        verb,
        "--package-lock-only",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--loglevel=error",
    ]);
    if dev {
        command.arg("--save-dev");
    }
    let status = command
        .args(packages)
        .current_dir(project)
        .stdout(Stdio::null())
        .status()
        .context("running npm (it resolves package versions for usdk)")?;
    if !status.success() {
        bail!("npm {verb} failed");
    }
    Ok(())
}
