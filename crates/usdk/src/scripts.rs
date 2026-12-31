//! Install scripts (preinstall, install, postinstall) are off by default: they are how most npm
//! malware runs. Packages listed in usdk.toml (`[install] allow-scripts = ["esbuild"]`) or with
//! `--allow-scripts` run theirs inside a macOS sandbox: no network, no writes outside the
//! package's own folder and the temp folders, and no asking the system to act for the script
//! (opening apps or URLs, Apple events, launchd jobs). Without a sandbox they don't run at all.
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

const EVENTS: [&str; 3] = ["preinstall", "install", "postinstall"];
const TIMEOUT: Duration = Duration::from_secs(300);
const SANDBOX: &str = "/usr/bin/sandbox-exec";

#[derive(Serialize)]
pub struct ScriptRun {
    pub package: String,
    pub path: String,
    pub events: Vec<String>,
    pub ok: bool,
    pub sandboxed: bool,
    pub seconds: f64,
    pub log: String,
    pub output_tail: String,
}

fn quote(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// The sandbox profile: everything a build needs except the network, writes elsewhere, and
/// the system services that would do either on the script's behalf.
pub fn profile(package_dir: &Path) -> String {
    format!(
        r#"(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write*
  (subpath "{dir}")
  (subpath "/private/tmp")
  (subpath "/private/var/folders")
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/tty")
  (regex #"^/dev/fd/"))
(deny lsopen)
(deny appleevent-send)
(deny job-creation)
"#,
        dir = quote(package_dir)
    )
}

/// Hard-linked files are the store's own files: give the package private copies before its
/// scripts run, so nothing a script does can change the store for other projects.
pub fn make_private(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            make_private(&path)?;
        } else if meta.is_file() && meta.nlink() > 1 {
            let data = fs::read(&path)?;
            let mode = meta.permissions().mode() | 0o200;
            fs::remove_file(&path)?;
            fs::write(&path, data)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

fn tail(path: &Path, bytes: u64) -> String {
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = file.seek(SeekFrom::Start(len.saturating_sub(bytes)));
    let mut text = String::new();
    let _ = file.read_to_string(&mut text);
    text.trim().to_string()
}

/// Run one package's lifecycle scripts in the sandbox; the log goes to `log_dir`.
pub fn run(
    package_dir: &Path,
    name: &str,
    version: &str,
    project: &Path,
    path_env: &str,
    log_dir: &Path,
) -> Result<ScriptRun> {
    let dir = fs::canonicalize(package_dir)?;
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("package.json"))?).unwrap_or(Value::Null);
    let mut events: Vec<(&str, String)> = EVENTS
        .iter()
        .filter_map(|e| {
            manifest["scripts"][*e]
                .as_str()
                .map(|s| (*e, s.to_string()))
        })
        .collect();
    // Like npm: a package with a binding.gyp and no install or preinstall script of its own is
    // built with node-gyp. Skipping that silently would leave a native module that can't load.
    let scripts = &manifest["scripts"];
    if scripts["install"].is_null()
        && scripts["preinstall"].is_null()
        && dir.join("binding.gyp").exists()
    {
        let at = events
            .iter()
            .position(|(event, _)| *event == "postinstall")
            .unwrap_or(events.len());
        events.insert(at, ("install", "node-gyp rebuild".to_string()));
    }
    fs::create_dir_all(log_dir)?;
    let log = log_dir.join(format!("{}.log", name.replace('/', "+")));
    let started = Instant::now();
    let sandboxed = Path::new(SANDBOX).exists();
    if !sandboxed {
        // No sandbox on this system (only macOS has one so far): the scripts stay off rather
        // than run with the user's full access.
        return Ok(ScriptRun {
            package: name.to_string(),
            path: package_dir.to_string_lossy().to_string(),
            events: Vec::new(),
            ok: events.is_empty(),
            sandboxed: false,
            seconds: 0.0,
            log: String::new(),
            output_tail:
                "not run: install scripts need a sandbox, which usdk only has on macOS so far"
                    .into(),
        });
    }
    let mut ok = true;
    let mut ran = Vec::new();
    for (event, script) in &events {
        let out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)?;
        let mut command = Command::new(SANDBOX);
        command.args(["-p", &profile(&dir), "/bin/sh", "-c", script]);
        let mut child = command
            .current_dir(&dir)
            .env("PATH", path_env)
            .env("npm_lifecycle_event", event)
            .env("npm_package_name", name)
            .env("npm_package_version", version)
            .env("INIT_CWD", project)
            .env("USDK_SHIM_BYPASS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(out.try_clone()?))
            .stderr(Stdio::from(out))
            .spawn()
            .with_context(|| format!("starting the {event} script of {name}"))?;
        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        ran.push(event.to_string());
        if !status.is_some_and(|s| s.success()) {
            ok = false;
            break;
        }
    }
    Ok(ScriptRun {
        package: name.to_string(),
        path: package_dir.to_string_lossy().to_string(),
        events: ran,
        ok,
        sandboxed,
        seconds: started.elapsed().as_secs_f64(),
        output_tail: if ok { String::new() } else { tail(&log, 1200) },
        log: log.to_string_lossy().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_allows_the_package_folder_and_blocks_the_rest() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/sandbox-test");
        let _ = fs::remove_dir_all(&root);
        let pkg = root.join("node_modules/demo");
        fs::create_dir_all(&pkg).unwrap();
        let outside = fs::canonicalize(&root).unwrap().join("outside.txt");
        let script = format!(
            "echo built > built.txt && (echo bad > '{}' 2>/dev/null; true) && (curl -s --max-time 5 https://example.com > net.txt 2>/dev/null || echo blocked > net.txt)",
            outside.display()
        );
        fs::write(
            pkg.join("package.json"),
            serde_json::json!({"name": "demo", "scripts": {"postinstall": script}}).to_string(),
        )
        .unwrap();
        let run = run(
            &pkg,
            "demo",
            "1.0.0",
            &root,
            &std::env::var("PATH").unwrap(),
            &root.join("logs"),
        )
        .unwrap();
        assert!(run.ok, "{}", run.output_tail);
        assert_eq!(
            fs::read_to_string(pkg.join("built.txt")).unwrap().trim(),
            "built"
        );
        // The sandbox lets a script write to the shared temporary folders. A checkout that sits
        // inside one of them (a clone under /tmp, say) is therefore writable all over, and
        // only the network half of this test can say anything there.
        let in_temp = ["/private/tmp", "/private/var/folders"]
            .iter()
            .any(|temp| outside.starts_with(temp));
        assert!(
            in_temp || !outside.exists(),
            "the script wrote outside its package folder"
        );
        assert_eq!(
            fs::read_to_string(pkg.join("net.txt")).unwrap().trim(),
            "blocked"
        );
        for rule in [
            "(deny lsopen)",
            "(deny appleevent-send)",
            "(deny job-creation)",
        ] {
            assert!(profile(&pkg).contains(rule), "{rule}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_native_module_without_scripts_is_built_like_npm_does() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/gyp-test");
        let _ = fs::remove_dir_all(&root);
        let pkg = root.join("node_modules/addon");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("package.json"), r#"{"name": "addon"}"#).unwrap();
        fs::write(pkg.join("binding.gyp"), "not a real build file").unwrap();
        let run = run(
            &pkg,
            "addon",
            "1.0.0",
            &root,
            &std::env::var("PATH").unwrap(),
            &root.join("logs"),
        )
        .unwrap();
        // node-gyp is missing or fails on this file: either way the user is told, not left
        // with a module that silently was never built.
        assert_eq!(run.events, ["install"]);
        assert!(!run.ok);
        let _ = fs::remove_dir_all(&root);
    }
}
