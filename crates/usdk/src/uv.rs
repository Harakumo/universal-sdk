//! Running uv on a project that may be hostile. usdk has uv pin Python versions, and for some
//! projects uv would run their code to do that: a pyproject.toml with dynamic fields, `-e ./folder`,
//! or the Python in a .venv that came with the clone. usdk doesn't let it.

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const RULE: &str =
    "usdk lets uv read a project, but not run its code or build packages from source";

/// An installed Python that fits a version such as 3.13. Asked from outside the project, and
/// never answered with a virtual environment: uv would start the project's own .venv/bin/python.
pub fn find(version: &str) -> Option<String> {
    let out = Command::new("uv")
        .args(["python", "find", "--system", version])
        .current_dir("/")
        .output()
        .ok()?;
    let found = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !found.is_empty()).then_some(found)
}

/// A command that can't start any other program: the user already has more than one process. Root is
/// exempt from this limit, so `Uv::new` tries it out.
fn alone(program: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "ulimit -u 1 && exec \"$0\" \"$@\"", program]);
    command
}

pub struct Uv {
    python: String,
    cache: String,
}

impl Uv {
    /// uv asks a Python about itself once and remembers the answer. It does that here, away from
    /// the project, because `read` lets it start nothing.
    pub fn new(python: &str) -> Result<Uv> {
        let ask = |command: &mut Command, what: &str| -> Result<String> {
            let out = command
                .stderr(Stdio::inherit())
                .output()
                .with_context(|| format!("running {what}"))?;
            let answer = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !out.status.success() || answer.is_empty() {
                bail!("{what} failed");
            }
            Ok(answer)
        };
        let started = alone("/bin/sh")
            .args(["-c", "/usr/bin/true && echo started"])
            .stderr(Stdio::null())
            .output()?;
        if !started.stdout.is_empty() {
            bail!(
                "{RULE}, and that can't be enforced for root: run usdk as a normal user, or give the \
                 project a requirements.txt with exact versions"
            );
        }
        let path = ask(
            Command::new(python).args(["-I", "-c", "import sys; print(sys.executable)"]),
            python,
        )?;
        let away = |args: &[&str]| {
            let mut command = Command::new("uv");
            command.args(args).current_dir("/");
            ask(&mut command, "uv (it resolves Python versions for usdk)")
        };
        Ok(Uv {
            cache: away(&["cache", "dir"])?,
            python: away(&["python", "find", &path]).map(|_| path)?,
        })
    }

    /// uv for reading a project: it can't start a build, another Python or git.
    pub fn read(&self, project: &Path, args: &[&str]) -> Command {
        self.set_up(alone("uv"), project, args)
    }

    /// uv for `--upgrade-package`, which makes it ask the Python about itself again, so it has to
    /// be able to start one. Only for a project that `read` has just resolved in full: then nothing
    /// in the project needs to run, and `--no-build` covers the packages that are new.
    pub fn upgrade(&self, project: &Path, args: &[&str]) -> Command {
        self.set_up(Command::new("uv"), project, args)
    }

    fn set_up(&self, mut command: Command, project: &Path, args: &[&str]) -> Command {
        command
            .args(args)
            .args(["--quiet", "--no-build", "--python", &self.python])
            .env("UV_CACHE_DIR", &self.cache) // the project's settings may name another
            .env("UV_PROJECT_ENVIRONMENT", "/nonexistent") // not the .venv in the project
            .env(
                "UV_CUSTOM_COMPILE_COMMAND", // what the top of requirements.txt says made it
                "uv pip compile requirements.in -o requirements.txt --generate-hashes",
            )
            .current_dir(project)
            .stdout(Stdio::null());
        command
    }
}

/// A date for `--exclude-newer` that no uv.lock can hold already. With it uv resolves the project
/// from scratch; otherwise it may trust the lock and skip the parts that need the project's code.
pub fn unseen_date() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let nanos = now.map(|t| t.subsec_nanos()).unwrap_or_default();
    format!("2999-01-01T00:00:00.{nanos:09}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_run_alone_cant_start_another() {
        let said = |mut command: Command, script: &str| {
            let out = command.args(["-c", script]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let script = "/usr/bin/true && echo started";
        assert_eq!(said(Command::new("/bin/sh"), script), "started");
        assert_eq!(said(alone("/bin/sh"), script), "");
        assert_eq!(said(alone("/bin/sh"), "echo running"), "running");
    }
}
