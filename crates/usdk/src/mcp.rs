//! `usdk mcp`: a Model Context Protocol server on stdio, so AI coding agents can install, add,
//! upgrade (with automatic rollback), audit and ask "why is this here?". Each tool runs the
//! usdk binary itself with --json, so an agent gets exactly the report the CLI writes, and a
//! crash in one call can't take the server down.
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::Result;
use serde_json::{json, Value};

const INSTRUCTIONS: &str = "usdk installs JavaScript and Python dependencies from one shared store per machine. \
Use `install` after cloning or pulling, `add`/`remove` for JS packages, `upgrade` with a `test` command to change \
a version safely (it rolls back by itself if the tests fail), `audit` for vulnerabilities, malware and provenance, \
and `why` to explain a dependency. Every result is JSON with an `ok` field.";

fn tools() -> Value {
    let project = json!({"type": "string", "description": "Project folder (default: the folder the server runs in)"});
    let object = |properties: Value, required: Value| json!({"type": "object", "properties": properties, "required": required});
    json!([
        {"name": "install",
         "description": "Install the project's JS and Python dependencies from the shared store (from usdk.lock when present). Stops before downloading anything if a locked version is malware or has an advisory at or above the block level; `fix` then says what to upgrade.",
         "inputSchema": object(json!({"project": project, "only": {"type": "string", "enum": ["js", "python"]}}), json!([]))},
        {"name": "add",
         "description": "Add JS packages (npm picks the versions), warn about look-alike or brand-new names, then install. package.json and the locks are put back if the install is blocked or fails.",
         "inputSchema": object(json!({"packages": {"type": "array", "items": {"type": "string"}, "description": "e.g. [\"zod\", \"lodash@4.17.21\"]"},
                                      "dev": {"type": "boolean"}, "project": project}), json!(["packages"]))},
        {"name": "remove",
         "description": "Remove JS packages, then install. If another package is blocked, nothing is installed, but package.json and the locks keep the removal.",
         "inputSchema": object(json!({"packages": {"type": "array", "items": {"type": "string"}}, "project": project}), json!(["packages"]))},
        {"name": "upgrade",
         "description": "Upgrade JS or Python packages, run the test command, and roll back manifests, locks and installed files automatically if the tests fail. A package the project lists goes to the latest version, or the one given; one that other packages bring in moves as far as they allow, without a change to package.json. When `install` is blocked, its `fix` field holds the `packages` and `ecosystem` to pass here; upgrade them together.",
         "inputSchema": object(json!({"packages": {"type": "array", "items": {"type": "string"}, "description": "e.g. [\"lodash\"], [\"react@19\", \"react-dom@19\"], [\"torch==2.15.0\"]"},
                                      "package": {"type": "string", "description": "One package, instead of `packages`"},
                                      "ecosystem": {"type": "string", "enum": ["js", "python"], "description": "Needed only when both have a package of this name"},
                                      "test": {"type": "string", "description": "Shell command run from the project folder, e.g. \"npm test\""},
                                      "project": project}), json!([]))},
        {"name": "audit",
         "description": "Check every locked package against OSV (vulnerabilities and malware), report provenance coverage, and flag look-alike or brand-new direct dependencies.",
         "inputSchema": object(json!({"project": project}), json!([]))},
        {"name": "why",
         "description": "Explain why a package is in the project: the shortest dependency chain and everything that requires it.",
         "inputSchema": object(json!({"package": {"type": "string"}, "project": project}), json!(["package"]))},
        {"name": "lock",
         "description": "Write usdk.lock, one lock pinning the project's JS and Python packages.",
         "inputSchema": object(json!({"project": project}), json!([]))}
    ])
}

/// Command-line arguments for a tool call. Values that look like flags are refused, so a
/// package name can't switch a safety check off (e.g. "--allow-vulnerable").
fn args_for(name: &str, a: &Value) -> Result<Vec<String>, String> {
    let text = |key: &str| -> Result<Option<String>, String> {
        match &a[key] {
            Value::Null => Ok(None),
            Value::String(s) if s.starts_with('-') => Err(format!("{key} can't start with '-'")),
            Value::String(s) => Ok(Some(s.clone())),
            _ => Err(format!("{key} must be a string")),
        }
    };
    let list = |key: &str| -> Result<Vec<String>, String> {
        let items = a[key]
            .as_array()
            .ok_or(format!("{key} must be a list of strings"))?;
        items
            .iter()
            .map(|v| match v.as_str() {
                Some(s) if !s.starts_with('-') && !s.is_empty() => Ok(s.to_string()),
                _ => Err(format!("{key} must be names, not flags")),
            })
            .collect()
    };
    let project = text("project")?.unwrap_or_else(|| ".".into());
    let mut out = vec!["--json".to_string()];
    match name {
        "install" => {
            out.extend(["install".into(), project]);
            if let Some(only) = text("only")? {
                out.extend(["--only".into(), only]);
            }
        }
        "add" | "remove" => {
            out.push(name.into());
            out.extend(list("packages")?);
            if name == "add" && a["dev"] == Value::Bool(true) {
                out.push("--dev".into());
            }
            out.extend(["--project".into(), project]);
        }
        "upgrade" => {
            out.push("upgrade".into());
            let one = text("package")?;
            if one.is_none() || !a["packages"].is_null() {
                out.extend(list("packages")?);
            }
            out.extend(one);
            if let Some(ecosystem) = text("ecosystem")? {
                out.extend(["--ecosystem".into(), ecosystem]);
            }
            if let Some(test) = a["test"].as_str() {
                out.push(format!("--test={test}")); // one argument, so it can't add flags
            }
            out.extend(["--project".into(), project]);
        }
        "why" => out.extend([
            "why".into(),
            text("package")?.ok_or("package is required")?,
            "--project".into(),
            project,
        ]),
        "audit" | "lock" => out.extend([name.into(), project]),
        _ => return Err(format!("unknown tool: {name}")),
    }
    Ok(out)
}

fn call(exe: &Path, params: &Value) -> Value {
    let reply = |text: String, error: bool| json!({"content": [{"type": "text", "text": text}], "isError": error});
    let name = params["name"].as_str().unwrap_or("");
    let args = match args_for(name, &params["arguments"]) {
        Ok(args) => args,
        Err(message) => return reply(message, true),
    };
    match Command::new(exe).args(&args).stdin(Stdio::null()).output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let text = if stdout.is_empty() {
                String::from_utf8_lossy(&out.stderr).trim().to_string()
            } else {
                stdout
            };
            reply(text, !out.status.success())
        }
        Err(e) => reply(format!("could not run usdk: {e}"), true),
    }
}

pub fn serve() -> Result<()> {
    let exe = std::env::current_exe()?;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let error = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {e}")}});
                writeln!(stdout, "{error}")?;
                stdout.flush()?;
                continue;
            }
        };
        let Some(id) = message.get("id").cloned() else {
            continue;
        }; // notifications get no answer
        let method = message["method"].as_str().unwrap_or("");
        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": message["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "usdk", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tools()})),
            "tools/call" => Ok(call(&exe, &message["params"])),
            _ => Err(json!({"code": -32601, "message": format!("method not found: {method}")})),
        };
        let reply = match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
        };
        writeln!(stdout, "{reply}")?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_arguments_cannot_smuggle_flags() {
        assert!(args_for("add", &json!({"packages": ["zod", "--allow-vulnerable"]})).is_err());
        assert!(args_for("upgrade", &json!({"package": "--help"})).is_err());
        assert!(args_for("upgrade", &json!({"packages": ["a", "--allow-vulnerable"]})).is_err());
        assert!(args_for("upgrade", &json!({})).is_err());
        assert_eq!(
            args_for(
                "upgrade",
                &json!({"packages": ["a", "b"], "ecosystem": "python"})
            )
            .unwrap()[1..5],
            ["upgrade", "a", "b", "--ecosystem"]
        );
        let ok = args_for(
            "upgrade",
            &json!({"package": "lodash@4.17.21", "test": "npm test -- --watch=false"}),
        )
        .unwrap();
        assert_eq!(
            ok,
            [
                "--json",
                "upgrade",
                "lodash@4.17.21",
                "--test=npm test -- --watch=false",
                "--project",
                "."
            ]
        );
    }
}
