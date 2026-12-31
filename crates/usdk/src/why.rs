//! `usdk why <package>`: the dependency chain that pulls a package into the project, read from
//! package-lock.json (npm, resolved the way Node's require() looks things up) and from the
//! "# via" notes uv writes into requirements.txt, or from uv.lock (Python).
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::security::{is_name, is_version};

#[derive(Serialize)]
pub struct Why {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    /// Where it sits (npm: its node_modules path).
    pub location: String,
    /// Listed by the project itself, not only pulled in by another package.
    pub direct: bool,
    /// Only needed for development (npm devDependencies and what they pull in).
    pub dev_only: bool,
    /// Shortest chain from the project to this package.
    pub chain: Vec<String>,
    /// Every package that depends on it directly.
    pub required_by: Vec<String>,
}

impl Why {
    pub fn print(&self) {
        let kind = if self.dev_only {
            "development only"
        } else {
            "needed at run time"
        };
        let how = if self.direct {
            "listed by the project itself"
        } else {
            "pulled in by other packages"
        };
        println!(
            "{}@{} ({}, {kind}, {how})",
            self.name, self.version, self.ecosystem
        );
        if !self.location.is_empty() {
            println!("  location:    {}", self.location);
        }
        println!("  chain:       {}", self.chain.join(" -> "));
        if !self.required_by.is_empty() {
            let shown: Vec<&str> = self
                .required_by
                .iter()
                .take(12)
                .map(String::as_str)
                .collect();
            let more = self.required_by.len().saturating_sub(shown.len());
            let tail = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            println!("  required by: {}{tail}", shown.join(", "));
        }
    }
}

fn normalize(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// "name@version", unless the lock file put something else there: see `security::is_name`.
fn label_of(name: &str, between: &str, version: &str) -> String {
    if is_name(name) && is_version(version) {
        format!("{name}{between}{version}")
    } else {
        "(a name or version that no registry allows)".into()
    }
}

fn shown_version(version: Option<&str>) -> String {
    version.filter(|v| is_version(v)).unwrap_or("?").into()
}

fn npm_name(path: &str, entry: &Value) -> String {
    entry["name"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| match path.rfind("node_modules/") {
            Some(i) => path[i + "node_modules/".len()..].to_string(),
            None => path.to_string(),
        })
}

/// npm: every place the package sits in node_modules, and why.
pub fn npm(dir: &Path, package: &str) -> Result<Vec<Why>> {
    let Ok(bytes) = fs::read(dir.join("package-lock.json")) else {
        return Ok(Vec::new());
    };
    let lock: Value = serde_json::from_slice(&bytes)?;
    let Some(packages) = lock["packages"].as_object() else {
        return Ok(Vec::new());
    };
    let root = packages
        .get("")
        .and_then(|r| r["name"].as_str())
        .filter(|name| is_name(name))
        .unwrap_or("(project)")
        .to_string();
    let label = |path: &str| -> String {
        if path.is_empty() {
            return root.clone();
        }
        let entry = &packages[path];
        let version = entry["version"].as_str().unwrap_or("?");
        label_of(&npm_name(path, entry), "@", version)
    };
    // Node looks in the nearest node_modules first, then in each parent's.
    let resolve = |from: &str, dep: &str| -> Option<String> {
        let mut base = from.to_string();
        loop {
            let candidate = if base.is_empty() {
                format!("node_modules/{dep}")
            } else {
                format!("{base}/node_modules/{dep}")
            };
            if packages.contains_key(&candidate) {
                return Some(candidate);
            }
            if base.is_empty() {
                return None;
            }
            base = base
                .rfind("/node_modules/")
                .map(|i| base[..i].to_string())
                .unwrap_or_default();
        }
    };
    let deps_of = |path: &str| -> Vec<String> {
        let entry = &packages[path];
        let mut kinds = vec!["dependencies", "optionalDependencies", "peerDependencies"];
        if path.is_empty() {
            kinds.push("devDependencies");
        }
        kinds
            .iter()
            .filter_map(|k| entry[*k].as_object())
            .flat_map(|m| m.keys().cloned())
            .collect()
    };
    let mut parent: HashMap<String, String> = HashMap::new();
    let mut required_by: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::from([String::new()]);
    let mut queue = VecDeque::from([String::new()]);
    while let Some(path) = queue.pop_front() {
        for dep in deps_of(&path) {
            if let Some(target) = resolve(&path, &dep) {
                required_by
                    .entry(target.clone())
                    .or_default()
                    .push(path.clone());
                if seen.insert(target.clone()) {
                    parent.insert(target.clone(), path.clone());
                    queue.push_back(target);
                }
            }
        }
    }
    let mut out = Vec::new();
    for (path, entry) in packages {
        if path.is_empty() || npm_name(path, entry) != package {
            continue;
        }
        let mut chain = vec![label(path)];
        let mut at = path.clone();
        while let Some(up) = parent.get(&at) {
            chain.push(label(up));
            at = up.clone();
        }
        chain.reverse();
        if chain.len() == 1 {
            chain.insert(
                0,
                "(not reachable from the project: an extra entry in the lock)".into(),
            );
        }
        let parents = required_by.get(path).cloned().unwrap_or_default();
        let mut by: Vec<String> = parents.iter().map(|p| label(p)).collect();
        by.sort();
        by.dedup();
        out.push(Why {
            ecosystem: "npm".into(),
            name: package.into(),
            version: shown_version(entry["version"].as_str()),
            location: Some(path)
                .filter(|p| is_name(p))
                .cloned()
                .unwrap_or_default(),
            direct: parents.iter().any(|p| p.is_empty()),
            dev_only: entry["dev"] == Value::Bool(true),
            chain,
            required_by: by,
        });
    }
    out.sort_by_key(|w| w.chain.len());
    Ok(out)
}

/// Python: from requirements.txt "# via" notes (uv pip compile writes them), else uv.lock.
pub fn python(dir: &Path, package: &str) -> Result<Vec<Why>> {
    let want = normalize(package);
    let root = "(project)".to_string();
    let mut versions: HashMap<String, String> = HashMap::new();
    let mut needs: HashMap<String, Vec<String>> = HashMap::new(); // package -> packages that need it
    if let Ok(text) = fs::read_to_string(dir.join("requirements.txt")) {
        let mut current: Option<String> = None;
        let mut in_via = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if !line.starts_with([' ', '#']) && trimmed.contains("==") {
                let spec = trimmed.split([' ', ';', '\\']).next().unwrap_or("");
                if let Some((name, version)) = spec.split_once("==") {
                    current = Some(normalize(name));
                    versions.insert(normalize(name), version.to_string());
                }
                in_via = false;
                continue;
            }
            let Some(name) = current.clone() else {
                continue;
            };
            let mut add = |who: &str| {
                let who = who.trim();
                let who = if who.starts_with("-r ")
                    || who.starts_with("-c ")
                    || who.ends_with(".in")
                    || who == "pyproject.toml"
                {
                    root.clone()
                } else {
                    normalize(who.split_whitespace().next().unwrap_or(who))
                };
                needs.entry(name.clone()).or_default().push(who);
            };
            if let Some(rest) = trimmed.strip_prefix("# via") {
                let rest = rest.trim();
                in_via = rest.is_empty();
                if !rest.is_empty() {
                    add(rest);
                }
            } else if in_via {
                match trimmed.strip_prefix('#') {
                    Some(who) if !who.trim().is_empty() => add(who),
                    _ => in_via = false,
                }
            }
        }
    }
    if needs.is_empty() {
        if let Some(lock) = fs::read_to_string(dir.join("uv.lock"))
            .ok()
            .and_then(|t| t.parse::<toml::Table>().ok())
        {
            for pkg in lock
                .get("package")
                .and_then(|p| p.as_array())
                .into_iter()
                .flatten()
            {
                let name = normalize(pkg.get("name").and_then(|n| n.as_str()).unwrap_or(""));
                let version = pkg
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let source = pkg.get("source");
                let is_root = source
                    .is_some_and(|s| s.get("virtual").is_some() || s.get("editable").is_some());
                let who = if is_root { root.clone() } else { name.clone() };
                versions.insert(name.clone(), version);
                let mut deps: Vec<&toml::Value> = pkg
                    .get("dependencies")
                    .and_then(|d| d.as_array())
                    .into_iter()
                    .flatten()
                    .collect();
                for group in ["optional-dependencies", "dev-dependencies"] {
                    if let Some(table) = pkg.get(group).and_then(|g| g.as_table()) {
                        deps.extend(table.values().filter_map(|v| v.as_array()).flatten());
                    }
                }
                for dep in deps {
                    if let Some(dep_name) = dep.get("name").and_then(|n| n.as_str()) {
                        needs
                            .entry(normalize(dep_name))
                            .or_default()
                            .push(who.clone());
                    }
                }
            }
        }
    }
    let Some(version) = versions.get(&want).cloned() else {
        return Ok(Vec::new());
    };
    // Walk "needed by" links back to the project, shortest first.
    let mut parent: HashMap<String, String> = HashMap::new();
    let mut seen = HashSet::from([want.clone()]);
    let mut queue = VecDeque::from([want.clone()]);
    while let Some(at) = queue.pop_front() {
        if at == root {
            break;
        }
        for who in needs.get(&at).into_iter().flatten() {
            if seen.insert(who.clone()) {
                parent.insert(who.clone(), at.clone());
                queue.push_back(who.clone());
            }
        }
    }
    let label = |name: &str| {
        if name == root {
            root.clone()
        } else {
            let version = versions.get(name).map_or("?", String::as_str);
            label_of(name, "==", version)
        }
    };
    let mut chain = Vec::new();
    if parent.contains_key(&root) {
        let mut at = root.clone();
        chain.push(label(&at));
        while let Some(next) = parent.get(&at) {
            chain.push(label(next));
            at = next.clone();
        }
    } else {
        chain = vec![
            "(no recorded reason: requirements.txt has no \"# via\" notes)".into(),
            label(&want),
        ];
    }
    let direct_by = needs.get(&want).cloned().unwrap_or_default();
    let mut by: Vec<String> = direct_by.iter().map(|n| label(n)).collect();
    by.sort();
    by.dedup();
    Ok(vec![Why {
        ecosystem: "PyPI".into(),
        name: want,
        version: shown_version(Some(&version)),
        location: String::new(),
        direct: direct_by.contains(&root),
        dev_only: false,
        chain,
        required_by: by,
    }])
}
