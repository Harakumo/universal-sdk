//! usdk.lock (one lock for JS and Python) and usdk.toml (optional settings), see docs/spec.md.
//!
//! usdk.lock pins every JS package (its folder in node_modules, URL, integrity) and every Python
//! package (version and the hashes of all its wheels, so the same lock works on Mac and Linux).
//! Dependencies themselves stay declared in package.json and pyproject.toml / requirements.
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const LOCK: &str = "usdk.lock";
pub const CONFIG: &str = "usdk.toml";

#[derive(Serialize, Deserialize, Default)]
pub struct UsdkLock {
    pub version: u32,
    pub generated_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js: Option<JsSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python: Option<PySection>,
}

#[derive(Serialize, Deserialize)]
pub struct JsSection {
    pub folder: String,
    pub source: String,
    #[serde(default)]
    pub package: Vec<JsPackage>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct JsPackage {
    pub path: String,
    pub name: String,
    pub version: String,
    pub url: String,
    pub integrity: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpu: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub install_script: bool,
}

#[derive(Serialize, Deserialize)]
pub struct PySection {
    pub folder: String,
    pub source: String,
    pub python: String,
    #[serde(default)]
    pub package: Vec<PyPackage>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PyPackage {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub hashes: Vec<String>,
}

/// usdk.toml: which folders hold the JS and Python parts, and install settings.
#[derive(Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub install: InstallConfig,
    #[serde(default)]
    pub security: SecurityConfig,
}

/// `[security]`: what stops an install (see security.rs).
#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct SecurityConfig {
    /// Lowest severity that stops an install: critical (default), high, moderate, low, or none
    /// (malware is always blocked).
    pub block: Option<String>,
    /// Advisory IDs you have reviewed and accept, e.g. "GHSA-xvch-5gv4-984h".
    #[serde(default)]
    pub ignore: Vec<String>,
    /// No longer honoured: a project file can't switch the check off. To skip the OSV lookup on
    /// an offline machine, set USDK_OSV=off in your own environment.
    pub osv: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct ProjectConfig {
    pub js: Option<String>,
    pub python: Option<String>,
    pub python_version: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct InstallConfig {
    pub link_mode: Option<String>,
    #[serde(default)]
    pub allow_scripts: Vec<String>,
}

pub fn read_config(root: &Path) -> Result<Config> {
    match fs::read_to_string(root.join(CONFIG)) {
        Ok(text) => toml::from_str(&text)
            .with_context(|| format!("reading {}", root.join(CONFIG).display())),
        Err(_) => Ok(Config::default()),
    }
}

pub fn read_lock(root: &Path) -> Result<Option<UsdkLock>> {
    match fs::read_to_string(root.join(LOCK)) {
        Ok(text) => {
            Ok(Some(toml::from_str(&text).with_context(|| {
                format!("reading {}", root.join(LOCK).display())
            })?))
        }
        Err(_) => Ok(None),
    }
}

pub fn write_lock(root: &Path, lock: &UsdkLock) -> Result<()> {
    let body = toml::to_string(lock).context("writing usdk.lock")?;
    let text =
        format!("# usdk.lock: written by `usdk lock`. Commit it; don't edit it by hand.\n{body}");
    let path = root.join(LOCK);
    crate::util::drop_link(&path)?;
    fs::write(path, text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_round_trips_through_toml() {
        let lock = UsdkLock {
            version: 1,
            generated_by: "usdk test".into(),
            js: Some(JsSection {
                folder: "web".into(),
                source: "package-lock.json".into(),
                package: vec![JsPackage {
                    path: "node_modules/react".into(),
                    name: "react".into(),
                    version: "19.3.0".into(),
                    url: "https://registry.npmjs.org/react/-/react-19.3.0.tgz".into(),
                    integrity: "sha512-abc".into(),
                    os: vec![],
                    cpu: vec!["arm64".into()],
                    install_script: false,
                }],
            }),
            python: Some(PySection {
                folder: "api".into(),
                source: "requirements.txt".into(),
                python: "3.13".into(),
                package: vec![PyPackage {
                    name: "torch".into(),
                    version: "2.15.0".into(),
                    hashes: vec!["sha256:00".into()],
                }],
            }),
        };
        let text = toml::to_string(&lock).unwrap();
        assert!(text.contains("[[js.package]]") && text.contains("[[python.package]]"));
        let back: UsdkLock = toml::from_str(&text).unwrap();
        assert_eq!(back.js.unwrap().package[0].cpu, vec!["arm64".to_string()]);
        assert_eq!(back.python.unwrap().package[0].version, "2.15.0");
    }
}
