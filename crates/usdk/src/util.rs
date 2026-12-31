//! Small helpers: hex encoding, safe archive paths, and the local-modules links.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Turn a path from inside a downloaded archive into a safe relative path, or None.
/// Archives come from the internet, so names like "../../.zshrc" must never escape the
/// folder we unpack into ("zip slip"). Leading slashes are dropped, any ".." is refused,
/// and `strip` leading folders are removed (npm tarballs wrap everything in "package/").
pub fn safe_rel(name: &str, strip: usize) -> Option<String> {
    let parts: Vec<&str> = name
        .split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") || parts.len() <= strip {
        return None;
    }
    Some(parts[strip..].join("/"))
}

/// True when `rel` is a plain relative path that stays inside its base folder: no "..", no
/// leading "/", no empty or "." parts, no backslashes. For paths that arrive in lock files and
/// settings: those travel with a project, so a cloned repository must not be able to point
/// usdk at a folder outside itself.
pub fn is_safe_rel(rel: &str) -> bool {
    !rel.is_empty() && !rel.contains(['\\', '\0']) && safe_rel(rel, 0).as_deref() == Some(rel)
}

/// Delete a file, symlink or folder if it exists. Symlinks are removed, never followed.
pub fn remove_path(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The folder that really holds node_modules: normally the project itself. With
/// --modules-dir (for projects on a synced cloud drive) it's a per-project folder on the
/// local disk, and the project only gets a symlink, so dependencies never sync.
pub fn modules_home(project: &Path, modules_dir: Option<&Path>) -> io::Result<PathBuf> {
    let Some(dir) = modules_dir else {
        return Ok(project.to_path_buf());
    };
    let real = fs::canonicalize(project)?;
    let tag = hex(&Sha256::digest(real.as_os_str().as_encoded_bytes()))[..12].to_string();
    let name = real
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".into());
    let home = dir.join(format!("{name}-{tag}"));
    fs::create_dir_all(&home)?;
    Ok(home)
}

/// Make project/<name> a symlink to home/<name> when the two folders differ.
pub fn link_into_project(project: &Path, home: &Path, name: &str) -> io::Result<()> {
    if fs::canonicalize(home)? == fs::canonicalize(project)? {
        return Ok(());
    }
    let link = project.join(name);
    remove_path(&link)?;
    std::os::unix::fs::symlink(home.join(name), link)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_paths_cannot_escape() {
        assert_eq!(
            safe_rel("package/lib/index.js", 1).as_deref(),
            Some("lib/index.js")
        );
        assert_eq!(safe_rel("package/../../.zshrc", 1), None);
        assert_eq!(safe_rel("/etc/passwd", 0).as_deref(), Some("etc/passwd"));
        assert_eq!(safe_rel("package", 1), None);
    }

    #[test]
    fn only_plain_relative_paths_are_safe() {
        for good in [
            "node_modules/react",
            "node_modules/@types/node",
            "web",
            "a/b.json",
        ] {
            assert!(is_safe_rel(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "../escaped",
            "node_modules/../../escaped",
            "/etc/passwd",
            "a//b",
            "a/./b",
            "a/",
            "a\\..\\b",
        ] {
            assert!(!is_safe_rel(bad), "{bad}");
        }
    }

    #[test]
    fn hex_matches_known_digest() {
        assert_eq!(hex(&Sha256::digest(b"abc"))[..16], *"ba7816bf8f01cfea");
    }
}
