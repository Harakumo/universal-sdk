//! Small helpers: hex encoding, safe archive paths, and the local-modules links.
use std::cell::RefCell;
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

/// Remove a link, never what it points to. A cloned repository can ship links under the names usdk
/// writes to and cleans up, and following one would reach outside the project.
pub fn drop_link(path: &Path) -> io::Result<()> {
    if path.is_symlink() {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// <folder>/.usdk, usdk's own corner of a project.
pub fn own_dir(folder: &Path) -> io::Result<PathBuf> {
    let dir = folder.join(".usdk");
    drop_link(&dir)?;
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn own_path(folder: &Path, name: &str) -> io::Result<PathBuf> {
    let path = own_dir(folder)?.join(name);
    drop_link(&path)?;
    Ok(path)
}

/// Installed folders moved aside while a change is tried, so undoing it puts the very same files
/// back. Reinstalling from the old lock would need the security block switched off, and would
/// install packages that a blocked project never had.
#[derive(Default)]
pub struct Undo(RefCell<Vec<(PathBuf, Option<PathBuf>)>>);

impl Undo {
    /// <folder>/node_modules goes to <folder>/.usdk/undo/<process>/node_modules: hidden, and still
    /// under a folder named node_modules, so test runners and compilers skip it.
    fn set_aside(&self, path: &Path) -> io::Result<()> {
        let mut kept = None;
        if fs::symlink_metadata(path).is_ok() {
            let dir = process_dir(path)?;
            let used = |(_, kept): &(PathBuf, Option<PathBuf>)| {
                kept.as_ref().is_some_and(|k| k.starts_with(&dir))
            };
            if !self.0.borrow().iter().any(used) {
                remove_path(&dir)?; // from an earlier process with the same number
            }
            fs::create_dir_all(&dir)?;
            let to = dir.join(path.file_name().unwrap_or_default());
            fs::rename(path, &to)?;
            kept = Some(to);
        }
        self.0.borrow_mut().push((path.to_path_buf(), kept));
        Ok(())
    }

    /// Put every folder back the way it was; one that didn't exist is removed again.
    pub fn restore(&self) -> io::Result<()> {
        let mut result = Ok(());
        for (path, kept) in self.0.take().into_iter().rev() {
            result = result.and(swap_back(&path, kept.as_deref()));
        }
        result
    }

    /// The change is final: delete what was set aside.
    pub fn discard(&self) -> io::Result<()> {
        for kept in self.0.take().into_iter().filter_map(|(_, kept)| kept) {
            remove_path(&kept)?;
            tidy(&kept);
        }
        Ok(())
    }
}

/// The new folder moves out of the way before the old one comes back, and is deleted last: a test
/// can leave something running that still writes to it, and then deleting it stops halfway.
fn swap_back(path: &Path, kept: Option<&Path>) -> io::Result<()> {
    let undone = process_dir(path)?.join("undone");
    if fs::symlink_metadata(path).is_ok() {
        fs::create_dir_all(undone.parent().unwrap_or(path))?;
        remove_path(&undone)?;
        fs::rename(path, &undone)?;
    }
    if let Some(kept) = kept {
        fs::rename(kept, path)?;
    }
    let _ = remove_path(&undone); // the next install clears what is left
    tidy(&undone);
    Ok(())
}

fn undo_dir(path: &Path) -> io::Result<PathBuf> {
    own_path(path.parent().unwrap_or(Path::new(".")), "undo")
}

/// <folder>/.usdk/undo/<process>
fn process_dir(path: &Path) -> io::Result<PathBuf> {
    Ok(undo_dir(path)?.join(std::process::id().to_string()))
}

/// Remove <process> and undo, once they are empty, after something in <process> is gone.
fn tidy(gone: &Path) {
    for dir in gone.ancestors().skip(1).take(2) {
        let _ = fs::remove_dir(dir);
    }
}

/// Make room for a fresh node_modules or .venv, keeping the old one when the change can be undone.
pub fn clear(path: &Path, undo: Option<&Undo>) -> io::Result<()> {
    // Delete what interrupted runs set aside. A run that is still going needs its own back: its
    // tests may be what is installing this project again.
    let dir = undo_dir(path)?;
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        let process = entry.file_name().to_str().and_then(|n| n.parse().ok());
        if process.is_some_and(|id| !is_running(id)) {
            remove_path(&entry.path())?;
        }
    }
    let _ = fs::remove_dir(&dir); // only when it is empty
    match undo {
        Some(undo) => undo.set_aside(path),
        None => remove_path(path),
    }
}

fn is_running(process: u32) -> bool {
    extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    // Signal 0 sends nothing: it only asks whether the process is there.
    i32::try_from(process).is_ok_and(|pid| pid > 0 && unsafe { kill(pid, 0) } == 0)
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
    fs::canonicalize(home) // a relative folder would make a link that only works from here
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

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("usdk-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn undo_puts_the_same_folder_back_or_none() {
        let dir = scratch("undo");
        let (modules, venv) = (dir.join("node_modules"), dir.join(".venv"));
        fs::create_dir_all(&modules).unwrap();
        fs::write(modules.join("patched-by-hand"), "old").unwrap();
        let install = |undo: Option<&Undo>| {
            // Without --modules-dir, node_modules is cleared twice.
            for path in [&modules, &modules, &venv] {
                clear(path, undo).unwrap();
            }
            fs::create_dir_all(modules.join("new")).unwrap();
            fs::create_dir_all(&venv).unwrap();
        };
        let undo = Undo::default();
        install(Some(&undo));
        assert!(!modules.join("patched-by-hand").exists());
        install(None); // the tests of an upgrade can install the project again
        undo.restore().unwrap();
        assert!(modules.join("patched-by-hand").exists() && !modules.join("new").exists());
        assert!(!venv.exists(), "it wasn't there before");
        // Something in the new folder can't be deleted: the old one comes back all the same.
        install(Some(&undo));
        let mode = |bits| std::os::unix::fs::PermissionsExt::from_mode(bits);
        fs::write(modules.join("new/file"), "").unwrap();
        fs::set_permissions(modules.join("new"), mode(0o555)).unwrap();
        undo.restore().unwrap();
        assert!(modules.join("patched-by-hand").exists() && !modules.join("new").exists());
        let left = process_dir(&modules).unwrap().join("undone/new");
        fs::set_permissions(left, mode(0o755)).unwrap();
        let undo = Undo::default();
        install(Some(&undo));
        undo.discard().unwrap();
        assert!(modules.join("new").exists() && venv.exists());
        assert!(!dir.join(".usdk/undo").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clearing_removes_leftovers_but_never_follows_a_link() {
        let dir = scratch("links");
        let (project, outside) = (dir.join("project"), dir.join("outside"));
        // Process numbers stay below 100000 on macOS, so this one can't be running.
        let photos = outside.join("4000000");
        fs::create_dir_all(photos.join("node_modules")).unwrap();
        fs::create_dir_all(project.join(".usdk/undo/4000000/node_modules")).unwrap();
        clear(&project.join("node_modules"), None).unwrap();
        assert!(!project.join(".usdk/undo").exists());
        let link = |from: PathBuf| std::os::unix::fs::symlink(&outside, from).unwrap();
        link(project.join(".usdk/undo"));
        clear(&project.join("node_modules"), None).unwrap();
        assert!(photos.join("node_modules").exists());
        fs::remove_dir_all(project.join(".usdk")).unwrap();
        fs::rename(&photos, outside.join("state.json")).unwrap();
        link(project.join(".usdk"));
        let state = own_path(&project, "state.json").unwrap();
        assert!(!state.exists() && outside.join("state.json").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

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
