//! The shared, content-addressed store (layout described in docs/spec.md):
//!
//!   files/ab/cdef...[-exec]      file contents named by their SHA-256, read-only
//!   index/<kind>/<key>.json      the files of one package (kind: npm or pypi)
//!   trees/<kind>/<key>/          the package laid out once as clones of files/, so an install
//!                                clones whole folders in one system call each
//!   meta/                        cached registry answers (e.g. which wheels a release has)
//!   projects.json                projects that installed from this store (for gc)
//!   tmp/                         staging area for atomic writes
//!   lock                         held shared by every command, exclusively by gc
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::link::{self, Method};
use crate::util::{hex, is_safe_rel, remove_path};

pub const KINDS: [&str; 2] = ["npm", "pypi"];
static COUNTER: AtomicU64 = AtomicU64::new(0);

/// The files of one package: (relative path, sha256, size, executable as 0/1).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Index {
    pub name: String,
    pub version: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default)]
    pub bins: BTreeMap<String, String>,
    pub files: Vec<(String, String, u64, u8)>,
}

#[derive(Serialize)]
pub struct Stats {
    pub store: String,
    pub packages: BTreeMap<String, usize>,
    pub projects: usize,
    pub files: usize,
    pub bytes: u64,
    pub bytes_without_file_dedup: u64,
}

#[derive(Serialize)]
pub struct GcReport {
    pub store: String,
    pub dry_run: bool,
    pub projects_kept: usize,
    pub packages_removed: usize,
    pub files_removed: usize,
    pub bytes_removed: u64,
}

pub struct Store {
    pub root: PathBuf,
    files: PathBuf,
    tmp: PathBuf,
    pub new_files: AtomicU64,
    pub reused_files: AtomicU64,
    /// Held shared for as long as this command runs (None where the disk can't lock files).
    lock: Option<fs::File>,
}

/// Index and tree names are hashes. They are read from lock files, so anything that isn't a
/// plain file name ("../x") is treated as not in the store.
fn key_ok(key: &str) -> bool {
    !key.is_empty()
        && key != "."
        && key != ".."
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

impl Store {
    pub fn open(root: Option<PathBuf>) -> Result<Store> {
        let root = root
            .or_else(|| std::env::var_os("USDK_STORE").map(PathBuf::from))
            .unwrap_or_else(|| home_dir().join(".usdk").join("store").join("v1"));
        let files = root.join("files");
        let tmp = root.join("tmp");
        let mut dirs = vec![tmp.clone(), root.join("meta")];
        for kind in KINDS {
            dirs.push(root.join("index").join(kind));
            dirs.push(root.join("trees").join(kind));
        }
        for dir in dirs {
            fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        if !files.join("ff").is_dir() {
            for i in 0..256 {
                fs::create_dir_all(files.join(format!("{i:02x}")))?; // 256 buckets keep folders small
            }
        }
        // Every command holds the store's lock shared while it runs and gc takes it exclusively,
        // so gc can never delete what an install in another terminal is about to use. Opening
        // waits here while a gc is running.
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join("lock"))
            .ok()
            .filter(|file| file.lock_shared().is_ok());
        Ok(Store {
            root,
            files,
            tmp,
            new_files: AtomicU64::new(0),
            reused_files: AtomicU64::new(0),
            lock,
        })
    }

    /// Take the store for this command alone; false where the disk can't lock files.
    fn lock_exclusively(&self) -> Result<bool> {
        match self.lock.as_ref().map(|file| file.try_lock()) {
            None => Ok(false),
            Some(Ok(())) => Ok(true),
            Some(Err(fs::TryLockError::WouldBlock)) => {
                bail!("another usdk command is using this store; run gc again when it has finished")
            }
            Some(Err(fs::TryLockError::Error(e))) => Err(e).context("locking the store"),
        }
    }

    pub fn tmp_path(&self) -> PathBuf {
        self.tmp.join(format!(
            "{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    pub fn probe_file(&self) -> Result<PathBuf> {
        let path = self.tmp_path();
        fs::write(&path, b"usdk link probe")?;
        Ok(path)
    }

    pub fn file_path(&self, digest: &str, executable: bool) -> PathBuf {
        let name = if executable {
            format!("{}-exec", &digest[2..])
        } else {
            digest[2..].to_string()
        };
        self.files.join(&digest[..2]).join(name)
    }

    /// Save bytes under their hash unless they are already there; return the hash.
    pub fn add_bytes(&self, data: &[u8], executable: bool) -> Result<String> {
        let digest = hex(&Sha256::digest(data));
        let path = self.file_path(&digest, executable);
        if path.exists() {
            self.reused_files.fetch_add(1, Ordering::Relaxed);
            return Ok(digest);
        }
        let tmp = self.tmp_path();
        let written = (|| -> io::Result<()> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(data)?;
            drop(file);
            // Read-only, so a project that hard-links this file can't change it for everyone.
            fs::set_permissions(
                &tmp,
                fs::Permissions::from_mode(if executable { 0o555 } else { 0o444 }),
            )?;
            fs::rename(&tmp, &path) // atomic: nobody ever sees a half-written file
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("storing {}", path.display()));
        }
        self.new_files.fetch_add(1, Ordering::Relaxed);
        Ok(digest)
    }

    fn write_atomic(&self, path: &Path, data: &[u8]) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.tmp_path();
        fs::write(&tmp, data)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Small cached JSON documents under meta/ (e.g. "pypi/numpy/2.5.5.json").
    pub fn read_meta(&self, rel: &str) -> Option<Value> {
        if !is_safe_rel(rel) {
            return None; // names from lock files end up in `rel`: never leave meta/
        }
        fs::read(self.root.join("meta").join(rel))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    }

    pub fn write_meta(&self, rel: &str, value: &Value) -> Result<()> {
        if !is_safe_rel(rel) {
            bail!("refusing to cache under {rel:?}: not a plain relative path");
        }
        self.write_atomic(
            &self.root.join("meta").join(rel),
            &serde_json::to_vec(value)?,
        )
    }

    fn index_path(&self, kind: &str, key: &str) -> PathBuf {
        self.root
            .join("index")
            .join(kind)
            .join(format!("{key}.json"))
    }

    pub fn has_index(&self, kind: &str, key: &str) -> bool {
        key_ok(key) && self.index_path(kind, key).exists()
    }

    pub fn read_index(&self, kind: &str, key: &str) -> Result<Option<Index>> {
        if !key_ok(key) {
            return Ok(None);
        }
        match fs::read(self.index_path(kind, key)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn write_index(&self, kind: &str, key: &str, index: &Index) -> Result<()> {
        if !key_ok(key) {
            bail!("{key:?} is not a valid store key");
        }
        self.write_atomic(&self.index_path(kind, key), &serde_json::to_vec(index)?)
    }

    pub fn tree_path(&self, kind: &str, key: &str) -> PathBuf {
        self.root.join("trees").join(kind).join(key)
    }

    /// Lay a package out once as clones of its store files (no extra data blocks), so every
    /// later install can clone whole folders in a single system call each.
    pub fn ensure_tree(&self, kind: &str, key: &str, index: &Index) -> Result<PathBuf> {
        if !key_ok(key) {
            bail!("{key:?} is not a valid store key");
        }
        let tree = self.tree_path(kind, key);
        if tree.is_dir() {
            return Ok(tree);
        }
        let tmp = self.tmp_path();
        fs::create_dir_all(&tmp)?;
        let mut made = BTreeSet::new();
        for (rel, digest, _size, exec) in &index.files {
            let dst = tmp.join(rel);
            if let Some(parent) = dst.parent() {
                if made.insert(parent.to_path_buf()) {
                    fs::create_dir_all(parent)?;
                }
            }
            link::place(
                Method::Clone,
                &self.file_path(digest, *exec == 1),
                &dst,
                *exec == 1,
            )
            .with_context(|| format!("building {}", tree.display()))?;
        }
        if fs::rename(&tmp, &tree).is_err() {
            let _ = fs::remove_dir_all(&tmp);
            if !tree.is_dir() {
                bail!("could not create {}", tree.display());
            }
        }
        Ok(tree)
    }

    fn projects(&self) -> Map<String, Value> {
        fs::read(self.root.join("projects.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default()
    }

    /// Record which packages a project uses, so gc knows what is still needed.
    pub fn register_project(&self, project: &Path, kind: &str, keys: &[String]) -> Result<()> {
        let store = self.root.to_string_lossy().to_string();
        let state_path = project.join(".usdk").join("state.json");
        let mut state: Value = fs::read(&state_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(|| json!({}));
        if state["store"] != json!(store) {
            state = json!({"store": store, "packages": {}});
        }
        state["packages"][kind] = json!(keys);
        fs::create_dir_all(project.join(".usdk"))?;
        fs::write(&state_path, serde_json::to_vec_pretty(&state)?)?;
        let mut projects = self.projects();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        projects.insert(project.to_string_lossy().to_string(), json!(now));
        self.write_atomic(
            &self.root.join("projects.json"),
            &serde_json::to_vec(&projects)?,
        )
    }

    fn each_file(&self) -> Result<Vec<(String, bool, PathBuf)>> {
        let mut out = Vec::new();
        for bucket in fs::read_dir(&self.files)? {
            let bucket = bucket?;
            let prefix = bucket.file_name().to_string_lossy().to_string();
            for entry in fs::read_dir(bucket.path())? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                let (rest, exec) = match name.strip_suffix("-exec") {
                    Some(rest) => (rest.to_string(), true),
                    None => (name, false),
                };
                out.push((format!("{prefix}{rest}"), exec, entry.path()));
            }
        }
        Ok(out)
    }

    fn each_index(&self) -> Result<Vec<(&'static str, String, PathBuf)>> {
        let mut out = Vec::new();
        for kind in KINDS {
            for entry in fs::read_dir(self.root.join("index").join(kind))? {
                let path = entry?.path();
                if let Some(key) = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(".json"))
                {
                    out.push((kind, key.to_string(), path.clone()));
                }
            }
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<Stats> {
        let mut packages = BTreeMap::new();
        let mut logical = 0;
        for (kind, _key, path) in self.each_index()? {
            *packages.entry(kind.to_string()).or_insert(0) += 1;
            let index: Index = serde_json::from_slice(&fs::read(&path)?)?;
            logical += index.files.iter().map(|f| f.2).sum::<u64>();
        }
        let files = self.each_file()?;
        let mut bytes = 0;
        for (_, _, path) in &files {
            bytes += fs::symlink_metadata(path)?.len();
        }
        Ok(Stats {
            store: self.root.to_string_lossy().to_string(),
            packages,
            projects: self.projects().len(),
            files: files.len(),
            bytes,
            bytes_without_file_dedup: logical,
        })
    }

    /// Delete packages no registered project uses any more, then the files nothing references.
    pub fn gc(&self, dry_run: bool) -> Result<GcReport> {
        // An install adds files before it writes the index that names them, and registers its
        // project last: collecting in the middle of one would delete what it is about to use.
        if !dry_run && self.lock_exclusively()? {
            // Nothing else is using the store now, so whatever is left in tmp/ was abandoned by
            // a run that crashed or was stopped.
            for entry in fs::read_dir(&self.tmp)?.flatten() {
                let _ = remove_path(&entry.path());
            }
        }
        let store = json!(self.root.to_string_lossy().to_string());
        let mut live: HashSet<(String, String)> = HashSet::new();
        let mut alive = Map::new();
        for (project, stamp) in self.projects() {
            let Ok(bytes) = fs::read(Path::new(&project).join(".usdk").join("state.json")) else {
                continue;
            };
            let Ok(state) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if state["store"] != store {
                continue;
            }
            for kind in KINDS {
                if let Some(keys) = state["packages"][kind].as_array() {
                    live.extend(
                        keys.iter()
                            .filter_map(|k| k.as_str().map(|k| (kind.to_string(), k.to_string()))),
                    );
                }
            }
            alive.insert(project, stamp);
        }
        let mut packages_removed = 0;
        let mut live_files = HashSet::new();
        for (kind, key, path) in self.each_index()? {
            if live.contains(&(kind.to_string(), key.clone())) {
                let index: Index = serde_json::from_slice(&fs::read(&path)?)?;
                live_files.extend(
                    index
                        .files
                        .into_iter()
                        .map(|(_, digest, _, exec)| (digest, exec == 1)),
                );
            } else {
                packages_removed += 1;
                if !dry_run {
                    fs::remove_file(&path)?;
                    remove_path(&self.tree_path(kind, &key))?;
                }
            }
        }
        let (mut files_removed, mut bytes_removed) = (0, 0);
        for (digest, exec, path) in self.each_file()? {
            if !live_files.contains(&(digest, exec)) {
                files_removed += 1;
                bytes_removed += fs::symlink_metadata(&path)?.len();
                if !dry_run {
                    fs::remove_file(&path)?;
                }
            }
        }
        if !dry_run {
            self.write_atomic(
                &self.root.join("projects.json"),
                &serde_json::to_vec(&alive)?,
            )?;
        }
        Ok(GcReport {
            store: self.root.to_string_lossy().to_string(),
            dry_run,
            projects_kept: alive.len(),
            packages_removed,
            files_removed,
            bytes_removed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str) -> Store {
        let root = std::env::temp_dir().join(format!("usdk-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        Store::open(Some(root)).unwrap()
    }

    #[test]
    fn identical_bytes_are_stored_once_and_read_only() {
        let store = temp_store("dedup");
        let a = store.add_bytes(b"same bytes", false).unwrap();
        let b = store.add_bytes(b"same bytes", false).unwrap();
        assert_eq!(a, b);
        assert_eq!(store.new_files.load(Ordering::Relaxed), 1);
        assert_eq!(store.reused_files.load(Ordering::Relaxed), 1);
        let mode = fs::metadata(store.file_path(&a, false))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o222, 0, "store files must be read-only");
        let _ = fs::remove_dir_all(&store.root);
    }

    #[test]
    fn gc_keeps_used_packages_and_removes_the_rest() {
        let store = temp_store("gc");
        let project = store.root.join("project");
        fs::create_dir_all(&project).unwrap();
        let keep = store.add_bytes(b"used", false).unwrap();
        let drop_ = store.add_bytes(b"unused", false).unwrap();
        let index = |d: &str| Index {
            name: "x".into(),
            version: "1".into(),
            source: "s".into(),
            filename: None,
            bins: BTreeMap::new(),
            files: vec![("a.js".into(), d.to_string(), 4, 0)],
        };
        store.write_index("npm", "k1", &index(&keep)).unwrap();
        store.write_index("pypi", "k2", &index(&drop_)).unwrap();
        store
            .register_project(&project, "npm", &["k1".to_string()])
            .unwrap();
        let report = store.gc(false).unwrap();
        assert_eq!((report.packages_removed, report.files_removed), (1, 1));
        assert!(store.file_path(&keep, false).exists());
        assert!(!store.file_path(&drop_, false).exists());
        let _ = fs::remove_dir_all(&store.root);
    }

    #[test]
    fn gc_refuses_while_another_command_uses_the_store() {
        let store = temp_store("gc-lock");
        let leftover = store.tmp_path();
        fs::write(&leftover, b"abandoned by a run that was stopped").unwrap();
        let other = Store::open(Some(store.root.clone())).unwrap(); // an install in another terminal
        assert!(store.gc(false).is_err());
        assert!(store.gc(true).is_ok(), "a dry run only reads");
        assert!(leftover.exists());
        drop(other);
        assert!(store.gc(false).is_ok());
        assert!(
            !leftover.exists(),
            "gc clears what stopped runs left in tmp/"
        );
        let _ = fs::remove_dir_all(&store.root);
    }

    #[test]
    fn names_from_lock_files_cannot_leave_the_store() {
        let store = temp_store("paths");
        let outside = store.root.join("outside.json");
        assert!(store
            .write_meta("pypi/../../outside.json", &json!([]))
            .is_err());
        assert!(store
            .write_meta("/tmp/usdk-outside.json", &json!([]))
            .is_err());
        assert!(!outside.exists());
        fs::write(&outside, b"{\"secret\": true}").unwrap();
        assert!(store.read_meta("../outside.json").is_none());
        assert!(store
            .write_meta("pypi/numpy/2.5.5.json", &json!([]))
            .is_ok());
        assert!(store.read_meta("pypi/numpy/2.5.5.json").is_some());
        assert!(!store.has_index("pypi", "../../outside"));
        assert!(store.read_index("pypi", "../../outside").unwrap().is_none());
        let _ = fs::remove_dir_all(&store.root);
    }
}
