//! Phase 6, first step: `usdk dedupe` for the folders that tools outside npm and PyPI fill with
//! copies (CocoaPods' Pods, Gradle caches, Xcode's DerivedData, build outputs). Identical files
//! become APFS clones of one copy, so they share disk blocks; the tools that read them see the
//! same bytes, permissions and modification times as before. `--dry-run` only measures.
//!
//! Safe to run twice: copies that already share all their blocks are left alone, and the report
//! counts only bytes that are not shared yet. A file that changes after the scan is skipped, and
//! a replaced copy keeps its own extended attributes and access list. Files that belong to
//! another user or carry flags (locked, compressed, cloud placeholders) are never touched.
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use anyhow::Result;
use rayon::prelude::*;
use serde::Serialize;
use sha2::Digest;

use crate::link;

#[derive(Serialize, Default)]
pub struct DedupeReport {
    pub folders: Vec<String>,
    pub dry_run: bool,
    pub files: usize,
    pub bytes: u64,
    pub duplicate_groups: usize,
    /// Extra copies: files whose bytes another file in the folders already has.
    pub duplicate_files: usize,
    pub duplicate_bytes: u64,
    /// Extra copies that already share all their blocks (clones from an earlier run).
    pub already_shared_files: usize,
    /// Bytes in extra copies that are not shared yet: what dedupe frees (a lower bound).
    pub reclaimable_bytes: u64,
    pub cloned: usize,
    /// Left alone because they changed after the scan or couldn't be cloned.
    pub skipped: usize,
    pub seconds: f64,
}

impl DedupeReport {
    pub fn print(&self) {
        let gb = |b: u64| b as f64 / 1e9;
        println!(
            "dedupe {}: {} files, {:.2} GB; {} files ({:.2} GB) are extra copies of {} others",
            self.folders.join(", "),
            self.files,
            gb(self.bytes),
            self.duplicate_files,
            gb(self.duplicate_bytes),
            self.duplicate_groups
        );
        println!(
            "  not shared yet: {:.2} GB in {} files ({} copies already share their blocks)",
            gb(self.reclaimable_bytes),
            self.duplicate_files - self.already_shared_files,
            self.already_shared_files
        );
        if self.dry_run {
            println!(
                "  dry run: nothing changed; run without --dry-run to turn the copies into clones"
            );
        } else {
            println!(
                "  turned {} copies into clones ({} skipped) [{:.1}s]",
                self.cloned, self.skipped, self.seconds
            );
        }
    }
}

#[derive(Clone)]
struct Seen {
    path: PathBuf,
    size: u64,
    mtime: Option<SystemTime>,
    /// Device and inode: a file reached twice (overlapping folders) is still one file.
    id: (u64, u64),
    /// Change time. Unlike the modification time no program can set it, so it moves whenever
    /// the file's bytes or attributes do.
    ctime: (i64, i64),
}

impl Seen {
    fn of(path: PathBuf, meta: &fs::Metadata) -> Seen {
        Seen {
            path,
            size: meta.len(),
            mtime: meta.modified().ok(),
            id: (meta.dev(), meta.ino()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// BSD file flags: locked (immutable), transparently compressed, cloud placeholder and so on.
#[cfg(target_os = "macos")]
fn flags(meta: &fs::Metadata) -> u32 {
    use std::os::macos::fs::MetadataExt as _;
    meta.st_flags()
}

#[cfg(not(target_os = "macos"))]
fn flags(_meta: &fs::Metadata) -> u32 {
    0
}

fn walk(dir: &Path, min_size: u64, me: u32, out: &mut Vec<Seen>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            walk(&path, min_size, me, out);
        } else if meta.is_file()
            && meta.len() >= min_size
            && meta.nlink() == 1
            && meta.uid() == me
            && flags(&meta) == 0
        {
            // Hard-linked files are already shared; symlinks and special files are never touched,
            // nor are another user's files or files with flags set.
            out.push(Seen::of(path, &meta));
        }
    }
}

fn sha256_file(path: &Path) -> Option<[u8; 32]> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().into())
}

/// Bytes of a file that no APFS clone shares (getattrlist ATTR_CMNEXT_PRIVATESIZE).
#[cfg(target_os = "macos")]
pub fn private_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;
    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32, // read as ATTR_CMNEXT_* with FSOPT_ATTR_CMN_EXTENDED
    }
    extern "C" {
        fn getattrlist(
            path: *const c_char,
            list: *mut AttrList,
            buf: *mut c_void,
            size: usize,
            options: u32,
        ) -> c_int;
    }
    const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x8;
    const FSOPT_NOFOLLOW: u32 = 0x1;
    const FSOPT_ATTR_CMN_EXTENDED: u32 = 0x20;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut list = AttrList {
        bitmapcount: 5,
        reserved: 0,
        commonattr: 0,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: ATTR_CMNEXT_PRIVATESIZE,
    };
    let mut buf = [0u8; 64];
    let rc = unsafe {
        getattrlist(
            c_path.as_ptr(),
            &mut list,
            buf.as_mut_ptr().cast(),
            buf.len(),
            FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
        )
    };
    if rc != 0 {
        return None;
    }
    let value = i64::from_le_bytes(buf[4..12].try_into().ok()?); // u32 length, then off_t
    u64::try_from(value).ok()
}

#[cfg(not(target_os = "macos"))]
pub fn private_bytes(_path: &Path) -> Option<u64> {
    None
}

/// Still the very file that was scanned: same inode, size, modification time and change time.
fn unchanged(seen: &Seen) -> bool {
    fs::symlink_metadata(&seen.path).is_ok_and(|m| {
        m.is_file()
            && m.len() == seen.size
            && m.modified().ok() == seen.mtime
            && (m.dev(), m.ino()) == seen.id
            && (m.ctime(), m.ctime_nsec()) == seen.ctime
    })
}

/// Give `to` the extended attributes and access list of `from`, and none of its own.
#[cfg(target_os = "macos")]
fn copy_attributes(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn copyfile(
            from: *const c_char,
            to: *const c_char,
            state: *mut c_void,
            flags: u32,
        ) -> c_int;
    }
    const COPYFILE_ACL: u32 = 1 << 0;
    const COPYFILE_XATTR: u32 = 1 << 2;
    const COPYFILE_NOFOLLOW: u32 = (1 << 18) | (1 << 19);
    let c_path = |p: &Path| {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
    };
    let (from, to) = (c_path(from)?, c_path(to)?);
    let flags = COPYFILE_ACL | COPYFILE_XATTR | COPYFILE_NOFOLLOW;
    if unsafe { copyfile(from.as_ptr(), to.as_ptr(), std::ptr::null_mut(), flags) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn copy_attributes(_from: &Path, _to: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Replace `copy` with a clone of `original`, keeping everything else about the copy: its
/// permissions, modification time, extended attributes and access list. Both files must be
/// exactly as they were when scanned, so a file edited meanwhile is never overwritten.
fn replace_with_clone(original: &Seen, copy: &Seen, n: usize) -> std::io::Result<()> {
    let changed = || std::io::Error::other("changed after the scan");
    if !unchanged(original) || !unchanged(copy) {
        return Err(changed());
    }
    let meta = fs::symlink_metadata(&copy.path)?;
    let mode = meta.permissions().mode();
    let mtime: SystemTime = meta.modified()?;
    let tmp = copy
        .path
        .with_file_name(format!(".usdk-dedupe-{}-{n}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    link::clone_path(&original.path, &tmp)?;
    let result = (|| {
        // A clone starts with the original's extended attributes. The copy keeps its own:
        // Finder tags, quarantine and provenance marks, resource forks.
        copy_attributes(&copy.path, &tmp)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::File::options()
            .write(true)
            .open(&tmp)?
            .set_modified(mtime)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        // Checked again at the last moment: the original is still what was hashed, so the clone
        // holds those bytes, and the copy is still the file that matched them.
        if !unchanged(original) || !unchanged(copy) {
            return Err(changed());
        }
        fs::rename(&tmp, &copy.path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn dedupe(folders: &[PathBuf], dry_run: bool, min_size: u64) -> Result<DedupeReport> {
    extern "C" {
        fn geteuid() -> u32;
    }
    let started = Instant::now();
    let me = unsafe { geteuid() };
    let mut files = Vec::new();
    for folder in folders {
        walk(folder, min_size, me, &mut files);
    }
    // One file reached through two of the folders (one inside the other, or a link to the same
    // place) is not a duplicate of itself.
    let mut once = std::collections::HashSet::new();
    files.retain(|f| once.insert(f.id));
    let mut report = DedupeReport {
        folders: folders
            .iter()
            .map(|f| f.to_string_lossy().to_string())
            .collect(),
        dry_run,
        files: files.len(),
        bytes: files.iter().map(|f| f.size).sum(),
        ..Default::default()
    };
    // Only files that share a size can be identical; hash just those.
    let mut by_size: HashMap<u64, Vec<Seen>> = HashMap::new();
    for seen in files {
        by_size.entry(seen.size).or_default().push(seen);
    }
    let candidates: Vec<Seen> = by_size
        .into_values()
        .filter(|v| v.len() > 1)
        .flatten()
        .collect();
    let hashed: Vec<([u8; 32], Seen)> = candidates
        .into_par_iter()
        .filter_map(|s| sha256_file(&s.path).map(|h| (h, s)))
        .collect();
    let mut groups: HashMap<(u64, [u8; 32]), Vec<Seen>> = HashMap::new();
    for (hash, seen) in hashed {
        groups.entry((seen.size, hash)).or_default().push(seen);
    }
    let mut work: Vec<(Seen, Seen)> = Vec::new();
    for ((size, _), mut members) in groups {
        if members.len() < 2 {
            continue;
        }
        members.sort_by(|a, b| a.path.cmp(&b.path));
        report.duplicate_groups += 1;
        report.duplicate_files += members.len() - 1;
        report.duplicate_bytes += size * (members.len() as u64 - 1);
        // Keep the most-shared copy (fewest private bytes), so new copies join blocks that are
        // already shared, e.g. a cache folder joining two Pods folders deduped earlier.
        let private: Vec<u64> = members
            .iter()
            .map(|m| private_bytes(&m.path).unwrap_or(size).min(size))
            .collect();
        let keep = (0..members.len()).min_by_key(|&i| private[i]).unwrap_or(0);
        let original = members[keep].clone();
        for (i, copy) in members.into_iter().enumerate() {
            if i == keep {
                continue;
            }
            if private[i] == 0 {
                report.already_shared_files += 1; // a clone already: nothing to free
            } else {
                report.reclaimable_bytes += private[i];
                work.push((original.clone(), copy));
            }
        }
    }
    if !dry_run {
        let results: Vec<bool> = work
            .par_iter()
            .enumerate()
            .map(|(n, (original, copy))| replace_with_clone(original, copy, n).is_ok())
            .collect();
        report.cloned = results.iter().filter(|ok| **ok).count();
        report.skipped = results.len() - report.cloned;
    }
    report.seconds = started.elapsed().as_secs_f64();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_become_clones_with_the_same_bytes_mode_and_mtime() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/dedupe-test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("a")).unwrap();
        fs::create_dir_all(root.join("b")).unwrap();
        let data = vec![7u8; 100_000];
        fs::write(root.join("a/lib.bin"), &data).unwrap();
        fs::write(root.join("b/lib.bin"), &data).unwrap();
        fs::write(root.join("b/other.bin"), vec![8u8; 100_000]).unwrap();
        fs::set_permissions(root.join("b/lib.bin"), fs::Permissions::from_mode(0o755)).unwrap();
        let old = fs::metadata(root.join("b/lib.bin"))
            .unwrap()
            .modified()
            .unwrap();
        let dry = dedupe(&[root.clone()], true, 1).unwrap();
        assert_eq!((dry.duplicate_files, dry.cloned), (1, 0));
        assert!(dry.reclaimable_bytes >= 98_304, "{}", dry.reclaimable_bytes);
        let real = dedupe(&[root.clone()], false, 1).unwrap();
        assert_eq!(real.cloned, 1);
        let meta = fs::metadata(root.join("b/lib.bin")).unwrap();
        assert_eq!(fs::read(root.join("b/lib.bin")).unwrap(), data);
        assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        assert_eq!(meta.modified().unwrap(), old);
        // A second run finds nothing left to free and changes nothing.
        let again = dedupe(&[root.clone()], false, 1).unwrap();
        assert_eq!(
            (
                again.duplicate_files,
                again.already_shared_files,
                again.reclaimable_bytes,
                again.cloned
            ),
            (1, 1, 0, 0)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_new_copy_joins_files_that_already_share_blocks() {
        // b and c were deduped earlier (clones of each other); a is a fresh copy that sorts first.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/dedupe-join-test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let data = vec![9u8; 200_000];
        fs::write(root.join("b.bin"), &data).unwrap();
        link::clone_path(&root.join("b.bin"), &root.join("c.bin")).unwrap();
        fs::write(root.join("a.bin"), &data).unwrap();
        let dry = dedupe(&[root.clone()], true, 1).unwrap();
        assert_eq!((dry.duplicate_files, dry.already_shared_files), (2, 1));
        assert!(
            dry.reclaimable_bytes >= 196_608,
            "{}",
            dry.reclaimable_bytes
        );
        let real = dedupe(&[root.clone()], false, 1).unwrap();
        assert_eq!(real.cloned, 1);
        assert_eq!(private_bytes(&root.join("a.bin")), Some(0));
        assert_eq!(fs::read(root.join("a.bin")).unwrap(), data);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_changed_after_the_scan_is_never_overwritten() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/dedupe-change-test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let data = vec![1u8; 50_000];
        fs::write(root.join("a.bin"), &data).unwrap();
        fs::write(root.join("b.bin"), &data).unwrap();
        let seen = |name: &str| {
            let path = root.join(name);
            let meta = fs::symlink_metadata(&path).unwrap();
            Seen::of(path, &meta)
        };
        let (original, copy) = (seen("a.bin"), seen("b.bin"));
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(root.join("b.bin"), vec![2u8; 50_000]).unwrap(); // edited after the scan
        assert!(replace_with_clone(&original, &copy, 0).is_err());
        assert_eq!(fs::read(root.join("b.bin")).unwrap(), vec![2u8; 50_000]);

        // Same size and the old modification time put back, as an unpacker or `cp -p` would:
        // only the change time gives the edit away.
        let copy = seen("b.bin");
        fs::write(root.join("b.bin"), vec![3u8; 50_000]).unwrap();
        fs::File::options()
            .write(true)
            .open(root.join("b.bin"))
            .unwrap()
            .set_modified(copy.mtime.unwrap())
            .unwrap();
        assert!(replace_with_clone(&original, &copy, 1).is_err());
        assert_eq!(fs::read(root.join("b.bin")).unwrap(), vec![3u8; 50_000]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_replaced_copy_keeps_its_own_extended_attributes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/dedupe-xattr-test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let data = vec![5u8; 60_000];
        fs::write(root.join("a.bin"), &data).unwrap();
        fs::write(root.join("b.bin"), &data).unwrap();
        let xattr = |args: &[&str]| {
            let out = std::process::Command::new("/usr/bin/xattr")
                .args(args)
                .current_dir(&root)
                .output()
                .unwrap();
            assert!(out.status.success(), "xattr {args:?}");
            String::from_utf8_lossy(&out.stdout).to_string()
        };
        xattr(&["-w", "user.on-a", "1", "a.bin"]);
        xattr(&["-w", "user.on-b", "2", "b.bin"]);
        let real = dedupe(&[root.clone()], false, 1).unwrap();
        assert_eq!((real.cloned, real.skipped), (1, 0));
        // Whichever file was kept as the original, each still has its own attribute and only that.
        assert!(
            xattr(&["a.bin"]).contains("user.on-a") && !xattr(&["a.bin"]).contains("user.on-b")
        );
        assert!(
            xattr(&["b.bin"]).contains("user.on-b") && !xattr(&["b.bin"]).contains("user.on-a")
        );
        assert_eq!(fs::read(root.join("b.bin")).unwrap(), data);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_listed_twice_is_not_its_own_duplicate() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/dedupe-twice-test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("inner")).unwrap();
        fs::write(root.join("inner/only.bin"), vec![4u8; 40_000]).unwrap();
        let report = dedupe(&[root.clone(), root.join("inner"), root.clone()], false, 1).unwrap();
        assert_eq!(
            (report.files, report.duplicate_files, report.cloned),
            (1, 0, 0)
        );
        let _ = fs::remove_dir_all(&root);
    }
}
