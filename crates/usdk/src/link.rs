//! Putting store files into projects without copying their bytes.
//!
//! clone     APFS copy-on-write clone (macOS): separate files that share disk blocks. Works on
//!           whole folders too, which is how a package is installed in one system call.
//! hardlink  a second name for the same file; the store keeps files read-only so a project
//!           can't change them for everyone.
//! copy      the fallback, e.g. when the store and the project are on different disks.
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    Clone,
    Hardlink,
    Copy,
}

#[cfg(target_os = "macos")]
extern "C" {
    fn clonefile(
        src: *const std::os::raw::c_char,
        dst: *const std::os::raw::c_char,
        flags: u32,
    ) -> std::os::raw::c_int;
}

/// Clone a file or a whole folder (APFS). `dst` must not exist yet.
pub fn clone_path(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let bad = |_| io::Error::from(io::ErrorKind::InvalidInput);
        let s = CString::new(src.as_os_str().as_bytes()).map_err(bad)?;
        let d = CString::new(dst.as_os_str().as_bytes()).map_err(bad)?;
        if unsafe { clonefile(s.as_ptr(), d.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        Err(io::Error::last_os_error())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (src, dst);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

fn mode(executable: bool) -> fs::Permissions {
    fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 })
}

fn place_once(method: Method, src: &Path, dst: &Path, executable: bool) -> io::Result<()> {
    match method {
        Method::Clone => {
            clone_path(src, dst)?;
            fs::set_permissions(dst, mode(executable)) // a clone is a private file: make it writable
        }
        Method::Hardlink => fs::hard_link(src, dst),
        Method::Copy => {
            fs::copy(src, dst)?;
            fs::set_permissions(dst, mode(executable))
        }
    }
}

/// Put one store file at `dst`, replacing whatever is there.
pub fn place(method: Method, src: &Path, dst: &Path, executable: bool) -> io::Result<()> {
    match place_once(method, src, dst, executable) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(dst)?; // two packages ship the same path: the last one wins
            place_once(method, src, dst, executable)
        }
        Err(e) if e.raw_os_error() == Some(31) => place_once(Method::Copy, src, dst, executable), // EMLINK
        other => other,
    }
}

/// Try each method once with a real file and keep the first one that works.
pub fn choose(requested: &str, probe: &Path, target_dir: &Path) -> Method {
    let order: &[Method] = match requested {
        "hardlink" => &[Method::Hardlink, Method::Copy],
        "copy" => &[Method::Copy],
        _ => &[Method::Clone, Method::Hardlink, Method::Copy],
    };
    let dst = target_dir.join(".usdk-link-probe");
    for &method in order {
        let _ = fs::remove_file(&dst);
        if place_once(method, probe, &dst, false).is_ok() {
            let _ = fs::remove_file(&dst);
            return method;
        }
    }
    Method::Copy
}
