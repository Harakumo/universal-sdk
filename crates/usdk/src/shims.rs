//! Drop-in shims: `npm install` and `pip install -r requirements.txt` keep working but go
//! through usdk; every other npm or pip command runs the real tool. Nothing changes until the
//! shims folder is put first on PATH, which `usdk shims install` explains but never does itself.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const MARKER: &str = "usdk shim";

const NPM: &str = r##"#!/bin/sh
# usdk shim for npm (remove with: usdk shims uninstall). Installs go through usdk;
# every other npm command runs the real npm.
USDK="__USDK__"
SHIMS="$(cd "$(dirname "$0")" && pwd)"
REAL="$(PATH="$(printf '%s' "$PATH" | tr ':' '\n' | grep -vxF "$SHIMS" | paste -sd: -)" command -v npm)"
[ -n "$REAL" ] || { echo "usdk shim: no real npm found on PATH" >&2; exit 127; }
[ -n "$USDK_SHIM_BYPASS" ] && exec "$REAL" "$@"
case "$1" in
  install|i|ci|add)
    shift
    [ $# -eq 0 ] && exec "$USDK" install --only js .
    DEV=""; PKGS=""
    for arg in "$@"; do
      case "$arg" in
        -D|--save-dev) DEV="-D" ;;
        -*) exec "$REAL" install "$@" ;;
        *) PKGS="$PKGS $arg" ;;
      esac
    done
    exec "$USDK" add $DEV $PKGS ;;
  uninstall|remove|rm|un)
    shift
    exec "$USDK" remove "$@" ;;
esac
exec "$REAL" "$@"
"##;

const PIP: &str = r##"#!/bin/sh
# usdk shim for pip (remove with: usdk shims uninstall). `pip install -r requirements.txt`
# goes through usdk; every other pip command runs the real pip.
USDK="__USDK__"
NAME="$(basename "$0")"
SHIMS="$(cd "$(dirname "$0")" && pwd)"
REAL="$(PATH="$(printf '%s' "$PATH" | tr ':' '\n' | grep -vxF "$SHIMS" | paste -sd: -)" command -v "$NAME")"
if [ -z "$USDK_SHIM_BYPASS" ] && [ "$1" = "install" ] && [ "$2" = "-r" ] && [ "$3" = "requirements.txt" ] && [ $# -eq 3 ]; then
  exec "$USDK" install --only python .
fi
[ -n "$REAL" ] || { echo "usdk shim: no real $NAME found on PATH" >&2; exit 127; }
exec "$REAL" "$@"
"##;

pub fn default_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".usdk")
        .join("shims")
}

/// Write the npm, pip and pip3 shims; returns their names.
pub fn install(dir: &Path) -> Result<Vec<String>> {
    let usdk = std::env::current_exe().context("finding the usdk binary")?;
    let usdk = usdk.to_string_lossy();
    fs::create_dir_all(dir)?;
    let mut written = Vec::new();
    for (name, template) in [("npm", NPM), ("pip", PIP), ("pip3", PIP)] {
        let path = dir.join(name);
        fs::write(&path, template.replace("__USDK__", &usdk))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        written.push(name.to_string());
    }
    Ok(written)
}

/// Remove the shims usdk wrote (files without the usdk marker are left alone).
pub fn uninstall(dir: &Path) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for name in ["npm", "pip", "pip3"] {
        let path = dir.join(name);
        if fs::read_to_string(&path)
            .map(|t| t.contains(MARKER))
            .unwrap_or(false)
        {
            fs::remove_file(&path)?;
            removed.push(name.to_string());
        }
    }
    Ok(removed)
}
