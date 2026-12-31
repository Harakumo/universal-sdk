"""Small helpers shared by the npm and PyPI installers."""
import hashlib
import os
import shutil
import sys


class UsdkError(Exception):
    """A problem we can explain to the user: bad lockfile, hash mismatch, missing wheel..."""


QUIET = False  # set by --json so progress messages don't mix with the JSON output


def log(message):
    if not QUIET:
        print(message, file=sys.stderr, flush=True)


def safe_relpath(name, strip=0):
    """Turn a path from inside a downloaded archive into a safe relative path, or None.

    Archives come from the internet, so a malicious one could contain a name like
    "../../.zshrc" to write outside the folder we unpack into (a "zip slip" attack).
    We drop leading slashes, refuse any ".." part, and optionally strip leading
    folders (npm tarballs put everything under "package/").
    """
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    parts = parts[strip:]
    return "/".join(parts) if parts else None


def modules_home(project_dir, modules_dir):
    """The folder that really holds node_modules and .venv.

    Normally that's the project itself. With --modules-dir (meant for projects on a synced cloud
    drive) it's a per-project folder on the local disk, next to the store so clones still work, and
    the project only gets symlinks: dependencies never sync to the cloud and never get evicted.
    """
    if not modules_dir:
        return project_dir
    real = os.path.realpath(project_dir)
    tag = hashlib.sha256(real.encode()).hexdigest()[:12]
    home = os.path.join(os.path.abspath(os.path.expanduser(modules_dir)), f"{os.path.basename(real)}-{tag}")
    os.makedirs(home, exist_ok=True)
    return home


def remove_path(path):
    """Delete a file, symlink or folder if it exists. Symlinks are removed, never followed."""
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def link_into_project(project_dir, home, name):
    """Make project/<name> a symlink to home/<name> when the two folders differ."""
    if os.path.realpath(home) != os.path.realpath(project_dir):
        link = os.path.join(project_dir, name)
        remove_path(link)
        os.symlink(os.path.join(home, name), link)
