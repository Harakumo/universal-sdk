"""JavaScript: build node_modules from package-lock.json using the shared store.

package-lock.json (npm 7+) already lists every package, the exact folder it goes in
("node_modules/react", "node_modules/a/node_modules/b", ...), its tarball URL and an
integrity hash. So installing means:
  1. make sure each tarball's files are in the store (download + verify only if missing)
  2. put those files at node_modules/<path> as clones or hard links of the store files,
     exactly where npm itself would put them, so tools that expect npm's layout work
  3. create node_modules/.bin/<command> links for packages that ship CLIs (vite, ...)
"""
import base64
import hashlib
import io
import json
import os
import platform
import sys
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor

from . import net
from .util import UsdkError, link_into_project, log, remove_path, safe_relpath

NODE_OS = {"darwin": "darwin", "linux": "linux", "win32": "win32"}.get(sys.platform, sys.platform)
_MACHINE = platform.machine().lower()
NODE_CPU = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64"}.get(_MACHINE, _MACHINE)
_HASHES = ("sha1", "sha256", "sha384", "sha512")  # weakest to strongest


def parse_integrity(sri):
    """'sha512-<base64> sha1-<base64>' -> ('sha512', digest bytes): the strongest hash."""
    best = None
    for item in sri.split():
        algo, _, b64 = item.partition("-")
        if algo in _HASHES and (best is None or _HASHES.index(algo) > _HASHES.index(best[0])):
            best = (algo, base64.b64decode(b64))
    if best is None:
        raise UsdkError(f"unsupported integrity value {sri!r}")
    return best


def platform_ok(values, current):
    """npm's os/cpu fields: ["darwin"] is an allow-list, ["!win32"] a deny-list."""
    if not values:
        return True
    values = [values] if isinstance(values, str) else values
    if "!" + current in values:
        return False
    allowed = [v for v in values if not v.startswith("!")]
    return not allowed or current in allowed


class Package:
    def __init__(self, path, name, version, url, integrity, has_script):
        self.path, self.name, self.version, self.url = path, name, version, url
        self.algo, self.digest = parse_integrity(integrity)
        self.key = f"{self.algo}-{self.digest.hex()}"  # content address of the whole tarball
        self.has_script = has_script


def read_lock(project_dir):
    try:
        with open(os.path.join(project_dir, "package-lock.json")) as f:
            lock = json.load(f)
    except FileNotFoundError:
        raise UsdkError(f"no package-lock.json in {project_dir} (make one with `npm install --package-lock-only`)")
    if lock.get("lockfileVersion", 1) < 2 or "packages" not in lock:
        raise UsdkError("package-lock.json must be lockfileVersion 2 or 3 (written by npm 7 or newer)")
    packages, skipped = [], 0
    for path, meta in lock["packages"].items():
        if not path or meta.get("inBundle"):  # the project itself / shipped inside its parent
            continue
        if meta.get("link"):
            raise UsdkError(f"{path}: npm workspaces (linked packages) are not supported by the prototype yet")
        # Lock files travel with the project: a folder outside node_modules is refused, never followed.
        if safe_relpath(path) != path or not path.startswith("node_modules/"):
            raise UsdkError(f"the lock places a package at {path!r}, which is not a folder inside node_modules; "
                            "refusing to install from it")
        if not (platform_ok(meta.get("os"), NODE_OS) and platform_ok(meta.get("cpu"), NODE_CPU)):
            skipped += 1  # e.g. the Windows or Linux build of a native tool
            continue
        url, integrity = meta.get("resolved"), meta.get("integrity")
        if not (url and integrity and url.startswith(("https://", "http://"))):
            raise UsdkError(f"{path}: the lockfile entry needs a tarball URL and an integrity hash")
        name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
        packages.append(Package(path, name, meta.get("version", "?"), url, integrity, bool(meta.get("hasInstallScript"))))
    return packages, skipped


def _bins(package_name, manifest):
    """Read the "bin" field of package.json: the commands this package provides."""
    try:
        bins = json.loads(manifest).get("bin") if manifest else None
    except ValueError:
        return {}
    if isinstance(bins, str):
        bins = {package_name.split("/")[-1]: bins}
    if not isinstance(bins, dict):
        return {}
    clean = {}
    for command, target in bins.items():
        rel = safe_relpath(str(target))
        if rel and command and "/" not in command and "\\" not in command and command not in (".", ".."):
            clean[command] = rel
    return clean


def _ingest(store, pkg):
    """Download one tarball, check its integrity hash, and add its files to the store."""
    blob = net.get(pkg.url)
    if hashlib.new(pkg.algo, blob).digest() != pkg.digest:
        raise UsdkError(f"integrity check failed for {pkg.name}@{pkg.version}; refusing to install it")
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for member in tar:
            if not member.isfile():  # like npm: ignore symlinks, hard links and devices
                continue
            rel = safe_relpath(member.name, strip=1)  # drop the top folder ("package/")
            if rel:
                contents[rel] = (tar.extractfile(member).read(), bool(member.mode & 0o111))
    bins = _bins(pkg.name, contents.get("package.json", (None,))[0])
    files = []
    for rel, (data, executable) in contents.items():
        executable = executable or rel in bins.values()  # npm makes command targets executable
        files.append([rel, store.add_bytes(data, executable), len(data), int(executable)])
    store.put_index("npm", pkg.key, {"name": pkg.name, "version": pkg.version, "source": pkg.url,
                                     "bins": bins, "files": files})


def _link_package(store, linker, index, dest):
    made = set()
    for rel, digest, _size, executable in index["files"]:
        target = os.path.join(dest, rel)
        parent = os.path.dirname(target)
        if parent not in made:
            os.makedirs(parent, exist_ok=True)
            made.add(parent)
        linker.place(store.file_path(digest, bool(executable)), target, bool(executable))
    return len(index["files"])


def _link_bins(project_dir, packages, indexes):
    """node_modules/.bin/vite -> ../vite/bin/vite.js, so `npm run` and npx find commands."""
    created = []
    for pkg in sorted(packages, key=lambda p: p.path.count("node_modules/")):  # direct deps win
        cut = pkg.path.rfind("node_modules/") + len("node_modules/")
        bin_dir = os.path.join(project_dir, pkg.path[:cut], ".bin")
        for command, rel in (indexes[pkg.key].get("bins") or {}).items():
            link = os.path.join(bin_dir, command)
            if os.path.lexists(link):
                continue
            os.makedirs(bin_dir, exist_ok=True)
            os.symlink(os.path.join("..", pkg.path[cut:], rel), link)
            created.append(command)
    return created


def install(project_dir, store, linker, jobs, home=None):
    """Build node_modules in `home` (default: the project) and link it into the project if separate."""
    home = home or project_dir
    started = time.perf_counter()
    packages, skipped = read_lock(project_dir)
    unique = {}
    for pkg in packages:
        unique.setdefault(pkg.key, pkg)  # the same tarball can sit at several paths
    missing = [pkg for key, pkg in unique.items() if store.get_index("npm", key) is None]
    node_modules = os.path.join(home, "node_modules")
    remove_path(os.path.join(project_dir, "node_modules"))  # start clean, like `npm ci`
    remove_path(node_modules)
    os.makedirs(node_modules)
    with ThreadPoolExecutor(jobs) as pool:
        if missing:
            log(f"js: downloading {len(missing)} of {len(unique)} packages into the store...")
            list(pool.map(lambda p: _ingest(store, p), missing))
        fetched = time.perf_counter()
        indexes = {key: store.get_index("npm", key) for key in unique}
        linker.choose(store, node_modules)
        files = sum(pool.map(lambda p: _link_package(store, linker, indexes[p.key], os.path.join(home, p.path)), packages))
    commands = _link_bins(home, packages, indexes)
    link_into_project(project_dir, home, "node_modules")
    done = time.perf_counter()
    return {
        "packages": len(packages),
        "downloaded": len(missing),
        "from_store": len(unique) - len(missing),
        "other_platform_skipped": skipped,
        "files_linked": files,
        "commands": sorted(commands),
        "install_scripts_not_run": sorted({p.name for p in packages if p.has_script}),
        "fetch_seconds": round(fetched - started, 3),
        "link_seconds": round(done - fetched, 3),
        "seconds": round(done - started, 3),
        "keys": sorted(unique),
    }
