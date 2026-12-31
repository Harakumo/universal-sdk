"""Python: build a .venv from a pinned requirements.txt using the shared store.

A wheel (.whl) is a zip file whose contents belong in site-packages. Installing one:
  1. pick the right wheel for this Python version, OS and CPU          (see tags.py)
  2. make sure its files are in the store (download + verify only if missing)
  3. clone/hard-link those files into .venv/lib/pythonX.Y/site-packages
  4. write small launcher scripts in .venv/bin for its commands (uvicorn, pytest, ...)
"""
import configparser
import hashlib
import io
import json
import os
import re
import subprocess
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

from . import net, tags
from .util import UsdkError, link_into_project, log, remove_path, safe_relpath

_PINNED = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==([^\s;]+)$")

# Run inside the target interpreter to learn its version, platform and install folders.
_INFO = r"""
import json, platform, sys, sysconfig
print(json.dumps({
    "version": list(sys.version_info[:2]),
    "impl": sys.implementation.name,
    "platform": sysconfig.get_platform(),
    "machine": platform.machine(),
    "mac_ver": platform.mac_ver()[0],
    "gil_disabled": bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
    "glibc": platform.libc_ver()[1] if sys.platform.startswith("linux") else "",
    "paths": sysconfig.get_paths(),
}))
"""

# The same launcher pip and uv write for a [console_scripts] entry point.
_LAUNCHER = """{shebang}
# -*- coding: utf-8 -*-
import re
import sys
from {module} import {name}
if __name__ == "__main__":
    sys.argv[0] = re.sub(r"(-script\\.pyw|\\.exe)?$", "", sys.argv[0])
    sys.exit({call}())
"""


def normalize(name):
    """PyPI treats Foo_Bar, foo-bar and foo.bar as the same project."""
    return re.sub(r"[-_.]+", "-", name).lower()


def read_requirements(path):
    """Read pinned 'name==version' lines (plus optional --hash) e.g. from `uv pip compile`."""
    try:
        with open(path) as f:
            text = f.read()
    except FileNotFoundError:
        raise UsdkError(f"no requirements.txt at {path}")
    reqs = []
    for line in text.replace("\\\n", " ").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            raise UsdkError(f"requirements option {line.split()[0]} is not supported by the prototype")
        if ";" in line:
            raise UsdkError(f"environment markers are not supported by the prototype yet: {line}")
        first, *rest = line.split()
        match = _PINNED.match(first)
        if not match:
            raise UsdkError(f"{first!r} is not pinned; the prototype needs exact name==version lines (try `uv pip compile`)")
        hashes = {t.split(":", 1)[1] for t in rest if t.startswith("--hash=sha256:")}
        name, version = normalize(match.group(1)), match.group(3)
        # Both become parts of a URL and of a cache path: only the characters PyPI allows, so no "../".
        if not (re.fullmatch(r"[a-z0-9-]+", name) and re.fullmatch(r"[A-Za-z0-9.+!_-]*[0-9][A-Za-z0-9.+!_-]*", version)):
            raise UsdkError(f"{first!r} is not a valid package name and version")
        reqs.append({"name": name, "version": version, "hashes": hashes})
    return reqs


def interpreter_info(python):
    def ask(env=None):
        out = subprocess.run([python, "-I", "-c", _INFO], check=True, capture_output=True, text=True, env=env)
        return json.loads(out.stdout)

    info = ask()
    if info["mac_ver"].startswith("10.16"):  # builds made with an old SDK report 10.16
        info = ask(dict(os.environ, SYSTEM_VERSION_COMPAT="0"))
    return info


def _release_files(store, req):
    """Which files PyPI has for name==version. Cached in the store: releases don't change."""
    cache = ("meta", "pypi", req["name"], req["version"] + ".json")
    files = store.read_json(*cache)
    if files is None:
        data = json.loads(net.get(f"https://pypi.org/pypi/{req['name']}/{req['version']}/json"))
        files = [{"filename": u["filename"], "url": u["url"], "sha256": u["digests"]["sha256"]} for u in data["urls"]]
        store.write_json(files, *cache)
    return files


def _pick(store, req, rank):
    """Choose a wheel. Returns (sha256, filename, url); url is None if it is already stored."""
    best = None
    for sha in req["hashes"]:  # 1) a locked wheel may already be in the store: no network at all
        index = store.get_index("pypi", sha)
        if index is None:
            continue
        r = tags.wheel_rank(index["filename"], rank)
        if r is not None and (best is None or r < best[0]):
            best = (r, sha, index["filename"], None)
    if best:
        return best[1:]
    for f in _release_files(store, req):  # 2) otherwise ask PyPI which wheels exist
        r = tags.wheel_rank(f["filename"], rank) if f["filename"].endswith(".whl") else None
        if r is not None and (best is None or r < best[0]):
            best = (r, f["sha256"], f["filename"], f["url"])
    if best is None:
        raise UsdkError(f"{req['name']}=={req['version']}: no wheel for this Python/platform "
                        "(building from source is not supported by the prototype)")
    _, sha, filename, url = best
    if req["hashes"] and sha not in req["hashes"]:
        raise UsdkError(f"{filename} does not match the hashes in requirements.txt; refusing to install it")
    return sha, filename, (None if store.get_index("pypi", sha) else url)


def _ingest(store, sha, filename, url):
    """Download a wheel, check its sha256, and add its files to the store."""
    blob = net.get(url)
    if hashlib.sha256(blob).hexdigest() != sha:
        raise UsdkError(f"sha256 mismatch for {filename}; refusing to install it")
    files = []
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        for item in zf.infolist():
            rel = None if item.is_dir() else safe_relpath(item.filename)
            if rel:
                data = zf.read(item)
                executable = bool((item.external_attr >> 16) & 0o111)
                files.append([rel, store.add_bytes(data, executable), len(data), int(executable)])
    store.put_index("pypi", sha, {"filename": filename, "source": url, "files": files})


def _shebang(python):
    if " " in python or len(python) > 120:  # long or spaced paths: re-exec through /bin/sh
        return f"#!/bin/sh\n'''exec' \"{python}\" \"$0\" \"$@\"\n' '''"
    return f"#!{python}"


def _write_launchers(entry_points_file, bin_dir, python):
    """Write .venv/bin/<command> for each console script the wheel declares."""
    parser = configparser.ConfigParser(delimiters=("=",), interpolation=None)
    parser.optionxform = str  # keep command names case-sensitive
    with open(entry_points_file, encoding="utf-8") as f:
        parser.read_file(f)
    written = []
    for section in ("console_scripts", "gui_scripts"):
        if not parser.has_section(section):
            continue
        for command, spec in parser.items(section):
            module, _, attr = spec.split("[", 1)[0].strip().partition(":")
            module, attr = module.strip(), attr.strip()
            if not (module and attr) or "/" in command:
                continue
            path = os.path.join(bin_dir, command)
            if os.path.lexists(path):
                os.unlink(path)
            with open(path, "w") as f:
                f.write(_LAUNCHER.format(shebang=_shebang(python), module=module, name=attr.split(".")[0], call=attr))
            os.chmod(path, 0o755)
            written.append(command)
    return written


def _copy_script(src, target, python):
    """Scripts shipped in <name>.data/scripts get their '#!python' line pointed at the venv."""
    with open(src, "rb") as f:
        content = f.read()
    if content.startswith(b"#!python"):
        content = _shebang(python).encode() + b"\n" + content.split(b"\n", 1)[-1]
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.lexists(target):
        os.unlink(target)
    with open(target, "wb") as f:
        f.write(content)
    os.chmod(target, 0o755)


def _place_wheel(store, linker, index, paths, version, python):
    """Link one wheel's files into the venv. Returns (files linked, commands written)."""
    name, ver = index["filename"].split("-")[:2]
    data_prefix = f"{name}-{ver}.data/"  # optional extra folders: scripts, headers, data
    homes = {"purelib": paths["purelib"], "platlib": paths["platlib"], "scripts": paths["scripts"],
             "data": paths["data"], "headers": os.path.join(paths["data"], "include", "site", f"python{version}", name)}
    made, count, entry_points, dist_info = set(), 0, None, None
    for rel, digest, _size, executable in index["files"]:
        src = store.file_path(digest, bool(executable))
        if rel.startswith(data_prefix):
            scheme, _, sub = rel[len(data_prefix):].partition("/")
            if scheme not in homes or not sub:
                continue
            target = os.path.join(homes[scheme], sub)
            if scheme == "scripts":
                _copy_script(src, target, python)
                continue
        else:
            target = os.path.join(paths["purelib"], rel)
            top = rel.split("/", 1)[0]
            if top.endswith(".dist-info"):
                dist_info = os.path.join(paths["purelib"], top)
                if rel == f"{top}/entry_points.txt":
                    entry_points = src
        parent = os.path.dirname(target)
        if parent not in made:
            os.makedirs(parent, exist_ok=True)
            made.add(parent)
        linker.place(src, target, bool(executable))
        count += 1
    commands = _write_launchers(entry_points, paths["scripts"], python) if entry_points else []
    if dist_info:  # record who installed it, as pip does (a new file: never write through a link)
        installer = os.path.join(dist_info, "INSTALLER")
        if os.path.lexists(installer):
            os.unlink(installer)
        with open(installer, "w") as f:
            f.write("usdk\n")
    return count, commands


def install(project_dir, store, linker, jobs, python, home=None):
    """Build .venv in `home` (default: the project) and link it into the project if separate."""
    home = home or project_dir
    started = time.perf_counter()
    reqs = read_requirements(os.path.join(project_dir, "requirements.txt"))
    venv = os.path.join(home, ".venv")
    remove_path(os.path.join(project_dir, ".venv"))  # start clean
    remove_path(venv)
    # A venv is just a folder with a link to the interpreter, a pyvenv.cfg file and
    # an empty site-packages. We skip installing pip into it: we don't need it.
    subprocess.run([python, "-I", "-m", "venv", "--without-pip", venv], check=True)
    venv_python = os.path.join(venv, "bin", "python")
    info = interpreter_info(venv_python)
    rank = tags.ranking(info)
    version = "{}.{}".format(*info["version"])
    with ThreadPoolExecutor(jobs) as pool:
        picks = list(pool.map(lambda r: _pick(store, r, rank), reqs))
        missing = {sha: (filename, url) for sha, filename, url in picks if url}
        if missing:
            log(f"python: downloading {len(missing)} of {len(picks)} wheels into the store...")
            list(pool.map(lambda item: _ingest(store, item[0], *item[1]), missing.items()))
        fetched = time.perf_counter()
        os.makedirs(info["paths"]["purelib"], exist_ok=True)
        linker.choose(store, info["paths"]["purelib"])
        indexes = [store.get_index("pypi", sha) for sha, _, _ in picks]
        placed = list(pool.map(lambda idx: _place_wheel(store, linker, idx, info["paths"], version, venv_python), indexes))
    link_into_project(project_dir, home, ".venv")
    done = time.perf_counter()
    return {
        "python": version,
        "wheels": len(picks),
        "downloaded": len(missing),
        "from_store": len(picks) - len(missing),
        "files_linked": sum(n for n, _ in placed),
        "commands": sorted(c for _, cmds in placed for c in cmds),
        "fetch_seconds": round(fetched - started, 3),
        "link_seconds": round(done - fetched, 3),
        "seconds": round(done - started, 3),
        "keys": sorted({sha for sha, _, _ in picks}),
    }
