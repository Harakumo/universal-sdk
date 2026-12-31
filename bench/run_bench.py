#!/usr/bin/env python3
"""Phase 0 benchmark: npm + pip  vs  pnpm + uv  vs  the usdk prototype.

For each setup the script:
  1. creates a fresh, empty APFS volume (a sparse disk image) and points every tool's
     cache or store at it, so each setup starts cold and is measured on its own
  2. installs the projects one after another: the first install starts with an empty
     cache, later ones can reuse what earlier installs downloaded
  3. after each install, reads the volume's own "capacity in use" from diskutil. That is
     the real disk cost, and unlike `du` it counts APFS clones (shared blocks) only once.
     (Not statvfs/df: when a sparse image is bigger than the Mac's free space, macOS
     reports the Mac's free space for it, so df would track everything else running.)
  4. runs the checks listed in each project's bench.json: tests, builds, servers

Run from the repo root with the Python the projects should use, e.g.:
    /opt/homebrew/bin/python3.13 bench/run_bench.py
    /opt/homebrew/bin/python3.13 bench/run_bench.py --setups usdk --rounds 3
    /opt/homebrew/bin/python3.13 bench/run_bench.py --projects ~/code/my-app ~/code/other-app
"""
import argparse
import contextlib
import json
import os
import platform
import plistlib
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORK = REPO / "bench" / ".work"
RESULTS = REPO / "bench" / "results"
SETUPS = {"npm-pip": "npm + pip", "pnpm-uv": "pnpm + uv", "usdk": "Universal SDK (ours)", "usdk-rs": "usdk in Rust (ours)"}
RUST_USDK = REPO / "target" / "release" / "usdk"  # build with: cargo build --release
DEFAULT_PROJECTS = ["test-projects/project-a", "test-projects/project-b", "test-projects/project-a=project-a-copy"]
# Dependencies and build output never go into the staging copy or onto the benchmark volume: the
# installs recreate the first, and the second can be several GB (an Expo app's Pods, Gradle and
# Xcode output) that no check needs.
SKIP_COPY = shutil.ignore_patterns(
    "node_modules", ".venv", "dist", ".usdk", "__pycache__", ".pytest_cache",
    "build", "Pods", "DerivedData", ".gradle", ".cxx", ".kotlin", ".next", ".expo",
)
MIN_FREE_GB = 5
VITE_DEP = re.compile(r"""["'](/node_modules/\.vite/deps/[^"']+)["']""")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never send localhost via a proxy
MANIFEST_FILES = ("package.json", "package-lock.json", "npm-shrinkwrap.json", ".npmrc", "yarn.lock",
                  "pnpm-lock.yaml", "pnpm-workspace.yaml", "pyproject.toml", "uv.lock", ".python-version")
ROOT_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
RESULT = "@@BENCH-RESULT@@"
# Real projects have no bench.json: instead, import every direct JS dependency and every installed
# Python module, then compare with npm + pip (some packages fail to import under any tool).
NODE_IMPORTS = """
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const pkg = JSON.parse(readFileSync("package.json", "utf8"));
const names = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies }).filter((n) => !n.startsWith("@types/"));
const require = createRequire(process.cwd() + "/package.json");
const failed = [];
for (const name of names) {
  try { await import(name); } catch {
    try { require(name); } catch { failed.push(name); }
  }
}
console.log("RESULT" + JSON.stringify({ total: names.length, failed }));
process.exit(0);
""".replace("RESULT", RESULT, 1)
PY_IMPORTS = """
import importlib, importlib.metadata as md, json, warnings
warnings.filterwarnings("ignore")
names = sorted({m for m in md.packages_distributions() if m.isidentifier() and not m.startswith("_")})
failed = []
for name in names:
    try:
        importlib.import_module(name)
    except BaseException:
        failed.append(name)
print("RESULT" + json.dumps({"total": len(names), "failed": failed}))
""".replace("RESULT", RESULT, 1)


# ---------------------------------------------------------------------------- volumes
class Workspace:
    """A fresh, empty APFS volume (sparse disk image) for one setup, deleted afterwards."""

    def __init__(self, name, use_image):
        self.name, self.use_image = name, use_image
        self.image = WORK / f"{name}.sparseimage"
        self.root = WORK / f"vol-{name}"

    def __enter__(self):
        self._cleanup()
        WORK.mkdir(parents=True, exist_ok=True)
        self.root.mkdir(parents=True)
        if self.use_image:
            subprocess.run(["hdiutil", "create", "-quiet", "-size", "40g", "-fs", "APFS", "-type", "SPARSE",
                            "-volname", f"usdkbench-{self.name}", str(self.image)], check=True)
            subprocess.run(["hdiutil", "attach", "-quiet", "-nobrowse", "-noautoopen", "-mountpoint",
                            str(self.root), str(self.image)], check=True)
            (self.root / ".metadata_never_index").touch()  # ask Spotlight to stay away
            info = plistlib.loads(subprocess.run(["diskutil", "info", "-plist", str(self.root)],
                                                 capture_output=True, check=True).stdout)
            self.device, self.container = info["DeviceIdentifier"], info["APFSContainerReference"]
        return self

    def _in_use(self):
        if not self.use_image:
            return tree_size(self.root)["bytes"]
        listing = plistlib.loads(subprocess.run(["diskutil", "apfs", "list", "-plist", self.container],
                                                capture_output=True, check=True).stdout)
        return next(v["CapacityInUse"] for c in listing["Containers"] for v in c["Volumes"]
                    if v["DeviceIdentifier"] == self.device)

    def used(self):
        """Bytes in use on the volume. macOS's sync() returns before writes finish, so wait
        until two readings a second apart agree (within 1 MB)."""
        last = None
        for _ in range(15):
            os.sync()
            time.sleep(1)
            now = self._in_use()
            if last is not None and abs(now - last) < 1_000_000:
                return now
            last = now
        return last

    def __exit__(self, *_exc):
        self._cleanup()

    def _cleanup(self):
        if os.path.ismount(self.root):
            if subprocess.run(["hdiutil", "detach", "-quiet", str(self.root)]).returncode:
                subprocess.run(["hdiutil", "detach", "-quiet", "-force", str(self.root)])
        shutil.rmtree(self.root, ignore_errors=True)
        if self.image.exists():
            self.image.unlink()


def tree_size(path):
    """What `du` reports: allocated blocks, each inode counted once, symlinks not followed."""
    total = files = 0
    seen, stack = set(), [str(path)]
    while stack:
        try:
            entries = list(os.scandir(stack.pop()))
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            continue
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append(entry.path)
            elif (st.st_dev, st.st_ino) not in seen:
                seen.add((st.st_dev, st.st_ino))
                files += 1
            else:
                continue
            total += st.st_blocks * 512
    return {"bytes": total, "files": files}


# --------------------------------------------------------------------------- commands
def tool_env(caches):
    # PYTHONDONTWRITEBYTECODE: some shells (e.g. Claude Code's) set it, which stops Python from caching
    # bytecode at runtime and unfairly slows tools that compile lazily (uv, usdk). A normal terminal doesn't.
    drop = {"VIRTUAL_ENV", "CONDA_PREFIX", "CONDA_DEFAULT_ENV", "PYTHONPATH", "PYTHONHOME", "PIP_REQUIRE_VIRTUALENV",
            "PYTHONDONTWRITEBYTECODE"}
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env.update({
        "npm_config_cache": str(caches / "npm"),
        "npm_config_update_notifier": "false",
        "npm_config_fund": "false",
        "npm_config_audit": "false",
        "PIP_CACHE_DIR": str(caches / "pip"),
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "UV_CACHE_DIR": str(caches / "uv"),
        "UV_PYTHON_DOWNLOADS": "never",
        "UV_NO_CONFIG": "1",
        "USDK_STORE": str(caches / "usdk-store"),
        # Keep big optional downloads (browsers, Electron) out of the comparison, and stay offline/quiet
        # where tools would phone home. usdk never runs install scripts anyway.
        "PUPPETEER_SKIP_DOWNLOAD": "1",
        "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1",
        "ELECTRON_SKIP_BINARY_DOWNLOAD": "1",
        "CYPRESS_INSTALL_BINARY": "0",
        "NEXT_TELEMETRY_DISABLED": "1",
        "EXPO_NO_TELEMETRY": "1",
        "GRADIO_ANALYTICS_ENABLED": "False",
        "HF_HUB_OFFLINE": "1",
        "DO_NOT_TRACK": "1",
    })
    return env


def install_commands(setup, python, caches):
    usdk = [python, "-m", "usdk", "install", "."]
    return {
        "npm-pip": {
            "js": [["npm", "ci", "--loglevel=error"]],
            "python": [[python, "-m", "venv", ".venv"],
                       [".venv/bin/python", "-m", "pip", "install", "--quiet", "-r", "requirements.txt"]],
        },
        "pnpm-uv": {
            "js": [["pnpm", "install", "--frozen-lockfile", "--reporter=silent",
                    f"--store-dir={caches / 'pnpm-store'}", f"--cache-dir={caches / 'pnpm-cache'}"]],
            "python": [["uv", "venv", "--quiet", "--python", python, ".venv"],
                       ["uv", "pip", "sync", "--quiet", "--python", ".venv/bin/python", "requirements.txt"]],
        },
        "usdk": {
            "js": [usdk + ["--only", "js"]],
            "python": [usdk + ["--only", "python", "--python", python]],
        },
        "usdk-rs": {  # the Rust usdk for both ecosystems (Phases 1-2)
            "js": [[RUST_USDK, "install", ".", "--only", "js"]],
            "python": [[RUST_USDK, "install", ".", "--only", "python", "--python", python]],
        },
    }[setup]


def run(cmd, cwd, env, log_path, timeout=1200):
    cmd = [str(c) for c in cmd]
    with open(log_path, "a") as log:
        log.write(f"\n$ {' '.join(cmd)}\n")
        log.flush()
        start = time.perf_counter()
        try:
            code = subprocess.run(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        except FileNotFoundError:
            code = f"{cmd[0]} not found"
    return code, time.perf_counter() - start


def tail(path, lines=12):
    try:
        return "\n".join(Path(path).read_text(errors="replace").splitlines()[-lines:])
    except FileNotFoundError:
        return ""


def run_capture(cmd, cwd, env, log_path, timeout):
    """Like run(), but also returns the output (to read a check's result line)."""
    cmd = [str(c) for c in cmd]
    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=timeout)
        code, out = proc.returncode, proc.stdout + proc.stderr
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout or b""
        code, out = "timeout", raw.decode(errors="replace") if isinstance(raw, bytes) else raw
    with open(log_path, "a") as log:
        log.write(f"\n$ {cmd[0]} {cmd[1] if len(cmd) > 1 else ''} ... (exit {code})\n{out[-20000:]}\n")
    return code, out


# ------------------------------------------------------------------------ preparation
def _is_pinned(path):
    """True if every line is an exact name==version pin (optionally with --hash), no markers/options."""
    lines = [l.split("#", 1)[0].strip() for l in path.read_text(errors="replace").replace("\\\n", " ").splitlines()]
    pin = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?==\S+(\s+--hash=\S+)*$")
    lines = [l for l in lines if l]
    return bool(lines) and all(pin.match(l) for l in lines)


def prepare(src, name, python, log):
    """Put what's needed to install a project's dependencies into a staging folder.

    Our test projects (they have a bench.json with run checks) are copied whole. For a real project
    only its manifests and lockfiles are copied, so the original is never touched, and any missing
    lockfile is generated in the copy so every setup installs exactly the same versions:
    package-lock.json via npm (guided by yarn.lock if present), a pinned requirements.txt via uv.
    """
    stage = WORK / "staging" / name
    shutil.rmtree(stage, ignore_errors=True)
    if (src / "bench.json").exists():
        shutil.copytree(src, stage, ignore=SKIP_COPY)
        return stage, []
    stage.mkdir(parents=True)
    for f in [*MANIFEST_FILES, *(p.name for p in src.glob("requirements*.txt"))]:
        if (src / f).is_file():
            shutil.copy2(src / f, stage / f)
    notes, env = [], dict(os.environ)
    package_json = stage / "package.json"
    if package_json.exists():
        meta = json.loads(package_json.read_text())
        dropped = [s for s in ROOT_SCRIPTS if s in meta.get("scripts", {})]
        if dropped:
            for s in dropped:
                del meta["scripts"][s]
            package_json.write_text(json.dumps(meta, indent=2) + "\n")
            notes.append(f"skipped the project's own {'/'.join(dropped)} script (it needs the source code)")
        if meta.get("workspaces"):
            notes.append("uses npm workspaces")
        if not (stage / "package-lock.json").exists():
            base = ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
            code, _ = run(base, stage, env, log)
            if code != 0 and run(base + ["--legacy-peer-deps"], stage, env, log)[0] == 0:
                with open(stage / ".npmrc", "a") as f:
                    f.write("\nlegacy-peer-deps=true\n")
                code = 0
            guided = " (guided by yarn.lock)" if (stage / "yarn.lock").exists() else ""
            notes.append(f"generated package-lock.json{guided}" if code == 0 else "could not generate package-lock.json")
    requirements = stage / "requirements.txt"
    pin = ["uv", "pip", "compile", "--python", python, "--generate-hashes", "--quiet", "-o", "requirements.txt"]
    if (stage / "uv.lock").exists():
        # --no-emit-local: packages vendored inside the project are source code, not registry packages
        code, _ = run(["uv", "export", "--frozen", "--no-emit-project", "--no-emit-local", "--no-hashes",
                       "--format", "requirements-txt", "-o", "universal-requirements.txt"], stage, env, log)
        if code == 0:
            code, _ = run(pin + ["universal-requirements.txt"], stage, env, log)
        notes.append("pinned requirements.txt from uv.lock for this Mac" if code == 0 else "could not pin uv.lock for this Mac")
    elif requirements.exists() and not _is_pinned(requirements):
        shutil.move(requirements, stage / "requirements.in")
        code, _ = run(pin + ["requirements.in"], stage, env, log)
        notes.append("pinned requirements.txt with uv pip compile" if code == 0 else "could not pin requirements.txt")
    elif not requirements.exists() and (stage / "pyproject.toml").exists() and "[project]" in (stage / "pyproject.toml").read_text():
        code, _ = run(pin + ["pyproject.toml"], stage, env, log)
        notes.append("pinned requirements.txt from pyproject.toml" if code == 0 else "could not pin pyproject.toml")
    return stage, notes


# ----------------------------------------------------------------------------- checks
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(url, proc, deadline):
    last = None
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early with code {proc.returncode}")
        try:
            with OPENER.open(url, timeout=10) as resp:
                return resp.read().decode("utf-8", "replace")
        except OSError as exc:  # not listening yet, or 504 while Vite is still bundling
            last = exc
            time.sleep(0.3)
    raise RuntimeError(f"no answer from {url}: {last}")


def stop(proc):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


def serve_and_get(check, cwd, env, log_path):
    port = free_port()
    cmd = [str(c).replace("{port}", str(port)) for c in check["serve"]]
    with open(log_path, "a") as log:
        log.write(f"\n$ {' '.join(cmd)}\n")
        log.flush()
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        deadline = time.time() + check.get("timeout", 90)
        bodies = []
        for path, must_contain in check["get"]:
            body = wait_http(f"http://127.0.0.1:{port}{path}", proc, deadline)
            if must_contain not in body:
                raise RuntimeError(f"{path} did not contain {must_contain!r}")
            bodies.append(body)
        # Vite rewrites imports to pre-bundled copies of node_modules packages; fetch one
        # so the dev server really has to read dependencies through our layout.
        dep = next((m.group(1) for body in bodies for m in [VITE_DEP.search(body)] if m), None)
        if dep:
            wait_http(f"http://127.0.0.1:{port}{dep}", proc, deadline)
    finally:
        stop(proc)


def import_checks(project_dir, env, log_dir):
    """Real projects: can every direct JS dependency and every installed Python module be imported?"""
    log = log_dir / f"{project_dir.name}-checks.log"
    jobs = []
    if (project_dir / "node_modules").is_dir():
        jobs.append(("JS imports", ["node", "--input-type=module", "-e", NODE_IMPORTS]))
    if (project_dir / ".venv").is_dir():
        jobs.append(("Python imports", [".venv/bin/python", "-c", PY_IMPORTS]))
    results = {}
    for name, cmd in jobs:
        start = time.perf_counter()
        code, out = run_capture(cmd, project_dir, env, log, timeout=900)
        line = next((l for l in out.splitlines() if l.startswith(RESULT)), None)
        took = round(time.perf_counter() - start, 2)
        if line:
            data = json.loads(line[len(RESULT):])
            results[name] = {"ok": True, "seconds": took, "total": data["total"], "failed": data["failed"]}
        else:
            results[name] = {"ok": False, "seconds": took, "error": f"exit {code}: {out.strip()[-600:]}"}
    return results


def run_checks(project_dir, env, log_dir, js_only=False):
    spec = project_dir / "bench.json"
    if not spec.exists():
        return import_checks(project_dir, env, log_dir)
    log = log_dir / f"{project_dir.name}-checks.log"
    results = {}
    for check in json.loads(spec.read_text())["checks"]:
        if js_only and check.get("needs") == "python":
            continue
        start = time.perf_counter()
        cwd = project_dir / check.get("dir", ".")  # mixed repos run checks in a subfolder
        try:
            if "serve" in check:
                serve_and_get(check, cwd, env, log)
            else:
                code, _ = run(check["run"], cwd, env, log, timeout=check.get("timeout", 300))
                if code != 0:
                    raise RuntimeError(f"exit {code}\n{tail(log)}")
            results[check["name"]] = {"ok": True, "seconds": round(time.perf_counter() - start, 2)}
        except Exception as exc:  # a failed check is a result, not a crash
            results[check["name"]] = {"ok": False, "seconds": round(time.perf_counter() - start, 2), "error": str(exc)[-800:]}
    return results


# ------------------------------------------------------------------------------ runs
def run_setup(setup, projects, args, round_no):
    log_dir = WORK / "logs" / f"{setup}-round{round_no}"
    shutil.rmtree(log_dir, ignore_errors=True)
    log_dir.mkdir(parents=True)
    out = {"setup": setup, "projects": []}
    with Workspace(setup, not args.no_image) as ws:
        caches = ws.root / "caches"
        caches.mkdir()
        env = tool_env(caches)
        commands = install_commands(setup, args.python, caches)
        for src, name in projects:
            if shutil.disk_usage(REPO).free < 4e9:
                out["projects"].append({"project": name, "seconds": {}, "disk_added": 0, "du": {"node_modules": 0, ".venv": 0},
                                        "error": "skipped: less than 4 GB free on the Mac"})
                print(f"  [{setup}] {name}: skipped, the Mac is almost out of disk space", flush=True)
                continue
            dest = ws.root / "projects" / name
            shutil.copytree(src, dest, ignore=SKIP_COPY)
            log = log_dir / f"{name}-install.log"
            if setup == "pnpm-uv" and (dest / "package-lock.json").exists() and not (dest / "pnpm-lock.yaml").exists():
                run(["pnpm", "import"], dest, env, log)  # not timed: converts npm's lockfile for pnpm
            row = {"project": name, "seconds": {}, "error": None}
            before = ws.used()
            for eco, marker in (("js", "package-lock.json"), ("python", "requirements.txt")):
                if not (dest / marker).exists() or row["error"] or (eco == "python" and args.js_only):
                    continue
                cmd_env = dict(env, PYTHONPATH=str(REPO / "prototype")) if setup in ("usdk", "usdk-rs") else env
                total = 0.0
                for cmd in commands[eco]:
                    code, seconds = run(cmd, dest, cmd_env, log)
                    total += seconds
                    if code != 0:
                        row["error"] = f"{eco} install failed ({code}):\n{tail(log)}"
                        break
                row["seconds"][eco] = round(total, 2)
            row["disk_added"] = ws.used() - before
            row["du"] = {folder: tree_size(dest / folder)["bytes"] for folder in ("node_modules", ".venv")}
            out["projects"].append(row)
            status = "FAILED" if row["error"] else ", ".join(f"{k} {v:.1f}s" for k, v in row["seconds"].items())
            print(f"  [{setup}] {name}: {status}, +{row['disk_added'] / 1e6:,.0f} MB on disk", flush=True)
        out["disk_total"] = sum(r["disk_added"] for r in out["projects"])
        out["du_total"] = tree_size(ws.root)["bytes"]
        out["caches_du"] = {p.name: tree_size(p)["bytes"] for p in sorted(caches.iterdir())}
        out["measured_with"] = "fresh APFS volume" if ws.use_image else "du (overcounts APFS clones)"
        if not args.no_checks and round_no == 1:
            for row in out["projects"]:
                if not row["error"]:
                    row["checks"] = run_checks(ws.root / "projects" / row["project"], env, log_dir, args.js_only)
                    passed = sum(c["ok"] for c in row["checks"].values())
                    print(f"  [{setup}] {row['project']}: checks {passed}/{len(row['checks'])} passed", flush=True)
    return out


def merge_rounds(runs):
    """Several rounds of one setup -> medians for times and disk; checks from round 1."""
    merged = json.loads(json.dumps(runs[0]))
    for i, row in enumerate(merged["projects"]):
        for eco in row["seconds"]:
            row["seconds"][eco] = round(statistics.median(r["projects"][i]["seconds"].get(eco, 0) for r in runs), 2)
        row["disk_added"] = int(statistics.median(r["projects"][i]["disk_added"] for r in runs))
        row["seconds_each_round"] = [r["projects"][i]["seconds"] for r in runs]
    merged["disk_total"] = sum(r["disk_added"] for r in merged["projects"])
    merged["rounds"] = len(runs)
    return merged


def tool_versions(python):
    def first_line(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.strip().splitlines()[0]
        except Exception:
            return "unknown"

    return {
        "macOS": platform.mac_ver()[0],
        "cpu": first_line(["sysctl", "-n", "machdep.cpu.brand_string"]),
        "node": first_line(["node", "--version"]),
        "npm": first_line(["npm", "--version"]),
        "pnpm": first_line(["pnpm", "--version"]),
        "uv": first_line(["uv", "--version"]),
        "python": first_line([python, "--version"]),
        "pip": first_line([python, "-c", "import ensurepip; print(ensurepip.version())"]),
        "usdk": first_line([python, "-c", f"import sys; sys.path.insert(0, {str(REPO / 'prototype')!r}); "
                                          "import usdk; print(usdk.__version__)"]),
        "usdk-rs": first_line([str(RUST_USDK), "--version"]) if RUST_USDK.exists() else "not built",
    }


# --------------------------------------------------------------------------- report
def mb(n):
    return f"{n / 1e9:,.2f} GB" if abs(n) >= 1e9 else f"{n / 1e6:,.0f} MB"


def render_markdown(result):
    env, setups = result["environment"], result["setups"]
    names = [row["project"] for row in setups[0]["projects"]]
    head = lambda cols: ["| Setup | " + " | ".join(cols) + " |", "|---|" + "---:|" * len(cols)]  # noqa: E731
    lines = [
        f"# usdk benchmark ({result['date']})", "",
        f"{env['cpu']}, macOS {env['macOS']}. node {env['node']}, npm {env['npm']}, pnpm {env['pnpm']}, "
        f"{env['uv']}, {env['python']} (pip {env['pip']}), usdk prototype {env['usdk']}"
        + (f", {env['usdk-rs']} (Rust)" if env.get("usdk-rs") else "") + f". Rounds: {result['rounds']}.", "",
        "Projects, installed in this order on a fresh volume per setup: " + ", ".join(f"`{n}`" for n in names) + ".", "",
    ]
    prep = {k: v for k, v in result.get("preparation", {}).items() if v}
    if prep:
        lines += ["Preparation, done in a staging copy (the original projects were not touched):", ""]
        lines += [f"- `{k}`: {'; '.join(v)}" for k, v in prep.items()] + [""]
    lines += [
        "## Real disk used by dependencies", "",
        "Read from the volume itself, so APFS clones are counted once. Includes each tool's cache or store.", "",
    ]
    lines += head(names + ["Total"])
    for s in setups:
        cells = [mb(r["disk_added"]) if i == 0 else "+" + mb(r["disk_added"]) for i, r in enumerate(s["projects"])]
        lines.append(f"| {SETUPS[s['setup']]} | " + " | ".join(cells) + f" | **{mb(s['disk_total'])}** |")
    lines += ["", "## What `du` says vs what is really used", "",
              "`du` (and Finder) count every clone as a full copy, so clone-based tools look much bigger than they are.", ""]
    lines += head([f"{names[0]} node_modules", f"{names[0]} .venv", "everything (du)", "everything (real)"])
    for s in setups:
        first = s["projects"][0]["du"]
        lines.append(f"| {SETUPS[s['setup']]} | {mb(first['node_modules'])} | {mb(first['.venv'])} | "
                     f"{mb(s['du_total'])} | {mb(s['disk_total'])} |")
    lines += ["", "## Install time (wall clock, JS + Python)", "",
              f"`{names[0]}` starts with an empty cache; later projects can reuse what earlier installs downloaded.", ""]
    lines += head(names + ["Total"])
    for s in setups:
        cells, total = [], 0.0
        for r in s["projects"]:
            t = r["seconds"]
            total += sum(t.values())
            cells.append("failed" if r["error"] else f"{t.get('js', 0):.1f} + {t.get('python', 0):.1f} s")
        lines.append(f"| {SETUPS[s['setup']]} | " + " | ".join(cells) + f" | **{total:.1f} s** |")
    if any(r.get("checks") for s in setups for r in s["projects"]):
        base = next((s for s in setups if s["setup"] == "npm-pip"), None)
        base_checks = {r["project"]: r.get("checks") or {} for r in base["projects"]} if base else {}
        lines += ["", "## Does everything still run?", "",
                  "Test projects: the checks in their `bench.json` (tests, build, dev server, API server). Real projects: "
                  "import every direct JS dependency and every installed Python module; ❌ marks anything that fails "
                  "here but works with npm + pip (some packages can't be imported outside their app with any tool).", ""]
        lines += head(names)
        for s in setups:
            cells = []
            for r in s["projects"]:
                checks = r.get("checks") or {}
                if not checks:
                    cells.append("not run")
                    continue
                parts, problems = [], []
                for cname, c in checks.items():
                    if not c["ok"]:
                        problems.append(cname)
                    elif "total" in c:
                        known = set(base_checks.get(r["project"], {}).get(cname, {}).get("failed", []))
                        parts.append(f"{cname.split()[0]} {c['total'] - len(c['failed'])}/{c['total']}")
                        problems += sorted(set(c["failed"]) - known)
                if not any("total" in c for c in checks.values()):
                    parts.append(f"{sum(c['ok'] for c in checks.values())}/{len(checks)}")
                cells.append(", ".join(parts) + (" ✅" if not problems else " ❌ " + ", ".join(problems[:4])))
            lines.append(f"| {SETUPS[s['setup']]} | " + " | ".join(cells) + " |")
    errors = [(s["setup"], r["project"], r["error"]) for s in setups for r in s["projects"] if r["error"]]
    errors += [(s["setup"], r["project"], f"{n}: {c['error']}") for s in setups for r in s["projects"]
               for n, c in (r.get("checks") or {}).items() if not c["ok"]]
    if errors:
        lines += ["", "## Errors", ""] + [f"- **{SETUPS[a]} / {b}**: ```{c.strip()[-400:]}```" for a, b, c in errors]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--setups", default=",".join(SETUPS), help="comma-separated, from: " + ", ".join(SETUPS))
    parser.add_argument("--projects", nargs="+", default=DEFAULT_PROJECTS,
                        help="project folders in install order; 'path=name' installs a copy under another name")
    parser.add_argument("--python", default=sys.executable, help="interpreter for every .venv (default: this Python)")
    parser.add_argument("--rounds", type=int, default=1, help="repeat N times; report medians (checks run in round 1)")
    parser.add_argument("--no-image", action="store_true", help="plain folder instead of a disk image (overcounts clones)")
    parser.add_argument("--no-checks", action="store_true", help="skip tests/builds/servers")
    parser.add_argument("--prepare-only", action="store_true", help="only stage the projects and generate lockfiles")
    parser.add_argument("--label", default="latest", help="name of the results files in bench/results (default: latest)")
    parser.add_argument("--js-only", action="store_true", help="install and check only the JavaScript side")
    args = parser.parse_args()
    setups = [s.strip() for s in args.setups.split(",") if s.strip()]
    unknown = [s for s in setups if s not in SETUPS]
    if unknown:
        parser.error(f"unknown setups: {unknown}")
    projects = []
    for item in args.projects:
        path, _, name = item.partition("=")
        src = (REPO / path).resolve() if not os.path.isabs(os.path.expanduser(path)) else Path(path).expanduser()
        projects.append((src, name or src.name))
    print(f"python for every .venv: {args.python}")
    (WORK / "logs").mkdir(parents=True, exist_ok=True)
    staged, preparation = [], {}
    for src, name in projects:
        stage, notes = prepare(src, name, args.python, WORK / "logs" / "prepare.log")
        staged.append((stage, name))
        preparation[name] = notes
        print(f"prepared {name}: {'; '.join(notes) or 'copied as is'}", flush=True)
    if args.prepare_only:
        return
    runs = {s: [] for s in setups}
    for round_no in range(1, args.rounds + 1):
        for setup in setups:
            free = shutil.disk_usage(REPO).free
            if free < MIN_FREE_GB * 1e9:
                sys.exit(f"only {free / 1e9:.1f} GB free; the benchmark needs about {MIN_FREE_GB} GB")
            print(f"round {round_no}: {SETUPS[setup]}", flush=True)
            runs[setup].append(run_setup(setup, staged, args, round_no))
    result = {
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "rounds": args.rounds,
        "environment": tool_versions(args.python),
        "preparation": preparation,
        "setups": [merge_rounds(runs[s]) for s in setups],
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    markdown = render_markdown(result)
    for name in (args.label, stamp):
        (RESULTS / f"{name}.json").write_text(json.dumps(result, indent=2))
        (RESULTS / f"{name}.md").write_text(markdown)
    print("\n" + markdown)
    print(f"saved bench/results/{args.label}.md and bench/results/{stamp}.json")


if __name__ == "__main__":
    main()
