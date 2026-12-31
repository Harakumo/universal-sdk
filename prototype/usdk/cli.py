"""usdk command line: install | store | gc"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

from . import __version__, net, npm, pypi, util
from .link import Linker
from .store import Store
from .util import UsdkError


def cmd_install(args, store):
    project = os.path.abspath(args.project)
    has = lambda name: os.path.exists(os.path.join(project, name))  # noqa: E731
    do_js = args.only in (None, "js") and has("package-lock.json")
    do_py = args.only in (None, "python") and has("requirements.txt")
    if not (do_js or do_py):
        raise UsdkError(f"nothing to install in {project}: no package-lock.json or requirements.txt")
    linker = Linker(args.link_mode)
    report, keys = {"project": project, "store": store.root}, {}
    home = util.modules_home(project, args.modules_dir or os.environ.get("USDK_MODULES_DIR"))
    if home != project:
        report["modules_dir"] = home
    started = time.perf_counter()
    if do_js:
        report["js"] = npm.install(project, store, linker, args.jobs, home)
        keys["npm"] = report["js"].pop("keys")
    if do_py:
        python = args.python or os.environ.get("USDK_PYTHON") or shutil.which("python3")
        if not python:
            raise UsdkError("no Python found; pass --python /path/to/python3")
        report["python"] = pypi.install(project, store, linker, args.jobs, python, home)
        keys["pypi"] = report["python"].pop("keys")
    store.register_project(project, keys)
    report.update(link_method=linker.method, downloaded_bytes=net.stats["bytes"],
                  store_files_added=store.new_files, store_files_reused=store.reused_files,
                  seconds=round(time.perf_counter() - started, 3))
    return report


def show_install(r):
    lines = [f"usdk {__version__} | store: {r['store']} | link method: {r['link_method']}"]
    if "js" in r:
        j = r["js"]
        lines.append(f"  js      {j['packages']} packages ({j['downloaded']} downloaded, {j['from_store']} already in the store), "
                     f"{j['files_linked']:,} files linked, {len(j['commands'])} commands in node_modules/.bin  [{j['seconds']:.2f}s]")
        if j["other_platform_skipped"]:
            lines.append(f"          skipped {j['other_platform_skipped']} builds meant for other operating systems/CPUs")
        if j["install_scripts_not_run"]:
            lines.append(f"          install scripts not run (off by default): {', '.join(j['install_scripts_not_run'])}")
    if "python" in r:
        p = r["python"]
        lines.append(f"  python  {p['wheels']} wheels for Python {p['python']} ({p['downloaded']} downloaded, "
                     f"{p['from_store']} already in the store), {p['files_linked']:,} files linked, "
                     f"{len(p['commands'])} commands in .venv/bin  [{p['seconds']:.2f}s]")
    lines.append(f"  downloaded {r['downloaded_bytes'] / 1e6:.1f} MB; the store gained {r['store_files_added']:,} files "
                 f"and reused {r['store_files_reused']:,} identical ones  [{r['seconds']:.2f}s total]")
    print("\n".join(lines))


def show_store(s):
    saved = s["bytes_without_file_dedup"] - s["bytes"]
    print(f"store: {s['store']}\n"
          f"  {s['packages']['npm']} npm packages and {s['packages']['pypi']} wheels, used by {s['projects']} projects\n"
          f"  {s['files']:,} unique files, {s['bytes'] / 1e6:,.1f} MB "
          f"(without file-level dedupe: {s['bytes_without_file_dedup'] / 1e6:,.1f} MB, so {saved / 1e6:,.1f} MB saved)")


def show_gc(g):
    verb = "would remove" if g["dry_run"] else "removed"
    print(f"gc: kept {g['projects_kept']} projects; {verb} {g['packages_removed']} packages and "
          f"{g['files_removed']:,} files ({g['bytes_removed'] / 1e6:,.1f} MB)")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="usdk", description="Universal SDK prototype: one shared, content-addressed store for npm and PyPI packages.")
    parser.add_argument("--version", action="version", version=f"usdk {__version__}")
    parser.add_argument("--store", help="store folder (default: $USDK_STORE or ~/.usdk/store)")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("install", help="install a project's locked JS and Python dependencies from the store")
    p.add_argument("project", nargs="?", default=".")
    p.add_argument("--only", choices=("js", "python"))
    p.add_argument("--link-mode", choices=("auto", "clone", "hardlink", "copy"), default="auto")
    p.add_argument("--python", help="interpreter for .venv (default: $USDK_PYTHON or python3 on PATH)")
    p.add_argument("--modules-dir", help="keep node_modules and .venv in this local folder and link them into the "
                                        "project, e.g. for projects on a synced cloud drive (default: $USDK_MODULES_DIR)")
    p.add_argument("--jobs", type=int, default=16, help="parallel downloads and links (default 16)")
    p.add_argument("--json", action="store_true", help="print a JSON report (for scripts and AI agents)")
    s = sub.add_parser("store", help="show what the store holds and what file-level dedupe saves")
    s.add_argument("--json", action="store_true")
    g = sub.add_parser("gc", help="delete packages that no registered project uses any more")
    g.add_argument("--dry-run", action="store_true")
    g.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    util.QUIET = args.json
    commands = {
        "install": (cmd_install, show_install),
        "store": (lambda a, st: st.stats(), show_store),
        "gc": (lambda a, st: st.gc(a.dry_run), show_gc),
    }
    run, show = commands[args.command]
    try:
        result = run(args, Store(args.store))
    except (UsdkError, net.FetchError, subprocess.CalledProcessError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"usdk: error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"ok": True, **result}, indent=2))
    else:
        show(result)
    return 0
