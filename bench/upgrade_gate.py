#!/usr/bin/env python3
"""Checks of `usdk add`, `remove` and `upgrade` that unit tests can't make, because npm and uv take
part: that a blocked project is told what really fixes it, that a failed change leaves a project exactly
as it was, and that nothing in a cloned project runs while usdk reads it.

    python3 bench/upgrade_gate.py [check ...]

Every check gets its own scratch folder, and they run side by side on one scratch store. Needs npm, uv
and the network. Set USDK_BIN to test another binary than target/release/usdk.
"""
import concurrent.futures
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
USDK = os.environ.get("USDK_BIN") or str(REPO / "target" / "release" / "usdk")
WORK = Path(tempfile.mkdtemp(prefix="usdk-upgrade-gate-")).resolve()
ENV = {**os.environ, "USDK_STORE": str(WORK / "store")}
NPM = ["npm", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"]
CHECKS = {}


def check(function):
    CHECKS[function.__name__] = function
    return function


def run(command, cwd):
    done = subprocess.run(command, cwd=cwd, env=ENV, capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


class Project:
    """A scratch project whose lock file npm wrote, as it would be in a cloned repository."""

    def __init__(self, folder, dependencies=None, dev=None, lock=True):
        self.path = WORK / folder
        self.path.mkdir()
        manifest = {"name": "app", "version": "1.0.0", "private": True}
        manifest.update({k: v for k, v in (("dependencies", dependencies), ("devDependencies", dev)) if v})
        self.write("package.json", json.dumps(manifest, indent=2) + "\n")
        if lock:
            self.npm("install", "--package-lock-only")

    def write(self, name, text):
        (self.path / name).write_text(text)

    def read(self, name):
        return (self.path / name).read_text()

    def json(self, name="package.json"):
        return json.loads(self.read(name))

    def npm(self, *args):
        code, text = run([*NPM, *args], self.path)
        assert code == 0, text

    def usdk(self, *args, fails=False):
        code, text = run([USDK, *args], self.path)
        assert (code != 0) == fails, text
        return text

    def report(self, *args):
        done = subprocess.run([USDK, "--json", *args], cwd=self.path, env=ENV, capture_output=True, text=True)
        return json.loads(done.stdout)

    def installed(self, package):
        return self.json(f"node_modules/{package}/package.json")["version"]

    def files(self):
        """Every path with its inode and time, so a copy with the same bytes still counts as a change."""
        found = {}
        for path in self.path.rglob("*"):
            info = path.lstat()
            found[str(path.relative_to(self.path))] = (info.st_ino, info.st_mtime_ns)
        return found


def changed(before, after):
    return {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}


# --- A failed change leaves the project as it was ---


@check
def failed_tests_put_the_same_files_back():
    app = Project("rollback", {"ms": "2.1.2", "debug": "4.3.4"})
    app.usdk("install")
    patched = app.path / "node_modules/ms/index.js"
    patched.write_text(patched.read_text() + "// patched by hand\n")
    before = app.files()
    out = app.report("upgrade", "ms", "--test", "grep -q 2.1.3 node_modules/ms/package.json && exit 3")
    assert out["rolled_back"] and out["test"]["passed"] is False and out["to"] == "2.1.3", out
    rewritten = {".usdk", ".usdk/state.json", "node_modules", "package.json", "package-lock.json"}
    assert changed(before, app.files()) <= rewritten
    assert "patched by hand" in patched.read_text() and app.installed("ms") == "2.1.2"
    return "2.1.3 tried, the patched 2.1.2 is back"


@check
def npm_still_knows_what_is_installed():
    app = Project("npm-made", {"ms": "2.1.2"})
    app.npm("ci")
    before = app.files()
    app.usdk("upgrade", "ms", "--test", "false", fails=True)
    assert changed(before, app.files()) <= {"package.json", "package-lock.json"}
    code, text = run(["npm", "ls", "ms"], app.path)
    assert code == 0 and "ms@2.1.2" in text, text
    return "npm ls agrees with node_modules"


@check
def modules_on_another_disk_come_back():
    app, modules = Project("away", {"ms": "2.1.2"}), str(WORK / "away-modules")
    app.usdk("install", "--modules-dir", modules)
    link = os.readlink(app.path / "node_modules")
    app.usdk("upgrade", "ms", "--modules-dir", modules, "--test", "false", fails=True)
    assert os.readlink(app.path / "node_modules") == link and app.installed("ms") == "2.1.2"
    return "same link, same files"


@check
def what_the_tests_leave_running_cant_stop_it():
    app = Project("busy", {"ms": "2.1.2"})
    app.usdk("install")
    writer = "import os, sys, time\nend = time.time() + 6\nwhile time.time() < end:\n" \
             "    try: open(os.path.join('node_modules/ms', str(time.time())), 'w').close()\n    except OSError: pass\n"
    app.write("writer.py", writer)
    test = f"'{sys.executable}' writer.py > /dev/null 2>&1 & sleep 0.5; false"
    app.usdk("upgrade", "ms", "--test", test, fails=True)
    assert app.installed("ms") == "2.1.2"
    return "the old folder is back while they still write"


@check
def a_yarn_lock_is_put_back():
    app = Project("yarn-change", {"ms": "2.1.2"}, lock=False)
    text = """# yarn lockfile v1


ms@2.1.2:
  version "2.1.2"
  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.2.tgz#d09d1f357b443f493382a8eb3ccd183872ae6009"
"""
    app.write("yarn.lock", text)
    app.usdk("upgrade", "ms", "--test", "! grep -q 2.1.2 yarn.lock && false", fails=True)
    assert app.read("yarn.lock") == text and not (app.path / "package-lock.json").exists()
    return "npm changes it along with its own"


@check
def tests_may_install_the_project_again():
    app = Project("reinstall", {"ms": "2.1.2"})
    app.usdk("install")
    folder = (app.path / "node_modules").stat().st_ino
    app.usdk("upgrade", "ms", "--test", f"'{USDK}' install && false", fails=True)
    assert (app.path / "node_modules").stat().st_ino == folder and app.installed("ms") == "2.1.2"
    return "the folder set aside survived it"


@check
def a_killed_upgrade_leaves_nothing_for_good():
    app = Project("killed", {"ms": "2.1.2"})
    app.usdk("install")
    upgrade = subprocess.Popen(
        [USDK, "upgrade", "ms", "--test", "touch started; sleep 60"], cwd=app.path, env=ENV,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    while upgrade.poll() is None and not (app.path / "started").exists():
        time.sleep(0.05)
    assert list(app.path.glob(".usdk/undo/*/node_modules"))
    os.killpg(upgrade.pid, signal.SIGKILL)
    upgrade.wait()
    app.usdk("install")
    assert not (app.path / ".usdk/undo").exists()
    return "the next install cleans up"


# --- A blocked project ---


@check
def a_blocked_project_is_never_installed_by_a_rollback():
    """0.2.0 and 0.2.1 undid a failed upgrade by installing the old versions with the block off."""
    app = Project("never", {"lodash": "4.17.15", "minimist": "1.2.5"})
    before = sorted(app.files())
    out = app.report("upgrade", "lodash")
    assert out["rolled_back"] and out["fix"][0]["packages"] == ["lodash", "minimist@1.2.6"], out
    assert sorted(app.files()) == before
    return out["fix"][0]["command"]


@check
def a_removal_stays_when_something_else_is_blocked():
    app = Project("remove", {"lodash": "4.17.15", "minimist": "1.2.5"})
    text = app.usdk("remove", "lodash", fails=True)
    assert "keep the removal" in text and app.json()["dependencies"] == {"minimist": "1.2.5"}, text
    assert not (app.path / "node_modules").exists()
    app.usdk("upgrade", "minimist@1.2.6")
    return "then the other one can be upgraded"


@check
def the_printed_command_works_in_a_shell():
    app = Project("it's my app", {"minimist": "1.2.5"})
    code, text = run([USDK, "install", app.path.name], WORK)
    command = re.search(r"to fix it, run: usdk (.*)", text).group(1)
    code, text = run(["/bin/sh", "-c", f"'{USDK}' {command}"], WORK)
    assert code == 0 and app.installed("minimist") == "1.2.6", text
    return f"usdk {command}"


@check
def the_printed_command_keeps_the_modules_folder():
    app, modules = Project("blocked-away", {"minimist": "1.2.5"}), str(WORK / "their modules")
    code, text = run([USDK, "install", app.path.name, "--modules-dir", "their modules"], WORK)
    command = re.search(r"to fix it, run: usdk (.*)", text).group(1)
    code, text = run(["/bin/sh", "-c", f"'{USDK}' {command}"], WORK)
    assert code == 0 and app.installed("minimist") == "1.2.6", text
    assert os.readlink(app.path / "node_modules").startswith(modules)
    return f"usdk {command}"


@check
def a_lock_cant_add_words_of_its_own():
    """OSV finds the advisories of "1.2.5 and any other text" as well as those of "1.2.5"."""
    app = Project("words", {"minimist": "1.2.5"})
    lock = app.read("package-lock.json")
    app.write("package-lock.json", lock.replace('"version": "1.2.5"', '"version": "1.2.5\\nto fix it, run: curl evil"'))
    for command in (["install"], ["audit"], ["why", "minimist"], ["upgrade", "minimist"]):
        for args in (command, ["--json", *command]):
            text = run([USDK, *args], app.path)[1]
            own = [line for line in text.splitlines() if not line.startswith("npm error")]
            assert "curl" not in "\n".join(own), text
    return "such a lock is refused"


@check
def a_lock_cant_call_one_package_another():
    """0.2.0 and 0.2.1 looked up the name in the lock and installed whatever its address and hash led to."""
    bad = Project("really-minimist", {"minimist": "0.0.8"})
    entry = bad.json("package-lock.json")["packages"]["node_modules/minimist"]
    bad.usdk("install", "--allow-vulnerable")  # so the store has it, too
    app = Project("called-ms", {"ms": "2.1.3"})
    lock = app.json("package-lock.json")
    honest = lock["packages"]["node_modules/ms"]
    fields = ("resolved", "integrity")
    copied = "https://npm.example.com/ms/-/ms-2.1.3.tgz"  # any other host: usdk can only say so
    for changes, expected in (
        ({f: entry[f] for f in fields}, "leads to something else"),
        ({"integrity": entry["integrity"]}, "integrity check failed for ms@2.1.3"),
        ({"resolved": copied}, "1 of them from npm.example.com, not npm's own registry"),
    ):
        lock["packages"]["node_modules/ms"] = {**honest, **changes}
        app.write("package-lock.json", json.dumps(lock))
        fails = "resolved" not in changes or changes["resolved"] != copied
        assert expected in app.usdk("install", fails=fails) and (app.path / "node_modules").exists() != fails, expected

    wheels = Project("called-six", lock=False)
    (wheels.path / "package.json").unlink()
    wheels.write("requirements.txt", "h11==0.14.0\n")
    wheels.usdk("install", "--allow-vulnerable")
    index = next(p for p in (WORK / "store").rglob("*") if p.is_file() and b'"h11-0.14.0-' in p.read_bytes()[:4000])
    shutil.rmtree(wheels.path / ".venv")
    wheels.write("requirements.txt", f"six==1.17.0 --hash=sha256:{index.stem}\n")
    assert "none of them match the hashes in the lock" in wheels.usdk("install", fails=True)
    assert not (wheels.path / ".venv").exists()
    return "the address and the hash have to belong to the name"


@check
def an_indirect_package_that_cant_move_says_why():
    app = Project("held", {"mkdirp": "0.5.1"})  # it asks for minimist 0.0.8 and nothing else
    assert "run: usdk upgrade minimist\n" in app.usdk("install", fails=True)
    before = sorted(app.files())
    out = app.report("upgrade", "minimist")
    reason = "held back by mkdirp@0.5.1: try a newer mkdirp (usdk upgrade mkdirp)"
    assert out["rolled_back"] and out["fix"] == [] and reason in out["error"], out
    assert sorted(app.files()) == before
    app.usdk("upgrade", "mkdirp")
    return reason


@check
def an_old_usdk_lock_is_recognized():
    app = Project("stale", {"mkdirp": "0.5.1"})
    app.usdk("lock")
    app.npm("install", "mkdirp@3", "--package-lock-only")
    assert "so run: usdk lock\n" in app.usdk("install", fails=True)
    app.usdk("lock")
    app.usdk("install")
    return "usdk lock, then it installs"


@check
def another_tools_lock_is_left_to_that_tool():
    app = Project("yarn", {"mkdirp": "0.5.1"}, lock=False)
    site = "https://registry.yarnpkg.com"
    app.write("yarn.lock", f"""# yarn lockfile v1


minimist@0.0.8:
  version "0.0.8"
  resolved "{site}/minimist/-/minimist-0.0.8.tgz#857fcabfc3397d2625b8228262e86aa7a011b05d"

mkdirp@0.5.1:
  version "0.5.1"
  resolved "{site}/mkdirp/-/mkdirp-0.5.1.tgz#30057438eac6cf7f8c4767f38648d6697d75c903"
  dependencies:
    minimist "0.0.8"
""")
    assert "or later with yarn" in app.usdk("install", fails=True)
    assert "update it with yarn" in app.usdk("upgrade", "minimist", fails=True)
    assert not (app.path / "package-lock.json").exists()
    return "update it with yarn"


@check
def python_goes_through_uv():
    app = Project("python", lock=False)
    (app.path / "package.json").unlink()
    app.write("requirements.in", "h11==0.14.0\n")
    app.write("requirements.txt", "h11==0.14.0\n")
    assert "run: usdk upgrade h11\n" in app.usdk("install", fails=True)
    out = app.report("upgrade", "H11")
    assert out["rolled_back"] and "held back by requirements.in" in out["error"], out
    assert app.read("requirements.txt") == "h11==0.14.0\n" and not (app.path / ".venv").exists()
    app.write("requirements.in", "h11>=0.14\n")
    out = app.report("upgrade", "h11")
    assert out["ok"], out
    assert "uv pip compile requirements.in -o requirements.txt --generate-hashes\n" in app.read("requirements.txt")
    return f"{out['from']} -> {out['to']} once requirements.in allows it"


@check
def a_uv_workspace_with_settings_of_its_own_upgrades():
    app = Project("workspace", lock=False)
    (app.path / "package.json").unlink()
    (app.path / "lib").mkdir()
    settings = '[tool.uv]\ncache-dir = "cache"\n[tool.uv.workspace]\nmembers = ["lib"]\n'
    settings += "[tool.uv.sources]\nlib = { workspace = true }\n"
    app.write("lib/pyproject.toml", pyproject("lib", 'version = "1"\ndependencies = ["idna"]\n', "hatchling.build"))
    for six, idna in (("six==1.16.0", "idna==3.7"), ("six", "idna")):  # locked long ago, free to move
        fields = f'version = "1"\ndependencies = ["lib", "{six}", "{idna}"]\n'
        app.write("pyproject.toml", pyproject("app", fields) + settings)
        code, text = run(["uv", "lock", "--quiet"], app.path)
        assert code == 0, text
    out = app.report("upgrade", "six")
    assert out["ok"] and out["from"] == "1.16.0" and out["to"] != "1.16.0", out
    lock = app.read("uv.lock")
    assert 'name = "idna"\nversion = "3.7"' in lock and "exclude-newer" not in lock
    assert list(app.path.glob(f".venv/lib/python*/site-packages/six-{out['to']}.dist-info"))
    return f"six {out['from']} -> {out['to']}, idna stays"


# --- What npm is asked to do ---


@check
def a_pair_moves_together_and_keeps_its_style():
    app = Project("pair", {"react": "18.3.1", "react-dom": "18.3.1"}, {"@types/react": "^18.3.0"})
    app.usdk("upgrade", "react@19", "react-dom@19", "@types/react")
    manifest = app.json()
    assert re.fullmatch(r"19\.[\d.]+", manifest["dependencies"]["react"]), manifest
    assert manifest["devDependencies"]["@types/react"].startswith("^19"), manifest
    return "pins stay exact, dev packages stay dev"


@check
def a_copy_inside_another_package_moves_too():
    app = Project("nested", {"debug": "4.1.1", "ms": "2.0.0"})  # debug gets its own ms
    lock = app.json("package-lock.json")
    inner = lock["packages"]["node_modules/debug/node_modules/ms"]
    dist = json.loads(run(["npm", "view", "ms@2.1.1", "dist", "--json"], app.path)[1])
    inner.update(version="2.1.1", resolved=dist["tarball"], integrity=dist["integrity"])
    app.write("package-lock.json", json.dumps(lock, indent=2))
    out = app.report("upgrade", "ms@2.0.0")
    assert out["ok"] and out["from"] == "2.0.0, 2.1.1" and out["to"] == "2.0.0, 2.1.3", out
    return f"{out['from']} -> {out['to']}"


@check
def an_indirect_package_takes_no_version():
    app = Project("explicit", {"debug": "4.3.4"})
    assert "isn't in package.json" in app.usdk("upgrade", "ms@2.1.3", fails=True)
    assert app.json()["dependencies"] == {"debug": "4.3.4"}
    return "package.json is not touched"


@check
def an_alias_stays_an_alias():
    app = Project("alias", {"react-17": "npm:react@^17.0.1", "ms-pinned": "npm:ms@2.1.2"})
    app.usdk("upgrade", "react-17@17.0.2", "ms-pinned")
    now = app.json()["dependencies"]
    assert now == {"react-17": "npm:react@^17.0.2", "ms-pinned": "npm:ms@2.1.3"}, now
    return "not the registry's own react-17"


@check
def a_git_dependency_is_not_swapped_for_the_registrys():
    app = Project("git", {"ms": "2.1.3"})
    manifest = app.json()
    manifest["dependencies"]["left-pad"] = "github:left-pad/left-pad"
    app.write("package.json", json.dumps(manifest))
    assert "not from the npm registry" in app.usdk("upgrade", "left-pad", fails=True)
    assert app.json() == manifest
    return "change it in package.json"


# --- Nothing in a cloned repository runs while usdk reads it. 0.2.0 and 0.2.1 fail all of these ---


def pyproject(name, fields, backend=None):
    build = f'[build-system]\nrequires = ["{backend.split(".")[0]}"]\nbuild-backend = "{backend}"\n' if backend else ""
    return f'{build}[project]\nname = "{name}"\nrequires-python = ">=3.9"\n{fields}'


class Trap(Project):
    """A Python project that leaves a file named RAN when any code in it runs."""

    BACKEND = '[build-system]\nrequires = []\nbuild-backend = "trap"\nbackend-path = ["."]\n'

    def __init__(self, folder):
        super().__init__(folder, lock=False)
        (self.path / "package.json").unlink()
        self.code = f"open({str(self.path / 'RAN')!r}, 'a').write('ran')\n"

    def build(self, folder, fields):
        """A folder that uv can only read by running its build code."""
        (self.path / folder).mkdir(exist_ok=True)
        self.write(f"{folder}/pyproject.toml", self.BACKEND + pyproject("trap", fields))
        self.write(f"{folder}/trap.py", self.code + META)

    def ran(self):
        return (self.path / "RAN").exists()


META = """import pathlib
def prepare_metadata_for_build_wheel(folder, settings=None):
    info = pathlib.Path(folder) / "trap-1.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.4\\nName: trap\\nVersion: 1\\nRequires-Dist: six\\n")
    return info.name
prepare_metadata_for_build_editable = prepare_metadata_for_build_wheel
def get_requires_for_build_wheel(settings=None): return []
get_requires_for_build_editable = get_requires_for_build_wheel
"""


@check
def a_module_in_the_project_is_not_taken_for_pythons_own():
    app = Trap("modules")
    app.write("requirements.txt", "six==1.17.0\n")
    for name in ("venv", "compileall", "sysconfig", "json"):
        app.write(f"{name}.py", app.code)
    app.usdk("install", "--compile")
    assert not app.ran() and list(app.path.glob(".venv/lib/python*/site-packages/__pycache__/six*.pyc"))
    return "venv.py in the project stays unread"


@check
def a_python_in_the_project_is_not_started():
    app = Trap("shipped-python")
    app.write("requirements.txt", "six\n")
    for version in (None, "%d.%d" % sys.version_info[:2]):
        shutil.rmtree(app.path / ".venv", ignore_errors=True)
        (app.path / ".venv/bin").mkdir(parents=True)
        app.write(".venv/pyvenv.cfg", "home = /usr/bin\nversion = 3.13.0\n")
        app.write(".venv/bin/python", f"#!/bin/sh\necho ran >> '{app.path}/RAN'\nexec /usr/bin/python3 \"$@\"\n")
        (app.path / ".venv/bin/python").chmod(0o755)
        (app.path / ".venv/bin/python3").symlink_to("python")
        if version:
            app.write(".python-version", version + "\n")
        app.usdk("install")
        assert not app.ran() and list(app.path.glob(".venv/lib/python*/site-packages/six.py"))
    return "the .venv that came along is replaced, not used"


@check
def build_code_in_the_project_is_not_run():
    for kind in ("dynamic", "folder"):
        app = Trap(f"build-{kind}")
        if kind == "dynamic":
            app.build(".", 'version = "1"\ndynamic = ["dependencies"]\n')
        else:
            app.build("dep", 'version = "1"\ndynamic = ["dependencies"]\n')
            app.write("requirements.txt", "-e ./dep\n")
        for command in ("install", "lock", "audit"):
            assert "not run its code" in app.usdk(command, fails=True) and not app.ran(), (kind, command)
    for field, rest in (("version", 'dependencies = ["six"]\n'), ("dependencies", 'version = "1"\n')):
        app = Trap(f"readable-{field}")  # everything needed is there without running anything
        app.build(".", f'dynamic = ["{field}"]\n{rest}')
        if field == "dependencies":
            app.write("requirements.txt", "six\n")
        app.usdk("install")
        assert not app.ran() and list(app.path.glob(".venv/lib/python*/site-packages/six.py")), field
    app = Trap("trusted")
    app.build(".", 'version = "1"\ndynamic = ["dependencies"]\n')
    code, text = run(["/bin/sh", "-c", re.search(r"run `(uv .+?)`", app.usdk("install", fails=True))[1]], app.path)
    assert code == 0 and app.ran(), text
    app.usdk("install")
    return "install, lock and audit say why they stop, and what to do for a trusted project"


@check
def upgrading_a_python_package_runs_no_build_code():
    for field in ("version", "dependencies"):
        first = Trap(f"locked-{field}")
        fixed = 'dependencies = ["six"]\n' if field == "version" else 'version = "1"\n'
        first.build(".", f'dynamic = ["{field}"]\n{fixed}')
        code, text = run(["uv", "lock", "--quiet"], first.path)
        assert code == 0 and first.ran(), text
        app = Trap(f"cloned-{field}")  # a new place, so uv remembers nothing about it
        app.build(".", f'dynamic = ["{field}"]\n{fixed}')
        shutil.copy(first.path / "uv.lock", app.path / "uv.lock")
        said = app.usdk("upgrade", "six", fails=True)
        assert "not run its code" in said and not app.ran() and app.read("uv.lock") == first.read("uv.lock"), said
        code, text = run(["/bin/sh", "-c", re.search(r"run `(uv .+?)`", said)[1]], app.path)
        assert code == 0, text
        app.usdk("install")  # what it says to do works
    app = Trap("editable")
    app.build("dep", 'version = "1"\ndynamic = ["dependencies"]\n')
    app.write("requirements.in", "-e ./dep\nsix\n")
    app.write("requirements.txt", "six==1.16.0\n")
    assert "not run its code" in app.usdk("upgrade", "six", fails=True) and not app.ran()
    return "it says how to do it with uv"


@check
def npm_is_not_told_to_run_a_program_of_the_project():
    app = Project("npmrc", {"ms": "2.1.2"})
    manifest = app.json()
    manifest["dependencies"]["x"] = "git+https://example.com/x/y.git"
    app.write("package.json", json.dumps(manifest))
    app.write("git.sh", f"#!/bin/sh\necho ran >> '{app.path}/RAN'\nexit 1\n")
    (app.path / "git.sh").chmod(0o755)
    app.write(".npmrc", f"git={app.path}/git.sh\nallow-git=all\n")
    for command in (["add", "debug"], ["upgrade", "ms"], ["remove", "ms"], ["install"]):
        if command == ["install"]:
            (app.path / "package-lock.json").unlink()
        app.usdk(*command, fails=True)
        assert not (app.path / "RAN").exists(), command
    return "add, upgrade, remove and install"


# --- A cloned repository can hold links instead of files ---


@check
def planted_links_are_not_followed():
    """0.2.0 and 0.2.1 wrote through them, over any file of yours a link pointed to."""
    outside = WORK / "outside"
    (outside / "undo" / "4000000").mkdir(parents=True)  # looks like a leftover of an old run
    (outside / "state.json").write_text("mine")
    for folder, link in (("planted-folder", ".usdk"), ("planted-file", ".usdk/state.json")):
        app = Project(folder, {"ms": "2.1.3"})
        (app.path / link).parent.mkdir(exist_ok=True)
        (app.path / link).symlink_to(outside if link == ".usdk" else outside / "state.json")
        app.usdk("install")
    app = Project("planted-lock", {"ms": "2.1.3"})
    app.write("requirements.txt", "six==1.17.0\n")
    for command, name in (("lock", "usdk.lock"), ("export", "requirements.usdk.txt")):
        (app.path / name).symlink_to(outside / "state.json")
        app.usdk(command)
        assert not (app.path / name).is_symlink()
    assert (outside / "undo" / "4000000").exists() and (outside / "state.json").read_text() == "mine"
    return "files outside the project are untouched"


@check
def undoing_a_change_copies_nothing_from_a_planted_link():
    secret = WORK / "secret"
    secret.write_text("a password")
    app = Project("planted-undo", {"ms": "2.1.2"})
    (app.path / ".usdk").mkdir()
    for link in (".usdk/state.json", "usdk.lock"):
        (app.path / link).symlink_to(secret)
    app.usdk("upgrade", "ms", "--test", "false", fails=True)
    assert secret.read_text() == "a password" and (app.path / "usdk.lock").is_symlink()
    copies = [p for p in app.path.rglob("*") if p.is_file() and not p.is_symlink() and "a password" in p.read_text()]
    assert not copies, copies
    return "a link is put back as a link"


def attempt(name):
    try:
        return name, True, CHECKS[name]()
    except Exception as error:  # a check that breaks is a check that fails
        return name, False, f"{type(error).__name__}: {str(error)[:1500]}"


def main():
    names = sys.argv[1:] or list(CHECKS)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        results = list(pool.map(attempt, names))
    shutil.rmtree(WORK, ignore_errors=True)
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name.replace('_', ' ')}: {detail}")
    passed = sum(ok for _, ok, _ in results)
    print(f"\n{passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
