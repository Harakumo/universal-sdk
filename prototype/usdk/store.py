"""The shared, content-addressed store.

One store per machine (default ~/.usdk/store, or set USDK_STORE):

  files/ab/cdef0123...       file contents, named by the SHA-256 of the bytes
                             ("-exec" suffix for executable files)
  index/npm/<key>.json       the file list of one npm tarball  (key: its integrity hash)
  index/pypi/<sha256>.json   the file list of one wheel        (key: the wheel's sha256)
  meta/pypi/<name>/<v>.json  cached PyPI answer: which wheels exist for name==version
  projects.json              projects that installed from this store (used by gc)

A file's name *is* its hash, so identical bytes can only be stored once, however many
packages, versions or projects contain them.
"""
import hashlib
import json
import os
import tempfile
import threading
import time

DEFAULT_ROOT = "~/.usdk/store"


class Store:
    def __init__(self, root=None):
        root = root or os.environ.get("USDK_STORE") or DEFAULT_ROOT
        self.root = os.path.abspath(os.path.expanduser(root))
        self.files_dir = os.path.join(self.root, "files")
        self.tmp_dir = os.path.join(self.root, "tmp")
        os.makedirs(self.tmp_dir, exist_ok=True)
        if not os.path.isdir(os.path.join(self.files_dir, "ff")):
            for i in range(256):  # 256 buckets keep folders small: files/00 ... files/ff
                os.makedirs(os.path.join(self.files_dir, f"{i:02x}"), exist_ok=True)
        self.new_files = 0
        self.reused_files = 0
        self._lock = threading.Lock()

    # ---- file contents ----------------------------------------------------------
    def file_path(self, digest, executable=False):
        return os.path.join(self.files_dir, digest[:2], digest[2:] + ("-exec" if executable else ""))

    def add_bytes(self, data, executable=False):
        """Save bytes under their hash (unless they are already there); return the hash."""
        digest = hashlib.sha256(data).hexdigest()
        path = self.file_path(digest, executable)
        if os.path.exists(path):
            with self._lock:
                self.reused_files += 1
            return digest
        fd, tmp = tempfile.mkstemp(dir=self.tmp_dir)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            # Read-only, so a project that hard-links this file can't change it for everyone.
            os.chmod(tmp, 0o555 if executable else 0o444)
            os.replace(tmp, path)  # atomic rename: nobody ever sees a half-written file
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        with self._lock:
            self.new_files += 1
        return digest

    # ---- small JSON documents ---------------------------------------------------
    def read_json(self, *parts):
        try:
            with open(os.path.join(self.root, *parts)) as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def write_json(self, data, *parts):
        path = os.path.join(self.root, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.tmp_dir)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)

    def get_index(self, kind, key):
        return self.read_json("index", kind, key + ".json")

    def put_index(self, kind, key, index):
        self.write_json(index, "index", kind, key + ".json")

    # ---- projects, stats and garbage collection ---------------------------------
    def register_project(self, project_dir, packages):
        """Record which packages a project uses, so gc knows what is still needed."""
        project_dir = os.path.abspath(project_dir)
        state_path = os.path.join(project_dir, ".usdk", "state.json")
        state = {"store": self.root, "packages": {}}
        try:
            with open(state_path) as f:
                old = json.load(f)
            if old.get("store") == self.root:
                state["packages"] = old.get("packages", {})
        except (FileNotFoundError, ValueError):
            pass
        state["packages"].update(packages)
        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        with open(state_path, "w") as f:
            json.dump(state, f, indent=1)
        projects = self.read_json("projects.json") or {}
        projects[project_dir] = time.time()
        self.write_json(projects, "projects.json")

    def _indexes(self):
        for kind in ("npm", "pypi"):
            folder = os.path.join(self.root, "index", kind)
            for name in os.listdir(folder) if os.path.isdir(folder) else []:
                yield kind, name[: -len(".json")], os.path.join(folder, name)

    def _files(self):
        for bucket in os.listdir(self.files_dir):
            folder = os.path.join(self.files_dir, bucket)
            for name in os.listdir(folder):
                rest, _, flag = name.partition("-")
                yield bucket + rest, flag == "exec", os.path.join(folder, name)

    def stats(self):
        packages, logical = {"npm": 0, "pypi": 0}, 0
        for kind, _key, path in self._indexes():
            packages[kind] += 1
            with open(path) as f:
                logical += sum(entry[2] for entry in json.load(f)["files"])
        count = physical = 0
        for _digest, _exe, path in self._files():
            count += 1
            physical += os.lstat(path).st_size
        return {"store": self.root, "packages": packages,
                "projects": len(self.read_json("projects.json") or {}),
                "files": count, "bytes": physical, "bytes_without_file_dedup": logical}

    def gc(self, dry_run=False):
        """Delete packages no registered project uses any more, then files nothing references."""
        live, alive = {"npm": set(), "pypi": set()}, {}
        for project, stamp in (self.read_json("projects.json") or {}).items():
            try:
                with open(os.path.join(project, ".usdk", "state.json")) as f:
                    state = json.load(f)
            except (FileNotFoundError, ValueError):
                continue  # the project folder is gone: its packages are no longer needed
            if state.get("store") != self.root:
                continue
            alive[project] = stamp
            for kind, keys in state.get("packages", {}).items():
                live.setdefault(kind, set()).update(keys)
        removed_packages, live_files = 0, set()
        for kind, key, path in list(self._indexes()):
            if key in live.get(kind, ()):
                with open(path) as f:
                    live_files.update((entry[1], bool(entry[3])) for entry in json.load(f)["files"])
            else:
                removed_packages += 1
                if not dry_run:
                    os.unlink(path)
        removed_files = removed_bytes = 0
        for digest, executable, path in list(self._files()):
            if (digest, executable) not in live_files:
                removed_files += 1
                removed_bytes += os.lstat(path).st_size
                if not dry_run:
                    os.unlink(path)
        if not dry_run:
            self.write_json(alive, "projects.json")
        return {"store": self.root, "dry_run": dry_run, "projects_kept": len(alive),
                "packages_removed": removed_packages, "files_removed": removed_files,
                "bytes_removed": removed_bytes}
