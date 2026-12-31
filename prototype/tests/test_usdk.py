"""Unit tests for the parts that are easy to get subtly wrong.

Run from the repo root:  python3 -m unittest discover -s prototype/tests -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from usdk import npm, pypi, tags  # noqa: E402
from usdk.link import Linker  # noqa: E402
from usdk.store import Store  # noqa: E402
from usdk.util import UsdkError, safe_relpath  # noqa: E402

MAC_ARM_313 = {"impl": "cpython", "version": [3, 13], "platform": "macosx-11.0-arm64",
               "machine": "arm64", "mac_ver": "26.5.1", "gil_disabled": False}


class SafePaths(unittest.TestCase):
    def test_strips_npm_package_folder(self):
        self.assertEqual(safe_relpath("package/lib/index.js", strip=1), "lib/index.js")

    def test_rejects_path_traversal(self):
        self.assertIsNone(safe_relpath("package/../../.zshrc", strip=1))
        self.assertIsNone(safe_relpath("../evil.py"))

    def test_absolute_paths_stay_inside(self):
        self.assertEqual(safe_relpath("/etc/passwd"), "etc/passwd")


class WheelTags(unittest.TestCase):
    def setUp(self):
        self.rank = tags.ranking(MAC_ARM_313)

    def rank_of(self, filename):
        return tags.wheel_rank(filename, self.rank)

    def test_native_build_beats_pure_python(self):
        self.assertLess(self.rank_of("numpy-2.5.5-cp313-cp313-macosx_14_0_arm64.whl"),
                        self.rank_of("six-1.17.0-py2.py3-none-any.whl"))

    def test_newer_macos_build_preferred(self):
        self.assertLess(self.rank_of("x-1-cp313-cp313-macosx_14_0_arm64.whl"),
                        self.rank_of("x-1-cp313-cp313-macosx_11_0_arm64.whl"))

    def test_stable_abi_and_universal2_accepted(self):
        self.assertIsNotNone(self.rank_of("x-1-cp39-abi3-macosx_10_12_universal2.whl"))

    def test_incompatible_wheels_rejected(self):
        for name in ("x-1-cp313-cp313-manylinux_2_17_x86_64.whl",  # Linux
                     "x-1-cp312-cp312-macosx_11_0_arm64.whl",      # another Python version
                     "x-1-cp313-cp313-macosx_11_0_x86_64.whl",     # Intel Mac
                     "x-1-cp313-cp313t-macosx_11_0_arm64.whl"):    # free-threaded build
            self.assertIsNone(self.rank_of(name), name)


class NpmLockRules(unittest.TestCase):
    def test_os_and_cpu_filters(self):
        self.assertTrue(npm.platform_ok(["darwin"], "darwin"))
        self.assertFalse(npm.platform_ok(["linux"], "darwin"))
        self.assertFalse(npm.platform_ok(["!darwin"], "darwin"))
        self.assertTrue(npm.platform_ok(None, "darwin"))

    def test_integrity_uses_strongest_hash(self):
        algo, _digest = npm.parse_integrity("sha1-AAAA sha512-" + "A" * 86 + "==")
        self.assertEqual(algo, "sha512")

    def test_lock_entries_must_stay_inside_node_modules(self):
        import json

        def read(path):
            entry = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
                     "integrity": "sha512-" + "A" * 86 + "=="}
            with tempfile.TemporaryDirectory() as project:
                with open(os.path.join(project, "package-lock.json"), "w") as f:
                    json.dump({"lockfileVersion": 3, "packages": {"": {}, path: entry}}, f)
                return npm.read_lock(project)

        self.assertEqual(len(read("node_modules/@scope/x")[0]), 1)
        for bad in ("../escaped", "node_modules/../../escaped", "/tmp/escaped", "x", "node_modules//x"):
            with self.assertRaises(UsdkError, msg=bad):
                read(bad)


class Requirements(unittest.TestCase):
    def _read(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write(text)
        try:
            return pypi.read_requirements(f.name)
        finally:
            os.unlink(f.name)

    def test_pins_and_hashes(self):
        reqs = self._read("# header\nTyping_Extensions==4.16.0 \\\n    --hash=sha256:abc \\\n"
                          "    --hash=sha256:def\n    # via pydantic\n")
        self.assertEqual(reqs, [{"name": "typing-extensions", "version": "4.16.0", "hashes": {"abc", "def"}}])

    def test_unpinned_is_rejected(self):
        with self.assertRaises(UsdkError):
            self._read("requests>=2\n")

    def test_versions_cannot_carry_paths(self):
        self.assertEqual(self._read("foo==1.0.post1+cpu\n")[0]["version"], "1.0.post1+cpu")
        for bad in ("foo==../../../../tmp/x/../../pypi/requests/2.32.3\n", "foo==..\n"):
            with self.assertRaises(UsdkError, msg=bad):
                self._read(bad)


class StoreAndLinks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "store"))
        self.project = os.path.join(self.tmp.name, "project")
        os.makedirs(self.project)

    def tearDown(self):
        self.tmp.cleanup()

    def test_identical_bytes_are_stored_once(self):
        a = self.store.add_bytes(b"same bytes")
        b = self.store.add_bytes(b"same bytes")
        self.assertEqual(a, b)
        self.assertEqual((self.store.new_files, self.store.reused_files), (1, 1))
        self.store.add_bytes(b"same bytes", executable=True)  # different permissions: separate file
        self.assertEqual(self.store.new_files, 2)

    def test_hardlink_shares_the_read_only_inode(self):
        digest = self.store.add_bytes(b"hello")
        linker = Linker("hardlink")
        self.assertEqual(linker.choose(self.store, self.project), "hardlink")
        dst = os.path.join(self.project, "hello.txt")
        linker.place(self.store.file_path(digest), dst, False)
        self.assertEqual(os.stat(dst).st_ino, os.stat(self.store.file_path(digest)).st_ino)
        self.assertFalse(os.stat(dst).st_mode & 0o222)  # nobody can write through the link

    @unittest.skipUnless(sys.platform == "darwin", "APFS clones are macOS-only")
    def test_clone_is_a_separate_writable_file(self):
        digest = self.store.add_bytes(b"hello")
        linker = Linker("clone")
        self.assertEqual(linker.choose(self.store, self.project), "clone")
        dst = os.path.join(self.project, "hello.txt")
        linker.place(self.store.file_path(digest), dst, False)
        self.assertNotEqual(os.stat(dst).st_ino, os.stat(self.store.file_path(digest)).st_ino)
        with open(dst, "ab") as f:  # editing the clone must not change the store's copy
            f.write(b" world")
        with open(self.store.file_path(digest), "rb") as f:
            self.assertEqual(f.read(), b"hello")

    def test_gc_keeps_used_packages_and_removes_the_rest(self):
        keep = self.store.add_bytes(b"used")
        drop = self.store.add_bytes(b"unused")
        self.store.put_index("npm", "k1", {"files": [["a.js", keep, 4, 0]]})
        self.store.put_index("npm", "k2", {"files": [["b.js", drop, 6, 0]]})
        self.store.register_project(self.project, {"npm": ["k1"]})
        result = self.store.gc()
        self.assertEqual((result["packages_removed"], result["files_removed"]), (1, 1))
        self.assertTrue(os.path.exists(self.store.file_path(keep)))
        self.assertFalse(os.path.exists(self.store.file_path(drop)))


class LocalModules(unittest.TestCase):
    def test_modules_home_and_links(self):
        from usdk.util import link_into_project, modules_home
        with tempfile.TemporaryDirectory() as tmp:
            project = os.path.join(tmp, "drive", "app")
            os.makedirs(os.path.join(project, "node_modules"))  # an old real folder gets replaced
            self.assertEqual(modules_home(project, None), project)
            home = modules_home(project, os.path.join(tmp, "local"))
            self.assertTrue(home.startswith(os.path.join(tmp, "local", "app-")))
            os.makedirs(os.path.join(home, "node_modules"))
            link_into_project(project, home, "node_modules")
            self.assertEqual(os.readlink(os.path.join(project, "node_modules")), os.path.join(home, "node_modules"))
            self.assertEqual(modules_home(project, os.path.join(tmp, "local")), home)  # stable per project


if __name__ == "__main__":
    unittest.main()
