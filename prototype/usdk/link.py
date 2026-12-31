"""Put store files inside a project without copying their bytes.

Three ways to have the same bytes in two places:
  clone     APFS copy-on-write clone (macOS). Two separate files that share disk
            blocks; editing one copies only the changed blocks, so the store stays safe.
  hardlink  Two names for the *same* file (inode). No extra space and works on any
            Unix filesystem, but an in-place edit would change it in every project,
            which is why the store keeps its files read-only.
  copy      A plain copy: the fallback when the other two are not possible
            (for example, the store and the project are on different disks).
"""
import ctypes
import errno
import os
import shutil
import sys
import tempfile

_clonefile = None
if sys.platform == "darwin":
    try:
        _libc = ctypes.CDLL(None, use_errno=True)
        _clonefile = _libc.clonefile  # int clonefile(const char *src, const char *dst, uint32_t flags)
        _clonefile.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32)
        _clonefile.restype = ctypes.c_int
    except (OSError, AttributeError):
        _clonefile = None

FILE_MODE = {False: 0o644, True: 0o755}
ORDER = {
    "auto": ["clone", "hardlink", "copy"],
    "clone": ["clone", "hardlink", "copy"],
    "hardlink": ["hardlink", "copy"],
    "copy": ["copy"],
}


def clonefile(src, dst):
    if _clonefile is None:
        raise OSError(errno.ENOTSUP, "clonefile() is not available on this system")
    if _clonefile(os.fsencode(src), os.fsencode(dst), 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), dst)


class Linker:
    def __init__(self, mode="auto"):
        self.requested = mode
        self.method = None  # decided once by choose()

    def choose(self, store, target_dir):
        """Try each method once with a real file and keep the first one that works."""
        if self.method:
            return self.method
        fd, probe = tempfile.mkstemp(dir=store.tmp_dir)
        os.close(fd)
        target = os.path.join(target_dir, ".usdk-link-probe")
        try:
            for method in ORDER[self.requested]:
                try:
                    if os.path.lexists(target):
                        os.unlink(target)
                    self._place(method, probe, target, False)
                    self.method = method
                    break
                except OSError:
                    continue
        finally:
            for path in (probe, target):
                if os.path.lexists(path):
                    os.unlink(path)
        return self.method

    @staticmethod
    def _place(method, src, dst, executable):
        if method == "clone":
            clonefile(src, dst)
            os.chmod(dst, FILE_MODE[executable])  # a clone is a private file: make it writable
        elif method == "hardlink":
            os.link(src, dst)  # shares the store's read-only inode
        else:
            shutil.copyfile(src, dst)
            os.chmod(dst, FILE_MODE[executable])

    def place(self, src, dst, executable):
        try:
            self._place(self.method, src, dst, executable)
        except FileExistsError:
            os.unlink(dst)  # two packages ship the same path: the last one wins, as with pip
            self._place(self.method, src, dst, executable)
        except OSError as exc:
            if exc.errno != errno.EMLINK:  # too many links to one inode (ext4 caps at 65,000)
                raise
            self._place("copy", src, dst, executable)
