#!/usr/bin/env python3
"""Clone-aware size of folders on APFS: what `du` says vs the bytes really used by each folder.

    python3 bench/clone_size.py DIR [DIR ...]

For every regular file (symlinks are not followed, hard links count once) it reports the logical
size, the allocated size (what `du` counts) and the private size: the blocks no APFS clone shares
(getattrlist ATTR_CMNEXT_PRIVATESIZE). The private total is what deleting that folder would free.
"""
import ctypes
import os
import stat
import struct
import sys

_libc = ctypes.CDLL("libc.dylib", use_errno=True)


class _AttrList(ctypes.Structure):
    _fields_ = [("bitmapcount", ctypes.c_ushort), ("reserved", ctypes.c_ushort), ("commonattr", ctypes.c_uint),
                ("volattr", ctypes.c_uint), ("dirattr", ctypes.c_uint), ("fileattr", ctypes.c_uint),
                ("forkattr", ctypes.c_uint)]


def private_bytes(path):
    """Bytes of a file NOT shared with any APFS clone, or None if the volume can't tell."""
    attrs = _AttrList(5, 0, 0, 0, 0, 0, 0x8)  # forkattr read as ATTR_CMNEXT_*: PRIVATESIZE
    buf = ctypes.create_string_buffer(64)
    if _libc.getattrlist(os.fsencode(path), ctypes.byref(attrs), buf, 64, 0x1 | 0x20) != 0:  # NOFOLLOW | CMN_EXTENDED
        return None
    return struct.unpack_from("<Iq", buf.raw, 0)[1]


def measure(root):
    files = logical = allocated = private = 0
    seen = set()
    for dirpath, _dirs, names in os.walk(root):  # symlinked folders are never followed
        for name in names:
            path = os.path.join(dirpath, name)
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            files += 1
            logical += st.st_size
            alloc = st.st_blocks * 512
            allocated += alloc
            own = private_bytes(path)
            private += alloc if own is None else min(own, alloc)
    return files, logical, allocated, private


def main():
    print(f"{'folder':<48} {'files':>8} {'logical':>10} {'du':>10} {'private':>10}")
    for root in sys.argv[1:]:
        files, logical, allocated, private = measure(root)
        mb = lambda b: f"{b / 1e6:,.0f} MB"
        print(f"{root[-48:]:<48} {files:>8,} {mb(logical):>10} {mb(allocated):>10} {mb(private):>10}")


if __name__ == "__main__":
    main()
