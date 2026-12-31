"""Which wheels can this Python use?

A wheel's filename ends with three "tags", for example
    numpy-2.5.5-cp313-cp313-macosx_14_0_arm64.whl
      python tag   cp313              built for CPython 3.13
      ABI tag      cp313              uses CPython 3.13's C interface
      platform tag macosx_14_0_arm64  needs macOS 14+ on Apple Silicon
Pure-Python wheels say py3-none-any: any Python 3, no C code, any platform.

We list every tag this interpreter accepts, best first (the same order pip and uv
use), and choose the wheel whose best tag comes earliest in that list.
"""
from .util import UsdkError


def platform_tags(info):
    plat, machine = info["platform"], info["machine"]
    if plat.startswith("macosx"):
        arch = "arm64" if machine == "arm64" else "x86_64"
        formats = ["arm64", "universal2"] if arch == "arm64" else ["x86_64", "intel", "fat64", "fat32", "universal2", "universal"]
        parts = (info.get("mac_ver") or "11.0").split(".")
        major, minor = int(parts[0]), int(parts[1]) if len(parts) > 1 else 0
        tags = []
        if major >= 11:  # since macOS 11 every yearly release bumps the major version
            for version in range(major, 10, -1):
                tags += [f"macosx_{version}_0_{fmt}" for fmt in formats]
            minor = 16
        for version in range(minor, 3, -1):  # the macOS 10.x years
            tags += [f"macosx_10_{version}_{fmt}" for fmt in (formats if arch == "x86_64" else ["universal2"])]
        return tags
    if plat.startswith("linux"):
        tags = []
        if info.get("glibc"):
            gmajor, gminor = (int(x) for x in info["glibc"].split(".")[:2])
            lowest = 5 if machine in ("x86_64", "i686") else 17
            for version in range(gminor, lowest - 1, -1):
                tags.append(f"manylinux_{gmajor}_{version}_{machine}")
                legacy = {17: "manylinux2014", 12: "manylinux2010", 5: "manylinux1"}.get(version)
                if legacy and gmajor == 2:
                    tags.append(f"{legacy}_{machine}")
        tags.append(f"linux_{machine}")
        return tags
    raise UsdkError(f"platform {plat} is not supported by the prototype")


def supported_tags(info):
    if info["impl"] != "cpython":
        raise UsdkError(f"only CPython is supported by the prototype (found {info['impl']})")
    major, minor = info["version"]
    interp = f"cp{major}{minor}"
    free_threaded = info.get("gil_disabled", False)
    plats = platform_tags(info)
    tags = [f"{interp}-{interp}{'t' if free_threaded else ''}-{p}" for p in plats]
    if not free_threaded:
        tags += [f"{interp}-abi3-{p}" for p in plats]  # "stable ABI": one build for many versions
    tags += [f"{interp}-none-{p}" for p in plats]
    if not free_threaded:
        for older in range(minor - 1, 1, -1):
            tags += [f"cp{major}{older}-abi3-{p}" for p in plats]
    py_versions = [f"py{major}{minor}", f"py{major}"] + [f"py{major}{m}" for m in range(minor - 1, -1, -1)]
    for version in py_versions:
        tags += [f"{version}-none-{p}" for p in plats]
    tags.append(f"{interp}-none-any")
    tags += [f"{version}-none-any" for version in py_versions]
    return tags


def ranking(info):
    """Map each accepted tag to its position (lower is better)."""
    return {tag: i for i, tag in reversed(list(enumerate(supported_tags(info))))}


def wheel_rank(filename, rank):
    """Best (lowest) rank of a wheel file for this interpreter, or None if unusable."""
    parts = filename[: -len(".whl")].split("-")
    if len(parts) not in (5, 6):
        return None
    pys, abis, plats = parts[-3].split("."), parts[-2].split("."), parts[-1].split(".")
    found = [rank[t] for t in (f"{p}-{a}-{x}" for p in pys for a in abis for x in plats) if t in rank]
    return min(found) if found else None
