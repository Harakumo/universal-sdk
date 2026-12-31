# Universal SDK: v1 spec (draft)

Draft, Nov 25, 2026; updated Nov 27 with what is built. Covers Phases 1–6: JavaScript and Python on macOS and Linux. The tool is called `usdk`
(Universal SDK). Phase 0 evidence: a second checkout of a project cost 1 MB instead of 126 MB,
and all 45 run checks passed on store-linked installs.

## What v1 is

One tool that installs a project's JS and Python dependencies from **one content-addressed store per
machine**, linking them into projects instead of copying them. It reads the lockfiles projects already have,
downloads straight from npm and PyPI, and produces a normal `node_modules` and a normal `.venv`.

## Principles

1. **Invisible to existing tools.** `node_modules` keeps npm's layout and `.venv` is a standard venv, so
   editors, bundlers, frameworks and test runners need no changes.
2. **Lockfile in, same versions out.** usdk never installs different versions than the lock says.
3. **The store is only a cache.** Projects hold clones or hard links, so deleting the store never breaks a
   project; it only means downloading again.
4. **Safe by default.** Every download is hash-checked, install scripts are off unless allowed, and nothing
   is ever written through a link into the store.
5. **Scriptable.** `--json` on every command, stable exit codes, and no prompts when there's no terminal.

## Commands

| Command | What it does | Phase | Built |
|---|---|---|---|
| `usdk install` | Install everything the lock pins, JS and Python, from the store (`usdk.lock` first, else each ecosystem's lock). Checks OSV before downloading. `--frozen` for CI is still to do. | 1–4 | ✅ |
| `usdk add <pkg>…` · `usdk remove <pkg>…` | `add react`, `add -D vitest`. npm resolves; usdk installs; manifests are restored if the install is blocked or fails (a `remove` stays if only something else is blocked). `add py:fastapi` is still to do. | 1, 5 | ✅ JS |
| `usdk lock` · `usdk export` | Write `usdk.lock` from npm and uv · write `requirements.txt` back out from it. | 3 | ✅ |
| `usdk store` · `usdk gc` | Store size and sharing stats · delete what no project uses. | 1 | ✅ |
| `usdk shims install\|uninstall` | Route `npm install` and `pip install -r requirements.txt` through usdk (later pnpm, yarn, uv pip). | 3 | ✅ |
| `usdk audit` | OSV advisories and malware, provenance coverage, look-alike and brand-new names. | 4 | ✅ |
| `usdk upgrade <pkg>… --test "<cmd>"` | Upgrade JS or Python packages, run the command, roll back automatically if it fails. A package that only others bring in moves as far as they allow, in the lock only. | 5 | ✅ |
| `usdk why <pkg>` | Which chain of dependencies brought a package in. | 5 | ✅ |
| `usdk mcp` | MCP server for agents: install, add, remove, upgrade, audit, why, lock. | 5 | ✅ |
| `usdk dedupe <dirs> [--dry-run]` | Turn identical files in Pods, Gradle caches or build folders into APFS clones. | 6 | ✅ |

Global flags: `--json`, `--store <dir>`. Install flags: `--link-mode auto|clone|hardlink|copy`, `--modules-dir`, `--only js|python`, `--python`, `--allow-scripts`, `--allow-vulnerable` (`--offline` is still to do).

Projects on a synced cloud drive (Dropbox, Google Drive, OneDrive and similar): usdk keeps `node_modules`
and `.venv` in `~/.usdk/projects/<name>-<id>/` and gives the project symlinks to them (`--modules-dir`,
automatic when the project is inside `~/Library/CloudStorage`). Measured on one such drive: 36 files to sync
instead of 18,016, and dependencies that the drive never evicts.

## Manifest and lock

**Decided (Nov 25, 2026): keep each ecosystem's manifest, and add one lock plus one small config.**

- **Dependencies stay in `package.json` and `pyproject.toml`** (or `requirements.in`). Many tools read them
  directly: React Native and Expo autolinking, ESLint, editors, Dependabot. A new manifest that replaced
  them would break those tools. usdk's `add`/`remove` edit these files for you.
- **`usdk.lock`** (TOML, written by usdk, committed to git) pins every JS and Python package in one file:
  version, source URL, hash, platform limits and, for JS, the exact folder in `node_modules`. Python
  packages list one wheel per platform, as `uv.lock` does, so a single lock serves Mac and Linux.
- **Until a project has `usdk.lock`**, usdk reads what's already there: `package-lock.json`,
  `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, or a pinned `requirements.txt`.
- **Resolving versions** is delegated in v1 to the ecosystems' own resolvers (npm's for JS, uv's for
  Python), and usdk records the result. Writing our own resolver can wait until speed demands it.
- **`usdk.toml`** is optional and holds cross-ecosystem settings only:

```toml
[project]
js = "web"               # folder with package.json (default ".")
python = "api"           # folder with pyproject.toml or requirements.in
python-version = "3.12"

[install]
link-mode = "auto"       # clone on APFS/btrfs/XFS, else hard link, else copy
allow-scripts = ["esbuild"]   # these install scripts run in a sandbox; all others are skipped
```

## Store layout

```text
~/.usdk/store/v1/              ($USDK_STORE overrides; one store per disk volume)
  files/ab/cdef…[-exec]        file contents, named by the hash of the bytes, read-only
  trees/<package-id>/          each package laid out once as clones of files/, so an install clones
                               a whole folder in one system call (closes the 2x Python gap with uv)
  index/npm/<integrity>.json   file list of each npm tarball
  index/pypi/<sha256>.json     file list of each wheel
  meta/                        cached registry metadata
  projects.json                projects using the store, so gc keeps exactly what they need
  tmp/                         staging area for atomic writes
```

- **Linking:** try clone, then hard link, then copy, once per install. Clones get normal permissions
  (safe to edit); hard links stay read-only.
- **One store per volume:** clones and hard links only work within a disk, so a project on an external
  drive gets a store on that drive.
- **Install steps:** read the lock → download and verify only what's missing → clone trees into
  `node_modules` and `.venv`, add `.bin` links and Python launchers → run allowed scripts in a sandbox
  (no network, writes only to their own folder) → register the project. Python bytecode compiles lazily,
  like uv; `--compile` restores pip's behavior.
- **`v1/` in the path** lets the format change later without breaking existing installs.

## Not in v1

Windows; npm workspaces and git dependencies (Phase 1 follow-up);
mobile (Pods, Gradle: Phase 6); a Yarn-PnP-style mode with no `node_modules` (maybe later, opt-in).

## Decisions

Decided:

- **Manifest** (Nov 25, 2026): dependencies stay in `package.json` and `pyproject.toml`; one `usdk.lock`
  covers both ecosystems, plus an optional `usdk.toml` for shared settings.
- **Resolver** (Nov 25, 2026): v1 delegates version resolution to npm (JS) and uv (Python) and records the
  result in `usdk.lock`. Installing from the lock needs neither tool; `add`, `remove` and `upgrade` call them.
  npm ships with Node, and uv is a single binary with a permissive license that we can bundle.
- **Build language** (Nov 25, 2026): Rust, shipped as one self-contained binary like uv. The Python
  prototype stays as the reference for behavior, and the Rust version must beat it on the same benchmark.
  Installing the Rust toolchain (rustup) takes about 1.5 GB.
- **License** (Nov 25, 2026): dual-licensed MIT OR Apache-2.0, like Rust and uv.
- **Security defaults** (Nov 27, 2026): every install looks up all locked versions in OSV first. Malware
  is always blocked; advisories at or above `[security] block` (default `critical`; also `high`,
  `moderate`, `low`, `none`) stop the install before anything downloads; lower ones are shown.
  `[security] ignore` lists reviewed advisory IDs; `--allow-vulnerable` overrides once. If OSV is
  unreachable the install goes on with a warning (offline work keeps working). Install scripts run only
  when allow-listed, inside the macOS sandbox. `add` and `upgrade` never leave a half-changed project.
- **A blocked project says how to get out** (Dec 31, 2026): the message, and `fix` in the JSON, give the
  exact `usdk upgrade` command, or name what holds the package back. A Windows-only advisory blocks like
  any other, because OSV has no reliable field for the platform.
- **Rolling back never installs** (Dec 31, 2026): during `add`, `remove` and `upgrade` the old
  `node_modules` and `.venv` wait in `.usdk/undo` and are moved back as they were, together with the
  manifests and locks. A project that was blocked before is as blocked, and as uninstalled, afterwards.
- **Projects are untrusted input** (Nov 28, 2026; extended Dec 31, 2026): lock files and usdk.toml
  arrive with a cloned repository, so nothing in them may reach outside the project or switch a
  protection off. Lock entries must be folders inside `node_modules`; `[project] js` and `python` must be folders inside the project;
  package names, versions and hashes may only hold the characters their registry allows; `[security]
  ignore` never applies to malware (only `--allow-vulnerable`, typed by a person, overrides a block, and
  the MCP server can't pass it), and the OSV lookup can only be skipped from the user's own environment
  (`USDK_OSV=off`), never from usdk.toml. Install scripts never run without a sandbox, and the sandbox also denies
  opening apps or URLs, Apple events and launchd jobs. No code of a project runs while usdk reads it:
  npm gets `--allow-git=none`, uv gets `--no-build` and a limit of no new processes (`uv.rs`; an upgrade
  needs one, so a limited trial run comes first), and Python always starts with `-I`. An npm address must
  belong to the name and version that were looked up, and what the store has counts only under the name
  it came in as. usdk removes links in place of its own files and never writes through them. `gc` takes
  the store exclusively; every other command holds it shared.
- **Name** (Nov 25, 2026): `usdk`, used for the command, the store (`~/.usdk/store`), `usdk.lock` and
  `usdk.toml`. It's free on crates.io and Homebrew. On npm and PyPI other projects hold `usdk` (npm: an
  "AI Agents SDK"), so those packages ship as `usdk-cli`, free on both, and still install the `usdk`
  command.
