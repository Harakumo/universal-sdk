# Universal SDK

One package store per machine for JavaScript and Python. The command is `usdk`. Every package version
is saved once, by the hash of its contents, and cloned into your projects instead of copied. One lock
file (`usdk.lock`) covers both ecosystems, every install is checked for known vulnerabilities and
malware before anything downloads, and AI agents can drive it over MCP.

[Product page](https://harakumo.github.io/universal-sdk/) · [The same page as a Claude artifact](https://claude.ai/artifact/WaFQVUPqUzeea1jsjrL3ru)

usdk builds on the existing tools instead of replacing them. Dependencies stay in `package.json` and
`pyproject.toml`, packages come straight from the npm registry and PyPI, and `node_modules` and
`.venv` keep their usual layout, so bundlers, editors and test runners work unchanged.

**Status: early (version 0.2.2), macOS only.** usdk installs and runs real Next.js, Expo, Vite and
FastAPI + PyTorch projects. Its riskiest code has been reviewed twice, but not by an independent
auditor. Read [Known limits](#known-limits) before you rely on it.

## Why

Normally every project gets its own full copy of every dependency. With usdk, a second project that
uses the same packages costs almost nothing:

| Measured on an M3 Max with macOS 26 ([the full run](bench/results/verify-20261128.md)) | Disk really used |
|---|---:|
| A Next.js 16 app, first install | 508 MB |
| A second copy of that app | +8 MB |
| A FastAPI + PyTorch project, first install | 666 MB |
| A second copy of that project | +7 MB |

Finder and `du` count every clone as a full copy, so they overstate what a project uses;
`bench/clone_size.py` measures what a folder really takes.

## Install

usdk needs macOS on an APFS disk, which every current Mac has. The ready-made binary is for Apple
silicon:

```bash
curl -fsSL https://raw.githubusercontent.com/Harakumo/universal-sdk/main/install.sh | sh
```

The script downloads the latest release, checks its SHA-256 and puts `usdk` in `~/.local/bin`. It
asks for no password and changes no shell settings. You can [read it first](install.sh).

To build it yourself you need a recent stable Rust (usdk is developed with 1.100). Intel Macs have
to take this route, and usdk has not been tested on them.

```bash
cargo install --git https://github.com/Harakumo/universal-sdk usdk
```

## Use

In a project that has a `package-lock.json`, a pinned `requirements.txt`, a `pyproject.toml` or a
`uv.lock`:

```bash
usdk install
```

| Command | What it does |
|---|---|
| `usdk install [dir]` | Installs JavaScript and Python packages from the store. Uses `usdk.lock` if there is one, and checks OSV before downloading |
| `usdk lock` · `usdk export` | Writes one `usdk.lock` for both ecosystems · writes a `requirements.txt` back out of it |
| `usdk add <pkg>` · `usdk remove <pkg>` | Changes a dependency. An `add` that gets blocked changes nothing; a `remove` stays, even if something else is blocked |
| `usdk upgrade <pkg> --test "npm test"` | Upgrades packages, also those that only other packages bring in, and puts everything back if the install or the tests fail |
| `usdk audit` · `usdk why <pkg>` | Advisories, malware, provenance and look-alike names · the chain that pulls a package in |
| `usdk mcp` | An MCP server for AI agents: install, add, remove, upgrade, audit, why, lock |
| `usdk shims install` | Makes `npm install` and `pip install -r requirements.txt` go through usdk; other npm and pip commands reach the real tools |
| `usdk dedupe <dirs> [--dry-run]` | Turns identical files in Pods, Gradle caches or build folders into APFS clones |
| `usdk store` · `usdk gc` | Store statistics · deletes what no project uses |

Every command takes `--json`. The store lives in `~/.usdk/store/v1`; set `USDK_STORE` to move it.

Installing from a lock file needs only usdk, plus a Python interpreter for Python projects. Commands
that choose versions (`lock`, `add`, `remove`, `upgrade`, and reading `pyproject.toml`, `uv.lock` or
`yarn.lock`) call npm and uv, so those have to be installed for them.

Settings go in an optional `usdk.toml` next to your manifests:

```toml
[project]
js = "web"              # where package.json is (default: the project folder)
python = "api"          # where requirements.txt or pyproject.toml is
python-version = "3.13"

[install]
allow-scripts = ["esbuild"]   # run these packages' install scripts, inside the sandbox

[security]
block = "critical"            # or high, moderate, low, none (malware is always blocked)
ignore = []                   # advisory IDs you have reviewed
```

## AI agents

`usdk mcp` is an MCP server that speaks over standard input and output. Register it with any MCP
client; most take an entry like this:

```json
{ "mcpServers": { "usdk": { "command": "usdk", "args": ["mcp"] } } }
```

An agent can install, add, remove, upgrade (with automatic rollback when the tests fail), audit and
ask why a package is there. It cannot override a security block: that takes `--allow-vulnerable`,
typed by a person.

## Security

- **Checked before download.** Every locked version is looked up in [OSV](https://osv.dev) first.
  Known malware is always blocked. Advisories at or above `[security] block` (default `critical`)
  stop the install; lower ones are listed. usdk then prints the command that fixes it, or names what
  holds the package back. If OSV cannot be reached, the install goes on and says `NOT CHECKED`.
- **Verified downloads.** Every download is checked against the hash in the lock file.
- **Install scripts are off.** A package's install script runs only if you allow-list the package,
  and then inside the macOS sandbox, with no network and with writes limited to the package's folder
  and the temporary folders.
- **Projects are untrusted input.** Lock files and `usdk.toml` arrive with a cloned repository, so
  usdk checks what it reads from them: nothing there may reach outside the project or switch a
  protection off, and none of the project's code runs while usdk reads it.

How to report a vulnerability, and what has and has not been reviewed: [SECURITY.md](SECURITY.md).

## What has been tested

Results are in [bench/results/verify-20261128.md](bench/results/verify-20261128.md), with an earlier
comparison against npm and pnpm in [bench/results/phase1.md](bench/results/phase1.md).

- A Next.js 16 app, an Expo SDK 58 app and a Vite + React app install from the store and pass their
  checks (build, tests, dev server) unchanged.
- A FastAPI + PyTorch project runs, and a second project shares the same copy of PyTorch.
- A repository with Next.js in `web/` and FastAPI in `api/` installs with one command from one
  `usdk.lock`.
- A project that pins versions with critical advisories is refused before anything downloads.
- A scripted agent adds, upgrades and rolls back a dependency through `usdk mcp` with no human steps.
- A blocked project is told a command that works, a failed change puts the same files back, and nothing
  in a hostile project runs while usdk reads it: 30 checks in `bench/upgrade_gate.py`.
- The Expo app builds for iOS and Android with its JavaScript from the store
  ([details](docs/phase6-results.md)).

All but the last were run on 0.2.2 on Dec 31, 2026; the sizes and times above are from the Nov 28 run.
The mobile builds were last run on Nov 27, on an earlier build.

## Known limits

**Platform**

- macOS on APFS only: no Linux, no Windows. Developed and tested on Apple silicon, untested on
  Intel Macs.

**JavaScript**

- Reads `package-lock.json`. `yarn.lock` is converted with npm, and `pnpm-lock.yaml` is not read:
  npm resolves again within the ranges in `package.json`.
- No npm workspaces, and no git or file dependencies.
- A first install into an empty store is slower than npm (14.6 s against 4.9 s for the Next.js test
  app). Installs from a filled store are the fast case (0.8 s for the 425-package Expo app).

**Python**

- Wheels only: a package that has to be built from source is refused.
- Dependencies that only a project's own build code knows (`dynamic` in `pyproject.toml`) are not
  read, because that would run the code. A `requirements.txt` next to it is used instead.
- A `requirements.txt` without hashes is trusted to the digests PyPI serves, with no warning.
- The Hugging Face model cache is not shared.

**Security**

- Provenance checks confirm that an attestation exists and matches the file's digest. Sigstore
  signatures are not verified yet.
- The sandbox for install scripts limits writes and the network, not reads.
- `usdk upgrade --test` has no time limit, and stopping `add` or `upgrade` with Ctrl-C can leave
  changed manifests behind.
- Two focused reviews, no independent audit.

**Mobile**

- CocoaPods, Gradle artifacts and Swift packages do not come from the store. `usdk dedupe` can
  share identical files between projects afterwards.

**Other**

- usdk does not choose versions itself: npm and uv do, and usdk records the result in `usdk.lock`.
- There is no `--offline` flag yet.

## How it works

1. **One store per machine.** Every file is saved under the SHA-256 of its bytes, so identical bytes
   are stored once, whichever package, version or project they come from. Each package is also laid
   out once as a ready-made folder.
2. **Existing lock files.** `package-lock.json` already says which folder every package goes in, with
   its tarball address and integrity hash; a pinned `requirements.txt` does the same for Python
   wheels. Downloads come straight from registry.npmjs.org and PyPI and are checked against the
   locked hash.
3. **Clones instead of copies.** Projects get APFS clones: separate files that share disk blocks
   until one of them changes. Where clones are not available usdk falls back to hard links, then to
   copies. `node_modules` keeps npm's layout, so tools that expect it keep working.
4. **Python.** usdk picks the right wheel for your Python, OS and CPU from its filename tags, places
   its files in `.venv/lib/pythonX.Y/site-packages` and writes launchers such as `.venv/bin/uvicorn`.

The design, with the decisions behind it: [docs/spec.md](docs/spec.md).

## What's in this repository

| Path | What it is |
|---|---|
| `crates/usdk/` | The tool, in Rust |
| `prototype/usdk/`, `usdk` | The first prototype, in plain Python, and its launcher (`./usdk install <project>`). It stays as the reference for behaviour |
| `docs/spec.md` | The design: commands, lock format, store layout and decisions |
| `test-projects/` | The apps the checks run against. `bad-app` pins vulnerable versions on purpose: never install it outside a test |
| `bench/` | The benchmark (`run_bench.py`), the agent check (`agent_gate.py`), the upgrade and hostile-project checks (`upgrade_gate.py`), clone-aware sizes (`clone_size.py`) and recorded results |
| `site/` | The source of the [product page](https://harakumo.github.io/universal-sdk/), published with GitHub Pages |
| `install.sh`, `scripts/package-release.sh` | The installer, and the script that builds the release archive it downloads |

## Running the benchmark

Run it with Python 3.13, which the test projects' pinned requirements were compiled for:

```bash
python3.13 bench/run_bench.py
```

For each setup it compares, it creates a fresh APFS volume (a sparse disk image under `bench/.work/`,
deleted afterwards), points every tool's cache at that volume, installs the test projects one after
another and reads the volume's used space after each, which counts clones once. Then it runs each
project's checks from its `bench.json`. It needs several GB of free disk. To measure your own
projects:

```bash
python3.13 bench/run_bench.py --projects ~/code/app-one ~/code/app-two
```

Each project needs a `package-lock.json`, a pinned `requirements.txt`, or both.

## Contributing

How to build, test and send changes: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of the [Apache License 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.
