# Security

Universal SDK (`usdk`) installs other people's code on your machine, so a security problem in it is
the most important kind of bug.

## Report a vulnerability

Please report it privately, not in a public issue: use
[Report a vulnerability](https://github.com/Harakumo/universal-sdk/security/advisories/new) on this
repository's Security tab. Say which version you ran (`usdk --version`), what you did, what
happened and what you expected. A small project that reproduces the problem helps most.

usdk is a small project, so a first answer can take a few days. Fixes go into the latest release
only.

## What usdk protects against

- **A hostile project.** Lock files and `usdk.toml` arrive with a cloned repository and are treated
  as untrusted input. usdk checks every path, name, version and hash it reads from them, so that a
  cloned repository cannot point it outside the project or switch a protection off: package folders
  must be inside `node_modules`, `[project]` folders must be inside the project, and names, versions
  and hashes may only hold the characters their registry allows. Links that a repository ships in
  place of usdk's own files are removed, never followed.
- **Code in a project you only want to install.** None of it runs while usdk reads the project. npm
  runs with git switched off, because an `.npmrc` can name any program as its git (npm before 11.9 has
  no such switch; there usdk makes it use the real git). uv runs in a way that lets it start no other
  program, so neither the project's build code nor a Python in a `.venv` that came along can run.
  Where uv would need that code, usdk stops and says so.
- **Known-bad packages.** Before anything downloads, every locked version is looked up in
  [OSV](https://osv.dev). Known malware is always blocked, and `[security] ignore` does not apply
  to it. A package from npm's registry must have the address of the name and version it is looked up
  as, so a lock file cannot pass one package off as another. Advisories at or above
  `[security] block` (default `critical`) stop the install. Only
  `--allow-vulnerable`, typed by a person, overrides a block. The lookup can only be skipped from
  your own environment (`USDK_OSV=off`), never from a project file.
- **Tampered downloads.** Every download is checked against the hash in the lock file, and archive
  paths are checked so that nothing unpacks outside its package.
- **Install scripts.** They do not run unless you allow-list the package (`[install] allow-scripts`
  or `--allow-scripts`). An allowed script runs inside the macOS sandbox with no network, with
  writes limited to the package's folder and the temporary folders, and without being able to open
  apps or URLs, send Apple events or start background jobs. If the sandbox is not available, the
  script is not run.
- **Agents.** An AI agent that uses `usdk mcp` gets the same checks and cannot override a block: the
  MCP server has no way to pass `--allow-vulnerable`.

## What it does not protect against yet

- A vulnerability or malware that OSV does not know about. If OSV cannot be reached, the install
  goes on and says `NOT CHECKED`.
- What packages from another host than npm's own registry contain. OSV knows them by name only, and
  usdk says how many there are.
- An allowed install script reading your files: the sandbox limits writes and the network, not
  reads.
- A forged provenance attestation: usdk confirms that one exists and matches the file's digest, but
  does not verify Sigstore signatures yet.
- A `requirements.txt` without hashes: usdk then trusts the digests PyPI serves.
- What your project's own code and its dependencies do when you run them.

## How much review it has had

In November 2026 the riskiest code (paths that come from lock files, archive unpacking, garbage
collection, `dedupe`, the sandbox, rollback and the MCP server) had one focused review, which found
and fixed seven problems. usdk has not had an independent security audit.

In December 2026 a second review covered upgrades, rollback and what happens when a project is read.
It found five security problems, all fixed in 0.2.2. **Versions 0.2.0 and 0.2.1 have them, so update:**

- Code in a cloned project could run during `usdk install`, for example from a file named `venv.py`.
- A lock file could pass one package off as another, so that a known-bad one was not blocked.
- A failed `usdk upgrade` in a blocked project installed the blocked packages while rolling back.
- A project could ship links that made usdk overwrite a file elsewhere on the disk.
- A lock file could put its own text, such as a command to run, into usdk's messages.

`bench/upgrade_gate.py` checks each of them.

## A test project that is vulnerable on purpose

`test-projects/bad-app` pins package versions with critical advisories so that the tests can prove
usdk refuses them. Dependency scanners will flag it, and that is expected. Do not install it outside
a test.
