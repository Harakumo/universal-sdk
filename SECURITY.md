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
  and hashes may only hold the characters their registry allows.
- **Known-bad packages.** Before anything downloads, every locked version is looked up in
  [OSV](https://osv.dev). Known malware is always blocked, and `[security] ignore` does not apply
  to it. Advisories at or above `[security] block` (default `critical`) stop the install. Only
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

## A test project that is vulnerable on purpose

`test-projects/bad-app` pins package versions with critical advisories so that the tests can prove
usdk refuses them. Dependency scanners will flag it, and that is expected. Do not install it outside
a test.
