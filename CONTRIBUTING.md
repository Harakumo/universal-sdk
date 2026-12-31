# Contributing to Universal SDK

Universal SDK (`usdk`) is young. The most useful contributions right now are bug reports that come
with a project reproducing the problem, and fixes that come with a test.

## Report a bug

Open an issue with the usdk version (`usdk --version`), your macOS version, the command you ran and
what it printed (add `--json` if you can). If the bug depends on a project, the smallest
`package.json` or `requirements.txt` and lock file that show it are ideal.

Security problems go through a private report instead: see [SECURITY.md](SECURITY.md).

## Build and test

You need a Mac, a recent stable Rust (usdk is developed with 1.100) and Python 3.

```bash
cargo build --release
```

```bash
cargo test --release
```

```bash
python3 -m unittest discover -s prototype/tests
```

A pull request must leave these two silent:

```bash
cargo fmt --all --check
```

```bash
cargo clippy --release -- -D warnings
```

## What lives where

| Path | What it is |
|---|---|
| `crates/usdk/` | The tool, in Rust |
| `prototype/usdk/` | The first prototype, in plain Python (standard library only). It stays as the reference for behaviour |
| `test-projects/` | Small real apps that the checks install and run |
| `bench/` | The benchmark and the scripted checks; results are in `bench/results/` |
| `docs/spec.md` | The design: commands, lock format, store layout and the decisions behind them |

## Rules that are easy to miss

- **Projects are untrusted input.** Lock files and `usdk.toml` arrive with a cloned repository, so
  every path, name, version and hash read from them is checked before it reaches the file system, a
  URL or a command line (`util::is_safe_rel`, `check_path` in `npm.rs`, `check_pin` in `pypi.rs`,
  `key_ok` in `store.rs`). A change that reads a new field from one of these files needs a test
  with a hostile value.
- **Nothing in a project file may switch a protection off.** The malware block, the sandbox for
  install scripts and the advisory lookup can only be relaxed by the person at the keyboard, through
  a flag or an environment variable.
- **`test-projects/bad-app` is vulnerable on purpose.** It pins versions with critical advisories
  so the tests can prove usdk refuses them. Don't install it outside a test, and don't update its
  versions.
- The benchmark creates disk images and needs several GB free. Most changes don't need it.

## License of contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
usdk by you, as defined in the Apache-2.0 license, shall be dual licensed as MIT OR Apache-2.0,
without any additional terms or conditions.
