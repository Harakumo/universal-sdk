# Phase 0 benchmark (2026-11-27 13:16)

Apple M3 Max, macOS 26.5.1. node v22.17.0, npm 11.17.0, pnpm 9.8.0, uv 0.11.8 (Homebrew 2026-04-27 aarch64-apple-darwin), Python 3.13.12 (pip 26.0), usdk 0.1.0. Rounds: 3.

Projects, installed in this order on a fresh volume per setup: `next-app`, `expo-app`, `project-a`, `next-app-copy`.

## Real disk used by dependencies

Read from the volume itself, so APFS clones are counted once. Includes each tool's cache or store.

| Setup | next-app | expo-app | project-a | next-app-copy | Total |
|---|---:|---:|---:|---:|---:|
| npm + pip | 614 MB | +470 MB | +51 MB | +504 MB | **1.64 GB** |
| pnpm + uv | 496 MB | +332 MB | +31 MB | +13 MB | **872 MB** |
| Universal SDK (ours) | 500 MB | +326 MB | +34 MB | +12 MB | **871 MB** |
| usdk in Rust (ours) | 508 MB | +332 MB | +34 MB | +8 MB | **882 MB** |

## What `du` says vs what is really used

`du` (and Finder) count every clone as a full copy, so clone-based tools look much bigger than they are.

| Setup | next-app node_modules | next-app .venv | everything (du) | everything (real) |
|---|---:|---:|---:|---:|
| npm + pip | 487 MB | 0 MB | 1.60 GB | 1.64 GB |
| pnpm + uv | 476 MB | 0 MB | 2.13 GB | 872 MB |
| Universal SDK (ours) | 486 MB | 0 MB | 2.17 GB | 871 MB |
| usdk in Rust (ours) | 486 MB | 0 MB | 2.99 GB | 882 MB |

## Install time (wall clock, JS + Python)

`next-app` starts with an empty cache; later projects can reuse what earlier installs downloaded.

| Setup | next-app | expo-app | project-a | next-app-copy | Total |
|---|---:|---:|---:|---:|---:|
| npm + pip | 4.9 + 0.0 s | 6.4 + 0.0 s | 0.8 + 0.0 s | 6.9 + 0.0 s | **19.0 s** |
| pnpm + uv | 15.9 + 0.0 s | 25.0 + 0.0 s | 0.9 + 0.0 s | 6.7 + 0.0 s | **48.4 s** |
| Universal SDK (ours) | 11.6 + 0.0 s | 16.3 + 0.0 s | 0.6 + 0.0 s | 4.5 + 0.0 s | **32.9 s** |
| usdk in Rust (ours) | 14.6 + 0.0 s | 21.8 + 0.0 s | 0.6 + 0.0 s | 3.6 + 0.0 s | **40.6 s** |

## Does everything still run?

Test projects: the checks in their `bench.json` (tests, build, dev server, API server). Real projects: import every direct JS dependency and every installed Python module; ❌ marks anything that fails here but works with npm + pip (some packages can't be imported outside their app with any tool).

| Setup | next-app | expo-app | project-a | next-app-copy |
|---|---:|---:|---:|---:|
| npm + pip | 2/2 ✅ | 1/1 ✅ | 3/3 ✅ | 2/2 ✅ |
| pnpm + uv | 2/2 ✅ | 1/1 ✅ | 3/3 ✅ | 2/2 ✅ |
| Universal SDK (ours) | 2/2 ✅ | 1/1 ✅ | 3/3 ✅ | 2/2 ✅ |
| usdk in Rust (ours) | 2/2 ✅ | 1/1 ✅ | 3/3 ✅ | 2/2 ✅ |
