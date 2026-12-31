# Phase 0 benchmark (2026-11-25 08:53)

Apple M3 Max, macOS 26.5.1. node v22.17.0, npm 11.17.0, pnpm 9.8.0, uv 0.11.8 (Homebrew 2026-04-27 aarch64-apple-darwin), Python 3.13.12 (pip 26.0), usdk 0.1.0. Rounds: 3.

Projects, installed in this order on a fresh volume per setup: `project-a`, `project-b`, `project-a-copy`.

## Real disk used by dependencies

Read from the volume itself, so APFS clones are counted once. Includes each tool's cache or store.

| Setup | project-a | project-b | project-a-copy | Total |
|---|---:|---:|---:|---:|
| npm + pip | 155 MB | +259 MB | +126 MB | **540 MB** |
| pnpm + uv | 102 MB | +82 MB | +2 MB | **185 MB** |
| Universal SDK (ours) | 90 MB | +79 MB | +1 MB | **170 MB** |

## What `du` says vs what is really used

`du` (and Finder) count every clone as a full copy, so clone-based tools look much bigger than they are.

| Setup | project-a node_modules | project-a .venv | everything (du) | everything (real) |
|---|---:|---:|---:|---:|
| npm + pip | 41 MB | 83 MB | 528 MB | 540 MB |
| pnpm + uv | 41 MB | 43 MB | 503 MB | 185 MB |
| Universal SDK (ours) | 44 MB | 43 MB | 499 MB | 170 MB |

## Install time (wall clock, JS + Python)

`project-a` starts with an empty cache; later projects can reuse what earlier installs downloaded.

| Setup | project-a | project-b | project-a-copy | Total |
|---|---:|---:|---:|---:|
| npm + pip | 0.7 + 5.6 s | 1.1 + 7.8 s | 0.4 + 4.4 s | **19.8 s** |
| pnpm + uv | 0.8 + 0.7 s | 1.6 + 0.7 s | 0.3 + 0.2 s | **4.4 s** |
| Universal SDK (ours) | 0.8 + 1.1 s | 1.6 + 1.4 s | 0.2 + 0.4 s | **5.4 s** |

## Does everything still run?

Checks from each project's `bench.json`: unit tests, production build, dev server, Python tests, API server.

| Setup | project-a | project-b | project-a-copy |
|---|---:|---:|---:|
| npm + pip | 5/5 ✅ | 5/5 ✅ | 5/5 ✅ |
| pnpm + uv | 5/5 ✅ | 5/5 ✅ | 5/5 ✅ |
| Universal SDK (ours) | 5/5 ✅ | 5/5 ✅ | 5/5 ✅ |
