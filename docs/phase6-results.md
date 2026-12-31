# Phase 6 gate run: a React Native app for iOS and Android from the store

Nov 27, 2026. Gate from the roadmap: **a React Native app builds for iOS and Android from the store.**

**Result:** both platforms build, twice (an app and a second copy of it), with every JavaScript dependency
cloned from the usdk store, and the copy's dependencies cost about 0.1 GB of disk instead of about 1.85 GB.
Native dependencies are not served by the store yet: CocoaPods and Gradle still download them into their
own caches, and `usdk dedupe` then shares the identical files between projects. Details below.

## Setup

| | |
|---|---|
| App | `test-projects/expo-app`: Expo SDK 58.1, React Native 0.88.1, new architecture, Hermes |
| Machine | Apple M3 Max, macOS 26.5, APFS |
| iOS | Xcode 26.6 (iOS 26.5 simulator SDK), CocoaPods 1.16.2, simulator Debug build, no code signing |
| Android | Android Studio's JDK 21.0.8, Gradle 9.4.1, platform 36, NDK 27.1.12297006, `assembleDebug` |
| JS | usdk 0.2.0 (`target/release/usdk install`), node 22.17 |

`app.json` got placeholder IDs (`dev.usdk.expoapp`) so `expo prebuild` runs without questions; the generated
`ios/` and `android/` folders and `build/` (logs, Xcode output) are gitignored. The second copy
(`test-projects/expo-app-copy`) was deleted after measuring, which freed 2.0 GB.

## What happened, step by step

| Step | Time | Result |
|---|---:|---|
| `usdk install` (452 packages, 342 downloaded) | 8.2 s | 19,498 files cloned from the store; OSV: 1 moderate advisory (minimatch), not blocking |
| `expo prebuild --platform all --no-install` | 2.2 s | `ios/` and `android/` generated |
| `pod install` | 66 s | 98 pods. The first try failed after 32 min: `repo.reactnative.dev` served a React Native tarball at 3.8 KB/s, then reset the connection; the retry ran at 4 MB/s |
| `xcodebuild` (Debug, simulator) | 55 s | **BUILD SUCCEEDED** (React Native's core comes prebuilt) |
| NDK 27.1 (`sdkmanager`) | 34 s | Gradle's automatic NDK install had failed after 52 min on the same slow network; installed with the SDK manager under the already-accepted license |
| `gradlew assembleDebug` | 90 s | **BUILD SUCCESSFUL**, 143.6 MB debug APK |
| **Second copy:** `usdk install` | 0.8 s | all 425 packages from the store, +7 MB of disk |
| `pod install` | 39 s | +1,487 MB of disk: Pods are full copies again |
| `usdk dedupe` over both `ios/Pods` | 2.4 s | 5,504 files (1.88 GB) became clones; free space +1,803 MB |
| `xcodebuild`, from the deduplicated Pods | 82 s | **BUILD SUCCEEDED** (ran alongside the Android build) |
| `gradlew assembleDebug` | 60 s | **BUILD SUCCESSFUL**, same APK size |
| `usdk dedupe` over both copies' build output | 3.8 s | 1,336 files became clones (Xcode output, Android output, Gradle output in node_modules); free space +1,857 MB |
| Incremental rebuilds after that dedupe | 10 s / 11 s | iOS succeeded with 4 compile and link steps (the full build ran 172); Android succeeded, 225 of 244 tasks up to date |

## Disk

Clone-aware sizes (`bench/clone_size.py`): "private" is what a folder doesn't share with any clone, i.e.
what deleting it would free. `du` and Finder count every clone as a full copy.

| Folder | `du` | Private, first app | Private, second copy |
|---|---:|---:|---:|
| `node_modules` (package files; their bytes live once in the store) | 331 MB | 0 MB | **0 MB** |
| `node_modules` (Gradle output written into packages) | — | 523 MB | 523 MB |
| `ios/Pods` | 1,519 MB | 102 MB | **102 MB** |
| Xcode build output | 1,557 MB | 1,073 MB | 1,088 MB |
| Android build output | 2,283 MB | 1,149 MB | 1,149 MB |

**What a second copy of the app costs**

| | Plain npm + CocoaPods | usdk |
|---|---:|---:|
| Dependencies only (`node_modules` + `Pods`) | ~1.85 GB (331 MB + 1,519 MB) | **~0.1 GB** (0 MB + 102 MB) |
| Including both native builds | ~6.5 GB (the copy's `du`: nothing shared) | **2.9 GB** (the copy's measured private size) |

One-time costs on the machine (not per project): `~/.gradle` grew from 3.3 to 6.5 GB, NDK 27.1 is 2.4 GB,
CocoaPods' own cache 1.1 GB, React Native's tarball cache 250 MB. Free space went from 33.0 GB before the
run to 14.2 GB after it, everything included.

## Checks

- **Dedupe changes nothing but disk use:** a record of every file's SHA-256, permissions, modification time
  and every symlink's target in both `ios/Pods` folders is identical before and after; a second run finds
  nothing to do; no temp files are left.
- **Deduplicated folders still build:** the second copy's full iOS build used the deduplicated Pods, and both
  incremental rebuilds after deduplicating build output succeeded.
- **The store is untouched by the builds:** Gradle writes 553 MB into package folders inside `node_modules`,
  but those are clones, so writes land in the project's own blocks. 400 random store files still match
  their SHA-256 names, and none are writable.
- `cargo test --release`: 20 tests pass, including three new dedupe tests.

## What we learned

1. **The store works for native builds.** Autolinking, codegen, CocoaPods' `use_native_modules` and the
   Gradle builds of React Native's and Expo's plugins all read `node_modules` clones without changes.
2. **Pods duplicate themselves.** One copy's 1.41 GB of Pods already holds 0.47 GB of duplicates (the same
   files in several xcframework slices), and CocoaPods keeps another full copy of every pod in its cache
   (1.1 GB; `dedupe` could share 1.11 GB of it, measured but not applied to your cache).
3. **Android builds write into `node_modules`.** Expect a few hundred MB of Gradle output per project inside
   package folders, with npm as well as with usdk.
4. **Downloads are the weak spot.** Both failures came from slow mirrors (a React Native tarball, the NDK),
   costing 32 and 52 minutes before failing; the builds themselves took one to two minutes.
5. **`dedupe` got three fixes from this run:** it never overwrites a file that changed after the scan, it
   reports only bytes that aren't shared yet (so a second run reports nothing), and it keeps the
   most-shared copy so a new folder joins blocks that are already shared (found when the CocoaPods cache was
   reported at 0.47 GB instead of 1.11 GB).
6. **Machine-wide build caches hold few duplicates.** `usdk dedupe --dry-run` on Nov 28 (files of 16 KB and
   up, nothing changed): 3% duplicate bytes in `~/.gradle/caches` (0.08 of 2.53 GB) and 11% in Xcode's
   DerivedData (0.70 of 6.46 GB, 0.59 GB of it not shared yet), against a third of one app's Pods (point 2).
   That is why per-project folders come first.

## Not done yet

- Native dependencies from the store: Pods installed from the store by their `Podfile.lock` checksums
  (which would also drop CocoaPods' cache copy), Gradle artifacts, SwiftPM.
- Running the apps in a simulator and an emulator (this run only builds), and Release builds (skipped to
  save disk; Release also bundles the JS with Metro, already checked in Phase 1).
- Downloads owned by usdk with resume and retries for React Native's tarballs and similar artifacts.
