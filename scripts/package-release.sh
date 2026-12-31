#!/bin/sh
# Build usdk for this Mac and pack it the way install.sh expects:
#
#   dist/usdk-<target>.tar.gz          usdk, README.md, LICENSE-MIT, LICENSE-APACHE
#   dist/usdk-<target>.tar.gz.sha256   the archive's SHA-256, in shasum's format
#
# Upload both files to a GitHub release. To try them before releasing:
#
#   USDK_DOWNLOAD_BASE="file://$PWD/dist" USDK_INSTALL_DIR="$PWD/dist/try" sh install.sh
set -eu

cd "$(dirname "$0")/.."

# Rust records source paths for its error messages. Shorten them, so the public binary does not
# carry this Mac's folder names, and stop if any are left.
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=~ --remap-path-prefix=$(pwd -P)=."
export RUSTFLAGS
cargo build --release --locked
if grep -qaF "$HOME" target/release/usdk; then
    echo "package-release.sh: the binary still contains $HOME; not packed" >&2
    exit 1
fi

target=$(rustc -vV | awk '/^host:/ { print $2 }')
asset="usdk-$target.tar.gz"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp target/release/usdk README.md LICENSE-MIT LICENSE-APACHE "$stage/"
mkdir -p dist
# Owner 0 and no names, or tar stores the account name of whoever packs the release.
COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --numeric-owner -czf "dist/$asset" -C "$stage" \
    usdk README.md LICENSE-MIT LICENSE-APACHE
(cd dist && shasum -a 256 "$asset" >"$asset.sha256")

ls -l "dist/$asset"
cat "dist/$asset.sha256"
