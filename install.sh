#!/bin/sh
# Install usdk on a Mac.
#
#   curl -fsSL https://raw.githubusercontent.com/Harakumo/universal-sdk/main/install.sh | sh
#
# Downloads the release binary for this Mac from GitHub Releases, checks its SHA-256 against the
# checksum published next to it, and puts `usdk` in ~/.local/bin. It asks for no password, runs
# nothing as root and changes no shell settings.
#
# Settings (environment variables):
#   USDK_VERSION        a release tag such as v0.2.1 (default: the latest release)
#   USDK_INSTALL_DIR    where the binary goes (default: ~/.local/bin)
#   USDK_DOWNLOAD_BASE  download from this address instead of GitHub Releases: an https:// mirror,
#                       or a file:// folder to try a build before it is released
set -eu

REPO="Harakumo/universal-sdk"

say() { printf '%s\n' "$*"; }
fail() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}
need() { command -v "$1" >/dev/null 2>&1 || fail "this script needs '$1', which was not found"; }

# fetch <address> <file>
fetch() {
    case "$1" in
        https://*) curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location "$1" --output "$2" ;;
        file://*) curl --fail --silent --show-error "$1" --output "$2" ;;
        *) fail "refusing to download from $1 (only https:// and file:// addresses are accepted)" ;;
    esac || fail "could not download $1; nothing was installed"
}

# Everything runs from main, called on the last line, so a download of this script that was cut
# short does nothing.
main() {
    need curl
    need tar
    need shasum
    need uname
    need mktemp

    os=$(uname -s)
    arch=$(uname -m)
    [ "$os" = "Darwin" ] || fail "usdk runs on macOS only so far (this is $os)"
    case "$arch" in
        arm64) target="aarch64-apple-darwin" ;;
        *) fail "there is no ready-made usdk for $arch Macs yet; build it instead: cargo install --git https://github.com/$REPO usdk" ;;
    esac

    if [ -n "${USDK_DOWNLOAD_BASE:-}" ]; then
        base=${USDK_DOWNLOAD_BASE%/}
    else
        case "$REPO" in
            GITHUB_OWNER/*) fail "this copy of install.sh has no repository filled in; take the script from a release, or set USDK_DOWNLOAD_BASE" ;;
        esac
        if [ -n "${USDK_VERSION:-}" ]; then
            base="https://github.com/$REPO/releases/download/$USDK_VERSION"
        else
            base="https://github.com/$REPO/releases/latest/download"
        fi
    fi

    asset="usdk-$target.tar.gz"
    dir=${USDK_INSTALL_DIR:-"$HOME/.local/bin"}
    new="$dir/.usdk-install.$$"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"; rm -f "$new"' EXIT

    say "Downloading $asset"
    fetch "$base/$asset" "$tmp/$asset"
    fetch "$base/$asset.sha256" "$tmp/$asset.sha256"

    want=$(awk 'NR == 1 { print $1 }' "$tmp/$asset.sha256")
    got=$(shasum -a 256 "$tmp/$asset" | awk '{ print $1 }')
    case "$want" in
        "" | *[!0-9a-f]*) fail "the published checksum is not a SHA-256 value; nothing was installed" ;;
    esac
    [ "${#want}" -eq 64 ] || fail "the published checksum is not a SHA-256 value; nothing was installed"
    [ "$want" = "$got" ] || fail "checksum mismatch (expected $want, got $got); nothing was installed"

    mkdir "$tmp/unpacked"
    tar -xzf "$tmp/$asset" -C "$tmp/unpacked" usdk
    [ -f "$tmp/unpacked/usdk" ] || fail "the download does not contain usdk; nothing was installed"
    chmod 755 "$tmp/unpacked/usdk"
    version=$("$tmp/unpacked/usdk" --version) || fail "the downloaded usdk does not run on this Mac; nothing was installed"

    mkdir -p "$dir"
    cp "$tmp/unpacked/usdk" "$new"
    mv -f "$new" "$dir/usdk"

    say "Installed $version at $dir/usdk"
    case ":$PATH:" in
        *":$dir:"*) ;;
        *)
            say "$dir is not on your PATH. Add this line to ~/.zshrc, then open a new terminal:"
            say "  export PATH=\"$dir:\$PATH\""
            ;;
    esac
}

main "$@"
