#!/bin/sh
# Runs before the Host has Fleet. stdin carries the controller's binary.
set -eu
umask 077
mode=$1 platform=$2 version=$3 fleet_hash=$4
fail() { echo "bootstrap: $*" >&2; exit 1; }
# Raw Linux assets from jdx/mise v2026.12.10 SHASUMS256.txt.
case "$version-$platform" in
  2026.12.10-linux-arm64) mise_hash=c24055395affb92b0382529f5761fe3bb825094b03a5aaca37b91f47d2ba2de5 ;;
  2026.12.10-linux-x64) mise_hash=9de5b9bcd0b7e06762581ec0294a6b3bca49da30833a63256287a6ef87572470 ;;
  *) fail "no reviewed mise checksum for $version-$platform" ;;
esac
for tool in sha256sum mktemp curl; do
    command -v "$tool" >/dev/null || fail "missing prerequisite: $tool"
done
bin=$HOME/.local/bin
for dir in "$HOME/.local" "$bin"; do
    [ ! -L "$dir" ] || fail "refusing linked directory $dir"
    [ ! -e "$dir" ] || [ -d "$dir" ] || fail "expected directory $dir"
done
matches() {
    actual=$(sha256sum < "$1")
    [ "${actual%% *}" = "$2" ]
}
inspect() {
    path=$bin/$1
    [ ! -L "$path" ] || fail "refusing linked $path"
    if [ -e "$path" ]; then
        if [ ! -f "$path" ] || [ ! -x "$path" ] || ! matches "$path" "$2"; then
            fail "existing $path differs, left untouched"
        fi
        echo "$1: verified"
    else
        echo "$1: missing"
    fi
}
inspect fleet "$fleet_hash"
inspect mise "$mise_hash"
[ "$mode" = apply ] || exit 0
[ ! -e "$bin/fleet" ] || [ ! -e "$bin/mise" ] || exit 0
mkdir -p "$bin"
stage=$(mktemp -d "$bin/.fleet-install.XXXXXXXX")
trap 'rm -f "$stage/fleet" "$stage/mise"; rmdir "$stage"' EXIT
if [ ! -e "$bin/fleet" ]; then
    cat > "$stage/fleet"
    matches "$stage/fleet" "$fleet_hash" || fail "Fleet transfer checksum mismatch"
    chmod 755 "$stage/fleet"
    [ "$("$stage/fleet" setup host-platform)" = "$platform" ] || fail "wrong Fleet build"
fi
if [ ! -e "$bin/mise" ]; then
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 -o "$stage/mise" \
        "https://github.com/jdx/mise/releases/download/v$version/mise-v$version-$platform"
    matches "$stage/mise" "$mise_hash" || fail "mise checksum mismatch"
    chmod 755 "$stage/mise"
    "$stage/mise" --version
fi
# Publish the pinned dependency first. An interrupted retry can still use
# a rebuilt controller until both files have been installed.
for tool in mise fleet; do
    if [ -f "$stage/$tool" ]; then
        ln -T "$stage/$tool" "$bin/$tool"
        echo "$tool: installed"
    fi
done
