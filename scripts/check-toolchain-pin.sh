#!/usr/bin/env bash
# Fail when the Dockerfile's builder image rustc differs from the rustc on
# PATH.
#
#   scripts/check-toolchain-pin.sh [Dockerfile]
#
# The Dockerfile's FROM line repeats the version in rust-toolchain.toml (the
# image cannot read it), so it is bumped by hand and drifts unless something
# checks it. The caller puts the flake's rustc on PATH; this script does not
# look for one.
set -euo pipefail

dockerfile="${1:-Dockerfile}"

pinned="$(awk '/^FROM docker\.io\/library\/rust:/ {split($2, a, ":"); print a[2]; exit}' "$dockerfile")"
pinned="${pinned%-bookworm}"

if [ -z "$pinned" ]; then
    echo "error: no 'FROM docker.io/library/rust:<ver>-bookworm' line in $dockerfile" >&2
    exit 1
fi

flake_rustc="$(rustc --version | cut -d' ' -f2)"

if [ "$flake_rustc" != "$pinned" ]; then
    echo "error: Dockerfile builds with rust $pinned but the flake ships rustc $flake_rustc." >&2
    echo "       Update the FROM line in $dockerfile to rust:$flake_rustc-bookworm." >&2
    exit 1
fi

echo "toolchain pin OK: $pinned"
