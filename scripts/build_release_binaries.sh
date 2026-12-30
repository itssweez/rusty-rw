#!/usr/bin/env bash
# Install both targets first with rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl.
set -euo pipefail

cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace\.package\]$/,/^\[/s/^version = "\([^"]*\)"$/v\1/p' Cargo.toml)
if [[ -z "$version" || "${1:-$version}" != "$version" ]]; then
    echo "Expected release tag $version from Cargo.toml" >&2
    exit 1
fi

mkdir -p dist
archives=()
for arch in amd64 arm64; do
    case "$arch" in
        amd64) target=x86_64-unknown-linux-musl ;;
        arm64) target=aarch64-unknown-linux-musl ;;
    esac
    cargo build --locked --release -p core-cli --target "$target"
    dir="${CARGO_TARGET_DIR:-target}/$target/release"
    size=$(stat -c%s "$dir/tachyon-core")
    echo "linux/$arch: $size bytes"
    if (( size > 14 * 1024 * 1024 )); then
        echo "Binary exceeds the 14 MiB size budget" >&2
        exit 1
    fi
    archive="tachyon-core-linux-$arch-$version.tar.gz"
    tar -czf "dist/$archive" -C "$dir" tachyon-core
    archives+=("$archive")
done

cd dist
sha256sum "${archives[@]}" > SHA256SUMS
cat SHA256SUMS
