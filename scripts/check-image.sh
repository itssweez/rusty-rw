#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
if [ -n "${1:-}" ] && [ "$1" != "v$version" ]; then
    echo "Expected v$version, got $1" >&2
    exit 1
fi

image="rusty-rw:check-$(cat /proc/sys/kernel/random/uuid)"
SECRET_KEY=check RUSTY_IMAGE="$image" docker compose -f compose.yaml config --quiet
docker build --load -t "$image" .
trap 'docker image rm "$image" >/dev/null' EXIT
actual=$(docker run --rm --network none "$image" version)
echo "$actual"
test "$actual" = "rusty $version"
docker run --rm --network none --entrypoint sh "$image" -ec '
    for tool in xlogs xerrors; do
        test "$(readlink -f "$(command -v "$tool")")" = "$(command -v rusty)"
    done
    tail --version | grep -F "GNU coreutils"
    nft --version
    ip -V
    geocheck --version
    test "$TACHYON_DATA_DIR" = /var/lib/rusty
    test -s /etc/ssl/certs/ca-certificates.crt
    test -s /usr/share/zoneinfo/UTC
    test -s /usr/local/share/asn/asn-prefixes.idx
    test -s /usr/local/share/tachyon/defaults/geoip.dat
    test -s /usr/local/share/tachyon/defaults/geosite.dat
    for tool in node npm s6-svscan tachyon-core; do
        if command -v "$tool"; then exit 1; fi
    done
'
