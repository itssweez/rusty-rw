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
    test "$(geocheck --version)" = "geocheck 0.3.0 (50e084b)"
    test "$TACHYON_DATA_DIR" = /var/lib/rusty
    test -s /etc/ssl/certs/ca-certificates.crt
    test -s /usr/share/zoneinfo/UTC
    sha256sum -c - <<EOF
516477fc0d325a7039fd594c4614a8a17cd43a8aec3326f0424c8c5d12adfa1f  /usr/local/share/asn/asn-prefixes.idx
abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579  /usr/local/share/tachyon/defaults/geoip.dat
799f86272a7d1671c19d4b377e6ff991d29a19afc5db40ab2a1992fc503027e5  /usr/local/share/tachyon/defaults/geosite.dat
EOF
    for tool in node npm s6-svscan tachyon-core; do
        if command -v "$tool"; then exit 1; fi
    done
'
