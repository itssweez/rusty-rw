#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
if [ -n "${1:-}" ] && [ "$1" != "v$version" ]; then
    echo "Expected v$version, got $1" >&2
    exit 1
fi

image="rusty-rw:check-$(cat /proc/sys/kernel/random/uuid)"
selected=$(SECRET_KEY=check RUSTY_IMAGE="$image" docker compose -f compose.yaml config --images)
test "$selected" = "$image"
tmp=$(mktemp -d /tmp/rusty-image.XXXXXXXX)
trap 'docker image rm "$image" "$image-archive" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
scripts/build-image.sh --metadata-file "$tmp/tree.json" -t "$image" .
if [ "${2:-}" = --release ] && [ -e .git ]; then
    git archive HEAD > "$tmp/source.tar"
    scripts/build-image.sh --no-cache --metadata-file "$tmp/archive.json" -t "$image-archive" - < "$tmp/source.tar"
    python3 - "$tmp/tree.json" "$tmp/archive.json" <<'PY'
import json
import re
import sys

def manifest(path):
    with open(path) as file:
        build = json.load(file)
    digest = build["containerimage.digest"]
    descriptor = build["containerimage.descriptor"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or "") or descriptor["digest"] != digest:
        sys.exit(f"Invalid digest in {path}")
    if descriptor["mediaType"] != "application/vnd.oci.image.manifest.v1+json":
        sys.exit(f"Expected a single OCI image manifest in {path}")
    return digest

tree, archive = map(manifest, sys.argv[1:])
if tree != archive:
    sys.exit(f"OCI digest mismatch: checkout {tree}, git archive {archive}")
print(f"Reproduced OCI manifest {tree}")
PY
elif [ "${2:-}" = --release ]; then
    echo "No Git checkout. Skipping comparison with git archive." >&2
fi
actual=$(docker run --rm --network none "$image" version)
echo "$actual"
test "$actual" = "rusty $version"
docker run --rm --network none --user 65534:65534 --entrypoint sh "$image" -ec '
    test -r /usr/local/share/tachyon/defaults/geoip.dat
    cat /usr/share/doc/rusty/LICENSE
' > "$tmp/LICENSE"
cmp LICENSE "$tmp/LICENSE"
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
    cd /usr/share/doc/rusty
    for terms in "GNU AFFERO GENERAL PUBLIC LICENSE" "GNU GENERAL PUBLIC LICENSE" \
        "Copyright (c) 2026 Remnawave" "Copyright (c) 2018-2019 V2Ray" \
        "Copyright (c) 2016 Dropbox" "Rich Felker" "IP Geolocation by DB-IP"; do
        grep -Fq "$terms" LICENSE
    done
    tar -tzf rust-notices.tar.gz | grep -Fx ./vendor/h2/LICENSE
    tar -tzf rust-notices.tar.gz | grep -E "^\./crates/tokio-[0-9.]+/LICENSE$"
    tar -tzf go-notices.tar.gz | grep -E "^\./golang.org/x/net@v[0-9.]+/LICENSE$"
    tar -xOzf go-notices.tar.gz ./LICENSE-go | grep -F "The Go Authors"
    tar -xOzf go-notices.tar.gz ./LICENSE-jetbrains-mono | grep -F "JetBrains Mono Project Authors"
    for tool in node npm s6-svscan tachyon-core; do
        if command -v "$tool"; then exit 1; fi
    done
'
if [ "${2:-}" = --release ]; then
    docker image save -o "$tmp/image.tar" "$image"
    trivy image --input "$tmp/image.tar" --scanners vuln --severity HIGH,CRITICAL --exit-code 1
fi
