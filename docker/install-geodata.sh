#!/bin/sh
set -eu

install_archive() {
    repository=$1
    file=$2
    target=$3
    url="https://github.com/v2fly/$repository/releases/latest/download/$file"
    curl -fsSL --retry 3 "$url" -o "$file"
    curl -fsSL --retry 3 "$url.sha256sum" -o "$file.sha256sum"
    sha256sum -c "$file.sha256sum"
    install -m 0644 "$file" "/usr/local/share/tachyon/defaults/$target"
}

mkdir -p /usr/local/share/tachyon/defaults
cd "$(mktemp -d)"
install_archive geoip geoip.dat geoip.dat
install_archive domain-list-community dlc.dat geosite.dat
