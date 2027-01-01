#!/bin/sh
# Use the actual target graph. The registry cache can contain unrelated builds.
set -eu
mkdir -p /notices/rust /notices/crates
cp --parents vendor/h2/LICENSE vendor/quinn-proto/LICENSE-* crates/core-crypto/LICENSE-* /notices/
doc="$(rustc --print sysroot)/share/doc/rust"
cp -r "$doc/COPYRIGHT-library.html" "$doc/licenses" /notices/rust/

cargo tree --locked --offline -p rusty-rw --target "$1" --edges normal,build --prefix none > /tmp/tree
awk '$3 !~ /^\(\// {print $1 "-" substr($2,2)}' /tmp/tree | LC_ALL=C sort -u > /tmp/packages
cd "$CARGO_HOME"/registry/src/index.crates.io-*
while read -r package; do
    # alloc-stdlib omits its BSD license from the crate. See the root LICENSE.
    if [ "$package" = alloc-stdlib-0.3.0 ]; then continue; fi
    find "$package" -type f \( -iname '*licen[cs]e*' -o -iname '*copying*' \
        -o -iname '*notice*' -o -iname '*copyright*' \) -exec cp --parents -t /notices/crates/ {} +
    test -d "/notices/crates/$package"
done < /tmp/packages
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' \
    -C /notices -czf /rust-notices.tar.gz .
