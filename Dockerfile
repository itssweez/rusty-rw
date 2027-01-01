ARG ALPINE=alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
ARG RUST=rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e
ARG ASN_LMDB_URL

FROM --platform=$BUILDPLATFORM ${RUST} AS build
WORKDIR /src
ARG TARGETARCH
RUN case "$TARGETARCH" in \
        amd64) target=x86_64-unknown-linux-musl ;; \
        arm64) target=aarch64-unknown-linux-musl ;; \
        *) echo "Unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac && rustup target add "$target" && echo "$target" > /rust-target
COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY vendor vendor
COPY crates crates
COPY src src
COPY docker/rust-notices.sh /tmp/
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=private \
    target=$(cat /rust-target) \
    && cargo build --locked --release -p rusty-rw --target "$target" \
    && cp "target/$target/release/rusty" /rusty \
    && sh /tmp/rust-notices.sh "$target"

# Upstream replaces the only ASN release. Keep the snapshot shipped with the reference node.
FROM --platform=$BUILDPLATFORM remnawave/node:3.4.6@sha256:3d5fde656a36920f53c5c080f2dc821df8318f453803b07c4e5242752a549d69 AS asn-input

FROM --platform=$BUILDPLATFORM ${ALPINE} AS asn-input-mirror
RUN apk add --no-cache curl zstd
WORKDIR /usr/local/share/asn
ARG ASN_LMDB_URL
RUN curl -fsSL --retry 3 -o asn-prefixes.lmdb.zst -- "$ASN_LMDB_URL" \
    && echo "c515302ec9c35dba9be94e5cc5f2267190740368e718ba10bbd945d9486f4730  asn-prefixes.lmdb.zst" | sha256sum -c - \
    && zstd -d asn-prefixes.lmdb.zst

FROM asn-input${ASN_LMDB_URL:+-mirror} AS asn-source

FROM --platform=$BUILDPLATFORM ${RUST} AS asn
WORKDIR /tools
COPY tools/data/Cargo.toml tools/data/Cargo.lock ./
COPY tools/data/src src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=private \
    cargo build --locked --release --no-default-features --bin prepare-asn
COPY --from=asn-source /usr/local/share/asn/asn-prefixes.lmdb ./
RUN echo "761608e25440637aa5dc5d9214fedaab416872cdb1bb8626cb96756f567001d6  asn-prefixes.lmdb" | sha256sum -c - \
    && ./target/release/prepare-asn asn-prefixes.lmdb asn-prefixes.idx

# The upstream 0.3.0 binaries still link Go 1.26.5 and x/net 0.58.0.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine3.25@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS geocheck
WORKDIR /src
ENV GEOCHECK_COMMIT=50e084bb3ed34b55fc6839fe0dc4bafd9fe275fc
ARG GEOCHECK_SOURCE_URL=https://codeload.github.com/remnawave/geocheck/tar.gz/${GEOCHECK_COMMIT}
ADD --checksum=sha256:011bab42f4add3733735aba4f4c121fd8d1551ad4460c76c10cc56f273245002 \
    ${GEOCHECK_SOURCE_URL} /geocheck.tar.gz
ARG GEOCHECK_VERSION=0.3.0
RUN tar -xzf /geocheck.tar.gz --strip-components=1 \
    && test "$(cat VERSION)" = "$GEOCHECK_VERSION" \
    && go get golang.org/x/net@v0.65.0 \
    && go mod download \
    && echo "87ce6d2bb57d2524a7432ca625d0b2111928d618d11033b86eddf8da8677629f  go.mod" | sha256sum -c - \
    && echo "be94a3d6bd74a2890ed2022a0cc00ef77d0013d5b7293a622acaaabbab24e6fe  go.sum" | sha256sum -c - \
    && go mod verify
ARG TARGETARCH
RUN --network=none GOARCH="$TARGETARCH" CGO_ENABLED=0 go build -mod=readonly -trimpath \
    -ldflags="-s -w -X github.com/remnawave/geocheck/internal/version.Version=$GEOCHECK_VERSION \
        -X github.com/remnawave/geocheck/internal/version.Commit=$GEOCHECK_COMMIT \
        -X github.com/remnawave/geocheck/internal/version.Date=2026-08-18T16:02:40Z" \
    -o /usr/local/bin/geocheck ./cmd/geocheck

# BusyBox tar keeps the module cache timestamps and reads files in list order.
RUN cd /go/pkg/mod \
    && cp /usr/local/go/LICENSE ./LICENSE-go \
    && cp /src/internal/render/fonts/OFL.txt ./LICENSE-jetbrains-mono \
    && find . -type f \( -iname 'LICENSE*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) \
        -exec touch -d @0 {} + -print > /tmp/notices \
    && LC_ALL=C sort -o /tmp/notices /tmp/notices \
    && tar -czf /go-notices.tar.gz -T /tmp/notices

FROM ${ALPINE}
# apk.log embeds the wall clock in the file contents.
RUN apk upgrade --no-cache --no-logfile \
    && apk add --no-cache --no-logfile ca-certificates coreutils iproute2 nftables tzdata \
    && mkdir -p /usr/local/share/tachyon/defaults /usr/share/doc/rusty \
    && ln -s rusty /usr/local/bin/xlogs \
    && ln -s rusty /usr/local/bin/xerrors
COPY --from=asn /tools/asn-prefixes.idx /usr/local/share/asn/
ADD --chmod=0644 --checksum=sha256:abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579 \
    https://github.com/v2fly/geoip/releases/download/202612300344/geoip.dat /usr/local/share/tachyon/defaults/geoip.dat
ADD --chmod=0644 --checksum=sha256:799f86272a7d1671c19d4b377e6ff991d29a19afc5db40ab2a1992fc503027e5 \
    https://github.com/v2fly/domain-list-community/releases/download/20270101043415/dlc.dat /usr/local/share/tachyon/defaults/geosite.dat
COPY --from=geocheck --chmod=0755 /usr/local/bin/geocheck /usr/local/bin/
COPY --from=build /rusty /usr/local/bin/
COPY --chmod=0644 LICENSE /usr/share/doc/rusty/
COPY --from=geocheck /go-notices.tar.gz /usr/share/doc/rusty/
COPY --from=build /rust-notices.tar.gz /usr/share/doc/rusty/
ENV TACHYON_DATA_DIR=/var/lib/rusty
ENTRYPOINT ["/usr/local/bin/rusty"]
