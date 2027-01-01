ARG ALPINE=alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-trixie AS build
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
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=private \
    target=$(cat /rust-target) \
    && cargo build --locked --release -p rusty-rw --target "$target" \
    && cp "target/$target/release/rusty" /rusty

FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-trixie AS asn
WORKDIR /tools
RUN apt-get update && apt-get install -y --no-install-recommends zstd && rm -rf /var/lib/apt/lists/*
COPY tools/data/Cargo.toml tools/data/Cargo.lock ./
COPY tools/data/src src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=private \
    cargo build --locked --release --no-default-features --bin prepare-asn

ARG ASN_LMDB_URL=https://github.com/remnawave/asn-index/releases/latest/download/asn-prefixes.lmdb.zst
ADD ${ASN_LMDB_URL} asn-prefixes.lmdb.zst
RUN zstd -d asn-prefixes.lmdb.zst && ./target/release/prepare-asn asn-prefixes.lmdb asn-prefixes.idx

FROM --platform=$BUILDPLATFORM ${ALPINE} AS downloads
RUN apk add --no-cache curl

FROM downloads AS geodata

COPY docker/install-geodata.sh /tmp/
RUN sh /tmp/install-geodata.sh

FROM downloads AS geocheck

ARG GEOCHECK_VERSION=0.3.0
ARG GEOCHECK_RELEASE_URL=https://github.com/remnawave/geocheck/releases/download
ARG TARGETARCH

RUN cd /tmp \
    && ARCHIVE="geocheck_linux_${TARGETARCH}.tar.gz" \
    && curl -fsSL -O "${GEOCHECK_RELEASE_URL}/v${GEOCHECK_VERSION}/${ARCHIVE}" \
    && curl -fsSL -O "${GEOCHECK_RELEASE_URL}/v${GEOCHECK_VERSION}/checksums.txt" \
    && grep "  ${ARCHIVE}\$" checksums.txt | sha256sum -c - \
    && tar -xzf "${ARCHIVE}" geocheck \
    && install -m 0755 geocheck /usr/local/bin/geocheck \
    && rm -rf /tmp/*

FROM ${ALPINE}
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates coreutils iproute2 nftables tzdata \
    && ln -s rusty /usr/local/bin/xlogs \
    && ln -s rusty /usr/local/bin/xerrors
COPY --from=asn /tools/asn-prefixes.idx /usr/local/share/asn/
COPY --from=geodata /usr/local/share/tachyon/defaults/ /usr/local/share/tachyon/defaults/
COPY --from=geocheck /usr/local/bin/geocheck /usr/local/bin/
COPY --from=build /rusty /usr/local/bin/
ENV TACHYON_DATA_DIR=/var/lib/rusty
ENTRYPOINT ["/usr/local/bin/rusty"]
