#!/bin/sh
set -eu

# Clamp both checkout and git-archive mtimes. Compare the platform manifest
# itself, without the per-build provenance index.
exec docker buildx build --build-arg SOURCE_DATE_EPOCH=0 --provenance=false \
    --output type=docker,oci-mediatypes=true,rewrite-timestamp=true "$@"
