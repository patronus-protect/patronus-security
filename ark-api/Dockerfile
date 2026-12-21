# syntax=docker/dockerfile:1

# FP16 is the validated Linux x86_64 production graph of the L3 models that
# follow PATRONUS_L3_PRECISION. Override this build argument only after
# validating another graph on the target architecture. Wolf's export is set by
# `wolf.precision` in each config that runs on this image, not here: the image
# keeps Wolf Small's fp32 and fp16 graphs (see the assets stage).
ARG L3_PRECISION=fp16

# ---- builder ---------------------------------------------------------------
FROM rust:1.98-trixie AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates cmake pkg-config protobuf-compiler libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY ark-core/python/Cargo.toml ./ark-core/python/Cargo.toml
COPY ark-core ./ark-core
COPY rust ./rust
COPY python ./python
COPY ark-api ./ark-api
COPY ark-distributed-protocol ./ark-distributed-protocol
COPY ark-coordinator ./ark-coordinator

RUN cargo build --locked --release -p ark-api --bins

# ---- assets -----------------------------------------------------------------
# Download the revision-pinned models of this release into the image, so the
# runtime container never needs network access to serve requests. GLiNER runs on
# the remote L3 server: only its tokenizer and metadata stay. Wolf Small keeps two
# graphs:
# - fp32 (config.build.yaml), the export Triton serves: a worker on Triton
#   (deploy/worker.template.yaml) names it and reads its token embeddings for
#   exit 0 of a layered NTDB package (Ark's L2); the embedding table is most of
#   the graph;
# - fp16, for Wolf on the container's CPU (`wolf.precision: fp16`).
FROM builder AS assets

ARG L3_PRECISION
ENV PATRONUS_L3_PRECISION=${L3_PRECISION}

COPY ark-api/config.build.yaml /etc/ark-api/config.yaml
RUN <<EOF
set -eu
ark=/src/target/release/ark-api
mkdir -p /data/models /data/cache
$ark --config /etc/ark-api/config.yaml --warmup-only
sed 's/^    precision: fp32$/    precision: fp16/' /etc/ark-api/config.yaml > /tmp/fp16.yaml
grep -qx '    precision: fp16' /tmp/fp16.yaml
$ark --config /tmp/fp16.yaml --warmup-only
find /data/models/wolf/wolf-defender-small/onnx -mindepth 1 -maxdepth 1 ! -name onnx_fp32 ! -name onnx_fp16 -exec rm -rf {} +
rm -rf /data/models/dynamic_pii/gliner_small_v2_5/onnx \
       /data/models/dynamic_pii/gliner_small_v2_5/model_int4_embeddings_int8.onnx*
# The fp16 config starts against the kept files with downloads off; GLiNER's L3,
# whose graph the image drops, is left out.
sed -e 's/^  download: missing$/  download: never/' \
    -e 's/^  l3_categories: \[injection, dynamic-pii\]$/  l3_categories: [injection]/' \
    /tmp/fp16.yaml > /tmp/fp16-offline.yaml
grep -qx '  download: never' /tmp/fp16-offline.yaml
grep -qx '  l3_categories: \[injection\]' /tmp/fp16-offline.yaml
$ark --config /tmp/fp16-offline.yaml --warmup-only
rm /tmp/fp16.yaml /tmp/fp16-offline.yaml
EOF

# ---- runtime -----------------------------------------------------------------
FROM debian:trixie-slim AS runtime

ARG L3_PRECISION
# MALLOC_ARENA_MAX=2: at most two glibc malloc arenas instead of up to eight per core,
# so memory the many scan threads free is reused (see docs/how-to/tune-performance.md).
ENV PATRONUS_L3_PRECISION=${L3_PRECISION} \
    PATRONUS_L3_TTL_SECS=-1 \
    MALLOC_ARENA_MAX=2

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates wget \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 arkapi

COPY --from=builder /src/target/release/ark-api /usr/local/bin/ark-api
COPY --from=builder /src/target/release/ark-api-entrypoint /usr/local/bin/ark-api-entrypoint
# Owned by arkapi as copied: a recursive chown afterwards would copy every model
# file into one more layer.
COPY --from=assets --chown=arkapi:arkapi /data/models /data/models
COPY ark-api/LICENSE ark-api/LICENSE-COMMERCIAL.md ark-api/NOTICE /usr/share/doc/ark-api/

RUN mkdir -p /data/cache /data/licence /etc/ark-api \
    && chown arkapi:arkapi /data /data/cache /data/licence /etc/ark-api

USER arkapi
RUN /usr/local/bin/ark-api --help >/dev/null \
    && /usr/local/bin/ark-api-entrypoint --help >/dev/null
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ark-api"]
CMD ["--config", "/etc/ark-api/config.yaml"]
