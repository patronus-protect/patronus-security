# syntax=docker/dockerfile:1

# FP16 is the validated Linux x86_64 production graph of the L3 models that
# follow PATRONUS_L3_PRECISION. Override this build argument only after
# validating another graph on the target architecture. Wolf's export is set by
# `wolf.precision: fp32` in config.build.yaml and in every config that runs on
# this image (config.example.yaml, deploy/worker.template.yaml), not here.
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
# runtime container never needs network access to serve requests. Wolf and
# GLiNER run on the remote L3 server: only their tokenizers and metadata stay,
# and Wolf's fp32 graph (the export Triton serves), whose token embeddings exit 0
# of a layered NTDB package (Ark's L2) reads on the worker; the embedding table
# is most of that graph.
FROM builder AS assets

ARG L3_PRECISION
ENV PATRONUS_L3_PRECISION=${L3_PRECISION}

COPY ark-api/config.build.yaml /etc/ark-api/config.yaml
RUN mkdir -p /data/models /data/cache \
    && /src/target/release/ark-api --config /etc/ark-api/config.yaml --warmup-only \
    && find /data/models/wolf/wolf-defender-small/onnx -mindepth 1 -maxdepth 1 \
            ! -name onnx_fp32 -exec rm -rf {} + \
    && rm -rf /data/models/dynamic_pii/gliner_small_v2_5/onnx \
              /data/models/dynamic_pii/gliner_small_v2_5/model_int4_embeddings_int8.onnx*

# ---- runtime -----------------------------------------------------------------
FROM debian:trixie-slim AS runtime

ARG L3_PRECISION
ENV PATRONUS_L3_PRECISION=${L3_PRECISION} \
    PATRONUS_L3_TTL_SECS=-1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates wget \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 arkapi

COPY --from=builder /src/target/release/ark-api /usr/local/bin/ark-api
COPY --from=builder /src/target/release/ark-api-entrypoint /usr/local/bin/ark-api-entrypoint
COPY --from=assets /data/models /data/models
COPY ark-api/LICENSE ark-api/LICENSE-COMMERCIAL.md ark-api/NOTICE /usr/share/doc/ark-api/

RUN mkdir -p /data/cache /etc/ark-api \
    && chown -R arkapi:arkapi /data /etc/ark-api

USER arkapi
RUN /usr/local/bin/ark-api --help >/dev/null \
    && /usr/local/bin/ark-api-entrypoint --help >/dev/null
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ark-api"]
CMD ["--config", "/etc/ark-api/config.yaml"]
