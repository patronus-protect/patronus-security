# The harness image (load generator, mock LLM, `gbench quality|report|data`), built from the repository root:
#   docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile .
# The guardrail itself is ark-api (its own image). No licensed code or weights are baked in;
# models download into a volume (HF_HOME). Ubuntu 24.04 gives glibc 2.38.
# Ark Core is built from this checkout: the released wheel lacks Ark Core's `fast` cuts.
FROM ubuntu:24.04 AS ark-core
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-venv python3-dev build-essential curl ca-certificates pkg-config \
      cmake protobuf-compiler libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY rust-toolchain.toml /src/rust-toolchain.toml
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
ENV PATH=/root/.cargo/bin:$PATH
RUN python3 -m venv /opt/build && /opt/build/bin/pip install --no-cache-dir "maturin>=1.5,<2"
# Only the Rust and binding sources: a change in gbench/ must not rebuild the wheels.
COPY Cargo.toml Cargo.lock /src/
COPY ark-core /src/ark-core
COPY rust /src/rust
COPY python /src/python
COPY ark-api /src/ark-api
COPY ark-coordinator /src/ark-coordinator
COPY ark-distributed-protocol /src/ark-distributed-protocol
# GPU image: --build-arg ARK_FEATURES=onnx-cuda (without it Ark and Ark Core have no CUDA provider).
ARG ARK_FEATURES=""
WORKDIR /src/ark-core/python
RUN /opt/build/bin/maturin build --release ${ARK_FEATURES:+--features $ARK_FEATURES} --out /wheels
# The wheel leaves out ONNX Runtime's provider libraries (CUDA): without them Ark Core fails to load Wolf.
RUN mkdir -p /ortlibs && find /root/.cache/ort.pyke.io -name 'libonnxruntime_providers_*.so' -exec cp {} /ortlibs/ \;

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 HF_HOME=/models
ARG REQUIREMENTS=requirements.txt
COPY evaluations/guardrail-benchmark/${REQUIREMENTS} /tmp/requirements.txt
COPY --from=ark-core /wheels /tmp/wheels
COPY --from=ark-core /ortlibs /tmp/ortlibs
RUN pip install --no-cache-dir -r /tmp/requirements.txt /tmp/wheels/*.whl && rm -rf /tmp/wheels \
    && cp /tmp/ortlibs/*.so "$(python -c "import patronus_ark_core, os; print(os.path.dirname(patronus_ark_core.__file__))")/" 2>/dev/null || true \
    && rm -rf /tmp/ortlibs
WORKDIR /app
COPY evaluations/guardrail-benchmark/gbench /app/gbench
# `docker run <image> list|quality|report|data ...`
ENTRYPOINT ["python", "-m", "gbench"]
