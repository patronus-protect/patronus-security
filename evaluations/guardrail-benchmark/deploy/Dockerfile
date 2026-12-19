# Public guardrail / mock / load-generator image, built from the repository root:
#   docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile .
# No licensed code or weights are baked in: models download at start into a
# volume (HF_HOME); enterprise entry points load only when an HF token with
# access is passed at run time. Ubuntu 24.04 gives glibc 2.38.
# Ark Core and Ark (patronus-ark) are built from this checkout: the released wheels
# lack what the benchmark runs (Ark Core's `fast` cuts, Ark's layered_exit_v1 NTDB
# packages that Adaptive Inference ships).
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
# Ark loads ONNX Runtime from ORT_DYLIB_PATH (ort-dynamic): the Runtime Engine needs ONNX Runtime >= 1.31,
# Ark's bundled one is 1.28. The final stage points ORT_DYLIB_PATH at the pinned onnxruntime wheel's library.
WORKDIR /src/python
RUN /opt/build/bin/maturin build --release --features ort-dynamic${ARK_FEATURES:+,$ARK_FEATURES} --out /wheels
# The wheels leave out ONNX Runtime's provider libraries (CUDA): without them Ark Core
# fails to load Wolf and Ark runs without L3.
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
    && for p in patronus_ark_core patronus_ark; do \
         cp /tmp/ortlibs/*.so "$(python -c "import $p, os; print(os.path.dirname($p.__file__))")/" 2>/dev/null || true; \
       done && rm -rf /tmp/ortlibs \
    && ln -s "$(python -c "import glob, os, onnxruntime; print(glob.glob(os.path.join(os.path.dirname(onnxruntime.__file__), 'capi', 'libonnxruntime.so.*'))[0])")" /opt/libonnxruntime.so
ENV ORT_DYLIB_PATH=/opt/libonnxruntime.so
WORKDIR /app
COPY evaluations/guardrail-benchmark/gbench /app/gbench
EXPOSE 8000
# `docker run <image> list|quality|report|data ...`; without arguments the image serves the guardrail.
ENTRYPOINT ["python", "-m", "gbench"]
CMD ["service"]
