# The harness image (load generator, mock LLM, `gbench report|data`), built from the repository root:
#   docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile -t patronus-guardrail-bench:local .
# The guardrail itself is ark-api (its own image, ark-api/Dockerfile).
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
COPY evaluations/guardrail-benchmark/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
WORKDIR /app
COPY evaluations/guardrail-benchmark/gbench /app/gbench
ENTRYPOINT ["python", "-m", "gbench"]
