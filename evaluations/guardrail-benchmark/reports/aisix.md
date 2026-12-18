# AISIX integration

What the Patronus screening service adds behind AISIX on the CPU (fp32, Intel Xeon c7i): path C (AISIX calling the service from its guardrail hook) against path B (AISIX alone), the same fixed set of requests. Every cell is **4 vCPU / 8 vCPU**. Before every run a smoke check makes sure C blocks a known attack and B lets it through.

| Configuration | Licence | Added p50, 1 client, ms | Added p95, 1 client, ms | Added p50, 16 clients, ms | Added p95, 16 clients, ms | req/s through AISIX, 16 clients | Screening CPU cores, 16 clients | Screening peak RAM MiB |
|---|---|---|---|---|---|---|---|---|
| L1 (fast) + Wolf | MIT | 3.3 / 3.7 | 20.7 / 21.9 | 44.1 / 27.6 | 144.0 / 51.8 | 237.2 / 313.4 | 2.8 / 3.9 | 2,061 / 2,717 |
| L1 (wolf) + Wolf | MIT | 143.3 / 95.4 | 8,446.7 / 5,052.1 | 6,383.9 / 3,024.3 | 29,925.5 / 12,203.3 | 1.2 / 2.4 | 3.6 / 6.7 | 1,482 / 2,149 |
| Wolf only | MIT | 141.9 / 92.7 | 5,217.0 / 3,041.6 | 6,045.2 / 2,827.7 | 20,066.9 / 8,088.0 | 1.4 / 3.1 | 3.7 / 7.0 | 1,554 / 2,282 |

Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, is Patronus' API server for Ark. The commercial configurations were not run through AISIX: behind it their latency is theirs in [summary.md](summary.md) plus the gateway's own.

**Long payloads (more than 2,000 tokens).** Ark L1 in front of Wolf scores the text in small chunks itself and hands only the uncertain ones to Wolf, so most long texts never reach Wolf: the recommended default behind a gateway. Wolf alone reads a long text in windows of 2,046 tokens (overlap 64, smoothmax over the windows), so its time grows with every window. The latency per text length is in [summary.md](summary.md).

## Reproduce the MIT part

Everything in the MIT part runs without a licence or a token: without `HF_TOKEN` `gbench speed` measures only the MIT configurations. The steps run on a Linux x86-64 host with Docker and 16 vCPUs (for example an AWS `c7i.4xlarge`); the README of this folder has each step with its output.

1. Build the images from the repository root and install the harness:

   ```bash
   docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile -t patronus-guardrail-bench:local .
   cd evaluations/guardrail-benchmark && pip install -r requirements.txt && cp deploy/.env.example deploy/.env
   (cd deploy && CALLER_API_KEY=x CALLER_API_KEY_SHA256=x docker compose --profile ark build)
   ```

2. Rebuild the public texts and the sets the run sends, from the pinned upstream files:

   ```bash
   git clone --depth 1 https://github.com/patronus-protect/patronus-security repo
   python3 -m gbench data public --repo repo && python3 -m gbench data workload && python3 -m gbench data sample
   ```

3. Measure and write the report:

   ```bash
   python3 -m gbench speed --gateway aisix
   python3 -m gbench report --gateway aisix
   ```

Every configuration gets the same texts as here, so the length bands hold the same texts; the times depend on the CPU of the host.
