# AISIX integration

What the Patronus screening service adds behind AISIX on the CPU (fp32, Intel Xeon c7i): path C (AISIX calling the service from its guardrail hook) against path B (AISIX alone), the same fixed set of requests. Every cell is **4 vCPU / 8 vCPU**. Before every run a smoke check makes sure C blocks a known attack and B lets it through.

| Configuration | Licence | Added p50, 1 client, ms | Added p95, 1 client, ms | Added p50, 16 clients, ms | Added p95, 16 clients, ms | req/s through AISIX, 16 clients | Screening CPU cores, 16 clients | Screening peak RAM MiB |
|---|---|---|---|---|---|---|---|---|
| L1 (fast) + Wolf | MIT | 3.4 / 3.6 | 20.3 / 20.9 | 43.4 / 26.6 | 140.8 / 50.5 | 243.1 / 329.6 | 2.7 / 3.9 | 2,125 / 2,854 |
| L1 (wolf) + Wolf | MIT | 138.5 / 120.4 | 5,216.7 / 4,147.2 | 5,279.9 / 2,922.3 | 19,608.8 / 10,735.1 | 1.5 / 2.6 | 3.7 / 6.8 | 1,308 / 1,948 |
| Wolf only | MIT | 137.4 / 114.7 | 5,111.6 / 3,625.9 | 5,897.9 / 3,476.8 | 19,622.4 / 9,965.9 | 1.4 / 2.5 | 3.7 / 7.0 | 1,561 / 2,280 |

Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, is Patronus' API server for Ark. The commercial configurations were not run through AISIX: behind it their latency is theirs in [summary.md](summary.md) plus the gateway's own.

**Long payloads (more than 2,000 tokens).** Wolf reads a long text in windows of 2,046 tokens (overlap 64, smoothmax over the windows), so its time grows with every window. Ark L1 in front cuts the text into chunks of 512 tokens, decides the clear ones itself and hands only the uncertain ones to Wolf. With the wolf cuts, the recommended default, Wolf keeps its detection quality and reads about 10 % less; the fast cuts let L1 decide almost everything, which is fast but lets most attacks through (detection quality in [quality.md](quality.md)). The latency per text length is in [summary.md](summary.md).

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
   python3 -m gbench speed --gateway aisix --force
   python3 -m gbench report --gateway aisix
   ```

`--force` measures every case again: the results of this report are in `results/latency/` and a case with a result is skipped otherwise. Every configuration gets the same texts as here, so the length bands hold the same texts; the times depend on the CPU of the host.
