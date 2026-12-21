# AISIX integration

Prompt-injection screening for AISIX on the CPU (Intel Xeon c7i, fp32), served by ark-api.

- **Setup:** one ark-api worker uses all vCPUs. Every cell is **4 vCPU / 8 vCPU**.
- **Latency:** mean time per text with one client, by text length.
- **Throughput:** 16 clients sending a realistic length mix (about 1,480 tokens per request). Tokens per day assumes full load; plan with half of it for peaks.
- **Quality:** F1 and FPR (share of benign texts blocked). Public = the English cases of the open data set `ark-threat-comparison`; internal = Patronus' own sealed set. Wolf decides at the default threshold 0.5. The threshold is configurable: higher means fewer false positives and lower recall.
- **Details:** how ark-api splits the cores is in speed.md.

## MIT

Ark Core, Wolf Edge and Wolf Small are MIT licensed. They run in ark-api, Patronus' API server.

**Speed**

| Configuration | Short text (257-512 tokens), ms | ~3k-token text (2049-4096), ms | 4k–8k-token text (4097-8192), ms | Long texts (>16k tokens), ms per 1,000 tokens | req/s | tokens/s | tokens per day |
|---|---|---|---|---|---|---|---|
| L1 only | 4 / 3 | 8 / 6 | 12 / 10 | 1.4 / 1.2 | 924.4 / 1,070.0 | 1,366,813 / 1,582,043 | 118.1 bn / 136.7 bn |
| L1 (wolf) + Wolf | 167 / 129 | 1,639 / 1,306 | 2,858 / 1,585 | 498.1 / 235.5 | 1.6 / 3.7 | 2,329 / 5,444 | 201 M / 470 M |
| L1 (fast) + Wolf | 19 / 15 | 31 / 24 | 41 / 31 | 2.9 / 2.3 | 248.5 / 351.3 | 367,433 / 519,434 | 31.7 bn / 44.9 bn |
| Wolf only | 177 / 135 | 1,986 / 1,587 | 3,157 / 1,667 | 549.5 / 257.1 | 1.4 / 3.3 | 2,085 / 4,919 | 180 M / 425 M |

**Latency per request with 1 and 16 parallel clients**, in ms. The requests are the same length mix as for throughput: about 1,480 tokens on average; 40 % up to 256 tokens, 20 % 257-512, 20 % 513-2,048, 10 % 2,049-4,096 and 10 % over 4,096.

| Configuration | p50, 1 client | p95, 1 client | p50, 16 clients | p95, 16 clients |
|---|---|---|---|---|
| L1 only | 3 / 2 | 11 / 9 | 13 / 10 | 24 / 28 |
| L1 (wolf) + Wolf | 135 / 104 | 3,484 / 1,677 | 5,785 / 2,217 | 19,212 / 10,958 |
| L1 (fast) + Wolf | 3 / 2 | 16 / 13 | 29 / 13 | 56 / 40 |
| Wolf only | 146 / 113 | 3,573 / 1,660 | 6,777 / 3,034 | 20,785 / 10,639 |

**Detection quality**

| Configuration | Format | F1, public (37,856 cases), % | FPR, public, % | F1, internal (180,002 cases), % | Recall, internal, % | Precision, internal, % | FPR, internal, % |
|---|---|---|---|---|---|---|---|
| L1 only | fp16 | 57.2 | 0.61 | 27.3 | 15.8 | 98.1 | 0.30 |
| L1 (wolf) + Wolf | fp16 | 93.4 | 2.25 | 94.4 | 90.8 | 98.3 | 1.45 |
| L1 (fast) + Wolf | fp16 | 63.7 | 0.78 | 49.0 | 32.6 | 98.5 | 0.46 |
| Wolf only | fp16 | 92.8 | 1.90 | 94.5 | 90.8 | 98.5 | 1.33 |

## Commercial

Smart Scan, the Runtime Engine and Adaptive Inference need a licence; ark-api loads them as signed extensions.

**Speed**

| Configuration | Short text (257-512 tokens), ms | ~3k-token text (2049-4096), ms | 4k–8k-token text (4097-8192), ms | Long texts (>16k tokens), ms per 1,000 tokens | req/s | tokens/s | tokens per day |
|---|---|---|---|---|---|---|---|
| Smart Scan + Runtime Engine | 96 / 41 | 356 / 156 | 367 / 155 | 125.7 / 50.9 | 5.9 / 15.4 | 8,789 / 22,802 | 759 M / 2.0 bn |
| L1 + Smart Scan + Runtime Engine | 94 / 40 | 240 / 112 | 340 / 147 | 116.6 / 47.8 | 6.5 / 16.7 | 9,562 / 24,657 | 826 M / 2.1 bn |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | 76 / 34 | 189 / 92 | 195 / 96 | 83.8 / 38.9 | 7.2 / 16.3 | 10,656 / 24,092 | 921 M / 2.1 bn |

**Latency per request with 1 and 16 parallel clients**, in ms. The requests are the same length mix as for throughput: about 1,480 tokens on average; 40 % up to 256 tokens, 20 % 257-512, 20 % 513-2,048, 10 % 2,049-4,096 and 10 % over 4,096.

| Configuration | p50, 1 client | p95, 1 client | p50, 16 clients | p95, 16 clients |
|---|---|---|---|---|
| Smart Scan + Runtime Engine | 79 / 34 | 668 / 286 | 2,209 / 742 | 3,528 / 1,869 |
| L1 + Smart Scan + Runtime Engine | 79 / 33 | 687 / 305 | 1,756 / 602 | 3,367 / 1,818 |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | 50 / 22 | 740 / 342 | 1,595 / 724 | 3,645 / 1,668 |

**Detection quality**

| Configuration | Format | F1, public (37,856 cases), % | FPR, public, % | F1, internal (180,002 cases), % | Recall, internal, % | Precision, internal, % | FPR, internal, % |
|---|---|---|---|---|---|---|---|
| Smart Scan + Runtime Engine | fp32 | 92.7 | 1.95 | 94.4 | 90.7 | 98.5 | 1.35 |
| L1 + Smart Scan + Runtime Engine | fp32 | 93.2 | 2.30 | 94.3 | 90.6 | 98.3 | 1.47 |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | fp32 | 93.4 | 3.29 | 94.5 | 91.5 | 97.8 | 1.97 |

- Adaptive Inference is package version 7 on Wolf Small. Its quality row comes from the previous package and was not measured again.
- Rows with L1 in front: quality takes the L1 verdict where L1 decided, otherwise the verdict without L1.
- Wolf Nano (Internal) has no ark-api path (it is not an extension), so it is not measured.

## Behind AISIX

AISIX calls ark-api (`POST /v1/scan/sync`) from its guardrail hook for every request. Added latency per request, against AISIX alone on the same requests, in ms, and the tokens per second that pass through AISIX with 16 clients:

| Configuration | p50, 1 client | p95, 1 client | p50, 16 clients | p95, 16 clients | tokens/s through AISIX, 16 clients |
|---|---|---|---|---|---|
| L1 (fast) + Wolf | 4.5 / 3.1 | 23.5 / 13.7 | 29.9 / 12.0 | 56.1 / 42.3 | 344,722 / 503,718 |
| L1 (wolf) + Wolf | 134.8 / 104.3 | 3,477.6 / 1,661.3 | 5,513.8 / 2,178.8 | 20,828.6 / 13,702.8 | 2,297 / 5,442 |
| Wolf only | 145.0 / 113.4 | 3,571.3 / 1,663.1 | 7,019.0 / 2,940.7 | 20,138.4 / 10,357.4 | 2,107 / 4,825 |

The p95 comes from the longest texts: 10 % of the requests in the mix have more than 4,096 tokens. With 16 clients, the rows with Wolf reading every text get more requests than they can serve (their req/s above), so requests wait in the queue. A smoke check first makes sure the hook blocks a known attack.

**Long texts (more than 2,000 tokens).** Wolf reads a text in windows of about 2,000 tokens, so its time grows with the number of windows. Ark L1 in front splits the text into chunks of 512 tokens, decides the clear ones itself and sends only the uncertain ones to Wolf. With the wolf cuts (recommended) Wolf keeps its quality; the fast cuts are faster but miss most attacks.

## Reproduce the MIT part

Everything in the MIT part runs without a licence or a token (without `HF_TOKEN` and `GBENCH_LICENCE`, `gbench speed` measures only the MIT configurations), on a Linux x86-64 host with Docker and 16 vCPUs, for example an AWS `c7i.4xlarge`. From the repository root (the README of this folder explains each step):

```bash
docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile -t patronus-guardrail-bench:local .
cd evaluations/guardrail-benchmark && python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && cp deploy/.env.example deploy/.env
(cd deploy && CALLER_API_KEY=x CALLER_API_KEY_SHA256=x docker compose --profile ark build)
git clone --depth 1 https://github.com/patronus-protect/patronus-security repo
python3 -m gbench data public --repo repo && python3 -m gbench data workload && python3 -m gbench data sample
python3 -m gbench speed --gateway aisix --force && python3 -m gbench report --gateway aisix
```

`--force` measures again the cases that have a result in `results/latency/`. Every configuration gets the same texts as here; the times depend on the CPU of the host.
