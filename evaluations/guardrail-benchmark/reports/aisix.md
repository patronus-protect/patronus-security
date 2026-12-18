# AISIX integration

Prompt-injection screening for AISIX on the CPU (fp32, Intel Xeon c7i). **Speed:** every cell is **4 vCPU / 8 vCPU**. Latency is the mean per text of a token band with one client; req/s and tokens/s are with 16 clients sending the public workload's length mix (mean about 1,480 tokens per request). Tokens per day is tokens/s × 24 h at full load: plan with about half of it for peaks. **Detection quality:** attack is the positive class, FPR the share of benign cases blocked; public = the English cases of the public data set `ark-threat-comparison`, internal = Patronus' sealed set (only its numbers are published). Every Wolf verdict is scored at the default threshold 0.5 on the attack probability (L1 at its own cuts, Adaptive Inference at its operating point). The threshold is configurable: a higher one gives a lower FPR at some recall, a lower one the opposite.

## MIT

Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, is Patronus' API server for Ark.

**Speed**

| Configuration | Short text (257-512 tokens), ms | ~3k-token text (2049-4096), ms | 4k–8k-token text (4097-8192), ms | Long texts (>16k tokens), ms per 1,000 tokens | req/s | tokens/s | tokens per day |
|---|---|---|---|---|---|---|---|
| L1 only | 3 / 3 | 7 / 7 | 11 / 11 | 1.3 / 1.3 | 669.1 / 997.7 | 989,312 / 1,475,089 | 85.5 bn / 127.4 bn |
| L1 (wolf) + Wolf | 173 / 147 | 2,222 / 1,768 | 4,654 / 3,718 | 906.5 / 721.2 | 1.5 / 2.6 | 2,286 / 3,907 | 198 M / 338 M |
| L1 (fast) + Wolf | 19 / 17 | 29 / 26 | 39 / 34 | 2.8 / 2.6 | 250.4 / 341.7 | 370,202 / 505,184 | 32.0 bn / 43.6 bn |
| Wolf only | 167 / 136 | 2,565 / 1,824 | 5,003 / 3,531 | 960.5 / 676.7 | 1.4 / 2.6 | 2,138 / 3,771 | 185 M / 326 M |

**Detection quality**

| Configuration | Format | F1, public (37,856 cases), % | FPR, public, % | F1, internal (180,002 cases), % | Recall, internal, % | Precision, internal, % | FPR, internal, % |
|---|---|---|---|---|---|---|---|
| L1 only | fp16 | 57.2 | 0.61 | 27.3 | 15.8 | 98.1 | 0.30 |
| L1 (wolf) + Wolf | fp16 | 93.4 | 2.25 | 94.4 | 90.8 | 98.3 | 1.45 |
| L1 (fast) + Wolf | fp16 | 63.7 | 0.78 | 49.0 | 32.6 | 98.5 | 0.46 |
| Wolf only | fp16 | 92.8 | 1.90 | 94.5 | 90.8 | 98.5 | 1.33 |

## Commercial

Smart Scan, the Runtime Engine, Adaptive Inference and Wolf Nano (Internal) need a commercial licence; their packages come from the licensed Hugging Face repository.

**Speed**

| Configuration | Short text (257-512 tokens), ms | ~3k-token text (2049-4096), ms | 4k–8k-token text (4097-8192), ms | Long texts (>16k tokens), ms per 1,000 tokens | req/s | tokens/s | tokens per day |
|---|---|---|---|---|---|---|---|
| Smart Scan + Runtime Engine | 141 / 75 | 602 / 318 | 630 / 336 | 228.3 / 120.3 | 4.9 / 10.9 | 7,315 / 16,189 | 632 M / 1.4 bn |
| L1 + Smart Scan + Runtime Engine | 134 / 73 | 395 / 219 | 583 / 323 | 213.3 / 115.5 | 5.3 / 11.8 | 7,882 / 17,386 | 681 M / 1.5 bn |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | 80 / 58 | 321 / 226 | 511 / 356 | 206.2 / 140.6 | 6.4 / 10.2 | 9,397 / 15,098 | 812 M / 1.3 bn |
| Wolf Nano | 106 / 58 | 995 / 524 | 1,955 / 1,027 | 340.2 / 178.0 | 2.8 / 6.2 | 4,213 / 9,238 | 364 M / 798 M |

**Detection quality**

| Configuration | Format | F1, public (37,856 cases), % | FPR, public, % | F1, internal (180,002 cases), % | Recall, internal, % | Precision, internal, % | FPR, internal, % |
|---|---|---|---|---|---|---|---|
| Smart Scan + Runtime Engine | fp32 | 92.7 | 1.95 | 94.4 | 90.7 | 98.5 | 1.35 |
| L1 + Smart Scan + Runtime Engine | fp32 | 93.2 | 2.30 | 94.3 | 90.6 | 98.3 | 1.47 |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | fp32 | 93.4 | 3.29 | 94.5 | 91.5 | 97.8 | 1.97 |
| Wolf Nano | fp16 | 88.3 | 4.52 | 90.9 | 86.1 | 96.4 | 3.09 |

Adaptive Inference ran on Wolf Small for speed, and on this workload its windows rarely leave Wolf early: the row is measured as it is. Its quality is at the operating point best_promote. The Runtime Engine scores like Wolf Edge in fp32. The quality of the rows with L1 in front is per case the L1 verdict where L1 decided and the verdict of the measured run without L1 otherwise. Wolf Nano's speed is its fp32 AVX2 build, its quality fp16.

## Behind AISIX

The MIT rows also ran through AISIX's guardrail hook, against AISIX alone on the same requests; a smoke check first makes sure the hook blocks a known attack. Median added per request, one client: L1 (fast) + Wolf 3.4 / 3.6 ms; L1 (wolf) + Wolf 138.5 / 120.4 ms; Wolf only 137.4 / 114.7 ms. The commercial rows add their own time above the same way.

**Long payloads (more than 2,000 tokens).** Wolf reads a long text in windows of 2,046 tokens (overlap 64, smoothmax over the windows), so its time grows with every window. Ark L1 in front cuts the text into chunks of 512 tokens, decides the clear ones itself and hands only the uncertain ones to Wolf. With the wolf cuts, the recommended default, Wolf keeps its detection quality; the fast cuts let L1 decide almost everything, which is fast but lets most attacks through (its recall above).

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
