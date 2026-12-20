# AISIX integration

Prompt-injection screening for AISIX on the CPU (fp32, Intel Xeon c7i), served by ark-api. Every configuration runs in ark-api: one worker with all 4 or 8 vCPUs behind ark-api-entrypoint, as docs/how-to/deploy-http-api.md sets it up under "Use all cores of one machine", at ark-api's defaults: L1 and L2 on every core, one L3 thread per core, two ONNX threads per Wolf session and so one session per two cores. Wolf reads a text in windows of 2,048 tokens and each window is one ONNX run on one session, so the windows of a long text run side by side, while a text of up to about 2,000 tokens is one window on two threads. Why this layout: research/architecture/ark-api-cpu-threads.md. The commercial components are the signed extensions ark-api loads with a licence file. **Speed:** every cell is **4 vCPU / 8 vCPU**. Latency is the mean per text of a token band with one client; req/s and tokens/s are with 16 clients sending the public workload's length mix (mean about 1,480 tokens per request). Tokens per day is tokens/s × 24 h at full load: plan with about half of it for peaks. **Detection quality:** attack is the positive class, FPR the share of benign cases blocked; public = the English cases of the public data set `ark-threat-comparison`, internal = Patronus' sealed set (only its numbers are published). Every Wolf verdict is scored at the default threshold 0.5 on the attack probability (L1 at its own cuts, Adaptive Inference at its operating point). The threshold is configurable: a higher one gives a lower FPR at some recall, a lower one the opposite.

## MIT

Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, is Patronus' API server for Ark.

**Speed**

| Configuration | Short text (257-512 tokens), ms | ~3k-token text (2049-4096), ms | 4k–8k-token text (4097-8192), ms | Long texts (>16k tokens), ms per 1,000 tokens | req/s | tokens/s | tokens per day |
|---|---|---|---|---|---|---|---|
| L1 only | 4 / 3 | 8 / 6 | 12 / 10 | 1.4 / 1.2 | 924.4 / 1,070.0 | 1,366,813 / 1,582,043 | 118.1 bn / 136.7 bn |
| L1 (wolf) + Wolf | 167 / 129 | 1,639 / 1,306 | 2,858 / 1,585 | 498.1 / 235.5 | 1.6 / 3.7 | 2,329 / 5,444 | 201 M / 470 M |
| L1 (fast) + Wolf | 19 / 15 | 31 / 24 | 41 / 31 | 2.9 / 2.3 | 248.5 / 351.3 | 367,433 / 519,434 | 31.7 bn / 44.9 bn |
| Wolf only | 177 / 135 | 1,986 / 1,587 | 3,157 / 1,667 | 549.5 / 257.1 | 1.4 / 3.3 | 2,085 / 4,919 | 180 M / 425 M |

**Detection quality**

| Configuration | Format | F1, public (37,856 cases), % | FPR, public, % | F1, internal (180,002 cases), % | Recall, internal, % | Precision, internal, % | FPR, internal, % |
|---|---|---|---|---|---|---|---|
| L1 only | fp16 | 57.2 | 0.61 | 27.3 | 15.8 | 98.1 | 0.30 |
| L1 (wolf) + Wolf | fp16 | 93.4 | 2.25 | 94.4 | 90.8 | 98.3 | 1.45 |
| L1 (fast) + Wolf | fp16 | 63.7 | 0.78 | 49.0 | 32.6 | 98.5 | 0.46 |
| Wolf only | fp16 | 92.8 | 1.90 | 94.5 | 90.8 | 98.5 | 1.33 |

Against the former layout of several small ark-api workers (2 of 2 CPUs on 4 vCPU, 3 of 2.5 on 8), a text of over 16,384 tokens that Wolf reads is about two times faster on 4 vCPU and three times on 8 (Wolf Edge on 8 vCPU: 6.2 against 16.4 s). Two things are worse: a text of 513 to 2,048 tokens, one Wolf window on two threads, takes up to 15 % longer (Wolf Edge on 8 vCPU: 728 against 631 ms; 1 to 7 % in the other rows), and on 8 vCPU the worker's peak RAM with long texts is higher (3.0 to 3.2 GiB against 1.9 to 2.3 GiB for all workers together).

## Commercial

Smart Scan, the Runtime Engine and Adaptive Inference need a commercial licence: ark-api loads them as signed extensions from their licensed Hugging Face repositories.

**Speed**

| Configuration | Short text (257-512 tokens), ms | ~3k-token text (2049-4096), ms | 4k–8k-token text (4097-8192), ms | Long texts (>16k tokens), ms per 1,000 tokens | req/s | tokens/s | tokens per day |
|---|---|---|---|---|---|---|---|
| Smart Scan + Runtime Engine | 96 / 41 | 356 / 156 | 367 / 155 | 125.7 / 50.9 | 5.9 / 15.4 | 8,789 / 22,802 | 759 M / 2.0 bn |
| L1 + Smart Scan + Runtime Engine | 94 / 40 | 240 / 112 | 340 / 147 | 116.6 / 47.8 | 6.5 / 16.7 | 9,562 / 24,657 | 826 M / 2.1 bn |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | 76 / 34 | 189 / 92 | 195 / 96 | 83.8 / 38.9 | 7.2 / 16.3 | 10,656 / 24,092 | 921 M / 2.1 bn |

**Detection quality**

| Configuration | Format | F1, public (37,856 cases), % | FPR, public, % | F1, internal (180,002 cases), % | Recall, internal, % | Precision, internal, % | FPR, internal, % |
|---|---|---|---|---|---|---|---|
| Smart Scan + Runtime Engine | fp32 | 92.7 | 1.95 | 94.4 | 90.7 | 98.5 | 1.35 |
| L1 + Smart Scan + Runtime Engine | fp32 | 93.2 | 2.30 | 94.3 | 90.6 | 98.3 | 1.47 |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | fp32 | 93.4 | 3.29 | 94.5 | 91.5 | 97.8 | 1.97 |

Adaptive Inference is its package version 7 on Wolf Small, at the operating point best_latency_in_f1. The quality table was measured before, with the previous Adaptive Inference package at the operating point best_promote, and is not measured again here. The Runtime Engine scores like Wolf Edge in fp32; it runs its own thread pool over the worker's cores, shared by every Wolf session, and ark-api's two ONNX threads per session cover the rest of the model, as ark-api ships it. The quality of the rows with L1 in front is per case the L1 verdict where L1 decided and the verdict of the measured run without L1 otherwise. Wolf Nano (Internal) has no ark-api path, so it is not in this report.

## Behind AISIX

The MIT rows also ran through AISIX's guardrail hook, against AISIX alone on the same requests; a smoke check first makes sure the hook blocks a known attack. Median added per request, one client: L1 (fast) + Wolf 4.5 / 3.1 ms; L1 (wolf) + Wolf 134.8 / 104.3 ms; Wolf only 145.0 / 113.4 ms. The commercial rows add their own time above the same way.

**Long payloads (more than 2,000 tokens).** Wolf reads a long text in windows of 2,046 tokens (overlap 64, smoothmax over the windows), so its time grows with every window. Ark L1 in front cuts the text into chunks of 512 tokens, decides the clear ones itself and hands only the uncertain ones to Wolf. With the wolf cuts, the recommended default, Wolf keeps its detection quality; the fast cuts let L1 decide almost everything, which is fast but lets most attacks through (its recall above).

## Reproduce the MIT part

Everything in the MIT part runs without a licence or a token: without `HF_TOKEN` and `GBENCH_LICENCE` `gbench speed` measures only the MIT configurations. The steps run on a Linux x86-64 host with Docker and 16 vCPUs (for example an AWS `c7i.4xlarge`); the README of this folder has each step with its output.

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
