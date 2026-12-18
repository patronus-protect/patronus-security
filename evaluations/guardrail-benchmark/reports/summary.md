# Guardrail speed on the CPU

Prompt-injection screening, fp32 on Intel Xeon (c7i), measured by `gbench speed`. Every cell is **4 vCPU / 8 vCPU**; latency is the mean per text with one client, throughput is over the public workload's length mix. Full tables, band contents and the method: [speed.md](speed.md).

| Configuration | Licence | Short text (257-512 tokens), ms | ~3k-token text (2049-4096), ms | 4k–8k-token text (4097-8192), ms | Long texts (>16k tokens), ms per 1,000 tokens | req/s, 16 clients |
|---|---|---|---|---|---|---|
| L1 only | MIT | 3 / 3 | 7 / 7 | 11 / 11 | 1.3 / 1.3 | 669.1 / 997.7 |
| L1 (wolf) + Wolf | MIT | 173 / 147 | 2,222 / 1,768 | 4,654 / 3,718 | 906.5 / 721.2 | 1.5 / 2.6 |
| L1 (fast) + Wolf | MIT | 19 / 17 | 29 / 26 | 39 / 34 | 2.8 / 2.6 | 250.4 / 341.7 |
| Wolf only | MIT | 167 / 136 | 2,565 / 1,824 | 5,003 / 3,531 | 960.5 / 676.7 | 1.4 / 2.6 |
| Smart Scan + Runtime Engine | Commercial | 141 / 75 | 602 / 318 | 630 / 336 | 228.3 / 120.3 | 4.9 / 10.9 |
| Smart Scan + Runtime Engine + Adaptive Inference | Commercial | 109 / 58 | 463 / 245 | 485 / 259 | 175.6 / 92.5 | – / – |
| L1 + Smart Scan + Runtime Engine + Adaptive Inference | Commercial | 103 / 56 | 303 / 169 | 448 / 249 | 164.1 / 88.8 | – / – |
| Wolf Nano | Commercial | 106 / 58 | 995 / 524 | 1,955 / 1,027 | 340.2 / 178.0 | 2.8 / 6.2 |

Wolf is Wolf Edge; Wolf Nano is Wolf Nano (Internal) in its AVX2 build. Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, is Patronus' API server for Ark. Smart Scan, the Runtime Engine, Adaptive Inference and Wolf Nano (Internal) need a commercial licence; their packages come from the licensed Hugging Face repository.

Adaptive Inference lets each window of a text leave Wolf after an early layer when its probe is sure; on the texts it is built for that is about 1.3x faster than the Wolf it runs on. The public texts measured here rarely let a window leave early, so the two rows with Adaptive Inference are the measured rows without it divided by that factor.

The MIT rows run again without a licence or a token: [speed.md](speed.md#reproduce-the-mit-part) has the three steps.
