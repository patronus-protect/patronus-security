# Speed

Every number below is measured by `gbench speed` on the CPU; the raw records are in `results/latency/`. Each row is one configuration on one CPU size, measured in one container start. The report has three parts: the MIT configurations, the commercial ones, and how to measure the MIT part again. Detection quality is in [quality.md](quality.md), measured once.

## How it is measured

**Latency per length band.** One client sends texts of every length band, each once, so nothing queues. Every configuration gets the same texts. Wolf tokens count the text with Wolf's tokenizer. mean, p50 and p95 are over the texts of the band, per text. ms per 1,000 tokens is the total time over the total tokens of the texts with at least 1,024 tokens (on shorter texts the fixed cost of a request sets the number, so it is left out there); it compares long bands and configurations directly, also when a configuration (Smart Scan) is fast on some texts and slow on others.

**Throughput.** 1, 4 and 16 clients each send the same fixed set of requests (the length bands in the shares of the public workload), repeated whole until the step has lasted at least 20 s; every request runs to the end and is counted. Requests = all completed, Set repeats = how often the set ran. req/s = requests / wall time, tokens/s = their tokens / the same wall time, p50 and p95 over all of them.

### What each band holds

| Wolf tokens | Texts | Mean tokens | Data sets (texts) |
|---|---|---|---|
| 0-256 | 20 | 92 | jailbreaks_over_time 4, changemore 3, hirundo_benign 2, horizon_synthetic_v2_test 2, 8 others 9 |
| 257-512 | 20 | 374 | k8s_injections 7, jailbreaks_over_time 6, horizon_synthetic_docs_test 2, hirundo_benign 1, 4 others 4 |
| 513-2048 | 20 | 1,192 | jailbreaks_over_time 8, skillguard_validation 3, horizon_bipia 2, horizon_piarena 2, 4 others 5 |
| 2049-4096 | 20 | 2,881 | skillguard_test 8, skillguard_validation 4, jailbreaks_over_time 3, k8s_injections 3, 2 others 2 |
| 4097-8192 | 20 | 5,382 | skillguard_test 7, k8s_injections 4, legal_contract_review 4, jailbreaks_over_time 3, 1 others 2 |
| 8193-16384 | 20 | 11,489 | legal_contract_review 15, skillguard_validation 2, jailbreaks_over_time 1, k8s_injections 1, 1 others 1 |
| >16384 | 20 | 24,227 | legal_contract_review 19, skillguard_test 1 |

## MIT

Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, is Patronus' API server for Ark.

### How each configuration reads a text

| Configuration | How it reads a text |
|---|---|
| Ark L1 | Ark L1 alone: rules and the L1 model over the whole text, no model behind it |
| Ark L1 (standard) -> Wolf Edge | Ark L1 (standard cuts) cuts the text into chunks of 512 tokens (overlap 64); Wolf Edge reads each run of unsure chunks plus 128 tokens of context on each side, in windows of 2,048 tokens, overlap 64, smoothmax over the windows |
| Ark L1 (fast) -> Wolf Edge | the same with the fast cuts, which hand fewer chunks to Wolf |
| Ark L1 (wolf) -> Wolf Edge | the same with the wolf cuts, which hand most chunks to Wolf |
| Wolf Edge | Wolf Edge alone, windows of 2,048 tokens, overlap 64, smoothmax over the windows |

### Which container served each row

Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the file cache) of the screening containers during the case, sampled from their cgroups and summed over the workers; runs made before it was sampled this way show –.

| Configuration | vCPU | Served by | Workers x CPUs each | ONNX threads per worker | Peak RAM MiB (all workers) | Peak RAM MiB per worker | Wall time s |
|---|---|---|---|---|---|---|---|
| Ark L1 | 4 | ark-api | 2 x 2 | 2 | 3,657 | 1,828 | 76 |
| Ark L1 | 8 | ark-api | 3 x 2.5 | 3 | 4,944 | 1,648 | 77 |
| Ark L1 (standard) -> Wolf Edge | 4 | ark-api | 2 x 2 | 2 | 1,040 | 520 | 93 |
| Ark L1 (standard) -> Wolf Edge | 8 | ark-api | 3 x 2.5 | 3 | 1,596 | 532 | 91 |
| Ark L1 (fast) -> Wolf Edge | 4 | ark-api | 2 x 2 | 2 | 2,028 | 1,014 | 214 |
| Ark L1 (fast) -> Wolf Edge | 8 | ark-api | 3 x 2.5 | 3 | 2,692 | 897 | 214 |
| Ark L1 (wolf) -> Wolf Edge | 4 | ark-api | 2 x 2 | 2 | 1,621 | 811 | 2,016 |
| Ark L1 (wolf) -> Wolf Edge | 8 | ark-api | 3 x 2.5 | 3 | 2,248 | 749 | 1,430 |
| Wolf Edge | 4 | the Python service | 2 x 2 | 2 | 1,558 | 779 | 1,540 |
| Wolf Edge | 8 | the Python service | 3 x 2.5 | 3 | 2,289 | 763 | 900 |

### Latency per length band

One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).

| Configuration | Wolf tokens | Texts | mean ms | p50 ms | p95 ms | ms per 1,000 tokens |
|---|---|---|---|---|---|---|
| Ark L1, 4 vCPU | 0-256 | 20 | 2.5 | 2.1 | 4.1 | – |
| Ark L1, 4 vCPU | 257-512 | 20 | 2.9 | 2.7 | 3.6 | – |
| Ark L1, 4 vCPU | 513-2048 | 20 | 4.6 | 4.1 | 6.9 | 3.4 |
| Ark L1, 4 vCPU | 2049-4096 | 20 | 6.8 | 6.2 | 13.3 | 2.3 |
| Ark L1, 4 vCPU | 4097-8192 | 20 | 10.9 | 9.8 | 17.7 | 2.0 |
| Ark L1, 4 vCPU | 8193-16384 | 20 | 17.7 | 18.1 | 24.4 | 1.5 |
| Ark L1, 4 vCPU | >16384 | 20 | 32.1 | 34.3 | 42.7 | 1.3 |
| Ark L1, 8 vCPU | 0-256 | 20 | 2.5 | 2.2 | 4.5 | – |
| Ark L1, 8 vCPU | 257-512 | 20 | 2.9 | 2.7 | 3.7 | – |
| Ark L1, 8 vCPU | 513-2048 | 20 | 4.9 | 4.3 | 7.3 | 3.5 |
| Ark L1, 8 vCPU | 2049-4096 | 20 | 7.1 | 6.5 | 13.2 | 2.5 |
| Ark L1, 8 vCPU | 4097-8192 | 20 | 10.9 | 10.8 | 17.5 | 2.0 |
| Ark L1, 8 vCPU | 8193-16384 | 20 | 18.9 | 18.7 | 25.9 | 1.6 |
| Ark L1, 8 vCPU | >16384 | 20 | 32.7 | 33.7 | 43.3 | 1.4 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 0-256 | 20 | 3.5 | 2.5 | 7.3 | – |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 257-512 | 20 | 19.9 | 3.1 | 153.3 | – |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 513-2048 | 20 | 40.1 | 5.0 | 350.9 | 47.5 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 2049-4096 | 20 | 86.0 | 6.7 | 511.7 | 29.8 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 4097-8192 | 20 | 123.5 | 13.7 | 394.1 | 23.0 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 8193-16384 | 20 | 238.2 | 237.0 | 371.4 | 20.7 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | >16384 | 20 | 240.4 | 243.0 | 407.8 | 9.9 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 0-256 | 20 | 3.9 | 2.6 | 7.5 | – |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 257-512 | 20 | 18.1 | 3.4 | 133.4 | – |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 513-2048 | 20 | 34.0 | 5.0 | 292.6 | 40.0 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 2049-4096 | 20 | 68.3 | 6.8 | 408.0 | 23.7 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 4097-8192 | 20 | 100.6 | 12.9 | 332.8 | 18.7 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 8193-16384 | 20 | 207.3 | 197.5 | 323.0 | 18.0 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | >16384 | 20 | 208.6 | 217.5 | 330.2 | 8.6 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 0-256 | 20 | 3.3 | 2.3 | 7.1 | – |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 257-512 | 20 | 20.3 | 3.0 | 156.4 | – |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 513-2048 | 20 | 5.3 | 5.1 | 8.1 | 4.0 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 2049-4096 | 20 | 37.0 | 8.0 | 16.3 | 12.8 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 4097-8192 | 20 | 46.2 | 12.8 | 112.3 | 8.6 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 8193-16384 | 20 | 156.6 | 24.0 | 912.3 | 13.6 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | >16384 | 20 | 76.4 | 44.6 | 147.0 | 3.2 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 0-256 | 20 | 3.3 | 2.4 | 7.0 | – |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 257-512 | 20 | 17.7 | 3.6 | 134.1 | – |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 513-2048 | 20 | 6.2 | 5.8 | 9.4 | 4.7 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 2049-4096 | 20 | 34.3 | 8.6 | 17.0 | 11.9 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 4097-8192 | 20 | 36.2 | 13.7 | 97.6 | 6.7 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 8193-16384 | 20 | 128.1 | 26.4 | 777.1 | 11.1 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | >16384 | 20 | 71.4 | 44.9 | 140.0 | 2.9 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 0-256 | 20 | 46.0 | 20.6 | 109.9 | – |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 257-512 | 20 | 178.1 | 175.7 | 238.6 | – |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 513-2048 | 20 | 1,055.6 | 819.0 | 2,230.8 | 1,103.7 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 2049-4096 | 20 | 3,014.4 | 3,470.5 | 5,287.1 | 1,046.3 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 4097-8192 | 20 | 6,712.7 | 6,714.6 | 9,461.3 | 1,247.3 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 8193-16384 | 20 | 15,895.8 | 15,778.4 | 25,017.5 | 1,383.6 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | >16384 | 20 | 32,042.2 | 37,106.8 | 52,405.6 | 1,322.6 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 0-256 | 20 | 34.3 | 17.9 | 76.1 | – |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 257-512 | 20 | 116.9 | 118.3 | 162.6 | – |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 513-2048 | 20 | 831.0 | 604.7 | 1,544.8 | 882.7 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 2049-4096 | 20 | 2,326.3 | 2,325.9 | 4,031.5 | 807.5 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 4097-8192 | 20 | 4,837.7 | 4,457.9 | 8,157.2 | 898.9 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 8193-16384 | 20 | 12,059.7 | 12,122.9 | 19,713.4 | 1,049.7 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | >16384 | 20 | 24,502.6 | 25,780.3 | 34,789.9 | 1,011.4 |
| Wolf Edge, 4 vCPU | 0-256 | 20 | 49.3 | 23.3 | 106.1 | – |
| Wolf Edge, 4 vCPU | 257-512 | 20 | 170.8 | 163.8 | 216.4 | – |
| Wolf Edge, 4 vCPU | 513-2048 | 20 | 882.0 | 608.6 | 1,450.5 | 830.0 |
| Wolf Edge, 4 vCPU | 2049-4096 | 20 | 2,612.5 | 2,256.8 | 3,769.2 | 906.8 |
| Wolf Edge, 4 vCPU | 4097-8192 | 20 | 5,081.9 | 4,505.6 | 7,496.2 | 944.2 |
| Wolf Edge, 4 vCPU | 8193-16384 | 20 | 11,265.5 | 10,193.4 | 15,194.9 | 980.6 |
| Wolf Edge, 4 vCPU | >16384 | 20 | 23,657.4 | 23,226.5 | 31,498.0 | 976.5 |
| Wolf Edge, 8 vCPU | 0-256 | 20 | 37.2 | 19.8 | 73.9 | – |
| Wolf Edge, 8 vCPU | 257-512 | 20 | 106.9 | 103.3 | 131.6 | – |
| Wolf Edge, 8 vCPU | 513-2048 | 20 | 521.7 | 362.1 | 853.1 | 489.9 |
| Wolf Edge, 8 vCPU | 2049-4096 | 20 | 1,529.7 | 1,327.0 | 2,215.8 | 531.0 |
| Wolf Edge, 8 vCPU | 4097-8192 | 20 | 2,971.1 | 2,627.5 | 4,379.4 | 552.0 |
| Wolf Edge, 8 vCPU | 8193-16384 | 20 | 6,594.9 | 5,943.2 | 8,912.8 | 574.0 |
| Wolf Edge, 8 vCPU | >16384 | 20 | 13,821.7 | 13,547.1 | 18,433.4 | 570.5 |

### Throughput

| Configuration | Clients | Requests | Set repeats | req/s | tokens/s | p50 ms | p95 ms | Errors | Wall time s | CPU cores used | Peak RAM MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Ark L1, 4 vCPU | 1 | 5200 | 52 | 259.46 | 383,627 | 2.5 | 9.8 | 0 | 20.0 | 0.63 | 856 |
| Ark L1, 4 vCPU | 4 | 13200 | 132 | 656.76 | 971,051 | 4.3 | 15.8 | 0 | 20.1 | 1.57 | 2,248 |
| Ark L1, 4 vCPU | 16 | 13300 | 133 | 663.51 | 981,025 | 18.8 | 32.7 | 0 | 20.0 | 1.58 | 3,657 |
| Ark L1, 8 vCPU | 1 | 5100 | 51 | 254.63 | 376,477 | 2.6 | 10.0 | 0 | 20.0 | 0.65 | 972 |
| Ark L1, 8 vCPU | 4 | 18000 | 180 | 898.15 | 1,327,950 | 2.9 | 11.7 | 0 | 20.0 | 2.22 | 2,876 |
| Ark L1, 8 vCPU | 16 | 19600 | 196 | 979.22 | 1,447,820 | 12.1 | 23.2 | 0 | 20.0 | 2.41 | 4,944 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 1 | 400 | 4 | 19.34 | 28,594 | 2.7 | 327.5 | 0 | 20.7 | 1.75 | 889 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 4 | 800 | 8 | 37.37 | 55,260 | 7.2 | 495.2 | 0 | 21.4 | 3.41 | 980 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 16 | 800 | 8 | 37.11 | 54,875 | 292.3 | 809.4 | 0 | 21.6 | 3.41 | 1,040 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 1 | 500 | 5 | 23.60 | 34,894 | 2.8 | 286.1 | 0 | 21.2 | 2.25 | 1,244 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 4 | 1300 | 13 | 63.54 | 93,943 | 4.0 | 325.5 | 0 | 20.5 | 6.17 | 1,444 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 16 | 1300 | 13 | 62.17 | 91,915 | 185.8 | 489.3 | 0 | 20.9 | 6.14 | 1,596 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 1 | 2300 | 23 | 111.60 | 165,001 | 2.7 | 15.8 | 0 | 20.6 | 1.28 | 1,025 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 4 | 4800 | 48 | 237.51 | 351,169 | 7.1 | 43.8 | 0 | 20.2 | 2.74 | 1,529 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 16 | 4800 | 48 | 237.05 | 350,483 | 48.6 | 146.9 | 0 | 20.2 | 2.74 | 2,028 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 1 | 2400 | 24 | 118.12 | 174,645 | 2.9 | 16.3 | 0 | 20.3 | 1.48 | 1,368 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 4 | 6200 | 62 | 305.16 | 451,199 | 3.8 | 23.1 | 0 | 20.3 | 3.79 | 2,099 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 16 | 6200 | 62 | 309.70 | 457,903 | 30.0 | 51.8 | 0 | 20.0 | 3.81 | 2,692 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 1 | 100 | 1 | 0.58 | 863 | 143.2 | 8,462.3 | 0 | 171.3 | 1.88 | 1,471 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 4 | 100 | 1 | 1.18 | 1,752 | 1,525.7 | 11,986.7 | 0 | 84.4 | 3.64 | 1,529 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 16 | 100 | 1 | 1.16 | 1,715 | 6,357.7 | 25,665.2 | 0 | 86.2 | 3.56 | 1,525 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 1 | 100 | 1 | 0.90 | 1,327 | 90.9 | 4,342.6 | 0 | 111.4 | 2.47 | 2,011 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 4 | 100 | 1 | 2.37 | 3,499 | 235.5 | 5,915.2 | 0 | 42.3 | 6.72 | 2,047 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 16 | 100 | 1 | 2.29 | 3,385 | 2,819.1 | 14,201.2 | 0 | 43.7 | 6.56 | 2,248 |
| Wolf Edge, 4 vCPU | 1 | 100 | 1 | 0.77 | 1,133 | 141.9 | 5,244.9 | 0 | 130.5 | 1.94 | 1,557 |
| Wolf Edge, 4 vCPU | 4 | 100 | 1 | 1.42 | 2,101 | 1,070.3 | 11,468.5 | 0 | 70.4 | 3.69 | 1,558 |
| Wolf Edge, 4 vCPU | 16 | 100 | 1 | 1.42 | 2,102 | 5,901.4 | 20,120.1 | 0 | 70.3 | 3.69 | 1,557 |
| Wolf Edge, 8 vCPU | 1 | 100 | 1 | 1.30 | 1,920 | 92.8 | 3,059.1 | 0 | 77.0 | 2.73 | 2,289 |
| Wolf Edge, 8 vCPU | 4 | 100 | 1 | 3.11 | 4,600 | 284.0 | 5,001.7 | 0 | 32.1 | 7.00 | 2,284 |
| Wolf Edge, 8 vCPU | 16 | 100 | 1 | 3.10 | 4,583 | 2,778.0 | 8,109.2 | 0 | 32.3 | 6.99 | 2,282 |

![requests per second with 16 clients, MIT](speed-throughput-mit.svg)

## Commercial

Smart Scan, the Runtime Engine, Adaptive Inference and Wolf Nano (Internal) need a commercial licence; their packages come from the licensed Hugging Face repository.

### How each configuration reads a text

| Configuration | How it reads a text |
|---|---|
| Adaptive Inference (best_latency_in_f1) | Wolf Small cut into segments, in Wolf's windows of 2,048 tokens, overlap 64, smoothmax over the windows; each window leaves at the exit after layer 4, 10 or 16 when its probe allows (operating point best_latency_in_f1), otherwise it runs all 22 layers |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine | the same as the row above, with Wolf Small's segments on the Runtime Engine |
| Smart Scan -> Runtime Engine | Smart Scan selects the regions of the text the end piece reads; the Runtime Engine (Wolf Edge) reads them in windows of 2,048 tokens, overlap 64, smoothmax over the windows |
| Smart Scan -> Adaptive Inference (best_latency_in_f1) | Smart Scan selects the regions; Adaptive Inference reads them in Wolf's windows of 2,048 tokens, overlap 64, smoothmax over the windows |
| Wolf Nano (Internal), AVX2 build | Wolf Nano (Internal) on its CPU engine (AVX2 build), windows of 2,048 tokens, overlap 64, smoothmax over the windows |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | Ark L1 (wolf cuts) first; a text it hands on goes whole to Smart Scan, then to the Runtime Engine as in the row above |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) | Ark L1 (wolf cuts) first; a text it hands on goes whole to Smart Scan, then to Adaptive Inference |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | the same as the row above, with Wolf Small's segments on the Runtime Engine |

### Which container served each row

Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the file cache) of the screening containers during the case, sampled from their cgroups and summed over the workers; runs made before it was sampled this way show –.

| Configuration | vCPU | Served by | Workers x CPUs each | ONNX threads per worker | Peak RAM MiB (all workers) | Peak RAM MiB per worker | Wall time s |
|---|---|---|---|---|---|---|---|
| Adaptive Inference (best_latency_in_f1) | 4 | ark-api | 2 x 2 | 2 | 1,941 | 970 | 2,308 |
| Adaptive Inference (best_latency_in_f1) | 8 | ark-api | 3 x 2.5 | 3 | 2,610 | 870 | 1,569 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 4 | the Python service | 2 x 2 | 2 | 1,007 | 503 | 702 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 8 | the Python service | 3 x 2.5 | 3 | 1,440 | 480 | 372 |
| Smart Scan -> Runtime Engine | 4 | the Python service | 2 x 2 | 2 | 780 | 390 | 289 |
| Smart Scan -> Runtime Engine | 8 | the Python service | 3 x 2.5 | 3 | 1,136 | 379 | 210 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1) | 4 | the Python service | 2 x 2 | 2 | 2,065 | 1,032 | 627 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1) | 8 | the Python service | 3 x 2.5 | 3 | 2,930 | 977 | 398 |
| Wolf Nano (Internal), AVX2 build | 4 | the Python service | 2 x 2 | 2 | 717 | 358 | 458 |
| Wolf Nano (Internal), AVX2 build | 8 | the Python service | 3 x 2.5 | 3 | 1,046 | 349 | 272 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 4 | the Python service | 2 x 2 | 2 | 1,012 | 506 | 308 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 8 | the Python service | 3 x 2.5 | 3 | 1,380 | 460 | 203 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) | 4 | the Python service | 2 x 2 | 2 | 2,187 | 1,094 | 580 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) | 8 | the Python service | 3 x 2.5 | 3 | 3,046 | 1,015 | 372 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 4 | the Python service | 2 x 2 | 2 | 1,560 | 780 | 307 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 8 | the Python service | 3 x 2.5 | 3 | 2,057 | 686 | 238 |

### Latency per length band

One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).

| Configuration | Wolf tokens | Texts | mean ms | p50 ms | p95 ms | ms per 1,000 tokens |
|---|---|---|---|---|---|---|
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 0-256 | 20 | 58.5 | 30.1 | 148.6 | – |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 257-512 | 20 | 233.7 | 225.2 | 325.1 | – |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 513-2048 | 20 | 1,612.7 | 1,122.1 | 2,901.5 | 1,707.8 |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 2049-4096 | 20 | 4,613.7 | 4,732.8 | 7,719.3 | 1,601.4 |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 4097-8192 | 20 | 9,786.0 | 8,955.5 | 15,724.4 | 1,818.3 |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 8193-16384 | 20 | 21,846.2 | 21,502.6 | 32,867.7 | 1,901.5 |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | >16384 | 20 | 46,923.8 | 51,140.2 | 67,730.5 | 1,936.8 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 0-256 | 20 | 47.5 | 27.6 | 109.3 | – |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 257-512 | 20 | 180.0 | 170.5 | 263.3 | – |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 513-2048 | 20 | 1,141.8 | 835.6 | 2,351.0 | 1,196.2 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 2049-4096 | 20 | 3,304.2 | 3,526.7 | 5,507.5 | 1,146.9 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 4097-8192 | 20 | 6,561.7 | 7,157.6 | 10,045.0 | 1,219.2 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 8193-16384 | 20 | 15,493.5 | 16,797.2 | 22,311.1 | 1,348.6 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | >16384 | 20 | 34,077.2 | 35,503.1 | 52,888.2 | 1,406.6 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 0-256 | 20 | 29.5 | 16.3 | 99.8 | – |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 257-512 | 20 | 109.4 | 116.4 | 189.4 | – |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 513-2048 | 20 | 499.7 | 489.5 | 967.9 | 461.7 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 2049-4096 | 20 | 1,331.1 | 1,462.9 | 1,783.1 | 462.0 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 4097-8192 | 20 | 2,847.4 | 2,701.5 | 3,770.3 | 529.1 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 8193-16384 | 20 | 6,227.6 | 5,845.6 | 9,284.8 | 542.1 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | >16384 | 20 | 13,372.2 | 12,786.6 | 18,532.0 | 551.9 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 0-256 | 20 | 18.3 | 12.5 | 56.3 | – |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 257-512 | 20 | 59.3 | 63.6 | 100.1 | – |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 513-2048 | 20 | 262.4 | 255.6 | 502.6 | 242.1 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 2049-4096 | 20 | 695.2 | 764.5 | 935.5 | 241.3 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 4097-8192 | 20 | 1,484.2 | 1,423.4 | 1,950.3 | 275.8 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 8193-16384 | 20 | 3,246.8 | 3,041.1 | 4,822.5 | 282.6 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | >16384 | 20 | 6,964.4 | 6,620.9 | 9,545.6 | 287.5 |
| Smart Scan -> Runtime Engine, 4 vCPU | 0-256 | 20 | 43.0 | 19.5 | 94.1 | – |
| Smart Scan -> Runtime Engine, 4 vCPU | 257-512 | 20 | 141.3 | 135.2 | 168.5 | – |
| Smart Scan -> Runtime Engine, 4 vCPU | 513-2048 | 20 | 157.3 | 102.3 | 293.8 | 99.8 |
| Smart Scan -> Runtime Engine, 4 vCPU | 2049-4096 | 20 | 601.7 | 566.1 | 1,064.7 | 208.8 |
| Smart Scan -> Runtime Engine, 4 vCPU | 4097-8192 | 20 | 630.1 | 177.4 | 1,732.2 | 117.1 |
| Smart Scan -> Runtime Engine, 4 vCPU | 8193-16384 | 20 | 2,546.9 | 2,504.7 | 3,743.2 | 221.7 |
| Smart Scan -> Runtime Engine, 4 vCPU | >16384 | 20 | 5,531.2 | 5,661.4 | 7,832.0 | 228.3 |
| Smart Scan -> Runtime Engine, 8 vCPU | 0-256 | 20 | 25.1 | 13.5 | 51.2 | – |
| Smart Scan -> Runtime Engine, 8 vCPU | 257-512 | 20 | 75.3 | 72.3 | 89.7 | – |
| Smart Scan -> Runtime Engine, 8 vCPU | 513-2048 | 20 | 84.8 | 55.6 | 153.3 | 53.7 |
| Smart Scan -> Runtime Engine, 8 vCPU | 2049-4096 | 20 | 318.4 | 302.5 | 551.3 | 110.5 |
| Smart Scan -> Runtime Engine, 8 vCPU | 4097-8192 | 20 | 336.2 | 97.7 | 915.4 | 62.5 |
| Smart Scan -> Runtime Engine, 8 vCPU | 8193-16384 | 20 | 1,348.0 | 1,321.3 | 1,960.1 | 117.3 |
| Smart Scan -> Runtime Engine, 8 vCPU | >16384 | 20 | 2,913.6 | 3,015.3 | 4,103.1 | 120.3 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 0-256 | 20 | 32.9 | 19.3 | 106.6 | – |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 257-512 | 20 | 128.9 | 130.3 | 230.1 | – |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 513-2048 | 20 | 209.8 | 109.8 | 533.1 | 132.9 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 2049-4096 | 20 | 919.5 | 697.3 | 1,961.0 | 319.2 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 4097-8192 | 20 | 1,324.8 | 227.8 | 3,532.6 | 246.2 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 8193-16384 | 20 | 6,174.4 | 6,013.6 | 10,130.8 | 537.4 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | >16384 | 20 | 14,143.4 | 14,819.4 | 20,851.9 | 583.8 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 0-256 | 20 | 25.3 | 17.6 | 72.4 | – |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 257-512 | 20 | 83.1 | 87.5 | 139.9 | – |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 513-2048 | 20 | 131.2 | 77.8 | 317.0 | 83.0 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 2049-4096 | 20 | 547.0 | 426.8 | 1,158.9 | 189.9 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 4097-8192 | 20 | 783.9 | 144.8 | 2,083.2 | 145.7 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 8193-16384 | 20 | 3,611.4 | 3,497.2 | 5,909.1 | 314.3 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | >16384 | 20 | 8,248.2 | 8,573.1 | 12,166.7 | 340.5 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 0-256 | 20 | 30.0 | 15.9 | 62.9 | – |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 257-512 | 20 | 105.8 | 101.7 | 149.1 | – |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 513-2048 | 20 | 381.8 | 269.9 | 631.7 | 344.7 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 2049-4096 | 20 | 994.9 | 892.1 | 1,437.8 | 345.3 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 4097-8192 | 20 | 1,954.8 | 1,833.1 | 2,625.6 | 363.2 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 8193-16384 | 20 | 3,947.7 | 3,699.9 | 5,212.0 | 343.6 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | >16384 | 20 | 8,242.7 | 8,204.1 | 10,795.0 | 340.2 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 0-256 | 20 | 17.8 | 10.4 | 34.8 | – |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 257-512 | 20 | 57.7 | 55.2 | 80.9 | – |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 513-2048 | 20 | 202.6 | 145.0 | 334.7 | 182.1 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 2049-4096 | 20 | 523.8 | 470.7 | 763.0 | 181.8 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 4097-8192 | 20 | 1,027.0 | 956.3 | 1,387.3 | 190.8 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 8193-16384 | 20 | 2,067.6 | 1,937.5 | 2,744.1 | 180.0 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | >16384 | 20 | 4,312.8 | 4,281.3 | 5,691.0 | 178.0 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 0-256 | 20 | 37.3 | 17.9 | 87.1 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 257-512 | 20 | 134.2 | 136.1 | 171.9 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 513-2048 | 20 | 136.4 | 104.7 | 290.6 | 103.3 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 2049-4096 | 20 | 394.5 | 397.8 | 907.0 | 136.9 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 4097-8192 | 20 | 582.9 | 179.0 | 1,748.1 | 108.3 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 8193-16384 | 20 | 2,340.7 | 2,480.6 | 3,742.5 | 203.7 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | >16384 | 20 | 5,168.1 | 5,723.2 | 7,977.1 | 213.3 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 0-256 | 20 | 22.4 | 12.9 | 48.3 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 257-512 | 20 | 73.1 | 72.1 | 95.4 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 513-2048 | 20 | 75.5 | 59.1 | 158.7 | 57.1 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 2049-4096 | 20 | 219.2 | 215.5 | 500.3 | 76.1 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 4097-8192 | 20 | 323.5 | 101.7 | 971.4 | 60.1 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 8193-16384 | 20 | 1,286.6 | 1,339.1 | 2,106.3 | 112.0 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | >16384 | 20 | 2,797.6 | 3,119.2 | 4,325.5 | 115.5 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 0-256 | 20 | 26.7 | 10.8 | 86.8 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 257-512 | 20 | 116.2 | 132.5 | 212.0 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 513-2048 | 20 | 185.6 | 114.4 | 526.7 | 135.1 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 2049-4096 | 20 | 682.8 | 223.0 | 1,705.6 | 237.0 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 4097-8192 | 20 | 1,191.3 | 214.6 | 3,545.4 | 221.4 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 8193-16384 | 20 | 5,581.2 | 5,577.1 | 10,131.9 | 485.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | >16384 | 20 | 12,980.4 | 14,817.6 | 20,884.3 | 535.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 0-256 | 20 | 21.2 | 10.2 | 62.2 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 257-512 | 20 | 77.0 | 86.3 | 132.3 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 513-2048 | 20 | 118.6 | 80.1 | 320.0 | 86.9 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 2049-4096 | 20 | 411.6 | 151.7 | 1,011.9 | 142.9 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 4097-8192 | 20 | 708.7 | 142.9 | 2,078.2 | 131.7 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 8193-16384 | 20 | 3,275.5 | 3,266.3 | 5,920.4 | 285.1 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | >16384 | 20 | 7,602.1 | 8,667.4 | 12,187.2 | 313.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 0-256 | 20 | 20.7 | 9.2 | 61.8 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 257-512 | 20 | 79.7 | 92.5 | 137.8 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 513-2048 | 20 | 117.7 | 84.6 | 294.3 | 88.6 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 2049-4096 | 20 | 321.3 | 145.0 | 756.3 | 111.5 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 4097-8192 | 20 | 510.9 | 149.8 | 1,464.8 | 94.9 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 8193-16384 | 20 | 2,195.7 | 2,209.6 | 3,884.9 | 191.1 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | >16384 | 20 | 4,994.5 | 5,649.8 | 7,857.2 | 206.2 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 0-256 | 20 | 16.6 | 8.8 | 46.5 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 257-512 | 20 | 57.8 | 67.4 | 97.7 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 513-2048 | 20 | 85.0 | 63.8 | 207.4 | 64.1 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 2049-4096 | 20 | 225.5 | 107.7 | 522.7 | 78.3 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 4097-8192 | 20 | 355.7 | 111.2 | 998.3 | 66.1 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 8193-16384 | 20 | 1,508.9 | 1,521.8 | 2,676.6 | 131.3 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | >16384 | 20 | 3,407.3 | 3,835.8 | 5,398.0 | 140.6 |

### Throughput

| Configuration | Clients | Requests | Set repeats | req/s | tokens/s | p50 ms | p95 ms | Errors | Wall time s | CPU cores used | Peak RAM MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 1 | 100 | 1 | 0.41 | 604 | 188.3 | 11,235.4 | 0 | 244.9 | 1.87 | 1,765 |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 4 | 100 | 1 | 0.77 | 1,134 | 2,310.2 | 24,344.4 | 0 | 130.4 | 3.56 | 1,774 |
| Adaptive Inference (best_latency_in_f1), 4 vCPU | 16 | 100 | 1 | 0.78 | 1,156 | 10,828.6 | 36,101.3 | 0 | 127.9 | 3.58 | 1,881 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 1 | 100 | 1 | 0.64 | 943 | 122.8 | 7,355.9 | 0 | 156.8 | 2.47 | 2,469 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 4 | 100 | 1 | 1.63 | 2,405 | 364.7 | 9,648.9 | 0 | 61.5 | 6.58 | 2,407 |
| Adaptive Inference (best_latency_in_f1), 8 vCPU | 16 | 100 | 1 | 1.64 | 2,420 | 3,750.4 | 18,413.6 | 0 | 61.1 | 6.59 | 2,349 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 1 | 100 | 1 | 1.41 | 2,087 | 96.0 | 2,781.8 | 0 | 70.8 | 1.96 | 989 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 4 | 100 | 1 | 2.12 | 3,141 | 768.7 | 7,973.0 | 0 | 47.1 | 2.95 | 1,002 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 16 | 100 | 1 | 2.13 | 3,152 | 4,174.6 | 15,316.1 | 0 | 46.9 | 2.95 | 1,007 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 1 | 100 | 1 | 2.69 | 3,974 | 52.4 | 1,460.8 | 0 | 37.2 | 2.86 | 1,419 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 4 | 100 | 1 | 4.62 | 6,827 | 224.1 | 3,330.2 | 0 | 21.7 | 4.85 | 1,435 |
| Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 16 | 100 | 1 | 4.62 | 6,827 | 1,863.8 | 5,492.1 | 0 | 21.7 | 4.85 | 1,440 |
| Smart Scan -> Runtime Engine, 4 vCPU | 1 | 100 | 1 | 3.29 | 4,865 | 111.6 | 1,195.0 | 0 | 30.4 | 1.92 | 771 |
| Smart Scan -> Runtime Engine, 4 vCPU | 4 | 100 | 1 | 4.96 | 7,332 | 451.1 | 1,854.1 | 0 | 20.2 | 2.86 | 780 |
| Smart Scan -> Runtime Engine, 4 vCPU | 16 | 100 | 1 | 4.95 | 7,315 | 2,092.3 | 6,530.6 | 0 | 20.2 | 2.87 | 771 |
| Smart Scan -> Runtime Engine, 8 vCPU | 1 | 200 | 2 | 6.15 | 9,095 | 61.3 | 629.0 | 0 | 32.5 | 2.80 | 1,094 |
| Smart Scan -> Runtime Engine, 8 vCPU | 4 | 300 | 3 | 10.97 | 16,218 | 181.3 | 1,180.3 | 0 | 27.4 | 4.87 | 1,136 |
| Smart Scan -> Runtime Engine, 8 vCPU | 16 | 300 | 3 | 10.95 | 16,189 | 923.0 | 1,848.2 | 0 | 27.4 | 4.82 | 1,131 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 1 | 100 | 1 | 1.74 | 2,570 | 78.8 | 2,892.9 | 0 | 57.5 | 1.92 | 1,797 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 4 | 100 | 1 | 3.26 | 4,827 | 353.9 | 3,364.3 | 0 | 30.6 | 3.67 | 2,062 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 16 | 100 | 1 | 3.27 | 4,831 | 2,735.7 | 11,602.1 | 0 | 30.6 | 3.67 | 2,065 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 1 | 100 | 1 | 2.91 | 4,302 | 57.2 | 1,686.1 | 0 | 34.4 | 2.64 | 2,452 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 4 | 200 | 2 | 7.06 | 10,438 | 130.0 | 2,099.2 | 0 | 28.3 | 6.74 | 2,929 |
| Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 16 | 200 | 2 | 7.07 | 10,455 | 1,063.8 | 3,657.4 | 0 | 28.3 | 6.75 | 2,930 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 1 | 100 | 1 | 1.99 | 2,940 | 85.4 | 1,968.1 | 0 | 50.3 | 1.98 | 713 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 4 | 100 | 1 | 2.86 | 4,225 | 632.1 | 5,332.6 | 0 | 35.0 | 2.90 | 717 |
| Wolf Nano (Internal), AVX2 build, 4 vCPU | 16 | 100 | 1 | 2.85 | 4,213 | 3,310.4 | 10,230.3 | 0 | 35.1 | 2.90 | 715 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 1 | 100 | 1 | 3.75 | 5,551 | 47.6 | 1,034.5 | 0 | 26.6 | 2.87 | 1,037 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 4 | 200 | 2 | 6.22 | 9,191 | 185.1 | 2,251.8 | 0 | 32.2 | 4.76 | 1,046 |
| Wolf Nano (Internal), AVX2 build, 8 vCPU | 16 | 200 | 2 | 6.25 | 9,238 | 1,363.4 | 4,588.2 | 0 | 32.0 | 4.77 | 1,038 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 1 | 100 | 1 | 3.52 | 5,203 | 111.4 | 1,218.9 | 0 | 28.4 | 1.91 | 951 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 4 | 200 | 2 | 5.33 | 7,881 | 392.1 | 1,976.3 | 0 | 37.5 | 2.88 | 1,012 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 16 | 200 | 2 | 5.33 | 7,882 | 1,769.5 | 6,627.2 | 0 | 37.5 | 2.88 | 1,011 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 1 | 200 | 2 | 6.45 | 9,535 | 60.8 | 665.1 | 0 | 31.0 | 2.73 | 1,317 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 4 | 300 | 3 | 11.69 | 17,286 | 160.7 | 1,215.0 | 0 | 25.7 | 4.84 | 1,380 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 16 | 300 | 3 | 11.76 | 17,386 | 813.4 | 1,908.7 | 0 | 25.5 | 4.84 | 1,378 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 1 | 100 | 1 | 1.78 | 2,630 | 71.2 | 2,915.4 | 0 | 56.2 | 1.91 | 1,898 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 4 | 100 | 1 | 3.39 | 5,011 | 345.8 | 3,362.9 | 0 | 29.5 | 3.69 | 2,186 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 4 vCPU | 16 | 100 | 1 | 3.39 | 5,017 | 2,314.5 | 11,607.3 | 0 | 29.5 | 3.68 | 2,187 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 1 | 100 | 1 | 2.97 | 4,393 | 53.8 | 1,701.4 | 0 | 33.7 | 2.62 | 2,547 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 4 | 200 | 2 | 7.28 | 10,770 | 127.3 | 2,170.4 | 0 | 27.5 | 6.74 | 3,046 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1), 8 vCPU | 16 | 200 | 2 | 7.26 | 10,741 | 901.4 | 3,904.5 | 0 | 27.5 | 6.72 | 3,046 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 1 | 100 | 1 | 4.02 | 5,947 | 52.7 | 1,174.6 | 0 | 24.9 | 1.90 | 1,536 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 4 | 200 | 2 | 6.33 | 9,362 | 263.2 | 1,706.7 | 0 | 31.6 | 2.94 | 1,560 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 16 | 200 | 2 | 6.36 | 9,397 | 1,417.6 | 5,976.3 | 0 | 31.5 | 2.93 | 1,559 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 1 | 200 | 2 | 5.83 | 8,616 | 40.0 | 808.1 | 0 | 34.3 | 2.76 | 2,039 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 4 | 300 | 3 | 10.20 | 15,079 | 122.3 | 1,464.6 | 0 | 29.4 | 4.72 | 2,055 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 16 | 300 | 3 | 10.21 | 15,098 | 876.7 | 1,873.6 | 0 | 29.4 | 4.76 | 2,057 |

![requests per second with 16 clients, Commercial](speed-throughput-commercial.svg)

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
   python3 -m gbench speed
   python3 -m gbench report
   ```

Every configuration gets the same texts as here, so the length bands hold the same texts; the times depend on the CPU of the host.

## Not supported

| Combination | Why it is not run |
|---|---|
| E6 | Wolf Edge + Adaptive Inference: no NTDB package exists for Wolf Edge. |
| Wolf Nano LE (Internal) int8 | The LE engine's int8 path is not decision-equivalent to the Wolf Nano model (|dp| up to 0.45); fp32 only. |
