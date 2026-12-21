# Speed

Every number below is measured by `gbench speed` on the CPU; the raw records are in `results/latency/`. Each row is one configuration on one CPU size, measured in one container start. The report has three parts: the MIT configurations, the commercial ones, and how to measure the MIT part again. Detection quality is in [quality.md](quality.md), measured once.

## How it is measured

Every configuration runs in ark-api: one worker with all 4 or 8 vCPUs behind ark-api-entrypoint, as docs/how-to/deploy-http-api.md sets it up under "Use all cores of one machine", at ark-api's defaults: L1 and L2 on every core, one L3 thread per core, two ONNX threads per Wolf session and so one session per two cores. Wolf reads a text in windows of 2,048 tokens and each window is one ONNX run on one session, so the windows of a long text run side by side, while a text of up to about 2,000 tokens is one window on two threads. Why this layout: research/architecture/ark-api-cpu-threads.md. The commercial components are the signed extensions ark-api loads with a licence file.

Against the former layout of several small ark-api workers (2 of 2 CPUs on 4 vCPU, 3 of 2.5 on 8), a text of over 16,384 tokens that Wolf reads is about two times faster on 4 vCPU and three times on 8 (Wolf Edge on 8 vCPU: 6.2 against 16.4 s). Two things are worse: a text of 513 to 2,048 tokens, one Wolf window on two threads, takes up to 15 % longer (Wolf Edge on 8 vCPU: 728 against 631 ms; 1 to 7 % in the other rows), and on 8 vCPU the worker's peak RAM with long texts is higher (3.0 to 3.2 GiB against 1.9 to 2.3 GiB for all workers together).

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
| Wolf Edge | Wolf Edge alone (Ark with L1 off), windows of 2,048 tokens, overlap 64, smoothmax over the windows |

Every cell is **4 vCPU / 8 vCPU**.

### Memory and wall time

Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the file cache) of the ark-api worker during the case, sampled from its cgroup.

| Configuration | Peak RAM MiB | Wall time s |
|---|---|---|
| Ark L1 | 4,421 / 5,261 | 76 / 86 |
| Ark L1 (standard) -> Wolf Edge | 968 / 1,744 | 100 / 91 |
| Ark L1 (fast) -> Wolf Edge | 1,970 / 2,608 | 218 / 214 |
| Ark L1 (wolf) -> Wolf Edge | 1,554 / 3,244 | 1,007 / 561 |
| Wolf Edge | 1,406 / 3,019 | 1,104 / 610 |

### Latency per length band

One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).

| Configuration | Wolf tokens | mean ms | p50 ms | p95 ms | ms per 1,000 tokens |
|---|---|---|---|---|---|
| Ark L1 | 0-256 | 3.1 / 2.5 | 2.6 / 2.1 | 5.3 / 4.9 | – / – |
| Ark L1 | 257-512 | 3.6 / 2.8 | 3.3 / 2.7 | 4.3 / 3.2 | – / – |
| Ark L1 | 513-2048 | 5.5 / 4.4 | 5.2 / 3.9 | 8.2 / 6.3 | 4.0 / 3.2 |
| Ark L1 | 2049-4096 | 8.0 / 6.5 | 7.2 / 5.6 | 14.5 / 11.7 | 2.8 / 2.3 |
| Ark L1 | 4097-8192 | 11.7 / 9.6 | 11.4 / 9.2 | 18.4 / 15.8 | 2.2 / 1.8 |
| Ark L1 | 8193-16384 | 19.4 / 16.3 | 19.1 / 15.9 | 26.6 / 22.7 | 1.7 / 1.4 |
| Ark L1 | >16384 | 34.0 / 28.8 | 35.1 / 29.5 | 45.0 / 38.7 | 1.4 / 1.2 |
| Ark L1 (standard) -> Wolf Edge | 0-256 | 3.7 / 3.3 | 2.5 / 2.3 | 8.2 / 6.9 | – / – |
| Ark L1 (standard) -> Wolf Edge | 257-512 | 19.0 / 14.8 | 3.5 / 3.0 | 143.8 / 110.2 | – / – |
| Ark L1 (standard) -> Wolf Edge | 513-2048 | 38.3 / 29.3 | 4.9 / 4.8 | 331.5 / 248.9 | 45.3 / 34.2 |
| Ark L1 (standard) -> Wolf Edge | 2049-4096 | 65.5 / 49.7 | 7.3 / 6.3 | 369.8 / 281.5 | 22.8 / 17.3 |
| Ark L1 (standard) -> Wolf Edge | 4097-8192 | 111.3 / 84.7 | 13.3 / 11.6 | 370.7 / 281.9 | 20.7 / 15.7 |
| Ark L1 (standard) -> Wolf Edge | 8193-16384 | 215.7 / 164.8 | 216.6 / 165.1 | 345.1 / 265.3 | 18.8 / 14.3 |
| Ark L1 (standard) -> Wolf Edge | >16384 | 222.4 / 171.8 | 231.4 / 185.4 | 377.1 / 287.8 | 9.2 / 7.1 |
| Ark L1 (fast) -> Wolf Edge | 0-256 | 3.9 / 3.2 | 2.7 / 2.2 | 7.5 / 6.1 | – / – |
| Ark L1 (fast) -> Wolf Edge | 257-512 | 19.4 / 14.8 | 3.8 / 2.9 | 144.5 / 110.7 | – / – |
| Ark L1 (fast) -> Wolf Edge | 513-2048 | 6.3 / 5.0 | 5.7 / 4.8 | 9.1 / 7.4 | 4.7 / 3.7 |
| Ark L1 (fast) -> Wolf Edge | 2049-4096 | 31.3 / 23.6 | 9.0 / 7.1 | 18.2 / 14.3 | 10.9 / 8.2 |
| Ark L1 (fast) -> Wolf Edge | 4097-8192 | 40.6 / 31.2 | 14.7 / 11.3 | 104.8 / 80.3 | 7.5 / 5.8 |
| Ark L1 (fast) -> Wolf Edge | 8193-16384 | 128.5 / 96.8 | 24.5 / 21.0 | 756.2 / 557.4 | 11.2 / 8.4 |
| Ark L1 (fast) -> Wolf Edge | >16384 | 69.6 / 55.7 | 45.6 / 37.9 | 142.7 / 112.7 | 2.9 / 2.3 |
| Ark L1 (wolf) -> Wolf Edge | 0-256 | 43.4 / 35.3 | 21.5 / 17.5 | 101.2 / 80.0 | – / – |
| Ark L1 (wolf) -> Wolf Edge | 257-512 | 166.9 / 128.9 | 162.7 / 127.9 | 225.8 / 170.4 | – / – |
| Ark L1 (wolf) -> Wolf Edge | 513-2048 | 849.2 / 666.9 | 643.8 / 477.0 | 1,530.6 / 1,222.0 | 876.9 / 694.2 |
| Ark L1 (wolf) -> Wolf Edge | 2049-4096 | 1,638.7 / 1,306.4 | 1,963.8 / 1,574.6 | 2,174.0 / 1,635.1 | 568.8 / 453.5 |
| Ark L1 (wolf) -> Wolf Edge | 4097-8192 | 2,858.4 / 1,585.4 | 2,532.7 / 1,655.1 | 4,099.9 / 1,787.6 | 531.1 / 294.6 |
| Ark L1 (wolf) -> Wolf Edge | 8193-16384 | 6,030.4 / 2,997.3 | 5,991.3 / 3,346.5 | 8,361.1 / 3,732.8 | 524.9 / 260.9 |
| Ark L1 (wolf) -> Wolf Edge | >16384 | 12,066.6 / 5,705.4 | 12,866.5 / 5,896.0 | 17,876.0 / 8,461.2 | 498.1 / 235.5 |
| Wolf Edge | 0-256 | 50.7 / 40.9 | 25.9 / 21.7 | 109.8 / 85.3 | – / – |
| Wolf Edge | 257-512 | 176.9 / 134.8 | 167.8 / 129.5 | 226.4 / 169.4 | – / – |
| Wolf Edge | 513-2048 | 932.0 / 728.0 | 637.3 / 480.3 | 1,534.1 / 1,221.5 | 876.3 / 693.4 |
| Wolf Edge | 2049-4096 | 1,986.0 / 1,586.5 | 1,968.6 / 1,579.0 | 2,064.3 / 1,624.9 | 689.3 / 550.7 |
| Wolf Edge | 4097-8192 | 3,157.2 / 1,667.4 | 2,828.2 / 1,642.2 | 4,085.5 / 1,763.6 | 586.6 / 309.8 |
| Wolf Edge | 8193-16384 | 6,561.7 / 3,238.1 | 6,027.7 / 3,322.3 | 8,333.0 / 3,687.3 | 571.1 / 281.8 |
| Wolf Edge | >16384 | 13,312.3 / 6,227.7 | 12,923.4 / 5,855.6 | 17,898.6 / 8,405.4 | 549.5 / 257.1 |

### Throughput

| Configuration | Clients | Requests | Set repeats | req/s | tokens/s | p50 ms | p95 ms | Errors | Wall time s | CPU cores used | Peak RAM MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Ark L1 | 1 | 4,600 / 5,800 | 46 / 58 | 227.68 / 286.40 | 336,641 / 423,460 | 3.0 / 2.3 | 11.0 / 8.7 | 0 / 0 | 20.2 / 20.3 | 0.62 / 0.62 | 748 / 989 |
| Ark L1 | 4 | 15,900 / 18,500 | 159 / 185 | 794.82 / 923.90 | 1,175,169 / 1,366,016 | 3.1 / 2.6 | 11.8 / 10.3 | 0 / 0 | 20.0 / 20.0 | 2.26 / 2.38 | 2,448 / 2,965 |
| Ark L1 | 16 | 18,500 / 21,400 | 185 / 214 | 924.43 / 1,070.00 | 1,366,813 / 1,582,043 | 13.1 / 9.7 | 24.4 / 27.8 | 0 / 0 | 20.0 / 20.0 | 2.74 / 4.60 | 4,421 / 5,261 |
| Ark L1 (standard) -> Wolf Edge | 1 | 500 / 600 | 5 / 6 | 21.70 / 28.56 | 32,080 / 42,229 | 3.1 / 2.6 | 303.8 / 228.3 | 0 / 0 | 23.0 / 21.0 | 1.73 / 1.70 | 555 / 641 |
| Ark L1 (standard) -> Wolf Edge | 4 | 900 / 2,000 | 9 / 20 | 42.20 / 98.26 | 62,401 / 145,277 | 4.0 / 2.6 | 576.0 / 273.3 | 0 / 0 | 21.3 / 20.4 | 3.47 / 6.37 | 869 / 1,526 |
| Ark L1 (standard) -> Wolf Edge | 16 | 900 / 2,000 | 9 / 20 | 43.19 / 99.70 | 63,863 / 147,414 | 186.0 / 14.6 | 862.5 / 508.0 | 0 / 0 | 20.8 / 20.1 | 3.52 / 6.47 | 968 / 1,744 |
| Ark L1 (fast) -> Wolf Edge | 1 | 2,200 / 2,900 | 22 / 29 | 109.94 / 139.99 | 162,544 / 206,975 | 3.1 / 2.5 | 16.0 / 13.2 | 0 / 0 | 20.0 / 20.7 | 1.20 / 1.18 | 731 / 911 |
| Ark L1 (fast) -> Wolf Edge | 4 | 4,900 / 7,100 | 49 / 71 | 242.97 / 350.87 | 359,240 / 518,782 | 4.2 / 2.7 | 25.0 / 18.8 | 0 / 0 | 20.2 / 20.2 | 2.79 / 3.21 | 1,438 / 1,841 |
| Ark L1 (fast) -> Wolf Edge | 16 | 5,000 / 7,100 | 50 / 71 | 248.51 / 351.32 | 367,433 / 519,434 | 28.8 / 12.8 | 56.4 / 40.0 | 0 / 0 | 20.1 / 20.2 | 2.83 / 3.80 | 1,970 / 2,608 |
| Ark L1 (wolf) -> Wolf Edge | 1 | 100 / 100 | 1 / 1 | 1.19 / 1.88 | 1,760 / 2,779 | 135.2 / 104.5 | 3,483.8 / 1,676.8 | 0 / 0 | 84.0 / 53.2 | 2.87 / 3.71 | 1,539 / 3,213 |
| Ark L1 (wolf) -> Wolf Edge | 4 | 100 / 100 | 1 / 1 | 1.57 / 3.66 | 2,327 / 5,417 | 879.1 / 275.4 | 11,266.4 / 5,717.3 | 0 / 0 | 63.5 / 27.3 | 3.82 / 7.48 | 1,547 / 3,231 |
| Ark L1 (wolf) -> Wolf Edge | 16 | 100 / 100 | 1 / 1 | 1.58 / 3.68 | 2,329 / 5,444 | 5,784.6 / 2,217.0 | 19,212.1 / 10,957.9 | 0 / 0 | 63.5 / 27.2 | 3.83 / 7.48 | 1,554 / 3,244 |
| Wolf Edge | 1 | 100 / 100 | 1 / 1 | 1.07 / 1.69 | 1,577 / 2,493 | 145.5 / 113.3 | 3,573.4 / 1,660.4 | 0 / 0 | 93.8 / 59.3 | 2.87 / 3.71 | 1,402 / 3,006 |
| Wolf Edge | 4 | 100 / 100 | 1 / 1 | 1.41 / 3.28 | 2,085 / 4,847 | 1,317.9 / 295.2 | 8,976.4 / 4,993.3 | 0 / 0 | 70.9 / 30.5 | 3.81 / 7.38 | 1,404 / 3,012 |
| Wolf Edge | 16 | 100 / 100 | 1 / 1 | 1.41 / 3.33 | 2,085 / 4,919 | 6,777.3 / 3,033.8 | 20,784.6 / 10,638.9 | 0 / 0 | 70.9 / 30.1 | 3.81 / 7.52 | 1,406 / 3,019 |

## Commercial

Smart Scan, the Runtime Engine and Adaptive Inference need a commercial licence: ark-api loads them as signed extensions from their licensed Hugging Face repositories.

### How each configuration reads a text

| Configuration | How it reads a text |
|---|---|
| Smart Scan -> Runtime Engine | L1 off; Smart Scan selects the regions of the text Wolf reads, and the Runtime Engine runs Wolf Edge on them in windows of 2,048 tokens, overlap 64, smoothmax over the windows |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | Ark L1 (wolf cuts) first; what it does not decide goes to Smart Scan, then to the Runtime Engine as in the row above |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | Ark L1 (wolf cuts) first; Smart Scan selects the regions; Adaptive Inference reads them with Wolf Small's early exits (after layer 0, 4, 10 or 16, operating point best_latency_in_f1), and what it does not decide Wolf Small reads on the Runtime Engine in windows of 2,048 tokens, overlap 64, smoothmax over the windows |

Every cell is **4 vCPU / 8 vCPU**.

### Memory and wall time

Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the file cache) of the ark-api worker during the case, sampled from its cgroup.
In the Runtime Engine rows it includes the activation buffers every scanning thread keeps between runs (Ark sets PATRONUS_EP_KEEP_MB to 4,096), which grow with the longest window the thread has run.

| Configuration | Peak RAM MiB | Wall time s |
|---|---|---|
| Smart Scan -> Runtime Engine | 1,230 / 2,113 | 235 / 139 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 1,419 / 2,593 | 215 / 127 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 1,022 / 1,538 | 176 / 120 |

### Latency per length band

One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).

| Configuration | Wolf tokens | mean ms | p50 ms | p95 ms | ms per 1,000 tokens |
|---|---|---|---|---|---|
| Smart Scan -> Runtime Engine | 0-256 | 36.5 / 14.6 | 22.9 / 8.5 | 70.0 / 27.6 | – / – |
| Smart Scan -> Runtime Engine | 257-512 | 96.1 / 40.7 | 96.0 / 39.1 | 118.3 / 48.5 | – / – |
| Smart Scan -> Runtime Engine | 513-2048 | 107.9 / 46.5 | 77.2 / 31.8 | 184.5 / 83.1 | 69.6 / 29.5 |
| Smart Scan -> Runtime Engine | 2049-4096 | 356.4 / 156.4 | 333.0 / 148.5 | 615.4 / 261.1 | 123.7 / 54.3 |
| Smart Scan -> Runtime Engine | 4097-8192 | 367.2 / 154.5 | 119.8 / 51.9 | 981.3 / 399.8 | 68.2 / 28.7 |
| Smart Scan -> Runtime Engine | 8193-16384 | 1,428.7 / 580.5 | 1,418.1 / 582.0 | 2,079.6 / 844.8 | 124.4 / 50.5 |
| Smart Scan -> Runtime Engine | >16384 | 3,046.5 / 1,233.5 | 3,118.2 / 1,284.2 | 4,281.4 / 1,723.2 | 125.7 / 50.9 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 0-256 | 31.9 / 13.5 | 21.7 / 8.3 | 62.4 / 27.3 | – / – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 257-512 | 93.6 / 40.0 | 94.9 / 41.4 | 120.7 / 49.0 | – / – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 513-2048 | 91.1 / 41.5 | 76.4 / 34.8 | 176.3 / 81.7 | 70.5 / 32.1 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 2049-4096 | 240.3 / 112.1 | 242.7 / 115.5 | 535.3 / 242.9 | 83.4 / 38.9 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 4097-8192 | 339.7 / 147.3 | 117.4 / 58.5 | 983.4 / 403.7 | 63.1 / 27.4 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 8193-16384 | 1,312.5 / 539.5 | 1,389.8 / 567.1 | 2,097.2 / 858.9 | 114.2 / 47.0 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | >16384 | 2,823.9 / 1,157.7 | 3,135.4 / 1,293.0 | 4,312.6 / 1,760.0 | 116.6 / 47.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 0-256 | 25.2 / 11.8 | 19.6 / 9.4 | 61.7 / 27.9 | – / – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 257-512 | 75.8 / 33.8 | 86.1 / 36.7 | 147.9 / 62.6 | – / – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 513-2048 | 71.4 / 33.8 | 52.9 / 25.9 | 218.0 / 106.9 | 47.8 / 22.3 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 2049-4096 | 189.3 / 91.7 | 85.2 / 46.2 | 452.9 / 217.2 | 65.7 / 31.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 4097-8192 | 195.2 / 96.0 | 85.5 / 46.8 | 666.5 / 307.7 | 36.3 / 17.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 8193-16384 | 985.7 / 462.4 | 1,071.9 / 503.7 | 1,780.8 / 809.1 | 85.8 / 40.3 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | >16384 | 2,030.7 / 943.2 | 2,022.2 / 933.4 | 3,835.4 / 1,741.0 | 83.8 / 38.9 |

### Throughput

| Configuration | Clients | Requests | Set repeats | req/s | tokens/s | p50 ms | p95 ms | Errors | Wall time s | CPU cores used | Peak RAM MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Smart Scan -> Runtime Engine | 1 | 200 / 300 | 2 / 3 | 5.40 / 12.79 | 7,982 / 18,912 | 79.4 / 33.6 | 668.0 / 286.3 | 0 / 0 | 37.0 / 23.5 | 3.60 / 6.75 | 972 / 1,700 |
| Smart Scan -> Runtime Engine | 4 | 200 / 400 | 2 / 4 | 5.94 / 15.34 | 8,781 / 22,687 | 381.2 / 147.9 | 2,217.3 / 824.9 | 0 / 0 | 33.7 / 26.1 | 3.85 / 7.64 | 1,137 / 2,041 |
| Smart Scan -> Runtime Engine | 16 | 200 / 400 | 2 / 4 | 5.94 / 15.42 | 8,789 / 22,802 | 2,209.4 / 742.0 | 3,527.6 / 1,868.7 | 0 / 0 | 33.6 / 25.9 | 3.85 / 7.63 | 1,230 / 2,113 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 1 | 200 / 300 | 2 / 3 | 5.79 / 13.50 | 8,565 / 19,957 | 79.4 / 33.5 | 687.1 / 304.6 | 0 / 0 | 34.5 / 22.2 | 3.56 / 6.59 | 1,149 / 1,917 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 4 | 200 / 400 | 2 / 4 | 6.44 / 16.59 | 9,524 / 24,532 | 376.4 / 134.3 | 2,077.7 / 779.4 | 0 / 0 | 31.0 / 24.1 | 3.85 / 7.63 | 1,349 / 2,457 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 16 | 200 / 400 | 2 / 4 | 6.47 / 16.68 | 9,562 / 24,657 | 1,756.1 / 602.4 | 3,367.4 / 1,818.5 | 0 / 0 | 30.9 / 24.0 | 3.84 / 7.63 | 1,419 / 2,593 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 1 | 200 / 300 | 2 / 3 | 6.85 / 14.85 | 10,134 / 21,953 | 50.2 / 21.7 | 740.0 / 342.0 | 0 / 0 | 29.2 / 20.2 | 3.40 / 5.93 | 992 / 1,405 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 4 | 200 / 400 | 2 / 4 | 7.19 / 16.25 | 10,628 / 24,030 | 260.5 / 115.7 | 2,348.0 / 1,066.3 | 0 / 0 | 27.8 / 24.6 | 3.55 / 6.54 | 1,016 / 1,497 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 16 | 200 / 400 | 2 / 4 | 7.21 / 16.29 | 10,656 / 24,092 | 1,594.9 / 723.9 | 3,645.1 / 1,668.2 | 0 / 0 | 27.7 / 24.5 | 3.56 / 6.57 | 1,022 / 1,538 |

Wolf Nano (Internal) has no ark-api path (it is not an extension), so it is not measured.

## Reproduce the MIT part

Everything in the MIT part runs without a licence or a token (without `HF_TOKEN` and `GBENCH_LICENCE`, `gbench speed` measures only the MIT configurations), on a Linux x86-64 host with Docker and 16 vCPUs, for example an AWS `c7i.4xlarge`. From the repository root (the README of this folder explains each step):

```bash
docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile -t patronus-guardrail-bench:local .
cd evaluations/guardrail-benchmark && python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && cp deploy/.env.example deploy/.env
(cd deploy && CALLER_API_KEY=x CALLER_API_KEY_SHA256=x docker compose --profile ark build)
git clone --depth 1 https://github.com/patronus-protect/patronus-security repo
python3 -m gbench data public --repo repo && python3 -m gbench data workload && python3 -m gbench data sample
python3 -m gbench speed --force && python3 -m gbench report
```

`--force` measures again the cases that have a result in `results/latency/`. Every configuration gets the same texts as here; the times depend on the CPU of the host.
