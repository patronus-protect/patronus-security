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

### Memory and wall time

Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the file cache) of the ark-api worker during the case, sampled from its cgroup.

| Configuration | vCPU | Peak RAM MiB | Wall time s |
|---|---|---|---|
| Ark L1 | 4 | 4,421 | 76 |
| Ark L1 | 8 | 5,261 | 86 |
| Ark L1 (standard) -> Wolf Edge | 4 | 968 | 100 |
| Ark L1 (standard) -> Wolf Edge | 8 | 1,744 | 91 |
| Ark L1 (fast) -> Wolf Edge | 4 | 1,970 | 218 |
| Ark L1 (fast) -> Wolf Edge | 8 | 2,608 | 214 |
| Ark L1 (wolf) -> Wolf Edge | 4 | 1,554 | 1,007 |
| Ark L1 (wolf) -> Wolf Edge | 8 | 3,244 | 561 |
| Wolf Edge | 4 | 1,406 | 1,104 |
| Wolf Edge | 8 | 3,019 | 610 |

### Latency per length band

One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).

| Configuration | Wolf tokens | Texts | mean ms | p50 ms | p95 ms | ms per 1,000 tokens |
|---|---|---|---|---|---|---|
| Ark L1, 4 vCPU | 0-256 | 20 | 3.1 | 2.6 | 5.3 | – |
| Ark L1, 4 vCPU | 257-512 | 20 | 3.6 | 3.3 | 4.3 | – |
| Ark L1, 4 vCPU | 513-2048 | 20 | 5.5 | 5.2 | 8.2 | 4.0 |
| Ark L1, 4 vCPU | 2049-4096 | 20 | 8.0 | 7.2 | 14.5 | 2.8 |
| Ark L1, 4 vCPU | 4097-8192 | 20 | 11.7 | 11.4 | 18.4 | 2.2 |
| Ark L1, 4 vCPU | 8193-16384 | 20 | 19.4 | 19.1 | 26.6 | 1.7 |
| Ark L1, 4 vCPU | >16384 | 20 | 34.0 | 35.1 | 45.0 | 1.4 |
| Ark L1, 8 vCPU | 0-256 | 20 | 2.5 | 2.1 | 4.9 | – |
| Ark L1, 8 vCPU | 257-512 | 20 | 2.8 | 2.7 | 3.2 | – |
| Ark L1, 8 vCPU | 513-2048 | 20 | 4.4 | 3.9 | 6.3 | 3.2 |
| Ark L1, 8 vCPU | 2049-4096 | 20 | 6.5 | 5.6 | 11.7 | 2.3 |
| Ark L1, 8 vCPU | 4097-8192 | 20 | 9.6 | 9.2 | 15.8 | 1.8 |
| Ark L1, 8 vCPU | 8193-16384 | 20 | 16.3 | 15.9 | 22.7 | 1.4 |
| Ark L1, 8 vCPU | >16384 | 20 | 28.8 | 29.5 | 38.7 | 1.2 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 0-256 | 20 | 3.7 | 2.5 | 8.2 | – |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 257-512 | 20 | 19.0 | 3.5 | 143.8 | – |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 513-2048 | 20 | 38.3 | 4.9 | 331.5 | 45.3 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 2049-4096 | 20 | 65.5 | 7.3 | 369.8 | 22.8 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 4097-8192 | 20 | 111.3 | 13.3 | 370.7 | 20.7 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 8193-16384 | 20 | 215.7 | 216.6 | 345.1 | 18.8 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | >16384 | 20 | 222.4 | 231.4 | 377.1 | 9.2 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 0-256 | 20 | 3.3 | 2.3 | 6.9 | – |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 257-512 | 20 | 14.8 | 3.0 | 110.2 | – |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 513-2048 | 20 | 29.3 | 4.8 | 248.9 | 34.2 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 2049-4096 | 20 | 49.7 | 6.3 | 281.5 | 17.3 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 4097-8192 | 20 | 84.7 | 11.6 | 281.9 | 15.7 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 8193-16384 | 20 | 164.8 | 165.1 | 265.3 | 14.3 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | >16384 | 20 | 171.8 | 185.4 | 287.8 | 7.1 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 0-256 | 20 | 3.9 | 2.7 | 7.5 | – |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 257-512 | 20 | 19.4 | 3.8 | 144.5 | – |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 513-2048 | 20 | 6.3 | 5.7 | 9.1 | 4.7 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 2049-4096 | 20 | 31.3 | 9.0 | 18.2 | 10.9 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 4097-8192 | 20 | 40.6 | 14.7 | 104.8 | 7.5 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 8193-16384 | 20 | 128.5 | 24.5 | 756.2 | 11.2 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | >16384 | 20 | 69.6 | 45.6 | 142.7 | 2.9 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 0-256 | 20 | 3.2 | 2.2 | 6.1 | – |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 257-512 | 20 | 14.8 | 2.9 | 110.7 | – |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 513-2048 | 20 | 5.0 | 4.8 | 7.4 | 3.7 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 2049-4096 | 20 | 23.6 | 7.1 | 14.3 | 8.2 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 4097-8192 | 20 | 31.2 | 11.3 | 80.3 | 5.8 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 8193-16384 | 20 | 96.8 | 21.0 | 557.4 | 8.4 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | >16384 | 20 | 55.7 | 37.9 | 112.7 | 2.3 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 0-256 | 20 | 43.4 | 21.5 | 101.2 | – |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 257-512 | 20 | 166.9 | 162.7 | 225.8 | – |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 513-2048 | 20 | 849.2 | 643.8 | 1,530.6 | 876.9 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 2049-4096 | 20 | 1,638.7 | 1,963.8 | 2,174.0 | 568.8 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 4097-8192 | 20 | 2,858.4 | 2,532.7 | 4,099.9 | 531.1 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 8193-16384 | 20 | 6,030.4 | 5,991.3 | 8,361.1 | 524.9 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | >16384 | 20 | 12,066.6 | 12,866.5 | 17,876.0 | 498.1 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 0-256 | 20 | 35.3 | 17.5 | 80.0 | – |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 257-512 | 20 | 128.9 | 127.9 | 170.4 | – |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 513-2048 | 20 | 666.9 | 477.0 | 1,222.0 | 694.2 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 2049-4096 | 20 | 1,306.4 | 1,574.6 | 1,635.1 | 453.5 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 4097-8192 | 20 | 1,585.4 | 1,655.1 | 1,787.6 | 294.6 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 8193-16384 | 20 | 2,997.3 | 3,346.5 | 3,732.8 | 260.9 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | >16384 | 20 | 5,705.4 | 5,896.0 | 8,461.2 | 235.5 |
| Wolf Edge, 4 vCPU | 0-256 | 20 | 50.7 | 25.9 | 109.8 | – |
| Wolf Edge, 4 vCPU | 257-512 | 20 | 176.9 | 167.8 | 226.4 | – |
| Wolf Edge, 4 vCPU | 513-2048 | 20 | 932.0 | 637.3 | 1,534.1 | 876.3 |
| Wolf Edge, 4 vCPU | 2049-4096 | 20 | 1,986.0 | 1,968.6 | 2,064.3 | 689.3 |
| Wolf Edge, 4 vCPU | 4097-8192 | 20 | 3,157.2 | 2,828.2 | 4,085.5 | 586.6 |
| Wolf Edge, 4 vCPU | 8193-16384 | 20 | 6,561.7 | 6,027.7 | 8,333.0 | 571.1 |
| Wolf Edge, 4 vCPU | >16384 | 20 | 13,312.3 | 12,923.4 | 17,898.6 | 549.5 |
| Wolf Edge, 8 vCPU | 0-256 | 20 | 40.9 | 21.7 | 85.3 | – |
| Wolf Edge, 8 vCPU | 257-512 | 20 | 134.8 | 129.5 | 169.4 | – |
| Wolf Edge, 8 vCPU | 513-2048 | 20 | 728.0 | 480.3 | 1,221.5 | 693.4 |
| Wolf Edge, 8 vCPU | 2049-4096 | 20 | 1,586.5 | 1,579.0 | 1,624.9 | 550.7 |
| Wolf Edge, 8 vCPU | 4097-8192 | 20 | 1,667.4 | 1,642.2 | 1,763.6 | 309.8 |
| Wolf Edge, 8 vCPU | 8193-16384 | 20 | 3,238.1 | 3,322.3 | 3,687.3 | 281.8 |
| Wolf Edge, 8 vCPU | >16384 | 20 | 6,227.7 | 5,855.6 | 8,405.4 | 257.1 |

### Throughput

| Configuration | Clients | Requests | Set repeats | req/s | tokens/s | p50 ms | p95 ms | Errors | Wall time s | CPU cores used | Peak RAM MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Ark L1, 4 vCPU | 1 | 4600 | 46 | 227.68 | 336,641 | 3.0 | 11.0 | 0 | 20.2 | 0.62 | 748 |
| Ark L1, 4 vCPU | 4 | 15900 | 159 | 794.82 | 1,175,169 | 3.1 | 11.8 | 0 | 20.0 | 2.26 | 2,448 |
| Ark L1, 4 vCPU | 16 | 18500 | 185 | 924.43 | 1,366,813 | 13.1 | 24.4 | 0 | 20.0 | 2.74 | 4,421 |
| Ark L1, 8 vCPU | 1 | 5800 | 58 | 286.40 | 423,460 | 2.3 | 8.7 | 0 | 20.3 | 0.62 | 989 |
| Ark L1, 8 vCPU | 4 | 18500 | 185 | 923.90 | 1,366,016 | 2.6 | 10.3 | 0 | 20.0 | 2.38 | 2,965 |
| Ark L1, 8 vCPU | 16 | 21400 | 214 | 1,070.00 | 1,582,043 | 9.7 | 27.8 | 0 | 20.0 | 4.60 | 5,261 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 1 | 500 | 5 | 21.70 | 32,080 | 3.1 | 303.8 | 0 | 23.0 | 1.73 | 555 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 4 | 900 | 9 | 42.20 | 62,401 | 4.0 | 576.0 | 0 | 21.3 | 3.47 | 869 |
| Ark L1 (standard) -> Wolf Edge, 4 vCPU | 16 | 900 | 9 | 43.19 | 63,863 | 186.0 | 862.5 | 0 | 20.8 | 3.52 | 968 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 1 | 600 | 6 | 28.56 | 42,229 | 2.6 | 228.3 | 0 | 21.0 | 1.70 | 641 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 4 | 2000 | 20 | 98.26 | 145,277 | 2.6 | 273.3 | 0 | 20.4 | 6.37 | 1,526 |
| Ark L1 (standard) -> Wolf Edge, 8 vCPU | 16 | 2000 | 20 | 99.70 | 147,414 | 14.6 | 508.0 | 0 | 20.1 | 6.47 | 1,744 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 1 | 2200 | 22 | 109.94 | 162,544 | 3.1 | 16.0 | 0 | 20.0 | 1.20 | 731 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 4 | 4900 | 49 | 242.97 | 359,240 | 4.2 | 25.0 | 0 | 20.2 | 2.79 | 1,438 |
| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 16 | 5000 | 50 | 248.51 | 367,433 | 28.8 | 56.4 | 0 | 20.1 | 2.83 | 1,970 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 1 | 2900 | 29 | 139.99 | 206,975 | 2.5 | 13.2 | 0 | 20.7 | 1.18 | 911 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 4 | 7100 | 71 | 350.87 | 518,782 | 2.7 | 18.8 | 0 | 20.2 | 3.21 | 1,841 |
| Ark L1 (fast) -> Wolf Edge, 8 vCPU | 16 | 7100 | 71 | 351.32 | 519,434 | 12.8 | 40.0 | 0 | 20.2 | 3.80 | 2,608 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 1 | 100 | 1 | 1.19 | 1,760 | 135.2 | 3,483.8 | 0 | 84.0 | 2.87 | 1,539 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 4 | 100 | 1 | 1.57 | 2,327 | 879.1 | 11,266.4 | 0 | 63.5 | 3.82 | 1,547 |
| Ark L1 (wolf) -> Wolf Edge, 4 vCPU | 16 | 100 | 1 | 1.58 | 2,329 | 5,784.6 | 19,212.1 | 0 | 63.5 | 3.83 | 1,554 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 1 | 100 | 1 | 1.88 | 2,779 | 104.5 | 1,676.8 | 0 | 53.2 | 3.71 | 3,213 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 4 | 100 | 1 | 3.66 | 5,417 | 275.4 | 5,717.3 | 0 | 27.3 | 7.48 | 3,231 |
| Ark L1 (wolf) -> Wolf Edge, 8 vCPU | 16 | 100 | 1 | 3.68 | 5,444 | 2,217.0 | 10,957.9 | 0 | 27.2 | 7.48 | 3,244 |
| Wolf Edge, 4 vCPU | 1 | 100 | 1 | 1.07 | 1,577 | 145.5 | 3,573.4 | 0 | 93.8 | 2.87 | 1,402 |
| Wolf Edge, 4 vCPU | 4 | 100 | 1 | 1.41 | 2,085 | 1,317.9 | 8,976.4 | 0 | 70.9 | 3.81 | 1,404 |
| Wolf Edge, 4 vCPU | 16 | 100 | 1 | 1.41 | 2,085 | 6,777.3 | 20,784.6 | 0 | 70.9 | 3.81 | 1,406 |
| Wolf Edge, 8 vCPU | 1 | 100 | 1 | 1.69 | 2,493 | 113.3 | 1,660.4 | 0 | 59.3 | 3.71 | 3,006 |
| Wolf Edge, 8 vCPU | 4 | 100 | 1 | 3.28 | 4,847 | 295.2 | 4,993.3 | 0 | 30.5 | 7.38 | 3,012 |
| Wolf Edge, 8 vCPU | 16 | 100 | 1 | 3.33 | 4,919 | 3,033.8 | 10,638.9 | 0 | 30.1 | 7.52 | 3,019 |

## Commercial

Smart Scan, the Runtime Engine and Adaptive Inference need a commercial licence: ark-api loads them as signed extensions from their licensed Hugging Face repositories.

### How each configuration reads a text

| Configuration | How it reads a text |
|---|---|
| Smart Scan -> Runtime Engine | L1 off; Smart Scan selects the regions of the text Wolf reads, and the Runtime Engine runs Wolf Edge on them in windows of 2,048 tokens, overlap 64, smoothmax over the windows |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | Ark L1 (wolf cuts) first; what it does not decide goes to Smart Scan, then to the Runtime Engine as in the row above |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | Ark L1 (wolf cuts) first; Smart Scan selects the regions; Adaptive Inference reads them with Wolf Small's early exits (after layer 0, 4, 10 or 16, operating point best_latency_in_f1), and what it does not decide Wolf Small reads on the Runtime Engine in windows of 2,048 tokens, overlap 64, smoothmax over the windows |

### Memory and wall time

Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the file cache) of the ark-api worker during the case, sampled from its cgroup.
In the Runtime Engine rows it includes the activation buffers every scanning thread keeps between runs (Ark sets PATRONUS_EP_KEEP_MB to 4,096), which grow with the longest window the thread has run.

| Configuration | vCPU | Peak RAM MiB | Wall time s |
|---|---|---|---|
| Smart Scan -> Runtime Engine | 4 | 1,230 | 235 |
| Smart Scan -> Runtime Engine | 8 | 2,113 | 139 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 4 | 1,419 | 215 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine | 8 | 2,593 | 127 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 4 | 1,022 | 176 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine | 8 | 1,538 | 120 |

### Latency per length band

One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).

| Configuration | Wolf tokens | Texts | mean ms | p50 ms | p95 ms | ms per 1,000 tokens |
|---|---|---|---|---|---|---|
| Smart Scan -> Runtime Engine, 4 vCPU | 0-256 | 20 | 36.5 | 22.9 | 70.0 | – |
| Smart Scan -> Runtime Engine, 4 vCPU | 257-512 | 20 | 96.1 | 96.0 | 118.3 | – |
| Smart Scan -> Runtime Engine, 4 vCPU | 513-2048 | 20 | 107.9 | 77.2 | 184.5 | 69.6 |
| Smart Scan -> Runtime Engine, 4 vCPU | 2049-4096 | 20 | 356.4 | 333.0 | 615.4 | 123.7 |
| Smart Scan -> Runtime Engine, 4 vCPU | 4097-8192 | 20 | 367.2 | 119.8 | 981.3 | 68.2 |
| Smart Scan -> Runtime Engine, 4 vCPU | 8193-16384 | 20 | 1,428.7 | 1,418.1 | 2,079.6 | 124.4 |
| Smart Scan -> Runtime Engine, 4 vCPU | >16384 | 20 | 3,046.5 | 3,118.2 | 4,281.4 | 125.7 |
| Smart Scan -> Runtime Engine, 8 vCPU | 0-256 | 20 | 14.6 | 8.5 | 27.6 | – |
| Smart Scan -> Runtime Engine, 8 vCPU | 257-512 | 20 | 40.7 | 39.1 | 48.5 | – |
| Smart Scan -> Runtime Engine, 8 vCPU | 513-2048 | 20 | 46.5 | 31.8 | 83.1 | 29.5 |
| Smart Scan -> Runtime Engine, 8 vCPU | 2049-4096 | 20 | 156.4 | 148.5 | 261.1 | 54.3 |
| Smart Scan -> Runtime Engine, 8 vCPU | 4097-8192 | 20 | 154.5 | 51.9 | 399.8 | 28.7 |
| Smart Scan -> Runtime Engine, 8 vCPU | 8193-16384 | 20 | 580.5 | 582.0 | 844.8 | 50.5 |
| Smart Scan -> Runtime Engine, 8 vCPU | >16384 | 20 | 1,233.5 | 1,284.2 | 1,723.2 | 50.9 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 0-256 | 20 | 31.9 | 21.7 | 62.4 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 257-512 | 20 | 93.6 | 94.9 | 120.7 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 513-2048 | 20 | 91.1 | 76.4 | 176.3 | 70.5 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 2049-4096 | 20 | 240.3 | 242.7 | 535.3 | 83.4 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 4097-8192 | 20 | 339.7 | 117.4 | 983.4 | 63.1 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 8193-16384 | 20 | 1,312.5 | 1,389.8 | 2,097.2 | 114.2 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | >16384 | 20 | 2,823.9 | 3,135.4 | 4,312.6 | 116.6 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 0-256 | 20 | 13.5 | 8.3 | 27.3 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 257-512 | 20 | 40.0 | 41.4 | 49.0 | – |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 513-2048 | 20 | 41.5 | 34.8 | 81.7 | 32.1 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 2049-4096 | 20 | 112.1 | 115.5 | 242.9 | 38.9 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 4097-8192 | 20 | 147.3 | 58.5 | 403.7 | 27.4 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 8193-16384 | 20 | 539.5 | 567.1 | 858.9 | 47.0 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | >16384 | 20 | 1,157.7 | 1,293.0 | 1,760.0 | 47.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 0-256 | 20 | 25.2 | 19.6 | 61.7 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 257-512 | 20 | 75.8 | 86.1 | 147.9 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 513-2048 | 20 | 71.4 | 52.9 | 218.0 | 47.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 2049-4096 | 20 | 189.3 | 85.2 | 452.9 | 65.7 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 4097-8192 | 20 | 195.2 | 85.5 | 666.5 | 36.3 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 8193-16384 | 20 | 985.7 | 1,071.9 | 1,780.8 | 85.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | >16384 | 20 | 2,030.7 | 2,022.2 | 3,835.4 | 83.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 0-256 | 20 | 11.8 | 9.4 | 27.9 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 257-512 | 20 | 33.8 | 36.7 | 62.6 | – |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 513-2048 | 20 | 33.8 | 25.9 | 106.9 | 22.3 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 2049-4096 | 20 | 91.7 | 46.2 | 217.2 | 31.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 4097-8192 | 20 | 96.0 | 46.8 | 307.7 | 17.8 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 8193-16384 | 20 | 462.4 | 503.7 | 809.1 | 40.3 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | >16384 | 20 | 943.2 | 933.4 | 1,741.0 | 38.9 |

### Throughput

| Configuration | Clients | Requests | Set repeats | req/s | tokens/s | p50 ms | p95 ms | Errors | Wall time s | CPU cores used | Peak RAM MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Smart Scan -> Runtime Engine, 4 vCPU | 1 | 200 | 2 | 5.40 | 7,982 | 79.4 | 668.0 | 0 | 37.0 | 3.60 | 972 |
| Smart Scan -> Runtime Engine, 4 vCPU | 4 | 200 | 2 | 5.94 | 8,781 | 381.2 | 2,217.3 | 0 | 33.7 | 3.85 | 1,137 |
| Smart Scan -> Runtime Engine, 4 vCPU | 16 | 200 | 2 | 5.94 | 8,789 | 2,209.4 | 3,527.6 | 0 | 33.6 | 3.85 | 1,230 |
| Smart Scan -> Runtime Engine, 8 vCPU | 1 | 300 | 3 | 12.79 | 18,912 | 33.6 | 286.3 | 0 | 23.5 | 6.75 | 1,700 |
| Smart Scan -> Runtime Engine, 8 vCPU | 4 | 400 | 4 | 15.34 | 22,687 | 147.9 | 824.9 | 0 | 26.1 | 7.64 | 2,041 |
| Smart Scan -> Runtime Engine, 8 vCPU | 16 | 400 | 4 | 15.42 | 22,802 | 742.0 | 1,868.7 | 0 | 25.9 | 7.63 | 2,113 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 1 | 200 | 2 | 5.79 | 8,565 | 79.4 | 687.1 | 0 | 34.5 | 3.56 | 1,149 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 4 | 200 | 2 | 6.44 | 9,524 | 376.4 | 2,077.7 | 0 | 31.0 | 3.85 | 1,349 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 4 vCPU | 16 | 200 | 2 | 6.47 | 9,562 | 1,756.1 | 3,367.4 | 0 | 30.9 | 3.84 | 1,419 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 1 | 300 | 3 | 13.50 | 19,957 | 33.5 | 304.6 | 0 | 22.2 | 6.59 | 1,917 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 4 | 400 | 4 | 16.59 | 24,532 | 134.3 | 779.4 | 0 | 24.1 | 7.63 | 2,457 |
| Ark L1 (wolf) -> Smart Scan -> Runtime Engine, 8 vCPU | 16 | 400 | 4 | 16.68 | 24,657 | 602.4 | 1,818.5 | 0 | 24.0 | 7.63 | 2,593 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 1 | 200 | 2 | 6.85 | 10,134 | 50.2 | 740.0 | 0 | 29.2 | 3.40 | 992 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 4 | 200 | 2 | 7.19 | 10,628 | 260.5 | 2,348.0 | 0 | 27.8 | 3.55 | 1,016 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 4 vCPU | 16 | 200 | 2 | 7.21 | 10,656 | 1,594.9 | 3,645.1 | 0 | 27.7 | 3.56 | 1,022 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 1 | 300 | 3 | 14.85 | 21,953 | 21.7 | 342.0 | 0 | 20.2 | 5.93 | 1,405 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 4 | 400 | 4 | 16.25 | 24,030 | 115.7 | 1,066.3 | 0 | 24.6 | 6.54 | 1,497 |
| Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1) -> Runtime Engine, 8 vCPU | 16 | 400 | 4 | 16.29 | 24,092 | 723.9 | 1,668.2 | 0 | 24.5 | 6.57 | 1,538 |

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
   python3 -m gbench speed --force
   python3 -m gbench report
   ```

`--force` measures every case again: the results of this report are in `results/latency/` and a case with a result is skipped otherwise. Every configuration gets the same texts as here, so the length bands hold the same texts; the times depend on the CPU of the host.

## Not supported

| Combination | Why it is not run |
|---|---|
| Wolf Nano (Internal) | has no ark-api path (it is not an extension), so it is not measured. |
