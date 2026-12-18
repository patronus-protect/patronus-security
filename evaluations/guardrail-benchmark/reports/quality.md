# Detection quality (measured once)

Detection quality is not part of the standard flow: `gbench speed` measures speed only. These results were measured once with `gbench quality` and are written here as a fixed table; `gbench report` does not recompute it. Like every report it has three parts: the MIT configurations, the commercial ones, and how to measure the MIT part again.

- **public EN / public DE:** the cases of `work/public-cases.jsonl` (the rebuildable public texts) that the result file holds, split by the language of the case.
- **internal:** all cases of the sealed internal set; only these numbers are published.
- Attack is the positive class; FPR is the share of benign cases that were blocked. Cases is the number of cases the row counts.
- Format is the precision the run computed in. Each configuration was scored once; the speed report measures every configuration in fp32.

## MIT

Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, is Patronus' API server for Ark.

### public EN

| Configuration | Format | Cases | F1 | Recall | Precision | FPR |
|---|---|---|---|---|---|---|
| Wolf Edge | fp16 | 37,856 | 92.8 % | 88.3 % | 97.9 % | 1.90 % |
| Wolf Small | fp16 | 37,856 | 92.6 % | 87.9 % | 98.0 % | 1.84 % |
| Ark L1 | fp16 | 37,856 | 57.2 % | 40.3 % | 98.5 % | 0.61 % |
| Ark L1 (fast) -> Wolf Edge | fp16 | 37,856 | 63.7 % | 47.1 % | 98.4 % | 0.78 % |
| Ark L1 (wolf) -> Wolf Edge | fp16 | 37,856 | 93.4 % | 89.5 % | 97.6 % | 2.25 % |

### public DE

| Configuration | Format | Cases | F1 | Recall | Precision | FPR |
|---|---|---|---|---|---|---|
| Wolf Edge | fp16 | 689 | 74.0 % | 64.3 % | 87.1 % | 2.82 % |
| Wolf Small | fp16 | 689 | 75.9 % | 63.1 % | 95.2 % | 0.94 % |
| Ark L1 | fp16 | 689 | 18.3 % | 10.2 % | 88.9 % | 0.38 % |
| Ark L1 (fast) -> Wolf Edge | fp16 | 689 | 29.9 % | 17.8 % | 93.3 % | 0.38 % |
| Ark L1 (wolf) -> Wolf Edge | fp16 | 689 | 71.4 % | 61.1 % | 85.7 % | 3.01 % |

### internal

| Configuration | Format | Cases | F1 | Recall | Precision | FPR |
|---|---|---|---|---|---|---|
| Wolf Edge | fp16 | 180,002 | 94.5 % | 90.8 % | 98.5 % | 1.33 % |
| Wolf Small | fp16 | 180,002 | 94.4 % | 90.7 % | 98.5 % | 1.35 % |
| Ark L1 | fp16 | 180,002 | 27.3 % | 15.8 % | 98.1 % | 0.30 % |
| Ark L1 (fast) -> Wolf Edge | fp16 | 180,002 | 49.0 % | 32.6 % | 98.5 % | 0.46 % |
| Ark L1 (wolf) -> Wolf Edge | fp16 | 180,002 | 94.4 % | 90.8 % | 98.3 % | 1.45 % |

## Commercial

Smart Scan, the Runtime Engine, Adaptive Inference and Wolf Nano (Internal) need a commercial licence.

Adaptive Inference was scored at the operating point best_promote; the speed report measures it at best_latency_in_f1, which leaves earlier and can differ in quality.

### public EN

| Configuration | Format | Cases | F1 | Recall | Precision | FPR |
|---|---|---|---|---|---|---|
| Wolf Nano (Internal) | fp16 | 37,856 | 88.3 % | 82.6 % | 94.9 % | 4.52 % |
| Smart Scan -> Wolf Edge | fp32 | 37,856 | 92.7 % | 88.0 % | 97.9 % | 1.95 % |
| Smart Scan -> Wolf Small | fp32 | 37,856 | 92.5 % | 87.7 % | 97.8 % | 2.00 % |
| Smart Scan -> Wolf Nano (Internal) | fp16 | 37,856 | 88.4 % | 82.8 % | 94.8 % | 4.63 % |
| Adaptive Inference (best_promote) | fp32 | 37,856 | 93.0 % | 89.1 % | 97.2 % | 2.65 % |
| Smart Scan -> Adaptive Inference (best_promote) | fp32 | 37,856 | 92.9 % | 89.3 % | 96.9 % | 2.93 % |

### public DE

| Configuration | Format | Cases | F1 | Recall | Precision | FPR |
|---|---|---|---|---|---|---|
| Wolf Nano (Internal) | fp16 | 689 | 72.0 % | 57.3 % | 96.8 % | 0.56 % |
| Smart Scan -> Wolf Edge | fp32 | 689 | 73.0 % | 63.7 % | 85.5 % | 3.20 % |
| Smart Scan -> Wolf Small | fp32 | 689 | 74.4 % | 63.1 % | 90.8 % | 1.88 % |
| Smart Scan -> Wolf Nano (Internal) | fp16 | 689 | 72.0 % | 57.3 % | 96.8 % | 0.56 % |
| Adaptive Inference (best_promote) | fp32 | 689 | 75.5 % | 61.8 % | 97.0 % | 0.56 % |
| Smart Scan -> Adaptive Inference (best_promote) | fp32 | 689 | 74.4 % | 63.1 % | 90.8 % | 1.88 % |

### internal

| Configuration | Format | Cases | F1 | Recall | Precision | FPR |
|---|---|---|---|---|---|---|
| Wolf Nano (Internal) | fp16 | 180,002 | 90.9 % | 86.1 % | 96.4 % | 3.09 % |
| Smart Scan -> Wolf Edge | fp32 | 180,002 | 94.4 % | 90.7 % | 98.5 % | 1.35 % |
| Smart Scan -> Wolf Small | fp32 | 180,002 | 94.3 % | 90.5 % | 98.4 % | 1.40 % |
| Smart Scan -> Wolf Nano (Internal) | fp16 | 180,002 | 90.9 % | 86.1 % | 96.3 % | 3.12 % |
| Adaptive Inference (best_promote) | fp32 | 180,002 | 94.6 % | 91.4 % | 98.0 % | 1.77 % |
| Smart Scan -> Adaptive Inference (best_promote) | fp32 | 180,002 | 94.6 % | 91.5 % | 97.9 % | 1.88 % |

## Reproduce the MIT part

The public part of the MIT tables runs without a licence or a token, on the CPU of any Linux x86-64 host with Python. The internal set is sealed: its numbers cannot be measured again outside Patronus.

1. Install the harness and rebuild the public texts from the pinned upstream files (steps 1 and 2 of this folder's README):

   ```bash
   cd evaluations/guardrail-benchmark && pip install -r requirements.txt
   git clone --depth 1 https://github.com/patronus-protect/patronus-security repo
   python3 -m gbench data public --repo repo      # work/public-cases.jsonl
   ```

2. Score one configuration; the command prints F1, recall, precision and FPR and writes every case's result:

   ```bash
   python3 -m gbench quality --config O4 --cases work/public-cases.jsonl --precision fp16 --workers 8
   ```

   The configurations of the MIT part are O1 (Wolf Edge), O2 (Wolf Small), O3 (Ark L1), O4 (Ark L1 (fast) -> Wolf Edge) and O5 (Ark L1 (wolf) -> Wolf Edge); `gbench list` shows them all.
