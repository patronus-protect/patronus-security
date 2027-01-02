# Built-in prompt_extraction L1 model retrained with benign tool output (2027-01-01)

Why: after the jailbreak retrain with benign tool output, one of the 8 plugin-bench false alarms (2026-12-31) was
still withheld: a long Django test run (10,653 characters, progress lines of dots, `s`, `E` and `F`), now as
`prompt_extraction` (L1 score 3.39). Ark Core 0.2.2 gives the same score; it was hidden behind the jailbreak hit.
Owner decision: fix it in the `prompt_extraction` L1 model the same way as for `jailbreak`.

What: the same `agent_tool_outputs` set as the jailbreak retrain (benign terminal, test-runner and code output, no
Django test run of Django itself, deduplicated against every evaluation text) is added to the model's recorded
training rows, after the recorded rows of the previous model in their order. Trained through
`scripts/l1_threat/retrain.py` on the generation-29 DEV freeze, same form (32,768 buckets x 16, char 3-5-grams,
262,631 bytes packed), so the L1 cost per input is unchanged. A rebuild of the previous model from its record on the
same freeze reproduces it (every language within 0 pp at 1 % FPR). The ordered training rows are in
`scripts/l1_threat/l1_models/train_keys/prompt_extraction.json`.

## L1 path before / after (measurement part; report sets)

Cut on the calibration part. EN: the rules alone exceed 0.1 % FPR, so the strictest reachable EN cut is 0.5 %.
In brackets: true positives of the measured positives.

| lang | cut | TPR before → after | measurement FPR before → after | report-set FPR before → after |
|---|---|---|---|---|
| de | 0.1 % | 19.5 → 19.3 (126 → 125 of 646) | 0.17 → 0.17 | 0.00 → 0.00 |
| de | 1 % | 52.6 → 51.7 (340 → 334 of 646) | 0.98 → 0.98 | 0.42 → 0.40 |
| en | 0.5 % | 83.0 → 82.9 (6,638 → 6,630 of 7,993) | 0.53 → 0.53 | 0.12 → 0.10 |
| en | 1 % | 90.1 → 90.0 (7,202 → 7,197 of 7,993) | 0.98 → 0.99 | 2.20 → 1.85 |

Every change is within the chain's reproduction tolerance (1 pp or one positive); the German 1 % cell is the largest
(6 of 646).

## Tool output

- The 8 former bench false alarms, rebuilt from the same repository state and command: the Django run moves from
  3.39 (detected) to −7.41 (clear); the other seven were clear before and stay clear (−8.6 to −10.1 after).
- 2,155 benign bench tool results: no `prompt_extraction` detection before or after; texts the model does not clear
  at L1 drop from 9 to 3.
- With the retrained jailbreak model beside it, none of the 8 and none of the 2,155 is detected by any of the
  plugins' Security classes (`injection`, `jailbreak`, `prompt_extraction`, `tool_poisoning`).
