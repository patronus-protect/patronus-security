# Built-in jailbreak L1 model retrained with benign tool output (2027-01-01)

Why: on a plugin bench (coding agents with the Patronus plugins on public mini-benchmarks, 2026-12-31) the jailbreak
L1 model detected 8 benign tool results: 7 Django test-runner outputs and one check-script output over a contract
("key : FOUND" lines). Owner decision: jailbreak stays checked on tool results; the false alarms are fixed with L1
training data (Wolf is not retrained).

What: the frozen training split gains `agent_tool_outputs`, benign terminal, test-runner and code output (no Django
test run of Django itself), deduplicated against every evaluation text (mix calibration and measurement parts, report sets, bench texts, the rebuilt false alarms, holdout
keys). No jailbreak was inserted into these carriers: every variant that did cost German recall at the 1 % cut. Trained
through `scripts/l1_threat/retrain.py` on the generation-29 DEV freeze, same form (32,768 buckets x 16, char 3-5-grams,
262,616 bytes packed), so the L1 cost per input is unchanged. The ordered training rows are in
`scripts/l1_threat/l1_models/train_keys/jailbreak.json`.

## L1 path before / after (measurement part; report sets)

Cut on the calibration part. EN: the rules alone exceed 0.1 % FPR, so the strictest reachable EN cut is 0.5 %.

| lang | cut | TPR before → after | measurement FPR before → after | report-set FPR before → after |
|---|---|---|---|---|
| de | 0.1 % | 18.8 → 19.2 | 0.08 → 0.08 | 0.02 → 0.03 |
| de | 1 % | 34.1 → 34.1 | 0.96 → 0.98 | 0.30 → 0.26 |
| en | 0.5 % | 18.7 → 18.8 | 0.51 → 0.50 | 0.06 → 0.06 |
| en | 1 % | 32.0 → 32.3 | 0.94 → 0.94 | 0.21 → 0.20 |

## Tool output

- The 8 bench false alarms, rebuilt from the same repository state and command: all detected before (scores +5.2 to
  +10.9), all clear after (−5.4 to −8.1). On the 2,155 benign bench tool results: no detection before or after; texts
  not cleared by the model at L1 drop from 232 to 4.
- Jailbreaks of the measurement part inserted into held-out carriers (700 each): code 73 → 73 and web 75 → 75 (all of
  them rule hits), terminal 77 → 68 (rules 65 → 65, model 12 → 3). The 9 lost cases sat just above the old model's cut
  and were lifted by the same terminal bias that made the false alarms.

Next: jailbreaks hidden in tool output are mostly caught by the rules, not by the model, which averages over the whole
chunk. Scoring per text kind and per line is the follow-up.
