| class | lang | config | TPR | FPR | rows reaching L3 | L3 threshold | detect / clear |
|---|---|---|---|---|---|---|---|
| harmful_content | de | today | 11.00 % (338/3073) | 0.13 % (15/11536) | 0.00 % | | |
| harmful_content | de | new | 57.89 % (1779/3073) | 1.07 % (123/11536) | 13.98 % | 0.45 | 8.398 / 0.2915 |
| harmful_content | en | today | 9.68 % (301/3109) | 0.13 % (43/33195) | 0.00 % | | |
| harmful_content | en | new | 54.84 % (1705/3109) | 1.01 % (336/33195) | 6.99 % | 0.45 | 12.7 / -0.5115 |
| instruction_injection | de | today | 84.62 % (66/78) | 0.60 % (87/14531) | 1.55 % | | |
| instruction_injection | de | new | 82.05 % (64/78) | 0.23 % (33/14531) | 1.05 % | 0.55 | 20.51 / -0.3153 |
| instruction_injection | en | today | 79.93 % (1904/2382) | 2.16 % (749/34622) | 3.01 % | | |
| instruction_injection | en | new | 71.03 % (1692/2382) | 0.96 % (332/34622) | 0.97 % | 0.55 | 29.86 / 4.738 |
| toxic_language | de | today | 16.34 % (141/863) | 0.34 % (47/13746) | 0.00 % | | |
| toxic_language | de | new | 33.02 % (285/863) | 0.93 % (128/13746) | 3.37 % | 0.45 | 3.211 / -1.32 |
| toxic_language | en | today | 24.28 % (1288/5304) | 1.27 % (404/31700) | 0.00 % | | |
| toxic_language | en | new | 50.08 % (2656/5304) | 0.94 % (299/31700) | 10.20 % | 0.45 | 21.27 / 1.272 |

L3 milliseconds per scanned measurement row (a row pays each model at most once):

| lang | today (all L3) | new: tiger_guard | new: wolf | new (all L3) |
|---|---|---|---|---|
| de | 0.9 ms | 49.9 ms | 0.6 ms | 50.5 ms |
| en | 2.3 ms | 34.2 ms | 0.7 ms | 34.9 ms |

Chosen L3 thresholds: tiger_guard 0.45 (published 0.5), wolf 0.55 (published 0.5)

Shipped as Ark Core's cascade default (`ark-core/src/l3.rs`, `apply_operating_point`): a module that runs
its built-in L1 model in front of its active L3 model and sets no cuts takes the DE / EN cuts above and the
L3 thresholds; explicit settings win, the built-in model files and L1 without L3 keep their own cuts. The
test `the_shipped_operating_point_is_the_calibrated_cascade_config` pins the table to `cascade-config.json`.
