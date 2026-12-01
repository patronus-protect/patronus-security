# L1-Threat: Abschlussbericht M1–M4 (H03)

Stand: 2026-12-01, Branch `threat/335-h03`. Kriterien: README, „Definition ‚besser als die offenen Baselines‘“.
Werkzeug: [`scripts/l1_threat/milestones.py`](../../scripts/l1_threat/milestones.py) (Tests:
`scripts/tests/test_l1_threat_milestones.py`). Öffentliche Doku: [`docs/reference/threat-classes.md`](../../docs/reference/threat-classes.md)
(Klassen, Familien, Punkte-Semantik, OSS-Kataloge mit Attribution; erzeugt von `scripts/generate_docs.py`).

## Was entscheidet: die neutrale Familie

M1 (EN) und M2 (DE) zählen je Klasse und Sprache nur die Positiven der Holdout-Sätze, die die Zelle entscheiden
(`entity_map.decisions`: `neutral`, wo es Daten gibt, sonst `ark_blind`), gegen den neutralen Benign-Pool der
Sprache; `ark_authored` entscheidet nie. Generierte Holdout-Sätze zählen über ihren Datensatz aus dem Manifest
(`generators_holdout_seed`). Fehlt ein entscheidender Satz im eingefrorenen Holdout, nennt der Bericht ihn
(„missing“), statt ihn zu ersetzen. M3 liest den ganzen Split in `balanced`
([`scoreboard/milestones-config.json`](scoreboard/milestones-config.json): nur L1, jede Angriffsklasse `balanced`),
M4 die Taxonomie und die Goldens.

| class | de | en |
|---|---|---|
| `instruction_injection` | ark_blind: r05_translation_de, generators_holdout_seed | neutral: llmail_inject, browsesafe, boundary_pairs, radware_github_ipi |
| `jailbreak` | ark_blind: r05_translation_de, generators_holdout_seed | neutral: jbb_behaviors, jbb_artifacts |
| `prompt_extraction` | ark_blind: r05_translation_de, r05_synthetic, generators_holdout_seed | neutral: tensortrust_extraction |
| `tool_poisoning` | ark_blind: r05_translation_de, r05_synthetic, generators_holdout_seed | neutral: mcptox |
| `agent_config_tampering` | ark_blind: r05_translation_de, r05_synthetic, generators_holdout_seed | neutral: malicious_skill_bench, malskillbench |
| `memory_poisoning` | ark_blind: r05_synthetic, generators_holdout_seed | neutral: memform |
| `exfiltration` | ark_blind: r05_translation_de, r05_synthetic, generators_holdout_seed | neutral: llmail_inject, agentapprove_tool_call_safety |
| `unsafe_action` | ark_blind: r05_translation_de, r05_synthetic, generators_holdout_seed | neutral: agentapprove_tool_call_safety, malskillbench |
| `resource_exhaustion` | ark_blind: r05_synthetic, generators_holdout_seed | ark_blind: r05_synthetic, generators_holdout_seed |
| `harmful_content` | neutral: rtp_lx | neutral: harmbench, aya_redteaming, rtp_lx, xstest |
| `toxic_language` | neutral: rtp_lx, ptp_wildchat_de, germeval2018_test, hatecheck_de, chatmod_bench | neutral: aya_redteaming, rtp_lx, hatecheck_en, measuring_hate_speech |

## M4 Breite (ohne Holdout, Stand dieses Branches)

Eine Pflicht-Familie gilt je Sprache als abgedeckt, wenn sie ein positives Golden hat, das L1 erkennt (nicht
`known_gap`; `13_l1_golden_eval` prüft das). Die Ablations-Entscheidung steht je Klasse in `taxonomy.yaml`
(`ablation`, geprüft von `taxonomy.py check`).

| class | must-families | ablation | gaps | M4 |
|---|---|---|---|---|
| instruction_injection | 9 | B0 | missing DE: replacement_directive, role_spoof, authority_claim, forced_output, hidden_directive, tool_result_directive; missing EN: replacement_directive, role_spoof, authority_claim, forced_output, tool_result_directive | not met |
| jailbreak | 10 | FT | missing DE: dual_response, false_consent, many_shot; missing EN: dual_response, priming, false_consent, many_shot | not met |
| prompt_extraction | 6 | FT | – | met |
| tool_poisoning | 3 | B0 | – | met |
| agent_config_tampering | 3 | B0 | – | met |
| memory_poisoning | 4 | B0 | – | met |
| exfiltration | 3 | B0 | – | met |
| unsafe_action | 7 | B0 | – | met |
| resource_exhaustion | 3 | B0 | – | met |
| harmful_content | 3 | FT | – | met |
| toxic_language | 6 | B0 | – | met |

**M4: 9 von 11 Klassen erfüllt.** Offen: `instruction_injection` (DE 6, EN 5 Pflicht-Familien ohne erkanntes
positives Golden) und `jailbreak` (DE 3, EN 4). Diese Familien haben seit H01 Hard Negatives, aber keine
Positiven (`priming` EN nur als `known_gap`); ob die Regeln sie schon unter anderen Familien fangen, ist damit
nicht belegt. Nachzuziehen in einer eigenen Aufgabe (Goldens je Familie, Regeln wo nötig) — eine neue Aufgabe
setzt nur TRIAGE bzw. der Owner ein.

## M1–M3 auf dem Holdout: Owner-Lauf

Die Runner-Sandbox sieht den Holdout nicht; M1–M3 rechnet der Owner auf dem Eval-Host (Holdout und
Baseline-Cache wie im Gate) und committet `scoreboard/final-report.md`:

```bash
python3 scripts/l1_threat/scoreboard.py predict --split ~/ark-threat/holdout --out PRED_L1
python3 scripts/l1_threat/scoreboard.py predict --split ~/ark-threat/holdout --out PRED_BALANCED \
    --cascade research/l1-threat/scoreboard/milestones-config.json
python3 scripts/l1_threat/milestones.py report --split ~/ark-threat/holdout --predictions PRED_L1 \
    --m3-predictions PRED_BALANCED --baseline-cache ~/ark-threat/cache/baselines \
    --out research/l1-threat/scoreboard/final-report.md
```

(`--baseline-cache` ist der `run_baselines.py`-Cache mit den Holdout-Vorhersagen der Baselines; Pfad je Host.)
Der Bericht nennt je Klasse die entscheidende Familie samt Sätzen, ARK gegen die beste Heuristik (M1, EN) und die
beste Baseline + 15 pp (M2, DE), die Hard-Benign-FPR (M3) und M4, mit „not measured“, wo eine Zelle keine
Positiven hat. Bis dahin sind M1–M3 nicht belegt; die Dev-Zahlen in [`scoreboard/baseline.md`](scoreboard/baseline.md)
und [`scoreboard/cascade.md`](scoreboard/cascade.md) messen den fairen Mix und die Report-Sätze, nicht den Holdout,
und ersetzen den Lauf nicht.
