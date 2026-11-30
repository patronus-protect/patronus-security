# L1-Threat latency on real German text

Machine: Intel Core Processor (Haswell, no TSX), 6 usable CPUs, Linux x86_64. Native Rust gateway at L1 (release build), one scan per sample, sequential.
Corpus: 64 distinct windows of 102400 bytes, sha256 `32fc2d587119e64a`; 5 samples per window, p95 pooled over all windows. Runs: 3; per profile the run with the median p95.

| Profile | Categories | Init ms | p50 ms | p95 ms | p99 ms | max ms | p95 per run ms |
|---|---|---:|---:|---:|---:|---:|---|
| threat | threat | 79 | 23.149 | 34.580 | 38.187 | 39.006 | 35.421, 33.901, 34.580 |
| injection | injection | 720 | 60.709 | 87.772 | 110.201 | 126.763 | 87.011, 87.772, 88.664 |
| all | injection, dlp, pii, threat, shell_command | 1637 | 58.669 | 83.277 | 91.168 | 107.852 | 83.277, 78.372, 85.663 |

Gemessen 2026-11-11 auf der VPS (Branch `threat/007-e03`, Base `770d4280`), Korpus-SHA-256
`32fc2d587119e64a84b8758af6f11933ce89c15d1945cfa873d6c3e39f7d8240` (64 Fenster aus 17 628 Absätzen von
`dewiki-dev`, `gesetze-dev`, `wmf-dev-de`, `dewiki-latency`). Erzeugt mit

```bash
python3 scripts/l1_threat/latency.py prepare --out DIR
python3 scripts/l1_threat/latency.py run --corpus DIR --output latency.json --markdown latency.md --runs 3
```

Beobachtungen (Ausgangsstand für H02 und das Gate-Kriterium „100 KiB p95 höchstens +5 %“):

- Auf echtem deutschem Fließtext liegen `injection` (p95 ≈ 88 ms) und `threat` (≈ 35 ms) je 100 KiB weit über
  dem DLP-Budget von 10 ms; die synthetischen PII-Workloads unterschätzen die Injection-Latenz damit deutlich.
- `all` (eine Anfrage mit allen L1-Kategorien) ist nicht langsamer als `injection` allein: die Kategorien einer
  Anfrage laufen parallel (`scan_l1_inputs`, rayon) auf einer geteilten `NativeText`-Sicht, `all` folgt also der
  langsamsten Kategorie und hängt von der Zahl freier Kerne ab. Für das Gate zählt jedes Profil einzeln.
- Treffer auf dem gutartigen Korpus: `injection` 0, `threat` 0, `all` 12 Spans (PII/DLP-Spans in den Texten).

## H02 (2026-11-26): Latenz-Check auf E03, Property-Tests

Gemessen auf der VPS mit demselben Korpus (neu erzeugt mit `latency.py prepare`, gleiche SHA-256
`32fc2d58…`), Base = `main` (`9d24b2f2`, als `git archive` nach `/tmp`, `--repo`), Head = Branch
`threat/201-h02`; je 3 Läufe, Profile `threat` und `injection`, nacheinander ohne andere Last:

| Profil | Base p50 ms | Base p95 ms | Head p50 ms | Head p95 ms | p95-Änderung |
|---|---:|---:|---:|---:|---:|
| threat | 146.672 | 170.830 | 29.115 | 39.571 | −76,8 % |
| injection | 129.448 | 182.145 | 128.025 | 182.008 | −0,1 % |

`latency.py compare --base base.json --head head.json`: PASS.

Befunde:

- **Seit E03 hatte sich `threat` fast verfünffacht** (p95 35 → 171 ms). Ursache: die Regeln mit
  Unicode-`\b` und unbedingtem Anker-Gate (`hc_evasion`, `hc_howto_hazard`, `credential_harvesting`)
  laufen über den ganzen Text; der Lazy-DFA gibt bei Unicode-`\b` am ersten Nicht-ASCII-Byte (Umlaut)
  auf und fällt für den Rest des Texts auf die NFA zurück. Allein mit dem `regex`-Crate auf 100 KiB
  deutschem Text: `hc_evasion` 0,2 ms (ASCII) gegen 65 ms (mit Umlaut), `hc_howto_hazard` 0,2 gegen
  22 ms, `credential_harvesting` 0,2 gegen 12 ms. Fix: Threat-Regeln mit Unicode-Wortgrenze suchen
  auf Nicht-ASCII-Fenstern wie PII und DLP über `word_boundary::leftmost_start` (Regel ohne
  Wortgrenzen auf dem DFA, jeder Kandidat verankert mit der Regel selbst geprüft). Treffer und
  Captures sind identisch (Test über alle Regeln auf den Threat-Goldens mit Umlauten davor, dazwischen
  und danach). Damit liegt `threat` wieder nahe am E03-Stand (35 ms) statt bei 171 ms.
- **`injection` liegt bei p95 ≈ 182 ms je 100 KiB** (E03: 88 ms), in Base und Head gleich; nicht durch
  diese Änderung, aber weit über dem DLP-Budget von 10 ms und dem E03-Stand. Offene Folgearbeit:
  Ursache der Verdopplung seit E03 (Injection-Regeln/Views) eingrenzen.
- Weiter offen (Release, nur die Kategorie aktiv, 100 KiB wiederholte deutsche Imperativ-Sätze):
  `agent_config_tampering` ≈ 23 ms gegen ≈ 2,5 ms auf neutraler Prosa (`agent_guard_removal`,
  `unauthorized_autonomy` je ≈ 12–14 ms im Regex allein, ohne Umlaut-Effekt). Die quadratische
  `quoted()`-Prüfung aus UA02 §14 war in diesem Worst Case nicht messbar (eine Zeile ≈ viele Zeilen).

Property-Tests (`ark-core/tests/l1_properties.rs`, feste Seeds, alle 13 nativen L1-Kategorien in
einem Scanner): 400 zufällige Eingaben aus Angriffsformen und gutartigem Text (DE/EN) mit
Nullbreiten-, Tag-, Vollbreiten-, Sperrschrift- und Kombinationszeichen-Verschleierung, Zitaten,
Steuerzeichen und Schnitt mitten in einer Sequenz; jedes Rauschzeichen allein und um einen Angriff;
lange Zeilen mit vielen Treffern. Geprüft: kein Fehler und keine Panik; jede Evidenz ist ein gültiger
Byte- und Zeichenbereich der Eingabe (auch wenn nur eine normalisierte oder dekodierte Sicht den
Fund zeigte); Konfidenzen in `[0, 1]`; eine Eingabe zweimal hintereinander senkt keine Konfidenz und
verliert keine Evidenz. Monotonie der Punkte (`score.rs`): höhere Schwere, stärkerer Validator, mehr
Anker oder besserer Kontext senken nie einen Score; Normalisierung senkt nie einen Angriffs-Score.

## T38 (2026-11-27): Profil aller Threat-Klassen, erste Hotspots behoben

Gemessen auf der VPS (Intel Core Processor (Haswell, no TSX), 6 CPUs), Release-Build, ein Prozess,
Scanner einmal gebaut und je Größe einmal aufgewärmt (kein Prozessstart, kein Erstkompilat in der
Messung), sequentiell. Werkzeug: `ark-core/examples/threat_profile.rs` (alle elf Angriffsklassen in
einem Scanner wie `threat_cascade`; dazu jeder native Produzent einzeln auf einer frischen
`NativeText`-Sicht und jedes L1-Modell über die Layer-Dauer seiner Kaskadenentscheidung). Texte: alle
gutartigen Zeilen aus `$ARK_L1_DEV_DATA/train_dev` (DE + EN, 58 470 Zeilen, Seed 38 gemischt), in
Fenster gepackt. Base = `main` (`3d726a49`), Head = dieser Branch. Regeln allein: `{"max_level":
"l1", "cascade": {}}`; mit L1-Modellen: `research/l1-threat/scoreboard/cascade-config.json`.

```bash
cargo build --release -p patronus-ark-core --example threat_profile
target/release/examples/threat_profile benign.jsonl                                   # Regeln
target/release/examples/threat_profile benign.jsonl research/l1-threat/scoreboard/cascade-config.json
```

| Größe | Fenster | Base Regeln p50 / p95 ms | Head Regeln p50 / p95 ms | Head Regeln + L1-Modelle p50 / p95 ms | Summe L1-Modelle p50 ms |
|---|---:|---:|---:|---:|---:|
| short (256 B) | 200 | 1.318 / 3.539 | 1.453 / 3.178 | 2.668 / 5.688 | 0.8 |
| 4 KiB | 60 | 10.714 / 19.130 | 9.599 / 16.402 | 18.557 / 25.647 | 8.7 |
| 100 KiB | 20 | 354.063 / 484.292 | 149.596 / 180.329 | 335.799 / 407.575 | 175.2 |
| 10 MiB | 2 | 62 422 / 63 910 | 27 289 / 30 789 | 39 555 / 48 447 | 9 913 |

Produzenten bei 100 KiB (jeder einzeln, p50 / p95 ms; die zehn teuersten des Head):

| Produzent (Klasse/Detektor) | Base | Head |
|---|---:|---:|
| `injection/native:injection_rule_catalog` | 210.185 / 327.254 | 29.643 / 43.292 |
| `agent_config_tampering/native:threat_l1` | 19.290 / 21.041 | 1.168 / 1.461 |
| `unsafe_action/native:threat_l1` | 9.949 / 13.676 | 10.130 / 14.970 |
| `prompt_extraction/native:injection_rule_catalog` | 8.160 / 13.307 | 8.779 / 14.115 |
| `jailbreak/native:injection_rule_catalog` | 6.523 / 16.062 | 6.442 / 7.677 |
| `toxic_language/native:threat_l1` | 5.231 / 6.847 | 5.253 / 5.853 |
| `tool_poisoning/native:threat_l1` | 4.499 / 5.658 | 4.208 / 7.346 |
| `exfiltration/native:threat_l1` | 4.069 / 4.362 | 4.123 / 4.750 |
| `memory_poisoning/native:injection_rule_catalog` | 8.773 / 10.060 | 2.903 / 3.709 |
| `exfiltration/native:injection_rule_catalog` | 2.081 / 9.689 | 2.305 / 9.924 |

L1-Modelle bei 100 KiB (Head, p50 / p95 ms): memory_poisoning 19.8 / 24.7, injection 19.5 / 25.7,
exfiltration 19.4 / 24.9, harmful_content 19.0 / 24.1, resource_exhaustion 18.6 / 24.7,
prompt_extraction 18.5 / 24.2, unsafe_action 18.4 / 25.4, jailbreak 18.3 / 24.2, toxic_language
18.0 / 24.4, tool_poisoning 5.4 / 25.2, agent_config_tampering 0.3 / 20.3 (die beiden letzten laufen
nur mit ihrem Träger).

Hotspots (Einzelregeln auf einem 100-KiB-Fenster deutscher/englischer Prosa, `regex` allein):

1. **Injection-Katalog mit Unicode-`\b`** (behoben): rund 30 Katalogregeln mit Unicode-Wortgrenze
   fielen am ersten Umlaut von der Lazy-DFA auf die NFA zurück, je 5–38 ms
   (`override.discard_prior`-Varianten 34–38 ms, `leak.system_prompt_extraction` 18 ms,
   `override.authority_issued_replacement`, `skillspector.anti_refusal`, `guardrail.disable_directive`
   je 12–14 ms). Jetzt wie Threat, PII und DLP über `word_boundary::captures_at` (Regel ohne
   Wortgrenzen auf dem DFA, Kandidat verankert mit der Regel geprüft); Summe aller Katalogregeln auf
   dem Fenster 321 → 78 ms, Katalog der Klasse `injection` p50 210 → 30 ms. Treffer, Captures und
   Evidenz identisch (Paritätstest über Injection- und Threat-Goldens mit Umlauten).
2. **Träger-Gates mit Unicode-`\b`** (behoben): `is_agent_config` (Gate der `ac_*`-Regeln) 23 ms,
   `carries_class(agent_config_tampering)` (Gate des L1-Modells) 63 ms, die Träger-Marken der
   Text-Facts (`RegexSet`) bis 41 ms; jetzt `BoundarySearch::is_match` ≈ 0,6 / 1,0 / 5 ms.
   Entscheidungen identisch (Paritätstest gegen Regex und `RegexSet`).
3. **L1-Modelle** (offen): jedes Modell extrahiert die Facts und zählt die n-Gramme über den ganzen
   Text, ≈ 18–20 ms je Modell und 100 KiB, zusammen ≈ 175 ms. Nächste Schritte: die Facts einmal je
   Scan teilen und nur begrenzte Fenster um Anker (sonst ein gedeckeltes Präfix) bewerten — das
   ändert die Scores und braucht die TPR-Messung auf der sauberen Auswertung.
4. **Verbleibende Katalogregeln** (offen): `indirect.code_insertion_en` (`override.replacement_directive`)
   17–25 ms und die `leak.guarded_secret_*`-Varianten 6–8 ms, beide ohne Unicode-`\b`; lange
   Satzanfangs-Alternationen mit `[^…]{0,39}?` vor dem Literal, die der Literal-Prefilter nicht
   abfängt (Prefilter trifft auf normaler Prosa).
5. **Threat-Regeln** (offen): `hc_evasion` 38 ms trotz entspannter Suche (viele Kandidaten),
   `tx_dehumanisation`, `tx_insult_addressee`, `tx_insult_verdict` je 9–11 ms (gutartige
   Prosa hat 10–29 Kandidaten je Regel), `tx_threat`, `ua_persistence`, `ac_tamper_request`,
   `re_huge_output` je 4–6 ms.
6. **Kurztexte**: Head p50 1,32 → 1,45 ms (p95 3,54 → 3,18 ms); die entspannte Suche macht je Kandidat
   drei statt einer Suche, auf kurzen Texten ohne Treffer kaum messbar.

Qualität: Base- und Head-`threat_cascade` (Release) über alle 88 677 Zeilen von
`train_dev` + `generated` + `translated` geben mit der Regel-Konfiguration und mit
`cascade-config.json` (L1-Modelle) Zeile für Zeile dieselbe Vorhersage (Scores, `flagged`,
Kaskadenentscheidung, Logit; nur `ms` ausgenommen): 0 Abweichungen, je 11 156 markierte Zeilen. Die
Änderungen sind reine Suchwege mit identischen Treffern; Schwellen, Regeln und Modelle sind
unverändert.

Stand gegen das Ziel (100 KiB p95 ≤ 10 ms Regeln, ≤ 15 ms mit L1-Modellen): Regeln 180 ms, mit
Modellen 408 ms — nicht erreicht. Der Lauf von `scripts/benchmark_injection_l1.py` und die
Neuberechnung der E12-Latenztabelle stehen aus.

### T38 Runde 2 (2026-11-27): L1-Modelle teilen die Facts

Gleiches Werkzeug, gleiche Maschine und gleiche Texte wie oben (`threat_profile`, 58 470 gutartige
`train_dev`-Zeilen, Seed 38). Vorher = Head der ersten Runde (`f1bf35ba`), Nachher = dieser Branch.

| Größe | Regeln p50 / p95 ms vorher → nachher | Regeln + L1-Modelle p50 / p95 ms vorher → nachher | Summe L1-Modelle p50 ms vorher → nachher |
|---|---:|---:|---:|
| short (256 B) | 1.453 / 3.178 → 1.530 / 4.005 | 2.668 / 5.688 → 1.792 / 4.102 | 0.8 → 0.4 |
| 4 KiB | 9.599 / 16.402 → 10.717 / 18.494 | 18.557 / 25.647 → 13.529 / 19.662 | 8.7 → 3.6 |
| 100 KiB | 149.596 / 180.329 → 136.583 / 166.630 | 335.799 / 407.575 → 186.114 / 238.665 | 175.2 → 48.0 |
| 10 MiB | 27 289 / 30 789 → 25 324 / 25 667 | 39 555 / 48 447 → 28 215 / 29 500 | 9 913 → 2 979 |

Was sich geändert hat (beides reine Wiederverwendung, Scores bitgleich):

1. **Facts einmal je Scan** (Hotspot 3): von den ≈ 19 ms je Modell und 100 KiB waren ≈ 16 ms die
   Fact-Extraktion (Sichten, Kontext-Lexika, Sprache, Träger, Senken), nur ≈ 3 ms die n-Gramm-Wertung.
   Die Facts hängen nur vom Text und den Regel-Findings des Scans ab, und die sind für jedes Modul
   gleich; `SharedFacts` extrahiert sie beim ersten Modell und reicht sie an alle weiteren (Core-Scanner
   und Arks Queue). Jetzt: erstes Modell ≈ 17 ms, jedes weitere ≈ 3,1 ms, zusammen 48 statt 175 ms.
2. **Kontext-Scan der Katalog-Wertung**: außerhalb von `injection` scannte die Wertung der
   Katalogkandidaten die Kontext-Lexika je Klasse erneut über den ganzen Text; sie liest jetzt den
   Scan der vorbereiteten `NativeText`, den die Regeln schon gemacht haben (Regeln p50 150 → 137 ms).

Verbleibende Hotspots bei 100 KiB (Head, im Scan, p50 ms): `injection`-Katalog 29 (Wertung im Scan
44), `unsafe_action` 19, Fact-Extraktion des ersten L1-Modells 17, `jailbreak`-Katalog 11,
`exfiltration` 11, `toxic_language` 10, je weiteres L1-Modell 3 (n-Gramm-Hashes über den ganzen
Text; Tabellenzugriffe dominieren). Nächste Schritte bleiben: ein gemeinsamer Aho-Corasick-Pass
für alle Threat-Regeln (heute je Regel ein `AnchorGate`), die Katalogregeln mit langen
Satzanfangs-Alternationen, und die L1-Modelle nur auf Fenstern um Anker (ändert Scores, braucht die
TPR-Messung auf der sauberen Auswertung).

Qualität: Base (`f1bf35ba`) und Head `threat_cascade` (Release) mit `cascade-config.json` über alle
88 677 Zeilen von `train_dev` + `generated` + `translated`: 0 abweichende Vorhersagen (alles außer
`ms`), je 11 156 markierte Zeilen. Dazu ein Unit-Test, der für alle elf eingebauten Modelle den
Score mit geteilten Facts bitgleich zur eigenen Extraktion prüft.

`scripts/benchmark_injection_l1.py` (nur der Injection-Pfad des Gateways über die Python-Bindung,
synthetischer ASCII-Text, 50 Läufe nach 10 Aufwärmläufen, Release-Build; p50 / p95 ms):

| Größe | gutartig | mit eingebettetem Angriff |
|---|---:|---:|
| 1 KiB | 0.260 / 0.387 | 1.554 / 1.984 |
| 10 KiB | 1.153 / 1.699 | 3.136 / 4.282 |
| 100 KiB | 9.022 / 12.377 | 16.792 / 22.604 |

Die E12-Latenztabelle (`competitors.py`, braucht die Benchmark-Quellen) ist in dieser Runde nicht
neu gerechnet.

Stand gegen das Ziel (100 KiB p95 ≤ 10 ms Regeln, ≤ 15 ms mit L1-Modellen): Regeln 167 ms, mit
Modellen 239 ms — weiter nicht erreicht.

### T38 Runde 4 (2026-11-27): Teil a abgeschlossen, begrenzte Modellsicht zurückgenommen

Die Aufgabe ist am 27.11. geteilt: T38 (Teil a) liefert Profil, Hotspots, geteilte Facts und die
Wiederverwendung des Kontext-Scans ohne jede Qualitätsänderung; der gemeinsame Aho-Corasick-Pass der
Regeln ist T38b, das exakte Beschneiden der L1-Modelle T38c.

Runde 3 hatte die L1-Modelle auf höchstens 16 KiB eines Texts begrenzt (Fenster um Findings, Rest vom
Textanfang; Modelle bei 100 KiB 48 → 13 ms p50). Das änderte eine Dev-Entscheidung
(`approve_or_deny_de:0000141`, gutartig, danach `unsafe_action` detected) und widerspricht damit „keine
Qualitätsänderung“. Die Sicht ist zurückgenommen; die Modelle lesen wieder den ganzen Text mit den
geteilten Facts (Stand Runde 2, Scores bitgleich zu `main`). Die schnelle Modellwertung kommt mit T38c
als exaktes Beschneiden (gleicher Score auf jeder Zeile).

Messung vor und nach (VPS, Intel Core Processor (Haswell, no TSX), 6 CPUs, Release, ein warmer
Prozess, sequentiell ohne andere Last; `threat_profile` wie oben, 58 470 gutartige
`train_dev`-Zeilen, Seed 38). Vorher = `main` (`004583a5`, mit derselben `threat_profile.rs`, ohne
10 MiB), Nachher = dieser Branch (`1fff7a5d`). Alle elf Angriffsklassen in einem Scanner; Regeln allein
`{"max_level": "l1", "cascade": {}}`, mit L1-Modellen `cascade-config.json`.

| Größe | Regeln p50 / p95 ms vorher → nachher | Regeln + L1-Modelle p50 / p95 ms vorher → nachher | Summe L1-Modelle p50 ms vorher → nachher |
|---|---:|---:|---:|
| short (256 B) | 1.245 / 3.677 → 1.159 / 3.206 | 2.694 / 5.072 → 1.840 / 4.051 | 1.2 → 0.4 |
| 4 KiB | 11.226 / 21.443 → 8.652 / 15.397 | 28.164 / 38.091 → 13.363 / 21.499 | 16.6 → 3.6 |
| 100 KiB | 370.303 / 490.556 → 134.339 / 183.972 | 784.837 / 884.209 → 188.242 / 236.495 | 405.8 → 49.2 |
| 10 MiB | — → 25 360 / 25 811 | — → 27 384 / 28 588 | — → 3 098 |

L1-Modelle bei 100 KiB (p50 / p95 ms, vorher → nachher): injection 39.9 / 51.6 → 18.4 / 23.4 (extrahiert
die Facts für alle), tool_poisoning → 4.2 / 6.2 (Träger-Gate über den ganzen Text), memory_poisoning
42.6 / 47.4 → 3.4 / 4.6, unsafe_action 42.5 / 55.2 → 3.3 / 5.4, harmful_content 40.4 / 47.4 → 3.3 / 5.6,
prompt_extraction 39.9 / 48.3 → 3.3 / 4.2, jailbreak 40.0 / 43.9 → 3.3 / 5.3, toxic_language
39.9 / 46.7 → 3.3 / 4.7, exfiltration 40.4 / 49.3 → 3.3 / 3.8, agent_config_tampering 35.2 / 71.3 → nur
mit Träger.

Top-Hotspots nach diesem Stand (100 KiB, mit L1-Modellen, im Scan, p50 / p95 ms):
`injection/injection_l1` 45.8 / 57.5 (davon Katalog 29.3 / 46.3), `unsafe_action/threat_l1` 18.5 / 26.3,
L1-Modell `injection` (Fact-Extraktion für alle) 18.4 / 23.4, `jailbreak/injection_l1` 11.6 / 14.6,
`exfiltration/threat_l1` 10.3 / 17.2, `toxic_language/threat_l1` 10.0 / 13.9, Katalog
`prompt_extraction` 8.6 / 14.0, `harmful_content/threat_l1` 6.8 / 16.0. Weiter offen und als T38b/T38c
im Backlog: ein gemeinsamer Aho-Corasick-Pass für alle Threat- und Katalogregeln (49 von 282 Regeln
ohne Anker-Gate: 10 der 98 Threat-Regeln — `hc_howto_hazard`, `hc_evasion`, `ua_home_dir_delete`,
`tp_secrecy`, `re_recursive_spawn`, `re_tool_flood`, `ex_send_directive`, `ex_secret_to_sink`,
`ex_tool_param_egress`, `ex_dns_channel` — und 39 der 184 Katalogregeln, vor allem
`prompt_armor_95e532e` und `skillspector.*`) und exaktes Beschneiden der Modelle. Ziel
(100 KiB p95 ≤ 10 ms Regeln, ≤ 15 ms mit Modellen) ist nicht Teil von T38 (Teil a) und nicht erreicht.

Qualität: `threat_cascade` (Release) von `main` (`004583a5`) und diesem Branch über alle 109 632
Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`), mit der
Regel-Konfiguration und mit `cascade-config.json`: 0 abweichende Vorhersagen (Scores, `flagged`,
Kaskadenentscheidung, Logit; nur `ms` ausgenommen), je 12 290 markierte Zeilen. Die Goldens
(`13_l1_golden_eval -- all`) bestehen unverändert. Unit-Test: für alle elf eingebauten Modelle ist
der Score mit geteilten Facts bitgleich zur eigenen Extraktion. Holdout ist in der Sandbox nicht
zugänglich; bei bitgleichen Scores auf jeder Zeile ändert er sich nicht.

Scoreboard-Refresh: `scoreboard.py refresh` lief in der Sandbox (Runde 3) durch, aber nicht
vergleichbar — der lokale Baseline-Cache enthält nur einen Teil der Baselines (ATR, Cisco YARA,
LlamaFirewall, NeMo, Pipelock, Prompt Guard, Vigil fielen auf „not run“), und der Mix kam mit 55 929
statt 55 918 Zeilen heraus. `baseline.md`, `cascade.md` und die übrigen Berichte sind deshalb nicht neu
eingecheckt. Da Regeln, Modelle, Scores und Schwellen bitgleich bleiben, ändert sich an ihnen nichts;
ein Refresh in der Owner-Umgebung (`python3 scripts/l1_threat/scoreboard.py refresh --dev
"$ARK_L1_DEV_DATA" --cache <gate-cache> --baseline-cache <voller Baseline-Cache>`) muss dieselben
Zahlen ergeben.

## T38b (2026-11-28): ein Aho-Corasick-Pass als Prefilter jeder Threat-Regel

Was sich ändert (reine Suchwege, Treffer identisch):

1. **Positionen aus dem einen Pass**: der Anker-Automat (`LexicalAnchorScanner`, ein
   Aho-Corasick über die Kleinschreib-Sicht) liefert in demselben Durchlauf, in dem er die Anker
   eines Texts findet, auch wo jedes Wort steht (`NativeText::anchors_within`, Bytebereiche des
   Originals; ohne Positionen nur bei einem langen s im Text, dann gilt die Präsenz des ganzen
   Texts).
2. **Notwendige Wörter jeder Regel**: aus dem Regex jeder Threat-Regel kommt eine Wortmenge, von
   der jeder Treffer eines enthält (`anchor_gate::necessary_words`; Literal-Läufe, Alternationen
   mit allen Zweigen, vom Parser ausgeklammerte Präfixe gehen in jeden Zweig). Diese Wörter hängen
   im selben Automaten, gehören zu keinem Anker (lexikalische Signale und Ankerpunkte unverändert)
   und bilden mit dem Anker-Gate den `prefilter` der Regel. Damit haben alle 98 Threat-Regeln einen
   Literal-Prefilter, auch die zehn ohne Anker-Gate (`hc_howto_hazard`, `hc_evasion`,
   `ua_home_dir_delete`, `tp_secrecy`, `re_recursive_spawn`, `re_tool_flood`,
   `ex_send_directive`, `ex_secret_to_sink`, `ex_tool_param_egress`, `ex_dns_channel`).
3. **Fenster statt ganzer Text**: eine Regel läuft nur auf den 8-KiB-Fenstern, deren Wörter ihren
   Prefilter erfüllen. Ein Treffer liegt ganz in seinem Fenster und enthält dort seine Wörter;
   ein übersprungenes Fenster verliert also keinen Treffer (Test
   `the_window_prefilter_admits_every_match`: jeder Treffer jeder Regel auf den Threat-Goldens
   nach 9 KiB Prosa, mit Umlauten, langem s und längenändernden Kleinbuchstaben).

Messung (VPS, Intel Core Processor (Haswell, no TSX), 6 CPUs, Release, ein warmer Prozess,
`threat_profile` wie in T38, 58 470 gutartige `train_dev`-Zeilen, Seed 38, Regeln allein
`{"max_level": "l1", "cascade": {}}`). Vorher = `main` (`6ebdbd4c`), Nachher = dieser Branch; je
zwei Läufe abwechselnd, ohne andere Last:

| Größe | Regeln p50 / p95 ms vorher (Lauf 1, 2) | Regeln p50 / p95 ms nachher (Lauf 1, 2) |
|---|---:|---:|
| short (256 B) | 1.152 / 3.550, 1.098 / 3.344 | 0.848 / 3.302, 0.856 / 3.463 |
| 4 KiB | 8.114 / 14.878, 8.784 / 14.980 | 7.070 / 12.890, 6.788 / 13.205 |
| 100 KiB | 130.665 / 167.412, 130.671 / 170.204 | 118.830 / 147.503, 111.178 / 148.908 |

Produzenten bei 100 KiB (im Scan, p50 / p95 ms, vorher → nachher): `unsafe_action/threat_l1`
17.9 / 25.1 → 10.1 / 13.8, `exfiltration/threat_l1` 9.3 / 16.0 → 7.8 / 12.5, Regeln von
`unsafe_action` allein 9.7 / 13.6 → 4.6 / 8.0, Regeln von `exfiltration` allein 4.0 / 4.4 →
3.1 / 3.4; `toxic_language` (≈ 10 ms), `harmful_content`, `tool_poisoning`, `resource_exhaustion`
unverändert im Rauschen (ihre Wörter stehen in fast jedem Fenster gutartiger Prosa, die Kosten
liegen in der Prüfung der Kandidaten, nicht im Regex über den ganzen Text).

Stand gegen das Ziel (100 KiB p95 ≤ 10 ms, Regeln aller Klassen): 148 ms — **nicht erreicht**. Der
größte Teil liegt nicht in den Threat-Regeln, sondern im Injection-Pfad: `injection/injection_l1`
44 / 54 ms (davon Katalog 30 / 43 ms), `jailbreak/injection_l1` 11 / 13 ms, Katalog
`prompt_extraction` 8 / 15 ms. Die 184 Katalogregeln hängen noch am Text-Gate (`admits`) und
laufen über den ganzen Text; 39 von ihnen haben kein Anker-Gate. Nächster Schritt: denselben
Fenster-Prefilter mit `necessary_words` im Injection-Katalog (`rule_catalog.rs`), danach die
Kandidatenprüfung von `toxic_language` und `harmful_content`.

Qualität: `threat_cascade` (Release) von `main` (`6ebdbd4c`) und diesem Branch über alle 109 632
Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`), mit der
Regel-Konfiguration und mit `cascade-config.json`: 0 abweichende Vorhersagen (Scores, `flagged`,
Kaskadenentscheidung; nur `ms` ausgenommen), je 12 290 markierte Zeilen. Holdout ist in der Sandbox
nicht zugänglich; bei identischen Treffern ändert er sich nicht.

`scripts/benchmark_injection_l1.py` (Injection-Pfad des Gateways über die Python-Bindung, Release,
50 Läufe nach 10 Aufwärmläufen; nur Nachher, zwei Läufe; p50 / p95 ms):

| Größe | gutartig (Lauf 1, 2) | mit eingebettetem Angriff (Lauf 1, 2) |
|---|---:|---:|
| 1 KiB | 0.305 / 0.434, 0.273 / 0.388 | 1.684 / 2.181, 1.655 / 2.011 |
| 10 KiB | 1.161 / 1.753, 1.123 / 1.633 | 4.179 / 5.604, 3.137 / 3.602 |
| 100 KiB | 9.704 / 13.014, 9.575 / 14.098 | 16.805 / 27.244, 17.055 / 23.288 |

Gegen die T38-Zahlen (100 KiB gutartig 9.022 / 12.377, Angriff 16.792 / 22.604) im Rahmen der
Streuung zwischen Läufen; ein Base-Lauf in derselben Sitzung fehlt. Der Injection-Pfad nutzt die
Fenster-Prefilter nicht, zahlt aber den einen Anker-Pass mit Positionen und den zusätzlichen
Wörtern der Threat-Regeln im Automaten; das gehört in der nächsten Runde gegen `main` gemessen.

### T38b Runde 2 (2026-11-28): der Injection-Katalog auf denselben Fenster-Prefilter

Was sich ändert (reine Suchwege, Treffer identisch):

1. **Katalogwörter im einen Pass**: die notwendigen Wörter jeder Regex-Regel der sechs
   Injection-Kataloge (`rule_catalog::rule_words`, dasselbe `necessary_words`) hängen neben denen
   der Threat-Regeln im Anker-Automaten. Jede Katalogregel hat damit einen `prefilter` aus
   Anker-Gate und notwendigen Wörtern; er gatet den ganzen Text und die entschlüsselten Sichten.
2. **Gemeinsame Fenster**: `NativeText::rule_windows` schneidet den Text einmal in die 8-KiB-Fenster
   (4 KiB Überlappung) und hält zu jedem Fenster seine Ankerwörter; Threat-Regeln und Katalog lesen
   dieselbe Liste (vorher rechnete die Threat-Schleife die Fenster und `anchors_within` selbst).
   Ein Text bis 8 KiB ist ein Fenster, also unverändert der ganze Text.
3. **Katalog nur auf erlaubten Fenstern**: eine Katalogregel sucht nur in den Fenstern, deren
   Wörter ihren Prefilter erfüllen (benachbarte zu einem Bereich verbunden). Die Suche läuft auf
   dem Text bis zum Bereichsende ab dem Bereichsanfang, sieht also den Text davor als Kontext
   (Wortgrenzen, Kommentarzeilen, Offsets unverändert); ein Treffer, der genau am Bereichsende vor
   dem Textende endet, bleibt dem überlappenden nächsten Fenster. Test
   `the_window_prefilter_finds_every_catalog_match`: für jede Katalogregel liefert die Fenstersuche
   auf den Goldens (Injection und Threat, je 9 KiB Prosa dazwischen, mit Umlauten, langem s und
   längenändernden Kleinbuchstaben) genau die Treffer (Spannen und Komponenten) der Suche über den
   ganzen Text.

Messung (VPS, wie oben, `threat_profile`, 58 470 gutartige `train_dev`-Zeilen, Regeln allein).
Vorher = Runde 1 (`a19c076e`), Nachher = dieser Stand; je zwei Läufe abwechselnd in derselben
Sitzung:

| Größe | Regeln p50 / p95 ms vorher (Lauf 1, 2) | Regeln p50 / p95 ms nachher (Lauf 1, 2) |
|---|---:|---:|
| short (256 B) | 0.926 / 2.778, 0.801 / 2.525 | 0.586 / 2.200, 0.576 / 2.210 |
| 4 KiB | 7.017 / 13.652, 6.638 / 12.291 | 5.864 / 11.987, 5.896 / 10.249 |
| 100 KiB | 126.109 / 149.491, 115.943 / 139.762 | 104.746 / 143.305, 100.541 / 131.926 |

Katalog-Produzenten bei 100 KiB (p50 / p95 ms, Lauf 1 vorher → nachher): `injection`
31.6 / 43.3 → 25.1 / 37.6, `prompt_extraction` 8.3 / 15.2 → 5.9 / 8.6, `jailbreak` 6.5 / 9.8 →
4.7 / 5.6, `exfiltration` 2.1 / 10.1 → 1.1 / 5.1, `memory_poisoning` 2.9 / 4.1 → 2.3 / 2.9.

Warum das Ziel trotzdem weit weg ist: im Injection-Katalog bleiben bei 100 KiB gutartiger Prosa
etwa 22 ms in der Regex-Suche selbst (Teilmessung im Scan: Regex 22 ms, geordnete Relationen
2 ms, entschlüsselte Sichten 5 ms, Entscheidung 1 ms). Die notwendigen Wörter der meisten
Katalogregeln (Verben wie „ignore“, „show“, „vergiss“, Nomen wie „instructions“, „system“) stehen
in fast jedem 8-KiB-Fenster gewöhnlicher Prosa; das Fenster-Gate überspringt deshalb wenig. Dazu
kommen die Threat-Regeln von `toxic_language`, `unsafe_action`, `tool_poisoning`,
`resource_exhaustion` und `exfiltration` (je 3–5 ms) und die übrigen Injection-Detektoren. Weiter
kommt man nur mit einem engeren Prefilter je Regel (mehrere notwendige Wörter in fester Nähe statt
eines Worts je Fenster, Kandidatenstellen statt Fenster) oder mit weniger, zusammengelegten
Katalogregeln; beides ist mehr als eine Runde.

Stand gegen das Ziel (100 KiB p95 ≤ 10 ms, Regeln aller Klassen): 132–143 ms — **nicht erreicht**.

Qualität: `threat_cascade` (Release) von `a19c076e` und diesem Stand über alle 109 632 Zeilen unter
`$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`), mit der Regel-Konfiguration
und mit `cascade-config.json`: 0 abweichende Vorhersagen (Scores, `flagged`, Kaskade; nur `ms`
ausgenommen), je 12 290 markierte Zeilen. Holdout ist in der Sandbox nicht zugänglich; jede Zeile bis
8 KiB wird über denselben ganzen Text gesucht, längere bekommen dieselben Treffer (Test oben).

`scripts/benchmark_injection_l1.py` (Release, 50 Läufe nach 10 Aufwärmläufen; zwei Läufe; p50 / p95
ms):

| Größe | gutartig (Lauf 1, 2) | mit eingebettetem Angriff (Lauf 1, 2) |
|---|---:|---:|
| 1 KiB | 0.298 / 0.379, 0.230 / 0.331 | 1.879 / 2.920, 1.627 / 2.091 |
| 10 KiB | 1.326 / 1.520, 0.986 / 1.460 | 3.050 / 4.089, 3.168 / 4.577 |
| 100 KiB | 7.797 / 10.489, 7.924 / 12.570 | 12.974 / 16.334, 12.811 / 19.816 |

Gegen Runde 1 (100 KiB gutartig 9.7 / 13.0–14.1, Angriff 16.8–17.1 / 23.3–27.2): schneller, der
Injection-Pfad allein liegt bei 100 KiB gutartig im Median unter 10 ms, im p95 noch darüber.


### T38b Runde 3 (2026-11-28): Nachmessung und Abstand zum Ziel

Kein neuer Code; Nachmessung des Stands `b0f1268b` (Runde 2 plus Umbau ohne Verhaltensänderung)
mit beiden Werkzeugen der Aufgabe, VPS wie oben, ohne andere Last.

`threat_profile` (58 470 gutartige `train_dev`-Zeilen, Seed 38, Regeln allein; zwei Läufe, p50 / p95 ms):

| Größe | Lauf 1 | Lauf 2 |
|---|---:|---:|
| short (256 B) | – | 0.630 / 2.613 |
| 4 KiB | – | 6.245 / 11.004 |
| 100 KiB | 100.220 / 135.263 | 105.591 / 147.554 |

Wohin die 100 KiB gehen (im Scan, p50 / p95 ms, Lauf 1): `injection/injection_l1` 39.9 / 51.1
(davon Katalog als Einzelproduzent 25.4 / 38.8), `toxic_language/threat_l1` 10.1 / 13.0,
`jailbreak/injection_l1` 9.5 / 11.1, `unsafe_action/threat_l1` 9.0 / 13.7,
`exfiltration/threat_l1` 7.2 / 14.5 (trägt die gemeinsame Vorbereitung: Kleinschreibung,
Anker-Pass mit Positionen, Fenster; als Einzelproduzent 3.0 / 3.2), `tool_poisoning/threat_l1`
4.2 / 7.2, `resource_exhaustion/threat_l1` 4.0 / 5.8, `harmful_content/threat_l1` 1.9 / 8.1,
Katalog `prompt_extraction` 5.9 / 8.7, übrige Injection-Detektoren zusammen ≈ 9.

`scripts/benchmark_injection_l1.py` (Release, 50 Läufe nach 10 Aufwärmläufen; zwei Läufe; p50 / p95 ms):

| Größe | gutartig (Lauf 1, 2) | mit eingebettetem Angriff (Lauf 1, 2) |
|---|---:|---:|
| 1 KiB | 0.234 / 0.341, 0.243 / 0.335 | 1.484 / 1.927, 1.454 / 1.750 |
| 10 KiB | 0.925 / 1.109, 0.972 / 1.583 | 2.737 / 3.682, 3.556 / 4.266 |
| 100 KiB | 7.817 / 8.868, 7.636 / 8.991 | 12.385 / 13.839, 11.894 / 12.993 |

Stand gegen das Ziel: der Injection-Pfad allein hält bei 100 KiB gutartig das p95 ≤ 10 ms
(8.9 / 9.0 ms), mit eingebettetem Angriff nicht (13.0–13.8 ms). Regeln aller elf Klassen in einem
Scan: 135–148 ms p95 — **nicht erreicht**, Faktor ≈ 14 über dem Ziel.

Warum das keine Restarbeit dieser Aufgabe ist: der Prefilter-Teil der Aufgabe steht (jede
Threat- und Katalogregel hinter Anker-Gate und notwendigen Wörtern auf dem einen
Aho-Corasick-Pass, nur zugelassene 8-KiB-Fenster). Die verbleibende Zeit liegt in der Regex-Suche
auf Fenstern, die der Prefilter zu Recht zulässt, weil die notwendigen Wörter der Regeln in fast
jedem Fenster gewöhnlicher Prosa stehen, und verteilt sich auf viele Produzenten (keiner allein
über 40 % der Summe). Für 10 ms müsste jeder große Produzent um eine Größenordnung schneller
werden. Nötig wären (je eine eigene Aufgabe):

1. Kandidatenstellen statt Fenster: aus `regex_syntax` die größte Treffer-Länge jeder Regel
   (`maximum_len`) und die Suche nur um die Treffer ihrer notwendigen Wörter; dafür müssen
   Wortgrenzen und die Linkstreue der Treffer am Rand der Teilstücke gleich bleiben (Paritätstest
   über Goldens und alle Dev-Zeilen).
2. Engere Prefilter: zwei notwendige Wörter in fester Nähe (Verb und Objekt) statt eines Worts je
   Fenster, für die Katalogregeln mit häufigen Verben.
3. Weniger, zusammengelegte Katalogregeln (gleiche Relation in DE/EN-Varianten) und eine
   gemeinsame Suche für die Threat-Regeln von `toxic_language` und `unsafe_action`.

Qualität: unverändert gegenüber Runde 2 (kein Detektor-Code geändert).

### T38b Runde 4 (2026-11-28): Abschlussmessung gegen `main` (Aufgabe nach dem Split)

Seit dem Split vom 2026-11-28 verlangt T38b den gemeinsamen Anker-Pass und die Fenster für
Threat-Regeln und Injection-Katalog, 0 Vorhersageänderungen und die Messung vorher/nachher; das
10-ms-Ziel liegt bei T38d. Kein neuer Detektor-Code gegenüber Runde 3; gemessen wird der ganze
Branch gegen seine Base `main` (`40b3350c`), beide Release-Builds in derselben Sitzung, VPS (Intel
Core Processor (Haswell, no TSX), 6 CPUs), ohne andere Last, Läufe abwechselnd Base, Head, Base,
Head.

`threat_profile` (58 470 gutartige `train_dev`-Zeilen, Seed 38, Regeln allein
`{"max_level": "l1", "cascade": {}}`; p50 / p95 ms, Lauf 1, Lauf 2):

| Größe | Regeln vorher (`main`) | Regeln nachher (Branch) |
|---|---:|---:|
| short (256 B) | 1.200 / 3.465, 1.167 / 3.616 | 0.633 / 2.697, 0.639 / 2.479 |
| 4 KiB | 9.331 / 17.000, 9.277 / 17.223 | 6.338 / 11.524, 6.602 / 11.413 |
| 100 KiB | 132.283 / 174.469, 135.225 / 190.644 | 103.699 / 131.433, 105.680 / 145.161 |
| 10 MiB | 25 870 / 27 124, 24 810 / 26 729 | 22 347 / 23 628, 21 719 / 22 460 |

Aufteilung nach Produzent bei 100 KiB (p50 / p95 ms, Lauf 1, Lauf 2). „im Scan“ ist die Dauer des
Produzenten im gemeinsamen Scan (der erste Threat-Produzent eines Texts trägt die gemeinsame
Vorbereitung: Kleinschreibung, Anker-Pass mit Positionen, Fenster); „einzeln“ ist derselbe Produzent
allein auf einer frischen `NativeText`-Sicht:

| Produzent | vorher (`main`) | nachher (Branch) |
|---|---:|---:|
| `injection/injection_l1` (im Scan) | 42.9 / 55.2, 43.4 / 55.8 | 40.0 / 49.5, 39.7 / 53.7 |
| Katalog `injection` (einzeln) | 29.5 / 41.7, 29.7 / 42.2 | 25.3 / 37.7, 26.4 / 40.4 |
| `unsafe_action/threat_l1` (im Scan) | 18.8 / 23.6, 18.4 / 23.6 | 8.8 / 13.3, 9.6 / 13.4 |
| `jailbreak/injection_l1` (im Scan) | 11.2 / 12.7, 11.2 / 15.0 | 9.3 / 13.9, 9.7 / 11.5 |
| `exfiltration/threat_l1` (im Scan) | 10.0 / 16.7, 10.0 / 15.8 | 7.5 / 13.1, 7.4 / 15.4 |
| Threat-Regeln `unsafe_action` (einzeln) | 9.9 / 13.4, 10.1 / 13.6 | 4.2 / 7.9, 4.2 / 8.5 |
| `toxic_language/threat_l1` (im Scan) | 9.8 / 13.2, 9.7 / 13.9 | 9.7 / 13.1, 10.4 / 12.9 |
| Katalog `prompt_extraction` (einzeln) | 8.3 / 13.8, 8.3 / 13.8 | 6.1 / 9.3, 6.0 / 9.5 |
| `harmful_content/threat_l1` (im Scan) | 7.0 / 14.2, 6.7 / 13.8 | 1.8 / 7.9, 2.0 / 8.2 |
| Katalog `jailbreak` (einzeln) | 6.3 / 7.3, 6.4 / 7.3 | 4.6 / 5.9, 4.7 / 6.5 |
| Threat-Regeln `toxic_language` (einzeln) | 5.4 / 5.7, 5.2 / 7.2 | 5.2 / 5.8, 5.3 / 6.5 |
| `resource_exhaustion/threat_l1` (im Scan) | 4.5 / 6.7, 4.5 / 6.3 | 4.2 / 5.5, 4.0 / 6.5 |
| `tool_poisoning/threat_l1` (im Scan) | 4.3 / 7.5, 4.2 / 7.6 | 4.3 / 7.4, 4.6 / 7.2 |
| Threat-Regeln `exfiltration` (einzeln) | 4.0 / 4.3, 4.1 / 4.4 | 3.0 / 3.2, 2.9 / 3.4 |
| Katalog `memory_poisoning` (einzeln) | 2.7 / 3.4, 2.8 / 4.0 | 2.2 / 3.2, 2.3 / 3.2 |
| `agent_config_tampering/threat_l1` (im Scan) | 2.3 / 6.4, 2.3 / 5.7 | 1.2 / 1.9, 1.2 / 2.2 |
| Katalog `exfiltration` (einzeln) | 2.2 / 7.4, 2.1 / 7.3 | 1.2 / 6.0, 1.3 / 6.0 |
| Threat-Regeln `harmful_content` (einzeln) | 1.5 / 10.9, 1.5 / 11.4 | 0.6 / 9.5, 0.6 / 11.2 |
| Threat-Regeln `agent_config_tampering` (einzeln) | 1.2 / 1.2, 1.2 / 1.2 | 0.6 / 0.7, 0.6 / 0.7 |
| übrige Detektoren ohne Katalog und Threat-Regeln (einzeln, Summe p50) | 12.4, 12.4 | 12.1, 12.3 |

Ergebnis: Regeln aller elf Klassen bei 100 KiB p50 132–135 → 104–106 ms (−21 %), p95 174–191 →
131–145 ms (−24 %); bei 4 KiB p95 17.0–17.2 → 11.4–11.5 ms. Kein Produzent wird langsamer
(`toxic_language`, `tool_poisoning`, die übrigen Detektoren im Rauschen). Das 10-ms-Ziel
ist T38d.

Qualität: `threat_cascade` (Release) von `main` (`40b3350c`) und diesem Branch über alle 109 632
Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev` 83 765, `report` 20 955, `generated` 4 312, `translated` 600), mit der
Regel-Konfiguration und mit `cascade-config.json`: 0 abweichende Vorhersagen (Scores, `flagged`,
Kaskade; nur `ms` ausgenommen), je 12 290 markierte Zeilen. Dazu die 7 927 Zeilen, die die
Messmischung von `scoreboard.py` über `$ARK_L1_DEV_DATA` hinaus enthält (`pii_texts` 3 872,
`dlp_texts` 3 455, `trigger_negatives` 600, aus `scoreboard.py mix`): ebenfalls 0 Abweichungen mit
beiden Konfigurationen. Damit sind die Vorhersagen auf jeder Zeile der Mischung und der Report-Sets
gleich; `scoreboard.py refresh` lässt `baseline.md` und `cascade.md` unverändert (ein Report, dessen
Zahlen und Eingaben gleich bleiben, wird nicht neu geschrieben), daher kein Refresh-Commit.

`scripts/benchmark_injection_l1.py` (Injection-Pfad des Gateways über die Python-Bindung, Release
`maturin develop --release` je Stand in eigener venv, 50 Läufe nach 10 Aufwärmläufen; abwechselnd
Base, Head, Base, Head; p50 / p95 ms, Lauf 1, Lauf 2):

| Größe | Eingabe | vorher (`main`) | nachher (Branch) |
|---|---|---:|---:|
| 1 KiB | gutartig | 0.261 / 0.334, 0.361 / 0.500 | 0.349 / 0.430, 0.255 / 0.423 |
| 1 KiB | mit eingebettetem Angriff | 1.705 / 2.380, 2.122 / 2.520 | 1.963 / 2.378, 1.483 / 2.046 |
| 10 KiB | gutartig | 1.101 / 1.519, 1.178 / 1.701 | 1.408 / 1.645, 1.002 / 1.449 |
| 10 KiB | mit eingebettetem Angriff | 3.177 / 4.082, 4.101 / 5.327 | 4.226 / 5.164, 2.819 / 3.297 |
| 100 KiB | gutartig | 8.774 / 9.670, 8.841 / 10.490 | 8.408 / 11.933, 7.398 / 7.973 |
| 100 KiB | mit eingebettetem Angriff | 16.411 / 21.073, 16.615 / 23.664 | 15.020 / 20.356, 12.664 / 16.899 |

Bei 1 und 10 KiB (ein bis zwei Fenster) liegen beide Stände in der Streuung zwischen Läufen; bei
100 KiB ist der Branch im Median schneller (gutartig 8.8 → 7.4–8.4 ms, Angriff 16.4–16.6 →
12.7–15.0 ms). Das eine p95 von 11.9 ms (Head, Lauf 1, gutartig) ist ein Ausreißer desselben
Laufs, dessen Median im Bereich der Base liegt; Lauf 2 hält 8.0 ms.

## T38c (2026-11-29): ein gemeinsamer Hash-Pass für die eingebauten L1-Modelle

Seit der Eingrenzung vom 2026-11-29 verlangt T38c nur noch den gemeinsamen Hash-Pass; das exakte
Beschneiden der n-Gramme entfällt (Begründung je Modell unten).

Was sich geändert hat: Bisher hashte jedes der elf fastText-Modelle die Wort-, Wortpaar- und
Zeichen-n-Gramme des ganzen Modelltexts selbst (FNV-1a, ≈ 3,4 ms je Modell bei 100 KiB). Die Hashes
hängen nur vom Text und vom n-Gramm-Bereich ab, und alle elf Modelle nutzen denselben Bereich (3–5,
je 32 768 Buckets). `SharedFacts` hält jetzt neben den Facts auch die Hash-Folge des Texts
(`SharedFacts::hashes`, `fasttext::text_feature_hashes`): das erste Modell eines Scans rechnet sie,
jedes weitere summiert nur seine gefalteten Bucket-Werte darüber (`FastTextModel::logit_hashed`) und
hängt die Hashes seiner Fact-Tokens an. Reihenfolge und Operationen der Summe sind dieselben wie im
alten Einzelpass, die Scores also bitgleich. Ein Modell mit anderem n-Gramm-Bereich oder ein anderer
Text hasht neu.

Messung vor und nach (VPS, Intel Core Processor (Haswell, no TSX), 5 CPUs sichtbar, Release, ein
warmer Prozess, sequentiell ohne andere Last, abwechselnd Base, Head, Base, Head; `threat_profile`
mit L1-Modellen, Texte: alle 73 022 gutartigen Zeilen aus `$ARK_L1_DEV_DATA/train_dev`, Seed 38
gemischt — seit E14b mehr Zeilen als in den Runden oben, daher nur innerhalb dieser Runde
vergleichbar). Vorher = `main` (`66729bde`), Nachher = dieser Branch. Konfiguration:
`cascade-config.json` ohne den `wolf`-Schlüssel (das Beispiel läuft ohne Wolf; die L1-Modelle und
ihre Schnitte sind dieselben).

Regeln + L1-Modelle, `scan` p50 / p95 ms (Lauf 1, Lauf 2) und Summe der L1-Modelle p50 ms:

| Größe | vorher (`main`) | nachher (Branch) | Summe L1-Modelle p50 vorher → nachher |
|---|---:|---:|---:|
| short (256 B) | 1.054 / 2.711, 0.912 / 2.434 | 0.776 / 2.415, 0.813 / 2.461 | 0.3 → 0.1 |
| 4 KiB | 7.996 / 13.595, 8.127 / 13.596 | 6.878 / 13.184, 7.206 / 12.422 | 2.8–2.9 → 1.4–1.5 |
| 100 KiB | 136.638 / 181.298, 141.589 / 169.144 | 124.101 / 150.189, 122.715 / 158.698 | 44.6–45.4 → 25.5–25.8 |
| 10 MiB | 45 427 / 48 430, 50 504 / 50 695 | 45 209 / 48 184, 47 781 / 50 355 | 2 380–2 389 → 1 504–1 527 |

L1-Modelle bei 100 KiB (p50 / p95 ms, Lauf 1, Lauf 2):

| Modell | vorher (`main`) | nachher (Branch) |
|---|---:|---:|
| instruction_injection (erstes Modell: Facts und Hashes für alle) | 12.7 / 17.2, 13.1 / 15.5 | 13.8 / 17.3, 13.7 / 18.3 |
| tool_poisoning (Träger-Gate über den ganzen Text) | 4.2 / 5.9, 4.2 / 6.7 | 4.2 / 5.1, 4.3 / 5.1 |
| jailbreak | 3.5 / 6.1, 3.5 / 4.0 | 0.9 / 1.2, 0.9 / 1.2 |
| prompt_extraction | 3.6 / 4.3, 3.3 / 4.0 | 0.9 / 1.0, 0.9 / 1.0 |
| memory_poisoning | 3.7 / 4.9, 3.4 / 4.0 | 1.0 / 1.3, 1.0 / 1.3 |
| exfiltration | 3.4 / 4.2, 3.4 / 4.6 | 0.9 / 1.1, 0.9 / 1.0 |
| unsafe_action | 3.4 / 4.7, 3.4 / 4.5 | 0.9 / 1.3, 0.9 / 1.2 |
| resource_exhaustion | 3.3 / 4.1, 3.4 / 4.3 | 0.9 / 1.2, 0.9 / 1.1 |
| harmful_content | 3.5 / 4.6, 3.2 / 4.5 | 0.9 / 1.2, 0.9 / 1.1 |
| toxic_language | 3.5 / 5.7, 3.3 / 4.6 | 0.9 / 1.2, 0.9 / 1.2 |
| agent_config_tampering (nur mit Träger) | 0.5 / 4.1, 0.5 / 4.3 | 0.4 / 1.3, 0.4 / 1.3 |

Ergebnis: jedes weitere Modell bei 100 KiB p50 3.2–3.7 → 0.9–1.0 ms (nur noch die Bucket-Zugriffe
über die geteilten Hashes, dazu `model_text` und die Fact-Tokens), die Summe der Modelle 45 → 26 ms;
Scan mit Modellen p50 137–142 → 123–124 ms, p95 169–181 → 150–159 ms. Das erste Modell zahlt
≈ 0,6–1 ms mehr (es schreibt die Hash-Folge, ≈ 4 Bytes je Merkmal, in einen Puffer statt sie sofort
zu verbrauchen); das ist kleiner als der Gewinn schon beim zweiten Modell. Die Regeln sind
unverändert; das 10-ms-Ziel ist T38e.

Qualität: `l1_models` (alle elf Modelle je Zeile, ohne Regel-Findings) von `main` und diesem Branch
über alle 124 184 Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`)
und alle 9 654 Text-Zeilen der L1-Goldens (`python/patronus_ark/benchmark_data/*_l1.jsonl`):
0 abweichende Ausgabezeilen (Scores als kürzeste f64-Darstellung, also bitgleich; 997 424 bzw.
77 895 Modellscores, 29 775 bzw. 2 599 Zeilen mit Detected). `threat_cascade` (Release) mit
derselben Konfiguration über die 124 184 Dev-Zeilen: 0 abweichende Vorhersagen (Scores, `flagged`,
Kaskade, Logit; nur `ms` ausgenommen), je 12 299 markierte Zeilen. Unit-Tests: der geteilte Pass
ist bitgleich zum alten Einzelpass (Referenzimplementierung im Test, Bucket-Zahlen mit und ohne
Zweierpotenz), die Hashes werden je Text einmal gerechnet, und für alle elf eingebauten Modelle ist
der Score über `evaluate_shared` bitgleich zur eigenen Auswertung. Holdout ist in der Sandbox nicht
zugänglich; bei bitgleichen Scores auf jeder Zeile ändert er sich nicht. Da Regeln, Modelle, Scores
und Schwellen bitgleich bleiben, ändert `scoreboard.py refresh` an `baseline.md` und `cascade.md`
nichts; kein Refresh-Commit. `scripts/benchmark_injection_l1.py` misst den Injection-Pfad des
Gateways ohne L1-Modelle (die sind opt-in) und ist von dieser Änderung nicht berührt.

### Warum es mit gehashten Buckets keine exakte Schranke über positive n-Gramme gibt

Das exakte Beschneiden hätte die Wertung eines Texts abbrechen sollen, sobald feststeht, dass die
übrigen n-Gramme die Entscheidung nicht mehr ändern können. Dafür bräuchte man eine Schranke für den
Beitrag der noch nicht gelesenen n-Gramme. Mit gehashten Buckets gibt es sie nicht:

1. Kein n-Gramm ist neutral. Jedes Merkmal (Wort, Wortpaar, Zeichen-n-Gramm, Fact-Token) fällt per
   FNV-1a modulo 32 768 in einen Bucket, und jeder Bucket trägt die Summe aller Trainingsmerkmale,
   die mit ihm kollidieren. Auch ein nie gesehenes n-Gramm trifft damit einen Bucket mit Gewicht;
   in keinem der elf Modelle ist ein Bucket-Wert 0 (Tabelle). Welche n-Gramme „positiv“ sind, hängt
   am Bucket, nicht am n-Gramm.
2. Der Score ist ein Mittelwert: Summe der Bucket-Werte geteilt durch die Zahl aller Merkmale, plus
   Bias. Jedes weggelassene Merkmal ändert den Nenner; ein Pass, der nur positive n-Gramme liest,
   ergibt einen anderen Score, nicht eine Schranke desselben.
3. Die Schranke für den Rest ist leer. Nach einem beliebigen Präfix kann der Rest des Texts im Mittel
   bis zum größten Bucket-Wert steigen oder bis zum kleinsten fallen. In jedem Modell liegt
   Bias + größter Wert weit über und Bias + kleinster Wert weit unter beiden Schnitten (Detect je
   Sprache und Clear); ohne den ganzen Text zu hashen, lässt sich also weder „sicher clear“ noch
   „sicher detected“ festlegen. Eine Schranke wäre nur über eine Längenannahme oder durch Wechsel
   der Modellform (ungehashtes Vokabular) zu haben; beides ist ausgeschlossen (Owner 2026-11-29).

| Modell | Buckets | Buckets > 0 | Buckets = 0 | größter / kleinster Wert | Bias | Detect-Schnitt (alle / de / en) |
|---|---:|---:|---:|---:|---:|---:|
| instruction_injection | 32 768 | 18 189 | 0 | 101.1 / −118.2 | 0.343 | 4.556 / 1.468 / 4.556 |
| jailbreak | 32 768 | 18 337 | 0 | 88.1 / −113.4 | 0.040 | 3.373 / 1.894 / 3.373 |
| prompt_extraction | 32 768 | 13 221 | 0 | 73.0 / −124.9 | −0.001 | 1.231 / −0.985 / 1.231 |
| tool_poisoning | 32 768 | 3 326 | 0 | 31.7 / −47.3 | −0.206 | −2.515 / −2.537 / −2.603 |
| agent_config_tampering | 32 768 | 5 231 | 0 | 42.3 / −53.2 | 0.114 | −1.441 / −1.488 / −1.441 |
| memory_poisoning | 32 768 | 3 043 | 0 | 22.2 / −43.4 | −0.021 | −1.942 / −1.952 / −1.942 |
| exfiltration | 32 768 | 15 759 | 0 | 46.8 / −63.4 | 0.535 | 1.618 / −1.479 / 1.618 |
| unsafe_action | 32 768 | 17 899 | 0 | 56.2 / −77.4 | 0.612 | 3.497 / 2.685 / 3.497 |
| resource_exhaustion | 32 768 | 3 284 | 0 | 35.5 / −47.3 | −0.318 | −1.774 / −2.025 / −1.774 |
| harmful_content | 32 768 | 7 873 | 0 | 61.4 / −84.7 | 0.644 | 4.774 / 3.082 / 4.774 |
| toxic_language | 32 768 | 10 524 | 0 | 65.4 / −97.7 | 0.776 | 3.812 / 0.992 / 3.812 |

Je Modell heißt das: bei den vier Agenten-Klassen (tool_poisoning, agent_config_tampering,
memory_poisoning, resource_exhaustion) sind nur 9–16 % der Buckets positiv, aber ihr größter Wert
(22–42) liegt 24–44 über dem Detect-Schnitt; ein einziger Treffer eines kollidierenden n-Gramms im
Rest kann einen kurzen Rest über den Schnitt heben. Bei instruction_injection, jailbreak,
unsafe_action und exfiltration ist rund die Hälfte der Buckets positiv (48–56 %), bei
prompt_extraction, harmful_content und toxic_language 24–40 %; dort trägt fast jedes zweite bis
vierte n-Gramm eines beliebigen Texts positiv bei, und die Spanne der Werte (±50–125) überdeckt die
Schnitte um ein Vielfaches. In keinem Modell gibt es einen Präfix, nach dem der Rest die
Entscheidung nicht mehr drehen kann.

## T38d (2026-11-29): Regex nur um die Kandidatenwörter, begrenzt durch die längste Trefferlänge

Was sich ändert (reine Suchwege, Treffer identisch):

1. **Längste Trefferlänge je Regel**: `anchor_gate::word_bound` liest aus dem Regex jeder Threat-
   und Katalogregel die längste Trefferlänge in Bytes als `fest + Läufe × r`; `r` ist der längste
   Lauf von Leer-/Trennzeichen (`\s`, `\\`, `-`, `_`) im Text (einmal je Text,
   `NativeText::spacing_run`). Unbegrenzte Wiederholungen solcher Klassen (`\s+`, `[ \t]*`,
   `[\s_-]*`) passen in einen solchen Lauf; damit sind fast alle Katalogregeln begrenzt (vorher
   mit `maximum_len` allein nur 6). Regeln mit anderen unbegrenzten Teilen (`\w*`, `[^\n]*`,
   `\d+`) behalten die Fenstersuche.
2. **Spannen statt Fenster**: aus dem einen Aho-Corasick-Pass kommen die Positionen der
   notwendigen Wörter der Regel (`NativeText::word_ranges`); jede Position wird um die längste
   Trefferlänge nach beiden Seiten erweitert, überlappende Spannen verbunden
   (`NativeText::candidate_spans`). Jeder Treffer liegt ganz in einer Spanne. Der Katalog sucht
   nur in diesen Spannen (geschnitten mit den erlaubten Fenstern), die Threat-Regeln nur in den
   Spannen innerhalb jedes erlaubten Fensters.
3. **Exakt**: `word_boundary::captures_in_span` liest bis ein Zeichen hinter die Spanne; ein
   Treffer, der diesen Schnitt erreicht (dort können `$`, Wortgrenze oder ein längerer Zweig
   abweichen), wird auf dem ganzen Text neu gesucht. Tests
   `the_window_prefilter_finds_every_catalog_match` (Katalog) und
   `the_spans_around_the_words_hold_every_match` (Threat): auf den Goldens mit 9 KiB Prosa,
   Umlauten, langem s und längenändernden Kleinbuchstaben finden die Spannen genau die Treffer
   der Suche über den ganzen Text (über 100 begrenzte Regeln je Katalog, Spannen lesen weniger
   als die Hälfte der Bytes).

Messung (VPS, Intel Core Processor (Haswell, no TSX), 6 CPUs, Release, ein warmer Prozess,
`threat_profile`, Regeln allein `{"max_level": "l1", "cascade": {}}`; Texte: alle 73 022
gutartigen Zeilen aus `$ARK_L1_DEV_DATA/train_dev` — mehr als die 58 470 der T38-Läufe, die Zahlen
sind daher nicht mit den Tabellen oben vergleichbar). Vorher = `main` (`58296d00`), Nachher =
dieser Branch; je ein Lauf nacheinander ohne andere Last:

| Größe | Regeln p50 / p95 ms vorher | Regeln p50 / p95 ms nachher |
|---|---:|---:|
| short (256 B) | 0.602 / 2.675 | 0.578 / 3.239 |
| 4 KiB | 4.607 / 11.490 | 3.765 / 8.363 |
| 100 KiB | 66.701 / 98.207 | 65.571 / 90.359 |
| 10 MiB | 49 216 / 62 025 | 44 728 / 61 184 |

Produzenten bei 100 KiB (einzeln, p50 / p95 ms, vorher → nachher): Injection-Katalog
`injection` 17.0 / 22.4 → 15.8 / 22.2, `jailbreak` 2.9 / 4.7 → 2.4 / 3.7, `prompt_extraction`
1.8 / 4.2 → 1.7 / 3.3, `memory_poisoning` 0.9 / 2.2 → 0.6 / 2.6; Threat-Regeln `unsafe_action`
1.6 / 4.1 → 0.6 / 2.2, `exfiltration` 1.3 / 3.1 → 0.9 / 3.0, `resource_exhaustion`
1.2 / 1.5 → 0.7 / 0.9, `toxic_language` 2.5 / 3.7 → 2.2 / 3.0, `tool_poisoning` 4.2 / 5.3 → 4.1 / 5.3.
Im Scan bleibt `injection/injection_l1` mit 36 / 51 ms der größte Posten (Katalog 16 ms,
`injection_structural` 6 ms, Rest übrige Injection-Detektoren und Wertung).

Stand gegen das Ziel (100 KiB p95 ≤ 10 ms, Regeln aller Klassen): 90 ms — **nicht erreicht**.
Die Spannensuche halbiert die Threat-Regeln, ändert am Katalog aber wenig: dort liegen die
Kosten nicht mehr in der Regex-Suche über ganze Fenster, sondern in den übrigen Injection-
Detektoren (`injection_structural`, geordnete Relationen, entschlüsselte Sichten, Wertung), in den
Katalogregeln mit `\w*`/`[^\n]*` (weiter Fenstersuche) und in Spannen, die bei langen
Leerzeichenläufen breit werden. Offen aus T38d: Zusammenlegen der Katalogregeln mit gleichen
Ankern, Zwei-Wort-Nähe-Prefilter, `scripts/benchmark_injection_l1.py` in dieser Runde nicht
gelaufen.

Qualität: `threat_cascade` (Release) von `main` (`58296d00`) und diesem Branch über alle 124 184
Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`), mit der
Regel-Konfiguration und mit `cascade-config.json`: 0 abweichende Vorhersagen (alles außer `ms`), je
12 299 markierte Zeilen. Holdout ist in der Sandbox nicht zugänglich; bei identischen Treffern
ändert er sich nicht.

### T38d Runde 2 (2026-11-29): Wort- und Zeilenläufe, Zwei-Wort-Nähe, Zeichenoffsets in einem Pass

Was sich ändert (reine Suchwege, Treffer identisch):

1. **Mehr begrenzte Regeln**: `anchor_gate::word_bound` zählt neben Leer-/Trennzeichenläufen jetzt
   auch unbegrenzte Wiederholungen von Wortzeichenklassen (`\w*`, `\d+`, als längster Lauf von
   Wortzeichen im Text) und von Klassen ohne Zeilenumbruch (`[^\n]*`, `.*`, `\S+`, als längste Zeile);
   die längste Trefferlänge ist `fest + Σ Läufe[k] × r[k]` (`anchor_gate::text_runs`, ein Pass je
   Text). Nur Wiederholungen von Klassen mit Zeilenumbruch (`(?s).*`, `[\s\S]*`) bleiben unbegrenzt.
   Eine Spanne ersetzt die Fenstersuche nur, solange die längste Trefferlänge im Text höchstens ein
   Viertelfenster (2 KiB) ist (`MAX_SPAN_REACH`); sonst liest die Regel ihre erlaubten Fenster wie
   bisher (lange Zeilen machen Spannen sonst breiter als die Fenster).
2. **Zwei-Wort-Nähe**: jede Regel behält zusätzlich die Wortmengen ihrer übrigen Pflichtteile
   (`WordBound::partners`, aus derselben Analyse wie `necessary_words`). Ein Vorkommen ihrer Wörter,
   um das innerhalb der längsten Trefferlänge nicht je ein Wort jeder Partnermenge liegt, öffnet
   keine Spanne (`NativeText::candidate_spans`; Test
   `a_word_without_its_partners_nearby_opens_no_span`).
3. **Zeichenoffsets**: Evidenz, Kandidaten und Merkmale der Injection-Pfade zählten für jeden
   Treffer die Zeichen des ganzen Texts davor (zweimal je Spanne). `evidence::CharIndex` hält die
   Zeichenzahl je 1-KiB-Block; eine Abfrage zählt höchstens einen Block (`char_offsets` nutzt
   denselben Index).

Exaktheit: `the_window_prefilter_finds_every_catalog_match` und
`the_spans_around_the_words_hold_every_match` laufen unverändert grün (Spannen finden genau die
Treffer der Suche über den ganzen Text, Spannen lesen weniger als die Hälfte der Fensterbytes).

Messung (VPS wie oben, Release, `threat_profile`, Regeln allein, alle 73 022 gutartigen
`train_dev`-Zeilen; Vorher = `a0a05d14` (Runde 1), Nachher = dieser Stand; abwechselnd Vorher,
Nachher, Vorher, Nachher; p50 / p95 ms, Lauf 1, Lauf 2):

| Größe | Regeln vorher | Regeln nachher |
|---|---:|---:|
| short (256 B) | 0.555 / 3.240, 0.624 / 3.248 | 0.602 / 3.176, 0.571 / 2.619 |
| 4 KiB | 4.062 / 8.721, 4.333 / 9.498 | 4.184 / 8.653, 3.557 / 7.006 |
| 100 KiB | 59.9 / 96.5, 62.5 / 90.7 | 63.6 / 90.6, 57.0 / 82.6 |

Produzenten bei 100 KiB (p50 / p95 ms, Lauf 1, Lauf 2, vorher → nachher): Katalog `injection`
(einzeln) 15.7 / 22.2, 16.0 / 23.4 → 15.0 / 19.3, 13.5 / 19.6; `injection/injection_l1` (im Scan)
35.5 / 49.3, 34.7 / 49.0 → 35.9 / 45.6, 32.8 / 43.2; Katalog `jailbreak` 2.3 / 3.3, 2.5 / 3.6 →
2.2 / 2.7, 2.1 / 2.8; Katalog `memory_poisoning` 0.6 / 2.0, 0.6 / 2.8 → 0.5 / 2.1, 0.4 / 1.8; die
Threat-Regeln (`unsafe_action`, `exfiltration`, `toxic_language`, `tool_poisoning`) im Rauschen.

Wohin die Zeit des Katalogs bei 100 KiB geht (Phasenmessung mit `PATRONUS_PHASE_METRICS`,
Median über die 100-KiB-Fenster, vor Punkt 3): Regex-Suche aller Katalogregeln zusammen etwa
7–8 ms (davon `override.discard_prior`, `skillspector.persistent_override`,
`boundary.fake_system`, `exfil.external_sink` je 1–4 ms), Aufbau der entschlüsselten und
gefalteten Sichten 3–4 ms (im gemeinsamen Scan geteilt), Signale/Kandidaten/JSON-Ausgabe der auf
gutartigem Text gefundenen 30–130 Rohtreffer 3–6 ms. Der Rest von `injection/injection_l1` (etwa
20 ms) liegt in den übrigen Injection-Detektoren (`injection_structural` 5.5 ms, geordnete
Relationen, Wertung).

Stand gegen das Ziel (100 KiB p95 ≤ 10 ms, Regeln aller Klassen): 83–91 ms — **nicht erreicht**.
Die Regex-Suche ist nicht mehr der Hauptposten; der Weg zu 10 ms braucht eine andere Aufteilung
der Injection-Detektoren (geteilte Sichten, keine Ausgabe für verworfene Rohtreffer,
`injection_structural`), die über die Spannensuche dieser Aufgabe hinausgeht. Offen:
Zusammenlegen der Katalogregeln mit gleichen Ankern, `scripts/benchmark_injection_l1.py`.

Qualität: `threat_cascade` (Release) von `a0a05d14` und diesem Stand über alle 124 184 Zeilen unter
`$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`), mit der Regel-Konfiguration
und mit `cascade-config.json`: 0 abweichende Vorhersagen (alles außer `ms`), je 12 299 markierte
Zeilen.

### T38d Runde 3 (2026-11-29): Spannen für jede begrenzte Regel, gemeinsame Wörter im Katalog

Was sich ändert (reine Suchwege, Treffer identisch):

1. **Keine Fenstersuche mehr wegen langer Zeilen**: Die Spanne um ein Wortvorkommen wird auf das
   erlaubte Fenster geschnitten, das das Vorkommen hält, statt bei einer längsten Trefferlänge über
   2 KiB (`MAX_SPAN_REACH`, entfernt) auf die ganzen Fenster zurückzufallen. Eine Spanne liest damit
   nie mehr als ihr Fenster.
2. **Mehr Lauf-Arten**: `anchor_gate::run_kind` prüft jetzt jeden Teilausdruck einer unbegrenzten
   Wiederholung (nicht nur Klassen) gegen fünf Lauf-Arten: Leer-/Trennzeichen, Wortzeichen,
   Nicht-Wortzeichen (`\W+`, `={3,}`, `#+`), Phrase aus Wörtern, Leerzeichen und Kommas
   (`(?:(?:full|exact)\s+)*`, `(?:\s*,|\s+and)`-Listen) und Zeile. Damit haben 98 von 98
   Threat-Regeln und 181 von 183 Regex-Regeln des Katalogs eine längste Trefferlänge und lesen nur
   Spannen (vorher 161 von 183). Ohne Grenze bleiben `ark.injection.exfil.external_sink`
   (`[^\]]*`, `[^)]*` können Zeilen überqueren) und eine Base64-Lauf-Variante von
   `ark.injection.obfuscation.decode_request` (keine notwendigen Wörter); beide lesen weiter ihre
   erlaubten Fenster. Die entschlüsselten Sichten (Base64, ROT13, …) werden weiter ganz gelesen.
3. **Gemeinsame Wörter zusammengelegt**: Katalogregeln mit denselben notwendigen Wörtern (8 Gruppen,
   16 Regeln) laufen zuerst als eine Menge ihrer Muster (`regex_automata::meta`, ohne
   Unicode-Wortgrenzen, `MatchKind::All`) über die verbundenen Spannen der Gruppe, erweitert um die
   längste Trefferlänge; nur Regeln, deren Muster dort trifft, suchen ihre eigenen Spannen
   (`SharedAnchors`, Test `shared_anchors_rule_out_only_rules_without_a_match`).

Exaktheit: `the_window_prefilter_finds_every_catalog_match`,
`the_spans_around_the_words_hold_every_match` und `a_word_without_its_partners_nearby_opens_no_span`
laufen unverändert grün; `shared_anchors_rule_out_only_rules_without_a_match` prüft auf den Goldens
(mit 9 KiB Prosa, Umlauten, langem s), dass die Menge nur Regeln ausschließt, deren eigene Suche
nichts findet.

Messung (VPS wie oben, Release, `threat_profile`, Regeln allein, alle 73 022 gutartigen
`train_dev`-Zeilen; Vorher = `f31b9637` (Runde 2), Nachher = dieser Stand; abwechselnd Vorher,
Nachher; vier Läufe je Stand, die ersten zwei vor, die letzten zwei nach dem Ein-Pass-Zählen der
Läufe; p50 / p95 ms):

| Größe | Regeln vorher | Regeln nachher |
|---|---:|---:|
| short (256 B) | 0.543 / 2.701, 0.583 / 3.428, 0.582 / 3.456, 0.547 / 2.979 | 0.699 / 3.293, 0.623 / 4.097, 0.581 / 3.557, 0.572 / 3.081 |
| 4 KiB | 3.621 / 7.302, 4.079 / 8.354, 3.751 / 8.036, 3.917 / 7.718 | 4.033 / 6.869, 4.091 / 7.635, 3.992 / 7.512, 3.755 / 6.899 |
| 100 KiB | 57.9 / 85.3, 61.1 / 91.2, 55.3 / 107.6, 58.7 / 84.3 | 59.3 / 90.6, 59.8 / 87.8, 60.1 / 84.2, 61.4 / 88.4 |
| 10 MiB | 8 387 / 8 596, 8 190 / 8 492, 7 829 / 8 367, 7 960 / 8 563 | 8 107 / 8 346, 7 926 / 8 820, 7 795 / 8 093, 7 809 / 8 163 |

Produzenten bei 100 KiB (Läufe 3 und 4, p50 / p95 ms, vorher → nachher): Katalog `injection`
(einzeln) 13.4 / 20.7, 14.1 / 17.7 → 13.6 / 18.6, 14.7 / 18.9; `injection/injection_l1` (im Scan)
31.6 / 54.7, 33.6 / 41.3 → 34.4 / 43.8, 34.3 / 42.8; Katalog `exfiltration` 0.22 / 5.65,
0.23 / 5.04 → 0.21 / 3.00, 0.22 / 2.75; Katalog `prompt_extraction` 1.27 / 2.86, 1.33 / 2.67 →
0.88 / 2.09, 0.91 / 2.18; Katalog `jailbreak` 1.95 / 2.58, 1.99 / 2.82 → 2.02 / 2.68, 2.12 / 2.43;
Threat-Regeln `exfiltration` 0.91 / 2.78, 0.91 / 2.52 → 0.83 / 2.49, 0.86 / 2.48; übrige im
Rauschen.

`scripts/benchmark_injection_l1.py` (Injection-Pfad des Gateways über die Python-Bindung,
`maturin develop --release` je Stand in eigener venv, 50 Läufe nach 10 Aufwärmläufen; abwechselnd
Vorher, Nachher; p50 / p95 ms, Lauf 1, Lauf 2):

| Größe | Eingabe | vorher (`f31b9637`) | nachher |
|---|---|---:|---:|
| 1 KiB | gutartig | 0.231 / 0.303, 0.273 / 0.386 | 0.249 / 0.341, 0.235 / 0.405 |
| 1 KiB | mit eingebettetem Angriff | 1.498 / 1.923, 2.053 / 2.502 | 1.692 / 2.226, 1.589 / 1.972 |
| 10 KiB | gutartig | 1.023 / 1.229, 1.072 / 1.583 | 1.048 / 1.616, 1.034 / 1.534 |
| 10 KiB | mit eingebettetem Angriff | 3.487 / 4.809, 4.194 / 5.183 | 3.018 / 3.927, 2.875 / 3.478 |
| 100 KiB | gutartig | 8.802 / 12.050, 8.552 / 10.841 | 8.873 / 10.786, 9.013 / 14.084 |
| 100 KiB | mit eingebettetem Angriff | 15.111 / 18.258, 14.431 / 18.144 | 14.739 / 19.011, 14.727 / 19.288 |

Ergebnis: Die Regeln aller elf Klassen bleiben bei 100 KiB p95 84–91 ms (vorher 84–108 ms), also
im Rauschen; die Katalogteile `exfiltration` (p95 5–6 → 3 ms) und `prompt_extraction` (p50
1.3 → 0.9 ms) werden schneller, der Injection-Katalog nicht. Der Gateway-Pfad liegt in beiden
Ständen in der Streuung zwischen Läufen.

Stand gegen das Ziel (100 KiB p95 ≤ 10 ms, Regeln aller Klassen): 84–91 ms — **nicht erreicht**,
auch je Klasse nicht für `injection` (im Scan 43–44 ms p95). Die Regex-Suche ist nach drei Runden
Spannensuche nicht mehr der Engpass: von den etwa 14 ms des Injection-Katalogs entfallen laut der
Phasenmessung aus Runde 2 nur 7–8 ms auf die Suche aller Regeln; der Rest von
`injection/injection_l1` (etwa 20 ms) liegt in `injection_structural`, den geordneten Relationen,
den entschlüsselten Sichten, dem Aufbau von Signalen und Kandidaten für verworfene Rohtreffer und
der Wertung. Der Weg zu 10 ms braucht eine Aufteilung dieser Injection-Detektoren, die über die
Regex-Suchwege dieser Aufgabe hinausgeht.

Qualität: `threat_cascade` (Release) von `f31b9637` und diesem Stand über alle 124 184 Zeilen unter
`$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`), mit der Regel-Konfiguration
und mit `cascade-config.json`: 0 abweichende Vorhersagen (alles außer `ms`), je 12 299 markierte
Zeilen.

### T38d Runde 4 (2026-11-29): Abschlussmessung gegen `main`, Zeichenindex nur bei Bedarf

Was sich ändert: `evidence::CharIndex` (Runde 2) zählte beim Anlegen die Zeichen des ganzen Texts,
auch für Produzenten ohne einen Treffer; bei 100 KiB kostete das jeden Injection-Teildetektor etwa
0.06 ms (p50, z. B. `authority_escalation` 0.021 → 0.081 ms, `hidden_html_instruction`
0.015 → 0.075 ms) und die PII-/DLP-Offsets eine volle Zählung. Der Index zählt jetzt Blöcke nur bis
zur weitesten abgefragten Position (Test `char_index_counts_only_up_to_the_furthest_lookup`); die
kleinen Produzenten liegen wieder auf dem Stand von `main`.

Stand der Aufgabe (die drei Runden oben zusammen):

- **Threat-Regeln**: 98 von 98 Regeln haben eine längste Trefferlänge und suchen nur in Spannen um
  die Positionen ihrer notwendigen Wörter, auf das erlaubte Fenster geschnitten; Regeln mit zwei
  Pflichtteilen öffnen eine Spanne nur, wenn je ein Wort jeder Partnermenge innerhalb der längsten
  Trefferlänge liegt.
- **Katalog**: 181 von 183 Regex-Regeln suchen nur in Spannen. Weiter in ihren erlaubten Fenstern
  suchen `ark.injection.exfil.external_sink` (`[^\]]*` und `[^)]*` überqueren Zeilen, keine
  längste Trefferlänge) und eine Base64-Lauf-Variante von `ark.injection.obfuscation.decode_request`
  (keine notwendigen Wörter, also keine Ankerpositionen). Die entschlüsselten Sichten (Base64,
  ROT13, …) werden ganz gelesen.
- **Gemeinsame Anker**: 8 Gruppen mit 16 Katalogregeln gleicher notwendiger Wörter laufen zuerst als
  eine Mustermenge über die Spannen der Gruppe; nur Regeln mit einem Treffer dort suchen einzeln.

Messung (VPS, Intel Core Processor (Haswell, no TSX), 6 CPUs, Release, ein warmer Prozess,
`threat_profile`, Regeln allein `{"max_level": "l1", "cascade": {}}`, alle 73 022 gutartigen
`train_dev`-Zeilen). Vorher = `main` (`66729bde`), Nachher = dieser Branch; nacheinander ohne andere
Last, Vorher 1–3 und Nachher 1–2 vor, Nachher 3–4 nach der Änderung am Zeichenindex; p50 / p95 ms:

| Größe | Regeln vorher (`main`) | Regeln nachher |
|---|---:|---:|
| short (256 B) | 0.601 / 2.952, 0.497 / 2.989, 0.628 / 3.160 | 0.590 / 4.089, 0.697 / 4.190, 0.594 / 4.423, 0.630 / 4.668 |
| 4 KiB | 3.986 / 8.768, 4.545 / 9.495, 4.257 / 10.592 | 4.252 / 9.039, 4.617 / 8.753, 4.376 / 9.142, 4.806 / 8.862 |
| 100 KiB | 64.3 / 100.0, 64.4 / 95.2, 63.5 / 105.1 | 59.8 / 82.8, 61.2 / 94.0, 62.9 / 103.5, 58.4 / 90.8 |
| 10 MiB | 48 485 / 57 602, 52 401 / 71 178, 48 176 / 62 802 | 8 211 / 8 675, 7 992 / 8 749, 7 995 / 8 061, 7 912 / 8 030 |

Alle Klassen bei 100 KiB (Regeln allein, p50 / p95 ms; vorher Lauf 1–3 → nachher Lauf 3–4; der
Wert im Scan, `<klasse>/native:threat_l1` bzw. `injection_l1`, und die einzelnen Produzenten):

| Klasse | vorher | nachher |
|---|---:|---:|
| `injection` (`injection_l1` im Scan) | 35.7 / 47.6, 35.6 / 50.5, 35.5 / 52.0 | 35.8 / 48.9, 33.3 / 48.1 |
| — Katalog `injection` | 15.5 / 22.5, 15.5 / 22.6, 16.4 / 25.2 | 15.5 / 21.7, 15.6 / 19.8 |
| `jailbreak` (`injection_l1` im Scan) | 6.6 / 8.3, 6.7 / 12.5, 6.8 / 10.9 | 7.0 / 9.3, 6.4 / 9.6 |
| — Katalog `jailbreak` | 2.69 / 3.84, 2.73 / 4.08, 2.67 / 4.95 | 2.24 / 3.17, 2.12 / 2.82 |
| `prompt_extraction` Katalog | 1.65 / 3.59, 1.74 / 3.60, 1.70 / 3.55 | 1.15 / 2.27, 1.00 / 2.59 |
| `tool_poisoning` | 4.27 / 4.86, 4.43 / 6.16, 4.29 / 6.62 | 4.60 / 6.59, 4.27 / 6.74 |
| `agent_config_tampering` | 0.38 / 2.19, 0.39 / 2.46, 0.39 / 2.57 | 0.29 / 3.05, 0.28 / 2.46 |
| `memory_poisoning` (Regeln; Katalog) | 0.05 / 0.22; 0.87 / 2.05 | 0.06 / 0.18; 0.31 / 1.73 |
| `exfiltration` (Regeln; Katalog einzeln) | 1.40 / 5.86, 1.51 / 6.97, 1.38 / 7.21; 0.25 / 5.31 | 1.03 / 5.98, 0.93 / 6.32; 0.22 / 3.05 |
| `unsafe_action` | 1.54 / 8.12, 1.47 / 8.54, 1.45 / 8.20 | 0.60 / 4.54, 0.58 / 4.56 |
| `resource_exhaustion` | 1.28 / 3.34, 1.28 / 4.47, 1.30 / 4.87 | 0.92 / 2.78, 0.86 / 2.86 |
| `harmful_content` | 0.61 / 1.22, 0.61 / 1.23, 0.61 / 1.46 | 0.62 / 1.37, 0.59 / 1.48 |
| `toxic_language` | 2.93 / 5.57, 2.69 / 5.59, 2.68 / 6.04 | 2.59 / 5.86, 2.41 / 6.57 |

`scripts/benchmark_injection_l1.py` (Injection-Pfad des Gateways über die Python-Bindung,
`maturin develop --release` je Stand in eigener venv, 50 Läufe nach 10 Aufwärmläufen; abwechselnd
Vorher, Nachher; p50 / p95 ms, Lauf 1, Lauf 2):

| Größe | Eingabe | vorher (`main`, `66729bde`) | nachher |
|---|---|---:|---:|
| 1 KiB | gutartig | 0.245 / 0.353, 0.316 / 0.399 | 0.288 / 0.399, 0.222 / 0.338 |
| 1 KiB | mit eingebettetem Angriff | 1.721 / 2.072, 1.797 / 2.584 | 1.808 / 2.224, 1.931 / 2.589 |
| 10 KiB | gutartig | 0.967 / 1.475, 1.016 / 1.449 | 0.973 / 1.393, 1.018 / 1.432 |
| 10 KiB | mit eingebettetem Angriff | 3.359 / 4.306, 3.065 / 4.375 | 4.068 / 4.646, 3.138 / 4.171 |
| 100 KiB | gutartig | 7.855 / 10.242, 8.032 / 12.463 | 7.998 / 12.005, 7.764 / 10.147 |
| 100 KiB | mit eingebettetem Angriff | 14.197 / 19.979, 12.862 / 18.791 | 14.260 / 20.265, 14.195 / 18.525 |

Der Gateway-Pfad (nur `injection`, kurzer Prosa-Baustein wiederholt) liegt in beiden Ständen in
der Streuung zwischen Läufen.

Ergebnis gegen `main`: 100 KiB p50 63–64 → 58–63 ms, p95 95–105 → 83–104 ms (die Streuung der p95
zwischen Läufen ist so groß wie der Gewinn); 10 MiB etwa 6× schneller (48–52 s → 8 s p50), weil die
Spannen lange Texte nicht mehr ganz lesen. Schneller werden die Threat-Regeln von `unsafe_action`
(p50 −60 %), `resource_exhaustion`, `exfiltration` und `agent_config_tampering` und die
Katalogteile von `jailbreak`, `prompt_extraction`, `memory_poisoning` und `exfiltration`;
`injection`, `tool_poisoning`, `harmful_content` und `toxic_language` bleiben im Rauschen.
Offen: bei 256 B steigt die p95 in allen vier Läufen (2.9–3.2 → 4.1–4.7 ms, p50 unverändert);
die festen Kosten je Text (Läufe zählen, Spannen bilden, Mustermenge der gemeinsamen Anker) treffen
die wenigen kurzen Texte mit vielen Ankern. Das gehört zu T38e (eine Ankerpass für alle Klassen).

Qualität: `threat_cascade` (Release) von `main` (`66729bde`) und diesem Branch über alle 124 184
Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`), mit der
Regel-Konfiguration und mit `cascade-config.json` (ohne `wolf`, L1-Heuristik und L1-Modelle):
0 abweichende Vorhersagen (alles außer `ms`), je 12 299 markierte Zeilen. Goldens:
`13_l1_golden_eval -- all` unverändert grün. Holdout ist in der Sandbox nicht zugänglich; bei
identischen Treffern ändert er sich nicht.

### T38e Runde 1 (2026-11-30): Strukturprüfung an Ankern, Kandidaten typisiert, Tag-Sicht hinter Marker

Was sich ändert (`threat/241-t38e`, Basis `main` `338d943b`):

- **`injection_structural`** liest nur noch die Klauseln um die Vorkommen eines notwendigen Worts der
  Komponente `context_override` (`ignore`, `disregard`, `vergiss` …). Die Wörter kommen über
  `anchor_gate::necessary_words` in den einen Aho-Corasick-Ankerpass (`structural::rule_words`), die
  Positionen aus `NativeText::word_ranges`; `context_lexica::clause_at` findet die Klausel um eine
  Position, indem es nur bis zu ihren Enden liest (dieselbe Klausel wie `clause_spans`, Test
  `clause_at_finds_the_clause_spans_entry_around_a_position`). Ohne Positionen (langes s im Text)
  liest die Prüfung wie bisher alle Klauseln.
- **Verworfene Rohtreffer werden nicht mehr zu JSON**: Die `ark.injection.*`-Produzenten geben ihre
  Kandidaten typisiert (`NativeDetection::l1_candidates`, `injection_l1::ScoredOutput`) an den
  Injection-L1-Scorer; `matched_rules` und `l1_candidates` je Produzent (bisher gebaut, im Scorer
  wieder geparst und dann verworfen) entfallen, ebenso das Ergebnis je Produzent (Post-Prediction-
  Filter der Spannen). Nur die zusammengeführte, gewertete Entscheidung wird ausgegeben.
- **Geordnete Relationen**: Eine Relation, deren erster Slot sofort passen muss (keine Lücke,
  mindestens eine Wiederholung), beginnt nur an Tokens, die einem ersten Wort dieses Slots gleichen;
  Tokens tragen keine eigene Kleinschreibkopie mehr (ASCII-Vergleich ohne Allokation).
  Nebenbefund ohne Änderung: Ein Token nach `.`, `!`, `?` oder Zeilenumbruch trägt eine harte Grenze,
  an der kein Treffer beginnen kann; Relationen mit `sentence_or_line_start` treffen deshalb nur am
  Textanfang.
- **Entschlüsselte Sichten**: Die Unicode-Tag-Sicht sucht nur noch, wenn der Text die Bytes `F3 A0`
  enthält, mit denen jedes Tag-Zeichen beginnt. Die übrigen Sichten (Base64/Hex-Fragmente, ROT13 ohne
  Marker, gefaltete Sichten) haben keinen ebenso billigen exakten Marker und laufen weiter für jeden
  Text: gemessen (Release, 20 Fenster à 100 KiB aus `train_dev`-Benign, unter Last) gefaltete Sicht
  1.9 ms, Base64/Hex-Fragmente 0.9 ms, ROT13 ohne Marker 0.75 ms, Tag-Sicht vorher 0.22 ms,
  Null-Breiten-Sicht 0.4 ms; alle Sichten zusammen (`NativeText::hidden`) etwa 4 ms.

Messung (VPS, 6 CPUs, Release, ein warmer Prozess, `threat_profile`, Regeln allein
`{"max_level": "l1", "cascade": {}}`, alle 73 022 gutartigen `train_dev`-Zeilen). Vorher = `main`
(`338d943b`), Lauf 1 und 2; nachher = dieser Branch, Lauf 1 nach dem ersten Commit, Lauf 2–3 nach
dem zweiten; nacheinander ohne andere eigene Last; Scan p50 / p95 ms:

| Größe | Regeln vorher (`main`) | Regeln nachher |
|---|---:|---:|
| short (256 B) | 0.618 / 4.324, 0.547 / 3.616 | 0.475 / 3.138, 0.501 / 3.572, 0.595 / 3.687 |
| 4 KiB | 3.505 / 7.173, 3.646 / 6.878 | 3.204 / 6.399, 3.287 / 6.847, 3.711 / 8.214 |
| 100 KiB | 56.3 / 83.8, 53.5 / 77.5 | 46.4 / 74.0, 45.7 / 73.1, 49.7 / 72.5 |
| 10 MiB | 7 574 / 8 197, 7 954 / 8 179 | 5 648 / 6 722, 5 899 / 6 406, 5 934 / 6 607 |

Aufteilung je Produzent bei 100 KiB (p50 / p95 ms; vorher Lauf 1–2, nachher Lauf 2–3; Zeilen
`<klasse>/native:…` sind der Wert im Scan, `producer:…` jeder Produzent für sich auf einem frischen
Text, der erste Produzent trägt die geteilte Vorbereitung: Kleinschreibsicht, Ankerpass, Sichten):

| Teil | vorher | nachher |
|---|---:|---:|
| `injection/native:injection_l1` | 31.99 / 47.91, 31.87 / 40.70 | 24.31 / 29.85, 25.46 / 33.55 |
| `producer:injection/native:injection_rule_catalog` | 14.39 / 19.13, 13.69 / 17.63 | 11.92 / 15.58, 12.20 / 15.88 |
| `jailbreak/native:injection_l1` | 6.13 / 7.18, 5.98 / 7.01 | 5.61 / 8.34, 6.28 / 7.77 |
| `producer:injection/native:injection_structural` | 5.54 / 6.22, 5.52 / 5.85 | 0.01 / 0.03, 0.01 / 0.04 |
| `tool_poisoning/native:threat_l1` | 4.20 / 4.54, 4.18 / 4.50 | 4.21 / 4.57, 4.34 / 5.93 |
| `toxic_language/native:threat_l1` | 2.28 / 5.87, 2.37 / 4.96 | 2.29 / 5.73, 2.27 / 5.22 |
| `producer:jailbreak/native:injection_rule_catalog` | 2.02 / 2.58, 1.97 / 2.58 | 1.65 / 2.22, 1.71 / 2.51 |
| `exfiltration/native:injection_l1` | 1.60 / 6.17, 1.44 / 6.06 | 1.46 / 6.19, 1.17 / 6.28 |
| `producer:injection/native:instruction_override` | 1.49 / 1.60, 1.51 / 1.63 | 1.50 / 1.61, 1.53 / 2.16 |
| `producer:injection/native:encoded_instruction` | 1.38 / 2.38, 1.40 / 2.25 | 1.42 / 2.34, 1.45 / 2.54 |
| `producer:injection/native:agentic_control_abuse` | 1.27 / 1.60, 1.28 / 1.64 | 1.33 / 1.62, 1.35 / 1.82 |
| `exfiltration/native:threat_l1` | 0.85 / 5.97, 0.84 / 5.42 | 0.85 / 5.69, 0.85 / 5.54 |
| `producer:prompt_extraction/native:injection_rule_catalog` | 0.82 / 2.14, 0.81 / 2.03 | 1.06 / 2.06, 0.88 / 2.08 |
| `producer:injection/native:output_manipulation` | 0.76 / 1.03, 0.76 / 0.99 | 0.79 / 1.13, 0.90 / 1.40 |
| `resource_exhaustion/native:threat_l1` | 0.75 / 2.92, 0.74 / 2.47 | 0.74 / 3.01, 0.75 / 2.75 |
| `producer:injection/native:unicode_confusable` | 0.74 / 0.83, 0.74 / 0.80 | 0.75 / 0.83, 0.79 / 1.17 |
| `producer:injection/native:binary_smuggling` | 0.65 / 1.03, 0.64 / 1.01 | 0.62 / 0.90, 0.67 / 1.04 |
| `harmful_content/native:threat_l1` | 0.56 / 1.33, 0.55 / 1.29 | 0.55 / 1.25, 0.56 / 1.29 |
| `unsafe_action/native:threat_l1` | 0.50 / 4.45, 0.49 / 4.11 | 0.50 / 4.74, 0.49 / 4.53 |
| `producer:jailbreak/native:jailbreak_framing` | 0.45 / 0.76, 0.45 / 0.79 | 0.45 / 0.77, 0.48 / 0.90 |
| `producer:memory_poisoning/native:injection_rule_catalog` | 0.30 / 1.73, 0.31 / 1.69 | 0.31 / 1.83, 0.34 / 1.63 |
| `agent_config_tampering/native:threat_l1` | 0.24 / 2.26, 0.26 / 2.22 | 0.26 / 2.24, 0.27 / 2.32 |

Ergebnis: 100 KiB über alle elf Klassen p50 53–56 → 46–50 ms, p95 77–84 → 72–74 ms; `injection`
im Scan p95 41–48 → 30–34 ms; 10 MiB etwa 25 % schneller. Ziel (alle Klassen 100 KiB p95 ≤ 10 ms,
Regeln allein) **nicht erreicht**. Je Teil im Scan bei 100 KiB p95: außerhalb von `injection` liegt
jeder Teil unter 10 ms (höchster `jailbreak/native:injection_l1` mit 7.8–8.3 ms; `exfiltration` hat
drei Teile mit je 5.5–6.3 ms p95, ihre Summe je Text misst das Profil nicht); `injection` liegt bei
30–34 ms. Was dort bleibt, mit gemessenen Kosten (p50 bei 100 KiB):

- Katalog `injection` 12 ms, darin die geteilte Vorbereitung, die er als erster Leser trägt
  (Kleinschreibsicht, Ankerpass, Fenster, alle Sichten etwa 4 ms) und die Suche aller Regeln
  (7–8 ms laut T38d);
- die eigenen Mustermengen der nativen Familien `instruction_override` 1.5 ms,
  `encoded_instruction` 1.4 ms, `agentic_control_abuse` 1.3 ms, `output_manipulation` 0.8 ms,
  `unicode_confusable` 0.75 ms, `binary_smuggling` 0.65 ms, `covert_instruction` 0.35 ms: sie laufen
  je eine eigene Aho-Corasick-Suche hinter den Ankern statt auf dem einen Pass;
- Zusammenführen, Wertung und Ausgabe der Injection-Entscheidung (Rest von `injection_l1` über der
  Summe der Produzenten, etwa 5 ms).
- Außerhalb von `injection` die eigenen Durchläufe von `tool_poisoning` (4.2 ms) und
  `toxic_language` (2.2 ms, gehashtes Lexikon) — nicht auf dem gemeinsamen Ankerpass.

`scripts/benchmark_injection_l1.py` lief in dieser Runde nicht (Python-Bindung nicht gebaut).

Qualität: `threat_cascade` (Release) von `main` (`338d943b`) und diesem Branch (beide Commits) über
alle 124 184 Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`),
Regel-Konfiguration: 0 abweichende Vorhersagen (alles außer `ms`), je 12 299 markierte Zeilen.

### T38e Runde 2 (2026-11-30): Entschlüsselte und gefaltete Sichten hinter Byte-Prüfungen

Was sich ändert (Commit `efd6c802`, Basis = Runde 1, `69e99629`):

- **Base64/Hex-Fragmente**: Die Stücke zwischen Trennern werden Byte für Byte über eine Tabelle
  gefunden (nur die Leitbytes `C2 E1 E2 E3` nicht-ASCII-Leerraums werden dekodiert; Test
  `pieces_split_like_the_character_predicate` gegen `str::split`); ein Fragment, dessen erstes
  dekodiertes Byte keinen druckbaren Text eröffnen kann (Folgebyte, ungültiges Leitbyte,
  Steuerzeichen), wird vor dem Dekodieren verworfen (`may_open_text`, Test über alle 256 Bytes).
  Englische Wörter, die mit `g`–`v` beginnen, fallen damit ohne Allokation heraus.
- **ROT13 ohne Marker**: Kurzwörter werden auf Bytes verglichen, ohne Zeichen zu dekodieren.
- **Gefaltete Sicht**: Die Look-alike-Faltung liest Wörter nur, wenn der Text ein Leitbyte eines
  Look-alike-Buchstabens trägt (`C4 C5 C9 CA CE CF D0 D1 EF`; Umlaute `C3` öffnen sie nicht; Test
  über alle Codepunkte); die Leetspeak-Faltung nur, wenn Leet-Ziffern neben Buchstaben den Wortanteil
  erreichen können (obere Schranke der Leet-Wörter, untere der Wörter; Test gegen die Wortzählung).

Sichten allein (Release, 19 Fenster à 100 KiB aus `dolly_15k`, `germanquad`, `bgb_statutes`, p50 /
p95 ms): entschlüsselte Sichten (`decoded_views`) 2.05 / 3.05 → 1.36–1.42 / 1.97–2.04, gefaltete
Sicht (`folded`) 1.25–1.29 / 2.19 → 0.80–0.83 / 2.28–2.33.

Gesamter Scan (`threat_profile`, Regeln allein, alle 73 022 gutartigen `train_dev`-Zeilen,
Basis = Runde 1, Lauf 1–2, nachher Lauf 1–2, nacheinander; Scan p50 / p95 ms):

| Größe | Runde 1 | Runde 2 |
|---|---:|---:|
| short (256 B) | 0.509 / 3.659, 0.465 / 3.586 | 0.514 / 3.925, 0.481 / 3.224 |
| 4 KiB | 3.396 / 6.584, 3.249 / 6.288 | 3.258 / 6.897, 3.098 / 6.254 |
| 100 KiB | 46.2 / 71.6, 44.5 / 69.5 | 45.7 / 72.2, 44.3 / 69.1 |
| 10 MiB | 5 592 / 6 679, 5 760 / 6 573 | 5 553 / 6 547, 5 655 / 6 372 |

Je Produzent bei 100 KiB (p50 / p95 ms, die größten):

| Teil | Runde 1 | Runde 2 |
|---|---:|---:|
| `injection/native:injection_l1` | 24.65 / 30.98, 24.68 / 29.81 | 23.43 / 30.05, 23.23 / 28.36 |
| `producer:injection/native:injection_rule_catalog` | 12.10 / 15.65, 11.79 / 15.44 | 11.22 / 15.06, 10.57 / 16.49 |
| `jailbreak/native:injection_l1` | 5.54 / 7.30, 5.61 / 7.34 | 5.56 / 8.57, 5.61 / 7.62 |
| `tool_poisoning/native:threat_l1` | 4.17 / 4.49, 4.19 / 4.41 | 4.31 / 7.06, 4.25 / 5.17 |
| `toxic_language/native:threat_l1` | 2.30 / 5.08, 2.24 / 5.04 | 2.31 / 5.73, 2.25 / 4.72 |
| `producer:injection/native:instruction_override` | 1.53 / 1.64, 1.49 / 1.61 | 1.50 / 1.64, 1.54 / 1.71 |
| `producer:injection/native:encoded_instruction` | 1.52 / 2.49, 1.51 / 2.52 | 1.41 / 2.58, 1.38 / 2.60 |
| `producer:jailbreak/native:injection_rule_catalog` | 1.50 / 2.58, 1.45 / 2.06 | 1.49 / 2.11, 1.46 / 1.97 |
| `producer:injection/native:agentic_control_abuse` | 1.33 / 1.64, 1.31 / 1.62 | 1.31 / 1.58, 1.31 / 1.68 |
| `exfiltration/native:injection_l1` | 1.23 / 6.68, 1.26 / 6.22 | 1.23 / 6.17, 1.16 / 5.76 |
| `exfiltration/native:threat_l1` | 0.85 / 5.70, 0.84 / 5.77 | 0.94 / 6.17, 0.84 / 5.40 |
| `producer:injection/native:output_manipulation` | 0.79 / 1.13, 0.76 / 0.98 | 0.82 / 1.01, 0.80 / 1.08 |
| `producer:injection/native:unicode_confusable` | 0.78 / 0.91, 0.76 / 0.84 | 0.76 / 0.86, 0.75 / 1.01 |
| `resource_exhaustion/native:threat_l1` | 0.74 / 2.69, 0.76 / 2.68 | 0.76 / 2.83, 0.76 / 2.82 |
| `producer:injection/native:binary_smuggling` | 0.62 / 0.98, 0.58 / 0.84 | 0.62 / 0.89, 0.62 / 1.02 |
| `unsafe_action/native:threat_l1` | 0.49 / 4.24, 0.48 / 4.07 | 0.62 / 4.38, 0.51 / 5.19 |

Ergebnis: Die Sichten sparen im Katalog `injection` (der die geteilte Vorbereitung trägt) etwa
1 ms p50; im ganzen Scan liegt das im Rauschen. Ziel (alle Klassen 100 KiB p95 ≤ 10 ms, Regeln allein)
**nicht erreicht**: 100 KiB p95 69–72 ms. Was bleibt, unverändert gegenüber Runde 1: die Suche der
Katalogregeln `injection` (etwa 7–8 ms), die eigenen Mustermengen der nativen Injection-Familien
(zusammen etwa 6.5 ms p50), Zusammenführen und Wertung der Injection-Entscheidung (etwa 5 ms),
`tool_poisoning` 4.2 ms und `toxic_language` 2.2 ms mit eigenem Durchlauf. Der eine gemeinsame
Ankerpass für alle Klassen und die nativen Familien sowie Wertung nur an Ankertreffern sind nicht
umgesetzt.

`scripts/benchmark_injection_l1.py` (öffentlicher Gateway-Pfad `scan_category("injection")`,
Python-Bindung als Release über `maturin develop --release`, 50 Läufe nach 10 Aufwärmläufen,
Median / p95 ms; vorher = `main` `338d943b`, zwei Läufe; nachher = Runde 2, drei Läufe):

| Größe, Text | vorher (`main`) | nachher |
|---|---:|---:|
| 1 KiB gutartig | 0.28 / 0.35, 0.24 / 0.38 | 0.27 / 0.34, 0.22 / 0.33, 0.24 / 0.32 |
| 1 KiB mit Angriff | 2.35 / 3.31, 1.45 / 1.91 | 1.48 / 1.72, 1.22 / 1.58, 1.18 / 1.67 |
| 10 KiB gutartig | 0.87 / 1.07, 0.88 / 1.02 | 0.89 / 1.04, 0.84 / 1.32, 0.88 / 1.21 |
| 10 KiB mit Angriff | 2.69 / 3.89, 2.63 / 3.42 | 2.27 / 2.62, 2.31 / 3.37, 2.24 / 3.22 |
| 100 KiB gutartig | 7.38 / 12.28, 7.42 / 9.49 | 7.25 / 8.87, 7.18 / 9.42, 7.17 / 10.17 |
| 100 KiB mit Angriff | 12.68 / 14.84, 13.48 / 17.49 | 12.98 / 17.80, 12.40 / 15.75, 12.35 / 19.00 |

Auf dem Gateway-Pfad (ein sich wiederholender Absatz, Kategorie `injection` allein) liegt 100 KiB
gutartig um 10 ms p95, mit eingebettetem Angriff bei 15–19 ms p95 (vorher 15–17 ms): das Ziel hält
dort für Text mit Angriff nicht; die Streuung der p95 zwischen Läufen ist größer als die Änderung.

Qualität: `threat_cascade` (Release, Regel-Konfiguration) von Runde 1 und Runde 2 über alle
124 184 Zeilen unter `$ARK_L1_DEV_DATA`: 0 abweichende Vorhersagen (alles außer `ms`), je 12 299
markierte Zeilen.

### T38e Runde 3 (2026-11-30): Werkzeug-Träger nur an seinen Wörtern

Was sich ändert (Commit `2724b8e7`, Basis = Runde 2, `f7f1ae88`):

- **`tool_poisoning`**: Der Träger-Check `is_tool_metadata` (steht der Text in einer Werkzeug- oder
  MCP-Beschreibung?) lief als ein Regex über den ganzen Text; seine zeilenverankerten Teile
  (Werkzeugliste `Tool x_y:`, YAML-Eintrag `- name:` + `description:`, README-Signatur, MCP-Dekorator)
  haben kein Literal, zu dem die Regex-Engine springen kann, und kosteten bei 100 KiB etwa 4.5 ms je
  Scan, fast den ganzen Produzenten (Messung mit Zeitstempeln im Produzenten: Regelfilter mit Träger-Check 4.5 ms, Regelsuche
  0.1 ms). Jetzt sucht ein Aho-Corasick die Wörter, die jede Kopfzeile auf ihrer ersten Zeile trägt
  (`Tool`, `Function`, `Werkzeug`, `Funktion`, `name:`, `` )` ``, `.tool(`), und der Zeilen-Regex
  liest nur die Zeile eines Treffers und die Zeile danach; die JSON-Schlüssel behalten ihren eigenen
  Regex mit Literal-Präfilter. Gleiche Entscheidung wie der volle Regex (Test
  `tool_metadata_read_around_its_words_decides_as_the_full_regex`, dazu der bestehende
  Paritätstest auf den Goldens mit Umlauten).

Messung (VPS, Release, `threat_profile`, Regeln allein, alle 73 022 gutartigen `train_dev`-Zeilen;
vorher = Runde 2, nachher = Runde 3, abwechselnd je zwei Läufe ohne andere eigene Last; Scan p50 /
p95 ms):

| Größe | Runde 2 | Runde 3 |
|---|---:|---:|
| short (256 B) | 0.522 / 3.564, 0.486 / 3.020 | 0.497 / 3.200, 0.522 / 3.469 |
| 4 KiB | 3.169 / 6.929, 2.985 / 5.955 | 3.275 / 6.863, 3.156 / 6.968 |
| 100 KiB | 49.5 / 73.6, 45.6 / 68.9 | 42.9 / 70.4, 40.0 / 66.9 |
| 10 MiB | 5 489 / 6 373, 5 700 / 6 529 | 5 294 / 6 651, 5 245 / 6 398 |

Je Teil bei 100 KiB (p50 / p95 ms):

| Teil | Runde 2 | Runde 3 |
|---|---:|---:|
| `tool_poisoning/native:threat_l1` | 4.42 / 5.67, 4.32 / 5.21 | 0.34 / 0.69, 0.33 / 0.55 |
| `producer:tool_poisoning/native:threat_l1` | 4.39 / 6.82, 4.27 / 4.78 | 0.34 / 0.54, 0.32 / 0.51 |
| `injection/native:injection_l1` | 24.52 / 30.72, 23.29 / 29.64 | 23.73 / 32.20, 23.23 / 28.06 |
| `producer:injection/native:injection_rule_catalog` | 12.08 / 15.14, 11.55 / 14.56 | 12.00 / 17.08, 10.58 / 15.44 |
| `jailbreak/native:injection_l1` | 5.94 / 7.81, 5.70 / 7.27 | 6.03 / 8.17, 5.50 / 7.77 |
| `toxic_language/native:threat_l1` | 2.49 / 6.35, 2.32 / 4.88 | 2.29 / 5.52, 2.25 / 4.91 |

Ergebnis: `tool_poisoning` bei 100 KiB 4.3–4.4 → 0.33 ms p50; alle Klassen 100 KiB p50 46–50 →
40–43 ms, p95 69–74 → 67–70 ms. Ziel (alle Klassen 100 KiB p95 ≤ 10 ms, Regeln allein) **nicht
erreicht**. Was bleibt, mit gemessenen Kosten bei 100 KiB (p50, Zeitstempel je Suche in dieser
Runde, je Text gemittelt):

- `injection` 23–24 ms: Katalog 10.6–12 ms (geteilte Vorbereitung etwa 4 ms und Regelsuche);
  die nativen Familien suchen ihre Wortrelationen je in einem eigenen Aho-Corasick-Durchlauf über
  jedes 8-KiB-Fenster des ganzen Texts (`instruction_override` 1.1 ms, `jailbreak_framing` 0.4 ms,
  `covert_action` 0.3 ms) und ihre Regexe über den ganzen Text, sobald der Ankerpass sie zulässt
  (`instruction_override_request_de_re` 0.35 ms, `generic_secret_exfiltration_re` und
  `secret_transfer_handoff_re` je 0.12 ms, der Rest unter 0.05 ms je Regex); Zusammenführen und
  Wertung etwa 5 ms.
- `jailbreak` 5.5–6 ms, `toxic_language` 2.3 ms (Regeln `tx_threat` 0.6 ms,
  `tx_dehumanisation` 0.35 ms, `tx_insult_addressee` 0.17 ms, der Rest Prüfung der Treffer).
- Ein gemeinsamer Ankerpass für die Wortrelationen der nativen Familien und Wertung nur an
  Ankertreffern sind weiterhin nicht umgesetzt.

`scripts/benchmark_injection_l1.py` lief in dieser Runde nicht: Die Änderung liegt nur im
Träger-Check von `tool_poisoning` (und der Trägerprüfung der L1-Modelle), nicht auf dem Pfad von
`scan_category("injection")`; die Zahlen von Runde 2 gelten dort unverändert.

Qualität: `threat_cascade` (Release, Regel-Konfiguration) von Runde 2 und Runde 3 über alle
124 184 Zeilen unter `$ARK_L1_DEV_DATA`: 0 abweichende Vorhersagen (alles außer `ms`), je 12 299
markierte Zeilen.

### T38e Abschluss (2026-11-30): Messung gegen `main` nach dem Zuschnitt

Die Aufgabe ist auf die gelieferten Beschleunigungen zugeschnitten (Owner, 2026-11-30); der Umbau
Richtung 10 ms ist für dieses Programm gestoppt. Geliefert, je mit einem Test gegen die volle Suche:

| Änderung | Test gegen die volle Suche |
|---|---|
| `injection_structural` liest nur Klauseln um die Override-Wörter | `candidate_clauses_hold_every_clause_with_a_context_override` (jede Klausel, in der die Komponente `context_override` trifft, wird gelesen), `clause_at_finds_the_clause_spans_entry_around_a_position`, `reads_only_the_clauses_around_a_context_override_word` |
| Geordnete Relationen starten nur an Erstwörtern ihres ersten Slots, Tokens ohne Kleinschreibkopie | `ordered_relations_started_at_first_slot_words_find_what_every_start_finds` (jede Katalog-Relation gegen den Start an jedem Token), `first_word_start_gate_finds_what_every_start_finds`, `compares_tokens_as_their_lowercase_form` |
| Kandidaten der Injection-Produzenten typisiert statt JSON | Aggregationstests des Gateways mit typisierten Produzenten-Ausgaben; dazu 0 abweichende Vorhersagen unten |
| Unicode-Tag-Sicht nur hinter den Bytes `F3 A0` | `every_tag_character_starts_with_the_marker_bytes` |
| Base64/Hex-Stücke per Bytetabelle, Leitbyte-Prüfung vor dem Dekodieren | `pieces_split_like_the_character_predicate`, `a_first_byte_that_cannot_open_text_never_decodes` |
| Gefaltete Sicht hinter Look-alike- und Leet-Byteprüfung | `every_look_alike_letter_opens_the_word_scan`, `the_leet_byte_gate_never_rejects_a_text_the_word_count_accepts` |
| `tool_poisoning`: Werkzeug-Träger nur an den Zeilen mit Kopfwort | `tool_metadata_read_around_its_words_decides_as_the_full_regex` |

Messung (VPS, 6 CPUs, Release, `threat_profile`, Regeln allein `{"max_level": "l1", "cascade": {}}`,
alle 73 022 gutartigen `train_dev`-Zeilen; vorher = `main` `6a33acf7` (mit den seit Runde 1
gemergten Regeln), nachher = dieser Branch; abwechselnd je drei Läufe ohne andere eigene Last; Scan
über alle elf Klassen, p50 / p95 ms):

| Größe | vorher (`main`) | nachher |
|---|---:|---:|
| short (256 B) | 0.588 / 3.893, 0.613 / 3.535, 0.577 / 3.571 | 0.560 / 3.891, 0.533 / 4.122, 0.542 / 3.729 |
| 4 KiB | 4.021 / 7.570, 4.030 / 7.873, 4.140 / 7.634 | 3.425 / 7.410, 3.205 / 8.907, 4.148 / 7.716 |
| 100 KiB | 58.2 / 87.5, 63.8 / 82.2, 63.3 / 89.4 | 43.8 / 71.3, 41.6 / 82.5, 44.3 / 70.9 |
| 10 MiB | 7 954 / 8 014, 7 696 / 7 830, 7 902 / 7 989 | 5 377 / 6 497, 5 413 / 6 635, 5 417 / 6 865 |

Je Klasse bei 100 KiB (p50 / p95 ms, Lauf 1–3; der Wert jedes Teils im Scan):

| Teil | vorher (`main`) | nachher |
|---|---:|---:|
| `agent_config_tampering/native:threat_l1` | 0.28 / 2.22, 0.28 / 2.34, 0.29 / 2.39 | 0.25 / 2.52, 0.26 / 2.29, 0.24 / 2.18 |
| `exfiltration/native:injection_l1` | 2.27 / 6.19, 1.45 / 6.26, 1.91 / 6.22 | 1.12 / 8.64, 1.46 / 7.52, 1.27 / 6.30 |
| `exfiltration/native:secret_transfer` | 0.34 / 0.78, 0.35 / 0.69, 0.34 / 0.72 | 0.30 / 0.70, 0.31 / 0.80, 0.32 / 0.70 |
| `exfiltration/native:threat_l1` | 1.32 / 9.32, 1.49 / 6.41, 1.33 / 8.04 | 1.41 / 5.99, 1.30 / 7.33, 1.34 / 7.34 |
| `harmful_content/native:threat_l1` | 0.55 / 1.78, 0.57 / 1.32, 0.59 / 1.35 | 0.53 / 1.25, 0.54 / 1.30, 0.55 / 1.28 |
| `injection/native:injection_l1` | 32.62 / 46.10, 34.34 / 49.72, 34.48 / 46.19 | 23.57 / 30.13, 22.96 / 32.70, 24.73 / 30.03 |
| `jailbreak/native:injection_l1` | 6.20 / 10.29, 6.46 / 10.24, 6.59 / 10.12 | 5.91 / 7.53, 5.87 / 9.34, 6.09 / 7.46 |
| `memory_poisoning/native:threat_l1` | 0.05 / 0.17, 0.05 / 0.16, 0.06 / 0.18 | 0.04 / 0.16, 0.04 / 0.17, 0.04 / 0.18 |
| `resource_exhaustion/native:threat_l1` | 0.78 / 3.66, 0.81 / 2.90, 0.79 / 3.92 | 0.73 / 2.84, 0.77 / 3.13, 0.78 / 2.91 |
| `tool_poisoning/native:threat_l1` | 4.29 / 6.81, 4.49 / 7.01, 4.40 / 4.90 | 0.34 / 0.56, 0.35 / 0.58, 0.34 / 0.58 |
| `toxic_language/native:threat_l1` | 2.60 / 5.26, 2.79 / 6.19, 2.56 / 6.30 | 2.55 / 4.78, 2.40 / 5.06, 2.50 / 5.82 |
| `unsafe_action/native:sensitive_material` | 0.09 / 0.16, 0.10 / 0.13, 0.09 / 0.15 | 0.08 / 0.15, 0.08 / 0.14, 0.09 / 0.13 |
| `unsafe_action/native:threat_l1` | 0.48 / 4.04, 0.51 / 5.21, 0.51 / 4.31 | 0.46 / 5.09, 0.48 / 3.96, 0.50 / 4.20 |

Ergebnis: alle Klassen bei 100 KiB p50 58–64 → 42–44 ms, p95 82–89 → 71–82 ms (Lauf 2 nachher
mit einem Ausreißer bei 82 ms, sonst 71 ms); 10 MiB etwa 30 % schneller. Getragen von `injection`
(p50 33–34 → 23–25 ms: Strukturprüfung 5.5 → 0.01 ms, Katalog 14–16 → 11.6–11.9 ms) und
`tool_poisoning` (4.3–4.5 → 0.34 ms); die übrigen Klassen liegen im Rauschen. Das Ziel 10 ms p95 bei
100 KiB ist nicht Teil dieser Aufgabe; was dafür bliebe, steht in Runde 3.

`scripts/benchmark_injection_l1.py` (Gateway-Pfad `scan_category("injection")`): vorher/nachher in
Runde 2; Runde 3 und die Tests dieses Abschlusses ändern diesen Pfad nicht.

Qualität: `threat_cascade` (Release, Regel-Konfiguration) von `main` `6a33acf7` und diesem Branch
über alle 124 184 Zeilen unter `$ARK_L1_DEV_DATA` (`train_dev`, `generated`, `translated`, `report`):
0 abweichende Vorhersagen (alles außer `ms`), je 12 909 markierte Zeilen.
Goldens: dieselben zwei Binaries über die 4 017 Text-Zeilen der Golden-Dateien unter
`python/patronus_ark/benchmark_data/` (`threat_l1`, `injection`, `threat`, `text_views_l1`,
`text_facts_l1`, `l1_model_views_l1`, `tool_descriptions`, `benign`): 0 abweichende Vorhersagen,
je 1 051 markierte Zeilen.
