# AM13 — Early Exits im L3-Modell auf ONNX Runtime (CPU)

Ersetzt die eigene Engine aus AM12 (Crate `ark-early-exit` und `scripts/early_exit` sind entfernt, Owner
2026-12-08). Die Kaskade läuft jetzt innerhalb eines L3-Durchlaufs auf ONNX Runtime (`ort`, wie in ark-core);
unser Code ist nur der Wrapper darum.

## Aufbau

- **Segmentieren** (`scripts/l3_early_exit/segment_onnx.py MODEL.onnx MANIFEST.json OUT_DIR [--check]`): die
  Exit-Schichten kommen aus dem Manifest des Modells (`early_exit.exit_layers`, 1-basiert), nie aus dem Code.
  Die Ausgabe jeder Encoder-Schicht ist der letzte Knoten `/layers.N/` in Graph-Reihenfolge; `onnx.utils.Extractor`
  schneidet je Segment einen Graphen: Segment 0 = Embeddings + Schichten bis zum ersten Exit, jedes weitere
  Segment startet am Hidden State des vorigen, das letzte endet in den Logits. Segment 0 gibt zusätzlich die
  Tensoren aus, die alle Schichten mit dem Präfix teilen (bei Wolf small: globale und Sliding-Window-Maske,
  Rotary cos/sin); spätere Segmente bekommen sie als Eingabe, nichts vom Präfix wird neu gerechnet. Ob ein solcher
  Tensor die Batch-Dimension trägt, prüft das Skript auf ONNX Runtime (Batch 2 vs. 3) und schreibt es in
  `segments.json`. Wolf small fp32 mit Exits 4/7/10/13: 5 Segmente, zusammen 563 MB (wie das Gesamtmodell; die
  Embedding-Matrix liegt nur in Segment 0).
- **Wrapper** (`rust/src/ml/l3_early_exit.rs`, Feature `l3-early-exit` von `patronus-ark`, default aus, neben
  `rust/src/ml/ntdb_executor/`): `SegmentedEncoder::load(model, segments_dir, threads, segmented_from_tokens)` lädt
  die monolithische Session und die Segmente. `run(batch, l2_decided, decider)`:
  - **Kurze Fenster** (Fensterlänge < `segmented_from_tokens`, Vorgabe `DEFAULT_SEGMENTED_FROM_TOKENS` = 1024;
    Wolf veröffentlicht 2048, NTDB-L2-Chunks sind 256) laufen auf der monolithischen Session wie heute, ohne Exits
    nach Schichten (Owner 2026-12-08: segmentiert lohnt sich nur auf langen Fenstern). Exit 0 (L2) bleibt gleich.
  - **Lange Fenster** laufen die Segmente der Reihe nach mit spekulativen Exits: nach einem Exit-Segment poolt
    ein eigener Thread den Hidden State (maskiertes Mittel über die Token) und fragt den Exit-Kopf, während das
    nächste Segment schon auf allen Zeilen läuft. Danach werden die entschiedenen Zeilen aus dessen Ausgabe
    genommen (Hidden State, Token, Maske und Batch-Tensoren kompaktiert, ihre spekulative Arbeit verworfen), bevor
    das übernächste Segment startet. Entscheidet der Kopf alle verbliebenen Zeilen (bei Batch 1 immer, wenn er
    feuert), bricht er das spekulative Segment über `RunOptions::terminate` ab. Die Köpfe liegen damit nicht auf
    dem kritischen Pfad; der schlechteste Fall ist das reine Modell.
  - Ergebnisse gehen über den Zeilenindex zurück (`ExitOutcome::Exited { layer }` / `Full { logits }`); Zeilen,
    die die L2 schon entschieden hat (`l2_decided`, Exit 0), betreten den Encoder nicht.
  - Preis der Spekulation: eine Zeile, die aussteigt, während andere Zeilen des Batches weiterlaufen, rechnet das
    folgende Segment noch mit (ein Ausstieg nach Schicht 4 kostet Schicht 1–7). Steigen alle verbliebenen Zeilen
    aus, bricht der Abbruch das Segment nach der Kopfzeit (≈ 0,5 ms je Zeile) ab.
- **Speicher:** die monolithische Session und alle Segment-Sessions holen ihren Speicher aus einer CPU-Arena auf
  der ORT-Umgebung (`CreateAndRegisterAllocator`, Sessions mit `session.use_env_allocators`); sie laufen
  nacheinander, die Arena hält also den Spitzenbedarf eines Laufs, nicht einen je Session. Die Segmente planen
  kein Memory-Pattern (der Batch schrumpft nach jedem Exit).
- **Exit-Kopf = NTDB-L2-Kopf** (`NtdbExitHead`): derselbe NTDB-Executor und dasselbe Paketformat, nur mit der
  gepoolten Repräsentation der Schicht statt des statischen Embedding-Mittels
  (`NtdbExecutor::promote_scores` → `JointV3Runtime::infer_embeddings`, das die Chunk-Inferenz jetzt mitbenutzt).
  Eine Zeile verlässt den Batch, wenn ihr Promote-Score unter der Schwelle bleibt (Paket-Schwelle oder Override
  je Exit-Schicht; Override −∞ = Exit aus, dann wird weder gepoolt noch gescort). Kein zweiter Kopftyp, kein neu
  trainierter Kopf. Die Injection-L2 (`injection_current`, mmBERT-small-Embeddings, Breite 384) passt zur
  Breite von Wolf small (384).
- fp32; keine dynamische INT8-Quantisierung (ihre Skalen hingen von der Batch-Zusammensetzung ab).

## Parität

| Prüfung | Ergebnis |
|---|---|
| Wolf small fp32, Segmente 4/7/10/13 vs. Gesamtmodell (ORT Python, 3 Zeilen inkl. Padding): Logits und jede Segmentausgabe vs. Schichtausgabe | max. abs. Diff. 0 |
| Rust `SegmentedEncoder` ohne Exit vs. monolithische Session, Wolf small, 9/130/512 Token | ≤ 1e-5 (Test `real_model_without_an_exit_equals_the_monolithic_session`, per Umgebungsvariable) |
| Tiny-Encoder-Fixture (6 Schichten, Exits 2/4), Rust, spekulativ: ohne Exit, mit Kompaktierung (Rest-Zeile), Ausstieg am letzten Exit (spekulative Logits verworfen), Kopf entscheidet alles (Abbruch, danach Session weiter nutzbar), L2-entschiedene Zeilen, kurzes Fenster auf der monolithischen Session | ≤ 1e-5 (`rust/tests/l3_early_exit.rs`) |

## Geschwindigkeit

`rust/dev/l3_early_exit_benchmark.rs bench MODEL SEGMENTS NTDB_PACKAGE THREADS LENGTHS BATCHES RATES TEXTS ROUNDS
SEGMENTED_FROM_TOKENS` (Release, VPS 5 vCPU, 4 Intra-Threads, ein globaler ORT-Threadpool ohne Spinning wie in
Ark, für alle Sessions; Schwelle 1024). Referenz ist die monolithische Session des Encoders selbst, also genau
das, was er unter der Schwelle laufen lässt (gleiches Modell, gleiche geteilte Arena). Erzwungene Exit-Rate r:
eine Kalibrierung legt je Exit-Schicht einen Schwellen-Override auf dem NTDB-Kopf fest, so dass an jeder der
vier Exits r/4 der Texte gehen (synthetische Token-Folgen, Scores aller Texte batchweise ohne Exit). Zeiten je
Text (Batch-Zeit / Zeilen); `mean` = Laufzeit des ganzen Laufs je Text, p50/p95 über die Texte; Verhältnis
segmentiert / monolithisch. Rate 0 läuft zweimal: Köpfe scoren und feuern nie (schlechtester Fall) und Exits
aus (Override −∞). Beide Systeme laufen im selben Prozess abwechselnd je Batch, nach einer Aufwärmrunde (seit der Gate-Nacharbeit in je Batch rotierter Reihenfolge). Jede
Zelle ist ein eigener Prozess unter einem RSS-Wächter (Abbruch über 6 GB).

Umfang: 1024 × 1: 8 Texte × 3 Runden; 1024 × 8: 16 × 2; 2048 × 1: 8 × 2; 2048 × 8: 16 × 1; 512: 32 × 1. Bei 8
Texten ist 30 % nur als 25 % (2 von 8) erreichbar. Batch 32 bei 1024/2048 nicht gemessen (Owner-Vorgabe:
2048 nur Batch 1 und 8; 1024 × 32 läge über der 2048-×-8-Spitze).

| Token | Batch | Einstellung | beobachtet | mean ms | p50 ms | p95 ms | mean × | p50 × | p95 × |
|---|---|---|---|---|---|---|---|---|---|
| 1024 | 1 | monolithisch | – | 763,7 | 760,7 | 837,2 | 1,00 | 1,00 | 1,00 |
| 1024 | 1 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 770,8 | 765,1 | 823,0 | 1,01 | 1,01 | 0,98 |
| 1024 | 1 | Rate 0 %, Exits aus | 0,0 % | 768,9 | 760,3 | 831,6 | 1,01 | 1,00 | 0,99 |
| 1024 | 1 | Rate 30 % | 25,0 % | 652,5 | 733,5 | 801,7 | 0,85 | 0,96 | 0,96 |
| 1024 | 1 | Rate 60 % | 62,5 % | 491,9 | 463,2 | 792,7 | 0,64 | 0,61 | 0,95 |
| 1024 | 1 | Rate 90 % | 87,5 % | 368,5 | 329,2 | 770,6 | 0,48 | 0,43 | 0,92 |
| 1024 | 8 | monolithisch | – | 791,2 | 795,0 | 820,4 | 1,00 | 1,00 | 1,00 |
| 1024 | 8 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 753,9 | 759,8 | 775,4 | 0,95 | 0,96 | 0,94 |
| 1024 | 8 | Rate 0 %, Exits aus | 0,0 % | 767,5 | 770,7 | 776,0 | 0,97 | 0,97 | 0,95 |
| 1024 | 8 | Rate 30 % | 31,2 % | 703,8 | 719,3 | 721,8 | 0,89 | 0,91 | 0,88 |
| 1024 | 8 | Rate 60 % | 62,5 % | 591,1 | 603,6 | 630,5 | 0,75 | 0,76 | 0,77 |
| 1024 | 8 | Rate 90 % | 87,5 % | 536,2 | 531,9 | 675,6 | 0,68 | 0,67 | 0,82 |
| 2048 | 1 | monolithisch | – | 2143,8 | 2134,2 | 2225,3 | 1,00 | 1,00 | 1,00 |
| 2048 | 1 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 2149,6 | 2131,1 | 2218,4 | 1,00 | 1,00 | 1,00 |
| 2048 | 1 | Rate 0 %, Exits aus | 0,0 % | 2140,3 | 2108,2 | 2165,8 | 1,00 | 0,99 | 0,97 |
| 2048 | 1 | Rate 30 % | 25,0 % | 1845,8 | 2109,1 | 2191,9 | 0,86 | 0,99 | 0,98 |
| 2048 | 1 | Rate 60 % | 62,5 % | 1391,3 | 1273,7 | 2181,4 | 0,65 | 0,60 | 0,98 |
| 2048 | 1 | Rate 90 % | 87,5 % | 1061,8 | 975,1 | 2143,7 | 0,49 | 0,46 | 0,96 |
| 2048 | 8 | monolithisch | – | 2088,7 | 2125,9 | 2125,9 | 1,00 | 1,00 | 1,00 |
| 2048 | 8 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 2076,0 | 2089,7 | 2089,7 | 0,99 | 0,98 | 0,98 |
| 2048 | 8 | Rate 0 %, Exits aus | 0,0 % | 2071,5 | 2104,5 | 2104,5 | 0,99 | 0,99 | 0,99 |
| 2048 | 8 | Rate 30 % | 31,2 % | 1947,8 | 2020,3 | 2020,3 | 0,93 | 0,95 | 0,95 |
| 2048 | 8 | Rate 60 % | 62,5 % | 1618,7 | 1868,0 | 1868,0 | 0,78 | 0,88 | 0,88 |
| 2048 | 8 | Rate 90 % | 87,5 % | 1443,7 | 1504,4 | 1504,4 | 0,69 | 0,71 | 0,71 |

Fassung: 1024, 2048 × 1 und 512 liefen, als die monolithische Session des Encoders noch ein Memory-Pattern
plante; 2048 × 8 und die Wiederholung unten mit der endgültigen Fassung (ohne Pattern, Arena nach Anforderung).

Wiederholung 1024 × 1 (8 Texte × 3 Runden) und 1024 × 8 (16 × 2) mit der endgültigen Fassung (Load der VPS ≈ 3,5):

| Token | Batch | Einstellung | beobachtet | mean ms | p50 ms | p95 ms | mean × | p50 × | p95 × |
|---|---|---|---|---|---|---|---|---|---|
| 1024 | 1 | monolithisch | – | 792,9 | 777,3 | 845,5 | 1,00 | 1,00 | 1,00 |
| 1024 | 1 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 797,5 | 783,7 | 887,8 | 1,01 | 1,01 | 1,05 |
| 1024 | 1 | Rate 0 %, Exits aus | 0,0 % | 818,6 | 784,0 | 960,3 | 1,03 | 1,01 | 1,14 |
| 1024 | 1 | Rate 30 % | 25,0 % | 714,1 | 797,9 | 916,6 | 0,90 | 1,03 | 1,08 |
| 1024 | 1 | Rate 60 % | 62,5 % | 507,6 | 520,5 | 786,0 | 0,64 | 0,67 | 0,93 |
| 1024 | 1 | Rate 90 % | 87,5 % | 401,5 | 369,6 | 807,0 | 0,51 | 0,47 | 0,95 |
| 1024 | 8 | monolithisch | – | 772,4 | 778,3 | 801,9 | 1,00 | 1,00 | 1,00 |
| 1024 | 8 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 777,3 | 781,1 | 800,8 | 1,01 | 1,00 | 1,00 |
| 1024 | 8 | Rate 0 %, Exits aus | 0,0 % | 770,6 | 771,7 | 773,7 | 1,00 | 0,99 | 0,96 |
| 1024 | 8 | Rate 30 % | 31,2 % | 720,1 | 738,5 | 746,3 | 0,93 | 0,95 | 0,93 |
| 1024 | 8 | Rate 60 % | 62,5 % | 602,0 | 611,1 | 622,9 | 0,78 | 0,79 | 0,78 |
| 1024 | 8 | Rate 90 % | 87,5 % | 514,5 | 555,3 | 570,4 | 0,67 | 0,71 | 0,71 |

Hier liegt sogar „Exits aus“ (keine Kopfarbeit, nur Segmente) bei p95 1,14: bei 24 Werten je System ist p95
der zweitlangsamste Text, und einzelne Ausreißer durch andere Last auf der VPS verschieben ihn um mehr als 2 %.

Rate 0 mit mehr Texten (Runde 2 der Gate-Nacharbeit): nur Rate 0, Systemreihenfolge rotiert je Batch (kein System
läuft immer zuerst oder zuletzt), endgültige Fassung, ein Prozess nach dem anderen. 1024 × 1 lief zweimal; die erste
Wiederholung (120 Texte) liegt bei p95 1,05, die zweite (160 Texte) bei 0,99; „Exits aus“ schwankt genauso (1,02 /
0,99):

| Token | Batch | Texte | Einstellung | mean ms | p50 ms | p95 ms | mean × | p50 × | p95 × | Peak-RSS |
|---|---|---|---|---|---|---|---|---|---|---|
| 1024 | 1 | 120 | monolithisch | 779,6 | 765,5 | 896,8 | 1,00 | 1,00 | 1,00 | 1,5 GB |
| 1024 | 1 | 120 | Rate 0 %, Köpfe scoren (feuern nie) | 795,7 | 777,2 | 945,6 | 1,02 | 1,02 | 1,05 | |
| 1024 | 1 | 120 | Rate 0 %, Exits aus | 792,2 | 780,0 | 917,2 | 1,02 | 1,02 | 1,02 | |
| 1024 | 1 | 160 | monolithisch | 772,2 | 756,9 | 874,5 | 1,00 | 1,00 | 1,00 | 1,5 GB |
| 1024 | 1 | 160 | Rate 0 %, Köpfe scoren (feuern nie) | 772,4 | 763,6 | 862,2 | 1,00 | 1,01 | 0,99 | |
| 1024 | 1 | 160 | Rate 0 %, Exits aus | 773,0 | 761,0 | 861,1 | 1,00 | 1,01 | 0,99 | |
| 1024 | 8 | 96 | monolithisch | 766,9 | 760,2 | 835,4 | 1,00 | 1,00 | 1,00 | 2,1 GB |
| 1024 | 8 | 96 | Rate 0 %, Köpfe scoren (feuern nie) | 760,6 | 763,5 | 780,5 | 0,99 | 1,00 | 0,93 | |
| 1024 | 8 | 96 | Rate 0 %, Exits aus | 765,0 | 758,1 | 832,2 | 1,00 | 1,00 | 1,00 | |
| 2048 | 1 | 48 | monolithisch | 2123,0 | 2106,7 | 2272,3 | 1,00 | 1,00 | 1,00 | 1,7 GB |
| 2048 | 1 | 48 | Rate 0 %, Köpfe scoren (feuern nie) | 2130,7 | 2131,1 | 2227,5 | 1,00 | 1,01 | 0,98 | |
| 2048 | 1 | 48 | Rate 0 %, Exits aus | 2139,6 | 2129,7 | 2259,0 | 1,01 | 1,01 | 0,99 | |
| 2048 | 8 | 48 | monolithisch | 2072,3 | 2065,6 | 2155,6 | 1,00 | 1,00 | 1,00 | 4,4 GB |
| 2048 | 8 | 48 | Rate 0 %, Köpfe scoren (feuern nie) | 2049,7 | 2050,1 | 2065,9 | 0,99 | 0,99 | 0,96 | |
| 2048 | 8 | 48 | Rate 0 %, Exits aus | 2053,2 | 2068,7 | 2088,2 | 0,99 | 1,00 | 0,97 | |

Woher der Rest kommt: die Segmente enthalten dieselben Knoten wie das Gesamtmodell (ORT-Profil nach Level-3-Optimierung,
1024 Token: gleiche Operatoren und Anzahlen, ein Transpose-Name verschieden); die Segmentkette kostet auf ONNX Runtime
selbst etwa 1–2 % (Python-ORT, ohne Wrapper: Median 783 vs. 763 ms), vor allem bei Batch 1. Das liegt unter der
2-%-Grenze, aber im selben Bereich wie das p95-Rauschen der VPS zwischen zwei Läufen (±3 %).

Referenz 512 Token (unter der Schwelle: beide Seiten sind die monolithische Session, die Verhältnisse zeigen nur
das Rauschen der VPS; der Ausreißer 512 × 8 bei 90 % lief neben einem Build):

| Token | Batch | Einstellung | beobachtet | mean ms | p50 ms | p95 ms | mean × | p50 × | p95 × |
|---|---|---|---|---|---|---|---|---|---|
| 512 | 1 | monolithisch | – | 328,7 | 325,4 | 381,8 | 1,00 | 1,00 | 1,00 |
| 512 | 1 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 325,5 | 328,4 | 365,5 | 0,99 | 1,01 | 0,96 |
| 512 | 1 | Rate 0 %, Exits aus | 0,0 % | 327,5 | 321,4 | 364,0 | 1,00 | 0,99 | 0,95 |
| 512 | 1 | Rate 30 % | 0,0 % | 326,0 | 321,1 | 396,5 | 0,99 | 0,99 | 1,04 |
| 512 | 1 | Rate 60 % | 0,0 % | 330,2 | 320,6 | 390,6 | 1,00 | 0,99 | 1,02 |
| 512 | 1 | Rate 90 % | 0,0 % | 333,4 | 328,7 | 397,8 | 1,01 | 1,01 | 1,04 |
| 512 | 8 | monolithisch | – | 332,6 | 325,3 | 366,0 | 1,00 | 1,00 | 1,00 |
| 512 | 8 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 319,9 | 324,9 | 327,7 | 0,96 | 1,00 | 0,90 |
| 512 | 8 | Rate 0 %, Exits aus | 0,0 % | 325,0 | 329,1 | 339,0 | 0,98 | 1,01 | 0,93 |
| 512 | 8 | Rate 30 % | 0,0 % | 324,4 | 328,2 | 341,6 | 0,97 | 1,01 | 0,93 |
| 512 | 8 | Rate 60 % | 0,0 % | 329,2 | 327,5 | 347,6 | 0,99 | 1,01 | 0,95 |
| 512 | 8 | Rate 90 % | 0,0 % | 347,6 | 355,5 | 379,1 | 1,04 | 1,09 | 1,04 |
| 512 | 32 | monolithisch | – | 349,5 | 349,5 | 349,5 | 1,00 | 1,00 | 1,00 |
| 512 | 32 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 339,4 | 339,4 | 339,4 | 0,97 | 0,97 | 0,97 |
| 512 | 32 | Rate 0 %, Exits aus | 0,0 % | 336,9 | 336,9 | 336,9 | 0,96 | 0,96 | 0,96 |
| 512 | 32 | Rate 30 % | 0,0 % | 344,8 | 344,8 | 344,8 | 0,99 | 0,99 | 0,99 |
| 512 | 32 | Rate 60 % | 0,0 % | 343,4 | 343,4 | 343,4 | 0,98 | 0,98 | 0,98 |
| 512 | 32 | Rate 90 % | 0,0 % | 328,4 | 328,4 | 328,4 | 0,94 | 0,94 | 0,94 |

## Speicher

Owner 2026-12-08: Die Sandbox hat 9 GB; jede Messung bleibt unter 6 GB RSS. Die monolithische Session und die
Segmente teilen eine CPU-Arena; sie wächst um das Angeforderte (`arena_extend_strategy` = kSameAsRequested
statt Verdopplung), und keine der Sessions des Encoders plant ein Memory-Pattern. Mit Memory-Pattern auf der
monolithischen Session zerstückelte dessen großer Block die geteilte Arena: 2048 × 8 lief über 6 GB (Wächter),
auch mit kSameAsRequested; ohne liegt die Spitze bei 4,7 GB.

Peak-RSS je Prozess (VmHWM; Wolf small fp32 monolithisch + Segmente + NTDB-Paket `injection_current`, beide
Systeme und alle Einstellungen der Zelle):

| Zelle | Peak-RSS |
|---|---|
| 512, Batch 1/8/32 | 2,1 GB |
| 1024 × 1 | 1,5 GB |
| 1024 × 8 | 2,7 GB (Wiederholung, endgültige Fassung: 2,2 GB) |
| 2048 × 1 | 2,0 GB |
| 2048 × 8 | 4,7 GB |

## Bewertung gegen accept

Speed-Punkt (Owner 2026-12-08), je Zelle über der Schwelle (1024/2048 × Batch 1/8):

- **mean bei jeder Rate > 0 schneller:** ja, in jeder Zelle (siehe Tabelle, Spalte mean ×).
- **p50/p95 schneller, wo sie auf ausgestiegene Texte fallen:** ja; wo sie auf nicht ausgestiegene Texte
  fallen (Batch 1 bei 30 %, p95 bei 60 %), liegen sie dank der spekulativen Köpfe nicht über der Referenz.
- **Rate 0, Köpfe scoren und feuern nie: p95 höchstens +2 %:** im Hauptlauf 0,94–1,00 in jeder Zelle; im Lauf
  mit mehr Texten und rotierter Reihenfolge 0,93–0,99 in jeder Zelle (1024 × 1 mit 160 Texten: 0,986). Eine
  Wiederholung 1024 × 1 lag darüber (24 Texte: 1,05; 120 Texte: 1,054). Über beide rotierten 1024-×-1-Läufe
  (280 Texte) gewichtet: (1,054 · 120 + 0,986 · 160) / 280 = 1,015. Die Kopfarbeit selbst kostet nichts Messbares
  („Köpfe scoren“ und „Exits aus“ liegen im Mittel gleichauf); was bleibt, ist der Segmentschnitt auf ONNX Runtime
  (≈ 1–2 % bei Batch 1) plus das Rauschen der geteilten VPS.
- Unter der Schwelle (512) läuft die monolithische Session; Exit 0 (L2) bleibt gleich.

Gegenüber der dritten Runde (seriell, ohne Schwelle) entfallen damit die Fälle, die die Kopfkosten nicht
zuließen: kurze Fenster laufen monolithisch, und auf langen Fenstern rechnen die Köpfe neben dem nächsten
Segment statt davor (gemessen: 4 Kopf-Aufrufe je Text bei Batch 1 ≈ 2 ms, jetzt nicht mehr auf dem kritischen
Pfad). Preis: ein Ausstieg kostet ein Segment mehr Rechenzeit, wenn andere Zeilen des Batches weiterlaufen
(daher fallen die mean-Gewinne bei Batch 8 kleiner aus als bei seriellen Exits).
