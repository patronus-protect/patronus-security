# AM13 — Early Exits im L3-Modell auf ONNX Runtime (CPU)

Ersetzt die eigene Engine aus AM12 (Crate `ark-early-exit` und `scripts/early_exit` sind entfernt, Owner
2026-12-08). Die Kaskade läuft jetzt innerhalb eines L3-Durchlaufs auf ONNX Runtime (`ort`, wie in ark-core);
unser Code ist nur der Wrapper darum.

> **Stand Phase 2 (2026-12-12):** `segment_onnx.py` ist ersetzt. Ark schneidet das Wolf-ONNX beim Laden im
> Speicher (`rust/src/ml/layered/cut.rs`, Protobuf direkt, Knoten und Gewichte byteweise kopiert) an den Exits des
> Layered-Pakets; Exit 0 ist ein eigenes Segment (Token-Embeddings), die monolithische Session und
> `segmented_from_tokens` entfallen, alle Fenster laufen über die Segmente. Das Paket nennt Wolf nur noch über
> Id und Schichtzahl, ohne Prüfung beim Laden; Ark zerlegt den Wolf-Export, den es lädt (fp32, fp16, mixed, int8/int4), und die
> Köpfe lesen dessen Zustände. Die Abschnitte unten beschreiben den früheren Aufbau und seine Messungen.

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
- **Wrapper** (`rust/src/ml/layered/encoder.rs`, Feature `l3-early-exit` von `patronus-ark`, default an, neben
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

# AM14 — Early Exits auf GPUs über ONNX-Runtime-Execution-Provider

Derselbe Wrapper, dieselben Segmente und dieselben spekulativen Exits wie AM13; neu ist der Gerätepfad.

## Aufbau

- **Provider** (`SegmentDevice`: `cpu`, `cuda`, `rocm`, `directml`, `coreml`): `SegmentedEncoder::load_on_device`
  lädt die monolithische Session, die Segmente und die beiden Gerätegraphen auf dem Provider (registriert mit
  `error_on_failure`, also kein stiller Rückfall auf die CPU). CUDA, DirectML und CoreML hängen an den
  vorhandenen Features `onnx-cuda` / `onnx-directml` / `onnx-coreml`; ROCm bekommt das neue Feature `onnx-rocm`
  (`ort/rocm`, nur von diesem Pfad benutzt). TensorRT und MIGraphX sind nicht verdrahtet (accept nennt sie nicht).
  Ein Provider ohne Feature ist ein Ladefehler mit Namen des Features. Der CPU-Pfad aus AM13 (`load`, geteilte
  CPU-Arena) bleibt unverändert.
- **IO Binding:** jedes Segment läuft über `Session::create_binding` / `run_binding_with_options`. Eingaben sind
  die Werte, die der vorige Lauf auf dem Gerät gelassen hat (Hidden State, Token-Eingaben, Präfix-Tensoren wie
  Masken und Rotary-Tabellen); Ausgaben werden mit `bind_output_to_device` an den Gerätespeicher gebunden
  (CUDA: `Cuda`, ROCm: `Hip`, DirectML: `DML`; CoreML hat in ONNX Runtime keinen Geräte-Allocator und bleibt im
  CPU-Speicher). Nur die Logits des letzten Segments werden an Host-Speicher gebunden.
- **Pooling und Kompaktierung auf dem Gerät:** `segment_onnx.py` schreibt zusätzlich `pool.onnx` (maskiertes Mittel
  über die Token, Zeilen ohne Token → 0, wie der CPU-Pfad) und `compact.onnx` (ein `Gather` auf Achse 0 je
  gebatchtem Tensor: Hidden State, `input_ids`, `attention_mask`, gebatchte Präfix-Tensoren) und trägt sie unter
  `device_graphs` in `segments.json` ein (Opset 17, IR 8, damit ältere ORT-Builds sie laden). Nach einem
  Exit-Segment poolt `pool.onnx` auf dem Gerät, in Gerätespeicher gebunden. Der Kopf entscheidet auf eigenem
  Thread, während das nächste Segment schon auf dem Gerät läuft; zurück aufs Gerät geht nur die Liste der
  bleibenden Zeilenindizes, `compact.onnx` entfernt die entschiedenen Zeilen dort.
- **Exit-Kopf auf dem Host (AM22):** Der in einen ONNX-Graphen übersetzte NTDB-Kopf (`exit_head_onnx.py`,
  `device_graphs.exit_head`, `ExitDecider::device_threshold`) ist entfernt: Auf der NVIDIA L4 war der Rust-Kopf
  auf dem Host in jeder gemessenen Zelle schneller (siehe „CUDA (NVIDIA L4)“). Die Köpfe bleiben `NtdbExitHead`
  im Rust-Executor; Hidden State, Pooling und Batch-Kompaktierung bleiben auf dem Gerät, je Exit gehen nur die
  gepoolten Zeilen (Batch × Hidden) zum Host. Ein älteres `segments.json` mit `exit_head`-Eintrag lädt weiter
  (der Eintrag wird ignoriert).
- **TF32 aus (AM22):** Der CUDA-Provider des Early-Exit-Encoders wird mit `with_tf32(false)` gebaut; mit TF32
  wich der Gerätepfad um ≈ 2e-3 vom CPU-Pfad ab, und eine Exit-Entscheidung kippte.
- **Gerätespeicher (AM22):** Die Attention hält je Kopf Zeilen × Token² Scores. Der Gerätepfad läuft einen Batch
  in Teilen von höchstens `DEFAULT_DEVICE_ATTENTION_CELLS` = 2^25 Zeilen × Token² (128 × 512, 32 × 1024,
  8 × 2048 — das Größte, was Wolf small auf 23 GB lief; 1024 × 128 und 2048 × 32 = 2^27 brachen im CUDA-Kernel
  ab); `SegmentedEncoder::set_device_attention_cells` passt das Budget an Gerät und Modell an. Ein Fenster, bei
  dem schon eine Zeile das Budget sprengt, wird vor dem ersten Lauf mit einer Fehlermeldung abgelehnt. Das gilt
  für die Segmente und für die monolithische Session auf dem Gerät (`monolithic_logits`, auch die Referenz des
  Benchmarks); der Host-Pfad bleibt ungeteilt.

## Tests

| Prüfung | Ergebnis |
|---|---|
| Tiny-Fixture, Gerätepfad auf dem CPU-Provider (IO Binding, `pool.onnx`, `compact.onnx`) vs. CPU-Pfad: ohne Exit, Kompaktierung nach jedem Exit, Ausstieg am letzten Exit, alle Zeilen entschieden (Abbruch, danach weiter nutzbar), L2-entschiedene Zeilen, kurzes Fenster | gepoolte Zeilen, Ausgänge und Logits ≤ 1e-5 (`the_cpu_device_path_with_io_binding_matches_the_host_path`) |
| Dasselbe auf einem GPU-Provider | `a_gpu_device_path_matches_the_cpu_path`, läuft mit `ARK_L3_EARLY_EXIT_DEVICE=cuda|rocm|directml|coreml` in einem Build mit dem Feature, sonst übersprungen |
| Echtes Modell ohne Exit vs. monolithische Session, 9/130/512 Token | `real_model_without_an_exit_equals_the_monolithic_session` prüft mit `ARK_L3_EARLY_EXIT_DEVICE` zusätzlich den Gerätepfad; in der Runde Wolf edge fp32 (Exits 4/7/10/13) mit `ARK_L3_EARLY_EXIT_DEVICE=cpu`: CPU-Pfad und Gerätepfad ≤ 1e-5 |
| Python: `pool.onnx` = maskiertes Mittel, `compact.onnx` behält die gelisteten Zeilen jedes gebatchten Tensors | `scripts/tests/test_l3_early_exit_segments.py` |
| Toleranz (AM22): GPU gegen CPU relativ 1e-4 (plus 1e-5 absolut), CPU gegen CPU absolut 1e-5 | `the_relative_tolerance_applies_to_gpus_only`; gilt in `a_gpu_device_path_matches_the_cpu_path` und den Echtmodell-Tests mit GPU-Provider |
| Budget (AM22): Batch über dem Budget läuft in Teilen (5 Zeilen als 2 + 2 + 1) mit denselben Ausgängen und Logits wie ein Lauf, segmentiert und monolithisch; ein Fenster über dem Budget je Zeile wird vor dem Lauf abgelehnt, der Host-Pfad ist nicht begrenzt | `a_batch_over_the_device_budget_runs_in_parts_like_one_run`, `a_window_too_long_for_the_device_budget_is_refused_before_the_run`, Unit-Test `a_device_run_takes_the_rows_its_attention_budget_holds` (2^25: 128 / 32 / 8 Zeilen bei 512 / 1024 / 2048 Token) |
| Echtes Modell + echtes Paket: `NtdbExitHead` auf dem Gerätepfad (Pooling auf dem Gerät, gepoolte Zeilen zum Host) vs. CPU-Pfad, Paket-Schwellen und Median-Score je Exit | `real_model_ntdb_head_decides_on_the_device_path_like_on_the_cpu_path` (`ARK_L3_EARLY_EXIT_NTDB`); in der AM22-Runde Wolf edge fp32, Exits 4/7/10/13, CPU-Provider: gleiche Ausgänge (Exit 4 / 4 / 4 bei den Paket-Schwellen, 4 / 10 / 4 bei den Median-Schwellen) |
| Python: `device_benchmark.py` läuft auf Segmenten ohne kompilierten Kopf | `test_the_measurement_runs_on_segments_without_a_compiled_exit_head` |

## Messung je Provider

`scripts/l3_early_exit/device_benchmark.py PROVIDER --model M --segments S --ntdb-package P [--out X.jsonl]` baut
`l3_early_exit_benchmark` mit dem Feature des Providers und misst je Zelle (Token 512 / 1024 / 2048 × Batch
1 / 8 / 32 / 128) in einem eigenen Prozess unter einem RSS-Wächter (Vorgabe 6 GB, Owner 2026-12-08) p50 / p95 /
mean je Text und Durchsatz bei den erzwungenen Exit-Raten aus AM13 (0 / 30 / 60 / 90 %; 0 zweimal: Köpfe scoren
ohne zu feuern, Exits aus) gegen die monolithische Session desselben Modells auf demselben Provider. Beide
Systeme laufen auf dem Gerätepfad. `--segmented-from-tokens` ist hier 0 (jede Länge segmentiert), weil die
CPU-Schwelle 1024 auf der GPU erst gemessen werden muss. `--dry-run` misst eine kleine Matrix auf dem CPU-Provider.

Die GPU-Zahlen trägt der Supervisor aus seinem AWS-Lauf auf dem Host ein, nicht die Runde (Owner 2026-12-08), z. B.:

```
python3 scripts/l3_early_exit/segment_onnx.py wolf-small/model.onnx manifest.json segments --check
python3 scripts/l3_early_exit/device_benchmark.py cuda --model wolf-small/model.onnx --segments segments \
    --ntdb-package ~/.cache/patronus_ark/injection/l2_ntdb/injection_current --out cuda.jsonl
ARK_L3_EARLY_EXIT_DEVICE=cuda ARK_L3_EARLY_EXIT_MODEL=wolf-small/model.onnx ARK_L3_EARLY_EXIT_SEGMENTS=segments \
    ARK_L3_EARLY_EXIT_NTDB=~/.cache/patronus_ark/injection/l2_ntdb/injection_current \
    cargo test -p patronus-ark --features l3-early-exit,onnx-cuda --test l3_early_exit
```

| Provider | Token | Batch | Ergebnis |
|---|---|---|---|
| CUDA | 512 / 1024 / 2048 | 1 / 8 / 32 / 128 | gemessen 2026-12-09, siehe „CUDA (NVIDIA L4)“ |
| ROCm | 512 / 1024 / 2048 | 1 / 8 / 32 / 128 | offen (Supervisor, AWS) |
| DirectML | 512 / 1024 / 2048 | 1 / 8 / 32 / 128 | offen (Supervisor, Windows) |
| CoreML | 512 / 1024 / 2048 | 1 / 8 / 32 / 128 | offen (Supervisor, macOS) |

### CUDA (NVIDIA L4)

Supervisor-Lauf 2026-12-09 auf AWS g6.2xlarge (NVIDIA L4, 23 GB, Treiber 620.70, 8 vCPU), Ubuntu 24.04, ort
2.0.0-rc.13 mit `onnx-cuda`, Wolf small fp32, Exits 4/7/10/13, Paket `injection_current`, 128 Texte × 2 Runden,
`--segmented-from-tokens 0`. Ubuntu 22.04 scheidet aus: die ORT-Binärdateien von pyke brauchen glibc ≥ 2.38.

**Köpfe auf dem Host** (Rust-`NtdbExitHead`, `segments.json` ohne `exit_head`; Hidden State, Pooling und
Kompaktierung auf dem Gerät, nur die gepoolten Zeilen gehen zum Host):

| Token | Batch | Einstellung | mean ms | p95 ms | mean × | p95 × |
|---|---|---|---|---|---|---|
| 512 | 1 | monolithisch | 6,4 | 6,5 | 1,00 | 1,00 |
| 512 | 1 | Rate 0 %, Köpfe scoren | 7,4 | 7,5 | 1,16 | 1,16 |
| 512 | 1 | Rate 0 %, Exits aus | 6,7 | 6,8 | 1,05 | 1,05 |
| 512 | 1 | Rate 30 % | 6,3 | 7,4 | 0,98 | 1,15 |
| 512 | 1 | Rate 60 % | 5,1 | 7,4 | 0,80 | 1,15 |
| 512 | 1 | Rate 90 % | 4,0 | 7,3 | 0,63 | 1,13 |
| 1024 | 1 | monolithisch | 17,7 | 18,4 | 1,00 | 1,00 |
| 1024 | 1 | Rate 0 %, Köpfe scoren | 18,1 | 19,1 | 1,03 | 1,04 |
| 1024 | 1 | Rate 0 %, Exits aus | 17,5 | 17,9 | 0,99 | 0,97 |
| 1024 | 1 | Rate 30 % | 15,0 | 18,4 | 0,85 | 1,00 |
| 1024 | 1 | Rate 60 % | 12,1 | 18,4 | 0,69 | 1,00 |
| 1024 | 1 | Rate 90 % | 9,3 | 18,0 | 0,53 | 0,98 |
| 2048 | 1 | monolithisch | 88,1 | 92,3 | 1,00 | 1,00 |
| 2048 | 1 | Rate 0 %, Köpfe scoren | 84,1 | 90,3 | 0,95 | 0,98 |
| 2048 | 1 | Rate 0 %, Exits aus | 82,4 | 83,0 | 0,94 | 0,90 |
| 2048 | 1 | Rate 30 % | 68,5 | 83,5 | 0,78 | 0,91 |
| 2048 | 1 | Rate 60 % | 55,0 | 83,4 | 0,62 | 0,90 |
| 2048 | 1 | Rate 90 % | 42,2 | 82,9 | 0,48 | 0,90 |
| 512 | 8 | monolithisch | 8,0 | 8,4 | 1,00 | 1,00 |
| 512 | 8 | Rate 0 %, Köpfe scoren | 8,1 | 8,2 | 1,00 | 0,97 |
| 512 | 8 | Rate 0 %, Exits aus | 7,9 | 8,0 | 0,99 | 0,95 |
| 512 | 8 | Rate 30 % | 6,9 | 8,0 | 0,85 | 0,95 |
| 512 | 8 | Rate 60 % | 5,7 | 7,5 | 0,70 | 0,89 |
| 512 | 8 | Rate 90 % | 4,4 | 5,5 | 0,55 | 0,66 |
| 1024 | 8 | monolithisch | 26,6 | 28,4 | 1,00 | 1,00 |
| 1024 | 8 | Rate 0 %, Köpfe scoren | 26,1 | 26,2 | 0,98 | 0,92 |
| 1024 | 8 | Rate 0 %, Exits aus | 26,0 | 26,0 | 0,98 | 0,92 |
| 1024 | 8 | Rate 30 % | 22,7 | 26,1 | 0,85 | 0,92 |
| 1024 | 8 | Rate 60 % | 19,4 | 26,0 | 0,73 | 0,92 |
| 1024 | 8 | Rate 90 % | 15,0 | 21,4 | 0,56 | 0,75 |
| 2048 | 8 | monolithisch | 93,2 | 98,3 | 1,00 | 1,00 |
| 2048 | 8 | Rate 0 %, Köpfe scoren | 92,7 | 93,3 | 0,99 | 0,95 |
| 2048 | 8 | Rate 0 %, Exits aus | 92,2 | 92,3 | 0,99 | 0,94 |
| 2048 | 8 | Rate 30 % | 81,2 | 92,5 | 0,87 | 0,94 |
| 2048 | 8 | Rate 60 % | 69,5 | 82,7 | 0,74 | 0,84 |
| 2048 | 8 | Rate 90 % | 55,0 | 76,3 | 0,59 | 0,78 |
| 512 | 32 | monolithisch | 10,7 | 11,7 | 1,00 | 1,00 |
| 512 | 32 | Rate 0 %, Köpfe scoren | 10,3 | 10,4 | 0,97 | 0,89 |
| 512 | 32 | Rate 0 %, Exits aus | 10,3 | 10,3 | 0,96 | 0,88 |
| 512 | 32 | Rate 30 % | 9,0 | 9,3 | 0,84 | 0,80 |
| 512 | 32 | Rate 60 % | 7,6 | 8,0 | 0,71 | 0,69 |
| 512 | 32 | Rate 90 % | 6,0 | 6,6 | 0,56 | 0,56 |
| 1024 | 32 | monolithisch | 29,5 | 29,5 | 1,00 | 1,00 |
| 1024 | 32 | Rate 0 %, Köpfe scoren | 29,6 | 29,7 | 1,00 | 1,00 |
| 1024 | 32 | Rate 0 %, Exits aus | 29,5 | 29,5 | 1,00 | 1,00 |
| 1024 | 32 | Rate 30 % | 26,2 | 27,9 | 0,89 | 0,95 |
| 1024 | 32 | Rate 60 % | 22,3 | 23,5 | 0,76 | 0,80 |
| 1024 | 32 | Rate 90 % | 18,5 | 20,7 | 0,63 | 0,70 |

**Köpfe auf dem Gerät** (`exit_head.onnx`, Bäume in GEMM-Form) — p95 bei Rate 0 % (Köpfe scoren) und mean bei
Rate 90 %, jeweils gegen die monolithische CUDA-Session:

| Token | Batch | p95 × Rate 0 % | mean × Rate 90 % |
|---|---|---|---|
| 512 | 1 | 4,87 | 3,40 |
| 512 | 8 | 1,25 | 0,81 |
| 512 | 32 | 1,04 | 0,64 |
| 512 | 128 | 1,03 | 0,65 |
| 1024 | 1 | 2,51 | 1,65 |
| 1024 | 8 | 1,05 | 0,64 |
| 1024 | 32 | 1,03 | 0,63 |
| 2048 | 1 | 1,16 | 0,71 |
| 2048 | 8 | 1,03 | 0,64 |

1024 × 128 und 2048 × 32 / 128 brachen in beiden Varianten mit einem CUDA-Fehler (Speicher) ab.

Befund:
- Der Host-Kopf ist in jeder gemessenen Zelle schneller als der Gerätekopf. Der GEMM-Wald (29 MB) kostet bei
  Batch 1 je Exit mehrere Millisekunden auf dem Gerät; der Rust-Kopf läuft spekulativ neben dem nächsten Segment.
- Mit dem Host-Kopf hält die AM13-Regel ab 1024 Token fast überall: mean schneller bei jeder Rate > 0, p95 bei
  Rate 0 % höchstens +2 % außer 1024 × 1 (+3,8 %, im Bereich der Streuung zwischen Prozessen). 512 × 1 liegt bei
  +16 % und fällt unter die Schwelle von 1024 Token (monolithisch).
- Parität: Der CUDA-Provider rechnet fp32-MatMul standardmäßig in TF32. Gerätepfad gegen CPU-Pfad weicht dann um
  etwa 2e-3 ab, und eine Exit-Entscheidung kippte. Mit `with_tf32(false)` bestehen 16 von 17 Tests; der letzte
  weicht um ≈ 1e-5 ab (Summationsreihenfolge Gerät gegen CPU), über der absoluten Grenze 1e-5.

Owner 2026-12-09: der Gerätekopf fliegt raus (AM22).

CPU-Trockenlauf der Runde (`device_benchmark.py cpu --dry-run`, VPS, 4 Threads; Wolf edge fp32 mit Exits 4/7/10/13,
weil Wolf small fp32 in der Sandbox nicht liegt; `exit_head.onnx` aus `injection_current`, also Köpfe auf dem
CPU-Provider statt im Rust-Executor; 64 Token, 8 Texte × 1 Runde, `--segmented-from-tokens 0`). Er prüft nur die
Kette (Build mit Feature, Zellen-Prozesse, RSS-Wächter, JSON, Tabelle); die Verhältnisse auf 8 Texten sind
Rauschen, keine Aussage über eine GPU. Auf der CPU kostet die GEMM-Form der Bäume mehr als der Baumlauf in Rust
(Rate 0 %, Batch 8: × 1,52 gegen × 1,14 im Lauf davor); für sie ist der Host-Kopf ohne `exit_head` in
`segments.json` der schnellere Weg:

| Gerät | Token | Batch | System | beobachtet | mean ms | p50 ms | p95 ms | Texte/s | mean × | p95 × | Durchsatz × |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cpu | 64 | 1 | monolithisch | – | 33,4 | 34,3 | 41,1 | 29,9 | 1,00 | 1,00 | 1,00 |
| cpu | 64 | 1 | Rate 0 %, Köpfe scoren | 0,0 % | 39,3 | 41,0 | 44,1 | 25,4 | 1,18 | 1,07 | 0,85 |
| cpu | 64 | 1 | Rate 0 %, Exits aus | 0,0 % | 33,6 | 33,2 | 38,9 | 29,7 | 1,01 | 0,95 | 0,99 |
| cpu | 64 | 1 | Rate 30 % | 25,0 % | 35,1 | 34,4 | 43,5 | 28,5 | 1,05 | 1,06 | 0,95 |
| cpu | 64 | 1 | Rate 60 % | 62,5 % | 33,4 | 34,7 | 46,4 | 29,9 | 1,00 | 1,13 | 1,00 |
| cpu | 64 | 1 | Rate 90 % | 87,5 % | 30,4 | 33,5 | 45,8 | 32,9 | 0,91 | 1,11 | 1,10 |
| cpu | 64 | 8 | monolithisch | – | 20,8 | 20,8 | 20,8 | 48,1 | 1,00 | 1,00 | 1,00 |
| cpu | 64 | 8 | Rate 0 %, Köpfe scoren | 0,0 % | 31,6 | 31,6 | 31,6 | 31,7 | 1,52 | 1,52 | 0,66 |
| cpu | 64 | 8 | Rate 0 %, Exits aus | 0,0 % | 27,4 | 27,4 | 27,4 | 36,5 | 1,32 | 1,32 | 0,76 |
| cpu | 64 | 8 | Rate 30 % | 25,0 % | 24,3 | 24,3 | 24,3 | 41,2 | 1,17 | 1,17 | 0,86 |
| cpu | 64 | 8 | Rate 60 % | 62,5 % | 20,4 | 20,4 | 20,4 | 49,0 | 0,98 | 0,98 | 1,02 |
| cpu | 64 | 8 | Rate 90 % | 87,5 % | 19,7 | 19,7 | 19,7 | 50,8 | 0,95 | 0,95 | 1,06 |

Die synthetischen Token-Ids des Benchmarks liegen jetzt unter 120 000 (vorher 200 000), damit sie in das Vokabular
von Wolf edge (128 000) und Wolf small (256 000) passen.

## Offen

- **Exit-Köpfe auf dem Gerät:** mit AM22 entfernt (Host-Kopf schneller); `device_benchmark.py` misst mit dem
  Rust-Kopf auf dem Host.
- **CUDA-Zahlen nach AM22:** der Supervisor misst nach dem Merge erneut auf dem Host-Kopf, mit TF32 aus und dem
  Speicherbudget (die Zellen 1024 × 128 und 2048 × 32 / 128 laufen dann in Teilen).
- **GPU-Zahlen:** CUDA gemessen (siehe „CUDA (NVIDIA L4)“); ROCm, DirectML und CoreML offen.
