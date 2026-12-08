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
  `rust/src/ml/ntdb_executor/`): `SegmentedEncoder::run(batch, l2_decided, decider)` läuft die Segmente der Reihe
  nach, reicht Hidden State und geteilte Tensoren weiter, poolt nach jedem Exit (maskiertes Mittel über die
  Token), fragt den Exit-Kopf und nimmt entschiedene Zeilen aus dem Batch (Hidden State, Token, Maske und die
  Batch-Tensoren werden kompaktiert); die Ergebnisse gehen über den Zeilenindex zurück
  (`ExitOutcome::Exited { layer }` / `Full { logits }`). Zeilen, die die L2 schon entschieden hat (`l2_decided`,
  Exit 0), betreten den Encoder nicht.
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
| Tiny-Encoder-Fixture (6 Schichten, Exits 2/4), Rust: ohne Exit, mit Kompaktierung (Rest-Zeile), L2-entschiedene Zeilen | ≤ 1e-5 |

## Geschwindigkeit

`rust/dev/l3_early_exit_benchmark.rs` (Release, VPS 5 vCPU, 4 Intra-Threads, ein globaler ORT-Threadpool ohne
Spinning wie in Ark, für alle Sessions). Erzwungene Exit-Rate r: eine Kalibrierung legt je Exit-Schicht einen
Schwellen-Override auf dem NTDB-Kopf fest, so dass an jeder der vier Exits r/4 der Texte gehen; synthetische
Token-Folgen (CLS, Pseudozufalls-IDs, SEP); die Kalibrierung scort alle Texte batchweise ohne Exit und setzt
die Schwellen danach (kein Durchlauf über alle Texte auf einmal). Zeiten je Text (Batch-Zeit / Zeilen); `mean` = Mittel,
p50/p95 über die Texte; Verhältnis segmentiert / monolithisch. Rate 0 läuft zweimal: Köpfe an (scoren, feuern nie)
und Exits aus.

Stand 2026-12-08, nach der Speicher-Korrektur (unten). Kurz: 256 Texte (2 Runden), 512: 32 Texte (Batch 32:
64), 2048: 16 Texte, je 1 Runde nach Aufwärmen. 2048 × Batch 8 ist nicht gemessen (siehe Speicher).

| Token | Batch | Einstellung | beobachtet | mean ms | p50 ms | p95 ms | mean × | p50 × | p95 × |
|---|---|---|---|---|---|---|---|---|---|
| kurz (32) | 1 | monolithisch | – | 27,2 | 26,1 | 33,7 | 1,00 | 1,00 | 1,00 |
| kurz (32) | 1 | Rate 0 %, Köpfe an | 0,0 % | 33,4 | 32,3 | 40,4 | 1,23 | 1,24 | 1,20 |
| kurz (32) | 1 | Rate 0 %, Köpfe aus | 0,0 % | 28,5 | 27,1 | 36,0 | 1,05 | 1,04 | 1,07 |
| kurz (32) | 1 | Rate 30 %, Köpfe an | 29,7 % | 27,8 | 30,8 | 40,1 | 1,02 | 1,18 | 1,19 |
| kurz (32) | 1 | Rate 60 %, Köpfe an | 60,2 % | 21,9 | 20,3 | 39,8 | 0,81 | 0,78 | 1,18 |
| kurz (32) | 1 | Rate 90 %, Köpfe an | 89,8 % | 16,2 | 15,5 | 31,3 | 0,59 | 0,59 | 0,93 |
| kurz (32) | 8 | monolithisch | – | 16,7 | 16,2 | 19,2 | 1,00 | 1,00 | 1,00 |
| kurz (32) | 8 | Rate 0 %, Köpfe an | 0,0 % | 18,0 | 17,7 | 21,4 | 1,08 | 1,10 | 1,11 |
| kurz (32) | 8 | Rate 0 %, Köpfe aus | 0,0 % | 16,3 | 16,0 | 20,2 | 0,98 | 0,99 | 1,05 |
| kurz (32) | 8 | Rate 30 %, Köpfe an | 29,7 % | 15,4 | 15,0 | 18,4 | 0,92 | 0,93 | 0,96 |
| kurz (32) | 8 | Rate 60 %, Köpfe an | 60,2 % | 12,6 | 12,5 | 15,9 | 0,76 | 0,78 | 0,83 |
| kurz (32) | 8 | Rate 90 %, Köpfe an | 89,8 % | 9,2 | 9,0 | 13,1 | 0,55 | 0,56 | 0,68 |
| kurz (32) | 32 | monolithisch | – | 15,2 | 15,5 | 16,2 | 1,00 | 1,00 | 1,00 |
| kurz (32) | 32 | Rate 0 %, Köpfe an | 0,0 % | 16,2 | 16,8 | 17,3 | 1,06 | 1,08 | 1,07 |
| kurz (32) | 32 | Rate 0 %, Köpfe aus | 0,0 % | 15,1 | 15,1 | 16,5 | 0,99 | 0,97 | 1,02 |
| kurz (32) | 32 | Rate 30 %, Köpfe an | 29,7 % | 12,8 | 12,7 | 13,9 | 0,84 | 0,82 | 0,86 |
| kurz (32) | 32 | Rate 60 %, Köpfe an | 60,2 % | 10,7 | 10,7 | 11,8 | 0,70 | 0,69 | 0,73 |
| kurz (32) | 32 | Rate 90 %, Köpfe an | 89,8 % | 8,0 | 8,2 | 9,1 | 0,53 | 0,53 | 0,56 |
| 512 | 1 | monolithisch | – | 295,3 | 295,6 | 316,8 | 1,00 | 1,00 | 1,00 |
| 512 | 1 | Rate 0 %, Köpfe an | 0,0 % | 305,3 | 308,5 | 320,3 | 1,03 | 1,04 | 1,01 |
| 512 | 1 | Rate 0 %, Köpfe aus | 0,0 % | 299,9 | 292,7 | 345,3 | 1,02 | 0,99 | 1,09 |
| 512 | 1 | Rate 30 %, Köpfe an | 31,2 % | 252,6 | 295,6 | 335,4 | 0,85 | 1,00 | 1,06 |
| 512 | 1 | Rate 60 %, Köpfe an | 59,4 % | 197,2 | 188,3 | 316,0 | 0,67 | 0,64 | 1,00 |
| 512 | 1 | Rate 90 %, Köpfe an | 90,6 % | 146,3 | 130,9 | 308,8 | 0,49 | 0,44 | 0,97 |
| 512 | 8 | monolithisch | – | 323,7 | 325,6 | 326,2 | 1,00 | 1,00 | 1,00 |
| 512 | 8 | Rate 0 %, Köpfe an | 0,0 % | 347,6 | 351,2 | 374,8 | 1,07 | 1,08 | 1,15 |
| 512 | 8 | Rate 0 %, Köpfe aus | 0,0 % | 330,3 | 333,4 | 349,1 | 1,02 | 1,02 | 1,07 |
| 512 | 8 | Rate 30 %, Köpfe an | 31,2 % | 276,2 | 270,8 | 314,1 | 0,85 | 0,83 | 0,96 |
| 512 | 8 | Rate 60 %, Köpfe an | 59,4 % | 214,5 | 232,3 | 242,6 | 0,66 | 0,71 | 0,74 |
| 512 | 8 | Rate 90 %, Köpfe an | 90,6 % | 161,8 | 173,7 | 178,2 | 0,50 | 0,53 | 0,55 |
| 512 | 32 | monolithisch | – | 327,2 | 335,2 | 335,2 | 1,00 | 1,00 | 1,00 |
| 512 | 32 | Rate 0 %, Köpfe an | 0,0 % | 344,8 | 345,4 | 345,4 | 1,05 | 1,03 | 1,03 |
| 512 | 32 | Rate 0 %, Köpfe aus | 0,0 % | 351,5 | 356,7 | 356,7 | 1,07 | 1,06 | 1,06 |
| 512 | 32 | Rate 30 %, Köpfe an | 29,7 % | 291,2 | 308,1 | 308,1 | 0,89 | 0,92 | 0,92 |
| 512 | 32 | Rate 60 %, Köpfe an | 59,4 % | 221,0 | 264,2 | 264,2 | 0,68 | 0,79 | 0,79 |
| 512 | 32 | Rate 90 %, Köpfe an | 90,6 % | 155,8 | 169,1 | 169,1 | 0,48 | 0,51 | 0,51 |
| 2048 | 1 | monolithisch | – | 2124,2 | 2131,3 | 2219,7 | 1,00 | 1,00 | 1,00 |
| 2048 | 1 | Rate 0 %, Köpfe an | 0,0 % | 2407,1 | 2414,3 | 2484,7 | 1,13 | 1,13 | 1,12 |
| 2048 | 1 | Rate 0 %, Köpfe aus | 0,0 % | 2394,8 | 2398,0 | 2472,0 | 1,13 | 1,12 | 1,11 |
| 2048 | 1 | Rate 30 %, Köpfe an | 31,2 % | 1990,9 | 2374,0 | 2499,6 | 0,94 | 1,11 | 1,13 |
| 2048 | 1 | Rate 60 %, Köpfe an | 62,5 % | 1555,8 | 1466,4 | 2482,2 | 0,73 | 0,69 | 1,12 |
| 2048 | 1 | Rate 90 %, Köpfe an | 87,5 % | 1194,7 | 1136,3 | 2351,2 | 0,56 | 0,53 | 1,06 |

Rauschen: Wiederholungen derselben Zelle schwanken um etwa ±10 % (z. B. kurz/Batch 32, Exits aus: 1,00 und 1,12).

## Speicher

Owner 2026-12-08: Die Sandbox hat 9 GB; `bench … 512 32` lief vorher auf 9,2 GB Peak-RSS (Batch 8: 3,3 GB) und
beendete jede Runde. Ursachen und Korrektur:

- Die ORT-CPU-Arena jeder Segment-Session hielt den Spitzenbedarf jeder Batchform (der Batch schrumpft nach jedem
  Exit). Die Segmente laufen jetzt mit `memory.enable_memory_arena_shrinkage = cpu:0` (Run-Option, die Arena gibt
  nach jedem Lauf frei) und ohne Memory-Pattern. Arena ganz aus kostete bei 32 × 512 das 1,4- bis 1,5-Fache und
  wurde verworfen. Die monolithische Referenz behält die ORT-Standardeinstellungen.
- Die Kalibrierung lief über alle Texte in einem Batch (64 × 512); sie läuft jetzt batchweise.

Peak-RSS (VmHWM / Wächter, Wolf small fp32 + NTDB-Paket `injection_current`, 4 Threads):

| Messung | Peak-RSS |
|---|---|
| `bench` 512 × Batch 8 (Arena aus, Zwischenstand) | 2,3 GB |
| `bench` 512 × Batch 32 (beide Systeme in einem Prozess) | 4,2 GB (vorher 9,2 GB) |
| `bench` kurz, Batch 1/8/32 | 1,4 GB |
| `bench` 512, Batch 1/8 | 1,9 GB |
| `bench` 2048, Batch 1, dann Batch 8 | Batch 8 vom Wächter bei 6,3 GB abgebrochen |
| `ram` Batch 8, monolithisch: kurz / 512 / 2048 | 0,97 / 0,97 / 3,03 GB |
| `ram` Batch 8, segmentiert (+ NTDB-Kopf): kurz / 512 / 2048 | 0,83 / 0,85 / 3,06 GB |

Jedes System allein bleibt bei 2048 × 8 bei ~3 GB; in einem Prozess halten Arena der monolithischen Session und
Spitzenbedarf der Segmente zusammen über 6 GB. Messung 2048 × 8 braucht getrennte Prozesse je System (offen).

## Bewertung gegen accept

Nicht erfüllt ist der Geschwindigkeitspunkt („jede Rate > 0 schneller, Rate 0 höchstens +5 %“), p50 und p95:

- **Batch 8 / 32, kurz und 512:** jede Rate > 0 ist schneller (p50 0,51–0,93, p95 0,51–0,96). Rate 0 mit
  scorenden Köpfen kostet +3 bis +15 % (512 × 32: +3 %; kurz × 8: +10 %; 512 × 8: p95 +15 %); mit Exits aus
  −3 bis +7 %.
- **Batch 1:** Ein Text, der nicht aussteigt, zahlt die volle Tiefe plus vier Kopf-Aufrufe; p95 bei Rate 30/60 %
  ist damit nie schneller (kurz: 1,18–1,19, 2048: 1,12–1,13). Der NTDB-Kopf (LightGBM-Köpfe + neuronaler Stack +
  Promoter) kostet je Aufruf ~1,5 ms, bei kurzen Texten (27 ms) +24 % bei Rate 0.
- **2048, Batch 1:** +12 % auch mit Exits aus — vermutlich das Kopieren der beiden Float-Attention-Masken
  (2048 × 2048 je Zeile), die Segment 0 an die späteren Segmente reicht (`to_vec` und neue Tensoren je Segment).
  Folgearbeit: die Masken als ORT-Werte ohne Kopie weiterreichen und nur beim Kompaktieren neu bauen.
- 2048 × Batch 8 ungemessen (Speicher, oben).

Erfüllt: Segmentierung aus dem Manifest, Wrapper hinter Feature, Kompaktierung mit Rückstreuung, Exit-Kopf =
NTDB-L2-Kopf, Parität ≤ 1e-5, RAM berichtet, `ark-early-exit` und `scripts/early_exit` entfernt, Tests.
