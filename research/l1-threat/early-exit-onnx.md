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

`rust/dev/l3_early_exit_benchmark.rs` (Release, VPS 5 vCPU, 4 Intra-Threads, ein globaler ORT-Threadpool ohne
Spinning wie in Ark, für alle Sessions). Erzwungene Exit-Rate r: eine Kalibrierung legt je Exit-Schicht einen
Schwellen-Override auf dem NTDB-Kopf fest, so dass an jeder der vier Exits r/4 der Texte gehen; synthetische
Token-Folgen (CLS, Pseudozufalls-IDs, SEP); die Kalibrierung scort alle Texte batchweise ohne Exit und setzt
die Schwellen danach. Zeiten je Text (Batch-Zeit / Zeilen); `mean` = Mittel = Laufzeit des ganzen Laufs je Text,
p50/p95 über die Texte; Verhältnis segmentiert / monolithisch. Rate 0 läuft zweimal: wie kalibriert (bei r = 0
setzt die Kalibrierung jeden Override auf −∞, die Exits sind aus) und mit Köpfen, die scoren und nie feuern
(schlechtester Fall). `bench` misst beide Systeme im selben Prozess abwechselnd je Batch; 2048 × Batch 8 läuft
mit `bench-apart` (erst die monolithische Session allein, dann freigeben, dann die Segmente), weil beide
zusammen über 6 GB RSS kämen.

Stand 2026-12-08 (zweite Runde), nach zwei Korrekturen am Wrapper:

- **Eine geteilte CPU-Arena für alle Segment-Sessions** (`CreateAndRegisterAllocator` auf der ORT-Umgebung,
  Sessions mit `session.use_env_allocators`) statt Arena-Shrinkage nach jedem Lauf. Die Shrinkage gab die
  Aktivierungspuffer nach jedem Segment frei und ließ sie beim nächsten Lauf neu einlagern: 2048 × Batch 1 mit
  Exits aus kostete damit +15 %, ohne sie −2 %. Ohne Shrinkage, aber mit einer Arena je Segment, lief
  `bench 512 32` über 6 GB (Wächter); mit der geteilten Arena hält sie den Spitzenbedarf eines Segments statt
  fünf (3,6 GB, unten).
- **Hidden State und geteilte Tensoren bleiben ORT-Werte**: die Ausgabe eines Segments geht unkopiert als
  Eingabe ins nächste; kopiert (kompaktiert) wird nur, wenn Zeilen den Batch verlassen.

Kurz: 128 Texte × 3 Runden; 512: 32 Texte (Batch 32: 64) × 1 Runde; 2048: 8 (Batch 8: 16) Texte × 1 Runde, je
nach einer Aufwärmrunde. 2048 × Batch 32 ist nach Owner-Vorgabe nicht gemessen (Speicher der globalen
Attention). Bei 8 Texten (2048 × 1) ist 30 % nur als 25 % (2 von 8) erreichbar.

| Token | Batch | Einstellung | beobachtet | mean ms | p50 ms | p95 ms | mean × | p50 × | p95 × |
|---|---|---|---|---|---|---|---|---|---|
| kurz (32) | 1 | monolithisch | – | 35,9 | 35,4 | 39,4 | 1,00 | 1,00 | 1,00 |
| kurz (32) | 1 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 42,7 | 42,0 | 48,9 | 1,19 | 1,19 | 1,24 |
| kurz (32) | 1 | Rate 0 %, Exits aus | 0,0 % | 37,4 | 36,8 | 41,7 | 1,04 | 1,04 | 1,06 |
| kurz (32) | 1 | Rate 30 % | 29,7 % | 35,3 | 41,0 | 47,4 | 0,98 | 1,16 | 1,20 |
| kurz (32) | 1 | Rate 60 % | 60,2 % | 27,7 | 26,5 | 45,2 | 0,77 | 0,75 | 1,15 |
| kurz (32) | 1 | Rate 90 % | 89,8 % | 20,2 | 19,9 | 41,7 | 0,56 | 0,56 | 1,06 |
| kurz (32) | 8 | monolithisch | – | 18,0 | 17,0 | 23,0 | 1,00 | 1,00 | 1,00 |
| kurz (32) | 8 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 18,6 | 17,7 | 24,8 | 1,03 | 1,04 | 1,08 |
| kurz (32) | 8 | Rate 0 %, Exits aus | 0,0 % | 17,5 | 17,0 | 22,1 | 0,97 | 1,00 | 0,96 |
| kurz (32) | 8 | Rate 30 % | 29,7 % | 16,6 | 16,3 | 21,6 | 0,92 | 0,96 | 0,94 |
| kurz (32) | 8 | Rate 60 % | 60,2 % | 13,2 | 13,2 | 17,4 | 0,73 | 0,78 | 0,75 |
| kurz (32) | 8 | Rate 90 % | 89,8 % | 9,8 | 9,8 | 13,6 | 0,54 | 0,57 | 0,59 |
| kurz (32) | 32 | monolithisch | – | 15,5 | 15,2 | 22,0 | 1,00 | 1,00 | 1,00 |
| kurz (32) | 32 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 16,5 | 16,4 | 19,0 | 1,06 | 1,08 | 0,86 |
| kurz (32) | 32 | Rate 0 %, Exits aus | 0,0 % | 15,7 | 15,2 | 20,5 | 1,01 | 1,00 | 0,93 |
| kurz (32) | 32 | Rate 30 % | 29,7 % | 14,1 | 14,4 | 16,1 | 0,91 | 0,95 | 0,73 |
| kurz (32) | 32 | Rate 60 % | 60,2 % | 11,3 | 11,7 | 14,3 | 0,73 | 0,77 | 0,65 |
| kurz (32) | 32 | Rate 90 % | 89,8 % | 8,1 | 7,9 | 11,8 | 0,53 | 0,52 | 0,54 |
| 512 | 1 | monolithisch | – | 312,1 | 311,1 | 356,2 | 1,00 | 1,00 | 1,00 |
| 512 | 1 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 321,9 | 308,7 | 378,0 | 1,03 | 0,99 | 1,06 |
| 512 | 1 | Rate 0 %, Exits aus | 0,0 % | 313,1 | 305,7 | 354,7 | 1,00 | 0,98 | 1,00 |
| 512 | 1 | Rate 30 % | 31,2 % | 261,4 | 304,5 | 373,8 | 0,84 | 0,98 | 1,05 |
| 512 | 1 | Rate 60 % | 59,4 % | 208,3 | 178,4 | 346,9 | 0,67 | 0,57 | 0,97 |
| 512 | 1 | Rate 90 % | 90,6 % | 144,8 | 137,8 | 303,7 | 0,46 | 0,44 | 0,85 |
| 512 | 8 | monolithisch | – | 301,4 | 304,8 | 304,9 | 1,00 | 1,00 | 1,00 |
| 512 | 8 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 311,1 | 313,9 | 316,6 | 1,03 | 1,03 | 1,04 |
| 512 | 8 | Rate 0 %, Exits aus | 0,0 % | 299,5 | 302,5 | 312,3 | 0,99 | 0,99 | 1,02 |
| 512 | 8 | Rate 30 % | 31,2 % | 249,2 | 256,1 | 264,1 | 0,83 | 0,84 | 0,87 |
| 512 | 8 | Rate 60 % | 59,4 % | 201,5 | 204,1 | 255,1 | 0,67 | 0,67 | 0,84 |
| 512 | 8 | Rate 90 % | 90,6 % | 147,5 | 149,8 | 183,8 | 0,49 | 0,49 | 0,60 |
| 512 | 32 | monolithisch | – | 330,9 | 332,9 | 332,9 | 1,00 | 1,00 | 1,00 |
| 512 | 32 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 331,9 | 337,3 | 337,3 | 1,00 | 1,01 | 1,01 |
| 512 | 32 | Rate 0 %, Exits aus | 0,0 % | 326,4 | 329,4 | 329,4 | 0,99 | 0,99 | 0,99 |
| 512 | 32 | Rate 30 % | 29,7 % | 284,4 | 299,3 | 299,3 | 0,86 | 0,90 | 0,90 |
| 512 | 32 | Rate 60 % | 59,4 % | 211,8 | 255,5 | 255,5 | 0,64 | 0,77 | 0,77 |
| 512 | 32 | Rate 90 % | 90,6 % | 148,8 | 161,6 | 161,6 | 0,45 | 0,48 | 0,48 |
| 2048 | 1 | monolithisch | – | 2166,6 | 2165,0 | 2239,7 | 1,00 | 1,00 | 1,00 |
| 2048 | 1 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 2212,5 | 2208,4 | 2565,3 | 1,02 | 1,02 | 1,15 |
| 2048 | 1 | Rate 0 %, Exits aus | 0,0 % | 2151,6 | 2168,0 | 2243,3 | 0,99 | 1,00 | 1,00 |
| 2048 | 1 | Rate 30 % | 25,0 % | 1865,1 | 2154,2 | 2241,5 | 0,86 | 0,99 | 1,00 |
| 2048 | 1 | Rate 60 % | 62,5 % | 1394,9 | 1292,4 | 2232,8 | 0,64 | 0,60 | 1,00 |
| 2048 | 1 | Rate 90 % | 87,5 % | 1068,3 | 1068,8 | 2177,3 | 0,49 | 0,49 | 0,97 |
| 2048 | 8 | monolithisch | – | 2093,1 | 2122,1 | 2122,1 | 1,00 | 1,00 | 1,00 |
| 2048 | 8 | Rate 0 %, Köpfe scoren (feuern nie) | 0,0 % | 2047,4 | 2049,9 | 2049,9 | 0,98 | 0,97 | 0,97 |
| 2048 | 8 | Rate 0 %, Exits aus | 0,0 % | 2043,9 | 2045,4 | 2045,4 | 0,98 | 0,96 | 0,96 |
| 2048 | 8 | Rate 30 % | 31,2 % | 1815,0 | 1872,6 | 1872,6 | 0,87 | 0,88 | 0,88 |
| 2048 | 8 | Rate 60 % | 62,5 % | 1357,0 | 1718,6 | 1718,6 | 0,65 | 0,81 | 0,81 |
| 2048 | 8 | Rate 90 % | 87,5 % | 1026,6 | 1064,7 | 1064,7 | 0,49 | 0,50 | 0,50 |

Rauschen: Wiederholungen derselben Zelle schwanken um einige Prozent (Last anderer Sandboxen auf der VPS,
Load ~2,7); z. B. kurz × 32, Exits aus: 1,09 und 1,01 in zwei Läufen derselben Fassung.

## Speicher

Owner 2026-12-08: Die Sandbox hat 9 GB; `bench … 512 32` lief ursprünglich auf 9,2 GB Peak-RSS und beendete jede
Runde. Ursache war eine ORT-CPU-Arena je Segment-Session, die den Spitzenbedarf jeder Batchform hielt (der Batch
schrumpft nach jedem Exit), plus das Memory-Pattern je Form. Jetzt: kein Memory-Pattern auf den Segmenten und
eine Arena, die alle Segmente teilen (sie laufen nacheinander); die monolithische Referenz behält die
ORT-Standardeinstellungen. Die Kalibrierung läuft batchweise.

Peak-RSS (Wächter bzw. VmHWM, Wolf small fp32 + NTDB-Paket `injection_current`, 4 Threads):

| Messung | Peak-RSS |
|---|---|
| `bench` kurz, Batch 1/8/32 (beide Systeme) | 1,4 GB |
| `bench` 512, Batch 1/8 (beide Systeme) | 1,7 GB |
| `bench` 512 × Batch 32 (beide Systeme) | 3,6 GB (Arena je Segment mit Shrinkage: 4,2 GB; ursprünglich 9,2 GB) |
| `bench` 2048 × Batch 1 (beide Systeme) | 2,3 GB |
| `bench-apart` 2048 × Batch 8 | 5,9 GB (die freigegebene monolithische Session gibt ihren Speicher nicht ganz ans System zurück) |
| `ram` Batch 8, monolithisch: kurz / 512 / 2048 | 0,97 / 0,97 / 3,03 GB |
| `ram` Batch 8, segmentiert (+ NTDB-Kopf): kurz / 512 / 2048 | 0,83 / 0,87 / 3,06 GB |

## Bewertung gegen accept

Gemessen ist jede Zelle (Rate 0/30/60/90, Batch 1/8/32, kurz/512/2048; 2048 × 32 nach Owner-Vorgabe nicht).

- **Laufzeit (mean je Text):** jede Rate > 0 ist in jeder Zelle schneller (0,45–0,98; knappste Zelle kurz × 1 bei
  30 %: 0,98). Rate 0 wie kalibriert (Exits aus) kostet höchstens +4 % (kurz × 1: 1,04; sonst 0,98–1,01).
- **Nicht erfüllt in der p50/p95-Lesart:**
  - Batch 1, p95 bei Rate > 0: kurz 1,06–1,20, 512 bei 30 % 1,05, 2048 bei 30 % 1,00; p50 kurz × 1 bei 30 %:
    1,16. Bei Batch 1 ist ein Text, der nicht aussteigt, nie schneller als monolithisch: er rechnet die volle
    Tiefe und dazu bis zu vier Kopf-Aufrufe. Solange weniger als 50 % (p50) bzw. 95 % (p95) der Texte aussteigen,
    liegt das Perzentil auf einem solchen Text; das lässt sich mit diesem Aufbau nicht unterbieten, nur
    angleichen.
  - Rate 0 mit scorenden Köpfen (feuern nie): kurz × 1 +19 %, kurz × 32 +6 %, p95 bei Batch 1 +6 bis +15 %. Ein
    Kopf-Aufruf kostet 0,65 ms bei 1 Zeile, 1,7 ms bei 8, 5,2 ms bei 32 (`head`-Modus des Benchmarks); bei
    kurzen Texten (36 ms je Text bei Batch 1) sind vier Aufrufe plus Pooling zu viel.
- 512 und 2048 bei Batch 8/32 erfüllen auch die p50/p95-Lesart (Rate > 0: 0,48–0,90; Rate 0: 0,96–1,04).

Erfüllt: Segmentierung aus dem Manifest, Wrapper hinter Feature, Kompaktierung mit Rückstreuung, Exit-Kopf =
NTDB-L2-Kopf, Parität ≤ 1e-5, RAM berichtet, `ark-early-exit` und `scripts/early_exit` entfernt, Tests.
Offen für den Owner: ob „schneller als der monolithische Lauf“ die Laufzeit (erfüllt) oder p50/p95 je Text auch
bei Batch 1 meint (mit diesem Aufbau nicht erreichbar), und ob Rate 0 mit abgeschalteten Exits gemessen wird
(erfüllt) oder mit Köpfen, die scoren und nie feuern (kurze Texte bei Batch 1 nicht erfüllt).

## Untergrenze durch den NTDB-Kopf (dritte Runde, 2026-12-08)

Das Gate der zweiten Runde blieb rot, weil der Geschwindigkeitspunkt in der p50/p95-Lesart nicht erfüllt ist.
Gemessen, warum der Wrapper das nicht schließen kann (`head`-Modus, Release, Paket `injection_current`):

| Zeilen je Aufruf | 1 Thread | 4 Threads | 1 Thread, Rayon 1 |
|---|---|---|---|
| 1 | 0,55 ms | 0,50–0,67 ms | 0,59 ms |
| 32 | 5,5 ms | 4,8–5,0 ms | 5,5 ms |

Die Kosten hängen nicht an der Threadzahl (kein Aufweck-Overhead des globalen Pools), sondern am Kopf selbst:
drei LightGBM-Köpfe mit je 400 Bäumen auf 384 Merkmalen, das neuronale Stack-ONNX und die zwei
Promoter-Gates (`disagreement_gate`, 8,8 MB, und `pre_l3_benefit_gate`). Das ist der vom Owner vorgegebene
Exit-Kopf („genau der NTDB-Kopf von Schicht 0“, kein zweiter Kopftyp), also nicht im Wrapper zu verkleinern.

Folgerungen mit den Zahlen der Tabelle oben (4 Exits, Wolf small fp32):

- Ein Text, der nicht aussteigt, rechnet die volle Tiefe und vier Kopf-Aufrufe. Bei Batch 1 sind das
  ≥ 4 × 0,5 ms = 2,0 ms über der monolithischen Zeit (kurz: 35,9 ms → ≥ +5,6 %; 512: ≥ +0,6 %; 2048: ≥ +0,1 %).
  Bei Rate 30 % liegen p50 und p95 auf solchen Texten, bei 60 % die p95. Diese Perzentile können also bei
  Batch 1 nie unter der monolithischen Zeit liegen, egal wie schnell der Wrapper ist; bei 512/2048 fällt der
  Abstand ins Messrauschen, bei kurzen Texten nicht.
- Rate 0 mit scorenden Köpfen (Kopf läuft, feuert nie): kurz × 1 kostet allein durch die Köpfe ≥ +5,6 % und
  verfehlt die 5-%-Grenze damit schon ohne jeden Segment-Overhead. Kurz × 32: 4 × 4,9 ms auf 32 × 15,5 ms
  = +4,0 % nur für die Köpfe, plus Pooling und Segmentwechsel; gemessen +6 %.
- Erfüllbar ist der Punkt in der Laufzeit-Lesart (Mittel je Text = Laufzeit des ganzen Laufs) und mit Rate 0
  wie kalibriert (Override −∞ an jedem Exit, die Köpfe laufen nicht): jede Rate > 0 ist in jeder Zelle schneller
  (0,45–0,98), Rate 0 kostet höchstens +4 %.

Offene Owner-Entscheidung (die Aufgabe bleibt bis dahin BLOCKED, nicht done): Gilt „schneller als der
monolithische Lauf“ für die Laufzeit des Laufs (erfüllt) oder für p50/p95 je Text auch bei Batch 1 (mit dem
vorgegebenen NTDB-Kopf nachweislich nicht erreichbar), und wird Rate 0 mit abgeschalteten Exits gemessen
(erfüllt) oder mit Köpfen, die scoren und nie feuern (kurze Texte bei Batch 1 durch die Kopfkosten nicht
erreichbar)? Ein schnellerer Kopf hieße, den NTDB-Executor selbst (LightGBM-Auswertung, Promoter) zu
beschleunigen — eine eigene Aufgabe außerhalb von AM13, die auch die heutige L2 betrifft.
