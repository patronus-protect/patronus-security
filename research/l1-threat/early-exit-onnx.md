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
Token-Folgen (CLS, Pseudozufalls-IDs, SEP). Zeiten je Text (Batch-Zeit / Zeilen); `mean` = Mittel,
p50/p95 über die Texte; Verhältnis segmentiert / monolithisch. Rate 0 läuft zweimal: Köpfe an (scoren, feuern nie)
und Exits aus.

BENCH_TABLE

Rauschen: Wiederholungen derselben Zelle schwanken um etwa ±10 % (z. B. kurz/Batch 32, Exits aus: 1,00 und 1,12).

RAM_TABLE

## Bewertung gegen accept

BENCH_VERDICT
