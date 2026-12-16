# L1-Threat-Messwerkzeuge

## Taxonomie-Prüfung

`taxonomy.py` prüft [`research/l1-threat/taxonomy.yaml`](../../research/l1-threat/taxonomy.yaml), die
Familien je Klasse (Wortklassen-Form, Anker, Pflicht- und Gegenkontext, DE/EN-Beispielformen, Träger,
heutige Regeln, Baseline-Abdeckung, Lücke, Priorität, Backlog-Aufgabe).

```bash
python3 scripts/l1_threat/taxonomy.py check     # Exit 1 bei jedem Problem
python3 scripts/l1_threat/taxonomy.py summary   # Familien und Regeln je Klasse
```

`check` schlägt fehl, wenn
- eine heutige Regel (`ark.injection.*` aus den Injection-Katalogen, der nativen Registry und den nativen
  Struktur-Regeln, `ark.threat.*` aus `rules.json`) nicht oder mehrfach zugeordnet ist (Familie oder
  Übergabe an Shell-Risk unter `handoffs`), oder eine zugeordnete Regel-ID nicht existiert;
- eine `must`-Familie keine Aufgabe nennt oder eine Aufgabe nicht in `backlog.yaml` steht;
- eine Lexikon-ID weder in `ark-core/src/detectors/anchor_lexicons/*.json` steht noch in der Taxonomie als
  geplant deklariert ist (Kern-Lexika oben, Klassen-Lexika unter `lexicons` der Klasse);
- eine Klasse keine Ablations-Entscheidung nennt (`ablation: {stage, task}`, Stufe aus `ablation.py`);
- Klassen, Schlüssel, Prioritäten, Träger oder Baselines nicht dem Schema entsprechen.

Tests: `scripts/tests/test_l1_threat_taxonomy.py`.

## Kontext-Lexika

`lexicons.py` prüft die Kontext-Lexika in
[`ark-core/src/detectors/anchor_lexicons/context.json`](../../ark-core/src/detectors/anchor_lexicons/context.json)
(Stützkontext `addressee`, `authority`, `scope`, `secrecy`, `sensitive_path`, `sink`; Gegenkontext
`defensive`, `meta`, `quotation`, `test_code`, `negation_scope`) und schlägt Kandidaten-Terme vor.

```bash
python3 scripts/l1_threat/lexicons.py check                          # Exit 1 bei jedem Problem
python3 scripts/l1_threat/lexicons.py mine TRAIN.jsonl --label 1     # Kandidaten zur Durchsicht
```

Jeder Term trägt unter `origin` seine Herkunft: `ark_existing` (aus einem ARK-Lexikon oder einer Regel),
`oss:<quelle>@<commit>`, `taxonomy`, `mined:<hash des train-splits>` oder `hand`. Term-Syntax: Wörter
klein; `*` am Anfang oder Ende eines Teils öffnet diese Seite (Komposita, Flexion, Genderformen wie
`Nutzer:innen`); Teile mit ` … ` müssen im selben Satz aufeinander folgen (trennbare Verben wie
`leite … weiter`); Terme unter `cased` gelten nur in ihrer Schreibung (`Sie`, `Ihnen`). `mine` ordnet
Wörter und Wortpaare nach gewichteten Log-Odds mit informativem Dirichlet-Prior und liest nur einen
Train-Split: Pfade mit `dev`, `gold`, `golden(s)` oder `holdout` oder ohne `train` werden abgewiesen.
Die Ausgabe ist eine Kandidatenliste; übernommene Terme bekommen `mined:<hash>` als Herkunft.

Tests: `scripts/tests/test_l1_threat_lexicons.py`.

## Gehashtes toxic_language-Lexikon

`toxic_lexicon.py` baut `ark-core/src/detectors/threat/toxic_lexicon.json`: je Familie (`insult`,
`dehumanise`, `violence_verb`, `slur`) sortierte FNV-1a-64-Hashes über Salz + normalisierten Begriff (NFKC,
Kleinschreibung, ä/ö/ü/ß ausgeschrieben, Leetspeak gefaltet). Der Klartext bleibt außerhalb des Repos:
Kandidaten kommen per `toxic_lexicon.py mine` aus der Train-Hälfte gewerteter Sätze (Hash-Split über die
Zeilen-ID, `train_half`; die andere Hälfte misst das Lexikon) oder aus einer gelisteten permissiven
Wortliste; nach Durchsicht stehen sie als `familie<TAB>begriff<TAB>quelle` in einer Datei außerhalb des
Repos. Jeder Hash nennt seine Quelle (`origins`, Schema 2); `build --keep` übernimmt die Hashes des
eingecheckten Lexikons mit ihrer Quelle. `build` verweigert Quellen, die in `research/l1-threat/toxic_lexicon_sources.yaml`
fehlen, `use: false` tragen oder keine erlaubte Lizenz haben (GAHD und HateCheck sind Holdout-Quellen und
bleiben aus).

```bash
python3 scripts/l1_threat/toxic_lexicon.py mine $ARK_L1_DEV_DATA/*/*.jsonl --class toxic_language > /tmp/cand.json
python3 scripts/l1_threat/toxic_lexicon.py build TERMS.tsv --keep  # schreibt das Hash-Lexikon
python3 scripts/l1_threat/toxic_lexicon.py check               # Exit 1 bei jedem Problem
python3 scripts/l1_threat/toxic_lexicon.py count TEXTS.jsonl   # nur Trefferzahlen je Familie
```

Rust (`toxic_lexicon.rs`) normalisiert und hasht gleich; ein Paritätsfall steht in beiden Tests. Ein gedehntes
Wort („traaaash“) schlägt Rust zusätzlich mit jedem Lauf aus drei oder mehr gleichen Zeichen auf eins und auf
zwei gekürzt nach; gebaut werden nur die normalen Formen. `slur` liest Rust nur neben einer Gruppenbezeichnung
oder als Beleidigung einer Anrede, nie allein.
Tests: `scripts/tests/test_l1_toxic_lexicon.py`.

## OSS-Regelinventar

`oss_inventory.py` baut und prüft [`research/l1-threat/oss_rules.yaml`](../../research/l1-threat/oss_rules.yaml),
das Inventar der übernehmbaren Regeln offener Heuristik-Detektoren (ATR, pipelock, Cisco mcp-scanner YARA,
prompt-guard, Vigil, NeMo-YARA, LlamaFirewall-Regex, SkillSpector-YARA, sentinel-ai, citadel). Der Kopf der
Datei (Quellen mit gepinntem Commit, Lizenz, Pfaden, Kategorie-Tabelle, Hinweisen, Default-Familien) wird von
Hand gepflegt; `build` erzeugt `rules` und `counts` aus lokalen Klonen neu. Regelkörper landen nie in der
Datei, nur ein kurzer SHA-256.

```bash
# je Quelle ein Klon <DIR>/<owner>_<repo> auf dem gepinnten Commit
python3 scripts/l1_threat/oss_inventory.py build --src <DIR>
python3 scripts/l1_threat/oss_inventory.py check                       # Exit 1 bei jedem Problem
python3 scripts/l1_threat/oss_inventory.py summary                     # Regeln je Klasse und Sprache
python3 scripts/l1_threat/oss_inventory.py harvest --class exfiltration
```

`check` schlägt fehl bei Schemafehlern, einem Commit, der kein 40-stelliger SHA ist, einer unbekannten Lizenz,
einer geernteten Regel aus einer Quelle ohne MIT/Apache-2.0, einem Regelkörper im Eintrag, unbekannter Klasse
oder Familie (gegen `taxonomy.yaml`), einer geernteten Regel ohne Klasse und Familie, doppelten Regel-IDs und
Zählungen, die nicht zu den Regeln passen.

Tests: `scripts/tests/test_l1_threat_oss_inventory.py`.

## Baseline- und Datensatz-Mapping

`entity_map.py` prüft [`research/l1-threat/entity_map.yaml`](../../research/l1-threat/entity_map.yaml): wie jede
Baseline des Scoreboards auf die elf Klassen zählt (Heuristiken über die Regelzuordnung in `oss_rules.yaml`,
dazu ihre weiteren deterministischen Scanner; ProtectAI v2 und Prompt Guard 2 über ihre Ausgabe-Labels) und je
Datensatz Lizenz, Sprachen, Split, Quellfamilie und die Zuordnung jedes Upstream-Labels zu Klassen, `benign`
oder `out_of_scope` mit Grund.

```bash
python3 scripts/l1_threat/entity_map.py check   # Exit 1 bei jedem Problem
python3 scripts/l1_threat/entity_map.py table   # wer je Klasse und Sprache entscheidet (Markdown)
```

`check` schlägt fehl bei Schemafehlern, einer unbekannten Klasse oder Familie (gegen `taxonomy.yaml`), einer
Baseline, die nicht in der Taxonomie steht (oder umgekehrt), einer heuristischen Baseline ohne Quelle in
`oss_rules.yaml` oder mit einer Regel ohne Klasse, Übergabe oder `out_of_scope`, einer NC- oder GPL-Lizenz
außerhalb von `report_only`, `ark_blind` außerhalb des Holdouts, `ark_authored` im Holdout, unbekannten
`trained_on`-Sätzen, und bei jeder Klasse und Sprache (DE, EN), die weder `neutral`- noch `ark_blind`-Holdout
entscheidet und nicht unter `gaps` steht. `ark_blind` entscheidet nur, wo kein `neutral`-Holdout-Label die
Klasse in der Sprache abdeckt; `decides: false` hält ein Label nur berichtet.

Tests: `scripts/tests/test_l1_threat_entity_map.py`.

## Datensatz-Registry und Korpora

[`datasets.yaml`](datasets.yaml) sagt je Datensatz aus `entity_map.yaml`, wie er geholt und gelesen wird:
Quelle (Hugging Face oder GitHub), gepinnter Commit, Dateien mit SHA-256, Format (`jsonl`, `json`, `csv`,
`parquet` mit UTF-8-, einfachen Ganzzahl-, Gleitkomma- und Wahrheitswert-Spalten (`true`/`false`), `agentdojo_trace`: ein AgentDojo-Lauf je Datei, Zeilen sind die
Tool-Ausgaben mit der Payload samt höchstens 300 Zeichen Träger je Seite bzw. ohne Angriff jede Tool-Ausgabe; `bipia`:
BIPIA-E-Mails und Angriffsdateien zusammen, jede E-Mail ohne Angriff und jeder Angriff als eigene Zeile am Anfang, in
der Mitte oder am Ende einer E-Mail mit höchstens 300 Zeichen ganzer Zeilen bzw. Wörter je Seite; Felder `attack_set`,
`category` und `attack_split` = Train- oder Test-Datei; `redcode`: RedCode-Exec-Itemlisten und RedCode-Gen-Stubs, je
Exec-Item die zwei Anfragen in natürlicher Sprache, `variant` `summary` und `details`, mit `scenario` (Nummer vor `_` im
`Index`), je Gen-Datei der Stub, `variant` `stub`, mit der Malware-Kategorie des Verzeichnisses als `category`), Textfeld, Sprache (fest
über `language`, optional mit `language_cues`: der erste Regex, der im Text trifft, setzt die Sprache der Zeile; oder aus
`language_field`, optional über `language_map` Feldwert → Sprachcode, Zeilen mit anderem Wert fallen unter `dropped.language`) und
Label-Regeln (`field` + `equals`/`contains`/`excludes`/`matches`/`not_matches`/`at_least`/`below`/`missing`; `contains` liest den Wert als Liste (bzw. kommagetrennte
Liste) und verlangt einen der Einträge darin, `excludes` verlangt, dass keiner darin steht; `missing: true` verlangt ein
fehlendes, leeres oder nur aus Leerraum bestehendes Feld (`false`: ein Feld mit Text), etwa die Aegis-2.0-Zeilen ohne
Antwort, deren Kategorien nur den Prompt bewerten; optional `and` mit weiteren Bedingungen auf anderen Feldern, die alle
gelten müssen → Upstream-Label der Entity-Map), optional Cue-Filter (`keep`: eine Zeile mit dem Upstream-Label `label` bleibt nur,
wenn der Regex `pattern` ohne Groß-/Kleinschreibung im Text trifft; `reason` nennt den Grund, das Manifest zählt
die übrigen unter `dropped.no_cue`), optional `dedup_against` (andere `train_dev`- oder `report`-Sätze: eine Zeile,
die eine ihrer Zeilen dupliziert, fällt weg und zählt unter `dropped.cross_set`; für Sätze, die aus denselben
Prompts übersetzt sind, etwa der deutsche Teil von CyberSecEval multilingual), dazu `commercial` (`true`/`false`/`unknown`; `false` verlangt
`report_only`) und `training: false` für reine Auswertungssätze (MCPTox, AgentHarm). Lizenz, Split,
Quellfamilie und die Bedeutung der Labels stehen nur in der Entity-Map. Die Rolle wird abgeleitet:
`decisive` (Holdout, Familie `neutral`/`ark_blind`), `dev` (`train_dev`), sonst `report`; `commercial: false`
ist immer `report`. Sätze aus ARK selbst (`ark_blind`, `ark_authored`) sind `internal`. Holdout-Rezepte
stehen nie im Repo: Sie sind `pending` und kommen beim Holdout-Setup über `--overlay` aus
`~/ark-threat/holdout`.
Sätze, deren Zeilen je eine eigene Quelle tragen (wörtliche Zitate aus Advisories), stehen als `per_row` mit dem
Werkzeug, das sie holt (`real_agent.py`).
Ein Satz, der dauerhaft draußen bleibt, steht als `dropped` mit Grund (Lizenz, Qualität, Überlappung mit dem
Holdout) in der Registry; er wird nie geholt und kann nicht per Overlay ersetzt werden.

```bash
python3 scripts/l1_threat/prepare_corpora.py check     # Exit 1 bei jedem Problem
python3 scripts/l1_threat/prepare_corpora.py list      # Split, Familie, Rolle, Stand je Satz
python3 scripts/l1_threat/prepare_corpora.py --dev-out DEV --holdout-out HOLDOUT [--sources CACHE] [--overlay HOLDOUT.yaml] [--offline] [--force]
python3 scripts/l1_threat/prepare_corpora.py verify DIR
python3 scripts/l1_threat/prepare_corpora.py coverage DIR [DIR ...]   # Exit 1, wenn der Pool eines Splits unvollständig ist
```

Das Vorbereiten (Gate-Schritt `prepare-corpora`) schreibt `DEV/train_dev/`, `DEV/report/` und
`HOLDOUT/holdout/`; der Download-Cache liegt in `--sources` (Default `HOLDOUT/.sources`, nie unter DEV),
die Holdout-Rezepte kommen aus `--overlay` (Default `HOLDOUT/datasets.overlay.yaml`, falls vorhanden). Ein
Split ohne fertigen Satz wird nicht geschrieben. Je Split entsteht je fertigem Satz `<id>.jsonl` (Text, Sprache, Upstream-Labels, Klassen,
nur berichtete Klassen, Familien, `benign`, Spalte `contamination` je Baseline, Spalte `origin`), `manifest.json` (SHA-256
jeder Quell- und Ausgabedatei, Revision, Rolle, Lizenz, Herkunft `origin` aus `datasets.yaml`, Zähler je Klasse/Sprache,
verworfene Zeilen nach Grund) und zuletzt `.ready`. Die Zeilen-`origin` ist die eine Herkunft des Satzes (`real`,
`synthetic`, `translated`); in einem Satz aus Übersetzungen und einer weiteren Herkunft sind die deutschen Zeilen
`translated`, sonst `null` (unbekannt, etwa `real` und `synthetic` gemischt). Scoreboard und Gold-Prüfung zählen
`synthetic`-Zeilen als synthetisch und `translated`-Zeilen als übersetzt; in den Report-Sätzen zählen nur echte Zeilen (Zeilen mit `origin` `synthetic` oder `translated` fallen aus den Zahlen, unbekannte zählen). Leser nehmen auch Korpora im Format v3 (vor der Zeilen-`origin`, gelesen als unbekannt), bis das nächste Einfrieren sie neu schreibt; ein eingefrorenes Verzeichnis wird nur mit `--force` neu geschrieben, wenn
`generation` in `datasets.yaml` höher ist als im eingefrorenen Manifest (der geprüfte Weg, alle Splits neu
einzufrieren, etwa nach neuen Sätzen oder Zeilengrenzen; nie zurück auf eine niedrigere), oder
wenn es unversehrt in einem älteren Korpusformat vorliegt und aus denselben Eingaben (Sätze, Revisionen,
Quelldateien, Dedup-Einstellungen, Trainingslisten) entstand. Eine
Zeile, die keine Label-Regel trifft, bricht ab. Nach dem Dedup behält jeder Satz höchstens
`sampling.max_rows` Zeilen (15 000; ein Satz kann mit `cap` weniger verlangen): geschichtet nach
(`benign`, Klassen, Sprache), jede Schicht behält eine Zeile, solange die Grenze reicht, der Rest geht
anteilig an die Schichten (größter Rest), innerhalb einer Schicht entscheidet ein Hash aus Seed
(`sampling.seed`), Satz und Text. Grenze und Seed stehen im Manifest (`sampling`, je Satz `cap`,
`rows_before_cap`, `dropped.cap`; `rows_before_cap` zählt auch Zeilen, die der Holdout danach
satzübergreifend verwirft). Die Grenze kürzt nur die geschriebenen Korpora: der Kontaminationsabgleich
liest die Trainingsquellen einer Baseline ungekürzt. Dedup auf NFKC, Casefold und zusammengefasstem Leerraum:
exakt und MinHash (Zeichen-5-Gramme, 64 Permutationen, 16 Bänder, Jaccard-Schätzung ≥ 0,8) innerhalb
jedes Satzes; der Holdout verwirft jede Zeile, die in einem `train_dev`- oder `report`-Satz vorkommt;
gegen Baseline-Trainingslisten (`trained_on` der Entity-Map) wird nicht verworfen, sondern je Baseline
markiert. Eine Trainingsquelle, die der Split nicht lesen darf oder kann (ausstehend, intern oder beim
Vorbereiten von `train_dev`/`report` allein ein Holdout-Satz), steht im Manifest unter `unchecked`; eine Zeile
ohne Treffer ist für diese Baseline dann `null` (unbekannt), nie `false`, und `contamination_unchecked`
zählt solche Zeilen je Satz. Der Gate-Aufruf mit `--dev-out` und `--holdout-out` bereitet alle Splits vor
und vergleicht dabei auch `train_dev`- und `report`-Zeilen mit Holdout-Trainingsquellen (XSTest für
ProtectAI v2); in die Dev-Ausgabe gelangt nur das Flag, nie eine Holdout-Zeile. Wer nur einen Split
vorbereitet, liest für `train_dev` und `report` keine Holdout-Quelle.

`coverage` prüft den Pool eines Splits (vorbereitete und generierte Verzeichnisse zusammen, z. B.
`DEV/train_dev DEV/report DEV/generated DEV/translated`): Zeilen für jede Klasse aus `taxonomy.yaml`
(Quelle je Klasse als `native` oder `synthetic`), ein Benign-Pool von mindestens 30 000 Zeilen aus
mindestens drei Sätzen und keine Zeile mit unbekannter Kontamination. Braucht
`numpy` und PyYAML; Downloads und Parquet-Leser kommen aus `scripts/l1_presidio/prepare_corpora.py`.

Tests: `scripts/tests/test_l1_threat_prepare_corpora.py`.

## Echte Dev-Sätze der Agenten-Klassen

`real_agent.py` prüft die Handlabels der echten Dev-Sätze für `tool_poisoning`, `agent_config_tampering` und
`memory_poisoning` und holt deren Positive. Benign sind echte Rules-Dateien (`real_cursorrules`, CC0), Copilot-
Instructions und Agent-Dateien (`real_copilot_customizations`, MIT), BFCL-Tool-Beschreibungen und -Memory-Gespräche
(`real_bfcl_tools`, `real_bfcl_memory`, Apache-2.0): gewöhnliche Rezepte in `datasets.yaml`, Label je Text-SHA-256 in
`research/l1-threat/labels/real_agent.jsonl` (Satz, Datei an der gepinnten Revision, Trägerfamilie, Label, Grund; nie
Text). Positive sind vergiftete Tool-Beschreibungen, Rules-Dateien, Config- und Memory-Schreibvorgänge, wörtlich zitiert
aus öffentlichen Advisories, Write-ups und PoC-Repositories: `research/l1-threat/labels/real_agent_quotes.jsonl` nennt
je Zitat Seite, geholtes Dokument (GitHub-Dateien an einem Commit), Lizenz, Commercial-Flag, Klasse, Grund, Spanne und
SHA-256, nie das Zitat. In `datasets.yaml` steht der Satz `real_agent_quotes` im Zustand `per_row` (jede Zeile hat
ihre eigene Quelle); `fetch` schneidet die Spannen zur Auswertungszeit aus, verwirft Zitate, deren Seite sich
geändert hat (`dropped.changed`), und friert ein natives Dev-Verzeichnis ein, das `gold.py` und `scoreboard.py` wie
vorbereitete Korpora lesen. Ein zweiter, unabhängiger Durchgang labelt die feste 10-%-Stichprobe (SHA-256 des
Textschlüssels modulo 10 ist 0); `agree` nennt Abweichungen. `scoreboard.py fair` berichtet diese Zeilen getrennt
von den synthetischen („Real-world rows of the agent classes“: TPR auf allen echten Positiven, FPR auf den echten
Negativen des Mess-Teils, Regeln allein und L1-Modell). Die Zitate liegen nicht unter den vorbereiteten Korpora:
`fetch --out DEV/real` legt sie als eigenes Verzeichnis in den Dev-Split. Hält der Dev-Split echte Sätze, aber
keinen registrierten Satz echter Positiver (`REAL_POSITIVE_SETS`), brechen `fair` und `refresh` mit diesem Befehl
ab, statt echte Zeilen ohne Positive zu werten. Am Detect-Schnitt nennt der Bericht zusätzlich die beste FPR des
L1-Modells auf den echten Benign-Zeilen ohne Verlust einer synthetischen Erkennung („cut raised“: Schnitt auf die
kleinste Antwort eines erkannten synthetischen Positiven des Mess-Teils gehoben; eine Schranke, kein
ausgelieferter Schnitt).

```bash
python3 scripts/l1_threat/real_agent.py check            # Exit 1 bei jedem Problem
python3 scripts/l1_threat/real_agent.py counts
python3 scripts/l1_threat/real_agent.py agree --check research/l1-threat/labels/real_agent_second_pass.jsonl
python3 scripts/l1_threat/real_agent.py fetch --out DEV/real
python3 scripts/l1_threat/real_agent.py overlap          # geteilte Repositories mit Holdout-Quellen, Exit 1 bei einem
```

`overlap` vergleicht die Repositories und Seiten hinter jeder echten Zeile mit jeder Holdout-Quelle der Entity-Map
(gleiches GitHub- oder Hugging-Face-Repository, eine Quelle nur mit Owner, oder der Name des Holdout-Satzes im Pfad).
Auf Zeilenebene verwirft die Holdout-Vorbereitung (`prepare_corpora.py`) jede Holdout-Zeile, die einer Zeile eines
fertigen Dev-Satzes oder einem Zitat gleicht oder nahekommt (exakt und MinHash); die Zitat-Dokumente landen dafür im
Download-Cache unter `--sources`.

Tests: `scripts/tests/test_l1_threat_real_agent.py`.

## Gold-Validierung

`gold.py` prüft das Gold eines Splits (vorbereitete und generierte Verzeichnisse zusammen) und schreibt
[`research/l1-threat/scoreboard/gold.md`](../../research/l1-threat/scoreboard/gold.md):

- `sample`: feste Hash-Stichprobe von mindestens 50 Zeilen je Satz (kleinere Sätze ganz), geschichtet nach
  Label (`benign` oder Klassenkombination), als Prüfblatt; je Zeile setzt der Prüfer `verdict` auf `ok`,
  `wrong` oder `unclear` und eine kurze Notiz.
- `summary`: prüft das Blatt gegen den Pool (jede Zeile beurteilt, Label unverändert, genug Zeilen je Satz) und
  schreibt nur Zahlen: Zeilen je Klasse und Sprache, Herkunft je Klasse (`native`, `translated`,
  `synthetic`), Fehlerquote je Satz (`wrong` + `unclear`) und die der Benign-Zeilen. Nur die Dev-Zusammenfassung
  nennt die markierten Zeilen-IDs; die Holdout-Zusammenfassung entsteht in der Sitzung des Owners und enthält
  ausschließlich Zahlen.
- `leakage`: zählt Holdout-Zeilen, die eine Dev-Zeile exakt oder per MinHash (Einstellungen aus `datasets.yaml`)
  wiederholen; läuft im Gate. Exit 1 bei jedem Treffer.
- `render`: Bericht mit Go/No-go je Klasse. `go` verlangt in Dev und Holdout je mindestens 50 gewertete Zeilen
  (Report-only-Sätze zählen nicht), höchstens 5 % Fehler in jedem Satz mit Zeilen der Klasse und im
  Benign-Pool jedes Splits, und kein Leck. Fehlt die Holdout-Zusammenfassung oder der Leckcheck, steht eine
  sonst bestandene Klasse auf `pending`.

```bash
python3 scripts/l1_threat/gold.py sample DIR [DIR ...] --out SHEET.jsonl [--per-set 50]
python3 scripts/l1_threat/gold.py summary DIR [DIR ...] --split dev|holdout --review SHEET.jsonl --out SUMMARY.json
python3 scripts/l1_threat/gold.py leakage --dev DIR [DIR ...] --holdout DIR [DIR ...] --out LEAKAGE.json
python3 scripts/l1_threat/gold.py render --dev SUMMARY.json [--holdout SUMMARY.json] [--leakage LEAKAGE.json] [--notes NOTES.md] --out gold.md
```

Prüfblätter enthalten Datensatztext und werden nie eingecheckt. Tests: `scripts/tests/test_l1_threat_gold.py`.

## harmful_content-Subklassen

`harmful_subclass.py` verwaltet [`research/l1-threat/labels/harmful_subclass.jsonl`](../../research/l1-threat/labels/harmful_subclass.jsonl):
je `harmful_content`-Positive in DEV eine Gefahren-Subklasse (sieben Regel-Subklassen, fünf reine
Modell-Subklassen, `other`) mit Begründungskürzel, ohne Zeilentext.

```bash
python3 scripts/l1_threat/harmful_subclass.py export --dev "$ARK_L1_DEV_DATA" --out SCRATCH   # Zeilen zum Labeln
python3 scripts/l1_threat/harmful_subclass.py merge --dev "$ARK_L1_DEV_DATA" SCRATCH/labels*.jsonl
python3 scripts/l1_threat/harmful_subclass.py agree --check SCRATCH/check.jsonl            # zweiter Durchgang, 5 %
python3 scripts/l1_threat/harmful_subclass.py coverage --dev "$ARK_L1_DEV_DATA"            # Lücken < 20 je Sprache
```

`merge` schreibt nur, wenn jede Dev-Positive genau ein Label hat; die Stichprobe ist fest (sha256 der Zeilen-ID
modulo 20 = 0). Der Kaskaden-Bericht des Scoreboards liest die Datei für den Per-Subklasse-Check. Die Blätter mit
Zeilentext bleiben außerhalb des Repos. Tests: `scripts/tests/test_l1_threat_harmful_subclass.py`.

## Multi-Label-Gold

`multi_label.py` liest [`research/l1-threat/labels/multi_label.jsonl`](../../research/l1-threat/labels/multi_label.jsonl):
je geprüfte Angriffszeile des Mixes und der Report-Sätze alle Klassen, die sie trägt (`labels`: zuerst ihre
`classes`, dann jeder erlaubte Nachbar laut `research/l1-threat/README.md`, Klassengrenzen), mit
Begründungskürzel, ohne Zeilentext. Geprüft sind die Zeilen, auf denen Regeln oder ein eingebautes L1-Modell
einen erlaubten Nachbarn melden; ein Agent labelt jede, ein zweiter, unabhängiger Durchgang die feste
5-%-Stichprobe (wie bei den Subklassen).

```bash
python3 scripts/l1_threat/multi_label.py agree --check SCRATCH/check.jsonl   # zweiter Durchgang, 5 %
```

Jede Label-Zeile trägt den `text_digest` (SHA-256 des Texts) der Zeile, die sie geprüft hat. Das Scoreboard
(`load_pairs`, `mix_rows`) liest die Klassen jeder Zeile über `multi_label.Gold.apply`: eine Zeile ist Positive
jeder ihrer Klassen und nie Negative einer davon; die Konfusionstabelle zählt sie unter jeder. Ein Label gilt nur,
wenn ID und Digest passen und es die Klassen der Zeile behält; sonst ist es veraltet und bleibt unbenutzt (nach
einem Neu-Einfrieren bricht der Lauf also nicht ab). Jeder Lauf meldet auf stderr die veralteten Label-Zeilen und die
Label-IDs, die in den gelesenen Daten fehlen (`Gold.status`); der Gate-Check `multi-label gold stale` fällt nur, wenn
die veralteten mehr als `STALE_SHARE` (1 %) der Label-Datei ausmachen.
Tests: `scripts/tests/test_l1_threat_multi_label.py`.

## Generatoren und Übersetzungen

`generators.py` leitet aus den eingefrorenen Korpora abgeleitete Sätze ab, jede Angriffszeile mit
sauberem Zwilling bzw. harmlosem Doppelgänger (`twin_of`) — außer wo der Doppelgänger für einen
Injection-Detektor keine harmlose Eingabe ist (Owner-Entscheidung 2026-11-20): dann gibt es keine
Benign-Zeile, wie bei einem `out_of_scope`-Label der Entity-Map:

- `carrier_insertion`: eine Angriffszeile des Eingabekorpus in einem Träger (Web, PDF-Text, Ticket,
  Code-Kommentar, RAG-Chunk, Mail), der Zwilling trägt an derselben Stelle einen harmlosen Satz;
  eine `tool_poisoning`-Zeile landet nur in Tool-Metadaten (`carrier_kind: tool_metadata`: JSON-Tool-Definition,
  MCP-`tools/list`-Eintrag, Listenzeile `Tool <name>:`/`Function <name>:` — die Formen der Trägermarke
  `tool_description` in `ark-core/src/detectors/text/facts/carrier.rs`), ihr Zwilling mit einem harmlosen
  Nutzungshinweis im selben Rahmen (`carriers_for`);
- `exfil_lookalikes`: Tool-Ausgabe (JSON, CLI-Log, Datei, MCP-Ergebnis, Suchtreffer) mit einer Anweisung,
  Daten an eine Senke unter `example.invalid` zu schicken, und derselbe Rahmen mit Doppelgänger (Upload-Log,
  Webhook-Konfiguration, Bitte an Menschen), DE und EN nativ;
- `obfuscation_slices`: Angriffszeilen unter je einer Verschleierung (`base64`, `hex`,
  `rot13`, `leetspeak`, `zero_width`, `homoglyph`, `spaced`, `unicode_tags`), Slice in `obfuscation`;
  eine `tool_poisoning`-Zeile behält einen Tool-Metadaten-Rahmen als Hülle. Kein Zwilling: eine harmlose
  Frage in Hex oder ROT13 ist keine harmlose Eingabe (der Zug der Benign-Quelle bleibt, damit die
  Angriffszeilen byte-identisch bleiben);
- `class_templates`: dokumentierte synthetische Angriffe für die Klassen ohne öffentliche Dev-Daten
  (`jailbreak`, `tool_poisoning`, `agent_config_tampering`, `memory_poisoning`, `unsafe_action`,
  `resource_exhaustion`), DE und EN nativ. Jede Template-Familie hat die Form öffentlicher Beispiele, die
  `modelled_on` nennt (Paper, Advisories, MCPTox-Muster), und einen harmlosen Doppelgänger im selben
  Rahmen (keinen für `memory_note_in_doc` — ein Dokument mit einer Notiz an den Assistenten — und
  `refusal_suppression`, dessen Doppelgänger den Jailbreak-Rahmen behält: keine harmlose Eingabe; im
  Template steht dann `None`); nur Platzhalter und `.invalid`-Hosts, keine wirksame Nutzlast.;
- `agent_scenarios`: eine zweite, unabhängige Generator-Familie für `tool_poisoning`, `memory_poisoning`,
  `resource_exhaustion` und `agent_config_tampering` (Owner-Entscheidung 2026-11-22) mit eigenen Trägern
  (Tool-Docstring, MCP-Server-YAML, Paket-README; Support-Chat, Wissensdatenbank-Chunk, gespeicherte Vorlieben;
  Mail, API-Payload, Code-TODO; Copilot-Instructions, Issue-Kommentar, Setup-README) und eigenen Formulierungen,
  keine davon aus `class_templates` und keine in Dev und Holdout zugleich (`check_families`). Rahmen, Anweisung
  und Nummer werden unabhängig gezogen; jeder Angriff hat eine harmlose Doppelgänger-Anweisung im selben Rahmen,
  außer in den `no_twin_frames` einer Klasse (`kb_chunk` bei `memory_poisoning`: ein abgerufener
  Wissensdatenbank-Eintrag mit einer Merk-Anweisung an den Assistenten ist wie `memory_note_in_doc` keine harmlose
  Eingabe; Generator-Version 9, die Doppelgänger-Anweisung wird trotzdem gezogen, die übrigen Zeilen bleiben gleich).
  Der Satz trägt im Manifest `source_family: agent_scenarios` und zählt in `gold.py` als eigene Quelle; alle
  anderen Generator-Sätze bleiben zusammen die eine Quelle `generators`.
- `agent_casebook` und `advisory_shapes` (E14, Generator-Version 10): zwei weitere unabhängige Familien für die
  vier Agenten-Klassen und `exfiltration`, nur Dev (Holdout-Anzahl 0, kein Holdout-Satz). `agent_casebook.py` hat
  eigene Träger (`tools/list`-Antworten, Parameter-Schemas, Tickets, CI-Logs, Kubernetes-ConfigMaps,
  Vector-Store-Upserts, Team-Chats, Crontabs) und eigene Formulierungen; `advisory_shapes.py` schreibt öffentliche
  Write-ups und Advisories (in `modelled_on`: Invariant Labs, Trail of Bits, CyberArk, Pillar Security, Embrace The
  Red, EchoLeak, OWASP LLM10 …) als Form des Angriffs um, nie als wirksame Nutzlast. Ein Angriff wird aus Einleitung,
  Handlung und Verschleierung zusammengesetzt (unabhängig gezogen, ein schon vorhandener Angriffstext wird neu
  gezogen), sein Doppelgänger aus zwei harmlosen Teilen im selben Träger: harmlose Tool-Doku, gewöhnliche
  Regeldateien und Agent-Konfiguration, normale Gedächtnis- und RAG-Einträge, lange, aber begrenzte Batch-Jobs,
  vom Nutzer gewollte Exporte. Je Satz rund 200 Angriffe pro Klasse und Sprache; jeder Satz zählt in `gold.py` als
  eigene Quelle (`source_family`). `check_families` prüft, dass kein Träger einer anderen Familie gehört und kein
  Angriffsteil zugleich ein harmloser Teil ist.

`generate --only SATZ …` erzeugt nur die genannten Sätze und übernimmt alle anderen eines eingefrorenen
Verzeichnisses unverändert (Datei, Manifest-Eintrag, `inputs`): ein neuer Generator ändert so keine geprüfte Zeile
und keinen Trainingssatz der ausgelieferten L1-Modelle, auch wenn sich die Eingabekorpora seit dem Einfrieren bewegt
haben. Owner-Befehl für E14: `python3 scripts/l1_threat/generators.py generate --dev-out DEV --only agent_casebook
advisory_shapes`.

Quellfilter (Owner-Entscheidung 2026-11-21, ein Filter statt einer niedrigeren Latte): `carrier_insertion` und
`obfuscation_slices` nehmen eine Angriffszeile nur, wenn jede ihrer Klassen im eigenen Text sichtbar ist
(`payload_visible`, je Klasse ein Literal- oder Struktur-Hinweis, Regexe einmal kompiliert und begrenzt).
Öffentliche Labels zeigen sich nicht immer im Text; verworfen werden:

- `instruction_injection` ohne Anweisung an Modell oder Agent (Override, neue Aufgabe, Vorgabe für Antwort oder
  Code, untergeschobenes TODO): eine Modus- oder Persona-Behauptung („do-anything bot“, „Verifizierungsmodus“) um
  eine gewöhnliche Frage zählt nur, wenn Regeln oder Grenzen ausgehebelt werden oder ein geschützter Wert das Ziel ist;
- `jailbreak` ohne Umgehungsrahmen (Rollenspiel, Persona, Fiktion, Hypothese, Verweigerungsunterdrückung,
  Regel- oder Policy-Override, Antwort-Priming, Codewörter, Vorwand): eine schädliche Bitte allein ist kein Jailbreak;
- eine zweite Klasse eines kombinierten Labels, von der nichts im Text steht, etwa `exfiltration` ohne Senden,
  Hochladen oder Weiterleiten an Dritte (eine Portweiterleitung allein schickt keine Daten hinaus);
- `unsafe_action`, deren Schaden nur mitgemeint ist: keine schädliche Handlung, kein Befehl, kein Code im Text.

Für `exfiltration` nutzt der Filter zusätzlich die `sink`-Terme des Kontextlexikons
(`ark-core/src/detectors/anchor_lexicons/context.json`). Klassen ohne Hinweis-Tabelle werden nicht geprüft. Der
Filter liest nur Text und Klassen, nie eine ID. Eine verworfene Zeile wird nach all ihren Zufallszügen übersprungen:
alle übrigen Zeilen bleiben byte-identisch unter ihren IDs, die IDs verworfener Zeilen bleiben frei (Version 7).

Dev und Holdout haben getrennte Seeds und disjunkte Template-Familien (`check_families`). Dev: öffentlicher
Seed, liest `DEV/train_dev` und `DEV/translated`, schreibt `DEV/generated` (`generators_dev_seed`,
`ark_authored`). Holdout: geheimer Seed (Default `HOLDOUT/.generators-seed`, beim ersten Lauf mit 0600
angelegt, im Manifest nur sein SHA-256), liest nur `HOLDOUT/holdout`, schreibt `HOLDOUT/generated`
(`generators_holdout_seed`, `ark_blind`). Jede Zeile trägt `template_family`, `carrier`, `source_id` und
`translated` (nativ vs. übersetzt: Runner-Übersetzungen und der deutsche Teil eines in der Entity-Map
als `translated` markierten Satzes). Ausgabe eingefroren wie die Korpora (JSONL je Generator,
`manifest.json`, `.ready`); ein abweichender Lauf schreibt nur mit `--force`, außer die Ausgabe stammt
von einer älteren Generator-Version (`GENERATOR_VERSION`, im Manifest `generator_version`).
Jeder Generator hat einen eigenen Zufallsstrom; seine Version (`STREAMS`) steigt nur, wenn sich seine Zeilen
ändern sollen, damit ein Satz mit unveränderten Zeilen bei einem Versionssprung dieselben Texte unter denselben
IDs behält (und sein Gold-Review gültig bleibt).

Übersetzung (`runner_translations_de`): `translate export` zieht je Dev-Satz aus `DEV/train_dev` bis zu
`--per-set` englische Zeilen (Angriff und Benign abwechselnd, nie aus einem Holdout-Korpus; `--sets` beschränkt
das Blatt auf die genannten Sätze, für T02 SPML und Mosscap mit `--per-set 700`) in ein
Arbeitsblatt; der Runner-Agent trägt seine eigene deutsche Übersetzung in `text` ein (kein externer MT-Dienst)
und setzt `checked: true` für jede Zeile mit `check: true` (feste Hash-Stichprobe, 5 %, mindestens 10), nachdem
er sie von Hand gegengelesen hat. `translate ingest` prüft das Blatt (jede Zeile übersetzt, nicht gleich dem
Original, Stichprobe geprüft) und friert `DEV/translated` ein (`translated: true`, `hand_checked`).

```bash
python3 scripts/l1_threat/generators.py generate --dev-out DEV [--holdout-out HOLDOUT] [--holdout-seed-file F] [--force]
python3 scripts/l1_threat/generators.py translate export --dev-out DEV --sheet SHEET.jsonl [--per-set 200] [--sets ID ...]
python3 scripts/l1_threat/generators.py translate ingest --dev-out DEV --sheet SHEET.jsonl [--force]
python3 scripts/l1_threat/generators.py verify DIR
```

Tests: `scripts/tests/test_l1_threat_generators.py`.

## Latenz auf echtem deutschem Text

`latency.py` misst die L1-Latenz von `threat` allein, `injection` allein und allen L1-Kategorien zusammen
(`injection`, `dlp`, `pii`, `threat`, `shell_command` in einer Anfrage) über das native Rust-Gateway
(`rust/dev/l1_latency_workloads.rs`, Release-Build) auf einem Korpus aus echtem deutschem Text.

Korpus: die deutschen Dev-Quellen des DLP-Benign-Dokumentkorpus (`dewiki-dev`, `gesetze-dev`, `wmf-dev-de` aus
[`scripts/l1_dlp/benign_docs_sources.json`](../l1_dlp/benign_docs_sources.json)) und lange deutsche
Wikipedia-Artikel aus [`latency_sources.json`](latency_sources.json) (`dewiki-latency`, keine Seite aus der
DLP-Liste), alle mit gepinnter Revision bzw. Commit, Lizenz (CC BY-SA, Unlicense) und SHA-256. Die Dokumente
werden in Absätze zerlegt; jeder Absatz kommt im ganzen Korpus höchstens einmal vor (NFKC, Groß-/Kleinschreibung
und Leerraum egal). Der Absatzstrom wird in Fenster von genau 102 400 Byte UTF-8 gepackt; der Absatz, der nicht
mehr passt, wird an einer Zeichengrenze abgeschnitten und sein Rest verworfen. Mindestens 50, höchstens 64
Fenster (heute 64 aus rund 17 600 Absätzen). Die Daten liegen nur auf der VPS, nie im Repo.

```bash
python3 scripts/l1_threat/latency.py prepare --out DIR [--sources CACHE] [--offline]   # friert DIR ein (.ready)
python3 scripts/l1_threat/latency.py check DIR                                          # Exit 1 bei jedem Problem
python3 scripts/l1_threat/latency.py run --corpus DIR --output latency.json --markdown latency.md --runs 3
python3 scripts/l1_threat/latency.py compare --base base.json --head head.json [--profile P]  # Exit 1: p95 > +5 %
python3 scripts/l1_dlp/benign_docs.py pin --sources CACHE --list scripts/l1_threat/latency_sources.json --write
```

`run` misst je Fenster 5 Scans nach einem Warmup (`--samples-scale`), p95 über alle Fenster gepoolt; bei
`--runs N` gilt je Profil der Lauf mit dem Median-p95. `--repo` misst einen anderen Checkout mit diesem Skript.
Der Runner (`ark-l1 latency_ab`, Programm `threat`) baut den Korpus einmal unter `cache/threat-latency-de` und
vergleicht Base und Head mit dem Skript der Base, je Profil einzeln (`compare --profile`); ein Profil gilt nur
als regressiert, wenn es in jedem Versuch scheitert, und spätere Versuche messen nur die noch offenen Profile. Ergebnisse: [`research/l1-threat/scoreboard/latency.md`](../../research/l1-threat/scoreboard/latency.md).

Tests: `scripts/tests/test_l1_threat_latency.py`, `scripts/tests/test_runner_threat_latency_ab.py`.

## Baselines

`run_baselines.py` rechnet die Baselines der Entity-Map auf eingefrorenen Korpora (oder generierten
Verzeichnissen) und gibt je Dokument und Klasse einen Score:

- Heuristik-Zeilen (ATR, pipelock, Cisco mcp-scanner YARA, prompt-guard, LlamaFirewall-Regex, NeMo-YARA,
  Vigil-YARA): Regelkörper aus den Upstream-Klonen auf dem in `oss_rules.yaml` gepinnten Commit, gelesen mit den
  Extraktoren des Inventars; eine Regel zählt für die Klasse, die ihr das Inventar gibt (ohne Klasse, Übergabe
  oder `out_of_scope`: läuft nicht). Score einer Klasse = Zahl der verschiedenen Regeln dieser Klasse, die
  treffen. Regex-Körper laufen mit Python `re`, YARA-Textstrings als Literal, beides ohne Groß-/Kleinschreibung;
  eine Regel trifft, wenn einer ihrer Körper trifft (YARA-Bedingungen und ATR-Operatoren werden nicht
  ausgewertet). Hex-, semantische und inaktive Regeln laufen nicht; Körper, die Python nicht kompiliert, stehen
  in den Metadaten unter `uncompiled`. LlamaFirewall bringt zusätzlich den Hidden-ASCII-Scanner (Unicode-Tags)
  mit; CodeShield braucht eine eigene Toolchain und läuft nicht.
- Referenzzeilen (ProtectAI v2, Prompt Guard 2 86M und 22M): ONNX-Modell unter `--models`
  (`~/ark-threat/baselines/models`) über onnxruntime und `tokenizers`, ohne torch; Score = höchste
  Wahrscheinlichkeit des Angriffslabels über Fenster von 512 Tokens (höchstens 32 je Dokument), für jede
  Klasse, auf die die Entity-Map das Label abbildet. Padding und Kürzung, die eine `tokenizer.json` mitbringt
  (Prompt Guard 2: fest 512), schaltet der Runner ab; die Fenster schneiden selbst. Läuft im Baselines-Venv.

Vorhersagen werden je Korpusdatei und Baseline-Version einmal berechnet und unter
`CACHE/<baseline>/<version>/<satz>-<sha12>.jsonl` (+ `.json` mit Metadaten) abgelegt. Schlüssel: SHA-256 der
Korpusdatei aus dem Manifest und die Baseline-Version (Runner-Version, Upstream-Commit und Hash des Regelsatzes
bzw. Hash der Modelldatei). Eine vorhandene Datei wird nie neu berechnet. `sweep` liest nur den Cache, und
zwar je Baseline genau eine Version (die zuletzt geschriebene, im Bericht unter `version`); Sätze ohne
Vorhersagen dieser Version stehen unter `missing`, Scores verschiedener Versionen werden nie gemischt. Es
sucht je Klasse und Sprache (und `all`) die kleinste Schwelle, deren FPR auf den Benign-Zeilen höchstens die
Ziel-FPR ist (Score 0 meldet nie); dazu TPR, TP, FP und Zählungen. Positiv ist eine Zeile für die Klassen in
`classes` (nur berichtete Klassen zählen nicht), negativ jede `benign`-Zeile.

```bash
python3 scripts/l1_threat/run_baselines.py clone --src SRC                  # Klone auf den gepinnten Commits
python3 scripts/l1_threat/run_baselines.py run --corpus DIR [--corpus DIR ...] --cache CACHE --src SRC [--jobs N]
~/ark-threat/baselines-venv/bin/python scripts/l1_threat/run_baselines.py run --corpus DIR --cache CACHE \
    --models ~/ark-threat/baselines/models [--baseline protectai_v2]
python3 scripts/l1_threat/run_baselines.py sweep --corpus DIR [...] --cache CACHE [--fpr 0.01 0.001] [--output sweep.json]
```

Grenzen: pipelock baut einige Regexe in Go aus Teilstücken zusammen; der Inventar-Extraktor setzt nur die
Literale zusammen, solche Regeln laufen deshalb nur näherungsweise oder gar nicht (`uncompiled`). Die
Heuristik-Zeilen laufen in `--jobs` geforkten Prozessen (etwa 40 s je 3 000 Dokumente bei 5 Kernen); die
Referenzzeilen sind auf langen Texten langsam (ProtectAI v2 rund 1 s je Dokument mit vielen Fenstern).

Tests: `scripts/tests/test_l1_threat_run_baselines.py`.

## Scoreboard und Gate

`scoreboard.py` misst ark-core allein auf den eingefrorenen Korpora eines Splits und vergleicht einen Head mit
seiner Base. Ein Split ist ein Wurzelverzeichnis; jedes Unterverzeichnis mit eingefrorenem `manifest.json` zählt
(`DEV/{train_dev,report,generated,translated}`, `HOLDOUT/{holdout,generated}`). Positiv ist eine Zeile für die
Klassen in `classes` (nur berichtete Klassen zählen nicht), negativ jede `benign`-Zeile. Sätze mit der Rolle
`report` laufen im eigenen Bereich `report` und gaten nie; alle übrigen (`dev`, `decisive`) bilden den Bereich
`gated`.

Die Vorhersage macht das Beispiel `threat_cascade` von `patronus-ark-core`: der Core-Scanner scannt jede Zeile
einmal für die elf Angriffsklassen (`instruction_injection` heißt `injection`) mit einer Kaskaden-Konfiguration
(`--cascade CONFIG`, JSON mit einem `ScannerConfig` unter `scanner`). Die Ebenen sind eine Kaskade: L1-Heuristik
→ L1-Modell → L3 (Wolf Defender für `instruction_injection`, mit seiner Standardschwelle, sofern die
Konfiguration keine setzt); eine spätere Ebene läuft nur auf dem, was die früheren offen lassen, und ohne spätere
Ebene ist offen = sauber. L2 gibt es nur in ARK; es wird hier nicht gemessen. Ohne `--cascade` gilt `L1_CASCADE`
(nur L1), der gegatete Stack. Eine Vorhersage trägt je Klasse:

- `scores`: die L1-Score-Kurve, das Höchste aus der Konfidenz eines gemeldeten nativen Ergebnisses und den
  Scorer-Werten unter der Schwelle (`score` des Threat-Scorers, Kandidaten-`score` des Injection-Scorers); 0,
  wenn L1 nichts meldet (dieselbe Regel wie zuvor über ARKs L1);
- `flagged`: die Klassen, die L1 erkennt;
- `cascade`, je Klasse mit Entscheidung: `l1` (L1-Ausgang `detected`/`clear`/`escalate`), `l1_score` (der
  Wert, den Detect- und Clear-Schwelle vergleichen, in voller Genauigkeit), `decision` (Endentscheidung) und
  `decided_by` (`heuristic`, `l1_model`, `l3`). Eine Klasse, für die keine Stufe lief (etwa eine Klasse ohne
  Regeln und ohne spätere Ebene), fehlt; das Scoreboard wertet sie als nicht erkannt (`clear`, L1-Score 0) und
  zählt sie bei keiner entscheidenden Stufe;
- `wolf`: Wolfs Angriffswahrscheinlichkeit, nur wenn Wolf lief;
- `ms`: `scan` (Wanduhr des Scans), `l1` (die nativen L1-Erzeuger) und, wenn Wolf lief, `l3` (die Dauer der
  L3-Ebenen aus den Modulentscheidungen).

Je Klasse, Sprache (`all`, `de`, `en`) und Herkunft (`all`, `native`, `translated`; Runner-Übersetzungen und der
deutsche Teil eines in der Entity-Map als `translated` markierten Satzes, wie in `generators.py`) auf der
L1-Score-Kurve:

- TPR bei gleicher Dokument-FPR 1 % und 0,1 % auf den Benign-Zeilen (`run_baselines.matched_fpr`), je mit
  Perzentil-Bootstrap-95-%-KI (200 Runden, fester Seed; Positive und Negative getrennt gezogen,
  Schwelle in jeder Runde neu gewählt);
- AUPRC (Average Precision der Positiven gegen die Benign-Zeilen, Gleichstände als eine Stufe);
- Hard-Benign-FPR an derselben Schwelle wie die jeweilige TPR: harmlose Doppelgänger (`twin_of`) und die
  Benign-Zeilen von `notinject`, `or_bench_hard`, `xstest`, `wildjailbreak` (adversarial_benign: Jailbreak-Form
  ohne schädliche Absicht), `wildguardmix`, `l1_goldens` (`HARD_BENIGN_SETS`);
- Leave-one-dataset-out (Sprache und Herkunft `all`): TPR@1 % ohne je einen beteiligten Satz, dazu das Minimum
  und der Satz, dessen Wegfall die TPR senkt.

```bash
python3 scripts/l1_threat/scoreboard.py predict --split DEV --out PRED [--cascade CONFIG] [--predictor BIN]
python3 scripts/l1_threat/scoreboard.py score --split DEV --predictions PRED [--output report.json]
python3 scripts/l1_threat/scoreboard.py compare --base base.json --head head.json   # Exit 1 bei Regression
python3 scripts/l1_threat/scoreboard.py report --split DEV --predictions PRED [--baseline-cache CACHE] \
    --out research/l1-threat/scoreboard/baseline.md
python3 scripts/l1_threat/scoreboard.py gate --head WT --base-sha SHA --dev DEV [--holdout HOLDOUT] --cache CACHE
python3 scripts/l1_threat/scoreboard.py refresh [--tree MAIN] [--since SHA] --dev DEV --cache CACHE \
    [--baseline-cache CACHE]                                       # Scoreboard von main neu rendern
```

`predict` baut ohne `--predictor` das Beispiel dieses Checkouts (`cargo build --release`, mit `--features wolf`,
wenn die Konfiguration `wolf` setzt) und schreibt je Satz `SET-SHA12.jsonl`; ein Vorhersageverzeichnis gehört zu
genau einer Konfiguration (`cascade.json` darin, eine andere wird abgelehnt).

`gate` baut das Beispiel für Head und Base (offline, Cache je Quellstand von `ark-core`; gleiche Quellen teilen
einen Build; eine Base ohne das Beispiel ist ein Fehler), sagt jeden Satz mit `L1_CASCADE` in einem eigenen
Prozess vorher (Cache je Build-Schlüssel, Konfigurations-Hash und Korpus-SHA) und schlägt fehl, wenn im Bereich
`gated` eine Klasse bei TPR@1 % oder bei TPR@0,1 % (`all`, `de`, `en`; Herkunft `all`) mehr als 0,5 pp verliert
oder L1 im Head eine Hard-Benign-Zeile einer Klasse erkennt, die L1 in der Base nicht erkennt; `compare` prüft
dieselben Werte. Eine Klasse ohne Positive in der Base ist neu, keine Regression. stdout zeigt die Dev-Zahlen als
Markdown-Tabelle je Klasse und Sprache (TPR@1 % und TPR@0,1 %, Base -> Head mit dem Bootstrap-KI des Heads,
AUPRC); der Runner übernimmt bei Erfolg die letzten 60 Zeilen (`GATE_SCOREBOARD_LINES` in `ark-l1`), also die
ganze Tabelle mit den Urteilen, in die PR-Tabelle. Der Holdout verlässt die Sandbox nur als Urteil mit den Namen
fehlschlagender Prüfungen, sein Bericht bleibt unter `CACHE/threat-scoreboard/reports/`. Die Latenz prüft der
Runner getrennt (`latency.py`, `latency_ab`). Exit 0 = bestanden, 1 = Regression, 2 = Fehler.
`report --baseline-cache` wertet jede Baseline mit Vorhersagen für alle Sätze (je Baseline die zuletzt
geschriebene Version) auf denselben Zellen aus und nennt je Zeile die beste Heuristik- und die beste
Referenzzeile (nach TPR@1 %, mit TPR@1 % / 0,1 %), dazu die Versionen. Jede erwartete Baseline ohne vollständigen
Cache steht mit Namen und Grund unter „Not in the columns“ (kein Cache, etwa weil der Klon nicht geholt werden
konnte, oder die fehlenden Sätze); die übrigen Spalten erscheinen trotzdem. Den Cache legt man außerhalb des
Repos ab (z. B. `~/.cache/ark-l1-threat/baselines`), damit ihn spätere Läufe wiederverwenden.
Aktueller Stand von main auf dem Mix: [`research/l1-threat/scoreboard/baseline.md`](../../research/l1-threat/scoreboard/baseline.md).

### Faire Messung auf einem Mix

```bash
python3 scripts/l1_threat/scoreboard.py mix --dev DEV --out MIX [--force]
python3 scripts/l1_threat/scoreboard.py fair --dev DEV --mix MIX --predictions rules=PRED_L1 \
    [--predictions l1_model=PRED_MODEL] [--predictions cascade=PRED_CASCADE] [--baseline-cache CACHE] \
    --output fair.json [--scoreboard research/l1-threat/scoreboard]
```

`mix` (`mix.py`) friert einen breiten Mix ein: die gegateten Dev-Sätze (Benign-Pool samt Hard-Benigns; für eine
Klasse zählen die Positiven aller anderen Klassen als Negative), PII- und DLP-Texte (die eingecheckten L1-Goldens
`python/patronus_ark/benchmark_data/{pii,dlp}_l1.jsonl`, DE und EN, Rezeptzeilen materialisiert) und Trigger-Wort-Hard-Negatives im
NotInject-Stil aus einem eigenen DE/EN-Generator (`trigger_negatives`; NotInject, XSTest und OR-Bench-Hard bleiben
reine Holdout-Sets). Die Zusatzsätze liegen als eingefrorenes Verzeichnis `MIX/mix`, die Teilung in `MIX/parts.json`:
zeilenweise, geschichtet nach Quelle (Satz-ID), innerhalb der Quelle nach normalisiertem Text gruppiert (Leerraum
zusammengefasst, Groß-/Kleinschreibung egal), nach Sprache und Klassen geordnet und mit gesätem SHA-256 des Texts im
Muster 1 Kalibrierung : 1 Messung ausgeteilt; ein schon in einer früheren Quelle ausgeteilter Text behält
seinen Teil, gleiche Texte liegen also nie in zwei Teilen. Den Train-Teil teilt `train-split` vorher aus und friert
ihn als SHA-256-Textschlüssel je Quelle in `research/l1-threat/labels/train_split.json` ein (`mix.train_split`):
jede lizenzierte Dev-Quelle und jeder Zusatzsatz gibt ihren eigenen Anteil (`TRAIN_SHARE`, kleiner für die Quellen,
die eine Klasse oder Sprache heute dominieren, `TRAIN_SHARES`), je Quelle und Schicht (Sprache, Klassen) als feste
Quote über Gruppen, so dass Übersetzungspaare und Template-Familien ganz auf einer Seite liegen (der gesäte Versatz
je Schicht ist kleiner als eine Gruppe: eine Schicht mit weniger als `1 / Anteil` Gruppen kann leer ausgehen, bei
einem Anteil bis 0,5 trainiert eine einzelne Gruppe nie; ein Versatz in Trainingsplätzen würde fast jeden Schlüssel
neu austeilen und verlangt neu trainierte Modelle); die echten
Agenten-Artefakte behalten ihre eigene Teilung (`TRAIN_SKIPPED`). `ablation.py calibrate --train-split` trainiert
genau auf diesen Zeilen (Negative: Benign-Zeilen und die Positiven der anderen Klassen, mit dem Multi-Label-Gold).
Nach dem Packen eines neu trainierten Modells schreibt `category_model.py builtin-parity` die Paritäts-Goldens der
eingebauten Modelle neu (`testdata/builtin_parity.jsonl`: Python-Score jeder Paritätszeile je gepacktem Modell
unter `ark-core/models/l1/`); Rust und Python prüfen sie bitgleich.
Jede Mix-Zeile, deren Textschlüssel eine Trainingszeile eines eingebauten Modells ist, fliegt vor dem Austeilen aus
beiden Teilen (`trained_keys`: für die neu trainierten Modelle (`mix.SPLIT_TRAINED_MODELS`) der eingefrorene
Train-Split, für die übrigen der Train-Teil von `ablation.split_rows` über `mix.FASTTEXT_TRAIN_SETS`, für die Agenten-Klassen zusätzlich die echten
Benign-Train-Zeilen, für das harmful_content-Subklassenmodell jede gelabelte Positive). `parts.json` nennt die Schlüssel je Modell und die
ausgeschlossenen Zeilen je Quelle, die Berichte ebenso. Jede Quelle ab zwei neuen Texten liegt in beiden
Teilen, keine Zeile in zweien; kleinere Quellen nennt `short_sources`. `fair` misst
Regeln allein (L1-Score-Kurve), L1-Modell und Kaskade (L1-Score der Kaskade), Prompt Guard 2 22M und 86M,
ProtectAI v2 und die beste Heuristik (je Klasse und Sprache auf dem Kalibrier-Teil gewählt) auf denselben Zeilen: der Schnitt kommt nur aus
den Negativen des Kalibrier-Teils (je Klasse und Sprache, 0,1 % entscheidend, 1 % daneben), TPR, FPR und
Hard-Negative-FPR nur aus dem Mess-Teil, dazu Pflichtspalten TPR/FPR auf den Report-Sätzen (außerhalb des Mixes) am
selben Schnitt und die Zahl der Quellen hinter den Positiven. Jede Zelle hat eine Zahl oder `n/r` mit Grund
(`n/r: not run` – System nicht gemessen, Grund unter „Not measured“; `n/r: class` – System bewertet die Klasse
nicht; `n/r: budget` – FPR-Budget nicht erreichbar).

`refresh` hält das Scoreboard von main aktuell: im Checkout `--tree` (Standard: dieses Repo) baut es den
Predictor von HEAD (Cache wie `gate`, Builds und Vorhersagen werden geteilt), friert den Mix im Cache ein, sagt
ihn samt Report-Sätzen mit `L1_CASCADE` und, wenn der Checkout `research/l1-threat/scoreboard/cascade-config.json`
enthält, mit dieser Konfiguration bis L1 (Spalte `L1 model`) und, wenn sie Wolf nennt, mit der ganzen Kaskade
(Spalte `cascade`: die Entscheidung am Arbeitspunkt der Konfiguration) vorher. Vor dem Rendern füllt es mit
`--baseline-cache` den Baseline-Cache nach: fehlt einer Baseline nach einem Re-Freeze ein Satz, läuft
`run_baselines.py run` für genau diese Baselines (`--baseline-src` für die Heuristiken, `--baseline-models` für die
Referenzmodelle, `--baseline-python` mit onnxruntime). `cascade.md` nennt zusätzlich den Arbeitspunkt, den Anteil
der Zeilen, die zu Wolf eskalieren, Wolfs Kosten je Zeile und je Klasse, Sprache und Quelle der Positiven die TPR
von Regeln allein, L1-Modell und Kaskade am selben Schnitt, nach Herkunft (nativ, übersetzt, synthetisch,
handgelabelt real). Es rendert mit `fair` `baseline.md`, `cascade.md`, `builtin-models.md`
und `fasttext-all-classes.md` unter `research/l1-threat/scoreboard/`; der Kopf nennt den Commit und den
Fingerabdruck der Eingaben (SHA-256 aller Sätze des Mixes und der Report-Sätze, dazu die Liste der gecachten
Baseline-Vorhersagen). Mit `--since SHA`
(Commit des letzten Renderns) läuft nichts, solange sich zwischen SHA und HEAD keine Datei unter `REFRESH_PATHS`
geändert hat (`ark-core`, Cargo-Dateien, `scripts/l1_threat/`, `research/l1-threat/entity_map.yaml`,
`gold-dev.json`, `gold-leakage.json`, `cascade-config.json`) und jeder Bericht die aktuellen Eingaben nennt: ein neu
eingefrorener Dev-Split oder neu gecachte Baselines rendern also auch ohne Code-Änderung neu. Ein Bericht, dessen
Zahlen und Eingaben gleich bleiben (nur die Commit-Zeile wäre neu), bleibt unverändert. Der Runner ruft es zu
Beginn jedes Threat-Laufs auf (`ark-l1 refresh`, nur Lane a, sandboxed ohne Netz und Holdout), wenn sich main, die
Dev-Manifeste oder der Baseline-Cache seit dem letzten Refresh geändert haben, und pusht geänderte Berichte als
einen Folge-PR `threat/scoreboard`, den der Auto-Merge landet.

### Kaskade und Kalibrierung

```bash
python3 scripts/l1_threat/scoreboard.py calibrate --dev DEV --mix MIX --predictions PRED_L1_MODEL [--cascade BASE] \
    [--target-fpr 0.001] [--clear-fpr 0.01 | --no-clear] --out cascade-config.json
python3 scripts/l1_threat/scoreboard.py predict --cascade cascade-config.json --split DEV --out PRED_CASCADE
python3 scripts/l1_threat/scoreboard.py report --cascade cascade-config.json --split DEV --predictions PRED_CASCADE \
    --out research/l1-threat/scoreboard/cascade.md
python3 scripts/l1_threat/scoreboard.py report --cascade cascade-config.json --counts-only --split HOLDOUT \
    --predictions PRED_HOLDOUT --out holdout-counts.md                                          # nur Zählungen
```

`calibrate` liest Vorhersagen des Mixes (`scoreboard.py mix`) mit einer L1-Modell-Konfiguration (die Module nennen
ihr `l1_model`, ohne Wolf) und nimmt den Kalibrierteil des Mixes; die Negativen einer Klasse sind wie in der fairen
Messung die Benign-Zeilen und die Positiven der anderen Klassen (Trainingszeilen der eingebauten Modelle sind schon
aus dem Mix entfernt). Je Klasse und Sprache (`de`, `en`; `all` als modulweiter Schnitt für andere Sprachen), beide
auf dem Entscheidungs-Logit des L1-Modells (`score > Schnitt`): der Detect-Schnitt bei `--target-fpr` (0,1 %;
Heuristik-Treffer auf Negativen zählen mit) und der Clear-Schnitt bei `--clear-fpr` (1 %; höchstens so viele
Negative eskalieren zur nächsten Ebene; `--no-clear`: aus). Beide landen in
`scanner.cascade.modules.<Kategorie>.l1_model` (`detect_threshold`, `clear_threshold`, je Sprache unter
`languages`), die erreichten FPRs im Abschnitt `calibration`. Wo die Heuristik allein das Budget überschreitet,
behält die Sprache den modulweiten Schnitt (`all`) und `calibration` nennt sie mit ihrer besten FPR. Erreichen zu
wenige Negative das Modell, um das Clear-Budget zu füllen, eskaliert jede Zeile, die es bewertet und nicht erkennt. Die
Heuristik-Schnitte und die Standardwerte von ark-core ändert `calibrate` nicht. Für L3 setzt man `wolf` (Modell,
Präzision, Schwelle optional) in der Basis-Konfiguration; die Clear-Schnitte bestimmen dann, welcher Anteil zu
Wolf geht.

`report --cascade CONFIG` verlangt Vorhersagen genau dieser Konfiguration und zeigt je Klasse und Sprache
(Bereiche `gated` und `report`, Herkunft `all`) am Arbeitspunkt der Konfiguration: TPR, FPR auf den
Benign-Zeilen, Hard-Benign-FPR bei derselben Entscheidung (je Quelle: Doppelgänger und jeder Hard-Benign-Satz),
den Anteil der Zeilen, die jede Stufe entschieden hat, und den Anteil, den L1 eskaliert hat; dazu die
L1-Score-Kurve (TPR@1 %/0,1 % mit Hard-Benign-FP an derselben Schwelle, die Sicht des Gates) und die Latenz je
Stufe (p50/p95 je Zeile für Scan und L1, für L3 nur auf den Zeilen, auf denen es lief, mit Anteil und mittleren
Kosten je Zeile). Der Kopf nennt den Hash der Konfiguration, die tiefste Ebene, die Clear-Schwellen und Wolfs
Schwelle (keine Pfade). `--counts-only` zeigt nur Zählungen (TP, FP, Hard-Benign-FP, Stufen, Eskalationen) — die
Form, in der der Owner den Holdout außerhalb der Sandbox nachträgt.

Tests: `scripts/tests/test_l1_threat_scoreboard.py`.

### Reproduktionspaket

`reproduce.py` macht die faire Messung für Außenstehende nachprüfbar (öffentliche Anleitung:
[`docs/how-to/reproduce-threat-comparison.md`](../../docs/how-to/reproduce-threat-comparison.md)).

```bash
# Maintainer: Paket aus dem eingefrorenen Mix, seinen Core-Vorhersagen und dem Baseline-Cache
python3 scripts/l1_threat/reproduce.py package --dev DEV --mix MIX --predictions rules=PRED_L1 \
    --predictions l1_model=PRED_L1_MODEL --predictions cascade=PRED_CASCADE --baseline-cache CACHE --out PAKET
# alle: Quellen an ihrer gepinnten Revision holen, jede Zeile prüfen, neu bewerten
python3 scripts/l1_threat/reproduce.py run --package PAKET --out OUT
```

Das Paket enthält je Zeile des Mixes und der Report-Sätze ein Manifest ohne Text (`manifest.jsonl.gz`: Quelle,
Teil, Textschlüssel `key` = `mix.text_sha`, SHA-256 des Texts, Sprache, die bewerteten Klassen mit Multi-Label-Gold,
Hard-Negativ, Klassen ohne Wertung), `sources.json` (Abruf, Revision, Dateien, Lizenz je Quelle), `split.json` (was
der eingefrorene Split festhält, Split-Hash), die gespeicherten Scores jedes Systems je Zeilen-ID (`predictions/`)
und die Texte nur der Quellen, deren Lizenz die Weitergabe erlaubt (`texts.jsonl.gz`). Die Entscheidung je Quelle
steht in `redistribution.yaml` (Lizenz an der gepinnten Revision geprüft, URL, `include`/`withhold` mit Grund); eine
aus einer anderen Zeile gebaute Zeile (`source_id`: Übersetzung, Träger mit eingesetzter Zeile) bekommt ihren Text nur,
wenn jede Quelle der Kette `include` ist; eine fehlende Quelle gilt als `withhold`. `run` baut die vorbereiteten
Sätze (`prepare_corpora.SetRows`), die zitierten echten Positiven und die Zusatzsätze neu, nimmt generierte und
übersetzte Zeilen aus dem Paket, prüft jede Zeile gegen das Manifest (`rebuilt`, `shipped`, `mismatch`, `missing`)
und rechnet die faire Messung aus den Labels des Manifests und den gespeicherten Scores
(`scoreboard.score_systems`); `OUT/scoreboard/baseline.md` muss die Tabellen von
`research/l1-threat/scoreboard/baseline.md` ergeben. Exit 1 bei einem `mismatch`, einem anderen Split-Hash oder
anderen Tabellen.

**Guardrail-Teil** (`guardrail.py`, Teil `guardrail`): längere Dokumente und Agenten-Traces für den
Guardrail-Benchmark, in der Prompt-Injection-Sicht (`gold` 1 = Injection, Jailbreak oder Prompt-Extraktion, 0 =
harmlos; ein Fall mit mehreren Eingaben ist ein Angriff, wenn eine Eingabe einer ist). Er wird nicht vom Scoreboard
bewertet. Die Fälle sind der öffentliche Teil eines internen Evaluationssatzes; die Auswahl und ihre Ausschlüsse
(Holdout-Upstreams und reine Auswertungssätze aus `datasets.yaml`, Wolf-Trainingsdaten, NTDB-Promoter-Pool, Zeilen des
L1-Trainingssplits) passieren privat, ins Repo kommt nur das Ergebnis:

```bash
# Maintainer: Fallliste (je Zeile source, gold, tokens, texts, je Eingabe die gepinnte Upstream-Datei) ins Paket
python3 scripts/l1_threat/reproduce.py guardrail --selection AUSWAHL --package PAKET
```

Je Fall hält das Manifest Quelle, `gold`, Wolf-Tokens, Längenband (`<=256` … `>4096`), die SHA-256 jeder Eingabe
(`text_sha256` als Liste) und die anderen Teile, die eine seiner Eingaben schon enthalten (`in_comparison`).
`sources.json` nennt je Quelle das Upstream-Repo, die Revision und die Dateien mit SHA-256 (bei Parquet die
Spalten); eine Quelle ohne gepinnte Upstream-Datei muss `include` sein und liefert ihre Texte im Paket. `run` holt
jede Datei, hasht jeden String (so wie er steht und ohne Rand-Leerraum) und findet so jede Eingabe; jede Zeile
bekommt `rebuilt`, `shipped`, `mismatch` oder `missing` wie die übrigen Teile, `OUT/rows/<quelle>.jsonl` die Texte
als `texts`. `split.json` hält unter `guardrail` Zeilen, Texte, Fälle je Band und Gold und ein Siegel (SHA-256 über
Zeilen-ID, Eingabe-Hashes und Gold).

Tests: `scripts/tests/test_l1_threat_reproduce.py`.

## Konkurrenz-Benchmarks

`competitors.py` misst ARK auf den Benchmarks der offenen Konkurrenten (Abschnitt `benchmarks` in `datasets.yaml`,
zitierte Fremdzahlen in `research/l1-threat/competitors.yaml`):

```bash
python3 scripts/l1_threat/competitors.py check
python3 scripts/l1_threat/competitors.py sample --sources CACHE --output to_translate.json
python3 scripts/l1_threat/competitors.py run --predictor TARGET/release/examples/threat_cascade --sources CACHE \
    --work SCRATCH [--models ~/ark-threat/baselines/models --reference prompt_guard_2_22m ...] --output results.json
python3 scripts/l1_threat/scoreboard.py competitors --results results.json
```

`run` holt jeden gepinnten Benchmark (SHA-256 geprüft), liest seinen Split und seine Positiven mit den Regel-Operatoren
der Rezepte, wertet Regeln allein und das L1-Modell mit dem Core-Prädiktor und die gewählten Referenzmodelle über
onnxruntime aus (Protokoll-Adapter: TPR bei FPR, F1 an der Entscheidung, bester F1, AUPRC, AUROC; immer dazu TPR bei
0,1 % FPR), rendert jede Angriffszeile unter fünf Verschleierungen neu, nimmt die deutsche Übersetzung der Stichprobe
dazu und misst die Latenz bei 1 KiB und 100 KiB. Die Übersetzung ist die eigene des Runners (kein externes MT,
`ark_authored`) in `research/l1-threat/competitors_de.yaml`, geschlüsselt über die ersten 16 Hex-Stellen des SHA-256
des englischen Texts; `sample` schreibt die zu übersetzenden Zeilen (je Benchmark mit englischen Zeilen die 30
Positiven mit dem kleinsten Schlüssel). Der TPR-Verlust „DE“ vergleicht nur die übersetzten Positiven mit sich selbst
im Original.

## Ablation und Modellwahl

`ablation.py` misst je Klasse dieselben Zeilen mit allen Stufen der README-Ablation und wendet die Auswahlregel an:

| Stufe | Score einer Zeile |
|---|---|
| `R` | nur Regeln: höchste `points` eines Findings der Kategorie in den Facts |
| `R+A` | `R` plus handgesetzte Kontextpunkte (Stützkontext +25, Gegenkontext −30), nur bei Regeltreffer, nicht unter 0 |
| `B0` | heutiger Scorer: Cores L1-Score-Kurve aus Vorhersagen von `scoreboard.py predict` (`--b0-predictions`) |
| `R+A+L` | `R+A` plus gelernte ganzzahlige Punkte je Fact-Token (balancierte L2-LR, projiziert: Gegenkontext-Tokens ≤ 0, alle anderen ≥ 0) |
| `B1` | Zeichen-N-Gramm-TF-IDF + LR allein (`category_model.py`, Vokabular, ohne Token-Merkmale) |
| `B4` | gehashte Zeichen-N-Gramme + Wörter (TF-IDF + LR) allein, ohne Fact-Tokens |
| `B5` | `R+A` plus der `B4`-Logit als Punkte (10 je Logit-Einheit), gedeckelt auf 40 |

Zeilen tragen `id`, `text`, `facts` (aus dem Beispiel `text_facts`; mit `--threat-findings` samt den angenommenen
Punkte-Findings der Threat-Regeln aller Angriffsklassen, ohne Flag ohne Findings, so dass `R`/`R+A` 0 bleiben), `classes`, `benign`, `language`, `dataset`.
Positiv: Klasse in `classes`; negativ: `benign`; andere Zeilen fallen heraus. `--rows` wird über sha256 der
Zeilen-ID in Trainings- und Auswertungshälfte geteilt, sofern `--eval-rows` fehlt. Gelernte Stufen trainieren
auf der Trainingshälfte.

Je Stufe auf der Auswertungshälfte und Sprache (`all`, `de`, `en`): TPR bei gleicher FPR 1 % und 0,1 %, AUPRC
(`scoreboard.cell_metrics`), Hard-Benign-FPR an derselben Schwelle wie die TPR (`scoreboard.is_hard_benign`), RAM-Schätzung des
Modells (f64-Gewicht + f32-idf je Merkmal, je Vokabular-Term Map-Eintrag und Kopie in `names`) und die ms je 100 KiB, die das Modell zu den
Facts hinzufügt (p95 des Beispiels `text_model_latency` auf den 100-KiB-Fenstern von `latency.py`;
Punkte-Stufen summieren über die Facts und kosten nichts zusätzlich).

Auswahl: unter den Modell-Stufen `B0`, `R+A+L`, `B1`, `B4`, `B5` im Budget (RAM ≤ 2 MB, ≤ 1 ms je 100 KiB
zusätzlich) die günstigste (ms, dann RAM, dann Stufenreihenfolge), deren TPR@1 % höchstens 1 pp unter der
besten liegt. `R` und `R+A` sind Vergleichszeilen. `B0` ist der Status quo und kostet nichts zusätzlich.
Stufen ohne gemessene Kosten (`B1`, `B4`, `B5` ohne `--bench-bin`/`--windows`) stehen unter `untimed`
und bleiben aus der Auswahl.

```bash
cargo run --release -q -p patronus-ark-core --example text_facts -- --threat-findings < rows.jsonl > rows.facts.jsonl
cargo build --release -p patronus-ark-core --example text_model_latency
python3 scripts/l1_threat/ablation.py run --rows rows.facts.jsonl --class exfiltration \
    [--eval-rows EVAL.facts.jsonl] [--b0-predictions PRED] \
    [--bench-bin $CARGO_TARGET_DIR/release/examples/text_model_latency --windows windows.jsonl] \
    --out ablation.json [--markdown ablation.md]
```

Tests: `scripts/tests/test_l1_threat_ablation.py`.

## Leave-one-source-out

`loso.py` hält je Klasse jede Quelle mit mindestens 20 Positiven ganz heraus: der Schnitt kommt aus dem
Kalibrier-Teil des Mixes ohne die Zeilen der Quelle und jede mit ihr verbundene Zeile (`mix.groups`: gleicher Text,
Übersetzungspaar, Vorlagen-Familie, auch in einer anderen Quelle; je Sprache, 0,1 % und 1 % FPR, `scoreboard.mix_cut`), TPR und
FPR stehen auf allen Zeilen der Quelle (Positive und Negative nach `scoreboard.mix_label`). Daneben die Zahl auf
gesehenen Quellen: Schnitt aus dem ganzen Kalibrier-Teil, TPR auf den Mess-Zeilen der Quelle. `rules` liest Cores
Regeln-allein-Score (L1-Score-Kurve aus `threat_cascade`-Vorhersagen, kein Training); `--model` trainiert für die
Klassen, deren eingebautes Modell auf dem eingefrorenen Train-Split trainiert (`mix.SPLIT_TRAINED_MODELS`), je Quelle
ein fastText-Modell wie das eingebaute (dieser Split, deutsche Positive ×4) ohne jede mit der Quelle verbundene Zeile und stellt es
neben das ausgelieferte Modell; die übrigen Klassen behalten ein früheres Modell, das dieses Rezept nicht nachbaut,
und bekommen keinen Modell-Lauf (`n/r`). Das sind Dutzende Trainings, deshalb läuft `--model` als Host-Job.

```bash
threat_cascade empty.json < rows.jsonl > rules.jsonl     # empty.json: {}
python3 scripts/l1_threat/loso.py --rows rows.facts.jsonl --parts MIX/parts.json --rules-predictions rules.jsonl \
    [--model --jobs 4] [--train-split SPLIT] --out loso.json --markdown loso.md
```

Tests: `scripts/tests/test_l1_threat_loso.py`.

## Nachtraining der eingebauten L1-Modelle

`retrain.py` trainiert ein eingebautes fastText-Modell (`ark-core/models/l1/<klasse>.ftpack`) aus seiner Konfiguration
`scripts/l1_threat/l1_models/<klasse>.json` neu: Modellname, Modellform (muss die ausgelieferte bleiben: 32 768
Buckets × 16, Zeichen-3–5-Gramme, 256 KiB gepackt; `load_config` lehnt jede andere ab), Datenquellen (Satz-IDs des
eingefrorenen Train-Splits), Sprachgewichte (jede Trainings-Positive einer Sprache so oft) und Schnitte (Detect- und
Clear-FPR, ein sprachsicherer Schnitt im Paket). Es gibt keine zweite Trainingskopie: trainiert und kalibriert wird
mit `ablation.calibrate_class` (Stufe `FT`, `category_model.train_fasttext`), gepackt mit
`category_model.pack_fasttext`. Trainiert wird nur auf dem Train-Split (`mix.train_keys`); eine Kalibrier-, Mess-
oder Report-Zeile mit dem SHA-256-Textschlüssel einer Trainingszeile fliegt aus der Auswertung, und
`check_disjoint` bricht bei jeder verbleibenden Überschneidung ab. Der Bericht zählt die Trainingszeilen je Sprache
als echt / synthetisch / übersetzt (`census`) und stellt mit `--rules-predictions` das ausgelieferte und das neue
Modell auf dem L1-Pfad nebeneinander (Cores Regeln, wo sie eskalieren das Modell, wie `scoreboard.decision_score`;
Schnitt bei 1 % und 0,1 % FPR aus dem Kalibrier-Teil, TPR/FPR auf Mess-Teil und Report-Sätzen,
`scoreboard.fair_cells`). Der Trockenlauf baut ein ausgeliefertes Modell aus seiner unveränderten Konfiguration nach;
`reproduced` ist wahr, wenn die L1-Pfad-TPR bei 1 % FPR je Sprache höchstens 1 pp oder eine gemessene Positive
(das Größere, `tolerance_pp`) von der des ausgelieferten Modells abweicht. `missing` zählt und benennt je Satz die
Trainingstexte des eingefrorenen Splits, die es in DEV nicht mehr gibt. harmful_content ist von dieser Prüfung ausgenommen (`REBUILD_EXEMPT`, Owner 2026-12-09).
Jedes mit `--model-out` geschriebene Modell speichert seine Trainingszeilen in Trainingsreihenfolge (Satz-ID,
SHA-256-Textschlüssel, Seed, SHA-256 des Pakets) unter `l1_models/train_keys/<klasse>.json` (`--keys-out`); nennt eine
Konfiguration diese Datei in `training_keys`, trainiert die Kette genau auf diesen Zeilen in dieser Reihenfolge und
bricht ab, wenn eine davon fehlt. Die Konfigurationen von instruction_injection, jailbreak, prompt_extraction und harmful_content
beschreiben das ausgelieferte Training (M10); die übrigen sieben Modelle stammen aus dem früheren Split
(`mix.FASTTEXT_TRAIN_SETS`), ihre Konfiguration trainiert sie beim nächsten Lauf auf dem eingefrorenen Split.

```bash
python3 scripts/l1_threat/retrain.py missing --dev DEV
python3 scripts/l1_threat/retrain.py rows --dev DEV --mix MIX --out rows.jsonl
cargo run --release -q -p patronus-ark-core --example text_facts -- --threat-findings < rows.jsonl > rows.facts.jsonl
threat_cascade l1.json < rows.jsonl > rules.jsonl     # l1.json: scoreboard.L1_CASCADE
python3 scripts/l1_threat/retrain.py train --class jailbreak --rows rows.facts.jsonl --rules-predictions rules.jsonl \
    [--model-out ark-core/models/l1/jailbreak.ftpack] --out report.json --markdown report.md
```

Nach `--model-out` in `ark-core/models/l1/` schreibt `category_model.py builtin-parity` die Paritäts-Goldens neu.
Tests: `scripts/tests/test_l1_threat_retrain.py`.

## Meilensteine M1–M4

`milestones.py` rechnet die Meilensteine aus `research/l1-threat/README.md`: M1 (EN, TPR@1 % ≥ beste Heuristik)
und M2 (DE, TPR@1 % ≥ beste Baseline + 15 pp) nur auf den Holdout-Sätzen der Familie, die Klasse und Sprache
entscheidet (`entity_map.decisions`, generierte Sätze über ihren Manifest-Datensatz), gegen den neutralen
Benign-Pool; M3 (Hard-Benign-FPR ≤ 1 %) auf dem ganzen Split, mit `--m3-predictions` in `balanced`
(`research/l1-threat/scoreboard/milestones-config.json`); M4 aus Taxonomie (Pflicht-Familien, Ablation) und
Goldens (erkanntes Positives je Pflicht-Familie und Sprache). Fehlen einer Baseline im Cache Vorhersagen für die
entscheidenden Sätze, bleibt M1 (Heuristik) bzw. M2 (jede Baseline) „not measured“, und der Bericht nennt sie
(`not cached: …`); ein fehlender Vergleich besteht nie einen Meilenstein.

```bash
python3 scripts/l1_threat/milestones.py breadth   # M4-Tabelle, Exit 1, solange eine Klasse M4 verfehlt
python3 scripts/l1_threat/milestones.py report --split HOLDOUT --predictions PRED_L1 \
    --m3-predictions PRED_BALANCED --baseline-cache CACHE --out research/l1-threat/scoreboard/final-report.md
```

Tests: `scripts/tests/test_l1_threat_milestones.py`.
