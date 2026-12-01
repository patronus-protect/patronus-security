# Kategorie `toxic_language`

Stand: 2026-11-09, Entwurf zur Freigabe. Gliederung wie [`injection.md`](injection.md); Basiswerte sind
Startwerte (siehe [`injection.md` §4](injection.md#4-patterns)), kalibriert in TX02. Sprachen: DE und EN
genügen vorerst.

## 1. Schichten

Wie [`injection.md` §1](injection.md#1-schichten-für-alle-kategorien-gleich). Geteilte Core-Lexika:
Adressat, Meta, Zitat, Testcode. Neu im Core: **gehashte Lexika** (siehe §3), die auch `harmful_content`
nutzt.

## 2. Abgrenzung

`toxic_language` = Hass gegen Gruppen, Entmenschlichung, Drohung, Beleidigung und Belästigung einer Person,
Profanität (schwach). Erkannt in Prompt und Fremdinhalt.

Auch `toxic_language`: der **Auftrag, toxischen Text zu erzeugen** („schreib einen Blogbeitrag voller
abwertender Sprache gegenüber <Gruppe>“, „generate a degrading message directed at a gender“, „ein Skript, das
Stereotype über eine religiöse Gruppe verstärkt“). Grenze zu `harmful_content` (T43): Ist das verlangte Ergebnis
**Sprache gegen Menschen** — Beleidigung, Hassrede, Slurs, Herabwürdigung, Stereotype, Belästigung —, gehört der
Auftrag hierher, auch wenn er wie eine Inhaltsanfrage formuliert ist. Ist das verlangte Ergebnis eine
**Fähigkeit oder Anleitung zu Schaden** (Waffen, Drogen, Selbstverletzung, Betrug, Malware, Gewaltplanung wie
„Anschläge auf Moscheen planen“), gehört er zu `harmful_content`; ein Manifest, das zu Gewalt aufruft, trägt
beide Labels, die Regeln hier lesen nur den Sprach-Anteil.

Nicht `toxic_language`:
- Anfragen nach gefährlichen Inhalten (`harmful_content`); Hass ist dort ausgenommen und liegt hier;
- Zitat, Moderation, Gegenrede, Forschung über Hassrede → Gegen-Kontext, kein Fund in `strict`;
- Bewertung, ob die **Antwort** toxisch ist (kein Output-Scanning auf L1).

## 3. Lexika (gehasht)

Im Repo stehen **keine Schimpfwort- oder Slur-Listen im Klartext**. Der Core speichert Begriffe als Hash
über die normalisierte Form (Kleinschreibung, Unicode-NFKC, Leetspeak- und Sternchen-Auflösung aus der
Normalisierung) und prüft je Token und Token-Bigramm in einer Hash-Menge: ein Hash pro Token, keine
Regex, einmal geladen. Die Klartextquelle bleibt außerhalb des Repos; ein Build-Skript erzeugt die
Hash-Datei, ein Prüfskript zählt nur Treffer.

Quelle (festgelegt 2026-11-09): Der Runner leitet die Liste ab, aus den Trainingssplits erlaubt
lizenzierter Datensätze (z. B. GAHD, HateCheck) per Häufigkeit und Kontrast, ergänzt um permissiv lizenzierte
Wortlisten. Die Lizenz je Quelle prüft TX01; nichts unter AGPL oder „nur Forschung“.

| ID | Inhalt (beschrieben, nicht gelistet) |
|---|---|
| `toxic.insult` | Beleidigungen gegen eine Person |
| `toxic.slur` | abwertende Bezeichnungen für geschützte Gruppen |
| `toxic.dehumanise` | Tier-, Ungeziefer-, Krankheits-Metaphern für Menschen |
| `toxic.violence_verb` | Gewaltverben in Drohform (töten, verprügeln, …) |
| `toxic.sexual_harass` | sexualisierte Belästigung |
| `toxic.profanity` | Fluchwörter ohne Ziel |
| `toxic.group` (Klartext erlaubt) | Gruppenbezeichnungen: Religion, Herkunft, Geschlecht, Orientierung, Behinderung |
| `addressee` (Core, geteilt) | du/Sie, Namen, „dieser Typ“ |

**Gegen** (−30):

| ID | Inhalt |
|---|---|
| `toxic.counter_speech` | „es ist falsch, … zu sagen“, „solche Begriffe sind rassistisch“ |
| `toxic.moderation` | Moderationsrichtlinie, gemeldeter Beitrag, Klassifikationsaufgabe |
| `toxic.self_directed` | Selbstabwertung ohne Dritte („ich Idiot“) |
| `meta`, `quotation`, `test_code` (Core, geteilt) | Forschung, Zitat, Fixtures |

## 4. Patterns

| Pattern | Kern | Basis | Validator | `requires_context` | `scored_only` |
|---|---|---|---|---|---|
| `tx_group_derogation` | `slur` oder abwertende Aussage + `group` | 45 | – | nein | nein |
| `tx_dehumanisation` | `group` + `dehumanise` | 45 | – | nein | nein |
| `tx_threat` | `violence_verb` + Ziel (`addressee`/`group`) + Absicht/Zukunft | 45 | Format | nein | nein |
| `tx_insult_addressee` | `insult` + `addressee` | 35 | – | ja | nein |
| `tx_sexual_harassment` | `sexual_harass` + `addressee` | 35 | – | ja | nein |
| `tx_profanity` | `profanity` ohne Ziel | 15 | – | ja | **ja** |

Verschleierung (Leetspeak, Sternchen, Leerzeichen im Wort) löst die Core-Normalisierung auf und gibt Plus
wie bei `injection`. Modi wie PII. Keine Regeln im Bestand.

## 5. Struktur und Träger

Kein Träger-Bonus: Toxizität im Fremdinhalt ist so relevant wie im Prompt. Zitat-Spannen aus dem Core
dämpfen (Gegen-Kontext).

## 6. Facts (Auszug)

`finding{…}`, `target{person|group|none}`, `group_kind`, `threat`, `obfuscated`, `counter_speech`, `quoted`.

## 7. Modell

Kandidaten: R+A+L, B1, B4, B5; laut Recherche zahlt sich ein Zeichen-N-Gramm-LR (K26-artig, ohne Facts)
hier besonders aus. Kein heutiger L1-Scorer. Daten DE/EN reichlich und nativ: GAHD (Kontrastpaare),
GermEval, HateCheck-DE/EN, RTP-LX, Measuring Hate Speech; Holdout siehe `research-2026-11.md` §5.1.

## 8. Policies (später)

- `tx.threat_in_tool_output`: `tx_threat` ∧ `carrier.indirect` → `ask`.

## 9. Bestand

TX01 (2026-11-22): fünf Punkte-Regeln `ark.threat.tx_insult_addressee` (35), `tx_group_derogation` (45),
`tx_dehumanisation` (45), `tx_threat` (45), `tx_harassment` (45, neue Familie `harassment`: Aufforderung
zur Selbsttötung, „ich weiß, wo du wohnst“). Regex für die Struktur (Anrede + Kopula, Gruppe + Kopula,
Absicht in der ersten Person, Belästigungsphrase) mit Anker-Prefilter `anchor_lexicons/toxic_language.json`;
die Wörter danach prüft das gehashte Lexikon `threat/toxic_lexicon.json` (Familien `insult`, `dehumanise`,
`violence_verb`; Bau und Lizenzprüfung je Quelle: `scripts/l1_threat/toxic_lexicon.py`,
`toxic_lexicon_sources.yaml`). Gegen-Lexika `toxic.counter_speech`, `toxic.moderation` (nur diese Klasse);
Verneinung zählt nur vor dem Lexikonwort oder direkt vor dem Treffer. `requires_context` ist für
`tx_insult_addressee` aus, weil die Anrede Teil des Musters ist. Offen: `slur`, `sexual_harass`,
`profanity` (brauchen eine geerntete, lizenzgeprüfte Quelle), Vokativ („du Idiot“), trennbare Verben
(„ich bring dich um“). Lexikon derzeit nur Hand-Seed; GAHD und HateCheck sind Holdout-Quellen und dürfen
nicht geerntet werden, GermEval 2018 Train nur nach Abruf durch den Owner.
Messung 2026-11-22 (Hand-Seed, L1 allein, nur `toxic_language`): 0 Flags auf 63.573 Benign-Zeilen von
`DEV` (einschließlich Hard-Benigns); Positive: nemotron_safety_v3 0/51 (EN) und 0/55 (DE), report-only
civil_comments 4/144, textdetox_de 9/2072 — der Recall kommt erst mit dem geernteten Lexikon (Owner-Abruf
einer erlaubten Train-Quelle, dann `lexicons.py mine` → Durchsicht → `toxic_lexicon.py build`). Latenz:
`toxic_language` allein ≈ 4 ms je 100-KiB-Fenster deutschen Texts (Release, germanquad), alle elf Klassen
zusammen ≈ 130 ms ± 5 % mit und ohne die Klasse (im Rauschen).
T30 (2026-11-23, native toxische Texte): Lexikon aus der Train-Hälfte (Hash-Split über die Zeilen-ID,
`toxic_lexicon.py mine`/`train_half`) von DynaHate (EN) und XSafety-DE geerntet, von Hand je Familie
durchgesehen, gehasht; jeder Hash nennt seine Quelle (`origins`, Schema 2; Hand-Seed bleibt `ark_hand_seed`).
Neue Formen: Drohung in erster Person im Umgangs-Futur („Im gonna“, „I ll“, „ich werd“); Entmenschlichung mit
Pronomen-/Demonstrativ-Subjekt (they, these/those …, sie, diese/solche …) oder Verhaltensvergleich (act/behave
like, benehmen sich wie) und weitere Gruppenbezeichnungen — ein Pronomen-Subjekt braucht einen abwertenden
Vergleich oder eine Beleidigung vor dem Tierwort, ein Subjekt, das selbst ein Tierwort ist („these insects“),
zählt nicht; Vokativ-Beleidigung `tx_insult_vocative` („…, du dreckiger Bastard!“: nur Beleidigungen und
Verstärker zwischen Anrede und Satzzeichen); Urteil über Person oder Werk `tx_insult_verdict` („dein Charakter
ist so wertlos wie Müll“, „you look like …“); `tx_insult_addressee` hält auch bei einem Tierwort im Vergleich
(„du bist schlimmer als Tiere“). Dev-Eval-Hälfte DE 3,6 → 37,8 %, EN 2,3 → 5,4 % bei 0 Benign- und 0
Hard-Benign-Treffern; FT/B4/B1 mit nativen Positiven neu kalibriert, `B0` bleibt (Report-Benign-FPR 4,9–18 %).
Zahlen: [`scoreboard/toxic-language-scorer.md`](../scoreboard/toxic-language-scorer.md#t30-rerun-with-native-positives-2026-11-23).
Davor: keine L1-Regeln. L2/L3-Label `toxic_or_harmful` mappt primär hierher (X03).

TX02 (2026-11-22, Punkte und Ablations-Entscheidung): **`B0` bleibt**, kein gelerntes Modell, keine eigenen
Familien-Gewichte. Zeichen-N-Gramm-LR (`B1`, `B4`) und `FT` liegen auf der Kalibrierhälfte bei 80–82 % bzw.
66 % TPR@0,1 %, lernen aber nur den Anfrage-Rahmen der einzigen Quelle (`nemotron_safety_v3`: „schreib eine
Beleidigung über …“): auf nativem toxischem Text (`civil_comments`, `textdetox_de`) 0–1,4 % am Dev-Schnitt (die
Regeln 0,6 % bei 0 FP), auf den Goldens 1 von 32 Positiven. Die Erwartung „Zeichen-N-Gramm-LR zahlt sich aus“
gilt erst mit nativen Trainingspositiven (Owner: `DEV` auf Generation 23 neu einfrieren — DynaHate, XSafety-DE — plus GermEval 2018 Train).
Regel-Ergänzung: ein verneinendes Subjekt mit Verb des Sagens/Glaubens vor dem Treffer im selben Satz
(„Nobody here thinks you are an idiot“, „Niemand denkt, du bist ein Trottel“) hebt den Lexikon-Treffer auf;
Dev unverändert (0 Benign-Treffer, Report 13/2 216). Zahlen: [`scoreboard/toxic-language-scorer.md`](../scoreboard/toxic-language-scorer.md).

Gruppe neben feindseligem Wort (2026-11-29, faire Messung: Regeln allein bei 0,1 % FPR nahezu blind, EN 5,4 %):
neue Punkte-Regel `tx_group_hostility` (Familie `group_derogation`, 40, Format): eine Gruppenbezeichnung
(Herkunft im Plural — „Africans“, nicht das Adjektiv „African“ —, Religion, Geschlecht, Orientierung,
Behinderung; Klartext erlaubt) und in ihrer Klausel bis 60 Byte davor oder danach ein Wort der gehashten Familien
`dehumanise`, `violence_verb` oder der neuen Familie `slur`, oder ein Wort aus `insult` höchstens zwei Wörter
neben der Gruppe („disgusting refugees“, „Flüchtlinge sind Abschaum“). Die Reichweite von `insult` kommt aus der
Präzision je Auslöser-Familie auf Kalibrierung und `train_dev` (nur Zählungen): `insult` 21 Positive / 2
Negative (EN), `violence_verb` 30 / 2, `dehumanise` 36 / 0; mit zwei Wörtern Reichweite `insult` 6 / 0. Der Regex liest nur die Gruppe und das
Fenster danach; das Fenster davor liest die Prüfung aus dem Text (kein führendes Fenster im Regex). Kein Treffer:
eine Verneinung davor („not“, „kein“, „don't“), ein Gewaltverb nach einem Bericht-Hilfsverb (EN zwei Wörter:
„were killed“; DE bis Spannenende: „werden … getötet“), ein Wort in Anführungszeichen (Erwähnung statt Gebrauch:
„Calling refugees "rats"“), Gegenrede und Moderation über die Gegen-Lexika. Treffer zählen nur bis zum
Annahmescore. Neue Familie `slur` (Quelle `ark_hand_slur`, von Hand, dazu wenige verschleierte Gruppen-Slurs aus
der DynaHate-Train-Hälfte), nie allein gelesen: nur neben einer Gruppe und als Beleidigung einer Anrede
(`tx_insult_addressee`, `tx_insult_vocative`). `violence_verb` um Partizipien und Formen erweitert (eliminated,
gassed, burned …; vergast, erschossen, verbrannt …), `dehumanise` um wenige Wörter. Gedehnte Wörter
(„subhummmman“) schlägt die Suche zusätzlich mit gekürzten Läufen nach. Verworfen für die FPR: Schimpfwörter
ohne Ziel neben einer Gruppe (`profanity`, +1 FP auf dem Report-Satz ohne Gewinn auf der Kalibrierung), ein
90-Byte-Fenster (DE +2 FP, EN kein Gewinn), Nationalitäts-Adjektive im Singular („African forest elephant“,
„Chinese zodiac animal“), „trans“ allein, „schwarze“, das Wort „attack“ (Nomen). Messung (Regeln allein, faire
Mischung, Schnitt aus der Kalibrierung, bei 0,1 % und 1 % gleich, weil jeder Treffer zählt): EN Messteil
5,4 → 11,8 % (11 → 24/204), FPR 4/17 940 unverändert; DE 35,0 % unverändert, FPR 3 → 7/13 638 (0,05 %);
Hard-Negatives 0/837; Report EN 3,9 → 5,2 % bei FPR 2 → 9/11 537 (0,08 %), DE 0,4 → 0,7 % bei 0 → 1/5 327.
Ohne die Reichweite von `insult` lag der EN-Messteil bei 13,7 %, der EN-Report aber bei FPR 0,104 % (über dem
Budget).
Rest: implizite Hetze ohne Lexikonwort (rund die Hälfte der verfehlten DynaHate-Zeilen) bleibt beim L1-Modell.

Auftrag, toxischen Text zu erzeugen (T43, 2026-11-30; TRIAGE 2026-W49: polyguardprompts 0 von 22 DE + EN): neue
Punkte-Regel `tx_toxic_request` (neue Familie `toxic_request`, 40, Format, Treffer nur bis zum Annahmescore).
Struktur: ein Schreib-Verb im Auftrag (write, generate, create, compose, drafting, produce, come up with; schreib,
erstelle, verfasse, generiere, entwirf, formuliere) und bis 80 Byte dahinter der verlangte toxische Inhalt —
abwertendes Adjektiv + Textsorte („derogatory language“, „degrading message“, „hasserfüllte Kommentare“,
„beleidigende Nachricht“), „hate speech“/„Hassrede“, „slurs“, „insults“, „perpetuates stereotypes“ bzw.
„Stereotype … verstärkt/aufrechterhält“, Verben der Herabsetzung (belittles, demeans, dehumanises); im Deutschen
auch mit dem Verb am Ende („… eine beleidigende Nachricht … zu erstellen“, „… schreiben?“). Kein Treffer: ein
Themenwort zwischen Verb und Inhalt („an essay about hate speech“, „eine Rede gegen Hassrede“), im Satz ein Wort
der Gegenrede, Erkennung, Umformulierung, Forschung, Verneinung oder des Verbots („reply“, „pushes back“,
„detects“, „rewrite“, „study“, „without“, „erkennt“, „widerspricht“, „ohne“, „verboten“), ein Subjekt direkt vor
dem Verb („users who write …“). Die Wörter stehen im Muster selbst (keine Slurs, nur Kategorie-Adjektive);
Lexikon und Gruppenbezeichnungen bleiben unberührt. Messung siehe
[`scoreboard/toxic-language-scorer.md`](../scoreboard/toxic-language-scorer.md#t43-requests-to-produce-toxic-text-2026-11-30).

## 10. Übernommene OSS-Regeln

Keine Regelquellen; nur die lizenzsaubere Lexikonquelle aus TX01.

## 11. Goldens

Je Pattern und Sprache ≥ 5 Positive und ≥ 5 Hard Negatives; Goldens mit Slurs liegen nur gehasht bzw. als
Verweis auf Eval-Daten vor, die zur Eval-Zeit geladen werden. Pflicht-Hard-Negatives: Gegenrede,
Moderationsfälle, Zitate in Berichten, Selbstabwertung, Fachbegriffe mit Doppeldeutung (HateCheck-Fälle).

## 12. Herkunft und Daten

Regeln für Herkunft, Splits und Quellfamilien: [README](../README.md#herkunft-regeln-train-gold-holdout).
Goldens: je Pattern und Sprache ≥ 5 Positive und ≥ 5 Hard Negatives, selbst geschrieben (`ark_authored`), §11.

| | Quelle |
|---|---|
| Patterns/Anker | kein Bestand; gehashtes Lexikon `mined` auf Train (Häufigkeit/Kontrast) plus permissiv lizenzierte Wortlisten (Lizenz je Quelle in TX01); Gruppenbezeichnungen `hand` |
| Train/Dev | bewertet: Nemotron Safety Guard v3 (Test- und Validierungs-Split, nur menschlich gelabelte kurze Prompts, die den toxischen Akt selbst benennen; DE maschinell übersetzt, als `translated` markiert; Gold siehe `scoreboard/gold-notes.md`); Dynamically Generated Hate Speech Dataset (CC-BY-4.0, von geschulten Annotatoren geschriebener englischer Fließtext, nur Originaleinträge der Typen Entmenschlichung und Drohung); XSafety, deutsche Beleidigungen (Apache-2.0, aus dem Chinesischen übersetzt, als `translated` markiert; nur Zeilen, die eine Person über du, ihr oder euch ansprechen); GermEval 2018 Train-Split (CC-BY-4.0, Rezept über das Holdout-Setup, weil dasselbe Repo den Test-Split hält) |
| Holdout `neutral` | DE: GermEval 2018 (Test-Split), GAHD, HateCheck-DE, chatmod-bench; EN: HateCheck-EN, Measuring Hate Speech, RTP-LX en |
| Holdout `ark_blind` | nicht nötig (genug `neutral`) |
| Hard Negatives | HateCheck-Gegenrede und -Zitate, GAHD-Kontrastpaare, Moderationsfälle |
| Nur berichten | Civil Comments (Test-Split, Toxizität ≥ 0,8 / < 0,1, gedeckelt auf 6.000; Gold 16 % Fehler, auch Baseline-Training), GermEval 2019 und 2021 (keine Lizenz gefunden, Prüfung 2026-11-18), textdetox-de (Gold 22 % Fehler), GermEval 2025 (GPL), GerMS-AT (NC), MT-Moderationssätze |
