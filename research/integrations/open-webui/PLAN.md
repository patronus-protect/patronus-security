# Open WebUI: Patronus-Plugins, Plan v1

Stand 2026-12-08, mit dem Owner abgestimmt. Quellen: Ark Core auf `origin/main`, Open WebUI 0.14.0
(`backend/open_webui/utils/filter.py`, `utils/middleware.py`), Tiger-Guard-Notiz
[`../../l1-threat/am02-tiger-guard.md`](../../l1-threat/am02-tiger-guard.md).

## Ziel und Umfang

- Drei Open-WebUI-Filter, einzeln installierbar: **Security**, **Moderation**, **Privacy**.
- Dünne Adapter um `patronus-ark-core`: keine eigene Erkennung, kein eigenes Modell-Management.
- Lokal auf der CPU, kein Backend, keine externe API.
- Mindestens Open WebUI 0.14: dort läuft `request` vor jedem Modell-Aufruf (auch nach genehmigten
  Tool-Aufrufen) und `outlet` serverseitig, auch für API-Aufrufe.
- Nicht in v1: LM Studio (danach), MCP, Puffern im Stream, gemeinsamer Scan-Durchlauf der Plugins.

## Schritt 0: Core-Vor-PR

1. **Scans in der Schlange:** Das Python-Binding nimmt `lock()` statt `try_lock()` (GIL frei).
   Gleichzeitige Aufrufe warten statt `ScannerBusyError`. Test mit parallelen Aufrufen; den Effekt auf
   die Latenz im PR nennen.
2. **Wheel für Linux arm64** (`ubuntu-24.04-arm` in `core-python.yml`). Sonst scheitert die
   Installation in Docker auf Apple Silicon oder Graviton.
3. **`tiger_guard` in `ScannerConfig`** (`ark-core/python/patronus_ark_core/types.py`).
4. **`redact(text, report)` im Core** statt kopierter Schleifen in README, Beispielen und Plugins.
   Die Beispiele umstellen.
5. **Core-Release mit Tiger Guard**: Voraussetzung für Moderation, **nur nach OK des Owners**.

## Aufbau

```
integrations/open-webui/
  security/   patronus_security.py   README.md  CHANGELOG.md  tests/
  moderation/ patronus_moderation.py README.md  CHANGELOG.md  tests/
  privacy/    patronus_privacy.py    README.md  CHANGELOG.md  tests/
  e2e/        Test in echtem Open WebUI, für alle drei
```

Für jedes Plugin gilt:

- Eine Datei, im Kopf `version` und `requirements: patronus-ark-core>=…`.
- Ein eigener Scanner, gebaut beim ersten Aufruf. Bis die Modelle geladen sind, sieht der Nutzer
  eine Statusmeldung.
- Modelle unter `$DATA_DIR/patronus-models`. Im Offline-Modus `download: never`, Vorab-Download dokumentiert.
- Nur die eigenen Modelle: Privacy keine, Security Wolf + L1-Modelle, Moderation Tiger Guard + L1-Modelle.
- Modus `monitor` / `block` / `redact`. Blocken wirft eine Exception, und Open WebUI zeigt die Meldung.
  Jeder Treffer geht als Hinweis an den Nutzer (`__event_emitter__`) und ins Log.
- Valves: Modus, Kategorien, Schwellen, Ein- und Ausgabe-Prüfung einzeln an und aus, `priority`.
- Reihenfolge der Filter: Privacy → Security → Moderation, so sieht kein Modell echte PII.

## Die drei Plugins

| | `request` (vor jedem Modell-Aufruf) | `outlet` (einmal am Ende) |
|---|---|---|
| **Security**: injection, jailbreak, prompt_extraction, tool_poisoning, exfiltration (Kaskade + Wolf) | nur **neue** Inhalte seit dem letzten Aufruf: Nutzer-Nachricht bei ~0,1 % FPR, Tool- und Datei-Inhalte bei ≤ 1 % FPR; blocken oder melden | – |
| **Moderation**: toxic_language, harmful_content (L1 → Tiger Guard) | Nutzer-Eingabe; blocken oder melden | Antwort prüfen; gespeicherte Nachricht ersetzen oder markieren, Nutzer benachrichtigen |
| **Privacy**: PII und DLP (nur Regeln) | alles schwärzen oder blocken, was reinkommt: Nutzer-Text, Tool-Ergebnisse, RAG-Inhalte | Antwort scannen, gespeicherte Nachricht schwärzen |

- Kein `inlet`: `request` sieht auch den ersten Modell-Aufruf. Ausnahme: Zeigt der E2E-Test, dass
  RAG- oder Datei-Inhalte nicht im `request`-Payload stehen, behält Privacy `inlet`.
- Security merkt sich pro Chat- und Message-ID, bis zu welcher Nachricht es gescannt hat. Pro Runde
  im Tool-Loop scannt es nur, was neu ist; insgesamt O(n).
- Die Cuts für 0,1 % FPR (Detect, Escalate, Wolf) kommen aus den Eval-Daten der Kaskade. Veröffentlicht
  ist nur der Punkt bei 1 %; die strengen Werte werden gemessen und nicht geschätzt.
- Ausgabe nur am Ende (`outlet`), kein `stream`-Hook. `outlet` säubert den Verlauf, Exporte, geteilte
  Chats und den Kontext des nächsten Modell-Aufrufs. Was schon gestreamt wurde, ändert es nicht mehr;
  so steht es in der Doku. Puffern im Stream (Antwort ganz zurückhalten) ist eine spätere Option.
- Wie Tiger Guard auf Modell-Antworten abschneidet, ist noch nicht gemessen. Die Doku sagt das, bis
  es Zahlen gibt.

## Test in echtem Open WebUI (Pflicht)

Ein Plugin ist erst fertig, wenn es in einer laufenden, versionsfest gesetzten Open-WebUI-Instanz
nachweislich funktioniert. Unit-Tests allein reichen nicht.

Zuerst klären:

1. RAG-, Datei- und Wissensbasis-Inhalte stehen im Payload von `request`.
2. `request` greift vor jedem Modell-Aufruf, auch in jeder Runde des Tool-Loops und für
   `/api/chat/completions`.
3. Eine Exception in `request` bricht ab; das Modell bekommt nichts.
4. `outlet` ändert die gespeicherte Nachricht im Web-Chat und läuft auch für API-Aufrufe
   (`ENABLE_API_OUTLET_FILTERS`).

Stand 2026-12-08 aus dem Quellcode von 0.14.0: RAG-Kontext kommt vor `request` in die Nachrichten
(`apply_source_context_to_messages`), Punkt 1 gilt also. `outlet` speichert das Original einer
geänderten Nachricht als `originalContent` in der Datenbank; das steht in der Plugin-Doku. Für
API-Aufrufe ohne gespeicherten Chat ändert `outlet` die Antwort an den Client nicht.

Daraus entsteht in der Doku eine Tabelle: welcher Hook welche Garantie gibt, ob er durchsetzt oder nur
meldet.

Wie getestet wird:

- **Unit-Tests pro Plugin:** `request` und `outlet` direkt mit echten Bodies aufrufen: Tool-Loop,
  mehrere Nachrichten, Modi, Schwellen.
- **E2E:** Open WebUI (fest gesetzte Version) gegen einen kleinen Fake-OpenAI-Server mit Tool-Aufruf
  und RAG-Datei. Die Filter werden über die API installiert, dann werden Web-Chat und API geprüft.
- **CI-Workflow `open-webui.yml`:** Er startet bei Änderungen unter `integrations/open-webui/**` und
  testet gegen 0.14 und die neueste Version.

## Arbeitsweise

- **Lokal**, im Haupt-Checkout ohne Worktree: Code und Unit-Tests. Den Debug-Ordner klein halten
  (im Scratchpad, nach jedem Schritt aufräumen), wenige lokale Testläufe, **kein Docker auf dem Mac**.
- **Echtes Open WebUI auf einer VPS:** Dort laufen die E2E-Tests und der manuelle
  Rauchtest, gern auch mit einem kleinen echten Modell. Auf dem Mac läuft keine Open-WebUI-Instanz.
- CI wiederholt den E2E-Test bei jedem PR.

## Doku

Pro Plugin eine Anleitung in nummerierten Schritten, nach dem Muster von `deploy-http-api.md`:

- installieren (Import oder Community-Link)
- konfigurieren (Valves)
- was blockt und was nur meldet (die Hook-Tabelle)
- Offline-Betrieb
- Speicher und Latenz
- häufige Fehler, etwa wenn die pip-Installation abgeschaltet ist

## Release

- Tags wie `openwebui-<plugin>-vX.Y.Z` starten einen Job: Er erzeugt die `.py`-Datei und den
  JSON-Export und hängt beides an ein GitHub-Release.
- Die Versionen sind pro Plugin unabhängig, mit einem CHANGELOG pro Plugin.
- openwebui.com: Hochladen von Hand, nur nach OK des Owners.

## Reihenfolge der PRs

1. Core-Vor-PR (Schritt 0, Punkte 1–4).
2. **Privacy** plus E2E-Gerüst. Privacy braucht keine Modelle und klärt die offenen Hook-Fragen.
3. **Security**, mit den gemessenen Cuts für 0,1 % FPR.
4. **Moderation**, sobald der Core-Release mit Tiger Guard da ist.
5. Release-Workflow und Doku-Feinschliff.

## Nach Moderation (Owner 2026-12-08)

- **Updates** gleich mitdenken: wie ein Plugin, seine Modelle und `patronus-ark-core` aktualisiert
  werden (Versions-Check, neue Modelle ohne Neuinstallation, Hinweis an den Admin).
- **Konfiguration** der drei Plugins vereinheitlichen (Valves, Defaults, Doku).
- **Koexistenz bzw. Vereinigung:** alle drei zusammen installiert (Reihenfolge, ein Core-Scanner,
  doppelte Modelle, gemeinsamer Scan-Durchlauf), evtl. ein vereintes Plugin.

## Befunde aus dem Test in Open WebUI 0.14 (2026-12-08)

- Mit nativem Function Calling (Default) liest das Modell Dateien über eingebaute Tools
  (`view_file`, `query_chat_files`); der Inhalt kommt als Tool-Ergebnis an und läuft durch `request`.
- Open WebUIs eigene Tasks (Titel, Tags, Folgefragen, Such-/Retrieval-Queries) laufen an
  Filter-Funktionen vorbei. Der Titel eines neuen Chats entsteht aus der ungefilterten ersten
  Nachricht; das lässt sich im Plugin nicht lösen (Doku: Title Generation aus oder vertrauenswürdiges
  Modell).
- Gespeicherte Antworten stehen auch in `output` (strukturiert, Tool-Panel); die UI zeigt `output`
  vor `content`. `outlet` muss beides ändern.
- Ein API-Aufruf ohne `id`/`user_message` führt keine Tools aus, sondern gibt die Tool-Calls zurück.

## Danach: LM Studio (Stand der Prüfung)

- Hooks im SDK: `withPromptPreprocessor` (mehrere Plugins werden verkettet), `withGenerator` (ersetzt
  das Modell und erscheint im Modell-Dropdown) und `withPredictionLoopHandler`. Der Loop-Handler
  ist undokumentiert, treibt das gewählte Modell über `ctl.tokenSource()`, schreibt die Ausgabe selbst
  und sieht Tool-Ergebnisse. Damit gibt es Ausgabe-Schutz ohne ein Pseudo-Modell.
- Offen: ob mehrere Plugins zugleich einen Loop-Handler haben können; ob Preprocessors auch für den
  API-Server laufen; ob die Plugin-Laufzeit (Node 22.21.1, npm-Install mit `ignoreScripts: true`)
  NAPI-RS-`.node`-Dateien lädt. Python-Plugins sind laut Doku „in development“.

## Danach: Haystack (deepset)

Quelle: https://haystack.deepset.ai/integrations, Stand 2026-12-08.

- **Was es ist:** Haystack ist ein Python-Framework, kein Marktplatz mit Plugin-Laufzeit. Eine
  Integration ist ein eigenes PyPI-Paket mit Haystack-2.x-Komponenten (`@component`, `run()`).
  Die Integrationsseite ist nur ein Verzeichnis.
- **Listing:** Issue „new integration“ in `deepset-ai/haystack-integrations`, ein Maintainer setzt
  `approved`, dann ein PR mit einer `.md` unter `integrations/` (Front Matter: `layout: integration`,
  `name`, `description`, `authors`, `type`, `pypi` und/oder `repo`, `version: Haystack 2.0`). Typ für
  uns: „Custom Component“ (einen Typ „Guardrails“ gibt es nicht). Issue und PR nur nach OK des Owners.
- **Wettbewerb dort:** Presidio (von deepset gepflegt, PII-Erkennung und Anonymisierung für Documents
  und Text), AI Cordon Picket (Prompt Injection, lokale Regeln), TealTiger (PII, Ausgabe-Prüfung im
  Stream), Tonic Textual (PII).
- **Zuschnitt (Vorschlag):** Code unter `integrations/haystack/`, dünn um `patronus-ark-core` wie
  bei Open WebUI. Je Fähigkeit eine Komponente, die Text und `Document`s nimmt:
  - Privacy: schwärzt PII und Secrets (`redact`) in Text und Documents.
  - Security: prüft Text und Documents auf Injection (Kaskade + Wolf) und leitet sauber/verdächtig
    getrennt weiter (Router), damit auch RAG-Dokumente beim Einlesen geprüft werden.
  - Moderation: Tiger Guard, ebenfalls als Router.
  Ob drei PyPI-Pakete oder eines mit drei Komponenten, entscheidet der Owner vor dem Bau.
- **Reihenfolge:** nach Open WebUI, vor LM Studio: Python, gleiche Core-API, kein neues Binding.
