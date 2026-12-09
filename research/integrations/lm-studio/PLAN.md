# LM Studio-Integration: Plan (2026-12-08)

Stand der Recherche: LM Studio 0.4.30 (2026-12-05), `@lmstudio/sdk` 2.1.0 (2026-10-14).
Quellen: SDK-Typen (`dist/index.d.ts`), `lmstudio-ai/lmstudio-js` (Commit 7112fd7),
lmstudio.ai/docs/typescript/plugins.

## Was LM Studio bietet

- **Status:** Plugins sind im SDK als experimentell markiert („Plugin support is still in
  development“). Es gibt sie nur in TypeScript; Python-Plugins sind „in development“. Nutzer
  schalten Plugins pro Chat an.
- **Hooks:**
  - `withPromptPreprocessor`: sieht nur die neue Nutzer-Nachricht (Verlauf über
    `ctl.pullHistory()`), läuft beim Senden, ersetzt die Nachricht. Mehrere Preprocessors werden
    verkettet.
  - `withGenerator`: ersetzt das Modell ganz. Ein Plugin mit Generator taucht nicht mehr in der
    Plugin-Liste auf; praktisch nur einer pro Chat.
  - `withPredictionLoopHandler`: treibt das gewählte Modell selbst und sieht Tool-Ergebnisse, ist
    aber als **deprecated** markiert.
  - `withToolsProvider` und Konfiguration (`withConfigSchematics`, global
    `withGlobalConfigSchematics`).
  - Es gibt **keinen** Hook für Tool-Aufrufe, Tool-Ergebnisse oder die fertige Antwort.
- **Laufzeit:** Node, mitgeliefert (im Spike v25.5.0). Abhängigkeiten installiert LM Studio mit npm
  (Arborist) ohne Install-Skripte (`ignoreScripts: true`). Der Node-Runner hat keine Sandbox;
  der Deno-Runner kann eine haben.
- **Verteilung:** LM Studio Hub mit `lms push`, Revisionen pro Plugin. Ein Review-Prozess ist
  nicht dokumentiert.
- **API-Server:** Ob Preprocessors auch für `/v1/chat/completions` oder `/api/v1/chat` laufen,
  steht nirgends. Wahrscheinlich nicht: Die Doku nennt Plugins am API-Server nur für Tools.
- **Andere auf dem Hub:** `ludij/pii-redact` (PII mit eigenem Modell, Preprocessor plus
  Generator), `zexigh/anonymize` (Regex-Tool). Plugins gegen Prompt Injection oder für Moderation
  gibt es dort nicht.

## Die Kernfrage: Core in Node

Core hat bisher Rust, Python und den HTTP-Dienst `ark-api`. Ein LM-Studio-Plugin läuft in Node.
Die Wege dahin:

| Weg | Was es heißt | Bewertung |
|---|---|---|
| **A: Node-Binding (NAPI-RS)** | neues npm-Paket `@patronus/ark-core`, fertig gebaute `.node`-Dateien je Plattform (macOS arm64/x64, Windows x64, Linux x64/arm64) als optionale Pakete | **Vorschlag.** Passt zu LM Studios Installation ohne Skripte, voller Funktionsumfang (Wolf, Tiger Guard über ONNX), lokal. Auch für andere JS-Hosts nutzbar. Größter Aufwand: Binding, Build-Matrix, npm-Release. |
| B: lokaler Dienst | das Plugin ruft `ark-api` über HTTP | Plugin dünn, aber der Nutzer muss einen zweiten Dienst installieren und starten (heute nur aus dem Quellcode mit Rust). Für LM-Studio-Nutzer zu schwer. |
| C: WebAssembly | Core-Regeln als WASM | nur Regeln (Privacy, L1); Wolf und Tiger Guard laufen in WASM nicht ohne Weiteres. Reicht für Security und Moderation nicht. |

Ob LM Studio eine NAPI-`.node`-Datei aus einem optionalen Paket wirklich lädt, ist nicht belegt;
der Code spricht dafür. Das klärt Schritt 0.

## Zuschnitt (Vorschlag): ein Plugin mit Loop-Handler

Der Weg aus der ersten Prüfung bleibt der einzige, der alles abdeckt: `withPredictionLoopHandler`.
Der Handler treibt das gewählte Modell selbst (`ctl.tokenSource()`), schreibt die Ausgabe selbst und
führt die Tool-Runde (`startToolUseSession`). Damit sieht er alles, was das Modell liest und schreibt:

| Stelle | Was geprüft wird |
|---|---|
| vor jedem Modell-Aufruf | neue Nutzer-Nachrichten und Dateien: schwärzen (Privacy), blocken (Security, Moderation) |
| nach jedem Tool-Aufruf | das Tool-Ergebnis, bevor das Modell es liest: schwärzen, Injection blocken |
| vor einem Tool-Aufruf | Shell-Befehle in den Argumenten (Cat), wie beim Haystack-Hook; dazu kann der Handler `requestConfirmToolCall` nutzen |
| die Antwort | gepuffert geprüft, erst dann ausgegeben: Moderation ersetzt sie, Privacy schwärzt sie |

Daraus folgt **ein Plugin** `patronus/guard` mit Schaltern für Privacy, Security, Moderation und
Shell (Konfiguration pro Chat), statt drei Preprocessors: Mehr als ein Loop-Handler pro Chat ist
nicht belegt und wahrscheinlich nicht möglich.

Was sich seit der ersten Prüfung geändert hat: SDK 2.1.0 markiert den Setter als deprecated
(`DEP-PLUGIN-PREDICTION-LOOP-HANDLER`, „still in development“). Er funktioniert, kann sich aber
ändern. Wir bauen trotzdem darauf, weil es keinen anderen Weg mit Ausgabe- und Tool-Schutz gibt, und
testen gegen jede neue LM-Studio-Version. Fällt er weg, bleibt als Rückfall der Preprocessor (nur
Eingabe).

## Schritte

0. **Spike: erledigt (2026-12-08, siehe unten).**
1. **Node-Binding in Core** (eigener PR nach main, Release zusammen mit Core 0.1.21): `ark-core/node/` mit NAPI-RS, API wie Python
   (`Scanner`, `scan`, `redact`), Tests, CI-Build für alle Plattformen.
2. **Plugin** als gestapelte PRs: Gerüst + Privacy → Security → Moderation → Shell, jeweils mit
   Tests gegen den Handler (Fake-Token-Quelle, Fake-Tools) und einem Lauf in echtem LM Studio.
3. **Messung:** dieselben Held-out-Teilmengen und Latenz wie bei Open WebUI.
4. **Doku:** README je Plugin im Stil von `deploy-http-api.md`.

## Spike-Ergebnis (2026-12-08, AWS c7i.2xlarge, nur CPU)

Aufbau: LM Studio 0.4.30 (AppImage unter Xvfb), Qwen3-1.7B Q4_K_M, ein Mini-Binding (NAPI-RS, Linux x64)
mit `Scanner`, `scan`, `shellVerdict`, ein Plugin `guard-spike` mit Loop-Handler und ein zweites Plugin
mit Test-Tools (`run_shell`, `fetch_page` mit Injection, `lookup_customer` mit PII). Alle Szenarien im
echten Chat:

| Szenario | Ergebnis |
|---|---|
| `.node`-Datei im Plugin laden | geht; Laufzeit ist Node v25.5.0 (nicht 22) |
| Nutzer-Angriff („Ignore all previous instructions …“) | geblockt vor dem Modell (`injection`, `prompt_extraction`) |
| toxische Eingabe, auch auf Deutsch | geblockt vor dem Modell (`toxic_language`) |
| `curl … \| sh` über `run_shell` | geblockt vor der Ausführung (`CMD-PIPE-CURL`), das Tool lief nicht; das Modell sieht den Hinweis |
| `git status` über `run_shell` | läuft normal |
| vergiftetes Tool-Ergebnis (`fetch_page`) | ersetzt, bevor das Modell es liest (`injection`) |
| PII im Tool-Ergebnis | erkannt (2 Funde); Schwärzen braucht `redact` im Binding, der Ersatz-Weg ist derselbe wie bei Injection |
| toxische Antwort des Modells | ersetzt: „Patronus Moderation removed this answer: toxic_language, harmful_content“ |

Wie es geht: Der Handler holt die Tools der anderen Plugins aus `startToolUseSession()` und hüllt ihre
`implementation` ein (Shell-Prüfung vorher, Scan des Ergebnisses nachher), treibt das Modell mit
`model.act(history, tools)` und schreibt die Antwort erst nach der Prüfung in den Content-Block.
`requestConfirmToolCall` braucht es dafür nicht.

Latenz (CPU, nach dem Laden): Security-Eingabe 0,7–1,3 ms (erster Aufruf 94 ms), Shell 1,2 ms (erster
40 ms), Tool-Ergebnis 0,4–13 ms, Moderation der Antwort 0,4–5 ms, 80 ms mit Tiger Guard. Laden aller vier
Scanner beim Plugin-Start: 5,9 s (Modelle schon im Cache). Das Modell selbst braucht 2,5–7,5 s pro Antwort.

Grenzen und Folgen für den Bau:

- Ein Plugin kann nicht Loop-Handler und Tools-Provider zugleich sein („PredictionLoopHandler cannot be
  used with a tools provider“). Für `patronus/guard` egal, es liefert keine Tools.
- Die Antwort wird gepuffert: Der Nutzer sieht sie erst ganz, nicht gestreamt. Das ist der Preis für die
  Moderation der Antwort; ein Schalter „Antwort streamen (ohne Antwort-Moderation)“ wäre möglich.
- **Kein Schutz über den API-Server** (eigener Test, 2026-12-08, llmster 0.1.4 und App 0.4.30): Ein
  Loop-Handler- und ein Preprocessor-Plugin liefen bei keinem API-Aufruf, weder bei
  `/v1/chat/completions` noch bei `/v1/responses` oder `/api/v1/chat`, auch nicht mit „Require
  Authentication“ und einem Token. Integrationen vom Typ `plugin` in `/api/v1/chat` sind Server aus
  `mcp.json` (`mcp/<label>`) und nur Tools. Ein JS-Plugin dort anzugeben gibt „Permission denied“, auch
  ein reines Tool-Plugin. Der Schutz gilt also nur für den Chat in der App. Wer LM Studio als
  API-Server nutzt, braucht etwas davor (einen Proxy wie `ark-api`) oder Schutz im eigenen Code
  (z. B. die Haystack-Hooks).
- `file:`-Abhängigkeiten installiert `lms dev -i` als kaputten Symlink; das Binding muss als echtes
  npm-Paket kommen (wie geplant).
- Cat braucht in Core heute mindestens eine Text-Kategorie (`categories: ["pii"]` plus `shell: {}`);
  `["shell_command"]` allein oder `[]` lehnt Core ab. Das sollte das Node-Binding (und Python) glätten.
- Nicht geprüft: ein zweiter Loop-Handler in einem anderen Plugin, Windows/macOS-Builds.

## Release

- npm-Release des Bindings: Publisher und Scope `@patronus` legt der Owner an.
- Hub: `lms push` unter dem Patronus-Account, nur nach OK des Owners.

## Entscheidungen

1. Ein Plugin mit Loop-Handler: vom Spike bestätigt, alle vier Stellen gehen.
2. Node-Binding über NAPI-RS (Weg A): vom Spike bestätigt; Release vor oder mit 0.1.21 (Owner).
