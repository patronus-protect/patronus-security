# Haystack-Integration: Plan (2026-12-08)

Stand der Recherche: haystack-ai 3.5.0 (2026-11-10), Python ≥ 3.11. Die 2.x-Linie endet mit 2.31.1;
3.0 (2026-07-20) hat `ToolInvoker` entfernt und dafür **Agent-Hooks** eingeführt. Vorbild ist die
Presidio-Integration von deepset (`presidio-haystack` 3.1.1). Haystack-Seite und Listing:
[`../open-webui/PLAN.md`](../open-webui/PLAN.md), Abschnitt *Danach: Haystack*.

## Ziel und Umfang

- Die drei Fähigkeiten der Open-WebUI-Filter (Privacy, Security, Moderation) als
  Haystack-3-Bausteine. Dünn um `patronus-ark-core` gebaut: keine eigene Erkennung, lokal auf der
  CPU, keine externe API.
- Nur Haystack 3.x (`haystack-ai>=3.2`, wie Presidio). Für 2.x gibt es keine Unterstützung: Dort
  fehlen die Hooks.
- Zwei Arten von Bausteinen, wie bei Presidio:
  - **Komponenten** für Pipelines (Einlesen von Dokumenten, RAG, Chat): `run()` mit Text,
    Documents oder ChatMessages.
  - **Agent-Hooks** für den Agent: `before_llm` (was das Modell gleich liest), `after_tool`
    (Tool-Ergebnisse, bevor das Modell sie sieht), `before_tool` (Tool-Aufrufe, bevor sie laufen),
    `after_run` (die Antwort).
- Was Open WebUI nicht bot: `before_tool` hält einen Tool-Aufruf **vor** der Ausführung an. Damit
  passt hier auch Cat (`shell_command`): Shell-Befehle prüfen, bevor sie laufen.

## Bausteine

| Fähigkeit | Komponenten | Hook |
|---|---|---|
| Privacy (PII + DLP, nur Regeln) | `PatronusTextCleaner`, `PatronusDocumentCleaner` (`redact`), `PatronusEntityExtractor` (Fundstellen in `meta`) | `PatronusPrivacyHook`: schwärzt an `before_llm` und `after_tool`; `redact` / `block` / `stop` |
| Security (Kaskade + Wolf Edge) | `PatronusInjectionRouter`: Ausgänge `clean` / `flagged`, für Text, Documents und ChatMessages; prüft RAG-Dokumente schon beim Einlesen | `PatronusSecurityHook`: prüft neue Nachrichten an `before_llm` und Tool-Ergebnisse an `after_tool`; `block` / `stop` / `monitor` |
| Moderation (L1 → Tiger Guard) | `PatronusModerationRouter`: Ausgänge `safe` / `unsafe` | `PatronusModerationHook`: Nutzer-Eingabe an `before_llm`, Antwort an `after_run` |
| Shell (Cat, optional) | – | `PatronusShellHook`: `before_tool` prüft Befehle in Tool-Argumenten; `block` / `ask` / `allow` wie in Core |

- Die Router-Ausgänge folgen den Haystack-Konventionen: je Route ein benannter Ausgang, wie bei
  `TransformersPromptInjectionRouter` (`benign` / `injection`) und `LLMMessagesRouter`
  (`safe` / `unsafe`). Gefundene Klassen kommen in `meta["patronus"]`, nie der Fundtext.
- Modelle laden in `warm_up()`, nicht in `__init__` (Haystack-3-Regel). Download nach
  `download="missing"` in einen Cache-Ordner (`cache_root`, Standard: der Core-Standard), offline mit
  `download="never"`.
- Serialisierung über `to_dict` / `from_dict`. Damit `Pipeline.load` die Klassen ohne Allowlist
  lädt, liegen sie im Namespace `haystack_integrations.*` (siehe Entscheidung 2).
- Ein Scanner pro Baustein, wie bei Open WebUI. Der Cache-Ordner ist geteilt.

## Aufbau

```text
integrations/haystack/
  README.md                    alle drei zusammen
  privacy/     pyproject.toml (hatch)  README.md  CHANGELOG.md  tests/
    src/haystack_integrations/components/preprocessors/patronus_privacy/  Cleaner
    src/haystack_integrations/components/extractors/patronus_privacy/     EntityExtractor
    src/haystack_integrations/hooks/patronus_privacy/                     Hook
  security/    … components/routers/patronus_security/, hooks/patronus_security/ (inkl. Shell-Hook)
  moderation/  … components/routers/patronus_moderation/, hooks/patronus_moderation/
```

## Tests (Pflicht)

- Unit-Tests je Klasse: Ein- und Ausgänge, Serialisierung (`to_dict` → `from_dict` → gleiches
  Verhalten), `warm_up` ohne Netz (L1-Modelle sind in Core eingebaut, Wolf und Tiger Guard aus).
- Pipeline-Tests: Einlesen mit `PatronusInjectionRouter` vor dem `DocumentWriter`, RAG-Pipeline mit
  Cleaner vor dem Prompt-Builder.
- Agent-Tests mit einem Fake-ChatGenerator, der Tool-Aufrufe liefert: Ein vergiftetes
  Tool-Ergebnis erreicht das Modell nicht, PII wird vor dem Modell geschwärzt, ein gefährlicher
  Shell-Befehl läuft nicht.
- Ein Ende-zu-Ende-Lauf mit echten Modellen (Wolf, Tiger Guard) in CI.
- CI-Workflow `haystack.yml` wie `open-webui.yml`: baut das Core-Wheel des Commits und testet gegen
  die älteste unterstützte (3.2) und die neueste Haystack-Version.

## Messung

- Die gleichen Held-out-Teilmengen wie bei Open WebUI (`ark-threat-comparison`, Messteil),
  gerechnet über die Komponenten. Die Zahlen sollten gleich sein; der Lauf zeigt, dass der Adapter
  nichts verliert.
- Latenz je Baustein: Median und p95 pro Nachricht, 4 KiB und 100 KiB je Dokument, Aufbauzeit,
  Speicher.

## Doku

README im Stil von `deploy-http-api.md`: nummerierte Schritte, lauffähiger Code, echte Ausgaben.
Drei Beispiele: Dokumente beim Einlesen prüfen, RAG mit Schwärzen, Agent mit allen Hooks.

## Release und Listing

- Drei neue PyPI-Pakete. Die Trusted Publisher dafür legt der Owner an.
- Erst nach dem Core-Release, das Tiger Guard enthält (0.1.21).
- Listing: Issue „new integration“ in `deepset-ai/haystack-integrations`, nach `approved` ein PR
  mit `integrations/patronus.md` (`type: Custom Component`, eine Kategorie „Guardrails“ gibt es
  nicht). Issue und PR nur nach OK des Owners.

## Reihenfolge der PRs (gestapelt, Merge erst wenn alles läuft)

1. Gerüst + Privacy (Paket, CI, Cleaner, Extractor, Privacy-Hook)
2. Security (Router, Hook, Wolf)
3. Moderation (Router, Hook, Tiger Guard)
4. Shell-Hook (falls gewollt)
5. Messung, README-Feinschliff, Listing-Text (noch nicht eingereicht)

## Spike-Ergebnis (2026-12-08, AWS c7i.2xlarge, nur CPU)

haystack-ai 3.5.0, `patronus-ark-core` 0.1.20 (Wheel aus CI), ein geskripteter Chat-Generator mit
Tool-Aufrufen. Alles wie erwartet:

| Szenario | Ergebnis |
|---|---|
| `before_tool`: `curl … \| sh` | Aufruf entfernt, das Tool lief nicht; `git status` läuft |
| `after_tool`: vergiftetes Tool-Ergebnis | Lauf stoppt (`exit_reason` „patronus_security: tool: injection“), das Modell sah den Text nie |
| `before_llm`: Nutzer-Angriff | Stopp vor dem ersten Modell-Aufruf |
| `before_llm` + `after_tool`: PII | Nutzer-Text und Tool-Ergebnis geschwärzt, bevor das Modell sie sieht |
| `after_run`: toxische Antwort | ersetzt |
| `Agent.to_dict` mit Hooks | geht |
| Pipeline: Router + Cleaner beim Einlesen | vergiftetes Dokument auf `flagged`, PII geschwärzt |

Latenz (Median, CPU): Shell 35 ms, Security 4,9 ms (max. 81 ms), Privacy 0,27 ms, Moderation 5,6 ms,
Router 1,75 ms, Cleaner 0,6 ms.

Für den Bau: Hooks ändern `state.data["messages"]` an Ort und Stelle; im `before_tool` liest der Agent
die Tool-Aufrufe der letzten Nachricht neu, ein Ersetzen dieser Nachricht reicht. Cat braucht in Core
heute eine Text-Kategorie (`categories: ["pii"]` plus `shell: {}`).

## Entscheidungen (Owner, 2026-12-08)

1. **Drei Pakete:** `patronus-haystack-privacy`, `patronus-haystack-security`,
   `patronus-haystack-moderation`, jedes mit eigenem `pyproject.toml` unter
   `integrations/haystack/<name>/`. Was alle drei brauchen und nicht Haystack-spezifisch ist (Befunde
   aus einem Report lesen, Konfiguration), gehört nach `patronus-ark-core`; Haystack-Code wird nicht
   zwischen den Paketen kopiert.
2. **Namespace `haystack_integrations.*`:** Die Pakete werden eingereicht. Der Namespace hält beide
   Wege offen: das Listing auf haystack.deepset.ai jetzt, eine Aufnahme in
   `haystack-core-integrations` später. Außerdem lädt `Pipeline.load` die Klassen ohne Allowlist.
3. **Shell-Hook (Cat) in dieser Runde**, im Security-Paket, als eigener gestapelter PR nach Moderation.
