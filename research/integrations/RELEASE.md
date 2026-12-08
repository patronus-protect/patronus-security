# Integrationen: gemeinsamer Release mit Core 0.1.21 (Plan, 2026-12-08)

Idee des Owners: Alle fertigen Integrationen als gestapelte PRs bauen und testen, warten, bis die
übrigen Aufgaben für Core 0.1.21 fertig sind, und dann alles zusammen veröffentlichen.

## Was in den Release kommt

| Teil | Stand | Braucht |
|---|---|---|
| Core 0.1.21 (PyPI `patronus-ark-core`) | Tiger Guard, `redact`, Katalog einmal pro Prozess auf main; weitere Aufgaben offen | OK des Owners |
| Open WebUI: Privacy, Security, Moderation | gestapelt #605 → #606 → #611 → #612, CI grün | Core 0.1.21 auf PyPI |
| Haystack: drei Pakete | Plan steht ([haystack/PLAN.md](haystack/PLAN.md)), Bau als gestapelte PRs | Core 0.1.21, drei PyPI-Publisher |
| Core Node-Binding (npm `@patronus/ark-core`) | neu, Plan in [lm-studio/PLAN.md](lm-studio/PLAN.md) | npm-Scope und Publisher |
| LM Studio: ein Plugin | Plan steht, Spike zuerst | Node-Binding auf npm, Hub-Account |

## Ablauf

1. Haystack-PRs, Node-Binding und LM-Studio-Plugin bauen und testen, solange die Core-Aufgaben laufen. CI testet jede Integration
   gegen das Core-Wheel des Commits, nicht gegen PyPI; so lässt sich alles vor dem Release prüfen.
2. Sobald die Core-Aufgaben auf main sind: ein letzter Lauf aller Integrations-Tests gegen main.
3. Release in dieser Reihenfolge, jeder Schritt nach OK des Owners:
   1. Core 0.1.21 auf PyPI (`core-python.yml`) und das Node-Binding auf npm.
   2. Die Integrations-Stapel auf main mergen; ihre Mindestversion ist `patronus-ark-core>=0.1.21`.
   3. Haystack-Pakete auf PyPI, Open-WebUI-Dateien als GitHub-Release, LM-Studio-Plugin auf den Hub (`lms push`).
   4. Einreichen: openwebui.com (von Hand) und das Haystack-Listing (Issue, nach `approved` ein PR).
4. README und Doku nennen danach die veröffentlichten Versionen; Zahlen nur aus Messungen.

## Nicht in diesem Release

- Der Shell-Filter für Open WebUI (nach Moderation vertagt; Haystack bekommt den Shell-Hook).
