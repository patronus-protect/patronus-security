"""Generate docs/reference/l1-capabilities.md (called by scripts/generate_docs.py).

Sources: the PII and DLP rule registries (parsed by generate_docs.py, as for the rule catalog),
research/l1-pii/entity_map.yaml, research/dlp/entity_map.yaml, the checksum count of
scripts/l1_presidio/count_validated.py and the final reports of the L1 evaluation: the overall and
per-identifier tables of research/l1-pii/scoreboard/final-raw.md and the group table of
research/dlp/scoreboard/final.md. The overall secrets result, names and places, and speed live
only on docs/benchmarks/comparison.md.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
PII_ENTITY_MAP_PATH = ROOT / "research/l1-pii/entity_map.yaml"
DLP_ENTITY_MAP_PATH = ROOT / "research/dlp/entity_map.yaml"
PII_FINAL_PATH = ROOT / "research/l1-pii/scoreboard/final-raw.md"
DLP_FINAL_PATH = ROOT / "research/dlp/scoreboard/final.md"
COUNT_VALIDATED_PATH = ROOT / "scripts/l1_presidio/count_validated.py"

PII_STRENGTH_ORDER = ["checksum", "format", "none"]
DLP_STRENGTH_ORDER = ["checksum", "structure", "format", "none"]
PII_SCOPES = {
    "shared": "Ark and Presidio",
    "ark_only": "Ark only",
    "presidio_only": "Presidio only",
    "semantic": "names etc. (L3 model)",
}
DLP_SCOPES = {
    "shared": "Ark and scanners",
    "ark_only": "Ark only",
    "baseline_only": "scanners only",
    "out_of_scope": "not a value (policy)",
}
# Test data sets of the PII evaluation (report key -> plain name).
PII_TEST_DATA = {
    "neutral": "Public PII corpora (Gretel finance, ai4privacy)",
    "presidio_favored": "Presidio's own evaluator and recognizer test data",
    "ark_authored": "Our German/EU synthetic set ¹",
}
PII_ENGINES = {
    "ark-strict": "Ark `strict` (default)",
    "ark-balanced": "Ark `balanced`",
    "ark-balanced-bare": "Ark balanced + bare formats",
    "presidio-default": "Presidio default",
    "presidio-tuned": "Presidio tuned",
}
METHOD = """## How we measured

- **Test data.** PII: three sets, each with labelled values and look-alike values that are not PII
  (order numbers, hashes, version strings and similar): public PII corpora (Gretel finance,
  ai4privacy), Presidio's own evaluator and recognizer test data, and a German/EU synthetic set
  that we wrote ourselves. Secrets: synthetic files (.env, YAML, JSON, code, logs, command lines,
  German and English prose) with generated secret values, 37.8 MB of normal code from 8
  repositories and 7.5 MB of normal documents.
- **Scoring.** A finding counts only when its span matches the labelled span exactly. Every
  labelled value counts, including ones Ark skips on purpose (see *Where Presidio is ahead*).
  F1, precision and recall are in percent.
- **Ark modes.** The default PII mode `strict` reports rule matches only. `balanced`
  (`pii_mode: balanced`) also scores matches by their context and reports checksum-valid numbers
  without a field name. *Balanced + bare formats* adds the opt-in
  [bare-format rules](../how-to/pii-bare-formats.gates.json) (tax IDs, LANR, BSNR, SIN, NPI and
  similar numbers without a field name next to them). Secrets are measured in the default profile.
- **Other tools.** Presidio 2.2.364, once with its default recognizers and once with a tuned
  profile (German recognizers and context words added). gitleaks 8.30.1, TruffleHog 3.97.9 (run
  with `--no-verification`, so it checks formats only, like the other tools) and detect-secrets
  1.5.0 in their default configuration.

¹ Written by us for German and EU identifiers; shown for completeness, not used for our own
conclusions."""

PII_NOTES = """- **Checksums:** Ark validates check digits for {ark_units} identifier types, Presidio for {presidio_units}.
- **Where Presidio is ahead:** on some identifiers of Presidio's own data (IP addresses, US SSNs,
  Indian GSTIN, Singapore NRIC/FIN, UK NINO) Presidio scores higher, because that data labels
  loopback addresses such as `127.0.0.1`, numbers with an invalid check digit and a NINO with a
  leading space. Ark does not report these on purpose; the opt-in
  [compatibility profile](../how-to/pii-presidio-compat.gates.json) reports loopback addresses and
  never-issued SSNs. On the German rows of Presidio's data, Presidio tuned leads unless the
  bare-format rules are on, and with them Ark loses some US SSN precision on the public corpora
  (bare nine-digit numbers). Presidio default also leads on passport and bank account numbers of
  its own data, which it matches without a field name, and Presidio tuned on some licence plate
  forms. The table [per identifier](#accuracy-per-identifier) shows every case.
- **`strict` vs. `balanced`:** `strict` misses identifiers that Presidio's data shows without a
  field name, mostly phone numbers, US SSNs, national IDs and German numbers; `balanced` finds
  them by context and checksum."""

DLP_NOTES = """The opt-in business-identifier rules (German VAT IDs, commercial register numbers, BSNR,
case, contract, order, invoice, project and organisation IDs) cause all false positives on
look-alikes in the overall secrets result; the default rules have none. These opt-in rules are
still weak (F1 50.0 for commercial register numbers, 28.6 for BSNR, 18.2 for the others), and no
scanner has them.

On generic credentials (passwords, tokens and connection strings in config files, command lines
and prose) the scanners are weakest. **Where gitleaks is ahead:** it knows more provider formats.
Ark covers 91 of its 222 default rules and 139 secret formats in total; per type and family:
[Coverage](#coverage_1) and [Coverage by family](#coverage-by-family)."""

DLP_FAMILIES = """### Coverage by family

Entities per family that each tool covers, from the entity map (static, not measured):

| Family | Entities | Ark | gitleaks | TruffleHog | detect-secrets | Google DLP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| business_identifier | 10 | 10 | 0 | 0 | 0 | 0 |
| content_class | 5 | 5 | 0 | 0 | 0 | 3 |
| document_class | 11 | 11 | 0 | 0 | 0 | 3 |
| generic_credential | 20 | 15 | 6 | 3 | 4 | 5 |
| key_material | 17 | 15 | 3 | 1 | 1 | 1 |
| provider_secret | 149 | 81 | 112 | 84 | 22 | 10 |
| **all** | 212 | 137 | 121 | 88 | 27 | 22 |

Microsoft Purview is not in the entity map. Going by its public sensitive information type
reference (not checked against a tenant), its credential types focus on Azure and Microsoft
services plus a few generic ones (general password, HTTP authorization header, client secret or
API key, X.509 private key, symmetric key), and its document classes come from trainable
classifiers (source code, HR, legal, finance, agreements). Google Cloud DLP and Purview are
cloud services; they were not run, because the data would have had to leave the machine.

Ark's lead comes from offline validation rather than prefix regexes: CRC32 of GitHub and npm
tokens, Base58Check, Bech32 and BIP39 checksums, decoded JWT headers and PEM bodies, structural
reading of config formats, SQL dumps and HTTP headers, a Base64 decoder view, and suppression of
documented example values, placeholders and values marked as examples or tests (`EXAMPLE`,
`TEST`, `DUMMY`). Real provider test-mode keys, such as Stripe `sk_test_` keys, are not
suppressed: they stay findings with `severity` `test`, so a policy can treat them apart from live
keys. Publishable Stripe keys (`pk_live_`, `pk_test_`) are public by design and no finding."""


def checksum_counts() -> tuple[int, int]:
    """Ark and Presidio identifier types with check-digit validation in the current registry."""
    spec = importlib.util.spec_from_file_location("_ark_count_validated", COUNT_VALIDATED_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    counts = module.count(module.ENTITY_MAP_MODULE.load(), module.load_rules())
    return len(counts.ark), len(counts.presidio)


def report_table(path: Path, header_start: str) -> list[dict[str, str]]:
    """Rows of the first Markdown table in `path` whose header line starts with `header_start`;
    cells are stripped of bold markers and footnote marks."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(header_start))
    header = _cells(lines[start])
    rows = []
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        rows.append(dict(zip(header, _cells(line))))
    return rows


def _cells(line: str) -> list[str]:
    return [cell.strip().replace("**", "").rstrip("¹²³⁴ ").strip() for cell in line.strip().strip("|").split("|")]


def report_number(cell: str) -> float:
    """A number of a report cell, in English (`91.3`, `1134`) or German (`91,3`, `1 731`) notation."""
    cell = cell.replace(" ", "").replace(" ", "").replace(" ", "")
    if "," in cell and "." not in cell:
        cell = cell.replace(",", ".")
    return float(cell)


def _code(values: list[str] | None) -> str:
    return ", ".join(f"`{value}`" for value in values or []) or "–"


def _strongest(strengths: list[str | None], order: list[str]) -> str:
    present = [strength or "none" for strength in strengths]
    for strength in order:
        if strength in present:
            return strength
    return "–"


def _pii_check(rules: list[dict]) -> str:
    strength = _strongest([rule["strength"] for rule in rules], PII_STRENGTH_ORDER)
    if strength != "none":
        return strength
    bound = all(rule["field_context"] or rule["requires_context"] for rule in rules)
    return "context" if bound else "pattern"


def _pii_default(rules: list[dict]) -> str:
    if not rules:
        return "–"
    bare = any(rule["id"].endswith("_bare") for rule in rules)
    compat = any(rule["id"].endswith("_compat") for rule in rules)
    rules = [rule for rule in rules if not rule["id"].endswith(("_bare", "_compat"))]
    scored = [rule for rule in rules if rule["scored_only"]]
    if len(scored) == len(rules):
        state = "on (`balanced`/`recall` only)"
    elif scored:
        state = f"on ({len(scored)} of {len(rules)} rules `balanced`/`recall` only)"
    else:
        state = "on"
    # The bare form of an id is off until the `rules` gate enables it, and so is its compatibility form.
    state = f"{state}, bare form opt-in" if bare else state
    return f"{state}, compatibility form opt-in" if compat else state


def _f1_cells(values: list[float]) -> list[str]:
    """F1 values with one decimal, the best of the row in bold."""
    best = max(values)
    return [f"**{value:.1f}**" if value == best else f"{value:.1f}" for value in values]


def pii_overall_lines(rows: list[dict[str, str]]) -> list[str]:
    """Overall F1 per test data set (and its English and German rows) and false positives on
    look-alikes, from the overall table of the PII final report."""
    by_key = {(row["Family"], row["Engine"]): row for row in rows}
    engines = list(PII_ENGINES)
    lines = [
        "| Test data | " + " | ".join(PII_ENGINES.values()) + " |",
        "| --- |" + " ---: |" * len(engines),
    ]
    for family, name in PII_TEST_DATA.items():
        for column, label in (("Exact F1", name), ("EN F1", "— of which English"), ("DE F1", "— of which German")):
            values = [report_number(by_key[(family, engine)][column]) for engine in engines]
            lines.append(f"| {label} | " + " | ".join(_f1_cells(values)) + " |")
    lines.extend([
        "",
        "False positives on look-alike values that are not PII (count of wrongly reported values):",
        "",
        "| Test data | " + " | ".join(PII_ENGINES.values()) + " |",
        "| --- |" + " ---: |" * len(engines),
    ])
    for family, name in PII_TEST_DATA.items():
        values = [int(report_number(by_key[(family, engine)]["HN-FP"])) for engine in engines]
        lines.append(f"| {name} | " + " | ".join(f"{value:,}" for value in values) + " |")
    return lines


def pii_entity_lines(rows: list[dict[str, str]], entity_order: list[str]) -> list[str]:
    """F1 per identifier and test data set, from the per-entity appendix of the PII final report."""
    order = {entity_id: index for index, entity_id in enumerate(entity_order)}
    families = list(PII_TEST_DATA)
    rows = sorted(rows, key=lambda row: (order.get(row["Entity"], len(order)), families.index(row["Family"])))
    engines = list(PII_ENGINES)
    lines = [
        "| Identifier type | Test data | Labelled values | " + " | ".join(PII_ENGINES.values()) + " |",
        "| --- | --- | ---: |" + " ---: |" * len(engines),
    ]
    short = {"neutral": "public corpora", "presidio_favored": "Presidio's data"}
    for row in rows:
        values = [report_number(row[engine]) for engine in engines]
        lines.append(
            f"| `{row['Entity']}` | {short[row['Family']]} | {row['Gold']} | " + " | ".join(_f1_cells(values)) + " |"
        )
    return lines


def dlp_group_lines(groups: list[dict[str, str]]) -> list[str]:
    """F1 per secret group from the group table of the DLP final report."""
    scanners = ["gitleaks", "TruffleHog", "detect-secrets"]
    lines = [
        "| Group | Labelled values | Ark | " + " | ".join(scanners) + " |",
        "| --- | ---: | ---: |" + " ---: |" * len(scanners),
    ]
    for row in groups:
        values = [report_number(row[column]) for column in ["ARK", *scanners]]
        lines.append(f"| {row['Gruppe']} | {row['Gold']} | " + " | ".join(_f1_cells(values)) + " |")
    return lines


def _baseline_rules(entity: dict) -> str:
    parts = [
        f"{name}: {_code(entity.get(key))}"
        for key, name in (("gitleaks", "gitleaks"), ("trufflehog", "TruffleHog"), ("detect_secrets", "detect-secrets"))
        if entity.get(key)
    ]
    return "; ".join(parts) or "–"


def generate(
    pii_rules: list[dict],
    dlp_rules: list[dict],
    default_on_groups: set[str],
    relationship_rules: list[tuple[str, str, str, bool]],
) -> str:
    pii_map = yaml.safe_load(PII_ENTITY_MAP_PATH.read_text(encoding="utf-8"))
    dlp_map = yaml.safe_load(DLP_ENTITY_MAP_PATH.read_text(encoding="utf-8"))
    ark_units, presidio_units = checksum_counts()

    pii_labels = list(dict.fromkeys(rule["entity_group"] for rule in pii_rules))
    dlp_labels = list(dict.fromkeys(rule["entity_group"] for rule in dlp_rules))
    pii_by_label: dict[str, list[dict]] = {}
    for rule in pii_rules:
        pii_by_label.setdefault(rule["entity_group"], []).append(rule)
    dlp_by_id = {rule["id"]: rule for rule in dlp_rules}
    scanners = ", ".join(
        f"{name} {dlp_map['baselines'][key]['version']}"
        for key, name in (("gitleaks", "gitleaks"), ("trufflehog", "TruffleHog"), ("detect_secrets", "detect-secrets"))
    )

    lines = [
        "# L1 coverage",
        "",
        "<!-- Generated by scripts/generate_docs.py. Do not edit by hand. -->",
        "",
        "What Ark L1 (rules and validators, no model) detects for personal data (PII) and secrets "
        "(DLP), per identifier and secret type, compared with Presidio and the secret scanners "
        "gitleaks, TruffleHog and detect-secrets. Accuracy figures are our own measurements on public "
        "and synthetic test data (PII on 2026-11-08, secrets on 2026-11-10); rule counts and coverage "
        "come from the current code. The overall results, names and places, and speed are on "
        "[How Ark compares](../benchmarks/comparison.md); every rule is listed in the "
        "[L1 rule catalog](l1-rule-catalog.md); rules are switched on and off with the "
        "[execution gates](configuration.md#execution-gates).",
        "",
        "## Summary",
        "",
        "| | PII | Secrets (DLP) |",
        "| --- | --- | --- |",
        f"| Result labels | {len(pii_labels)} | {len(dlp_labels)} |",
        f"| Regex rules | {len(pii_rules)} | {len(dlp_rules)} (+{len(relationship_rules)} relationship rules) |",
        f"| Identifier types with check-digit validation | {ark_units} (Presidio "
        f"{pii_map['presidio_version']}: {presidio_units}) | – |",
        f"| Rules with a `checksum` or `structure` check | "
        f"{sum(rule['strength'] == 'checksum' for rule in pii_rules)} | "
        f"{sum(rule['validator_strength'] in ('checksum', 'structure') for rule in dlp_rules)} |",
        "| Default state | all rules on except the opt-in bare and compatibility forms | credential/secret "
        "groups and classification markings on, broader families opt-in |",
        f"| Compared with | Presidio {pii_map['presidio_version']} (default and tuned) | {scanners} |",
        "",
        METHOD,
    ]

    # ── PII ──
    lines.extend([
        "",
        "## PII",
        "",
        "### Accuracy",
        "",
        "F1 in %, best of each row in bold. Names, places and organisations are not part of L1 "
        "(see [How Ark compares](../benchmarks/comparison.md#pii-and-secrets)).",
        "",
        *pii_overall_lines(report_table(PII_FINAL_PATH, "| Family | Engine |")),
        "",
        PII_NOTES.format(ark_units=ark_units, presidio_units=presidio_units),
    ])

    entities = pii_map["entities"]
    lines.extend([
        "",
        "### Coverage",
        "",
        "One row per identifier type. Covered by: whether Ark, Presidio or both match it by pattern; "
        "names, places and organisations are found only by the optional L3 model (see "
        "[Dynamic PII](configuration.md#dynamic-pii)). Check: the strongest validator of its rules "
        "(`checksum`: check digits computed; `format`: length, alphabet, range or date; `pattern`: "
        "regex shape only; `context`: regex shape plus a field name or nearby term).",
        "",
        "| Identifier type | Covered by | Ark label(s) | Rule ID(s) | Check | Default | Presidio entities |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ])
    for scope, scope_name in PII_SCOPES.items():
        for entity in (e for e in entities if e["scope"] == scope):
            rules = [rule for label in entity.get("ark") or [] for rule in pii_by_label.get(label, [])]
            lines.append(
                f"| `{entity['id']}` | {scope_name} | {_code(entity.get('ark'))} "
                f"| {_code([rule['id'] for rule in rules])} | {_pii_check(rules) if rules else '–'} "
                f"| {_pii_default(rules)} | {_code(entity.get('presidio'))} |"
            )
    counts = {scope: sum(e["scope"] == scope for e in entities) for scope in PII_SCOPES}
    lines.extend([
        "",
        f"Identifier types: {counts['shared']} covered by Ark and Presidio, {counts['ark_only']} by Ark only, "
        f"{counts['presidio_only']} by Presidio only, {counts['semantic']} names and similar entities.",
        "",
        "### Accuracy per identifier",
        "",
        "F1 in % per identifier type on the public PII corpora and on Presidio's own data, best of each "
        "row in bold. Labelled values: how many values of the type the test data holds; with only a few, "
        "one value moves the F1 a lot. Our synthetic set is not broken down per identifier.",
        "",
        *pii_entity_lines(report_table(PII_FINAL_PATH, "| Family | Entity | Scope | Gold |"),
                          [entity["id"] for scope in PII_SCOPES for entity in entities if entity["scope"] == scope]),
    ])

    # ── DLP ──
    taxonomy = dlp_map["taxonomy"]
    dlp_entities = dlp_map["entities"]
    lines.extend([
        "",
        "## Secrets (DLP)",
        "",
        "### Accuracy",
        "",
        "F1 per secret group, default rules. The overall result against the scanners is on "
        "[How Ark compares](../benchmarks/comparison.md#pii-and-secrets).",
        "",
        *dlp_group_lines(report_table(DLP_FINAL_PATH, "| Gruppe | Gold |")),
        "",
        DLP_NOTES,
        "",
        "### Groups",
        "",
        "Credential/secret groups are on by default; business identifiers, metrics and content classes "
        "are opt-in per rule.",
        "",
        "| Result label | Kind | Default | Rules | Entities |",
        "| --- | --- | --- | --- | --- |",
    ])
    groups = list(dict.fromkeys(list(taxonomy) + dlp_labels))
    for group in groups:
        kind = (taxonomy.get(group) or {}).get("family", "–").replace("_", " ")
        if (taxonomy.get(group) or {}).get("planned"):
            kind += " (planned)"
        rule_count = sum(rule["entity_group"] == group for rule in dlp_rules)
        entity_count = sum(e.get("group") == group and e["scope"] in ("shared", "ark_only") for e in dlp_entities)
        lines.append(
            f"| `{group}` | {kind} | {'on' if group in default_on_groups else 'off'} | {rule_count} "
            f"| {entity_count} |"
        )

    lines.extend([
        "",
        "### Coverage",
        "",
        "One row per secret or content type. Covered by: Ark, at least one scanner, or both; \"not a "
        "value\" marks action or policy rules. Structure check: the strongest validator of its rules "
        "(`checksum`, `structure`: decoded or parsed, `format`, `none`). Scanner rules: the gitleaks, "
        "TruffleHog and detect-secrets rules for the same type.",
        "",
        "| Type | Covered by | Group | Rule ID(s) | Structure check | Default | Scanner rules |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ])
    relationship_defaults = {rule_id: default for rule_id, _, _, default in relationship_rules}
    for scope, scope_name in DLP_SCOPES.items():
        for entity in (e for e in dlp_entities if e["scope"] == scope):
            ark = entity.get("ark") or []
            regex = [dlp_by_id[rule_id] for rule_id in ark if rule_id in dlp_by_id]
            check = _strongest([rule["validator_strength"] for rule in regex], DLP_STRENGTH_ORDER) if regex else "–"
            if regex:
                default = "on" if any(rule["entity_group"] in default_on_groups for rule in regex) else "off"
            elif ark:
                default = "on" if any(relationship_defaults.get(rule_id) for rule_id in ark) else "off"
            else:
                default = "–"
            lines.append(
                f"| `{entity['id']}` | {scope_name} | {_code([entity['group']] if entity.get('group') else [])} "
                f"| {_code(ark)} | {check} | {default} | {_baseline_rules(entity)} |"
            )
    dlp_counts = {scope: sum(e["scope"] == scope for e in dlp_entities) for scope in DLP_SCOPES}
    lines.extend([
        "",
        f"Types: {dlp_counts['shared']} covered by Ark and scanners, {dlp_counts['ark_only']} by Ark only, "
        f"{dlp_counts['baseline_only']} by scanners only, {dlp_counts['out_of_scope']} not a value.",
        "",
        DLP_FAMILIES,
    ])
    return "\n".join(lines) + "\n"
