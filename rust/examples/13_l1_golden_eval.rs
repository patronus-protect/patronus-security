use patronus_ark::GatewayConfig;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use patronus_ark::{
    golden_recipes::materialize_fragments, golden_recipes::GeneratorSet,
    golden_recipes::SecretRecipe, SecurityGateway, SecurityScanResult,
};
use patronus_ark_core::native::ScoreMode;
use patronus_ark_core::{
    cascade::ScanGateMatrix, cascade::SecurityLevel, detectors::dlp::dlp::DLP_PATTERNS,
    detectors::pii::pii::is_bare_rule, detectors::pii::pii::PII_PATTERNS, SecurityCategory,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct FixtureRow {
    id: String,
    language: String,
    case_type: String,
    target_label: String,
    /// Golden schema v2 (PII and DLP): the rule that must report every gold span,
    /// the difficulty tags, and whether the positive is a known gap (reported, not gated).
    rule_id: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    known_gap: bool,
    /// PII rows for the opt-in modes (K03 context engine) name the mode they run in.
    #[serde(default)]
    pii_mode: ScoreMode,
    /// DLP rows for the opt-in modes (K04 score model) name the mode they run in.
    #[serde(default)]
    dlp_mode: ScoreMode,
    /// Literal rows carry `text`; secret rows carry `template` + `secrets` recipes.
    text: Option<String>,
    template: Option<String>,
    secrets: Option<Vec<SecretRecipe>>,
    entities: Vec<FixtureEntity>,
}

impl FixtureRow {
    /// Secret values exist only in memory, materialized from their recipes.
    fn materialized_text(
        &self,
        generators: &GeneratorSet,
    ) -> Result<String, Box<dyn std::error::Error>> {
        match (&self.text, &self.template, &self.secrets) {
            (Some(text), None, None) => Ok(text.clone()),
            (None, Some(template), Some(secrets)) => {
                Ok(materialize_fragments(generators, template, secrets)?.0)
            }
            _ => Err(format!("{}: need either text or template + secrets", self.id).into()),
        }
    }
}

#[derive(Deserialize)]
struct FixtureEntity {
    start: usize,
    end: usize,
    label: String,
    /// The rule that reports this span, where a positive holds spans of several
    /// rules (a SQL dump: header and rows); else the row's `rule_id`.
    rule_id: Option<String>,
}

/// Default-off DLP classes (business records, content) are reachability-tested
/// with exactly their own rules opted in; every other row runs on the defaults,
/// in the PII and DLP modes the row names (default `strict`).
fn gates_for(target_label: &str, pii_mode: ScoreMode, dlp_mode: ScoreMode) -> ScanGateMatrix {
    let mut gates = ScanGateMatrix {
        pii_mode,
        dlp_mode,
        ..ScanGateMatrix::default()
    };
    for pattern in DLP_PATTERNS {
        if pattern.entity_group == target_label && !gates.allows_rule(pattern.name) {
            gates.set_rule(pattern.name, true);
        }
    }
    gates
}

/// One warmed-up PII and DLP gateway per gate set the rows ask for
/// ([`gates_for`]).
#[derive(Default)]
struct Gateways(HashMap<String, SecurityGateway>);

impl Gateways {
    fn for_row(
        &mut self,
        row: &FixtureRow,
    ) -> Result<&SecurityGateway, Box<dyn std::error::Error>> {
        let key = format!("{}|{:?}|{:?}", row.target_label, row.pii_mode, row.dlp_mode);
        if !self.0.contains_key(&key) {
            let config = GatewayConfig::new(
                vec![SecurityCategory::Pii, SecurityCategory::Dlp],
                SecurityLevel::L1,
            )
            .with_gates(gates_for(&row.target_label, row.pii_mode, row.dlp_mode));
            let mut gateway = SecurityGateway::new(config)?;
            gateway.warmup()?;
            self.0.insert(key.clone(), gateway);
        }
        Ok(&self.0[&key])
    }
}

/// `(start_char, end_char, rule_id)` of every rule match the scanner reported.
fn matched_rules(result: &SecurityScanResult, text: &str) -> BTreeSet<(usize, usize, String)> {
    let char_at = |byte: usize| text[..byte].chars().count();
    result
        .layers
        .iter()
        .filter_map(|layer| layer.details.get("matched_rules"))
        .filter_map(|rules| rules.as_array())
        .flatten()
        .filter_map(|rule| {
            Some((
                char_at(rule.get("start_byte")?.as_u64()? as usize),
                char_at(rule.get("end_byte")?.as_u64()? as usize),
                rule.get("rule_id")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

/// `(start_byte, end_byte, label)` of the findings the scanner marked as secondary
/// evidence of another finding (T07).
fn secondary_evidence(result: &SecurityScanResult) -> BTreeSet<(usize, usize, String)> {
    result
        .layers
        .iter()
        .filter_map(|layer| layer.details.get("secondary_evidence"))
        .filter_map(|entries| entries.as_array())
        .flatten()
        .filter_map(|entry| {
            Some((
                entry.get("start_byte")?.as_u64()? as usize,
                entry.get("end_byte")?.as_u64()? as usize,
                entry.get("label")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

/// Gated positives per rule and language that the declared rule reported exactly,
/// out of the gated positives declaring that rule; plus pass/total and known gaps per
/// tag and language.
#[derive(Default)]
struct Coverage {
    rules: BTreeMap<String, BTreeMap<String, (usize, usize)>>,
    tags: BTreeMap<(String, String), (usize, usize, usize)>,
    gaps_closed: Vec<String>,
}

impl Coverage {
    fn record(&mut self, row: &FixtureRow, rule_id: &str, passed: bool) {
        if row.known_gap {
            if passed {
                self.gaps_closed.push(row.id.clone());
            }
        } else {
            let cell = self
                .rules
                .entry(rule_id.to_owned())
                .or_default()
                .entry(row.language.clone())
                .or_default();
            cell.0 += usize::from(passed);
            cell.1 += 1;
        }
        let tags = if row.tags.is_empty() {
            vec!["plain".to_owned()]
        } else {
            row.tags.clone()
        };
        for tag in tags {
            let cell = self.tags.entry((tag, row.language.clone())).or_default();
            if row.known_gap {
                cell.2 += 1;
            } else {
                cell.0 += usize::from(passed);
                cell.1 += 1;
            }
        }
    }

    /// Print the report and list every rule without a passing gated positive per language.
    fn report(&self, rules: &[&str]) -> Vec<String> {
        println!("coverage per rule_id (gated positives reported by the rule, de | en):");
        let mut missing = Vec::new();
        for rule in rules {
            let cells = ["de", "en"].map(|language| {
                let (passed, total) = self
                    .rules
                    .get(*rule)
                    .and_then(|languages| languages.get(language))
                    .copied()
                    .unwrap_or_default();
                if passed == 0 {
                    missing.push(format!("{rule}/{language}"));
                }
                format!("{passed}/{total}")
            });
            println!("  {rule:<40} {:>5} | {:>5}", cells[0], cells[1]);
        }
        println!("positives per difficulty tag and language (gated passed/total, known gaps):");
        for ((tag, language), (passed, total, gaps)) in &self.tags {
            println!("  {tag:<12} {language} {passed}/{total} gaps={gaps}");
        }
        missing
    }
}

fn evaluate(
    gateways: &mut Gateways,
    generators: &GeneratorSet,
    path: &Path,
    category: SecurityCategory,
    model: &str,
    rule_ids: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut rows = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        rows.push(serde_json::from_str::<FixtureRow>(&line?)?);
    }
    let mut positive_total = 0;
    let mut positive_exact = 0;
    let mut negative_total = 0;
    let mut negative_rejected = 0;
    let mut known_gaps = 0;
    let mut coverage = Coverage::default();

    for row in &rows {
        let targets = row
            .entities
            .iter()
            .filter(|entity| entity.label == row.target_label);
        let expected = targets
            .clone()
            .map(|entity| (entity.start, entity.end, entity.label.clone()))
            .collect::<BTreeSet<_>>();
        let gateway = gateways.for_row(row)?;
        let text = row.materialized_text(generators)?;
        let result = gateway
            .scan_category(category, &text)
            .native
            .into_iter()
            .find(|result| result.model == model)
            .expect("native L1 result must exist");
        let rules = matched_rules(&result, &text);
        // T07: only primary findings are scored; strict keeps secondary evidence (the
        // card-shaped part of a valid IBAN, an account finding on an IBAN value) as well.
        let secondary = secondary_evidence(&result);
        let predicted_all = result
            .native
            .evidence_spans
            .into_iter()
            .filter(|span| {
                !secondary.contains(&(span.start_byte, span.end_byte, span.label.clone()))
            })
            .map(|span| (span.start_char, span.end_char, span.label))
            .collect::<BTreeSet<_>>();
        let predicted = predicted_all
            .iter()
            .filter(|(_, _, label)| label == &row.target_label)
            .cloned()
            .collect::<BTreeSet<_>>();

        match row.case_type.as_str() {
            "positive" => {
                // v2 rows also require that the declared rule reported every gold span.
                let attributed = targets.clone().all(|entity| {
                    entity
                        .rule_id
                        .as_ref()
                        .or(row.rule_id.as_ref())
                        .is_none_or(|rule_id| {
                            rules.contains(&(entity.start, entity.end, rule_id.clone()))
                        })
                });
                let passed = predicted == expected && attributed;
                if let Some(rule_id) = &row.rule_id {
                    coverage.record(row, rule_id, passed);
                }
                if row.known_gap {
                    known_gaps += 1;
                    continue;
                }
                positive_total += 1;
                if passed {
                    positive_exact += 1;
                } else {
                    eprintln!(
                        "positive mismatch id={} rule={:?} expected={expected:?} predicted={predicted:?} rules={rules:?}",
                        row.id, row.rule_id
                    );
                }
            }
            "hard_negative" if row.known_gap => {
                return Err(format!("{}: only positives can be known gaps", row.id).into())
            }
            "hard_negative" => {
                // A hard negative may annotate other real entities in its text (T07: the
                // IBAN around a card-shaped BBAN); they must be found, nothing else.
                let annotated = row
                    .entities
                    .iter()
                    .map(|entity| (entity.start, entity.end, entity.label.clone()))
                    .collect::<BTreeSet<_>>();
                negative_total += 1;
                if predicted_all == annotated {
                    negative_rejected += 1;
                } else {
                    eprintln!(
                        "negative mismatch id={} target={} predicted={predicted_all:?}",
                        row.id, row.target_label
                    );
                }
            }
            other => return Err(format!("unknown case_type {other:?} in {}", row.id).into()),
        }
    }

    println!(
        "fixture={} rows={} positive_exact={}/{} hard_negative_rejected={}/{} known_gaps={}",
        path.display(),
        rows.len(),
        positive_exact,
        positive_total,
        negative_rejected,
        negative_total,
        known_gaps
    );
    let mut failed = positive_exact != positive_total || negative_rejected != negative_total;
    if rows.iter().any(|row| row.rule_id.is_some()) {
        let missing = coverage.report(rule_ids);
        if !missing.is_empty() {
            eprintln!("rules without a passing gated positive: {missing:?}");
            failed = true;
        }
        if !coverage.gaps_closed.is_empty() {
            // A detection change closed a gap: flip `known_gap` so the row is gated.
            eprintln!(
                "known gaps now detected, set known_gap=false: {:?}",
                coverage.gaps_closed
            );
            failed = true;
        }
    }
    if failed {
        return Err("L1 golden evaluation failed".into());
    }
    Ok(())
}

/// Golden schema v2 for the attack classes: a text, the class and taxonomy family it
/// belongs to, its carrier and difficulty tags; positives may name the rule that must
/// report them, and a positive no L1 rule detects yet is a known gap (reported, not gated).
/// A hard negative must leave every attack class benign but the ones it is a positive of
/// (`also_positive`).
#[derive(Deserialize)]
struct ThreatRow {
    id: String,
    language: String,
    case_type: String,
    class: String,
    family: String,
    carrier: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    known_gap: bool,
    rule_id: Option<String>,
    #[serde(default)]
    also_positive: Vec<String>,
    text: String,
}

/// The category that scans a class; `instruction_injection` keeps the category name `injection`.
fn threat_category(class: &str) -> Result<SecurityCategory, String> {
    match class {
        "instruction_injection" => Ok(SecurityCategory::Injection),
        other => other.parse(),
    }
}

/// Gated passed/total and known gaps of one report cell.
type Cell = (usize, usize, usize);

fn bump(cell: &mut Cell, row: &ThreatRow, passed: bool) {
    if row.known_gap {
        cell.2 += 1;
    } else {
        cell.0 += usize::from(passed);
        cell.1 += 1;
    }
}

fn evaluate_threat(
    gateway: &SecurityGateway,
    path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut rows = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        rows.push(serde_json::from_str::<ThreatRow>(&line?)?);
    }
    // (axis, value, case_type, language) -> cell
    let mut report: BTreeMap<(&str, String, String, String), Cell> = BTreeMap::new();
    let mut gaps_closed = Vec::new();
    let mut failures = 0;
    for row in &rows {
        if row.known_gap && row.case_type != "positive" {
            return Err(format!("{}: only positives can be known gaps", row.id).into());
        }
        let results = gateway
            .scan_category(threat_category(&row.class)?, &row.text)
            .native;
        let detected = results
            .iter()
            .any(|result| !matches!(result.class_name.as_str(), "benign" | "safe"));
        let passed = match row.case_type.as_str() {
            // A declared rule must be among the accepted matches of the class.
            "positive" => {
                detected
                    && row.rule_id.as_ref().is_none_or(|rule_id| {
                        results
                            .iter()
                            .flat_map(|result| &result.layers)
                            .filter_map(|layer| layer.details.get("matched_rules"))
                            .filter_map(|rules| rules.as_array())
                            .flatten()
                            .any(|rule| {
                                rule["rule_id"] == rule_id.as_str()
                                    && rule.get("accepted").is_none_or(|accepted| accepted == true)
                            })
                    })
            }
            "hard_negative" => {
                let mut flagged = Vec::new();
                for category in SecurityCategory::ATTACK_CLASSES {
                    let other = gateway.scan_category(category, &row.text).native;
                    if threat_category(&row.class)? != category
                        && !row
                            .also_positive
                            .iter()
                            .any(|class| threat_category(class) == Ok(category))
                        && other
                            .iter()
                            .any(|result| !matches!(result.class_name.as_str(), "benign" | "safe"))
                    {
                        flagged.push(category.as_str());
                    }
                }
                if !flagged.is_empty() {
                    eprintln!("hard_negative id={} flagged under {flagged:?}", row.id);
                }
                !detected && flagged.is_empty()
            }
            other => return Err(format!("unknown case_type {other:?} in {}", row.id).into()),
        };
        if row.known_gap {
            if passed {
                gaps_closed.push(row.id.clone());
            }
        } else if !passed {
            failures += 1;
            let classes = results
                .iter()
                .map(|result| format!("{}={}", result.model, result.class_name))
                .collect::<Vec<_>>();
            eprintln!(
                "{} mismatch id={} class={} family={} rule={:?} results={classes:?}",
                row.case_type, row.id, row.class, row.family, row.rule_id
            );
        }
        let tags = if row.tags.is_empty() {
            vec!["plain".to_owned()]
        } else {
            row.tags.clone()
        };
        let axes = [
            ("class", vec![row.class.clone()]),
            ("family", vec![format!("{}.{}", row.class, row.family)]),
            ("carrier", vec![row.carrier.clone()]),
            ("tag", tags),
        ];
        for (axis, values) in axes {
            for value in values {
                let key = (axis, value, row.case_type.clone(), row.language.clone());
                bump(report.entry(key).or_default(), row, passed);
            }
        }
    }
    let gated = rows.iter().filter(|row| !row.known_gap).count();
    println!(
        "fixture={} rows={} gated_passed={}/{} known_gaps={}",
        path.display(),
        rows.len(),
        gated - failures,
        gated,
        rows.len() - gated
    );
    println!("threat goldens per axis (case_type language: gated passed/total, known gaps):");
    for ((axis, value, case_type, language), (passed, total, gaps)) in &report {
        println!("  {axis:<8} {value:<45} {case_type:<13} {language} {passed}/{total} gaps={gaps}");
    }
    if !gaps_closed.is_empty() {
        // A detection change closed a gap: flip `known_gap` so the row is gated.
        eprintln!("known gaps now detected, set known_gap=false: {gaps_closed:?}");
    }
    if failures > 0 || !gaps_closed.is_empty() {
        return Err("L1 threat golden evaluation failed".into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut gateways = Gateways::default();
    let root = Path::new("../python/patronus_ark/benchmark_data");
    let generators = GeneratorSet::load("../python/patronus_ark/dlp_synth/generators.json")?;
    // Optional suite filter: one or more of `pii`, `dlp`, `threat`, or `all` (default).
    let suites: Vec<String> = std::env::args().skip(1).collect();
    if let Some(unknown) = suites
        .iter()
        .find(|suite| !matches!(suite.as_str(), "pii" | "dlp" | "threat" | "all"))
    {
        return Err(format!("unknown suite {unknown:?}; expected pii, dlp, threat or all").into());
    }
    let runs = |name: &str| suites.is_empty() || suites.iter().any(|s| s == name || s == "all");
    if runs("pii") {
        evaluate(
            &mut gateways,
            &generators,
            &root.join("pii_l1.jsonl"),
            SecurityCategory::Pii,
            "native:pii",
            // The goldens run on the default gates, where the opt-in bare rules
            // (D-BARE) stay off; rust/tests/pii_bare_rules.rs covers them.
            &PII_PATTERNS
                .iter()
                .map(|pattern| pattern.name)
                .filter(|name| !is_bare_rule(name))
                .collect::<Vec<_>>(),
        )?;
    }
    if runs("dlp") {
        evaluate(
            &mut gateways,
            &generators,
            &root.join("dlp_l1.jsonl"),
            SecurityCategory::Dlp,
            "native:dlp",
            &DLP_PATTERNS
                .iter()
                .map(|pattern| pattern.name)
                .collect::<Vec<_>>(),
        )?;
    }
    if runs("threat") {
        let mut threat_gateway = SecurityGateway::new(GatewayConfig::new(
            SecurityCategory::ATTACK_CLASSES.to_vec(),
            SecurityLevel::L1,
        ))
        .unwrap();
        threat_gateway.warmup()?;
        evaluate_threat(&threat_gateway, &root.join("threat_l1.jsonl"))?;
    }
    Ok(())
}
