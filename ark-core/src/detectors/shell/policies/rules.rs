// SPDX-License-Identifier: MIT OR Apache-2.0
//! The translated DefenseClaw rules of a block (`dc_rules.json`) at their
//! gated level: Cat's bundle-default tier.

use std::collections::HashMap;

use cedar_policy::{Policy, PolicyId};
use serde::Deserialize;

use super::{Decision, Rule, Tier, RULE_PREFIX};
use crate::detectors::facts_common::cedar::CedarRule;

/// A record of `dc_rules.json`.
#[derive(Deserialize)]
pub(super) struct DcRule {
    pub(super) id: String,
    status: String,
    bucket: String,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    /// Missing on rules that were not translated.
    #[serde(default)]
    condition: Option<String>,
    #[serde(default)]
    pattern: Option<String>,
}

/// The translated DefenseClaw rules of the `dc_rules.json` document `json`
/// that ship (`status == translated`, not the held-out test bucket) at their
/// gated level, in file order.
pub(super) fn dc_rules(json: &str, levels: &HashMap<String, String>) -> Result<Vec<Rule>, String> {
    let records: Vec<DcRule> =
        serde_json::from_str(json).map_err(|error| format!("dc_rules.json: {error}"))?;
    let mut rules = Vec::new();
    for record in records {
        if record.status != "translated" || record.bucket == "test" {
            continue;
        }
        let Some(level) = levels
            .get(&record.id)
            .and_then(|l| Decision::parse_level(l))
        else {
            continue;
        };
        if !matches!(
            record.tier.as_deref(),
            None | Some("") | Some("bundle-default")
        ) {
            return Err(format!("{}: unexpected tier", record.id));
        }
        let action = record.scope.as_deref().unwrap_or("segment");
        let condition = record
            .condition
            .ok_or_else(|| format!("{}: translated rule without condition", record.id))?;
        let text = format!(
            r#"forbid(principal, action == Action::"{action}", resource) when {{ {condition} }};"#
        );
        let policy = Policy::parse(Some(PolicyId::new(&record.id)), text)
            .map_err(|error| format!("{}: {error}", record.id))?;
        rules.push(CedarRule::new(
            RULE_PREFIX,
            Tier::BundleDefault,
            record
                .title
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| record.id.clone()),
            level,
            policy,
            record.pattern.filter(|p| !p.is_empty()),
        )?);
    }
    Ok(rules)
}
