// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cedar policies over `patronus.tool_facts/1`: one `call` request per tool
//! call (`data/tool.cedarschema`), the core policies of the `tool-call` block
//! (its `core.cedar` metadata) and user policies from the runtime
//! configuration in the same format: `forbid` only, `@id("user.*")`,
//! `@decision("block"|"ask")`, optional `@title`, `action == Action::"call"`,
//! validated against the schema. The tiers, loading and evaluation are the
//! shared ones of [`crate::detectors::facts_common::policies`], as for Cat;
//! Husky has no bundle-default rules, so its allowlist stays empty.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::LazyLock;

use cedar_policy::{EntityUid, RestrictedExpression, Schema};

use super::facts::ToolFacts;
use super::ToolConfig;
use crate::detectors::facts_common::cedar::{self, ContextPairs, PolicyScope};
pub use crate::detectors::facts_common::cedar::{Decision, PolicyHit, Tier};
use crate::detectors::facts_common::policies::{
    PolicyDomain, PolicySource, TieredPolicies, UserPolicyConfig,
};

/// The Cedar schema the `call` requests are built in. A block's
/// `schema.cedarschema` must equal it.
pub(crate) const SCHEMA: &str = include_str!("data/tool.cedarschema");

static CEDAR_SCHEMA: LazyLock<Schema> = LazyLock::new(|| cedar::schema(SCHEMA, "tool facts"));
static PRINCIPAL: LazyLock<EntityUid> =
    LazyLock::new(|| EntityUid::from_str(r#"Agent::"agent""#).expect("principal"));
static RESOURCE: LazyLock<EntityUid> =
    LazyLock::new(|| EntityUid::from_str(r#"Tool::"tool""#).expect("resource"));
static CALL_ACTION: LazyLock<EntityUid> =
    LazyLock::new(|| EntityUid::from_str(r#"Action::"call""#).expect("action"));

/// Prefix of tool policy ids in the shared L1 `rules` gates:
/// `tool.core.secret_to_egress`, `tool.user.new_recipient`.
pub const RULE_PREFIX: &str = "tool.";

/// The one request scope: a tool call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call;

impl PolicyScope for Call {
    const ALL: &'static [Self] = &[Call];

    fn action(self) -> &'static EntityUid {
        &CALL_ACTION
    }
}

impl PolicyDomain for Call {
    const RULE_PREFIX: &'static str = RULE_PREFIX;

    fn schema() -> &'static Schema {
        &CEDAR_SCHEMA
    }

    fn principal() -> &'static EntityUid {
        &PRINCIPAL
    }

    fn resource() -> &'static EntityUid {
        &RESOURCE
    }
}

/// The Cedar schema of the `call` requests.
pub fn schema() -> &'static Schema {
    &CEDAR_SCHEMA
}

/// User policies from the runtime configuration ([`UserPolicyConfig`]; the
/// allowlist stays empty: Husky has no bundle-default rules to lower).
pub type ToolPolicyConfig = UserPolicyConfig;

impl PolicySource for ToolConfig {
    fn policy_dirs(&self) -> &[std::path::PathBuf] {
        &self.policy_dirs
    }

    fn policies(&self) -> &[String] {
        &self.policies
    }
}

/// The loaded policies: the block's core set plus the configured user
/// policies.
pub type ToolPolicies = TieredPolicies<Call>;

impl TieredPolicies<Call> {
    /// The core policies of a block (`core.cedar`, `core.*` ids) and the user
    /// policies of `config`.
    pub fn with_core(core: &str, config: &ToolPolicyConfig) -> Result<Self, String> {
        Self::new(Vec::new(), core, None)?.configure(config)
    }

    /// The fired policies, strongest first, and the decision. `known_targets`
    /// are receivers the host approved before (for user policies on new
    /// receivers). A policy whose id `allows_rule` refuses never fires.
    pub fn evaluate(
        &self,
        facts: &ToolFacts,
        known_targets: &[String],
        allows_rule: impl Fn(&str) -> bool,
    ) -> Result<(Decision, Vec<PolicyHit>), String> {
        let request = ("call".to_string(), Call, context(facts, known_targets));
        let (hits, _) = self.cedar().evaluate([request], &[], allows_rule)?;
        let decision = hits
            .iter()
            .map(|h| h.decision)
            .max()
            .unwrap_or(Decision::Allow);
        Ok((decision, hits))
    }
}

fn set<'a>(items: impl IntoIterator<Item = &'a str>) -> RestrictedExpression {
    let unique: BTreeSet<&str> = items.into_iter().collect();
    RestrictedExpression::new_set(
        unique
            .into_iter()
            .map(|s| RestrictedExpression::new_string(s.to_string())),
    )
}

/// The context of the `call` request (`CallContext` of the schema).
pub fn context(facts: &ToolFacts, known_targets: &[String]) -> ContextPairs {
    let m = &facts.model;
    let flows: Vec<String> = facts
        .flows
        .iter()
        .flat_map(|f| {
            [
                format!("{}>{}", f.data, f.sink),
                format!("{}>{}>{}", f.data, f.sink, f.via),
            ]
        })
        .collect();
    let objects: Vec<String> = facts
        .objects
        .iter()
        .filter_map(|o| o.access.as_ref().map(|a| format!("{a}@{}", o.class)))
        .collect();
    // the call reaches outside: a public host, a recipient, or a publish sink
    let external = facts.network.iter().any(|n| n.scope == "PUBLIC")
        || !facts.recipients.is_empty()
        || m.sinks.iter().any(|s| s == "publish");
    let s = |v: &str| RestrictedExpression::new_string(v.to_string());
    vec![
        ("tool".into(), s(&facts.tool.name)),
        ("server".into(), s(&facts.tool.server)),
        ("paw".into(), s(m.paw.as_deref().unwrap_or(""))),
        ("sight".into(), s(m.sight.as_deref().unwrap_or(""))),
        ("sinks".into(), set(m.sinks.iter().map(String::as_str))),
        ("sources".into(), set(m.sources.iter().map(String::as_str))),
        ("objects".into(), set(objects.iter().map(String::as_str))),
        (
            "classes".into(),
            set(facts.objects.iter().map(|o| o.class.as_str())),
        ),
        (
            "hosts".into(),
            set(facts.network.iter().map(|n| n.host.as_str())),
        ),
        (
            "net_scopes".into(),
            set(facts.network.iter().map(|n| n.scope.as_str())),
        ),
        (
            "recipient_kinds".into(),
            set(facts.recipients.iter().map(|r| r.kind.as_str())),
        ),
        (
            "recipient_domains".into(),
            set(facts
                .recipients
                .iter()
                .map(|r| r.domain.as_str())
                .filter(|d| !d.is_empty())),
        ),
        ("atoms".into(), set(facts.atoms.iter().map(String::as_str))),
        ("flows".into(), set(flows.iter().map(String::as_str))),
        ("shell".into(), RestrictedExpression::new_bool(facts.shell)),
        ("external".into(), RestrictedExpression::new_bool(external)),
        (
            "session_sources".into(),
            set(facts.session.sources.iter().map(String::as_str)),
        ),
        (
            "session_tool_sources".into(),
            set(facts.session.tool_sources.iter().map(String::as_str)),
        ),
        (
            "session_objects".into(),
            set(facts.session.objects.iter().map(String::as_str)),
        ),
        (
            "linked".into(),
            set(facts.linked.iter().map(String::as_str)),
        ),
        (
            "targets".into(),
            set(facts.targets.iter().map(String::as_str)),
        ),
        (
            "known_targets".into(),
            set(known_targets.iter().map(String::as_str)),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::tool::testing::CORE_POLICIES;

    fn with_config(config: &ToolPolicyConfig) -> Result<ToolPolicies, String> {
        ToolPolicies::with_core(CORE_POLICIES, config)
    }

    #[test]
    fn core_policies_compile_and_validate() {
        let p = with_config(&ToolPolicyConfig::default()).unwrap();
        assert_eq!(p.len(), 20);
        assert!(p
            .list()
            .iter()
            .all(|(id, tier, _, _)| id.starts_with("core.") && *tier == Tier::Core));
    }

    #[test]
    fn user_policies_need_user_ids_and_the_schema() {
        let ok = r#"@id("user.no_github_delete") @decision("block")
            forbid (principal, action == Action::"call", resource)
            when { context.server == "github" && context.paw == "delete" };"#;
        let user = |source: String| ToolPolicyConfig {
            user_policies: vec![source],
            ..ToolPolicyConfig::default()
        };
        assert_eq!(with_config(&user(ok.into())).unwrap().len(), 21);
        let bad_id = ok.replace("user.no_github_delete", "core.mine");
        assert!(with_config(&user(bad_id)).is_err());
        let bad_field = ok.replace("context.server", "context.nope");
        assert!(with_config(&user(bad_field)).is_err());
        // Without a block the user policies validate alone.
        assert_eq!(ToolPolicies::validate(&user(ok.into())), Ok(()));
        assert!(
            ToolPolicies::validate(&user(ok.replace("context.server", "context.nope"))).is_err()
        );
    }
}
