// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy layer the facts detectors share on top of [`super::cedar`]:
//! core rules from a block's Cedar source, optional bundle-default rules, the
//! user policies and allowlist of the runtime configuration, their validation
//! and the swap of the user policies.
//!
//! Tiers:
//! - `core`: the block's `core.cedar` (`core.*` ids), at its `@decision` or
//!   at the level a release's validation gate gave it. Never lowered.
//! - `bundle-default`: rules a detector translates itself (Cat's DefenseClaw
//!   rules). The allowlist may lower a `block` to `ask`; nothing goes to allow.
//! - `user`: Cedar sources from the runtime configuration, in the same format
//!   as `core.cedar`: `forbid` only, `@id("user.*")`,
//!   `@decision("block"|"ask")`, optional `@title`, validated against the
//!   schema, with ids unique across all tiers.
//!
//! Cat's [`ShellPolicies`](crate::detectors::shell::policies::ShellPolicies)
//! adds its rule patterns on top; Husky's
//! [`ToolPolicies`](crate::detectors::tool::ToolPolicies) is this layer over
//! its one `call` scope.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use cedar_policy::{EntityUid, Schema};
use regex::Regex;

use super::cedar::{self, CedarPolicies, CedarRule, Decision, PolicyScope, Tier};

static USER_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^user\.[A-Za-z0-9_.-]{1,64}$").expect("user id"));

/// The request scopes of a detector together with what its policies run
/// against: the Cedar schema, the request principal and resource, and the
/// prefix of its policy ids in the shared L1 `rules` gates.
pub trait PolicyDomain: PolicyScope {
    /// Prefix of the detector's policy ids in the L1 `rules` gates (`cat.`,
    /// `tool.`).
    const RULE_PREFIX: &'static str;
    /// The Cedar schema the policies are validated against.
    fn schema() -> &'static Schema;
    /// The principal every request runs as.
    fn principal() -> &'static EntityUid;
    /// The resource every request runs on.
    fn resource() -> &'static EntityUid;
}

/// A detector configuration that names user policies: directories of
/// `.cedar` files, inline Cedar sources and, where the detector has
/// bundle-default rules, an allowlist.
pub trait PolicySource {
    /// Directories of user `.cedar` policies, read in file-name order.
    fn policy_dirs(&self) -> &[PathBuf];
    /// Inline user policies, applied after the `policy_dirs` files.
    fn policies(&self) -> &[String];
    /// Bundle-default policy id -> `"ask"`; none by default.
    fn allowlist(&self) -> Option<&BTreeMap<String, String>> {
        None
    }
}

fn lowers_to_ask(id: &str, to: &str) -> Result<(), String> {
    if to == "ask" {
        Ok(())
    } else {
        Err(format!(
            "allowlist {id}: a policy can only be lowered to ask"
        ))
    }
}

/// User policies and allowlist from the runtime configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserPolicyConfig {
    /// Cedar sources of user policies; one source may hold several policies.
    pub user_policies: Vec<String>,
    /// Bundle-default policy id -> `"ask"`.
    pub allowlist: BTreeMap<String, String>,
}

impl UserPolicyConfig {
    /// The user policies and allowlist of a detector configuration: the
    /// `*.cedar` files of its `policy_dirs`, then its inline `policies`, and
    /// its allowlist.
    pub fn load(config: &impl PolicySource) -> Result<Self, String> {
        let mut loaded = Self {
            allowlist: config.allowlist().cloned().unwrap_or_default(),
            ..Self::default()
        };
        for dir in config.policy_dirs() {
            loaded.add_cedar_dir(dir)?;
        }
        loaded
            .user_policies
            .extend(config.policies().iter().cloned());
        Ok(loaded)
    }

    /// Add the `*.cedar` files of `dir`, in file-name order.
    pub fn add_cedar_dir(&mut self, dir: &Path) -> Result<(), String> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|error| format!("failed to read {}: {error}", dir.display()))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "cedar"))
            .collect();
        files.sort();
        for file in files {
            self.user_policies.push(
                std::fs::read_to_string(&file)
                    .map_err(|error| format!("failed to read {}: {error}", file.display()))?,
            );
        }
        Ok(())
    }
}

/// The loaded policies of one detector: bundle-default and core rules (the
/// block's), plus the configured user policies and allowlist.
pub struct TieredPolicies<S> {
    policies: CedarPolicies<S>,
    /// The first `base` rules are the block's: bundle-default, then core.
    base: usize,
}

impl<S: PolicyDomain> TieredPolicies<S> {
    /// Policies of a Cedar source in the `core.cedar` format, ordered by id:
    /// `core.*` ids in the core and bundle-default tiers, `user.*` ids in the
    /// user tier. With `levels` (a release's validation gate) a policy takes
    /// the level listed for its id and is dropped without one.
    pub fn parse(
        source: &str,
        tier: Tier,
        levels: Option<&HashMap<String, String>>,
    ) -> Result<Vec<CedarRule<S>>, String> {
        cedar::parse_annotated(
            source,
            tier,
            levels,
            |id| match tier {
                Tier::User => USER_ID.is_match(id),
                _ => id.starts_with("core."),
            },
            S::RULE_PREFIX,
        )
    }

    /// The `bundle` rules, then the core rules of the Cedar source `core`
    /// (at the gated `levels` when given), without user policies.
    pub fn new(
        bundle: Vec<CedarRule<S>>,
        core: &str,
        levels: Option<&HashMap<String, String>>,
    ) -> Result<Self, String> {
        let mut rules = bundle;
        rules.extend(Self::parse(core, Tier::Core, levels)?);
        let base = rules.len();
        Self::build(rules, base, BTreeMap::new())
    }

    /// No policies.
    pub fn none() -> Self {
        Self::build(Vec::new(), 0, BTreeMap::new()).expect("empty policy set")
    }

    fn build(
        rules: Vec<CedarRule<S>>,
        base: usize,
        allowlist: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let policies = CedarPolicies::build(
            S::schema(),
            rules,
            allowlist,
            S::principal().clone(),
            S::resource().clone(),
        )?;
        Ok(Self { policies, base })
    }

    /// These policies with the configured user policies and allowlist,
    /// replacing earlier ones.
    pub fn configure(&self, config: &UserPolicyConfig) -> Result<Self, String> {
        let base = &self.policies.rules()[..self.base];
        let mut rules = base.to_vec();
        for source in &config.user_policies {
            for rule in Self::parse(source, Tier::User, None)? {
                cedar::validate(S::schema(), std::slice::from_ref(&rule))
                    .map_err(|error| format!("{}: {error}", rule.id()))?;
                if rules.iter().any(|r| r.id() == rule.id()) {
                    return Err(format!("policy id {} is not unique", rule.id()));
                }
                rules.push(rule);
            }
        }
        for (id, to) in &config.allowlist {
            lowers_to_ask(id, to)?;
            let tier = base.iter().find(|r| r.id() == id).map(|r| r.tier);
            if tier != Some(Tier::BundleDefault) {
                return Err(format!(
                    "allowlist {id}: only loaded bundle-default policies can be lowered (tier: {})",
                    tier.map_or("unknown", Tier::as_str)
                ));
            }
        }
        Self::build(rules, self.base, config.allowlist.clone())
    }

    /// Check what holds without a block: every user policy of `config`
    /// compiles and validates with a unique `user.*` id, and the allowlist
    /// lowers to ask only. Whether an allowlisted id is a bundle-default
    /// policy is checked when the block's policies apply the config.
    pub fn validate(config: &UserPolicyConfig) -> Result<(), String> {
        Self::none().configure(&UserPolicyConfig {
            user_policies: config.user_policies.clone(),
            allowlist: BTreeMap::new(),
        })?;
        config
            .allowlist
            .iter()
            .try_for_each(|(id, to)| lowers_to_ask(id, to))
    }

    /// The evaluable policy set.
    pub fn cedar(&self) -> &CedarPolicies<S> {
        &self.policies
    }

    /// The loaded policies, user policies included.
    pub fn rules(&self) -> &[CedarRule<S>] {
        self.policies.rules()
    }

    /// Number of loaded policies, user policies included.
    pub fn len(&self) -> usize {
        self.policies.rules().len()
    }

    /// Whether no policy is loaded.
    pub fn is_empty(&self) -> bool {
        self.policies.rules().is_empty()
    }

    /// The loaded policies: id, tier, decision and title.
    pub fn list(&self) -> Vec<(String, Tier, Decision, String)> {
        self.policies
            .rules()
            .iter()
            .map(|r| (r.id().to_string(), r.tier, r.level, r.title.clone()))
            .collect()
    }
}
