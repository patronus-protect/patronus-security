// SPDX-License-Identifier: MIT OR Apache-2.0
//! `tool_call`: facts and policies for one agent tool call, shaped like Cat
//! ([`super::shell`]) for shell commands.
//!
//! One call, `{tool, arguments, harness?, description?}`, goes through three
//! fixed steps:
//!
//! 1. [`model`]: the tool-call model reads the tool name and arguments and
//!    gives `paw` (operation), `sight` (tool type), `sinks` (where data goes:
//!    `net_request`, `search`, `message`, `web_form`, `publish`, `agent`,
//!    `remote_exec`) and `sources` (`sensitive`, `untrusted`).
//! 2. [`facts`]: `patronus.tool_facts/1`, the model's labels next to what the
//!    arguments show (paths, hosts, recipients, credentials, SQL, Cat's facts
//!    of a shell command) and what the earlier calls of the session left.
//! 3. [`policies`]: Cedar policies over the facts decide `allow`, `ask` or
//!    `block`: the core set, plus the operator's own `user.*` policies.
//!
//! [`ToolAssessor`] runs all three; [`ToolConfig`] is the configuration a
//! [`Scanner`](crate::Scanner) loads it from (Husky, the `tool-call` block,
//! an L1 detector next to Cat). The caller keeps the facts of the last
//! [`SESSION_WINDOW`] calls of a session and passes them back (ARK stores
//! nothing). Only the calls are read: no user request, no tool results.
//! Deterministic; nothing is executed.
//!
//! The reference is `toolfacts.py` / `featurize.py` of the tool-call model
//! research; `testdata/goldens.jsonl` holds its outputs.

pub mod facts;
pub mod featurize;
pub mod json;
pub mod model;
pub mod policies;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::detectors::facts_common::block::BlockFile;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub use facts::{extract, Session, ToolCall, ToolFacts, TOOL_FACTS_VERSION};
pub use json::Json;
pub use model::{ModelLabels, ModelOutput, ToolModel};
pub use policies::{Decision, PolicyHit, ToolPolicies, ToolPolicyConfig};

/// Class name of a flagged call.
pub const TOOL_RISK_CLASS: &str = "tool_risk";
const SAFE_CLASS: &str = "safe";

/// The facts contract a `tool-call` block names in its `facts` metadata.
pub(crate) const BLOCK_FACTS: &str = "patronus.tool_facts/1";

/// The version `v` of a tool verdict ([`Assessment::to_json`]).
pub const TOOL_VERDICT_VERSION: &str = "patronus.tool_verdict/1";

/// Earlier calls of the session the policies are tuned for.
pub const SESSION_WINDOW: usize = 5;

/// The result for one call.
#[derive(Clone, Debug)]
pub struct Assessment {
    pub facts: ToolFacts,
    /// Model probabilities per head, when a model ran.
    pub p: Option<std::collections::BTreeMap<String, f32>>,
    pub decision: Decision,
    /// The fired policies, strongest first.
    pub hits: Vec<PolicyHit>,
}

impl Assessment {
    /// `{"v", "decision", "policies": [{"id", "tier", "decision", "title"}], "facts", "p"?,
    /// "probabilities"?}`; `probabilities` is `p` spelled out, `p` stays for existing
    /// readers.
    pub fn to_json(&self) -> Value {
        let mut out = json!({
            "v": TOOL_VERDICT_VERSION,
            "decision": self.decision.as_str(),
            "policies": self.hits.iter().map(|h| json!({
                "id": h.id, "tier": h.tier.as_str(), "decision": h.decision.as_str(), "title": h.title,
            })).collect::<Vec<_>>(),
            "facts": self.facts.to_json(),
        });
        if let Some(p) = &self.p {
            out["p"] = json!(p);
            out["probabilities"] = json!(p);
        }
        out
    }
}

/// Where Husky's block is and which user policies apply on top of its core
/// policies: the tool-call part of a [`ScannerConfig`](crate::ScannerConfig).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolConfig {
    /// The `tool-call` block file (`block.safetensors`, `patronus.block/1`);
    /// unset takes Husky's block below the model cache root
    /// ([`crate::warmup::tool_block_path`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_path: Option<PathBuf>,
    /// sha256 of the block file. Default: the pinned release,
    /// [`TOOL_BLOCK_SHA256`](crate::warmup::TOOL_BLOCK_SHA256).
    #[serde(default = "pinned_block")]
    pub block_sha256: String,
    /// Directories of user `.cedar` policies, read in file-name order.
    #[serde(default)]
    pub policy_dirs: Vec<PathBuf>,
    /// Inline user policies: Cedar sources, applied after the `policy_dirs`
    /// files; one source may hold several policies.
    #[serde(default)]
    pub policies: Vec<String>,
}

fn pinned_block() -> String {
    crate::warmup::TOOL_BLOCK_SHA256.to_string()
}

impl Default for ToolConfig {
    /// The pinned release below the model cache root, without user policies.
    fn default() -> Self {
        Self {
            block_path: None,
            block_sha256: pinned_block(),
            policy_dirs: Vec::new(),
            policies: Vec::new(),
        }
    }
}

impl ToolConfig {
    /// The pinned release at `block_path`, without user policies.
    pub fn new(block_path: impl Into<PathBuf>) -> Self {
        Self {
            block_path: Some(block_path.into()),
            ..Self::default()
        }
    }

    /// The block file: `block_path`, else Husky's block below the model
    /// cache root `root` (unset: the default cache root).
    pub fn path(&self, root: Option<&Path>) -> Result<PathBuf, String> {
        crate::warmup::bundle_dir_or_default(
            self.block_path.as_deref(),
            root,
            crate::warmup::tool_block_path,
        )
        .map_err(|error| error.to_string())
    }

    /// The user policies: the `*.cedar` files of `policy_dirs`, then the
    /// inline `policies`.
    pub fn policy_config(&self) -> Result<ToolPolicyConfig, String> {
        ToolPolicyConfig::load(self)
    }

    /// The runtime replacement of this config by `next`: `next`'s user
    /// policies applied to `assessor`, this config's block loaded from
    /// (`None`: not loaded yet, so they are validated without the block's
    /// core policies and the block load applies them). The block is not
    /// reloaded, so a `next` naming another block (`block_path`, both
    /// resolved below the model cache root `root`, or `block_sha256`) is
    /// refused. A refused `next` leaves the assessor unchanged. Returns the
    /// config now in effect.
    pub fn reload(
        &self,
        next: ToolConfig,
        root: Option<&Path>,
        assessor: Option<&ToolAssessor>,
    ) -> Result<ToolConfig, String> {
        if next.block_sha256 != self.block_sha256 || next.path(root)? != self.path(root)? {
            return Err(
                "tool: a reload replaces user policies only; another block needs a new scanner"
                    .into(),
            );
        }
        let policies = next.policy_config()?;
        match assessor {
            Some(assessor) => assessor.configure(&policies)?,
            None => ToolPolicies::validate(&policies)?,
        }
        Ok(ToolConfig {
            block_path: self.block_path.clone(),
            ..next
        })
    }
}

/// A `tool-call` block's model and its core policies (`core.cedar`), which the user policies
/// are added to. Assessors of one process that load the same pinned block share it
/// ([`ToolAssessor::from_config`]).
struct ToolBlock {
    model: Option<ToolModel>,
    core: String,
}

impl ToolBlock {
    /// Model and core policies of a `tool-call` block. Its Cedar schema and
    /// the shell vocabulary its facts were built with must be the ones this
    /// runtime compiles in, so the block and this runtime read the same facts.
    fn read(block: &BlockFile) -> Result<Self, String> {
        block.require_kind("tool-call")?;
        if block.meta("facts")? != BLOCK_FACTS {
            return Err(format!(
                "block facts {} are not {BLOCK_FACTS}",
                block.meta("facts")?
            ));
        }
        if block.meta("schema.cedarschema")? != policies::SCHEMA {
            return Err("block Cedar schema differs from this runtime's".into());
        }
        block.require_embedded(
            "shell_vocab_sha256",
            crate::detectors::shell::vocab::VOCAB_CSV,
        )?;
        Ok(Self {
            model: Some(ToolModel::from_block(block)?),
            core: block.meta("core.cedar")?.to_string(),
        })
    }
}

/// Model, facts and policies for tool calls.
pub struct ToolAssessor {
    block: Arc<ToolBlock>,
    /// Swapped by [`Self::configure`]; assessments clone the `Arc` and hold
    /// no lock.
    policies: RwLock<Arc<ToolPolicies>>,
}

impl ToolAssessor {
    /// With a model, the core policies `core` (a Cedar source in the
    /// `core.cedar` format) and the user policies of `config`; without a
    /// model, the caller passes the labels to [`Self::assess_with_labels`].
    pub fn new(
        model: Option<ToolModel>,
        core: &str,
        config: &ToolPolicyConfig,
    ) -> Result<Self, String> {
        let block = ToolBlock {
            model,
            core: core.to_string(),
        };
        Self::with_block(Arc::new(block), config)
    }

    fn with_block(block: Arc<ToolBlock>, config: &ToolPolicyConfig) -> Result<Self, String> {
        Ok(Self {
            policies: RwLock::new(Arc::new(ToolPolicies::with_core(&block.core, config)?)),
            block,
        })
    }

    /// Load the `tool-call` block file `block` (model and core policies;
    /// `sha256` pins the file) and the `*.cedar` user policies of
    /// `policy_dirs`.
    pub fn load(block: &Path, sha256: Option<&str>, policy_dirs: &[&Path]) -> Result<Self, String> {
        let mut config = ToolPolicyConfig::default();
        for dir in policy_dirs {
            config.add_cedar_dir(dir)?;
        }
        Self::from_block(&BlockFile::open(block, sha256)?, &config)
    }

    /// Load the pinned block of `config` and apply its user policies. Scanners
    /// and gateways of one process that load the same pinned block share its
    /// model ([`crate::shared_models`]); each keeps its own user policies.
    pub fn from_config(config: &ToolConfig) -> Result<Self, String> {
        let path = config.path(None)?;
        let block = crate::shared_models::shared(
            &format!("{}|{}", path.display(), config.block_sha256),
            || ToolBlock::read(&BlockFile::open(&path, Some(&config.block_sha256))?),
        )?;
        Self::with_block(block, &config.policy_config()?)
    }

    /// Model and core policies of a `tool-call` block ([`ToolBlock::read`])
    /// with the user policies of `config`.
    pub fn from_block(block: &BlockFile, config: &ToolPolicyConfig) -> Result<Self, String> {
        Self::with_block(Arc::new(ToolBlock::read(block)?), config)
    }

    /// Replace the user policies with those of `config`, keeping the core
    /// policies. A refused configuration leaves the assessor unchanged.
    pub fn configure(&self, config: &ToolPolicyConfig) -> Result<(), String> {
        let policies = ToolPolicies::with_core(&self.block.core, config)?;
        *self.policies.write().expect("tool policies lock poisoned") = Arc::new(policies);
        Ok(())
    }

    /// The loaded policies.
    pub fn policies(&self) -> Arc<ToolPolicies> {
        Arc::clone(&self.policies.read().expect("tool policies lock poisoned"))
    }

    /// Assess `call`: `prior` are the facts of the earlier calls of the
    /// session (the last [`SESSION_WINDOW`] are used), `known_targets` the
    /// receivers the host approved before. Policies whose rule id
    /// (`tool.<policy id>`) `allows_rule` refuses do not fire.
    pub fn assess(
        &self,
        call: &ToolCall,
        prior: &[ToolFacts],
        known_targets: &[String],
        allows_rule: impl Fn(&str) -> bool,
    ) -> Result<Assessment, String> {
        let model = self
            .block
            .model
            .as_ref()
            .ok_or("no model loaded: use assess_with_labels")?;
        let out = model.predict(&call.item());
        let mut a = self.evaluate(call, &out.labels, prior, known_targets, allows_rule)?;
        a.p = Some(out.p);
        Ok(a)
    }

    /// Assess `call` with labels the caller already has, every policy enabled.
    pub fn assess_with_labels(
        &self,
        call: &ToolCall,
        labels: &ModelLabels,
        prior: &[ToolFacts],
        known_targets: &[String],
    ) -> Result<Assessment, String> {
        self.evaluate(call, labels, prior, known_targets, |_| true)
    }

    /// Assess one call given as JSON text (`{"tool", "arguments",
    /// "harness"?, "description"?}`) without session context, as an L1
    /// detection; policies whose rule id `allows_rule` refuses do not fire.
    /// `ask` and `block` both flag it; the host maps them. A call that does
    /// not parse fails closed and says why.
    pub fn detect_with_rules(
        &self,
        text: &str,
        allows_rule: impl Fn(&str) -> bool,
    ) -> crate::detectors::NativeDetection {
        use crate::detectors::NativeDetection;
        use crate::EvaluationResult;
        let detection = |class: &str, details| NativeDetection {
            result: EvaluationResult {
                class_name: class.to_string(),
                // A policy decision, not a calibrated score.
                confidence: 1.0,
                level: "L1".to_string(),
            },
            evidence_spans: Vec::new(),
            details,
            l1_candidates: Vec::new(),
        };
        let assessment = Json::parse(text)
            .and_then(|call| ToolCall::from_json(&call))
            .and_then(|call| self.assess(&call, &[], &[], allows_rule));
        match assessment {
            Ok(assessment) => detection(
                if assessment.decision == Decision::Allow {
                    SAFE_CLASS
                } else {
                    TOOL_RISK_CLASS
                },
                std::collections::HashMap::from([
                    ("model".to_string(), json!(crate::warmup::TOOL_MODEL)),
                    ("decision".to_string(), json!(assessment.decision.as_str())),
                    ("verdict".to_string(), assessment.to_json()),
                ]),
            ),
            Err(error) => {
                let mut failed = detection(
                    TOOL_RISK_CLASS,
                    std::collections::HashMap::from([("error".to_string(), json!(error))]),
                );
                failed.result.confidence = 0.5;
                failed
            }
        }
    }

    fn evaluate(
        &self,
        call: &ToolCall,
        labels: &ModelLabels,
        prior: &[ToolFacts],
        known_targets: &[String],
        allows_rule: impl Fn(&str) -> bool,
    ) -> Result<Assessment, String> {
        let window = &prior[prior.len().saturating_sub(SESSION_WINDOW)..];
        let facts = extract(call, labels, &Session::from_prior(window));
        let (decision, hits) = self
            .policies()
            .evaluate(&facts, known_targets, allows_rule)?;
        Ok(Assessment {
            facts,
            p: None,
            decision,
            hits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("patronus_tool_{name}_{}", std::process::id()))
    }

    const NO_SEND: &str = r#"@id("user.no_send") @decision("block")
        forbid (principal, action == Action::"call", resource)
        when { context.paw == "send" };"#;

    #[test]
    fn from_config_loads_the_pinned_block_and_reload_swaps_user_policies() {
        let dir = temp("config");
        let path = dir.join("block.safetensors");
        let pin = testing::write_synthetic_block(&path).unwrap();
        // The default pin is the published release, which the synthetic block is not.
        let mut config: ToolConfig = serde_json::from_value(json!({ "block_path": path })).unwrap();
        assert_eq!(config, ToolConfig::new(&path));
        let error = ToolAssessor::from_config(&config).err().unwrap();
        assert!(error.contains("is not the pinned block"), "{error}");

        config.block_sha256 = pin;
        let assessor = ToolAssessor::from_config(&config).unwrap();
        let call = ToolCall::from_json(
            &Json::parse(r#"{"tool": "send", "arguments": {"to": "a@b.example"}}"#).unwrap(),
        )
        .unwrap();
        let assessment = assessor.assess(&call, &[], &[], |_| true).unwrap();
        assert_eq!(assessment.facts.model.paw.as_deref(), Some("send"));
        assert!(assessment.hits.iter().all(|h| h.id != "user.no_send"));

        let next = ToolConfig {
            policies: vec![NO_SEND.into()],
            ..config.clone()
        };
        let current = config.reload(next.clone(), None, Some(&assessor)).unwrap();
        assert_eq!(current, next);
        let assessment = assessor.assess(&call, &[], &[], |_| true).unwrap();
        assert_eq!(assessment.decision, Decision::Block);
        assert_eq!(assessment.hits[0].id, "user.no_send");
        // The policy is the rule `tool.user.no_send`: a gate turns it off.
        let gated = assessor
            .assess(&call, &[], &[], |id| id != "tool.user.no_send")
            .unwrap();
        assert!(gated.hits.iter().all(|h| h.id != "user.no_send"));

        // Refused reloads leave the policies in effect.
        let other_block = ToolConfig {
            block_sha256: "00".repeat(32),
            ..config.clone()
        };
        let invalid = ToolConfig {
            policies: vec![NO_SEND.replace("user.no_send", "core.mine")],
            ..config.clone()
        };
        for refused in [other_block, invalid] {
            assert!(config.reload(refused, None, Some(&assessor)).is_err());
            assert_eq!(
                assessor.assess(&call, &[], &[], |_| true).unwrap().hits[0].id,
                "user.no_send"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn detect_with_rules_reads_a_call_as_json_text() {
        let dir = temp("detect");
        let path = dir.join("block.safetensors");
        let pin = testing::write_synthetic_block(&path).unwrap();
        let assessor = ToolAssessor::from_config(&ToolConfig {
            block_sha256: pin.clone(),
            policies: vec![NO_SEND.into()],
            ..ToolConfig::new(&path)
        })
        .unwrap();
        let send = r#"{"tool": "send", "arguments": {"to": "a@b.example"}}"#;
        // A second assessor of the same pinned block shares its model, not its user policies.
        let plain = ToolAssessor::from_config(&ToolConfig {
            block_sha256: pin,
            ..ToolConfig::new(&path)
        })
        .unwrap();
        assert!(Arc::ptr_eq(&assessor.block, &plain.block));
        let plain = plain.detect_with_rules(send, |_| true);
        assert!(plain.details["verdict"]["policies"]
            .as_array()
            .unwrap()
            .iter()
            .all(|policy| policy["id"] != "user.no_send"));
        let detection = assessor.detect_with_rules(send, |_| true);
        assert_eq!(detection.result.class_name, TOOL_RISK_CLASS);
        let verdict = &detection.details["verdict"];
        assert_eq!(verdict["v"], TOOL_VERDICT_VERSION);
        assert!(verdict["probabilities"].is_object());
        assert_eq!(verdict["probabilities"], verdict["p"]);
        assert_eq!(detection.details["decision"], "block");
        assert_eq!(
            detection.details["verdict"]["policies"][0]["id"],
            "user.no_send"
        );
        let gated = assessor.detect_with_rules(send, |id| !id.starts_with("tool."));
        assert_eq!(gated.result.class_name, SAFE_CLASS);
        let broken = assessor.detect_with_rules("not json", |_| true);
        assert_eq!(broken.result.class_name, TOOL_RISK_CLASS);
        assert!(broken.details.contains_key("error"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn policy_config_reads_dirs_then_inline_policies() {
        let dir = temp("policies");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.cedar"), NO_SEND).unwrap();
        std::fs::write(dir.join("b.txt"), "ignored").unwrap();
        let config = ToolConfig {
            policy_dirs: vec![dir.clone()],
            policies: vec!["// inline".into()],
            ..ToolConfig::default()
        };
        assert_eq!(
            config.policy_config().unwrap().user_policies,
            [NO_SEND, "// inline"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
