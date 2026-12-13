// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::{
    DecisionEnvelope, EvaluationResult, LabelScore, LayerResult, ScanExecution, SecurityCategory,
    SecurityLevel,
};

const DEFAULT_MAX_ENTRIES: usize = 100_000;
const DEFAULT_MAX_BYTES: usize = 128 * 1024 * 1024;
const EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
pub struct DecisionCacheConfig {
    pub max_entries: usize,
    pub max_bytes: usize,
}

impl Default for DecisionCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq)]
struct DecisionCacheKey {
    scope_hash: [u8; 32],
    text_hash: [u8; 32],
    text_len: usize,
}

impl PartialEq for DecisionCacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.scope_hash == other.scope_hash
            && self.text_hash == other.text_hash
            && self.text_len == other.text_len
    }
}

impl Hash for DecisionCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.scope_hash.hash(state);
        self.text_hash.hash(state);
        self.text_len.hash(state);
    }
}

/// Result fields beyond the class and layers that a cache hit must return
/// unchanged, so that a hit equals the miss it replays.
#[derive(Clone, Default)]
pub struct CachedScanParts {
    pub decision: Option<DecisionEnvelope>,
    pub label_scores: Vec<LabelScore>,
    pub evidence_spans: Vec<crate::dynamic_pii::EvidenceSpan>,
}

#[derive(Clone)]
struct DecisionCacheEntry {
    result: EvaluationResult,
    layers: Vec<LayerResult>,
    parts: CachedScanParts,
    expires_at: Instant,
    last_access: u64,
    estimated_bytes: usize,
}

struct DecisionCacheInner {
    entries: HashMap<DecisionCacheKey, DecisionCacheEntry>,
    used_bytes: usize,
    access_counter: u64,
    next_expiry_sweep: Instant,
}

impl Default for DecisionCacheInner {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            used_bytes: 0,
            access_counter: 0,
            next_expiry_sweep: Instant::now() + EXPIRY_SWEEP_INTERVAL,
        }
    }
}

#[derive(Default)]
pub struct DecisionCache {
    config: DecisionCacheConfig,
    inner: Mutex<DecisionCacheInner>,
}

impl DecisionCache {
    #[cfg(feature = "test-util")]
    pub fn with_config(config: DecisionCacheConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(DecisionCacheInner::default()),
        }
    }

    pub fn get(
        &self,
        namespace: &str,
        text: &str,
        execution: &ScanExecution,
        l3_categories: Option<&HashSet<SecurityCategory>>,
    ) -> Option<(EvaluationResult, Vec<LayerResult>, CachedScanParts)> {
        let started = Instant::now();
        let now = Instant::now();
        let key = cache_key(namespace, text, execution, l3_categories);
        let mut inner = self.inner.lock().expect("decision cache mutex poisoned");
        let next_access = inner.access_counter.wrapping_add(1);
        inner.access_counter = next_access;

        let entry = match inner.entries.get_mut(&key) {
            Some(entry) if entry.expires_at > now => entry,
            Some(entry) => {
                let estimated_bytes = entry.estimated_bytes;
                inner.entries.remove(&key);
                inner.used_bytes = inner.used_bytes.saturating_sub(estimated_bytes);
                return None;
            }
            None => return None,
        };
        entry.last_access = next_access;
        let mut layers = entry.layers.clone();
        let lookup_ms = started.elapsed().as_secs_f64() * 1000.0;
        mark_cache_hit(&mut layers, lookup_ms, text.len());
        Some((entry.result.clone(), layers, entry.parts.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &self,
        namespace: &str,
        text: &str,
        execution: &ScanExecution,
        l3_categories: Option<&HashSet<SecurityCategory>>,
        result: &EvaluationResult,
        layers: &[LayerResult],
        parts: CachedScanParts,
    ) {
        if !cacheable_layers(layers) {
            return;
        }

        let key = cache_key(namespace, text, execution, l3_categories);
        let ttl = ttl_for_len(text.len());
        let estimated_bytes = estimate_entry_bytes(result, layers, &parts);
        let now = Instant::now();
        let mut inner = self.inner.lock().expect("decision cache mutex poisoned");
        let next_access = inner.access_counter.wrapping_add(1);
        inner.access_counter = next_access;

        if let Some(old) = inner.entries.remove(&key) {
            inner.used_bytes = inner.used_bytes.saturating_sub(old.estimated_bytes);
        }

        inner.used_bytes = inner.used_bytes.saturating_add(estimated_bytes);
        inner.entries.insert(
            key,
            DecisionCacheEntry {
                result: result.clone(),
                layers: zero_duration_layers(layers),
                parts,
                expires_at: now + ttl,
                last_access: next_access,
                estimated_bytes,
            },
        );
        let over_capacity = inner.entries.len() > self.config.max_entries
            || inner.used_bytes > self.config.max_bytes;
        if over_capacity || now >= inner.next_expiry_sweep {
            prune(&mut inner, self.config, now);
            inner.next_expiry_sweep = now + EXPIRY_SWEEP_INTERVAL;
        }
    }
}

/// The key of one scan: the namespace, the text and everything the answer
/// depends on, including the gates (level, model and rule switches, the
/// conditional gates and the gateway's `l3_categories` ceiling), so requests
/// with different gates never share an entry.
fn cache_key(
    namespace: &str,
    text: &str,
    execution: &ScanExecution,
    l3_categories: Option<&HashSet<SecurityCategory>>,
) -> DecisionCacheKey {
    let mut scope = blake3::Hasher::new();
    scope.update(namespace.as_bytes());
    scope.update(&[0]);
    scope.update(execution.max_level().as_str().as_bytes());
    scope.update(&[
        execution.allows_level(SecurityLevel::L1) as u8,
        execution.allows_level(SecurityLevel::L2) as u8,
        execution.allows_level(SecurityLevel::L3) as u8,
        execution.defer_l3() as u8,
    ]);
    scope.update(execution.backend().as_str().as_bytes());
    scope.update(execution.onnx_batch_mode().as_str().as_bytes());
    scope.update(execution.ntdb_operating_point().as_str().as_bytes());
    scope.update(
        execution
            .ntdb_decision_threshold_point()
            .as_str()
            .as_bytes(),
    );
    scope.update(execution.l3_strategy().as_str().as_bytes());
    scope.update(&execution.chunk_overlap_tokens().to_le_bytes());
    // ScanExecution always holds both window sizes.
    let wolf = execution.wolf();
    for value in [
        wolf.execution.window_tokens.unwrap_or_default(),
        wolf.execution.overlap_tokens.unwrap_or_default(),
        wolf.execution.batch_size,
    ] {
        scope.update(&value.to_le_bytes());
    }
    scope.update(wolf.model.as_str().as_bytes());
    scope.update(execution.backend().as_str().as_bytes());
    scope.update(&wolf.threshold.unwrap_or(-1.0).to_le_bytes());
    scope.update(wolf.precision.as_str().as_bytes());
    let gates = execution.gates();
    for switches in [&gates.rules, &gates.models] {
        let mut switches: Vec<_> = switches.iter().collect();
        switches.sort_unstable();
        scope.update(&switches.len().to_le_bytes());
        for (name, enabled) in switches {
            scope.update(&name.len().to_le_bytes());
            scope.update(name.as_bytes());
            scope.update(&[*enabled as u8]);
        }
    }
    scope.update(&[gates.l3_policy.enabled as u8]);
    let conditional = serde_json::to_vec(&gates.conditional).unwrap_or_default();
    scope.update(&conditional.len().to_le_bytes());
    scope.update(&conditional);
    if let Some(categories) = l3_categories {
        let mut categories: Vec<_> = categories.iter().map(|c| c.as_str()).collect();
        categories.sort_unstable();
        scope.update(&[1]);
        for category in categories {
            scope.update(category.as_bytes());
            scope.update(&[0]);
        }
    } else {
        scope.update(&[0]);
    }
    DecisionCacheKey {
        scope_hash: *scope.finalize().as_bytes(),
        text_hash: *blake3::hash(text.as_bytes()).as_bytes(),
        text_len: text.len(),
    }
}

fn ttl_for_len(len: usize) -> Duration {
    let hours = if len < 256 {
        1
    } else if len < 2 * 1024 {
        2
    } else if len < 4 * 1024 {
        6
    } else if len < 10 * 1024 {
        24
    } else {
        48
    };
    Duration::from_secs(hours * 60 * 60)
}

fn cacheable_layers(layers: &[LayerResult]) -> bool {
    !layers.iter().any(|layer| {
        layer.layer_type == "onnx_error"
            || layer.layer_type == "ntdb_error"
            || layer.layer_type == "l3_pending"
            || layer.layer_type == "degraded_timeout"
            || layer.layer_type == "degraded_error"
            || layer
                .details
                .get("fallback_due_to_error")
                .and_then(|value| value.as_bool())
                .unwrap_or(false)
            || layer
                .details
                .get("fallback_due_to_timeout")
                .and_then(|value| value.as_bool())
                .unwrap_or(false)
    })
}

fn zero_duration_layers(layers: &[LayerResult]) -> Vec<LayerResult> {
    let mut layers = layers.to_vec();
    for layer in &mut layers {
        layer.duration_ms = 0.0;
    }
    layers
}

fn mark_cache_hit(layers: &mut [LayerResult], lookup_ms: f64, text_len: usize) {
    let Some(index) = layers
        .iter()
        .position(|layer| layer.matched)
        .or_else(|| (!layers.is_empty()).then_some(0))
    else {
        return;
    };
    let layer = &mut layers[index];
    layer.duration_ms = lookup_ms;
    layer
        .details
        .insert("decision_cache_hit".to_string(), serde_json::json!(true));
    layer.details.insert(
        "decision_cache_lookup_ms".to_string(),
        serde_json::json!(lookup_ms),
    );
    layer.details.insert(
        "decision_cache_text_len".to_string(),
        serde_json::json!(text_len),
    );
}

fn estimate_entry_bytes(
    result: &EvaluationResult,
    layers: &[LayerResult],
    parts: &CachedScanParts,
) -> usize {
    fn json_len(value: &impl serde::Serialize) -> usize {
        serde_json::to_string(value)
            .map(|value| value.len())
            .unwrap_or(0)
    }
    let mut bytes = 128
        + result.class_name.len()
        + result.level.len()
        + json_len(&parts.decision)
        + json_len(&parts.label_scores)
        + json_len(&parts.evidence_spans);
    for layer in layers {
        bytes += 192
            + layer.level.len()
            + layer.layer_type.len()
            + layer.class_name.len()
            + serde_json::to_string(&layer.thresholds)
                .map(|value| value.len())
                .unwrap_or(0)
            + serde_json::to_string(&layer.details)
                .map(|value| value.len())
                .unwrap_or(0);
    }
    bytes
}

fn prune(inner: &mut DecisionCacheInner, config: DecisionCacheConfig, now: Instant) {
    let expired: Vec<_> = inner
        .entries
        .iter()
        .filter_map(|(key, entry)| (entry.expires_at <= now).then_some(*key))
        .collect();
    for key in expired {
        if let Some(entry) = inner.entries.remove(&key) {
            inner.used_bytes = inner.used_bytes.saturating_sub(entry.estimated_bytes);
        }
    }

    if inner.entries.len() <= config.max_entries && inner.used_bytes <= config.max_bytes {
        return;
    }

    let mut victims: Vec<_> = inner
        .entries
        .iter()
        .map(|(key, entry)| (*key, entry.last_access))
        .collect();
    victims.sort_by_key(|(_, last_access)| *last_access);

    for (key, _) in victims {
        if inner.entries.len() <= config.max_entries && inner.used_bytes <= config.max_bytes {
            break;
        }
        if let Some(entry) = inner.entries.remove(&key) {
            inner.used_bytes = inner.used_bytes.saturating_sub(entry.estimated_bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_hit_returns_the_stored_scan_parts() {
        let cache = DecisionCache::default();
        let execution = ScanExecution::default();
        let result = EvaluationResult {
            class_name: "attack".to_string(),
            confidence: 0.97,
            level: "L2".to_string(),
        };
        let label_scores = vec![LabelScore {
            label: "attack".to_string(),
            confidence: 0.97,
            matched: true,
        }];
        cache.insert(
            "injection",
            "same text",
            &execution,
            None,
            &result,
            &[],
            CachedScanParts {
                decision: None,
                label_scores: label_scores.clone(),
                evidence_spans: Vec::new(),
            },
        );

        let (_, _, parts) = cache
            .get("injection", "same text", &execution, None)
            .expect("the scan should be cached");

        assert_eq!(parts.label_scores, label_scores);
    }

    #[test]
    fn a_model_gated_off_is_never_answered_from_the_cache() {
        let model = crate::ml::unified_onnx::UNIFIED_MODEL;
        let first = ScanExecution::default();
        let layer = LayerResult {
            level: "L2".to_string(),
            layer_type: "ntdb_l2".to_string(),
            class_name: "attack".to_string(),
            confidence: 0.97,
            matched: true,
            duration_ms: 1.0,
            thresholds: HashMap::new(),
            details: HashMap::from([("ntdb_model_id".to_string(), serde_json::json!(model))]),
        };
        let cache = DecisionCache::default();
        cache.insert(
            "injection",
            "same text",
            &first,
            None,
            &EvaluationResult {
                class_name: "attack".to_string(),
                confidence: 0.97,
                level: "L2".to_string(),
            },
            &[layer],
            CachedScanParts::default(),
        );
        let mut second = first.clone();
        second.gates_mut().set_model(model, false);

        let answer = cache.get("injection", "same text", &second, None);

        assert!(
            answer.is_none_or(|(_, layers, _)| {
                !layers.iter().any(|layer| {
                    layer.details.get("ntdb_model_id") == Some(&serde_json::json!(model))
                })
            }),
            "the second request switched {model} off"
        );
    }

    #[test]
    fn cache_key_separates_wolf_execution_profiles() {
        let baseline = ScanExecution::default();
        for options in [
            crate::WolfExecutionOptions {
                window_tokens: Some(2048),
                ..Default::default()
            },
            crate::WolfExecutionOptions {
                overlap_tokens: Some(64),
                ..Default::default()
            },
            crate::WolfExecutionOptions {
                batch_size: 4,
                ..Default::default()
            },
        ] {
            let mut changed = baseline.clone();
            changed
                .set_wolf(patronus_ark_core::wolf::WolfConfig {
                    execution: options,
                    ..Default::default()
                })
                .unwrap();
            assert_ne!(
                cache_key("injection", "same text", &baseline, None),
                cache_key("injection", "same text", &changed, None)
            );
        }
    }

    #[test]
    fn cache_key_separates_wolf_models_and_precisions() {
        let baseline = ScanExecution::default();
        for selection in [
            patronus_ark_core::wolf::WolfConfig {
                model: patronus_ark_core::wolf::WolfModel::Edge,
                ..Default::default()
            },
            patronus_ark_core::wolf::WolfConfig {
                precision: patronus_ark_core::wolf::WolfPrecision::Fp16,
                ..Default::default()
            },
        ] {
            let mut changed = baseline.clone();
            changed.set_wolf(selection).unwrap();
            assert_ne!(
                cache_key("injection", "same text", &baseline, None),
                cache_key("injection", "same text", &changed, None)
            );
        }
    }

    #[test]
    fn cache_key_separates_chunk_overlap() {
        let baseline = ScanExecution::default();
        let mut overlapped = baseline.clone();
        overlapped.set_chunk_overlap_tokens(64).unwrap();

        assert_ne!(
            cache_key("injection", "same text", &baseline, None),
            cache_key("injection", "same text", &overlapped, None)
        );
    }

    #[test]
    fn cache_key_separates_the_gates() {
        let baseline = ScanExecution::default();
        let key = |execution: &ScanExecution, l3_categories: Option<&HashSet<SecurityCategory>>| {
            cache_key("injection", "same text", execution, l3_categories)
        };
        let mut gated = Vec::new();
        let mut changed = baseline.clone();
        changed.gates_mut().set_level(SecurityLevel::L2, false);
        gated.push(changed);
        let mut changed = baseline.clone();
        changed.gates_mut().set_rule("injection.example", false);
        gated.push(changed);
        let mut changed = baseline.clone();
        changed.gates_mut().l3_policy.enabled = false;
        gated.push(changed);
        let mut changed = baseline.clone();
        changed
            .gates_mut()
            .set_conditional(vec![patronus_ark_core::cascade::ConditionalPipelineGate {
                level: SecurityLevel::L3,
                pipeline: Some("injection".to_string()),
                when: patronus_ark_core::cascade::GateExpression::Metadata(
                    patronus_ark_core::cascade::MetadataCondition {
                        path: "tenant".to_string(),
                        equals: Some(serde_json::json!("a")),
                        in_values: None,
                        exists: None,
                    },
                ),
                l3_policy: None,
            }])
            .unwrap();
        gated.push(changed);
        for changed in &gated {
            assert_ne!(key(&baseline, None), key(changed, None));
        }

        let injection = HashSet::from([SecurityCategory::Injection]);
        let both = HashSet::from([SecurityCategory::Injection, SecurityCategory::Jailbreak]);
        let reversed = HashSet::from([SecurityCategory::Jailbreak, SecurityCategory::Injection]);
        assert_ne!(key(&baseline, None), key(&baseline, Some(&injection)));
        assert_ne!(
            key(&baseline, Some(&injection)),
            key(&baseline, Some(&both))
        );
        assert_eq!(key(&baseline, Some(&both)), key(&baseline, Some(&reversed)));

        let mut models = baseline.clone();
        models.gates_mut().set_model("a", false);
        models.gates_mut().set_model("b", true);
        let mut reordered = baseline.clone();
        reordered.gates_mut().set_model("b", true);
        reordered.gates_mut().set_model("a", false);
        assert_eq!(key(&models, None), key(&reordered, None));
    }
}
