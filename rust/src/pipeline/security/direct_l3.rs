// SPDX-License-Identifier: AGPL-3.0-only
//! Prepare classifier requests when no L2 inference stage is enabled.

use std::sync::Arc;

use super::{ntdb_l2::classifier_model_configs_for_category, scan_result, SecurityGateway};
use crate::{
    ml::{
        ntdb_executor::L2ChunkOutput,
        tokenizer::{RuntimeTokenizer, TokenChunk},
    },
    EvaluationResult, ExternalL1Input, ScanExecution, SecurityLevel, SecurityScanResult,
};

/// The classifier models that may run directly at L3 for `category` when
/// no L2 stage runs: L3 allowed and enabled, the unified model allowed under
/// the multi strategy, and the L3 conditional gates of the category and the
/// model passing. Shared by the scan and the cascade's finality check.
pub(super) fn direct_l3_configs(
    execution: &ScanExecution,
    metadata: &serde_json::Value,
    gate_results: &[crate::GateResult],
    category: crate::SecurityCategory,
) -> Vec<super::ntdb_l2::NtdbL2ModelConfig> {
    if !execution.allows_level(SecurityLevel::L3)
        || !execution.l3_policy().enabled
        || (execution.l3_strategy() == crate::L3Strategy::Multi
            && !execution
                .gates()
                .allows_model(crate::ml::unified_onnx::UNIFIED_MODEL))
    {
        return Vec::new();
    }
    classifier_model_configs_for_category(execution, category)
        .into_iter()
        .filter(|config| {
            [category.as_str(), config.public_model, config.model_id]
                .into_iter()
                .all(|pipeline| {
                    patronus_ark_core::cascade::pipeline_allowed(
                        &execution.gates().conditional,
                        SecurityLevel::L3,
                        pipeline,
                        metadata,
                        gate_results,
                    )
                })
        })
        .collect()
}

/// A result that only queues `config`'s model at L3, with no decision before it.
fn pending_l3_result(
    config: &super::ntdb_l2::NtdbL2ModelConfig,
    execution: &ScanExecution,
) -> SecurityScanResult {
    let evaluation = EvaluationResult {
        class_name: crate::pipeline::PENDING_CLASS.to_string(),
        confidence: 0.0,
        level: "L3".to_string(),
    };
    let pending = crate::pipeline::l3_pending_layer(&evaluation, execution);
    scan_result(
        config.category,
        config.public_model,
        evaluation,
        vec![pending],
    )
}

impl SecurityGateway {
    pub(super) fn direct_l3_results(
        &self,
        inputs: &[ExternalL1Input],
        execution: &ScanExecution,
        metadata: &serde_json::Value,
        gate_results: &[crate::GateResult],
    ) -> Vec<SecurityScanResult> {
        let mut results = Vec::new();
        // Every category and model that loads the same tokenizer instance reuses
        // one tokenization of a text: ids and offsets are computed once per request.
        let mut prepared: Vec<(RuntimeTokenizer, &str, Vec<TokenChunk>)> = Vec::new();
        for input in inputs {
            if !self.allows_l3_category(input.category) {
                continue;
            }
            let configs = direct_l3_configs(execution, metadata, gate_results, input.category);
            if configs.is_empty() {
                continue;
            }
            let mut tokenizer = None;
            for config in configs {
                let mut result = pending_l3_result(&config, execution);
                if execution.l3_strategy() == crate::L3Strategy::Dedicated
                    && config.public_model == crate::assets::WOLF_PIPELINE_MODEL
                {
                    // Core receives the original document; no throwaway token
                    // handoff or second chunk plan is needed for Wolf.
                    results.push(result);
                    continue;
                }
                let tokenizer = tokenizer.get_or_insert_with(|| {
                    self.model_base_dir().and_then(|base| {
                        let dir = if execution.l3_strategy() == crate::L3Strategy::Multi {
                            crate::assets::UNIFIED_L3_ASSET.spec.cache_dir(&base)
                        } else {
                            crate::assets::dedicated_l3_asset(input.category)
                                .map(|asset| asset.spec.cache_dir(&base))
                                .unwrap_or_else(|| base.join(input.category.as_str()))
                        };
                        RuntimeTokenizer::load(dir).map_err(Into::into)
                    })
                });
                let tokenizer = match tokenizer {
                    Ok(tokenizer) => tokenizer,
                    Err(error) => {
                        let mut failure = super::scanner_error_scan_result(
                            input.category,
                            config.public_model.to_string(),
                            error.to_string(),
                        );
                        failure.level = "L3".to_string();
                        failure.layers[0].level = "L3".to_string();
                        results.push(failure);
                        continue;
                    }
                };
                let index = prepared
                    .iter()
                    .position(|(shared, text, _)| {
                        Arc::ptr_eq(&shared.0, &tokenizer.0) && *text == &*input.text
                    })
                    .unwrap_or_else(|| {
                        let chunks = tokenizer
                            .token_chunks_with_overlap(
                                &input.text,
                                execution.chunk_overlap_tokens(),
                            )
                            .expect("ScanExecution contains a validated chunk overlap");
                        prepared.push((tokenizer.clone(), &input.text, chunks));
                        prepared.len() - 1
                    });
                // Reuse the token handoff transport, without inventing L2 scores or embeddings.
                result.internal_l2_chunk_outputs = prepared[index]
                    .2
                    .iter()
                    .map(|chunk| L2ChunkOutput {
                        span: crate::ml::ntdb_executor::ByteSpan {
                            start: chunk.byte_span.0,
                            end: chunk.byte_span.1,
                        },
                        class_name: String::new(),
                        confidence: 0.0,
                        promoted: true,
                        promote_score: None,
                        promote_threshold: None,
                        source_pipeline: config.model_id.to_string(),
                        source_model: config.public_model.to_string(),
                        embedding: Vec::new(),
                        embedding_space: String::new(),
                        token_ids: chunk.token_ids.clone(),
                        tokenizer_family: crate::ml::tokenizer::TOKENIZER_FAMILY.to_string(),
                        class_probabilities: Vec::new(),
                        joint_v3_decision: None,
                    })
                    .collect();
                results.push(result);
            }
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GatewayConfig;
    use crate::{L3Strategy, ScanGateMatrix, SecurityCategory};

    fn gateway() -> SecurityGateway {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "ark-direct-l3-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let bundle = crate::assets::UNIFIED_L3_ASSET.spec.cache_dir(&base);
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(
            bundle.join("tokenizer.mmbpe"),
            patronus_ark_core::test_fixtures::TOKENIZER_MMBPE,
        )
        .unwrap();

        SecurityGateway::new({
            let mut config = GatewayConfig::new(
                vec![SecurityCategory::Injection, SecurityCategory::Routing],
                SecurityLevel::L3,
            );
            config.core.cache_root = Some(base);
            config.core.gates = ScanGateMatrix::levels(false, false, true);
            config.l3_strategy = L3Strategy::Multi;
            config
        })
        .unwrap()
    }

    #[test]
    fn dedicated_wolf_leaves_document_tokenization_to_core() {
        let gateway = gateway();
        gateway.set_l3_strategy(L3Strategy::Dedicated);
        // The fixture has only unified assets, so any attempt to load a
        // dedicated tokenizer here would fail before Core gets the document.
        let inputs = vec![ExternalL1Input::new(
            SecurityCategory::Injection,
            " a".repeat(2000),
        )];
        let results = gateway.direct_l3_results(
            &inputs,
            &gateway.scan_execution(),
            &serde_json::json!({}),
            &[],
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].model, "wolf-defender-small");
        assert!(crate::pipeline::has_l3_pending(&results[0]));
        assert!(results[0].internal_l2_chunk_outputs.is_empty());
        assert!(super::super::request_queue::l3_candidates(&results[0]).is_empty());
    }

    /// A layered-exit package answers at L2 with exit 0, on its own: with L3 the chunks exit 0
    /// keeps (here all) wait for Wolf's L3 slot, carried in the result's escalation; without
    /// L3, exit 0 decides alone (E4).
    #[cfg(feature = "l3-early-exit")]
    #[test]
    fn a_layered_package_answers_at_l2_and_escalates_only_to_a_running_l3() {
        let (_dir, mut slot) =
            crate::pipeline::l3_worker::layered_test_slot::layered_wolf_slot("ark-layered-l2");
        slot.ensure_layered_loaded(
            "best_f1",
            crate::ExecutionBackend::Cpu,
            Default::default(),
            crate::ScanExecution::new(SecurityLevel::L3)
                .wolf()
                .execution,
        )
        .unwrap();
        let mut gateway = gateway();
        gateway.set_l3_strategy(L3Strategy::Dedicated);
        gateway.layered_l2.insert(
            "injection",
            std::sync::Mutex::new(slot.layered_exit_0(Default::default()).unwrap()),
        );
        let inputs = vec![ExternalL1Input::new(SecurityCategory::Injection, "hello")];
        for l3 in [true, false] {
            let mut execution = gateway.scan_execution();
            execution.set_gates(ScanGateMatrix::levels(false, true, l3));
            execution.set_defer_l3(true);
            // No NTDB executor is loaded: the layered package never reaches it.
            let results = gateway.scan_l2_inputs(&inputs, &execution, &serde_json::json!({}), &[]);
            assert_eq!(results.len(), 1);
            let result = &results[0];
            assert_eq!(result.model, crate::assets::WOLF_PIPELINE_MODEL);
            assert_eq!(result.level, "L2");
            assert_eq!(
                result.layers[0].layer_type,
                crate::ml::layered::engine::LAYERED_L2_LAYER
            );
            assert!(!result.layers[0].details.contains_key("error"));
            assert!(["attack", "benign"].contains(&result.class_name.as_str()));
            assert_eq!(crate::pipeline::has_l3_pending(result), l3);
            let escalation = result.internal_l2_escalation.as_ref();
            assert_eq!(escalation.is_some(), l3);
            if let Some(signal) = escalation {
                assert!(signal.chunks.is_empty());
                assert_eq!(signal.spans, vec![0..5]);
            }
            assert!(result.internal_l2_chunk_outputs.is_empty());
        }
    }

    #[test]
    fn l3_only_prepares_every_chunk_without_l2_scores() {
        let gateway = gateway();
        let text = "hello world ".repeat(800);
        let inputs = vec![ExternalL1Input::new(
            SecurityCategory::Injection,
            text.as_str(),
        )];
        let results = gateway.scan_l2_inputs(
            &inputs,
            &gateway.scan_execution(),
            &serde_json::json!({}),
            &[],
        );
        assert_eq!(results.len(), 1);
        assert!(crate::pipeline::has_l3_pending(&results[0]));
        assert!(results[0].layers.iter().all(|layer| layer.level == "L3"));
        let chunks = &results[0].internal_l2_chunk_outputs;
        assert!(chunks.len() > 1);
        let expected = crate::ml::tokenizer::fixture_tokenizer().token_chunks(&text);
        assert_eq!(chunks.len(), expected.len());
        for (chunk, expected) in chunks.iter().zip(expected) {
            assert_eq!(chunk.token_ids, expected.token_ids);
            assert_eq!((chunk.span.start, chunk.span.end), expected.byte_span);
            assert!(chunk.class_probabilities.is_empty());
            assert!(chunk.embedding.is_empty());
            assert!(chunk.token_ids.len() <= 254);
        }
    }

    #[test]
    fn every_category_reuses_one_tokenization_of_a_text_bit_for_bit() {
        let gateway = gateway();
        // The process-wide instance the gateway's L3 bundle resolves to: same bytes, other path.
        let tokenizer = RuntimeTokenizer::load(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ark-core/tests/fixtures"),
        )
        .unwrap();
        let goldens =
            include_str!("../../../../python/patronus_ark/benchmark_data/threat_l1.jsonl");
        let mut texts = goldens
            .lines()
            .map(|line| {
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                row["text"].as_str().unwrap().to_string()
            })
            .collect::<Vec<_>>();
        // A probe length no other test encodes, to count tokenizer calls on the shared instance.
        let probe = format!("{}.", "ab ".repeat(259));
        assert_eq!(probe.len(), 778);
        texts.push(probe.clone());
        let inputs = texts
            .iter()
            .flat_map(|text| {
                [SecurityCategory::Injection, SecurityCategory::Routing]
                    .map(|category| ExternalL1Input::new(category, text.as_str()))
            })
            .collect::<Vec<_>>();
        let probe_calls = || {
            tokenizer
                .0
                .encoded_windows
                .lock()
                .unwrap()
                .iter()
                .filter(|len| **len == probe.len())
                .count()
        };
        let before = probe_calls();
        let results = gateway.direct_l3_results(
            &inputs,
            &gateway.scan_execution(),
            &serde_json::json!({}),
            &[],
        );
        assert_eq!(probe_calls() - before, 1);
        assert_eq!(results.len(), inputs.len());
        for (input, result) in inputs.iter().zip(&results) {
            let expected = tokenizer.token_chunks(&input.text);
            let actual = &result.internal_l2_chunk_outputs;
            assert_eq!(actual.len(), expected.len(), "{}", input.text);
            for (actual, expected) in actual.iter().zip(expected) {
                assert_eq!(actual.token_ids, expected.token_ids);
                assert_eq!((actual.span.start, actual.span.end), expected.byte_span);
            }
        }
    }

    #[test]
    fn l3_only_uses_request_chunk_overlap() {
        let gateway = gateway();
        let text = "hello world ".repeat(800);
        let inputs = vec![ExternalL1Input::new(
            SecurityCategory::Injection,
            text.as_str(),
        )];
        let mut execution = gateway.scan_execution();
        execution.set_chunk_overlap_tokens(64).unwrap();

        let results = gateway.scan_l2_inputs(&inputs, &execution, &serde_json::json!({}), &[]);
        let actual = &results[0].internal_l2_chunk_outputs;
        let expected = crate::ml::tokenizer::fixture_tokenizer()
            .token_chunks_with_overlap(&text, 64)
            .unwrap();

        assert_eq!(actual.len(), expected.len());
        for (actual, expected) in actual.iter().zip(expected) {
            assert_eq!(actual.token_ids, expected.token_ids);
            assert_eq!((actual.span.start, actual.span.end), expected.byte_span);
        }
    }

    #[test]
    fn l3_only_conditional_gate_does_not_publish_pending() {
        let gateway = gateway();
        let mut gates = gateway.scan_execution().gates().clone();
        gates
            .set_conditional(vec![patronus_ark_core::cascade::ConditionalPipelineGate {
                level: SecurityLevel::L3,
                pipeline: Some("injection".to_string()),
                when: patronus_ark_core::cascade::GateExpression::Metadata(
                    patronus_ark_core::cascade::MetadataCondition {
                        path: "run_l3".to_string(),
                        equals: Some(serde_json::json!(true)),
                        in_values: None,
                        exists: None,
                    },
                ),
                action: patronus_ark_core::cascade::GateAction::Allow,
                l3_policy: None,
            }])
            .unwrap();
        let mut execution = gateway.scan_execution();
        execution.set_gates(gates);
        let inputs = vec![ExternalL1Input::new(SecurityCategory::Injection, "hello")];
        assert!(gateway
            .scan_l2_inputs(&inputs, &execution, &serde_json::json!({}), &[])
            .is_empty());
        assert_eq!(
            gateway
                .scan_l2_inputs(
                    &inputs,
                    &execution,
                    &serde_json::json!({"run_l3": true}),
                    &[]
                )
                .len(),
            1
        );
    }

    #[test]
    fn l3_only_readiness_requires_the_unified_model() {
        let gateway = gateway();
        assert!(matches!(
            gateway.runtime_readiness().l3,
            crate::SecurityLevelReadiness::NotReady { .. }
        ));
    }
}
