// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's dynamic PII L3: Ark Core's mGLiNERx runtime under the gateway's L3 settings
//! ([`runtime`]), with mGLiNERx's graphs through Triton's HTTP V2 endpoint (`triton.mglinerx`): its shared graph and
//! the BIO and fusion graph of each expert the gateway loads, one Triton model each, as
//! `ark-api/deploy/l3-triton/prepare_mglinerx.sh` stages them.
use std::path::PathBuf;

use patronus_ark_core::{
    mglinerx::{
        decode::{Candidates, ENDPOINTS, FEATURES, HIDDEN, MAX_WIDTH},
        routing::PINNED,
        Graphs, Mglinerx, Runtime, SharedInputs, SharedOutputs, MGLINERX,
    },
    wolf::{TritonClient, TritonConfig, TritonInput, TritonOutputs},
    ExecutionBackend, OnnxRuntimeOptions, ScanControl, ScanError,
};

use super::l3_settings::{L3ModelSettings, MGLINERX_TRITON};

/// The runtime of the model in `dir` under the gateway's L3 `settings`: its idle TTL, and its
/// graphs on Triton when `triton.mglinerx` names a server, else in process on `backend` with the
/// worker's ONNX Runtime `options`, as Core's scanner opens it.
pub(crate) fn runtime(
    dir: PathBuf,
    settings: &L3ModelSettings,
    backend: ExecutionBackend,
    options: OnnxRuntimeOptions,
) -> Result<Runtime, String> {
    let triton = settings.triton.mglinerx.clone();
    Ok(Runtime::new(
        dir,
        settings.ttl()?,
        Box::new(
            move |dir, experts| match RemoteMglinerx::new(&triton, experts)? {
                Some(remote) => Mglinerx::with_graphs(dir, experts, Box::new(remote)),
                None => Mglinerx::open(dir, experts, backend, options),
            },
        ),
    ))
}

/// The graphs of mGLiNERx, as Triton serves them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Graph<'a> {
    /// `onnx/fp16/model.onnx`.
    Shared,
    /// `onnx/fp16/<expert>.onnx`.
    Bio(&'a str),
    /// `onnx/fusion/<expert>.onnx`.
    Fusion(&'a str),
}

/// The Triton model that serves `graph` of the pinned mGLiNERx revision.
pub fn triton_model(graph: Graph) -> String {
    let revision = MGLINERX.revision;
    match graph {
        Graph::Shared => format!("mglinerx_{revision}_shared"),
        Graph::Bio(expert) => format!("mglinerx_{revision}_bio_{expert}"),
        Graph::Fusion(expert) => format!("mglinerx_{revision}_fusion_{expert}"),
    }
}

/// mGLiNERx's graphs on its Triton server, through Core's Triton client.
pub struct RemoteMglinerx {
    client: TritonClient,
}

impl RemoteMglinerx {
    /// The client of mGLiNERx's Triton server (`config`, [`MGLINERX_TRITON`]), `None` when the
    /// graphs run in process. The shared graph and both graphs of each of `experts` must report
    /// ready.
    pub fn new(config: &TritonConfig, experts: &[String]) -> Result<Option<Self>, ScanError> {
        let Some(client) = TritonClient::at(config, &MGLINERX_TRITON)? else {
            return Ok(None);
        };
        let graphs = std::iter::once(Graph::Shared).chain(
            experts
                .iter()
                .flat_map(|expert| [Graph::Bio(expert), Graph::Fusion(expert)]),
        );
        for graph in graphs {
            client.ready(&triton_model(graph))?;
        }
        Ok(Some(Self { client }))
    }

    /// Run `graph` on `inputs`, each with its shape; each output of `outputs` with its number
    /// of values. The graphs take no scan control, so the server's timeout bounds a request.
    fn infer(
        &self,
        graph: Graph,
        inputs: &[(&TritonInput<'_>, &[usize])],
        outputs: &[(&str, usize)],
    ) -> Result<TritonOutputs, ScanError> {
        self.client.infer_tensors(
            &triton_model(graph),
            inputs,
            outputs,
            &ScanControl::default(),
        )
    }
}

impl Graphs for RemoteMglinerx {
    fn shared(&mut self, inputs: &SharedInputs) -> Result<SharedOutputs, ScanError> {
        let words = inputs.words.len();
        let labels = inputs.labels.len();
        let tensors = inputs.tensors();
        let values: Vec<_> = tensors
            .iter()
            .map(|(name, _, data)| TritonInput::Int64(name, data))
            .collect();
        let inputs: Vec<_> = values
            .iter()
            .zip(&tensors)
            .map(|(input, (_, shape, _))| (input, &shape[..]))
            .collect();
        let mut outputs = self.infer(
            Graph::Shared,
            &inputs,
            &[
                ("span_logits", words * MAX_WIDTH * labels),
                ("presence_logits", labels),
                ("shared", words * HIDDEN),
                ("tail", 5 * words * HIDDEN),
            ],
        )?;
        Ok(SharedOutputs {
            span_logits: outputs.fp32("span_logits")?,
            presence: outputs.fp32("presence_logits")?,
            hidden: outputs.fp32("shared")?,
            tail: outputs.fp32("tail")?,
        })
    }

    fn bio(
        &mut self,
        expert: &str,
        tail: &[f32],
        words: usize,
    ) -> Result<(Vec<f32>, Vec<f32>), ScanError> {
        let tags = PINNED
            .index(expert)
            .map(|index| PINNED.experts[index].tags.len())
            .ok_or_else(|| ScanError::Inference(format!("unknown mGLiNERx expert {expert}")))?;
        let mut outputs = self.infer(
            Graph::Bio(expert),
            &[(&TritonInput::Fp32("tail", tail), &[5, 1, words, HIDDEN])],
            &[("state", words * HIDDEN), ("bio", words * (1 + 2 * tags))],
        )?;
        Ok((outputs.fp32("state")?, outputs.fp32("bio")?))
    }

    fn fusion(&mut self, expert: &str, candidates: &Candidates) -> Result<Vec<f32>, ScanError> {
        let count = candidates.keys.len();
        self.infer(
            Graph::Fusion(expert),
            &[
                (
                    &TritonInput::Fp32("endpoints", &candidates.endpoints),
                    &[count, ENDPOINTS],
                ),
                (&TritonInput::Int64("tags", &candidates.tags), &[count]),
                (
                    &TritonInput::Fp32("features", &candidates.features),
                    &[count, FEATURES],
                ),
            ],
            &[("scores", count)],
        )?
        .fp32("scores")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ml::remote_unified::tests::one_request_server;
    use serde_json::json;
    use std::time::Duration;

    /// The request the client sends to expert A's fusion graph for `count` candidates.
    pub(crate) fn fusion_request(count: usize) -> serde_json::Value {
        let model = triton_model(Graph::Fusion("A"));
        let (endpoint, server) =
            one_request_server(&model, "503 Service Unavailable", "{}", Duration::ZERO);
        let candidates = Candidates {
            keys: (0..count).map(|word| (word, word, 0)).collect(),
            bio: Default::default(),
            endpoints: vec![0.0; count * ENDPOINTS],
            tags: vec![0; count],
            features: vec![0.0; count * FEATURES],
        };
        assert!(remote(endpoint).fusion("A", &candidates).is_err());
        server.join().unwrap()
    }

    fn remote(endpoint: String) -> RemoteMglinerx {
        let config = TritonConfig {
            url: Some(endpoint),
            timeout_ms: Some(2_000),
        };
        RemoteMglinerx {
            client: TritonClient::at(&config, &MGLINERX_TRITON)
                .unwrap()
                .unwrap(),
        }
    }

    #[test]
    fn each_graph_has_its_own_model_of_the_pinned_revision() {
        let revision = MGLINERX.revision;
        assert_eq!(
            triton_model(Graph::Shared),
            format!("mglinerx_{revision}_shared")
        );
        assert_eq!(
            triton_model(Graph::Bio("K")),
            format!("mglinerx_{revision}_bio_K")
        );
        assert_eq!(
            triton_model(Graph::Fusion("A")),
            format!("mglinerx_{revision}_fusion_A")
        );
    }

    #[test]
    fn the_shared_graph_gets_its_inputs_and_gives_its_four_outputs() {
        let model = triton_model(Graph::Shared);
        let (words, labels) = (2, 1);
        let width = MAX_WIDTH;
        let output = |name: &str, count: usize| json!({"name": name, "datatype": "FP32", "shape": [count], "data": vec![0.5; count]});
        let body = json!({"model_name": model, "model_version": "1", "outputs": [
            output("tail", 5 * words * HIDDEN),
            output("span_logits", words * width * labels),
            output("presence_logits", labels),
            output("shared", words * HIDDEN),
        ]})
        .to_string();
        let (endpoint, server) = one_request_server(&model, "200 OK", &body, Duration::ZERO);
        let inputs = SharedInputs {
            input_ids: vec![1, 7, 8, 2],
            words: vec![1, 2],
            labels: vec![3],
            spans: vec![0; words * width * 2],
            mask: vec![1; words * width],
        };
        let outputs = remote(endpoint).shared(&inputs).unwrap();
        assert_eq!(outputs.span_logits.len(), words * width * labels);
        assert_eq!(outputs.presence, [0.5]);
        assert_eq!(outputs.tail.len(), 5 * words * HIDDEN);
        let request = server.join().unwrap();
        assert_eq!(request["inputs"][0]["name"], "input_ids");
        assert_eq!(request["inputs"][0]["shape"], json!([1, 4]));
        assert_eq!(request["inputs"][3]["shape"], json!([1, words * width, 2]));
        assert_eq!(request["outputs"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn a_wrong_model_count_or_value_is_refused() {
        let model = triton_model(Graph::Fusion("A"));
        let candidates = Candidates {
            keys: Vec::new(),
            bio: Default::default(),
            endpoints: Vec::new(),
            tags: Vec::new(),
            features: Vec::new(),
        };
        for body in [
            json!({"model_name": "other", "model_version": "1", "outputs": [
                {"name": "scores", "datatype": "FP32", "shape": [0], "data": []}]}),
            json!({"model_name": model, "model_version": "1", "outputs": [
                {"name": "scores", "datatype": "FP32", "shape": [1], "data": [0.5]}]}),
            json!({"model_name": model, "model_version": "1", "outputs": []}),
        ] {
            let (endpoint, server) =
                one_request_server(&model, "200 OK", &body.to_string(), Duration::ZERO);
            let error = remote(endpoint).fusion("A", &candidates).unwrap_err();
            server.join().unwrap();
            assert!(error.to_string().contains(&model), "{error}");
        }
    }

    #[test]
    fn a_refused_request_gives_tritons_reason() {
        let model = triton_model(Graph::Bio("K"));
        let (endpoint, server) = one_request_server(
            &model,
            "400 Bad Request",
            r#"{"error":"unexpected shape for input 'tail'"}"#,
            Duration::ZERO,
        );
        let error = remote(endpoint)
            .bio("K", &[0.0; 5 * HIDDEN], 1)
            .unwrap_err()
            .to_string();
        let request = server.join().unwrap();
        assert!(error.contains("unexpected shape"), "{error}");
        assert_eq!(request["inputs"][0]["shape"], json!([5, 1, 1, HIDDEN]));
    }
}
