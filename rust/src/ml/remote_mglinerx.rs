// SPDX-License-Identifier: AGPL-3.0-only
//! mGLiNERx's graphs through Triton's HTTP V2 endpoint (`triton.mglinerx`): its shared graph and
//! the BIO and fusion graph of each expert the gateway loads, one Triton model each, as
//! `ark-api/deploy/l3-triton/prepare_mglinerx.sh` stages them.
use std::io::Read;

use patronus_ark_core::{
    mglinerx::{
        decode::{Candidates, ENDPOINTS, FEATURES, HIDDEN, MAX_WIDTH},
        routing::PINNED,
        Graphs, SharedInputs, SharedOutputs, MGLINERX,
    },
    wolf::{triton_request_error, TritonConfig},
    ScanError,
};
use serde::Deserialize;
use serde_json::json;

use super::l3_settings::MGLINERX_TRITON;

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

pub struct RemoteMglinerx {
    agent: ureq::Agent,
    endpoint: String,
}

impl RemoteMglinerx {
    /// The client of mGLiNERx's Triton server (`config`, [`MGLINERX_TRITON`]), `None` when the
    /// graphs run in process. The shared graph and both graphs of each of `experts` must report
    /// ready.
    pub fn new(config: &TritonConfig, experts: &[String]) -> Result<Option<Self>, ScanError> {
        let Some(endpoint) = config.endpoint(&MGLINERX_TRITON)? else {
            return Ok(None);
        };
        let remote = Self {
            agent: ureq::AgentBuilder::new()
                .timeout(endpoint.timeout)
                .redirects(0)
                .build(),
            endpoint: endpoint.origin,
        };
        let graphs = std::iter::once(Graph::Shared).chain(
            experts
                .iter()
                .flat_map(|expert| [Graph::Bio(expert), Graph::Fusion(expert)]),
        );
        for graph in graphs {
            let model = triton_model(graph);
            remote
                .agent
                .get(&format!(
                    "{}/v2/models/{model}/versions/1/ready",
                    remote.endpoint
                ))
                .call()
                .map_err(|error| ScanError::Inference(triton_request_error(&model, error)))?;
        }
        Ok(Some(remote))
    }

    /// Run `graph` on `inputs`; each output of `outputs` with its expected element count.
    fn infer(
        &self,
        graph: Graph,
        inputs: serde_json::Value,
        outputs: &[(&str, usize)],
    ) -> Result<Vec<Vec<f32>>, ScanError> {
        let model = triton_model(graph);
        let response = self
            .agent
            .post(&format!("{}/v2/models/{model}/versions/1/infer", self.endpoint))
            .send_json(json!({
                "inputs": inputs,
                "outputs": outputs.iter().map(|(name, _)| json!({"name": name})).collect::<Vec<_>>(),
            }))
            .map_err(|error| ScanError::Inference(triton_request_error(&model, error)))?;
        // Bound the response by the values it must carry, at most 40 bytes of JSON each.
        let values: usize = outputs.iter().map(|(_, count)| count).sum();
        let limit = values.saturating_mul(40).saturating_add(64 * 1024);
        let response: InferResponse =
            serde_json::from_reader(response.into_reader().take(limit as u64))
                .map_err(|error| invalid(&model, error))?;
        response.validate(&model, outputs)
    }
}

impl Graphs for RemoteMglinerx {
    fn shared(&mut self, inputs: &SharedInputs) -> Result<SharedOutputs, ScanError> {
        let words = inputs.words.len();
        let labels = inputs.labels.len();
        let tensors = inputs
            .tensors()
            .into_iter()
            .map(|(name, shape, data)| {
                json!({"name": name, "shape": shape, "datatype": "INT64", "data": data})
            })
            .collect::<Vec<_>>();
        let mut outputs = self
            .infer(
                Graph::Shared,
                json!(tensors),
                &[
                    ("span_logits", words * MAX_WIDTH * labels),
                    ("presence_logits", labels),
                    ("shared", words * HIDDEN),
                    ("tail", 5 * words * HIDDEN),
                ],
            )?
            .into_iter();
        let mut next = || outputs.next().expect("validated output count");
        Ok(SharedOutputs {
            span_logits: next(),
            presence: next(),
            hidden: next(),
            tail: next(),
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
            json!([{"name": "tail", "shape": [5, 1, words, HIDDEN], "datatype": "FP32", "data": tail}]),
            &[("state", words * HIDDEN), ("bio", words * (1 + 2 * tags))],
        )?;
        let bio = outputs.pop().expect("validated output count");
        Ok((outputs.pop().expect("validated output count"), bio))
    }

    fn fusion(&mut self, expert: &str, candidates: &Candidates) -> Result<Vec<f32>, ScanError> {
        let count = candidates.keys.len();
        Ok(self
            .infer(
                Graph::Fusion(expert),
                json!([
                    {"name": "endpoints", "shape": [count, ENDPOINTS], "datatype": "FP32", "data": candidates.endpoints},
                    {"name": "tags", "shape": [count], "datatype": "INT64", "data": candidates.tags},
                    {"name": "features", "shape": [count, FEATURES], "datatype": "FP32", "data": candidates.features},
                ]),
                &[("scores", count)],
            )?
            .remove(0))
    }
}

fn invalid(model: &str, reason: impl std::fmt::Display) -> ScanError {
    ScanError::Inference(format!("Triton model {model}: invalid response: {reason}"))
}

#[derive(Deserialize)]
struct InferResponse {
    model_name: String,
    model_version: String,
    outputs: Vec<Output>,
}

#[derive(Deserialize)]
struct Output {
    name: String,
    datatype: String,
    data: Vec<f32>,
}

impl InferResponse {
    /// The values of each of `expected` (name, element count), in its order: finite FP32 of
    /// the model and version asked for.
    fn validate(
        mut self,
        model: &str,
        expected: &[(&str, usize)],
    ) -> Result<Vec<Vec<f32>>, ScanError> {
        if self.model_name != model || self.model_version != "1" {
            return Err(invalid(model, "another model or version answered"));
        }
        expected
            .iter()
            .map(|&(name, count)| {
                let index = self
                    .outputs
                    .iter()
                    .position(|output| output.name == name)
                    .ok_or_else(|| invalid(model, format!("no output {name}")))?;
                let output = self.outputs.swap_remove(index);
                if output.datatype != "FP32"
                    || output.data.len() != count
                    || output.data.iter().any(|value| !value.is_finite())
                {
                    return Err(invalid(
                        model,
                        format!("output {name} is not {count} finite FP32 values"),
                    ));
                }
                Ok(output.data)
            })
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ml::remote_unified::tests::one_request_server;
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
        RemoteMglinerx {
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(2))
                .build(),
            endpoint,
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
            assert!(error.to_string().contains("invalid response"), "{error}");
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
