// SPDX-License-Identifier: AGPL-3.0-only
//! The Triton deployment in `ark-api/deploy/l3-triton` against the clients that call it, without
//! Triton or a GPU: each model config and prepare script must serve the model name, version,
//! batch size and input shapes the client sends. The configs carry no tensor list (TensorRT and
//! ONNX Runtime take it from the graph), so the inputs are checked against the prepare scripts'
//! TensorRT shape profiles.
use std::path::Path;

use patronus_ark_core::wolf::{wolf_triton_model, WolfModel, TRITON_MAX_ROWS};
use serde_json::Value;

use super::{remote_unified::triton_model, tokenizer::MODEL_TOKENS};

/// One model of the deployment: its `config.pbtxt` and the script that stages it.
struct Deployed {
    config: String,
    prepare: String,
}

impl Deployed {
    fn read(config: &str, prepare: &str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ark-api/deploy/l3-triton");
        let read = |file: &str| std::fs::read_to_string(dir.join(file)).unwrap();
        Self {
            config: read(config),
            prepare: read(prepare),
        }
    }

    /// The value of the top-level config field `key`, without quotes.
    fn field(&self, key: &str) -> &str {
        self.config
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(": "))
            .unwrap_or_else(|| panic!("the config has no {key}"))
            .trim_matches('"')
    }

    /// The value the prepare script assigns to `name`, without quotes.
    fn assigned(&self, name: &str) -> &str {
        self.prepare
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("the prepare script sets no {name}"))
            .trim_matches('"')
    }

    /// Each input of the trtexec shape profile `flag` (such as `--maxShapes`) with its rows and
    /// width.
    fn shapes(&self, flag: &str) -> Vec<(String, [usize; 2])> {
        let profile = self
            .prepare
            .lines()
            .find_map(|line| line.trim().strip_prefix(flag)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("the prepare script has no {flag}"));
        profile
            .trim_end_matches(['\\', ' '])
            .split(',')
            .map(|input| {
                let (name, dims) = input.split_once(':').unwrap();
                let (rows, width) = dims.split_once('x').unwrap();
                (
                    name.to_string(),
                    [rows.parse().unwrap(), width.parse().unwrap()],
                )
            })
            .collect()
    }

    /// The config serves `model` at version 1, the only version a client asks for, with
    /// `max_batch_size`, and the prepare script stages it under that name.
    fn assert_serves(&self, model: &str, max_batch_size: usize) {
        assert_eq!(self.field("name"), model);
        let staged = self
            .assigned("model")
            .replace("${revision}", self.assigned("revision"));
        assert_eq!(staged, model, "the prepare script stages another model");
        assert_eq!(self.field("max_batch_size"), max_batch_size.to_string());
        assert!(
            self.config
                .contains("\nversion_policy { specific { versions: [1] } }\n"),
            "{model} must serve version 1"
        );
    }
}

/// Each input of a request body: name, datatype and shape.
fn inputs(request: &Value) -> Vec<(String, String, Vec<usize>)> {
    request["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|input| {
            (
                input["name"].as_str().unwrap().to_string(),
                input["datatype"].as_str().unwrap().to_string(),
                serde_json::from_value(input["shape"].clone()).unwrap(),
            )
        })
        .collect()
}

#[test]
fn the_wolf_deployment_serves_what_the_wolf_client_sends() {
    let wolf = Deployed::read("wolf-config.pbtxt", "prepare_wolf.sh");
    // Workers run Wolf's fp32 export on Triton (`wolf.precision: fp32`).
    let model = wolf_triton_model(WolfModel::Small.spec(), "fp32");
    wolf.assert_serves(&model, TRITON_MAX_ROWS);
    assert_eq!(wolf.field("platform"), "tensorrt_plan");
    // The model name promises the model card's widest window; the client sends up to
    // TRITON_MAX_ROWS windows as INT64 `input_ids` and `attention_mask`, each batch as wide as
    // its longest window (`RemoteWolf::infer_batch`).
    let width: usize = model.rsplit('_').next().unwrap().parse().unwrap();
    let profile = |rows: usize, width: usize| {
        ["input_ids", "attention_mask"]
            .map(|name| (name.to_string(), [rows, width]))
            .to_vec()
    };
    assert_eq!(wolf.shapes("--minShapes"), profile(1, 1));
    assert_eq!(wolf.shapes("--maxShapes"), profile(TRITON_MAX_ROWS, width));
}

/// Regression (name part): the Unified L3 bundle moved to a new pinned revision and the
/// deployment did not, so a worker asked for a model Triton never served and refused to start.
#[test]
fn the_lion_deployment_serves_what_the_unified_client_sends() {
    let lion = Deployed::read("config.pbtxt", "prepare.sh");
    lion.assert_serves(&triton_model(), TRITON_MAX_ROWS);
    assert_eq!(lion.field("platform"), "tensorrt_plan");
    let sent = |rows| {
        inputs(&super::remote_unified::tests::request_for(rows))
            .into_iter()
            .map(|(name, datatype, shape)| {
                assert_eq!(datatype, "INT64", "{name}");
                (name, [shape[0], shape[1]])
            })
            .collect::<Vec<_>>()
    };
    // The client pads every chunk to MODEL_TOKENS; the plan's profile fixes that width.
    assert_eq!(lion.shapes("--minShapes"), sent(1));
    assert_eq!(lion.shapes("--maxShapes"), sent(TRITON_MAX_ROWS));
    assert!(sent(1).iter().all(|(_, [_, width])| *width == MODEL_TOKENS));
}

/// Every graph the mGLiNERx client asks for is staged under the model name it sends, from the
/// pinned revision's file, and served without batching (the client sends one window).
#[test]
fn the_mglinerx_deployment_serves_what_the_mglinerx_client_sends() {
    use super::remote_mglinerx::{triton_model, Graph};
    use patronus_ark_core::mglinerx::{EXPERT_IDS, FILES, MGLINERX};

    let mglinerx = Deployed::read("mglinerx-config.pbtxt", "prepare_mglinerx.sh");
    assert_eq!(mglinerx.assigned("revision"), MGLINERX.revision);
    assert_eq!(mglinerx.field("platform"), "onnxruntime_onnx");
    assert_eq!(mglinerx.field("max_batch_size"), "0");
    assert!(mglinerx
        .config
        .contains("\nversion_policy { specific { versions: [1] } }\n"));
    // The config names no model: Triton takes the staged directory's name.
    assert!(!mglinerx
        .config
        .lines()
        .any(|line| line.starts_with("name:")));
    let staged: Vec<(String, String)> = mglinerx
        .prepare
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix('"'))
        .map(|entry| {
            let fields: Vec<&str> = entry.split(' ').collect();
            assert_eq!(fields.len(), 3, "{entry}");
            assert_eq!(fields[2].len(), 64, "{entry}");
            let model = format!("mglinerx_{}_{}", MGLINERX.revision, fields[0]);
            (model, fields[1].to_string())
        })
        .collect();
    let expected: Vec<(String, String)> = std::iter::once((
        triton_model(Graph::Shared),
        "onnx/fp16/model.onnx".to_string(),
    ))
    .chain(
        EXPERT_IDS
            .iter()
            .map(|id| (triton_model(Graph::Bio(id)), format!("onnx/fp16/{id}.onnx"))),
    )
    .chain(EXPERT_IDS.iter().map(|id| {
        (
            triton_model(Graph::Fusion(id)),
            format!("onnx/fusion/{id}.onnx"),
        )
    }))
    .collect();
    assert_eq!(staged, expected);
    assert!(staged
        .iter()
        .all(|(_, file)| FILES.contains(&file.as_str())));
}

/// Regression: every tensor of a fusion graph has a variable first dimension, so Triton's ONNX
/// Runtime backend completed `max_batch_size: 0` to 4 and refused the client's `tags` of shape
/// `[n]`. The fusion config lists the tensors, which keeps the graph unbatched: each input the
/// client sends, with its datatype and its shape (`n` candidates as `-1`).
#[test]
fn the_mglinerx_fusion_deployment_lists_the_tensors_the_client_sends() {
    let fusion = Deployed::read("mglinerx-fusion-config.pbtxt", "prepare_mglinerx.sh");
    assert_eq!(fusion.field("platform"), "onnxruntime_onnx");
    assert_eq!(fusion.field("max_batch_size"), "0");
    assert!(fusion
        .prepare
        .contains("config=mglinerx-fusion-config.pbtxt"));
    // Each `{ name: "…" data_type: TYPE_… dims: […] }` of the inputs and the output.
    let declared: Vec<(String, String, Vec<i64>)> = fusion
        .config
        .split("{ name: \"")
        .skip(1)
        .map(|tensor| {
            let (name, rest) = tensor.split_once('"').unwrap();
            let datatype = rest
                .split_once("data_type: TYPE_")
                .unwrap()
                .1
                .split_whitespace()
                .next()
                .unwrap();
            let dims = rest.split_once('[').unwrap().1.split_once(']').unwrap().0;
            (
                name.to_string(),
                datatype.to_string(),
                dims.split(',')
                    .map(|dim| dim.trim().parse().unwrap())
                    .collect(),
            )
        })
        .collect();
    let sent: Vec<(String, String, Vec<i64>)> =
        inputs(&super::remote_mglinerx::tests::fusion_request(7))
            .into_iter()
            .map(|(name, datatype, shape)| {
                assert_eq!(shape[0], 7, "{name}");
                let dims = std::iter::once(-1)
                    .chain(shape[1..].iter().map(|&dim| dim as i64))
                    .collect();
                (name, datatype, dims)
            })
            .collect();
    let (outputs, declared_inputs): (Vec<_>, Vec<_>) = declared
        .into_iter()
        .partition(|(name, ..)| name == "scores");
    assert_eq!(declared_inputs, sent);
    assert_eq!(
        outputs,
        [("scores".to_string(), "FP32".to_string(), vec![-1])]
    );
}
