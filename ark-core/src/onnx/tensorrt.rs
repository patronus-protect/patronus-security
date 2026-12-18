//! TensorRT for a model: one engine for a fixed range of input shapes, kept on disk.
//!
//! Without a shape profile ONNX Runtime's TensorRT provider builds an engine for the first
//! input shape it sees and a new one for every shape outside the range it built for: 10 to 20 s
//! for Wolf Small fp32 on an NVIDIA L4, inside the request that brought the new shape. With a
//! [`TensorRtProfile`] it builds one engine for every shape a model gets, when the session is
//! created, and the engine cache next to the model makes a restart load it in about a second.
use std::path::Path;

use super::proto::{self, Field, WIRE_LEN, WIRE_VARINT};

/// One dimension of a model input in a [`TensorRtProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileDim {
    Fixed(usize),
    /// The batch: 1 to the profile's `max_rows` rows.
    Rows,
    /// The tokens of a window: 1 to the profile's `max_tokens` tokens.
    Tokens,
}

/// The input shapes TensorRT builds a model's one engine for: every input with a dynamic
/// dimension, for batches of 1 to `max_rows` rows of 1 to `max_tokens` tokens, tuned for one row
/// of `max_tokens` tokens (one full window, the most common batch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorRtProfile {
    pub inputs: Vec<(String, Vec<ProfileDim>)>,
    pub max_rows: usize,
    pub max_tokens: usize,
}

impl TensorRtProfile {
    /// The profile of a token model at `path` (input ids, attention mask and the like), by axis:
    /// of each graph input with a dynamic dimension, a dynamic first axis is the batch and a
    /// dynamic second axis the tokens; a dynamic axis after those is refused. An export with a
    /// fixed batch of one (`[1, sequence]`) thus keeps its token axis.
    pub fn of_token_model(
        path: &Path,
        max_rows: usize,
        max_tokens: usize,
    ) -> std::io::Result<Self> {
        let model = std::fs::read(path)?;
        let inputs = graph_inputs(&model)
            .map_err(|error| std::io::Error::other(format!("{}: {error}", path.display())))?
            .into_iter()
            .filter(|(_, dims)| dims.iter().any(Option::is_none))
            .map(|(name, dims)| {
                let dims = dims
                    .into_iter()
                    .enumerate()
                    .map(|(axis, dim)| match (dim, axis) {
                        (Some(size), _) => Some(ProfileDim::Fixed(size)),
                        (None, 0) => Some(ProfileDim::Rows),
                        (None, 1) => Some(ProfileDim::Tokens),
                        (None, _) => None,
                    })
                    .collect::<Option<Vec<_>>>();
                dims.map(|dims| (name.clone(), dims)).ok_or_else(|| {
                    std::io::Error::other(format!(
                        "{}: input {name} has a dynamic dimension after the batch and the tokens",
                        path.display()
                    ))
                })
            })
            .collect::<std::io::Result<_>>()?;
        Ok(Self {
            inputs,
            max_rows,
            max_tokens,
        })
    }

    /// The `trt_profile_*_shapes` value for batches of `rows` rows of `tokens` tokens.
    fn shapes(&self, rows: usize, tokens: usize) -> String {
        self.inputs
            .iter()
            .map(|(name, dims)| {
                let dims = dims
                    .iter()
                    .map(|dim| match dim {
                        ProfileDim::Fixed(size) => size.to_string(),
                        ProfileDim::Rows => rows.to_string(),
                        ProfileDim::Tokens => tokens.to_string(),
                    })
                    .collect::<Vec<_>>();
                format!("{name}:{}", dims.join("x"))
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The smallest, the tuned and the largest shapes.
    pub fn min_opt_max(&self) -> [String; 3] {
        [
            self.shapes(1, 1),
            self.shapes(1, self.max_tokens),
            self.shapes(self.max_rows, self.max_tokens),
        ]
    }
}

/// How TensorRT runs one model; the default lets TensorRT build an engine per new input shape.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TensorRtModel {
    /// The shapes of its one engine; `None` lets TensorRT build an engine per new shape.
    pub profile: Option<TensorRtProfile>,
    /// Build the engine in fp16: for an fp16 graph, which TensorRT otherwise computes in fp32.
    pub fp16: bool,
    /// Name prefix of the cached engine, to keep apart graphs cut from one model file.
    pub cache_prefix: Option<String>,
}

/// The directory TensorRT keeps the engines and kernel timings of the models in `model_dir`
/// in, created when missing; `None` (no cache) when it cannot be created, for example in a
/// read-only image.
#[cfg(any(feature = "onnx-tensorrt", test))]
pub fn cache_dir(model_dir: &Path) -> Option<std::path::PathBuf> {
    let dir = model_dir.join(".tensorrt-cache");
    match std::fs::create_dir_all(&dir) {
        Ok(()) => Some(dir),
        Err(error) => {
            log::warn!(
                "TensorRT engines are not cached, {} cannot be created: {error}",
                dir.display()
            );
            None
        }
    }
}

/// A graph input: its name and dimensions, `None` for a dynamic one.
type GraphInput = (String, Vec<Option<usize>>);

/// Every graph input of the ONNX `model` that is not an initializer.
fn graph_inputs(model: &[u8]) -> Result<Vec<GraphInput>, String> {
    const MODEL_GRAPH: u32 = 7;
    const GRAPH_INITIALIZER: u32 = 5;
    const GRAPH_INPUT: u32 = 11;
    const TENSOR_NAME: u32 = 8;
    let graph = proto::fields(model)?
        .into_iter()
        .find(|field| field.number == MODEL_GRAPH && field.wire == WIRE_LEN)
        .ok_or("the model has no graph")?;
    let fields = proto::fields(graph.payload)?;
    let mut initializers = std::collections::BTreeSet::new();
    for field in fields
        .iter()
        .filter(|field| field.number == GRAPH_INITIALIZER)
    {
        if let Some(name) = message_field(field.payload, TENSOR_NAME)? {
            initializers.insert(proto::text(&name)?.to_string());
        }
    }
    let mut inputs = Vec::new();
    for field in fields.iter().filter(|field| field.number == GRAPH_INPUT) {
        let (name, dims) = value_info(field.payload)?;
        if !initializers.contains(&name) {
            inputs.push((name, dims));
        }
    }
    Ok(inputs)
}

/// Name and dimensions of an ONNX `ValueInfoProto` of a tensor.
fn value_info(info: &[u8]) -> Result<GraphInput, String> {
    const NAME: u32 = 1;
    const TYPE: u32 = 2;
    const TYPE_TENSOR: u32 = 1;
    const TENSOR_SHAPE: u32 = 2;
    const SHAPE_DIM: u32 = 1;
    const DIM_VALUE: u32 = 1;
    let name = message_field(info, NAME)?.ok_or("a graph input has no name")?;
    let name = proto::text(&name)?.to_string();
    let shape = message_field(info, TYPE)?
        .map(|field| message_field(field.payload, TYPE_TENSOR))
        .transpose()?
        .flatten()
        .map(|field| message_field(field.payload, TENSOR_SHAPE))
        .transpose()?
        .flatten()
        .ok_or_else(|| format!("graph input {name} has no tensor shape"))?;
    let dims = proto::fields(shape.payload)?
        .into_iter()
        .filter(|field| field.number == SHAPE_DIM)
        .map(|dim| {
            Ok(proto::fields(dim.payload)?
                .into_iter()
                .find(|field| field.number == DIM_VALUE && field.wire == WIRE_VARINT)
                .map(|field| field.value as usize))
        })
        .collect::<Result<_, String>>()?;
    Ok((name, dims))
}

/// The last field `number` of the message `message`, as protobuf reads repeated scalars.
fn message_field(message: &[u8], number: u32) -> Result<Option<Field<'_>>, String> {
    Ok(proto::fields(message)?
        .into_iter()
        .rev()
        .find(|field| field.number == number))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::{write_len_field, write_varint_field};

    /// A fresh directory of this test process.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("patronus_tensorrt_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// An encoded `ValueInfoProto` of a tensor `name` with `dims` (`None`: a named dimension).
    fn value_info_bytes(name: &str, dims: &[Option<u64>]) -> Vec<u8> {
        let mut shape = Vec::new();
        for dim in dims {
            let mut encoded = Vec::new();
            match dim {
                Some(size) => write_varint_field(&mut encoded, 1, *size),
                None => write_len_field(&mut encoded, 2, b"batch"),
            }
            write_len_field(&mut shape, 1, &encoded);
        }
        let mut tensor = Vec::new();
        write_varint_field(&mut tensor, 1, 1);
        write_len_field(&mut tensor, 2, &shape);
        let mut kind = Vec::new();
        write_len_field(&mut kind, 1, &tensor);
        let mut info = Vec::new();
        write_len_field(&mut info, 1, name.as_bytes());
        write_len_field(&mut info, 2, &kind);
        info
    }

    fn model_with_inputs(inputs: &[(&str, &[Option<u64>])], initializers: &[&str]) -> Vec<u8> {
        let mut graph = Vec::new();
        for name in initializers {
            let mut tensor = Vec::new();
            write_len_field(&mut tensor, 8, name.as_bytes());
            write_len_field(&mut graph, 5, &tensor);
        }
        for (name, dims) in inputs {
            write_len_field(&mut graph, 11, &value_info_bytes(name, dims));
        }
        let mut model = Vec::new();
        write_varint_field(&mut model, 1, 8);
        write_len_field(&mut model, 7, &graph);
        model
    }

    #[test]
    fn graph_inputs_skip_initializers_and_mark_dynamic_dimensions() {
        let model = model_with_inputs(
            &[
                ("input_ids", &[None, None]),
                ("weight", &[Some(4)]),
                ("cache", &[Some(1), None, Some(64)]),
            ],
            &["weight"],
        );
        assert_eq!(
            graph_inputs(&model).unwrap(),
            vec![
                ("input_ids".to_string(), vec![None, None]),
                ("cache".to_string(), vec![Some(1), None, Some(64)]),
            ]
        );
    }

    #[test]
    fn a_token_model_profile_covers_every_dynamic_input_from_one_token_to_full_batches() {
        let dir = scratch("profile");
        let path = dir.join("model.onnx");
        let model = model_with_inputs(
            &[
                ("input_ids", &[None, None]),
                ("attention_mask", &[None, None]),
                ("fixed", &[Some(1), Some(8)]),
            ],
            &[],
        );
        std::fs::write(&path, model).unwrap();
        let profile = TensorRtProfile::of_token_model(&path, 4, 2048).unwrap();
        assert_eq!(
            profile.min_opt_max(),
            [
                "input_ids:1x1,attention_mask:1x1".to_string(),
                "input_ids:1x2048,attention_mask:1x2048".to_string(),
                "input_ids:4x2048,attention_mask:4x2048".to_string(),
            ]
        );
    }

    /// Regression: an export with a fixed batch of one (`[1, sequence]`, which Wolf supports with
    /// a batch size of 1) had its only dynamic dimension taken as the batch, so every profile
    /// shape was 1x1 and the warmup's first text fell outside it.
    #[test]
    fn a_fixed_batch_of_one_keeps_its_token_axis() {
        let dir = scratch("fixed-batch");
        let path = dir.join("model.onnx");
        std::fs::write(
            &path,
            model_with_inputs(&[("input_ids", &[Some(1), None])], &[]),
        )
        .unwrap();
        let profile = TensorRtProfile::of_token_model(&path, 1, 2048).unwrap();
        assert_eq!(
            profile.min_opt_max(),
            [
                "input_ids:1x1".to_string(),
                "input_ids:1x2048".to_string(),
                "input_ids:1x2048".to_string(),
            ]
        );
    }

    #[test]
    fn fixed_dimensions_stay_in_the_shapes() {
        let profile = TensorRtProfile {
            inputs: vec![(
                "mask".to_string(),
                vec![
                    ProfileDim::Rows,
                    ProfileDim::Fixed(1),
                    ProfileDim::Tokens,
                    ProfileDim::Tokens,
                ],
            )],
            max_rows: 8,
            max_tokens: 512,
        };
        assert_eq!(profile.min_opt_max()[2], "mask:8x1x512x512");
    }

    #[test]
    fn a_token_model_with_three_dynamic_dimensions_is_refused() {
        let dir = scratch("refused");
        let path = dir.join("model.onnx");
        std::fs::write(&path, model_with_inputs(&[("x", &[None, None, None])], &[])).unwrap();
        assert!(TensorRtProfile::of_token_model(&path, 1, 8).is_err());
    }

    #[test]
    fn the_cache_lives_next_to_the_model() {
        let dir = scratch("cache");
        let cache = cache_dir(&dir).unwrap();
        assert_eq!(cache, dir.join(".tensorrt-cache"));
        assert!(cache.is_dir());
    }
}
