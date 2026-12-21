// SPDX-License-Identifier: AGPL-3.0-only
//! Cut an L3 encoder ONNX model (a ModernBERT / mmBERT export) into segment graphs at its exit
//! layers, in memory, when the encoder loads.
//!
//! Segment `k` ends after exit layer `k` (layer 0: the token embedding lookup, before the
//! encoder), the last one in the model's logits; each segment continues from the previous one's
//! hidden state. The first segment that runs encoder layers also returns the tensors the later
//! layers share with it (attention masks, rotary tables), so no later segment recomputes them
//! ([`SharedTensors::Passed`]); for a plugin execution provider that builds them itself, each
//! segment computes its own from the attention mask instead ([`SharedTensors::Recomputed`]).
//! Nodes are copied byte for byte, and so are the initializers: a model whose weights asset
//! preparation moved to an external data file (`patronus_ark_core::onnx::externalize_weights`)
//! gives segments that point at that same file, so ONNX Runtime memory-maps one copy of the
//! weights for the model and all its segments. Two small graphs keep the exits on an execution
//! provider's device: [`Cut::pool`] (masked mean of a hidden state over the tokens the attention
//! mask keeps) and [`Cut::compact`] (the rows a list of indices keeps, of the hidden state and of
//! every batched tensor the segments pass on).
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use patronus_ark_core::onnx::ProfileDim;

use patronus_ark_core::onnx::proto::{
    fields, write_len_field, write_varint_field, Field, GRAPH_INITIALIZER, MODEL_GRAPH, WIRE_LEN,
    WIRE_VARINT,
};

const GRAPH_NODE: u32 = 1;
const GRAPH_NAME: u32 = 2;
const GRAPH_SPARSE_INITIALIZER: u32 = 15;
const GRAPH_INPUT: u32 = 11;
const GRAPH_OUTPUT: u32 = 12;
const GRAPH_VALUE_INFO: u32 = 13;
const NODE_INPUT: u32 = 1;
const NODE_OUTPUT: u32 = 2;
const NODE_NAME: u32 = 3;
const NODE_OP_TYPE: u32 = 4;
const NODE_ATTRIBUTE: u32 = 5;
const ATTRIBUTE_NAME: u32 = 1;
const ATTRIBUTE_I: u32 = 3;
const ATTRIBUTE_T: u32 = 5;
const ATTRIBUTE_G: u32 = 6;
const ATTRIBUTE_GRAPHS: u32 = 11;
const ATTRIBUTE_TYPE: u32 = 20;
const ATTRIBUTE_INT: u64 = 2;
const TENSOR_DIMS: u32 = 1;
const TENSOR_DATA_TYPE: u32 = 2;
const TENSOR_NAME: u32 = 8;
const TENSOR_RAW_DATA: u32 = 9;
const VALUE_NAME: u32 = 1;
const VALUE_TYPE: u32 = 2;
const TYPE_TENSOR: u32 = 1;
const TENSOR_TYPE_ELEM: u32 = 1;
const MODEL_IR_VERSION: u32 = 1;
const MODEL_OPSET: u32 = 8;
const OPSET_DOMAIN: u32 = 1;
const OPSET_VERSION: u32 = 2;

/// `TensorProto.DataType` values the cut graphs use.
const FLOAT: i32 = 1;
const FLOAT16: i32 = 10;
const UINT8: i32 = 2;
const INT32: i32 = 6;
const INT64: i32 = 7;
const BOOL: i32 = 9;

/// The token inputs of the model.
pub const INPUT_IDS: &str = "input_ids";
pub const ATTENTION_MASK: &str = "attention_mask";
const GRAPH_INPUTS: [&str; 2] = [INPUT_IDS, ATTENTION_MASK];
/// The input of [`Cut::pool`] and of [`Cut::compact`] that takes the hidden state.
pub const HIDDEN: &str = "hidden";
/// The output of [`Cut::pool`].
pub const POOLED: &str = "pooled";
/// The row indices [`Cut::compact`] keeps.
pub const KEEP: &str = "keep";
/// The output of [`Cut::compact`] that keeps the rows of `name`.
pub fn kept_name(name: &str) -> String {
    format!("{name}.kept")
}
/// Opset and IR version of the pool and compact graphs (older ONNX Runtime builds load them).
const SMALL_OPSET: u64 = 17;
const SMALL_IR_VERSION: u64 = 8;

type CutResult<T> = Result<T, String>;

#[cfg(feature = "l3-early-exit")]
pub mod engine_graph;

/// One segment graph and how it connects to the others.
pub struct SegmentGraph {
    /// The serialized ONNX model.
    pub model: Vec<u8>,
    /// The 1-based encoder layer the segment ends after (0: the embedding lookup); the last
    /// segment ends in the logits, after the model's last layer.
    pub end_layer: usize,
    /// The previous segment's output this one continues from; `None` for the first.
    pub hidden_input: Option<String>,
    /// Tensors an earlier segment computed for this one.
    pub side_inputs: Vec<String>,
    /// The token inputs this segment reads.
    pub graph_inputs: Vec<String>,
    /// The hidden state after `end_layer`, or the logits.
    pub output: String,
    /// The tensors this segment computes for the later ones.
    pub side_outputs: Vec<String>,
}

/// How the segments get the tensors every encoder layer reads besides the hidden state (attention
/// masks, rotary tables).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedTensors {
    /// The first segment that runs encoder layers computes them and returns them as extra outputs;
    /// the later segments read them as inputs. ONNX Runtime's own providers then build the
    /// `[rows, 1, tokens, tokens]` masks once per batch.
    Passed,
    /// Every segment computes them itself from `attention_mask` and its hidden input, and no
    /// segment passes anything on but the hidden state. A plugin execution provider that takes a
    /// whole encoder graph (the Patronus Runtime Engine) builds the masks inside its own kernels
    /// then, instead of ONNX Runtime building and handing on two masks of `tokens x tokens` per row.
    Recomputed,
}

/// A model cut at its exit layers. The segment graphs are built one at a time
/// ([`Cut::segments`]), so a caller can load each before the next exists.
pub struct Cut<'a> {
    graph: Graph<'a>,
    types: HashMap<&'a str, i32>,
    /// The tensor each segment ends in: the hidden state after its exit layer, or the logits.
    outputs: Vec<&'a str>,
    /// The 1-based encoder layer each segment ends after.
    ends: Vec<usize>,
    /// Per segment, the shared tensors it reads.
    sides: Vec<Vec<&'a str>>,
    /// The segment that computes the shared tensors.
    source: usize,
    /// `hidden` [rows, sequence, width] and `attention_mask` [rows, sequence] to `pooled`
    /// [rows, width] (float32): the masked mean over the tokens; rows without a kept token pool
    /// to zeros.
    pub pool: Vec<u8>,
    hidden_type: i32,
    /// The tensors the segments pass on, with their element types.
    shared: Vec<(&'a str, i32)>,
    /// With [`SharedTensors::Recomputed`]: the tensors before the first encoder layer whose shape
    /// the masks and rotary tables are built from (the token embeddings and what follows them up
    /// to the first layer); a later segment reads its hidden input's shape instead.
    shaped_from: BTreeSet<&'a str>,
}

impl Cut<'_> {
    /// Whether the model computes its hidden state in fp16.
    pub fn half_precision(&self) -> bool {
        self.hidden_type == FLOAT16
    }

    /// The segment graphs in order, each built when the iterator reaches it.
    pub fn segments(&self) -> impl Iterator<Item = CutResult<SegmentGraph>> + '_ {
        (0..self.outputs.len()).map(|index| self.segment(index, &[]))
    }

    /// The segment graphs as [`Self::segments`] builds them, each input an earlier segment
    /// computes with its shape in `shapes` (by name; rows, tokens and fixed sizes): TensorRT
    /// needs the shape of every graph input, and the cut graph's do not state one.
    pub fn shaped_segments<'s>(
        &'s self,
        shapes: &'s [(String, Vec<ProfileDim>)],
    ) -> impl Iterator<Item = CutResult<SegmentGraph>> + 's {
        (0..self.outputs.len()).map(move |index| self.segment(index, shapes))
    }

    /// The model's encoder layers, after the last of which its last segment ends.
    pub fn layers(&self) -> usize {
        self.ends.last().copied().unwrap_or(0)
    }

    /// The graph that keeps rows `keep` of `hidden`, of the token inputs and of the shared
    /// tensors in `batched` (those with the batch as their first dimension), each returned as
    /// `<name>.kept`; and the names it compacts besides the hidden state.
    pub fn compact(&self, batched: &BTreeSet<String>) -> (Vec<u8>, Vec<String>) {
        let tensors: Vec<(&str, i32)> = GRAPH_INPUTS
            .iter()
            .map(|name| (*name, INT64))
            .chain(
                self.shared
                    .iter()
                    .filter(|(name, _)| batched.contains(*name))
                    .copied(),
            )
            .collect();
        let names = tensors.iter().map(|(name, _)| name.to_string()).collect();
        (compact_graph(self.hidden_type, &tensors), names)
    }

    /// The nodes of segment `index` (indices in graph order) and the token inputs they read:
    /// from the previous segment's output (and the shared tensors it reads) to its own.
    fn segment_nodes(&self, index: usize) -> CutResult<(BTreeSet<usize>, Vec<String>)> {
        let previous = index.checked_sub(1).map(|previous| self.outputs[previous]);
        let mut stop: BTreeSet<&str> = self.sides[index].iter().copied().collect();
        stop.extend(previous);
        let mut wanted = vec![self.outputs[index]];
        if index == self.source {
            wanted.extend(self.shared.iter().map(|(name, _)| *name));
        }
        self.graph
            .ancestors(&wanted, &stop, self.shape_source(index))
    }

    /// With [`SharedTensors::Recomputed`], for a segment with a hidden input: the tensors whose
    /// `Shape` readers read that input instead ([`Self::shaped_from`]), so the segment builds its
    /// masks without the layers before it.
    fn shape_source(&self, index: usize) -> Option<(&BTreeSet<&str>, &str)> {
        let previous = self.outputs[..index].last()?;
        (!self.shaped_from.is_empty()).then_some((&self.shaped_from, *previous))
    }

    /// Segment `index`: the nodes from the previous segment's output (and the shared tensors
    /// it reads) to its own, with the initializers they read.
    fn segment(
        &self,
        index: usize,
        shapes: &[(String, Vec<ProfileDim>)],
    ) -> CutResult<SegmentGraph> {
        let (graph, types) = (&self.graph, &self.types);
        let output = self.outputs[index];
        let previous = index.checked_sub(1).map(|previous| self.outputs[previous]);
        let (nodes, graph_inputs) = self.segment_nodes(index)?;
        let shape_source = self.shape_source(index);
        let mut body = Vec::new();
        let mut initializers = BTreeSet::new();
        for index in &nodes {
            let node = &graph.nodes[*index];
            match shape_source.filter(|(from, _)| node.reads_shape_of(from)) {
                Some((from, hidden)) => node.with_shape_of(from, hidden, &mut body)?,
                None => body.extend_from_slice(node.encoded),
            }
            initializers.extend(
                node.inputs
                    .iter()
                    .copied()
                    .filter(|name| graph.initializers.contains_key(name)),
            );
        }
        write_len_field(&mut body, GRAPH_NAME, graph.name);
        for name in initializers {
            body.extend_from_slice(graph.initializers[name].0);
        }
        for name in &graph_inputs {
            let (_, encoded) = graph
                .inputs
                .iter()
                .find(|(input, _)| *input == name.as_str())
                .ok_or_else(|| format!("the graph has no input {name}"))?;
            body.extend_from_slice(encoded);
        }
        for name in previous.iter().chain(&self.sides[index]) {
            let stated = shapes
                .iter()
                .find(|(shaped, _)| shaped == name)
                .map(|(_, dims)| {
                    let dims: Vec<Dim> = dims
                        .iter()
                        .map(|dim| match dim {
                            ProfileDim::Rows => Dim::Param("rows"),
                            ProfileDim::Tokens => Dim::Param("sequence"),
                            ProfileDim::Fixed(size) => Dim::Value(*size),
                        })
                        .collect();
                    shape(&dims)
                });
            write_len_field(
                &mut body,
                GRAPH_INPUT,
                &value_info(name, typed(types, name)?, stated.as_deref()),
            );
        }
        match graph.outputs.iter().find(|(name, _)| *name == output) {
            Some((_, encoded)) => body.extend_from_slice(encoded),
            None => write_len_field(
                &mut body,
                GRAPH_OUTPUT,
                &value_info(output, typed(types, output)?, None),
            ),
        }
        let side_outputs: &[(&str, i32)] = if index == self.source {
            &self.shared
        } else {
            &[]
        };
        for (name, kind) in side_outputs {
            write_len_field(&mut body, GRAPH_OUTPUT, &value_info(name, *kind, None));
        }
        for index in &nodes {
            for name in &graph.nodes[*index].outputs {
                if let Some(encoded) = graph.value_info.get(name) {
                    body.extend_from_slice(encoded);
                }
            }
        }
        Ok(SegmentGraph {
            model: model(&graph.header, &body),
            end_layer: self.ends[index],
            hidden_input: previous.map(str::to_string),
            side_inputs: self.sides[index]
                .iter()
                .map(|name| name.to_string())
                .collect(),
            graph_inputs,
            output: output.to_string(),
            side_outputs: side_outputs
                .iter()
                .map(|(name, _)| name.to_string())
                .collect(),
        })
    }
}

struct Node<'a> {
    encoded: &'a [u8],
    /// The NodeProto, without its field tag.
    payload: &'a [u8],
    name: &'a str,
    op: &'a str,
    inputs: Vec<&'a str>,
    outputs: Vec<&'a str>,
    /// `to` of a Cast.
    cast_to: Option<i32>,
    /// Data type of a Constant's tensor.
    constant_type: Option<i32>,
    subgraph: bool,
}

impl Node<'_> {
    /// Whether this is a `Shape` of one of `tensors`.
    fn reads_shape_of(&self, tensors: &BTreeSet<&str>) -> bool {
        self.op == "Shape"
            && self
                .inputs
                .first()
                .is_some_and(|input| tensors.contains(input))
    }

    /// This node, encoded as a graph node into `body`, reading `hidden` for each of `tensors`.
    fn with_shape_of(
        &self,
        tensors: &BTreeSet<&str>,
        hidden: &str,
        body: &mut Vec<u8>,
    ) -> CutResult<()> {
        let mut payload = Vec::with_capacity(self.payload.len());
        for field in fields(self.payload)? {
            if field.number == NODE_INPUT && tensors.contains(utf8(field.payload)?) {
                write_len_field(&mut payload, NODE_INPUT, hidden.as_bytes());
            } else {
                payload.extend_from_slice(field.encoded);
            }
        }
        write_len_field(body, GRAPH_NODE, &payload);
        Ok(())
    }
}

struct Graph<'a> {
    /// Every field of the ModelProto but the graph, in order.
    header: Vec<&'a [u8]>,
    name: &'a [u8],
    nodes: Vec<Node<'a>>,
    initializers: HashMap<&'a str, (&'a [u8], i32, Vec<u64>)>,
    inputs: Vec<(&'a str, &'a [u8])>,
    outputs: Vec<(&'a str, &'a [u8])>,
    value_info: HashMap<&'a str, &'a [u8]>,
    /// Element types the inputs, outputs and value infos state.
    stated: HashMap<&'a str, i32>,
}

fn utf8(bytes: &[u8]) -> CutResult<&str> {
    std::str::from_utf8(bytes).map_err(|_| "non-UTF-8 name in the ONNX graph".to_string())
}

fn packed_or_single(field: &Field<'_>, out: &mut Vec<u64>) -> CutResult<()> {
    if field.wire == WIRE_VARINT {
        out.push(field.value);
        return Ok(());
    }
    let mut pos = 0;
    while pos < field.payload.len() {
        out.push(patronus_ark_core::onnx::proto::read_varint(
            field.payload,
            &mut pos,
        )?);
    }
    Ok(())
}

/// Name, data type and dims of a TensorProto.
fn tensor_header(tensor: &[u8]) -> CutResult<(&str, i32, Vec<u64>)> {
    let (mut name, mut kind, mut dims) = ("", 0, Vec::new());
    for field in fields(tensor)? {
        match field.number {
            TENSOR_NAME => name = utf8(field.payload)?,
            TENSOR_DATA_TYPE => kind = field.value as i32,
            TENSOR_DIMS => packed_or_single(&field, &mut dims)?,
            _ => {}
        }
    }
    Ok((name, kind, dims))
}

/// Name and element type (if any) of a ValueInfoProto.
fn value_header(value: &[u8]) -> CutResult<(&str, Option<i32>)> {
    let (mut name, mut kind) = ("", None);
    for field in fields(value)? {
        match field.number {
            VALUE_NAME => name = utf8(field.payload)?,
            VALUE_TYPE => {
                for tensor in fields(field.payload)?
                    .into_iter()
                    .filter(|f| f.number == TYPE_TENSOR)
                {
                    for elem in fields(tensor.payload)?
                        .into_iter()
                        .filter(|f| f.number == TENSOR_TYPE_ELEM)
                    {
                        kind = Some(elem.value as i32);
                    }
                }
            }
            _ => {}
        }
    }
    Ok((name, kind))
}

fn node<'a>(encoded: &'a [u8], payload: &'a [u8]) -> CutResult<Node<'a>> {
    let mut node = Node {
        encoded,
        payload,
        name: "",
        op: "",
        inputs: Vec::new(),
        outputs: Vec::new(),
        cast_to: None,
        constant_type: None,
        subgraph: false,
    };
    for field in fields(payload)? {
        match field.number {
            NODE_INPUT => node.inputs.push(utf8(field.payload)?),
            NODE_OUTPUT => node.outputs.push(utf8(field.payload)?),
            NODE_NAME => node.name = utf8(field.payload)?,
            NODE_OP_TYPE => node.op = utf8(field.payload)?,
            NODE_ATTRIBUTE => {
                let attribute = fields(field.payload)?;
                let name = attribute
                    .iter()
                    .find(|f| f.number == ATTRIBUTE_NAME)
                    .map(|f| utf8(f.payload))
                    .transpose()?
                    .unwrap_or("");
                for value in &attribute {
                    match value.number {
                        ATTRIBUTE_G | ATTRIBUTE_GRAPHS => node.subgraph = true,
                        ATTRIBUTE_I if name == "to" => node.cast_to = Some(value.value as i32),
                        ATTRIBUTE_T if name == "value" => {
                            node.constant_type = Some(tensor_header(value.payload)?.1)
                        }
                        _ => {}
                    }
                }
                // Constant's scalar and list forms.
                node.constant_type = node.constant_type.or(match name {
                    "value_float" | "value_floats" => Some(FLOAT),
                    "value_int" | "value_ints" => Some(INT64),
                    _ => None,
                });
            }
            _ => {}
        }
    }
    Ok(node)
}

fn parse(model: &[u8]) -> CutResult<Graph<'_>> {
    let mut header = Vec::new();
    let mut graph = None;
    for field in fields(model)? {
        if field.number == MODEL_GRAPH && field.wire == WIRE_LEN {
            graph = Some(field.payload);
        } else {
            header.push(field.encoded);
        }
    }
    let payload = graph.ok_or("the ONNX model has no graph")?;
    let mut graph = Graph {
        header,
        name: b"",
        nodes: Vec::new(),
        initializers: HashMap::new(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        value_info: HashMap::new(),
        stated: HashMap::new(),
    };
    for field in fields(payload)? {
        match field.number {
            GRAPH_NODE => graph.nodes.push(node(field.encoded, field.payload)?),
            GRAPH_NAME => graph.name = field.payload,
            GRAPH_INITIALIZER => {
                let (name, kind, dims) = tensor_header(field.payload)?;
                graph.initializers.insert(name, (field.encoded, kind, dims));
            }
            GRAPH_SPARSE_INITIALIZER => return Err("sparse initializers are not supported".into()),
            GRAPH_INPUT | GRAPH_OUTPUT | GRAPH_VALUE_INFO => {
                let (name, kind) = value_header(field.payload)?;
                if let Some(kind) = kind {
                    graph.stated.insert(name, kind);
                }
                match field.number {
                    GRAPH_INPUT => graph.inputs.push((name, field.encoded)),
                    GRAPH_OUTPUT => graph.outputs.push((name, field.encoded)),
                    _ => {
                        graph.value_info.insert(name, field.encoded);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(graph)
}

impl<'a> Graph<'a> {
    /// Output tensor of each encoder layer (0-based index): the first output of the last node
    /// named `/layers.N/` in graph order.
    fn layer_outputs(&self) -> CutResult<Vec<&'a str>> {
        let mut last: BTreeMap<usize, &'a str> = BTreeMap::new();
        for node in &self.nodes {
            if let Some(rest) = node.name.split("/layers.").nth(1) {
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                if rest[digits.len()..].starts_with('/') {
                    if let (Ok(layer), Some(output)) = (digits.parse(), node.outputs.first()) {
                        last.insert(layer, *output);
                    }
                }
            }
        }
        if last.is_empty() || last.keys().copied().ne(0..last.len()) {
            return Err("the graph has no contiguous /layers.N/ node names".into());
        }
        Ok(last.into_values().collect())
    }

    /// The token embeddings: the output of the lookup on `input_ids` from an initializer
    /// (`Gather`, or `GatherBlockQuantized` in exports with a quantized table), or of the `Cast`
    /// that is its only reader (exports that keep the table in fp16 and the layers in fp32).
    fn embedding(&self) -> CutResult<&'a str> {
        let lookup = self
            .nodes
            .iter()
            .find(|node| {
                matches!(node.op, "Gather" | "GatherBlockQuantized")
                    && node.inputs.get(1) == Some(&INPUT_IDS)
                    && self.initializers.contains_key(node.inputs[0])
            })
            .and_then(|node| node.outputs.first().copied())
            .ok_or("the graph has no token embedding lookup on input_ids")?;
        let mut readers = self
            .nodes
            .iter()
            .filter(|node| node.inputs.contains(&lookup));
        Ok(match (readers.next(), readers.next()) {
            (Some(cast), None) if cast.op == "Cast" => {
                cast.outputs.first().copied().unwrap_or(lookup)
            }
            _ => lookup,
        })
    }

    /// Indices of the nodes that compute `outputs` when the tensors in `stop` are given, and
    /// the token inputs they read. With `shape_source` (`tensors`, `hidden`), a `Shape` of one of
    /// `tensors` reads `hidden` instead.
    fn ancestors(
        &self,
        outputs: &[&str],
        stop: &BTreeSet<&str>,
        shape_source: Option<(&BTreeSet<&str>, &str)>,
    ) -> CutResult<(BTreeSet<usize>, Vec<String>)> {
        let producer: HashMap<&str, usize> = self
            .nodes
            .iter()
            .enumerate()
            .flat_map(|(index, node)| node.outputs.iter().map(move |output| (*output, index)))
            .collect();
        let mut seen = BTreeSet::new();
        let mut nodes = BTreeSet::new();
        let mut needed = BTreeSet::new();
        let mut pending: Vec<&str> = outputs.to_vec();
        while let Some(tensor) = pending.pop() {
            if tensor.is_empty() || stop.contains(tensor) || !seen.insert(tensor) {
                continue;
            }
            if GRAPH_INPUTS.contains(&tensor) {
                needed.insert(tensor);
                continue;
            }
            if let Some(&index) = producer.get(tensor) {
                let node = &self.nodes[index];
                if node.subgraph {
                    return Err(format!(
                        "subgraph attributes are not supported ({})",
                        node.name
                    ));
                }
                nodes.insert(index);
                match shape_source.filter(|(from, _)| node.reads_shape_of(from)) {
                    Some((_, hidden)) => pending.push(hidden),
                    None => pending.extend(node.inputs.iter().copied()),
                }
            }
        }
        let inputs = GRAPH_INPUTS
            .iter()
            .filter(|name| needed.contains(**name))
            .map(|name| name.to_string())
            .collect();
        Ok((nodes, inputs))
    }

    /// The tensors that follow the token embeddings `embedded` up to the first encoder layer, the
    /// embeddings included: what the nodes outside the layers compute from them, not through a
    /// `Shape` or `Size` (the masks and rotary tables only read their shape).
    fn before_the_layers(&self, embedded: &'a str) -> BTreeSet<&'a str> {
        let mut tensors = BTreeSet::from([embedded]);
        for node in &self.nodes {
            if node.name.contains("/layers.") || matches!(node.op, "Shape" | "Size") {
                continue;
            }
            if node.inputs.iter().any(|input| tensors.contains(input)) {
                tensors.extend(node.outputs.iter().copied());
            }
        }
        tensors
    }

    /// Tensors a later segment (`nodes`) would recompute from the first encoder segment
    /// (`prefix`): outputs of non-constant nodes of both that the segment's own nodes read.
    fn side_tensors(&self, prefix: &BTreeSet<usize>, nodes: &BTreeSet<usize>) -> BTreeSet<&'a str> {
        let shared: BTreeSet<usize> = nodes
            .intersection(prefix)
            .copied()
            .filter(|index| self.nodes[*index].op != "Constant")
            .collect();
        let produced: BTreeSet<&'a str> = shared
            .iter()
            .flat_map(|index| self.nodes[*index].outputs.iter().copied())
            .collect();
        nodes
            .difference(&shared)
            .flat_map(|index| self.nodes[*index].inputs.iter().copied())
            .filter(|name| produced.contains(name))
            .collect()
    }

    /// The element type of every tensor whose type the graph states or an op rule gives.
    fn element_types(&self) -> HashMap<&'a str, i32> {
        let mut types = self.stated.clone();
        for (name, (_, kind, _)) in &self.initializers {
            types.insert(*name, *kind);
        }
        for node in &self.nodes {
            let first = node
                .inputs
                .first()
                .and_then(|name| types.get(name).copied());
            let kind = match node.op {
                "Cast" => node.cast_to,
                "Constant" => node.constant_type,
                "ConstantOfShape" => node.constant_type.or(Some(FLOAT)),
                "Shape" | "Size" | "NonZero" | "ArgMax" | "ArgMin" => Some(INT64),
                "MatMulInteger" | "ConvInteger" => Some(INT32),
                "DynamicQuantizeLinear" => Some(UINT8),
                // The dequantized rows have the type of the scales.
                "GatherBlockQuantized" => {
                    node.inputs.get(2).and_then(|name| types.get(name).copied())
                }
                "Equal" | "Less" | "Greater" | "LessOrEqual" | "GreaterOrEqual" | "Not" | "And"
                | "Or" | "Xor" | "IsNaN" | "IsInf" => Some(BOOL),
                "Where" => node.inputs.get(1).and_then(|name| types.get(name).copied()),
                _ => first,
            };
            if let Some(kind) = kind {
                // Ops with extra outputs of another type (LayerNormalization's mean and inverse
                // std are float) only state the first.
                if let Some(output) = node.outputs.first() {
                    types.entry(*output).or_insert(kind);
                }
            }
        }
        types
    }
}

/// The ValueInfoProto of the tensor `name` of element type `kind`, of the encoded
/// One dimension of a tensor shape.
#[derive(Clone, Copy)]
enum Dim {
    Param(&'static str),
    Value(usize),
}

/// The TensorShapeProto of `dims`.
fn shape(dims: &[Dim]) -> Vec<u8> {
    const SHAPE_DIM: u32 = 1;
    const DIM_VALUE: u32 = 1;
    const DIM_PARAM: u32 = 2;
    let mut shape = Vec::new();
    for dim in dims {
        let mut encoded = Vec::new();
        match dim {
            Dim::Value(value) => write_varint_field(&mut encoded, DIM_VALUE, *value as u64),
            Dim::Param(param) => write_len_field(&mut encoded, DIM_PARAM, param.as_bytes()),
        }
        write_len_field(&mut shape, SHAPE_DIM, &encoded);
    }
    shape
}

/// TensorShapeProto `shape` when given (a server reads it: Triton checks a model's shapes
/// against its config).
fn value_info(name: &str, kind: i32, shape: Option<&[u8]>) -> Vec<u8> {
    const TENSOR_SHAPE: u32 = 2;
    let mut tensor = Vec::new();
    write_varint_field(&mut tensor, TENSOR_TYPE_ELEM, kind as u64);
    if let Some(shape) = shape {
        write_len_field(&mut tensor, TENSOR_SHAPE, shape);
    }
    let mut type_proto = Vec::new();
    write_len_field(&mut type_proto, TYPE_TENSOR, &tensor);
    let mut value = Vec::new();
    write_len_field(&mut value, VALUE_NAME, name.as_bytes());
    write_len_field(&mut value, VALUE_TYPE, &type_proto);
    value
}

fn typed(types: &HashMap<&str, i32>, name: &str) -> CutResult<i32> {
    types
        .get(name)
        .copied()
        .ok_or_else(|| format!("cannot tell the element type of {name}"))
}

/// A ModelProto of `header` (the source model's fields but its graph) around `graph`.
fn model(header: &[&[u8]], graph: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(graph.len() + 256);
    for field in header {
        out.extend_from_slice(field);
    }
    write_len_field(&mut out, MODEL_GRAPH, graph);
    out
}

/// Cut `model` after each of `exit_layers` (strictly increasing; 0 is the embedding lookup,
/// the others 1-based encoder layers below the last).
pub fn cut<'a>(
    model_bytes: &'a [u8],
    exit_layers: &[usize],
    shared_tensors: SharedTensors,
) -> CutResult<Cut<'a>> {
    let graph = parse(model_bytes)?;
    let layers = graph.layer_outputs()?;
    let embedded = graph.embedding()?;
    if exit_layers.is_empty()
        || exit_layers.windows(2).any(|pair| pair[0] >= pair[1])
        || *exit_layers.last().unwrap_or(&0) >= layers.len()
    {
        return Err(format!(
            "exit layers must increase strictly and lie in 0..{}: {exit_layers:?}",
            layers.len()
        ));
    }
    let logits = graph
        .outputs
        .first()
        .map(|(name, _)| *name)
        .ok_or("the graph has no output")?;
    let mut outputs: Vec<&str> = exit_layers
        .iter()
        .map(|layer| {
            if *layer == 0 {
                embedded
            } else {
                layers[layer - 1]
            }
        })
        .collect();
    outputs.push(logits);
    let mut ends = exit_layers.to_vec();
    ends.push(layers.len());
    // The first segment that runs encoder layers computes the shared tensors.
    let source = usize::from(exit_layers[0] == 0);
    let mut sides: Vec<Vec<&str>> = vec![Vec::new(); outputs.len()];
    let shaped_from = match shared_tensors {
        SharedTensors::Passed => {
            let (prefix, _) = graph.ancestors(&outputs[..=source], &BTreeSet::new(), None)?;
            for index in source + 1..outputs.len() {
                let stop = BTreeSet::from([outputs[index - 1]]);
                let (nodes, _) = graph.ancestors(&[outputs[index]], &stop, None)?;
                sides[index] = graph.side_tensors(&prefix, &nodes).into_iter().collect();
            }
            BTreeSet::new()
        }
        SharedTensors::Recomputed => graph.before_the_layers(embedded),
    };
    let shared: BTreeSet<&str> = sides.iter().flatten().copied().collect();
    if let Some(name) = shared.iter().find(|name| outputs.contains(*name)) {
        return Err(format!(
            "a segment boundary is also a shared tensor: {name}"
        ));
    }
    let types = graph.element_types();
    let hidden_type = typed(&types, outputs[0])?;
    if outputs[..outputs.len() - 1]
        .iter()
        .any(|name| types.get(name) != Some(&hidden_type))
    {
        return Err("the hidden states after the exits differ in element type".into());
    }
    let shared = shared
        .into_iter()
        .map(|name| typed(&types, name).map(|kind| (name, kind)))
        .collect::<CutResult<_>>()?;
    Ok(Cut {
        graph,
        types,
        outputs,
        ends,
        sides,
        source,
        pool: pool_graph(hidden_type),
        hidden_type,
        shared,
        shaped_from,
    })
}

fn small_node(op: &str, inputs: &[&str], outputs: &[&str], ints: &[(&str, i64)]) -> Vec<u8> {
    let mut node = Vec::new();
    for input in inputs {
        write_len_field(&mut node, NODE_INPUT, input.as_bytes());
    }
    for output in outputs {
        write_len_field(&mut node, NODE_OUTPUT, output.as_bytes());
    }
    write_len_field(&mut node, NODE_OP_TYPE, op.as_bytes());
    for (name, value) in ints {
        let mut attribute = Vec::new();
        write_len_field(&mut attribute, ATTRIBUTE_NAME, name.as_bytes());
        write_varint_field(&mut attribute, ATTRIBUTE_I, *value as u64);
        write_varint_field(&mut attribute, ATTRIBUTE_TYPE, ATTRIBUTE_INT);
        write_len_field(&mut node, NODE_ATTRIBUTE, &attribute);
    }
    node
}

fn constant(name: &str, kind: i32, dims: &[u64], raw: &[u8]) -> Vec<u8> {
    let mut tensor = Vec::new();
    for dim in dims {
        write_varint_field(&mut tensor, TENSOR_DIMS, *dim);
    }
    write_varint_field(&mut tensor, TENSOR_DATA_TYPE, kind as u64);
    write_len_field(&mut tensor, TENSOR_NAME, name.as_bytes());
    write_len_field(&mut tensor, TENSOR_RAW_DATA, raw);
    tensor
}

fn small_model(
    name: &str,
    nodes: &[Vec<u8>],
    initializers: &[Vec<u8>],
    inputs: &[(&str, i32)],
    outputs: &[(&str, i32)],
) -> Vec<u8> {
    let mut graph = Vec::new();
    for node in nodes {
        write_len_field(&mut graph, GRAPH_NODE, node);
    }
    write_len_field(&mut graph, GRAPH_NAME, name.as_bytes());
    for tensor in initializers {
        write_len_field(&mut graph, GRAPH_INITIALIZER, tensor);
    }
    for (name, kind) in inputs {
        write_len_field(&mut graph, GRAPH_INPUT, &value_info(name, *kind, None));
    }
    for (name, kind) in outputs {
        write_len_field(&mut graph, GRAPH_OUTPUT, &value_info(name, *kind, None));
    }
    let mut opset = Vec::new();
    write_len_field(&mut opset, OPSET_DOMAIN, b"");
    write_varint_field(&mut opset, OPSET_VERSION, SMALL_OPSET);
    let mut ir = Vec::new();
    write_varint_field(&mut ir, MODEL_IR_VERSION, SMALL_IR_VERSION);
    let mut opsets = Vec::new();
    write_len_field(&mut opsets, MODEL_OPSET, &opset);
    model(&[ir.as_slice(), opsets.as_slice()], &graph)
}

/// See [`Cut::pool`]; a hidden state of another element type is cast to float32 first.
fn pool_graph(hidden_type: i32) -> Vec<u8> {
    small_model(
        "masked_mean",
        &pool_nodes(HIDDEN, hidden_type, ATTENTION_MASK, POOLED, "", ""),
        &pool_constants(""),
        &[(HIDDEN, hidden_type), (ATTENTION_MASK, INT64)],
        &[(POOLED, FLOAT)],
    )
}

/// The nodes of the masked mean of `hidden` (of `hidden_type`) over the tokens `mask` keeps,
/// written to `pooled` (float32); their own tensors are named with `prefix`, and they read the
/// constants of [`pool_constants`] with `constants`.
fn pool_nodes(
    hidden: &str,
    hidden_type: i32,
    mask: &str,
    pooled: &str,
    prefix: &str,
    constants: &str,
) -> Vec<Vec<u8>> {
    let name = |tensor: &str| format!("{prefix}{tensor}");
    let mut nodes = Vec::new();
    let hidden = if hidden_type == FLOAT {
        hidden.to_string()
    } else {
        nodes.push(small_node(
            "Cast",
            &[hidden],
            &[&name("hidden32")],
            &[("to", FLOAT.into())],
        ));
        name("hidden32")
    };
    let (mask32, mask3, masked) = (name("mask"), name("mask3"), name("masked"));
    let (sum, count, divisor) = (name("sum"), name("count"), name("divisor"));
    let constant = |tensor: &str| format!("{constants}{tensor}");
    let (last, tokens, one) = (constant("last"), constant("tokens"), constant("one"));
    nodes.extend([
        small_node("Cast", &[mask], &[&mask32], &[("to", FLOAT.into())]),
        small_node("Unsqueeze", &[&mask32, &last], &[&mask3], &[]),
        small_node("Mul", &[&hidden, &mask3], &[&masked], &[]),
        small_node(
            "ReduceSum",
            &[&masked, &tokens],
            &[&sum],
            &[("keepdims", 0)],
        ),
        small_node(
            "ReduceSum",
            &[&mask3, &tokens],
            &[&count],
            &[("keepdims", 0)],
        ),
        small_node("Max", &[&count, &one], &[&divisor], &[]),
        small_node("Div", &[&sum, &divisor], &[pooled], &[]),
    ]);
    nodes
}

/// The constants [`pool_nodes`] with `prefix` reads.
fn pool_constants(prefix: &str) -> [Vec<u8>; 3] {
    [
        constant(&format!("{prefix}last"), INT64, &[1], &2_i64.to_le_bytes()),
        constant(
            &format!("{prefix}tokens"),
            INT64,
            &[1],
            &1_i64.to_le_bytes(),
        ),
        constant(&format!("{prefix}one"), FLOAT, &[], &1_f32.to_le_bytes()),
    ]
}

/// See [`Cut::compact`].
fn compact_graph(hidden_type: i32, tensors: &[(&str, i32)]) -> Vec<u8> {
    let all: Vec<(&str, i32)> = std::iter::once((HIDDEN, hidden_type))
        .chain(tensors.iter().copied())
        .collect();
    let kept: Vec<String> = all.iter().map(|(name, _)| kept_name(name)).collect();
    let nodes: Vec<Vec<u8>> = all
        .iter()
        .zip(&kept)
        .map(|((name, _), kept)| small_node("Gather", &[name, KEEP], &[kept], &[("axis", 0)]))
        .collect();
    let inputs: Vec<(&str, i32)> = std::iter::once((KEEP, INT64))
        .chain(all.iter().copied())
        .collect();
    let outputs: Vec<(&str, i32)> = kept
        .iter()
        .zip(&all)
        .map(|(kept, (_, kind))| (kept.as_str(), *kind))
        .collect();
    small_model("compact_rows", &nodes, &[], &inputs, &outputs)
}

/// The bytes of the model at `path` to cut: the graph file as it is, so the segments keep
/// pointing at its external weights file; the inline model with its U8S8 weights rewritten
/// instead where Core loads that one; with a plugin execution provider configured, the model
/// carries the metadata the engine reads (`patronus_ark_core::onnx::plugin_model`).
pub fn model_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    patronus_ark_core::onnx::plugin_model(path).map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: TensorRT refused the cut segments ("has no shape specified") because the
    /// hidden state a segment reads from the one before had no shape in the graph. The shaped
    /// segments state it as rows × sequence × hidden width (rows and tokens symbolic); the plain
    /// segments for the other providers stay as they were.
    #[test]
    fn shaped_segments_state_the_shape_of_the_hidden_state_they_read() {
        let model = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/l3_early_exit/model.onnx"),
        )
        .unwrap();
        let cut = cut(&model, &[2, 4], SharedTensors::Passed).unwrap();
        let hidden = vec![ProfileDim::Rows, ProfileDim::Tokens, ProfileDim::Fixed(8)];
        let plain: Vec<SegmentGraph> = cut.segments().map(Result::unwrap).collect();
        let shapes: Vec<(String, Vec<ProfileDim>)> = plain
            .iter()
            .filter_map(|segment| segment.hidden_input.clone())
            .map(|name| (name, hidden.clone()))
            .collect();
        let shaped: Vec<SegmentGraph> = cut.shaped_segments(&shapes).map(Result::unwrap).collect();
        assert_eq!(shaped.len(), plain.len());
        assert!(shaped.len() > 1);
        let input_shape = |graph: &SegmentGraph| {
            let name = graph.hidden_input.as_deref()?;
            let session = crate::ml::onnx::new_session_builder()
                .unwrap()
                .commit_from_memory(&graph.model)
                .unwrap();
            let shape = session
                .inputs()
                .iter()
                .find(|input| input.name() == name)
                .and_then(|input| input.dtype().tensor_shape().map(|shape| shape.to_vec()));
            Some(shape)
        };
        for (shaped, plain) in shaped.iter().zip(&plain) {
            match (input_shape(shaped), input_shape(plain)) {
                (None, None) => assert!(shaped.hidden_input.is_none()),
                (Some(stated), Some(before)) => {
                    assert_eq!(stated, Some(vec![-1, -1, 8]), "{:?}", shaped.hidden_input);
                    assert_ne!(before, stated, "the plain segment changed");
                }
                other => panic!("the segments differ: {other:?}"),
            }
        }
    }

    /// The logits of the fixture model on two rows (the second padded), through its segments
    /// cut at exits 0, 2 and 4 with `shared`, or in one session when `shared` is `None`; and the
    /// segments.
    fn fixture_logits(shared: Option<SharedTensors>) -> (Vec<f32>, Vec<SegmentGraph>) {
        use ort::value::{DynValue, Tensor};
        let model = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/l3_early_exit/model.onnx"),
        )
        .unwrap();
        let ids: Vec<i64> = vec![1, 5, 9, 4, 7, 2, 1, 6, 3, 2, 0, 0];
        let mask: Vec<i64> = ids.iter().map(|id| i64::from(*id != 0)).collect();
        let mut values: HashMap<String, DynValue> = HashMap::new();
        values.insert(
            INPUT_IDS.into(),
            Tensor::from_array(([2, 6], ids)).unwrap().into_dyn(),
        );
        values.insert(
            ATTENTION_MASK.into(),
            Tensor::from_array(([2, 6], mask)).unwrap().into_dyn(),
        );
        let graphs: Vec<SegmentGraph> = match shared {
            Some(shared) => cut(&model, &[0, 2, 4], shared)
                .unwrap()
                .segments()
                .map(Result::unwrap)
                .collect(),
            None => Vec::new(),
        };
        let models: Vec<&[u8]> = match shared {
            Some(_) => graphs.iter().map(|graph| graph.model.as_slice()).collect(),
            None => vec![model.as_slice()],
        };
        for bytes in models {
            let mut session = crate::ml::onnx::new_session_builder()
                .unwrap()
                .commit_from_memory(bytes)
                .unwrap();
            let names: Vec<String> = session
                .inputs()
                .iter()
                .map(|input| input.name().to_string())
                .collect();
            let inputs: Vec<(String, ort::session::SessionInputValue<'_>)> = names
                .into_iter()
                .map(|name| {
                    let value = (&values[&name]).into();
                    (name, value)
                })
                .collect();
            let produced: Vec<(String, DynValue)> = session
                .run(inputs)
                .unwrap()
                .into_iter()
                .map(|(name, value)| (name.to_string(), value))
                .collect();
            values.extend(produced);
        }
        let (_, logits) = values["logits"].try_extract_tensor::<f32>().unwrap();
        (logits.to_vec(), graphs)
    }

    /// For a plugin execution provider that builds the masks itself, every segment builds its own
    /// masks and rotary tables from `attention_mask` and its hidden input: no segment hands on
    /// anything but the hidden state, and the logits are those of the whole model, padding
    /// included, as with the masks handed on.
    #[test]
    fn segments_that_build_their_own_masks_give_the_whole_model_s_logits() {
        let (whole, _) = fixture_logits(None);
        let (passed, passing) = fixture_logits(Some(SharedTensors::Passed));
        let (recomputed, segments) = fixture_logits(Some(SharedTensors::Recomputed));
        assert!(passing.iter().any(|graph| !graph.side_inputs.is_empty()));
        assert_eq!(segments.len(), 4);
        for graph in &segments {
            assert!(graph.side_inputs.is_empty() && graph.side_outputs.is_empty());
        }
        for graph in &segments[1..] {
            assert!(graph.graph_inputs.contains(&ATTENTION_MASK.to_string()));
        }
        for (expected, (passed, recomputed)) in whole.iter().zip(passed.iter().zip(&recomputed)) {
            assert!((expected - passed).abs() <= 1e-5, "{whole:?} {passed:?}");
            assert!(
                (expected - recomputed).abs() <= 1e-5,
                "{whole:?} {recomputed:?}"
            );
        }
    }

    /// A model without U8S8 weights is cut from its graph file, whose segments point at its
    /// external weights, on every CPU: the weights are not inlined for nothing.
    #[cfg(feature = "test-util")]
    #[test]
    fn a_model_without_u8s8_weights_is_cut_from_its_graph_file() {
        let dir = std::env::temp_dir().join(format!("ark-cut-model-bytes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("model.onnx");
        std::fs::write(
            &path,
            patronus_ark_core::onnx::testing::model_with_weights(),
        )
        .unwrap();
        assert!(patronus_ark_core::onnx::externalize_weights(&path).unwrap());
        let graph = std::fs::read(&path).unwrap();
        assert_eq!(model_bytes(&path).unwrap(), graph);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn layer_names_give_the_last_node_of_each_layer() {
        let mut model = Vec::new();
        let mut graph = Vec::new();
        for (name, output) in [
            ("/model/layers.0/attn/MatMul", "a"),
            ("/model/layers.0/Add_1", "h0"),
            ("/model/layers.1/Add_1", "h1"),
            ("/model/layers.10x/Add", "ignored"),
        ] {
            let mut node = small_node("Add", &["x", "y"], &[output], &[]);
            write_len_field(&mut node, NODE_NAME, name.as_bytes());
            write_len_field(&mut graph, GRAPH_NODE, &node);
        }
        write_len_field(&mut model, MODEL_GRAPH, &graph);
        let parsed = parse(&model).unwrap();
        assert_eq!(parsed.layer_outputs().unwrap(), vec!["h0", "h1"]);
    }

    #[test]
    fn element_types_follow_the_op_rules() {
        let mut graph = Vec::new();
        write_len_field(
            &mut graph,
            GRAPH_INPUT,
            &value_info("attention_mask", INT64, None),
        );
        for node in [
            small_node(
                "Cast",
                &["attention_mask"],
                &["mask"],
                &[("to", FLOAT.into())],
            ),
            small_node(
                "Equal",
                &["attention_mask", "attention_mask"],
                &["same"],
                &[],
            ),
            small_node("Where", &["same", "mask", "mask"], &["picked"], &[]),
            small_node("Shape", &["picked"], &["shape"], &[]),
            small_node("Unsqueeze", &["shape", "axes"], &["shape2"], &[]),
        ] {
            write_len_field(&mut graph, GRAPH_NODE, &node);
        }
        let mut model = Vec::new();
        write_len_field(&mut model, MODEL_GRAPH, &graph);
        let parsed = parse(&model).unwrap();
        let types = parsed.element_types();
        assert_eq!(types["mask"], FLOAT);
        assert_eq!(types["same"], BOOL);
        assert_eq!(types["picked"], FLOAT);
        assert_eq!(types["shape"], INT64);
        assert_eq!(types["shape2"], INT64);
    }

    fn graph_of(initializers: &[(&str, i32)], nodes: &[Vec<u8>]) -> Vec<u8> {
        let mut graph = Vec::new();
        for (name, kind) in initializers {
            write_len_field(
                &mut graph,
                GRAPH_INITIALIZER,
                &constant(name, *kind, &[4, 2], &[0; 16]),
            );
        }
        for node in nodes {
            write_len_field(&mut graph, GRAPH_NODE, node);
        }
        let mut model = Vec::new();
        write_len_field(&mut model, MODEL_GRAPH, &graph);
        model
    }

    /// The quantized exports: int4 embedding table, int8 matmuls with dynamic quantization.
    #[test]
    fn quantized_ops_give_their_output_types() {
        let model = graph_of(
            &[("table_q4", UINT8), ("scales", FLOAT), ("weight_q8", UINT8)],
            &[
                small_node(
                    "GatherBlockQuantized",
                    &["table_q4", "input_ids", "scales"],
                    &["embedded"],
                    &[],
                ),
                small_node(
                    "DynamicQuantizeLinear",
                    &["embedded"],
                    &["quantized", "scale", "zero"],
                    &[],
                ),
                small_node(
                    "MatMulInteger",
                    &["quantized", "weight_q8"],
                    &["product"],
                    &[],
                ),
            ],
        );
        let parsed = parse(&model).unwrap();
        let types = parsed.element_types();
        assert_eq!(types["embedded"], FLOAT);
        assert_eq!(types["quantized"], UINT8);
        assert_eq!(types["product"], INT32);
        assert_eq!(parsed.embedding().unwrap(), "embedded");
    }

    /// An fp16 table cast to fp32 for the layers: exit 0 reads the cast rows, as the layers do.
    #[test]
    fn the_embeddings_are_the_cast_rows_when_a_cast_is_the_only_reader() {
        let lookup = small_node("Gather", &["table", "input_ids"], &["rows"], &[]);
        let cast = small_node("Cast", &["rows"], &["rows_fp32"], &[("to", FLOAT.into())]);
        let norm = small_node("LayerNormalization", &["rows", "scale"], &["normed"], &[]);
        let table = [("table", FLOAT16)];
        let cast_only = graph_of(&table, &[lookup.clone(), cast.clone()]);
        assert_eq!(parse(&cast_only).unwrap().embedding().unwrap(), "rows_fp32");
        let two_readers = graph_of(&table, &[lookup.clone(), cast, norm.clone()]);
        assert_eq!(parse(&two_readers).unwrap().embedding().unwrap(), "rows");
        let plain = graph_of(&table, &[lookup, norm]);
        assert_eq!(parse(&plain).unwrap().embedding().unwrap(), "rows");
    }
}
