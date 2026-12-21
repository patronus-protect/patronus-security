// SPDX-License-Identifier: AGPL-3.0-only
//! The layered NTDB engine as one ONNX graph, the model Triton serves (one call per batch): the
//! L3 model's segments with the package's exit graphs, probes and promoters between them, in the
//! engine's order.
//!
//! - Segment 0 (the token embeddings) and exit 0's graph run on every row: exit 0 is Ark's L2
//!   and let these rows go on, so its graph only gives each row its decision for the promoters'
//!   features later.
//! - Each later exit runs its exit graph on the token states (as float32) and the attention
//!   mask, its probe on their masked mean, and its promoter, and compares the promoter's score
//!   with the row's threshold for that exit ([`ENGINE_THRESHOLDS`]): a row whose score is below
//!   it leaves with the exit's log odds (`-z` and `z`).
//! - The rows that go on are gathered (with their token inputs, the batched tensors the first
//!   encoder segment shares, thresholds and history) and run the next segment inside an `If`,
//!   which runs only when a row goes on: the deeper layers run on those rows alone, so early
//!   exits save the accelerator's time. The answers of the deeper rows are scattered back.
//! - A row that passes every exit keeps the model's logits, cast to float32.
//!
//! The graph's inputs are `input_ids`, `attention_mask` (`[rows, sequence]`, INT64) and
//! [`ENGINE_THRESHOLDS`] (`[rows, exits]`, FP32, one column per package exit, exit 0's unused);
//! its outputs [`ENGINE_EXIT_LAYER`] (`[rows, 1]`, INT64: the exit layer, or the model's layer
//! count) and [`ENGINE_LOGITS`] (`[rows, 2]`, FP32: the class values there). The L3 model's
//! nodes and weights are copied byte for byte; the package's models are copied with their tensor
//! names prefixed (in their subgraphs too). A package model may import an older ONNX opset than
//! the L3 model, not a newer one; its nodes whose `axes` became an input since (the `Reduce`
//! ops at opset 18) are rewritten to that form. Parity with the in-process engine is tested in
//! `layered::remote`.
use std::collections::HashSet;

use super::*;
use crate::ml::layered::manifest::EXIT_GRAPH_INPUTS;

/// Per row and package exit, the promoter threshold at the request's operating point.
pub const ENGINE_THRESHOLDS: &str = "promote_thresholds";
/// Per row, the layer it was decided after.
pub const ENGINE_EXIT_LAYER: &str = "exit_layer";
/// Per row, its class values where it was decided.
pub const ENGINE_LOGITS: &str = "class_logits";

const ATTRIBUTE_GRAPH: u64 = 5;
/// Every tensor the assembly names starts with this.
const PREFIX: &str = "ark_engine/";

/// The ONNX models of one package exit, as read from the package.
pub struct ExitGraphs {
    pub layer: usize,
    /// The exit graph.
    pub exit: Vec<u8>,
    pub probe: Option<Vec<u8>>,
    pub promoter: Vec<u8>,
}

impl Cut<'_> {
    /// The engine graph (see the module docs) of this cut with the package `exits`, one per
    /// exit layer of the cut, in order. `batched` names the tensors the first
    /// encoder segment shares that have the batch as their first dimension
    /// (`SegmentedEncoder::batched_side_tensors`).
    pub fn engine(&self, exits: &[ExitGraphs], batched: &BTreeSet<String>) -> CutResult<Vec<u8>> {
        let layers: Vec<usize> = exits.iter().map(|exit| exit.layer).collect();
        if layers != self.ends[..self.ends.len() - 1] || layers.first() != Some(&0) {
            return Err(format!(
                "the package exits after layers {layers:?}, the cut after {:?}",
                &self.ends[..self.ends.len() - 1]
            ));
        }
        let mut assembly = Assembly {
            cut: self,
            opset: default_opset(&self.graph.header)?,
            exits,
            batched,
            initializers: BTreeMap::new(),
            emitted: HashSet::new(),
            constants: 0,
        };
        for tensor in pool_constants(&pool_prefix()) {
            assembly.initializer(&tensor)?;
        }
        let mut body = Body::new(PREFIX.to_string());
        let mut rows = Rows {
            ids: INPUT_IDS.to_string(),
            mask: ATTENTION_MASK.to_string(),
            hidden: String::new(),
            thresholds: ENGINE_THRESHOLDS.to_string(),
            sides: self
                .shared
                .iter()
                .map(|(name, _)| (name.to_string(), name.to_string()))
                .collect(),
            decisions: Vec::new(),
            probes: Vec::new(),
        };
        rows.hidden = assembly.segment(&mut body, 0, &rows)?;
        let (states, pooled) = assembly.states(&mut body, &rows);
        let readout = assembly.readout(&mut body, 0, &states, &rows.mask, &pooled)?;
        rows.decisions.push(readout.decision);
        let (layer, logits) = assembly.continue_from(&mut body, 1, rows)?;
        body.node("Identity", &[&layer], &[ENGINE_EXIT_LAYER], &[]);
        body.node("Identity", &[&logits], &[ENGINE_LOGITS], &[]);

        let mut graph = body.nodes;
        write_len_field(&mut graph, GRAPH_NAME, b"layered_ntdb_engine");
        for tensor in assembly.initializers.values() {
            graph.extend_from_slice(tensor);
        }
        let (rows, sequence) = (Dim::Param("rows"), Dim::Param("sequence"));
        for (name, kind, dims) in [
            (INPUT_IDS, INT64, [rows, sequence]),
            (ATTENTION_MASK, INT64, [rows, sequence]),
            (ENGINE_THRESHOLDS, FLOAT, [rows, Dim::Value(exits.len())]),
        ] {
            write_len_field(
                &mut graph,
                GRAPH_INPUT,
                &value_info(name, kind, Some(&shape(&dims))),
            );
        }
        for (name, kind, width) in [(ENGINE_EXIT_LAYER, INT64, 1), (ENGINE_LOGITS, FLOAT, 2)] {
            let dims = [rows, Dim::Value(width)];
            write_len_field(
                &mut graph,
                GRAPH_OUTPUT,
                &value_info(name, kind, Some(&shape(&dims))),
            );
        }
        Ok(model(&self.graph.header, &graph))
    }
}

/// The prefix of the pooling constants, shared by every exit.
fn pool_prefix() -> String {
    format!("{PREFIX}pool/")
}

/// The tensors of the rows at one point of the graph.
#[derive(Clone)]
struct Rows {
    ids: String,
    mask: String,
    /// The hidden state after the last segment that ran.
    hidden: String,
    thresholds: String,
    /// Per tensor the first encoder segment shares, its name for these rows.
    sides: BTreeMap<String, String>,
    /// Per exit the rows passed, the heads' decision (INT64 `[rows, 1]`).
    decisions: Vec<String>,
    /// Per exit after the first the rows passed, the probe's probabilities.
    probes: Vec<String>,
}

/// One exit's graph on the rows.
struct Readout {
    /// Per label, the exit's hidden layer, the label's logits and their softmax.
    heads: Vec<(String, String, String)>,
    decision: String,
    probe: Option<String>,
}

/// The nodes of one graph body (the main graph or an `If` branch), with fresh names.
struct Body {
    prefix: String,
    nodes: Vec<u8>,
    next: usize,
}

impl Body {
    fn new(prefix: String) -> Self {
        Self {
            prefix,
            nodes: Vec::new(),
            next: 0,
        }
    }

    /// A branch body whose names do not collide with this one's.
    fn branch(&mut self, label: &str) -> Self {
        Self::new(format!("{}{}/", self.fresh(), label))
    }

    fn fresh(&mut self) -> String {
        self.next += 1;
        format!("{}{}", self.prefix, self.next)
    }

    /// `op` on `inputs`, its one output a fresh name.
    fn op(&mut self, op: &str, inputs: &[&str], ints: &[(&str, i64)]) -> String {
        let output = self.fresh();
        self.node(op, inputs, &[&output], ints);
        output
    }

    fn node(&mut self, op: &str, inputs: &[&str], outputs: &[&str], ints: &[(&str, i64)]) {
        write_len_field(
            &mut self.nodes,
            GRAPH_NODE,
            &small_node(op, inputs, outputs, ints),
        );
    }

    /// This body as an `If` branch giving `outputs`.
    fn into_branch(mut self, outputs: &[(&str, i32)]) -> Vec<u8> {
        write_len_field(&mut self.nodes, GRAPH_NAME, self.prefix.as_bytes());
        for (name, kind) in outputs {
            write_len_field(
                &mut self.nodes,
                GRAPH_OUTPUT,
                &value_info(name, *kind, None),
            );
        }
        self.nodes
    }
}

struct Assembly<'c, 'a> {
    cut: &'c Cut<'a>,
    /// The default ONNX opset of the L3 model, and so of the engine graph.
    opset: u64,
    exits: &'c [ExitGraphs],
    batched: &'c BTreeSet<String>,
    /// Encoded `GraphProto.initializer` fields by name.
    initializers: BTreeMap<String, Vec<u8>>,
    /// The L3 model's nodes already in the graph, in an enclosing body.
    emitted: HashSet<usize>,
    constants: usize,
}

impl Assembly<'_, '_> {
    /// Add the TensorProto `tensor` (its name unique) as an initializer.
    fn initializer(&mut self, tensor: &[u8]) -> CutResult<()> {
        let (name, _, _) = tensor_header(tensor)?;
        let mut field = Vec::new();
        write_len_field(&mut field, GRAPH_INITIALIZER, tensor);
        self.initializers.insert(name.to_string(), field);
        Ok(())
    }

    fn constant(&mut self, kind: i32, dims: &[u64], raw: &[u8]) -> String {
        self.constants += 1;
        let name = format!("{PREFIX}const/{}", self.constants);
        let mut field = Vec::new();
        write_len_field(
            &mut field,
            GRAPH_INITIALIZER,
            &constant(&name, kind, dims, raw),
        );
        self.initializers.insert(name.clone(), field);
        name
    }

    fn ints(&mut self, values: &[i64]) -> String {
        let raw: Vec<u8> = values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        self.constant(INT64, &[values.len() as u64], &raw)
    }

    fn float(&mut self, value: f32) -> String {
        self.constant(FLOAT, &[], &value.to_le_bytes())
    }

    /// Columns `start..end` of a `[rows, n]` tensor.
    fn columns(&mut self, body: &mut Body, tensor: &str, start: usize, end: usize) -> String {
        let (starts, ends, axes) = (
            self.ints(&[start as i64]),
            self.ints(&[end as i64]),
            self.ints(&[1]),
        );
        body.op("Slice", &[tensor, &starts, &ends, &axes], &[])
    }

    /// Segment `index` of the L3 model on `rows`; returns its output. Its nodes read the
    /// rows' token inputs, hidden state and shared tensors; a `Constant` an earlier segment
    /// already holds is not repeated.
    fn segment(&mut self, body: &mut Body, index: usize, rows: &Rows) -> CutResult<String> {
        let cut = self.cut;
        let mut renames: HashMap<&str, &str> = HashMap::from([
            (INPUT_IDS, rows.ids.as_str()),
            (ATTENTION_MASK, rows.mask.as_str()),
        ]);
        if let Some(previous) = index.checked_sub(1) {
            renames.insert(cut.outputs[previous], &rows.hidden);
        }
        for side in &cut.sides[index] {
            let name = rows
                .sides
                .get(*side)
                .ok_or_else(|| format!("no rows for the shared tensor {side}"))?;
            renames.insert(side, name);
        }
        let (nodes, _) = cut.segment_nodes(index)?;
        for position in nodes {
            let node = &cut.graph.nodes[position];
            if !self.emitted.insert(position) {
                if node.op == "Constant" {
                    continue;
                }
                return Err(format!(
                    "two segments compute {}: the engine graph cannot run it once",
                    node.name
                ));
            }
            for input in &node.inputs {
                if let Some((tensor, _, _)) = cut.graph.initializers.get(input) {
                    self.initializers
                        .entry(input.to_string())
                        .or_insert_with(|| tensor.to_vec());
                }
            }
            if node.inputs.iter().any(|input| renames.contains_key(input)) {
                let renamed = rewrite_node(node.encoded, |field, name| match field {
                    NODE_INPUT => renames.get(name).map(|name| name.to_string()),
                    _ => None,
                })?;
                write_len_field(&mut body.nodes, GRAPH_NODE, &renamed);
            } else {
                body.nodes.extend_from_slice(node.encoded);
            }
        }
        Ok(cut.outputs[index].to_string())
    }

    /// The rows' token states as float32, and their masked mean.
    fn states(&mut self, body: &mut Body, rows: &Rows) -> (String, String) {
        let states = if self.cut.hidden_type == FLOAT {
            rows.hidden.clone()
        } else {
            body.op("Cast", &[&rows.hidden], &[("to", FLOAT.into())])
        };
        let pooled = body.fresh();
        let prefix = format!("{}/", body.fresh());
        for node in pool_nodes(&states, &rows.mask, &pooled, &prefix, &pool_prefix()) {
            write_len_field(&mut body.nodes, GRAPH_NODE, &node);
        }
        (states, pooled)
    }

    /// The package model `model` inlined into `body`: each of its graph inputs named in `inputs`
    /// reads the tensor given there, and every other name, in its subgraphs too, is prefixed;
    /// returns its outputs by their names in the model.
    fn inline(
        &mut self,
        body: &mut Body,
        model: &[u8],
        inputs: &[(&str, &str)],
    ) -> CutResult<HashMap<String, String>> {
        let graph = parse(model)?;
        let opsets = (default_opset(&graph.header)?, self.opset);
        if opsets.0 > opsets.1 {
            return Err(format!(
                "a package model imports ONNX opset {}, the L3 model only {}",
                opsets.0, opsets.1
            ));
        }
        let prefix = format!("{}/", body.fresh());
        let rename = |name: &str| {
            if name.is_empty() {
                String::new()
            } else if let Some((_, tensor)) = inputs.iter().find(|(input, _)| *input == name) {
                tensor.to_string()
            } else {
                format!("{prefix}{name}")
            }
        };
        for node in &graph.nodes {
            let renamed = self.inline_node(node.payload, &rename, opsets)?;
            write_len_field(&mut body.nodes, GRAPH_NODE, &renamed);
        }
        for (encoded, _, _) in graph.initializers.values() {
            let tensor = fields(encoded)?
                .into_iter()
                .next()
                .ok_or("an empty initializer")?
                .payload;
            self.initializer(&renamed_tensor(tensor, &rename)?)?;
        }
        Ok(graph
            .outputs
            .iter()
            .map(|(name, _)| (name.to_string(), rename(name)))
            .collect())
    }

    /// The NodeProto payload `payload` of a package model of opset `opsets.0` in the engine graph
    /// of opset `opsets.1`: every name renamed with `rename`, in its subgraphs too, and an `axes`
    /// attribute that is an input at `opsets.1` moved to an input.
    fn inline_node(
        &mut self,
        payload: &[u8],
        rename: &dyn Fn(&str) -> String,
        opsets: (u64, u64),
    ) -> CutResult<Vec<u8>> {
        let node = fields(payload)?;
        let op = node
            .iter()
            .find(|field| field.number == NODE_OP_TYPE)
            .map(|field| utf8(field.payload))
            .transpose()?
            .unwrap_or("");
        let axes_input =
            axes_became_input(op).is_some_and(|since| opsets.0 < since && since <= opsets.1);
        let mut out = Vec::new();
        let mut axes = None;
        for field in &node {
            match field.number {
                NODE_INPUT | NODE_OUTPUT | NODE_NAME => write_len_field(
                    &mut out,
                    field.number,
                    rename(utf8(field.payload)?).as_bytes(),
                ),
                NODE_ATTRIBUTE => {
                    let attribute = fields(field.payload)?;
                    let name = attribute
                        .iter()
                        .find(|value| value.number == ATTRIBUTE_NAME)
                        .map(|value| utf8(value.payload))
                        .transpose()?
                        .unwrap_or("");
                    if axes_input && name == "axes" {
                        let mut values = Vec::new();
                        for value in attribute
                            .iter()
                            .filter(|value| value.number == ATTRIBUTE_INTS)
                        {
                            packed_or_single(value, &mut values)?;
                        }
                        // Two's complement: a negative axis counts from the last.
                        axes = Some(
                            values
                                .into_iter()
                                .map(|axis| axis as i64)
                                .collect::<Vec<_>>(),
                        );
                        continue;
                    }
                    let mut renamed = Vec::new();
                    for value in &attribute {
                        match value.number {
                            ATTRIBUTE_G | ATTRIBUTE_GRAPHS => {
                                let graph = self.inline_graph(value.payload, rename, opsets)?;
                                write_len_field(&mut renamed, value.number, &graph);
                            }
                            _ => renamed.extend_from_slice(value.encoded),
                        }
                    }
                    write_len_field(&mut out, NODE_ATTRIBUTE, &renamed);
                }
                _ => out.extend_from_slice(field.encoded),
            }
        }
        if let Some(axes) = axes {
            // After the data input: a node's inputs are its input fields in order.
            let axes = self.ints(&axes);
            write_len_field(&mut out, NODE_INPUT, axes.as_bytes());
        }
        Ok(out)
    }

    /// The GraphProto payload `graph`, a subgraph of a package model's node, as
    /// [`Self::inline_node`] writes the node.
    fn inline_graph(
        &mut self,
        graph: &[u8],
        rename: &dyn Fn(&str) -> String,
        opsets: (u64, u64),
    ) -> CutResult<Vec<u8>> {
        let mut out = Vec::new();
        for field in fields(graph)? {
            match field.number {
                GRAPH_NODE => {
                    let node = self.inline_node(field.payload, rename, opsets)?;
                    write_len_field(&mut out, GRAPH_NODE, &node);
                }
                GRAPH_NAME => write_len_field(
                    &mut out,
                    GRAPH_NAME,
                    rename(utf8(field.payload)?).as_bytes(),
                ),
                GRAPH_INPUT | GRAPH_OUTPUT | GRAPH_VALUE_INFO => {
                    let mut value = Vec::new();
                    for part in fields(field.payload)? {
                        match part.number {
                            VALUE_NAME => write_len_field(
                                &mut value,
                                VALUE_NAME,
                                rename(utf8(part.payload)?).as_bytes(),
                            ),
                            _ => value.extend_from_slice(part.encoded),
                        }
                    }
                    write_len_field(&mut out, field.number, &value);
                }
                GRAPH_INITIALIZER => write_len_field(
                    &mut out,
                    GRAPH_INITIALIZER,
                    &renamed_tensor(field.payload, rename)?,
                ),
                _ => out.extend_from_slice(field.encoded),
            }
        }
        Ok(out)
    }

    /// Exit `exit`'s graph on the rows' token `states` (float32) and attention `mask`, its probe
    /// on `pooled`, and the rows' decision there: per label the logits `[0, -z]` and `[0, z]`
    /// and their softmax, and the label of the higher probability, the first of equal ones.
    fn readout(
        &mut self,
        body: &mut Body,
        exit: usize,
        states: &str,
        mask: &str,
        pooled: &str,
    ) -> CutResult<Readout> {
        let exits = self.exits;
        let models = &exits[exit];
        let [states_input, mask_input] = EXIT_GRAPH_INPUTS;
        let outputs = self.inline(
            body,
            &models.exit,
            &[(states_input, states), (mask_input, mask)],
        )?;
        let (z, hidden) = (output(&outputs, "z")?, output(&outputs, "hidden")?);
        let axis = self.ints(&[1]);
        let z = body.op("Unsqueeze", &[&z, &axis], &[]);
        let shape = body.op("Shape", &[&z], &[]);
        let zero = self.constant(FLOAT, &[1, 1], &0_f32.to_le_bytes());
        let zero = body.op("Expand", &[&zero, &shape], &[]);
        let negative = body.op("Neg", &[&z], &[]);
        let mut heads = Vec::new();
        let mut positive = Vec::new();
        for label in [negative, z] {
            let logits = body.op("Concat", &[&zero, &label], &[("axis", 1)]);
            let probabilities = body.op("Softmax", &[&logits], &[("axis", 1)]);
            positive.push(self.columns(body, &probabilities, 1, 2));
            heads.push((hidden.clone(), logits, probabilities));
        }
        let positive: Vec<&str> = positive.iter().map(String::as_str).collect();
        let positive = body.op("Concat", &positive, &[("axis", 1)]);
        let decision = body.op("ArgMax", &[&positive], &[("axis", 1), ("keepdims", 1)]);
        let probe = match &models.probe {
            Some(probe) => Some(output(
                &self.inline(body, probe, &[("raw", pooled)])?,
                "probabilities",
            )?),
            None => None,
        };
        Ok(Readout {
            heads,
            decision,
            probe,
        })
    }

    /// `features.probe_decision` of `probe` (INT64 `[rows, 1]`): `p[1] >= 0.5` for two labels.
    fn probe_decision(&mut self, body: &mut Body, probe: &str) -> String {
        let positive = self.columns(body, probe, 1, 2);
        let half = self.float(0.5);
        let decided = body.op("GreaterOrEqual", &[&positive, &half], &[]);
        body.op("Cast", &[&decided], &[("to", INT64.into())])
    }

    fn as_float(body: &mut Body, tensor: &str) -> String {
        body.op("Cast", &[tensor], &[("to", FLOAT.into())])
    }

    /// The promoter's input at the rows' latest exit (`promoter.rs`): per label the bag-of-one
    /// readout, then the history features.
    fn features(
        &mut self,
        body: &mut Body,
        readout: &Readout,
        pooled: &str,
        rows: &Rows,
    ) -> String {
        let mut columns = Vec::new();
        let shape = body.op("Shape", &[pooled], &[]);
        let std = self.constant(FLOAT, &[1, 1], &0.001_f32.to_le_bytes());
        let std = body.op("Expand", &[&std, &shape], &[]);
        let labels = self.ints(&[0, 1]);
        let floor = self.float(1e-12);
        let ln2 = self.float(std::f32::consts::LN_2);
        let axis = self.ints(&[1]);
        for (hidden, logits, probabilities) in &readout.heads {
            let decision = body.op("ArgMax", &[probabilities], &[("axis", 1), ("keepdims", 1)]);
            let one_hot = body.op("Equal", &[&decision, &labels], &[]);
            let one_hot = Self::as_float(body, &one_hot);
            let (first, second) = (
                self.columns(body, probabilities, 0, 1),
                self.columns(body, probabilities, 1, 2),
            );
            let margin = body.op("Sub", &[&second, &first], &[]);
            let margin = body.op("Abs", &[&margin], &[]);
            let q = body.op("Max", &[probabilities, &floor], &[]);
            let log = body.op("Log", &[&q], &[]);
            let terms = body.op("Mul", &[&q, &log], &[]);
            let sum = body.op("ReduceSum", &[&terms, &axis], &[("keepdims", 1)]);
            let sum = body.op("Neg", &[&sum], &[]);
            let entropy = body.op("Div", &[&sum, &ln2], &[]);
            columns.extend([
                hidden.clone(),
                logits.clone(),
                probabilities.clone(),
                one_hot,
                margin,
                entropy,
                pooled.to_string(),
                pooled.to_string(),
                pooled.to_string(),
                std.clone(),
            ]);
        }
        if let Some((current, earlier)) = rows.decisions.split_last() {
            if !earlier.is_empty() {
                for decision in earlier {
                    columns.push(Self::as_float(body, decision));
                }
                for decision in earlier {
                    let same = body.op("Equal", &[decision, current], &[]);
                    columns.push(Self::as_float(body, &same));
                }
                for probe in &rows.probes {
                    columns.push(self.columns(body, probe, 1, 2));
                    let decision = self.probe_decision(body, probe);
                    columns.push(Self::as_float(body, &decision));
                }
                // Probes start at the second exit.
                for (probe, decision) in rows.probes.iter().zip(&rows.decisions[1..]) {
                    let probed = self.probe_decision(body, probe);
                    let same = body.op("Equal", &[&probed, decision], &[]);
                    columns.push(Self::as_float(body, &same));
                }
                for pair in rows.probes.windows(2) {
                    let (later, before) = (
                        self.columns(body, &pair[1], 1, 2),
                        self.columns(body, &pair[0], 1, 2),
                    );
                    columns.push(body.op("Sub", &[&later, &before], &[]));
                }
            }
        }
        let columns: Vec<&str> = columns.iter().map(String::as_str).collect();
        body.op("Concat", &columns, &[("axis", 1)])
    }

    /// A column of `layer` for every row of the `[rows, n]` tensor `like`.
    fn layer_column(&mut self, body: &mut Body, layer: usize, like: &str) -> String {
        let first = self.columns(body, like, 0, 1);
        let shape = body.op("Shape", &[&first], &[]);
        let layer = self.constant(INT64, &[1, 1], &(layer as i64).to_le_bytes());
        body.op("Expand", &[&layer, &shape], &[])
    }

    /// Segment `index` and everything after it on `rows`: per row its exit layer and class
    /// values.
    fn continue_from(
        &mut self,
        body: &mut Body,
        index: usize,
        mut rows: Rows,
    ) -> CutResult<(String, String)> {
        let segment = self.segment(body, index, &rows)?;
        if index + 1 == self.cut.outputs.len() {
            let logits = Self::as_float(body, &segment);
            let layer = self.layer_column(body, self.cut.ends[index], &logits);
            return Ok((layer, logits));
        }
        rows.hidden = segment;
        let (states, pooled) = self.states(body, &rows);
        let readout = self.readout(body, index, &states, &rows.mask, &pooled)?;
        rows.decisions.push(readout.decision.clone());
        rows.probes.extend(readout.probe.clone());
        let features = self.features(body, &readout, &pooled, &rows);
        let exits = self.exits;
        let promoted = output(
            &self.inline(body, &exits[index].promoter, &[("features", &features)])?,
            "logits",
        )?;
        // The promoter's score, σ(benefit) − 0.5·σ(harm).
        let benefit = self.columns(body, &promoted, 0, 1);
        let harm = self.columns(body, &promoted, 1, 2);
        let benefit = body.op("Sigmoid", &[&benefit], &[]);
        let harm = body.op("Sigmoid", &[&harm], &[]);
        let half = self.float(0.5);
        let harm = body.op("Mul", &[&harm, &half], &[]);
        let score = body.op("Sub", &[&benefit, &harm], &[]);
        let threshold = self.columns(body, &rows.thresholds, index, index + 1);
        let exits = body.op("Less", &[&score, &threshold], &[]);
        // Each row's answer here: the log odds, class minus rest per label (`-z` and `z`).
        let mut odds = Vec::new();
        for (_, logits, _) in &readout.heads {
            let (rest, class) = (
                self.columns(body, logits, 0, 1),
                self.columns(body, logits, 1, 2),
            );
            odds.push(body.op("Sub", &[&class, &rest], &[]));
        }
        let odds: Vec<&str> = odds.iter().map(String::as_str).collect();
        let logits = body.op("Concat", &odds, &[("axis", 1)]);
        let layer = self.layer_column(body, self.cut.ends[index], &logits);

        let goes_on = body.op("Not", &[&exits], &[]);
        let axis_1 = self.ints(&[1]);
        let goes_on = body.op("Squeeze", &[&goes_on, &axis_1], &[]);
        let keep = body.op("NonZero", &[&goes_on], &[]);
        let axis_0 = self.ints(&[0]);
        let keep = body.op("Squeeze", &[&keep, &axis_0], &[]);
        let count = body.op("Size", &[&keep], &[]);
        let none = self.constant(INT64, &[], &0_i64.to_le_bytes());
        let any = body.op("Greater", &[&count, &none], &[]);

        let mut deeper = body.branch("deeper");
        let mut kept = rows.clone();
        let mut gather = |tensor: &mut String| {
            *tensor = deeper.op("Gather", &[tensor, &keep], &[("axis", 0)]);
        };
        gather(&mut kept.ids);
        gather(&mut kept.mask);
        gather(&mut kept.hidden);
        gather(&mut kept.thresholds);
        kept.decisions.iter_mut().for_each(&mut gather);
        kept.probes.iter_mut().for_each(&mut gather);
        for (side, name) in &mut kept.sides {
            if self.batched.contains(side) {
                gather(name);
            }
        }
        let (inner_layer, inner_logits) = self.continue_from(&mut deeper, index + 1, kept)?;
        let indices = deeper.op("Unsqueeze", &[&keep, &axis_1], &[]);
        let deeper_layer = deeper.op("ScatterND", &[&layer, &indices, &inner_layer], &[]);
        let deeper_logits = deeper.op("ScatterND", &[&logits, &indices, &inner_logits], &[]);
        let deeper = deeper.into_branch(&[(&deeper_layer, INT64), (&deeper_logits, FLOAT)]);

        let mut here = body.branch("here");
        let here_layer = here.op("Identity", &[&layer], &[]);
        let here_logits = here.op("Identity", &[&logits], &[]);
        let here = here.into_branch(&[(&here_layer, INT64), (&here_logits, FLOAT)]);

        let (out_layer, out_logits) = (body.fresh(), body.fresh());
        let mut node = small_node("If", &[&any], &[&out_layer, &out_logits], &[]);
        for (name, branch) in [("then_branch", deeper), ("else_branch", here)] {
            let mut attribute = Vec::new();
            write_len_field(&mut attribute, ATTRIBUTE_NAME, name.as_bytes());
            write_len_field(&mut attribute, ATTRIBUTE_G, &branch);
            write_varint_field(&mut attribute, ATTRIBUTE_TYPE, ATTRIBUTE_GRAPH);
            write_len_field(&mut node, NODE_ATTRIBUTE, &attribute);
        }
        write_len_field(&mut body.nodes, GRAPH_NODE, &node);
        Ok((out_layer, out_logits))
    }
}

/// The default ONNX opset the model header fields `header` import.
fn default_opset(header: &[&[u8]]) -> CutResult<u64> {
    for encoded in header {
        let field = fields(encoded)?
            .into_iter()
            .next()
            .ok_or("an empty model field")?;
        if field.number != MODEL_OPSET {
            continue;
        }
        let (mut domain, mut version) = ("", None);
        for part in fields(field.payload)? {
            match part.number {
                OPSET_DOMAIN => domain = utf8(part.payload)?,
                OPSET_VERSION => version = Some(part.value),
                _ => {}
            }
        }
        if domain.is_empty() || domain == "ai.onnx" {
            return version.ok_or_else(|| "an opset import without a version".to_string());
        }
    }
    Err("the model imports no default ONNX opset".into())
}

/// The opset since which `op` takes its `axes` as an input instead of an attribute.
fn axes_became_input(op: &str) -> Option<u64> {
    match op {
        "ReduceSum" | "Squeeze" | "Unsqueeze" => Some(13),
        "ReduceMax" | "ReduceMin" | "ReduceMean" | "ReduceProd" | "ReduceL1" | "ReduceL2"
        | "ReduceLogSum" | "ReduceLogSumExp" | "ReduceSumSquare" => Some(18),
        _ => None,
    }
}

/// The TensorProto payload `tensor` with its name renamed by `rename`.
fn renamed_tensor(tensor: &[u8], rename: &dyn Fn(&str) -> String) -> CutResult<Vec<u8>> {
    let mut renamed = Vec::new();
    for field in fields(tensor)? {
        if field.number == TENSOR_NAME {
            write_len_field(
                &mut renamed,
                TENSOR_NAME,
                rename(utf8(field.payload)?).as_bytes(),
            );
        } else {
            renamed.extend_from_slice(field.encoded);
        }
    }
    Ok(renamed)
}

/// The output `name` of an inlined model.
fn output(outputs: &HashMap<String, String>, name: &str) -> CutResult<String> {
    outputs
        .get(name)
        .cloned()
        .ok_or_else(|| format!("a package model has no output {name}"))
}

/// The NodeProto of the `GraphProto.node` field `encoded` with each string field `rename`
/// gives a new value for (by field number and value) rewritten.
fn rewrite_node(
    encoded: &[u8],
    rename: impl Fn(u32, &str) -> Option<String>,
) -> CutResult<Vec<u8>> {
    let payload = fields(encoded)?
        .into_iter()
        .next()
        .ok_or("an empty node")?
        .payload;
    let mut node = Vec::new();
    for field in fields(payload)? {
        let renamed = match field.number {
            NODE_INPUT | NODE_OUTPUT | NODE_NAME => rename(field.number, utf8(field.payload)?),
            _ => None,
        };
        match renamed {
            Some(name) => write_len_field(&mut node, field.number, name.as_bytes()),
            None => node.extend_from_slice(field.encoded),
        }
    }
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ort::value::Tensor;

    /// The tiny package's exit graph (opset 17: `ReduceMax` with its `axes` attribute, `hidden`
    /// from an `If` whose branches read the graph's tensors) inlined into a graph of opset 17
    /// or 21 gives what it gives on its own; one of a newer opset than the L3 model is refused.
    #[test]
    fn a_package_model_runs_inlined_at_its_own_or_a_newer_opset() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l3_early_exit");
        let encoder = std::fs::read(fixture.join("model.onnx")).unwrap();
        let cut = cut(&encoder, &[0, 2, 4], SharedTensors::Passed).unwrap();
        let exit = std::fs::read(fixture.join("package/exit_02/exit.onnx")).unwrap();
        let inlined = |opset: u64| -> CutResult<(Vec<u8>, HashMap<String, String>)> {
            let batched = BTreeSet::new();
            let mut assembly = Assembly {
                cut: &cut,
                opset,
                exits: &[],
                batched: &batched,
                initializers: BTreeMap::new(),
                emitted: HashSet::new(),
                constants: 0,
            };
            let mut body = Body::new(PREFIX.to_string());
            let outputs = assembly.inline(
                &mut body,
                &exit,
                &[("token_states", "states"), ("attention_mask", "mask")],
            )?;
            let mut graph = body.nodes;
            write_len_field(&mut graph, GRAPH_NAME, b"inlined");
            for tensor in assembly.initializers.values() {
                graph.extend_from_slice(tensor);
            }
            for (name, kind) in [("states", FLOAT), ("mask", INT64)] {
                write_len_field(&mut graph, GRAPH_INPUT, &value_info(name, kind, None));
            }
            for name in ["z", "hidden"] {
                let value = value_info(&outputs[name], FLOAT, None);
                write_len_field(&mut graph, GRAPH_OUTPUT, &value);
            }
            let mut import = Vec::new();
            write_len_field(&mut import, OPSET_DOMAIN, b"");
            write_varint_field(&mut import, OPSET_VERSION, opset);
            let (mut ir, mut opsets) = (Vec::new(), Vec::new());
            write_varint_field(&mut ir, MODEL_IR_VERSION, 10);
            write_len_field(&mut opsets, MODEL_OPSET, &import);
            Ok((model(&[ir.as_slice(), opsets.as_slice()], &graph), outputs))
        };
        let states: Vec<f32> = (0..2 * 3 * 8)
            .map(|i| ((i * 7) % 11) as f32 / 5.0 - 1.0)
            .collect();
        let mask = vec![1_i64, 1, 1, 1, 1, 0];
        let run = |model: &[u8], names: [&str; 4]| -> Vec<Vec<f32>> {
            let mut session = crate::ml::onnx::new_session_builder()
                .unwrap()
                .commit_from_memory(model)
                .unwrap();
            let outputs = session
                .run(ort::inputs![
                    names[0] => Tensor::from_array(([2_usize, 3, 8], states.clone())).unwrap(),
                    names[1] => Tensor::from_array(([2_usize, 3], mask.clone())).unwrap(),
                ])
                .unwrap();
            names[2..]
                .iter()
                .map(|name| {
                    outputs[*name]
                        .try_extract_tensor::<f32>()
                        .unwrap()
                        .1
                        .to_vec()
                })
                .collect()
        };
        let alone = run(&exit, ["token_states", "attention_mask", "z", "hidden"]);
        for opset in [17, 21] {
            let (model, outputs) = inlined(opset).unwrap();
            let names: [&str; 4] = ["states", "mask", &outputs["z"], &outputs["hidden"]];
            assert_eq!(run(&model, names), alone, "opset {opset}");
        }
        let newer = inlined(16).unwrap_err();
        assert_eq!(
            newer,
            "a package model imports ONNX opset 17, the L3 model only 16"
        );
    }

    #[test]
    fn rewriting_a_node_renames_only_the_fields_asked_for() {
        let mut node = small_node("Add", &["a", "b"], &["c"], &[("axis", 1)]);
        write_len_field(&mut node, NODE_NAME, b"add");
        let mut field = Vec::new();
        write_len_field(&mut field, GRAPH_NODE, &node);
        let renamed = rewrite_node(&field, |number, name| {
            (number == NODE_INPUT && name == "b").then(|| "x".to_string())
        })
        .unwrap();
        let mut wrapped = Vec::new();
        write_len_field(&mut wrapped, GRAPH_NODE, &renamed);
        let mut graph = Vec::new();
        graph.extend_from_slice(&wrapped);
        let mut model = Vec::new();
        write_len_field(&mut model, MODEL_GRAPH, &graph);
        let parsed = parse(&model).unwrap();
        let node = &parsed.nodes[0];
        assert_eq!(
            (
                node.inputs.clone(),
                node.outputs.clone(),
                node.name,
                node.op
            ),
            (vec!["a", "x"], vec!["c"], "add", "Add")
        );
    }
}
