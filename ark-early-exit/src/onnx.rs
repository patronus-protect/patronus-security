//! Reads the F32 weights of a ModernBERT ONNX export (as written by `torch.onnx` / Optimum) and
//! writes them as `model.safetensors` with the Hugging Face tensor names.
//!
//! Named initializers keep their PyTorch name behind a `model.` prefix (`model.model.layers.3
//! .mlp_norm.weight`, `model.classifier.weight`). The linear weights are anonymous transposed
//! `MatMul` initializers; in graph order they are `Wqkv`, `attn.Wo`, `mlp.Wi`, `mlp.Wo` of every
//! layer and then `head.dense`. Shapes are checked against the config for every one of them.

use crate::config::Config;
use crate::weights::write_safetensors;
use crate::Error;
use std::collections::HashMap;
use std::path::Path;

struct Tensor {
    dims: Vec<usize>,
    data: Vec<f32>,
}

/// Converts `onnx_path` into `out` (a safetensors file) using the shapes of `config`.
pub fn onnx_to_safetensors(config: &Config, onnx_path: &Path, out: &Path) -> Result<(), Error> {
    let bytes = std::fs::read(onnx_path)
        .map_err(|e| Error::new(format!("{}: {e}", onnx_path.display())))?;
    let base = onnx_path.parent().unwrap_or(Path::new("."));
    let graph = fields(&bytes)?
        .into_iter()
        .find(|f| f.number == 7)
        .and_then(|f| f.bytes)
        .ok_or_else(|| Error::new("ONNX model without a graph"))?;
    let mut initializers: HashMap<String, Tensor> = HashMap::new();
    let mut external_files = HashMap::new();
    let mut matmul_weights = Vec::new();
    let graph_fields = fields(graph)?;
    for field in &graph_fields {
        if let (5, Some(raw)) = (field.number, field.bytes) {
            if let Some((name, tensor)) = tensor(raw, base, &mut external_files)? {
                initializers.insert(name, tensor);
            }
        }
    }
    for field in &graph_fields {
        if let (1, Some(raw)) = (field.number, field.bytes) {
            let (op, inputs) = node(raw)?;
            if op == "MatMul" {
                if let Some(weight) = inputs.get(1).filter(|i| initializers.contains_key(*i)) {
                    if !weight.starts_with("model.") {
                        matmul_weights.push(weight.clone());
                    }
                }
            }
        }
    }
    let (h, m) = (config.hidden_size, config.intermediate_size);
    let mut targets = Vec::new();
    for i in 0..config.num_layers {
        let p = format!("model.layers.{i}");
        targets.push((format!("{p}.attn.Wqkv.weight"), 3 * h, h));
        targets.push((format!("{p}.attn.Wo.weight"), h, h));
        targets.push((format!("{p}.mlp.Wi.weight"), 2 * m, h));
        targets.push((format!("{p}.mlp.Wo.weight"), h, m));
    }
    targets.push(("head.dense.weight".to_owned(), h, h));
    if matmul_weights.len() != targets.len() {
        return Err(Error::new(format!(
            "expected {} anonymous MatMul weights, found {}",
            targets.len(),
            matmul_weights.len()
        )));
    }
    let mut named: Vec<(String, Vec<usize>, Vec<f32>)> = Vec::new();
    for ((target, out_dim, in_dim), source) in targets.into_iter().zip(&matmul_weights) {
        let t = &initializers[source];
        if t.dims != [in_dim, out_dim] {
            return Err(Error::new(format!(
                "{source} -> {target}: shape {:?}",
                t.dims
            )));
        }
        let mut transposed = vec![0.0f32; t.data.len()];
        for (i, row) in t.data.chunks_exact(out_dim).enumerate() {
            for (o, value) in row.iter().enumerate() {
                transposed[o * in_dim + i] = *value;
            }
        }
        named.push((target, vec![out_dim, in_dim], transposed));
    }
    for (name, t) in &initializers {
        if let Some(hf) = name.strip_prefix("model.") {
            named.push((hf.to_owned(), t.dims.clone(), t.data.clone()));
        }
    }
    named.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[usize], &[f32])> = named
        .iter()
        .map(|(n, s, d)| (n.as_str(), s.as_slice(), d.as_slice()))
        .collect();
    write_safetensors(out, &refs)
}

/// One protobuf field: its number and either a varint value or a length-delimited payload.
struct Field<'a> {
    number: u64,
    varint: u64,
    bytes: Option<&'a [u8]>,
}

fn varint(buf: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *buf
            .get(*pos)
            .ok_or_else(|| Error::new("truncated protobuf"))?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::new("protobuf varint too long"))
}

fn fields(buf: &[u8]) -> Result<Vec<Field<'_>>, Error> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < buf.len() {
        let key = varint(buf, &mut pos)?;
        let (number, wire) = (key >> 3, key & 7);
        let field = match wire {
            0 => Field {
                number,
                varint: varint(buf, &mut pos)?,
                bytes: None,
            },
            1 | 5 => {
                pos += if wire == 1 { 8 } else { 4 };
                Field {
                    number,
                    varint: 0,
                    bytes: None,
                }
            }
            2 => {
                let len = varint(buf, &mut pos)? as usize;
                let end = pos.checked_add(len).filter(|&e| e <= buf.len());
                let end = end.ok_or_else(|| Error::new("truncated protobuf field"))?;
                let field = Field {
                    number,
                    varint: 0,
                    bytes: Some(&buf[pos..end]),
                };
                pos = end;
                field
            }
            _ => return Err(Error::new(format!("unsupported protobuf wire type {wire}"))),
        };
        out.push(field);
    }
    Ok(out)
}

fn text(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::new("non-UTF-8 protobuf string"))
}

fn node(raw: &[u8]) -> Result<(String, Vec<String>), Error> {
    let mut op = String::new();
    let mut inputs = Vec::new();
    for field in fields(raw)? {
        match (field.number, field.bytes) {
            (1, Some(b)) => inputs.push(text(b)?),
            (4, Some(b)) => op = text(b)?,
            _ => {}
        }
    }
    Ok((op, inputs))
}

/// TensorProto: dims (1), data_type (2), float_data (4), name (8), raw_data (9),
/// external_data (13), data_location (14).
/// Returns `None` for a non-float initializer (shape constants, indices), which is not a weight.
/// External data files are read once into `files`.
fn tensor(
    raw: &[u8],
    base: &Path,
    files: &mut HashMap<std::path::PathBuf, Vec<u8>>,
) -> Result<Option<(String, Tensor)>, Error> {
    const FLOAT: u64 = 1;
    let (mut name, mut dims, mut data_type) = (String::new(), Vec::new(), 0);
    let (mut data, mut external) = (None::<Vec<u8>>, HashMap::new());
    let mut floats = Vec::new();
    for field in fields(raw)? {
        match (field.number, field.bytes) {
            (1, None) => dims.push(field.varint as usize),
            (1, Some(packed)) => {
                let mut pos = 0;
                while pos < packed.len() {
                    dims.push(varint(packed, &mut pos)? as usize);
                }
            }
            (2, None) => data_type = field.varint,
            (4, Some(packed)) => floats.extend(
                packed
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|b| f32::from_le_bytes(*b)),
            ),
            (8, Some(b)) => name = text(b)?,
            (9, Some(b)) => data = Some(b.to_vec()),
            (13, Some(entry)) => {
                let (mut key, mut value) = (String::new(), String::new());
                for f in fields(entry)? {
                    match (f.number, f.bytes) {
                        (1, Some(b)) => key = text(b)?,
                        (2, Some(b)) => value = text(b)?,
                        _ => {}
                    }
                }
                external.insert(key, value);
            }
            _ => {}
        }
    }
    if data_type != FLOAT {
        return Ok(None);
    }
    if let Some(location) = external.get("location") {
        let path = base.join(location);
        if !files.contains_key(&path) {
            let read =
                std::fs::read(&path).map_err(|e| Error::new(format!("{}: {e}", path.display())))?;
            files.insert(path.clone(), read);
        }
        let file = &files[&path];
        let offset: usize = external
            .get("offset")
            .map_or(Ok(0), |o| o.parse())
            .map_err(|_| Error::new("bad offset"))?;
        let numel: usize = dims.iter().product();
        let end = offset + numel * 4;
        let slice = file
            .get(offset..end)
            .ok_or_else(|| Error::new(format!("{name}: external data out of range")))?;
        data = Some(slice.to_vec());
    }
    let values: Vec<f32> = match data {
        Some(bytes) => bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| f32::from_le_bytes(*b))
            .collect(),
        None => floats,
    };
    if values.len() != dims.iter().product::<usize>() {
        return Err(Error::new(format!(
            "{name}: {} values for shape {dims:?}",
            values.len()
        )));
    }
    Ok(Some((name, Tensor { dims, data: values })))
}
