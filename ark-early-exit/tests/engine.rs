//! Engine tests on a tiny random ModernBERT and on the shipped configs.

use ark_early_exit::{write_safetensors, Config, ExitHead, Model, Outcome, SafeTensors};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const HIDDEN: usize = 16;
const HEADS: usize = 2;
const LAYERS: usize = 7;
const INTER: usize = 12;
const VOCAB: usize = 40;
const LABELS: usize = 2;
/// Half window 3: a sliding layer sees tokens at distance <= 3.
const LOCAL_ATTENTION: usize = 6;
const EPS: f32 = 1e-5;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn tiny_config(pooling: &str) -> String {
    serde_json::json!({
        "hidden_size": HIDDEN, "intermediate_size": INTER, "num_attention_heads": HEADS,
        "num_hidden_layers": LAYERS, "global_attn_every_n_layers": 3,
        "local_attention": LOCAL_ATTENTION, "norm_eps": EPS, "global_rope_theta": 160000.0,
        "local_rope_theta": 10000.0, "classifier_pooling": pooling,
    })
    .to_string()
}

/// Deterministic pseudo-random weights (xorshift), scaled to keep activations moderate.
struct Rng(u64);

impl Rng {
    fn values(&mut self, n: usize, scale: f32) -> Vec<f32> {
        (0..n)
            .map(|_| {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                ((self.0 >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 2.0 * scale
            })
            .collect()
    }
}

struct Tensors(Vec<(String, Vec<usize>, Vec<f32>)>);

impl Tensors {
    fn get(&self, name: &str) -> &[f32] {
        &self.0.iter().find(|(n, _, _)| n == name).expect(name).2
    }
}

fn tiny_tensors() -> Tensors {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut t = Vec::new();
    let mut add = |name: String, shape: Vec<usize>, scale: f32, offset: f32, rng: &mut Rng| {
        let n = shape.iter().product();
        let data = rng
            .values(n, scale)
            .into_iter()
            .map(|v| v + offset)
            .collect();
        t.push((name, shape, data));
    };
    add(
        "model.embeddings.tok_embeddings.weight".into(),
        vec![VOCAB, HIDDEN],
        1.0,
        0.0,
        &mut rng,
    );
    add(
        "model.embeddings.norm.weight".into(),
        vec![HIDDEN],
        0.2,
        1.0,
        &mut rng,
    );
    for i in 0..LAYERS {
        let p = format!("model.layers.{i}");
        if i > 0 {
            add(
                format!("{p}.attn_norm.weight"),
                vec![HIDDEN],
                0.2,
                1.0,
                &mut rng,
            );
        }
        add(
            format!("{p}.attn.Wqkv.weight"),
            vec![3 * HIDDEN, HIDDEN],
            0.5,
            0.0,
            &mut rng,
        );
        add(
            format!("{p}.attn.Wo.weight"),
            vec![HIDDEN, HIDDEN],
            0.3,
            0.0,
            &mut rng,
        );
        add(
            format!("{p}.mlp_norm.weight"),
            vec![HIDDEN],
            0.2,
            1.0,
            &mut rng,
        );
        add(
            format!("{p}.mlp.Wi.weight"),
            vec![2 * INTER, HIDDEN],
            0.4,
            0.0,
            &mut rng,
        );
        add(
            format!("{p}.mlp.Wo.weight"),
            vec![HIDDEN, INTER],
            0.3,
            0.0,
            &mut rng,
        );
    }
    add(
        "model.final_norm.weight".into(),
        vec![HIDDEN],
        0.2,
        1.0,
        &mut rng,
    );
    add(
        "head.dense.weight".into(),
        vec![HIDDEN, HIDDEN],
        0.3,
        0.0,
        &mut rng,
    );
    add("head.norm.weight".into(), vec![HIDDEN], 0.2, 1.0, &mut rng);
    add(
        "classifier.weight".into(),
        vec![LABELS, HIDDEN],
        0.5,
        0.0,
        &mut rng,
    );
    add("classifier.bias".into(), vec![LABELS], 0.1, 0.0, &mut rng);
    Tensors(t)
}

fn tiny_model(pooling: &str) -> (Model, Tensors, Config) {
    let tensors = tiny_tensors();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ark-early-exit-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("model.safetensors");
    let refs: Vec<(&str, &[usize], &[f32])> = tensors
        .0
        .iter()
        .map(|(n, s, d)| (n.as_str(), s.as_slice(), d.as_slice()))
        .collect();
    write_safetensors(&path, &refs).unwrap();
    let config = Config::from_json(&tiny_config(pooling)).unwrap();
    let model = Model::from_parts(config.clone(), SafeTensors::open(&path).unwrap()).unwrap();
    // The map keeps the data readable; removal is best effort (it fails on Windows).
    std::fs::remove_dir_all(&dir).ok();
    (model, tensors, config)
}

// ---- Straightforward reference implementation (explicit loops, full attention mask) ----

fn ln(x: &[f32], w: &[f32]) -> Vec<f32> {
    let n = x.len() as f32;
    let mean = x.iter().sum::<f32>() / n;
    let var = x.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / n;
    x.iter()
        .zip(w)
        .map(|(v, w)| (v - mean) / (var + EPS).sqrt() * w)
        .collect()
}

fn lin(x: &[f32], w: &[f32], out: usize) -> Vec<f32> {
    let inp = x.len();
    (0..out)
        .map(|o| (0..inp).map(|i| x[i] * w[o * inp + i]).sum())
        .collect()
}

fn gelu_ref(x: f32) -> f32 {
    // Exact GELU with erf from numerical integration, independent of the engine's erf.
    let x = f64::from(x);
    let mut erf = 0.0f64;
    let z = x / std::f64::consts::SQRT_2;
    // Simpson integration of 2/sqrt(pi) * exp(-t^2) on [0, z].
    let steps = 2000;
    let h = z / steps as f64;
    for k in 0..=steps {
        let t = k as f64 * h;
        let weight = if k == 0 || k == steps {
            1.0
        } else if k % 2 == 1 {
            4.0
        } else {
            2.0
        };
        erf += weight * (-t * t).exp();
    }
    erf *= h / 3.0 * 2.0 / std::f64::consts::PI.sqrt();
    (0.5 * x * (1.0 + erf)) as f32
}

fn rope_ref(v: &mut [f32], pos: usize, theta: f32) {
    let half = v.len() / 2;
    for i in 0..half {
        let f = 1.0 / theta.powf((2 * i) as f32 / v.len() as f32);
        let a = f64::from(pos as f32 * f);
        let (c, s) = (a.cos() as f32, a.sin() as f32);
        let (x1, x2) = (v[i], v[i + half]);
        v[i] = x1 * c - x2 * s;
        v[i + half] = x2 * c + x1 * s;
    }
}

/// Returns the hidden states after every layer and the final logits.
fn reference(t: &Tensors, ids: &[u32], mean: bool) -> (Vec<Vec<Vec<f32>>>, Vec<f32>) {
    let hd = HIDDEN / HEADS;
    let emb = t.get("model.embeddings.tok_embeddings.weight");
    let mut x: Vec<Vec<f32>> = ids
        .iter()
        .map(|&id| {
            ln(
                &emb[id as usize * HIDDEN..(id as usize + 1) * HIDDEN],
                t.get("model.embeddings.norm.weight"),
            )
        })
        .collect();
    let n = x.len();
    let mut after = Vec::new();
    for layer in 0..LAYERS {
        let p = format!("model.layers.{layer}");
        let global = layer % 3 == 0;
        let theta = if global { 160000.0 } else { 10000.0 };
        let normed: Vec<Vec<f32>> = x
            .iter()
            .map(|r| {
                if layer == 0 {
                    r.clone()
                } else {
                    ln(r, t.get(&format!("{p}.attn_norm.weight")))
                }
            })
            .collect();
        let qkv: Vec<Vec<f32>> = normed
            .iter()
            .map(|r| lin(r, t.get(&format!("{p}.attn.Wqkv.weight")), 3 * HIDDEN))
            .collect();
        let mut ctx = vec![vec![0.0f32; HIDDEN]; n];
        for head in 0..HEADS {
            let part = |row: &Vec<f32>, k: usize| {
                row[k * HIDDEN + head * hd..k * HIDDEN + (head + 1) * hd].to_vec()
            };
            let mut q: Vec<Vec<f32>> = qkv.iter().map(|r| part(r, 0)).collect();
            let mut k: Vec<Vec<f32>> = qkv.iter().map(|r| part(r, 1)).collect();
            let v: Vec<Vec<f32>> = qkv.iter().map(|r| part(r, 2)).collect();
            for pos in 0..n {
                rope_ref(&mut q[pos], pos, theta);
                rope_ref(&mut k[pos], pos, theta);
            }
            for i in 0..n {
                let allowed: Vec<usize> = (0..n)
                    .filter(|&j| global || i.abs_diff(j) <= LOCAL_ATTENTION / 2)
                    .collect();
                let scores: Vec<f32> = allowed
                    .iter()
                    .map(|&j| {
                        q[i].iter().zip(&k[j]).map(|(a, b)| a * b).sum::<f32>() / (hd as f32).sqrt()
                    })
                    .collect();
                let max = scores.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
                let exps: Vec<f32> = scores.iter().map(|s| (s - max).exp()).collect();
                let sum: f32 = exps.iter().sum();
                for (e, &j) in exps.iter().zip(&allowed) {
                    for d in 0..hd {
                        ctx[i][head * hd + d] += e / sum * v[j][d];
                    }
                }
            }
        }
        for i in 0..n {
            let o = lin(&ctx[i], t.get(&format!("{p}.attn.Wo.weight")), HIDDEN);
            x[i].iter_mut().zip(o).for_each(|(a, b)| *a += b);
            let m = ln(&x[i], t.get(&format!("{p}.mlp_norm.weight")));
            let wi = lin(&m, t.get(&format!("{p}.mlp.Wi.weight")), 2 * INTER);
            let g: Vec<f32> = (0..INTER)
                .map(|j| gelu_ref(wi[j]) * wi[INTER + j])
                .collect();
            let o = lin(&g, t.get(&format!("{p}.mlp.Wo.weight")), HIDDEN);
            x[i].iter_mut().zip(o).for_each(|(a, b)| *a += b);
        }
        after.push(x.clone());
    }
    let pooled = pool_ref(&x, t, mean);
    let d: Vec<f32> = lin(&pooled, t.get("head.dense.weight"), HIDDEN)
        .into_iter()
        .map(gelu_ref)
        .collect();
    let d = ln(&d, t.get("head.norm.weight"));
    let logits = lin(&d, t.get("classifier.weight"), LABELS)
        .into_iter()
        .zip(t.get("classifier.bias"))
        .map(|(a, b)| a + b)
        .collect();
    (after, logits)
}

fn pool_ref(x: &[Vec<f32>], t: &Tensors, mean: bool) -> Vec<f32> {
    let normed: Vec<Vec<f32>> = x
        .iter()
        .map(|r| ln(r, t.get("model.final_norm.weight")))
        .collect();
    if !mean {
        return normed[0].clone();
    }
    (0..HIDDEN)
        .map(|d| normed.iter().map(|r| r[d]).sum::<f32>() / normed.len() as f32)
        .collect()
}

fn ids(n: usize) -> Vec<u32> {
    (0..n).map(|i| ((i * 7 + 3) % VOCAB) as u32).collect()
}

fn assert_close(a: &[f32], b: &[f32], tol: f32) {
    for (x, y) in a.iter().zip(b) {
        assert!((x - y).abs() <= tol, "{a:?} vs {b:?}");
    }
}

#[test]
fn full_logits_match_the_reference_across_lengths_and_windows() {
    for pooling in ["mean", "cls"] {
        let (model, tensors, _) = tiny_model(pooling);
        // 1 token, inside one query block, and across several blocks and windows.
        for n in [1, 5, 70, 150] {
            let input = ids(n);
            let (_, want) = reference(&tensors, &input, pooling == "mean");
            assert_close(&model.logits(&input).unwrap(), &want, 1e-4);
        }
    }
}

#[test]
fn pooled_states_match_the_reference_at_every_layer() {
    let (model, tensors, _) = tiny_model("mean");
    let input = ids(80);
    let (after, _) = reference(&tensors, &input, true);
    let layers: Vec<usize> = (1..=LAYERS).collect();
    let states = model.pooled_states(&input, &layers).unwrap();
    for (layer, state) in layers.iter().zip(&states) {
        assert_close(state, &pool_ref(&after[layer - 1], &tensors, true), 1e-4);
    }
    // Any order and repeats come back as requested.
    let picked = model.pooled_states(&input, &[5, 2, 5]).unwrap();
    assert_eq!(
        picked,
        vec![states[4].clone(), states[1].clone(), states[4].clone()]
    );
}

fn head(layer: usize, seed: u64, threshold: f32) -> ExitHead {
    ExitHead {
        layer,
        weight: Rng(seed).values(HIDDEN, 2.0),
        bias: 0.1,
        threshold,
    }
}

#[test]
fn every_exit_returns_exactly_the_head_decision_at_its_layer() {
    let (model, _, config) = tiny_model("mean");
    for n in [4, 40, 130] {
        let input = ids(n);
        let all: Vec<usize> = (1..=LAYERS).collect();
        let states = model.pooled_states(&input, &all).unwrap();
        for layer in 1..=LAYERS {
            // Threshold 0.5 always decides, so the text must stop at this layer.
            let h = head(layer, 17 + layer as u64, 0.5);
            let want = h.decide(&states[layer - 1]).unwrap();
            assert_eq!(
                model.run(&input, std::slice::from_ref(&h)).unwrap(),
                Outcome::Exited {
                    layer,
                    decision: want
                }
            );
        }
        // Heads that never fire leave the full logits untouched.
        let never: Vec<ExitHead> = config
            .default_exit_layers()
            .into_iter()
            .map(|l| head(l, 5, 1.0))
            .collect();
        assert_eq!(
            model.run(&input, &never).unwrap(),
            Outcome::Full {
                logits: model.logits(&input).unwrap()
            }
        );
    }
}

#[test]
fn the_first_confident_head_in_layer_order_wins() {
    let (model, _, _) = tiny_model("mean");
    let input = ids(30);
    let states = model.pooled_states(&input, &[2, 5]).unwrap();
    let late = head(5, 9, 0.5);
    // A head at layer 2 that cannot decide (threshold 1) lets the text reach layer 5.
    let heads = vec![late.clone(), head(2, 3, 1.0)];
    assert_eq!(
        model.run(&input, &heads).unwrap(),
        Outcome::Exited {
            layer: 5,
            decision: late.decide(&states[1]).unwrap()
        }
    );
}

#[test]
fn invalid_heads_and_inputs_are_rejected() {
    let (model, _, _) = tiny_model("mean");
    assert!(model.run(&ids(3), &[head(0, 1, 0.9)]).is_err());
    assert!(model.run(&ids(3), &[head(LAYERS + 1, 1, 0.9)]).is_err());
    assert!(model.run(&ids(3), &[head(2, 1, 0.3)]).is_err());
    let mut short = head(2, 1, 0.9);
    short.weight.pop();
    assert!(model.run(&ids(3), &[short]).is_err());
    assert!(model.logits(&[]).is_err());
    assert!(model.logits(&[VOCAB as u32]).is_err());
}

#[test]
fn shipped_configs_have_the_expected_layout_and_default_exits() {
    for (file, layers, exits) in [
        ("wolf_small_config.json", 22, vec![4, 7, 10, 13, 16, 19]),
        (
            "tiger_guard_small_config.json",
            22,
            vec![4, 7, 10, 13, 16, 19],
        ),
        ("wolf_edge_config.json", 16, vec![4, 7, 10, 13]),
    ] {
        let config = Config::from_file(&fixture(file)).unwrap();
        assert_eq!(config.num_layers, layers, "{file}");
        let global: Vec<usize> = (0..layers).filter(|&i| config.global_layers[i]).collect();
        assert_eq!(global, (0..layers).step_by(3).collect::<Vec<_>>(), "{file}");
        assert_eq!(config.local_attention, 128, "{file}");
        assert_eq!(config.default_exit_layers(), exits, "{file}");
        // Each default exit sits right after a global-attention layer.
        assert!(exits.iter().all(|&e| config.global_layers[e - 1]));
    }
}

#[test]
fn layer_types_that_contradict_the_global_interval_are_rejected() {
    let mut value: serde_json::Value = serde_json::from_str(&tiny_config("mean")).unwrap();
    value["layer_types"] = serde_json::json!(vec!["full_attention"; LAYERS]);
    assert!(Config::from_json(&value.to_string()).is_err());
}

#[test]
fn fitted_wolf_small_test_heads_sit_at_the_default_exits() {
    let config = Config::from_file(&fixture("wolf_small_config.json")).unwrap();
    let heads = ExitHead::load_all(&fixture("wolf_small_exit_heads.json")).unwrap();
    let layers: Vec<usize> = heads.iter().map(|h| h.layer).collect();
    assert_eq!(layers, config.default_exit_layers());
    for head in &heads {
        assert_eq!(head.weight.len(), config.hidden_size);
        assert!((0.5..=1.0).contains(&head.threshold));
    }
}

// ---- ONNX import: a hand-encoded export of the tiny model ----

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_bytes(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_uint(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

/// TensorProto with raw data, or with external data in `external` (location, offset).
fn tensor_proto(
    name: &str,
    dims: &[usize],
    data: &[f32],
    external: Option<(&str, usize)>,
) -> Vec<u8> {
    let mut t = Vec::new();
    for &d in dims {
        put_uint(&mut t, 1, d as u64);
    }
    put_uint(&mut t, 2, 1);
    put_bytes(&mut t, 8, name.as_bytes());
    match external {
        None => {
            let raw: Vec<u8> = data.iter().flat_map(|v| v.to_le_bytes()).collect();
            put_bytes(&mut t, 9, &raw);
        }
        Some((location, offset)) => {
            for (key, value) in [
                ("location", location.to_owned()),
                ("offset", offset.to_string()),
            ] {
                let mut entry = Vec::new();
                put_bytes(&mut entry, 1, key.as_bytes());
                put_bytes(&mut entry, 2, value.as_bytes());
                put_bytes(&mut t, 13, &entry);
            }
            put_uint(&mut t, 14, 1);
        }
    }
    t
}

fn matmul_node(input: &str, weight: &str) -> Vec<u8> {
    let mut n = Vec::new();
    put_bytes(&mut n, 1, input.as_bytes());
    put_bytes(&mut n, 1, weight.as_bytes());
    put_bytes(&mut n, 4, b"MatMul");
    n
}

#[test]
fn onnx_export_converts_to_the_same_model() {
    let (model, tensors, config) = tiny_model("mean");
    let linear = |name: &str| {
        name.ends_with("Wqkv.weight")
            || name.contains(".Wo.")
            || name.ends_with("Wi.weight")
            || name == "head.dense.weight"
    };
    let mut graph = Vec::new();
    let mut nodes = Vec::new();
    let mut external = Vec::new();
    // Anonymous weights in the order the export uses them: per layer Wqkv, Wo, Wi, mlp Wo, then head.dense.
    let mut order: Vec<String> = Vec::new();
    for i in 0..LAYERS {
        for part in ["attn.Wqkv", "attn.Wo", "mlp.Wi", "mlp.Wo"] {
            order.push(format!("model.layers.{i}.{part}.weight"));
        }
    }
    order.push("head.dense.weight".into());
    for (k, name) in order.iter().enumerate() {
        let (_, shape, data) = tensors.0.iter().find(|(n, _, _)| n == name).unwrap();
        let (out, inp) = (shape[0], shape[1]);
        let mut transposed = vec![0.0f32; data.len()];
        for o in 0..out {
            for i in 0..inp {
                transposed[i * out + o] = data[o * inp + i];
            }
        }
        let anonymous = format!("onnx::MatMul_{}", 100 + k);
        // Every other weight lives in the external data file, the rest inline.
        let ext = (k % 2 == 1).then(|| {
            let offset = external.len();
            external.extend(transposed.iter().flat_map(|v| v.to_le_bytes()));
            ("weights.bin", offset)
        });
        put_bytes(
            &mut graph,
            5,
            &tensor_proto(&anonymous, &[inp, out], &transposed, ext),
        );
        nodes.push(matmul_node("x", &anonymous));
    }
    for (name, shape, data) in tensors.0.iter().filter(|(n, _, _)| !linear(n)) {
        put_bytes(
            &mut graph,
            5,
            &tensor_proto(&format!("model.{name}"), shape, data, None),
        );
    }
    // A shape constant (int64) that the import must skip.
    let mut constant = Vec::new();
    put_uint(&mut constant, 1, 1);
    put_uint(&mut constant, 2, 7);
    put_bytes(&mut constant, 8, b"model.shape_constant");
    put_bytes(&mut graph, 5, &constant);
    for node in &nodes {
        put_bytes(&mut graph, 1, node);
    }
    let mut onnx = Vec::new();
    put_uint(&mut onnx, 1, 8);
    put_bytes(&mut onnx, 7, &graph);

    let dir = std::env::temp_dir().join(format!("ark-early-exit-onnx-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("model.onnx"), &onnx).unwrap();
    std::fs::write(dir.join("weights.bin"), &external).unwrap();
    let out = dir.join("model.safetensors");
    ark_early_exit::onnx_to_safetensors(&config, &dir.join("model.onnx"), &out).unwrap();
    let converted = Model::from_parts(config.clone(), SafeTensors::open(&out).unwrap()).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    for n in [1, 9, 70] {
        assert_eq!(
            converted.logits(&ids(n)).unwrap(),
            model.logits(&ids(n)).unwrap()
        );
    }
}

#[test]
fn onnx_export_with_missing_linear_weights_is_rejected() {
    let (_, _, config) = tiny_model("mean");
    let mut graph = Vec::new();
    put_bytes(
        &mut graph,
        5,
        &tensor_proto(
            "onnx::MatMul_1",
            &[HIDDEN, 3 * HIDDEN],
            &vec![0.0; 3 * HIDDEN * HIDDEN],
            None,
        ),
    );
    put_bytes(&mut graph, 1, &matmul_node("x", "onnx::MatMul_1"));
    let mut onnx = Vec::new();
    put_bytes(&mut onnx, 7, &graph);
    let dir = std::env::temp_dir().join(format!("ark-early-exit-onnx-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("model.onnx"), &onnx).unwrap();
    let result = ark_early_exit::onnx_to_safetensors(
        &config,
        &dir.join("model.onnx"),
        &dir.join("out.safetensors"),
    );
    std::fs::remove_dir_all(&dir).ok();
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("anonymous MatMul weights"));
}
