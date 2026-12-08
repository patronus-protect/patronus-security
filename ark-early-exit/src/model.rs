//! ModernBERT / mmBERT forward pass in `f32` on the CPU, layer by layer, with exit heads.

use crate::config::{Config, Pooling};
use crate::exit::{ExitDecision, ExitHead};
use crate::weights::SafeTensors;
use crate::Error;
use std::path::Path;

/// Queries are processed in blocks of this many rows; a sliding-window block only looks at
/// the keys its window can reach.
const QUERY_BLOCK: usize = 64;
/// Below this many multiply-adds a matmul stays on one thread.
const PARALLEL_MIN_WORK: usize = 1 << 20;

struct Linear {
    /// Row-major `[out, inp]` as stored by PyTorch.
    weight: Vec<f32>,
    out: usize,
    inp: usize,
}

impl Linear {
    fn load(st: &SafeTensors, name: &str, out: usize, inp: usize) -> Result<Self, Error> {
        Ok(Self {
            weight: st.tensor(name, &[out, inp])?,
            out,
            inp,
        })
    }

    /// `y[n, out] = x[n, inp] · Wᵀ`; with `threads > 1` the output columns are split.
    fn forward(&self, x: &[f32], n: usize, y: &mut Vec<f32>, threads: usize) {
        y.clear();
        y.resize(n * self.out, 0.0);
        let parts = if n * self.out * self.inp < PARALLEL_MIN_WORK {
            1
        } else {
            threads.min(self.out / 32).max(1)
        };
        if parts == 1 {
            sgemm(
                n,
                self.inp,
                self.out,
                x,
                (self.inp, 1),
                &self.weight,
                (1, self.inp),
                y,
            );
            return;
        }
        let per = self.out.div_ceil(parts);
        let blocks: Vec<(usize, Vec<f32>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..self.out)
                .step_by(per)
                .map(|j0| {
                    let j1 = (j0 + per).min(self.out);
                    let weight = &self.weight[j0 * self.inp..j1 * self.inp];
                    scope.spawn(move || {
                        let mut block = vec![0.0f32; n * (j1 - j0)];
                        sgemm(
                            n,
                            self.inp,
                            j1 - j0,
                            x,
                            (self.inp, 1),
                            weight,
                            (1, self.inp),
                            &mut block,
                        );
                        (j0, block)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("matmul thread"))
                .collect()
        });
        for (j0, block) in blocks {
            let width = block.len() / n;
            for (row, chunk) in block.chunks_exact(width).enumerate() {
                y[row * self.out + j0..row * self.out + j0 + width].copy_from_slice(chunk);
            }
        }
    }
}

struct Layer {
    /// `None` for layer 0, whose attention norm is the identity.
    attn_norm: Option<Vec<f32>>,
    wqkv: Linear,
    wo: Linear,
    mlp_norm: Vec<f32>,
    wi: Linear,
    mlp_wo: Linear,
    global: bool,
}

/// A loaded encoder with its sequence-classification head.
pub struct Model {
    config: Config,
    weights: SafeTensors,
    embedding_offset: usize,
    vocab_size: usize,
    embedding_norm: Vec<f32>,
    layers: Vec<Layer>,
    final_norm: Vec<f32>,
    head_dense: Linear,
    head_norm: Vec<f32>,
    classifier: Linear,
    classifier_bias: Vec<f32>,
    threads: usize,
}

/// Result of one text: the class logits of the full model, or the decision of an exit head.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// An exit head decided after `layer` (1-based).
    Exited {
        layer: usize,
        decision: ExitDecision,
    },
    /// No exit fired; logits of the full classifier.
    Full { logits: Vec<f32> },
}

impl Model {
    /// Loads `config.json` and `model.safetensors` from a checkpoint directory.
    pub fn load(dir: &Path) -> Result<Self, Error> {
        let config = Config::from_file(&dir.join("config.json"))?;
        let weights = SafeTensors::open(&dir.join("model.safetensors"))?;
        Self::from_parts(config, weights)
    }

    pub fn from_parts(config: Config, st: SafeTensors) -> Result<Self, Error> {
        let h = config.hidden_size;
        let emb_name = "model.embeddings.tok_embeddings.weight";
        let vocab_size = match st.shape(emb_name) {
            Some([vocab, dim]) if *dim == h => *vocab,
            _ => return Err(Error::new(format!("{emb_name}: missing or wrong shape"))),
        };
        let embedding_offset = st.offset(emb_name, &[vocab_size, h])?;
        let mut layers = Vec::with_capacity(config.num_layers);
        for i in 0..config.num_layers {
            let p = format!("model.layers.{i}");
            let attn_norm = if st.has(&format!("{p}.attn_norm.weight")) {
                Some(st.tensor(&format!("{p}.attn_norm.weight"), &[h])?)
            } else if i == 0 {
                None
            } else {
                return Err(Error::new(format!("missing tensor {p}.attn_norm.weight")));
            };
            layers.push(Layer {
                attn_norm,
                wqkv: Linear::load(&st, &format!("{p}.attn.Wqkv.weight"), 3 * h, h)?,
                wo: Linear::load(&st, &format!("{p}.attn.Wo.weight"), h, h)?,
                mlp_norm: st.tensor(&format!("{p}.mlp_norm.weight"), &[h])?,
                wi: Linear::load(
                    &st,
                    &format!("{p}.mlp.Wi.weight"),
                    2 * config.intermediate_size,
                    h,
                )?,
                mlp_wo: Linear::load(
                    &st,
                    &format!("{p}.mlp.Wo.weight"),
                    h,
                    config.intermediate_size,
                )?,
                global: config.global_layers[i],
            });
        }
        let num_labels = match st.shape("classifier.weight") {
            Some([labels, dim]) if *dim == h => *labels,
            _ => return Err(Error::new("classifier.weight: missing or wrong shape")),
        };
        Ok(Self {
            embedding_norm: st.tensor("model.embeddings.norm.weight", &[h])?,
            final_norm: st.tensor("model.final_norm.weight", &[h])?,
            head_dense: Linear::load(&st, "head.dense.weight", h, h)?,
            head_norm: st.tensor("head.norm.weight", &[h])?,
            classifier: Linear::load(&st, "classifier.weight", num_labels, h)?,
            classifier_bias: st.tensor("classifier.bias", &[num_labels])?,
            layers,
            embedding_offset,
            vocab_size,
            weights: st,
            config,
            threads: 1,
        })
    }

    /// Worker threads for matmuls and attention heads (default 1).
    pub fn set_threads(&mut self, threads: usize) {
        self.threads = threads.max(1);
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Logits of the full model (no exit).
    pub fn logits(&self, ids: &[u32]) -> Result<Vec<f32>, Error> {
        match self.run(ids, &[])? {
            Outcome::Full { logits } => Ok(logits),
            Outcome::Exited { .. } => unreachable!("no exit heads given"),
        }
    }

    /// Runs the encoder layer by layer; after each layer that has a head in `heads` the head
    /// scores the pooled state and the text stops there when the head is confident enough.
    pub fn run(&self, ids: &[u32], heads: &[ExitHead]) -> Result<Outcome, Error> {
        for head in heads {
            head.check(&self.config)?;
        }
        let layers: Vec<usize> = heads.iter().map(|head| head.layer).collect();
        let mut exited = None;
        let full = self.encode(
            ids,
            &layers,
            |layer, pooled| {
                let decision = heads
                    .iter()
                    .filter(|head| head.layer == layer)
                    .find_map(|head| head.decide(pooled));
                exited = decision.map(|decision| Outcome::Exited { layer, decision });
                exited.is_none()
            },
            |states, n| self.classify(states, n),
        )?;
        Ok(exited.unwrap_or_else(|| Outcome::Full {
            logits: full.expect("the full pass runs when no exit fires"),
        }))
    }

    /// Pooled exit state after each of the given layers (1-based, in the given order), for
    /// fitting exit heads.
    pub fn pooled_states(&self, ids: &[u32], layers: &[usize]) -> Result<Vec<Vec<f32>>, Error> {
        let mut states = vec![Vec::new(); layers.len()];
        let last = layers.iter().copied().max().unwrap_or(0);
        if last > self.config.num_layers || layers.contains(&0) {
            return Err(Error::new("pooled_states: layer out of range"));
        }
        self.encode(
            ids,
            layers,
            |layer, pooled| {
                for (state, _) in states.iter_mut().zip(layers).filter(|(_, &l)| l == layer) {
                    *state = pooled.to_vec();
                }
                layer < last
            },
            |_, _| (),
        )?;
        Ok(states)
    }

    /// Shared forward pass. `on_exit(layer, pooled)` runs after every layer listed in
    /// `exit_layers` and returns `false` to stop; `finish` runs only if no stop happened.
    fn encode<T>(
        &self,
        ids: &[u32],
        exit_layers: &[usize],
        mut on_exit: impl FnMut(usize, &[f32]) -> bool,
        finish: impl FnOnce(&[f32], usize) -> T,
    ) -> Result<Option<T>, Error> {
        let n = ids.len();
        if n == 0 {
            return Err(Error::new("empty input"));
        }
        let cfg = &self.config;
        let h = cfg.hidden_size;
        let mut x = vec![0.0f32; n * h];
        for (row, &id) in x.chunks_exact_mut(h).zip(ids) {
            let id = id as usize;
            if id >= self.vocab_size {
                return Err(Error::new(format!("token id {id} out of vocabulary")));
            }
            self.weights
                .read_row(self.embedding_offset + id * h * 4, h, row);
        }
        layer_norm_rows(&mut x, h, &self.embedding_norm, cfg.norm_eps);

        let rope_global = Rope::new(n, cfg.head_dim(), cfg.global_rope_theta);
        let rope_local = if cfg.local_rope_theta == cfg.global_rope_theta {
            None
        } else {
            Some(Rope::new(n, cfg.head_dim(), cfg.local_rope_theta))
        };
        let mut scratch = Scratch::default();
        let mut pooled = vec![0.0f32; h];
        for (i, layer) in self.layers.iter().enumerate() {
            let rope = if layer.global {
                &rope_global
            } else {
                rope_local.as_ref().unwrap_or(&rope_global)
            };
            self.layer_forward(layer, &mut x, n, rope, &mut scratch);
            let one_based = i + 1;
            if exit_layers.contains(&one_based) {
                self.exit_pool(&x, n, &mut pooled, &mut scratch.normed);
                if !on_exit(one_based, &pooled) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(finish(&x, n)))
    }

    /// Exit state: token states through the final norm, then mean (or CLS) pooled.
    fn exit_pool(&self, x: &[f32], n: usize, pooled: &mut [f32], normed: &mut Vec<f32>) {
        normed.clear();
        normed.extend_from_slice(x);
        layer_norm_rows(
            normed,
            self.config.hidden_size,
            &self.final_norm,
            self.config.norm_eps,
        );
        pool(normed, n, self.config.pooling, pooled);
    }

    fn classify(&self, x: &[f32], n: usize) -> Vec<f32> {
        let h = self.config.hidden_size;
        let mut normed = x.to_vec();
        layer_norm_rows(&mut normed, h, &self.final_norm, self.config.norm_eps);
        let mut pooled = vec![0.0f32; h];
        pool(&normed, n, self.config.pooling, &mut pooled);
        let mut dense = Vec::new();
        self.head_dense
            .forward(&pooled, 1, &mut dense, self.threads);
        dense.iter_mut().for_each(|v| *v = gelu(*v));
        layer_norm_rows(&mut dense, h, &self.head_norm, self.config.norm_eps);
        let mut logits = Vec::new();
        self.classifier
            .forward(&dense, 1, &mut logits, self.threads);
        for (logit, bias) in logits.iter_mut().zip(&self.classifier_bias) {
            *logit += bias;
        }
        logits
    }

    fn layer_forward(&self, layer: &Layer, x: &mut [f32], n: usize, rope: &Rope, s: &mut Scratch) {
        let cfg = &self.config;
        let h = cfg.hidden_size;
        // Attention block.
        s.normed.clear();
        s.normed.extend_from_slice(x);
        if let Some(norm) = &layer.attn_norm {
            layer_norm_rows(&mut s.normed, h, norm, cfg.norm_eps);
        }
        layer.wqkv.forward(&s.normed, n, &mut s.qkv, self.threads);
        let half_window = if layer.global {
            n
        } else {
            cfg.local_attention / 2
        };
        attention(
            &s.qkv,
            n,
            cfg.num_heads,
            cfg.head_dim(),
            rope,
            half_window,
            self.threads,
            &mut s.context,
        );
        layer.wo.forward(&s.context, n, &mut s.out, self.threads);
        x.iter_mut().zip(&s.out).for_each(|(a, b)| *a += b);
        // Gated GELU MLP block.
        s.normed.clear();
        s.normed.extend_from_slice(x);
        layer_norm_rows(&mut s.normed, h, &layer.mlp_norm, cfg.norm_eps);
        layer.wi.forward(&s.normed, n, &mut s.inter, self.threads);
        let m = cfg.intermediate_size;
        s.gated.clear();
        s.gated.reserve(n * m);
        for row in s.inter.chunks_exact(2 * m) {
            let (input, gate) = row.split_at(m);
            s.gated
                .extend(input.iter().zip(gate).map(|(a, g)| gelu(*a) * g));
        }
        layer.mlp_wo.forward(&s.gated, n, &mut s.out, self.threads);
        x.iter_mut().zip(&s.out).for_each(|(a, b)| *a += b);
    }
}

#[derive(Default)]
struct Scratch {
    normed: Vec<f32>,
    qkv: Vec<f32>,
    context: Vec<f32>,
    out: Vec<f32>,
    inter: Vec<f32>,
    gated: Vec<f32>,
}

/// Rotary tables `[n, head_dim / 2]`, computed like the PyTorch reference (f32 inverse
/// frequencies and angles).
struct Rope {
    cos: Vec<f32>,
    sin: Vec<f32>,
    half: usize,
}

impl Rope {
    fn new(n: usize, head_dim: usize, theta: f32) -> Self {
        let half = head_dim / 2;
        let inv: Vec<f32> = (0..half)
            .map(|i| 1.0 / theta.powf((2 * i) as f32 / head_dim as f32))
            .collect();
        let mut cos = Vec::with_capacity(n * half);
        let mut sin = Vec::with_capacity(n * half);
        for pos in 0..n {
            for &f in &inv {
                let angle = f64::from(pos as f32 * f);
                cos.push(angle.cos() as f32);
                sin.push(angle.sin() as f32);
            }
        }
        Self { cos, sin, half }
    }

    /// Rotates one head vector at position `pos` in place (`rotate_half` convention).
    fn apply(&self, v: &mut [f32], pos: usize) {
        let base = pos * self.half;
        for i in 0..self.half {
            let (c, s) = (self.cos[base + i], self.sin[base + i]);
            let (a, b) = (v[i], v[i + self.half]);
            v[i] = a * c - b * s;
            v[i + self.half] = b * c + a * s;
        }
    }
}

/// Multi-head attention into `context` `[n, heads · hd]`; a query at `i` sees keys at
/// `|i - j| <= half_window`. With `threads > 1` the heads run in parallel.
#[allow(clippy::too_many_arguments)]
fn attention(
    qkv: &[f32],
    n: usize,
    heads: usize,
    hd: usize,
    rope: &Rope,
    half_window: usize,
    threads: usize,
    context: &mut Vec<f32>,
) {
    let h = heads * hd;
    context.clear();
    context.resize(n * h, 0.0);
    let threads = if n < QUERY_BLOCK {
        1
    } else {
        threads.min(heads).max(1)
    };
    let outputs: Vec<(usize, Vec<f32>)> = if threads == 1 {
        (0..heads)
            .map(|head| {
                (
                    head,
                    attend_head(qkv, n, heads, hd, head, rope, half_window),
                )
            })
            .collect()
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|t| {
                    scope.spawn(move || {
                        (t..heads)
                            .step_by(threads)
                            .map(|head| {
                                (
                                    head,
                                    attend_head(qkv, n, heads, hd, head, rope, half_window),
                                )
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("attention thread"))
                .collect()
        })
    };
    for (head, out) in outputs {
        for (row, chunk) in out.chunks_exact(hd).enumerate() {
            context[row * h + head * hd..row * h + (head + 1) * hd].copy_from_slice(chunk);
        }
    }
}

/// One attention head; returns its output `[n, hd]`.
fn attend_head(
    qkv: &[f32],
    n: usize,
    heads: usize,
    hd: usize,
    head: usize,
    rope: &Rope,
    half_window: usize,
) -> Vec<f32> {
    let h = heads * hd;
    let scale = 1.0 / (hd as f32).sqrt();
    let take = |part: usize| -> Vec<f32> {
        qkv.chunks_exact(3 * h)
            .flat_map(|row| &row[part * h + head * hd..part * h + (head + 1) * hd])
            .copied()
            .collect()
    };
    let (mut q, mut k, v) = (take(0), take(1), take(2));
    for pos in 0..n {
        rope.apply(&mut q[pos * hd..(pos + 1) * hd], pos);
        rope.apply(&mut k[pos * hd..(pos + 1) * hd], pos);
    }
    let mut out = vec![0.0f32; n * hd];
    let mut scores = Vec::new();
    for q0 in (0..n).step_by(QUERY_BLOCK) {
        let q1 = (q0 + QUERY_BLOCK).min(n);
        let k0 = q0.saturating_sub(half_window);
        let k1 = (q1 - 1)
            .saturating_add(half_window)
            .saturating_add(1)
            .min(n);
        let (rows, cols) = (q1 - q0, k1 - k0);
        scores.clear();
        scores.resize(rows * cols, 0.0);
        sgemm(
            rows,
            hd,
            cols,
            &q[q0 * hd..q1 * hd],
            (hd, 1),
            &k[k0 * hd..k1 * hd],
            (1, hd),
            &mut scores,
        );
        for (r, row) in scores.chunks_exact_mut(cols).enumerate() {
            let i = q0 + r;
            let mut max = f32::NEG_INFINITY;
            for (c, value) in row.iter_mut().enumerate() {
                if (k0 + c).abs_diff(i) > half_window {
                    *value = f32::NEG_INFINITY;
                } else {
                    *value *= scale;
                    max = max.max(*value);
                }
            }
            let mut sum = 0.0f32;
            for value in row.iter_mut() {
                *value = (*value - max).exp();
                sum += *value;
            }
            row.iter_mut().for_each(|value| *value /= sum);
        }
        sgemm(
            rows,
            cols,
            hd,
            &scores,
            (cols, 1),
            &v[k0 * hd..k1 * hd],
            (hd, 1),
            &mut out[q0 * hd..q1 * hd],
        );
    }
    out
}

/// `c[m, n] = a[m, k] · b[k, n]` with explicit (row, column) strides for `a` and `b`.
#[allow(clippy::too_many_arguments)]
fn sgemm(
    m: usize,
    k: usize,
    n: usize,
    a: &[f32],
    sa: (usize, usize),
    b: &[f32],
    sb: (usize, usize),
    c: &mut [f32],
) {
    debug_assert!(c.len() >= m * n);
    // SAFETY: the callers size `a`, `b` and `c` for these shapes and strides.
    unsafe {
        matrixmultiply::sgemm(
            m,
            k,
            n,
            1.0,
            a.as_ptr(),
            sa.0 as isize,
            sa.1 as isize,
            b.as_ptr(),
            sb.0 as isize,
            sb.1 as isize,
            0.0,
            c.as_mut_ptr(),
            n as isize,
            1,
        );
    }
}

/// Bias-free LayerNorm over each row of width `h`.
pub(crate) fn layer_norm_rows(x: &mut [f32], h: usize, weight: &[f32], eps: f32) {
    for row in x.chunks_exact_mut(h) {
        let mean = row.iter().map(|&v| f64::from(v)).sum::<f64>() / h as f64;
        let var = row
            .iter()
            .map(|&v| (f64::from(v) - mean).powi(2))
            .sum::<f64>()
            / h as f64;
        let inv = 1.0 / (var + f64::from(eps)).sqrt();
        for (v, w) in row.iter_mut().zip(weight) {
            *v = ((f64::from(*v) - mean) * inv) as f32 * w;
        }
    }
}

fn pool(x: &[f32], n: usize, pooling: Pooling, out: &mut [f32]) {
    let h = out.len();
    match pooling {
        Pooling::Cls => out.copy_from_slice(&x[..h]),
        Pooling::Mean => {
            out.iter_mut().for_each(|v| *v = 0.0);
            for row in x.chunks_exact(h) {
                out.iter_mut().zip(row).for_each(|(o, v)| *o += v);
            }
            out.iter_mut().for_each(|v| *v /= n as f32);
        }
    }
}

/// Exact GELU, `x · Φ(x)`.
pub(crate) fn gelu(x: f32) -> f32 {
    let x = f64::from(x);
    (0.5 * x * (1.0 + erf(x / std::f64::consts::SQRT_2))) as f32
}

/// `erf` via the Chebyshev fit of `erfc` (fractional error below 1.2e-7).
fn erf(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let poly = -z * z - 1.265_512_23
        + t * (1.000_023_68
            + t * (0.374_091_96
                + t * (0.096_784_18
                    + t * (-0.186_288_06
                        + t * (0.278_868_07
                            + t * (-1.135_203_98
                                + t * (1.488_515_87 + t * (-0.822_152_23 + t * 0.170_872_77))))))));
    let erfc = t * poly.exp();
    if x >= 0.0 {
        1.0 - erfc
    } else {
        erfc - 1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gelu_matches_reference_values() {
        // Φ-based GELU reference values.
        for (x, want) in [
            (0.0f32, 0.0f32),
            (1.0, 0.841_344_7),
            (-1.0, -0.158_655_25),
            (3.0, 2.995_95),
        ] {
            assert!((gelu(x) - want).abs() < 1e-5, "gelu({x}) = {}", gelu(x));
        }
    }

    #[test]
    fn layer_norm_normalises_rows() {
        let mut x = vec![1.0, 2.0, 3.0, 4.0];
        layer_norm_rows(&mut x, 4, &[1.0; 4], 0.0);
        let mean: f32 = x.iter().sum::<f32>() / 4.0;
        let var: f32 = x.iter().map(|v| v * v).sum::<f32>() / 4.0;
        assert!(mean.abs() < 1e-6 && (var - 1.0).abs() < 1e-5);
    }

    #[test]
    fn rope_at_position_zero_is_identity_and_preserves_norm() {
        let rope = Rope::new(4, 8, 10_000.0);
        let orig: Vec<f32> = (0..8).map(|i| i as f32 * 0.3 - 1.0).collect();
        let mut v = orig.clone();
        rope.apply(&mut v, 0);
        assert_eq!(v, orig);
        rope.apply(&mut v, 3);
        let norm = |v: &[f32]| v.iter().map(|a| a * a).sum::<f32>();
        assert!((norm(&v) - norm(&orig)).abs() < 1e-4);
    }
}
