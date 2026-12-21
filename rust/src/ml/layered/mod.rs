// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit path: an NTDB package of exit graphs and promoters at exits inside the L3
//! model's one pass. The L3 model is cut at the exits in memory (`cut`) and runs as segments
//! (`encoder`); the package's manifest (`manifest`) and its Benefit/Harm promoter
//! (`promoter`) decide per chunk where it leaves; `engine` runs a document, its L3 in process or
//! on Triton (`remote`, the engine as one graph: `cut::engine_graph`). The older NTDB
//! path (joint v3, chunk promoter union) stays in [`crate::ml::ntdb_executor`].
pub mod cut;
#[cfg(feature = "l3-early-exit")]
pub mod encoder;
#[cfg(feature = "l3-early-exit")]
pub mod engine;
pub mod manifest;
pub mod promoter;
#[cfg(feature = "l3-early-exit")]
pub mod remote;

/// The layer type of the answer of Ark's L2 on a layered-exit package (exit 0), and the source
/// of the escalation it hands to L3.
pub const LAYERED_L2_LAYER: &str = "layered_exit_l2";
