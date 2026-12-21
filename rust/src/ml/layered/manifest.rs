// SPDX-License-Identifier: AGPL-3.0-only
//! The NTDB package contract `layered_exit_v2`
//! (`research/architecture/detection-layers.md`): an exit graph at exit layers of
//! an L3 model, each with a Benefit/Harm promoter that decides per chunk whether
//! the chunk exits there or continues deeper.
//!
//! - A chunk is one window of the L3 model, cut by the model itself; the
//!   package has no chunk size of its own.
//! - The task has two labels (the first the no-risk class). Each exit layer has
//!   one exit graph in ONNX ([`ExitGraphManifest`]): it reads the chunk's token
//!   states and attention mask and gives `z` (the attack score against benign)
//!   and the `hidden` the promoter reads. Each exit also has one Benefit/Harm
//!   promoter in ONNX, and every exit after the first a probe (ONNX) on the
//!   masked mean of the token states, whose output feeds the promoters of that
//!   and later exits.
//! - The first exit is at layer 0, the token embeddings.
//! - The promoter continues a chunk when its score is at least the exit's
//!   threshold for the operating point; the document decision compares the
//!   pooled chunk results with the document threshold of the same operating
//!   point. Pooling is the L3 model's own (its model card), not the package's.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::ml::ntdb_executor::manifest::{finite_json, TaskManifest};
use crate::ml::ntdb_executor::{ntdb_error, NtdbResult};

/// The `runtime_contract` of a layered-exit package.
pub const LAYERED_EXIT_CONTRACT: &str = "layered_exit_v2";
/// The manifest version of a [`LAYERED_EXIT_CONTRACT`] package.
const LAYERED_EXIT_VERSION: u32 = 7;
/// What every layered-exit contract starts with: a package of an earlier one is refused by
/// name instead of being read as another kind of NTDB package.
const LAYERED_EXIT_FAMILY: &str = "layered_exit_";

/// The inputs and outputs of every exit graph, in this order.
pub const EXIT_GRAPH_INPUTS: [&str; 2] = ["token_states", "attention_mask"];
pub const EXIT_GRAPH_OUTPUTS: [&str; 3] = ["z", "hidden", "bag"];
/// What every promoter reads (`promoter_hidden`): the exit graph's `hidden`, for each label.
pub const PROMOTER_HIDDEN: &str = "hidden, for every label";
/// The state the exit graph pools into `hidden` (`promoter_state`).
pub const PROMOTER_STATE: &str = "masked mean of the token states";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LayeredExitManifest {
    pub format: String,
    pub version: u32,
    pub runtime_contract: String,
    #[serde(default)]
    pub name: Option<String>,
    pub task: TaskManifest,
    /// The L3 model the exit graphs read: any encoder, not only Wolf.
    pub l3_model: L3ModelBinding,
    /// How the promoter reads an exit graph.
    pub exit_graph: ExitGraphManifest,
    /// In ascending layer order.
    pub exits: Vec<ExitLayerManifest>,
    pub document: DocumentDecisionManifest,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct L3ModelBinding {
    /// The model's id, as its asset spec names it.
    pub id: String,
    /// The model's encoder layers; an exit layer is below this.
    pub layers: usize,
}

/// The exit graphs' interface, the same at every exit. The package states it and Ark checks it:
/// Ark feeds [`EXIT_GRAPH_INPUTS`], reads `z` and `hidden`, and gives the promoter of each label
/// that `hidden` with the logits `[0, -z]` for the first label and `[0, z]` for the second.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExitGraphManifest {
    /// The token positions per block the graph scores; it pads the positions to whole blocks.
    pub block: usize,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub promoter_hidden: String,
    /// Per label, its logits.
    pub promoter_logits: BTreeMap<String, String>,
    pub promoter_state: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExitLayerManifest {
    /// Encoder layer after which the exit graph reads the chunk (0 = the embeddings).
    pub layer: usize,
    /// The exit graph.
    pub exit: String,
    /// The probe of this exit; absent at the first exit, present at every later one.
    #[serde(default)]
    pub probe: Option<String>,
    /// The Benefit/Harm promoter.
    pub promoter: String,
    /// Per operating point: a chunk continues when the promoter's score is at least this.
    pub thresholds: BTreeMap<String, f64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentDecisionManifest {
    /// Per operating point, the same names as every exit's thresholds.
    pub thresholds: BTreeMap<String, f64>,
}

/// The validated layered-exit manifest in `json`, or `None` for a package of another contract.
/// A package of an earlier layered-exit contract is refused.
pub fn layered_manifest(json: &str) -> NtdbResult<Option<LayeredExitManifest>> {
    #[derive(Deserialize)]
    struct Contract {
        runtime_contract: String,
    }
    // Older packages (any other contract) may hold non-finite numbers.
    let contract: Contract = serde_json::from_str(&finite_json(json))
        .map_err(|err| ntdb_error(format!("failed to parse NTDB manifest: {err}")))?;
    if !contract.runtime_contract.starts_with(LAYERED_EXIT_FAMILY) {
        return Ok(None);
    }
    let manifest = LayeredExitManifest::parse(json)?;
    manifest.validate()?;
    Ok(Some(manifest))
}

impl LayeredExitManifest {
    pub fn parse(json: &str) -> NtdbResult<Self> {
        #[derive(Deserialize)]
        struct Contract {
            runtime_contract: String,
        }
        // The contract first, so a package of another one is named as such rather than
        // failing on the fields it lacks.
        if let Ok(Contract { runtime_contract }) = serde_json::from_str(json) {
            if runtime_contract != LAYERED_EXIT_CONTRACT {
                return Err(unsupported_contract(&runtime_contract));
            }
        }
        serde_json::from_str(json)
            .map_err(|err| ntdb_error(format!("failed to parse layered NTDB manifest: {err}")))
    }

    /// The package's checks beyond its contract, which [`Self::parse`] checks.
    pub fn validate(&self) -> NtdbResult<()> {
        if self.format != "ntdb_model_package" || self.version != LAYERED_EXIT_VERSION {
            return Err(ntdb_error(format!(
                "layered NTDB packages are ntdb_model_package v{LAYERED_EXIT_VERSION}, got {} v{}",
                self.format, self.version
            )));
        }
        let labels = &self.task.labels;
        if labels.len() != 2 {
            return Err(ntdb_error(format!(
                "a layered NTDB package has two labels, got {}",
                labels.len()
            )));
        }
        self.validate_exit_graph()?;
        if self.l3_model.id.trim().is_empty() {
            return Err(ntdb_error("a layered NTDB package names its L3 model"));
        }
        match self.exits.first() {
            None => return Err(ntdb_error("a layered NTDB package has at least one exit")),
            Some(first) if first.layer != 0 => {
                return Err(ntdb_error(format!(
                    "a layered NTDB package's first exit is at layer 0, not {}",
                    first.layer
                )))
            }
            Some(_) => {}
        }
        validate_thresholds(&self.document.thresholds, "document")?;
        let mut previous: Option<usize> = None;
        for (index, exit) in self.exits.iter().enumerate() {
            let name = format!("exit at layer {}", exit.layer);
            if previous.is_some_and(|layer| exit.layer <= layer) {
                return Err(ntdb_error(
                    "layered NTDB exits must be in ascending layer order",
                ));
            }
            previous = Some(exit.layer);
            if exit.layer >= self.l3_model.layers {
                return Err(ntdb_error(format!(
                    "{name}: the L3 model has only {} layers",
                    self.l3_model.layers
                )));
            }
            if exit.probe.is_some() != (index > 0) {
                return Err(ntdb_error(format!(
                    "{name}: every exit but the first has a probe"
                )));
            }
            validate_thresholds(&exit.thresholds, &name)?;
            if !exit.thresholds.keys().eq(self.document.thresholds.keys()) {
                return Err(ntdb_error(format!(
                    "{name}: operating points differ from the document's"
                )));
            }
        }
        Ok(())
    }

    /// The exit graphs' interface is the one Ark runs ([`ExitGraphManifest`]).
    fn validate_exit_graph(&self) -> NtdbResult<()> {
        let graph = &self.exit_graph;
        let labels = &self.task.labels;
        let logits = |label: &String| graph.promoter_logits.get(label).map(String::as_str);
        if graph.block == 0
            || !graph.inputs.iter().eq(EXIT_GRAPH_INPUTS.iter())
            || !graph.outputs.iter().eq(EXIT_GRAPH_OUTPUTS.iter())
            || graph.promoter_logits.len() != 2
            || logits(&labels[0]) != Some("[0, -z]")
            || logits(&labels[1]) != Some("[0, z]")
            || graph.promoter_hidden != PROMOTER_HIDDEN
            || graph.promoter_state != PROMOTER_STATE
        {
            return Err(ntdb_error(format!(
                "the layered NTDB package's exit graphs are not the ones Ark runs: blocks of \
                 positions, inputs {EXIT_GRAPH_INPUTS:?}, outputs {EXIT_GRAPH_OUTPUTS:?}, logits \
                 [0, -z] for {} and [0, z] for {}, promoters reading \"{PROMOTER_HIDDEN}\" of \
                 \"{PROMOTER_STATE}\"",
                labels[0], labels[1]
            )));
        }
        Ok(())
    }

    /// The package's model files, relative to the package directory.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.exits
            .iter()
            .flat_map(|exit| {
                std::iter::once(&exit.exit)
                    .chain(exit.probe.iter())
                    .chain(std::iter::once(&exit.promoter))
            })
            .map(String::as_str)
    }

    /// The exit layers, in ascending order.
    pub fn exit_layers(&self) -> Vec<usize> {
        self.exits.iter().map(|exit| exit.layer).collect()
    }

    /// Fails unless the package, whose exit graphs read token states of `width` values, fits the
    /// loaded L3 model of shape `model`: the same encoder layers (every exit lies below
    /// `l3_model.layers`, [`Self::validate`]) and the same hidden width. Only the shape counts,
    /// not the model's name: a package made for another model of this shape loads.
    pub fn check_fits(&self, width: usize, model: ModelShape) -> NtdbResult<()> {
        let package = ModelShape {
            layers: self.l3_model.layers,
            hidden_size: width,
        };
        if package != model {
            return Err(ntdb_error(format!(
                "the layered NTDB package {} does not fit the loaded L3 model: the package \
                 expects {} layers and hidden width {}, the model has {} layers and hidden \
                 width {}",
                self.name.as_deref().unwrap_or(&self.l3_model.id),
                package.layers,
                package.hidden_size,
                model.layers,
                model.hidden_size
            )));
        }
        Ok(())
    }
}

/// The shape of an L3 model that a layered-exit package must fit
/// ([`LayeredExitManifest::check_fits`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelShape {
    /// The encoder layers.
    pub layers: usize,
    /// The width of the hidden state, which the exit graphs read.
    pub hidden_size: usize,
}

/// The error for a layered-exit package of a contract Ark does not run, such as an earlier one.
fn unsupported_contract(contract: &str) -> Box<dyn std::error::Error + Send + Sync> {
    ntdb_error(format!(
        "the layered NTDB package contract {contract} is not supported: Ark runs \
         {LAYERED_EXIT_CONTRACT} packages (ntdb_model_package v{LAYERED_EXIT_VERSION}); use the \
         package release for this Ark version"
    ))
}

fn validate_thresholds(thresholds: &BTreeMap<String, f64>, owner: &str) -> NtdbResult<()> {
    if thresholds.is_empty() {
        return Err(ntdb_error(format!("{owner}: no operating points")));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/ntdb_layered_exit.json");

    fn edited(edit: impl FnOnce(&mut serde_json::Value)) -> NtdbResult<LayeredExitManifest> {
        let mut value: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        edit(&mut value);
        let manifest = LayeredExitManifest::parse(&value.to_string())?;
        manifest.validate()?;
        Ok(manifest)
    }

    #[test]
    fn an_older_manifest_with_non_finite_numbers_is_not_layered() {
        // The pinned Lion manifest writes `Infinity`; it must stay an older
        // package instead of failing the warmup.
        let json = r#"{"runtime_contract": "ntdb-v4", "threshold": Infinity, "floor": -Infinity}"#;
        assert!(layered_manifest(json).unwrap().is_none());
    }

    #[test]
    fn the_fixture_is_valid_and_lists_every_model_file() {
        let manifest = edited(|_| {}).unwrap();
        let files: Vec<&str> = manifest.files().collect();
        assert_eq!(files.len(), 4 + 3 + 4);
        assert_eq!(manifest.exit_layers(), [0, 4, 10, 16]);
        assert_eq!(files[0], "exit_00/exit.onnx");
        assert!(files.contains(&"exit_04/probe.onnx"));
        assert!(files.contains(&"exit_16/promoter.onnx"));
        assert!(!files.iter().any(|file| file.starts_with("exit_00/probe")));
    }

    /// A package of an earlier layered-exit contract (v1, with one head per label) or of an
    /// unknown one is refused by name, not read as another kind of NTDB package.
    #[test]
    fn an_unknown_layered_contract_is_refused_by_name() {
        for contract in ["layered_exit_v1", "layered_exit_v3"] {
            let mut value: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
            value["runtime_contract"] = contract.into();
            let error = layered_manifest(&value.to_string())
                .unwrap_err()
                .to_string();
            assert!(
                error.starts_with(&format!(
                    "the layered NTDB package contract {contract} is not supported: Ark runs \
                     layered_exit_v2 packages"
                )),
                "{error}"
            );
        }
        let v1 = r#"{"runtime_contract": "layered_exit_v1", "exits": [{"heads": []}]}"#;
        assert!(LayeredExitManifest::parse(v1)
            .unwrap_err()
            .to_string()
            .contains("layered_exit_v1 is not supported"));
        assert!(layered_manifest(FIXTURE).unwrap().is_some());
    }

    type Edit = fn(&mut serde_json::Value);

    #[test]
    fn broken_packages_are_refused() {
        let cases: [(&str, Edit); 19] = [
            ("segments listed", |v| {
                v["l3_model"]["segments"] = serde_json::json!(["segments/segments.json"])
            }),
            ("contract", |v| {
                v["runtime_contract"] = "raw_text_to_joint_v3_chunk_promoter_union_v1".into()
            }),
            ("version", |v| v["version"] = 6.into()),
            ("one label", |v| {
                v["task"]["labels"] = serde_json::json!(["attack"])
            }),
            ("three labels", |v| {
                v["task"]["labels"] = serde_json::json!(["benign", "attack", "other"])
            }),
            ("v1 heads", |v| {
                v["exits"][0]["heads"] = serde_json::json!(["exit_00/head_benign.onnx"])
            }),
            ("exit graph inputs", |v| {
                v["exit_graph"]["inputs"] = serde_json::json!(["raw"])
            }),
            ("exit graph without z", |v| {
                v["exit_graph"]["outputs"] = serde_json::json!(["logits", "hidden", "bag"])
            }),
            (
                "logits swapped",
                |v| {
                    v["exit_graph"]["promoter_logits"] =
                        serde_json::json!({"benign": "[0, z]", "attack": "[0, -z]"})
                },
            ),
            ("promoters read another state", |v| {
                v["exit_graph"]["promoter_state"] = "CLS token".into()
            }),
            ("promoters read another output", |v| {
                v["exit_graph"]["promoter_hidden"] = "bag, for every label".into()
            }),
            ("no blocks", |v| v["exit_graph"]["block"] = 0.into()),
            ("no exits", |v| v["exits"] = serde_json::json!([])),
            ("first exit not at layer 0", |v| {
                v["exits"][0]["layer"] = 2.into()
            }),
            ("order", |v| v["exits"][1]["layer"] = 0.into()),
            ("too deep", |v| v["exits"][3]["layer"] = 22.into()),
            ("probe at the first exit", |v| {
                v["exits"][0]["probe"] = "exit_00/probe.onnx".into()
            }),
            ("probe missing later", |v| {
                v["exits"][2].as_object_mut().unwrap().remove("probe");
            }),
            ("operating points", |v| {
                v["exits"][1]["thresholds"]["other"] = 0.5.into()
            }),
        ];
        for (name, edit) in cases {
            assert!(edited(edit).is_err(), "{name} must be refused");
        }
        assert!(
            edited(|v| v["chunk_size"] = 256.into()).is_err(),
            "unknown field"
        );
        // JSON has no NaN; a missing document threshold set is refused too.
        assert!(edited(|v| v["document"]["thresholds"] = serde_json::json!({})).is_err());
    }

    /// A package fits a model of its layers and width, whatever the model's name; another layer
    /// count or width is refused with both shapes in the message.
    #[test]
    fn a_package_fits_only_a_model_of_its_shape() {
        let manifest = edited(|_| {}).unwrap();
        let shape = |layers, hidden_size| ModelShape {
            layers,
            hidden_size,
        };
        manifest.check_fits(384, shape(22, 384)).unwrap();
        let layers = manifest.check_fits(384, shape(12, 384)).unwrap_err();
        assert_eq!(
            layers.to_string(),
            "the layered NTDB package test-layered-exit does not fit the loaded L3 model: the \
             package expects 22 layers and hidden width 384, the model has 12 layers and hidden \
             width 384"
        );
        let width = manifest.check_fits(384, shape(22, 768)).unwrap_err();
        assert!(
            width
                .to_string()
                .ends_with("expects 22 layers and hidden width 384, the model has 22 layers and hidden width 768"),
            "{width}"
        );
    }
}
