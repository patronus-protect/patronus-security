// SPDX-License-Identifier: AGPL-3.0-only
//! The NTDB package contract `layered_exit_v1`
//! (`research/architecture/detection-layers.md`): NTDB heads at exit layers of
//! an L3 model, each with a Benefit/Harm promoter that decides per chunk whether
//! the chunk exits there or continues deeper.
//!
//! - A chunk is one window of the L3 model, cut by the model itself; the
//!   package has no chunk size of its own.
//! - Each exit layer has one head per task label (one vs. rest), each a plain
//!   MLP in ONNX, and one Benefit/Harm promoter in ONNX. Every exit after the
//!   first also has a probe (ONNX) whose output feeds the promoters of that and
//!   later exits.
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
pub const LAYERED_EXIT_CONTRACT: &str = "layered_exit_v1";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LayeredExitManifest {
    pub format: String,
    pub version: u32,
    pub runtime_contract: String,
    #[serde(default)]
    pub name: Option<String>,
    pub task: TaskManifest,
    /// The L3 model the heads read: any encoder, not only Wolf.
    pub l3_model: L3ModelBinding,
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

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExitLayerManifest {
    /// Encoder layer after which the heads read the chunk (0 = the embeddings).
    pub layer: usize,
    /// One MLP per task label, in the order of `task.labels`.
    pub heads: Vec<String>,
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
pub fn layered_manifest(json: &str) -> NtdbResult<Option<LayeredExitManifest>> {
    #[derive(Deserialize)]
    struct Contract {
        runtime_contract: String,
    }
    // Older packages (any other contract) may hold non-finite numbers.
    let contract: Contract = serde_json::from_str(&finite_json(json))
        .map_err(|err| ntdb_error(format!("failed to parse NTDB manifest: {err}")))?;
    if contract.runtime_contract != LAYERED_EXIT_CONTRACT {
        return Ok(None);
    }
    let manifest = LayeredExitManifest::parse(json)?;
    manifest.validate()?;
    Ok(Some(manifest))
}

impl LayeredExitManifest {
    pub fn parse(json: &str) -> NtdbResult<Self> {
        serde_json::from_str(json)
            .map_err(|err| ntdb_error(format!("failed to parse layered NTDB manifest: {err}")))
    }

    pub fn validate(&self) -> NtdbResult<()> {
        if self.format != "ntdb_model_package" || self.version != 6 {
            return Err(ntdb_error(format!(
                "layered NTDB packages are ntdb_model_package v6, got {} v{}",
                self.format, self.version
            )));
        }
        if self.runtime_contract != LAYERED_EXIT_CONTRACT {
            return Err(ntdb_error(format!(
                "not a layered NTDB package: {}",
                self.runtime_contract
            )));
        }
        if self.task.labels.len() < 2 {
            return Err(ntdb_error(
                "a layered NTDB package needs at least two labels",
            ));
        }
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
            if exit.heads.len() != self.task.labels.len() {
                return Err(ntdb_error(format!(
                    "{name}: one head per label ({}), got {}",
                    self.task.labels.len(),
                    exit.heads.len()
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

    /// The package's model files, relative to the package directory.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.exits
            .iter()
            .flat_map(|exit| {
                exit.heads
                    .iter()
                    .chain(exit.probe.iter())
                    .chain(std::iter::once(&exit.promoter))
            })
            .map(String::as_str)
    }

    /// The exit layers, in ascending order.
    pub fn exit_layers(&self) -> Vec<usize> {
        self.exits.iter().map(|exit| exit.layer).collect()
    }

    /// Fails unless the package, whose heads read pooled states of `width` values, fits the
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
    /// The width of the hidden state, which the heads read pooled.
    pub hidden_size: usize,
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
        assert_eq!(files.len(), 4 * 2 + 3 + 4);
        assert_eq!(manifest.exit_layers(), [0, 4, 10, 16]);
        assert_eq!(files[0], "exit_00/head_benign.onnx");
        assert!(files.contains(&"exit_04/probe.onnx"));
        assert!(files.contains(&"exit_16/promoter.onnx"));
        assert!(!files.iter().any(|file| file.starts_with("exit_00/probe")));
    }

    type Edit = fn(&mut serde_json::Value);

    #[test]
    fn broken_packages_are_refused() {
        let cases: [(&str, Edit); 13] = [
            ("segments listed", |v| {
                v["l3_model"]["segments"] = serde_json::json!(["segments/segments.json"])
            }),
            ("contract", |v| {
                v["runtime_contract"] = "raw_text_to_joint_v3_chunk_promoter_union_v1".into()
            }),
            ("version", |v| v["version"] = 5.into()),
            ("one label", |v| {
                v["task"]["labels"] = serde_json::json!(["attack"])
            }),
            ("no exits", |v| v["exits"] = serde_json::json!([])),
            ("first exit not at layer 0", |v| {
                v["exits"][0]["layer"] = 2.into()
            }),
            ("order", |v| v["exits"][1]["layer"] = 0.into()),
            ("too deep", |v| v["exits"][3]["layer"] = 22.into()),
            ("heads per label", |v| {
                v["exits"][0]["heads"].as_array_mut().unwrap().pop();
            }),
            ("probe at the first exit", |v| {
                v["exits"][0]["probe"] = "exit_00/probe.onnx".into()
            }),
            ("probe missing later", |v| {
                v["exits"][2].as_object_mut().unwrap().remove("probe");
            }),
            ("operating points", |v| {
                v["exits"][1]["thresholds"]["other"] = 0.5.into()
            }),
            ("unknown field", |v| v["chunk_size"] = 256.into()),
        ];
        for (name, edit) in cases {
            assert!(edited(edit).is_err(), "{name} must be refused");
        }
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
