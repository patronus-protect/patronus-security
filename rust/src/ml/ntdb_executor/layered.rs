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
//!   later exits, as in Patronus-Datasets `adaptive_depth_v3`.
//! - The promoter continues a chunk when its score is at least the exit's
//!   threshold for the operating point; the document decision compares the
//!   pooled chunk results with the document threshold of the same operating
//!   point. Pooling is the L3 model's own (its model card), not the package's.
use serde::Deserialize;
use std::collections::BTreeMap;

use super::manifest::TaskManifest;
use super::{ntdb_error, NtdbResult};

/// The `runtime_contract` of a layered-exit package.
pub const LAYERED_EXIT_CONTRACT: &str = "layered_exit_v1";

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L3ModelBinding {
    /// The model's id, as its asset spec names it.
    pub id: String,
    /// The model's encoder layers; an exit layer is below this.
    pub layers: usize,
    /// The model's segment graphs as `segment_onnx.py` cuts them from the exact model file,
    /// `segments.json` among them, all in one directory of the package.
    pub segments: Vec<String>,
}

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize)]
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
    let contract: Contract = serde_json::from_str(json)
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
        if self.format != "ntdb_model_package" || self.version != 5 {
            return Err(ntdb_error(format!(
                "layered NTDB packages are ntdb_model_package v5, got {} v{}",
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
        self.segments_dir()?;
        if self.exits.is_empty() {
            return Err(ntdb_error("a layered NTDB package has at least one exit"));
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
            .chain(&self.l3_model.segments)
            .map(String::as_str)
    }

    /// The package directory of the L3 model's segment graphs: where its `segments.json` lies.
    pub fn segments_dir(&self) -> NtdbResult<&str> {
        fn split(file: &str) -> (&str, &str) {
            file.rsplit_once('/').unwrap_or(("", file))
        }
        let mut manifests = self
            .l3_model
            .segments
            .iter()
            .map(|file| split(file))
            .filter(|(_, name)| *name == "segments.json");
        let (Some((dir, _)), None) = (manifests.next(), manifests.next()) else {
            return Err(ntdb_error(
                "a layered NTDB package lists one segments.json of its L3 model",
            ));
        };
        if self
            .l3_model
            .segments
            .iter()
            .any(|file| split(file).0 != dir)
        {
            return Err(ntdb_error(
                "the L3 model's segment graphs lie in one directory",
            ));
        }
        Ok(dir)
    }
}

fn validate_thresholds(thresholds: &BTreeMap<String, f64>, owner: &str) -> NtdbResult<()> {
    if thresholds.is_empty() {
        return Err(ntdb_error(format!("{owner}: no operating points")));
    }
    if let Some((point, _)) = thresholds.iter().find(|(_, value)| !value.is_finite()) {
        return Err(ntdb_error(format!(
            "{owner}: threshold of {point} is not a finite number"
        )));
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
    fn the_fixture_is_valid_and_lists_every_model_file() {
        let manifest = edited(|_| {}).unwrap();
        let files: Vec<&str> = manifest.files().collect();
        assert_eq!(files.len(), 4 * 2 + 3 + 4 + 2);
        assert_eq!(manifest.segments_dir().unwrap(), "segments");
        assert_eq!(files[0], "exit_00/head_benign.onnx");
        assert!(files.contains(&"exit_04/probe.onnx"));
        assert!(files.contains(&"exit_16/promoter.onnx"));
        assert!(!files.iter().any(|file| file.starts_with("exit_00/probe")));
    }

    type Edit = fn(&mut serde_json::Value);

    #[test]
    fn broken_packages_are_refused() {
        let cases: [(&str, Edit); 13] = [
            ("no segments.json", |v| {
                v["l3_model"]["segments"] = serde_json::json!(["segments/segment_0.onnx"])
            }),
            ("segments in two directories", |v| {
                v["l3_model"]["segments"] =
                    serde_json::json!(["segments/segments.json", "other/segment_0.onnx"])
            }),
            ("contract", |v| {
                v["runtime_contract"] = "raw_text_to_joint_v3_chunk_promoter_union_v1".into()
            }),
            ("version", |v| v["version"] = 4.into()),
            ("one label", |v| {
                v["task"]["labels"] = serde_json::json!(["attack"])
            }),
            ("no exits", |v| v["exits"] = serde_json::json!([])),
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
}
