// SPDX-License-Identifier: AGPL-3.0-only
//! Exact raw mGLiNERx window-output cache. The namespace is only the immutable
//! model revision; inference inputs that change raw output (labels, experts and
//! assignments) are part of the exact key.

use std::sync::Arc;

use patronus_ark_core::mglinerx::{Assignments, Entity};

use super::{CacheCoordinator, CacheKey, CacheNamespace, CachedHeadOutput, CachedModelOutput};

const CACHE_SCHEMA_VERSION: u32 = 2;

/// What a window's mGLiNERx output depends on besides its text: the model revision, the labels
/// as the model reads them, the experts that run and the assignments of labels to them.
#[derive(Clone, Copy)]
pub(crate) struct PiiChunkKey<'a> {
    pub revision: &'a str,
    pub labels: &'a [String],
    pub experts: &'a [String],
    pub assignments: Option<&'a Assignments>,
}

pub(crate) struct PiiChunkCache {
    coordinator: Arc<CacheCoordinator>,
}

impl PiiChunkCache {
    pub(crate) fn new(coordinator: Arc<CacheCoordinator>) -> Self {
        Self { coordinator }
    }

    pub(crate) fn get(&self, key: &PiiChunkKey, chunk: &str) -> Option<Vec<Entity>> {
        Some(decode(
            &self
                .coordinator
                .lookup_exact(&cache_key(key, chunk))?
                .output,
        ))
    }

    pub(crate) fn put(&self, key: &PiiChunkKey, chunk: &str, entities: &[Entity]) {
        let heads = entities
            .iter()
            .filter_map(|entity| {
                serde_json::to_string(entity)
                    .ok()
                    .map(|head| CachedHeadOutput {
                        head,
                        logits: vec![entity.score],
                    })
            })
            .collect();
        let _ = self.coordinator.put_heads(cache_key(key, chunk), heads);
    }
}

fn cache_key(key: &PiiChunkKey, chunk: &str) -> CacheKey {
    let namespace = CacheNamespace::from_model_sha(CACHE_SCHEMA_VERSION, key.revision);
    let mut material = Vec::new();
    let mut field = |value: &str| {
        material.extend_from_slice(&(value.len() as u64).to_le_bytes());
        material.extend_from_slice(value.as_bytes());
    };
    field("dynamic-pii-chunk-v2");
    for (name, values) in [("labels", key.labels), ("experts", key.experts)] {
        field(name);
        field(&values.len().to_string());
        values.iter().for_each(|value| field(value));
    }
    // No assignments (the match by name) and an empty set (the head alone) differ.
    match key.assignments {
        None => field("by-name"),
        Some(assignments) => {
            field("assignments");
            field(&assignments.len().to_string());
            for (label, assignment) in assignments {
                field(label);
                field(&assignment.expert);
                field(&assignment.tag);
            }
        }
    }
    material.extend_from_slice(chunk.as_bytes());
    CacheKey::for_chunk(namespace, &material)
}

/// The entities of a cached window; the namespace carries [`CACHE_SCHEMA_VERSION`], so an entry
/// of an older schema is never found.
fn decode(output: &CachedModelOutput) -> Vec<Entity> {
    output
        .heads
        .iter()
        .filter_map(|head| serde_json::from_str::<Entity>(&head.head).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::ExactCacheConfig;
    use patronus_ark_core::mglinerx::Assignment;

    #[test]
    fn exact_chunk_hit_is_scoped_by_model_labels_experts_and_assignments() {
        let cache = PiiChunkCache::new(Arc::new(
            CacheCoordinator::from_config(ExactCacheConfig::default()).unwrap(),
        ));
        let labels = vec!["person".to_string()];
        let experts = vec!["A".to_string()];
        let assigned = Assignments::from([(
            "person".to_string(),
            Assignment {
                expert: "A".into(),
                tag: "person".into(),
            },
        )]);
        let key = PiiChunkKey {
            revision: "model-a",
            labels: &labels,
            experts: &experts,
            assignments: None,
        };
        let entity = Entity {
            start: 0,
            end: 14,
            label: "person".to_string(),
            score: 0.91,
        };
        cache.put(&key, "Alexandr Stone", std::slice::from_ref(&entity));

        assert_eq!(cache.get(&key, "Alexandr Stone"), Some(vec![entity]));
        assert!(cache.get(&key, "Alexandr Stones").is_none());
        let location = vec!["location".to_string()];
        let empty = Assignments::new();
        for other in [
            PiiChunkKey {
                revision: "model-b",
                ..key
            },
            PiiChunkKey {
                labels: &location,
                ..key
            },
            PiiChunkKey {
                experts: &[],
                ..key
            },
            PiiChunkKey {
                assignments: Some(&empty),
                ..key
            },
            PiiChunkKey {
                assignments: Some(&assigned),
                ..key
            },
        ] {
            assert!(cache.get(&other, "Alexandr Stone").is_none());
        }
    }
}
