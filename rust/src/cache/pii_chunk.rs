// SPDX-License-Identifier: AGPL-3.0-only
//! Exact raw mGLiNERx window-output cache. The namespace is only the immutable
//! model revision; inference inputs that change raw output (labels and experts)
//! are part of the exact key.

use std::sync::Arc;

use patronus_ark_core::mglinerx::Entity;

use super::{CacheCoordinator, CacheKey, CacheNamespace, CachedHeadOutput, CachedModelOutput};

const CACHE_SCHEMA_VERSION: u32 = 2;

pub(crate) struct PiiChunkCache {
    coordinator: Arc<CacheCoordinator>,
}

impl PiiChunkCache {
    pub(crate) fn new(coordinator: Arc<CacheCoordinator>) -> Self {
        Self { coordinator }
    }

    pub(crate) fn get(
        &self,
        model_sha: &str,
        chunk: &str,
        labels: &[String],
        experts: Option<&[String]>,
    ) -> Option<Vec<Entity>> {
        let key = key(model_sha, chunk, labels, experts);
        Some(decode(&self.coordinator.lookup_exact(&key)?.output))
    }

    pub(crate) fn put(
        &self,
        model_sha: &str,
        chunk: &str,
        labels: &[String],
        experts: Option<&[String]>,
        entities: &[Entity],
    ) {
        let key = key(model_sha, chunk, labels, experts);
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
        let _ = self.coordinator.put_heads(key, heads);
    }
}

fn key(model_sha: &str, chunk: &str, labels: &[String], experts: Option<&[String]>) -> CacheKey {
    let namespace = CacheNamespace::from_model_sha(CACHE_SCHEMA_VERSION, model_sha);
    let mut material = Vec::new();
    material.extend_from_slice(b"dynamic-pii-chunk-v2\0");
    for label in labels {
        material.extend_from_slice(&(label.len() as u64).to_le_bytes());
        material.extend_from_slice(label.as_bytes());
    }
    // Every expert (unset) and none (an empty list) are different keys.
    match experts {
        None => material.push(0),
        Some(experts) => {
            material.push(1);
            material.extend_from_slice(&(experts.len() as u64).to_le_bytes());
            for expert in experts {
                material.extend_from_slice(&(expert.len() as u64).to_le_bytes());
                material.extend_from_slice(expert.as_bytes());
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

    #[test]
    fn exact_chunk_hit_is_scoped_by_model_labels_and_experts() {
        let cache = PiiChunkCache::new(Arc::new(
            CacheCoordinator::from_config(ExactCacheConfig::default()).unwrap(),
        ));
        let labels = vec!["person".to_string()];
        let entity = Entity {
            start: 0,
            end: 14,
            label: "person".to_string(),
            score: 0.91,
        };
        cache.put(
            "model-a",
            "Alexandr Stone",
            &labels,
            None,
            std::slice::from_ref(&entity),
        );

        assert_eq!(
            cache.get("model-a", "Alexandr Stone", &labels, None),
            Some(vec![entity])
        );
        assert!(cache
            .get("model-b", "Alexandr Stone", &labels, None)
            .is_none());
        assert!(cache
            .get("model-a", "Alexandr Stone", &["location".to_string()], None)
            .is_none());
        assert!(cache
            .get("model-a", "Alexandr Stone", &labels, Some(&[]))
            .is_none());
        assert!(cache
            .get(
                "model-a",
                "Alexandr Stone",
                &labels,
                Some(&["A".to_string()])
            )
            .is_none());
    }
}
