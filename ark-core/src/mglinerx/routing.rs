// SPDX-License-Identifier: MIT OR Apache-2.0
//! Routing of requested labels to the experts: the reference loader's `routes`. Without
//! assignments, a label whose name equals (case folded) a BIO tag of an active expert is owned
//! by the first such expert in inventory order; assignments name the expert and BIO tag of each
//! label they list instead, and every label without one is scored by the shared span head alone.
use serde::{de, Deserialize, Deserializer, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    sync::LazyLock,
};

/// The experts and BIO tags of the pinned revision's `experts.json` (`MGLINERX`): a config
/// names experts and BIO tags from it before any model file is there, and the engine refuses a
/// model directory whose inventory differs.
pub static PINNED: LazyLock<Inventory> = LazyLock::new(|| {
    serde_json::from_str(include_str!("experts.json")).expect("the pinned experts.json parses")
});

/// The ids of the pinned experts ([`PINNED`]), in the order of its `experts.json`.
pub static EXPERT_IDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    PINNED
        .experts
        .iter()
        .map(|expert| expert.id.as_str())
        .collect()
});

/// The `models` gate key of expert `id` (`mglinerx:<id>`): `false` keeps the expert from
/// running, and like every `models` entry an API key that turns it off keeps it off.
pub fn expert_gate(id: &str) -> String {
    format!("mglinerx:{id}")
}

/// The expert and BIO tag an assignment gives a requested label, in place of the automatic
/// match by name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub expert: String,
    pub tag: String,
}

/// Assignments keyed by requested label.
pub type Assignments = BTreeMap<String, Assignment>;

/// One expert of `experts.json`: its id and its BIO tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expert {
    pub id: String,
    pub tags: Vec<String>,
}

/// The experts of a model directory's `experts.json`, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub experts: Vec<Expert>,
}

impl<'de> Deserialize<'de> for Inventory {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct File {
            labels: Ordered,
        }
        /// The `labels` object with its key order kept.
        struct Ordered(Vec<Expert>);
        impl<'de> Deserialize<'de> for Ordered {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Visit;
                impl<'de> de::Visitor<'de> for Visit {
                    type Value = Ordered;
                    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                        formatter.write_str("an object of expert ids and their BIO tags")
                    }
                    fn visit_map<M: de::MapAccess<'de>>(
                        self,
                        mut map: M,
                    ) -> Result<Ordered, M::Error> {
                        let mut experts = Vec::new();
                        while let Some((id, tags)) = map.next_entry::<String, Vec<String>>()? {
                            experts.push(Expert { id, tags });
                        }
                        Ok(Ordered(experts))
                    }
                }
                deserializer.deserialize_map(Visit)
            }
        }
        let file = File::deserialize(deserializer)?;
        let inventory = Inventory {
            experts: file.labels.0,
        };
        inventory.validate().map_err(de::Error::custom)?;
        Ok(inventory)
    }
}

impl Inventory {
    fn validate(&self) -> Result<(), String> {
        let mut ids = HashSet::new();
        for expert in &self.experts {
            if !ids.insert(expert.id.as_str()) {
                return Err(format!("expert {:?} is listed twice", expert.id));
            }
            if expert.tags.is_empty() {
                return Err(format!("expert {:?} has no BIO tags", expert.id));
            }
        }
        Ok(())
    }

    /// The inventory index of expert `id`.
    pub fn index(&self, id: &str) -> Option<usize> {
        self.experts.iter().position(|expert| expert.id == id)
    }

    /// Check one assignment against the inventory: a known expert and one of its BIO tags.
    pub fn check_assignment(&self, label: &str, assignment: &Assignment) -> Result<(), String> {
        let expert = self
            .index(&assignment.expert)
            .map(|index| &self.experts[index])
            .ok_or_else(|| {
                format!(
                    "assignment of {label:?}: unknown mGLiNERx expert {:?}",
                    assignment.expert
                )
            })?;
        if !expert.tags.contains(&assignment.tag) {
            return Err(format!(
                "assignment of {label:?}: expert {:?} has no BIO tag {:?}",
                expert.id, assignment.tag
            ));
        }
        Ok(())
    }

    /// The rules of a set of assignments, for a request and a config alike: each label is
    /// `requested`, each assignment names an expert of the inventory and one of its BIO tags
    /// ([`Self::check_assignment`]), that expert is `active`, and no BIO tag serves two labels.
    pub fn check_assignments(
        &self,
        assignments: &Assignments,
        requested: impl Fn(&str) -> bool,
        active: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        let mut tags = HashSet::new();
        for (label, assignment) in assignments {
            if !requested(label) {
                return Err(format!(
                    "assignment of {label:?}: the label is not requested"
                ));
            }
            self.check_assignment(label, assignment)?;
            if !active(&assignment.expert) {
                return Err(format!(
                    "assignment of {label:?}: expert {:?} is not active",
                    assignment.expert
                ));
            }
            if !tags.insert(assignment) {
                return Err(format!(
                    "assignment of {label:?}: BIO tag {:?} of expert {:?} is assigned twice",
                    assignment.tag, assignment.expert
                ));
            }
        }
        Ok(())
    }
}

/// The labels one expert owns in a request: for each of its BIO tags the index of the label it
/// supplements, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Inventory index of the expert.
    pub expert: usize,
    /// For each BIO tag of the expert, the requested label it owns.
    pub cols: Vec<Option<usize>>,
}

impl Route {
    /// The requested labels this expert owns.
    pub fn owned(&self) -> impl Iterator<Item = usize> + '_ {
        self.cols.iter().flatten().copied()
    }
}

/// Python's `str.casefold` for the comparison of label names: lowercase, with the full folds
/// of the letters whose fold is not their lowercase (German sharp s, final sigma, long s and
/// the Latin ligatures).
pub fn casefold(value: &str) -> String {
    let mut folded = String::with_capacity(value.len());
    for lower in value.chars().flat_map(char::to_lowercase) {
        match lower {
            'ß' => folded.push_str("ss"),
            'ς' => folded.push('σ'),
            'ſ' => folded.push('s'),
            'ﬀ' => folded.push_str("ff"),
            'ﬁ' => folded.push_str("fi"),
            'ﬂ' => folded.push_str("fl"),
            'ﬃ' => folded.push_str("ffi"),
            'ﬄ' => folded.push_str("ffl"),
            'ﬅ' | 'ﬆ' => folded.push_str("st"),
            other => folded.push(other),
        }
    }
    folded
}

/// Check the labels of one request: at least one, none blank, no two equal after case folding.
pub fn check_labels(labels: &[String]) -> Result<(), String> {
    if labels.is_empty() || labels.iter().any(|label| label.trim().is_empty()) {
        return Err("mGLiNERx needs non-empty label strings".into());
    }
    let mut seen = HashSet::new();
    if let Some(label) = labels.iter().find(|label| !seen.insert(casefold(label))) {
        return Err(format!("mGLiNERx label {label:?} is given twice"));
    }
    Ok(())
}

/// The routes of `labels` over the active experts `active` (inventory indices). Without
/// `assignments` each label goes to the first active expert, in inventory order, that has a BIO
/// tag of the same name; with them only the labels they list go to an expert, the one they name,
/// which must be active, and no two labels share a tag. Experts that own no label are left out.
pub fn routes(
    inventory: &Inventory,
    labels: &[String],
    active: &[usize],
    assignments: Option<&Assignments>,
) -> Result<Vec<Route>, String> {
    check_labels(labels)?;
    let mut active = active.to_vec();
    active.sort_unstable();
    active.dedup();
    let mut routes: Vec<Route> = active
        .iter()
        .map(|&expert| Route {
            expert,
            cols: vec![None; inventory.experts[expert].tags.len()],
        })
        .collect();
    match assignments {
        None => {
            for (label_index, label) in labels.iter().enumerate() {
                let name = casefold(label);
                'experts: for route in &mut routes {
                    for (tag_index, tag) in inventory.experts[route.expert].tags.iter().enumerate()
                    {
                        // Distinct folded labels never meet on one tag.
                        if casefold(tag) == name {
                            route.cols[tag_index] = Some(label_index);
                            break 'experts;
                        }
                    }
                }
            }
        }
        Some(assignments) => {
            inventory.check_assignments(
                assignments,
                |label| labels.iter().any(|requested| requested == label),
                |expert| {
                    inventory
                        .index(expert)
                        .is_some_and(|index| active.contains(&index))
                },
            )?;
            for (label, assignment) in assignments {
                let label_index = labels
                    .iter()
                    .position(|requested| requested == label)
                    .expect("checked");
                let expert = inventory.index(&assignment.expert).expect("checked");
                let route = routes
                    .iter_mut()
                    .find(|route| route.expert == expert)
                    .expect("checked");
                let tag = inventory.experts[expert]
                    .tags
                    .iter()
                    .position(|tag| *tag == assignment.tag)
                    .expect("checked");
                route.cols[tag] = Some(label_index);
            }
        }
    }
    routes.retain(|route| route.cols.iter().any(Option::is_some));
    Ok(routes)
}

/// Which expert and BIO tag supplements the shared span head for each label of `labels`
/// (`None`: the shared head alone), as [`routes`] gave them: the reference loader's `routing`.
pub fn describe(
    inventory: &Inventory,
    labels: &[String],
    routes: &[Route],
) -> Vec<Option<Assignment>> {
    let mut result = vec![None; labels.len()];
    for route in routes {
        let expert = &inventory.experts[route.expert];
        for (tag, label) in route.cols.iter().enumerate() {
            if let Some(label) = label {
                result[*label] = Some(Assignment {
                    expert: expert.id.clone(),
                    tag: expert.tags[tag].clone(),
                });
            }
        }
    }
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn inventory() -> Inventory {
        serde_json::from_str(
            r#"{"depth": 16, "version": 1, "quarter": {"A": 0, "I": 1, "D": 3},
                "labels": {"A": ["date", "person", "time"],
                           "D": ["Straße", "Gericht"],
                           "I": ["date", "monetary amount", "time"]}}"#,
        )
        .unwrap()
    }

    fn labels(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn the_inventory_keeps_the_file_order() {
        let ids: Vec<_> = inventory().experts.into_iter().map(|e| e.id).collect();
        assert_eq!(ids, ["A", "D", "I"]);
        assert!(serde_json::from_str::<Inventory>(r#"{"labels": {"A": []}}"#).is_err());
        assert!(
            serde_json::from_str::<Inventory>(r#"{"labels": {"A": ["x"], "A": ["y"]}}"#).is_err()
        );
    }

    #[test]
    fn a_label_goes_to_the_first_loaded_expert_with_its_tag() {
        let inventory = inventory();
        let requested = labels(&["Date", "monetary amount", "STRASSE", "pet name"]);
        let all = routes(&inventory, &requested, &[2, 0, 1], None).unwrap();
        assert_eq!(
            all,
            [
                Route {
                    expert: 0,
                    cols: vec![Some(0), None, None]
                },
                Route {
                    expert: 1,
                    cols: vec![Some(2), None]
                },
                Route {
                    expert: 2,
                    cols: vec![None, Some(1), None]
                },
            ]
        );
        // Without A, `date` falls to I; without experts every label is shared only.
        let without_a = routes(&inventory, &requested, &[1, 2], None).unwrap();
        assert_eq!(
            without_a[1],
            Route {
                expert: 2,
                cols: vec![Some(0), Some(1), None]
            }
        );
        assert!(routes(&inventory, &requested, &[], None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn labels_must_be_present_distinct_and_not_blank() {
        let inventory = inventory();
        assert!(routes(&inventory, &[], &[0], None).is_err());
        assert!(routes(&inventory, &labels(&["date", " "]), &[0], None).is_err());
        let error = routes(&inventory, &labels(&["Straße", "STRASSE"]), &[0], None).unwrap_err();
        assert!(error.contains("twice"), "{error}");
    }

    fn assign(pairs: &[(&str, &str, &str)]) -> Assignments {
        pairs
            .iter()
            .map(|(label, expert, tag)| {
                (
                    label.to_string(),
                    Assignment {
                        expert: expert.to_string(),
                        tag: tag.to_string(),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn assignments_replace_the_match_by_name() {
        let inventory = inventory();
        let requested = labels(&["birthday", "date", "court"]);
        let assignments = assign(&[("birthday", "I", "date"), ("court", "D", "Gericht")]);
        let routes = routes(&inventory, &requested, &[0, 1, 2], Some(&assignments)).unwrap();
        // `date` matches A by name, but assignments list the only routed labels.
        assert_eq!(
            describe(&inventory, &requested, &routes),
            [
                Some(Assignment {
                    expert: "I".into(),
                    tag: "date".into()
                }),
                None,
                Some(Assignment {
                    expert: "D".into(),
                    tag: "Gericht".into()
                }),
            ]
        );
        assert!(
            super::routes(&inventory, &requested, &[0], Some(&Assignments::new()))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn assignments_name_a_known_active_expert_tag_once() {
        let inventory = inventory();
        let requested = labels(&["birthday", "date"]);
        let refused = |pairs: &[(&str, &str, &str)], active: &[usize]| {
            routes(&inventory, &requested, active, Some(&assign(pairs))).unwrap_err()
        };
        assert!(refused(&[("birthday", "Z", "date")], &[0]).contains("unknown"));
        assert!(refused(&[("birthday", "A", "money")], &[0]).contains("no BIO tag"));
        assert!(refused(&[("birthday", "I", "date")], &[0]).contains("not active"));
        assert!(refused(&[("city", "A", "date")], &[0]).contains("not requested"));
        let twice = refused(&[("birthday", "A", "date"), ("date", "A", "date")], &[0]);
        assert!(twice.contains("assigned twice"), "{twice}");
    }

    #[test]
    fn the_pinned_inventory_lists_the_expert_ids_in_order() {
        assert_eq!(
            *EXPERT_IDS,
            ["A", "B", "C", "D", "E", "F", "G", "H", "I", "K"]
        );
        assert_eq!(expert_gate("K"), "mglinerx:K");
    }

    proptest::proptest! {
        /// Whatever the labels and assignments, a route only ever names an active expert, and
        /// every label it owns is a requested label on a tag of that expert.
        #[test]
        fn routes_use_only_active_experts(
            active in proptest::sample::subsequence((0..EXPERT_IDS.len()).collect::<Vec<_>>(), 0..=EXPERT_IDS.len()),
            picks in proptest::collection::vec((0..EXPERT_IDS.len(), 0usize..40, proptest::bool::ANY), 1..6),
            assigned in proptest::bool::ANY,
        ) {
            let inventory = &*PINNED;
            let mut requested = Vec::new();
            let mut assignments = Assignments::new();
            for (expert, tag, rename) in picks {
                let expert = &inventory.experts[expert];
                let tag = &expert.tags[tag % expert.tags.len()];
                let label = if rename { format!("my {tag}") } else { tag.clone() };
                if requested.iter().any(|r: &String| casefold(r) == casefold(&label)) {
                    continue;
                }
                requested.push(label.clone());
                assignments.insert(label, Assignment { expert: expert.id.clone(), tag: tag.clone() });
            }
            let found = routes(inventory, &requested, &active, assigned.then_some(&assignments));
            if let Ok(found) = found {
                for route in &found {
                    proptest::prop_assert!(active.contains(&route.expert));
                    for label in route.owned() {
                        proptest::prop_assert!(label < requested.len());
                    }
                }
            } else {
                proptest::prop_assert!(assigned);
            }
        }
    }

    #[test]
    fn casefold_matches_python_for_the_special_folds() {
        assert_eq!(casefold("Straße"), "strasse");
        assert_eq!(casefold("ΣΊΣΥΦΟΣ"), casefold("σίσυφος"));
        assert_eq!(casefold("ﬁle"), "file");
        assert_eq!(casefold("İ"), "i\u{307}");
    }
}
