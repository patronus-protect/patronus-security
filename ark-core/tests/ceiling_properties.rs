// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests for the ceilings a service puts on a request: what an API
//! key's gate keys turn off stays off ([`limit_gate_keys`]), the categories
//! whose L3 may run only shrink ([`L3Categories::limit`]), the deepest layer
//! is the minimum of every cap ([`ScanCeiling::max_level`]), a category
//! alias gates the same as its canonical name, and an L1 model, its modules
//! or Orca the key turns off stay off whatever L1 gates the request brings
//! ([`LayerExecution::l1_route`]). Each property also runs
//! against a deliberately broken variant of the code under test and must
//! fail there, so a property that stops checking anything is caught.

use std::collections::BTreeSet;

use patronus_ark_core::cascade::{
    limit_gate_keys, text_kind_result, LayerExecution, ScanGateMatrix, SecurityLevel,
};
use patronus_ark_core::detectors::orca::TextKind;
use patronus_ark_core::{L3Categories, ScanCeiling, SecurityCategory};
use proptest::prelude::*;
use proptest::sample::subsequence;
use proptest::test_runner::{Config, TestCaseError, TestRng, TestRunner};
use serde_json::{Map, Value};

const LEVELS: [&str; 3] = ["l1", "l2", "l3"];
const RULES: [&str; 4] = [
    "pii_email",
    "dlp_aws_key",
    "cat.core.remote_to_exec",
    "inj_x",
];
const MODELS: [&str; 6] = [
    "native:pii",
    "native:jailbreak",
    "wolf",
    "l1_model:injection",
    "l1_module:injection",
    "orca-sonar-commander",
];

const CATEGORIES: [SecurityCategory; 18] = [
    SecurityCategory::Injection,
    SecurityCategory::Dlp,
    SecurityCategory::Pii,
    SecurityCategory::DynamicPii,
    SecurityCategory::SensitiveDocument,
    SecurityCategory::Routing,
    SecurityCategory::Jailbreak,
    SecurityCategory::PromptExtraction,
    SecurityCategory::ToolPoisoning,
    SecurityCategory::AgentConfigTampering,
    SecurityCategory::MemoryPoisoning,
    SecurityCategory::Exfiltration,
    SecurityCategory::UnsafeAction,
    SecurityCategory::ResourceExhaustion,
    SecurityCategory::HarmfulContent,
    SecurityCategory::ToxicLanguage,
    SecurityCategory::ShellCommand,
    SecurityCategory::ToolCall,
];

/// Run `property` for the default number of cases (256, or
/// `PROPTEST_CASES`); `deterministic` fixes the seed, so a broken variant
/// fails the same way on every run.
fn check<S: Strategy>(
    strategy: S,
    deterministic: bool,
    property: impl Fn(S::Value) -> Result<(), TestCaseError>,
) -> Result<(), String> {
    let config = Config {
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner = if deterministic {
        let rng = TestRng::deterministic_rng(config.rng_algorithm);
        TestRunner::new_with_rng(config, rng)
    } else {
        TestRunner::new(config)
    };
    runner
        .run(&strategy, property)
        .map_err(|error| error.to_string())
}

/// The property holds for the real code and fails for the broken variant.
fn holds_and_catches<S: Strategy + Clone>(
    strategy: S,
    property: impl Fn(S::Value) -> Result<(), TestCaseError>,
    broken: impl Fn(S::Value) -> Result<(), TestCaseError>,
) {
    check(strategy.clone(), false, property).unwrap();
    assert!(
        check(strategy, true, broken).is_err(),
        "the property did not catch the broken variant"
    );
}

// --- gate keys --------------------------------------------------------------

type LimitGateKeys = fn(&mut Map<String, Value>, &Map<String, Value>);

/// Gate keys as written: `l1`/`l2`/`l3` unset, on or off, and `rules` and
/// `models` unset or a map of ids to on/off.
fn gate_keys() -> impl Strategy<Value = Map<String, Value>> + Clone {
    let switches = |ids: &'static [&'static str]| {
        proptest::option::of(proptest::collection::btree_map(
            proptest::sample::select(ids),
            any::<bool>(),
            0..=ids.len(),
        ))
    };
    (
        proptest::array::uniform3(proptest::option::of(any::<bool>())),
        switches(&RULES),
        switches(&MODELS),
    )
        .prop_map(|(levels, rules, models)| {
            let mut keys = Map::new();
            for (level, on) in LEVELS.iter().zip(levels) {
                if let Some(on) = on {
                    keys.insert((*level).into(), Value::Bool(on));
                }
            }
            for (name, map) in [("rules", rules), ("models", models)] {
                if let Some(map) = map {
                    let map = map
                        .into_iter()
                        .map(|(id, on)| (id.to_string(), Value::Bool(on)))
                        .collect();
                    keys.insert(name.into(), Value::Object(map));
                }
            }
            keys
        })
}

/// Every switch the keys turn off: `l1`, `rules.<id>`, `models.<id>`.
fn off(keys: &Map<String, Value>) -> BTreeSet<String> {
    let mut off = BTreeSet::new();
    for level in LEVELS {
        if keys.get(level) == Some(&Value::Bool(false)) {
            off.insert(level.to_string());
        }
    }
    for map in ["rules", "models"] {
        if let Some(Value::Object(entries)) = keys.get(map) {
            for (id, on) in entries {
                if *on == Value::Bool(false) {
                    off.insert(format!("{map}.{id}"));
                }
            }
        }
    }
    off
}

/// Turn the switch `path` (as named by [`off`]) off in `keys`.
fn turn_off(keys: &mut Map<String, Value>, path: &str) {
    match path.split_once('.') {
        None => {
            keys.insert(path.into(), Value::Bool(false));
        }
        Some((map, id)) => {
            let entries = keys.entry(map).or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(entries) = entries {
                entries.insert(id.into(), Value::Bool(false));
            }
        }
    }
}

fn every_switch() -> Vec<String> {
    LEVELS
        .iter()
        .map(|level| level.to_string())
        .chain(RULES.iter().map(|id| format!("rules.{id}")))
        .chain(MODELS.iter().map(|id| format!("models.{id}")))
        .collect()
}

fn limited(
    limit: LimitGateKeys,
    request: &Map<String, Value>,
    ceiling: &Map<String, Value>,
) -> Map<String, Value> {
    let mut keys = request.clone();
    limit(&mut keys, ceiling);
    keys
}

/// What the ceiling or the request turns off is off afterwards, nothing
/// else is, and the result still reads as gates whose off levels stay off.
fn ceiling_offs_stay_off(
    limit: LimitGateKeys,
    (request, ceiling): (Map<String, Value>, Map<String, Value>),
) -> Result<(), TestCaseError> {
    let result = limited(limit, &request, &ceiling);
    let expected: BTreeSet<_> = off(&request).union(&off(&ceiling)).cloned().collect();
    prop_assert_eq!(off(&result), expected);
    let gates: patronus_ark_core::cascade::ScanGateMatrix =
        serde_json::from_value(Value::Object(result))
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
    for (name, level) in
        LEVELS
            .iter()
            .zip([SecurityLevel::L1, SecurityLevel::L2, SecurityLevel::L3])
    {
        if ceiling.get(*name) == Some(&Value::Bool(false)) {
            prop_assert!(!gates.allows_level(level), "{name} back on");
        }
    }
    Ok(())
}

fn limiting_twice_changes_nothing(
    limit: LimitGateKeys,
    (request, ceiling): (Map<String, Value>, Map<String, Value>),
) -> Result<(), TestCaseError> {
    let once = limited(limit, &request, &ceiling);
    prop_assert_eq!(limited(limit, &once, &ceiling), once);
    Ok(())
}

/// A request that turns more off never ends with a switch on that the
/// smaller request ends with off.
fn more_off_never_ends_more_on(
    limit: LimitGateKeys,
    (request, ceiling, extra): (Map<String, Value>, Map<String, Value>, Vec<String>),
) -> Result<(), TestCaseError> {
    let mut stricter = request.clone();
    for path in &extra {
        turn_off(&mut stricter, path);
    }
    let base = off(&limited(limit, &request, &ceiling));
    let strict = off(&limited(limit, &stricter, &ceiling));
    prop_assert!(base.is_subset(&strict), "{base:?} not within {strict:?}");
    Ok(())
}

/// Broken: forgets the ceiling's `models`.
fn limit_without_models(keys: &mut Map<String, Value>, ceiling: &Map<String, Value>) {
    let mut ceiling = ceiling.clone();
    ceiling.remove("models");
    limit_gate_keys(keys, &ceiling);
}

/// Broken: toggles a level the ceiling turns off instead of setting it off.
fn limit_toggling_levels(keys: &mut Map<String, Value>, ceiling: &Map<String, Value>) {
    for level in LEVELS {
        if ceiling.get(level) == Some(&Value::Bool(false)) {
            if keys.get(level) == Some(&Value::Bool(false)) {
                keys.remove(level);
            } else {
                keys.insert(level.into(), Value::Bool(false));
            }
        }
    }
}

/// Broken: a request that writes its own `rules` is trusted with them.
fn limit_trusting_request_rules(keys: &mut Map<String, Value>, ceiling: &Map<String, Value>) {
    let mut ceiling = ceiling.clone();
    if off(keys).iter().any(|path| path.starts_with("rules.")) {
        ceiling.remove("rules");
    }
    limit_gate_keys(keys, &ceiling);
}

#[test]
fn what_the_ceiling_turns_off_stays_off() {
    holds_and_catches(
        (gate_keys(), gate_keys()),
        |case| ceiling_offs_stay_off(limit_gate_keys, case),
        |case| ceiling_offs_stay_off(limit_without_models, case),
    );
}

#[test]
fn limiting_gate_keys_twice_changes_nothing() {
    holds_and_catches(
        (gate_keys(), gate_keys()),
        |case| limiting_twice_changes_nothing(limit_gate_keys, case),
        |case| limiting_twice_changes_nothing(limit_toggling_levels, case),
    );
}

#[test]
fn a_request_that_turns_more_off_never_ends_with_more_on() {
    let switches = every_switch();
    let size = switches.len();
    holds_and_catches(
        (gate_keys(), gate_keys(), subsequence(switches, 0..=size)),
        |case| more_off_never_ends_more_on(limit_gate_keys, case),
        |case| more_off_never_ends_more_on(limit_trusting_request_rules, case),
    );
}

// --- L1 routes --------------------------------------------------------------

/// L1 conditional gates a request may bring: on the text kind, on metadata,
/// and a profile.
fn l1_gates() -> impl Strategy<Value = Vec<Value>> + Clone {
    let gates = vec![
        serde_json::json!({"level": "l1", "pipeline": "injection",
                           "when": {"text_kind": ["terminal", "code"]}}),
        serde_json::json!({"level": "l1", "when": {"not": {"text_kind": ["web"]}}}),
        serde_json::json!({"level": "l1", "pipeline": "injection",
                           "when": {"metadata": {"path": "tier", "equals": "free"}}}),
        serde_json::json!({"level": "l1", "pipeline": "injection",
                           "when": {"any": [{"text_kind": ["general"]}, {"text_kind": ["documents"]}]},
                           "action": {"profile": {"detect_threshold": -5.0}}}),
    ];
    let size = gates.len();
    subsequence(gates, 0..=size)
}

fn text_kind() -> impl Strategy<Value = Option<TextKind>> + Clone {
    proptest::option::of(proptest::sample::select(vec![
        TextKind::General,
        TextKind::Terminal,
        TextKind::Code,
        TextKind::Web,
        TextKind::Documents,
    ]))
}

/// Request gate keys, the request's L1 gates, the key's gate keys, the
/// text kind (`None`: Orca did not run) and whether the tier is `free`.
type L1Case = (
    Map<String, Value>,
    Vec<Value>,
    Map<String, Value>,
    Option<TextKind>,
    bool,
);

/// A request's gates with its L1 `conditional` gates, under the key's
/// `ceiling`, for a text of `kind` from tier `tier`: injection's L1 model
/// never runs where the key turns it off (`l1_model:injection`) or turns
/// Orca off and the request routes on the text kind, it never scores with a
/// module where the key turns them off (`l1_module:injection`), and the
/// request's L1 gates only ever narrow what the flat switches let run. The
/// request's module gate joins after the gates are read: whether its module
/// exists is checked against the loaded model there, not part of this
/// property.
fn key_offs_bound_the_l1_route(
    limit: LimitGateKeys,
    (request, conditional, ceiling, kind, free): L1Case,
) -> Result<(), TestCaseError> {
    let mut keys = request;
    keys.insert("conditional".into(), Value::Array(conditional));
    let limited = limited(limit, &keys, &ceiling);
    let mut gates: ScanGateMatrix = serde_json::from_value(Value::Object(limited))
        .map_err(|error| TestCaseError::fail(error.to_string()))?;
    gates.conditional.push(
        serde_json::from_value(serde_json::json!({
            "level": "l1", "pipeline": "injection", "when": {"text_kind": ["terminal"]},
            "action": {"profile": {"module": "terminal"}},
        }))
        .map_err(|error| TestCaseError::fail(error.to_string()))?,
    );
    let orca = gates.allows_model("orca-sonar-commander");
    let flat = gates.allows_l1_model(patronus_ark_core::SecurityCategory::Injection);
    let execution = LayerExecution::with_gates(SecurityLevel::L3, gates);
    // Orca runs only while its gate is on: else the scan has no text kind.
    let results: Vec<_> = kind
        .filter(|_| orca)
        .map(|kind| text_kind_result(kind, 0.9))
        .into_iter()
        .collect();
    let metadata = serde_json::json!({"tier": if free { "free" } else { "paid" }});
    let route = execution.l1_route(
        patronus_ark_core::SecurityCategory::Injection,
        &metadata,
        &results,
    );
    let key_off = |id: &str| {
        matches!(ceiling.get("models"), Some(Value::Object(models))
            if models.get(id) == Some(&Value::Bool(false)))
    };
    if key_off("l1_model:injection") {
        prop_assert!(!route.l1_model, "the key's l1_model:injection back on");
    }
    if key_off("l1_module:injection") {
        prop_assert!(
            route.profile.module.is_none(),
            "the key's l1_module back on"
        );
    }
    if key_off("orca-sonar-commander") {
        prop_assert!(results.is_empty(), "the key's Orca back on");
    }
    prop_assert!(
        !route.l1_model || flat,
        "an L1 gate widened the flat switch"
    );
    Ok(())
}

#[test]
fn what_the_key_turns_off_stays_off_under_the_requests_l1_gates() {
    holds_and_catches(
        (
            gate_keys(),
            l1_gates(),
            gate_keys(),
            text_kind(),
            any::<bool>(),
        ),
        |case| key_offs_bound_the_l1_route(limit_gate_keys, case),
        |case| key_offs_bound_the_l1_route(limit_without_models, case),
    );
}

// --- L3 categories and max_level --------------------------------------------

/// An `l3_categories` ceiling as written: unset (every category) or a list.
type Listed = Option<Vec<SecurityCategory>>;

fn l3_categories() -> impl Strategy<Value = Listed> + Clone {
    proptest::option::of(subsequence(CATEGORIES.to_vec(), 0..=CATEGORIES.len()).prop_shuffle())
}

fn allowed(ceiling: &L3Categories) -> BTreeSet<&'static str> {
    CATEGORIES
        .iter()
        .filter(|category| ceiling.allows(**category))
        .map(|category| category.as_str())
        .collect()
}

type LimitL3 = fn(&mut L3Categories, &L3Categories);

/// The result allows exactly what both allow; a request under a gateway
/// and a key never allows more than the two.
fn l3_result_lies_in_both(
    limit: LimitL3,
    (gateway, key, request): (Listed, Listed, Listed),
) -> Result<(), TestCaseError> {
    let (gateway, key, request) = (
        L3Categories::from(gateway),
        L3Categories::from(key),
        L3Categories::from(request),
    );
    let mut lowered = gateway.clone();
    limit(&mut lowered, &key);
    let both: BTreeSet<_> = allowed(&gateway)
        .intersection(&allowed(&key))
        .copied()
        .collect();
    prop_assert_eq!(allowed(&lowered), both.clone());
    if let Some(listed) = lowered.categories() {
        let listed: BTreeSet<_> = listed.iter().map(|category| category.as_str()).collect();
        prop_assert_eq!(listed, both.clone());
    }
    let mut with_request = lowered.clone();
    limit(&mut with_request, &request);
    prop_assert!(allowed(&with_request).is_subset(&both));
    Ok(())
}

/// Broken: the lower ceiling replaces the kept one.
fn l3_limit_replacing(kept: &mut L3Categories, other: &L3Categories) {
    if other.categories().is_some() {
        *kept = other.clone();
    }
}

#[test]
fn l3_categories_limit_lies_in_both_sets() {
    holds_and_catches(
        (l3_categories(), l3_categories(), l3_categories()),
        |case| l3_result_lies_in_both(L3Categories::limit, case),
        |case| l3_result_lies_in_both(l3_limit_replacing, case),
    );
}

fn level() -> impl Strategy<Value = SecurityLevel> + Clone {
    proptest::sample::select(vec![
        SecurityLevel::L1,
        SecurityLevel::L2,
        SecurityLevel::L3,
    ])
}

type LimitLevel = fn(&mut LayerExecution, SecurityLevel);

/// The deepest layer is the minimum of the gateway's, the key ceiling's
/// and the request's, applied as a scan applies them; the request never
/// lifts it above the key's.
fn max_level_is_the_minimum(
    limit: LimitLevel,
    (gateway, key, request): (SecurityLevel, Option<SecurityLevel>, Option<SecurityLevel>),
) -> Result<(), TestCaseError> {
    let ceiling = ScanCeiling {
        max_level: key,
        l3_categories: L3Categories::default(),
    };
    let mut execution = LayerExecution::new(gateway);
    for level in [request, ceiling.max_level].into_iter().flatten() {
        limit(&mut execution, level);
    }
    let expected = [Some(gateway), key, request]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
    prop_assert_eq!(execution.max_level(), expected);
    let mut without_request = LayerExecution::new(gateway);
    if let Some(key) = key {
        limit(&mut without_request, key);
    }
    prop_assert!(execution.max_level() <= without_request.max_level());
    Ok(())
}

/// Broken: the last cap set wins.
fn last_level_wins(execution: &mut LayerExecution, max_level: SecurityLevel) {
    *execution = LayerExecution::new(max_level);
}

#[test]
fn max_level_is_the_minimum_and_a_request_never_lifts_it() {
    let optional = || proptest::option::of(level());
    holds_and_catches(
        (level(), optional(), optional()),
        |case| max_level_is_the_minimum(LayerExecution::limit_max_level, case),
        |case| max_level_is_the_minimum(last_level_wins, case),
    );
}

// --- category aliases --------------------------------------------------------

/// A category name as a config may write it: any case, `-` or `_` between
/// its words.
fn alias() -> impl Strategy<Value = (SecurityCategory, String)> + Clone {
    proptest::sample::select(CATEGORIES.to_vec()).prop_flat_map(|category| {
        let chars: Vec<char> = category.as_str().chars().collect();
        let size = chars.len();
        proptest::collection::vec((any::<bool>(), any::<bool>()), size).prop_map(move |choices| {
            let alias = chars
                .iter()
                .zip(choices)
                .map(|(&c, (upper, dash))| match c {
                    '-' | '_' => {
                        if dash {
                            '-'
                        } else {
                            '_'
                        }
                    }
                    c if upper => c.to_ascii_uppercase(),
                    c => c,
                })
                .collect::<String>();
            (category, alias)
        })
    })
}

type ParseCategory = fn(&str) -> Option<SecurityCategory>;

fn parse_category(name: &str) -> Option<SecurityCategory> {
    serde_json::from_value(Value::String(name.into())).ok()
}

/// An alias and its canonical name gate the same `l3_categories`.
fn alias_gates_like_its_canonical_name(
    parse: ParseCategory,
    ((category, alias), gateway): ((SecurityCategory, String), Listed),
) -> Result<(), TestCaseError> {
    let gated = |name: &str| -> Result<BTreeSet<&'static str>, TestCaseError> {
        let parsed = parse(name).ok_or_else(|| TestCaseError::fail(format!("{name} refused")))?;
        let mut ceiling = L3Categories::from(gateway.clone());
        ceiling.limit(&L3Categories::from(Some(vec![parsed])));
        Ok(allowed(&ceiling))
    };
    prop_assert_eq!(gated(&alias)?, gated(category.as_str())?);
    Ok(())
}

/// Broken: only the canonical spelling reads.
fn parse_exact(name: &str) -> Option<SecurityCategory> {
    CATEGORIES
        .iter()
        .copied()
        .find(|category| category.as_str() == name)
}

#[test]
fn a_category_alias_gates_like_its_canonical_name() {
    holds_and_catches(
        (alias(), l3_categories()),
        |case| alias_gates_like_its_canonical_name(parse_category, case),
        |case| alias_gates_like_its_canonical_name(parse_exact, case),
    );
}
