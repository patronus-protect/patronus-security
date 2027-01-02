// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, fs, path::Path};

#[path = "src/detectors/anchor_syntax.rs"]
mod anchor_syntax;
#[path = "src/detectors/rule_derivation.rs"]
mod rule_derivation;
#[path = "src/detectors/rule_syntax.rs"]
mod rule_syntax;

/// The rule catalogues with regex rules; the crate embeds the same files.
const RULE_CATALOGS: [&str; 7] = [
    "threat/rules.json",
    "injection/rules/skillspector_0_1_7.json",
    "injection/rules/prompt_armor_95e532e.json",
    "injection/rules/source_derived_p0_0_1_6.json",
    "injection/rules/source_derived_coverage_0_1_6.json",
    "injection/rules/prompt_armor_canonical_lexicons_0_1_6.json",
    "injection/rules/governance_attack_regressions_0_1_9.json",
];

/// Reads the catalogue rules once here instead of at every start of a process.
fn write_rule_tables(manifest_dir: &Path) {
    let detectors = manifest_dir.join("src/detectors");
    let catalogs = RULE_CATALOGS.map(|catalog| {
        let path = detectors.join(catalog);
        println!("cargo:rerun-if-changed={}", path.display());
        fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    });
    for source in ["anchor_syntax.rs", "rule_derivation.rs", "rule_syntax.rs"] {
        println!(
            "cargo:rerun-if-changed={}",
            detectors.join(source).display()
        );
    }
    let tables = rule_derivation::derive(catalogs.iter().map(String::as_str));
    let out = Path::new(&env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join("rule_tables.json");
    fs::write(
        out,
        serde_json::to_string(&tables).expect("tables are JSON"),
    )
    .expect("the build directory is writable");
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(ort_rc_10)");

    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    write_rule_tables(Path::new(&manifest_dir));
    let lockfile = Path::new(&manifest_dir).join("../Cargo.lock");
    println!("cargo:rerun-if-changed={}", lockfile.display());

    let Ok(lockfile) = fs::read_to_string(lockfile) else {
        return;
    };

    let mut in_ort_package = false;
    for line in lockfile.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            in_ort_package = false;
            continue;
        }
        if trimmed == "name = \"ort\"" {
            in_ort_package = true;
            continue;
        }
        if in_ort_package && trimmed == "version = \"2.0.0-rc.10\"" {
            println!("cargo:rustc-cfg=ort_rc_10");
            return;
        }
    }
}
