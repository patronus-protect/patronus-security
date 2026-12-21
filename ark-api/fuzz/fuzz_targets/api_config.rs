// SPDX-License-Identifier: AGPL-3.0-only
//! The worker's and the entrypoint's config files from any YAML: loaded or refused, never a panic.
#![no_main]

use std::sync::LazyLock;

use ark_api::config::Config;
use ark_api::entrypoint_config::EntrypointConfig;
use libfuzzer_sys::fuzz_target;

static PATH: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
    std::env::temp_dir().join(format!("ark-api-config-fuzz-{}.yaml", std::process::id()))
});

fuzz_target!(|data: &[u8]| {
    std::fs::write(&*PATH, data).unwrap();
    let _ = Config::load(&PATH);
    let _ = EntrypointConfig::load(&PATH);
});
