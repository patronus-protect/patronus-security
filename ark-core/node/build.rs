// SPDX-License-Identifier: MIT OR Apache-2.0
use std::{env, process::Command};

fn main() {
    napi_build::setup();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        link_clang_runtime();
    }
}

/// ONNX Runtime asks for the macOS version with `__isPlatformVersionAtLeast` from clang's runtime
/// library, which Rust does not link. A Node addon links with missing symbols, so without the
/// library Node aborts with "missing symbol called" when the first model loads.
fn link_clang_runtime() {
    let clang = Command::new("clang")
        .arg("--print-resource-dir")
        .output()
        .expect("clang is needed to build the addon on macOS");
    assert!(clang.status.success(), "clang --print-resource-dir failed");
    let resources = String::from_utf8(clang.stdout).expect("a UTF-8 path");
    println!(
        "cargo:rustc-link-arg-cdylib={}/lib/darwin/libclang_rt.osx.a",
        resources.trim()
    );
}
