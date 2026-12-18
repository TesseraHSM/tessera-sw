// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Writes `decoder.rs`: the placeholders that Uno's decoder renders, from its
//! table (`tsra_log_map::PLACEHOLDERS`), for the check that the build's
//! `TSRA_LOG_PLACEHOLDERS` lists only those.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo must set OUT_DIR"));
    let placeholders: Vec<String> = tsra_log_map::PLACEHOLDERS
        .iter()
        .map(|(placeholder, _)| format!("{placeholder:?}"))
        .collect();
    fs::write(
        out.join("decoder.rs"),
        format!(
            "/// The placeholders that Uno's decoder renders, each without its braces.\n\
             const DECODER_PLACEHOLDERS: &[&str] = &[{}];\n",
            placeholders.join(", ")
        ),
    )
    .expect("write decoder.rs to OUT_DIR");
    println!("cargo:rerun-if-changed=build.rs");
}
