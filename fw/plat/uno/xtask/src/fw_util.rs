// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Shared helpers for firmware xtask commands.

use std::fs;
use std::path::PathBuf;

use anyhow::Context;
use toml_edit::DocumentMut;
pub use tsra_reggen::NIGHTLY_TOOLCHAIN;

use crate::XtaskCtx;

/// Feature that builds the firmware for the bulk-crypto fastpath firmware
/// instead of the PQC one (`tsra_fw_uno_pal/bulk_crypto`).  Given in
/// `package/feature` form because the firmware workspace is virtual.
pub const BULK_CRYPTO_FEATURE: &str = "tsra_fw_uno_app/bulk_crypto";

/// Features of the validation firmware: the HSM's test hooks and FIPS
/// validation hooks.
pub const VALIDATION_FEATURES: &str =
    "tsra_fw_uno_pal/tsra_test_hooks,tsra_fw_uno_pal/fips_validation_hooks";

/// Features of the validation admin core firmware: its FIPS validation
/// hooks.
pub const ADMIN_VALIDATION_FEATURES: &str = "tsra_fw_uno_admin_app/fips_validation_hooks";

/// The admin core's `bulk_crypto` feature. The build adds it whenever the
/// firmware is built with the HSM's `bulk_crypto`, which changes the
/// self-tests the HSM runs.
pub const ADMIN_BULK_CRYPTO_FEATURE: &str = "tsra_fw_uno_admin_app/bulk_crypto";

/// The features that select the HSM's `bulk_crypto`: the app's and the
/// PAL's, which it enables and which decides the HSM's self-tests.
const HSM_BULK_CRYPTO_FEATURES: [&str; 2] = [BULK_CRYPTO_FEATURE, "tsra_fw_uno_pal/bulk_crypto"];

/// The features that select the admin core's `bulk_crypto`: the app's and
/// the PAL's, which it enables.
const ADMIN_BULK_CRYPTO_FEATURES: [&str; 2] = [
    ADMIN_BULK_CRYPTO_FEATURE,
    "tsra_fw_uno_admin_pal/bulk_crypto",
];

/// The features of a Cargo feature list, separated by commas or whitespace
/// as Cargo takes them.
fn feature_list(features: Option<&str>) -> impl Iterator<Item = &str> {
    features
        .into_iter()
        .flat_map(|list| list.split(|c: char| c == ',' || c.is_whitespace()))
        .filter(|f| !f.is_empty())
}

/// Whether the firmware `features` select the HSM's `bulk_crypto`.
fn has_bulk_crypto(features: Option<&str>) -> bool {
    feature_list(features).any(|f| HSM_BULK_CRYPTO_FEATURES.contains(&f))
}

/// The comma-separated admin core features for a build with the firmware
/// `features` and the requested `admin_features`. The admin core's
/// `bulk_crypto` follows the HSM's: it is added when the HSM has it, and
/// requesting it without the HSM's is an error, since the images would
/// then disagree on the self-tests the HSM runs.
pub fn admin_features(
    features: Option<&str>,
    admin_features: Option<&str>,
) -> anyhow::Result<String> {
    let mut list: Vec<&str> = feature_list(admin_features).collect();
    let hsm = has_bulk_crypto(features);
    let admin = list.iter().any(|f| ADMIN_BULK_CRYPTO_FEATURES.contains(f));
    anyhow::ensure!(
        hsm || !admin,
        "the admin core's bulk_crypto follows the firmware's: build with --features {BULK_CRYPTO_FEATURE} instead"
    );
    if hsm && !admin {
        list.push(ADMIN_BULK_CRYPTO_FEATURE);
    }
    Ok(list.join(","))
}

/// Resolved firmware workspace paths.
#[derive(Debug)]
pub struct FwPaths {
    /// Firmware workspace directory (SP firmware).
    pub fw_dir: PathBuf,

    /// Fastpath PQC firmware workspace directory.
    pub pqc_dir: PathBuf,

    /// Admin core firmware workspace directory (`fw/admin/plat/uno`).
    pub admin_dir: PathBuf,

    /// Default release ELF path for the firmware app binary.
    pub elf: PathBuf,
}

impl FwPaths {
    /// Resolve the firmware workspace directory and default ELF path.
    pub fn new(ctx: &XtaskCtx) -> anyhow::Result<Self> {
        let fw_dir = ctx.root.join("fw");
        let workspace_toml = fw_dir.join("Cargo.toml");
        anyhow::ensure!(
            workspace_toml.exists(),
            "no firmware workspace at {}",
            workspace_toml.display()
        );

        let pqc_dir = ctx.root.join("pqc");
        let pqc_toml = pqc_dir.join("Cargo.toml");
        anyhow::ensure!(
            pqc_toml.exists(),
            "no fastpath PQC workspace at {}",
            pqc_toml.display()
        );

        let admin_dir = ctx.root.join("../../admin/plat/uno");
        let admin_toml = admin_dir.join("Cargo.toml");
        anyhow::ensure!(
            admin_toml.exists(),
            "no admin firmware workspace at {}",
            admin_toml.display()
        );

        let app_toml = app_toml_path(&fw_dir);
        let bin_name = read_bin_name(&app_toml).with_context(|| {
            format!(
                "failed to discover firmware binary name from {}",
                app_toml.display()
            )
        })?;
        let elf = fw_dir
            .join("target")
            .join("thumbv7em-none-eabi")
            .join("release")
            .join(bin_name);

        Ok(Self {
            fw_dir,
            pqc_dir,
            admin_dir,
            elf,
        })
    }

    /// Firmware workspace directories that build for the thumb target with
    /// nightly: the SP firmware, the fastpath PQC firmware and the admin
    /// core firmware. Each entry is a `(label, directory)` pair for logging.
    pub fn firmware_workspaces(&self) -> [(&'static str, &std::path::Path); 3] {
        [
            ("firmware", self.fw_dir.as_path()),
            ("fastpath PQC", self.pqc_dir.as_path()),
            ("admin", self.admin_dir.as_path()),
        ]
    }
}

fn app_toml_path(fw_dir: &std::path::Path) -> PathBuf {
    let app_toml = fw_dir.join("app").join("Cargo.toml");
    if app_toml.exists() {
        app_toml
    } else {
        fw_dir.join("Cargo.toml")
    }
}

fn read_bin_name(app_toml: &std::path::Path) -> anyhow::Result<String> {
    let toml = fs::read_to_string(app_toml)?;
    let doc = toml.parse::<DocumentMut>()?;

    if let Some(bin_name) = doc["bin"]
        .as_array_of_tables()
        .and_then(|bins| bins.iter().find_map(|bin| bin["name"].as_str()))
    {
        return Ok(bin_name.to_string());
    }

    if let Some(package_name) = doc["package"]["name"].as_str() {
        return Ok(package_name.to_string());
    }

    anyhow::bail!(
        "missing [[bin]] name and package name in {}",
        app_toml.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsm_bulk_crypto_in_any_spelling() {
        assert!(has_bulk_crypto(Some("tsra_fw_uno_pal/bulk_crypto")));
        assert!(has_bulk_crypto(Some("a/b tsra_fw_uno_app/bulk_crypto")));
        assert!(has_bulk_crypto(Some("a/b,\ttsra_fw_uno_pal/bulk_crypto ")));
        assert!(!has_bulk_crypto(Some(VALIDATION_FEATURES)));
        assert!(!has_bulk_crypto(None));
    }

    #[test]
    fn admin_bulk_crypto_follows_the_hsm() {
        let hooks = ADMIN_VALIDATION_FEATURES;
        let both = format!("{hooks},{ADMIN_BULK_CRYPTO_FEATURE}");
        let pal = "tsra_fw_uno_pal/bulk_crypto";
        assert_eq!(admin_features(Some(pal), Some(hooks)).unwrap(), both);
        assert_eq!(admin_features(Some(pal), Some(&both)).unwrap(), both);
        assert_eq!(admin_features(None, Some(hooks)).unwrap(), hooks);
        assert_eq!(admin_features(None, None).unwrap(), "");
        let admin_pal = "tsra_fw_uno_admin_pal/bulk_crypto";
        assert!(admin_features(None, Some(admin_pal)).is_err());
        assert!(admin_features(Some(VALIDATION_FEATURES), Some(&both)).is_err());
    }
}
