// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Firmware build command.

use clap::Parser;
use xshell::cmd;
use xshell::Shell;

use crate::fw_util::has_bulk_crypto;
use crate::fw_util::FwPaths;
use crate::fw_util::ADMIN_BULK_CRYPTO_FEATURE;
use crate::fw_util::NIGHTLY_TOOLCHAIN;
use crate::Xtask;
use crate::XtaskCtx;

/// Build firmware.
#[derive(Parser)]
#[clap(about = "Build firmware")]
pub struct Build {
    /// Features to include in the firmware build.
    #[clap(long)]
    pub features: Option<String>,

    /// Build without the crate's default features.
    #[clap(long)]
    pub no_default_features: bool,

    /// Features to include in the admin firmware build.
    #[clap(long)]
    pub admin_features: Option<String>,
}

impl Xtask for Build {
    fn run(self, ctx: XtaskCtx) -> anyhow::Result<()> {
        let sh = Shell::new()?;
        let fw = FwPaths::new(&ctx)?;
        let toolchain = format!("+{NIGHTLY_TOOLCHAIN}");

        // SP firmware workspace, honouring the requested feature selection.
        {
            let _dir = sh.push_dir(&fw.fw_dir);

            let mut args = vec![toolchain.as_str(), "build", "--release"];
            if self.no_default_features {
                args.push("--no-default-features");
            }
            if let Some(features) = self
                .features
                .as_ref()
                .filter(|features| !features.trim().is_empty())
            {
                args.push("--features");
                args.push(features);
            }

            log::info!("Building firmware...");
            cmd!(sh, "cargo {args...}").run()?;
            log::info!("Firmware build complete.");
        }

        // Fastpath PQC firmware workspace (single feature-less image).
        {
            let _dir = sh.push_dir(&fw.pqc_dir);
            log::info!("Building fastpath PQC firmware...");
            cmd!(sh, "cargo {toolchain} build --release").run()?;
            log::info!("Fastpath PQC firmware build complete.");
        }

        {
            let _dir = sh.push_dir(&fw.admin_dir);

            // The admin core matches the firmware's bulk_crypto setting.
            let mut admin_features: Vec<&str> = self
                .admin_features
                .as_deref()
                .into_iter()
                .flat_map(|list| list.split(','))
                .map(str::trim)
                .filter(|f| !f.is_empty())
                .collect();
            if has_bulk_crypto(self.features.as_deref())
                && !admin_features.contains(&ADMIN_BULK_CRYPTO_FEATURE)
            {
                admin_features.push(ADMIN_BULK_CRYPTO_FEATURE);
            }
            let admin_features = admin_features.join(",");
            let mut args = vec![toolchain.as_str(), "build", "--release"];
            if !admin_features.is_empty() {
                args.push("--features");
                args.push(&admin_features);
            }

            log::info!("Building admin firmware...");
            cmd!(sh, "cargo {args...}").run()?;
            log::info!("Admin firmware build complete.");
        }

        Ok(())
    }
}
