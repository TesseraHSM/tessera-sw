// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Xtask to smoke-test every fuzz target.

use clap::Parser;
use xshell::cmd;
use xshell::Shell;

use crate::common::resolve_fuzz_toolchain;
use crate::common::API_REV_2_0;
use crate::Xtask;
use crate::XtaskCtx;

/// Xtask to smoke-test every fuzz target.
#[derive(Parser)]
#[clap(about = "Run fuzz smoke tests")]
pub struct FuzzSmoke {
    /// DDI transport to test against (set as `transport` in `TSRA_TEST_ARGS`)
    #[clap(long, value_parser = crate::common::TRANSPORTS)]
    pub transport: Option<String>,

    /// API revision to test against (set as `api_rev` in `TSRA_TEST_ARGS`)
    #[clap(long, value_parser = crate::common::API_REVS)]
    pub api_rev: Option<String>,

    /// Override toolchain to use for fuzz smoke tests (defaults to RUST_TOOLCHAIN or the pinned nightly)
    #[clap(long)]
    pub toolchain: Option<String>,
}

impl Xtask for FuzzSmoke {
    fn run(self, ctx: XtaskCtx) -> anyhow::Result<()> {
        log::trace!("running fuzz smoke tests");

        let sh = Shell::new()?;
        let rust_toolchain = resolve_fuzz_toolchain(self.toolchain, sh.var("RUST_TOOLCHAIN").ok())?;
        let rust_toolchain = format!("+{rust_toolchain}");

        // Elevate warnings to errors, but do not clobber existing RUSTFLAGS (e.g., custom linker)
        let existing = sh.var("RUSTFLAGS").unwrap_or_default();
        let new_rf = if existing.trim().is_empty() {
            "-D warnings".to_string()
        } else {
            format!("{existing} -D warnings")
        };
        sh.set_var("RUSTFLAGS", new_rf);

        // Elevate cargo build warnings to errors
        sh.set_var("CARGO_BUILD_WARNINGS", "deny");

        crate::common::prepare_test_env(
            &sh,
            &Some(rust_toolchain.clone()),
            self.transport.as_deref(),
            self.api_rev.as_deref(),
        )?;

        let fuzz_time = sh.var("FUZZ_TIME").unwrap_or_else(|_| "10".to_string());
        let _dir = sh.push_dir(ctx.root.join("fuzz"));
        let targets = cmd!(sh, "cargo {rust_toolchain} fuzz list").read()?;

        println!("Found fuzz targets:\n{targets}\n");

        let args = sh.var(crate::common::TEST_ARGS_ENV).unwrap_or_default();
        let api_rev = args.split(';').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key.trim() == "api_rev").then(|| value.trim())
        });

        for (index, target) in targets.split_whitespace().enumerate() {
            // Skip MBOR targets for the effective device revision.
            if api_rev == Some(API_REV_2_0) && target.starts_with("fuzz_mbor_") {
                println!("Skipping {target} for API revision {API_REV_2_0}: MBOR targets are not supported on duo firmware");
                continue;
            }

            let seed = (index + 1).to_string();
            println!("[{seed}] Fuzzing {target} for {fuzz_time} seconds...");
            cmd!(
                sh,
                "cargo {rust_toolchain} fuzz run {target} --features autostart-isolated --
                 -max_total_time={fuzz_time} -seed={seed} -print_final_stats=1"
            )
            .run()?;
            println!();
        }

        log::trace!("done fuzz smoke tests");
        Ok(())
    }
}
