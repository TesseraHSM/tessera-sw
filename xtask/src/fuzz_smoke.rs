// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Xtask to smoke-test every fuzz target.

use clap::Parser;
use xshell::cmd;
use xshell::Shell;

use crate::common::resolve_fuzz_toolchain;
use crate::common::test_arg;
use crate::common::with_test_arg;
use crate::common::API_REV_1_0;
use crate::common::API_REV_1_1;
use crate::common::API_REV_2_0;
use crate::common::TEST_ARGS_ENV;
use crate::Xtask;
use crate::XtaskCtx;

/// Xtask to smoke-test every fuzz target.
#[derive(Parser)]
#[clap(about = "Run fuzz smoke tests")]
pub struct FuzzSmoke {
    /// DDI transport to test against (set as `transport` in `TSRA_TEST_ARGS`)
    #[clap(long, value_parser = crate::common::TRANSPORTS)]
    pub transport: Option<String>,

    /// API revision to test against (TBOR targets use at least 1.1)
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
        let rust_toolchain = resolve_fuzz_toolchain(self.toolchain, sh.var("RUST_TOOLCHAIN").ok());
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

        let args = sh.var(TEST_ARGS_ENV).unwrap_or_default();
        let api_rev = test_arg(&args, "api_rev");

        for (index, target) in targets.split_whitespace().enumerate() {
            // Skip MBOR targets for the effective device revision.
            if api_rev.as_deref() == Some(API_REV_2_0) && target.starts_with("fuzz_mbor_") {
                println!("Skipping {target} for API revision {API_REV_2_0}: MBOR targets are not supported on duo firmware");
                continue;
            }

            let target_args = target_test_args(target, &args);
            if target_args != args {
                println!(
                    "Using API revision {API_REV_1_1} for {target}: TBOR requires API 1.1 or later"
                );
            }
            let _test_args = sh.push_env(TEST_ARGS_ENV, target_args);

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

fn target_test_args(target: &str, args: &str) -> String {
    if target.starts_with("fuzz_tbor_") && test_arg(args, "api_rev").as_deref() == Some(API_REV_1_0)
    {
        with_test_arg(args, "api_rev", API_REV_1_1, true)
    } else {
        args.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::target_test_args;

    #[test]
    fn tbor_targets_raise_uno_revision_to_1_1() {
        let args = "transport=sock;api_rev=1_0;server_bin=simulator";
        assert_eq!(
            target_test_args("fuzz_tbor_aes_encrypt_decrypt", args),
            "transport=sock;api_rev=1_1;server_bin=simulator",
        );
    }

    #[test]
    fn other_target_revisions_are_preserved() {
        for (target, args) in [
            (
                "fuzz_mbor_aes_encrypt_decrypt",
                "transport=sock;api_rev=1_0",
            ),
            (
                "fuzz_tbor_aes_encrypt_decrypt",
                "transport=sock;api_rev=1_1",
            ),
            (
                "fuzz_tbor_aes_encrypt_decrypt",
                "transport=sock;api_rev=1_2",
            ),
            (
                "fuzz_tbor_aes_encrypt_decrypt",
                "transport=sock;api_rev=2_0",
            ),
            ("fuzz_tbor_aes_encrypt_decrypt", "transport=sock"),
        ] {
            assert_eq!(target_test_args(target, args), args, "{target}: {args}");
        }
    }
}
