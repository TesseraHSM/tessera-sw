// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Xtask to run various repo-specific checks

use clap::Parser;

use crate::audit::Audit;
use crate::cbindgen::Cbindgen;
use crate::clippy::Clippy;
#[cfg(not(target_os = "windows"))]
use crate::common::with_test_arg;
#[cfg(not(target_os = "windows"))]
use crate::common::API_REV_1_0;
#[cfg(not(target_os = "windows"))]
use crate::common::API_REV_2_0;
#[cfg(not(target_os = "windows"))]
use crate::common::TEST_ARGS_ENV;
use crate::copyright::Copyright;
use crate::coverage::Coverage;
use crate::coverage_report::CoverageReport;
use crate::fmt::Fmt;
#[cfg(not(target_os = "windows"))]
use crate::fuzz_build::FuzzBuild;
#[cfg(not(target_os = "windows"))]
use crate::fuzz_smoke::FuzzSmoke;
use crate::fw_precheck::FwPrecheck;
use crate::nextest::Nextest;
use crate::nextest_report::NextestReport;
use crate::setup::Setup;
use crate::validate_members::ValidateMembers;
use crate::Xtask;
use crate::XtaskCtx;
use crate::NIGHTLY_TOOLCHAIN;

#[derive(Parser, Debug, Clone, Default)]
struct Stage {
    /// Run setup checks
    #[clap(long)]
    setup: bool,
    /// Run copyright checks
    #[clap(long)]
    copyright: bool,
    /// Run cbindgen committed-header check
    #[clap(long)]
    cbindgen: bool,
    /// Run validate members checks
    #[clap(long)]
    validate_members: bool,
    /// Run audit checks
    #[clap(long)]
    audit: bool,
    /// Run formatting checks
    #[clap(long)]
    fmt: bool,
    /// Run clippy checks
    #[clap(long)]
    clippy: bool,
    /// Run code coverage
    #[clap(long)]
    coverage: bool,
    /// Run code coverage-report
    #[clap(long)]
    coverage_report: bool,
    /// Run nextest with cli options (features, package, profile, exclude)
    #[clap(long, conflicts_with_all = ["nextest_min", "nextest_full"])]
    nextest: bool,
    /// Run default nextest tests (skip the extra sock resource-count runs)
    #[clap(long, conflicts_with_all = ["nextest", "nextest_full"])]
    nextest_min: bool,
    /// Run the full nextest tests
    #[clap(long, conflicts_with_all = ["nextest", "nextest_min"])]
    nextest_full: bool,
    /// Run nextest-report
    #[clap(long)]
    nextest_report: bool,
    /// Run fuzz build
    #[clap(long)]
    fuzz_build: bool,
    /// Run fuzz smoke tests against Uno firmware
    #[clap(long)]
    fuzz_smoke_uno: bool,
    /// Run fuzz smoke tests against Duo firmware
    #[clap(long)]
    fuzz_smoke_duo: bool,
    /// Run firmware precheck
    #[clap(long)]
    fw_precheck: bool,
}

impl Stage {
    /// Merge another `Stage` into this one
    fn merge(&mut self, other: &Stage) {
        self.setup = self.setup || other.setup;
        self.copyright = self.copyright || other.copyright;
        self.cbindgen = self.cbindgen || other.cbindgen;
        self.validate_members = self.validate_members || other.validate_members;
        self.audit = self.audit || other.audit;
        self.fmt = self.fmt || other.fmt;
        self.clippy = self.clippy || other.clippy;
        self.coverage = self.coverage || other.coverage;
        self.coverage_report = self.coverage_report || other.coverage_report;
        self.nextest = self.nextest || other.nextest;
        self.nextest_min = self.nextest_min || other.nextest_min;
        self.nextest_full = self.nextest_full || other.nextest_full;
        self.nextest_report = self.nextest_report || other.nextest_report;
        self.fuzz_smoke_uno = self.fuzz_smoke_uno || other.fuzz_smoke_uno;
        self.fuzz_smoke_duo = self.fuzz_smoke_duo || other.fuzz_smoke_duo;
        self.fw_precheck = self.fw_precheck || other.fw_precheck;
        self.fuzz_build = self.fuzz_build || other.fuzz_build;
    }

    /// Return a Stage instance with minimal checks enabled (fmt, clippy, nextest_min, fuzz_build, and fw_precheck)
    fn min() -> Stage {
        Stage {
            setup: false,
            copyright: false,
            cbindgen: false,
            validate_members: false,
            audit: false,
            fmt: true,
            clippy: true,
            coverage: false,
            coverage_report: false,
            nextest: false,
            nextest_min: true,
            nextest_full: false,
            nextest_report: false,
            fuzz_build: true,
            fuzz_smoke_uno: false,
            fuzz_smoke_duo: false,
            fw_precheck: true,
        }
    }

    /// Return a Stage instance with full checks enabled (everything except coverage, coverage_report & nextest_report)
    fn full() -> Stage {
        Stage {
            setup: true,
            copyright: true,
            // cbindgen is verified via the dedicated `--cbindgen` CI step rather
            // than the cross-platform presets, since it hard-requires
            // clang-format-18 (not available on all local/Windows setups).
            cbindgen: false,
            validate_members: true,
            audit: true,
            fmt: true,
            clippy: true,
            coverage: false,        // coverage is optional
            coverage_report: false, // coverage report is optional (intended only for CI)
            nextest: false,
            nextest_min: false,
            nextest_full: true,
            nextest_report: false, // nextest report is optional (intended only for CI)
            fuzz_build: true,
            fuzz_smoke_uno: true,
            fuzz_smoke_duo: true,
            fw_precheck: true,
        }
    }

    /// Return a Stage instance with all checks enabled
    fn all() -> Stage {
        Stage {
            setup: true,
            copyright: true,
            // See `full()`: verified via the dedicated `--cbindgen` CI step.
            cbindgen: false,
            validate_members: true,
            audit: true,
            fmt: true,
            clippy: true,
            coverage: true,
            coverage_report: true,
            nextest: false,     // subset of nextest_full
            nextest_min: false, // subset of nextest_full
            nextest_full: true,
            nextest_report: true,
            fuzz_build: true,
            fuzz_smoke_uno: true,
            fuzz_smoke_duo: true,
            fw_precheck: true,
        }
    }
}

/// Xtask to run various repo-specific checks
#[derive(Parser)]
#[clap(about = "Run various checks")]
pub struct Precheck {
    /// Specify which checks to run
    #[clap(flatten)]
    stage: Option<Stage>,
    /// Run the full set of checks:
    /// setup, copyright, validate_members, audit, fmt, clippy, nextest_full,
    /// fuzz_smoke_uno, fuzz_smoke_duo, fw_precheck
    #[clap(
        long,
        conflicts_with = "all",
        conflicts_with_all = ["nextest", "nextest_min", "nextest_full"]
    )]
    pub full: bool,
    /// Run all checks
    #[clap(
        long,
        conflicts_with = "full",
        conflicts_with_all = ["nextest", "nextest_min", "nextest_full"]
    )]
    pub all: bool,
    /// Skip taplo (TOML formatting) (used with --fmt)
    #[clap(long)]
    pub skip_taplo: bool,
    /// Skip audit (used with --audit/--full/--all)
    #[clap(long)]
    pub skip_audit: bool,
    /// Skip Clang formatting (used with --fmt)
    #[clap(long)]
    pub skip_clang: bool,
    /// Skip cleaning existing llvm-cov artifacts before running coverage
    #[clap(long)]
    pub skip_clean: bool,
    /// Skip specifying toolchain for formatting checks (used with --fmt)
    #[clap(long)]
    skip_toolchain: bool,
    /// Crates to exclude (used with --clippy/--nextest/--nextest-min/--nextest-full/--coverage)
    #[clap(long = "exclude")]
    exclude: Vec<String>,
    /// Package to run tests for (used with --nextest/--coverage)
    #[clap(long, short = 'p')]
    package: Option<String>,
    /// Features to enable when running tests (used with --nextest/--coverage)
    #[clap(long, short = 'F')]
    features: Option<String>,
    /// Test filterset (see https://nexte.st/docs/filtersets) (used with --nextest/--coverage)
    #[clap(long, short = 'E')]
    filterset: Option<String>,
    /// The nextest profile to use (used with --nextest/--nextest-min/--nextest-full)
    #[clap(long)]
    profile: Option<String>,
    /// Pass through to `cargo install --config`; accepts either `KEY=VALUE`
    /// or a path to a Cargo `config.toml` file.
    /// Only used for --setup ignored otherwise.
    #[clap(long)]
    pub config: Option<String>,
    /// Do not append the default build location of the tsra_api_native object file to LLVM_COV_FLAGS (used with --coverage-report)
    #[clap(long)]
    pub no_default_native: bool,
    /// Additional paths to object files to append to LLVM_COV_FLAGS (used with --coverage-report)
    #[clap(long)]
    pub additional_obj_paths: Vec<String>,
    /// The nextest test target to run (used with --nextest/--coverage)
    #[clap(long)]
    pub test: Option<String>,
    /// Test name filters (used with --nextest/--coverage)
    #[clap(long)]
    filter: Vec<String>,
    /// DDI transport to test against, set as `transport` in `TSRA_TEST_ARGS` (used with --nextest/--coverage)
    #[clap(long, value_parser = crate::common::TRANSPORTS)]
    transport: Option<String>,
    /// API revision the API, MBOR and TBOR tests run at, set as `api_rev` in `TSRA_TEST_ARGS` (used with --nextest/--coverage)
    #[clap(long, value_parser = crate::common::API_REVS)]
    api_rev: Option<String>,
}

impl Xtask for Precheck {
    fn run(self, ctx: XtaskCtx) -> anyhow::Result<()> {
        log::trace!("running precheck");

        // choose defaults based on --all/--full flags & whether CLI-provided stages exist
        let mut stage = if self.all {
            Stage::all()
        } else if self.full {
            Stage::full()
        } else if self.stage.is_some() {
            Stage::default()
        } else {
            Stage::min()
        };

        if let Some(stage_cli) = self.stage {
            // merge defaults with CLI-provided stages
            stage.merge(&stage_cli);
        }

        if stage.setup {
            Setup {
                force: false,
                config: self.config,
                skip_taplo: self.skip_taplo,
                skip_audit: self.skip_audit,
            }
            .run(ctx.clone())?;
        }

        // Run Copyright
        if stage.copyright {
            Copyright { fix: false }.run(ctx.clone())?;
        }

        // Verify the committed cbindgen header is up to date
        if stage.cbindgen {
            Cbindgen {
                fix: false,
                clang_format_executable: "clang-format-18".to_string(),
            }
            .run(ctx.clone())?;
        }

        // Run ValidateMembers
        if stage.validate_members {
            ValidateMembers {
                fix: false,
                skip_taplo: self.skip_taplo,
            }
            .run(ctx.clone())?;
        }

        // Run Audit
        if stage.audit && !self.skip_audit {
            Audit {}.run(ctx.clone())?;
        }

        // Cargo format
        if stage.fmt {
            Fmt {
                fix: false,                  // Do not fix formatting issues by default
                skip_taplo: self.skip_taplo, // Pass through skip_taplo flag
                skip_clang: self.skip_clang, // Pass through skip_clang flag
                toolchain: if self.skip_toolchain {
                    None
                } else {
                    Some(NIGHTLY_TOOLCHAIN.to_string()) // Use pinned nightly toolchain by default
                },
            }
            .run(ctx.clone())?;
        }

        // Cargo Clippy
        if stage.clippy {
            Clippy {
                exclude: self.exclude.clone(),
            }
            .run(ctx.clone())?;
        }

        if stage.nextest {
            Nextest {
                features: self.features.clone(),
                package: self.package.clone(),
                no_default_features: false,
                filterset: self.filterset.clone(),
                profile: self.profile.clone(),
                exclude: self.exclude.clone(),
                test: self.test.clone(),
                filter: self.filter.clone(),
                transport: self.transport.clone(),
                api_rev: self.api_rev.clone(),
            }
            .run(ctx.clone())?;
        }

        if stage.nextest_min {
            let tests = default_tests(&self.exclude, self.profile.clone());
            run_tests(tests, false, self.skip_clean, ctx.clone())?;
        }

        if stage.nextest_full {
            // Run default tests
            let tests = default_tests(&self.exclude, self.profile.clone());
            run_tests(tests, false, self.skip_clean, ctx.clone())?;

            #[cfg(not(target_os = "windows"))]
            {
                // Run sock tests with the extra partition resource counts
                for (count, test) in resource_count_tests(&self.exclude, self.profile.clone()) {
                    let prev = std::env::var(TEST_ARGS_ENV).ok();
                    std::env::set_var(
                        TEST_ARGS_ENV,
                        with_test_arg(
                            prev.as_deref().unwrap_or_default(),
                            "resource_count",
                            &count.to_string(),
                            true,
                        ),
                    );
                    let result = test.run(ctx.clone());
                    match prev {
                        Some(prev) => std::env::set_var(TEST_ARGS_ENV, prev),
                        None => std::env::remove_var(TEST_ARGS_ENV),
                    }
                    result?;
                }
            }
        }

        // Run code coverage
        if stage.coverage {
            if self.package.is_none()
                && self.features.is_none()
                && self.transport.is_none()
                && self.api_rev.is_none()
                && self.filterset.is_none()
                && self.test.is_none()
                && self.filter.is_empty()
            {
                // Run default tests with coverage
                let tests = default_tests(&self.exclude, self.profile.clone());
                run_tests(tests, true, self.skip_clean, ctx.clone())?;
            } else {
                Coverage {
                    features: self.features.clone(),
                    package: self.package.clone(),
                    no_default_features: false,
                    filterset: self.filterset.clone(),
                    profile: self.profile.clone(),
                    exclude: self.exclude.clone(),
                    test: self.test.clone(),
                    filter: self.filter.clone(),
                    skip_clean: self.skip_clean,
                    transport: self.transport.clone(),
                    api_rev: self.api_rev.clone(),
                }
                .run(ctx.clone())?;
            }
        }

        // Run nextest report
        if stage.nextest_report {
            NextestReport {}.run(ctx.clone())?;
        }

        // Run code coverage report
        if stage.coverage_report {
            CoverageReport {
                no_default_native: self.no_default_native,
                additional_obj_paths: self.additional_obj_paths.clone(),
            }
            .run(ctx.clone())?;
        }

        #[cfg(not(target_os = "windows"))]
        {
            if stage.fuzz_build {
                FuzzBuild {
                    toolchain: Some(NIGHTLY_TOOLCHAIN.to_string()),
                }
                .run(ctx.clone())?;
            }

            if stage.fuzz_smoke_uno {
                FuzzSmoke {
                    transport: Some("sock".to_string()),
                    api_rev: Some(API_REV_1_0.to_string()),
                    toolchain: Some(NIGHTLY_TOOLCHAIN.to_string()),
                }
                .run(ctx.clone())?;
            }

            if stage.fuzz_smoke_duo {
                FuzzSmoke {
                    transport: Some("sock".to_string()),
                    api_rev: Some(API_REV_2_0.to_string()),
                    toolchain: Some(NIGHTLY_TOOLCHAIN.to_string()),
                }
                .run(ctx.clone())?;
            }
        }

        #[cfg(target_os = "windows")]
        {
            if stage.fuzz_build || stage.fuzz_smoke_uno || stage.fuzz_smoke_duo {
                println!("Fuzz build and smoke tests are not supported on Windows");
            }
        }

        if stage.fw_precheck {
            FwPrecheck {
                skip_audit: self.skip_audit,
                // skip firmware setup if root setup already ran
                skip_setup: stage.setup,
            }
            .run(ctx.clone())?;
        }

        log::trace!("done precheck");
        Ok(())
    }
}

// Helper function to define test parameters for --nextest-min, --nextest-full and --coverage
fn default_tests(exclude: &[String], profile: Option<String>) -> Vec<Nextest> {
    let mut tests = Vec::new();

    let mut sock_exclude = exclude.to_owned();

    for pkg in [
        "tsra_api_tests",
        "provider-integration-tests-cli",
        "provider-integration-tests-capi",
        "provider-integration-tests-nginx",
    ] {
        if !sock_exclude.iter().any(|e| e == pkg) {
            sock_exclude.push(pkg.to_string());
        }
    }

    // Run all tests against the sock transport (except tsra_api_tests)
    // CI job: test_*_emu
    tests.push(Nextest {
        features: None,
        package: None,
        no_default_features: false,
        filterset: None,
        profile: profile.clone().or(Some("ci-sock".to_string())),
        exclude: sock_exclude,
        test: None,
        filter: vec![],
        transport: Some("sock".to_string()),
        api_rev: None,
    });

    // Run tsra_api_tests
    // CI job: test_*_api
    if !exclude.iter().any(|e| e == "tsra_api_tests") {
        tests.push(Nextest {
            features: None,
            package: Some("tsra_api_tests".to_string()),
            no_default_features: false,
            filterset: None,
            profile: profile.clone().or(Some("ci-api".to_string())),
            exclude: exclude.to_owned(),
            test: None,
            filter: vec![],
            transport: Some("sock".to_string()),
            api_rev: Some("1_0".to_string()),
        });
    }

    // Run tsra_api_tests with EX sessions against sock
    // CI job: test_*_api
    if !exclude.iter().any(|e| e == "tsra_api_tests") {
        tests.push(Nextest {
            features: None,
            package: Some("tsra_api_tests".to_string()),
            no_default_features: false,
            filterset: None,
            profile: profile.clone().or(Some("ci-api-ex".to_string())),
            exclude: exclude.to_owned(),
            test: None,
            filter: vec![],
            transport: Some("sock".to_string()),
            api_rev: Some("1_1".to_string()),
        });
    }

    // Run tsra_api_tests at API revision 1.2
    // CI job: test_*_api
    if !exclude.iter().any(|e| e == "tsra_api_tests") {
        tests.push(Nextest {
            features: None,
            package: Some("tsra_api_tests".to_string()),
            no_default_features: false,
            filterset: None,
            profile: profile.clone().or(Some("ci-api-1-2".to_string())),
            exclude: exclude.to_owned(),
            test: None,
            filter: vec![],
            transport: Some("sock".to_string()),
            api_rev: Some("1_2".to_string()),
        });
    }

    // Run tsra_api_tests at API revision 2.0, which the sock server hosts
    // on Duo
    // CI job: test_*_api
    if !exclude.iter().any(|e| e == "tsra_api_tests") {
        tests.push(Nextest {
            features: None,
            package: Some("tsra_api_tests".to_string()),
            no_default_features: false,
            filterset: None,
            profile: profile.clone().or(Some("ci-api-duo".to_string())),
            exclude: exclude.to_owned(),
            test: None,
            filter: vec![],
            transport: Some("sock".to_string()),
            api_rev: Some("2_0".to_string()),
        });
    }

    tests
}

// Helper function to define the Linux-specific tsra_ddi sock runs with extra
// partition resource counts. Each entry is (resource count, test run).
#[cfg(not(target_os = "windows"))]
fn resource_count_tests(exclude: &[String], profile: Option<String>) -> Vec<(u32, Nextest)> {
    let mut tests = Vec::new();

    if !exclude.iter().any(|e| e == "tsra_ddi_mbor_types") {
        // CI job: test_ubuntu_misc
        for count in [4u32, 64] {
            tests.push((
                count,
                Nextest {
                    features: None,
                    package: Some("tsra_ddi_mbor_types".to_string()),
                    no_default_features: false,
                    filterset: None,
                    profile: profile.clone().or(Some(format!("ci-sock-res-{count}"))),
                    exclude: exclude.to_owned(),
                    test: None,
                    filter: vec![],
                    transport: Some("sock".to_string()),
                    api_rev: None,
                },
            ));
        }
    }

    tests
}

// Helper function to run tests defined by other helper functions
fn run_tests(
    tests: Vec<Nextest>,
    coverage: bool,
    skip_clean: bool,
    ctx: XtaskCtx,
) -> anyhow::Result<()> {
    let mut first_run = true;
    for test in tests {
        if coverage {
            let mut cov = Coverage::from(test);
            // Clean at most once; if the user requested --skip-clean, never clean.
            cov.skip_clean = !first_run || skip_clean;
            first_run = false;
            cov.run(ctx.clone())?;
        } else {
            test.run(ctx.clone())?;
        }
    }
    Ok(())
}
