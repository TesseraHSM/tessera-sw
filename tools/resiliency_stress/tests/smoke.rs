// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

struct TestDirectory(PathBuf);

impl Drop for TestDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove smoke-test directory");
    }
}

fn run(args: &[&str]) -> Output {
    run_with_transport(args, None)
}

fn run_with_transport(args: &[&str], transport: Option<&str>) -> Output {
    let directory = TestDirectory(std::env::temp_dir().join(format!(
        "tsra-stress-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos()
    )));
    fs::create_dir(&directory.0).expect("create smoke-test directory");
    let mut command = Command::new(env!("CARGO_BIN_EXE_resiliency_stress"));
    command
        .args(args)
        .current_dir(&directory.0)
        .env("TMPDIR", &directory.0)
        .env("TMP", &directory.0)
        .env("TEMP", &directory.0)
        .env_remove("TSRA_USE_TPM")
        .env_remove("TSRA_DDI_ARGS");
    if let Some(transport) = transport {
        command.env("TSRA_DDI_ARGS", transport);
    }
    let output = command.output().expect("run stress tool");
    if !output.status.success() {
        for entry in fs::read_dir(&directory.0).expect("read test logs") {
            let path = entry.expect("test directory entry").path();
            if path.extension().is_some_and(|ext| ext == "log") {
                eprintln!(
                    "{}:\n{}",
                    path.display(),
                    fs::read_to_string(&path).expect("read child log")
                );
            }
        }
    }
    output
}

#[test]
fn unsupported_inputs_fail_before_device_access() {
    for args in [
        vec!["--workers", "0"],
        vec!["--processes", "0"],
        vec!["--processes", "17"],
        vec!["--random-fault"],
    ] {
        let output = run(&args);
        assert!(!output.status.success(), "accepted {args:?}");
    }
    #[cfg(feature = "emulator")]
    {
        let output = run(&["--processes", "2"]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("not supported"));
    }
}

#[cfg(feature = "emulator")]
#[test]
fn embedded_emulator_runs_crypto_through_resets() {
    let output = run(&[
        "-d", "4", "-w", "1", "-r", "500", "-s", "1", "-o", "aes-cbc", "-e", "0",
    ]);
    assert_successful_resets(&output);
}

#[cfg(all(target_os = "linux", not(feature = "emulator")))]
#[test]
fn external_emulator_runs_both_processes_through_resets() {
    let address = ddi_sock_server::spawn_loopback().expect("start emulator");
    let output = run_with_transport(
        &[
            "-p", "2", "-d", "5", "-w", "1", "-r", "500", "-s", "1", "-o", "aes-cbc", "-e", "0",
        ],
        Some(&format!("transport=sock;sock=tcp://{address}")),
    );
    assert_successful_resets(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let row = stderr
        .lines()
        .find(|line| line.starts_with("  AES-CBC enc+dec:"))
        .expect("per-process AES counters");
    let counts: Vec<u64> = row
        .strip_prefix("  AES-CBC enc+dec:")
        .expect("AES counter prefix")
        .split_whitespace()
        .map(|count| count.parse().expect("numeric counter"))
        .collect();
    assert!(counts[0] > 0 && counts[1] > 0, "{stderr}");
}

#[cfg(any(feature = "emulator", target_os = "linux"))]
fn assert_successful_resets(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let summary = stderr
        .split("=== Final Stats ===")
        .nth(1)
        .expect("final stats");
    let count = |label: &str| -> u64 {
        summary
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap_or_else(|| panic!("missing {label}: {stderr}"))
            .trim()
            .parse()
            .expect("numeric counter")
    };
    assert!(count("Total ops:") > 0, "{stderr}");
    assert!(count("Resets:") > 0, "{stderr}");
    assert_eq!(count("Op errors:"), 0, "{stderr}");
    assert_eq!(count("Reset failures:"), 0, "{stderr}");
}
