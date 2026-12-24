# Tessera Integrated HSM SDK

## Project Overview

Tessera Integrated HSM (TSRA) SDK is a modular, cross-platform software development kit (SDK) written in Rust. This repository is home to TSRA SDK, its simulator, and its OpenSSL Provider.
Development status: This project is still under development and is not yet ready for deployment.

## Project Structure

- `api/` - Core TSRA SDK implementation
- `crates/` - Shared support libraries
- `ddi/` - Device Data Interface components for interacting with TSRA hardware
- `ddi/sim/` - TSRA functional simulator
- `plugins/ossl_prov/` - OpenSSL Provider implementation
- `xtask/` - Custom build and automation tasks

## Initial Setup

Before running any commands in this document for the first time, restore required dependencies using these steps:

For Linux systems, first install the following 8 Linux packages with the package manager of the distribution:

```
build-essential
clang-format-18
cmake
gcc-arm-none-eabi
libbsd-dev
libssl-dev
pkg-config
rustup
```

e.g. on Ubuntu, you can run the following command to install all required dependencies:

```bash
sudo apt-get install build-essential clang-format-18 cmake gcc-arm-none-eabi libbsd-dev libssl-dev pkg-config rustup
```

For Windows systems, first install Rust via instructions located at <https://rust-lang.org/tools/install/>.

For both Linux and Windows systems, run the following to install all other required dependencies:

```bash
cargo xtask precheck --setup
```

Host-side ML-DSA and ML-KEM use native cryptography, not RustCrypto.
Linux PQC requires OpenSSL 3.5 or newer; native Linux CI uses Ubuntu 26.04's
system OpenSSL packages without building OpenSSL. Older OpenSSL builds still
support classical algorithms but report PQC as unavailable. Windows PQC requires an
updated Windows Server 2025 or Windows 11 24H2 (or newer) with CNG PQC support.
Signing is hedged by default on both platforms. Explicit deterministic ML-DSA
signing is supported by OpenSSL and Uno hardware, but fails explicitly on
Windows CNG; verification accepts either signature variant.

## Build Commands

Before running any commands below, ensure you have finished the initial setup steps.

### Building

Build the project using Cargo xtask:

```bash
cargo xtask build
```

Build specific packages using:

```bash
# Build specific packages you are modifying
cargo xtask build --package <package-name>
```

## Testing

Before running any commands below, ensure you have finished the initial setup steps.

### Unit Tests

Use cargo-nextest (recommended):

```bash
# Run tests in specific packages you are modifying against simulator
cargo xtask nextest --transport sock --package <package-name>
```

The same SDK build supports native hardware and socket connections. Set
`TSRA_DDI_ARGS="transport=sock;sock=tcp://127.0.0.1:1234"` to connect to a
running socket server, or leave it unset for the platform device driver.
Socket servers can front hardware or a simulator; transport selection never
changes credentials, provisioning requirements, or retry policy.

Test runners read `TSRA_TEST_ARGS`, `;`-separated `key=value` pairs (for
example `TSRA_TEST_ARGS="transport=sock;api_rev=1_1"`), and pass connection
settings to the unchanged SDK. The SDK itself never reads this variable.
Unknown keys are an error. Test keys:

- `transport`: `sock` or `ioctl` (the platform device driver); unset means
  `ioctl`.
  `--transport` sets it. With `sock`, each test binary starts an in-process
  `ddi_sock_server` before `main` unless `sock` names an external server.
- `sock`: endpoint of an external `ddi_sock_server`.
- `resource_count`: partition resources of the simulated HSM (default 1; for
  example `4` or `64`). A standalone server reads it only when built with
  `--features test-args`, as xtask does.
- `api_rev`: see below.
- `server_bin`: path to a standalone `ddi_sock_server` binary for tests
  that spawn one; xtask sets it.

Emulator device identity is configured separately with
`TSRA_EMU_ARGS="uds_file=/path/to/device.uds"`. Without a seed file, each
emulator instance uses a fresh ephemeral UDS. See the
[socket server's device UDS configuration](ddi/sock/server/README.md#device-uds)
for the file format, Windows usage, and lifecycle.

### API Revision Modes

`tsra_api_tests` (Rust and C++) selects the session API at runtime from
the `api_rev` key of `TSRA_TEST_ARGS`, written as `MAJOR_MINOR`: `1_0`
for legacy/MBOR `open_session`, or `1_1` (default) and later for EX/TBOR
`open_session_ex`. Tests gate on the minimum revision they need with
`api_rev_at_least(major, minor)` and return early otherwise. `--api-rev` sets
it:

```bash
cargo xtask nextest --transport sock --api-rev 1_1 --package tsra_api_tests
```

EX coverage includes SHA, ECC, RSA, HMAC, HKDF, AES-CBC, and plain-AES key management.
Standalone unmask cases assert that EX returns an unsupported-operation error;
their successful unmask workflows remain legacy-only. AES-GCM/XTS, KBKDF,
generic-secret unmask, and legacy partition/session, cross-partition wrapping-key,
persistence, and resiliency workflows remain legacy-only.

**EX algorithm fixtures reset and finalize every discovered partition, including
hardware partitions. Use only dedicated test partitions.**

The MBOR and TBOR DDI tests read the same key. With an in-process socket
server it also picks the simulated device: unset, `1_0` or `1_1` starts Uno,
and `2_0` starts Duo. MBOR requests carry the selected revision, or 1.1 if
unset; TBOR requests carry the device's own revision, 1.1 on Uno or 2.0 on
Duo. Each DDI device test declares the revisions it runs at with the
`test_with_tracing` test attribute, and at any other revision it prints why
and is skipped (reported as passed):

```rust
#[test(api_rev_at_most(1, 1))] // every MBOR device test
#[test(api_rev_at_least(1, 1))] // every TBOR device test
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))] // an MBOR test that needs 1.1
```

A skipped `#[should_panic]` test panics instead, so it still passes; it can't
give `expected`. The MBOR test hooks tests need exactly 1.1. CI runs the
MBOR tests unpinned (1.1), and the MBOR types tests also pinned to 1.0:

```bash
cargo xtask nextest --transport sock --api-rev 1_0 --package tsra_ddi_mbor_types
```

## Linting and Formatting

Before running any commands below, ensure you have finished the initial setup steps.

### Required Before Each Commit

Always run formatting checks before committing:

```bash
cargo +nightly-2026-11-17 xtask fmt --fix
```

It auto fixes formatting issues. This ensures all source code follows rustfmt standards.

Always run copyright checks before committing:

```bash
cargo xtask copyright --fix
```

It auto fixes copyright issues. This ensures all source code has correct copyright headers.

## Precheck Steps

Before running any commands below, ensure you have finished the initial setup steps.

You can run all checks (setup, build, formatting, copyright, linting, tests, code coverage etc.) against simulator with:

```bash
cargo xtask precheck --all
```

It will run all necessary checks to ensure code quality before committing. It will not auto fix linting, formatting or copyright issues.

## License

See [LICENSE](./LICENSE) for details.
