# Microsoft Tessera HSM Key Storage Provider

A Windows application for the Tessera HSM:

- `tsra_ksp` builds `tsra_ksp.dll`, a CNG key storage provider (see `tsra_ksp/README.md`).
- `tsra_ksp_admin` builds `tsra_ksp_admin.exe`, the Crypto Officer tool.

Both are Windows only; on other targets the crates compile to nothing.

## Building

From the repository root:

```powershell
cargo build -p tsra_ksp -p tsra_ksp_admin
$env:TSRA_TEST_ARGS = 'transport=sock'   # in-process firmware simulator
cargo test -p tsra_ksp -p tsra_ksp_admin
```

The provider is a DLL that CNG loads into its callers. Link the shipped binaries with
Control Flow Guard (and CET shadow-stack compatibility on x64) and optimize the DLL as one
unit:

```powershell
$env:RUSTFLAGS = '-C control-flow-guard -C link-arg=/CETCOMPAT'   # ARM64: '-C control-flow-guard'
cargo build --release -p tsra_ksp -p tsra_ksp_admin `
    --config 'profile.release.lto="fat"' --config profile.release.codegen-units=1
```

The prebuilt standard library is not CFG-instrumented on stable toolchains.