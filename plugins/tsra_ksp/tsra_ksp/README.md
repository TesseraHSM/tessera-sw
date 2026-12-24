# Microsoft Tessera HSM Key Storage Provider

`tsra_ksp` is a CNG key storage provider (KSP) named **Microsoft Tessera HSM Key Storage
Provider**. NCrypt callers create, persist and use keys whose private or secret material
never leaves the HSM: keys persist as device-masked blobs, and every private operation runs
on the device. `tsra_ksp_admin` is the Crypto Officer's command-line tool.

## Session modes

| Mode | Firmware API | Authentication |
|------|--------------|----------------|
| Legacy | 1.0 (MBOR) | Machine ID + PIN credential. The first process after a device reset provisions the partition; later processes rejoin it with the SDK's resiliency data. The owner backup key and POTA come from the TPM (default) or from caller-supplied files. |
| EX | 1.1+ (TBOR secure sessions) | Pinned SHA-384 of the device root SPKI plus the Crypto User PSK, after a Crypto Officer provisions the partition (see Administration). |

`Mode=Auto` picks EX when the partition and configuration support it, otherwise Legacy.
The FIPS policy (`FipsPolicy`) restricts algorithms and key derivation to approved
combinations.

## Algorithms

RSA; ECDSA and ECDH on P-256, P-384 and P-521; AES (CBC, ECB, CFB, CTR, OFB, GCM) and
XTS-AES; HMAC-SHA-256/384/512; ML-DSA-44/65/87; ML-KEM-512/768/1024; HKDF and
SP 800-108 counter-mode HMAC derivation from secret agreements. What a partition exposes
depends on its mode and firmware; the `enumeration_matches_mode` test pins it.

## Configuration

Read from `HKLM\SOFTWARE\Microsoft\Tessera\KSP`; see the table at the top of
`src/config.rs` (mode, device path, state directory, FIPS policy, legacy provisioning
source, pinned EX root and Crypto User PSK file). Machine state lives in `StateDirectory`
(default `%ProgramData%\Microsoft\Tessera\KSP`), which the provider creates with a
restrictive ACL: the legacy credential (protected with the TPM, or DPAPI if no TPM key is
available), the SDK resiliency entries (one file each) and machine key records.

Only SYSTEM and Administrators can read that state, and the provider runs inside each
NCrypt caller, so only processes running as SYSTEM or as an elevated administrator can open
the device. Non-elevated applications and service accounts (IIS application pools, virtual
service accounts) cannot use the provider yet; #229 tracks an access model for them.

The provider reads the configuration each time a provider handle is opened, but a process
keeps its first HSM connection. A FIPS-policy change applies to provider handles opened
after it, and to keys they open or create. A change to any other setting takes effect when
the process restarts.

## Registration

`regsvr32 tsra_ksp.dll` registers the provider with CNG (`DllRegisterServer`);
`regsvr32 /u tsra_ksp.dll` removes it.

## Administration

Run `tsra_ksp_admin` elevated. First setup of a factory-fresh EX partition:

```text
tsra_ksp_admin root show            # compare with the trusted value
tsra_ksp_admin root pin <SHA-384>
tsra_ksp_admin tpm create-key
tsra_ksp_admin officer rotate-psk --out co.psk
tsra_ksp_admin partition init --officer-psk co.psk --policy policy.bin --csr-out pta.csr --seed-out mach.seed
# the partition owner signs pta.csr
tsra_ksp_admin partition final --officer-psk co.psk --policy policy.bin --chain root.der --chain pta.der
tsra_ksp_admin user rotate-psk --from-default
tsra_ksp_admin status
```

## Tests

On the in-process simulator:

```powershell
$env:TSRA_TEST_ARGS = 'transport=sock'
cargo test -p tsra_ksp -p tsra_ksp_admin
```

The `legacy`, `ex` and `fips` test binaries run the same provider suite in each mode.
Without `transport=sock` they test real hardware and require `TSRA_KSP_TEST_DEVICE`, a
`;`-separated pin of one partition (documented in `tests/common/hardware.rs`):

| Key | Meaning |
|-----|---------|
| `path`, `id` | Partition path and SHA-384 of its identity key (both required). The ignored `identify_partitions` test in the `hardware` binary prints them without changing the device. |
| `legacy_init=1` | Lets the legacy suite establish its test credential, which persists until the device resets. |
| `state=<dir>` | Keeps the provider's machine state between runs (one directory per device), so a rerun can rejoin a legacy partition that has not reset. |
| `ex_provision=1` | Lets the ignored `provision_ex_partition` test provision a factory-fresh EX partition with test values; it prints the `ex_root` and `ex_psk` to pin. |
| `ex_root`, `ex_psk` | Pinned root SPKI SHA-384 and Crypto User PSK for the EX and FIPS suites. |

The `hardware` binary also has `probe_transport`, which reports, through the SDK, the API
revisions (or why they cannot be read), partition type, PCI location, versions, security
domain state and PID without changing the device.

`tests/bench.rs` times provider operations through the function table (ignored by default):

```powershell
$env:TSRA_TEST_ARGS = 'transport=sock'   # or pin a device with TSRA_KSP_TEST_DEVICE
$env:TSRA_KSP_BENCH_MODE = 'ex'          # legacy (default), ex or fips
cargo test --release -p tsra_ksp --test bench -- --ignored --nocapture
```

`TSRA_KSP_BENCH_ITERS`, `TSRA_KSP_BENCH_FILTER` and `TSRA_KSP_BENCH_OUT` set the samples per
row, select rows by name and write the rows as JSON. Simulator timings vary with host load;
compare runs on one machine, and measure on hardware before acting on them.

## Performance

Opening a persisted key reads and checks its record every time, but unmasks it on the
device only once per connection while the record is unchanged: the provider keeps up to 32
opened keys per process, keyed by device connection, scope and name, and reuses one only if
the record's SHA-256 matches the record it validated. Overwriting or deleting the key, or
reconnecting, drops the entry. Cached keys are device key handles, not plaintext; on legacy
partitions each holds a vault slot. On the simulator, reopening a key takes about 0.15 ms
against about 2 ms for a first open.

## Limitations

- In EX mode, persisted keys don't survive a device reset (power cycle, NSSR or migration)
  yet: the reset wipes the partition-local masking key, and `tsra_ksp_admin` doesn't keep the
  backup that would restore it (#231). Legacy-mode keys survive resets.
- In legacy mode, the provider never lets the SDK delete its stored backup keys. The SDK
  deletes them whenever the partition can't unmask them, which loses every key (#228).
  Instead, opens fail with `NTE_DEVICE_NOT_READY` and the provider logs why:
  - An open stopped after initializing a new partition incarnation's owner backup key but
    before storing its masked form (caller-supplied key only). Power-cycle the device.
  - The owner backup key, the POTA key or the firmware's security version changed since the
    backups were stored. Restore what changed, or, to start over without the keys the
    backups protect, delete `<state dir>\Resiliency` and power-cycle the device.
- In legacy mode, a process that has the provider open when the device power-cycles or the
  partition is reallocated fails every operation until it restarts (#231). Live migration
  is handled.
- The provider talks to a partition through the crypto (VF driver) interface; the PF
  management driver alone exposes none.
- RSA keys can be imported (plain or wrapped to the built-in unwrap key) but not generated.
- ML-KEM needs firmware that masks the shared secret as a derivable secret (#221). Without
  it, a runtime probe withdraws ML-KEM entirely.
- ECDH key derivation depends on the firmware's byte order for Z (#210). A runtime probe
  (`TsraKdfInput` property) detects it; under the FIPS policy, KDFs are offered only on
  firmware that uses the standard order.
- ML-KEM shared secrets are session-scoped masked blobs: import them as KDF keys, derive
  AES or HMAC keys, and do not persist them.
- PQC key records are not bound to their names by the device (#223).
- The HSM computes ML-DSA μ for HashML-DSA and for pure ML-DSA messages up to 3006 bytes
  less the context length. A longer message is hashed on the host, which needs SHAKE256
  in CNG (Windows 11 24H2 / Windows Server 2025 or later); on older systems, sign it as an
  external μ (`NCRYPT_MLDSA_EXTERNAL_MU_FLAG`).

## Notes from hardware runs

- **Production 3.x firmware** differs from the simulator in three ways that the provider
  handles: it does not truncate ECDSA digests to the curve order (the provider does), it
  replaces an absent HKDF salt with 256 zero bytes (the provider always sends the RFC 5869
  default salt), and it keys SP 800-108 with an HKDF-derived key-derivation key (detected
  at runtime by a probe). With these, the legacy suite passes 50/50 on 3.5.1.8.
- **VF driver bound directly to a PF** (bare-metal testing without a VM): restart the PF
  once after binding (`pnputil /restart-device <instance>`). Before the restart, 3.x
  firmware refuses the driver's firmware-capability query because the function owns no
  resource yet, which leaves the driver's AES-GCM partial-block workaround off. Tessera
  (Uno) firmware leaves the partition not enabled and drops every command without a
  completion, so the driver aborts each request after about 6 s (`IoAborted`).
- **Tessera (Uno) firmware**: with the PF restart, an EX partition provisioned by
  `provision_ex_partition` passes the EX and FIPS suites 50/50 each on hardware
  (PQC image `0.0.0.0-61127044beta`, November 2026, built with the ECDH and ML-KEM
  firmware changes of #210 and #221).
- A legacy test credential stays on the partition until the device resets. Keep the state
  directory (`state=<dir>`) to rejoin it; otherwise every operation fails with `NTE_FAIL`.
