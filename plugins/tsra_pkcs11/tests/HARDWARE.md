# Hardware checklist

Every CI module test runs against the simulator using the same product build: the device
firmware, run in a `ddi_sock_server` process that the module reaches over the
DDI socket transport (`TSRA_DDI_ARGS="transport=sock;sock=<endpoint>"`). The
simulator does not survive a restart, and cases that need an unprovisioned
device start a private one. Some behaviour can only be
shown on a device that outlives a process or on real hardware: provisioning
races, power-cycle survival, capacities, and wherever the hardware firmware
behaves differently from the emulated one. This file lists those items with
the result expected on hardware, so a run on a device is a run, not a design
session.

## Running the suites on hardware

The test binaries are the same as in CI. Everything the run needs comes from
the environment:

| Variable | Meaning |
|---|---|
| `TSRA_PKCS11_HW=1` | The module drives a real device. Cases named `*_hw` run; emulator-only cases skip. |
| `TSRA_PKCS11_MODULE` | Path of the hardware-backed `tsra_pkcs11.so`. |
| `TSRA_PKCS11_TEST_PIN` | The user PIN of the partition (default: `1234`). |
| `TSRA_PKCS11_ID` | The partition ID, 32 hex characters. The module has no built-in one and does not initialise without it. |
| `TSRA_PKCS11_OBK_PATH` | The 48-byte owner backup key file (or `obk_path` in the file `TSRA_PKCS11_CONF` names). The module does not initialise without it, and every login reads it. |
| `TSRA_PKCS11_PERSIST=1`, `TSRA_PKCS11_STORE_DIR` | The file object store, in a directory that does not exist yet. |
| `TSRA_PKCS11_IMPORT` | The key import tool the interop checks use, when it is not next to the module as the build leaves it. |
| `TSRA_PKCS11_RESILIENCY_DIR` | The partition's recovery material (owner-only, not inside the store directory). Every test run needs it, and the suite refuses to start without it; use one directory per device and keep it across power cycles. |

```sh
export TSRA_PKCS11_HW=1 TSRA_PKCS11_MODULE=/path/to/tsra_pkcs11.so TSRA_PKCS11_TEST_PIN=...
export TSRA_PKCS11_RESILIENCY_DIR=/path/to/recovery-dir
ctest --test-dir <gtest-build-dir> --output-on-failure --output-junit gtest-mem.xml
TSRA_PKCS11_PERSIST=1 TSRA_PKCS11_STORE_DIR="$PWD/store" \
    ctest --test-dir <gtest-build-dir> --output-on-failure --output-junit gtest-file.xml
plugins/tsra_pkcs11/tests/pkcs11-check/run.sh "$TSRA_PKCS11_MODULE" "$PWD/pkcs11-check"
```

The GoogleTest results land in the JUnit files, the pkcs11-check reports in
`<work-dir>/run/out`. Any
difference from the emulator result is a finding, not a reason to change an
include-list.

In the GoogleTest suite a hardware-only case is named `*_hw` and starts with
`HW_ONLY("why")`; it is skipped with that reason unless `TSRA_PKCS11_HW=1`. A
case that pins an emulator-only model starts with `EMU_ONLY("why")` and is skipped
on hardware (`integration-tests/cpp/utils/module.hpp`).

## Checklist

Record the firmware version and the platform before anything else, for every
run. Each item says what to do, what to expect, which cases cover it today,
and the result of the last hardware run.

### H-a Firmware, platform and key survival

- Run: generate AES keys, encrypt with CBC, GCM and XTS, `C_Logout`,
  `C_Login`, encrypt again. The same with an EC key pair, signing.
- Expect: the same ciphertexts after the login, and EC signatures that
  verify under the public point read before it. Firmware older than the key
  generation enablement fails at key generation.
- Cases: `key_survival.*`, `key_survival_persist.after_finalize_initialize`,
  `logout.public_session_object_survives_logout`,
  `aes_cbc.logout_tears_down_the_active_operation`, `ec_survival.*`,
  `ec_survival_persist.*`.
- Result: not run yet.

### H-b Provisioning through C_Login on a fresh partition

- Run: the first `C_Login` on a partition nobody has provisioned; then the
  same without `TSRA_PKCS11_ID`, without an owner backup key, and with a key
  file of 47 bytes.
- Expect: `CKR_OK`. The first provisioning creates the P-384 endorsement key
  pair in the resiliency directory (0600 files) and stores the masked owner
  backup key there; every later provisioning of the partition signs with the
  same key. Its endorsement passes the device's PKA check; the simulator
  checks it in software only. Without the partition ID or the owner backup
  key, `C_Initialize` fails with `CKR_GENERAL_ERROR` and a debug line. With
  the short key file, `C_Login` fails with `CKR_FUNCTION_FAILED` and a debug
  line, on a fresh partition (which stays unprovisioned) and on a
  provisioned one.
- Cases: `config_test` (unit, the configuration rules),
  `login.every_login_reads_the_owner_backup_key` (emulator only),
  `resiliency_material.first_login_writes_the_masked_owner_backup_key_and_the_endorsement_key`,
  `resiliency_material.endorsement_key_stays_the_same_across_logins_and_processes`
  (emulator only).
- Result: not run yet.

### H-c Provisioning race

- Run: two processes perform the first `C_Login` at the same time. Then kill
  a process during its first `C_Login`, after the device took the owner
  backup key and before `mobk.bin` appears in the resiliency directory.
- Expect: both logins succeed, one after the other: the first provisions,
  the second waits on the resiliency directory's lock and then finds the
  partition provisioned. After the kill, every later `C_Login` fails with
  `CKR_FUNCTION_FAILED` and a debug line naming `mobk.bin` until a power
  cycle, since the partition cannot be restored without it; record whether
  that holds. A kill between the two endorsement key files leaves the public
  one alone, which the next first login replaces with a new pair.
- Cases: `resiliency_material.two_first_logins_at_once_both_succeed`,
  `resiliency_material.missing_masked_owner_backup_key_is_function_failed`,
  `resiliency_material.a_public_endorsement_file_alone_is_replaced_at_the_first_login`
  (emulator only).
- Result: not run yet.

### H-d Second process on a provisioned partition

- Run: a second process logs in with the same PIN, another PIN and an empty
  PIN, uses a token key the first process created, and reads a private token
  object the first process created on the file store.
- Expect: the same PIN logs in; another PIN fails with `CKR_FUNCTION_FAILED`
  (not `CKR_PIN_INCORRECT` until the SDK names the status); an empty PIN
  fails with `CKR_PIN_LEN_RANGE` unless `TSRA_PKCS11_PIN` sets a default; the
  token key works and the private object reads back in the second process.
  The simulator cannot show this across a power cycle: it keeps no state over
  a restart.
- Cases: `persist.a_second_process_sees_the_token_object` (the object, not
  the key), `persist.a_second_process_reads_the_private_object`,
  `persist.a_freshly_provisioned_device_reads_only_its_own_private_objects`
  (simulator only), `login.*`.
- Result: not run yet.

### H-e Power cycle and NSSR

- Run: create token keys and private token objects, power-cycle the device
  (and separately reset it with NSSR, which is expected to reset the partition
  as a live migration does), log in, use the keys, read the objects, create a
  private object. Then, with two processes logged in, reset with NSSR and let
  one of them use a key first; then again, but let a new process log in first.
  Last, move every file of the resiliency directory aside, reset with NSSR and
  log in; then move all of them back, never single files, and log in again.
- Expect: the first login after either provisions the partition with the
  material in the resiliency directory (the stored backup masking key, the
  masked owner backup key after a reset, the same endorsement key), and the
  keys and private objects come back. With another endorsement key they do
  not: the keys are unusable (-26) and the private objects invisible, while
  new private objects work. With an emptied resiliency directory a login
  after an NSSR is refused (`CKR_FUNCTION_FAILED`, the debug line names
  `mobk.bin`) and leaves no endorsement key file behind; with the whole
  directory back the next login restores the keys. After a power cycle with
  an emptied directory the old keys are unusable. The
  logged-in process that calls first restores the partition, and the other
  keeps its session. When a new process logs in first, the processes logged
  in before fail their next key call after about 13 s with
  `CKR_USER_NOT_LOGGED_IN` and work again after `C_Logout` and `C_Login`,
  until the SDK advances its restore epoch for that provisioning itself. A
  process that holds sessions through an NSSR keeps them otherwise: its next
  call works after a delay, and a call whose recovery fails returns
  `CKR_USER_NOT_LOGGED_IN` (a device session that could not be renegotiated,
  as for a key operation) or `CKR_DEVICE_ERROR`, with the session and the
  login kept. Record how long
  the first call after the reset takes. Watch for a first `C_Login` in a new
  process that fails with `CKR_DEVICE_ERROR` while other processes reopen
  their device sessions after the reset (a nonce mismatch, -24, at the
  login's first session open, which the SDK does not retry), and record
  whether a second `C_Login` succeeds.
- Cases (the simulator's reset, emulator only):
  `reset.every_key_family_gives_c0_again_after_a_reset`,
  `reset.a_private_token_object_reads_back_after_a_reset`,
  `reset.sessions_and_login_survive_a_reset`,
  `reset.a_multipart_operation_survives_a_reset`,
  `reset.a_new_process_logs_in_after_a_reset`,
  `reset.the_logged_in_process_restores_and_a_new_one_follows`,
  `reset.older_logins_end_when_a_new_process_provisions_first_today`,
  `reset.a_login_after_a_reset_without_the_masked_key_is_function_failed`,
  `reset.a_login_after_a_reset_with_an_emptied_dir_is_function_failed_and_leaves_no_key`,
  `reset.a_failed_key_recovery_is_user_not_logged_in_and_the_login_stays`,
  `reset.a_reset_while_a_first_login_waits_for_the_lock_is_restored_by_that_login`,
  `reset_storm.workers_of_two_processes_keep_working_through_resets`; the
  other faults around a reset are in `tests/RECOVERY.md`.
- Result: not run yet.

### H-f First login wins

- Run: after power-on, log in from an arbitrary local process with an
  arbitrary PIN; try wrong PINs repeatedly; check the device node's
  permissions; reset the partition and log in from a new process with
  another PIN; then reset it while a process is logged in and let that
  process use a key first. Last, change the PIN the way the README's
  Unsupported PIN operations describes: stop every process, power-cycle,
  and log in first with a new PIN.
- Expect: the first `C_Login` sets the credential, so the device node's
  permissions and the resiliency directory's are the trust boundary. After
  the reset the new process's login succeeds with its PIN, the old keys work
  under it, and the old PIN is refused; a logged-in process restores with its
  own verified PIN instead. After the power cycle the token's keys work
  under the new PIN, and the old PIN is refused. Record whether the device
  limits failed attempts (the simulator does not).
- Cases: `reset.the_first_login_after_a_reset_sets_the_credential`,
  `reset.a_refused_pin_is_not_kept_for_the_restore` (emulator only).
- Result: not run yet.

### H-g Partition after the last file descriptor closes

- Run: provision, close every handle to the device, open it again, log in.
- Expect: unknown; record whether the partition stays provisioned.
- Result: not run yet.

### H-h Capacity across processes

- Run: start processes that log in and hold their session until `C_Login`
  refuses; end one; log in again. Fill the key table the same way.
- Expect: a clean `CK_RV` at the limit and a successful login after one
  holder ends. No fixed number: hardware and emulator may differ.
- Result: not run yet.

### H-i Killed processes

- Run: create token keys, `kill -9` the process, repeat.
- Expect: record whether device key entries stay until a partition reset.
- Cases (emulator only; they show that a killed process neither blocks the
  next recovery nor harms the others, not what stays on the device):
  `kill.a_killed_lock_holder_does_not_block_recovery`,
  `kill.a_process_killed_mid_operation_leaves_the_others_working`.
- Result: not run yet.

### H-j Fork

- Run: fork a child from a process with an open device session; in the
  child, call `C_Finalize` or close the inherited session, then initialise,
  log in and encrypt; use the session in the parent afterwards.
- Expect: the parent's device session is unharmed; the child starts fresh.
  Until its own `C_Initialize`, the child's `C_GetFunctionList` works, while
  `C_GetSlotList`, `C_Finalize`, and `C_GetSessionInfo` and `C_CloseSession`
  on an inherited session return `CKR_CRYPTOKI_NOT_INITIALIZED` and reach no
  device; its login opens a device session of its own.
- Cases: `fork.*`, `fork_persist.child_uses_the_parents_token_key`,
  `fork_unloaded.fork_after_the_module_is_unloaded_is_harmless`.
- Result: not run yet.

### H-k Firmware crypto paths

- Run: an over-long ECDSA digest on the PKA, the XTS key container, GCM keys
  unwrapped over MBOR, a 16-byte XTS tweak against an 8-byte little-endian
  sector number, an XTS key with equal halves, ECDH on each curve with a
  host peer, HKDF over its secret into AES-CBC and HMAC keys, and HMAC with
  those keys over messages up to 1024 bytes.
- Expect: the same results as on the emulator and the host references: the
  known-answer cases give the published answers, every invalid Wycheproof
  vector is refused, and the XTS key with equal halves unwraps but does not
  encrypt. ECDH gives the host's secret, and HKDF reads it in the device's
  byte order, as on the simulator: on an API 1.x device the x-coordinate
  least significant byte first, P-521 zero-padded to 68 bytes. HKDF into each
  HMAC key type succeeds; a firmware that does not write the requested HMAC
  type into the derived key's masked blob fails that derive in the SDK. The
  HMAC tags of keys derived from the NIST ECDH vectors equal the host's for
  each hash, also over 1024 bytes, the most the device command holds.
- Cases: `ec_sign.every_curve_and_hash_signs_what_the_host_verifies` (a
  64-byte hash on P-256 and P-384 is the over-long digest), `unwrap_kat.*`,
  `unwrap.*`, `derive.*`, `hmac.*` (the `*_in_device_byte_order` cases pin
  the byte order; if they fail while the standard order would match, the
  firmware changed it, and those tests and the README deviation change with
  it).
- Result: not run yet.

### H-l RSA keys: unwrap of each size, decryption timing

- Run: `C_UnwrapKey` of a host RSA key of 2048, 3072 and 4096 bits and of an
  EC key on each curve, as a signing and as a decrypting or deriving key; sign
  and verify with every RSA mechanism, OAEP both ways, and the Wycheproof OAEP
  and ECDH vectors. Then time `CKM_RSA_PKCS_OAEP` decryption of valid and
  invalid ciphertexts (Manger: a bad leading byte, a bad label, a bad
  padding), and `C_UnwrapKey` with blobs that fail in the OAEP block and in
  the key wrap. The timing part is optional before general availability.
- Expect: every size and curve unwraps with the blob lengths the README
  names, the firmware's import self-test passes, the RSA private key is the
  CRT kind, and the results match the emulator and the host (PKCS#1 v1.5
  bit-exact). A peer point with x = 0 is refused as on the simulator, or the
  README deviation goes. The module's own code answers every failed
  decryption alike; the timing difference the README deviation "OAEP
  decryption is not constant-time" describes remains until the SDK decodes in
  constant time, so record it rather than expect none.
- Cases: `private_unwrap.*`, `rsa_sign.*`, `rsa_oaep.*`,
  `derive.wycheproof_shared_secrets_match_in_device_byte_order`.
- Result: not run yet.

### H-m External tools

- Run: pkcs11-check against an externally provisioned token; the interop
  checks of `pkcs11.yml` against the device, in the Ubuntu 26.04
  image: `tests/pkcs11-provider/run.sh`, `tests/interop/nginx.sh`,
  `tests/p11test/run.sh` and `tests/interop/consumers.sh gnutls|nss|p11-kit`;
  `p11perftest -n`.
- Expect: the same verdicts as on the emulator; the p11test report equals
  `tests/p11test/golden.json`. nginx forks its workers after the master has
  logged in, and pkcs11-provider initialises the module again in each worker,
  so a TLS handshake there also shows the parent and the child sharing one
  device after a fork (H-j).
- Result: not run yet.

### H-n The partition's unwrapping key

- Run: `C_GenerateKeyPair` for the unwrapping key right after power-on, after
  a partition reset, in two processes, and after a power cycle; unwrap with a
  token pair created before each event.
- Expect: the same modulus every time and in every process: the HSP keeps the
  key and re-imports it after a partition erase. While it is still staging
  the key the device answers "pending key generation"; the SDK retries with a
  backoff of about 13 s in all, then the call fails with
  `CKR_DEVICE_ERROR`. Record how long the first call takes. A token pair
  from before the event still unwraps.
- Cases: `unwrapping_pair.*`, `unwrapping_pair_persist.token_pair_survives_finalize_initialize`;
  `unwrapping_pair_persist.another_partitions_private_key_stays_hidden` is
  simulator-only (it starts a second simulator, with a partition of its own).
- Result: not run yet.
