# Fault and recovery catalogue

The faults the functional suite makes, what the module does in each, and the
cases that show it. `tests/recovery_report.sh` runs the cases named here and
writes one run's results as a table; the nightly workflow keeps that table as
an artifact. The catalogue and one run's table together are the recovery
report.

The faults come from the simulator and the host: the simulator's partition
reset (`tsra_part_reset`, what a live migration or a firmware recovery does
to the device), SIGKILL, a file size limit and directory modes. Each case runs
on a simulator of its own, so these results are simulator only; the Where
line of each item names the items of `tests/HARDWARE.md` that cover the same
scenario on a device.

Each item says how the fault is made, what to expect, which cases cover it
(full GoogleTest names, which the report script checks against the binary),
and where it runs.

## Scenarios

### R-a A reset between calls

- Trigger: a reset while a process is logged in, with keys of every family,
  the partition's unwrapping key pair, a private token object and two
  sessions.
- Expect: the process's next call restores the partition. Every key gives
  its ciphertext of before (an EC key a signature the host verifies), a blob
  wrapped for the unwrapping key before the reset unwraps, the private object
  reads back, both sessions keep the login, and `C_Logout` and `C_Login`
  work.
- Cases: `reset.every_key_family_gives_c0_again_after_a_reset`,
  `reset.a_private_token_object_reads_back_after_a_reset`,
  `reset.sessions_and_login_survive_a_reset`,
  `reset.logout_and_login_work_after_a_reset`.
- Where: simulator only; hardware: H-e.

### R-b A reset inside a multi-part operation

- Trigger: a reset between the parts of an AES-CBC encryption and between
  the parts of an ECDSA signature.
- Expect: the next part restores the partition and the operation finishes:
  the parts give the one-shot ciphertext, and the host verifies the
  signature.
- Cases: `reset.a_multipart_operation_survives_a_reset`.
- Where: simulator only; hardware: H-e.

### R-c A reset seen by several processes

- Trigger: a reset, then a new process's first login; a reset, then the
  logged-in process's next call and a new process's login; a reset, then a
  new process's login while another process is logged in.
- Expect: whichever comes first restores the partition with the stored
  material, and the next one uses the same keys. When a process that was not
  logged in comes first, it provisions the partition anew, and the SDK does
  not advance its restore epoch for that: the process logged in before gets
  `CKR_USER_NOT_LOGGED_IN` from its next key operation after the SDK's
  retries, about 13 s (the case asserts at least 5 s), and works again after
  `C_Logout` and `C_Login`.
- Cases: `reset.a_new_process_logs_in_after_a_reset`,
  `reset.the_logged_in_process_restores_and_a_new_one_follows`,
  `reset.older_logins_end_when_a_new_process_provisions_first_today`.
- Where: simulator only; hardware: H-e.

### R-d A reset during a first login

- Trigger: the case holds the resiliency directory's lock, as a restoring
  process does, so a new process's `C_Login` waits after it opened the
  partition; the reset comes while it waits. Then the first login after a
  reset with another PIN, and a refused PIN before a reset.
- Expect: the waiting login provisions the reset partition with the stored
  material, and the token key is the same. The first login after a reset sets
  the credential with any PIN, and a PIN the device refused is never used for
  a restore.
- Cases:
  `reset.a_reset_while_a_first_login_waits_for_the_lock_is_restored_by_that_login`,
  `reset.the_first_login_after_a_reset_sets_the_credential`,
  `reset.a_refused_pin_is_not_kept_for_the_restore`.
- Not covered: a reset between the login's own device calls (its PIN check
  and the provisioning); nothing can stop the login there.
- Where: simulator only; hardware: H-e, H-f.

### R-e Many resets while two processes work

- Trigger: five resets from one thread of a process, each while its four
  other threads are inside a multi-part encryption, and a second process,
  logged in before the first reset, working all the while.
- Expect: every call of both processes returns `CKR_OK` with the expected
  output: a new session key that decrypts what it encrypted, the token key's
  ciphertext in one shot and in parts, and ECDSA signatures the host
  verifies.
- Cases: `reset_storm.workers_of_two_processes_keep_working_through_resets`.
- Where: simulator only; hardware: H-e.

### R-f A recovery that cannot read its material

- Trigger: a reset while the stored backup masking key `tsra_bmk` is a
  directory or missing (alone, or with `mobk.bin`, which the SDK keeps in
  memory), or while the resiliency directory has mode 0.
- Expect: the restore fails before it sends anything to the device. After
  the SDK's retries the key operation returns `CKR_USER_NOT_LOGGED_IN`, and
  the session and the login stay. Once the material is readable again, the
  next call restores the partition and the key gives its ciphertext of
  before. A resiliency directory that was removed or replaced by a symbolic
  link fails the restore the same way and never reads as a missing backup
  masking key, which would let the device make a new masking key; the unit
  harness `tests/resiliency_test.c` shows the read, and
  `tests/build_units.sh` runs it, not the report.
- Cases:
  `reset.a_failed_key_recovery_is_user_not_logged_in_and_the_login_stays`,
  `store_fault.an_inaccessible_resiliency_dir_fails_recovery_until_access_returns`
  (skipped as root, which ignores the mode).
- Where: simulator only; hardware: H-e.

### R-g A restore that cannot write

- Trigger: a reset, then a key operation under a file size limit of 0
  (writes fail with `EFBIG`), so the restore provisions the partition but
  cannot store the new backup masking key.
- Expect: the call returns `CKR_USER_NOT_LOGGED_IN` after the SDK's retries.
  The SDK's later attempts find the partition provisioned and do not advance
  the restore epoch, so the process's device session stays stale: its next
  key operation fails the same way once the limit is lifted. `C_Logout` and
  `C_Login` bring the keys back. The stored backup masking key is unchanged,
  and the next reset is restored with it.
- Cases: `store_fault.a_restore_that_cannot_write_needs_a_new_login`.
- Where: simulator only; hardware: none, the fault is the host's.

### R-h Recovery material missing or wrong

- Trigger: `mobk.bin` removed after a reset and on a provisioned partition;
  `tsra_bmk` removed beside it on a provisioned partition; every file of the
  resiliency directory moved aside after a reset; one endorsement key file
  removed; a public file of another key, and a pair on P-256; a public
  endorsement file alone before the first login.
- Expect: `C_Login` returns `CKR_FUNCTION_FAILED`, creates no file in place
  of a missing one (no endorsement key in an emptied directory either), and
  logs in again once the files are back. A public file alone before the
  first provisioning is replaced by a new pair.
- Cases:
  `reset.a_login_after_a_reset_without_the_masked_key_is_function_failed`,
  `reset.a_login_after_a_reset_with_an_emptied_dir_is_function_failed_and_leaves_no_key`,
  `resiliency_material.missing_masked_owner_backup_key_is_function_failed`,
  `resiliency_material.missing_backup_masking_key_beside_the_masked_one_is_function_failed`,
  `resiliency_material.one_endorsement_key_file_is_function_failed`,
  `resiliency_material.mismatched_endorsement_key_files_are_function_failed`,
  `resiliency_material.a_public_endorsement_file_alone_is_replaced_at_the_first_login`.
- Where: simulator only; hardware: H-b, H-c.

### R-i First logins at once

- Trigger: the first logins of two processes on a fresh partition, held at
  the resiliency directory's lock until both wait.
- Expect: both succeed, one after the other, and a third process logs in
  with what the first stored.
- Cases: `resiliency_material.two_first_logins_at_once_both_succeed`.
- Where: simulator only; hardware: H-c.

### R-j Killed processes

- Trigger: SIGKILL of a process that holds the resiliency directory's lock
  while a recovery in another process waits for it; SIGKILL of a process in
  the middle of a multi-part encryption while it encrypts in a loop.
- Expect: the kernel drops the killed process's lock, and the waiting
  recovery restores the partition. The other process's session, its next
  login and a new process's login work with the same token key.
- Cases: `kill.a_killed_lock_holder_does_not_block_recovery`,
  `kill.a_process_killed_mid_operation_leaves_the_others_working`.
- Where: simulator only; hardware: H-c, H-i.

### R-k A write the object store cannot make

- Trigger: a token `C_GenerateKey` under a file size limit of 0 (`EFBIG`).
- Expect: `CKR_DEVICE_MEMORY`, as for a full disk or quota (`ENOSPC`,
  `EDQUOT`, which no case makes), and no object and no temp file left; the
  stored keys work on, a token key can be made once writes work again, and a
  new process reads the store as it was.
- Cases:
  `store_fault.a_failed_store_write_is_device_memory_and_keeps_the_store`.
- Where: simulator only; hardware: none, the fault is the host's.

### R-l Corrupt store records

- Trigger: a changed byte in a sealed private record; a sealed record's key
  passed off as the body of a clear record; private records sealed under
  another partition's masking key.
- Expect: the changed record is refused with `CKR_FUNCTION_FAILED`, also by
  a search, and reads again once restored; the forged clear record encrypts
  nothing; records of another provisioning stay invisible. The unit
  harnesses `tests/record_test.c` and `tests/objstore_file_test.c` refuse a
  change to any byte of a sealed record and a tampered, wrongly keyed or
  forged record; `tests/build_units.sh` runs them, not the report.
- Cases: `persist.tampered_private_record_is_refused`,
  `persist.a_record_key_in_a_clear_record_encrypts_nothing`,
  `persist.a_freshly_provisioned_device_reads_only_its_own_private_objects`.
- Where: simulator; the first two cases also run on hardware.

## Not on the simulator

- A power cycle: the simulator keeps nothing over a restart. Hardware item
  H-e.
- A firmware crash: `TriggerCrash` needs a device with test-hook firmware.
- Aborted or garbled transport frames: the SDK has no fault-injection
  transport.
- `ENOSPC` and `EIO` from the file system: the suite runs without root, so
  it makes `EFBIG` with a file size limit and `EACCES` with a directory mode
  instead.
- A kill or a reset at a chosen point inside the SDK's restore or between a
  login's device calls: nothing can stop the SDK there. R-d and R-j come
  closest.
