// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Happy-path `PartInit` tests:
//!
//! * [`part_init_smoke_roundtrip`] — `OpenSession → PskChange →
//!   PartInit` returns a parseable PKCS#10 CSR and a verifiable
//!   COSE_Sign1 PTAReport that cross-binds to the CSR pubkey; a
//!   second `PartInit` on a fresh session surfaces the one-shot
//!   `PtaKeyAlreadySet` guard.
//! * [`part_init_determinism`] — across two cold restarts (via
//!   `ctx.erase()`), the derived PTA pubkey is byte-identical given
//!   the same `(UDS, MachineSeed, Policy)` inputs.
//! * [`part_init_multi_threaded_single_winner`] — concurrent requests
//!   race the write-once partition commit; exactly one succeeds and
//!   every loser observes `PtaKeyAlreadySet`. The winner's response
//!   must pass the same checks as a single request.
//! * Key derivation tests cover input changes, restoration after erase,
//!   and session changes before and after initialization.
//! * Host-side AAD tests check the layout for every 16-bit session ID.

use std::sync::Barrier;
use std::sync::OnceLock;

use minicbor::data::Type as CborType;
use test_with_tracing::test;
use tsra_crypto::DerEccPublicKey;
use tsra_crypto::EccCurve;
use tsra_ddi_tbor_test_harness::assertions::assert_fw_rejects;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::build_part_init_mach_seed_aad;
use tsra_ddi_tbor_test_harness::SessionGuard;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::PolicyFlags;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::MACH_SEED_LEN;
use tsra_ddi_tbor_types::PART_INIT_MACH_SEED_AAD_LABEL;
use tsra_ddi_tbor_types::PART_INIT_MACH_SEED_AAD_LEN;
use tsra_ddi_tbor_types::POLICY_THUMBPRINT_LEN;
use tsra_ddi_tbor_types::PTA_CSR_MAX_LEN;
use tsra_ddi_tbor_types::PTA_REPORT_MAX_LEN;
use x509::X509Certificate;
use x509::X509CertificateOp;
use x509::X509Csr;
use x509::X509CsrOp;

use super::known_good_part_policy;
use super::known_good_test_policy;
use super::mach_seed;
use super::open_co_with;
use super::FILLER_POTA_THUMBPRINT;
use crate::commands::part_info::PART_STATE_ENABLED;
use crate::commands::part_info::PART_STATE_INITIALIZING;

fn rotated_co(ctx: &TestCtx) -> SessionGuard<'_> {
    SessionGuard::new(ctx, bootstrap_rotated_co(ctx, &ROTATED_CO_PSK))
}

fn reopen_co(ctx: &TestCtx) -> SessionGuard<'_> {
    SessionGuard::new(ctx, open_co_with(ctx, &ROTATED_CO_PSK))
}

/// Verify the first response and the one-shot guard on a fresh CO session.
#[test(api_rev_at_least(1, 1))]
fn part_init_smoke_roundtrip() {
    let ctx = TestCtx::new();

    // 1. Bootstrap: rotate CO PSK so PartInit clears the
    //    default-PSK reject arm, then open under the rotated PSK.
    let session = rotated_co(&ctx);
    let policy = known_good_part_policy();
    let seed = mach_seed();
    let resp = ctx
        .part_init(session.handshake(), &seed, &policy)
        .expect("PartInit roundtrip");
    verify_part_init_artifacts(&ctx, &resp.pta_csr, &resp.pta_report);

    // 2. Second PartInit on a freshly-opened session must be rejected
    //    by the one-shot `part_set_pta_key` guard with
    //    `TborStatus::PtaKeyAlreadySet`.
    session.close().expect("close first PartInit session");
    let session2 = reopen_co(&ctx);
    let err = ctx
        .part_init(session2.handshake(), &seed, &policy)
        .expect_err("second PartInit must be rejected by one-shot state guard");
    assert_fw_rejects(&err, TborStatus::PtaKeyAlreadySet);
    session2.close().expect("close second PartInit session");
}

/// Concurrent requests share the same active CO session. Firmware publishes
/// the PartInit metadata and lifecycle transition atomically, so only one
/// request can commit and every later contender observes the PTA as set.
#[test(api_rev_at_least(1, 1))]
fn part_init_multi_threaded_single_winner() {
    const THREAD_COUNT: usize = 16;

    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let handshake = session.handshake();
    let policy = known_good_part_policy();
    let seed = mach_seed();
    // Publish the barrier only once all workers exist. On a spawn error,
    // release the workers with None so the scope can join them without a commit.
    let start = OnceLock::<Option<Barrier>>::new();

    let results: Vec<_> = std::thread::scope(|scope| {
        let handles = (0..THREAD_COUNT)
            .map(|_| {
                std::thread::Builder::new().spawn_scoped(scope, || {
                    start.wait().as_ref()?.wait();
                    Some(ctx.part_init(handshake, &seed, &policy))
                })
            })
            .collect::<std::io::Result<Vec<_>>>();

        start
            .set(handles.is_ok().then(|| Barrier::new(THREAD_COUNT)))
            .expect("publish worker start decision once");

        handles
            .expect("spawn all PartInit workers")
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .expect("PartInit worker panicked")
                    .expect("worker cancelled after successful startup")
            })
            .collect()
    });

    assert_eq!(
        results.len(),
        THREAD_COUNT,
        "missing PartInit worker result"
    );
    let mut winner = None;
    for (worker, result) in results.into_iter().enumerate() {
        match result {
            Ok(resp) => {
                assert!(
                    winner.is_none(),
                    "worker {worker} committed a second PartInit"
                );
                winner = Some(resp);
            }
            Err(err) => assert_fw_rejects(&err, TborStatus::PtaKeyAlreadySet),
        }
    }

    let winner = winner.expect("no concurrent PartInit request succeeded");
    verify_part_init_artifacts(&ctx, &winner.pta_csr, &winner.pta_report);

    let part_info = ctx
        .tbor(&TborPartInfoReq::new())
        .expect("PartInfo after concurrent PartInit race");
    assert_eq!(
        part_info.part_state, PART_STATE_INITIALIZING,
        "the winning PartInit must leave the partition Initializing",
    );
    session.close().expect("close concurrent PartInit session");
}

/// Check both signed artifacts and return the public key for comparisons
/// across runs. Keep the raw CSR and report out of assertion diagnostics.
#[track_caller]
fn verify_part_init_artifacts(ctx: &TestCtx, pta_csr: &[u8], pta_report: &[u8]) -> Vec<u8> {
    let csr_len = pta_csr.len();
    assert!(
        (1..=PTA_CSR_MAX_LEN).contains(&csr_len),
        "invalid PTACSR length {csr_len}"
    );
    assert_eq!(pta_csr[0], 0x30, "PTACSR must begin with DER SEQUENCE");
    let csr = X509Csr::from_der(pta_csr).expect("PTACSR parses as PKCS#10");
    assert!(
        csr.verify().expect("verify PTACSR self-signature"),
        "PTACSR self-signature must verify"
    );
    let spki = csr.get_public_key_der().expect("PTA SPKI extracts");
    assert!(!spki.is_empty(), "PTA SPKI must be non-empty");

    let report_len = pta_report.len();
    assert!(
        (1..=PTA_REPORT_MAX_LEN).contains(&report_len),
        "invalid PTAReport length {report_len}"
    );
    assert_eq!(
        pta_report[0], 0xD2,
        "PTAReport must begin with COSE_Sign1 tag"
    );
    verify_pta_report(ctx, pta_report, &spki);
    spki
}

/// Verify the PTAReport COSE_Sign1 envelope and cross-bind its
/// embedded COSE_Key payload to the PTA pubkey carried in
/// `pta_spki_der`.
///
/// Steps:
///
/// 1. Fetch the partition's slot-0 cert chain via the existing MBOR
///    `GetCertChainInfo` + `GetCertificate` helpers and treat the
///    last cert (idx = `num_certs - 1`) as the PID leaf signed by
///    the Alias CA.  Parse it with [`x509::X509Certificate`] and
///    pull the SubjectPublicKeyInfo as the PID pubkey.
///
/// 2. Verify the COSE_Sign1 signature with
///    [`crate::commands::key_report::verify_cose_sign1`], which
///    rebuilds the COSE `Sig_structure`, hashes it with SHA-384, runs
///    ECDSA-P384 verify under the PID pubkey, and decodes the payload.
///
/// 3. Cross-bind: walk
///    the embedded COSE_Key map to recover the attested `pk_x` /
///    `pk_y`.  These must match the X/Y coordinates parsed out of
///    the CSR's SubjectPublicKeyInfo — proving the report
///    actually attests the same key the CSR is requesting a cert
///    for.
#[track_caller]
fn verify_pta_report(ctx: &TestCtx, pta_report: &[u8], pta_spki_der: &[u8]) {
    // 1. PID pubkey from the slot-0 chain leaf.
    let leaf_der = ctx.leaf_certificate().expect("PID leaf certificate");
    let leaf = X509Certificate::from_der(&leaf_der).expect("PID leaf parses as X.509 certificate");
    let pid_spki = leaf.get_public_key_der().expect("PID leaf SPKI extracts");

    // 2. COSE_Sign1 signature verify under PID pubkey.
    let report = crate::commands::key_report::verify_cose_sign1(pta_report, &pid_spki);

    // 3. Cross-binding: report's embedded COSE_Key matches CSR pub.
    let cose_key = report
        .public_key
        .get(..report.public_key_size as usize)
        .expect("reported COSE_Key length exceeds the public key buffer");

    // Walk the COSE_Key CBOR map and pull labels -2 (`x`) and -3
    // (`y`).  We could call `CoseKey::EccPublic { ... }` if there
    // were a `Decode` impl, but only `encode` is exposed; a manual
    // walk keeps the test independent of CBOR plumbing.
    let mut decoder = minicbor::Decoder::new(cose_key);
    let entries = decoder
        .map()
        .expect("COSE_Key is a CBOR map")
        .expect("COSE_Key map length is known");
    let (mut x_bytes, mut y_bytes) = (None, None);
    for _ in 0..entries {
        let label_ty = decoder.datatype().expect("COSE_Key entry has datatype");
        let label = match label_ty {
            CborType::I8 | CborType::I16 | CborType::I32 | CborType::I64 => {
                decoder.i64().expect("COSE_Key label decodes as int")
            }
            CborType::U8 | CborType::U16 | CborType::U32 | CborType::U64 => {
                let unsigned = decoder.u64().expect("COSE_Key label decodes as uint");
                i64::try_from(unsigned).expect("COSE_Key label must fit i64")
            }
            other => panic!("unexpected COSE_Key label type {other:?}"),
        };
        match label {
            -2 => {
                assert!(x_bytes.is_none(), "duplicate COSE_Key pk_x");
                x_bytes = Some(decoder.bytes().expect("pk_x bytes"));
            }
            -3 => {
                assert!(y_bytes.is_none(), "duplicate COSE_Key pk_y");
                y_bytes = Some(decoder.bytes().expect("pk_y bytes"));
            }
            _ => {
                // Skip kty / crv / any future labels.
                decoder.skip().expect("skip non-XY label value");
            }
        }
    }
    assert_eq!(
        decoder.position(),
        cose_key.len(),
        "trailing data after COSE_Key"
    );
    let x_rep = x_bytes.expect("COSE_Key carries pk_x (label -2)");
    let y_rep = y_bytes.expect("COSE_Key carries pk_y (label -3)");

    let csr_pub =
        DerEccPublicKey::from_der(pta_spki_der).expect("CSR SubjectPublicKeyInfo decodes");
    assert_eq!(csr_pub.curve(), EccCurve::P384, "expected a P-384 PTA key");
    assert!(
        x_rep == csr_pub.x(),
        "PTAReport COSE_Key pk_x must equal the PTA pubkey X carried in the CSR",
    );
    assert!(
        y_rep == csr_pub.y(),
        "PTAReport COSE_Key pk_y must equal the PTA pubkey Y carried in the CSR",
    );
}

/// Bootstrap CO, initialize the partition, verify both signed artifacts,
/// and close the session. Return the CSR's SubjectPublicKeyInfo.
#[track_caller]
fn run_part_init_capture_pta_pub(
    ctx: &TestCtx,
    seed: &[u8; MACH_SEED_LEN],
    policy: &[u8],
) -> Vec<u8> {
    let session = rotated_co(ctx);
    let resp = ctx
        .part_init(session.handshake(), seed, policy)
        .expect("PartInit roundtrip");
    let spki = verify_part_init_artifacts(ctx, &resp.pta_csr, &resp.pta_report);
    session.close().expect("close PartInit session");
    spki
}

/// Encode the known-good policy with `pota` as its POTA thumbprint.
fn policy_with_pota(pota: [u8; POLICY_THUMBPRINT_LEN]) -> Vec<u8> {
    let mut p = known_good_test_policy();
    p.pota_spki_thumbprint = pota;
    p.encode()
}

/// Encode the same fixture with INCLUDE_FMC_CDI cleared and set.
fn fmc_cdi_policies() -> (Vec<u8>, Vec<u8>) {
    let base = known_good_test_policy().with_flags(0);
    let unflagged = base.encode();
    let flagged = base.with_flags(PolicyFlags::INCLUDE_FMC_CDI).encode();
    assert!(
        unflagged != flagged,
        "FMC CDI flag missing from policy encoding"
    );
    (unflagged, flagged)
}

/// Changing only `PolicyFlags::INCLUDE_FMC_CDI` must produce a different PTA public key.
#[test(api_rev_at_least(1, 1))]
fn part_init_pta_pub_differs_when_include_fmc_cdi_flag_toggled() {
    let ctx = TestCtx::new();

    let seed = mach_seed();

    let (default_policy, fmc_cdi_policy) = fmc_cdi_policies();

    let pta_pub_default = run_part_init_capture_pta_pub(&ctx, &seed, &default_policy);

    // Reset partition state before running PartInit with the modified policy.
    ctx.erase().expect("erase between policy runs");

    let pta_pub_fmc_cdi = run_part_init_capture_pta_pub(&ctx, &seed, &fmc_cdi_policy);

    assert_ne!(
        pta_pub_default, pta_pub_fmc_cdi,
        "PTA pubkey must differ when PolicyFlags::INCLUDE_FMC_CDI \
         is the only changed input",
    );
}

/// Cold-start determinism: derive the PTA keypair twice with the
/// same `(UDS, MachineSeed, Policy)` inputs (UDS
/// being deterministic per `pid` under the std/emu PAL) and assert
/// the two PTA pubkeys are byte-identical.
///
/// The emu device's `erase()` performs `part_disable` + `part_enable`,
/// matching what real hardware does on NSSR: it wipes the rotated
/// PSKs, the prior PTA key material, and the partition policy. It
/// re-derives a fresh-but-deterministic UDS via
/// `derive_sim_uds(pid)`.  Each run therefore starts from a pristine
/// `Enabled` partition with the canonical default PSKs and the
/// same UDS, which means PTA = f(UDS, MachineSeed,
/// Policy) must collapse to the same bytes both times.
///
/// We compare the X.509 SubjectPublicKeyInfo carried in the CSR
/// rather than the CSR bytes themselves: the CSR's ECDSA signature
/// and the COSE_Sign1 PTAReport signature both contain
/// non-deterministic ECDSA nonces, but the PTA public key is the
/// canonical determinism invariant under test.
#[test(api_rev_at_least(1, 1))]
fn part_init_determinism() {
    let ctx = TestCtx::new();

    let seed = mach_seed();
    let policy = known_good_part_policy();

    let pta_pub_run1 = run_part_init_capture_pta_pub(&ctx, &seed, &policy);

    // Cold restart: wipe partition state (including PTA key material
    // and rotated PSKs) and re-provision a fresh-but-deterministic
    // UDS via `part_enable_internal` → `derive_sim_uds(pid)`.
    ctx.erase().expect("erase between runs");

    let pta_pub_run2 = run_part_init_capture_pta_pub(&ctx, &seed, &policy);

    assert_eq!(
        pta_pub_run1, pta_pub_run2,
        "PTA pubkey must be byte-identical across cold restarts with the \
         same (UDS, MachineSeed, Policy) inputs",
    );
}

/// Input binding: changing only the machine seed must produce a different
/// PTA public key while the complete PartInit flow still succeeds.
#[test(api_rev_at_least(1, 1))]
fn part_init_machine_seed_changes_pta_key() {
    let ctx = TestCtx::new();
    let policy = known_good_part_policy();

    let seed_a = mach_seed();
    let mut seed_b = seed_a;
    seed_b[0] ^= 0x01;

    ctx.erase().expect("erase before seed-A run");
    let pta_pub_a = run_part_init_capture_pta_pub(&ctx, &seed_a, &policy);

    ctx.erase().expect("erase before seed-B run");
    let pta_pub_b = run_part_init_capture_pta_pub(&ctx, &seed_b, &policy);

    assert_ne!(
        pta_pub_a, pta_pub_b,
        "changing MachineSeed must change the derived PTA public key",
    );
}

/// Input binding: changing only the POTA thumbprint must produce a different
/// PTA public key while the complete PartInit flow still succeeds.
#[test(api_rev_at_least(1, 1))]
fn part_init_pota_thumbprint_changes_pta_key() {
    let ctx = TestCtx::new();
    let seed = mach_seed();

    let thumb_a = FILLER_POTA_THUMBPRINT;
    let mut thumb_b = thumb_a;
    thumb_b[POLICY_THUMBPRINT_LEN - 1] ^= 0x01;

    ctx.erase().expect("erase before thumb-A run");
    let pta_pub_a = run_part_init_capture_pta_pub(&ctx, &seed, &policy_with_pota(thumb_a));

    ctx.erase().expect("erase before thumb-B run");
    let pta_pub_b = run_part_init_capture_pta_pub(&ctx, &seed, &policy_with_pota(thumb_b));

    assert_ne!(
        pta_pub_a, pta_pub_b,
        "changing the POTA thumbprint must change the derived PTA public key",
    );
}

/// Determinism is not limited to the canonical fixture values. A modified,
/// still well-formed seed/thumb pair must derive the same PTA public key on
/// independent cold starts.
#[test(api_rev_at_least(1, 1))]
fn part_init_changed_inputs_are_still_deterministic() {
    let ctx = TestCtx::new();
    let mut seed = mach_seed();
    seed[MACH_SEED_LEN - 1] ^= 0x80;

    let mut thumb = FILLER_POTA_THUMBPRINT;
    thumb[0] ^= 0x40;
    let policy = policy_with_pota(thumb);

    ctx.erase().expect("erase before changed-input run 1");
    let pta_pub_run1 = run_part_init_capture_pta_pub(&ctx, &seed, &policy);

    ctx.erase().expect("erase before changed-input run 2");
    let pta_pub_run2 = run_part_init_capture_pta_pub(&ctx, &seed, &policy);

    assert_eq!(
        pta_pub_run1, pta_pub_run2,
        "the same modified seed/thumb inputs must remain deterministic across cold restarts",
    );
}

/// Successful PartInit must be possible again after a full partition erase.
///
/// This verifies that `erase()` clears the one-shot PTA-key state and restores
/// the partition to a state where the normal bootstrap → PSK rotation →
/// PartInit flow can complete again.
#[test(api_rev_at_least(1, 1))]
fn part_init_succeeds_again_after_erase() {
    let ctx = TestCtx::new();
    let seed = mach_seed();
    let policy = known_good_part_policy();

    ctx.erase().expect("erase before first PartInit");
    let pta_pub_run1 = run_part_init_capture_pta_pub(&ctx, &seed, &policy);

    ctx.erase()
        .expect("erase must clear prior PTA key and partition state");
    let pta_pub_run2 = run_part_init_capture_pta_pub(&ctx, &seed, &policy);

    assert_eq!(
        pta_pub_run1, pta_pub_run2,
        "PartInit after erase must succeed and re-derive the same PTA key \
         for the same inputs",
    );
}

/// Multiple valid input combinations must each complete successfully and
/// produce distinct PTA public keys.
///
/// This exercises changes at the beginning and end of MachineSeed and
/// POTA-thumbprint buffers, helping detect ignored bytes, partial hashing,
/// or accidental truncation.
#[test(api_rev_at_least(1, 1))]
fn part_init_distinct_valid_input_combinations_produce_unique_keys() {
    let ctx = TestCtx::new();

    let seed_0 = mach_seed();
    let mut seed_1 = seed_0;
    seed_1[0] ^= 0x01;

    let mut seed_2 = seed_0;
    seed_2[MACH_SEED_LEN - 1] ^= 0x80;

    let thumb_0 = FILLER_POTA_THUMBPRINT;
    let mut thumb_1 = thumb_0;
    thumb_1[0] ^= 0x01;

    let mut thumb_2 = thumb_0;
    thumb_2[POLICY_THUMBPRINT_LEN - 1] ^= 0x80;

    let policy_0 = policy_with_pota(thumb_0);
    let policy_1 = policy_with_pota(thumb_1);
    let policy_2 = policy_with_pota(thumb_2);
    let cases = [
        ("baseline", &seed_0, &policy_0),
        ("first seed byte", &seed_1, &policy_0),
        ("first POTA byte", &seed_0, &policy_1),
        ("last seed and POTA bytes", &seed_2, &policy_2),
    ];
    let mut seen = Vec::with_capacity(cases.len());
    for (name, seed, policy) in cases {
        ctx.erase().expect("erase before input combination");
        let key = run_part_init_capture_pta_pub(&ctx, seed, policy);
        for (previous, other_key) in &seen {
            assert!(other_key != &key, "same PTA key for {previous} and {name}");
        }
        seen.push((name, key));
    }
}

/// Every byte position tested at the MachineSeed boundaries must influence
/// PTA-key derivation.
///
/// The existing test changes byte zero. This additionally verifies that the
/// final byte is not ignored due to an off-by-one or shortened hash input.
#[test(api_rev_at_least(1, 1))]
fn part_init_last_machine_seed_byte_changes_pta_key() {
    let ctx = TestCtx::new();
    let policy = known_good_part_policy();

    let seed_a = mach_seed();
    let mut seed_b = seed_a;
    seed_b[MACH_SEED_LEN - 1] ^= 0x01;

    ctx.erase().expect("erase before original-seed run");
    let pta_pub_a = run_part_init_capture_pta_pub(&ctx, &seed_a, &policy);

    ctx.erase().expect("erase before final-byte seed run");
    let pta_pub_b = run_part_init_capture_pta_pub(&ctx, &seed_b, &policy);

    assert_ne!(
        pta_pub_a, pta_pub_b,
        "the final MachineSeed byte must influence PTA-key derivation",
    );
}

/// Every byte position tested at the POTA-thumbprint boundaries must influence
/// PTA-key derivation.
///
/// The existing test changes the final byte. This additionally verifies that
/// the first byte is included in the derivation.
#[test(api_rev_at_least(1, 1))]
fn part_init_first_pota_thumbprint_byte_changes_pta_key() {
    let ctx = TestCtx::new();
    let seed = mach_seed();

    let thumb_a = FILLER_POTA_THUMBPRINT;
    let mut thumb_b = thumb_a;
    thumb_b[0] ^= 0x01;

    ctx.erase().expect("erase before original-thumb run");
    let pta_pub_a = run_part_init_capture_pta_pub(&ctx, &seed, &policy_with_pota(thumb_a));

    ctx.erase().expect("erase before first-byte thumb run");
    let pta_pub_b = run_part_init_capture_pta_pub(&ctx, &seed, &policy_with_pota(thumb_b));

    assert_ne!(
        pta_pub_a, pta_pub_b,
        "the first POTA-thumbprint byte must influence PTA-key derivation",
    );
}

/// A successful PartInit response generated from modified valid inputs must
/// still contain a valid CSR and a PTAReport that attests the same PTA key.
///
/// This verifies the CSR self-signature, the COSE_Sign1 signature, and the
/// cross-binding between the CSR public key and the PTAReport public key.
#[test(api_rev_at_least(1, 1))]
fn part_init_modified_inputs_return_fully_valid_artifacts() {
    let ctx = TestCtx::new();

    let mut seed = mach_seed();
    seed[0] ^= 0x20;
    seed[MACH_SEED_LEN - 1] ^= 0x04;

    let mut thumb = FILLER_POTA_THUMBPRINT;
    thumb[0] ^= 0x10;
    thumb[POLICY_THUMBPRINT_LEN - 1] ^= 0x02;
    let policy = policy_with_pota(thumb);

    ctx.erase()
        .expect("erase before modified-input artifact validation");

    run_part_init_capture_pta_pub(&ctx, &seed, &policy);
}

/// Pin the v1 label, little-endian session ID, and zero padding independently.
#[test(api_rev_at_least(1, 1))]
fn mach_seed_aad_layout() {
    let mut expected = [0u8; 32];
    let prefix = b"part-init-seed-v1\x34\x12";
    expected[..prefix.len()].copy_from_slice(prefix);
    let aad = build_part_init_mach_seed_aad(0x1234);
    assert_eq!(PART_INIT_MACH_SEED_AAD_LEN, expected.len());
    assert_eq!(&PART_INIT_MACH_SEED_AAD_LABEL[..], b"part-init-seed-v1");
    assert_eq!(aad, expected);
}

/// Run A → B → A across clean starts. The middle run must use the new
/// input, and the last run must reproduce the first public key.
#[track_caller]
fn assert_pta_key_recovers(
    seed_a: &[u8; MACH_SEED_LEN],
    policy_a: &[u8],
    seed_b: &[u8; MACH_SEED_LEN],
    policy_b: &[u8],
) {
    let ctx = TestCtx::new();
    let original = run_part_init_capture_pta_pub(&ctx, seed_a, policy_a);

    ctx.erase().expect("erase before changing inputs");
    let changed = run_part_init_capture_pta_pub(&ctx, seed_b, policy_b);
    assert!(original != changed, "changed input must change the PTA key");

    ctx.erase().expect("erase before restoring inputs");
    let restored = run_part_init_capture_pta_pub(&ctx, seed_a, policy_a);
    assert!(
        original == restored,
        "restoring the original inputs must restore the original PTA key",
    );
}

/// Restore the original key after changing only the middle seed byte.
#[test(api_rev_at_least(1, 1))]
fn part_init_middle_seed_byte_changes_key_and_restores_after_erase() {
    let seed = mach_seed();
    let mut changed = seed;
    changed[MACH_SEED_LEN / 2] ^= 0x01;
    let policy = known_good_part_policy();

    assert_pta_key_recovers(&seed, &policy, &changed, &policy);
}

/// Restore the original key after changing only the middle POTA thumbprint byte.
#[test(api_rev_at_least(1, 1))]
fn part_init_middle_pota_byte_changes_key_and_restores_after_erase() {
    let seed = mach_seed();
    let thumb = FILLER_POTA_THUMBPRINT;
    let mut changed = thumb;
    changed[POLICY_THUMBPRINT_LEN / 2] ^= 0x01;

    assert_pta_key_recovers(
        &seed,
        &policy_with_pota(thumb),
        &seed,
        &policy_with_pota(changed),
    );
}

/// The flagged policy must derive the same key again after an intervening
/// initialization with the flag cleared.
#[test(api_rev_at_least(1, 1))]
fn part_init_fmc_cdi_key_is_restored_after_default_policy() {
    let seed = mach_seed();
    let (unflagged, flagged) = fmc_cdi_policies();

    assert_pta_key_recovers(&seed, &flagged, &seed, &unflagged);
}

/// Hold INCLUDE_FMC_CDI fixed while changing each of the other inputs alone.
#[test(api_rev_at_least(1, 1))]
fn part_init_fmc_cdi_binds_seed_and_pota_independently() {
    let ctx = TestCtx::new();
    let seed = mach_seed();
    let mut other_seed = seed;
    other_seed[MACH_SEED_LEN / 2] ^= 0x80;

    let mut other = known_good_test_policy().with_flags(PolicyFlags::INCLUDE_FMC_CDI);
    let policy = other.encode();
    other.pota_spki_thumbprint[POLICY_THUMBPRINT_LEN / 2] ^= 0x80;
    let other_policy = other.encode();
    assert!(
        policy != other_policy,
        "POTA change missing from policy encoding"
    );

    let baseline = run_part_init_capture_pta_pub(&ctx, &seed, &policy);
    ctx.erase().expect("erase before changing the seed");
    let seed_only = run_part_init_capture_pta_pub(&ctx, &other_seed, &policy);
    ctx.erase()
        .expect("erase before changing the POTA thumbprint");
    let pota_only = run_part_init_capture_pta_pub(&ctx, &seed, &other_policy);

    assert!(
        baseline != seed_only,
        "flagged policy must bind MachineSeed"
    );
    assert!(
        baseline != pota_only,
        "flagged policy must bind the POTA thumbprint"
    );
    assert!(
        seed_only != pota_only,
        "seed and POTA changes must produce distinct keys"
    );
}

/// An extra CO close/open before PartInit must not affect key derivation.
#[test(api_rev_at_least(1, 1))]
fn part_init_reopening_co_before_init_preserves_pta_key() {
    let ctx = TestCtx::new();
    let seed = mach_seed();
    let policy = known_good_part_policy();
    let baseline = run_part_init_capture_pta_pub(&ctx, &seed, &policy);

    ctx.erase().expect("erase before CO reopen run");
    let initial = rotated_co(&ctx);
    initial.close().expect("close CO before PartInit");
    let reopened = reopen_co(&ctx);
    let resp = ctx
        .part_init(reopened.handshake(), &seed, &policy)
        .expect("PartInit after CO reopen");
    let actual = verify_part_init_artifacts(&ctx, &resp.pta_csr, &resp.pta_report);
    assert!(
        baseline == actual,
        "CO session history must not affect the PTA key"
    );
    reopened.close().expect("close reopened CO session");
}

/// The partition stays Initializing across a CO close and a fresh CO open.
/// The original signed response must still verify against the current PID leaf.
#[test(api_rev_at_least(1, 1))]
fn part_init_state_and_artifacts_survive_co_reopen() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let resp = ctx
        .part_init(session.handshake(), &mach_seed(), &known_good_part_policy())
        .expect("PartInit before CO close");

    let state = || {
        ctx.tbor(&TborPartInfoReq::new())
            .expect("PartInfo")
            .part_state
    };
    assert_eq!(state(), PART_STATE_INITIALIZING, "after PartInit");
    session.close().expect("close CO after PartInit");
    assert_eq!(state(), PART_STATE_INITIALIZING, "after CO close");

    let reopened = reopen_co(&ctx);
    assert_eq!(state(), PART_STATE_INITIALIZING, "after CO reopen");
    verify_part_init_artifacts(&ctx, &resp.pta_csr, &resp.pta_report);
    reopened.close().expect("close reopened CO session");
}

/// Observe the lifecycle directly on both sides of erase, before a new
/// bootstrap can make any changes to the partition.
#[test(api_rev_at_least(1, 1))]
fn part_init_erase_restores_pre_init_state() {
    let ctx = TestCtx::new();
    ctx.erase().expect("establish a clean partition");
    let state = || {
        ctx.tbor(&TborPartInfoReq::new())
            .expect("PartInfo")
            .part_state
    };
    assert_eq!(state(), PART_STATE_ENABLED, "after initial erase");

    run_part_init_capture_pta_pub(&ctx, &mach_seed(), &known_good_part_policy());
    assert_eq!(state(), PART_STATE_INITIALIZING, "after PartInit");
    ctx.erase().expect("erase after PartInit");
    assert_eq!(state(), PART_STATE_ENABLED, "after final erase");
}

/// Pure host-side check. Only the two little-endian ID bytes may vary.
/// No CO sessions are opened by this loop.
#[test(api_rev_at_least(1, 1))]
fn mach_seed_aad_all_session_ids_preserve_layout() {
    let offset = PART_INIT_MACH_SEED_AAD_LABEL.len();
    let end = offset + size_of::<u16>();
    let mut expected = [0u8; PART_INIT_MACH_SEED_AAD_LEN];
    expected[..offset].copy_from_slice(&PART_INIT_MACH_SEED_AAD_LABEL[..]);
    for id in 0..=u16::MAX {
        expected[offset..end].copy_from_slice(&id.to_le_bytes());
        let aad = build_part_init_mach_seed_aad(id);
        assert_eq!(aad, expected, "AAD layout for ID {id:#06x}");
    }
}
