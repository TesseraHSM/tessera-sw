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
//!   every loser observes `PtaKeyAlreadySet`.

use std::sync::Barrier;

use minicbor::data::Type as CborType;
use test_with_tracing::test;
use tsra_crypto::DerEccPublicKey;
use tsra_ddi_tbor_test_harness::assertions::assert_fw_rejects;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::build_part_init_mach_seed_aad;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::PolicyFlags;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::MACH_SEED_LEN;
use tsra_ddi_tbor_types::PART_INIT_MACH_SEED_AAD_LABEL;
use tsra_ddi_tbor_types::PART_INIT_MACH_SEED_AAD_LEN;
use tsra_ddi_tbor_types::POLICY_PTA_ALG_MLDSA87;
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
use crate::commands::key_report::MLDSA87_PUB_KEY_LEN;
use crate::commands::part_info::PART_STATE_INITIALIZING;

/// Runs the supplied cleanup function when this value goes out of scope,
/// including during panic unwinding.
struct CleanupGuard<F: FnOnce()> {
    cleanup: Option<F>,
}

impl<F: FnOnce()> CleanupGuard<F> {
    fn new(cleanup: F) -> Self {
        Self {
            cleanup: Some(cleanup),
        }
    }
}

impl<F: FnOnce()> Drop for CleanupGuard<F> {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            cleanup();
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn part_init_smoke_roundtrip() {
    let ctx = TestCtx::new();

    // 1. Bootstrap: rotate CO PSK so PartInit clears the
    //    default-PSK reject arm, then open under the rotated PSK.
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let policy = known_good_part_policy();
    let seed = mach_seed();

    let resp = ctx
        .part_init(&session, &seed, &policy)
        .expect("PartInit roundtrip");

    // CSR — DER `SEQUENCE` (0x30) tag, length fits the FW max.
    assert!(!resp.pta_csr.is_empty(), "PTACSR must be non-empty");
    assert!(
        resp.pta_csr.len() <= PTA_CSR_MAX_LEN,
        "PTACSR len {} exceeds wire max {}",
        resp.pta_csr.len(),
        PTA_CSR_MAX_LEN,
    );
    assert_eq!(
        resp.pta_csr[0], 0x30,
        "PTACSR must begin with DER SEQUENCE tag",
    );

    // Full PKCS#10 parse + ECDSA-P384 self-signature verification.
    // Confirms the FW's CSR builder produced a syntactically valid,
    // self-consistent CertificationRequest signed by the embedded
    // PTA pubkey.

    let csr = X509Csr::from_der(&resp.pta_csr).unwrap_or_else(|e| {
        panic!(
            "PTACSR parses as PKCS#10: {e:?}\nlen={} first16={:02x?}",
            resp.pta_csr.len(),
            &resp.pta_csr[..resp.pta_csr.len().min(16)],
        )
    });
    let v = csr.verify();
    if !matches!(v, Ok(true)) {
        panic!(
            "PTACSR verify expected Ok(true), got {v:?}\nDER (len={}): {}",
            resp.pta_csr.len(),
            resp.pta_csr
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
    }
    let pta_spki = csr
        .get_public_key_der()
        .expect("PTA SubjectPublicKeyInfo extracts");
    assert!(!pta_spki.is_empty(), "PTA SPKI must be non-empty");

    // PTAReport — CBOR tag 18 (COSE_Sign1) opening byte 0xD2.
    assert!(!resp.pta_report.is_empty(), "PTAReport must be non-empty");
    assert!(
        resp.pta_report.len() <= PTA_REPORT_MAX_LEN,
        "PTAReport len {} exceeds wire max {}",
        resp.pta_report.len(),
        PTA_REPORT_MAX_LEN,
    );
    assert_eq!(
        resp.pta_report[0], 0xD2,
        "PTAReport must begin with COSE_Sign1 CBOR tag (0xD2)",
    );

    // Full COSE_Sign1 verification of the PTAReport under the PID
    // pubkey.  The PID pubkey is the SubjectPublicKeyInfo of the
    // slot-0 cert-chain leaf (idx = num_certs - 1; signed by the
    // Alias CA in the std PAL emu cert store).  Cross-binds the
    // report by also asserting its embedded COSE_Key `pk_x`/`pk_y`
    // matches the PTA pubkey we just extracted from the CSR.
    verify_pta_report(&ctx, &resp.pta_report, &pta_spki);

    // 2. Second PartInit on a freshly-opened session must be rejected
    //    by the one-shot `part_set_pta_key` guard with
    //    `TborStatus::PtaKeyAlreadySet`.
    ctx.session_close(session.session_id)
        .expect("close first PartInit session");
    let session2 = open_co_with(&ctx, &ROTATED_CO_PSK);
    let err = ctx
        .part_init(&session2, &seed, &policy)
        .expect_err("second PartInit must be rejected by one-shot state guard");
    assert_fw_rejects(&err, TborStatus::PtaKeyAlreadySet);
}

/// ML-DSA-87 `pta_alg`: PartInit returns a self-signed ML-DSA-87 CSR and a
/// PTAReport signed by the ML-DSA PID key that attests the same public key.
#[test(api_rev_at_least(1, 1))]
fn part_init_mldsa_pta_roundtrip() {
    use tsra_crypto::ImportableKey;
    use tsra_crypto::MlDsaAlgo;
    use tsra_crypto::MlDsaPublicKey;
    use tsra_crypto::VerifyOp;

    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let policy = known_good_test_policy()
        .with_pta_alg(POLICY_PTA_ALG_MLDSA87)
        .encode();
    let resp = ctx
        .part_init(&session, &mach_seed(), &policy)
        .expect("ML-DSA PartInit");

    // CertificationRequest ::= SEQUENCE { info, sigAlg, BIT STRING sig }.
    let (outer, _) = der_tlv(&resp.pta_csr, 0x30);
    let (_, info_len) = der_tlv(outer, 0x30);
    let info = &outer[..info_len];
    let (_, alg_len) = der_tlv(&outer[info_len..], 0x30);
    let (sig_bits, _) = der_tlv(&outer[info_len + alg_len..], 0x03);
    assert_eq!(sig_bits[0], 0, "signature BIT STRING has no unused bits");

    let spki_at = info
        .windows(MLDSA87_SPKI_PREFIX.len())
        .position(|w| w == MLDSA87_SPKI_PREFIX)
        .expect("CSR carries an ML-DSA-87 SubjectPublicKeyInfo");
    let pk_start = spki_at + MLDSA87_SPKI_PREFIX.len();
    let pk = &info[pk_start..pk_start + MLDSA87_PUB_KEY_LEN];
    let pta_pub = MlDsaPublicKey::from_bytes(pk).expect("PTA ML-DSA public key");
    assert!(
        MlDsaAlgo::new(&[])
            .expect("ML-DSA engine")
            .verify(&pta_pub, info, &sig_bits[1..])
            .expect("ML-DSA verify"),
        "PTACSR self-signature must verify under the embedded key",
    );

    let payload = crate::commands::key_report::verify_mldsa_cose_sign1_payload(
        &resp.pta_report,
        &crate::commands::key_report::mldsa_pid_pub_key(&ctx),
    );
    assert!(
        payload.windows(pk.len()).any(|w| w == pk),
        "PTAReport must attest the CSR public key",
    );

    // Either PTA slot blocks a re-init, whatever algorithm it requests.
    let err = ctx
        .part_init(&session, &mach_seed(), &known_good_part_policy())
        .expect_err("ECC PartInit after ML-DSA PartInit must be rejected");
    assert_fw_rejects(&err, TborStatus::PtaKeyAlreadySet);
}

/// ML-DSA-87 SubjectPublicKeyInfo DER up to the raw public key.
const MLDSA87_SPKI_PREFIX: &[u8] = &[
    0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0A, 0x21, 0x00,
];

/// Split the DER TLV at the start of `der`, asserting its `tag`; returns
/// the content and the full TLV length.
fn der_tlv(der: &[u8], tag: u8) -> (&[u8], usize) {
    assert_eq!(der[0], tag, "unexpected DER tag");
    let (len, hdr) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        0x81 => (usize::from(der[2]), 3),
        0x82 => (usize::from(u16::from_be_bytes([der[2], der[3]])), 4),
        n => panic!("unsupported DER length form {n:#x}"),
    };
    (&der[hdr..hdr + len], hdr + len)
}

/// Concurrent requests share the same active CO session. Firmware publishes
/// the PartInit metadata and lifecycle transition atomically, so only one
/// request can commit and every later contender observes the PTA as set.
#[test(api_rev_at_least(1, 1))]
fn part_init_multi_threaded_single_winner() {
    const THREAD_COUNT: usize = 16;

    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let policy = known_good_part_policy();
    let seed = mach_seed();
    let barrier = Barrier::new(THREAD_COUNT);

    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREAD_COUNT)
            .map(|_| {
                let barrier = &barrier;
                let worker_ctx = &ctx;
                let handshake = &session;
                let seed = &seed;
                let policy = &policy;

                scope.spawn(move || {
                    barrier.wait();
                    worker_ctx.part_init(handshake, seed, policy)
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| handle.join().expect("worker thread must not panic"))
            .collect()
    });

    let (winners, rejections): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);

    assert_eq!(
        winners.len(),
        1,
        "exactly one concurrent PartInit request must succeed",
    );
    assert_eq!(
        rejections.len(),
        THREAD_COUNT - 1,
        "every non-winning PartInit request must be rejected",
    );

    for err in rejections.into_iter().map(Result::unwrap_err) {
        assert_fw_rejects(&err, TborStatus::PtaKeyAlreadySet);
    }

    let part_info = ctx
        .tbor(&TborPartInfoReq::new())
        .expect("PartInfo after concurrent PartInit race");
    assert_eq!(
        part_info.part_state, PART_STATE_INITIALIZING,
        "the winning PartInit must leave the partition Initializing",
    );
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
fn verify_pta_report(ctx: &TestCtx, pta_report: &[u8], pta_spki_der: &[u8]) {
    // 1. PID pubkey from the slot-0 chain leaf.
    let leaf_der = ctx.leaf_certificate().expect("PID leaf certificate");
    let leaf = X509Certificate::from_der(&leaf_der).expect("PID leaf parses as X.509 certificate");
    let pid_spki = leaf.get_public_key_der().expect("PID leaf SPKI extracts");

    // 2. COSE_Sign1 signature verify under PID pubkey.
    let report = crate::commands::key_report::verify_cose_sign1(pta_report, &pid_spki);

    // 3. Cross-binding: report's embedded COSE_Key matches CSR pub.
    let cose_key = &report.public_key[..report.public_key_size as usize];

    // Walk the COSE_Key CBOR map and pull labels -2 (`x`) and -3
    // (`y`).  We could call `CoseKey::EccPublic { ... }` if there
    // were a `Decode` impl, but only `encode` is exposed; a manual
    // walk keeps the test independent of CBOR plumbing.
    let mut decoder = minicbor::Decoder::new(cose_key);
    let entries = decoder
        .map()
        .expect("COSE_Key is a CBOR map")
        .expect("COSE_Key map length is known");
    let (mut x_bytes, mut y_bytes): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    for _ in 0..entries {
        let label_ty = decoder.datatype().expect("COSE_Key entry has datatype");
        let label = match label_ty {
            CborType::I8 | CborType::I16 | CborType::I32 | CborType::I64 => {
                decoder.i64().expect("COSE_Key label decodes as int")
            }
            CborType::U8 | CborType::U16 | CborType::U32 | CborType::U64 => {
                decoder.u64().expect("COSE_Key label decodes as uint") as i64
            }
            other => panic!("unexpected COSE_Key label type {other:?}"),
        };
        match label {
            -2 => {
                x_bytes = Some(decoder.bytes().expect("pk_x bytes").to_vec());
            }
            -3 => {
                y_bytes = Some(decoder.bytes().expect("pk_y bytes").to_vec());
            }
            _ => {
                // Skip kty / crv / any future labels.
                decoder.skip().expect("skip non-XY label value");
            }
        }
    }
    let x_rep = x_bytes.expect("COSE_Key carries pk_x (label -2)");
    let y_rep = y_bytes.expect("COSE_Key carries pk_y (label -3)");

    let csr_pub =
        DerEccPublicKey::from_der(pta_spki_der).expect("CSR SubjectPublicKeyInfo decodes");
    assert_eq!(
        x_rep.as_slice(),
        csr_pub.x(),
        "PTAReport COSE_Key pk_x must equal the PTA pubkey X carried in the CSR",
    );
    assert_eq!(
        y_rep.as_slice(),
        csr_pub.y(),
        "PTAReport COSE_Key pk_y must equal the PTA pubkey Y carried in the CSR",
    );
}

/// Run the canonical CO bootstrap → rotate PSK → reopen → PartInit
/// flow with the supplied inputs and return the PTA SubjectPublicKeyInfo
/// extracted from the CSR.
fn run_part_init_capture_pta_pub(
    ctx: &TestCtx,
    seed: &[u8; MACH_SEED_LEN],
    policy: &[u8],
) -> Vec<u8> {
    let session = bootstrap_rotated_co(ctx, &ROTATED_CO_PSK);
    let resp = ctx
        .part_init(&session, seed, policy)
        .expect("PartInit roundtrip");
    let _ = ctx.session_close(session.session_id);

    let csr = X509Csr::from_der(&resp.pta_csr).expect("PTACSR parses");
    csr.get_public_key_der().expect("CSR SPKI extracts")
}

/// Encode the known-good policy with `pota` as its POTA thumbprint.
fn policy_with_pota(pota: [u8; POLICY_THUMBPRINT_LEN]) -> Vec<u8> {
    let mut p = known_good_test_policy();
    p.pota_spki_thumbprint = pota;
    p.encode()
}

/// Changing only `PolicyFlags::INCLUDE_FMC_CDI` must produce a different PTA public key.
#[test(api_rev_at_least(1, 1))]
fn part_init_pta_pub_differs_when_include_fmc_cdi_flag_toggled() {
    let ctx = TestCtx::new();

    let seed = mach_seed();

    let default_policy = known_good_part_policy();
    let fmc_cdi_policy = known_good_test_policy()
        .with_flags(PolicyFlags::INCLUDE_FMC_CDI)
        .encode();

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
/// PSKs, the prior PTA key material, the partition policy, and the
/// partition policy, and re-derives a fresh-but-deterministic UDS via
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

    ctx.erase().expect("erase before combination 0");
    let pub_0 = run_part_init_capture_pta_pub(&ctx, &seed_0, &policy_with_pota(thumb_0));

    ctx.erase().expect("erase before combination 1");
    let pub_1 = run_part_init_capture_pta_pub(&ctx, &seed_1, &policy_with_pota(thumb_0));

    ctx.erase().expect("erase before combination 2");
    let pub_2 = run_part_init_capture_pta_pub(&ctx, &seed_0, &policy_with_pota(thumb_1));

    ctx.erase().expect("erase before combination 3");
    let pub_3 = run_part_init_capture_pta_pub(&ctx, &seed_2, &policy_with_pota(thumb_2));

    assert_ne!(
        pub_0, pub_1,
        "changing the first MachineSeed byte must change the PTA key",
    );
    assert_ne!(
        pub_0, pub_2,
        "changing the first POTA-thumbprint byte must change the PTA key",
    );
    assert_ne!(
        pub_0, pub_3,
        "changing the final seed/thumb bytes must change the PTA key",
    );
    assert_ne!(
        pub_1, pub_2,
        "different valid input combinations must not collide",
    );
    assert_ne!(
        pub_1, pub_3,
        "different valid input combinations must not collide",
    );
    assert_ne!(
        pub_2, pub_3,
        "different valid input combinations must not collide",
    );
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
    use x509::X509Csr;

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

    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    // Panic-safe cleanup: if any assertion or parsing step below panics,
    // this guard still closes the emulator session during stack unwinding.
    let _session_cleanup = CleanupGuard::new(|| {
        let _ = ctx.session_close(session.session_id);
    });

    let resp = ctx
        .part_init(&session, &seed, &policy)
        .expect("PartInit with modified valid inputs");

    // Validate the returned PKCS#10 CSR.
    //
    // Store the length in a local scalar before asserting to avoid the
    // CodeQL sensitive-information data-flow false positive on is_empty().
    let pta_csr_len = resp.pta_csr.len();

    assert_ne!(pta_csr_len, 0, "modified-input PTACSR must be non-empty",);

    assert!(
        pta_csr_len <= PTA_CSR_MAX_LEN,
        "modified-input PTACSR length exceeds wire maximum",
    );

    assert_eq!(
        resp.pta_csr[0], 0x30,
        "modified-input PTACSR must begin with DER SEQUENCE",
    );

    let csr = X509Csr::from_der(&resp.pta_csr).expect("modified-input PTACSR parses as PKCS#10");

    let verification = csr.verify();

    assert!(
        matches!(verification, Ok(true)),
        "modified-input PTACSR self-signature must verify",
    );

    let pta_spki = csr
        .get_public_key_der()
        .expect("modified-input CSR SPKI extracts");

    assert!(
        !pta_spki.is_empty(),
        "modified-input CSR SPKI must be non-empty",
    );

    // Validate the returned COSE_Sign1 PTAReport.
    //
    // Store the length in a local scalar before asserting to avoid the
    // CodeQL sensitive-information data-flow false positive on is_empty().
    let pta_report_len = resp.pta_report.len();

    assert_ne!(
        pta_report_len, 0,
        "modified-input PTAReport must be non-empty",
    );

    assert!(
        pta_report_len <= PTA_REPORT_MAX_LEN,
        "modified-input PTAReport length exceeds wire maximum",
    );

    assert_eq!(
        resp.pta_report[0], 0xD2,
        "modified-input PTAReport must begin with COSE_Sign1 tag",
    );

    // Verify the report signature and confirm that its embedded public key
    // matches the PTA public key carried in the CSR.
    verify_pta_report(&ctx, &resp.pta_report, &pta_spki);
}

#[test]
fn mach_seed_aad_layout() {
    let aad = build_part_init_mach_seed_aad(0x1234);
    assert_eq!(
        &aad[..PART_INIT_MACH_SEED_AAD_LABEL.len()],
        PART_INIT_MACH_SEED_AAD_LABEL
    );
    assert_eq!(
        &aad[PART_INIT_MACH_SEED_AAD_LABEL.len()..PART_INIT_MACH_SEED_AAD_LABEL.len() + 2],
        &[0x34, 0x12],
    );
    assert_eq!(aad.len(), PART_INIT_MACH_SEED_AAD_LEN);
    assert_eq!(PART_INIT_MACH_SEED_AAD_LEN, 32);
}
