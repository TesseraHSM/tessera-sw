// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `PartFinal` chain-integrity rejects.
//!
//! These are the cases that need a **well-formed but wrong** PTA chain, so
//! they are the tests that must reach `validate_pta_chain` with something
//! for it to reject: a chain not anchored to the policy's POTA key, a chain
//! whose terminal certificate carries the wrong PTA key, and chains whose
//! terminal PTA certificate carries the right key but violates the pinned
//! PTA profile (wrong subject DN or Subject Key Identifier).
//!
//! They assert the specific `TborStatus` rather than calling bare
//! `expect_err`. That matters more than it looks: these tests began life
//! `#[cfg(feature = "emu")]` with a bare `expect_err`, which passed
//! happily while the out-of-band transport was returning a DMA fault —
//! failing for a reason that had nothing to do with the chain.
//!

//! Certificates travel **out of band**, and both transports now
//! implement that: the sock server builds the metadata page from the
//! items it receives, and `ddi/nix` hands them to the driver's
//! data-transfer ioctl, which DMA-maps them and builds the page in the
//! kernel. So these run on `sock` **and hardware**.
//!
//! See [`super`] for general provisioning and restore tests, and
//! [`super::fw_rejects`] for lifecycle and other request checks.

use tsra_crypto::x509_builder::der_helpers::ECDSA_SHA384_ALG_ID;
use tsra_crypto::x509_builder::intermediate_cert::ISSUER_CN_OFFSET;
use tsra_ddi_tbor_test_harness::assertions::assert_fw_rejects;
use tsra_ddi_tbor_test_harness::x509_fixture::build_leaf;
use tsra_ddi_tbor_test_harness::x509_fixture::build_pta_intermediate;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain_constrained_root;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain_missing_key_usage;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain_no_key_cert_sign;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain_wrong_skid;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain_wrong_subject;
use tsra_ddi_tbor_test_harness::x509_fixture::pta_pub_from_csr;
use tsra_ddi_tbor_test_harness::x509_fixture::CaKey;
use tsra_ddi_tbor_types::TborStatus;

use super::test;
use super::*;
use crate::commands::part_init::part_policy_with_pota;

/// A partition awaiting its first successful `PartFinal`. Keep the original
/// session and CSR key so a retry cannot silently provision a new identity.
struct PendingFinal {
    ctx: TestCtx,
    session: SessionHandshake,
    pota: CaKey,
    policy: Vec<u8>,
    pta_pub: [u8; SEC1_PUB_LEN],
}

impl PendingFinal {
    fn new() -> Self {
        Self::with_identity(CaKey::generate(), &mach_seed())
    }

    fn with_identity(pota: CaKey, seed: &[u8; MACH_SEED_LEN]) -> Self {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let policy = part_policy_with_pota(&pota.raw_pub());
        let init = ctx
            .part_init(&session, seed, &policy)
            .expect("PartInit roundtrip");
        Self {
            ctx,
            session,
            pota,
            policy,
            pta_pub: pta_pub_from_csr(&init.pta_csr),
        }
    }

    fn valid_chain(&self) -> PtaChain {
        make_pta_chain(&self.pota, &self.pta_pub)
    }

    #[track_caller]
    fn reject_chain(&self, certs: &[&[u8]], expected: TborStatus) {
        self.expect_chain_error(certs, &[], expected);
        self.finish(&self.valid_chain(), &[]);
    }

    // Leave the partition pending so tests can check successive failures
    // or retry with the same backup and the original certificate bytes.
    #[track_caller]
    fn expect_chain_error(&self, certs: &[&[u8]], backup: &[u8], expected: TborStatus) {
        let before = read_part_info(&self.ctx);
        let err = self
            .ctx
            .part_final(&self.session, &self.policy, backup, certs)
            .expect_err("PartFinal accepted an invalid certificate chain");
        assert_fw_rejects(&err, expected);
        self.assert_pending(&before);
    }

    #[track_caller]
    fn expect_descriptor_error(
        &self,
        descriptors: &[(u8, u16)],
        items: &[&[u8]],
        expected: TborStatus,
    ) {
        let before = read_part_info(&self.ctx);
        let err = self
            .ctx
            .part_final_raw(&self.session, &self.policy, &[], descriptors, items)
            .expect_err("PartFinal accepted invalid certificate descriptors");
        assert_fw_rejects(&err, expected);
        self.assert_pending(&before);
    }

    #[track_caller]
    fn assert_pending(&self, before: &TborPartInfoResp) {
        assert_part_state(before, PART_STATE_INITIALIZING, "before invalid PartFinal");
        let after = read_part_info(&self.ctx);
        assert_part_state(&after, PART_STATE_INITIALIZING, "after PartFinal rejection");
        assert_identity_stable(before, &after, "PartFinal rejection");
        // The partition must not publish a PID certificate on a failed finalization.
        self.ctx
            .expect_fw_reject(&TborGetCertChainInfoReq::new(2), TborStatus::InvalidArg);
    }

    #[track_caller]
    fn finish(&self, chain: &PtaChain, backup: &[u8]) -> Vec<u8> {
        let resp = self
            .ctx
            .part_final(&self.session, &self.policy, backup, &chain.der_items())
            .expect("valid PartFinal on the original CO session");
        self.assert_initialized(&resp.local_mk_backup);
        resp.local_mk_backup
    }

    #[track_caller]
    fn assert_initialized(&self, backup: &[u8]) {
        assert_eq!(backup.len(), LOCAL_MK_BACKUP_LEN);
        assert_part_state(
            &read_part_info(&self.ctx),
            PART_STATE_INITIALIZED,
            "after valid PartFinal",
        );
    }
}

/// A PTA chain that is not anchored to the policy `POTAPubKey` must be
/// rejected: here the chain is rooted at a different CA than the policy's
/// POTA key, so the anchor requirement is never met.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_unanchored_chain() {
    let part = PendingFinal::new();
    let chain = make_pta_chain(&CaKey::generate(), &part.pta_pub);
    part.reject_chain(&chain.der_items(), TborStatus::InvalidArg);
}

/// A POTA-anchored chain whose terminal (PTA) certificate carries a key
/// other than the partition PTA key must be rejected
/// (`PartFinalPtaMismatch`).
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_mismatch() {
    let part = PendingFinal::new();
    let chain = make_pta_chain(&part.pota, &CaKey::generate().sec1_pub());
    part.reject_chain(&chain.der_items(), TborStatus::PartFinalPtaMismatch);
}

/// A POTA-anchored chain carrying the correct partition PTA key, but whose
/// terminal PTA certificate has a subject DN other than the deterministic
/// single-`commonName(64)` profile, must be rejected: the firmware stamps
/// that exact subject as the issuer of its on-demand slot-2 PID leaf, so a
/// divergent subject would leave the PID leaf unable to chain to the PTA.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_wrong_subject() {
    let part = PendingFinal::new();
    let chain = make_pta_chain_wrong_subject(&part.pota, &part.pta_pub);
    part.reject_chain(&chain.der_items(), TborStatus::PartFinalPtaMismatch);
}

/// A POTA-anchored chain carrying the correct partition PTA key and the
/// conformant subject, but whose terminal PTA certificate's Subject Key
/// Identifier is not SHA-1 of the SEC1 PTA key, must be rejected: the
/// firmware stamps that SKID as the slot-2 PID leaf's authority key
/// identifier, so a divergent SKID breaks AKID↔SKID chaining.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_wrong_skid() {
    let part = PendingFinal::new();
    let chain = make_pta_chain_wrong_skid(&part.pota, &part.pta_pub);
    part.reject_chain(&chain.der_items(), TborStatus::PartFinalPtaMismatch);
}

/// A POTA-anchored chain carrying the correct partition PTA key and a fully
/// conformant PTA profile, but whose root CA constrains the path length to
/// zero, must be rejected: the terminal PTA is validated as an *issuing* CA
/// (it must later sign the on-demand slot-2 PID leaf), so a root that
/// forbids any further CA beneath it leaves no path-length budget for the
/// PTA. Accepting it would finalize a partition whose eventual
/// POTA→PTA→PID evidence chain could never validate.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_constrained_ancestor() {
    let part = PendingFinal::new();
    let chain = make_pta_chain_constrained_root(&part.pota, &part.pta_pub);
    part.reject_chain(&chain.der_items(), TborStatus::X509PathLenExceeded);
}

/// A POTA-anchored chain whose terminal PTA certificate is conformant in
/// every respect except that its KeyUsage clears `keyCertSign` (leaving
/// only `cRLSign`) must be rejected: the firmware validates the PTA as an
/// *issuing* CA, so its chain walk requires `keyCertSign` and rejects the
/// certificate with `X509KeyUsageInvalid` before the PTA-profile check even
/// runs. A PTA that may not sign certificates could never sign the
/// on-demand slot-2 PID leaf.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_key_usage_without_key_cert_sign() {
    let part = PendingFinal::new();
    let chain = make_pta_chain_no_key_cert_sign(&part.pota, &part.pta_pub);
    part.reject_chain(&chain.der_items(), TborStatus::X509KeyUsageInvalid);
}

/// A POTA-anchored chain whose terminal PTA certificate is conformant in
/// every respect except that it carries no KeyUsage extension at all must
/// be rejected: the issuing-CA chain walk permits an absent KeyUsage, so
/// the certificate survives to the PTA-profile check, which demands an
/// explicit `keyCertSign` and rejects it with `PartFinalPtaMismatch`. The
/// firmware will only anchor its slot-2 PID leaf to a PTA that explicitly
/// advertises certificate-signing authority.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_missing_key_usage() {
    let part = PendingFinal::new();
    let chain = make_pta_chain_missing_key_usage(&part.pota, &part.pta_pub);
    part.reject_chain(&chain.der_items(), TborStatus::PartFinalPtaMismatch);
}

/// A lone self-signed POTA root is a valid CA, but a terminal certificate
/// cannot also satisfy the policy's non-terminal anchor requirement.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_root_without_pta() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    part.expect_chain_error(&[&chain.root_der], &[], TborStatus::InvalidArg);
    part.finish(&chain, &[]);
}

/// A PTA certificate is signed by the POTA, so it cannot start the walk.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_reversed_chain() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let [root, pta] = chain.der_items();
    part.expect_chain_error(&[pta, root], &[], TborStatus::X509NotSelfSigned);
    part.finish(&chain, &[]);
}

/// Even the correct partition key, signed by the correct POTA, cannot
/// serve as an issuing CA when certified as an end entity.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_end_entity_as_pta() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let leaf = build_leaf(&part.pta_pub, &part.pota);
    part.expect_chain_error(&[&chain.root_der, &leaf], &[], TborStatus::X509NotCa);
    part.finish(&chain, &[]);
}

/// The fixture CAs share a subject name. A PTA issued by another CA must
/// fail the AKID/SKID link to the supplied POTA before signature checking.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_authority_key_id_mismatch() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let other_pta = build_pta_intermediate(&part.pta_pub, &CaKey::generate());
    part.expect_chain_error(
        &[&chain.root_der, &other_pta],
        &[],
        TborStatus::X509AkidSkidMismatch,
    );
    part.finish(&chain, &[]);
}

/// Changing the issuer name invalidates the signature too. The name
/// check must report the broken issuer link first.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pta_issuer_name_mismatch() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    // Skip the outer Certificate SEQUENCE header. The fixture's offset
    // is relative to the start of TBSCertificate.
    let mut tbs = 1;
    der_read_len(&chain.pta_der, &mut tbs);
    chain.pta_der[tbs + ISSUER_CN_OFFSET] ^= 1;
    part.reject_chain(&chain.der_items(), TborStatus::X509IssuerMismatch);
}

/// A matching policy thumbprint does not waive root self-signature validation.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_invalid_root_signature() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    *chain.root_der.last_mut().expect("root signature") ^= 1;
    part.reject_chain(&chain.der_items(), TborStatus::X509SignatureInvalid);
}

/// Change only the last byte of the signature, leaving the certified key,
/// issuer, subject, and extensions intact.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_invalid_pta_signature() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    *chain.pta_der.last_mut().expect("PTA signature") ^= 1;
    part.reject_chain(&chain.der_items(), TborStatus::X509SignatureInvalid);
}

/// The descriptor matches the shortened item. Only the DER is incomplete.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_truncated_root_der() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    chain.root_der.pop().expect("nonempty root certificate");
    part.reject_chain(&chain.der_items(), TborStatus::X509ParseError);
}

/// Exercise the terminal snapshot path with a truncated certificate.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_truncated_pta_der() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    chain.pta_der.pop().expect("nonempty PTA certificate");
    part.reject_chain(&chain.der_items(), TborStatus::X509ParseError);
}

/// A `PartFinal` descriptor table that references the same out-of-band item
/// twice must be rejected with `InvalidArg` before any certificate is read.
///
/// The firmware selects the terminal (PTA) certificate by descriptor
/// `index` and serves its snapshot to every descriptor sharing that index.
/// A malformed request can pair a short non-terminal descriptor
/// (`index 0, len 32`) with the terminal (`index 0, len 64`) over a single
/// 64-byte item; absent the duplicate-index guard, the fetch closure would
/// copy the 64-byte terminal snapshot into the 32-byte buffer and panic the
/// firmware on host-controlled input. The guard rejects the duplicate
/// descriptor table outright, before any `copy_from_slice`.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_duplicate_descriptor_index() {
    let part = PendingFinal::new();
    let oob_item = [0u8; 64];
    let descriptors = [(0u8, 32u16), (0u8, 64u16)];
    part.expect_descriptor_error(&descriptors, &[&oob_item], TborStatus::InvalidArg);
    part.finish(&part.valid_chain(), &[]);
}

fn der_len(cert: &[u8]) -> u16 {
    u16::try_from(cert.len()).expect("certificate length must fit a descriptor")
}

/// Equal lengths still alias the same item. Use nonzero index 1, with
/// valid certificates in both slots, to isolate the uniqueness check.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_duplicate_nonzero_index_with_equal_lengths() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let [root, pta] = chain.der_items();
    part.expect_descriptor_error(
        &[(1, der_len(root)); 2],
        &[pta, root],
        TborStatus::InvalidArg,
    );
    part.finish(&chain, &[]);
}

/// Both OOB items are valid and nonempty. Only the root descriptor is empty.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_zero_length_root_descriptor() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let [root, pta] = chain.der_items();
    part.expect_descriptor_error(
        &[(0, 0), (1, der_len(pta))],
        &[root, pta],
        TborStatus::InvalidArg,
    );
    part.finish(&chain, &[]);
}

/// The terminal length is validated separately, before the PTA snapshot.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_zero_length_pta_descriptor() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let [root, pta] = chain.der_items();
    part.expect_descriptor_error(
        &[(0, der_len(root)), (1, 0)],
        &[root, pta],
        TborStatus::InvalidArg,
    );
    part.finish(&chain, &[]);
}

/// Descriptor order defines the chain. The OOB items themselves may be
/// stored in reverse order when both indices point to the right certificate.
#[test(api_rev_at_least(1, 1))]
fn part_final_accept_reordered_oob_items() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let [root, pta] = chain.der_items();
    let descriptors = [(1, der_len(root)), (0, der_len(pta))];
    let resp = part
        .ctx
        .part_final_raw(&part.session, &part.policy, &[], &descriptors, &[pta, root])
        .expect("PartFinal must follow descriptor indices");
    part.assert_initialized(&resp.local_mk_backup);
}

/// The policy key appears in the chain, but only in the terminal position.
/// Accepting it as an anchor would reach the PTA key check instead.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_pota_only_in_terminal_position() {
    let part = PendingFinal::new();
    let chain = make_pta_chain(&CaKey::generate(), &part.pota.sec1_pub());
    part.reject_chain(&chain.der_items(), TborStatus::InvalidArg);
}

/// Two distinct descriptors can carry identical DER. The self-signed root
/// chains to itself, but the terminal key must still match the CSR.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_root_repeated_as_pta() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    part.expect_chain_error(
        &[&chain.root_der, &chain.root_der],
        &[],
        TborStatus::PartFinalPtaMismatch,
    );
    part.finish(&chain, &[]);
}

/// A chain issued to an earlier partition under the same policy is still
/// correctly signed. Only the machine seed and derived PTA key change.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_stale_chain_after_seed_change() {
    let mut seed = mach_seed();
    let (pota, old_pta, old_chain) = {
        let first = PendingFinal::with_identity(CaKey::generate(), &seed);
        let chain = first.valid_chain();
        first.finish(&chain, &[]);
        (first.pota, first.pta_pub, chain)
    }; // Release the device lock before opening the next partition.

    seed[0] ^= 1;
    let part = PendingFinal::with_identity(pota, &seed);
    assert_ne!(old_pta, part.pta_pub, "expected a different PTA key");
    part.reject_chain(&old_chain.der_items(), TborStatus::PartFinalPtaMismatch);
}

/// A genuine backup does not exempt a replacement PTA certificate from
/// the SKID check. Retry with the original backup and exact original chain.
#[test(api_rev_at_least(1, 1))]
fn part_final_restore_rechecks_pta_profile() {
    let seed = mach_seed();
    let (pota, pta, chain, backup) = {
        let first = PendingFinal::with_identity(CaKey::generate(), &seed);
        let chain = first.valid_chain();
        let backup = first.finish(&chain, &[]);
        (first.pota, first.pta_pub, chain, backup)
    };

    let part = PendingFinal::with_identity(pota, &seed);
    assert_eq!(pta, part.pta_pub, "restore must use the original PTA");
    let wrong = make_pta_chain_wrong_skid(&part.pota, &part.pta_pub);
    part.expect_chain_error(
        &[&chain.root_der, &wrong.pta_der],
        &backup,
        TborStatus::PartFinalPtaMismatch,
    );
    part.finish(&chain, &backup);
}

/// Correct one fault at a time on a single session. The chain walk must
/// authenticate the certificate before checking the deterministic subject.
/// The PID issued after recovery must validate under the accepted chain.
#[test(api_rev_at_least(1, 1))]
fn part_final_checks_signature_before_profile_and_recovers() {
    let part = PendingFinal::new();
    let mut chain = make_pta_chain_wrong_subject(&part.pota, &part.pta_pub);
    *chain.pta_der.last_mut().expect("PTA signature") ^= 1;
    part.expect_chain_error(&chain.der_items(), &[], TborStatus::X509SignatureInvalid);
    *chain.pta_der.last_mut().expect("PTA signature") ^= 1;
    part.expect_chain_error(&chain.der_items(), &[], TborStatus::PartFinalPtaMismatch);

    chain.pta_der = build_pta_intermediate(&part.pta_pub, &part.pota);
    part.finish(&chain, &[]);
    // The same slot query that failed while pending must now succeed.
    let info = part
        .ctx
        .tbor(&TborGetCertChainInfoReq::new(2))
        .expect("slot 2 metadata after recovery");
    assert_eq!(info.num_certs, 1, "expected a single PID certificate");
    let pid = part
        .ctx
        .tbor(&TborGetCertReq::new(2, 0))
        .expect("slot 2 PID");
    let leaf = X509Certificate::from_der(&pid.certificate).expect("PID DER");
    let issuers = [
        X509Certificate::from_der(&chain.pta_der).expect("PTA DER"),
        X509Certificate::from_der(&chain.root_der).expect("root DER"),
    ];
    let path = leaf
        .verified_chain(&issuers)
        .expect("validate recovered PID")
        .expect("PID must chain to the accepted PTA and POTA");
    assert_eq!(path.len(), 3, "expected PID, PTA and POTA");
    assert_eq!(path[1].as_der(), chain.pta_der);
    assert_eq!(path[2].as_der(), chain.root_der);
}

/// A single descriptor must encode exactly one certificate. Both DER
/// objects are valid when submitted in separate items.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_concatenated_chain_in_one_item() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let combined = chain.der_items().concat();
    part.expect_chain_error(&[&combined], &[], TborStatus::X509ParseError);
    part.finish(&chain, &[]);
}

/// An otherwise valid terminal certificate must consume its entire item.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_trailing_pta_bytes() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    chain.pta_der.push(0);
    part.reject_chain(&chain.der_items(), TborStatus::X509ParseError);
}

/// Sign the malformed public key with the actual POTA so the signature
/// remains valid. A compressed point tag cannot prefix both coordinates.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_malformed_pta_point_encoding() {
    let part = PendingFinal::new();
    let mut point = part.pta_pub;
    assert_eq!(point[0], 0x04, "expected an uncompressed P-384 point");
    point[0] = 0x02;
    let chain = make_pta_chain(&part.pota, &point);
    part.reject_chain(&chain.der_items(), TborStatus::X509ParseError);
}

/// Skip the signed TBSCertificate and locate the outer AlgorithmIdentifier.
/// Editing only its final OID component preserves the original signed data.
fn set_outer_signature_oid_suffix(der: &mut [u8], suffix: u8) {
    assert_eq!(der[0], 0x30, "Certificate SEQUENCE");
    let mut pos = 1;
    der_read_len(der, &mut pos);
    assert_eq!(der[pos], 0x30, "TBSCertificate SEQUENCE");
    pos += 1;
    let tbs_len = der_read_len(der, &mut pos);
    pos += tbs_len;
    let end = pos + ECDSA_SHA384_ALG_ID.len();
    assert_eq!(&der[pos..end], ECDSA_SHA384_ALG_ID);
    der[end - 1] = suffix;
}

/// Both algorithms are supported individually, but the signed TBS declares
/// SHA-384 while the outer certificate now declares SHA-256.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_mismatched_pta_signature_algorithms() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    set_outer_signature_oid_suffix(&mut chain.pta_der, 2);
    part.reject_chain(&chain.der_items(), TborStatus::X509ParseError);
}

/// An unknown algorithm must be distinguished from a bad signature.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_unsupported_root_signature_algorithm() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    set_outer_signature_oid_suffix(&mut chain.root_der, 127);
    part.reject_chain(&chain.der_items(), TborStatus::X509UnsupportedAlgorithm);
}

/// Locate the fixture's complete critical KeyUsage extension. Both templates
/// encode keyCertSign and cRLSign. These mutations exercise checks that
/// precede signature verification, so the expected status matters.
fn ca_key_usage(der: &mut [u8]) -> &mut [u8] {
    const EXTENSION: [u8; 16] = [
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, // SEQUENCE, OID 2.5.29.15
        0x01, 0x01, 0xff, // critical
        0x04, 0x04, 0x03, 0x02, 0x01, 0x06, // OCTET STRING containing the usage bits
    ];
    let start = der
        .windows(EXTENSION.len())
        .position(|w| w == EXTENSION)
        .expect("critical CA KeyUsage in fixture");
    &mut der[start..start + EXTENSION.len()]
}

/// Reject an unknown critical PTA extension before checking the signature.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_unknown_critical_pta_extension() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    // Change only the OID to 2.5.29.127 and retain the critical flag.
    ca_key_usage(&mut chain.pta_der)[6] = 0x7f;
    part.reject_chain(
        &chain.der_items(),
        TborStatus::X509UnrecognizedCriticalExtension,
    );
}

/// Keep keyCertSign present and add keyEncipherment, which is incompatible
/// with the root's EC public key.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_incompatible_ec_root_key_usage() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    *ca_key_usage(&mut chain.root_der)
        .last_mut()
        .expect("usage bits") |= 0x20;
    part.reject_chain(&chain.der_items(), TborStatus::X509KeyUsageInvalid);
}

/// The ordinary helper inserts a placeholder for an empty chain. Use the
/// raw path to exercise the schema's lower bound with no descriptors.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_empty_descriptor_table() {
    let part = PendingFinal::new();
    part.expect_descriptor_error(&[], &[], TborStatus::TborInvalidFixedLength);
    part.finish(&part.valid_chain(), &[]);
}

/// Three distinct descriptors exceed the schema's two-certificate limit.
/// Every index has a backing item of the declared size.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_too_many_descriptors() {
    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let [root, pta] = chain.der_items();
    part.expect_chain_error(&[root, root, pta], &[], TborStatus::TborInvalidFixedLength);
    part.finish(&chain, &[]);
}

/// Four and five bytes pass the schema's 3..=6 length check but do not
/// encode whole three-byte descriptors. The typed helper can only send
/// complete entries. Keep the same request layout with a byte buffer here.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_partial_second_descriptor() {
    use tsra_ddi_tbor_derive::tbor;
    use tsra_ddi_tbor_types::TborPartFinalResp;
    use tsra_ddi_tbor_types::TBOR_OP_PART_FINAL;

    #[tbor(opcode = TBOR_OP_PART_FINAL, session_ctrl = in_session, resp = TborPartFinalResp)]
    struct PartialDescriptorsReq {
        #[tbor(session_id)]
        session_id: u16,
        part_policy: Vec<u8>,
        cert_descriptors: Vec<u8>,
        prev_local_mk_backup: Vec<u8>,
    }

    let part = PendingFinal::new();
    let chain = part.valid_chain();
    let [root, pta] = chain.der_items();
    // A decoder that silently drops the partial entry would try to use
    // the PTA as a root and report X509NotSelfSigned instead.
    let [lo, hi] = der_len(pta).to_le_bytes();
    let descriptors = [0, lo, hi, 1, der_len(root).to_le_bytes()[0]];
    let before = read_part_info(&part.ctx);
    for len in [4, 5] {
        let req = PartialDescriptorsReq {
            session_id: part.session.session_id,
            part_policy: part.policy.clone(),
            cert_descriptors: descriptors[..len].to_vec(),
            prev_local_mk_backup: Vec::new(),
        };
        part.ctx
            .expect_fw_reject_oob(&req, &[pta, root], TborStatus::InvalidArg);
        part.assert_pending(&before);
    }
    part.finish(&chain, &[]);
}

/// The firmware chain validator allows 8192 bytes per certificate. The
/// smaller host P-384 fixture buffer is unrelated to this wire limit.
const MAX_CHAIN_CERT_DER_LEN: usize = 8192;

/// Reject a root certificate one byte over the per-certificate limit.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_oversized_root_descriptor() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    chain.root_der.resize(MAX_CHAIN_CERT_DER_LEN + 1, 0);
    part.reject_chain(&chain.der_items(), TborStatus::InvalidArg);
}

/// The PTA size guard runs before copying the terminal snapshot, separately
/// from the root length check in the chain walker.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_oversized_pta_descriptor() {
    let part = PendingFinal::new();
    let mut chain = part.valid_chain();
    chain.pta_der.resize(MAX_CHAIN_CERT_DER_LEN + 1, 0);
    part.reject_chain(&chain.der_items(), TborStatus::InvalidArg);
}
