// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg_attr(not(test), no_main)]

#[path = "../../common.rs"]
mod common;

use common::EccCurve;
use libfuzzer_sys::arbitrary;
use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tsra_crypto::EccAlgo;
use tsra_crypto::EccPublicKey;
use tsra_crypto::Verifier;
use tsra_ddi_interface::DdiError;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::dev_coord_to_host_be;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::device_is_little_endian;
use tsra_ddi_tbor_types::*;

/// MBOR key availability. TBOR key-generation responses are masked blobs,
/// not persistent key IDs, so only session-scoped valid keys are generated.
#[derive(Arbitrary, Debug)]
enum KeyAvailability {
    App,
    Session,
}

/// Hash selector from the MBOR request, carried as TBOR's 1-byte `HashAlgo`.
#[derive(Arbitrary, Debug)]
enum DigestAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Unknown(u32),
}

impl DigestAlgorithm {
    fn digest_len(&self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
            Self::Unknown(value) => *value as usize % 65,
        }
    }

    fn tbor(&self) -> u8 {
        match self {
            Self::Sha1 => HASH_ALGO_SHA1,
            Self::Sha256 => HASH_ALGO_SHA256,
            Self::Sha384 => HASH_ALGO_SHA384,
            Self::Sha512 => HASH_ALGO_SHA512,
            // Keep unknown selectors off the SHA-1/SHA-2 discriminants so a
            // short digest padded into the lane cannot form a valid request
            // that the expected result treats as invalid.
            Self::Unknown(value) => match *value as u8 {
                v @ HASH_ALGO_SHA1..=HASH_ALGO_SHA512 => 0x80 | v,
                v => v,
            },
        }
    }
}

/// Fuzz input corresponding to the MBOR `EccSign` target.
#[derive(Arbitrary, Debug)]
struct FuzzInput {
    /// Generate a valid session-scoped ECC key when the legacy availability
    /// setting can be represented by TBOR.
    use_valid_key_id: bool,
    /// Legacy key availability; TBOR's caller-held masked keys have no App
    /// key-ID lifecycle equivalent.
    key_availability: KeyAvailability,
    /// Curve for valid key generation.
    curve: EccCurve,
    /// Request parameters corresponding to the MBOR request.
    cmdreq_data: FuzzEccSignReq,
}

#[derive(Arbitrary, Debug)]
struct FuzzEccSignReq {
    /// Legacy MBOR key ID, folded into the arbitrary masked-key bytes since
    /// TBOR carries the masked key itself instead.
    key_id: u16,
    /// Host-order digest bytes.
    digest: Vec<u8>,
    /// MBOR hash selector, mapped to TBOR's `HashAlgo`.
    digest_algo: DigestAlgorithm,
    /// Arbitrary masked-key bytes used when a valid key is not generated.
    masked_key: Vec<u8>,
}

fn wire_digest(input: &FuzzEccSignReq) -> Vec<u8> {
    let digest_len = input.digest_algo.digest_len();
    let mut digest = input.digest.clone();
    digest.truncate(digest_len);
    digest.resize(digest_len, 0);
    dev_rev(&digest)
}

fn fuzzed_masked_key(input: &FuzzEccSignReq) -> Vec<u8> {
    let mut masked_key = input.masked_key.clone();
    masked_key.extend_from_slice(&input.key_id.to_le_bytes());
    masked_key
}

/// Verify a device-order ECDSA signature on the host, mirroring the
/// `EccSign` integration-test helper.
fn verify_wire_ecdsa(
    curve: EccCurve,
    pub_wire: &[u8],
    sig_wire: &[u8],
    digest_wire: &[u8],
) -> bool {
    let wire_coord = curve.wire_sig_len() / 2;
    assert_eq!(
        pub_wire.len(),
        wire_coord * 2,
        "public key length must match the curve wire length"
    );

    let (x, y) = pub_wire.split_at(wire_coord);
    let mut pub_be = dev_coord_to_host_be(x);
    pub_be.extend(dev_coord_to_host_be(y));
    let pub_key = EccPublicKey::from_hsm_bytes(&pub_be).expect("import generated public key");

    let sig_be = curve.wire_pair_to_be(sig_wire);
    let digest_be = dev_rev(digest_wire);

    Verifier::verify(&mut EccAlgo::default(), &pub_key, &digest_be, &sig_be)
        .expect("host ECDSA verify should run")
}

fuzz_target!(|input: FuzzInput| {
    common::common_fuzz_test(&|ctx: &TestCtx, _path: &str| {
        let session = bootstrap_rotated_co(ctx, &ROTATED_CO_PSK);
        let generate_valid_key =
            input.use_valid_key_id && matches!(input.key_availability, KeyAvailability::Session);

        let (masked_key, pub_key) = if generate_valid_key {
            let resp = ctx
                .tbor(&TborEccGenerateKeyReq {
                    session_id: session.session_id,
                    scope: common::KEY_SCOPE_SESSION,
                    curve: input.curve.to_tbor(),
                    key_usage: KEY_USAGE_SIGN,
                    key_label: Vec::new(),
                })
                .expect("session-scoped ECC key generation should succeed");
            (resp.masked_key, Some(resp.pub_key))
        } else {
            (fuzzed_masked_key(&input.cmdreq_data), None)
        };

        let digest = wire_digest(&input.cmdreq_data);
        let hash_algo = input.cmdreq_data.digest_algo.tbor();
        // TBOR accepts SHA-256 / SHA-384 / SHA-512 on every curve; ECDSA
        // truncates longer digests to the most significant curve bits.
        let expect_success = generate_valid_key
            && matches!(
                hash_algo,
                HASH_ALGO_SHA256 | HASH_ALGO_SHA384 | HASH_ALGO_SHA512
            )
            && ecc_sign_hash_algo(digest.len()) == Some(hash_algo);

        let req = TborEccSignReq {
            session_id: session.session_id,
            hash_algo,
            masked_key,
            input: ecc_sign_input(
                input.curve.wire_coord_len(),
                if device_is_little_endian() { 4 } else { 8 },
                &digest,
            )
            .expect("bounded ECC signing layout"),
        };
        let result = ctx.tbor(&req);

        match (&result, expect_success) {
            (Err(err @ DdiError::DriverError(_)), _) => panic!("Crash Detected: {err}"),
            (Ok(resp), true) => {
                assert_eq!(
                    resp.signature.len(),
                    input.curve.wire_sig_len(),
                    "signature length must match the curve wire length"
                );
                let pub_key = pub_key
                    .as_deref()
                    .expect("valid request always carries a generated public key");
                assert!(
                    verify_wire_ecdsa(input.curve, pub_key, &resp.signature, &digest),
                    "signature must verify under the generated public key"
                );
            }
            (Ok(_), false) => {
                panic!("invalid ECC sign request unexpectedly succeeded")
            }
            (Err(err), true) => panic!("valid ECC sign request failed: {err}"),
            (Err(_), false) => {}
        }

        ctx.session_close(session.session_id)
            .expect("session close should succeed");
    });
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_order_signatures_all_curves_and_sha2_digests() {
        common::common_fuzz_test(&|ctx, _| {
            let session = bootstrap_rotated_co(ctx, &ROTATED_CO_PSK);
            for curve in [EccCurve::P256, EccCurve::P384, EccCurve::P521] {
                let key = ctx
                    .tbor(&TborEccGenerateKeyReq {
                        session_id: session.session_id,
                        scope: common::KEY_SCOPE_SESSION,
                        curve: curve.to_tbor(),
                        key_usage: KEY_USAGE_SIGN,
                        key_label: Vec::new(),
                    })
                    .expect("generate signing key");
                for digest_algo in [
                    DigestAlgorithm::Sha256,
                    DigestAlgorithm::Sha384,
                    DigestAlgorithm::Sha512,
                ] {
                    let hash_algo = digest_algo.tbor();
                    let digest = wire_digest(&FuzzEccSignReq {
                        key_id: 0,
                        digest: (0..64).collect(),
                        digest_algo,
                        masked_key: Vec::new(),
                    });
                    assert_eq!(
                        dev_rev(&digest),
                        (0..digest.len() as u8).collect::<Vec<_>>()
                    );
                    let signature = ctx
                        .tbor(&TborEccSignReq {
                            session_id: session.session_id,
                            hash_algo,
                            masked_key: key.masked_key.clone(),
                            input: ecc_sign_input(
                                curve.wire_coord_len(),
                                if device_is_little_endian() { 4 } else { 8 },
                                &digest,
                            )
                            .expect("signing input"),
                        })
                        .expect("sign digest")
                        .signature;
                    assert!(verify_wire_ecdsa(curve, &key.pub_key, &signature, &digest));
                }
            }
            ctx.session_close(session.session_id)
                .expect("close session");
        });
    }
}
