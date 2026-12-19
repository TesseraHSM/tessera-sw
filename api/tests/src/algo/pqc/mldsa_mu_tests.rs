// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-DSA `μ` computed on the device (`HsmMlDsaAlgo::mu`, `prehash_mu`,
//! `internal_mu`): equal to the host's, and with device verification it
//! accepts exactly the NIST signatures that verify.

use std::num::NonZeroUsize;

use tsra_api::*;
use tsra_api_tests_macro::*;
use tsra_crypto as crypto;
use tsra_crypto::Hasher;
use tsra_crypto::ImportableKey;
use tsra_crypto::testvectors::mldsa::MLDSA_SIGVER_SHORT_MSG_TEST_VECTORS;

const CONTEXT: &[u8] = b"tsra ml-dsa mu tests";

/// SHAKE256 with a 64-byte output, on the host.
fn host_shake256(data: &[u8]) -> Vec<u8> {
    let len = NonZeroUsize::new(64).expect("non-zero length");
    Hasher::hash_vec(&mut crypto::HashAlgo::shake256(len), data).expect("SHAKE256")
}

/// `μ = SHAKE256(SHAKE256(pk) ‖ M')` on the host.
fn host_internal_mu(public_key: &[u8], m_prime: &[u8]) -> Vec<u8> {
    let mut input = host_shake256(public_key);
    input.extend_from_slice(m_prime);
    host_shake256(&input)
}

/// `PH(M)` on the host.
fn host_pre_hash(pre_hash: HsmMlDsaPreHash, message: &[u8]) -> Vec<u8> {
    let mut algo = match pre_hash {
        HsmMlDsaPreHash::Sha256 => crypto::HashAlgo::sha256(),
        HsmMlDsaPreHash::Sha384 => crypto::HashAlgo::sha384(),
        HsmMlDsaPreHash::Sha512 => crypto::HashAlgo::sha512(),
        HsmMlDsaPreHash::Shake128 => {
            crypto::HashAlgo::shake128(NonZeroUsize::new(32).expect("non-zero length"))
        }
        HsmMlDsaPreHash::Shake256 => {
            crypto::HashAlgo::shake256(NonZeroUsize::new(64).expect("non-zero length"))
        }
    };
    Hasher::hash_vec(&mut algo, message).expect("pre-hash")
}

/// DER of the pre-hash function's OID.
fn oid(pre_hash: HsmMlDsaPreHash) -> [u8; 11] {
    let last = match pre_hash {
        HsmMlDsaPreHash::Sha256 => 0x01,
        HsmMlDsaPreHash::Sha384 => 0x02,
        HsmMlDsaPreHash::Sha512 => 0x03,
        HsmMlDsaPreHash::Shake128 => 0x0B,
        HsmMlDsaPreHash::Shake256 => 0x0C,
    };
    [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
    ]
}

/// The device's pure, HashML-DSA and internal `μ` equal the host's for
/// every parameter set and pre-hash function, and a device signature over
/// the device's pure `μ` is a pure ML-DSA signature the host verifies.
#[session_test(api_rev_at_least(1, 1))]
fn test_mldsa_device_mu_matches_host(session: HsmSession) {
    let message: Vec<u8> = (0..1000).map(|i| (i * 31 + 7) as u8).collect();
    for params in HsmMlDsaParams::ALL {
        let pair = HsmMlDsaAlgo::generate_masked(&session, params, HsmKeyScope::Session)
            .expect("generate");
        let pk = &pair.public_key;

        let mu = HsmMlDsaAlgo::mu(&session, pk, CONTEXT, &message).expect("pure mu");
        let host_key = crypto::MlDsaPublicKey::from_bytes(pk).expect("host public key");
        let host_mu = Hasher::hash_vec(
            &mut crypto::HashAlgo::mldsa_mu(&host_key, CONTEXT).expect("mu hash"),
            &message,
        )
        .expect("host mu");
        assert_eq!(mu, host_mu, "{params:?}: pure mu");

        let signature = {
            let mut out = vec![0u8; params.signature_len()];
            HsmMlDsaAlgo::sign_masked(
                &session,
                &pair.masked_key,
                &mu,
                HsmMlDsaHedge::Preferred,
                Some(&mut out),
            )
            .expect("sign");
            out
        };
        assert!(
            crypto::Verifier::verify(
                &mut crypto::MlDsaAlgo::new(CONTEXT).expect("host algorithm"),
                &host_key,
                &message,
                &signature,
            )
            .expect("host verify"),
            "{params:?}: host verifies a pure signature over the device mu"
        );

        for pre_hash in HsmMlDsaPreHash::ALL {
            let mut device_hash = pre_hash.device_hash_algo();
            let digest =
                tsra_api::HsmHasher::hash_vec(&session, &mut device_hash, &message).expect("PH(M)");
            assert_eq!(digest, host_pre_hash(pre_hash, &message), "{pre_hash:?}");
            assert_eq!(digest.len(), pre_hash.digest_len());
            let mu = HsmMlDsaAlgo::prehash_mu(&session, pk, CONTEXT, pre_hash, &digest)
                .expect("pre-hash mu");
            let mut m_prime = vec![1, CONTEXT.len() as u8];
            m_prime.extend_from_slice(CONTEXT);
            m_prime.extend_from_slice(&oid(pre_hash));
            m_prime.extend_from_slice(&digest);
            assert_eq!(
                mu,
                host_internal_mu(pk, &m_prime),
                "{params:?} {pre_hash:?}"
            );
        }

        let mu = HsmMlDsaAlgo::internal_mu(&session, pk, &message).expect("internal mu");
        assert_eq!(
            mu,
            host_internal_mu(pk, &message),
            "{params:?}: internal mu"
        );
    }
}

/// With the device's pure `μ`, device verification accepts exactly the NIST
/// sigVer vectors whose signatures verify (pure interface, short messages).
#[session_test(api_rev_at_least(1, 1))]
fn test_mldsa_device_mu_verifies_nist_vectors(session: HsmSession) {
    let mut checked = 0;
    for (i, vector) in MLDSA_SIGVER_SHORT_MSG_TEST_VECTORS.iter().enumerate() {
        if 2 + vector.ctx.len() + vector.msg.len() > HSM_MLDSA_DEVICE_MU_MAX_LEN {
            continue;
        }
        let valid = match HsmMlDsaAlgo::mu(&session, vector.pub_key, vector.ctx, vector.msg) {
            Ok(mu) => {
                HsmMlDsaAlgo::verify(&session, vector.pub_key, &mu, vector.sig).expect("verify")
            }
            Err(HsmError::InvalidKey) => false,
            Err(err) => panic!("vector {i}: {err:?}"),
        };
        assert_eq!(
            valid, vector.expected_pass,
            "vector {i} ({}): {}",
            vector.param_set, vector.reason
        );
        checked += 1;
    }
    assert!(checked > 0, "no vector fits the device's mu limit");
}

/// Lengths are checked before the device.
#[session_test(api_rev_at_least(1, 1))]
fn test_mldsa_device_mu_rejects_bad_input(session: HsmSession) {
    let pair =
        HsmMlDsaAlgo::generate_masked(&session, HsmMlDsaParams::MlDsa87, HsmKeyScope::Session)
            .expect("generate");
    let pk = &pair.public_key;
    let longest = vec![0x42u8; HSM_MLDSA_DEVICE_MU_MAX_LEN];
    assert_eq!(
        HsmMlDsaAlgo::internal_mu(&session, pk, &longest).map(|mu| mu.len()),
        Ok(HSM_MLDSA_MU_LEN)
    );
    assert_eq!(
        HsmMlDsaAlgo::internal_mu(&session, pk, &[0x42; HSM_MLDSA_DEVICE_MU_MAX_LEN + 1]),
        Err(HsmError::InvalidArgument)
    );
    let ctx = [7u8; HSM_MLDSA_CONTEXT_MAX_LEN];
    let fits = &longest[..HSM_MLDSA_DEVICE_MU_MAX_LEN - 2 - ctx.len()];
    assert_eq!(
        HsmMlDsaAlgo::mu(&session, pk, &ctx, fits).map(|mu| mu.len()),
        Ok(HSM_MLDSA_MU_LEN)
    );
    assert_eq!(
        HsmMlDsaAlgo::mu(&session, pk, &ctx, &longest[..fits.len() + 1]),
        Err(HsmError::InvalidArgument)
    );
    assert_eq!(
        HsmMlDsaAlgo::mu(&session, pk, &[0u8; HSM_MLDSA_CONTEXT_MAX_LEN + 1], b"m"),
        Err(HsmError::InvalidArgument)
    );
    assert_eq!(
        HsmMlDsaAlgo::mu(&session, &pk[..100], b"", b"m"),
        Err(HsmError::InvalidKey)
    );
    assert_eq!(
        HsmMlDsaAlgo::prehash_mu(&session, pk, b"", HsmMlDsaPreHash::Sha384, &[0u8; 32]),
        Err(HsmError::InvalidArgument)
    );
}

/// The device computes `μ` on extended sessions only.
#[session_test]
fn test_mldsa_device_mu_requires_tbor_session(session: HsmSession) {
    if crate::utils::session::api_rev_at_least(1, 1) {
        return;
    }
    let pk = vec![0u8; HsmMlDsaParams::MlDsa44.public_key_len()];
    assert_eq!(
        HsmMlDsaAlgo::mu(&session, &pk, b"", b"m"),
        Err(HsmError::UnsupportedApiRevision)
    );
    assert_eq!(
        HsmMlDsaAlgo::internal_mu(&session, &pk, b"m"),
        Err(HsmError::UnsupportedApiRevision)
    );
}
