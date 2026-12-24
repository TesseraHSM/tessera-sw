// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-DSA: device signatures over `μ` are pure ML-DSA signatures that the
//! host (CNG) verifies over the message, and the device verifies too.

use tsra_api::*;
use tsra_api_tests_macro::*;
use tsra_crypto as crypto;
use tsra_crypto::Hasher;
use tsra_crypto::ImportableKey;

const CONTEXT: &[u8] = b"tsra ml-dsa tests";
const MESSAGE: &[u8] = b"a message the HSM signs";

fn generate(session: &HsmSession, params: HsmMlDsaParams, scope: HsmKeyScope) -> HsmMlDsaKeyPair {
    let pair = HsmMlDsaAlgo::generate_masked(session, params, scope).expect("generate");
    assert_eq!(
        HsmMlDsaAlgo::masked_key_info(&pair.masked_key).expect("masked key info"),
        (scope, params)
    );
    assert_eq!(pair.public_key.len(), params.public_key_len());
    pair
}

/// `μ` for `message` under `public_key` and `ctx`, computed on the host.
fn mu(public_key: &[u8], ctx: &[u8], message: &[u8]) -> Vec<u8> {
    let key = crypto::MlDsaPublicKey::from_bytes(public_key).expect("host public key");
    Hasher::hash_vec(
        &mut crypto::HashAlgo::mldsa_mu(&key, ctx).expect("mu hash"),
        message,
    )
    .expect("mu")
}

fn sign(session: &HsmSession, masked_key: &[u8], mu: &[u8], hedge: HsmMlDsaHedge) -> Vec<u8> {
    let len = HsmMlDsaAlgo::sign_masked(session, masked_key, mu, hedge, None).expect("size");
    let mut signature = vec![0u8; len];
    let written = HsmMlDsaAlgo::sign_masked(session, masked_key, mu, hedge, Some(&mut signature))
        .expect("sign");
    assert_eq!(written, len);
    signature
}

/// Pure ML-DSA verification of `signature` over `message` on the host.
fn host_verifies(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key = crypto::MlDsaPublicKey::from_bytes(public_key).expect("host public key");
    crypto::Verifier::verify(
        &mut crypto::MlDsaAlgo::new(ctx).expect("host algorithm"),
        &key,
        message,
        signature,
    )
    .expect("host verify")
}

/// Every parameter set signs pure ML-DSA signatures, bound to the message
/// and the context, that the host and the device both verify.
#[session_test(api_rev_at_least(1, 1))]
fn test_mldsa_signatures_verify_on_host_and_device(session: HsmSession) {
    for params in HsmMlDsaParams::ALL {
        let pair = generate(&session, params, HsmKeyScope::Session);
        let mu = mu(&pair.public_key, CONTEXT, MESSAGE);
        let signature = sign(&session, &pair.masked_key, &mu, HsmMlDsaHedge::Preferred);
        assert_eq!(signature.len(), params.signature_len());
        assert!(
            host_verifies(&pair.public_key, CONTEXT, MESSAGE, &signature),
            "{params:?}: host verification"
        );
        assert!(
            !host_verifies(&pair.public_key, b"another context", MESSAGE, &signature),
            "{params:?}: the context is bound"
        );
        assert!(
            HsmMlDsaAlgo::verify(&session, &pair.public_key, &mu, &signature).expect("verify"),
            "{params:?}: device verification"
        );
        let mut forged = signature.clone();
        forged[10] ^= 1;
        assert!(!HsmMlDsaAlgo::verify(&session, &pair.public_key, &mu, &forged).expect("verify"));
        let other = self::mu(&pair.public_key, CONTEXT, b"another message");
        assert!(
            !HsmMlDsaAlgo::verify(&session, &pair.public_key, &other, &signature).expect("verify")
        );
    }
}

/// Hedged signing randomizes; deterministic signing repeats, or is refused
/// as unsupported by a backend without that optional variant (CNG, so the
/// Windows simulator).
#[session_test(api_rev_at_least(1, 1))]
fn test_mldsa_hedge_modes(session: HsmSession) {
    let params = HsmMlDsaParams::MlDsa44;
    let pair = generate(&session, params, HsmKeyScope::Local);
    let mu = mu(&pair.public_key, CONTEXT, MESSAGE);
    let hedged = sign(&session, &pair.masked_key, &mu, HsmMlDsaHedge::Required);
    assert_ne!(
        sign(&session, &pair.masked_key, &mu, HsmMlDsaHedge::Required),
        hedged
    );
    assert!(host_verifies(&pair.public_key, CONTEXT, MESSAGE, &hedged));
    let mut first = vec![0u8; params.signature_len()];
    let deterministic = HsmMlDsaHedge::Deterministic;
    match HsmMlDsaAlgo::sign_masked(
        &session,
        &pair.masked_key,
        &mu,
        deterministic,
        Some(&mut first),
    ) {
        Ok(_) => {
            assert_eq!(sign(&session, &pair.masked_key, &mu, deterministic), first);
            assert_ne!(first, hedged);
            assert!(host_verifies(&pair.public_key, CONTEXT, MESSAGE, &first));
        }
        Err(err) => assert_eq!(err, HsmError::UnsupportedAlgorithm),
    }
}

/// Lengths, buffers and key kinds are checked before the device; tampered
/// keys fail on it.
#[session_test(api_rev_at_least(1, 1))]
fn test_mldsa_rejects_bad_input(session: HsmSession) {
    let pair = generate(&session, HsmMlDsaParams::MlDsa65, HsmKeyScope::Session);
    let mu = mu(&pair.public_key, CONTEXT, MESSAGE);
    let preferred = HsmMlDsaHedge::Preferred;
    assert_eq!(
        HsmMlDsaAlgo::sign_masked(&session, &pair.masked_key, &mu, preferred, None),
        Ok(3309)
    );
    assert_eq!(
        HsmMlDsaAlgo::sign_masked(&session, &pair.masked_key, &mu[..63], preferred, None),
        Err(HsmError::InvalidArgument)
    );
    let mut short = vec![0u8; 3308];
    assert_eq!(
        HsmMlDsaAlgo::sign_masked(&session, &pair.masked_key, &mu, preferred, Some(&mut short)),
        Err(HsmError::BufferTooSmall)
    );

    HsmMlDsaAlgo::authenticate_masked(&session, &pair.masked_key).expect("authentic key");
    let mut tampered = pair.masked_key.clone();
    let at = tampered.len() - 20;
    tampered[at] ^= 1;
    assert!(
        HsmMlDsaAlgo::masked_key_info(&tampered).is_ok(),
        "framing still parses"
    );
    assert!(HsmMlDsaAlgo::authenticate_masked(&session, &tampered).is_err());
    let mut signature = vec![0u8; 3309];
    assert!(
        HsmMlDsaAlgo::sign_masked(&session, &tampered, &mu, preferred, Some(&mut signature))
            .is_err()
    );

    let kem =
        HsmMlKemAlgo::generate_masked(&session, HsmMlKemParams::MlKem768, HsmKeyScope::Session)
            .expect("ML-KEM key");
    assert_eq!(
        HsmMlDsaAlgo::masked_key_info(&kem.masked_key),
        Err(HsmError::InvalidKey)
    );
    let signature = sign(&session, &pair.masked_key, &mu, preferred);
    assert_eq!(
        HsmMlDsaAlgo::verify(&session, &pair.public_key[..100], &mu, &signature),
        Err(HsmError::InvalidKey)
    );
    assert_eq!(
        HsmMlDsaAlgo::verify(&session, &pair.public_key, &mu, &signature[..100]),
        Ok(false)
    );
}
