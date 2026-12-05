// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-KEM: shared secrets agree with host (CNG) ML-KEM in both directions
//! and between HSM keys. Secrets never leave the HSM, so they are compared
//! through AES keys both sides derive from them with HKDF.

use tsra_api::*;
use tsra_api_tests_macro::*;
use tsra_crypto as crypto;
use tsra_crypto::DecapsulateOp;
use tsra_crypto::DeriveOp;
use tsra_crypto::EncapsulateOp;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;
use tsra_crypto::PrivateKey;

const SALT: &[u8] = b"tsra ml-kem salt";
const INFO: &[u8] = b"tsra ml-kem info";
const BLOCK: [u8; 16] = [0x5a; 16];

fn generate(session: &HsmSession, params: HsmMlKemParams, scope: HsmKeyScope) -> HsmMlKemKeyPair {
    let pair = HsmMlKemAlgo::generate_masked(session, params, scope).expect("generate");
    assert_eq!(
        HsmMlKemAlgo::masked_key_info(&pair.masked_key).expect("masked key info"),
        (scope, params)
    );
    assert_eq!(pair.public_key.len(), params.public_key_len());
    pair
}

/// Whether the firmware has known issue 2.2: it masks ML-KEM shared secrets
/// under the decapsulation key's seed kind, which no KDF accepts, and
/// `HsmMlKemAlgo` reports that as `UnsupportedKeyOperation`. The
/// shared-secret tests need firmware that masks them as `Secret256`, so they
/// end early on such firmware (after checking that this is the failure).
fn shared_secrets_unsupported(session: &HsmSession) -> bool {
    let pair = generate(session, HsmMlKemParams::MlKem512, HsmKeyScope::Session);
    let result = HsmMlKemAlgo::encapsulate(session, &pair.public_key, HsmKeyScope::Session);
    if matches!(result, Err(HsmError::UnsupportedKeyOperation)) {
        tracing::warn!("ML-KEM shared secrets need firmware without known issue 2.2; skipped");
        return true;
    }
    false
}

/// One block encrypted (CBC, zero IV) under the AES-256 key HKDF-SHA256
/// derives from `secret` in the HSM.
fn device_check(session: &HsmSession, secret: &HsmGenericSecretKey) -> Vec<u8> {
    assert_eq!(secret.kind(), HsmKeyKind::SharedSecret);
    assert_eq!(secret.bits(), HSM_MLKEM_SHARED_SECRET_BITS);
    assert!(secret.can_derive());
    let props = HsmKeyPropsBuilder::default()
        .class(HsmKeyClass::Secret)
        .key_kind(HsmKeyKind::Aes)
        .bits(256)
        .can_encrypt(true)
        .can_decrypt(true)
        .build()
        .expect("AES props");
    let mut hkdf = HsmHkdfAlgo::new(HsmHashAlgo::Sha256, Some(SALT), Some(INFO)).expect("HKDF");
    let key: HsmAesKey = HsmKeyManager::derive_key(session, &mut hkdf, secret, props)
        .expect("derive")
        .try_into()
        .expect("AES key");
    let mut cbc = HsmAesCbcAlgo::with_no_padding(vec![0u8; 16]).expect("CBC");
    HsmEncrypter::encrypt_vec(&mut cbc, &key, &BLOCK).expect("encrypt")
}

/// The same check computed on the host from the raw `secret`.
fn host_check(secret: &[u8]) -> Vec<u8> {
    let hash = crypto::HashAlgo::sha256();
    let okm = crypto::HkdfAlgo::new(
        crypto::HkdfMode::ExtractAndExpand,
        &hash,
        Some(SALT),
        Some(INFO),
    )
    .derive(
        &crypto::GenericSecretKey::from_bytes(secret).expect("IKM"),
        32,
    )
    .expect("HKDF");
    let mut key = [0u8; 32];
    okm.to_bytes(Some(&mut key)).expect("OKM");
    crypto::Encrypter::encrypt_vec(
        &mut crypto::AesCbcAlgo::with_no_padding(&[0u8; 16]),
        &crypto::AesKey::from_bytes(&key).expect("AES key"),
        &BLOCK,
    )
    .expect("encrypt")
}

fn variant(params: HsmMlKemParams) -> crypto::MlKemVariant {
    match params {
        HsmMlKemParams::MlKem512 => crypto::MlKemVariant::MlKem512,
        HsmMlKemParams::MlKem768 => crypto::MlKemVariant::MlKem768,
        HsmMlKemParams::MlKem1024 => crypto::MlKemVariant::MlKem1024,
    }
}

/// The host encapsulates to an HSM key; the HSM decapsulates the same
/// secret.
#[session_test(api_rev_at_least(1, 1))]
fn test_mlkem_host_encapsulates_to_hsm(session: HsmSession) {
    if shared_secrets_unsupported(&session) {
        return;
    }
    for params in HsmMlKemParams::ALL {
        let pair = generate(&session, params, HsmKeyScope::Session);
        let host_key = crypto::MlKemPublicKey::from_bytes(&pair.public_key).expect("host import");
        let mut ciphertext = vec![0u8; params.ciphertext_len()];
        let mut secret = [0u8; 32];
        crypto::MlKemAlgo::new()
            .encapsulate(&host_key, Some(&mut ciphertext), Some(&mut secret))
            .expect("host encapsulate");
        let agreed = HsmMlKemAlgo::decapsulate_masked(
            &session,
            &pair.masked_key,
            &ciphertext,
            HsmKeyScope::Session,
        )
        .expect("decapsulate");
        assert_eq!(
            device_check(&session, &agreed),
            host_check(&secret),
            "{params:?}"
        );
    }
}

/// The HSM encapsulates to a host key; the host decapsulates the same
/// secret.
#[session_test(api_rev_at_least(1, 1))]
fn test_mlkem_hsm_encapsulates_to_host(session: HsmSession) {
    if shared_secrets_unsupported(&session) {
        return;
    }
    for params in HsmMlKemParams::ALL {
        let mut seed = [0u8; 64];
        crypto::Rng::rand_bytes(&mut seed).expect("seed");
        let host = crypto::MlKemPrivateKey::from_seed(variant(params), &seed).expect("host key");
        let public = host.public_key().expect("host public key");
        let mut public_key = vec![0u8; params.public_key_len()];
        public.to_bytes(Some(&mut public_key)).expect("export");
        let (ciphertext, agreed) =
            HsmMlKemAlgo::encapsulate(&session, &public_key, HsmKeyScope::Session)
                .expect("encapsulate");
        assert_eq!(ciphertext.len(), params.ciphertext_len());
        let mut secret = [0u8; 32];
        crypto::MlKemAlgo::new()
            .decapsulate(&host, &ciphertext, Some(&mut secret))
            .expect("host decapsulate");
        assert_eq!(
            device_check(&session, &agreed),
            host_check(&secret),
            "{params:?}"
        );
    }
}

/// HSM keys agree with each other, reject implicitly, carry the requested
/// scope, and are checked before the device.
#[session_test(api_rev_at_least(1, 1))]
fn test_mlkem_agreement_and_bad_input(session: HsmSession) {
    if shared_secrets_unsupported(&session) {
        return;
    }
    let pair = generate(&session, HsmMlKemParams::MlKem768, HsmKeyScope::Local);
    let (ciphertext, sent) =
        HsmMlKemAlgo::encapsulate(&session, &pair.public_key, HsmKeyScope::Local)
            .expect("encapsulate");
    assert!(!sent.is_session());
    let received = HsmMlKemAlgo::decapsulate_masked(
        &session,
        &pair.masked_key,
        &ciphertext,
        HsmKeyScope::Local,
    )
    .expect("decapsulate");
    let check = device_check(&session, &received);
    assert_eq!(device_check(&session, &sent), check, "HSM to HSM");

    // Implicit rejection: a modified ciphertext yields an unrelated secret.
    let mut modified = ciphertext.clone();
    modified[0] ^= 1;
    let unrelated = HsmMlKemAlgo::decapsulate_masked(
        &session,
        &pair.masked_key,
        &modified,
        HsmKeyScope::Session,
    )
    .expect("implicit rejection");
    assert!(unrelated.is_session());
    assert_ne!(device_check(&session, &unrelated), check);

    assert_eq!(
        HsmMlKemAlgo::decapsulate_masked(
            &session,
            &pair.masked_key,
            &ciphertext[..100],
            HsmKeyScope::Session
        )
        .err(),
        Some(HsmError::InvalidArgument)
    );
    assert_eq!(
        HsmMlKemAlgo::encapsulate(&session, &pair.public_key[..100], HsmKeyScope::Session).err(),
        Some(HsmError::InvalidKey)
    );
    let dsa =
        HsmMlDsaAlgo::generate_masked(&session, HsmMlDsaParams::MlDsa44, HsmKeyScope::Session)
            .expect("ML-DSA key");
    assert_eq!(
        HsmMlKemAlgo::masked_key_info(&dsa.masked_key),
        Err(HsmError::InvalidKey)
    );

    HsmMlKemAlgo::authenticate_masked(&session, &pair.masked_key).expect("authentic key");
    let mut tampered = pair.masked_key.clone();
    let at = tampered.len() - 20;
    tampered[at] ^= 1;
    assert!(HsmMlKemAlgo::authenticate_masked(&session, &tampered).is_err());
    assert!(
        HsmMlKemAlgo::decapsulate_masked(&session, &tampered, &ciphertext, HsmKeyScope::Session)
            .is_err()
    );
}
