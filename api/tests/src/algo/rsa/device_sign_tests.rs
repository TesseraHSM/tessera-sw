// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `HsmRsaDeviceHashSignAlgo`: the device hashes, pads and signs (TBOR
//! `RsaSign`). PKCS#1 v1.5 signatures equal the host's; PSS signatures
//! verify on the host with the requested salt length.

use tsra_crypto::*;

use super::*;

/// A host RSA key of `bits` imported for signing.
fn key_pair(session: &HsmSession, bits: u32) -> (RsaPrivateKey, HsmRsaPrivateKey, HsmRsaPublicKey) {
    let host = RsaPrivateKey::generate(bits as usize / 8).expect("host RSA key");
    let der = host.to_vec().expect("export RSA key");
    let (private, public) =
        try_import_rsa_key_pair(session, &der, bits, ImportedRsaKeyUsage::SignVerify, true)
            .expect("import RSA key");
    (host, private, public)
}

/// A deterministic message of `len` bytes.
fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 13 + 5) as u8).collect()
}

fn device_sign(key: &HsmRsaPrivateKey, algo: &mut HsmRsaDeviceHashSignAlgo, msg: &[u8]) -> Vec<u8> {
    let signature = HsmSigner::sign_vec(algo, key, msg).expect("device sign");
    assert_eq!(signature.len(), key.size());
    signature
}

/// PKCS#1 v1.5 signatures by the device equal the host's for every hash,
/// message length (empty to the maximum) and key size.
#[session_test(api_rev_at_least(1, 1))]
fn test_rsa_device_sign_pkcs1_matches_host(session: HsmSession) {
    let hashes = [
        HsmHashAlgo::Sha256,
        HsmHashAlgo::Sha384,
        HsmHashAlgo::Sha512,
    ];
    for bits in [2048, 3072, 4096] {
        let (host, private, public) = key_pair(&session, bits);
        let lengths: &[usize] = if bits == 2048 {
            &[0, 1, 100, HSM_RSA_DEVICE_SIGN_MAX_MSG_LEN]
        } else {
            &[57]
        };
        for hash in hashes {
            for &len in lengths {
                let msg = message(len);
                let mut algo = HsmRsaDeviceHashSignAlgo::with_pkcs1_padding(hash);
                let signature = device_sign(&private, &mut algo, &msg);
                let digest = Hasher::hash_vec(&mut HashAlgo::from(hash), &msg).expect("digest");
                let expected = Signer::sign_vec(
                    &mut RsaSignAlgo::with_pkcs1_padding(hash.into()),
                    &host,
                    &digest,
                )
                .expect("host sign");
                assert_eq!(signature, expected, "{bits} bits, {hash:?}, {len} bytes");
                let mut verify = HsmRsaHashSignAlgo::with_pkcs1_padding(hash);
                assert!(
                    HsmVerifier::verify(&mut verify, &public, &msg, &signature).expect("verify")
                );
            }
        }
    }
}

/// PSS signatures by the device verify on the host with the requested salt
/// length, from no salt to the EMSA-PSS maximum, and are randomized by the
/// salt.
#[session_test(api_rev_at_least(1, 1))]
fn test_rsa_device_sign_pss_verifies_on_host(session: HsmSession) {
    let (_, private, public) = key_pair(&session, 2048);
    let msg = message(300);
    for (hash, hash_len) in [
        (HsmHashAlgo::Sha256, 32),
        (HsmHashAlgo::Sha384, 48),
        (HsmHashAlgo::Sha512, 64),
    ] {
        for salt_len in [0, hash_len, private.size() - hash_len - 2] {
            let mut algo = HsmRsaDeviceHashSignAlgo::with_pss_padding(hash, salt_len);
            let signature = device_sign(&private, &mut algo, &msg);
            let mut verify = HsmRsaHashSignAlgo::with_pss_padding(hash, salt_len);
            assert!(
                HsmVerifier::verify(&mut verify, &public, &msg, &signature).expect("verify"),
                "{hash:?}, salt {salt_len}"
            );
            let mut tampered = signature.clone();
            tampered[7] ^= 1;
            assert!(!HsmVerifier::verify(&mut verify, &public, &msg, &tampered).unwrap_or(false));
            let again = device_sign(&private, &mut algo, &msg);
            assert_eq!(
                again == signature,
                salt_len == 0,
                "{hash:?}, salt {salt_len}"
            );
        }
    }
}

/// Requests the device cannot sign are refused before it; legacy sessions
/// do not offer the algorithm.
#[session_test]
fn test_rsa_device_sign_rejects_bad_input(session: HsmSession) {
    let (_, private, _) = key_pair(&session, 2048);
    let mut pkcs1 = HsmRsaDeviceHashSignAlgo::with_pkcs1_padding(HsmHashAlgo::Sha256);
    if !crate::utils::session::api_rev_at_least(1, 1) {
        assert_eq!(
            HsmSigner::sign(&mut pkcs1, &private, b"message", None),
            Err(HsmError::UnsupportedAlgorithm)
        );
        return;
    }
    assert_eq!(
        HsmSigner::sign(&mut pkcs1, &private, b"message", None),
        Ok(256)
    );
    let too_long = message(HSM_RSA_DEVICE_SIGN_MAX_MSG_LEN + 1);
    assert_eq!(
        HsmSigner::sign(&mut pkcs1, &private, &too_long, None),
        Err(HsmError::InvalidArgument)
    );
    let mut short = vec![0u8; 255];
    assert_eq!(
        HsmSigner::sign(&mut pkcs1, &private, b"message", Some(&mut short)),
        Err(HsmError::BufferTooSmall)
    );
    let mut long = vec![0xAAu8; 260];
    assert_eq!(
        HsmSigner::sign(&mut pkcs1, &private, b"message", Some(&mut long)),
        Ok(256)
    );
    assert_eq!(&long[256..], &[0xAA; 4]);
    assert_eq!(
        &long[..256],
        &device_sign(&private, &mut pkcs1, b"message")[..]
    );

    let mut sha1 = HsmRsaDeviceHashSignAlgo::with_pkcs1_padding(HsmHashAlgo::Sha1);
    assert_eq!(
        HsmSigner::sign(&mut sha1, &private, b"message", None),
        Err(HsmError::UnsupportedAlgorithm)
    );
    let mut big_salt =
        HsmRsaDeviceHashSignAlgo::with_pss_padding(HsmHashAlgo::Sha512, 256 - 64 - 1);
    assert_eq!(
        HsmSigner::sign(&mut big_salt, &private, b"message", None),
        Err(HsmError::InvalidArgument)
    );

    let host = RsaPrivateKey::generate(256).expect("host RSA key");
    let der = host.to_vec().expect("export RSA key");
    let (decrypt_only, _) = try_import_rsa_key_pair(
        &session,
        &der,
        2048,
        ImportedRsaKeyUsage::EncryptDecrypt,
        true,
    )
    .expect("import RSA key");
    assert_eq!(
        HsmSigner::sign(&mut pkcs1, &decrypt_only, b"message", None),
        Err(HsmError::InvalidKey)
    );
}
