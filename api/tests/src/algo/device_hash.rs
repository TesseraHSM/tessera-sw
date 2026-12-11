// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `HsmDeviceHashAlgo`: digests computed by the device (MBOR `ShaDigest` on
//! legacy sessions, TBOR `Hash` on extended sessions) match the host's.

use std::num::NonZeroUsize;

use tsra_crypto as crypto;

use super::*;

const SHA_ALGOS: [HsmHashAlgo; 4] = [
    HsmHashAlgo::Sha1,
    HsmHashAlgo::Sha256,
    HsmHashAlgo::Sha384,
    HsmHashAlgo::Sha512,
];

/// A deterministic message of `len` bytes.
fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

/// The host digest of `data`.
fn host_digest(mut algo: HsmHashAlgo, data: &[u8], session: &HsmSession) -> Vec<u8> {
    HsmHasher::hash_vec(session, &mut algo, data).expect("host hash")
}

/// Device SHA-1/SHA-2 digests equal the host's for every message length up
/// to the session's limit, on both session kinds.
#[session_test]
fn test_device_hash_matches_host(session: HsmSession) {
    let max = HsmDeviceHashAlgo::max_message_len(&session);
    let expected_max = if crate::utils::session::api_rev_at_least(1, 1) {
        HSM_DEVICE_HASH_EX_MAX_MSG_LEN
    } else {
        HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN
    };
    assert_eq!(max, expected_max);
    for algo in SHA_ALGOS {
        let mut device = HsmDeviceHashAlgo::new(algo);
        for len in [0, 1, 55, 64, 129, 1000, max] {
            let data = message(len);
            let digest = HsmHasher::hash_vec(&session, &mut device, &data).expect("device hash");
            assert_eq!(digest.len(), device.output_len(), "{algo:?}");
            assert_eq!(
                digest,
                host_digest(algo, &data, &session),
                "{algo:?} over {len} bytes"
            );
        }
    }
}

/// Lengths, buffers and session kinds are checked before the device.
#[session_test]
fn test_device_hash_rejects_bad_input(session: HsmSession) {
    let mut algo = HsmDeviceHashAlgo::new(HsmHashAlgo::Sha384);
    let max = HsmDeviceHashAlgo::max_message_len(&session);
    assert_eq!(
        HsmHasher::hash(&session, &mut algo, &message(max), None),
        Ok(48)
    );
    assert_eq!(
        HsmHasher::hash(&session, &mut algo, &message(max + 1), None),
        Err(HsmError::InvalidArgument)
    );
    let mut short = [0u8; 47];
    assert_eq!(
        HsmHasher::hash(&session, &mut algo, b"abc", Some(&mut short)),
        Err(HsmError::BufferTooSmall)
    );
    // A larger buffer receives the digest at its start.
    let mut long = [0xAAu8; 64];
    assert_eq!(
        HsmHasher::hash(&session, &mut algo, b"abc", Some(&mut long)),
        Ok(48)
    );
    assert_eq!(
        &long[..48],
        host_digest(HsmHashAlgo::Sha384, b"abc", &session)
    );
    assert_eq!(&long[48..], &[0xAA; 16]);

    let mut shake = HsmDeviceHashAlgo::shake256(64).expect("SHAKE256");
    if !crate::utils::session::api_rev_at_least(1, 1) {
        assert_eq!(
            HsmHasher::hash(&session, &mut shake, b"abc", None),
            Err(HsmError::UnsupportedAlgorithm)
        );
    }
}

/// Device SHAKE128/256 output equals the host's for every output length
/// the device produces.
#[session_test(api_rev_at_least(1, 1))]
fn test_device_shake_matches_host(session: HsmSession) {
    let data = message(HSM_DEVICE_HASH_EX_MAX_MSG_LEN);
    for out_len in [1, 32, 64, 100, HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN] {
        let n = NonZeroUsize::new(out_len).expect("non-zero length");
        for (mut device, mut host) in [
            (
                HsmDeviceHashAlgo::shake128(out_len).expect("SHAKE128"),
                crypto::HashAlgo::shake128(n),
            ),
            (
                HsmDeviceHashAlgo::shake256(out_len).expect("SHAKE256"),
                crypto::HashAlgo::shake256(n),
            ),
        ] {
            for msg in [&data[..0], &data[..17], &data[..]] {
                let digest = HsmHasher::hash_vec(&session, &mut device, msg).expect("device");
                let expected = crypto::Hasher::hash_vec(&mut host, msg).expect("host");
                assert_eq!(digest, expected, "{device:?} over {} bytes", msg.len());
            }
        }
    }
}
