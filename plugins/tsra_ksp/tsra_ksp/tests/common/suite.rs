// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Provider test cases, written once and run in every session mode.
//!
//! `mode_suite!` instantiates each case as a `#[test]` for a fixture; the
//! cases read the fixture's mode where expectations differ by mode. Test
//! binaries that only need the harness (`hardware`) use none of it.

#![allow(dead_code, unused_imports, unused_macros)]

use std::ffi::c_void;

use tsra_ksp::testing;
use tsra_ksp::testing::TestMode;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::*;
use windows::core::PCWSTR;

pub use super::claims::*;
pub use super::derive::*;
pub use super::import::*;
pub use super::pqc::*;
use super::*;

/// Instantiates every suite case for `$fixture` (a `fn() -> &Fixture`).
macro_rules! mode_suite {
    ($fixture:path; $($case:ident),* $(,)?) => {
        $(
            #[test]
            fn $case() {
                let fixture = $fixture();
                common::suite::$case(fixture);
            }
        )*
    };
}
pub(crate) use mode_suite;

const NULL: *const c_void = std::ptr::null();

fn is_legacy(f: &Fixture) -> bool {
    f.mode == TestMode::Legacy
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

pub fn provider_metadata(f: &Fixture) {
    let p = Provider::open();
    assert_eq!(p.prop_str("Name").expect("name"), testing::PROVIDER_NAME);
    assert_eq!(
        u32::from_le_bytes(
            p.prop("Impl Type").expect("impl")[..4]
                .try_into()
                .expect("dword")
        ),
        1,
        "NCRYPT_IMPL_HARDWARE_FLAG"
    );
    let expected = if is_legacy(f) { "Legacy" } else { "EX" };
    assert_eq!(p.prop_str("TsraSessionMode").expect("mode"), expected);
    assert!(!p.prop_str("TsraFirmwareVersion").expect("fw").is_empty());
    assert_eq!(p.prop("NoSuchProperty"), Err(NTE_NOT_SUPPORTED));
    p.is_alg_supported("ECDSA_P384").expect("ECDSA");
    p.is_alg_supported("hmac-sha512").expect("case-insensitive");
    assert_eq!(p.is_alg_supported("DSA"), Err(NTE_NOT_SUPPORTED));
    assert_eq!(p.is_alg_supported("XTS-AES").is_ok(), is_legacy(f));
    assert_eq!(p.is_alg_supported("ML-DSA").is_ok(), !is_legacy(f));
}

/// The FIPS policy refuses what SP 800-131A disallows or discourages, and
/// the same calls succeed without it.
pub fn fips_policy_matches_mode(f: &Fixture) {
    let p = Provider::open();
    let mode = p.prop("TsraFipsMode").expect("FIPS mode");
    assert_eq!(
        u32::from_le_bytes(mode[..4].try_into().expect("dword")),
        u32::from(f.fips)
    );
    // The HSM signs SHA-1 and SHA-2 digests, SHA-1 on legacy partitions only
    // (TBOR ECDSA takes SHA-2) and never under the FIPS policy. Digests
    // longer than the curve order are truncated alike by the HSM and CNG.
    let ecdsa = p.generate("ECDSA_P256", None, 0).expect("ECDSA");
    let public = ecdsa.export("ECCPUBLICBLOB").expect("public");
    for len in [20usize, 32, 48, 64] {
        let digest = bytes(len, 1);
        let signed = ecdsa.sign(NULL, &digest, 0);
        if len == 20 && (f.fips || !is_legacy(f)) {
            assert_eq!(signed.err(), Some(NTE_NOT_SUPPORTED), "SHA-1 digest");
            continue;
        }
        let sig = signed.unwrap_or_else(|hr| panic!("{len}-byte digest: {hr:?}"));
        assert!(
            host::bcrypt_ecdsa_verify(&public, &digest, &sig),
            "CNG verifies the HSM's signature over a {len}-byte digest"
        );
        ecdsa
            .verify(NULL, &digest, &sig, 0)
            .unwrap_or_else(|hr| panic!("{len}-byte digest: {hr:?}"));
    }
    for len in [16usize, 28] {
        assert_eq!(
            ecdsa.sign(NULL, &bytes(len, 1), 0).err(),
            Some(NTE_INVALID_PARAMETER),
            "{len}-byte digest"
        );
    }
    // ECB is approved but discouraged; MBOR has no ECB.
    let aes = p.create("AES", None, 0).expect("AES");
    assert_eq!(
        aes.set_str("Chaining Mode", "ChainingModeECB").is_ok(),
        !is_legacy(f) && !f.fips
    );
    // HMAC keys carry at least 112 bits; MBOR imports no HMAC keys.
    if !is_legacy(f) {
        let import = |len: usize| {
            p.import(
                "CipherKeyBlob",
                &host::cipher_key_blob("HMAC-SHA256", &vec![5; len]),
                None,
                0,
            )
            .map(drop)
        };
        assert_eq!(import(13).is_ok(), !f.fips, "104-bit HMAC key");
        import(14).expect("112-bit HMAC key");
    }
}

pub fn enumeration_matches_mode(f: &Fixture) {
    let p = Provider::open();
    let all = p.enum_algorithms(0).expect("enum");
    let has = |name: &str| all.iter().any(|(n, _, _)| n == name);
    for name in ["RSA", "ECDSA_P256", "ECDH_P521", "AES", "HMAC-SHA256"] {
        assert!(has(name), "{name} missing");
    }
    for kdf in ["HKDF", "SP800_108_CTR_HMAC"] {
        assert_eq!(has(kdf), kdf_offered(f, &p, kdf), "{kdf}");
    }
    assert_eq!(has("XTS-AES"), is_legacy(f));
    assert_eq!(has("ML-DSA"), !is_legacy(f));
    // ML-KEM is offered where the firmware's shared secrets derive keys.
    assert_eq!(has("ML-KEM"), mlkem_offered(f, &p));
    let signing = p.enum_algorithms(0x10).expect("signature algorithms");
    assert!(signing.iter().all(|(_, _, ops)| ops & 0x10 != 0));
    assert!(!signing.iter().any(|(n, _, _)| n == "AES"));
    let unique: std::collections::HashSet<_> = all.iter().map(|(n, _, _)| n).collect();
    assert_eq!(unique.len(), all.len(), "no duplicates");
}

pub fn wrong_provider_name_is_rejected(_f: &Fixture) {
    let mut h = NCRYPT_PROV_HANDLE::default();
    let name = w("Some Other Provider");
    assert_eq!(
        call!(OpenProvider(&mut h, PCWSTR(name.as_ptr()), 0)),
        Err(NTE_INVALID_PARAMETER)
    );
    assert_eq!(
        call!(OpenProvider(&mut h, PCWSTR::null(), 0x1)),
        Err(NTE_BAD_FLAGS)
    );
}

// ---------------------------------------------------------------------------
// ECDSA / ECDH
// ---------------------------------------------------------------------------

fn host_verify(curve_len: usize, blob: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    use tsra_crypto::ImportableKey;
    let curve = match curve_len {
        32 => tsra_crypto::EccCurve::P256,
        48 => tsra_crypto::EccCurve::P384,
        _ => tsra_crypto::EccCurve::P521,
    };
    let (x, y) = blob[8..].split_at(curve_len);
    let key = tsra_crypto::EccPublicKey::from_coordinates(curve, x, y).expect("host key");
    let der = {
        use tsra_crypto::ExportableKey;
        key.to_vec().expect("der")
    };
    let key = tsra_crypto::EccPublicKey::from_bytes(&der).expect("reimport");
    tsra_crypto::Verifier::verify(&mut tsra_crypto::EccAlgo::default(), &key, digest, sig)
        .unwrap_or(false)
}

pub fn ecdsa_sign_verify_every_curve(_f: &Fixture) {
    let p = Provider::open();
    for (alg, coord, sig_len) in [
        ("ECDSA_P256", 32usize, 64usize),
        ("ECDSA_P384", 48, 96),
        ("ECDSA_P521", 66, 132),
    ] {
        let key = p.generate(alg, None, 0).expect("generate");
        assert_eq!(
            key.prop_u32("SignatureLength").expect("sig len") as usize,
            sig_len
        );
        assert_eq!(key.prop_str("Algorithm Group").expect("group"), "ECDSA");
        for digest_len in [32, 48, 64] {
            let digest = sha(digest_len, b"message to sign");
            let sig = key.sign(NULL, &digest, 0).expect("sign");
            assert_eq!(sig.len(), sig_len);
            key.verify(NULL, &digest, &sig, 0).expect("verify");
            let mut bad = sig.clone();
            bad[3] ^= 1;
            assert_eq!(key.verify(NULL, &digest, &bad, 0), Err(NTE_BAD_SIGNATURE));
            let other = sha(digest_len, b"another message");
            assert_eq!(key.verify(NULL, &other, &sig, 0), Err(NTE_BAD_SIGNATURE));
            // Cross-check with an independent host verifier.
            let blob = key.export("ECCPUBLICBLOB").expect("export");
            assert_eq!(blob.len(), 8 + 2 * coord);
            assert!(
                host_verify(coord, &blob, &digest, &sig),
                "{alg} host verify"
            );
            // A public-only import verifies the same signature.
            let public = p.import("ECCPUBLICBLOB", &blob, None, 0).expect("import");
            public
                .verify(NULL, &digest, &sig, 0)
                .expect("verify imported");
            assert_eq!(public.sign(NULL, &digest, 0), Err(NTE_NOT_SUPPORTED));
        }
    }
}

pub fn ecdsa_generic_algorithm_takes_curve_property(_f: &Fixture) {
    let p = Provider::open();
    let key = p.create("ECDSA", None, 0).expect("create");
    assert_eq!(key.finalize(), Err(NTE_INVALID_PARAMETER), "curve required");
    let key = p.create("ECDSA", None, 0).expect("create");
    key.set_str("ECCCurveName", "nistP384").expect("curve");
    key.finalize().expect("finalize");
    assert_eq!(key.prop_str("ECCCurveName").expect("curve"), "nistP384");
    assert_eq!(key.prop_u32("Length").expect("length"), 384);
    let digest = sha(48, b"generic");
    let sig = key.sign(NULL, &digest, 0).expect("sign");
    key.verify(NULL, &digest, &sig, 0).expect("verify");
    let fixed = p.create("ECDSA_P256", None, 0).expect("create");
    assert_eq!(
        fixed.set_str("ECCCurveName", "nistP384"),
        Err(NTE_INVALID_PARAMETER)
    );
    assert_eq!(fixed.set_u32("Length", 384), Err(NTE_INVALID_PARAMETER));
    assert_eq!(
        fixed.set_str("ECCCurveName", "curve25519"),
        Err(NTE_NOT_SUPPORTED)
    );
}

pub fn ecdh_agreement_needs_matching_keys(_f: &Fixture) {
    let p = Provider::open();
    for alg in ["ECDH_P256", "ECDH_P384", "ECDH_P521"] {
        let a = p.generate(alg, None, 0).expect("a");
        let b = p.generate(alg, None, 0).expect("b");
        let _ab = a.agree(&b).expect("a with b");
        let _ba = b.agree(&a).expect("b with a");
        let b_public = p
            .import(
                "ECCPUBLICBLOB",
                &b.export("ECCPUBLICBLOB").expect("export"),
                None,
                0,
            )
            .expect("import");
        let _ab2 = a.agree(&b_public).expect("a with imported b");
        assert_eq!(
            a.sign(NULL, &sha(32, b"x"), 0).err(),
            Some(NTE_PERM),
            "ECDH keys do not sign"
        );
    }
    let p256 = p.generate("ECDH_P256", None, 0).expect("p256");
    let p384 = p.generate("ECDH_P384", None, 0).expect("p384");
    assert_eq!(p256.agree(&p384).err(), Some(NTE_INVALID_PARAMETER));
    let signer = p.generate("ECDSA_P256", None, 0).expect("ecdsa");
    assert_eq!(
        signer.agree(&p256).err(),
        Some(NTE_PERM),
        "ECDSA keys do not agree"
    );
}

// ---------------------------------------------------------------------------
// AES
// ---------------------------------------------------------------------------

fn aes_key<'p>(p: &'p Provider, bits: u32, mode: &str) -> Key<'p> {
    let key = p.create("AES", None, 0).expect("create AES");
    key.set_u32("Length", bits).expect("length");
    key.set_str("Chaining Mode", mode).expect("mode");
    key.finalize().expect("finalize AES");
    key
}

pub fn aes_block_and_stream_modes_round_trip(f: &Fixture) {
    let p = Provider::open();
    let iv = bytes(16, 7);
    let mut cases = vec![
        ("ChainingModeCBC", true, vec![0usize, 1, 15, 16, 17, 100]),
        ("ChainingModeCBC", false, vec![16, 32, 4096]),
    ];
    if is_legacy(f) {
        // Modes other than CBC exist only on TBOR (EX) sessions.
        for mode in [
            "ChainingModeECB",
            "ChainingModeCFB",
            "ChainingModeCTR",
            "ChainingModeOFB",
        ] {
            let key = p.create("AES", None, 0).expect("create");
            assert_eq!(
                key.set_str("Chaining Mode", mode),
                Err(NTE_NOT_SUPPORTED),
                "{mode}"
            );
        }
    } else {
        cases.extend([
            ("ChainingModeCFB", false, vec![16, 64]),
            ("ChainingModeCTR", false, vec![1, 16, 31, 1000]),
            ("ChainingModeOFB", false, vec![16, 48]),
        ]);
        if f.fips {
            let key = p.create("AES", None, 0).expect("create");
            assert_eq!(
                key.set_str("Chaining Mode", "ChainingModeECB"),
                Err(NTE_NOT_SUPPORTED),
                "the FIPS policy blocks ECB"
            );
        } else {
            cases.extend([
                ("ChainingModeECB", true, vec![0, 5, 16, 33]),
                ("ChainingModeECB", false, vec![16, 48]),
            ]);
        }
    }
    for bits in [128, 192, 256] {
        for (mode, padded, lens) in cases.clone() {
            let key = aes_key(&p, bits, mode);
            for len in lens {
                let plain = bytes(len, bits as u8);
                let ivs: &[u8] = if mode == "ChainingModeECB" { &[] } else { &iv };
                let enc = CipherInfo::new(ivs, padded);
                let ct = key.encrypt(enc.ptr(), &plain, PAD_CIPHER).expect("encrypt");
                if padded {
                    assert_eq!(ct.len(), (len / 16 + 1) * 16, "{mode} padded length");
                } else {
                    assert_eq!(ct.len(), len);
                }
                if len >= 16 {
                    assert_ne!(ct, plain);
                }
                let dec = CipherInfo::new(ivs, padded);
                let pt = key.decrypt(dec.ptr(), &ct, PAD_CIPHER).expect("decrypt");
                assert_eq!(pt, plain, "{mode} AES-{bits} round trip, {len} bytes");
            }
        }
    }
}

pub fn aes_iv_chains_across_calls(f: &Fixture) {
    let p = Provider::open();
    let plain = bytes(96, 3);
    let modes: &[&str] = if is_legacy(f) {
        &["ChainingModeCBC"]
    } else {
        &["ChainingModeCBC", "ChainingModeCFB", "ChainingModeCTR"]
    };
    for &mode in modes {
        let key = aes_key(&p, 256, mode);
        let whole = key
            .encrypt(
                CipherInfo::new(&bytes(16, 9), false).ptr(),
                &plain,
                PAD_CIPHER,
            )
            .expect("one call");
        let info = CipherInfo::new(&bytes(16, 9), false);
        let mut parts = key
            .encrypt(info.ptr(), &plain[..32], PAD_CIPHER)
            .expect("part 1");
        parts.extend(
            key.encrypt(info.ptr(), &plain[32..], PAD_CIPHER)
                .expect("part 2"),
        );
        assert_eq!(parts, whole, "{mode}: chained calls equal one call");
    }
}

pub fn aes_rejects_bad_parameters(f: &Fixture) {
    let p = Provider::open();
    let key = aes_key(&p, 256, "ChainingModeCBC");
    let short_iv = CipherInfo::new(&[0u8; 8], false);
    assert_eq!(
        key.encrypt(short_iv.ptr(), &[0u8; 16], PAD_CIPHER),
        Err(NTE_INVALID_PARAMETER)
    );
    let iv = CipherInfo::new(&[0u8; 16], false);
    assert_eq!(
        key.encrypt(iv.ptr(), &[0u8; 15], PAD_CIPHER),
        Err(NTE_BAD_LEN)
    );
    assert_eq!(
        key.encrypt(NULL, &[0u8; 16], 0),
        Err(NTE_INVALID_PARAMETER),
        "IV required"
    );
    assert_eq!(
        key.encrypt(iv.ptr(), &[0u8; 16], PAD_CIPHER | 0x4),
        Err(NTE_BAD_FLAGS)
    );
    let padded = CipherInfo::new(&[0u8; 16], true);
    let ct = key
        .encrypt(padded.ptr(), b"abc", PAD_CIPHER)
        .expect("encrypt");
    let mut tampered = ct.clone();
    tampered[15] ^= 0x55;
    let dec = CipherInfo::new(&[0u8; 16], true);
    let result = key.decrypt(dec.ptr(), &tampered, PAD_CIPHER);
    assert!(result.is_err() || result.as_deref() != Ok(b"abc".as_slice()));
    assert_eq!(
        key.set_str("Chaining Mode", "ChainingModeGCM"),
        Err(NTE_NOT_SUPPORTED),
        "a plain AES key cannot become an AES-GCM key"
    );
    assert_eq!(
        key.set_str("Chaining Mode", "ChainingModeXYZ"),
        Err(NTE_INVALID_PARAMETER)
    );
    if is_legacy(f) {
        assert_eq!(
            key.set_str("Chaining Mode", "ChainingModeCTR"),
            Err(NTE_NOT_SUPPORTED)
        );
        assert_eq!(
            key.prop_str("Chaining Mode").expect("mode"),
            "ChainingModeCBC"
        );
    } else {
        key.set_str("Chaining Mode", "ChainingModeCTR")
            .expect("switch mode");
        assert_eq!(
            key.prop_str("Chaining Mode").expect("mode"),
            "ChainingModeCTR"
        );
    }
}

pub fn aes_gcm_authenticates(f: &Fixture) {
    let p = Provider::open();
    let key = p.create("AES", None, 0).expect("create");
    if !is_legacy(f) {
        // AES-GCM keys are legacy-only in the SDK.
        assert_eq!(
            key.set_str("Chaining Mode", "ChainingModeGCM"),
            Err(NTE_NOT_SUPPORTED)
        );
        return;
    }
    key.set_str("Chaining Mode", "ChainingModeGCM")
        .expect("GCM");
    key.finalize().expect("finalize GCM");
    let nonce = bytes(12, 1);
    let aad = b"header".to_vec();
    for len in [0usize, 1, 16, 33, 1024] {
        let plain = bytes(len, 5);
        let enc = GcmInfo::new(&nonce, &aad, &[0u8; 16]);
        let ct = key.encrypt(enc.ptr(), &plain, PAD_CIPHER).expect("encrypt");
        assert_eq!(ct.len(), len);
        let tag = enc.tag.clone();
        let dec = GcmInfo::new(&nonce, &aad, &tag);
        assert_eq!(
            key.decrypt(dec.ptr(), &ct, PAD_CIPHER).expect("decrypt"),
            plain
        );
        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 1;
        let dec = GcmInfo::new(&nonce, &aad, &bad_tag);
        assert_eq!(
            key.decrypt(dec.ptr(), &ct, PAD_CIPHER),
            Err(NTE_DECRYPTION_FAILURE),
            "tag tamper"
        );
        let dec = GcmInfo::new(&nonce, b"other", &tag);
        assert_eq!(
            key.decrypt(dec.ptr(), &ct, PAD_CIPHER),
            Err(NTE_DECRYPTION_FAILURE),
            "AAD tamper"
        );
    }
    let short_nonce = GcmInfo::new(&[0u8; 8], &aad, &[0u8; 16]);
    assert_eq!(
        key.encrypt(short_nonce.ptr(), b"x", PAD_CIPHER),
        Err(NTE_INVALID_PARAMETER)
    );
}

pub fn aes_xts_round_trip(f: &Fixture) {
    let p = Provider::open();
    let key = match p.create("XTS-AES", None, 0) {
        Ok(key) => key,
        Err(hr) => {
            assert!(!is_legacy(f), "XTS must work in legacy mode: {hr:?}");
            assert_eq!(hr, NTE_NOT_SUPPORTED);
            return;
        }
    };
    key.set_u32("MessageBlockLength", 512).expect("data unit");
    key.finalize().expect("finalize XTS");
    assert_eq!(key.prop_u32("MessageBlockLength").expect("unit"), 512);
    let plain = bytes(2048, 9);
    let tweak = 42u64.to_le_bytes();
    let ct = key
        .encrypt(CipherInfo::new(&tweak, false).ptr(), &plain, PAD_CIPHER)
        .expect("encrypt");
    assert_eq!(ct.len(), plain.len());
    assert_ne!(ct, plain);
    let pt = key
        .decrypt(CipherInfo::new(&tweak, false).ptr(), &ct, PAD_CIPHER)
        .expect("decrypt");
    assert_eq!(pt, plain);
    let other = key
        .decrypt(
            CipherInfo::new(&43u64.to_le_bytes(), false).ptr(),
            &ct,
            PAD_CIPHER,
        )
        .expect("wrong tweak decrypts to garbage");
    assert_ne!(other, plain);
    assert_eq!(
        key.set_u32("MessageBlockLength", 100),
        Err(NTE_INVALID_PARAMETER)
    );
}

// ---------------------------------------------------------------------------
// HMAC
// ---------------------------------------------------------------------------

pub fn hmac_sign_verify(f: &Fixture) {
    let p = Provider::open();
    if is_legacy(f) {
        // MBOR cannot generate HMAC keys; legacy HMAC keys are derived.
        assert_eq!(
            p.create("HMAC-SHA256", None, 0).err(),
            Some(NTE_NOT_SUPPORTED)
        );
        p.is_alg_supported("HMAC-SHA256")
            .expect("usable when derived");
        return;
    }
    for (alg, len) in [
        ("HMAC-SHA256", 32usize),
        ("HMAC-SHA384", 48),
        ("HMAC-SHA512", 64),
    ] {
        let key = p.generate(alg, None, 0).expect("generate");
        assert_eq!(key.prop_u32("SignatureLength").expect("len") as usize, len);
        for msg in [&b""[..], b"a", &bytes(1024, 1)] {
            let mac = key.sign(NULL, msg, 0).expect("mac");
            assert_eq!(mac.len(), len);
            assert_eq!(key.sign(NULL, msg, 0).expect("again"), mac, "deterministic");
            key.verify(NULL, msg, &mac, 0).expect("verify");
            let mut bad = mac.clone();
            bad[0] ^= 1;
            assert_eq!(key.verify(NULL, msg, &bad, 0), Err(NTE_BAD_SIGNATURE));
            assert_eq!(
                key.verify(NULL, msg, &mac[..len - 1], 0),
                Err(NTE_BAD_SIGNATURE)
            );
        }
        let other = p.generate(alg, None, 0).expect("other");
        let mac = key.sign(NULL, b"m", 0).expect("mac");
        assert_eq!(
            other.verify(NULL, b"m", &mac, 0),
            Err(NTE_BAD_SIGNATURE),
            "keys differ"
        );
        // The HSM MACs at most 1024 bytes per command.
        assert_eq!(key.sign(NULL, &bytes(1025, 1), 0), Err(NTE_BAD_LEN));
    }
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

pub fn persisted_key_lifecycle(_f: &Fixture) {
    let p = Provider::open();
    let name = unique_name("Persisted ECDSA");
    let digest = sha(32, b"persist");
    let (blob, sig) = {
        let key = p
            .generate("ECDSA_P256", Some(&name), 0)
            .expect("create named");
        assert_eq!(key.prop_str("Name").expect("name"), name);
        assert!(!key.prop_str("Unique Name").expect("unique").is_empty());
        assert_eq!(key.prop_u32("Key Type").expect("type"), 0);
        (
            key.export("ECCPUBLICBLOB").expect("blob"),
            key.sign(NULL, &digest, 0).expect("sign"),
        )
    };
    let reopened = p
        .open_key(&name.to_uppercase(), 0)
        .expect("open by name (case-insensitive)");
    assert_eq!(
        reopened.export("ECCPUBLICBLOB").expect("blob"),
        blob,
        "same key"
    );
    reopened
        .verify(NULL, &digest, &sig, 0)
        .expect("old signature verifies");
    let new_sig = reopened.sign(NULL, &digest, 0).expect("sign after reopen");
    reopened.verify(NULL, &digest, &new_sig, 0).expect("verify");
    drop(reopened);

    let listed = p.enum_keys(0).expect("enum");
    assert!(
        listed
            .iter()
            .any(|(n, a, _)| n == &name && a == "ECDSA_P256")
    );

    assert_eq!(
        p.create("ECDSA_P256", Some(&name), 0).err(),
        Some(NTE_EXISTS)
    );
    let replaced = p
        .generate("ECDSA_P256", Some(&name), OVERWRITE)
        .expect("overwrite");
    assert_ne!(
        replaced.export("ECCPUBLICBLOB").expect("blob"),
        blob,
        "a new key"
    );
    replaced.delete().expect("delete");
    assert_eq!(p.open_key(&name, 0).err(), Some(NTE_BAD_KEYSET));
    assert!(
        !p.enum_keys(0)
            .expect("enum")
            .iter()
            .any(|(n, _, _)| n == &name)
    );
}

pub fn every_key_type_persists(f: &Fixture) {
    let p = Provider::open();
    let mut algs = vec!["ECDSA_P384", "ECDH_P256", "AES"];
    if is_legacy(f) {
        algs.push("XTS-AES");
    } else {
        algs.push("HMAC-SHA384");
    }
    for alg in algs {
        let name = unique_name(alg);
        let key = p.generate(alg, Some(&name), 0).expect("create");
        drop(key);
        let key = p.open_key(&name, 0).expect("open");
        assert_eq!(key.prop_str("Algorithm Name").expect("alg"), alg);
        match alg {
            "AES" => {
                let iv = bytes(16, 1);
                let ct = key
                    .encrypt(CipherInfo::new(&iv, true).ptr(), b"persisted", PAD_CIPHER)
                    .expect("enc");
                let pt = key
                    .decrypt(CipherInfo::new(&iv, true).ptr(), &ct, PAD_CIPHER)
                    .expect("dec");
                assert_eq!(pt, b"persisted");
            }
            "HMAC-SHA384" => {
                let mac = key.sign(NULL, b"m", 0).expect("mac");
                key.verify(NULL, b"m", &mac, 0).expect("verify");
            }
            _ => {}
        }
        key.delete().expect("delete");
    }
}

pub fn machine_and_user_scopes_are_separate(_f: &Fixture) {
    let p = Provider::open();
    let name = unique_name("Scoped");
    let user = p.generate("ECDSA_P256", Some(&name), 0).expect("user key");
    let machine = p
        .generate("ECDSA_P256", Some(&name), MACHINE)
        .expect("machine key");
    assert_eq!(machine.prop_u32("Key Type").expect("type"), MACHINE);
    assert_ne!(
        user.export("ECCPUBLICBLOB").expect("u"),
        machine.export("ECCPUBLICBLOB").expect("m")
    );
    assert!(
        p.enum_keys(MACHINE)
            .expect("machine")
            .iter()
            .any(|(n, _, fl)| n == &name && *fl == MACHINE)
    );
    assert!(
        p.enum_keys(0)
            .expect("user")
            .iter()
            .any(|(n, _, fl)| n == &name && *fl == 0)
    );
    machine.delete().expect("delete machine");
    let user_again = p.open_key(&name, 0).expect("user key survives");
    drop(user);
    user_again.delete().expect("delete user");
}

pub fn masked_backup_restores_same_key(_f: &Fixture) {
    let p = Provider::open();
    let locked = p.generate("ECDSA_P256", None, 0).expect("default policy");
    assert_eq!(
        locked.export("TsraMaskedKeyBlob"),
        Err(NTE_PERM),
        "export not allowed"
    );
    let key = p.create("ECDSA_P384", None, 0).expect("create");
    key.set_u32("Export Policy", 0x1).expect("allow export");
    assert_eq!(
        key.set_u32("Export Policy", 0x2),
        Err(NTE_NOT_SUPPORTED),
        "never plaintext"
    );
    key.finalize().expect("finalize");
    let backup = key.export("TsraMaskedKeyBlob").expect("backup");
    let restored = p
        .import("TsraMaskedKeyBlob", &backup, None, 0)
        .expect("restore");
    assert_eq!(
        restored.export("ECCPUBLICBLOB").expect("r"),
        key.export("ECCPUBLICBLOB").expect("k")
    );
    let digest = sha(48, b"restored");
    let sig = restored.sign(NULL, &digest, 0).expect("sign");
    key.verify(NULL, &digest, &sig, 0)
        .expect("original verifies");
    let mut corrupt = backup.clone();
    let last = corrupt.len() - 5;
    corrupt[last] ^= 0x5A;
    assert!(
        p.import("TsraMaskedKeyBlob", &corrupt, None, 0).is_err(),
        "device rejects tampering"
    );
    assert_eq!(
        p.import("TsraMaskedKeyBlob", b"TSMK\x01", None, 0).err(),
        Some(NTE_BAD_DATA)
    );
}

fn record_path(f: &Fixture, name: &str) -> std::path::PathBuf {
    let canonical = name.to_lowercase();
    let mut data = Vec::new();
    for part in [&b"tsra-ksp-key-name/v1"[..], b"user", canonical.as_bytes()] {
        data.extend_from_slice(&(part.len() as u32).to_le_bytes());
        data.extend_from_slice(part);
    }
    let digest = sha(32, &data);
    let stem: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    f.user_dir.join(format!("{stem}.tksp"))
}

fn masked_field(record: &[u8]) -> std::ops::Range<usize> {
    // Record layout: magic(4) version(2) then (tag u16, len u32, data).
    let mut offset = 6;
    while offset + 6 <= record.len() {
        let tag = u16::from_le_bytes([record[offset], record[offset + 1]]);
        let len =
            u32::from_le_bytes(record[offset + 2..offset + 6].try_into().expect("len")) as usize;
        if tag == 10 {
            return offset + 6..offset + 6 + len;
        }
        offset += 6 + len;
    }
    panic!("record has no masked-key field");
}

pub fn tampered_or_swapped_records_are_rejected(f: &Fixture) {
    let p = Provider::open();
    let a = unique_name("Record A");
    let b = unique_name("Record B");
    drop(p.generate("ECDSA_P256", Some(&a), 0).expect("a"));
    drop(p.generate("ECDSA_P256", Some(&b), 0).expect("b"));
    let (path_a, path_b) = (record_path(f, &a), record_path(f, &b));
    assert!(path_a.exists() && path_b.exists(), "record layout");

    // Copy A's record over B's: the name check refuses it.
    std::fs::copy(&path_a, &path_b).expect("swap");
    assert_eq!(p.open_key(&b, 0).err(), Some(NTE_KEYSET_ENTRY_BAD));

    // Corrupt A's masked key: the device refuses it.
    let original = std::fs::read(&path_a).expect("read");
    let masked = masked_field(&original);
    let mut record = original.clone();
    record[masked.start + masked.len() / 2] ^= 0xFF;
    std::fs::write(&path_a, &record).expect("write");
    assert!(p.open_key(&a, 0).is_err(), "corrupted masked key");

    // Edit A's stored public key: it no longer matches the masked key.
    let mut record = original.clone();
    let last = record.len() - 20;
    record[last] ^= 0xFF;
    std::fs::write(&path_a, &record).expect("write");
    assert_eq!(
        p.open_key(&a, 0).err(),
        Some(NTE_KEYSET_ENTRY_BAD),
        "edited public key"
    );

    // Truncation is a malformed record.
    std::fs::write(&path_a, &record[..10]).expect("truncate");
    assert_eq!(p.open_key(&a, 0).err(), Some(NTE_KEYSET_ENTRY_BAD));
    let _ = std::fs::remove_file(&path_a);
    let _ = std::fs::remove_file(&path_b);
}

/// A record's fields as (tag, data), in order.
fn record_fields(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut fields = Vec::new();
    let mut offset = 6;
    while offset + 6 <= record.len() {
        let tag = u16::from_le_bytes([record[offset], record[offset + 1]]);
        let len =
            u32::from_le_bytes(record[offset + 2..offset + 6].try_into().expect("len")) as usize;
        fields.push((tag, record[offset + 6..offset + 6 + len].to_vec()));
        offset += 6 + len;
    }
    fields
}

/// `record`'s header followed by `fields`.
fn encode_record(record: &[u8], fields: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = record[..6].to_vec();
    for (tag, data) in fields {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}

pub fn opened_keys_are_cached_until_their_record_changes(f: &Fixture) {
    const MASKED: u16 = 10;
    const PUBLIC: u16 = 11;
    let p = Provider::open();
    let a = unique_name("Cached A");
    let b = unique_name("Cached B");
    drop(p.generate("ECDSA_P256", Some(&a), 0).expect("a"));
    drop(p.generate("ECDSA_P256", Some(&b), 0).expect("b"));
    assert_eq!(
        testing::key_cache_hits(&a, false),
        None,
        "creating does not cache"
    );

    // The device validates the record once; reopening it unchanged, under
    // any spelling of the name, reuses that.
    let first = p.open_key(&a, 0).expect("open");
    let second = p.open_key(&a.to_uppercase(), 0).expect("reopen");
    assert!(
        testing::key_cache_hits(&a, false).is_some_and(|hits| hits >= 1),
        "reopen served from the cache"
    );
    let blob = first.export("ECCPUBLICBLOB").expect("blob");
    assert_eq!(second.export("ECCPUBLICBLOB").expect("blob"), blob);
    let digest = sha(32, b"cached");
    let sig = second.sign(NULL, &digest, 0).expect("sign");
    first.verify(NULL, &digest, &sig, 0).expect("same key");
    drop(first);
    drop(second);

    // A changed record is validated again while the original is cached:
    // B's key under A's name fails the device-bound name check, and an
    // edited public key fails the pair check.
    drop(p.open_key(&b, 0).expect("cache b"));
    let path_a = record_path(f, &a);
    let original = std::fs::read(&path_a).expect("read a");
    let theirs = record_fields(&std::fs::read(record_path(f, &b)).expect("read b"));
    let spliced: Vec<_> = record_fields(&original)
        .into_iter()
        .map(|(tag, data)| match theirs.iter().find(|(t, _)| *t == tag) {
            Some((_, other)) if tag == MASKED || tag == PUBLIC => (tag, other.clone()),
            _ => (tag, data),
        })
        .collect();
    std::fs::write(&path_a, encode_record(&original, &spliced)).expect("splice");
    assert_eq!(
        p.open_key(&a, 0).err(),
        Some(NTE_KEYSET_ENTRY_BAD),
        "B's key under A's name"
    );
    let mut edited = original.clone();
    let last = edited.len() - 20;
    edited[last] ^= 0xFF;
    std::fs::write(&path_a, &edited).expect("edit");
    assert_eq!(
        p.open_key(&a, 0).err(),
        Some(NTE_KEYSET_ENTRY_BAD),
        "edited public key"
    );
    std::fs::write(&path_a, &original).expect("restore");
    let restored = p.open_key(&a, 0).expect("original record opens again");
    assert_eq!(restored.export("ECCPUBLICBLOB").expect("blob"), blob);
    drop(restored);

    // Overwriting or deleting the key drops its cached material.
    let replaced = p
        .generate("ECDSA_P256", Some(&a), OVERWRITE)
        .expect("overwrite");
    assert_eq!(
        testing::key_cache_hits(&a, false),
        None,
        "overwrite forgets"
    );
    let new_blob = replaced.export("ECCPUBLICBLOB").expect("blob");
    assert_ne!(new_blob, blob, "a new key");
    drop(replaced);
    let reopened = p.open_key(&a, 0).expect("open the new key");
    assert_eq!(reopened.export("ECCPUBLICBLOB").expect("blob"), new_blob);
    reopened.delete().expect("delete");
    assert_eq!(testing::key_cache_hits(&a, false), None, "delete forgets");
    assert_eq!(p.open_key(&a, 0).err(), Some(NTE_BAD_KEYSET));

    // A record removed behind the provider's back no longer opens.
    std::fs::remove_file(record_path(f, &b)).expect("remove b");
    assert_eq!(p.open_key(&b, 0).err(), Some(NTE_BAD_KEYSET));
}

pub fn key_name_rules(_f: &Fixture) {
    let p = Provider::open();
    assert_eq!(
        p.create("AES", Some(""), 0).err(),
        Some(NTE_INVALID_PARAMETER)
    );
    assert_eq!(
        p.create("AES", Some(&"n".repeat(256)), 0).err(),
        Some(NTE_INVALID_PARAMETER)
    );
    assert_eq!(
        p.create("AES", Some("bad\u{7}name"), 0).err(),
        Some(NTE_INVALID_PARAMETER)
    );
    let traversal = unique_name(r"..\..\escape");
    let key = p
        .generate("AES", Some(&traversal), 0)
        .expect("names are hashed, never paths");
    key.delete().expect("delete");
    assert_eq!(p.open_key("does not exist", 0).err(), Some(NTE_BAD_KEYSET));
}

// ---------------------------------------------------------------------------
// Hostile arguments
// ---------------------------------------------------------------------------

pub fn handles_are_validated(_f: &Fixture) {
    let p = Provider::open();
    let q = Provider::open();
    let key = p.generate("ECDSA_P256", None, 0).expect("key");
    let digest = sha(32, b"h");
    let mut len = 0u32;
    // A key used with another provider handle is rejected.
    assert_eq!(
        call!(SignHash(
            q.h,
            key.h,
            NULL,
            digest.as_ptr(),
            32,
            std::ptr::null_mut(),
            0,
            &mut len,
            0
        )),
        Err(NTE_INVALID_HANDLE)
    );
    // Forged handles.
    for forged in [0usize, 1, 0xDEAD_BEEF, usize::MAX, key.h.0 ^ 0x10] {
        assert_eq!(
            call!(SignHash(
                p.h,
                NCRYPT_KEY_HANDLE(forged),
                NULL,
                digest.as_ptr(),
                32,
                std::ptr::null_mut(),
                0,
                &mut len,
                0
            )),
            Err(NTE_INVALID_HANDLE)
        );
        assert_eq!(
            call!(FreeKey(p.h, NCRYPT_KEY_HANDLE(forged))),
            Err(NTE_INVALID_HANDLE)
        );
    }
    assert_eq!(
        call!(FreeProvider(NCRYPT_PROV_HANDLE(0x1234))),
        Err(NTE_INVALID_HANDLE)
    );
    // A key handle is not a provider handle.
    assert_eq!(
        call!(FreeProvider(NCRYPT_PROV_HANDLE(key.h.0))),
        Err(NTE_INVALID_HANDLE)
    );
    // A freed handle stays dead.
    let stale = p.generate("ECDSA_P256", None, 0).expect("stale");
    let stale_h = stale.h;
    drop(stale);
    assert_eq!(call!(FreeKey(p.h, stale_h)), Err(NTE_INVALID_HANDLE));
}

pub fn pointers_flags_and_sizes_are_validated(_f: &Fixture) {
    let p = Provider::open();
    let key = p.generate("ECDSA_P384", None, 0).expect("key");
    let digest = sha(48, b"x");
    // A null result-length pointer.
    assert_eq!(
        call!(SignHash(
            p.h,
            key.h,
            NULL,
            digest.as_ptr(),
            48,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            0
        )),
        Err(NTE_INVALID_PARAMETER)
    );
    // A null input with a length.
    let mut len = 0u32;
    assert_eq!(
        call!(SignHash(
            p.h,
            key.h,
            NULL,
            std::ptr::null(),
            48,
            std::ptr::null_mut(),
            0,
            &mut len,
            0
        )),
        Err(NTE_INVALID_PARAMETER)
    );
    // Unknown flags.
    assert_eq!(
        call!(SignHash(
            p.h,
            key.h,
            NULL,
            digest.as_ptr(),
            48,
            std::ptr::null_mut(),
            0,
            &mut len,
            0x1000_0000
        )),
        Err(NTE_BAD_FLAGS)
    );
    // A short output reports the needed size.
    let mut small = [0u8; 10];
    assert_eq!(
        call!(SignHash(
            p.h,
            key.h,
            NULL,
            digest.as_ptr(),
            48,
            small.as_mut_ptr(),
            10,
            &mut len,
            0
        )),
        Err(NTE_BUFFER_TOO_SMALL)
    );
    assert_eq!(len, 96);
    // Property inputs of the wrong size.
    let pending = p.create("AES", None, 0).expect("pending");
    assert_eq!(
        pending.set("Length", &[1, 0, 0]),
        Err(NTE_INVALID_PARAMETER)
    );
    assert_eq!(
        pending
            .set_u32("Length", 100)
            .and_then(|_| pending.finalize()),
        Err(NTE_INVALID_PARAMETER)
    );
    // Operations on a pending key.
    let pending = p.create("ECDSA_P256", None, 0).expect("pending");
    assert_eq!(
        pending.sign(NULL, &sha(32, b"p"), 0),
        Err(NTE_BAD_KEY_STATE)
    );
    pending.finalize().expect("finalize");
    assert_eq!(pending.finalize(), Err(NTE_BAD_KEY_STATE), "finalize twice");
    assert_eq!(pending.set_u32("Export Policy", 1), Err(NTE_BAD_KEY_STATE));
    // Freeing memory the provider did not allocate.
    let mut local = 0u64;
    assert_eq!(
        free_buffer((&mut local as *mut u64).cast()),
        Err(NTE_INVALID_PARAMETER)
    );
    assert_eq!(
        free_buffer(std::ptr::null_mut()),
        Err(NTE_INVALID_PARAMETER)
    );
}

pub fn in_place_operation_is_supported(_f: &Fixture) {
    let p = Provider::open();
    let key = aes_key(&p, 128, "ChainingModeCBC");
    let plain = bytes(64, 4);
    let mut buf = plain.clone();
    let info = CipherInfo::new(&bytes(16, 2), false);
    let mut len = 0u32;
    let f = table().Encrypt.expect("encrypt");
    // SAFETY: input and output are the same valid buffer, as CNG permits.
    let hr = unsafe {
        f(
            p.h,
            key.h,
            buf.as_ptr(),
            64,
            info.ptr(),
            buf.as_mut_ptr(),
            64,
            &mut len,
            PAD_CIPHER,
        )
    };
    assert!(hr.is_ok(), "{hr:?}");
    let expected = key
        .encrypt(
            CipherInfo::new(&bytes(16, 2), false).ptr(),
            &plain,
            PAD_CIPHER,
        )
        .expect("reference");
    assert_eq!(buf, expected);
}

pub fn enumeration_buffers_are_released(_f: &Fixture) {
    if std::env::var_os("NEXTEST_RUN_ID").is_none() {
        // Global counters are only exact with one test per process.
        return;
    }
    let before = testing::outstanding_buffers();
    let p = Provider::open();
    for _ in 0..5 {
        p.enum_algorithms(0).expect("enum");
        p.enum_keys(0).expect("enum keys");
    }
    assert_eq!(testing::outstanding_buffers(), before);
    let mut count = 0u32;
    let mut list: *mut NCryptAlgorithmName = std::ptr::null_mut();
    call!(EnumAlgorithms(p.h, 0, &mut count, &mut list, 0)).expect("enum");
    assert_eq!(testing::outstanding_buffers(), before + 1);
    free_buffer(list.cast()).expect("free");
    assert_eq!(
        free_buffer(list.cast()),
        Err(NTE_INVALID_PARAMETER),
        "double free"
    );
    assert_eq!(testing::outstanding_buffers(), before);
}

pub fn handles_do_not_leak(_f: &Fixture) {
    if std::env::var_os("NEXTEST_RUN_ID").is_none() {
        return;
    }
    let before = testing::live_handles();
    {
        let p = Provider::open();
        let a = p.generate("ECDH_P256", None, 0).expect("a");
        let b = p.generate("ECDH_P256", None, 0).expect("b");
        let _s = a.agree(&b).expect("agree");
        let _k = p.generate("AES", None, 0).expect("aes");
    }
    assert_eq!(testing::live_handles(), before);
}

// ---------------------------------------------------------------------------
// Concurrency
// ---------------------------------------------------------------------------

pub fn concurrent_operations(_f: &Fixture) {
    let p = Provider::open();
    let key = p.generate("ECDSA_P256", None, 0).expect("key");
    let aes = aes_key(&p, 256, "ChainingModeCBC");
    let (ph, kh, ah) = (p.h, key.h, aes.h);
    std::thread::scope(|scope| {
        for t in 0..8u8 {
            scope.spawn(move || {
                for i in 0..25u8 {
                    let digest = sha(32, &[t, i]);
                    let mut sig = [0u8; 64];
                    let mut len = 0u32;
                    call!(SignHash(
                        ph,
                        kh,
                        NULL,
                        digest.as_ptr(),
                        32,
                        sig.as_mut_ptr(),
                        64,
                        &mut len,
                        0
                    ))
                    .expect("sign");
                    call!(VerifySignature(
                        ph,
                        kh,
                        NULL,
                        digest.as_ptr(),
                        32,
                        sig.as_ptr(),
                        64,
                        0
                    ))
                    .expect("verify");
                    let plain = bytes(96, t ^ i);
                    let mut ct = vec![0u8; 96];
                    let info = CipherInfo::new(&[t; 16], false);
                    let f = table().Encrypt.expect("enc");
                    // SAFETY: valid buffers.
                    let hr = unsafe {
                        f(
                            ph,
                            ah,
                            plain.as_ptr(),
                            96,
                            info.ptr(),
                            ct.as_mut_ptr(),
                            96,
                            &mut len,
                            PAD_CIPHER,
                        )
                    };
                    assert!(hr.is_ok(), "{hr:?}");
                    let d = table().Decrypt.expect("dec");
                    let mut back = vec![0u8; 96];
                    let info = CipherInfo::new(&[t; 16], false);
                    // SAFETY: valid buffers.
                    let hr = unsafe {
                        d(
                            ph,
                            ah,
                            ct.as_ptr(),
                            96,
                            info.ptr(),
                            back.as_mut_ptr(),
                            96,
                            &mut len,
                            PAD_CIPHER,
                        )
                    };
                    assert!(hr.is_ok(), "{hr:?}");
                    assert_eq!(back, plain);
                }
            });
        }
    });
}

pub fn concurrent_create_and_free(_f: &Fixture) {
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                let p = Provider::open();
                for _ in 0..10 {
                    let key = p.generate("ECDSA_P256", None, 0).expect("key");
                    let digest = sha(32, b"race");
                    let sig = key.sign(NULL, &digest, 0).expect("sign");
                    key.verify(NULL, &digest, &sig, 0).expect("verify");
                }
            });
        }
    });
}
