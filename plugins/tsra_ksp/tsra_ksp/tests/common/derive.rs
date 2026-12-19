// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key derivation from agreed secrets: HSM-derived keys are checked against
//! host HKDF (RFC 5869) and BCrypt SP 800-108 over the same ECDH exchange.
//!
//! The expected KDF input follows the provider's `TsraKdfInput` probe: the
//! big-endian Z the standards use, or, on firmware without the fix, the
//! secret in device byte order (see `kdf_ikm`); firmware that keys SP 800-108
//! with a key HKDF derives from Z first is checked against that key (see
//! `sp800_108_key`). The cases pass on either firmware and check the probe
//! against every curve and hash.

#![allow(dead_code)]

use std::ffi::c_void;

use tsra_ksp::testing::TestMode;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::KDF_CONTEXT;
use windows::Win32::Security::Cryptography::KDF_HASH_ALGORITHM;
use windows::Win32::Security::Cryptography::KDF_HKDF_INFO;
use windows::Win32::Security::Cryptography::KDF_HKDF_SALT;
use windows::Win32::Security::Cryptography::KDF_KEYBITLENGTH;
use windows::Win32::Security::Cryptography::KDF_LABEL;
use windows::Win32::Security::Cryptography::KDF_SECRET_APPEND;
use windows::Win32::Security::Cryptography::NCRYPTBUFFER_PKCS_ALG_ID;
use windows::core::PCWSTR;

use super::host::*;
use super::import::import_secret;
use super::*;

const NULL: *const c_void = std::ptr::null();
const IV: [u8; 16] = [7; 16];

fn is_legacy(f: &Fixture) -> bool {
    f.mode == TestMode::Legacy
}

fn cbc(key: &Key<'_>, plain: &[u8]) -> Vec<u8> {
    key.encrypt(CipherInfo::new(&IV, false).ptr(), plain, PAD_CIPHER)
        .expect("encrypt")
}

fn hkdf_params(hash: &str, salt: &[u8], info: &[u8]) -> Vec<(u32, Vec<u8>)> {
    vec![
        (KDF_HASH_ALGORITHM, wbytes(hash)),
        (KDF_HKDF_SALT, salt.to_vec()),
        (KDF_HKDF_INFO, info.to_vec()),
    ]
}

fn restore<'p>(p: &'p Provider, blob: &[u8]) -> Key<'p> {
    p.import("TsraMaskedKeyBlob", blob, None, 0)
        .expect("import derived key")
}

/// Whether the provider offers `kdf` (`"HKDF"` or `"SP800_108_CTR_HMAC"`):
/// HKDF everywhere and SP 800-108 on legacy partitions, except that under
/// the FIPS policy a KDF is offered only where the HSM's KDF reads the
/// standard Z (the `TsraKdfInput` probe), as SP 800-56C requires.
pub fn kdf_offered(f: &Fixture, p: &Provider, kdf: &str) -> bool {
    let in_mode = match kdf {
        "HKDF" => true,
        "SP800_108_CTR_HMAC" => is_legacy(f),
        other => panic!("{other} is not a KDF the provider implements"),
    };
    in_mode
        && (!f.fips
            || match p.prop_str("TsraKdfInput").expect("KDF input").as_str() {
                "StandardZ" => true,
                "HkdfKdk" => kdf == "HKDF",
                _ => false,
            })
}

/// Checks that HKDF over `secret` is refused, as where `kdf_offered` says
/// the provider withholds it.
fn assert_hkdf_withheld(secret: &Secret<'_>) {
    assert_eq!(
        secret
            .derive("HKDF", &hkdf_params("SHA256", b"salt", b"info"))
            .err(),
        Some(NTE_NOT_SUPPORTED),
        "the FIPS policy withholds HKDF on firmware that does not read Z"
    );
}

/// The input the HSM KDFs read for the standard (big-endian) `z`, as the
/// provider reports it: Z itself, or Z in device (little-endian) order,
/// word-padded to 68 bytes for P-521 on legacy partitions.
fn kdf_ikm(f: &Fixture, p: &Provider, z: &[u8]) -> Vec<u8> {
    match p.prop_str("TsraKdfInput").expect("KDF input").as_str() {
        "StandardZ" | "HkdfKdk" => z.to_vec(),
        "DeviceOrder" => {
            let mut device: Vec<u8> = z.iter().rev().copied().collect();
            if is_legacy(f) {
                device.resize(z.len().div_ceil(4) * 4, 0);
            }
            device
        }
        other => panic!("the HSM KDF input is {other}"),
    }
}

/// The key the HSM's SP 800-108 reads for the standard `z`: the KDF input,
/// or with `HkdfKdk` the AES-256 key HKDF derives from Z with no salt and
/// the SP 800-108 `context` as info.
fn sp800_108_key(f: &Fixture, p: &Provider, z: &[u8], hash: &str, context: &[u8]) -> Vec<u8> {
    match p.prop_str("TsraKdfInput").expect("KDF input").as_str() {
        "HkdfKdk" => hkdf(hash, z, None, Some(context), 32),
        _ => kdf_ikm(f, p, z),
    }
}

/// An agreed secret between an HSM key and a host key, with its standard Z.
struct Exchange<'p> {
    secret: Secret<'p>,
    z: Vec<u8>,
}

fn exchange(p: &Provider, bits: u32) -> Exchange<'_> {
    let mine = p
        .generate(&format!("ECDH_P{bits}"), None, 0)
        .expect("HSM key");
    let host = HostEcdh::generate(bits);
    let peer = p
        .import("ECCPUBLICBLOB", &host.public_blob, None, 0)
        .expect("peer");
    // The secret outlives the key handles that agreed it.
    Exchange {
        secret: mine.agree(&peer).expect("agree"),
        z: host.raw_secret(&mine.export("ECCPUBLICBLOB").expect("public")),
    }
}

pub fn hkdf_matches_host(f: &Fixture) {
    // The host reference first: RFC 5869 test case 1.
    assert_eq!(
        hkdf(
            "SHA256",
            &[0x0b; 22],
            Some(&hex("000102030405060708090a0b0c")),
            Some(&hex("f0f1f2f3f4f5f6f7f8f9")),
            42
        ),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
    let p = Provider::open();
    if !kdf_offered(f, &p, "HKDF") {
        assert_hkdf_withheld(&exchange(&p, 256).secret);
        return;
    }
    let plain = bytes(64, 5);
    for bits in [256u32, 384, 521] {
        let x = exchange(&p, bits);
        let ikm = kdf_ikm(f, &p, &x.z);
        for (hash, key_bits) in [("SHA256", 128u32), ("SHA384", 256), ("SHA512", 192)] {
            let mut params = hkdf_params(hash, b"salt", b"context info");
            params.push((KDF_KEYBITLENGTH, key_bits.to_le_bytes().to_vec()));
            let derived = restore(&p, &x.secret.derive("HKDF", &params).expect("derive"));
            assert_eq!(derived.prop_str("Algorithm Name").expect("alg"), "AES");
            assert_eq!(derived.prop_u32("Length").expect("length"), key_bits);
            let expected = hkdf(
                hash,
                &ikm,
                Some(b"salt"),
                Some(b"context info"),
                key_bits as usize / 8,
            );
            assert_eq!(
                cbc(&derived, &plain),
                cbc(&import_secret(&p, "AES", &expected, 0), &plain),
                "P-{bits} HKDF-{hash} AES-{key_bits}"
            );
        }
        // Defaults: HKDF-SHA256 to AES-256, empty salt and info.
        let derived = restore(&p, &x.secret.derive("HKDF", &[]).expect("defaults"));
        assert_eq!(derived.prop_u32("Length").expect("length"), 256);
        let expected = hkdf("SHA256", &ikm, None, None, 32);
        assert_eq!(
            cbc(&derived, &plain),
            cbc(&import_secret(&p, "AES", &expected, 0), &plain),
            "P-{bits} default HKDF"
        );
        // HMAC keys MAC like the host-derived key.
        let blob = x
            .secret
            .derive(
                "HKDF",
                &[
                    (NCRYPTBUFFER_PKCS_ALG_ID, wbytes("HMAC-SHA384")),
                    (KDF_HASH_ALGORITHM, wbytes("SHA384")),
                ],
            )
            .expect("HMAC key");
        let mac_key = restore(&p, &blob);
        assert_eq!(
            mac_key.prop_str("Algorithm Name").expect("alg"),
            "HMAC-SHA384"
        );
        let expected = hkdf("SHA384", &ikm, None, None, 48);
        assert_eq!(
            mac_key.sign(NULL, b"derived MAC", 0).expect("MAC"),
            hmac("SHA384", &expected, b"derived MAC"),
            "P-{bits} derived HMAC"
        );
    }
}

pub fn sp800_108_matches_host(f: &Fixture) {
    let p = Provider::open();
    let params = vec![
        (KDF_HASH_ALGORITHM, wbytes("SHA256")),
        (KDF_LABEL, b"tsra label".to_vec()),
        (KDF_CONTEXT, b"tsra context".to_vec()),
    ];
    if !is_legacy(f) {
        assert_eq!(
            exchange(&p, 384)
                .secret
                .derive("SP800_108_CTR_HMAC", &params)
                .err(),
            Some(NTE_NOT_SUPPORTED),
            "TBOR has no KBKDF command"
        );
        return;
    }
    let plain = bytes(48, 1);
    for bits in [256u32, 384, 521] {
        let x = exchange(&p, bits);
        let derived = restore(
            &p,
            &x.secret
                .derive("SP800_108_CTR_HMAC", &params)
                .expect("derive"),
        );
        let expected = sp800_108(
            &sp800_108_key(f, &p, &x.z, "SHA256", b"tsra context"),
            "SHA256",
            b"tsra label",
            b"tsra context",
            32,
        );
        assert_eq!(
            cbc(&derived, &plain),
            cbc(&import_secret(&p, "AES", &expected, 0), &plain),
            "P-{bits} SP 800-108"
        );
    }
}
pub fn derived_keys_agree_and_persist(f: &Fixture) {
    let p = Provider::open();
    let a = p.generate("ECDH_P256", None, 0).expect("a");
    let b = p.generate("ECDH_P256", None, 0).expect("b");
    let (ab, ba) = (a.agree(&b).expect("ab"), b.agree(&a).expect("ba"));
    if !kdf_offered(f, &p, "HKDF") {
        assert_hkdf_withheld(&ab);
        return;
    }
    let params = hkdf_params("SHA256", b"s", b"i");
    let plain = bytes(32, 9);
    let ka = restore(&p, &ab.derive("HKDF", &params).expect("a side"));
    let kb = restore(&p, &ba.derive("HKDF", &params).expect("b side"));
    let ct = cbc(&ka, &plain);
    assert_eq!(
        kb.decrypt(CipherInfo::new(&IV, false).ptr(), &ct, PAD_CIPHER)
            .expect("decrypt"),
        plain,
        "both parties derive the same key"
    );
    let again = restore(&p, &ab.derive("HKDF", &params).expect("again"));
    assert_eq!(cbc(&again, &plain), ct, "derivation is deterministic");
    let other = restore(
        &p,
        &ab.derive("HKDF", &hkdf_params("SHA256", b"s", b"j"))
            .expect("other info"),
    );
    assert_ne!(cbc(&other, &plain), ct, "info separates keys");
    // HMAC keys too, which legacy partitions can only derive.
    let hmac_params = vec![(NCRYPTBUFFER_PKCS_ALG_ID, wbytes("HMAC-SHA512"))];
    let ma = restore(&p, &ab.derive("HKDF", &hmac_params).expect("a MAC"));
    let mb = restore(&p, &ba.derive("HKDF", &hmac_params).expect("b MAC"));
    let mac = ma.sign(NULL, b"agreed", 0).expect("MAC");
    mb.verify(NULL, b"agreed", &mac, 0)
        .expect("the peer verifies");
    // A derived key persists under a name.
    let name = unique_name("Derived AES");
    drop(
        p.import(
            "TsraMaskedKeyBlob",
            &ab.derive("HKDF", &params).expect("derive"),
            Some(&name),
            0,
        )
        .expect("persist"),
    );
    let reopened = p.open_key(&name, 0).expect("reopen");
    assert_eq!(cbc(&reopened, &plain), ct);
    reopened.delete().expect("delete");
}

pub fn derive_key_parameters_are_validated(f: &Fixture) {
    let p = Provider::open();
    let a = p.generate("ECDH_P256", None, 0).expect("a");
    let b = p.generate("ECDH_P256", None, 0).expect("b");
    let secret = a.agree(&b).expect("agree");
    // KDFs that would release secret material from the HSM.
    for kdf in [
        "HASH",
        "HMAC",
        "TLS_PRF",
        "SP800_56A_CONCAT",
        "TRUNCATE",
        "PBKDF2",
    ] {
        assert_eq!(
            secret.derive(kdf, &[]).err(),
            Some(NTE_NOT_SUPPORTED),
            "{kdf}"
        );
    }
    if !kdf_offered(f, &p, "HKDF") {
        // HKDF parameters are validated only where HKDF is offered.
        assert_hkdf_withheld(&secret);
        return;
    }
    let dword = |v: u32| v.to_le_bytes().to_vec();
    let cases: Vec<(Vec<(u32, Vec<u8>)>, HRESULT)> = vec![
        (vec![(KDF_SECRET_APPEND, vec![1])], NTE_NOT_SUPPORTED),
        (vec![(KDF_LABEL, b"x".to_vec())], NTE_NOT_SUPPORTED),
        (vec![(KDF_HASH_ALGORITHM, wbytes("MD5"))], NTE_NOT_SUPPORTED),
        (
            vec![
                (KDF_HKDF_SALT, b"a".to_vec()),
                (KDF_HKDF_SALT, b"b".to_vec()),
            ],
            NTE_INVALID_PARAMETER,
        ),
        (vec![(KDF_KEYBITLENGTH, dword(512))], NTE_INVALID_PARAMETER),
        (vec![(KDF_KEYBITLENGTH, vec![1, 2])], NTE_INVALID_PARAMETER),
        (
            vec![
                (NCRYPTBUFFER_PKCS_ALG_ID, wbytes("HMAC-SHA256")),
                (KDF_KEYBITLENGTH, dword(128)),
            ],
            NTE_INVALID_PARAMETER,
        ),
        (
            vec![(NCRYPTBUFFER_PKCS_ALG_ID, wbytes("RSA"))],
            NTE_NOT_SUPPORTED,
        ),
        (
            vec![(NCRYPTBUFFER_PKCS_ALG_ID, wbytes("NOPE"))],
            NTE_BAD_ALGID,
        ),
    ];
    for (params, expected) in cases {
        assert_eq!(
            secret.derive("HKDF", &params).err(),
            Some(expected),
            "{params:?}"
        );
    }
    assert_eq!(secret.derive_flags("HKDF", &[], 0x1), Err(NTE_BAD_FLAGS));
    // The size query reports the exact size; short buffers are refused.
    let blob = secret.derive("HKDF", &[]).expect("derive");
    let kdf = w("HKDF");
    let mut len = 0u32;
    let mut small = [0u8; 8];
    assert_eq!(
        call!(DeriveKey(
            p.h,
            secret.h,
            PCWSTR(kdf.as_ptr()),
            std::ptr::null(),
            small.as_mut_ptr(),
            small.len() as u32,
            &mut len,
            0
        )),
        Err(NTE_BUFFER_TOO_SMALL)
    );
    assert_eq!(len as usize, blob.len());
    // Secrets belong to the provider handle that agreed them.
    let other = Provider::open();
    assert_eq!(
        call!(DeriveKey(
            other.h,
            secret.h,
            PCWSTR(kdf.as_ptr()),
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            &mut len,
            0
        )),
        Err(NTE_INVALID_HANDLE)
    );
}
