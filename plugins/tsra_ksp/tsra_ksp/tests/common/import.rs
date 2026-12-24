// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RSA and key-import cases: every plaintext and wrapped import format,
//! with HSM results checked against host oracles and published vectors
//! (NIST SP 800-38A and 800-38D, RFC 4231, IEEE 1619).

#![allow(dead_code)]

use std::ffi::c_void;

use tsra_crypto::AesGcmAlgo;
use tsra_crypto::AesKey;
use tsra_crypto::Encrypter;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;
use tsra_crypto::KeyGenerationOp;
use tsra_ksp::testing::TestMode;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::NCRYPTBUFFER_PKCS_ALG_ID;

use super::host::*;
use super::*;

const NULL: *const c_void = std::ptr::null();
const ALLOW_DECRYPT: u32 = 0x1;
const ALLOW_SIGNING: u32 = 0x2;
const ALLOW_KEY_IMPORT: u32 = 0x8;
const BUILTIN_UNWRAP_KEY: &str = "TSRA_BUILTIN_UNWRAP_KEY";

// NIST SP 800-38A, F.1.1, F.2.1, F.2.5 and F.5.1.
const SP800_38A_PLAIN: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
                               30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const AES128_KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const AES256_KEY: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
const CBC_IV: &str = "000102030405060708090a0b0c0d0e0f";
const CBC128: &str = "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2\
                      73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7";
const CBC256: &str = "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d\
                      39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b";
const ECB128: &str = "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf\
                      43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4";
const CTR_IV: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
const CTR128: &str = "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff\
                      5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee";

fn is_legacy(f: &Fixture) -> bool {
    f.mode == TestMode::Legacy
}

fn digest_len(hash: &str) -> usize {
    match hash {
        "SHA1" => 20,
        "SHA256" => 32,
        "SHA384" => 48,
        _ => 64,
    }
}

fn alg_id(name: &str) -> (u32, Vec<u8>) {
    (NCRYPTBUFFER_PKCS_ALG_ID, wbytes(name))
}

// ---------------------------------------------------------------------------
// RSA
// ---------------------------------------------------------------------------

pub fn rsa_import_sign_verify(f: &Fixture) {
    let p = Provider::open();
    let host = HostRsa::generate(2048);
    let (full, public) = host.bcrypt_blobs();
    // Every plaintext private format yields the same key.
    for (blob_type, blob) in [
        ("RSAPRIVATEBLOB", host.private_blob()),
        ("RSAFULLPRIVATEBLOB", full.clone()),
        ("PKCS8_PRIVATEKEY", host.pkcs8()),
        ("PRIVATEBLOB", full.clone()),
    ] {
        let key = p
            .import(blob_type, &blob, None, 0)
            .unwrap_or_else(|hr| panic!("{blob_type}: {hr:?}"));
        assert_eq!(key.prop_str("Algorithm Name").expect("alg"), "RSA");
        assert_eq!(key.prop_str("Algorithm Group").expect("group"), "RSA");
        assert_eq!(key.prop_u32("Length").expect("length"), 2048);
        assert_eq!(
            key.prop_u32("PublicKeyLength").expect("public length"),
            2048
        );
        assert_eq!(key.prop_u32("SignatureLength").expect("sig length"), 256);
        assert_eq!(
            key.prop_u32("Key Usage").expect("usage"),
            ALLOW_SIGNING,
            "default"
        );
        assert_eq!(
            key.export("RSAPUBLICBLOB").expect("public"),
            public,
            "{blob_type}"
        );
    }
    let key = p
        .import("RSAPRIVATEBLOB", &host.private_blob(), None, 0)
        .expect("import");
    for hash in ["SHA256", "SHA384", "SHA512", "SHA1"] {
        let digest = sha(digest_len(hash), b"message");
        let pkcs1 = Pkcs1Info::new(Some(hash));
        if f.fips && hash == "SHA1" {
            // The FIPS policy refuses SHA-1 signatures but still verifies
            // them (SP 800-131A legacy use).
            let pss = PssInfo::new(hash, digest.len() as u32);
            assert_eq!(
                key.sign(pkcs1.ptr(), &digest, PAD_PKCS1),
                Err(NTE_NOT_SUPPORTED)
            );
            assert_eq!(
                key.sign(pss.ptr(), &digest, PAD_PSS),
                Err(NTE_NOT_SUPPORTED)
            );
            key.verify(
                pkcs1.ptr(),
                &digest,
                &host.sign(None, hash, &digest),
                PAD_PKCS1,
            )
            .expect("SHA-1 signatures verify");
            continue;
        }
        let sig = key.sign(pkcs1.ptr(), &digest, PAD_PKCS1).expect("PKCS#1");
        assert!(
            host.verify(None, hash, &digest, &sig),
            "host verifies PKCS#1 {hash}"
        );
        assert_eq!(
            key.sign(pkcs1.ptr(), &digest, PAD_PKCS1).expect("again"),
            sig,
            "PKCS#1 v1.5 is deterministic"
        );
        key.verify(pkcs1.ptr(), &digest, &sig, PAD_PKCS1)
            .expect("verify PKCS#1");
        let salt = digest.len() as u32;
        let pss = PssInfo::new(hash, salt);
        let sig = key.sign(pss.ptr(), &digest, PAD_PSS).expect("PSS");
        assert!(
            host.verify(Some(salt as usize), hash, &digest, &sig),
            "host verifies PSS {hash}"
        );
        key.verify(pss.ptr(), &digest, &sig, PAD_PSS)
            .expect("verify PSS");
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert_eq!(
            key.verify(pss.ptr(), &digest, &bad, PAD_PSS),
            Err(NTE_BAD_SIGNATURE)
        );
    }
    let digest = sha(32, b"host signed");
    let sha256 = Pkcs1Info::new(Some("SHA256"));
    key.verify(
        sha256.ptr(),
        &digest,
        &host.sign(None, "SHA256", &digest),
        PAD_PKCS1,
    )
    .expect("host signature verifies");
    assert_eq!(
        key.sign(sha256.ptr(), &digest[..31], PAD_PKCS1),
        Err(NTE_INVALID_PARAMETER),
        "digest must match the hash"
    );
    assert_eq!(
        key.sign(Pkcs1Info::new(None).ptr(), &digest, PAD_PKCS1),
        Err(NTE_NOT_SUPPORTED),
        "raw PKCS#1 signatures"
    );
    assert_eq!(
        key.sign(Pkcs1Info::new(Some("MD5")).ptr(), &digest, PAD_PKCS1),
        Err(NTE_NOT_SUPPORTED)
    );
    assert_eq!(key.sign(NULL, &digest, 0), Err(NTE_INVALID_PARAMETER));
    assert_eq!(
        key.sign(PssInfo::new("SHA256", 223).ptr(), &digest, PAD_PSS),
        Err(NTE_INVALID_PARAMETER),
        "salt longer than the encoding allows"
    );
    assert_eq!(
        key.sign(sha256.ptr(), &digest, PAD_PKCS1 | PAD_PSS),
        Err(NTE_BAD_FLAGS)
    );
    // A signing key neither decrypts nor encrypts.
    let oaep = OaepInfo::new("SHA256", b"");
    let ct = host.encrypt(Some(("SHA256", b"")), b"secret");
    assert_eq!(key.decrypt(oaep.ptr(), &ct, PAD_OAEP), Err(NTE_PERM));
    assert_eq!(key.encrypt(oaep.ptr(), b"x", PAD_OAEP), Err(NTE_PERM));
}

pub fn rsa_decryption_keys(f: &Fixture) {
    let p = Provider::open();
    let host = HostRsa::generate(3072);
    let key = p
        .import("PKCS8_PRIVATEKEY", &host.pkcs8(), None, DO_NOT_FINALIZE)
        .expect("pending import");
    assert_eq!(
        key.set_u32("Key Usage", ALLOW_SIGNING | ALLOW_DECRYPT),
        Err(NTE_INVALID_PARAMETER),
        "HSM RSA keys are single-purpose"
    );
    assert_eq!(
        key.set_u32("Length", 2048),
        Err(NTE_INVALID_PARAMETER),
        "the material fixes the size"
    );
    assert_eq!(key.prop_u32("Length").expect("pending length"), 3072);
    key.set_u32("Key Usage", ALLOW_DECRYPT).expect("usage");
    let oaep = OaepInfo::new("SHA256", b"");
    assert_eq!(
        key.decrypt(oaep.ptr(), &[0; 384], PAD_OAEP),
        Err(NTE_BAD_KEY_STATE)
    );
    key.finalize().expect("finalize");
    assert_eq!(key.prop_u32("Key Usage").expect("usage"), ALLOW_DECRYPT);
    for (hash, label) in [
        ("SHA256", &b""[..]),
        ("SHA384", b"context label"),
        ("SHA512", b""),
        ("SHA1", b""),
    ] {
        let oaep = OaepInfo::new(hash, label);
        let ct = host.encrypt(Some((hash, label)), b"wrapped secret");
        assert_eq!(
            key.decrypt(oaep.ptr(), &ct, PAD_OAEP).expect("HSM decrypt"),
            b"wrapped secret"
        );
        let ct = key
            .encrypt(oaep.ptr(), b"from the provider", PAD_OAEP)
            .expect("encrypt");
        assert_eq!(ct.len(), 384);
        assert_eq!(host.decrypt(Some((hash, label)), &ct), b"from the provider");
        assert!(
            key.decrypt(OaepInfo::new(hash, b"other").ptr(), &ct, PAD_OAEP)
                .is_err(),
            "the OAEP label is authenticated"
        );
    }
    let ct = host.encrypt(None, b"PKCS#1 v1.5");
    if f.fips {
        // SP 800-131A disallows PKCS#1 v1.5 key transport.
        assert_eq!(
            key.decrypt(NULL, &ct, PAD_PKCS1),
            Err(NTE_NOT_SUPPORTED),
            "PKCS#1 v1.5 decryption under the FIPS policy"
        );
        assert_eq!(
            key.encrypt(NULL, b"PKCS#1 v1.5", PAD_PKCS1),
            Err(NTE_NOT_SUPPORTED)
        );
    } else {
        assert_eq!(
            key.decrypt(NULL, &ct, PAD_PKCS1).expect("PKCS#1 decrypt"),
            b"PKCS#1 v1.5"
        );
    }
    assert_eq!(key.decrypt(NULL, &ct, 0), Err(NTE_NOT_SUPPORTED), "raw RSA");
    assert_eq!(
        key.decrypt(oaep.ptr(), &ct[1..], PAD_OAEP),
        Err(NTE_BAD_LEN)
    );
    let digest = sha(32, b"not for signing");
    let pkcs1 = Pkcs1Info::new(Some("SHA256"));
    assert_eq!(key.sign(pkcs1.ptr(), &digest, PAD_PKCS1), Err(NTE_PERM));
    assert_eq!(
        key.verify(pkcs1.ptr(), &digest, &[0; 384], PAD_PKCS1),
        Err(NTE_PERM)
    );
}

pub fn rsa_public_keys(_f: &Fixture) {
    let p = Provider::open();
    let host = HostRsa::generate(2048);
    let (_, public) = host.bcrypt_blobs();
    let key = p.import("RSAPUBLICBLOB", &public, None, 0).expect("import");
    let generic = p
        .import("PUBLICBLOB", &public, None, 0)
        .expect("generic import");
    assert_eq!(key.export("RSAPUBLICBLOB").expect("export"), public);
    assert_eq!(generic.export("PUBLICBLOB").expect("export"), public);
    let spki = key.export("OpaqueTransport").expect("SPKI");
    assert_eq!(spki, host.public.to_vec().expect("host SPKI"));
    let digest = sha(48, b"verify only");
    let pss = PssInfo::new("SHA384", 48);
    key.verify(
        pss.ptr(),
        &digest,
        &host.sign(Some(48), "SHA384", &digest),
        PAD_PSS,
    )
    .expect("verify");
    let oaep = OaepInfo::new("SHA256", b"");
    let ct = key
        .encrypt(oaep.ptr(), b"to the host", PAD_OAEP)
        .expect("encrypt");
    assert_eq!(host.decrypt(Some(("SHA256", b"")), &ct), b"to the host");
    assert_eq!(
        key.sign(pss.ptr(), &digest, PAD_PSS),
        Err(NTE_NOT_SUPPORTED),
        "no private key"
    );
    assert_eq!(key.export("TsraMaskedKeyBlob"), Err(NTE_PERM));
    assert_eq!(
        p.import("RSAPUBLICBLOB", &public, Some("named"), 0).err(),
        Some(NTE_NOT_SUPPORTED),
        "public keys are not persisted"
    );
    assert_eq!(
        p.import("RSAPUBLICBLOB", &public, None, DO_NOT_FINALIZE)
            .err(),
        Some(NTE_BAD_FLAGS)
    );
    // Keys below 2048 bits are refused; malformed blobs are rejected.
    let mut small = Vec::new();
    for v in [0x3141_5352u32, 1024, 3, 128, 0, 0] {
        small.extend_from_slice(&v.to_le_bytes());
    }
    small.extend_from_slice(&[1, 0, 1]);
    small.extend_from_slice(&[0xC3; 128]);
    assert_eq!(
        p.import("RSAPUBLICBLOB", &small, None, 0).err(),
        Some(NTE_BAD_KEY)
    );
    assert_eq!(
        p.import("RSAPUBLICBLOB", &public[..public.len() - 1], None, 0)
            .err(),
        Some(NTE_BAD_DATA)
    );
    assert_eq!(
        p.import("RSAPUBLICBLOB", &[0; 3], None, 0).err(),
        Some(NTE_BAD_DATA)
    );
}

pub fn rsa_keys_persist_and_back_up(_f: &Fixture) {
    let p = Provider::open();
    let name = unique_name("Imported RSA");
    let host = HostRsa::generate(2048);
    let digest = sha(32, b"persisted RSA");
    let pkcs1 = Pkcs1Info::new(Some("SHA256"));
    let public = {
        let key = p
            .import("PKCS8_PRIVATEKEY", &host.pkcs8(), Some(&name), 0)
            .expect("import");
        assert_eq!(key.prop_str("Name").expect("name"), name);
        key.export("RSAPUBLICBLOB").expect("public")
    };
    let key = p.open_key(&name, 0).expect("open");
    assert_eq!(key.export("RSAPUBLICBLOB").expect("public"), public);
    let sig = key.sign(pkcs1.ptr(), &digest, PAD_PKCS1).expect("sign");
    assert!(host.verify(None, "SHA256", &digest, &sig));
    assert_eq!(
        p.import("PKCS8_PRIVATEKEY", &host.pkcs8(), Some(&name), 0)
            .err(),
        Some(NTE_EXISTS)
    );
    drop(
        p.import("PKCS8_PRIVATEKEY", &host.pkcs8(), Some(&name), OVERWRITE)
            .expect("overwrite"),
    );
    key.delete().expect("delete");
    assert_eq!(p.open_key(&name, 0).err(), Some(NTE_BAD_KEYSET));

    // A masked backup restores the same device key.
    let key = p
        .import(
            "RSAPRIVATEBLOB",
            &host.private_blob(),
            None,
            DO_NOT_FINALIZE,
        )
        .expect("pending");
    key.set_u32("Export Policy", 0x1).expect("allow export");
    key.finalize().expect("finalize");
    let backup = key.export("TsraMaskedKeyBlob").expect("backup");
    let restored = p
        .import("TsraMaskedKeyBlob", &backup, None, 0)
        .expect("restore");
    assert_eq!(
        restored.prop_u32("Key Usage").expect("usage"),
        ALLOW_SIGNING
    );
    let sig = restored
        .sign(pkcs1.ptr(), &digest, PAD_PKCS1)
        .expect("restored signs");
    assert!(host.verify(None, "SHA256", &digest, &sig));
}

// ---------------------------------------------------------------------------
// ECC
// ---------------------------------------------------------------------------

pub fn ecc_private_imports(_f: &Fixture) {
    let p = Provider::open();
    for bits in [256u32, 384, 521] {
        let host = HostEcc::generate(bits);
        let key = p
            .import("ECCPRIVATEBLOB", &host.private_blob, None, 0)
            .expect("import");
        assert_eq!(
            key.prop_str("Algorithm Name").expect("alg"),
            format!("ECDSA_P{bits}")
        );
        assert_eq!(
            key.export("ECCPUBLICBLOB").expect("public"),
            host.public_blob
        );
        let digest = sha(32, b"imported ECDSA");
        let sig = key.sign(NULL, &digest, 0).expect("sign");
        assert!(host.verify(&digest, &sig), "BCrypt verifies P-{bits}");
        let generic = p
            .import("PRIVATEBLOB", &host.private_blob, None, 0)
            .expect("PRIVATEBLOB");
        assert_eq!(
            generic.export("PUBLICBLOB").expect("public"),
            host.public_blob
        );
    }
    // The blob's public point must belong to its scalar.
    let host = HostEcc::generate(256);
    let mut bad = host.private_blob.clone();
    bad[10] ^= 1;
    assert_eq!(
        p.import("ECCPRIVATEBLOB", &bad, None, 0).err(),
        Some(NTE_BAD_DATA)
    );
    assert_eq!(
        p.import("ECCPRIVATEBLOB", &host.private_blob[..40], None, 0)
            .err(),
        Some(NTE_BAD_DATA)
    );
    // PKCS#8 keys are ECDSA unless the caller names ECDH.
    let pkcs8 = tsra_crypto::EccPrivateKey::generate(384)
        .expect("host key")
        .to_vec()
        .expect("PKCS#8");
    let ecdsa = p
        .import("PKCS8_PRIVATEKEY", &pkcs8, None, 0)
        .expect("ECDSA");
    assert_eq!(ecdsa.prop_str("Algorithm Name").expect("alg"), "ECDSA_P384");
    let ecdh = p
        .import_with(None, "PKCS8_PRIVATEKEY", &pkcs8, &[alg_id("ECDH")], 0)
        .expect("ECDH");
    assert_eq!(ecdh.prop_str("Algorithm Name").expect("alg"), "ECDH");
    assert_eq!(ecdh.prop_str("ECCCurveName").expect("curve"), "nistP384");
    assert_eq!(ecdh.prop_u32("Key Usage").expect("usage"), 0x4);
    let peer = p.generate("ECDH_P384", None, 0).expect("peer");
    drop(ecdh.agree(&peer).expect("agreement"));
    assert_eq!(
        p.import_with(None, "PKCS8_PRIVATEKEY", &pkcs8, &[alg_id("NOPE")], 0)
            .err(),
        Some(NTE_BAD_ALGID)
    );
}

// ---------------------------------------------------------------------------
// Symmetric known answers
// ---------------------------------------------------------------------------

pub(super) fn import_secret<'p>(p: &'p Provider, alg: &str, key: &[u8], flags: u32) -> Key<'p> {
    p.import("CipherKeyBlob", &cipher_key_blob(alg, key), None, flags)
        .unwrap_or_else(|hr| panic!("{alg} import: {hr:?}"))
}

pub fn aes_known_answers(f: &Fixture) {
    let p = Provider::open();
    let plain = hex(SP800_38A_PLAIN);
    for (key_hex, expected, bits) in [(AES128_KEY, CBC128, 128), (AES256_KEY, CBC256, 256)] {
        let key = import_secret(&p, "AES", &hex(key_hex), 0);
        assert_eq!(key.prop_u32("Length").expect("length"), bits);
        let ct = key
            .encrypt(
                CipherInfo::new(&hex(CBC_IV), false).ptr(),
                &plain,
                PAD_CIPHER,
            )
            .expect("CBC encrypt");
        assert_eq!(ct, hex(expected), "SP 800-38A CBC-AES{bits}");
        let pt = key
            .decrypt(CipherInfo::new(&hex(CBC_IV), false).ptr(), &ct, PAD_CIPHER)
            .expect("CBC decrypt");
        assert_eq!(pt, plain);
    }
    let key = import_secret(&p, "AES", &hex(AES128_KEY), 0);
    if is_legacy(f) {
        assert_eq!(
            key.set_str("Chaining Mode", "ChainingModeECB"),
            Err(NTE_NOT_SUPPORTED),
            "ECB and CTR need TBOR"
        );
    } else {
        if f.fips {
            assert_eq!(
                key.set_str("Chaining Mode", "ChainingModeECB"),
                Err(NTE_NOT_SUPPORTED),
                "the FIPS policy blocks ECB"
            );
        } else {
            key.set_str("Chaining Mode", "ChainingModeECB")
                .expect("ECB");
            let ct = key
                .encrypt(CipherInfo::new(&[], false).ptr(), &plain, PAD_CIPHER)
                .expect("ECB encrypt");
            assert_eq!(ct, hex(ECB128), "SP 800-38A ECB-AES128");
        }
        key.set_str("Chaining Mode", "ChainingModeCTR")
            .expect("CTR");
        let ct = key
            .encrypt(
                CipherInfo::new(&hex(CTR_IV), false).ptr(),
                &plain,
                PAD_CIPHER,
            )
            .expect("CTR encrypt");
        assert_eq!(ct, hex(CTR128), "SP 800-38A CTR-AES128");
    }
    // Malformed CipherKeyBlobs.
    for (blob, expected) in [
        (cipher_key_blob("AES", &[7; 20]), NTE_INVALID_PARAMETER),
        (cipher_key_blob("RSA", &[7; 16]), NTE_BAD_TYPE),
        (cipher_key_blob("SERPENT", &[7; 16]), NTE_BAD_ALGID),
    ] {
        assert_eq!(
            p.import("CipherKeyBlob", &blob, None, 0).err(),
            Some(expected)
        );
    }
    let blob = cipher_key_blob("AES", &[7; 16]);
    assert_eq!(
        p.import("CipherKeyBlob", &blob[..blob.len() - 1], None, 0)
            .err(),
        Some(NTE_BAD_DATA)
    );
}

// IEEE 1619-2007 XTS-AES-256 vector 10: data unit 0xff of 512 bytes.
const XTS256_KEY1: &str = "2718281828459045235360287471352662497757247093699959574966967627";
const XTS256_KEY2: &str = "3141592653589793238462643383279502884197169399375105820974944592";
const XTS256_CT: &str = "\
    1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b\
    5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd\
    5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0\
    c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca\
    2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0\
    b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f\
    93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec\
    583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a\
    84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1\
    505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae\
    9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29\
    a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac\
    6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f\
    645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385\
    1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa\
    773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151";

pub fn aes_gcm_and_xts_known_answers(f: &Fixture) {
    let p = Provider::open();
    let xts_key = [hex(XTS256_KEY1), hex(XTS256_KEY2)].concat();
    if !is_legacy(f) {
        let key = import_secret(&p, "AES", &hex(AES256_KEY), DO_NOT_FINALIZE);
        assert_eq!(
            key.set_str("Chaining Mode", "ChainingModeGCM"),
            Err(NTE_NOT_SUPPORTED),
            "GCM keys are legacy-only"
        );
        assert_eq!(
            p.import(
                "CipherKeyBlob",
                &cipher_key_blob("XTS-AES", &xts_key),
                None,
                0
            )
            .err(),
            Some(NTE_NOT_SUPPORTED),
            "XTS keys are legacy-only"
        );
        return;
    }
    // The GCM specification's test case 16 (AES-256, 60-byte message, AAD).
    let gcm_key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let key = import_secret(&p, "AES", &gcm_key, DO_NOT_FINALIZE);
    key.set_str("Chaining Mode", "ChainingModeGCM")
        .expect("GCM");
    key.finalize().expect("finalize");
    let plain = hex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let nonce = hex("cafebabefacedbaddecaf888");
    let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let tag = hex("76fc6ece0f4e1768cddf8853bb2d551b");
    let info = GcmInfo::new(&nonce, &aad, &[0; 16]);
    let ct = key
        .encrypt(info.ptr(), &plain, PAD_CIPHER)
        .expect("GCM encrypt");
    assert_eq!(
        ct,
        hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        ),
        "GCM ciphertext"
    );
    assert_eq!(info.tag, tag, "GCM tag");
    let info = GcmInfo::new(&nonce, &aad, &tag);
    assert_eq!(
        key.decrypt(info.ptr(), &ct, PAD_CIPHER)
            .expect("GCM decrypt"),
        plain
    );
    // The HSM holds AES-256 GCM keys only.
    let short = import_secret(&p, "AES", &hex(AES128_KEY), DO_NOT_FINALIZE);
    short
        .set_str("Chaining Mode", "ChainingModeGCM")
        .expect("mode");
    assert_eq!(short.finalize(), Err(NTE_NOT_SUPPORTED));

    let key = import_secret(&p, "XTS-AES", &xts_key, DO_NOT_FINALIZE);
    key.set_u32("MessageBlockLength", 512).expect("data unit");
    key.finalize().expect("finalize");
    let plain: Vec<u8> = (0..512).map(|i| i as u8).collect();
    let tweak = 0xffu64.to_le_bytes();
    let ct = key
        .encrypt(CipherInfo::new(&tweak, false).ptr(), &plain, PAD_CIPHER)
        .expect("XTS encrypt");
    assert_eq!(ct, hex(XTS256_CT), "IEEE 1619 vector 10");
    assert_eq!(
        key.decrypt(CipherInfo::new(&tweak, false).ptr(), &ct, PAD_CIPHER)
            .expect("XTS decrypt"),
        plain
    );
    // XTS needs two AES-256 keys, and they must differ.
    for (key, expected) in [
        (vec![0x11; 32], NTE_INVALID_PARAMETER),
        (vec![0x11; 64], NTE_BAD_KEY),
    ] {
        assert_eq!(
            p.import("CipherKeyBlob", &cipher_key_blob("XTS-AES", &key), None, 0)
                .err(),
            Some(expected)
        );
    }
}

/// AES-GCM over the AAD and text lengths that take different fast-path
/// routes on the device, checked against the host: the device processes
/// AAD in 32-byte units (the admin core corrects the tag of padded AAD)
/// and text in 16-byte units, and the driver carries a partial last block
/// outside the scatter-gather list. A failure names every failing length.
pub fn aes_gcm_lengths_match_host(f: &Fixture) {
    if !is_legacy(f) {
        // GCM keys are legacy-only; `aes_gcm_and_xts_known_answers` checks
        // the refusal.
        return;
    }
    let p = Provider::open();
    let raw = bytes(32, 0x42);
    let key = import_secret(&p, "AES", &raw, DO_NOT_FINALIZE);
    key.set_str("Chaining Mode", "ChainingModeGCM")
        .expect("GCM");
    key.finalize().expect("finalize");
    let host_key = AesKey::from_bytes(&raw).expect("host key");
    let lengths = [0usize, 1, 16, 17, 32, 33]
        .into_iter()
        .flat_map(|aad| [0usize, 1, 15, 16, 17, 32, 33, 4097].map(|text| (aad, text)));
    let mut failures = Vec::new();
    for (case, (aad_len, text_len)) in lengths.enumerate() {
        let nonce = bytes(12, case as u8);
        let aad = bytes(aad_len, 3);
        let plain = bytes(text_len, 5);
        let mut host = AesGcmAlgo::for_encrypt(&nonce, Some(&aad)).expect("host GCM");
        let expected = Encrypter::encrypt_vec(&mut host, &host_key, &plain).expect("host GCM");
        let enc = GcmInfo::new(&nonce, &aad, &[0; 16]);
        let failure = match key.encrypt(enc.ptr(), &plain, PAD_CIPHER) {
            Err(hr) => Some(format!("encrypt {hr:?}")),
            Ok(ct) if ct != expected || enc.tag != host.tag() => {
                Some("ciphertext or tag differs from the host".to_owned())
            }
            Ok(ct) => {
                let dec = GcmInfo::new(&nonce, &aad, &enc.tag);
                match key.decrypt(dec.ptr(), &ct, PAD_CIPHER) {
                    Ok(pt) if pt == plain => None,
                    Ok(_) => Some("decryption differs".to_owned()),
                    Err(hr) => Some(format!("decrypt {hr:?}")),
                }
            }
        };
        if let Some(failure) = failure {
            failures.push(format!("AAD {aad_len}, text {text_len}: {failure}"));
        }
    }
    assert!(
        failures.is_empty(),
        "AES-GCM failed for:\n{}",
        failures.join("\n")
    );
}

pub fn hmac_known_answers(f: &Fixture) {
    let p = Provider::open();
    if is_legacy(f) {
        assert_eq!(
            p.import(
                "CipherKeyBlob",
                &cipher_key_blob("HMAC-SHA256", &[0x0b; 20]),
                None,
                0
            )
            .err(),
            Some(NTE_NOT_SUPPORTED),
            "MBOR cannot unwrap HMAC keys"
        );
        return;
    }
    // RFC 4231 cases 1, 2 and 6: keys shorter than the digest, far shorter,
    // and longer than the block, all imported into digest-sized HSM keys.
    let cases: [(&[u8], &[u8], [&str; 3]); 3] = [
        (
            &[0x0b; 20],
            b"Hi There",
            [
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                 daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ],
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            [
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
                 8e2240ca5e69e2c78b3239ecfab21649",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                 9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ],
        ),
        (
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            [
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6\
                 0c2ef6ab4030fe8296248df163f44952",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
                 6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ],
        ),
    ];
    for (key, data, macs) in cases {
        for (alg, mac) in ["HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"]
            .into_iter()
            .zip(macs)
        {
            // FIPS 198-1 keys carry at least 112 bits under the FIPS policy.
            if f.fips && key.len() < 14 {
                assert_eq!(
                    p.import("CipherKeyBlob", &cipher_key_blob(alg, key), None, 0)
                        .err(),
                    Some(NTE_INVALID_PARAMETER),
                    "{}-byte {alg} key under the FIPS policy",
                    key.len()
                );
                continue;
            }
            let k = import_secret(&p, alg, key, 0);
            assert_eq!(
                k.sign(NULL, data, 0).expect("mac"),
                hex(mac),
                "RFC 4231 {alg}"
            );
            k.verify(NULL, data, &hex(mac), 0).expect("verify");
        }
    }
    assert_eq!(
        p.import(
            "CipherKeyBlob",
            &cipher_key_blob("HMAC-SHA256", &[1; 40]),
            None,
            0
        )
        .err(),
        Some(NTE_NOT_SUPPORTED),
        "no digest-sized equivalent"
    );
}

// ---------------------------------------------------------------------------
// Caller-wrapped imports
// ---------------------------------------------------------------------------

pub fn builtin_unwrap_key(_f: &Fixture) {
    let p = Provider::open();
    let unwrap = p.open_key(BUILTIN_UNWRAP_KEY, 0).expect("open");
    let again = p
        .open_key(&BUILTIN_UNWRAP_KEY.to_lowercase(), 0)
        .expect("case-insensitive");
    assert_eq!(unwrap.prop_str("Algorithm Name").expect("alg"), "RSA");
    assert_eq!(unwrap.prop_u32("Length").expect("length"), 2048);
    assert_eq!(
        unwrap.prop_u32("Key Usage").expect("usage"),
        ALLOW_KEY_IMPORT
    );
    assert_eq!(unwrap.prop_str("Name").expect("name"), BUILTIN_UNWRAP_KEY);
    let spki = unwrap.export("OpaqueTransport").expect("SPKI");
    assert_eq!(
        again.export("OpaqueTransport").expect("SPKI"),
        spki,
        "one key"
    );
    let blob = unwrap.export("RSAPUBLICBLOB").expect("blob");
    assert_eq!(&blob[..4], &0x3141_5352u32.to_le_bytes());
    // It only unwraps.
    let digest = sha(32, b"x");
    assert_eq!(
        unwrap.sign(Pkcs1Info::new(Some("SHA256")).ptr(), &digest, PAD_PKCS1),
        Err(NTE_PERM)
    );
    assert_eq!(
        unwrap.decrypt(OaepInfo::new("SHA256", b"").ptr(), &[0; 256], PAD_OAEP),
        Err(NTE_PERM)
    );
    assert_eq!(unwrap.export("TsraMaskedKeyBlob"), Err(NTE_PERM));
    assert_eq!(
        p.create("ECDSA_P256", Some("tsra_builtin_unwrap_key"), 0)
            .err(),
        Some(NTE_EXISTS),
        "the name is reserved"
    );
    assert_eq!(unwrap.delete(), Err(NTE_PERM));
    assert!(
        !p.enum_keys(0)
            .expect("enumerate")
            .iter()
            .any(|(name, _, _)| name == BUILTIN_UNWRAP_KEY)
    );
}

fn wrapped_import<'p>(
    p: &'p Provider,
    unwrapping: Option<&Key<'_>>,
    blob: &[u8],
    alg: &str,
    flags: u32,
) -> Result<Key<'p>, HRESULT> {
    p.import_with(
        unwrapping,
        "PKCS11RsaAesWrapBlob",
        blob,
        &[alg_id(alg)],
        flags,
    )
}

pub fn wrapped_imports(_f: &Fixture) {
    let p = Provider::open();
    let unwrap = p.open_key(BUILTIN_UNWRAP_KEY, 0).expect("unwrapping key");
    let spki = unwrap.export("OpaqueTransport").expect("SPKI");
    let import = |key: Option<&Key<'_>>, blob: &[u8], alg: &str, flags: u32| {
        wrapped_import(&p, key, blob, alg, flags)
    };

    // AES: the key never exists in plaintext near the provider.
    let wrapped = rsa_aes_wrap(&spki, "SHA256", &secret(&hex(AES256_KEY)));
    let blob = pkcs11_wrap_blob(&wrapped, "SHA256", b"");
    let key = import(Some(&unwrap), &blob, "AES", 0).expect("AES");
    assert_eq!(key.prop_u32("Length").expect("length"), 256);
    let ct = key
        .encrypt(
            CipherInfo::new(&hex(CBC_IV), false).ptr(),
            &hex(SP800_38A_PLAIN),
            PAD_CIPHER,
        )
        .expect("encrypt");
    assert_eq!(ct, hex(CBC256), "unwrapped key matches SP 800-38A");
    // Without an import key, the partition unwrapping key is implied.
    drop(import(None, &blob, "AES", 0).expect("implicit unwrapping key"));

    // RSA keys of every size; the size follows from the wrapped length.
    for bits in [2048u32, 3072, 4096] {
        let host = HostRsa::generate(bits);
        let wrapped = rsa_aes_wrap(&spki, "SHA384", &host.key);
        let key = import(
            Some(&unwrap),
            &pkcs11_wrap_blob(&wrapped, "SHA384", b""),
            "RSA",
            DO_NOT_FINALIZE,
        )
        .expect("pending RSA");
        key.set_u32("Key Usage", ALLOW_SIGNING).expect("usage");
        key.finalize().expect("finalize");
        assert_eq!(key.prop_u32("Length").expect("length"), bits);
        let digest = sha(48, b"wrapped RSA");
        let pss = PssInfo::new("SHA384", 48);
        let sig = key.sign(pss.ptr(), &digest, PAD_PSS).expect("sign");
        assert!(host.verify(Some(48), "SHA384", &digest, &sig), "RSA-{bits}");
    }

    // ECDSA on a named curve.
    let ecc = tsra_crypto::EccPrivateKey::generate(521).expect("host key");
    let wrapped = rsa_aes_wrap(&spki, "SHA256", &ecc);
    let key = import(
        Some(&unwrap),
        &pkcs11_wrap_blob(&wrapped, "SHA256", b""),
        "ECDSA_P521",
        0,
    )
    .expect("ECDSA");
    let digest = sha(64, b"wrapped ECDSA");
    let sig = key.sign(NULL, &digest, 0).expect("sign");
    let host_spki = tsra_crypto::PrivateKey::public_key(&ecc)
        .expect("public")
        .to_vec()
        .expect("SPKI");
    assert!(ecdsa_verify(&host_spki, &digest, &sig));

    // Refusals.
    assert_eq!(
        p.import_with(Some(&unwrap), "PKCS11RsaAesWrapBlob", &blob, &[], 0)
            .err(),
        Some(NTE_INVALID_PARAMETER),
        "the algorithm must be named"
    );
    assert_eq!(
        import(
            Some(&unwrap),
            &pkcs11_wrap_blob(&wrapped, "SHA256", b"label"),
            "ECDSA_P521",
            0
        )
        .err(),
        Some(NTE_NOT_SUPPORTED),
        "OAEP labels"
    );
    assert!(
        import(
            Some(&unwrap),
            &pkcs11_wrap_blob(&wrapped, "SHA384", b""),
            "ECDSA_P521",
            0
        )
        .is_err(),
        "wrong OAEP hash"
    );
    let other = p.generate("ECDSA_P256", None, 0).expect("other key");
    assert_eq!(
        import(Some(&other), &blob, "AES", 0).err(),
        Some(NTE_INVALID_PARAMETER),
        "only the unwrapping key unwraps"
    );
    assert_eq!(
        p.import_with(
            Some(&unwrap),
            "PKCS8_PRIVATEKEY",
            &ecc.to_vec().expect("PKCS#8"),
            &[],
            0
        )
        .err(),
        Some(NTE_BAD_TYPE),
        "plaintext blobs take no import key"
    );
}
