// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Post-quantum keys. Windows CNG (BCrypt) checks ML-DSA signatures through
//! the provider's `PQDSAPUBLICBLOB` in every signing mode: pure, under a
//! context, HashML-DSA and external `μ`. ML-KEM shared secrets agree with
//! host (CNG) ML-KEM in both directions; they stay in the HSM, so they are
//! compared through AES keys both sides derive from them with HKDF. Legacy
//! (API 1.0) partitions have no post-quantum commands.

#![allow(dead_code)]

use std::ffi::c_void;

use tsra_crypto::ImportableKey;
use tsra_ksp::testing::TestMode;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::KDF_HASH_ALGORITHM;
use windows::Win32::Security::Cryptography::KDF_HKDF_INFO;
use windows::Win32::Security::Cryptography::KDF_HKDF_SALT;
use windows::Win32::Security::Cryptography::KDF_KEYBITLENGTH;
use windows::Win32::Security::Cryptography::KDF_LABEL;
use windows::Win32::Security::Cryptography::NCRYPTBUFFER_PKCS_ALG_ID;
use windows::core::PCWSTR;

use super::host::*;
use super::import::import_secret;
use super::*;

const NULL: *const c_void = std::ptr::null();
/// `NCRYPT_PAD_PQDSA_FLAG`.
const PQDSA: u32 = 0x20;
/// `NCRYPT_MLDSA_EXTERNAL_MU_FLAG`.
const EXTERNAL_MU: u32 = 0x80;
/// `BCRYPT_MLDSA_PUBLIC_MAGIC`.
const MLDSA_PUBLIC_MAGIC: u32 = 0x4B50_5344;
/// `BCRYPT_MLKEM_PUBLIC_MAGIC`.
const MLKEM_PUBLIC_MAGIC: u32 = 0x504B_4C4D;
const SETS: [(&str, usize); 3] = [("44", 2420), ("65", 3309), ("87", 4627)];
/// ML-KEM parameter sets: public key and ciphertext lengths.
const KEM_SETS: [(&str, usize, usize); 3] =
    [("512", 800, 768), ("768", 1184, 1088), ("1024", 1568, 1568)];
const MESSAGE: &[u8] = b"a message for ML-DSA";
const SALT: &[u8] = b"tsra ml-kem salt";
const INFO: &[u8] = b"tsra ml-kem info";
const IV: [u8; 16] = [7; 16];

fn is_legacy(f: &Fixture) -> bool {
    f.mode == TestMode::Legacy
}

/// `BCRYPT_PQDSA_PADDING_INFO`.
#[repr(C)]
struct PaddingInfo {
    ctx: *const u8,
    ctx_len: u32,
    prehash: PCWSTR,
}

/// `BCRYPT_PQDSA_PADDING_INFO` and the buffers it points to.
pub struct Pqdsa {
    info: PaddingInfo,
    _ctx: Vec<u8>,
    _prehash: Option<Vec<u16>>,
}

impl Pqdsa {
    pub fn new(ctx: &[u8], prehash: Option<&str>) -> Self {
        let ctx = ctx.to_vec();
        let prehash = prehash.map(w);
        let name = prehash
            .as_ref()
            .map_or(PCWSTR::null(), |p| PCWSTR(p.as_ptr()));
        Self {
            info: PaddingInfo {
                ctx: ctx.as_ptr(),
                ctx_len: ctx.len() as u32,
                prehash: name,
            },
            _ctx: ctx,
            _prehash: prehash,
        }
    }

    pub fn ptr(&self) -> *const c_void {
        std::ptr::from_ref(&self.info).cast()
    }
}

/// A finalized ML-DSA key of `set`.
pub fn mldsa<'p>(p: &'p Provider, set: &str, name: Option<&str>, flags: u32) -> Key<'p> {
    let key = p.create("ML-DSA", name, flags).expect("create");
    key.set_str("ParameterSetName", set).expect("parameter set");
    key.finalize().expect("finalize");
    key
}

/// A `BCRYPT_PQDSA_KEY_BLOB`.
fn pq_blob(magic: u32, set: &str, key: &[u8]) -> Vec<u8> {
    let name: Vec<u8> = set
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut blob = Vec::new();
    for v in [magic, name.len() as u32, key.len() as u32] {
        blob.extend_from_slice(&v.to_le_bytes());
    }
    blob.extend_from_slice(&name);
    blob.extend_from_slice(key);
    blob
}

/// The encoded key of a `BCRYPT_PQDSA_KEY_BLOB`.
fn raw_public(blob: &[u8]) -> Vec<u8> {
    let name_len = u32::from_le_bytes(blob[4..8].try_into().expect("length")) as usize;
    blob[12 + name_len..].to_vec()
}

/// `μ` for `message` under `ctx`, computed on the host.
fn host_mu(public_blob: &[u8], ctx: &[u8], message: &[u8]) -> Vec<u8> {
    let key = tsra_crypto::MlDsaPublicKey::from_bytes(&raw_public(public_blob)).expect("key");
    let mut algo = tsra_crypto::HashAlgo::mldsa_mu(&key, ctx).expect("mu hash");
    tsra_crypto::Hasher::hash_vec(&mut algo, message).expect("mu")
}

pub fn mldsa_signatures_verify_in_cng(f: &Fixture) {
    let p = Provider::open();
    if is_legacy(f) {
        assert_eq!(p.create("ML-DSA", None, 0).err(), Some(NTE_NOT_SUPPORTED));
        return;
    }
    for (set, sig_len) in SETS {
        let key = mldsa(&p, set, None, 0);
        assert_eq!(key.prop_str("ParameterSetName").expect("set"), set);
        assert_eq!(
            key.prop_u32("SignatureLength").expect("length"),
            sig_len as u32
        );
        let public = key.export("PQDSAPUBLICBLOB").expect("public");

        // No padding is pure ML-DSA under an empty context.
        let sig = key.sign(NULL, MESSAGE, 0).expect("sign");
        assert_eq!(sig.len(), sig_len);
        assert!(
            mldsa_verify(&public, &[], None, false, MESSAGE, &sig),
            "ML-DSA-{set}: pure"
        );
        key.verify(NULL, MESSAGE, &sig, 0)
            .expect("the provider verifies");

        let ctx = Pqdsa::new(b"tsra context", None);
        let sig = key.sign(ctx.ptr(), MESSAGE, PQDSA).expect("sign");
        assert!(
            mldsa_verify(&public, b"tsra context", None, false, MESSAGE, &sig),
            "ML-DSA-{set}: context"
        );
        assert!(!mldsa_verify(&public, b"other", None, false, MESSAGE, &sig));
        key.verify(ctx.ptr(), MESSAGE, &sig, PQDSA)
            .expect("verify under the context");
        assert_eq!(key.verify(NULL, MESSAGE, &sig, 0), Err(NTE_BAD_SIGNATURE));

        let digest = sha(64, MESSAGE);
        let prehash = Pqdsa::new(b"", Some("SHA512"));
        let sig = key
            .sign(prehash.ptr(), &digest, PQDSA)
            .expect("sign digest");
        assert!(
            mldsa_verify(&public, &[], Some("SHA512"), false, &digest, &sig),
            "ML-DSA-{set}: HashML-DSA"
        );
        key.verify(prehash.ptr(), &digest, &sig, PQDSA)
            .expect("verify digest");

        // A signature over an external μ is the pure signature it binds.
        let mu = host_mu(&public, b"mu context", MESSAGE);
        let sig = key.sign(NULL, &mu, EXTERNAL_MU).expect("sign mu");
        assert!(
            mldsa_verify(&public, b"mu context", None, false, MESSAGE, &sig),
            "ML-DSA-{set}: external mu"
        );
        assert!(mldsa_verify(&public, &[], None, true, &mu, &sig));
        key.verify(NULL, &mu, &sig, EXTERNAL_MU).expect("verify mu");
    }
}

/// The HSM computes `μ` for HashML-DSA and for a pure message whose `M'`
/// fits its hash; one byte more falls back to the host. Signatures from both
/// paths verify in CNG and through the provider.
pub fn mldsa_mu_in_hsm_with_host_fallback(f: &Fixture) {
    if is_legacy(f) {
        // Legacy partitions have no ML-DSA (`mldsa_signatures_verify_in_cng`).
        return;
    }
    let p = Provider::open();
    let context = b"tsra context";
    let ctx = Pqdsa::new(context, None);
    // M' = 0 || len(ctx) || ctx || M.
    let longest_in_hsm = tsra_api::HSM_MLDSA_DEVICE_MU_MAX_LEN - 2 - context.len();
    for (set, _) in SETS {
        let key = mldsa(&p, set, None, 0);
        let public = key.export("PQDSAPUBLICBLOB").expect("public");
        for (len, in_hsm) in [(longest_in_hsm, true), (longest_in_hsm + 1, false)] {
            let message = bytes(len, 7);
            let (hsm, host) = testing::mldsa_mu_counts();
            let sig = key.sign(ctx.ptr(), &message, PQDSA).expect("sign");
            let expected = if in_hsm {
                (hsm + 1, host)
            } else {
                (hsm, host + 1)
            };
            assert_eq!(
                testing::mldsa_mu_counts(),
                expected,
                "ML-DSA-{set}: where μ of a {len}-byte message is computed"
            );
            assert!(
                mldsa_verify(&public, context, None, false, &message, &sig),
                "ML-DSA-{set}: CNG verifies the {len}-byte message"
            );
            key.verify(ctx.ptr(), &message, &sig, PQDSA)
                .expect("the provider verifies");
        }

        let prehash = Pqdsa::new(context, Some("SHA384"));
        let digest = sha(48, MESSAGE);
        let (hsm, host) = testing::mldsa_mu_counts();
        let sig = key
            .sign(prehash.ptr(), &digest, PQDSA)
            .expect("sign digest");
        assert_eq!(testing::mldsa_mu_counts(), (hsm + 1, host), "HashML-DSA");
        assert!(mldsa_verify(
            &public,
            context,
            Some("SHA384"),
            false,
            &digest,
            &sig
        ));

        let mu = host_mu(&public, context, MESSAGE);
        let counts = testing::mldsa_mu_counts();
        key.sign(NULL, &mu, EXTERNAL_MU).expect("sign mu");
        assert_eq!(testing::mldsa_mu_counts(), counts, "external μ");
    }
}

pub fn mldsa_keys_persist_and_back_up(f: &Fixture) {
    if is_legacy(f) {
        return;
    }
    let p = Provider::open();
    let name = unique_name("ML-DSA");
    let key = p.create("ML-DSA", Some(&name), 0).expect("create");
    key.set_str("ParameterSetName", "65")
        .expect("parameter set");
    key.set_u32("Export Policy", 0x1).expect("allow export");
    key.finalize().expect("finalize");
    let public = key.export("PQDSAPUBLICBLOB").expect("public");
    let backup = key.export("TsraMaskedKeyBlob").expect("backup");
    drop(key);

    let reopened = p.open_key(&name, 0).expect("reopen");
    assert_eq!(reopened.export("PQDSAPUBLICBLOB").expect("public"), public);
    let sig = reopened.sign(NULL, MESSAGE, 0).expect("sign");
    assert!(mldsa_verify(&public, &[], None, false, MESSAGE, &sig));
    reopened.delete().expect("delete");

    let restored = p
        .import("TsraMaskedKeyBlob", &backup, None, 0)
        .expect("restore");
    let sig = restored.sign(NULL, MESSAGE, 0).expect("sign");
    assert!(mldsa_verify(&public, &[], None, false, MESSAGE, &sig));

    // The masked key does not let the device recompute its public key, so
    // a backup claiming another key's public key fails the pairwise test.
    let other = raw_public(
        &mldsa(&p, "65", None, 0)
            .export("PQDSAPUBLICBLOB")
            .expect("other"),
    );
    let mut swapped = backup.clone();
    let at = swapped.len() - other.len();
    swapped[at..].copy_from_slice(&other);
    assert_eq!(
        p.import("TsraMaskedKeyBlob", &swapped, None, 0).err(),
        Some(NTE_KEYSET_ENTRY_BAD)
    );
}

pub fn mldsa_rejects_bad_input(f: &Fixture) {
    let p = Provider::open();
    if is_legacy(f) {
        let blob = pq_blob(MLDSA_PUBLIC_MAGIC, "44", &[0; 1312]);
        assert_eq!(
            p.import("PQDSAPUBLICBLOB", &blob, None, 0).err(),
            Some(NTE_NOT_SUPPORTED)
        );
        return;
    }
    // The parameter set is required, known, and fixed once finalized.
    let pending = p.create("ML-DSA", None, 0).expect("create");
    assert_eq!(pending.finalize(), Err(NTE_INVALID_PARAMETER));
    assert_eq!(
        pending.set_str("ParameterSetName", "99"),
        Err(NTE_INVALID_PARAMETER)
    );
    let key = mldsa(&p, "44", None, 0);
    assert_eq!(
        key.set_str("ParameterSetName", "65"),
        Err(NTE_BAD_KEY_STATE)
    );

    // Public keys verify but do not sign.
    let public = key.export("PQDSAPUBLICBLOB").expect("public");
    let sig = key.sign(NULL, MESSAGE, 0).expect("sign");
    for blob_type in ["PQDSAPUBLICBLOB", "PUBLICBLOB"] {
        let verifier = p.import(blob_type, &public, None, 0).expect("import");
        verifier.verify(NULL, MESSAGE, &sig, 0).expect("verify");
        assert_eq!(
            verifier.sign(NULL, MESSAGE, 0).err(),
            Some(NTE_NOT_SUPPORTED)
        );
        assert_eq!(verifier.export("PQDSAPUBLICBLOB").expect("export"), public);
    }
    let raw = raw_public(&public);
    for bad in [
        public[..public.len() - 1].to_vec(),
        pq_blob(MLDSA_PUBLIC_MAGIC, "65", &raw),
        pq_blob(MLDSA_PUBLIC_MAGIC, "99", &raw),
    ] {
        assert!(p.import("PQDSAPUBLICBLOB", &bad, None, 0).is_err());
    }

    // External μ is exactly 64 bytes with no context, on ML-DSA keys only.
    assert_eq!(
        key.sign(NULL, &[0; 63], EXTERNAL_MU).err(),
        Some(NTE_INVALID_PARAMETER)
    );
    let ctx = Pqdsa::new(b"ctx", None);
    assert_eq!(
        key.sign(ctx.ptr(), &[0; 64], PQDSA | EXTERNAL_MU).err(),
        Some(NTE_INVALID_PARAMETER)
    );
    let ecdsa = p.generate("ECDSA_P256", None, 0).expect("ECDSA");
    assert_eq!(
        ecdsa.sign(NULL, &[0; 32], EXTERNAL_MU).err(),
        Some(NTE_BAD_FLAGS)
    );

    // HashML-DSA takes an approved hash and a digest of its length.
    let sha1 = Pqdsa::new(b"", Some("SHA1"));
    assert_eq!(
        key.sign(sha1.ptr(), &[0; 20], PQDSA).err(),
        Some(NTE_NOT_SUPPORTED)
    );
    let sha256 = Pqdsa::new(b"", Some("SHA256"));
    assert_eq!(
        key.sign(sha256.ptr(), &[0; 31], PQDSA).err(),
        Some(NTE_INVALID_PARAMETER)
    );
    let long = Pqdsa::new(&[1; 256], None);
    assert_eq!(
        key.sign(long.ptr(), MESSAGE, PQDSA).err(),
        Some(NTE_INVALID_PARAMETER)
    );
}

/// A finalized ML-KEM key of `set`.
pub fn mlkem<'p>(p: &'p Provider, set: &str, name: Option<&str>, flags: u32) -> Key<'p> {
    let key = p.create("ML-KEM", name, flags).expect("create");
    key.set_str("ParameterSetName", set).expect("parameter set");
    key.finalize().expect("finalize");
    key
}

/// Whether the provider offers ML-KEM: on EX partitions whose firmware's
/// shared secrets derive keys (not with known issue 2.2). Where it is not
/// offered, its keys can be neither created nor imported.
pub fn mlkem_offered(f: &Fixture, p: &Provider) -> bool {
    let offered = p.is_alg_supported("ML-KEM").is_ok();
    assert!(
        !(offered && is_legacy(f)),
        "legacy partitions have no ML-KEM"
    );
    if !offered {
        assert_eq!(p.create("ML-KEM", None, 0).err(), Some(NTE_NOT_SUPPORTED));
        let blob = pq_blob(MLKEM_PUBLIC_MAGIC, "512", &[0; 800]);
        assert_eq!(
            p.import("MLKEMPUBLICBLOB", &blob, None, 0).err(),
            Some(NTE_NOT_SUPPORTED)
        );
    }
    offered
}

fn kem_params() -> Vec<(u32, Vec<u8>)> {
    vec![
        (KDF_HASH_ALGORITHM, wbytes("SHA256")),
        (KDF_HKDF_SALT, SALT.to_vec()),
        (KDF_HKDF_INFO, INFO.to_vec()),
    ]
}

fn cbc(key: &Key<'_>, plain: &[u8]) -> Vec<u8> {
    key.encrypt(CipherInfo::new(&IV, false).ptr(), plain, PAD_CIPHER)
        .expect("encrypt")
}

/// The AES-256 key HKDF-SHA256 derives in the HSM from a masked shared
/// secret: the secret imported as a key-derivation key, then
/// `NCryptKeyDerivation`.
fn derived_aes<'p>(p: &'p Provider, secret_blob: &[u8]) -> Key<'p> {
    let kdf_key = p
        .import("TsraMaskedKeyBlob", secret_blob, None, 0)
        .expect("import secret");
    assert_eq!(kdf_key.prop_str("Algorithm Name").expect("alg"), "HKDF");
    let blob = kdf_key.key_derivation(&kem_params()).expect("derive");
    p.import("TsraMaskedKeyBlob", &blob, None, 0)
        .expect("import derived key")
}

/// Checks that `derived` is the AES-256 key HKDF-SHA256 derives from the
/// raw `secret` on the host.
fn assert_derives_from(p: &Provider, derived: &Key<'_>, secret: &[u8], what: &str) {
    let expected = hkdf("SHA256", secret, Some(SALT), Some(INFO), 32);
    let plain = bytes(32, 3);
    assert_eq!(
        cbc(derived, &plain),
        cbc(&import_secret(p, "AES", &expected, 0), &plain),
        "{what}"
    );
}

pub fn mlkem_interoperates_with_cng(f: &Fixture) {
    let p = Provider::open();
    if !mlkem_offered(f, &p) {
        return;
    }
    for (set, public_len, ct_len) in KEM_SETS {
        let key = mlkem(&p, set, None, 0);
        assert_eq!(key.prop_str("ParameterSetName").expect("set"), set);
        assert_eq!(key.prop_str("Algorithm Group").expect("group"), "MLKEM");
        assert_eq!(
            key.prop_u32("KEMCiphertextLength")
                .expect("ciphertext length"),
            ct_len as u32
        );
        let secret_len = key
            .prop_u32("KEMSharedSecretLength")
            .expect("secret length");

        // CNG reads the provider's public key blob as it wrote it.
        let public = key.export("MLKEMPUBLICBLOB").expect("public");
        assert_eq!(bcrypt_mlkem_reencode(&public), public, "ML-KEM-{set} blob");
        assert_eq!(key.export("PUBLICBLOB").expect("generic"), public);
        let raw = raw_public(&public);
        assert_eq!(raw.len(), public_len);

        // The host encapsulates to the HSM key; the HSM decapsulates.
        let (ct, host_secret) = mlkem_encapsulate(&raw, ct_len);
        let secret = key.decapsulate(&ct).expect("decapsulate");
        assert_eq!(secret.len() as u32, secret_len);
        assert_derives_from(
            &p,
            &derived_aes(&p, &secret),
            &host_secret,
            &format!("ML-KEM-{set}: host to HSM"),
        );

        // The HSM encapsulates to a host key; the host decapsulates.
        let host = HostMlKem::generate(set);
        let peer = p
            .import(
                "MLKEMPUBLICBLOB",
                &pq_blob(MLKEM_PUBLIC_MAGIC, set, &host.public),
                None,
                0,
            )
            .expect("import host key");
        let (secret, ct) = peer.encapsulate().expect("encapsulate");
        assert_eq!((secret.len() as u32, ct.len()), (secret_len, ct_len));
        assert_derives_from(
            &p,
            &derived_aes(&p, &secret),
            &host.decapsulate(&ct),
            &format!("ML-KEM-{set}: HSM to host"),
        );

        // A key blob CNG wrote imports as the same key.
        let cng_blob = bcrypt_mlkem_public_blob(set);
        let imported = p
            .import("MLKEMPUBLICBLOB", &cng_blob, None, 0)
            .expect("import CNG blob");
        assert_eq!(
            imported.export("MLKEMPUBLICBLOB").expect("export"),
            cng_blob
        );
    }
}

pub fn mlkem_keys_persist_and_back_up(f: &Fixture) {
    let p = Provider::open();
    if !mlkem_offered(f, &p) {
        return;
    }
    let name = unique_name("ML-KEM");
    let key = p.create("ML-KEM", Some(&name), 0).expect("create");
    key.set_str("ParameterSetName", "768")
        .expect("parameter set");
    key.set_u32("Export Policy", 0x1).expect("allow export");
    key.finalize().expect("finalize");
    let public = key.export("MLKEMPUBLICBLOB").expect("public");
    let backup = key.export("TsraMaskedKeyBlob").expect("backup");
    // What the key encapsulates to itself, it decapsulates.
    let (sent, ct) = key.encapsulate().expect("encapsulate");
    let plain = bytes(32, 4);
    let expected = cbc(&derived_aes(&p, &sent), &plain);
    assert_eq!(
        cbc(
            &derived_aes(&p, &key.decapsulate(&ct).expect("decapsulate")),
            &plain
        ),
        expected
    );
    drop(key);

    let reopened = p.open_key(&name, 0).expect("reopen");
    assert_eq!(reopened.export("MLKEMPUBLICBLOB").expect("public"), public);
    let received = reopened.decapsulate(&ct).expect("decapsulate");
    assert_eq!(cbc(&derived_aes(&p, &received), &plain), expected);
    reopened.delete().expect("delete");

    let restored = p
        .import("TsraMaskedKeyBlob", &backup, None, 0)
        .expect("restore");
    let received = restored.decapsulate(&ct).expect("decapsulate");
    assert_eq!(cbc(&derived_aes(&p, &received), &plain), expected);

    // The masked key does not let the device recompute its public key, so
    // a backup claiming another key's public key, which would hand every
    // sender's secret to that key's owner, fails the pairwise test.
    let other = raw_public(
        &mlkem(&p, "768", None, 0)
            .export("MLKEMPUBLICBLOB")
            .expect("other"),
    );
    let mut swapped = backup.clone();
    let at = swapped.len() - other.len();
    swapped[at..].copy_from_slice(&other);
    assert_eq!(
        p.import("TsraMaskedKeyBlob", &swapped, None, 0).err(),
        Some(NTE_KEYSET_ENTRY_BAD)
    );

    // Shared secrets last as long as the HSM session: never persisted or
    // exported.
    assert_eq!(
        p.import("TsraMaskedKeyBlob", &sent, Some(&unique_name("secret")), 0)
            .err(),
        Some(NTE_NOT_SUPPORTED)
    );
    let kdf_key = p
        .import("TsraMaskedKeyBlob", &sent, None, 0)
        .expect("import secret");
    assert_eq!(kdf_key.export("TsraMaskedKeyBlob").err(), Some(NTE_PERM));
}

pub fn mlkem_rejects_bad_input(f: &Fixture) {
    let p = Provider::open();
    if !mlkem_offered(f, &p) {
        return;
    }
    // The parameter set is required, known, and fixed once finalized.
    let pending = p.create("ML-KEM", None, 0).expect("create");
    assert_eq!(pending.finalize(), Err(NTE_INVALID_PARAMETER));
    assert_eq!(
        pending.set_str("ParameterSetName", "44"),
        Err(NTE_INVALID_PARAMETER)
    );
    let key = mlkem(&p, "512", None, 0);
    assert_eq!(
        key.set_str("ParameterSetName", "768"),
        Err(NTE_BAD_KEY_STATE)
    );

    // Ciphertexts have the parameter set's length; ML-KEM rejects a
    // modified one implicitly, with an unrelated secret.
    let (sent, ct) = key.encapsulate().expect("encapsulate");
    let plain = bytes(32, 6);
    let good = cbc(&derived_aes(&p, &sent), &plain);
    assert_eq!(
        key.decapsulate(&ct[..ct.len() - 1]).err(),
        Some(NTE_INVALID_PARAMETER)
    );
    let mut modified = ct.clone();
    modified[0] ^= 1;
    let rejected = key.decapsulate(&modified).expect("implicit rejection");
    assert_ne!(cbc(&derived_aes(&p, &rejected), &plain), good);

    // Public keys encapsulate but do not decapsulate.
    let public = key.export("MLKEMPUBLICBLOB").expect("public");
    let peer = p.import("PUBLICBLOB", &public, None, 0).expect("import");
    let (to_peer, peer_ct) = peer.encapsulate().expect("encapsulate to a public key");
    let received = key.decapsulate(&peer_ct).expect("decapsulate");
    assert_eq!(
        cbc(&derived_aes(&p, &to_peer), &plain),
        cbc(&derived_aes(&p, &received), &plain)
    );
    assert_eq!(peer.decapsulate(&peer_ct).err(), Some(NTE_NOT_SUPPORTED));
    let raw = raw_public(&public);
    for bad in [
        public[..public.len() - 1].to_vec(),
        pq_blob(MLKEM_PUBLIC_MAGIC, "768", &raw),
        pq_blob(MLKEM_PUBLIC_MAGIC, "65", &raw),
        pq_blob(MLDSA_PUBLIC_MAGIC, "512", &raw),
    ] {
        assert!(p.import("MLKEMPUBLICBLOB", &bad, None, 0).is_err());
    }

    // Short buffers report both lengths; the outputs may not overlap.
    let encapsulate = kem_table().encapsulate.expect("Encapsulate");
    let secret_len = key
        .prop_u32("KEMSharedSecretLength")
        .expect("secret length");
    let (mut got_secret, mut got_ct) = (0u32, 0u32);
    let mut short = [0u8; 16];
    let mut ct_buf = vec![0u8; 768];
    // SAFETY: buffers valid for the lengths passed.
    let hr = unsafe {
        encapsulate(
            p.h,
            key.h,
            short.as_mut_ptr(),
            short.len() as u32,
            &mut got_secret,
            ct_buf.as_mut_ptr(),
            768,
            &mut got_ct,
            0,
        )
    };
    assert_eq!(hr, NTE_BUFFER_TOO_SMALL);
    assert_eq!((got_secret, got_ct), (secret_len, 768));
    let mut both = vec![0u8; 4096];
    let at = both.as_mut_ptr();
    // SAFETY: both ranges lie within `both`.
    let hr = unsafe {
        encapsulate(
            p.h,
            key.h,
            at,
            secret_len,
            &mut got_secret,
            at.add(64),
            768,
            &mut got_ct,
            0,
        )
    };
    assert_eq!(hr, NTE_INVALID_PARAMETER);

    // Only ML-KEM keys encapsulate, and they do nothing else.
    let ecdh = p.generate("ECDH_P256", None, 0).expect("ECDH");
    assert_eq!(ecdh.encapsulate().err(), Some(NTE_NOT_SUPPORTED));
    assert_eq!(ecdh.decapsulate(&ct).err(), Some(NTE_NOT_SUPPORTED));
    assert_eq!(
        key.key_derivation(&kem_params()).err(),
        Some(NTE_NOT_SUPPORTED)
    );
    // Key usage is checked first: ML-KEM keys are decryption keys.
    assert_eq!(key.sign(NULL, &[0; 32], 0).err(), Some(NTE_PERM));
    assert_eq!(
        key.encrypt(CipherInfo::new(&IV, false).ptr(), &plain, PAD_CIPHER)
            .err(),
        Some(NTE_NOT_SUPPORTED)
    );

    // A shared secret derives AES and HMAC keys under the parameters
    // `NCryptDeriveKey` takes for HKDF, and nothing else.
    let kdf_key = p
        .import("TsraMaskedKeyBlob", &sent, None, 0)
        .expect("import secret");
    assert_eq!(
        kdf_key.prop_str("Algorithm Group").expect("group"),
        "KEY_DERIVATION"
    );
    assert_eq!(kdf_key.prop_u32("Length").expect("length"), 256);
    let mac = p
        .import(
            "TsraMaskedKeyBlob",
            &kdf_key
                .key_derivation(&[(NCRYPTBUFFER_PKCS_ALG_ID, wbytes("HMAC-SHA384"))])
                .expect("HMAC key"),
            None,
            0,
        )
        .expect("import HMAC key");
    assert_eq!(mac.prop_str("Algorithm Name").expect("alg"), "HMAC-SHA384");
    assert_eq!(
        kdf_key
            .key_derivation(&[(KDF_LABEL, b"label".to_vec())])
            .err(),
        Some(NTE_NOT_SUPPORTED)
    );
    assert_eq!(
        kdf_key
            .key_derivation(&[(KDF_KEYBITLENGTH, 100u32.to_le_bytes().to_vec())])
            .err(),
        Some(NTE_INVALID_PARAMETER)
    );
    assert_eq!(kdf_key.sign(NULL, &[0; 32], 0).err(), Some(NTE_PERM));

    // The HSM authenticates a secret before it derives anything.
    let mut forged = sent.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        p.import("TsraMaskedKeyBlob", &forged, None, 0).err(),
        Some(NTE_KEYSET_ENTRY_BAD)
    );
}
