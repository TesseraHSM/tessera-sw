// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key attestation claims. Every claim is also verified on the host, as a
//! remote party would, with the repository's report verifier
//! (`tsra_sealing_report`): certificate chain, ES384 report signature,
//! report data and attested key.

#![allow(dead_code)]

use tsra_ksp::testing::TestMode;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::BCryptBufferDesc;
use windows::Win32::Security::Cryptography::NCRYPT_KEY_HANDLE;
use windows::Win32::Security::Cryptography::NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE;
use windows::Win32::Security::Cryptography::NCRYPTBUFFER_PKCS_KEY_NAME;
use x509::X509CertificateOp;

use super::host::*;
use super::import::import_secret;
use super::*;

const CLAIM_TYPE: u32 = 0x5453_0001;
const ALLOW_SIGNING: u32 = 0x2;
const ALLOW_DECRYPT: u32 = 0x1;

// Report flag bits (TSRA key report wire layout).
const IMPORTED: u32 = 1 << 0;
const GENERATED: u32 = 1 << 2;
const CAN_DECRYPT: u32 = 1 << 4;
const CAN_SIGN: u32 = 1 << 5;
const CAN_UNWRAP: u32 = 1 << 8;
const CAN_DERIVE: u32 = 1 << 9;

fn nonce(nonce: &[u8]) -> Vec<(u32, Vec<u8>)> {
    vec![(NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE, nonce.to_vec())]
}

/// A claim blob's report and PEM chain.
fn split(blob: &[u8]) -> (&[u8], &[u8]) {
    let word =
        |i: usize| u32::from_le_bytes(blob[i * 4..i * 4 + 4].try_into().expect("word")) as usize;
    assert_eq!(&blob[..4], b"TSCL", "claim marker");
    assert_eq!(word(1), 1, "claim version");
    let (report, chain) = (word(2), word(3));
    assert_eq!(blob.len(), 16 + report + chain);
    (&blob[16..16 + report], &blob[16 + report..])
}

fn join(report: &[u8], chain: &[u8]) -> Vec<u8> {
    let mut blob = b"TSCL".to_vec();
    for v in [1u32, report.len() as u32, chain.len() as u32] {
        blob.extend_from_slice(&v.to_le_bytes());
    }
    blob.extend_from_slice(report);
    blob.extend_from_slice(chain);
    blob
}

/// Verifies a claim as a remote party would, returning the report flags
/// and the attested `COSE_Key`.
fn host_verify(blob: &[u8], nonce: &[u8]) -> (u32, Vec<u8>) {
    let (report, pem) = split(blob);
    let chain = x509::X509Certificate::from_pem_stack(pem).expect("PEM chain");
    let root_first: Vec<Vec<u8>> = chain.iter().rev().map(|c| c.as_der().to_vec()).collect();
    tsra_sealing_report::verify_certificate_chain(&root_first).expect("chain verifies");
    let report = tsra_sealing_report::verify_key_report_bytes(report, chain[0].as_der())
        .expect("report signature verifies against the leaf");
    let mut data = [0u8; 128];
    data[..nonce.len()].copy_from_slice(nonce);
    assert_eq!(
        report.report_data,
        data.as_slice(),
        "report data is the nonce"
    );
    (
        report.flags,
        report.public_key[..usize::from(report.public_key_size)].to_vec(),
    )
}

/// The RSA modulus of an RSA `COSE_Key`, without leading zeros.
fn cose_rsa_modulus(cose_key: &[u8]) -> Vec<u8> {
    let mut d = minicbor::Decoder::new(cose_key);
    assert_eq!(d.map().expect("map"), Some(3));
    let mut n = None;
    for _ in 0..3 {
        match d.i8().expect("label") {
            1 => assert_eq!(d.u8().expect("kty"), 3, "RSA key type"),
            -1 => n = Some(d.bytes().expect("n").to_vec()),
            _ => d.skip().expect("value"),
        }
    }
    n.expect("modulus")
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect()
}

/// The modulus in an `RSAPUBLICBLOB`.
fn blob_modulus(blob: &[u8]) -> Vec<u8> {
    let e = u32::from_le_bytes(blob[8..12].try_into().expect("cbPublicExp")) as usize;
    blob[24 + e..]
        .iter()
        .copied()
        .skip_while(|&b| b == 0)
        .collect()
}

fn assert_ecc_attested(cose_key: &[u8], public_blob: &[u8]) {
    let key = tsra_sealing_report::parse_ec2_cose_key_bytes(cose_key).expect("EC2 key");
    let coord = key.x.len();
    assert_eq!(key.x, &public_blob[8..8 + coord], "attested x");
    assert_eq!(key.y, &public_blob[8 + coord..8 + 2 * coord], "attested y");
}

pub fn claims_attest_hsm_keys(f: &Fixture) {
    let p = Provider::open();
    let n = bytes(32, 7);
    for (alg, flags) in [
        ("ECDSA_P256", GENERATED | CAN_SIGN),
        ("ECDSA_P384", GENERATED | CAN_SIGN),
        ("ECDSA_P521", GENERATED | CAN_SIGN),
        ("ECDH_P384", GENERATED | CAN_DERIVE),
    ] {
        let key = p.generate(alg, None, 0).expect("generate");
        let blob = key.claim_with(CLAIM_TYPE, &nonce(&n), 0).expect("claim");
        let (report_flags, cose_key) = host_verify(&blob, &n);
        assert_eq!(report_flags & flags, flags, "{alg} flags {report_flags:#x}");
        assert_eq!(report_flags & IMPORTED, 0, "{alg} was generated");
        assert_ecc_attested(&cose_key, &key.export("ECCPUBLICBLOB").expect("public"));
        key.verify_claim_with(CLAIM_TYPE, &nonce(&n), &blob, 0)
            .unwrap_or_else(|hr| panic!("{alg} VerifyClaim: {hr:?}"));
    }
    // Imported RSA keys of each usage are attested as imported.
    for (bits, usage, flag) in [
        (2048u32, ALLOW_SIGNING, CAN_SIGN),
        (3072, ALLOW_DECRYPT, CAN_DECRYPT),
    ] {
        let host = HostRsa::generate(bits);
        let key = p
            .import("PKCS8_PRIVATEKEY", &host.pkcs8(), None, DO_NOT_FINALIZE)
            .expect("import");
        key.set_u32("Key Usage", usage).expect("usage");
        key.finalize().expect("finalize");
        let blob = key.claim_with(CLAIM_TYPE, &nonce(&n), 0).expect("claim");
        let (report_flags, cose_key) = host_verify(&blob, &n);
        assert_eq!(
            report_flags & (IMPORTED | flag),
            IMPORTED | flag,
            "RSA-{bits} {report_flags:#x}"
        );
        assert_eq!(
            cose_rsa_modulus(&cose_key),
            blob_modulus(&key.export("RSAPUBLICBLOB").expect("public")),
            "attested modulus"
        );
        key.verify_claim_with(CLAIM_TYPE, &nonce(&n), &blob, 0)
            .expect("VerifyClaim");
    }
    // The unwrapping key is attested before keys are wrapped to it; EX
    // partitions hold it internally and the firmware cannot report it.
    let unwrap = p
        .open_key("TSRA_BUILTIN_UNWRAP_KEY", 0)
        .expect("unwrapping key");
    if f.mode != TestMode::Legacy {
        assert_eq!(
            unwrap.claim_with(CLAIM_TYPE, &nonce(&n), 0).err(),
            Some(NTE_NOT_SUPPORTED)
        );
        return;
    }
    let blob = unwrap.claim_with(CLAIM_TYPE, &nonce(&n), 0).expect("claim");
    let (report_flags, cose_key) = host_verify(&blob, &n);
    assert_ne!(
        report_flags & CAN_UNWRAP,
        0,
        "unwrap capability {report_flags:#x}"
    );
    assert_eq!(
        cose_rsa_modulus(&cose_key),
        blob_modulus(&unwrap.export("RSAPUBLICBLOB").expect("public"))
    );
    unwrap
        .verify_claim_with(CLAIM_TYPE, &nonce(&n), &blob, 0)
        .expect("VerifyClaim");
    // Claim type 0 is the AziHSM-compatible alias.
    let alias = unwrap.claim_with(0, &nonce(&n), 0).expect("alias");
    unwrap
        .verify_claim_with(0, &nonce(&n), &alias, 0)
        .expect("alias verifies");
}

pub fn claims_bind_nonce_subject_and_chain(_f: &Fixture) {
    let p = Provider::open();
    let key = p.generate("ECDSA_P384", None, 0).expect("key");
    let other = p.generate("ECDSA_P384", None, 0).expect("other");
    let n = bytes(128, 1);
    let blob = key.claim_with(CLAIM_TYPE, &nonce(&n), 0).expect("claim");
    key.verify_claim_with(CLAIM_TYPE, &nonce(&n), &blob, 0)
        .expect("verifies");
    // A remote verifier holds only the public key.
    let public = p
        .import(
            "ECCPUBLICBLOB",
            &key.export("ECCPUBLICBLOB").expect("blob"),
            None,
            0,
        )
        .expect("public import");
    public
        .verify_claim_with(CLAIM_TYPE, &nonce(&n), &blob, 0)
        .expect("public subject verifies");
    let refused = |subject: &Key<'_>, params: &[(u32, Vec<u8>)], blob: &[u8]| {
        subject.verify_claim_with(CLAIM_TYPE, params, blob, 0).err()
    };
    let mut stale = n.clone();
    stale[0] ^= 1;
    assert_eq!(
        refused(&key, &nonce(&stale), &blob),
        Some(NTE_BAD_SIGNATURE),
        "nonce"
    );
    assert_eq!(
        refused(&key, &nonce(&n[..64]), &blob),
        Some(NTE_BAD_SIGNATURE),
        "short nonce"
    );
    assert_eq!(
        refused(&other, &nonce(&n), &blob),
        Some(NTE_BAD_SIGNATURE),
        "subject"
    );
    // Tampering with the signed report or the chain is detected.
    let (report, chain) = split(&blob);
    for i in [10, report.len() / 2, report.len() - 1] {
        let mut bad = report.to_vec();
        bad[i] ^= 0x40;
        assert!(
            refused(&key, &nonce(&n), &join(&bad, chain)).is_some(),
            "report byte {i}"
        );
    }
    let pem = std::str::from_utf8(chain).expect("PEM text");
    let end = "-----END CERTIFICATE-----";
    let leaf_only = &pem[..pem.find(end).expect("certificate") + end.len()];
    if leaf_only.len() < pem.trim_end().len() {
        assert!(
            refused(&key, &nonce(&n), &join(report, leaf_only.as_bytes())).is_some(),
            "a chain without its root"
        );
    }
    let mut bad_chain = chain.to_vec();
    let mid = bad_chain.len() / 2;
    bad_chain[mid] = if bad_chain[mid] == b'A' { b'B' } else { b'A' };
    assert!(
        refused(&key, &nonce(&n), &join(report, &bad_chain)).is_some(),
        "chain byte"
    );
    assert_eq!(
        refused(&key, &nonce(&n), &blob[..blob.len() - 1]),
        Some(NTE_BAD_DATA),
        "truncated"
    );
    assert_eq!(refused(&key, &nonce(&n), b"TSCL"), Some(NTE_BAD_DATA));
}

pub fn claim_parameters_are_validated(_f: &Fixture) {
    let p = Provider::open();
    let key = p.generate("ECDSA_P256", None, 0).expect("key");
    let n = bytes(16, 2);
    for (params, expected) in [
        (vec![], NTE_INVALID_PARAMETER),
        (nonce(&[]), NTE_INVALID_PARAMETER),
        (nonce(&[1; 129]), NTE_INVALID_PARAMETER),
        ([nonce(&n), nonce(&n)].concat(), NTE_INVALID_PARAMETER),
        (
            vec![(NCRYPTBUFFER_PKCS_KEY_NAME, wbytes("x"))],
            NTE_INVALID_PARAMETER,
        ),
    ] {
        assert_eq!(
            key.claim_with(CLAIM_TYPE, &params, 0).err(),
            Some(expected),
            "{params:?}"
        );
    }
    assert!(
        key.claim_with(CLAIM_TYPE, &nonce(&[9; 128]), 0).is_ok(),
        "128-byte nonce"
    );
    assert_eq!(
        key.claim_with(1, &nonce(&n), 0).err(),
        Some(NTE_NOT_SUPPORTED),
        "claim type"
    );
    assert_eq!(
        key.claim_with(CLAIM_TYPE, &nonce(&n), 0x1).err(),
        Some(NTE_BAD_FLAGS)
    );
    // Only keys with an HSM private half are attested.
    let aes = import_secret(&p, "AES", &[7; 32], 0);
    assert_eq!(
        aes.claim_with(CLAIM_TYPE, &nonce(&n), 0).err(),
        Some(NTE_NOT_SUPPORTED)
    );
    let public = p
        .import(
            "ECCPUBLICBLOB",
            &key.export("ECCPUBLICBLOB").expect("blob"),
            None,
            0,
        )
        .expect("public import");
    assert_eq!(
        public.claim_with(CLAIM_TYPE, &nonce(&n), 0).err(),
        Some(NTE_NOT_SUPPORTED)
    );
    let pending = p.create("ECDSA_P256", None, 0).expect("pending");
    assert_eq!(
        pending.claim_with(CLAIM_TYPE, &nonce(&n), 0).err(),
        Some(NTE_BAD_KEY_STATE)
    );
    let blob = key.claim_with(CLAIM_TYPE, &nonce(&n), 0).expect("claim");
    assert_eq!(
        aes.verify_claim_with(CLAIM_TYPE, &nonce(&n), &blob, 0)
            .err(),
        Some(NTE_NOT_SUPPORTED)
    );
    // The authority is implicit, and VerifyClaim returns no output.
    let none = NCRYPT_KEY_HANDLE::default();
    let params = nonce(&n);
    let mut len = 0u32;
    with_params(&params, |desc| {
        assert_eq!(
            call!(CreateClaim(
                p.h,
                key.h,
                key.h,
                CLAIM_TYPE,
                desc,
                std::ptr::null_mut(),
                0,
                &mut len,
                0
            )),
            Err(NTE_INVALID_PARAMETER),
            "authority key"
        );
        // The size query bounds the claim; short buffers are refused.
        call!(CreateClaim(
            p.h,
            key.h,
            none,
            CLAIM_TYPE,
            desc,
            std::ptr::null_mut(),
            0,
            &mut len,
            0
        ))
        .expect("size query");
        assert!(
            len as usize >= blob.len(),
            "size query {len} < claim {}",
            blob.len()
        );
        let mut small = vec![0u8; 64];
        let mut needed = 0u32;
        assert_eq!(
            call!(CreateClaim(
                p.h,
                key.h,
                none,
                CLAIM_TYPE,
                desc,
                small.as_mut_ptr(),
                small.len() as u32,
                &mut needed,
                0
            )),
            Err(NTE_BUFFER_TOO_SMALL)
        );
        assert!(needed as usize > small.len());
        let mut output = BCryptBufferDesc::default();
        assert_eq!(
            call!(VerifyClaim(
                p.h,
                key.h,
                none,
                CLAIM_TYPE,
                desc,
                blob.as_ptr(),
                blob.len() as u32,
                &mut output,
                0
            )),
            Err(NTE_INVALID_PARAMETER),
            "output descriptor"
        );
    });
}
