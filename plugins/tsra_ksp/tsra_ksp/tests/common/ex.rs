// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! EX (API 1.1+) provisioning of the simulator, as a Crypto Officer would
//! do it out of band, followed by rotation of the Crypto User PSK the
//! provider uses. Ported from the SDK fixture `sd_provision.rs`.

use tsra_api::*;
use tsra_crypto::EccCurve;
use tsra_crypto::EccKeyOp;
use tsra_crypto::EccPrivateKey;
use tsra_crypto::EcdsaAlgo;
use tsra_crypto::HashAlgo;
use tsra_crypto::HashOp;
use tsra_crypto::SignOp;
use tsra_crypto::x509_builder::cert_builder;
use tsra_crypto::x509_builder::cert_builder::CN_LEN;
use tsra_crypto::x509_builder::cert_builder::IntermediateCertParams;
use tsra_crypto::x509_builder::cert_builder::RootCertParams;
use tsra_crypto::x509_builder::cert_builder::SN_LEN;
use tsra_crypto::x509_builder::root_cert;
use tsra_ksp::testing::TestEx;

const SEC1_PUB_LEN: usize = 97;
const RAW_PUB_LEN: usize = 96;
const NOT_BEFORE: &[u8; 15] = b"20250101000000Z";
const NOT_AFTER: &[u8; 15] = b"20350101000000Z";
const ROOT_CN: &str = "TSRA POTA Root CA";
const ROOT_SN: &str = "POTAROOT1";
const PTA_SUBJECT_CN_PREFIX: &str = "Tessera Integrated HSM PTA";
const PTAID_LABEL: &[u8] = b"TSRA-PTAID-v1";
const PTAID_LEN: usize = 16;
const PTA_SUBJECT_DER_LEN: usize = 13 + 64;
const PTA_SUBJECT_DER_PREFIX: [u8; 13] = [
    0x30, 0x4b, 0x31, 0x49, 0x30, 0x47, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x40,
];
const POLICY_INFO: [u8; POLICY_INFO_MAX_LEN] = [0xAB; POLICY_INFO_MAX_LEN];

/// Crypto Officer PSK after rotation (test value).
pub const CO_PSK: [u8; PSK_LEN] = [0xC0; PSK_LEN];
/// Crypto User PSK after rotation (test value), used by the provider.
pub const CU_PSK: [u8; PSK_LEN] = [0x5A; PSK_LEN];

pub struct CaKey {
    private_key: EccPrivateKey,
    pub_sec1: [u8; SEC1_PUB_LEN],
}

impl CaKey {
    pub fn generate() -> Self {
        let private_key = EccPrivateKey::from_curve(EccCurve::P384).expect("P-384 key");
        let (x, y) = private_key.coord_vec().expect("coords");
        let mut pub_sec1 = [0u8; SEC1_PUB_LEN];
        pub_sec1[0] = 0x04;
        pub_sec1[1..49].copy_from_slice(&x);
        pub_sec1[49..97].copy_from_slice(&y);
        Self {
            private_key,
            pub_sec1,
        }
    }

    pub fn raw_pub(&self) -> [u8; RAW_PUB_LEN] {
        self.pub_sec1[1..].try_into().expect("raw pub")
    }

    fn sign(&self, tbs: &[u8]) -> ([u8; 48], [u8; 48]) {
        let mut algo = EcdsaAlgo::new(HashAlgo::sha384());
        let mut sig = [0u8; 96];
        algo.sign(&self.private_key, tbs, Some(&mut sig))
            .expect("sign");
        let mut r = [0u8; 48];
        let mut s = [0u8; 48];
        r.copy_from_slice(&sig[..48]);
        s.copy_from_slice(&sig[48..]);
        (r, s)
    }
}

fn sha1_ski(sec1: &[u8; SEC1_PUB_LEN]) -> [u8; 20] {
    let mut out = [0u8; 20];
    HashAlgo::sha1().hash(sec1, Some(&mut out)).expect("sha1");
    out
}

fn serial(tag: u8) -> [u8; 20] {
    let mut s = [0u8; 20];
    s[0] = tag & 0x7F;
    for (i, b) in s.iter_mut().enumerate().skip(1) {
        *b = tag.wrapping_add(i as u8);
    }
    s
}

fn pad_cn(cn: &str) -> [u8; CN_LEN] {
    let mut out = [b' '; CN_LEN];
    out[..cn.len()].copy_from_slice(cn.as_bytes());
    out
}

fn pad_sn(sn: &str) -> [u8; SN_LEN] {
    let mut out = [b'0'; SN_LEN];
    out[..sn.len()].copy_from_slice(sn.as_bytes());
    out
}

pub fn build_root(ca: &CaKey) -> Vec<u8> {
    let params = RootCertParams {
        public_key: &ca.pub_sec1,
        serial_number: &serial(1),
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        subject_cn: ROOT_CN,
        subject_sn: ROOT_SN,
        subject_key_id: &sha1_ski(&ca.pub_sec1),
    };
    let mut tbs = root_cert::TBS_TEMPLATE;
    let cn = pad_cn(params.subject_cn);
    let sn = pad_sn(params.subject_sn);
    tbs[root_cert::PUBLIC_KEY_OFFSET..root_cert::PUBLIC_KEY_OFFSET + 97]
        .copy_from_slice(params.public_key);
    tbs[root_cert::SERIAL_NUMBER_OFFSET..root_cert::SERIAL_NUMBER_OFFSET + 20]
        .copy_from_slice(params.serial_number);
    tbs[root_cert::NOT_BEFORE_OFFSET..root_cert::NOT_BEFORE_OFFSET + 15]
        .copy_from_slice(params.not_before);
    tbs[root_cert::NOT_AFTER_OFFSET..root_cert::NOT_AFTER_OFFSET + 15]
        .copy_from_slice(params.not_after);
    tbs[root_cert::ISSUER_CN_OFFSET..root_cert::ISSUER_CN_OFFSET + CN_LEN].copy_from_slice(&cn);
    tbs[root_cert::SUBJECT_CN_OFFSET..root_cert::SUBJECT_CN_OFFSET + CN_LEN].copy_from_slice(&cn);
    tbs[root_cert::ISSUER_SN_OFFSET..root_cert::ISSUER_SN_OFFSET + SN_LEN].copy_from_slice(&sn);
    tbs[root_cert::SUBJECT_SN_OFFSET..root_cert::SUBJECT_SN_OFFSET + SN_LEN].copy_from_slice(&sn);
    tbs[root_cert::SUBJECT_KEY_ID_OFFSET..root_cert::SUBJECT_KEY_ID_OFFSET + 20]
        .copy_from_slice(params.subject_key_id);
    let (r, s) = ca.sign(&tbs);
    let mut out = vec![0u8; 1024];
    let len = cert_builder::build_root_cert(&params, &r, &s, &mut out).expect("root cert");
    out.truncate(len);
    out
}

fn pta_subject_der(sec1_pub: &[u8; SEC1_PUB_LEN]) -> [u8; PTA_SUBJECT_DER_LEN] {
    let mut input = Vec::with_capacity(PTAID_LABEL.len() + SEC1_PUB_LEN);
    input.extend_from_slice(PTAID_LABEL);
    input.extend_from_slice(sec1_pub);
    let mut digest = [0u8; 48];
    HashAlgo::sha384()
        .hash(&input, Some(&mut digest))
        .expect("sha384");
    let mut cn = [b' '; 64];
    cn[..PTA_SUBJECT_CN_PREFIX.len()].copy_from_slice(PTA_SUBJECT_CN_PREFIX.as_bytes());
    let hex = b"0123456789abcdef";
    let base = PTA_SUBJECT_CN_PREFIX.len() + 1;
    for (i, byte) in digest[..PTAID_LEN].iter().enumerate() {
        cn[base + 2 * i] = hex[usize::from(byte >> 4)];
        cn[base + 2 * i + 1] = hex[usize::from(byte & 0x0f)];
    }
    let mut der = [0u8; PTA_SUBJECT_DER_LEN];
    der[..PTA_SUBJECT_DER_PREFIX.len()].copy_from_slice(&PTA_SUBJECT_DER_PREFIX);
    der[PTA_SUBJECT_DER_PREFIX.len()..].copy_from_slice(&cn);
    der
}

pub fn build_pta_intermediate(pta_pub_sec1: &[u8; SEC1_PUB_LEN], issuer: &CaKey) -> Vec<u8> {
    let params = IntermediateCertParams {
        public_key: pta_pub_sec1,
        serial_number: &serial(2),
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        subject_cn: "",
        subject_sn: "",
        issuer_cn: ROOT_CN,
        issuer_sn: ROOT_SN,
        subject_key_id: &sha1_ski(pta_pub_sec1),
        authority_key_id: &sha1_ski(&issuer.pub_sec1),
        path_len: 0,
    };
    let subject = pta_subject_der(pta_pub_sec1);
    let mut tbs = [0u8; 1024];
    let tbs_len =
        cert_builder::intermediate_cert_tbs_with_subject_name(&params, &subject, &mut tbs)
            .expect("PTA subject");
    let (r, s) = issuer.sign(&tbs[..tbs_len]);
    let mut out = vec![0u8; 1024];
    let len = cert_builder::assemble_cert(&tbs[..tbs_len], &r, &s, &mut out).expect("PTA cert");
    out.truncate(len);
    out
}

fn der_tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = der[0];
    let len_octet = der[1];
    let (len, header) = if len_octet & 0x80 == 0 {
        (usize::from(len_octet), 2)
    } else {
        let n = usize::from(len_octet & 0x7F);
        let mut len = 0usize;
        for &b in &der[2..2 + n] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + n)
    };
    (tag, &der[header..header + len], &der[header + len..])
}

pub fn pta_pub_from_csr(csr: &[u8]) -> [u8; SEC1_PUB_LEN] {
    let (_, cr, _) = der_tlv(csr);
    let (_, cri, _) = der_tlv(cr);
    let (_, _version, after_version) = der_tlv(cri);
    let (_, _subject, after_subject) = der_tlv(after_version);
    let (_, spki, _) = der_tlv(after_subject);
    let (_, _algorithm, after_algorithm) = der_tlv(spki);
    let (_, bit_string, _) = der_tlv(after_algorithm);
    bit_string[1..].try_into().expect("SEC1 point")
}

pub fn part_policy(pota_raw: &[u8; RAW_PUB_LEN]) -> Vec<u8> {
    let mut sata = [0u8; RAW_PUB_LEN];
    for (i, b) in sata.iter_mut().enumerate() {
        *b = (0x20u8.wrapping_add(i as u8)) | 0x80;
    }
    PartPolicyBuilder::new()
        .pota_key(PolicyKeyFormat::EccP384, pota_raw)
        .sata_key(PolicyKeyFormat::EccP384, &sata)
        .info(&POLICY_INFO)
        .build()
        .expect("partition policy")
}

fn mach_seed() -> [u8; MACH_SEED_LEN] {
    let mut v = [0u8; MACH_SEED_LEN];
    for (i, b) in v.iter_mut().enumerate() {
        *b = 0x40 + i as u8;
    }
    v
}

/// Test-only enrollment: trust the root the simulator advertises. A real
/// deployment pins this value independently of the device.
fn root_spki_sha384(part: &HsmPartition) -> [u8; 48] {
    use x509::X509Certificate;
    use x509::X509CertificateOp;
    let pem = part.cert_chain(0).expect("certificate chain");
    let certs = X509Certificate::from_pem_stack(pem.as_bytes()).expect("certificates");
    let spki = certs
        .last()
        .expect("root")
        .subject_public_key_info_der()
        .expect("root SPKI");
    tsra_crypto::Hasher::hash_vec(&mut HashAlgo::sha384(), spki)
        .expect("hash")
        .try_into()
        .expect("SHA-384")
}

/// Provisions the simulator partition as a Crypto Officer, rotates the
/// Crypto User PSK, and returns the provider's EX settings.
pub fn provision_crypto_user() -> TestEx {
    // Provisioning and PSK rotation are not undone by the tests.
    assert!(
        ddi_sock_server::autostarted(),
        "only the in-process simulator is provisioned"
    );
    let info = HsmPartitionManager::partition_info_list()
        .into_iter()
        .next()
        .expect("simulator partition");
    provision(&info)
}

/// Provisions `info`'s factory-fresh EX partition as a Crypto Officer would
/// out of band, under a test owner whose POTA key is discarded afterwards,
/// and rotates the Crypto User PSK. Trusts the root the partition
/// advertises (test-only enrollment). Callers gate who may change a
/// partition: the simulator fixture, or an explicitly allowed hardware run.
pub fn provision(info: &HsmPartitionInfo) -> TestEx {
    let rev = info.api_rev_range.expect("api rev range").max();
    let part = HsmPartitionManager::open_partition(&info.path, rev).expect("open partition");
    let root = root_spki_sha384(&part);

    // Crypto Officer: rotate the default PSK, then initialize and finalize.
    let bootstrap = part
        .open_session_ex(
            rev,
            &root,
            HsmSessionPsk::new(HsmPskId::CO),
            HsmSessionSuite::EcdhP384,
        )
        .expect("bootstrap CO session");
    bootstrap.change_psk(&CO_PSK).expect("rotate CO PSK");
    drop(bootstrap);
    let co = part
        .open_session_ex(
            rev,
            &root,
            HsmSessionPsk::with_psk(HsmPskId::CO, &CO_PSK),
            HsmSessionSuite::EcdhP384,
        )
        .expect("CO session");
    let pota = CaKey::generate();
    let policy = part_policy(&pota.raw_pub());
    let init = co
        .part_init_ex(&policy, &mach_seed())
        .expect("part_init_ex");
    let pta = build_pta_intermediate(&pta_pub_from_csr(&init.pta_csr), &pota);
    let root_der = build_root(&pota);
    let chain = [HsmCert { cert: &root_der }, HsmCert { cert: &pta }];
    co.part_final_ex(&policy, &chain, None)
        .expect("part_final_ex");
    drop(co);

    // Crypto User: rotate the default PSK the provider will present.
    let cu = part
        .open_session_ex(
            rev,
            &root,
            HsmSessionPsk::new(HsmPskId::CU),
            HsmSessionSuite::EcdhP384,
        )
        .expect("bootstrap CU session");
    cu.change_psk(&CU_PSK).expect("rotate CU PSK");
    drop(cu);

    TestEx {
        root_spki_sha384: root,
        psk: CU_PSK,
        psk_file: None,
        crypto_officer: false,
    }
}
