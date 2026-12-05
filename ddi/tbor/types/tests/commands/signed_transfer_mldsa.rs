// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Real ML-DSA PID fixtures shared by the SD and DARC command regressions.

use tsra_ddi_tbor_test_harness::x509_fixture::csr_public_key;
use tsra_ddi_tbor_test_harness::x509_fixture::AnchorKey;
use tsra_ddi_tbor_test_harness::x509_fixture::AnyPotaFixture;
use tsra_ddi_tbor_test_harness::*;
use tsra_ddi_tbor_types::tbor_int::U16;
use tsra_ddi_tbor_types::*;

use super::key_report::mldsa_pid_pub_key;
use super::part_init::mach_seed;
use super::sd_create_remote_backup::backing_test_policy;
use super::sd_create_remote_backup::sd_oob_items;
use super::sd_create_remote_backup::SdOob;
use super::sd_create_remote_backup::SdOut;

pub(crate) const KEMS: [u8; 3] = [
    TRANSFER_KEM_P384,
    TRANSFER_KEM_MLKEM1024,
    TRANSFER_KEM_MLKEM1024_P384,
];

pub(crate) struct Fixture {
    pub ctx: TestCtx,
    pub session: SessionHandshake,
    pub policy: Vec<u8>,
    pub pota: AnyPotaFixture,
    pub chain: Vec<Vec<u8>>,
    pub local_mk_backup: Vec<u8>,
    pid_public: Vec<u8>,
}

pub(crate) struct Items(pub Vec<Vec<u8>>);

impl Items {
    pub fn new() -> Self {
        Self(sd_oob_items())
    }

    pub fn chain(&mut self, chain: &[Vec<u8>]) -> Vec<CertDescriptor> {
        chain
            .iter()
            .map(|der| {
                let report = self.report(der);
                CertDescriptor {
                    index: report.index,
                    length: report.length,
                }
            })
            .collect()
    }

    pub fn report(&mut self, bytes: &[u8]) -> ReportDescriptor {
        let descriptor = ReportDescriptor {
            index: self.0.len().try_into().expect("OOB index"),
            length: U16::new(bytes.len().try_into().expect("OOB length")),
        };
        self.0.push(bytes.to_vec());
        descriptor
    }

    pub fn oob(&self) -> Vec<&[u8]> {
        self.0.iter().map(Vec::as_slice).collect()
    }
}

impl Fixture {
    pub fn new() -> Self {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let info = ctx.tbor(&TborPartInfoReq::new()).expect("PartInfo");
        let pota = AnyPotaFixture::new(AnchorKey::mldsa87(&[7; 32]));
        let mut policy = backing_test_policy(&info.pid, &info.pid_pub_key, &[0; 96], &[0; 96])
            .with_pta_alg(POLICY_PTA_ALG_MLDSA87)
            .with_flags(PolicyFlags::new().with_allow_peer_cloning(true).into())
            .with_data(pota.spki_thumbprint());
        policy.sata_spki_thumbprint = pota.spki_thumbprint();
        policy.pota_spki_thumbprint = pota.spki_thumbprint();
        let policy = policy.encode();
        let init = ctx
            .part_init(&session, &mach_seed(), &policy)
            .expect("ML-DSA PartInit");
        let pta = pota.chain_for(csr_public_key(&init.pta_csr));
        let finalized = ctx
            .part_final(&session, &policy, &[], &pta.der_items())
            .expect("ML-DSA PartFinal");
        let leaf = ctx
            .get_cert(2, CERT_BANK_MLDSA, 0)
            .expect("ML-DSA PID leaf");
        let pid_public = mldsa_pid_pub_key(&ctx);
        Self {
            ctx,
            session,
            policy,
            pota,
            chain: vec![pta.root_der, pta.pta_der, leaf],
            local_mk_backup: finalized.local_mk_backup,
            pid_public,
        }
    }

    pub fn sealing_key(&self, kem: u8) -> (Vec<u8>, Vec<u8>) {
        super::sd_create_remote_backup::kem_sealing_key_and_report(
            &self.ctx,
            self.session.session_id,
            kem,
        )
    }

    pub fn create_remote(&self, report: &[u8]) -> SdOut<TborSdCreateRemoteBackupResp> {
        let mut items = Items::new();
        let chain = items.chain(&self.chain);
        let report = items.report(report);
        let request = TborSdCreateRemoteBackupReq {
            session_id: self.session.session_id,
            policy: self.policy.clone(),
            receiver_cert_chain: chain.clone(),
            receiver_mfgr_cert_chain: chain.clone(),
            receiver_owner_cert_chain: chain.clone(),
            receiver_part_owner_cert_chain: chain,
            receiver_key_report: vec![report],
            receiver_report: report,
        };
        let out = self
            .ctx
            .sd_oob(&request, &items.oob())
            .expect("ML-DSA CreateRemote");
        self.verify_signature(&out.report);
        out
    }

    pub fn create_peer(
        &self,
        report: &[u8],
        local_backup: [u8; MASKED_SD_LEN],
    ) -> SdOut<TborSdCreatePeerBackupResp> {
        let mut items = Items::new();
        let chain = items.chain(&self.chain);
        let report = items.report(report);
        let request = TborSdCreatePeerBackupReq {
            session_id: self.session.session_id,
            policy: self.policy.clone(),
            dst_mfgr_cert_chain: chain.clone(),
            dst_owner_cert_chain: chain.clone(),
            dst_part_owner_cert_chain: chain,
            dst_report: report,
            pok_local_backup: local_backup,
        };
        let out = self
            .ctx
            .sd_oob(&request, &items.oob())
            .expect("ML-DSA CreatePeer");
        self.verify_signature(&out.report);
        out
    }

    pub fn reboot(self) -> Self {
        let Self {
            ctx,
            policy,
            pota,
            chain,
            local_mk_backup,
            pid_public,
            ..
        } = self;
        drop(ctx);
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let init = ctx
            .part_init(&session, &mach_seed(), &policy)
            .expect("restore PartInit");
        let pta = pota.chain_for(csr_public_key(&init.pta_csr));
        ctx.part_final(&session, &policy, &local_mk_backup, &pta.der_items())
            .expect("restore PartLocalMK");
        Self {
            ctx,
            session,
            policy,
            pota,
            chain,
            local_mk_backup,
            pid_public,
        }
    }

    pub fn pid_spki(&self) -> Vec<u8> {
        tsra_ddi_tbor_test_harness::x509_fixture::spki_for(&self.pid_public)
    }

    pub fn restore_remote(&self, masked: Vec<u8>, report: &[u8], previous: [u8; SD_MK_BACKUP_LEN]) {
        let mut items = Items::new();
        let chain = items.chain(&self.chain);
        let src_remote_backup = items.report(report);
        let request = TborSdRestoreRemoteBackupReq {
            session_id: self.session.session_id,
            policy: self.policy.clone(),
            masked_sealing_key: masked,
            sender_pid_pub_key: self.pid_spki(),
            sender_mfgr_cert_chain: chain.clone(),
            sender_owner_cert_chain: chain.clone(),
            sender_part_owner_cert_chain: chain,
            src_remote_backup,
            prev_sd_mk_backup: previous,
        };
        *items
            .0
            .last_mut()
            .expect("backup")
            .last_mut()
            .expect("signature") ^= 1;
        self.ctx
            .expect_sd_reject(&request, &items.oob(), TborStatus::InvalidArg);
        *items
            .0
            .last_mut()
            .expect("backup")
            .last_mut()
            .expect("signature") ^= 1;
        let restored = self
            .ctx
            .sd_oob(&request, &items.oob())
            .expect("ML-DSA RestoreRemote");
        assert_eq!(restored.pok_local_backup.len(), MASKED_SD_LEN);
        assert!(restored.pok_local_backup.iter().any(|byte| *byte != 0));
    }

    pub fn verify_signature(&self, report: &[u8]) {
        use tsra_crypto::ImportableKey;
        use tsra_crypto::MlDsaAlgo;
        use tsra_crypto::MlDsaPublicKey;
        use tsra_crypto::VerifyOp;

        let mut decoder = minicbor::Decoder::new(report);
        assert_eq!(
            decoder.tag().expect("Sign1 tag"),
            minicbor::data::Tag::Unassigned(18)
        );
        assert_eq!(decoder.array().expect("Sign1"), Some(4));
        let protected = decoder.bytes().expect("protected");
        decoder.skip().expect("unprotected");
        let payload = decoder.bytes().expect("payload");
        let signature = decoder.bytes().expect("signature");
        assert_eq!(signature.len(), 4627);
        let label: &[u8] = match payload[10] {
            1 => b"TSRA-Darc-v1",
            2 => b"TSRA-SdBackup-v1",
            _ => panic!("transfer kind"),
        };
        let mut external_aad = [0; 32];
        external_aad[..label.len()].copy_from_slice(label);
        let mut structure = minicbor::Encoder::new(Vec::new());
        structure
            .array(4)
            .expect("Sig_structure")
            .str("Signature1")
            .expect("context")
            .bytes(protected)
            .expect("protected")
            .bytes(&external_aad)
            .expect("external AAD")
            .bytes(payload)
            .expect("payload");
        let public = MlDsaPublicKey::from_bytes(&self.pid_public).expect("PID key");
        assert!(MlDsaAlgo::new(&[])
            .expect("ML-DSA engine")
            .verify(&public, &structure.into_writer(), signature)
            .expect("verify signature"));
    }
}
