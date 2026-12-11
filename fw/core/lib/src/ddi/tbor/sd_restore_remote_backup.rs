// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Remote restore: SATA does not authorize senders; SAPOTA identity is optional.

use tsra_fw_core_crypto_key_masking::aead::peek_metadata;
use tsra_fw_core_crypto_x509_chain::MLDSA87_SPKI_LEN;
use tsra_fw_core_evidence::IdentityRefs;
use tsra_fw_ddi_tbor_types::*;
use tsra_fw_hsm_pal_traits::*;
use tsra_fw_hsm_undo::UndoLog;

use super::masking_key_id_for_scope;
use super::part_final::verify_policy_hash;
use super::sd_backup;
use super::sd_transfer;
use super::validate_crypto_officer_active_session;
use crate::part_state;

pub(crate) async fn handle<'p, P: HsmPal>(
    pal: &'p P,
    io: &P::Io,
    cmd: &mut HsmCmdBuf<'_>,
    undo: &mut UndoLog<'p>,
) -> HsmResult<usize> {
    let mk_id = {
        let req = TborSdRestoreRemoteBackupReq::decode(cmd.request())?;
        validate_crypto_officer_active_session(
            pal,
            io,
            HsmSessId::from(u16::from(req.session_id())),
        )?;
        if part_state::part_state(pal, io)? != HsmPartState::Initialized {
            return Err(HsmError::InvalidArg);
        }
        if part_state::part_is_sd_initialized(pal, io)? {
            return Err(HsmError::SdAlreadyInitialized);
        }
        masking_key_id_for_scope(
            pal,
            io,
            peek_metadata(req.masked_sealing_key())?
                .usage_flags()
                .scope(),
        )?
    };
    // Only BKS3 and the previous SDMK backup outlive the request; the
    // refreshed backups are then written straight into their response slots.
    let bks3 = pal.dma_alloc(io, sd_backup::BKS3_LEN)?;
    // Unmasking, sender verification and decapsulation scratch is released
    // before re-provisioning.
    pal.alloc_scoped_async(io, async |scratch| {
        let req = TborSdRestoreRemoteBackupReq::decode(cmd.request())?;
        let hash = scratch.dma_alloc(48)?;
        verify_policy_hash(pal, io, req.policy(), hash).await?;
        let policy = super::policy::from_bytes(req.policy())?;
        let anchor = if policy.flags.require_trusted_sa_key() {
            Some(policy.sapota_spki_thumbprint.ok_or(HsmError::InvalidArg)?)
        } else {
            None
        };
        if anchor.is_none() && req.sender_pid_pub_key().len() == MLDSA87_SPKI_LEN {
            let blob = scratch.dma_alloc(req.masked_sealing_key().len())?;
            blob.copy_from_slice(req.masked_sealing_key());
            let descriptor = *req.src_remote_backup();
            let spki_len = req.sender_pid_pub_key().len();
            let spki_at = (req.sender_pid_pub_key().as_ptr() as usize)
                .checked_sub(cmd.request().as_ptr() as usize)
                .ok_or(HsmError::InternalError)?;
            let spki_end = spki_at
                .checked_add(spki_len)
                .ok_or(HsmError::InternalError)?;
            // All other request inputs needed for opening have been staged.
            // This field is no longer consumed after signature verification.
            return sd_transfer::unseal_backup_with_mldsa_spki(
                pal,
                io,
                scratch,
                mk_id,
                blob,
                &mut cmd.buffer_mut()[spki_at..spki_end],
                &descriptor,
                hash,
                bks3,
            )
            .await;
        }
        let ev = req.sender_evidence();
        let source = sd_transfer::BackupSource {
            masked_key: req.masked_sealing_key(),
            evidence: IdentityRefs {
                mfgr_chain: ev.mfgr_cert_chain(),
                owner_chain: ev.owner_cert_chain(),
                part_owner_chain: ev.part_owner_cert_chain(),
            },
            anchor,
            pid_public: Some(req.sender_pid_pub_key()),
            envelope: req.src_remote_backup(),
        };
        sd_transfer::unseal_backup(pal, io, scratch, mk_id, &source, hash, bks3).await?;
        Ok::<(), HsmError>(())
    })
    .await?;
    let previous = pal.dma_alloc(io, SD_MK_BACKUP_LEN)?;
    previous
        .copy_from_slice(TborSdRestoreRemoteBackupReq::decode(cmd.request())?.prev_sd_mk_backup());
    let len = cmd.encode_response(|buf| {
        Ok(
            TborSdRestoreRemoteBackupResp::encode_for_request(buf, 0, false)?
                .pok_local_backup_reserve(MASKED_SD_LEN)?
                .sd_mk_backup_reserve(SD_MK_BACKUP_LEN)?
                .finish()
                .as_bytes()
                .len(),
        )
    })?;
    let out = TborSdRestoreRemoteBackupResp::decode_mut(&mut cmd.buffer_mut()[..len])?;
    let (svn, owner) = sd_backup::platform_svn_owner(pal)?;
    pal.alloc_scoped_async(io, async |alloc| {
        sd_backup::reprovision_sd_from_bks3(
            pal,
            io,
            alloc,
            undo,
            svn,
            owner,
            bks3,
            previous,
            out.pok_local_backup,
            out.sd_mk_backup,
        )
        .await
    })
    .await?;
    Ok(len)
}
