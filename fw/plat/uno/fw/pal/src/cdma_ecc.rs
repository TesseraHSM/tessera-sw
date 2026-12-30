// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! FP → HSM CDMA key-vault ECC correction (`bulk_crypto` only).
//!
//! The bulk-crypto fast-path firmware owns the BCP (CDMA) and counts its
//! correctable key-vault ECC errors. Once they exceed its threshold, FP2 sends
//! `CdmaEccErr` over the FP→HSM PSRAM IPC ring and waits for the reply; without
//! one it times out and crash-dumps. The HSM reloads the key vault by writing
//! every word back, so the hardware stores each one again with fresh ECC.

#[cfg(feature = "tsra_test_hooks")]
use core::sync::atomic::AtomicU32;
#[cfg(feature = "tsra_test_hooks")]
use core::sync::atomic::Ordering;

use tsra_fw_uno_reg_soc::bcp::BCP_BASE;
use tsra_fw_uno_reg_soc::bcp::KEY_VAULT_OFFSET;
use tsra_fw_uno_trace::tracing::*;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::ipc::IPC_MESSAGE_LENGTH;
use crate::ipc::IpcMessageHeader;
use crate::ipc::IpcMessageOpCode;
use crate::ipc::IpcMessageStatusCode;

/// `CdmaEccErr` sub-opcode asking for the key-vault reload.
const SUB_OP_ECC_CORRECTION: u32 = 0x1;

/// Key-vault size in 32-bit words: 512 slots × 32 bytes.
const KEY_VAULT_WORDS: usize = 4096;

/// Key-vault reloads done since boot (test hooks only, as in the reference).
#[cfg(feature = "tsra_test_hooks")]
static RELOADS: AtomicU32 = AtomicU32::new(0);

/// Key-vault reloads done since boot; read by `CdmaEccErrIntrCount`.
#[cfg(feature = "tsra_test_hooks_cdma_ecc_err")]
pub(crate) fn reload_count() -> u32 {
    RELOADS.load(Ordering::Relaxed)
}

/// Handle one FP → HSM request in place, turning `msg` into its reply.
///
/// `CdmaEccErr` with the ECC-correction sub-opcode reloads the key vault and
/// replies `Success`; another sub-opcode replies `InvalidField`, and any other
/// opcode `MessageNotSupported`.
pub(crate) fn handle_request(msg: &mut [u32; IPC_MESSAGE_LENGTH]) {
    let header =
        IpcMessageHeader::read_from_bytes(msg[0].as_bytes()).unwrap_or(IpcMessageHeader::new());

    let status = match IpcMessageOpCode::try_from(header.msg_op() as u8) {
        Ok(IpcMessageOpCode::CdmaEccErr) if msg[1] & 0xFF == SUB_OP_ECC_CORRECTION => {
            reload_key_vault();
            error!(
                "cdma",
                tsra_fw_uno_drivers_bcp::BcpError::KEY_VAULT_ECC_RELOAD,
                "correctable ECC errors exceeded threshold, key vault reloaded"
            );
            IpcMessageStatusCode::Success
        }
        Ok(IpcMessageOpCode::CdmaEccErr) => IpcMessageStatusCode::InvalidField,
        _ => IpcMessageStatusCode::MessageNotSupported,
    };

    msg[0] = header
        .with_response(true)
        .with_status(status as u32)
        .into_bits();

    #[cfg(feature = "tsra_test_hooks")]
    if status == IpcMessageStatusCode::Success {
        RELOADS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Write every key-vault word back so the hardware re-encodes its ECC.
///
/// The FP waits for the reply while this runs, so no CDMA command uses the
/// vault concurrently.
#[allow(unsafe_code)]
fn reload_key_vault() {
    let base = (BCP_BASE + KEY_VAULT_OFFSET) as *mut u32;
    for i in 0..KEY_VAULT_WORDS {
        // SAFETY: the key vault is a fixed, word-aligned MMIO window of
        // `KEY_VAULT_WORDS` words in the BCP block, mapped for the device
        // lifetime. The register model marks it write-only for the driver,
        // but the hardware returns the stored word on read.
        unsafe {
            let word = base.add(i);
            word.write_volatile(word.read_volatile());
        }
    }
}
