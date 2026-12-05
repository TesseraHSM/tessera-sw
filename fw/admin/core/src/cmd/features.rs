// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Get Features (0x0A) and Set Features (0x09).
//!
//! The queue counts are derived from the function's resources; Set Features
//! does not change them.

use tsra_fw_admin_pal_traits::*;

use super::CmdResult;
use crate::Admin;

/// Number of Queues: HSM submission/completion queues (0-based).
const FID_NUMBER_OF_QUEUES: u8 = 0x07;

/// Number of fast-path submission/completion queues (0-based).
const FID_FP_NUMBER_OF_QUEUES: u8 = 0xC1;

/// Firmware runtime capabilities (Get Features only).
const FID_RT_FW_CAPABILITIES: u8 = 0xC2;

/// Runtime capabilities: bit 0 = AES-GCM unaligned-data workaround.
const RT_FW_CAPABILITIES: u32 = 0x1;

impl<P: AdminPal> Admin<P> {
    /// Get Features (`get`) or Set Features.
    pub(super) fn cmd_features(&self, f: Pfn, sqe: &AdminSqe, get: bool) -> CmdResult {
        let res = u32::from(self.funcs.borrow().func(f).res_cnt);
        if res == 0 {
            return Err(AdminStatus::INVALID_FIELD);
        }
        let dw0 = match sqe.cdw(10) as u8 {
            FID_NUMBER_OF_QUEUES => ((res - 1) << 16) | (res - 1),
            FID_FP_NUMBER_OF_QUEUES => ((2 * res - 1) << 16) | (2 * res - 1),
            FID_RT_FW_CAPABILITIES if get => RT_FW_CAPABILITIES,
            _ => return Err(AdminStatus::INVALID_OPCODE),
        };
        Ok(AdminCompletion::ok(dw0))
    }
}
