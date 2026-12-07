// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Native firmware update, PF only: Get Log Page (0x02, the firmware slot
//! information log only), Firmware Commit (0x10), Firmware Image Download
//! (0x11) and the vendor Prepare (0xC0), Capabilities (0xC1) and Status
//! (0xC2).
//!
//! The security processor (SP) owns the update. This core checks the
//! command, copies its data between host memory and the firmware-update
//! buffer it shares with the SP, and forwards the command (IPC Firmware
//! Update). A Commit the SP is still programming is polled until it ends.
//! The SP's status and detail code (DW0) complete the command unchanged.

use tsra_fw_admin_pal_traits::*;

use super::CmdResult;
use super::Issuer;
use super::opc;
use crate::Admin;

/// Longest the SP may take to answer a request, the wait for the channel
/// included. Prepare erases the staging area first (up to 10 s).
const SP_FW_TIMEOUT_MS: u32 = 30_000;

/// Interval between polls of a Commit the SP is still programming.
const COMMIT_POLL_MS: u32 = 250;

/// Longest a Commit may take. The host gives a firmware command 125 s.
const COMMIT_LIMIT_MS: u64 = 120_000;

/// Largest NVMe status (15 bits).
const MAX_STATUS: u32 = 0x7FFF;

/// Get Log Page CDW10 of the firmware slot information log: LID 3 with
/// NUMDL 0x7F (512 bytes).
const SLOT_LOG_CDW10: u32 = 0x007F_0003;
const SLOT_LOG_SIZE: u32 = 512;

/// Size of the Capabilities and Status reports.
const INFO_SIZE: u32 = 64;

/// Commit action 1 (activate at the next reset) for slot 0 (the
/// controller's choice) or slot 1.
const COMMIT_CA1_ANY_SLOT: u32 = 8;
const COMMIT_CA1_SLOT1: u32 = 9;

/// Prepare data is a flags word followed by an optional authorization token.
const PREPARE_FLAGS_SIZE: u32 = 4;

/// Data must fit in the one host page PRP1 addresses.
const PAGE_SIZE: u32 = 4096;

const DWORD_SIZE: u32 = 4;

/// Direction of a command's data.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    None,
    FromHost,
    ToHost,
}

/// The data a checked command moves.
#[derive(Clone, Copy)]
struct Xfer {
    dir: Dir,
    len: u32,
}

/// Checks a firmware command from a PF (`pf`) or a VF. The first check that
/// fails gives the status.
fn check(pf: bool, sqe: &AdminSqe) -> Result<Xfer, AdminStatus> {
    let w = &sqe.0;
    // FUSE and PSDT, NSID, CDW2 to CDW5, PRP2 and CDW12 to CDW15.
    let reserved = (w[0] >> 8) & 0xFF != 0
        || w[1..6].iter().any(|&v| v != 0)
        || w[8..10].iter().any(|&v| v != 0)
        || w[12..16].iter().any(|&v| v != 0);
    if !pf || reserved {
        return Err(AdminStatus::INVALID_FIELD);
    }
    let (cdw10, cdw11) = (sqe.cdw(10), sqe.cdw(11));
    let xfer = match sqe.opcode() {
        // NUMD (zero-based dwords) and OFST (dwords).
        opc::FW_DOWNLOAD if cdw10 < PAGE_SIZE / DWORD_SIZE && cdw11 <= u32::MAX / DWORD_SIZE => {
            Xfer {
                dir: Dir::FromHost,
                len: (cdw10 + 1) * DWORD_SIZE,
            }
        }
        // The image size and the data length.
        opc::FW_PREPARE if cdw10 > 0 && (PREPARE_FLAGS_SIZE..=PAGE_SIZE).contains(&cdw11) => Xfer {
            dir: Dir::FromHost,
            len: cdw11,
        },
        opc::FW_COMMIT if matches!(cdw10, COMMIT_CA1_ANY_SLOT | COMMIT_CA1_SLOT1) && cdw11 == 0 => {
            Xfer {
                dir: Dir::None,
                len: 0,
            }
        }
        opc::GET_LOG_PAGE if cdw10 == SLOT_LOG_CDW10 && cdw11 == 0 => Xfer {
            dir: Dir::ToHost,
            len: SLOT_LOG_SIZE,
        },
        opc::FW_CAPS | opc::FW_STATUS if cdw10 == 0 && cdw11 == 0 => Xfer {
            dir: Dir::ToHost,
            len: INFO_SIZE,
        },
        _ => return Err(AdminStatus::INVALID_FIELD),
    };
    let prp1 = sqe.prp1();
    let len = u64::from(xfer.len);
    let prp1_ok = if xfer.len == 0 {
        prp1 == 0
    } else {
        prp1 != 0
            && prp1.is_multiple_of(u64::from(DWORD_SIZE))
            && prp1 % u64::from(PAGE_SIZE) + len <= u64::from(PAGE_SIZE)
            && prp1.checked_add(len).is_some()
    };
    if !prp1_ok {
        return Err(AdminStatus::INVALID_FIELD);
    }
    Ok(xfer)
}

impl<P: AdminPal> Admin<P> {
    /// A native firmware-update command (see the module documentation).
    ///
    /// Copies to and from host memory run under the PF's lock, as
    /// Identify's does; the exchanges with the SP run without it.
    pub(super) async fn cmd_fw_update(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        let xfer = check(issuer.pfn.is_pf(), sqe)?;
        if self.pal.sp_fw_update_pending() {
            warn!(self, "fw: SP still holds the buffer", sqe.opcode());
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        let f = issuer.pfn;
        if xfer.dir == Dir::FromHost {
            let _guard = self.lock_for(f, issuer).await?;
            let copied = self
                .pal
                .dma_from_host_to_fw(f, sqe.prp1(), xfer.len as usize);
            if copied.await.is_err() {
                return Err(AdminStatus::DATA_TRANSFER_ERROR);
            }
        }
        let request = FwUpdateRequest {
            opcode: sqe.opcode(),
            cdw10: sqe.cdw(10),
            cdw11: sqe.cdw(11),
            len: xfer.len,
        };
        let reply = self.fw_forward(issuer, &request).await?;
        if reply.status != 0 {
            return Ok(AdminCompletion {
                dw0: reply.dw0,
                status: AdminStatus(reply.status as u16),
            });
        }
        if xfer.dir == Dir::ToHost {
            let _guard = self.lock_for(f, issuer).await?;
            let copied = self.pal.dma_fw_to_host(f, sqe.prp1(), xfer.len as usize);
            if copied.await.is_err() {
                return Err(AdminStatus::DATA_TRANSFER_ERROR);
            }
        }
        Ok(AdminCompletion::ok(reply.dw0))
    }

    /// Forwards `request` to the SP and returns its answer; a Commit is
    /// polled until the SP ends it.
    async fn fw_forward(
        &self,
        issuer: Issuer,
        request: &FwUpdateRequest,
    ) -> Result<FwUpdateReply, AdminStatus> {
        let start = self.pal.now_ms();
        let mut reply = self.fw_send(request).await?;
        if request.opcode == opc::FW_COMMIT {
            let poll = FwUpdateRequest {
                opcode: FW_UPDATE_POLL,
                cdw10: 0,
                cdw11: 0,
                len: 0,
            };
            while reply.status == FW_UPDATE_PENDING {
                if self.pal.now_ms().saturating_sub(start) >= COMMIT_LIMIT_MS {
                    warn!(self, "fw: commit did not end");
                    return Err(AdminStatus::INTERNAL_ERROR);
                }
                // The channel is free between polls.
                self.pal.sleep_ms(COMMIT_POLL_MS).await;
                // A disabled or reset controller gets no completion.
                if !self.issuer_current(issuer) {
                    return Err(AdminStatus::INTERNAL_ERROR);
                }
                reply = self.fw_send(&poll).await?;
            }
        }
        // Pending is a Commit's only, and statuses have 15 bits.
        if reply.status > MAX_STATUS {
            warn!(self, "fw: SP status", request.opcode, reply.status);
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        Ok(reply)
    }

    /// One exchange with the SP.
    async fn fw_send(&self, request: &FwUpdateRequest) -> Result<FwUpdateReply, AdminStatus> {
        match self.pal.sp_fw_update(request, SP_FW_TIMEOUT_MS).await {
            Ok(reply) => Ok(reply),
            Err(_) => {
                warn!(self, "fw: SP request failed", request.opcode);
                Err(AdminStatus::INTERNAL_ERROR)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::opc::*;
    use super::*;

    fn sqe(opcode: u8, prp1: u64, cdw10: u32, cdw11: u32) -> AdminSqe {
        let mut w = [0u32; 16];
        w[0] = u32::from(opcode) | 7 << 16;
        w[6] = prp1 as u32;
        w[7] = (prp1 >> 32) as u32;
        w[10] = cdw10;
        w[11] = cdw11;
        AdminSqe(w)
    }

    /// The data length of the command from the PF, if it passes the checks.
    fn pf(opcode: u8, prp1: u64, cdw10: u32, cdw11: u32) -> Option<u32> {
        check(true, &sqe(opcode, prp1, cdw10, cdw11))
            .ok()
            .map(|x| x.len)
    }

    #[test]
    fn vf_is_refused() {
        assert!(check(false, &sqe(FW_CAPS, 0x1000, 0, 0)).is_err());
    }

    #[test]
    fn download_counts_dwords_from_zero_and_bounds_the_offset() {
        assert_eq!(pf(FW_DOWNLOAD, 0x1000, 1023, 0), Some(4096));
        assert_eq!(pf(FW_DOWNLOAD, 0x1000, 0, 0), Some(4));
        assert_eq!(pf(FW_DOWNLOAD, 0x1000, 1024, 0), None);
        let last = u32::MAX / DWORD_SIZE;
        assert_eq!(pf(FW_DOWNLOAD, 0x1000, 0, last), Some(4));
        assert_eq!(pf(FW_DOWNLOAD, 0x1000, 0, last + 1), None);
    }

    #[test]
    fn prepare_takes_flags_and_an_optional_token() {
        assert_eq!(pf(FW_PREPARE, 0x1000, 9, 4), Some(4));
        assert_eq!(pf(FW_PREPARE, 0x1000, 9, 4096), Some(4096));
        assert_eq!(pf(FW_PREPARE, 0x1000, 9, 3), None);
        assert_eq!(pf(FW_PREPARE, 0x1000, 0, 4), None);
    }

    #[test]
    fn commit_is_reset_based_and_has_no_data() {
        assert_eq!(pf(FW_COMMIT, 0, 9, 0), Some(0));
        assert_eq!(pf(FW_COMMIT, 0, 8, 0), Some(0));
        assert_eq!(pf(FW_COMMIT, 0, 25, 0), None);
        assert_eq!(pf(FW_COMMIT, 0x1000, 9, 0), None);
    }

    #[test]
    fn reports_take_exact_fields() {
        assert_eq!(pf(GET_LOG_PAGE, 0x1000, SLOT_LOG_CDW10, 0), Some(512));
        assert_eq!(pf(GET_LOG_PAGE, 0x1000, 0x007F_0002, 0), None);
        assert_eq!(pf(FW_STATUS, 0x1000, 0, 0), Some(64));
        assert_eq!(pf(FW_CAPS, 0x1000, 1, 0), None);
    }

    #[test]
    fn data_must_fit_one_aligned_host_page() {
        assert_eq!(pf(FW_DOWNLOAD, 0x1FFC, 0, 0), Some(4));
        assert_eq!(pf(FW_DOWNLOAD, 0x1FFC, 1, 0), None);
        assert_eq!(pf(FW_DOWNLOAD, 0x1002, 0, 0), None);
        assert_eq!(pf(FW_DOWNLOAD, 0, 0, 0), None);
        assert_eq!(pf(FW_DOWNLOAD, u64::MAX - 3, 0, 0), None);
    }

    #[test]
    fn reserved_fields_must_be_zero() {
        for word in [1, 2, 3, 4, 5, 8, 9, 12, 13, 14, 15] {
            let mut s = sqe(FW_CAPS, 0x1000, 0, 0);
            s.0[word] = 1;
            assert!(check(true, &s).is_err(), "dword {word}");
        }
        let mut s = sqe(FW_CAPS, 0x1000, 0, 0);
        s.0[0] |= 0x40 << 8;
        assert!(check(true, &s).is_err());
    }
}
