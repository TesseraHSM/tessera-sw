// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Identify (0x06).
//!
//! Every Identify returns the controller data structure below, whatever the
//! CNS value; hosts ask for the controller structure (CNS 1).

use tsra_fw_admin_pal_traits::*;

use super::CmdResult;
use super::Issuer;
use crate::Admin;

/// Size of the controller data structure.
pub(crate) const IDENTIFY_SIZE: usize = 102;

/// PCI vendor id (and subsystem vendor id).
const VENDOR_ID: u16 = 0x1414;

/// Maximum data transfer size, as a power of two of the minimum page size.
const MDTS: u8 = 13;

/// HSM queue entry sizes: 64-byte submission, 16-byte completion entries
/// (minimum and maximum, as powers of two).
const HSM_SQES: u8 = 0x66;
const HSM_CQES: u8 = 0x44;

/// Fast-path queue entry sizes: 128-byte submission, 64-byte completion.
const FP_SQES: u8 = 0x77;
const FP_CQES: u8 = 0x66;

/// Maximum outstanding commands per HSM and fast-path queue.
const HSM_MAXCMD: u16 = 2;
const FP_MAXCMD: u16 = 4;

/// Specification version 1.4.0.
const VERSION: u32 = 0x0001_0400;

/// Controller type: IO controller.
const CNTRLTYPE: u8 = 1;

/// Builds the controller data structure of `f`.
pub(crate) fn identify_data(f: Pfn, id: &Identity) -> [u8; IDENTIFY_SIZE] {
    let mut d = [0u8; IDENTIFY_SIZE];
    d[0..2].copy_from_slice(&VENDOR_ID.to_le_bytes());
    d[2..4].copy_from_slice(&VENDOR_ID.to_le_bytes());
    d[4..36].copy_from_slice(&id.soc_id);
    d[36..68].copy_from_slice(&id.fw_version);
    d[72] = MDTS;
    d[74..76].copy_from_slice(&f.cntrl_id().to_le_bytes());
    d[77] = HSM_SQES;
    d[78] = HSM_CQES;
    d[80..82].copy_from_slice(&HSM_MAXCMD.to_le_bytes());
    d[82] = MDTS;
    d[83] = FP_SQES;
    d[84] = FP_CQES;
    d[86..88].copy_from_slice(&FP_MAXCMD.to_le_bytes());
    d[88..96].copy_from_slice(&id.svn);
    d[96..100].copy_from_slice(&VERSION.to_le_bytes());
    d[100] = CNTRLTYPE;
    d
}

impl<P: AdminPal> Admin<P> {
    /// Identify (0x06): copies the controller data structure to PRP1.
    ///
    /// The copy runs under the function's lock, so that it is over before
    /// the function is disabled or reset (and the host reuses the buffer).
    pub(super) async fn cmd_identify(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        let f = issuer.pfn;
        let data = identify_data(f, &self.pal.identity());
        let _guard = self.lock_for(f, issuer).await?;
        if self.pal.dma_to_host(f, sqe.prp1(), &data).await.is_err() {
            return Err(AdminStatus::DATA_TRANSFER_ERROR);
        }
        Ok(AdminCompletion::ok(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_host_view() {
        let id = Identity {
            fw_version: [b'F'; 32],
            soc_id: [b'S'; 32],
            svn: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let vf2 = Pfn::vf(2).expect("valid VF");
        let d = identify_data(vf2, &id);
        assert_eq!(&d[0..4], &[0x14, 0x14, 0x14, 0x14]);
        assert_eq!(d[4], b'S');
        assert_eq!(d[36], b'F');
        assert_eq!(&d[74..76], &[3, 0]);
        // The host requires these entry sizes (low nibbles 6/4/7/6).
        assert_eq!(
            (d[77] & 0xF, d[78] & 0xF, d[83] & 0xF, d[84] & 0xF),
            (6, 4, 7, 6)
        );
        assert_eq!(&d[88..96], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&d[96..100], &[0x00, 0x04, 0x01, 0x00]);
        assert_eq!((d[100], d[101]), (1, 0));
    }
}
