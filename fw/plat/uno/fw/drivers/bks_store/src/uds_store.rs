// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::UDS_SEED_LEN;
use tsra_fw_uno_reg_soc::io_gsram::HSM_SEED_TABLE_COUNT;
use tsra_fw_uno_reg_soc::io_gsram::HSM_SEED_TABLE_OFFSET;
use tsra_fw_uno_reg_soc::io_gsram::HSM_SEED_TABLE_STRIDE;
use tsra_fw_uno_reg_soc::io_gsram::IO_GSRAM_BASE;

const _: () = assert!(HSM_SEED_TABLE_STRIDE as usize == UDS_SEED_LEN);
const _: () = assert!(HSM_SEED_TABLE_COUNT == 2);

/// Device-rooted UDS seed published by the SP before releasing the HSM.
///
/// The SP must republish the table on boot and keep the HSM stopped if that
/// fails. The zero check detects a cleared entry, not stale or forged material.
pub struct UdsStore;

impl UdsStore {
    /// Read entry 0 of the HSM seed table, or reject an unpopulated entry.
    pub fn uds() -> HsmResult<&'static [u8]> {
        let base = (IO_GSRAM_BASE + HSM_SEED_TABLE_OFFSET) as usize;
        // SAFETY: The SP publishes this read-only SRAM before releasing the
        // HSM. Entry 0 is the UDS; its width is checked against the memory map.
        let seed = unsafe { &*(base as *const [u8; UDS_SEED_LEN]) };
        Self::validate(seed)
    }

    fn validate(seed: &[u8; UDS_SEED_LEN]) -> HsmResult<&[u8]> {
        if seed.iter().all(|&b| b == 0) {
            Err(HsmError::SeedNotFound)
        } else {
            Ok(seed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cleared_uds_without_a_fallback() {
        assert_eq!(
            UdsStore::validate(&[0; UDS_SEED_LEN]),
            Err(HsmError::SeedNotFound)
        );
    }

    #[test]
    fn consumes_the_full_device_seed() {
        let mut seed = [0; UDS_SEED_LEN];
        seed[UDS_SEED_LEN - 1] = 1;
        assert_eq!(UdsStore::validate(&seed).expect("populated UDS"), &seed);
    }
}
