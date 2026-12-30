// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Negative self-test IDs.
//!
//! A negative self-test ID selects one known-answer test to fail. The IDs are
//! shared by the Admin and HSM firmware and the host test tooling, so their
//! values are fixed. Which core runs each test is platform policy.

use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;

/// Value that selects no self-test.
pub const NO_NEGATIVE_SELF_TEST: u32 = u32::MAX;

/// Number of PKA engines with their own IDs (four tests each).
pub const PKA_ID_ENGINES: u8 = 16;

/// First PKA ID; engine `e` owns IDs `PKA_FIRST_ID + 4 * e ..= +3`.
const PKA_FIRST_ID: u32 = 9;

/// Self-test a negative self-test ID selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegativeSelfTest {
    /// AES-256-XTS (IDs 0 and 1).
    AesXts,
    /// AES-256-GCM (IDs 2 to 4).
    AesGcm,
    /// AES-256-CBC (ID 5).
    AesCbc,
    /// Admin AES-ECB (ID 6).
    AdminAesEcb,
    /// Admin AES key unwrap with padding (ID 7).
    AdminAesKwp,
    /// RNG health test (ID 8).
    Rng,
    /// ECDH P-384 on PKA engine `n`.
    Ecdh(u8),
    /// ECDSA P-384 sign on PKA engine `n`.
    Ecdsa(u8),
    /// RSA-2048 mod-exp on PKA engine `n`.
    RsaModExp(u8),
    /// RSA-2048 CRT mod-exp on PKA engine `n`.
    RsaModExpCrt(u8),
    /// HKDF-SHA256 (ID 73).
    Hkdf,
    /// KBKDF counter-mode HMAC-SHA512 (ID 74).
    Kbkdf,
    /// HSM AES-ECB (ID 75).
    AesEcb,
    /// HSM AES key wrap with padding (ID 76).
    AesKwp,
}

impl NegativeSelfTest {
    /// Decodes a negative self-test ID.
    ///
    /// Returns [`HsmError::InvalidArg`] for an unassigned ID, including
    /// [`NO_NEGATIVE_SELF_TEST`].
    pub fn from_id(id: u32) -> HsmResult<Self> {
        Ok(match id {
            0 | 1 => Self::AesXts,
            2..=4 => Self::AesGcm,
            5 => Self::AesCbc,
            6 => Self::AdminAesEcb,
            7 => Self::AdminAesKwp,
            8 => Self::Rng,
            9..=72 => {
                let n = id - PKA_FIRST_ID;
                let engine = (n / 4) as u8;
                match n % 4 {
                    0 => Self::Ecdh(engine),
                    1 => Self::Ecdsa(engine),
                    2 => Self::RsaModExp(engine),
                    _ => Self::RsaModExpCrt(engine),
                }
            }
            73 => Self::Hkdf,
            74 => Self::Kbkdf,
            75 => Self::AesEcb,
            76 => Self::AesKwp,
            _ => return Err(HsmError::InvalidArg),
        })
    }

    /// Returns the ID that selects this test.
    ///
    /// A test selected by several IDs returns the lowest of them. Returns
    /// [`HsmError::InvalidArg`] for a PKA engine without an ID.
    pub fn id(self) -> HsmResult<u32> {
        let pka = |engine: u8, slot: u32| {
            if engine >= PKA_ID_ENGINES {
                return Err(HsmError::InvalidArg);
            }
            Ok(PKA_FIRST_ID + 4 * u32::from(engine) + slot)
        };
        Ok(match self {
            Self::AesXts => 0,
            Self::AesGcm => 2,
            Self::AesCbc => 5,
            Self::AdminAesEcb => 6,
            Self::AdminAesKwp => 7,
            Self::Rng => 8,
            Self::Ecdh(n) => pka(n, 0)?,
            Self::Ecdsa(n) => pka(n, 1)?,
            Self::RsaModExp(n) => pka(n, 2)?,
            Self::RsaModExpCrt(n) => pka(n, 3)?,
            Self::Hkdf => 73,
            Self::Kbkdf => 74,
            Self::AesEcb => 75,
            Self::AesKwp => 76,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip() {
        for id in 0..=76u32 {
            let lowest = match id {
                1 => 0,
                3 | 4 => 2,
                _ => id,
            };
            assert_eq!(
                NegativeSelfTest::from_id(id).and_then(NegativeSelfTest::id),
                Ok(lowest),
                "id {id}"
            );
        }
        assert_eq!(NegativeSelfTest::from_id(77), Err(HsmError::InvalidArg));
        assert_eq!(
            NegativeSelfTest::from_id(NO_NEGATIVE_SELF_TEST),
            Err(HsmError::InvalidArg)
        );
        assert_eq!(
            NegativeSelfTest::from_id(72),
            Ok(NegativeSelfTest::RsaModExpCrt(15))
        );
        assert_eq!(NegativeSelfTest::Ecdh(16).id(), Err(HsmError::InvalidArg));
    }
}
