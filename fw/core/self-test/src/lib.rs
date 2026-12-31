// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Platform-independent cryptographic algorithm self-tests (CAST).
//!
//! Holds the known-answer vectors, the negative self-test IDs and the
//! known-answer tests, so every platform executes the same test logic. Most
//! tests run through the generic PAL crypto traits; the XTS and PKA tests
//! take the primitive from the platform as a closure, so a platform can run
//! them on a specific engine. Each test stages its operands in DMA memory
//! from the caller's IO slot, runs the operation and compares the result
//! against the vector.
//! [`schedule`] fixes the order in which the tests run; platforms own the
//! timing, the IO slot and the failure handling.
//!
//! A test called with `negative = true` corrupts one byte of its result so
//! that the comparison fails. The platform decides whether negative
//! self-tests are allowed and must pass `false` in production builds.

#![no_std]

mod aes;
pub mod ids;
mod kdf;
mod pka;
pub mod schedule;
pub mod vectors;

pub use aes::run_aes_cbc;
pub use aes::run_aes_ecb;
pub use aes::run_aes_gcm;
pub use aes::run_aes_kwp;
pub use aes::run_aes_xts;
pub use kdf::run_hkdf;
pub use kdf::run_kbkdf;
pub use pka::run_ecdh;
pub use pka::run_ecdsa;
pub use pka::run_rsa_mod_exp;
pub use pka::run_rsa_mod_exp_crt;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;

/// Corrupts one public KAT result when `negative` selects it for validation.
///
/// Flips the low bit of the first byte when `negative` is set. Returns
/// [`HsmError::InternalError`] for `negative` with an empty `out`.
pub fn corrupt_kat_output(out: &mut HsmDmaBuf, negative: bool) -> HsmResult<()> {
    if negative {
        *out.first_mut().ok_or(HsmError::InternalError)? ^= 1;
    }
    Ok(())
}
