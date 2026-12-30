// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Periodic cryptographic self-tests of the std PAL.
//!
//! Runs the shared `tsra_fw_core_self_test` known-answer tests in the
//! shared [`Schedule`] order. The std PAL has one PKA engine and runs the
//! bulk tests on its AES driver, so every test of the list runs once per
//! cycle.
//!
//! The PKA closures stage each vector in the std operand layouts and
//! convert between the platform operand order
//! ([`HsmCryptoOrder::BYTE_ORDER`]) and the little-endian form the shared
//! tests expect:
//!
//! - RSA private keys are the big-endian non-CRT blob `n ‖ e ‖ p ‖ q`, so
//!   the CRT vector also runs through the non-CRT key built from its
//!   factors.
//! - ECC private keys are big-endian scalars.
//! - ECDSA runs through the PAL sign and verify calls that host ECDSA
//!   commands use, the same on every OS. The PAL always generates the
//!   signing nonce, so the test checks the vector signature with
//!   `ecc_verify` and signs and verifies with a generated nonce, instead of
//!   comparing a fixed-nonce signature (see [`run_ecdsa`]).
//! - The RNG test is a health check of the PAL random source (OpenSSL
//!   `RAND_bytes`): two draws of [`RNG_HEALTH_LEN`] bytes must both be
//!   non-zero and must differ. It reads the same source as host IO without
//!   reseeding it, so host IO keeps running during the test.

use std::time::Duration;

use tsra_fw_core_self_test as kat;
use tsra_fw_core_self_test::schedule::Schedule;
pub use tsra_fw_core_self_test::schedule::SelfTestKind;
use tsra_fw_core_self_test::vectors::ECDH_384_KAT;
use tsra_fw_core_self_test::vectors::ECDSA_384_SIGN_KAT;
use tsra_fw_core_self_test::vectors::RSA_2K_CRT_KAT;
use tsra_fw_core_self_test::vectors::RSA_2K_MOD_EXP_KAT;
use tsra_fw_hsm_pal_traits::*;
use zeroize::Zeroize;

use crate::HsmPartId;
use crate::StdHsmIo;
use crate::StdHsmPal;

/// RSA-2048 modulus size in bytes.
const RSA_2K_LEN: usize = 256;

/// RSA-2048 prime factor size in bytes.
const RSA_2K_HALF: usize = RSA_2K_LEN / 2;

/// Length of the big-endian public exponent in the std RSA key blob.
const RSA_EXP_LEN: usize = 4;

/// NIST P-384 field element size in bytes.
const P384_FIELD_LEN: usize = 48;

/// Size in bytes of each draw in the RNG health check.
const RNG_HEALTH_LEN: usize = 32;

impl StdHsmPal {
    /// Order of the std self-tests: one PKA engine, bulk tests included.
    pub const SELF_TEST_SCHEDULE: Schedule = Schedule {
        engines: 1,
        bulk: true,
    };

    /// Runs the self-test at position `index` of
    /// [`SELF_TEST_SCHEDULE`](Self::SELF_TEST_SCHEDULE).
    ///
    /// Each test runs on a transient admin IO backed by a buffer-pool
    /// slot, which waits for a free slot when host IO holds all of them.
    /// The slot is freed, and its memory zeroed, when the test finishes or
    /// the future is dropped.
    ///
    /// # Returns
    ///
    /// - `Ok(())` — the test passed.
    /// - `Err(HsmError::InvalidArg)` — `index` is outside the schedule.
    /// - `Err(HsmError::SelfTestKatMismatch)` — a result differed from its
    ///   known answer.
    /// - `Err(HsmError)` — any error surfaced by the PAL.
    pub async fn run_self_test(&self, index: usize) -> HsmResult<()> {
        let test = Self::SELF_TEST_SCHEDULE
            .test(index)
            .ok_or(HsmError::InvalidArg)?;
        // Declared before `io`, so `io` is dropped first.
        let slot = SlotGuard {
            pal: self,
            slot: self.iic.pool().alloc().await,
        };
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let io = StdHsmIo::admin(HsmPartId::from(0u8), slot.slot, tx);
        run_test(self, &io, test.kind).await
    }

    /// Waits for `duration` on the tokio runtime. Dropping the future
    /// cancels the wait. Returns [`HsmError::InternalError`] when the
    /// runtime cannot run the timer.
    pub async fn sleep(&self, duration: Duration) -> HsmResult<()> {
        self.pool
            .sleep(duration)
            .await
            .map_err(|_| HsmError::InternalError)
    }
}

/// Frees a self-test buffer-pool slot when dropped.
struct SlotGuard<'a> {
    pal: &'a StdHsmPal,
    slot: u16,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.pal.iic.free(self.slot);
    }
}

/// Runs one self-test of kind `kind` on `io`.
async fn run_test(pal: &StdHsmPal, io: &StdHsmIo, kind: SelfTestKind) -> HsmResult<()> {
    match kind {
        SelfTestKind::AesCbc => kat::run_aes_cbc(pal, io, false).await,
        SelfTestKind::AesEcb => kat::run_aes_ecb(pal, io, false).await,
        SelfTestKind::AesKwp => kat::run_aes_kwp(pal, io, false).await,
        SelfTestKind::Hkdf => kat::run_hkdf(pal, io, false).await,
        SelfTestKind::Kbkdf => kat::run_kbkdf(pal, io, false).await,
        SelfTestKind::AesGcm => kat::run_aes_gcm(pal, io, false).await,
        SelfTestKind::AesXts => run_aes_xts(pal, io, false).await,
        SelfTestKind::RsaModExp => run_rsa_mod_exp(pal, io, false).await,
        SelfTestKind::RsaModExpCrt => run_rsa_mod_exp_crt(pal, io, false).await,
        SelfTestKind::Ecdh => run_ecdh(pal, io, false).await,
        SelfTestKind::Ecdsa => run_ecdsa(pal, io, false).await,
        SelfTestKind::Rng => run_rng(pal, io, false),
    }
}

/// Checks the PAL random source with two [`RNG_HEALTH_LEN`]-byte draws.
///
/// # Returns
///
/// - `Ok(())` — both draws are non-zero and they differ.
/// - `Err(HsmError::SelfTestKatMismatch)` — a draw is all zero or the two
///   draws are equal.
/// - `Err(HsmError)` — a draw failed.
///
/// `_induce_failure` is ignored: std has no negative RNG self-test.
fn run_rng(pal: &StdHsmPal, io: &StdHsmIo, _induce_failure: bool) -> HsmResult<()> {
    let mut first = [0u8; RNG_HEALTH_LEN];
    let mut second = [0u8; RNG_HEALTH_LEN];
    let result = rng_health_check(pal, io, &mut first, &mut second);
    first.zeroize();
    second.zeroize();
    result
}

/// Fills `first` and `second` from the PAL random source and checks them.
fn rng_health_check(
    pal: &StdHsmPal,
    io: &StdHsmIo,
    first: &mut [u8],
    second: &mut [u8],
) -> HsmResult<()> {
    pal.rng_fill_bytes(io, first)?;
    pal.rng_fill_bytes(io, second)?;
    rng_draws_healthy(first, second)
        .then_some(())
        .ok_or(HsmError::SelfTestKatMismatch)
}

/// Whether two RNG draws are both non-zero and differ.
fn rng_draws_healthy(first: &[u8], second: &[u8]) -> bool {
    let non_zero = |draw: &[u8]| draw.iter().any(|&b| b != 0);
    non_zero(first) && non_zero(second) && first != second
}

/// Copies `src` into `dst`, reversing it when `order` is big-endian.
///
/// Converts a little-endian vector value into operand order, and an
/// operand-order result back into little-endian.
fn copy_in_order(order: HsmByteOrder, src: &[u8], dst: &mut [u8]) {
    if order.is_be() {
        copy_reversed(src, dst);
    } else {
        dst.copy_from_slice(src);
    }
}

/// Copies `src` into `dst` in reverse byte order.
fn copy_reversed(src: &[u8], dst: &mut [u8]) {
    for (d, &s) in dst.iter_mut().zip(src.iter().rev()) {
        *d = s;
    }
}

/// Runs the shared AES-256-XTS KAT on the std AES driver, one data unit
/// per call. `induce_failure` corrupts the result; only tests set it.
pub(crate) async fn run_aes_xts(
    pal: &StdHsmPal,
    io: &StdHsmIo,
    induce_failure: bool,
) -> HsmResult<()> {
    kat::run_aes_xts(
        pal,
        io,
        induce_failure,
        async |op, key1, key2, tweak, src, dst| {
            let mut t = [0u8; 16];
            t.get_mut(..tweak.len())
                .ok_or(HsmError::InvalidArg)?
                .copy_from_slice(tweak);
            dst.copy_from_slice(src);
            pal.aes
                .xts_crypt(
                    key1,
                    key2,
                    matches!(op, HsmAesOp::Encrypt),
                    t,
                    src.len(),
                    dst,
                )
                .await
        },
    )
    .await
}

/// RSA-2048 private-key operation of a vector, little-endian.
struct RsaInput<'a> {
    /// Modulus `n`.
    n: &'a [u8],
    /// Public exponent `e`.
    e: u32,
    /// Larger prime factor `p`.
    p: &'a [u8],
    /// Smaller prime factor `q`.
    q: &'a [u8],
    /// Ciphertext `c`.
    c: &'a [u8],
}

/// Computes `c^d mod n` with the std RSA private-key operation.
///
/// Stages the big-endian key `n ‖ e ‖ p ‖ q` and `c` in operand order.
/// Writes the result into `out` little-endian and zeroes the staged key.
async fn rsa_mod_exp(
    pal: &StdHsmPal,
    io: &StdHsmIo,
    v: &RsaInput<'_>,
    out: &mut HsmDmaBuf,
) -> HsmResult<()> {
    let order = StdHsmPal::BYTE_ORDER;
    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let key = scope.dma_alloc(2 * RSA_2K_LEN + RSA_EXP_LEN)?;
        {
            let (key_n, rest) = key.split_at_mut(RSA_2K_LEN);
            let (key_e, rest) = rest.split_at_mut(RSA_EXP_LEN);
            let (key_p, key_q) = rest.split_at_mut(RSA_2K_HALF);
            copy_reversed(v.n, key_n);
            key_e.copy_from_slice(&v.e.to_be_bytes());
            copy_reversed(v.p, key_p);
            copy_reversed(v.q, key_q);
        }
        let input = scope.dma_alloc(RSA_2K_LEN)?;
        copy_in_order(order, v.c, input);
        let result = scope.dma_alloc_zeroed(RSA_2K_LEN)?;
        let status = pal
            .mod_exp_priv(
                io,
                HsmRsaKey::Rsa2048Priv,
                &*key,
                &*input,
                Some(&mut *result),
            )
            .await;
        key.zeroize();
        status?;
        copy_in_order(order, result, out);
        Ok(())
    })
    .await
}

/// Runs the shared RSA-2048 mod-exp KAT with the std RSA operation.
/// `induce_failure` corrupts the result; only tests set it.
pub(crate) async fn run_rsa_mod_exp(
    pal: &StdHsmPal,
    io: &StdHsmIo,
    induce_failure: bool,
) -> HsmResult<()> {
    let v = &RSA_2K_MOD_EXP_KAT;
    let input = RsaInput {
        n: v.n,
        e: v.e,
        p: v.p,
        q: v.q,
        c: v.c,
    };
    kat::run_rsa_mod_exp(pal, io, induce_failure, async |out| {
        rsa_mod_exp(pal, io, &input, out).await
    })
    .await
}

/// Runs the shared RSA-2048 CRT mod-exp KAT with the std RSA operation,
/// on the non-CRT key built from the vector's `n`, `p` and `q`.
/// `induce_failure` corrupts the result; only tests set it.
pub(crate) async fn run_rsa_mod_exp_crt(
    pal: &StdHsmPal,
    io: &StdHsmIo,
    induce_failure: bool,
) -> HsmResult<()> {
    let v = &RSA_2K_CRT_KAT;
    let input = RsaInput {
        n: v.param2.get(..RSA_2K_LEN).ok_or(HsmError::InternalError)?,
        e: v.e,
        p: v.param1.get(..RSA_2K_HALF).ok_or(HsmError::InternalError)?,
        q: v.param1
            .get(RSA_2K_HALF..2 * RSA_2K_HALF)
            .ok_or(HsmError::InternalError)?,
        c: v.c,
    };
    kat::run_rsa_mod_exp_crt(pal, io, induce_failure, async |out| {
        rsa_mod_exp(pal, io, &input, out).await
    })
    .await
}

/// Runs the shared ECDH P-384 KAT with the std ECDH operation.
///
/// Imports the big-endian scalar `d_iut` into the std vault form and
/// stages the peer point `x ‖ y` in operand order, each coordinate at the
/// start of its lane. `induce_failure` corrupts the result; only tests set
/// it.
pub(crate) async fn run_ecdh(
    pal: &StdHsmPal,
    io: &StdHsmIo,
    induce_failure: bool,
) -> HsmResult<()> {
    let v = &ECDH_384_KAT;
    let curve = HsmEccCurve::P384;
    let order = StdHsmPal::BYTE_ORDER;
    let lane = curve.wire_coord_len(StdHsmPal::ECC_COORD_PAD);
    kat::run_ecdh(pal, io, induce_failure, async |out| {
        pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
            let scalar = scope.dma_alloc(P384_FIELD_LEN)?;
            copy_reversed(v.d_iut, scalar);
            let vault = scope.dma_alloc(lane)?;
            let imported = pal.ecc_priv_to_vault(io, curve, &*scalar, Some(&mut *vault));
            scalar.zeroize();
            imported?;

            let peer = scope.dma_alloc_zeroed(2 * lane)?;
            let (x, y) = peer.split_at_mut(lane);
            copy_in_order(order, v.qcavs_x, &mut x[..P384_FIELD_LEN]);
            copy_in_order(order, v.qcavs_y, &mut y[..P384_FIELD_LEN]);

            let secret = scope.dma_alloc_zeroed(P384_FIELD_LEN)?;
            let derived = pal
                .ecdh_derive(io, curve, &*vault, &*peer, Some(&mut *secret))
                .await;
            vault.zeroize();
            derived?;
            copy_in_order(order, secret, out);
            secret.zeroize();
            Ok(())
        })
        .await
    })
    .await
}

/// Runs the ECDSA P-384 self-test with the PAL sign and verify calls.
///
/// Imports the private key of [`ECDSA_384_SIGN_KAT`] into the std vault
/// form and derives its public key with `ecc_pub_from_priv`. Over the
/// vector's SHA-256 digest:
///
/// 1. the vector signature `(r, s)` must verify, which also checks the
///    derived public key;
/// 2. the vector signature with one bit of `r` flipped must not verify;
/// 3. a signature made with a generated nonce must verify.
///
/// # Returns
///
/// - `Ok(())` — all three checks hold.
/// - `Err(HsmError::SelfTestKatMismatch)` — a check failed.
/// - `Err(HsmError)` — a PAL call or allocation failed.
///
/// `_induce_failure` is ignored: std has no negative ECDSA self-test.
async fn run_ecdsa(pal: &StdHsmPal, io: &StdHsmIo, _induce_failure: bool) -> HsmResult<()> {
    let v = &ECDSA_384_SIGN_KAT;
    let curve = HsmEccCurve::P384;
    let hash = HsmHashAlgo::Sha256;
    let order = StdHsmPal::BYTE_ORDER;
    let pad = StdHsmPal::ECC_COORD_PAD;
    let lane = curve.wire_coord_len(pad);
    let sig_len = curve.wire_sig_len(pad);
    let digest_len = hash.digest_len();
    let digest = v.digest.get(..digest_len).ok_or(HsmError::InternalError)?;
    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let scalar = scope.dma_alloc(P384_FIELD_LEN)?;
        copy_reversed(v.private_key, scalar);
        let vault = scope.dma_alloc(curve.wire_priv_key_len(pad))?;
        let imported = pal.ecc_priv_to_vault(io, curve, &*scalar, Some(&mut *vault));
        scalar.zeroize();
        imported?;

        let checked = async {
            let pub_key = scope.dma_alloc(curve.wire_pub_key_len(pad))?;
            pal.ecc_pub_from_priv(io, curve, &*vault, Some(&mut *pub_key))
                .await?;

            // `r ‖ s ‖ digest`, each value at the start of its lane.
            let verify_in = scope.dma_alloc_zeroed(curve.ecdsa_verify_input_len(hash, pad))?;
            let (sig, digest_lane) = verify_in.split_at_mut(sig_len);
            copy_in_order(order, digest, &mut digest_lane[..digest_len]);
            let (r, s) = sig.split_at_mut(lane);
            copy_in_order(order, v.r, &mut r[..P384_FIELD_LEN]);
            copy_in_order(order, v.s, &mut s[..P384_FIELD_LEN]);
            if !pal
                .ecc_verify(io, curve, hash, &*pub_key, &*verify_in)
                .await?
            {
                return Err(HsmError::SelfTestKatMismatch);
            }

            verify_in[0] ^= 1;
            if pal
                .ecc_verify(io, curve, hash, &*pub_key, &*verify_in)
                .await?
            {
                return Err(HsmError::SelfTestKatMismatch);
            }

            // `k ‖ digest`; the `k` lane is ignored with a generated nonce.
            let sign_in = scope.dma_alloc_zeroed(curve.ecdsa_sign_input_len(hash, pad))?;
            copy_in_order(order, digest, &mut sign_in[lane..lane + digest_len]);
            let signed = pal
                .ecc_sign(
                    io,
                    curve,
                    hash,
                    &*vault,
                    HsmEcdsaNonce::Generated,
                    sign_in,
                    Some(&mut verify_in[..sig_len]),
                )
                .await?;
            if signed != sig_len
                || !pal
                    .ecc_verify(io, curve, hash, &*pub_key, &*verify_in)
                    .await?
            {
                return Err(HsmError::SelfTestKatMismatch);
            }
            Ok(())
        }
        .await;
        vault.zeroize();
        checked
    })
    .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use core::future::Future;
    use core::task::Poll;

    use super::*;

    fn pal() -> StdHsmPal {
        let (_tx, rx) = async_channel::bounded(1);
        StdHsmPal::new(rx, tokio::runtime::Handle::current())
    }

    #[tokio::test]
    async fn every_scheduled_test_passes() {
        let pal = pal();
        let count = StdHsmPal::SELF_TEST_SCHEDULE.test_count();
        assert_eq!(count, 12);
        for index in 0..count {
            let kind = StdHsmPal::SELF_TEST_SCHEDULE.test(index).unwrap().kind;
            let result = pal.run_self_test(index).await;
            assert_eq!(result, Ok(()), "{kind:?}");
        }
    }

    #[test]
    fn rng_health_rejects_zero_and_repeated_draws() {
        let a = [0x5au8; RNG_HEALTH_LEN];
        let b = [0xa5u8; RNG_HEALTH_LEN];
        let zero = [0u8; RNG_HEALTH_LEN];
        assert!(rng_draws_healthy(&a, &b));
        assert!(!rng_draws_healthy(&a, &a));
        assert!(!rng_draws_healthy(&zero, &b));
        assert!(!rng_draws_healthy(&a, &zero));
    }

    #[tokio::test]
    async fn index_past_schedule_is_rejected() {
        let pal = pal();
        let count = StdHsmPal::SELF_TEST_SCHEDULE.test_count();
        assert_eq!(pal.run_self_test(count).await, Err(HsmError::InvalidArg));
    }

    #[tokio::test]
    async fn dropping_a_running_self_test_frees_its_slot() {
        let pal = pal();
        let pool = pal.iic.pool();
        let mut held = Vec::new();
        for _ in 1..crate::buf_pool::MAX_IO_SLOTS {
            held.push(pool.alloc().await);
        }

        // The test takes the last free slot and waits on the crypto worker.
        let mut test = Box::pin(pal.run_self_test(0));
        let first = core::future::poll_fn(|cx| Poll::Ready(test.as_mut().poll(cx))).await;
        assert!(first.is_pending());
        drop(test);

        let slot = tokio::time::timeout(Duration::from_secs(1), pool.alloc())
            .await
            .expect("slot of the dropped self-test was not freed");
        pool.free(slot);
        for slot in held {
            pool.free(slot);
        }
    }
}
