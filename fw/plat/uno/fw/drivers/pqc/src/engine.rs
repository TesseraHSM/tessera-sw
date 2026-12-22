// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A claimed PQC engine, i.e. exclusive use of one FP core.

use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmHashAlgo;
use tsra_fw_hsm_pal_traits::HsmMlDsaMsgType;
use tsra_fw_hsm_pal_traits::HsmMlDsaPrivKey;
use tsra_fw_hsm_pal_traits::HsmMlDsaPrivKeyMut;
use tsra_fw_hsm_pal_traits::HsmMlDsaPubKey;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmVaultKeyKind;
use tsra_fw_uno_trace::tracing::*;

use crate::api::PqcDriver;
use crate::doorbell;
use crate::error::PqcError;
use crate::mailbox;
use crate::request::PqcOp;
use crate::types::EngineId;

/// Core status meaning "the crypto rejected the request"; for verify this
/// is an invalid signature rather than a fault.  Mirrors the FP side.
const STATUS_CRYPTO_FAILED: u32 = 4;

/// How many times to poll for a response before giving up.
const SUBMIT_POLL_ATTEMPTS: u32 = 40;

/// Wait between polls.  FP looks for work every 2 ms, so 40 attempts at
/// 5 ms leaves ample margin while bounding a dead core to 200 ms.
const SUBMIT_POLL_INTERVAL: embassy_time::Duration = embassy_time::Duration::from_millis(5);

/// How long to yield-poll the mailbox before falling back to
/// [`SUBMIT_POLL_INTERVAL`].
///
/// `Timer::after` cannot sleep for less than one embassy tick, and CP1 runs
/// `tick-hz-32` — so the shortest sleep available is 31.25 ms, against PQC
/// operations that complete in 3–9 ms. Sleeping first meant every request
/// paid a full tick it did not need.
///
/// Yielding instead re-checks the mailbox on each executor pass, which is
/// the pattern the platform already uses for every other peripheral
/// (`UnoHsmPal::run` is `loop { poll_once(); yield_now().await }`). Other
/// tasks still run between checks, so this is not a busy-wait that starves
/// the executor.
///
/// Expressed as a deadline rather than an iteration count so it does not
/// depend on how long one trip through the executor happens to take. The
/// window must cover the slowest operation — ML-DSA-87 signing runs to
/// ~175 ms because FIPS 204 rejection sampling retries until a candidate
/// passes the norm checks — queued behind another on the core's other
/// lane, or the tail of that distribution falls off a cliff onto the
/// 31.25 ms timer.
///
/// The timer fallback remains beyond this, bounding the total wait.
const SUBMIT_YIELD_WINDOW: embassy_time::Duration = embassy_time::Duration::from_millis(400);

/// Length of the compact ML-DSA private seed (`xi`).  Identical for every
/// parameter set, which is why the key kind has to travel with it.
pub const MLDSA_SEED_LEN: usize = 32;

/// Largest message a sign or verify stages in the operand slot: what it is
/// sized for alongside the largest key, context string and signature. A
/// pure message in the IO DMA heap is passed by address instead and has no
/// such limit.
pub const MLDSA_MSG_MAX: usize = 586;

/// Largest context string, the FIPS 204 limit.
pub const MLDSA_CTX_MAX: usize = 255;

/// Length of the ML-KEM seed pair `(d ‖ z)`.
///
/// Twice the ML-DSA seed, and carried in the mailbox's two 32-byte seed
/// fields rather than a wider one.
pub const MLKEM_SEED_LEN: usize = 64;

/// Largest message [`PqcEngine::shake`] accepts: the TBOR `Hash` message
/// cap, well inside the slot space before the SHAKE output.
pub const SHAKE_MSG_MAX: usize = 3072;

/// Largest SHAKE output: the rest of the slot after its output offset.
pub const SHAKE_OUT_MAX: usize = mailbox::SLOT_SIZE - mailbox::SLOT_SHAKE_OUT_OFFSET;

const _: () =
    assert!(SHAKE_MSG_MAX <= mailbox::SLOT_SHAKE_OUT_OFFSET - mailbox::SLOT_SHAKE_IN_OFFSET);

/// Validate the ML-DSA message type and operand lengths without an engine.
///
/// # Errors
/// * [`HsmError::InvalidArg`] — the input is malformed for `msg_type`.
/// * [`PqcError::INVALID_BUFFER_SIZE`] — the context is too long, or a
///   message that must be staged is.
/// * [`HsmError::UnsupportedCmd`] — a pre-hash type; the FP cores take the
///   message itself or an external `μ`.
pub fn mldsa_check_msg(msg_type: HsmMlDsaMsgType, msg: &HsmDmaBuf, ctx: &[u8]) -> HsmResult<()> {
    mldsa_msg_wire(msg_type, msg, ctx).map(drop)
}

/// How a validated ML-DSA message reaches the FP core: its mailbox type and
/// IO DMA address, or `0` when it is staged in the operand slot.
///
/// A pure message is passed by address whenever it lies in one IO DMA
/// slot, so it is neither copied nor capped at [`MLDSA_MSG_MAX`].
fn mldsa_msg_wire(msg_type: HsmMlDsaMsgType, msg: &HsmDmaBuf, ctx: &[u8]) -> HsmResult<(u32, u32)> {
    match (msg_type, mailbox::io_dma_addr(msg)) {
        (HsmMlDsaMsgType::Pure, Some(addr)) if ctx.len() <= MLDSA_CTX_MAX => {
            Ok((mailbox::MSG_TYPE_PURE, addr))
        }
        _ => Ok((mailbox_msg_type(msg_type, msg, ctx)?, 0)),
    }
}

/// Validate a message to be staged in the operand slot.
fn check_staged_msg(msg_type: HsmMlDsaMsgType, msg: &[u8], ctx: &[u8]) -> HsmResult<()> {
    match msg_type {
        HsmMlDsaMsgType::Pure => {}
        HsmMlDsaMsgType::ExternalMu if msg.len() == mailbox::MU_LEN && ctx.is_empty() => {}
        HsmMlDsaMsgType::ExternalMu => return Err(HsmError::InvalidArg),
        HsmMlDsaMsgType::PreHash(_) | HsmMlDsaMsgType::HashMsg(_) => {
            return Err(HsmError::UnsupportedCmd)
        }
    }
    if msg.len() > MLDSA_MSG_MAX || ctx.len() > MLDSA_CTX_MAX {
        return Err(PqcError::INVALID_BUFFER_SIZE);
    }
    Ok(())
}

/// The mailbox encoding of a validated ML-DSA message.
fn mailbox_msg_type(msg_type: HsmMlDsaMsgType, msg: &[u8], ctx: &[u8]) -> HsmResult<u32> {
    check_staged_msg(msg_type, msg, ctx)?;
    Ok(if matches!(msg_type, HsmMlDsaMsgType::ExternalMu) {
        mailbox::MSG_TYPE_EXTERNAL_MU
    } else {
        mailbox::MSG_TYPE_PURE
    })
}

/// Encapsulation-key length per ML-KEM parameter set (FIPS 203 Table 3).
pub fn mlkem_pub_key_len(kind: HsmVaultKeyKind) -> HsmResult<usize> {
    match kind {
        HsmVaultKeyKind::MlKem512Seed => Ok(800),
        HsmVaultKeyKind::MlKem768Seed => Ok(1184),
        HsmVaultKeyKind::MlKem1024Seed => Ok(1568),
        _ => Err(PqcError::INVALID_KEY_KIND),
    }
}

/// Ciphertext length per ML-KEM parameter set (FIPS 203 Table 3).
pub fn mlkem_ct_len(kind: HsmVaultKeyKind) -> HsmResult<usize> {
    match kind {
        HsmVaultKeyKind::MlKem512Seed => Ok(768),
        HsmVaultKeyKind::MlKem768Seed => Ok(1088),
        HsmVaultKeyKind::MlKem1024Seed => Ok(1568),
        _ => Err(PqcError::INVALID_KEY_KIND),
    }
}

/// The ML-KEM modulus `q`.
const MLKEM_Q: u16 = 3329;

/// Length of the seed `rho` that ends an ML-KEM encapsulation key.
const MLKEM_RHO_LEN: usize = 32;

/// The FIPS 203 §7.2 modulus check on an encapsulation key already known to
/// be its parameter set's length.
///
/// `ek = ByteEncode12(t_hat) || rho`, and every 12-bit coefficient of
/// `t_hat` must be below `q`, so that decoding and re-encoding the key
/// reproduces it; `rho` is a seed and may take any value. The FP core runs
/// only `ML-KEM.Encaps_internal`, which assumes the check has passed and
/// would otherwise encapsulate to a key no decapsulation key matches. The
/// key is public, so returning at the first bad coefficient leaks nothing.
///
/// # Errors
/// * [`HsmError::InvalidArg`] — a coefficient is not below `q`.
fn mlkem_check_modulus(pk: &[u8]) -> HsmResult<()> {
    let (t_hat, _rho) = pk
        .split_last_chunk::<MLKEM_RHO_LEN>()
        .ok_or(HsmError::InvalidArg)?;
    // Each three bytes pack two coefficients, least significant bits first.
    let canonical = t_hat.as_chunks::<3>().0.iter().all(|&[b0, b1, b2]| {
        let c0 = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
        let c1 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        c0 < MLKEM_Q && c1 < MLKEM_Q
    });
    if !canonical {
        return Err(HsmError::InvalidArg);
    }
    Ok(())
}

/// Signature length per ML-DSA parameter set (FIPS 204 Table 2).
pub fn mldsa_sig_len(kind: HsmVaultKeyKind) -> HsmResult<usize> {
    match kind {
        HsmVaultKeyKind::MlDsa44Seed => Ok(2420),
        HsmVaultKeyKind::MlDsa65Seed => Ok(3309),
        HsmVaultKeyKind::MlDsa87Seed => Ok(4627),
        _ => Err(PqcError::INVALID_KEY_KIND),
    }
}

/// Public key length per ML-DSA parameter set (FIPS 204 Table 2).
///
/// These are all distinct, so a public key's length identifies its
/// parameter set — the property the TBOR wire relies on.
pub fn mldsa_pub_key_len(kind: HsmVaultKeyKind) -> HsmResult<usize> {
    match kind {
        HsmVaultKeyKind::MlDsa44Seed => Ok(1312),
        HsmVaultKeyKind::MlDsa65Seed => Ok(1952),
        HsmVaultKeyKind::MlDsa87Seed => Ok(2592),
        _ => Err(PqcError::INVALID_KEY_KIND),
    }
}

/// Expanded ML-DSA secret-key length for a parameter set (FIPS 204).
///
/// The masked key carries this alongside the seed, so signing never has to
/// re-derive it.
pub fn mldsa_sec_key_len(kind: HsmVaultKeyKind) -> HsmResult<usize> {
    match kind {
        HsmVaultKeyKind::MlDsa44Seed => Ok(2560),
        HsmVaultKeyKind::MlDsa65Seed => Ok(4032),
        HsmVaultKeyKind::MlDsa87Seed => Ok(4896),
        _ => Err(PqcError::INVALID_KEY_KIND),
    }
}

/// ML-KEM decapsulation-key length for a parameter set (FIPS 203).
///
/// Carried in the masked key beside the `(d, z)` seed pair, so
/// decapsulation never has to re-derive it.
pub fn mlkem_sec_key_len(kind: HsmVaultKeyKind) -> HsmResult<usize> {
    match kind {
        HsmVaultKeyKind::MlKem512Seed => Ok(1632),
        HsmVaultKeyKind::MlKem768Seed => Ok(2400),
        HsmVaultKeyKind::MlKem1024Seed => Ok(3168),
        _ => Err(PqcError::INVALID_KEY_KIND),
    }
}

/// Exclusive claim on one FP core.
///
/// Returned by [`PqcDriver::acquire_any`].  The engine is returned to the
/// pool by [`release`](Self::release), or by `Drop` as a safety net.
///
/// An engine let go of while a request is still running on its core — the
/// request timed out, or its future was dropped — is not returned to the
/// pool but quarantined until the core answers; see
/// [`EngineState::Draining`](crate::EngineState::Draining).
pub struct PqcEngine<'a> {
    pub(crate) driver: &'a PqcDriver,
    pub(crate) id: EngineId,
    pub(crate) released: bool,
    /// Sequence number of a request posted to the core whose answer has not
    /// been collected. Left set when [`submit_raw`](Self::submit_raw) times
    /// out or is cancelled.
    pub(crate) in_flight: Option<u32>,
}

impl PqcEngine<'_> {
    /// Which FP core this engine is.
    pub fn id(&self) -> EngineId {
        self.id
    }

    /// Make sure no earlier request is still running before this engine's
    /// slot or mailbox is touched again.
    ///
    /// Only reachable by holding an engine across operations after one
    /// timed out: staging would otherwise overwrite operands the core may
    /// still be reading, and its late output could land in the new
    /// request's. Once the core has answered, scrub what it left.
    ///
    /// # Errors
    /// * [`PqcError::FP_NOT_READY`] — the core has still not answered.
    fn settle(&mut self) -> HsmResult<()> {
        if let Some(prev) = self.in_flight {
            if !mailbox::has_answered(self.id, prev) {
                return Err(PqcError::FP_NOT_READY);
            }
            mailbox::scrub(self.id);
            self.in_flight = None;
        }
        Ok(())
    }

    /// Generate an ML-DSA keypair on this engine.
    ///
    /// # Parameters
    /// * `kind` — ML-DSA seed kind selecting the parameter set.
    /// * `seed` — **in/out**: supplied filled with entropy from the HSM's
    ///   TRNG, and left unchanged. It is the ML-DSA seed `xi`, which is the
    ///   private key; an FP core has no entropy source of its own.
    /// * `pk` — output, exactly the parameter set's public key length.
    ///
    /// # Returns
    /// * `Err(PqcError::FP_NOT_READY)` — always, for now.  See the module
    ///   docs on [`crate`]: the FP firmware has no PQC responder, so the
    ///   request is built and validated but never submitted.
    pub async fn mldsa_gen_key(
        &mut self,
        kind: HsmVaultKeyKind,
        seed: &mut [u8],
        pk: &mut [u8],
        sk: &mut [u8],
    ) -> HsmResult<()> {
        let expected_pub = mldsa_pub_key_len(kind)?;
        let expected_sec = mldsa_sec_key_len(kind)?;
        if seed.len() != MLDSA_SEED_LEN || pk.len() != expected_pub || sk.len() != expected_sec {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        // `seed` arrives already filled with entropy from the HSM's TRNG and
        // is handed to the core as the ML-DSA seed `xi`. It is the private
        // key, so it stays here rather than coming back over the wire.
        let xi: [u8; MLDSA_SEED_LEN] = seed
            .as_ref()
            .try_into()
            .map_err(|_| PqcError::INVALID_BUFFER_SIZE)?;

        let resp = self
            .submit(&mailbox::RequestParams {
                op: PqcOp::MlDsaGenerateKey as u32,
                key_kind: kind.0 as u32,
                xi: &xi,
                rnd: &[0u8; MLDSA_SEED_LEN],
                msg_len: 0,
                ctx_len: 0,
                sig_len: 0,
                pub_key_len: 0,
                msg_type: mailbox::MSG_TYPE_PURE,
                msg_addr: 0,
            })
            .await?;

        if resp.out_len as usize != expected_pub {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        // Both keys are too large for the mailbox, so they travel in this
        // core's operand slot. Read only after the response sequence number
        // matched, which the core writes last.
        if !mailbox::read_slot_at(self.id, mailbox::SLOT_PK_OFFSET, pk)
            || !mailbox::read_slot_at(self.id, mailbox::SLOT_KEY_OUT_OFFSET, sk)
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        Ok(())
    }

    /// Sign a message on this engine.
    ///
    /// # Parameters
    /// * `kind` — ML-DSA seed kind selecting the parameter set.
    /// * `sk` — the expanded secret key recovered from the caller's
    ///   masked key, or its seed `ξ`. The expanded form keeps a key
    ///   generation out of the signature; from the seed, the FP core
    ///   derives the key first and wipes it before answering.
    /// * `rnd` — per-signature randomness from the device TRNG.
    /// * `msg_type` — how `msg` is read: the message itself, or an external
    ///   `μ` (64 bytes, with an empty `ctx`).
    /// * `msg` — passed by address if it is a pure message in the IO DMA
    ///   heap, as [`Self::mldsa_verify`] does; otherwise staged into the
    ///   operand slot.
    /// * `ctx` — staged into the operand slot.
    /// * `sig` — output, exactly the parameter set's signature length.
    #[allow(clippy::too_many_arguments)]
    pub async fn mldsa_sign(
        &mut self,
        kind: HsmVaultKeyKind,
        sk: HsmMlDsaPrivKey<'_>,
        rnd: &[u8; MLDSA_SEED_LEN],
        msg_type: HsmMlDsaMsgType,
        msg: &HsmDmaBuf,
        ctx: &[u8],
        sig: &mut [u8],
    ) -> HsmResult<()> {
        if sig.len() != mldsa_sig_len(kind)? {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        let (seed_form, sk) = match sk {
            HsmMlDsaPrivKey::Seed(seed) => (true, &**seed),
            HsmMlDsaPrivKey::Expanded(sk) => (false, &**sk),
        };
        self.mldsa_sign_submit(kind, seed_form, sk, rnd, msg_type, msg, ctx)
            .await?;
        if !mailbox::read_slot_at(self.id, mailbox::SLOT_SIG_OFFSET, sig) {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        Ok(())
    }

    /// Consume a tail-aligned key, expanded or seed, before signature
    /// readback at the front.
    pub async fn mldsa_sign_in_place(
        &mut self,
        kind: HsmVaultKeyKind,
        sk_sig: HsmMlDsaPrivKeyMut<'_>,
        rnd: &[u8; MLDSA_SEED_LEN],
        msg_type: HsmMlDsaMsgType,
        msg: &HsmDmaBuf,
        ctx: &HsmDmaBuf,
    ) -> HsmResult<()> {
        let (seed_form, sk_sig) = match sk_sig {
            HsmMlDsaPrivKeyMut::Seed(buf) => (true, buf),
            HsmMlDsaPrivKeyMut::Expanded(buf) => (false, buf),
        };
        let key_len = if seed_form {
            MLDSA_SEED_LEN
        } else {
            mldsa_sec_key_len(kind)?
        };
        let key_at = sk_sig
            .len()
            .checked_sub(key_len)
            .ok_or(PqcError::INVALID_BUFFER_SIZE)?;
        let sig_len = mldsa_sig_len(kind)?;
        if sk_sig.len() < sig_len {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        self.mldsa_sign_submit(kind, seed_form, &sk_sig[key_at..], rnd, msg_type, msg, ctx)
            .await?;
        let output = &mut sk_sig[..sig_len];
        if !mailbox::read_slot_at(self.id, mailbox::SLOT_SIG_OFFSET, output) {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        Ok(())
    }

    /// Post a sign request. `sk` is the seed `ξ` if `seed_form`, which
    /// travels in the mailbox; otherwise the expanded key, staged.
    #[allow(clippy::too_many_arguments)]
    async fn mldsa_sign_submit(
        &mut self,
        kind: HsmVaultKeyKind,
        seed_form: bool,
        sk: &[u8],
        rnd: &[u8; MLDSA_SEED_LEN],
        msg_type: HsmMlDsaMsgType,
        msg: &HsmDmaBuf,
        ctx: &[u8],
    ) -> HsmResult<()> {
        let expected_sig = mldsa_sig_len(kind)?;
        let (msg_type, msg_addr) = mldsa_msg_wire(msg_type, msg, ctx)?;
        let (op, staged_sk) = if seed_form {
            (PqcOp::MlDsaSignSeed, &[][..])
        } else {
            (PqcOp::MlDsaSign, sk)
        };
        let key_len = if seed_form {
            MLDSA_SEED_LEN
        } else {
            mldsa_sec_key_len(kind)?
        };
        if sk.len() != key_len {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        let mut xi = [0u8; MLDSA_SEED_LEN];
        if seed_form {
            xi.copy_from_slice(sk);
        }
        let result = self
            .mldsa_sign_post(kind, op, &xi, staged_sk, rnd, msg_type, msg, msg_addr, ctx)
            .await;
        xi.fill(0);
        if result? != expected_sig {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        Ok(())
    }

    /// Stage a sign request's operands and post it, returning the
    /// signature length the core reports.
    #[allow(clippy::too_many_arguments)]
    async fn mldsa_sign_post(
        &mut self,
        kind: HsmVaultKeyKind,
        op: PqcOp,
        xi: &[u8; MLDSA_SEED_LEN],
        sk: &[u8],
        rnd: &[u8; MLDSA_SEED_LEN],
        msg_type: u32,
        msg: &HsmDmaBuf,
        msg_addr: u32,
        ctx: &[u8],
    ) -> HsmResult<usize> {
        self.settle()?;
        // Stage the bulk inputs before posting: the core reads them only
        // after seeing the request sequence number, which is written last.
        // A borrowed message and a seed (empty `sk`) are not staged.
        if (msg_addr == 0 && !mailbox::write_slot(self.id, mailbox::SLOT_MSG_OFFSET, msg))
            || !mailbox::write_slot(self.id, mailbox::SLOT_CTX_OFFSET, ctx)
            || !mailbox::write_slot(self.id, mailbox::SLOT_KEY_IN_OFFSET, sk)
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        // Declared before the request is posted; see `mldsa_verify`.
        let _fp_reads_msg = FpReadGuard {
            id: self.id,
            armed: msg_addr != 0,
        };

        let resp = self
            .submit(&mailbox::RequestParams {
                op: op as u32,
                key_kind: kind.0 as u32,
                xi,
                rnd,
                msg_len: msg.len() as u32,
                ctx_len: ctx.len() as u32,
                sig_len: 0,
                pub_key_len: 0,
                msg_type,
                msg_addr,
            })
            .await?;
        Ok(resp.out_len as usize)
    }

    /// Generate an ML-KEM key pair on this engine.
    ///
    /// # Parameters
    /// * `kind` — ML-KEM seed kind selecting the parameter set.
    /// * `seed` — **in/out**: supplied filled with 64 bytes of entropy from
    ///   the HSM's TRNG and left unchanged. It is the `(d ‖ z)` seed pair,
    ///   which is the private key.
    /// * `pk` — output; the encapsulation key.
    pub async fn mlkem_gen_key(
        &mut self,
        kind: HsmVaultKeyKind,
        seed: &mut [u8],
        pk: &mut [u8],
        sk: &mut [u8],
    ) -> HsmResult<()> {
        let expected_pub = mlkem_pub_key_len(kind)?;
        let expected_sec = mlkem_sec_key_len(kind)?;
        if seed.len() != MLKEM_SEED_LEN || pk.len() != expected_pub || sk.len() != expected_sec {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        // The core takes the pair in its two seed fields: `d` then `z`.
        let mut d = [0u8; MLDSA_SEED_LEN];
        let mut z = [0u8; MLDSA_SEED_LEN];
        d.copy_from_slice(&seed[..MLDSA_SEED_LEN]);
        z.copy_from_slice(&seed[MLDSA_SEED_LEN..]);

        let resp = self
            .submit(&mailbox::RequestParams {
                op: PqcOp::MlKemGenerateKey as u32,
                key_kind: kind.0 as u32,
                xi: &d,
                rnd: &z,
                msg_len: 0,
                ctx_len: 0,
                sig_len: 0,
                pub_key_len: 0,
                msg_type: mailbox::MSG_TYPE_PURE,
                msg_addr: 0,
            })
            .await;

        // The seed pair is key material; do not leave copies on the stack.
        d.fill(0);
        z.fill(0);
        let resp = resp?;

        if resp.out_len as usize != expected_pub {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        if !mailbox::read_slot_at(self.id, mailbox::SLOT_PK_OFFSET, pk)
            || !mailbox::read_slot_at(self.id, mailbox::SLOT_KEY_OUT_OFFSET, sk)
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        Ok(())
    }

    /// Encapsulate to a public key on this engine.
    ///
    /// # Parameters
    /// * `kind` — ML-KEM seed kind selecting the parameter set.
    /// * `pk` — the encapsulation key to encapsulate to.
    /// * `m` — 32 bytes of randomness from the device TRNG.
    /// * `ct` — output, exactly the parameter set's ciphertext length.
    /// * `ss` — output, 32 bytes.
    pub async fn mlkem_encaps(
        &mut self,
        kind: HsmVaultKeyKind,
        pk: &[u8],
        m: &[u8; MLDSA_SEED_LEN],
        ct: &mut [u8],
        ss: &mut [u8],
    ) -> HsmResult<()> {
        if ct.len() != mlkem_ct_len(kind)? || ss.len() != mailbox::SHARED_SECRET_LEN {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        self.mlkem_encaps_submit(kind, pk, m).await?;
        if !mailbox::read_slot_at(self.id, mailbox::SLOT_CT_OFFSET, ct)
            || !mailbox::read_slot_at(self.id, mailbox::SLOT_SS_OFFSET, ss)
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        Ok(())
    }

    /// Read ciphertext back only after the FP has consumed the public key.
    pub async fn mlkem_encaps_in_place(
        &mut self,
        kind: HsmVaultKeyKind,
        pk_ct: &mut tsra_fw_hsm_pal_traits::HsmDmaBuf,
        m: &[u8; MLDSA_SEED_LEN],
        ss: &mut tsra_fw_hsm_pal_traits::HsmDmaBuf,
    ) -> HsmResult<()> {
        let ct_len = mlkem_ct_len(kind)?;
        if pk_ct.len() != mlkem_pub_key_len(kind)?
            || pk_ct.len() < ct_len
            || ss.len() != mailbox::SHARED_SECRET_LEN
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        self.mlkem_encaps_submit(kind, pk_ct, m).await?;
        let ct = &mut pk_ct[..ct_len];
        if !mailbox::read_slot_at(self.id, mailbox::SLOT_CT_OFFSET, ct)
            || !mailbox::read_slot_at(self.id, mailbox::SLOT_SS_OFFSET, ss)
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        Ok(())
    }

    async fn mlkem_encaps_submit(
        &mut self,
        kind: HsmVaultKeyKind,
        pk: &[u8],
        m: &[u8; MLDSA_SEED_LEN],
    ) -> HsmResult<()> {
        let expected_pub = mlkem_pub_key_len(kind)?;
        let expected_ct = mlkem_ct_len(kind)?;
        if pk.len() != expected_pub {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        mlkem_check_modulus(pk)?;

        self.settle()?;
        if !mailbox::write_slot(self.id, mailbox::SLOT_PK_OFFSET, pk) {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        let resp = self
            .submit(&mailbox::RequestParams {
                op: PqcOp::MlKemEncapsulate as u32,
                key_kind: kind.0 as u32,
                xi: m,
                rnd: &[0u8; MLDSA_SEED_LEN],
                msg_len: 0,
                ctx_len: 0,
                sig_len: 0,
                pub_key_len: pk.len() as u32,
                msg_type: mailbox::MSG_TYPE_PURE,
                msg_addr: 0,
            })
            .await?;

        if resp.out_len as usize != expected_ct {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        Ok(())
    }

    /// Decapsulate a ciphertext on this engine.
    ///
    /// # Parameters
    /// * `kind` — ML-KEM seed kind selecting the parameter set.
    /// * `sk` — the expanded decapsulation key recovered from the
    ///   caller's masked key. Supplying it rather than the seed pair is
    ///   what keeps a key generation out of every decapsulation.
    /// * `ct` — the ciphertext to decapsulate.
    /// * `ss` — output, 32 bytes.
    pub async fn mlkem_decaps(
        &mut self,
        kind: HsmVaultKeyKind,
        sk: &[u8],
        ct: &[u8],
        ss: &mut [u8],
    ) -> HsmResult<()> {
        let expected_ct = mlkem_ct_len(kind)?;
        if sk.len() != mlkem_sec_key_len(kind)?
            || ct.len() != expected_ct
            || ss.len() != mailbox::SHARED_SECRET_LEN
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        self.settle()?;
        // The decapsulation key occupies the region the ciphertext used to
        // use, so the ciphertext moves to the public-key region — which
        // decapsulation does not otherwise touch.
        if !mailbox::write_slot(self.id, mailbox::SLOT_KEY_IN_OFFSET, sk)
            || !mailbox::write_slot(self.id, mailbox::SLOT_CT_IN_OFFSET, ct)
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        let resp = self
            .submit(&mailbox::RequestParams {
                op: PqcOp::MlKemDecapsulate as u32,
                key_kind: kind.0 as u32,
                xi: &[0u8; MLDSA_SEED_LEN],
                rnd: &[0u8; MLDSA_SEED_LEN],
                msg_len: 0,
                ctx_len: 0,
                // The ciphertext length rides in the signature-length
                // field, as it did when the ciphertext shared that region.
                sig_len: ct.len() as u32,
                pub_key_len: 0,
                msg_type: mailbox::MSG_TYPE_PURE,
                msg_addr: 0,
            })
            .await;

        let resp = resp?;

        if resp.out_len as usize != mailbox::SHARED_SECRET_LEN {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        if !mailbox::read_slot_at(self.id, mailbox::SLOT_SS_OFFSET, ss) {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        Ok(())
    }

    /// Verify a signature on this engine.
    ///
    /// `msg_type` says how `msg` is read: the message itself, or an
    /// external `μ` (64 bytes, with an empty `ctx`).
    ///
    /// A pure message in the IO DMA heap is not copied: the FP core reads it
    /// where it lies, so it has no mailbox size limit. Any other message is
    /// staged, up to [`MLDSA_MSG_MAX`] bytes. Until the core answers, that buffer stays in use, and this call does
    /// not return -- whether it completes, times out, or is dropped -- before
    /// then; see [`FpReadGuard`].
    ///
    /// Returns `Ok(true)` for a good signature and `Ok(false)` for a bad
    /// one; `Err` is reserved for transport and argument faults, so a
    /// caller cannot mistake a failed verification for a broken link.
    pub async fn mldsa_verify(
        &mut self,
        kind: HsmVaultKeyKind,
        pk: HsmMlDsaPubKey<'_>,
        msg_type: HsmMlDsaMsgType,
        msg: &HsmDmaBuf,
        ctx: &[u8],
        sig: &[u8],
    ) -> HsmResult<bool> {
        if sig.len() != mldsa_sig_len(kind)? {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        // From a seed, the FP core derives the public key itself.
        let mut xi = [0u8; MLDSA_SEED_LEN];
        let (op, pk) = match pk {
            HsmMlDsaPubKey::Encoded(pk) if pk.len() == mldsa_pub_key_len(kind)? => {
                (PqcOp::MlDsaVerify, &**pk)
            }
            HsmMlDsaPubKey::Seed(seed) if seed.len() == MLDSA_SEED_LEN => {
                xi.copy_from_slice(seed);
                (PqcOp::MlDsaVerifySeed, &[][..])
            }
            _ => return Err(PqcError::INVALID_BUFFER_SIZE),
        };
        let result = self
            .mldsa_verify_post(kind, op, &xi, pk, msg_type, msg, ctx, sig)
            .await;
        xi.fill(0);
        result
    }

    /// Stage a verify request's operands, post it, and read its verdict.
    #[allow(clippy::too_many_arguments)]
    async fn mldsa_verify_post(
        &mut self,
        kind: HsmVaultKeyKind,
        op: PqcOp,
        xi: &[u8; MLDSA_SEED_LEN],
        pk: &[u8],
        msg_type: HsmMlDsaMsgType,
        msg: &HsmDmaBuf,
        ctx: &[u8],
        sig: &[u8],
    ) -> HsmResult<bool> {
        let (wire_type, msg_addr) = mldsa_msg_wire(msg_type, msg, ctx)?;

        self.settle()?;
        // Only the lane's own operands are staged; a borrowed message is not.
        if (msg_addr == 0 && !mailbox::write_slot(self.id, mailbox::SLOT_MSG_OFFSET, msg))
            || !mailbox::write_slot(self.id, mailbox::SLOT_CTX_OFFSET, ctx)
            || !mailbox::write_slot(self.id, mailbox::SLOT_SIG_OFFSET, sig)
            || !mailbox::write_slot(self.id, mailbox::SLOT_PK_OFFSET, pk)
        {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        // Declared before the request is posted, so it outlives every exit
        // from here on.
        let _fp_reads_msg = FpReadGuard {
            id: self.id,
            armed: msg_addr != 0,
        };

        // A bad signature comes back as a status, so use the status-tolerant
        // submit rather than letting every non-zero status become an error.
        let resp = self
            .submit_raw(&mailbox::RequestParams {
                op: op as u32,
                key_kind: kind.0 as u32,
                xi,
                rnd: &[0u8; MLDSA_SEED_LEN],
                msg_len: msg.len() as u32,
                ctx_len: ctx.len() as u32,
                sig_len: sig.len() as u32,
                pub_key_len: pk.len() as u32,
                msg_type: wire_type,
                msg_addr,
            })
            .await?;

        match resp.status {
            // Verify reads nothing back, so this is its one check that the
            // answer is a verify answer: those carry no output.
            0 if resp.out_len == 0 => Ok(true),
            s if s == STATUS_CRYPTO_FAILED => Ok(false),
            _ => Err(PqcError::FP_ERROR),
        }
    }

    /// Hash `msg` with SHAKE or SHA3-256 on this engine.
    ///
    /// # Parameters
    /// * `algo` — [`HsmHashAlgo::Shake128`] or [`HsmHashAlgo::Shake256`],
    ///   carrying the number of output bytes (at most [`SHAKE_OUT_MAX`]), or
    ///   [`HsmHashAlgo::Sha3_256`] for a 32-byte digest.
    /// * `msg` — up to [`SHAKE_MSG_MAX`] bytes, staged into the operand slot.
    /// * `out` — at least that many bytes; only the first that many are
    ///   written, as with [`HsmHash`](tsra_fw_hsm_pal_traits::HsmHash).
    pub async fn shake(&mut self, algo: HsmHashAlgo, msg: &[u8], out: &mut [u8]) -> HsmResult<()> {
        let (op, out_len) = match algo {
            HsmHashAlgo::Shake128(len) => (PqcOp::Shake128, usize::from(len.get())),
            HsmHashAlgo::Shake256(len) => (PqcOp::Shake256, usize::from(len.get())),
            HsmHashAlgo::Sha3_256 => (PqcOp::Sha3_256, HsmHashAlgo::Sha3_256.digest_len()),
            _ => return Err(HsmError::UnsupportedDigestHashAlgorithm),
        };
        if msg.len() > SHAKE_MSG_MAX || out_len > SHAKE_OUT_MAX {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }
        let out = out
            .get_mut(..out_len)
            .ok_or(PqcError::INVALID_BUFFER_SIZE)?;
        self.settle()?;
        if !mailbox::write_slot(self.id, mailbox::SLOT_SHAKE_IN_OFFSET, msg) {
            return Err(PqcError::INVALID_BUFFER_SIZE);
        }

        let result = async {
            let resp = self
                .submit(&mailbox::RequestParams {
                    op: op as u32,
                    key_kind: 0,
                    xi: &[0u8; MLDSA_SEED_LEN],
                    rnd: &[0u8; MLDSA_SEED_LEN],
                    msg_len: msg.len() as u32,
                    ctx_len: 0,
                    sig_len: out_len as u32,
                    pub_key_len: 0,
                    msg_type: mailbox::MSG_TYPE_PURE,
                    msg_addr: 0,
                })
                .await?;

            if resp.out_len as usize != out_len
                || !mailbox::read_slot_at(self.id, mailbox::SLOT_SHAKE_OUT_OFFSET, out)
            {
                return Err(PqcError::INVALID_BUFFER_SIZE);
            }
            Ok::<(), HsmError>(())
        }
        .await;

        // The slot is shared PSRAM outside the per-IO heaps that IO teardown
        // scrubs, so wipe the caller's message and its digest before the
        // engine goes back to the pool, on success and failure alike.
        mailbox::clear_slot(self.id, mailbox::SLOT_SHAKE_IN_OFFSET, msg.len());
        mailbox::clear_slot(self.id, mailbox::SLOT_SHAKE_OUT_OFFSET, out_len);
        result
    }

    /// Send a request to this engine's FP core and wait for its answer.
    ///
    /// The request travels in the core's PSRAM mailbox; the doorbell only
    /// wakes it.  Completion is detected by polling the mailbox sequence
    /// number rather than an interrupt pending bit, because block 1's
    /// pending bits belong to the IPC driver, whose `wake()` clears every
    /// bit it processes and would race the reply away.
    async fn submit(
        &mut self,
        params: &mailbox::RequestParams<'_>,
    ) -> HsmResult<mailbox::Response> {
        let resp = self.submit_raw(params).await?;
        if resp.status != 0 {
            return Err(PqcError::FP_ERROR);
        }
        Ok(resp)
    }

    /// As [`submit`](Self::submit), but returns the core's status untouched.
    ///
    /// Verify needs this: a bad signature is a legitimate outcome carried in
    /// the status, not a transport fault.
    async fn submit_raw(
        &mut self,
        params: &mailbox::RequestParams<'_>,
    ) -> HsmResult<mailbox::Response> {
        // NOTE: `probe_fp_shared_memory()` used to run here. It writes a
        // sentinel and reads all three FP status blocks out of PSRAM, and
        // its only consumer was a trace call -- so with tracing out of the
        // hot path it was pure cost on every request. Call it from a
        // debugging build if you need to see what the cores are
        // publishing.

        // Operations that stage operands settle before staging; this covers
        // the ones that use only the mailbox.
        self.settle()?;
        let seq = self.driver.next_request_seq(self.id);
        mailbox::post_request(self.id, seq, params);
        // Cleared when the answer is collected. If this future is dropped
        // or gives up first, releasing the engine quarantines it instead.
        self.in_flight = Some(seq);

        doorbell::ring(self.id, seq);

        // Fast path: yield to the executor and re-check, so a response
        // that lands in a few milliseconds is picked up in a few
        // milliseconds rather than at the next 31.25 ms tick.
        let yield_deadline = embassy_time::Instant::now() + SUBMIT_YIELD_WINDOW;
        while embassy_time::Instant::now() < yield_deadline {
            if let Some(resp) = mailbox::take_response(self.id, seq) {
                self.in_flight = None;
                return Ok(resp);
            }
            embassy_futures::yield_now().await;
        }

        for _ in 0..SUBMIT_POLL_ATTEMPTS {
            if let Some(resp) = mailbox::take_response(self.id, seq) {
                self.in_flight = None;
                return Ok(resp);
            }
            embassy_time::Timer::after(SUBMIT_POLL_INTERVAL).await;
        }

        error!(
            "pqc",
            PqcError::FP_NOT_READY,
            "engine {} (FP{}) did not answer seq={} within the deadline",
            self.id.raw(),
            self.id.core(),
            seq
        );
        // A core that faulted or panicked leaves a record on its way down.
        // Without this the timeout above is all anyone ever sees, and a
        // stack overflow is indistinguishable from a core that is merely
        // busy.
        // Bound with a leading underscore because the only reader is the
        // `error!` below, which compiles to nothing unless a trace backend
        // is enabled; without this the fields look unused in default builds.
        if let Some(_c) = mailbox::crash_record(self.id) {
            error!(
                "pqc",
                PqcError::FP_NOT_READY,
                "FP{} crashed: kind={} pc={:#010x} lr={:#010x} sp={:#010x} cfsr={:#010x} hfsr={:#010x} mmfar={:#010x} bfar={:#010x} stack_free={}",
                self.id.core(),
                _c.kind,
                _c.pc,
                _c.lr,
                _c.sp,
                _c.cfsr,
                _c.hfsr,
                _c.mmfar,
                _c.bfar,
                _c.stack_free as i32
            );
        }
        Err(PqcError::FP_NOT_READY)
    }

    /// Return this engine to the pool.
    ///
    /// Deliberately synchronous and infallible, unlike
    /// `UpkaEngine::release`, which is `async` and fallible because it
    /// issues a memory-wipe command to scrub the PKA register bank on
    /// every release.
    ///
    /// Completed requests have had their outputs copied back. The driver
    /// scrubs the shared operand slot and mailbox seeds before handing the
    /// lane to another caller; the FP core zeroizes its own working copies.
    ///
    /// An engine whose last request is still running (it timed out) is
    /// quarantined rather than returned; see
    /// [`EngineState::Draining`](crate::EngineState::Draining).
    pub fn release(mut self) {
        self.give_back();
    }

    /// Return this engine to the pool, or quarantine it if a request may
    /// still be running on its core. Idempotent.
    fn give_back(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        match self.in_flight.take() {
            Some(seq) => self.driver.quarantine_engine(self.id, seq),
            None => self.driver.release_engine(self.id),
        }
    }
}

impl Drop for PqcEngine<'_> {
    /// Safety net for an engine dropped without [`release`](Self::release)
    /// — an early `?` on an error path, or a future cancelled mid-request.
    /// Without this the engine would be leaked from the pool and, after
    /// six such leaks, PQC would wedge permanently.
    fn drop(&mut self) {
        self.give_back();
    }
}

/// Keeps a borrowed operand valid while an FP core may still read it.
///
/// Dropping it blocks until the lane's request is answered, or the core has
/// left a crash record, which it writes on its way down and so confirms it
/// reads nothing further. This is the contract the BCP and UPKA guards
/// keep: the caller frees or reuses the buffer as soon as the operation
/// returns or is cancelled, so completion must precede that.
struct FpReadGuard {
    id: EngineId,
    armed: bool,
}

impl Drop for FpReadGuard {
    fn drop(&mut self) {
        while self.armed
            && mailbox::has_unanswered(self.id)
            && mailbox::crash_record(self.id).is_none()
        {
            core::hint::spin_loop();
        }
        mailbox::dmb();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa_checks_message_limits_without_an_engine() {
        let msg = [0u8; MLDSA_MSG_MAX + 1];
        let ctx = [0u8; MLDSA_CTX_MAX + 1];
        assert_eq!(
            check_staged_msg(
                HsmMlDsaMsgType::Pure,
                &msg[..MLDSA_MSG_MAX],
                &ctx[..MLDSA_CTX_MAX]
            ),
            Ok(())
        );
        assert_eq!(
            check_staged_msg(HsmMlDsaMsgType::Pure, &msg, &[]),
            Err(PqcError::INVALID_BUFFER_SIZE)
        );
        assert_eq!(
            check_staged_msg(HsmMlDsaMsgType::Pure, &[], &ctx),
            Err(PqcError::INVALID_BUFFER_SIZE)
        );
    }

    #[test]
    fn mldsa_checks_message_type_before_mailbox_encoding() {
        let mu = [0u8; mailbox::MU_LEN];
        assert_eq!(
            mailbox_msg_type(HsmMlDsaMsgType::ExternalMu, &mu, &[]),
            Ok(mailbox::MSG_TYPE_EXTERNAL_MU)
        );
        for (msg, ctx) in [(&mu[..mailbox::MU_LEN - 1], &[][..]), (&mu[..], &b"x"[..])] {
            assert_eq!(
                check_staged_msg(HsmMlDsaMsgType::ExternalMu, msg, ctx),
                Err(HsmError::InvalidArg)
            );
        }
        for msg_type in [
            HsmMlDsaMsgType::PreHash(HsmHashAlgo::Sha256),
            HsmMlDsaMsgType::HashMsg(HsmHashAlgo::Sha256),
        ] {
            assert_eq!(
                check_staged_msg(msg_type, &[], &[]),
                Err(HsmError::UnsupportedCmd)
            );
        }
    }

    const MLKEM_KINDS: [HsmVaultKeyKind; 3] = [
        HsmVaultKeyKind::MlKem512Seed,
        HsmVaultKeyKind::MlKem768Seed,
        HsmVaultKeyKind::MlKem1024Seed,
    ];

    /// ML-KEM-1024's encapsulation key, the largest.
    const MLKEM_PK_MAX: usize = 1568;

    /// Largest value a 12-bit coefficient encoding can hold.
    const COEFF_MAX: u16 = 0xFFF;

    /// Number of 12-bit coefficients ahead of `rho`, two per three bytes.
    fn coefficient_count(pk_len: usize) -> usize {
        (pk_len - MLKEM_RHO_LEN) / 3 * 2
    }

    /// Overwrite coefficient `index` of an encoded key, leaving its packed
    /// neighbour intact.
    fn set_coefficient(pk: &mut [u8], index: usize, value: u16) {
        let pair = &mut pk[index / 2 * 3..][..3];
        if index.is_multiple_of(2) {
            pair[0] = value as u8;
            pair[1] = (pair[1] & 0xF0) | (value >> 8) as u8;
        } else {
            pair[1] = (pair[1] & 0x0F) | (value << 4) as u8;
            pair[2] = (value >> 4) as u8;
        }
    }

    #[test]
    fn mlkem_modulus_check_accepts_coefficients_below_q_and_any_rho() {
        for kind in MLKEM_KINDS {
            let len = mlkem_pub_key_len(kind).expect("ML-KEM kind");
            for value in [0, MLKEM_Q - 1] {
                // `rho` stays all ones: it is a seed, not coefficients.
                let mut buf = [0xFF; MLKEM_PK_MAX];
                let pk = &mut buf[..len];
                for index in 0..coefficient_count(len) {
                    set_coefficient(pk, index, value);
                }
                assert_eq!(mlkem_check_modulus(pk), Ok(()), "{kind:?} {value}");
            }
        }
    }

    #[test]
    fn mlkem_modulus_check_rejects_any_coefficient_not_below_q() {
        for kind in MLKEM_KINDS {
            let len = mlkem_pub_key_len(kind).expect("ML-KEM kind");
            let count = coefficient_count(len);
            // Both halves of a packed pair, at either end of `t_hat`.
            for index in [0, 1, count - 2, count - 1] {
                for value in [MLKEM_Q, COEFF_MAX] {
                    let mut buf = [0; MLKEM_PK_MAX];
                    let pk = &mut buf[..len];
                    set_coefficient(pk, index, value);
                    assert_eq!(
                        mlkem_check_modulus(pk),
                        Err(HsmError::InvalidArg),
                        "{kind:?} coefficient {index} = {value}"
                    );
                }
            }
            assert_eq!(
                mlkem_check_modulus(&[0xFF; MLKEM_PK_MAX][..len]),
                Err(HsmError::InvalidArg),
                "{kind:?} all ones"
            );
        }
    }
}
