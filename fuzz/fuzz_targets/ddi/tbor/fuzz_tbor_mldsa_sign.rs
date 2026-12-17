// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Structured ML-DSA signing: valid keys, isolated faults, and combinations.
//!
//! Successful signatures are verified independently over the submitted external
//! mu. Generated keys always allow signing, so authenticated permission and
//! private-key-length failures are not constructed by this target.

#![no_main]

#[path = "../../common.rs"]
mod common;

use std::sync::Once;

use libfuzzer_sys::arbitrary::*;
use libfuzzer_sys::*;
use tsra_crypto::*;
use tsra_ddi_interface::*;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_codec::*;
use tsra_ddi_tbor_test_harness::pqc::*;
use tsra_ddi_tbor_test_harness::*;
use tsra_ddi_tbor_types::*;
use tsra_fw_core_crypto_key_masking::aead;

/// Bound malformed blobs while keeping every request inside transport capacity.
const EXTRA_BYTES: usize = 16;
/// Stored GCM IV suffix is not part of the 96-bit nonce.
const IGNORED_IV: std::ops::Range<usize> = aead_envelope::HEADER_LEN + GCM_IV_LEN
    ..aead_envelope::HEADER_LEN + aead_envelope::AeadAlg::AesGcm256.iv_len();
/// Metadata label bytes are authenticated without changing scope selection.
const LABEL_START: usize =
    IGNORED_IV.end + std::mem::offset_of!(aead::MaskedKeyMetadata, key_label);
/// Scalars occupy thirteen bytes; payload bytes consume the remaining input.
const CONTROL_LEN: usize = 13;

const MASKED_KEY_ENVELOPE_LEN: usize = aead::masked_blob_len(aead::AeadAlg::AesGcm256, 0);
const SIGN_TOC_COUNT: usize = 5;
const MASKED_KEY_TOC_INDEX: usize = 2;
const MU_TOC_INDEX: usize = 3;
const PARAMETER_SET_COUNT: usize = 3;
const PARAMS: [&MlDsaParams; PARAMETER_SET_COUNT] = [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87];
const HEDGE_MODES: &[u8] = &[
    MLDSA_HEDGE_PREFERRED,
    MLDSA_HEDGE_REQUIRED,
    MLDSA_HEDGE_DETERMINISTIC,
];
const INVALID_HEDGE_MODES: &[u8] = &[3, 4, 0x80, u8::MAX];
const MU_LENGTH_MULTIPLIER: usize = 2;
const MU_MAX_FUZZ_LEN: usize = MU_LENGTH_MULTIPLIER * tsra_ddi_tbor_types::MLDSA_MU_LEN;
const SWITCH_SESSION: u8 = 2;
const SWITCH_MU: u8 = 4;
const SWITCH_KEY: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Valid,
    ArbitraryHedge,
    InvalidHedge,
    ArbitrarySession,
    MismatchedSession,
    MuBoundary,
    MuLength,
    RawMu,
    RawKey,
    FlipKey,
    TruncateKey,
    AppendKey,
    CorruptTag,
    IgnoredIv,
    WrongKeyType,
    OversizedKey,
    KeyBoundary,
    ShiftedLayout,
    Local,
    Ephemeral,
    Combined,
    ClosedSession,
    CorruptNonce,
    CorruptLabel,
    ExtendKey,
}

impl Scenario {
    const SCENARIOS: [Self; 32] = {
        use Scenario::*;
        // Preserve the compact corpus format and success-biased distribution.
        [
            Valid,
            Valid,
            Valid,
            Valid,
            Valid,
            Valid,
            Valid,
            Valid,
            ArbitraryHedge,
            InvalidHedge,
            ArbitrarySession,
            MismatchedSession,
            MuBoundary,
            MuLength,
            RawMu,
            RawKey,
            FlipKey,
            TruncateKey,
            AppendKey,
            CorruptTag,
            IgnoredIv,
            WrongKeyType,
            OversizedKey,
            KeyBoundary,
            ShiftedLayout,
            Local,
            Ephemeral,
            Combined,
            ClosedSession,
            CorruptNonce,
            CorruptLabel,
            ExtendKey,
        ]
    };

    fn from_byte(byte: u8) -> Self {
        Self::SCENARIOS[usize::from(byte) % Self::SCENARIOS.len()]
    }
}

/// Scalar controls stay ahead of optional bytes so small inputs execute commands.
#[derive(Debug)]
struct FuzzInput {
    scenario: Scenario,
    role: common::FuzzRole,
    params: u8,
    hedge: u8,
    session_id: u16,
    length: u16,
    offset: u16,
    mask: u8,
    switches: u8,
    fill: u8,
    bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    /// Default missing controls to a valid signing case, including empty inputs.
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            scenario: Scenario::from_byte(u.arbitrary().unwrap_or_default()),
            role: if u.arbitrary::<u8>().unwrap_or_default() & 1 == 0 {
                common::FuzzRole::Co
            } else {
                common::FuzzRole::Cu
            },
            params: u.arbitrary().unwrap_or_default(),
            hedge: u.arbitrary().unwrap_or_default(),
            session_id: u.arbitrary().unwrap_or_default(),
            length: u.arbitrary().unwrap_or_default(),
            offset: u.arbitrary().unwrap_or_default(),
            mask: u.arbitrary().unwrap_or_default(),
            switches: u.arbitrary().unwrap_or_default(),
            fill: u.arbitrary().unwrap_or_default(),
            bytes: u
                .bytes(u.len().min(MASKED_MLDSA_KEY_MAX_LEN + EXTRA_BYTES))?
                .to_vec(),
        })
    }

    /// Account for wire controls rather than an in-memory vector allocation.
    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (
            0,
            Some(CONTROL_LEN + MASKED_MLDSA_KEY_MAX_LEN + EXTRA_BYTES),
        )
    }
}

/// Predicted outcome, computed without inspecting the command's actual result.
#[derive(Debug)]
enum Expected {
    Success,
    Reject(DdiError),
    /// Header, metadata framing, scope, or authentication rejection only.
    BadEnvelope,
}

/// Preserve session routing while optionally inserting a gap before the key.
struct SignRequest<'a> {
    req: &'a TborMlDsaSignReq,
    shifted: bool,
}

impl TborOpReq for SignRequest<'_> {
    const OPCODE: u8 = TBOR_OP_MLDSA_SIGN;
    type OpResp = TborMlDsaSignResp;

    /// Route the wrapper through the same session gate as the typed request.
    fn get_session_id(&self) -> Option<u16> {
        self.req.get_session_id()
    }

    /// Keep the command in-session even for the noncanonical data layout.
    fn session_ctrl(&self) -> SessionControlKind {
        self.req.session_ctrl()
    }

    /// Keep buffers aligned but displace them by one unused TOC entry's width.
    fn encode_request<'b>(
        &self,
        buf: &'b mut [u8],
        api_rev: (u16, u16),
    ) -> Result<&'b [u8], EncodeError> {
        let len = self.req.encode_request(buf, api_rev)?.len();
        if !self.shifted {
            return Ok(&buf[..len]);
        }
        if buf.len() < len + TOC_ENTRY_LEN {
            return Err(EncodeError::BufferTooSmall);
        }
        let data_start = REQ_HEADER_LEN + SIGN_TOC_COUNT * TOC_ENTRY_LEN;
        buf.copy_within(data_start..len, data_start + TOC_ENTRY_LEN);
        buf[data_start..data_start + TOC_ENTRY_LEN].fill(0);
        for index in [MASKED_KEY_TOC_INDEX, MU_TOC_INDEX] {
            let start = REQ_HEADER_LEN + index * TOC_ENTRY_LEN;
            let entry = &mut buf[start..start + TOC_ENTRY_LEN];
            let word = u32::from_be_bytes(entry.try_into().expect("four-byte TOC entry"));
            entry.copy_from_slice(&(word + TOC_ENTRY_LEN as u32).to_be_bytes());
        }
        Ok(&buf[..len + TOC_ENTRY_LEN])
    }
}

/// Expand fuzzed contents to a bounded length without requiring a large corpus.
fn payload(input: &FuzzInput, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            input.fill
                ^ if input.bytes.is_empty() {
                    0
                } else {
                    input.bytes[i % input.bytes.len()]
                }
        })
        .collect()
}

/// Finalize persisted scopes under CO before optionally switching to CU.
fn session<'ctx>(ctx: &'ctx TestCtx, input: &FuzzInput, persisted: bool) -> SessionGuard<'ctx> {
    if persisted {
        let co = SessionGuard::new(ctx, bootstrap_rotated_co(ctx, &ROTATED_CO_PSK));
        common::finalize_partition(ctx, co.handshake());
        if matches!(input.role, common::FuzzRole::Co) {
            return co;
        }
        co.close().expect("close partition setup session");
    }
    let handshake = match input.role {
        common::FuzzRole::Co => bootstrap_rotated_co(ctx, &ROTATED_CO_PSK),
        common::FuzzRole::Cu => bootstrap_rotated_cu(ctx, &ROTATED_CU_PSK),
    };
    SessionGuard::new(ctx, handshake)
}

/// Compare authenticated bytes and the nonce, ignoring only the stored IV suffix.
fn equivalent_key(key: &[u8], pristine: &[u8]) -> bool {
    key.len() == pristine.len()
        && key[..IGNORED_IV.start] == pristine[..IGNORED_IV.start]
        && key[IGNORED_IV.end..] == pristine[IGNORED_IV.end..]
}

/// Predict transport and handler validation in their actual rejection order.
fn expected(
    request: &SignRequest<'_>,
    sid: u16,
    active: bool,
    pristine: &[u8],
    wrong_kind: bool,
    auth_only: bool,
) -> Expected {
    let req = request.req;
    if !active {
        return Expected::Reject(DdiError::DdiStatus(DdiStatus::FileHandleNoExistingSession));
    }
    if req.session_id != sid {
        return Expected::Reject(DdiError::DdiStatus(
            DdiStatus::FileHandleSessionIdDoesNotMatch,
        ));
    }
    if req.masked_key.len() > MASKED_MLDSA_KEY_MAX_LEN
        || req.mu.len() != tsra_ddi_tbor_types::MLDSA_MU_LEN
    {
        return Expected::Reject(DdiError::TborStatus(TborStatus::TborInvalidFixedLength));
    }
    if ![
        MLDSA_HEDGE_PREFERRED,
        MLDSA_HEDGE_REQUIRED,
        MLDSA_HEDGE_DETERMINISTIC,
    ]
    .contains(&req.hedge)
    {
        return Expected::Reject(DdiError::TborStatus(TborStatus::InvalidArg));
    }
    if request.shifted {
        return Expected::Reject(DdiError::TborStatus(TborStatus::TborNonCanonicalLayout));
    }
    if wrong_kind {
        return Expected::Reject(DdiError::TborStatus(TborStatus::InvalidKeyType));
    }
    if equivalent_key(&req.masked_key, pristine) {
        Expected::Success
    } else if auth_only {
        Expected::Reject(DdiError::TborStatus(
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        ))
    } else {
        Expected::BadEnvelope
    }
}

/// Check signature size, DMA completeness, and independent external-mu validity.
fn check_signature(p: &MlDsaParams, pk: &MlDsaPublicKey, mu: &[u8], signature: &[u8]) {
    assert_eq!(signature.len(), p.sig_len, "{} signature length", p.name);
    assert_not_truncated_at_page(signature, p.name);
    assert!(
        Verifier::verify(&mut MlDsaAlgo::external_mu(), pk, mu, signature)
            .expect("host external-mu verification must run"),
        "{} signature must authenticate the submitted mu",
        p.name,
    );
}

/// Verify output, repeat deterministic/selected hedged signs, and change mu.
fn check_success(
    ctx: &TestCtx,
    input: &FuzzInput,
    p: &MlDsaParams,
    pub_key: &[u8],
    req: &TborMlDsaSignReq,
    resp: &TborMlDsaSignResp,
) {
    let pk = MlDsaPublicKey::from_bytes(pub_key).expect("import generated public key");
    check_signature(p, &pk, &req.mu, &resp.signature);
    let mut bad_mu = req.mu.clone();
    bad_mu[usize::from(input.offset) % req.mu.len()] ^= input.mask | 1;
    assert!(
        !Verifier::verify(&mut MlDsaAlgo::external_mu(), &pk, &bad_mu, &resp.signature)
            .expect("host negative verification must run"),
        "signature must not authenticate modified mu",
    );
    if req.hedge == MLDSA_HEDGE_DETERMINISTIC || input.switches & 1 != 0 {
        let repeat = ctx.tbor(req).expect("repeat valid sign");
        check_signature(p, &pk, &req.mu, &repeat.signature);
        if req.hedge == MLDSA_HEDGE_DETERMINISTIC {
            assert_eq!(resp.signature, repeat.signature, "deterministic sign");
        } else {
            assert_ne!(resp.signature, repeat.signature, "hedged sign");
        }
    }
}

/// Construct one bounded scenario and assert its independently predicted result.
fn exercise(ctx: &TestCtx, input: &FuzzInput) {
    let scenario = input.scenario;
    let p = PARAMS[usize::from(input.params) % PARAMS.len()];
    let session = session(
        ctx,
        input,
        matches!(scenario, Scenario::Local | Scenario::Ephemeral),
    );
    let sid = session.session_id();
    let scope = match scenario {
        Scenario::Local => common::KEY_SCOPE_LOCAL,
        Scenario::Ephemeral => common::KEY_SCOPE_EPHEMERAL,
        _ => common::KEY_SCOPE_SESSION,
    };
    let key = ctx
        .tbor(&TborMlDsaGenerateKeyReq {
            session_id: sid,
            scope,
            key_kind: p.key_kind,
        })
        .expect("generate genuine ML-DSA signing key");
    assert_eq!(key.masked_key.len(), p.masked_key_len);
    assert_eq!(key.pub_key.len(), p.pub_key_len);
    assert_not_truncated_at_page(&key.masked_key, p.name);
    let mut req = TborMlDsaSignReq {
        session_id: sid,
        masked_key: key.masked_key.clone(),
        mu: payload(input, tsra_ddi_tbor_types::MLDSA_MU_LEN),
        hedge: HEDGE_MODES[usize::from(input.hedge) % HEDGE_MODES.len()],
    };
    match scenario {
        Scenario::Valid
        | Scenario::ShiftedLayout
        | Scenario::Local
        | Scenario::Ephemeral
        | Scenario::ClosedSession => {}
        Scenario::ArbitraryHedge => req.hedge = input.hedge,
        Scenario::InvalidHedge => {
            req.hedge = INVALID_HEDGE_MODES[usize::from(input.hedge) % INVALID_HEDGE_MODES.len()]
        }
        Scenario::ArbitrarySession => req.session_id = input.session_id,
        Scenario::MismatchedSession => {
            req.session_id = sid.wrapping_add(1 + input.session_id % u16::MAX)
        }
        Scenario::MuBoundary => {
            let mu_len = tsra_ddi_tbor_types::MLDSA_MU_LEN;
            let lengths = [0, 1, mu_len - 1, mu_len, mu_len + 1, MU_MAX_FUZZ_LEN];
            req.mu = payload(input, lengths[usize::from(input.length) % lengths.len()]);
        }
        Scenario::MuLength => {
            req.mu = payload(input, usize::from(input.length) % (MU_MAX_FUZZ_LEN + 1))
        }
        Scenario::RawMu => req.mu = input.bytes[..input.bytes.len().min(MU_MAX_FUZZ_LEN)].to_vec(),
        Scenario::RawKey => req.masked_key = input.bytes.clone(),
        Scenario::FlipKey => common::EnvelopeMutation::FlipByte {
            offset: input.offset,
            mask: input.mask,
        }
        .apply(&mut req.masked_key),
        Scenario::TruncateKey => {
            common::EnvelopeMutation::Truncate { len: input.length }.apply(&mut req.masked_key)
        }
        Scenario::AppendKey => common::EnvelopeMutation::Append(
            input.bytes[..input.bytes.len().min(EXTRA_BYTES)].to_vec(),
        )
        .apply(&mut req.masked_key),
        Scenario::CorruptTag => {
            let last = req.masked_key.len() - 1;
            req.masked_key[last] ^= input.mask | 1;
        }
        Scenario::IgnoredIv => {
            req.masked_key[IGNORED_IV.start + usize::from(input.offset) % IGNORED_IV.len()] ^=
                input.mask | 1;
        }
        Scenario::WrongKeyType => {
            req.masked_key = ctx
                .tbor(&TborMlKemGenerateKeyReq {
                    session_id: sid,
                    scope,
                    key_kind: ML_KEM_512.key_kind,
                })
                .expect("generate authenticated wrong-class key")
                .masked_key;
        }
        Scenario::OversizedKey => req
            .masked_key
            .resize(MASKED_MLDSA_KEY_MAX_LEN + 1, input.fill),
        Scenario::KeyBoundary => {
            let lengths = [
                0,
                1,
                aead_envelope::HEADER_LEN - 1,
                aead_envelope::HEADER_LEN,
                aead_envelope::HEADER_LEN + aead_envelope::AeadAlg::AesGcm256.iv_len() - 1,
                aead_envelope::HEADER_LEN + aead_envelope::AeadAlg::AesGcm256.iv_len(),
                MASKED_KEY_ENVELOPE_LEN - 1,
                MASKED_KEY_ENVELOPE_LEN,
                p.masked_key_len - 1,
                p.masked_key_len,
                MASKED_MLDSA_KEY_MAX_LEN,
                MASKED_MLDSA_KEY_MAX_LEN + 1,
            ];
            req.masked_key.resize(
                lengths[usize::from(input.length) % lengths.len()],
                input.fill,
            );
        }
        Scenario::Combined => {
            if input.switches & 1 != 0 {
                req.hedge = input.hedge;
            }
            if input.switches & SWITCH_SESSION != 0 {
                req.session_id = input.session_id;
            }
            if input.switches & SWITCH_MU != 0 {
                req.mu = payload(input, usize::from(input.length) % (MU_MAX_FUZZ_LEN + 1));
            }
            if input.switches & SWITCH_KEY != 0 {
                common::EnvelopeMutation::FlipByte {
                    offset: input.offset,
                    mask: input.mask,
                }
                .apply(&mut req.masked_key);
            }
        }
        Scenario::CorruptNonce => {
            req.masked_key[aead_envelope::HEADER_LEN + usize::from(input.offset) % GCM_IV_LEN] ^=
                input.mask | 1
        }
        Scenario::CorruptLabel => {
            req.masked_key[LABEL_START + usize::from(input.offset) % aead::KEY_LABEL_MAX] ^=
                input.mask | 1
        }
        Scenario::ExtendKey => req
            .masked_key
            .extend_from_slice(&payload(input, EXTRA_BYTES)),
    }
    let active = scenario != Scenario::ClosedSession;
    let live_session = if active {
        Some(session)
    } else {
        session.close().expect("close fixture before stale-id sign");
        None
    };
    let request = SignRequest {
        req: &req,
        shifted: scenario == Scenario::ShiftedLayout,
    };
    let predicted = expected(
        &request,
        sid,
        active,
        &key.masked_key,
        scenario == Scenario::WrongKeyType,
        matches!(
            scenario,
            Scenario::CorruptTag | Scenario::CorruptNonce | Scenario::CorruptLabel
        ),
    );
    let result = ctx.tbor(&request);
    match predicted {
        Expected::Success => match result {
            Ok(resp) => check_success(ctx, input, p, &key.pub_key, &req, &resp),
            // Deterministic signing is optional; Windows CNG rejects it.
            Err(DdiError::TborStatus(TborStatus::UnsupportedCmd))
                if req.hedge == MLDSA_HEDGE_DETERMINISTIC => {}
            Err(err) => panic!("valid ML-DSA scenario {scenario:?} failed: {err}"),
        },
        Expected::Reject(rejection) => {
            let err = result.expect_err("invalid ML-DSA sign unexpectedly succeeded");
            match rejection {
                DdiError::DdiStatus(status) => ctx.assert_unknown_session_rejects(&err, status),
                DdiError::TborStatus(status) => assertions::assert_fw_rejects(&err, status),
                other => unreachable!("predicted {other:?}"),
            }
        }
        Expected::BadEnvelope => {
            let err = result.expect_err("malformed ML-DSA envelope unexpectedly accepted");
            assert!(
                matches!(err, DdiError::TborStatus(status) if [
                    TborStatus::InvalidArg,
                    TborStatus::MaskedKeyDecodeFailed,
                    TborStatus::UnsupportedKeyScope,
                    TborStatus::AesGcmDecryptTagDoesNotMatch,
                ].contains(&status)),
                "unexpected envelope rejection in ML-DSA scenario {scenario:?}: {err}",
            );
        }
    }
    if let Some(session) = live_session {
        session.close().expect("close actual fixture session");
    }
}

/// Cover every scenario and parameter set independently of corpus discovery.
fn baseline_sweep() {
    for (index, &scenario) in Scenario::SCENARIOS.iter().enumerate() {
        if Scenario::SCENARIOS[..index].contains(&scenario) {
            continue;
        }
        for params in 0..PARAMS.len() {
            let input = FuzzInput {
                scenario,
                role: common::FuzzRole::Co,
                params: params as u8,
                hedge: MLDSA_HEDGE_PREFERRED,
                session_id: 0,
                length: 1,
                offset: 0,
                mask: 1,
                switches: 1 | SWITCH_SESSION | SWITCH_MU | SWITCH_KEY,
                fill: 0x5a,
                bytes: vec![0x5a],
            };
            common::common_fuzz_test(&|ctx, _path| exercise(ctx, &input));
        }
    }
}

fuzz_target!(
    init: {
        static BASELINE: Once = Once::new();
        BASELINE.call_once(baseline_sweep);
    },
    |input: FuzzInput| {
        common::common_fuzz_test(&|ctx, _path| exercise(ctx, &input));
    }
);
