// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Structured ML-KEM encapsulation with a state-aware, bidirectional oracle.
//!
//! Frequent seeded-key successes reach encapsulation and masking for every
//! parameter set. Other scenarios isolate session, scope, length, canonical-key,
//! and in-place layout rejects, or combine arbitrary request fields to check
//! precedence. Key validity is predicted independently from FIPS 203's packed
//! coefficients and cross-checked against the host importer. This does not
//! independently verify ciphertext mathematics or inject PAL allocation faults.

#![no_main]

#[path = "../../common.rs"]
mod common;

use std::sync::Once;

use libfuzzer_sys::arbitrary::*;
use libfuzzer_sys::*;
use tsra_crypto as crypto;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_codec::*;
use tsra_ddi_tbor_test_harness::pqc::*;
use tsra_ddi_tbor_test_harness::*;
use tsra_ddi_tbor_types::*;

/// Independent FIPS 203 coefficient modulus and trailing public seed length.
const MODULUS: u16 = 3329;
const RHO_LEN: usize = 32;
const COEFFICIENT_BITS: u32 = 12;
const COEFFICIENT_LIMIT: u16 = 1 << COEFFICIENT_BITS;
const NIBBLE_BITS: u32 = 4;
const NIBBLE_MASK: u8 = (1 << NIBBLE_BITS) - 1;
const PACKED_PAIR_LEN: usize = 3;
const PACKED_PAIR_LAST_BYTE: usize = PACKED_PAIR_LEN - 1;
const BINARY_COEFFICIENT_CHOICES: u16 = 2;
const OVERSIZE_LENGTH_CHOICES: usize = 2;
const KEY_MODE_RHO: u8 = 2;
const KEY_MODE_BOUNDARY: u8 = 3;
const KEY_MODE_POLYNOMIAL: u8 = 4;
const KEY_MODE_INVALID_COEFFICIENT: u8 = 5;
const KEY_MODE_RAW: u8 = 6;
const KEY_MODE_LENGTH_BOUNDARY: u8 = 7;
const KEY_MODE_OVERSIZED: u8 = 8;
const KEY_MODE_LENGTH: u8 = 9;
const KEY_MODE_COUNT: u8 = 10;
const ENCAPSULATE_TOC_COUNT: usize = 3;
const PADDING_TOC_INDEX: usize = 2;
const PUBLIC_KEY_TOC_INDEX: usize = 2;
const SHIFTED_LAYOUT_SWITCH: u8 = 0x80;
const MAX_GAP_TOC_ENTRIES: usize = 16;
const PARTITION_SCOPES: &[u8] = &[
    common::KEY_SCOPE_SESSION,
    common::KEY_SCOPE_EPHEMERAL,
    common::KEY_SCOPE_LOCAL,
];

/// Harness-owned parameter sizes, also used to classify final request bytes.
const PARAMETER_SET_COUNT: usize = 3;
const PARAMS: [&MlKemParams; PARAMETER_SET_COUNT] = [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024];

/// Partition/session state established independently of the fuzzed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lifecycle {
    Unfinalized,
    Finalized,
    SecurityDomain,
    Closed,
    DefaultPsk,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    SeededKey,
    CanonicalKey,
    MutateRho,
    BoundaryCoefficients,
    DeviceKey,
    Partition,
    SecurityDomain,
    ArbitraryScope,
    DefaultPsk,
    ClosedSession,
    MismatchedSession,
    ArbitrarySession,
    KeyBoundary,
    InvalidCoefficient,
    MutatePolynomial,
    RawKey,
    OversizedKey,
    KeyLength,
    ShiftedLayout,
    Combined,
    FinalizedScope,
    SecurityDomainScope,
    DefaultPskCombined,
    ClosedCombined,
    MismatchedCombined,
    ArbitraryFields,
}

impl Scenario {
    const SCENARIOS: [Self; 32] = {
        use Scenario::*;
        // Preserve the compact corpus format and success-biased distribution.
        [
            SeededKey,
            SeededKey,
            SeededKey,
            SeededKey,
            CanonicalKey,
            MutateRho,
            BoundaryCoefficients,
            DeviceKey,
            Partition,
            SecurityDomain,
            ArbitraryScope,
            DefaultPsk,
            ClosedSession,
            MismatchedSession,
            ArbitrarySession,
            KeyBoundary,
            InvalidCoefficient,
            MutateRho,
            MutatePolynomial,
            CanonicalKey,
            RawKey,
            OversizedKey,
            KeyLength,
            ShiftedLayout,
            Combined,
            FinalizedScope,
            SecurityDomainScope,
            DefaultPskCombined,
            ClosedCombined,
            MismatchedCombined,
            DeviceKey,
            ArbitraryFields,
        ]
    };

    fn from_byte(byte: u8) -> Self {
        Self::SCENARIOS[usize::from(byte) % Self::SCENARIOS.len()]
    }
}

/// Twelve little-endian control bytes followed by a bounded binary payload.
///
/// Controls are scenario, role, parameter set, session ID (u16), scope, key mode,
/// length (u16), offset (u16), and XOR mask. Missing controls default to zero,
/// so even an empty corpus entry exercises a successful encapsulation.
#[derive(Debug)]
struct FuzzInput {
    scenario: Scenario,
    role: u8,
    params: u8,
    session_id: u16,
    scope: u8,
    key_mode: u8,
    length: u16,
    offset: u16,
    mask: u8,
    bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    /// Decode compact controls and retain at most one oversized public key.
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        Ok(Self {
            scenario: Scenario::from_byte(u.arbitrary().unwrap_or_default()),
            role: u.arbitrary().unwrap_or_default(),
            params: u.arbitrary().unwrap_or_default(),
            session_id: u.arbitrary().unwrap_or_default(),
            scope: u.arbitrary().unwrap_or_default(),
            key_mode: u.arbitrary().unwrap_or_default(),
            length: u.arbitrary().unwrap_or_default(),
            offset: u.arbitrary().unwrap_or_default(),
            mask: u.arbitrary().unwrap_or_default(),
            bytes: u.bytes(u.len().min(MLKEM_PUB_KEY_MAX_LEN + 1))?.to_vec(),
        })
    }
}

impl FuzzInput {
    /// Keep costly provisioning uncommon while retaining each lifecycle.
    fn lifecycle(&self) -> Lifecycle {
        match self.scenario {
            Scenario::Partition | Scenario::FinalizedScope => Lifecycle::Finalized,
            Scenario::SecurityDomain | Scenario::SecurityDomainScope => Lifecycle::SecurityDomain,
            Scenario::DefaultPsk | Scenario::DefaultPskCombined => Lifecycle::DefaultPsk,
            Scenario::ClosedSession | Scenario::ClosedCombined => Lifecycle::Closed,
            _ => Lifecycle::Unfinalized,
        }
    }

    /// Repeat fuzzed bytes to make exact-size inputs reachable from short seeds.
    fn repeated_bytes(&self, len: usize) -> Vec<u8> {
        if self.bytes.is_empty() {
            vec![0; len]
        } else {
            self.bytes.iter().copied().cycle().take(len).collect()
        }
    }

    /// Choose isolated key mutations or combine them with arbitrary scalars.
    fn key_mode(&self) -> u8 {
        match self.scenario {
            Scenario::CanonicalKey => 1,
            Scenario::MutateRho => KEY_MODE_RHO,
            Scenario::BoundaryCoefficients => KEY_MODE_BOUNDARY,
            Scenario::MutatePolynomial => KEY_MODE_POLYNOMIAL,
            Scenario::InvalidCoefficient => KEY_MODE_INVALID_COEFFICIENT,
            Scenario::RawKey => KEY_MODE_RAW,
            Scenario::KeyBoundary => KEY_MODE_LENGTH_BOUNDARY,
            Scenario::OversizedKey => KEY_MODE_OVERSIZED,
            Scenario::KeyLength => KEY_MODE_LENGTH,
            Scenario::Combined
            | Scenario::DefaultPskCombined
            | Scenario::ClosedCombined
            | Scenario::MismatchedCombined
            | Scenario::ArbitraryFields => self.key_mode % KEY_MODE_COUNT,
            _ => 0,
        }
    }
}

/// Open the selected role only after CO has provisioned administrative state.
///
/// Default-PSK scenarios deliberately bypass both PSK-rotation helpers.
fn open_session<'a>(ctx: &'a TestCtx, input: &FuzzInput) -> SessionGuard<'a> {
    let lifecycle = input.lifecycle();
    let role = if input.role & 1 == 0 {
        common::FuzzRole::Co
    } else {
        common::FuzzRole::Cu
    };
    if lifecycle == Lifecycle::DefaultPsk {
        return ctx
            .open_session(role.psk_id(), role.suite())
            .expect("open default-PSK session");
    }
    if matches!(lifecycle, Lifecycle::Finalized | Lifecycle::SecurityDomain) {
        let co = SessionGuard::new(ctx, bootstrap_rotated_co(ctx, &ROTATED_CO_PSK));
        if lifecycle == Lifecycle::SecurityDomain {
            common::create_test_security_domain(ctx, co.handshake());
        } else {
            common::finalize_partition(ctx, co.handshake());
        }
        if matches!(role, common::FuzzRole::Co) {
            return co;
        }
        co.close().expect("close administrative CO session");
    }
    let handshake = match role {
        common::FuzzRole::Co => bootstrap_rotated_co(ctx, &ROTATED_CO_PSK),
        common::FuzzRole::Cu => bootstrap_rotated_cu(ctx, &ROTATED_CU_PSK),
    };
    SessionGuard::new(ctx, handshake)
}

/// Derive a genuine public key from a fuzz-controlled, bounded host seed.
fn seeded_public_key(input: &FuzzInput, p: &MlKemParams) -> Vec<u8> {
    let variant = match p.key_kind {
        MLKEM_KEY_KIND_512_SEED => crypto::MlKemVariant::MlKem512,
        MLKEM_KEY_KIND_768_SEED => crypto::MlKemVariant::MlKem768,
        MLKEM_KEY_KIND_1024_SEED => crypto::MlKemVariant::MlKem1024,
        _ => unreachable!("harness ML-KEM parameter set"),
    };
    let seed = input.repeated_bytes(crypto::MLKEM_SEED_LEN);
    let private = crypto::MlKemPrivateKey::from_seed(variant, &seed).expect("host ML-KEM keygen");
    let public = crypto::PrivateKey::public_key(&private).expect("derive host ML-KEM public key");
    let bytes = crypto::ExportableKey::to_vec(&public).expect("export host ML-KEM public key");
    assert_eq!(bytes.len(), p.pub_key_len);
    bytes
}

/// Decode the two little-endian 12-bit coefficients packed into three bytes.
fn coefficients(bytes: &[u8]) -> (u16, u16) {
    (
        u16::from(bytes[0]) | (u16::from(bytes[1] & NIBBLE_MASK) << u8::BITS),
        u16::from(bytes[1] >> NIBBLE_BITS)
            | (u16::from(bytes[PACKED_PAIR_LAST_BYTE]) << NIBBLE_BITS),
    )
}

/// Encode two coefficients that fit in the 12-bit FIPS 203 representation.
fn write_coefficients(bytes: &mut [u8], first: u16, second: u16) {
    bytes[0] = first as u8;
    bytes[1] = ((first >> u8::BITS) | (second << NIBBLE_BITS)) as u8;
    bytes[PACKED_PAIR_LAST_BYTE] = (second >> NIBBLE_BITS) as u8;
}

/// Check canonical polynomial coefficients without constraining the rho seed.
///
/// Call only after identifying a supported public-key length.
fn canonical_public_key(bytes: &[u8]) -> bool {
    bytes[..bytes.len() - RHO_LEN]
        .chunks_exact(PACKED_PAIR_LEN)
        .all(|chunk| {
            let (first, second) = coefficients(chunk);
            first < MODULUS && second < MODULUS
        })
}

/// Construct generated, canonical, mutated, malformed, or arbitrary key bytes.
fn public_key(ctx: &TestCtx, input: &FuzzInput, p: &MlKemParams, session_id: u16) -> Vec<u8> {
    if input.scenario == Scenario::DeviceKey {
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id,
                scope: common::KEY_SCOPE_SESSION,
                key_kind: p.key_kind,
            })
            .expect("independent session-scoped device key generation");
        assert_eq!(key.pub_key.len(), p.pub_key_len);
        assert!(canonical_public_key(&key.pub_key));
        return key.pub_key;
    }

    let mut key = seeded_public_key(input, p);
    let polynomial_len = p.pub_key_len - RHO_LEN;
    let pair_offset =
        (usize::from(input.offset) % (polynomial_len / PACKED_PAIR_LEN)) * PACKED_PAIR_LEN;
    match input.key_mode() {
        1 => {
            key = input.repeated_bytes(p.pub_key_len);
            for chunk in key[..polynomial_len].chunks_exact_mut(PACKED_PAIR_LEN) {
                let (first, second) = coefficients(chunk);
                write_coefficients(chunk, first % MODULUS, second % MODULUS);
            }
        }
        KEY_MODE_RHO => {
            key[polynomial_len + usize::from(input.offset) % RHO_LEN] ^= input.mask;
        }
        KEY_MODE_BOUNDARY => {
            write_coefficients(
                &mut key[pair_offset..pair_offset + PACKED_PAIR_LEN],
                MODULUS - 1,
                u16::from(input.mask) % BINARY_COEFFICIENT_CHOICES,
            );
        }
        KEY_MODE_POLYNOMIAL => {
            key[usize::from(input.offset) % polynomial_len] ^= input.mask;
        }
        KEY_MODE_INVALID_COEFFICIENT => {
            let (_, second) = coefficients(&key[pair_offset..pair_offset + PACKED_PAIR_LEN]);
            let invalid = MODULUS + input.length % (COEFFICIENT_LIMIT - MODULUS);
            write_coefficients(
                &mut key[pair_offset..pair_offset + PACKED_PAIR_LEN],
                invalid,
                second,
            );
        }
        KEY_MODE_RAW => key = input.repeated_bytes(p.pub_key_len),
        KEY_MODE_LENGTH_BOUNDARY => {
            let lengths = [
                0,
                1,
                p.pub_key_len - 1,
                p.pub_key_len,
                p.pub_key_len + 1,
                MLKEM_PUB_KEY_MAX_LEN,
                MLKEM_PUB_KEY_MAX_LEN + 1,
            ];
            key.resize(lengths[usize::from(input.length) % lengths.len()], 0);
        }
        KEY_MODE_OVERSIZED => key.resize(MLKEM_PUB_KEY_MAX_LEN + 1, 0),
        KEY_MODE_LENGTH => {
            key = input.repeated_bytes(
                usize::from(input.length) % (MLKEM_PUB_KEY_MAX_LEN + OVERSIZE_LENGTH_CHOICES),
            );
        }
        _ => {}
    }
    key
}

/// A local adapter that moves key data without changing the three-field schema.
struct EncapsulateRequest {
    req: TborMlKemEncapsulateReq,
    gap: usize,
}

impl TborOpReq for EncapsulateRequest {
    const OPCODE: u8 = TborMlKemEncapsulateReq::OPCODE;
    type OpResp = TborMlKemEncapsulateResp;

    /// Preserve the actual request's handle/session ownership checks.
    fn get_session_id(&self) -> Option<u16> {
        self.req.get_session_id()
    }

    /// Keep the command in-session even for the relocated-data scenario.
    fn session_ctrl(&self) -> SessionControlKind {
        self.req.session_ctrl()
    }

    /// Encode a padding region, then remove only its TOC slot and backpatch.
    ///
    /// The remaining key offset still points past the unreferenced gap. The
    /// ordinary codec accepts this frame, but the handler must reject its
    /// noncanonical in-place location before invoking encapsulation.
    fn encode_request<'b>(
        &self,
        buf: &'b mut [u8],
        api_rev: (u16, u16),
    ) -> core::result::Result<&'b [u8], EncodeError> {
        if self.gap == 0 {
            return self.req.encode_request(buf, api_rev);
        }
        let len = RequestEncoder::new(buf, api_rev, Self::OPCODE)
            .with_toc_slots(ENCAPSULATE_TOC_COUNT + 1)?
            .session_id(self.req.session_id)?
            .uint8(self.req.scope)?
            .padding(self.gap)?
            .buffer(&self.req.pub_key)?
            .finish()?
            .len();
        let padding_toc = REQ_HEADER_LEN + PADDING_TOC_INDEX * TOC_ENTRY_LEN;
        buf.copy_within(padding_toc + TOC_ENTRY_LEN..len, padding_toc);
        Request::write_header(
            buf,
            &Request::new(api_rev, Self::OPCODE),
            ENCAPSULATE_TOC_COUNT,
        );
        let frame = &buf[..len - TOC_ENTRY_LEN];
        let view = RequestView::parse(frame).expect("relocated request must be structurally valid");
        assert_eq!(view.toc_count(), ENCAPSULATE_TOC_COUNT);
        assert_eq!(view.toc_entry(0), TocEntry::SessionId(self.req.session_id));
        assert_eq!(view.toc_entry(1), TocEntry::Uint8(self.req.scope));
        let TocEntry::Buffer(key) = view.toc_entry(PUBLIC_KEY_TOC_INDEX) else {
            panic!("relocated key must retain its buffer TOC type");
        };
        assert_eq!(key, self.req.pub_key);
        assert_eq!(
            key.as_ptr() as usize - frame.as_ptr() as usize,
            REQ_HEADER_LEN + view.toc_count() * TOC_ENTRY_LEN + self.gap,
        );
        Ok(frame)
    }
}

/// Construct valid baselines, single-field rejects, or combined-invalid cases.
fn request(ctx: &TestCtx, input: &FuzzInput, session_id: u16) -> EncapsulateRequest {
    let scenario = input.scenario;
    let p = PARAMS[usize::from(input.params) % PARAMS.len()];
    let pub_key = public_key(ctx, input, p, session_id);
    let scope = match scenario {
        Scenario::Partition => PARTITION_SCOPES[usize::from(input.scope) % PARTITION_SCOPES.len()],
        Scenario::SecurityDomain => common::KEY_SCOPE_SECURITY_DOMAIN,
        Scenario::ArbitraryScope
        | Scenario::Combined
        | Scenario::FinalizedScope
        | Scenario::SecurityDomainScope
        | Scenario::DefaultPskCombined
        | Scenario::ClosedCombined
        | Scenario::MismatchedCombined
        | Scenario::ArbitraryFields => input.scope,
        _ => common::KEY_SCOPE_SESSION,
    };
    let session_id = match scenario {
        Scenario::MismatchedSession | Scenario::MismatchedCombined => {
            session_id ^ (1u16 << (u32::from(input.session_id) % u16::BITS))
        }
        Scenario::ArbitrarySession | Scenario::Combined => input.session_id,
        _ => session_id,
    };
    let gap = if scenario == Scenario::ShiftedLayout
        || (scenario == Scenario::Combined && input.key_mode & SHIFTED_LAYOUT_SWITCH != 0)
    {
        (usize::from(input.offset) % MAX_GAP_TOC_ENTRIES + 1) * TOC_ENTRY_LEN
    } else {
        0
    };
    EncapsulateRequest {
        req: TborMlKemEncapsulateReq {
            session_id,
            scope,
            pub_key,
        },
        gap,
    }
}

/// Predict the first rejection from the final bytes and actual fixture state.
///
/// Transport binding precedes dispatch's PSK gate, schema maximum length,
/// handler length/layout checks, PAL key import, and finally masking scope.
/// The host encoder does not enforce this schema's max_len; max+1 reaches FW.
fn expected_rejection(
    request: &EncapsulateRequest,
    bound_session: Option<u16>,
    lifecycle: Lifecycle,
) -> Option<DdiError> {
    let req = &request.req;
    let Some(bound_session) = bound_session else {
        return Some(DdiError::DdiStatus(DdiStatus::FileHandleNoExistingSession));
    };
    if req.session_id != bound_session {
        return Some(DdiError::DdiStatus(
            DdiStatus::FileHandleSessionIdDoesNotMatch,
        ));
    }
    if lifecycle == Lifecycle::DefaultPsk {
        return Some(DdiError::TborStatus(TborStatus::DefaultPskMustRotate));
    }
    if req.pub_key.len() > MLKEM_PUB_KEY_MAX_LEN {
        return Some(DdiError::TborStatus(TborStatus::TborInvalidFixedLength));
    }
    if !PARAMS.iter().any(|p| p.pub_key_len == req.pub_key.len()) {
        return Some(DdiError::TborStatus(TborStatus::InvalidArg));
    }
    if request.gap != 0 {
        return Some(DdiError::TborStatus(TborStatus::TborNonCanonicalLayout));
    }
    let canonical = canonical_public_key(&req.pub_key);
    assert_eq!(
        <crypto::MlKemPublicKey as crypto::ImportableKey>::from_bytes(&req.pub_key).is_ok(),
        canonical,
        "independent coefficient predicate disagrees with host ML-KEM import",
    );
    if !canonical {
        return Some(DdiError::TborStatus(TborStatus::InvalidArg));
    }
    let available = match req.scope {
        common::KEY_SCOPE_SESSION => true,
        common::KEY_SCOPE_EPHEMERAL | common::KEY_SCOPE_LOCAL => {
            matches!(lifecycle, Lifecycle::Finalized | Lifecycle::SecurityDomain)
        }
        common::KEY_SCOPE_SECURITY_DOMAIN => lifecycle == Lifecycle::SecurityDomain,
        _ => false,
    };
    if available {
        None
    } else {
        Some(DdiError::TborStatus(TborStatus::UnsupportedKeyScope))
    }
}

/// Enforce exact rejection statuses or validate every successful response.
fn check_request(
    ctx: &TestCtx,
    request: &EncapsulateRequest,
    bound_session: Option<u16>,
    lifecycle: Lifecycle,
) {
    let expected = expected_rejection(request, bound_session, lifecycle);
    if let Some(rejection) = expected {
        ctx.expect_session_reject(request, &rejection);
        return;
    }
    let p = PARAMS
        .iter()
        .find(|p| p.pub_key_len == request.req.pub_key.len())
        .expect("successful request must identify a supported parameter set");
    let response = ctx
        .tbor(request)
        .expect("valid ML-KEM encapsulation must succeed");
    assert_eq!(response.ciphertext.len(), p.ciphertext_len);
    assert_eq!(
        response.masked_shared_secret.len(),
        MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
    );
    assert!(response.ciphertext.iter().any(|&byte| byte != 0));
    assert!(response.masked_shared_secret.iter().any(|&byte| byte != 0));
    assert_not_truncated_at_page(&response.ciphertext, p.name);
    assert_not_truncated_at_page(&response.masked_shared_secret, p.name);
}

/// Construct one scenario and check it against the actual fixture state.
fn exercise(ctx: &TestCtx, input: &FuzzInput) {
    let lifecycle = input.lifecycle();
    let session = open_session(ctx, input);
    let session_id = session.session_id();
    let request = request(ctx, input, session_id);
    let session = if lifecycle == Lifecycle::Closed {
        session
            .close()
            .expect("close session before negative request");
        None
    } else {
        Some(session)
    };
    check_request(
        ctx,
        &request,
        session.as_ref().map(SessionGuard::session_id),
        lifecycle,
    );
    if let Some(session) = session {
        session.close().expect("close fuzz session");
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
                role: 0,
                params: params as u8,
                session_id: 0,
                scope: common::KEY_SCOPE_EPHEMERAL,
                key_mode: KEY_MODE_INVALID_COEFFICIENT,
                length: 1,
                offset: 0,
                mask: 1,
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
