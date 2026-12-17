// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Structured ML-KEM key-generation fuzzing with a state-aware, exact oracle.
//!
//! Frequent session-scoped successes reach key generation without partition
//! setup. Independent fixtures exercise provisioned and unavailable scopes,
//! both roles, isolated rejects, and combined-invalid validation precedence.
//! Selected successes also exercise encapsulation and masked-key use; this
//! does not prove shared-secret agreement or cover PAL faults and DMA wiping.

#![no_main]

#[path = "../../common.rs"]
mod common;

use libfuzzer_sys::arbitrary::*;
use libfuzzer_sys::*;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::pqc::*;
use tsra_ddi_tbor_test_harness::*;
use tsra_ddi_tbor_types::*;

const FIXTURE_CHOICE_COUNT: u8 = 16;
const FINALIZED_FIXTURE_START: u8 = 13;
const FINALIZED_FIXTURE_END: u8 = 14;
const SECURITY_DOMAIN_FIXTURE: u8 = 15;
const ROLE_CU_MASK: u8 = 1;
const COMBINED_FIELDS_MASK: u8 = 1;
const COMBINED_SESSION_MASK: u8 = 2;
const KEY_USE_CHECK_MASK: u8 = 15;
const SESSION_CHOICE_COUNT: u8 = 8;
const SESSION_BOUNDARIES: [u16; 5] = [0, 1, i16::MAX as u16, 1 << (u16::BITS - 1), u16::MAX];
const INVALID_KEY_KINDS: [u8; 4] = [
    0,
    MLKEM_KEY_KIND_512_SEED - 1,
    MLKEM_KEY_KIND_1024_SEED + 1,
    u8::MAX,
];
const PRE_FINAL_SCOPES: &[u8] = &[common::KEY_SCOPE_SESSION];
const FINALIZED_SCOPES: &[u8] = &[
    common::KEY_SCOPE_SESSION,
    common::KEY_SCOPE_EPHEMERAL,
    common::KEY_SCOPE_LOCAL,
];
const SECURITY_DOMAIN_SCOPES: &[u8] = &[
    common::KEY_SCOPE_SESSION,
    common::KEY_SCOPE_EPHEMERAL,
    common::KEY_SCOPE_LOCAL,
    common::KEY_SCOPE_SECURITY_DOMAIN,
];

/// Masking-key provisioning established independently of request field values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FixtureState {
    BeforeFinal,
    Finalized,
    SecurityDomain,
}

/// Isolated mutations and combined faults start from a valid request.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Valid,
    NamedScope,
    ArbitraryScope,
    InvalidKind,
    ArbitraryKind,
    MismatchedSession,
    ArbitrarySession,
    ClosedSession,
    DefaultPsk,
    ScopeAndKind,
    Combined,
}

/// Fixture, role, and controls vary independently of the named scenario.
///
/// Fixture modulo 16: 0..=12 pre-final, 13..=14 finalized, 15 security domain.
/// Role parity selects CO/CU. Controls select boundaries, optional combined
/// faults in closed/default sessions, and a functional check when divisible
/// by 16. Default-PSK scenarios always use an unprovisioned fixture.
#[derive(Arbitrary, Debug)]
struct FuzzInput {
    scenario: Scenario,
    fixture: u8,
    role: u8,
    controls: u8,
    session_id: u16,
    scope: u8,
    key_kind: u8,
}

impl FuzzInput {
    /// Favor cheap pre-final sessions without coupling provisioning to scope.
    fn fixture_state(&self) -> FixtureState {
        if self.scenario == Scenario::DefaultPsk {
            return FixtureState::BeforeFinal;
        }
        match self.fixture % FIXTURE_CHOICE_COUNT {
            FINALIZED_FIXTURE_START..=FINALIZED_FIXTURE_END => FixtureState::Finalized,
            SECURITY_DOMAIN_FIXTURE => FixtureState::SecurityDomain,
            _ => FixtureState::BeforeFinal,
        }
    }

    /// Construct valid baselines, isolated rejects, and unrestricted fields.
    fn request(&self, active_id: u16, fixture: FixtureState) -> TborMlKemGenerateKeyReq {
        let scopes = match fixture {
            FixtureState::BeforeFinal => PRE_FINAL_SCOPES,
            FixtureState::Finalized => FINALIZED_SCOPES,
            FixtureState::SecurityDomain => SECURITY_DOMAIN_SCOPES,
        };
        let params = [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024];
        let mut req = TborMlKemGenerateKeyReq {
            session_id: active_id,
            scope: scopes[usize::from(self.scope) % scopes.len()],
            key_kind: params[usize::from(self.key_kind) % params.len()].key_kind,
        };
        match self.scenario {
            Scenario::NamedScope => req.scope = common::derive_valid_key_scope(self.scope),
            Scenario::ArbitraryScope => req.scope = self.scope,
            Scenario::InvalidKind => {
                req.key_kind =
                    INVALID_KEY_KINDS[usize::from(self.controls) % INVALID_KEY_KINDS.len()];
            }
            Scenario::ArbitraryKind => req.key_kind = self.key_kind,
            Scenario::MismatchedSession => {
                req.session_id ^= 1u16 << (u32::from(self.session_id) % u16::BITS);
            }
            Scenario::ArbitrarySession => {
                req.session_id = SESSION_BOUNDARIES
                    .get(usize::from(self.controls % SESSION_CHOICE_COUNT))
                    .copied()
                    .unwrap_or(self.session_id);
            }
            Scenario::ClosedSession | Scenario::DefaultPsk
                if self.controls & COMBINED_FIELDS_MASK != 0 =>
            {
                req.scope = self.scope;
                req.key_kind = self.key_kind;
                if self.controls & COMBINED_SESSION_MASK != 0 {
                    req.session_id = self.session_id;
                }
            }
            Scenario::ScopeAndKind | Scenario::Combined => {
                req.scope = self.scope;
                req.key_kind = self.key_kind;
                if self.scenario == Scenario::Combined {
                    req.session_id = self.session_id;
                }
            }
            Scenario::Valid | Scenario::ClosedSession | Scenario::DefaultPsk => {}
        }
        req
    }
}

/// Provision with CO before switching roles, or retain an unrotated PSK.
fn open_session<'a>(
    ctx: &'a TestCtx,
    input: &FuzzInput,
    fixture: FixtureState,
) -> SessionGuard<'a> {
    let role = if input.role & ROLE_CU_MASK == 0 {
        common::FuzzRole::Co
    } else {
        common::FuzzRole::Cu
    };
    if input.scenario == Scenario::DefaultPsk {
        return ctx
            .open_session(role.psk_id(), role.suite())
            .expect("open default-PSK session");
    }

    if fixture != FixtureState::BeforeFinal {
        let co = SessionGuard::new(ctx, bootstrap_rotated_co(ctx, &ROTATED_CO_PSK));
        match fixture {
            FixtureState::Finalized => common::finalize_partition(ctx, co.handshake()),
            FixtureState::SecurityDomain => {
                common::create_test_security_domain(ctx, co.handshake());
            }
            FixtureState::BeforeFinal => unreachable!(),
        }
        if matches!(role, common::FuzzRole::Co) {
            return co;
        }
        co.close().expect("close provisioning CO before opening CU");
    }
    let handshake = match role {
        common::FuzzRole::Co => bootstrap_rotated_co(ctx, &ROTATED_CO_PSK),
        common::FuzzRole::Cu => bootstrap_rotated_cu(ctx, &ROTATED_CU_PSK),
    };
    SessionGuard::new(ctx, handshake)
}

/// Predict rejection from actual fields and independently established state.
///
/// Handle binding precedes the default-PSK gate, then the handler checks the
/// key kind and finally resolves the masking key, after generating the keypair.
/// `None` requires success; unexpected transport or decoding errors never pass.
fn expected_rejection(
    req: &TborMlKemGenerateKeyReq,
    active_id: u16,
    closed: bool,
    default_psk: bool,
    fixture: FixtureState,
) -> Option<DdiError> {
    if closed {
        return Some(DdiError::DdiStatus(DdiStatus::FileHandleNoExistingSession));
    }
    if req.session_id != active_id {
        return Some(DdiError::DdiStatus(
            DdiStatus::FileHandleSessionIdDoesNotMatch,
        ));
    }
    if default_psk {
        return Some(DdiError::TborStatus(TborStatus::DefaultPskMustRotate));
    }
    if !matches!(
        req.key_kind,
        MLKEM_KEY_KIND_512_SEED | MLKEM_KEY_KIND_768_SEED | MLKEM_KEY_KIND_1024_SEED
    ) {
        return Some(DdiError::TborStatus(TborStatus::InvalidArg));
    }
    let available = match req.scope {
        common::KEY_SCOPE_SESSION => true,
        common::KEY_SCOPE_EPHEMERAL | common::KEY_SCOPE_LOCAL => {
            fixture != FixtureState::BeforeFinal
        }
        common::KEY_SCOPE_SECURITY_DOMAIN => fixture == FixtureState::SecurityDomain,
        _ => false,
    };
    if available {
        None
    } else {
        Some(DdiError::TborStatus(TborStatus::UnsupportedKeyScope))
    }
}

/// Check parameter-specific lengths and reject empty or zero-filled outputs.
fn check_response(
    req: &TborMlKemGenerateKeyReq,
    resp: &TborMlKemGenerateKeyResp,
) -> &'static MlKemParams {
    let params = match req.key_kind {
        MLKEM_KEY_KIND_512_SEED => &ML_KEM_512,
        MLKEM_KEY_KIND_768_SEED => &ML_KEM_768,
        MLKEM_KEY_KIND_1024_SEED => &ML_KEM_1024,
        _ => panic!("unsupported key kind unexpectedly succeeded"),
    };
    assert_eq!(resp.pub_key.len(), params.pub_key_len);
    assert_eq!(resp.masked_key.len(), params.masked_key_len);
    assert!(resp.pub_key.len() <= MLKEM_PUB_KEY_MAX_LEN);
    assert!(resp.masked_key.len() <= MASKED_MLKEM_KEY_MAX_LEN);
    assert!(resp.pub_key.iter().any(|&byte| byte != 0));
    assert!(resp.masked_key.iter().any(|&byte| byte != 0));
    assert_not_truncated_at_page(&resp.pub_key, params.name);
    assert_not_truncated_at_page(&resp.masked_key, params.name);
    params
}

/// Exercise generated key material without comparing randomized masked secrets.
///
/// Successful decapsulation checks usable masking metadata and permissions,
/// not keypair agreement: ML-KEM can implicitly reject an incorrect ciphertext.
fn check_key_use(
    ctx: &TestCtx,
    req: &TborMlKemGenerateKeyReq,
    resp: TborMlKemGenerateKeyResp,
    params: &MlKemParams,
) {
    let encap = ctx
        .tbor(&TborMlKemEncapsulateReq {
            session_id: req.session_id,
            scope: req.scope,
            pub_key: resp.pub_key,
        })
        .expect("generated public key must support encapsulation");
    assert_eq!(encap.ciphertext.len(), params.ciphertext_len);
    assert_eq!(
        encap.masked_shared_secret.len(),
        MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
    );
    assert!(encap.ciphertext.iter().any(|&byte| byte != 0));
    assert!(encap.masked_shared_secret.iter().any(|&byte| byte != 0));
    let decap = ctx
        .tbor(&TborMlKemDecapsulateReq {
            session_id: req.session_id,
            scope: req.scope,
            masked_key: resp.masked_key,
            ciphertext: encap.ciphertext,
        })
        .expect("generated masked private key must support decapsulation");
    assert_eq!(
        decap.masked_shared_secret.len(),
        MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
    );
    assert!(decap.masked_shared_secret.iter().any(|&byte| byte != 0));
}

fuzz_target!(|input: FuzzInput| {
    common::common_fuzz_test(&|ctx, _path| {
        let fixture = input.fixture_state();
        let session = open_session(ctx, &input, fixture);
        let active_id = session.session_id();
        let closed = input.scenario == Scenario::ClosedSession;
        let default_psk = input.scenario == Scenario::DefaultPsk;
        let live_session = if closed {
            session.close().expect("close session before negative test");
            None
        } else {
            Some(session)
        };
        let req = input.request(active_id, fixture);
        let expected = expected_rejection(&req, active_id, closed, default_psk, fixture);
        match expected {
            Some(rejection) => {
                ctx.expect_session_reject(&req, &rejection);
            }
            None => {
                let resp = ctx
                    .tbor(&req)
                    .expect("valid ML-KEM generation must succeed");
                let params = check_response(&req, &resp);
                if input.controls & KEY_USE_CHECK_MASK == 0 {
                    check_key_use(ctx, &req, resp, params);
                }
            }
        }
        if let Some(session) = live_session {
            session.close().expect("close fuzz session");
        }
    });
});
