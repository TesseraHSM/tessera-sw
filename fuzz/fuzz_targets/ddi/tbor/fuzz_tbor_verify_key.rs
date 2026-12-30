// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Structured VerifyKey requests with authentic keys and independent rejection oracles.
//!
//! Structured controls select both roles, provisioned scopes, key families,
//! session transitions, and isolated faults. Small inputs can synthesize large blobs.
//! Framing and scope checks precede the provenance-based authentication oracle;
//! it assumes altered authenticated bytes cannot forge a GCM tag. The four unused
//! stored-IV suffix bytes are deliberately excluded from the authenticity comparison.
//! Metadata corruption without a new tag exercises authentication rejection, not
//! post-authentication metadata-invariant rejection. No masking secrets are needed.

#![no_main]

#[path = "../../common.rs"]
mod common;

use std::sync::OnceLock;

use libfuzzer_sys::arbitrary::*;
use libfuzzer_sys::*;
use tsra_crypto::*;
use tsra_ddi_interface::DdiError;
use tsra_ddi_interface::DdiResult;
use tsra_ddi_mbor_types::AES_BLOCK_SIZE;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::*;
use tsra_ddi_tbor_types::*;
use tsra_fw_core_crypto_key_masking::aead::MaskedKeyMetadata;

const ROLE_CU_MASK: u8 = 1;
const SCOPE_CHOICE_COUNT: u8 = 16;
const SESSION_SCOPE_CHOICE_END: u8 = 11;
const EPHEMERAL_SCOPE_CHOICE: u8 = 12;
const LOCAL_SCOPE_CHOICE_START: u8 = 13;
const LOCAL_SCOPE_CHOICE_END: u8 = 14;
const PERSISTENT_SCOPES: [u8; 3] = [
    common::KEY_SCOPE_EPHEMERAL,
    common::KEY_SCOPE_LOCAL,
    common::KEY_SCOPE_SECURITY_DOMAIN,
];
const LABEL_MODE_COUNT: u8 = 4;
const LABEL_EMPTY: u8 = 0;
const LABEL_MAXIMUM: u8 = 1;
const LABEL_BELOW_MAXIMUM: u8 = 2;
const MUTATION_MODE_COUNT: u8 = 4;
const MUTATION_NONE: u8 = 0;
const MUTATION_FLIP: u8 = 1;
const MUTATION_TRUNCATE: u8 = 2;
const MUTATION_APPEND_MAX_LEN: u8 = 32;
const PARAMETER_SET_COUNT: usize = 3;
const RSA_MODULUS_LENGTHS: [usize; PARAMETER_SET_COUNT] = [256, 384, RSA_MOD_EXP_MAX_LEN];
const UNWRAPPING_KEY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const UNWRAPPING_KEY_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
const KEY_FAMILY_CHOICE_COUNT: u8 = 16;
const AES_FAMILY_CHOICE_END: u8 = 5;
const ECC_FAMILY_CHOICE_START: u8 = 6;
const ECC_FAMILY_CHOICE_END: u8 = 9;
const HMAC_FAMILY_CHOICE: u8 = 10;
const AES_XTS_FAMILY_CHOICE: u8 = 11;
const RSA_FAMILY_CHOICE: u8 = 12;
const RSA_CRT_FAMILY_CHOICE: u8 = 13;
const MLDSA_FAMILY_CHOICE: u8 = 14;
const ECC_DERIVE_MASK: u8 = 1;
const HMAC_KEY_LENGTH_RANGES: [(u8, u8); PARAMETER_SET_COUNT] = [(32, 64), (48, 128), (64, 128)];
const NONZERO_MUTATION_MASK: u8 = 1;
const HEADER_ALGORITHM_OFFSET: usize = aead_envelope::FORMAT_TAG.len();
const HEADER_RESERVED_OFFSET: usize = HEADER_ALGORITHM_OFFSET + core::mem::size_of::<u8>();
const HEADER_AAD_OFFSET: usize = HEADER_RESERVED_OFFSET + core::mem::size_of::<u8>();
const METADATA_LEN: usize = core::mem::size_of::<MaskedKeyMetadata>();
const AAD_GRANULARITY: usize = aead_envelope::AeadAlg::AesGcm256.aad_granularity();
const AAD_LENGTH_BOUNDARIES: [u16; 7] = [
    0,
    AAD_GRANULARITY as u16,
    (METADATA_LEN - AAD_GRANULARITY) as u16,
    METADATA_LEN as u16,
    (METADATA_LEN + AAD_GRANULARITY) as u16,
    (METADATA_LEN + 1) as u16,
    aead_envelope::MAX_AAD_LEN as u16,
];
const USAGE_FLAGS_OFFSET: usize = core::mem::offset_of!(MaskedKeyMetadata, usage_flags);
const USAGE_FLAGS_LEN: usize = core::mem::size_of::<u64>();
const KEY_SCOPE_SHIFT: u32 = 17;
const KEY_SCOPE_MASK: u8 = 0b111;
const KEY_SCOPE_BYTE_OFFSET: usize = USAGE_FLAGS_OFFSET + (KEY_SCOPE_SHIFT / u8::BITS) as usize;
const KEY_SCOPE_BYTE_SHIFT: u32 = KEY_SCOPE_SHIFT % u8::BITS;
const KEY_SCOPE_BYTE_MASK: u8 = KEY_SCOPE_MASK << KEY_SCOPE_BYTE_SHIFT;
const INVALID_FORMAT_TAG_BYTE: u8 = 0;
const DEFAULT_PSK_BLOB_LEN: usize = 64;

/// Single faults reach deep paths; combined faults exercise early-gate precedence.
#[derive(Arbitrary, Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Valid,
    ArbitrarySession,
    MismatchedSession,
    ClosedSession,
    WrongMaskingSession,
    PersistedReopen,
    DefaultPsk,
    HeaderMagic,
    HeaderAlgorithm,
    HeaderReserved,
    HeaderAad,
    Nonce,
    IgnoredIvSuffix,
    Metadata,
    Scope,
    Ciphertext,
    Tag,
    Mutation,
    Boundary,
    RawMalformed,
    RawExploratory,
    WrongAad,
    UnalignedPayload,
    AlignedAppend,
    SessionAndLength,
    DefaultAndFraming,
    ClosedAndFraming,
    MissingScope,
}

/// Named controls retain bounded blob synthesis independently of corpus length.
#[derive(Arbitrary, Debug)]
struct FuzzInput {
    scenario: Scenario,
    key_family: u8,
    parameter: u8,
    scope: u8,
    role: u8,
    label_mode: u8,
    control: u8,
    mask: u8,
    offset: u16,
    length: u16,
    session_id: u16,
    fill: u8,
    bytes: Vec<u8>,
}

impl FuzzInput {
    /// Select the harness's canonical CO/authenticated or CU/plaintext profile.
    fn role(&self) -> common::FuzzRole {
        if self.role & ROLE_CU_MASK == 0 {
            common::FuzzRole::Co
        } else {
            common::FuzzRole::Cu
        }
    }

    /// Favor cheap session scope while retaining every provisioned masking scope.
    fn scope(&self) -> u8 {
        match self.scenario {
            Scenario::WrongMaskingSession | Scenario::MissingScope => common::KEY_SCOPE_SESSION,
            Scenario::PersistedReopen => {
                PERSISTENT_SCOPES[usize::from(self.scope) % PERSISTENT_SCOPES.len()]
            }
            _ => match self.scope % SCOPE_CHOICE_COUNT {
                0..=SESSION_SCOPE_CHOICE_END => common::KEY_SCOPE_SESSION,
                EPHEMERAL_SCOPE_CHOICE => common::KEY_SCOPE_EPHEMERAL,
                LOCAL_SCOPE_CHOICE_START..=LOCAL_SCOPE_CHOICE_END => common::KEY_SCOPE_LOCAL,
                _ => common::KEY_SCOPE_SECURITY_DOMAIN,
            },
        }
    }

    /// Repeat fuzzed bytes or the fallback fill byte to a caller-bounded length.
    fn bytes(&self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| {
                self.bytes
                    .get(index % self.bytes.len().max(1))
                    .copied()
                    .unwrap_or(self.fill)
            })
            .collect()
    }

    /// Exercise empty, interior, and maximum producer labels without invalid setup.
    fn label(&self) -> Vec<u8> {
        let len = match self.label_mode % LABEL_MODE_COUNT {
            LABEL_EMPTY => 0,
            LABEL_MAXIMUM => TBOR_KEY_LABEL_MAX_LEN,
            LABEL_BELOW_MAXIMUM => TBOR_KEY_LABEL_MAX_LEN - 1,
            _ => usize::from(self.length) % (TBOR_KEY_LABEL_MAX_LEN + 1),
        };
        self.bytes(len)
    }

    /// Reuse shared envelope mutations, preserving zero-mask and empty-append no-ops.
    fn mutation(&self) -> common::EnvelopeMutation {
        match self.control % MUTATION_MODE_COUNT {
            MUTATION_NONE => common::EnvelopeMutation::None,
            MUTATION_FLIP => common::EnvelopeMutation::FlipByte {
                offset: self.offset,
                mask: self.mask,
            },
            MUTATION_TRUNCATE => common::EnvelopeMutation::Truncate { len: self.length },
            _ => common::EnvelopeMutation::Append(
                self.bytes(usize::from(self.fill % (MUTATION_APPEND_MAX_LEN + 1))),
            ),
        }
    }
}

/// Import immutable host RSA material through the real OAEP/KWP producer command.
fn import_rsa(ctx: &TestCtx, session_id: u16, scope: u8, input: &FuzzInput) -> Vec<u8> {
    static KEYS: [OnceLock<Vec<u8>>; PARAMETER_SET_COUNT] =
        [const { OnceLock::new() }; PARAMETER_SET_COUNT];
    let size = usize::from(input.parameter) % RSA_MODULUS_LENGTHS.len();
    let der = KEYS[size].get_or_init(|| {
        RsaPrivateKey::generate(RSA_MODULUS_LENGTHS[size])
            .expect("host RSA fixture generation")
            .to_vec()
            .expect("host RSA fixture export")
    });
    let start = std::time::Instant::now();
    let wire = loop {
        match ctx.tbor(&TborGetUnwrappingKeyReq { session_id }) {
            Ok(resp) => break resp.pub_key,
            Err(DdiError::TborStatus(status))
                if status == TborStatus::PendingKeyGeneration
                    && start.elapsed() < UNWRAPPING_KEY_TIMEOUT =>
            {
                std::thread::sleep(UNWRAPPING_KEY_POLL_INTERVAL);
            }
            Err(err) => panic!("GetUnwrappingKey fixture failed: {err:?}"),
        }
    };
    let modulus_len = wire.len() - core::mem::size_of::<u32>();
    let mut public_be = dev_rev(&wire[..modulus_len]);
    public_be.extend(dev_rev(&wire[modulus_len..]));
    let public = RsaPublicKey::from_hsm_bytes(&public_be).expect("unwrapping public key");
    let kek_bytes =
        Rng::rand_vec(aead_envelope::AeadAlg::AesGcm256.key_len()).expect("host KEK generation");
    let mut wrapped = Encrypter::encrypt_vec(
        &mut RsaEncryptAlgo::with_oaep_padding(HashAlgo::sha256(), None),
        &public,
        &kek_bytes,
    )
    .expect("OAEP fixture wrapping");
    dev_rev_in_place(&mut wrapped);
    let kek = AesKey::from_bytes(&kek_bytes).expect("AES fixture KEK");
    wrapped.extend(
        Encrypter::encrypt_vec(&mut AesKeyWrapPadAlgo::default(), &kek, der)
            .expect("KWP fixture wrapping"),
    );
    ctx.tbor(&TborUnwrapKeyReq {
        session_id,
        scope,
        key_class: if input.key_family % KEY_FAMILY_CHOICE_COUNT == RSA_FAMILY_CHOICE {
            KEY_CLASS_RSA
        } else {
            KEY_CLASS_RSA_CRT
        },
        key_usage: KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        oaep_hash_algo: HASH_ALGO_SHA256,
        wrapped_blob: wrapped,
        key_label: input.label(),
    })
    .expect("RSA import fixture")
    .masked_key
}

/// Produce one authentic key, weighting inexpensive AES/ECC ahead of RSA and PQC.
fn generate_key(ctx: &TestCtx, session_id: u16, scope: u8, input: &FuzzInput) -> Vec<u8> {
    let parameter = usize::from(input.parameter) % PARAMETER_SET_COUNT;
    let key_label = input.label();
    let masked = match input.key_family % KEY_FAMILY_CHOICE_COUNT {
        0..=AES_FAMILY_CHOICE_END => {
            ctx.tbor(&TborAesGenerateKeyReq {
                session_id,
                scope,
                key_size: [
                    common::AesKeySize::Aes128,
                    common::AesKeySize::Aes192,
                    common::AesKeySize::Aes256,
                ][parameter]
                    .to_tbor(),
                key_usage: KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                key_label,
            })
            .expect("AES fixture generation")
            .masked_key
        }
        ECC_FAMILY_CHOICE_START..=ECC_FAMILY_CHOICE_END => {
            ctx.tbor(&TborEccGenerateKeyReq {
                session_id,
                scope,
                curve: [
                    common::EccCurve::P256,
                    common::EccCurve::P384,
                    common::EccCurve::P521,
                ][parameter]
                    .to_tbor(),
                key_usage: if input.fill & ECC_DERIVE_MASK == 0 {
                    KEY_USAGE_SIGN
                } else {
                    KEY_USAGE_DERIVE
                },
                key_label,
            })
            .expect("ECC fixture generation")
            .masked_key
        }
        HMAC_FAMILY_CHOICE => {
            let (min, max) = HMAC_KEY_LENGTH_RANGES[parameter];
            ctx.tbor(&TborHmacGenerateKeyReq {
                session_id,
                scope,
                hash_algo: [HMAC_HASH_SHA256, HMAC_HASH_SHA384, HMAC_HASH_SHA512][parameter],
                key_length: min + input.fill % (max - min + 1),
                key_label,
            })
            .expect("HMAC fixture generation")
            .masked_key
        }
        AES_XTS_FAMILY_CHOICE => {
            ctx.tbor(&TborAesXtsGenerateKeyReq {
                session_id,
                scope,
                key_usage: KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                key_label,
            })
            .expect("AES-XTS fixture generation")
            .masked_key
        }
        RSA_FAMILY_CHOICE | RSA_CRT_FAMILY_CHOICE => import_rsa(ctx, session_id, scope, input),
        MLDSA_FAMILY_CHOICE => {
            let params = [&pqc::ML_DSA_44, &pqc::ML_DSA_65, &pqc::ML_DSA_87][parameter];
            let resp = ctx
                .tbor(&TborMlDsaGenerateKeyReq {
                    session_id,
                    scope,
                    key_kind: params.key_kind,
                })
                .expect("ML-DSA fixture generation");
            assert_eq!(resp.masked_key.len(), params.masked_key_len);
            resp.masked_key
        }
        _ => {
            let params = [&pqc::ML_KEM_512, &pqc::ML_KEM_768, &pqc::ML_KEM_1024][parameter];
            let resp = ctx
                .tbor(&TborMlKemGenerateKeyReq {
                    session_id,
                    scope,
                    key_kind: params.key_kind,
                })
                .expect("ML-KEM fixture generation");
            assert_eq!(resp.masked_key.len(), params.masked_key_len);
            resp.masked_key
        }
    };
    assert!(masked.len() <= VERIFY_KEY_MASKED_KEY_MAX_LEN);
    pqc::assert_not_truncated_at_page(&masked, "VerifyKey fixture");
    masked
}

/// Provision masking keys through CO and switch to the requested role on the same handle.
fn setup<'ctx>(ctx: &'ctx TestCtx, input: &FuzzInput, scope: u8) -> SessionGuard<'ctx> {
    let co = SessionGuard::new(ctx, bootstrap_rotated_co(ctx, &ROTATED_CO_PSK));
    match scope {
        common::KEY_SCOPE_EPHEMERAL | common::KEY_SCOPE_LOCAL => {
            common::finalize_partition(ctx, co.handshake());
        }
        common::KEY_SCOPE_SECURITY_DOMAIN => {
            common::create_test_security_domain(ctx, co.handshake());
        }
        _ => {}
    }
    match input.role() {
        common::FuzzRole::Co => co,
        common::FuzzRole::Cu => {
            co.close().expect("close provisioning CO session");
            SessionGuard::new(ctx, bootstrap_rotated_cu(ctx, &ROTATED_CU_PSK))
        }
    }
}

/// Close and reopen under the already-rotated role PSK without resetting partition state.
fn reopen<'ctx>(
    ctx: &'ctx TestCtx,
    session: SessionGuard<'ctx>,
    role: &common::FuzzRole,
) -> SessionGuard<'ctx> {
    session.close().expect("close originating session");
    let psk = match role {
        common::FuzzRole::Co => &ROTATED_CO_PSK,
        common::FuzzRole::Cu => &ROTATED_CU_PSK,
    };
    let options = SessionOpenInitOptions::new(role.psk_id(), role.suite()).with_psk(psk);
    let pending = ctx
        .session_open_init_with_options(options)
        .expect("replacement session init");
    SessionGuard::new(
        ctx,
        ctx.session_open_finish(pending)
            .expect("replacement session finish"),
    )
}

/// Select lengths on both sides of framing, producer, and schema boundaries.
fn boundary_len(original_len: usize, selector: u8) -> usize {
    let alg = aead_envelope::AeadAlg::AesGcm256;
    let header = aead_envelope::HEADER_LEN;
    let aad = header + alg.iv_len();
    let payload = aad + METADATA_LEN;
    let minimum = payload + alg.tag_len();
    let lengths = [
        0,
        1,
        header - 1,
        header,
        aad - 1,
        aad,
        payload - 1,
        payload,
        minimum - 1,
        minimum,
        minimum + 1,
        original_len - 1,
        original_len,
        original_len + 1,
        VERIFY_KEY_MASKED_KEY_MAX_LEN - 1,
        VERIFY_KEY_MASKED_KEY_MAX_LEN,
        VERIFY_KEY_MASKED_KEY_MAX_LEN + 1,
    ];
    lengths[usize::from(selector) % lengths.len()]
}

/// Mutate a clone of an authentic envelope, retaining isolated and no-op cases.
fn mutate(masked: &mut Vec<u8>, input: &FuzzInput) {
    let env = aead_envelope::inspect(masked).expect("producer envelope framing");
    let iv_len = env.iv.len();
    let aad_len = env.aad.len();
    let payload_len = env.payload.len();
    let tag_len = env.tag.len();
    let aad = aead_envelope::HEADER_LEN + env.iv.len();
    let payload = aad + aad_len;
    let tag = masked.len() - tag_len;
    let offset = usize::from(input.offset);
    let mask = input.mask | NONZERO_MUTATION_MASK;
    match input.scenario {
        Scenario::HeaderMagic => masked[offset % aead_envelope::FORMAT_TAG.len()] ^= mask,
        Scenario::HeaderAlgorithm => masked[HEADER_ALGORITHM_OFFSET] = input.control,
        Scenario::HeaderReserved => masked[HEADER_RESERVED_OFFSET] ^= mask,
        Scenario::HeaderAad => {
            let len =
                AAD_LENGTH_BOUNDARIES[usize::from(input.control) % AAD_LENGTH_BOUNDARIES.len()];
            masked[HEADER_AAD_OFFSET..aead_envelope::HEADER_LEN]
                .copy_from_slice(&len.to_be_bytes());
        }
        Scenario::Nonce => masked[aead_envelope::HEADER_LEN + offset % GCM_IV_LEN] ^= mask,
        Scenario::IgnoredIvSuffix => {
            let suffix = aead_envelope::HEADER_LEN + GCM_IV_LEN;
            masked[suffix + offset % (iv_len - GCM_IV_LEN)] ^= mask;
        }
        Scenario::Metadata => masked[aad + offset % aad_len] ^= mask,
        Scenario::Scope | Scenario::MissingScope => {
            let scope = if input.scenario == Scenario::MissingScope {
                PERSISTENT_SCOPES[usize::from(input.control) % PERSISTENT_SCOPES.len()]
            } else {
                input.control & KEY_SCOPE_MASK
            };
            let scope_byte = &mut masked[aad + KEY_SCOPE_BYTE_OFFSET];
            *scope_byte = (*scope_byte & !KEY_SCOPE_BYTE_MASK) | (scope << KEY_SCOPE_BYTE_SHIFT);
        }
        Scenario::Ciphertext => masked[payload + offset % payload_len] ^= mask,
        Scenario::Tag => masked[tag + offset % tag_len] ^= mask,
        Scenario::Mutation => {
            let mutation = input.mutation();
            let noop = mutation.is_noop(masked);
            let original = masked.clone();
            mutation.apply(masked);
            assert_eq!(noop, *masked == original, "shared mutation no-op contract");
        }
        Scenario::Boundary => {
            masked.resize(boundary_len(masked.len(), input.control), input.fill);
        }
        Scenario::RawMalformed | Scenario::RawExploratory => {
            *masked = input.bytes(usize::from(input.length) % (VERIFY_KEY_MASKED_KEY_MAX_LEN + 2));
            if input.scenario == Scenario::RawMalformed && !masked.is_empty() {
                masked[0] = INVALID_FORMAT_TAG_BYTE;
            }
        }
        Scenario::WrongAad => {
            masked[HEADER_AAD_OFFSET..aead_envelope::HEADER_LEN]
                .copy_from_slice(&0u16.to_be_bytes());
        }
        Scenario::UnalignedPayload => masked.push(input.fill),
        Scenario::AlignedAppend => masked.extend(input.bytes(AES_BLOCK_SIZE)),
        Scenario::SessionAndLength => masked.resize(VERIFY_KEY_MASKED_KEY_MAX_LEN + 1, 0),
        Scenario::ClosedAndFraming => masked.clear(),
        _ => {}
    }
}

/// Compare all meaningful envelope bytes, ignoring only the unused stored-IV suffix.
fn same_authenticated_envelope(masked: &[u8], original: &[u8]) -> bool {
    let suffix = aead_envelope::HEADER_LEN + GCM_IV_LEN;
    let aad = aead_envelope::HEADER_LEN + aead_envelope::AeadAlg::AesGcm256.iv_len();
    masked.len() == original.len()
        && masked.len() >= aad
        && masked[..suffix] == original[..suffix]
        && masked[aad..] == original[aad..]
}

/// Predict schema, framing, scope, then authentication outcomes before submission.
fn expected_blob(
    masked: &[u8],
    original: &[u8],
    provisioned_scope: u8,
    changed_session_key: bool,
) -> Option<TborStatus> {
    if masked.len() > VERIFY_KEY_MASKED_KEY_MAX_LEN {
        return Some(TborStatus::TborInvalidFixedLength);
    }
    let Ok(env) = aead_envelope::inspect(masked) else {
        return Some(TborStatus::InvalidArg);
    };
    if env.aad.len() != METADATA_LEN || !env.payload.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Some(TborStatus::MaskedKeyDecodeFailed);
    }
    let flags = u64::from_le_bytes(
        env.aad[USAGE_FLAGS_OFFSET..USAGE_FLAGS_OFFSET + USAGE_FLAGS_LEN]
            .try_into()
            .expect("metadata usage field"),
    );
    let scope = ((flags >> KEY_SCOPE_SHIFT) & u64::from(KEY_SCOPE_MASK)) as u8;
    let available = match scope {
        common::KEY_SCOPE_SESSION => true,
        common::KEY_SCOPE_EPHEMERAL | common::KEY_SCOPE_LOCAL => {
            provisioned_scope != common::KEY_SCOPE_SESSION
        }
        common::KEY_SCOPE_SECURITY_DOMAIN => provisioned_scope == common::KEY_SCOPE_SECURITY_DOMAIN,
        _ => false,
    };
    if !available {
        return Some(TborStatus::UnsupportedKeyScope);
    }
    if !changed_session_key && same_authenticated_envelope(masked, original) {
        None
    } else {
        Some(TborStatus::AesGcmDecryptTagDoesNotMatch)
    }
}

/// Assert both directions of the oracle, allowing socket-side session rejections.
fn check_result(
    result: DdiResult<TborVerifyKeyResp>,
    expected: Option<TborStatus>,
    scenario: Scenario,
) {
    match (result, expected) {
        (Ok(response), None) => assert_eq!(response, TborVerifyKeyResp),
        (Err(err), Some(status)) => {
            assertions::assert_session_rejects(&err, &DdiError::TborStatus(status))
        }
        (Ok(_), Some(status)) => {
            panic!("VerifyKey {scenario:?} unexpectedly succeeded; expected {status:?}");
        }
        (Err(err), None) => panic!("valid VerifyKey {scenario:?} failed: {err:?}"),
    }
}

/// Exercise default-PSK gating separately, including precedence over malformed framing.
fn default_psk_case(ctx: &TestCtx, input: &FuzzInput) {
    let role = input.role();
    let session = ctx
        .open_session(role.psk_id(), role.suite())
        .expect("default-PSK fixture session");
    let req = TborVerifyKeyReq {
        session_id: session.session_id(),
        masked_key: if input.scenario == Scenario::DefaultAndFraming {
            Vec::new()
        } else {
            input.bytes(DEFAULT_PSK_BLOB_LEN)
        },
    };
    check_result(
        ctx.tbor(&req),
        Some(TborStatus::DefaultPskMustRotate),
        input.scenario,
    );
    session.close().expect("close default-PSK session");
}

/// Run one state-isolated scenario and probe that rejection does not consume a valid key.
fn run_case(ctx: &TestCtx, input: &FuzzInput) {
    let scenario = input.scenario;
    if matches!(scenario, Scenario::DefaultPsk | Scenario::DefaultAndFraming) {
        default_psk_case(ctx, input);
        return;
    }
    let scope = input.scope();
    let mut session = setup(ctx, input, scope);
    let original = generate_key(ctx, session.session_id(), scope, input);
    let mut req = TborVerifyKeyReq {
        session_id: session.session_id(),
        masked_key: original.clone(),
    };
    mutate(&mut req.masked_key, input);
    let changed_session_key = scenario == Scenario::WrongMaskingSession;
    if matches!(
        scenario,
        Scenario::WrongMaskingSession | Scenario::PersistedReopen
    ) {
        session = reopen(ctx, session, &input.role());
        req.session_id = session.session_id();
    }
    let active = session.session_id();
    match scenario {
        Scenario::ArbitrarySession => req.session_id = input.session_id,
        Scenario::MismatchedSession | Scenario::SessionAndLength => {
            req.session_id = active.wrapping_add(1);
        }
        _ => {}
    }
    let closed = matches!(
        scenario,
        Scenario::ClosedSession | Scenario::ClosedAndFraming
    );
    let live_session = if closed {
        session.close().expect("close negative-case session");
        None
    } else {
        Some(session)
    };
    let expected: Option<DdiError> = if closed {
        Some(DdiError::DdiStatus(DdiStatus::FileHandleNoExistingSession))
    } else if req.session_id != active {
        Some(DdiError::DdiStatus(
            DdiStatus::FileHandleSessionIdDoesNotMatch,
        ))
    } else {
        expected_blob(&req.masked_key, &original, scope, changed_session_key)
            .map(DdiError::TborStatus)
    };
    match &expected {
        Some(rejection) => {
            ctx.expect_session_reject(&req, rejection);
        }
        None => check_result(ctx.tbor(&req), None, scenario),
    }
    if live_session.is_some() && !changed_session_key {
        let pristine = TborVerifyKeyReq {
            session_id: active,
            masked_key: original,
        };
        check_result(ctx.tbor(&pristine), None, scenario);
        if expected.is_none() {
            check_result(ctx.tbor(&req), None, scenario);
        }
    }
    if let Some(session) = live_session {
        session.close().expect("close fuzz session");
    }
}

fuzz_target!(|input: FuzzInput| {
    common::common_fuzz_test(&|ctx, _path| run_case(ctx, &input));
});
