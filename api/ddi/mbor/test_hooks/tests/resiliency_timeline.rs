// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resiliency timelines: the status each kind of request gets, and when,
//! across an NSSR or a firmware crash, for MBOR and TBOR sessions.
//!
//! Each case provisions the partition, opens sessions and creates keys, then
//! keeps issuing requests from several threads while it triggers the event.
//! It records every change in each request's result, timed from the event,
//! then walks the recovery steps in order and records each step's result.
//! Comparing the socket simulator with hardware shows which statuses the SDK
//! must handle, and for how long.
//!
//! The cases are ignored and assert nothing about recovery: a failed step is
//! reported, not raised, so one capture shows every step. Run one at a time:
//!
//! ```text
//! cargo nextest run -p tsra_ddi_mbor_test_hooks --test resiliency_timeline \
//!     --run-ignored only --no-capture --test-threads 1 <case>
//! ```
//!
//! - `TSRA_TIMELINE_SECS`: how long to observe after the event (default 15).
//! - `TSRA_TIMELINE_DIR`: also write each report to `<dir>/<case>.txt`.
//! - `TSRA_TIMELINE_CRASH`: the core to crash, `hsm` (default) or `admin`.
//! - Every poller has its own device handle, since hardware allows one
//!   session per file descriptor.
//! - MBOR cases need API revision 1.x.
//! - Crash cases need firmware with test hooks and are skipped otherwise,
//!   including on the socket simulator.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use common::*;
use parking_lot::Mutex;
use test_with_tracing::test;
use tsra_cred_encrypt::DeviceCredKey;
use tsra_ddi::*;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::DdiTestActionCrashReqInfo;
use tsra_ddi_mbor_test_hooks::DdiTestActionCrashType;
use tsra_ddi_mbor_test_hooks::DdiTestActionSocCpuId;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_cu;
use tsra_ddi_tbor_test_harness::x509_fixture::pta_pub_from_csr;
use tsra_ddi_tbor_test_harness::x509_fixture::PotaFixture;
use tsra_ddi_tbor_test_harness::SessionHandshake;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::TestPolicy;
use tsra_ddi_tbor_test_harness::CU_PSK_ID;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_test_harness::ROTATED_CU_PSK;
use tsra_ddi_tbor_types::TborHashReq;
use tsra_ddi_tbor_types::TborHmacGenerateKeyReq;
use tsra_ddi_tbor_types::TborHmacReq;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::DEFAULT_PSK_CO;
use tsra_ddi_tbor_types::DEFAULT_PSK_CU;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::HMAC_HASH_SHA256;
use tsra_ddi_tbor_types::MACH_SEED_LEN;
use tsra_ddi_tbor_types::POLICY_THUMBPRINT_LEN;

const REV: DdiApiRev = DdiApiRev { major: 1, minor: 0 };

/// Time between two requests of one poller.
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Time the pollers run before the event.
const WARM_UP: Duration = Duration::from_millis(500);

/// Message the TBOR probes hash and MAC.
const MSG: &[u8] = b"resiliency timeline";

/// TBOR key scopes (`HsmKeyScope` discriminants).
const SCOPE_SESSION: u8 = 1;
const SCOPE_EPHEMERAL: u8 = 2;
const SCOPE_LOCAL: u8 = 3;

#[derive(Clone, Copy)]
enum Event {
    Nssr,
    Crash,
}

impl Event {
    fn name(self) -> &'static str {
        match self {
            Event::Nssr => "nssr",
            Event::Crash => "crash",
        }
    }
}

/// Consecutive requests of one probe that got the same result.
struct Run {
    first: Instant,
    last: Instant,
    result: String,
    count: u32,
}

/// Results recorded during one case.
struct Timeline {
    event: Mutex<Option<Instant>>,
    runs: Mutex<BTreeMap<String, Vec<Run>>>,
    steps: Mutex<Vec<(Instant, String, String)>>,
}

impl Timeline {
    fn new() -> Self {
        Self {
            event: Mutex::new(None),
            runs: Mutex::new(BTreeMap::new()),
            steps: Mutex::new(Vec::new()),
        }
    }

    /// Records one request's result for `probe`, merged into the previous
    /// run when the result is the same.
    fn record(&self, probe: &str, result: String) {
        let now = Instant::now();
        let mut runs = self.runs.lock();
        let runs = runs.entry(probe.to_string()).or_default();
        match runs.last_mut() {
            Some(run) if run.result == result => {
                run.last = now;
                run.count += 1;
            }
            _ => runs.push(Run {
                first: now,
                last: now,
                result,
                count: 1,
            }),
        }
    }

    /// Records a recovery step's result.
    fn step(&self, name: &str, result: String) {
        println!("step: {name}: {result}");
        self.steps
            .lock()
            .push((Instant::now(), name.to_string(), result));
    }

    /// Milliseconds from the event to `at`, negative before it.
    fn ms(&self, at: Instant) -> i128 {
        let event = self.event.lock().unwrap_or(at);
        if at >= event {
            (at - event).as_millis() as i128
        } else {
            -((event - at).as_millis() as i128)
        }
    }

    fn report(&self, case: &str) {
        let mut out = String::new();
        writeln!(out, "== {case}").unwrap();
        for (probe, runs) in self.runs.lock().iter() {
            writeln!(out, "{probe}").unwrap();
            for run in runs {
                writeln!(
                    out,
                    "  {:>7} .. {:>7} ms  x{:<5} {}",
                    self.ms(run.first),
                    self.ms(run.last),
                    run.count,
                    run.result
                )
                .unwrap();
            }
        }
        writeln!(out, "recovery steps").unwrap();
        for (at, name, result) in self.steps.lock().iter() {
            writeln!(out, "  {:>7} ms  {name}: {result}", self.ms(*at)).unwrap();
        }
        println!("{out}");
        if let Ok(dir) = std::env::var("TSRA_TIMELINE_DIR") {
            std::fs::write(Path::new(&dir).join(format!("{case}.txt")), &out).unwrap();
        }
    }
}

/// Runs every poller in its own thread from [`WARM_UP`] before the event,
/// raised by `trigger`, until `TSRA_TIMELINE_SECS` after it.
fn observe(
    timeline: &Timeline,
    pollers: &[&(dyn Fn(&Timeline) + Sync)],
    trigger: impl FnOnce(&Timeline),
) {
    let secs = std::env::var("TSRA_TIMELINE_SECS")
        .ok()
        .and_then(|secs| secs.parse().ok())
        .unwrap_or(15);
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        for poll in pollers {
            let stop = &stop;
            scope.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    poll(timeline);
                    thread::sleep(POLL_INTERVAL);
                }
            });
        }
        thread::sleep(WARM_UP);
        *timeline.event.lock() = Some(Instant::now());
        trigger(timeline);
        thread::sleep(Duration::from_secs(secs));
        stop.store(true, Ordering::Relaxed);
    });
}

fn describe<T>(result: &DdiResult<T>) -> String {
    match result {
        Ok(_) => "Ok".to_string(),
        Err(err) => describe_err(err),
    }
}

fn describe_err(err: &DdiError) -> String {
    match err {
        DdiError::DdiStatus(status) => status_name(status.0),
        DdiError::TborStatus(status) => status_name(status.0),
        DdiError::DdiError(code) => format!("Completion({code:#x})"),
        other => format!("{other:?}"),
    }
}

/// Names a firmware status that recovery depends on.
fn status_name(code: u32) -> String {
    const NAMES: [(TborStatus, &str); 24] = [
        (TborStatus::InvalidArg, "InvalidArg"),
        (TborStatus::InternalError, "InternalError"),
        (TborStatus::UnsupportedCmd, "UnsupportedCmd"),
        (
            TborStatus::VaultSessionLimitReached,
            "VaultSessionLimitReached",
        ),
        (TborStatus::SessionNotFound, "SessionNotFound"),
        (TborStatus::KeyNotFound, "KeyNotFound"),
        (
            TborStatus::AesGcmDecryptTagDoesNotMatch,
            "AesGcmDecryptTagDoesNotMatch",
        ),
        (TborStatus::PendingKeyGeneration, "PendingKeyGeneration"),
        (TborStatus::NonceMismatch, "NonceMismatch"),
        (TborStatus::EccVerifyFailed, "EccVerifyFailed"),
        (TborStatus::MaskedKeyDecodeFailed, "MaskedKeyDecodeFailed"),
        (
            TborStatus::SessionNeedsRenegotiation,
            "SessionNeedsRenegotiation",
        ),
        (
            TborStatus::PartitionAlreadyProvisioned,
            "PartitionAlreadyProvisioned",
        ),
        (
            TborStatus::CredentialsNotEstablished,
            "CredentialsNotEstablished",
        ),
        (
            TborStatus::PartitionNotProvisioned,
            "PartitionNotProvisioned",
        ),
        (TborStatus::Bk3AlreadyInitialized, "Bk3AlreadyInitialized"),
        (TborStatus::SessionAuthFailure, "SessionAuthFailure"),
        (TborStatus::DefaultPskMustRotate, "DefaultPskMustRotate"),
        (TborStatus::DefaultPskChanged, "DefaultPskChanged"),
        (TborStatus::UnsupportedKeyScope, "UnsupportedKeyScope"),
        (TborStatus::PartFinalPtaMismatch, "PartFinalPtaMismatch"),
        (TborStatus::SessionTransportError, "SessionTransportError"),
        (TborStatus::PskChangeAlreadyUsed, "PskChangeAlreadyUsed"),
        (TborStatus::UndoLogFull, "UndoLogFull"),
    ];
    match NAMES.iter().find(|(status, _)| status.0 == code) {
        Some((_, name)) => format!("{name} ({code:#010x})"),
        None => format!("status {code:#010x}"),
    }
}

/// Crashes the core named by `TSRA_TIMELINE_CRASH` with a hard fault,
/// through the session `session_id` open on `dev`.
fn trigger_crash(dev: &<DdiTest as Ddi>::Dev, session_id: u16) -> DdiResult<()> {
    let cpu_id = match std::env::var("TSRA_TIMELINE_CRASH").as_deref() {
        Ok("admin") => DdiTestActionSocCpuId::Admin,
        _ => DdiTestActionSocCpuId::Hsm,
    };
    let request = TestActionRequest::TriggerCrash(DdiTestActionCrashReqInfo {
        crash_type: DdiTestActionCrashType::HardFault,
        cpu_id,
    });
    helper_test_action_cmd(dev, session_id, request).map(|_| ())
}

// ── MBOR ──────────────────────────────────────────────────────────────

/// Establishes the test credential, restoring `bmk` when not empty, and
/// returns the partition BMK.
fn establish(
    dev: &<DdiTest as Ddi>::Dev,
    masked_bk3: MborByteArray<1024>,
    bmk: &[u8],
) -> DdiResult<Vec<u8>> {
    let resp = helper_get_establish_cred_encryption_key(dev, None, Some(REV))?;
    let nonce = resp.data.nonce;
    let device_key = DeviceCredKey::new(&resp.data.pub_key, nonce).unwrap();
    let (credential_key, pub_key) = device_key
        .create_credential_key_from_der(&TEST_ECC_384_PRIVATE_KEY)
        .unwrap();
    let credential = credential_key
        .encrypt_establish_credential(TEST_CRED_ID, TEST_CRED_PIN, nonce)
        .unwrap();
    let (signature, pota_pub_key) = helper_get_pota_endorsement(dev);
    let resp = helper_establish_credential(
        dev,
        None,
        Some(REV),
        credential,
        pub_key,
        masked_bk3,
        MborByteArray::from_slice(bmk).unwrap(),
        MborByteArray::from_slice(&[]).unwrap(),
        MborByteArray::from_slice(&signature).unwrap(),
        DdiDerPublicKey {
            der: MborByteArray::from_slice(&pota_pub_key).unwrap(),
            key_kind: DdiKeyType::Ecc384Public,
        },
    )?;
    Ok(resp.data.bmk.as_slice().to_vec())
}

/// Encrypts the test credential and session seed for `OpenSession` or
/// `ReopenSession`.
fn session_credential(
    dev: &<DdiTest as Ddi>::Dev,
) -> DdiResult<(DdiEncryptedSessionCredential, DdiDerPublicKey)> {
    let resp = helper_get_session_encryption_key(dev, None, Some(REV))?;
    let nonce = resp.data.nonce;
    let device_key = DeviceCredKey::new(&resp.data.pub_key, nonce).unwrap();
    let (credential_key, pub_key) = device_key
        .create_credential_key_from_der(&TEST_ECC_384_PRIVATE_KEY)
        .unwrap();
    let credential = credential_key
        .encrypt_session_credential(TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED, nonce)
        .unwrap();
    Ok((credential, pub_key))
}

/// Opens an MBOR session; returns its id and `bmk_session`.
fn open_mbor_session(dev: &<DdiTest as Ddi>::Dev) -> DdiResult<(u16, Vec<u8>)> {
    let (credential, pub_key) = session_credential(dev)?;
    let resp = helper_open_session(dev, None, Some(REV), credential, pub_key)?;
    Ok((resp.data.sess_id, resp.data.bmk_session.as_slice().to_vec()))
}

/// Reopens MBOR session `session_id` with its saved `bmk_session`.
fn reopen_mbor_session(
    dev: &<DdiTest as Ddi>::Dev,
    session_id: u16,
    bmk_session: &[u8],
) -> DdiResult<()> {
    let (credential, pub_key) = session_credential(dev)?;
    helper_reopen_session(
        dev,
        session_id,
        Some(REV),
        credential,
        pub_key,
        MborByteArray::from_slice(bmk_session).unwrap(),
    )
    .map(|_| ())
}

fn aes_encrypt(dev: &<DdiTest as Ddi>::Dev, session_id: u16, key_id: u16) -> DdiResult<Vec<u8>> {
    let resp = helper_aes_encrypt_decrypt(
        dev,
        Some(session_id),
        Some(REV),
        key_id,
        DdiAesOp::Encrypt,
        MborByteArray::from_slice(&[0x5A; 32]).unwrap(),
        MborByteArray::from_slice(&[0x11; 16]).unwrap(),
    )?;
    Ok(resp.data.msg.as_slice().to_vec())
}

fn mbor_timeline(event: Event) {
    let case = format!("mbor_{}", event.name());
    let _hardware_test_lock = HardwareTestLock::acquire();
    let ddi = DdiTest::default();
    let path = ddi.dev_info_list().first().expect("no device").path.clone();
    let open = || ddi.open_dev(&path).unwrap();

    // Provision, open a session and create a key, keeping what the host
    // needs to restore them.
    let setup = open();
    setup.erase().unwrap();
    let masked_bk3 = helper_get_or_init_bk3(&setup);
    let bmk = establish(&setup, masked_bk3, &[]).expect("establish credential");
    let session_dev = open();
    let (session_id, bmk_session) = open_mbor_session(&session_dev).expect("open session");
    let key = helper_aes_generate(
        &session_dev,
        Some(session_id),
        Some(REV),
        DdiAesKeySize::Aes256,
        helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::App),
    )
    .expect("generate AES key");
    let key_id = key.data.key_id;
    let masked_key = key.data.masked_key.as_slice().to_vec();
    let expected = aes_encrypt(&session_dev, session_id, key_id).expect("encrypt");

    // The crash is injected in-session, from its own handle.
    let trigger_dev = open();
    let trigger_session = match event {
        Event::Nssr => None,
        Event::Crash => {
            let (id, _) = open_mbor_session(&trigger_dev).expect("open trigger session");
            if !has_test_capabilities(&trigger_dev, id, TEST_CAP_TSRA_TEST_HOOKS) {
                let _ = helper_close_session(&trigger_dev, Some(id), Some(REV));
                let _ = helper_close_session(&session_dev, Some(session_id), Some(REV));
                let _ = setup.erase();
                return;
            }
            Some(id)
        }
    };
    let out_dev = open();
    let open_dev = open();

    let timeline = Timeline::new();
    let no_session = |t: &Timeline| {
        t.record(
            "no session: GetApiRev",
            describe(&helper_get_api_rev(&out_dev, None, None)),
        );
        t.record(
            "no session: GetCertChainInfo",
            describe(&helper_get_cert_chain_info(&out_dev)),
        );
    };
    let in_session = |t: &Timeline| {
        t.record(
            "session: AesEncrypt",
            describe(&aes_encrypt(&session_dev, session_id, key_id)),
        );
    };
    let new_session = |t: &Timeline| {
        let opened = open_mbor_session(&open_dev);
        if let Ok((id, _)) = &opened {
            let _ = helper_close_session(&open_dev, Some(*id), Some(REV));
        }
        t.record("new session: OpenSession", describe(&opened));
        thread::sleep(Duration::from_millis(200));
    };
    observe(
        &timeline,
        &[&no_session, &in_session, &new_session],
        |t| match (event, trigger_session) {
            (Event::Crash, Some(id)) => {
                t.step("trigger crash", describe(&trigger_crash(&trigger_dev, id)))
            }
            _ => t.step("trigger NSSR", describe(&trigger_dev.erase())),
        },
    );

    // Recovery, in the order the SDK performs it.
    timeline.step(
        "reopen session before restoring the credential",
        describe(&reopen_mbor_session(&session_dev, session_id, &bmk_session)),
    );
    timeline.step(
        "establish credential with the saved BMK",
        describe(&establish(&setup, masked_bk3, &bmk)),
    );
    timeline.step(
        "reopen session",
        describe(&reopen_mbor_session(&session_dev, session_id, &bmk_session)),
    );
    timeline.step(
        "AesEncrypt with the old key id",
        describe(&aes_encrypt(&session_dev, session_id, key_id)),
    );
    let unmasked = helper_unmask_key(
        &session_dev,
        Some(session_id),
        Some(REV),
        MborByteArray::from_slice(&masked_key).unwrap(),
    );
    timeline.step("UnmaskKey with the saved masked key", describe(&unmasked));
    if let Ok(unmasked) = unmasked {
        let restored = aes_encrypt(&session_dev, session_id, unmasked.data.key_id);
        timeline.step(
            "AesEncrypt with the restored key",
            match restored {
                Ok(ciphertext) if ciphertext == expected => "Ok, same ciphertext".to_string(),
                Ok(_) => "Ok, DIFFERENT ciphertext".to_string(),
                Err(err) => describe_err(&err),
            },
        );
    }
    let opened = open_mbor_session(&open_dev);
    timeline.step("open a new session", describe(&opened));
    timeline.report(&case);

    if let Ok((id, _)) = opened {
        let _ = helper_close_session(&open_dev, Some(id), Some(REV));
    }
    let _ = helper_close_session(&session_dev, Some(session_id), Some(REV));
    if let Some(id) = trigger_session {
        let _ = helper_close_session(&trigger_dev, Some(id), Some(REV));
    }
    let _ = setup.erase();
}

// ── TBOR ──────────────────────────────────────────────────────────────

fn hash(ctx: &TestCtx, session_id: u16) -> DdiResult<()> {
    ctx.tbor(&TborHashReq {
        session_id,
        algo: HASH_ALGO_SHA256,
        out_len: None,
        msg: MSG.to_vec(),
    })
    .map(|_| ())
}

fn hmac_key(ctx: &TestCtx, session_id: u16, scope: u8) -> DdiResult<Vec<u8>> {
    Ok(ctx
        .tbor(&TborHmacGenerateKeyReq {
            session_id,
            scope,
            hash_algo: HMAC_HASH_SHA256,
            key_length: 32,
            key_label: Vec::new(),
        })?
        .masked_key)
}

fn hmac(ctx: &TestCtx, session_id: u16, masked_key: &[u8]) -> DdiResult<Vec<u8>> {
    Ok(ctx
        .tbor(&TborHmacReq {
            session_id,
            masked_key: masked_key.to_vec(),
            msg: MSG.to_vec(),
        })?
        .tag)
}

fn describe_tag(result: &DdiResult<Vec<u8>>, expected: &[u8]) -> String {
    match result {
        Ok(tag) if tag == expected => "Ok".to_string(),
        Ok(_) => "Ok, WRONG TAG".to_string(),
        Err(err) => describe_err(err),
    }
}

fn part_info(ctx: &TestCtx) -> String {
    match ctx.tbor(&TborPartInfoReq::new()) {
        Ok(info) => format!(
            "Ok state={:?} generation={:?} pid={:02x?}",
            info.part_state,
            info.generation,
            &info.pid[..4]
        ),
        Err(err) => describe_err(&err),
    }
}

/// Reopens `original` on `ctx`, authenticating with `psk`.
fn reopen(ctx: &TestCtx, original: &SessionHandshake, psk: &[u8]) -> DdiResult<SessionHandshake> {
    let options = SessionOpenInitOptions::new(original.psk_id, SessionSuite::EcdhP384)
        .with_psk(psk)
        .for_reopen(original.session_id);
    let pending = ctx.session_open_init_with_options(options)?;
    ctx.session_reopen_finish(pending, original)
}

/// Reopens `original` with its rotated PSK; if the event returned the role
/// PSK to its default, reopens with the default and rotates it again.
fn recover_session(
    timeline: &Timeline,
    role: &str,
    ctx: &TestCtx,
    original: &SessionHandshake,
    default_psk: &[u8],
    rotated_psk: &[u8; 32],
) -> Option<SessionHandshake> {
    let rotated = reopen(ctx, original, rotated_psk);
    timeline.step(&format!("{role} reopen, rotated PSK"), describe(&rotated));
    if let Ok(session) = rotated {
        return Some(session);
    }
    let default = reopen(ctx, original, default_psk);
    timeline.step(&format!("{role} reopen, default PSK"), describe(&default));
    let session = default.ok()?;
    timeline.step(
        &format!("{role} Hash before rotating"),
        describe(&hash(ctx, session.session_id)),
    );
    timeline.step(
        &format!("{role} PskChange back to the rotated PSK"),
        describe(&ctx.psk_change(&session, rotated_psk)),
    );
    Some(session)
}

fn tbor_timeline(event: Event) {
    let case = format!("tbor_{}", event.name());
    let _hardware_test_lock = HardwareTestLock::acquire();
    let primary = TestCtx::new();
    let path = primary.path().to_string();
    let co_ctx = TestCtx::new_with_path(&path);
    let cu_ctx = TestCtx::new_with_path(&path);
    let out_ctx = TestCtx::new_with_path(&path);

    // Provision with rotated PSKs and create keys of every recoverable
    // scope, keeping what the host needs to restore them.
    let pota = PotaFixture::generate();
    let policy = TestPolicy::new(pota.spki_thumbprint(), [0x20; POLICY_THUMBPRINT_LEN])
        .with_info(&[0xAB; 64])
        .encode();
    let mach_seed: [u8; MACH_SEED_LEN] = core::array::from_fn(|i| 0x40 + i as u8);
    let co = bootstrap_rotated_co(&co_ctx, &ROTATED_CO_PSK);
    let init = co_ctx
        .part_init(&co, &mach_seed, &policy)
        .expect("PartInit");
    let pta_pub = pta_pub_from_csr(&init.pta_csr);
    let chain = pota.chain_for(&pta_pub);
    let local_mk_backup = co_ctx
        .part_final(&co, &policy, &[], &chain.der_items())
        .expect("PartFinal")
        .local_mk_backup;
    let cu = bootstrap_rotated_cu(&cu_ctx, &ROTATED_CU_PSK);
    let keys: Vec<(&str, Vec<u8>, Vec<u8>)> = [
        ("Session", SCOPE_SESSION),
        ("Ephemeral", SCOPE_EPHEMERAL),
        ("Local", SCOPE_LOCAL),
    ]
    .into_iter()
    .map(|(name, scope)| {
        let masked = hmac_key(&cu_ctx, cu.session_id, scope).expect("HmacGenerateKey");
        let tag = hmac(&cu_ctx, cu.session_id, &masked).expect("Hmac");
        (name, masked, tag)
    })
    .collect();

    // The crash is injected in-session, from its own handle.
    let trigger_session = match event {
        Event::Nssr => None,
        Event::Crash => {
            let options = SessionOpenInitOptions::new(CU_PSK_ID, SessionSuite::EcdhP384)
                .with_psk(&ROTATED_CU_PSK);
            let pending = primary
                .session_open_init_with_options(options)
                .expect("open trigger session");
            let session = primary
                .session_open_finish(pending)
                .expect("finish trigger session");
            if !has_test_capabilities(primary.dev(), session.session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                let _ = primary.session_close(session.session_id);
                let _ = cu_ctx.session_close(cu.session_id);
                let _ = co_ctx.session_close(co.session_id);
                return;
            }
            Some(session.session_id)
        }
    };

    let timeline = Timeline::new();
    let no_session = |t: &Timeline| {
        t.record("no session: ApiRev", describe(&out_ctx.api_rev()));
        t.record("no session: PartInfo", part_info(&out_ctx));
    };
    let cu_requests = |t: &Timeline| {
        t.record("CU: Hash", describe(&hash(&cu_ctx, cu.session_id)));
        for (name, masked, tag) in &keys {
            t.record(
                &format!("CU: Hmac, {name} key"),
                describe_tag(&hmac(&cu_ctx, cu.session_id, masked), tag),
            );
        }
    };
    let co_requests = |t: &Timeline| {
        t.record("CO: Hash", describe(&hash(&co_ctx, co.session_id)));
    };
    observe(
        &timeline,
        &[&no_session, &cu_requests, &co_requests],
        |t| match (event, trigger_session) {
            (Event::Crash, Some(id)) => {
                t.step("trigger crash", describe(&trigger_crash(primary.dev(), id)))
            }
            _ => t.step("trigger NSSR", describe(&primary.erase())),
        },
    );

    // Recovery: sessions first, then the partition's provisioning.
    timeline.step("PartInfo", part_info(&out_ctx));
    let cu_recovered = recover_session(
        &timeline,
        "CU",
        &cu_ctx,
        &cu,
        &DEFAULT_PSK_CU,
        &ROTATED_CU_PSK,
    );
    if cu_recovered.is_some() {
        timeline.step("CU Hash", describe(&hash(&cu_ctx, cu.session_id)));
        for (name, masked, tag) in &keys {
            timeline.step(
                &format!("CU Hmac, {name} key"),
                describe_tag(&hmac(&cu_ctx, cu.session_id, masked), tag),
            );
        }
    }
    let co_recovered = recover_session(
        &timeline,
        "CO",
        &co_ctx,
        &co,
        &DEFAULT_PSK_CO,
        &ROTATED_CO_PSK,
    );
    if let Some(co) = &co_recovered {
        let init = co_ctx.part_init(co, &mach_seed, &policy);
        timeline.step(
            "CO PartInit, same policy and machine seed",
            match &init {
                Ok(init) if pta_pub_from_csr(&init.pta_csr) == pta_pub => {
                    "Ok, same PTA key".to_string()
                }
                Ok(_) => "Ok, NEW PTA key".to_string(),
                Err(err) => describe_err(err),
            },
        );
        if let Ok(init) = init {
            let chain = pota.chain_for(&pta_pub_from_csr(&init.pta_csr));
            timeline.step(
                "CO PartFinal with the saved local_mk backup",
                describe(&co_ctx.part_final(co, &policy, &local_mk_backup, &chain.der_items())),
            );
        }
    }
    if cu_recovered.is_some() {
        for (name, masked, tag) in &keys {
            timeline.step(
                &format!("CU Hmac, {name} key, after re-provisioning"),
                describe_tag(&hmac(&cu_ctx, cu.session_id, masked), tag),
            );
        }
    }
    timeline.step("PartInfo", part_info(&out_ctx));
    timeline.report(&case);

    let _ = cu_ctx.session_close(cu.session_id);
    let _ = co_ctx.session_close(co.session_id);
    if let Some(id) = trigger_session {
        let _ = primary.session_close(id);
    }
}

#[test]
#[ignore = "diagnostic timeline; run explicitly"]
fn mbor_nssr_timeline() {
    mbor_timeline(Event::Nssr);
}

#[test]
#[ignore = "diagnostic timeline; needs test-hook firmware"]
fn mbor_crash_timeline() {
    mbor_timeline(Event::Crash);
}

#[test]
#[ignore = "diagnostic timeline; run explicitly"]
fn tbor_nssr_timeline() {
    tbor_timeline(Event::Nssr);
}

#[test]
#[ignore = "diagnostic timeline; needs test-hook firmware"]
fn tbor_crash_timeline() {
    tbor_timeline(Event::Crash);
}
