// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Cryptographic Algorithm Self-Tests (CAST) for the Uno HSM core.
//!
//! Implements the FIPS pre-operational and periodic self-tests for
//! the HSM-core cryptographic algorithms. Each test runs a fixed known-answer
//! vector through the PAL crypto path and compares the result against the
//! expected output. The vectors and the engine-independent tests (AES-CBC,
//! AES-ECB, AES-KWP, AES-GCM, HKDF and KBKDF) come from
//! [`tsra_fw_core_self_test`]; this module adds the tests pinned to Uno
//! engines (BCP XTS, per-engine PKA, RNG) and owns the timing and failure
//! handling. The pre-operational suite and the periodic cycle both run the
//! tests in the shared [`Schedule`] order.
//!
//! # Memory
//!
//! All tests run on a dedicated, reserved IO slot
//! ([`crate::alloc::SELF_TEST_IO_INDEX`]) obtained via
//! [`UnoHsmIo::self_test`]. KAT operands are bump-allocated from that
//! slot's `SRAM_IO_BUF`, so the self-tests never contend with host IO or
//! partition-provisioning crypto (which uses the separate admin slot).
//!
//! # Status
//!
//! AES-256-CBC, AES-256-ECB, AES-256-KWP, HKDF, KBKDF, bulk AES-256-GCM and
//! AES-256-XTS on the BCP (default build only; with `bulk_crypto` the FP
//! firmware owns that engine and Admin tests it), per-engine RSA-2048 mod-exp
//! (standard and CRT), ECDH-P384, ECDSA-P384, and the RNG/DRBG FW-mode KAT
//! are implemented, pre-operationally and periodically (the periodic RNG
//! KAT runs only while Admin holds host IO quiesced; see
//! [`run_rng_periodic`]).

#[cfg(not(feature = "bulk_crypto"))]
mod bulk;
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
pub(crate) mod negative;
mod pka;

#[cfg(feature = "tsra_test_hooks")]
use embassy_futures::select::Either;
#[cfg(feature = "tsra_test_hooks")]
use embassy_futures::select::select;
use embassy_time::Duration;
use embassy_time::Instant;
use embassy_time::Timer;
use embassy_time::with_timeout;
use tsra_fw_core_self_test::ids::NO_NEGATIVE_SELF_TEST;
use tsra_fw_core_self_test::ids::NegativeSelfTest;
use tsra_fw_core_self_test::schedule::Schedule;
use tsra_fw_core_self_test::schedule::ScheduledTest;
use tsra_fw_core_self_test::schedule::SelfTestKind;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_uno_drivers_aes::AesError;
#[cfg(not(feature = "bulk_crypto"))]
use tsra_fw_uno_drivers_bcp::BcpError;
use tsra_fw_uno_drivers_sha::ShaError;
use tsra_fw_uno_drivers_upka::UpkaError;
use tsra_fw_uno_trace::tracing::error;

use crate::IpcChannel;
use crate::UnoHsmIo;
use crate::UnoHsmPal;
use crate::ipc::*;

/// Sends one RNG self-test request to Admin and returns its validated status.
///
/// Admin answers `Prepare` only once it has quiesced or declined (about 2 s
/// at most), but its event loop can be busy for up to 25 s in the iDFU Ready
/// wait, hence [`RNG_ADMIN_IPC_TIMEOUT_SECS`]. A missing answer stops the HSM
/// while the send future is still alive: an in-flight IPC send cannot be
/// cancelled and the channel reused.
async fn admin_rng_request(
    pal: &UnoHsmPal,
    op: IpcMessageOpCode,
) -> HsmResult<IpcMessageStatusCode> {
    let req = encode_rng_self_test(op);
    let mut resp = [0u32; IPC_MESSAGE_LENGTH];
    {
        let send = core::pin::pin!(
            pal.ipc
                .send(IpcChannel::AdminRequest as u8, &req, &mut resp)
        );
        if with_timeout(Duration::from_secs(RNG_ADMIN_IPC_TIMEOUT_SECS), send)
            .await
            .is_err()
        {
            notify_self_test_failure(SelfTest::Rng, HsmError::RngSelfTestAdminTimeout);
        }
    }
    response_status(&resp, op).map_err(|_| HsmError::IpcResponseDecodeError)
}

/// Outcome of one periodic RNG self-test attempt.
enum RngAttempt {
    Passed,
    /// Admin could not quiesce host IO now; nothing was run. Retry later.
    Deferred,
}

/// Runs the DRBG KAT while Admin holds host IO quiesced.
///
/// The KAT overwrites the DRBG shared with Admin, so Admin must first stop
/// its DRBG reads and pause HSM host IO. `Prepare` is answered `Success` only
/// when HSM UCD is paused and every HSM SQ credit is back (so no host command
/// is queued or in progress), or `Deferred` when Admin cannot quiesce now. On
/// this cooperative executor nothing runs between the reply and the
/// synchronous KAT; the HSM still checks its own IO state once, and treats a
/// mismatch (an SQ set changed during the drain) as "not now". `Done` resumes
/// host IO. A KAT failure stops the HSM without `Done`, leaving host IO
/// paused.
async fn run_rng_periodic(pal: &UnoHsmPal, negative: bool) -> HsmResult<RngAttempt> {
    match admin_rng_request(pal, IpcMessageOpCode::RngSelfTestPrepare).await? {
        IpcMessageStatusCode::Success => {}
        IpcMessageStatusCode::Deferred => return Ok(RngAttempt::Deferred),
        _ => return Err(HsmError::IpcResponseFailure),
    }

    let drained = pal.host_io_drained();
    if drained {
        #[cfg(feature = "fips_validation_hooks")]
        let inject = {
            if negative {
                negative::stage(SelfTest::Rng)?;
            }
            let inject = negative::take_negative_self_test(SelfTest::Rng)?;
            if inject != negative {
                return Err(HsmError::InternalError);
            }
            inject
        };
        #[cfg(not(feature = "fips_validation_hooks"))]
        let _ = negative;
        #[cfg(feature = "fips_validation_hooks")]
        if inject {
            pal.rng.self_test_negative()?;
        } else {
            pal.rng.self_test()?;
        }
        #[cfg(not(feature = "fips_validation_hooks"))]
        pal.rng.self_test()?;
    }

    if admin_rng_request(pal, IpcMessageOpCode::RngSelfTestDone).await?
        != IpcMessageStatusCode::Success
    {
        return Err(HsmError::IpcResponseFailure);
    }
    Ok(if drained {
        RngAttempt::Passed
    } else {
        RngAttempt::Deferred
    })
}

/// One schedulable HSM-core self-test.
///
/// Every PKA engine instance is its own test, as in the reference firmware's
/// `SelfTest` list (`EcdhEngineInstanceN`, `Rsa2KModExpEngineInstanceN`, ...).
/// Pre-operational and periodic execution share [`SelfTest::run`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelfTest {
    AesCbc,
    AesEcb,
    AesKwp,
    Hkdf,
    Kbkdf,
    /// AES-256-GCM on the BCP, as host bulk IOs use it.
    #[cfg(not(feature = "bulk_crypto"))]
    BulkAesGcm,
    /// AES-256-XTS on the BCP, as host bulk IOs use it.
    #[cfg(not(feature = "bulk_crypto"))]
    BulkAesXts,
    RsaModExp(u8),
    RsaModExpCrt(u8),
    Ecdh(u8),
    Ecdsa(u8),
    /// DRBG FW-mode KAT. State-destructive: pre-operationally it runs before
    /// any RNG consumer exists; periodically it runs only while Admin holds
    /// host IO quiesced ([`run_rng_periodic`]).
    Rng,
}

/// Uno self-test order: every PKA engine runs the per-engine tests, and the
/// bulk tests run only when the HSM owns the BCP.
const SCHEDULE: Schedule = Schedule {
    engines: pka::PKA_ENGINES,
    bulk: cfg!(not(feature = "bulk_crypto")),
};

/// Number of tests in the pre-operational suite and in one periodic cycle.
const TEST_COUNT: usize = SCHEDULE.test_count();

// Every position of the schedule maps to a test this build runs, so
// `SelfTest::scheduled` never fails for an index below `TEST_COUNT`.
const _: () = {
    let mut index = 0;
    while index < TEST_COUNT {
        assert!(SelfTest::scheduled(index).is_ok());
        index += 1;
    }
};

/// Bound on one Admin RNG request: Admin's iDFU Ready wait may occupy its
/// event loop for up to 25 seconds (drain time clamped by Admin).
const RNG_ADMIN_IPC_TIMEOUT_SECS: u64 = 30;

/// Delay between attempts of a deferred RNG test.
const RNG_RETRY_INTERVAL_SECS: u64 = 6;

/// Retry a deferred RNG test nine times after its first attempt.
const RNG_MAX_RETRIES: u8 = 9;

/// Time between two periodic tests.
const PERIODIC_INTERVAL_SECS: u64 = 60;

/// Delay between attempts to acquire a busy crypto queue.
const QUEUE_RETRY_INTERVAL_SECS: u64 = 1;

/// Budget for one attempt of a scheduled test.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);

/// Budget for one attempt of a bulk (BCP) test: its two engine commands may
/// each wait for a command ID held by a host bulk IO and then run, up to the
/// driver's 2 s deadline apiece, while the driver recovers an engine that a
/// stalled host transfer has stuck. The driver then always resolves the
/// test's commands before the budget runs out.
#[cfg(not(feature = "bulk_crypto"))]
const BULK_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

impl SelfTest {
    /// Returns the test at `index` of [`SCHEDULE`].
    ///
    /// Returns [`HsmError::InternalError`] past the end of the schedule, or
    /// for a test this build does not run.
    const fn scheduled(index: usize) -> HsmResult<Self> {
        let Some(ScheduledTest { kind, engine }) = SCHEDULE.test(index) else {
            return Err(HsmError::InternalError);
        };
        Ok(match kind {
            SelfTestKind::AesCbc => Self::AesCbc,
            SelfTestKind::AesEcb => Self::AesEcb,
            SelfTestKind::AesKwp => Self::AesKwp,
            SelfTestKind::Hkdf => Self::Hkdf,
            SelfTestKind::Kbkdf => Self::Kbkdf,
            #[cfg(not(feature = "bulk_crypto"))]
            SelfTestKind::AesGcm => Self::BulkAesGcm,
            #[cfg(not(feature = "bulk_crypto"))]
            SelfTestKind::AesXts => Self::BulkAesXts,
            #[cfg(feature = "bulk_crypto")]
            SelfTestKind::AesGcm | SelfTestKind::AesXts => return Err(HsmError::InternalError),
            SelfTestKind::RsaModExp => Self::RsaModExp(engine),
            SelfTestKind::RsaModExpCrt => Self::RsaModExpCrt(engine),
            SelfTestKind::Ecdh => Self::Ecdh(engine),
            SelfTestKind::Ecdsa => Self::Ecdsa(engine),
            SelfTestKind::Rng => Self::Rng,
        })
    }

    /// Returns the negative self-test that selects this test.
    pub(crate) fn negative_test(self) -> NegativeSelfTest {
        match self {
            Self::AesCbc => NegativeSelfTest::AesCbc,
            Self::AesEcb => NegativeSelfTest::AesEcb,
            Self::AesKwp => NegativeSelfTest::AesKwp,
            Self::Hkdf => NegativeSelfTest::Hkdf,
            Self::Kbkdf => NegativeSelfTest::Kbkdf,
            #[cfg(not(feature = "bulk_crypto"))]
            Self::BulkAesGcm => NegativeSelfTest::AesGcm,
            #[cfg(not(feature = "bulk_crypto"))]
            Self::BulkAesXts => NegativeSelfTest::AesXts,
            Self::RsaModExp(n) => NegativeSelfTest::RsaModExp(n),
            Self::RsaModExpCrt(n) => NegativeSelfTest::RsaModExpCrt(n),
            Self::Ecdh(n) => NegativeSelfTest::Ecdh(n),
            Self::Ecdsa(n) => NegativeSelfTest::Ecdsa(n),
            Self::Rng => NegativeSelfTest::Rng,
        }
    }

    /// Budget for one scheduled attempt of this test.
    fn attempt_timeout(self) -> Duration {
        match self {
            #[cfg(not(feature = "bulk_crypto"))]
            Self::BulkAesGcm | Self::BulkAesXts => BULK_ATTEMPT_TIMEOUT,
            _ => ATTEMPT_TIMEOUT,
        }
    }

    /// Whether `e` means the test's engine could not run it now, rather
    /// than that the test failed: a full crypto queue, or, for a bulk test,
    /// a BCP that the driver had to reset (a host bulk IO's transfer stalled
    /// the engine, failing every command in flight) or could not bring up.
    /// Such an attempt is retried within the admission window.
    fn engine_busy(self, e: HsmError) -> bool {
        if e == AesError::QUEUE_FULL || e == ShaError::QUEUE_FULL || e == UpkaError::QUEUE_FULL {
            return true;
        }
        match self {
            #[cfg(not(feature = "bulk_crypto"))]
            Self::BulkAesGcm | Self::BulkAesXts => {
                e == BcpError::TIMEOUT || e == BcpError::RESET_FAILED
            }
            _ => false,
        }
    }

    /// Executes the known-answer test on the self-test IO slot.
    async fn run(self, pal: &UnoHsmPal, io: &UnoHsmIo, negative: bool) -> HsmResult<()> {
        #[cfg(feature = "fips_validation_hooks")]
        let inject = {
            let inject = negative::take_negative_self_test(self)?;
            if inject != negative {
                return Err(HsmError::InternalError);
            }
            inject
        };
        #[cfg(not(feature = "fips_validation_hooks"))]
        let inject = {
            let _ = negative;
            false
        };
        match self {
            Self::AesCbc => tsra_fw_core_self_test::run_aes_cbc(pal, io, inject).await,
            Self::AesEcb => tsra_fw_core_self_test::run_aes_ecb(pal, io, inject).await,
            Self::AesKwp => tsra_fw_core_self_test::run_aes_kwp(pal, io, inject).await,
            Self::Hkdf => tsra_fw_core_self_test::run_hkdf(pal, io, inject).await,
            Self::Kbkdf => tsra_fw_core_self_test::run_kbkdf(pal, io, inject).await,
            #[cfg(not(feature = "bulk_crypto"))]
            Self::BulkAesGcm => tsra_fw_core_self_test::run_aes_gcm(pal, io, inject).await,
            #[cfg(not(feature = "bulk_crypto"))]
            Self::BulkAesXts => bulk::run_aes_xts(pal, io, inject).await,
            Self::RsaModExp(e) => pka::run_rsa_mod_exp_on_engine(pal, io, e, inject).await,
            Self::RsaModExpCrt(e) => pka::run_rsa_mod_exp_crt_on_engine(pal, io, e, inject).await,
            Self::Ecdh(e) => pka::run_ecdh_on_engine(pal, io, e, inject).await,
            Self::Ecdsa(e) => pka::run_ecdsa_on_engine(pal, io, e, inject).await,
            Self::Rng => {
                #[cfg(feature = "fips_validation_hooks")]
                if inject {
                    return pal.rng.self_test_negative();
                }
                pal.rng.self_test()
            }
        }
    }
}

/// Reports a failed periodic self-test, like the reference firmware's
/// `notify_self_test_failure` (periodic failures only; a pre-operational
/// failure is propagated as `Err` and the boot gate panics, as in the
/// reference `HsmEnv::new`).
///
/// Logs the failed test, saves an attributed crash dump, notifies the peer
/// and enters the FIPS error state through Mailbox0.
fn notify_self_test_failure(test: SelfTest, err: HsmError) -> ! {
    let neg = test.negative_test();
    let id = neg.id().unwrap_or(NO_NEGATIVE_SELF_TEST);
    error!("selftest", err, "self-test {:?} (id {}) failed", neg, id);
    tsra_fw_uno_fault::enter_self_test_error_state(id, err)
}

/// Runs the full pre-operational self-test suite.
///
/// Runs every test in the shared [`Schedule`] order (the same order as the
/// periodic self-tests): the fixed AES/KDF tests, then each PKA engine in
/// turn, then RNG last. The DRBG FW-mode KAT is state-destructive (it saves
/// and restores the production DRBG registers), so it runs last, matching
/// the reference `preops_cast`, and before any live RNG consumer exists.
/// Positive known-answer tests only, unless a negative self-test is staged.
///
/// Returns `Err` on the first failing test; the caller (the boot gate) panics,
/// as the reference firmware does when `preops_cast` fails.
pub(crate) async fn run_pre_op(pal: &UnoHsmPal, io: &UnoHsmIo) -> HsmResult<()> {
    #[cfg(feature = "fips_validation_hooks")]
    let selected = negative::selected_hsm_test()?;
    #[cfg(not(feature = "fips_validation_hooks"))]
    let selected: Option<SelfTest> = None;

    for index in 0..TEST_COUNT {
        let test = SelfTest::scheduled(index)?;
        run_pre_op_test(pal, io, test, selected == Some(test)).await?;
    }
    if selected.is_some() {
        return Err(HsmError::InternalError);
    }
    Ok(())
}

async fn run_pre_op_test(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    test: SelfTest,
    negative: bool,
) -> HsmResult<()> {
    let result = test.run(pal, io, negative).await;
    if negative && result.is_ok() {
        return Err(HsmError::InternalError);
    }
    result
}

/// Runs one scheduled non-RNG test on the self-test slot.
///
/// An engine that cannot run the test now (see [`SelfTest::engine_busy`]) is
/// retried for at most one interval; a test that does not finish within its
/// attempt budget, or any other failure, stops the HSM. On a timeout the
/// test's future is not dropped: the HSM stops with any engine command it
/// has in flight.
async fn run_scheduled_test(pal: &UnoHsmPal, io: &UnoHsmIo, test: SelfTest, negative: bool) {
    let admission_deadline = Instant::now() + Duration::from_secs(PERIODIC_INTERVAL_SECS);
    loop {
        let result = {
            let future = test.run(pal, io, negative);
            let mut future = core::pin::pin!(future);
            match with_timeout(test.attempt_timeout(), future.as_mut()).await {
                Ok(result) => result,
                Err(_) => notify_self_test_failure(test, HsmError::CryptoTimeout),
            }
        };
        match result {
            Ok(()) if negative && cfg!(feature = "fips_validation_hooks") => {
                notify_self_test_failure(test, HsmError::InternalError)
            }
            Ok(()) => return,
            Err(e) if test.engine_busy(e) => {
                let retry_at = (Instant::now() + Duration::from_secs(QUEUE_RETRY_INTERVAL_SECS))
                    .min(admission_deadline);
                Timer::at(retry_at).await;
                if Instant::now() >= admission_deadline {
                    notify_self_test_failure(test, e);
                }
                #[cfg(feature = "fips_validation_hooks")]
                if negative && let Err(stage_err) = negative::stage(test) {
                    notify_self_test_failure(test, stage_err);
                }
            }
            Err(e) => notify_self_test_failure(test, e),
        }
    }
}

/// Retries recoverable quiesce deferrals without delaying scheduled tests.
async fn attempt_rng(
    pal: &UnoHsmPal,
    retry_at: &mut Option<Instant>,
    deferred_count: &mut u8,
) -> bool {
    match run_rng_periodic(pal, false).await {
        Ok(RngAttempt::Passed) => {
            *retry_at = None;
            *deferred_count = 0;
            true
        }
        Ok(RngAttempt::Deferred) => {
            if *deferred_count >= RNG_MAX_RETRIES {
                notify_self_test_failure(SelfTest::Rng, HsmError::RngSelfTestRetriesExhausted);
            }
            *deferred_count += 1;
            *retry_at = Some(Instant::now() + Duration::from_secs(RNG_RETRY_INTERVAL_SECS));
            false
        }
        Err(e) => notify_self_test_failure(SelfTest::Rng, e),
    }
}

/// Runs the requested periodic self-test after a 2-second delay.
///
/// With `fips_validation_hooks` the test is made to fail and the HSM stops.
/// Otherwise the test runs normally and another request is accepted.
#[cfg(feature = "tsra_test_hooks")]
async fn run_negative_test(pal: &UnoHsmPal, io: &UnoHsmIo, test: SelfTest) {
    Timer::after(Duration::from_secs(2)).await;
    if test == SelfTest::Rng {
        let mut ran = false;
        for attempt in 0..=RNG_MAX_RETRIES {
            if attempt != 0 {
                Timer::after(Duration::from_secs(RNG_RETRY_INTERVAL_SECS)).await;
            }
            match run_rng_periodic(pal, true).await {
                Ok(RngAttempt::Deferred) => {}
                Ok(RngAttempt::Passed) => {
                    ran = true;
                    break;
                }
                Err(e) => notify_self_test_failure(test, e),
            }
        }
        if !ran {
            notify_self_test_failure(test, HsmError::RngSelfTestRetriesExhausted);
        }
    } else {
        #[cfg(feature = "fips_validation_hooks")]
        if let Err(e) = negative::stage(test) {
            notify_self_test_failure(test, e);
        }
        run_scheduled_test(pal, io, test, true).await;
    }
    // With fault injection, a selected test that passes is a failure.
    #[cfg(feature = "fips_validation_hooks")]
    notify_self_test_failure(test, HsmError::InternalError);
    #[cfg(not(feature = "fips_validation_hooks"))]
    pal.negative_cast_pending.set(false);
}

/// Runs one scheduled test per interval and retries a deferred RNG test.
///
/// Tests run one at a time on the dedicated self-test slot, so two periodic
/// tests can never overlap; PKA engines are shared with live IO through
/// `acquire_engine`, which waits for a busy engine. A deferred RNG test does
/// not prevent the remaining scheduled tests from running.
pub(crate) async fn run_periodic(pal: &UnoHsmPal) -> ! {
    let io = UnoHsmIo::self_test();
    let mut index = 0;
    let mut next_test_at = Instant::now() + Duration::from_secs(PERIODIC_INTERVAL_SECS);
    let mut rng_retry_at: Option<Instant> = None;
    let mut rng_deferred_count = 0;

    loop {
        #[cfg(feature = "tsra_test_hooks")]
        match select(
            Timer::at(rng_retry_at.map_or(next_test_at, |retry| retry.min(next_test_at))),
            pal.negative_cast.receive(),
        )
        .await
        {
            Either::First(()) => {}
            Either::Second(test) => run_negative_test(pal, &io, test).await,
        }
        #[cfg(not(feature = "tsra_test_hooks"))]
        Timer::at(rng_retry_at.map_or(next_test_at, |retry| retry.min(next_test_at))).await;

        let rng_ran_this_turn = if rng_retry_at.is_some_and(|retry| Instant::now() >= retry) {
            attempt_rng(pal, &mut rng_retry_at, &mut rng_deferred_count).await
        } else {
            false
        };
        if Instant::now() < next_test_at {
            continue;
        }

        let test = match SelfTest::scheduled(index) {
            Ok(test) => test,
            Err(e) => tsra_fw_uno_fault::enter_self_test_error_state(NO_NEGATIVE_SELF_TEST, e),
        };
        match test {
            SelfTest::Rng => {
                if rng_retry_at.is_none() && !rng_ran_this_turn {
                    attempt_rng(pal, &mut rng_retry_at, &mut rng_deferred_count).await;
                }
            }
            _ => run_scheduled_test(pal, &io, test, false).await,
        }

        index += 1;
        if index == TEST_COUNT {
            index = 0;
        }
        next_test_at = Instant::now() + Duration::from_secs(PERIODIC_INTERVAL_SECS);
    }
}
