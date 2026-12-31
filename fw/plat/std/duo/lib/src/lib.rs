// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! StdHsm — host-native Duo HSM instance.
//!
//! Runs the HSM core logic natively on the host using channels for IO
//! transport and heap-allocated buffers.
//!
//! IO submission uses `async-channel` (bounded to `MAX_CONCURRENT_IOS` - 1)
//! for backpressure. Each IO carries a `tokio::sync::oneshot` reply channel
//! so completions are routed directly to the submitter — no ordering issues
//! with concurrent IOs.
//!
//! # Pre-operational self-tests
//!
//! At start-up the HSM runs every known-answer self-test of the PAL's
//! `SELF_TEST_SCHEDULE` once, in schedule order, before it initialises
//! the cert store and starts host IO. IOs submitted meanwhile wait.
//!
//! - When every test passes, host IO and the periodic self-tests start.
//! - On a failure the HSM never starts host IO: [`StdHsm::self_test_failed`]
//!   returns `true`, [`StdHsm::io`]/[`StdHsm::bulk_io`] calls return
//!   `InternalError`, the periodic self-tests do not start, and shutdown
//!   keeps working.
//! - The pre-operational run does not count towards
//!   [`StdHsm::periodic_self_test_progress`].
//!
//! # Periodic self-tests
//!
//! A background task runs one known-answer self-test of the PAL's
//! `SELF_TEST_SCHEDULE` every [`DEFAULT_SELF_TEST_INTERVAL`], in schedule
//! order, and starts again from the first test after the last one. The
//! first test runs one interval after start. A single task runs the tests,
//! so two tests never overlap; host IO keeps running between and during
//! them.
//!
//! - [`StdHsmBuilder::self_test_interval`] changes the interval; `None`
//!   turns the periodic self-tests off.
//! - [`StdHsm::periodic_self_test_progress`] returns the number of
//!   completed tests and the position of the next test.
//! - On a failure the HSM stops host IO: [`StdHsm::self_test_failed`]
//!   returns `true`, new [`StdHsm::io`]/[`StdHsm::bulk_io`] calls return
//!   `InternalError`, and queued IOs are dropped. IOs already being
//!   processed complete, and partition commands and shutdown keep working.
//! - Shutdown stops the task without waiting for the interval to end.
//!
//! # Example
//!
//! ```ignore
//! // Default:
//! let hsm = StdHsm::new();
//! let c = hsm.io([0u32; DUO_SQE_DWORDS], 0, 0, 0).await?;
//! assert_eq!(c[0], expected_cmd_dword);
//!
//! // With caller's tokio runtime (from an async context):
//! let hsm = StdHsm::with_tokio(tokio::runtime::Handle::current());
//! hsm.shutdown_async().await;
//! ```
//!
//! The implementation is shared with the other std platform
//! (`fw/plat/std/common/lib_src`); only the PAL differs.

use tsra_fw_hsm_pal_std_duo as pal;

#[path = "../../../common/lib_src/std_hsm.rs"]
mod std_hsm;

pub use std_hsm::*;
