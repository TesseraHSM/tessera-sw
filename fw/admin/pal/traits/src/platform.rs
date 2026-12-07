// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Platform services: time, logging, liveliness, identity, persistence and
//! quiesce controls.

use crate::types::*;

/// Platform services used throughout the admin core.
pub trait AdminPlatform {
    /// Milliseconds since boot (monotonic).
    fn now_ms(&self) -> u64;

    /// Waits for `ms` milliseconds.
    async fn sleep_ms(&self, ms: u32);

    /// Emits a log message with up to a few numeric arguments.
    fn log(&self, level: LogLevel, msg: &'static str, args: &[u32]);

    /// Refreshes the liveliness indicator polled by the security processor.
    fn heartbeat(&self);

    /// The reset that brought up this image.
    fn reset_type(&self) -> ResetType;

    /// Device identity for Identify.
    fn identity(&self) -> Identity;

    /// Loads the persistent resource table. Returns `false` (and an empty
    /// table) if it does not hold valid data.
    fn res_table_load(&self, table: &mut [ResEntry; NUM_RESOURCES]) -> bool;

    /// Stores the persistent resource table.
    fn res_table_store(&self, table: &[ResEntry; NUM_RESOURCES]);

    /// Stops (or resumes) fetching host submission queue entries: the
    /// control path (admin and HSM queues) and the fast path (bulk queues)
    /// separately.
    fn set_inbound_paused(&self, control: bool, fast: bool);

    /// Whether fetching has stopped (after [`Self::set_inbound_paused`]):
    /// `(control path, fast path)`.
    fn inbound_paused(&self) -> (bool, bool);

    /// Masks (or unmasks) controller-enable and subsystem-reset events.
    fn set_ctrl_events_masked(&self, masked: bool);

    /// Enters the FIPS error state and stops this core.
    fn fips_error(&self) -> !;

    /// Stops this core with a crash dump: `reason` is a condition the core
    /// cannot recover from (the SP resets the device).
    fn fatal(&self, reason: &'static str) -> !;

    /// Crashes this core on request (test support): `kind` selects a hang,
    /// a panic, an explicit failure or a fault.
    fn trigger_crash(&self, kind: u32) -> !;
}
