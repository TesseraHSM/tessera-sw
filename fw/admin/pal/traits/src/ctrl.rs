// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Controller register sets and the queue hardware.

use crate::types::*;

/// The admin queue attributes a host programmed before enabling its
/// controller.
#[derive(Clone, Copy)]
pub struct AdminQueueAttrs {
    /// Admin submission queue base address.
    pub asq: u64,
    /// Admin completion queue base address.
    pub acq: u64,
    /// Admin submission queue size (0-based).
    pub asqs: u16,
    /// Admin completion queue size (0-based).
    pub acqs: u16,
}

/// Controller register sets, queue programming and controller events.
pub trait AdminCtrl {
    /// Programs every controller's capabilities. `full` (cold boot) also
    /// resets the published capabilities and status; otherwise only the
    /// firmware capability word is rewritten.
    fn ctrl_init(&self, full: bool);

    /// Waits for controller-enable or subsystem-reset changes.
    async fn ctrl_events(&self) -> CtrlEvents;

    /// The function's `CC.EN` and `CSTS.RDY`.
    fn ctrl_state(&self, pfn: Pfn) -> CtrlState;

    /// Sets `CSTS.RDY` to `ready` and clears `CSTS.CFS`.
    fn set_ready(&self, pfn: Pfn, ready: bool);

    /// Sets `CSTS.CFS` (asks the host to recover the controller).
    fn set_fatal(&self, pfn: Pfn);

    /// Writes `CC.EN`.
    fn set_enable(&self, pfn: Pfn, enable: bool);

    /// Pulses the function's register-set reset and re-publishes its
    /// capabilities.
    fn reset_ctrl(&self, pfn: Pfn);

    /// The admin queue attributes the host programmed.
    fn admin_queue_attrs(&self, pfn: Pfn) -> AdminQueueAttrs;

    /// Creates a completion queue. `vector` is the MSI-X vector the host
    /// asked for, if interrupts are enabled.
    fn create_cq(
        &self,
        pfn: Pfn,
        queue: QueueRef,
        host_qid: u16,
        base: u64,
        size: u16,
        vector: Option<u16>,
    ) -> AdminResult<()>;

    /// Creates and enables a submission queue.
    fn create_sq(
        &self,
        pfn: Pfn,
        queue: QueueRef,
        host_qid: u16,
        base: u64,
        size: u16,
    ) -> AdminResult<()>;

    /// Deletes a completion queue.
    fn delete_cq(&self, queue: QueueRef);

    /// Deletes a submission queue.
    fn delete_sq(&self, queue: QueueRef);

    /// Starts (or stops) fetching from a submission queue.
    fn set_sq_enabled(&self, queue: QueueRef, enabled: bool);

    /// Whether every command fetched from a submission queue has returned
    /// its credit.
    fn sq_drained(&self, queue: QueueRef) -> bool;

    /// Enables MSI-X message generation for a function.
    fn msix_enable(&self, pfn: Pfn);

    /// Saves a function's controller registers.
    fn lm_save_ctrl(&self, pfn: Pfn) -> LmCtrlRegs;

    /// Saves a submission queue's state.
    fn lm_save_sq(&self, queue: QueueRef, host_qid: u16) -> LmSqInfo;

    /// Saves a completion queue's state.
    fn lm_save_cq(&self, queue: QueueRef, host_qid: u16) -> LmCqInfo;

    /// Restores a function's controller registers.
    fn lm_restore_ctrl(&self, pfn: Pfn, regs: &LmCtrlRegs);

    /// Restores (and enables) a completion queue.
    fn lm_restore_cq(&self, pfn: Pfn, queue: QueueRef, info: &LmCqInfo) -> AdminResult<()>;

    /// Restores a submission queue, left disabled.
    fn lm_restore_sq(&self, pfn: Pfn, queue: QueueRef, info: &LmSqInfo) -> AdminResult<()>;
}
