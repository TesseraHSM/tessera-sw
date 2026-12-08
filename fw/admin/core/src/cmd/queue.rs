// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Create/Delete I/O Submission/Completion Queue.
//!
//! IO queue ids name queue pairs on the resources the function owns (see
//! [`crate::func`]). A submission queue's completions go to the completion
//! queue with the same id, so Create I/O Submission Queue requires that id.
//! Submission queues are created only while the HSM has confirmed the
//! function's resources (see [`super::resource`]).

use tsra_fw_admin_pal_traits::*;

use super::CmdResult;
use super::Issuer;
use super::queue_base_ok;
use crate::Admin;
use crate::func::QidType;
use crate::func::qid_type;

/// Longest Delete I/O Submission Queue waits for the commands fetched from
/// the queue to complete (five 250 ms ticks, as in the reference firmware).
/// The host aborts a queue after an IO times out.
const DELETE_SQ_DRAIN_MS: u32 = 1_250;

/// Interval between drain checks.
const DRAIN_POLL_MS: u32 = 2;

/// Interrupt vectors of HSM completion queues.
const HSM_VECTORS: core::ops::RangeInclusive<u16> = 1..=15;

/// Interrupt vectors of fast-path completion queues.
const FP_VECTORS: core::ops::RangeInclusive<u16> = 16..=31;

/// Fields of Create I/O Completion/Submission Queue.
struct CreateQueue {
    qid: u16,
    qsize: u16,
    /// Physically contiguous.
    pc: bool,
    /// Create CQ: interrupts enabled.
    ien: bool,
    /// Create CQ: interrupt vector. Create SQ: completion queue id.
    cdw11_hi: u16,
}

impl CreateQueue {
    fn parse(sqe: &AdminSqe) -> Self {
        let cdw10 = sqe.cdw(10);
        let cdw11 = sqe.cdw(11);
        Self {
            qid: cdw10 as u16,
            qsize: (cdw10 >> 16) as u16,
            pc: cdw11 & 1 != 0,
            ien: cdw11 & 2 != 0,
            cdw11_hi: (cdw11 >> 16) as u16,
        }
    }
}

impl<P: AdminPal> Admin<P> {
    /// Create I/O Completion Queue (0x05).
    pub(super) async fn cmd_create_cq(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        let f = issuer.pfn;
        let cq = CreateQueue::parse(sqe);
        if !cq.pc {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        if !queue_base_ok(sqe.prp1()) {
            return Err(AdminStatus::INVALID_FIELD);
        }
        if cq.qsize == 0 || cq.qsize > MAX_QUEUE_SIZE {
            return Err(AdminStatus::INVALID_QSIZE);
        }
        let iv = cq.cdw11_hi;
        match qid_type(cq.qid) {
            QidType::Admin => return Err(AdminStatus::INVALID_QID),
            QidType::Hsm if cq.ien && !HSM_VECTORS.contains(&iv) => {
                return Err(AdminStatus::INVALID_VECTOR);
            }
            QidType::Fp if cq.ien && !FP_VECTORS.contains(&iv) => {
                return Err(AdminStatus::INVALID_VECTOR);
            }
            _ => {}
        }
        let _guard = self.lock_for(f, issuer).await?;
        let queue = self.funcs.borrow().lookup(f, cq.qid)?;
        if self.funcs.borrow().cq_allocated(queue) {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        let vector = cq.ien.then_some(iv);
        if self
            .pal
            .create_cq(f, queue, cq.qid, sqe.prp1(), cq.qsize, vector)
            .is_err()
        {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        self.funcs.borrow_mut().set_cq_allocated(queue, true);
        self.store_table();
        Ok(AdminCompletion::ok(0))
    }

    /// Create I/O Submission Queue (0x01).
    pub(super) async fn cmd_create_sq(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        let f = issuer.pfn;
        let sq = CreateQueue::parse(sqe);
        let cqid = sq.cdw11_hi;
        if !sq.pc {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        if !queue_base_ok(sqe.prp1()) {
            return Err(AdminStatus::INVALID_FIELD);
        }
        if sq.qsize == 0 || sq.qsize > MAX_QUEUE_SIZE {
            return Err(AdminStatus::INVALID_QSIZE);
        }
        if cqid == 0 {
            return Err(AdminStatus::INVALID_CQ);
        }
        if sq.qid == 0 {
            return Err(AdminStatus::INVALID_QID);
        }
        if cqid != sq.qid {
            return Err(AdminStatus::INVALID_CQ);
        }
        let _guard = self.lock_for(f, issuer).await?;
        if self.funcs.borrow().func(f).res_unacked {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        let queue = self.funcs.borrow().lookup(f, sq.qid)?;
        if !self.funcs.borrow().cq_allocated(queue) {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        if self.funcs.borrow().sq_allocated(queue) {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        if self
            .pal
            .create_sq(f, queue, sq.qid, sqe.prp1(), sq.qsize)
            .is_err()
        {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        self.funcs.borrow_mut().set_sq_allocated(queue, true);
        self.store_table();
        Ok(AdminCompletion::ok(0))
    }

    /// Delete I/O Completion Queue (0x04).
    pub(super) async fn cmd_delete_cq(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        let f = issuer.pfn;
        let qid = sqe.cdw(10) as u16;
        if qid == 0 {
            return Err(AdminStatus::INVALID_QID);
        }
        let _guard = self.lock_for(f, issuer).await?;
        let queue = self.funcs.borrow().lookup(f, qid)?;
        if self.funcs.borrow().sq_allocated(queue) {
            return Err(AdminStatus::INVALID_QUEUE_DELETION);
        }
        if !self.funcs.borrow().cq_allocated(queue) {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        self.funcs.borrow_mut().set_cq_allocated(queue, false);
        self.pal.delete_cq(queue);
        self.store_table();
        Ok(AdminCompletion::ok(0))
    }

    /// Delete I/O Submission Queue (0x00).
    ///
    /// Stops fetching from the queue and waits for the commands already
    /// fetched to complete before deleting it. If they do not complete in
    /// time, the command fails and the queue stays, stopped: the HSM could
    /// still complete them into a queue created in its place. The host
    /// retries the deletion, or disables the controller (whose partition the
    /// HSM disables before the queues go).
    pub(super) async fn cmd_delete_sq(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        let f = issuer.pfn;
        let qid = sqe.cdw(10) as u16;
        if qid == 0 {
            return Err(AdminStatus::INVALID_QID);
        }
        let _guard = self.lock_for(f, issuer).await?;
        let queue = self.funcs.borrow().lookup(f, qid)?;
        if !self.funcs.borrow().sq_allocated(queue) {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        self.pal.set_sq_enabled(queue, false);
        let start = self.pal.now_ms();
        while !self.pal.sq_drained(queue) {
            if self.pal.now_ms().saturating_sub(start) >= u64::from(DELETE_SQ_DRAIN_MS) {
                warn!(
                    self,
                    "cmd: delete SQ drain timed out (cntlid, qid)",
                    f.cntrl_id(),
                    qid
                );
                return Err(AdminStatus::INTERNAL_ERROR);
            }
            self.pal.sleep_ms(DRAIN_POLL_MS).await;
        }
        self.funcs.borrow_mut().set_sq_allocated(queue, false);
        self.pal.delete_sq(queue);
        self.store_table();
        Ok(AdminCompletion::ok(0))
    }
}
