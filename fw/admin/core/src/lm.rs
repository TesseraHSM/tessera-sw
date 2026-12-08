// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VF live migration: VF Prepare/Stop/Start/Save/Restore (0xC5..=0xC9).
//!
//! The PF moves a VF between devices. On the source, Stop quiesces the VF's
//! IO queues and Save copies the VF's controller and queue state to the
//! host, then tears the VF down. On the destination, after Set Resource
//! Count gives the VF the same number of resources, Restore recreates that
//! state and Start resumes the IO queues.
//!
//! The image is the 8720-byte `VmLiveMigrationInfo` layout. Its partition
//! fields (session mask, FIPS status, masked keys) are left zero: partition
//! state stays with the HSM.

use tsra_fw_admin_pal_traits::*;

use crate::Admin;
use crate::cmd::CmdResult;
use crate::cmd::Issuer;
use crate::cmd::opc;
use crate::cmd::queue_base_ok;

/// Size of the live-migration image.
pub(crate) const LM_SIZE: usize = 8720;

/// Most IO queues of each kind in an image (3 per resource).
const MAX_IO_QUEUES: usize = 3 * NUM_RESOURCES;

const VERSION_OFF: usize = 0;
const RES_CNT_OFF: usize = 4;
const SQ_CNT_OFF: usize = 8;
const CQ_CNT_OFF: usize = 10;
const CTRL_OFF: usize = 12;
const ADMIN_CQ_OFF: usize = 52;
const ADMIN_SQ_OFF: usize = 72;
const IO_CQ_OFF: usize = 92;
const IO_SQ_OFF: usize = IO_CQ_OFF + MAX_IO_QUEUES * ENTRY_SIZE;
const CRC_OFF: usize = LM_SIZE - 4;
const ENTRY_SIZE: usize = 20;

/// Image version 1.1 (minor in the low half).
const VERSION: u32 = 0x0001_0001;

/// Longest VF Stop waits for the VF's queues to drain (five 250 ms ticks,
/// as in the reference firmware).
const LM_DRAIN_MS: u32 = 1_250;

/// Longest the HSM may take to enable the VF's partition.
const LM_HSM_TIMEOUT_MS: u32 = 10_000;

/// Largest admin queue size (`AQA.ASQS` and `AQA.ACQS`, zero-based).
const MAX_ADMIN_QUEUE_SIZE: u16 = 0xFFF;

/// Whether an image's queue can be programmed: a zero-based size in
/// 1..=`max`, a dword-aligned base, and head and tail within the queue.
const fn lm_queue_ok(len: u16, max: u16, addr: u64, head: u16, tail: u16) -> bool {
    len != 0 && len <= max && queue_base_ok(addr) && head <= len && tail <= len
}

/// The live-migration image buffer.
pub(crate) struct LmBuf(pub [u8; LM_SIZE]);

impl LmBuf {
    pub const fn new() -> Self {
        Self([0; LM_SIZE])
    }

    fn put16(&mut self, off: usize, v: u16) {
        self.0[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(&mut self, off: usize, v: u32) {
        self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn get16(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.0[off], self.0[off + 1]])
    }

    fn get32(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.0[off],
            self.0[off + 1],
            self.0[off + 2],
            self.0[off + 3],
        ])
    }

    fn put_sq(&mut self, off: usize, sq: &LmSqInfo) {
        self.put16(off, sq.id);
        self.put16(off + 2, sq.len);
        self.put16(off + 4, sq.cq_id);
        self.put32(off + 8, sq.addr as u32);
        self.put32(off + 12, (sq.addr >> 32) as u32);
        self.put16(off + 16, sq.head);
        self.put16(off + 18, sq.tail);
    }

    fn get_sq(&self, off: usize) -> LmSqInfo {
        LmSqInfo {
            id: self.get16(off),
            len: self.get16(off + 2),
            cq_id: self.get16(off + 4),
            addr: u64::from(self.get32(off + 8)) | u64::from(self.get32(off + 12)) << 32,
            head: self.get16(off + 16),
            tail: self.get16(off + 18),
        }
    }

    fn put_cq(&mut self, off: usize, cq: &LmCqInfo) {
        self.put16(off, cq.id);
        self.put16(off + 2, cq.len);
        self.put32(off + 4, cq.addr as u32);
        self.put32(off + 8, (cq.addr >> 32) as u32);
        self.put16(off + 12, u16::from(cq.ien) | u16::from(cq.phase) << 1);
        self.put16(off + 14, cq.iv);
        self.put16(off + 16, cq.head);
        self.put16(off + 18, cq.tail);
    }

    fn get_cq(&self, off: usize) -> LmCqInfo {
        let attr = self.get16(off + 12);
        LmCqInfo {
            id: self.get16(off),
            len: self.get16(off + 2),
            addr: u64::from(self.get32(off + 4)) | u64::from(self.get32(off + 8)) << 32,
            ien: attr & 1 != 0,
            phase: attr & 2 != 0,
            iv: self.get16(off + 14),
            head: self.get16(off + 16),
            tail: self.get16(off + 18),
        }
    }

    fn put_ctrl(&mut self, regs: &LmCtrlRegs) {
        let words = [
            regs.vs,
            regs.intm,
            regs.config,
            regs.aqa,
            regs.asq_lo,
            regs.asq_hi,
            regs.acq_lo,
            regs.acq_hi,
            regs.cmbloc,
            regs.cmbsz,
        ];
        for (i, w) in words.iter().enumerate() {
            self.put32(CTRL_OFF + 4 * i, *w);
        }
    }

    fn get_ctrl(&self) -> LmCtrlRegs {
        let w = |i: usize| self.get32(CTRL_OFF + 4 * i);
        LmCtrlRegs {
            vs: w(0),
            intm: w(1),
            config: w(2),
            aqa: w(3),
            asq_lo: w(4),
            asq_hi: w(5),
            acq_lo: w(6),
            acq_hi: w(7),
            cmbloc: w(8),
            cmbsz: w(9),
        }
    }

    /// CRC-32 of the image with its CRC field taken as zero.
    fn crc(&self) -> u32 {
        let crc = crc32(0, &self.0[..CRC_OFF]);
        crc32(crc, &[0; 4])
    }
}

impl<P: AdminPal> Admin<P> {
    /// VF Prepare/Stop/Start/Save/Restore, PF only, targeting a VF.
    pub(crate) async fn cmd_lm(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        if !issuer.pfn.is_pf() {
            return Err(AdminStatus::INVALID_FIELD);
        }
        let target = Pfn::from_cntrl_id(sqe.cdw(10)).ok_or(AdminStatus::INVALID_FIELD)?;
        if target.is_pf() {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        match sqe.opcode() {
            opc::VF_PREPARE => {
                info!(self, "lm: prepare", target.cntrl_id());
                Ok(AdminCompletion::ok(0))
            }
            opc::VF_STOP => {
                let _guard = self.lock_for(target, issuer).await?;
                info!(self, "lm: stop", target.cntrl_id());
                if !self.drain_fn_sqs(target, LM_DRAIN_MS).await {
                    // The queues stay stopped; the host may retry.
                    warn!(self, "lm: stop drain timed out", target.cntrl_id());
                    return Err(AdminStatus::INTERNAL_ERROR);
                }
                Ok(AdminCompletion::ok(0))
            }
            opc::VF_START => {
                let _guard = self.lock_for(target, issuer).await?;
                info!(self, "lm: start", target.cntrl_id());
                self.funcs
                    .borrow()
                    .for_each_sq(target, |q| self.pal.set_sq_enabled(q.queue, true));
                self.pal.msix_enable(target);
                Ok(AdminCompletion::ok(0))
            }
            opc::VF_SAVE => self.lm_save(issuer, target, sqe.prp1()).await,
            _ => self.lm_restore(issuer, target, sqe.prp1()).await,
        }
    }

    /// VF Save: copies the VF's state to the host, then tears the VF down.
    /// If the copy fails the VF is left as it was, for a retry.
    async fn lm_save(&self, issuer: Issuer, target: Pfn, prp1: u64) -> CmdResult {
        let _guard = self.lock_for(target, issuer).await?;
        info!(self, "lm: save", target.cntrl_id());
        let mut buf = self.lm_buf.lock().await;
        buf.0.fill(0);
        buf.put32(VERSION_OFF, VERSION);
        buf.put32(
            RES_CNT_OFF,
            u32::from(self.funcs.borrow().func(target).res_cnt),
        );
        buf.put_ctrl(&self.pal.lm_save_ctrl(target));
        let admin = QueueRef::Admin(target);
        buf.put_cq(ADMIN_CQ_OFF, &self.pal.lm_save_cq(admin, 0));
        buf.put_sq(ADMIN_SQ_OFF, &self.pal.lm_save_sq(admin, 0));
        let (mut sq_cnt, mut cq_cnt) = (0usize, 0usize);
        {
            let funcs = self.funcs.borrow();
            funcs.for_each_sq(target, |q| {
                let info = self.pal.lm_save_sq(q.queue, q.qid);
                buf.put_sq(IO_SQ_OFF + sq_cnt * ENTRY_SIZE, &info);
                sq_cnt += 1;
            });
            funcs.for_each_cq(target, |q| {
                let info = self.pal.lm_save_cq(q.queue, q.qid);
                buf.put_cq(IO_CQ_OFF + cq_cnt * ENTRY_SIZE, &info);
                cq_cnt += 1;
            });
        }
        buf.put16(SQ_CNT_OFF, sq_cnt as u16);
        buf.put16(CQ_CNT_OFF, cq_cnt as u16);
        let crc = buf.crc();
        buf.put32(CRC_OFF, crc);
        // The PF's buffer: the copy is over before the PF is disabled or
        // reset.
        let pf = self.lock_for(Pfn::PF, issuer).await?;
        if self
            .pal
            .dma_to_host(issuer.pfn, prp1, &buf.0)
            .await
            .is_err()
        {
            return Err(AdminStatus::DATA_TRANSFER_ERROR);
        }
        drop(pf);
        drop(buf);

        // The VF's VM has moved: disable its controller.
        let state = self.pal.ctrl_state(target);
        self.pal.set_enable(target, false);
        if state.ready {
            self.ctrl_disable(target, PfnAction::Disable).await;
        }
        Ok(AdminCompletion::ok(0))
    }

    /// VF Restore: recreates a saved VF's controller and queues. IO
    /// submission queues stay stopped until VF Start. The whole image is
    /// checked before anything changes; if the queue controller then refuses
    /// a queue, the restore is undone. A partition the HSM may have left
    /// enabled must be disabled first, as for a controller enable.
    async fn lm_restore(&self, issuer: Issuer, target: Pfn, prp1: u64) -> CmdResult {
        let _guard = self.lock_for(target, issuer).await?;
        // As for Create I/O Submission Queue.
        if self.funcs.borrow().func(target).res_unacked {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        info!(self, "lm: restore", target.cntrl_id());
        let mut buf = self.lm_buf.lock().await;
        // The PF's buffer, as for VF Save.
        let pf = self.lock_for(Pfn::PF, issuer).await?;
        if self
            .pal
            .dma_from_host(issuer.pfn, prp1, &mut buf.0)
            .await
            .is_err()
        {
            return Err(AdminStatus::DATA_TRANSFER_ERROR);
        }
        drop(pf);
        if buf.crc() != buf.get32(CRC_OFF) {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        if buf.get32(RES_CNT_OFF) != u32::from(self.funcs.borrow().func(target).res_cnt) {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        let sq_cnt = usize::from(buf.get16(SQ_CNT_OFF));
        let cq_cnt = usize::from(buf.get16(CQ_CNT_OFF));
        if sq_cnt > MAX_IO_QUEUES || cq_cnt > MAX_IO_QUEUES {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        self.lm_check_queues(target, &buf, cq_cnt, sq_cnt)?;
        // As for a controller enable: the disable the HSM missed comes first.
        let deadline = self.pal.now_ms() + u64::from(LM_HSM_TIMEOUT_MS);
        if self.funcs.borrow().func(target).disable_due && !self.hsm_disable(target, deadline).await
        {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        match self
            .pal
            .hsm_pfn_action(target, PfnAction::Enable, LM_HSM_TIMEOUT_MS)
            .await
        {
            Ok(status) if status.is_success() => {}
            Ok(_) => return Err(AdminStatus::INTERNAL_ERROR),
            Err(_) => {
                // The HSM may have enabled the partition all the same.
                self.funcs.borrow_mut().set_disable_due(target, true);
                return Err(AdminStatus::INTERNAL_ERROR);
            }
        }

        if self.lm_program(target, &buf, cq_cnt, sq_cnt).is_err() {
            // Undo: delete what was created, and disable the partition.
            warn!(self, "lm: queue restore refused", target.cntrl_id());
            self.teardown_fn(target);
            let deadline = self.pal.now_ms() + u64::from(LM_HSM_TIMEOUT_MS);
            self.hsm_disable(target, deadline).await;
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        self.store_table();

        // The controller resumes enabled and ready, as it was saved.
        self.pal.set_sq_enabled(QueueRef::Admin(target), true);
        self.pal.set_enable(target, true);
        self.pal.set_ready(target, true);
        {
            let mut funcs = self.funcs.borrow_mut();
            funcs.set_admin_valid(target, true);
            funcs.set_disable_due(target, false);
        }
        self.pal.msix_enable(target);
        Ok(AdminCompletion::ok(0))
    }

    /// Checks the image's queues against `target`'s resources before the
    /// restore changes anything: admin queues with id 0 (their doorbells are
    /// queue 0's), valid sizes, ids, base addresses and indices, no IO queue
    /// that exists already or appears twice, and each IO submission queue's
    /// completion queue (the one with its id, as for Create I/O Submission
    /// Queue) in the image.
    fn lm_check_queues(&self, target: Pfn, buf: &LmBuf, cq_cnt: usize, sq_cnt: usize) -> CmdCheck {
        let (acq, asq) = (buf.get_cq(ADMIN_CQ_OFF), buf.get_sq(ADMIN_SQ_OFF));
        if acq.id != 0
            || asq.id != 0
            || asq.cq_id != 0
            || !lm_queue_ok(acq.len, MAX_ADMIN_QUEUE_SIZE, acq.addr, acq.head, acq.tail)
            || !lm_queue_ok(asq.len, MAX_ADMIN_QUEUE_SIZE, asq.addr, asq.head, asq.tail)
        {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        let funcs = self.funcs.borrow();
        let mut cqs = QidSet::new();
        for i in 0..cq_cnt {
            let info = buf.get_cq(IO_CQ_OFF + i * ENTRY_SIZE);
            if !lm_queue_ok(info.len, MAX_QUEUE_SIZE, info.addr, info.head, info.tail) {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
            let queue = funcs.lookup(target, info.id)?;
            if funcs.cq_allocated(queue) || !cqs.insert(info.id) {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
        }
        let mut sqs = QidSet::new();
        for i in 0..sq_cnt {
            let info = buf.get_sq(IO_SQ_OFF + i * ENTRY_SIZE);
            if !lm_queue_ok(info.len, MAX_QUEUE_SIZE, info.addr, info.head, info.tail)
                || info.cq_id != info.id
            {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
            let queue = funcs.lookup(target, info.id)?;
            if funcs.sq_allocated(queue) || !cqs.contains(info.id) || !sqs.insert(info.id) {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
        }
        Ok(())
    }

    /// Programs the image's controller registers and queues (checked by
    /// [`Self::lm_check_queues`]). Each IO queue is marked allocated before
    /// it is programmed, so that a teardown also deletes one that failed.
    fn lm_program(
        &self,
        target: Pfn,
        buf: &LmBuf,
        cq_cnt: usize,
        sq_cnt: usize,
    ) -> AdminResult<()> {
        self.pal.lm_restore_ctrl(target, &buf.get_ctrl());
        let admin = QueueRef::Admin(target);
        self.pal
            .lm_restore_cq(target, admin, &buf.get_cq(ADMIN_CQ_OFF))?;
        self.pal
            .lm_restore_sq(target, admin, &buf.get_sq(ADMIN_SQ_OFF))?;
        for i in 0..cq_cnt {
            let info = buf.get_cq(IO_CQ_OFF + i * ENTRY_SIZE);
            let queue = self
                .funcs
                .borrow()
                .lookup(target, info.id)
                .map_err(|_| AdminError::InvalidArg)?;
            self.funcs.borrow_mut().set_cq_allocated(queue, true);
            self.pal.lm_restore_cq(target, queue, &info)?;
        }
        for i in 0..sq_cnt {
            let info = buf.get_sq(IO_SQ_OFF + i * ENTRY_SIZE);
            let queue = self
                .funcs
                .borrow()
                .lookup(target, info.id)
                .map_err(|_| AdminError::InvalidArg)?;
            self.funcs.borrow_mut().set_sq_allocated(queue, true);
            self.pal.lm_restore_sq(target, queue, &info)?;
        }
        Ok(())
    }
}

/// Result of a check that only fails a command.
type CmdCheck = Result<(), AdminStatus>;

/// A set of host queue ids (IO queue ids are below 448).
struct QidSet([u64; 7]);

impl QidSet {
    const fn new() -> Self {
        Self([0; 7])
    }

    fn contains(&self, qid: u16) -> bool {
        let i = usize::from(qid);
        i < 448 && self.0[i / 64] & 1 << (i % 64) != 0
    }

    /// Adds `qid`; `false` if it was there already (or is out of range).
    fn insert(&mut self, qid: u16) -> bool {
        let i = usize::from(qid);
        if i >= 448 || self.contains(qid) {
            return false;
        }
        self.0[i / 64] |= 1 << (i % 64);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_entries_round_trip() {
        assert_eq!(IO_SQ_OFF, 3992);
        assert_eq!(CRC_OFF, 8716);
        let mut buf = LmBuf::new();
        let sq = LmSqInfo {
            id: 257,
            len: 15,
            cq_id: 257,
            addr: 0x1_2345_6000,
            head: 3,
            tail: 9,
        };
        let cq = LmCqInfo {
            id: 1,
            len: 15,
            addr: 0xABCD_E000,
            ien: true,
            phase: true,
            iv: 5,
            head: 7,
            tail: 8,
        };
        buf.put_sq(IO_SQ_OFF, &sq);
        buf.put_cq(IO_CQ_OFF, &cq);
        let sq2 = buf.get_sq(IO_SQ_OFF);
        let cq2 = buf.get_cq(IO_CQ_OFF);
        assert_eq!(
            (sq2.id, sq2.cq_id, sq2.addr, sq2.tail),
            (257, 257, 0x1_2345_6000, 9)
        );
        assert_eq!(
            (cq2.addr, cq2.ien, cq2.phase, cq2.iv),
            (0xABCD_E000, true, true, 5)
        );
        assert_eq!(&buf.0[IO_CQ_OFF + 12..IO_CQ_OFF + 14], &[3, 0]);
        let crc = buf.crc();
        buf.put32(CRC_OFF, crc);
        assert_eq!(buf.crc(), crc);
    }
}
