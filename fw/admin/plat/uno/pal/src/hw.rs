// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Controller, queue, PCIe and DOE services: the `AdminCtrl`, `AdminPcie`
//! and `AdminDoe` traits.
//!
//! # Queues
//!
//! Each function queue is a device queue of the queue controller: group 0
//! holds the admin queues (at the controller id) and the HSM queue pairs (at
//! 65 + resource), group 1 the fast-path pairs (the even one at the
//! resource, the odd one at 65 + resource). A submission queue and its
//! completion queue share one device queue number. The queues are served on
//! IO channel 2 (admin), 3 (HSM) or 0 (fast path; the last resource's on 1),
//! with 1 credit (admin, HSM) or 4 (fast path). A submission queue has
//! drained when all its credits are back.
//!
//! # PCIe
//!
//! Firmware handles PERST#: on deassertion it resets the controller,
//! configures the MAC, enables the DOE mailbox and starts link training; on
//! assertion it resets the controller. A function-level reset
//! is completed by signalling its end and waiting up to 100 ms for the
//! controller.
//!
//! # DOE
//!
//! [`DoeXfer`] tracks the exchange in the DOE buffer, in words: the object
//! length (from the second header word, once received) and the words
//! received or sent. The transmit FIFO is filled 512 words at a time.

use embassy_time::Duration;
use tsra_fw_admin_pal_traits::*;
use tsra_fw_uno_admin_drivers_doe as doe;
use tsra_fw_uno_admin_drivers_msix as msix;
use tsra_fw_uno_admin_drivers_pcie as pcie;
use tsra_fw_uno_admin_drivers_ucd as ucd;
use tsra_fw_uno_admin_drivers_ucd::CqConfig;
use tsra_fw_uno_admin_drivers_ucd::DevQueue;
use tsra_fw_uno_admin_drivers_ucd::SqConfig;

use crate::UnoAdminPal;
use crate::io::host_ifc;
use crate::io::poll_until;

/// Longest a function-level reset waits for the controller.
const FLR_TIMEOUT: Duration = Duration::from_millis(100);

/// The device queue (pair) of a queue reference.
const fn dev_queue(queue: QueueRef) -> DevQueue {
    match queue {
        QueueRef::Admin(f) => DevQueue {
            group: 0,
            dev: f.cntrl_id() as usize,
        },
        QueueRef::Io { res, kind } => {
            let res = res as usize;
            match kind {
                IoQueueKind::Hsm => DevQueue {
                    group: 0,
                    dev: res + NUM_RESOURCES,
                },
                IoQueueKind::FpEven => DevQueue { group: 1, dev: res },
                IoQueueKind::FpOdd => DevQueue {
                    group: 1,
                    dev: res + NUM_RESOURCES,
                },
            }
        }
    }
}

/// IO channel serving a queue: 2 = admin, 3 = HSM, 0/1 = fast path (the
/// last resource's queues use channel 1).
const fn channel(queue: QueueRef) -> u32 {
    match queue {
        QueueRef::Admin(_) => ucd::ADMIN_CHANNEL,
        QueueRef::Io {
            kind: IoQueueKind::Hsm,
            ..
        } => 3,
        QueueRef::Io { res, .. } => {
            if res as usize == NUM_RESOURCES - 1 {
                1
            } else {
                0
            }
        }
    }
}

/// Commands a queue may have in flight: 1 for admin and HSM queues, 4 for
/// fast-path queues.
const fn credit(queue: QueueRef) -> u32 {
    match queue {
        QueueRef::Admin(_)
        | QueueRef::Io {
            kind: IoQueueKind::Hsm,
            ..
        } => 1,
        QueueRef::Io { .. } => 4,
    }
}

/// Logical address of function `f`'s submission queue `qid` tail
/// doorbell (the completion queue head doorbell follows it).
fn doorbell(f: Pfn, qid: u16) -> u32 {
    let window = if f.is_pf() {
        0xC_0000
    } else {
        0x1000 * u32::from(f.raw())
    };
    window + 8 * u32::from(qid)
}

/// MSI-X table index of function `f`.
fn msix_table(f: Pfn) -> u32 {
    u32::from(f.raw())
}

fn sq_config(f: Pfn, queue: QueueRef, qid: u16, base: u64, size: u16) -> SqConfig {
    SqConfig {
        channel: channel(queue),
        ifc: host_ifc(f),
        host_qid: qid,
        base,
        size,
        credit: credit(queue),
        doorbell: doorbell(f, qid),
    }
}

/// `vector` is the register value: group 1's vectors 16..=31 are wired
/// as 0..=15.
fn cq_config(f: Pfn, qid: u16, base: u64, size: u16, vector: Option<u32>) -> CqConfig {
    CqConfig {
        ifc: host_ifc(f),
        base,
        size,
        msix: vector.map(|v| (v, msix_table(f))),
        doorbell: doorbell(f, qid) + 4,
    }
}

// The admin core's queue-size checks follow what the controllers advertise.
const _: () = assert!(ucd::MQES == MAX_QUEUE_SIZE);

impl AdminCtrl for UnoAdminPal {
    fn ctrl_init(&self, full: bool) {
        for id in 0..ucd::CONTROLLERS {
            ucd::ctrl_init(id, full);
        }
    }

    async fn ctrl_events(&self) -> CtrlEvents {
        self.ctrl_events
            .wait(|e| (!e.en_changed.is_empty() || !e.nssr.is_empty()).then(|| core::mem::take(e)))
            .await
    }

    fn ctrl_state(&self, pfn: Pfn) -> CtrlState {
        let (enabled, ready) = ucd::ctrl_state(usize::from(pfn.cntrl_id()));
        CtrlState { enabled, ready }
    }

    fn set_ready(&self, pfn: Pfn, ready: bool) {
        ucd::set_ready(usize::from(pfn.cntrl_id()), ready);
    }

    fn set_fatal(&self, pfn: Pfn) {
        ucd::set_fatal(usize::from(pfn.cntrl_id()));
    }

    fn set_enable(&self, pfn: Pfn, enable: bool) {
        ucd::set_enable(usize::from(pfn.cntrl_id()), enable);
    }

    fn reset_ctrl(&self, pfn: Pfn) {
        ucd::ctrl_reset(usize::from(pfn.cntrl_id()));
    }

    fn admin_queue_attrs(&self, pfn: Pfn) -> AdminQueueAttrs {
        let (asq, acq, aqa) = ucd::admin_queue_regs(usize::from(pfn.cntrl_id()));
        AdminQueueAttrs {
            asq,
            acq,
            asqs: (aqa & 0xFFF) as u16,
            acqs: ((aqa >> 16) & 0xFFF) as u16,
        }
    }

    fn create_cq(
        &self,
        pfn: Pfn,
        queue: QueueRef,
        host_qid: u16,
        base: u64,
        size: u16,
        vector: Option<u16>,
    ) -> AdminResult<()> {
        let dev = dev_queue(queue);
        // Group 1's vectors 16..=31 are wired as 0..=15.
        let vector =
            vector.map(|v| u32::from(v).saturating_sub(if dev.group == 1 { 0x10 } else { 0 }));
        let cfg = cq_config(pfn, host_qid, base, size, vector);
        if ucd::create_cq(dev, &cfg) {
            Ok(())
        } else {
            Err(AdminError::Hardware)
        }
    }

    fn create_sq(
        &self,
        pfn: Pfn,
        queue: QueueRef,
        host_qid: u16,
        base: u64,
        size: u16,
    ) -> AdminResult<()> {
        if let QueueRef::Admin(f) = queue {
            self.io.bump_gen(f);
        }
        if ucd::create_sq(
            dev_queue(queue),
            &sq_config(pfn, queue, host_qid, base, size),
        ) {
            Ok(())
        } else {
            Err(AdminError::Hardware)
        }
    }

    fn delete_cq(&self, queue: QueueRef) {
        ucd::delete_cq(dev_queue(queue));
    }

    fn delete_sq(&self, queue: QueueRef) {
        if let QueueRef::Admin(f) = queue {
            self.io.bump_gen(f);
        }
        ucd::delete_sq(dev_queue(queue));
    }

    fn set_sq_enabled(&self, queue: QueueRef, enabled: bool) {
        ucd::set_sq_enabled(dev_queue(queue), enabled);
    }

    fn sq_drained(&self, queue: QueueRef) -> bool {
        ucd::sq_credit(dev_queue(queue)) == credit(queue)
    }

    fn msix_enable(&self, pfn: Pfn) {
        msix::enable_fn(pfn.index());
    }

    fn lm_save_ctrl(&self, pfn: Pfn) -> LmCtrlRegs {
        let r = ucd::ctrl_save(usize::from(pfn.cntrl_id()));
        LmCtrlRegs {
            vs: r.vs,
            intm: r.intm,
            config: r.cc,
            aqa: r.aqa,
            asq_lo: r.asq_lo,
            asq_hi: r.asq_hi,
            acq_lo: r.acq_lo,
            acq_hi: r.acq_hi,
            cmbloc: r.cmbloc,
            cmbsz: r.cmbsz,
        }
    }

    fn lm_save_sq(&self, queue: QueueRef, host_qid: u16) -> LmSqInfo {
        let (len, addr, head, tail) = ucd::sq_save(dev_queue(queue));
        LmSqInfo {
            id: host_qid,
            len,
            cq_id: host_qid,
            addr,
            head,
            tail,
        }
    }

    fn lm_save_cq(&self, queue: QueueRef, host_qid: u16) -> LmCqInfo {
        let s = ucd::cq_save(dev_queue(queue));
        LmCqInfo {
            id: host_qid,
            len: s.size,
            addr: s.base,
            ien: s.msix_en,
            phase: s.phase,
            // As programmed (group 1: host vector - 16).
            iv: s.vector as u16,
            head: s.head,
            tail: s.tail,
        }
    }

    fn lm_restore_ctrl(&self, pfn: Pfn, regs: &LmCtrlRegs) {
        let id = usize::from(pfn.cntrl_id());
        ucd::ctrl_restore(
            id,
            &ucd::CtrlRegs {
                vs: regs.vs,
                intm: regs.intm,
                aqa: regs.aqa,
                asq_lo: regs.asq_lo,
                asq_hi: regs.asq_hi,
                acq_lo: regs.acq_lo,
                acq_hi: regs.acq_hi,
                cmbloc: regs.cmbloc,
                cmbsz: regs.cmbsz,
                cc: regs.config,
            },
        );
    }

    fn lm_restore_cq(&self, pfn: Pfn, queue: QueueRef, info: &LmCqInfo) -> AdminResult<()> {
        let cfg = cq_config(
            pfn,
            info.id,
            info.addr,
            info.len,
            info.ien.then_some(u32::from(info.iv) & 0x1F),
        );
        if ucd::cq_restore(dev_queue(queue), &cfg, info.head, info.tail, info.phase) {
            Ok(())
        } else {
            Err(AdminError::Hardware)
        }
    }

    fn lm_restore_sq(&self, pfn: Pfn, queue: QueueRef, info: &LmSqInfo) -> AdminResult<()> {
        if let QueueRef::Admin(f) = queue {
            self.io.bump_gen(f);
        }
        let cfg = sq_config(pfn, queue, info.id, info.addr, info.len);
        if ucd::sq_restore(dev_queue(queue), &cfg, info.head, info.tail) {
            Ok(())
        } else {
            Err(AdminError::Hardware)
        }
    }
}

impl AdminPcie for UnoAdminPal {
    async fn pcie_events(&self) -> PcieEvents {
        self.pcie_events.wait(|e| e.take()).await
    }

    async fn perst_up(&self) -> AdminResult<()> {
        if !pcie::perst_holds(true) {
            return Err(AdminError::Protocol);
        }
        pcie::button_reset();
        if pcie::mac_init(doe::enable_hw) {
            Ok(())
        } else {
            Err(AdminError::Hardware)
        }
    }

    fn perst_down(&self) {
        if pcie::perst_holds(false) {
            pcie::button_reset();
        }
    }

    async fn complete_flr(&self, pfn: Pfn) -> AdminResult<()> {
        let idx = pfn.index();
        pcie::flr_done(idx);
        let done = poll_until(FLR_TIMEOUT, || !pcie::flr_active(idx)).await;
        pcie::flr_finish(idx);
        if done {
            Ok(())
        } else {
            Err(AdminError::Timeout)
        }
    }

    fn pcie_reset_pending(&self) -> bool {
        self.pcie_reset_raised()
    }

    fn link_status(&self) -> Option<LinkStatus> {
        pcie::link_status().map(|(speed, width)| LinkStatus { speed, width })
    }
}

/// Progress of the DOE exchange in the buffer, in words.
#[derive(Clone, Copy)]
pub struct DoeXfer {
    /// Object length (0 = not known yet).
    pub len: u32,
    /// Words received or sent.
    pub offset: u32,
}

const DOE_IDLE: DoeXfer = DoeXfer { len: 0, offset: 0 };

/// Object length from the DOE header (second word, in words).
fn doe_object_len() -> u32 {
    doe::buf_read(1) & 0x3_FFFF
}

/// DOE interrupt causes in event priority order.
const DOE_EVENTS: [(u32, DoeEvent); 8] = [
    (doe::irq::ABORT, DoeEvent::Abort),
    (doe::irq::POISONED, DoeEvent::Poisoned),
    (doe::irq::TX_OVERFLOW, DoeEvent::TxOverflow),
    (doe::irq::RX_UNDERFLOW, DoeEvent::RxUnderflow),
    (doe::irq::TX_DONE, DoeEvent::TxDone),
    (doe::irq::TX_READY, DoeEvent::TxReady),
    (doe::irq::GO, DoeEvent::Go),
    (doe::irq::RX_READY, DoeEvent::RxReady),
];

impl UnoAdminPal {
    fn doe_fail(&self) -> AdminResult<()> {
        doe::set_status(doe::status::ERROR);
        self.doe.set(DOE_IDLE);
        Err(AdminError::InvalidArg)
    }
}

impl AdminDoe for UnoAdminPal {
    async fn doe_event(&self) -> DoeEvent {
        self.doe_irqs
            .wait(|bits| {
                let (bit, event) = DOE_EVENTS.iter().find(|(b, _)| *bits & b != 0)?;
                *bits &= !bit;
                Some(*event)
            })
            .await
    }

    fn doe_abort_pending(&self) -> bool {
        self.doe_irqs.get() & doe::irq::ABORT != 0
    }

    fn doe_discard_events(&self) {
        // Also those the hardware latched since the last poll.
        doe::take_irqs();
        self.doe_irqs.update(|bits| *bits = 0);
    }

    fn doe_recv(&self) -> AdminResult<()> {
        doe::set_status(doe::status::BUSY);
        let mut x = self.doe.get();
        for _ in 0..doe::rx_count() {
            let word = doe::rx_pop();
            if x.offset >= doe::BUFFER_WORDS {
                return self.doe_fail();
            }
            doe::buf_write(x.offset, word);
            x.offset += 1;
        }
        if x.len == 0 && x.offset >= 2 {
            x.len = doe_object_len();
        }
        if x.len > doe::BUFFER_WORDS {
            return self.doe_fail();
        }
        self.doe.set(x);
        doe::set_status(doe::status::IDLE);
        Ok(())
    }

    fn doe_end_recv(&self) -> AdminResult<()> {
        let x = self.doe.get();
        if x.len == 0 || x.offset != x.len {
            return self.doe_fail();
        }
        self.doe.set(DOE_IDLE);
        doe::set_status(doe::status::BUSY);
        Ok(())
    }

    fn doe_send(&self) -> AdminResult<()> {
        let mut x = self.doe.get();
        if x.len == 0 {
            x.len = doe_object_len();
        }
        if x.len == 0 || x.len > doe::BUFFER_WORDS {
            return self.doe_fail();
        }
        while x.offset < x.len {
            doe::tx_push(doe::buf_read(x.offset));
            x.offset += 1;
            if x.offset.is_multiple_of(doe::TX_FIFO_WORDS) {
                break;
            }
        }
        if x.offset == x.len {
            doe::set_last_dw();
        }
        self.doe.set(x);
        doe::set_status(doe::status::READY);
        Ok(())
    }

    fn doe_end_send(&self) {
        doe::buf_clear();
        self.doe.set(DOE_IDLE);
        doe::set_status(doe::status::IDLE);
    }

    fn doe_abort(&self) {
        doe::buf_clear();
        self.doe.set(DOE_IDLE);
    }

    fn doe_reset(&self) {
        doe::enable_hw();
    }

    fn doe_set_busy(&self, busy: bool) {
        doe::set_status(if busy {
            doe::status::BUSY
        } else {
            doe::status::IDLE
        });
    }

    fn doe_set_error(&self) {
        doe::set_status(doe::status::ERROR);
    }
}
