// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Queue controller (UCD) of the admin core.
//!
//! - **Controller registers**: each function's NVMe register set (CPU
//!   view), where the admin core publishes capabilities and readiness and
//!   reads what the host programmed. Controller id 0 is the PF, n + 1 is
//!   VF n.
//! - **Controller events**: `CC.EN` changes and NVM subsystem resets.
//! - **Queues**: inbound (submission) and outbound (completion) device
//!   queues and their doorbell mapping. Queue group 0 holds the admin and
//!   HSM queues, group 1 the fast-path queues.
//! - **IO controllers**: the inbound and outbound engines of both groups.
//! - **Admin channel**: channel 2 of IO controller 0, which hands admin
//!   commands to this core and posts their completions.

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::ReadWriteable;
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::io_gsram::*;
use tsra_fw_uno_reg_soc::ucd_gen_cmn::IB_L2P;
use tsra_fw_uno_reg_soc::ucd_gen_cmn::OB_L2P;
use tsra_fw_uno_reg_soc::ucd_gen_cmn::UCD_GEN_CMN_BASE;
use tsra_fw_uno_reg_soc::ucd_gen_cmn::regs::UcdGenCmnRegs;
use tsra_fw_uno_reg_soc::ucd_ib;
use tsra_fw_uno_reg_soc::ucd_ib::UCD_IB_BASE;
use tsra_fw_uno_reg_soc::ucd_ib::regs::UcdIbRegs;
use tsra_fw_uno_reg_soc::ucd_nvme::NVME_CTRL_REGS_CAP_HI;
use tsra_fw_uno_reg_soc::ucd_nvme::NVME_CTRL_REGS_CC;
use tsra_fw_uno_reg_soc::ucd_nvme::NVME_CTRL_REGS_CSTS;
use tsra_fw_uno_reg_soc::ucd_nvme::NVME_CTRL_REGS_INTMS;
use tsra_fw_uno_reg_soc::ucd_nvme::NvmeCtrlRegs;
use tsra_fw_uno_reg_soc::ucd_nvme::UCD_NVME_BASE;
use tsra_fw_uno_reg_soc::ucd_nvme::regs::UcdNvmeRegs;
use tsra_fw_uno_reg_soc::ucd_ob;
use tsra_fw_uno_reg_soc::ucd_ob::UCD_OB_BASE;
use tsra_fw_uno_reg_soc::ucd_ob::regs::UcdObRegs;
use ucd_ib::IB_CQ_CFG;
use ucd_ib::IB_DFL_CFG0;
use ucd_ib::IQ_CFG0;
use ucd_ib::IQ_CFG1;
use ucd_ib::IQ_CREDIT;
use ucd_ob::OB_CQ_CFG;
use ucd_ob::OB_OSL_CFG0;
use ucd_ob::OQ_CFG0;
use ucd_ob::OQ_CFG1;
use ucd_ob::OQ_INTR_CFG2;

// SAFETY: fixed MMIO address of the controller registers (CPU view),
// always mapped.
const NVME: StaticRef<UcdNvmeRegs> = unsafe { StaticRef::new(UCD_NVME_BASE as *const UcdNvmeRegs) };
// SAFETY: fixed MMIO address of the queue controller common block, always
// mapped.
const GEN: StaticRef<UcdGenCmnRegs> =
    unsafe { StaticRef::new(UCD_GEN_CMN_BASE as *const UcdGenCmnRegs) };
// SAFETY: fixed MMIO addresses of both inbound engines, always mapped.
const IB: [StaticRef<UcdIbRegs>; 2] = unsafe {
    [
        StaticRef::new(UCD_IB_BASE as *const UcdIbRegs),
        StaticRef::new((UCD_IB_BASE + IO_CORE_STRIDE) as *const UcdIbRegs),
    ]
};
// SAFETY: fixed MMIO addresses of both outbound engines, always mapped.
const OB: [StaticRef<UcdObRegs>; 2] = unsafe {
    [
        StaticRef::new(UCD_OB_BASE as *const UcdObRegs),
        StaticRef::new((UCD_OB_BASE + IO_CORE_STRIDE) as *const UcdObRegs),
    ]
};

/// Distance between the register blocks of IO controllers 0 and 1.
const IO_CORE_STRIDE: u32 = 0x4000;

/// Device queues per queue group (lg2phys entries per group).
const QUEUES_PER_GROUP: usize = 132;

/// Polls of a queue reset before giving up.
const RESET_POLLS: u32 = 1000;

/// Controller-event interrupts: `CC.EN` updated and NVM subsystem reset,
/// for the PF and the VFs.
const CTRL_EVENTS: u32 = 0x3300;

/// Parity-error interrupts of the controller common block.
const CTRL_ERRORS: u32 = 0xC000_0000;

/// Largest queue size the controllers advertise (`CAP.MQES`, zero-based).
pub const MQES: u16 = 0x3FF;

/// Controllers (PF and 64 VFs).
pub const CONTROLLERS: usize = 65;

fn ctrl(id: usize) -> &'static NvmeCtrlRegs {
    match id {
        0 => &NVME.pf[0],
        n => &NVME.vf[(n - 1) % 64],
    }
}

// ---------------------------------------------------------------------------
// Controller registers
// ---------------------------------------------------------------------------

/// Publishes the capabilities of controller `id`. `full` (power-on) also
/// writes CAP and clears `CSTS.RDY`; the other boots only rewrite the
/// firmware capability word.
pub fn ctrl_init(id: usize, full: bool) {
    let c = ctrl(id);
    if full {
        // MQES, CQR, AMS weighted round robin, TO 20 (10 s).
        c.cap_lo.set(0x1403_0000 | u32::from(MQES));
        c.cap_hi.modify(NVME_CTRL_REGS_CAP_HI::NSSRS::SET);
        c.csts.modify(NVME_CTRL_REGS_CSTS::RDY::CLEAR);
    }
    // Live migration and SVN support.
    c.fwcap.set(0x3);
}

/// `CC.EN` and `CSTS.RDY` of controller `id`.
pub fn ctrl_state(id: usize) -> (bool, bool) {
    let c = ctrl(id);
    (
        c.cc.is_set(NVME_CTRL_REGS_CC::EN),
        c.csts.is_set(NVME_CTRL_REGS_CSTS::RDY),
    )
}

/// Sets `CSTS.RDY` and clears `CSTS.CFS`.
pub fn set_ready(id: usize, ready: bool) {
    ctrl(id)
        .csts
        .modify(NVME_CTRL_REGS_CSTS::RDY.val(u32::from(ready)) + NVME_CTRL_REGS_CSTS::CFS::CLEAR);
}

/// Sets `CSTS.CFS`.
pub fn set_fatal(id: usize) {
    ctrl(id).csts.modify(NVME_CTRL_REGS_CSTS::CFS::SET);
}

/// Writes `CC.EN`.
pub fn set_enable(id: usize, enable: bool) {
    ctrl(id)
        .cc
        .modify(NVME_CTRL_REGS_CC::EN.val(u32::from(enable)));
}

/// Pulses the register-set reset of controller `id` and republishes its
/// capabilities.
pub fn ctrl_reset(id: usize) {
    if id == 0 {
        GEN.regset_rst_pf.set(GEN.regset_rst_pf.get() | 1);
        GEN.regset_rst_pf.set(GEN.regset_rst_pf.get() & !1);
    } else {
        let (reg, bit) = (((id - 1) / 32) % 2, 1u32 << ((id - 1) % 32));
        let r = &GEN.regset_rst_vf[reg];
        r.set(r.get() | bit);
        r.set(r.get() & !bit);
    }
    ctrl_init(id, true);
}

/// Admin queue registers of controller `id`: `(ASQ, ACQ, AQA)`.
pub fn admin_queue_regs(id: usize) -> (u64, u64, u32) {
    let c = ctrl(id);
    let asq = u64::from(c.asq_hi.get()) << 32 | u64::from(c.asq_lo.get());
    let acq = u64::from(c.acq_hi.get()) << 32 | u64::from(c.acq_lo.get());
    (asq, acq, c.aqa.get())
}

/// Controller registers saved for live migration.
#[derive(Clone, Copy, Default)]
pub struct CtrlRegs {
    /// Version (`VS`).
    pub vs: u32,
    /// Interrupt mask: read from `INTMC`, restored through `INTMS`.
    pub intm: u32,
    /// Admin queue attributes (`AQA`).
    pub aqa: u32,
    /// Admin submission queue base (`ASQ`), low.
    pub asq_lo: u32,
    /// Admin submission queue base, high.
    pub asq_hi: u32,
    /// Admin completion queue base (`ACQ`), low.
    pub acq_lo: u32,
    /// Admin completion queue base, high.
    pub acq_hi: u32,
    /// Controller memory buffer location (`CMBLOC`).
    pub cmbloc: u32,
    /// Controller memory buffer size (`CMBSZ`).
    pub cmbsz: u32,
    /// Controller configuration (`CC`): saved, not restored.
    pub cc: u32,
}

/// Saves the host-programmed registers of controller `id`.
pub fn ctrl_save(id: usize) -> CtrlRegs {
    let c = ctrl(id);
    CtrlRegs {
        vs: c.vs.get(),
        intm: c.intmc.get(),
        aqa: c.aqa.get(),
        asq_lo: c.asq_lo.get(),
        asq_hi: c.asq_hi.get(),
        acq_lo: c.acq_lo.get(),
        acq_hi: c.acq_hi.get(),
        cmbloc: c.cmbloc.get(),
        cmbsz: c.cmbsz.get(),
        cc: c.cc.get(),
    }
}

/// Restores the host-programmed registers of controller `id` (not
/// `CC.EN`).
pub fn ctrl_restore(id: usize, regs: &CtrlRegs) {
    let c = ctrl(id);
    c.vs.set(regs.vs);
    c.intms
        .write(NVME_CTRL_REGS_INTMS::IVMS.val(regs.intm & 0xF));
    c.aqa.set(regs.aqa);
    c.asq_lo.set(regs.asq_lo);
    c.asq_hi.set(regs.asq_hi);
    c.acq_lo.set(regs.acq_lo);
    c.acq_hi.set(regs.acq_hi);
    c.cmbloc.set(regs.cmbloc);
    c.cmbsz.set(regs.cmbsz);
}

/// Functions in bit form: VF n is bit n, the PF bit 64.
pub fn fn_bits(pf: bool, vf_lo: u32, vf_hi: u32) -> u128 {
    u128::from(vf_lo) | u128::from(vf_hi) << 32 | u128::from(pf) << 64
}

/// Takes the pending controller events: functions whose `CC.EN` changed,
/// and functions that received an NVM subsystem reset.
pub fn take_ctrl_events() -> (u128, u128) {
    let pf = GEN.cc_en_upd_pf.get() & 1;
    let vf0 = GEN.cc_en_upd_vf[0].get();
    let vf1 = GEN.cc_en_upd_vf[1].get();
    if pf != 0 {
        GEN.cc_en_upd_pf.set(pf);
    }
    if vf0 != 0 {
        GEN.cc_en_upd_vf[0].set(vf0);
    }
    if vf1 != 0 {
        GEN.cc_en_upd_vf[1].set(vf1);
    }
    let npf = GEN.nssr_rcvd_pf.get() & 1;
    let nvf0 = GEN.nssr_rcvd_vf[0].get();
    let nvf1 = GEN.nssr_rcvd_vf[1].get();
    if npf != 0 {
        GEN.nssr_rcvd_pf.set(npf);
    }
    if nvf0 != 0 {
        GEN.nssr_rcvd_vf[0].set(nvf0);
    }
    if nvf1 != 0 {
        GEN.nssr_rcvd_vf[1].set(nvf1);
    }
    (fn_bits(pf != 0, vf0, vf1), fn_bits(npf != 0, nvf0, nvf1))
}

/// Enables the controller-event and parity-error interrupts.
pub fn ctrl_events_init() {
    GEN.int0_en.set(CTRL_EVENTS);
    GEN.int1_en.set(CTRL_ERRORS);
}

/// Masks (or unmasks) the controller-event interrupt.
pub fn set_ctrl_events_masked(masked: bool) {
    GEN.int0_en.set(if masked { 0 } else { CTRL_EVENTS });
}

// ---------------------------------------------------------------------------
// Device queues
// ---------------------------------------------------------------------------

/// A device queue: queue group (IO controller) and queue number. A
/// function's host submission and completion queue share one number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DevQueue {
    /// Queue group, the IO controller: 0 for the admin and HSM queues, 1
    /// for the fast-path queues.
    pub group: usize,
    /// Queue number in the group.
    pub dev: usize,
}

impl DevQueue {
    fn iq(self) -> &'static ucd_ib::Iq {
        &IB[self.group & 1].iq[self.dev % QUEUES_PER_GROUP]
    }

    fn oq(self) -> &'static ucd_ob::Oq {
        &OB[self.group & 1].oq[self.dev % QUEUES_PER_GROUP]
    }

    fn l2p(self) -> usize {
        (self.group & 1) * QUEUES_PER_GROUP + self.dev % QUEUES_PER_GROUP
    }
}

/// How a submission queue is created.
#[derive(Clone, Copy)]
pub struct SqConfig {
    /// IO channel that receives its commands (also its priority).
    pub channel: u32,
    /// Interface (memory location) of the owning function.
    pub ifc: u32,
    /// Host queue id.
    pub host_qid: u16,
    /// Host base address.
    pub base: u64,
    /// Size (0-based).
    pub size: u16,
    /// Commands in flight at most.
    pub credit: u32,
    /// Logical doorbell address of the tail doorbell.
    pub doorbell: u32,
}

/// How a completion queue is created.
#[derive(Clone, Copy)]
pub struct CqConfig {
    /// Interface (memory location) of the owning function.
    pub ifc: u32,
    /// Host base address.
    pub base: u64,
    /// Size (0-based).
    pub size: u16,
    /// MSI-X vector (within the group's window) and table of the owning
    /// function, if interrupts are enabled.
    pub msix: Option<(u32, u32)>,
    /// Logical doorbell address of the head doorbell.
    pub doorbell: u32,
}

fn iq_reset(q: DevQueue) -> bool {
    let iq = q.iq();
    iq.cfg0.write(IQ_CFG0::RST::SET);
    (0..RESET_POLLS).any(|_| !iq.cfg0.is_set(IQ_CFG0::RST))
}

fn oq_reset(q: DevQueue) -> bool {
    let oq = q.oq();
    oq.cfg0.write(OQ_CFG0::RST::SET);
    (0..RESET_POLLS).any(|_| !oq.cfg0.is_set(OQ_CFG0::RST))
}

/// Programs a submission queue, left disabled. Fails if the queue does
/// not leave reset.
fn sq_program(q: DevQueue, cfg: &SqConfig) -> bool {
    if !iq_reset(q) {
        return false;
    }
    let iq = q.iq();
    iq.cfg1.modify(
        IQ_CFG1::IFC_SLCT.val(cfg.ifc) + IQ_CFG1::HOST_LOGICAL_ID.val(u32::from(cfg.host_qid)),
    );
    iq.base_lo.set(cfg.base as u32);
    iq.base_hi.set((cfg.base >> 32) as u32);
    GEN.ib_l2p[q.l2p()].write(IB_L2P::LOGICAL_ADDR.val(cfg.doorbell));
    iq.credit.write(IQ_CREDIT::COUNT.val(cfg.credit));
    iq.cfg0.modify(
        IQ_CFG0::NM_ELMNTS.val(u32::from(cfg.size))
            + IQ_CFG0::CREDIT_POLICY_EN.val(1)
            + IQ_CFG0::FREE_LIST_SLCT.val(cfg.channel)
            + IQ_CFG0::PRIORITY.val(cfg.channel),
    );
    true
}

/// Creates and enables a submission queue.
pub fn create_sq(q: DevQueue, cfg: &SqConfig) -> bool {
    if !sq_program(q, cfg) {
        return false;
    }
    q.iq().cfg0.modify(IQ_CFG0::EN::SET);
    true
}

/// Programs a completion queue, left disabled.
fn cq_program(q: DevQueue, cfg: &CqConfig) -> bool {
    if !oq_reset(q) {
        return false;
    }
    let oq = q.oq();
    oq.cfg1.modify(OQ_CFG1::IFC_SLCT.val(cfg.ifc));
    GEN.ob_l2p[q.l2p()].write(OB_L2P::LOGICAL_ADDR.val(cfg.doorbell));
    oq.base_lo.set(cfg.base as u32);
    oq.base_hi.set((cfg.base >> 32) as u32);
    match cfg.msix {
        Some((vector, table)) => oq.intr_cfg2.modify(
            OQ_INTR_CFG2::MSI_X_VCTR_SLCT.val(vector)
                + OQ_INTR_CFG2::EN_GEN_MSI_X::SET
                + OQ_INTR_CFG2::EN_EXTRNL_TMR_RSTRT::SET
                + OQ_INTR_CFG2::MSI_X_TBL_SLCT.val(table),
        ),
        None => oq.intr_cfg2.modify(OQ_INTR_CFG2::EN_GEN_MSI_X::CLEAR),
    }
    oq.cfg0.modify(
        OQ_CFG0::PHS_BIT_EN::SET
            + OQ_CFG0::ELMNT_SZ.val(0)
            + OQ_CFG0::NM_ELMNTS.val(u32::from(cfg.size))
            + OQ_CFG0::IQ_CI_UPDT_EN::SET
            + OQ_CFG0::IQ_ID_UPDT_EN::SET,
    );
    true
}

/// Creates and enables a completion queue.
pub fn create_cq(q: DevQueue, cfg: &CqConfig) -> bool {
    if !cq_program(q, cfg) {
        return false;
    }
    q.oq().cfg0.modify(OQ_CFG0::EN::SET);
    true
}

/// Deletes a submission queue: unmaps its doorbell and disables it.
pub fn delete_sq(q: DevQueue) {
    GEN.ib_l2p[q.l2p()].write(IB_L2P::INVALID::SET);
    q.iq().cfg0.set(0);
}

/// Deletes a completion queue.
pub fn delete_cq(q: DevQueue) {
    GEN.ob_l2p[q.l2p()].modify(OB_L2P::INVALID::SET);
    q.oq().cfg0.set(0);
}

/// Starts (or stops) fetching from a submission queue.
pub fn set_sq_enabled(q: DevQueue, enabled: bool) {
    q.iq().cfg0.modify(IQ_CFG0::EN.val(u32::from(enabled)));
}

/// Credits a submission queue has (commands it may still hand out).
pub fn sq_credit(q: DevQueue) -> u32 {
    q.iq().credit.read(IQ_CREDIT::COUNT)
}

/// Returns one credit to a submission queue.
pub fn return_credit(q: DevQueue) {
    let iq = q.iq();
    let count = iq.credit.read(IQ_CREDIT::COUNT);
    iq.credit.write(IQ_CREDIT::COUNT.val(count + 1));
}

/// State of a submission queue for live migration: `(size, base, head,
/// tail)`.
pub fn sq_save(q: DevQueue) -> (u16, u64, u16, u16) {
    let iq = q.iq();
    (
        iq.cfg0.read(IQ_CFG0::NM_ELMNTS) as u16,
        u64::from(iq.base_hi.get()) << 32 | u64::from(iq.base_lo.get()),
        iq.ci.get() as u16,
        iq.pi.get() as u16,
    )
}

/// State of a completion queue for live migration.
#[derive(Clone, Copy, Default)]
pub struct CqState {
    /// Size (entries, 0-based).
    pub size: u16,
    /// Base address.
    pub base: u64,
    /// MSI-X messages enabled.
    pub msix_en: bool,
    /// Current phase tag.
    pub phase: bool,
    /// MSI-X vector as programmed.
    pub vector: u32,
    /// Consumer index.
    pub head: u16,
    /// Producer index.
    pub tail: u16,
}

/// Saves a completion queue's state (the vector as programmed).
pub fn cq_save(q: DevQueue) -> CqState {
    let oq = q.oq();
    CqState {
        size: oq.cfg0.read(OQ_CFG0::NM_ELMNTS) as u16,
        base: u64::from(oq.base_hi.get()) << 32 | u64::from(oq.base_lo.get()),
        msix_en: oq.intr_cfg2.is_set(OQ_INTR_CFG2::EN_GEN_MSI_X),
        phase: oq.pi.get() & 1 << 31 != 0,
        vector: oq.intr_cfg2.read(OQ_INTR_CFG2::MSI_X_VCTR_SLCT),
        head: oq.ci.get() as u16,
        tail: oq.pi.get() as u16,
    }
}

/// Doorbell compliance checks off while indices are written.
const DBELL_CHECKS_OFF: u32 = 7;

/// Restores a completion queue (programmed as [`CqConfig`] says) at saved
/// indices and phase, and enables it.
pub fn cq_restore(q: DevQueue, cfg: &CqConfig, head: u16, tail: u16, phase: bool) -> bool {
    if !cq_program(q, cfg) {
        return false;
    }
    let ob = &OB[q.group & 1];
    let oq = q.oq();
    ob.misc
        .modify(ucd_ob::MISC::DSBL_DBELL_COMPLIANCE_CHK_ERR.val(DBELL_CHECKS_OFF));
    oq.ci.set(u32::from(head));
    oq.pi.set(u32::from(tail));
    ob.misc
        .modify(ucd_ob::MISC::DSBL_DBELL_COMPLIANCE_CHK_ERR.val(0));
    if !phase {
        // The phase bit resets to 1 and is write-1-to-clear.
        oq.pi.set(u32::from(tail) | 1 << 31);
    }
    oq.cfg0.modify(OQ_CFG0::EN::SET);
    true
}

/// Restores a submission queue at saved indices, left disabled.
pub fn sq_restore(q: DevQueue, cfg: &SqConfig, head: u16, tail: u16) -> bool {
    if !sq_program(q, cfg) {
        return false;
    }
    let ib = &IB[q.group & 1];
    let iq = q.iq();
    ib.misc
        .modify(ucd_ib::MISC::DSBL_DBELL_COMPLIANCE_CHK_ERR.val(DBELL_CHECKS_OFF));
    iq.ci.set(u32::from(head));
    iq.pi.set(u32::from(tail));
    ib.misc
        .modify(ucd_ib::MISC::DSBL_DBELL_COMPLIANCE_CHK_ERR.val(0));
    true
}

// ---------------------------------------------------------------------------
// IO controllers
// ---------------------------------------------------------------------------

/// Resets and enables IO controller `core` (0: admin and HSM queues,
/// 1: fast-path queues). Returns `false` if it was still enabled after
/// the reset.
pub fn io_init(core: usize) -> bool {
    let (ib, ob) = (&IB[core & 1], &OB[core & 1]);
    ib.cfg.modify(ucd_ib::CFG::UCD_RST::SET);
    ob.cfg.modify(ucd_ob::CFG::UCD_RST::SET);
    let ok = !ib.control.is_set(ucd_ib::CONTROL::ENBL) && !ob.control.is_set(ucd_ob::CONTROL::ENBL);
    ib.sram_perr_en.set(1);
    ob.sram_perr_en.set(1);
    // Completion entries: 16 bytes on controller 0, 64 bytes on 1.
    ob.size_select[0].set(if core == 0 { 1 } else { 4 });
    ib.control.set(1);
    ob.control.set(1);
    // No AXI error propagation (function-level resets abort transfers).
    ib.misc.modify(ucd_ib::MISC::DSBL_AXI_ERR_PROPAGATION::SET);
    ok
}

/// Stops (or resumes) fetching commands on IO controller `core`.
pub fn set_inbound_paused(core: usize, paused: bool) {
    IB[core & 1]
        .control
        .modify(ucd_ib::CONTROL::PAUSE.val(u32::from(paused)));
}

/// Whether IO controller `core` stopped fetching commands.
pub fn inbound_paused(core: usize) -> bool {
    IB[core & 1].status.is_set(ucd_ib::STATUS::PAUSED)
}

/// Stops fetching commands on both IO controllers (crash path).
pub fn pause_inbound_all() {
    set_inbound_paused(0, true);
    set_inbound_paused(1, true);
}

/// Masks the error interrupts of both IO controllers and of the common
/// block, and returns their causes: inbound 0, inbound 1, outbound 0,
/// outbound 1, common.
pub fn mask_error_irqs() -> [u32; 5] {
    for core in 0..2 {
        let ib = &IB[core];
        ib.int1_en_clr.set(ib.int1_en_set.get());
        let ob = &OB[core];
        ob.int1_en_clr.set(ob.int1_en_set.get());
    }
    GEN.int1_en.set(0);
    [
        IB[0].int_cause.get(),
        IB[1].int_cause.get(),
        OB[0].int_cause.get(),
        OB[1].int_cause.get(),
        GEN.int_cause.get(),
    ]
}

// ---------------------------------------------------------------------------
// Admin channel (IO controller 0, channel 2)
// ---------------------------------------------------------------------------

/// IO channel of admin commands.
pub const ADMIN_CHANNEL: u32 = 2;
const CH: usize = ADMIN_CHANNEL as usize;

/// Entries of each admin channel ring.
pub const RING: u32 = ADMIN_IO_IBCQ_COUNT;
const RING_MASK: u32 = RING - 1;
/// Ring size code: log2(entries) - 5.
const RING_SIZE_CODE: u32 = RING.trailing_zeros() - 5;

const fn gsram(offset: u32) -> u32 {
    IO_GSRAM_BASE + offset
}

/// Command (SQE) buffer `i`.
pub const fn sqe_buf(i: u32) -> u32 {
    gsram(ADMIN_IO_SQE_POOL_OFFSET) + i * ADMIN_IO_SQE_POOL_STRIDE
}

/// Completion (CQE) buffer `i`.
pub const fn cqe_buf(i: u32) -> u32 {
    gsram(ADMIN_IO_CQE_POOL_OFFSET) + i * ADMIN_IO_CQE_POOL_STRIDE
}

/// Index of command buffer `addr`.
pub fn sqe_index(addr: u32) -> Option<u32> {
    let off = addr.wrapping_sub(sqe_buf(0));
    (off.is_multiple_of(ADMIN_IO_SQE_POOL_STRIDE) && off / ADMIN_IO_SQE_POOL_STRIDE < RING)
        .then_some(off / ADMIN_IO_SQE_POOL_STRIDE)
}

/// Index of completion buffer `addr`.
pub fn cqe_index(addr: u32) -> Option<u32> {
    let off = addr.wrapping_sub(cqe_buf(0));
    (off.is_multiple_of(ADMIN_IO_CQE_POOL_STRIDE) && off / ADMIN_IO_CQE_POOL_STRIDE < RING)
        .then_some(off / ADMIN_IO_CQE_POOL_STRIDE)
}

fn rd(addr: u32) -> u32 {
    // SAFETY: admin channel rings and buffers in shared SRAM, reserved for
    // this channel.
    unsafe { (addr as *const u32).read_volatile() }
}

fn wr(addr: u32, value: u32) {
    // SAFETY: as in `rd`.
    unsafe { (addr as *mut u32).write_volatile(value) }
}

/// Creates the admin channel's rings: commands in (completion queue and
/// free buffer list) and completions out (source list and completion
/// queue). Returns `false` if the channel was already enabled.
pub fn chan_create() -> bool {
    let (ib, ob) = (&IB[0], &OB[0]);
    let (ibcq, dfl, obcq, osl) = (&ib.ibcq[CH], &ib.dfl[CH], &ob.obcq[CH], &ob.osl[CH]);
    if ibcq.cfg.is_set(IB_CQ_CFG::EN)
        || dfl.cfg0.is_set(IB_DFL_CFG0::EN)
        || obcq.cfg.is_set(OB_CQ_CFG::EN)
        || osl.cfg0.is_set(OB_OSL_CFG0::EN)
    {
        return false;
    }
    for i in 0..RING {
        let entry = gsram(ADMIN_IO_DFL_OFFSET) + i * ADMIN_IO_DFL_STRIDE;
        wr(entry, sqe_buf(i));
        wr(entry + 4, 0);
    }

    // Commands in.
    wr(gsram(ADMIN_IO_RX_PI_SHADOW_OFFSET), 0);
    ibcq.base_lo.set(gsram(ADMIN_IO_IBCQ_OFFSET));
    ibcq.base_hi.set(0);
    ibcq.pi_shdw_lo.set(gsram(ADMIN_IO_RX_PI_SHADOW_OFFSET));
    ibcq.pi_shdw_hi.set(0);
    ibcq.pi.set(0);
    ibcq.ci.set(0);
    ib.int0_en_set.set(1 << CH);
    ibcq.cfg.modify(
        IB_CQ_CFG::SIZE.val(RING_SIZE_CODE) + IB_CQ_CFG::IFC_SLCT.val(0) + IB_CQ_CFG::SHDW_EN::SET,
    );
    ibcq.cfg.modify(IB_CQ_CFG::EN::SET);

    dfl.cfg1.set(0);
    dfl.base_lo.set(gsram(ADMIN_IO_DFL_OFFSET));
    dfl.base_hi.set(0);
    dfl.status.set(1);
    dfl.pi.set(RING_MASK);
    dfl.ci.set(0);
    dfl.cfg0.modify(
        IB_DFL_CFG0::SIZE.val(RING_SIZE_CODE)
            + IB_DFL_CFG0::BFFR_LNGTH.val(ADMIN_IO_SQE_POOL_STRIDE >> 4),
    );
    dfl.cfg0.modify(IB_DFL_CFG0::EN::SET);

    // Completions out.
    wr(gsram(ADMIN_IO_TX_PI_SHADOW_OFFSET), 0);
    obcq.base_lo.set(gsram(ADMIN_IO_OBCQ_OFFSET));
    obcq.base_hi.set(0);
    obcq.pi_shdw_lo.set(gsram(ADMIN_IO_TX_PI_SHADOW_OFFSET));
    obcq.pi_shdw_hi.set(0);
    obcq.pi.set(0);
    obcq.ci.set(0);
    ob.int0_en_set.set(1 << CH);
    obcq.cfg.modify(
        OB_CQ_CFG::SIZE.val(RING_SIZE_CODE) + OB_CQ_CFG::IFC_SLCT.val(0) + OB_CQ_CFG::SHDW_EN::SET,
    );
    obcq.cfg.modify(OB_CQ_CFG::EN::SET);

    osl.base_lo.set(gsram(ADMIN_IO_OSL_OFFSET));
    osl.base_hi.set(0);
    osl.pi.set(0);
    osl.ci.set(0);
    osl.cfg0
        .modify(OB_OSL_CFG0::SIZE.val(RING_SIZE_CODE) + OB_OSL_CFG0::IFC_SLCT.val(0));
    osl.cfg0.modify(OB_OSL_CFG0::EN::SET);
    true
}

/// Whether the admin channel's rings are all enabled (they survive a
/// firmware-update reset).
pub fn chan_enabled() -> bool {
    let (ib, ob) = (&IB[0], &OB[0]);
    ib.ibcq[CH].cfg.is_set(IB_CQ_CFG::EN)
        && ib.dfl[CH].cfg0.is_set(IB_DFL_CFG0::EN)
        && ob.obcq[CH].cfg.is_set(OB_CQ_CFG::EN)
        && ob.osl[CH].cfg0.is_set(OB_OSL_CFG0::EN)
}

/// A command delivered on the admin channel.
#[derive(Clone, Copy)]
pub struct RxEntry {
    /// Buffer holding the 64-byte command.
    pub buf: u32,
    /// Device queue (controller id for admin queues).
    pub queue: u32,
    /// Interface of the source function.
    pub ifc: u32,
    /// The command was fetched successfully.
    pub ok: bool,
}

/// Takes the next delivered command, if any.
pub fn rx_pop() -> Option<RxEntry> {
    let ibcq = &IB[0].ibcq[CH];
    let pi = rd(gsram(ADMIN_IO_RX_PI_SHADOW_OFFSET)) & RING_MASK;
    let ci = ibcq.ci.get() & RING_MASK;
    if pi == ci {
        return None;
    }
    cortex_m::asm::dmb();
    let entry = gsram(ADMIN_IO_IBCQ_OFFSET) + ci * ADMIN_IO_IBCQ_STRIDE;
    let w2 = rd(entry + 8);
    let rx = RxEntry {
        buf: rd(entry),
        queue: (w2 >> 16) & 0xFF,
        ifc: w2 >> 24,
        ok: rd(entry + 12) & 1 << 31 != 0,
    };
    ibcq.ci.set((ci + 1) & RING_MASK);
    Some(rx)
}

/// Copies the command in buffer `buf`.
pub fn read_sqe(buf: u32) -> [u32; 16] {
    let mut sqe = [0u32; 16];
    for (i, w) in sqe.iter_mut().enumerate() {
        *w = rd(buf + 4 * i as u32);
    }
    sqe
}

/// Returns command buffer `buf` to the free list.
pub fn rx_release(buf: u32) {
    let dfl = &IB[0].dfl[CH];
    let next = (dfl.pi.get() + 1) & RING_MASK;
    let entry = gsram(ADMIN_IO_DFL_OFFSET) + next * ADMIN_IO_DFL_STRIDE;
    wr(entry, buf);
    wr(entry + 4, 0);
    cortex_m::asm::dmb();
    dfl.pi.set(next);
}

/// Writes completion `cqe` into buffer `buf` and queues it to device
/// completion queue `queue`, tagged `tag`. Returns `false` if the source
/// list is full.
pub fn tx_push(buf: u32, cqe: &[u32; 4], queue: u32, tag: u16) -> bool {
    let osl = &OB[0].osl[CH];
    let pi = osl.pi.get() & RING_MASK;
    let next = (pi + 1) & RING_MASK;
    if next == osl.ci.get() & RING_MASK {
        return false;
    }
    for (i, w) in cqe.iter().enumerate() {
        wr(buf + 4 * i as u32, *w);
    }
    let entry = gsram(ADMIN_IO_OSL_OFFSET) + pi * ADMIN_IO_OSL_STRIDE;
    wr(entry, buf);
    wr(entry + 4, 0);
    // Source queue, no credit returned by hardware, target queue, SoC
    // buffer.
    wr(entry + 8, (queue & 0xFF) | (queue & 0xFF) << 16);
    wr(entry + 12, u32::from(tag));
    cortex_m::asm::dmb();
    osl.pi.set(next);
    true
}

/// A posted completion.
#[derive(Clone, Copy)]
pub struct TxDone {
    /// The completion buffer that was posted.
    pub buf: u32,
    /// The tag it was posted with.
    pub tag: u16,
    /// 0x80 = posted.
    pub status: u8,
}

/// Takes the next posted-completion report, if any.
pub fn tx_pop() -> Option<TxDone> {
    let obcq = &OB[0].obcq[CH];
    let pi = rd(gsram(ADMIN_IO_TX_PI_SHADOW_OFFSET)) & RING_MASK;
    let ci = obcq.ci.get() & RING_MASK;
    if pi == ci {
        return None;
    }
    cortex_m::asm::dmb();
    let entry = gsram(ADMIN_IO_OBCQ_OFFSET) + ci * ADMIN_IO_OBCQ_STRIDE;
    let w3 = rd(entry + 12);
    let done = TxDone {
        buf: rd(entry),
        tag: w3 as u16,
        status: (w3 >> 24) as u8,
    };
    obcq.ci.set((ci + 1) & RING_MASK);
    Some(done)
}
