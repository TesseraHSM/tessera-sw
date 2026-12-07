// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A fake admin platform for scenario tests.
//!
//! It models what the admin core sees of the device: controller registers,
//! the queue hardware (one admin command in flight per function, as the
//! queue credits enforce, and no fetching while the control path is
//! paused), host memory, the PCIe controller, the DOE mailbox and the HSM
//! and SP peers. Time is virtual: [`run`] polls the admin core's services
//! and a scenario together and advances the clock 1 ms per round.

#![allow(dead_code)]

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::future::Future;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

use embassy_futures::join::join3;
use embassy_futures::join::join5;
use embassy_futures::select::Either;
use embassy_futures::select::select;
use tsra_fw_admin_core::Admin;
use tsra_fw_admin_pal_traits::*;

/// Virtual time a scenario may take.
const BUDGET_MS: u64 = 300_000;

/// Admin command opcodes.
pub mod opc {
    pub const DELETE_SQ: u8 = 0x00;
    pub const CREATE_SQ: u8 = 0x01;
    pub const DELETE_CQ: u8 = 0x04;
    pub const CREATE_CQ: u8 = 0x05;
    pub const IDENTIFY: u8 = 0x06;
    pub const SET_FEATURES: u8 = 0x09;
    pub const GET_FEATURES: u8 = 0x0A;
    pub const SET_RES_CNT: u8 = 0xC3;
    pub const GET_RES_CNT: u8 = 0xC4;
    pub const VF_STOP: u8 = 0xC6;
    pub const VF_START: u8 = 0xC7;
    pub const VF_SAVE: u8 = 0xC8;
    pub const VF_RESTORE: u8 = 0xC9;
    pub const GET_LOG_PAGE: u8 = 0x02;
    pub const FW_COMMIT: u8 = 0x10;
    pub const FW_DOWNLOAD: u8 = 0x11;
    pub const FW_PREPARE: u8 = 0xC0;
    pub const FW_CAPS: u8 = 0xC1;
    pub const FW_STATUS: u8 = 0xC2;
}

/// The SP's answer to a firmware-update request: `Ok((status, dw0))`, or an
/// error (`Timeout`: the SP does not answer in time).
pub type FwPolicy = Box<dyn Fn(&FwUpdateRequest, &mut [u8]) -> AdminResult<(u32, u32)>>;

/// A function's controller registers.
#[derive(Clone, Copy, Default)]
pub struct Ctrl {
    pub en: bool,
    pub rdy: bool,
    pub cfs: bool,
    /// Register-set resets.
    pub resets: u32,
    pub asq: u64,
    pub acq: u64,
    pub asqs: u16,
    pub acqs: u16,
}

/// A submission queue in the queue hardware.
#[derive(Clone, Copy)]
pub struct Sq {
    pub pfn: u8,
    pub qid: u16,
    pub base: u64,
    pub size: u16,
    pub enabled: bool,
    /// Commands fetched whose credits have not returned.
    pub in_flight: u32,
    pub head: u16,
    pub tail: u16,
}

/// A completion queue in the queue hardware.
#[derive(Clone, Copy)]
pub struct Cq {
    pub pfn: u8,
    pub qid: u16,
    pub base: u64,
    pub size: u16,
    pub vector: Option<u16>,
    pub phase: bool,
    pub head: u16,
    pub tail: u16,
}

/// A device queue: (0 admin, 1 HSM, 2 fast-path even, 3 fast-path odd;
/// function or resource index).
pub type QKey = (u8, u8);

pub fn qkey(queue: QueueRef) -> QKey {
    match queue {
        QueueRef::Admin(f) => (0, f.raw()),
        QueueRef::Io { res, kind } => match kind {
            IoQueueKind::Hsm => (1, res),
            IoQueueKind::FpEven => (2, res),
            IoQueueKind::FpOdd => (3, res),
        },
    }
}

/// A request to the HSM.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HsmCall {
    /// Function and action: 0 disable, 1 enable, 2 migrate.
    Pfn(u8, u8),
    /// Function and resource mask.
    SetResource(u8, u128),
    /// Drain budget.
    Shutdown(u32),
    /// 0 PF FLR, 1 PERST#.
    Reset(u8),
}

/// A posted admin completion.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cqe {
    pub pfn: u8,
    pub cid: u16,
    pub dw0: u32,
    pub status: u16,
}

/// The fake platform. Tests read and drive its state directly.
pub struct Fake {
    pub now: Cell<u64>,
    pub reset: Cell<ResetType>,
    pub logs: RefCell<Vec<String>>,
    pub heartbeats: Cell<u32>,
    /// The persistent resource table (`None`: invalid).
    pub table: RefCell<Option<[ResEntry; NUM_RESOURCES]>>,
    /// Inbound fetching paused: (control path, fast path).
    pub paused: Cell<(bool, bool)>,
    /// Inbound engines' pause status, if not that of `paused` (an engine
    /// still finishing a fetch).
    pub inbound_status: Cell<Option<(bool, bool)>>,
    pub events_masked: Cell<bool>,
    pub ctrl: RefCell<[Ctrl; NUM_FUNCTIONS]>,
    pub ctrl_events: RefCell<CtrlEvents>,
    pub sqs: RefCell<BTreeMap<QKey, Sq>>,
    pub cqs: RefCell<BTreeMap<QKey, Cq>>,
    /// Functions MSI-X was enabled for, in order.
    pub msix: RefCell<Vec<u8>>,
    /// Submitted admin commands not fetched yet.
    pub cmds: RefCell<VecDeque<AdminCmd>>,
    /// Functions with an admin command fetched and not released.
    pub outstanding: RefCell<BTreeSet<u8>>,
    pub next_cid: Cell<u16>,
    pub cqes: RefCell<Vec<Cqe>>,
    pub released: Cell<u32>,
    pub host: RefCell<BTreeMap<u64, u8>>,
    /// Host DMA fails.
    pub dma_fail: Cell<bool>,
    /// Host DMA waits while this is set (the GDMA is busy).
    pub dma_hold: Cell<bool>,
    /// The queue controller refuses admin submission queues.
    pub admin_queue_fail: Cell<bool>,
    pub hsm_calls: RefCell<Vec<HsmCall>>,
    /// The HSM's reply status to a request (`None`: no reply).
    pub hsm_policy: RefCell<Box<dyn Fn(HsmCall) -> Option<u8>>>,
    /// How long the HSM takes to answer a request (ms).
    pub hsm_delay: Cell<u64>,
    /// VM launch GUIDs of the Set Resource requests, in order.
    pub guids: RefCell<Vec<[u8; 16]>>,
    /// The queue controller refuses to restore the IO queues with this id.
    pub restore_fail_qid: Cell<Option<u16>>,
    pub hsm_requests: RefCell<VecDeque<HsmRequest>>,
    /// Replies to HSM requests: (header, status).
    pub hsm_replies: RefCell<Vec<(u32, u8)>>,
    pub sp_requests: RefCell<VecDeque<SpRequest>>,
    pub sp_replies: RefCell<Vec<(u32, u8)>>,
    pub stop_if_requests: RefCell<VecDeque<StopIfRequest>>,
    pub stop_if_replies: RefCell<Vec<(u32, u8)>>,
    /// The SP's reply status to DOE requests.
    pub sp_doe_status: Cell<u8>,
    /// How long the SP takes to answer a DOE request.
    pub sp_doe_delay: Cell<u32>,
    /// The SP does not answer DOE requests in time.
    pub sp_doe_silent: Cell<bool>,
    /// A DOE request timed out and the SP has not answered it yet.
    pub sp_doe_late: Cell<bool>,
    /// The last PCIe reset reported to the HSM (0 PF FLR, 1 PERST#).
    pub last_reset: Cell<u8>,
    /// TDISP notifications: (source priority, functions, first register).
    pub tdisp: RefCell<Vec<(u8, u128, u32)>>,
    /// Time limits of the TDISP notifications, in order.
    pub tdisp_timeouts: RefCell<Vec<u32>>,
    pub pcie_events: RefCell<Option<PcieEvents>>,
    pub link: Cell<Option<LinkStatus>>,
    pub perst_ups: Cell<u32>,
    pub perst_downs: Cell<u32>,
    /// Link bring-up after PERST# fails.
    pub perst_up_fail: Cell<bool>,
    /// Functions whose FLR was completed, in order.
    pub flrs: RefCell<Vec<u8>>,
    pub doe_events: RefCell<VecDeque<DoeEvent>>,
    pub doe_calls: RefCell<Vec<&'static str>>,
    /// The firmware-update buffer shared with the SP.
    pub fw_buf: RefCell<Vec<u8>>,
    /// Firmware-update requests the SP got: (opcode, CDW10, CDW11, length).
    pub fw_requests: RefCell<Vec<(u8, u32, u32, u32)>>,
    /// The SP's answer to each firmware-update request.
    pub fw_policy: RefCell<FwPolicy>,
    /// How long the SP takes to answer a firmware-update request (ms).
    pub fw_delay: Cell<u64>,
    /// A firmware-update request timed out and the SP has not answered it.
    pub fw_late: Cell<bool>,
}

impl Fake {
    pub fn new() -> Self {
        Self {
            now: Cell::new(0),
            reset: Cell::new(ResetType::Por),
            logs: RefCell::new(Vec::new()),
            heartbeats: Cell::new(0),
            table: RefCell::new(None),
            paused: Cell::new((false, false)),
            inbound_status: Cell::new(None),
            events_masked: Cell::new(false),
            ctrl: RefCell::new([Ctrl::default(); NUM_FUNCTIONS]),
            ctrl_events: RefCell::new(CtrlEvents::default()),
            sqs: RefCell::new(BTreeMap::new()),
            cqs: RefCell::new(BTreeMap::new()),
            msix: RefCell::new(Vec::new()),
            cmds: RefCell::new(VecDeque::new()),
            outstanding: RefCell::new(BTreeSet::new()),
            next_cid: Cell::new(1),
            cqes: RefCell::new(Vec::new()),
            released: Cell::new(0),
            host: RefCell::new(BTreeMap::new()),
            dma_fail: Cell::new(false),
            dma_hold: Cell::new(false),
            admin_queue_fail: Cell::new(false),
            hsm_calls: RefCell::new(Vec::new()),
            hsm_policy: RefCell::new(Box::new(|_| Some(0))),
            hsm_delay: Cell::new(0),
            guids: RefCell::new(Vec::new()),
            restore_fail_qid: Cell::new(None),
            hsm_requests: RefCell::new(VecDeque::new()),
            hsm_replies: RefCell::new(Vec::new()),
            sp_requests: RefCell::new(VecDeque::new()),
            sp_replies: RefCell::new(Vec::new()),
            stop_if_requests: RefCell::new(VecDeque::new()),
            stop_if_replies: RefCell::new(Vec::new()),
            sp_doe_status: Cell::new(0),
            sp_doe_delay: Cell::new(0),
            sp_doe_silent: Cell::new(false),
            sp_doe_late: Cell::new(false),
            last_reset: Cell::new(0),
            tdisp: RefCell::new(Vec::new()),
            tdisp_timeouts: RefCell::new(Vec::new()),
            pcie_events: RefCell::new(None),
            link: Cell::new(None),
            perst_ups: Cell::new(0),
            perst_downs: Cell::new(0),
            perst_up_fail: Cell::new(false),
            flrs: RefCell::new(Vec::new()),
            doe_events: RefCell::new(VecDeque::new()),
            doe_calls: RefCell::new(Vec::new()),
            fw_buf: RefCell::new(vec![0; FW_UPDATE_BUF_SIZE]),
            fw_requests: RefCell::new(Vec::new()),
            fw_policy: RefCell::new(Box::new(|_, _| Ok((0, 0)))),
            fw_delay: Cell::new(0),
            fw_late: Cell::new(false),
        }
    }

    /// A fake whose PCIe link is up.
    pub fn link_up() -> Self {
        let fake = Self::new();
        fake.link.set(Some(LinkStatus { speed: 3, width: 4 }));
        fake
    }

    pub fn ctrl(&self, f: Pfn) -> Ctrl {
        self.ctrl.borrow()[f.index()]
    }

    pub fn has_log(&self, needle: &str) -> bool {
        self.logs.borrow().iter().any(|l| l.contains(needle))
    }

    /// Sets the HSM's reply status to each request (`None`: no reply).
    pub fn on_hsm(&self, policy: impl Fn(HsmCall) -> Option<u8> + 'static) {
        *self.hsm_policy.borrow_mut() = Box::new(policy);
    }

    pub fn hsm_called(&self, call: HsmCall) -> bool {
        self.hsm_calls.borrow().contains(&call)
    }

    pub fn last_hsm_call(&self) -> Option<HsmCall> {
        self.hsm_calls.borrow().last().copied()
    }

    /// The host programs 16-entry admin queues and sets `CC.EN`.
    pub fn host_enable(&self, f: Pfn) {
        {
            let mut ctrl = self.ctrl.borrow_mut();
            let c = &mut ctrl[f.index()];
            c.en = true;
            c.asq = 0x10_0000 + 0x1000 * u64::from(f.raw());
            c.acq = 0x20_0000 + 0x1000 * u64::from(f.raw());
            c.asqs = 15;
            c.acqs = 15;
        }
        self.ctrl_events.borrow_mut().en_changed.insert(f);
    }

    /// The host clears `CC.EN`.
    pub fn host_disable(&self, f: Pfn) {
        self.ctrl.borrow_mut()[f.index()].en = false;
        self.ctrl_events.borrow_mut().en_changed.insert(f);
    }

    /// The host resets the NVM subsystem through `f`.
    pub fn host_nssr(&self, f: Pfn) {
        self.ctrl_events.borrow_mut().nssr.insert(f);
    }

    /// Raises PCIe events.
    pub fn pcie(&self, update: impl FnOnce(&mut PcieEvents)) {
        update(self.pcie_events.borrow_mut().get_or_insert_default());
    }

    /// Submits an admin command; returns its command id.
    pub fn submit(&self, f: Pfn, opcode: u8, prp1: u64, cdw: [u32; 6]) -> u16 {
        let mut sqe = [0u32; 16];
        sqe[0] = u32::from(opcode);
        sqe[6] = prp1 as u32;
        sqe[7] = (prp1 >> 32) as u32;
        sqe[10..16].copy_from_slice(&cdw);
        self.submit_sqe(f, sqe)
    }

    /// Submits a whole submission queue entry (its command id is set);
    /// returns its command id.
    pub fn submit_sqe(&self, f: Pfn, mut sqe: [u32; 16]) -> u16 {
        let cid = self.next_cid.get();
        self.next_cid.set(cid.wrapping_add(1));
        sqe[0] = (sqe[0] & 0xFFFF) | u32::from(cid) << 16;
        self.cmds.borrow_mut().push_back(AdminCmd {
            pfn: f,
            sqe: AdminSqe(sqe),
            slot: 0,
        });
        cid
    }

    /// Sets the SP's answer to each firmware-update request.
    pub fn on_fw(
        &self,
        policy: impl Fn(&FwUpdateRequest, &mut [u8]) -> AdminResult<(u32, u32)> + 'static,
    ) {
        *self.fw_policy.borrow_mut() = Box::new(policy);
    }

    /// The opcodes of the firmware-update requests the SP got.
    pub fn fw_opcodes(&self) -> Vec<u8> {
        self.fw_requests.borrow().iter().map(|r| r.0).collect()
    }

    pub fn cqe(&self, f: Pfn, cid: u16) -> Option<Cqe> {
        self.cqes
            .borrow()
            .iter()
            .rev()
            .find(|c| c.pfn == f.raw() && c.cid == cid)
            .copied()
    }

    /// IO submission queue `qid` of `f`.
    pub fn find_sq(&self, f: Pfn, qid: u16) -> Option<(QKey, Sq)> {
        self.sqs
            .borrow()
            .iter()
            .find(|(k, q)| k.0 != 0 && q.pfn == f.raw() && q.qid == qid)
            .map(|(k, q)| (*k, *q))
    }

    /// IO completion queue `qid` of `f`.
    pub fn find_cq(&self, f: Pfn, qid: u16) -> Option<(QKey, Cq)> {
        self.cqs
            .borrow()
            .iter()
            .find(|(k, q)| k.0 != 0 && q.pfn == f.raw() && q.qid == qid)
            .map(|(k, q)| (*k, *q))
    }

    /// Updates IO submission queue `qid` of `f`.
    pub fn update_sq(&self, f: Pfn, qid: u16, update: impl FnOnce(&mut Sq)) {
        let (key, _) = self.find_sq(f, qid).expect("submission queue exists");
        update(self.sqs.borrow_mut().get_mut(&key).expect("queue"));
    }

    /// Updates IO completion queue `qid` of `f`.
    pub fn update_cq(&self, f: Pfn, qid: u16, update: impl FnOnce(&mut Cq)) {
        let (key, _) = self.find_cq(f, qid).expect("completion queue exists");
        update(self.cqs.borrow_mut().get_mut(&key).expect("queue"));
    }

    pub fn read_host(&self, addr: u64, len: usize) -> Vec<u8> {
        let host = self.host.borrow();
        (0..len as u64)
            .map(|i| host.get(&(addr + i)).copied().unwrap_or(0))
            .collect()
    }

    pub fn write_host(&self, addr: u64, data: &[u8]) {
        let mut host = self.host.borrow_mut();
        for (i, b) in data.iter().enumerate() {
            host.insert(addr + i as u64, *b);
        }
    }

    /// Takes the DOE mailbox calls made so far.
    pub fn take_doe_calls(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.doe_calls.borrow_mut())
    }

    async fn hsm(&self, call: HsmCall, timeout_ms: u32) -> AdminResult<IpcStatus> {
        self.hsm_calls.borrow_mut().push(call);
        let reply = (self.hsm_policy.borrow())(call);
        match reply {
            Some(status) => {
                let delay = self.hsm_delay.get();
                if delay != 0 {
                    idle(self, delay).await;
                }
                Ok(IpcStatus(status))
            }
            None => {
                self.sleep_ms(timeout_ms).await;
                Err(AdminError::Timeout)
            }
        }
    }
}

/// Waits until `cond` holds.
pub async fn until(mut cond: impl FnMut() -> bool) {
    poll_fn(|_| {
        if cond() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// Lets `ms` of virtual time pass.
pub async fn idle(fake: &Fake, ms: u64) {
    let deadline = fake.now.get() + ms;
    until(|| fake.now.get() >= deadline).await;
}

/// Submits an admin command and waits for its completion.
pub async fn exec(fake: &Fake, f: Pfn, opcode: u8, prp1: u64, cdw: [u32; 6]) -> Cqe {
    let cid = fake.submit(f, opcode, prp1, cdw);
    until(|| fake.cqe(f, cid).is_some()).await;
    fake.cqe(f, cid).expect("completion posted")
}

/// Enables `f`'s controller and waits until it is ready.
pub async fn enable(fake: &Fake, f: Pfn) {
    fake.host_enable(f);
    until(|| fake.ctrl(f).rdy).await;
}

/// The PF sets `target`'s resource count.
pub async fn set_res(fake: &Fake, target: Pfn, count: u32) -> Cqe {
    let guid = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444];
    let cdw = [
        u32::from(target.cntrl_id()),
        count,
        guid[0],
        guid[1],
        guid[2],
        guid[3],
    ];
    exec(fake, Pfn::PF, opc::SET_RES_CNT, 0, cdw).await
}

/// Host address of a queue.
pub fn queue_base(f: Pfn, qid: u16, sq: bool) -> u64 {
    0x1_0000_0000 + (u64::from(f.raw()) << 24) + (u64::from(qid) << 12) + u64::from(sq) * 0x800
}

/// Creates IO completion queue `qid` of `f` (interrupts on `vector`) and
/// its submission queue.
pub async fn create_pair(fake: &Fake, f: Pfn, qid: u16, vector: u16) {
    let cdw10 = u32::from(qid) | 15 << 16;
    let cq = [cdw10, 3 | u32::from(vector) << 16, 0, 0, 0, 0];
    let cqe = exec(fake, f, opc::CREATE_CQ, queue_base(f, qid, false), cq).await;
    assert_eq!(cqe.status, 0, "create CQ {qid}");
    let sq = [cdw10, 1 | u32::from(qid) << 16, 0, 0, 0, 0];
    let cqe = exec(fake, f, opc::CREATE_SQ, queue_base(f, qid, true), sq).await;
    assert_eq!(cqe.status, 0, "create SQ {qid}");
}

/// Every service of the admin core, as the firmware runs them.
async fn services(admin: &Admin<Fake>) {
    let cmds = join5(
        admin.run_cmd_dispatch(),
        admin.run_cmd_worker(),
        admin.run_cmd_worker(),
        admin.run_cmd_worker(),
        admin.run_cmd_worker(),
    );
    let events = join5(
        admin.run_ctrl(),
        admin.run_pcie(),
        admin.run_vflr(),
        admin.run_tdisp(),
        admin.run_doe(),
    );
    let peers = join5(
        admin.run_sp_requests(),
        admin.run_stop_interface(),
        admin.run_hsm_requests(),
        admin.run_heartbeat(),
        admin.run_telemetry(),
    );
    join3(cmds, events, peers).await;
}

/// Prints the admin core's log if the scenario fails.
struct LogOnPanic<'a>(&'a Fake);

impl Drop for LogOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Ok(logs) = self.0.logs.try_borrow() {
                for line in logs.iter() {
                    eprintln!("{line}");
                }
            }
        }
    }
}

/// Starts the admin core on `fake`, as the firmware does after boot.
pub fn start(fake: Fake) -> Admin<Fake> {
    let admin = Admin::new(fake);
    admin.start();
    admin
}

/// Runs `scenario` alongside the admin core's services, one virtual
/// millisecond per polling round.
pub fn run<T>(admin: &Admin<Fake>, scenario: impl Future<Output = T>) -> T {
    let fake = admin.pal();
    let _log = LogOnPanic(fake);
    let mut cx = Context::from_waker(Waker::noop());
    let mut both = pin!(select(services(admin), scenario));
    let deadline = fake.now.get() + BUDGET_MS;
    while fake.now.get() < deadline {
        if let Poll::Ready(Either::Second(out)) = both.as_mut().poll(&mut cx) {
            return out;
        }
        fake.now.set(fake.now.get() + 1);
    }
    panic!("scenario did not finish in {BUDGET_MS} ms");
}

impl AdminPlatform for Fake {
    fn now_ms(&self) -> u64 {
        self.now.get()
    }

    async fn sleep_ms(&self, ms: u32) {
        let deadline = self.now.get() + u64::from(ms);
        until(|| self.now.get() >= deadline).await;
    }

    fn log(&self, level: LogLevel, msg: &'static str, args: &[u32]) {
        let level = match level {
            LogLevel::Error => "ERROR",
            LogLevel::Warn => "WARN",
            LogLevel::Info => "INFO",
        };
        let args: Vec<String> = args.iter().map(|a| format!("{a:#x}")).collect();
        let line = format!("[{} {level}] {msg} {}", self.now.get(), args.join(" "));
        self.logs.borrow_mut().push(line);
    }

    fn heartbeat(&self) {
        self.heartbeats.set(self.heartbeats.get() + 1);
    }

    fn reset_type(&self) -> ResetType {
        self.reset.get()
    }

    fn identity(&self) -> Identity {
        let mut fw_version = [b' '; 32];
        fw_version[..7].copy_from_slice(b"1.2.3.4");
        Identity {
            fw_version,
            soc_id: [b'S'; 32],
            svn: [7, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    fn res_table_load(&self, table: &mut [ResEntry; NUM_RESOURCES]) -> bool {
        match *self.table.borrow() {
            Some(t) => {
                *table = t;
                true
            }
            None => false,
        }
    }

    fn res_table_store(&self, table: &[ResEntry; NUM_RESOURCES]) {
        *self.table.borrow_mut() = Some(*table);
    }

    fn set_inbound_paused(&self, control: bool, fast: bool) {
        self.paused.set((control, fast));
    }

    fn inbound_paused(&self) -> (bool, bool) {
        self.inbound_status.get().unwrap_or(self.paused.get())
    }

    fn set_ctrl_events_masked(&self, masked: bool) {
        self.events_masked.set(masked);
    }

    fn fips_error(&self) -> ! {
        panic!("FIPS error state, paused {:?}", self.paused.get());
    }

    fn trigger_crash(&self, kind: u32) -> ! {
        panic!("crash requested: {kind}");
    }
}

impl AdminIo for Fake {
    async fn recv_cmd(&self) -> AdminCmd {
        poll_fn(|_| {
            if self.paused.get().0 {
                return Poll::Pending;
            }
            let mut cmds = self.cmds.borrow_mut();
            let mut outstanding = self.outstanding.borrow_mut();
            let Some(i) = cmds
                .iter()
                .position(|c| !outstanding.contains(&c.pfn.raw()))
            else {
                return Poll::Pending;
            };
            let cmd = cmds.remove(i).expect("command");
            outstanding.insert(cmd.pfn.raw());
            Poll::Ready(cmd)
        })
        .await
    }

    async fn post_cqe(&self, cmd: &AdminCmd, completion: AdminCompletion) -> AdminResult<()> {
        self.cqes.borrow_mut().push(Cqe {
            pfn: cmd.pfn.raw(),
            cid: cmd.sqe.cid(),
            dw0: completion.dw0,
            status: completion.status.0,
        });
        Ok(())
    }

    fn release_cmd(&self, cmd: AdminCmd) {
        self.outstanding.borrow_mut().remove(&cmd.pfn.raw());
        self.released.set(self.released.get() + 1);
    }
}

impl AdminDma for Fake {
    async fn dma_to_host(&self, _pfn: Pfn, host_addr: u64, data: &[u8]) -> AdminResult<()> {
        until(|| !self.dma_hold.get()).await;
        if self.dma_fail.get() {
            return Err(AdminError::Dma);
        }
        self.write_host(host_addr, data);
        Ok(())
    }

    async fn dma_from_host(&self, _pfn: Pfn, host_addr: u64, data: &mut [u8]) -> AdminResult<()> {
        until(|| !self.dma_hold.get()).await;
        if self.dma_fail.get() {
            return Err(AdminError::Dma);
        }
        data.copy_from_slice(&self.read_host(host_addr, data.len()));
        Ok(())
    }

    async fn dma_from_host_to_fw(&self, _pfn: Pfn, host_addr: u64, len: usize) -> AdminResult<()> {
        until(|| !self.dma_hold.get()).await;
        if self.dma_fail.get() {
            return Err(AdminError::Dma);
        }
        let data = self.read_host(host_addr, len);
        self.fw_buf.borrow_mut()[..len].copy_from_slice(&data);
        Ok(())
    }

    async fn dma_fw_to_host(&self, _pfn: Pfn, host_addr: u64, len: usize) -> AdminResult<()> {
        until(|| !self.dma_hold.get()).await;
        if self.dma_fail.get() {
            return Err(AdminError::Dma);
        }
        let data = self.fw_buf.borrow()[..len].to_vec();
        self.write_host(host_addr, &data);
        Ok(())
    }
}

impl AdminCtrl for Fake {
    fn ctrl_init(&self, _full: bool) {}

    async fn ctrl_events(&self) -> CtrlEvents {
        poll_fn(|_| {
            if self.events_masked.get() {
                return Poll::Pending;
            }
            let mut events = self.ctrl_events.borrow_mut();
            if events.en_changed.is_empty() && events.nssr.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(std::mem::take(&mut *events))
            }
        })
        .await
    }

    fn ctrl_state(&self, pfn: Pfn) -> CtrlState {
        let c = self.ctrl(pfn);
        CtrlState {
            enabled: c.en,
            ready: c.rdy,
        }
    }

    fn set_ready(&self, pfn: Pfn, ready: bool) {
        let mut ctrl = self.ctrl.borrow_mut();
        ctrl[pfn.index()].rdy = ready;
        ctrl[pfn.index()].cfs = false;
    }

    fn set_fatal(&self, pfn: Pfn) {
        self.ctrl.borrow_mut()[pfn.index()].cfs = true;
    }

    fn set_enable(&self, pfn: Pfn, enable: bool) {
        self.ctrl.borrow_mut()[pfn.index()].en = enable;
    }

    fn reset_ctrl(&self, pfn: Pfn) {
        let mut ctrl = self.ctrl.borrow_mut();
        let resets = ctrl[pfn.index()].resets + 1;
        ctrl[pfn.index()] = Ctrl {
            resets,
            ..Ctrl::default()
        };
    }

    fn admin_queue_attrs(&self, pfn: Pfn) -> AdminQueueAttrs {
        let c = self.ctrl(pfn);
        AdminQueueAttrs {
            asq: c.asq,
            acq: c.acq,
            asqs: c.asqs,
            acqs: c.acqs,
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
        let cq = Cq {
            pfn: pfn.raw(),
            qid: host_qid,
            base,
            size,
            vector,
            phase: true,
            head: 0,
            tail: 0,
        };
        self.cqs.borrow_mut().insert(qkey(queue), cq);
        Ok(())
    }

    fn create_sq(
        &self,
        pfn: Pfn,
        queue: QueueRef,
        host_qid: u16,
        base: u64,
        size: u16,
    ) -> AdminResult<()> {
        if matches!(queue, QueueRef::Admin(_)) && self.admin_queue_fail.get() {
            return Err(AdminError::Hardware);
        }
        let sq = Sq {
            pfn: pfn.raw(),
            qid: host_qid,
            base,
            size,
            enabled: true,
            in_flight: 0,
            head: 0,
            tail: 0,
        };
        self.sqs.borrow_mut().insert(qkey(queue), sq);
        Ok(())
    }

    fn delete_cq(&self, queue: QueueRef) {
        self.cqs.borrow_mut().remove(&qkey(queue));
    }

    fn delete_sq(&self, queue: QueueRef) {
        self.sqs.borrow_mut().remove(&qkey(queue));
    }

    fn set_sq_enabled(&self, queue: QueueRef, enabled: bool) {
        if let Some(sq) = self.sqs.borrow_mut().get_mut(&qkey(queue)) {
            sq.enabled = enabled;
        }
    }

    fn sq_drained(&self, queue: QueueRef) -> bool {
        self.sqs
            .borrow()
            .get(&qkey(queue))
            .is_none_or(|sq| sq.in_flight == 0)
    }

    fn msix_enable(&self, pfn: Pfn) {
        self.msix.borrow_mut().push(pfn.raw());
    }

    fn lm_save_ctrl(&self, pfn: Pfn) -> LmCtrlRegs {
        let c = self.ctrl(pfn);
        LmCtrlRegs {
            aqa: u32::from(c.asqs) | u32::from(c.acqs) << 16,
            asq_lo: c.asq as u32,
            asq_hi: (c.asq >> 32) as u32,
            acq_lo: c.acq as u32,
            acq_hi: (c.acq >> 32) as u32,
            ..LmCtrlRegs::default()
        }
    }

    fn lm_save_sq(&self, queue: QueueRef, host_qid: u16) -> LmSqInfo {
        let sq = self.sqs.borrow()[&qkey(queue)];
        LmSqInfo {
            id: host_qid,
            len: sq.size,
            cq_id: host_qid,
            addr: sq.base,
            head: sq.head,
            tail: sq.tail,
        }
    }

    fn lm_save_cq(&self, queue: QueueRef, host_qid: u16) -> LmCqInfo {
        let cq = self.cqs.borrow()[&qkey(queue)];
        LmCqInfo {
            id: host_qid,
            len: cq.size,
            addr: cq.base,
            ien: cq.vector.is_some(),
            phase: cq.phase,
            iv: cq.vector.unwrap_or(0),
            head: cq.head,
            tail: cq.tail,
        }
    }

    fn lm_restore_ctrl(&self, pfn: Pfn, regs: &LmCtrlRegs) {
        let mut ctrl = self.ctrl.borrow_mut();
        let c = &mut ctrl[pfn.index()];
        c.asq = u64::from(regs.asq_lo) | u64::from(regs.asq_hi) << 32;
        c.acq = u64::from(regs.acq_lo) | u64::from(regs.acq_hi) << 32;
        c.asqs = (regs.aqa & 0xFFF) as u16;
        c.acqs = ((regs.aqa >> 16) & 0xFFF) as u16;
    }

    fn lm_restore_cq(&self, pfn: Pfn, queue: QueueRef, info: &LmCqInfo) -> AdminResult<()> {
        if self.restore_fail_qid.get() == Some(info.id) {
            return Err(AdminError::Hardware);
        }
        let cq = Cq {
            pfn: pfn.raw(),
            qid: info.id,
            base: info.addr,
            size: info.len,
            vector: info.ien.then_some(info.iv),
            phase: info.phase,
            head: info.head,
            tail: info.tail,
        };
        self.cqs.borrow_mut().insert(qkey(queue), cq);
        Ok(())
    }

    fn lm_restore_sq(&self, pfn: Pfn, queue: QueueRef, info: &LmSqInfo) -> AdminResult<()> {
        if self.restore_fail_qid.get() == Some(info.id) {
            return Err(AdminError::Hardware);
        }
        let sq = Sq {
            pfn: pfn.raw(),
            qid: info.id,
            base: info.addr,
            size: info.len,
            enabled: false,
            in_flight: 0,
            head: info.head,
            tail: info.tail,
        };
        self.sqs.borrow_mut().insert(qkey(queue), sq);
        Ok(())
    }
}

impl AdminPcie for Fake {
    async fn pcie_events(&self) -> PcieEvents {
        poll_fn(|_| match self.pcie_events.borrow_mut().take() {
            Some(events) => Poll::Ready(events),
            None => Poll::Pending,
        })
        .await
    }

    async fn perst_up(&self) -> AdminResult<()> {
        self.perst_ups.set(self.perst_ups.get() + 1);
        if self.perst_up_fail.get() {
            return Err(AdminError::Hardware);
        }
        self.link.set(Some(LinkStatus { speed: 3, width: 4 }));
        Ok(())
    }

    fn perst_down(&self) {
        self.perst_downs.set(self.perst_downs.get() + 1);
        self.link.set(None);
    }

    async fn complete_flr(&self, pfn: Pfn) -> AdminResult<()> {
        self.flrs.borrow_mut().push(pfn.raw());
        Ok(())
    }

    fn pcie_reset_pending(&self) -> bool {
        self.pcie_events
            .borrow()
            .is_some_and(|e| e.perst_down || e.perst_up || e.flr || e.vflr != 0)
    }

    fn link_status(&self) -> Option<LinkStatus> {
        self.link.get()
    }
}

impl AdminDoe for Fake {
    async fn doe_event(&self) -> DoeEvent {
        poll_fn(|_| match self.doe_events.borrow_mut().pop_front() {
            Some(event) => Poll::Ready(event),
            None => Poll::Pending,
        })
        .await
    }

    fn doe_abort_pending(&self) -> bool {
        self.doe_events.borrow().contains(&DoeEvent::Abort)
    }

    fn doe_discard_events(&self) {
        self.doe_events.borrow_mut().clear();
        self.doe_calls.borrow_mut().push("discard");
    }

    fn doe_recv(&self) -> AdminResult<()> {
        self.doe_calls.borrow_mut().push("recv");
        Ok(())
    }

    fn doe_end_recv(&self) -> AdminResult<()> {
        self.doe_calls.borrow_mut().push("end_recv");
        Ok(())
    }

    fn doe_send(&self) -> AdminResult<()> {
        self.doe_calls.borrow_mut().push("send");
        Ok(())
    }

    fn doe_end_send(&self) {
        self.doe_calls.borrow_mut().push("end_send");
    }

    fn doe_abort(&self) {
        self.doe_calls.borrow_mut().push("abort");
    }

    fn doe_reset(&self) {
        self.doe_calls.borrow_mut().push("reset");
    }

    fn doe_set_busy(&self, busy: bool) {
        let call = if busy { "busy" } else { "ready" };
        self.doe_calls.borrow_mut().push(call);
    }

    fn doe_set_error(&self) {
        self.doe_calls.borrow_mut().push("error");
    }
}

impl AdminHsm for Fake {
    async fn hsm_pfn_action(
        &self,
        pfn: Pfn,
        action: PfnAction,
        timeout_ms: u32,
    ) -> AdminResult<IpcStatus> {
        let action = match action {
            PfnAction::Disable => 0,
            PfnAction::Enable => 1,
            PfnAction::Migrate => 2,
        };
        self.hsm(HsmCall::Pfn(pfn.raw(), action), timeout_ms).await
    }

    async fn hsm_set_resource(
        &self,
        pfn: Pfn,
        mask: u128,
        guid: &[u8; 16],
        timeout_ms: u32,
    ) -> AdminResult<IpcStatus> {
        self.guids.borrow_mut().push(*guid);
        self.hsm(HsmCall::SetResource(pfn.raw(), mask), timeout_ms)
            .await
    }

    async fn hsm_shutdown(&self, drain_ms: u32, timeout_ms: u32) -> AdminResult<IpcStatus> {
        self.hsm(HsmCall::Shutdown(drain_ms), timeout_ms).await
    }

    async fn hsm_reset(&self, reason: ResetReason, timeout_ms: u32) -> AdminResult<()> {
        let reason = match reason {
            ResetReason::Flr => 0,
            ResetReason::Perst => 1,
        };
        self.last_reset.set(reason);
        self.hsm(HsmCall::Reset(reason), timeout_ms)
            .await
            .map(|_| ())
    }

    async fn hsm_reset_wait(&self, timeout_ms: u32) -> AdminResult<()> {
        // Asks the policy again without recording a new request.
        let call = HsmCall::Reset(self.last_reset.get());
        if (self.hsm_policy.borrow())(call).is_some() {
            return Ok(());
        }
        self.sleep_ms(timeout_ms).await;
        Err(AdminError::Timeout)
    }

    async fn hsm_request(&self) -> HsmRequest {
        poll_fn(|_| match self.hsm_requests.borrow_mut().pop_front() {
            Some(request) => Poll::Ready(request),
            None => Poll::Pending,
        })
        .await
    }

    fn hsm_reply(&self, request: &HsmRequest, status: IpcStatus) {
        self.hsm_replies
            .borrow_mut()
            .push((request.header, status.0));
    }
}

impl AdminSp for Fake {
    async fn sp_request(&self) -> SpRequest {
        poll_fn(|_| match self.sp_requests.borrow_mut().pop_front() {
            Some(request) => Poll::Ready(request),
            None => Poll::Pending,
        })
        .await
    }

    fn sp_reply(&self, request: &SpRequest, status: IpcStatus) {
        self.sp_replies
            .borrow_mut()
            .push((request.header, status.0));
    }

    async fn sp_stop_if_request(&self) -> StopIfRequest {
        poll_fn(|_| match self.stop_if_requests.borrow_mut().pop_front() {
            Some(request) => Poll::Ready(request),
            None => Poll::Pending,
        })
        .await
    }

    fn sp_stop_if_reply(&self, request: &StopIfRequest, status: IpcStatus) {
        self.stop_if_replies
            .borrow_mut()
            .push((request.header, status.0));
    }

    async fn sp_doe(&self, timeout_ms: u32) -> AdminResult<IpcStatus> {
        self.doe_calls.borrow_mut().push("sp");
        if self.sp_doe_silent.get() {
            self.sleep_ms(timeout_ms).await;
            self.sp_doe_late.set(true);
            return Err(AdminError::Timeout);
        }
        self.sleep_ms(self.sp_doe_delay.get()).await;
        Ok(IpcStatus(self.sp_doe_status.get()))
    }

    fn sp_doe_pending(&self) -> bool {
        self.sp_doe_late.get()
    }

    async fn sp_tdisp(&self, notify: &TdispNotify, timeout_ms: u32) -> AdminResult<IpcStatus> {
        self.tdisp_timeouts.borrow_mut().push(timeout_ms);
        let source = match notify.source {
            TdispSource::Tdisp => 0,
            TdispSource::Ide => 1,
            TdispSource::Flr => 2,
            TdispSource::PerstUp => 3,
            TdispSource::PerstDown => 4,
        };
        self.tdisp
            .borrow_mut()
            .push((source, notify.fns.bits(), notify.regs[0]));
        Ok(IpcStatus::SUCCESS)
    }

    async fn sp_fw_update(
        &self,
        request: &FwUpdateRequest,
        timeout_ms: u32,
    ) -> AdminResult<FwUpdateReply> {
        self.fw_requests.borrow_mut().push((
            request.opcode,
            request.cdw10,
            request.cdw11,
            request.len,
        ));
        let answer = (self.fw_policy.borrow())(request, &mut self.fw_buf.borrow_mut()[..]);
        match answer {
            Ok((status, dw0)) => {
                let delay = self.fw_delay.get();
                if delay != 0 {
                    idle(self, delay).await;
                }
                Ok(FwUpdateReply { status, dw0 })
            }
            Err(AdminError::Timeout) => {
                self.sleep_ms(timeout_ms).await;
                self.fw_late.set(true);
                Err(AdminError::Timeout)
            }
            Err(e) => Err(e),
        }
    }

    fn sp_fw_update_pending(&self) -> bool {
        self.fw_late.get()
    }
}

impl AdminPal for Fake {
    fn init(&self) {}

    async fn boot(&self) {}
}
