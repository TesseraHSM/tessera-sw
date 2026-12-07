// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Message channels to the HSM and the SP.
//!
//! | Channel | Rings (GSRAM) | Doorbells |
//! |---|---|---|
//! | Admin → HSM requests | `0x6100_7004..` | 30 → 31 |
//! | HSM → Admin requests | `0x6100_7EA4..` | 12 → 13 |
//! | Admin → SP requests | `0x6100_7114..` | 20 → 21 |
//! | SP → Admin requests | `0x6100_7334..` | 22 → 23 |
//! | SP → Admin stop-interface | `0x6100_7FB4..` | 8 → 9 |
//! | PCIe reset event to the HSM | — | 28 → 29 |
//!
//! Each requester has one request in flight at a time: an async mutex
//! serializes its users, and a reply is matched on opcode and tag. Rings
//! are re-polled periodically, so a lost doorbell only delays a message.
//! A late reply is discarded, but a DOE or firmware-update request to the
//! SP is remembered until its reply comes: the SP works in the request's
//! buffer until then.

use core::cell::Cell;

use embassy_futures::select::Either;
use embassy_futures::select::select;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Duration;
use embassy_time::Instant;
use embassy_time::Timer;
use tsra_fw_admin_pal_traits::*;
use tsra_fw_uno_admin_drivers_ipc::Ipc;
use tsra_fw_uno_admin_drivers_ipc::Msg;
use tsra_fw_uno_admin_drivers_ipc::Requester;
use tsra_fw_uno_admin_drivers_ipc::Responder;
use tsra_fw_uno_admin_drivers_ipc::Ring;
use tsra_fw_uno_reg_soc::io_gsram::*;

use crate::msg;

const fn gsram(offset: u32) -> u32 {
    IO_GSRAM_BASE + offset
}

/// Ring depth of every channel.
const DEPTH: u32 = 2;

/// An SP ring: `{CI, PI, slot[2]}` at `base`.
const fn sp_ring(base: u32) -> Ring {
    Ring::new(base + 8, base + 4, base, DEPTH)
}

/// How often a waiting task re-polls its rings without a doorbell.
const REPOLL: Duration = Duration::from_millis(100);

/// Doorbell: PCIe reset event to the HSM.
const DESC_RESET_EVENT: u8 = 28;
/// Doorbell: the HSM acknowledged the PCIe reset event.
const DESC_RESET_ACK: u8 = 29;

/// Values of the PCIe reset event.
const RESET_FLR: u32 = 0x524C_4650; // "PFLR"
const RESET_PERST: u32 = 0x5453_5250; // "PRST"

/// A requester with its lock and tag counter.
struct Client {
    chan: Requester,
    lock: Mutex<NoopRawMutex, ()>,
    tag: Cell<u8>,
}

impl Client {
    const fn new(chan: Requester) -> Self {
        Self {
            chan,
            lock: Mutex::new(()),
            tag: Cell::new(0),
        }
    }

    /// A new non-zero tag.
    fn next_tag(&self) -> u8 {
        let tag = match self.tag.get().wrapping_add(1) {
            0 => 1,
            t => t,
        };
        self.tag.set(tag);
        tag
    }
}

/// All message channels of the admin core.
pub struct Channels {
    pub ipc: Ipc,
    hsm: Client,
    hsm_srv: Responder,
    sp: Client,
    sp_srv: Responder,
    stop_if: Responder,
    reset_lock: Mutex<NoopRawMutex, ()>,
    /// Header of a DOE request to the SP that got no reply in time.
    sp_doe_late: Cell<Option<u32>>,
    /// Header of a firmware-update request to the SP that got no reply in
    /// time.
    sp_fw_late: Cell<Option<u32>>,
}

// SAFETY: single core; only thread-mode code (tasks and the run loop)
// uses the channels.
unsafe impl Sync for Channels {}

impl Channels {
    pub const fn new() -> Self {
        Self {
            ipc: Ipc::new(),
            hsm: Client::new(Requester {
                tx: Ring::new(
                    gsram(IPC_ADMIN_HSM_RX_RING_OFFSET),
                    gsram(IPC_ADMIN_HSM_RX_PI_OFFSET),
                    gsram(IPC_ADMIN_HSM_RX_CI_OFFSET),
                    DEPTH,
                ),
                rx: Ring::new(
                    gsram(IPC_ADMIN_HSM_TX_RING_OFFSET),
                    gsram(IPC_ADMIN_HSM_TX_PI_OFFSET),
                    gsram(IPC_ADMIN_HSM_TX_CI_OFFSET),
                    DEPTH,
                ),
                tx_desc: 30,
                rx_desc: 31,
            }),
            hsm_srv: Responder {
                rx: Ring::new(
                    gsram(IPC_HSM_ADMIN_TX_RING_OFFSET),
                    gsram(IPC_HSM_ADMIN_TX_PI_OFFSET),
                    gsram(IPC_HSM_ADMIN_TX_CI_OFFSET),
                    DEPTH,
                ),
                tx: Ring::new(
                    gsram(IPC_HSM_ADMIN_RX_RING_OFFSET),
                    gsram(IPC_HSM_ADMIN_RX_PI_OFFSET),
                    gsram(IPC_HSM_ADMIN_RX_CI_OFFSET),
                    DEPTH,
                ),
                rx_desc: 12,
                tx_desc: 13,
            },
            sp: Client::new(Requester {
                tx: sp_ring(gsram(IPC_ADMIN_HSP_REQ_OFFSET)),
                rx: sp_ring(gsram(IPC_HSP_ADMIN_RSP_OFFSET)),
                tx_desc: 20,
                rx_desc: 21,
            }),
            sp_srv: Responder {
                rx: sp_ring(gsram(IPC_HSP_ADMIN_REQ_OFFSET)),
                tx: sp_ring(gsram(IPC_ADMIN_HSP_RSP_OFFSET)),
                rx_desc: 22,
                tx_desc: 23,
            },
            stop_if: Responder {
                rx: sp_ring(gsram(IPC_HSP_ADMIN_STOPIF_REQ_OFFSET)),
                tx: sp_ring(gsram(IPC_ADMIN_HSP_STOPIF_RSP_OFFSET)),
                rx_desc: 8,
                tx_desc: 9,
            },
            reset_lock: Mutex::new(()),
            sp_doe_late: Cell::new(None),
            sp_fw_late: Cell::new(None),
        }
    }

    /// Clears stale doorbells and sets up the SP channels. The HSM
    /// channels are set up by [`Self::init_hsm`] during the boot handshake.
    pub fn init(&self) {
        self.ipc.init();
        self.sp.chan.init(&self.ipc);
        self.sp_srv.init(&self.ipc);
        self.stop_if.init(&self.ipc);
        self.ipc.enable(DESC_RESET_ACK);
    }

    /// Sets up the HSM channels (before the first message to the HSM).
    pub fn init_hsm(&self) {
        self.hsm.chan.init(&self.ipc);
        self.hsm_srv.init(&self.ipc);
    }

    /// Waits for a doorbell on `desc` or the re-poll period.
    async fn doorbell(&self, desc: u8) {
        let _ = select(self.ipc.wait(desc), Timer::after(REPOLL)).await;
    }

    /// Sends `request` on `client` and waits up to `timeout_ms` for its
    /// reply.
    ///
    /// # Errors
    /// - [`AdminError::NoResource`] if the request could not be sent.
    /// - [`AdminError::Timeout`] if it was sent but not answered.
    async fn request(&self, client: &Client, request: Msg, timeout_ms: u32) -> AdminResult<Msg> {
        let _guard = client.lock.lock().await;
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        self.exchange(client, request, deadline).await
    }

    /// Sends `request` on `client`, whose lock the caller holds, and waits
    /// until `deadline` for its reply. Errors as for [`Self::request`].
    async fn exchange(&self, client: &Client, request: Msg, deadline: Instant) -> AdminResult<Msg> {
        let header = request[0];
        // The peer may still hold an earlier request that timed out. Replies
        // left in the ring are discarded, but a late DOE or firmware-update
        // reply among them still frees its request's buffer.
        while !client
            .chan
            .send(&self.ipc, &request, |m| self.note_reply(m))
        {
            if Instant::now() >= deadline {
                return Err(AdminError::NoResource);
            }
            self.doorbell(client.chan.rx_desc).await;
        }
        loop {
            if let Some(reply) = client.chan.poll_reply(|m| {
                self.note_reply(m);
                msg::is_reply_to(m, header)
            }) {
                return Ok(reply);
            }
            if Instant::now() >= deadline {
                return Err(AdminError::Timeout);
            }
            let _ = select(
                self.ipc.wait(client.chan.rx_desc),
                Timer::at(deadline.min(Instant::now() + REPOLL)),
            )
            .await;
        }
    }

    /// Sends an HSM request built with a fresh tag and returns the reply.
    pub async fn hsm_request(
        &self,
        build: impl FnOnce(u8) -> Msg,
        timeout_ms: u32,
    ) -> AdminResult<Msg> {
        let request = build(self.hsm.next_tag());
        self.request(&self.hsm, request, timeout_ms).await
    }

    /// Sends an SP request built with a fresh tag and returns the reply.
    pub async fn sp_request(
        &self,
        build: impl FnOnce(u8) -> Msg,
        timeout_ms: u32,
    ) -> AdminResult<Msg> {
        let request = build(self.sp.next_tag());
        self.request(&self.sp, request, timeout_ms).await
    }

    /// Sends a DOE request to the SP (built with a fresh tag) and returns
    /// the reply. See [`Self::sp_buffer_request`].
    pub async fn sp_doe(&self, build: impl FnOnce(u8) -> Msg, timeout_ms: u32) -> AdminResult<Msg> {
        self.sp_buffer_request(build, timeout_ms, &self.sp_doe_late)
            .await
    }

    /// Sends a firmware-update request to the SP (built with a fresh tag)
    /// and returns the reply. See [`Self::sp_buffer_request`].
    pub async fn sp_fw(&self, build: impl FnOnce(u8) -> Msg, timeout_ms: u32) -> AdminResult<Msg> {
        self.sp_buffer_request(build, timeout_ms, &self.sp_fw_late)
            .await
    }

    /// Sends a request to the SP that works in a shared buffer, and returns
    /// the reply. The time limit also covers the wait for the channel, which
    /// a TDISP notification may hold for long: if the channel stays busy,
    /// the request is not sent ([`AdminError::NoResource`]). A request the
    /// SP did not answer is remembered in `late` until its reply comes: the
    /// SP may still be using the buffer.
    async fn sp_buffer_request(
        &self,
        build: impl FnOnce(u8) -> Msg,
        timeout_ms: u32,
        late: &Cell<Option<u32>>,
    ) -> AdminResult<Msg> {
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let Either::First(_guard) = select(self.sp.lock.lock(), Timer::at(deadline)).await else {
            return Err(AdminError::NoResource);
        };
        if Instant::now() >= deadline {
            return Err(AdminError::NoResource);
        }
        let request = build(self.sp.next_tag());
        let result = self.exchange(&self.sp, request, deadline).await;
        if let Err(AdminError::Timeout) = result {
            late.set(Some(request[0]));
        }
        result
    }

    /// Whether the SP has not yet answered a DOE request that timed out.
    pub fn sp_doe_pending(&self) -> bool {
        self.sp_late_pending(&self.sp_doe_late)
    }

    /// Whether the SP has not yet answered a firmware-update request that
    /// timed out.
    pub fn sp_fw_pending(&self) -> bool {
        self.sp_late_pending(&self.sp_fw_late)
    }

    /// Whether the late request recorded in `late` is still unanswered.
    fn sp_late_pending(&self, late: &Cell<Option<u32>>) -> bool {
        if late.get().is_none() {
            return false;
        }
        // With no request in flight, any reply in the ring is a late one.
        if let Ok(_guard) = self.sp.lock.try_lock() {
            self.sp.chan.poll_reply(|m| {
                self.note_reply(m);
                false
            });
        }
        late.get().is_some()
    }

    /// Notes a reply taken from a ring: the late reply to a DOE or
    /// firmware-update request frees that request's buffer.
    fn note_reply(&self, reply: &Msg) {
        for late in [&self.sp_doe_late, &self.sp_fw_late] {
            if late.get().is_some_and(|h| msg::is_reply_to(reply, h)) {
                late.set(None);
            }
        }
    }

    /// Reports a PCIe reset to the HSM and waits for its acknowledgement.
    pub async fn hsm_reset(&self, reason: ResetReason, timeout_ms: u32) -> AdminResult<()> {
        let _guard = self.reset_lock.lock().await;
        let value = match reason {
            ResetReason::Flr => RESET_FLR,
            ResetReason::Perst => RESET_PERST,
        };
        self.ipc.clear(DESC_RESET_ACK);
        self.ipc.ring(DESC_RESET_EVENT, value);
        match select(
            self.ipc.wait(DESC_RESET_ACK),
            Timer::after(Duration::from_millis(u64::from(timeout_ms))),
        )
        .await
        {
            Either::First(_) => Ok(()),
            Either::Second(()) => Err(AdminError::Timeout),
        }
    }

    /// Waits on for the HSM's acknowledgement of the PCIe reset event sent
    /// last (an acknowledgement that came meanwhile is latched).
    pub async fn hsm_reset_wait(&self, timeout_ms: u32) -> AdminResult<()> {
        let _guard = self.reset_lock.lock().await;
        match select(
            self.ipc.wait(DESC_RESET_ACK),
            Timer::after(Duration::from_millis(u64::from(timeout_ms))),
        )
        .await
        {
            Either::First(_) => Ok(()),
            Either::Second(()) => Err(AdminError::Timeout),
        }
    }

    /// Waits for the next request on `srv`.
    async fn next(&self, srv: &Responder) -> Msg {
        loop {
            if let Some(m) = srv.poll() {
                return m;
            }
            self.doorbell(srv.rx_desc).await;
        }
    }

    pub async fn hsm_next(&self) -> Msg {
        self.next(&self.hsm_srv).await
    }

    pub fn hsm_reply(&self, reply: &Msg) -> bool {
        self.hsm_srv.reply(&self.ipc, reply)
    }

    pub async fn sp_next(&self) -> Msg {
        self.next(&self.sp_srv).await
    }

    pub fn sp_reply(&self, reply: &Msg) -> bool {
        self.sp_srv.reply(&self.ipc, reply)
    }

    pub async fn stop_if_next(&self) -> Msg {
        self.next(&self.stop_if).await
    }

    pub fn stop_if_reply(&self, reply: &Msg) -> bool {
        self.stop_if.reply(&self.ipc, reply)
    }
}

impl Default for Channels {
    fn default() -> Self {
        Self::new()
    }
}
