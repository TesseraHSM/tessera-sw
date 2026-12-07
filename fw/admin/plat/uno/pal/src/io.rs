// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin queue IO (channel 2 of IO controller 0) and host DMA (GDMA
//! channel 0).
//!
//! A function has one admin command in flight: its admin submission queue
//! has one credit, returned with the command's buffer once the command's
//! completion was posted. Every creation and deletion of a function's admin
//! submission queue starts a new generation of it. Before a generation
//! changes, the entries the hardware delivered so far are taken off the
//! receive ring with the generation they were fetched under, so a command
//! fetched from a queue deleted since is dropped: it neither runs, nor
//! completes into or credits the queue created in its place (which starts
//! with a full credit).
//!
//! Host DMA goes through one bounce buffer, one copy at a time. A copy
//! returns only once the GDMA finished it: a copy the GDMA does not finish
//! within [`COPY_TIMEOUT`] means it is stuck, and the core stops (the GDMA
//! is reset, which ends the copy), so that no copy can land in host memory
//! after its function was torn down. A copy whose future was dropped still
//! holds the bounce buffer; the next copy waits for it first. Firmware-update
//! data moves between host memory and the firmware-update buffer ([`FW_BUF`])
//! directly, by the same rules.

use core::cell::Cell;
use core::future::poll_fn;
use core::task::Poll;
use core::task::Waker;

use embassy_futures::select::Either;
use embassy_futures::select::select;
use embassy_futures::yield_now;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Duration;
use embassy_time::Instant;
use embassy_time::Timer;
use embassy_time::with_timeout;
use tsra_fw_admin_pal_traits::*;
use tsra_fw_uno_admin_drivers_gdma as gdma;
use tsra_fw_uno_admin_drivers_log::LOG;
use tsra_fw_uno_admin_drivers_log::Level;
use tsra_fw_uno_admin_drivers_ucd as ucd;
use tsra_fw_uno_admin_drivers_ucd::DevQueue;
use tsra_fw_uno_reg_soc::io_gsram::ADMIN_DMA_BUF_OFFSET;
use tsra_fw_uno_reg_soc::io_gsram::ADMIN_DMA_BUF_SIZE;
use tsra_fw_uno_reg_soc::io_gsram::IO_GSRAM_BASE;

use crate::event::Pending;

/// Completion buffers in use at once (one per command worker at most).
const TX_SLOTS: usize = 16;

/// Completion slot states.
const TX_FREE: u16 = 0;
const TX_POSTED: u16 = 1;
const TX_ABANDONED: u16 = 2;
/// Done; the low byte is the hardware status.
const TX_DONE: u16 = 0x100;

/// Hardware status of a posted completion.
const TX_STATUS_POSTED: u8 = 0x80;

/// Longest wait for the hardware to post a completion.
const HW_TIMEOUT: Duration = Duration::from_millis(1000);

/// Longest the GDMA may take to finish a copy.
const COPY_TIMEOUT: Duration = Duration::from_millis(2000);

/// How often a waiting task re-polls hardware rings without an interrupt.
const REPOLL: Duration = Duration::from_millis(100);

/// Bounce buffer of host DMA in shared SRAM.
const DMA_BUF: u32 = IO_GSRAM_BASE + ADMIN_DMA_BUF_OFFSET;
/// Largest copy (one host page).
const DMA_CHUNK: usize = 4096;

/// Delivered entries the capture ring holds: one per command buffer.
const CAPTURE: usize = ucd::RING as usize;

/// Firmware-update buffer the SP reads and fills: the page after the bounce
/// buffer. Host DMA reaches it, and it is in the window where the SP takes
/// the buffer of a Firmware Update (`0x6101_AC58..0x6101_FC58`).
pub const FW_BUF: u32 = DMA_BUF + DMA_CHUNK as u32;
const _: () = assert!(DMA_CHUNK + FW_UPDATE_BUF_SIZE <= ADMIN_DMA_BUF_SIZE as usize);

/// Interface (memory location) of a function's host memory.
pub fn host_ifc(f: Pfn) -> u32 {
    if f.is_pf() {
        0x10
    } else {
        0x20 + u32::from(f.raw())
    }
}

/// The function with host interface `ifc`.
fn pfn_of_ifc(ifc: u32) -> Option<Pfn> {
    match ifc {
        0x10 => Some(Pfn::PF),
        0x20..=0x5F => Pfn::vf((ifc - 0x20) as u8),
        _ => None,
    }
}

/// Device queue of `f`'s admin queues.
pub fn admin_dev(f: Pfn) -> DevQueue {
    DevQueue {
        group: 0,
        dev: usize::from(f.cntrl_id()),
    }
}

pub struct QueueIo {
    /// Set when commands may have arrived.
    rx: Pending<bool>,
    tx: [Cell<u16>; TX_SLOTS],
    tx_wakers: [Cell<Option<Waker>>; TX_SLOTS],
    /// Generation of each function's admin submission queue.
    sq_gen: [Cell<u8>; NUM_FUNCTIONS],
    /// Delivered entries taken off the receive ring before a generation
    /// changed, each with the generation it was fetched under: `cap_len`
    /// entries in order from `cap_head`.
    captured: [Cell<Option<(ucd::RxEntry, u8)>>; CAPTURE],
    cap_head: Cell<usize>,
    cap_len: Cell<usize>,
    dma_lock: Mutex<NoopRawMutex, ()>,
    dma_tag: Cell<u16>,
    dma_done: Pending<Option<(u16, bool)>>,
    /// Tag of the submitted copy whose completion was not seen yet: the
    /// bounce buffer is not free while it is set.
    dma_in_flight: Cell<Option<u16>>,
}

impl QueueIo {
    pub const fn new() -> Self {
        Self {
            rx: Pending::new(false),
            tx: [const { Cell::new(TX_FREE) }; TX_SLOTS],
            tx_wakers: [const { Cell::new(None) }; TX_SLOTS],
            sq_gen: [const { Cell::new(0) }; NUM_FUNCTIONS],
            captured: [const { Cell::new(None) }; CAPTURE],
            cap_head: Cell::new(0),
            cap_len: Cell::new(0),
            dma_lock: Mutex::new(()),
            dma_tag: Cell::new(0),
            dma_done: Pending::new(None),
            dma_in_flight: Cell::new(None),
        }
    }

    /// A new generation of `f`'s admin submission queue (created or
    /// deleted). The entries delivered so far keep the generation they were
    /// fetched under.
    pub fn bump_gen(&self, f: Pfn) {
        self.capture();
        let generation = &self.sq_gen[f.index()];
        generation.set(generation.get().wrapping_add(1));
    }

    /// The generation of the admin submission queue of controller `queue`
    /// now.
    fn generation_of(&self, queue: u32) -> u8 {
        Pfn::from_cntrl_id(queue).map_or(0, |f| self.sq_gen[f.index()].get())
    }

    /// Takes every entry delivered so far off the receive ring, with the
    /// generation of its admin submission queue.
    fn capture(&self) {
        while self.cap_len.get() < CAPTURE {
            let Some(rx) = ucd::rx_pop() else {
                break;
            };
            let i = (self.cap_head.get() + self.cap_len.get()) % CAPTURE;
            self.captured[i].set(Some((rx, self.generation_of(rx.queue))));
            self.cap_len.set(self.cap_len.get() + 1);
        }
    }

    /// The next delivered entry with the generation it was fetched under:
    /// the captured entries first, in order.
    fn next_rx(&self) -> Option<(ucd::RxEntry, u8)> {
        if self.cap_len.get() == 0 {
            return ucd::rx_pop().map(|rx| (rx, self.generation_of(rx.queue)));
        }
        let i = self.cap_head.get();
        self.cap_head.set((i + 1) % CAPTURE);
        self.cap_len.set(self.cap_len.get() - 1);
        self.captured[i].take()
    }

    // -- Run loop -------------------------------------------------------

    /// Commands arrived.
    pub fn on_rx(&self) {
        self.rx.update(|v| *v = true);
    }

    /// Completions were posted.
    pub fn on_tx(&self) {
        while let Some(done) = ucd::tx_pop() {
            let slot = ucd::cqe_index(done.buf).map(|i| i as usize);
            match slot.and_then(|i| Some((self.tx.get(i)?, self.tx_wakers.get(i)?))) {
                Some((state, _)) if state.get() == TX_ABANDONED => state.set(TX_FREE),
                Some((state, waker)) if state.get() == TX_POSTED => {
                    state.set(TX_DONE | u16::from(done.status));
                    if let Some(w) = waker.take() {
                        w.wake();
                    }
                }
                _ => LOG.log(Level::Warn, 0, "io: stray completion report", &[done.buf]),
            }
        }
    }

    /// Copies finished.
    pub fn on_dma(&self) {
        while let Some(done) = gdma::poll() {
            self.dma_done.update(|v| *v = Some(done));
        }
    }

    // -- Commands --------------------------------------------------------

    /// Turns a delivered entry, fetched under admin queue generation
    /// `generation`, into a command, or releases it.
    fn accept(&self, rx: ucd::RxEntry, generation: u8) -> Option<AdminCmd> {
        let Some(slot) = ucd::sqe_index(rx.buf) else {
            LOG.log(Level::Error, 0, "io: command in unknown buffer", &[rx.buf]);
            return None;
        };
        let source = Pfn::from_cntrl_id(rx.queue);
        // An entry of an admin queue deleted since has no queue to complete
        // into, and its credit went with the queue.
        let current = source.is_some_and(|f| self.sq_gen[f.index()].get() == generation);
        match pfn_of_ifc(rx.ifc) {
            Some(f) if rx.ok && source == Some(f) && current => Some(AdminCmd {
                pfn: f,
                sqe: AdminSqe(ucd::read_sqe(rx.buf)),
                slot: slot as u16 | u16::from(generation) << 8,
            }),
            Some(f) if rx.ok && source == Some(f) => {
                LOG.log(
                    Level::Info,
                    0,
                    "io: dropped command of a deleted admin queue",
                    &[rx.queue],
                );
                ucd::rx_release(rx.buf);
                None
            }
            _ => {
                LOG.log(
                    Level::Warn,
                    0,
                    "io: dropped command (queue ifc ok)",
                    &[rx.queue, rx.ifc, u32::from(rx.ok)],
                );
                ucd::rx_release(rx.buf);
                if let (Some(f), true) = (source, current) {
                    ucd::return_credit(admin_dev(f));
                }
                None
            }
        }
    }

    pub async fn recv(&self) -> AdminCmd {
        loop {
            while let Some((rx, generation)) = self.next_rx() {
                if let Some(cmd) = self.accept(rx, generation) {
                    return cmd;
                }
            }
            let _ = select(
                self.rx.wait(|v| core::mem::take(v).then_some(())),
                Timer::after(REPOLL),
            )
            .await;
        }
    }

    pub fn release(&self, cmd: AdminCmd) {
        ucd::rx_release(ucd::sqe_buf(u32::from(cmd.slot & 0xFF)));
        if (cmd.slot >> 8) as u8 == self.sq_gen[cmd.pfn.index()].get() {
            ucd::return_credit(admin_dev(cmd.pfn));
        }
    }

    /// Whether `cmd`'s admin submission queue was deleted (or created
    /// again) since `cmd` was fetched.
    fn stale(&self, cmd: &AdminCmd) -> bool {
        (cmd.slot >> 8) as u8 != self.sq_gen[cmd.pfn.index()].get()
    }

    /// Takes a free completion slot, waiting at most [`HW_TIMEOUT`]. A slot
    /// whose completion report did not come stays taken: the hardware may
    /// still read it.
    async fn tx_alloc(&self) -> AdminResult<usize> {
        let deadline = Instant::now() + HW_TIMEOUT;
        loop {
            if let Some(i) = self.tx.iter().position(|s| s.get() == TX_FREE) {
                self.tx[i].set(TX_POSTED);
                return Ok(i);
            }
            if Instant::now() >= deadline {
                return Err(AdminError::NoResource);
            }
            Timer::after(REPOLL).await;
        }
    }

    pub async fn post(&self, cmd: &AdminCmd, completion: AdminCompletion) -> AdminResult<()> {
        let id = u32::from(cmd.pfn.cntrl_id());
        // The hardware fills in the submission queue head and id, and the
        // phase.
        let cqe = [
            completion.dw0,
            0,
            id << 16,
            u32::from(cmd.sqe.cid()) | u32::from(completion.status.0) << 17,
        ];
        let slot = self.tx_alloc().await?;
        let deadline = Instant::now() + HW_TIMEOUT;
        loop {
            // The admin queues may have been deleted, and created again,
            // while this waited: the completion has no queue to go to.
            if self.stale(cmd) {
                self.tx[slot].set(TX_FREE);
                return Err(AdminError::Protocol);
            }
            if ucd::tx_push(ucd::cqe_buf(slot as u32), &cqe, id, slot as u16) {
                break;
            }
            if Instant::now() >= deadline {
                self.tx[slot].set(TX_FREE);
                return Err(AdminError::NoResource);
            }
            yield_now().await;
        }
        let (state, waker) = (&self.tx[slot], &self.tx_wakers[slot]);
        let done = with_timeout(
            HW_TIMEOUT,
            poll_fn(|cx| {
                if state.get() & TX_DONE != 0 {
                    Poll::Ready(state.get() as u8)
                } else {
                    waker.set(Some(cx.waker().clone()));
                    Poll::Pending
                }
            }),
        )
        .await;
        match done {
            Ok(status) => {
                state.set(TX_FREE);
                if status == TX_STATUS_POSTED {
                    Ok(())
                } else {
                    Err(AdminError::Hardware)
                }
            }
            Err(_) => {
                // Freed when its report comes.
                state.set(TX_ABANDONED);
                Err(AdminError::Timeout)
            }
        }
    }

    // -- Host DMA --------------------------------------------------------

    /// Waits until the GDMA finishes copy `tag` and returns whether it
    /// succeeded. The completion ring is re-polled, so a lost interrupt only
    /// delays the copy. A copy not finished within [`COPY_TIMEOUT`] stops
    /// the core.
    async fn wait_copy(&self, tag: u16) -> bool {
        let deadline = Instant::now() + COPY_TIMEOUT;
        loop {
            let done = select(
                self.dma_done.wait(|v| match v.take() {
                    Some((t, ok)) if t == tag => Some(ok),
                    _ => None,
                }),
                Timer::at(deadline.min(Instant::now() + REPOLL)),
            )
            .await;
            if let Either::First(ok) = done {
                return ok;
            }
            self.on_dma();
            let finished = matches!(self.dma_done.get(), Some((t, _)) if t == tag);
            if !finished && Instant::now() >= deadline {
                tsra_fw_uno_admin_fault::gdma_stuck(u32::from(tag))
            }
        }
    }

    /// Waits until the bounce buffer is free: no submitted copy is left
    /// whose completion was not seen.
    async fn buffer_free(&self) {
        if let Some(tag) = self.dma_in_flight.get() {
            self.wait_copy(tag).await;
            self.dma_in_flight.set(None);
        }
    }

    /// Runs one copy through the bounce buffer, which must be free.
    async fn copy(&self, transfer: gdma::Transfer) -> AdminResult<()> {
        let tag = transfer.tag;
        if !gdma::submit(&transfer) {
            return Err(AdminError::NoResource);
        }
        // Until its completion is seen, even if this future is dropped.
        self.dma_in_flight.set(Some(tag));
        let ok = self.wait_copy(tag).await;
        self.dma_in_flight.set(None);
        if ok { Ok(()) } else { Err(AdminError::Dma) }
    }

    /// Checks that `[host, host + len)` does not wrap around the address
    /// space.
    fn check_range(host: u64, len: usize) -> AdminResult<()> {
        host.checked_add(len as u64)
            .map(|_| ())
            .ok_or(AdminError::InvalidArg)
    }

    fn next_tag(&self) -> u16 {
        let tag = match self.dma_tag.get().wrapping_add(1) {
            0 => 1,
            t => t,
        };
        self.dma_tag.set(tag);
        tag
    }

    /// Splits `[host, host + len)` into copies that do not cross a host
    /// page.
    fn chunks(host: u64, len: usize) -> impl Iterator<Item = (usize, usize)> {
        let mut off = 0;
        core::iter::from_fn(move || {
            if off >= len {
                return None;
            }
            let page_left = DMA_CHUNK - ((host + off as u64) % DMA_CHUNK as u64) as usize;
            let n = page_left.min(len - off);
            let chunk = (off, n);
            off += n;
            Some(chunk)
        })
    }

    pub async fn write_host(&self, f: Pfn, host: u64, data: &[u8]) -> AdminResult<()> {
        Self::check_range(host, data.len())?;
        let _guard = self.dma_lock.lock().await;
        for (off, n) in Self::chunks(host, data.len()) {
            self.buffer_free().await;
            for (i, b) in data[off..off + n].iter().enumerate() {
                // SAFETY: the DMA bounce buffer is reserved in shared SRAM
                // and larger than one chunk.
                unsafe { ((DMA_BUF + i as u32) as *mut u8).write_volatile(*b) };
            }
            cortex_m::asm::dmb();
            self.copy(gdma::Transfer {
                tag: self.next_tag(),
                src: u64::from(DMA_BUF),
                src_ifc: gdma::IFC_SOC,
                dst: host + off as u64,
                dst_ifc: host_ifc(f),
                len: n as u32,
            })
            .await?;
        }
        Ok(())
    }

    pub async fn read_host(&self, f: Pfn, host: u64, data: &mut [u8]) -> AdminResult<()> {
        Self::check_range(host, data.len())?;
        let _guard = self.dma_lock.lock().await;
        let len = data.len();
        for (off, n) in Self::chunks(host, len) {
            self.buffer_free().await;
            self.copy(gdma::Transfer {
                tag: self.next_tag(),
                src: host + off as u64,
                src_ifc: host_ifc(f),
                dst: u64::from(DMA_BUF),
                dst_ifc: gdma::IFC_SOC,
                len: n as u32,
            })
            .await?;
            cortex_m::asm::dmb();
            for (i, b) in data[off..off + n].iter_mut().enumerate() {
                // SAFETY: as in `write_host`.
                *b = unsafe { ((DMA_BUF + i as u32) as *const u8).read_volatile() };
            }
        }
        Ok(())
    }

    /// Copies `len` bytes at `sram` in shared SRAM, which host DMA reaches,
    /// to host memory: no bounce buffer.
    pub async fn sram_to_host(&self, f: Pfn, host: u64, sram: u32, len: usize) -> AdminResult<()> {
        Self::check_range(host, len)?;
        let _guard = self.dma_lock.lock().await;
        // What the SP wrote is in SRAM before the GDMA reads it.
        cortex_m::asm::dmb();
        for (off, n) in Self::chunks(host, len) {
            self.buffer_free().await;
            self.copy(gdma::Transfer {
                tag: self.next_tag(),
                src: u64::from(sram + off as u32),
                src_ifc: gdma::IFC_SOC,
                dst: host + off as u64,
                dst_ifc: host_ifc(f),
                len: n as u32,
            })
            .await?;
        }
        Ok(())
    }

    /// Copies `len` bytes of host memory to `sram` in shared SRAM, which
    /// host DMA reaches: no bounce buffer.
    pub async fn host_to_sram(&self, f: Pfn, host: u64, sram: u32, len: usize) -> AdminResult<()> {
        Self::check_range(host, len)?;
        let _guard = self.dma_lock.lock().await;
        for (off, n) in Self::chunks(host, len) {
            self.buffer_free().await;
            self.copy(gdma::Transfer {
                tag: self.next_tag(),
                src: host + off as u64,
                src_ifc: host_ifc(f),
                dst: u64::from(sram + off as u32),
                dst_ifc: gdma::IFC_SOC,
                len: n as u32,
            })
            .await?;
        }
        cortex_m::asm::dmb();
        Ok(())
    }
}

impl Default for QueueIo {
    fn default() -> Self {
        Self::new()
    }
}

/// Waits until `cond` holds, polling, for at most `timeout`.
pub async fn poll_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        yield_now().await;
    }
}
