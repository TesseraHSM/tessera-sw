// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Doorbell IPC for the admin core.
//!
//! Inter-core messages are 64-byte slots in single-producer,
//! single-consumer rings in shared SRAM. A producer writes a slot, advances
//! its producer index (PI) and writes a doorbell descriptor in the INTC,
//! which pends that descriptor in every interrupt block that enabled it.
//! The admin core listens on interrupt block 0 (NVIC interrupt 128).
//!
//! The ring indices are the truth; doorbells only wake the consumer. Event
//! channels carry a 32-bit value in the descriptor itself and no ring.

#![no_std]
#![allow(unsafe_code)]

use core::cell::Cell;
use core::future::poll_fn;
use core::task::Poll;
use core::task::Waker;

use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::intc::INTC_BASE;
use tsra_fw_uno_reg_soc::intc::regs::IntcRegs;

// SAFETY: INTC_BASE is the fixed MMIO address of the IPC interrupt
// controller, always mapped.
const INTC: StaticRef<IntcRegs> = unsafe { StaticRef::new(INTC_BASE as *const IntcRegs) };

/// Interrupt block of the admin core.
const BLOCK: usize = 0;

/// Words per message slot.
pub const MSG_WORDS: usize = 16;

/// One message.
pub type Msg = [u32; MSG_WORDS];

/// A message ring in shared SRAM: the slot array and the two index words,
/// at independent addresses (both the Rust and the SP's C ring layouts).
pub struct Ring {
    slots: u32,
    pi: u32,
    ci: u32,
    depth: u32,
}

impl Ring {
    /// A ring of `depth` slots at `slots`, with its producer and consumer
    /// index words at `pi` and `ci` (all absolute addresses).
    ///
    /// # Safety
    ///
    /// `slots` must address `depth` slots of [`MSG_WORDS`] words, and `pi`
    /// and `ci` one word each, all word aligned, in shared SRAM that is
    /// reserved for this ring: only the ring's producer and consumer access
    /// it. `depth` must be at least 2 (checked).
    pub const unsafe fn new(slots: u32, pi: u32, ci: u32, depth: u32) -> Self {
        assert!(depth >= 2, "a ring has at least two slots");
        assert!(
            slots % 4 == 0 && pi % 4 == 0 && ci % 4 == 0,
            "ring words are word aligned"
        );
        Self {
            slots,
            pi,
            ci,
            depth,
        }
    }

    fn read(addr: u32) -> u32 {
        // SAFETY: `Self::new`'s caller guarantees that the ring's words are
        // aligned, in shared SRAM reserved for the ring.
        unsafe { (addr as *const u32).read_volatile() }
    }

    fn write(addr: u32, value: u32) {
        // SAFETY: as in `read`.
        unsafe { (addr as *mut u32).write_volatile(value) }
    }

    /// Zeroes both indices (the producer owns this at start-up).
    pub fn reset(&self) {
        Self::write(self.pi, 0);
        Self::write(self.ci, 0);
    }

    /// Writes `msg` into the next slot and publishes it. Returns the new
    /// producer index, or `None` if the ring is full.
    pub fn push(&self, msg: &Msg) -> Option<u32> {
        let pi = Self::read(self.pi) % self.depth;
        let ci = Self::read(self.ci) % self.depth;
        let next = (pi + 1) % self.depth;
        if next == ci {
            return None;
        }
        let slot = self.slots + pi * (MSG_WORDS as u32 * 4);
        for (i, word) in msg.iter().enumerate() {
            Self::write(slot + 4 * i as u32, *word);
        }
        cortex_m::asm::dmb();
        Self::write(self.pi, next);
        cortex_m::asm::dmb();
        Some(next)
    }

    /// Takes the oldest message, if any.
    pub fn pop(&self) -> Option<Msg> {
        let pi = Self::read(self.pi) % self.depth;
        let ci = Self::read(self.ci) % self.depth;
        if pi == ci {
            return None;
        }
        cortex_m::asm::dmb();
        let slot = self.slots + ci * (MSG_WORDS as u32 * 4);
        let mut msg = [0u32; MSG_WORDS];
        for (i, word) in msg.iter_mut().enumerate() {
            *word = Self::read(slot + 4 * i as u32);
        }
        Self::write(self.ci, (ci + 1) % self.depth);
        Some(msg)
    }

    /// Whether the ring holds no message.
    pub fn is_empty(&self) -> bool {
        Self::read(self.pi) % self.depth == Self::read(self.ci) % self.depth
    }
}

/// Doorbell state of interrupt block 0: which descriptors rang since their
/// listener last looked, and the listeners' wakers.
pub struct Ipc {
    enabled: Cell<u32>,
    rang: Cell<u32>,
    values: [Cell<u32>; 32],
    wakers: [Cell<Option<Waker>>; 32],
}

impl Ipc {
    /// No doorbell enabled or pending.
    pub const fn new() -> Self {
        Self {
            enabled: Cell::new(0),
            rang: Cell::new(0),
            values: [const { Cell::new(0) }; 32],
            wakers: [const { Cell::new(None) }; 32],
        }
    }

    /// Clears every pending doorbell of the block.
    pub fn init(&self) {
        INTC.pend_clr[BLOCK].set(u32::MAX);
    }

    /// Listens on descriptor `desc`.
    pub fn enable(&self, desc: u8) {
        self.enabled.set(self.enabled.get() | 1 << desc);
        INTC.enable_set[BLOCK].set(1 << desc);
    }

    /// Rings descriptor `desc` with `value`.
    pub fn ring(&self, desc: u8, value: u32) {
        cortex_m::asm::dmb();
        INTC.desc[usize::from(desc)].set(value);
    }

    /// Latches and acknowledges the pending doorbells and wakes their
    /// listeners. Called when the block's interrupt is pending.
    pub fn wake(&self) {
        let pend = INTC.pend_set[BLOCK].get() & self.enabled.get();
        if pend == 0 {
            return;
        }
        let mut bits = pend;
        while bits != 0 {
            let desc = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            self.values[desc].set(INTC.desc[desc].get());
        }
        INTC.pend_clr[BLOCK].set(pend);
        self.rang.set(self.rang.get() | pend);
        let mut bits = pend;
        while bits != 0 {
            let desc = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if let Some(waker) = self.wakers[desc].take() {
                waker.wake();
            }
        }
    }

    /// Forgets an earlier doorbell on `desc`.
    pub fn clear(&self, desc: u8) {
        self.rang.set(self.rang.get() & !(1 << desc));
    }

    /// Waits for descriptor `desc` to ring and returns the value written
    /// to it.
    pub async fn wait(&self, desc: u8) -> u32 {
        let bit = 1u32 << desc;
        poll_fn(|cx| {
            if self.rang.get() & bit != 0 {
                self.rang.set(self.rang.get() & !bit);
                return Poll::Ready(self.values[usize::from(desc)].get());
            }
            let slot = &self.wakers[usize::from(desc)];
            let waker = match slot.take() {
                Some(w) if w.will_wake(cx.waker()) => w,
                _ => cx.waker().clone(),
            };
            slot.set(Some(waker));
            Poll::Pending
        })
        .await
    }
}

/// The requesting side of a message channel: requests out on one ring,
/// replies back on another.
pub struct Requester {
    /// Ring this core produces requests into.
    pub tx: Ring,
    /// Ring the peer produces replies into.
    pub rx: Ring,
    /// Doorbell rung after a request.
    pub tx_desc: u8,
    /// Doorbell the peer rings after a reply.
    pub rx_desc: u8,
}

impl Requester {
    /// Zeroes the request ring's indices and listens for replies.
    pub fn init(&self, ipc: &Ipc) {
        self.tx.reset();
        ipc.enable(self.rx_desc);
    }

    /// Discards replies to earlier requests, passing each to `discarded`,
    /// and sends `msg`. Returns `false` if the peer has not taken the
    /// previous request.
    pub fn send(&self, ipc: &Ipc, msg: &Msg, mut discarded: impl FnMut(&Msg)) -> bool {
        while let Some(reply) = self.rx.pop() {
            discarded(&reply);
        }
        ipc.clear(self.rx_desc);
        match self.tx.push(msg) {
            Some(pi) => {
                ipc.ring(self.tx_desc, pi);
                true
            }
            None => false,
        }
    }

    /// Takes the first reply that `is_reply` accepts, discarding others.
    pub fn poll_reply(&self, is_reply: impl Fn(&Msg) -> bool) -> Option<Msg> {
        while let Some(reply) = self.rx.pop() {
            if is_reply(&reply) {
                return Some(reply);
            }
        }
        None
    }
}

/// The serving side of a message channel: requests in on one ring,
/// replies out on another.
pub struct Responder {
    /// Ring the peer produces requests into.
    pub rx: Ring,
    /// Ring this core produces replies into.
    pub tx: Ring,
    /// Doorbell the peer rings after a request.
    pub rx_desc: u8,
    /// Doorbell rung after a reply.
    pub tx_desc: u8,
}

impl Responder {
    /// Zeroes the reply ring's indices and listens for requests.
    pub fn init(&self, ipc: &Ipc) {
        self.tx.reset();
        ipc.enable(self.rx_desc);
    }

    /// Takes the next request, if any.
    pub fn poll(&self) -> Option<Msg> {
        self.rx.pop()
    }

    /// Sends a reply. Returns `false` if the reply ring is full.
    pub fn reply(&self, ipc: &Ipc, msg: &Msg) -> bool {
        match self.tx.push(msg) {
            Some(pi) => {
                ipc.ring(self.tx_desc, pi);
                true
            }
            None => false,
        }
    }
}
