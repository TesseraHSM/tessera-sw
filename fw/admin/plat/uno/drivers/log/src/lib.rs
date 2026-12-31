// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Text log of the admin core on the shared UART.
//!
//! A message is a static string with a few numeric arguments, queued in a
//! small RAM ring together with its timestamp. The run loop renders and
//! sends queued messages a byte at a time whenever the UART can take one,
//! so logging never waits for the UART. The fault handlers flush the ring
//! and then write synchronously.
//!
//! [`MAX_LEVEL`] selects the messages logged. When the ring is full, a
//! warning or an error takes the place of the oldest queued info message,
//! and any other message is dropped; dropped messages are counted and
//! reported.
//!
//! Lines look like `[0:INFO] [1234] message 0x1f 0x0`: the core number,
//! the level, milliseconds since boot, the message and its arguments in
//! hexadecimal.

#![no_std]
#![allow(unsafe_code)]

use core::cell::RefCell;

use critical_section::Mutex;
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::uart::STATUS;
use tsra_fw_uno_reg_soc::uart::UART_BASE;
use tsra_fw_uno_reg_soc::uart::regs::UartRegs;

// SAFETY: UART_BASE is the fixed MMIO address of the UART, always mapped.
const UART: StaticRef<UartRegs> = unsafe { StaticRef::new(UART_BASE as *const UartRegs) };

/// Message severity, most severe first.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Something failed.
    Error,
    /// Something unexpected that was handled.
    Warn,
    /// A notable event.
    Info,
}

/// The least severe messages logged: warnings and errors.
/// `Some(Level::Info)` logs info messages too, which, with every function
/// busy, the controller events alone would make more than the UART takes.
/// `None` logs nothing, not even on the fault paths.
pub const MAX_LEVEL: Option<Level> = Some(Level::Warn);

/// Whether messages of `level` are logged.
const fn enabled(level: Level) -> bool {
    match MAX_LEVEL {
        Some(max) => level as u8 <= max as u8,
        None => false,
    }
}

/// Most arguments a message carries.
pub const MAX_ARGS: usize = 4;

/// Messages the ring holds.
const DEPTH: usize = 32;

/// Longest rendered line.
const LINE: usize = 128;

#[derive(Clone, Copy)]
struct Entry {
    level: Level,
    nargs: u8,
    time_ms: u32,
    msg: &'static str,
    args: [u32; MAX_ARGS],
}

const EMPTY: Entry = Entry {
    level: Level::Info,
    nargs: 0,
    time_ms: 0,
    msg: "",
    args: [0; MAX_ARGS],
};

struct Ring {
    entries: [Entry; DEPTH],
    head: usize,
    len: usize,
    dropped: u32,
    line: [u8; LINE],
    line_len: usize,
    line_pos: usize,
}

/// Line builder over a fixed buffer; silently truncates.
struct LineBuf<'a> {
    buf: &'a mut [u8; LINE],
    len: usize,
}

impl LineBuf<'_> {
    fn push(&mut self, byte: u8) {
        // Keep the last byte for the newline.
        if self.len < LINE - 1 {
            self.buf[self.len] = byte;
            self.len += 1;
        }
    }

    fn str(&mut self, s: &str) {
        for byte in s.bytes() {
            self.push(match byte {
                0x20..=0x7e => byte,
                _ => b'?',
            });
        }
    }

    fn dec(&mut self, mut value: u32) {
        let mut digits = [0u8; 10];
        let mut n = 0;
        loop {
            digits[n] = b'0' + (value % 10) as u8;
            n += 1;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.push(digits[n]);
        }
    }

    fn hex(&mut self, value: u32) {
        self.str("0x");
        let mut started = false;
        for shift in (0..8).rev() {
            let nibble = ((value >> (shift * 4)) & 0xF) as u8;
            if nibble != 0 || started || shift == 0 {
                started = true;
                self.push(if nibble < 10 {
                    b'0' + nibble
                } else {
                    b'a' + nibble - 10
                });
            }
        }
    }

    fn finish(&mut self) -> usize {
        self.buf[self.len] = b'\n';
        self.len + 1
    }
}

fn render(entry: &Entry, buf: &mut [u8; LINE]) -> usize {
    let mut line = LineBuf { buf, len: 0 };
    line.str(match entry.level {
        Level::Error => "[0:ERROR] [",
        Level::Warn => "[0:WARN] [",
        Level::Info => "[0:INFO] [",
    });
    line.dec(entry.time_ms);
    line.str("] ");
    line.str(entry.msg);
    for arg in &entry.args[..usize::from(entry.nargs)] {
        line.push(b' ');
        line.hex(*arg);
    }
    line.finish()
}

impl Ring {
    /// Removes the oldest queued info message. Returns whether there was
    /// one.
    fn drop_oldest_info(&mut self) -> bool {
        let Some(k) =
            (0..self.len).find(|k| self.entries[(self.head + k) % DEPTH].level == Level::Info)
        else {
            return false;
        };
        for j in k..self.len - 1 {
            self.entries[(self.head + j) % DEPTH] = self.entries[(self.head + j + 1) % DEPTH];
        }
        self.len -= 1;
        true
    }

    /// Renders the next queued message into the line buffer, if the
    /// current line is done.
    fn next_line(&mut self) -> bool {
        if self.line_pos < self.line_len {
            return true;
        }
        if self.dropped != 0 {
            let entry = Entry {
                // Only messages logged are counted: errors at least.
                level: if enabled(Level::Warn) {
                    Level::Warn
                } else {
                    Level::Error
                },
                nargs: 1,
                time_ms: 0,
                msg: "log: messages dropped",
                args: [self.dropped, 0, 0, 0],
            };
            self.dropped = 0;
            self.line_len = render(&entry, &mut self.line);
            self.line_pos = 0;
            return true;
        }
        if self.len == 0 {
            return false;
        }
        let entry = self.entries[self.head];
        self.head = (self.head + 1) % DEPTH;
        self.len -= 1;
        self.line_len = render(&entry, &mut self.line);
        self.line_pos = 0;
        true
    }
}

fn tx_ready() -> bool {
    UART.status.read(STATUS::TX_READY) != 0
}

fn tx(byte: u8) {
    UART.tx_hold.set(u32::from(byte));
}

/// The admin core's log.
pub struct Logger {
    ring: Mutex<RefCell<Ring>>,
}

impl Logger {
    /// An empty log.
    pub const fn new() -> Self {
        Self {
            ring: Mutex::new(RefCell::new(Ring {
                entries: [EMPTY; DEPTH],
                head: 0,
                len: 0,
                dropped: 0,
                line: [0; LINE],
                line_len: 0,
                line_pos: 0,
            })),
        }
    }

    /// Queues a message. Arguments past [`MAX_ARGS`] are dropped. Messages
    /// [`MAX_LEVEL`] leaves out are not queued; when the ring is full, see
    /// the module documentation.
    pub fn log(&self, level: Level, time_ms: u32, msg: &'static str, args: &[u32]) {
        if !enabled(level) {
            return;
        }
        let mut entry = Entry {
            level,
            nargs: args.len().min(MAX_ARGS) as u8,
            time_ms,
            msg,
            args: [0; MAX_ARGS],
        };
        for (dst, src) in entry.args.iter_mut().zip(args) {
            *dst = *src;
        }
        critical_section::with(|cs| {
            let mut ring = self.ring.borrow_ref_mut(cs);
            if ring.len == DEPTH {
                ring.dropped = ring.dropped.saturating_add(1);
                if level == Level::Info || !ring.drop_oldest_info() {
                    return;
                }
            }
            let tail = (ring.head + ring.len) % DEPTH;
            ring.entries[tail] = entry;
            ring.len += 1;
        });
    }

    /// Sends queued bytes for as long as the UART takes them without
    /// waiting.
    pub fn drain(&self) {
        critical_section::with(|cs| {
            let mut ring = self.ring.borrow_ref_mut(cs);
            while tx_ready() && ring.next_line() {
                let pos = ring.line_pos;
                tx(ring.line[pos]);
                ring.line_pos = pos + 1;
            }
        });
    }

    /// Sends everything queued, waiting for the UART.
    pub fn flush(&self) {
        critical_section::with(|cs| {
            let mut ring = self.ring.borrow_ref_mut(cs);
            while ring.next_line() {
                while !tx_ready() {}
                let pos = ring.line_pos;
                tx(ring.line[pos]);
                ring.line_pos = pos + 1;
            }
        });
    }

    /// Flushes the queue and writes a message synchronously (fault paths),
    /// if [`MAX_LEVEL`] logs it.
    pub fn write_now(&self, level: Level, msg: &'static str, args: &[u32]) {
        self.flush();
        if !enabled(level) {
            return;
        }
        let mut entry = Entry {
            level,
            nargs: args.len().min(MAX_ARGS) as u8,
            time_ms: 0,
            msg,
            args: [0; MAX_ARGS],
        };
        for (dst, src) in entry.args.iter_mut().zip(args) {
            *dst = *src;
        }
        let mut line = [0u8; LINE];
        let len = render(&entry, &mut line);
        for byte in &line[..len] {
            while !tx_ready() {}
            tx(*byte);
        }
    }

    /// Writes error text synchronously, after whatever is queued (fault
    /// paths), if [`MAX_LEVEL`] logs errors.
    pub fn write_str_now(&self, s: &str) {
        self.flush();
        if !enabled(Level::Error) {
            return;
        }
        for byte in s.bytes() {
            while !tx_ready() {}
            tx(match byte {
                0x20..=0x7e | b'\n' => byte,
                _ => b'?',
            });
        }
    }
}

impl Default for Logger {
    fn default() -> Self {
        Self::new()
    }
}

/// The log.
pub static LOG: Logger = Logger::new();
