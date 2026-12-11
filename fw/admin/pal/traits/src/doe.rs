// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe data object exchange (DOE) mailbox.

use crate::types::*;

/// A DOE mailbox event, in priority order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DoeEvent {
    /// The host aborted the exchange.
    Abort,
    /// A poisoned configuration write hit the mailbox.
    Poisoned,
    /// The transmit FIFO overflowed.
    TxOverflow,
    /// The receive FIFO underflowed.
    RxUnderflow,
    /// The host read the whole response.
    TxDone,
    /// The transmit FIFO can take more data.
    TxReady,
    /// The host finished writing a request.
    Go,
    /// Request data is waiting in the receive FIFO.
    RxReady,
}

/// The DOE mailbox. The request and response share one buffer that the
/// security processor processes in place.
pub trait AdminDoe {
    /// Waits for the next mailbox event.
    async fn doe_event(&self) -> DoeEvent;

    /// Whether the host aborted the exchange: an [`DoeEvent::Abort`] is
    /// pending, not yet returned by [`Self::doe_event`].
    fn doe_abort_pending(&self) -> bool;

    /// Drops the events not yet returned by [`Self::doe_event`]: they belong
    /// to an exchange that was aborted or reset.
    fn doe_discard_events(&self);

    /// Moves request data from the receive FIFO into the buffer.
    fn doe_recv(&self) -> AdminResult<()>;

    /// Checks that a whole request was received and holds the mailbox busy
    /// while it is processed.
    fn doe_end_recv(&self) -> AdminResult<()>;

    /// Moves response data from the buffer into the transmit FIFO, as much
    /// as fits.
    fn doe_send(&self) -> AdminResult<()>;

    /// Clears the buffer after the host read the response.
    fn doe_end_send(&self);

    /// Drops the exchange in progress.
    fn doe_abort(&self);

    /// Resets and re-enables the mailbox hardware.
    fn doe_reset(&self);

    /// Sets or clears the mailbox busy status.
    fn doe_set_busy(&self, busy: bool);

    /// Reports a mailbox error to the host.
    fn doe_set_error(&self);
}
