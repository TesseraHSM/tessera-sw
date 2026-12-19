// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Event state shared between the run loop and the tasks.
//!
//! The run loop records what an interrupt source reported in a [`Pending`]
//! value and wakes the value's consumer; the consumer task takes what it
//! needs when it next runs. Reports accumulate while the consumer is busy,
//! so none is lost.

use core::cell::Cell;
use core::future::poll_fn;
use core::task::Poll;
use core::task::Waker;

/// A value the run loop updates from interrupt sources and one task
/// consumes.
///
/// Only thread-mode code (the run loop and the tasks) touches it.
pub struct Pending<T: Copy> {
    value: Cell<T>,
    waker: Cell<Option<Waker>>,
}

impl<T: Copy> Pending<T> {
    pub const fn new(value: T) -> Self {
        Self {
            value: Cell::new(value),
            waker: Cell::new(None),
        }
    }

    /// The value, left as it is.
    pub fn get(&self) -> T {
        self.value.get()
    }

    /// Updates the value and wakes the consumer.
    pub fn update(&self, f: impl FnOnce(&mut T)) {
        let mut value = self.value.get();
        f(&mut value);
        self.value.set(value);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Waits until `take` extracts a result from the value.
    pub async fn wait<R>(&self, mut take: impl FnMut(&mut T) -> Option<R>) -> R {
        poll_fn(|cx| {
            let mut value = self.value.get();
            let result = take(&mut value);
            self.value.set(value);
            match result {
                Some(r) => Poll::Ready(r),
                None => {
                    self.waker.set(Some(cx.waker().clone()));
                    Poll::Pending
                }
            }
        })
        .await
    }
}
