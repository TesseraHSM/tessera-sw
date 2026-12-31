// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tokio-backed worker pool for offloading async work from Embassy.
//!
//! Embassy is a single-threaded cooperative executor — long or blocking
//! operations prevent other tasks from running. The worker pool offloads
//! work to tokio's multi-threaded runtime:
//!
//! 1. [`submit`](WorkerPool::submit) spawns an async closure on tokio.
//! 2. The calling Embassy task yields (`Pending`).
//! 3. When the tokio task completes, it wakes the Embassy task via `Waker`.
//! 4. The Embassy task resumes (`Ready`).
//!
//! This gives real async concurrency — the Embassy executor can poll
//! other tasks while the work runs on a separate thread.

#![allow(dead_code)]

use core::future::Future;
use core::pin::Pin;
use core::task::Context;
use core::task::Poll;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::task::JoinError;
use tokio::task::JoinHandle;

/// Dispatches async work to a tokio runtime.
///
/// Created internally by the std `StdHsmPal` from the
/// tokio runtime handle.
#[derive(Clone)]
pub struct WorkerPool {
    /// Handle to the tokio runtime where work is spawned.
    pub(crate) handle: Handle,
}

impl WorkerPool {
    /// Create a worker pool backed by the given tokio runtime handle.
    pub fn new(handle: Handle) -> Self {
        Self { handle }
    }

    /// Submit an async task to tokio and await its completion.
    ///
    /// The calling Embassy task yields while the work runs on tokio's
    /// thread pool. When the work completes, the Embassy task is woken
    /// and resumes.
    ///
    /// # Example
    ///
    /// ```ignore
    /// self.pool.submit(async {
    ///     tokio::time::sleep(Duration::from_millis(50)).await;
    ///     // ... do real work ...
    /// }).await;
    /// ```
    pub fn submit<F>(&self, work: F) -> SubmitFuture
    where
        F: Future<Output = ()> + Send + 'static,
    {
        SubmitFuture {
            handle: self.handle.clone(),
            work: Some(Box::pin(work)),
            done: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Waits for `duration` on a tokio timer task.
    ///
    /// Dropping the future before it completes aborts the timer task, so a
    /// cancelled wait leaves no task behind on the runtime. If the runtime
    /// shuts down first, the future never completes, like any other work
    /// submitted to the pool.
    /// Returns an error when the timer task panics, for example on a
    /// runtime built without the time driver.
    pub async fn sleep(&self, duration: Duration) -> Result<(), JoinError> {
        // The timer is created inside the task: creating it here would panic
        // on a thread without a tokio runtime context (the Embassy thread).
        let mut timer = AbortOnDrop(self.handle.spawn(async move {
            tokio::time::sleep(duration).await;
        }));
        match (&mut timer.0).await {
            Ok(()) => Ok(()),
            Err(e) if e.is_panic() => Err(e),
            Err(_) => core::future::pending().await,
        }
    }

    /// Submit an async task to tokio and await its result.
    ///
    /// Like [`submit`](Self::submit) but returns a value from the worker.
    pub fn submit_with_result<T, F>(&self, work: F) -> SubmitResultFuture<T>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        SubmitResultFuture {
            handle: self.handle.clone(),
            work: Some(Box::pin(work)),
            rx: None,
            done: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Aborts the tokio task when dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Future that completes when a tokio-spawned task finishes.
///
/// On first poll, spawns the work on tokio and returns `Pending`.
/// The tokio task sets `done = true` and wakes this future when the work
/// completes. Subsequent polls check `done` and return `Ready` only after
/// the tokio task has confirmed completion, guarding against spurious wakes.
pub struct SubmitFuture {
    /// Handle to the tokio runtime.
    handle: Handle,

    /// The async work to run, consumed on first poll.
    work: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,

    /// Set to `true` by the tokio task after the work completes.
    done: Arc<AtomicBool>,
}

impl Future for SubmitFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Return Ready only once the tokio task has signalled completion.
        if self.done.load(Ordering::Acquire) {
            return Poll::Ready(());
        }

        // Spawn work on first poll; subsequent spurious polls just fall through
        // to Pending because `work` will already be None.
        if let Some(work) = self.work.take() {
            let waker = cx.waker().clone();
            let done = Arc::clone(&self.done);
            self.handle.spawn(async move {
                work.await;
                // Signal completion before waking so the next poll sees Ready.
                done.store(true, Ordering::Release);
                waker.wake();
            });
        }

        Poll::Pending
    }
}

/// Future that completes with a value when a tokio-spawned task finishes.
///
/// Same as [`SubmitFuture`] but captures the task's return value via a
/// oneshot channel.
pub struct SubmitResultFuture<T> {
    handle: Handle,
    work: Option<Pin<Box<dyn Future<Output = T> + Send>>>,
    rx: Option<tokio::sync::oneshot::Receiver<T>>,
    done: Arc<AtomicBool>,
}

// SAFETY: The only non-Unpin field (`work`) is behind `Pin<Box<...>>`
// and is consumed on first poll. The remaining fields are all Unpin.
impl<T> Unpin for SubmitResultFuture<T> {}

impl<T: Send + 'static> Future for SubmitResultFuture<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        // Check if the result is ready.
        if self.done.load(Ordering::Acquire) {
            if let Some(mut rx) = self.rx.take() {
                if let Ok(val) = rx.try_recv() {
                    return Poll::Ready(val);
                }
            }
        }

        // Spawn work on first poll.
        if let Some(work) = self.work.take() {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.rx = Some(rx);
            let waker = cx.waker().clone();
            let done = Arc::clone(&self.done);
            self.handle.spawn(async move {
                let val = work.await;
                let _ = tx.send(val);
                done.store(true, Ordering::Release);
                waker.wake();
            });
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::future::Future;
    use std::task::Waker;

    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn sleep_completes_when_polled_outside_the_runtime() {
        let (handle_tx, handle_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let driver = std::thread::spawn(move || {
            let rt = runtime();
            handle_tx.send(rt.handle().clone()).unwrap();
            let _ = rt.block_on(stop_rx);
        });
        let pool = WorkerPool::new(handle_rx.recv().unwrap());

        let mut sleep = Box::pin(pool.sleep(Duration::from_millis(1)));
        let mut cx = Context::from_waker(Waker::noop());
        let mut done = false;
        for _ in 0..1000 {
            if sleep.as_mut().poll(&mut cx).is_ready() {
                done = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        stop_tx.send(()).unwrap();
        driver.join().unwrap();
        assert!(done);
    }

    #[test]
    fn dropped_sleep_aborts_its_timer_task() {
        let rt = runtime();
        let pool = WorkerPool::new(rt.handle().clone());
        let mut sleep = Box::pin(pool.sleep(Duration::from_secs(3600)));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        assert_eq!(rt.metrics().num_alive_tasks(), 1);

        drop(sleep);
        for _ in 0..100 {
            if rt.metrics().num_alive_tasks() == 0 {
                break;
            }
            rt.block_on(tokio::task::yield_now());
        }
        assert_eq!(rt.metrics().num_alive_tasks(), 0);
    }
}
