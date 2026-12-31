// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Pre-allocated IO buffer pool with async bitmap allocation.
//!
//! The buffer pool owns [`MAX_IO_SLOTS`] pairs of buffers:
//! - **NonDma (fast) buffers** ([`NONDMA_BUF_SIZE`] bytes each) — small per-IO
//!   scratch space (analogue of DTCM on hardware).
//! - **Dma (large) buffers** ([`DMA_BUF_SIZE`] bytes each) — larger per-IO
//!   data buffers (analogue of SRAM on hardware).
//!
//! Slot allocation is O(1) via `trailing_zeros` on a `u64` free bitmap.
//! When all slots are in use, [`alloc`](BufferPool::alloc) suspends and
//! is woken by [`free`](BufferPool::free). Up to [`MAX_ALLOC_WAITERS`]
//! tasks can wait at once without waking each other.
//!
//! ## Bump-allocator backing
//!
//! Each slot also owns two `Cell<usize>` watermarks (one per heap)
//! that serve the [`HsmAlloc`](tsra_fw_hsm_pal_traits::HsmAlloc)
//! trait implementation in the PAL's `alloc` module.  `alloc()` resets both
//! watermarks to zero when handing out a fresh slot, and the
//! allocator advances them as it bumps out new sub-slices.
//!
//! ## Aliasing model
//!
//! Buffer storage is exposed as *raw pointers + capacity*
//! ([`nondma_ptr`](Self::nondma_ptr) / [`dma_ptr`](Self::dma_ptr)).
//! The bump allocator is the only consumer; it constructs
//! `&mut [u8]` views over the freshly bumped (disjoint) range, so no
//! two outstanding borrows ever overlap.  Callers must NOT obtain a
//! `&mut [u8]` over the whole slab while bump allocations are live.
//!
//! ## Thread safety
//!
//! The pool is only accessed from the single-threaded Embassy executor.
//! Interior mutability uses `Cell`/`RefCell` — no locks needed.

use core::cell::Cell;
use core::cell::RefCell;
use core::future::poll_fn;
use core::task::Poll;
use std::cell::UnsafeCell;

use embassy_sync::waitqueue::MultiWakerRegistration;
use zeroize::Zeroize;

/// Maximum concurrent IO slots.
pub const MAX_IO_SLOTS: usize = 32;

/// Number of tasks that can wait in [`BufferPool::alloc`] at once: the IO
/// receiver, partition provisioning and the periodic self-test, plus one
/// spare. A further waiter wakes all waiters, which then register again.
pub const MAX_ALLOC_WAITERS: usize = 4;

/// Size of each NonDma (fast / DTCM-equivalent) buffer in bytes.
pub const NONDMA_BUF_SIZE: usize = 2048;

/// Size of each Dma (large / SRAM-equivalent) buffer in bytes.
///
/// Matches the hardware per-IO DMA heap (`SRAM_IO_BUF_SIZE`, 0x4000) so
/// the emulator accepts the same workloads as silicon.
pub const DMA_BUF_SIZE: usize = 16384;

/// Pre-allocated buffer pool with async bitmap allocation.
///
/// All buffers are heap-allocated once at construction. Individual slots
/// are handed out via [`alloc`](Self::alloc) and returned via
/// [`free`](Self::free).
pub struct BufferPool {
    /// NonDma (fast / DTCM) buffers, one per slot.
    nondma_bufs: Box<[UnsafeCell<[u8; NONDMA_BUF_SIZE]>; MAX_IO_SLOTS]>,

    /// Dma (large / SRAM) buffers, one per slot.
    dma_bufs: Box<[UnsafeCell<[u8; DMA_BUF_SIZE]>; MAX_IO_SLOTS]>,

    /// Per-slot bump-allocator watermark for the NonDma heap.
    ///
    /// Reset to zero by [`alloc`](Self::alloc) before the slot is
    /// returned, advanced by the bump allocator, and snapshotted /
    /// restored by `StdScopedAlloc`.
    nondma_marks: Box<[Cell<usize>; MAX_IO_SLOTS]>,

    /// Per-slot bump-allocator watermark for the Dma heap.
    dma_marks: Box<[Cell<usize>; MAX_IO_SLOTS]>,

    /// Peak allocation ends, retained across scope and variable-allocation rewinds.
    nondma_peaks: Box<[Cell<usize>; MAX_IO_SLOTS]>,
    dma_peaks: Box<[Cell<usize>; MAX_IO_SLOTS]>,

    /// Bitmap of free slots. Bit set = slot available.
    free_mask: Cell<u64>,

    /// Wakers of the pending `alloc()` calls.
    waker: RefCell<MultiWakerRegistration<MAX_ALLOC_WAITERS>>,
}

/// Allocates `M` zeroed buffers of `N` bytes directly on the heap.
///
/// `core::array::from_fn` would build the whole array as a stack temporary
/// before it is moved into the `Box` — 512 KiB for the Dma pool, which
/// overflows a default thread stack in debug builds. Collecting into a `Vec`
/// allocates the backing store up front and fills it in place, so only one
/// buffer is ever on the stack.
fn boxed_bufs<const N: usize, const M: usize>() -> Box<[UnsafeCell<[u8; N]>; M]> {
    let bufs: Vec<UnsafeCell<[u8; N]>> = (0..M).map(|_| UnsafeCell::new([0u8; N])).collect();
    bufs.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!("collected exactly M buffers"))
}

impl Default for BufferPool {
    fn default() -> Self {
        Self::new()
    }
}

impl BufferPool {
    /// Create a new buffer pool with all slots free.
    ///
    /// Allocates `MAX_IO_SLOTS × (NONDMA_BUF_SIZE + DMA_BUF_SIZE)` on
    /// the heap.  All bump watermarks start at zero.
    pub fn new() -> Self {
        let nondma_bufs = boxed_bufs::<NONDMA_BUF_SIZE, MAX_IO_SLOTS>();
        let dma_bufs = boxed_bufs::<DMA_BUF_SIZE, MAX_IO_SLOTS>();
        let nondma_marks = Box::new(core::array::from_fn::<_, MAX_IO_SLOTS, _>(|_| Cell::new(0)));
        let dma_marks = Box::new(core::array::from_fn::<_, MAX_IO_SLOTS, _>(|_| Cell::new(0)));
        let nondma_peaks = Box::new(core::array::from_fn::<_, MAX_IO_SLOTS, _>(|_| Cell::new(0)));
        let dma_peaks = Box::new(core::array::from_fn::<_, MAX_IO_SLOTS, _>(|_| Cell::new(0)));
        let free_mask = if MAX_IO_SLOTS >= 64 {
            u64::MAX
        } else {
            (1u64 << MAX_IO_SLOTS) - 1
        };
        Self {
            nondma_bufs,
            dma_bufs,
            nondma_marks,
            dma_marks,
            nondma_peaks,
            dma_peaks,
            free_mask: Cell::new(free_mask),
            waker: RefCell::new(MultiWakerRegistration::new()),
        }
    }

    /// Allocate a buffer slot. O(1) via `trailing_zeros`.
    ///
    /// Resets both bump watermarks for the slot to zero before
    /// returning, so the bump allocator starts from a clean slate on
    /// every IO.
    ///
    /// If all slots are in use, suspends the caller until
    /// [`free`](Self::free) returns a slot and wakes the waiting futures.
    pub async fn alloc(&self) -> u16 {
        let idx = poll_fn(|cx| {
            let mask = self.free_mask.get();
            if mask == 0 {
                self.waker.borrow_mut().register(cx.waker());
                return Poll::Pending;
            }
            let i = mask.trailing_zeros() as u16;
            self.free_mask.set(mask & !(1u64 << i));
            Poll::Ready(i)
        })
        .await;
        self.reset_marks(idx);
        idx
    }

    /// Free a buffer slot back to the pool.
    ///
    /// Zeroes the regions of the slot's NonDma and Dma buffers that
    /// this IO could have touched, using peak allocation ends that survive
    /// scope rewinds. This prevents secret scratch from outliving an IO.
    /// Reused allocations within an IO are not implicitly zero-initialized;
    /// callers requiring zeros must use the zeroed allocation methods.
    /// Watermarks are reset on the next [`alloc`](Self::alloc).
    ///
    /// Sets the slot's bit in the free bitmap and wakes every task
    /// suspended in [`alloc`](Self::alloc); the first to run takes the slot
    /// and the others wait again.
    ///
    /// # Safety
    ///
    /// Callers must guarantee that no outstanding `&mut [u8]` views
    /// into this slot's buffers exist — i.e. `free` is invoked only
    /// after the owning IO's handler has returned and its `HsmIo`
    /// has been consumed.  This is the same exclusivity discipline
    /// the bump allocator relies on; the Embassy executor is
    /// single-threaded, so once the handler returns no aliasing
    /// borrow can outlive it.
    #[allow(unsafe_code)]
    pub fn free(&self, idx: u16) {
        let i = idx as usize;
        let nondma_hi = self.nondma_peaks[i].get().min(NONDMA_BUF_SIZE);
        let dma_hi = self.dma_peaks[i].get().min(DMA_BUF_SIZE);
        // SAFETY: no outstanding borrows — see method-level Safety.
        unsafe {
            let nondma = &mut *self.nondma_bufs[i].get();
            nondma[..nondma_hi].zeroize();
            let dma = &mut *self.dma_bufs[i].get();
            dma[..dma_hi].zeroize();
        }
        self.nondma_peaks[i].set(0);
        self.dma_peaks[i].set(0);
        self.free_mask.set(self.free_mask.get() | (1u64 << idx));
        self.waker.borrow_mut().wake();
    }

    /// Reset both bump watermarks for the given slot to zero.
    pub fn reset_marks(&self, idx: u16) {
        self.nondma_marks[idx as usize].set(0);
        self.dma_marks[idx as usize].set(0);
    }

    /// Returns a raw pointer to the start of the NonDma buffer for
    /// `idx`.
    ///
    /// # Safety
    ///
    /// Caller must ensure exclusive access — only one IO holds a
    /// given slot at a time (enforced by the alloc/free protocol),
    /// and only the bump allocator may construct `&mut [u8]` views
    /// over disjoint sub-ranges of this region.
    pub fn nondma_ptr(&self, idx: u16) -> *mut u8 {
        self.nondma_bufs[idx as usize].get() as *mut u8
    }

    /// Returns a raw pointer to the start of the Dma buffer for `idx`.
    ///
    /// # Safety
    ///
    /// Same exclusivity requirement as
    /// [`nondma_ptr`](Self::nondma_ptr).
    pub fn dma_ptr(&self, idx: u16) -> *mut u8 {
        self.dma_bufs[idx as usize].get() as *mut u8
    }

    /// Returns the watermark cell for the NonDma heap of slot `idx`.
    pub fn nondma_mark(&self, idx: u16) -> &Cell<usize> {
        &self.nondma_marks[idx as usize]
    }

    /// Returns the watermark cell for the Dma heap of slot `idx`.
    pub fn dma_mark(&self, idx: u16) -> &Cell<usize> {
        &self.dma_marks[idx as usize]
    }

    pub fn nondma_peak(&self, idx: u16) -> &Cell<usize> {
        &self.nondma_peaks[idx as usize]
    }

    pub fn dma_peak(&self, idx: u16) -> &Cell<usize> {
        &self.dma_peaks[idx as usize]
    }
}

#[allow(unsafe_code)]
// SAFETY: BufferPool is only accessed from the single-threaded Embassy executor.
unsafe impl Send for BufferPool {}
#[allow(unsafe_code)]
// SAFETY: shared access is confined to the single-threaded Embassy executor;
// the alloc/free protocol keeps live buffer allocations disjoint.
unsafe impl Sync for BufferPool {}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::task::Context;
    use std::task::Wake;
    use std::task::Waker;

    use super::*;

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counting_waker() -> (Arc<CountingWaker>, Waker) {
        let count = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        (count, waker)
    }

    fn wakes(count: &CountingWaker) -> usize {
        count.0.load(Ordering::Relaxed)
    }

    #[test]
    fn waiting_allocs_do_not_wake_each_other() {
        let pool = BufferPool::new();
        let mut noop = Context::from_waker(Waker::noop());
        for _ in 0..MAX_IO_SLOTS {
            assert!(pin!(pool.alloc()).poll(&mut noop).is_ready());
        }

        let (count_a, waker_a) = counting_waker();
        let (count_b, waker_b) = counting_waker();
        let mut cx_a = Context::from_waker(&waker_a);
        let mut cx_b = Context::from_waker(&waker_b);
        let mut alloc_a = pin!(pool.alloc());
        let mut alloc_b = pin!(pool.alloc());
        assert!(alloc_a.as_mut().poll(&mut cx_a).is_pending());
        assert!(alloc_b.as_mut().poll(&mut cx_b).is_pending());
        assert!(alloc_a.as_mut().poll(&mut cx_a).is_pending());
        assert_eq!((wakes(&count_a), wakes(&count_b)), (0, 0));

        pool.free(3);
        assert_eq!((wakes(&count_a), wakes(&count_b)), (1, 1));
        assert_eq!(alloc_b.as_mut().poll(&mut cx_b), Poll::Ready(3));
        assert!(alloc_a.as_mut().poll(&mut cx_a).is_pending());
        assert_eq!(wakes(&count_b), 1);
    }
}
