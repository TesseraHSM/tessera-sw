// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Functions and the queue resources they own.
//!
//! The device has [`NUM_RESOURCES`] queue resources shared by the PF and its
//! VFs. A resource carries one HSM queue pair and two fast-path queue pairs.
//! A function's IO queue ids map onto the resources it owns, in table
//! order: HSM queue `q` (1..=65) is on the function's `(q - 1)`-th resource
//! and fast-path queue `q` (256..=385) on its `((q - 256) / 2)`-th resource,
//! even ids on the even pair and odd ids on the odd pair.

use tsra_fw_admin_pal_traits::*;

/// Host id of the admin queue.
pub(crate) const ADMIN_QID: u16 = 0;

/// Highest host queue id of the HSM type.
const HSM_QID_END: u16 = 255;

/// First host queue id of the fast-path type.
pub(crate) const FP_QID_START: u16 = 256;

/// Allocation bit of a resource's submission queue of `kind`.
const fn sq_bit(kind: IoQueueKind) -> u8 {
    match kind {
        IoQueueKind::Hsm => 1 << 0,
        IoQueueKind::FpEven => 1 << 1,
        IoQueueKind::FpOdd => 1 << 2,
    }
}

/// Allocation bit of a resource's completion queue of `kind`.
const fn cq_bit(kind: IoQueueKind) -> u8 {
    sq_bit(kind) << 3
}

/// Every IO queue pair of a resource, in table order.
pub(crate) const KINDS: [IoQueueKind; 3] =
    [IoQueueKind::Hsm, IoQueueKind::FpEven, IoQueueKind::FpOdd];

/// The type of a host queue id, which decides interrupt vector ranges.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum QidType {
    Admin,
    Hsm,
    Fp,
}

/// Classifies a host queue id.
pub(crate) const fn qid_type(qid: u16) -> QidType {
    match qid {
        ADMIN_QID => QidType::Admin,
        1..=HSM_QID_END => QidType::Hsm,
        _ => QidType::Fp,
    }
}

/// The queue pair a host queue id names and its index among the function's
/// resources.
const fn qid_slot(qid: u16) -> Option<(IoQueueKind, u8)> {
    match qid {
        1..=65 => Some((IoQueueKind::Hsm, (qid - 1) as u8)),
        FP_QID_START..=385 => {
            let rel = ((qid - FP_QID_START) / 2) as u8;
            if qid & 1 == 0 {
                Some((IoQueueKind::FpEven, rel))
            } else {
                Some((IoQueueKind::FpOdd, rel))
            }
        }
        _ => None,
    }
}

/// The host queue id of queue pair `kind` on a function's `rel`-th resource.
pub(crate) const fn qid_of(kind: IoQueueKind, rel: u8) -> u16 {
    match kind {
        IoQueueKind::Hsm => rel as u16 + 1,
        IoQueueKind::FpEven => FP_QID_START + 2 * rel as u16,
        IoQueueKind::FpOdd => FP_QID_START + 2 * rel as u16 + 1,
    }
}

/// An allocated IO queue of a function.
#[derive(Clone, Copy)]
pub(crate) struct IoQueue {
    /// Host queue id.
    pub qid: u16,
    /// Device queue.
    pub queue: QueueRef,
}

/// Per-function state.
#[derive(Clone, Copy)]
pub(crate) struct Func {
    /// Number of resources the function owns.
    pub res_cnt: u8,
    /// The function's admin queues exist (its controller is ready).
    pub admin_valid: bool,
    /// Bumped whenever the admin queues are created or deleted, so that a
    /// command fetched before the change does not complete into the new
    /// queues.
    pub epoch: u32,
    /// The HSM has not confirmed the function's last resource change.
    pub res_unacked: bool,
    /// The VM launch GUID the HSM last confirmed with the function's
    /// resources, if known.
    pub guid: Option<[u8; 16]>,
    /// The HSM may have the function's partition enabled although its
    /// controller is not ready: it did not answer an enable, or did not
    /// confirm a disable (or the undoing of an enable). The function's next
    /// controller change, VF FLR or VF Set Resource Count asks it again first.
    pub disable_due: bool,
    /// The HSM did not confirm the migrate of an NVM subsystem reset: the
    /// function's controller is enabled or restored only once it does.
    pub migrate_due: bool,
}

/// The function manager: the resource table and per-function state.
pub(crate) struct FuncMgr {
    res: [ResEntry; NUM_RESOURCES],
    funcs: [Func; NUM_FUNCTIONS],
}

impl FuncMgr {
    /// An empty manager: no resource owned, no controller ready.
    pub const fn new() -> Self {
        Self {
            res: [ResEntry {
                owner: None,
                alloc: 0,
            }; NUM_RESOURCES],
            funcs: [Func {
                res_cnt: 0,
                admin_valid: false,
                epoch: 0,
                res_unacked: false,
                guid: None,
                disable_due: false,
                migrate_due: false,
            }; NUM_FUNCTIONS],
        }
    }

    /// Installs the persisted resource table and recomputes every
    /// function's resource count.
    pub fn load(&mut self, table: &[ResEntry; NUM_RESOURCES]) {
        self.res = *table;
        for func in self.funcs.iter_mut() {
            func.res_cnt = 0;
            func.res_unacked = false;
            func.guid = None;
            func.disable_due = false;
            func.migrate_due = false;
        }
        for entry in self.res.iter() {
            if let Some(owner) = entry.owner {
                self.funcs[owner.index()].res_cnt += 1;
            }
        }
    }

    /// The resource table, to persist it.
    pub fn table(&self) -> &[ResEntry; NUM_RESOURCES] {
        &self.res
    }

    /// The state of `f`.
    pub fn func(&self, f: Pfn) -> Func {
        self.funcs[f.index()]
    }

    /// Marks `f`'s admin queues present or gone, bumping its epoch.
    pub fn set_admin_valid(&mut self, f: Pfn, valid: bool) {
        let func = &mut self.funcs[f.index()];
        func.admin_valid = valid;
        func.epoch = func.epoch.wrapping_add(1);
    }

    /// Records whether the HSM has yet to confirm `f`'s last resource
    /// change.
    pub fn set_res_unacked(&mut self, f: Pfn, unacked: bool) {
        self.funcs[f.index()].res_unacked = unacked;
    }

    /// Records the VM launch GUID the HSM confirmed with `f`'s resources.
    pub fn set_guid(&mut self, f: Pfn, guid: Option<[u8; 16]>) {
        self.funcs[f.index()].guid = guid;
    }

    /// Records whether the HSM may still have `f`'s partition enabled
    /// although its controller is not ready.
    pub fn set_disable_due(&mut self, f: Pfn, due: bool) {
        self.funcs[f.index()].disable_due = due;
    }

    /// Records whether the HSM has yet to confirm the migrate of `f`'s
    /// partition.
    pub fn set_migrate_due(&mut self, f: Pfn, due: bool) {
        self.funcs[f.index()].migrate_due = due;
    }

    /// Whether a command fetched from `f` at `epoch` may still complete.
    pub fn cmd_current(&self, f: Pfn, epoch: u32) -> bool {
        let func = &self.funcs[f.index()];
        func.admin_valid && func.epoch == epoch
    }

    /// Number of resources nobody owns.
    pub fn free_count(&self) -> u8 {
        self.res.iter().filter(|e| e.owner.is_none()).count() as u8
    }

    /// The resources `f` owns, in table order.
    pub fn owned(&self, f: Pfn) -> impl Iterator<Item = u8> + '_ {
        self.res
            .iter()
            .enumerate()
            .filter(move |(_, e)| e.owner == Some(f))
            .map(|(i, _)| i as u8)
    }

    /// The bitmap (bit i = resource i) of the resources `f` keeps with
    /// `count` of them: its lowest-numbered `count` (all if it owns fewer).
    pub fn kept_mask(&self, f: Pfn, count: u8) -> u128 {
        self.owned(f)
            .take(usize::from(count))
            .fold(0u128, |m, r| m | 1u128 << r)
    }

    /// Forgets the queues on the resources `f` gives up when it shrinks to
    /// `count` (all but its lowest-numbered `count`), which it keeps owning
    /// until [`Self::set_res_cnt`] releases them. `each` is called for each
    /// such resource with its allocation bits, before they are cleared.
    pub fn forget_queues_above(&mut self, f: Pfn, count: u8, mut each: impl FnMut(u8, u8)) {
        let mut kept = 0;
        for (res, entry) in self.res.iter_mut().enumerate() {
            if entry.owner != Some(f) {
                continue;
            }
            if kept < count {
                kept += 1;
                continue;
            }
            each(res as u8, entry.alloc);
            entry.alloc = 0;
        }
    }

    /// Resolves host IO queue id `qid` of `f` to its device queue.
    ///
    /// # Errors
    /// - [`AdminStatus::INVALID_QID`] if `qid` names no IO queue.
    /// - [`AdminStatus::INTERNAL_ERROR`] if `f` owns too few resources.
    pub fn lookup(&self, f: Pfn, qid: u16) -> Result<QueueRef, AdminStatus> {
        let (kind, rel) = qid_slot(qid).ok_or(AdminStatus::INVALID_QID)?;
        if rel >= self.funcs[f.index()].res_cnt {
            return Err(AdminStatus::INTERNAL_ERROR);
        }
        let res = self
            .owned(f)
            .nth(rel as usize)
            .ok_or(AdminStatus::INTERNAL_ERROR)?;
        Ok(QueueRef::Io { res, kind })
    }

    /// Whether the submission queue of `queue` is allocated.
    pub fn sq_allocated(&self, queue: QueueRef) -> bool {
        match queue {
            QueueRef::Io { res, kind } => self.res[res as usize].alloc & sq_bit(kind) != 0,
            QueueRef::Admin(_) => false,
        }
    }

    /// Whether the completion queue of `queue` is allocated.
    pub fn cq_allocated(&self, queue: QueueRef) -> bool {
        match queue {
            QueueRef::Io { res, kind } => self.res[res as usize].alloc & cq_bit(kind) != 0,
            QueueRef::Admin(_) => false,
        }
    }

    /// Marks the submission queue of `queue` allocated or free.
    pub fn set_sq_allocated(&mut self, queue: QueueRef, allocated: bool) {
        if let QueueRef::Io { res, kind } = queue {
            Self::set_bit(&mut self.res[res as usize].alloc, sq_bit(kind), allocated);
        }
    }

    /// Marks the completion queue of `queue` allocated or free.
    pub fn set_cq_allocated(&mut self, queue: QueueRef, allocated: bool) {
        if let QueueRef::Io { res, kind } = queue {
            Self::set_bit(&mut self.res[res as usize].alloc, cq_bit(kind), allocated);
        }
    }

    fn set_bit(alloc: &mut u8, bit: u8, on: bool) {
        if on {
            *alloc |= bit;
        } else {
            *alloc &= !bit;
        }
    }

    /// Calls `each` for every allocated IO submission queue of `f`.
    pub fn for_each_sq(&self, f: Pfn, mut each: impl FnMut(IoQueue)) {
        for (rel, res) in self.owned(f).enumerate() {
            for kind in KINDS {
                let queue = QueueRef::Io { res, kind };
                if self.sq_allocated(queue) {
                    each(IoQueue {
                        qid: qid_of(kind, rel as u8),
                        queue,
                    });
                }
            }
        }
    }

    /// Calls `each` for every allocated IO completion queue of `f`.
    pub fn for_each_cq(&self, f: Pfn, mut each: impl FnMut(IoQueue)) {
        for (rel, res) in self.owned(f).enumerate() {
            for kind in KINDS {
                let queue = QueueRef::Io { res, kind };
                if self.cq_allocated(queue) {
                    each(IoQueue {
                        qid: qid_of(kind, rel as u8),
                        queue,
                    });
                }
            }
        }
    }

    /// Calls `each` for every allocated HSM-type IO submission queue of any
    /// function.
    pub fn for_each_hsm_sq(&self, mut each: impl FnMut(QueueRef)) {
        for (res, entry) in self.res.iter().enumerate() {
            let queue = QueueRef::Io {
                res: res as u8,
                kind: IoQueueKind::Hsm,
            };
            if entry.owner.is_some() && entry.alloc & sq_bit(IoQueueKind::Hsm) != 0 {
                each(queue);
            }
        }
    }

    /// Sets `f`'s resource count to `count`.
    ///
    /// Queue ids follow the order of the function's resources, so both
    /// directions keep the ids of existing queues naming the same queues.
    /// Growth takes the lowest-numbered free resources above the highest one
    /// with queues of `f`. Shrinking releases the function's highest-numbered
    /// resources; `released` is called for each released resource with its
    /// allocation bits, before they are cleared.
    ///
    /// Returns `false` (and changes nothing) if too few resources are free
    /// for that.
    pub fn set_res_cnt(&mut self, f: Pfn, count: u8, mut released: impl FnMut(u8, u8)) -> bool {
        let cur = self.funcs[f.index()].res_cnt;
        if count > cur {
            let need = count - cur;
            let floor = self
                .res
                .iter()
                .rposition(|e| e.owner == Some(f) && e.alloc != 0)
                .map_or(0, |i| i + 1);
            let free = self.res[floor..]
                .iter()
                .filter(|e| e.owner.is_none())
                .count();
            if free < usize::from(need) {
                return false;
            }
            let mut taken = 0;
            for entry in self.res[floor..].iter_mut() {
                if taken == need {
                    break;
                }
                if entry.owner.is_none() {
                    entry.owner = Some(f);
                    entry.alloc = 0;
                    taken += 1;
                }
            }
        } else if count < cur {
            let mut drop = cur - count;
            for (res, entry) in self.res.iter_mut().enumerate().rev() {
                if drop == 0 {
                    break;
                }
                if entry.owner == Some(f) {
                    released(res as u8, entry.alloc);
                    entry.owner = None;
                    entry.alloc = 0;
                    drop -= 1;
                }
            }
        }
        self.funcs[f.index()].res_cnt = count;
        true
    }

    /// Frees every resource and forgets every queue (PF FLR, PERST#).
    pub fn reset_all(&mut self) {
        for entry in self.res.iter_mut() {
            *entry = ResEntry::default();
        }
        for func in self.funcs.iter_mut() {
            func.res_cnt = 0;
            func.admin_valid = false;
            func.epoch = func.epoch.wrapping_add(1);
            func.res_unacked = false;
            func.guid = None;
            func.disable_due = false;
            func.migrate_due = false;
        }
    }

    /// Forgets every allocated queue but keeps resource ownership (warm
    /// reset: the host recreates its queues).
    pub fn forget_queues(&mut self) {
        for entry in self.res.iter_mut() {
            entry.alloc = 0;
        }
    }

    /// Forgets every queue of `f` (its controller was disabled).
    pub fn forget_fn_queues(&mut self, f: Pfn) {
        for entry in self.res.iter_mut() {
            if entry.owner == Some(f) {
                entry.alloc = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vf(n: u8) -> Pfn {
        Pfn::vf(n).expect("valid VF")
    }

    #[test]
    fn qid_mapping_follows_owned_resources() {
        let mut mgr = FuncMgr::new();
        assert!(mgr.set_res_cnt(vf(1), 2, |_, _| {}));
        assert!(mgr.set_res_cnt(Pfn::PF, 1, |_, _| {}));
        // VF1 owns resources 0 and 1, the PF resource 2.
        assert!(matches!(
            mgr.lookup(vf(1), 2),
            Ok(QueueRef::Io {
                res: 1,
                kind: IoQueueKind::Hsm
            })
        ));
        assert!(matches!(
            mgr.lookup(vf(1), 259),
            Ok(QueueRef::Io {
                res: 1,
                kind: IoQueueKind::FpOdd
            })
        ));
        assert!(matches!(
            mgr.lookup(Pfn::PF, 256),
            Ok(QueueRef::Io {
                res: 2,
                kind: IoQueueKind::FpEven
            })
        ));
        assert!(mgr.lookup(vf(1), 3) == Err(AdminStatus::INTERNAL_ERROR));
        assert!(mgr.lookup(vf(1), 66) == Err(AdminStatus::INVALID_QID));
        assert!(mgr.lookup(vf(1), 386) == Err(AdminStatus::INVALID_QID));
        assert_eq!(mgr.kept_mask(vf(1), 65), 0b11);
        assert_eq!(mgr.free_count(), 62);
    }

    #[test]
    fn shrinking_keeps_low_queue_ids_stable() {
        let mut mgr = FuncMgr::new();
        assert!(mgr.set_res_cnt(Pfn::PF, 3, |_, _| {}));
        let q1 = mgr.lookup(Pfn::PF, 1).ok();
        mgr.set_sq_allocated(
            QueueRef::Io {
                res: 2,
                kind: IoQueueKind::Hsm,
            },
            true,
        );
        let mut released = [0u8; 4];
        let mut n = 0;
        assert!(mgr.set_res_cnt(Pfn::PF, 1, |res, alloc| {
            released[n] = res;
            n += 1;
            assert!(res != 2 || alloc == 1);
        }));
        assert_eq!(&released[..n], &[2, 1]);
        assert!(mgr.lookup(Pfn::PF, 1).ok() == q1);
        assert_eq!(mgr.func(Pfn::PF).res_cnt, 1);
    }

    #[test]
    fn shrinking_keeps_resources_until_released() {
        let mut mgr = FuncMgr::new();
        assert!(mgr.set_res_cnt(Pfn::PF, 3, |_, _| {}));
        let queue = |res| QueueRef::Io {
            res,
            kind: IoQueueKind::Hsm,
        };
        mgr.set_sq_allocated(queue(0), true);
        mgr.set_sq_allocated(queue(2), true);
        assert_eq!(mgr.kept_mask(Pfn::PF, 1), 0b1);
        let mut dropped = [(0u8, 0u8); 4];
        let mut n = 0;
        mgr.forget_queues_above(Pfn::PF, 1, |res, alloc| {
            dropped[n] = (res, alloc);
            n += 1;
        });
        assert_eq!(&dropped[..n], &[(1, 0), (2, 1)]);
        // The queues are gone, the resources still owned.
        assert!(!mgr.sq_allocated(queue(2)) && mgr.sq_allocated(queue(0)));
        assert_eq!(mgr.kept_mask(Pfn::PF, 65), 0b111);
        assert_eq!(mgr.free_count(), 62);
        assert!(mgr.set_res_cnt(Pfn::PF, 1, |_, _| {}));
        assert_eq!(mgr.kept_mask(Pfn::PF, 65), 0b1);
        assert_eq!(mgr.free_count(), 64);
    }

    #[test]
    fn growth_keeps_live_queue_ids() {
        let mut mgr = FuncMgr::new();
        assert!(mgr.set_res_cnt(vf(0), 2, |_, _| {}));
        assert!(mgr.set_res_cnt(Pfn::PF, 1, |_, _| {}));
        let q1 = mgr.lookup(Pfn::PF, 1).ok();
        mgr.set_sq_allocated(
            QueueRef::Io {
                res: 2,
                kind: IoQueueKind::Hsm,
            },
            true,
        );
        assert!(mgr.set_res_cnt(vf(0), 0, |_, _| {}));
        // Resources 0 and 1 are free again, below the PF's live queue.
        assert!(mgr.set_res_cnt(Pfn::PF, 2, |_, _| {}));
        assert!(mgr.lookup(Pfn::PF, 1).ok() == q1);
        assert_eq!(mgr.kept_mask(Pfn::PF, 65), 0b1100);
        // Without queues, growth takes the lowest free resources.
        assert!(mgr.set_res_cnt(vf(1), 2, |_, _| {}));
        assert_eq!(mgr.kept_mask(vf(1), 65), 0b11);
        // Too few free resources above the live queue: nothing changes,
        // even with free resources below it.
        assert!(mgr.set_res_cnt(vf(2), 61, |_, _| {}));
        assert!(mgr.set_res_cnt(vf(1), 0, |_, _| {}));
        assert!(!mgr.set_res_cnt(Pfn::PF, 3, |_, _| {}));
        assert_eq!(mgr.func(Pfn::PF).res_cnt, 2);
        assert_eq!(mgr.free_count(), 2);
    }

    #[test]
    fn growth_fails_without_free_resources() {
        let mut mgr = FuncMgr::new();
        assert!(mgr.set_res_cnt(Pfn::PF, 64, |_, _| {}));
        assert!(!mgr.set_res_cnt(vf(0), 2, |_, _| {}));
        assert_eq!(mgr.func(vf(0)).res_cnt, 0);
        assert!(mgr.set_res_cnt(vf(0), 1, |_, _| {}));
        assert_eq!(mgr.free_count(), 0);
    }

    #[test]
    fn load_recounts_owners() {
        let mut table = [ResEntry::default(); NUM_RESOURCES];
        table[5].owner = Some(vf(3));
        table[9].owner = Some(vf(3));
        table[10].owner = Some(Pfn::PF);
        let mut mgr = FuncMgr::new();
        mgr.load(&table);
        assert_eq!(mgr.func(vf(3)).res_cnt, 2);
        assert_eq!(mgr.func(Pfn::PF).res_cnt, 1);
        assert_eq!(mgr.free_count(), 62);
    }
}
