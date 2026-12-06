// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Identifiers and decoded data shared by the admin core and its platforms.

/// Number of PCIe functions: VF0..VF63 and the PF.
pub const NUM_FUNCTIONS: usize = 65;

/// Number of queue resources shared by all functions. Each resource carries
/// one HSM queue pair and two fast-path queue pairs.
pub const NUM_RESOURCES: usize = 65;

/// Largest queue size a controller supports (`CAP.MQES`, zero-based: 1024
/// entries).
pub const MAX_QUEUE_SIZE: u16 = 1023;

/// A PCIe function of the device.
///
/// The raw value is the function's index on the inter-core wire: 0..=63 for
/// VF0..VF63 and 64 for the PF.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pfn(u8);

impl Pfn {
    /// The physical function.
    pub const PF: Pfn = Pfn(64);

    /// Returns the function with wire index `index` (0..=64).
    pub const fn from_index(index: usize) -> Option<Self> {
        if index < NUM_FUNCTIONS {
            Some(Pfn(index as u8))
        } else {
            None
        }
    }

    /// Returns virtual function `n` (0..=63).
    pub const fn vf(n: u8) -> Option<Self> {
        if (n as usize) < NUM_FUNCTIONS - 1 {
            Some(Pfn(n))
        } else {
            None
        }
    }

    /// Returns the function addressed by NVMe controller id `id`: 0 is the
    /// PF and `n + 1` is VFn.
    pub const fn from_cntrl_id(id: u32) -> Option<Self> {
        match id {
            0 => Some(Self::PF),
            1..=64 => Some(Pfn((id - 1) as u8)),
            _ => None,
        }
    }

    /// The wire index (0..=64).
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    /// The wire index as a byte.
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Whether this is the physical function.
    pub const fn is_pf(self) -> bool {
        self.0 == Self::PF.0
    }

    /// The NVMe controller id: 0 for the PF, `n + 1` for VFn.
    pub const fn cntrl_id(self) -> u16 {
        if self.is_pf() { 0 } else { self.0 as u16 + 1 }
    }

    /// Iterates over every function, VF0 first and the PF last.
    pub fn all() -> impl Iterator<Item = Pfn> {
        (0..NUM_FUNCTIONS as u8).map(Pfn)
    }
}

/// A set of PCIe functions; bit `i` is the function with wire index `i`.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct FnSet(u128);

impl FnSet {
    const MASK: u128 = (1u128 << NUM_FUNCTIONS) - 1;

    /// The empty set.
    pub const EMPTY: FnSet = FnSet(0);

    /// Builds a set from raw bits; bits beyond the PF are dropped.
    pub const fn from_bits(bits: u128) -> Self {
        FnSet(bits & Self::MASK)
    }

    /// Builds a set of virtual functions from a VF bitmap (bit n = VFn).
    pub const fn from_vf_mask(mask: u64) -> Self {
        FnSet(mask as u128)
    }

    /// The raw bits.
    pub const fn bits(self) -> u128 {
        self.0
    }

    /// The VF part of the set as a VF bitmap (bit n = VFn).
    pub const fn vf_mask(self) -> u64 {
        self.0 as u64
    }

    /// Whether the PF is in the set.
    pub const fn has_pf(self) -> bool {
        self.0 & (1u128 << Pfn::PF.0) != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `f` is in the set.
    pub const fn contains(self, f: Pfn) -> bool {
        self.0 & (1u128 << f.0) != 0
    }

    /// Adds `f`.
    pub fn insert(&mut self, f: Pfn) {
        self.0 |= 1u128 << f.0;
    }

    /// Removes `f`.
    pub fn remove(&mut self, f: Pfn) {
        self.0 &= !(1u128 << f.0);
    }

    /// Adds every function of `other`.
    pub fn merge(&mut self, other: FnSet) {
        self.0 |= other.0;
    }

    /// Removes and returns the function with the lowest index.
    pub fn pop_first(&mut self) -> Option<Pfn> {
        if self.0 == 0 {
            return None;
        }
        let i = self.0.trailing_zeros() as u8;
        self.0 &= !(1u128 << i);
        Some(Pfn(i))
    }

    /// Number of functions in the set.
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }
}

/// A 64-byte admin submission queue entry.
#[derive(Clone, Copy)]
pub struct AdminSqe(pub [u32; 16]);

impl AdminSqe {
    /// Opcode (byte 0).
    pub const fn opcode(&self) -> u8 {
        self.0[0] as u8
    }

    /// Command identifier (bytes 2..4), echoed in the completion.
    pub const fn cid(&self) -> u16 {
        (self.0[0] >> 16) as u16
    }

    /// Data pointer PRP entry 1 (bytes 24..32).
    pub const fn prp1(&self) -> u64 {
        self.0[6] as u64 | (self.0[7] as u64) << 32
    }

    /// Command dword `n` (10..=15).
    pub const fn cdw(&self, n: usize) -> u32 {
        self.0[n]
    }

    /// Command dwords 12..=15 as 16 little-endian bytes.
    pub fn cdw12_15_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, dw) in self.0[12..16].iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&dw.to_le_bytes());
        }
        out
    }
}

/// The status of an admin command: the 15-bit NVMe status field
/// (`SC[7:0] | SCT[10:8] << 8 | CRD | M | DNR[14]`), as written to bits
/// 31:17 of completion dword 3.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AdminStatus(pub u16);

impl AdminStatus {
    /// Successful completion.
    pub const SUCCESS: AdminStatus = AdminStatus(0x0000);
    /// Invalid command opcode (DNR).
    pub const INVALID_OPCODE: AdminStatus = AdminStatus(0x4001);
    /// Invalid field in command (DNR).
    pub const INVALID_FIELD: AdminStatus = AdminStatus(0x4002);
    /// Data transfer error (DNR).
    pub const DATA_TRANSFER_ERROR: AdminStatus = AdminStatus(0x4004);
    /// Internal error (DNR).
    pub const INTERNAL_ERROR: AdminStatus = AdminStatus(0x4007);
    /// Completion queue invalid (DNR).
    pub const INVALID_CQ: AdminStatus = AdminStatus(0x4100);
    /// Invalid queue identifier (DNR).
    pub const INVALID_QID: AdminStatus = AdminStatus(0x4101);
    /// Invalid queue size (DNR).
    pub const INVALID_QSIZE: AdminStatus = AdminStatus(0x4102);
    /// Invalid interrupt vector (DNR).
    pub const INVALID_VECTOR: AdminStatus = AdminStatus(0x4108);
    /// Invalid queue deletion (DNR).
    pub const INVALID_QUEUE_DELETION: AdminStatus = AdminStatus(0x410C);

    /// Whether this is [`AdminStatus::SUCCESS`].
    pub const fn is_success(self) -> bool {
        self.0 == 0
    }
}

/// The result of an admin command: completion dword 0 and the status.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AdminCompletion {
    /// Command-specific completion dword 0.
    pub dw0: u32,
    /// Command status.
    pub status: AdminStatus,
}

impl AdminCompletion {
    /// A successful completion with dword 0 = `dw0`.
    pub const fn ok(dw0: u32) -> Self {
        Self {
            dw0,
            status: AdminStatus::SUCCESS,
        }
    }

    /// A failed completion with dword 0 = 0.
    pub const fn err(status: AdminStatus) -> Self {
        Self { dw0: 0, status }
    }
}

/// Errors reported by platform operations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AdminError {
    /// The operation did not finish in time.
    Timeout,
    /// The hardware rejected or failed the operation.
    Hardware,
    /// The peer replied with something other than the expected reply.
    Protocol,
    /// An argument was out of range.
    InvalidArg,
    /// A host memory transfer failed.
    Dma,
    /// No buffer, ring slot or other resource was available.
    NoResource,
}

/// Result of a platform operation.
pub type AdminResult<T> = Result<T, AdminError>;

/// Status code carried in inter-core messages.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IpcStatus(pub u8);

impl IpcStatus {
    /// Success.
    pub const SUCCESS: IpcStatus = IpcStatus(0);
    /// The message is not supported.
    pub const NOT_SUPPORTED: IpcStatus = IpcStatus(1);
    /// A field of the message is invalid.
    pub const INVALID_FIELD: IpcStatus = IpcStatus(2);
    /// The function is not enabled.
    pub const FUNCTION_NOT_ENABLED: IpcStatus = IpcStatus(3);
    /// The operation timed out.
    pub const TIMEOUT: IpcStatus = IpcStatus(4);
    /// The operation failed.
    pub const FAILED: IpcStatus = IpcStatus(5);
    /// The request was deferred; the requester retries later.
    pub const DEFERRED: IpcStatus = IpcStatus(7);

    /// Whether this is [`IpcStatus::SUCCESS`].
    pub const fn is_success(self) -> bool {
        self.0 == 0
    }
}

/// Which of a resource's queue pairs an IO queue is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IoQueueKind {
    /// The HSM (control-path) queue pair.
    Hsm,
    /// The even (high-priority) fast-path queue pair.
    FpEven,
    /// The odd (low-priority) fast-path queue pair.
    FpOdd,
}

/// A device queue (submission/completion pair slot) in the queue hardware.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QueueRef {
    /// The admin queue pair of a function.
    Admin(Pfn),
    /// An IO queue pair of resource `res` (0..=64).
    Io {
        /// Global resource index.
        res: u8,
        /// Queue pair of the resource.
        kind: IoQueueKind,
    },
}

/// Reset that brought up this firmware image.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ResetType {
    /// Power-on (cold) reset.
    Por,
    /// Warm reset: hardware state survives, the host must recover.
    Warm,
    /// Warm reset for an impactless firmware update: hardware state and host
    /// queues survive and the device keeps serving the host.
    FwUpdate,
}

/// Severity of a log message.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// An error.
    Error,
    /// A warning.
    Warn,
    /// Informational.
    Info,
}

/// Device identity reported by Identify.
#[derive(Clone, Copy)]
pub struct Identity {
    /// Firmware package version, ASCII, as provided by the SP.
    pub fw_version: [u8; 32],
    /// SoC identifier, ASCII, as provided by the SP.
    pub soc_id: [u8; 32],
    /// Firmware security version number, little-endian.
    pub svn: [u8; 8],
}

/// One entry of the persistent resource table.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct ResEntry {
    /// Owning function, if any.
    pub owner: Option<Pfn>,
    /// Allocated queues of the resource: submission queues in bits 0..=2
    /// (HSM, fast-path even, fast-path odd) and completion queues in bits
    /// 3..=5 in the same order.
    pub alloc: u8,
}

/// Controller-enable and subsystem-reset changes reported by the queue
/// hardware.
#[derive(Clone, Copy, Default)]
pub struct CtrlEvents {
    /// Functions whose `CC.EN` was written.
    pub en_changed: FnSet,
    /// Functions that received an NVM subsystem reset.
    pub nssr: FnSet,
}

/// A function's controller enable state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CtrlState {
    /// `CC.EN`.
    pub enabled: bool,
    /// `CSTS.RDY`.
    pub ready: bool,
}

/// Saved state of a submission queue (live migration).
#[derive(Clone, Copy, Default)]
pub struct LmSqInfo {
    /// Host queue id.
    pub id: u16,
    /// Queue size (0-based).
    pub len: u16,
    /// Host completion queue id.
    pub cq_id: u16,
    /// Queue base address.
    pub addr: u64,
    /// Consumer index.
    pub head: u16,
    /// Producer index.
    pub tail: u16,
}

/// Saved state of a completion queue (live migration).
#[derive(Clone, Copy, Default)]
pub struct LmCqInfo {
    /// Host queue id.
    pub id: u16,
    /// Queue size (0-based).
    pub len: u16,
    /// Queue base address.
    pub addr: u64,
    /// Interrupts enabled.
    pub ien: bool,
    /// Current phase tag.
    pub phase: bool,
    /// Interrupt vector as programmed (group-relative).
    pub iv: u16,
    /// Consumer index.
    pub head: u16,
    /// Producer index.
    pub tail: u16,
}

/// Saved controller registers (live migration).
#[derive(Clone, Copy, Default)]
pub struct LmCtrlRegs {
    /// Version register.
    pub vs: u32,
    /// Interrupt mask register.
    pub intm: u32,
    /// Controller configuration (`CC`) when saved. Restore does not write
    /// it: the core sets `CC.EN` itself.
    pub config: u32,
    /// Admin queue attributes.
    pub aqa: u32,
    /// Admin submission queue base, low.
    pub asq_lo: u32,
    /// Admin submission queue base, high.
    pub asq_hi: u32,
    /// Admin completion queue base, low.
    pub acq_lo: u32,
    /// Admin completion queue base, high.
    pub acq_hi: u32,
    /// Controller memory buffer location.
    pub cmbloc: u32,
    /// Controller memory buffer size.
    pub cmbsz: u32,
}

/// TDISP error interrupt information.
#[derive(Clone, Copy)]
pub struct TdispInfo {
    /// Functions whose TDISP state moved to ERROR.
    pub fns: FnSet,
    /// Interrupt status and the four captured configuration-request
    /// registers.
    pub regs: [u32; 5],
}

/// Events from the PCIe controller, accumulated since the last call.
#[derive(Clone, Copy, Default)]
pub struct PcieEvents {
    /// PERST# asserted.
    pub perst_down: bool,
    /// PERST# deasserted.
    pub perst_up: bool,
    /// PF function-level reset started.
    pub flr: bool,
    /// VF function-level resets started (bit n = VFn).
    pub vflr: u64,
    /// TDISP error interrupt.
    pub tdisp: Option<TdispInfo>,
    /// IDE stream became insecure (IDE interrupt status).
    pub ide_insecure: Option<u32>,
}

/// PCIe link status.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LinkStatus {
    /// Negotiated speed (1..=5 = 2.5..32 GT/s).
    pub speed: u8,
    /// Negotiated width (lanes).
    pub width: u8,
}

/// CRC-32 (ISO-HDLC: reflected, polynomial 0xEDB88320, initial value and
/// final XOR 0xFFFF_FFFF) of `data`, continuing from `crc` (start with 0).
pub fn crc32(crc: u32, data: &[u8]) -> u32 {
    let mut crc = !crc;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
