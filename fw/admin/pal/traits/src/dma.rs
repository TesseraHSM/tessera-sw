// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host memory copies.

use crate::types::*;

/// Copies between firmware memory and a function's host memory.
///
/// The host region is one physically contiguous range starting at
/// `host_addr`. A call returns only once its copy is over: the caller's
/// function can then be torn down, and the host reuse the buffer. A copy the
/// platform cannot finish stops the core (the device is reset).
pub trait AdminDma {
    /// Copies `data` to host memory.
    async fn dma_to_host(&self, pfn: Pfn, host_addr: u64, data: &[u8]) -> AdminResult<()>;

    /// Copies host memory into `data`.
    async fn dma_from_host(&self, pfn: Pfn, host_addr: u64, data: &mut [u8]) -> AdminResult<()>;

    /// Copies `len` bytes of host memory into the firmware-update buffer
    /// shared with the SP (see [`crate::AdminSp::sp_fw_update`]).
    async fn dma_from_host_to_fw(&self, pfn: Pfn, host_addr: u64, len: usize) -> AdminResult<()>;

    /// Copies the first `len` bytes of the firmware-update buffer to host
    /// memory.
    async fn dma_fw_to_host(&self, pfn: Pfn, host_addr: u64, len: usize) -> AdminResult<()>;
}
