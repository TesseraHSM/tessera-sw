// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host memory copies.

use crate::types::*;

/// Copies between firmware memory and a function's host memory.
///
/// The host region is one physically contiguous range starting at
/// `host_addr`.
pub trait AdminDma {
    /// Copies `data` to host memory.
    async fn dma_to_host(&self, pfn: Pfn, host_addr: u64, data: &[u8]) -> AdminResult<()>;

    /// Copies host memory into `data`.
    async fn dma_from_host(&self, pfn: Pfn, host_addr: u64, data: &mut [u8]) -> AdminResult<()>;
}
