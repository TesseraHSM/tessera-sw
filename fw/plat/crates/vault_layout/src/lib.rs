// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Platform-neutral key-vault layout constants for Uno firmware and std PALs.

#![no_std]

/// Maximum number of vault tables across all partitions.
pub const MAX_TABLE_COUNT: usize = 65;

/// Number of key-entry slots in each vault table.
pub const ENTRIES_PER_TABLE: usize = 128;

/// Bytes available per table for key material and attributes.
pub const BLOB_SIZE: usize = 7040;

/// Attribute bytes prepended to each key in the blob region.
pub const ATTRIBUTES_BLOB_SIZE: usize = 32;

/// Allocation alignment for key data, in bytes.
pub const BLOCK_ALIGNMENT: usize = 8;
