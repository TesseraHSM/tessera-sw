// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! FFI layer: validated argument access, caller-owned allocations and the
//! CNG key storage function table.

pub(crate) mod alloc;
pub(crate) mod args;
pub mod table;
