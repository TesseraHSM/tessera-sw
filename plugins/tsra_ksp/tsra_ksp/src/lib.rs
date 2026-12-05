// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Microsoft Tessera HSM Key Storage Provider.
//!
//! A CNG key storage provider (KSP) that serves NCrypt callers from the TSRA
//! HSM. Private and secret key material never leaves the HSM: keys persist
//! as device-masked blobs and every private operation runs on the device.

#![cfg(windows)]
// LNK4104 asks for `DllRegisterServer` and `DllUnregisterServer` to be PRIVATE
// exports (left out of the import library), which the export list rustc writes
// cannot express; regsvr32 needs them exported by name either way.
#![allow(linker_messages)]

pub mod admin;
mod algorithms;
mod blob;
mod claims;
mod cng;
mod config;
mod device;
mod error;
mod ffi;
mod handles;
mod keys;
mod ops;
mod provider;
mod register;
mod store;
pub mod testing;
mod win;

pub use ffi::table::GetKeyStorageInterface;
pub use register::DllRegisterServer;
pub use register::DllUnregisterServer;
