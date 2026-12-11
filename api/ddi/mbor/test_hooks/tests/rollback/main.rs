// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MBOR rollback integration tests, built as a single test binary.
//!
//! Each module arms TriggerIoFailure against one command and checks that the
//! firmware undoes the attempt. Shared capacity and hook helpers live in
//! [`helper`].
//!
//! Run all of them with `cargo test --test rollback`, or one command's tests
//! with a module filter such as `cargo test --test rollback aes::`.

#[allow(clippy::unwrap_used)]
#[path = "../common/mod.rs"]
mod common;
mod helper;

mod aes;
mod bulk;
mod ecc;
mod ecdh;
mod hkdf;
mod kbkdf;
mod open_session;
mod reopen_session;
mod rsa_unwrap;
mod unmask;
