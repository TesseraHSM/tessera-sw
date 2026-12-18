// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The tracing facade's debug-log contract, which platforms and their host
//! tools share: the log policy ([`HsmLogPolicy`]), the policy that the build
//! selects ([`HsmBuildLogPolicy`]), and the rules that a call's target and
//! message follow ([`target_ok`], [`message_ok`], and [`piece`]). It has no
//! dependencies, so that a host tool can check a message map by the rules
//! that the facade applies when a call compiles.

#![no_std]

mod debug_log;
mod rules;

pub use debug_log::*;
pub use rules::*;
