// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! IPC message encoding.
//!
//! A message is 16 little-endian words. Word 0 is the header: opcode
//! `[6:0]`, response flag `[7]`, tag `[15:8]`, status `[19:16]` and
//! payload length in bytes `[31:24]`. The payload follows at byte 4.

use tsra_fw_uno_admin_drivers_ipc::MSG_WORDS;
use tsra_fw_uno_admin_drivers_ipc::Msg;

pub mod op {
    pub const STATE_CHANGE: u8 = 0x00;
    pub const PFN_ENABLE_DISABLE: u8 = 0x05;
    pub const DOE: u8 = 0x40;
    pub const SHUTDOWN: u8 = 0x42;
    pub const STOP_INTERFACE: u8 = 0x43;
    pub const TRIGGER_CRASH: u8 = 0x47;
    pub const TDISP_INTERRUPT: u8 = 0x49;
    pub const RNG_PREPARE: u8 = 0x4C;
    pub const RNG_DONE: u8 = 0x4D;
    pub const SET_RESOURCE: u8 = 0x7F;
}

/// Boot states carried by a state-change message.
pub mod state {
    /// To the HSM: initialize for normal operation.
    pub const NORMAL_BOOT: u8 = 3;
    /// To the HSM: start operating.
    pub const START: u8 = 6;
    /// From the SP: get ready to release the host interface.
    pub const PREPARE_RELEASE: u8 = 0x0A;
    /// From the SP: release the host interface.
    pub const RELEASE: u8 = 0x0B;
}

/// Tag the HSM uses for its random-number-generator self-test requests.
pub const RNG_TAG: u8 = 0x52;

/// Stop-interface payload length.
const STOP_IF_LEN: u8 = 12;

/// Shutdown payload length.
const SHUTDOWN_LEN: u8 = 4;

/// Longest drain time the SP may ask for, in milliseconds.
const MAX_DRAIN_MS: u32 = 60_000;

pub const fn header(opcode: u8, response: bool, tag: u8, status: u8, len: u8) -> u32 {
    (opcode as u32 & 0x7F)
        | (response as u32) << 7
        | (tag as u32) << 8
        | (status as u32 & 0xF) << 16
        | (len as u32) << 24
}

pub const fn opcode(h: u32) -> u8 {
    (h & 0x7F) as u8
}

pub const fn is_response(h: u32) -> bool {
    h & 0x80 != 0
}

pub const fn tag(h: u32) -> u8 {
    (h >> 8) as u8
}

pub const fn status(h: u32) -> u8 {
    ((h >> 16) & 0xF) as u8
}

pub const fn len(h: u32) -> u8 {
    (h >> 24) as u8
}

/// The header of a reply to a request with header `h`.
pub const fn reply_header(h: u32, status: u8) -> u32 {
    (h & !(0xF << 16)) | 0x80 | (status as u32 & 0xF) << 16
}

/// Whether `reply` answers a request with header `request`.
pub fn is_reply_to(reply: &Msg, request: u32) -> bool {
    let h = reply[0];
    is_response(h) && opcode(h) == opcode(request) && tag(h) == tag(request)
}

/// A message with header `h` and the payload `bytes` (from byte 4).
fn with_bytes(h: u32, bytes: &[u8]) -> Msg {
    let mut msg = [0u32; MSG_WORDS];
    msg[0] = h;
    for (i, b) in bytes.iter().enumerate().take((MSG_WORDS - 1) * 4) {
        msg[1 + i / 4] |= u32::from(*b) << ((i % 4) * 8);
    }
    msg
}

pub fn state_change(tag: u8, state: u8) -> Msg {
    with_bytes(header(op::STATE_CHANGE, false, tag, 0, 1), &[state])
}

/// The state a state-change request carries.
pub fn state_of(msg: &Msg) -> Option<u8> {
    let h = msg[0];
    (opcode(h) == op::STATE_CHANGE && !is_response(h) && len(h) >= 1).then_some(msg[1] as u8)
}

pub fn pfn_action(tag: u8, pfn: u8, action: u8) -> Msg {
    with_bytes(
        header(op::PFN_ENABLE_DISABLE, false, tag, 0, 2),
        &[pfn, action],
    )
}

pub fn set_resource(tag: u8, pfn: u8, mask: u128, guid: &[u8; 16]) -> Msg {
    let mut bytes = [0u8; 33];
    bytes[..16].copy_from_slice(&mask.to_le_bytes());
    bytes[16] = pfn;
    bytes[17..].copy_from_slice(guid);
    with_bytes(header(op::SET_RESOURCE, false, tag, 0, 33), &bytes)
}

pub fn shutdown(tag: u8, drain_ms: u32) -> Msg {
    let mut msg = [0u32; MSG_WORDS];
    msg[0] = header(op::SHUTDOWN, false, tag, 0, SHUTDOWN_LEN);
    msg[1] = drain_ms;
    msg
}

pub fn doe(tag: u8, buffer: u32) -> Msg {
    let mut msg = [0u32; MSG_WORDS];
    msg[0] = header(op::DOE, false, tag, 0, 4);
    msg[1] = buffer;
    msg
}

pub fn tdisp(tag: u8, source: u32, vf_mask: u64, pf_mask: u32, regs: &[u32; 5]) -> Msg {
    let mut msg = [0u32; MSG_WORDS];
    msg[0] = header(op::TDISP_INTERRUPT, false, tag, 0, 36);
    msg[1] = source;
    msg[2] = vf_mask as u32;
    msg[3] = (vf_mask >> 32) as u32;
    msg[4] = pf_mask;
    msg[5..10].copy_from_slice(regs);
    msg
}

/// The drain time of an SP shutdown request, if well formed.
pub fn shutdown_drain(msg: &Msg) -> Option<u32> {
    let h = msg[0];
    (len(h) == SHUTDOWN_LEN && msg[1] <= MAX_DRAIN_MS).then_some(msg[1])
}

/// An empty shutdown reply with the SP's tag.
pub fn shutdown_reply(request: u32, status: u8) -> Msg {
    let mut msg = [0u32; MSG_WORDS];
    msg[0] = header(op::SHUTDOWN, true, tag(request), status, SHUTDOWN_LEN);
    msg
}

/// The functions of a stop-interface request (bit 64 = PF), if well
/// formed.
pub fn stop_if_fns(msg: &Msg) -> Option<u128> {
    let h = msg[0];
    if opcode(h) != op::STOP_INTERFACE || len(h) != STOP_IF_LEN || msg[3] > 1 {
        return None;
    }
    let vf = u64::from(msg[1]) | u64::from(msg[2]) << 32;
    Some(u128::from(vf) | u128::from(msg[3]) << 64)
}

/// An empty stop-interface reply with the SP's tag.
pub fn stop_if_reply(request: u32, status: u8) -> Msg {
    let mut msg = [0u32; MSG_WORDS];
    msg[0] = header(op::STOP_INTERFACE, true, tag(request), status, STOP_IF_LEN);
    msg
}

/// A reply echoing `request` (payload included) with `status`.
pub fn echo(request: &Msg, status: u8) -> Msg {
    let mut msg = *request;
    msg[0] = reply_header(request[0], status);
    msg
}

/// A reply with `request`'s header, `status` and no payload.
pub fn bare_reply(request: u32, status: u8) -> Msg {
    let mut msg = [0u32; MSG_WORDS];
    msg[0] = reply_header(request, status);
    msg
}
