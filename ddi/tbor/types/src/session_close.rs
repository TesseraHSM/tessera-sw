// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host-side wrapper for the TBOR `SessionClose` command.

use crate::tbor;

/// TBOR opcode for `SessionClose`.
pub const TBOR_OP_SESSION_CLOSE: u8 = 0x05;

/// Host-facing TBOR `SessionClose` request.
#[tbor(opcode = TBOR_OP_SESSION_CLOSE, session_ctrl = close)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TborSessionCloseReq {
    /// Session identifier to tear down.
    #[tbor(session_id)]
    pub session_id: u16,
}

/// Host-facing TBOR `SessionClose` response (empty ack).
#[tbor(response)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TborSessionCloseResp;

/// Explicit plaintext cleanup, accepted only for a renegotiating slot.
///
/// Bound as a close to the session it names (see
/// [`TborOpReq::plaintext_session`](crate::TborOpReq::plaintext_session)),
/// so only the handle that holds the session can close it.
#[tbor(opcode = TBOR_OP_SESSION_CLOSE, session_ctrl = no_session, plain_close)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TborSessionClosePlainReq {
    /// Partition-local stale session identifier.
    #[tbor(session_id)]
    pub session_id: u16,
}

/// Plaintext close uses the same acknowledgement as protected close.
pub type TborSessionClosePlainResp = TborSessionCloseResp;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionControlKind;
    use crate::TborOpReq;

    #[test]
    fn plaintext_close_is_bound_to_its_session() {
        let req = TborSessionClosePlainReq { session_id: 5 };
        assert_eq!(
            req.plaintext_session(),
            Some((SessionControlKind::Close, 5))
        );
        // The command itself stays unsealed.
        assert_eq!(req.session_ctrl(), SessionControlKind::NoSession);
        assert_eq!(
            TborSessionCloseReq { session_id: 5 }.plaintext_session(),
            None
        );
    }
}
