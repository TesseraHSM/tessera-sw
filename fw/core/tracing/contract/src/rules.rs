// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The rules that a debug-log call's target and message follow. The tracing
//! facade's debug-log frontend applies them when a call compiles, and a
//! platform's host tools apply them to its message map.

/// Whether a target matches `[a-z0-9_]+`.
pub const fn target_ok(target: &str) -> bool {
    let bytes = target.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether a message can be part of a symbol name in a linker script and
/// be read back from a link error: it isn't empty, doesn't end with a
/// space, and holds no `"`, `\`, or control character.
pub const fn message_ok(message: &str) -> bool {
    let bytes = message.as_bytes();
    if bytes.is_empty() || bytes[bytes.len() - 1] == b' ' {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'"' || byte == b'\\' || byte.is_ascii_control() {
            return false;
        }
        i += 1;
    }
    true
}

/// One part of a message, from [`piece`].
pub enum Piece {
    /// Text: the message's bytes `start..end`. A doubled brace, `{{` or
    /// `}}`, is one brace of text.
    Text { start: usize, end: usize },
    /// A placeholder: its spec, such as `:x` in `{:x}`, is the message's bytes
    /// `start..end`.
    Placeholder { start: usize, end: usize },
    /// A `{` that no `}` closes.
    Unclosed,
    /// A `}` that closes no placeholder.
    Unpaired,
}

/// The part of `message` that starts at byte `at`, and the byte after it, or
/// `None` at the message's end. A `{` starts a placeholder, which the next
/// `}` closes, and `{{` and `}}` are literal braces. Read a message from byte
/// 0, continuing from each returned byte, so that each part starts and ends
/// on a character boundary.
pub const fn piece(message: &str, at: usize) -> Option<(Piece, usize)> {
    let bytes = message.as_bytes();
    if at >= bytes.len() {
        return None;
    }
    let byte = bytes[at];
    let mut end = at + 1;
    if (byte == b'{' || byte == b'}') && end < bytes.len() && bytes[end] == byte {
        return Some((Piece::Text { start: at, end }, end + 1));
    }
    if byte == b'}' {
        return Some((Piece::Unpaired, end));
    }
    if byte == b'{' {
        while end < bytes.len() && bytes[end] != b'}' {
            end += 1;
        }
        if end == bytes.len() {
            return Some((Piece::Unclosed, end));
        }
        return Some((Piece::Placeholder { start: at + 1, end }, end + 1));
    }
    while end < bytes.len() && bytes[end] != b'{' && bytes[end] != b'}' {
        end += 1;
    }
    Some((Piece::Text { start: at, end }, end))
}
