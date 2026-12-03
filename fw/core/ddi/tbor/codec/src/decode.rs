// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Zero-copy decoders for TBOR request and response messages.
//!
//! `RequestView` and `ResponseView` borrow the input buffer and provide
//! infallible accessor methods after a single upfront validation pass.

use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;

use crate::toc::*;

// ── RequestView ───────────────────────────────────────────────────────

/// Zero-copy view over a TBOR request message.
///
/// After [`parse()`](Self::parse) succeeds, all accessors are infallible.
/// The view borrows the input buffer for the lifetime `'a`.
#[derive(Debug)]
pub struct RequestView<'a> {
    buf: &'a HsmDmaBuf,
    /// The message's first words, read with one burst by
    /// [`parse()`](Self::parse): the header, then as many of the TOC
    /// entries as fit ([`TOC_CACHED`]), so validating and decoding the
    /// message reads them from here rather than from DMA memory; and, for a
    /// TOC that reaches it, the entry after those (see [`NEXT_TOC_WORD`]).
    head: [u32; HEAD_WORDS],
}

/// What a successful [`RequestView::parse`] read and validated, kept so a
/// later decode of the same, unchanged message can skip validating it
/// again: see [`RequestView::from_head`].
#[derive(Clone, Copy, Debug)]
pub struct RequestHead {
    head: [u32; HEAD_WORDS],
    addr: usize,
    len: usize,
    /// The storage is known to hold the message as the parse saw it (see
    /// [`set_unchanged`](Self::set_unchanged)).
    unchanged: bool,
}

impl RequestHead {
    /// The message's API major and minor revision, as
    /// [`RequestView::api_rev`] reads it: for a reply encoded over the
    /// request, without reading its header out of DMA memory again.
    #[inline]
    pub fn api_rev(&self) -> (u16, u16) {
        let [a, b, c, d] = self.head[0].to_ne_bytes();
        (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]))
    }

    /// Marks whether the storage the parse saw is known to hold the message
    /// unchanged since: while it is, [`RequestView::from_head`] takes the
    /// parse as it is for that storage, without reading the message's head
    /// out of DMA memory again or validating its TOC entries again.
    #[inline]
    pub fn set_unchanged(&mut self, unchanged: bool) {
        self.unchanged = unchanged;
    }
}

/// Words of a request's start a [`RequestView`] keeps.
const HEAD_WORDS: usize = 8;

/// TOC entries a [`RequestView`] keeps after the header: every hot request
/// has no more.
const TOC_CACHED: usize = HEAD_WORDS - REQ_HEADER_LEN / 4;

/// The head word that keeps TOC entry [`TOC_CACHED`], the first past the
/// head, for a TOC that reaches it (a masked-key request's two padded
/// buffers take its TOC to six entries): the header's third word, which no
/// accessor reads. A parse reads the entry once, so validating and decoding
/// the message do not each read it out of DMA memory.
const NEXT_TOC_WORD: usize = 2;

impl<'a> RequestView<'a> {
    /// Parse and structurally validate a request message.
    ///
    /// Validates:
    /// - Minimum buffer size (header + at least 1 TOC entry)
    /// - TOC count consistency with buffer length
    /// - Every known offset/length TOC entry is within the data section
    /// - Fixed-size types have correct lengths (uint32=4, uint64=8)
    ///
    /// Reserved bits are silently ignored per spec.
    pub fn parse(buf: &'a HsmDmaBuf) -> Result<Self, HsmError> {
        Self::parse_with_session_id(buf).map(|(view, _)| view)
    }

    /// [`parse()`](Self::parse), also returning the message's body session
    /// id, which the validation's walk of the TOC finds: `Some` if exactly
    /// one TOC entry is a session id.
    pub fn parse_with_session_id(buf: &'a HsmDmaBuf) -> Result<(Self, Option<u16>), HsmError> {
        // Minimum: 12-byte header + 1 TOC entry = 16 bytes.
        if buf.len() < REQ_HEADER_LEN + 4 {
            return Err(HsmError::TborBufferTooShort);
        }

        let (head, _) = buf.read_head_words();
        let mut view = Self { buf, head };
        // The words read cover every TOC entry up to `TOC_CACHED` that
        // passes this check.
        let toc_count = view.toc_count();
        let min_len = REQ_HEADER_LEN + toc_count * 4;
        if buf.len() < min_len {
            return Err(HsmError::TborMessageTruncated);
        }
        if toc_count > TOC_CACHED {
            // As `read_head_words` would have loaded it.
            view.head[NEXT_TOC_WORD] =
                u32::from_ne_bytes(read_toc_word(buf, REQ_HEADER_LEN, TOC_CACHED).to_be_bytes());
        }

        let data_size = buf.len() - view.data_start();

        // Validate all known offset/length TOC entries.
        let ids = validate_toc_entries(|i| view.toc_word(i), 0..toc_count, data_size)?;

        Ok((view, (ids.count == 1).then_some(ids.id)))
    }

    /// What this parse read and validated, for [`from_head`](Self::from_head).
    #[inline]
    pub fn head(&self) -> RequestHead {
        RequestHead {
            head: self.head,
            addr: self.buf.as_ptr() as usize,
            len: self.buf.len(),
            unchanged: false,
        }
    }

    /// A view of `buf` from an earlier parse's `head`. When `buf` is the
    /// storage that parse saw and still holds the words it kept (the header,
    /// the TOC entries up to [`TOC_CACHED`] and the one after them), those
    /// are not validated again, only the TOC entries past them; otherwise
    /// `buf` is parsed in full ([`parse()`](Self::parse)). Either way every
    /// TOC entry is valid as `buf` holds it, which the views built on this
    /// one, and the mutable decode, read it from. A head marked unchanged
    /// ([`RequestHead::set_unchanged`]) is taken as it is for that storage.
    #[inline]
    pub fn from_head(buf: &'a HsmDmaBuf, head: &RequestHead) -> Result<Self, HsmError> {
        if buf.as_ptr() as usize != head.addr || buf.len() != head.len {
            return Self::parse(buf);
        }
        let view = Self {
            buf,
            head: head.head,
        };
        if head.unchanged {
            return Ok(view);
        }
        let (mut words, _) = buf.read_head_words();
        // The parse validated `toc_count` entries against this length.
        if view.toc_count() > TOC_CACHED {
            words[NEXT_TOC_WORD] =
                u32::from_ne_bytes(read_toc_word(buf, REQ_HEADER_LEN, TOC_CACHED).to_be_bytes());
        }
        if !same_words(&words, &head.head) {
            return Self::parse(buf);
        }
        validate_toc_entries(
            |i| view.toc_word(i),
            TOC_CACHED + 1..view.toc_count(),
            view.data_size(),
        )?;
        Ok(view)
    }

    /// Header byte `i`.
    #[inline]
    fn head_byte(&self, i: usize) -> u8 {
        self.head[i / 4].to_ne_bytes()[i % 4]
    }

    /// API major and minor revision.
    #[inline]
    pub fn api_rev(&self) -> (u16, u16) {
        (
            u16::from_le_bytes([self.head_byte(0), self.head_byte(1)]),
            u16::from_le_bytes([self.head_byte(2), self.head_byte(3)]),
        )
    }

    /// Operation code.
    #[inline]
    pub fn opcode(&self) -> u8 {
        self.head_byte(5)
    }

    /// Number of TOC entries (1–32).
    #[inline]
    pub fn toc_count(&self) -> usize {
        (self.head_byte(4) & 0x1F) as usize + 1
    }

    /// The raw TOC word at `index` (see
    /// [`read_toc_word`](crate::toc::read_toc_word)), from the words
    /// [`parse()`](Self::parse) read when it is among them.
    #[inline]
    pub fn toc_word(&self, index: usize) -> u32 {
        let at = match index {
            i if i < TOC_CACHED => REQ_HEADER_LEN / 4 + i,
            TOC_CACHED => NEXT_TOC_WORD,
            _ => return read_toc_word(self.buf, REQ_HEADER_LEN, index),
        };
        u32::from_be_bytes(self.head[at].to_ne_bytes())
    }

    /// Byte offset where the variable-length data section starts.
    #[inline]
    pub fn data_start(&self) -> usize {
        REQ_HEADER_LEN + self.toc_count() * 4
    }

    /// Size of the variable-length data section.
    #[inline]
    pub fn data_size(&self) -> usize {
        self.buf.len() - self.data_start()
    }

    /// Total message length.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if the message is empty (always `false` for valid messages).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The raw message bytes.
    #[inline]
    pub fn as_bytes(&self) -> &'a HsmDmaBuf {
        self.buf
    }

    /// The raw 6-bit entry type at the given TOC index.
    #[inline]
    pub fn toc_entry_type(&self, index: usize) -> u8 {
        raw_toc_entry_type(self.toc_word(index))
    }

    /// Decode a single TOC entry at the given index. Infallible after parse().
    #[inline]
    pub fn toc_entry(&self, index: usize) -> TocEntry<'a> {
        decode_toc_word(self.buf, self.toc_word(index), self.data_start())
    }

    /// Iterate all TOC entries in wire order.
    pub fn toc_iter(&self) -> impl Iterator<Item = TocEntry<'a>> + '_ {
        let count = self.toc_count();
        let data_start = self.data_start();
        (0..count).map(move |i| decode_toc_word(self.buf, self.toc_word(i), data_start))
    }

    /// The raw variable-length data section.
    #[inline]
    pub fn data_section(&self) -> &'a HsmDmaBuf {
        &self.buf[self.data_start()..]
    }
}

// ── ResponseView ───────────────────────────────────────────────────────

/// Zero-copy view over a TBOR response message.
///
/// After [`parse()`](Self::parse) succeeds, all accessors are infallible.
#[derive(Debug)]
pub struct ResponseView<'a> {
    buf: &'a HsmDmaBuf,
    /// The header's first two words, read
    /// once by [`parse()`](Self::parse).
    head: [u8; 8],
}

impl<'a> ResponseView<'a> {
    /// Parse and structurally validate a response message.
    ///
    /// Validates:
    /// - Minimum buffer size (header + at least 1 TOC entry)
    /// - TOC count consistency with buffer length
    /// - Every known offset/length TOC entry is within the data section
    /// - Fixed-size types have correct lengths (uint32=4, uint64=8)
    ///
    /// Reserved bits are silently ignored per spec.
    pub fn parse(buf: &'a HsmDmaBuf) -> Result<Self, HsmError> {
        // Minimum: 12-byte header + 1 TOC entry = 16 bytes.
        if buf.len() < RESP_HEADER_LEN + 4 {
            return Err(HsmError::TborBufferTooShort);
        }

        let mut head = [0u8; 8];
        head.copy_from_slice(&buf[..8]);
        let toc_count = (head[4] & 0x1F) as usize + 1;
        let min_len = RESP_HEADER_LEN + toc_count * 4;
        if buf.len() < min_len {
            return Err(HsmError::TborMessageTruncated);
        }

        let data_start = RESP_HEADER_LEN + toc_count * 4;
        let data_size = buf.len() - data_start;

        validate_toc_entries(
            |i| read_toc_word(buf, RESP_HEADER_LEN, i),
            0..toc_count,
            data_size,
        )?;

        Ok(Self { buf, head })
    }

    /// API major and minor revision.
    #[inline]
    pub fn api_rev(&self) -> (u16, u16) {
        (
            u16::from_le_bytes([self.head[0], self.head[1]]),
            u16::from_le_bytes([self.head[2], self.head[3]]),
        )
    }

    /// Flags byte.
    #[inline]
    pub fn flags(&self) -> u8 {
        self.head[5]
    }

    /// The raw TOC word at `index` (see
    /// [`read_toc_word`](crate::toc::read_toc_word)).
    #[inline]
    pub fn toc_word(&self, index: usize) -> u32 {
        read_toc_word(self.buf, RESP_HEADER_LEN, index)
    }

    /// FIPS_APPROVED flag (bit 0 of flags).
    #[inline]
    pub fn fips_approved(&self) -> bool {
        self.flags() & 0x01 != 0
    }

    /// Status code (4-byte LE unsigned integer).
    #[inline]
    pub fn status(&self) -> u32 {
        u32::from_le_bytes(read_word_bytes(&self.buf[8..]))
    }

    /// Number of TOC entries (1–32).
    #[inline]
    pub fn toc_count(&self) -> usize {
        (self.head[4] & 0x1F) as usize + 1
    }

    /// Byte offset where the variable-length data section starts.
    #[inline]
    pub fn data_start(&self) -> usize {
        RESP_HEADER_LEN + self.toc_count() * 4
    }

    /// Size of the variable-length data section.
    #[inline]
    pub fn data_size(&self) -> usize {
        self.buf.len() - self.data_start()
    }

    /// Total message length.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if the message is empty (always `false` for valid messages).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The raw message bytes.
    #[inline]
    pub fn as_bytes(&self) -> &'a HsmDmaBuf {
        self.buf
    }

    /// The raw 6-bit entry type at the given TOC index.
    #[inline]
    pub fn toc_entry_type(&self, index: usize) -> u8 {
        raw_toc_entry_type(read_toc_word(self.buf, RESP_HEADER_LEN, index))
    }

    /// Decode a single TOC entry at the given index. Infallible after parse().
    #[inline]
    pub fn toc_entry(&self, index: usize) -> TocEntry<'a> {
        decode_toc_entry(self.buf, RESP_HEADER_LEN, index, self.data_start())
    }

    /// Iterate all TOC entries in wire order.
    pub fn toc_iter(&self) -> impl Iterator<Item = TocEntry<'a>> + '_ {
        let count = self.toc_count();
        let data_start = self.data_start();
        (0..count).map(move |i| decode_toc_entry(self.buf, RESP_HEADER_LEN, i, data_start))
    }

    /// The raw variable-length data section.
    #[inline]
    pub fn data_section(&self) -> &'a HsmDmaBuf {
        &self.buf[self.data_start()..]
    }
}

// ── Shared validation ──────────────────────────────────────────────────

/// Whether `a` and `b` hold the same words, compared a word at a time
/// without branching: comparing the arrays calls `memcmp`, which compares
/// them a byte at a time.
#[inline(always)]
fn same_words(a: &[u32; HEAD_WORDS], b: &[u32; HEAD_WORDS]) -> bool {
    a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// Validate TOC entries `entries` for structural correctness.
///
/// For known offset/length types (2, 5, 6, 7): checks offset+length ≤ data_size.
/// For fixed-size types: checks uint32 length == 4, uint64 length == 8.
/// Unknown types (8–63) are silently skipped.
fn validate_toc_entries(
    toc_word: impl Fn(usize) -> u32,
    entries: core::ops::Range<usize>,
    data_size: usize,
) -> Result<SessionIds, HsmError> {
    let mut ids = SessionIds::default();
    for i in entries {
        let word = toc_word(i);
        let entry_type = raw_toc_entry_type(word);

        match entry_type {
            // Session id (0): inline, nothing to validate; counted, for
            // [`RequestView::parse_with_session_id`].
            0 => {
                ids.count += 1;
                ids.id = raw_toc_inline_u16(word);
            }

            // Other inline types (1, 3, 4): no data section reference,
            // nothing to validate.
            1 | 3 | 4 => {}

            // None type (8): inline, all 26 payload bits must be zero.
            8 => {
                if word & 0x03FF_FFFF != 0 {
                    return Err(HsmError::TborInvalidNonePayload);
                }
            }

            // Offset/length types: validate bounds.
            2 | 5 | 6 | 7 | 9 => {
                let length = raw_toc_length(word);
                let offset = raw_toc_offset(word);

                if offset + length > data_size {
                    return Err(HsmError::TborOffsetLengthOutOfBounds);
                }

                // Fixed-size type length checks.
                match entry_type {
                    5 if length != 4 => {
                        return Err(HsmError::TborInvalidFixedLength);
                    }
                    6 if length != 8 => {
                        return Err(HsmError::TborInvalidFixedLength);
                    }
                    _ => {}
                }
            }

            // Unknown types (8–63): silently skip per spec rule 6.
            _ => {}
        }
    }
    Ok(ids)
}

/// The session-id TOC entries a walk of a TOC found: how many, and the
/// last one's id.
#[derive(Clone, Copy, Default)]
struct SessionIds {
    count: usize,
    id: u16,
}
