// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Validated access to caller-supplied pointers.
//!
//! Every pointer a CNG caller passes is checked here before use: null
//! pointers, oversized lengths, unterminated strings and malformed buffer
//! descriptors are rejected with `NTE_INVALID_PARAMETER`. The remaining
//! contract, that a non-null pointer is valid for its stated length during
//! the call, is the caller's under the NCrypt API and cannot be checked by an
//! in-process provider.
//!
//! Output buffers follow the CNG convention in one place: a null output
//! pointer is a size query, a short buffer returns `NTE_BUFFER_TOO_SMALL`
//! with the required size, and the result length is always reported.

#![allow(unsafe_code)]

use std::ffi::c_void;

use windows::Win32::Security::Cryptography::BCryptBuffer;
use windows::Win32::Security::Cryptography::BCryptBufferDesc;
use windows::core::PCWSTR;

use crate::error::KspError;
use crate::error::KspResult;

/// Largest single input the provider accepts.
pub const MAX_INPUT_LEN: u32 = 64 * 1024 * 1024;

/// Longest string (in UTF-16 code units, excluding the terminator) accepted
/// for names and property identifiers.
pub const MAX_STRING_CHARS: usize = 1024;

/// Largest number of entries accepted in an `NCryptBufferDesc`.
pub const MAX_BUFFER_DESC_ENTRIES: u32 = 64;

/// The only `NCryptBufferDesc` version CNG defines.
pub const NCRYPTBUFFER_VERSION: u32 = 0;

/// Whether two caller buffers share any byte.
pub fn overlaps(a: *const u8, a_len: u32, b: *const u8, b_len: u32) -> bool {
    let (a, b) = (a as usize, b as usize);
    a != 0
        && b != 0
        && a_len != 0
        && b_len != 0
        && a < b.saturating_add(b_len as usize)
        && b < a.saturating_add(a_len as usize)
}

/// Borrows an input buffer that may share memory with an output buffer.
///
/// CNG allows in-place operation (`pbInput == pbOutput`). When the ranges
/// overlap, the input is copied first, so the provider never holds a shared
/// and a mutable borrow of the same bytes.
///
/// # Safety
///
/// As [`input`]; `out`/`out_len` describe the caller's output buffer.
pub unsafe fn input_aliased<'a>(
    ptr: *const u8,
    len: u32,
    out: *const u8,
    out_len: u32,
) -> KspResult<std::borrow::Cow<'a, [u8]>> {
    // SAFETY: forwarded caller contract.
    let data = unsafe { input(ptr, len) }?;
    Ok(if overlaps(ptr, len, out, out_len) {
        std::borrow::Cow::Owned(data.to_vec())
    } else {
        std::borrow::Cow::Borrowed(data)
    })
}

/// Borrows an optional in/out buffer (IVs, authentication tags).
///
/// # Safety
///
/// A non-null `ptr` must be valid for reads and writes of `len` bytes for
/// `'a` and must not overlap any other buffer of the call.
pub unsafe fn inout<'a>(ptr: *mut u8, len: u32) -> KspResult<Option<&'a mut [u8]>> {
    if ptr.is_null() {
        return if len == 0 {
            Ok(None)
        } else {
            Err(KspError::InvalidParameter)
        };
    }
    if len == 0 || len > MAX_INPUT_LEN {
        return Err(KspError::InvalidParameter);
    }
    // SAFETY: non-null and valid for `len` bytes per the caller contract.
    Ok(Some(unsafe {
        std::slice::from_raw_parts_mut(ptr, len as usize)
    }))
}

/// Borrows an input buffer.
///
/// # Safety
///
/// A non-null `ptr` must be valid for reads of `len` bytes for `'a`.
pub unsafe fn input<'a>(ptr: *const u8, len: u32) -> KspResult<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || len > MAX_INPUT_LEN {
        return Err(KspError::InvalidParameter);
    }
    // SAFETY: non-null and, per the caller contract, valid for `len` bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len as usize) })
}

/// Writes `value` through a required out-pointer.
///
/// # Safety
///
/// A non-null `ptr` must be valid for a write of `T`.
pub unsafe fn write<T>(ptr: *mut T, value: T) -> KspResult<()> {
    if ptr.is_null() {
        return Err(KspError::InvalidParameter);
    }
    // SAFETY: non-null and valid for a write per the caller contract;
    // unaligned writes are tolerated.
    unsafe { ptr.write_unaligned(value) };
    Ok(())
}

/// Reads a `T` from an optional caller structure pointer.
///
/// # Safety
///
/// A non-null `ptr` must be valid for a read of `T`.
pub unsafe fn read_struct<T: Copy>(ptr: *const c_void) -> Option<T> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: non-null and valid for a read of `T` per the caller contract.
    Some(unsafe { ptr.cast::<T>().read_unaligned() })
}

/// Reads an optional NUL-terminated UTF-16 string.
///
/// # Safety
///
/// A non-null `ptr` must point to a readable, NUL-terminated string or to at
/// least [`MAX_STRING_CHARS`] + 1 readable code units.
pub unsafe fn wide_opt(ptr: PCWSTR) -> KspResult<Option<String>> {
    if ptr.is_null() {
        return Ok(None);
    }
    let base = ptr.as_ptr();
    let mut len = 0usize;
    loop {
        if len > MAX_STRING_CHARS {
            return Err(KspError::InvalidParameter);
        }
        // SAFETY: reads stop at the terminator or the bound above.
        if unsafe { base.add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` code units were just read successfully.
    let units = unsafe { std::slice::from_raw_parts(base, len) };
    String::from_utf16(units)
        .map(Some)
        .map_err(|_| KspError::InvalidParameter)
}

/// Reads a required NUL-terminated UTF-16 string.
///
/// # Safety
///
/// As [`wide_opt`].
pub unsafe fn wide(ptr: PCWSTR) -> KspResult<String> {
    // SAFETY: forwarded caller contract.
    unsafe { wide_opt(ptr) }?.ok_or(KspError::InvalidParameter)
}

/// One entry of an `NCryptBufferDesc` parameter list.
#[derive(Debug, Clone, Copy)]
pub struct BufferParam<'a> {
    /// The `NCRYPTBUFFER_*` type.
    pub kind: u32,
    /// The entry's bytes.
    pub data: &'a [u8],
}

/// Reads an optional `NCryptBufferDesc` parameter list.
///
/// # Safety
///
/// A non-null `desc` must point to a valid descriptor whose buffers are
/// valid for their stated lengths for `'a`.
pub unsafe fn buffer_desc<'a>(desc: *const BCryptBufferDesc) -> KspResult<Vec<BufferParam<'a>>> {
    // SAFETY: forwarded caller contract.
    let Some(desc) = (unsafe { read_struct::<BCryptBufferDesc>(desc.cast()) }) else {
        return Ok(Vec::new());
    };
    if desc.ulVersion != NCRYPTBUFFER_VERSION || desc.cBuffers > MAX_BUFFER_DESC_ENTRIES {
        return Err(KspError::InvalidParameter);
    }
    if desc.cBuffers == 0 {
        return Ok(Vec::new());
    }
    if desc.pBuffers.is_null() {
        return Err(KspError::InvalidParameter);
    }
    let mut params = Vec::with_capacity(desc.cBuffers as usize);
    for i in 0..desc.cBuffers as usize {
        // SAFETY: `pBuffers` holds `cBuffers` entries per the caller contract.
        let entry: BCryptBuffer = unsafe { desc.pBuffers.add(i).read_unaligned() };
        // SAFETY: the entry's buffer is valid for `cbBuffer` bytes.
        let data = unsafe { input(entry.pvBuffer.cast::<u8>().cast_const(), entry.cbBuffer) }?;
        params.push(BufferParam {
            kind: entry.BufferType,
            data,
        });
    }
    Ok(params)
}

/// A caller output buffer with its required result-length pointer.
pub struct Output<'a> {
    buf: Option<&'a mut [u8]>,
    result: *mut u32,
}

impl<'a> Output<'a> {
    /// Wraps `pbOutput`/`cbOutput`/`pcbResult`.
    ///
    /// # Safety
    ///
    /// A non-null `ptr` must be valid for writes of `len` bytes and `result`
    /// must be valid for a `u32` write, both for `'a`.
    pub unsafe fn new(ptr: *mut u8, len: u32, result: *mut u32) -> KspResult<Self> {
        if result.is_null() || len > MAX_INPUT_LEN {
            return Err(KspError::InvalidParameter);
        }
        let buf = if ptr.is_null() {
            None
        } else {
            // SAFETY: non-null and valid for `len` bytes per the caller contract.
            Some(unsafe { std::slice::from_raw_parts_mut(ptr, len as usize) })
        };
        Ok(Self { buf, result })
    }

    /// Returns `true` when the caller only asked for the result size.
    pub fn is_query(&self) -> bool {
        self.buf.is_none()
    }

    /// Returns `true` when a buffer was given that cannot hold `needed`
    /// bytes.
    pub fn too_small(&self, needed: usize) -> bool {
        self.buf.as_ref().is_some_and(|buf| buf.len() < needed)
    }

    fn set_result(&mut self, len: usize) -> KspResult<()> {
        let len = u32::try_from(len).map_err(|_| KspError::Internal)?;
        // SAFETY: `result` was checked non-null in `new`.
        unsafe { write(self.result, len) }
    }

    /// Delivers `data`, or its length for a size query.
    pub fn put(self, data: &[u8]) -> KspResult<()> {
        self.fill(data.len(), |out| {
            out.copy_from_slice(data);
            Ok(data.len())
        })
    }

    /// Reports `needed` without producing output; for size queries only.
    pub fn query(mut self, needed: usize) -> KspResult<()> {
        self.set_result(needed)
    }

    /// Produces at most `needed` bytes straight into the caller's buffer.
    ///
    /// `produce` receives exactly `needed` bytes and returns how many it
    /// wrote. A size query reports `needed` without calling it.
    pub fn fill(
        mut self,
        needed: usize,
        produce: impl FnOnce(&mut [u8]) -> KspResult<usize>,
    ) -> KspResult<()> {
        let Some(buf) = self.buf.take() else {
            return self.set_result(needed);
        };
        if buf.len() < needed {
            self.set_result(needed)?;
            return Err(KspError::BufferTooSmall);
        }
        let written = produce(&mut buf[..needed])?;
        if written > needed {
            return Err(KspError::Internal);
        }
        self.set_result(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_rejects_null_with_length() {
        // SAFETY: null pointers are handled without dereference.
        unsafe {
            assert_eq!(input(std::ptr::null(), 0), Ok(&[][..]));
            assert_eq!(input(std::ptr::null(), 4), Err(KspError::InvalidParameter));
        }
    }

    #[test]
    fn wide_reads_terminated_strings_and_bounds_length() {
        let s: Vec<u16> = "ECDSA_P256\0".encode_utf16().collect();
        // SAFETY: `s` is NUL-terminated.
        let parsed = unsafe { wide(PCWSTR(s.as_ptr())) }.expect("string");
        assert_eq!(parsed, "ECDSA_P256");

        let long = vec![b'a' as u16; MAX_STRING_CHARS + 8];
        // SAFETY: reads stop at the bound, within `long`.
        let result = unsafe { wide(PCWSTR(long.as_ptr())) };
        assert_eq!(result, Err(KspError::InvalidParameter));
        // SAFETY: null is handled without dereference.
        assert_eq!(unsafe { wide_opt(PCWSTR::null()) }, Ok(None));

        let lone_surrogate = [0xD800u16, 0];
        // SAFETY: NUL-terminated.
        let result = unsafe { wide(PCWSTR(lone_surrogate.as_ptr())) };
        assert_eq!(result, Err(KspError::InvalidParameter));
    }

    #[test]
    fn output_follows_cng_size_conventions() {
        let mut result = 0u32;
        // SAFETY: `result` is a valid u32; the null buffer means a query.
        let out = unsafe { Output::new(std::ptr::null_mut(), 0, &mut result) }.expect("output");
        assert!(out.is_query());
        out.put(&[1, 2, 3]).expect("query");
        assert_eq!(result, 3);

        let mut small = [0u8; 2];
        // SAFETY: `small` and `result` are valid for the stated sizes.
        let out = unsafe { Output::new(small.as_mut_ptr(), 2, &mut result) }.expect("output");
        assert_eq!(out.put(&[1, 2, 3]), Err(KspError::BufferTooSmall));
        assert_eq!(result, 3);

        let mut big = [0u8; 8];
        // SAFETY: `big` and `result` are valid for the stated sizes.
        let out = unsafe { Output::new(big.as_mut_ptr(), 8, &mut result) }.expect("output");
        out.put(&[1, 2, 3]).expect("put");
        assert_eq!(result, 3);
        assert_eq!(&big[..3], &[1, 2, 3]);

        // SAFETY: a null result pointer is rejected before use.
        assert!(unsafe { Output::new(big.as_mut_ptr(), 8, std::ptr::null_mut()) }.is_err());
    }

    #[test]
    fn buffer_desc_validates_version_and_entries() {
        let data = [9u8; 4];
        let mut entries = [BCryptBuffer {
            cbBuffer: 4,
            BufferType: 7,
            pvBuffer: data.as_ptr() as *mut c_void,
        }];
        let mut desc = BCryptBufferDesc {
            ulVersion: NCRYPTBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: entries.as_mut_ptr(),
        };
        // SAFETY: `desc` and its entries are valid.
        let params = unsafe { buffer_desc(&desc) }.expect("desc");
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].kind, 7);
        assert_eq!(params[0].data, &data);

        desc.ulVersion = 1;
        // SAFETY: as above.
        assert!(unsafe { buffer_desc(&desc) }.is_err());
        desc.ulVersion = NCRYPTBUFFER_VERSION;
        desc.cBuffers = MAX_BUFFER_DESC_ENTRIES + 1;
        // SAFETY: rejected before reading entries.
        assert!(unsafe { buffer_desc(&desc) }.is_err());
        let mut null_entries = [BCryptBuffer {
            cbBuffer: 4,
            BufferType: 7,
            pvBuffer: std::ptr::null_mut(),
        }];
        desc.pBuffers = null_entries.as_mut_ptr();
        desc.cBuffers = 1;
        // SAFETY: a null entry buffer with a length is rejected.
        assert!(unsafe { buffer_desc(&desc) }.is_err());
        // SAFETY: a null descriptor is an empty list.
        let empty = unsafe { buffer_desc(std::ptr::null()) }.expect("null");
        assert!(empty.is_empty());
    }
}
