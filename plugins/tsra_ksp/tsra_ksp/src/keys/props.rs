// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Encoding and decoding of NCrypt property values.

use crate::error::KspError;
use crate::error::KspResult;

/// A property value as returned to a caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropValue {
    U32(u32),
    Usize(usize),
    /// UTF-16LE, NUL-terminated on the wire.
    Str(String),
    Bytes(Vec<u8>),
}

impl PropValue {
    /// Wire encoding of the value.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            PropValue::U32(v) => v.to_le_bytes().to_vec(),
            PropValue::Usize(v) => v.to_le_bytes().to_vec(),
            PropValue::Str(s) => s
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect(),
            PropValue::Bytes(b) => b.clone(),
        }
    }
}

/// Encodes `[u32]` fields as consecutive little-endian words (for
/// `NCRYPT_SUPPORTED_LENGTHS` and `BCRYPT_KEY_LENGTHS_STRUCT`).
pub fn u32_struct(fields: &[u32]) -> PropValue {
    PropValue::Bytes(fields.iter().flat_map(|v| v.to_le_bytes()).collect())
}

/// Decodes a `DWORD` property input; it must be exactly four bytes.
pub fn decode_u32(input: &[u8]) -> KspResult<u32> {
    let bytes: [u8; 4] = input.try_into().map_err(|_| KspError::InvalidParameter)?;
    Ok(u32::from_le_bytes(bytes))
}

/// Decodes a UTF-16LE string property input, with or without terminator.
pub fn decode_str(input: &[u8]) -> KspResult<String> {
    if !input.len().is_multiple_of(2) || input.len() > crate::ffi::args::MAX_STRING_CHARS * 2 + 2 {
        return Err(KspError::InvalidParameter);
    }
    let units: Vec<u16> = input
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16(&units).map_err(|_| KspError::InvalidParameter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_round_trip_with_terminator() {
        let encoded = PropValue::Str("nistP384".into()).encode();
        assert_eq!(encoded.len(), ("nistP384".len() + 1) * 2);
        assert_eq!(&encoded[encoded.len() - 2..], &[0, 0]);
        assert_eq!(decode_str(&encoded).expect("decode"), "nistP384");
        assert_eq!(
            decode_str(&encoded[..encoded.len() - 2]).expect("no NUL"),
            "nistP384"
        );
        assert!(decode_str(&[0x41]).is_err(), "odd length");
    }

    #[test]
    fn dwords_must_be_four_bytes() {
        assert_eq!(decode_u32(&7u32.to_le_bytes()), Ok(7));
        assert!(decode_u32(&[1, 2, 3]).is_err());
        assert!(decode_u32(&[1, 2, 3, 4, 5]).is_err());
        assert_eq!(u32_struct(&[1, 2]).encode(), vec![1, 0, 0, 0, 2, 0, 0, 0]);
    }
}
