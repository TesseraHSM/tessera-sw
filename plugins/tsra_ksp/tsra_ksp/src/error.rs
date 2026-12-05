// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Provider error type and its mapping to CNG `SECURITY_STATUS` codes.
//!
//! Every fallible path in the provider returns [`KspError`]. The FFI layer is
//! the only place that converts it into an `HRESULT`, so a status reaching a
//! caller is always one of the documented `NTE_*` values.

use std::fmt;

use tsra_api::HsmError;
use windows::Win32::Foundation::*;
use windows::core::HRESULT;

/// Errors surfaced by the key storage provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KspError {
    /// A parameter is null, malformed or out of range.
    InvalidParameter,
    /// A provider, key or secret handle is not live or belongs elsewhere.
    InvalidHandle,
    /// Unknown or disallowed flags.
    BadFlags,
    /// The caller's output buffer cannot hold the result.
    BufferTooSmall,
    /// The operation is valid CNG but this provider does not offer it.
    NotSupported,
    /// The algorithm is unknown or not offered in the current mode.
    BadAlgorithm,
    /// The named key does not exist.
    KeyNotFound,
    /// A key with the requested name already exists.
    Exists,
    /// The key is not in a state that allows the operation.
    BadKeyState,
    /// Input data is malformed for the operation.
    BadData,
    /// A signature failed verification.
    BadSignature,
    /// A blob or property type does not match the key.
    BadType,
    /// The key's usage or export policy forbids the operation.
    Permission,
    /// Memory allocation failed.
    NoMemory,
    /// The HSM is not ready or the session cannot be established.
    DeviceNotReady,
    /// No HSM partition was found.
    DeviceNotFound,
    /// An input length is wrong for the algorithm.
    BadLength,
    /// The key material or key size is unusable for the operation.
    BadKey,
    /// The property is not set on this object.
    PropertyNotFound,
    /// Enumeration is complete.
    NoMoreItems,
    /// Authenticated decryption failed (tag mismatch).
    DecryptionFailure,
    /// UI would be required but the caller asked for silence.
    SilentContext,
    /// The persisted key record is corrupt or was tampered with.
    KeysetEntryBad,
    /// A device or provider operation failed.
    Fail,
    /// An internal invariant was violated.
    Internal,
}

/// Result alias used throughout the provider.
pub type KspResult<T> = Result<T, KspError>;

impl KspError {
    /// Returns the `SECURITY_STATUS` a CNG caller receives for this error.
    pub fn hresult(self) -> HRESULT {
        match self {
            KspError::InvalidParameter => NTE_INVALID_PARAMETER,
            KspError::InvalidHandle => NTE_INVALID_HANDLE,
            KspError::BadFlags => NTE_BAD_FLAGS,
            KspError::BufferTooSmall => NTE_BUFFER_TOO_SMALL,
            KspError::NotSupported => NTE_NOT_SUPPORTED,
            KspError::BadAlgorithm => NTE_BAD_ALGID,
            KspError::KeyNotFound => NTE_BAD_KEYSET,
            KspError::Exists => NTE_EXISTS,
            KspError::BadKeyState => NTE_BAD_KEY_STATE,
            KspError::BadData => NTE_BAD_DATA,
            KspError::BadSignature => NTE_BAD_SIGNATURE,
            KspError::BadType => NTE_BAD_TYPE,
            KspError::Permission => NTE_PERM,
            KspError::NoMemory => NTE_NO_MEMORY,
            KspError::DeviceNotReady => NTE_DEVICE_NOT_READY,
            KspError::DeviceNotFound => NTE_DEVICE_NOT_FOUND,
            KspError::BadLength => NTE_BAD_LEN,
            KspError::BadKey => NTE_BAD_KEY,
            KspError::PropertyNotFound => NTE_NOT_FOUND,
            KspError::NoMoreItems => NTE_NO_MORE_ITEMS,
            KspError::DecryptionFailure => NTE_DECRYPTION_FAILURE,
            KspError::SilentContext => NTE_SILENT_CONTEXT,
            KspError::KeysetEntryBad => NTE_KEYSET_ENTRY_BAD,
            KspError::Fail => NTE_FAIL,
            KspError::Internal => NTE_INTERNAL_ERROR,
        }
    }
}

impl fmt::Display for KspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} (0x{:08X})", self.hresult().0 as u32)
    }
}

impl std::error::Error for KspError {}

impl From<HsmError> for KspError {
    fn from(err: HsmError) -> Self {
        match err {
            HsmError::InvalidArgument
            | HsmError::IndexOutOfRange
            | HsmError::InvalidTweak
            | HsmError::CryptoInvalidArg
            | HsmError::CryptoInvalidIvLength => KspError::InvalidParameter,
            HsmError::InvalidHandle => KspError::InvalidHandle,
            HsmError::BufferTooSmall | HsmError::CryptoBufferTooSmall => KspError::BufferTooSmall,
            HsmError::InvalidKeySize | HsmError::CryptoInvalidKeyLength => KspError::BadKey,
            HsmError::CryptoInvalidDataLength
            | HsmError::CryptoInputTooLarge
            | HsmError::CryptoCptGcUcErrDataLenInvalid
            | HsmError::CryptoCptRsaUcErrDataLenInvalid => KspError::BadLength,
            HsmError::InvalidKey
            | HsmError::InvalidKeyProps
            | HsmError::KeyClassNotSpecified
            | HsmError::KeyKindNotSpecified => KspError::BadKey,
            HsmError::UnsupportedKeyKind
            | HsmError::UnsupportedAlgorithm
            | HsmError::UnsupportedProperty
            | HsmError::UnsupportedKeyOperation
            | HsmError::UnsupportedApiRevision
            | HsmError::CryptoNotSupported
            | HsmError::CryptoUnsupportedMode
            | HsmError::CryptoInvalidAlg => KspError::NotSupported,
            HsmError::InvalidSignature
            | HsmError::EccVerifyFailed
            | HsmError::CryptoCptRsaUcErrPkcsSignatureInvalid => KspError::BadSignature,
            HsmError::CryptoCptGcUcErrIcvMiscompare | HsmError::AesGcmTagMismatch => {
                KspError::DecryptionFailure
            }
            HsmError::CryptoCptRsaUcErrPkcsDecoding => KspError::BadData,
            HsmError::MaskedKeyDecodeFailed | HsmError::MaskedKeyAuthenticationFailed => {
                KspError::KeysetEntryBad
            }
            HsmError::PropertyNotPresent => KspError::PropertyNotFound,
            HsmError::NotFound | HsmError::KeyNotFound => KspError::KeyNotFound,
            HsmError::DeviceNotReady
            | HsmError::IoAborted
            | HsmError::IoAbortInProgress
            | HsmError::RetryExhausted
            | HsmError::CredentialsNotEstablished
            | HsmError::PartitionNotProvisioned
            | HsmError::SessionNeedsRenegotiation
            | HsmError::InvalidSession
            | HsmError::DefaultPskMustRotate
            | HsmError::DefaultPskChanged => KspError::DeviceNotReady,
            HsmError::DeviceNotAccessible => KspError::DeviceNotFound,
            HsmError::VaultAppLimitReached => KspError::NoMemory,
            HsmError::Panic | HsmError::InternalError => KspError::Internal,
            _ => KspError::Fail,
        }
    }
}

impl From<tsra_crypto::CryptoError> for KspError {
    fn from(err: tsra_crypto::CryptoError) -> Self {
        tracing::debug!(?err, "host crypto error");
        KspError::Fail
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_maps_to_a_failure_hresult() {
        let all = [
            KspError::InvalidParameter,
            KspError::InvalidHandle,
            KspError::BadFlags,
            KspError::BufferTooSmall,
            KspError::NotSupported,
            KspError::BadAlgorithm,
            KspError::KeyNotFound,
            KspError::Exists,
            KspError::BadKeyState,
            KspError::BadData,
            KspError::BadSignature,
            KspError::BadType,
            KspError::Permission,
            KspError::NoMemory,
            KspError::DeviceNotReady,
            KspError::DeviceNotFound,
            KspError::BadLength,
            KspError::BadKey,
            KspError::PropertyNotFound,
            KspError::NoMoreItems,
            KspError::DecryptionFailure,
            KspError::SilentContext,
            KspError::KeysetEntryBad,
            KspError::Fail,
            KspError::Internal,
        ];
        for err in all {
            assert!(err.hresult().is_err(), "{err:?} must map to a failure code");
        }
    }

    #[test]
    fn sdk_errors_map_to_specific_statuses() {
        assert_eq!(
            KspError::from(HsmError::InvalidSignature),
            KspError::BadSignature
        );
        assert_eq!(
            KspError::from(HsmError::CryptoCptGcUcErrIcvMiscompare),
            KspError::DecryptionFailure
        );
        assert_eq!(
            KspError::from(HsmError::AesGcmTagMismatch),
            KspError::DecryptionFailure
        );
        assert_eq!(
            KspError::from(HsmError::MaskedKeyAuthenticationFailed),
            KspError::KeysetEntryBad
        );
        assert_eq!(
            KspError::from(HsmError::UnsupportedKeyOperation),
            KspError::NotSupported
        );
        assert_eq!(KspError::from(HsmError::Panic), KspError::Internal);
    }
}
