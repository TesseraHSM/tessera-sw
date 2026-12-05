// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CNG identifiers used by the provider.
//!
//! Strings are compared after the FFI layer converts the caller's UTF-16
//! input, so they are kept here as `&str`. Values the `windows` crate does
//! not yet carry (the post-quantum additions of SDK 10.0.28000) are defined
//! from `ncrypt.h` and `bcrypt.h` of that SDK.

/// The provider name this DLL registers and answers to.
pub const PROVIDER_NAME: &str = "Microsoft Tessera HSM Key Storage Provider";

/// Provider version reported through `NCRYPT_VERSION_PROPERTY` (major.minor).
pub const PROVIDER_VERSION: u32 = 0x0001_0000;

/// Longest key name accepted, in UTF-16 code units.
pub const MAX_KEY_NAME_CHARS: usize = 255;

// ---------------------------------------------------------------------------
// Algorithm identifiers
// ---------------------------------------------------------------------------

pub const ALG_RSA: &str = "RSA";
pub const ALG_ECDSA: &str = "ECDSA";
pub const ALG_ECDSA_P256: &str = "ECDSA_P256";
pub const ALG_ECDSA_P384: &str = "ECDSA_P384";
pub const ALG_ECDSA_P521: &str = "ECDSA_P521";
pub const ALG_ECDH: &str = "ECDH";
pub const ALG_ECDH_P256: &str = "ECDH_P256";
pub const ALG_ECDH_P384: &str = "ECDH_P384";
pub const ALG_ECDH_P521: &str = "ECDH_P521";
pub const ALG_AES: &str = "AES";
pub const ALG_XTS_AES: &str = "XTS-AES";
pub const ALG_HMAC_SHA256: &str = "HMAC-SHA256";
pub const ALG_HMAC_SHA384: &str = "HMAC-SHA384";
pub const ALG_HMAC_SHA512: &str = "HMAC-SHA512";
pub const ALG_ML_DSA: &str = "ML-DSA";
pub const ALG_ML_KEM: &str = "ML-KEM";

pub const ALG_SHA1: &str = "SHA1";
pub const ALG_SHA256: &str = "SHA256";
pub const ALG_SHA384: &str = "SHA384";
pub const ALG_SHA512: &str = "SHA512";

// Algorithm groups.
pub const GROUP_RSA: &str = "RSA";
pub const GROUP_ECDSA: &str = "ECDSA";
pub const GROUP_ECDH: &str = "ECDH";
pub const GROUP_AES: &str = "AES";
pub const GROUP_HMAC: &str = "HMAC";
pub const GROUP_ML_DSA: &str = "MLDSA";
pub const GROUP_ML_KEM: &str = "MLKEM";
pub const GROUP_KEY_DERIVATION: &str = "KEY_DERIVATION";

// Interfaces (`NCRYPT_*_INTERFACE`).
pub const CIPHER_INTERFACE: u32 = 1;
pub const ASYMMETRIC_ENCRYPTION_INTERFACE: u32 = 3;
pub const SECRET_AGREEMENT_INTERFACE: u32 = 4;
pub const SIGNATURE_INTERFACE: u32 = 5;
pub const KEY_DERIVATION_INTERFACE: u32 = 7;
pub const KEY_ENCAPSULATION_INTERFACE: u32 = 8;

// Operations (`NCRYPT_*_OPERATION`).
pub const OP_CIPHER: u32 = 0x01;
pub const OP_ASYMMETRIC_ENCRYPTION: u32 = 0x04;
pub const OP_SECRET_AGREEMENT: u32 = 0x08;
pub const OP_SIGNATURE: u32 = 0x10;
pub const OP_KEY_DERIVATION: u32 = 0x40;
pub const OP_KEY_ENCAPSULATION: u32 = 0x80;
pub const OP_ALL: u32 = OP_CIPHER
    | OP_ASYMMETRIC_ENCRYPTION
    | OP_SECRET_AGREEMENT
    | OP_SIGNATURE
    | OP_KEY_DERIVATION
    | OP_KEY_ENCAPSULATION;

// Chaining modes. CTR and OFB are provider extensions: CNG defines no names.
pub const CHAIN_MODE_CBC: &str = "ChainingModeCBC";
pub const CHAIN_MODE_ECB: &str = "ChainingModeECB";
pub const CHAIN_MODE_CFB: &str = "ChainingModeCFB";
pub const CHAIN_MODE_GCM: &str = "ChainingModeGCM";
pub const CHAIN_MODE_CTR: &str = "ChainingModeCTR";
pub const CHAIN_MODE_OFB: &str = "ChainingModeOFB";
pub const CHAIN_MODE_NA: &str = "ChainingModeN/A";

// ECC curve names (`BCRYPT_ECC_CURVE_*`).
pub const CURVE_P256: &str = "nistP256";
pub const CURVE_P384: &str = "nistP384";
pub const CURVE_P521: &str = "nistP521";
pub const CURVE_SECP256R1: &str = "secP256r1";
pub const CURVE_SECP384R1: &str = "secP384r1";
pub const CURVE_SECP521R1: &str = "secP521r1";

// Post-quantum parameter sets.
pub const PARAM_SET_ML_DSA_44: &str = "44";
pub const PARAM_SET_ML_DSA_65: &str = "65";
pub const PARAM_SET_ML_DSA_87: &str = "87";
pub const PARAM_SET_ML_KEM_512: &str = "512";
pub const PARAM_SET_ML_KEM_768: &str = "768";
pub const PARAM_SET_ML_KEM_1024: &str = "1024";

// ---------------------------------------------------------------------------
// Property identifiers
// ---------------------------------------------------------------------------

pub const PROP_ALGORITHM: &str = "Algorithm Name";
pub const PROP_ALGORITHM_GROUP: &str = "Algorithm Group";
pub const PROP_LENGTH: &str = "Length";
pub const PROP_LENGTHS: &str = "Lengths";
pub const PROP_BLOCK_LENGTH: &str = "Block Length";
pub const PROP_CHAINING_MODE: &str = "Chaining Mode";
pub const PROP_AUTH_TAG_LENGTH: &str = "AuthTagLength";
pub const PROP_EXPORT_POLICY: &str = "Export Policy";
pub const PROP_KEY_USAGE: &str = "Key Usage";
pub const PROP_KEY_TYPE: &str = "Key Type";
pub const PROP_NAME: &str = "Name";
pub const PROP_UNIQUE_NAME: &str = "Unique Name";
pub const PROP_PROVIDER_HANDLE: &str = "Provider Handle";
pub const PROP_IMPL_TYPE: &str = "Impl Type";
pub const PROP_MAX_NAME_LENGTH: &str = "Max Name Length";
pub const PROP_USE_CONTEXT: &str = "Use Context";
pub const PROP_WINDOW_HANDLE: &str = "HWND Handle";
pub const PROP_VERSION: &str = "Version";
pub const PROP_ECC_CURVE_NAME: &str = "ECCCurveName";
pub const PROP_SIGNATURE_LENGTH: &str = "SignatureLength";
pub const PROP_PUBLIC_LENGTH: &str = "PublicKeyLength";
pub const PROP_MESSAGE_BLOCK_LENGTH: &str = "MessageBlockLength";
pub const PROP_PARAMETER_SET_NAME: &str = "ParameterSetName";
pub const PROP_KEM_SHARED_SECRET_LENGTH: &str = "KEMSharedSecretLength";
pub const PROP_KEM_CIPHERTEXT_LENGTH: &str = "KEMCiphertextLength";

// Provider-specific read-only properties.
pub const PROP_TSRA_SESSION_MODE: &str = "TsraSessionMode";
pub const PROP_TSRA_FIRMWARE_VERSION: &str = "TsraFirmwareVersion";
pub const PROP_TSRA_HARDWARE_VERSION: &str = "TsraHardwareVersion";
pub const PROP_TSRA_DRIVER_VERSION: &str = "TsraDriverVersion";
pub const PROP_TSRA_FIPS_MODE: &str = "TsraFipsMode";
pub const PROP_TSRA_DEVICE_PATH: &str = "TsraDevicePath";
/// "StandardZ", "HkdfKdk", "DeviceOrder" or "Unrecognized"; see
/// `keys::derive::KdfInput`.
pub const PROP_TSRA_KDF_INPUT: &str = "TsraKdfInput";

// ---------------------------------------------------------------------------
// Flags
// ---------------------------------------------------------------------------

pub const NCRYPT_NO_PADDING_FLAG: u32 = 0x1;
pub const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x2;
pub const NCRYPT_PAD_OAEP_FLAG: u32 = 0x4;
pub const NCRYPT_PAD_PSS_FLAG: u32 = 0x8;
/// `NCRYPT_PAD_CIPHER_FLAG`: `NCRYPT_CIPHER_PADDING_INFO` for symmetric keys.
pub const NCRYPT_PAD_CIPHER_FLAG: u32 = 0x10;
pub const NCRYPT_PAD_PQDSA_FLAG: u32 = 0x20;
pub const NCRYPT_SILENT_FLAG: u32 = 0x40;
pub const NCRYPT_MLDSA_EXTERNAL_MU_FLAG: u32 = 0x80;
pub const NCRYPT_MACHINE_KEY_FLAG: u32 = 0x20;
pub const NCRYPT_OVERWRITE_KEY_FLAG: u32 = 0x80;
pub const NCRYPT_DO_NOT_FINALIZE_FLAG: u32 = 0x400;
pub const NCRYPT_PERSIST_ONLY_FLAG: u32 = 0x4000_0000;
pub const NCRYPT_PERSIST_FLAG: u32 = 0x8000_0000;
pub const NCRYPT_NO_KEY_VALIDATION: u32 = 0x8;

pub const ALLOW_EXPORT_FLAG: u32 = 0x1;
pub const ALLOW_PLAINTEXT_EXPORT_FLAG: u32 = 0x2;
pub const ALLOW_ARCHIVING_FLAG: u32 = 0x4;
pub const ALLOW_PLAINTEXT_ARCHIVING_FLAG: u32 = 0x8;

pub const ALLOW_DECRYPT_FLAG: u32 = 0x1;
pub const ALLOW_SIGNING_FLAG: u32 = 0x2;
pub const ALLOW_KEY_AGREEMENT_FLAG: u32 = 0x4;
pub const ALLOW_KEY_IMPORT_FLAG: u32 = 0x8;
pub const ALLOW_ALL_USAGES: u32 = 0x00FF_FFFF;

pub const IMPL_HARDWARE_FLAG: u32 = 0x1;

/// `NCRYPT_MACHINE_KEY_FLAG` as reported through `NCRYPT_KEY_TYPE_PROPERTY`.
pub const KEY_TYPE_MACHINE: u32 = 0x20;

// ---------------------------------------------------------------------------
// Blob types and magics
// ---------------------------------------------------------------------------

pub const BLOB_RSA_PUBLIC: &str = "RSAPUBLICBLOB";
pub const BLOB_RSA_PRIVATE: &str = "RSAPRIVATEBLOB";
pub const BLOB_RSA_FULL_PRIVATE: &str = "RSAFULLPRIVATEBLOB";
pub const BLOB_ECC_PUBLIC: &str = "ECCPUBLICBLOB";
pub const BLOB_ECC_PRIVATE: &str = "ECCPRIVATEBLOB";
pub const BLOB_PUBLIC_KEY: &str = "PUBLICBLOB";
pub const BLOB_PRIVATE_KEY: &str = "PRIVATEBLOB";
pub const BLOB_PKCS8_PRIVATE: &str = "PKCS8_PRIVATEKEY";
pub const BLOB_OPAQUE: &str = "OpaqueKeyBlob";
pub const BLOB_CIPHER_KEY: &str = "CipherKeyBlob";
pub const BLOB_PQDSA_PUBLIC: &str = "PQDSAPUBLICBLOB";
pub const BLOB_ML_KEM_PUBLIC: &str = "MLKEMPUBLICBLOB";
/// Provider blob carrying a TSRA masked key (see `blob.rs`).
pub const BLOB_TSRA_MASKED_KEY: &str = "TsraMaskedKeyBlob";
/// A key wrapped with `CKM_RSA_AES_KEY_WRAP` to the partition unwrapping key:
/// a `BCRYPT_PKCS11_RSA_AES_WRAP_BLOB` header, the wrapped key, the OAEP
/// hash name and the OAEP label; the wrapped key's algorithm travels in an
/// `NCRYPTBUFFER_PKCS_ALG_ID` parameter (the AziHSM KSP convention).
pub const BLOB_PKCS11_RSA_AES_WRAP: &str = "PKCS11RsaAesWrapBlob";
/// `NCRYPT_OPAQUETRANSPORT_BLOB`: a public key as SubjectPublicKeyInfo DER.
pub const BLOB_OPAQUE_TRANSPORT: &str = "OpaqueTransport";
/// Name under which `NCryptOpenKey` opens the partition unwrapping key.
pub const BUILTIN_UNWRAP_KEY_NAME: &str = "TSRA_BUILTIN_UNWRAP_KEY";

pub const PKCS11_RSA_AES_WRAP_MAGIC: u32 = 0x5750_4152;
pub const CIPHER_KEY_BLOB_MAGIC: u32 = 0x5248_5043;
pub const RSA_PUBLIC_MAGIC: u32 = 0x3141_5352;
pub const RSA_PRIVATE_MAGIC: u32 = 0x3241_5352;
pub const RSA_FULL_PRIVATE_MAGIC: u32 = 0x3341_5352;
pub const ECDSA_P256_PUBLIC_MAGIC: u32 = 0x3153_4345;
pub const ECDSA_P384_PUBLIC_MAGIC: u32 = 0x3353_4345;
pub const ECDSA_P521_PUBLIC_MAGIC: u32 = 0x3553_4345;
pub const ECDH_P256_PUBLIC_MAGIC: u32 = 0x314B_4345;
pub const ECDH_P384_PUBLIC_MAGIC: u32 = 0x334B_4345;
pub const ECDH_P521_PUBLIC_MAGIC: u32 = 0x354B_4345;
pub const ECDSA_PUBLIC_GENERIC_MAGIC: u32 = 0x5044_4345;
pub const ECDH_PUBLIC_GENERIC_MAGIC: u32 = 0x504B_4345;
pub const ECDSA_P256_PRIVATE_MAGIC: u32 = 0x3253_4345;
pub const ECDSA_P384_PRIVATE_MAGIC: u32 = 0x3453_4345;
pub const ECDSA_P521_PRIVATE_MAGIC: u32 = 0x3653_4345;
pub const ECDH_P256_PRIVATE_MAGIC: u32 = 0x324B_4345;
pub const ECDH_P384_PRIVATE_MAGIC: u32 = 0x344B_4345;
pub const ECDH_P521_PRIVATE_MAGIC: u32 = 0x364B_4345;
pub const ML_DSA_PUBLIC_MAGIC: u32 = 0x4B50_5344;
pub const ML_KEM_PUBLIC_MAGIC: u32 = 0x504B_4C4D;

// ---------------------------------------------------------------------------
// Buffer types (`NCRYPTBUFFER_*` / `KDF_*`)
// ---------------------------------------------------------------------------

pub const KDF_HASH_ALGORITHM: u32 = 0x0;
pub const KDF_LABEL: u32 = 0xD;
pub const KDF_CONTEXT: u32 = 0xE;
pub const KDF_KEYBITLENGTH: u32 = 0x12;
pub const KDF_HKDF_SALT: u32 = 0x13;
pub const KDF_HKDF_INFO: u32 = 0x14;
/// `NCRYPTBUFFER_PKCS_ALG_ID`: algorithm of a key in a wrapped import.
pub const NCRYPTBUFFER_PKCS_ALG_ID: u32 = 43;
/// `NCRYPTBUFFER_PKCS_KEY_NAME`: name to persist an imported key under.
pub const NCRYPTBUFFER_PKCS_KEY_NAME: u32 = 45;
/// `NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE`.
pub const NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE: u32 = 49;

/// Claim type for a TSRA key report (provider-defined range).
pub const CLAIM_TYPE_TSRA_KEY_REPORT: u32 = 0x5453_0001;

/// KDF names for `NCryptDeriveKey`.
pub const KDF_NAME_HKDF: &str = "HKDF";
pub const KDF_NAME_SP800108: &str = "SP800_108_CTR_HMAC";
