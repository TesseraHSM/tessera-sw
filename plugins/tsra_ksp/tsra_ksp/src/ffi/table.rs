// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The CNG key storage function table (interface version 4) and its
//! callbacks.
//!
//! Each callback only converts raw arguments into typed values (see
//! [`super::args`]) and calls the safe operation in [`crate::ops`]. Every
//! callback runs inside [`boundary`], which maps errors to `NTE_*` statuses
//! and contains panics so none crosses into the caller.
//!
//! The callbacks are reached only through [`FUNCTION_TABLE`]; their safety
//! contract is the NCrypt key storage provider interface (valid handles of
//! this provider, and pointers valid for the stated lengths), which each
//! argument conversion relies on.

#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::too_many_arguments)]

use std::ffi::c_void;
use std::mem::size_of;
use std::panic::AssertUnwindSafe;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Foundation::NTE_INTERNAL_ERROR;
use windows::Win32::Foundation::NTSTATUS;
use windows::Win32::Foundation::STATUS_INVALID_PARAMETER;
use windows::Win32::Foundation::STATUS_SUCCESS;
use windows::Win32::Security::Cryptography::*;
use windows::core::HRESULT;
use windows::core::PCWSTR;

use super::alloc;
use super::args;
use super::args::Output;
use crate::cng;
use crate::error::KspError;
use crate::error::KspResult;
use crate::ops;
use crate::ops::CipherArgs;
use crate::ops::GcmArgs;
use crate::ops::SignPadding;

/// `NCryptEncapsulate` provider callback (interface version 4).
pub type NCryptEncapsulateFn = Option<
    unsafe extern "system" fn(
        hprovider: NCRYPT_PROV_HANDLE,
        hkey: NCRYPT_KEY_HANDLE,
        pbsecretkey: *mut u8,
        cbsecretkey: u32,
        pcbsecretkey: *mut u32,
        pbciphertext: *mut u8,
        cbciphertext: u32,
        pcbciphertext: *mut u32,
        dwflags: u32,
    ) -> HRESULT,
>;

/// `NCryptDecapsulate` provider callback (interface version 4).
pub type NCryptDecapsulateFn = Option<
    unsafe extern "system" fn(
        hprovider: NCRYPT_PROV_HANDLE,
        hkey: NCRYPT_KEY_HANDLE,
        pbciphertext: *const u8,
        cbciphertext: u32,
        pbsecretkey: *mut u8,
        cbsecretkey: u32,
        pcbsecretkey: *mut u32,
        dwflags: u32,
    ) -> HRESULT,
>;

/// The version-4 table: the version-3 table followed by the KEM callbacks.
#[repr(C)]
pub struct KeyStorageFunctionTable {
    pub base: NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    pub encapsulate: NCryptEncapsulateFn,
    pub decapsulate: NCryptDecapsulateFn,
}

// The KEM slots follow the 29 version-3 callbacks (x64: 0xF0 and 0xF8).
const _: () = assert!(std::mem::offset_of!(KeyStorageFunctionTable, encapsulate) == 0xF0);
const _: () = assert!(std::mem::offset_of!(KeyStorageFunctionTable, decapsulate) == 0xF8);

/// The provider's function table.
pub static FUNCTION_TABLE: KeyStorageFunctionTable = KeyStorageFunctionTable {
    base: NCRYPT_KEY_STORAGE_FUNCTION_TABLE {
        Version: BCRYPT_INTERFACE_VERSION {
            MajorVersion: 4,
            MinorVersion: 0,
        },
        OpenProvider: Some(open_provider),
        OpenKey: Some(open_key),
        CreatePersistedKey: Some(create_persisted_key),
        GetProviderProperty: Some(get_provider_property),
        GetKeyProperty: Some(get_key_property),
        SetProviderProperty: Some(set_provider_property),
        SetKeyProperty: Some(set_key_property),
        FinalizeKey: Some(finalize_key),
        DeleteKey: Some(delete_key),
        FreeProvider: Some(free_provider),
        FreeKey: Some(free_key),
        FreeBuffer: Some(free_buffer),
        Encrypt: Some(encrypt),
        Decrypt: Some(decrypt),
        IsAlgSupported: Some(is_alg_supported),
        EnumAlgorithms: Some(enum_algorithms),
        EnumKeys: Some(enum_keys),
        ImportKey: Some(import_key),
        ExportKey: Some(export_key),
        SignHash: Some(sign_hash),
        VerifySignature: Some(verify_signature),
        PromptUser: Some(prompt_user),
        NotifyChangeKey: Some(notify_change_key),
        SecretAgreement: Some(secret_agreement),
        DeriveKey: Some(derive_key),
        FreeSecret: Some(free_secret),
        KeyDerivation: Some(key_derivation),
        CreateClaim: Some(create_claim),
        VerifyClaim: Some(verify_claim),
    },
    encapsulate: Some(encapsulate),
    decapsulate: Some(decapsulate),
};

/// Runs `f`, mapping its error to an `NTE_*` status and containing panics.
fn boundary(op: &'static str, f: impl FnOnce() -> KspResult<()>) -> HRESULT {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => HRESULT(0),
        Ok(Err(err)) => {
            tracing::debug!(op, %err, "operation failed");
            err.hresult()
        }
        Err(_) => {
            tracing::error!(op, "panic contained at the provider boundary");
            NTE_INTERNAL_ERROR
        }
    }
}

/// CNG entry point: returns the provider's function table.
///
/// # Safety
///
/// `ppfunctiontable` must be null or valid for a pointer write.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetKeyStorageInterface(
    _pszprovidername: PCWSTR,
    ppfunctiontable: *mut *mut NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    _dwflags: u32,
) -> NTSTATUS {
    if ppfunctiontable.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let table = (&FUNCTION_TABLE as *const KeyStorageFunctionTable)
        .cast::<NCRYPT_KEY_STORAGE_FUNCTION_TABLE>()
        .cast_mut();
    // SAFETY: checked non-null; the caller provides a writable slot.
    unsafe { ppfunctiontable.write_unaligned(table) };
    STATUS_SUCCESS
}

// ---------------------------------------------------------------------------
// Padding-information parsing
// ---------------------------------------------------------------------------

/// `BCRYPT_PQDSA_PADDING_INFO` (SDK 10.0.28000 `bcrypt.h`).
#[repr(C)]
#[derive(Clone, Copy)]
struct PqdsaPaddingInfo {
    pb_ctx: *mut u8,
    cb_ctx: u32,
    psz_prehash_alg_id: PCWSTR,
}

const AUTH_INFO_VERSION: u32 = 1;
const AUTH_CHAIN_FLAGS: u32 = 0x1 | 0x2;
const CIPHER_BLOCK_PADDING: u32 = 0x1;
const CIPHER_OTHER_PADDING: u32 = 0x2;

unsafe fn sign_padding<'a>(info: *const c_void, flags: u32) -> KspResult<SignPadding<'a>> {
    let kinds = flags
        & (cng::NCRYPT_PAD_PKCS1_FLAG | cng::NCRYPT_PAD_PSS_FLAG | cng::NCRYPT_PAD_PQDSA_FLAG);
    if kinds.count_ones() > 1 {
        return Err(KspError::BadFlags);
    }
    // SAFETY: (all arms) per the NCrypt contract `info` points to the
    // structure the flag names, and its pointers are valid for the call.
    unsafe {
        match kinds {
            cng::NCRYPT_PAD_PKCS1_FLAG => {
                let pi: BCRYPT_PKCS1_PADDING_INFO =
                    args::read_struct(info).ok_or(KspError::InvalidParameter)?;
                Ok(SignPadding::Pkcs1 {
                    hash: args::wide_opt(pi.pszAlgId)?,
                })
            }
            cng::NCRYPT_PAD_PSS_FLAG => {
                let pi: BCRYPT_PSS_PADDING_INFO =
                    args::read_struct(info).ok_or(KspError::InvalidParameter)?;
                Ok(SignPadding::Pss {
                    hash: args::wide(pi.pszAlgId)?,
                    salt: pi.cbSalt,
                })
            }
            cng::NCRYPT_PAD_PQDSA_FLAG => {
                let pi: PqdsaPaddingInfo =
                    args::read_struct(info).ok_or(KspError::InvalidParameter)?;
                Ok(SignPadding::PqDsa {
                    context: args::input(pi.pb_ctx, pi.cb_ctx)?,
                    prehash: args::wide_opt(pi.psz_prehash_alg_id)?,
                })
            }
            _ => Ok(SignPadding::None),
        }
    }
}

unsafe fn cipher_args<'a>(info: *const c_void, flags: u32) -> KspResult<CipherArgs<'a>> {
    let kinds = flags
        & (cng::NCRYPT_PAD_CIPHER_FLAG | cng::NCRYPT_PAD_OAEP_FLAG | cng::NCRYPT_PAD_PKCS1_FLAG);
    if kinds.count_ones() > 1 {
        return Err(KspError::BadFlags);
    }
    // SAFETY: (all arms) per the NCrypt contract `info` points to the
    // structure the flag names, and its pointers are valid for the call.
    unsafe {
        match kinds {
            cng::NCRYPT_PAD_CIPHER_FLAG => {
                let pi: NCRYPT_CIPHER_PADDING_INFO =
                    args::read_struct(info).ok_or(KspError::InvalidParameter)?;
                if pi.cbSize as usize != size_of::<NCRYPT_CIPHER_PADDING_INFO>() {
                    return Err(KspError::InvalidParameter);
                }
                if pi.dwFlags & !(CIPHER_BLOCK_PADDING | CIPHER_OTHER_PADDING) != 0 {
                    return Err(KspError::BadFlags);
                }
                let gcm = if pi.dwFlags & CIPHER_OTHER_PADDING != 0 {
                    if (pi.cbOtherInfo as usize)
                        < size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>()
                    {
                        return Err(KspError::InvalidParameter);
                    }
                    let auth: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO =
                        args::read_struct(pi.pbOtherInfo.cast_const().cast())
                            .ok_or(KspError::InvalidParameter)?;
                    if auth.cbSize as usize != size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>()
                        || auth.dwInfoVersion != AUTH_INFO_VERSION
                    {
                        return Err(KspError::InvalidParameter);
                    }
                    if auth.dwFlags & AUTH_CHAIN_FLAGS != 0 {
                        // Chained (multi-call) GCM is not offered.
                        return Err(KspError::NotSupported);
                    }
                    Some(GcmArgs {
                        nonce: args::input(auth.pbNonce, auth.cbNonce)?,
                        aad: args::input(auth.pbAuthData, auth.cbAuthData)?,
                        tag: args::inout(auth.pbTag, auth.cbTag)?
                            .ok_or(KspError::InvalidParameter)?,
                    })
                } else {
                    None
                };
                Ok(CipherArgs::Symmetric {
                    padding: pi.dwFlags & CIPHER_BLOCK_PADDING != 0,
                    iv: args::inout(pi.pbIV, pi.cbIV)?,
                    gcm,
                })
            }
            cng::NCRYPT_PAD_OAEP_FLAG => {
                let pi: BCRYPT_OAEP_PADDING_INFO =
                    args::read_struct(info).ok_or(KspError::InvalidParameter)?;
                Ok(CipherArgs::Oaep {
                    hash: args::wide(pi.pszAlgId)?,
                    label: args::input(pi.pbLabel, pi.cbLabel)?,
                })
            }
            cng::NCRYPT_PAD_PKCS1_FLAG => Ok(CipherArgs::Pkcs1),
            _ => Ok(CipherArgs::None),
        }
    }
}

// ---------------------------------------------------------------------------
// Callbacks
// ---------------------------------------------------------------------------

unsafe extern "system" fn open_provider(
    phprovider: *mut NCRYPT_PROV_HANDLE,
    pszprovidername: PCWSTR,
    dwflags: u32,
) -> HRESULT {
    boundary("OpenProvider", || {
        // SAFETY: NCrypt passes a valid string or null.
        let name = unsafe { args::wide_opt(pszprovidername) }?;
        let handle = ops::open_provider(name.as_deref(), dwflags)?;
        // SAFETY: NCrypt passes a writable handle slot.
        unsafe { args::write(phprovider, NCRYPT_PROV_HANDLE(handle)) }
    })
}

unsafe extern "system" fn free_provider(hprovider: NCRYPT_PROV_HANDLE) -> HRESULT {
    boundary("FreeProvider", || ops::free_provider(hprovider.0))
}

unsafe extern "system" fn open_key(
    hprovider: NCRYPT_PROV_HANDLE,
    phkey: *mut NCRYPT_KEY_HANDLE,
    pszkeyname: PCWSTR,
    dwlegacykeyspec: u32,
    dwflags: u32,
) -> HRESULT {
    boundary("OpenKey", || {
        // SAFETY: NCrypt passes a valid string.
        let name = unsafe { args::wide(pszkeyname) }?;
        let handle = ops::open_key(hprovider.0, &name, dwlegacykeyspec, dwflags)?;
        // SAFETY: NCrypt passes a writable handle slot.
        unsafe { args::write(phkey, NCRYPT_KEY_HANDLE(handle)) }
    })
}

unsafe extern "system" fn create_persisted_key(
    hprovider: NCRYPT_PROV_HANDLE,
    phkey: *mut NCRYPT_KEY_HANDLE,
    pszalgid: PCWSTR,
    pszkeyname: PCWSTR,
    dwlegacykeyspec: u32,
    dwflags: u32,
) -> HRESULT {
    boundary("CreatePersistedKey", || {
        // SAFETY: NCrypt passes valid strings (the name may be null).
        let (alg, name) = unsafe { (args::wide(pszalgid)?, args::wide_opt(pszkeyname)?) };
        let handle = ops::create_persisted_key(
            hprovider.0,
            &alg,
            name.as_deref(),
            dwlegacykeyspec,
            dwflags,
        )?;
        // SAFETY: NCrypt passes a writable handle slot.
        unsafe { args::write(phkey, NCRYPT_KEY_HANDLE(handle)) }
    })
}

unsafe extern "system" fn get_provider_property(
    hprovider: NCRYPT_PROV_HANDLE,
    pszproperty: PCWSTR,
    pboutput: *mut u8,
    cboutput: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("GetProviderProperty", || {
        // SAFETY: NCrypt passes a valid string and output buffers.
        let (property, out) = unsafe {
            (
                args::wide(pszproperty)?,
                Output::new(pboutput, cboutput, pcbresult)?,
            )
        };
        out.put(&ops::get_provider_property(hprovider.0, &property, dwflags)?.encode())
    })
}

unsafe extern "system" fn get_key_property(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pszproperty: PCWSTR,
    pboutput: *mut u8,
    cboutput: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("GetKeyProperty", || {
        // SAFETY: NCrypt passes a valid string and output buffers.
        let (property, out) = unsafe {
            (
                args::wide(pszproperty)?,
                Output::new(pboutput, cboutput, pcbresult)?,
            )
        };
        out.put(&ops::get_key_property(hprovider.0, hkey.0, &property, dwflags)?.encode())
    })
}

unsafe extern "system" fn set_provider_property(
    hprovider: NCRYPT_PROV_HANDLE,
    pszproperty: PCWSTR,
    pbinput: *const u8,
    cbinput: u32,
    dwflags: u32,
) -> HRESULT {
    boundary("SetProviderProperty", || {
        // SAFETY: NCrypt passes a valid string and input buffer.
        let (property, input) =
            unsafe { (args::wide(pszproperty)?, args::input(pbinput, cbinput)?) };
        ops::set_provider_property(hprovider.0, &property, input, dwflags)
    })
}

unsafe extern "system" fn set_key_property(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pszproperty: PCWSTR,
    pbinput: *const u8,
    cbinput: u32,
    dwflags: u32,
) -> HRESULT {
    boundary("SetKeyProperty", || {
        // SAFETY: NCrypt passes a valid string and input buffer.
        let (property, input) =
            unsafe { (args::wide(pszproperty)?, args::input(pbinput, cbinput)?) };
        ops::set_key_property(hprovider.0, hkey.0, &property, input, dwflags)
    })
}

unsafe extern "system" fn finalize_key(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    dwflags: u32,
) -> HRESULT {
    boundary("FinalizeKey", || {
        ops::finalize_key(hprovider.0, hkey.0, dwflags)
    })
}

unsafe extern "system" fn delete_key(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    dwflags: u32,
) -> HRESULT {
    boundary("DeleteKey", || {
        ops::delete_key(hprovider.0, hkey.0, dwflags)
    })
}

unsafe extern "system" fn free_key(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
) -> HRESULT {
    boundary("FreeKey", || ops::free_key(hprovider.0, hkey.0))
}

unsafe extern "system" fn free_buffer(pvinput: *mut c_void) -> HRESULT {
    boundary("FreeBuffer", || alloc::free(pvinput))
}

unsafe fn crypt(
    op: &'static str,
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pbinput: *const u8,
    cbinput: u32,
    ppaddinginfo: *const c_void,
    pboutput: *mut u8,
    cboutput: u32,
    pcbresult: *mut u32,
    dwflags: u32,
    encrypt: bool,
) -> HRESULT {
    boundary(op, || {
        // SAFETY: NCrypt passes valid buffers and padding information; an
        // input overlapping the output is copied before the output is
        // borrowed.
        unsafe {
            let input = args::input_aliased(pbinput, cbinput, pboutput, cboutput)?;
            let padding = cipher_args(ppaddinginfo, dwflags)?;
            let out = Output::new(pboutput, cboutput, pcbresult)?;
            ops::crypt(hprovider.0, hkey.0, padding, &input, out, dwflags, encrypt)
        }
    })
}

unsafe extern "system" fn encrypt(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pbinput: *const u8,
    cbinput: u32,
    ppaddinginfo: *const c_void,
    pboutput: *mut u8,
    cboutput: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    // SAFETY: forwarded NCrypt contract.
    unsafe {
        crypt(
            "Encrypt",
            hprovider,
            hkey,
            pbinput,
            cbinput,
            ppaddinginfo,
            pboutput,
            cboutput,
            pcbresult,
            dwflags,
            true,
        )
    }
}

unsafe extern "system" fn decrypt(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pbinput: *const u8,
    cbinput: u32,
    ppaddinginfo: *const c_void,
    pboutput: *mut u8,
    cboutput: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    // SAFETY: forwarded NCrypt contract.
    unsafe {
        crypt(
            "Decrypt",
            hprovider,
            hkey,
            pbinput,
            cbinput,
            ppaddinginfo,
            pboutput,
            cboutput,
            pcbresult,
            dwflags,
            false,
        )
    }
}

unsafe extern "system" fn is_alg_supported(
    hprovider: NCRYPT_PROV_HANDLE,
    pszalgid: PCWSTR,
    dwflags: u32,
) -> HRESULT {
    boundary("IsAlgSupported", || {
        // SAFETY: NCrypt passes a valid string.
        let alg = unsafe { args::wide(pszalgid) }?;
        ops::is_alg_supported(hprovider.0, &alg, dwflags)
    })
}

unsafe extern "system" fn enum_algorithms(
    hprovider: NCRYPT_PROV_HANDLE,
    dwalgclass: u32,
    pdwalgcount: *mut u32,
    ppalglist: *mut *mut NCryptAlgorithmName,
    dwflags: u32,
) -> HRESULT {
    boundary("EnumAlgorithms", || {
        if pdwalgcount.is_null() || ppalglist.is_null() {
            return Err(KspError::InvalidParameter);
        }
        let entries = ops::enum_algorithms(hprovider.0, dwalgclass, dwflags)?;
        let (list, count) = alloc::algorithm_names(&entries)?;
        // SAFETY: both out-pointers were checked non-null.
        unsafe {
            args::write(pdwalgcount, count)?;
            args::write(ppalglist, list)
        }
    })
}

unsafe extern "system" fn enum_keys(
    hprovider: NCRYPT_PROV_HANDLE,
    pszscope: PCWSTR,
    ppkeyname: *mut *mut NCryptKeyName,
    ppenumstate: *mut *mut c_void,
    dwflags: u32,
) -> HRESULT {
    boundary("EnumKeys", || {
        if ppkeyname.is_null() || ppenumstate.is_null() {
            return Err(KspError::InvalidParameter);
        }
        // SAFETY: valid string or null; `ppenumstate` checked non-null.
        let (scope, state) = unsafe { (args::wide_opt(pszscope)?, ppenumstate.read_unaligned()) };
        let provider_id = ops::provider_id(hprovider.0)?;
        let state = if state.is_null() {
            let (owner, entries) = ops::list_keys(hprovider.0, scope.as_deref(), dwflags)?;
            let state = alloc::new_enum_state(alloc::EnumKeysState {
                provider_id: owner,
                entries,
                next: 0,
            });
            // SAFETY: checked non-null.
            unsafe { args::write(ppenumstate, state) }?;
            state
        } else {
            state
        };
        let next = alloc::with_enum_state(state, |s| {
            if s.provider_id != provider_id {
                return Err(KspError::InvalidParameter);
            }
            let entry = s
                .entries
                .get(s.next)
                .cloned()
                .ok_or(KspError::NoMoreItems)?;
            s.next += 1;
            Ok(entry)
        })?;
        let name = alloc::key_name(&next.0, &next.1, next.2)?;
        // SAFETY: checked non-null.
        unsafe { args::write(ppkeyname, name) }
    })
}

unsafe extern "system" fn import_key(
    hprovider: NCRYPT_PROV_HANDLE,
    himportkey: NCRYPT_KEY_HANDLE,
    pszblobtype: PCWSTR,
    pparameterlist: *const BCryptBufferDesc,
    phkey: *mut NCRYPT_KEY_HANDLE,
    pbdata: *const u8,
    cbdata: u32,
    dwflags: u32,
) -> HRESULT {
    boundary("ImportKey", || {
        // SAFETY: NCrypt passes a valid string, descriptor and data buffer.
        let (blob_type, params, data) = unsafe {
            (
                args::wide(pszblobtype)?,
                args::buffer_desc(pparameterlist)?,
                args::input(pbdata, cbdata)?,
            )
        };
        let handle = ops::import_key(
            hprovider.0,
            himportkey.0,
            &blob_type,
            &params,
            data,
            dwflags,
        )?;
        // SAFETY: NCrypt passes a writable handle slot.
        unsafe { args::write(phkey, NCRYPT_KEY_HANDLE(handle)) }
    })
}

unsafe extern "system" fn export_key(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    hexportkey: NCRYPT_KEY_HANDLE,
    pszblobtype: PCWSTR,
    pparameterlist: *const BCryptBufferDesc,
    pboutput: *mut u8,
    cboutput: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("ExportKey", || {
        // SAFETY: NCrypt passes a valid string, descriptor and output.
        let (blob_type, _params, out) = unsafe {
            (
                args::wide(pszblobtype)?,
                args::buffer_desc(pparameterlist)?,
                Output::new(pboutput, cboutput, pcbresult)?,
            )
        };
        ops::export_key(hprovider.0, hkey.0, hexportkey.0, &blob_type, out, dwflags)
    })
}

unsafe extern "system" fn sign_hash(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    ppaddinginfo: *const c_void,
    pbhashvalue: *const u8,
    cbhashvalue: u32,
    pbsignature: *mut u8,
    cbsignature: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("SignHash", || {
        // SAFETY: NCrypt passes valid buffers and padding information.
        unsafe {
            let hash = args::input_aliased(pbhashvalue, cbhashvalue, pbsignature, cbsignature)?;
            let padding = sign_padding(ppaddinginfo, dwflags)?;
            let out = Output::new(pbsignature, cbsignature, pcbresult)?;
            ops::sign_hash(hprovider.0, hkey.0, padding, &hash, out, dwflags)
        }
    })
}

unsafe extern "system" fn verify_signature(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    ppaddinginfo: *const c_void,
    pbhashvalue: *const u8,
    cbhashvalue: u32,
    pbsignature: *const u8,
    cbsignature: u32,
    dwflags: u32,
) -> HRESULT {
    boundary("VerifySignature", || {
        // SAFETY: NCrypt passes valid buffers and padding information.
        unsafe {
            let hash = args::input(pbhashvalue, cbhashvalue)?;
            let signature = args::input(pbsignature, cbsignature)?;
            let padding = sign_padding(ppaddinginfo, dwflags)?;
            ops::verify_signature(hprovider.0, hkey.0, padding, hash, signature, dwflags)
        }
    })
}

unsafe extern "system" fn prompt_user(
    _hprovider: NCRYPT_PROV_HANDLE,
    _hkey: NCRYPT_KEY_HANDLE,
    _pszoperation: PCWSTR,
    _dwflags: u32,
) -> HRESULT {
    boundary("PromptUser", || Err(KspError::NotSupported))
}

unsafe extern "system" fn notify_change_key(
    _hprovider: NCRYPT_PROV_HANDLE,
    _phevent: *mut HANDLE,
    _dwflags: u32,
) -> HRESULT {
    boundary("NotifyChangeKey", || Err(KspError::NotSupported))
}

unsafe extern "system" fn secret_agreement(
    hprovider: NCRYPT_PROV_HANDLE,
    hprivkey: NCRYPT_KEY_HANDLE,
    hpubkey: NCRYPT_KEY_HANDLE,
    phagreedsecret: *mut NCRYPT_SECRET_HANDLE,
    dwflags: u32,
) -> HRESULT {
    boundary("SecretAgreement", || {
        let handle = ops::secret_agreement(hprovider.0, hprivkey.0, hpubkey.0, dwflags)?;
        // SAFETY: NCrypt passes a writable handle slot.
        unsafe { args::write(phagreedsecret, NCRYPT_SECRET_HANDLE(handle)) }
    })
}

unsafe extern "system" fn derive_key(
    hprovider: NCRYPT_PROV_HANDLE,
    hsharedsecret: NCRYPT_SECRET_HANDLE,
    pwszkdf: PCWSTR,
    pparameterlist: *const BCryptBufferDesc,
    pbderivedkey: *mut u8,
    cbderivedkey: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("DeriveKey", || {
        // SAFETY: NCrypt passes a valid KDF name, descriptor and output.
        unsafe {
            let kdf = args::wide(pwszkdf)?;
            let params = args::buffer_desc(pparameterlist)?;
            let out = Output::new(pbderivedkey, cbderivedkey, pcbresult)?;
            ops::derive_key(hprovider.0, hsharedsecret.0, &kdf, &params, out, dwflags)
        }
    })
}

unsafe extern "system" fn free_secret(
    hprovider: NCRYPT_PROV_HANDLE,
    hsharedsecret: NCRYPT_SECRET_HANDLE,
) -> HRESULT {
    boundary("FreeSecret", || {
        ops::free_secret(hprovider.0, hsharedsecret.0)
    })
}

unsafe extern "system" fn key_derivation(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pparameterlist: *const BCryptBufferDesc,
    pbderivedkey: *mut u8,
    cbderivedkey: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("KeyDerivation", || {
        // SAFETY: NCrypt passes a valid descriptor and output buffer.
        unsafe {
            let params = args::buffer_desc(pparameterlist)?;
            let out = Output::new(pbderivedkey, cbderivedkey, pcbresult)?;
            ops::key_derivation(hprovider.0, hkey.0, &params, out, dwflags)
        }
    })
}

unsafe extern "system" fn create_claim(
    hprov: NCRYPT_PROV_HANDLE,
    hsubjectkey: NCRYPT_KEY_HANDLE,
    hauthoritykey: NCRYPT_KEY_HANDLE,
    dwclaimtype: u32,
    pparameterlist: *const BCryptBufferDesc,
    pbclaimblob: *mut u8,
    cbclaimblob: u32,
    pcbresult: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("CreateClaim", || {
        // SAFETY: NCrypt passes a valid descriptor and output buffer.
        unsafe {
            let params = args::buffer_desc(pparameterlist)?;
            let out = Output::new(pbclaimblob, cbclaimblob, pcbresult)?;
            ops::create_claim(
                hprov.0,
                hsubjectkey.0,
                hauthoritykey.0,
                dwclaimtype,
                &params,
                out,
                dwflags,
            )
        }
    })
}

unsafe extern "system" fn verify_claim(
    hprov: NCRYPT_PROV_HANDLE,
    hsubjectkey: NCRYPT_KEY_HANDLE,
    hauthoritykey: NCRYPT_KEY_HANDLE,
    dwclaimtype: u32,
    pparameterlist: *const BCryptBufferDesc,
    pbclaimblob: *const u8,
    cbclaimblob: u32,
    poutput: *mut BCryptBufferDesc,
    dwflags: u32,
) -> HRESULT {
    boundary("VerifyClaim", || {
        // SAFETY: NCrypt passes a valid descriptor and claim buffer.
        unsafe {
            let params = args::buffer_desc(pparameterlist)?;
            let blob = args::input(pbclaimblob, cbclaimblob)?;
            ops::verify_claim(
                hprov.0,
                hsubjectkey.0,
                hauthoritykey.0,
                dwclaimtype,
                &params,
                blob,
                !poutput.is_null(),
                dwflags,
            )
        }
    })
}

unsafe extern "system" fn encapsulate(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pbsecretkey: *mut u8,
    cbsecretkey: u32,
    pcbsecretkey: *mut u32,
    pbciphertext: *mut u8,
    cbciphertext: u32,
    pcbciphertext: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("Encapsulate", || {
        if args::overlaps(pbsecretkey, cbsecretkey, pbciphertext, cbciphertext) {
            return Err(KspError::InvalidParameter);
        }
        // SAFETY: NCrypt passes output buffers valid for their lengths,
        // checked not to overlap.
        unsafe {
            let secret = Output::new(pbsecretkey, cbsecretkey, pcbsecretkey)?;
            let ciphertext = Output::new(pbciphertext, cbciphertext, pcbciphertext)?;
            ops::encapsulate(hprovider.0, hkey.0, secret, ciphertext, dwflags)
        }
    })
}

unsafe extern "system" fn decapsulate(
    hprovider: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pbciphertext: *const u8,
    cbciphertext: u32,
    pbsecretkey: *mut u8,
    cbsecretkey: u32,
    pcbsecretkey: *mut u32,
    dwflags: u32,
) -> HRESULT {
    boundary("Decapsulate", || {
        // SAFETY: NCrypt passes a ciphertext and an output buffer valid for
        // their lengths; an overlapping ciphertext is copied first.
        unsafe {
            let ciphertext =
                args::input_aliased(pbciphertext, cbciphertext, pbsecretkey, cbsecretkey)?;
            let out = Output::new(pbsecretkey, cbsecretkey, pcbsecretkey)?;
            ops::decapsulate(hprovider.0, hkey.0, &ciphertext, out, dwflags)
        }
    })
}
