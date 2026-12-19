// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows platform services used by the provider.
//!
//! All operating-system calls the provider makes outside NCrypt dispatch
//! live here, so the unsafe surface is small and reviewable:
//!
//! - known folders, and private directories that are created with an
//!   explicit protected DACL and, when they already exist, are accepted only
//!   if they are real directories (not reparse points) owned by SYSTEM,
//!   Administrators or the calling user;
//! - crash-safe file replacement;
//! - secret protection at rest: TPM-bound (an RSA-OAEP key resident in the
//!   Microsoft Platform Crypto Provider) or DPAPI machine scope;
//! - a cross-process named mutex that only SYSTEM, Administrators and, for
//!   per-user state, the calling user can open, and that is refused when
//!   another account created it;
//! - registry and FIPS-policy queries.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs;
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Foundation::E_ACCESSDENIED;
use windows::Win32::Foundation::ERROR_INVALID_OWNER;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Foundation::HLOCAL;
use windows::Win32::Foundation::LocalFree;
use windows::Win32::Foundation::WAIT_ABANDONED;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::Authorization::GetNamedSecurityInfoW;
use windows::Win32::Security::Authorization::GetSecurityInfo;
use windows::Win32::Security::Authorization::SDDL_REVISION_1;
use windows::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows::Win32::Security::Authorization::SE_KERNEL_OBJECT;
use windows::Win32::Security::Cryptography::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows::Win32::Storage::FileSystem::READ_CONTROL;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Registry::*;
use windows::Win32::System::Threading::CreateMutexExW;
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::System::Threading::INFINITE;
use windows::Win32::System::Threading::MUTEX_MODIFY_STATE;
use windows::Win32::System::Threading::OpenProcessToken;
use windows::Win32::System::Threading::ReleaseMutex;
use windows::Win32::System::Threading::SYNCHRONIZATION_SYNCHRONIZE;
use windows::Win32::System::Threading::WaitForSingleObject;
use windows::Win32::UI::Shell::FOLDERID_LocalAppData;
use windows::Win32::UI::Shell::FOLDERID_ProgramData;
use windows::Win32::UI::Shell::KF_FLAG_DEFAULT;
use windows::Win32::UI::Shell::SHGetKnownFolderPath;
use windows::core::GUID;
use windows::core::HRESULT;
use windows::core::HSTRING;
use windows::core::PCWSTR;
use windows::core::PWSTR;
use zeroize::Zeroizing;

use crate::error::KspError;
use crate::error::KspResult;

// ---------------------------------------------------------------------------
// Known folders and private directories
// ---------------------------------------------------------------------------

fn known_folder(id: &GUID) -> KspResult<PathBuf> {
    // SAFETY: `id` is a valid folder GUID; the returned string is freed below.
    let path: PWSTR =
        unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.map_err(|_| KspError::Fail)?;
    // SAFETY: the shell returned a NUL-terminated string.
    let result = unsafe { path.to_string() }.map_err(|_| KspError::Fail);
    // SAFETY: the buffer was allocated by the shell with CoTaskMemAlloc.
    unsafe { CoTaskMemFree(Some(path.0 as *const c_void)) };
    result.map(PathBuf::from)
}

/// `%ProgramData%`.
pub fn program_data_dir() -> KspResult<PathBuf> {
    known_folder(&FOLDERID_ProgramData)
}

/// The calling user's `%LOCALAPPDATA%`.
pub fn local_app_data_dir() -> KspResult<PathBuf> {
    known_folder(&FOLDERID_LocalAppData)
}

/// Who may own an existing private directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerPolicy {
    /// SYSTEM or the Administrators group (machine-wide state).
    SystemOrAdministrators,
    /// SYSTEM, Administrators or the calling user (per-user state).
    SystemAdministratorsOrCurrentUser,
}

/// Protected DACL for machine key and state directories: SYSTEM and
/// Administrators have full control; authenticated users may list and add
/// files; each file's creator gets full control of that file only.
pub const MACHINE_KEYS_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OIIO;FA;;;CO)(A;;0x1000A3;;;AU)";

/// Protected DACL for machine state (credentials, resiliency data):
/// SYSTEM and Administrators only.
pub const MACHINE_STATE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Protected DACL for per-user directories: SYSTEM, Administrators and the
/// creator-owner.
pub const USER_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

/// Ensures `dir` exists as a private directory.
///
/// A missing directory is created (with its parents) under `sddl`. An
/// existing one must be a real directory owned per `owners`, otherwise the
/// call fails rather than trust state another user could control.
pub fn ensure_private_dir(dir: &Path, sddl: &str, owners: OwnerPolicy) -> KspResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() || is_reparse_point(&meta) {
                tracing::error!(path = %dir.display(), "refusing non-directory or reparse point");
                return Err(KspError::Permission);
            }
            check_owner(dir, owners)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                fs::create_dir_all(parent).map_err(|_| KspError::Permission)?;
            }
            create_dir_with_sddl(dir, sddl)
        }
        Err(_) => Err(KspError::Permission),
    }
}

fn create_dir_with_sddl(dir: &Path, sddl: &str) -> KspResult<()> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` is a valid string; `sd` receives a LocalAlloc'd
    // descriptor that is freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|_| KspError::Internal)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: the path is a valid string and `attrs` references a live
    // security descriptor.
    let result = unsafe { CreateDirectoryW(&HSTRING::from(dir.as_os_str()), Some(&attrs)) };
    // SAFETY: `sd` was allocated by the conversion above.
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    match result {
        Ok(()) => Ok(()),
        // Another process created it first: validate like any existing one.
        Err(_) if dir.is_dir() => Ok(()),
        Err(_) => Err(KspError::Permission),
    }
}

fn check_owner(dir: &Path, owners: OwnerPolicy) -> KspResult<()> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the path is valid; `owner` points into `sd`, freed below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(dir.as_os_str()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(KspError::Permission);
    }
    let allowed = owner_allowed(owner, owners);
    // SAFETY: `sd` was allocated by GetNamedSecurityInfoW.
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    if allowed {
        Ok(())
    } else {
        tracing::error!(path = %dir.display(), "refusing directory with an untrusted owner");
        Err(KspError::Permission)
    }
}

/// Whether `owner` may own state under `owners`.
fn owner_allowed(owner: PSID, owners: OwnerPolicy) -> bool {
    is_well_known(owner, WinLocalSystemSid)
        || is_well_known(owner, WinBuiltinAdministratorsSid)
        || (owners == OwnerPolicy::SystemAdministratorsOrCurrentUser && is_current_user(owner))
}

fn is_well_known(sid: PSID, kind: WELL_KNOWN_SID_TYPE) -> bool {
    let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` bytes, enough for any SID.
    if unsafe { CreateWellKnownSid(kind, None, Some(PSID(buf.as_mut_ptr().cast())), &mut len) }
        .is_err()
    {
        return false;
    }
    // SAFETY: both SIDs are valid.
    unsafe { EqualSid(sid, PSID(buf.as_mut_ptr().cast())) }.is_ok()
}

fn is_current_user(sid: PSID) -> bool {
    // SAFETY: both SIDs are valid.
    with_current_user_sid(|user| unsafe { EqualSid(sid, user) }.is_ok()).unwrap_or(false)
}

/// The calling user's SID in string form (`S-1-5-...`).
fn current_user_sid_string() -> KspResult<String> {
    with_current_user_sid(|user| {
        let mut text = PWSTR::null();
        // SAFETY: `user` is a valid SID; `text` is freed below.
        unsafe { ConvertSidToStringSidW(user, &mut text) }.map_err(|_| KspError::Internal)?;
        // SAFETY: on success `text` is a NUL-terminated string.
        let result = unsafe { text.to_string() }.map_err(|_| KspError::Internal);
        // SAFETY: ConvertSidToStringSidW allocated `text` with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
        result
    })?
}

/// Calls `f` with the calling process's user SID.
fn with_current_user_sid<R>(f: impl FnOnce(PSID) -> R) -> KspResult<R> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle of the current process is always valid.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|_| KspError::Internal)?;
    let mut buf = vec![0u64; 64];
    let mut len = 0u32;
    // SAFETY: `buf` holds `buf.len() * 8` bytes, 8-byte aligned.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut len,
        )
    }
    .is_ok();
    // SAFETY: `token` was opened above.
    let _ = unsafe { CloseHandle(token) };
    if !ok {
        return Err(KspError::Internal);
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID
    // points into the buffer.
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    Ok(f(user.User.Sid))
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// Reads a regular file, refusing reparse points.
pub fn read_regular_file(path: &Path) -> KspResult<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => KspError::KeyNotFound,
        _ => KspError::Permission,
    })?;
    if !meta.is_file() || is_reparse_point(&meta) {
        return Err(KspError::KeysetEntryBad);
    }
    fs::read(path).map_err(|_| KspError::Fail)
}

/// Replaces `path` with `data` crash-safely (write, flush, rename).
pub fn write_file_atomic(path: &Path, data: &[u8], unique: u64) -> KspResult<()> {
    let tmp = path.with_extension(format!("tmp{unique:016x}"));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|_| KspError::Fail)
}

// ---------------------------------------------------------------------------
// Secret protection at rest
// ---------------------------------------------------------------------------

/// How a secret file is protected at rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protector {
    /// RSA-OAEP under a non-exportable TPM key (Platform Crypto Provider).
    Tpm,
    /// DPAPI, machine scope.
    Dpapi,
}

const PROTECTOR_TAG_TPM: u8 = 1;
const PROTECTOR_TAG_DPAPI: u8 = 2;

/// Name of the TPM-resident machine key that protects provider secrets.
pub const TPM_PROTECTOR_KEY_NAME: &str = "Microsoft Tessera KSP Secret Protector";

/// Optional DPAPI entropy binding blobs to this provider.
const DPAPI_ENTROPY: &[u8] = b"Microsoft Tessera HSM KSP secret v1";

/// Protects `secret` and returns a self-describing blob.
pub fn protect(protector: Protector, secret: &[u8]) -> KspResult<Vec<u8>> {
    let (tag, payload) = match protector {
        Protector::Tpm => (PROTECTOR_TAG_TPM, tpm_crypt(secret, true)?.to_vec()),
        Protector::Dpapi => (PROTECTOR_TAG_DPAPI, dpapi(secret, true)?.to_vec()),
    };
    let mut out = Vec::with_capacity(payload.len() + 1);
    out.push(tag);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Recovers a secret protected by [`protect`].
pub fn unprotect(blob: &[u8]) -> KspResult<Zeroizing<Vec<u8>>> {
    match blob.split_first() {
        Some((&PROTECTOR_TAG_TPM, payload)) => tpm_crypt(payload, false),
        Some((&PROTECTOR_TAG_DPAPI, payload)) => dpapi(payload, false),
        _ => Err(KspError::KeysetEntryBad),
    }
}

fn dpapi(input: &[u8], protect: bool) -> KspResult<Zeroizing<Vec<u8>>> {
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len()).map_err(|_| KspError::InvalidParameter)?,
        pbData: input.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
    // SAFETY: the input blobs reference live buffers; `out` receives a
    // LocalAlloc'd buffer that is copied and freed below.
    let result = unsafe {
        if protect {
            CryptProtectData(
                &data_in,
                PCWSTR::null(),
                Some(&entropy),
                None,
                None,
                flags,
                &mut out,
            )
        } else {
            CryptUnprotectData(&data_in, None, Some(&entropy), None, None, flags, &mut out)
        }
    };
    result.map_err(|_| KspError::KeysetEntryBad)?;
    // SAFETY: DPAPI returned `cbData` bytes at `pbData`.
    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) };
    let copy = Zeroizing::new(bytes.to_vec());
    // SAFETY: wipe and release the DPAPI output buffer.
    unsafe {
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(Some(HLOCAL(out.pbData.cast())));
    }
    Ok(copy)
}

struct NcryptObject(NCRYPT_HANDLE);

impl Drop for NcryptObject {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by NCrypt and is freed once.
        let _ = unsafe { NCryptFreeObject(self.0) };
    }
}

fn open_tpm_protector_key() -> KspResult<(NcryptObject, NcryptObject)> {
    let mut prov = NCRYPT_PROV_HANDLE::default();
    // SAFETY: valid out-pointer and provider name.
    unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) }
        .map_err(|_| KspError::DeviceNotReady)?;
    let prov_obj = NcryptObject(NCRYPT_HANDLE(prov.0));
    let mut key = NCRYPT_KEY_HANDLE::default();
    // SAFETY: valid provider handle, out-pointer and key name.
    unsafe {
        NCryptOpenKey(
            prov,
            &mut key,
            &HSTRING::from(TPM_PROTECTOR_KEY_NAME),
            CERT_KEY_SPEC(0),
            NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG,
        )
    }
    .map_err(|_| KspError::KeyNotFound)?;
    Ok((prov_obj, NcryptObject(NCRYPT_HANDLE(key.0))))
}

/// Whether the TPM protector key exists and the caller can open it.
pub fn tpm_protector_key_exists() -> bool {
    open_tpm_protector_key().is_ok()
}

/// The protector of a blob [`protect`] produced, without opening it.
pub fn protector_of(blob: &[u8]) -> Option<Protector> {
    match blob.first() {
        Some(&PROTECTOR_TAG_TPM) => Some(Protector::Tpm),
        Some(&PROTECTOR_TAG_DPAPI) => Some(Protector::Dpapi),
        _ => None,
    }
}

/// Creates the TPM protector key if it does not exist (administrators).
pub fn create_tpm_protector_key() -> KspResult<()> {
    if tpm_protector_key_exists() {
        return Ok(());
    }
    let mut prov = NCRYPT_PROV_HANDLE::default();
    // SAFETY: valid out-pointer and provider name.
    unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) }
        .map_err(|_| KspError::DeviceNotReady)?;
    let _prov = NcryptObject(NCRYPT_HANDLE(prov.0));
    let mut key = NCRYPT_KEY_HANDLE::default();
    // SAFETY: valid provider handle, out-pointer, algorithm and key name.
    unsafe {
        NCryptCreatePersistedKey(
            prov,
            &mut key,
            NCRYPT_RSA_ALGORITHM,
            &HSTRING::from(TPM_PROTECTOR_KEY_NAME),
            CERT_KEY_SPEC(0),
            NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG,
        )
    }
    .map_err(|_| KspError::Permission)?;
    let key = NcryptObject(NCRYPT_HANDLE(key.0));
    let usage = NCRYPT_ALLOW_DECRYPT_FLAG.to_le_bytes();
    // SAFETY: valid key handle and property buffer.
    unsafe { NCryptSetProperty(key.0, NCRYPT_KEY_USAGE_PROPERTY, &usage, NCRYPT_SILENT_FLAG) }
        .map_err(|_| KspError::Fail)?;
    // SAFETY: valid key handle.
    unsafe { NCryptFinalizeKey(NCRYPT_KEY_HANDLE(key.0.0), NCRYPT_SILENT_FLAG) }
        .map_err(|_| KspError::Fail)
}

fn tpm_crypt(input: &[u8], encrypt: bool) -> KspResult<Zeroizing<Vec<u8>>> {
    let (_prov, key) = open_tpm_protector_key()?;
    let key = NCRYPT_KEY_HANDLE(key.0.0);
    let padding = BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: std::ptr::null_mut(),
        cbLabel: 0,
    };
    let padding_ptr = Some(&padding as *const BCRYPT_OAEP_PADDING_INFO as *const c_void);
    let flags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
    let mut len = 0u32;
    // SAFETY: size query with valid handle, input and padding info.
    unsafe {
        if encrypt {
            NCryptEncrypt(key, Some(input), padding_ptr, None, &mut len, flags)
        } else {
            NCryptDecrypt(key, Some(input), padding_ptr, None, &mut len, flags)
        }
    }
    .map_err(|_| KspError::KeysetEntryBad)?;
    let mut out = Zeroizing::new(vec![0u8; len as usize]);
    // SAFETY: `out` holds `len` bytes.
    unsafe {
        if encrypt {
            NCryptEncrypt(
                key,
                Some(input),
                padding_ptr,
                Some(&mut out),
                &mut len,
                flags,
            )
        } else {
            NCryptDecrypt(
                key,
                Some(input),
                padding_ptr,
                Some(&mut out),
                &mut len,
                flags,
            )
        }
    }
    .map_err(|_| KspError::KeysetEntryBad)?;
    out.truncate(len as usize);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Cross-process mutex
// ---------------------------------------------------------------------------

/// A named, cross-process mutex that only trusted accounts can open or own.
///
/// Any account may create a mutex under `Global\`, and whoever holds it
/// blocks every other caller indefinitely. So the DACL grants only SYSTEM,
/// Administrators and, for per-user state, the calling user; and a mutex
/// that already exists is refused unless such an account owns it, so an
/// account that created it first makes callers fail instead of wait.
pub struct NamedMutex(HANDLE);

// SAFETY: a mutex handle may be used from any thread.
unsafe impl Send for NamedMutex {}
// SAFETY: waits and releases are thread-safe kernel operations.
unsafe impl Sync for NamedMutex {}

/// SDDL of machine-wide mutexes. The explicit owner is the same whether
/// SYSTEM or an administrator creates the mutex, whatever the default owner
/// of objects that administrators create.
const MACHINE_MUTEX_SDDL: &str = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)";

impl NamedMutex {
    /// Opens or creates `name`, accepting the owners `owners` allows.
    pub fn new(name: &str, owners: OwnerPolicy) -> KspResult<Self> {
        let sddl = match owners {
            OwnerPolicy::SystemOrAdministrators => MACHINE_MUTEX_SDDL.to_owned(),
            OwnerPolicy::SystemAdministratorsOrCurrentUser => {
                let user = current_user_sid_string()?;
                format!("O:{user}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user})")
            }
        };
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: valid SDDL; `sd` is freed below.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|_| KspError::Internal)?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        // SAFETY: valid attributes and name. READ_CONTROL lets the owner be
        // checked below.
        let handle = unsafe {
            CreateMutexExW(
                Some(&attrs),
                &HSTRING::from(name),
                0,
                (SYNCHRONIZATION_SYNCHRONIZE | MUTEX_MODIFY_STATE).0 | READ_CONTROL.0,
            )
        };
        // SAFETY: `sd` was allocated by the conversion above.
        unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        let mutex = Self(handle.map_err(|err| {
            tracing::error!(name, %err, "can't open or create the mutex");
            // Denied by an existing mutex's DACL, or unable to assign the
            // owner: the caller isn't trusted.
            if err.code() == E_ACCESSDENIED
                || err.code() == HRESULT::from_win32(ERROR_INVALID_OWNER.0)
            {
                KspError::Permission
            } else {
                KspError::Fail
            }
        })?);
        if !object_owner_allowed(mutex.0, owners) {
            tracing::error!(name, "refusing a mutex with an untrusted owner");
            return Err(KspError::Permission);
        }
        Ok(mutex)
    }

    /// Blocks until the calling thread owns the mutex.
    pub fn lock(&self) -> KspResult<()> {
        // SAFETY: `self.0` is a live mutex handle.
        let wait = unsafe { WaitForSingleObject(self.0, INFINITE) };
        if wait == WAIT_OBJECT_0 {
            Ok(())
        } else if wait == WAIT_ABANDONED {
            tracing::warn!("acquired a mutex abandoned by a terminated owner");
            Ok(())
        } else {
            Err(KspError::Fail)
        }
    }

    /// Releases the mutex owned by the calling thread.
    pub fn unlock(&self) -> KspResult<()> {
        // SAFETY: `self.0` is a live mutex handle.
        unsafe { ReleaseMutex(self.0) }.map_err(|_| KspError::Fail)
    }
}

impl Drop for NamedMutex {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Whether the kernel object behind `handle`, which has READ_CONTROL, is
/// owned per `owners`.
fn object_owner_allowed(handle: HANDLE, owners: OwnerPolicy) -> bool {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `handle` is live; `owner` points into `sd`, freed below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    let allowed = owner_allowed(owner, owners);
    // SAFETY: `sd` was allocated by GetSecurityInfo.
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    allowed
}

// ---------------------------------------------------------------------------
// Registry and policy
// ---------------------------------------------------------------------------

/// Registry key holding the provider configuration (under HKLM).
pub const CONFIG_KEY: &str = r"SOFTWARE\Microsoft\Tessera\KSP";

const FIPS_POLICY_KEY: &str = r"System\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy";

fn reg_raw(subkey: &str, value: &str, flags: REG_ROUTINE_FLAGS) -> KspResult<Option<Vec<u8>>> {
    let subkey = HSTRING::from(subkey);
    let value = HSTRING::from(value);
    let mut len = 0u32;
    // SAFETY: size query with valid strings.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &subkey,
            &value,
            flags,
            None,
            None,
            Some(&mut len),
        )
    };
    if status != ERROR_SUCCESS {
        return Ok(None);
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: `buf` holds `len` bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &subkey,
            &value,
            flags,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut len),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(KspError::Fail);
    }
    buf.truncate(len as usize);
    Ok(Some(buf))
}

/// Reads a `REG_SZ` value under `HKLM\subkey`.
pub fn reg_string(subkey: &str, value: &str) -> KspResult<Option<String>> {
    let Some(raw) = reg_raw(subkey, value, RRF_RT_REG_SZ)? else {
        return Ok(None);
    };
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16(&units)
        .map(Some)
        .map_err(|_| KspError::Fail)
}

/// Reads a `REG_DWORD` value under `HKLM\subkey`.
pub fn reg_dword(subkey: &str, value: &str) -> KspResult<Option<u32>> {
    Ok(reg_raw(subkey, value, RRF_RT_REG_DWORD)?.and_then(|raw| {
        raw.get(..4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }))
}

/// Reads a `REG_BINARY` value under `HKLM\subkey`.
pub fn reg_binary(subkey: &str, value: &str) -> KspResult<Option<Vec<u8>>> {
    reg_raw(subkey, value, RRF_RT_REG_BINARY)
}

/// Writes a value under `HKLM\subkey`, creating the key (administrators).
fn reg_set(subkey: &str, value: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> KspResult<()> {
    let mut key = HKEY::default();
    // SAFETY: valid strings and out-pointer; the key is closed below.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(subkey),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut key,
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(KspError::Permission);
    }
    // SAFETY: valid key handle, value name and data.
    let status = unsafe { RegSetValueExW(key, &HSTRING::from(value), None, kind, Some(data)) };
    // SAFETY: the key was opened above.
    let _ = unsafe { RegCloseKey(key) };
    if status != ERROR_SUCCESS {
        return Err(KspError::Permission);
    }
    Ok(())
}

/// Writes a `REG_BINARY` value under `HKLM\subkey` (administrators).
pub fn reg_set_binary(subkey: &str, value: &str, data: &[u8]) -> KspResult<()> {
    reg_set(subkey, value, REG_BINARY, data)
}

/// Writes a `REG_SZ` value under `HKLM\subkey` (administrators).
pub fn reg_set_string(subkey: &str, value: &str, data: &str) -> KspResult<()> {
    let wide: Vec<u8> = data
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    reg_set(subkey, value, REG_SZ, &wide)
}

/// Whether CNG has a provider registered under `name`.
pub fn cng_provider_registered(name: &str) -> bool {
    let mut len = 0u32;
    let mut info: *mut CRYPT_PROVIDER_REG = std::ptr::null_mut();
    // SAFETY: valid name and out-pointers; CNG allocates the buffer.
    let status = unsafe {
        BCryptQueryProviderRegistration(
            &HSTRING::from(name),
            CRYPT_UM,
            NCRYPT_KEY_STORAGE_INTERFACE,
            &mut len,
            Some(&mut info),
        )
    };
    if !info.is_null() {
        // SAFETY: CNG allocated the buffer for this call.
        unsafe { BCryptFreeBuffer(info.cast()) };
    }
    status.is_ok()
}

/// Whether the Windows "use FIPS compliant algorithms" policy is enabled.
pub fn windows_fips_policy_enabled() -> bool {
    matches!(reg_dword(FIPS_POLICY_KEY, "Enabled"), Ok(Some(v)) if v != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_folders_resolve() {
        assert!(program_data_dir().expect("ProgramData").is_absolute());
        assert!(local_app_data_dir().expect("LocalAppData").is_absolute());
    }

    #[test]
    fn private_dir_is_created_and_reused() {
        let base = std::env::temp_dir().join(format!("tsra_ksp_win_{}", std::process::id()));
        let dir = base.join("keys");
        ensure_private_dir(
            &dir,
            USER_SDDL,
            OwnerPolicy::SystemAdministratorsOrCurrentUser,
        )
        .expect("create");
        ensure_private_dir(
            &dir,
            USER_SDDL,
            OwnerPolicy::SystemAdministratorsOrCurrentUser,
        )
        .expect("reuse");
        let file = dir.join("f.bin");
        write_file_atomic(&file, b"abc", 1).expect("write");
        write_file_atomic(&file, b"defg", 2).expect("replace");
        assert_eq!(read_regular_file(&file).expect("read"), b"defg");
        assert_eq!(
            read_regular_file(&dir.join("missing")),
            Err(KspError::KeyNotFound)
        );
        assert_eq!(
            ensure_private_dir(
                &file,
                USER_SDDL,
                OwnerPolicy::SystemAdministratorsOrCurrentUser
            ),
            Err(KspError::Permission),
            "a file is not a directory"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dpapi_round_trip_and_tamper_detection() {
        let blob = protect(Protector::Dpapi, b"secret psk material").expect("protect");
        assert_eq!(blob[0], PROTECTOR_TAG_DPAPI);
        assert_eq!(
            unprotect(&blob).expect("unprotect").as_slice(),
            b"secret psk material"
        );
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(unprotect(&tampered).is_err());
        assert!(unprotect(&[]).is_err());
        assert!(unprotect(&[9, 1, 2]).is_err());
    }

    #[test]
    fn named_mutex_excludes_across_handles() {
        let name = format!("Local\\tsra_ksp_test_{}", std::process::id());
        let owners = OwnerPolicy::SystemAdministratorsOrCurrentUser;
        let a = std::sync::Arc::new(NamedMutex::new(&name, owners).expect("mutex"));
        a.lock().expect("lock");
        let b = NamedMutex::new(&name, owners).expect("mutex");
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            b.lock().expect("lock b");
            tx.send(()).expect("send");
            b.unlock().expect("unlock b");
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "second owner must wait"
        );
        a.unlock().expect("unlock");
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("acquired after release");
        waiter.join().expect("join");
    }

    #[test]
    fn named_mutex_refuses_an_untrusted_owner() {
        let name = format!("Local\\tsra_ksp_owner_test_{}", std::process::id());
        // The calling user owns it, as an unprivileged account that created
        // the machine-wide mutex first would.
        let first = NamedMutex::new(&name, OwnerPolicy::SystemAdministratorsOrCurrentUser)
            .expect("created by the calling user");
        assert_eq!(
            NamedMutex::new(&name, OwnerPolicy::SystemOrAdministrators).err(),
            Some(KspError::Permission)
        );
        NamedMutex::new(&name, OwnerPolicy::SystemAdministratorsOrCurrentUser)
            .expect("per-user state accepts the calling user");
        drop(first);
    }

    #[test]
    fn machine_mutex_is_owned_by_administrators() {
        let name = format!("Local\\tsra_ksp_machine_test_{}", std::process::id());
        match NamedMutex::new(&name, OwnerPolicy::SystemOrAdministrators) {
            // SYSTEM and elevated administrators (as on CI) may assign the
            // Administrators group as owner.
            Ok(mutex) => assert!(object_owner_allowed(
                mutex.0,
                OwnerPolicy::SystemOrAdministrators
            )),
            // Elsewhere Administrators is a deny-only group, so it can't be
            // the owner and the caller isn't trusted.
            Err(err) => assert_eq!(err, KspError::Permission),
        }
    }

    #[test]
    fn registry_reads_missing_values_as_none() {
        assert_eq!(
            reg_string(CONFIG_KEY, "DefinitelyNotAValueName").expect("read"),
            None
        );
        let _ = windows_fips_policy_enabled();
    }
}
