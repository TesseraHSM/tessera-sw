// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CNG registration (`DllRegisterServer`, `DllUnregisterServer`).
//!
//! CNG loads user-mode providers by image name from the system directory,
//! so the provider registers itself only from there: copy `tsra_ksp.dll` to
//! `%SystemRoot%\System32` and run `regsvr32 tsra_ksp.dll` as an
//! administrator. Registration records the provider for the key storage
//! interface, adds it last in priority to the local key storage context,
//! and creates the machine state and key directories while the caller is
//! an administrator, so that no unprivileged process can claim them first.
//!
//! Unregistration removes only this provider. The shared `KEY_STORAGE`
//! function the other providers rely on stays registered, and persisted
//! keys stay on disk.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::path::PathBuf;

use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::*;
use windows::Win32::System::LibraryLoader::GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS;
use windows::Win32::System::LibraryLoader::GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::LibraryLoader::GetModuleHandleExW;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::core::HRESULT;
use windows::core::HSTRING;
use windows::core::PCWSTR;
use windows::core::PWSTR;

use crate::cng::PROVIDER_NAME;
use crate::config;
use crate::store::KeyStore;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Runs `f` with the `BCryptRegisterProvider` registration of a user-mode
/// key storage provider in `image`: one interface, `KEY_STORAGE`, in the
/// local table, and no aliases or kernel-mode image.
fn with_registration<R>(image: &str, f: impl FnOnce(&CRYPT_PROVIDER_REG) -> R) -> R {
    let mut image = wide(image);
    let mut function = wide("KEY_STORAGE");
    let mut functions = [PWSTR(function.as_mut_ptr())];
    let mut interface = CRYPT_INTERFACE_REG {
        dwInterface: NCRYPT_KEY_STORAGE_INTERFACE,
        dwFlags: CRYPT_LOCAL,
        cFunctions: functions.len() as u32,
        rgpszFunctions: functions.as_mut_ptr(),
    };
    let mut interfaces = [std::ptr::from_mut(&mut interface)];
    let mut user_mode = CRYPT_IMAGE_REG {
        pszImage: PWSTR(image.as_mut_ptr()),
        cInterfaces: interfaces.len() as u32,
        rgpInterfaces: interfaces.as_mut_ptr(),
    };
    let registration = CRYPT_PROVIDER_REG {
        cAliases: 0,
        rgpszAliases: std::ptr::null_mut(),
        pUM: &mut user_mode,
        pKM: std::ptr::null_mut(),
    };
    f(&registration)
}

/// The path this DLL was loaded from.
fn module_path() -> Result<PathBuf, HRESULT> {
    let mut module = HMODULE::default();
    // SAFETY: the address is a function of this module, which stays loaded
    // while it runs; the handle is not reference-counted.
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            PCWSTR(module_path as *const () as *const u16),
            &mut module,
        )
    }
    .map_err(|err| err.code())?;
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: valid module handle and buffer.
    let len = unsafe { GetModuleFileNameW(Some(module), &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(E_UNEXPECTED);
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len])))
}

fn system_dir() -> Result<PathBuf, HRESULT> {
    let mut buf = vec![0u16; 1024];
    // SAFETY: valid buffer.
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(E_UNEXPECTED);
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len])))
}

/// The image name to register for a DLL at `module`: its file name, which
/// CNG resolves in `system_dir`, so the DLL must be there.
fn image_name(module: &Path, system_dir: &Path) -> Result<String, HRESULT> {
    let parent = module.parent().ok_or(E_UNEXPECTED)?;
    let same_dir = parent
        .to_string_lossy()
        .eq_ignore_ascii_case(&system_dir.to_string_lossy());
    if !same_dir {
        tracing::error!(
            module = %module.display(),
            system_dir = %system_dir.display(),
            "CNG loads providers from the system directory; copy the DLL there first"
        );
        return Err(ERROR_BAD_PATHNAME.to_hresult());
    }
    module
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or(E_UNEXPECTED)
}

fn check(status: NTSTATUS, what: &str) -> Result<(), HRESULT> {
    if status.is_ok() {
        return Ok(());
    }
    tracing::error!(?status, "{what} failed");
    Err(status.to_hresult())
}

/// Whether `status` says the provider or context entry is already absent.
fn is_absent(status: NTSTATUS) -> bool {
    status == STATUS_NOT_FOUND || status == STATUS_OBJECT_NAME_NOT_FOUND
}

/// Removes the provider from the local key storage context.
fn remove_from_context(name: &HSTRING) -> NTSTATUS {
    // SAFETY: valid NUL-terminated strings.
    unsafe {
        BCryptRemoveContextFunctionProvider(
            CRYPT_LOCAL.0,
            PCWSTR::null(),
            NCRYPT_KEY_STORAGE_INTERFACE.0,
            NCRYPT_KEY_STORAGE_ALGORITHM,
            name,
        )
    }
}

/// `DllRegisterServer`.
pub fn register() -> Result<(), HRESULT> {
    let image = image_name(&module_path()?, &system_dir()?)?;
    let name = HSTRING::from(PROVIDER_NAME);
    with_registration(&image, |registration| {
        // SAFETY: the registration and the strings it points to outlive
        // the call.
        let status = unsafe { BCryptRegisterProvider(&name, CRYPT_OVERWRITE, registration) };
        check(status, "BCryptRegisterProvider")
    })?;
    // Re-adding moves the provider back to the end of the priority list.
    let _ = remove_from_context(&name);
    // SAFETY: valid NUL-terminated strings.
    let added = unsafe {
        BCryptAddContextFunctionProvider(
            CRYPT_LOCAL.0,
            PCWSTR::null(),
            NCRYPT_KEY_STORAGE_INTERFACE.0,
            NCRYPT_KEY_STORAGE_ALGORITHM,
            &name,
            CRYPT_PRIORITY_BOTTOM,
        )
    };
    check(added, "BCryptAddContextFunctionProvider")?;
    let config = config::current().map_err(|err| err.hresult())?;
    KeyStore::open(&config, true).map_err(|err| {
        tracing::error!(%err, "creating the machine state directories failed");
        err.hresult()
    })?;
    tracing::info!(image, "provider registered");
    Ok(())
}

/// `DllUnregisterServer`. Unregistering a provider that is not registered
/// succeeds.
pub fn unregister() -> Result<(), HRESULT> {
    let name = HSTRING::from(PROVIDER_NAME);
    let removed = remove_from_context(&name);
    if !is_absent(removed) {
        check(removed, "BCryptRemoveContextFunctionProvider")?;
    }
    // SAFETY: a valid NUL-terminated string.
    let unregistered = unsafe { BCryptUnregisterProvider(&name) };
    if !is_absent(unregistered) {
        check(unregistered, "BCryptUnregisterProvider")?;
    }
    tracing::info!("provider unregistered");
    Ok(())
}

/// Runs a registration entry point, containing panics.
pub fn boundary(op: &'static str, f: impl FnOnce() -> Result<(), HRESULT>) -> HRESULT {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => S_OK,
        Ok(Err(hr)) => hr,
        Err(_) => {
            tracing::error!(op, "panic contained at the registration boundary");
            E_UNEXPECTED
        }
    }
}

/// Registers the provider with CNG (`regsvr32 tsra_ksp.dll`, elevated,
/// from the system directory).
#[unsafe(no_mangle)]
pub extern "system" fn DllRegisterServer() -> HRESULT {
    boundary("DllRegisterServer", register)
}

/// Unregisters the provider from CNG (`regsvr32 /u tsra_ksp.dll`).
#[unsafe(no_mangle)]
pub extern "system" fn DllUnregisterServer() -> HRESULT {
    boundary("DllUnregisterServer", unregister)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_names_the_key_storage_interface() {
        with_registration("tsra_ksp.dll", |registration| {
            assert_eq!(registration.cAliases, 0);
            assert!(registration.pKM.is_null());
            // SAFETY: the structures live for the closure.
            unsafe {
                let user_mode = &*registration.pUM;
                assert_eq!(
                    user_mode.pszImage.to_string().expect("image"),
                    "tsra_ksp.dll"
                );
                assert_eq!(user_mode.cInterfaces, 1);
                let interface = &**user_mode.rgpInterfaces;
                assert_eq!(interface.dwInterface, NCRYPT_KEY_STORAGE_INTERFACE);
                assert_eq!(interface.dwFlags, CRYPT_LOCAL);
                assert_eq!(interface.cFunctions, 1);
                assert_eq!(
                    (*interface.rgpszFunctions).to_string().expect("function"),
                    "KEY_STORAGE"
                );
            }
        });
    }

    #[test]
    fn only_the_system_directory_registers() {
        let system = Path::new(r"C:\Windows\System32");
        assert_eq!(
            image_name(Path::new(r"C:\WINDOWS\system32\tsra_ksp.dll"), system),
            Ok("tsra_ksp.dll".to_owned())
        );
        assert_eq!(
            image_name(Path::new(r"C:\build\tsra_ksp.dll"), system),
            Err(ERROR_BAD_PATHNAME.to_hresult())
        );
        assert_eq!(
            image_name(Path::new(r"C:\Windows\System32\sub\tsra_ksp.dll"), system),
            Err(ERROR_BAD_PATHNAME.to_hresult())
        );
    }

    #[test]
    fn this_module_is_found() {
        let path = module_path().expect("module path");
        assert!(path.is_absolute(), "{}", path.display());
        assert!(system_dir().expect("system directory").is_absolute());
    }
}
