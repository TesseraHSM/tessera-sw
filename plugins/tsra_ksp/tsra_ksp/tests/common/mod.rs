// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared harness for the provider integration tests.
//!
//! Every test binary links an in-process `ddi_sock_server` (`autostart`),
//! which runs the real TSRA firmware core against the std PAL, so with
//! `TSRA_TEST_ARGS=transport=sock` the suites need no device: each test
//! process starts its own simulator. Without it they run against hardware,
//! but only the partition `TSRA_KSP_TEST_DEVICE` pins (see [`hardware`]).
//! Tests drive the provider exactly as NCrypt does: through the function
//! table returned by `GetKeyStorageInterface`.
//!
//! One fixture configuration is installed per process, so the suites are
//! correct both under `cargo nextest` (a process per test) and `cargo test`
//! (threads sharing one process); every test uses unique key names.

#![allow(dead_code, unsafe_code)]

use std::cell::Cell;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use ddi_sock_server as _;
use tsra_ksp::testing;
use tsra_ksp::testing::TestConfig;
use tsra_ksp::testing::TestMode;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::*;
use windows::core::HRESULT;
use windows::core::PCWSTR;

pub mod claims;
pub mod derive;
pub mod ex;
pub mod hardware;
pub mod host;
pub mod import;
pub mod pqc;
pub mod suite;

/// 48-byte owner backup key used by the SDK's non-TPM tests.
pub const TEST_OBK: [u8; 48] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
];

/// POTA endorsement key (PKCS#8 P-384) used by the SDK's non-TPM tests.
pub const TEST_POTA_PRIVATE_KEY: [u8; 185] = [
    0x30, 0x81, 0xb6, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x81, 0x9e, 0x30, 0x81, 0x9b, 0x02, 0x01,
    0x01, 0x04, 0x30, 0x17, 0xe9, 0x1c, 0xac, 0xf7, 0xb7, 0x21, 0xd7, 0x75, 0x20, 0x02, 0x07, 0xbc,
    0xaa, 0x94, 0x2c, 0xe3, 0xb5, 0x5b, 0x78, 0x13, 0xcc, 0x8b, 0xde, 0x87, 0x65, 0x6b, 0xe1, 0x7b,
    0xc2, 0xa8, 0xcc, 0x89, 0x33, 0x4e, 0xcd, 0xaa, 0x9d, 0x1d, 0x09, 0xf1, 0xc7, 0x01, 0x1b, 0x64,
    0xeb, 0x78, 0x5b, 0xa1, 0x64, 0x03, 0x62, 0x00, 0x04, 0x1f, 0x42, 0x0d, 0x73, 0xeb, 0xf0, 0x67,
    0xc2, 0xf9, 0x77, 0xbd, 0x51, 0xab, 0xfb, 0xe1, 0xf6, 0x53, 0x19, 0xb7, 0x57, 0xe0, 0xa9, 0x20,
    0xce, 0x4f, 0x21, 0xbb, 0xd4, 0xa7, 0x84, 0x1c, 0x93, 0x45, 0xf1, 0xea, 0xd9, 0x5f, 0xe5, 0x90,
    0xab, 0x57, 0xe1, 0xea, 0xfc, 0xd2, 0x06, 0xef, 0x21, 0xa2, 0xad, 0x10, 0xd3, 0x17, 0x6e, 0x99,
    0xc8, 0x22, 0x26, 0x23, 0x08, 0x57, 0xa7, 0x56, 0x08, 0x45, 0xe3, 0xda, 0x12, 0xc7, 0xdc, 0x3a,
    0xee, 0x01, 0xfc, 0x37, 0xab, 0x1c, 0x8d, 0xc6, 0xd0, 0x64, 0x7a, 0x7d, 0xc2, 0x67, 0xfc, 0x02,
    0x7d, 0x8d, 0xa3, 0xc8, 0x01, 0x4b, 0xa4, 0x0d, 0x98,
];

pub const MACHINE: u32 = 0x20;
pub const OVERWRITE: u32 = 0x80;
pub const SILENT: u32 = 0x40;
pub const PAD_CIPHER: u32 = 0x10;
pub const CIPHER_BLOCK_PADDING: u32 = 0x1;
pub const CIPHER_OTHER_PADDING: u32 = 0x2;
pub const PAD_PKCS1: u32 = 0x2;
pub const PAD_OAEP: u32 = 0x4;
pub const PAD_PSS: u32 = 0x8;
pub const DO_NOT_FINALIZE: u32 = 0x400;

/// The installed fixture.
pub struct Fixture {
    pub mode: TestMode,
    /// Whether the provider runs under the FIPS policy.
    pub fips: bool,
    pub state_dir: PathBuf,
    pub user_dir: PathBuf,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn temp_root() -> PathBuf {
    std::env::temp_dir().join(format!(
        "tsra_ksp_it_{}_{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

fn base_config(mode: TestMode, root: &std::path::Path) -> TestConfig {
    let mut credentials = vec![1u8; 16];
    credentials.extend_from_slice(&[2u8; 16]);
    TestConfig {
        mode,
        device_path: None,
        state_dir: root.join("state"),
        user_key_dir: root.join("user"),
        fips: false,
        legacy_obk: TEST_OBK.to_vec(),
        legacy_pota_private_key: TEST_POTA_PRIVATE_KEY.to_vec(),
        legacy_credentials: credentials,
        ex: None,
    }
}

/// Installs the legacy (API 1.0) fixture once per process.
pub fn legacy() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let root = temp_root();
        let mut config = base_config(TestMode::Legacy, &root);
        if let Some(target) = hardware::target() {
            assert!(
                target.legacy_init,
                "the legacy suite establishes its test credential on {}; allow it with \
                 legacy_init=1",
                target.path
            );
            target.verify();
            config.device_path = Some(target.path);
            if let Some(dir) = target.state_dir {
                config.state_dir = dir;
            }
        }
        install_legacy(config)
    })
}

/// Installs the legacy fixture once per process with its state under `root`,
/// so a later process can reopen the same keys. Simulator only.
pub fn legacy_in(root: &std::path::Path) -> &'static Fixture {
    FIXTURE.get_or_init(|| install_legacy(base_config(TestMode::Legacy, root)))
}

/// [`legacy_in`] with another owner backup key.
pub fn legacy_in_with_obk(root: &std::path::Path, obk: &[u8]) -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let mut config = base_config(TestMode::Legacy, root);
        config.legacy_obk = obk.to_vec();
        install_legacy(config)
    })
}

fn install_legacy(config: TestConfig) -> Fixture {
    let fixture = Fixture {
        mode: TestMode::Legacy,
        fips: false,
        state_dir: config.state_dir.clone(),
        user_dir: config.user_key_dir.clone(),
    };
    testing::install(config);
    fixture
}

/// Installs the EX fixture once: on the simulator after provisioning it, on
/// hardware with the settings of a partition provisioned out of band.
pub fn ex() -> &'static Fixture {
    install_ex(false)
}

/// The EX fixture under the FIPS policy.
pub fn fips() -> &'static Fixture {
    install_ex(true)
}

fn install_ex(fips: bool) -> &'static Fixture {
    let fixture = FIXTURE.get_or_init(|| {
        let root = temp_root();
        let mut config = base_config(TestMode::Ex, &root);
        config.fips = fips;
        match hardware::target() {
            Some(target) => {
                assert!(
                    target.ex.is_some(),
                    "the EX suite needs ex_root and ex_psk of a provisioned partition"
                );
                target.verify();
                config.device_path = Some(target.path);
                config.ex = target.ex;
                if let Some(dir) = target.state_dir {
                    config.state_dir = dir;
                }
            }
            None => config.ex = Some(ex::provision_crypto_user()),
        }
        let fixture = Fixture {
            mode: TestMode::Ex,
            fips,
            state_dir: config.state_dir.clone(),
            user_dir: config.user_key_dir.clone(),
        };
        testing::install(config);
        fixture
    });
    assert_eq!(fixture.fips, fips, "one fixture per process");
    fixture
}

static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// A key name unique within the process.
pub fn unique_name(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        UNIQUE.fetch_add(1, Ordering::Relaxed)
    )
}

/// UTF-16, NUL-terminated.
pub fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16LE bytes, NUL-terminated (property input).
pub fn wbytes(s: &str) -> Vec<u8> {
    w(s).iter().flat_map(|u| u.to_le_bytes()).collect()
}

/// Decodes a UTF-16LE property value.
pub fn from_wbytes(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

pub fn ok(hr: HRESULT) -> Result<(), HRESULT> {
    if hr.is_ok() { Ok(()) } else { Err(hr) }
}

/// The table exactly as NCrypt obtains it.
pub fn table() -> &'static NCRYPT_KEY_STORAGE_FUNCTION_TABLE {
    let mut table = std::ptr::null_mut();
    // SAFETY: valid out-pointer.
    let status = unsafe { tsra_ksp::GetKeyStorageInterface(PCWSTR::null(), &mut table, 0) };
    assert_eq!(status, STATUS_SUCCESS);
    // SAFETY: the provider returns a pointer to its static table.
    unsafe { &*table }
}

macro_rules! call {
    ($f:ident ( $($arg:expr),* $(,)? )) => {{
        let f = table().$f.expect(stringify!($f));
        // SAFETY: arguments follow the NCrypt contract in every call site.
        ok(unsafe { f($($arg),*) })
    }};
}
pub(crate) use call;

/// `NCryptEncapsulate` provider callback.
pub type EncapsulateFn = unsafe extern "system" fn(
    NCRYPT_PROV_HANDLE,
    NCRYPT_KEY_HANDLE,
    *mut u8,
    u32,
    *mut u32,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> HRESULT;

/// `NCryptDecapsulate` provider callback.
pub type DecapsulateFn = unsafe extern "system" fn(
    NCRYPT_PROV_HANDLE,
    NCRYPT_KEY_HANDLE,
    *const u8,
    u32,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> HRESULT;

/// A version-4 table as NCrypt reads it: the KEM callbacks follow the
/// version-3 table.
#[repr(C)]
pub struct KemTable {
    pub base: NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    pub encapsulate: Option<EncapsulateFn>,
    pub decapsulate: Option<DecapsulateFn>,
}

pub fn kem_table() -> &'static KemTable {
    let base = table();
    assert!(
        base.Version.MajorVersion >= 4,
        "KEM callbacks need interface version 4"
    );
    // SAFETY: a version-4 table continues with the KEM callbacks.
    unsafe { &*std::ptr::from_ref(base).cast::<KemTable>() }
}

/// An open provider handle, freed on drop.
pub struct Provider {
    pub h: NCRYPT_PROV_HANDLE,
}

impl Provider {
    pub fn open() -> Self {
        Self::try_open().expect("OpenProvider")
    }

    pub fn try_open() -> Result<Self, HRESULT> {
        let mut h = NCRYPT_PROV_HANDLE::default();
        let name = w(testing::PROVIDER_NAME);
        call!(OpenProvider(&mut h, PCWSTR(name.as_ptr()), 0))?;
        Ok(Self { h })
    }

    pub fn create(&self, alg: &str, name: Option<&str>, flags: u32) -> Result<Key<'_>, HRESULT> {
        let mut h = NCRYPT_KEY_HANDLE::default();
        let alg = w(alg);
        let name_w = name.map(w);
        let name_ptr = name_w
            .as_ref()
            .map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr()));
        call!(CreatePersistedKey(
            self.h,
            &mut h,
            PCWSTR(alg.as_ptr()),
            name_ptr,
            0,
            flags
        ))?;
        Ok(Key::new(self, h))
    }

    /// Creates and finalizes a key.
    pub fn generate(&self, alg: &str, name: Option<&str>, flags: u32) -> Result<Key<'_>, HRESULT> {
        let key = self.create(alg, name, flags)?;
        key.finalize()?;
        Ok(key)
    }

    pub fn open_key(&self, name: &str, flags: u32) -> Result<Key<'_>, HRESULT> {
        let mut h = NCRYPT_KEY_HANDLE::default();
        let name = w(name);
        call!(OpenKey(self.h, &mut h, PCWSTR(name.as_ptr()), 0, flags))?;
        Ok(Key::new(self, h))
    }

    pub fn prop(&self, name: &str) -> Result<Vec<u8>, HRESULT> {
        let name = w(name);
        let mut len = 0u32;
        call!(GetProviderProperty(
            self.h,
            PCWSTR(name.as_ptr()),
            std::ptr::null_mut(),
            0,
            &mut len,
            0
        ))?;
        let mut buf = vec![0u8; len as usize];
        call!(GetProviderProperty(
            self.h,
            PCWSTR(name.as_ptr()),
            buf.as_mut_ptr(),
            len,
            &mut len,
            0
        ))?;
        buf.truncate(len as usize);
        Ok(buf)
    }

    pub fn prop_str(&self, name: &str) -> Result<String, HRESULT> {
        self.prop(name).map(|b| from_wbytes(&b))
    }

    pub fn is_alg_supported(&self, alg: &str) -> Result<(), HRESULT> {
        let alg = w(alg);
        call!(IsAlgSupported(self.h, PCWSTR(alg.as_ptr()), 0))
    }

    pub fn enum_algorithms(&self, operations: u32) -> Result<Vec<(String, u32, u32)>, HRESULT> {
        let mut count = 0u32;
        let mut list: *mut NCryptAlgorithmName = std::ptr::null_mut();
        call!(EnumAlgorithms(self.h, operations, &mut count, &mut list, 0))?;
        // SAFETY: the provider returned `count` records.
        let records = unsafe { std::slice::from_raw_parts(list, count as usize) };
        let out = records
            .iter()
            .map(|r| {
                // SAFETY: names point into the returned block.
                let name = unsafe { r.pszName.to_string() }.expect("name");
                (name, r.dwClass.0, r.dwAlgOperations.0)
            })
            .collect();
        free_buffer(list.cast()).expect("FreeBuffer");
        Ok(out)
    }

    pub fn enum_keys(&self, flags: u32) -> Result<Vec<(String, String, u32)>, HRESULT> {
        let mut state: *mut c_void = std::ptr::null_mut();
        let mut out = Vec::new();
        loop {
            let mut name: *mut NCryptKeyName = std::ptr::null_mut();
            match call!(EnumKeys(
                self.h,
                PCWSTR::null(),
                &mut name,
                &mut state,
                flags
            )) {
                Ok(()) => {
                    // SAFETY: one record was returned.
                    let rec = unsafe { &*name };
                    // SAFETY: the strings point into the returned block.
                    let entry = unsafe {
                        (
                            rec.pszName.to_string().expect("name"),
                            rec.pszAlgid.to_string().expect("alg"),
                            rec.dwFlags,
                        )
                    };
                    out.push(entry);
                    free_buffer(name.cast()).expect("free name");
                }
                Err(hr) if hr == NTE_NO_MORE_ITEMS => break,
                Err(hr) => {
                    if !state.is_null() {
                        let _ = free_buffer(state);
                    }
                    return Err(hr);
                }
            }
        }
        if !state.is_null() {
            free_buffer(state).expect("free state");
        }
        Ok(out)
    }

    pub fn import(
        &self,
        blob_type: &str,
        data: &[u8],
        name: Option<&str>,
        flags: u32,
    ) -> Result<Key<'_>, HRESULT> {
        let params: Vec<(u32, Vec<u8>)> = name
            .map(|n| vec![(NCRYPTBUFFER_PKCS_KEY_NAME, wbytes(n))])
            .unwrap_or_default();
        self.import_with(None, blob_type, data, &params, flags)
    }

    /// `NCryptImportKey` with an import key and `(BufferType, data)`
    /// parameters.
    pub fn import_with(
        &self,
        import_key: Option<&Key<'_>>,
        blob_type: &str,
        data: &[u8],
        params: &[(u32, Vec<u8>)],
        flags: u32,
    ) -> Result<Key<'_>, HRESULT> {
        let blob_type = w(blob_type);
        let mut h = NCRYPT_KEY_HANDLE::default();
        with_params(params, |desc| {
            call!(ImportKey(
                self.h,
                import_key.map_or(NCRYPT_KEY_HANDLE::default(), |k| k.h),
                PCWSTR(blob_type.as_ptr()),
                desc,
                &mut h,
                data.as_ptr(),
                data.len() as u32,
                flags
            ))
        })?;
        Ok(Key::new(self, h))
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        let _ = call!(FreeProvider(self.h));
    }
}

pub fn free_buffer(p: *mut c_void) -> Result<(), HRESULT> {
    call!(FreeBuffer(p))
}

/// An open key handle, freed on drop unless deleted.
pub struct Key<'p> {
    pub p: &'p Provider,
    pub h: NCRYPT_KEY_HANDLE,
    gone: Cell<bool>,
}

impl<'p> Key<'p> {
    fn new(p: &'p Provider, h: NCRYPT_KEY_HANDLE) -> Self {
        Self {
            p,
            h,
            gone: Cell::new(false),
        }
    }

    pub fn set(&self, prop: &str, value: &[u8]) -> Result<(), HRESULT> {
        let prop = w(prop);
        call!(SetKeyProperty(
            self.p.h,
            self.h,
            PCWSTR(prop.as_ptr()),
            value.as_ptr(),
            value.len() as u32,
            0
        ))
    }

    pub fn set_u32(&self, prop: &str, value: u32) -> Result<(), HRESULT> {
        self.set(prop, &value.to_le_bytes())
    }

    pub fn set_str(&self, prop: &str, value: &str) -> Result<(), HRESULT> {
        self.set(prop, &wbytes(value))
    }

    pub fn finalize(&self) -> Result<(), HRESULT> {
        call!(FinalizeKey(self.p.h, self.h, 0))
    }

    pub fn prop(&self, name: &str) -> Result<Vec<u8>, HRESULT> {
        let name = w(name);
        let mut len = 0u32;
        call!(GetKeyProperty(
            self.p.h,
            self.h,
            PCWSTR(name.as_ptr()),
            std::ptr::null_mut(),
            0,
            &mut len,
            0
        ))?;
        let mut buf = vec![0u8; len as usize];
        call!(GetKeyProperty(
            self.p.h,
            self.h,
            PCWSTR(name.as_ptr()),
            buf.as_mut_ptr(),
            len,
            &mut len,
            0
        ))?;
        buf.truncate(len as usize);
        Ok(buf)
    }

    pub fn prop_u32(&self, name: &str) -> Result<u32, HRESULT> {
        let b = self.prop(name)?;
        Ok(u32::from_le_bytes(b[..4].try_into().expect("dword")))
    }

    pub fn prop_str(&self, name: &str) -> Result<String, HRESULT> {
        self.prop(name).map(|b| from_wbytes(&b))
    }

    pub fn sign(
        &self,
        padding: *const c_void,
        hash: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, HRESULT> {
        let mut len = 0u32;
        call!(SignHash(
            self.p.h,
            self.h,
            padding,
            hash.as_ptr(),
            hash.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut len,
            flags
        ))?;
        let mut sig = vec![0u8; len as usize];
        call!(SignHash(
            self.p.h,
            self.h,
            padding,
            hash.as_ptr(),
            hash.len() as u32,
            sig.as_mut_ptr(),
            len,
            &mut len,
            flags
        ))?;
        sig.truncate(len as usize);
        Ok(sig)
    }

    pub fn verify(
        &self,
        padding: *const c_void,
        hash: &[u8],
        sig: &[u8],
        flags: u32,
    ) -> Result<(), HRESULT> {
        call!(VerifySignature(
            self.p.h,
            self.h,
            padding,
            hash.as_ptr(),
            hash.len() as u32,
            sig.as_ptr(),
            sig.len() as u32,
            flags
        ))
    }

    fn crypt(
        &self,
        encrypt: bool,
        padding: *const c_void,
        input: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, HRESULT> {
        let f = if encrypt {
            table().Encrypt
        } else {
            table().Decrypt
        }
        .expect("crypt");
        let mut len = 0u32;
        // SAFETY: valid buffers per the NCrypt contract.
        ok(unsafe {
            f(
                self.p.h,
                self.h,
                input.as_ptr(),
                input.len() as u32,
                padding,
                std::ptr::null_mut(),
                0,
                &mut len,
                flags,
            )
        })?;
        let mut out = vec![0u8; len as usize];
        // SAFETY: as above, with a buffer of the reported size.
        ok(unsafe {
            f(
                self.p.h,
                self.h,
                input.as_ptr(),
                input.len() as u32,
                padding,
                out.as_mut_ptr(),
                len,
                &mut len,
                flags,
            )
        })?;
        out.truncate(len as usize);
        Ok(out)
    }

    pub fn encrypt(
        &self,
        padding: *const c_void,
        input: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, HRESULT> {
        self.crypt(true, padding, input, flags)
    }

    pub fn decrypt(
        &self,
        padding: *const c_void,
        input: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, HRESULT> {
        self.crypt(false, padding, input, flags)
    }

    pub fn export(&self, blob_type: &str) -> Result<Vec<u8>, HRESULT> {
        let blob_type = w(blob_type);
        let mut len = 0u32;
        call!(ExportKey(
            self.p.h,
            self.h,
            NCRYPT_KEY_HANDLE::default(),
            PCWSTR(blob_type.as_ptr()),
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            &mut len,
            0
        ))?;
        let mut out = vec![0u8; len as usize];
        call!(ExportKey(
            self.p.h,
            self.h,
            NCRYPT_KEY_HANDLE::default(),
            PCWSTR(blob_type.as_ptr()),
            std::ptr::null(),
            out.as_mut_ptr(),
            len,
            &mut len,
            0
        ))?;
        out.truncate(len as usize);
        Ok(out)
    }

    pub fn agree(&self, peer: &Key<'_>) -> Result<Secret<'p>, HRESULT> {
        let mut h = NCRYPT_SECRET_HANDLE::default();
        call!(SecretAgreement(self.p.h, self.h, peer.h, &mut h, 0))?;
        Ok(Secret { p: self.p, h })
    }

    /// `NCryptEncapsulate`, size query first: the masked secret blob and
    /// the ciphertext.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Vec<u8>), HRESULT> {
        let f = kem_table().encapsulate.expect("Encapsulate");
        let null = std::ptr::null_mut();
        let (mut secret_len, mut ct_len) = (0u32, 0u32);
        // SAFETY: a size query with valid result pointers.
        ok(unsafe {
            f(
                self.p.h,
                self.h,
                null,
                0,
                &mut secret_len,
                null,
                0,
                &mut ct_len,
                0,
            )
        })?;
        let mut secret = vec![0u8; secret_len as usize];
        let mut ct = vec![0u8; ct_len as usize];
        // SAFETY: buffers of the reported sizes.
        ok(unsafe {
            f(
                self.p.h,
                self.h,
                secret.as_mut_ptr(),
                secret_len,
                &mut secret_len,
                ct.as_mut_ptr(),
                ct_len,
                &mut ct_len,
                0,
            )
        })?;
        secret.truncate(secret_len as usize);
        ct.truncate(ct_len as usize);
        Ok((secret, ct))
    }

    /// `NCryptDecapsulate`, size query first: the masked secret blob.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Vec<u8>, HRESULT> {
        let f = kem_table().decapsulate.expect("Decapsulate");
        let mut len = 0u32;
        // SAFETY: a size query with a valid result pointer.
        ok(unsafe {
            f(
                self.p.h,
                self.h,
                ciphertext.as_ptr(),
                ciphertext.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut len,
                0,
            )
        })?;
        let mut out = vec![0u8; len as usize];
        // SAFETY: a buffer of the reported size.
        ok(unsafe {
            f(
                self.p.h,
                self.h,
                ciphertext.as_ptr(),
                ciphertext.len() as u32,
                out.as_mut_ptr(),
                len,
                &mut len,
                0,
            )
        })?;
        out.truncate(len as usize);
        Ok(out)
    }

    /// `NCryptKeyDerivation`, size query first.
    pub fn key_derivation(&self, params: &[(u32, Vec<u8>)]) -> Result<Vec<u8>, HRESULT> {
        with_params(params, |desc| {
            let mut len = 0u32;
            call!(KeyDerivation(
                self.p.h,
                self.h,
                desc,
                std::ptr::null_mut(),
                0,
                &mut len,
                0
            ))?;
            let mut out = vec![0u8; len as usize];
            call!(KeyDerivation(
                self.p.h,
                self.h,
                desc,
                out.as_mut_ptr(),
                len,
                &mut len,
                0
            ))?;
            out.truncate(len as usize);
            Ok(out)
        })
    }

    /// `NCryptCreateClaim` with raw parameters, size query first.
    pub fn claim_with(
        &self,
        claim_type: u32,
        params: &[(u32, Vec<u8>)],
        flags: u32,
    ) -> Result<Vec<u8>, HRESULT> {
        with_params(params, |desc| {
            let none = NCRYPT_KEY_HANDLE::default();
            let mut len = 0u32;
            call!(CreateClaim(
                self.p.h,
                self.h,
                none,
                claim_type,
                desc,
                std::ptr::null_mut(),
                0,
                &mut len,
                flags
            ))?;
            let mut out = vec![0u8; len as usize];
            call!(CreateClaim(
                self.p.h,
                self.h,
                none,
                claim_type,
                desc,
                out.as_mut_ptr(),
                len,
                &mut len,
                flags
            ))?;
            out.truncate(len as usize);
            Ok(out)
        })
    }

    /// `NCryptVerifyClaim` with raw parameters.
    pub fn verify_claim_with(
        &self,
        claim_type: u32,
        params: &[(u32, Vec<u8>)],
        blob: &[u8],
        flags: u32,
    ) -> Result<(), HRESULT> {
        with_params(params, |desc| {
            call!(VerifyClaim(
                self.p.h,
                self.h,
                NCRYPT_KEY_HANDLE::default(),
                claim_type,
                desc,
                blob.as_ptr(),
                blob.len() as u32,
                std::ptr::null_mut(),
                flags
            ))
        })
    }

    pub fn delete(self) -> Result<(), HRESULT> {
        let result = call!(DeleteKey(self.p.h, self.h, 0));
        if result.is_ok() {
            self.gone.set(true);
        }
        result
    }
}

impl Drop for Key<'_> {
    fn drop(&mut self) {
        if !self.gone.get() {
            let _ = call!(FreeKey(self.p.h, self.h));
        }
    }
}

/// Runs `f` with an `NCryptBufferDesc` over `(BufferType, data)` entries,
/// or a null descriptor when there are none.
pub fn with_params<R>(
    params: &[(u32, Vec<u8>)],
    f: impl FnOnce(*const BCryptBufferDesc) -> R,
) -> R {
    let mut buffers: Vec<BCryptBuffer> = params
        .iter()
        .map(|(kind, data)| BCryptBuffer {
            cbBuffer: data.len() as u32,
            BufferType: *kind,
            pvBuffer: data.as_ptr() as *mut c_void,
        })
        .collect();
    let desc = BCryptBufferDesc {
        ulVersion: 0,
        cBuffers: buffers.len() as u32,
        pBuffers: buffers.as_mut_ptr(),
    };
    f(if buffers.is_empty() {
        std::ptr::null()
    } else {
        &desc
    })
}

/// An agreed secret handle, freed on drop.
pub struct Secret<'p> {
    pub p: &'p Provider,
    pub h: NCRYPT_SECRET_HANDLE,
}

impl Secret<'_> {
    /// `NCryptDeriveKey`, size query first.
    pub fn derive(&self, kdf: &str, params: &[(u32, Vec<u8>)]) -> Result<Vec<u8>, HRESULT> {
        self.derive_flags(kdf, params, 0)
    }

    pub fn derive_flags(
        &self,
        kdf: &str,
        params: &[(u32, Vec<u8>)],
        flags: u32,
    ) -> Result<Vec<u8>, HRESULT> {
        let kdf = w(kdf);
        with_params(params, |desc| {
            let mut len = 0u32;
            call!(DeriveKey(
                self.p.h,
                self.h,
                PCWSTR(kdf.as_ptr()),
                desc,
                std::ptr::null_mut(),
                0,
                &mut len,
                flags
            ))?;
            let mut out = vec![0u8; len as usize];
            call!(DeriveKey(
                self.p.h,
                self.h,
                PCWSTR(kdf.as_ptr()),
                desc,
                out.as_mut_ptr(),
                len,
                &mut len,
                flags
            ))?;
            out.truncate(len as usize);
            Ok(out)
        })
    }
}

impl Drop for Secret<'_> {
    fn drop(&mut self) {
        let _ = call!(FreeSecret(self.p.h, self.h));
    }
}

/// `NCRYPT_CIPHER_PADDING_INFO` with owned IV storage.
pub struct CipherInfo {
    pub iv: Vec<u8>,
    pub info: NCRYPT_CIPHER_PADDING_INFO,
}

impl CipherInfo {
    // Boxed: the padding structure points into its own buffers.
    #[allow(clippy::unnecessary_box_returns)]
    pub fn new(iv: &[u8], block_padding: bool) -> Box<Self> {
        let mut boxed = Box::new(Self {
            iv: iv.to_vec(),
            info: NCRYPT_CIPHER_PADDING_INFO::default(),
        });
        boxed.info = NCRYPT_CIPHER_PADDING_INFO {
            cbSize: std::mem::size_of::<NCRYPT_CIPHER_PADDING_INFO>() as u32,
            dwFlags: if block_padding {
                CIPHER_BLOCK_PADDING
            } else {
                0
            },
            pbIV: if boxed.iv.is_empty() {
                std::ptr::null_mut()
            } else {
                boxed.iv.as_mut_ptr()
            },
            cbIV: boxed.iv.len() as u32,
            pbOtherInfo: std::ptr::null_mut(),
            cbOtherInfo: 0,
        };
        boxed
    }

    pub fn ptr(&self) -> *const c_void {
        (&self.info as *const NCRYPT_CIPHER_PADDING_INFO).cast()
    }
}

/// AES-GCM parameters with owned buffers.
pub struct GcmInfo {
    pub nonce: Vec<u8>,
    pub aad: Vec<u8>,
    pub tag: Vec<u8>,
    pub auth: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
    pub info: NCRYPT_CIPHER_PADDING_INFO,
}

impl GcmInfo {
    // Boxed: the padding structures point into their own buffers.
    #[allow(clippy::unnecessary_box_returns)]
    pub fn new(nonce: &[u8], aad: &[u8], tag: &[u8]) -> Box<Self> {
        let mut b = Box::new(Self {
            nonce: nonce.to_vec(),
            aad: aad.to_vec(),
            tag: tag.to_vec(),
            auth: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO::default(),
            info: NCRYPT_CIPHER_PADDING_INFO::default(),
        });
        b.auth = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: 1,
            pbNonce: b.nonce.as_mut_ptr(),
            cbNonce: b.nonce.len() as u32,
            pbAuthData: if b.aad.is_empty() {
                std::ptr::null_mut()
            } else {
                b.aad.as_mut_ptr()
            },
            cbAuthData: b.aad.len() as u32,
            pbTag: b.tag.as_mut_ptr(),
            cbTag: b.tag.len() as u32,
            ..Default::default()
        };
        b.info = NCRYPT_CIPHER_PADDING_INFO {
            cbSize: std::mem::size_of::<NCRYPT_CIPHER_PADDING_INFO>() as u32,
            dwFlags: CIPHER_OTHER_PADDING,
            pbIV: std::ptr::null_mut(),
            cbIV: 0,
            pbOtherInfo: (&mut b.auth as *mut BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO).cast(),
            cbOtherInfo: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        };
        b
    }

    pub fn ptr(&self) -> *const c_void {
        (&self.info as *const NCRYPT_CIPHER_PADDING_INFO).cast()
    }
}

/// Deterministic test bytes.
pub fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Decodes a hex test vector.
pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// `BCRYPT_PKCS1_PADDING_INFO` with an owned hash name.
pub struct Pkcs1Info {
    name: Vec<u16>,
    info: BCRYPT_PKCS1_PADDING_INFO,
}

impl Pkcs1Info {
    // Boxed: the padding structure points into its own buffers.
    #[allow(clippy::unnecessary_box_returns)]
    pub fn new(hash: Option<&str>) -> Box<Self> {
        let mut b = Box::new(Self {
            name: hash.map(w).unwrap_or_default(),
            info: BCRYPT_PKCS1_PADDING_INFO::default(),
        });
        if !b.name.is_empty() {
            b.info.pszAlgId = PCWSTR(b.name.as_ptr());
        }
        b
    }

    pub fn ptr(&self) -> *const c_void {
        (&self.info as *const BCRYPT_PKCS1_PADDING_INFO).cast()
    }
}

/// `BCRYPT_PSS_PADDING_INFO` with an owned hash name.
pub struct PssInfo {
    name: Vec<u16>,
    info: BCRYPT_PSS_PADDING_INFO,
}

impl PssInfo {
    #[allow(clippy::unnecessary_box_returns)]
    pub fn new(hash: &str, salt: u32) -> Box<Self> {
        let mut b = Box::new(Self {
            name: w(hash),
            info: BCRYPT_PSS_PADDING_INFO::default(),
        });
        b.info = BCRYPT_PSS_PADDING_INFO {
            pszAlgId: PCWSTR(b.name.as_ptr()),
            cbSalt: salt,
        };
        b
    }

    pub fn ptr(&self) -> *const c_void {
        (&self.info as *const BCRYPT_PSS_PADDING_INFO).cast()
    }
}

/// `BCRYPT_OAEP_PADDING_INFO` with an owned hash name and label.
pub struct OaepInfo {
    name: Vec<u16>,
    label: Vec<u8>,
    info: BCRYPT_OAEP_PADDING_INFO,
}

impl OaepInfo {
    #[allow(clippy::unnecessary_box_returns)]
    pub fn new(hash: &str, label: &[u8]) -> Box<Self> {
        let mut b = Box::new(Self {
            name: w(hash),
            label: label.to_vec(),
            info: BCRYPT_OAEP_PADDING_INFO::default(),
        });
        b.info = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: PCWSTR(b.name.as_ptr()),
            pbLabel: if b.label.is_empty() {
                std::ptr::null_mut()
            } else {
                b.label.as_mut_ptr()
            },
            cbLabel: b.label.len() as u32,
        };
        b
    }

    pub fn ptr(&self) -> *const c_void {
        (&self.info as *const BCRYPT_OAEP_PADDING_INFO).cast()
    }
}

/// SHA digest of `data` on the host.
pub fn sha(len: usize, data: &[u8]) -> Vec<u8> {
    let mut algo = match len {
        20 => tsra_crypto::HashAlgo::sha1(),
        32 => tsra_crypto::HashAlgo::sha256(),
        48 => tsra_crypto::HashAlgo::sha384(),
        64 => tsra_crypto::HashAlgo::sha512(),
        _ => panic!("digest length"),
    };
    tsra_crypto::Hasher::hash_vec(&mut algo, data).expect("hash")
}
