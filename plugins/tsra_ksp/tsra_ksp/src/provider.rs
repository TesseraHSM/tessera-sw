// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Provider objects behind `NCRYPT_PROV_HANDLE`s, and agreed secrets behind
//! `NCRYPT_SECRET_HANDLE`s.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use parking_lot::RwLock;
use tsra_api::HsmGenericSecretKey;

use crate::cng::*;
use crate::config::Config;
use crate::device;
use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;
use crate::keys::props::PropValue;
use crate::keys::props::decode_str;

static NEXT_PROVIDER_ID: AtomicU64 = AtomicU64::new(1);

/// An open provider.
pub struct Provider {
    pub id: u64,
    pub config: Arc<Config>,
    use_context: RwLock<Option<String>>,
}

impl Provider {
    pub fn new(config: Arc<Config>) -> Self {
        Self {
            id: NEXT_PROVIDER_ID.fetch_add(1, Ordering::Relaxed),
            config,
            use_context: RwLock::new(None),
        }
    }

    /// The HSM connection, opened on first use.
    pub fn device(&self) -> KspResult<Arc<Device>> {
        device::get(&self.config)
    }

    /// `NCryptGetProperty` on the provider.
    pub fn get_property(&self, property: &str) -> KspResult<PropValue> {
        // Static metadata never needs the device.
        let value = match property {
            PROP_NAME => PropValue::Str(PROVIDER_NAME.into()),
            PROP_VERSION => PropValue::U32(PROVIDER_VERSION),
            PROP_IMPL_TYPE => PropValue::U32(IMPL_HARDWARE_FLAG),
            PROP_MAX_NAME_LENGTH => PropValue::U32(MAX_KEY_NAME_CHARS as u32),
            PROP_USE_CONTEXT => PropValue::Str(
                self.use_context
                    .read()
                    .clone()
                    .ok_or(KspError::PropertyNotFound)?,
            ),
            PROP_TSRA_FIPS_MODE => PropValue::U32(u32::from(self.config.fips)),
            PROP_TSRA_SESSION_MODE => PropValue::Str(self.device()?.mode.name().into()),
            PROP_TSRA_DEVICE_PATH => PropValue::Str(self.device()?.path.clone()),
            PROP_TSRA_FIRMWARE_VERSION => PropValue::Str(self.device()?.partition.firmware_ver()),
            PROP_TSRA_HARDWARE_VERSION => PropValue::Str(self.device()?.partition.hardware_ver()),
            PROP_TSRA_DRIVER_VERSION => PropValue::Str(self.device()?.partition.driver_ver()),
            PROP_TSRA_KDF_INPUT => PropValue::Str(self.device()?.kdf_input()?.name().into()),
            _ => return Err(KspError::NotSupported),
        };
        Ok(value)
    }

    /// `NCryptSetProperty` on the provider.
    pub fn set_property(&self, property: &str, input: &[u8]) -> KspResult<()> {
        match property {
            PROP_USE_CONTEXT => {
                *self.use_context.write() = Some(decode_str(input)?);
                Ok(())
            }
            // No UI is ever shown; the handle is accepted and ignored.
            PROP_WINDOW_HANDLE => Ok(()),
            _ => Err(KspError::NotSupported),
        }
    }
}

/// An agreed secret; the secret itself stays in the HSM.
pub struct SecretObject {
    pub provider_id: u64,
    pub device: Arc<Device>,
    pub secret: HsmGenericSecretKey,
}
