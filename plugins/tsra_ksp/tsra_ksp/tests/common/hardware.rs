// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hardware runs.
//!
//! Without `transport=sock` in `TSRA_TEST_ARGS` the suites reach real devices
//! through the driver. They then run only against the partition that
//! `TSRA_KSP_TEST_DEVICE` pins, after checking its identity key, and never
//! provision it. The variable is a `;`-separated list of:
//!
//! - `path=<partition path>` and `id=<SHA-384 of the partition identity
//!   public key, hex>`, both required. The ignored `identify_partitions` test
//!   of the `hardware` test binary lists them without changing any device.
//! - `legacy_init=1` lets the legacy suite establish its test credential on
//!   the partition, which persists until the device resets.
//! - `ex_root=<hex>` and `ex_psk=<hex>`: the pinned root SPKI SHA-384 and the
//!   Crypto User PSK of a partition provisioned out of band, for the EX suite.
//! - `ex_provision=1` lets the ignored `provision_ex_partition` test of the
//!   `hardware` test binary provision a factory-fresh EX partition with test
//!   values; it prints the `ex_root` and `ex_psk` to pin afterwards.
//! - `state=<dir>`: the provider's machine state directory, instead of a new
//!   temporary one per run. The SDK keeps the partition's backup masking key
//!   there, so a later run can rejoin a legacy partition that an earlier run
//!   initialized and that has not reset since. Use one directory per device.

use std::path::PathBuf;

use tsra_api::*;
use tsra_ksp::testing::TestEx;

pub const DEVICE_ENV: &str = "TSRA_KSP_TEST_DEVICE";

/// The pinned hardware partition.
pub struct Target {
    pub path: String,
    id: [u8; 48],
    pub legacy_init: bool,
    /// Lets the explicit provisioning test provision the partition.
    pub ex_provision: bool,
    pub ex: Option<TestEx>,
    /// Machine state directory kept across runs.
    pub state_dir: Option<PathBuf>,
}

/// The hardware target, or `None` on the in-process simulator. Panics,
/// before any device is touched, when a hardware run pins no partition.
pub fn target() -> Option<Target> {
    let value = std::env::var(DEVICE_ENV).ok();
    if ddi_sock_server::autostarted() {
        assert!(
            value.is_none(),
            "{DEVICE_ENV} pins hardware, but TSRA_TEST_ARGS selects the simulator"
        );
        return None;
    }
    let value = value.unwrap_or_else(|| {
        panic!("refusing to test hardware without {DEVICE_ENV} (path=...;id=...)")
    });
    Some(parse(&value).unwrap_or_else(|err| panic!("{DEVICE_ENV}: {err}")))
}

pub fn parse(value: &str) -> Result<Target, String> {
    let (mut path, mut id, mut legacy_init, mut root, mut psk) = (None, None, false, None, None);
    let mut ex_provision = false;
    let mut state_dir = None;
    for pair in value.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (key, val) = pair
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got {pair:?}"))?;
        match key.trim() {
            "path" => path = Some(val.trim().to_owned()),
            "id" => id = Some(unhex::<48>(val)?),
            "legacy_init" => legacy_init = val.trim() == "1",
            "ex_provision" => ex_provision = val.trim() == "1",
            "ex_root" => root = Some(unhex::<48>(val)?),
            "ex_psk" => psk = Some(unhex::<32>(val)?),
            "state" if !val.trim().is_empty() => state_dir = Some(PathBuf::from(val.trim())),
            "state" => return Err("state needs a directory".into()),
            other => return Err(format!("unknown key {other:?}")),
        }
    }
    let ex = match (root, psk) {
        (Some(root_spki_sha384), Some(psk)) => Some(TestEx {
            root_spki_sha384,
            psk,
            psk_file: None,
            crypto_officer: false,
        }),
        (None, None) => None,
        _ => return Err("ex_root and ex_psk go together".into()),
    };
    Ok(Target {
        path: path.ok_or("path is required")?,
        id: id.ok_or("id is required")?,
        legacy_init,
        ex_provision,
        ex,
        state_dir,
    })
}

fn unhex<const N: usize>(value: &str) -> Result<[u8; N], String> {
    let value = value.trim();
    let digits = |i: usize| u8::from_str_radix(value.get(i..i + 2).unwrap_or("zz"), 16);
    if value.len() != 2 * N {
        return Err(format!("expected {N} hex bytes, got {:?}", value));
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = digits(2 * i).map_err(|_| format!("invalid hex {value:?}"))?;
    }
    Ok(out)
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-384 of a partition's identity public key.
pub fn identity(part: &HsmPartition) -> [u8; 48] {
    let key = part.pub_key().expect("partition identity key");
    tsra_crypto::Hasher::hash_vec(&mut tsra_crypto::HashAlgo::sha384(), &key)
        .expect("SHA-384")
        .try_into()
        .expect("48 bytes")
}

impl Target {
    /// Checks that the pinned partition is present and has the pinned
    /// identity key, before the provider uses it.
    pub fn verify(&self) {
        let info = HsmPartitionManager::partition_info_list()
            .into_iter()
            .find(|p| p.path == self.path)
            .unwrap_or_else(|| panic!("partition {} is not present", self.path));
        let rev = info.api_rev_range.expect("API revisions").min();
        let part = HsmPartitionManager::open_partition(&info.path, rev).expect("open partition");
        assert_eq!(
            to_hex(&identity(&part)),
            to_hex(&self.id),
            "partition {} is not the pinned device",
            self.path
        );
    }
}
