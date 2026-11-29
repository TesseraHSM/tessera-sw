// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! EX (API revision 1.1 and later) partitions: TBOR security-domain sessions.
//!
//! The provider runs in the Crypto User role only. It never provisions an EX
//! partition: the Crypto Officer does that out of band (`tsra_ksp_admin`),
//! including rotating the default PSKs. The session handshake authenticates
//! the device against the independently pinned root and binds the role PSK,
//! which never crosses the transport in the clear.

use tsra_api::*;

use crate::config::Config;
use crate::error::KspError;
use crate::error::KspResult;

/// Lowest API revision offering EX sessions.
pub const EX_MIN_API_REV: HsmApiRev = HsmApiRev { major: 1, minor: 1 };

/// Opens an EX partition at `rev` and a role session on it.
pub fn open(config: &Config, path: &str, rev: HsmApiRev) -> KspResult<(HsmPartition, HsmSession)> {
    let ex = config.ex.as_ref().ok_or(KspError::DeviceNotReady)?;
    let psk = ex.psk.load()?;
    let psk: &[u8; PSK_LEN] = psk
        .as_slice()
        .try_into()
        .map_err(|_| KspError::KeysetEntryBad)?;
    let role = if ex.crypto_officer {
        HsmPskId::CO
    } else {
        HsmPskId::CU
    };
    let partition = HsmPartitionManager::open_partition(path, rev)?;
    let session = partition.open_session_ex(
        rev,
        &ex.root_spki_sha384,
        HsmSessionPsk::with_psk(role, psk),
        HsmSessionSuite::EcdhP384,
    )?;
    Ok((partition, session))
}
