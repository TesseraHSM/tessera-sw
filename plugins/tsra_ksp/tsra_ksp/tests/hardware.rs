// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Support for hardware runs: lists the partitions a run can pin, probes their
//! transport, provisions an EX partition when explicitly allowed, and checks
//! that pinning settings parse strictly.

#![cfg(windows)]

mod common;

use common::hardware;
use tsra_api::*;

/// Prints each partition's `TSRA_KSP_TEST_DEVICE` pin with its API
/// revisions and versions. Reads identities only; changes no device state.
/// With `TSRA_KSP_IDENTIFY` set, only partitions whose path contains it
/// (ignoring case) are opened; the others show their API revisions only.
#[test]
#[ignore = "lists the partitions present; run explicitly with output shown"]
fn identify_partitions() {
    let filter = std::env::var("TSRA_KSP_IDENTIFY")
        .ok()
        .map(|f| f.to_lowercase());
    for info in HsmPartitionManager::partition_info_list() {
        let Some(range) = info.api_rev_range else {
            println!("{}: no API revisions (not ready)", info.path);
            continue;
        };
        if filter
            .as_ref()
            .is_some_and(|f| !info.path.to_lowercase().contains(f))
        {
            println!("{}: API {:?} to {:?}", info.path, range.min(), range.max());
            continue;
        }
        let part =
            HsmPartitionManager::open_partition(&info.path, range.min()).expect("open partition");
        println!(
            "path={};id={}\n    API {:?} to {:?}, firmware {}, hardware {}, driver {}",
            info.path,
            hardware::to_hex(&hardware::identity(&part)),
            range.min(),
            range.max(),
            part.firmware_ver(),
            part.hardware_ver(),
            part.driver_ver()
        );
    }
}

#[test]
#[ignore = "probes the partitions' transport; run explicitly with output shown"]
fn probe_transport() {
    // Prints what the SDK reports for the partitions whose path contains
    // `TSRA_KSP_IDENTIFY` (all without it): the API revisions it reads (TBOR,
    // or MBOR from MBOR-only firmware) or why it cannot, then, at the highest
    // revision, the partition type, PCI location, firmware, hardware and
    // driver versions, whether the security domain is initialized, and the
    // PID. Only reads; opens no session.
    let filter = std::env::var("TSRA_KSP_IDENTIFY")
        .ok()
        .map(|f| f.to_lowercase());
    for info in HsmPartitionManager::partition_info_list() {
        if filter
            .as_ref()
            .is_some_and(|f| !info.path.to_lowercase().contains(f))
        {
            continue;
        }
        println!("{}", info.path);
        let Some(range) = info.api_rev_range else {
            // Opening reads the revisions first and reports why it cannot;
            // the revision asked for does not matter then.
            let any = HsmApiRev { major: 1, minor: 0 };
            match HsmPartitionManager::open_partition(&info.path, any) {
                Ok(_) => println!("    no API revisions listed, but readable now"),
                Err(err) => println!("    no API revisions: {err:?}"),
            }
            continue;
        };
        println!("    API {:?} to {:?}", range.min(), range.max());
        let part = match HsmPartitionManager::open_partition(&info.path, range.max()) {
            Ok(part) => part,
            Err(err) => {
                println!("    open: {err:?}");
                continue;
            }
        };
        println!(
            "    {:?} partition, PCI {}, firmware {}, hardware {}, driver {}",
            part.part_type(),
            part.pci_info(),
            part.firmware_ver(),
            part.hardware_ver(),
            part.driver_ver()
        );
        println!(
            "    security domain initialized: {:?}",
            part.sd_initialized()
        );
        println!(
            "    PID: {:?}",
            part.pid().map(|pid| hardware::to_hex(&pid))
        );
    }
}

/// Provisions the pinned, factory-fresh EX partition as a Crypto Officer
/// would out of band (see `common::ex::provision`): fixed test PSKs, a fixed
/// test machine seed and an ephemeral test owner. Prints the `ex_root` and
/// `ex_psk` the EX and FIPS suites pin. Changes the partition until it
/// resets, so it runs only with `ex_provision=1` in the pin.
#[test]
#[ignore = "provisions the pinned partition; run explicitly with ex_provision=1"]
fn provision_ex_partition() {
    let target = hardware::target().expect("provisions hardware only");
    assert!(
        target.ex_provision,
        "provisioning changes {}; allow it with ex_provision=1",
        target.path
    );
    target.verify();
    let info = HsmPartitionManager::partition_info_list()
        .into_iter()
        .find(|p| p.path == target.path)
        .expect("pinned partition");
    let ex = common::ex::provision(&info);
    println!(
        "ex_root={};ex_psk={}",
        hardware::to_hex(&ex.root_spki_sha384),
        hardware::to_hex(&ex.psk)
    );
}

#[test]
fn device_settings_parse_strictly() {
    let id = "ab".repeat(48);
    let target = hardware::parse(&format!(r" path=\\?\pci#x ; id={id};legacy_init=1"))
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(target.path, r"\\?\pci#x");
    assert!(target.legacy_init && !target.ex_provision && target.ex.is_none());
    assert_eq!(target.state_dir, None);
    let kept = hardware::parse(&format!(r"path=p;id={id};state= C:\ProgramData\ksp\0x54 "))
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        kept.state_dir,
        Some(std::path::PathBuf::from(r"C:\ProgramData\ksp\0x54"))
    );
    let provision = hardware::parse(&format!("path=p;id={id};ex_provision=1"))
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(provision.ex_provision && !provision.legacy_init);
    let ex = hardware::parse(&format!(
        "path=p;id={id};ex_root={id};ex_psk={}",
        "5a".repeat(32)
    ))
    .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(ex.ex.map(|e| e.psk), Some([0x5a; 32]));
    for bad in [
        format!("id={id}"),
        "path=p".to_string(),
        format!("path=p;id={}", "ab".repeat(47)),
        format!("path=p;id={}zz", "ab".repeat(47)),
        format!("path=p;id={id};ex_root={id}"),
        format!("path=p;id={id};bogus=1"),
        format!("path=p;id={id};state= "),
    ] {
        assert!(hardware::parse(&bad).is_err(), "{bad}");
    }
}
