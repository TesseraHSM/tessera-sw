// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Crypto Officer administration (`tsra_ksp::admin`, behind
//! `tsra_ksp_admin`) of a factory-fresh simulator partition: pinning the
//! root, replacing the default PSKs, provisioning the partition from the
//! owner's policy and chain, and serving the provider from the protected
//! Crypto User PSK file it leaves; then later and interrupted rotations and
//! the refusals. One sequential case, as the steps share partition state.

#![cfg(windows)]

mod common;

use std::path::Path;
use std::path::PathBuf;

use common::ex::CaKey;
use common::ex::build_pta_intermediate;
use common::ex::build_root;
use common::ex::part_policy;
use common::ex::pta_pub_from_csr;
use common::*;
use tsra_ksp::admin;
use tsra_ksp::admin::KspError;
use tsra_ksp::admin::Officer;
use tsra_ksp::admin::Protector;
use tsra_ksp::admin::Role;
use tsra_ksp::testing;
use tsra_ksp::testing::TestConfig;
use tsra_ksp::testing::TestEx;
use tsra_ksp::testing::TestMode;

const DPAPI: Protector = Protector::Dpapi;

/// Points the provider at the simulator and the protected Crypto User PSK
/// in `psk_file`, dropping any open session.
fn serve_provider(root: [u8; 48], psk_file: &Path, dir: &Path) {
    testing::reset_device();
    testing::install(TestConfig {
        mode: TestMode::Ex,
        device_path: None,
        state_dir: dir.join("state"),
        user_key_dir: dir.join("user"),
        fips: false,
        legacy_obk: Vec::new(),
        legacy_pota_private_key: Vec::new(),
        legacy_credentials: Vec::new(),
        ex: Some(TestEx {
            root_spki_sha384: root,
            psk: [0; 32],
            psk_file: Some(psk_file.to_path_buf()),
            crypto_officer: false,
        }),
    });
}

/// The provider opens an EX session and signs with a fresh key.
fn provider_signs() {
    let p = Provider::open();
    let key = p.generate("ECDSA_P256", None, 0).expect("generate");
    let digest = [7u8; 32];
    let sig = key.sign(std::ptr::null(), &digest, 0).expect("sign");
    key.verify(std::ptr::null(), &digest, &sig, 0)
        .expect("verify");
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tsra_ksp_admin_it_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn officer_administers_a_factory_fresh_partition() {
    assert!(
        ddi_sock_server::autostarted(),
        "only the in-process simulator is provisioned"
    );
    let dir = temp_dir();

    // The root: a deployment compares it with an independently trusted
    // value; the test trusts the simulator's.
    let (path, root) = admin::device_root(None).expect("device root");
    assert_eq!(
        Officer::connect(Some(&path), [0x11; 48]).err(),
        Some(KspError::Permission),
        "a partition without the pinned root is refused"
    );
    let officer = Officer::connect(Some(&path), root).expect("connect");

    // The Crypto Officer PSK replaces the factory default.
    let co = dir.join("co.psk");
    officer
        .rotate_psk(Role::Officer, None, &co, DPAPI)
        .expect("rotate the CO PSK");
    assert!(
        officer
            .rotate_psk(Role::Officer, None, &dir.join("unused-co.psk"), DPAPI)
            .is_err(),
        "the default CO PSK opens no session"
    );

    // Provisioning from the owner's policy; the owner signs the request.
    let owner = CaKey::generate();
    let policy = part_policy(&owner.raw_pub());
    let seed = dir.join("mach.seed");
    let csr = officer
        .init_partition(&co, &policy, &seed, DPAPI)
        .expect("PartInit");
    assert!(seed.exists(), "the machine seed is kept, protected");
    assert_eq!(
        officer.init_partition(&co, &policy, &seed, DPAPI).err(),
        Some(KspError::Exists),
        "a machine seed is never overwritten"
    );
    assert!(
        officer
            .init_partition(&co, &policy, &dir.join("second.seed"), DPAPI)
            .is_err(),
        "PartInit is write-once"
    );
    let chain = vec![
        build_root(&owner),
        build_pta_intermediate(&pta_pub_from_csr(&csr), &owner),
    ];
    officer
        .finalize_partition(&co, &policy, &chain)
        .expect("PartFinal");

    // The Crypto User PSK the provider presents.
    let cu = dir.join("cu.psk");
    officer
        .rotate_psk(Role::User, None, &cu, DPAPI)
        .expect("rotate the CU PSK");
    serve_provider(root, &cu, &dir);
    provider_signs();

    // A later rotation starts from the PSK file; the old PSK is retired.
    let retired = dir.join("retired.psk");
    std::fs::copy(&cu, &retired).expect("keep the old PSK file");
    officer
        .rotate_psk(Role::User, Some(&cu), &cu, DPAPI)
        .expect("rotate again");
    assert!(
        officer
            .rotate_psk(
                Role::User,
                Some(&retired),
                &dir.join("unused-cu.psk"),
                DPAPI
            )
            .is_err(),
        "the retired PSK opens no session"
    );
    serve_provider(root, &cu, &dir);
    provider_signs();

    // A rotation interrupted after the device switched: the staged PSK is
    // current, the file still holds the old one. The next rotation
    // completes it and rotates.
    let stale = std::fs::read(&cu).expect("current PSK file");
    officer
        .rotate_psk(Role::User, Some(&cu), &cu, DPAPI)
        .expect("rotate");
    std::fs::copy(&cu, admin::staged_psk_path(&cu)).expect("stage");
    std::fs::write(&cu, &stale).expect("stale file");
    officer
        .rotate_psk(Role::User, Some(&cu), &cu, DPAPI)
        .expect("complete the interrupted rotation and rotate");
    assert!(!admin::staged_psk_path(&cu).exists());
    serve_provider(root, &cu, &dir);
    provider_signs();

    testing::reset_device();
    testing::uninstall();
    let _ = std::fs::remove_dir_all(&dir);
}
