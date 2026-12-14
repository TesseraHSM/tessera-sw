// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NSSR rows for the BK3 provisioning opcodes.
//!
//! NSSR keeps a partition's provisioning: the sealed BK3 survives
//! byte-identical and the one-shot `InitBk3` / `SetSealedBk3` stay spent.
//! These rows run only against this process's auto-started emulator because
//! the one-shot state cannot be reset on hardware, where
//! `secure_provision_lm_sim.rs` covers the contract.

#![cfg(test)]

use test_with_tracing::test;

use super::*;

#[test]
fn nssr_init_bk3() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    ddi_dev_test(
        |_, _, _| 0,
        common_cleanup,
        |dev, ddi, path, _| {
            common_cleanup(dev, ddi, path, None);
            let init = |dev: &Dev| helper_init_bk3(dev, HARD_CODED_BK3.to_vec());
            init(dev).expect("InitBk3");
            assert_status(
                init(dev),
                DdiStatus::Bk3AlreadyInitialized,
                "one-shot before NSSR",
            );
            nssr(dev);
            assert_status(
                init(dev),
                DdiStatus::Bk3AlreadyInitialized,
                "one-shot after NSSR",
            );
        },
    );
}

#[test]
fn nssr_get_sealed_bk3() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    ddi_dev_test(
        |_, _, _| 0,
        common_cleanup,
        |dev, ddi, path, _| {
            let lm = Lm::new(dev, ddi, path);
            let sealed = helper_get_sealed_bk3(dev)
                .expect("GetSealedBk3")
                .data
                .sealed_bk3;
            assert_eq!(sealed, lm.0.masked_bk3);
            nssr(dev);
            let after = helper_get_sealed_bk3(dev)
                .expect("GetSealedBk3 after NSSR")
                .data
                .sealed_bk3;
            assert_eq!(after, sealed, "sealed BK3 must survive NSSR byte-identical");
        },
    );
}

#[test]
fn nssr_set_sealed_bk3() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    ddi_dev_test(
        |_, _, _| 0,
        common_cleanup,
        |dev, ddi, path, _| {
            let lm = Lm::new(dev, ddi, path);
            let blob = lm.0.masked_bk3.as_slice().to_vec();
            let set = |dev: &Dev| helper_set_sealed_bk3(dev, blob.clone());
            assert_status(
                set(dev),
                DdiStatus::SealedBk3AlreadySet,
                "write-once before NSSR",
            );
            nssr(dev);
            assert_status(
                set(dev),
                DdiStatus::SealedBk3AlreadySet,
                "write-once after NSSR",
            );
        },
    );
}

// NOTE(nssr): the host classifies SetInitBk3Pin / SecureInitBk3 as NoSession,
// but firmware has neither opcode and treats unknown opcodes as in-session, so
// it rejects the NoSession SQE with `InvalidArg` before dispatch. Hardware
// semantics across NSSR are covered by `secure_provision_lm_sim.rs`.

#[test]
fn nssr_set_init_bk3_pin() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    ddi_dev_test(
        |_, _, _| 0,
        common_cleanup,
        |dev, ddi, path, _| {
            common_cleanup(dev, ddi, path, None);
            let set_pin = |dev: &Dev| set_init_bk3_pin(dev, TEST_CRED_ID, TEST_CRED_PIN);
            assert_status(set_pin(dev), DdiStatus::InvalidArg, "before NSSR");
            nssr(dev);
            assert_status(set_pin(dev), DdiStatus::InvalidArg, "after NSSR");
        },
    );
}

#[test]
fn nssr_secure_init_bk3() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    ddi_dev_test(
        |_, _, _| 0,
        common_cleanup,
        |dev, ddi, path, _| {
            common_cleanup(dev, ddi, path, None);
            let secure_init = |dev: &Dev| {
                let (bk3, pub_key) = build_secure_init_bk3_payload(
                    dev,
                    TEST_CRED_ID,
                    TEST_CRED_PIN,
                    &HARD_CODED_BK3,
                )
                .expect("SecureInitBk3 payload");
                helper_secure_init_bk3(dev, bk3, pub_key)
            };
            assert_status(secure_init(dev), DdiStatus::InvalidArg, "before NSSR");
            nssr(dev);
            assert_status(secure_init(dev), DdiStatus::InvalidArg, "after NSSR");
        },
    );
}
