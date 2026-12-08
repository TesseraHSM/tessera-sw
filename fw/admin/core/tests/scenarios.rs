// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Scenario tests: the admin core's services run against a fake platform
//! (see `fake`) through host, HSM, SP and PCIe scenarios.

#![allow(clippy::unwrap_used)]

mod fake;

use fake::opc::*;
use fake::*;
use tsra_fw_admin_pal_traits::*;

const PF: Pfn = Pfn::PF;

fn vf(n: u8) -> Pfn {
    Pfn::vf(n).unwrap()
}

fn owned_by(fake: &Fake, f: Pfn) -> usize {
    let table = fake.table.borrow().unwrap();
    table.iter().filter(|e| e.owner == Some(f)).count()
}

#[test]
fn pf_bring_up_and_admin_commands() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(fake.hsm_calls.borrow()[..], [HsmCall::Pfn(64, 1)]);
        let c = fake.ctrl(PF);
        let (asq, acq) = (fake.sqs.borrow()[&(0, 64)], fake.cqs.borrow()[&(0, 64)]);
        assert_eq!((asq.base, asq.size), (c.asq, c.asqs));
        assert_eq!((acq.base, acq.size, acq.vector), (c.acq, c.acqs, Some(0)));
        assert_eq!(fake.msix.borrow()[..], [64]);

        let cqe = exec(fake, PF, IDENTIFY, 0x3000, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, 0);
        let id = fake.read_host(0x3000, 102);
        assert_eq!(&id[0..2], &[0x14, 0x14]);
        assert_eq!(&id[36..43], b"1.2.3.4");
        assert_eq!(&id[74..76], &[0, 0]);

        // Queue counts come from the resources.
        let get = |fid: u32| exec(fake, PF, GET_FEATURES, 0, [fid, 0, 0, 0, 0, 0]);
        assert_eq!(get(0x07).await.status, AdminStatus::INVALID_FIELD.0);
        let cqe = set_res(fake, PF, 4).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 0));
        // The ready PF's partition is enabled again after it is provisioned.
        let n = fake.hsm_calls.borrow().len();
        let expected = [HsmCall::SetResource(64, 0xF), HsmCall::Pfn(64, 1)];
        assert_eq!(fake.hsm_calls.borrow()[n - 2..], expected);
        assert_eq!(owned_by(fake, PF), 4);
        assert_eq!(get(0x07).await.dw0, 0x0003_0003);
        assert_eq!(get(0xC1).await.dw0, 0x0007_0007);
        assert_eq!(get(0xC2).await.dw0, 1);
        let cqe = exec(fake, PF, SET_FEATURES, 0, [0xC2, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_OPCODE.0);

        // A replay of the same count and GUID is not passed to the HSM; DW0
        // is the count.
        let calls = fake.hsm_calls.borrow().len();
        let cqe = set_res(fake, PF, 4).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 4));
        assert_eq!(fake.hsm_calls.borrow().len(), calls);
        let cqe = exec(fake, PF, GET_RES_CNT, 0, [0, 0, 0, 0, 0, 0]).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 4));

        let cqe = exec(fake, PF, SET_RES_CNT, 0, [0, 66, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_FIELD.0);
        let cqe = exec(fake, PF, SET_RES_CNT, 0, [65, 1, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_FIELD.0);
        let cqe = exec(fake, PF, 0x7F, 0, [0; 6]).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_OPCODE.0);

        assert!(fake.heartbeats.get() > 0);
    });
}

#[test]
fn io_queue_commands() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 2).await;
        create_pair(fake, PF, 1, 1).await;
        create_pair(fake, PF, 257, 16).await;
        assert!(fake.sqs.borrow().contains_key(&(1, 0)));
        assert!(fake.sqs.borrow().contains_key(&(3, 0)));

        let cq =
            |cdw10: u32, cdw11: u32| exec(fake, PF, CREATE_CQ, 0x9000, [cdw10, cdw11, 0, 0, 0, 0]);
        let ien = |vector: u32| 3 | vector << 16;
        let sz = 15 << 16;
        assert_eq!(cq(sz, ien(1)).await.status, AdminStatus::INVALID_QID.0);
        assert_eq!(
            cq(2 | sz, 2 | 1 << 16).await.status,
            AdminStatus::INTERNAL_ERROR.0
        );
        assert_eq!(cq(2, ien(1)).await.status, AdminStatus::INVALID_QSIZE.0);
        let too_big = 2 | 1024 << 16;
        assert_eq!(
            cq(too_big, ien(1)).await.status,
            AdminStatus::INVALID_QSIZE.0
        );
        assert_eq!(
            cq(2 | sz, ien(16)).await.status,
            AdminStatus::INVALID_VECTOR.0
        );
        assert_eq!(
            cq(256 | sz, ien(15)).await.status,
            AdminStatus::INVALID_VECTOR.0
        );
        assert_eq!(
            cq(3 | sz, ien(1)).await.status,
            AdminStatus::INTERNAL_ERROR.0
        );
        assert_eq!(cq(66 | sz, ien(1)).await.status, AdminStatus::INVALID_QID.0);
        assert_eq!(
            cq(1 | sz, ien(1)).await.status,
            AdminStatus::INTERNAL_ERROR.0
        );

        let sq = |qid: u32, cqid: u32| {
            exec(
                fake,
                PF,
                CREATE_SQ,
                0xA000,
                [qid | sz, 1 | cqid << 16, 0, 0, 0, 0],
            )
        };
        assert_eq!(sq(2, 0).await.status, AdminStatus::INVALID_CQ.0);
        assert_eq!(sq(2, 2).await.status, AdminStatus::INTERNAL_ERROR.0);
        assert_eq!(sq(1, 1).await.status, AdminStatus::INTERNAL_ERROR.0);
        // Completions go to the completion queue with the SQ's own id.
        assert_eq!(sq(2, 1).await.status, AdminStatus::INVALID_CQ.0);
        assert!(fake.find_sq(PF, 2).is_none());
        let sq_cdw = [2 | 1024 << 16, 1 | 2 << 16, 0, 0, 0, 0];
        let cqe = exec(fake, PF, CREATE_SQ, 0xA000, sq_cdw).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_QSIZE.0);

        // The queue controller ignores the low two bits of a queue base.
        let cdw = [2 | sz, 1 | 2 << 16, 0, 0, 0, 0];
        let cqe = exec(fake, PF, CREATE_CQ, 0x9002, cdw).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_FIELD.0);
        let cqe = exec(fake, PF, CREATE_SQ, 0xA001, cdw).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_FIELD.0);
        assert!(fake.find_cq(PF, 2).is_none());

        let delete = |opcode: u8, qid: u32| exec(fake, PF, opcode, 0, [qid, 0, 0, 0, 0, 0]);
        let status = delete(DELETE_CQ, 1).await.status;
        assert_eq!(status, AdminStatus::INVALID_QUEUE_DELETION.0);
        assert_eq!(
            delete(DELETE_SQ, 0).await.status,
            AdminStatus::INVALID_QID.0
        );
        assert_eq!(delete(DELETE_SQ, 1).await.status, 0);
        assert!(!fake.sqs.borrow().contains_key(&(1, 0)));
        assert_eq!(
            delete(DELETE_SQ, 1).await.status,
            AdminStatus::INTERNAL_ERROR.0
        );
        assert_eq!(delete(DELETE_CQ, 1).await.status, 0);
        assert!(!fake.cqs.borrow().contains_key(&(1, 0)));

        // Delete waits for the commands fetched from the queue.
        fake.update_sq(PF, 257, |q| q.in_flight = 1);
        let cid = fake.submit(PF, DELETE_SQ, 0, [257, 0, 0, 0, 0, 0]);
        idle(fake, 100).await;
        assert!(fake.cqe(PF, cid).is_none());
        assert!(!fake.find_sq(PF, 257).unwrap().1.enabled);
        fake.update_sq(PF, 257, |q| q.in_flight = 0);
        until(|| fake.cqe(PF, cid).is_some()).await;
        assert!(fake.find_sq(PF, 257).is_none());

        // A ready PF's count does not change while it has an IO submission
        // queue: the HSM provisions its partition again.
        create_pair(fake, PF, 2, 2).await;
        assert!(fake.sqs.borrow().contains_key(&(1, 1)));
        let status = set_res(fake, PF, 1).await.status;
        assert_eq!(status, AdminStatus::INTERNAL_ERROR.0);
        assert!(fake.sqs.borrow().contains_key(&(1, 1)));
        assert_eq!(owned_by(fake, PF), 2);

        // Without one, shrinking deletes the completion queues left on the
        // released resource, and the PF's partition is enabled again.
        assert_eq!(delete(DELETE_SQ, 2).await.status, 0);
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(set_res(fake, PF, 1).await.status, 0);
        let expected = [HsmCall::SetResource(64, 1), HsmCall::Pfn(64, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], expected);
        assert!(!fake.cqs.borrow().contains_key(&(1, 1)));
        assert!(fake.find_cq(PF, 257).is_some());
    });
}

#[test]
fn hsm_refusal_keeps_controller_not_ready() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    fake.on_hsm(|call| match call {
        HsmCall::Pfn(0, 1) => Some(IpcStatus::INVALID_FIELD.0),
        HsmCall::Pfn(1, 1) => None,
        _ => Some(0),
    });
    run(&admin, async {
        enable(fake, PF).await;
        fake.host_enable(vf(0));
        fake.host_enable(vf(1));
        until(|| fake.has_log("HSM refused enable")).await;
        until(|| fake.has_log("HSM enable no reply")).await;
        for n in [0, 1] {
            assert!(!fake.ctrl(vf(n)).rdy);
            assert!(!fake.sqs.borrow().contains_key(&(0, n)));
        }

        // A controller that is not ready has no queue to complete into.
        let released = fake.released.get();
        let cid = fake.submit(vf(0), IDENTIFY, 0x3000, [1, 0, 0, 0, 0, 0]);
        until(|| fake.released.get() == released + 1).await;
        assert!(fake.cqe(vf(0), cid).is_none());

        // The host gives the VF resources and toggles CC.EN.
        fake.on_hsm(|_| Some(0));
        assert_eq!(set_res(fake, vf(0), 1).await.status, 0);
        fake.host_disable(vf(0));
        enable(fake, vf(0)).await;
        let cqe = exec(fake, vf(0), IDENTIFY, 0x3000, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, 0);
    });
}

#[test]
fn vf_commands_and_resources() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(set_res(fake, vf(0), 1).await.status, 0);
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::SetResource(0, 1)));
        enable(fake, vf(0)).await;

        exec(fake, vf(0), IDENTIFY, 0x5000, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(fake.read_host(0x5000 + 74, 2), [1, 0]);
        let cqe = exec(fake, vf(0), GET_RES_CNT, 0, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 1));

        // PF-only commands.
        let cqe = exec(fake, vf(0), SET_RES_CNT, 0, [1, 2, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_OPCODE.0);
        let cqe = exec(fake, vf(0), VF_STOP, 0, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, AdminStatus::INVALID_FIELD.0);
        let cqe = exec(fake, PF, VF_STOP, 0, [0, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, AdminStatus::INTERNAL_ERROR.0);

        // Setting the resources of an enabled VF disables it, even if the
        // count does not change.
        create_pair(fake, vf(0), 1, 1).await;
        let cqe = set_res(fake, vf(0), 1).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 1));
        until(|| !fake.ctrl(vf(0)).rdy).await;
        assert!(!fake.ctrl(vf(0)).en);
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::Pfn(0, 0)));
        assert!(fake.find_sq(vf(0), 1).is_none());
        assert!(!fake.sqs.borrow().contains_key(&(0, 0)));
        assert_eq!(owned_by(fake, vf(0)), 1);

        // With a new count too, the VF's IO drains and the HSM disables it
        // before its resources move.
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        fake.update_sq(vf(0), 1, |q| q.in_flight = 1);
        let calls = fake.hsm_calls.borrow().len();
        let cid = fake.submit(PF, SET_RES_CNT, 0, [1, 2, 0, 0, 0, 0]);
        idle(fake, 100).await;
        assert!(fake.cqe(PF, cid).is_none());
        assert_eq!(fake.hsm_calls.borrow().len(), calls);
        fake.update_sq(vf(0), 1, |q| q.in_flight = 0);
        until(|| fake.cqe(PF, cid).is_some()).await;
        let order = [HsmCall::Pfn(0, 0), HsmCall::SetResource(0, 0b11)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], order);
        assert!(!fake.ctrl(vf(0)).rdy);
    });
}

#[test]
fn resource_counts_reach_the_hsm() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    // VF0's count, for a VM whose launch GUID repeats `g` in each dword.
    let set = |count: u32, g: u32| exec(fake, PF, SET_RES_CNT, 0, [1, count, g, g, g, g]);
    let refuse = |refused: bool| {
        fake.on_hsm(move |call| match call {
            HsmCall::SetResource(..) if refused => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        })
    };
    run(&admin, async {
        enable(fake, PF).await;
        refuse(true);
        let cqe = set(2, 0xA).await;
        assert_eq!(cqe.status, AdminStatus::INTERNAL_ERROR.0);

        // The retry with the same count reaches the HSM too, after the
        // disable of the partition a new assignment gets.
        refuse(false);
        let calls = fake.hsm_calls.borrow().len();
        let cqe = set(2, 0xA).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 2));
        let sent = [HsmCall::Pfn(0, 0), HsmCall::SetResource(0, 0b11)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);

        // Once confirmed, a replay with the same GUID does not.
        let cqe = set(2, 0xA).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 2));
        assert_eq!(fake.hsm_calls.borrow().len(), calls + 2);

        // The same count for a new VM does: the HSM binds its GUID.
        let cqe = set(2, 0xB).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 2));
        assert_eq!(fake.hsm_calls.borrow()[calls + 2..], sent);
        let guid: Vec<u8> = (0..4).flat_map(|_| [0xB, 0, 0, 0]).collect();
        assert_eq!(fake.guids.borrow().last().unwrap()[..], guid[..]);
        let cqe = set(2, 0xB).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 2));
        assert_eq!(fake.hsm_calls.borrow().len(), calls + 4);

        // Without resources, an unchanged count changes nothing, unless the
        // HSM did not confirm the change to 0.
        refuse(true);
        let cqe = set(0, 0).await;
        assert_eq!(cqe.status, AdminStatus::INTERNAL_ERROR.0);
        refuse(false);
        let calls = fake.hsm_calls.borrow().len();
        let cqe = set(0, 0).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 0));
        let sent = [HsmCall::Pfn(0, 0), HsmCall::SetResource(0, 0)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
        let cqe = set(0, 0).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 0));
        assert_eq!(fake.hsm_calls.borrow().len(), calls + 2);
    });
}

#[test]
fn commands_of_a_disabled_controller_do_not_act() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    // The controller task holds the PF while the HSM does not answer its
    // disable.
    fake.on_hsm(|call| match call {
        HsmCall::Pfn(64, 0) => None,
        _ => Some(0),
    });
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        fake.host_disable(PF);
        until(|| fake.hsm_called(HsmCall::Pfn(64, 0))).await;

        // Fetched before the teardown, a Create CQ waits for the PF, then
        // finds its controller gone.
        let released = fake.released.get();
        let cq = [1 | 15 << 16, 3 | 1 << 16, 0, 0, 0, 0];
        let cid = fake.submit(PF, CREATE_CQ, queue_base(PF, 1, false), cq);
        until(|| fake.released.get() == released + 1).await;
        assert!(!fake.ctrl(PF).rdy);
        assert!(fake.cqe(PF, cid).is_none());
        assert!(fake.find_cq(PF, 1).is_none());

        // The HSM did not confirm the disable: the next enable sends it
        // again first.
        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        enable(fake, PF).await;
        let order = [HsmCall::Pfn(64, 0), HsmCall::Pfn(64, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], order);
        create_pair(fake, PF, 1, 1).await;
    });
}

#[test]
fn commands_of_other_functions_overtake_and_stale_completions_drop() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    fake.on_hsm(|call| match call {
        HsmCall::SetResource(0, _) => None,
        _ => Some(0),
    });
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(1), 1).await;
        enable(fake, vf(1)).await;

        // The HSM does not answer VF0's provisioning.
        let slow = fake.submit(PF, SET_RES_CNT, 0, [1, 1, 0, 0, 0, 0]);
        until(|| {
            let calls = fake.hsm_calls.borrow();
            calls
                .iter()
                .any(|c| matches!(c, HsmCall::SetResource(0, _)))
        })
        .await;

        // Another function's command completes meanwhile.
        let start = fake.now.get();
        exec(fake, vf(1), IDENTIFY, 0x7000, [1, 0, 0, 0, 0, 0]).await;
        assert!(fake.now.get() - start < 50);

        // The PF's next command waits for the PF's queue credit.
        let next = fake.submit(PF, GET_RES_CNT, 0, [0; 6]);
        idle(fake, 100).await;
        assert!(fake.cqe(PF, next).is_none());

        // The host disables the PF: neither command completes into the
        // gone admin queue.
        fake.host_disable(PF);
        until(|| !fake.ctrl(PF).rdy).await;
        let released = fake.released.get();
        until(|| fake.released.get() == released + 2).await;
        assert!(fake.has_log("HSM set resource no reply"));
        assert!(fake.cqe(PF, slow).is_none());
        assert!(fake.cqe(PF, next).is_none());
    });
}

#[test]
fn disable_drains_then_tears_down() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 2).await;
        create_pair(fake, PF, 1, 1).await;
        create_pair(fake, PF, 256, 16).await;

        // Fetching stops; the HSM hears of it once the queues drained.
        fake.update_sq(PF, 1, |q| q.in_flight = 1);
        fake.host_disable(PF);
        idle(fake, 100).await;
        assert!(!fake.find_sq(PF, 1).unwrap().1.enabled);
        assert!(!fake.find_sq(PF, 256).unwrap().1.enabled);
        assert!(fake.ctrl(PF).rdy);
        assert!(!fake.hsm_called(HsmCall::Pfn(64, 0)));
        fake.update_sq(PF, 1, |q| q.in_flight = 0);
        until(|| !fake.ctrl(PF).rdy).await;
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::Pfn(64, 0)));
        assert!(fake.sqs.borrow().is_empty());
        assert!(fake.cqs.borrow().is_empty());

        // Resources stay; queues go.
        assert_eq!(owned_by(fake, PF), 2);
        assert!(fake.table.borrow().unwrap().iter().all(|e| e.alloc == 0));
        enable(fake, PF).await;
        let cqe = exec(fake, PF, GET_RES_CNT, 0, [0; 6]).await;
        assert_eq!(cqe.dw0, 2);
        create_pair(fake, PF, 1, 1).await;
    });
}

/// IO that does not drain in 1.25 s stops the core, as in the reference
/// firmware: the HSM must not disable a partition with host IO in flight.
#[test]
#[should_panic(expected = "fatal: IO drain timeout")]
fn disable_stops_the_core_on_io_that_does_not_drain() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;
        fake.update_sq(PF, 1, |q| q.in_flight = 1);
        fake.host_disable(PF);
        idle(fake, 1_200).await;
        assert!(fake.ctrl(PF).rdy);
        assert!(!fake.hsm_called(HsmCall::Pfn(64, 0)));
        idle(fake, 100).await;
        unreachable!("still running after the drain timeout");
    });
}

#[test]
fn nssr_migrates_the_partition() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;
        fake.host_nssr(PF);
        until(|| !fake.ctrl(PF).rdy).await;
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::Pfn(64, 2)));
        assert!(fake.sqs.borrow().is_empty());
        assert_eq!(owned_by(fake, PF), 1);
        fake.host_disable(PF);
        enable(fake, PF).await;
    });
}

/// A subsystem reset whose migrate the HSM does not confirm leaves the
/// migrate due: the controller is enabled only once the HSM confirms it
/// (its enable accepts a partition it did not reset).
#[test]
fn unconfirmed_nssr_migrate_comes_before_the_next_enable() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(64, 2) => None,
            _ => Some(0),
        });
        fake.host_nssr(PF);
        until(|| !fake.ctrl(PF).rdy).await;
        assert!(fake.has_log("HSM migrate no reply"));

        // Refused again: the controller stays not ready.
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(64, 2) => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        });
        fake.host_disable(PF);
        idle(fake, 10).await;
        let calls = fake.hsm_calls.borrow().len();
        fake.host_enable(PF);
        idle(fake, 100).await;
        assert_eq!(fake.hsm_calls.borrow()[calls..], [HsmCall::Pfn(64, 2)]);
        assert!(!fake.ctrl(PF).rdy);

        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        fake.host_disable(PF);
        idle(fake, 10).await;
        enable(fake, PF).await;
        let sent = [HsmCall::Pfn(64, 2), HsmCall::Pfn(64, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
    });
}

/// A subsystem reset leaves a VF's migrated partition enabled, with the VM's
/// migrated state: a replay of the VM's assignment keeps it, and another
/// VM's assignment has the HSM disable it before the resources are bound.
#[test]
fn migrated_vf_partition_is_disabled_before_it_changes_hands() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    // VF0's count, for a VM whose launch GUID repeats `g` in each dword.
    let set = |count: u32, g: u32| exec(fake, PF, SET_RES_CNT, 0, [1, count, g, g, g, g]);
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(set(2, 0xA).await.status, 0);
        enable(fake, vf(0)).await;
        fake.host_nssr(vf(0));
        until(|| !fake.ctrl(vf(0)).rdy).await;
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::Pfn(0, 2)));

        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(set(2, 0xA).await.status, 0);
        assert_eq!(fake.hsm_calls.borrow().len(), calls);

        assert_eq!(set(2, 0xB).await.status, 0);
        let sent = [HsmCall::Pfn(0, 0), HsmCall::SetResource(0, 0b11)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
    });
}

/// A disable the HSM did not confirm stays due across a subsystem reset,
/// whose migrate leaves the partition enabled: the next enable has the HSM
/// disable it first.
#[test]
fn disable_due_outlasts_a_subsystem_reset() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(0, 0) => None,
            _ => Some(0),
        });
        fake.host_disable(vf(0));
        until(|| !fake.ctrl(vf(0)).rdy).await;
        assert!(fake.has_log("HSM disable no reply"));

        fake.on_hsm(|_| Some(0));
        fake.host_nssr(vf(0));
        until(|| fake.last_hsm_call() == Some(HsmCall::Pfn(0, 2))).await;
        let calls = fake.hsm_calls.borrow().len();
        enable(fake, vf(0)).await;
        let sent = [HsmCall::Pfn(0, 0), HsmCall::Pfn(0, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
    });
}

#[test]
fn perst_resets_every_function() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 2).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        create_pair(fake, PF, 1, 1).await;
        create_pair(fake, vf(0), 1, 1).await;

        fake.pcie(|e| e.perst_down = true);
        until(|| fake.perst_downs.get() == 1).await;
        assert!(fake.hsm_called(HsmCall::Reset(1)));
        assert!(fake.ctrl.borrow().iter().all(|c| c.resets == 1 && !c.rdy));
        assert!(fake.sqs.borrow().is_empty());
        assert!(fake.cqs.borrow().is_empty());
        assert!(
            fake.table
                .borrow()
                .unwrap()
                .iter()
                .all(|e| e.owner.is_none())
        );
        // Commands of the reset functions are dropped.
        let released = fake.released.get();
        fake.submit(PF, GET_RES_CNT, 0, [0; 6]);
        until(|| fake.released.get() == released + 1).await;

        // A repeated assertion while the link is down resets nothing.
        fake.pcie(|e| e.perst_down = true);
        idle(fake, 10).await;
        assert_eq!(fake.perst_downs.get(), 1);

        fake.pcie(|e| e.perst_up = true);
        until(|| fake.perst_ups.get() == 1).await;
        until(|| fake.tdisp.borrow().len() == 3).await;
        let sources: Vec<u8> = fake.tdisp.borrow().iter().map(|t| t.0).collect();
        assert_eq!(sources, [4, 4, 3]);
        assert_eq!(fake.take_doe_calls(), ["ready", "discard", "ready"]);

        enable(fake, PF).await;
        let cqe = exec(fake, PF, GET_RES_CNT, 0, [0; 6]).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 0));
    });
}

#[test]
fn pf_flr_resets_every_function() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;
        fake.pcie(|e| e.flr = true);
        until(|| fake.flrs.borrow().contains(&64)).await;
        assert!(fake.hsm_called(HsmCall::Reset(0)));
        assert!(!fake.ctrl(PF).rdy);
        assert_eq!(fake.ctrl(PF).resets, 1);
        assert!(fake.sqs.borrow().is_empty());
        assert_eq!(owned_by(fake, PF), 0);
        until(|| fake.tdisp.borrow().iter().any(|t| t.0 == 2)).await;
    });
}

#[test]
fn vf_flr_resets_only_that_vf() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        for n in [0, 1] {
            set_res(fake, vf(n), 1).await;
            enable(fake, vf(n)).await;
            create_pair(fake, vf(n), 1, 1).await;
        }
        let calls = fake.hsm_calls.borrow().len();
        // VF0 has a command in flight: the HSM disables its partition once
        // the command completed. VF2's controller is not ready: its FLR
        // only completes.
        fake.update_sq(vf(0), 1, |q| q.in_flight = 1);
        fake.pcie(|e| e.vflr = 0b101);
        idle(fake, 500).await;
        assert!(!fake.find_sq(vf(0), 1).unwrap().1.enabled);
        assert_eq!(fake.hsm_calls.borrow().len(), calls);
        fake.update_sq(vf(0), 1, |q| q.in_flight = 0);
        until(|| fake.flrs.borrow().len() == 2).await;
        assert_eq!(fake.flrs.borrow()[..], [0, 2]);
        assert_eq!(fake.hsm_calls.borrow()[calls..], [HsmCall::Pfn(0, 0)]);
        assert!(!fake.ctrl(vf(0)).rdy);
        assert!(fake.ctrl(vf(1)).rdy && fake.ctrl(PF).rdy);
        assert!(fake.find_sq(vf(0), 1).is_none());
        assert!(fake.find_sq(vf(1), 1).is_some());
        assert_eq!(owned_by(fake, vf(0)), 1);
        until(|| fake.tdisp.borrow().iter().any(|t| t.0 == 2)).await;
    });
}

/// IO of a VF in FLR that does not drain in 1.25 s stops the core, as for a
/// controller disable.
#[test]
#[should_panic(expected = "fatal: IO drain timeout")]
fn vf_flr_stops_the_core_on_io_that_does_not_drain() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        fake.update_sq(vf(0), 1, |q| q.in_flight = 1);
        let calls = fake.hsm_calls.borrow().len();
        fake.pcie(|e| e.vflr = 1);
        idle(fake, 1_200).await;
        assert!(!fake.hsm_calls.borrow()[calls..].contains(&HsmCall::Pfn(0, 0)));
        idle(fake, 100).await;
        unreachable!("still running after the drain timeout");
    });
}

#[test]
fn tdisp_notifications_go_out_by_priority() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        let mut fns = FnSet::EMPTY;
        fns.insert(vf(1));
        fake.pcie(|e| {
            e.vflr = 1 << 3;
            e.ide_insecure = Some(0x55);
            e.tdisp = Some(TdispInfo {
                fns,
                regs: [7, 0, 0, 0, 0],
            });
        });
        until(|| fake.tdisp.borrow().len() == 3).await;
        let expected = [(0, fns.bits(), 7), (1, 0, 0x55), (2, 0, 0)];
        assert_eq!(fake.tdisp.borrow()[..], expected);
        assert_eq!(fake.flrs.borrow()[..], [3]);

        // For a TDISP error the SP first stops each function's interface,
        // taking up to 1.2 s per function.
        assert_eq!(fake.tdisp_timeouts.borrow()[..], [31_200, 30_000, 30_000]);
        let mut all = FnSet::from_vf_mask(u64::MAX);
        all.insert(PF);
        fake.pcie(|e| {
            e.tdisp = Some(TdispInfo {
                fns: all,
                regs: [0; 5],
            })
        });
        until(|| fake.tdisp.borrow().len() == 4).await;
        assert_eq!(fake.tdisp_timeouts.borrow()[3], 30_000 + 65 * 1_200);
    });
}

#[test]
fn stop_interface_disables_partitions() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        let calls = fake.hsm_calls.borrow().len();
        let mut fns = FnSet::EMPTY;
        fns.insert(PF);
        fns.insert(vf(0));
        let request = StopIfRequest {
            fns: Some(fns),
            header: 0x1234,
        };
        fake.stop_if_requests.borrow_mut().push_back(request);
        until(|| !fake.stop_if_replies.borrow().is_empty()).await;
        assert_eq!(fake.stop_if_replies.borrow()[..], [(0x1234, 0)]);
        let disables = [HsmCall::Pfn(0, 0), HsmCall::Pfn(64, 0)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], disables);
        // IO stops; the controllers stay ready.
        assert!(!fake.find_sq(vf(0), 1).unwrap().1.enabled);
        assert!(fake.ctrl(vf(0)).rdy);

        let request = StopIfRequest {
            fns: None,
            header: 0x99,
        };
        fake.stop_if_requests.borrow_mut().push_back(request);
        until(|| fake.stop_if_replies.borrow().len() == 2).await;
        let reply = (0x99, IpcStatus::INVALID_FIELD.0);
        assert_eq!(fake.stop_if_replies.borrow()[1], reply);
    });
}

#[test]
fn stop_interface_reports_failures_in_time() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        for n in [0, 1] {
            set_res(fake, vf(n), 1).await;
            enable(fake, vf(n)).await;
        }
        create_pair(fake, vf(0), 1, 1).await;
        // The HSM refuses to disable VF0, and holds VF1 in a Set Resource
        // Count it does not answer.
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(0, 0) => Some(IpcStatus::FAILED.0),
            HsmCall::SetResource(1, _) => None,
            _ => Some(0),
        });
        fake.submit(PF, SET_RES_CNT, 0, [2, 2, 0, 0, 0, 0]);
        until(|| {
            let calls = fake.hsm_calls.borrow();
            calls
                .iter()
                .any(|c| matches!(c, HsmCall::SetResource(1, _)))
        })
        .await;

        let mut fns = FnSet::EMPTY;
        for f in [vf(0), vf(1), PF] {
            fns.insert(f);
        }
        let request = StopIfRequest {
            fns: Some(fns),
            header: 7,
        };
        let start = fake.now.get();
        fake.stop_if_requests.borrow_mut().push_back(request);
        until(|| !fake.stop_if_replies.borrow().is_empty()).await;
        // Within the SP's 1.2 s per function, VF1's lock included.
        assert!(fake.now.get() - start <= 3 * 1_200);
        let reply = (7, IpcStatus::FAILED.0);
        assert_eq!(fake.stop_if_replies.borrow()[0], reply);
        assert!(fake.has_log("stopif: function busy"));
        assert!(fake.hsm_called(HsmCall::Pfn(64, 0)));
        assert!(!fake.find_sq(vf(0), 1).unwrap().1.enabled);
    });
}

/// The HSM does not disable a partition whose IO does not drain: the SP
/// gets a failure, and the function's queues stay stopped.
#[test]
fn stop_interface_keeps_partitions_with_io_in_flight() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        fake.update_sq(vf(0), 1, |q| q.in_flight = 1);
        let calls = fake.hsm_calls.borrow().len();
        let mut fns = FnSet::EMPTY;
        fns.insert(vf(0));
        let request = StopIfRequest {
            fns: Some(fns),
            header: 5,
        };
        fake.stop_if_requests.borrow_mut().push_back(request);
        until(|| !fake.stop_if_replies.borrow().is_empty()).await;
        assert_eq!(fake.stop_if_replies.borrow()[0], (5, IpcStatus::FAILED.0));
        assert!(!fake.hsm_calls.borrow()[calls..].contains(&HsmCall::Pfn(0, 0)));
        assert!(!fake.find_sq(vf(0), 1).unwrap().1.enabled);
        assert!(fake.has_log("stopif: IO drain timed out"));
    });
}

fn shutdown(drain_ms: u32, header: u32) -> SpRequest {
    SpRequest {
        kind: SpRequestKind::Shutdown { drain_ms },
        header,
    }
}

#[test]
fn firmware_update_waits_for_the_reset_then_resumes() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        fake.sp_requests.borrow_mut().push_back(shutdown(2_000, 7));
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        let replied = fake.now.get();
        assert_eq!(fake.sp_replies.borrow()[..], [(7, 0)]);
        let drain = fake.hsm_calls.borrow().iter().find_map(|c| match c {
            HsmCall::Shutdown(ms) => Some(*ms),
            _ => None,
        });
        assert!(matches!(drain, Some(500..=2_000)));
        assert_eq!(fake.paused.get(), (true, true));
        assert!(fake.events_masked.get());
        // The mailbox is down with the link: its status is left alone.
        assert!(fake.take_doe_calls().is_empty());

        // Nothing moves while the SP resets the device.
        let released = fake.released.get();
        let cid = fake.submit(PF, GET_RES_CNT, 0, [0; 6]);
        fake.host_disable(PF);
        fake.pcie(|e| e.ide_insecure = Some(1));
        idle(fake, 200).await;
        assert!(fake.cqe(PF, cid).is_none());
        assert!(fake.ctrl(PF).rdy);
        assert!(fake.tdisp.borrow().is_empty());

        // No reset came: everything resumes.
        until(|| fake.paused.get() == (false, false)).await;
        assert!(fake.now.get() - replied >= 1_000);
        assert!(fake.has_log("no reset after shutdown"));
        assert!(!fake.events_masked.get());
        assert!(fake.take_doe_calls().is_empty());
        until(|| fake.released.get() == released + 1).await;
        until(|| !fake.ctrl(PF).rdy).await;
        until(|| !fake.tdisp.borrow().is_empty()).await;
    });
}

#[test]
fn firmware_update_lets_a_doe_exchange_finish() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    let event = |e| fake.doe_events.borrow_mut().push_back(e);
    run(&admin, async {
        // The host is writing a request when the update starts.
        event(DoeEvent::RxReady);
        idle(fake, 2).await;
        fake.sp_requests.borrow_mut().push_back(shutdown(2_000, 1));
        idle(fake, 5).await;
        assert!(fake.sp_replies.borrow().is_empty());
        event(DoeEvent::Go);
        idle(fake, 5).await;
        event(DoeEvent::TxDone);
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        assert_eq!(fake.sp_replies.borrow()[0], (1, 0));
        let calls = [
            "ready", "recv", "recv", "end_recv", "sp", "send", "end_send", "busy",
        ];
        assert_eq!(fake.take_doe_calls(), calls);
    });
}

#[test]
fn firmware_update_refuses_new_doe_exchanges() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    let event = |e| fake.doe_events.borrow_mut().push_back(e);
    run(&admin, async {
        idle(fake, 1).await;
        fake.take_doe_calls();
        fake.sp_requests.borrow_mut().push_back(shutdown(2_000, 1));
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        assert_eq!(fake.sp_replies.borrow()[0], (1, 0));

        // While the update waits for the reset, the idle mailbox reports
        // busy, and a request the host writes anyway is refused.
        idle(fake, 1).await;
        assert_eq!(fake.take_doe_calls(), ["busy"]);
        event(DoeEvent::RxReady);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["error"]);

        // No reset came: the hold ends, and the host's abort clears the
        // error.
        until(|| fake.paused.get() == (false, false)).await;
        idle(fake, 5).await;
        assert!(fake.take_doe_calls().is_empty());
        event(DoeEvent::Abort);
        idle(fake, 5).await;
        assert_eq!(
            fake.take_doe_calls(),
            ["discard", "abort", "reset", "ready"]
        );
    });
}

#[test]
fn firmware_update_waits_for_controller_changes() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    // The HSM does not answer VF0's enable: the controller task waits 10 s.
    fake.on_hsm(|call| match call {
        HsmCall::Pfn(0, 1) => None,
        _ => Some(0),
    });
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        fake.host_enable(vf(0));
        until(|| fake.hsm_called(HsmCall::Pfn(0, 1))).await;
        let start = fake.now.get();
        fake.sp_requests.borrow_mut().push_back(shutdown(20_000, 1));
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        assert!(fake.now.get() - start >= 9_000);
        assert!(fake.has_log("HSM enable no reply"));
        assert_eq!(fake.sp_replies.borrow()[0], (1, 0));
        assert!(matches!(fake.last_hsm_call(), Some(HsmCall::Shutdown(_))));
    });
}

#[test]
fn failed_firmware_update_resumes_io() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    fake.on_hsm(|call| match call {
        HsmCall::Shutdown(_) => Some(IpcStatus::FAILED.0),
        _ => Some(0),
    });
    run(&admin, async {
        enable(fake, PF).await;
        fake.sp_requests.borrow_mut().push_back(shutdown(2_000, 1));
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        assert_eq!(fake.sp_replies.borrow()[0], (1, IpcStatus::FAILED.0));
        assert_eq!(fake.paused.get(), (false, false));
        assert!(!fake.events_masked.get());
        assert!(fake.take_doe_calls().is_empty());
        assert_eq!(exec(fake, PF, GET_RES_CNT, 0, [0; 6]).await.status, 0);

        // A queue that does not drain times the update out before the HSM
        // is asked.
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;
        fake.update_sq(PF, 1, |q| q.in_flight = 1);
        let calls = fake.hsm_calls.borrow().len();
        let start = fake.now.get();
        fake.sp_requests.borrow_mut().push_back(shutdown(600, 2));
        until(|| fake.sp_replies.borrow().len() == 2).await;
        assert_eq!(fake.sp_replies.borrow()[1], (2, IpcStatus::TIMEOUT.0));
        assert!(fake.now.get() - start >= 600);
        assert_eq!(fake.hsm_calls.borrow().len(), calls);
        assert_eq!(fake.paused.get(), (false, false));

        for (kind, header) in [(SpRequestKind::Unsupported, 3), (SpRequestKind::Invalid, 4)] {
            fake.sp_requests
                .borrow_mut()
                .push_back(SpRequest { kind, header });
        }
        until(|| fake.sp_replies.borrow().len() == 4).await;
        let replies = [
            (3, IpcStatus::NOT_SUPPORTED.0),
            (4, IpcStatus::INVALID_FIELD.0),
        ];
        assert_eq!(fake.sp_replies.borrow()[2..], replies);
    });
}

#[test]
fn rng_self_test_quiesce() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    let request = |kind, header| {
        let request = HsmRequest { kind, header };
        fake.hsm_requests.borrow_mut().push_back(request);
    };
    let reply = |n: usize| async move {
        until(|| fake.hsm_replies.borrow().len() > n).await;
        fake.hsm_replies.borrow()[n]
    };
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;

        request(HsmRequestKind::RngPrepare, 1);
        assert_eq!(reply(0).await, (1, 0));
        assert_eq!(fake.paused.get(), (true, false));
        request(HsmRequestKind::RngPrepare, 2);
        assert_eq!(reply(1).await, (2, IpcStatus::DEFERRED.0));
        request(HsmRequestKind::RngDone, 3);
        assert_eq!(reply(2).await, (3, 0));
        assert_eq!(fake.paused.get(), (false, false));
        request(HsmRequestKind::RngDone, 4);
        assert_eq!(reply(3).await, (4, IpcStatus::INVALID_FIELD.0));

        // HSM queues that do not drain defer the test.
        fake.update_sq(PF, 1, |q| q.in_flight = 1);
        let start = fake.now.get();
        request(HsmRequestKind::RngPrepare, 5);
        assert_eq!(reply(4).await, (5, IpcStatus::DEFERRED.0));
        assert!(fake.now.get() - start >= 1_500);
        assert_eq!(fake.paused.get(), (false, false));
        fake.update_sq(PF, 1, |q| q.in_flight = 0);

        request(HsmRequestKind::Unsupported, 6);
        assert_eq!(reply(5).await, (6, IpcStatus::NOT_SUPPORTED.0));
        request(HsmRequestKind::Invalid, 7);
        assert_eq!(reply(6).await, (7, IpcStatus::INVALID_FIELD.0));
        request(HsmRequestKind::NegativeSelfTest(6), 8);
        assert_eq!(reply(7).await, (8, IpcStatus::NOT_SUPPORTED.0));
    });
}

/// The HSM stops without Done when its RNG self-test fails: once the guard
/// expires, host IO stays paused and the core enters the FIPS error state.
#[test]
#[should_panic(expected = "FIPS error state, paused (true, false)")]
fn rng_self_test_without_done_is_fatal() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        let request = HsmRequest {
            kind: HsmRequestKind::RngPrepare,
            header: 1,
        };
        fake.hsm_requests.borrow_mut().push_back(request);
        until(|| !fake.hsm_replies.borrow().is_empty()).await;
        assert_eq!(fake.hsm_replies.borrow()[0], (1, 0));
        let start = fake.now.get();
        idle(fake, 900).await;
        assert_eq!(fake.paused.get(), (true, false));
        // The guard expires 1 s after the reply.
        idle(fake, 200).await;
        unreachable!(
            "still running {} ms after the reply",
            fake.now.get() - start
        );
    });
}

/// A Done that comes once the guard expired is a failure all the same, also
/// if the core sees it before the expiry.
#[test]
#[should_panic(expected = "FIPS error state, paused (true, false)")]
fn late_rng_done_is_fatal() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    let request = |kind, header| {
        let request = HsmRequest { kind, header };
        fake.hsm_requests.borrow_mut().push_back(request);
    };
    run(&admin, async {
        enable(fake, PF).await;
        request(HsmRequestKind::RngPrepare, 1);
        until(|| !fake.hsm_replies.borrow().is_empty()).await;
        assert_eq!(fake.hsm_replies.borrow()[0], (1, 0));
        // Done comes as the guard expires, before the core runs again.
        fake.now.set(fake.now.get() + 1_000);
        request(HsmRequestKind::RngDone, 2);
        idle(fake, 10).await;
        unreachable!("IO resumed: paused {:?}", fake.paused.get());
    });
}

/// Requests ready as the guard expires do not put off the FIPS error state.
#[test]
#[should_panic(expected = "FIPS error state, paused (true, false), HSM replies 1")]
fn rng_guard_expiry_comes_before_ready_requests() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    let request = |kind, header| {
        let request = HsmRequest { kind, header };
        fake.hsm_requests.borrow_mut().push_back(request);
    };
    run(&admin, async {
        enable(fake, PF).await;
        request(HsmRequestKind::RngPrepare, 1);
        until(|| !fake.hsm_replies.borrow().is_empty()).await;
        fake.now.set(fake.now.get() + 1_000);
        for header in 2..5 {
            request(HsmRequestKind::Unsupported, header);
        }
        idle(fake, 10).await;
        unreachable!("still running: replies {:?}", fake.hsm_replies.borrow());
    });
}

/// Nor do requests the core takes up to the expiry: the guard is checked
/// before each wait, since a timer that has expired still yields once.
#[test]
#[should_panic(expected = "FIPS error state, paused (true, false), HSM replies 2")]
fn rng_guard_is_checked_before_each_wait() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    let request = |kind, header| {
        let request = HsmRequest { kind, header };
        fake.hsm_requests.borrow_mut().push_back(request);
    };
    run(&admin, async {
        enable(fake, PF).await;
        request(HsmRequestKind::RngPrepare, 1);
        until(|| !fake.hsm_replies.borrow().is_empty()).await;
        // Taken 1 ms before the expiry, each reply takes 1 ms.
        idle(fake, 998).await;
        fake.hsm_reply_ms.set(1);
        for header in 2..5 {
            request(HsmRequestKind::Unsupported, header);
        }
        idle(fake, 10).await;
        unreachable!("still running: replies {:?}", fake.hsm_replies.borrow());
    });
}

/// After a warm reset, a link still training from the bring-up before comes
/// up without a PERST# deassertion: the mailbox reports ready once it is up,
/// and is served.
#[test]
fn doe_serves_a_link_that_comes_up_after_a_warm_reset() {
    let fake = Fake::new();
    fake.reset.set(ResetType::Warm);
    let admin = start(fake);
    let fake = admin.pal();
    let event = |e| fake.doe_events.borrow_mut().push_back(e);
    run(&admin, async {
        // Down: events are dropped.
        event(DoeEvent::Go);
        idle(fake, 150).await;
        assert!(fake.take_doe_calls().is_empty());

        fake.link.set(Some(LinkStatus { speed: 3, width: 4 }));
        idle(fake, 150).await;
        assert_eq!(fake.take_doe_calls(), ["ready"]);
        event(DoeEvent::RxReady);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        let served = ["recv", "recv", "end_recv", "sp", "send"];
        assert_eq!(fake.take_doe_calls(), served);
    });
}

#[test]
fn doe_exchanges() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    let event = |e| fake.doe_events.borrow_mut().push_back(e);
    run(&admin, async {
        idle(fake, 1).await;
        assert_eq!(fake.take_doe_calls(), ["ready"]);

        event(DoeEvent::RxReady);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert_eq!(
            fake.take_doe_calls(),
            ["recv", "recv", "end_recv", "sp", "send"]
        );
        event(DoeEvent::TxReady);
        event(DoeEvent::TxDone);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["send", "end_send", "ready"]);

        // A failed request leaves the mailbox in error until an abort.
        fake.sp_doe_status.set(IpcStatus::FAILED.0);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["recv", "end_recv", "sp", "error"]);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert!(fake.take_doe_calls().is_empty());
        event(DoeEvent::Abort);
        idle(fake, 5).await;
        assert_eq!(
            fake.take_doe_calls(),
            ["discard", "abort", "reset", "ready"]
        );

        // PERST# drops the exchange; the mailbox waits for the link.
        fake.sp_doe_status.set(0);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["recv", "end_recv", "sp", "send"]);
        fake.pcie(|e| e.perst_down = true);
        until(|| fake.perst_downs.get() == 1).await;
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["abort"]);
        fake.pcie(|e| e.perst_up = true);
        until(|| fake.perst_ups.get() == 1).await;
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["discard", "ready"]);

        // A failed link bring-up leaves the mailbox alone.
        fake.pcie(|e| e.perst_down = true);
        until(|| fake.perst_downs.get() == 2).await;
        fake.perst_up_fail.set(true);
        fake.pcie(|e| e.perst_up = true);
        until(|| fake.perst_ups.get() == 2).await;
        idle(fake, 5).await;
        assert!(fake.take_doe_calls().is_empty());
        fake.perst_up_fail.set(false);
        fake.pcie(|e| e.perst_up = true);
        until(|| fake.perst_ups.get() == 3).await;
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["discard", "ready"]);
    });
}

#[test]
fn doe_exchange_outlived_by_abort_or_sp_timeout() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    let event = |e| fake.doe_events.borrow_mut().push_back(e);
    run(&admin, async {
        idle(fake, 1).await;
        fake.take_doe_calls();

        // The host aborts while the SP works: the response is not sent.
        fake.sp_doe_delay.set(100);
        event(DoeEvent::Go);
        idle(fake, 20).await;
        event(DoeEvent::Abort);
        idle(fake, 200).await;
        let calls = [
            "recv", "end_recv", "sp", "discard", "abort", "reset", "ready",
        ];
        assert_eq!(fake.take_doe_calls(), calls);

        // The SP does not answer: the mailbox stays busy, refuses requests
        // and leaves the buffer alone, until it does.
        fake.sp_doe_delay.set(0);
        fake.sp_doe_silent.set(true);
        event(DoeEvent::Go);
        idle(fake, 5_100).await;
        assert_eq!(fake.take_doe_calls(), ["recv", "end_recv", "sp", "error"]);
        event(DoeEvent::Abort);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["discard", "reset", "busy"]);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["error"]);
        event(DoeEvent::Abort);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["discard", "reset", "busy"]);
        fake.sp_doe_silent.set(false);
        fake.sp_doe_late.set(false);
        idle(fake, 150).await;
        assert_eq!(fake.take_doe_calls(), ["abort", "ready"]);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert_eq!(fake.take_doe_calls(), ["recv", "end_recv", "sp", "send"]);

        // A Go latched with an abort belongs to the aborted exchange.
        event(DoeEvent::Abort);
        event(DoeEvent::Go);
        idle(fake, 5).await;
        assert_eq!(
            fake.take_doe_calls(),
            ["discard", "abort", "reset", "ready"]
        );
    });
}

/// Size of the live-migration image.
const LM_SIZE: usize = 8720;

/// VF0's live-migration image, with an HSM pair (id 1) and a fast-path pair
/// (id 257) on its first resource, out of 2.
fn saved_vf0_image() -> Vec<u8> {
    let src = start(Fake::new());
    let fake = src.pal();
    run(&src, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 2).await;
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        create_pair(fake, vf(0), 257, 17).await;
        let cqe = exec(fake, PF, VF_SAVE, 0x40_0000, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, 0);
        fake.read_host(0x40_0000, LM_SIZE)
    })
}

#[test]
fn vf_restore_checks_the_image_first() {
    let image = saved_vf0_image();
    // The image with `bytes` at `offset`, and its CRC fixed.
    let patched = |offset: usize, bytes: &[u8]| {
        let mut bad = image.clone();
        bad[offset..offset + bytes.len()].copy_from_slice(bytes);
        let crc = crc32(crc32(0, &bad[..LM_SIZE - 4]), &[0; 4]);
        bad[LM_SIZE - 4..].copy_from_slice(&crc.to_le_bytes());
        bad
    };
    let bad_images = [
        // The second IO submission queue entry (at 3992 + 20) names another
        // completion queue (at offset 4).
        patched(3992 + 20 + 4, &1u16.to_le_bytes()),
        // The first IO completion queue entry (at 92) has a base address (at
        // offset 4) that is not dword aligned.
        patched(92 + 4, &[image[92 + 4] | 2]),
        // The admin completion queue entry (at 52) has id 1; the admin
        // submission queue entry (at 72) names completion queue 1, or has a
        // base address that is not dword aligned.
        patched(52, &1u16.to_le_bytes()),
        patched(72 + 4, &1u16.to_le_bytes()),
        patched(72 + 8, &[image[72 + 8] | 1]),
        // A head (at offset 16) or a tail (at offset 18) beyond its queue.
        patched(52 + 16, &0xFFFFu16.to_le_bytes()),
        patched(3992 + 18, &0xFFFFu16.to_le_bytes()),
    ];

    let dst = start(Fake::new());
    let fake = dst.pal();
    run(&dst, async {
        enable(fake, PF).await;
        // The HSM refuses the VF's resources.
        fake.on_hsm(|call| match call {
            HsmCall::SetResource(..) => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        });
        let status = set_res(fake, vf(0), 2).await.status;
        assert_eq!(status, AdminStatus::INTERNAL_ERROR.0);
        fake.write_host(0x50_0000, &image);
        let restore = |prp1: u64| exec(fake, PF, VF_RESTORE, prp1, [1, 0, 0, 0, 0, 0]);
        let vf0_queues = || {
            fake.sqs.borrow().values().filter(|q| q.pfn == 0).count()
                + fake.cqs.borrow().values().filter(|q| q.pfn == 0).count()
        };

        // Not before the HSM confirms them.
        let cqe = restore(0x50_0000).await;
        assert_eq!(cqe.status, AdminStatus::INTERNAL_ERROR.0);
        assert!(!fake.hsm_called(HsmCall::Pfn(0, 1)));
        assert_eq!(vf0_queues(), 0);
        fake.on_hsm(|_| Some(0));
        assert_eq!(set_res(fake, vf(0), 2).await.status, 0);

        // A bad entry: nothing changes, not even the HSM's partition.
        for (i, bad) in bad_images.iter().enumerate() {
            let prp1 = 0x100_0000 + i as u64 * 0x1_0000;
            fake.write_host(prp1, bad);
            let cqe = restore(prp1).await;
            assert_eq!(cqe.status, AdminStatus::INTERNAL_ERROR.0, "image {i}");
            assert!(!fake.hsm_called(HsmCall::Pfn(0, 1)), "image {i}");
            assert_eq!(vf0_queues(), 0);
        }

        // The queue controller refuses a queue: the restore is undone.
        fake.restore_fail_qid.set(Some(257));
        let cqe = restore(0x50_0000).await;
        assert_eq!(cqe.status, AdminStatus::INTERNAL_ERROR.0);
        assert!(fake.hsm_called(HsmCall::Pfn(0, 1)));
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::Pfn(0, 0)));
        assert_eq!(vf0_queues(), 0);
        assert!(!fake.ctrl(vf(0)).rdy);

        // A retry finds the VF as it was.
        fake.restore_fail_qid.set(None);
        assert_eq!(restore(0x50_0000).await.status, 0);
        assert!(fake.ctrl(vf(0)).rdy);
        assert_eq!(vf0_queues(), 6);
    });
}

/// VF Restore enables the VF only once the HSM confirmed the disable of a
/// partition it may have left enabled, as a controller enable does.
#[test]
fn vf_restore_waits_for_the_disable_of_a_partition_left_enabled() {
    let image = saved_vf0_image();
    let dst = start(Fake::new());
    let fake = dst.pal();
    run(&dst, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 2).await;
        // The HSM does not answer VF0's enable, then refuses its disable.
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(0, 1) => None,
            HsmCall::Pfn(0, 0) => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        });
        fake.host_enable(vf(0));
        idle(fake, 10_100).await;
        fake.host_disable(vf(0));
        idle(fake, 10).await;
        fake.write_host(0x50_0000, &image);
        let restore = || exec(fake, PF, VF_RESTORE, 0x50_0000, [1, 0, 0, 0, 0, 0]);
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(restore().await.status, AdminStatus::INTERNAL_ERROR.0);
        assert_eq!(fake.hsm_calls.borrow()[calls..], [HsmCall::Pfn(0, 0)]);
        assert!(!fake.ctrl(vf(0)).rdy);

        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(restore().await.status, 0);
        let sent = [HsmCall::Pfn(0, 0), HsmCall::Pfn(0, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
        assert!(fake.ctrl(vf(0)).rdy);
    });
}

/// VF Restore enables the VF only once the HSM confirmed the migrate of a
/// subsystem reset, as a controller enable does.
#[test]
fn vf_restore_waits_for_an_unconfirmed_migrate() {
    let image = saved_vf0_image();
    let dst = start(Fake::new());
    let fake = dst.pal();
    run(&dst, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 2).await;
        enable(fake, vf(0)).await;
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(0, 2) => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        });
        fake.host_nssr(vf(0));
        until(|| !fake.ctrl(vf(0)).rdy).await;
        fake.host_disable(vf(0));
        idle(fake, 10).await;
        fake.write_host(0x50_0000, &image);
        let restore = || exec(fake, PF, VF_RESTORE, 0x50_0000, [1, 0, 0, 0, 0, 0]);
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(restore().await.status, AdminStatus::INTERNAL_ERROR.0);
        assert_eq!(fake.hsm_calls.borrow()[calls..], [HsmCall::Pfn(0, 2)]);
        assert!(!fake.ctrl(vf(0)).rdy);

        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(restore().await.status, 0);
        let sent = [HsmCall::Pfn(0, 2), HsmCall::Pfn(0, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
        assert!(fake.ctrl(vf(0)).rdy);
    });
}

#[test]
fn live_migration_round_trip() {
    // Source: VF0 with an HSM and a fast-path queue pair is stopped and
    // saved.
    let src = start(Fake::new());
    let fake = src.pal();
    let image = run(&src, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 2).await;
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        create_pair(fake, vf(0), 257, 17).await;
        fake.update_sq(vf(0), 1, |q| (q.head, q.tail) = (3, 5));
        fake.update_cq(vf(0), 257, |q| (q.phase, q.head) = (false, 2));

        assert_eq!(
            exec(fake, PF, VF_STOP, 0, [1, 0, 0, 0, 0, 0]).await.status,
            0
        );
        assert!(!fake.find_sq(vf(0), 1).unwrap().1.enabled);
        let cqe = exec(fake, PF, VF_SAVE, 0x40_0000, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, 0);
        // The VF moved: its controller is disabled.
        until(|| !fake.ctrl(vf(0)).rdy).await;
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::Pfn(0, 0)));
        fake.read_host(0x40_0000, LM_SIZE)
    });
    let word = |off: usize| u32::from_le_bytes(image[off..off + 4].try_into().unwrap());
    assert_eq!(word(0), 0x0001_0001);
    assert_eq!(word(4), 2);
    assert_eq!(word(8), 2 | 2 << 16);
    let crc = crc32(crc32(0, &image[..LM_SIZE - 4]), &[0; 4]);
    assert_eq!(word(LM_SIZE - 4), crc);

    // Destination: VF0 is restored with the same resource count.
    let dst = start(Fake::new());
    let fake = dst.pal();
    run(&dst, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 2).await;
        set_res(fake, vf(1), 1).await;
        fake.write_host(0x50_0000, &image);
        let mut bad = image.clone();
        bad[100] ^= 1;
        fake.write_host(0x60_0000, &bad);
        let restore =
            |target: u32, prp1: u64| exec(fake, PF, VF_RESTORE, prp1, [target, 0, 0, 0, 0, 0]);

        assert_eq!(
            restore(1, 0x60_0000).await.status,
            AdminStatus::INTERNAL_ERROR.0
        );
        assert_eq!(
            restore(2, 0x50_0000).await.status,
            AdminStatus::INTERNAL_ERROR.0
        );
        assert!(!fake.hsm_called(HsmCall::Pfn(0, 1)));

        assert_eq!(restore(1, 0x50_0000).await.status, 0);
        assert!(fake.hsm_called(HsmCall::Pfn(0, 1)));
        let c = fake.ctrl(vf(0));
        assert!(c.en && c.rdy);
        assert_eq!((c.asq, c.acq, c.asqs), (0x10_0000, 0x20_0000, 15));
        assert!(fake.sqs.borrow()[&(0, 0)].enabled);
        let sq = fake.find_sq(vf(0), 1).unwrap().1;
        assert_eq!(
            (sq.base, sq.size, sq.head, sq.tail),
            (queue_base(vf(0), 1, true), 15, 3, 5)
        );
        assert!(!sq.enabled);
        let cq = fake.find_cq(vf(0), 257).unwrap().1;
        assert_eq!(
            (cq.base, cq.vector, cq.phase, cq.head),
            (queue_base(vf(0), 257, false), Some(17), false, 2)
        );

        // The restored controller serves commands; Start resumes IO.
        assert_eq!(
            exec(fake, vf(0), IDENTIFY, 0x3000, [1, 0, 0, 0, 0, 0])
                .await
                .status,
            0
        );
        assert_eq!(
            exec(fake, PF, VF_START, 0, [1, 0, 0, 0, 0, 0]).await.status,
            0
        );
        assert!(fake.find_sq(vf(0), 1).unwrap().1.enabled);
        assert!(fake.find_sq(vf(0), 257).unwrap().1.enabled);
    });
}

#[test]
fn warm_reset_forgets_queues_and_flags_controllers() {
    let fake = Fake::new();
    fake.reset.set(ResetType::Warm);
    let mut table = [ResEntry::default(); NUM_RESOURCES];
    table[0] = ResEntry {
        owner: Some(PF),
        alloc: 0b1001,
    };
    table[1] = ResEntry {
        owner: Some(vf(0)),
        alloc: 0,
    };
    *fake.table.borrow_mut() = Some(table);
    fake.ctrl.borrow_mut()[PF.index()].en = true;
    fake.ctrl.borrow_mut()[PF.index()].rdy = true;

    let admin = start(fake);
    let fake = admin.pal();
    let table = fake.table.borrow().unwrap();
    assert!(table[0].owner == Some(PF) && table[0].alloc == 0);
    assert!(table[1].owner == Some(vf(0)));
    assert!(fake.ctrl.borrow().iter().all(|c| c.cfs));
    run(&admin, async {
        let cqe = exec(fake, PF, GET_RES_CNT, 0, [0; 6]).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 1));
        create_pair(fake, PF, 1, 1).await;
    });

    // An unreadable table is cleared.
    let fake = Fake::new();
    fake.reset.set(ResetType::Warm);
    let admin = start(fake);
    assert!(admin.pal().has_log("resource table invalid"));
    assert!(
        admin
            .pal()
            .table
            .borrow()
            .unwrap()
            .iter()
            .all(|e| e.owner.is_none())
    );
}

#[test]
fn firmware_update_reset_keeps_queues() {
    let fake = Fake::new();
    fake.reset.set(ResetType::FwUpdate);
    let mut table = [ResEntry::default(); NUM_RESOURCES];
    table[0] = ResEntry {
        owner: Some(PF),
        alloc: 0b1001,
    };
    *fake.table.borrow_mut() = Some(table);
    fake.ctrl.borrow_mut()[PF.index()].en = true;
    fake.ctrl.borrow_mut()[PF.index()].rdy = true;

    let admin = start(fake);
    let fake = admin.pal();
    assert!(fake.table.borrow().unwrap()[0].alloc == 0b1001);
    assert!(!fake.ctrl.borrow().iter().any(|c| c.cfs));
    run(&admin, async {
        let cq = [1 | 15 << 16, 3 | 1 << 16, 0, 0, 0, 0];
        let cqe = exec(fake, PF, CREATE_CQ, 0x9000, cq).await;
        assert_eq!(cqe.status, AdminStatus::INTERNAL_ERROR.0);
        let cqe = exec(fake, PF, DELETE_SQ, 0, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, 0);
    });
}

#[test]
fn pcie_reset_waits_for_the_hsm() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    fake.on_hsm(|call| match call {
        HsmCall::Reset(_) => None,
        _ => Some(0),
    });
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;
        fake.pcie(|e| e.flr = true);
        idle(fake, 25_000).await;
        // Nothing is freed before the HSM has released its partitions.
        assert!(fake.has_log("HSM reset acknowledgement late"));
        assert_eq!(owned_by(fake, PF), 1);
        assert!(fake.find_sq(PF, 1).is_some());
        assert!(fake.flrs.borrow().is_empty());
        fake.on_hsm(|_| Some(0));
        until(|| fake.flrs.borrow().contains(&64)).await;
        assert_eq!(owned_by(fake, PF), 0);
        assert!(fake.sqs.borrow().is_empty());
        let resets = fake
            .hsm_calls
            .borrow()
            .iter()
            .filter(|c| matches!(c, HsmCall::Reset(_)))
            .count();
        assert_eq!(resets, 1);
    });
}

#[test]
fn pcie_reset_waits_for_flows_in_progress() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        // The HSM takes 100 ms per answer: a Set Resource Count still waits
        // for it when the PF FLR comes.
        fake.hsm_delay.set(100);
        fake.submit(PF, SET_RES_CNT, 0, [1, 2, 0, 0, 0, 0]);
        until(|| fake.hsm_called(HsmCall::SetResource(0, 0b11))).await;
        fake.pcie(|e| e.flr = true);
        idle(fake, 50).await;
        // The HSM hears of the reset only after it answered the command:
        // nothing it provisions outlives the reset.
        assert!(!fake.hsm_called(HsmCall::Reset(0)));
        until(|| fake.flrs.borrow().contains(&64)).await;
        {
            let calls = fake.hsm_calls.borrow();
            let order = [HsmCall::SetResource(0, 0b11), HsmCall::Reset(0)];
            assert_eq!(calls[calls.len() - 2..], order);
        }
        assert_eq!(owned_by(fake, vf(0)), 0);
    });
}

#[test]
fn failed_vf_save_keeps_the_vf() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        let lm = |opcode| exec(fake, PF, opcode, 0x8_0000, [1, 0, 0, 0, 0, 0]);
        assert_eq!(lm(VF_STOP).await.status, 0);

        // The image cannot be copied: the VF stays, for a retry.
        fake.dma_fail.set(true);
        let status = lm(VF_SAVE).await.status;
        assert_eq!(status, AdminStatus::DATA_TRANSFER_ERROR.0);
        assert!(fake.ctrl(vf(0)).rdy && fake.ctrl(vf(0)).en);
        assert!(fake.find_sq(vf(0), 1).is_some());

        fake.dma_fail.set(false);
        assert_eq!(lm(VF_SAVE).await.status, 0);
        assert!(!fake.ctrl(vf(0)).rdy && !fake.ctrl(vf(0)).en);
        assert!(fake.find_sq(vf(0), 1).is_none());
    });
}

#[test]
fn copies_finish_before_teardown() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        // The GDMA is busy when an Identify copies its data, and the host
        // disables the controller.
        fake.dma_hold.set(true);
        fake.submit(PF, IDENTIFY, 0x3000, [1, 0, 0, 0, 0, 0]);
        idle(fake, 10).await;
        fake.host_disable(PF);
        idle(fake, 100).await;
        // The disable waits for the copy, which may still write the buffer.
        assert!(fake.ctrl(PF).rdy);
        assert!(!fake.hsm_called(HsmCall::Pfn(64, 0)));
        fake.dma_hold.set(false);
        until(|| !fake.ctrl(PF).rdy).await;
        assert_eq!(fake.read_host(0x3000, 2), [0x14, 0x14]);

        // VF Save copies into the PF's buffer: a PF disable waits too.
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        fake.dma_hold.set(true);
        fake.submit(PF, VF_SAVE, 0x40_0000, [1, 0, 0, 0, 0, 0]);
        idle(fake, 10).await;
        fake.host_disable(PF);
        idle(fake, 100).await;
        assert!(fake.ctrl(PF).rdy);
        fake.dma_hold.set(false);
        until(|| !fake.ctrl(PF).rdy).await;
        assert_eq!(fake.read_host(0x40_0000, 4), [1, 0, 1, 0]);
    });
}

/// A controller disable waits for a completion the hardware is still
/// posting: the admin queues stay until it is written.
#[test]
fn disable_waits_for_a_completion_being_posted() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        fake.post_hold.set(true);
        let cid = fake.submit(PF, GET_RES_CNT, 0, [0; 6]);
        idle(fake, 10).await;
        fake.host_disable(PF);
        idle(fake, 100).await;
        assert!(fake.ctrl(PF).rdy);
        assert!(!fake.hsm_called(HsmCall::Pfn(64, 0)));
        fake.post_hold.set(false);
        until(|| !fake.ctrl(PF).rdy).await;
        assert!(fake.cqe(PF, cid).is_some());
    });
}

#[test]
fn delete_sq_keeps_a_queue_that_does_not_drain() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    let delete = |opcode: u8| exec(fake, PF, opcode, 0, [1, 0, 0, 0, 0, 0]);
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;
        // The HSM still has a command of the queue after 1.25 s: the queue
        // stays, stopped, for its completion.
        fake.update_sq(PF, 1, |q| q.in_flight = 1);
        let start = fake.now.get();
        let status = delete(DELETE_SQ).await.status;
        assert_eq!(status, AdminStatus::INTERNAL_ERROR.0);
        let took = fake.now.get() - start;
        assert!((1_250..2_000).contains(&took), "{took} ms");
        assert!(!fake.find_sq(PF, 1).unwrap().1.enabled);
        let status = delete(DELETE_CQ).await.status;
        assert_eq!(status, AdminStatus::INVALID_QUEUE_DELETION.0);

        // Once it drained, a retry deletes it.
        fake.update_sq(PF, 1, |q| q.in_flight = 0);
        assert_eq!(delete(DELETE_SQ).await.status, 0);
        assert!(fake.find_sq(PF, 1).is_none());
        assert_eq!(delete(DELETE_CQ).await.status, 0);
    });
}

/// VF Stop fails when the VF's IO does not drain in 1.25 s; its queues stay
/// stopped, and a retry once they drained succeeds.
#[test]
fn vf_stop_fails_on_io_that_does_not_drain() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    let stop = || exec(fake, PF, VF_STOP, 0, [1, 0, 0, 0, 0, 0]);
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        enable(fake, vf(0)).await;
        create_pair(fake, vf(0), 1, 1).await;
        fake.update_sq(vf(0), 1, |q| q.in_flight = 1);
        let start = fake.now.get();
        assert_eq!(stop().await.status, AdminStatus::INTERNAL_ERROR.0);
        let took = fake.now.get() - start;
        assert!((1_250..2_000).contains(&took), "{took} ms");
        assert!(!fake.find_sq(vf(0), 1).unwrap().1.enabled);

        fake.update_sq(vf(0), 1, |q| q.in_flight = 0);
        assert_eq!(stop().await.status, 0);
    });
}

#[test]
fn shrink_keeps_resources_until_the_hsm_confirms() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(set_res(fake, vf(0), 4).await.status, 0);
        // The HSM fails to free two of VF0's resources: they stay VF0's,
        // in the persisted table too.
        fake.on_hsm(|call| match call {
            HsmCall::SetResource(0, _) => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        });
        let status = set_res(fake, vf(0), 2).await.status;
        assert_eq!(status, AdminStatus::INTERNAL_ERROR.0);
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::SetResource(0, 0b11)));
        assert_eq!(owned_by(fake, vf(0)), 4);
        let cqe = exec(fake, PF, GET_RES_CNT, 0, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.dw0, 4);
        // So no other function gets them.
        let status = set_res(fake, vf(1), 62).await.status;
        assert_eq!(status, AdminStatus::INTERNAL_ERROR.0);

        // Once the HSM confirms, they are free.
        fake.on_hsm(|_| Some(0));
        assert_eq!(set_res(fake, vf(0), 2).await.status, 0);
        assert_eq!(owned_by(fake, vf(0)), 2);
        assert_eq!(set_res(fake, vf(1), 62).await.status, 0);
    });
}

#[test]
fn unconfirmed_guid_binding_is_sent_again() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    // VF0's count 2, for a VM whose launch GUID repeats `g` in each dword.
    let set = |g: u32| exec(fake, PF, SET_RES_CNT, 0, [1, 2, g, g, g, g]);
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(set(0xA).await.status, 0);
        // The HSM does not answer the binding of a new VM's GUID.
        fake.on_hsm(|call| match call {
            HsmCall::SetResource(..) => None,
            _ => Some(0),
        });
        assert_eq!(set(0xB).await.status, AdminStatus::INTERNAL_ERROR.0);

        // It may hold that GUID now: a replay of the earlier one is sent.
        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(set(0xA).await.status, 0);
        let sent = [HsmCall::Pfn(0, 0), HsmCall::SetResource(0, 0b11)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
        let guid: Vec<u8> = (0..4).flat_map(|_| [0xA, 0, 0, 0]).collect();
        assert_eq!(fake.guids.borrow().last().unwrap()[..], guid[..]);
        assert_eq!(set(0xA).await.status, 0);
        assert_eq!(fake.hsm_calls.borrow().len(), calls + 2);
    });
}

/// A VF changes hands only once the HSM confirmed that its old partition is
/// disabled. The host retries: the HSM's disable is idempotent.
#[test]
fn vf_changes_hands_only_once_its_partition_is_disabled() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    // VF0's count, for a VM whose launch GUID repeats `g` in each dword.
    let set = |count: u32, g: u32| exec(fake, PF, SET_RES_CNT, 0, [1, count, g, g, g, g]);
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(set(2, 0xA).await.status, 0);
        enable(fake, vf(0)).await;
        // The HSM does not confirm the disable: VF0 keeps its resources.
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(0, 0) => None,
            _ => Some(0),
        });
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(set(1, 0xB).await.status, AdminStatus::INTERNAL_ERROR.0);
        assert_eq!(fake.hsm_calls.borrow()[calls..], [HsmCall::Pfn(0, 0)]);
        assert_eq!(owned_by(fake, vf(0)), 2);
        assert!(!fake.ctrl(vf(0)).rdy);

        // The retry has the HSM disable it again, then moves the resources.
        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(set(1, 0xB).await.status, 0);
        let expected = [HsmCall::Pfn(0, 0), HsmCall::SetResource(0, 0b1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], expected);
        assert_eq!(owned_by(fake, vf(0)), 1);
    });
}

/// A ready PF's partition, which the HSM provisions again for a changed
/// count, is enabled again. Until the HSM confirms, the change counts as
/// unconfirmed: the host's retry sends it again.
#[test]
fn pf_partition_is_enabled_again_after_a_change() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(set_res(fake, PF, 2).await.status, 0);
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(64, 1) => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        });
        let status = set_res(fake, PF, 3).await.status;
        assert_eq!(status, AdminStatus::INTERNAL_ERROR.0);
        assert_eq!(owned_by(fake, PF), 3);

        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        let cqe = set_res(fake, PF, 3).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 3));
        let expected = [HsmCall::SetResource(64, 0b111), HsmCall::Pfn(64, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], expected);
    });
}

/// A ready PF's first Set Resource Count after this core restarts may meet a
/// change the HSM did not confirm before: with the count unchanged, the HSM
/// may still provision the partition again, so the request waits until the
/// PF has no IO submission queue. Once the HSM confirmed one, a new VM's
/// GUID is bound with the queues in place.
#[test]
fn pf_first_request_after_a_restart_waits_for_no_io_queues() {
    // A firmware update keeps the PF's queues: an HSM pair on its resource.
    let fake = Fake::new();
    fake.reset.set(ResetType::FwUpdate);
    let mut table = [ResEntry::default(); NUM_RESOURCES];
    table[0] = ResEntry {
        owner: Some(PF),
        alloc: 0b1001,
    };
    *fake.table.borrow_mut() = Some(table);
    fake.ctrl.borrow_mut()[PF.index()].en = true;
    fake.ctrl.borrow_mut()[PF.index()].rdy = true;
    let admin = start(fake);
    let fake = admin.pal();
    // The PF's count, for a VM whose launch GUID repeats `g` in each dword.
    let set = |g: u32| {
        let cntlid = u32::from(PF.cntrl_id());
        exec(fake, PF, SET_RES_CNT, 0, [cntlid, 1, g, g, g, g])
    };
    run(&admin, async {
        assert_eq!(set(0xA).await.status, AdminStatus::INTERNAL_ERROR.0);
        assert!(fake.hsm_calls.borrow().is_empty());
        let cqe = exec(fake, PF, DELETE_SQ, 0, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, 0);
        let cqe = set(0xA).await;
        assert_eq!((cqe.status, cqe.dw0), (0, 1));
        let sent = [HsmCall::SetResource(64, 0b1), HsmCall::Pfn(64, 1)];
        assert_eq!(fake.hsm_calls.borrow()[..], sent);

        let sq = [1 | 15 << 16, 1 | 1 << 16, 0, 0, 0, 0];
        let cqe = exec(fake, PF, CREATE_SQ, queue_base(PF, 1, true), sq).await;
        assert_eq!(cqe.status, 0);
        assert_eq!(set(0xB).await.status, 0);
        assert_eq!(fake.hsm_calls.borrow()[2..], sent);
    });
}

/// The host clears `CC.EN` while the HSM enables the partition: the
/// controller does not become ready (the host is tearing its admin queues
/// down), and the enable is undone.
#[test]
fn enable_cleared_while_the_hsm_enables_is_undone() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        fake.hsm_delay.set(100);
        let calls = fake.hsm_calls.borrow().len();
        fake.host_enable(vf(0));
        idle(fake, 50).await;
        fake.host_disable(vf(0));
        until(|| fake.hsm_calls.borrow().len() == calls + 2).await;
        idle(fake, 200).await;
        let sent = [HsmCall::Pfn(0, 1), HsmCall::Pfn(0, 0)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
        assert!(!fake.ctrl(vf(0)).rdy);
        // Never ready, so never torn down.
        assert!(!fake.has_log("ctrl: disable"));
    });
}

/// A controller is enabled only once the HSM confirmed the disable of a
/// partition it may have left enabled: the HSM's enable accepts an enabled
/// partition.
#[test]
fn enable_waits_for_the_disable_of_a_partition_left_enabled() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        // The HSM does not answer VF0's enable, then refuses its disable.
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(0, 1) => None,
            HsmCall::Pfn(0, 0) => Some(IpcStatus::FAILED.0),
            _ => Some(0),
        });
        fake.host_enable(vf(0));
        idle(fake, 10_100).await;
        fake.host_disable(vf(0));
        idle(fake, 10).await;
        let calls = fake.hsm_calls.borrow().len();
        fake.host_enable(vf(0));
        idle(fake, 100).await;
        assert_eq!(fake.hsm_calls.borrow()[calls..], [HsmCall::Pfn(0, 0)]);
        assert!(!fake.ctrl(vf(0)).rdy);

        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        fake.host_disable(vf(0));
        idle(fake, 10).await;
        enable(fake, vf(0)).await;
        let sent = [HsmCall::Pfn(0, 0), HsmCall::Pfn(0, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], sent);
    });
}

/// No IO submission queue is created while the HSM has not confirmed the
/// function's resources: the retry of the change has the count unchanged,
/// and the HSM may provision the partition again then.
#[test]
fn submission_queues_wait_for_confirmed_resources() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    let sz = 15 << 16;
    let create_sq = |qid: u16| {
        let sq = [u32::from(qid) | sz, 1 | u32::from(qid) << 16, 0, 0, 0, 0];
        exec(fake, PF, CREATE_SQ, queue_base(PF, qid, true), sq)
    };
    run(&admin, async {
        enable(fake, PF).await;
        assert_eq!(set_res(fake, PF, 1).await.status, 0);
        // The HSM does not answer the change.
        fake.on_hsm(|call| match call {
            HsmCall::SetResource(..) => None,
            _ => Some(0),
        });
        let status = set_res(fake, PF, 2).await.status;
        assert_eq!(status, AdminStatus::INTERNAL_ERROR.0);
        for qid in [1, 2] {
            let cq = [u32::from(qid) | sz, 3 | 1 << 16, 0, 0, 0, 0];
            let cqe = exec(fake, PF, CREATE_CQ, queue_base(PF, qid, false), cq).await;
            assert_eq!(cqe.status, 0, "CQ {qid}");
            let status = create_sq(qid).await.status;
            assert_eq!(status, AdminStatus::INTERNAL_ERROR.0, "SQ {qid}");
        }

        fake.on_hsm(|_| Some(0));
        assert_eq!(set_res(fake, PF, 2).await.status, 0);
        for qid in [1, 2] {
            assert_eq!(create_sq(qid).await.status, 0, "SQ {qid}");
        }
    });
}

#[test]
fn failed_admin_queue_creation_undoes_the_enable() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        // The queue controller refuses the admin queues: the HSM disables
        // the partition it enabled.
        fake.admin_queue_fail.set(true);
        fake.host_enable(PF);
        until(|| fake.hsm_called(HsmCall::Pfn(64, 0))).await;
        let order = [HsmCall::Pfn(64, 1), HsmCall::Pfn(64, 0)];
        assert_eq!(fake.hsm_calls.borrow()[..], order);
        assert!(!fake.ctrl(PF).rdy);
        assert!(fake.cqs.borrow().is_empty());
        fake.host_disable(PF);
        idle(fake, 10).await;
        assert_eq!(fake.hsm_calls.borrow().len(), 2);

        // An undo the HSM does not confirm is sent again at the next
        // change, here the host clearing CC.EN.
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(64, 0) => None,
            _ => Some(0),
        });
        fake.host_enable(PF);
        until(|| fake.has_log("HSM disable no reply")).await;
        fake.on_hsm(|_| Some(0));
        fake.host_disable(PF);
        until(|| fake.hsm_calls.borrow().len() == 5).await;
        let order = [
            HsmCall::Pfn(64, 1),
            HsmCall::Pfn(64, 0),
            HsmCall::Pfn(64, 0),
        ];
        assert_eq!(fake.hsm_calls.borrow()[2..], order);

        // Confirmed: nothing is due anymore.
        fake.admin_queue_fail.set(false);
        enable(fake, PF).await;
        assert_eq!(fake.hsm_calls.borrow()[5..], [HsmCall::Pfn(64, 1)]);
    });
}

#[test]
fn pf_flr_on_a_link_up_without_perst() {
    // The link is still down when the PCIe task starts.
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        // It comes up with no PERST# deassertion: an FLR resets everything.
        fake.link.set(Some(LinkStatus { speed: 3, width: 4 }));
        fake.pcie(|e| e.flr = true);
        until(|| fake.flrs.borrow().contains(&64)).await;
        assert!(fake.hsm_called(HsmCall::Reset(0)));
        assert_eq!(owned_by(fake, PF), 0);

        // An FLR that PERST# superseded is left to the link bring-up.
        fake.pcie(|e| e.perst_down = true);
        until(|| fake.perst_downs.get() == 1).await;
        let calls = fake.hsm_calls.borrow().len();
        fake.pcie(|e| e.flr = true);
        idle(fake, 10).await;
        assert_eq!(fake.flrs.borrow().len(), 1);
        assert_eq!(fake.hsm_calls.borrow().len(), calls);
    });
}

#[test]
fn firmware_update_waits_for_pcie_resets() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    // The HSM takes 10 s to release its partitions for a PF FLR.
    fake.on_hsm(|call| match call {
        HsmCall::Reset(_) => None,
        _ => Some(0),
    });
    run(&admin, async {
        enable(fake, PF).await;
        fake.pcie(|e| e.flr = true);
        until(|| fake.hsm_called(HsmCall::Reset(0))).await;
        fake.sp_requests.borrow_mut().push_back(shutdown(20_000, 1));
        idle(fake, 1_000).await;
        fake.on_hsm(|_| Some(0));
        assert!(fake.sp_replies.borrow().is_empty());
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        // The HSM is asked once the FLR is over.
        assert_eq!(fake.sp_replies.borrow()[0], (1, 0));
        assert!(fake.flrs.borrow().contains(&64));
        let calls = fake.hsm_calls.borrow();
        let flr = calls.iter().position(|c| *c == HsmCall::Reset(0));
        let shutdown = calls.iter().position(|c| matches!(c, HsmCall::Shutdown(_)));
        assert!(flr < shutdown);
    });
}

#[test]
fn pcie_reset_during_shutdown_fails_the_update() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        // A PF FLR comes while the HSM prepares for the update.
        fake.hsm_delay.set(100);
        fake.sp_requests.borrow_mut().push_back(shutdown(2_000, 1));
        until(|| matches!(fake.last_hsm_call(), Some(HsmCall::Shutdown(_)))).await;
        fake.pcie(|e| e.flr = true);
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        assert_eq!(fake.sp_replies.borrow()[0], (1, IpcStatus::FAILED.0));
        assert!(fake.has_log("PCIe reset during the drain"));
        // The update is abandoned: IO resumes, and the FLR completes.
        assert_eq!(fake.paused.get(), (false, false));
        until(|| fake.flrs.borrow().contains(&64)).await;
    });
}

#[test]
fn disable_ends_within_the_host_deadline() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        create_pair(fake, PF, 1, 1).await;
        // The queue drains in 1 s, and the HSM takes 12 s to answer.
        fake.update_sq(PF, 1, |q| q.in_flight = 1);
        fake.hsm_delay.set(12_000);
        let start = fake.now.get();
        fake.host_disable(PF);
        idle(fake, 1_000).await;
        fake.update_sq(PF, 1, |q| q.in_flight = 0);
        until(|| !fake.ctrl(PF).rdy).await;
        // The host waits 10.5 s.
        let took = fake.now.get() - start;
        assert!((10_000..10_500).contains(&took), "{took} ms");
        assert!(fake.has_log("ctrl: HSM disable no reply"));

        // The disable the HSM did not confirm comes before the next enable.
        fake.hsm_delay.set(0);
        let calls = fake.hsm_calls.borrow().len();
        enable(fake, PF).await;
        let order = [HsmCall::Pfn(64, 0), HsmCall::Pfn(64, 1)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], order);
    });
}

#[test]
fn tdisp_errors_go_out_before_resets_are_handled() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    // The HSM does not release its partitions for PERST#.
    fake.on_hsm(|call| match call {
        HsmCall::Reset(_) => None,
        _ => Some(0),
    });
    run(&admin, async {
        let mut fns = FnSet::EMPTY;
        fns.insert(vf(2));
        fake.pcie(|e| {
            e.perst_down = true;
            e.tdisp = Some(TdispInfo {
                fns,
                regs: [9, 0, 0, 0, 0],
            });
        });
        until(|| fake.tdisp.borrow().len() == 2).await;
        // The error goes out first, while PERST# waits for the HSM.
        assert_eq!(fake.tdisp.borrow()[0], (0, fns.bits(), 9));
        assert_eq!(fake.tdisp.borrow()[1].0, 4);
        assert_eq!(fake.perst_downs.get(), 0);
    });
}

#[test]
fn partitions_left_enabled_are_disabled_at_the_next_reset() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    // The HSM does not answer VF0's enable: it may have enabled the
    // partition all the same.
    let silent_enable = || {
        fake.on_hsm(|call| match call {
            HsmCall::Pfn(0, 1) => None,
            _ => Some(0),
        })
    };
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, vf(0), 1).await;
        silent_enable();
        fake.host_enable(vf(0));
        idle(fake, 10_100).await;
        assert!(fake.has_log("HSM enable no reply"));
        fake.on_hsm(|_| Some(0));

        // A VF FLR disables it, though the controller is not ready.
        let calls = fake.hsm_calls.borrow().len();
        fake.pcie(|e| e.vflr = 1);
        until(|| fake.flrs.borrow().len() == 1).await;
        assert_eq!(fake.hsm_calls.borrow()[calls..], [HsmCall::Pfn(0, 0)]);
        // Confirmed: the next VF FLR only completes.
        fake.pcie(|e| e.vflr = 1);
        until(|| fake.flrs.borrow().len() == 2).await;
        assert_eq!(fake.hsm_calls.borrow().len(), calls + 1);

        // So does VF0's next Set Resource Count, before the resources move.
        fake.host_disable(vf(0));
        idle(fake, 10).await;
        silent_enable();
        fake.host_enable(vf(0));
        idle(fake, 10_100).await;
        fake.on_hsm(|_| Some(0));
        let calls = fake.hsm_calls.borrow().len();
        assert_eq!(set_res(fake, vf(0), 2).await.status, 0);
        let order = [HsmCall::Pfn(0, 0), HsmCall::SetResource(0, 0b11)];
        assert_eq!(fake.hsm_calls.borrow()[calls..], order);
    });
}

#[test]
fn enable_undo_stays_within_the_change_deadline() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        // The HSM takes almost the whole 10 s to enable VF0, whose admin
        // queues are then refused.
        fake.hsm_delay.set(9_990);
        fake.admin_queue_fail.set(true);
        let start = fake.now.get();
        fake.host_enable(vf(0));
        fake.host_enable(PF);
        // The undo gets the rest of the 10 s: the PF's change starts then.
        until(|| fake.hsm_called(HsmCall::Pfn(64, 1))).await;
        let took = fake.now.get() - start;
        assert!(took <= 10_002, "{took} ms");
        assert!(fake.hsm_called(HsmCall::Pfn(0, 0)));

        // Not confirmed in time: VF0's disable is due at its next change.
        fake.hsm_delay.set(0);
        fake.admin_queue_fail.set(false);
        idle(fake, 10_000).await;
        let calls = fake.hsm_calls.borrow().len();
        fake.host_disable(vf(0));
        until(|| fake.hsm_calls.borrow().len() == calls + 1).await;
        assert_eq!(fake.last_hsm_call(), Some(HsmCall::Pfn(0, 0)));
    });
}

#[test]
fn perst_after_a_warm_reset_with_the_link_training() {
    // After a warm reset, the link of the image before is still training.
    let fake = Fake::new();
    fake.reset.set(ResetType::Warm);
    let admin = start(fake);
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        set_res(fake, PF, 1).await;
        // It comes up and goes down again with PERST#: everything is reset.
        fake.link.set(Some(LinkStatus { speed: 3, width: 4 }));
        fake.pcie(|e| e.perst_down = true);
        until(|| fake.perst_downs.get() == 1).await;
        assert!(fake.hsm_called(HsmCall::Reset(1)));
        assert_eq!(owned_by(fake, PF), 0);
        // Known down now: a repeated assertion resets nothing.
        fake.pcie(|e| e.perst_down = true);
        idle(fake, 10).await;
        assert_eq!(fake.perst_downs.get(), 1);
    });

    // After power-on, a link this image did not bring up is down.
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        fake.pcie(|e| e.perst_down = true);
        idle(fake, 10).await;
        assert_eq!(fake.perst_downs.get(), 0);
        assert!(fake.hsm_calls.borrow().is_empty());
    });
}

#[test]
fn firmware_update_waits_for_both_inbound_engines() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        // The fast-path engine does not report that it stopped fetching:
        // the queue credits do not count yet.
        fake.inbound_status.set(Some((true, false)));
        fake.sp_requests.borrow_mut().push_back(shutdown(600, 1));
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        assert_eq!(fake.sp_replies.borrow()[0], (1, IpcStatus::TIMEOUT.0));
        assert!(!matches!(fake.last_hsm_call(), Some(HsmCall::Shutdown(_))));

        // Once it does, the update goes ahead.
        fake.inbound_status.set(None);
        fake.sp_requests.borrow_mut().push_back(shutdown(600, 2));
        until(|| fake.sp_replies.borrow().len() == 2).await;
        assert_eq!(fake.sp_replies.borrow()[1], (2, 0));
    });
}

/// A firmware update waits for the SP to answer a DOE request it was too
/// slow for: the SP may still write the buffer, which the next image would
/// not know.
#[test]
fn firmware_update_waits_for_a_late_doe_reply() {
    let admin = start(Fake::link_up());
    let fake = admin.pal();
    run(&admin, async {
        idle(fake, 1).await;
        fake.sp_doe_silent.set(true);
        fake.doe_events.borrow_mut().push_back(DoeEvent::Go);
        idle(fake, 5_100).await;
        fake.sp_requests.borrow_mut().push_back(shutdown(600, 1));
        until(|| !fake.sp_replies.borrow().is_empty()).await;
        assert_eq!(fake.sp_replies.borrow()[0], (1, IpcStatus::TIMEOUT.0));
        assert!(!matches!(fake.last_hsm_call(), Some(HsmCall::Shutdown(_))));

        // Once the SP answered, the update goes ahead.
        fake.sp_doe_silent.set(false);
        fake.sp_doe_late.set(false);
        idle(fake, 150).await;
        fake.sp_requests.borrow_mut().push_back(shutdown(600, 2));
        until(|| fake.sp_replies.borrow().len() == 2).await;
        assert_eq!(fake.sp_replies.borrow()[1], (2, 0));
    });
}
