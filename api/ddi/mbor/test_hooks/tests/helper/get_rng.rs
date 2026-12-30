// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Suite-private helpers for the `GetRng` integration tests.

use tsra_ddi::Ddi;
use tsra_ddi_mbor_test_hooks::helper_get_rng;
use tsra_ddi_mbor_test_hooks::DdiGetRngCmdResp;

use crate::common::*;

pub(super) fn retrieve_random(
    dev: &<DdiTest as Ddi>::Dev,
    session_id: u16,
    rng_len: u8,
) -> DdiGetRngCmdResp {
    let resp = helper_get_rng(dev, Some(session_id), Some(selected_api_rev()), rng_len)
        .expect("GetRng must succeed");
    assert_eq!(resp.data.rng_number.len(), usize::from(rng_len));
    resp
}

pub(super) fn validate_random_output(dev: &<DdiTest as Ddi>::Dev, session_id: u16, rng_len: u8) {
    let first = retrieve_random(dev, session_id, rng_len);
    let second = helper_get_rng(dev, Some(session_id), Some(selected_api_rev()), rng_len)
        .expect("second RNG call must succeed");
    assert_eq!(second.data.rng_number.len(), usize::from(rng_len));
    assert!(
        first.data.rng_number.as_slice() != second.data.rng_number.as_slice(),
        "Successive RNG outputs must differ"
    );
}
