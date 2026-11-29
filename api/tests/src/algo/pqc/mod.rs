// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Post-quantum algorithms with caller-held masked keys (TBOR sessions).

mod mldsa_mu_tests;
mod mldsa_tests;
mod mlkem_tests;

use tsra_api::*;
use tsra_api_tests_macro::*;

/// The post-quantum commands exist on TBOR sessions only.
#[session_test]
fn test_pqc_requires_tbor_session(session: HsmSession) {
    if crate::utils::session::api_rev_at_least(1, 1) {
        return;
    }
    assert_eq!(
        HsmMlDsaAlgo::generate_masked(&session, HsmMlDsaParams::MlDsa44, HsmKeyScope::Session)
            .err(),
        Some(HsmError::UnsupportedApiRevision)
    );
    assert_eq!(
        HsmMlKemAlgo::generate_masked(&session, HsmMlKemParams::MlKem512, HsmKeyScope::Session)
            .err(),
        Some(HsmError::UnsupportedApiRevision)
    );
}
