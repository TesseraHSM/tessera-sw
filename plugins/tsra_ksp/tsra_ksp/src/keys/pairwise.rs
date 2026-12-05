// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Pairwise consistency of post-quantum keys.
//!
//! The device cannot recompute a post-quantum public key from its masked
//! private key, so a stored or imported key pair is tested once per process
//! before use: [`check`] runs the algorithm's test unless the pair already
//! passed it.

use std::collections::HashSet;
use std::sync::LazyLock;

use parking_lot::Mutex;
use tsra_crypto::Hasher;

use crate::error::KspError;
use crate::error::KspResult;

/// Pairs of masked private key and public key that passed the test in this
/// process, by SHA-256 of both.
static CONSISTENT: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
const MAX_CONSISTENT: usize = 4096;

fn pair_digest(masked: &[u8], public: &[u8]) -> KspResult<[u8; 32]> {
    let mut data = Vec::with_capacity(8 + masked.len() + public.len());
    data.extend_from_slice(&(masked.len() as u64).to_le_bytes());
    data.extend_from_slice(masked);
    data.extend_from_slice(public);
    Hasher::hash_vec(&mut tsra_crypto::HashAlgo::sha256(), &data)?
        .try_into()
        .map_err(|_| KspError::Internal)
}

/// Runs `test` on the pair unless it passed before; a pair that passes is
/// remembered.
pub fn check(masked: &[u8], public: &[u8], test: impl FnOnce() -> KspResult<()>) -> KspResult<()> {
    let digest = pair_digest(masked, public)?;
    if CONSISTENT.lock().contains(&digest) {
        return Ok(());
    }
    test()?;
    let mut consistent = CONSISTENT.lock();
    if consistent.len() >= MAX_CONSISTENT {
        consistent.clear();
    }
    consistent.insert(digest);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_pairs_are_tested_once() {
        let runs = std::cell::Cell::new(0);
        let pass = || {
            runs.set(runs.get() + 1);
            Ok(())
        };
        let (masked, public) = (b"pairwise masked".as_slice(), b"public".as_slice());
        check(masked, public, pass).expect("first test");
        check(masked, public, pass).expect("remembered");
        assert_eq!(runs.get(), 1);
        // A different split of the same bytes is a different pair.
        check(b"pairwise maske", b"dpublic", pass).expect("other pair");
        assert_eq!(runs.get(), 2);
    }

    #[test]
    fn failing_pairs_are_not_remembered() {
        let (masked, public) = (b"failing masked".as_slice(), b"public".as_slice());
        let fail = || Err(KspError::KeysetEntryBad);
        assert_eq!(check(masked, public, fail), Err(KspError::KeysetEntryBad));
        assert_eq!(check(masked, public, fail), Err(KspError::KeysetEntryBad));
    }
}
