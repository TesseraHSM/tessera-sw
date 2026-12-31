// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Execution order of the self-tests.
//!
//! A [`Schedule`] maps a position to the test that runs there. The
//! pre-operational suite and the periodic cycle use the same order, on every
//! platform: the tests of [`SELF_TESTS`], with the bulk tests left out of a
//! schedule without `bulk` and the per-engine block repeated engine by
//! engine. Platforms own the timing, the failure handling and how each test
//! is executed.

/// Kind of self-test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfTestKind {
    /// AES-256-CBC.
    AesCbc,
    /// AES-256-ECB.
    AesEcb,
    /// AES-256 key wrap with padding.
    AesKwp,
    /// HKDF-SHA-256.
    Hkdf,
    /// KBKDF counter-mode HMAC-SHA-512.
    Kbkdf,
    /// AES-256-GCM on the bulk engine.
    AesGcm,
    /// AES-256-XTS on the bulk engine.
    AesXts,
    /// RSA-2048 private-key mod-exp.
    RsaModExp,
    /// RSA-2048 private-key mod-exp in CRT form.
    RsaModExpCrt,
    /// ECDH P-384.
    Ecdh,
    /// ECDSA P-384 sign.
    Ecdsa,
    /// RNG self-test: a DRBG known-answer test where the platform supports
    /// it (Uno); otherwise a health check (std).
    Rng,
}

impl SelfTestKind {
    /// Whether the test runs on the bulk engine.
    pub const fn is_bulk(self) -> bool {
        matches!(self, Self::AesGcm | Self::AesXts)
    }

    /// Whether the test runs once on every PKA engine.
    pub const fn is_per_engine(self) -> bool {
        matches!(
            self,
            Self::Ecdh | Self::Ecdsa | Self::RsaModExp | Self::RsaModExpCrt
        )
    }
}

/// One position of a schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledTest {
    /// Test to run.
    pub kind: SelfTestKind,
    /// PKA engine for a per-engine test; `0` for every other test.
    pub engine: u8,
}

/// Self-test order of one platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// Number of PKA engines; each engine runs every per-engine test.
    pub engines: u8,
    /// Whether the bulk tests are part of the schedule.
    pub bulk: bool,
}

/// Every self-test in execution order. The per-engine tests form one
/// contiguous block, which runs on engine 0, then engine 1, and so on.
pub const SELF_TESTS: &[SelfTestKind] = &[
    SelfTestKind::AesCbc,
    SelfTestKind::AesEcb,
    SelfTestKind::AesKwp,
    SelfTestKind::Hkdf,
    SelfTestKind::Kbkdf,
    SelfTestKind::AesGcm,
    SelfTestKind::AesXts,
    SelfTestKind::Ecdh,
    SelfTestKind::Ecdsa,
    SelfTestKind::RsaModExp,
    SelfTestKind::RsaModExpCrt,
    SelfTestKind::Rng,
];

/// Index of the first per-engine test in [`SELF_TESTS`].
const PER_ENGINE_START: usize = 7;

/// Number of per-engine tests in [`SELF_TESTS`].
const PER_ENGINE_LEN: usize = 4;

const _: () = assert!(PER_ENGINE_START + PER_ENGINE_LEN <= SELF_TESTS.len());

impl Schedule {
    /// Number of tests in the pre-operational suite and in one periodic
    /// cycle.
    pub const fn test_count(&self) -> usize {
        let mut count = 0;
        let mut k = 0;
        while k < SELF_TESTS.len() {
            count += self.instances(SELF_TESTS[k]);
            k += 1;
        }
        count
    }

    /// Returns the `index`-th test of the pre-operational suite and of the
    /// periodic cycle, or `None` past their end.
    pub const fn test(&self, index: usize) -> Option<ScheduledTest> {
        let mut rest = index;
        let mut k = 0;
        while k < SELF_TESTS.len() {
            let kind = SELF_TESTS[k];
            if kind.is_per_engine() {
                let block = PER_ENGINE_LEN * self.engines as usize;
                if rest < block {
                    return Some(ScheduledTest {
                        kind: SELF_TESTS[PER_ENGINE_START + rest % PER_ENGINE_LEN],
                        engine: (rest / PER_ENGINE_LEN) as u8,
                    });
                }
                rest -= block;
                k = PER_ENGINE_START + PER_ENGINE_LEN;
                continue;
            }
            if self.instances(kind) == 1 {
                if rest == 0 {
                    return Some(ScheduledTest { kind, engine: 0 });
                }
                rest -= 1;
            }
            k += 1;
        }
        None
    }

    /// Number of times `kind` runs in this schedule.
    const fn instances(&self, kind: SelfTestKind) -> usize {
        if kind.is_per_engine() {
            self.engines as usize
        } else if kind.is_bulk() && !self.bulk {
            0
        } else {
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SelfTestKind::*;
    use super::*;

    fn t(kind: SelfTestKind, engine: u8) -> ScheduledTest {
        ScheduledTest { kind, engine }
    }

    fn assert_order(schedule: Schedule, expected: &[ScheduledTest]) {
        assert_eq!(schedule.test_count(), expected.len());
        for (i, want) in expected.iter().enumerate() {
            assert_eq!(schedule.test(i), Some(*want), "index {i}");
        }
        assert_eq!(schedule.test(expected.len()), None);
        assert_eq!(schedule.test(usize::MAX), None);
    }

    #[test]
    fn every_test_is_listed_once() {
        for (k, kind) in SELF_TESTS.iter().enumerate() {
            assert!(!SELF_TESTS[k + 1..].contains(kind), "{kind:?} listed twice");
        }
        assert!(SELF_TESTS.contains(&Rng));
    }

    #[test]
    fn per_engine_block_is_contiguous() {
        for (k, kind) in SELF_TESTS.iter().enumerate() {
            let inside = (PER_ENGINE_START..PER_ENGINE_START + PER_ENGINE_LEN).contains(&k);
            assert_eq!(kind.is_per_engine(), inside, "{kind:?}");
        }
    }

    #[test]
    fn two_engines_with_bulk() {
        let schedule = Schedule {
            engines: 2,
            bulk: true,
        };
        assert_order(
            schedule,
            &[
                t(AesCbc, 0),
                t(AesEcb, 0),
                t(AesKwp, 0),
                t(Hkdf, 0),
                t(Kbkdf, 0),
                t(AesGcm, 0),
                t(AesXts, 0),
                t(Ecdh, 0),
                t(Ecdsa, 0),
                t(RsaModExp, 0),
                t(RsaModExpCrt, 0),
                t(Ecdh, 1),
                t(Ecdsa, 1),
                t(RsaModExp, 1),
                t(RsaModExpCrt, 1),
                t(Rng, 0),
            ],
        );
    }

    #[test]
    fn without_bulk_skips_gcm_and_xts() {
        let schedule = Schedule {
            engines: 1,
            bulk: false,
        };
        assert_order(
            schedule,
            &[
                t(AesCbc, 0),
                t(AesEcb, 0),
                t(AesKwp, 0),
                t(Hkdf, 0),
                t(Kbkdf, 0),
                t(Ecdh, 0),
                t(Ecdsa, 0),
                t(RsaModExp, 0),
                t(RsaModExpCrt, 0),
                t(Rng, 0),
            ],
        );
    }

    #[test]
    fn sixteen_engines_end_with_the_last_engine_then_rng() {
        let schedule = Schedule {
            engines: 16,
            bulk: true,
        };
        assert_eq!(schedule.test_count(), 7 + 4 * 16 + 1);
        assert_eq!(schedule.test(67), Some(t(Ecdh, 15)));
        assert_eq!(schedule.test(70), Some(t(RsaModExpCrt, 15)));
        assert_eq!(schedule.test(71), Some(t(Rng, 0)));
        assert_eq!(schedule.test(72), None);
    }

    #[test]
    fn no_engines_runs_fixed_tests_then_rng() {
        let schedule = Schedule {
            engines: 0,
            bulk: false,
        };
        assert_order(
            schedule,
            &[
                t(AesCbc, 0),
                t(AesEcb, 0),
                t(AesKwp, 0),
                t(Hkdf, 0),
                t(Kbkdf, 0),
                t(Rng, 0),
            ],
        );
    }
}
