// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reserved resiliency statuses.
//!
//! Firmware reserves five statuses per recovery category that it does not
//! return yet. The host already maps each one to its category, so firmware
//! can start returning a reserved status to steer host recovery, for example
//! to work around a firmware bug, without a host update.
//!
//! Categories are 8 codes apart. A reserved status reaches the host either
//! as a DDI status (`0x08700200..=0x08700224`, MBOR [`DdiStatus`] or
//! [`TborStatus`]) or as a completion status with the same offset
//! (`0x0D0..=0x0F4`), which carries it when the firmware cannot encode a
//! response, such as for a protected request it cannot decrypt. A
//! fast-path (bulk) completion carries the completion status as its error
//! code (see [`DdiError::from_fp_status`]).
//!
//! [`DdiStatus`]: tsra_ddi_mbor_types::DdiStatus
//! [`TborStatus`]: tsra_ddi_tbor_types::TborStatus

use crate::DdiError;

/// Recovery a host performs for a reserved resiliency status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResiliencyCategory {
    /// Back off and resend the request.
    Retry,
    /// Reopen the session, then resend the request.
    ReopenSession,
    /// Restore the partition's credentials or provisioning, reopen its
    /// sessions and restore its keys, then resend the request.
    RestorePartition,
    /// Restore the key from its masked blob, then resend the request.
    RestoreKey,
    /// The request was aborted and its outcome is unknown: recover, then
    /// resend only a request that is safe to repeat.
    Aborted,
}

impl ResiliencyCategory {
    /// Every category, in code order.
    pub const ALL: [Self; 5] = [
        Self::Retry,
        Self::ReopenSession,
        Self::RestorePartition,
        Self::RestoreKey,
        Self::Aborted,
    ];

    /// Reserved statuses per category.
    pub const RESERVED_PER_CATEGORY: u32 = 5;

    /// Distance between the first statuses of adjacent categories.
    const STRIDE: u32 = 8;

    /// First reserved DDI status.
    const STATUS_BASE: u32 = 0x0870_0200;

    /// First reserved completion status.
    const COMPLETION_BASE: u32 = 0x0D0;

    /// Returns the category of a reserved DDI status, or `None` for any
    /// other status.
    pub const fn from_status(status: u32) -> Option<Self> {
        Self::from_offset(status.wrapping_sub(Self::STATUS_BASE))
    }

    /// Returns the category of a reserved completion status, or `None` for
    /// any other completion status.
    pub const fn from_completion(status: u32) -> Option<Self> {
        Self::from_offset(status.wrapping_sub(Self::COMPLETION_BASE))
    }

    /// Returns this category's reserved DDI statuses.
    pub fn statuses(self) -> impl Iterator<Item = u32> {
        let first = Self::STATUS_BASE + self.index() * Self::STRIDE;
        first..first + Self::RESERVED_PER_CATEGORY
    }

    /// Returns this category's reserved completion statuses.
    pub fn completions(self) -> impl Iterator<Item = u32> {
        let first = Self::COMPLETION_BASE + self.index() * Self::STRIDE;
        first..first + Self::RESERVED_PER_CATEGORY
    }

    const fn index(self) -> u32 {
        match self {
            Self::Retry => 0,
            Self::ReopenSession => 1,
            Self::RestorePartition => 2,
            Self::RestoreKey => 3,
            Self::Aborted => 4,
        }
    }

    const fn from_offset(offset: u32) -> Option<Self> {
        if offset % Self::STRIDE >= Self::RESERVED_PER_CATEGORY {
            return None;
        }
        match offset / Self::STRIDE {
            0 => Some(Self::Retry),
            1 => Some(Self::ReopenSession),
            2 => Some(Self::RestorePartition),
            3 => Some(Self::RestoreKey),
            4 => Some(Self::Aborted),
            _ => None,
        }
    }
}

impl DdiError {
    /// Returns the category of the reserved resiliency status this error
    /// carries, or `None` when it carries no reserved status.
    pub fn resiliency_category(&self) -> Option<ResiliencyCategory> {
        match self {
            Self::DdiStatus(status) => ResiliencyCategory::from_status(status.0),
            Self::TborStatus(status) => ResiliencyCategory::from_status(status.0),
            Self::DdiError(status) => ResiliencyCategory::from_completion(*status),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use tsra_ddi_mbor_types::DdiStatus;
    use tsra_ddi_tbor_types::TborStatus;

    use super::*;

    #[test]
    fn named_statuses_classify_into_their_category() {
        let named = [
            (
                ResiliencyCategory::Retry,
                [
                    TborStatus::ResiliencyRetry1,
                    TborStatus::ResiliencyRetry2,
                    TborStatus::ResiliencyRetry3,
                    TborStatus::ResiliencyRetry4,
                    TborStatus::ResiliencyRetry5,
                ],
                [
                    DdiStatus::ResiliencyRetry1,
                    DdiStatus::ResiliencyRetry2,
                    DdiStatus::ResiliencyRetry3,
                    DdiStatus::ResiliencyRetry4,
                    DdiStatus::ResiliencyRetry5,
                ],
            ),
            (
                ResiliencyCategory::ReopenSession,
                [
                    TborStatus::ResiliencyReopenSession1,
                    TborStatus::ResiliencyReopenSession2,
                    TborStatus::ResiliencyReopenSession3,
                    TborStatus::ResiliencyReopenSession4,
                    TborStatus::ResiliencyReopenSession5,
                ],
                [
                    DdiStatus::ResiliencyReopenSession1,
                    DdiStatus::ResiliencyReopenSession2,
                    DdiStatus::ResiliencyReopenSession3,
                    DdiStatus::ResiliencyReopenSession4,
                    DdiStatus::ResiliencyReopenSession5,
                ],
            ),
            (
                ResiliencyCategory::RestorePartition,
                [
                    TborStatus::ResiliencyRestorePartition1,
                    TborStatus::ResiliencyRestorePartition2,
                    TborStatus::ResiliencyRestorePartition3,
                    TborStatus::ResiliencyRestorePartition4,
                    TborStatus::ResiliencyRestorePartition5,
                ],
                [
                    DdiStatus::ResiliencyRestorePartition1,
                    DdiStatus::ResiliencyRestorePartition2,
                    DdiStatus::ResiliencyRestorePartition3,
                    DdiStatus::ResiliencyRestorePartition4,
                    DdiStatus::ResiliencyRestorePartition5,
                ],
            ),
            (
                ResiliencyCategory::RestoreKey,
                [
                    TborStatus::ResiliencyRestoreKey1,
                    TborStatus::ResiliencyRestoreKey2,
                    TborStatus::ResiliencyRestoreKey3,
                    TborStatus::ResiliencyRestoreKey4,
                    TborStatus::ResiliencyRestoreKey5,
                ],
                [
                    DdiStatus::ResiliencyRestoreKey1,
                    DdiStatus::ResiliencyRestoreKey2,
                    DdiStatus::ResiliencyRestoreKey3,
                    DdiStatus::ResiliencyRestoreKey4,
                    DdiStatus::ResiliencyRestoreKey5,
                ],
            ),
            (
                ResiliencyCategory::Aborted,
                [
                    TborStatus::ResiliencyAborted1,
                    TborStatus::ResiliencyAborted2,
                    TborStatus::ResiliencyAborted3,
                    TborStatus::ResiliencyAborted4,
                    TborStatus::ResiliencyAborted5,
                ],
                [
                    DdiStatus::ResiliencyAborted1,
                    DdiStatus::ResiliencyAborted2,
                    DdiStatus::ResiliencyAborted3,
                    DdiStatus::ResiliencyAborted4,
                    DdiStatus::ResiliencyAborted5,
                ],
            ),
        ];
        for (category, tbor, mbor) in named {
            let expected: Vec<u32> = category.statuses().collect();
            assert_eq!(tbor.map(u32::from).to_vec(), expected, "{category:?}");
            assert_eq!(mbor.map(|s| s.0).to_vec(), expected, "{category:?}");
            for (t, m) in tbor.into_iter().zip(mbor) {
                assert_eq!(
                    DdiError::TborStatus(t).resiliency_category(),
                    Some(category)
                );
                assert_eq!(DdiError::DdiStatus(m).resiliency_category(), Some(category));
            }
        }
    }

    #[test]
    fn completions_classify_at_the_same_offset_as_statuses() {
        let mut completions = Vec::new();
        for category in ResiliencyCategory::ALL {
            for (status, completion) in category.statuses().zip(category.completions()) {
                assert_eq!(status - 0x0870_0200, completion - 0x0D0);
                assert_eq!(
                    DdiError::DdiError(completion).resiliency_category(),
                    Some(category)
                );
                completions.push(completion);
            }
        }
        assert_eq!(completions.first(), Some(&0x0D0));
        assert_eq!(completions.last(), Some(&0x0F4));
    }

    #[test]
    fn other_statuses_are_not_classified() {
        for status in [
            0x0870_01FF,
            0x0870_0205,
            0x0870_0207,
            0x0870_0225,
            0x0870_0228,
        ] {
            assert_eq!(ResiliencyCategory::from_status(status), None, "{status:#x}");
        }
        for completion in [
            0, 1, 2, 3, 4, 0x0CC, 0x0CD, 0x0CF, 0x0D5, 0x0F5, 0x0F8, 0x100,
        ] {
            assert_eq!(
                ResiliencyCategory::from_completion(completion),
                None,
                "{completion:#x}"
            );
        }
        assert_eq!(
            DdiError::DdiStatus(DdiStatus::SessionNeedsRenegotiation).resiliency_category(),
            None
        );
        assert_eq!(DdiError::DeviceNotReady.resiliency_category(), None);
    }
}
