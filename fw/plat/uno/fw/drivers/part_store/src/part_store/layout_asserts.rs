// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Compile-time layout assertions for the partition-store [`Storage`] slot.
//!
//! These are `const` assertions evaluated in *every* build (including the
//! firmware target), locking the on-storage layout to the reference format.
//! They are not `#[cfg(test)]` unit tests — keeping them in a plain child
//! module preserves that always-on compile-time coverage while keeping the
//! layout checks out of the main source file.

use super::*;

// Lock the layout to the reference 3072-byte slot. The whole partition-store
// GSRAM region (`PART_STORE_T_BASE`..key vault) is sized for exactly
// `NUM_PARTITIONS` of these.
const _: () = assert!(core::mem::size_of::<Storage>() == STORE_SIZE);
const _: () = assert!(STRIDE == STORE_SIZE);
// The ECC keygen engine writes the public keys directly into these fields
// via DMA, which requires 4-byte alignment (see `Storage` field ordering).
const _: () = assert!(core::mem::offset_of!(Storage, ec_pub_key) % 4 == 0);
const _: () = assert!(core::mem::offset_of!(Storage, se_pub_key) % 4 == 0);

// Pin the SP<->CP gate-byte offsets so the SP's ephemeral-key monitor and this
// slot agree (must match the reference `HsmPartPersistentStore`): Gate 1 at 22,
// the validity byte at 23, and the 516-byte key payload at 24.
const _: () = assert!(core::mem::offset_of!(Storage, unwrapping_key_required) == 22);
const _: () = assert!(core::mem::offset_of!(Storage, unwrapping_key_bk_valid) == 23);
const _: () = assert!(core::mem::offset_of!(Storage, unwrapping_key_bk) == 24);

// The `Shadow` runs: each is word-aligned, holds the fields it shadows, and
// lies within the slot.
const _: () = assert!(SHADOW_HEAD.is_multiple_of(4) && SHADOW_TAIL.is_multiple_of(4));
const _: () = assert!(core::mem::offset_of!(Storage, generation) == SHADOW_HEAD + 4);
// Shadowed 16-bit handles sit within one word each.
const _: () = assert!((core::mem::offset_of!(Storage, id_key_id) - SHADOW_TAIL).is_multiple_of(2));
const _: () =
    assert!(core::mem::offset_of!(Storage, res_mask) + RES_MASK_LEN == SHADOW_HEAD + SHADOW_RUN);
const _: () = assert!(core::mem::offset_of!(Storage, sd_mk_key_id) + 2 <= SHADOW_TAIL + SHADOW_RUN);
const _: () = assert!(core::mem::offset_of!(Storage, valid_flags) < SHADOW_TAIL + SHADOW_RUN);
const _: () = assert!(core::mem::offset_of!(Storage, session_meta) + 2 <= SHADOW_TAIL + SHADOW_RUN);
const _: () = assert!(SHADOW_HEAD + SHADOW_RUN <= SHADOW_TAIL);
const _: () = assert!(SHADOW_TAIL + SHADOW_RUN <= STORE_SIZE);
// The session-table run starts word-aligned, before the other two.
const _: () = assert!(SHADOW_SESSION.is_multiple_of(4));
const _: () = assert!(SHADOW_SESSION + 4 * SESSION_WORDS <= SHADOW_HEAD);

// When an update arrives from another firmware family, the SP rebuilds this
// store before the cores start. It writes a reset slot (`version`, every key
// handle absent) and, for each function the host gave resources, `state`,
// `res_mask`, the identity, and the VM launch GUID, at these offsets. Moving
// any of them breaks that contract.
const _: () = assert!(STORE_VERSION == 1);
const _: () = assert!(PART_STORE_T_BASE == 0x000B_B000);
const _: () = assert!(core::mem::offset_of!(Storage, version) == 0);
const _: () = assert!(core::mem::offset_of!(Storage, vm_launch_guid) == 554);
const _: () = assert!(core::mem::offset_of!(Storage, partition_id_valid) == 570);
const _: () = assert!(core::mem::offset_of!(Storage, partition_identifier) == 572);
const _: () = assert!(core::mem::offset_of!(PartitionIdentifier, priv_key) == ID_LEN);
const _: () = assert!(core::mem::offset_of!(Storage, state) == 2444);
const _: () = assert!(core::mem::offset_of!(Storage, res_mask) == 2452);
const _: () = assert!(core::mem::offset_of!(Storage, id_key_id) == 2900);
const _: () = assert!(core::mem::offset_of!(Storage, sd_mk_key_id) == 2900 + 9 * 2);
const _: () = assert!(core::mem::offset_of!(Storage, valid_flags) == 2900 + 10 * 2);
