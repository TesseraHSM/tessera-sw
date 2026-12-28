// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//! Off-core storage for the part of the ML-DSA matrix that does not fit in
//! dTCM.
//!
//! Signing expands `A` once per attempt. A core's 32 KB dTCM holds the
//! accumulators plus whatever is left over, packed three bytes to a
//! coefficient: for ML-DSA-44 that is the whole 16-element matrix, but for
//! ML-DSA-87 it is 16 of 56 -- so the other 40 would be derived again on
//! every retry, at about 43 K cycles each.
//!
//! GSRAM is slower than dTCM but far cheaper than re-deriving: a burst read
//! of one polynomial costs about 9 K cycles against 43 K for the five
//! Keccak permutations `ExpandA` needs. Reads use a four-word `ldm` because
//! that is where the cost is; single-word loads measured 121.6 cycles per
//! word against 35.4 for the burst.
//!
//! Configured by the platform at boot rather than passed through the
//! signing API, so the host build -- and the bit-exactness harness that
//! runs on it -- is unaffected.

use crate::DSA_N;

/// Matrix elements one signature can spill.
///
/// ML-DSA-87 is the worst case: a 56-element matrix with 16 of them held in
/// dTCM. No parameter set spills more.
pub const MATRIX_SLOTS: usize = 40;

/// Key-derived transforms one signature can spill: `s1` (l of them) plus
/// `s2` and `t0` (k each). ML-DSA-87's 7 + 8 + 8 is the worst case.
pub const KEY_SLOTS: usize = 23;

/// Words in a matrix slot. Matrix elements are stored three bytes to a
/// coefficient, so they need a quarter less room than a raw polynomial.
const MATRIX_WORDS: usize = PACKED_WORDS;

/// Words in a key-transform slot. Those are NTT outputs, whose range is not
/// bounded by 2^24, so they are stored unpacked.
const KEY_WORDS: usize = DSA_N;

/// Words the matrix region takes. The key region follows it.
const MATRIX_REGION_WORDS: usize = MATRIX_SLOTS * MATRIX_WORDS;

static mut BASE: *mut i32 = core::ptr::null_mut();

/// Key-transform slots the region has room for above the matrix region, up
/// to [`KEY_SLOTS`].
static mut KEY_CAP: usize = 0;

/// Hand the signer a region to spill into.
///
/// A region smaller than the matrix region is refused outright rather than
/// half-used: the signer already falls back to re-deriving whatever it
/// cannot spill, so losing the region costs speed and nothing else. Key
/// transforms take as many slots as fit above the matrix region, up to
/// [`KEY_SLOTS`], and the signer transforms the rest again each attempt.
///
/// # Safety
/// `base` must be valid for `words` `i32` writes, word aligned, and
/// reserved for this core alone for the lifetime of the program.
/// Call once at boot, before any spill slots are accessed.
#[allow(unsafe_code)]
pub unsafe fn init(base: *mut i32, words: usize) {
    // SAFETY: The caller initializes these core-local statics once before any spill access.
    unsafe {
        if words >= MATRIX_REGION_WORDS {
            BASE = base;
            KEY_CAP = ((words - MATRIX_REGION_WORDS) / KEY_WORDS).min(KEY_SLOTS);
        } else {
            BASE = core::ptr::null_mut();
            KEY_CAP = 0;
        }
    }
}

/// Address of matrix slot `i`, if it exists.
#[allow(unsafe_code)]
#[inline(always)]
pub(crate) fn matrix_slot(i: usize) -> Option<*mut i32> {
    // SAFETY: written once at boot before any signing request is serviced,
    // and read-only thereafter.
    unsafe {
        if BASE.is_null() || i >= MATRIX_SLOTS {
            None
        } else {
            Some(BASE.add(i * MATRIX_WORDS))
        }
    }
}

/// Address of key-transform slot `j`, if it exists.
///
/// The key region starts above the whole matrix region rather than after
/// however much this parameter set happened to spill, so its base is the
/// same for every variant and the caller does not have to track one.
#[allow(unsafe_code)]
#[inline(always)]
pub(crate) fn key_slot(j: usize) -> Option<*mut i32> {
    // SAFETY: as `matrix_slot`.
    unsafe {
        if BASE.is_null() || j >= KEY_CAP {
            None
        } else {
            Some(BASE.add(MATRIX_REGION_WORDS + j * KEY_WORDS))
        }
    }
}

/// Copy a polynomial out to a spill slot.
///
/// # Safety
/// `dst` must come from [`key_slot`] and not overlap `src`.
#[allow(unsafe_code)]
pub(crate) unsafe fn store(dst: *mut i32, src: &[i32; DSA_N]) {
    // SAFETY: The key slot and source hold DSA_N aligned, non-overlapping words.
    unsafe { burst(dst, src.as_ptr(), DSA_N) };
}

/// Read a polynomial back from a spill slot.
///
/// # Safety
/// `src` must come from [`key_slot`], be initialized, and not overlap `dst`.
#[allow(unsafe_code)]
pub(crate) unsafe fn load(dst: &mut [i32; DSA_N], src: *const i32) {
    // SAFETY: The initialized key slot and destination hold DSA_N aligned, non-overlapping words.
    unsafe { burst(dst.as_mut_ptr(), src, DSA_N) };
}

/// Words a matrix element occupies when packed three bytes to a
/// coefficient.
pub(crate) const PACKED_WORDS: usize = DSA_N * 3 / 4;

/// Copy a matrix element out to a spill slot, three bytes to a coefficient.
///
/// `ExpandA` samples uniformly from `[0, q)` and `q < 2^23`, so a matrix
/// coefficient always fits in 24 bits and the top byte of the `i32` it is
/// held in is dead weight. GSRAM costs about `87 + 13.6n` cycles for an
/// `n`-word transaction and transactions do not overlap -- two four-word
/// streams measured 1.33x the cost of one eight-word one -- so the only
/// way left to make a spilled element cheaper is to move fewer words.
/// Packing takes the 256 words to 192, which is 32 transactions down to 24.
///
/// Packed a chunk at a time: 32 coefficients make exactly 24 words, which
/// is three whole transactions, so this needs 96 bytes of scratch rather
/// than a second polynomial. These cores already run at 95% of their stack.
///
/// # Safety
/// `dst` must come from [`matrix_slot`], and every element of `src` must be in
/// `[0, 2^24)`.
#[allow(unsafe_code)]
pub(crate) unsafe fn store_packed(dst: *mut i32, src: &[i32; DSA_N]) {
    const COEFFS: usize = 32;
    const WORDS: usize = COEFFS * 3 / 4;
    let mut chunk = [0i32; WORDS];
    for c in 0..DSA_N / COEFFS {
        for g in 0..COEFFS / 4 {
            let i = c * COEFFS + 4 * g;
            chunk[3 * g..3 * g + 3].copy_from_slice(&pack4(&src[i..i + 4]));
        }
        // SAFETY: Each aligned 24-word chunk fits within the matrix slot and cannot overlap the stack buffer.
        unsafe { burst(dst.add(c * WORDS), chunk.as_ptr(), WORDS) };
    }
}

/// Four 24-bit coefficients as three little-endian words: the layout of
/// a spilled matrix element, and of one kept in dTCM.
#[inline(always)]
fn pack4(v: &[i32]) -> [i32; 3] {
    let (a, b, e, d) = (v[0] as u32, v[1] as u32, v[2] as u32, v[3] as u32);
    [
        (a | (b << 24)) as i32,
        ((b >> 8) | (e << 16)) as i32,
        ((e >> 16) | (d << 8)) as i32,
    ]
}

/// Pack a matrix element into dTCM, in the spill's three-bytes-a-
/// coefficient layout, for [`crate::dsa::ntt::poly_pointwise_acc_montgomery_packed`].
///
/// Every element of `src` must be in `[0, 2^24)`.
///
/// # Panics
/// If `dst` holds fewer than [`PACKED_WORDS`] words.
pub(crate) fn pack(dst: &mut [i32], src: &[i32; DSA_N]) {
    for (w, v) in dst[..PACKED_WORDS]
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<4>().0)
    {
        *w = pack4(v);
    }
}

/// Read a packed matrix element back without expanding it, for
/// [`crate::dsa::ntt::poly_pointwise_acc_montgomery_packed`].
///
/// # Safety
/// `src` must come from [`matrix_slot`] and must have been written by
/// [`store_packed`]; `dst` must hold at least [`PACKED_WORDS`] words and not overlap `src`.
#[allow(unsafe_code)]
pub(crate) unsafe fn load_packed_words(dst: &mut [i32], src: *const i32) {
    // SAFETY: The initialized matrix slot and destination hold PACKED_WORDS aligned, non-overlapping words.
    unsafe { burst(dst[..PACKED_WORDS].as_mut_ptr(), src, PACKED_WORDS) };
}

/// Move `words` words, eight at a time.
///
/// # Safety
/// Both pointers must be valid for `words` words, word aligned, and non-overlapping;
/// `src` must be initialized and `words` must be a positive multiple of eight.
#[allow(unsafe_code)]
#[inline(always)]
pub(crate) unsafe fn burst(dst: *mut i32, src: *const i32, words: usize) {
    // Eight words per transaction rather than four. GSRAM costs 121.6
    // cycles for a single-word load and 35.4 per word in a four-word
    // burst, so most of it is per-transaction overhead -- which a wider
    // burst amortises further.
    #[cfg(target_arch = "arm")]
    // SAFETY: The caller supplies aligned, valid regions and a positive eight-word burst count.
    unsafe {
        core::arch::asm!(
            "2:",
            "ldmia {s}!, {{r0, r1, r2, r3, r4, r5, r8, r9}}",
            "stmia {d}!, {{r0, r1, r2, r3, r4, r5, r8, r9}}",
            "subs  {n}, {n}, #1",
            "bne   2b",
            s = inout(reg) src => _,
            d = inout(reg) dst => _,
            n = inout(reg) words / 8 => _,
            out("r0") _, out("r1") _, out("r2") _, out("r3") _,
            out("r4") _, out("r5") _, out("r8") _, out("r9") _,
            options(nostack),
        )
    };

    #[cfg(not(target_arch = "arm"))]
    // SAFETY: The caller supplies initialized source words and valid, aligned, non-overlapping regions.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, words)
    };
}
