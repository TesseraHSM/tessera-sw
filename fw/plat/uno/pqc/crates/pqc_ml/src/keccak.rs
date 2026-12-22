// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
// Keccak-f[1600] permutation and SHAKE-128/256 sponge.
//
// On ARM (thumbv7em) targets: uses pqm4 assembly from
// https://github.com/mupq/pqm4 (common/keccakf1600.S), with the permutation
// rescheduled for Cortex-M7 by SLOTHY (see asm/keccakf1600.S).
// On host targets: pure Rust fallback for testing.
use zeroize::Zeroize;

// SHAKE-128 rate = 168 bytes, SHAKE-256 rate = 136 bytes
pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;
// ======== Platform-specific Keccak state ========

/// Keccak state: 200 bytes.
/// On ARM: bit-interleaved [u32; 50], managed by pqm4 assembly.
/// On host: standard [u64; 25], managed by pure Rust.
#[derive(Clone)]
pub struct KeccakState {
    #[cfg(target_arch = "arm")]
    state: [u32; 50],
    #[cfg(not(target_arch = "arm"))]
    state: [u64; 25],
}

// ---- ARM: pqm4 FFI ----

#[cfg(target_arch = "arm")]
extern "C" {
    fn KeccakF1600_StateXORBytes(state: *mut u32, data: *const u8, offset: u32, length: u32);
    fn KeccakF1600_StateExtractBytes(state: *const u32, data: *mut u8, offset: u32, length: u32);
    fn KeccakF1600_StatePermute(state: *mut u32);
}

#[cfg(target_arch = "arm")]
impl KeccakState {
    // A hardware sponge state has no meaningful `Default`; `new` zeroes it
    // explicitly for the callers that want a fresh sponge.
    #[allow(unsafe_code)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        // `KeccakF1600_Initialize` is `bx lr` in this port -- the zeroing was
        // always the array initialiser's, which compiles to a `memset` at
        // four instructions per word. Signing builds about sixty-eight
        // sponges, so the 200 bytes are cleared eight words at a time
        // instead and the no-op call is gone.
        let mut s = core::mem::MaybeUninit::<KeccakState>::uninit();
        // SAFETY: s is word aligned and fast_zero initializes every byte before assume_init.
        unsafe {
            crate::fast_zero(s.as_mut_ptr().cast(), core::mem::size_of::<KeccakState>());
            s.assume_init()
        }
    }

    #[allow(unsafe_code)]
    pub fn xor_bytes(&mut self, data: &[u8], offset: usize) {
        if data.is_empty() {
            return;
        }
        // SAFETY: Assumes callers keep offset + data.len() within the aligned 200-byte state; bounds are unchecked.
        unsafe {
            KeccakF1600_StateXORBytes(
                self.state.as_mut_ptr(),
                data.as_ptr(),
                offset as u32,
                data.len() as u32,
            );
        }
    }

    #[allow(unsafe_code)]
    pub fn extract_bytes(&self, out: &mut [u8], offset: usize) {
        if out.is_empty() {
            return;
        }
        // SAFETY: Assumes callers keep offset + out.len() within the aligned 200-byte state; bounds are unchecked.
        unsafe {
            KeccakF1600_StateExtractBytes(
                self.state.as_ptr(),
                out.as_mut_ptr(),
                offset as u32,
                out.len() as u32,
            );
        }
    }

    #[allow(unsafe_code)]
    pub fn permute(&mut self) {
        // SAFETY: self.state is an initialized, word-aligned 200-byte state exclusively borrowed for permutation.
        unsafe { KeccakF1600_StatePermute(self.state.as_mut_ptr()) };
    }
}

// ---- Host: pure Rust ----

#[cfg(not(target_arch = "arm"))]
impl Default for KeccakState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(target_arch = "arm"))]
impl KeccakState {
    pub fn new() -> Self {
        KeccakState { state: [0u64; 25] }
    }

    pub fn xor_bytes(&mut self, data: &[u8], offset: usize) {
        for i in 0..data.len() {
            let pos = offset + i;
            let lane = pos / 8;
            let byte_in_lane = pos % 8;
            self.state[lane] ^= (data[i] as u64) << (byte_in_lane * 8);
        }
    }

    pub fn extract_bytes(&self, out: &mut [u8], offset: usize) {
        for i in 0..out.len() {
            let pos = offset + i;
            let lane = pos / 8;
            let byte_in_lane = pos % 8;
            out[i] = (self.state[lane] >> (byte_in_lane * 8)) as u8;
        }
    }

    pub fn permute(&mut self) {
        keccakf1600_rust(&mut self.state);
    }
}

#[cfg(not(target_arch = "arm"))]
fn keccakf1600_rust(state: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808A,
        0x8000000080008000,
        0x000000000000808B,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008A,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000A,
        0x000000008000808B,
        0x800000000000008B,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800A,
        0x800000008000000A,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    for round in 0..24 {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = state[x + 5 * y].rotate_left(ROT[x + 5 * y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= RC[round];
    }
}

// ======== SHAKE sponge (platform-independent) ========

pub struct ShakeCtx {
    st: KeccakState,
    rate: usize,
    pos: usize,
}

impl ShakeCtx {
    fn new(rate: usize) -> Self {
        ShakeCtx {
            st: KeccakState::new(),
            rate,
            pos: 0,
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        let mut offset = 0;
        let mut remaining = data.len();

        if self.pos > 0 {
            let space = self.rate - self.pos;
            let take = if remaining < space { remaining } else { space };
            self.st.xor_bytes(&data[offset..offset + take], self.pos);
            self.pos += take;
            offset += take;
            remaining -= take;
            if self.pos == self.rate {
                self.st.permute();
                self.pos = 0;
            }
        }

        while remaining >= self.rate {
            self.st.xor_bytes(&data[offset..offset + self.rate], 0);
            self.st.permute();
            offset += self.rate;
            remaining -= self.rate;
        }

        if remaining > 0 {
            self.st.xor_bytes(&data[offset..offset + remaining], 0);
            self.pos = remaining;
        }
    }

    pub fn finalize(&mut self) {
        self.finalize_with(0x1F);
    }

    /// Finalize with the SHA-3 domain padding (0x06) rather than SHAKE's.
    ///
    /// On a [`shake256_init`] sponge (rate 136) the first 32 squeezed bytes
    /// are then SHA3-256 of the absorbed message.
    pub fn finalize_sha3(&mut self) {
        self.finalize_with(0x06);
    }

    fn finalize_with(&mut self, pad: u8) {
        self.st.xor_bytes(&[pad], self.pos);
        self.st.xor_bytes(&[0x80], self.rate - 1);
        self.st.permute();
        self.pos = 0;
    }

    /// Squeeze `out.len()` bytes, permuting only when the current block is
    /// exhausted **and** more output is still wanted.
    ///
    /// Permuting eagerly after the last extracted block, as the obvious
    /// formulation does, wastes a whole Keccak-f[1600] on every XOF whose
    /// output is a multiple of the rate -- which is every rejection sampler
    /// here, and one permutation in six for ExpandA.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        let mut offset = 0;
        while offset < out.len() {
            if self.pos == self.rate {
                self.st.permute();
                self.pos = 0;
            }
            let avail = self.rate - self.pos;
            let remaining = out.len() - offset;
            let take = if remaining < avail { remaining } else { avail };
            self.st
                .extract_bytes(&mut out[offset..offset + take], self.pos);
            self.pos += take;
            offset += take;
        }
    }

    /// [`squeeze`](Self::squeeze) into words, the output bytes in order: on
    /// a little-endian target each word holds the next four bytes, so a
    /// sampler can pick fields out with shifts rather than byte loads.
    #[allow(unsafe_code)]
    pub fn squeeze_words(&mut self, out: &mut [u32]) {
        // SAFETY: the bytes of an initialised `u32` slice are a valid,
        // initialised `u8` slice four times as long, and nothing else
        // borrows `out` while this one is live.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<u8>(), out.len() * 4)
        };
        self.squeeze(bytes);
    }
}

/// Explicit, non-elidable wipe of the sponge for callers whose input is
/// sensitive. Not run on drop: the ML-DSA/ML-KEM paths build many sponges
/// per operation over values that are not secret on their own.
impl Zeroize for KeccakState {
    fn zeroize(&mut self) {
        self.state.zeroize();
    }
}

impl Zeroize for ShakeCtx {
    fn zeroize(&mut self) {
        self.st.zeroize();
        self.pos.zeroize();
    }
}

pub fn shake128_init() -> ShakeCtx {
    ShakeCtx::new(SHAKE128_RATE)
}
pub fn shake256_init() -> ShakeCtx {
    ShakeCtx::new(SHAKE256_RATE)
}

pub fn shake256(input: &[u8], out: &mut [u8]) {
    let mut ctx = shake256_init();
    ctx.absorb(input);
    ctx.finalize();
    ctx.squeeze(out);
}

pub fn shake128(input: &[u8], out: &mut [u8]) {
    let mut ctx = shake128_init();
    ctx.absorb(input);
    ctx.finalize();
    ctx.squeeze(out);
}

// ======== SHA3-256 / SHA3-512 (FIPS 202, padding 0x06) ========

// SHA3-256 rate = 136 bytes, SHA3-512 rate = 72 bytes
const SHA3_256_RATE: usize = 136;
const SHA3_512_RATE: usize = 72;

/// SHA3 context — identical to SHAKE but with different padding byte.
pub struct Sha3Ctx {
    st: KeccakState,
    rate: usize,
    pos: usize,
}

impl Sha3Ctx {
    fn new(rate: usize) -> Self {
        Sha3Ctx {
            st: KeccakState::new(),
            rate,
            pos: 0,
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        let mut offset = 0;
        let mut remaining = data.len();

        if self.pos > 0 {
            let space = self.rate - self.pos;
            let take = if remaining < space { remaining } else { space };
            self.st.xor_bytes(&data[offset..offset + take], self.pos);
            self.pos += take;
            offset += take;
            remaining -= take;
            if self.pos == self.rate {
                self.st.permute();
                self.pos = 0;
            }
        }

        while remaining >= self.rate {
            self.st.xor_bytes(&data[offset..offset + self.rate], 0);
            self.st.permute();
            offset += self.rate;
            remaining -= self.rate;
        }

        if remaining > 0 {
            self.st.xor_bytes(&data[offset..offset + remaining], 0);
            self.pos = remaining;
        }
    }

    /// Finalize with SHA3 padding (0x06) instead of SHAKE (0x1F).
    pub fn finalize(&mut self, out: &mut [u8]) {
        self.st.xor_bytes(&[0x06], self.pos);
        self.st.xor_bytes(&[0x80], self.rate - 1);
        self.st.permute();
        self.st.extract_bytes(out, 0);
    }
}

/// SHA3-256: absorb input, produce 32-byte hash.
pub fn sha3_256(input: &[u8], out: &mut [u8; 32]) {
    let mut ctx = Sha3Ctx::new(SHA3_256_RATE);
    ctx.absorb(input);
    ctx.finalize(out);
}

/// SHA3-512: absorb input, produce 64-byte hash.
pub fn sha3_512(input: &[u8], out: &mut [u8; 64]) {
    let mut ctx = Sha3Ctx::new(SHA3_512_RATE);
    ctx.absorb(input);
    ctx.finalize(out);
}

/// SHA3-256 incremental context.
pub fn sha3_256_init() -> Sha3Ctx {
    Sha3Ctx::new(SHA3_256_RATE)
}
/// SHA3-512 incremental context.
pub fn sha3_512_init() -> Sha3Ctx {
    Sha3Ctx::new(SHA3_512_RATE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 202 SHA3-256 of "abc".
    const SHA3_256_ABC: [u8; 32] = [
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90,
        0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43,
        0x15, 0x32,
    ];

    /// A SHAKE256 sponge finalized with the SHA-3 padding is SHA3-256, for
    /// messages shorter than, equal to and longer than the 136-byte rate.
    #[test]
    fn shake256_finalize_sha3_is_sha3_256() {
        let mut out = [0u8; 32];
        let mut ctx = shake256_init();
        ctx.absorb(b"abc");
        ctx.finalize_sha3();
        ctx.squeeze(&mut out);
        assert_eq!(out, SHA3_256_ABC);

        let msg: [u8; 300] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        for len in [0, 135, 136, 137, 288, 300] {
            let mut expected = [0u8; 32];
            sha3_256(&msg[..len], &mut expected);
            let mut ctx = shake256_init();
            ctx.absorb(&msg[..len]);
            ctx.finalize_sha3();
            ctx.squeeze(&mut out);
            assert_eq!(out, expected, "len {len}");
        }
    }
}
