//! First-order Boolean-masked v0.6 construction (feature `masking`, implies `ultra`).
//!
//! This module is the code-level realisation of audit item **2.3a** (first-order
//! masking). It computes the exact v0.6 wire format — `k_in`/`k_out`/`enc_seed`
//! derivation, the inner and outer keyed-BLAKE3 tag, `enc_key`/`enc_nonce` KDF and
//! the ChaCha20 payload — on **two-share Boolean masks** `s = [a, b]` with
//! `value = a ^ b`, so derived secrets are never assembled into a single unmasked
//! word inside the engine.
//!
//! # What is masked, and what is deliberately not
//!
//! * Masked end-to-end (`[Share]` words, `value = a ^ b`): the master key words as
//!   they enter BLAKE3, `k_in`, `k_out`, `enc_seed`, every BLAKE3 chaining value
//!   and state word, `inner`, the 65-byte `tag` while deriving `enc_key`/`enc_nonce`,
//!   `enc_key`/`enc_nonce`, and the ChaCha20 state and keystream words.
//! * Unmasked only at the boundary:
//!   - the caller's input `key` bytes are read once to produce masked words (the
//!     caller already holds `key` in memory — masking cannot hide bytes the API
//!     itself receives unmasked);
//!   - nonce words, domain constants, length fields, flags and block counters are
//!     public and enter as `[v, 0]`;
//!   - on **encrypt**, `tag` and `ciphertext` are public return values, so they are
//!     unmasked into the return buffers;
//!   - on **decrypt**, keystream words are XORed share-by-share into the candidate
//!     plaintext buffer (no complete keystream byte is formed first; the candidate
//!     plaintext buffer itself is unmasked, because it is what `Plaintext` returns
//!     on acceptance, and it is wiped on failure). Before hashing the candidate
//!     plaintext for tag recomputation, its bytes are freshly re-shared into masked
//!     block words, so the inner tag's compression state never sees an unmasked
//!     message word. `enc_nonce` is secret derived material and stays masked into
//!     the ChaCha20 state. The computed tag is compared against the received tag
//!     through two share accumulators that never assemble the computed tag; only
//!     the 1-bit accept/reject outcome is decided.
//!
//! # Masked primitives
//!
//! * Non-linear AND: chained **ISW** (Ishai–Sahai–Wagner) with one fresh random
//!   32-bit mask `r` per word (`mand`). `r` and both output shares pass through
//!   `core::hint::black_box` so LLVM's `instcombine` cannot re-associate and cancel
//!   `r` out of the cross terms. `madd` refreshes both input shares first so
//!   upstream share masks are decorrelated before the prefix network.
//! * Non-linear addition: masked 32-bit wrapping addition via a Kogge–Stone
//!   parallel prefix (`madd`), using eleven `mand` calls. No secret value indexes
//!   memory, shifts by a secret amount or branches; all shifts and loop trip
//!   counts are compile-time constants.
//! * Rotation, XOR and shifts are applied share-wise (linear in Boolean sharing).
//!
//! # Fresh randomness and fail-closed behaviour
//!
//! Every `mand` consumes fresh words from a per-operation `MaskPrg`
//! (`xoshiro128**` with a 1024-word output pool). Each operation seeds that PRG
//! from 32 bytes of operating-system entropy (`crate::random::fill`, `getrandom`).
//! Per-mask syscalls are impossible (a single BLAKE3 compression needs thousands
//! of fresh words), so the PRG sits between OS entropy and the masks — **the PRG
//! itself executes unmasked on its per-operation seed**. If OS entropy is
//! unavailable, [`Error::RandomnessFailed`] is returned **before any key material
//! is derived** and there is no fallback to unmasked arithmetic. PRG state and its
//! pool are wiped on drop with volatile stores.
//!
//! # What this feature does NOT do (read before relying on it)
//!
//! * **It is opt-in at the call site, never automatic.** The crate-root
//!   [`crate::encrypt`]/[`crate::decrypt`] and `v06::*` keep running the ordinary
//!   (unmasked) v0.6 engine even when `masking` is compiled in. Callers who want
//!   masked arithmetic must call `masking::encrypt` / `masking::decrypt` (or run
//!   the release bundle built with `ultra,masking`, whose `xsiv_stdin` CLI calls
//!   this module). That also keeps `--all-features` builds usable at normal speed.
//! * **The unmasked `ultra` witness is deliberately not run on this path.** Running
//!   an unmasked evaluation of the same secret key in the same process would leak
//!   through that unmasked evaluation and undo the masking. Fault checks here are
//!   instead **second masked evaluations with fresh randomness**: `encrypt` and
//!   `decrypt` compute the tag twice under independent masks and require both to
//!   agree with each other and with the received tag through `hardened`'s two-gate
//!   `accept_or_reject` decision. Note the documented limitation: two masked runs
//!   share the specification, so this catches transient/data-path faults, not a
//!   persistent algorithmic bug (which tests catch).
//! * **First-order only.** Two or more simultaneous probes (higher-order attacks),
//!   horizontal / repeated-measurement averaging over many blocks of the same key,
//!   glitches on real hardware, and leakage at the API boundary are not defended
//!   against by a first-order mask.
//! * **Not hardware-validated.** No TVLA (Test Vector Leakage Assessment) or
//!   ISO 17825 evaluation has been run on a power/EM bench for this code, and it
//!   has not been formally verified in a compiler-verified masking framework.
//!   `black_box` blocks algebraic re-association; it is not a proof that a given
//!   compiler on a given target keeps every share in separate registers without
//!   spills or instruction reordering. Treat this as a software mitigation whose
//!   real-device leakage must still be measured on the target hardware.
//! * **Performance.** Masked 32-bit addition replaces a single `add` with dozens
//!   of bitwise ops plus fresh random words: measured overhead on an x86_64 desktop
//!   is on the order of **100–300x** for bulk hashing/encryption. Do not enable it
//!   for high-throughput paths without measuring your own target.

use alloc::vec::Vec;
use core::cmp::min;
use subtle::ConstantTimeEq;

use crate::{
    alloc_zeroed, check_lengths, Error, Plaintext, DOM_ENC, DOM_PRE, DOM_TAG, NONCE_LEN, TAG_LEN,
};

const DOM_KIN: [u8; 8] = *b"XSIV-KIN";
const DOM_KOUT: [u8; 8] = *b"XSIV-KOU";
const DOM_SEED: [u8; 8] = *b"XSIV-SED";

// BLAKE3 flags (identical to the specification; duplicated so the masked engine
// never calls into `blake3`'s unmasked compression path).
const B3_CHUNK_START: u32 = 1;
const B3_CHUNK_END: u32 = 2;
const B3_PARENT: u32 = 4;
const B3_ROOT: u32 = 8;
const B3_KEYED_HASH: u32 = 16;
const B3_BLOCK_LEN: usize = 64;
const B3_CHUNK_LEN: usize = 1024;
const B3_MAX_DEPTH: usize = 54;

const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const B3_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

// ── Two-share Boolean masking primitives ─────────────────────────────

/// A 32-bit value `v` shared as `s = [s[0], s[1]]` with `s[0] ^ s[1] == v`.
///
/// Using `[u32; 2]` (rather than a struct) lets arrays of shares be wiped directly
/// through `crate::zeroize_array` (whose `ZeroizePlain` marker covers nested `u32`
/// arrays), overwriting both shares with volatile stores.
type Share = [u32; 2];

/// Public value (not secret): `[v, 0]` reconstructs to `v` without randomness.
#[inline(always)]
fn public_share(v: u32) -> Share {
    [v, 0]
}

/// Linear XOR on shares. Share-wise XOR preserves `a ^ b` exactly.
#[inline(always)]
fn sx(x: Share, y: Share) -> Share {
    [x[0] ^ y[0], x[1] ^ y[1]]
}

/// Share-wise left rotation by a public constant.
#[inline(always)]
fn srotl(x: Share, n: u32) -> Share {
    [x[0].rotate_left(n), x[1].rotate_left(n)]
}

/// Share-wise left shift by a compile-time constant (`n < 32`).
#[inline(always)]
fn sshl(x: Share, n: u32) -> Share {
    [x[0] << n, x[1] << n]
}

/// Share a `u32` with a fresh random mask from `rng`.
#[inline(always)]
fn share_u32(v: u32, rng: &mut MaskPrg) -> Share {
    let m = rng.next_u32();
    [core::hint::black_box(v ^ m), core::hint::black_box(m)]
}

/// Re-randomise both shares of `x` with a fresh mask (reconstructs to `x`).
#[inline(always)]
fn refresh(x: Share, rng: &mut MaskPrg) -> Share {
    let m = rng.next_u32();
    [
        core::hint::black_box(x[0] ^ m),
        core::hint::black_box(x[1] ^ m),
    ]
}

/// Masked 32-bit AND (chained ISW, threshold 1):
/// `(x[0] ^ x[1]) & (y[0] ^ y[1]) == za ^ zb`.
///
/// `r` and both output shares are wrapped in `black_box` so the optimizer cannot
/// merge `r` across two evaluations or factor XORs into bare cross terms.
#[inline(always)]
fn mand(x: Share, y: Share, rng: &mut MaskPrg) -> Share {
    let r = core::hint::black_box(rng.next_u32());
    let za = core::hint::black_box((x[0] & y[0]) ^ r);
    let u1 = r ^ (x[0] & y[1]);
    let u2 = u1 ^ (x[1] & y[0]);
    let zb = core::hint::black_box((x[1] & y[1]) ^ u2);
    [za, zb]
}

/// Masked 32-bit wrapping addition via a Kogge–Stone parallel prefix adder.
///
/// Logic (over Boolean shares):
/// `p0 = x ^ y`, `g = x & y`; for shifts `1, 2, 4, 8, 16`:
/// `g = g ^ (p & (g << d))`, `p = p & (p << d)`; result `= p0 ^ (g << 1)`.
#[inline(always)]
fn madd(x: Share, y: Share, rng: &mut MaskPrg) -> Share {
    let x = refresh(x, rng);
    let y = refresh(y, rng);
    let p0 = sx(x, y);
    let mut p = p0;
    let mut g = mand(x, y, rng);
    for d in [1u32, 2, 4, 8, 16] {
        let gp = sshl(g, d);
        let pp = sshl(p, d);
        let t = mand(p, gp, rng);
        g = sx(g, t);
        p = mand(p, pp, rng);
    }
    sx(p0, sshl(g, 1))
}

/// Unmask a share. Called **only** inside `tag_words_to_bytes` (where the tag
/// becomes public), never on a derived key, nonce, chaining value or state word.
#[inline(always)]
fn reveal(s: Share) -> u32 {
    s[0] ^ s[1]
}

/// Constant-time equality between `TAG_LEN` bytes of masked words (`17` words,
/// the last holding byte 64) and a public 65-byte slice, without assembling the
/// computed tag into a single array.
///
/// Comparison is per byte and combined with `&` on `subtle::Choice` (an AND over
/// per-byte equality booleans). It is deliberately **not** an XOR fold of the
/// whole tag into one accumulator: an XOR fold lets a difference `d` at byte `i`
/// cancel an equal difference `d` at byte `j` (`d ^ d == 0`), which would accept a
/// forged tag whenever the attacker applies an equal XOR mask to an even number
/// of positions. Two share accumulators are never XORed against each other before
/// equality is tested either, because a mask bit `1` in share `b` at the same
/// position as a difference bit `1` in share `a` would likewise cancel.
fn ct_eq_masked_tag(tag_words: &[Share; 17], public: &[u8; TAG_LEN]) -> subtle::Choice {
    // Identity element of `Choice` AND is `true` (produced via `ct_eq` of equal
    // constants so no `Choice::from` call site exists).
    let mut all_equal = 0u8.ct_eq(&0u8);
    for (byte_idx, &p) in public.iter().enumerate() {
        let w = tag_words[byte_idx >> 2];
        let shift = ((byte_idx & 3) << 3) as u32;
        // Per-byte partial difference: only bit positions of byte `byte_idx`
        // participate, then `b_a.ct_eq(&b_b)` OR-reduces only those 8 bits.
        let b_a = ((w[0] >> shift) as u8) ^ p;
        let b_b = (w[1] >> shift) as u8;
        all_equal &= b_a.ct_eq(&b_b);
    }
    all_equal
}

/// Second, independently-shaped per-byte comparison (8-byte chunk OR reduction
/// of partial differences rather than `subtle`'s byte loop, still `&`-combined
/// across bytes so no cross-byte cancellation is possible).
#[inline(never)]
fn ct_eq_masked_tag_independent(tag_words: &[Share; 17], tag: &[u8; TAG_LEN]) -> subtle::Choice {
    let mut acc = 0u64;
    for byte_idx in 0..TAG_LEN {
        let w = tag_words[byte_idx >> 2];
        let shift = ((byte_idx & 3) << 3) as u32;
        let d = (((w[0] >> shift) as u8) ^ tag[byte_idx]) ^ ((w[1] >> shift) as u8);
        acc |= d as u64;
    }
    // `acc` is an OR reduction (monotone, never cancelling two nonzero terms).
    // For the independent shape, compare its two 32-bit halves via separate
    // rotate-and-mask folds (no `==`).
    let hi = (acc >> 32) as u32;
    let lo = acc as u32;
    // OR-reduce all bytes into 8-bit lanes is already monotone (`acc` cannot become
    // zero while any byte difference is nonzero because `acc |= d` preserves every
    // set bit). Compare both halves to zero and AND the results.
    hi.ct_eq(&0u32) & lo.ct_eq(&0u32)
}

/// Compare two masked 17-word tag shares without unmasking either one, using
/// per-byte `ct_eq` AND-combined (same non-cancellation property as above).
fn masked_tags_equal(a: &[Share; 17], b: &[Share; 17]) -> subtle::Choice {
    let mut all_equal = 0u8.ct_eq(&0u8);
    for byte_idx in 0..TAG_LEN {
        let shift = ((byte_idx & 3) << 3) as u32;
        let x = ((a[byte_idx >> 2][0] >> shift) as u8) ^ ((b[byte_idx >> 2][0] >> shift) as u8);
        let y = ((a[byte_idx >> 2][1] >> shift) as u8) ^ ((b[byte_idx >> 2][1] >> shift) as u8);
        all_equal &= x.ct_eq(&y);
    }
    all_equal
}

/// Second, independently-shaped comparison of two masked tags: per-byte
/// differences from the two share lanes are OR-accumulated (monotone, never
/// cancelling two nonzero differences) and reduced with two `ct_eq` calls.
#[inline(never)]
fn masked_tags_equal_independent(a: &[Share; 17], b: &[Share; 17]) -> subtle::Choice {
    let mut acc = 0u32;
    for byte_idx in 0..TAG_LEN {
        let shift = ((byte_idx & 3) << 3) as u32;
        let wa = a[byte_idx >> 2];
        let wb = b[byte_idx >> 2];
        // Per-byte share difference: (wa0 ^ wb0) ^ (wa1 ^ wb1) equals the
        // difference of the underlying plaintext bytes on this byte's lane only.
        let d = ((wa[0] ^ wb[0]) ^ (wa[1] ^ wb[1])) >> shift;
        // OR across bytes is monotone: two nonzero byte differences can never
        // OR together to zero (unlike XOR, which can cancel equal deltas).
        acc |= d & 0xff;
    }
    acc.ct_eq(&0u32) & ((acc | 1).ct_eq(&1u32))
}

// ── Per-operation mask PRG ───────────────────────────────────────────

/// `xoshiro128**` mask generator re-keyed from OS entropy once per evaluation.
///
/// Keeps a 1024-word pool so `next_u32` is an indexed load (public counter, no
/// secret-dependent branch or index). State and pool are wiped on drop.
struct MaskPrg {
    s: [u32; 4],
    pool: [u32; 1024],
    pos: u32,
}

impl MaskPrg {
    /// Seed from the operating system CSPRNG. On entropy failure returns
    /// `Error::RandomnessFailed` (`crate::random::fill` wipes its destination).
    fn from_os() -> Result<Self, Error> {
        let mut seed = [0u8; 32];
        if crate::random::fill(&mut seed).is_err() {
            crate::zeroize_array(&mut seed);
            return Err(Error::RandomnessFailed);
        }
        let mut s = [0u32; 4];
        for (i, slot) in s.iter_mut().enumerate() {
            let off = i << 2;
            let w = u32::from_le_bytes([seed[off], seed[off + 1], seed[off + 2], seed[off + 3]]);
            let off2 = off + 16;
            let w2 =
                u32::from_le_bytes([seed[off2], seed[off2 + 1], seed[off2 + 2], seed[off2 + 3]]);
            *slot = w ^ w.rotate_left(7) ^ w2;
        }
        crate::zeroize_array(&mut seed);
        let mut prg = Self {
            s,
            pool: [0u32; 1024],
            pos: 1024,
        };
        crate::zeroize_array(&mut s);
        prg.refill();
        Ok(prg)
    }

    fn step(&mut self) -> u32 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 9;
        let [mut x0, mut x1, mut x2, mut x3] = self.s;
        x2 ^= x0;
        x3 ^= x1;
        x1 ^= x2;
        x0 ^= x3;
        x2 ^= t;
        x3 = x3.rotate_left(11);
        self.s = [x0, x1, x2, x3];
        result
    }

    fn refill(&mut self) {
        let mut i = 0usize;
        while i < 1024 {
            let a = self.step();
            let b = self.step();
            let c = self.step();
            let d = self.step();
            self.pool[i] = a;
            self.pool[i + 1] = b;
            self.pool[i + 2] = c;
            self.pool[i + 3] = d;
            i += 4;
        }
        self.pos = 0;
    }

    #[inline(always)]
    fn next_u32(&mut self) -> u32 {
        if self.pos >= 1024 {
            self.refill();
        }
        let v = self.pool[self.pos as usize];
        self.pos += 1;
        v
    }
}

impl Drop for MaskPrg {
    fn drop(&mut self) {
        crate::zeroize_array(&mut self.s);
        crate::zeroize_array(&mut self.pool);
    }
}

// ── Masked BLAKE3 (keyed mode, streaming input, arbitrary XOF length) ─

#[inline(always)]
fn b3_g(
    state: &mut [Share; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    m: [Share; 2],
    rng: &mut MaskPrg,
) {
    let [mx, my] = m;
    state[a] = madd(madd(state[a], state[b], rng), mx, rng);
    state[d] = srotl(sx(state[d], state[a]), 16);
    state[c] = madd(state[c], state[d], rng);
    state[b] = srotl(sx(state[b], state[c]), 20);
    state[a] = madd(madd(state[a], state[b], rng), my, rng);
    state[d] = srotl(sx(state[d], state[a]), 24);
    state[c] = madd(state[c], state[d], rng);
    state[b] = srotl(sx(state[b], state[c]), 25);
}

/// One BLAKE3 compression on masked words. Returns all 16 output words.
fn b3_compress(
    cv: &[Share; 8],
    block_words: &[Share; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
    rng: &mut MaskPrg,
) -> [Share; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        public_share(B3_IV[0]),
        public_share(B3_IV[1]),
        public_share(B3_IV[2]),
        public_share(B3_IV[3]),
        public_share(counter as u32),
        public_share((counter >> 32) as u32),
        public_share(block_len),
        public_share(flags),
    ];
    let mut m = *block_words;

    for s in &B3_SCHEDULE {
        b3_g(&mut state, 0, 4, 8, 12, [m[s[0]], m[s[1]]], rng);
        b3_g(&mut state, 1, 5, 9, 13, [m[s[2]], m[s[3]]], rng);
        b3_g(&mut state, 2, 6, 10, 14, [m[s[4]], m[s[5]]], rng);
        b3_g(&mut state, 3, 7, 11, 15, [m[s[6]], m[s[7]]], rng);
        b3_g(&mut state, 0, 5, 10, 15, [m[s[8]], m[s[9]]], rng);
        b3_g(&mut state, 1, 6, 11, 12, [m[s[10]], m[s[11]]], rng);
        b3_g(&mut state, 2, 7, 8, 13, [m[s[12]], m[s[13]]], rng);
        b3_g(&mut state, 3, 4, 9, 14, [m[s[14]], m[s[15]]], rng);
    }

    for i in 0..8 {
        state[i] = sx(state[i], state[i + 8]);
        state[i + 8] = sx(state[i + 8], cv[i]);
    }
    crate::zeroize_array(&mut m);
    state
}

/// Keyed BLAKE3 node output prior to choosing chaining value vs root output.
struct B3Output {
    input_cv: [Share; 8],
    block_words: [Share; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl B3Output {
    fn chaining_value(&self, rng: &mut MaskPrg) -> [Share; 8] {
        let out = b3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
            rng,
        );
        let mut cv = [public_share(0); 8];
        cv.copy_from_slice(&out[..8]);
        cv
    }

    /// Squeeze `out.len()` words of root output.
    fn root_words(&self, out: &mut [Share], rng: &mut MaskPrg) {
        for (counter, chunk) in out.chunks_mut(16).enumerate() {
            let block = b3_compress(
                &self.input_cv,
                &self.block_words,
                counter as u64,
                self.block_len,
                self.flags | B3_ROOT,
                rng,
            );
            for (w, dst) in block.iter().zip(chunk.iter_mut()) {
                *dst = *w;
            }
        }
    }
}

impl Drop for B3Output {
    fn drop(&mut self) {
        crate::zeroize_array(&mut self.input_cv);
        crate::zeroize_array(&mut self.block_words);
    }
}

/// BLAKE3 chunk state buffering message bytes as **masked words** only, so raw
/// message bytes never sit unmasked in a buffer inside this module.
struct B3Chunk {
    cv: [Share; 8],
    block_words: [Share; 16],
    chunk_counter: u64,
    buf_len: usize,
    blocks_compressed: usize,
    flags: u32,
}

impl B3Chunk {
    fn new(key: &[Share; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: *key,
            block_words: [public_share(0); 16],
            chunk_counter,
            buf_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        B3_BLOCK_LEN * self.blocks_compressed + self.buf_len
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            B3_CHUNK_START
        } else {
            0
        }
    }

    fn push_partial_block(&mut self, input: &[u8], rng: &mut MaskPrg) {
        let base = self.buf_len;
        for (i, &byte) in input.iter().enumerate() {
            let pos = base + i;
            let w = pos >> 2;
            let shift = (pos & 3) << 3;
            self.block_words[w] = sx(self.block_words[w], share_u32((byte as u32) << shift, rng));
        }
        self.buf_len = base + input.len();
    }

    fn compress_buffer(&mut self, rng: &mut MaskPrg) {
        let flags = self.flags | self.start_flag();
        let out = b3_compress(
            &self.cv,
            &self.block_words,
            self.chunk_counter,
            B3_BLOCK_LEN as u32,
            flags,
            rng,
        );
        self.cv.copy_from_slice(&out[..8]);
        self.block_words = [public_share(0); 16];
        self.buf_len = 0;
        self.blocks_compressed += 1;
    }

    fn update(&mut self, mut input: &[u8], rng: &mut MaskPrg) {
        while !input.is_empty() {
            if self.buf_len == B3_BLOCK_LEN {
                self.compress_buffer(rng);
            }
            let want = B3_BLOCK_LEN - self.buf_len;
            let take = min(want, input.len());
            self.push_partial_block(&input[..take], rng);
            input = &input[take..];
        }
    }

    fn output(&self) -> B3Output {
        B3Output {
            input_cv: self.cv,
            block_words: self.block_words,
            counter: self.chunk_counter,
            block_len: self.buf_len as u32,
            flags: self.flags | self.start_flag() | B3_CHUNK_END,
        }
    }
}

impl Drop for B3Chunk {
    fn drop(&mut self) {
        crate::zeroize_array(&mut self.cv);
        crate::zeroize_array(&mut self.block_words);
    }
}

fn b3_parent_output(
    left_cv: &[Share; 8],
    right_cv: &[Share; 8],
    key: &[Share; 8],
    flags: u32,
) -> B3Output {
    let mut block_words = [public_share(0); 16];
    block_words[..8].copy_from_slice(left_cv);
    block_words[8..].copy_from_slice(right_cv);
    B3Output {
        input_cv: *key,
        block_words,
        counter: 0,
        block_len: B3_BLOCK_LEN as u32,
        flags: B3_PARENT | flags,
    }
}

fn b3_parent_cv(
    left_cv: &[Share; 8],
    right_cv: &[Share; 8],
    key: &[Share; 8],
    flags: u32,
    rng: &mut MaskPrg,
) -> [Share; 8] {
    let out = b3_parent_output(left_cv, right_cv, key, flags);
    out.chaining_value(rng)
}

/// Masked keyed BLAKE3 hasher (reference tree structure, fixed 54-entry CV stack).
struct MaskedB3 {
    key: [Share; 8],
    chunk: B3Chunk,
    cv_stack: [[Share; 8]; B3_MAX_DEPTH],
    cv_stack_len: usize,
    flags: u32,
}

impl MaskedB3 {
    fn new_keyed(key_words: &[Share; 8]) -> Self {
        Self {
            key: *key_words,
            chunk: B3Chunk::new(key_words, 0, B3_KEYED_HASH),
            cv_stack: [[public_share(0); 8]; B3_MAX_DEPTH],
            cv_stack_len: 0,
            flags: B3_KEYED_HASH,
        }
    }

    fn add_chunk_cv(&mut self, mut new_cv: [Share; 8], mut total_chunks: u64, rng: &mut MaskPrg) {
        while total_chunks & 1 == 0 {
            self.cv_stack_len -= 1;
            let left = self.cv_stack[self.cv_stack_len];
            new_cv = b3_parent_cv(&left, &new_cv, &self.key, self.flags, rng);
            total_chunks >>= 1;
        }
        self.cv_stack[self.cv_stack_len] = new_cv;
        self.cv_stack_len += 1;
    }

    fn update(&mut self, mut input: &[u8], rng: &mut MaskPrg) {
        while !input.is_empty() {
            if self.chunk.len() == B3_CHUNK_LEN {
                let chunk_cv = self.chunk.output().chaining_value(rng);
                let total_chunks = self.chunk.chunk_counter + 1;
                self.add_chunk_cv(chunk_cv, total_chunks, rng);
                self.chunk = B3Chunk::new(&self.key, total_chunks, self.flags);
            }
            let want = B3_CHUNK_LEN - self.chunk.len();
            let take = min(want, input.len());
            self.chunk.update(&input[..take], rng);
            input = &input[take..];
        }
    }

    fn finalize_words(&self, out: &mut [Share], rng: &mut MaskPrg) {
        let mut output = self.chunk.output();
        let mut remaining = self.cv_stack_len;
        while remaining > 0 {
            remaining -= 1;
            let right = output.chaining_value(rng);
            output = b3_parent_output(&self.cv_stack[remaining], &right, &self.key, self.flags);
        }
        output.root_words(out, rng);
    }
}

impl Drop for MaskedB3 {
    fn drop(&mut self) {
        crate::zeroize_array(&mut self.key);
        crate::zeroize_array(&mut self.cv_stack);
    }
}

/// Convert a 32-byte key slice into 8 masked words.
fn key_words_from_bytes(key: &[u8; 32], rng: &mut MaskPrg) -> [Share; 8] {
    let mut kw = [public_share(0); 8];
    for (i, dst) in kw.iter_mut().enumerate() {
        let k = i << 2;
        let w = u32::from_le_bytes([key[k], key[k + 1], key[k + 2], key[k + 3]]);
        *dst = share_u32(w, rng);
    }
    kw
}

/// Keyed BLAKE3 over byte slices (`parts`), returning `out_words.len()` masked words.
fn b3_keyed_parts<const N: usize>(
    key_words: &[Share; 8],
    parts: &[&[u8]],
    rng: &mut MaskPrg,
) -> [Share; N] {
    let mut out_words = [public_share(0); N];
    let mut hasher = MaskedB3::new_keyed(key_words);
    for part in parts {
        hasher.update(part, rng);
    }
    hasher.finalize_words(&mut out_words, rng);
    out_words
}

// ── Masked v0.6 derivations (keyed values never leave Share form) ────

/// v0.6 key schedule: `k_in`, `k_out` and `enc_seed` remain masked words.
fn derive_material_masked(
    key_words: &[Share; 8],
    nonce: &[u8; NONCE_LEN],
    rng: &mut MaskPrg,
) -> ([Share; 8], [Share; 8], [Share; 8]) {
    let mut input = [0u8; 8 + NONCE_LEN];
    input[8..].copy_from_slice(nonce);

    input[0..8].copy_from_slice(&DOM_KIN);
    let k_in: [Share; 8] = b3_keyed_parts(key_words, &[&input], rng);

    input[0..8].copy_from_slice(&DOM_KOUT);
    let k_out: [Share; 8] = b3_keyed_parts(key_words, &[&input], rng);

    input[0..8].copy_from_slice(&DOM_SEED);
    let enc_seed: [Share; 8] = b3_keyed_parts(key_words, &[&input], rng);

    crate::zeroize_array(&mut input);
    (k_in, k_out, enc_seed)
}

/// v0.6 tag as 17 masked words (words 0..15 = bytes 0..64, word 16 = byte 64).
fn compute_tag_masked(
    k_in: &[Share; 8],
    k_out: &[Share; 8],
    enc_seed: &[Share; 8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    msg: &[u8],
    rng: &mut MaskPrg,
) -> [Share; 17] {
    let mut head = [0u8; 8 + NONCE_LEN + 16];
    head[0..8].copy_from_slice(&DOM_PRE);
    head[8..8 + NONCE_LEN].copy_from_slice(nonce);
    head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());

    let mut inner: [Share; 8] = b3_keyed_parts(k_in, &[&head, aad, msg], rng);
    let tag_words = b3_keyed_tag_words(k_out, enc_seed, &inner, rng);

    crate::zeroize_array(&mut head);
    crate::zeroize_array(&mut inner);
    tag_words
}

/// Single-block keyed BLAKE3 (`DOM_TAG || enc_seed[..24] || inner` = 64 bytes),
/// absorbing `enc_seed` and `inner` directly from masked words.
fn b3_keyed_tag_words(
    k_out: &[Share; 8],
    enc_seed: &[Share; 8],
    inner: &[Share; 8],
    rng: &mut MaskPrg,
) -> [Share; 17] {
    let mut block_words = [public_share(0); 16];
    block_words[0] = share_u32(
        u32::from_le_bytes([DOM_TAG[0], DOM_TAG[1], DOM_TAG[2], DOM_TAG[3]]),
        rng,
    );
    block_words[1] = share_u32(
        u32::from_le_bytes([DOM_TAG[4], DOM_TAG[5], DOM_TAG[6], DOM_TAG[7]]),
        rng,
    );
    block_words[2..8].copy_from_slice(&enc_seed[..6]);
    block_words[8..16].copy_from_slice(&inner[..]);

    let flags = B3_KEYED_HASH | B3_CHUNK_START | B3_CHUNK_END | B3_ROOT;
    let out0 = b3_compress(k_out, &block_words, 0, 64, flags, rng);
    let out1 = b3_compress(k_out, &block_words, 1, 64, flags, rng);
    let mut tag_words = [public_share(0); 17];
    tag_words[..16].copy_from_slice(&out0);
    tag_words[16] = [out1[0][0] & 0xff, out1[0][1] & 0xff];

    crate::zeroize_array(&mut block_words);
    tag_words
}

/// Per-message `enc_key` (8 masked words) and `enc_nonce` (3 masked words) from
/// `enc_seed` and the masked 65-byte tag, without unmasking either input.
fn derive_enc_masked(
    enc_seed: &[Share; 8],
    tag_words: &[Share; 17],
    rng: &mut MaskPrg,
) -> ([Share; 8], [Share; 3]) {
    // Input = DOM_ENC (8 bytes) || tag (65 bytes) = 73 bytes -> two blocks in chunk 0.
    let mut bw0 = [public_share(0); 16];
    bw0[0] = share_u32(
        u32::from_le_bytes([DOM_ENC[0], DOM_ENC[1], DOM_ENC[2], DOM_ENC[3]]),
        rng,
    );
    bw0[1] = share_u32(
        u32::from_le_bytes([DOM_ENC[4], DOM_ENC[5], DOM_ENC[6], DOM_ENC[7]]),
        rng,
    );
    bw0[2..16].copy_from_slice(&tag_words[..14]);

    let f_first = B3_KEYED_HASH | B3_CHUNK_START;
    let mut cv1_full = b3_compress(enc_seed, &bw0, 0, 64, f_first, rng);
    let mut cv1 = [public_share(0); 8];
    cv1.copy_from_slice(&cv1_full[..8]);

    // Remaining 9 bytes: tag_words[14], tag_words[15] and byte 64 in tag_words[16].
    let mut bw1 = [public_share(0); 16];
    bw1[0] = tag_words[14];
    bw1[1] = tag_words[15];
    bw1[2] = tag_words[16];
    let f_last = B3_KEYED_HASH | B3_CHUNK_END | B3_ROOT;
    let mut root_block = b3_compress(&cv1, &bw1, 0, 9, f_last, rng);

    let mut enc_key = [public_share(0); 8];
    enc_key.copy_from_slice(&root_block[..8]);
    let mut enc_nonce = [public_share(0); 3];
    enc_nonce.copy_from_slice(&root_block[8..11]);

    crate::zeroize_array(&mut bw0);
    crate::zeroize_array(&mut bw1);
    crate::zeroize_array(&mut cv1_full);
    crate::zeroize_array(&mut cv1);
    crate::zeroize_array(&mut root_block);
    (enc_key, enc_nonce)
}

// ── Masked ChaCha20 ──────────────────────────────────────────────────

#[inline(always)]
fn chacha_qr(s: &mut [Share; 16], a: usize, b: usize, c: usize, d: usize, rng: &mut MaskPrg) {
    s[a] = madd(s[a], s[b], rng);
    s[d] = srotl(sx(s[d], s[a]), 16);
    s[c] = madd(s[c], s[d], rng);
    s[b] = srotl(sx(s[b], s[c]), 12);
    s[a] = madd(s[a], s[b], rng);
    s[d] = srotl(sx(s[d], s[a]), 8);
    s[c] = madd(s[c], s[d], rng);
    s[b] = srotl(sx(s[b], s[c]), 7);
}

/// One ChaCha20 block from masked `key` (8 words), public `counter` and public `nonce`.
fn chacha20_block_masked(
    key: &[Share; 8],
    counter: u32,
    nonce: &[Share; 3],
    rng: &mut MaskPrg,
) -> [Share; 16] {
    let mut s = [
        public_share(0x61707865),
        public_share(0x3320646e),
        public_share(0x79622d32),
        public_share(0x6b206574),
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        public_share(counter),
        nonce[0],
        nonce[1],
        nonce[2],
    ];
    let mut orig = s;

    for _ in 0..10 {
        chacha_qr(&mut s, 0, 4, 8, 12, rng);
        chacha_qr(&mut s, 1, 5, 9, 13, rng);
        chacha_qr(&mut s, 2, 6, 10, 14, rng);
        chacha_qr(&mut s, 3, 7, 11, 15, rng);
        chacha_qr(&mut s, 0, 5, 10, 15, rng);
        chacha_qr(&mut s, 1, 6, 11, 12, rng);
        chacha_qr(&mut s, 2, 7, 8, 13, rng);
        chacha_qr(&mut s, 3, 4, 9, 14, rng);
    }

    for i in 0..16 {
        s[i] = madd(s[i], orig[i], rng);
    }
    crate::zeroize_array(&mut orig);
    s
}

fn apply_keystream_masked(
    enc_key: &[Share; 8],
    enc_nonce: &[Share; 3],
    input: &[u8],
    out: &mut [u8],
    rng: &mut MaskPrg,
) {
    // `enc_nonce` is secret derived material (it is never sent on the wire), so
    // it enters the ChaCha20 state as `Share` words and is never unmasked.
    let nonce = *enc_nonce;
    let mut ctr = 0u32;
    for (off, chunk) in input.chunks(64).enumerate() {
        let ks = chacha20_block_masked(enc_key, ctr, &nonce, rng);
        let out_chunk = &mut out[off * 64..off * 64 + chunk.len()];
        for (j, (dst, &b)) in out_chunk.iter_mut().zip(chunk.iter()).enumerate() {
            let w = ks[j >> 2];
            let shift = (j & 3) << 3;
            *dst = (b ^ ((w[0] >> shift) as u8)) ^ ((w[1] >> shift) as u8);
        }
        ctr = ctr.wrapping_add(1);
    }
}

fn apply_keystream_in_place_masked(
    enc_key: &[Share; 8],
    enc_nonce: &[Share; 3],
    buffer: &mut [u8],
    rng: &mut MaskPrg,
) {
    let nonce = *enc_nonce;
    let mut ctr = 0u32;
    for chunk in buffer.chunks_mut(64) {
        let ks = chacha20_block_masked(enc_key, ctr, &nonce, rng);
        for (j, byte) in chunk.iter_mut().enumerate() {
            let w = ks[j >> 2];
            let shift = (j & 3) << 3;
            *byte ^= ((w[0] >> shift) as u8) ^ ((w[1] >> shift) as u8);
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Unmask the 65-byte tag into bytes (called only where the tag becomes public).
fn tag_words_to_bytes(tag_words: &[Share; 17]) -> [u8; TAG_LEN] {
    let mut tag = [0u8; TAG_LEN];
    for i in 0..16 {
        let w = reveal(tag_words[i]).to_le_bytes();
        tag[(i << 2)..((i << 2) + 4)].copy_from_slice(&w);
    }
    tag[TAG_LEN - 1] = reveal(tag_words[16]) as u8;
    tag
}

// ── Public entry points (v0.6 wire format, masked engine) ───────────

/// Encrypt under v0.6 using first-order Boolean-masked primitives.
///
/// Returns wire-identical `(ciphertext, tag)` to `v06::encrypt` for the same
/// inputs. The tag is derived twice under independent masks and must agree
/// before the ciphertext is returned. See the module documentation for the
/// threat model, performance cost and limitations.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] if an input exceeds
/// `crate::MAX_MSG_SIZE`, [`Error::AllocationFailed`] if a buffer cannot be
/// allocated, [`Error::RandomnessFailed`] if the OS CSPRNG fails, or
/// [`Error::AuthenticationFailed`] if the two masked tag evaluations disagree.
#[must_use = "the returned ciphertext and tag must be handled"]
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), Error> {
    check_lengths(plaintext.len(), aad.len())?;
    let mut ciphertext = alloc_zeroed(plaintext.len())?;
    let mut rng = MaskPrg::from_os()?;

    let mut key_words = key_words_from_bytes(key, &mut rng);
    let (mut k_in, mut k_out, mut enc_seed) = derive_material_masked(&key_words, nonce, &mut rng);
    crate::zeroize_array(&mut key_words);
    let mut tag_words =
        compute_tag_masked(&k_in, &k_out, &enc_seed, nonce, aad, plaintext, &mut rng);
    let (mut enc_key, mut enc_nonce) = derive_enc_masked(&enc_seed, &tag_words, &mut rng);
    apply_keystream_masked(&enc_key, &enc_nonce, plaintext, &mut ciphertext, &mut rng);
    let tag = tag_words_to_bytes(&tag_words);

    // SAFETY: `k_in` is a live, initialised, aligned local of `Copy` words; nothing
    // writes through the pointer and the read is volatile so the second masked
    // tag evaluation cannot be folded into the first.
    let mut k_in_copy = unsafe { core::ptr::read_volatile(&k_in) };
    let mut recomputed_tag = compute_tag_masked(
        &k_in_copy, &k_out, &enc_seed, nonce, aad, plaintext, &mut rng,
    );
    crate::zeroize_array(&mut k_in_copy);

    let first = masked_tags_equal(&tag_words, &recomputed_tag);
    let second = masked_tags_equal_independent(&tag_words, &recomputed_tag);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut tag_words);
    crate::zeroize_array(&mut recomputed_tag);
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    crate::accept_or_reject(first, second, &mut decision0, &mut decision1);

    if decision0.is_err() {
        crate::zeroize_slice(&mut ciphertext);
        crate::scrub_stack();
        return Err(Error::AuthenticationFailed);
    }
    if decision1.is_err() {
        crate::zeroize_slice(&mut ciphertext);
        crate::scrub_stack();
        return Err(Error::AuthenticationFailed);
    }
    Ok((ciphertext, tag))
}

/// In-place detached encryption with masked primitives; `buffer` holds ciphertext
/// on success. It is wiped if input-length validation or OS entropy acquisition
/// fails before ciphertext is produced.
///
/// # Errors
///
/// Same as [`encrypt`].
#[must_use = "the returned tag must be handled"]
pub fn encrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    if let Err(e) = check_lengths(buffer.len(), aad.len()) {
        crate::zeroize_slice(buffer);
        return Err(e);
    }
    let mut rng = match MaskPrg::from_os() {
        Ok(r) => r,
        Err(e) => {
            crate::zeroize_slice(buffer);
            return Err(e);
        }
    };

    let mut key_words = key_words_from_bytes(key, &mut rng);
    let (mut k_in, mut k_out, mut enc_seed) = derive_material_masked(&key_words, nonce, &mut rng);
    crate::zeroize_array(&mut key_words);
    let mut tag_words = compute_tag_masked(&k_in, &k_out, &enc_seed, nonce, aad, buffer, &mut rng);
    let (mut enc_key, mut enc_nonce) = derive_enc_masked(&enc_seed, &tag_words, &mut rng);
    apply_keystream_in_place_masked(&enc_key, &enc_nonce, buffer, &mut rng);
    let tag = tag_words_to_bytes(&tag_words);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut tag_words);
    crate::scrub_stack();
    Ok(tag)
}

/// Decrypt and verify a v0.6 tag using masked primitives.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] / [`Error::AllocationFailed`] /
/// [`Error::RandomnessFailed`] before any plaintext is released, or
/// [`Error::AuthenticationFailed`] if tag verification fails (candidate plaintext
/// is wiped on failure).
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Plaintext, Error> {
    check_lengths(ciphertext.len(), aad.len())?;
    let mut plaintext = alloc_zeroed(ciphertext.len())?;
    let mut rng = MaskPrg::from_os()?;

    let mut key_words = key_words_from_bytes(key, &mut rng);
    let (mut k_in, mut k_out, mut enc_seed) = derive_material_masked(&key_words, nonce, &mut rng);
    crate::zeroize_array(&mut key_words);

    let mut tag_in_a = tag_words_from_bytes(tag, &mut rng);
    let (mut enc_key, mut enc_nonce) = derive_enc_masked(&enc_seed, &tag_in_a, &mut rng);
    crate::zeroize_array(&mut tag_in_a);
    apply_keystream_masked(&enc_key, &enc_nonce, ciphertext, &mut plaintext, &mut rng);

    let mut tag_words =
        compute_tag_masked(&k_in, &k_out, &enc_seed, nonce, aad, &plaintext, &mut rng);

    // SAFETY: `k_in` is a live, initialised, aligned `Copy` local; volatile read.
    let mut k_in_copy = unsafe { core::ptr::read_volatile(&k_in) };
    let mut recomputed_tag = compute_tag_masked(
        &k_in_copy, &k_out, &enc_seed, nonce, aad, &plaintext, &mut rng,
    );
    crate::zeroize_array(&mut k_in_copy);

    let first = ct_eq_masked_tag(&tag_words, tag);
    let second = ct_eq_masked_tag_independent(&tag_words, tag)
        & masked_tags_equal(&tag_words, &recomputed_tag);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut tag_words);
    crate::zeroize_array(&mut recomputed_tag);
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    crate::accept_or_reject(first, second, &mut decision0, &mut decision1);

    if decision0.is_err() {
        crate::zeroize_slice(&mut plaintext);
        crate::scrub_stack();
        return Err(Error::AuthenticationFailed);
    }
    if decision1.is_err() {
        crate::zeroize_slice(&mut plaintext);
        crate::scrub_stack();
        return Err(Error::AuthenticationFailed);
    }
    Ok(Plaintext(plaintext))
}

/// In-place detached decryption with masked primitives; wipes `buffer` on failure.
///
/// # Errors
///
/// Same as [`decrypt`].
pub fn decrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    if let Err(e) = check_lengths(buffer.len(), aad.len()) {
        crate::zeroize_slice(buffer);
        return Err(e);
    }
    let mut rng = match MaskPrg::from_os() {
        Ok(r) => r,
        Err(e) => {
            crate::zeroize_slice(buffer);
            return Err(e);
        }
    };

    let mut key_words = key_words_from_bytes(key, &mut rng);
    let (mut k_in, mut k_out, mut enc_seed) = derive_material_masked(&key_words, nonce, &mut rng);
    crate::zeroize_array(&mut key_words);

    let mut tag_in_a = tag_words_from_bytes(tag, &mut rng);
    let (mut enc_key, mut enc_nonce) = derive_enc_masked(&enc_seed, &tag_in_a, &mut rng);
    crate::zeroize_array(&mut tag_in_a);
    apply_keystream_in_place_masked(&enc_key, &enc_nonce, buffer, &mut rng);
    let mut tag_words = compute_tag_masked(&k_in, &k_out, &enc_seed, nonce, aad, buffer, &mut rng);

    // SAFETY: `k_in` is a live, initialised, aligned `Copy` local; volatile read.
    let mut k_in_copy = unsafe { core::ptr::read_volatile(&k_in) };
    let mut recomputed_tag =
        compute_tag_masked(&k_in_copy, &k_out, &enc_seed, nonce, aad, buffer, &mut rng);
    crate::zeroize_array(&mut k_in_copy);

    let first = ct_eq_masked_tag(&tag_words, tag);
    let second = ct_eq_masked_tag_independent(&tag_words, tag)
        & masked_tags_equal(&tag_words, &recomputed_tag);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut tag_words);
    crate::zeroize_array(&mut recomputed_tag);
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    crate::accept_or_reject(first, second, &mut decision0, &mut decision1);

    if decision0.is_err() {
        crate::zeroize_slice(buffer);
        crate::scrub_stack();
        return Err(Error::AuthenticationFailed);
    }
    if decision1.is_err() {
        crate::zeroize_slice(buffer);
        crate::scrub_stack();
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// [`decrypt`] with an allocation bound checked before the buffer is allocated.
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt_bounded(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
    max_len: usize,
) -> Result<Plaintext, Error> {
    if ciphertext.len() > max_len {
        return Err(Error::MessageTooLong);
    }
    decrypt(key, nonce, aad, ciphertext, tag)
}

/// [`decrypt_bounded`] with a separate AAD limit, both checked before allocation.
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt_bounded_with_aad(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
    max_len: usize,
    max_aad: usize,
) -> Result<Plaintext, Error> {
    if aad.len() > max_aad {
        return Err(Error::AadTooLong);
    }
    decrypt_bounded(key, nonce, aad, ciphertext, tag, max_len)
}

fn tag_words_from_bytes(tag: &[u8; TAG_LEN], rng: &mut MaskPrg) -> [Share; 17] {
    let mut words = [public_share(0); 17];
    for (i, dst) in words.iter_mut().enumerate().take(16) {
        let k = i << 2;
        let v = u32::from_le_bytes([tag[k], tag[k + 1], tag[k + 2], tag[k + 3]]);
        *dst = share_u32(v, rng);
    }
    words[16] = share_u32(tag[TAG_LEN - 1] as u32, rng);
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_arithmetic_reconstructs_and_masks_change() {
        let mut rng = MaskPrg::from_os().expect("OS entropy");
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..256 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let a = (state >> 32) as u32;
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let b = (state >> 32) as u32;
            let x = share_u32(a, &mut rng);
            let y = share_u32(b, &mut rng);
            assert_eq!(reveal(x), a);
            assert_ne!(x[0], 0, "share a should be nonzero for random masks");
            let s = madd(x, y, &mut rng);
            assert_eq!(reveal(s), a.wrapping_add(b), "madd mismatch");
            let p = mand(x, y, &mut rng);
            assert_eq!(reveal(p), a & b, "mand mismatch");
            assert_eq!(reveal(sx(x, y)), a ^ b, "sx mismatch");
            assert_eq!(reveal(srotl(x, 13)), a.rotate_left(13), "srotl mismatch");
        }
    }

    #[test]
    fn masked_tag_comparisons_accept_only_exact_matches() {
        let mut rng = MaskPrg::from_os().expect("OS entropy");
        let mut tag = [0u8; TAG_LEN];
        for (i, b) in tag.iter_mut().enumerate() {
            *b = (i.wrapping_mul(29).wrapping_add(7) & 0xff) as u8;
        }
        let words_a = tag_words_from_bytes(&tag, &mut rng);
        let words_b = tag_words_from_bytes(&tag, &mut rng);
        assert!(bool::from(ct_eq_masked_tag(&words_a, &tag)));
        assert!(bool::from(ct_eq_masked_tag_independent(&words_a, &tag)));
        assert!(bool::from(masked_tags_equal(&words_a, &words_b)));
        assert!(bool::from(masked_tags_equal_independent(
            &words_a, &words_b
        )));

        for byte_idx in 0..TAG_LEN {
            let mut bad = tag;
            for &delta in &[1u8, 0x80, 0xff] {
                bad[byte_idx] = tag[byte_idx] ^ delta;
                let bad_words = tag_words_from_bytes(&bad, &mut rng);
                assert!(!bool::from(ct_eq_masked_tag(&bad_words, &tag)));
                assert!(!bool::from(ct_eq_masked_tag_independent(&bad_words, &tag)));
                assert!(!bool::from(masked_tags_equal(&words_a, &bad_words)));
                assert!(!bool::from(masked_tags_equal_independent(
                    &words_a, &bad_words
                )));
            }
        }
    }

    #[test]
    fn masked_addition_and_and_handle_carry_boundaries() {
        let mut rng = MaskPrg::from_os().expect("OS entropy");
        let edges = [
            0u32,
            1,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_fffe,
            0xffff_ffff,
            0x5555_5555,
            0xaaaa_aaaa,
            0x0000_ffff,
            0xffff_0000,
        ];
        for &a in &edges {
            for &b in &edges {
                let x = share_u32(a, &mut rng);
                let y = share_u32(b, &mut rng);
                assert_eq!(reveal(madd(x, y, &mut rng)), a.wrapping_add(b));
                assert_eq!(reveal(mand(x, y, &mut rng)), a & b);
            }
        }
    }

    #[test]
    fn masked_blake3_streaming_matches_reference_across_boundaries_and_xof() {
        let key = [0x42u8; 32];
        for len in [
            0usize, 1, 3, 4, 5, 63, 64, 65, 127, 128, 1023, 1024, 1025, 2047, 2048, 2049, 3073,
            4097,
        ] {
            let mut data = alloc::vec![0u8; len];
            for (i, b) in data.iter_mut().enumerate() {
                *b = (i.wrapping_mul(37).wrapping_add(len) & 0xff) as u8;
            }
            for split in [1usize, 7, 63, 64, 65, 1024, len] {
                let step = split.min(len.max(1));
                let mut rng = MaskPrg::from_os().expect("OS entropy");
                let kw = key_words_from_bytes(&key, &mut rng);
                let mut hasher = MaskedB3::new_keyed(&kw);
                let mut off = 0usize;
                while off < data.len() {
                    let end = (off + step).min(data.len());
                    hasher.update(&data[off..end], &mut rng);
                    off = end;
                }
                let mut out_words = [public_share(0); 33]; // 132 bytes XOF
                hasher.finalize_words(&mut out_words, &mut rng);

                let mut refh = blake3::Hasher::new_keyed(&key);
                refh.update(&data);
                let mut expected = [0u8; 132];
                refh.finalize_xof().fill(&mut expected);
                for i in 0..33 {
                    assert_eq!(
                        reveal(out_words[i]),
                        u32::from_le_bytes([
                            expected[4 * i],
                            expected[4 * i + 1],
                            expected[4 * i + 2],
                            expected[4 * i + 3],
                        ]),
                        "BLAKE3 XOF word {i} mismatch for len={len} step={step}"
                    );
                }
            }
        }
    }
}
