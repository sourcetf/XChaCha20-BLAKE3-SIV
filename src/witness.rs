//! An independent second implementation of the whole construction, for `ultra`.
//!
//! Every other defence in this crate is a *shape*: two gates, two serial checks, two slots,
//! a fail-closed call site. They all share one property that no amount of restructuring
//! removes — the bytes being compared come from **one** implementation. A fault that makes
//! that implementation produce the attacker's tag, or that corrupts the keystream before the
//! tag is computed, is invisible to every gate, because every gate is looking at the same
//! wrong answer. `tools/fi_check.sh` pins that as a known limit (`computed-tag-replaced`).
//!
//! This module is the software answer: a second implementation of ChaCha20, HChaCha20 and
//! keyed BLAKE3, written here from the specifications, with no shared code and no shared
//! dependency — the crate's normal path goes through the `blake3` crate and its SIMD
//! kernels, this one is scalar Rust written from the BLAKE3 book and the ChaCha20 RFC. Under
//! `ultra` the whole decryption is computed **twice**, once by each, and the two results are
//! required to agree bit for bit before anything is accepted. A single fault must then
//! corrupt *two independent implementations identically* to get through.
//!
//! What that does and does not buy, stated plainly, because "two implementations" invites
//! over-reading:
//!
//! * **It does buy:** any fault confined to one implementation, *on a path the caller
//!   cross-checks in full* — and every path now is one. Each decryption entry point
//!   compares both the recomputed keystream (through the plaintext) and the tag, and each
//!   encryption entry point compares both the tag and the ciphertext it is about to emit
//!   (`encrypt`, `encrypt_v04`/`v05`/`v06` and the in-place encrypts, which take a plaintext
//!   copy for the purpose). So a compressed keystream, a corrupted comparison, a skipped
//!   round, a wrong constant, a pin on the tag or a fault in the `blake3` dependency's own
//!   state has to land on both implementations, in the same way, to survive — on the
//!   sending side as well as the receiving one. There is no narrower comparison left to
//!   caveat, and `tests/ultra.rs` pins that per entry point.
//! * **It does not buy:** two faults, one in each implementation; a fault in the shared
//!   *inputs* (a corrupted key byte corrupts both sides identically); a fault in the
//!   comparison that ANDs the agreement itself; and anything physical — power, EM, a
//!   hypervisor, cold boot. Those are the residual, and the README says so.
//! * **It fails by `assert!`, not by `Result`, and that is deliberate.** The module's three
//!   internal-contract checks — equal buffer lengths in `keystream_xor` and `decrypt`, and
//!   the CV-stack bound in `CvStack::push` — are active in release and panic rather than
//!   return an error. There is no caller to hand one to: the only caller is `src/lib.rs`,
//!   which sizes every buffer it passes and bounds inputs by `MAX_MSG_SIZE`, so none of the
//!   three is reachable from the public API today; and a witness that quietly gave up would
//!   be worse than one that says why (the `CvStack::push` comment makes the same argument
//!   locally).
//!
//! Cost is the point of `ultra`: this computes the cipher and the MAC a second time with an
//! independent implementation and allocates a second plaintext buffer. It is not on unless
//! the feature is, and the crate's default build does not compile this file. The scalar
//! kernels keep the permutation state in scalar locals rather than shuffling stack arrays
//! every round; they remain pure scalar Rust with no SIMD kernels, no target features, no
//! CPU detection and no shared implementation.
//!
//! # Why it is written the way it is
//!
//! Deliberately *unlike* the main path, in every way that could otherwise be shared:
//!
//! * scalar, no SIMD, no target features, no CPU detection — the main path's AVX2/SSE2/NEON
//!   kernels are where a keystream fault would live;
//! * a different BLAKE3 implementation strategy: this one streams through a chunk state with
//!   an explicit CV stack (the reference structure), while the crate's path hands the whole
//!   input to the `blake3` crate's `Hasher` in one or three `update` calls;
//! * `u32`/`u64` arithmetic written out rather than reusing the crate's helpers, so a fault
//!   in one of those helpers (say the rotate amount in `qr`) cannot affect both sides. The
//!   ChaCha20 rounds advance 16 named scalar locals through value-level quarter rounds and
//!   BLAKE3 expands its seven rounds with literal message indices from a const-derived
//!   schedule, so the permutation stays scalar arithmetic on registers instead of
//!   permuting a stack array seven times or wiping state byte by byte.
//!
//! The two implementations share the *specification* and nothing else, and sharing it means
//! writing it down twice rather than importing it: the ChaCha20 constant, the BLAKE3
//! IV/flags/permutation **and every domain string** are literals here, so a typo — or a
//! fault that corrupts one copy's memory — shows up as a disagreement in the first test
//! rather than as a silent shared mistake. The v0.3 domains used to be imported from the crate, which
//! made the *default* format the one place where the two implementations could not
//! disagree about a constant: `SUBKEY_DOMAIN` exists precisely to keep this construction's
//! derivation from colliding with XChaCha20-Poly1305's, and sharing it meant the one
//! countermeasure aimed at "a fault both sides see" could not see it. The v0.4/v0.5/v0.6
//! material domains were already duplicated; the v0.3 ones now are too, and
//! `v03_domains_match_the_public_constants` asserts they equal the crate's. Only the field
//! widths (`NONCE_LEN`, `TAG_LEN`) are imported — they are shapes, not wire-format
//! constants, and `tests/ultra.rs` pins that import as the single permitted one. The
//! external anchor for the wire format is still the differential fixture against
//! `tools/ref_impl.py`; this cross-check is the *second* one.

use crate::{NONCE_LEN, TAG_LEN};

/// The v0.3 domain strings, duplicated as literals for the same reason the ChaCha20
/// constant, the BLAKE3 IV and the v0.4/v0.5/v0.6 material domains are: the two
/// implementations must be able to *disagree* about a constant, which they cannot when
/// both read the crate's. `v03_domains_match_the_public_constants` asserts these equal the
/// crate's, so a divergence is a test failure rather than a silent wire-format change.
const DOM_PRE_W: [u8; 8] = *b"XSIV-PRE";
const DOM_TAG_W: [u8; 8] = *b"XSIV-TAG";
const DOM_ENC_W: [u8; 8] = *b"XSIV-ENC";
const SUBKEY_DOMAIN_W: [u8; 4] = *b"XSIV";

/// Volatile-zero a slice.
///
/// The witness wipes the key-derived buffers it names, and `ultra` does not count cost, so
/// this is applied liberally. What that covers: `chacha_block_words`'s `s`/`v_state` and `block`'s
/// `words`, `hchacha20`'s `s`/`v` (the key words and the permutation state),
/// `compress`'s `state`/`m` and `cv_from_block`/`cv_from_parent`'s `state`,
/// `keystream_xor`'s `ks`, the compression outputs in
/// `Output::chaining_value`/`root_output_bytes`, and the streaming locals in
/// `ChunkState::update`/`Hasher::update`/`add_chunk_cv`/`finalize_xof`. `Output` has a
/// `Drop` that wipes its key CV and its message block, so every node returned by
/// `parent_output` (and held in `finalize_xof`'s local `output` or replaced on a tree
/// merge) is zeroed on drop without a separate wipe call at each call site.
///
/// Two groups are *named* and still not wiped, enumerated with what is done about each in
/// the two bullets below. (The list is what matters: it names the buffers that are not
/// wiped, not "every buffer it names".)
///
///   * **By-value return temporaries**, which no wipe in the callee can name: a `[u32; 8]`
///     CV, the `[u8; 32]` from `hchacha20`, and the 65-byte tags `tag`/`decrypt`/`encrypt`
///     (and their `_v04`/`_v05`/`_v06` forms) return, exactly as `src/lib.rs::derive_enc`'s
///     doc describes for its own
///     44-byte aggregate. The construction buffers are written through caller slices for that
///     reason; the caller (`src/lib.rs`) wipes its own copies of the tags, and `scrub_stack`
///     remains the cover for the return slots themselves.
///   * **Short-lived 4-byte copies inside the primitives**: the `[u8; 4]` named `b` in
///     `Hasher::new_keyed` (unpacked from `key`), the inline `[u8; 4]` arrays
///     `u32::from_le_bytes` builds while unpacking key/nonce words and in
///     `words_from_le_bytes`/`keystream_xor`, and the per-word `[u8; 4]` returned by
///     `to_le_bytes` when packing `block`'s, `hchacha20`'s and `keystream_xor`'s output.
///     They are left unwiped rather than paid for with a volatile store per word — four
///     bytes is a fragment, not a full key, and the full `u32` state/keystream arrays
///     (`s`, `v_state`, `ks`, `state`) that carry every one of them are wiped with
///     `wipe_words` — and `scrub_stack` covers the stack region afterwards under `ultra`.
///
/// This is also what keeps `tools/ctgrind.sh` quiet: the first version of this module left its
/// BLAKE3 chaining values in a `Vec<[u32; 8]>`, and memcheck reported a conditional jump in
/// glibc's `free` — the freed chunk's payload held poisoned data, and the allocator reads part
/// of it. The CV stack is a fixed array with a length now (`CvStack`), so it is wiped in
/// place and there is nothing to free at all — which also means a keyed call performs **no
/// heap allocation** and cannot abort on an allocation refusal (see `CvStack`'s doc).
#[inline(never)]
#[cfg(any(not(kani), feature = "ultra"))]
fn wipe<T>(value: &mut T) {
    let bytes = core::mem::size_of::<T>();
    let p = value as *mut T as *mut u8;
    for i in 0..bytes {
        // SAFETY: `p` is the base of a live `T`, so `p.add(i)` is in bounds for `i < bytes`,
        // and `T` here is only ever an integer or an array of them.
        unsafe { core::ptr::write_volatile(p.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Kani-only no-op. The concrete witness harness compares hash/tag values, not wipes, and
/// the 64-byte volatile loops otherwise dominate its CBMC cost. `zeroize_array`'s own
/// harness covers the crate's wipe primitive; the witness's internal copies are not part
/// of the property under test here.
///
/// `not(feature = "ultra")` is load-bearing: `mod witness` compiles under
/// `cfg(any(feature = "ultra", kani))` (the Kani permit is what lets the concrete harness
/// call it), so a `--cfg kani` build that *also* has `ultra` on -- which is how the
/// `ultra` configuration would be verified if anyone ran Kani over it -- would otherwise
/// compile these no-ops and silently drop every wipe in this file.
#[cfg(all(kani, not(feature = "ultra")))]
#[inline(never)]
fn wipe<T>(_value: &mut T) {}

/// Volatile-zero a `u32` array.
#[inline(never)]
#[cfg(any(not(kani), feature = "ultra"))]
fn wipe_words(words: &mut [u32]) {
    for w in words.iter_mut() {
        // SAFETY: `w` is a live `u32`; a volatile store needs no more than that.
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Kani-only no-op; see the matching `wipe` above (including why `not(feature = "ultra")`
/// is part of the gate).
#[cfg(all(kani, not(feature = "ultra")))]
#[inline(never)]
fn wipe_words(_words: &mut [u32]) {}

// ── ChaCha20 (RFC 8439) ───────────────────────────────────────────────

const CHACHA_CONST: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

/// Initial state words for RFC 8439 ChaCha20 with a 32-byte key and 12-byte nonce.
#[inline(always)]
fn chacha_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    [
        CHACHA_CONST[0],
        CHACHA_CONST[1],
        CHACHA_CONST[2],
        CHACHA_CONST[3],
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        counter,
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ]
}

/// One RFC 8439 quarter round as a pure scalar value transform. Keeping it on values
/// instead of indexing a `&mut [u32; 16]` lets the compiler keep all sixteen state words
/// in scalar registers throughout the ten double rounds.
#[inline(always)]
fn qval(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
    let (mut x, mut y, mut z, mut w) = (a, b, c, d);
    x = x.wrapping_add(y);
    w ^= x;
    w = w.rotate_left(16);
    z = z.wrapping_add(w);
    y ^= z;
    y = y.rotate_left(12);
    x = x.wrapping_add(y);
    w ^= x;
    w = w.rotate_left(8);
    z = z.wrapping_add(w);
    y ^= z;
    y = y.rotate_left(7);
    (x, y, z, w)
}

/// One ChaCha20 block as sixteen little-endian output words, after feed-forward.
///
/// Both the initial state `s` and the working state `v_state` are wiped with
/// `wipe_words` (16 volatile `u32` stores each, not 64 volatile byte stores). The
/// rounds run on sixteen named `u32` locals through `qval` so they stay scalar
/// register arithmetic rather than stack-array indexing.
#[inline(never)]
fn chacha_block_words(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut s = chacha_state(key, counter, nonce);
    let (mut v0, mut v1, mut v2, mut v3) = (s[0], s[1], s[2], s[3]);
    let (mut v4, mut v5, mut v6, mut v7) = (s[4], s[5], s[6], s[7]);
    let (mut v8, mut v9, mut v10, mut v11) = (s[8], s[9], s[10], s[11]);
    let (mut v12, mut v13, mut v14, mut v15) = (s[12], s[13], s[14], s[15]);
    for _ in 0..10 {
        (v0, v4, v8, v12) = qval(v0, v4, v8, v12);
        (v1, v5, v9, v13) = qval(v1, v5, v9, v13);
        (v2, v6, v10, v14) = qval(v2, v6, v10, v14);
        (v3, v7, v11, v15) = qval(v3, v7, v11, v15);
        (v0, v5, v10, v15) = qval(v0, v5, v10, v15);
        (v1, v6, v11, v12) = qval(v1, v6, v11, v12);
        (v2, v7, v8, v13) = qval(v2, v7, v8, v13);
        (v3, v4, v9, v14) = qval(v3, v4, v9, v14);
    }
    let out = [
        v0.wrapping_add(s[0]),
        v1.wrapping_add(s[1]),
        v2.wrapping_add(s[2]),
        v3.wrapping_add(s[3]),
        v4.wrapping_add(s[4]),
        v5.wrapping_add(s[5]),
        v6.wrapping_add(s[6]),
        v7.wrapping_add(s[7]),
        v8.wrapping_add(s[8]),
        v9.wrapping_add(s[9]),
        v10.wrapping_add(s[10]),
        v11.wrapping_add(s[11]),
        v12.wrapping_add(s[12]),
        v13.wrapping_add(s[13]),
        v14.wrapping_add(s[14]),
        v15.wrapping_add(s[15]),
    ];
    let mut v_state = [
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
    ];
    wipe_words(&mut v_state);
    wipe_words(&mut s);
    out
}

/// One ChaCha20 block packed into 64 bytes.
fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut words = chacha_block_words(key, counter, nonce);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    wipe_words(&mut words);
    out
}

/// `out = input ^ keystream`, starting at `counter`.
#[inline(never)]
fn keystream_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], input: &[u8], out: &mut [u8]) {
    assert_eq!(input.len(), out.len(), "witness: length mismatch");
    let mut ctr = counter;
    let mut off = 0usize;
    while off < input.len() {
        let mut ks = chacha_block_words(key, ctr, nonce);
        let take = core::cmp::min(64, input.len() - off);
        let ic = &input[off..off + take];
        let oc = &mut out[off..off + take];
        // XOR complete 4-byte words via fixed-size chunks (no bounds checks in the
        // loop, no secret-dependent indices), then at most three tail bytes.
        for (kw, (four, dst)) in ks
            .iter()
            .zip(ic.chunks_exact(4).zip(oc.chunks_exact_mut(4)))
        {
            let iw = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
            let x = (iw ^ *kw).to_le_bytes();
            dst[0] = x[0];
            dst[1] = x[1];
            dst[2] = x[2];
            dst[3] = x[3];
        }
        let used = (take >> 2) << 2;
        let tail_word = ks.get(take >> 2).copied().unwrap_or(0).to_le_bytes();
        for (i, (dst, src)) in oc[used..].iter_mut().zip(ic[used..].iter()).enumerate() {
            *dst = *src ^ tail_word[i];
        }
        // The keystream words are secret; wipe this frame's copy every iteration.
        wipe_words(&mut ks);
        ctr = ctr.wrapping_add(1);
        off += take;
    }
}

/// HChaCha20 (draft-irtf-cfrg-xchacha §2.2).
#[inline(never)]
fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut s = [0u32; 16];
    s[0..4].copy_from_slice(&CHACHA_CONST);
    // As in `chacha_state`: field by field, so no *named* `[u8; 4]` key copy exists.
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    for i in 0..4 {
        s[12 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let (mut v0, mut v1, mut v2, mut v3) = (s[0], s[1], s[2], s[3]);
    let (mut v4, mut v5, mut v6, mut v7) = (s[4], s[5], s[6], s[7]);
    let (mut v8, mut v9, mut v10, mut v11) = (s[8], s[9], s[10], s[11]);
    let (mut v12, mut v13, mut v14, mut v15) = (s[12], s[13], s[14], s[15]);
    for _ in 0..10 {
        (v0, v4, v8, v12) = qval(v0, v4, v8, v12);
        (v1, v5, v9, v13) = qval(v1, v5, v9, v13);
        (v2, v6, v10, v14) = qval(v2, v6, v10, v14);
        (v3, v7, v11, v15) = qval(v3, v7, v11, v15);
        (v0, v5, v10, v15) = qval(v0, v5, v10, v15);
        (v1, v6, v11, v12) = qval(v1, v6, v11, v12);
        (v2, v7, v8, v13) = qval(v2, v7, v8, v13);
        (v3, v4, v9, v14) = qval(v3, v4, v9, v14);
    }

    // No feed-forward: words 0..4 and 12..16.
    let picked = [v0, v1, v2, v3, v12, v13, v14, v15];
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&picked[i].to_le_bytes());
    }
    let mut v = [
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
    ];
    // `s`/`v` carry the key words and the permutation state.
    wipe_words(&mut v);
    wipe_words(&mut s);
    out
}

// ── BLAKE3 (keyed, XOF) ───────────────────────────────────────────────
//
// Written from the specification's own structure: a chunk state of 16 blocks, a CV stack
// for the tree, and an `Output` that becomes the root. The crate's path calls the `blake3`
// crate instead, so the two implementations share no code beyond the algorithm.

const BLAKE3_BLOCK: usize = 64;
const BLAKE3_CHUNK: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

fn words_from_le_bytes(bytes: &[u8; 64]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for (dst, four) in w.iter_mut().zip(bytes.chunks_exact(4)) {
        *dst = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
    }
    w
}

/// The seven BLAKE3 message schedules, derived from `MSG_PERMUTATION` at compile time
/// (so `MSG_PERMUTATION` stays the single literal source of the permutation while
/// `compress` and `cv_from_block` index the schedules with constants).
const fn build_schedule() -> [[usize; 16]; 7] {
    let mut out = [[0usize; 16]; 7];
    let mut r = 0usize;
    while r < 7 {
        let mut i = 0usize;
        while i < 16 {
            out[r][i] = if r == 0 {
                i
            } else {
                MSG_PERMUTATION[out[r - 1][i]]
            };
            i += 1;
        }
        r += 1;
    }
    out
}

const SCHEDULE: [[usize; 16]; 7] = build_schedule();

/// BLAKE3's G mixing function as a pure scalar value transform.
#[inline(always)]
fn gval(a: u32, b: u32, c: u32, d: u32, mx: u32, my: u32) -> (u32, u32, u32, u32) {
    let (mut va, mut vb, mut vc, mut vd) = (a, b, c, d);
    va = va.wrapping_add(vb).wrapping_add(mx);
    vd = (vd ^ va).rotate_right(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(12);
    va = va.wrapping_add(vb).wrapping_add(my);
    vd = (vd ^ va).rotate_right(8);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(7);
    (va, vb, vc, vd)
}

/// Chaining value of a full 64-byte leaf block, read directly from the byte slice
/// so the caller needs no intermediate `[u32; 16]` message array or second copy to
/// wipe. Inlined so the streaming loop in `ChunkState::update` compresses straight
/// from `input` in one tight loop.
#[inline(always)]
fn cv_from_block(
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let (mut s0, mut s1, mut s2, mut s3) = (cv[0], cv[1], cv[2], cv[3]);
    let (mut s4, mut s5, mut s6, mut s7) = (cv[4], cv[5], cv[6], cv[7]);
    let (mut s8, mut s9, mut s10, mut s11) =
        (BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3]);
    let (mut s12, mut s13, mut s14, mut s15) =
        (counter as u32, (counter >> 32) as u32, block_len, flags);
    // Round 0.
    (s0, s4, s8, s12) = gval(
        s0,
        s4,
        s8,
        s12,
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
        u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
    );
    (s1, s5, s9, s13) = gval(
        s1,
        s5,
        s9,
        s13,
        u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
    );
    (s2, s6, s10, s14) = gval(
        s2,
        s6,
        s10,
        s14,
        u32::from_le_bytes([block[16], block[17], block[18], block[19]]),
        u32::from_le_bytes([block[20], block[21], block[22], block[23]]),
    );
    (s3, s7, s11, s15) = gval(
        s3,
        s7,
        s11,
        s15,
        u32::from_le_bytes([block[24], block[25], block[26], block[27]]),
        u32::from_le_bytes([block[28], block[29], block[30], block[31]]),
    );
    (s0, s5, s10, s15) = gval(
        s0,
        s5,
        s10,
        s15,
        u32::from_le_bytes([block[32], block[33], block[34], block[35]]),
        u32::from_le_bytes([block[36], block[37], block[38], block[39]]),
    );
    (s1, s6, s11, s12) = gval(
        s1,
        s6,
        s11,
        s12,
        u32::from_le_bytes([block[40], block[41], block[42], block[43]]),
        u32::from_le_bytes([block[44], block[45], block[46], block[47]]),
    );
    (s2, s7, s8, s13) = gval(
        s2,
        s7,
        s8,
        s13,
        u32::from_le_bytes([block[48], block[49], block[50], block[51]]),
        u32::from_le_bytes([block[52], block[53], block[54], block[55]]),
    );
    (s3, s4, s9, s14) = gval(
        s3,
        s4,
        s9,
        s14,
        u32::from_le_bytes([block[56], block[57], block[58], block[59]]),
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
    );
    // Round 1.
    (s0, s4, s8, s12) = gval(
        s0,
        s4,
        s8,
        s12,
        u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_le_bytes([block[24], block[25], block[26], block[27]]),
    );
    (s1, s5, s9, s13) = gval(
        s1,
        s5,
        s9,
        s13,
        u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
        u32::from_le_bytes([block[40], block[41], block[42], block[43]]),
    );
    (s2, s6, s10, s14) = gval(
        s2,
        s6,
        s10,
        s14,
        u32::from_le_bytes([block[28], block[29], block[30], block[31]]),
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
    );
    (s3, s7, s11, s15) = gval(
        s3,
        s7,
        s11,
        s15,
        u32::from_le_bytes([block[16], block[17], block[18], block[19]]),
        u32::from_le_bytes([block[52], block[53], block[54], block[55]]),
    );
    (s0, s5, s10, s15) = gval(
        s0,
        s5,
        s10,
        s15,
        u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
        u32::from_le_bytes([block[44], block[45], block[46], block[47]]),
    );
    (s1, s6, s11, s12) = gval(
        s1,
        s6,
        s11,
        s12,
        u32::from_le_bytes([block[48], block[49], block[50], block[51]]),
        u32::from_le_bytes([block[20], block[21], block[22], block[23]]),
    );
    (s2, s7, s8, s13) = gval(
        s2,
        s7,
        s8,
        s13,
        u32::from_le_bytes([block[36], block[37], block[38], block[39]]),
        u32::from_le_bytes([block[56], block[57], block[58], block[59]]),
    );
    (s3, s4, s9, s14) = gval(
        s3,
        s4,
        s9,
        s14,
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
        u32::from_le_bytes([block[32], block[33], block[34], block[35]]),
    );
    // Round 2.
    (s0, s4, s8, s12) = gval(
        s0,
        s4,
        s8,
        s12,
        u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
        u32::from_le_bytes([block[16], block[17], block[18], block[19]]),
    );
    (s1, s5, s9, s13) = gval(
        s1,
        s5,
        s9,
        s13,
        u32::from_le_bytes([block[40], block[41], block[42], block[43]]),
        u32::from_le_bytes([block[48], block[49], block[50], block[51]]),
    );
    (s2, s6, s10, s14) = gval(
        s2,
        s6,
        s10,
        s14,
        u32::from_le_bytes([block[52], block[53], block[54], block[55]]),
        u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
    );
    (s3, s7, s11, s15) = gval(
        s3,
        s7,
        s11,
        s15,
        u32::from_le_bytes([block[28], block[29], block[30], block[31]]),
        u32::from_le_bytes([block[56], block[57], block[58], block[59]]),
    );
    (s0, s5, s10, s15) = gval(
        s0,
        s5,
        s10,
        s15,
        u32::from_le_bytes([block[24], block[25], block[26], block[27]]),
        u32::from_le_bytes([block[20], block[21], block[22], block[23]]),
    );
    (s1, s6, s11, s12) = gval(
        s1,
        s6,
        s11,
        s12,
        u32::from_le_bytes([block[36], block[37], block[38], block[39]]),
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
    );
    (s2, s7, s8, s13) = gval(
        s2,
        s7,
        s8,
        s13,
        u32::from_le_bytes([block[44], block[45], block[46], block[47]]),
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
    );
    (s3, s4, s9, s14) = gval(
        s3,
        s4,
        s9,
        s14,
        u32::from_le_bytes([block[32], block[33], block[34], block[35]]),
        u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
    );
    // Round 3.
    (s0, s4, s8, s12) = gval(
        s0,
        s4,
        s8,
        s12,
        u32::from_le_bytes([block[40], block[41], block[42], block[43]]),
        u32::from_le_bytes([block[28], block[29], block[30], block[31]]),
    );
    (s1, s5, s9, s13) = gval(
        s1,
        s5,
        s9,
        s13,
        u32::from_le_bytes([block[48], block[49], block[50], block[51]]),
        u32::from_le_bytes([block[36], block[37], block[38], block[39]]),
    );
    (s2, s6, s10, s14) = gval(
        s2,
        s6,
        s10,
        s14,
        u32::from_le_bytes([block[56], block[57], block[58], block[59]]),
        u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
    );
    (s3, s7, s11, s15) = gval(
        s3,
        s7,
        s11,
        s15,
        u32::from_le_bytes([block[52], block[53], block[54], block[55]]),
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
    );
    (s0, s5, s10, s15) = gval(
        s0,
        s5,
        s10,
        s15,
        u32::from_le_bytes([block[16], block[17], block[18], block[19]]),
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
    );
    (s1, s6, s11, s12) = gval(
        s1,
        s6,
        s11,
        s12,
        u32::from_le_bytes([block[44], block[45], block[46], block[47]]),
        u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
    );
    (s2, s7, s8, s13) = gval(
        s2,
        s7,
        s8,
        s13,
        u32::from_le_bytes([block[20], block[21], block[22], block[23]]),
        u32::from_le_bytes([block[32], block[33], block[34], block[35]]),
    );
    (s3, s4, s9, s14) = gval(
        s3,
        s4,
        s9,
        s14,
        u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
        u32::from_le_bytes([block[24], block[25], block[26], block[27]]),
    );
    // Round 4.
    (s0, s4, s8, s12) = gval(
        s0,
        s4,
        s8,
        s12,
        u32::from_le_bytes([block[48], block[49], block[50], block[51]]),
        u32::from_le_bytes([block[52], block[53], block[54], block[55]]),
    );
    (s1, s5, s9, s13) = gval(
        s1,
        s5,
        s9,
        s13,
        u32::from_le_bytes([block[36], block[37], block[38], block[39]]),
        u32::from_le_bytes([block[44], block[45], block[46], block[47]]),
    );
    (s2, s6, s10, s14) = gval(
        s2,
        s6,
        s10,
        s14,
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
        u32::from_le_bytes([block[40], block[41], block[42], block[43]]),
    );
    (s3, s7, s11, s15) = gval(
        s3,
        s7,
        s11,
        s15,
        u32::from_le_bytes([block[56], block[57], block[58], block[59]]),
        u32::from_le_bytes([block[32], block[33], block[34], block[35]]),
    );
    (s0, s5, s10, s15) = gval(
        s0,
        s5,
        s10,
        s15,
        u32::from_le_bytes([block[28], block[29], block[30], block[31]]),
        u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
    );
    (s1, s6, s11, s12) = gval(
        s1,
        s6,
        s11,
        s12,
        u32::from_le_bytes([block[20], block[21], block[22], block[23]]),
        u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
    );
    (s2, s7, s8, s13) = gval(
        s2,
        s7,
        s8,
        s13,
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
        u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
    );
    (s3, s4, s9, s14) = gval(
        s3,
        s4,
        s9,
        s14,
        u32::from_le_bytes([block[24], block[25], block[26], block[27]]),
        u32::from_le_bytes([block[16], block[17], block[18], block[19]]),
    );
    // Round 5.
    (s0, s4, s8, s12) = gval(
        s0,
        s4,
        s8,
        s12,
        u32::from_le_bytes([block[36], block[37], block[38], block[39]]),
        u32::from_le_bytes([block[56], block[57], block[58], block[59]]),
    );
    (s1, s5, s9, s13) = gval(
        s1,
        s5,
        s9,
        s13,
        u32::from_le_bytes([block[44], block[45], block[46], block[47]]),
        u32::from_le_bytes([block[20], block[21], block[22], block[23]]),
    );
    (s2, s6, s10, s14) = gval(
        s2,
        s6,
        s10,
        s14,
        u32::from_le_bytes([block[32], block[33], block[34], block[35]]),
        u32::from_le_bytes([block[48], block[49], block[50], block[51]]),
    );
    (s3, s7, s11, s15) = gval(
        s3,
        s7,
        s11,
        s15,
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
        u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
    );
    (s0, s5, s10, s15) = gval(
        s0,
        s5,
        s10,
        s15,
        u32::from_le_bytes([block[52], block[53], block[54], block[55]]),
        u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
    );
    (s1, s6, s11, s12) = gval(
        s1,
        s6,
        s11,
        s12,
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
        u32::from_le_bytes([block[40], block[41], block[42], block[43]]),
    );
    (s2, s7, s8, s13) = gval(
        s2,
        s7,
        s8,
        s13,
        u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_le_bytes([block[24], block[25], block[26], block[27]]),
    );
    (s3, s4, s9, s14) = gval(
        s3,
        s4,
        s9,
        s14,
        u32::from_le_bytes([block[16], block[17], block[18], block[19]]),
        u32::from_le_bytes([block[28], block[29], block[30], block[31]]),
    );
    // Round 6.
    (s0, s4, s8, s12) = gval(
        s0,
        s4,
        s8,
        s12,
        u32::from_le_bytes([block[44], block[45], block[46], block[47]]),
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
    );
    (s1, s5, s9, s13) = gval(
        s1,
        s5,
        s9,
        s13,
        u32::from_le_bytes([block[20], block[21], block[22], block[23]]),
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
    );
    (s2, s6, s10, s14) = gval(
        s2,
        s6,
        s10,
        s14,
        u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
        u32::from_le_bytes([block[36], block[37], block[38], block[39]]),
    );
    (s3, s7, s11, s15) = gval(
        s3,
        s7,
        s11,
        s15,
        u32::from_le_bytes([block[32], block[33], block[34], block[35]]),
        u32::from_le_bytes([block[24], block[25], block[26], block[27]]),
    );
    (s0, s5, s10, s15) = gval(
        s0,
        s5,
        s10,
        s15,
        u32::from_le_bytes([block[56], block[57], block[58], block[59]]),
        u32::from_le_bytes([block[40], block[41], block[42], block[43]]),
    );
    (s1, s6, s11, s12) = gval(
        s1,
        s6,
        s11,
        s12,
        u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_le_bytes([block[48], block[49], block[50], block[51]]),
    );
    (s2, s7, s8, s13) = gval(
        s2,
        s7,
        s8,
        s13,
        u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
        u32::from_le_bytes([block[16], block[17], block[18], block[19]]),
    );
    (s3, s4, s9, s14) = gval(
        s3,
        s4,
        s9,
        s14,
        u32::from_le_bytes([block[28], block[29], block[30], block[31]]),
        u32::from_le_bytes([block[52], block[53], block[54], block[55]]),
    );
    let out = [
        s0 ^ s8,
        s1 ^ s9,
        s2 ^ s10,
        s3 ^ s11,
        s4 ^ s12,
        s5 ^ s13,
        s6 ^ s14,
        s7 ^ s15,
    ];
    let mut state = [
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
    ];
    wipe_words(&mut state);
    out
}

/// Parent chaining value from two child CVs, read directly as words.
#[inline(never)]
fn cv_from_parent(cv: &[u32; 8], left: &[u32; 8], right: &[u32; 8], flags: u32) -> [u32; 8] {
    let (mut s0, mut s1, mut s2, mut s3) = (cv[0], cv[1], cv[2], cv[3]);
    let (mut s4, mut s5, mut s6, mut s7) = (cv[4], cv[5], cv[6], cv[7]);
    let (mut s8, mut s9, mut s10, mut s11) =
        (BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3]);
    let (mut s12, mut s13, mut s14, mut s15) = (0u32, 0u32, BLAKE3_BLOCK as u32, flags | PARENT);
    // Round 0.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, left[0], left[1]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, left[2], left[3]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, left[4], left[5]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, left[6], left[7]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, right[0], right[1]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, right[2], right[3]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, right[4], right[5]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, right[6], right[7]);
    // Round 1.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, left[2], left[6]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, left[3], right[2]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, left[7], left[0]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, left[4], right[5]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, left[1], right[3]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, right[4], left[5]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, right[1], right[6]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, right[7], right[0]);
    // Round 2.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, left[3], left[4]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, right[2], right[4]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, right[5], left[2]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, left[7], right[6]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, left[6], left[5]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, right[1], left[0]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, right[3], right[7]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, right[0], left[1]);
    // Round 3.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, right[2], left[7]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, right[4], right[1]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, right[6], left[3]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, right[5], right[7]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, left[4], left[0]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, right[3], left[2]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, left[5], right[0]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, left[1], left[6]);
    // Round 4.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, right[4], right[5]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, right[1], right[3]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, right[7], right[2]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, right[6], right[0]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, left[7], left[2]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, left[5], left[3]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, left[0], left[1]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, left[6], left[4]);
    // Round 5.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, right[1], right[6]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, right[3], left[5]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, right[0], right[4]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, right[7], left[1]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, right[5], left[3]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, left[0], right[2]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, left[2], left[6]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, left[4], left[7]);
    // Round 6.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, right[3], right[7]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, left[5], left[0]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, left[1], right[1]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, right[0], left[6]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, right[6], right[2]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, left[2], right[4]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, left[3], left[4]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, left[7], right[5]);
    let out = [
        s0 ^ s8,
        s1 ^ s9,
        s2 ^ s10,
        s3 ^ s11,
        s4 ^ s12,
        s5 ^ s13,
        s6 ^ s14,
        s7 ^ s15,
    ];
    let mut state = [
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
    ];
    wipe_words(&mut state);
    out
}

/// Seven rounds, then the feed-forward that makes the first eight words the chaining value
/// and all sixteen the output block.
///
/// The seven message schedules come from `SCHEDULE` (derived at compile time from
/// `MSG_PERMUTATION`), so every mix reads a constant message slot without building
/// permuted stack arrays or running a seventh, unused permutation. The working state
/// lives in 16 scalar locals mixed by value through `gval`. Both `state` and `m` are
/// wiped with `wipe_words` before returning.
#[inline(never)]
fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut m = *block_words;
    let (mut s0, mut s1, mut s2, mut s3) = (cv[0], cv[1], cv[2], cv[3]);
    let (mut s4, mut s5, mut s6, mut s7) = (cv[4], cv[5], cv[6], cv[7]);
    let (mut s8, mut s9, mut s10, mut s11) =
        (BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3]);
    let (mut s12, mut s13, mut s14, mut s15) =
        (counter as u32, (counter >> 32) as u32, block_len, flags);
    // Round 0.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, m[SCHEDULE[0][0]], m[SCHEDULE[0][1]]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, m[SCHEDULE[0][2]], m[SCHEDULE[0][3]]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, m[SCHEDULE[0][4]], m[SCHEDULE[0][5]]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, m[SCHEDULE[0][6]], m[SCHEDULE[0][7]]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, m[SCHEDULE[0][8]], m[SCHEDULE[0][9]]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, m[SCHEDULE[0][10]], m[SCHEDULE[0][11]]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, m[SCHEDULE[0][12]], m[SCHEDULE[0][13]]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, m[SCHEDULE[0][14]], m[SCHEDULE[0][15]]);
    // Round 1.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, m[SCHEDULE[1][0]], m[SCHEDULE[1][1]]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, m[SCHEDULE[1][2]], m[SCHEDULE[1][3]]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, m[SCHEDULE[1][4]], m[SCHEDULE[1][5]]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, m[SCHEDULE[1][6]], m[SCHEDULE[1][7]]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, m[SCHEDULE[1][8]], m[SCHEDULE[1][9]]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, m[SCHEDULE[1][10]], m[SCHEDULE[1][11]]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, m[SCHEDULE[1][12]], m[SCHEDULE[1][13]]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, m[SCHEDULE[1][14]], m[SCHEDULE[1][15]]);
    // Round 2.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, m[SCHEDULE[2][0]], m[SCHEDULE[2][1]]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, m[SCHEDULE[2][2]], m[SCHEDULE[2][3]]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, m[SCHEDULE[2][4]], m[SCHEDULE[2][5]]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, m[SCHEDULE[2][6]], m[SCHEDULE[2][7]]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, m[SCHEDULE[2][8]], m[SCHEDULE[2][9]]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, m[SCHEDULE[2][10]], m[SCHEDULE[2][11]]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, m[SCHEDULE[2][12]], m[SCHEDULE[2][13]]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, m[SCHEDULE[2][14]], m[SCHEDULE[2][15]]);
    // Round 3.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, m[SCHEDULE[3][0]], m[SCHEDULE[3][1]]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, m[SCHEDULE[3][2]], m[SCHEDULE[3][3]]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, m[SCHEDULE[3][4]], m[SCHEDULE[3][5]]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, m[SCHEDULE[3][6]], m[SCHEDULE[3][7]]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, m[SCHEDULE[3][8]], m[SCHEDULE[3][9]]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, m[SCHEDULE[3][10]], m[SCHEDULE[3][11]]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, m[SCHEDULE[3][12]], m[SCHEDULE[3][13]]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, m[SCHEDULE[3][14]], m[SCHEDULE[3][15]]);
    // Round 4.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, m[SCHEDULE[4][0]], m[SCHEDULE[4][1]]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, m[SCHEDULE[4][2]], m[SCHEDULE[4][3]]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, m[SCHEDULE[4][4]], m[SCHEDULE[4][5]]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, m[SCHEDULE[4][6]], m[SCHEDULE[4][7]]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, m[SCHEDULE[4][8]], m[SCHEDULE[4][9]]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, m[SCHEDULE[4][10]], m[SCHEDULE[4][11]]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, m[SCHEDULE[4][12]], m[SCHEDULE[4][13]]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, m[SCHEDULE[4][14]], m[SCHEDULE[4][15]]);
    // Round 5.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, m[SCHEDULE[5][0]], m[SCHEDULE[5][1]]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, m[SCHEDULE[5][2]], m[SCHEDULE[5][3]]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, m[SCHEDULE[5][4]], m[SCHEDULE[5][5]]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, m[SCHEDULE[5][6]], m[SCHEDULE[5][7]]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, m[SCHEDULE[5][8]], m[SCHEDULE[5][9]]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, m[SCHEDULE[5][10]], m[SCHEDULE[5][11]]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, m[SCHEDULE[5][12]], m[SCHEDULE[5][13]]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, m[SCHEDULE[5][14]], m[SCHEDULE[5][15]]);
    // Round 6.
    (s0, s4, s8, s12) = gval(s0, s4, s8, s12, m[SCHEDULE[6][0]], m[SCHEDULE[6][1]]);
    (s1, s5, s9, s13) = gval(s1, s5, s9, s13, m[SCHEDULE[6][2]], m[SCHEDULE[6][3]]);
    (s2, s6, s10, s14) = gval(s2, s6, s10, s14, m[SCHEDULE[6][4]], m[SCHEDULE[6][5]]);
    (s3, s7, s11, s15) = gval(s3, s7, s11, s15, m[SCHEDULE[6][6]], m[SCHEDULE[6][7]]);
    (s0, s5, s10, s15) = gval(s0, s5, s10, s15, m[SCHEDULE[6][8]], m[SCHEDULE[6][9]]);
    (s1, s6, s11, s12) = gval(s1, s6, s11, s12, m[SCHEDULE[6][10]], m[SCHEDULE[6][11]]);
    (s2, s7, s8, s13) = gval(s2, s7, s8, s13, m[SCHEDULE[6][12]], m[SCHEDULE[6][13]]);
    (s3, s4, s9, s14) = gval(s3, s4, s9, s14, m[SCHEDULE[6][14]], m[SCHEDULE[6][15]]);
    let out = [
        s0 ^ s8,
        s1 ^ s9,
        s2 ^ s10,
        s3 ^ s11,
        s4 ^ s12,
        s5 ^ s13,
        s6 ^ s14,
        s7 ^ s15,
        s8 ^ cv[0],
        s9 ^ cv[1],
        s10 ^ cv[2],
        s11 ^ cv[3],
        s12 ^ cv[4],
        s13 ^ cv[5],
        s14 ^ cv[6],
        s15 ^ cv[7],
    ];
    let mut state = [
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
    ];
    wipe_words(&mut state);
    wipe_words(&mut m);
    out
}

fn first8(words: &[u32; 16]) -> [u32; 8] {
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&words[0..8]);
    cv
}

/// The node whose `chaining_value` is the CV of a subtree and whose `root_output_bytes` is
/// the XOF when it happens to be the root.
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Drop for Output {
    /// The node holds the key CV (`input_cv`, which is the key words for the bottom chunk)
    /// and a message block (`block_words`, the two child CVs at a parent) for its whole
    /// life. Wiping on drop covers every node `parent_output` builds — including the
    /// node `Hasher::finalize_xof` replaces on each merge — without relying on a caller
    /// to name a temporary.
    fn drop(&mut self) {
        wipe_words(&mut self.input_cv);
        wipe_words(&mut self.block_words);
    }
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        // Name the compression output so it can be wiped: `first8(&compress(..))` would
        // leave the other eight key-derived words in an unnamed temporary.
        let mut words = compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        let cv = first8(&words);
        wipe_words(&mut words);
        cv
    }

    fn root_output_bytes(&self, out: &mut [u8]) {
        for (counter, chunk) in out.chunks_mut(2 * 32).enumerate() {
            let counter = counter as u64;
            let mut words = compress(
                &self.input_cv,
                &self.block_words,
                counter,
                self.block_len,
                self.flags | ROOT,
            );
            for (word, four) in words.iter().zip(chunk.chunks_mut(4)) {
                for (k, dst) in four.iter_mut().enumerate() {
                    *dst = (*word >> (8 * k)) as u8;
                }
            }
            // The compression output is the key-derived root block (or a chunk of it).
            wipe_words(&mut words);
        }
    }
}

fn parent_output(left: &[u32; 8], right: &[u32; 8], key: &[u32; 8], flags: u32) -> Output {
    let mut block_words = [0u32; 16];
    block_words[0..8].copy_from_slice(left);
    block_words[8..16].copy_from_slice(right);
    let output = Output {
        input_cv: *key,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK as u32,
        flags: flags | PARENT,
    };
    wipe_words(&mut block_words);
    output
}

fn parent_cv(left: &[u32; 8], right: &[u32; 8], key: &[u32; 8], flags: u32) -> [u32; 8] {
    cv_from_parent(key, left, right, flags)
}

/// One 1024-byte chunk. Full interior blocks are compressed straight from the input
/// slice; only the chunk's last block (or a partial block awaiting more input) is held
/// in `block` so `output` can apply `CHUNK_END` to the exact final block.
struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLAKE3_BLOCK],
    block_len: usize,
    blocks_compressed: usize,
    flags: u32,
}

impl ChunkState {
    fn new(key: &[u32; 8], chunk_counter: u64, flags: u32) -> Self {
        ChunkState {
            cv: *key,
            chunk_counter,
            block: [0u8; BLAKE3_BLOCK],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        self.blocks_compressed * BLAKE3_BLOCK + self.block_len
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len == BLAKE3_BLOCK {
                self.cv = cv_from_block(
                    &self.cv,
                    &self.block,
                    self.chunk_counter,
                    BLAKE3_BLOCK as u32,
                    self.flags | self.start_flag(),
                );
                self.blocks_compressed += 1;
                self.block = [0u8; BLAKE3_BLOCK];
                self.block_len = 0;
            }
            // Stream complete interior blocks directly from `input`. Stop while at
            // most 15 blocks of the 16-block chunk are compressed and while more
            // than one block remains, so the chunk's final block is always the one
            // left in `self.block` and carries `CHUNK_END` when `output` is taken.
            while self.block_len == 0 && self.blocks_compressed < 15 && input.len() > BLAKE3_BLOCK {
                let block_ref: &[u8; 64] = input[..BLAKE3_BLOCK]
                    .try_into()
                    .expect("64-byte block slice");
                self.cv = cv_from_block(
                    &self.cv,
                    block_ref,
                    self.chunk_counter,
                    BLAKE3_BLOCK as u32,
                    self.flags | self.start_flag(),
                );
                self.blocks_compressed += 1;
                input = &input[BLAKE3_BLOCK..];
            }
            let want = BLAKE3_BLOCK - self.block_len;
            let take = core::cmp::min(want, input.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        Output {
            input_cv: self.cv,
            block_words: words_from_le_bytes(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

/// BLAKE3's maximum tree depth: the reference implementation keeps at most one CV per
/// level and 2^64 bytes is 2^54 chunks, so 64 is a safe bound for any input. Reserving the
/// stack up front means it never reallocates -- a reallocating `Vec` frees a block holding
/// the live chaining values it just copied out, which no wipe here could reach.
const CV_STACK_RESERVE: usize = 64;

/// Keyed BLAKE3, streaming, with XOF output.
///
/// `cv_stack` is a fixed array with a length, **not a `Vec`**, and that is a correctness
/// property rather than an optimisation. A keyed call runs *after* the caller has derived
/// `k_in`/`k_out`/`enc_seed` (and, on the decrypt paths, after the recovered plaintext is in
/// a buffer), so an allocation refusal here would abort the process -- skipping every wipe,
/// with the derived keys and the plaintext still in memory. That is the failure class
/// `derive_tag`'s window buffer was fixed for; an audit found the same shape here, in a
/// `Vec::with_capacity`. Sixty-four entries cover every input a 64-bit chunk counter can
/// describe, so nothing is given up by not having a growable stack.
struct CvStack {
    cvs: [[u32; 8]; CV_STACK_RESERVE],
    len: usize,
}

impl CvStack {
    fn new() -> Self {
        CvStack {
            cvs: [[0u32; 8]; CV_STACK_RESERVE],
            len: 0,
        }
    }

    fn push(&mut self, mut cv: [u32; 8]) {
        // Unreachable: the depth is bounded by the counter's width. A panic (rather than a
        // silent drop) is the right failure here -- a witness that forgot a chaining value
        // would disagree with the main path on a huge input instead of saying why.
        assert!(self.len < CV_STACK_RESERVE, "witness: CV stack exhausted");
        self.cvs[self.len] = cv;
        self.len += 1;
        // The parameter is a by-value copy of the key-derived chaining value the caller
        // passes (`add_chunk_cv` wipes its own local after this returns, but a copy that
        // entered through an argument slot is a different place, and nothing else names
        // it). Wipe it here too, so no whole CV copy is left merely because of the ABI.
        wipe_words(&mut cv);
    }
}

// `pub`, not `pub(crate)`: the module itself is private (`mod witness;`), so this is
// already unreachable outside the crate -- and `pub(crate)` would name the crate in this
// file, which `tests/ultra.rs`'s `the_witness_shares_only_the_specification_with_the_crate`
// rejects (the witness may share the specification's constants and nothing else).
pub struct Hasher {
    key_words: [u32; 8],
    chunk: ChunkState,
    cv_stack: CvStack,
    flags: u32,
}

impl Hasher {
    /// Keyed mode: the key words *are* the initial chaining value.
    ///
    /// Worth stating because the first version of this had `key_words = IV ^ key`, which is
    /// the shape BLAKE2's keyed mode has and BLAKE3's does not — and the differential test
    /// below caught it immediately, at the empty input, before any of this was wired
    /// anywhere.
    pub fn new_keyed(key: &[u8; 32]) -> Self {
        let mut key_words = [0u32; 8];
        for i in 0..8 {
            let mut b = [0u8; 4];
            b.copy_from_slice(&key[i * 4..i * 4 + 4]);
            key_words[i] = u32::from_le_bytes(b);
        }
        let flags = KEYED_HASH;
        let hasher = Hasher {
            key_words,
            chunk: ChunkState::new(&key_words, 0, flags),
            cv_stack: CvStack::new(),
            flags,
        };
        // The struct literal copies `[u32; 8]`; the field is wiped by `wipe_state`, but
        // this named local is a second copy and would otherwise outlive the call. The
        // module's own rule is that every key-derived buffer it names is wiped.
        wipe_words(&mut key_words);
        hasher
    }

    fn add_chunk_cv(&mut self, mut new_cv: [u32; 8], total_chunks: u64) {
        // `total_chunks` is the number of chunks completed *including* this one, so it is
        // never 0: `update` calls this with `chunk_counter + 1` for a counter that starts at
        // 0. The one way to reach 0 is the counter wrapping at `u64::MAX`, where the tree
        // position is meaningless in every BLAKE3 implementation (the input would be 2^64
        // bytes). This is a release-effective precondition, not a debug-only check: in
        // release a wrapped counter with an empty stack would otherwise subtract one from
        // a zero length. `checked_sub` below also fails closed with a diagnostic if an
        // internal invariant ever let the stack run dry while the loop still wants a pop.
        assert!(
            total_chunks != 0,
            "chunk count 0 means the chunk counter wrapped; the tree position is undefined"
        );
        let mut chunks = total_chunks;
        while chunks != 0 && chunks & 1 == 0 {
            // The popped CV is key-derived; wipe the slot it leaves behind as well as the copy
            // this function folds, so nothing in the stack's storage outlives its use.
            //
            // A `Vec::pop` alone would move the value out and shorten the length, leaving the
            // old bytes in storage the stack still owns -- and wiping the returned copy would
            // not touch them. An audit pointed at this comment, which claimed the slot was
            // wiped when it was not. Zero the slot first, then shorten.
            let last = self
                .cv_stack
                .len
                .checked_sub(1)
                .expect("BLAKE3 CV stack underflow: chunk tree position exceeds pushed CVs");
            let mut left = self.cv_stack.cvs[last];
            wipe_words(&mut self.cv_stack.cvs[last]);
            self.cv_stack.len = last;
            new_cv = parent_cv(&left, &new_cv, &self.key_words, self.flags);
            wipe_words(&mut left);
            chunks >>= 1;
        }
        self.cv_stack.push(new_cv);
        // `new_cv` is a `Copy` copy of the value the stack now owns; wipe this frame's
        // copy (the caller wipes its own after the call).
        wipe_words(&mut new_cv);
    }

    /// Wipe everything this hasher accumulated, before its buffers are released.
    fn wipe_state(&mut self) {
        for cv in self.cv_stack.cvs[..self.cv_stack.len].iter_mut() {
            wipe_words(cv);
        }
        self.cv_stack.len = 0;
        wipe_words(&mut self.key_words);
        wipe_words(&mut self.chunk.cv);
        wipe(&mut self.chunk.block);
        self.chunk.block_len = 0;
        self.chunk.blocks_compressed = 0;
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk.len() == BLAKE3_CHUNK {
                let mut cv = self.chunk.output().chaining_value();
                // `wrapping_add`, not `+`: the fork made the same change (V-03) because a
                // debug build panics at `u64::MAX` while the assembly kernels wrap silently.
                // Unreachable through the public API (`MAX_MSG_SIZE` is 2^38 bytes, so the
                // counter cannot approach 2^64), but the two implementations must not
                // disagree on a boundary the other one defines.
                let total = self.chunk.chunk_counter.wrapping_add(1);
                self.add_chunk_cv(cv, total);
                // The stack owns a copy now; wipe this frame's.
                wipe_words(&mut cv);
                self.chunk = ChunkState::new(&self.key_words, total, self.flags);
            }
            let want = BLAKE3_CHUNK - self.chunk.len();
            let take = core::cmp::min(want, input.len());
            self.chunk.update(&input[..take]);
            input = &input[take..];
        }
    }

    pub fn finalize_xof(&self, out: &mut [u8]) {
        let mut output = self.chunk.output();
        let mut remaining = self.cv_stack.len;
        while remaining > 0 {
            remaining -= 1;
            let mut cv = output.chaining_value();
            output = parent_output(
                &self.cv_stack.cvs[remaining],
                &cv,
                &self.key_words,
                self.flags,
            );
            // `parent_output` copied it into the new node; wipe this frame's copy. The
            // node being replaced is wiped by `Output`'s `Drop`.
            wipe_words(&mut cv);
        }
        output.root_output_bytes(out);
    }
}

fn keyed_xof(key: &[u8; 32], parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Hasher::new_keyed(key);
    for p in parts {
        h.update(p);
    }
    h.finalize_xof(out);
    // Wipe before the hasher's chunk state is released: the chaining values are key-derived,
    // and leaving them is a hygiene gap. (The `Vec` that used to hold them is gone — the CV
    // stack is a fixed array now — and with it the `free` that memcheck used to report a
    // conditional jump inside.)
    h.wipe_state();
}

// ── The construction, independently ───────────────────────────────────

/// `(k_in, k_out, enc_seed)`, recomputed the way the crate specifies it: two
/// ChaCha20 blocks under the subkey nonce, counters 0 (the two tag keys) and 1
/// (the encryption seed).
///
/// Writes through the caller's slices rather than returning a `([u8; 32], [u8; 32],
/// [u8; 32])` tuple: an aggregate return materialises an unnamed temporary holding
/// all three keys, which no `wipe` in this function can name. That is the same
/// defect `src/lib.rs::derive_material`/`derive_enc` were rewritten away from (see
/// `derive_enc`'s doc), and a stack scan found the witness reintroducing it —
/// `k_out` survived as a full 32-byte run after `witness::decrypt`.
fn material(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    k_in: &mut [u8; 32],
    k_out: &mut [u8; 32],
    enc_seed: &mut [u8; 32],
) {
    let mut hch_nonce = [0u8; 16];
    hch_nonce.copy_from_slice(&nonce[0..16]);
    let mut subkey = hchacha20(key, &hch_nonce);

    let mut sub_nonce = [0u8; 12];
    sub_nonce[0..4].copy_from_slice(&SUBKEY_DOMAIN_W);
    sub_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let mut block0 = block(&subkey, 0, &sub_nonce);
    let mut block1 = block(&subkey, 1, &sub_nonce);

    k_in.copy_from_slice(&block0[0..32]);
    k_out.copy_from_slice(&block0[32..64]);
    enc_seed.copy_from_slice(&block1[0..32]);

    // `subkey` and the two blocks are key-derived and are wiped. `sub_nonce` and `hch_nonce`
    // are public (the domain label and the caller's nonce) — they are wiped too, but for
    // uniformity, not because they are secret; an earlier version of this comment called them
    // "key material", which was wrong.
    wipe(&mut subkey);
    wipe(&mut sub_nonce);
    wipe(&mut hch_nonce);
    wipe(&mut block0);
    wipe(&mut block1);
}

/// The 65-byte tag, recomputed in two levels: an inner keyed hash of the public
/// context under `k_in`, then an outer keyed hash of that digest under `k_out`.
pub fn tag(
    k_in: &[u8; 32],
    k_out: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    msg: &[u8],
) -> [u8; TAG_LEN] {
    // Inner: DOM_PRE || N || le64(|A|) || le64(|M|) || A || M, under k_in.
    let mut head = [0u8; 8 + NONCE_LEN + 16];
    head[0..8].copy_from_slice(&DOM_PRE_W);
    head[8..8 + NONCE_LEN].copy_from_slice(nonce);
    head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());

    let mut inner = [0u8; 32];
    keyed_xof(k_in, &[&head, aad, msg], &mut inner);

    // Outer: DOM_TAG || X, under k_out.
    let mut outer = [0u8; 8 + 32];
    outer[0..8].copy_from_slice(&DOM_TAG_W);
    outer[8..].copy_from_slice(&inner);

    let mut out = [0u8; TAG_LEN];
    keyed_xof(k_out, &[&outer], &mut out);

    // `inner` and `outer` are key-derived (a PRF output under `k_in`); `head` is public.
    wipe(&mut inner);
    wipe(&mut outer);
    out
}

/// `(enc_key, enc_nonce)` from the seed and the whole tag.
///
/// Writes through the caller's slices for the same reason [`material`] does: the
/// 44-byte `(enc_key, enc_nonce)` tuple this used to return left an unnamed return
/// temporary, and `src/lib.rs::derive_enc`'s doc records a stack scan finding exactly
/// that tail surviving a round trip.
fn enc_material(
    enc_seed: &[u8; 32],
    tag: &[u8; TAG_LEN],
    enc_key: &mut [u8; 32],
    enc_nonce: &mut [u8; 12],
) {
    let mut input = [0u8; 8 + TAG_LEN];
    input[0..8].copy_from_slice(&DOM_ENC_W);
    input[8..].copy_from_slice(tag);

    let mut material = [0u8; 44];
    keyed_xof(enc_seed, &[&input], &mut material);

    enc_key.copy_from_slice(&material[0..32]);
    enc_nonce.copy_from_slice(&material[32..44]);

    // The tag is a hash of key material and the 44 bytes are the per-message key and nonce.
    wipe(&mut input);
    wipe(&mut material);
}

/// The whole decryption, independently: writes the plaintext into `plaintext` and returns
/// the recomputed tag.
///
/// Used by `ultra` to cross-check the main path bit for bit. The output is a caller slice
/// rather than a `Vec` on purpose: allocation belongs to `src/lib.rs`, where it is fallible
/// and taken *before* any key material exists. **Nothing in this module allocates** — the
/// chaining-value stack is a fixed array (see `CvStack`) — so no path here can abort on an
/// allocation refusal, which at this point in the call would skip every wipe with the derived
/// keys and the recovered plaintext still in reach. The caller wipes both the slice and the
/// tag when it is done.
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    received_tag: &[u8; TAG_LEN],
    plaintext: &mut [u8],
) -> [u8; TAG_LEN] {
    // The parameter is `received_tag`, not `tag`: naming it `tag` shadowed this module's
    // own `tag` function, so the call below resolved to the reference.
    assert_eq!(
        plaintext.len(),
        ciphertext.len(),
        "witness: the output buffer must be the length of the ciphertext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, received_tag, &mut enc_key, &mut enc_nonce);

    keystream_xor(&enc_key, 0, &enc_nonce, ciphertext, plaintext);

    let recomputed = tag(&k_in, &k_out, nonce, aad, plaintext);
    // The derived keys are wiped here; the plaintext slice is the caller's to wipe (it is
    // written through its buffer, and under `ultra` the caller wipes it after comparing).
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    recomputed
}

/// The whole encryption, independently: writes the ciphertext into `ciphertext`
/// and returns the tag. A caller under `ultra` compares both, so a fault in the
/// main path's key derivation or keystream cannot emit a ciphertext the peer will
/// reject while the local tag check still passes.
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> [u8; TAG_LEN] {
    assert_eq!(
        ciphertext.len(),
        plaintext.len(),
        "witness: the output buffer must be the length of the plaintext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    #[allow(unused_mut)]
    let mut t = tag(&k_in, &k_out, nonce, aad, plaintext);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, &t, &mut enc_key, &mut enc_nonce);
    keystream_xor(&enc_key, 0, &enc_nonce, plaintext, ciphertext);
    #[cfg(test)]
    crate::test_fault::corrupt_witness(&mut t, ciphertext);
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    t
}

// ── v0.4: direct material, pair-only tag ─────────────────────────────────
//
// v0.4 derives the three material values exactly as v0.5 does (three
// domain-separated keyed-BLAKE3 calls) but its tag is the v0.3 two-level tag:
// `B3(k_out, DOM_TAG ‖ X)`, with no `enc_seed` in the outer input. The domain
// literals are duplicated here for the same reason the v0.5/v0.6 ones are --
// the witness shares the specification, not the crate's code -- and the unit
// test below asserts they equal v0.4's public constants.

#[cfg(feature = "v04")]
const V04_DOM_KIN: [u8; 8] = *b"XSIV-KIN";
#[cfg(feature = "v04")]
const V04_DOM_KOUT: [u8; 8] = *b"XSIV-KOU";
#[cfg(feature = "v04")]
const V04_DOM_SEED: [u8; 8] = *b"XSIV-SED";

/// v0.4 material: `k_in`, `k_out`, `enc_seed` from three keyed-BLAKE3 calls.
#[cfg(feature = "v04")]
fn material_v04(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    k_in: &mut [u8; 32],
    k_out: &mut [u8; 32],
    enc_seed: &mut [u8; 32],
) {
    let mut input = [0u8; 8 + NONCE_LEN];
    input[8..].copy_from_slice(nonce);

    input[0..8].copy_from_slice(&V04_DOM_KIN);
    keyed_xof(key, &[&input], k_in);
    input[0..8].copy_from_slice(&V04_DOM_KOUT);
    keyed_xof(key, &[&input], k_out);
    input[0..8].copy_from_slice(&V04_DOM_SEED);
    keyed_xof(key, &[&input], enc_seed);

    wipe(&mut input);
}

/// The whole v0.4 decryption, independently: writes the plaintext into
/// `plaintext` and returns the recomputed tag.
#[cfg(feature = "v04")]
pub fn decrypt_v04(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    received_tag: &[u8; TAG_LEN],
    plaintext: &mut [u8],
) -> [u8; TAG_LEN] {
    assert_eq!(
        plaintext.len(),
        ciphertext.len(),
        "witness: the output buffer must be the length of the ciphertext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material_v04(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, received_tag, &mut enc_key, &mut enc_nonce);

    keystream_xor(&enc_key, 0, &enc_nonce, ciphertext, plaintext);

    // v0.4's tag is the v0.3 two-level tag: no `enc_seed` in the outer input.
    let recomputed = tag(&k_in, &k_out, nonce, aad, plaintext);
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    recomputed
}

/// The whole v04 encryption, independently: writes the ciphertext into
/// `ciphertext` and returns the tag, so the caller can compare both.
#[cfg(feature = "v04")]
pub fn encrypt_v04(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> [u8; TAG_LEN] {
    assert_eq!(
        ciphertext.len(),
        plaintext.len(),
        "witness: the output buffer must be the length of the plaintext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material_v04(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    #[allow(unused_mut)]
    let mut t = tag(&k_in, &k_out, nonce, aad, plaintext);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, &t, &mut enc_key, &mut enc_nonce);
    keystream_xor(&enc_key, 0, &enc_nonce, plaintext, ciphertext);
    #[cfg(test)]
    crate::test_fault::corrupt_witness(&mut t, ciphertext);
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    t
}

// ── v0.5: direct material + seed-bound tag ───────────────────────────────
//
// The witness's v0.3 `material` runs HChaCha20 and two ChaCha20 blocks. v0.5
// derives the same three values by three keyed-BLAKE3 calls instead, so these
// functions exist rather than reusing that one. The domain strings are
// **duplicated as literals** for the same reason the ChaCha20/BLAKE3 constants
// are: the witness must share the specification, not the crate's code, and the
// one permitted `use crate::…` in this file is the v0.3 set. A unit test below
// asserts that these literals equal `v05`'s public constants, so a typo in one
// copy is a disagreement rather than a silent mismatch.

#[cfg(feature = "v05")]
const V05_DOM_KIN: [u8; 8] = *b"XSIV-KIN";
#[cfg(feature = "v05")]
const V05_DOM_KOUT: [u8; 8] = *b"XSIV-KOU";
#[cfg(feature = "v05")]
const V05_DOM_SEED: [u8; 8] = *b"XSIV-SED";

/// v0.5 material: `k_in`, `k_out`, `enc_seed` from three keyed-BLAKE3 calls.
#[cfg(feature = "v05")]
fn material_v05(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    k_in: &mut [u8; 32],
    k_out: &mut [u8; 32],
    enc_seed: &mut [u8; 32],
) {
    let mut input = [0u8; 8 + NONCE_LEN];
    input[8..].copy_from_slice(nonce);

    input[0..8].copy_from_slice(&V05_DOM_KIN);
    keyed_xof(key, &[&input], k_in);
    input[0..8].copy_from_slice(&V05_DOM_KOUT);
    keyed_xof(key, &[&input], k_out);
    input[0..8].copy_from_slice(&V05_DOM_SEED);
    keyed_xof(key, &[&input], enc_seed);

    wipe(&mut input);
}

/// v0.5 tag: `B3(k_out, DOM_TAG || enc_seed || X)`.
#[cfg(feature = "v05")]
fn tag_v05(
    k_in: &[u8; 32],
    k_out: &[u8; 32],
    enc_seed: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    msg: &[u8],
) -> [u8; TAG_LEN] {
    let mut head = [0u8; 8 + NONCE_LEN + 16];
    head[0..8].copy_from_slice(&DOM_PRE_W);
    head[8..8 + NONCE_LEN].copy_from_slice(nonce);
    head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());

    let mut inner = [0u8; 32];
    keyed_xof(k_in, &[&head, aad, msg], &mut inner);

    let mut outer = [0u8; 8 + 32 + 32];
    outer[0..8].copy_from_slice(&DOM_TAG_W);
    outer[8..8 + 32].copy_from_slice(enc_seed);
    outer[8 + 32..].copy_from_slice(&inner);

    let mut out = [0u8; TAG_LEN];
    keyed_xof(k_out, &[&outer], &mut out);

    wipe(&mut inner);
    wipe(&mut outer);
    out
}

/// The whole v0.5 decryption, independently: writes the plaintext into
/// `plaintext` and returns the recomputed tag.
#[cfg(feature = "v05")]
pub fn decrypt_v05(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    received_tag: &[u8; TAG_LEN],
    plaintext: &mut [u8],
) -> [u8; TAG_LEN] {
    assert_eq!(
        plaintext.len(),
        ciphertext.len(),
        "witness: the output buffer must be the length of the ciphertext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material_v05(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, received_tag, &mut enc_key, &mut enc_nonce);

    keystream_xor(&enc_key, 0, &enc_nonce, ciphertext, plaintext);

    let recomputed = tag_v05(&k_in, &k_out, &enc_seed, nonce, aad, plaintext);
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    recomputed
}

/// The whole v05 encryption, independently: writes the ciphertext into
/// `ciphertext` and returns the tag, so the caller can compare both.
#[cfg(feature = "v05")]
pub fn encrypt_v05(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> [u8; TAG_LEN] {
    assert_eq!(
        ciphertext.len(),
        plaintext.len(),
        "witness: the output buffer must be the length of the plaintext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material_v05(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    #[allow(unused_mut)]
    let mut t = tag_v05(&k_in, &k_out, &enc_seed, nonce, aad, plaintext);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, &t, &mut enc_key, &mut enc_nonce);
    keystream_xor(&enc_key, 0, &enc_nonce, plaintext, ciphertext);
    #[cfg(test)]
    crate::test_fault::corrupt_witness(&mut t, ciphertext);
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    t
}

// ── v0.6: direct material + one-block seed-bound tag ─────────────────────
//
// The same three keyed-BLAKE3 material calls as v0.5. The outer tag input is
// exactly 64 bytes (`DOM_TAG ‖ enc_seed[0..24] ‖ X`), one BLAKE3 block; the
// witness spells the 24-byte prefix explicitly rather than slicing a 32-byte
// buffer, so the one-block property is visible in the code it cross-checks.

#[cfg(feature = "v06")]
const V06_DOM_KIN: [u8; 8] = *b"XSIV-KIN";
#[cfg(feature = "v06")]
const V06_DOM_KOUT: [u8; 8] = *b"XSIV-KOU";
#[cfg(feature = "v06")]
const V06_DOM_SEED: [u8; 8] = *b"XSIV-SED";

/// v0.6 material: the same three domain-separated keyed-BLAKE3 calls as v0.5.
#[cfg(feature = "v06")]
fn material_v06(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    k_in: &mut [u8; 32],
    k_out: &mut [u8; 32],
    enc_seed: &mut [u8; 32],
) {
    let mut input = [0u8; 8 + NONCE_LEN];
    input[8..].copy_from_slice(nonce);

    input[0..8].copy_from_slice(&V06_DOM_KIN);
    keyed_xof(key, &[&input], k_in);
    input[0..8].copy_from_slice(&V06_DOM_KOUT);
    keyed_xof(key, &[&input], k_out);
    input[0..8].copy_from_slice(&V06_DOM_SEED);
    keyed_xof(key, &[&input], enc_seed);

    wipe(&mut input);
}

/// v0.6 tag: `B3(k_out, DOM_TAG || enc_seed[0..24] || X)`, a 64-byte input.
#[cfg(feature = "v06")]
fn tag_v06(
    k_in: &[u8; 32],
    k_out: &[u8; 32],
    enc_seed: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    msg: &[u8],
) -> [u8; TAG_LEN] {
    let mut head = [0u8; 8 + NONCE_LEN + 16];
    head[0..8].copy_from_slice(&DOM_PRE_W);
    head[8..8 + NONCE_LEN].copy_from_slice(nonce);
    head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());

    let mut inner = [0u8; 32];
    keyed_xof(k_in, &[&head, aad, msg], &mut inner);

    let mut outer = [0u8; 8 + 24 + 32];
    outer[0..8].copy_from_slice(&DOM_TAG_W);
    outer[8..8 + 24].copy_from_slice(&enc_seed[..24]);
    outer[8 + 24..].copy_from_slice(&inner);

    let mut out = [0u8; TAG_LEN];
    keyed_xof(k_out, &[&outer], &mut out);

    wipe(&mut inner);
    wipe(&mut outer);
    out
}

/// The whole v0.6 decryption, independently: writes the plaintext into
/// `plaintext` and returns the recomputed tag.
#[cfg(feature = "v06")]
pub fn decrypt_v06(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    received_tag: &[u8; TAG_LEN],
    plaintext: &mut [u8],
) -> [u8; TAG_LEN] {
    assert_eq!(
        plaintext.len(),
        ciphertext.len(),
        "witness: the output buffer must be the length of the ciphertext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material_v06(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, received_tag, &mut enc_key, &mut enc_nonce);

    keystream_xor(&enc_key, 0, &enc_nonce, ciphertext, plaintext);

    let recomputed = tag_v06(&k_in, &k_out, &enc_seed, nonce, aad, plaintext);
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    recomputed
}

/// The whole v06 encryption, independently: writes the ciphertext into
/// `ciphertext` and returns the tag, so the caller can compare both.
#[cfg(feature = "v06")]
pub fn encrypt_v06(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> [u8; TAG_LEN] {
    assert_eq!(
        ciphertext.len(),
        plaintext.len(),
        "witness: the output buffer must be the length of the plaintext"
    );
    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    material_v06(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    #[allow(unused_mut)]
    let mut t = tag_v06(&k_in, &k_out, &enc_seed, nonce, aad, plaintext);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    enc_material(&enc_seed, &t, &mut enc_key, &mut enc_nonce);
    keystream_xor(&enc_key, 0, &enc_nonce, plaintext, ciphertext);
    #[cfg(test)]
    crate::test_fault::corrupt_witness(&mut t, ciphertext);
    wipe(&mut k_in);
    wipe(&mut k_out);
    wipe(&mut enc_seed);
    wipe(&mut enc_key);
    wipe(&mut enc_nonce);
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The v0.3 domains are literals here and constants in the crate; a typo in either
    /// copy must fail here rather than become a wire-format change both implementations
    /// agree on. `SUBKEY_DOMAIN` is the one this matters most for: it exists to keep this
    /// derivation from colliding with XChaCha20-Poly1305's, and while it was imported the
    /// cross-check could not see a fault in it at all.
    #[test]
    fn v03_domains_match_the_public_constants() {
        assert_eq!(DOM_PRE_W, crate::DOM_PRE);
        assert_eq!(DOM_TAG_W, crate::DOM_TAG);
        assert_eq!(DOM_ENC_W, crate::DOM_ENC);
        assert_eq!(SUBKEY_DOMAIN_W, crate::SUBKEY_DOMAIN);
    }

    /// v0.4's domains are duplicated as literals above (the witness may share only the
    /// specification, and the one permitted `use crate::…` is the field widths), so pin
    /// them to the public v0.4 constants. This test is inside the module body
    /// `tests/ultra.rs` strips when it checks that the witness reaches no crate code.
    #[cfg(feature = "v04")]
    #[test]
    fn v04_domains_match_the_public_constants() {
        assert_eq!(V04_DOM_KIN, crate::v04::DOM_KIN);
        assert_eq!(V04_DOM_KOUT, crate::v04::DOM_KOUT);
        assert_eq!(V04_DOM_SEED, crate::v04::DOM_SEED);
    }

    #[cfg(feature = "v05")]
    #[test]
    fn v05_domains_match_the_public_constants() {
        assert_eq!(V05_DOM_KIN, crate::v05::DOM_KIN);
        assert_eq!(V05_DOM_KOUT, crate::v05::DOM_KOUT);
        assert_eq!(V05_DOM_SEED, crate::v05::DOM_SEED);
    }

    #[cfg(feature = "v06")]
    #[test]
    fn v06_domains_match_the_public_constants() {
        assert_eq!(V06_DOM_KIN, crate::v06::DOM_KIN);
        assert_eq!(V06_DOM_KOUT, crate::v06::DOM_KOUT);
        assert_eq!(V06_DOM_SEED, crate::v06::DOM_SEED);
    }

    // The witness's own code is allocation-free (see `CvStack`); only these tests build
    // `Vec`s, so the import lives here rather than in the module.
    use alloc::vec::Vec;

    /// Locate a disagreement: the ChaCha20 block first, then HChaCha20, then BLAKE3.
    #[test]
    fn chacha20_block_matches_the_crate() {
        let key = [0x37u8; 32];
        let nonce = [0x11u8; 12];
        for ctr in [0u32, 1, 7, u32::MAX] {
            assert_eq!(
                block(&key, ctr, &nonce),
                crate::chacha20_block(&key, ctr, &nonce),
                "ChaCha20 block disagrees at counter {ctr}"
            );
        }
    }

    #[test]
    fn hchacha20_matches_the_crate() {
        let key = [0x42u8; 32];
        let n16 = [0x5Au8; 16];
        assert_eq!(hchacha20(&key, &n16), crate::hchacha20(&key, &n16));
    }

    /// `keystream_xor` packs full 4-byte words and handles the remaining 0..=3 bytes from
    /// the next `u32` word. Exercise every tail length 0..=3 across 64-byte block boundaries.
    #[test]
    fn keystream_xor_tail_lengths_match_the_crate_keystream() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(1));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(7));
        for len in 0usize..260 {
            let input: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                .collect();
            for ctr in [0u32, 1, 0xFFFF_FFFE, 0xFFFF_FFFF] {
                let mut expected = [0u8; 320];
                for (b, chunk) in expected[..len].chunks_mut(64).enumerate() {
                    let blk = crate::chacha20_block(&key, ctr.wrapping_add(b as u32), &nonce);
                    let n = chunk.len();
                    for i in 0..n {
                        chunk[i] = input[b * 64 + i] ^ blk[i];
                    }
                }
                let mut out = alloc::vec![0u8; len];
                keystream_xor(&key, ctr, &nonce, &input, &mut out);
                assert_eq!(
                    &out[..],
                    &expected[..len],
                    "keystream mismatch at ctr={ctr} len={len}"
                );
            }
        }
    }

    /// Streaming `Hasher::update` called with irregular piece sizes (down to 1 byte)
    /// must agree with a single contiguous keyed hash.
    #[test]
    fn streaming_updates_in_irregular_pieces_match_single_update() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(5));
        for total in [0usize, 1, 63, 64, 65, 1023, 1024, 1025, 4097, 70000] {
            let data: Vec<u8> = (0..total).map(|i| (i % 249) as u8).collect();
            let mut one = Hasher::new_keyed(&key);
            one.update(&data);
            let mut expected = [0u8; 97];
            one.finalize_xof(&mut expected);
            one.wipe_state();

            for step in [1usize, 3, 7, 64, 65, 511, 1024] {
                let mut split = Hasher::new_keyed(&key);
                for piece in data.chunks(step) {
                    split.update(piece);
                }
                let mut got = [0u8; 97];
                split.finalize_xof(&mut got);
                split.wipe_state();
                assert_eq!(
                    got, expected,
                    "split XOF differs at total={total} step={step}"
                );
            }

            let mut direct = [0u8; 97];
            keyed_xof(&key, &[&data], &mut direct);
            assert_eq!(direct, expected);
        }
    }

    #[test]
    fn blake3_keyed_xof_matches_the_crate() {
        let key = [0x11u8; 32];
        // Sizes that cross BLAKE3's block (64), chunk (1024) and a few tree levels.
        for len in [
            0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 4096, 100_000,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let mut mine = [0u8; 65];
            let mut theirs = [0u8; 65];
            keyed_xof(&key, &[&data], &mut mine);
            crate::blake3_keyed_xof(&key, &data, &mut theirs);
            assert_eq!(mine, theirs, "keyed BLAKE3 XOF disagrees at length {len}");
        }
    }

    /// The same comparison at *every* length up to four chunks and a bit.
    ///
    /// The list above is enough to catch a wrong key schedule — it did, at the empty input —
    /// but not enough for the tree. This witness keeps a chaining-value stack and merges when
    /// the chunk count's low bits are zero, so the merge *pattern* depends on the number of
    /// trailing zeros of the chunk count: a bug can live at 3072 bytes (three chunks) while
    /// 2048 (two) and 4096 (four) both pass. Enumerating every length to 4200 removes that
    /// whole class where boundaries are dense, and the chunk-count powers of two above it
    /// (up to 200 chunks) exercise the merges at those boundaries. The crate's own
    /// `CV_STACK_RESERVE` is sized for the full `u64` counter, so the *deepest* merges are
    /// covered by `tests/differential_reference.rs`, not by this length sweep (measured:
    /// shrinking `CV_STACK_RESERVE` to 8 fails the differential, not this test).
    #[test]
    fn blake3_keyed_xof_agrees_at_every_length() {
        const MAX: usize = 204_807; // 200 chunks and 7 bytes
        let data: Vec<u8> = (0..MAX).map(|i| (i % 251) as u8).collect();
        let mut mine = [0u8; 65];
        let mut theirs = [0u8; 65];

        fn compare(data: &[u8], mine: &mut [u8; 65], theirs: &mut [u8; 65], len: usize) {
            let key = [0x11u8; 32];
            keyed_xof(&key, &[&data[..len]], mine);
            crate::blake3_keyed_xof(&key, &data[..len], theirs);
            assert_eq!(*mine, *theirs, "keyed BLAKE3 XOF disagrees at length {len}");
        }

        for len in 0..=4200 {
            compare(&data, &mut mine, &mut theirs, len);
        }
        // Chunk-count boundaries (1024·k) at the block and chunk edges.
        for chunks in [1usize, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 200] {
            let base = chunks * 1024;
            for delta in [0usize, 1, 63, 64, 65] {
                if base + delta <= MAX {
                    compare(&data, &mut mine, &mut theirs, base + delta);
                }
                if base >= delta {
                    compare(&data, &mut mine, &mut theirs, base - delta);
                }
            }
        }
    }

    /// The cross-checks above feed the primitives **constant-byte** keys and nonces
    /// (`[0x11; 32]`, `[0x37; 32]`, `[0x5A; 16]` -- the HChaCha20 nonce, which is the only
    /// `0x5A` constant in this file; the 24-byte nonces those tests use are generated by
    /// `from_fn`, not constant-byte). With every byte equal, permuting
    /// the words during unpacking leaves the assembled words identical, so those tests
    /// cannot see the order at all. The end-to-end cross-check in `src/lib.rs` *is*
    /// sensitive to it in `block` and `Hasher::new_keyed`, because their inputs are the
    /// derived subkey and `k_in`/`k_out` — not constant-byte. That also reaches
    /// `hchacha20` whenever a composite test uses a non-constant key, so a permuted
    /// `hchacha20` word order does *not* pass every existing test. Permuting its key
    /// words (`s[4 + i]` → `s[4 + (7 - i)]`) leaves the tests in this module that only
    /// use constant-byte keys green — none of them feeds `hchacha20` distinct bytes — but
    /// under the same mutation `cargo test --release --features ultra --lib` fails the
    /// composite tests that do (the three `test_xchacha20_blake3_siv_kat_*` cases,
    /// `test_avalanche_single_bit_flip`,
    /// `test_all_accelerated_paths_agree_on_a_boundary_corpus`,
    /// `test_random_helpers_produce_usable_output`, `test_tag_binds_both_derived_keys`) as
    /// `AuthenticationFailed` from the `ultra` encrypt/decrypt cross-check rather than as a
    /// named site; `tests/ultra.rs::ultra_still_round_trips_rejects_a_forgery_and_generates_keys`
    /// fails the same way. (The exact pass/fail counts drift as tests are added, so the
    /// mutation's *effect* is what is stated.) What this test adds is the unit-level witness of the unpacking:
    /// the failure
    /// lands on the `hchacha20` comparison itself, with both values, so the word order
    /// is named where it lives instead of surfacing as "the witness disagrees". It runs
    /// the comparisons on distinct bytes, so the unpacking order in every one of the
    /// three sites is actually exercised.
    #[test]
    fn matches_the_crate_on_distinct_key_and_nonce_bytes() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        let nonce: [u8; NONCE_LEN] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));

        // The two primitives, whose word unpacking the constant-byte tests cannot check.
        let n12: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(1));
        let n16: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(2));
        for ctr in [0u32, 1, 7, 0x1234_5678, u32::MAX] {
            assert_eq!(
                block(&key, ctr, &n12),
                crate::chacha20_block(&key, ctr, &n12),
                "distinct-byte ChaCha20 block disagrees at counter {ctr}"
            );
        }
        assert_eq!(hchacha20(&key, &n16), crate::hchacha20(&key, &n16));

        // The keyed hash, whose key is unpacked into the initial chaining value.
        for len in [0usize, 1, 63, 64, 65, 1024, 1025, 4096] {
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let mut mine = [0u8; 65];
            let mut theirs = [0u8; 65];
            keyed_xof(&key, &[&data], &mut mine);
            crate::blake3_keyed_xof(&key, &data, &mut theirs);
            assert_eq!(
                mine, theirs,
                "distinct-byte keyed XOF disagrees at length {len}"
            );
        }

        // And the whole construction, so the derivation (which unpacks the key through
        // `hchacha20` and the subkey nonce) is covered end to end, not just the pieces.
        for len in [0usize, 1, 64, 65, 1024, 1025, 4096] {
            let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let aad: Vec<u8> = (0..17).map(|i| (i % 241) as u8).collect();
            // The crate root's `encrypt` is v0.6's since the default moved; this is the
            // v0.3 witness, so it is compared against `v03::encrypt`.
            let (ct, tag) = crate::v03::encrypt(&key, &nonce, &aad, &pt).unwrap();
            let mut w_ct = alloc::vec![0u8; ct.len()];
            let w_enc_tag = encrypt(&key, &nonce, &aad, &pt, &mut w_ct);
            assert_eq!(
                w_enc_tag, tag,
                "distinct-byte witness tag disagrees at length {len}"
            );
            assert_eq!(
                w_ct, ct,
                "distinct-byte witness ciphertext disagrees at length {len}"
            );
            let mut w_pt = alloc::vec![0u8; ct.len()];
            let w_tag = decrypt(&key, &nonce, &aad, &ct, &tag, &mut w_pt);
            assert_eq!(w_pt, pt, "distinct-byte witness plaintext at length {len}");
            assert_eq!(w_tag, tag, "distinct-byte witness tag at length {len}");
        }
    }
    /// The chunk counter is the one boundary the public API cannot reach (`MAX_MSG_SIZE` is
    /// 2^38 bytes, so `chunk_counter` stays below 2^28) and the one the two implementations
    /// could disagree about without a public input noticing: this witness advances the
    /// counter with `wrapping_add`, as the fork does after V-03, so a debug build does not
    /// panic at `u64::MAX` while the fork's own arithmetic wraps.
    ///
    /// The comparison is against the fork's `guts::ChunkState`, the only constructor in
    /// either implementation that can name an arbitrary chunk counter. It supports regular
    /// hash mode only, so both sides run unkeyed (BLAKE3's IV, no flags); the counter
    /// arithmetic under test is the same in both modes.
    #[test]
    #[allow(deprecated)]
    fn the_chunk_counter_agrees_with_the_fork_at_u64_max() {
        let data = [0x33u8; 1024];
        for counter in [0u64, 1, (1 << 32) - 1, 1 << 32, u64::MAX] {
            let mut mine = ChunkState::new(&BLAKE3_IV, counter, 0);
            mine.update(&data);
            let mine_cv = mine.output().chaining_value();

            let theirs = {
                let mut state = blake3::guts::ChunkState::new(counter);
                state.update(&data);
                let hash = state.finalize(false);
                let mut words = [0u32; 8];
                for (w, b) in words.iter_mut().zip(hash.as_bytes().chunks_exact(4)) {
                    *w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                }
                words
            };
            assert_eq!(
                mine_cv, theirs,
                "the chunk CV disagrees with the fork at chunk counter {counter}"
            );
        }
    }
}
