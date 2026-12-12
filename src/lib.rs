//! XChaCha20-BLAKE3-SIV — Misuse-resistant, key- and context-committing AEAD
//!
//! A 24-byte-nonce (192-bit) AEAD that combines XChaCha20-style nonce extension
//! with a **keyed BLAKE3** MAC.  There is no published specification for this
//! construction; it is this crate's own composition of the two primitives.
//!
//! # The construction
//!
//! ```text
//! K (256-bit)   N (192-bit)   A (associated data)   M (message)
//!
//! 1. subkey = HChaCha20(K, N[0..16])
//!    b0     = ChaCha20_keystream(subkey, 0, "XSIV" || N[16..24])      64 B
//!    b1     = ChaCha20_keystream(subkey, 1, "XSIV" || N[16..24])      64 B
//!    k_in   = b0[0..32]   k_out = b0[32..64]   enc_seed = b1[0..32]
//!
//! 2. X   = BLAKE3_keyed(k_in,  "XSIV-PRE" || N || le64(|A|) || le64(|M|) || A || M)  32 B
//!    tag = BLAKE3_keyed(k_out, "XSIV-TAG" || X)                                      65 B
//!
//! 3. km      = BLAKE3_keyed(enc_seed, "XSIV-ENC" || tag)               44 B
//!    enc_key = km[0..32]             enc_nonce = km[32..44]
//!
//! 4. C = ChaCha20(enc_key, 0, enc_nonce, M)
//! ```
//!
//! SIV: the tag is computed first, and the per-message encryption key and nonce
//! are derived from it.  Decryption reverses steps 3 and 4, recomputes the tag
//! from the recovered plaintext, and compares all 65 bytes in constant time.
//!
//! Three details are load-bearing rather than incidental:
//!
//! * **Domain separation in the subkey derivation.**  [`SUBKEY_DOMAIN`] sits in
//!   the first 4 bytes of the derivation block's ChaCha20 *nonce* (counter 0),
//!   where XChaCha20-Poly1305 leaves NUL padding.  Without it the same
//!   `(key, nonce)` would produce the same HChaCha20 subkey and the same counter-0/1
//!   blocks as XChaCha20-Poly1305's Poly1305 key and first data block, coupling the
//!   two schemes' derivations. The message keystream here is *not* one of those
//!   blocks — it is derived through the tag KDF — and the master key is still reused
//!   if a protocol uses one key for both; the domain separates the derived material.
//! * **The tag is computed in two levels, and no hash message contains the master
//!   key.**  The inner hash absorbs the public context (nonce, lengths, AAD,
//!   message) under `k_in`; the outer turns that 32-byte digest into the tag under
//!   the independent key `k_out`.  This is the NMAC shape.  A *single* level keyed
//!   by `mac_key` would need `K` in its input to stay committing — but then the
//!   hash's key and a 32-byte substring of its input are two correlated functions of
//!   one secret, a key-dependent-input step that no reduction from "keyed BLAKE3 is
//!   a PRF" covers (`SECURITY-ANALYSIS.md` §2.1, node L3.6).  Two levels remove the
//!   correlation: neither hash call has a secret in its *message* — the inner one
//!   absorbs the public context, and the outer one's message is the inner digest,
//!   which the cascade step (L1.3) covers.  It does **not**, however, widen the
//!   equal-material route: for a fixed nonce, all three derived values are functions
//!   of the single 256-bit `subkey = HChaCha20(K, N₁)`, so two keys agreeing on the triple
//!   need a `subkey` collision — a `2^128` birthday, the same order as the tag's own
//!   collision bound, not a 768-bit one.  (In revision `v0.2` the `K`-in-input step
//!   neutralised that route; the two-level tag does not, so a subkey collision now
//!   yields one ciphertext that opens under both keys — to the *same* plaintext,
//!   because identical material means identical keystreams.  That is the
//!   **key-commitment** half of the *attacker-chosen* game; the different-message
//!   (salamander) half needs `KS₁ ≠ KS₂` and is the one Theorem 5 bounds:
//!   `Pr[CMT-3] ≤ q²/2^512` under A6⁺ (A6's 512-bit joint-map instance),
//!   `≈ 2^256` and tight, since the known construction reaches it.  The *target* bound — a given
//!   ciphertext, `≈ 2^-256` per candidate key, the 256-bit `subkey` preimage — has
//!   the same value in both revisions; only its object moved from the tag to the subkey.)
//! * **Both lengths are encoded and every field is fixed width.**  BLAKE3 is not
//!   vulnerable to length extension (its finalisation is flagged, unlike
//!   Merkle–Damgård constructions), but `A || M` alone would be ambiguous:
//!   `("ab", "c")` and `("a", "bc")` would hash identically.
//!
//! This is **not** the c2sp.org ChaCha20-Poly1305-SIV construction: it does not
//! use Poly1305, its tag is 65 bytes rather than 32, and it is not interoperable
//! with anything.
//!
//! The public API exposes **only the 24-byte-nonce** entry points.  Three flavours
//! are available:
//!
//! * Allocating: [`encrypt`] / [`decrypt`].
//! * Allocating under a caller's length policy: [`decrypt_bounded`], which checks
//!   the ciphertext bound *before* allocating the plaintext buffer, and
//!   [`decrypt_bounded_with_aad`], which additionally bounds the AAD with its own
//!   limit (the AAD is not message-sized, so reusing the ciphertext bound for it
//!   would reject a legitimate small message with a large context).  These are the
//!   entry points for input whose length came from a network peer; see the note on
//!   [`decrypt`].
//! * Detached, in-place: [`encrypt_in_place_detached`] /
//!   [`decrypt_in_place_detached`], for protocols that keep the tag separate or
//!   want to avoid a second allocation.  They do not allocate the message buffer,
//!   but they are **not allocation-free**: `derive_tag` tries one contiguous buffer when
//!   `48 + aad.len() + msg.len()` lands in `TAG_CONCAT_MIN..=TAG_CONCAT_LIMIT`
//!   (2 KiB..64 KiB; with an empty AAD that is message lengths 2000..=65488, and
//!   every AAD byte moves both ends down by one),
//!   falling back to the three-part hash if the allocator refuses, and under
//!   `ultra` `decrypt_in_place_detached` allocates two witness buffers fallibly,
//!   so it can return [`Error::AllocationFailed`].  The message-sized buffers are
//!   all fallible — the fast path falls back to the three-part hash, and the
//!   witness buffers return an error — so none of these entries aborts on a
//!   refusal of one; "allocation-free" is nevertheless the wrong word for them.
//!   See the type docs for both.
//!
//! Key properties:
//!
//! - 520-bit tag (65 bytes), committing **against a given ciphertext** (the *target*
//!   game; the literature's CMT-1/CMT-3 are *attacker-chosen*, a different game whose key
//!   and context routes are tight at `2^128` in the table below and whose different-message
//!   route is `≈ 2^256`, bounded by Theorem 5 (`q²/2^512`, tight under A6⁺)): an attacker must reproduce a *fixed* value, but
//!   that value is the 256-bit `subkey = HC(K′, N₁)` under A2′ (the hidden-key subkey preimage
//!   statement for the derived map), not the 520-bit tag — an event of
//!   probability `≈ 2^-256` per candidate key, so a full sweep of the key space expects
//!   `≈ 1` second key in the key space (existence `≈ 0.63`; a game that requires one
//!   *output* key different from `K₁` has `≈ 0.368`), i.e. key-search level.  The width does **not**
//!   set this bound.  Read the "Security level" section
//!   below before relying on a number: this crate advertised `2^260` for these for a
//!   while, and that was wrong — the tag is a function of a 256-bit chaining value, so
//!   what it *collides* at is `2^128`, well below the key.
//! - SIV mode: tag computed before encryption, nonce-misuse resistant
//! - Fault-injection hardening, **on by default** (the `hardened` feature): the
//!   accept/reject decision becomes a second, independently *shaped* comparison over
//!   the same two values, with its own branch, so a single skipped instruction cannot
//!   accept a forgery — and the outcome is fail-closed, so skipping the decision call
//!   cannot either.  It defends the decision and nothing else, it is not validated on a
//!   fault-injection bench, and it costs +25% at 64 B, +24% at 256 B, +23% at 1 KiB,
//!   +11% at 4 KiB, within the noise floor from 16 KiB up (measured against
//!   `--no-default-features`, which gives the single-gate build back). See README.md
//!   ("The `hardened` decision — on by default") for the table of what it covers and
//!   what it does not.
//! - Constant-time operations: the tag is compared in constant time (`subtle`'s
//!   `ConstantTimeEq`, plus an independently shaped fold under the `hardened`
//!   default) and decryption is decrypt-then-verify (SIV requires the plaintext to
//!   recompute the tag, so verify-then-decrypt is not possible).  See the
//!   "Side channels" section below for what has actually been checked.
//! - Zeroization of sensitive material, including the returned [`Plaintext`],
//!   which wipes itself on drop, and BLAKE3's internal state, which holds the
//!   keyed-BLAKE3 key material (`k_in`/`k_out`/`enc_seed`) and is not cleared
//!   *automatically* on drop (the code clears it explicitly; see below).
//! - Typed errors via [`Error`]; no stringly-typed failures
//!
//! # Security level
//!
//! | Property | Strength | Determined by |
//! | --- | --- | --- |
//! | Confidentiality | 256-bit | the ChaCha20 key |
//! | Forgery resistance | **256-bit** | BLAKE3 keyed mode as a PRF over a 256-bit key |
//! | Key commitment against a given ciphertext | **`≈ 2^-256` per candidate key under A2′** — `≈ 1` second key over the whole key space (the *target* game) | the 256-bit `subkey` the tag and the keystream are both derived from, **not** the tag's width |
//! | Context commitment (AAD, nonce fixed) | **`≈ 2^256`** target / **`2^128`** attacker-chosen | the 256-bit inner digest the AAD feeds, not the tag's width; a nonce change is a different game (it re-derives the keys and is hashed into `X`), so a given `(C,T)` is bounded by the `k_out`+`X` route at ≤`2^-320` over the 2^192 nonce space (the direct 520-bit tag match is `2^-328`), not this `X`-preimage route |
//! | Attacker-chosen commitment (the literature's CMT-1/CMT-3) | **key route `2^128`, AAD-context route `2^128`** — both with identical plaintexts and both tight; the different-message salamander is **`≈ 2^256`**, tight under A6⁺ (`Pr[CMT-3] ≤ q²/2^512`) | the `subkey` collision and the inner-digest collision, each a birthday; a nonce-only `subkey` collision alone does not complete because `N₁` is in `X` |
//! | Collision resistance of the tag | **2^128** | the 256-bit chaining value the tag is a function of, not the tag's width |
//! | Keystream reuse (the two-time-pad event) | **2^128** | the per-message key pair is derived from the tag, so two tags that collide under one nonce force the same keystream; a tag collision is an inner-digest (`X`) collision, and `X` is BLAKE3's 256-bit chaining value — the 65-byte width does not raise it. The event costs an observer nothing once it happens (`SECURITY-ANALYSIS.md` §3's Corollary, §5.1) |
//!
//! **Forgery: 256 bits is the ceiling, not a choice.**  Forgery resistance is
//! bounded by the key's entropy; with a 256-bit key it cannot exceed 256 bits,
//! and a longer tag does not raise it.  **Nor does it raise collision
//! resistance**: the tag is a function of a 256-bit chaining value, so a
//! collision costs `2^128` by birthday whatever the output length is.  (Commitment
//! *against a given ciphertext* is not a birthday property at all — see below.  The
//! attacker-chosen routes in the table above **are** birthdays, and the table prices
//! them as such.)
//!
//! **Commitment: a *target* property, not a birthday one — and the width is not what sets
//! it.** A second key that opens a given ciphertext must reproduce a fixed value, and that
//! value is the 256-bit `subkey = HC(K′, N₁)`: it fixes `k_in`, `k_out` and `enc_seed`, and
//! with them the derived key pair, the recovered message, the inner digest and the tag.  So
//! the event is `≈ 2^-256` per candidate key, and a full sweep of the `2^256` key space
//! expects `≈ 1` second key (existence `≈ 0.63`; a one-output game `≈ 0.368`) — key-search
//! level, the same tier as the context route.  The "pure tag" route is bounded by the tag's
//! *effective state*, not by its 65 bytes: `2^-512` per candidate for the one-block
//! `(k_out, X)` state, which the `subkey` route dominates
//! above 256 bits. At 32 bytes the pure tag route would tie the `subkey` route (both
//! are `2^-256` per candidate, so their union expects `≈ 2` second keys), and below 32
//! bytes it becomes the binding object: a 16-byte tag is `2^-128` per candidate and
//! therefore the thing to hit.  What the width does *not* buy is collision resistance
//! (`2^128`, the birthday of the chaining value the tag is a function of), forgery
//! resistance (`2^256`, bounded by the key), or the target bound, which is `subkey`-bound.
//! [`TAG_LEN`]'s own docs carry both arguments, and
//! `SECURITY-ANALYSIS.md` §4.5 the derivation; the format is frozen at revision `v0.3`,
//! which is a reason the width cannot move, not the reason it is wide.
//!
//! These rest on BLAKE3 being a secure PRF and collision-resistant and on
//! ChaCha20 being a secure stream cipher: standard, heavily analysed assumptions,
//! but assumptions.  This particular composition has no public specification and
//! has not been independently analysed.
//!
//! # Side channels
//!
//! The cryptographic code paths contain **no secret-dependent memory indexing,
//! and no secret-dependent branch except three, each of which is named here**.
//! Every other secret-derived quantity is handled with straight-line arithmetic
//! or `subtle` primitives:
//!
//! * Tag comparison — constant time over all [`TAG_LEN`] (65) bytes: `subtle`'s
//!   `ConstantTimeEq`, and under the `hardened` default a second, independently
//!   shaped fold (`ct_eq_independent`) over the same bytes.
//! * [`Plaintext`] equality — every `PartialEq` impl routes through
//!   `ConstantTimeEq`, so comparing a decrypted secret against an expected
//!   value does not leak its matching prefix.  A length mismatch is not
//!   secret-dependent.
//! * ChaCha20/HChaCha20 use only ARX operations — no tables, hence nothing to
//!   index with a secret.
//! * BLAKE3 is likewise ARX with no data-dependent lookups.  Its `pure` backend
//!   selects a SIMD kernel at run time from CPU features, which is
//!   data-independent: the dispatch depends on the CPU, not on any secret.
//!
//! The three secret-dependent branches, stated rather than glossed:
//!
//! 1. **The SIV accept/reject decision** (`accept_or_reject`).  SIV decrypts
//!    before it verifies, so "does this ciphertext authenticate?" is a branch on
//!    secret-derived data.  It is unavoidable — that one bit is exactly what the
//!    mode is designed to reveal — and it is isolated in a function of its own,
//!    `#[inline(never)]`, so `tests/ctgrind.supp` can permit this one function and
//!    nothing else.  In the `hardened` default that function holds *two* such
//!    branches (`gate0` and `gate1`; the latter consumes a second, independently
//!    shaped constant-time fold), and the same suppression covers both.  See that
//!    file and `tests/ctgrind.rs`.
//! 2. **`locked::check_integrity`** (the `locked`/`ultra` layer).  It compares an
//!    integrity tag of the stored key against the stored value in constant time
//!    and then *branches* on the result, panicking when they differ.  The branch
//!    is on a value derived from the key, so it is a secret-dependent branch —
//!    but under no-fault operation it is never taken, so it reveals only whether
//!    corruption was detected, never a bit of the key, and it is the crate's
//!    deliberate fail-stop (`LockedKey::as_bytes` documents why).  It carries no
//!    data-dependent *comparison*: the `ct_eq` feeding it is constant-time.
//! 3. **The `ultra` witness's agreement check** reduces to the same decision as (1),
//!    through an independent implementation. The comparison itself is in the crate, at the
//!    entry points that run the witness — `encrypt`, `decrypt`, `encrypt_in_place_detached`
//!    and `decrypt_in_place_detached` here, and the same four in each of `src/v04.rs`,
//!    `src/v05.rs` and `src/v06.rs` — not in `src/witness.rs`, which contains no `Choice`
//!    and no `Result` at all: it computes a tag (and, on the encryption side, a ciphertext)
//!    and hands them back, and the crate compares them. The list does not
//!    name "`witness`'s `Choice`/`Result` handling", because that code does not exist
//!    (`tests/ultra.rs::the_witness_shares_only_the_specification_with_the_crate` forbids
//!    `subtle::` in that file, which is what keeps the two implementations independent).
//!
//! Three caveats, stated plainly:
//!
//! 1. **This is an argument about the source and the generated machine code,
//!    not a proof.**  Kani's harnesses cover *functional* correctness; they
//!    cannot establish timing independence, because CBMC has no timing model.
//!    The branch-freedom claims above are backed by inspecting the release
//!    assembly of the ChaCha20 entry points, where the only conditional jumps
//!    are the loop bounds of the zeroization helpers (alignment-dependent, not
//!    value-dependent).
//!
//! 2. **Cache-timing effects are not addressed.**  The SIMD backends
//!    (`x86_simd`, `aarch64_simd`) are data-independent in the sense above, but
//!    no claim is made about microarchitectural leakage, and a full
//!    constant-time argument would need tooling this crate does not run.
//!
//! 3. **The guarantees hold in release builds.**  `subtle`'s `Choice` runs
//!    invariant checks in debug builds (`debug_assert!` on the underlying
//!    byte), which introduce branches; that crate documents itself as intended
//!    for release mode.  `verify.sh` therefore runs `cargo test --release`, and
//!    a debug build should be treated as development-only, not as something to
//!    handle real secrets.  This is a property of the dependency, not of any
//!    code in this crate — but an audit measured a second, larger reason: an
//!    opt-level-0 build spills whole secrets to dead stack frames (up to six
//!    complete copies of `k_out`, five of `enc_seed`, on the decrypt path and the
//!    64-byte encrypt path, where the release profile shows none of that), and a
//!    leaked `enc_seed` plus the public tag reconstructs the per-message key
//!    material.  Release builds are the profile every guarantee in this document
//!    is about; debug is for development.
//!
//! Secret material is wiped with `write_volatile` through the internal
//! `zeroize_array`/`zeroize_slice` helpers, which the compiler cannot elide.
//! BLAKE3's own state holds the MAC key and cannot be reached from here, so its
//! `zeroize` feature is enabled and the state is cleared explicitly.
//!
//! Test vectors:
//! - XChaCha20 / HChaCha20: draft-irtf-cfrg-xchacha-03 §2.2.1 / §A.2.1 / §A.3.1
//! - ChaCha20 block: RFC 8439 §2.3.2
//! - keyed BLAKE3: BLAKE3's official `test_vectors.json`
//! - XChaCha20-BLAKE3-SIV (public API): generated by the independent reference
//!   implementation in `tools/ref_impl.py`, which self-checks against the RFC 8439
//!   block vector, the draft's §2.2.1 HChaCha20 vector and BLAKE3's official keyed
//!   vectors before emitting anything. (The draft's §A.2.1 / §A.3.1 vectors are
//!   pinned by the in-crate KAT tests below, not by the reference.) See the KAT
//!   tests.
//!
//! References:
//! - <https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/> (HChaCha20 / XChaCha20)
//! - RFC 8439 (ChaCha20 and Poly1305)
//! - <https://github.com/BLAKE3-team/BLAKE3> (the keyed mode used for the MAC)
//!
//! # Formal verification
//!
//! Construction properties (buffer wiping, counter sequencing, length limits, the
//! tag's input layout and its MAC argument shapes) are proved with Kani bounded
//! model checking over the concrete instantiations the harnesses name -- CBMC proves
//! per instantiation, not over a symbolic length, and the `proofs` module lists which
//! lengths it does and does not cover; the harnesses are compiled only under
//! `cfg(kani)`.
//!
//! ```text
//! cargo kani -Z stubbing
//! ```
//!
//! The `-Z stubbing` flag is **required**.  Several harnesses use
//! `#[kani::stub]` to replace the ChaCha20 permutation, the zeroization helper
//! and the BLAKE3 context-commitment hash with cheap stand-ins; without the flag
//! Kani rejects the attribute and the suite fails to compile.  See the `proofs`
//! module documentation for the cost model behind the harness sizes, and for
//! which of those stubs are honest abstractions rather than placeholders.

#![no_std]
// Public API items are documented; this keeps it that way under CI's `-D warnings`.
// Scoped to the library deliberately: `criterion_group!`/`criterion_main!` expand to
// public items in the benches, which cannot carry docs.
#![warn(missing_docs)]

extern crate alloc;

// `vec!` is only used by the tests. The library's own buffers go through
// `alloc_zeroed` (fallible on purpose); `derive_tag`'s contiguous fast path tries
// `try_reserve_exact` and falls back to the three-part hash when the allocator
// refuses, and `locked`'s `Page::new` turns a null return into `Err(ENOMEM)` rather
// than aborting. Not *every* allocation goes through `alloc_zeroed`: the fast path
// uses a non-aborting reservation.
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Test-only instrumentation, compiled out of every non-test build.
///
/// It exists so that "the `dual-mac` layer actually runs" can be asserted as
/// *behaviour* rather than by grepping the source for a `#[cfg]` string.  The
/// source-text version passed in every configuration, which is how the three
/// defects in the `locked` module (wrong `madvise` arity, wrong `MADV_DONTDUMP`
/// value, unaligned `madvise` range) survived a suite that claimed to test the
/// layer: the one assertion that touched it could not fail.
#[cfg(test)]
extern crate std;

/// Fault injection for the tests that must reach a rejection.
///
/// The `ultra` rejection arms — the two per gate, in every entry point — are the paths
/// that decide a forgery is refused, and no ordinary input reaches them: they need the
/// independent implementation to disagree, which cannot happen without a fault. So they
/// had no test and no coverage, and "the arms wipe what they must and return
/// `AuthenticationFailed`" was a claim about source text rather than an observed
/// behaviour. This module lets a test create the disagreement, in one of four shapes,
/// thread-locally so parallel tests cannot see each other's mode. It is `#[cfg(test)]`
/// only: nothing here is compiled into any build a consumer can produce.
// `dead_code` is allowed because which of these a build uses depends on the feature
// set: without `ultra` there is no witness to corrupt and no slice fold to break, and
// the module still has to compile for the configurations that do not reach them.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod test_fault {
    std::thread_local! {
        static MODE: core::cell::Cell<u8> = const { core::cell::Cell::new(0) };
    }

    pub(crate) const OFF: u8 = 0;
    /// The witness's tag is corrupted after it is computed, so the tag gate disagrees.
    pub(crate) const CORRUPT_TAG: u8 = 1;
    /// The witness's ciphertext is corrupted, so the tag gate agrees and the ciphertext
    /// gate disagrees.
    pub(crate) const CORRUPT_CIPHERTEXT: u8 = 2;
    /// The tag-shaped fold answers "different", so the first gate agrees and the second
    /// does not — the `decision1` arm.
    pub(crate) const BREAK_TAG_FOLD: u8 = 3;
    /// The same for the slice-shaped fold, which the ciphertext gate uses.
    pub(crate) const BREAK_SLICE_FOLD: u8 = 4;

    pub(crate) fn set(mode: u8) {
        MODE.with(|m| m.set(mode));
    }

    pub(crate) fn mode() -> u8 {
        MODE.with(|m| m.get())
    }

    /// Corrupt a witness output under the current mode. Called from `src/witness.rs`'s
    /// encryption entry points, which is the only place a witness answer exists before a
    /// gate compares it.
    pub(crate) fn corrupt_witness(tag: &mut [u8; crate::TAG_LEN], ciphertext: &mut [u8]) {
        match mode() {
            CORRUPT_TAG => tag[0] ^= 1,
            CORRUPT_CIPHERTEXT if !ciphertext.is_empty() => ciphertext[0] ^= 1,
            _ => {}
        }
    }

    pub(crate) fn break_tag_fold() -> bool {
        mode() == BREAK_TAG_FOLD
    }

    pub(crate) fn break_slice_fold() -> bool {
        mode() == BREAK_SLICE_FOLD
    }
}

#[cfg(test)]
pub(crate) mod test_counters {
    std::thread_local! {
        /// Number of times `derive_tag` has been entered **on this thread**.
        ///
        /// Thread-local, not a global counter: `cargo test` runs tests in parallel
        /// threads, so a process-wide counter is incremented by every other test that
        /// encrypts anything, and the deltas a counting test measures become noise.
        /// This is measured, not guessed -- the first version was a global `AtomicUsize`
        /// and passed in one configuration and failed in another depending on
        /// scheduling.
        pub static DERIVE_TAG_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };

        /// Post-wipe key bytes captured from inside `Key::drop` on this thread.
        ///
        /// Reading a value's storage after `drop_in_place` is not legal in Rust's
        /// abstract machine, even for `u8` storage. Capturing the live array *inside*
        /// `Drop`, after `zeroize` has run, tests the same property without forming a
        /// reference to uninitialized or deinitialized storage.
        pub static KEY_DROP_LAST: core::cell::Cell<Option<[u8; crate::KEY_LEN]>> =
            const { core::cell::Cell::new(None) };
    }

    pub(crate) fn record_key_drop(bytes: &[u8; crate::KEY_LEN]) {
        KEY_DROP_LAST.with(|slot| slot.set(Some(*bytes)));
    }

    pub(crate) fn take_key_drop_witness() -> Option<[u8; crate::KEY_LEN]> {
        KEY_DROP_LAST.with(|slot| slot.replace(None))
    }
}

// ── Constants ────────────────────────────────────────────────────────

/// Maximum message size: 2^38 bytes (256 GiB), matching the c2sp.org A_MAX/P_MAX
/// limit this crate inherited.  It must not be raised: 2^38 is exactly 2^32
/// ChaCha20 blocks, so the last block uses counter `u32::MAX` and one block more
/// would wrap and reuse keystream. The compile-time assertion below enforces that,
/// `tests/counter_range.rs` pins the call-site arithmetic, and
/// `test_length_guard_rejects_oversized_inputs` exercises the accepted maximum and the
/// first rejected length directly (the block-counter relationship is
/// `test_counter_range_covers_the_maximum_message_and_stops_there`).
///
/// Public so a caller can reject an input *before* reading or allocating it.  The
/// AEAD cannot bound what it is handed: [`decrypt`] allocates a buffer as large as
/// its ciphertext argument, so a service that trusts a length field off the wire
/// is exposed to a memory-exhaustion request no matter what this crate does.
/// Checking the length against this constant, before reading the body, is the
/// cheap place to stop that. Compare lengths as `u64` (`len as u64 >
/// MAX_MSG_SIZE`): on a 32-bit target `MAX_MSG_SIZE as usize` truncates to zero,
/// and the format ceiling is not representable as a `usize` there at all.
pub const MAX_MSG_SIZE: u64 = 1u64 << 38;

// The limit and the block counter are two halves of one fact, so they are bound by a
// `const` assertion: a limit that is not a whole number of blocks, or that would need
// more blocks than the counter has values, fails to *compile*. `MAX_MSG_SIZE` is exactly
// 2^32 ChaCha20 blocks, so the last block of a maximum-length message uses counter
// `u32::MAX` -- and one block more would wrap it
// (`ctr = ctr.wrapping_add(1)` in every keystream path, SIMD included) and reuse the
// keystream inside a single message, silently. `src/proofs.rs` proves the same
// arithmetic with Kani, but a proof in the Formal job is a different thing from a build
// that refuses to happen.
const _: () = {
    assert!(
        MAX_MSG_SIZE % CHACHA20_BLOCK as u64 == 0,
        "the length limit must be a whole number of ChaCha20 blocks"
    );
    assert!(
        MAX_MSG_SIZE / CHACHA20_BLOCK as u64 <= u32::MAX as u64 + 1,
        "the length limit needs more blocks than the ChaCha20 counter has values: the \
         last block would wrap to counter 0 and reuse keystream within one message"
    );
};

// The fault-model layers are a bundle, and the bundle is declared in `Cargo.toml`'s feature
// edges (`dual-mac = ["hardened"]`, `ultra = [... "hardened" ... "dual-mac" ...]`), not in
// this file. A *user* cannot violate them — Cargo resolves features additively, so
// `--no-default-features --features dual-mac` turns `hardened` on — which is exactly what
// makes the invariant easy to lose in a *hand-edit*: drop `"hardened"` from one of those
// lists and the layer compiles against a build with the gates absent, where it does nothing,
// while every job that only builds `--features ultra` stays green (it gets `hardened` from
// `default` whether the edge is there or not). `Cargo.toml` records that this happened once
// and was measured — the degraded build "compared it against nothing, and warned that the
// comparison was dead code". This turns that state into a compile error in the one
// configuration that can reach it: the CI matrix builds
// `--no-default-features --features dual-mac`, which is the same feature set as
// `--features dual-mac` today and stops being so the moment an edge goes missing.
#[cfg(all(
    any(feature = "dual-mac", feature = "ultra"),
    not(feature = "hardened")
))]
compile_error!(
    "`dual-mac` and `ultra` must imply `hardened`: their gates live in the `hardened` \
     decision, so a build with them on and `hardened` off silently compiles the layer \
     against a decision that does not contain it. Check the `[features]` edges in \
     Cargo.toml."
);

/// ChaCha20 block size (64 bytes).
const CHACHA20_BLOCK: usize = 64;

/// Key length: 32 bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// Tag length: 65 bytes (520 bits).
///
/// # What this width does and does not buy
///
/// The width is chosen for commitment, not collision resistance: an `n`-bit tag does not cap
/// commitment at `2^(n/2)`. The tag has to be at least 32 bytes (256 bits) for the scheme to
/// be *committing*; 32 bytes sits exactly at the 256-bit level. Commitment is a *target*;
/// collisions are a separate matter where a 256-bit state, not the tag's width, sets the
/// bound. Keyed BLAKE3's XOF output is
/// `compress(cv, tail, |tail|, counter, flags | ROOT)` — a function of the **256-bit chaining
/// value**, the final block, its length, the counter and the flags — so two inputs that agree on
/// that state produce byte-identical tags *of any length*.
///
/// So, concretely (see `SECURITY-ANALYSIS.md` §4.5 for the argument and §5 for what a
/// refutation would look like):
///
/// * **the width is not what makes it committing — the 256-bit `subkey` is.** A candidate key
///   that is not the real one opens a given ciphertext by reproducing `subkey = HC(K′, N₁)`
///   under A2′ (the hidden-key preimage statement for that derived map),
///   at `≈ 2^-256` per candidate, so enumerating the whole `2^256` key space expects `≈ 1`
///   second key (existence `≈ 0.63`; a one-output game `≈ 0.368`): key-search level. The
///   "pure tag" route is bounded by the tag's *effective state* — `2^-512` per candidate
///   for the one-block `(k_out, X)` state — not by its 65 bytes, and the `subkey` route
///   dominates it. What the width keeps is that that route is never
///   the cheapest one — a 32-byte tag would sit exactly at the 256-bit level, and a 16-byte one
///   (the short-tag SIV family's setting) would be `2^-128` per candidate. A revision therefore
///   cannot shorten the tag much without making the tag itself the binding object;
/// * **collision resistance is `2^128`, not `2^260`** — the birthday bound of that chaining
///   value, since a colliding prefix with a held-fixed tail gives identical tags. That is the
///   SHA-256-collision class: still far out of reach of a practical attack, but *below* the
///   256-bit key strength — one place where a collision bound sits below the key (the
///   attacker-chosen key and context
///   routes in §4.5 are the other two);
/// * **a *target* is still the security level away.** The state shortcut is a *birthday* search
///   over *pairs* of tags the adversary may both search; a tag that must be hit as given — a
///   forgery, or a ciphertext that must also verify under a second key — is unaffected by it,
///   because there the value is fixed by someone else (and for the second key the object to
///   reproduce is the 256-bit `subkey`, not the tag at all). So `2^128` bounds collision
///   properties (§3 Corollary's two-time-pad event) and says nothing about forgery;
/// * **forgery is unchanged**, and at this width is bounded by the key (`2^256`) rather than
///   by the tag: guessing the 65-byte tag costs `2^-520` per guess against the `2^256` key
///   search, so the key dominates — and the two cross at a 32-byte tag, where a guess costs
///   `2^-256`, the same as the key search. (Below that the tag would set the bound — the
///   second reason a revision cannot shorten the width much; the first is the commitment
///   route above.)
///
/// (The bullet list above was duplicated once, verbatim but for the collision entry, in the
/// revision that introduced the commitment correction — a merge artefact in the one doc
/// comment that explains a frozen format decision, which is why it is worth a note rather than
/// a silent fix. An auditor reading this constant found it.)
pub const TAG_LEN: usize = 65;

/// Nonce length: 24 bytes (192 bits, XChaCha20 extension).
pub const NONCE_LEN: usize = 24;

/// Domain-separation constant placed in the first 4 bytes of the 12-byte
/// ChaCha20 **nonce** of the subkey-derivation block; the counter stays 0.
///
/// XChaCha20 and XChaCha20-Poly1305 build that 12-byte nonce as `N₂ ‖ 0x00000000`,
/// i.e. they leave the **last** 4 bytes as NUL padding. If this crate did the same,
/// then for the same `(key, nonce)` it would derive **identical per-message key
/// material** to XChaCha20-Poly1305, so a protocol that mixed the two schemes
/// would be reusing keys across them. Putting a non-zero constant in the *first*
/// 4 bytes makes all 12 bytes differ from XChaCha20's, so such a collision needs
/// the subkey itself to collide.
///
/// (Note the placement is in the *nonce*, not the counter.  The counter slot has
/// its own job here — 0 for the key-material block, 1 for the encryption seed — so
/// putting the label there would be a different construction with a different
/// ciphertext, not an alternative encoding of this one.)
///
/// The value is ASCII "XSIV", chosen to be self-describing.
pub const SUBKEY_DOMAIN: [u8; 4] = *b"XSIV";

/// Domain separator for the **inner** keyed hash of the two-level tag.
///
/// Part of the wire format: changing it changes every tag ever produced.
///
/// The inner hash is `BLAKE3_keyed(k_in, DOM_PRE || N || le64(|A|) || le64(|M|)
/// || A || M)`; its 32-byte digest is the message of the outer hash.  It is the
/// one place the message and both lengths are absorbed, and — because `K` is not
/// in its input — the place that would carry the key-dependent-input correlation
/// if the tag were a single level.
pub const DOM_PRE: [u8; 8] = *b"XSIV-PRE";

/// Domain separator for the **outer** keyed hash, which produces the tag.
///
/// Part of the wire format: changing it changes every tag ever produced.
///
/// The outer hash is `BLAKE3_keyed(k_out, DOM_TAG || X)`, where `X` is the inner
/// digest.
///
/// All three domains are fixed width and mutually distinct.  A variable-length
/// domain would reintroduce exactly the ambiguity the `u64` length fields in
/// `derive_tag` exist to prevent.
pub const DOM_TAG: [u8; 8] = *b"XSIV-TAG";

/// Domain separator for deriving the per-message encryption key and nonce.
///
/// Part of the wire format.  Distinct from [`DOM_PRE`] and [`DOM_TAG`] so the
/// three BLAKE3 invocations cannot be confused for one another.
pub const DOM_ENC: [u8; 8] = *b"XSIV-ENC";

/// Extra stack, in bytes, that one **optimized** call into this crate may touch below
/// its entry point.
///
/// Every entry point calls `scrub_stack` after its last derivation, in every feature
/// configuration, to overwrite the call-chain region the key derivations used. That
/// overwrite is a single **16 KiB frame** — 16,408 bytes in a release x86_64 build, the
/// buffer plus the saved registers — and the ordinary frames around it (the derivations,
/// the tag buffers, the SIMD kernels, the allocator) were another ~10 KiB in the same
/// measurement: an audit measured a 4 KiB round trip overflowing a 24,576-byte thread and
/// fitting 26,624. This function reports **32 KiB** — that measured need with margin —
/// because "size your threads for the scrub frame" is a build requirement, and
/// `stack_size(stack_requirement_bytes() + margin)` is how a caller meets it.
///
/// Unlike ordinary frames, this is a large fixed frame even in the default/opt-out
/// builds, because the residue it removes (`k_in` left by BLAKE3's by-value temporaries)
/// is present in every build. A caller that gives a thread less stack than this can
/// fault the thread with a stack overflow.
///
/// **The 32 KiB figure is for an optimized build.** Unoptimized frames are several times
/// larger, and the number does not vary with the profile, so a debug caller must add its
/// own margin: the in-crate test uses 1 MiB under `debug_assertions` and 64 KiB in
/// release. The value is 32 KiB in every feature configuration; it is the release
/// requirement, not a promise that a debug build fits in the same budget.
///
/// ```no_run
/// let stack = xchacha20_blake3_siv::stack_requirement_bytes() + 16 * 1024;
/// let h = std::thread::Builder::new().stack_size(stack).spawn(|| { /* AEAD here */ }).unwrap();
/// ```
#[must_use]
pub const fn stack_requirement_bytes() -> usize {
    SCRUB_LEN + STACK_FRAME_BUDGET
}

// The volatile-scrub frame size. `stack_requirement_bytes()` is computed from this
// constant rather than repeating the number, so growing the scrub frame cannot leave the
// public stack contract behind.
const SCRUB_LEN: usize = 16 * 1024;

// Ordinary entry-point frames plus margin around `SCRUB_LEN`. The measured ordinary
// frames are ~10 KiB; 16 KiB leaves margin without being a promise about debug builds.
const STACK_FRAME_BUDGET: usize = 16 * 1024;

// ── Error type ────────────────────────────────────────────────────────

/// Errors returned by [`encrypt`], [`decrypt`] and the detached variants.
///
/// # What these variants do and do not reveal
///
/// [`Error::AuthenticationFailed`] is the only outcome that can depend on secret
/// material, and it carries no information beyond "the tag did not verify": the
/// comparison covers all [`TAG_LEN`] bytes in constant time, the unverified
/// plaintext is wiped rather than returned, and on **both decrypt entry points**
/// the derived key, tag and witness material is wiped before the decision is
/// taken. The recovered plaintext is necessarily the input to the tag
/// recomputation, so it is wiped on the rejection path after that decision rather
/// than before it; it is never returned. There is no distinction between "wrong
/// key", "wrong nonce", "wrong AAD" and "corrupted ciphertext".
///
/// That last clause is an ordering claim about the decrypt paths and is **not**
/// claimed for [`encrypt`]'s `ultra` cross-check, where the decision call runs
/// before the rejection arms' wipes: the accept path still needs the tag and
/// `enc_seed` for `derive_enc` after the decision, so wiping them ahead of it
/// would have to wipe them on the accept path too, where they are live. What
/// `encrypt` does guarantee is that each rejection wipes the material it has
/// derived before returning — the same fail-closed shape, one step later. (The
/// wipes at the two rejection returns follow the `accept_or_reject` call they
/// belong to, so an unqualified sentence would be false.)
///
/// The two length variants are reported before any cryptography runs. That is a
/// deliberate choice, not an oversight: message and AAD lengths are chosen by the
/// caller and are not secret, and returning a distinct error lets a caller
/// distinguish "this input is unsupported" from "this input is forged", which is
/// what a protocol needs in order to report a usable failure. If an application
/// must not distinguish them, it can collapse the three variants itself.
///
/// Note also that this API takes the tag as a separate `&[u8; TAG_LEN]`, so a
/// caller cannot accidentally treat a truncated ciphertext as `ciphertext || tag`
/// and compare only part of it — the types make that impossible. Length is also
/// bound into the tag's input, so a truncated ciphertext changes the tag rather
/// than authenticating a prefix of the plaintext.
///
/// # Allocation
///
/// [`decrypt`] allocates a buffer the size of the ciphertext, fallibly: if the
/// allocator refuses, it returns [`Error::AllocationFailed`] rather than aborting
/// the process. [`MAX_MSG_SIZE`] (256 GiB) is public for the other half of this —
/// a caller that accepts unbounded input from the network should bound the length
/// itself *before* calling, because this crate cannot do that on the caller's
/// behalf, and a request the kernel *accepts* can still be OOM-killed when the
/// buffer is written to. Decryption never returns a partial result, so a
/// length-bounded call cannot leak a prefix.
///
/// The OOM half was measured under a cgroup v2 limit, and its shape is worth
/// knowing because no `Result` reaches the caller: `memory.max` is enforced on
/// *newly charged pages*, so a request that needs fresh pages is `SIGKILL`ed (rc
/// 137, no `Err`, nothing on stderr, no abort) at a limit where the same call on a
/// length that needs no new pages completes, and a small request served from
/// already-charged heap returns normally even at that limit. The failure is
/// therefore a property of allocation *state* as much as of size, and an admission
/// check on the request size — this crate's [`MAX_MSG_SIZE`], or the caller's own
/// limit through [`decrypt_bounded`] — is the only place it can be turned into a
/// reportable error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The plaintext (on encryption) or ciphertext (on decryption) is longer than
    /// [`MAX_MSG_SIZE`] (256 GiB) — or, for [`decrypt_bounded`] and
    /// [`decrypt_bounded_with_aad`], longer than the caller's own ciphertext limit
    /// (`max_len`).
    MessageTooLong,
    /// The associated data is longer than [`MAX_MSG_SIZE`] (256 GiB) — or, for
    /// [`decrypt_bounded_with_aad`], longer than the caller's own `max_aad`.
    AadTooLong,
    /// A buffer the operation needed could not be allocated: the ciphertext on
    /// [`encrypt`], the recovered plaintext on [`decrypt`] (and [`decrypt_bounded`]),
    /// or one of `ultra`'s witness buffers.
    ///
    /// Distinct from [`AuthenticationFailed`](Error::AuthenticationFailed) because
    /// it is about this process's memory, not about the key or the message: a
    /// caller may retry a smaller message, but must not retry this one forever.
    AllocationFailed,
    /// Tag verification failed.  The plaintext is never returned in this case.
    AuthenticationFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Error::MessageTooLong => "message exceeds the maximum supported length",
            Error::AadTooLong => "associated data exceeds the maximum supported length",
            Error::AllocationFailed => "a required buffer could not be allocated",
            Error::AuthenticationFailed => "authentication failed",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}

// ── Plaintext ─────────────────────────────────────────────────────────

/// Decrypted plaintext that zeroizes its buffer on drop.
///
/// [`decrypt`] returns this instead of a bare `Vec<u8>` so the recovered
/// plaintext does not linger in freed heap memory.  Derefs to `[u8]`, so it can
/// be used anywhere a byte slice is expected.
///
/// `Debug` deliberately prints only the length, never the contents.
///
/// The wipe covers *this* buffer. As with [`Key`]'s `Deref`, a copy made through
/// the deref — `to_vec()`, `to_owned()` — is a copy the caller owns and this type cannot
/// reach, so it is not wiped when this value drops; `&*pt` is only a borrow of the same
/// buffer, not a copy.
pub struct Plaintext(Vec<u8>);

impl Plaintext {
    /// Borrow the plaintext bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Length of the plaintext in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the plaintext is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// # Why `Deref` is worth a warning
///
/// `pt == expected` uses the constant-time `PartialEq` impls below. The deref target is
/// plain `[u8]`, so `pt.as_slice() == expected` or `&*pt == expected` reaches the
/// short-circuiting slice comparison instead. For secret plaintext, compare through the
/// type (`pt == expected`) or `subtle::ConstantTimeEq`, not through a borrowed slice.
impl core::ops::Deref for Plaintext {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Plaintext {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Equality against byte sequences — and against another [`Plaintext`] — is **constant-time**
/// in the plaintext contents.
///
/// [`Plaintext`] holds decrypted secrets, and comparing a decrypted value
/// against an expected one (a token, a password, a key) is a natural use of
/// `==`.  A short-circuiting byte comparison would leak the matching prefix
/// length through timing, so every implementation below routes through
/// [`subtle::ConstantTimeEq`].  A length mismatch is not secret-dependent.
impl PartialEq<[u8]> for Plaintext {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        bool::from(self.0.as_slice().ct_eq(other))
    }
}

impl PartialEq<&[u8]> for Plaintext {
    #[inline]
    fn eq(&self, other: &&[u8]) -> bool {
        bool::from(self.0.as_slice().ct_eq(*other))
    }
}

impl<const N: usize> PartialEq<[u8; N]> for Plaintext {
    #[inline]
    fn eq(&self, other: &[u8; N]) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.as_slice()))
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Plaintext {
    #[inline]
    fn eq(&self, other: &&[u8; N]) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.as_slice()))
    }
}

impl PartialEq<Vec<u8>> for Plaintext {
    #[inline]
    fn eq(&self, other: &Vec<u8>) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.as_slice()))
    }
}

/// Two decrypted values compare in constant time as well.
///
/// Comparing two decrypted values is rarely what a caller wants, but omitting this impl
/// is not the answer: without it, `a == b` does not compile, and the fallback every caller
/// reaches for is `a.as_slice() == b.as_slice()` — a short-circuiting comparison, which is
/// exactly the leak the rest of this file spends its constant-time budget closing. (An auditor
/// hit the compile error while writing a test and took the fallback; that is the evidence.)
/// Providing the impl removes the trap rather than documenting it: same length, same
/// [`subtle::ConstantTimeEq`] call as the other comparisons, so `pt1 == pt2` is now both the
/// shortest and the constant-time way to ask.
impl PartialEq<Plaintext> for Plaintext {
    #[inline]
    fn eq(&self, other: &Plaintext) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

/// As above, for the by-reference spelling (`pt == &other`).
impl PartialEq<&Plaintext> for Plaintext {
    #[inline]
    fn eq(&self, other: &&Plaintext) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

/// The `Eq` marker, which an audit pointed out was missing while the `PartialEq` impls
/// were present. It adds no comparison: it only lets a generic caller satisfy a
/// `T: Eq` bound with a `Plaintext` (or [`Key`], or `locked::LockedKey`). It does
/// **not** make the type a map key: there is deliberately no `Hash` or `Ord`, so neither
/// `HashMap<Plaintext, _>` nor `BTreeMap<Plaintext, _>` compiles. It is sound because
/// the equality above is byte equality, hence reflexive and total — the types carry no
/// hidden state a comparison could miss.
impl Eq for Plaintext {}

impl Drop for Plaintext {
    fn drop(&mut self) {
        // Wipe the whole allocation, not just `len` bytes. `decrypt` builds this
        // `Vec` with `alloc_zeroed` (`try_reserve_exact(n)` then `resize(n, 0)`), so
        // no reallocation can move the buffer, and today's allocator returns a
        // capacity of exactly `n` -- the initialized part *is* the allocation. The
        // `capacity` tail is wiped anyway: `try_reserve_exact` is documented to give
        // *at least* the requested capacity, not exactly it, so a future allocator
        // (or a constructor that grows the buffer) could leave plaintext in it.
        // (`alloc_zeroed`, unlike `vec![0u8; n]`, is fallible: it returns
        // `Error::AllocationFailed` rather than aborting, so the caller sees the
        // memory-exhaustion behaviour documented above.)
        crate::zeroize_slice(self.0.as_mut_slice());
        let (len, cap) = (self.0.len(), self.0.capacity());
        if cap > len {
            // Bytes past `len` belong to this allocation but were never written,
            // so no reference may be formed over them (a `&mut [u8]` into
            // uninitialized memory is not a valid reference).  The raw-pointer
            // wipe writes through the pointer instead of borrowing them, and it is
            // a *volatile* store for the same reason every other wipe in this
            // crate is: a plain `write_bytes` here is a dead store the optimizer
            // may drop before the `Vec` is freed, which would defeat the point of
            // clearing the tail at all.  (Found by reading the comment back
            // against the code: the comment promised a wipe this call could not
            // guarantee.  No leak today — the only `Plaintext` constructor gets
            // `alloc_zeroed` capacity — but a future one that reuses capacity
            // would have trusted it.)
            // SAFETY: `len <= cap`, so `ptr + len` is at most one past the end of
            // the allocation and `cap - len` bytes from there are owned by this
            // `Vec` (still alive: we are in its owner's `Drop`); no live reference
            // covers that region.
            unsafe { crate::zeroize_raw(self.0.as_mut_ptr().add(len), cap - len) };
        }
    }
}

impl core::fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never expose plaintext contents through `Debug`.
        f.debug_struct("Plaintext")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

// ── Key ───────────────────────────────────────────────────────────────

/// A 256-bit key that zeroizes on drop.
///
/// `random::generate_key` returns this rather than a bare `[u8; KEY_LEN]`, so a
/// key this crate generated is wiped when it goes out of scope instead of being
/// left in freed stack or heap memory for the next allocation to read.  Every API
/// here takes `&[u8; KEY_LEN]` and this derefs to it, so call sites are unchanged:
///
/// ```ignore
/// let key = random::generate_key()?;
/// let (ct, tag) = encrypt(&key, &nonce, &aad, msg)?;
/// ```
///
/// `Debug` prints no key bytes and no fingerprint of them.  The wipe is the same
/// volatile-store wipe the rest of the crate uses, with the same limits — see
/// "What this crate cannot fix for you" in the README: it does not cover a page
/// that was already swapped out, a core dump, or a cold boot.
///
/// A caller that already holds key bytes can wrap them with [`Key::from_bytes`];
/// that *copies*, so the array passed in is still the caller's to wipe.
///
/// **Moving a `Key` copies its bytes.** `Drop` wipes the storage the value
/// currently owns, but Rust moves `self`-contained values by copying: returning a
/// `Key` from a function, passing it by value, or assigning it to another binding
/// can leave a copy in a dead stack slot that is never dropped and never wiped.
/// Use the generated key in place, or keep it in a stable allocation such as
/// `locked::LockedKey` where moves copy only a pointer. This is a property of
/// any inline zeroizing type; it is stated here because the convenience wrapper
/// makes it easy to assume otherwise.
///
/// `#[repr(transparent)]` over the array: the wrapper is an API convenience and
/// its layout is the array's.
#[repr(transparent)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// Wrap existing key bytes.
    ///
    /// The value is copied into the returned `Key`, which wipes its copy on drop.
    /// The array passed in is untouched and remains the caller's responsibility.
    ///
    /// Being a `const fn`, this can also build a `static KEY: Key = …`; a `static` never
    /// runs `Drop`, so such a key is never wiped and its bytes are embedded in the
    /// executable's data segment (an audit compiled exactly that probe and found the 32
    /// literal bytes in the binary). Use per-process key material — a `static` is only
    /// appropriate for a test vector.
    #[inline]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Key(bytes)
    }

    /// Borrow the key bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Mutable access, crate-internal: filling a `Key` from the OS CSPRNG is the
    /// only thing that may write one after construction, and a caller that could
    /// mutate a `Key` in place would be able to defeat the wipe-on-drop contract.
    ///
    /// Gated on `rng` because that is the only caller: without the feature nothing
    /// generates a key, and an ungated method would be dead code under
    /// `--no-default-features` — a configuration CI checks
    /// (`cargo check --no-default-features --all-targets`, in the lint job; the two
    /// `clippy` legs that do pass `-D warnings` run the default and `--all-features`
    /// sets, so there the warning would be printed rather than denied).
    #[cfg(feature = "rng")]
    #[inline]
    fn as_bytes_mut(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0
    }
}

/// Two keys compare in **constant time**, for the same reason [`Plaintext`]'s comparisons
/// do: `==` is the spelling a caller reaches for, and it does not deref-coerce -- with no
/// `PartialEq` for `Key`, `key_a == key_b` is a compile error (E0369), not a silent
/// fallback. What *is* silently short-circuiting is the explicit spelling a caller writes
/// instead, `*key_a == *key_b` (or `as_bytes()` on both sides): the deref target's
/// `[u8; 32]` comparison, element by element, stopping at the first difference. An audit
/// pointed out the inconsistency between the two types; this is the fix, not a warning
/// about it. (A length mismatch is impossible here: both sides are `[u8; 32]`.)
impl PartialEq for Key {
    #[inline]
    fn eq(&self, other: &Key) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

/// The by-reference spelling (`key == &other`), as for [`Plaintext`].
impl PartialEq<&Key> for Key {
    #[inline]
    fn eq(&self, other: &&Key) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

/// The `Eq` marker, for the reason [`Plaintext`]'s records.
impl Eq for Key {}

/// # Why `Deref` is worth a warning
///
/// It makes `key.as_slice()`-style borrowing ergonomic, and it also means one thing
/// compiles that a reader may not expect:
///
/// * `key.clone()` is `[u8; 32]::clone(&*key)` -- a **plain array copy** that does not go
///   through `Key` again, so the copy is not wiped on drop. An audit pointed this out;
///   `Key` deliberately does not implement `Clone`, and the deref target does. Copy
///   deliberately, with [`Key::from_bytes`], if the copy is meant to be a `Key`.
/// * (`==` is *not* on this list: the `PartialEq` impl above means `key_a == key_b` uses
///   `subtle`; without that impl `==` would not compile at all, and the deref target's
///   short-circuiting array comparison is reached only by writing `*key_a == *key_b`.)
impl core::ops::Deref for Key {
    type Target = [u8; KEY_LEN];
    #[inline]
    fn deref(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl AsRef<[u8; KEY_LEN]> for Key {
    #[inline]
    fn as_ref(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Zeroize for Key {
    fn zeroize(&mut self) {
        crate::zeroize_array(&mut self.0);
    }
}

impl zeroize::ZeroizeOnDrop for Key {}

impl Drop for Key {
    fn drop(&mut self) {
        // Fully qualified: a future inherent `fn zeroize(&mut self)` on `Key` would
        // otherwise win name resolution over the trait method and silently turn this into
        // a no-op.
        <Key as zeroize::Zeroize>::zeroize(self);
        // Capture the post-wipe bytes while the array is still live. Reading storage
        // after `drop_in_place` would be undefined behaviour, so this in-`Drop` witness
        // is what makes the wipe behaviourally testable.
        #[cfg(test)]
        crate::test_counters::record_key_drop(&self.0);
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // No bytes *and* no fingerprint of them: a prefix or a hash of a key is
        // still key material in a log.
        f.write_str("Key([REDACTED; 32])")
    }
}

// ── Randomness (optional) ─────────────────────────────────────────────

/// OS-backed random key and nonce generation (requires the `rng` feature).
///
/// # The construction itself needs no randomness
///
/// [`encrypt`] is a deterministic function of `(key, nonce, aad, plaintext)`:
/// the subkeys and the keystream come from ChaCha20/HChaCha20, while the tag is
/// the two-level keyed-BLAKE3 construction (it binds the associated data and the
/// message directly, and the encryption key/nonce are derived from it).  Nothing is drawn from a random source internally — which is exactly
/// what makes the known-answer vectors and the formal harnesses meaningful,
/// since there is no hidden entropy dependency to mock out or to fail at run
/// time.
///
/// # What *is* random, and why this module exists
///
/// Keys, and the nonce.  Every encryption under a given key needs a fresh
/// nonce, and getting that wrong is the most likely way to misuse this
/// construction.  The public API takes a `&[u8; NONCE_LEN]` and cannot check
/// where it came from, so this module provides a safe way to obtain one when
/// the application has no source of its own.
///
/// It stays opt-in so that `no_std` users, and users who already have an
/// entropy source or a counter, pay nothing — not even the extra dependency.
///
/// # Nonce requirements
///
/// A nonce MAY be public and predictable; it **MUST be unique for every
/// encryption under the same key**.  The construction is misuse-resistant, but
/// that is a fail-safe for an occasional slip, not a licence to reuse: security
/// degrades with every repetition, and reusing a nonce with the same key, AAD
/// and plaintext reveals that the same triple was encrypted.
///
/// Two acceptable strategies:
///
/// * **A counter**, incremented after every encryption and never allowed to
///   wrap.  Deterministic, testable, and free of any collision bound.  Prefer
///   this whenever the application has somewhere to store the counter.
/// * **[`random::generate_nonce`] (random)**.  The c2sp.org
///   **ChaCha20-Poly1305-SIV** specification — a different construction from this
///   crate's, which shares its misuse-resistant, key-committing design, and is
///   vendored as `standard.txt` — RECOMMENDS "randomly generate\[d\] nonces with a
///   CSPRNG" and gives the budget as 2^48 messages under one key with a
///   collision probability of 2^-32, aligning with NIST guidance.  (The bare
///   birthday bound for a 192-bit nonce is far more generous than that; the
///   specification's figure is the conservative one and is the one to follow.)
///
/// Do **not** form a nonce by XORing a counter with a random value: the same
/// specification calls that approach out explicitly as unsuitable for
/// commitment.
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "rng")] {
/// use xchacha20_blake3_siv::{encrypt, random};
///
/// # fn main() -> Result<(), random::Error> {
/// let key = random::generate_key()?;
/// let nonce = random::generate_nonce()?;
/// let (ciphertext, tag) = encrypt(&key, &nonce, b"aad", b"message").unwrap();
/// # let _ = (ciphertext, tag);
/// # Ok(())
/// # }
/// # }
/// ```
#[cfg(feature = "rng")]
pub mod random {
    pub use getrandom::Error;

    use crate::{Key, KEY_LEN, NONCE_LEN};

    /// Fill `dest` from `source`, wiping `dest` if the source fails.
    ///
    /// Crate-internal, and shaped this way so the guarantee can be *tested*: the
    /// platform entropy source cannot be made to fail on demand, and a guarantee
    /// nothing exercises is a comment.
    pub(crate) fn fill_from(
        dest: &mut [u8],
        source: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match source(dest) {
            Ok(()) => Ok(()),
            Err(e) => {
                // `getrandom`'s own contract: "This function returns an error on any
                // failure, including partial reads. We make no guarantees regarding the
                // contents of `dest` on error." A prefix of real entropy, stale bytes or
                // zeros are all permitted, and a caller that ignores the `Result` would
                // take whichever arrived as a key or a nonce.
                crate::zeroize_slice(dest);
                Err(e)
            }
        }
    }

    /// Fill `dest` with bytes from the operating system's CSPRNG.
    ///
    /// Returns an error if the OS entropy source is unavailable.  That can
    /// genuinely happen — a sandbox that blocks `getrandom(2)` **and**
    /// `/dev/urandom` (the `getrandom` crate falls back to the file when the
    /// syscall returns `EPERM`/`ENOSYS` — which errors it treats as "not available"
    /// is that crate's policy, and any other error it returns as it is — so blocking
    /// only the syscall is not enough on a glibc host), a failed `RDRAND` on
    /// `no_std`, or a platform with no usable backend. On Linux the `getrandom(2)`
    /// path *blocks* until the CRNG is seeded, so early boot is normally a wait, not
    /// an error; a caller that cannot wait should provide its own readiness policy.
    /// This returns a `Result` because the failure case exists, not because it
    /// cannot block. (An audit demonstrated the fallback: a `getrandom`-denying
    /// preload still filled the buffer from `/dev/urandom`, and only denying the
    /// file too produced the error.)
    ///
    /// Closing the fallback with a syscall filter takes more than one rule, and
    /// which one depends on the libc: opening `/dev/urandom` is `openat(2)` under
    /// glibc but `open(2)` in a static musl binary, so a sandbox that names only one
    /// of them still leaves the other libc a way through — and a caller that reaches
    /// for `openat2(2)` needs that named as well. An audit measured both builds,
    /// under a seccomp filter that returned `EPERM`: with `getrandom` and `openat`
    /// denied the musl binary was still filled, with `getrandom` and `open` denied
    /// the glibc one was, and only a policy naming all three stopped both.
    ///
    /// **On error `dest` is zeroed**, rather than left as `getrandom` left it: that
    /// crate makes no promise about the buffer when it fails, so an error can leave a
    /// *prefix* of genuine entropy behind, and a caller that ignores the `Result` — which
    /// is `#[must_use]`, but a warning is not a guarantee — would use those bytes as a
    /// key or a nonce. All zeros are a *valid* and publicly known key and nonce, so
    /// ignoring the error after this wipe means using a totally compromised key, not a
    /// failure that announces itself. The `Result` is the signal; the wipe only ensures
    /// the fallback value is deterministic and obviously wrong to anyone who audits the
    /// caller.
    ///
    /// There is deliberately **no userspace fallback PRNG**.  A predictable
    /// nonce is a real attack (see the module documentation), and a silent
    /// fallback would turn "the OS had no entropy" into "your messages are
    /// forgeable" without anyone noticing.
    pub fn fill(dest: &mut [u8]) -> Result<(), Error> {
        fill_from(dest, getrandom::fill)
    }

    /// Generate a fresh 256-bit key from the OS CSPRNG.
    ///
    /// The key comes back in a [`Key`], which zeroizes the copy it owns on drop. The
    /// return value is moved, and a move copies the 32 inline bytes; a dead
    /// moved-from stack slot can therefore retain a copy that no `Drop` reaches.
    /// Keep the key in one place, or use `locked::LockedKey` for a stable
    /// heap-located copy. On failure nothing escapes: the intermediate buffer is
    /// wiped ([`fill`]'s guarantee) and the `Key` is dropped.
    ///
    /// A caller that needs a bare array can copy one out of it (`*key`), but then
    /// that copy is the caller's to wipe.
    pub fn generate_key() -> Result<Key, Error> {
        let mut key = Key::from_bytes([0u8; KEY_LEN]);
        fill(key.as_bytes_mut())?;
        Ok(key)
    }

    /// Generate a fresh 192-bit nonce from the OS CSPRNG.
    ///
    /// See the module documentation for how many such nonces may safely be used
    /// under one key, and for when a counter is the better choice.
    pub fn generate_nonce() -> Result<[u8; NONCE_LEN], Error> {
        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut nonce)?;
        Ok(nonce)
    }
}

// ── Locked memory (the `locked` feature; `ultra` includes it) ───────────────────────────────
//
// The volatile-store wipe above reaches the bytes this process owns *now*. It does not
// reach a page the kernel already wrote out to swap, or that a core dump is about to
// copy. Those are the two OS-level reads a userspace library can still ask the kernel
// to prevent, and this module is that request.
//
// It cannot cover everything, and the doc comments say which: cold-boot remanence, a
// hypervisor reading guest memory, and a debugger *holding* `CAP_SYS_PTRACE` remain
// outside what any in-process code can do. (A non-privileged same-uid debugger or
// `/proc/<pid>/mem` reader is answered by `deny_debugging` below — in-process code, opt-in.)
// What it reaches is the *deployment* half of the wipe story, which is why it is opt-in
// rather than default: it changes what the process asks of the kernel, not what the crate
// computes.
//
// Availability: Linux on x86_64/aarch64 (see `SUPPORTED` below). On every other target the
// functions are stubs that report the platform limit rather than pretending (`lock_range` and
// `deny_debugging` return `ENOSYS`, `locked_bytes` and `is_dumpable` return `None`, and
// `unlock_range` is a no-op), so a caller can decide what to do about it (and the default
// build never calls them).
/// Locking keys out of swap and core dumps (the `locked` feature; `ultra` includes it).
///
/// The volatile-store wipe this crate uses everywhere reaches the bytes the process owns
/// *now*; it cannot reach a page the kernel already wrote to swap, or one a core dump is
/// about to copy. `mlock` and `madvise(MADV_DONTDUMP)` are the two requests a userspace
/// library can still make, and this module makes them for a key.
///
/// What it does not cover, stated here as well as in the README: a hypervisor reading guest
/// memory, cold-boot remanence, and a tracer that holds `CAP_SYS_PTRACE`. A non-privileged
/// same-uid debugger — or `/proc/<pid>/mem` reader — is answered by
/// [`locked::deny_debugging`], which
/// is opt-in and does not help against a tracer already attached. `LockedKey::new` fails
/// loudly when the kernel refuses (`RLIMIT_MEMLOCK` is the usual reason) rather than leaving
/// the caller unsure which state it is in.
// Gated on `locked`, not on `ultra`: `Cargo.toml` exposes `locked` as a feature of its
// own, so gating the module on `ultra` made `--features locked` an *empty* feature -- it
// compiled nothing and said nothing, while the README's table lists `locked` as a layer a
// reader can turn on. `ultra` implies `locked`, so nothing about the bundle changes.
#[cfg(feature = "locked")]
pub mod locked {
    use subtle::ConstantTimeEq;
    use zeroize::Zeroize;

    /// Whether this platform can lock memory at all.
    ///
    /// Linux **and** an architecture with a syscall sequence here: the stub for other
    /// architectures returns `ENOSYS`, so `cfg!(target_os = "linux")` alone would report
    /// support on (say) i686 and then fail at the first call. A caller that branches on
    /// this has to be told the truth.
    ///
    /// The pointer width is part of the test: the raw syscall numbers below are the
    /// 64-bit tables (`unistd_64.h` / `asm-generic`), and the x32 ABI
    /// (`x86_64-unknown-linux-gnux32`) shares `target_arch = "x86_64"` while using
    /// 32-bit pointers and a `__X32_SYSCALL_BIT`-tagged number space. Reporting
    /// support there would make every call fail with `ENOSYS` or, worse, call the
    /// wrong service. The layer is disabled instead.
    pub const SUPPORTED: bool = cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ));

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ))]
    mod imp {

        // Syscall numbers, from the kernel's own headers -- `unistd_64.h` on x86_64
        // (mlock 149, munlock 150, madvise 28) and `asm-generic/unistd.h` everywhere
        // else (mlock 228, munlock 229, madvise 233). Having these in a `const` that a
        // test checks against `/usr/include` would be circular; what is checked instead
        // is *behaviour*: `lock_range` must make the kernel report the page as locked
        // (`tests/locked.rs` reads `Locked:` back from `/proc/self/smaps`), and `mlock`
        // is the only call that can do that through this path.
        #[cfg(target_arch = "x86_64")]
        const NR_MLOCK: usize = 149;
        #[cfg(target_arch = "x86_64")]
        const NR_MUNLOCK: usize = 150;
        #[cfg(target_arch = "x86_64")]
        const NR_MADVISE: usize = 28;

        #[cfg(not(target_arch = "x86_64"))]
        const NR_MLOCK: usize = 228;
        #[cfg(not(target_arch = "x86_64"))]
        const NR_MUNLOCK: usize = 229;
        #[cfg(not(target_arch = "x86_64"))]
        const NR_MADVISE: usize = 233;

        /// `prctl(2)`: 157 on x86_64, 167 in the generic table aarch64 uses.
        #[cfg(target_arch = "x86_64")]
        const NR_PRCTL: usize = 157;
        #[cfg(not(target_arch = "x86_64"))]
        const NR_PRCTL: usize = 167;

        /// `PR_SET_DUMPABLE` / `PR_GET_DUMPABLE` (`linux/prctl.h`).
        const PR_SET_DUMPABLE: usize = 4;
        const PR_GET_DUMPABLE: usize = 3;

        /// `MADV_DONTDUMP`: exclude the range from core dumps.
        ///
        /// **16**, from `asm-generic/mman-common.h` (`#define MADV_DONTDUMP 16`),
        /// where 4 is `MADV_DONTNEED`.  This constant was 4.  The consequence was
        /// not "core dumps still contain the key": because `MADV_DONTNEED` on a
        /// page that has just been `mlock`ed is rejected (`EINVAL` -- the kernel
        /// will not let the contents of a locked page be discarded), `lock_range`
        /// returned an error, undid the `mlock`, and `LockedKey::new` refused.  So
        /// the whole `locked` layer was inert on any host that reached this line,
        /// and it read as "the kernel would not let us lock memory" -- a
        /// deployment conclusion, not a bug report.  Both this and the
        /// argument-arity bug in the call below were invisible because
        /// `locked_key_is_actually_locked` returned early with `ok`.
        const MADV_DONTDUMP: usize = 16;

        /// `MADV_DODUMP`: undo [`MADV_DONTDUMP`] on the same range. **17**, from the same
        /// header (`asm-generic/mman-common.h`).
        ///
        /// The absence of this constant was a real defect — and one a commit message had
        /// claimed was fixed. `VM_DONTDUMP` is per-*mapping* and sticky: a range that is
        /// merely unlocked stays excluded from core dumps, so `munlock` alone can never
        /// clear it. Because `LockedKey` owns a page-sized allocation that returns to the
        /// allocator when it is dropped, the consequence was not about the key at all:
        /// **unrelated** data that later landed on that page was silently excluded from
        /// every core dump the process wrote for the rest of its life. That is a defect in
        /// the availability of evidence rather than in the secrecy of the key, and it is
        /// the kind that only a live probe (`/proc/self/smaps`) shows — which is what
        /// `tests/locked.rs` now does.
        const MADV_DODUMP: usize = 17;

        /// Raw syscall with two arguments. `-1`..`-4095` is an error; the raw value is
        /// returned so a caller can classify it (`ENOMEM` 12, `EPERM` 1, `EAGAIN` 11).
        ///
        /// SAFETY: the caller guarantees `a` is a valid pointer for `b` bytes, or that
        /// the syscall number takes non-pointer arguments (as `madvise`'s second one is
        /// not -- both callers below pass a real region).
        #[cfg(target_arch = "x86_64")]
        unsafe fn syscall2(number: usize, a: usize, b: usize) -> isize {
            let ret: isize;
            core::arch::asm!(
                "syscall",
                inlateout("rax") number as isize => ret,
                in("rdi") a,
                in("rsi") b,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
            ret
        }

        #[cfg(target_arch = "aarch64")]
        unsafe fn syscall2(number: usize, a: usize, b: usize) -> isize {
            let ret: isize;
            core::arch::asm!(
                "svc 0",
                inlateout("x8") number as isize => _,
                inlateout("x0") a as isize => ret,
                in("x1") b,
                options(nostack),
            );
            ret
        }

        fn ok(ret: isize) -> bool {
            ret >= 0
        }

        /// Lock `len` bytes at `ptr` into RAM and exclude them from core dumps.
        ///
        /// Returns `Ok(())` only if **both** succeeded. `EFAULT` is impossible for a live
        /// slice, so a failure here is the environment's: `ENOMEM` means the
        /// `RLIMIT_MEMLOCK` allowance is exhausted (common, and not fatal), `EPERM` a
        /// hardened container. `EINVAL` can mean a special VMA the kernel refuses to
        /// advise (the page size itself is read from `AT_PAGESZ`, not guessed), and
        /// [`LockedKey::new`](crate::locked::LockedKey::new) fails closed on that error
        /// too. The caller decides; this
        /// crate's default build never calls it.
        ///
        /// Both syscalls act on **whole pages**, and neither is range-local. `mlock` locks
        /// every page that contains a byte of the range — the kernel rounds the range out
        /// to page boundaries itself, exactly as `munlock` does, so the lock is not
        /// range-exact — while `madvise` *rejects* an address that is not page-aligned
        /// instead of rounding, so this function aligns the range out to the same covering
        /// pages before applying the advice. (Measured: a one-byte lock through this
        /// function charges one page of `VmLck` and sets `lo` on the whole page.)
        /// Unrelated data sharing those pages is therefore locked out of swap *and*
        /// excluded from core dumps, until [`unlock_range`] releases both — and that call
        /// clears a `VM_DONTDUMP` it did not set (see its documentation) and unlocks the
        /// whole page range, so a caller pairing the two on memory it does not own outright
        /// should read this as "the pages are now locked and non-dumpable", not as a
        /// range-local operation.
        ///
        /// The failure path has the same "not range-local" property in the other
        /// direction: `madvise` applies its advice as it walks the range and can return
        /// `ENOMEM` at a hole (or `EINVAL` at a special VMA) *after* flagging the VMAs it
        /// already passed, and `VM_DONTDUMP` is sticky. The rollback therefore issues
        /// `munlock` first and restores `MADV_DODUMP` over the same page-aligned range only
        /// if the unlock succeeded, undoing any partial advice rather than only the lock.
        /// If the unlock is refused, the range stays non-dumpable; a leaked exclusion is
        /// recoverable, a locked-and-dumpable page is not.
        ///
        /// One consequence is worth stating: the `MADV_DODUMP` rollback covers the whole
        /// page-aligned range, so it also clears a `VM_DONTDUMP` that a *different* owner of
        /// the same mapping had set. `unlock_range`'s doc says the same of its own restore;
        /// neither function tracks whether it was the one that set the flag, which would need
        /// a per-page ownership record. The exposure is to core dumps, and only in the
        /// failure path of a range the caller asked this module to lock.
        ///
        /// The `MADV_DODUMP` in that rollback is issued for its effect, not for its result:
        /// its return value is deliberately ignored, so if it fails the range keeps
        /// `VM_DONTDUMP` for the rest of the process's life. That is the fail-safe direction
        /// (an exclusion that outlives its use costs core-dump completeness; a secret in a
        /// core dump cannot be taken back), and it is stated here because "ignored" is
        /// otherwise indistinguishable from "forgotten". The
        /// condition needs `munlock` to succeed and the advice to fail, which on Linux needs
        /// an invalid address inside a range the caller asked this module to lock.
        ///
        /// A refused `mlock` is **not** rolled back, because this function cannot tell
        /// whether the kernel locked a prefix of the range before failing — and undoing a
        /// lock on a guess is the one direction this module does not take: a page that was
        /// locked and is now not is the failure that cannot be taken back (compare
        /// [`unlock_range`] on the window its ordering closes). For the input documented
        /// here — a live allocation, one contiguous range — the case does not arise: the
        /// allowance is accounted for the whole range before any of it is locked, so an
        /// `ENOMEM` from `RLIMIT_MEMLOCK` leaves nothing locked (measured on a three-VMA
        /// range with headroom for one page). A range with a *hole* in it, outside that
        /// contract, is the exception: `mlock` fails at the hole and the pages before it
        /// stay locked and charged, so a caller that passes such a range must read `Err` as
        /// "part of the range may now be locked" and release it with [`unlock_range`].
        ///
        /// # Safety
        ///
        /// `ptr` must be the address of a live allocation of at least `len` bytes that
        /// stays allocated and does not move for the duration of the call, and the
        /// caller must be entitled to lock the whole page range covering it (the kernel
        /// rounds the range out). The bytes are not dereferenced here, but the syscall's
        /// argument has to name a real mapping for the operation to mean what it says.
        /// The function was a safe `fn` with this contract only in prose; a safe caller
        /// could pass a dangling pointer. Its sibling [`unlock_range`] could also unlock
        /// and make dumpable a range it never locked, so both are `unsafe` now.
        pub unsafe fn lock_range(ptr: *const u8, len: usize) -> Result<(), isize> {
            if len == 0 {
                return Ok(());
            }
            // Page size first: if it cannot be established, do not lock at all. A guessed
            // 4096 on a larger-page kernel would make the `madvise` below act on a range
            // that is not kernel-page aligned, and the failure path would then unlock the
            // whole kernel page, including whatever else shares it.
            let Some(ps) = page_size() else {
                return Err(-38isize /* ENOSYS */);
            };
            // SAFETY: `ptr`/`len` describe a live allocation (the caller's slice), which
            // is what both syscalls require; neither reads or writes the bytes.
            unsafe {
                let l = syscall2(NR_MLOCK, ptr as usize, len);
                if !ok(l) {
                    return Err(l);
                }
                // `madvise(addr, length, advice)` takes THREE arguments.  This
                // was called through `syscall2`, which put `MADV_DONTDUMP` in the
                // *length* slot and left `advice` as whatever happened to be in
                // `rdx` -- undefined at the ABI level, and in practice almost
                // always invalid, so the call returned `EINVAL` on hosts where
                // `mlock` itself had just succeeded.  `lock_range` then reported
                // failure and `LockedKey::new` refused, which read as "the kernel
                // will not let us lock" and was masked by a test that skipped
                // instead of failing.  With the real length and the real advice,
                // `EINVAL` is impossible for a live slice, as the comment above
                // says it is.
                //
                // `madvise` also demands a page-aligned address, which a slice
                // pointer is not: unlike `mlock`, it does not round.  The range is
                // therefore expanded to whole pages covering the key.  Aligning
                // down cannot leave the mapping (mappings start on a page
                // boundary) and rounding the end up cannot leave it either
                // (mappings end on one), so this cannot touch foreign memory.
                let start = (ptr as usize) & !(ps - 1);
                let end = ((ptr as usize).saturating_add(len).saturating_add(ps - 1)) & !(ps - 1);
                let d = syscall3(NR_MADVISE, start, end - start, MADV_DONTDUMP);
                if !ok(d) {
                    // `madvise` applies as it walks: it can stop at a hole (`ENOMEM`) or a
                    // special VMA (`EINVAL`) *after* flagging the VMAs before it, and
                    // `VM_DONTDUMP` is sticky. Release the lock first and only then undo
                    // the advice, the same order as `unlock_range_with`: if `munlock` is
                    // refused, the range stays non-dumpable instead of becoming a
                    // locked-and-dumpable range with a live secret. The `munlock`
                    // result is checked; the original `madvise` error is returned.
                    let u = syscall2(NR_MUNLOCK, ptr as usize, len);
                    if ok(u) {
                        let _ = syscall3(NR_MADVISE, start, end - start, MADV_DODUMP);
                    }
                    return Err(d);
                }
            }
            Ok(())
        }

        /// Undo [`lock_range`]: drop the lock **and** put the range back in core dumps.
        ///
        /// Both halves matter. `madvise(MADV_DONTDUMP)` is sticky, so a range that is only
        /// unlocked stays excluded from core dumps — and since `LockedKey` hands its
        /// page-sized allocation back to the allocator on drop, whatever lands there next is
        /// silently excluded too. Reverting the advice is therefore part of undoing the
        /// lock, not an optimization.
        ///
        /// The order is `munlock` first, then `MADV_DODUMP`, and that is deliberate: the
        /// page stays non-dumpable until the lock is released, so the window in which a page
        /// is locked *and* dumpable never exists **while `munlock` succeeds**. If the kernel
        /// refuses the unlock, the advice is *not* restored — the range stays excluded from
        /// dumps and the lock quota stays charged, because a leaked dump exclusion is
        /// recoverable and a leaked key is not. The window that would matter more — a page
        /// holding a live key becoming dumpable — is closed earlier still, by
        /// `LockedKey::drop` wiping before it unlocks.
        ///
        /// A failure from `munlock` is otherwise ignored, as in `lock_range`: there is
        /// nothing useful a caller could do about it, and the caller is about to free or
        /// reuse the range anyway. (Measured: if the unlock is refused and the `MADV_DODUMP`
        /// goes through regardless, the page is left locked *and* dumpable, with the `VmLck`
        /// charge never returned.)
        ///
        /// # It owns the range, and clears a `VM_DONTDUMP` it did not set
        ///
        /// `MADV_DODUMP` clears `VM_DONTDUMP` for the whole page-aligned range whatever set
        /// it, and this call does not record whether *it* was the one that set it. So if the
        /// caller (or another library) excluded these pages from core dumps independently,
        /// `unlock_range` silently removes that exclusion. The crate's own `LockedKey` is
        /// unaffected — its page is freshly and exclusively owned, and `lock_range` is the
        /// only thing that ever advised it — but a caller pairing `lock_range`/`unlock_range`
        /// on memory it does not own outright should treat this as "the range is now
        /// dumpable" rather than "restored to how I found it". The symmetric caveat applies
        /// to `lock_range`'s failure path: it attempts `munlock` and then restores
        /// `MADV_DODUMP` over the whole page range, but if the unlock is refused it leaves
        /// the range non-dumpable (a leaked exclusion is recoverable; a locked-and-dumpable
        /// key is not).
        ///
        /// Idempotent for an unlocked range.
        ///
        /// # Safety
        ///
        /// `ptr`/`len` must describe a live allocation. The range must have been locked
        /// by [`lock_range`] (or otherwise belong to the caller in the sense that losing
        /// its lock and dump exclusion is intended), and the caller must accept that the
        /// operation is **page-granular and not range-local**: every page covering the
        /// range is unlocked *and* made dumpable, including a `VM_DONTDUMP` that some
        /// other caller set on a page shared with unrelated data.
        pub unsafe fn unlock_range(ptr: *const u8, len: usize) {
            if len == 0 {
                return;
            }
            // If the page size is unknown and was never cached, there is no safe aligned
            // range to advise; leave the lock alone rather than guess and touch a larger
            // kernel page. `LockedKey::drop` does not take this path: it passes the size
            // stored in its `Page`, which was established before the lock was taken.
            let Some(ps) = page_size() else {
                return;
            };
            unlock_range_with(ps, ptr, len);
        }

        /// [`unlock_range`] with a page size established by the caller that locked the
        /// range. Keeping the size on the `Page` means a page locked successfully can
        /// always be unlocked, even if `/proc/self/auxv` becomes unreadable later.
        pub(crate) fn unlock_range_with(ps: usize, ptr: *const u8, len: usize) {
            let start = (ptr as usize) & !(ps - 1);
            let end = ((ptr as usize).saturating_add(len).saturating_add(ps - 1)) & !(ps - 1);
            // SAFETY: as `lock_range`: `ptr`/`len` describe the caller's live allocation, and
            // neither syscall reads or writes the bytes. `start`/`end` are the whole pages
            // covering it, which cannot leave the mapping (mappings begin and end on a page
            // boundary).
            unsafe {
                let u = syscall2(NR_MUNLOCK, ptr as usize, len);
                if ok(u) {
                    let _ = syscall3(NR_MADVISE, start, end - start, MADV_DODUMP);
                }
                // If `munlock` was refused (say, a syscall filter that allows `mlock` and
                // `madvise` but denies `munlock`), the advice is deliberately **not**
                // restored: the pages stay excluded from core dumps and the `VmLck` quota
                // stays charged, because a leaked dump exclusion is recoverable and a leaked
                // key is not. The opposite shape (restoring the advice anyway) leaves a page
                // that is still locked and now dumpable under such a filter, and the claim
                // below ("the window in which a page is locked *and* dumpable never exists")
                // would be false there.
            }
        }

        /// Make this process **non-dumpable**: another process can no longer `ptrace` it, read
        /// `/proc/<pid>/mem`, or obtain its memory through a core dump, unless it holds
        /// `CAP_SYS_PTRACE` (or is otherwise privileged).
        ///
        /// The debugger class does have a software measure, and this is it; the machine-side
        /// classes in SECURITY-ANALYSIS.md §8.2 — power, EM, laser faults, cold boot,
        /// speculative execution — have none, and the remaining software measure aimed at a
        /// machine-owned class, Rowhammer, is `LockedKey`'s integrity tag: a *detection* of a
        /// flip in the key page (§8.2's row), not a prevention. The kernel enforces this flag:
        /// `PTRACE_MODE_ATTACH` fails for a non-dumpable process even from the same user, and
        /// `prctl(PR_SET_DUMPABLE, 0)` is what `sshd`, `sudo` and every setuid program set for
        /// the same reason.
        ///
        /// **It is not called automatically, not even by `ultra`, because it is *process*
        /// policy rather than crate policy.** A library that silently makes its host
        /// un-debuggable and un-dumpable breaks crash reporters, `strace`, and the operator's
        /// own tooling — that is a decision for the application, so it is one call the caller
        /// makes deliberately. What it does *not* do, stated plainly: an attacker with root (or
        /// `CAP_SYS_PTRACE`), a hypervisor, or a hardware probe is unaffected, and a process that
        /// was already being traced keeps its tracer.
        ///
        /// Returns the previous dumpable state, so a caller can restore it (which is what the
        /// test does) — the kernel's value is `0`, `1`, or `2` (`SUID_DUMP_ROOT`, when
        /// `/proc/sys/fs/suid_dumpable` is 2 and the process came from a setuid-root
        /// executable). `PR_SET_DUMPABLE` accepts only `0` or `1`; a caller restoring a
        /// previous `2` must pass `1` (the test does). A negative errno is returned on
        /// failure.
        pub fn deny_debugging() -> Result<u32, isize> {
            // SAFETY: `prctl` with either `PR_GET_DUMPABLE` or `PR_SET_DUMPABLE` takes an
            // integer in `arg2` and reads no pointer; `syscall2` passes it in the second
            // argument slot.
            let previous = unsafe { syscall2(NR_PRCTL, PR_GET_DUMPABLE, 0) };
            if !ok(previous) {
                return Err(previous);
            }
            // SAFETY: as above.
            let set = unsafe { syscall2(NR_PRCTL, PR_SET_DUMPABLE, 0) };
            if !ok(set) {
                return Err(set);
            }
            Ok(previous as u32)
        }

        /// Read the process's dumpable flag: `false` for 0, `true` for any non-zero state
        /// (the kernel also has a `2`, `SUID_DUMP_ROOT`), `None` if the kernel refuses to
        /// say.
        ///
        /// Exists so that [`deny_debugging`] is testable without a second process to attack —
        /// and so a caller can check the state it inherited rather than assume it.
        pub fn is_dumpable() -> Option<bool> {
            // SAFETY: `PR_GET_DUMPABLE` reads no pointer and writes none; the syscall returns
            // the flag itself, or a negative errno.
            let v = unsafe { syscall2(NR_PRCTL, PR_GET_DUMPABLE, 0) };
            if !ok(v) {
                None
            } else {
                Some(v != 0)
            }
        }

        /// `page_size` for the rest of the module (the `Page` allocation needs it).
        ///
        /// `None` means the kernel's page size could not be established. Callers must fail
        /// closed: on a 16/64 KiB-page kernel, a guessed 4096 would align `madvise` to the
        /// wrong boundary, and the failure path would then act on a kernel page that also
        /// contains unrelated data.
        pub(crate) fn page_size_pub() -> Option<usize> {
            page_size()
        }

        #[cfg(target_arch = "x86_64")]
        const NR_READ: usize = 0;
        #[cfg(target_arch = "x86_64")]
        const NR_OPENAT: usize = 257;
        #[cfg(target_arch = "x86_64")]
        const NR_CLOSE: usize = 3;
        #[cfg(not(target_arch = "x86_64"))]
        const NR_READ: usize = 63;
        #[cfg(not(target_arch = "x86_64"))]
        const NR_OPENAT: usize = 56;
        #[cfg(not(target_arch = "x86_64"))]
        const NR_CLOSE: usize = 57;

        /// `AT_FDCWD`: resolve a relative path against the working directory.
        const AT_FDCWD: isize = -100;
        /// `O_RDONLY`.
        const O_RDONLY: usize = 0;
        /// `O_CLOEXEC`, so a `fork`/`exec` in a sibling thread between the open and the
        /// close cannot inherit the descriptor.
        ///
        /// `02000000` octal (`0x80000`) on **both** arms this file compiles: the host's
        /// `asm-generic/fcntl.h` defines `O_CLOEXEC` as `02000000` (x86_64's glibc
        /// headers redefine it to the same `02000000`), and the `libc` crate's per-arch
        /// constants give `0x80000` for both `x86_64` and `aarch64` (GNU and musl).
        const O_CLOEXEC: usize = 0o2000000;

        /// `openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC)`.
        ///
        /// `openat` on both architectures, because `asm-generic`'s table has no
        /// `__NR_open` at all: the number this used first (56) is `openat` on aarch64,
        /// so calling it with `open`'s two-argument shape passed the *path* as the
        /// directory file descriptor and the open failed. The cross-target test is what
        /// caught that; a single-architecture check could not.
        // `&'static [u8]` rather than `&[u8]`: the safety comment below relies on the string
        // being in static memory (nothing can free or mutate it while the syscall reads it),
        // and the type is what enforces that rather than the comment.
        fn open_ro(path: &'static [u8]) -> isize {
            // SAFETY: `path` is a NUL-terminated byte string in static memory, which the
            // parameter type guarantees; both callers pass a `b"...\0"` literal.
            unsafe {
                syscall3(
                    NR_OPENAT,
                    AT_FDCWD as usize,
                    path.as_ptr() as usize,
                    O_RDONLY | O_CLOEXEC,
                )
            }
        }

        /// The system page size, from `/proc/self/auxv`'s `AT_PAGESZ`.
        ///
        /// Needed because `madvise` rejects an address that is not page-aligned --
        /// unlike `mlock`, which rounds the range itself. 4096 is correct for every
        /// x86_64 Linux, but an aarch64 kernel can be built with 16 or 64 KiB pages.
        /// The old version guessed 4096 when auxv could not be read; on such a kernel
        /// that guess aligns `madvise` to the wrong boundary, and its failure path can
        /// then `munlock`/`MADV_DODUMP` an entire kernel page containing unrelated
        /// data. There is no safe guess, so this returns `None` and the callers fail
        /// closed. A successful value is cached: a page locked while auxv was readable
        /// can still be unlocked if a later read fails.
        fn page_size() -> Option<usize> {
            const PATH: &[u8] = b"/proc/self/auxv\0";
            const AT_PAGESZ: u64 = 6;
            static PAGE_SIZE: core::sync::atomic::AtomicUsize =
                core::sync::atomic::AtomicUsize::new(0);

            let cached = PAGE_SIZE.load(core::sync::atomic::Ordering::Relaxed);
            if cached != 0 {
                return Some(cached);
            }

            // SAFETY: `PATH` is a NUL-terminated byte string in static memory.
            let fd = open_ro(PATH);
            if fd < 0 {
                return None;
            }
            let fd = fd as usize;
            let mut buf = [0u8; 512];
            // A signal storm must not spin here forever: `read(2)` makes no progress while
            // it is interrupted, so the read is retried at most `MAX_EINTR_RETRIES` times
            // and then reported as what it is. The bound is a term of the loop's exit test
            // rather than a second branch after it, so the exit test is the same line the
            // normal path takes: past the bound `n` is still `-4`, which the `n < 16` test
            // below turns into `None` -- the caller's existing "unknown, use the fallback"
            // answer.
            const MAX_EINTR_RETRIES: u32 = 16;
            let mut tries = 0u32;
            let n = loop {
                // SAFETY: `buf` is a live local of exactly the length passed.
                let n = unsafe { syscall3(NR_READ, fd, buf.as_mut_ptr() as usize, buf.len()) };
                tries += 1;
                if n != -4 || tries >= MAX_EINTR_RETRIES {
                    break n;
                }
            };
            // SAFETY: closing a descriptor this function owns.
            unsafe {
                let _ = syscall2(NR_CLOSE, fd, 0);
            }
            if n < 16 {
                return None;
            }
            let n = n as usize;
            let mut i = 0usize;
            while i + 16 <= n {
                let mut ty = [0u8; 8];
                let mut val = [0u8; 8];
                ty.copy_from_slice(&buf[i..i + 8]);
                val.copy_from_slice(&buf[i + 8..i + 16]);
                let ty = u64::from_ne_bytes(ty);
                if ty == 0 {
                    break; // AT_NULL ends the vector
                }
                if ty == AT_PAGESZ {
                    let v = u64::from_ne_bytes(val);
                    // Only accept something that could be a page size; a
                    // truncated or corrupt vector must not produce a bogus mask.
                    if v >= 4096 && v.is_power_of_two() && v <= usize::MAX as u64 {
                        let v = v as usize;
                        PAGE_SIZE.store(v, core::sync::atomic::Ordering::Relaxed);
                        return Some(v);
                    }
                    return None;
                }
                i += 16;
            }
            None
        }

        #[cfg(target_arch = "x86_64")]
        unsafe fn syscall3(number: usize, a: usize, b: usize, c: usize) -> isize {
            let ret: isize;
            core::arch::asm!(
                "syscall",
                inlateout("rax") number as isize => ret,
                in("rdi") a,
                in("rsi") b,
                in("rdx") c,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
            ret
        }

        #[cfg(target_arch = "aarch64")]
        unsafe fn syscall3(number: usize, a: usize, b: usize, c: usize) -> isize {
            let ret: isize;
            core::arch::asm!(
                "svc 0",
                inlateout("x8") number as isize => _,
                inlateout("x0") a as isize => ret,
                in("x1") b,
                in("x2") c,
                options(nostack),
            );
            ret
        }

        /// Bytes currently locked into RAM, from `/proc/self/status`'s `VmLck`.
        ///
        /// There is no syscall for "is this range locked", so the kernel's own accounting
        /// is the answer -- read with raw syscalls because this crate is `no_std` and
        /// has no `std::fs`. A *range* counts as locked if the total is at least its
        /// length, which is what a single-key test wants.
        pub fn locked_bytes() -> Option<u64> {
            const PATH: &[u8] = b"/proc/self/status\0";
            // SAFETY: `PATH` is a NUL-terminated byte string in static memory; O_RDONLY
            // is 0. The fd is closed on every path below.
            let fd = open_ro(PATH);
            if fd < 0 {
                return None;
            }
            let fd = fd as usize;
            // Read to EOF rather than assuming the status text fits one 4 KiB read. `VmLck`
            // follows `Groups` and the namespace lines, so a process with many supplementary
            // groups can push it past a single read; a single-read parser would report
            // `None`, which a caller cannot distinguish from the kernel refusing.
            let mut buf = alloc::vec::Vec::new();
            let mut chunk = [0u8; 4096];
            // Bounded like `page_size`'s read, and in the same shape: EINTR makes no
            // progress, so the read is retried at most `MAX_EINTR_RETRIES` times and then
            // reported as the error it is ("unknown", `None`), the same answer as a refused
            // syscall. The bound is a term of the read loop's exit test, so every line below
            // runs on the normal path.
            const MAX_EINTR_RETRIES: u32 = 16;
            loop {
                let n = {
                    let mut tries = 0u32;
                    loop {
                        // SAFETY: `chunk` is a live local of exactly the length passed.
                        let n = unsafe {
                            syscall3(NR_READ, fd, chunk.as_mut_ptr() as usize, chunk.len())
                        };
                        tries += 1;
                        if n != -4 || tries >= MAX_EINTR_RETRIES {
                            break n;
                        }
                    }
                };
                if n < 0 {
                    // SAFETY: closing a descriptor this function owns.
                    unsafe {
                        let _ = syscall2(NR_CLOSE, fd, 0);
                    }
                    return None;
                }
                let n = n as usize;
                if n == 0 {
                    break;
                }
                // `/proc/self/status` is bounded in practice; refuse an unbounded stream
                // rather than growing without limit.
                if buf.len().saturating_add(n) > 1 << 20 {
                    // SAFETY: closing a descriptor this function owns.
                    unsafe {
                        let _ = syscall2(NR_CLOSE, fd, 0);
                    }
                    return None;
                }
                // This is a diagnostic API returning `Option`, so an allocation failure
                // should report "unavailable" rather than abort the process.
                if buf.try_reserve(n).is_err() {
                    // SAFETY: closing a descriptor this function owns.
                    unsafe {
                        let _ = syscall2(NR_CLOSE, fd, 0);
                    }
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            // SAFETY: closing a descriptor this function owns.
            unsafe {
                let _ = syscall2(NR_CLOSE, fd, 0);
            }
            parse_vmlck(&buf)
        }

        /// Extract the `VmLck:` value (in bytes) from a `/proc/self/status` image.
        ///
        /// Parse bytes, not UTF-8. `comm` is writable through `prctl(PR_SET_NAME)` and
        /// may hold non-UTF-8 bytes; decoding the whole file would fail on those and
        /// return `None`, indistinguishable from the kernel refusing to report. Only
        /// the `VmLck:` line is read, and only its ASCII digits are parsed. Split from
        /// `locked_bytes` so the parsing can be unit-tested with bytes a real process
        /// cannot easily produce (`vmlck_tests` below).
        fn parse_vmlck(buf: &[u8]) -> Option<u64> {
            const NEEDLE: &[u8] = b"VmLck:";
            let n = buf.len();
            let mut i = 0usize;
            // `Name:` comes first, and an unescaped producer of this format could let a
            // process whose comm is `x\nVmLck:\t999999` put a fake line ahead of the real
            // field. Linux 6.6 does not: `proc_pid_status` calls `proc_task_name(..., true)`,
            // which runs `seq_escape_str(..., "\n\\")`, so the newline appears as the two
            // characters `\` and `n` and no fake line-start exists (measured; see
            // `vmlck_tests`). Taking the *last* line-start match keeps the parser correct on
            // an unescaped producer too -- older kernels, or another writer of this layout --
            // because the real `VmLck` is written after `Name` and comm cannot append text
            // below the real fields.
            let mut found = None;
            while i + NEEDLE.len() <= n {
                if (i == 0 || buf[i - 1] == b'\n') && &buf[i..i + NEEDLE.len()] == NEEDLE {
                    found = Some(i);
                }
                i += 1;
            }
            let i = found?;
            let mut j = i + NEEDLE.len();
            while j < n && (buf[j] == b' ' || buf[j] == b'\t') {
                j += 1;
            }
            let start = j;
            while j < n && buf[j].is_ascii_digit() {
                j += 1;
            }
            if j == start {
                return None;
            }
            let mut kb = 0u64;
            let mut k = start;
            while k < j {
                kb = kb.checked_mul(10)?.checked_add((buf[k] - b'0') as u64)?;
                k += 1;
            }
            Some(kb.saturating_mul(1024))
        }

        #[cfg(test)]
        mod vmlck_tests {
            use super::parse_vmlck;

            #[test]
            fn parses_vmlck_even_when_comm_is_not_utf8() {
                // A `comm` of 0xFF 0xFE 0x80 makes whole-file `str::from_utf8` decoding
                // fail, so a live, locked process would report `None` -- the same answer
                // as "the kernel refused".
                let status = b"Name:\t\xff\xfe\x80\nState:\tS (sleeping)\nVmLck:\t   16 kB\n";
                assert_eq!(parse_vmlck(status), Some(16 * 1024));
            }

            #[test]
            fn an_unescaped_name_line_does_not_win() {
                // Synthetic input: Linux 6.6 escapes a newline in `comm` to the two
                // characters `\n` (measured), so this is *not* what `/proc/self/status`
                // produces today. It models an unescaped producer -- an older kernel, or
                // another writer of this layout -- and pins that the parser still takes
                // the last line-start `VmLck:`, which is the real field and comes after
                // `Name`.
                let status =
                    b"Name:\tfake\nVmLck:\t999999 kB\nState:\tS (sleeping)\nVmLck:\t   16 kB\n";
                assert_eq!(parse_vmlck(status), Some(16 * 1024));
            }

            #[test]
            fn a_live_hostile_comm_does_not_forge_a_vmlck_line() {
                // `comm` may contain a newline: `PR_SET_NAME` accepts it and
                // `/proc/self/comm` shows it raw. What matters is `/proc/self/status`.
                // On Linux 6.6 its `Name:` line escapes the newline to the two
                // characters `\` + `n`, so this comm cannot start a fake `VmLck:` line.
                // The assertions are also written so they hold if a producer stops
                // escaping: the parser's last-match rule must return the real field,
                // never the comm's number.
                const PR_SET_NAME: usize = 15;
                const PR_GET_NAME: usize = 16;
                // This test mutates process-global state, so it puts it back. Without the
                // restore, every *later* test in this binary reads `/proc/self/status` (and
                // `/proc/self/comm`) with `comm` left as the hostile string, on every exit
                // path -- including the two skips below, which return after the write.
                let mut saved = [0u8; 16];
                // SAFETY: `saved` is a live 16-byte buffer and `PR_GET_NAME` writes exactly
                // that many bytes into the pointer passed in `arg2`; the kernel NUL-pads a
                // shorter name.
                let got = unsafe {
                    super::syscall3(super::NR_PRCTL, PR_GET_NAME, saved.as_mut_ptr() as usize, 0)
                };
                saved[15] = 0;
                struct CommGuard(Option<[u8; 16]>);
                impl Drop for CommGuard {
                    fn drop(&mut self) {
                        if let Some(saved) = self.0 {
                            // SAFETY: `saved` is a live, NUL-terminated 16-byte buffer and
                            // `PR_SET_NAME` reads at most 16 bytes from it.
                            unsafe {
                                let _ = super::syscall3(
                                    super::NR_PRCTL,
                                    PR_SET_NAME,
                                    saved.as_ptr() as usize,
                                    0,
                                );
                            }
                        }
                    }
                }
                // Only restore what was actually read: if `PR_GET_NAME` was refused, the
                // original is unknown and writing the zero buffer would be worse than
                // leaving the comm this test set.
                let _restore = CommGuard(if got >= 0 { Some(saved) } else { None });
                let name = b"x\nVmLck:\t999999\0";
                // SAFETY: `name` is a NUL-terminated byte string in static memory, and
                // `PR_SET_NAME` reads at most 16 bytes from it. The remaining
                // arguments are unused for this option.
                let ret = unsafe {
                    super::syscall3(super::NR_PRCTL, PR_SET_NAME, name.as_ptr() as usize, 0)
                };
                if ret < 0 {
                    // A syscall filter (or an emulator) can refuse PR_SET_NAME. Nothing
                    // was measured, so this is a visible skip, not a pass; the synthetic
                    // `an_unescaped_name_line_does_not_win` still pins the parser.
                    std::eprintln!(
                        "SKIPPED [a_live_hostile_comm_does_not_forge_a_vmlck_line]: \
                         prctl(PR_SET_NAME) was refused ({ret}); the synthetic unescaped-\
                         input test still pins the parser."
                    );
                    return;
                }

                let Ok(status) = std::fs::read("/proc/self/status") else {
                    std::eprintln!(
                        "SKIPPED [a_live_hostile_comm_does_not_forge_a_vmlck_line]: \
                         /proc/self/status is not readable here; the synthetic unescaped-\
                         input test still pins the parser."
                    );
                    return;
                };
                let real = parse_vmlck(&status).expect("the real VmLck field must parse");
                assert_ne!(
                    real,
                    999_999 * 1024,
                    "the comm's fake VmLck value won; the parser must take the last \
                     line-start match"
                );
                // Read back through the production path too, so the live reader is checked
                // against the same hostile comm. The two parsed *values* are deliberately
                // not compared: `VmLck` is process-wide, and other test threads in this
                // binary may lock or unlock pages between the two reads. The fake number
                // (1 GiB) cannot be a legitimate transient total here.
                let Some(via_production) = super::locked_bytes() else {
                    std::eprintln!(
                        "SKIPPED [a_live_hostile_comm_does_not_forge_a_vmlck_line]: the \
                         production reader cannot report VmLck here; the synthetic \
                         unescaped-input test still pins the parser."
                    );
                    return;
                };
                assert_ne!(
                    via_production,
                    999_999 * 1024,
                    "the production reader adopted the comm's fake VmLck value"
                );
                // Restore now rather than leaving it to the guard's `Drop`, so the restore is
                // *checked* here instead of asserted in a comment: a test that leaves the
                // process's `comm` hostile makes every later test in this binary read a
                // different `/proc/self/status`.
                drop(_restore);
                if got >= 0 {
                    if let Ok(after) = std::fs::read("/proc/self/comm") {
                        assert!(
                            !after.windows(6).any(|w| w == b"VmLck:"),
                            "the hostile comm is still installed after this test ({after:?}): \
                             the restore did not take effect"
                        );
                    }
                }
            }

            #[test]
            fn parses_tabs_and_zero() {
                assert_eq!(parse_vmlck(b"VmLck:\t0 kB\n"), Some(0));
                assert_eq!(parse_vmlck(b"VmLck: 12345 kB\n"), Some(12_345 * 1024));
            }

            #[test]
            fn requires_a_line_start_and_digits() {
                assert_eq!(parse_vmlck(b"XVmLck:\t 8 kB\n"), None);
                assert_eq!(parse_vmlck(b"VmLck:\t kB\n"), None);
                assert_eq!(parse_vmlck(b"VmLck:\n"), None);
                assert_eq!(parse_vmlck(b""), None);
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ))]
    pub(crate) use imp::page_size_pub;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ))]
    pub(crate) use imp::unlock_range_with;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ))]
    pub use imp::{deny_debugging, is_dumpable, lock_range, locked_bytes, unlock_range};

    /// Unsupported on this target: reports `ENOSYS` rather than pretending, so a caller
    /// cannot mistake a no-op for protection.
    ///
    /// # Safety
    ///
    /// This stub never reads or writes through `_ptr`; the parameter exists only because
    /// the supported implementation has the same unsafe signature.
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    )))]
    pub unsafe fn lock_range(_ptr: *const u8, _len: usize) -> Result<(), isize> {
        Err(-38) // ENOSYS
    }
    /// Unsupported on this target: nothing was ever locked, so there is nothing to undo.
    ///
    /// # Safety
    ///
    /// This stub never reads or writes through `_ptr`.
    ///
    /// (This and the two below are `pub` in the module on every target, so they need doc
    /// comments everywhere — `missing_docs` is a hard lint here, and it caught these on
    /// i686, where the module compiles its unsupported arm.)
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    )))]
    pub unsafe fn unlock_range(_ptr: *const u8, _len: usize) {}
    /// Unsupported on this target: `None`, because there is no `VmLck` to read.
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    )))]
    pub fn locked_bytes() -> Option<u64> {
        None
    }

    /// Unsupported on this target: `ENOSYS`, and deliberately not a silent `Ok`. Making a
    /// process un-debuggable is Linux's `prctl`; elsewhere the caller must use the platform's
    /// own mechanism, and returning success here would tell it the process is protected when
    /// it is not.
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    )))]
    pub fn deny_debugging() -> Result<u32, isize> {
        Err(-38) // ENOSYS
    }

    /// Unsupported on this target: `None`, because there is no flag to read.
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    )))]
    pub fn is_dumpable() -> Option<bool> {
        None
    }

    /// The page size, for `Page`'s allocation, on targets with no syscall arm.
    ///
    /// The supported arm reads `AT_PAGESZ` from `/proc/self/auxv`; here nothing is locked,
    /// so all that matters is an allocation alignment generous enough for this arm's
    /// allocator (16 KiB), and `LockedKey::new` fails closed before this value could
    /// mislead anyone.
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    )))]
    pub(crate) fn page_size_pub() -> Option<usize> {
        Some(16 * 1024)
    }

    /// Unsupported on this target: nothing was ever locked, so there is nothing to undo.
    /// Kept as a compiling stub because `LockedKey::drop` is compiled on every target.
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    )))]
    pub(crate) fn unlock_range_with(_ps: usize, _ptr: *const u8, _len: usize) {}

    /// A `Key` that is locked into RAM (and excluded from core dumps) for its lifetime.
    ///
    /// Dropping wipes the page, frees it, and asks the kernel to drop the lock and restore
    /// dumpability. The release is **best effort**: if a syscall filter refuses `munlock`,
    /// the freed page stays locked and dump-excluded (the `VmLck` quota is not returned).
    /// `mem::forget` (or `Box::leak`) leaves the page locked and charged against
    /// `RLIMIT_MEMLOCK` until the process exits, the same caveat every RAII lock has.
    /// The `Deref` impl carries the same warning as
    /// `crate::Key`'s: `key.clone()` copies the plain array. (The other `Deref` hazard,
    /// `==`, is closed: this type has its own constant-time `PartialEq`, and without it
    /// `==` on two `LockedKey`s would not compile — the short-circuiting array comparison
    /// is reached only by an explicit `*a == *b` or an `as_bytes()` comparison.)
    ///
    /// `locked`'s answer to the part of the wipe story a volatile store cannot reach:
    /// while this value is alive its pages cannot be swapped out, and a core dump will
    /// not contain them. It does **not** cover a debugger attached to the process, a
    /// hypervisor reading guest memory, or cold-boot remanence — see the README's
    /// "cannot fix for you" list.
    ///
    /// # `fork` is the boundary that surprises services
    ///
    /// **The lock does not survive `fork`, and the key does.** A forked child gets a
    /// copy-on-write copy of the parent's pages, so it can read the key bytes (and the
    /// integrity tag) directly; `VmLck` accounting is per-process, so the child's copy is
    /// *not* locked and can be written to swap after a write splits the COW page (or after
    /// the parent drops its own key). What the child *does* inherit is
    /// `MADV_DONTDUMP` and the dumpable flag, so `locked::deny_debugging()` still helps —
    /// but a dump exclusion is not a lock. This is Linux semantics, not a property of this
    /// crate, and it is the reason a service that forks should load its keys **after** the
    /// fork (or in each child), or re-`mlock` in the child, rather than inheriting them.
    /// An audit measured each row of that table (parent locked, child reads the plaintext,
    /// child `VmLck` = 0, child's pages swappable after a COW write); this paragraph is the
    /// disclosure that measurement asked for.
    ///
    /// `execve` is the other edge: it resets the dumpable flag (`deny_debugging` does not
    /// cross a successful `exec`), so an exec'd child is dumpable again until it calls it.
    ///
    /// `LockedKey::new` fails when the OS refuses (`ENOMEM` from `RLIMIT_MEMLOCK` is the
    /// usual one), rather than silently leaving the key unprotected: the whole point is
    /// that the caller knows which of the two states it is in. If the kernel page size
    /// cannot be read from `/proc/self/auxv`, it returns `ENOSYS` rather than mislabelling
    /// that environment failure as `ENOMEM`; an impossible `Layout` is `EINVAL`.
    /// The key lives in a page of its own so its address is **stable**.
    ///
    /// This is not an optimisation, it is what makes the lock mean anything.
    /// `mlock` is address-based: it locks the pages covering the address it is
    /// given. Locking a `crate::Key` held in a local and returning
    /// `LockedKey(inner)` would *move* the 32-byte value, typically into the
    /// caller's frame or a return slot, leaving the lock on the callee's dead
    /// stack slot while the live copy sat unprotected on an unlocked page. The
    /// struct would look locked (`locked_bytes()` goes up, the
    /// test passes) and is not. Heap-allocating first means the `Page` can be
    /// moved as much as it likes without the key ever changing address.
    pub struct LockedKey(Page);

    /// Bytes of BLAKE3 kept beside the key as an integrity tag (see `LockedKey::as_bytes`).
    ///
    /// Eight is a judgement, not a security parameter: the tag's job is to notice a
    /// malfunction (a flip in this page), where 64 bits make an accidental agreement
    /// impossible, and its cost is one compression of a 32-byte input. A wider tag would cost
    /// the same — the compression dominates — and detect nothing more against the adversary it
    /// is aimed at.
    pub(crate) const KEY_TAG_LEN: usize = 8;

    /// The integrity tag of a key: the first `KEY_TAG_LEN` bytes of BLAKE3 over the key,
    /// written into `out`.
    ///
    /// Unkeyed on purpose — see `LockedKey::as_bytes` for what that does and does not buy.
    ///
    /// **It writes through `out` rather than returning, and the caller wipes `out`.** The
    /// value is a hash of the key, i.e. key material by this crate's classification (see
    /// `Key`'s redacted `Debug`). A returning version put a copy in this function's own frame
    /// — a local the function cannot wipe, because it is the return value — and that copy sat
    /// on the ordinary stack. `tools/stack_residue.sh` reports an 8-byte `TAG RESIDUE` run in
    /// the `locked` case after the callers' copies are wiped, but it scans the whole
    /// call-chain region rather than attributing a frame, and its blake3-only control leaves
    /// the same 8-byte pattern with no crate code — so the run it finds *today* is the
    /// dependency's XOF output buffer. What the write-through shape removes is the copy this
    /// crate names: exactly one is left, and both callers wipe it (`new` after copying it
    /// into the already-locked page, `check_integrity` before its branch, so the `panic!`
    /// path is covered too).
    fn integrity_tag(key: &[u8], out: &mut [u8; KEY_TAG_LEN]) {
        // An explicit hasher rather than `blake3::hash`, so its internal state can be
        // wiped. `blake3::hash` builds and drops a hasher with no handle, which leaves the
        // chaining value it produced while absorbing the *key* on the stack — and this
        // crate treats "a hash of a key" as key material (see `Key`'s redacted `Debug`).
        // The keyed path zeroizes BLAKE3's state for exactly this reason
        // (`blake3_keyed_multi`); this is the same discipline on the unkeyed call.
        let mut hasher = blake3::Hasher::new();
        hasher.update(key);
        let mut reader = hasher.finalize_xof();
        reader.fill(out);
        reader.zeroize();
        hasher.zeroize();
    }

    impl LockedKey {
        /// Lock a copy of `key` into memory, at an address that will not move.
        ///
        /// The key occupies a **page of its own**, and that is deliberate: `mlock`,
        /// `munlock` and `madvise` are page-granular, so a 32-byte key sharing a page with
        /// another `LockedKey` would not be independent of it -- dropping one would unlock
        /// the other's page while it was still alive and still documented as locked. A
        /// page-aligned allocation of exactly one page — 4 KiB on x86_64 and the common
        /// aarch64 configuration, 16 or 64 KiB where the kernel uses larger pages (see
        /// `page_size`) — costs one page per key and makes the lock the key's own.
        ///
        /// The bytes are copied into that page (so the locked range is the range the caller
        /// uses) and the *whole* page is locked and excluded from core dumps, which is also
        /// what makes the wipe on drop cover everything that could hold key material.
        ///
        /// The lock is taken **before** the key enters the page. Writing first would leave
        /// the key in an ordinary, swappable page until `mlock` returned; a scheduler
        /// preemption in that window can send the page to swap, which is the exposure this
        /// layer exists to prevent. `Page` is an ordinary anonymous allocation, so a
        /// successful `mlock` covers it; the kernel can silently skip special VMAs
        /// (hugetlb, DAX, secretmem), and those are not the mappings used here.
        pub fn new(key: &[u8; crate::KEY_LEN]) -> Result<Self, isize> {
            // Check the platform before allocating. The unsupported stub page size on
            // this target is 16 KiB, so without this an unsupported caller would
            // allocate, wipe and free a page-sized buffer on every attempt and could
            // see ENOMEM/EINVAL before the documented ENOSYS -- a fail-closed error,
            // but the wrong one, and paid for with an allocation that can never work.
            if !SUPPORTED {
                return Err(-38isize /* ENOSYS */);
            }
            let mut page = Page::new()?;
            // Lock the whole page first; on failure `page` is freed by its own `Drop`.
            // SAFETY: `page` owns a live page-sized allocation for as long as `Self`,
            // and this call is the only consumer of it at this point.
            unsafe { lock_range(page.as_ptr(), page.len())? };
            page.bytes_mut()[..crate::KEY_LEN].copy_from_slice(key);
            let mut tag = [0u8; KEY_TAG_LEN];
            integrity_tag(&key[..], &mut tag);
            page.bytes_mut()[crate::KEY_LEN..crate::KEY_LEN + KEY_TAG_LEN].copy_from_slice(&tag);
            // The tag is `BLAKE3(key)` truncated, i.e. key material by this crate's own
            // classification, and the copy in the page is covered by the page's own wipe on
            // drop. This local is the copy that is *not*: wipe it before returning.
            crate::zeroize_array(&mut tag);
            // `integrity_tag` runs a *unkeyed* BLAKE3 finalize (unkeyed on purpose -- its
            // own doc says why); the by-value temporaries in that dependency are still the
            // same kind of residue every AEAD entry point scrubs, and this constructor is a
            // public entry point too.
            crate::scrub_stack();
            Ok(LockedKey(page))
        }

        /// Borrow the key bytes, first checking that the page still holds the key that was
        /// put there.
        ///
        /// **This is the software half of the fault and Rowhammer rows in
        /// `SECURITY-ANALYSIS.md` §8.2.** A hardware fault or a bit flip in the locked page
        /// would otherwise be silent: the key changes, every tag derived from it changes, and
        /// the failure surfaces as "authentication failed" — indistinguishable from a wrong
        /// ciphertext, and in the encryption direction as ciphertexts the peer silently
        /// rejects. Keeping an 8-byte tag beside the key (`KEY_TAG_LEN`, `blake3::hash` of the
        /// key, compared in constant time) turns that into a fail-stop panic at the first use
        /// after the corruption. What it does *not* detect: a fault that also rewrites the tag
        /// (an attacker with two precise faults and knowledge of this layout), and corruption
        /// outside the key and tag region — the rest of the page is never read, so a flip
        /// there is harmless by construction and is not covered by the check. That second half
        /// is asserted, not just documented: `a_corrupted_locked_page_is_detected_on_use` case
        /// (c) flips a byte at the end of the page and requires `as_bytes` to return the key.
        ///
        /// The hash is deliberately **unkeyed**: this is an integrity check against
        /// *malfunction*, not a MAC, and an attacker who can read the page has the key
        /// already, so keying it would buy nothing. It is not a second use of BLAKE3 in the
        /// sense §4.2 is about either — nothing is derived from this value and no adversary
        /// controls its input.
        ///
        /// Cost, measured on this host: **≈1 µs per `as_bytes()` call** (0.84–1.38 µs across
        /// runs on a shared host, 0.84 µs on a quiet core), paid once per encryption and once
        /// per decryption, since both go through it. It is not the ~42 ns a bare
        /// `blake3::hash` of a 32-byte input costs: the integrity tag is **0.18–0.22 µs**
        /// (an XOF fill plus a wipe of the hasher state), and `scrub_stack` issues its
        /// 16 KiB frame of volatile stores at **0.65–1.1 µs**, the dominant term. That is
        /// 20–33x the bare-hash figure, and a locked-key 64-byte encrypt carries **two**
        /// scrubs (this one and the AEAD entry point's): measured +0.4–1.0 µs, +16–41%
        /// depending on API and core contention, negligible at 1 MiB. It also reserves the
        /// 16 KiB scrub frame on the caller's stack; see `stack_requirement_bytes`.
        pub fn as_bytes(&self) -> &[u8; crate::KEY_LEN] {
            // SAFETY: `new` wrote `KEY_LEN` initialised bytes at the start of the page; the
            // page is page-aligned, so the cast is aligned for `[u8; KEY_LEN]` (alignment
            // 1); nothing writes through this reference; and the allocation outlives it.
            let bytes = unsafe { &*(self.0.as_ptr() as *const [u8; crate::KEY_LEN]) };
            self.check_integrity(bytes);
            bytes
        }

        /// Recompute the page's integrity tag and compare it in constant time.
        ///
        /// `#[inline(never)]` for the same reason the two gates are: one fault should not be
        /// able to reach both this check and the caller's use of the key through shared code.
        /// Panics — this is the crate's one non-error failure, and it is deliberate: after a
        /// detected corruption there is no correct answer to give, and continuing would use a
        /// key that is not the caller's.
        #[inline(never)]
        fn check_integrity(&self, bytes: &[u8; crate::KEY_LEN]) {
            let mut expected = [0u8; KEY_TAG_LEN];
            integrity_tag(&bytes[..], &mut expected);
            // SAFETY: `new` wrote `KEY_TAG_LEN` initialised bytes immediately after the key.
            let stored = unsafe {
                core::slice::from_raw_parts(self.0.as_ptr().add(crate::KEY_LEN), KEY_TAG_LEN)
            };
            let ok = expected.as_slice().ct_eq(stored);
            // Wipe *before* the branch, so the copy survives on neither path: the `panic!`
            // below unwinds without running any later statement, so a wipe placed after it
            // would cover the success path only — and this function runs on every `as_bytes`,
            // i.e. on every encryption and decryption through this key. `ok` is a `Choice`
            // and does not alias the buffer, so clearing it first is sound.
            crate::zeroize_array(&mut expected);
            // Same BLAKE3 XOF by-value temporaries as every other entry point.
            crate::scrub_stack();
            if !bool::from(ok) {
                panic!(
                    "LockedKey: the locked page no longer holds the key that was stored in it \
                     (hardware fault or memory corruption). Refusing to use a key that is not \
                     the caller's; see `SECURITY-ANALYSIS.md` §8.2, the fault and Rowhammer \
                     rows."
                );
            }
        }

        /// Whether this key's pages are actually locked, read back from the kernel.
        ///
        /// Comparing `VmLck` before and after is the only way to ask; this reports the
        /// process-wide total, which is what a single-key program wants.
        pub fn locked_bytes() -> Option<u64> {
            locked_bytes()
        }
    }

    impl core::ops::Deref for LockedKey {
        type Target = [u8; crate::KEY_LEN];
        fn deref(&self) -> &[u8; crate::KEY_LEN] {
            LockedKey::as_bytes(self)
        }
    }

    /// Two locked keys compare in **constant time**, as [`crate::Key`]'s do.
    ///
    /// Both sides go through [`LockedKey::as_bytes`], so the page's integrity check runs on
    /// each -- a corrupted page panics here exactly as it does on any other read, which is
    /// the type's fail-stop contract rather than an exception to it.
    impl PartialEq for LockedKey {
        fn eq(&self, other: &LockedKey) -> bool {
            bool::from(self.as_bytes().ct_eq(other.as_bytes()))
        }
    }

    /// The by-reference spelling (`key == &other`).
    impl PartialEq<&LockedKey> for LockedKey {
        fn eq(&self, other: &&LockedKey) -> bool {
            bool::from(self.as_bytes().ct_eq(other.as_bytes()))
        }
    }

    /// The `Eq` marker, for the reason [`crate::Plaintext`]'s records.
    impl Eq for LockedKey {}

    /// A `LockedKey` may be moved to another thread, and borrowed from several.
    ///
    /// Neither was true by default: the type owns a raw pointer, so the compiler derives
    /// neither `Send` nor `Sync`, and an `ultra` user who wants to hand a locked key to a
    /// worker thread could not compile — the lock layer then forces a single-threaded
    /// shape on the surrounding program, which is a strange thing for a *harden the key's
    /// residency* feature to do. (Recorded as a usability limitation by an auditor, which is
    /// how the missing impls were noticed.)
    ///
    /// SAFETY, for both: the pointer in `Page` is uniquely owned — one `alloc` in `new`, one
    /// `dealloc` in `Page::drop` — and nothing in this module stores thread-affine state.
    /// `mlock`, `munlock` and `madvise` are process-wide operations with no calling-thread
    /// requirement, so running `LockedKey::drop` (wipe, `munlock`, `MADV_DODUMP`, free) on a
    /// different thread than `new` is sound, and that is the whole of the type's thread
    /// interaction. `Sync` is sound because every shared access is `as_bytes(&self)` returning
    /// an immutable `&[u8; 32]`: there is no interior mutability to race on, and the
    /// allocation outlives any borrow by construction.
    // SAFETY: `Send` — the `Page` pointer is uniquely owned (one `alloc` in `new`, one
    // `dealloc` in `Page::drop`), and nothing in this module stores thread-affine state:
    // `mlock`, `munlock` and `madvise` are process-wide with no calling-thread requirement,
    // so running the whole of `LockedKey::drop` (wipe, `munlock`, `MADV_DODUMP`, free) on a
    // different thread than `new` is sound.
    unsafe impl Send for LockedKey {}
    // SAFETY: `Sync` — every shared access is `as_bytes(&self)`, an immutable
    // `&[u8; KEY_LEN]`; there is no interior mutability to race on, the allocation
    // outlives any borrow by construction, and the immutability argument above means
    // concurrent borrows cannot observe a mutation.
    unsafe impl Sync for LockedKey {}

    /// Flip one byte of the locked page, for the integrity test.
    ///
    /// `cfg(test)` because there is no other way to reach the page from a test: the point of
    /// `LockedKey` is that nothing outside it can write there, which is also what makes a
    /// corruption test need a hook. Offsets are page-relative and may be anywhere in the page,
    /// so a test can hit the key, the integrity tag, or the unused remainder on purpose — the
    /// last of those is how the "no false alarm" half of the boundary is tested.
    #[cfg(test)]
    impl LockedKey {
        pub(crate) fn flip_byte_for_test(&mut self, offset: usize) {
            // The whole page, not just key+tag: the unused remainder is a case the test needs
            // to reach (a flip there must *not* be reported). The bound covers the whole
            // page, not only `KEY_LEN + KEY_TAG_LEN`.
            assert!(
                offset < self.0.len(),
                "test offset must be inside the page ({} bytes), got {offset}",
                self.0.len()
            );
            // SAFETY: the page is uniquely owned by `self`, the whole page was allocated and
            // zeroed by `new`, and the write is a plain byte store.
            unsafe {
                let p: *mut u8 = self.0.bytes_mut().as_mut_ptr().add(offset);
                *p ^= 0x01;
            }
        }
    }

    /// One page-aligned, page-sized, zeroed allocation.
    ///
    /// Exists so a key can own its page: every syscall this module uses acts on pages, so
    /// an allocation smaller than one would share with whatever the allocator put next to it.
    struct Page {
        ptr: *mut u8,
        layout: alloc::alloc::Layout,
        page_size: usize,
    }

    impl Page {
        fn new() -> Result<Self, isize> {
            // Fail closed when the kernel page size cannot be established. A guessed
            // alignment is not safe on a 16/64 KiB-page kernel: the lock would cover a
            // kernel page shared with unrelated allocations. Report the environment
            // failure as ENOSYS, matching `lock_range`; only a genuine null allocation
            // is ENOMEM, so callers do not mistake an unreadable `/proc` for a memory
            // limit and retry the wrong thing.
            let ps = page_size_pub().ok_or(-38isize /* ENOSYS */)?;
            let layout = alloc::alloc::Layout::from_size_align(ps, ps)
                .map_err(|_| -22isize /* EINVAL */)?;
            // SAFETY: `layout` has a non-zero size (one page), which is all this call
            // requires; the result is checked for null and freed with the same layout.
            let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
            if ptr.is_null() {
                Err(-12isize /* ENOMEM */)
            } else {
                Ok(Page {
                    ptr,
                    layout,
                    page_size: ps,
                })
            }
        }
        fn page_size(&self) -> usize {
            self.page_size
        }
        fn as_ptr(&self) -> *const u8 {
            self.ptr
        }
        fn len(&self) -> usize {
            self.layout.size()
        }
        fn bytes_mut(&mut self) -> &mut [u8] {
            // SAFETY: `ptr` and the size come from the allocation made in `new`, which is
            // still alive and uniquely owned by `self`.
            unsafe { core::slice::from_raw_parts_mut(self.ptr, self.layout.size()) }
        }
    }

    impl Drop for Page {
        fn drop(&mut self) {
            // Wipe the whole page before freeing it, so *every* path that ends a page's life
            // leaves no key material in memory the allocator will hand out again.
            //
            // `LockedKey::drop` already wipes — before it unlocks, for a swap-window reason —
            // but `Page` is also dropped directly by `LockedKey::new`'s early return once a
            // `Page` exists (the refused `lock_range`; the `Layout` and page-size refusals are
            // raised inside `Page::new`, before any `Page` or allocation exists) and by every
            // unwind out of `new`. The key is written *after* the fallible `lock_range`,
            // so today's `lock_range` refusal drops an all-zero page; the wipe earns its place
            // on the panic/unwind path and as the one place that cannot be forgotten when
            // another early return is added after the write.
            //
            // Cost: one page of volatile stores, once per key lifetime. It is a *volatile*
            // store rather than a plain one for the same reason the other wipes are: a plain
            // store to memory that is about to be freed is a dead store the optimizer may drop.
            crate::zeroize_slice(self.bytes_mut());
            // SAFETY: the pointer and layout `new` allocated, freed exactly once.
            unsafe { alloc::alloc::dealloc(self.ptr, self.layout) }
        }
    }

    impl Drop for LockedKey {
        fn drop(&mut self) {
            // Wipe *before* unlocking, and the order is the point: `munlock` makes the pages
            // swappable again, so unlocking first opens a window in which a key whose entire
            // reason for being locked could be written to swap.
            //
            // The whole page is wiped, not just the 32 key bytes: that page is what was
            // locked and what could hold key-derived spill, and `Page`'s own `Drop` frees it
            // immediately afterwards either way.
            crate::zeroize_slice(self.0.bytes_mut());
            // Pass the size that was established when the page was allocated and locked;
            // recomputing it could fail (and leave the page locked) if auxv became
            // unreadable in the meantime.
            unlock_range_with(self.0.page_size(), self.0.as_ptr(), self.0.len());
        }
    }

    impl core::fmt::Debug for LockedKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("LockedKey([REDACTED; 32], locked)")
        }
    }
}

// ── Zeroize helpers ───────────────────────────────────────────────────

/// Zeroize a mutable byte slice in a way the compiler cannot optimize away.
///
/// Writes in `usize`-sized chunks where alignment permits, rather than
/// byte-by-byte: `write_volatile` blocks vectorisation, so one volatile store
/// per byte would dominate the cost of the (SIMD-accelerated) cipher itself.
/// `write_volatile` requires natural alignment, so the leading bytes are
/// written singly until the pointer is `usize`-aligned.
fn zeroize_slice(slice: &mut [u8]) {
    // SAFETY: `slice` is a live `&mut [u8]` of exactly `len` bytes, so the pointer
    // is valid for writes of that many bytes, and no other reference to them
    // exists while `slice` is borrowed.
    unsafe { crate::zeroize_raw(slice.as_mut_ptr(), slice.len()) };
}

/// Overwrite `len` bytes at `ptr` with volatile zero stores, through a raw pointer.
///
/// The raw-pointer form of [`zeroize_slice`], for bytes that may **not** be
/// borrowed as a `&mut [u8]` — the uninitialised capacity past a `Vec`'s length,
/// say, where forming a slice reference would be undefined behaviour. Same
/// chunking and alignment reasoning as `zeroize_slice`, which delegates here so
/// the two cannot drift.
///
/// # Safety
///
/// `ptr` must be valid for writes of `len` bytes, and those bytes must not be
/// reachable through a live reference for the duration of the call.
unsafe fn zeroize_raw(ptr: *mut u8, len: usize) {
    // The leading loop aligns to `align` and the wide loop advances by `chunk`, so the
    // `*mut usize` stores stay aligned only while the two are equal. They are on every
    // target this crate supports; assert it here rather than assume it, because a target
    // with `size_of::<usize>() != align_of::<usize>()` would make those stores UB.
    const _: () = assert!(core::mem::size_of::<usize>() == core::mem::align_of::<usize>());
    let chunk = core::mem::size_of::<usize>();
    let align = core::mem::align_of::<usize>();

    let mut i = 0usize;
    // Leading bytes up to the first naturally aligned position.  These MUST be
    // written: starting the loop at the aligned offset instead would silently
    // leave `align - 1` bytes of secret material un-wiped.
    while i < len && (ptr as usize).wrapping_add(i) % align != 0 {
        // SAFETY: `i < len`, and the caller guarantees `ptr` is valid for writes
        // of `len` bytes, so `ptr.add(i)` is in bounds and writable.
        core::ptr::write_volatile(ptr.add(i), 0);
        i += 1;
    }
    while len - i >= chunk {
        // SAFETY: `len - i >= size_of::<usize>()` keeps the store in bounds, and
        // the loop above left the pointer `usize`-aligned, which `write_volatile`
        // on a `*mut usize` requires.  The subtraction cannot underflow: `i` starts
        // at zero and every increment is bounded by the loop condition.
        core::ptr::write_volatile(ptr.add(i) as *mut usize, 0);
        i += chunk;
    }
    // Trailing bytes.
    while i < len {
        // SAFETY: as in the leading loop: `i < len`, so the store is in bounds.
        core::ptr::write_volatile(ptr.add(i), 0);
        i += 1;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Overwrite the stack region the key derivations just used.
///
/// Every entry point calls this in every feature configuration, after its last
/// derivation. The residue it targets is present even in the opt-out build: BLAKE3's
/// by-value temporaries leave `k_in` (and fragments of the other derived values) in
/// frames no named wipe can reach.
///
/// Every named **byte buffer** this crate owns at function scope is wiped, and
/// `tools/stack_residue.sh` confirms that the master key never survives in the
/// call-chain stack region. What is *not* reachable by a volatile store, and is
/// therefore outside this claim, is a value the compiler keeps in an architectural
/// register or an unnamed spill slot: the scalar quarter-round words
/// (`chacha20_rounds`'s `a`/`b`/`c`/`d`), and the SIMD transposes' `t*`/`s*`
/// temporaries. `blocks8`'s per-word `init = _mm256_set1_epi32(s[i] as i32)`
/// broadcast is the same class: the final addition's operand is a nameless
/// temporary, so the word it broadcasts is not swept even though `x` and `s`
/// are. `zeroize_xmm`/`zeroize_ymm`/`zeroize_neon` wipe the named state
/// arrays (`x`, `orig`, `w`) they are handed; they cannot clear XMM/YMM/NEON
/// registers. An audit measured that making those three helpers no-ops leaves the
/// functional tests green -- they are residue measures, not behaviour -- so this
/// paragraph, not the test suite, is what states their scope. What *does*
/// survive is derived material in frames a wipe does not reach: the **whole 32-byte
/// `k_in`**, left by the dependency's by-value temporaries (the `Hasher::new_keyed`
/// return and the `ChunkState` built from the key — the copies the comment on
/// `blake3_keyed_multi` names), and the `blake3` dependency's XOF output block, whose frames
/// hold a run of `enc_key ‖ enc_nonce` (16 of the 44 bytes, and 4 of `k_out`'s 32, on the
/// 4,096-byte derived-value scan an audit ran; `k_out` runs to ~16 bytes under `pure`).
/// The committed `tools/stack_residue.sh` reconstructs `k_in`, `k_out`, `enc_seed`,
/// `enc_key` and `enc_nonce` independently from the public construction, checks that
/// reconstruction against the public tag and ciphertext, and searches 1 MiB for all of
/// them (plus `locked`'s tag where the platform supports it).  This crate cannot name those
/// frames, let alone zeroize them — `k_in` it does name and wipe, and the wipe does
/// not reach the copy the compiler left behind.
///
/// Those frames can, however, be **overwritten**, because they sit below this
/// function's own frame and are about to be reused anyway.  Calling this from an
/// entry point after the last derivation turns "the dependency's residue is still
/// there" into "the region it lived in has been rewritten", using the stack the way
/// it is normally used rather than doing anything fragile.
///
/// Two limits, stated rather than implied:
///
/// * It is not a proof.  A compiler may keep a secret in a register, or spill it
///   further down than `SCRUB_LEN`.  The constant is several times the deepest frame
///   measured, and the tool that measures it is committed so the claim can be
///   rechecked instead of believed.
/// * It reaches only this thread's stack.  A value already written to swap, a core
///   dump, or another process is what `locked` is for, not this.
#[inline(never)]
fn scrub_stack() {
    // The derivation frames measured ~3.4 KiB deep; this leaves ample margin.
    //
    // The margin is stack *usage* as well as coverage: this buffer is a 16 KiB frame, so a
    // thread whose remaining stack is smaller than that faults here -- measured on a 32 KiB
    // thread stack, which survives ~16 KiB of prior consumption in a build without the
    // scrub and fails at 8 KiB with it. A caller that runs AEAD on small-stack threads
    // must size them for it.
    let mut buf = [0u8; SCRUB_LEN];
    // The buffer is already zero, so a plain store would be a dead store the
    // optimizer may delete -- and deleting it is exactly what must not happen.
    // `zeroize_array` issues volatile stores, so the write to this address range
    // happens.  Note what is being written to *is the point*, not what is in it.
    crate::zeroize_array(&mut buf);
    core::hint::black_box(&buf);
}

/// Plain-old-data marker for [`zeroize_array`].
///
/// Implemented only for `u8`, `u32` and arrays of them. A padded struct cannot be passed:
/// `size_of::<T>()` would include padding and the resulting `&mut [u8]` could cover
/// uninitialized bytes, which is UB even for a write-only slice. A type with an invalid
/// all-zero bit pattern (an enum, `NonZero*`, a reference) is excluded for the same reason.
/// The trait is private, so a future call site with such a type fails to compile instead of
/// silently introducing UB.
trait ZeroizePlain: Copy {}
impl ZeroizePlain for u8 {}
impl ZeroizePlain for u32 {}
impl<T: ZeroizePlain, const N: usize> ZeroizePlain for [T; N] {}

/// Volatile-zero the raw memory of a plain integer array.
///
/// This replaces the `zeroize` crate **for the buffers this crate owns** (the dependency's
/// own state is still wiped through its `Zeroize` impl).  Stores are issued in `usize`-sized
/// chunks where alignment permits, because `write_volatile` blocks
/// vectorisation and a byte-at-a-time loop over a 512-byte SIMD state costs
/// more than the cipher round itself.  `black_box` stops the optimizer from
/// eliding the wipe when the value is dead afterwards (e.g. an HChaCha20 state
/// that has already been consumed).
fn zeroize_array<T: ZeroizePlain>(value: &mut T) {
    let bytes = core::mem::size_of::<T>();
    let p = value as *mut T as *mut u8;
    // SAFETY: the private `ZeroizePlain` bound admits only integers and arrays of them,
    // so `p` points at `bytes` initialised bytes, every bit pattern is a valid `u8`, and
    // the slice is in bounds and uniquely borrowed.
    let slice = unsafe { core::slice::from_raw_parts_mut(p, bytes) };
    crate::zeroize_slice(slice);
    core::hint::black_box(value);
}

// ── Public API ───────────────────────────────────────────────────────

/// Derive `(k_in, k_out, enc_seed)` from a key and nonce.
///
/// XChaCha20-style: `subkey = HChaCha20(key, nonce[0..16])`, then two ChaCha20
/// keystream blocks under `SUBKEY_DOMAIN || nonce[16..24]` — counter 0 yields the
/// two tag keys (inner and outer), counter 1 the encryption seed.
///
/// Three 256-bit values rather than one 64-byte block.  This does **not** widen the
/// equal-material route: all three are, for a fixed nonce, deterministic functions of
/// the single 256-bit `subkey`,
/// so two keys that agree on the whole triple need a collision in `subkey` — a `2^128` birthday, the
/// same order as the tag's own collision bound, **not** a 768-bit one.  What the
/// three values buy is that no master key need enter any hash message (Thm 2's
/// cascade carries no key-dependent input); what they do not buy is commitment
/// against an adversary who chooses keys — a route in the *attacker-chosen* game
/// this crate prices as follows: the key-commitment half falls at `2^128`, with
/// both keys decrypting to the same plaintext, while the two-different-messages
/// half is `≈ 2^256`, bounded by Theorem 5 (`q²/2^512`, tight under A6⁺).
/// See `SECURITY-ANALYSIS.md` §4.5.
/// # Why this writes through the caller's slices
///
/// A 96-byte aggregate return would make the compiler materialise an unnamed temporary for the
/// return value — a copy no `zeroize_array` call can name, and therefore none can wipe. A stack
/// scan found exactly that shape for `derive_enc`'s 44-byte return, whose tail survived a round
/// trip.
/// Writing into the caller's buffers leaves the caller's own named locals as the only copies,
/// and the caller already wipes them. (Not *provable* — a compiler may still spill — which is
/// why `derive_enc`'s doc keeps the regression test as the check rather than an argument; this
/// function follows the same shape for the same reason.)
fn derive_material(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    k_in: &mut [u8; 32],
    k_out: &mut [u8; 32],
    enc_seed: &mut [u8; 32],
) {
    let mut subkey = [0u8; 32];
    hchacha20_into(key, &nonce[0..16].try_into().unwrap(), &mut subkey);
    let mut subkey_nonce = [0u8; 12];
    subkey_nonce[0..4].copy_from_slice(&SUBKEY_DOMAIN);
    subkey_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let mut block0 = [0u8; 64];
    chacha20_keystream_raw(&subkey, 0, &subkey_nonce, &mut block0);
    let mut block1 = [0u8; 64];
    chacha20_keystream_raw(&subkey, 1, &subkey_nonce, &mut block1);

    k_in.copy_from_slice(&block0[0..32]);
    k_out.copy_from_slice(&block0[32..64]);
    enc_seed.copy_from_slice(&block1[0..32]);

    crate::zeroize_array(&mut subkey);
    crate::zeroize_array(&mut subkey_nonce);
    crate::zeroize_array(&mut block0);
    crate::zeroize_array(&mut block1);
}

/// `out.len()` bytes of `BLAKE3_keyed(key, parts[0] || parts[1] || ...)`, in
/// BLAKE3's XOF mode.
///
/// This is the **single seam** through which every keyed-BLAKE3 use of the `blake3`
/// dependency in this crate passes (the `ultra` witness is a separate implementation,
/// not a second caller).  That matters for two reasons:
///
/// * The formal harnesses stub exactly this function.  Two separate call sites
///   reaching into `blake3` directly would leave one of them unmodelled, and a
///   harness that stubs the wrong one silently proves nothing.
/// * Kani cannot run the real BLAKE3: its CPU-feature detection lowers to inline
///   assembly, which CBMC rejects.  Stubbing one seam removes all of it.
///
/// Taking a slice of parts rather than one concatenated buffer keeps the key out
/// of a growable heap allocation: the callers pass stack arrays. `derive_tag` does
/// build one contiguous buffer for mid-sized messages (it is measurably faster, see
/// there); that buffer is exact-sized and wiped before it is dropped, so no copy of
/// the key is stranded.
fn blake3_keyed_multi(key: &[u8; 32], parts: &[&[u8]], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for p in parts {
        hasher.update(p);
    }

    // The XOF reader is not free: building it and filling through it measured ~40 ns
    // more than `finalize()` on a 40-byte keyed input. Outputs of at most 32 bytes --
    // the inner digest and the v0.4/v0.5/v0.6 material -- are prefixes of the same
    // stream, so they take the cheaper path. Both branches wipe what they hold, and
    // `tests/security.rs` counts each of the three call sites as the witness that the
    // seam still wipes the dependency's state.
    if out.len() <= 32 {
        let mut hash = hasher.finalize();
        out.copy_from_slice(&hash.as_bytes()[..out.len()]);
        // `blake3::Hash` is `Copy`, so it cannot implement `ZeroizeOnDrop` -- a type
        // cannot be both. The value it holds is key-derived, and on the v0.4/v0.5/v0.6
        // material path it *is* `k_in`/`k_out`/`enc_seed`, so it is wiped here exactly
        // as the reader is in the other branch. The fork wipes what it can of its own
        // by-value temporaries (`Output::root_hash`, `blake3/PATCHES.md`); this is the
        // part that has to happen on this side of the seam.
        hash.zeroize();
    } else {
        let mut reader = hasher.finalize_xof();
        reader.fill(out);
        // The XOF reader carries key-derived output state, so it is wiped too.
        reader.zeroize();
    }

    // `blake3::Hasher` holds its key in `key: CVWords`, and this crate cannot
    // reach that memory: wiping it needs the dependency's own `zeroize` support
    // (enabled in Cargo.toml), and it is *not* automatic on drop.
    //
    // Under Kani this code is unreachable, because harnesses stub this whole
    // function -- which also keeps `zeroize`'s own inline assembly out of the
    // verification scope.
    //
    // This wipe is not free, and it is worth knowing what it costs. The profile this
    // figure comes from predates the two-level tag: callgrind then put
    // `<Hasher as Zeroize>::zeroize` at 15% of all instructions in a 64-byte round
    // trip, with four calls per round trip (tag and key derivation, each encrypting
    // and decrypting). The two-level tag adds one keyed call per direction — six per
    // round trip — so that call count is stale, and the share has not been measured
    // again. The cost is dominated by the fork wiping its 54-entry CV stack one byte
    // at a time; that wipe now writes the same bytes as one volatile block write
    // instead, which measured ~50 ns cheaper per call and covers exactly the same
    // memory -- the spare slots above the live length are *not* provably zero (an
    // `ArrayVec` leaves them uninitialized and `reset`/`clear` keep stale chaining
    // values there), so they still have to go. What it guarantees is
    // this crate's own copies: every
    // named buffer holding key material in this file is wiped, and the dependency's
    // state is wiped by the two calls below. What it cannot reach are the
    // dependency's *by-value* temporaries (the `Hasher::new_keyed` return, a
    // `ChunkState` built from the key on the multi-chunk path), and audits measured
    // exactly that: a copy of `k_in` left in dead stack frames on the `hardened` build
    // for inputs above ~950 bytes, readable across threads, thread-stack reuse and
    // `fork` until `scrub_stack` (which every build now runs) covers it. The same region holds
    // shorter fragments of the other two secrets -- a 4-byte prefix of `k_out` (at
    // `k_in + 0x40`) and of `enc_seed` in one probe -- so "the residue is `k_in` only"
    // would be too narrow, even though a 4-byte prefix is not a key. The shape depends on
    // the profile: with this crate's release profile (LTO on) it is the full 32 bytes,
    // with LTO off a 16-24 byte prefix, and the deepest frames move with the
    // overflow-checks setting -- so "no copy survives" is false in a way codegen
    // chooses, and `tools/stack_residue.sh` only searches for the master key. Two
    // further probes of the same region say how far the variation goes: in the `pure`
    // build (Rust ChaCha backend) `k_in` appears as an 8-16 byte prefix on encryption
    // and a full 32 bytes on decryption, with `k_out` at a 16-byte half; and the
    // release/no-default decrypt paths leave 8-12 bytes of `enc_nonce`, which a scan
    // anchored on whole 32-byte keys does not see at all. No single configuration left
    // both a whole `k_in` and a whole `k_out` in reach -- the two configurations that come
    // closest split them (release keeps `k_in` whole, `k_out` short; debug keeps
    // `k_out` whole, `k_in` not at all) -- so an offline forgery still needs a
    // second source, but "which secret, how long, how many copies" is a property of
    // the build rather than of the construction. The claim is not simply "no copy of
    // the MAC key survives the call"; that depends on all of the above.
    hasher.zeroize();
}

/// Convenience wrapper for the single-part case.
fn blake3_keyed_xof(key: &[u8; 32], data: &[u8], out: &mut [u8]) {
    blake3_keyed_multi(key, &[data], out);
}

/// Total sizes of the inner hash's input — the `8 + NONCE_LEN + 16` head plus AAD
/// plus message (`48 + aad.len() + msg.len()`), not the message length alone — whose
/// tag is hashed through one contiguous buffer instead of three `update` calls. See
/// `derive_tag` for why, and for the measurements.
const TAG_CONCAT_LIMIT: usize = 65_536;
/// Below this, the copy wins nothing measurable: at most one 1 KiB chunk to batch,
/// where BLAKE3 gains little from a single call.
const TAG_CONCAT_MIN: usize = 2_048;

/// The 520-bit tag, computed in **two levels**.
///
/// ```text
/// X   = BLAKE3_keyed(k_in,  DOM_PRE || N || le64(|A|) || le64(|M|) || A || M)   32 B
/// tag = BLAKE3_keyed(k_out, DOM_TAG || X)                                       65 B
/// ```
///
/// Two properties are load-bearing and easy to lose in a refactor:
///
/// * **No hash message contains the master key.**  The inner hash absorbs the
///   public context under `k_in`; the outer turns that 32-byte digest into the tag
///   under the independent key `k_out`.  This is the NMAC shape, and it is what
///   makes the tag's PRF/collision claim rest on "keyed BLAKE3 is a PRF" alone: in both calls
///   the message is a value the reduction can construct, so the standard
///   PRF/cascade reductions apply.
///
///   The alternative — a *single* keyed BLAKE3 with the master key `K` also in the
///   input — is what this revision replaces.  It is committing too, but it puts the
///   hash's key and a 32-byte substring of its message in the same call as two
///   correlated functions of one secret, a key-dependent-input step that no
///   black-box reduction from "keyed BLAKE3 is a PRF" reaches
///   (`SECURITY-ANALYSIS.md` §2.1, node L3.6, with a separation showing the gap is
///   real).  Two levels remove the correlation outright.  They do **not**, however,
///   restore the equal-material closure the single level's `K` provided: all three
///   derived values are, for a fixed nonce, functions of the single 256-bit `subkey`,
///   so giving two keys
///   the same triple costs a `subkey` collision — a `2^128` birthday, not a 768-bit one.
///   A subkey collision is not harmless here.  That is a route in the *attacker-chosen* commitment
///   game, which `SECURITY-ANALYSIS.md` §4.5 prices at `2^128` (the key route:
///   both openings recover the *same* plaintext); the *target* bound this crate
///   does claim — a given ciphertext, `≈ 2^-256` per candidate key, the `subkey`
///   preimage — has the same value, although its object moved from the tag to the subkey.
/// * **Lengths are encoded and every field is fixed width.** BLAKE3 is not
///   vulnerable to length extension (its finalisation is flagged, unlike
///   Merkle–Damgård constructions), but `A || M` alone would be ambiguous:
///   `("ab", "c")` and `("a", "bc")` would hash identically. The two `u64`
///   length fields remove that.
///
/// The parts are not always fed incrementally: within
/// `TAG_CONCAT_MIN..=TAG_CONCAT_LIMIT` they are copied once into one exact-sized
/// contiguous heap buffer — BLAKE3 only takes its batched SIMD path when a call
/// starts on a chunk boundary, and the copy wins at mid sizes (the body has the
/// measurements) — which is `zeroize_slice`d before it is dropped. Outside the
/// window, and when the allocator refuses, the parts are fed incrementally and no
/// buffer is allocated for them. The buffer cannot grow (`try_reserve_exact`
/// reserves the whole total before anything is written), so that one allocation is
/// all there is, and it is wiped before it is freed; no key material enters it:
/// nothing in the inner hash's *input* is secret in the key-material sense,
/// because the key is used as a key, not as data.
fn derive_tag(
    k_in: &[u8; 32],
    k_out: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    msg: &[u8],
) -> [u8; TAG_LEN] {
    #[cfg(test)]
    test_counters::DERIVE_TAG_CALLS.with(|c| c.set(c.get() + 1));

    // Inner hash: fixed-width head (domain, nonce, two lengths), then AAD and M.
    // The head is public — it holds no key material — so unlike the single-level
    // revision it needs no wipe.  The digest it produces is key-derived and is
    // wiped below.
    let mut head = [0u8; 8 + NONCE_LEN + 16];
    head[0..8].copy_from_slice(&DOM_PRE);
    head[8..8 + NONCE_LEN].copy_from_slice(nonce);
    head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());

    let mut inner = [0u8; 32];
    // How the bytes are *fed* does not change the hash -- only their order does --
    // so this is free to pick whichever call shape is faster:
    //
    // BLAKE3's incremental API only takes its batched SIMD path (`hash_many`)
    // when a call starts on a chunk boundary. Feeding it `head`, then `aad`, then
    // `msg` starts the big call part-way into a chunk, which drops the whole
    // message onto the one-block-at-a-time path. Measured on x86_64, per message:
    //
    //     size     three updates   one contiguous   ratio
    //     1 KiB         1120 ns          1089 ns     1.0x
    //     4 KiB         2796 ns          1310 ns     2.1x
    //    16 KiB         4734 ns          2098 ns     2.3x
    //    64 KiB        10239 ns          7478 ns     1.4x
    //     1 MiB       117795 ns        112902 ns     1.0x
    //
    // A contiguous buffer costs a copy (about 0.07 ns/byte), so the win is
    // size-bounded: below one chunk there is nothing to batch, and above
    // ~64 KiB the copy costs more than the batching saves.  (The table was
    // measured before the two-level change, when the head was 80 bytes; it is now
    // 48, which shifts the totals but not the shape of the trade.)
    //
    // `checked_add`, not `+`: on a 32-bit target this sum can overflow, because
    // `check_lengths` cannot fire there (`MAX_MSG_SIZE` = 2^38 > `u32::MAX`, as
    // `test_length_guard_cannot_fire_on_32_bit` records), so `aad.len() + msg.len()` is
    // bounded only by the address space. Reaching it needs ~4 GiB of live slices, so it is
    // not exploitable -- but a *wrapping* sum would pick a branch by accident, and an
    // `overflow-checks` build would panic on a caller's input. `None` is the honest
    // answer: "larger than any total this fast path serves".
    let window = head
        .len()
        .checked_add(aad.len())
        .and_then(|t| t.checked_add(msg.len()))
        .filter(|t| (TAG_CONCAT_MIN..=TAG_CONCAT_LIMIT).contains(t));
    match window {
        // The contiguous buffer is a performance choice, so a refusal falls back to the
        // three-part call instead of aborting. `Vec::with_capacity` would abort on
        // refusal, on the false assumption that a refusal means the process has no
        // memory left at all: with a budget just above the caller's own buffers, an unauthenticated
        // ~2 KiB input reaches this arm and the process dies with SIGABRT (core dump
        // included), which contradicts the entry points' contract that an allocator
        // refusal is `Error::AllocationFailed` rather than an abort, and skips every
        // wipe on the way out. The two shapes hash the same bytes
        // (`test_both_tag_call_shapes_hash_the_same_bytes`), so a refusal costs speed
        // for that call and changes nothing else -- and the speed it costs is known:
        // inside the window the contiguous shape is 1.08-1.87x faster than the
        // three-part one (an audit measured the pairs), so a refused allocation makes
        // one call take that much longer rather than failing the request. The arm is bounded by construction:
        // `total <= TAG_CONCAT_LIMIT` whatever the input length is.
        Some(total) => {
            let mut cat = Vec::new();
            if cat.try_reserve_exact(total).is_ok() {
                // Cannot reallocate: `total` bytes are already reserved.
                cat.extend_from_slice(&head);
                cat.extend_from_slice(aad);
                cat.extend_from_slice(msg);
                blake3_keyed_multi(k_in, &[&cat], &mut inner);
                crate::zeroize_slice(&mut cat);
            } else {
                blake3_keyed_multi(k_in, &[&head, aad, msg], &mut inner);
            }
        }
        None => blake3_keyed_multi(k_in, &[&head, aad, msg], &mut inner),
    }

    // Outer hash: `DOM_TAG || X`, one short call under the independent key.
    let mut outer = [0u8; 8 + 32];
    outer[0..8].copy_from_slice(&DOM_TAG);
    outer[8..].copy_from_slice(&inner);

    let mut tag = [0u8; TAG_LEN];
    blake3_keyed_multi(k_out, &[&outer], &mut tag);

    // Both buffers are key-derived (the digest is a PRF output under `k_in`), so
    // they are wiped like every other key-bearing local in this module.
    crate::zeroize_array(&mut inner);
    crate::zeroize_array(&mut outer);
    tag
}

/// Per-message encryption key and nonce, derived from the **whole** tag.
///
/// Consuming all `TAG_LEN` bytes is what makes the ciphertext commit to the full
/// 520 bits: the ciphertext is a function of the tag, and the tag is transmitted
/// and compared in full.
///
/// # Why this writes through the caller's slices
///
/// Returning a 44-byte aggregate would make
/// the compiler materialise an unnamed temporary for the return value — a copy
/// no `zeroize_array` call in this function can name, and therefore none can
/// wipe. A stack scan (`tools/stack_residue.sh`'s method, run from a scratch copy
/// with crate internals — neither `enc_key` nor `enc_nonce` is reachable from the
/// public API, which is why the tool's own cases cannot search for them) found
/// exactly such a value: the tail, `material[16..44]` — the second
/// half of `enc_key` together with the whole `enc_nonce` — survived in the frame
/// after a full round trip, in all three build configurations. Writing into the
/// caller's buffers leaves the caller's own named locals as the only copies, and
/// the caller already wipes them.
///
/// This does not make the wipe *provable* — a compiler may still spill to the
/// stack — which is why the scan is committed as a tool and run as a regression
/// check (`tools/stack_residue.sh`) rather than as an argument. It is a tool and
/// not a unit test: `cargo test` has no case that can search for these two values.
fn derive_enc(
    enc_seed: &[u8; 32],
    tag: &[u8; TAG_LEN],
    enc_key: &mut [u8; 32],
    enc_nonce: &mut [u8; 12],
) {
    let mut input = [0u8; 8 + TAG_LEN];
    input[0..8].copy_from_slice(&DOM_ENC);
    input[8..].copy_from_slice(tag);

    // One buffer, written once by the XOF and copied out immediately, so there
    // is a single place for `enc_key ‖ enc_nonce` to live inside this call.
    let mut material = [0u8; 44];
    blake3_keyed_xof(enc_seed, &input, &mut material);

    enc_key.copy_from_slice(&material[0..32]);
    enc_nonce.copy_from_slice(&material[32..44]);

    crate::zeroize_array(&mut material);
    crate::zeroize_array(&mut input);
}

#[inline]
fn check_lengths(msg_len: usize, aad_len: usize) -> Result<(), Error> {
    if msg_len as u64 > MAX_MSG_SIZE {
        return Err(Error::MessageTooLong);
    }
    if aad_len as u64 > MAX_MSG_SIZE {
        return Err(Error::AadTooLong);
    }
    Ok(())
}

/// Allocate a zeroed buffer of `len` bytes for an allocating entry point.
///
/// Fallible on purpose, and **both** allocating entry points go through it: [`decrypt`]
/// for the recovered plaintext and [`encrypt`] for the ciphertext. `decrypt_in_place_detached`
/// also uses it for its two `ultra` witness buffers, the only other caller-sized
/// allocations this crate makes.  `vec![0u8; n]` calls
/// the allocation-error handler, which aborts the process — so with a plain `vec!` an
/// unlucky size turns a request into a kill the application cannot catch, instead of an
/// [`Error::AllocationFailed`] it can report and move past.
///
/// What this does **not** remove, and what no in-process library can: a request the
/// kernel *accepts* can still be killed later, when the buffer is written to — the OOM
/// killer sends a signal a process cannot intercept.  That half belongs to the
/// deployment (a cgroup limit, an accept-size policy, a maximum request size), and
/// [`MAX_MSG_SIZE`] is public for the caller-side check.  What is fixed here is the case
/// where the allocator itself says no and the process dies for it.
///
/// Note the peak this implies for [`decrypt`]: the caller already holds the ciphertext,
/// so the call holds ciphertext **and** plaintext — twice the message — for its
/// duration; under `ultra` it holds a third of the same size, the independent witness's
/// plaintext, which is allocated through here too.  [`decrypt_bounded`] bounds the
/// buffers the call allocates; the ciphertext is the caller's.
fn alloc_zeroed(len: usize) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| Error::AllocationFailed)?;
    // Cannot reallocate: `len` bytes are already reserved.
    buf.resize(len, 0u8);
    Ok(buf)
}

/// Encrypt `plaintext` under `(key, nonce, aad)`, returning `(ciphertext, tag)`.
///
/// SIV construction: the tag is computed first, and the per-message encryption
/// key and nonce are derived from it.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] if an input exceeds
/// [`MAX_MSG_SIZE`]; [`Error::AllocationFailed`] if the ciphertext buffer cannot be
/// allocated. Under `ultra`, [`Error::AuthenticationFailed`] if the independent witness
/// disagrees with the tag computation — a fault-detection path, never a property of the
/// caller's input.
#[must_use = "the returned ciphertext and tag must be handled"]
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), Error> {
    check_lengths(plaintext.len(), aad.len())?;

    // The buffer is allocated *first*, before any key material exists: this length is the
    // caller's, so the allocation is the one step that can fail, and taking it here means
    // the `?` cannot return through live secrets. (It did: with the derivation first, an
    // `AllocationFailed` left `k_in`, `k_out`, `enc_seed`, `enc_key` and `enc_nonce` in the
    // frame
    // -- on a path the error type explicitly invites the caller to retry, and which the
    // `ultra` stack scrub would have had to cover as well.)
    let mut ciphertext = alloc_zeroed(plaintext.len())?;
    // The witness's own ciphertext buffer, allocated before any key material exists for
    // the same reason the main one is: an allocation refusal must not return through
    // live secrets.
    #[cfg(feature = "ultra")]
    let mut witness_ciphertext = alloc_zeroed(plaintext.len())?;

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    // `mut` is needed only under `ultra`, whose rejection paths wipe the tag; the allow
    // keeps the default build's `unused_mut` quiet.
    #[allow(unused_mut)]
    let mut tag = derive_tag(&k_in, &k_out, nonce, aad, plaintext);
    // `ultra`: the independent implementation must produce the same tag. A mismatch is a
    // rejection here rather than a ciphertext the peer will refuse -- and on *this* entry
    // point it is the only way to notice a fault in the tag computation on the sending side
    // at all. `encrypt_in_place_detached` sends too and now cross-checks the tag and the
    // ciphertext it wrote, so the sentence applies to both encryption entry points.
    //
    // The comparison is secret-derived (both operands are), so the branch on it goes through
    // `accept_or_reject` with the decrypt side's rather than standing here as an `if`: a
    // comparison-then-branch at this call site is precisely what the suppression file may not
    // cover, and `tools/ctgrind.sh --features ultra` reports it when it is written that way
    // (measured before this shape: 1 report, inside `encrypt`). What the caller branches on
    // below is a discriminant written as a *constant* by each arm of that function, so the
    // decision is the same one reviewed in `accept_or_reject` and nothing else is suppressed.
    #[cfg(feature = "ultra")]
    {
        // The witness tag is a secret-derived MAC, so it is named and wiped like every other
        // MAC copy in this file rather than left to `scrub_stack` alone.
        let mut witness_tag = witness::encrypt(key, nonce, aad, plaintext, &mut witness_ciphertext);
        let agree: subtle::Choice = witness_tag.ct_eq(&tag);
        // The second gate uses the independently shaped fold, not the same `subtle`
        // loop twice. Passing `agree` to both slots let a single skipped instruction
        // in the witness comparison set both gates at once, which is the exact
        // single-fault case the two gates exist to remove.
        let agree2: subtle::Choice = ct_eq_independent(&witness_tag, &tag);
        crate::zeroize_array(&mut witness_tag);
        // `witness_ciphertext` is kept for the comparison after the keystream below;
        // it is plaintext-derived, so it is wiped on every path out.
        // Two rejections written before the call and checked in series, the same fail-closed
        // shape as both decrypt entry points: a fault that skips the call, or corrupts one
        // outcome, leaves a rejection standing.
        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        // `black_box` makes both pre-sets observable. Without it LLVM sees that
        // `accept_or_reject` writes `out0` on both paths and deletes the `decision0`
        // store -- the release asm then carries only the `decision1` pre-set, so "two
        // rejections written before the call" holds in the source and not in the
        // machine code. An opaque use of the slot forces the initialisation before
        // the call at every optimisation level.
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        accept_or_reject(agree, agree2, &mut decision0, &mut decision1);
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            // The tag is secret-derived -- it is the KDF input for `enc_key`/`enc_nonce`
            // below -- so it is named and wiped with the derived keys on this path, not
            // left to `scrub_stack`.
            crate::zeroize_array(&mut tag);
            // The witness ciphertext is plaintext-derived, so it is wiped here; the
            // main `ciphertext` is not. That buffer comes from `alloc_zeroed` and
            // the keystream that would fill it runs *below* this return, so it is still
            // all zeros: a wipe here is `O(plaintext.len())` volatile stores on a path
            // that must never be taken, protecting nothing. A wipe is deliberately absent
            // here (and in the `decision1` arm below) rather than counted;
            // `tests/security.rs` pins the absence so re-adding it is
            // a decision rather than a hygiene reflex.
            crate::zeroize_slice(&mut witness_ciphertext);
            // `scrub_stack` is called on the *success* path below, after the last
            // derivation; this early return skips it, so the `witness::encrypt` frame
            // that just ran (it held the key and the tag it derived) is left in the region
            // the scrub exists to overwrite. Cheap (0.5-1 us) and only on a path that
            // should never be taken, so it is paid here too.
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        if decision1.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut tag);
            // No main-`ciphertext` wipe: see the `decision0` arm above -- the buffer is
            // still all zeros here. The witness's own ciphertext is plaintext-derived.
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
    }
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);

    chacha20_keystream(&enc_key, 0, &enc_nonce, plaintext, &mut ciphertext);

    // The witness's own ciphertext must equal the one just produced. This is the half
    // of the cross-check that a tag comparison cannot see: a fault in `derive_enc` or in
    // the keystream leaves the tag correct and the ciphertext wrong, and the caller
    // would otherwise emit a ciphertext the peer refuses. Two gates again, with the
    // same pre-set-rejection shape, so a single fault cannot accept.
    #[cfg(feature = "ultra")]
    {
        let ct_agree: subtle::Choice = witness_ciphertext.as_slice().ct_eq(ciphertext.as_slice());
        let ct_agree2: subtle::Choice = ct_eq_independent_slice(&witness_ciphertext, &ciphertext);
        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        accept_or_reject(ct_agree, ct_agree2, &mut decision0, &mut decision1);
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            // Both ciphertext buffers hold plaintext-derived bytes at this point, so
            // both are wiped: unlike the tag-rejection path above (where the main
            // buffer is still all zeros) this one is reached after the keystream.
            crate::zeroize_slice(&mut ciphertext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        if decision1.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            // Both ciphertext buffers hold plaintext-derived bytes at this point, so
            // both are wiped: unlike the tag-rejection path above (where the main
            // buffer is still all zeros) this one is reached after the keystream.
            crate::zeroize_slice(&mut ciphertext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        crate::zeroize_slice(&mut witness_ciphertext);
    }

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);

    crate::scrub_stack();

    Ok((ciphertext, tag))
}

/// Encrypt `buffer` in place, returning the detached tag.
///
/// **Under `ultra` this entry point cross-checks both the tag and the ciphertext it
/// wrote**, like the allocating [`encrypt`]: the witness recomputes the whole encryption
/// from a plaintext copy taken before the buffer is overwritten, and a disagreement is a
/// local rejection rather than a ciphertext the peer will refuse. The cost is the same
/// second full computation the allocating path pays, plus one plaintext copy — `ultra`
/// buys detection on the sending side at that price, and no entry point is exempt.
///
/// **On that rejection the buffer is zeroized**, so a caller must not assume its plaintext
/// survives a failed call; `tests/ultra.rs`
/// (`the_witness_is_called_from_exactly_these_entry_points`) pins the set of call sites.
///
/// # Allocation
///
/// The message buffer is not allocated here, but this entry point is not
/// allocation-free: `derive_tag`'s contiguous fast path may allocate one bounded
/// temporary (the inner-hash input, 2 KiB..=64 KiB) when the 48-byte head plus the
/// AAD and message lands in that window. A refused allocation falls back to the
/// three-part hash, so it changes performance rather than the result.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] if an input exceeds
/// [`MAX_MSG_SIZE`]. Under `ultra`, [`Error::AuthenticationFailed`] if the witness's tag or
/// ciphertext disagrees with this call's, in which case the buffer has been zeroized.
#[must_use = "the returned tag must be handled"]
pub fn encrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    check_lengths(buffer.len(), aad.len())?;

    // The witness needs the plaintext, which this entry point overwrites in place, so
    // a copy is taken before any key material exists -- an allocation refusal here
    // therefore cannot return through live secrets.
    #[cfg(feature = "ultra")]
    let mut witness_plaintext = alloc_zeroed(buffer.len())?;
    #[cfg(feature = "ultra")]
    let mut witness_ciphertext = alloc_zeroed(buffer.len())?;
    // Both buffers exist before the copy is filled: while the second allocation is
    // outstanding `witness_plaintext` holds nothing but zeros, so a refusal drops no
    // plaintext on the floor.
    #[cfg(feature = "ultra")]
    witness_plaintext.copy_from_slice(buffer);

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    // `mut` is needed only under `ultra`, whose rejection paths wipe the tag.
    #[allow(unused_mut)]
    let mut tag = derive_tag(&k_in, &k_out, nonce, aad, buffer);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);

    chacha20_apply(&enc_key, 0, &enc_nonce, &Input::InPlace, buffer);

    // The witness recomputes the whole encryption from the plaintext copy and must
    // agree on the tag *and* on the ciphertext this call just wrote into `buffer`.
    #[cfg(feature = "ultra")]
    {
        let mut witness_tag =
            witness::encrypt(key, nonce, aad, &witness_plaintext, &mut witness_ciphertext);
        let tag_agree: subtle::Choice = witness_tag.ct_eq(&tag);
        let tag_agree2: subtle::Choice = ct_eq_independent(&witness_tag, &tag);
        let ct_agree: subtle::Choice = witness_ciphertext.as_slice().ct_eq(buffer);
        let ct_agree2: subtle::Choice = ct_eq_independent_slice(&witness_ciphertext, buffer);
        crate::zeroize_array(&mut witness_tag);

        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        accept_or_reject(
            tag_agree & ct_agree,
            tag_agree2 & ct_agree2,
            &mut decision0,
            &mut decision1,
        );
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            // The caller's buffer holds the ciphertext this call produced, and the two
            // witness buffers hold plaintext-derived bytes: all three are wiped.
            crate::zeroize_slice(buffer);
            crate::zeroize_slice(&mut witness_plaintext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        if decision1.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            // The caller's buffer holds the ciphertext this call produced, and the two
            // witness buffers hold plaintext-derived bytes: all three are wiped.
            crate::zeroize_slice(buffer);
            crate::zeroize_slice(&mut witness_plaintext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        crate::zeroize_slice(&mut witness_plaintext);
        crate::zeroize_slice(&mut witness_ciphertext);
    }

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);

    crate::scrub_stack();

    Ok(tag)
}

/// The second gate's comparison of the two volatile copies.
///
/// `AND`-ed from two *differently written* constant-time comparisons: `subtle`'s byte loop
/// (both ways round) and [`ct_eq_independent`]'s eight-bytes-at-a-time fold.
///
/// The reason is a boundary worth naming: every other comparison in every gate is the same
/// `subtle` byte loop, so one fault that shortens that loop would make them all say "equal"
/// for different tags — one fault reaching two gates — and `dual-mac`'s recomputations do not
/// help either, because they are compared through the same function again. Measured before
/// the second comparison existed: a forgery accepted after **2,573 attempts** with the
/// comparison cut to two bytes, in both the default and the `ultra` build; with both shapes in
/// place, the same hand-made fault yields **no forgery in 2,000,000 attempts**. Two faults
/// still defeat both, which is the boundary the README's table states.
///
/// **The second comparison is now in every configuration that builds the gates — `hardened` (the
/// default) and everything above it — not only `dual-mac`.** Gating it on `dual-mac` would
/// leave the *default* build with one comparison shape, where one shortened-loop
/// fault is enough. The cost is one extra 65-byte fold,
/// the fold alone measured at **1.4 ns** before the optimizer barrier (the barrier adds a
/// fixed handful of instructions; together well under 0.5% of a 64-byte decryption, 1.32 us)
/// against a measured change from
/// "forgery after 2,573 attempts" to "none in 2,000,000". A defence with that ratio belongs in
/// the default. (The `--no-default-features` build is deliberately the single-gate, single-shape
/// baseline — it compiles neither this function nor `ct_eq_independent` — which is why the
/// boundary is stated as "every configuration that builds the gates" rather than "every
/// configuration", because the opt-out build does not satisfy the latter.)
#[inline(always)]
#[cfg(feature = "hardened")]
fn second_gate_comparison(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> subtle::Choice {
    let plain = a.ct_eq(b) & b.ct_eq(a);
    let also = ct_eq_independent(a, b);
    plain & also
}

/// A second, independent constant-time equality over two tags.
///
/// Deliberately a different *shape* from `subtle`'s comparison, which walks the
/// bytes one at a time: this folds eight bytes at a time into a `u64` and tests
/// the accumulator once. The reason is that every other comparison in the
/// `hardened` decision calls the *same* `subtle` loop, so a single fault that
/// shortens that loop would disarm the gates together — one fault reaching two
/// gates defeats the purpose of having two.
///
/// Unconditional *within the `hardened` family* since the cost was measured: one
/// 65-byte fold (1.4 ns before the barrier), in exchange for turning a hand-modelled
/// shortened-loop forgery from "accepted after 2,573 attempts" into "none in
/// 2,000,000". It was `dual-mac`-only before that comparison, which left the
/// *default* build on one comparison shape. It is not compiled at all under
/// `--no-default-features`, whose single comparison is the documented baseline.
///
/// This is not a claim of fault-injection resistance. An adversary who can fault
/// this loop *and* `subtle`'s has two faults and defeats both, which is what the
/// README's table already says. What it removes is the single-fault case, where
/// the two gates were one gate wearing two hats.
///
/// Constant time: the loop bounds depend only on the public length, there is no
/// data-dependent branch and no data-dependent index, and the final
/// `acc.ct_eq(&0)` is a single `u64` comparison with no loop of its own to
/// shorten. `#[inline(never)]` keeps the compiler from merging it with the other
/// comparison, which would put both gates back on shared code.
#[cfg(feature = "hardened")]
#[inline(never)]
fn ct_eq_independent(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> subtle::Choice {
    #[cfg(test)]
    if crate::test_fault::break_tag_fold() {
        return subtle::Choice::from(0);
    }
    let mut acc = 0u64;
    let mut i = 0usize;
    while i + 8 <= TAG_LEN {
        let x = u64::from_le_bytes(a[i..i + 8].try_into().unwrap())
            ^ u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        // Hide the accumulator from the optimizer after every word. Without this,
        // LLVM is entitled to recognize an OR-fold over independent loads as a
        // short-circuiting comparison and emit an early exit, which would make this
        // "independent" gate leak the first differing byte just as the `subtle` loop it
        // is meant to survive is not allowed to. `constant_time_eq` uses the same
        // construction for exactly this reason. The tag is public-sized (65 bytes), so
        // the barrier cost is fixed and small.
        acc = core::hint::black_box(acc | x);
        i += 8;
    }
    // TAG_LEN is 65, so one byte is left over; a general loop rather than a
    // hard-coded tail keeps this correct if TAG_LEN ever changes.
    while i < TAG_LEN {
        acc = core::hint::black_box(acc | (a[i] ^ b[i]) as u64);
        i += 1;
    }
    acc.ct_eq(&0u64)
}

/// The same independently shaped constant-time equality over two equal-length
/// slices, for the ciphertext comparison the `ultra` witness makes on the encrypt
/// side (the tag comparison has a fixed length and uses the `[u8; TAG_LEN]` form
/// above). Different shape from `subtle`'s byte-at-a-time loop for the same
/// reason: a single fault that shortened one comparison must not disarm both
/// gates. Constant time: the loop bounds depend only on the public length.
#[cfg(feature = "ultra")]
#[inline(never)]
fn ct_eq_independent_slice(a: &[u8], b: &[u8]) -> subtle::Choice {
    #[cfg(test)]
    if crate::test_fault::break_slice_fold() {
        return subtle::Choice::from(0);
    }
    // A length mismatch is folded into the accumulator rather than asserted or branched
    // on: the function stays total (no panic on a path that decides whether a ciphertext
    // is emitted) and branch-free, and unequal lengths answer "not equal" through the same
    // constant-time comparison as unequal bytes. The loops then walk the shorter slice, so
    // the indexing below is in bounds for both operands.
    let n = core::cmp::min(a.len(), b.len());
    let mut acc = (a.len() ^ b.len()) as u64;
    let mut i = 0usize;
    while i + 8 <= n {
        let x = u64::from_le_bytes(a[i..i + 8].try_into().unwrap())
            ^ u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        acc = core::hint::black_box(acc | x);
        i += 8;
    }
    while i < n {
        acc = core::hint::black_box(acc | (a[i] ^ b[i]) as u64);
        i += 1;
    }
    acc.ct_eq(&0u64)
}

// ── The accept/reject decision, isolated in one function ───────────────
//
// SIV decrypts before it verifies, so "does this ciphertext authenticate?" is a
// branch on secret-derived data, and it cannot be removed: that one bit is what
// the mode is designed to reveal. Four properties depend on its living *here*, in a
// function of its own, `#[inline(never)]`, shared by both decrypt entry points:
//
//  * `tests/ctgrind.supp` suppresses this function and nothing else, so a
//    secret-dependent branch anywhere else in the crate -- including inside
//    `decrypt` and `decrypt_in_place_detached`, which are not suppressed -- is
//    reported by memcheck and fails `tools/ctgrind.sh`. That script plants exactly such a branch in a
//    throwaway copy and requires it to be caught before it reports a clean run.
//  * the outcome is written through **two slots**, each initialised to a rejection by
//    the caller before the call and each written by *its own* gate's flow, rather
//    than returned by value. Two properties follow, and both are measured:
//      - a returned value can be lost by never making the call. `tools/fi_instruction.sh`
//        measured six single-byte faults in `decrypt` that skipped the call and
//        accepted a forgery, because the ABI then hands back whatever the return slot
//        held; with the slots pre-initialised, skipping the call leaves rejections.
//      - a *corrupted* outcome cannot accept either: one fault would have to corrupt
//        both slots, which is two faults. The caller therefore rejects if *either*
//        slot says so, and the two checks sit in series so that no single corrupted
//        branch can accept -- accepting is the fall-through of both.
//    What none of this removes is a fault inside the *encoding* of the caller's own
//    accept decision: a conditional jump's opcode is one bit from its inverse
//    (`je` 0x84 / `jne` 0x85) and its target is a few bits away from any address in
//    the function. That residual is measured with `tools/fi_instruction.sh --bits`
//    and published in the README's table rather than claimed away.
//  * the *caller* wipes the buffer on any rejection, not this function. The wipe is
//    in the caller, on the path every rejection takes -- including the one a skipped
//    call leaves behind, which this function would never see. (Each entry point has
//    one wipe per rejection check, two in all, not one: the first check can reject
//    before the second is read.)
//  * there is exactly one body, with the `hardened` gates *inside* it rather than a
//    second `#[cfg]`-selected definition of the same function. Two bodies would be
//    two functions to a mutation campaign that does not evaluate `cfg`
//    (`cargo mutants`), and the one that is not compiled in a given run reads as an
//    uncaught mutant. One body means every mutatable line is compiled in the
//    `ultra` build the campaign uses, which is a superset of the default one.
//
// The default is `hardened`, so in the default build both gates are live and the two
// decrypt entry points pass two *different* recomputations (`gates.0`, `gates.1`) — the
// second gate branch below is compiled in. The `ultra` encrypt path also passes two
// different `Choice`s: `agree` is `subtle`'s loop over the witness tag and the derived
// tag, and `agree2` is the independently shaped fold (`ct_eq_independent`) over the same
// two values. Only the `--no-default-features` build passes the same `Choice` twice,
// because its second gate is compiled out — one comparison is the whole decision and
// nothing is wasted computing a second one.
#[inline(never)]
fn accept_or_reject(
    gate0: subtle::Choice,
    gate1: subtle::Choice,
    out0: &mut Result<(), Error>,
    out1: &mut Result<(), Error>,
) {
    // Each gate writes *its own* slot, **inside a branch arm**, so the byte that
    // lands there is a constant each path writes rather than a value selected from a
    // secret-derived condition. The difference is not cosmetic: `*out = if cond { A }
    // else { B }` compiles to a `setcc`/`cmov` on the tainted condition, which makes
    // the discriminant itself secret-derived -- and then the *caller's* check on it is
    // a secret-dependent branch outside the function `tests/ctgrind.supp` permits
    // (measured: six reports against `decrypt` when this was written as an if-
    // expression, none as arms).
    if bool::from(gate0) {
        *out0 = Ok(());
    } else {
        *out0 = Err(Error::AuthenticationFailed);
        // `out1` keeps the rejection the caller wrote: a message the first gate
        // rejects does not need the second gate evaluated.
        return;
    }

    // Fault-injection hardening (the `hardened` feature, on by default): a second
    // *recomputed* check with its own branch, so a single skipped instruction reaches
    // this gate instead of accepting. `&` and never `&&`: both comparisons always run
    // in the caller, so the time this takes does not reveal which gate failed. No
    // `unwrap_u8` and no early exit inside the comparisons -- `bool::from` is the
    // conversion `subtle` documents for exactly this place (the end of a
    // verification). What it does and does not defend against: see README "What is
    // not defended against".
    #[cfg(feature = "hardened")]
    if bool::from(gate1) {
        *out1 = Ok(());
    } else {
        *out1 = Err(Error::AuthenticationFailed);
    }

    // The opt-out build has one gate, so both slots carry its answer: the caller's
    // two checks are then one check written twice, which is honest for a build whose
    // promise is the single gate.
    #[cfg(not(feature = "hardened"))]
    {
        let _ = gate1;
        *out1 = *out0;
    }
}

/// Decrypt `ciphertext`, verifying the tag.
///
/// **This allocates a plaintext buffer as large as `ciphertext`** — a second one under
/// `ultra`, for the independent witness's plaintext. When
/// `48 + len(aad) + len(ciphertext)` falls in 2 KiB..=64 KiB, `derive_tag` also allocates
/// a bounded concatenation buffer, so the peak is `3·len(M) + len(A) + 48` (the
/// ciphertext, the plaintext, and that buffer; `4·len(M) + len(A) + 48` under `ultra`,
/// which adds a second plaintext-sized buffer) in that window. Bound untrusted input
/// before calling it: [`MAX_MSG_SIZE`] (256 GiB) is the format's ceiling, not a safe
/// one, and a service that trusts a length field off the wire can be made to
/// allocate that much per request. [`decrypt_bounded`] takes a policy limit and
/// enforces it *before* the allocation; that is the entry point for input whose
/// length came from a network peer, and its limit covers the ciphertext, not the AAD —
/// [`decrypt_bounded_with_aad`] bounds the AAD as well, with its own limit.
///
/// Returns the plaintext in a [`Plaintext`] that zeroizes on drop. A length refusal
/// ([`Error::MessageTooLong`] or [`Error::AadTooLong`]) or an allocation refusal
/// ([`Error::AllocationFailed`]) can be returned before any key material is derived;
/// once the tag attempt has run, the failure is [`Error::AuthenticationFailed`], and
/// the unverified plaintext is never exposed.
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Plaintext, Error> {
    check_lengths(ciphertext.len(), aad.len())?;

    // As in `encrypt`: the fallible step runs before any key material exists, so the error
    // path cannot return through live secrets. `ultra`'s witness needs an output buffer of the
    // same size, so that allocation is taken here too, with the same reasoning -- and it is
    // why `witness::decrypt` writes into a caller slice instead of allocating: an allocation
    // inside it would `abort` on refusal rather than returning `Error::AllocationFailed`.
    let mut plaintext = alloc_zeroed(ciphertext.len())?;
    #[cfg(feature = "ultra")]
    let mut witness_plaintext = alloc_zeroed(ciphertext.len())?;

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, tag, &mut enc_key, &mut enc_nonce);

    chacha20_keystream(&enc_key, 0, &enc_nonce, ciphertext, &mut plaintext);

    let mut computed_tag = derive_tag(&k_in, &k_out, nonce, aad, &plaintext);
    // `ultra`: recompute the *entire* decryption with the independent implementation in
    // `witness` and require bit-for-bit agreement — plaintext and tag both. Every other
    // defence compares values produced by one implementation, so a fault that makes that
    // implementation wrong is invisible to all of them; this is the only check that can
    // disagree with it.
    //
    // The agreement is a `Choice` that the gate below absorbs, *not* a branch here: a branch on
    // a secret-derived comparison outside `accept_or_reject` is precisely what
    // `tests/ctgrind.supp` exists to forbid, and the first version of this was written that way
    // — seven memcheck reports against this crate, caught by `tools/ctgrind.sh --features
    // ultra`. Riding the gate keeps one branch site, keeps it fail-closed, and keeps it
    // audited.
    //
    // Without the feature, `witness_ok` is a constant *true* so that the gate below is one
    // expression in every build rather than a `#[cfg]`-selected copy per configuration:
    // `cargo mutants` does not evaluate `cfg`, so a copy that is compiled out in a given run
    // reads there as an uncaught mutant (measured: six `&` -> `^` mutants came back MISSED
    // when these were two arms).
    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag =
            witness::decrypt(key, nonce, aad, ciphertext, tag, &mut witness_plaintext);
        let agree = witness_tag.ct_eq(&computed_tag)
            & witness_plaintext.as_slice().ct_eq(plaintext.as_slice());
        // Both are secret-derived: the witness tag is a MAC, the plaintext is the recovered
        // message. Wiped like the rest of the copies in this function.
        crate::zeroize_array(&mut witness_tag);
        crate::zeroize_slice(&mut witness_plaintext);
        agree
    };
    // The gate's extra operand when `ultra` is off: `Choice::from(1)` is "true", so the
    // `&` it feeds is a no-op the optimizer folds away. Gated on `hardened` as well,
    // because that is what compiles the gate that reads it -- without the gate there is
    // nothing to fold and the binding would be an unused-variable warning.
    #[cfg(all(not(feature = "ultra"), feature = "hardened"))]
    let witness_ok: subtle::Choice = subtle::Choice::from(1);
    // `ultra`/`dual-mac`: recompute the tag *independently* and require the
    // recomputation to agree with both the stored value and the received tag. The two
    // gates above compare the same two values, so a fault that sets the stored tag to
    // the received one satisfies both at once; this is the only software measure that
    // disagrees with such a fault. Measured cost: +21..40% on decryption.
    #[cfg(feature = "dual-mac")]
    let mut recomputed_tag = {
        // The second derivation must be a *second* derivation. Two identical calls with
        // identical arguments are exactly what an optimizer is entitled to merge, and the gate
        // below already argues — and pays — for that with a volatile re-read. Nothing
        // equivalent protected this call: it was not merged only because `derive_tag` wipes
        // through `write_volatile`, which makes it impure, and that is a property of a side
        // effect rather than of this design. A refactor that moved those wipes out of the
        // derivation would let the optimizer fold this call into the first one and reduce
        // `dual-mac` to a no-op, with every test still green. Re-reading one key-derived input
        // through volatile forbids the merge the same way the gate's re-read does: a volatile
        // access is one the language requires to happen, so the two calls are no longer the
        // same expression and the optimizer may not assume the second sees what the first saw.
        //
        // SAFETY: `k_in` is a live local, initialised and aligned for a `[u8; 32]` read for
        // the whole statement; nothing writes through the pointer, and a volatile read of live
        // memory has no effect beyond being the read itself.
        let mut k_in_copy = unsafe { core::ptr::read_volatile(&k_in) };
        let recomputed = derive_tag(&k_in_copy, &k_out, nonce, aad, &plaintext);
        crate::zeroize_array(&mut k_in_copy);
        recomputed
    };
    #[cfg(feature = "hardened")]
    let gates = {
        // Two *recomputations*, not one result read twice.  The two gate
        // expressions are identical, and an optimizer is entitled to
        // common-subexpression-eliminate them into a single comparison — at which
        // point one fault would carry both gates and the second gate would have
        // stopped being a second gate.
        //
        // The volatile re-read is what forbids that merge, and it is here rather
        // than `black_box` on purpose: whether `black_box` defeats CSE is a
        // property of the optimizer's choices, not of the program, and this
        // hardening must not rest on the difference between two compilers.  A
        // volatile access is one the language requires to happen.
        //
        // Cost: two 65-byte copies and two wipes, only under this feature.
        let first = computed_tag.ct_eq(tag) & tag.ct_eq(&computed_tag);

        // SAFETY: `computed_tag` is a live local, initialised and aligned for a
        // `[u8; TAG_LEN]` read for the whole statement; nothing writes through the
        // pointer, and a volatile read of live memory has no effect beyond being
        // the read itself.
        let mut computed_tag_copy = unsafe { core::ptr::read_volatile(&computed_tag) };
        // SAFETY: as above, for the caller's reference: `tag` is a live `&[u8;
        // TAG_LEN]` and this only reads through it, so aliasing rules hold.
        let mut tag_copy = unsafe { core::ptr::read_volatile(tag) };
        // The independent recomputation joins the second gate: it must match the
        // stored value *and* the received tag, so a fault that corrupted the stored
        // value (or a silently rewritten constant) is caught here even though both
        // gate expressions read the same memory.
        //
        // `witness_ok` -- `ultra`'s independent-implementation agreement, a constant
        // `true` in every other configuration -- is folded in *here*, on the one line
        // that is compiled in all of them, rather than as a `#[cfg]`-selected copy of the
        // gate below. `cargo mutants` does not evaluate `cfg`: a copy that is not compiled
        // in a given run reads there as an uncaught mutant, and the `&`s it contains are
        // then either reported as gaps that are not gaps or (worse) lose their coverage
        // silently. Measured when this was three arms: six MISSED mutants.
        let gate_pair = second_gate_comparison(&computed_tag_copy, &tag_copy) & witness_ok;
        #[cfg(feature = "dual-mac")]
        let second = gate_pair & recomputed_tag.ct_eq(&computed_tag) & recomputed_tag.ct_eq(tag);
        #[cfg(not(feature = "dual-mac"))]
        let second = gate_pair;

        // `computed_tag_copy` is secret-derived (it is the computed MAC), so it is wiped
        // like every other copy in this function rather than left in the frame of the
        // `hardened` build. `tag_copy` is a copy of the **received** tag, which is public
        // -- it arrived from the caller, and whoever chose it knows it -- so wiping it
        // protects nothing; it is wiped anyway because the two copies are read out
        // together as one comparison's operands, and a rule that lets the public operand
        // of the pair stay un-wiped is the rule a later secret-bearing operand gets filed
        // under. One 65-byte volatile store per message. (This comment called both copies
        // "secret-derived" until an audit pointed out that the received tag is not a
        // secret, and `tests/security.rs` now counts each copy separately.)
        crate::zeroize_array(&mut computed_tag_copy);
        crate::zeroize_array(&mut tag_copy);

        (first, second)
    };
    #[cfg(not(feature = "hardened"))]
    let auth_ok = computed_tag.ct_eq(tag);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut computed_tag);
    // The independent recomputation is the computed MAC too, so it is wiped like the
    // rest -- `tests/ultra.rs` asserts this, which is how the omission was found.
    #[cfg(feature = "dual-mac")]
    crate::zeroize_array(&mut recomputed_tag);

    // Two rejections until the decision proves otherwise, written *before* the call:
    // a fault that skips the call leaves both standing, and a fault that corrupts one
    // outcome leaves the other -- so accepting would take two faults. See the comment
    // on `accept_or_reject`.
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    // Keep both pre-sets in the machine code; see the matching comment in `encrypt`.
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    #[cfg(not(feature = "hardened"))]
    accept_or_reject(auth_ok, auth_ok, &mut decision0, &mut decision1);
    #[cfg(feature = "hardened")]
    accept_or_reject(gates.0, gates.1, &mut decision0, &mut decision1);

    // Two checks in series, each jumping *to the rejection*: accepting is the
    // fall-through of both, so no single corrupted branch accepts -- whichever one is
    // corrupted, the other still rejects. A corrupted jump *target* can skip both,
    // and that residual is measured (`tools/fi_instruction.sh --bits`) and pinned in
    // the README's table rather than claimed away.
    if decision0.is_err() {
        crate::zeroize_slice(&mut plaintext);
        return Err(Error::AuthenticationFailed);
    }
    if decision1.is_err() {
        crate::zeroize_slice(&mut plaintext);
        return Err(Error::AuthenticationFailed);
    }
    Ok(Plaintext(plaintext))
}

/// [`decrypt`] with an allocation bound that is checked **before** the buffer is
/// allocated.
///
/// `max_len` is the caller's policy, not the format's: a ciphertext longer than it
/// is refused with [`Error::MessageTooLong`] and nothing is allocated. This exists
/// because [`MAX_MSG_SIZE`] (256 GiB) is a format limit and does not bound a remote
/// request by itself — a service whose message length comes off the wire wants a
/// limit of its own, applied before the bytes are trusted.
///
/// The bound is on the ciphertext, which is the size of the plaintext, so the two
/// are the same number for the caller's purposes. It does **not** bound the AAD:
/// an over-long AAD is refused only by the format limit ([`MAX_MSG_SIZE`]), so a
/// service that reads the AAD off the wire has to cap it separately — `max_len`
/// bounds the ciphertext/plaintext-sized buffers, not the total allocation or work.
/// `derive_tag` may still allocate up to 64 KiB from `aad + ciphertext`, and hashing
/// the AAD is not bounded by `max_len`, so cap the AAD separately as well.
///
/// ```
/// # use xchacha20_blake3_siv::{decrypt_bounded, encrypt, Error};
/// # let key = [0x42u8; 32];
/// # let nonce = [0x55u8; 24];
/// # let (ciphertext, tag) = encrypt(&key, &nonce, b"", b"hello").unwrap();
/// // This service accepts at most 64 KiB, whatever the format would allow.
/// let plaintext = decrypt_bounded(&key, &nonce, b"", &ciphertext, &tag, 64 * 1024).unwrap();
/// assert_eq!(plaintext, b"hello");
///
/// // Longer than the policy: refused before any buffer is allocated. This pins the
/// // error variant with `matches!`.
/// assert_eq!(
///     decrypt_bounded(&key, &nonce, b"", &ciphertext, &tag, 2),
///     Err(Error::MessageTooLong)
/// );
/// # Ok::<(), Error>(())
/// ```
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

/// [`decrypt_bounded`] with a **separate AAD limit**, both checked before the
/// plaintext buffer is allocated.
///
/// [`decrypt_bounded`] bounds only the ciphertext — the plaintext-sized buffers. The
/// AAD is caller data of an unrelated size, so reusing the ciphertext bound for it
/// would reject a legitimate small message whose context is large. This variant takes
/// the two policies independently: `max_len` for the ciphertext (identical in meaning
/// to [`decrypt_bounded`]'s parameter) and `max_aad` for the associated data. An AAD
/// longer than `max_aad` is refused with [`Error::AadTooLong`] *before* any
/// allocation, so a service that reads the AAD off the wire — the case
/// [`decrypt_bounded`] leaves to the caller — can bound it in the same call.
///
/// The two limits are independent: an input may exceed one, the other, or both. The
/// AAD check runs here first; the ciphertext check runs inside the delegated
/// [`decrypt_bounded`], which itself allocates nothing until both policies (and the
/// format limit) have admitted the input.
///
/// ```
/// # use xchacha20_blake3_siv::{decrypt_bounded_with_aad, encrypt, Error};
/// # let key = [0x42u8; 32];
/// # let nonce = [0x55u8; 24];
/// # let (ciphertext, tag) = encrypt(&key, &nonce, b"header", b"hello").unwrap();
/// // At most 64 KiB of ciphertext and 4 KiB of AAD.
/// let plaintext =
///     decrypt_bounded_with_aad(&key, &nonce, b"header", &ciphertext, &tag, 64 * 1024, 4096)
///         .unwrap();
/// assert_eq!(plaintext, b"hello");
///
/// // An AAD over its own bound is refused, before any allocation.
/// assert_eq!(
///     decrypt_bounded_with_aad(&key, &nonce, b"header", &ciphertext, &tag, 64 * 1024, 3),
///     Err(Error::AadTooLong)
/// );
/// # Ok::<(), Error>(())
/// ```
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

/// Decrypt `buffer` in place, verifying the detached tag.
///
/// On failure the buffer is zeroized, so unverified plaintext is never left in
/// place. Note this destroys the caller's buffer on the failure path — including
/// the *length* error below, which returns before anything is written: the wipe
/// is unconditional so that "the call failed" and "the buffer still holds what
/// the caller put there" can never both be true. The cost of that choice is worth
/// stating: a *refusal* is `O(buffer.len())` here, not `O(1)` — measured, refusing a
/// 512 MiB buffer writes 512 MiB of volatile stores (35 ms in a release build against
/// 30 ns for `encrypt_in_place_detached`'s identical refusal, which has nothing to
/// wipe), and at `MAX_MSG_SIZE` it is 256 GiB of stores rather than an immediate
/// error. A caller that wants the refusal to be free checks the length itself first;
/// `MAX_MSG_SIZE` is public for exactly that (`README.md`'s "On a 32-bit target the length
/// guard cannot fire" and its "What this crate cannot fix for you" section carry the same
/// advice).
///
/// # Allocation
///
/// The plaintext buffer is the caller's, but this is not allocation-free: under
/// `ultra` the independent witness needs two buffers of its own, allocated
/// fallibly, so the call can return [`Error::AllocationFailed`] — and on that
/// path the buffer is zeroized, as promised above. `derive_tag`'s concatenated
/// fast path makes one bounded allocation too, but a refusal there degrades to
/// the three-part hash rather than failing or aborting.
pub fn decrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    // The buffer is wiped on *every* failure, including this one: the contract above
    // says so, and an audit found this path returning `AadTooLong`/`MessageTooLong`
    // with the caller's bytes untouched while every other failure path wiped. (No
    // plaintext exists yet here — nothing has been written — but an unconditional
    // contract is the one a caller can rely on, and it matches the allocation-failure
    // arm below.)
    if let Err(e) = check_lengths(buffer.len(), aad.len()) {
        crate::zeroize_slice(buffer);
        return Err(e);
    }

    // `ultra` needs the ciphertext later, and the in-place transform consumes it, so a copy is
    // taken. This was the first version's bug: the witness was handed `buffer` *after* the XOR,
    // so it decrypted plaintext-as-ciphertext and disagreed with everything -- which is at
    // least the right failure (a rejection), but for a reason unrelated to any fault.
    //
    // Both buffers are allocated *before* any derivation, like `encrypt`'s and `decrypt`'s: the
    // `?` here must not return through live key material. It did, while these two were
    // allocated where they are used -- the same defect `encrypt` was fixed for, reintroduced by
    // adding an allocation after the derivations.
    // On a refusal the documented contract is that the buffer is zeroized ("On failure
    // the buffer is zeroized, so unverified plaintext is never left in place" above),
    // and an audit measured this path returning `Err(AllocationFailed)` with the
    // caller's ciphertext still in place. There is no plaintext yet -- these allocations
    // precede the derivation and the XOR -- but a caller may be relying on the wipe to
    // clear what *it* put in the buffer, and a later revision that moved the allocations
    // after the decryption would turn the violated promise into real plaintext residue.
    #[cfg(feature = "ultra")]
    let mut witness_ciphertext = match alloc_zeroed(buffer.len()) {
        Ok(v) => v,
        Err(e) => {
            crate::zeroize_slice(buffer);
            return Err(e);
        }
    };
    #[cfg(feature = "ultra")]
    let mut witness_plaintext = match alloc_zeroed(buffer.len()) {
        Ok(v) => v,
        Err(e) => {
            crate::zeroize_slice(buffer);
            return Err(e);
        }
    };

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, tag, &mut enc_key, &mut enc_nonce);

    #[cfg(feature = "ultra")]
    witness_ciphertext.copy_from_slice(buffer);

    chacha20_apply(&enc_key, 0, &enc_nonce, &Input::InPlace, buffer);

    let mut computed_tag = derive_tag(&k_in, &k_out, nonce, aad, buffer);
    // `ultra`: the independent implementation recomputes the whole decryption from the
    // ciphertext the caller still holds, and its agreement rides the existing gate rather than
    // becoming a branch of its own -- a branch on a secret-derived comparison outside
    // `accept_or_reject` is what `tests/ctgrind.supp` exists to forbid, and the first version
    // of this did exactly that (seven memcheck reports against this crate, caught by
    // `tools/ctgrind.sh --features ultra`). Riding the gate keeps one branch site, keeps it
    // fail-closed, and keeps it audited.
    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag = witness::decrypt(
            key,
            nonce,
            aad,
            &witness_ciphertext,
            tag,
            &mut witness_plaintext,
        );
        let agree = witness_tag.ct_eq(&computed_tag) & witness_plaintext.ct_eq(buffer);
        // `witness_tag` and `witness_plaintext` are secret-derived. `witness_ciphertext`
        // is a copy of the caller's *public* ciphertext; it is wiped with them for
        // uniformity, not because it is a secret.
        crate::zeroize_array(&mut witness_tag);
        crate::zeroize_slice(&mut witness_plaintext);
        crate::zeroize_slice(&mut witness_ciphertext);
        agree
    };
    // Constant `true` when `ultra` is off, so the gate below stays one expression; see the
    // matching binding in `decrypt` for the reasoning (cargo-mutants does not read `cfg`).
    #[cfg(all(not(feature = "ultra"), feature = "hardened"))]
    let witness_ok: subtle::Choice = subtle::Choice::from(1);
    // `ultra`/`dual-mac`, as in `decrypt`: an independent recomputation that must agree
    // with both the stored value and the received tag.
    #[cfg(feature = "dual-mac")]
    let mut recomputed_tag = {
        // The second derivation must be a *second* derivation. Two identical calls with
        // identical arguments are exactly what an optimizer is entitled to merge, and the gate
        // below already argues — and pays — for that with a volatile re-read. Nothing
        // equivalent protected this call: it was not merged only because `derive_tag` wipes
        // through `write_volatile`, which makes it impure, and that is a property of a side
        // effect rather than of this design. A refactor that moved those wipes out of the
        // derivation would let the optimizer fold this call into the first one and reduce
        // `dual-mac` to a no-op, with every test still green. Re-reading one key-derived input
        // through volatile forbids the merge the same way the gate's re-read does: a volatile
        // access is one the language requires to happen, so the two calls are no longer the
        // same expression and the optimizer may not assume the second sees what the first saw.
        //
        // SAFETY: `k_in` is a live local, initialised and aligned for a `[u8; 32]` read for
        // the whole statement; nothing writes through the pointer, and a volatile read of live
        // memory has no effect beyond being the read itself.
        let mut k_in_copy = unsafe { core::ptr::read_volatile(&k_in) };
        let recomputed = derive_tag(&k_in_copy, &k_out, nonce, aad, buffer);
        crate::zeroize_array(&mut k_in_copy);
        recomputed
    };
    #[cfg(feature = "hardened")]
    let gates = {
        // See the matching block in `decrypt`: identical reasoning, and the same
        // volatile re-read, so both entry points get a second gate that is a
        // recomputation rather than a copy of the first.
        let first = computed_tag.ct_eq(tag) & tag.ct_eq(&computed_tag);

        // SAFETY: `computed_tag` is a live local, initialised and aligned for a
        // `[u8; TAG_LEN]` read for the whole statement; nothing writes through the
        // pointer, and a volatile read of live memory has no effect beyond being
        // the read itself.
        let mut computed_tag_copy = unsafe { core::ptr::read_volatile(&computed_tag) };
        // SAFETY: as above, for the caller's reference: `tag` is a live `&[u8;
        // TAG_LEN]` and this only reads through it, so aliasing rules hold.
        let mut tag_copy = unsafe { core::ptr::read_volatile(tag) };
        // The independent recomputation joins the second gate: it must match the
        // stored value *and* the received tag, so a fault that corrupted the stored
        // value (or a silently rewritten constant) is caught here even though both
        // gate expressions read the same memory.
        //
        // `witness_ok` -- `ultra`'s independent-implementation agreement, a constant
        // `true` in every other configuration -- is folded in *here*, on the one line
        // that is compiled in all of them, rather than as a `#[cfg]`-selected copy of the
        // gate below. `cargo mutants` does not evaluate `cfg`: a copy that is not compiled
        // in a given run reads there as an uncaught mutant, and the `&`s it contains are
        // then either reported as gaps that are not gaps or (worse) lose their coverage
        // silently. Measured when this was three arms: six MISSED mutants.
        let gate_pair = second_gate_comparison(&computed_tag_copy, &tag_copy) & witness_ok;
        #[cfg(feature = "dual-mac")]
        let second = gate_pair & recomputed_tag.ct_eq(&computed_tag) & recomputed_tag.ct_eq(tag);
        #[cfg(not(feature = "dual-mac"))]
        let second = gate_pair;

        // `computed_tag_copy` is secret-derived (it is the computed MAC), so it is wiped
        // like every other copy in this function rather than left in the frame of the
        // `hardened` build. `tag_copy` is a copy of the **received** tag, which is public
        // -- it arrived from the caller, and whoever chose it knows it -- so wiping it
        // protects nothing; it is wiped anyway because the two copies are read out
        // together as one comparison's operands, and a rule that lets the public operand
        // of the pair stay un-wiped is the rule a later secret-bearing operand gets filed
        // under. One 65-byte volatile store per message. (This comment called both copies
        // "secret-derived" until an audit pointed out that the received tag is not a
        // secret, and `tests/security.rs` now counts each copy separately.)
        crate::zeroize_array(&mut computed_tag_copy);
        crate::zeroize_array(&mut tag_copy);

        (first, second)
    };
    #[cfg(not(feature = "hardened"))]
    let auth_ok = computed_tag.ct_eq(tag);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut computed_tag);
    // The independent recomputation is the computed MAC too, so it is wiped like the
    // rest -- `tests/ultra.rs` asserts this, which is how the omission was found.
    #[cfg(feature = "dual-mac")]
    crate::zeroize_array(&mut recomputed_tag);

    // As in `decrypt`: in the `hardened` build, two rejections written first and two
    // serial checks, so a fault that skips the call or corrupts one outcome cannot
    // accept. The opt-out build has one gate, and `accept_or_reject` deliberately writes
    // both slots from it; there the two checks are one check written twice.
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    // Keep both pre-sets in the machine code; see the matching comment in `encrypt`.
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    #[cfg(not(feature = "hardened"))]
    accept_or_reject(auth_ok, auth_ok, &mut decision0, &mut decision1);
    #[cfg(feature = "hardened")]
    accept_or_reject(gates.0, gates.1, &mut decision0, &mut decision1);

    if decision0.is_err() {
        crate::zeroize_slice(buffer);
        return Err(Error::AuthenticationFailed);
    }
    if decision1.is_err() {
        crate::zeroize_slice(buffer);
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

// ── ChaCha20 Primitive ────────────────────────────────────────────────

/// Quarter round: (a, b, c, d) → (a', b', c', d')
#[inline]
fn qr(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
    let a = a.wrapping_add(b);
    let d = (d ^ a).rotate_left(16);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_left(12);
    let a = a.wrapping_add(b);
    let d = (d ^ a).rotate_left(8);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_left(7);
    (a, b, c, d)
}

/// 20 rounds of ChaCha (10 double-rounds), **in place**.
///
/// Takes `&mut` rather than by value on purpose. `[u32; 16]` is `Copy`, so a
/// by-value signature hands the callee its own copy of the state -- and that state
/// holds the key -- which no `zeroize_array` in the caller can name, let alone
/// wipe. A stack scan found a 24-byte prefix of the per-message encryption key
/// surviving in exactly that shape, on the scalar path taken by messages below the
/// SIMD threshold. Mutating in place leaves the caller's `s` as the only live *named*
/// copy, and the caller already wipes it. (The per-round `(a, b, c, d)` values are
/// key-derived too and are not named buffers: the compiler keeps them in registers or
/// in spill slots no wipe in this crate can reach -- the residual `scrub_stack`'s
/// documentation describes.)
///
/// This is the same failure mode as the `let mut orig = orig;` bug that
/// `chacha20_block`'s comment records: wiping a copy is not wiping the original.
fn chacha20_rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column rounds
        let (a, b, c, d) = qr(s[0], s[4], s[8], s[12]);
        s[0] = a;
        s[4] = b;
        s[8] = c;
        s[12] = d;
        let (a, b, c, d) = qr(s[1], s[5], s[9], s[13]);
        s[1] = a;
        s[5] = b;
        s[9] = c;
        s[13] = d;
        let (a, b, c, d) = qr(s[2], s[6], s[10], s[14]);
        s[2] = a;
        s[6] = b;
        s[10] = c;
        s[14] = d;
        let (a, b, c, d) = qr(s[3], s[7], s[11], s[15]);
        s[3] = a;
        s[7] = b;
        s[11] = c;
        s[15] = d;
        // Diagonal rounds
        let (a, b, c, d) = qr(s[0], s[5], s[10], s[15]);
        s[0] = a;
        s[5] = b;
        s[10] = c;
        s[15] = d;
        let (a, b, c, d) = qr(s[1], s[6], s[11], s[12]);
        s[1] = a;
        s[6] = b;
        s[11] = c;
        s[12] = d;
        let (a, b, c, d) = qr(s[2], s[7], s[8], s[13]);
        s[2] = a;
        s[7] = b;
        s[8] = c;
        s[13] = d;
        let (a, b, c, d) = qr(s[3], s[4], s[9], s[14]);
        s[3] = a;
        s[4] = b;
        s[9] = c;
        s[14] = d;
    }
}

/// Generate one ChaCha20 keystream block (64 bytes).
///
/// The ChaCha20 state is initialized with the key, counter, and nonce.
/// After 20 rounds, the state is added to the original state (ChaCha20's
/// feed-forward addition -- *not* the Davies-Meyer construction, which is a
/// block-cipher compression function) and serialized as a 64-byte keystream block.
fn chacha20_block_into(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8; 64]) {
    const CHACHA_CONST: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

    let mut s = [0u32; 16];
    s[0] = CHACHA_CONST[0];
    s[1] = CHACHA_CONST[1];
    s[2] = CHACHA_CONST[2];
    s[3] = CHACHA_CONST[3];
    s[4] = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    s[5] = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
    s[6] = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
    s[7] = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);
    s[8] = u32::from_le_bytes([key[16], key[17], key[18], key[19]]);
    s[9] = u32::from_le_bytes([key[20], key[21], key[22], key[23]]);
    s[10] = u32::from_le_bytes([key[24], key[25], key[26], key[27]]);
    s[11] = u32::from_le_bytes([key[28], key[29], key[30], key[31]]);
    s[12] = counter;
    s[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    s[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    s[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut orig = s;
    // In place: `s` becomes the post-round state, and it is the caller's own local,
    // so the wipe below reaches it. The only thing written to `out` is the keystream;
    // no key-bearing value is returned through an unnamed temporary.
    chacha20_rounds(&mut s);

    for i in 0..16 {
        let v = s[i].wrapping_add(orig[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }

    // Side-channel hygiene: wipe the key-derived state in place. It has to be these
    // locals themselves: `let mut orig = orig; zeroize_array(&mut orig);` would
    // wipe a *copy* (`[u32; 16]` is `Copy`) and leave the original on the stack,
    // i.e. no wipe at all.
    crate::zeroize_array(&mut s);
    crate::zeroize_array(&mut orig);
}

/// Test-only wrapper for the out-parameter [`chacha20_block_into`].
///
/// Production calls the `_into` form so the 64-byte keystream never travels through a
/// by-value return temporary that no wipe can name. Tests and the witness's
/// cross-checks are not on a secret-handling path and keep the ergonomic shape.
#[cfg(test)]
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut out = [0u8; 64];
    chacha20_block_into(key, counter, nonce, &mut out);
    out
}

// ── SIMD backends (x86_64 / aarch64) ──────────────────────────────────
//
// ChaCha20 parallelises perfectly across blocks: block `counter + i` uses the
// same key and nonce, so N blocks can be computed in N SIMD lanes (N = 4 for
// SSE2 and NEON, 8 for AVX2).  Every backend MUST produce output byte-identical
// to the scalar `chacha20_block`; the `simd_matches_scalar` tests enforce this
// across widths, counters and lengths.
//
// All other architectures (loongarch, riscv, wasm, sh, ...) compile the scalar
// path only, which is also the correctness reference.  No target-specific code
// is compiled for them, so cross-architecture output is identical by
// construction (ChaCha20 is defined on 32-bit little-endian words).

/// The 16 scalar ChaCha20 state words for a given (key, counter, nonce).
/// SIMD backends broadcast these into lanes and override the counter word.
///
/// Only the SIMD modules use this, and they are compiled out under Kani, so it
/// is gated to match and does not become dead code there.
#[cfg(all(
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ),
    not(kani)
))]
/// Build the ChaCha20 state words into a caller-owned buffer.
///
/// The out-parameter is deliberate: `[u32; 16]` contains the key words, and returning it by
/// value would create an unnamed return temporary that no `zeroize_array` can name. The
/// crate's other key-bearing helpers (`chacha20_block_into`, `hchacha20_into`,
/// `derive_material`, `derive_enc`) use the same shape.
#[inline]
fn chacha20_state_words(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u32; 16]) {
    out[0] = 0x61707865;
    out[1] = 0x3320646e;
    out[2] = 0x79622d32;
    out[3] = 0x6b206574;
    for i in 0..8 {
        out[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    out[12] = counter;
    for i in 0..3 {
        out[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
}

#[cfg(all(target_arch = "x86_64", not(kani)))]
mod x86_simd {
    use super::chacha20_state_words;
    use core::arch::x86_64::*;
    use core::sync::atomic::{AtomicU8, Ordering};

    // SSE2/AVX2 have no 32-bit rotate instruction, so rotate via shift + or.
    // The two shift amounts are passed explicitly because stable Rust forbids
    // arithmetic on const generics in `::<{ 32 - N }>` position.
    macro_rules! rotl128 {
        ($x:expr, $l:literal, $r:literal) => {
            _mm_or_si128(_mm_slli_epi32::<$l>($x), _mm_srli_epi32::<$r>($x))
        };
    }

    macro_rules! rotl256 {
        ($x:expr, $l:literal, $r:literal) => {
            _mm256_or_si256(_mm256_slli_epi32::<$l>($x), _mm256_srli_epi32::<$r>($x))
        };
    }

    macro_rules! qr128 {
        ($x:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {{
            $x[$a] = _mm_add_epi32($x[$a], $x[$b]);
            $x[$d] = rotl128!(_mm_xor_si128($x[$d], $x[$a]), 16, 16);
            $x[$c] = _mm_add_epi32($x[$c], $x[$d]);
            $x[$b] = rotl128!(_mm_xor_si128($x[$b], $x[$c]), 12, 20);
            $x[$a] = _mm_add_epi32($x[$a], $x[$b]);
            $x[$d] = rotl128!(_mm_xor_si128($x[$d], $x[$a]), 8, 24);
            $x[$c] = _mm_add_epi32($x[$c], $x[$d]);
            $x[$b] = rotl128!(_mm_xor_si128($x[$b], $x[$c]), 7, 25);
        }};
    }

    macro_rules! qr256 {
        ($x:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {{
            $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
            $x[$d] = rotl256!(_mm256_xor_si256($x[$d], $x[$a]), 16, 16);
            $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
            $x[$b] = rotl256!(_mm256_xor_si256($x[$b], $x[$c]), 12, 20);
            $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
            $x[$d] = rotl256!(_mm256_xor_si256($x[$d], $x[$a]), 8, 24);
            $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
            $x[$b] = rotl256!(_mm256_xor_si256($x[$b], $x[$c]), 7, 25);
        }};
    }

    /// 4 ChaCha20 blocks in parallel (SSE2, 128-bit lanes).  Baseline on x86_64.
    ///
    /// Writes 4 * 64 = 256 bytes of raw keystream to `out`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn blocks4(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8]) {
        assert_eq!(out.len(), 256);
        let mut s = [0u32; 16];
        chacha20_state_words(key, counter, nonce, &mut s);

        let mut x: [__m128i; 16] = [core::mem::zeroed(); 16];
        for i in 0..16 {
            x[i] = _mm_set1_epi32(s[i] as i32);
        }
        // Lane k carries counter + k.
        x[12] = _mm_set_epi32(
            counter.wrapping_add(3) as i32,
            counter.wrapping_add(2) as i32,
            counter.wrapping_add(1) as i32,
            counter as i32,
        );

        let mut orig = x;
        for _ in 0..10 {
            qr128!(x, 0, 4, 8, 12);
            qr128!(x, 1, 5, 9, 13);
            qr128!(x, 2, 6, 10, 14);
            qr128!(x, 3, 7, 11, 15);
            qr128!(x, 0, 5, 10, 15);
            qr128!(x, 1, 6, 11, 12);
            qr128!(x, 2, 7, 8, 13);
            qr128!(x, 3, 4, 9, 14);
        }

        // Final addition, then transpose lanes -> per-block byte layout.
        //
        // Same reasoning as `blocks8`: a 4x4 dword transpose replaces 64 scalar
        // four-byte copies per 256 bytes of keystream.
        for i in 0..16 {
            x[i] = _mm_add_epi32(x[i], orig[i]);
        }
        transpose4x4(&mut x[0..4]);
        transpose4x4(&mut x[4..8]);
        transpose4x4(&mut x[8..12]);
        transpose4x4(&mut x[12..16]);
        for j in 0..4 {
            for i in 0..4 {
                _mm_storeu_si128(
                    out.as_mut_ptr().add(j * 64 + i * 16) as *mut __m128i,
                    x[i * 4 + j],
                );
            }
        }

        zeroize_xmm(&mut x);
        zeroize_xmm(&mut orig);
        crate::zeroize_array(&mut s);
    }

    /// Transpose a 4x4 matrix of 32-bit words held in four `__m128i`.
    #[target_feature(enable = "sse2")]
    unsafe fn transpose4x4(m: &mut [__m128i]) {
        debug_assert_eq!(m.len(), 4);
        let t0 = _mm_unpacklo_epi32(m[0], m[1]);
        let t1 = _mm_unpackhi_epi32(m[0], m[1]);
        let t2 = _mm_unpacklo_epi32(m[2], m[3]);
        let t3 = _mm_unpackhi_epi32(m[2], m[3]);
        m[0] = _mm_unpacklo_epi64(t0, t2);
        m[1] = _mm_unpackhi_epi64(t0, t2);
        m[2] = _mm_unpacklo_epi64(t1, t3);
        m[3] = _mm_unpackhi_epi64(t1, t3);
    }

    /// Volatile-zero an array of 128-bit vectors with full-width stores.
    ///
    /// Same rationale as [`zeroize_ymm`]: 16-byte volatile stores instead of one
    /// 8-byte `write_volatile` per `usize`.
    #[target_feature(enable = "sse2")]
    unsafe fn zeroize_xmm(v: &mut [__m128i]) {
        let zero = _mm_setzero_si128();
        let p = v.as_mut_ptr();
        for i in 0..v.len() {
            core::ptr::write_volatile(p.add(i), zero);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Transpose an 8x8 matrix of 32-bit words held in eight `__m256i`.
    ///
    /// On entry `m[c]` holds row `c` (word `c` of all eight blocks); on return
    /// `m[r]` holds row `r` of the **transposed** matrix, i.e. all words of block
    /// `r`, which is the byte order the keystream is consumed in.
    #[target_feature(enable = "avx2")]
    unsafe fn transpose8x8(m: &mut [__m256i]) {
        debug_assert_eq!(m.len(), 8);
        let t0 = _mm256_unpacklo_epi32(m[0], m[1]);
        let t1 = _mm256_unpackhi_epi32(m[0], m[1]);
        let t2 = _mm256_unpacklo_epi32(m[2], m[3]);
        let t3 = _mm256_unpackhi_epi32(m[2], m[3]);
        let t4 = _mm256_unpacklo_epi32(m[4], m[5]);
        let t5 = _mm256_unpackhi_epi32(m[4], m[5]);
        let t6 = _mm256_unpacklo_epi32(m[6], m[7]);
        let t7 = _mm256_unpackhi_epi32(m[6], m[7]);

        let s0 = _mm256_unpacklo_epi64(t0, t2);
        let s1 = _mm256_unpackhi_epi64(t0, t2);
        let s2 = _mm256_unpacklo_epi64(t1, t3);
        let s3 = _mm256_unpackhi_epi64(t1, t3);
        let s4 = _mm256_unpacklo_epi64(t4, t6);
        let s5 = _mm256_unpackhi_epi64(t4, t6);
        let s6 = _mm256_unpacklo_epi64(t5, t7);
        let s7 = _mm256_unpackhi_epi64(t5, t7);

        m[0] = _mm256_permute2x128_si256(s0, s4, 0x20);
        m[1] = _mm256_permute2x128_si256(s1, s5, 0x20);
        m[2] = _mm256_permute2x128_si256(s2, s6, 0x20);
        m[3] = _mm256_permute2x128_si256(s3, s7, 0x20);
        m[4] = _mm256_permute2x128_si256(s0, s4, 0x31);
        m[5] = _mm256_permute2x128_si256(s1, s5, 0x31);
        m[6] = _mm256_permute2x128_si256(s2, s6, 0x31);
        m[7] = _mm256_permute2x128_si256(s3, s7, 0x31);
    }

    /// 8 ChaCha20 blocks in parallel (AVX2, 256-bit lanes).
    ///
    /// Writes 8 * 64 = 512 bytes of raw keystream to `out`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn blocks8(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8]) {
        assert_eq!(out.len(), 512);
        let mut s = [0u32; 16];
        chacha20_state_words(key, counter, nonce, &mut s);

        let mut x: [__m256i; 16] = [core::mem::zeroed(); 16];
        for i in 0..16 {
            x[i] = _mm256_set1_epi32(s[i] as i32);
        }
        x[12] = _mm256_set_epi32(
            counter.wrapping_add(7) as i32,
            counter.wrapping_add(6) as i32,
            counter.wrapping_add(5) as i32,
            counter.wrapping_add(4) as i32,
            counter.wrapping_add(3) as i32,
            counter.wrapping_add(2) as i32,
            counter.wrapping_add(1) as i32,
            counter as i32,
        );

        // The ChaCha20 feed-forward is `x + orig`, where `orig` is the initial
        // state.  Holding it as 16 live `__m256i` alongside the working `x`
        // needs 32 YMM registers and x86-64 has 16, so every call spilled half
        // the state to the stack.  Re-broadcasting from the scalar words at the
        // end is 15 `vpbroadcastd` (they stay in cache) and keeps the round loop
        // entirely register-resident: word 12 is the counter, whose initial value
        // differs per lane, so it is the `ctr_vec` saved below rather than a
        // broadcast of `s[12]`.
        let ctr_vec = x[12];
        for _ in 0..10 {
            qr256!(x, 0, 4, 8, 12);
            qr256!(x, 1, 5, 9, 13);
            qr256!(x, 2, 6, 10, 14);
            qr256!(x, 3, 7, 11, 15);
            qr256!(x, 0, 5, 10, 15);
            qr256!(x, 1, 6, 11, 12);
            qr256!(x, 2, 7, 8, 13);
            qr256!(x, 3, 4, 9, 14);
        }

        // Final addition, then transpose lanes -> per-block byte layout.
        //
        // A scalar transpose here costs 128 four-byte copies per 512 bytes of
        // keystream, which was a measurable share of the total at large sizes.
        // The 8x8 dword transpose below does the same work with ~24 shuffles:
        // before it `x[i]` holds word `i` of all eight blocks, after it
        // `x[k]`/`x[8 + k]` hold words `0..8`/`8..16` of block `k`, so each
        // block is two 32-byte stores.
        for i in 0..16 {
            // Word 12 is the counter, whose initial value differs per lane.
            let init = if i == 12 {
                ctr_vec
            } else {
                _mm256_set1_epi32(s[i] as i32)
            };
            x[i] = _mm256_add_epi32(x[i], init);
        }
        transpose8x8(&mut x[0..8]);
        transpose8x8(&mut x[8..16]);
        for k in 0..8 {
            _mm256_storeu_si256(out.as_mut_ptr().add(k * 64) as *mut __m256i, x[k]);
            _mm256_storeu_si256(out.as_mut_ptr().add(k * 64 + 32) as *mut __m256i, x[8 + k]);
        }

        zeroize_ymm(&mut x);
        crate::zeroize_array(&mut s);
    }

    /// Volatile-zero an array of 256-bit vectors with full-width stores.
    ///
    /// `zeroize_array` issues one `write_volatile` per `usize` (8 bytes), so
    /// wiping the AVX2 state cost 64 volatile stores per 512 bytes of keystream
    /// — measured at ~24% of total throughput at 1 MiB.  A 32-byte volatile
    /// store cuts that 4x with the same guarantee: every byte is written and the
    /// store cannot be elided.
    #[target_feature(enable = "avx2")]
    unsafe fn zeroize_ymm(v: &mut [__m256i]) {
        let zero = _mm256_setzero_si256();
        let p = v.as_mut_ptr();
        for i in 0..v.len() {
            core::ptr::write_volatile(p.add(i), zero);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Cached AVX2 availability (0 = unknown, 1 = no, 2 = yes).
    static AVX2_CACHE: AtomicU8 = AtomicU8::new(0);

    /// Whether the CPU *and* OS support AVX2.
    ///
    /// `no_std` rules out `is_x86_feature_detected!`, so this queries CPUID
    /// directly and additionally checks XCR0, because a CPU can advertise AVX2
    /// while the OS has not enabled YMM state saving (using AVX2 then faults).
    /// Leaf 7 is only read after leaf 0 reports a maximum basic leaf of at least
    /// 7: on a CPU with AVX but no leaf 7 (Sandy/Ivy Bridge), `CPUID.(EAX=7)`
    /// returns the data of the highest supported leaf instead, and bit 5 of that
    /// data is not the AVX2 feature bit — reading it there would claim AVX2 and
    /// the first kernel call would take SIGILL (an availability defect, not a
    /// wrong answer).
    /// The result is cached: CPUID is serialising and would otherwise dominate
    /// the cost of short messages.
    pub(super) fn has_avx2() -> bool {
        match AVX2_CACHE.load(Ordering::Relaxed) {
            1 => return false,
            2 => return true,
            _ => {}
        }
        let detected = detect_avx2();
        AVX2_CACHE.store(if detected { 2 } else { 1 }, Ordering::Relaxed);
        detected
    }

    fn detect_avx2() -> bool {
        // Miri cannot execute `__cpuid_count` — it lowers to inline assembly,
        // which Miri rejects ("unsupported operation: inline assembly"). What it
        // *can* do is emulate target features: Miri refuses to run a
        // `#[target_feature(enable = "avx2")]` function unless the *build*
        // enables AVX2 ("calling a function that requires unavailable target
        // features"). So the feature set compiled into this crate is the honest
        // answer under Miri, and it makes both accelerated paths reachable:
        //
        //   * default Miri build -> SSE2 and scalar, as before;
        //   * `RUSTFLAGS=-C target-feature=+avx2` -> the AVX2 kernel as well,
        //     including the dispatcher's AVX2 loop, which was otherwise the one
        //     accelerated path Miri never inspected.
        //
        // Either way the SIMD kernels are held byte-identical to the scalar
        // reference by the `simd_matches_scalar` tests.
        #[cfg(miri)]
        {
            return cfg!(target_feature = "avx2");
        }

        #[cfg(not(miri))]
        {
            use core::arch::x86_64::{__cpuid_count, _xgetbv};
            // SAFETY: CPUID is always available on x86_64.  `_xgetbv` is only
            // executed after confirming OSXSAVE, which guarantees the instruction
            // exists and XCR0 is readable.  `CPUID.(EAX=7,ECX=0)` is only read
            // after leaf 0's EAX says leaf 7 exists; on a CPU whose maximum basic
            // leaf is below 7, `CPUID` returns the *highest supported leaf's*
            // data for leaf 7 (Intel SDM, "CPUID—CPU Identification"), whose
            // bit 5 is not the AVX2 feature bit.
            //
            // The decision itself lives in [`avx2_from_cpuid`], a pure function, so the
            // rules above can be tested without the hardware that makes them matter: the
            // "maximum leaf below 7" case cannot be produced on a CPU that has AVX2, and
            // a third-party pass could only argue it from the logic. Its table test pins
            // each rule, including that one.
            unsafe {
                let max_basic_leaf = __cpuid_count(0, 0).eax;
                let leaf1 = __cpuid_count(1, 0);
                let xcr0 = if (leaf1.ecx >> 27) & 1 == 1 {
                    // OSXSAVE: XGETBV is available and XCR0 readable.
                    Some(_xgetbv(0))
                } else {
                    None
                };
                let leaf7_ebx = if max_basic_leaf >= 7 {
                    Some(__cpuid_count(7, 0).ebx)
                } else {
                    None
                };
                avx2_from_cpuid(max_basic_leaf, leaf1.ecx, xcr0, leaf7_ebx)
            }
        }
    }

    /// Which CPUID results mean "AVX2 usable": the decision `detect_avx2` makes from the
    /// registers it reads, as a pure function so it can be tested.
    ///
    /// * `max_basic_leaf` is leaf 0's EAX. Below 7, leaf 7 does not exist and querying it
    ///   returns the highest supported leaf's data -- whose bit 5 is not AVX2 (Intel SDM).
    ///   `leaf7_ebx` is `None` exactly when the caller did not query leaf 7.
    /// * `leaf1_ecx` is leaf 1's ECX: bit 27 is OSXSAVE, bit 28 is AVX.
    /// * `xcr0` is `XGETBV(0)`, read only when OSXSAVE is set: bits 1 and 2 must both be
    ///   set for XMM and YMM state to be enabled by the OS.
    pub(super) fn avx2_from_cpuid(
        max_basic_leaf: u32,
        leaf1_ecx: u32,
        xcr0: Option<u64>,
        leaf7_ebx: Option<u32>,
    ) -> bool {
        let osxsave = (leaf1_ecx >> 27) & 1 == 1;
        let avx = (leaf1_ecx >> 28) & 1 == 1;
        if !osxsave || !avx {
            return false;
        }
        match xcr0 {
            // XMM and YMM state must both be enabled by the OS.
            Some(x) if x & 0b110 == 0b110 => {}
            _ => return false,
        }
        if max_basic_leaf < 7 {
            return false;
        }
        match leaf7_ebx {
            Some(ebx) => (ebx >> 5) & 1 == 1,
            // Belt and braces: the caller passes `Some` exactly when the leaf exists. A
            // missing leaf is "not usable", never "assume yes".
            None => false,
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon", not(kani)))]
mod aarch64_simd {
    use super::chacha20_state_words;
    use core::arch::aarch64::*;

    // NEON has no 32-bit rotate; combine shift-left and shift-right.  Shift
    // amounts are explicit literals because stable Rust forbids arithmetic on
    // const generics in `::<{ 32 - N }>` position.
    macro_rules! rotlq {
        ($x:expr, $l:literal, $r:literal) => {
            vorrq_u32(vshlq_n_u32::<$l>($x), vshrq_n_u32::<$r>($x))
        };
    }

    macro_rules! qrq {
        ($x:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {{
            $x[$a] = vaddq_u32($x[$a], $x[$b]);
            $x[$d] = rotlq!(veorq_u32($x[$d], $x[$a]), 16, 16);
            $x[$c] = vaddq_u32($x[$c], $x[$d]);
            $x[$b] = rotlq!(veorq_u32($x[$b], $x[$c]), 12, 20);
            $x[$a] = vaddq_u32($x[$a], $x[$b]);
            $x[$d] = rotlq!(veorq_u32($x[$d], $x[$a]), 8, 24);
            $x[$c] = vaddq_u32($x[$c], $x[$d]);
            $x[$b] = rotlq!(veorq_u32($x[$b], $x[$c]), 7, 25);
        }};
    }

    /// 4 ChaCha20 blocks in parallel (NEON, 128-bit lanes).  Compiled only when
    /// the target enables NEON: every standard aarch64 OS target does, while
    /// soft-float targets (for example `aarch64-unknown-none-softfloat`) do not.
    ///
    /// Writes 4 * 64 = 256 bytes of raw keystream to `out`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn blocks4(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8]) {
        assert_eq!(out.len(), 256);
        let mut s = [0u32; 16];
        chacha20_state_words(key, counter, nonce, &mut s);

        let mut x: [uint32x4_t; 16] = [core::mem::zeroed(); 16];
        for i in 0..16 {
            x[i] = vdupq_n_u32(s[i]);
        }
        let ctrs: [u32; 4] = [
            counter,
            counter.wrapping_add(1),
            counter.wrapping_add(2),
            counter.wrapping_add(3),
        ];
        x[12] = vld1q_u32(ctrs.as_ptr());

        let mut orig = x;
        for _ in 0..10 {
            qrq!(x, 0, 4, 8, 12);
            qrq!(x, 1, 5, 9, 13);
            qrq!(x, 2, 6, 10, 14);
            qrq!(x, 3, 7, 11, 15);
            qrq!(x, 0, 5, 10, 15);
            qrq!(x, 1, 6, 11, 12);
            qrq!(x, 2, 7, 8, 13);
            qrq!(x, 3, 4, 9, 14);
        }

        // Final addition, then transpose lanes -> per-block byte layout.
        //
        // NOTE: unlike the x86 kernels, this keeps the scalar transpose.  A NEON
        // shuffle sequence would have to be *executed* before it could be trusted,
        // and a wrong transpose silently corrupts the keystream; `qemu-aarch64` is
        // available here (verify.sh and CI run the NEON kernel through it), so this
        // is a choice about the cost of a scalar transpose on a path `ultra` does
        // not use, not a statement that NEON cannot be tested.  The x86 equivalents
        // are covered by `test_simd_matches_scalar_all_lengths`, on every host.
        let mut w = [[0u32; 4]; 16];
        for i in 0..16 {
            let v = vaddq_u32(x[i], orig[i]);
            vst1q_u32(w[i].as_mut_ptr(), v);
        }
        for j in 0..4 {
            for i in 0..16 {
                out[j * 64 + i * 4..j * 64 + i * 4 + 4].copy_from_slice(&w[i][j].to_le_bytes());
            }
        }

        zeroize_neon(&mut x);
        zeroize_neon(&mut orig);
        crate::zeroize_array(&mut w);
        crate::zeroize_array(&mut s);
    }

    /// Volatile-zero an array of NEON vectors with full-width stores.
    ///
    /// Same rationale as the x86 `zeroize_ymm`/`zeroize_xmm`: 16-byte volatile
    /// stores instead of one 8-byte `write_volatile` per `usize`.  Unlike the
    /// transpose, this cannot change any output byte — it only writes zeros — so
    /// it needs no execution to be trusted.
    #[target_feature(enable = "neon")]
    unsafe fn zeroize_neon(v: &mut [uint32x4_t]) {
        let zero = vdupq_n_u32(0);
        let p = v.as_mut_ptr();
        for i in 0..v.len() {
            core::ptr::write_volatile(p.add(i), zero);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Where the XOR input for [`chacha20_apply`] comes from.
///
/// All keystream callers differ only here: the allocating API XORs a separate
/// plaintext buffer, the detached API XORs the buffer into itself, and subkey
/// derivation wants raw keystream. (The public AEAD surface has six entry points,
/// but each reaches the core in one of these three shapes.) Making that a value
/// rather than a flag keeps every caller on one dispatch path, so the SIMD kernels
/// can never be bypassed by one entry point but not another.
enum Input<'a> {
    /// Plaintext lives in a separate buffer: `output = input ^ keystream`.
    Separate(&'a [u8]),
    /// Plaintext *is* the output buffer: `buffer ^= keystream`.
    InPlace,
    /// No XOR at all: `output = keystream`.
    Keystream,
}

/// XOR `ks` into (or copy it over) `output[off..off + ks.len()]`.
///
/// The slice is taken up front so the loops below index from 0: that removes the
/// three bounds checks per byte that a raw `output[off + i]` / `inp[off + i]`
/// loop carries, which is what stops LLVM from vectorising it.  The cost is
/// linear in the message, so it showed up as a real gap on multi-KiB inputs.
fn xor_or_copy(input: &Input<'_>, output: &mut [u8], off: usize, ks: &[u8]) {
    let out = &mut output[off..off + ks.len()];
    match input {
        Input::Separate(inp) => {
            let inp = &inp[off..off + ks.len()];
            for ((o, i), k) in out.iter_mut().zip(inp.iter()).zip(ks.iter()) {
                *o = i ^ k;
            }
        }
        Input::InPlace => {
            // Read-modify-write the same byte: each byte is read once and
            // written once, so no scratch buffer and no aliasing hazard.
            for (o, k) in out.iter_mut().zip(ks.iter()) {
                *o ^= k;
            }
        }
        Input::Keystream => out.copy_from_slice(ks),
    }
}

/// Core keystream application shared by the XOR and raw entry points.
///
/// Uses the widest SIMD path available on this CPU, falling back to the scalar
/// core for the tail.  Keeping both entry points on one code path guarantees
/// they can never disagree about block sequencing.
fn chacha20_apply(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    input: &Input<'_>,
    output: &mut [u8],
) {
    // `xor_or_copy` slices the plaintext at `off..off + ks.len()` for the `Separate` input,
    // so an input shorter than the output would panic there (a bounds check, not UB, but a
    // confusing one). The `Input::Separate` callers reach here through
    // `chacha20_keystream`, which checks this -- yet that is a property of today's callers
    // rather than of this function, so it is stated here and a future direct caller fails
    // at the boundary it crossed. (The two `Input::InPlace` callers share the caller's
    // buffer and need no such check.)
    if let Input::Separate(inp) = input {
        assert_eq!(
            inp.len(),
            output.len(),
            "the separate plaintext input must be the same length as the output buffer"
        );
    }
    let n = output.len();
    let mut ctr = counter;
    let mut off = 0usize;

    // Widest-first so AVX2 absorbs as much as possible before SSE2.
    //
    // The SIMD backends are compiled out under Kani: CBMC cannot model the
    // x86/aarch64 intrinsics (`_mm256_*`, `vmull_u32`) nor `__cpuid_count`/
    // `_xgetbv`, so they would be unconstrained functions and every AEAD proof
    // would be vacuous.  The scalar core below is the correctness reference, so
    // that is what gets verified; the SIMD kernels are held to it by the
    // `*_matches_scalar` differential tests.
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    {
        if x86_simd::has_avx2() {
            let mut ks = [0u8; 512];
            while off + 512 <= n {
                // SAFETY: AVX2 support was checked at runtime above.
                unsafe { x86_simd::blocks8(key, ctr, nonce, &mut ks) };
                xor_or_copy(input, output, off, &ks);
                ctr = ctr.wrapping_add(8);
                off += 512;
            }
            // Keystream equals plaintext XOR ciphertext; treat it as secret.
            crate::zeroize_array(&mut ks);
        }
        {
            let mut ks = [0u8; 256];
            while off + 256 <= n {
                // SAFETY: SSE2 is part of the x86_64 baseline.
                unsafe { x86_simd::blocks4(key, ctr, nonce, &mut ks) };
                xor_or_copy(input, output, off, &ks);
                ctr = ctr.wrapping_add(4);
                off += 256;
            }
            crate::zeroize_array(&mut ks);
        }
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(kani)))]
    {
        let mut ks = [0u8; 256];
        while off + 256 <= n {
            // SAFETY: this block is compiled only when the target enables NEON.
            unsafe { aarch64_simd::blocks4(key, ctr, nonce, &mut ks) };
            xor_or_copy(input, output, off, &ks);
            ctr = ctr.wrapping_add(4);
            off += 256;
        }
        crate::zeroize_array(&mut ks);
    }

    // Scalar tail: remaining full blocks, then a final partial block.
    //
    // Tried and rejected, so that it is not tried again: routing this through
    // `blocks4` (four blocks, of which one to three are used) *lowers* the
    // instruction count -- callgrind put the scalar rounds at 28% of all
    // instructions in a 64-byte round trip -- and *raises* the wall clock, +22% at
    // 64 bytes and +10% at 100, because the four-lane kernel writes a 256-byte
    // keystream into a scratch that is then zeroized (64 bytes for the scalar
    // block) and does a lane transpose the scalar path does not need. A small
    // message is latency- and memory-bound, not issue-bound. There is also nothing
    // for four lanes to win: the wide loops above consume everything from 256 bytes
    // up, so this tail is at most three blocks plus a partial one.
    while off + CHACHA20_BLOCK <= n {
        let mut ks = [0u8; 64];
        chacha20_block_into(key, ctr, nonce, &mut ks);
        xor_or_copy(input, output, off, &ks);
        ctr = ctr.wrapping_add(1);
        off += CHACHA20_BLOCK;
        crate::zeroize_array(&mut ks);
    }
    if off < n {
        let mut ks = [0u8; 64];
        chacha20_block_into(key, ctr, nonce, &mut ks);
        xor_or_copy(input, output, off, &ks[..n - off]);
        crate::zeroize_array(&mut ks);
    }
}

/// XOR `input` with ChaCha20 keystream, writing result to `output`.
///
/// `counter` is the starting ChaCha20 counter value.
/// `nonce` is the 12-byte ChaCha20 nonce.
/// `input` and `output` must have the same length.
fn chacha20_keystream(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    input: &[u8],
    output: &mut [u8],
) {
    assert_eq!(input.len(), output.len());
    chacha20_apply(key, counter, nonce, &Input::Separate(input), output);
}

/// Produce `len` bytes of ChaCha20 keystream (no XOR, just raw keystream output).
///
/// Used for subkey derivation where we need raw keystream bytes.
fn chacha20_keystream_raw(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8]) {
    chacha20_apply(key, counter, nonce, &Input::Keystream, out);
}

// ── HChaCha20 ─────────────────────────────────────────────────────────

/// HChaCha20: derive 32-byte subkey from key and 16-byte nonce.
///
/// Runs 20 rounds, outputs state words 0-3 and 12-15 WITHOUT final addition.
/// Per draft-irtf-cfrg-xchacha-03 §2.2.  (Not RFC 8439: that document is
/// ChaCha20 and Poly1305 and contains no HChaCha20 at all.)
fn hchacha20_into(key: &[u8; 32], nonce: &[u8; 16], out: &mut [u8; 32]) {
    const CHACHA_CONST: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

    let mut s = [0u32; 16];
    s[0] = CHACHA_CONST[0];
    s[1] = CHACHA_CONST[1];
    s[2] = CHACHA_CONST[2];
    s[3] = CHACHA_CONST[3];
    s[4] = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    s[5] = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
    s[6] = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
    s[7] = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);
    s[8] = u32::from_le_bytes([key[16], key[17], key[18], key[19]]);
    s[9] = u32::from_le_bytes([key[20], key[21], key[22], key[23]]);
    s[10] = u32::from_le_bytes([key[24], key[25], key[26], key[27]]);
    s[11] = u32::from_le_bytes([key[28], key[29], key[30], key[31]]);
    s[12] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    s[13] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    s[14] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
    s[15] = u32::from_le_bytes([nonce[12], nonce[13], nonce[14], nonce[15]]);

    // In place, for the same reason as in `chacha20_block`.
    chacha20_rounds(&mut s);

    // Output words 0,1,2,3,12,13,14,15 (NO final addition!)
    let indices = [0usize, 1, 2, 3, 12, 13, 14, 15];
    for (i, &idx) in indices.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[idx].to_le_bytes());
    }

    // Side-channel hygiene, as in `chacha20_block`: wipe the key-bearing locals
    // themselves. There is no `orig` here because HChaCha20 has no feed-forward, so
    // a copy of the pre-round state would be a second copy of the key material to
    // keep alive for no reason.
    crate::zeroize_array(&mut s);
}

/// Test-only wrapper for the out-parameter [`hchacha20_into`].
///
/// Production passes its already-wiped `subkey` buffer directly, so the subkey never
/// exists as a by-value return temporary. Unit tests keep the ergonomic shape; they
/// do not handle a live production key.
#[cfg(test)]
fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hchacha20_into(key, nonce, &mut out);
    out
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(kani)]
mod proofs;

/// The independent second implementation `ultra` cross-checks against.
///
/// Private: it is an implementation detail of the `ultra` feature, not API. See the module
/// documentation for what a second implementation does and does not buy.
///
/// `kani` is the proof build's cfg, not a feature: normal builds (`cargo` with any feature
/// set) still compile this module only under `ultra`. The Kani permit exists so the
/// concrete cross-implementation harness can call it; it changes no production boundary.
#[cfg(any(feature = "ultra", kani))]
mod witness;

/// Opt-in v0.4 direct-material variant: derives the tag and keystream material
/// from the master key by keyed BLAKE3, removing HChaCha20 and A2/A2′ from this
/// variant. Additive; the default v0.3 API is unchanged. See the module
/// documentation and `SECURITY-ANALYSIS.md` §4.11.
#[cfg(feature = "v04")]
pub mod v04;

/// Opt-in v0.5 direct-material variant with the tag bound to `enc_seed`, and the
/// full v0.3 entry-point set. Its 72-byte tag input makes the effective state
/// 320 bits, so it is dominated by v0.4; it is kept as a tested stepping stone,
/// not an RFC candidate. Additive; the default v0.3 API is unchanged. See the
/// module documentation and `SECURITY-ANALYSIS.md` §4.13.
#[cfg(feature = "v05")]
pub mod v05;

/// Opt-in v0.6 direct-material variant: v0.5's seed binding in a one-block,
/// 64-byte outer tag input (`DOM_TAG ‖ enc_seed[0..24] ‖ X`). The 704-bit state
/// makes the tag output-bound, restoring the `2^-520` target (expected
/// `2^-264`) with CMT-3 `2^260`; this is the seed-binding RFC candidate.
/// Additive; the default v0.3 API is unchanged. See the module documentation
/// and `SECURITY-ANALYSIS.md` §4.15.
#[cfg(feature = "v06")]
pub mod v06;

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: hex decode (handles 0-9, a-f, A-F)
    fn hex(s: &str) -> Vec<u8> {
        assert!(
            s.len() % 2 == 0,
            "hex literal has an odd number of digits ({}), so the last byte has no low nibble; \
             without this the pair read below panics with a slice index instead of naming the \
             literal",
            s.len()
        );
        let s = s.as_bytes();
        let mut out = Vec::with_capacity(s.len() / 2);
        for i in (0..s.len()).step_by(2) {
            let hi = hex_nibble(s[i]);
            let lo = hex_nibble(s[i + 1]);
            out.push((hi << 4) | lo);
        }
        out
    }

    #[inline]
    fn hex_nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            // Loud, not zero: decoding a typo silently as 0x0 would turn a format
            // mistake into a numeric mismatch. (The vector still fails; only the
            // diagnosis suffers.)
            _ => panic!("invalid hex character in a test vector: {c:#04x}"),
        }
    }

    // ── XChaCha20 KAT (draft-irtf-cfrg-xchacha-03, 24-byte nonce) ──
    // These pin the draft's HChaCha20 nonce-suffix layout (`0^4 || nonce[16..24]`),
    // which is deliberately NOT this crate's layout: `derive_material` places
    // `SUBKEY_DOMAIN` ("XSIV") in those four bytes instead.  They are kept
    // because they anchor the HChaCha20 and ChaCha20 primitives to an external
    // vector.  Without them, a wrong-but-self-consistent layout
    // passes every roundtrip test.

    #[test]
    fn test_hchacha20_kat() {
        // draft-irtf-cfrg-xchacha-03 §2.2.1
        let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = hex("000000090000004a0000000031415927");
        let expected = hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");

        let key_arr: [u8; 32] = key.try_into().unwrap();
        let nonce_arr: [u8; 16] = nonce.try_into().unwrap();

        assert_eq!(
            hchacha20(&key_arr, &nonce_arr).as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn test_hchacha20_and_chacha20_match_draft_vector() {
        // draft-irtf-cfrg-xchacha-03 §A.3.1 — the AEAD vector's first keystream
        // block, i.e. ChaCha20(HChaCha20(key, iv[0..16]), 0, 0^4 || iv[16..24]).
        //
        // This anchors the two primitives this crate builds on: HChaCha20, and
        // the ChaCha20 keystream that carries it.  Note it does NOT pin this
        // crate's own subkey layout: the vector uses XChaCha20-Poly1305's `0^4`
        // padding, whereas `derive_material` deliberately places `SUBKEY_DOMAIN`
        // ("XSIV") there instead — see `test_subkey_domain_occupies_nonce_not_counter`
        // for that.  The vector is not "exactly our subkey derivation": the domain
        // constant makes the layouts differ.
        let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let iv = hex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let expected = hex("7b191f80f361f099094f6f4b8fb97df847cc6873a8f2b190dd73807183f907d5");

        let key_arr: [u8; 32] = key.try_into().unwrap();
        let iv_arr: [u8; 24] = iv.try_into().unwrap();

        let subkey = hchacha20(&key_arr, &iv_arr[0..16].try_into().unwrap());
        let mut nonce12 = [0u8; 12];
        nonce12[4..12].copy_from_slice(&iv_arr[16..24]);
        let mut buf = [0u8; 64];
        chacha20_keystream_raw(&subkey, 0, &nonce12, &mut buf);

        assert_eq!(&buf[0..32], expected.as_slice());
    }

    // ── XChaCha20-BLAKE3-SIV KAT (24-byte nonce public API) ──
    //
    // These lock the whole construction: XChaCha20-style subkey derivation
    // (HChaCha20 + SUBKEY_DOMAIN || nonce[16..24]) producing `k_in`, `k_out` and
    // `enc_seed`, the **two-level** keyed-BLAKE3 tag (`DOM_PRE || N || |A| ||
    // |M| || A || M` under `k_in`, then `DOM_TAG || X` under `k_out`), and the
    // encryption key/nonce derived from that tag.  No hash message contains the
    // master key.  There is no CTX term and no Poly1305: both were part of v0.1
    // and are gone.
    //
    // The vectors were regenerated with the independent reference implementation
    // in `tools/ref_impl.py`, written from the RFC 8439 /
    // draft-irtf-cfrg-xchacha-03 pseudocode and the BLAKE3 specification, after
    // the two-level tag change.  That reference is checked
    // against the published RFC 8439 §2.3.2 block vector, the HChaCha20 draft's
    // §2.2.1 vector and BLAKE3's official keyed vectors before it emits anything,
    // so it is not merely a restatement of
    // this code.  (The draft's §A.2.1 and §A.3.1 vectors are pinned by the KAT
    // tests below rather than by the reference.)

    #[test]
    fn test_xchacha20_blake3_siv_kat_draft_key() {
        let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
        let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let pt = hex(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e",
        );
        let expected_ct = hex(
            "ce8797ab2f9545a09a64c160940cdf2d96fdb7093232db8701d252ac7d897c5c4da16707fb7859c5dcd7c0f6f3f03475ef304270c9eb38b355f08856b293bebb0b0a67c771acb395f6408bec5f27706ca4a251756586f85c925f65ed6d2be08bb759e59368f2125c40babb535377b778b898",
        );
        let expected_tag = hex(
            "252fcc32463a1d94bcd0e058d5338d1ca87a026e7974acdf1803d27b7cf68466a4c6180a866b2f4f8712f4a8f0e4bfbad7eabe689a276c86e70c03c68f7dc22f29",
        );

        let (ct, tag) = encrypt(&key, &nonce, &aad, &pt).unwrap();
        assert_eq!(ct, expected_ct);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        let back = decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn test_xchacha20_blake3_siv_kat_c2sp_key() {
        // A published c2sp.org/chacha20-poly1305-siv test-vector key (see `standard.txt`),
        // with that vector's 16-byte nonce in the first 16 nonce bytes and a fixed suffix
        // in the last 8; exercises the empty-AAD path. (The key is the `key` array, not
        // part of the nonce; the vector's nonce starts the nonce.)
        let key: [u8; 32] = hex("1a1ea9537ef6e0587ac4d36d4c73e07b1526e18bf5bb008f63e4a49b2178a8d2")
            .try_into()
            .unwrap();
        let nonce: [u8; 24] = hex("530ee5e3dae7693017d28e5d7c6936ce0001020304050607")
            .try_into()
            .unwrap();
        let pt = hex(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e",
        );
        let expected_ct = hex(
            "3f1245b4c0a792664d07ea5c68dae2f66984a7a1f76ea2f3d001adeb4d57fea66980cd8b7e884fb389b0906aeddaf3578dcda17ed36faf4ff8d7381c9706230617afdc4af67e24fd919b54e63c79831b49b41de1d46adec7c5c5cf8bcc7db4d42fd7895881f61ff3c2095408a4bbc2e6d1eb",
        );
        let expected_tag = hex(
            "fb6d487598563d254b2103ac557e20c9932d0a9c9f00ee4d1305b28a86b594a91bc6a2bbeaba04bdfed72cc7d6dc1e9c50331f02c51510b63afd273c9d946f62b0",
        );

        let (ct, tag) = encrypt(&key, &nonce, &[], &pt).unwrap();
        assert_eq!(ct, expected_ct);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        let back = decrypt(&key, &nonce, &[], &ct, &tag).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn test_xchacha20_blake3_siv_kat_empty() {
        // Empty plaintext + empty AAD: the tag alone authenticates.
        let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
        let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let expected_tag = hex(
            "b2834c5164b63c132bbffb4940fb36ead01cf0d90f6352f002775e7e26baa1a0a58e5243f05d27f87a50d45c40e01362b9260bd2d7e04378d7162f671045b785ce",
        );

        let (ct, tag) = encrypt(&key, &nonce, &[], &[]).unwrap();
        assert!(ct.is_empty());
        assert_eq!(tag.as_slice(), expected_tag.as_slice());
    }

    #[test]
    fn test_xchacha20_keystream_kat_counter0() {
        // draft-irtf-cfrg-xchacha-03 §A.2.1 — XChaCha20 keystream, counter 0.
        // Locks in the 0^4||nonce[16..24] layout against an external vector.
        let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let iv = hex("404142434445464748494a4b4c4d4e4f5051525354555658");
        let expected_first_64 = hex(
            "1131ce9a2a20ae0d67c8935c7789fa1025c9e5bb720fb96f11354fb97af0bd9a\
             adec0863ba60cac8582c48f86cdfc48edd46a48642c5de62ccf11c7b21bf337d",
        );

        let key_arr: [u8; 32] = key.try_into().unwrap();
        let iv_arr: [u8; 24] = iv.try_into().unwrap();

        let subkey = hchacha20(&key_arr, &iv_arr[0..16].try_into().unwrap());
        let mut nonce12 = [0u8; 12];
        nonce12[4..12].copy_from_slice(&iv_arr[16..24]);
        let mut buf = [0u8; 64];
        chacha20_keystream_raw(&subkey, 0, &nonce12, &mut buf);

        assert_eq!(buf.as_slice(), expected_first_64.as_slice());
    }

    // ── SIMD vs scalar cross-architecture consistency ──

    /// Scalar reference keystream (the definition ChaCha20 must match exactly).
    fn scalar_keystream(key: &[u8; 32], counter: u32, nonce: &[u8; 12], n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        let mut ctr = counter;
        while out.len() < n {
            out.extend_from_slice(&chacha20_block(key, ctr, nonce));
            ctr = ctr.wrapping_add(1);
        }
        out.truncate(n);
        out
    }

    /// The dispatched keystream (SIMD where available) must equal the scalar
    /// reference over **every length `0..=2049`** -- a contiguous sweep, so the
    /// tails that fall between SIMD width (256/512), block size (64) and their
    /// exact multiples are all covered, not sampled -- plus the larger sampled
    /// points 4096, 8191, 8192 and 8193. (Counter 0 throughout: this test is the
    /// length sweep; `test_simd_matches_scalar_counters` below is the counter
    /// sweep, at a subset of these lengths. Together they cover every length in
    /// that contiguous range at one counter and several counters at several
    /// lengths, not the full cross product.) The loop runs to
    /// 2046 (the sampled points carry 2047..=2049) without a gap: `601..=1022` are
    /// covered, which costs about 2 MB of
    /// keystream in total, and this doc says what is actually swept rather than
    /// "every length".
    #[test]
    fn test_simd_matches_scalar_all_lengths() {
        let key = [0x9Bu8; 32];
        let nonce = [0x4Cu8; 12];
        // Lengths covering: SIMD widths (256/512), block size, boundaries.
        let mut lens: Vec<usize> = (0..=2046).collect();
        lens.extend([2047, 2048, 2049, 4096, 8191, 8192, 8193]);
        for &len in &lens {
            let mut got = vec![0u8; len];
            chacha20_keystream_raw(&key, 0, &nonce, &mut got);
            assert_eq!(
                got,
                scalar_keystream(&key, 0, &nonce, len),
                "keystream mismatch at len {len}"
            );
        }
    }

    /// Same, but with non-zero starting counters and counter values that
    /// exercise carry across SIMD lanes.
    #[test]
    fn test_simd_matches_scalar_counters() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        for &ctr in &[
            0u32,
            1,
            7,
            8,
            0xFFFF_FFF8,
            0xFFFF_FFFC,
            0xFFFF_FFFE,
            0x7FFF_FFFF,
        ] {
            for &len in &[0usize, 64, 65, 255, 256, 257, 512, 513, 1024] {
                let mut got = vec![0u8; len];
                chacha20_keystream_raw(&key, ctr, &nonce, &mut got);
                assert_eq!(
                    got,
                    scalar_keystream(&key, ctr, &nonce, len),
                    "keystream mismatch at ctr {ctr:#x} len {len}"
                );
            }
        }
    }

    /// The XOR entry point must match scalar XOR, and `chacha20_keystream` /
    /// `chacha20_keystream_raw` must agree with each other.
    #[test]
    fn test_simd_xor_matches_scalar_and_raw() {
        let key = [0x33u8; 32];
        let nonce = [0x44u8; 12];
        for &len in &[0usize, 1, 63, 64, 65, 255, 256, 257, 1000, 1024] {
            let input: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();

            let mut got = vec![0u8; len];
            chacha20_keystream(&key, 0, &nonce, &input, &mut got);

            let ks = scalar_keystream(&key, 0, &nonce, len);
            let want: Vec<u8> = input.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();
            assert_eq!(got, want, "xor mismatch at len {len}");

            // raw path must equal the keystream used above
            let mut raw = vec![0u8; len];
            chacha20_keystream_raw(&key, 0, &nonce, &mut raw);
            assert_eq!(raw, ks, "raw mismatch at len {len}");
        }
    }

    /// The AVX2 usability decision, as a table.
    ///
    /// The distinction this test exists for is the one no machine in CI can produce: a CPU
    /// with AVX but a maximum basic leaf below 7. On such a CPU `CPUID.(EAX=7,…)` returns
    /// the highest supported leaf's data, and bit 5 of that is not the AVX2 bit -- reading
    /// it would execute AVX2 on a Sandy/Ivy Bridge and take SIGILL. A third-party pass
    /// showed that flipping the production guard to a constant left the whole suite green,
    /// because nothing could exercise the branch; the decision is now a pure function and
    /// the rows below are the device.
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    #[test]
    fn avx2_usability_follows_the_cpuid_rules() {
        const OSXSAVE: u32 = 1 << 27;
        const AVX: u32 = 1 << 28;
        const AVX2_BIT: u32 = 1 << 5;
        // A fully capable machine: OSXSAVE + AVX, XCR0 with XMM and YMM, leaf 7 present
        // with the AVX2 bit.
        let capable = (32, OSXSAVE | AVX, Some(0b110), Some(AVX2_BIT));
        assert!(x86_simd::avx2_from_cpuid(
            capable.0, capable.1, capable.2, capable.3
        ));
        // One CPUID state: (max basic leaf, leaf-1 ECX, XCR0 or `None`, leaf-7 EBX or
        // `None`), plus why it is in the table and what AVX2 usability must follow.
        type Case = (&'static str, (u32, u32, Option<u64>, Option<u32>), bool);
        let cases: &[Case] = &[
            ("capable machine", capable, true),
            // The Sandy/Ivy Bridge case: AVX present, leaf 7 absent. Whatever the high
            // leaf happens to hold, the answer is no -- and `None` is what the caller
            // passes, because it does not query a leaf that does not exist.
            (
                "max leaf 6, AVX set, bit 5 of the high leaf set",
                (6, OSXSAVE | AVX, Some(0b110), None),
                false,
            ),
            (
                "max leaf below 7 even with a leaf-7 word supplied",
                (3, OSXSAVE | AVX, Some(0b110), Some(AVX2_BIT)),
                false,
            ),
            (
                "no OSXSAVE (no XGETBV)",
                (32, AVX, None, Some(AVX2_BIT)),
                false,
            ),
            ("no AVX", (32, OSXSAVE, Some(0b110), Some(AVX2_BIT)), false),
            (
                "XCR0 without YMM state",
                (32, OSXSAVE | AVX, Some(0b010), Some(AVX2_BIT)),
                false,
            ),
            (
                "XCR0 without XMM state",
                (32, OSXSAVE | AVX, Some(0b100), Some(AVX2_BIT)),
                false,
            ),
            (
                "XCR0 unavailable although OSXSAVE is set",
                (32, OSXSAVE | AVX, None, Some(AVX2_BIT)),
                false,
            ),
            (
                "leaf 7 present without the AVX2 bit",
                (32, OSXSAVE | AVX, Some(0b110), Some(0)),
                false,
            ),
            (
                "leaf 7 present with only another bit set",
                (32, OSXSAVE | AVX, Some(0b110), Some(1 << 3)),
                false,
            ),
        ];
        for (why, (max_leaf, ecx, xcr0, ebx), want) in cases {
            assert_eq!(
                x86_simd::avx2_from_cpuid(*max_leaf, *ecx, *xcr0, *ebx),
                *want,
                "{why}: max_leaf={max_leaf} ecx={ecx:#x} xcr0={xcr0:?} leaf7_ebx={ebx:?}"
            );
        }
    }

    /// Explicitly exercise the SSE2 (4-block) and AVX2 (8-block) kernels in
    /// isolation where the target supports them, so a broken backend cannot
    /// hide behind the dispatcher's fallback.
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    #[test]
    fn test_x86_simd_kernels_match_scalar() {
        // Non-uniform key and nonce: with all-equal bytes a swapped key word index or a
        // lane permutation can leave the output unchanged, hiding the bug in this
        // isolated test (the random-key boundary corpus would still catch it).
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let mut nonce = [0u8; 12];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(7);
        }
        for &ctr in &[0u32, 1, 9, 0xFFFF_FFF0] {
            // SSE2: 4 blocks = 256 bytes
            let mut out4 = [0u8; 256];
            // SAFETY: SSE2 is part of the x86_64 baseline.
            unsafe { x86_simd::blocks4(&key, ctr, &nonce, &mut out4) };
            assert_eq!(
                out4.as_slice(),
                scalar_keystream(&key, ctr, &nonce, 256).as_slice(),
                "SSE2 mismatch at ctr {ctr:#x}"
            );

            // AVX2: 8 blocks = 512 bytes (only where supported)
            if x86_simd::has_avx2() {
                let mut out8 = [0u8; 512];
                // SAFETY: guarded by the runtime AVX2 check.
                unsafe { x86_simd::blocks8(&key, ctr, &nonce, &mut out8) };
                assert_eq!(
                    out8.as_slice(),
                    scalar_keystream(&key, ctr, &nonce, 512).as_slice(),
                    "AVX2 mismatch at ctr {ctr:#x}"
                );
            }
        }
    }

    /// Same isolation test for the NEON kernel.
    ///
    /// The module it calls is gated on `target_feature = "neon"` as well as the
    /// architecture: aarch64 without NEON (for example
    /// `aarch64-unknown-none-softfloat`, or `-C target-feature=-neon`) falls back
    /// to the scalar path, and this test must compile out with the module.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(kani)))]
    #[test]
    fn test_aarch64_neon_kernel_matches_scalar() {
        // Non-uniform, for the same reason as the x86 test above.
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(41).wrapping_add(3);
        }
        let mut nonce = [0u8; 12];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(5);
        }
        for &ctr in &[0u32, 1, 9, 0xFFFF_FFF0] {
            let mut out4 = [0u8; 256];
            // SAFETY: NEON is part of the ARMv8-A baseline.
            unsafe { aarch64_simd::blocks4(&key, ctr, &nonce, &mut out4) };
            assert_eq!(
                out4.as_slice(),
                scalar_keystream(&key, ctr, &nonce, 256).as_slice(),
                "NEON mismatch at ctr {ctr:#x}"
            );
        }
    }

    /// End-to-end: a full AEAD message long enough to use the widest SIMD path
    /// must decrypt correctly **and** match a scalar-only recomputation.
    ///
    /// The round trip alone cannot see a wrong SIMD kernel: encrypt and decrypt use
    /// the same dispatcher, so a kernel that is wrong in the same way on both sides
    /// still round-trips. The ciphertext is therefore recomputed here from
    /// `chacha20_block` (scalar, and anchored by the KATs) after re-deriving the
    /// per-message key and nonce with the crate's own derivation.
    #[test]
    fn test_aead_large_simd_path_roundtrip() {
        let key = [0x12u8; 32];
        let nonce = [0x34u8; 24];
        let aad = b"simd aad";
        for &size in &[512usize, 1024, 4096, 8192, 16384, 65536] {
            let pt: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
            let (ct, tag) = encrypt(&key, &nonce, aad, &pt).unwrap();
            assert_eq!(ct.len(), size);

            // Re-derive and recompute with the scalar block function only.
            let mut k_in = [0u8; 32];
            let mut k_out = [0u8; 32];
            let mut enc_seed = [0u8; 32];
            derive_material(&key, &nonce, &mut k_in, &mut k_out, &mut enc_seed);
            assert_eq!(derive_tag(&k_in, &k_out, &nonce, aad, &pt), tag);
            let mut enc_key = [0u8; 32];
            let mut enc_nonce = [0u8; 12];
            derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);
            let ks = scalar_keystream(&enc_key, 0, &enc_nonce, size);
            let want: Vec<u8> = pt.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();
            assert_eq!(
                ct, want,
                "the dispatched keystream diverges from the scalar reference at size {size}"
            );

            let back = decrypt(&key, &nonce, aad, &ct, &tag).unwrap();
            assert_eq!(back, pt, "roundtrip mismatch at size {size}");
        }
    }

    /// Every accelerated path must agree with the scalar reference **and with
    /// each other**, byte for byte, on a corpus that crosses every boundary.
    ///
    /// The corpus covers lengths around the ChaCha20 block (64), the SSE2/NEON
    /// width (256), the AVX2 width (512) and BLAKE3's chunk boundary (1024), up to
    /// 4097, times four AAD lengths, through both the allocating and the in-place
    /// API, and folds every ciphertext and tag byte into one FNV-1a value.
    ///
    /// The expected digest below is not a KAT for one implementation: it is the
    /// value produced *identically* by every backend with a committed runner:
    ///
    /// * x86_64 with AVX2 (native, so the AVX2 and SSE2 loops and the scalar tail),
    /// * aarch64 under `qemu-aarch64` (NEON),
    /// * i686 under `qemu-i386` (no SIMD backend at all, pure scalar),
    /// * powerpc64 under `qemu-ppc64` and riscv64 under `qemu-riscv64` — both scalar,
    ///   and the first of them big-endian in compiled code rather than interpreted,
    /// * s390x, big-endian, interpreted by Miri (`verify.sh --miri` runs this test
    ///   under that target; it is the run that makes the big-endian claim backed
    ///   by a committed entry point rather than by prose).
    ///
    /// A no-AVX2 x86_64 host was part of the original measurement (SSE2 only) but
    /// has no committed runner here, so it is not counted as a reproducible entry
    /// point; the SSE2 loop is covered by `test_x86_simd_kernels_match_scalar`
    /// wherever the host can execute it. `qemu-x86_64 -cpu Nehalem` is not listed
    /// because no script or CI job in this repository runs it.
    ///
    /// CI runs this test under qemu on aarch64, i686, powerpc64 and riscv64, so a
    /// change that makes one backend disagree with the others fails there rather
    /// than on a user's machine.
    #[test]
    fn test_all_accelerated_paths_agree_on_a_boundary_corpus() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.0 = x;
                x.wrapping_mul(0x2545_F491_4F6C_DD1D)
            }
            fn byte(&mut self) -> u8 {
                (self.next() >> 33) as u8
            }
        }
        fn fold(digest: &mut u64, bytes: &[u8]) {
            for &b in bytes {
                *digest ^= b as u64;
                *digest = digest.wrapping_mul(0x0000_0100_0000_01B3);
            }
        }

        let lens: [usize; 30] = [
            0, 1, 2, 63, 64, 65, 127, 128, 129, 255, 256, 257, 383, 384, 511, 512, 513, 640, 767,
            768, 1023, 1024, 1025, 1535, 2047, 2048, 2049, 4095, 4096, 4097,
        ];
        let aad_lens: [usize; 4] = [0, 1, 64, 255];

        let mut rng = Rng(0x1234_5678_9ABC_DEF0);
        let mut digest = 0xcbf2_9ce4_8422_2325u64;
        let mut total = 0usize;
        let mut cases = 0usize;

        for &len in &lens {
            for &alen in &aad_lens {
                let mut key = [0u8; 32];
                let mut nonce = [0u8; NONCE_LEN];
                for b in key.iter_mut() {
                    *b = rng.byte();
                }
                for b in nonce.iter_mut() {
                    *b = rng.byte();
                }
                let pt: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
                let aad: Vec<u8> = (0..alen).map(|_| rng.byte()).collect();

                let (ct, tag) = encrypt(&key, &nonce, &aad, &pt).unwrap();

                // The in-place API must produce exactly the same bytes.
                let mut buf = pt.clone();
                let tag2 = encrypt_in_place_detached(&key, &nonce, &aad, &mut buf).unwrap();
                assert_eq!(buf, ct, "in-place differs from allocating at len {len}");
                assert_eq!(tag2, tag, "in-place tag differs at len {len}");

                let back = decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
                assert_eq!(back.as_slice(), pt, "roundtrip at len {len}");

                fold(&mut digest, &ct);
                fold(&mut digest, &tag);
                total += ct.len() + TAG_LEN;
                cases += 1;
            }
        }

        assert_eq!(cases, 120);
        assert_eq!(total, 123_256);
        assert_eq!(
            digest, 0x1837_384f_9dc3_c962,
            "the accelerated paths disagree with the scalar reference \
             (digest {digest:#018x} over {cases} cases, {total} bytes)"
        );
    }

    // ── Zeroization, round trip and byte-flip checks (XChaCha20, 24-byte nonce) ──
    //
    // The property-based tests proper live in `tests/security.rs` (proptest); these
    // are deterministic regression checks; nothing here uses a generator.
    /// Zeroization must clear *every* byte, including the leading bytes of a
    /// buffer that is not `usize`-aligned.
    ///
    /// Regression guard: the chunked loop must start at byte 0, not at the first
    /// aligned byte; otherwise a buffer that is not 8-byte aligned keeps its first
    /// `8 - (addr % 8)` bytes intact — silently leaving secret material un-wiped.
    #[test]
    fn test_zeroize_covers_unaligned_prefix() {
        // Slice form, every possible misalignment.
        for off in 0..8usize {
            let mut backing = [0xAAu8; 64];
            let end = off + 24;
            {
                let s = &mut backing[off..end];
                crate::zeroize_slice(s);
            }
            assert!(
                backing[off..end].iter().all(|&b| b == 0),
                "zeroize_slice left bytes at offset {off}: {:?}",
                &backing[off..end]
            );
        }

        // Array form, every possible misalignment.
        for off in 0..8usize {
            let mut backing = [0xAAu8; 64];
            {
                // SAFETY: `off + 16 <= 64`, and `[u8; 16]` has alignment 1, so
                // any offset within the array is a valid `[u8; 16]` pointer.
                let p = unsafe { backing.as_mut_ptr().add(off) as *mut [u8; 16] };
                // SAFETY: as above; `p` came from a live `&mut` to `backing` and
                // 16 initialised bytes from it, so the reference is valid and
                // uniquely borrowed for the rest of this block.
                let arr: &mut [u8; 16] = unsafe { &mut *p };
                crate::zeroize_array(arr);
            }
            assert!(
                backing[off..off + 16].iter().all(|&b| b == 0),
                "zeroize_array left bytes at offset {off}"
            );
        }

        // Sizes that exercise the trailing-byte path.
        for len in 0..24usize {
            let mut buf = vec![0xFFu8; len];
            crate::zeroize_slice(&mut buf);
            assert!(buf.iter().all(|&b| b == 0), "len {len} not fully wiped");
        }
    }

    #[test]
    fn test_different_nonce() {
        let key1 = [0u8; 32];
        let nonce1 = [0u8; 24];
        let nonce2 = [1u8; 24]; // different nonce
        let plaintext = b"Hello, XChaCha20!";
        let aad = b"";

        let (ct1, tag1) = encrypt(&key1, &nonce1, aad, plaintext).unwrap();
        let (ct2, tag2) = encrypt(&key1, &nonce2, aad, plaintext).unwrap();

        // Different nonces must produce different tags; the ciphertext inequality is
        // the same expectation one step further out. Neither is a pinned vector: both
        // operands come from the implementation under test, and equal-length
        // ciphertexts could coincide even under distinct tags.
        assert_ne!(tag1, tag2);
        assert_ne!(ct1, ct2);
    }

    #[test]
    fn test_decrypt_reports_authentication_failure() {
        let key = [0x42u8; 32];
        let nonce = [0u8; 24];
        let plaintext = b"Secret message";
        let aad = b"";
        let wrong_key = [0x43u8; 32];

        let (ct, tag) = encrypt(&key, &nonce, aad, plaintext).unwrap();

        // A wrong key must fail with the *specific* authentication error, not
        // some other variant -- and must not return `Ok`.
        //
        // Note what this test can and cannot see.  The allocating `decrypt`
        // wipes its internal buffer before returning `Err`, but that buffer is
        // private and already freed by the time the caller has the error, so no
        // assertion here can observe the wiping itself.  The wiping *is* checked
        // behaviourally by `tests/plaintext_wipe.rs::decrypt_failure_wipes_internal_plaintext`
        // (a global allocator inspects the block at `dealloc`), and the caller-owned
        // in-place buffer is checked by `test_detached_rejects_tampering_and_wipes`.
        // This test covers the other half: that the failure is reported correctly and
        // carries no data.
        assert_eq!(
            decrypt(&wrong_key, &nonce, aad, &ct, &tag).unwrap_err(),
            Error::AuthenticationFailed
        );

        // A tampered tag and a tampered ciphertext must fail the same way.
        let mut bad_tag = tag;
        bad_tag[31] ^= 1;
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct, &bad_tag).unwrap_err(),
            Error::AuthenticationFailed
        );

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        assert_eq!(
            decrypt(&key, &nonce, aad, &bad_ct, &tag).unwrap_err(),
            Error::AuthenticationFailed
        );

        // The genuine input still round-trips, so the failures above are the
        // tampering and not a broken test harness.
        assert_eq!(decrypt(&key, &nonce, aad, &ct, &tag).unwrap(), plaintext);
    }

    /// Ciphertexts must not be transplantable between messages that share a
    /// `(key, nonce)`.
    ///
    /// This is the property "nonce-misuse resistant" actually names, and the one a
    /// test can check: SIV derives the per-message key from the tag, so a ciphertext
    /// authenticates only under the tag that was computed for it. Two *nonces*
    /// giving two tags is nonce sensitivity, which every correct AEAD has and which
    /// says nothing about what happens when a nonce is reused.
    #[test]
    fn test_message_swap_under_a_reused_nonce_is_rejected() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];
        let aad = b"same aad";

        let (ct_a, tag_a) = encrypt(&key, &nonce, aad, b"first message!").unwrap();
        let (ct_b, tag_b) = encrypt(&key, &nonce, aad, b"second message").unwrap();
        assert_eq!(
            ct_a.len(),
            ct_b.len(),
            "the messages must have equal length so this test exercises content binding, \
             not the length field"
        );
        assert_ne!(tag_a, tag_b, "different messages must give different tags");

        // The transplant an attacker with a reused nonce would attempt: one
        // message's ciphertext under the other's tag (and the reverse).
        for (label, ct, tag) in [
            ("A's ciphertext under B's tag", &ct_a, &tag_b),
            ("B's ciphertext under A's tag", &ct_b, &tag_a),
        ] {
            assert_eq!(
                decrypt(&key, &nonce, aad, ct, tag).unwrap_err(),
                Error::AuthenticationFailed,
                "{label} must not authenticate"
            );
        }

        // The genuine pairs still round-trip, so the rejections above are the
        // transplant and not a broken harness.
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct_a, &tag_a).unwrap(),
            b"first message!"
        );
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct_b, &tag_b).unwrap(),
            b"second message"
        );
    }

    /// The tag must change when *only* the key changes.
    ///
    /// Key commitment itself is a security argument about *target* bounds — `≈ 2^-256`
    /// per candidate key against a given ciphertext (the 256-bit `subkey` preimage:
    /// `≈ 1` second key over the key space, key-search level), not about the tag's
    /// width; the tag's *collision* bound is a separate `2^128` (see `TAG_LEN` and
    /// the README's "Security level") — and cannot be established by sampling. What
    /// is testable is that the tag is not indifferent to the key, and the mechanism
    /// it rests on -- the key reaching the tag through *both* derived tag keys, with
    /// no hash message containing it -- is what `test_tag_binds_both_derived_keys`
    /// checks.
    #[test]
    fn test_tag_changes_when_only_the_key_changes() {
        let key1 = [0u8; 32];
        let key2 = [1u8; 32];
        let nonce = [0u8; 24];
        let plaintext = b"Key commitment test";
        let aad = b"";

        let (ct1, tag1) = encrypt(&key1, &nonce, aad, plaintext).unwrap();
        let (ct2, tag2) = encrypt(&key2, &nonce, aad, plaintext).unwrap();

        assert_ne!(tag1, tag2, "the tag must depend on the key");
        // And a tag from one key must not authenticate under the other, in either
        // direction -- the consequence a caller would notice if the key were not
        // bound in.
        assert_eq!(
            decrypt(&key2, &nonce, aad, &ct1, &tag1).unwrap_err(),
            Error::AuthenticationFailed
        );
        assert_eq!(
            decrypt(&key1, &nonce, aad, &ct2, &tag2).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    #[test]
    fn test_empty_inputs() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];

        // Empty AAD, empty plaintext
        let (ct, tag) = encrypt(&key, &nonce, b"", b"").unwrap();
        let pt = decrypt(&key, &nonce, b"", &ct, &tag).unwrap();
        assert_eq!(pt, b"");

        // Non-empty AAD, empty plaintext
        let (ct2, tag2) = encrypt(&key, &nonce, b"aad", b"").unwrap();
        let pt2 = decrypt(&key, &nonce, b"aad", &ct2, &tag2).unwrap();
        assert_eq!(pt2, b"");

        // Empty AAD, non-empty plaintext
        let (ct3, tag3) = encrypt(&key, &nonce, b"", b"pt").unwrap();
        let pt3 = decrypt(&key, &nonce, b"", &ct3, &tag3).unwrap();
        assert_eq!(pt3, b"pt");
    }

    #[test]
    fn test_tag_length() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];
        let (_, tag) = encrypt(&key, &nonce, b"", b"").unwrap();
        // `tag.len()` is fixed by the returned type (`[u8; TAG_LEN]`), so comparing it
        // against `TAG_LEN` is a tautology the compiler enforces regardless of this test;
        // the assertion that can fail is on the constant itself. What is checked at run
        // time is that the tag is derived rather than a constant block of bytes -- the
        // width argument below is only worth anything over a real tag.
        assert!(
            tag.iter().any(|&b| b != 0),
            "the public API returned an all-zero tag, so nothing was derived"
        );
        // 65 bytes = 520 bits. The *target* form of commitment (a second key that opens
        // a *given* ciphertext) is not set by this number: a candidate key succeeds by
        // reproducing the 256-bit subkey, at ~2^-256 per candidate, so the whole 2^256
        // key space expects ~1 second key. What the width keeps is that its own route --
        // a candidate whose subkey misses yet whose tag still lands on the published tag
        // (2^-|T| per candidate) -- is never the cheapest one. "The birthday bound
        // caps commitment at 2^(n/2) bits" is not the right model --
        // commitment is not a birthday problem, and the tag's birthday is 2^128 over
        // its 256-bit chaining value regardless of width. See `SECURITY-ANALYSIS.md`
        // §4.5 and the README's "Security level".
        assert_eq!(TAG_LEN, 65);
    }

    #[test]
    fn test_tampered_aad() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];
        let plaintext = b"Secret message";
        let aad = b"original";

        let (ct, tag) = encrypt(&key, &nonce, aad, plaintext).unwrap();
        // Tampered AAD must fail with the authentication error specifically: for
        // this input the length variants are unreachable, so `is_err()` alone
        // would pass on a semantics change that still returned an error.
        assert_eq!(
            decrypt(&key, &nonce, b"tampered", &ct, &tag).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    #[test]
    fn test_tampered_ct() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];
        let plaintext = b"Secret message";
        let aad = b"";

        let (mut ct, tag) = encrypt(&key, &nonce, aad, plaintext).unwrap();
        ct[0] ^= 0xFF;
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct, &tag).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    #[test]
    fn test_roundtrip_various_sizes() {
        let key = [0xABu8; 32];
        let nonce = [0xCDu8; 24];
        let aad = b"roundtrip test";

        for size in [0, 1, 16, 17, 64, 65, 128, 255, 1024] {
            let plaintext = vec![0xEFu8; size];
            let (ct, tag) = encrypt(&key, &nonce, aad, &plaintext).unwrap();
            let pt = decrypt(&key, &nonce, aad, &ct, &tag).unwrap();
            assert_eq!(pt, plaintext, "roundtrip failed for size {}", size);
        }
    }

    #[test]
    fn test_wrong_tag() {
        let key = [
            0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
            0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        ];
        let nonce = [0u8; 24];
        let plaintext = b"Secret message";
        let aad = b"";

        let (ct, tag) = encrypt(&key, &nonce, aad, plaintext).unwrap();
        let mut wrong_tag = tag;
        wrong_tag[0] ^= 0xFF;
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct, &wrong_tag).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    /// With an empty message the recomputed tag is fixed, so a tag-only tamper is not
    /// masked by a changed keystream. Every one of the 65 bytes must be compared: a
    /// verification that only checks the first 32 passes every non-empty-message test,
    /// because an upper-byte change also changes `derive_enc` and therefore the recovered
    /// plaintext.
    #[test]
    fn test_empty_message_rejects_every_tag_byte_tamper() {
        let key = [0x42u8; KEY_LEN];
        let nonce = [0x55u8; NONCE_LEN];
        let (ct, tag) = encrypt(&key, &nonce, b"", b"").unwrap();
        assert!(ct.is_empty());
        for pos in 0..TAG_LEN {
            for bit in 0..8 {
                let mut bad = tag;
                bad[pos] ^= 1u8 << bit;
                assert_eq!(
                    decrypt(&key, &nonce, b"", &ct, &bad).unwrap_err(),
                    Error::AuthenticationFailed,
                    "decrypt accepted a tag differing at byte {pos} bit {bit} on an empty message"
                );
                let mut empty: [u8; 0] = [];
                assert_eq!(
                    decrypt_in_place_detached(&key, &nonce, b"", &mut empty, &bad).unwrap_err(),
                    Error::AuthenticationFailed,
                    "in-place decrypt accepted a tag differing at byte {pos} bit {bit} on an empty message"
                );
            }
        }
    }

    #[test]
    fn test_api_constants() {
        assert_eq!(NONCE_LEN, 24);
        assert_eq!(KEY_LEN, 32);
        assert_eq!(TAG_LEN, 65);
    }

    /// Both comparison shapes must detect every one of the 520 tag bits.
    ///
    /// The end-to-end tamper tests in this module exercise `second_gate_comparison` only
    /// through a tag that the first `subtle` comparison already rejects, so a gate-2
    /// implementation that returned a constant `true` — or ignored the high bit of each
    /// byte — would stay green. These calls go to the helpers directly, one bit at a
    /// time, so a constant fold or a shortened loop is observable.
    #[cfg(feature = "hardened")]
    #[test]
    fn both_gate_shapes_detect_every_tag_bit() {
        let a = [0x5Au8; TAG_LEN];
        assert!(
            bool::from(second_gate_comparison(&a, &a)),
            "equal tags must pass both gates"
        );
        assert!(
            bool::from(ct_eq_independent(&a, &a)),
            "the independent fold must accept equal tags"
        );
        for pos in 0..TAG_LEN {
            for bit in 0..8 {
                let mut b = a;
                b[pos] ^= 1u8 << bit;
                assert!(
                    !bool::from(second_gate_comparison(&a, &b)),
                    "the combined gate accepted a tag differing at byte {pos} bit {bit}"
                );
                assert!(
                    !bool::from(ct_eq_independent(&a, &b)),
                    "the independent fold accepted a tag differing at byte {pos} bit {bit}"
                );
            }
        }
    }

    /// On a target without the Linux/aarch64 lock primitives, `LockedKey::new` must
    /// fail with the documented `ENOSYS` before it allocates a page.
    #[cfg(all(
        feature = "locked",
        not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_pointer_width = "64"
        ))
    ))]
    #[test]
    fn unsupported_locked_key_reports_enosys() {
        assert_eq!(
            crate::locked::LockedKey::new(&[0x5Au8; KEY_LEN]).unwrap_err(),
            -38,
            "an unsupported target must report ENOSYS, not an allocation failure"
        );
    }

    // ── Detached API ──

    #[test]
    fn test_detached_matches_attached() {
        // The detached (in-place) form must produce byte-identical results to
        // the allocating form, across block boundaries.
        let key = [0x7Au8; 32];
        let nonce = [0x3Cu8; 24];
        let aad = b"detached aad";
        for size in [0usize, 1, 16, 17, 64, 65, 200, 4096, 4097] {
            let pt = vec![0x5Eu8; size];

            let (ct_ref, tag_ref) = encrypt(&key, &nonce, aad, &pt).unwrap();

            let mut buf = pt.clone();
            let tag = encrypt_in_place_detached(&key, &nonce, aad, &mut buf).unwrap();
            assert_eq!(buf, ct_ref, "detached ct mismatch at size {size}");
            assert_eq!(tag, tag_ref, "detached tag mismatch at size {size}");

            // Round-trip through the in-place decryptor.
            decrypt_in_place_detached(&key, &nonce, aad, &mut buf, &tag).unwrap();
            assert_eq!(buf, pt, "detached roundtrip mismatch at size {size}");

            // Cross-check: detached-encrypt → attached-decrypt.
            let back = decrypt(&key, &nonce, aad, &ct_ref, &tag_ref).unwrap();
            assert_eq!(back, pt);
        }
    }

    #[test]
    fn test_detached_rejects_tampering_and_wipes() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let pt = b"detached secret".to_vec();

        let mut buf = pt.clone();
        let tag = encrypt_in_place_detached(&key, &nonce, b"", &mut buf).unwrap();

        // Wrong tag → error, and the buffer must be wiped (not left as plaintext).
        let mut bad_tag = tag;
        bad_tag[0] ^= 0xFF;
        let mut buf2 = buf.clone();
        assert_eq!(
            decrypt_in_place_detached(&key, &nonce, b"", &mut buf2, &bad_tag),
            Err(Error::AuthenticationFailed)
        );
        assert!(
            buf2.iter().all(|&b| b == 0),
            "buffer must be zeroized on failure"
        );

        // Correct tag → plaintext recovered.
        decrypt_in_place_detached(&key, &nonce, b"", &mut buf, &tag).unwrap();
        assert_eq!(buf, pt);
    }

    #[test]
    fn test_detached_empty_and_error_types() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];

        // Empty buffer works.
        let mut empty: Vec<u8> = Vec::new();
        let tag = encrypt_in_place_detached(&key, &nonce, b"", &mut empty).unwrap();
        decrypt_in_place_detached(&key, &nonce, b"", &mut empty, &tag).unwrap();
        assert!(empty.is_empty());

        // Error variants are distinct and comparable.
        assert_ne!(Error::MessageTooLong, Error::AadTooLong);
        assert_ne!(Error::AuthenticationFailed, Error::AadTooLong);
        // Display is implemented.
        let _ = alloc::format!("{}", Error::AuthenticationFailed);
    }

    // ── Plaintext wrapper ──

    /// `Debug` must render the documented redacted form, not merely a rendering that
    /// happens to avoid one substring.
    ///
    /// The first version asserted only `!rendered.contains("TOP-SECRET")` and
    /// `rendered.contains("len")`, which a `Debug` that dumped the bytes as hex, decimal
    /// or base64 passes — measured by mutation: a hex-printing `Debug` left this test
    /// green. The form the type's own docs promise (`Plaintext { len: N, .. }`) is pinned
    /// exactly instead, the way `test_key_zeroizes_on_drop_and_hides_itself` pins
    /// `Key`'s.
    #[test]
    fn test_plaintext_debug_does_not_leak() {
        let key = [0x01u8; 32];
        let nonce = [0x02u8; 24];
        let secret = b"TOP-SECRET-VALUE".to_vec();
        let (ct, tag) = encrypt(&key, &nonce, b"", &secret).unwrap();
        let pt = decrypt(&key, &nonce, b"", &ct, &tag).unwrap();

        let rendered = alloc::format!("{:?}", pt);
        assert_eq!(
            rendered,
            alloc::format!("Plaintext {{ len: {}, .. }}", secret.len()),
            "`Debug` must print the length only; any other rendering can carry the \
             plaintext (hex, decimal and base64 all pass a substring search)"
        );

        // Deref / as_slice / len behave as expected.
        assert_eq!(pt.len(), secret.len());
        assert_eq!(pt.as_slice(), secret.as_slice());
        assert_eq!(&*pt, secret.as_slice());
        assert_eq!(pt, secret);
    }

    /// The runtime-refusal path: a *failure* unless `XSIV_ALLOW_UNLOCKED=1` records
    /// that this host knowingly runs unlocked (the convention `tests/locked.rs` and
    /// `tests/ultra.rs` use). Returning quietly here made "the lock was verified" and
    /// "the kernel refused to lock, so nothing ran" both read as `ok`.
    #[cfg(feature = "locked")]
    fn refuse_skip(e: isize) {
        // Only an affirmative value allows the skip, the rule `tests/locked.rs`'s and
        // `tests/ultra.rs`'s `allow_unlocked()` apply. `is_ok()` made
        // `XSIV_ALLOW_UNLOCKED=0` -- the value a caller writes to *refuse* the skip --
        // behave like `=1`, so the one setting that asks for the failure was the one
        // setting that could not produce it (found by the third-party report on
        // `92c85ad`). An unrecognised value is not affirmative either: it fails here
        // rather than being read as consent.
        let allowed = matches!(
            std::env::var("XSIV_ALLOW_UNLOCKED").as_deref(),
            Ok(v)
                if v.eq_ignore_ascii_case("1")
                    || v.eq_ignore_ascii_case("true")
                    || v.eq_ignore_ascii_case("yes")
        );
        assert!(
            allowed,
            "the kernel refused to lock memory ({e:?}), so this test would verify nothing. \
             Raise RLIMIT_MEMLOCK or grant CAP_IPC_LOCK, or set XSIV_ALLOW_UNLOCKED=1 to \
             record that this host knowingly runs unlocked."
        );
        std::eprintln!(
            "SKIPPED [a_refused_lock_is_reported_and_returns_the_allowance]: memory locking \
             refused ({e:?}) and XSIV_ALLOW_UNLOCKED is set to an affirmative value. This is \
             NOT a pass."
        );
    }

    /// A corrupted locked page must be *noticed*, at the first use after the corruption.
    ///
    /// The alternative is the failure this check exists to remove: a flipped bit in the key
    /// makes every derived tag differ, which surfaces as "authentication failed" — a message
    /// about the ciphertext for a fault in the key — and, on the encrypt side, as ciphertexts
    /// the peer silently rejects. The check turns it into a fail-stop with a message that
    /// names the actual condition.
    ///
    /// Four cases, because the boundary is the point — and the count is written here because an
    /// auditor caught this doc promising three while the body implemented two, with a sentence
    /// describing a write that did not exist:
    ///
    /// * **(a)** a flip **in the key** must panic;
    /// * **(b)** a flip **in the tag** must panic;
    /// * **(c)** a flip in the **unused remainder** of the page must *not* panic — nothing reads
    ///   that region, so treating it as corruption would be a false alarm (this is the case that
    ///   was missing, and case (c) was verified non-vacuous by making `check_integrity` hash the
    ///   whole page: the test then fails);
    /// * **(d)** an intact key reads back unchanged.
    #[cfg(feature = "locked")]
    #[test]
    fn a_corrupted_locked_page_is_detected_on_use() {
        if !crate::locked::SUPPORTED {
            // A compile-time property of the target (the locking syscalls are Linux
            // only), so a skip; the *runtime* refusals below are failures unless the
            // host says otherwise, matching tests/locked.rs and tests/ultra.rs.
            std::eprintln!("SKIPPED: memory locking is unsupported on this target/architecture");
            return;
        }
        let key = [0x5Au8; KEY_LEN];

        // (a) a flip in the key itself, at every key byte. A single fixed offset is not
        // enough: narrowing `integrity_tag` to `key[..8]` leaves a byte-7 flip passing
        // while bytes 8..31 are not covered.
        for off in 0..KEY_LEN {
            match crate::locked::LockedKey::new(&key) {
                Ok(mut k) => {
                    k.flip_byte_for_test(off);
                    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = k.as_bytes();
                    }))
                    .is_err();
                    assert!(
                        panicked,
                        "a flipped key byte at offset {off} was accepted by `as_bytes`"
                    );
                }
                Err(e) => {
                    refuse_skip(e);
                    return;
                }
            }
        }

        // (b) a flip in the integrity tag.
        match crate::locked::LockedKey::new(&key) {
            Ok(mut k) => {
                k.flip_byte_for_test(KEY_LEN + crate::locked::KEY_TAG_LEN - 1);
                let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = k.as_bytes();
                }))
                .is_err();
                assert!(
                    panicked,
                    "a flipped integrity tag was accepted by `as_bytes`"
                );
            }
            Err(e) => {
                refuse_skip(e);
                return;
            }
        }

        // (c) the other half of the boundary: a flip in the *unused remainder* of the page must
        // **not** be reported. Nothing reads that region — the key and the tag are the first
        // 40 bytes and the check reads only those — so treating a flip there as corruption
        // would be a false alarm on a page this crate is deliberately not checksumming in full.
        // This case was promised by the doc comment above and not implemented until an auditor
        // pointed at the gap (the hook's own assert also refused offsets ≥ 40, contradicting
        // its documentation).
        match crate::locked::LockedKey::new(&key) {
            Ok(mut k) => {
                let page = crate::locked::page_size_pub().expect("the host must expose AT_PAGESZ");
                // The first byte after the tag is the boundary the key/tag check must
                // stop at; a check that hashed the whole page would reject both this and
                // the far-page flip. The old test only flipped `page - 1`.
                for off in [KEY_LEN + crate::locked::KEY_TAG_LEN, page - 1] {
                    k.flip_byte_for_test(off);
                    assert_eq!(
                        k.as_bytes(),
                        &key,
                        "a flip at page offset {off}, outside the key and tag region, was \
                         reported as corruption; the check must cover exactly the bytes it \
                         verifies"
                    );
                }
            }
            Err(e) => {
                refuse_skip(e);
                return;
            }
        }

        // (d) an intact key still works. Failure to create one here is an environment
        // refusal like the cases above, not a silent skip: the three cases succeeded, so
        // a refusal now would mean the host's state changed mid-test.
        match crate::locked::LockedKey::new(&key) {
            Ok(k) => assert_eq!(k.as_bytes(), &key, "an intact key must read back unchanged"),
            Err(e) => refuse_skip(e),
        }
    }

    /// Keys compare in constant time, through the impl rather than through `Deref`.
    ///
    /// There is no `==` fallback to guard against: without the impl, `key_a == key_b`
    /// does not compile, and the short-circuiting array comparison is what a caller gets
    /// only by writing `*key_a == *key_b` or comparing `as_bytes()` — the trap an audit
    /// reached for, and the same one `Plaintext`'s `PartialEq` impls exist to close.
    /// This pins the impls' *presence* (removing one makes the calls below fail to
    /// compile) and their semantics.
    // `a == &b` is deliberate: the by-reference spelling is part of what the impls
    // provide, and clippy's `op_ref` would rewrite it to the owned form and drop that
    // coverage. (Same allow, same reason, as `test_plaintext_eq_semantics` below.)
    #[allow(clippy::op_ref)]
    #[test]
    fn test_key_eq_semantics() {
        let a = Key::from_bytes([0x5Au8; 32]);
        let b = Key::from_bytes([0x5Au8; 32]);
        let mut c_bytes = [0x5Au8; 32];
        c_bytes[31] ^= 1; // differs in the last byte
        let c = Key::from_bytes(c_bytes);

        assert!(a == b, "equal keys must compare equal");
        assert!(a == &b, "the by-reference spelling must work too");
        assert!(a != c, "keys differing in the last byte must differ");
        assert!(!(a == c));

        // A comparison that only checks one end (or only a prefix) passes the assertions
        // above. Probe the other end and the middle as well.
        for offset in [0usize, KEY_LEN / 2] {
            let mut bytes = [0x5Au8; KEY_LEN];
            bytes[offset] ^= 1;
            let other = Key::from_bytes(bytes);
            assert!(
                a != other,
                "keys differing at byte {offset} must differ; a first/last-only comparison \
                 would pass this test otherwise"
            );
        }

        // The impl, not `Deref`: named explicitly so that removing it fails to compile
        // right here — pinning the constant-time comparison, not an array fallback.
        assert!(PartialEq::eq(&a, &b));
        assert!(!PartialEq::eq(&a, &c));
    }

    /// The same, for `locked`: comparison goes through `as_bytes`, so it is constant-time
    /// and a corrupted page still fails stop (rather than being compared as bytes).
    #[allow(clippy::op_ref)] // as above: `a == &b` is under test
    #[cfg(feature = "locked")]
    #[test]
    fn test_locked_key_eq_semantics() {
        // As in `a_corrupted_locked_page_is_detected_on_use`: on a target where the locking
        // syscalls are not wired (`SUPPORTED == false`, e.g. i686 under qemu) `LockedKey::new`
        // returns ENOSYS, and that is a documented platform limit, not a failure — while a
        // *runtime* refusal on a supported target stays a failure unless the host says
        // otherwise. (The first version of this test called `refuse_skip` for both cases and
        // turned the i686 and powerpc64 qemu jobs red.)
        if !crate::locked::SUPPORTED {
            std::eprintln!("SKIPPED: memory locking is unsupported on this target/architecture");
            return;
        }
        let key = [0x5Au8; 32];
        let a = match crate::locked::LockedKey::new(&key) {
            Ok(k) => k,
            Err(e) => {
                refuse_skip(e);
                return;
            }
        };
        let b = match crate::locked::LockedKey::new(&key) {
            Ok(k) => k,
            Err(e) => {
                refuse_skip(e);
                return;
            }
        };
        let mut other = [0x5Au8; 32];
        other[0] ^= 1;
        let c = match crate::locked::LockedKey::new(&other) {
            Ok(k) => k,
            Err(e) => {
                refuse_skip(e);
                return;
            }
        };
        // The opposite end and the middle, so a comparison that only checks byte 0 (the
        // original test's only differing byte) cannot pass.
        let mut other_last = [0x5Au8; 32];
        other_last[31] ^= 1;
        let d = match crate::locked::LockedKey::new(&other_last) {
            Ok(k) => k,
            Err(e) => {
                refuse_skip(e);
                return;
            }
        };
        let mut other_mid = [0x5Au8; 32];
        other_mid[16] ^= 1;
        let e = match crate::locked::LockedKey::new(&other_mid) {
            Ok(k) => k,
            Err(e) => {
                refuse_skip(e);
                return;
            }
        };
        assert!(
            a == b,
            "two locked keys with the same bytes must compare equal"
        );
        assert!(a == &b, "the by-reference spelling must work too");
        assert!(a != c, "locked keys with different bytes must differ");
        assert!(
            a != d && a != e,
            "a locked-key comparison that only checks one end must not pass"
        );
        assert!(PartialEq::eq(&a, &b) && !PartialEq::eq(&a, &c) && !PartialEq::eq(&a, &d));
    }

    /// `Plaintext` equality must be constant-time but still *correct*:
    /// equal, differing-in-last-byte, differing-in-first-byte and
    /// different-length must all behave as expected.
    // A `PartialEq<&Plaintext>` impl exists for the same reason the `&[u8]` ones do, and
    // the `&same` assertion below is what exercises it; clippy's `op_ref` would rewrite it
    // to the owned form and drop the coverage.
    #[allow(clippy::op_ref)]
    #[test]
    fn test_plaintext_eq_semantics() {
        let key = [0x01u8; 32];
        let nonce = [0x02u8; 24];
        let secret = b"TOP-SECRET-VALUE".to_vec();
        let (ct, tag) = encrypt(&key, &nonce, b"", &secret).unwrap();
        let pt = decrypt(&key, &nonce, b"", &ct, &tag).unwrap();

        // Equal, via every supported comparison type.
        assert!(pt == secret);
        assert!(pt == secret.as_slice());
        assert!(pt == b"TOP-SECRET-VALUE");

        // Differing in the last byte.
        let mut last = secret.clone();
        *last.last_mut().unwrap() ^= 1;
        assert!(pt != last);

        // Differing in the first byte.
        let mut first = secret.clone();
        first[0] ^= 1;
        assert!(pt != first);

        // Differing in the middle: the first/last probes alone would pass a comparison
        // that only checks those two positions.
        let mut middle = secret.clone();
        middle[secret.len() / 2] ^= 1;
        assert!(pt != middle);

        // Shorter and longer (length mismatch must not panic).
        assert!(pt != secret[..secret.len() - 1]);
        let mut longer = secret.clone();
        longer.push(0);
        assert!(pt != longer);
        assert!(pt != b"");

        // Plaintext-to-Plaintext, both spellings. This is the comparison an auditor was
        // pushed *away* from before the impl existed: without it `pt == other` does not
        // compile and the fallback is a short-circuiting slice comparison.
        let same = decrypt(&key, &nonce, b"", &ct, &tag).unwrap();
        let (ct2, tag2) = encrypt(&key, &nonce, b"", &last).unwrap();
        let different = decrypt(&key, &nonce, b"", &ct2, &tag2).unwrap();
        let (short_ct, short_tag) = encrypt(&key, &nonce, b"", b"TOP").unwrap();
        let shorter = decrypt(&key, &nonce, b"", &short_ct, &short_tag).unwrap();
        assert!(pt == same);
        assert!(pt == &same);
        assert!(!(pt != same));
        assert!(pt != different);
        assert!(pt != shorter);
        assert!(shorter != pt);
    }

    /// `Plaintext`'s `Drop` wipes the *unused capacity* as well as the bytes in use.
    ///
    /// The `cap > len` branch in `Drop` is defensive: the only constructor is
    /// `decrypt`/`decrypt_bounded`, which builds the buffer with `alloc_zeroed` and
    /// `len == cap`, so no other test reaches it. It is reached here by constructing a
    /// `Plaintext` over a `Vec` with real spare capacity — whose tail is written with a
    /// sentinel first, so the wipe has defined data to clear rather than uninitialized
    /// memory. That also makes this a check and not only a coverage exercise: under Miri,
    /// which runs this test module, the raw `zeroize_raw` call on `ptr.add(len)` is
    /// validated for bounds and for the alignment its `usize` stores assume, and a
    /// `cap - len` underflow or a wipe running past the allocation would be reported.
    #[test]
    fn test_plaintext_drop_wipes_a_spare_capacity_tail() {
        let mut backing: Vec<u8> = Vec::with_capacity(4096);
        backing.extend_from_slice(&[0xA7u8; 16]);
        let spare = backing.capacity() - backing.len();
        assert!(spare > 0, "the branch under test needs real spare capacity");
        // SAFETY: `backing` owns `capacity()` allocated bytes; `len()` bytes are
        // initialised and the rest are inside the same allocation, so writing the spare
        // bytes through the raw pointer is in bounds and gives the wipe defined input.
        unsafe {
            core::ptr::write_bytes(backing.as_mut_ptr().add(backing.len()), 0xA7, spare);
        }
        let plaintext = Plaintext(backing);
        assert_eq!(plaintext.as_slice(), &[0xA7u8; 16]);
        assert_eq!(plaintext.len(), 16);
        // The drop must wipe both regions and must not panic: the pointer it hands to
        // `zeroize_raw` is deliberately unaligned (`len` is 16, the base is 16-aligned at
        // best), which is the case the leading-byte loop in that function exists for.
        drop(plaintext);
    }

    /// A thread sized for [`stack_requirement_bytes`] survives a round trip.
    ///
    /// The constant exists because "size your threads for the scrub frame" was advice in a
    /// table row, and advice does not fail a build. This test is the other half: the number
    /// the crate reports is *sufficient*, measured by spawning a thread with exactly that stack
    /// plus a small margin and running the AEAD on it. The number is 32 KiB, not the 16 KiB
    /// frame alone: an audit measured the release frame at 16,408 bytes and a 4 KiB round trip
    /// needing 24,576 < stack ≤ 26,624, so the surrounding ordinary frames are part of the
    /// budget (see the function's own docs).
    ///
    /// The margin is not a regression lock on the exact runtime need: a stack overflow
    /// kills the process, so a test cannot catch "too small" by asserting around it. What
    /// the test pins is (a) the published value itself, which is 32 KiB in every feature
    /// configuration, and (b) that this published release-style value plus a generous
    /// margin survives a debug or release round trip. The margin is larger in debug
    /// because unoptimized frames are larger; it is not part of the published constant.
    /// The "too small" half stays the hand measurement in the README's layer table.
    #[test]
    fn the_reported_stack_requirement_is_sufficient() {
        let need = stack_requirement_bytes();
        assert_eq!(
            need,
            32 * 1024,
            "every build reserves the 16 KiB scrub frame plus ordinary frames"
        );
        // The margin covers the *ordinary* frames — the derivations, the SIMD kernels, the
        // allocator, this test's own closure — which are not what the constant describes, and
        // which are several times larger in a debug build. Sizing it as one number for both is
        // how this test first failed: 16 KiB + 64 KiB overflowed in CI's `debug, all features`
        // job (SIGABRT, "has overflowed its stack"), because unoptimized frames and the `pure`
        // BLAKE3 backend are far larger than the release measurement the README quotes.
        let margin = if cfg!(debug_assertions) {
            1024 * 1024
        } else {
            64 * 1024
        };
        let stack = need + margin;
        let handle = std::thread::Builder::new()
            .stack_size(stack)
            .spawn(|| {
                let key = [0x11u8; 32];
                let nonce = [0x22u8; NONCE_LEN];
                let pt = vec![0xA5u8; 4096];
                let (ct, tag) = encrypt(&key, &nonce, b"aad", &pt).unwrap();
                let back = decrypt(&key, &nonce, b"aad", &ct, &tag).unwrap();
                assert_eq!(back, pt);
            })
            .expect("spawn");
        handle
            .join()
            .expect("the round trip must fit the reported requirement");
    }

    #[test]
    fn test_large_message_roundtrip() {
        // Exercise multi-block ChaCha20 boundaries.
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let aad = b"large aad";
        for size in [4096usize, 4097, 65536, 65537] {
            let pt = vec![0xA5u8; size];
            let (ct, tag) = encrypt(&key, &nonce, aad, &pt).unwrap();
            assert_eq!(ct.len(), size);
            let back = decrypt(&key, &nonce, aad, &ct, &tag).unwrap();
            assert_eq!(back, pt);
        }
    }

    // ── Avalanche ──
    //
    // Diffusion is not a security *proof* — the construction's security rests on
    // the underlying primitives — but it is a detector of one bug class a
    // hand-written composition can have: an input that never reaches the output
    // (a stuck region), an input that only reaches it after the first block, or a
    // keystream block reused in place of a fresh one.  It is **not** a regression
    // test for the ChaCha20 round function or counter: mutation showed a missing
    // round leaves these green (the tag still varies with the message, so the derived keystream does
    // too).  The rounds are anchored by the KATs, which do fail on that mutation.

    /// Count differing bits between two equal-length byte slices.
    fn differing_bits(a: &[u8], b: &[u8]) -> u32 {
        assert_eq!(a.len(), b.len());
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| (x ^ y).count_ones())
            .sum()
    }

    /// Flipping one input bit must change roughly half of the output bits — for
    /// the ciphertext, the tag, and the key.  A construction that ignored part
    /// of its input (or a keystream that reused a block) would show up as a
    /// stuck region and fail the lower bound.
    ///
    /// **What this does not cover**: it is
    /// not a regression test for the ChaCha20 round function or the block counter.
    /// Measured by mutation: corrupting `chacha20_block`'s round constant leaves this
    /// test green (the derived keys still vary with the message, so the tag still
    /// avalanches) and is caught by the KATs instead — the two tests cover different
    /// regressions, and this one's lower bound is about a stuck region, not about the
    /// primitive's correctness.
    #[test]
    fn test_avalanche_single_bit_flip() {
        let key = [0x3Cu8; 32];
        let nonce = [0x5Eu8; 24];
        let aad = b"avalanche";
        let pt: Vec<u8> = (0..256).map(|i| (i * 3 % 251) as u8).collect();

        let (ct0, tag0) = encrypt(&key, &nonce, aad, &pt).unwrap();

        // Flip one bit of the plaintext: both ciphertext and tag must change
        // across a wide spread.
        let mut pt1 = pt.clone();
        pt1[100] ^= 0x01;
        let (ct1, tag1) = encrypt(&key, &nonce, aad, &pt1).unwrap();
        assert_ne!(ct0, ct1);
        assert_ne!(tag0, tag1);
        // Per 64-byte block, not only over the whole message. A stuck 64-byte region
        // in a 256-byte message leaves 192 bytes moving at ~50% -- 37.5% of the whole,
        // which passes a 25% bound (measured by fixing the last block). A block
        // that ignores the input fails on its own.
        for (i, (a, b)) in ct0.chunks(64).zip(ct1.chunks(64)).enumerate() {
            let bits = differing_bits(a, b);
            assert!(
                bits > (a.len() * 8 / 4) as u32,
                "plaintext bit flip left ciphertext block {i} nearly unchanged: {bits} of {} bits",
                a.len() * 8
            );
        }

        // Flip one bit of the key: everything must change.
        let mut key1 = key;
        key1[0] ^= 0x01;
        let (ct2, tag2) = encrypt(&key1, &nonce, aad, &pt).unwrap();
        assert_ne!(ct0, ct2);
        assert_ne!(tag0, tag2);
        let bits = differing_bits(&tag0, &tag2);
        // 40%, not 25%: with 520 tag bits the expectation is 260 and the standard
        // deviation ~11, so 208 is over four standard deviations below the mean and
        // does not make this probabilistic test flaky.
        assert!(
            bits > (TAG_LEN * 8 * 2 / 5) as u32,
            "key bit flip changed only {bits} of {} tag bits",
            TAG_LEN * 8
        );

        // Flip one bit of the nonce: everything must change. The key and AAD
        // cases above are quantitative (40% of tag bits); the nonce is the same
        // avalanche property, so it gets the same bound rather than a bare
        // `assert_ne!` -- a construction that responded to a nonce flip with few
        // tag-bit changes would pass a qualitative check.
        let mut nonce1 = nonce;
        nonce1[23] ^= 0x01;
        let (ct3, tag3) = encrypt(&key, &nonce1, aad, &pt).unwrap();
        assert_ne!(ct0, ct3);
        assert_ne!(tag0, tag3);
        let bits = differing_bits(&tag0, &tag3);
        assert!(
            bits > (TAG_LEN * 8 * 2 / 5) as u32,
            "nonce bit flip changed only {bits} of {} tag bits",
            TAG_LEN * 8
        );

        // Flip one bit of the AAD: the tag must change widely.  The ciphertext
        // only changes through the tag, so check the tag here.
        let (_, tag4) = encrypt(&key, &nonce, b"avalanchf", &pt).unwrap();
        assert_ne!(tag0, tag4);
        let bits = differing_bits(&tag0, &tag4);
        assert!(
            bits > (TAG_LEN * 8 * 2 / 5) as u32,
            "aad bit flip changed only {bits} of {} tag bits",
            TAG_LEN * 8
        );
    }

    /// The tag must depend on **every** byte of the AAD, including bytes past
    /// where a truncating implementation might plausibly stop (BLAKE3's 64-byte
    /// block and 1024-byte chunk boundaries).
    ///
    /// `test_aad_message_split_is_unambiguous` covers the encoding with its 1- to
    /// 3-byte AAD/message splits (the fixed four-byte AAD shape is the Kani harness
    /// `every_aad_and_message_byte_reaches_the_tag`, not a test); this sweeps every
    /// position of a 1100-byte one, past the 1024-byte chunk boundary, so a
    /// `&aad[..N]` truncation at either boundary would be caught.
    #[test]
    fn test_tag_depends_on_every_aad_byte() {
        let key = [0x71u8; 32];
        let nonce = [0x93u8; 24];
        let pt = b"fixed plaintext";

        let aad: Vec<u8> = (0..1100u32).map(|i| (i % 256) as u8).collect();
        let (_, tag0) = encrypt(&key, &nonce, &aad, pt).unwrap();

        for pos in 0..aad.len() {
            let mut perturbed = aad.clone();
            perturbed[pos] ^= 0x01;
            let (_, tag) = encrypt(&key, &nonce, &perturbed, pt).unwrap();
            assert_ne!(tag, tag0, "AAD byte {pos} does not reach the tag");
        }
    }

    // ── Randomness (rng feature) ──

    /// The OS-backed helpers must return usable values, and two consecutive
    /// draws must differ.
    ///
    /// The inequality is a sanity check on the *plumbing* (that the bytes are
    /// actually being read and returned), not a statistical test: a 192-bit
    /// collision has probability 2^-192, so a failure here means the entropy
    /// source is broken or the buffer is not being filled, not bad luck.
    #[cfg(feature = "rng")]
    #[test]
    fn test_random_helpers_produce_usable_output() {
        let key = crate::random::generate_key().expect("OS entropy source unavailable");
        let nonce = crate::random::generate_nonce().expect("OS entropy source unavailable");

        // The generated values must work end-to-end.
        let (ct, tag) = encrypt(&key, &nonce, b"aad", b"message").unwrap();
        assert_eq!(
            decrypt(&key, &nonce, b"aad", &ct, &tag).unwrap(),
            b"message"
        );

        assert_ne!(
            nonce,
            crate::random::generate_nonce().unwrap(),
            "two consecutive nonces were identical -- entropy source broken"
        );
        assert_ne!(
            key.as_bytes(),
            crate::random::generate_key().unwrap().as_bytes(),
            "two consecutive keys were identical -- entropy source broken"
        );

        // A zero-length request must succeed rather than error.
        crate::random::fill(&mut []).expect("empty fill must succeed");
        crate::random::fill(&mut nonce.clone()).expect("plain fill must succeed");
    }

    /// A failed fill must not leave a partial buffer behind.
    ///
    /// `getrandom` makes no guarantee about `dest` when it errors — its own words are
    /// "including partial reads ... no guarantees regarding the contents of `dest`" — so
    /// the crate wipes the buffer on the error path. A caller that ignores the `Result`
    /// then gets zeros, which fails the same way every time, instead of a prefix of real
    /// entropy that would work *sometimes* as a key.
    ///
    /// The failing source here is the reason `fill_from` exists: the real entropy source
    /// cannot be made to fail portably, and a guarantee that is never exercised is a
    /// comment.
    #[cfg(feature = "rng")]
    #[test]
    fn test_failed_fill_zeroizes_the_buffer() {
        let mut buf = [0xAAu8; 48];
        let result = crate::random::fill_from(&mut buf, |dest| {
            // The worst case the contract permits: a partial write, then a failure.
            for (i, b) in dest.iter_mut().enumerate().take(8) {
                *b = i as u8;
            }
            Err(getrandom::Error::UNSUPPORTED)
        });
        assert!(result.is_err(), "the failing source must be reported");
        assert_eq!(
            buf, [0u8; 48],
            "a failed fill left bytes behind; a caller ignoring the Result would take \
             them as a key"
        );

        // And the success path still fills the buffer.
        let mut ok = [0xAAu8; 48];
        crate::random::fill_from(&mut ok, |dest| {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = i as u8;
            }
            Ok(())
        })
        .unwrap();
        assert!(ok.iter().any(|&b| b != 0xAA), "the success path must fill");
    }

    /// A generated key wipes itself on drop, and `Debug` never prints it.
    ///
    /// The wipe is observed from inside `Key::drop`, after `zeroize` has run. Reading
    /// the storage after `drop_in_place` would be undefined behaviour in Rust's
    /// abstract machine even for `u8`, so the drop path records the still-live array
    /// through test-only instrumentation instead.
    #[test]
    fn test_key_zeroizes_on_drop_and_hides_itself() {
        // The property is `Key`'s drop wipe and `Debug`, not randomness; using a fixed key
        // keeps it compiled and exercised in the default (no-rng) build.
        let key = Key::from_bytes([0x5Au8; KEY_LEN]);
        assert_eq!(
            alloc::format!("{key:?}"),
            "Key([REDACTED; 32])",
            "`Debug` must print nothing derived from the key -- not a prefix, not a hash"
        );

        // Clear any witness left by another test on this thread.
        let _ = crate::test_counters::take_key_drop_witness();
        drop(key);

        assert_eq!(
            crate::test_counters::take_key_drop_witness(),
            Some([0u8; KEY_LEN]),
            "Key::drop left key bytes behind"
        );
    }

    /// `random::fill` must overwrite the whole buffer, not a prefix.
    #[cfg(feature = "rng")]
    #[test]
    fn test_random_fill_covers_whole_buffer() {
        // A *per-position, across-fills* rule, not a count and not "no byte equals the
        // sentinel". A weaker rule misses one end of the defect:
        //
        //   * `any(...)` accepted a `fill` that wrote a single byte -- the test named
        //     "whole buffer" could not see the defect it was named for;
        //   * a count with a tolerance (`untouched <= 4`) accepted a `fill` that wrote
        //     all but the last 1-4 bytes. Measured with the fill capped at
        //     `dest[..len - 4]`: 18 of 20 runs passed (the two failures are random bytes
        //     elsewhere happening to equal the sentinel and pushing the count over four)
        //     and with it capped at `dest[..len - 1]`: 20 of 20 passed. Both are exactly
        //     the failure this test is named for.
        //
        // A single-run "no four consecutive sentinel bytes" rule does not close it either,
        // and that is measured rather than assumed: with the fill capped one byte short,
        // the surviving sentinel needs only *three* coincidental neighbours to form a run
        // of four, so the defect escapes a run rule with probability 2^-24 (~6e-8) per
        // run -- it was observed passing the single-run form. What a *single* sample
        // cannot do is tell one unwritten byte from a byte a correct fill happened to set
        // to the sentinel; no rule over one sample can, at a false-positive rate below
        // 1/256.
        //
        // So the same idea is applied across four independent fills into four
        // sentinel-initialised buffers: an unwritten position is sentinel in **every**
        // run, and therefore fails deterministically -- including a one-byte tail --
        // while a correct fill makes one byte sentinel with probability 1/256 per run,
        // so one position is sentinel in all four with probability 2^-32 and the 64
        // positions of a buffer give a spurious failure probability of ~64 * 2^-32 =
        // 1.5e-8. That is the same order as the single-run rule it replaces (61 windows
        // * 2^-32), and unlike it, it fails *any* unwritten window rather than only one
        // at least four bytes long.
        let mut bufs = [[0xAAu8; 64]; 4];
        for b in &mut bufs {
            crate::random::fill(b).unwrap();
        }
        let mut always_sentinel = [true; 64];
        for b in &bufs {
            for (i, &x) in b.iter().enumerate() {
                always_sentinel[i] &= x == 0xAA;
            }
        }
        let survivors: usize = always_sentinel.iter().filter(|&&s| s).count();
        assert_eq!(
            survivors, 0,
            "{survivors} byte position(s) still held the sentinel after four independent \
             fills: an unwritten window stays the sentinel in every run, while a correct \
             fill makes one byte sentinel with probability 1/256 per run (all four \
             agreeing at one position is 2^-32; over 64 positions the spurious failure \
             probability is ~1.5e-8), so this is an unwritten window, not chance."
        );
    }

    // `random` must be absent unless the feature is on, so `no_std` users who
    // supply their own entropy pay nothing (not even the dependency).
    //
    // This is a *compile-time* property, and `cargo test` already exercises it:
    // this file is compiled and run both with and without `--features rng`
    // (`verify.sh` runs both), so the `#[cfg(feature = "rng")]` gate on
    // `crate::random` is checked by the build itself on every run, and a broken
    // gate fails to compile rather than failing an assertion.  There is
    // deliberately no `assert!(true)` placeholder test: one that cannot fail is
    // noise in the test list (and `clippy::assertions_on_constants` flags it).

    // ── New-construction properties ──
    //
    // These replace the deleted Poly1305/CTX tests. Each pins a property the
    // new construction depends on and that a refactor could silently break.

    /// The tag must depend on both derived tag keys, and the master key through
    /// the derivation.
    ///
    /// The tag is `B3(k_out, DOM_TAG || B3(k_in, DOM_PRE || N || …))`. A design
    /// that dropped `k_in` from the inner hash, or `k_out` from the outer, would
    /// still produce tag-shaped output, so this pins that each is load-bearing.
    /// The master key reaches the tag only through the derivation — it is *not*
    /// in any hash message, which is the point of the two-level shape (§2.1,
    /// L3.6) — so its binding is checked through the real entry point.
    #[test]
    fn test_tag_binds_both_derived_keys() {
        let nonce = [0x33u8; NONCE_LEN];
        let aad = b"aad";
        let msg = b"msg";

        let k_in = [0x5Au8; 32];
        let k_out = [0x6Bu8; 32];
        let t = derive_tag(&k_in, &k_out, &nonce, aad, msg);

        let mut k_in2 = k_in;
        k_in2[0] ^= 1;
        assert_ne!(
            t,
            derive_tag(&k_in2, &k_out, &nonce, aad, msg),
            "the inner key must reach the tag"
        );

        let mut k_out2 = k_out;
        k_out2[0] ^= 1;
        assert_ne!(
            t,
            derive_tag(&k_in, &k_out2, &nonce, aad, msg),
            "the outer key must reach the tag"
        );

        // And the nonce must reach it too.
        let mut n2 = nonce;
        n2[23] ^= 1;
        assert_ne!(t, derive_tag(&k_in, &k_out, &n2, aad, msg));

        // The master key reaches the tag through the derivation.
        let key = [0x11u8; 32];
        let mut key2 = key;
        key2[0] ^= 1;
        let (_, tag1) = encrypt(&key, &nonce, aad, msg).unwrap();
        let (_, tag2) = encrypt(&key2, &nonce, aad, msg).unwrap();
        assert_ne!(tag1, tag2, "the master key must reach the tag");
    }

    /// The `N || len(A) || len(M) || A || M` encoding must be unambiguous.
    ///
    /// BLAKE3 is not vulnerable to length extension, but `A || M` on its own is
    /// ambiguous: `("ab", "c")` and `("a", "bc")` concatenate identically. The
    /// two `u64` length fields are what separate them, and this test pins that the
    /// framing is present at all: the pair below changes *both* fields together, so
    /// it catches dropping the whole length framing, not either field on its own.
    /// The individual fields are pinned exactly by
    /// [`test_tag_matches_blake3_over_the_documented_input`] (all 65 tag bytes
    /// against an independent rebuild of the documented input) and by the KATs.
    #[test]
    fn test_aad_message_split_is_unambiguous() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; NONCE_LEN];

        let (ct_a, tag_a) = encrypt(&key, &nonce, b"ab", b"c").unwrap();
        let (ct_b, tag_b) = encrypt(&key, &nonce, b"a", b"bc").unwrap();
        assert_ne!(tag_a, tag_b, "A||M must not be ambiguous");
        // The ciphertexts differ in length here (one vs two bytes), so a bare
        // `assert_ne!` would be satisfied by the length check before any byte comparison.
        // State the lengths, and leave the split property to the tags and the cross-context
        // decrypt assertions.
        assert_eq!(ct_a.len(), 1);
        assert_eq!(ct_b.len(), 2);

        // Trailing zeros must not be strippable either.
        let (_, tag_c) = encrypt(&key, &nonce, b"ab\0", b"c").unwrap();
        assert_ne!(tag_a, tag_c);
        let (_, tag_d) = encrypt(&key, &nonce, b"ab", b"c\0").unwrap();
        assert_ne!(tag_a, tag_d);

        // Both must still round-trip under their own split.
        assert_eq!(decrypt(&key, &nonce, b"ab", &ct_a, &tag_a).unwrap(), b"c");
        assert_eq!(decrypt(&key, &nonce, b"a", &ct_b, &tag_b).unwrap(), b"bc");
        // ...and neither may authenticate under the other's split. This pair changes
        // both length fields together, so it detects dropping the whole length framing,
        // not either field alone; `test_tag_matches_blake3_over_the_documented_input`
        // and the KATs pin the individual fields.
        assert!(
            decrypt(&key, &nonce, b"ab", &ct_b, &tag_b).is_err(),
            "the (\"a\", \"bc\") ciphertext authenticated under the (\"ab\", \"c\") split"
        );
        assert!(
            decrypt(&key, &nonce, b"a", &ct_a, &tag_a).is_err(),
            "the (\"ab\", \"c\") ciphertext authenticated under the (\"a\", \"bc\") split"
        );
    }

    /// Every one of the 65 tag bytes must influence the ciphertext.
    ///
    /// The ciphertext is derived from the tag, and the tag is what carries the
    /// commitment. `derive_enc` takes the whole tag; consuming only `tag[0..28]`
    /// would leave `tag[28..32]` unable to affect the ciphertext at all. All 520
    /// bits are committed to.
    #[test]
    fn test_every_tag_byte_reaches_the_ciphertext() {
        let enc_seed = [0x77u8; 32];
        let mut base = [0u8; TAG_LEN];
        for (i, b) in base.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut key0 = [0u8; 32];
        let mut nonce0 = [0u8; 12];
        derive_enc(&enc_seed, &base, &mut key0, &mut nonce0);

        for pos in 0..TAG_LEN {
            for bit in 0..8 {
                let mut t = base;
                t[pos] ^= 1u8 << bit;
                let mut k = [0u8; 32];
                let mut n = [0u8; 12];
                derive_enc(&enc_seed, &t, &mut k, &mut n);
                assert!(
                    k != key0 || n != nonce0,
                    "tag byte {pos} bit {bit} does not reach the encryption key or nonce"
                );
            }
        }
    }

    /// The keyed-BLAKE3 primitive must match BLAKE3's **official** test vectors.
    ///
    /// This is the external anchor for the new MAC. Without it the tag vectors
    /// would only ever be checked against this crate's own reference
    /// implementation, which proves nothing about either.
    ///
    /// Source: BLAKE3 `test_vectors/test_vectors.json` — the file's own key, and
    /// inputs following its `paint_test_input` pattern (byte `i` is `i % 251`).
    #[test]
    fn test_blake3_keyed_matches_official_vectors() {
        let key: [u8; 32] = *b"whats the Elvish word for friend";
        let cases: [(usize, &str); 5] = [
            (
                0,
                "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
            ),
            (
                1,
                "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b",
            ),
            (
                1024,
                "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
            ),
            (
                3072,
                "044a0e7b172a312dc02a4c9a818c036ffa2776368d7f528268d2e6b5df191770",
            ),
            (
                102400,
                "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7",
            ),
        ];

        for (n, want) in cases {
            let input: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let got = blake3::keyed_hash(&key, &input);
            assert_eq!(
                got.to_hex().as_str(),
                want,
                "official BLAKE3 keyed vector, len {n}"
            );
        }

        // And the XOF path used for the 65-byte tag must agree with the plain
        // 32-byte digest on the first 32 bytes.
        let input = b"xof consistency";
        let mut xof = [0u8; 65];
        blake3_keyed_xof(&key, input, &mut xof);
        assert_eq!(&xof[0..32], blake3::keyed_hash(&key, input).as_bytes());
    }

    /// The domain separators are part of the wire format and must stay pinned,
    /// fixed width, and distinct from each other.
    #[test]
    fn test_domain_separators_are_pinned() {
        assert_eq!(DOM_PRE, *b"XSIV-PRE");
        assert_eq!(DOM_TAG, *b"XSIV-TAG");
        assert_eq!(DOM_ENC, *b"XSIV-ENC");
        assert_eq!(DOM_PRE.len(), 8);
        assert_eq!(DOM_TAG.len(), 8);
        assert_eq!(DOM_ENC.len(), 8);
        assert_ne!(DOM_PRE, DOM_TAG);
        assert_ne!(DOM_PRE, DOM_ENC);
        assert_ne!(DOM_TAG, DOM_ENC);
    }

    /// The subkey domain constant must occupy the first 4 bytes of the ChaCha20
    /// **nonce** (counter 0), not the counter slot.
    ///
    /// The two readings produce different key material, and the KATs encode the
    /// nonce layout, so this pins the layout the docs describe.
    #[test]
    fn test_subkey_domain_occupies_nonce_not_counter() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; NONCE_LEN];

        let mut k_in = [0u8; 32];
        let mut k_out = [0u8; 32];
        let mut enc_seed = [0u8; 32];
        derive_material(&key, &nonce, &mut k_in, &mut k_out, &mut enc_seed);
        let subkey = hchacha20(&key, &nonce[0..16].try_into().unwrap());

        // The layout the code uses: domain in the nonce, counters 0 and 1.
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&SUBKEY_DOMAIN);
        n[4..12].copy_from_slice(&nonce[16..24]);
        let mut buf = [0u8; 64];
        chacha20_keystream_raw(&subkey, 0, &n, &mut buf);
        assert_eq!(k_in.as_slice(), &buf[0..32]);
        assert_eq!(k_out.as_slice(), &buf[32..64]);
        let mut buf1 = [0u8; 64];
        chacha20_keystream_raw(&subkey, 1, &n, &mut buf1);
        assert_eq!(enc_seed.as_slice(), &buf1[0..32]);

        // The documented-but-wrong reading (domain in the counter) must differ.
        let mut n2 = [0u8; 12];
        n2[4..12].copy_from_slice(&nonce[16..24]);
        let mut buf2 = [0u8; 64];
        chacha20_keystream_raw(&subkey, u32::from_le_bytes(SUBKEY_DOMAIN), &n2, &mut buf2);
        assert_ne!(k_in.as_slice(), &buf2[0..32]);
    }

    /// The MAC must cover the **whole** AAD and the **whole** message: flipping a
    /// bit of any byte of either must change the tag.
    ///
    /// The bit flipped rotates with the byte position (`1 << (pos % 8)`), so all eight
    /// bit positions occur across the sweep rather than bit 0 of every byte. It is one
    /// bit per byte, not every (byte, bit) pair: byte 0 gets bit 0, byte 8 bit 0 again.
    /// Flipping `^= 1` at every position would not test "any bit".
    #[test]
    fn test_tag_covers_every_aad_and_message_byte() {
        let key = [0x71u8; 32];
        let nonce = [0x93u8; NONCE_LEN];
        let aad: Vec<u8> = (0..200u32).map(|i| (i % 256) as u8).collect();
        // Past BLAKE3's 1024-byte chunk boundary. The default build has no other
        // per-position message sweep: truncating the message to 1024 bytes would
        // leave this test green and be caught only by the boundary digest (and by
        // `ultra`'s witness), so positions above 1024 are covered here.
        let msg: Vec<u8> = (0..1100u32).map(|i| (i % 251) as u8).collect();

        let (_, tag0) = encrypt(&key, &nonce, &aad, &msg).unwrap();

        for pos in 0..aad.len() {
            let mut a = aad.clone();
            a[pos] ^= 1 << (pos % 8);
            let (_, t) = encrypt(&key, &nonce, &a, &msg).unwrap();
            assert_ne!(t, tag0, "AAD byte {pos} does not reach the tag");
        }
        for pos in 0..msg.len() {
            let mut m = msg.clone();
            m[pos] ^= 1 << (pos % 8);
            let (_, t) = encrypt(&key, &nonce, &aad, &m).unwrap();
            assert_ne!(t, tag0, "message byte {pos} does not reach the tag");
        }
    }

    /// The tag must equal the two-level documented construction over **exactly**
    /// the documented byte strings, all 65 bytes.
    ///
    /// Both levels are rebuilt here from the specification in the module docs —
    /// `X = B3(k_in, DOM_PRE || N || le64(|A|) || le64(|M|) || A || M)` and
    /// `tag = B3(k_out, DOM_TAG || X)` — independently of how `derive_tag`
    /// assembles them, and compared byte for byte. This makes the full width
    /// deterministic: an implementation that filled a prefix and zeroed the rest,
    /// or that dropped or reordered a field, fails here and cannot pass by luck.
    /// It also pins that *no master key is in either message*: a revision that
    /// put `K` back into the inner input would change `X` and fail here.
    ///
    /// Flipping one input byte and requiring all 65 tag bytes to move is
    /// *probabilistic* — a single fixed byte collision has probability 2^-8, so
    /// with 65 comparisons per case such a test has roughly a 22% chance of
    /// failing spuriously. Exact equality is both stronger and deterministic.
    #[test]
    fn test_tag_matches_blake3_over_the_documented_input() {
        let k_in = [0x5Au8; 32];
        let k_out = [0x6Bu8; 32];
        // Non-uniform on purpose: with a repeated byte, a `derive_tag` that used only
        // `nonce[0]` for every position would reproduce this KAT exactly. The same array
        // is used by the concrete Kani tag harnesses in `src/proofs.rs`.
        let nonce = [
            0x33u8, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a,
        ];

        for (aad, msg) in [
            (b"".as_slice(), b"".as_slice()),
            (b"aad".as_slice(), b"message".as_slice()),
            (b"x".as_slice(), b"".as_slice()),
            (b"".as_slice(), b"y".as_slice()),
        ] {
            // The inner hash: DOM_PRE || N || le64(|A|) || le64(|M|) || A || M,
            // under k_in.  No master key appears anywhere in it.
            let mut inner = [0u8; 32];
            let mut h_in = blake3::Hasher::new_keyed(&k_in);
            h_in.update(&DOM_PRE);
            h_in.update(&nonce);
            h_in.update(&(aad.len() as u64).to_le_bytes());
            h_in.update(&(msg.len() as u64).to_le_bytes());
            h_in.update(aad);
            h_in.update(msg);
            h_in.finalize_xof().fill(&mut inner);

            // The outer: DOM_TAG || X, under k_out.
            let mut want = [0u8; TAG_LEN];
            let mut h_out = blake3::Hasher::new_keyed(&k_out);
            h_out.update(&DOM_TAG);
            h_out.update(&inner);
            h_out.finalize_xof().fill(&mut want);

            let got = derive_tag(&k_in, &k_out, &nonce, aad, msg);
            assert_eq!(
                got,
                want,
                "tag diverges from the two-level documented input \
                 (aad_len={}, msg_len={})",
                aad.len(),
                msg.len()
            );
        }

        // The nonce must be in the inner input, and the two length fields must
        // swap when the roles are swapped.
        let t1 = derive_tag(&k_in, &k_out, &nonce, b"ab", b"cde");
        let t2 = derive_tag(&k_in, &k_out, &nonce, b"abc", b"de");
        assert_ne!(t1, t2, "A||M must not be ambiguous");
    }

    /// The length fields are 64-bit, and the message is chunked by BLAKE3, at the
    /// boundaries where a narrower field is still byte-identical for small inputs: a
    /// `u16` length writes the same two bytes plus six zeros for every length below 65,536,
    /// and the 1,024-byte BLAKE3 chunk boundary only moves the tree shape above that size.
    #[test]
    fn test_tag_length_fields_at_blake3_chunk_boundaries() {
        let k_in = [0x5Au8; 32];
        let k_out = [0x6Bu8; 32];
        let nonce = [0x22u8; NONCE_LEN];
        for msg_len in [1024usize, 1025, 65_536] {
            let msg = alloc::vec![0xA5u8; msg_len];
            let aad = b"len";
            let mut inner = [0u8; 32];
            let mut h_in = blake3::Hasher::new_keyed(&k_in);
            h_in.update(&DOM_PRE);
            h_in.update(&nonce);
            h_in.update(&(aad.len() as u64).to_le_bytes());
            h_in.update(&(msg_len as u64).to_le_bytes());
            h_in.update(aad);
            h_in.update(&msg);
            h_in.finalize_xof().fill(&mut inner);
            let mut want = [0u8; TAG_LEN];
            let mut h_out = blake3::Hasher::new_keyed(&k_out);
            h_out.update(&DOM_TAG);
            h_out.update(&inner);
            h_out.finalize_xof().fill(&mut want);
            assert_eq!(
                derive_tag(&k_in, &k_out, &nonce, aad, &msg),
                want,
                "the tag diverges at msg_len={msg_len}; a u16/u32 length field is \
                 byte-identical to le64 for every shorter test case"
            );
        }
    }

    /// The length guard, tested directly.
    ///
    ///
    /// **64-bit only, and that is the point**: on a 32-bit target every possible
    /// `usize` is below `MAX_MSG_SIZE` (2^38), so the guard cannot fire at all and
    /// there is nothing to test -- which the first version of this test got wrong by
    /// casting the constant to `usize` and truncating it to zero on i686.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn test_length_guard_rejects_oversized_inputs() {
        let max = MAX_MSG_SIZE as usize;
        assert!(check_lengths(max, max).is_ok(), "the maximum is allowed");
        assert_eq!(
            check_lengths(max + 1, 0),
            Err(Error::MessageTooLong),
            "one byte over the maximum message length"
        );
        assert_eq!(
            check_lengths(0, max + 1),
            Err(Error::AadTooLong),
            "one byte over the maximum AAD length"
        );
        assert_eq!(
            check_lengths(max + 1, max + 1),
            Err(Error::MessageTooLong),
            "the message is checked first"
        );
    }

    /// On a 32-bit target the guard is unreachable rather than untested.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn test_length_guard_cannot_fire_on_32_bit() {
        assert!(
            MAX_MSG_SIZE > usize::MAX as u64,
            "the maximum exceeds usize here"
        );
        assert!(check_lengths(usize::MAX, usize::MAX).is_ok());
    }

    /// The independent implementation must agree with the main path, everywhere.
    ///
    /// This is the load-bearing test for `ultra`: the cross-check rejects a message the two
    /// implementations disagree on, so a *wrong* witness would reject everything, and a
    /// witness that agreed for the wrong reason (say, a stub) would be worse than none. The
    /// lengths sweep every structural boundary the construction has — the ChaCha20 block, the
    /// SIMD widths, BLAKE3's chunk boundaries at 1024, and the tag's contiguous-buffer window,
    /// which flips on `48 + aad + msg` at 2048 and 65536: with the 13-byte AAD here those are
    /// message lengths **1987** and **65475**, so the list brackets each flip with its
    /// neighbours (the flips were missing until an audit checked the arithmetic behind this
    /// sentence).
    #[cfg(feature = "ultra")]
    #[test]
    fn test_witness_agrees_with_the_main_path() {
        let key = [0x37u8; 32];
        let nonce = [0x5Au8; NONCE_LEN];
        let aad_len = 13usize;

        for len in [
            0usize, 1, 63, 64, 65, 127, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 1986, 1987,
            1988, 2047, 2048, 2049, 4096, 16384, 65474, 65475, 65476, 65535, 65536, 65537,
        ] {
            let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let aad: Vec<u8> = (0..aad_len).map(|i| (i % 241) as u8).collect();

            let (ct, tag) = encrypt(&key, &nonce, &aad, &pt).unwrap();

            // The whole encryption the *sending* side computes, independently: the tag
            // and the ciphertext, so a keystream fault is caught here and not only by
            // the peer.
            let mut w_ct = vec![0u8; ct.len()];
            let w_enc_tag = crate::witness::encrypt(&key, &nonce, &aad, &pt, &mut w_ct);
            assert_eq!(w_enc_tag, tag, "witness tag disagrees at length {len}");
            assert_eq!(w_ct, ct, "witness ciphertext disagrees at length {len}");

            // And the whole decryption: plaintext and recomputed tag both. The witness
            // writes into a caller slice (see its documentation: allocation belongs to the
            // entry points, where it is fallible and taken before any derivation).
            let mut w_pt = vec![0u8; ct.len()];
            let w_tag = crate::witness::decrypt(&key, &nonce, &aad, &ct, &tag, &mut w_pt);
            assert_eq!(w_pt, pt, "witness plaintext disagrees at length {len}");
            assert_eq!(
                w_tag, tag,
                "witness recomputed tag disagrees at length {len}"
            );

            // The main path's own tag, for the same input, must equal the witness's.
            let mut k_in = [0u8; 32];
            let mut k_out = [0u8; 32];
            let mut _enc_seed = [0u8; 32];
            derive_material(&key, &nonce, &mut k_in, &mut k_out, &mut _enc_seed);
            assert_eq!(
                derive_tag(&k_in, &k_out, &nonce, &aad, &pt),
                w_tag,
                "the crate's tag and the witness tag disagree at length {len}"
            );
        }
    }

    /// The witness must reject a forgery too, so the cross-check cannot be satisfied by a
    /// witness that says "fine" to everything.
    #[cfg(feature = "ultra")]
    #[test]
    fn test_witness_recomputes_rather_than_echoing() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; NONCE_LEN];
        let pt = b"the witness must not echo the received tag".as_slice();
        let (ct, tag) = encrypt(&key, &nonce, b"aad", pt).unwrap();

        // A forged tag changes the *encryption* material (the tag feeds it), so the witness
        // decrypts to different plaintext and recomputes a tag matching neither the forged one
        // nor the genuine one. Both inequalities are the point: an implementation that echoed
        // the received tag fails the first, and one that ignored the tag when deriving fails
        // the second (it would recompute the genuine tag under a forgery, which is not SIV).
        let mut bad = tag;
        bad[0] ^= 1;
        let mut w_pt_bad = vec![0u8; ct.len()];
        let w_tag_bad = crate::witness::decrypt(&key, &nonce, b"aad", &ct, &bad, &mut w_pt_bad);
        assert_ne!(
            w_tag_bad, bad,
            "the witness returned the received tag: it is echoing, not recomputing"
        );
        assert_ne!(
            w_pt_bad, pt,
            "the witness produced the genuine plaintext under a forged tag, so it ignored the \
             tag when deriving the encryption material"
        );

        // With the genuine tag it recomputes exactly the crate's tag.
        let mut w_pt = vec![0u8; ct.len()];
        let w_tag = crate::witness::decrypt(&key, &nonce, b"aad", &ct, &tag, &mut w_pt);
        assert_eq!(w_pt, pt);
        assert_eq!(w_tag, tag);
    }

    /// The ChaCha20 counter range, exercised rather than asserted in prose.
    ///
    /// `MAX_MSG_SIZE` is exactly 2^32 blocks, so the last block of a maximum-length
    /// message uses counter `u32::MAX` and one block more would wrap to 0 — reusing
    /// keystream inside one message. The `const` assertion on `MAX_MSG_SIZE` binds the
    /// two at build time; this checks the arithmetic at run time, on every target, and
    /// exercises the primitive at the boundary itself.
    #[test]
    fn test_counter_range_covers_the_maximum_message_and_stops_there() {
        let capacity = (u32::MAX as u64) + 1;

        // The limit is a whole number of blocks, and exactly the counter's capacity.
        assert_eq!(
            MAX_MSG_SIZE % CHACHA20_BLOCK as u64,
            0,
            "a maximum-length message must be a whole number of blocks"
        );
        assert_eq!(
            MAX_MSG_SIZE / CHACHA20_BLOCK as u64,
            capacity,
            "the limit must be exactly the counter's capacity: less wastes range, more \
             wraps the counter inside one message"
        );

        // One more block than the counter can express is refused, and the refusal is
        // the length guard's, not a wrap. The binding is inside the 64-bit arm because
        // `MAX_MSG_SIZE + CHACHA20_BLOCK` does not fit a 32-bit `usize`, and a 32-bit
        // build warned (correctly) that it was unused outside it.
        #[cfg(target_pointer_width = "64")]
        {
            let one_block_over = MAX_MSG_SIZE + CHACHA20_BLOCK as u64;
            assert_eq!(
                check_lengths(one_block_over as usize, 0),
                Err(Error::MessageTooLong),
                "a message needing one block more than the counter has values must be refused"
            );
        }
        // On 32-bit targets no `usize` reaches the limit at all, so the guard cannot
        // fire there — `test_length_guard_cannot_fire_on_32_bit` records that.

        // The primitive itself: the highest counter a message can reach produces a
        // different keystream from counter 0, so nothing wraps where it should not.
        let key = [0x37u8; 32];
        let nonce = [0x11u8; 12];
        let input = [0u8; CHACHA20_BLOCK];
        let mut last = [0u8; CHACHA20_BLOCK];
        let mut first = [0u8; CHACHA20_BLOCK];
        chacha20_keystream(&key, u32::MAX, &nonce, &input, &mut last);
        chacha20_keystream(&key, 0, &nonce, &input, &mut first);
        assert_ne!(
            last, first,
            "counter u32::MAX must not produce the counter-0 keystream"
        );
        // And two consecutive blocks differ, so the counter really advances.
        let mut second = [0u8; CHACHA20_BLOCK];
        chacha20_keystream(&key, 1, &nonce, &input, &mut second);
        assert_ne!(first, second, "the counter must advance between blocks");
    }

    /// The plaintext buffer is allocated fallibly, so a length the allocator
    /// refuses is an error rather than a process abort.
    ///
    /// `usize::MAX` is the length used because it is *guaranteed* to be refused
    /// (the reserve fails on capacity overflow without asking the allocator), so
    /// this test costs no memory and cannot become flaky under pressure.  What it
    /// pins is the property, not the number: a `vec![0u8; n]` here would abort the
    /// test process instead of failing the assertion, which is exactly the
    /// difference between an error a service can return and one it cannot.
    #[test]
    fn test_plaintext_allocation_is_fallible() {
        assert_eq!(
            alloc_zeroed(usize::MAX),
            Err(Error::AllocationFailed),
            "an impossible allocation must come back as an error, not abort"
        );

        assert_eq!(alloc_zeroed(0).unwrap().len(), 0);
        let buf = alloc_zeroed(1024).unwrap();
        assert_eq!(buf.len(), 1024, "the buffer must be `len` bytes long");
        assert!(
            buf.iter().all(|&b| b == 0),
            "the buffer must start zeroed: the keystream is XORed into it"
        );
    }

    /// The tag must not depend on which call shape computed it.
    ///
    /// `blake3_keyed_multi` hashes a slice of parts, and `derive_tag` either passes
    /// them separately or builds one contiguous buffer, switching on the total input
    /// length (`TAG_CONCAT_MIN` ..= `TAG_CONCAT_LIMIT`). The switch has to be
    /// invisible, so this walks both sides of it against a tag the test computes
    /// itself, with the update-per-field shape.
    #[test]
    fn test_both_tag_call_shapes_hash_the_same_bytes() {
        let k_in = [0x5Au8; 32];
        let k_out = [0x6Bu8; 32];
        let nonce = [0x22u8; NONCE_LEN];
        let head_len = 8 + NONCE_LEN + 16;
        let msg = [0xA5u8];

        for total in [
            TAG_CONCAT_MIN - 1,
            TAG_CONCAT_MIN,
            TAG_CONCAT_LIMIT,
            TAG_CONCAT_LIMIT + 1,
        ] {
            let aad = vec![0x5Au8; total - head_len - msg.len()];
            assert_eq!(head_len + aad.len() + msg.len(), total);

            // The expected tag always comes from the three-update shape, so this
            // compares the two shapes rather than one with itself.
            let mut inner = [0u8; 32];
            let mut h_in = blake3::Hasher::new_keyed(&k_in);
            h_in.update(&DOM_PRE);
            h_in.update(&nonce);
            h_in.update(&(aad.len() as u64).to_le_bytes());
            h_in.update(&(msg.len() as u64).to_le_bytes());
            h_in.update(&aad);
            h_in.update(&msg);
            h_in.finalize_xof().fill(&mut inner);

            let mut want = [0u8; TAG_LEN];
            let mut h_out = blake3::Hasher::new_keyed(&k_out);
            h_out.update(&DOM_TAG);
            h_out.update(&inner);
            h_out.finalize_xof().fill(&mut want);

            let got = derive_tag(&k_in, &k_out, &nonce, &aad, &msg);
            assert_eq!(
                got, want,
                "the tag depends on which hash call shape was chosen (total={total})"
            );
        }
    }
    /// `dual-mac` must actually add a second, independent tag derivation.
    ///
    /// This is the *behavioural* form of the check: grepping the source for
    /// `#[cfg(feature = "dual-mac")]` cannot fail, because that string is
    /// present in every configuration even if the feature turns on nothing.
    /// Counting the derivations through the
    /// crate's own instrumentation observes the compiled artefact instead: one
    /// derivation to encrypt, and one for the decryption without the feature,
    /// two with it.
    ///
    /// It lives here rather than in `tests/` because an integration test cannot see
    /// crate internals, and "the extra work happens" is exactly an internal fact.
    #[test]
    fn dual_mac_adds_exactly_one_extra_tag_derivation() {
        let count = || test_counters::DERIVE_TAG_CALLS.with(|c| c.get());

        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let before = count();
        let (ct, tag) = encrypt(&key, &nonce, b"", b"dual-mac probe").unwrap();
        let after_encrypt = count();
        decrypt(&key, &nonce, b"", &ct, &tag).unwrap();
        let after_decrypt = count();

        assert_eq!(after_encrypt - before, 1, "encryption derives the tag once");
        #[cfg(feature = "dual-mac")]
        assert_eq!(
            after_decrypt - after_encrypt,
            2,
            "with `dual-mac`, decryption must derive the tag twice (stored + independent              recomputation)"
        );
        #[cfg(not(feature = "dual-mac"))]
        assert_eq!(
            after_decrypt - after_encrypt,
            1,
            "without `dual-mac`, decryption must derive the tag exactly once"
        );
    }

    /// The two ChaCha20 uses inside one call must not be the same keystream.
    ///
    /// `derive_material` burns **counter 0** of `(subkey, "XSIV" || N[16..24])` for the
    /// 64-byte key-material block, and the message keystream is **counter 0** of
    /// `(enc_key, enc_nonce)`. They are separated by *key* and by *nonce*, not by
    /// counter: reserving a counter for the derivation would change every ciphertext ever
    /// produced, and the wire format is frozen (see CHANGELOG, "Wire format").
    ///
    /// So the separation rests on a statement about two secret-derived values —
    /// `enc_key ‖ enc_nonce` is a 44-byte KDF output, `subkey` is an HChaCha20 output —
    /// differing, which holds with probability `1 - 2^-352` and, importantly, is only
    /// *computable* by someone who already holds the master key. That makes it
    /// informational rather than exploitable, but it is also exactly the kind of thing a
    /// refactor can silently destroy: point the message keystream at `subkey` (or
    /// `enc_seed`) with the derivation's nonce, drop the domain word from that nonce, or
    /// otherwise give the two ChaCha20 calls the same key and nonce — and the two uses
    /// collapse into one keystream. The round trip and the tag checks stay green because
    /// they are comparisons of values the collapse changes consistently (or of tags,
    /// which never see the message keystream); the tests that do move — the KATs'
    /// pinned ciphertexts and the boundary-corpus digest — report only that some
    /// ciphertext byte changed, not that the two ChaCha20 uses now coincide. This test
    /// names the site. ("Make `derive_enc` ignore the tag" alone does *not* collapse
    /// them, since the two keystreams are keyed differently to begin with.)
    ///
    /// This test computes both keystreams for a spread of `(key, nonce, message)` triples
    /// and requires them to differ. It cannot prove the general statement; it pins the
    /// behaviour so that the collapse is a test failure rather than a discovery.
    #[test]
    fn the_key_material_block_is_not_the_message_keystream() {
        for i in 0..16u8 {
            let mut key = [0x11u8; 32];
            key[0] = i;
            let mut nonce = [0x22u8; NONCE_LEN];
            nonce[0] = i.wrapping_mul(7);
            nonce[23] = i;
            let aad = [0x33u8; 3];
            let msg = [0x44u8; 9];

            // The 64-byte block `derive_material` burns under (subkey, subkey_nonce, 0)
            // *is* the pair of tag keys it writes -- that is how the block is split;
            // the encryption seed comes from counter 1.
            let mut k_in = [0u8; 32];
            let mut k_out = [0u8; 32];
            let mut enc_seed = [0u8; 32];
            derive_material(&key, &nonce, &mut k_in, &mut k_out, &mut enc_seed);
            let mut kdf_block = [0u8; 64];
            kdf_block[..32].copy_from_slice(&k_in);
            kdf_block[32..].copy_from_slice(&k_out);

            // The message keystream, derived the way `encrypt` derives it.
            let tag = derive_tag(&k_in, &k_out, &nonce, &aad, &msg);
            let mut enc_key = [0u8; 32];
            let mut enc_nonce = [0u8; 12];
            derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);
            let mut msg_ks = [0u8; 64];
            chacha20_keystream_raw(&enc_key, 0, &enc_nonce, &mut msg_ks);

            assert_ne!(
                msg_ks, kdf_block,
                "the key-material block and the message keystream are the same keystream \
                 (trial {i}): the two ChaCha20 uses at counter 0 are no longer separated"
            );

            // The nonces must differ as well, and for the right reason: the derivation's
            // nonce is `SUBKEY_DOMAIN || N[16..24]`, which is *public*, while the message
            // nonce is a secret KDF output. A message nonce that equals the public one
            // would be a KDF output that the attacker can predict and check.
            let mut subkey_nonce = [0u8; 12];
            subkey_nonce[0..4].copy_from_slice(&SUBKEY_DOMAIN);
            subkey_nonce[4..12].copy_from_slice(&nonce[16..24]);
            assert_ne!(
                enc_nonce, subkey_nonce,
                "the per-message nonce is the public derivation nonce (trial {i})"
            );

            // And the keys, which is the separation that actually carries the weight.
            let subkey = hchacha20(&key, &nonce[0..16].try_into().unwrap());
            assert_ne!(
                enc_key, subkey,
                "the per-message key is the derivation key (trial {i})"
            );
        }
    }

    /// Nonce reuse must not reuse the keystream — the mechanical core of misuse
    /// resistance.
    ///
    /// SIV's degradation under nonce reuse is stated as "the adversary learns whether two
    /// `(A, M)` pairs are equal, and nothing else". That statement is *false* for a scheme
    /// whose keystream depends only on `(key, nonce)`: two ciphertexts would differ by the
    /// XOR of their plaintexts, so the difference of two messages is handed over
    /// directly — the classic stream-cipher catastrophe, and the reason a naive
    /// nonce-based stream cipher is unusable under misuse.
    ///
    /// This construction avoids it by deriving the per-message key from the tag, so the
    /// keystream moves whenever `(A, M)` moves. That is the property tested here, in the
    /// form that cannot be fooled by a coincidence: the ciphertexts must not differ by the
    /// plaintexts (for a message change) and must not be equal (for an AAD change with the
    /// message held fixed).
    ///
    /// A regression that made the KDF ignore the tag — deriving the key from the message
    /// *length*, say — leaves the tag comparisons intact: the tags would still be
    /// correct, the round trip would still work, and the `dual-mac`/witness cross-checks
    /// would still agree with it, because they only compare tags. It does not escape this
    /// file: `test_every_tag_byte_reaches_the_ciphertext` catches it one level down, at
    /// `derive_enc` itself (measured by mutation: under a `derive_enc` that ignores its
    /// `tag` argument, that test fails along with the KATs,
    /// `test_avalanche_single_bit_flip` and
    /// `test_all_accelerated_paths_agree_on_a_boundary_corpus`), and the assertions below
    /// catch it at the message level.
    #[test]
    fn nonce_reuse_does_not_reuse_the_keystream() {
        let key = [0x9Au8; 32];
        let nonce = [0xB4u8; NONCE_LEN];
        let aad = b"associated data";
        let mut other_aad = [0u8; 15];
        other_aad.copy_from_slice(aad);
        other_aad[0] ^= 0x20; // same length, one bit differs

        // Equal-length messages that differ in one byte: the XOR formulation below is only
        // meaningful when the two plaintexts line up.
        let m1 = [0x11u8; 64];
        let mut m2 = m1;
        m2[0] ^= 0x40;

        let xor = |a: &[u8], b: &[u8]| -> Vec<u8> { a.iter().zip(b).map(|(x, y)| x ^ y).collect() };

        let (ct1, tag1) = encrypt(&key, &nonce, aad, &m1).unwrap();
        let (ct2, tag2) = encrypt(&key, &nonce, aad, &m2).unwrap();
        assert_ne!(tag1, tag2, "different messages must not share a tag");
        assert_ne!(
            xor(&ct1, &ct2),
            xor(&m1, &m2),
            "the ciphertexts differ by the plaintexts: the keystream depended only on the \
             key and nonce, so nonce reuse hands over M1 XOR M2"
        );

        // The same statement for a change confined to the AAD, with the message fixed:
        // if the keystream ignored the tag, these two ciphertexts would be *identical*.
        let (ct3, tag3) = encrypt(&key, &nonce, &other_aad, &m1).unwrap();
        assert_ne!(tag3, tag1);
        assert_ne!(
            ct3, ct1,
            "the AAD does not reach the keystream: two messages that differ only in their \
             associated data encrypted under one key and nonce produced the same bytes"
        );
        // Sharper than "they differ": the *first block* must move. A keystream that
        // diverged only after the first block would still be a reused prefix, and for a
        // protocol that frames messages in 64-byte units that is most of the message.
        assert_ne!(
            ct1[..64],
            ct3[..64],
            "only the tail of the keystream depends on the AAD"
        );

        // Determinism: the same query twice is the same ciphertext, which is what SIV's
        // degradation statement allows the adversary to see.
        let (ct1_again, tag1_again) = encrypt(&key, &nonce, aad, &m1).unwrap();
        assert_eq!((ct1_again, tag1_again), (ct1.clone(), tag1));

        // The in-place entry point has its own copy of the wiring, so it gets the same
        // check: a regression that put the tag-independent keystream there would be
        // invisible to the attached-path assertions above.
        let mut buf_a = m1.to_vec();
        let mut buf_b = m1.to_vec();
        let tag_a = encrypt_in_place_detached(&key, &nonce, aad, &mut buf_a).unwrap();
        let tag_b = encrypt_in_place_detached(&key, &nonce, &other_aad, &mut buf_b).unwrap();
        assert_eq!(tag_a, tag1, "the two entry points must agree");
        assert_ne!(tag_b, tag_a);
        assert_ne!(
            buf_a, buf_b,
            "in place: the AAD does not reach the keystream either"
        );
        assert_ne!(buf_a[..64], buf_b[..64], "in place: only the tail moved");

        // And the pairs above are usable, so the assertions are about real ciphertexts
        // rather than about a broken harness.
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct1, &tag1).unwrap(),
            m1.as_slice()
        );
        assert!(decrypt(&key, &nonce, &other_aad, &ct1, &tag1).is_err());
        assert_eq!(
            decrypt(&key, &nonce, aad, &buf_a, &tag_a).unwrap(),
            m1.as_slice()
        );
    }

    /// **Lemma S2**, at the value level: for one `(K, N)`, the key-material block is at a
    /// different point of ChaCha20's domain than XChaCha20-Poly1305's first data block.
    ///
    /// Both schemes call `HChaCha20(K, N[0..16])` and then continue with a 12-byte nonce at
    /// counter 0. The draft's schemes leave that nonce's first four bytes as NUL padding; this
    /// crate puts `SUBKEY_DOMAIN` there. The two ChaCha20 evaluations are therefore at
    /// *different points of the domain* — a structural separation — rather than at the same
    /// point with a coincidence that has not happened yet, which is what a scheme relying on
    /// "the keys differ" would have. The integration test
    /// (`tests/construction_inventory.rs`) pins the same lemma from outside the crate, where
    /// only the constants are reachable; this one compares the blocks.
    #[test]
    fn the_key_material_block_is_not_xchacha20_poly1305s_first_block() {
        for i in 0..8u8 {
            let mut key = [0x5Au8; 32];
            key[0] = i;
            let mut nonce = [0xA5u8; NONCE_LEN];
            nonce[16] = i.wrapping_mul(3);

            // Both schemes derive the subkey the same way (draft-irtf-cfrg-xchacha §2.2).
            let subkey = hchacha20(&key, &nonce[0..16].try_into().unwrap());

            // XChaCha20 / XChaCha20-Poly1305: 12-byte nonce = 0^4 || N[16..24].
            let mut draft_nonce = [0u8; 12];
            draft_nonce[4..12].copy_from_slice(&nonce[16..24]);
            let draft_block = chacha20_block(&subkey, 0, &draft_nonce);

            // This crate: SUBKEY_DOMAIN || N[16..24].
            let mut xsi_nonce = [0u8; 12];
            xsi_nonce[0..4].copy_from_slice(&SUBKEY_DOMAIN);
            xsi_nonce[4..12].copy_from_slice(&nonce[16..24]);
            assert_ne!(
                xsi_nonce, draft_nonce,
                "the derivation nonce is the NUL-padded draft one (trial {i})"
            );
            let xsi_block = chacha20_block(&subkey, 0, &xsi_nonce);

            assert_ne!(
                xsi_block, draft_block,
                "the key-material block equals XChaCha20-Poly1305's first keystream block for \
                 (K, N) = (trial {i}): the two nonces differ in four fixed bytes, so equal \
                 keystreams would mean two distinct ChaCha20 states collide under the \
                 feed-forward map `P(state) + state` — ChaCha20's round function is a \
                 permutation, but this output map is not one, and this check is a concrete \
                 trial rather than a proof the collision cannot happen"
            );

            // And the split of the block is what the derivation uses: the two halves are
            // the inner and outer tag keys (the encryption seed comes from counter 1),
            // with nothing shared between the uses beyond being two halves of one
            // pseudorandom block (Theorem 1 in SECURITY-ANALYSIS.md).
            let mut k_in = [0u8; 32];
            let mut k_out = [0u8; 32];
            let mut _enc_seed = [0u8; 32];
            derive_material(&key, &nonce, &mut k_in, &mut k_out, &mut _enc_seed);
            let mut rebuilt = [0u8; 64];
            rebuilt[..32].copy_from_slice(&k_in);
            rebuilt[32..].copy_from_slice(&k_out);
            assert_eq!(
                rebuilt, xsi_block,
                "the material block is not what it is split from"
            );
        }
    }

    /// The public API's display and borrow spellings, which no behavioural test reaches
    /// for the two failure-only `Error` variants (there is no input that triggers
    /// `MessageTooLong`/`AadTooLong` in a test) and which no test used for several
    /// `Plaintext`/`Key` impls. The coverage floor reads `src/lib.rs` line coverage, and
    /// these are real spellings a caller can use, so they are exercised rather than
    /// exempted.
    #[test]
    fn public_api_display_and_borrows() {
        use alloc::string::ToString;
        assert_eq!(
            Error::MessageTooLong.to_string(),
            "message exceeds the maximum supported length"
        );
        assert_eq!(
            Error::AadTooLong.to_string(),
            "associated data exceeds the maximum supported length"
        );
        assert_eq!(
            Error::AllocationFailed.to_string(),
            "a required buffer could not be allocated"
        );
        assert_eq!(
            Error::AuthenticationFailed.to_string(),
            "authentication failed"
        );

        let pt = Plaintext(b"hello".to_vec());
        assert!(!pt.is_empty());
        assert_eq!(pt.len(), 5);
        assert_eq!(pt.as_slice(), b"hello");
        let borrowed: &[u8] = pt.as_ref();
        assert_eq!(borrowed, b"hello");
        assert!(pt == *b"hello");
        assert!(pt == b"hello");
        assert!(pt == b"hello".as_slice());
        assert!(pt == b"hello".to_vec());
        let other = Plaintext(b"hello".to_vec());
        assert!(pt == other);
        // The by-reference spelling uses `PartialEq<&Plaintext>`, which is one of the
        // impls this test exists to exercise; clippy's `op_ref` prefers the value form.
        #[allow(clippy::op_ref)]
        {
            assert!(pt == &other);
        }
        assert!(Plaintext(Vec::new()).is_empty());

        let key = Key::from_bytes([0x11; KEY_LEN]);
        let key_ref: &[u8; KEY_LEN] = key.as_ref();
        assert_eq!(*key_ref, [0x11; KEY_LEN]);
        assert_eq!(&*key, &[0x11; KEY_LEN]);
    }

    /// Every `ultra` rejection arm, driven by a real disagreement.
    ///
    /// Each gate has two arms, and the second is only reachable when the two comparison
    /// shapes disagree — which is why `test_fault` has a mode for it. What each case
    /// asserts is the arm's contract, not merely that an error came back: the error is
    /// `AuthenticationFailed`, and the in-place entry points leave the caller's buffer
    /// zeroized.
    #[test]
    #[cfg(feature = "ultra")]
    fn every_rejection_arm_refuses_and_wipes() {
        use crate::test_fault::{
            BREAK_SLICE_FOLD, BREAK_TAG_FOLD, CORRUPT_CIPHERTEXT, CORRUPT_TAG, OFF,
        };

        let key = [0x21u8; 32];
        let nonce = [0x43u8; NONCE_LEN];
        let aad = b"fault-injection aad";
        let msg: Vec<u8> = (0..96usize).map(|i| (i % 251) as u8).collect();

        // The allocating entry point: the tag gate's first arm, the ciphertext gate's
        // first arm, and each gate's second arm.
        for mode in [
            CORRUPT_TAG,
            CORRUPT_CIPHERTEXT,
            BREAK_TAG_FOLD,
            BREAK_SLICE_FOLD,
        ] {
            crate::test_fault::set(mode);
            let err = encrypt(&key, &nonce, aad, &msg)
                .err()
                .unwrap_or_else(|| panic!("encrypt accepted a disagreement under mode {mode}"));
            assert!(
                matches!(err, Error::AuthenticationFailed),
                "mode {mode} must refuse with AuthenticationFailed, not {err:?}"
            );
        }
        crate::test_fault::set(OFF);

        // The in-place entry point: the same four modes, and the buffer must not survive.
        for mode in [
            CORRUPT_TAG,
            CORRUPT_CIPHERTEXT,
            BREAK_TAG_FOLD,
            BREAK_SLICE_FOLD,
        ] {
            let mut buf = msg.clone();
            crate::test_fault::set(mode);
            let err = encrypt_in_place_detached(&key, &nonce, aad, &mut buf)
                .err()
                .unwrap_or_else(|| {
                    panic!("encrypt_in_place_detached accepted a disagreement under mode {mode}")
                });
            assert!(
                matches!(err, Error::AuthenticationFailed),
                "mode {mode} must refuse with AuthenticationFailed, not {err:?}"
            );
            assert!(
                buf.iter().all(|b| *b == 0),
                "mode {mode}: a witness rejection must zeroize the caller's buffer"
            );
        }
        crate::test_fault::set(OFF);

        // And with the mode off, the same calls succeed — so the refusals above are the
        // disagreement and not a broken build.
        let (ct, tag) = encrypt(&key, &nonce, aad, &msg).unwrap();
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct, &tag).unwrap().as_slice(),
            msg
        );
    }

    /// The same arms in the opt-in revisions, which carry their own gates.
    #[test]
    #[cfg(all(feature = "ultra", feature = "v04"))]
    fn every_v04_rejection_arm_refuses_and_wipes() {
        use crate::test_fault::{
            BREAK_SLICE_FOLD, BREAK_TAG_FOLD, CORRUPT_CIPHERTEXT, CORRUPT_TAG, OFF,
        };
        let key = [0x21u8; 32];
        let nonce = [0x43u8; NONCE_LEN];
        let aad = b"fault-injection aad";
        let msg: Vec<u8> = (0..96usize).map(|i| (i % 251) as u8).collect();

        for mode in [
            CORRUPT_TAG,
            CORRUPT_CIPHERTEXT,
            BREAK_TAG_FOLD,
            BREAK_SLICE_FOLD,
        ] {
            crate::test_fault::set(mode);
            assert!(
                crate::v04::encrypt(&key, &nonce, aad, &msg).is_err(),
                "v04::encrypt accepted a disagreement under mode {mode}"
            );
            let mut buf = msg.clone();
            assert!(
                crate::v04::encrypt_in_place_detached(&key, &nonce, aad, &mut buf).is_err(),
                "v04::encrypt_in_place_detached accepted a disagreement under mode {mode}"
            );
            assert!(
                buf.iter().all(|b| *b == 0),
                "v04 mode {mode}: a witness rejection must zeroize the caller's buffer"
            );
        }
        crate::test_fault::set(OFF);
    }

    #[test]
    #[cfg(all(feature = "ultra", feature = "v05"))]
    fn every_v05_rejection_arm_refuses_and_wipes() {
        use crate::test_fault::{
            BREAK_SLICE_FOLD, BREAK_TAG_FOLD, CORRUPT_CIPHERTEXT, CORRUPT_TAG, OFF,
        };
        let key = [0x21u8; 32];
        let nonce = [0x43u8; NONCE_LEN];
        let aad = b"fault-injection aad";
        let msg: Vec<u8> = (0..96usize).map(|i| (i % 251) as u8).collect();

        for mode in [
            CORRUPT_TAG,
            CORRUPT_CIPHERTEXT,
            BREAK_TAG_FOLD,
            BREAK_SLICE_FOLD,
        ] {
            crate::test_fault::set(mode);
            assert!(
                crate::v05::encrypt(&key, &nonce, aad, &msg).is_err(),
                "v05::encrypt accepted a disagreement under mode {mode}"
            );
            let mut buf = msg.clone();
            assert!(
                crate::v05::encrypt_in_place_detached(&key, &nonce, aad, &mut buf).is_err(),
                "v05::encrypt_in_place_detached accepted a disagreement under mode {mode}"
            );
            assert!(
                buf.iter().all(|b| *b == 0),
                "v05 mode {mode}: a witness rejection must zeroize the caller's buffer"
            );
        }
        crate::test_fault::set(OFF);
    }

    #[test]
    #[cfg(all(feature = "ultra", feature = "v06"))]
    fn every_v06_rejection_arm_refuses_and_wipes() {
        use crate::test_fault::{
            BREAK_SLICE_FOLD, BREAK_TAG_FOLD, CORRUPT_CIPHERTEXT, CORRUPT_TAG, OFF,
        };
        let key = [0x21u8; 32];
        let nonce = [0x43u8; NONCE_LEN];
        let aad = b"fault-injection aad";
        let msg: Vec<u8> = (0..96usize).map(|i| (i % 251) as u8).collect();

        for mode in [
            CORRUPT_TAG,
            CORRUPT_CIPHERTEXT,
            BREAK_TAG_FOLD,
            BREAK_SLICE_FOLD,
        ] {
            crate::test_fault::set(mode);
            assert!(
                crate::v06::encrypt(&key, &nonce, aad, &msg).is_err(),
                "v06::encrypt accepted a disagreement under mode {mode}"
            );
            let mut buf = msg.clone();
            assert!(
                crate::v06::encrypt_in_place_detached(&key, &nonce, aad, &mut buf).is_err(),
                "v06::encrypt_in_place_detached accepted a disagreement under mode {mode}"
            );
            assert!(
                buf.iter().all(|b| *b == 0),
                "v06 mode {mode}: a witness rejection must zeroize the caller's buffer"
            );
        }
        crate::test_fault::set(OFF);
    }

    /// RFC 8439 §2.3.2: the ChaCha20 block function's known answer, in-crate.
    ///
    /// `CHACHA_CONST` exists in three copies in this crate (here, in `hchacha20_into` and
    /// in `src/witness.rs`). A typo in the witness's copy is caught by its own differential
    /// tests, but one made identically in *both* `src/lib.rs` copies is invisible to the
    /// witness, which never reads them; the out-of-crate anchor is `tools/ref_impl.py`'s
    /// self-check, which only runs when someone regenerates vectors. This is the in-crate
    /// one, over the whole 64-byte block rather than a prefix.
    #[test]
    fn chacha20_block_matches_rfc_8439() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut out = [0u8; 64];
        chacha20_block_into(&key, 1, &nonce, &mut out);
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(
            out, expected,
            "the ChaCha20 block function disagrees with RFC 8439 §2.3.2"
        );
    }
}
