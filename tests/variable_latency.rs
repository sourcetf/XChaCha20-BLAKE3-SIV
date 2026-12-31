//! Variable-latency operations on secrets: an inventory, because nothing else here
//! can see them.
//!
//! ctgrind reports branches and memory indices that depend on poisoned data. A
//! division (or a remainder, or a float operation) has neither: its latency varies
//! *inside* the ALU with the operand's magnitude. The timing screen cannot see it
//! either, and that is measured rather than assumed -- with a division by a
//! secret-derived byte planted inside `decrypt`, the screen reports t = 0.22 / 0.48
//! and passes, because the effect on this CPU is a few cycles against a floor of
//! about seventeen. So no tool in this repository detects that class, and the control
//! has to be a list a human maintains.
//!
//! This test enumerates every `/` and `%` in the non-test source the crate compiles --
//! `src/lib.rs` always, and `src/witness.rs` under `ultra` -- and requires the set to
//! match the table below exactly: a new one fails the test until someone writes down why
//! it is not a secret-dependent latency, and a removed one fails too (so the table cannot
//! rot). It does not read `src/proofs.rs`, which is `#[cfg(kani)]` and compiled out of
//! every run of this suite; its divisions are bounded-model-checking scaffolding. (An
//! earlier header claimed "the crate's non-test source" while reading only `src/lib.rs`,
//! and did not name `src/proofs.rs` as the exclusion; a later one called both scanned
//! files "always-compiled" when `src/witness.rs` is gated on `ultra`.) It says nothing
//! about whether the listed operations are *actually* safe -- it makes them visible, which
//! is the part that can be automated. The operator inventory cannot see a division
//! spelled as a method (`x.wrapping_div(3)`), so `DIVISION_METHODS` below is a second,
//! zero-count tripwire for those names.
//!
//! The same idea covers the crate's control flow, one section down: `CONTROL_FLOW`
//! counts `if` / `while` / `for` / `loop` / `match` in the non-test source. ctgrind
//! is the *evidence* that no branch depends on secret content -- it reports those
//! mechanically -- so that table is not evidence; it is a tripwire so a branch added
//! or removed anywhere in the crate *as one of those keywords* cannot pass unnoticed
//! while the prose in
//! `README.md` and `SECURITY.md` still claims the old count.
mod common;

use std::collections::BTreeSet;

/// `(trimmed source line, why it is not a secret-dependent latency)`.
const ALLOWED: &[(&str, &str)] = &[
    (
        "while i < len && (ptr as usize).wrapping_add(i) % align != 0 {",
        "divides by the *alignment* of `usize`, a compile-time constant, not by anything \
         derived from a key, nonce, AAD or message",
    ),
    (
        "MAX_MSG_SIZE % CHACHA20_BLOCK as u64 == 0,",
        "both operands are constants: this is the build-time binding between the length \
         limit and the ChaCha20 block counter, evaluated by the compiler inside a `const` \
         assertion, so no run-time value -- secret or otherwise -- reaches it",
    ),
    (
        "MAX_MSG_SIZE / CHACHA20_BLOCK as u64 <= u32::MAX as u64 + 1,",
        "the same binding, same reason: `const` context, constant operands, no \
         run-time division at all",
    ),
];

/// Division and remainder spelled as **method calls**, which carry no `/` or `%` glyph
/// for the inventory above to find.
///
/// `x.wrapping_div(3)` divides exactly as much as `x / 3`, with the same
/// magnitude-dependent latency, and nothing else in this repository can see it (the
/// module doc's argument is that no tool detects this class, so the list is the whole
/// control). A list of operator glyphs is not complete while the language also spells
/// division as a method name, so these names are a tripwire with expected count
/// **zero**: as with the operator table there is no allowed entry, and a line that
/// matches has to be audited like any `/`.
///
/// The list is the *complete* stable integer div/rem method family — plain, `_euclid`,
/// the `checked_` / `overflowing_` / `wrapping_` variants of both, `saturating_div`, and
/// `div_ceil` (stable 1.73) — plus the still-unstable `div_floor`, listed so a nightly-only
/// spelling cannot slip in unnoticed. Seven of these were missing once, measured:
/// `let _ = tag[7].div_ceil(3);` on a secret-derived byte sat inside `decrypt` with this
/// tripwire green. It is a tripwire, **not a proof**: a division reached through a generic
/// (an `Integer` trait, `core::ops::Div` by hand), through `next_multiple_of`/`midpoint`
/// (which divide internally but carry no division name), through a macro that expands to
/// `/`, or through a helper in another crate is not covered — the inventory above and this
/// list only make the spellings a human would write visible.
const DIVISION_METHODS: &[&str] = &[
    "div_euclid(",
    "div_ceil(",
    "div_floor(",
    "rem_euclid(",
    "wrapping_div(",
    "wrapping_div_euclid(",
    "wrapping_rem(",
    "wrapping_rem_euclid(",
    "checked_div(",
    "checked_div_euclid(",
    "checked_rem(",
    "checked_rem_euclid(",
    "overflowing_div(",
    "overflowing_div_euclid(",
    "overflowing_rem(",
    "overflowing_rem_euclid(",
    "saturating_div(",
];

/// `(keyword, occurrences in the non-test source)` — `src/lib.rs`.
///
/// Read this with the caveat above: it is a tripwire, not a proof. Every branch here
/// was audited by hand to depend on a length, an alignment, a CPU feature, an enum
/// variant, or the accept/reject decision -- never on the content of a key, nonce,
/// AAD or message -- and ctgrind is what checks that mechanically. The `for` and
/// `while` counts are dominated by the fixed-trip-count loops of the ChaCha20 and
/// BLAKE3 permutations, whose trip counts come from block sizes.
///
/// When one of these numbers changes: look at the branch, decide what it depends on,
/// and update this table, `README.md`, `SECURITY.md` and `tests/README.md` together.
///
/// What the numbers are made of, so a change can be read against this list:
///
/// * the decision function itself: two gate branches, no loops, no `match` (see
///   `tests/decision_scope.rs`, which holds that shape);
/// * six `if decision*.is_err()` checks: the fail-closed shape, on all three call sites --
///   the two decrypt entry points and, under `ultra`, `encrypt`'s cross-check of its own tag
///   against the witness. These *do* depend on the secret-derived accept/reject decision;
///   what makes them constant-time is that each arm writes a *constant* discriminant into
///   the slot rather than a value selected from the condition, so memcheck sees no taint on
///   the branch and the outcome bit they reveal is the one the mode is designed to reveal
///   anyway. They are listed rather than suppressed because they are a branch on that bit;
/// * `decrypt_bounded`'s length check, `decrypt_in_place_detached`'s (which wipes the
///   caller's buffer before returning — see that function's docs), and the `MAX_MSG_SIZE`
///   checks in `derive_tag`: lengths, which are public;
/// * the `locked` module: `Page` allocation, `LockedKey::new`, `lock_range`'s
///   alignment, and `page_size()`'s auxv walk. Every branch there tests a public fact
///   -- a `/proc` open, a full auxv entry, `AT_PAGESZ`, a plausible page size, a
///   syscall result -- and none is reached with secret data in hand (the arithmetic is
///   on addresses, which are not secret);
/// * `random::fill` (branches on whether the OS entropy source succeeded, a public fact
///   about the environment, and its arms are what zero the buffer on the error path);
/// * the `derive_tag` window `match`, on the public message/AAD lengths;
/// * `x86_simd`/`aarch64_simd` CPU-feature detection and the scalar fallback: a CPU fact,
///   and `usize` width (there is no `soft_impl` module in `src/`);
/// * the fallible-allocation and slice-copy helpers, on lengths.
///
/// History, because this tripwire has moved repeatedly and been right each time. The
/// early moves (15 -> 14 when the two `#[cfg]`-selected `accept_or_reject` definitions
/// were merged into one body, back to 15 when `decrypt_bounded`'s bound check was
/// added, 15 -> 17 when the caller's accept branch became two serial reject-first
/// checks) are in `git log` on this file. The most recent moves: the `locked` module and
/// the `ultra` witness took it to 34; moving the witness into its own file --
/// `src/witness.rs`, inventoried on its own below -- while folding its agreement into
/// the existing gate took it back to 30; and 30 -> 31 when `encrypt`'s cross-check
/// against the witness stopped being a comparison-then-branch at the call site and went
/// through `accept_or_reject` like the decrypt side (-1 for that `if`, +2 for the
/// fail-closed checks that replace it, which is the count now).
///
/// `for` moved 28 -> 26 without a loop changing: the scanner was counting the `for` in
/// `unsafe impl Send for LockedKey` and in `impl<const N: usize> PartialEq<…> for Plaintext`
/// as keywords, because its skip test was `starts_with("impl ")`. Both are impl headers, not
/// loops; [`is_impl_header`] now recognises all three spellings, and the four phantom counts
/// are gone.
///
/// `if` moved 31 -> 34 when `locked` gained `deny_debugging`/`is_dumpable`: two `if !ok(…)`
/// returns and one `if !ok(v) { … } else { … }`, every one of them branching on a **syscall
/// return value** (an errno, a public fact about the environment) and never on key, nonce,
/// AAD or message content — the same class as `random::fill`'s error branch above.
///
/// `if` 34 -> 35 when `LockedKey` gained its integrity check: one branch on the result of a
/// **constant-time comparison** of the page's stored tag against a recomputed one. Its outcome
/// is a property of the *page* — whether the hardware corrupted it — and not of any key, nonce,
/// AAD or message, which is the same publicness argument as the decision itself.
///
/// `if` 35 -> 36 and `match` 5 -> 7 when the allocation-failure paths changed: `derive_tag`
/// tries its contiguous buffer with `try_reserve_exact` and falls back to the three-part hash
/// when the allocator refuses (one `if`), and `decrypt_in_place_detached` matches each of
/// `ultra`'s two allocations so the failure arm can zeroize the caller's buffer before
/// returning `Err(AllocationFailed)` (two `match`es). Every one of the three branches tests
/// **whether the allocator could satisfy a request this call just made** — a public fact about
/// the process's memory, never key, nonce, AAD or message content — the same class as
/// `random::fill`'s errno branch above.
///
/// `if` 36 -> 37 when `unlock_range` stopped restoring `MADV_DODUMP` on a refused `munlock`:
/// the new branch is the **return value of the `munlock` syscall**, the same public class as
/// the errno branches above (and the reason it exists: restoring the advice after a refused
/// unlock left a page locked *and* dumpable, which an audit reproduced under a syscall
/// filter).
///
/// `if` 37 -> 38 when `decrypt_in_place_detached` started wiping the caller's buffer on a
/// *length* error too: the new branch is `check_lengths`'s `Err`, a public fact about the
/// buffer and AAD lengths, and it exists so the documented "on failure the buffer is
/// zeroized" is unconditional (an audit found the length arm returning without the wipe
/// every other failure path performed).
///
/// `if` 38 -> 39 when `x86_simd::has_avx2` stopped reading CPUID leaf 7 before leaf 0's
/// maximum basic leaf had been checked: the new branch tests a **CPU fact** — the highest
/// basic CPUID leaf the CPU implements — the same class as the feature-bit tests beside
/// it, and it is never reached with secret data in hand. On a CPU with AVX but no leaf 7
/// (Sandy/Ivy Bridge), `CPUID.(EAX=7)` returns the highest supported leaf's data instead
/// of the leaf-7 feature bits, so reading bit 5 there claimed AVX2 and the first kernel
/// call took SIGILL — an availability defect, not a wrong answer.
///
/// `if` 39 -> 41 and `match` 7 -> 9 when that decision moved into the pure
/// `avx2_from_cpuid`: the `xcr0` and `leaf7_ebx` `match`es are the "the caller did not
/// supply it" arms, and the two `if`s are the XCR0 and leaf-7 checks — the same CPU facts
/// as before, now in a function a table test can pin without the hardware. No new class of
/// branch, and no new data reaching a comparison.
///
/// `if` 41 -> 44 and `loop` 0 -> 1 when `locked_bytes` stopped assuming
/// `/proc/self/status` fits one 4 KiB read: the loop reads until EOF, retrying `EINTR`
/// and refusing an unbounded stream, and the three `if`s are its return-value checks.
/// They depend on the read result and a fixed buffer bound, never on key, nonce, AAD or
/// message content.
///
/// `if` 44 -> 46 and `loop` 1 -> 2 when `page_size` became fail-closed: one `if` tests the
/// cached value, one tests the `EINTR` return of the auxv read, and the read is inside a
/// second `loop`. These depend on a public kernel fact and a syscall result, not on
/// secret content.
///
/// `if` 46 -> 47, `while` 10 -> 14 and `for` 26 -> 25 when `locked_bytes` switched from
/// UTF-8 line parsing to `parse_vmlck`: the `for line in text.lines()` and its
/// `if let Some(rest)` were replaced by four `while`s (line scan, spaces, digits,
/// accumulation) and the line-start/empty-field checks. All are boundary tests on a
/// public buffer, and none reads key, nonce, AAD or message content.
///
/// `if` 47 -> 48 when `LockedKey::new` began rejecting unsupported targets before
/// allocating its page: that branch tests a compile-time constant, not secret content.
/// `if` 48 -> 49 when `lock_range`'s failure rollback began checking the `munlock`
/// result before restoring `MADV_DODUMP`: a syscall-result branch, not secret content.
/// `if` 49 -> 50 when `locked_bytes` switched to fallible `Vec::try_reserve`, a branch
/// on allocation success, not secret content.
/// `if` 50 -> 51 when `chacha20_apply` began checking that a `Separate` input is the same
/// length as its output buffer -- the precondition `xor_or_copy` slices on. That branch
/// tests an enum variant and a length, not secret content.
/// `loop` 2 -> 3 when `locked_bytes` gained the bounded `EINTR` retry: the read-to-EOF
/// loop now wraps a small retry loop, whose exit test compares a retry counter against a
/// constant, so it turns on whether a syscall made progress, never on the content of a
/// key, nonce, AAD or message. `page_size`'s bound is a term of its own exit test, so it
/// adds no `if` there either -- the count is unchanged.
///
/// `if` 51 -> 52 when `decrypt_bounded_with_aad` gained its pre-allocation AAD bound:
/// the new branch compares the AAD length against the caller's `max_aad`, a public
/// length, the same class as `decrypt_bounded`'s ciphertext check. Its remaining work
/// is delegated to `decrypt_bounded`, so no other count moves.
/// `if` 52 -> 53 when `blake3_keyed_multi` gained the short-output fast path: the
/// branch tests `out.len() <= 32`, the *caller's* requested output length -- a public
/// length fixed by the construction (32 for the inner digest and the direct-derivation
/// material, 44 for the KDF, 65 for the tag), never anything derived from a key, nonce,
/// AAD or message. ctgrind checks that mechanically.
/// `for` 25 -> 26 when the x86_64 single-block ChaCha20 tail kernel (`x86_simd::block1`)
/// was added: its one loop is the fixed ten double rounds of ChaCha20, the same
/// public-constant trip count as the scalar and wide kernels' round loops.
/// `if` 45 -> 46 when `chacha20_apply`'s SSE2 256-byte block gained its `n - off >= 256` gate
/// so a short message does not zero-fill and wipe a scratch the loop never writes: a
/// test on the message length, the same public-length class as the loop condition it
/// mirrors.
/// `if` 46 -> 47 when the aarch64 NEON 256-byte scratch gained the same public-length
/// `n >= 256` gate, so short messages take the identical tail path without zeroing/wiping
/// an unused scratch.
/// `if` 47 -> 48 when `Page::drop` gained its `if self.locked` release guard: the flag is
/// set only after `lock_range` succeeds and cleared after the normal unlock, so this
/// branch depends on the page's public lock state, never on key, nonce, AAD or message
/// content.
/// `for` 26 -> 29 and `match` 7 -> 8 when the AVX2 512-byte helper `xor_or_copy_512`
/// was added: its three fixed 16-iteration loops (one per `Input` variant, over a
/// 512-byte keystream in 32-byte vectors) and its `match` on the input enum depend only
/// on public message length and the variant chosen by the entry point, never on key,
/// nonce, AAD or message content.
const CONTROL_FLOW: &[(&str, usize)] = &[
    // 48 -> 50 `if` on 2026-12-31 when the WebAssembly ChaCha20 SIMD128 backends
    // (`wasm32_simd` on wasm32 and `wasm64_simd` on clang-enabled wasm64) were added:
    // the two `if n - off >= 128` range gates in `chacha20_apply` (public message
    // length, mirroring the x86/NEON `>= 256`/`>= 512` gates above). Inside
    // `wasm32_simd::blocks2_xor` the `match input` arms lower to straight-line
    // loads/stores or selects rather than keyword `if`. None touches key, nonce,
    // AAD or plaintext bytes.
    ("if", 50),
    // 16 -> 18 `while`: the two `while off + 128 <= n` loops in `chacha20_apply`
    // (one for wasm32's `blocks2_xor`, one for wasm64's), each bounded by the
    // public output length `n` and advancing the counter by `wrapping_add(2)`.
    ("while", 18),
    // 29 -> 33 `for`: `wasm32_simd` adds four loops: two `for _ in 0..10` fixed
    // double-round loops (one in `blocks2_xor`, one in `block1`), one
    // `ks.iter().enumerate()` loop writing the eight vectors of a 128-byte pair,
    // and `clear_vecs`'s `for item in v.iter_mut()` loop over a fixed-size stack
    // array (8 elements in `blocks2_xor`, 4 in `block1`). All trip counts are
    // compile-time constants, never secret data.
    ("for", 33),
    ("loop", 3),
    // 8 -> 11 `match`: two `match input` selectors on the public `Input` enum
    // (`Separate` / `InPlace` / `Keystream`) in `chacha20_apply`'s wasm32 and
    // wasm64 loops, plus one `match input` on `Option<*const u8>` in
    // `wasm32_simd::blocks2_xor` choosing XOR-into-output versus raw keystream
    // (`Input::Keystream`). All match on public variant/option tags, never bytes.
    ("match", 11),
];

/// The same table for `src/v03.rs`, which holds the six `v0.3` entry points since the
/// crate root's names moved to `v0.6`. Separate because the file is separate, and because
/// the counts are the entry points' own: the rejection arms, the length checks and the
/// allocation arms, none of which depend on key, nonce, AAD or message content.
const V03_CONTROL_FLOW: &[(&str, usize)] = &[
    // 13 `if`: the length checks, the allocation arms and the four `ultra` rejection
    // checks of each of the three gates the six entry points carry (encrypt's tag gate,
    // encrypt's ciphertext gate and the in-place encrypt's combined gate), plus the
    // decrypt side's two gates. Every one of them branches on the decision slots or on a
    // public length, never on key, nonce, AAD or message content.
    ("if", 13),
    ("while", 0),
    ("for", 0),
    ("loop", 0),
    ("match", 2),
];

/// The same table for `src/witness.rs`, the `ultra` build's independent second
/// implementation.
///
/// Separate because the file is separate, and because the *reason* the counts are safe
/// is different in kind: this file is a from-scratch ChaCha20/BLAKE3 written to be
/// checked against the crate's, so what it must not do is branch on key, nonce, AAD or
/// message *content*. Its loops run over block indices and chunk boundaries (lengths,
/// hence public) and its branches are length and boundary tests:
///
/// * `if` 4: `build_schedule` (`r == 0` while deriving the compile-time permutation
///   table -- evaluated by rustc, never at runtime), `ChunkState::start_flag` (is this
///   the chunk's first block -- a counter), `ChunkState::update` (is the block buffer
///   full) and `Hasher::update` (is the chunk buffer full);
/// * `while` 8: `build_schedule`'s two compile-time `7`/`16` loops (const-evaluated),
///   `keystream_xor`'s block loop, `ChunkState::update`'s outer loop and its
///   direct full-block streaming loop (guarded by `block_len == 0`,
///   `blocks_compressed < 15` and `input.len() > BLAKE3_BLOCK` -- all public
///   counters and lengths), `Hasher::add_chunk_cv`'s carry loop, `Hasher::update`
///   and `finalize_xof`'s CV-stack merge loop;
/// * `for` 17 (plus one `impl Drop for Output` header that the scanner skips): the `for`
///   loops of `wipe`/`wipe_words` (constant buffer lengths), `chacha_block_words` and
///   `hchacha20` (10 double rounds each), `block` and `hchacha20` output packing,
///   `keystream_xor`'s word and tail-byte XOR over the public `take` (at most 64), the
///   HChaCha20 key/nonce word unpacking, `words_from_le_bytes` (16 words),
///   `root_output_bytes`'s three packing loops (output slice length is public),
///   `Hasher::new_keyed` (8 key words), `wipe_state` (CV stack length) and `keyed_xof`
///   (number of caller-supplied slices). Trip counts are compile-time constants or
///   public lengths; `add_chunk_cv`'s carry loop runs once per trailing zero of the
///   public chunk count.
///
/// The one thing to check when this changes: an early return or a branch on a *byte of
/// state* rather than on a boundary or counter. There is none today (`keystream_xor`
/// uses a tail slice `[used..]` rather than an `if` on `take`, so the `if` count did not
/// grow for the tail-byte handling).
const WITNESS_CONTROL_FLOW: &[(&str, usize)] = &[
    ("if", 4),
    ("while", 8),
    ("for", 17),
    ("loop", 0),
    ("match", 0),
];

/// The same table for `src/masking.rs` (feature `masking`), the first-order
/// Boolean-masked engine. Every branch here is on a public length, block/chunk
/// boundary, byte index or the accept/reject decision; none branches on a secret
/// share word's value. `match` is zero.
const MASKING_CONTROL_FLOW: &[(&str, usize)] = &[
    ("if", 15),
    ("while", 5),
    ("for", 21),
    ("loop", 0),
    ("match", 2),
];

/// Replace every `"..."` literal with nothing, so a `/` inside one is not counted.
fn strip_string_literals(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut in_literal = false;
    let mut escaped = false;
    for c in code.chars() {
        if in_literal {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_literal = false;
            }
            continue;
        }
        if c == '"' {
            in_literal = true;
        } else {
            out.push(c);
        }
    }
    out
}

/// Every `/` or `%` in `line` that is code rather than a comment or a doc comment.
fn has_division(line: &str) -> bool {
    // String literals are removed *first*: `b"/proc/self/status\0"` is a path, not a
    // division, and a `//` inside a literal would otherwise cut the rest of the line at
    // the comment marker and hide a real `/` written after it.
    let code = strip_string_literals(line);
    let code = code.split("//").next().unwrap_or("");
    let b: Vec<char> = code.chars().collect();
    for (i, c) in b.iter().enumerate() {
        if *c != '/' && *c != '%' {
            continue;
        }
        let prev = if i == 0 { ' ' } else { b[i - 1] };
        let next = if i + 1 == b.len() { ' ' } else { b[i + 1] };
        // Skip comment markers. `next == '='` used to be in this list, which meant a
        // *compound assignment* (`x /= n`, `x %= n`) was invisible to the inventory --
        // and `/=` divides just as much as `/` does. The marker case that matters is
        // `//` and `/*`, handled by `prev`.
        if prev == '*' || prev == '/' || next == '*' || next == '/' {
            continue;
        }
        return true;
    }
    false
}

/// The non-test source of `text`: everything outside the body of its `#[cfg(test)] mod
/// tests` module, wherever that module sits in the file.
///
/// The obvious way to get this — truncate at the first `mod tests {` — hides code that is
/// textually *after* the module, because the cut is at the module's first line, not at its
/// closing brace: a production function appended below the test module (legal Rust, compiled
/// in normal builds) is skipped entirely. Measured: one production helper appended *after*
/// the test module, carrying a division, a method-form division and an `if` and reached
/// through `core::hint::black_box` (`pub`, so it is not dead code), left all three scans here
/// green — the `/`/`%` inventory, the `DIVISION_METHODS` tripwire and the control-flow
/// table. It also hid a `mod tests {` *mentioned in a comment* before the real one, since
/// the old `find` ran on the raw text; stripping comments and literals first removes that.
///
/// This finds the module on the stripped text, requires it to carry `#[cfg(test)]`,
/// brace-matches its body (braces inside comments and string literals are already gone,
/// so they cannot unbalance the count), and removes exactly the body and the module's own
/// `#[cfg(test)]` attribute — blanking those lines rather than deleting them, so line
/// numbers in the scans' failure messages keep pointing at the source. Everything else,
/// before *and* after the module, is what the scans read.
///
/// What the scans read is then further restricted to source a consumer's build compiles:
/// [`blank_cfg_test_items`] blanks every remaining `#[cfg(test)]`-attributed item, and
/// this function asserts no `#[cfg(test)]` survives. That invariant falls out of the
/// function's own definition — everything left is non-test source — and it closes the
/// second-module planting: a `#[cfg(test)] mod planting { … }` beside the real test module
/// carrying a division or a branch left the inventories here green while the real
/// statement was deleted, because the planted text lies outside the one module body this
/// cut removed.
///
/// Takes `text` rather than reading `src/lib.rs` directly because this file scans both
/// `src/lib.rs` and `src/witness.rs`.
fn non_test_source_of(text: &str) -> String {
    let stripped = strip_comments(text);
    // A file without an in-file test module (`src/v03.rs`, whose tests live in
    // `src/lib.rs`'s module and in `tests/`) is scanned whole.
    let Some(at) = stripped.find("mod tests {") else {
        return stripped;
    };
    assert_eq!(
        stripped.matches("mod tests {").count(),
        1,
        "the scanned file holds more than one `mod tests {{`: which one is the test \
         module, and what the scan cut, would be ambiguous"
    );
    let before = stripped[..at].trim_end();
    assert!(
        before.ends_with("#[cfg(test)]"),
        "the scanned `mod tests {{` is not `#[cfg(test)]`: it is production code being \
         mistaken for the test module, so the scan would skip it"
    );
    // The attribute goes with the body: it is `#[cfg(test)]`, so it is not text a
    // consumer's build compiles either, and keeping it would trip the invariant below.
    let attr_start = before.len() - "#[cfg(test)]".len();
    let open = at + "mod tests {".len() - 1;
    let mut depth = 0usize;
    let mut close = None;
    for (i, c) in stripped[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close.expect("the test module's body is unterminated");
    let mut out = String::with_capacity(stripped.len());
    out.push_str(&stripped[..attr_start]);
    for _ in 0..stripped[attr_start..=close].matches('\n').count() {
        out.push('\n');
    }
    out.push_str(&stripped[close + 1..]);
    // Everything left must be non-test source. The crate's *other* `#[cfg(test)]` items
    // (`test_counters`, `extern crate std`, the `flip_byte_for_test` impl, the counter
    // call in `derive_tag`) do not ship either, and a test-gated item left in the scan is
    // exactly the planting surface: a division or a keyword inside one would enter these
    // inventories as production code.
    let out = blank_cfg_test_items(&out);
    match crate::common::find_cfg_test_attribute(&out, 0) {
        None => {}
        Some((at, _, false)) => panic!(
            "a `#[cfg(test)]` at byte {at} of the cut source survived the blanking pass; \
             the cut is no longer non-test source and the inventories below cannot be \
             trusted"
        ),
        Some((at, _, true)) => panic!(
            "the scanned file carries an inner `#![cfg(test)]` at byte {at}: it gates the \
             enclosing block rather than an item, so this scanner cannot blank the right \
             span; rewrite it as `#[cfg(test)]` on the item it gates"
        ),
    }
    out
}

/// `source` with every `#[cfg(test)]`-attributed **item** blanked to spaces (newlines
/// kept, so line numbers stay comparable): the test-only text that lies outside the one
/// `mod tests` module.
///
/// The item's extent is found by skipping any further attributes, then taking the first
/// `{` (brace-matched, so a `;` inside the item's body cannot end it) or the first `;`
/// outside parentheses and brackets. What this does **not** cover is spelled out where the
/// result is asserted: only the plain `test` predicate is matched (`all(test, …)`,
/// `cfg_attr(test, …)` are not), and the item must end in a brace block or a `;`. A shape
/// this cannot blank is not silently kept: the caller's assertion rejects any surviving
/// `#[cfg(test)]`, and an item whose extent cannot be found is a panic, not a skip.
fn blank_cfg_test_items(source: &str) -> String {
    let mut out = source.as_bytes().to_vec();
    let mut from = 0usize;
    while let Some((start, close, inner)) = crate::common::find_cfg_test_attribute(source, from) {
        if inner {
            // An inner attribute gates its enclosing block, so there is no item span to
            // blank; the caller rejects the source rather than cutting the wrong thing.
            break;
        }
        let end = cfg_test_item_end(source, close);
        for byte in &mut out[start..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        from = end;
    }
    String::from_utf8(out).expect("blanking whole spans between ASCII tokens keeps valid UTF-8")
}

/// The byte just past the item the `#[cfg(test)]` attribute ending at `close` applies to:
/// the matching `}` of its body, or its terminating `;`.
fn cfg_test_item_end(source: &str, close: usize) -> usize {
    let mut at = close;
    // Further attributes can sit between this one and the item (`#[cfg(test)] #[inline]
    // fn …`).
    loop {
        let rest = &source[at..];
        let trimmed = rest.trim_start();
        at += rest.len() - trimmed.len();
        if trimmed.starts_with("#[") || trimmed.starts_with("#![") {
            let open = source[at..].find('[').map_or(at, |n| at + n + 1);
            at = source[open..].find(']').map_or(open, |n| open + n + 1);
        } else {
            break;
        }
    }
    let mut depth = 0i64;
    for (n, c) in source[at..].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' if depth == 0 => {
                // The item's body: brace-match it.
                let open = at + n;
                let mut inner = 0i64;
                for (m, c) in source[open..].char_indices() {
                    match c {
                        '{' => inner += 1,
                        '}' => {
                            inner -= 1;
                            if inner == 0 {
                                return open + m + 1;
                            }
                        }
                        _ => {}
                    }
                }
                panic!("the `#[cfg(test)]` item at byte {at} has an unterminated body");
            }
            ';' if depth == 0 => return at + n + 1,
            _ => {}
        }
    }
    panic!(
        "the `#[cfg(test)]` attribute ending at byte {close} has no `{{` or `;` \
         terminating the item it attributes, so this scanner cannot blank that item; a \
         test-gated item left in the scan is text a consumer's build never compiles"
    );
}

/// `text` with `//` line comments and `/* … */` block comments removed, and string-literal
/// contents blanked so nothing inside one is scanned.
///
/// [`has_division`] and [`count_keyword`] already handle `//` and string literals per line,
/// but neither can see a `/* … */` block: a division or a branch moved into one kept its
/// line in the inventory. Removing comments (and blanking literal contents) before the
/// per-line scans closes that. `libtest` cannot share items between test binaries, so the
/// scanner is copied from `tests/decision_scope.rs`, `tests/counter_range.rs`,
/// `tests/ultra.rs` and `tests/locked.rs` rather than imported. [`non_test_source_of`]
/// above uses it the same way those files' cut helpers do.
fn strip_comments(text: &str) -> String {
    #[derive(PartialEq)]
    enum Mode {
        Code,
        Line,
        /// Inside a block comment, with its **nesting depth**: Rust block comments
        /// nest, and a scanner that exits at the first `*/` reads the rest of the
        /// comment as code and can then be pushed into `Str` by a quote inside it,
        /// which *hides real code that follows*. Measured before this depth was
        /// tracked: a `/* /* */ " */`-wrapped division and a keyword wrapped the same
        /// way were invisible to both inventories in this file.
        Block(usize),
        Str,
        /// Inside a raw string (`r"…"`, `r#"…"#`), whose contents are dropped.
        RawStr(u8),
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut mode = Mode::Code;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        match mode {
            Mode::Code => {
                if c == b'/' && b.get(i + 1) == Some(&b'/') {
                    mode = Mode::Line;
                    i += 2;
                } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
                    mode = Mode::Block(1);
                    i += 2;
                } else if let Some((prefix, hashes)) = raw_string_prefix(&b[i..]) {
                    // A raw string (`r"…"`, `r#"…"#`, `br#"…"#`): its contents are
                    // dropped like any other literal's, with the prefix and the closing
                    // quotes kept. Without this the scanner re-enters code mode at the
                    // first `"` inside the string, and the text between two quotes is
                    // scanned as code — `let _ = r#"x" scrub_stack(); "x"#;` used to
                    // satisfy a `scrub_stack();` count while the real call was spelled
                    // with a space.
                    for k in 0..=prefix {
                        out.push(b[i + k] as char);
                    }
                    i += prefix + 1;
                    mode = Mode::RawStr(hashes);
                } else if c == b'\'' {
                    // A char literal is opaque, and this must come before the `"` case:
                    // `'"'` is a char literal whose *closing* quote would otherwise open
                    // `Mode::Str` and swallow the rest of the scan. A lifetime (`&'a`)
                    // and a lone apostrophe have no closing quote, so the look-ahead
                    // tests for one of the two literal shapes and otherwise treats the
                    // `'` as an ordinary byte.
                    let escaped = b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'');
                    if escaped || b.get(i + 2) == Some(&b'\'') {
                        i += if escaped { 4 } else { 3 };
                    } else {
                        out.push('\'');
                        i += 1;
                    }
                } else if c == b'"' {
                    // Keep the opening quote; the contents are dropped in `Mode::Str`
                    // and the closing quote is kept there.
                    out.push('"');
                    mode = Mode::Str;
                    i += 1;
                } else {
                    out.push(c as char);
                    i += 1;
                }
            }
            Mode::Line => {
                if c == b'\n' {
                    out.push('\n');
                    mode = Mode::Code;
                }
                i += 1;
            }
            Mode::Block(depth) => {
                if c == b'/' && b.get(i + 1) == Some(&b'*') {
                    // A nested comment: Rust counts these, so the scanner must too.
                    mode = Mode::Block(depth + 1);
                    i += 2;
                } else if c == b'*' && b.get(i + 1) == Some(&b'/') {
                    mode = if depth == 1 {
                        Mode::Code
                    } else {
                        Mode::Block(depth - 1)
                    };
                    i += 2;
                } else {
                    if c == b'\n' {
                        out.push('\n'); // keep line numbers aligned
                    }
                    i += 1;
                }
            }
            Mode::Str => {
                if c == b'\\' {
                    // A newline escaped this way still ends a source line, so it is
                    // emitted: dropping it makes this output have fewer lines than its
                    // input, and every scan's failure message reports a source line
                    // number from this text (an audit measured a 14-line drift).
                    if b.get(i + 1) == Some(&b'\n') {
                        out.push('\n');
                    }
                    i += 2; // skip the escaped byte (including `\"`)
                } else if c == b'"' {
                    out.push('"');
                    mode = Mode::Code;
                    i += 1;
                } else {
                    // Drop the contents so no byte inside a literal is scanned.
                    if c == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            Mode::RawStr(hashes) => {
                let h = hashes as usize;
                // The terminator is `"` followed by as many `#`s as opened the string;
                // until then every byte (quotes included) is contents, so it is dropped.
                // Newlines are kept so line positions stay comparable.
                if c == b'"'
                    && b.len() >= i + 1 + h
                    && b[i + 1..i + 1 + h].iter().all(|&x| x == b'#')
                {
                    out.push('"');
                    for _ in 0..h {
                        out.push('#');
                    }
                    i += 1 + h;
                    mode = Mode::Code;
                } else {
                    if c == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
        }
    }
    out
}

/// `(bytes before the opening quote, hash count)` when `b` starts a raw string literal
/// (`r"…"`, `r#"…"#`, `br"…"`, `br#"…"#`); `None` otherwise.
///
/// A raw identifier (`r#name`) is not a string — the byte after its hashes is not a
/// quote — and a plain `"…"` is handled by `Mode::Str`.
fn raw_string_prefix(b: &[u8]) -> Option<(usize, u8)> {
    let mut i = 0usize;
    if b.get(i) == Some(&b'b') {
        if b.get(i + 1) != Some(&b'r') {
            return None;
        }
        i += 2;
    } else if b.get(i) == Some(&b'r') {
        i += 1;
    } else {
        return None;
    }
    let start = i;
    while b.get(i) == Some(&b'#') {
        i += 1;
    }
    if b.get(i) != Some(&b'"') {
        return None;
    }
    // A raw string's hash count is tiny (the compiler caps it far below 256).
    Some((i, (i - start) as u8))
}

#[test]
fn variable_latency_operations_are_inventoried() {
    // Both files the crate compiles in its widest configuration, so a division added
    // to the independent implementation is inventoried too. (`src/proofs.rs` is
    // `#[cfg(kani)]` and is not scanned; `src/witness.rs` is `#[cfg(feature =
    // "ultra")]` — an audit caught this comment calling both files "always-compiled"
    // when one of them is gated.)
    let sources = [
        ("src/lib.rs", include_str!("../src/lib.rs")),
        ("src/witness.rs", include_str!("../src/witness.rs")),
        ("src/v04.rs", include_str!("../src/v04.rs")),
        ("src/v05.rs", include_str!("../src/v05.rs")),
        ("src/v06.rs", include_str!("../src/v06.rs")),
        ("src/masking.rs", include_str!("../src/masking.rs")),
    ];
    // Block comments are removed by `strip_comments` *before* `has_division` runs. The
    // per-line function strips `//` and string literals but scanned `/* … */` as code, so
    // a real division moved behind a block comment (with an equivalent spelling that has
    // no `/` or `%` left in the code) kept its line in `found` and the inventory stayed
    // green — the same guard-satisfied-by-a-comment shape the other files pin down.
    let mut found: BTreeSet<String> = BTreeSet::new();
    for (_, src) in sources {
        let body = non_test_source_of(src);
        for l in body.lines() {
            if has_division(l) {
                found.insert(l.trim().to_string());
            }
        }
    }
    let allowed: BTreeSet<String> = ALLOWED.iter().map(|(l, _)| l.to_string()).collect();

    let added: Vec<&String> = found.difference(&allowed).collect();
    let gone: Vec<&String> = allowed.difference(&found).collect();
    assert!(
        added.is_empty(),
        "new division-like operation(s) in non-test code, and no tool in this \
         repository can tell whether they depend on a secret: {added:?}. Add each to \
         ALLOWED with the reason, or remove it."
    );
    assert!(
        gone.is_empty(),
        "documented operation(s) no longer present: {gone:?}. Update ALLOWED."
    );
}

#[test]
fn division_spelled_as_a_method_cannot_hide_from_the_inventory() {
    // The same two files, cut and stripped the same way as the operator inventory
    // above, so the two views of "the non-test source" cannot drift apart.
    let sources = [
        ("src/lib.rs", include_str!("../src/lib.rs")),
        ("src/witness.rs", include_str!("../src/witness.rs")),
        ("src/v04.rs", include_str!("../src/v04.rs")),
        ("src/v05.rs", include_str!("../src/v05.rs")),
        ("src/v06.rs", include_str!("../src/v06.rs")),
        ("src/masking.rs", include_str!("../src/masking.rs")),
    ];
    let mut found: Vec<String> = Vec::new();
    for (name, src) in sources {
        let body = non_test_source_of(src);
        for l in body.lines() {
            for method in DIVISION_METHODS {
                if l.contains(method) {
                    found.push(format!("{name}: {}", l.trim()));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "division/remainder spelled as a method call, which the `/`/`%` inventory above \
         cannot see: {found:?}. Audit it like any division -- what does the divisor \
         depend on? -- and spell the operation `/` so the operator inventory carries it, \
         recording the line in ALLOWED with the reason."
    );
}

/// Whether a line is an `impl` header, in any of the three spellings.
///
/// This function exists because the first version of the skip was `starts_with("impl ")`,
/// which misses `impl<const N: usize> PartialEq<[u8; N]> for Plaintext` (no space after
/// `impl`) and `unsafe impl Send for LockedKey` (an `unsafe` prefix) — so the `for` in
/// those headers was counted as a loop, and the table carried phantom `for`s. It was
/// found by adding two `unsafe impl` lines and watching the `for` count move by two while
/// adding no loop: a tripwire that fires on a false positive is a tripwire people learn to
/// update without reading, which is the failure mode this test exists to avoid.
fn is_impl_header(code: &str) -> bool {
    let trimmed = code.trim_start();
    let after_unsafe = trimmed.strip_prefix("unsafe ").unwrap_or(trimmed);
    match after_unsafe.strip_prefix("impl") {
        Some(rest) => rest.starts_with(' ') || rest.starts_with('<'),
        None => false,
    }
}

/// Whole-word occurrences of `kw` in code, ignoring comments and string literals.
///
/// `impl Drop for Plaintext` is not a branch, so `impl` headers are skipped — see
/// [`is_impl_header`] for why that test is not just `starts_with("impl ")`. Only the
/// header *text* is skipped, not the whole line: a branch after the header's `{` is
/// still counted.
fn count_keyword(line: &str, kw: &str) -> usize {
    // String literals are removed *before* the comment split, for the same reason as in
    // `has_division`: a `"http://"` literal would otherwise truncate the line at the
    // `//` inside it and hide any keyword after it. A `"..."` literal becomes nothing.
    // This walks characters rather than replacing the literal in place: the substitute
    // must contain no quote at all, or the search finds it again -- an empty literal
    // `""` replaced by `""` loops forever, which is how this test hung the first time it
    // ran.
    let mut stripped = String::with_capacity(line.len());
    let mut in_literal = false;
    let mut escaped = false;
    for c in line.chars() {
        if in_literal {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_literal = false;
            }
            continue;
        }
        if c == '"' {
            in_literal = true;
        } else {
            stripped.push(c);
        }
    }
    let code = stripped.split("//").next().unwrap_or("");
    // An `impl` header is not a branch -- `for` in `impl PartialEq<…> for Plaintext` is
    // a trait, not a loop -- but only the *header* is skipped. The old rule returned 0
    // for the whole line, so a branch written after the header's `{` on the same line
    // was invisible: measured with a one-line `impl Plaintext { pub fn f(x: u8) -> u8
    // { if x == 0 { 1 } else { 0 } } }`, whose `if` moved no count. A header that does
    // not open its body on this line (a wrapped `impl … for …` followed by `{`) has
    // nothing after the brace to count, and contributes no keyword of its own.
    let code = if is_impl_header(code) {
        match code.find('{') {
            Some(open) => &code[open + 1..],
            None => "",
        }
    } else {
        code
    };

    let bytes = code.as_bytes();
    let mut n = 0;
    for (i, _) in code.match_indices(kw) {
        let before = i
            .checked_sub(1)
            .is_none_or(|j| !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_'));
        let after = bytes
            .get(i + kw.len())
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || *c == b'_'));
        if before && after {
            n += 1;
        }
    }
    n
}

#[test]
fn control_flow_is_inventoried() {
    let lib = include_str!("../src/lib.rs");
    let witness = include_str!("../src/witness.rs");

    // Every file of the crate that has branches is listed here, so "the crate's control
    // flow is inventoried" stays true when a file is added rather than quietly covering
    // part of the crate. `src/proofs.rs` is deliberately not listed: it is
    // `#[cfg(kani)]`, compiled out of every build this suite runs in, and its loops are
    // bounded-model-checking scaffolding rather than shipped code -- Kani's own harnesses
    // state what they must hold.
    // Every keyword must have a row. The loop below only checks the rows the table
    // carries, so deleting one (say `("match", 5)`) would silently stop counting that
    // keyword while every remaining row still matches -- the division table is protected
    // by its added/gone diff, this one needs the row list itself pinned.
    const KEYWORDS: [&str; 5] = ["if", "while", "for", "loop", "match"];
    for (name, src, table) in [
        ("src/lib.rs", lib, CONTROL_FLOW),
        (
            "src/v03.rs",
            include_str!("../src/v03.rs"),
            V03_CONTROL_FLOW,
        ),
        ("src/witness.rs", witness, WITNESS_CONTROL_FLOW),
        (
            "src/masking.rs",
            include_str!("../src/masking.rs"),
            MASKING_CONTROL_FLOW,
        ),
    ] {
        let keys: Vec<&str> = table.iter().map(|(kw, _)| *kw).collect();
        assert_eq!(
            keys, KEYWORDS,
            "{name}'s control-flow table must carry exactly the {KEYWORDS:?} rows, in that \
             order: a missing row is a keyword nothing counts"
        );
        // Comments stripped (see `variable_latency_operations_are_inventoried`): a branch
        // wrapped in `/* … */` and replaced by an equivalent `let … else` used to keep its
        // keyword counted, so a removed `if` was invisible to the table it is supposed to
        // trip. The test module — and nothing before or after it — is removed by
        // `non_test_source_of`, not by a cut at its first line.
        let body = non_test_source_of(src);

        let mut drifted = Vec::new();
        let mut report = String::new();
        for (kw, expected) in table {
            let found: usize = body.lines().map(|l| count_keyword(l, kw)).sum();
            report.push_str(&format!("      {kw:>5}: {found}\n"));
            if found != *expected {
                drifted.push(format!(
                    "{kw}: source has {found}, the table says {expected}"
                ));
            }
        }

        assert!(
            drifted.is_empty(),
            "{name}'s control flow changed: {drifted:?}\n\nfound:\n{report}\n\
             A branch was added, removed or moved. Work out what the new one depends on \
             (a length, an alignment, a CPU feature, an enum variant, or the decision -- \
             never the content of a key, nonce, AAD or message; ctgrind checks that \
             mechanically), then update the table for that file, README.md, SECURITY.md \
             and tests/README.md together."
        );
    }
}
