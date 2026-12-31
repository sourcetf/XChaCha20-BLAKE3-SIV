//! The ChaCha20 block counter's range, and the one property that keeps a message
//! inside it.
//!
//! `MAX_MSG_SIZE` is 2^38 bytes, which is 2^32 blocks of 64 — exactly the number of
//! values a `u32` counter has, `0 ..= u32::MAX`, with no margin. Every keystream path
//! increments with `ctr.wrapping_add(1)`, the scalar one and both SIMD ones, so if the
//! limit were raised the counter would wrap to 0 *inside a single message* and reuse
//! keystream from the start of that message: silent, and catastrophic.
//!
//! That is bound twice, deliberately:
//!
//! * a `const` assertion in `src/lib.rs`, which makes raising the limit a **build**
//!   failure rather than a test failure (`MAX_MSG_SIZE = (1 << 38) + 64` does not
//!   compile — measured, not assumed), and
//! * this file: the same arithmetic at run time, on every target including the 32-bit
//!   ones where `usize` cannot express the limit at all, plus the property that makes
//!   the reachable range `0 ..= blocks - 1` for *any* admitted message — every call
//!   site starts the counter at zero.
//!
//! The counter range is a property of the whole call graph, not of one function, which
//! is why the second test reads the source instead of calling anything: a future
//! streaming or multi-part API would have to start the counter somewhere else, and that
//! is exactly the change that must not pass unnoticed.
//!
//! The scan is textual, so it has an evasion surface as well as a false-positive
//! surface, and both are handled rather than assumed away: comments and string
//! literals are stripped first (a `//` inside a string used to cut a line short, and a
//! `/* … */` block was scanned as code), calls may be spelled with whitespace before
//! the `(` and may span lines, `use … as …` aliases of a scanned name are rejected
//! outright, a name that appears *without* a call after it is rejected rather than
//! skipped — `let f = chacha20_keystream;` carries the call past a text census — and
//! the call count is asserted **exactly** rather than as a floor — a floor let a
//! renamed `chacha20_block` drop the count from 13 to 11 and still pass. The counter
//! *arithmetic* is pinned as an ordered sequence of lines, not only as a count per
//! spelling: a count cannot see a step move between kernels, and lane zero of each
//! kernel is spelled as the bare `counter`, which no count named.
//!
//! Scope, because "whole call graph" is wider than the mechanism:
//!
//! * The census and arithmetic pins read the non-test text of `src/lib.rs` and
//!   `src/v03.rs` (`non_test_source()` below). `src/witness.rs` has its own ChaCha20 counter
//!   loop (`keystream_xor`) but makes no call to the names below, and `src/proofs.rs`
//!   is `#[cfg(kani)]`; a call *moved* into either file would leave this census
//!   unchanged. That split is named here rather than pretended away; the counters
//!   living in those files are outside this file's remit.
//! * Within `src/lib.rs` the scan covers everything outside the `#[cfg(test)] mod
//!   tests` **body**, found by brace matching wherever the module sits — not the text
//!   before its first line, which misses production code appended below the module.
//! * "Handled" is text handling: the scan matches source text, not the compiler's
//!   view. A counter variable *renamed* away from `counter`/`ctr` (say a new
//!   `ctr2.wrapping_add(1)`) is not recognised as a counter step; it is caught only
//!   by the exact total count of `.wrapping_add(` occurrences, which any new
//!   arithmetic trips. Arithmetic that never spells `.wrapping_add(` (a
//!   `u32::wrapping_add(ctr, 1)` free-function call, or a bare `+`) is outside the
//!   step scan altogether; its effect is caught at the next census'd call site only
//!   if it changes that call's counter argument. That is the residual this scan has,
//!   stated rather than implied.
//! * Code behind `#[cfg]` is scanned whatever the host compiles, deliberately: the
//!   aarch64 lane offsets are pinned on an x86_64 host too.

mod common;

use xchacha20_blake3_siv::MAX_MSG_SIZE;

/// The ChaCha20 block size, restated here on purpose: this is the *format's*
/// arithmetic, so it must not take its own constants from the crate under test.
const BLOCK: u64 = 64;

/// The keystream call sites the scan below looks for, and the exact number of
/// hits each name must have in the non-test source. `(name, expected)`.
///
/// **The table's own length is pinned too.** This doc used to say "the sum is asserted",
/// and nothing summed it: deleting a row made that name's call sites invisible to the scan
/// while every remaining assertion stayed green — measured, deleting
/// `("chacha20_keystream(", 2)` left all five tests passing, and a new
/// `chacha20_keystream(key, 5, nonce, input, out)` (counter 5, exactly the reuse this file
/// exists to prevent) then compiled and passed every test here. `ENUMERATED_NAMES` below is
/// that sum, written out as a count, and the test compares it with the table's length.
///
/// The list used to be the first two names only, so a call routed through
/// `chacha20_keystream_raw`, a SIMD kernel or the scalar `chacha20_block` was
/// invisible while a lower floor still passed.
const CALL_SITES: &[(&str, usize)] = &[
    ("chacha20_keystream(", 2),
    ("chacha20_apply(", 4),
    ("chacha20_keystream_raw(", 2),
    ("x86_simd::blocks4(", 1),
    ("x86_simd::blocks8(", 1),
    ("x86_simd::block1(", 1),
    ("aarch64_simd::blocks4(", 1),
    // Not currently called: the zero is a tripwire, so the day a wide aarch64 path
    // starts using it this test asks for the counter argument to be reviewed.
    ("aarch64_simd::blocks8(", 0),
    // The scalar block primitive the kernels' tails fall through to. It was absent
    // from this list, so a call routed through it was invisible: an audit added
    // `chacha20_block(key, 7, nonce)` and this test stayed green. Both real call
    // sites advance a `ctr` the caller owns, so it belongs here. The production name
    // is the out-parameter form, which keeps the keystream out of a by-value return
    // temporary; the test-only wrapper still carries the old name. It is now called
    // once, from the fallback arm of the tail dispatcher.
    ("chacha20_block_into(", 1),
    // The tail dispatcher: one-block SIMD (`x86_simd::block1` on x86_64, v128 on
    // SIMD-enabled wasm) and scalar elsewhere; both tails of `chacha20_apply`
    // pass their own `ctr`.
    ("chacha20_block_tail(", 2),
    // WebAssembly SIMD128 kernels (`cfg`-gated on `wasm32` / clang-enabled `wasm64`,
    // disabled by `pure` and Kani): one single-block tail call each in
    // `chacha20_block_tail` and one two-block loop call each in `chacha20_apply`.
    // All four forward their enclosing function's own `ctr`.
    ("wasm32_simd::block1(", 1),
    ("wasm64_simd::block1(", 1),
    ("wasm32_simd::blocks2_xor(", 1),
    ("wasm64_simd::blocks2_xor(", 1),
];
/// How many names [`CALL_SITES`] must enumerate. Deleting a row is otherwise invisible:
/// the scan simply stops looking for that name, and every assertion about the rows that
/// remain still holds (measured — see the table's doc).
const ENUMERATED_NAMES: usize = 14;

/// The counter *arithmetic* inside the keystream paths, which the call-site census
/// above cannot see: how far each kernel's caller advances `ctr`, and which counter
/// each parallel lane of a kernel carries.
///
/// The census fixes the starting values; these lines are what make the reachable
/// range `0 ..= blocks - 1` and make every block of a message distinct. A `blocks4`
/// caller that advanced by 5 would skip or repeat keystream and would wrap the `u32`
/// before the length bound is reached — the same silent reuse the bound exists to
/// prevent — and the census, every argument check and the literal-1 count all stay
/// green. (Measured: `wrapping_add(8)` -> `wrapping_add(9)` left this file green.)
/// The lane offsets are the same fault one level down: lane `k` must carry
/// `counter + k`, or the four/eight lanes of one kernel repeat each other.
const COUNTER_STEPS: &[(&str, usize)] = &[
    ("ctr = ctr.wrapping_add(8);", 1),
    ("ctr = ctr.wrapping_add(4);", 2),
    ("ctr = ctr.wrapping_add(2);", 2),
    ("ctr = ctr.wrapping_add(1);", 1),
    ("counter.wrapping_add(7) as i32,", 1),
    ("counter.wrapping_add(6) as i32,", 1),
    ("counter.wrapping_add(5) as i32,", 1),
    ("counter.wrapping_add(4) as i32,", 1),
    ("counter.wrapping_add(3) as i32,", 2),
    ("counter.wrapping_add(2) as i32,", 2),
    ("counter.wrapping_add(1) as i32,", 3),
    ("counter.wrapping_add(3),", 1),
    ("counter.wrapping_add(2),", 1),
    // 1: `aarch64_simd::blocks4` lane 1 (`x86_simd` spells its lanes `as i32`).
    // `wasm32_simd::blocks2_xor` lane 1's `i32x4(counter.wrapping_add(1) as i32, ...)`
    // is counted under the `as i32` row above (whose count is 3 for that reason).
    ("counter.wrapping_add(1),", 1),
];

#[test]
fn the_limit_is_exactly_the_block_counters_capacity() {
    let capacity = u32::MAX as u64 + 1;

    assert_eq!(
        MAX_MSG_SIZE % BLOCK,
        0,
        "the limit must be a whole number of blocks"
    );
    assert_eq!(
        MAX_MSG_SIZE / BLOCK,
        capacity,
        "the limit must be exactly the counter's capacity: fewer blocks wastes range, \
         more wraps the counter inside one message"
    );
    // The tighter "one block more would not fit" used to be asserted here as
    // `MAX_MSG_SIZE / BLOCK + 1 > capacity`; that is implied by the equality above
    // (m/64 == c ⇒ m/64 + 1 > c), so it could not fail on its own and was removed
    // rather than left as an assertion that reads like independent evidence.
}

/// Both keystream entry points take `(key, counter, nonce, ...)`: the counter is the
/// second parameter, which is what the call-site check below assumes.
#[test]
fn the_counter_is_the_second_parameter() {
    // Comments and string-literal contents stripped, and the `#[cfg(test)] mod tests`
    // *body* removed (`non_test_source` below), not merely the text before the module's
    // first line: code after the module is production code and stays in the scan. The raw
    // text let a *doc comment* carrying the old signature satisfy the `find` while the real
    // second parameter had been widened to `u64` — exactly the drift this test exists to
    // catch, because the call-site check below reads arguments by position and would still
    // see `0` in the second slot.
    let src = non_test_source();
    for (name, signature) in [
        ("chacha20_keystream", "fn chacha20_keystream("),
        ("chacha20_apply", "fn chacha20_apply("),
    ] {
        let at = src.find(signature).unwrap_or_else(|| {
            panic!("{name} is gone: the counter check below would be checking nothing")
        });
        let open = at + signature.len() - 1;
        let (first, second) = first_two_parameters(&src, open);
        assert!(
            second.contains("counter: u32") || second.contains("ctr: u32"),
            "{name}'s second parameter is no longer the counter, so the call-site check \
             below is checking the wrong argument:\n  first:  {first}\n  second: {second}"
        );
    }
}

/// Every call site either starts the counter at zero or passes its own through.
///
/// The entry points start at zero; the internal dispatch passes the counter it was
/// given to the SIMD or scalar implementation. Both keep the reachable range at
/// `0 ..= blocks - 1`, which with the length bound above is `0 ..= u32::MAX`. A future
/// multi-part or streaming API would have to start somewhere else — or *compute* a
/// counter rather than forwarding one — and this fails then, deliberately.
///
/// One exception, and it is scoped by **position** rather than by name: `derive_material`
/// takes one block at counter 0 (the two tag keys) and one at counter 1 (the encryption
/// seed), both single blocks under the *derivation* key. That range is `{0, 1}`, it is
/// fixed, and it shares no key with any message keystream (Theorem 3), so it cannot
/// repeat a counter inside a message. A literal `1` is accepted only for a
/// `chacha20_keystream_raw` call that lies **inside `derive_material`'s body**, and there
/// must be exactly one — so a new helper cannot inherit the allowance by being named like
/// the derivation primitive, and a message-keystream call (where starting at 1 would push
/// the last block to counter `2^32` and wrap) is still rejected.
#[test]
fn every_keystream_call_site_starts_the_counter_at_zero() {
    let body = non_test_source();

    // The line range of `derive_material`'s body, so the one literal-1 allowance can be
    // scoped to it. Brace-matched; a missing function is itself a failure, because the
    // allowance would then have nothing to scope to.
    let derive_lines = {
        let at = body
            .find("fn derive_material(")
            .expect("derive_material is gone: the literal-1 allowance has nothing to scope to");
        let open = at + body[at..].find('{').expect("derive_material has no body");
        let start_line = body[..at].matches('\n').count();
        let mut depth = 0usize;
        let mut end_line = None;
        for (i, c) in body[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end_line = Some(body[..open + i].matches('\n').count());
                        break;
                    }
                }
                _ => {}
            }
        }
        start_line..=end_line.expect("derive_material's body is unterminated")
    };

    // An alias would hide every call site below under a new name.
    for (name, _) in CALL_SITES {
        let bare = name.trim_end_matches('(');
        assert!(
            !body.contains(&format!("{bare} as ")),
            "`{bare}` is aliased in the non-test source, which hides its call sites from \
             this scan: the alias is a new name this file does not know"
        );
    }

    let mut seen = vec![0usize; CALL_SITES.len()];
    let mut literal_one = 0;
    // Every call whose counter argument is a *variable*, with the line that carries it:
    // the variable names `counter`/`ctr` are only an acceptable argument when they are
    // the enclosing function's own counter, and a name check alone cannot tell that
    // from a local that happens to be called `counter`. See the assertion after the
    // loop.
    let mut forwarding: Vec<String> = Vec::new();
    for (idx, (name, _)) in CALL_SITES.iter().enumerate() {
        let bare = name.trim_end_matches('(');
        let mut from = 0usize;
        while let Some(rel) = body[from..].find(bare) {
            let at = from + rel;
            from = at + bare.len();
            // Whole-identifier occurrences only: `chacha20_keystream` is a substring of
            // `chacha20_keystream_raw`, whose call sites this census counts under the
            // longer name. Treating the substring itself as an occurrence — or as a
            // mention — would both be wrong.
            let ident = |c: char| c == '_' || c.is_alphanumeric();
            if body[..at].chars().next_back().is_some_and(ident)
                || body[from..].chars().next().is_some_and(ident)
            {
                continue;
            }
            // The call's `(`, allowing whitespace between the name and it.
            let after = &body[at + bare.len()..];
            let open = at + bare.len() + after.find(|c: char| !c.is_whitespace()).unwrap_or(0);
            let line_start = body[..at].rfind('\n').map_or(0, |i| i + 1);
            let line = body[line_start..].lines().next().unwrap_or("");
            // Minus the `// ===== src/lib.rs =====` banner `non_test_source` puts above
            // each file: without that, every reported `src/lib.rs:<n>` was one line too
            // far (measured: a call at 3107 was named as 3108). These messages are what a
            // reader follows to the code.
            let banner_lines = 1;
            let line_no = body[..at].matches('\n').count() + 1 - banner_lines;
            // A standalone mention is an evasion, not a line to skip. Taking the name's
            // address (`let f = chacha20_keystream;`, `&chacha20_keystream`) routes the
            // call through something this text scan cannot follow: the census stays at its
            // expected count while a live call site with any counter exists. Measured: a
            // production helper holding `let f = chacha20_keystream;` and calling
            // `f(key, 7, nonce, …)`, wired into `encrypt`, left this file 4/4 green. The
            // `{bare} as ` check above stays as an explicitly named case even though this
            // panics on that spelling too: it is the one an editor is most likely to reach
            // for, and its message says what an alias means.
            if body.as_bytes().get(open) != Some(&b'(') {
                panic!(
                    "src/lib.rs:{line_no} mentions `{bare}` without calling it: {line}\n\
                     A function pointer, a reference or an alias carries the call past this \
                     scan, so the census below would report its expected count while the \
                     real call site stays invisible"
                );
            }
            // Skip the *definition of the searched function*, and only that: the line
            // `fn chacha20_keystream(` carries the name without being a call. The old
            // rule skipped any line carrying `fn ` anywhere before the name, so a
            // one-liner `pub fn f(k, n, i, o) { chacha20_keystream(k, 7, n, i, o); }`
            // hid a live non-zero-counter call from the census (measured: the census
            // stayed at its expected count). A definition is matched by its trimmed
            // start -- `fn `/`pub fn `/`unsafe fn `/`pub(crate) fn ` -- *and* by the
            // name that follows being the one searched for; a call inside someone
            // else's (one-line) body follows a different name and is counted.
            //
            // "The name that follows" must be the *whole* identifier: a prefix match let
            // `fn chacha20_keystream_decoy(...) { chacha20_keystream(k, 7, …); }` be
            // skipped as if it were the definition, so a one-line decoy hid a live
            // counter-7 call and this census stayed green (found by a third-party pass and
            // reproduced here). The character after the name has to be one that cannot
            // continue an identifier.
            let trimmed = line.trim_start();
            let defines_the_searched_name = ["fn ", "pub fn ", "unsafe fn ", "pub(crate) fn "]
                .iter()
                .any(|prefix| {
                    trimmed.strip_prefix(prefix).is_some_and(|rest| {
                        rest.strip_prefix(bare).is_some_and(|after| {
                            !after.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                        })
                    })
                });
            if defines_the_searched_name {
                continue;
            }
            seen[idx] += 1;
            let (first, second) = first_two_arguments(&body, open);
            let arg = second.trim();
            let is_literal_one = arg == "1";
            if arg == "counter" || arg == "ctr" {
                forwarding.push(line.trim().to_string());
            }
            if is_literal_one {
                literal_one += 1;
            }
            let allowed = arg == "0"
                || arg == "counter"
                || arg == "ctr"
                || (is_literal_one
                    && *name == "chacha20_keystream_raw("
                    && derive_lines.contains(&line_no));
            assert!(
                allowed,
                "src/lib.rs:{line_no} calls `{name}` with a counter that is neither zero nor \
                 the caller's own (so it could be anywhere in the range): {line}"
            );
            // And the counter really is the *second*: the first argument must not be a
            // numeric literal, which is what it would be if a signature reordering moved
            // the counter to position 1 and this loop silently inspected the key instead.
            let first = first.trim();
            assert!(
                !first.is_empty() && !first.chars().next().is_some_and(|c| c.is_ascii_digit()),
                "src/lib.rs:{line_no} passes `{name}` a numeric first argument, so the counter \
                 may no longer be the second parameter and the check above is inspecting the \
                 wrong one: {line}"
            );
        }
    }

    assert_eq!(
        CALL_SITES.len(),
        ENUMERATED_NAMES,
        "CALL_SITES enumerates {} name(s), not the {ENUMERATED_NAMES} this file is written \
         against: a row was removed, and the name it carried is now invisible to the scan \
         (its call sites could start the counter anywhere and nothing here would notice). \
         Update ENUMERATED_NAMES deliberately with the table.",
        CALL_SITES.len()
    );
    let observed: Vec<(&str, usize, usize)> = CALL_SITES
        .iter()
        .enumerate()
        .map(|(i, (name, expected))| (*name, seen[i], *expected))
        .collect();
    assert!(
        observed.iter().all(|(_, got, want)| got == want),
        "the keystream call-site census moved ({observed:?} as name/got/want): update \
         CALL_SITES deliberately when the construction gains or loses a keystream call \
         (a floor was not enough — a renamed `chacha20_block` slipped under it)"
    );
    assert_eq!(
        literal_one, 1,
        "expected exactly one literal-1 keystream call (the derivation's counter-1 block), \
         found {literal_one}: a second one is either a new derivation block or a message \
         keystream starting at 1, and the latter wraps the counter"
    );

    // The variable-counter sites, by their *text*. Allowing any argument spelled
    // `counter`/`ctr` let a new call site inherit the allowance from its variable's
    // name: measured, a helper with `let counter = 5u32;` around a moved
    // `chacha20_keystream` call kept every count, every argument check and the
    // literal-1 count green while the message keystream started at block 5 (keystream
    // reuse, and a wrap before the length limit is reached). These thirteen lines are
    // the internal dispatch: the two wrappers forwarding their own `counter`
    // parameter and eleven SIMD/tail sites receiving the `ctr` their caller owns.
    forwarding.sort();
    let mut expected: Vec<String> = [
        "chacha20_apply(key, counter, nonce, &Input::Keystream, out);",
        "chacha20_apply(key, counter, nonce, &Input::Separate(input), output);",
        "chacha20_block_into(key, ctr, nonce, out);",
        "chacha20_block_tail(key, ctr, nonce, &mut ks);",
        "chacha20_block_tail(key, ctr, nonce, &mut ks);",
        "unsafe { aarch64_simd::blocks4(key, ctr, nonce, &mut ks) };",
        "unsafe { x86_simd::block1(key, ctr, nonce, out) };",
        "unsafe { x86_simd::blocks4(key, ctr, nonce, &mut ks) };",
        "unsafe { x86_simd::blocks8(key, ctr, nonce, &mut ks) };",
        "unsafe { wasm32_simd::block1(key, ctr, nonce, out) };",
        "unsafe { wasm64_simd::block1(key, ctr, nonce, out) };",
        "unsafe { wasm32_simd::blocks2_xor(key, ctr, nonce, src, output.as_mut_ptr().add(off)) };",
        "unsafe { wasm64_simd::blocks2_xor(key, ctr, nonce, src, output.as_mut_ptr().add(off)) };",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    expected.sort();
    assert_eq!(
        forwarding, expected,
        "the set of variable-counter keystream calls changed. `counter`/`ctr` is only \
         acceptable when it is the enclosing function's own counter, and this list is \
         how that is written down: a new site here needs its start value reviewed, and \
         a local that merely happens to be named `counter` is not the caller's own"
    );
}

/// The counter *arithmetic*, which the call-site census cannot see: how far each
/// kernel's caller advances the counter, and the lane offset each parallel block
/// carries. See [`COUNTER_STEPS`].
#[test]
fn the_counter_steps_are_the_block_arithmetic() {
    let body = non_test_source();

    let mut report = String::new();
    for (step, expected) in COUNTER_STEPS {
        // Occurrences, not lines: if two steps ever share a line, neither may hide.
        let found: usize = body.lines().map(|l| l.matches(step).count()).sum();
        report.push_str(&format!(
            "      {step:<34} {found} (pinned at {expected})\n"
        ));
        assert_eq!(
            found, *expected,
            "a counter step in the keystream paths changed:\n{report}\n\
             Each kernel consumes as many blocks as its caller advances by, and lane \
             `k` carries `counter + k`; a step that no longer matches the blocks \
             consumed repeats or skips keystream and can wrap the `u32` before \
             MAX_MSG_SIZE is reached. Re-check the arithmetic against MAX_MSG_SIZE and \
             the kernel widths before updating this table."
        );
    }

    // The table above pins each form's *count*. A count cannot see position, and three
    // placements that keep every count intact were measured against it (the audit's
    // normalizations):
    //
    //   * the increment folded into the counter's initialisation — `s[12] = counter;`
    //     written as `s[12] = counter.wrapping_add(1);` — which adds arithmetic lines no
    //     entry names and shifts every scalar block by one: the last block of a
    //     maximum-length message then wraps onto block 0, the reuse this file exists to
    //     prevent;
    //   * a kernel's lane-zero offset rewritten as `counter.wrapping_add(N)` — the one
    //     offset the table never pins, because both kernels and the NEON lane array write
    //     lane 0 as the bare `counter`/`counter,`, so lane 0 repeats a block another
    //     lane (or the next iteration) uses;
    //   * two pinned forms swapped between kernels, which leaves every count unchanged.
    //
    // So the whole *sequence* of counter-arithmetic lines is pinned below, whitespace
    // removed so formatting cannot hide a step, in file order because order is scope:
    // lane `k` of a kernel is the line that follows lane `k + 1`, and the callers'
    // advances come after the kernels they advance. A step moved to another kernel is a
    // different step even when it is spelled the same.
    let flat = |s: &str| -> String { s.split_whitespace().collect() };
    let counter_lines: Vec<String> = body
        .lines()
        .map(flat)
        .filter(|l| l.contains("ctr.wrapping_add(") || l.contains("counter.wrapping_add("))
        .collect();
    let expected_counter_lines: Vec<&str> = vec![
        // x86_simd::blocks4, SIMD lane 3 -> lane 0; lane `k` must carry counter + k.
        "counter.wrapping_add(3)asi32,",
        "counter.wrapping_add(2)asi32,",
        "counter.wrapping_add(1)asi32,",
        // x86_simd::blocks8, lane 7 -> lane 0.
        "counter.wrapping_add(7)asi32,",
        "counter.wrapping_add(6)asi32,",
        "counter.wrapping_add(5)asi32,",
        "counter.wrapping_add(4)asi32,",
        "counter.wrapping_add(3)asi32,",
        "counter.wrapping_add(2)asi32,",
        "counter.wrapping_add(1)asi32,",
        // aarch64_simd::blocks4's four-lane counter array, lane 1 -> lane 3.
        "counter.wrapping_add(1),",
        "counter.wrapping_add(2),",
        "counter.wrapping_add(3),",
        // wasm32_simd::blocks2_xor lane 1 (`nb = i32x4(counter.wrapping_add(1) as i32, ...)`).
        // Lane 0 (`na`) is bare `counter as i32`, like the wide kernels above, so the
        // `counter.wrapping_add(` filter does not list it. wasm64's two-block pair is
        // built in C (`src/wasm64_chacha.c` forms `ctr` and `ctr + 1u` and advances its
        // own `ctr += 2u` per 128-byte step); its Rust wrapper forwards `counter`/`ctr`
        // and is pinned in `CALL_SITES` and `forwarding` above.
        "letnb=i32x4(counter.wrapping_add(1)asi32,n0,n1,n2);",
        // The callers' advances, in dispatch order: AVX2 (8 blocks), SSE2 (4), NEON (4),
        // wasm32 two-block loop (2), wasm64 two-block loop (2), then the scalar tail (1).
        "ctr=ctr.wrapping_add(8);",
        "ctr=ctr.wrapping_add(4);",
        "ctr=ctr.wrapping_add(4);",
        "ctr=ctr.wrapping_add(2);",
        "ctr=ctr.wrapping_add(2);",
        "ctr=ctr.wrapping_add(1);",
    ];
    assert_eq!(
        counter_lines
            .iter()
            .map(String::as_str)
            .collect::<Vec<&str>>(),
        expected_counter_lines,
        "the counter-arithmetic lines changed, or changed order. This is not the \
         per-form count table above — that stayed green (measured) for a lane-zero \
         offset rewritten as `counter.wrapping_add(N)` and for the increment folded \
         into the counter's initialisation. Every line carrying counter arithmetic is \
         pinned here, in file order, because which kernel a step belongs to and where a \
         lane sits in it is what makes the blocks distinct. Re-derive the sequence \
         against the kernel widths and MAX_MSG_SIZE before updating it."
    );

    // And every `.wrapping_add(` in the non-test source is accounted for, so a counter
    // step *renamed* away from `ctr`/`counter` (say a new `ctr2.wrapping_add(1)`) still
    // trips this test: the sequence above matches only those two names; this total counts
    // any arithmetic spelled that way. The counter arithmetic contributes 20 (17
    // before the wasm two-block loops, plus wasm32's lane-1 `counter.wrapping_add(1)`
    // and the two `ctr.wrapping_add(2)` loop advances; wasm64's inner loop counter
    // `ctr += 2u` lives in the C file `src/wasm64_chacha.c`), and the six non-counter
    // occurrences are the four adds of the scalar quarter round `qr`, the
    // feed-forward add in `chacha20_block`, and the pointer-alignment add in the
    // unaligned-fill helper. Exact, not a floor, for the same reason as the table:
    // a floor survives arithmetic being removed.
    let occurrences: usize = body
        .split_whitespace()
        .collect::<String>()
        .matches(".wrapping_add(")
        .count();
    assert_eq!(
        occurrences, 26,
        "the number of `.wrapping_add(` occurrences in the non-test source changed \
         ({occurrences}, pinned at 26): the counter steps are pinned by name *and* order \
         above, so this count is what catches arithmetic under a renamed variable or at a \
         new site. Work out which occurrence appeared or disappeared before updating the \
         number."
    );
}

/// The non-test source of `src/lib.rs`: everything outside the body of its
/// `#[cfg(test)] mod tests` module, wherever that module sits in the file.
///
/// The obvious way to get this — truncate at the first `mod tests {` — hides code that
/// is textually *after* the module, because the cut is at the module's first line, not
/// at its closing brace: a production function appended below the test module (legal
/// Rust, compiled in normal builds) is skipped entirely. Measured: a helper holding
/// `chacha20_keystream(key, 7, nonce, …)` appended after the test module and called
/// from `encrypt` left this file 4/4 green. It also hid a `mod tests {{` *mentioned in a
/// comment* before the real one, since the old `find` ran on the raw text; stripping
/// comments and literals first removes that.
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
/// carrying a counted call left the census here green while the real call was deleted,
/// because the planted text lies outside the one module body this cut removed.
fn non_test_source() -> String {
    // Every Rust file in `src/`, not just `lib.rs`: a new module (`mod extra_counter;`)
    // holding a real counter-7 call was invisible to this census -- measured, 4/4 green --
    // because the text it scanned was one `include_str!`. The list is spelled out rather
    // than globbed because this is a test binary, not a build script: a file added later
    // must be added here, and `every_source_file_is_scanned` fails if it is not. `include!`
    // and `#[path]` are rejected outright: their expansion is not in this text at all, so
    // no scan over source strings can see what they bring in.
    let files = [
        ("src/lib.rs", include_str!("../src/lib.rs")),
        ("src/witness.rs", include_str!("../src/witness.rs")),
        ("src/proofs.rs", include_str!("../src/proofs.rs")),
        ("src/v03.rs", include_str!("../src/v03.rs")),
        ("src/v04.rs", include_str!("../src/v04.rs")),
        ("src/v05.rs", include_str!("../src/v05.rs")),
        ("src/v06.rs", include_str!("../src/v06.rs")),
        ("src/masking.rs", include_str!("../src/masking.rs")),
    ];
    let mut out = String::new();
    for (name, text) in files {
        let code = strip_comments(text);
        // `include!` splices tokens that these scans cannot read; `#[path = …]` moves a
        // module to a file the list above does not name. Both are refused rather than
        // silently unscanned.
        assert!(
            !code.contains("include!("),
            "`{name}` uses `include!`: the census scans source text, and the included \
             tokens are not in it. Inline the code or teach this census to expand it."
        );
        assert!(
            !code.contains("#[path"),
            "`{name}` uses `#[path = …]`: the module lives in a file this census does not \
             read, so its call sites are invisible. Add the file to the list above."
        );
        out.push_str("// ===== ");
        out.push_str(name);
        out.push_str(" =====\n");
        // The *conventions* this file pins -- which call sites may pass which counter,
        // which `wrapping_add` steps the kernels take, and the total step count -- describe
        // the primary path, which since the default moved to `v0.6` is `src/lib.rs` (the
        // shared primitives and the derivations) **plus `src/v03.rs`** (the v0.3 entry
        // points that call them). `src/witness.rs` is the independent second implementation
        // with its own keystream loop (its independence is pinned by `tests/ultra.rs`), and
        // `src/proofs.rs` is the Kani model of the same path; the revision modules are
        // counted by their own censuses. All of them are scanned for the file-list
        // invariant; only the primary path is counted against the pins below.
        if name == "src/lib.rs" || name == "src/v03.rs" {
            out.push_str(&non_test_source_of(text));
        }
        out.push('\n');
    }
    out
}

/// The census above must cover every Rust source file under `src/`, recursively.
/// Spelled as a literal list in the test binary (it cannot glob), so a new file --
/// including one in a nested module directory such as `src/extra/mod.rs` -- is caught
/// here instead of being quietly unscanned: the failure mode that let
/// `src/extra_counter.rs` hide a counter-7 call.
#[test]
fn every_source_file_is_scanned() {
    fn collect(dir: &std::path::Path, base: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("src/ must be readable") {
            let path = entry.expect("src/ entry must be readable").path();
            if path.is_dir() {
                collect(&path, base, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let relative = path
                    .strip_prefix(base)
                    .expect("walked paths must stay under src/");
                out.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    const SOURCES: &[&str] = &[
        "lib.rs",
        "masking.rs",
        "proofs.rs",
        "v03.rs",
        "v04.rs",
        "v05.rs",
        "v06.rs",
        "witness.rs",
    ];
    // `cargo test` runs with the crate root as the working directory.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    collect(&dir, &dir, &mut found);
    found.sort();
    let mut listed: Vec<String> = SOURCES.iter().map(|s| (*s).to_string()).collect();
    listed.sort();
    assert_eq!(
        found, listed,
        "the censuses in this file read the source files listed in `non_test_source`; \
         `src/` has {found:?} but the list has {listed:?}. A file that is not listed is \
         not scanned at all -- add it to both, or the call sites it holds are invisible."
    );
}

/// `non_test_source`'s per-file half, unchanged in meaning: blank the `#[cfg(test)]`
/// module body (and every other `#[cfg(test)]` item) so only what a consumer's build
/// compiles is left, keeping line numbers aligned with the source.
fn non_test_source_of(text: &str) -> String {
    let stripped = strip_comments(text);
    // `src/witness.rs` and `src/proofs.rs` have no in-file test module (their tests live
    // in `tests/` or under `#[cfg(kani)]`), so a file without one is returned whole --
    // but a file with two is still ambiguous and still fails.
    let Some(at) = stripped.find("mod tests {") else {
        return stripped;
    };
    assert_eq!(
        stripped.matches("mod tests {").count(),
        1,
        "this source file holds more than one `mod tests {{`: which one is the test \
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
    // exactly the planting surface: a counted call inside one would enter this census as
    // production code.
    let out = blank_cfg_test_items(&out);
    match crate::common::find_cfg_test_attribute(&out, 0) {
        None => {}
        Some((at, _, false)) => panic!(
            "a `#[cfg(test)]` at byte {at} of the cut source survived the blanking pass; \
             the cut is no longer non-test source and the census below cannot be trusted"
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

/// `text` with `//` line comments and `/* … */` block comments removed, and string
/// literals left as empty `""` so their contents cannot be mistaken for code.
///
/// A plain `line.split("//")` let a string literal containing `//` cut the rest of
/// its line out of the scan (hiding a real call), and never removed block comments
/// (so commented-out code counted as a call site). Raw strings (`r#"…"#`) are dropped
/// too: their contents may contain quotes, and without that the scanner re-entered code
/// mode at the first `"` and the text between quotes was scanned as code.
fn strip_comments(text: &str) -> String {
    #[derive(PartialEq)]
    enum Mode {
        Code,
        Line,
        /// Inside a block comment, with its **nesting depth**: Rust block comments
        /// nest, and a scanner that exits at the first `*/` reads the rest of the
        /// comment as code and can then be pushed into `Str` by a quote inside it,
        /// which *hides real code that follows*. Measured before this depth was
        /// tracked: a `/* /* */ " */ … /* " */`-wrapped `chacha20_keystream(k, 7, …)`
        /// was a live call site this census could not see.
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
                    // quotes kept.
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
                    // Replace the contents so no byte inside a literal is scanned.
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

/// The first two top-level comma-separated arguments of the call whose `(` is at
/// `open`, with nesting respected and newlines allowed. Both are empty when the
/// call's `)` closes before a second argument.
fn first_two_arguments(text: &str, open: usize) -> (String, String) {
    let mut depth = 0i32;
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in text[open + 1..].chars() {
        match c {
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(c);
            }
            ')' if depth == 0 => {
                args.push(cur);
                break;
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                args.push(std::mem::take(&mut cur));
                if args.len() == 2 {
                    break;
                }
            }
            _ => cur.push(c),
        }
    }
    while args.len() < 2 {
        args.push(String::new());
    }
    (args[0].clone(), args[1].clone())
}

/// The first two parameters of the signature whose `(` is at `open`.
fn first_two_parameters(text: &str, open: usize) -> (String, String) {
    let (a, b) = first_two_arguments(text, open);
    (a, b)
}
