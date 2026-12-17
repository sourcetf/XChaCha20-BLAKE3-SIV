# Vendored subtle 2.6.1 — local patches

Source: the crates.io `subtle 2.6.1` package (published 2024-07-16). The
version string stays 2.6.1 because the public API and wire-relevant behavior are
unchanged. The parent `Cargo.toml` depends on this directory **directly by
path**, and redirects the dev-only transitive `universal-hash -> subtle` edge
with `[patch.crates-io]`, so no crates.io `subtle` can enter the graph.

Packaging differences from the published archive:

- `Cargo.toml` sets `publish = false` and `rust-version = "1.85"`, and points
  `repository`/`documentation` at the parent repository and this file rather
  than upstream's docs.rs page, so metadata does not attribute the patched tree
  to pristine `subtle 2.6.1`.
- `.cargo-ok` and `.cargo_vcs_info.json` are not copied.
- `Cargo.lock` is tracked for the fork's own `rand`-using test suite and is not
  part of the parent's build graph.
- `tests/mod.rs` keeps upstream's suite and adds regression tests for the fixes
  below.

## Fixes

| Report ID | File(s) | Change |
| --- | --- | --- |
| Upstream #155 (High, soundness/UB) | `src/lib.rs` | `Choice` is a wrapper around a `u8` whose 0/1 invariant was enforced only by `debug_assert!`. In release builds `Choice::from(x)` stored `x` unchanged through the barrier, so safe code could construct `Choice(2)`; `ConditionallySelectable for Ordering` then masked two valid `i8` discriminants with a non-boolean mask and cast the result back to `Ordering`, producing an invalid enum discriminant (undefined behavior). Measured upstream even without the enum cast: `u8::conditional_select(1, 2, Choice::from(2)) == 3`, neither operand. `Choice::from` now branchlessly canonicalizes every `u8` by OR-ing the byte with its wrapping negation and shifting right by 7 (so 0 stays 0 and every nonzero byte becomes 1) before the existing optimization barrier, in debug and release builds. Internal constructors use a private `from_canonical` that asserts the known-canonical invariant in debug and keeps the single upstream barrier, so hot paths gain no second normalization. `BitAnd`/`BitOr`/`BitXor`/`Not` and `ConditionallySelectable for Choice` use `from_canonical`; `Choice`'s private field means every safe constructor now yields 0 or 1. |
| Upstream #156 (Medium, timing) | `src/lib.rs` | `impl ConstantTimeEq for [T]` accumulated `x &= ai.ct_eq(bi).unwrap_u8()` and relied on the per-element `Choice::from` barrier. The optimizer is allowed to see that once `x == 0`, `x & y` remains 0 for every later `y`, and may turn the loop into a secret-dependent early exit. The accumulator is now passed through the optimization barrier every iteration (`x = black_box(x & ...)`) and finalized with `Choice::from_canonical`, so no future iteration's barrier result is provably tied to the current zero state. `core_hint_black_box` selects `core::hint::black_box` as that barrier (the parent enables it); the default remains the upstream out-of-line volatile read. |
| Upstream #147 assessment (review) | `src/lib.rs` | Verified that enabling `core_hint_black_box` is a strengthening and a speedup: `core::hint::black_box` has the stronger optimization barrier and the direct call avoids the out-of-line volatile-read stack traffic. The open PR's extra `#[inline(never)] const fn` wrapper was not adopted because it reintroduces an out-of-line call on every `Choice` construction; its accompanying assembly tests are upstream test infrastructure that the parent's differential/ctgrind suites do not require. |
| Independent audit A1 (High, information exposure) | `src/lib.rs`, `tests/mod.rs` | `CtOption<T>` derived `Debug`, which formats the stored `value` unconditionally. The type's own contract says that when `is_some` is false the stored value "is never exposed"; a failed inversion or other constant-time operation can hold a dummy or secret-derived payload in that slot, so `{:?}` leaked it even for `None`. `Debug` is now manual: the `value` field is rendered as `None` unless `is_some` is true. Added `ct_option_debug_hides_none_payload` covering both states. |
| Independent audit A2 (Medium, performance + barrier hygiene) | `src/lib.rs`, `tests/mod.rs` | The `[T]` equality path paid two optimization barriers per byte (one inside `u8::ct_eq` and one in the accumulator), and every primitive `ct_eq`/`ct_gt`/`ct_lt` and `Choice::ct_eq` went through `Choice::from`'s full byte canonicalization even though their results are already known to be 0 or 1. Added a defaulted, `#[doc(hidden)]` `ConstantTimeEq::ct_eq_slice_equal` hook (public API remains compatible; implementations need not change). The default still hides the accumulator every iteration for upstream #156. `u8` overrides it with the same byte-at-a-time shape but one accumulator barrier per byte, computing each byte's zero test inline instead of paying a second barrier in `u8::ct_eq`; the shape was deliberately *not* replaced with a word fold, because the parent's `hardened` fault-diversity layer pairs `subtle`'s per-byte comparison with its own independently written 8-byte `ct_eq_independent` fold, and making both word folds would collapse that difference. Primitive equality and greater/less and `Choice::ct_eq` now use `from_canonical`, and `ct_lt` computes its result with one final barrier instead of four. Added length/alignment/mismatch tests over lengths 0..=100. |
| Independent audit A3 (Low, hardening) | `src/lib.rs`, `tests/mod.rs` | `BlackBox<T>` derived `Debug`, reading the inner field without the barrier promised for all accesses; it now has a manual `Debug` that goes through `black_box`. `ConditionallySelectable for Ordering` has a debug-only discriminant assertion before the existing `repr(i8)` cast (zero release cost) to catch any future non-canonical mask regression. Added `black_box_debug_preserves_value`; existing ordering tests continue to exercise the cast. |

The parent's structural guard in `tests/security.rs` still forbids
`conditional_select`, `ConditionallySelectable` and `CtOption` in the parent's
non-test sources and pins every `Choice::from` call there to a literal 0/1. The
fork makes those rules defense in depth rather than the only thing keeping the
0/1 invariant true; the guard itself was kept unchanged.
