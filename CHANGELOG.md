# Changelog

Short, and deliberately about **the wire format** first: this construction is not a
standard, so a consumer needs to know when the bytes move. Versions below refer to
construction revisions; the crate version in `Cargo.toml` is `0.1.0`, and no *semantic*
release tag has been cut (the CI release job publishes rolling `sha-<short>` tags — one per
green push to `main` — which are build artefacts of that job, not construction revisions).

## Unreleased

### Vendored BLAKE3 `Hasher::zeroize` skips CV-stack wipe when `cv_stack` was never written

For messages whose keyed-BLAKE3 inputs never push a subtree chaining value onto the
CV stack (a single chunk of at most 1024 bytes — e.g. every 64-byte message's
derivation and tag calls), `cv_stack` backing never holds any chaining value of that
hasher, yet `Hasher::zeroize()` wiped all 1760 bytes of it. Each v0.6 `encrypt` or
`decrypt` makes six `blake3_keyed_multi` calls (seven under `dual-mac` decryption),
so on short messages that wasted 660 volatile 16-byte stores per direction:

- In the vendored fork (`blake3/`), `Hasher` now carries a private
  `cv_stack_touched` flag maintained by a single `cv_stack_push` funnel (shared by
  `push_cv` and `merge_cv_stack`). `zeroize()` skips the 1760-byte stack wipe only
  while that flag is `false` (it always wipes `key`, `chunk_state` and
  `initial_chunk_counter` and still sets `zeroized`). `reset()` does **not** clear
  the flag, because `reset()` only resets `len` and leaves stale chaining values in
  backing storage; once `cv_stack` has been touched, `zeroize()` still wipes the
  entire backing array.
- `reset()` retention, `merge_cv_stack` pushes, idempotent double-zeroization and
  the pre-existing `test_zeroize_wipes_the_whole_cv_stack_backing_array` (unmodified)
  pin the contract. Wire format, public API and fault-model diversity are unchanged.
- Measured on this repository's Windows VM (release `lto`/`codegen-units=1`): 64 B
  `hardened` encrypt improved ~10% (2.72 -> 2.45 µs) and decrypt ~11% (3.32 -> 2.97 µs)
  (`performance.md`, 2027-01-01 section). Explicit SSE2 `xor_or_copy_256` was
  evaluated alongside it and rejected: release `chacha20_apply` already vectorises
  the 256-byte tail XOR into SSE2 (`movups`/`pxor`), and a separate
  `#[target_feature]` helper regressed 1 MiB encryption on this host.

### WebAssembly SIMD128 (`wasm32` and `wasm64`) and CI build-and-execute gates

Wire format and public API are unchanged (KATs and `tests/vectors_v06.txt` verified
identical on wasm32 and wasm64). Previously this crate had neither BLAKE3 SIMD nor
ChaCha20 SIMD on WebAssembly and CI never compiled or executed the crate itself on
a wasm target:

- **BLAKE3 `wasm32_simd` is enabled by default** in the crate's `blake3` path
  dependency (`Cargo.lock` and all vendored lockfiles unchanged). In the vendored
  BLAKE3 fork (`blake3/`), `pure` now overrides `wasm32_simd` (builds cleanly and
  emits no `v128` instead of compiling SIMD or panicking), and on `wasm64` its
  `build.rs` probes `-msimd128` support before compiling `c/blake3_wasm64_simd.c`
  and falls back to portable scalar with a warning when unsupported.
- **ChaCha20 `v128` kernels on the main path**: pure-Rust `core::arch::wasm32`
  two-block interleaved (`blocks2_xor`) and single-block (`block1`) kernels on
  `wasm32`, and a clang-compiled `<wasm_simd128.h>` C kernel (`src/wasm64_chacha.c`,
  linked via a symbol-indexed `ar` archive written by `build.rs` with no `cc`
  build-dependency) on `wasm64`. Missing `-msimd128` compiler on `wasm64` falls
  back to scalar with a warning. `pure` and Kani disable both ChaCha20 and BLAKE3
  SIMD on wasm so `pure` modules run on engines with SIMD disabled. The `ultra`
  witness stays pure scalar for fault diversity.
- **Measured in Wasmtime 31 on this host** (interleaved A/B, medians): `hardened`
  1 MiB encrypt/decrypt improved **4.74x / 4.94x** (63/60 -> 300/296 MiB/s) and
  `ultra` improved **1.51x / 1.79x**; `wasm64` SIMD vs scalar fallback improved
  **4.38x / 4.46x** at 1 MiB (`performance.md` 2026-12-31 WebAssembly section).
- **Feature contract on bare wasm documented and tested**: `rng` (hence `ultra`
  and `masking`) builds and runs out of the box on `wasm32-wasip1`, whereas on
  `wasm32/64-unknown-unknown` it requires the application to enable a
  `getrandom` 0.4 backend (`wasm_js` or custom `getrandom_backend`); this crate
  never substitutes weak entropy (`README.md`, "WebAssembly").
- **CI**: new `wasm32-simd` job and extended `wasm64-simd` job run
  `tools/wasm_check.py` — real unit tests (including `ultra`, `masking`, revisions
  and new wasm SIMD unit tests), KAT/differential/security suites under Wasmtime
  on `wasm32-wasip1` (both SIMD-enabled and with SIMD disabled for `pure`), bare
  `wasm32-unknown-unknown` feature checks, and `wasm64-unknown-unknown` `cdylib`
  execution against published KATs for clang SIMD, missing-compiler fallback and
  `pure`. `wasm32-simd` is added to `release`'s `needs` so no release is cut
  without both passing.

### `ultra` witness scalar-kernel performance optimisation (no security-model change)

Optimised the `ultra` second implementation (`src/witness.rs`) internally without
changing the wire format, any public API, or any defence layer:

- ChaCha20 and HChaCha20 rounds now advance 16 named scalar `u32` locals through
  value-level quarter rounds, and `keystream_xor` XORs full 4-byte words with
  `wipe_words` state wipes instead of byte-by-byte XOR and 64-byte byte-wise volatile
  wipes per block.
- Keyed BLAKE3 uses a compile-time-derived 7-round message schedule (no per-round
  stack-array permutation or dead seventh permutation), 16 scalar working locals,
  and streams full interior 64-byte blocks directly from the input slice without
  an intermediate word buffer or per-block re-zeroing.
- The witness remains pure scalar (no SIMD kernels, no `target_feature`, no shared
  code with the main path or `blake3`/`subtle`), keeping fault diversity from the
  main path's SIMD backends. Gates, `dual-mac`, constant-time comparisons, wipes
  and `scrub_stack` at the entry points are unchanged.
- Measured on a 4-vCPU Xeon Platinum 8173M VM (shipping `lto`/`codegen-units=1`
  profile, interleaved A/B medians): `ultra` end-to-end encrypt/decrypt improved
  1.05–1.27x across 64 B to 1 MiB and the standalone witness decryption pass
  improved from ~8.32 ms to ~5.4 ms per MiB (`performance.md` 2026-12-31 section).

### Vendored BLAKE3: `v128` SIMD support on `wasm64` targets

Fixed the vendored BLAKE3 fork (`blake3/`) only enabling its `v128` SIMD backend on
`wasm32-*` targets (`is_wasm32()` in `blake3/build.rs`). Enabling the `wasm32_simd`
feature on a `wasm64-*` target now compiles and uses a v128 SIMD128 backend:

- `blake3/build.rs` emits `blake3_wasm64_simd` and compiles the new
  `blake3/c/blake3_wasm64_simd.c` with `-msimd128` when the `wasm32_simd` feature is
  enabled on `wasm64` targets (`wasm32` targets are unchanged and continue to use
  `src/wasm32_simd.rs`). C SIMD intrinsics are used because Rust's `core::arch::wasm64`
  module is still behind the nightly `simd_wasm64` feature gate (`rust-lang/rust#90599`).
- `blake3::platform::Platform` registers `WASM64_SIMD` with `simd_degree() == 4`,
  `MAX_SIMD_DEGREE == 4`, `Platform::detect()`, the checked `Platform::wasm64_simd()`
  constructor, `compress_in_place`/`compress_xof` and 4-way parallel `hash_many`
  (with portable handling for the remaining 0–3 tail inputs and guard-page-safe
  loads that never cross a block boundary).
- Cross-compiling `blake3` for `wasm64` with `wasm32_simd` for SIMD uses a C
  compiler with `wasm64` SIMD support (set `CC` or `CC_wasm64_unknown_unknown` to
  `clang`); when no `-msimd128` compiler is found, `build.rs` now warns and falls
  back to portable scalar (see the WebAssembly entry above). The CI job
  (`wasm64-simd`, also a release gate) builds a `wasm64` module with `wasm32_simd`,
  checks that v128 opcodes are present, and executes the official BLAKE3 KATs
  under Wasmtime with `memory64` and SIMD enabled — and now also executes this
  crate's own `wasm64` SIMD, fallback and `pure` builds via `tools/wasm_check.py`.


### Optional `masking` feature: first-order Boolean-masked v0.6 engine and fourth release bundle

Added the opt-in Cargo feature `masking = ["ultra", "v06"]` (audit item 2.3a, power/EM
side-channel masking). It exposes `xchacha20_blake3_siv::masking` (`encrypt`,
`encrypt_in_place_detached`, `decrypt`, `decrypt_in_place_detached`, `decrypt_bounded`,
`decrypt_bounded_with_aad`) in `src/masking.rs`:

* computes the **unchanged v0.6 wire format** end-to-end on two-share Boolean masks
  (`[u32; 2]`, value `a ^ b`) for `k_in`/`k_out`/`enc_seed`, all keyed-BLAKE3 chaining
  values and inner/tag words, `enc_key`/`enc_nonce` and the ChaCha20 keystream; AND is
  chained ISW with `black_box` barriers and addition is a masked Kogge–Stone prefix;
* seeds a per-evaluation `xoshiro128**` mask pool from 32 bytes of OS CSPRNG entropy
  via `random::fill`; on entropy failure it returns the new feature-gated
  `Error::RandomnessFailed` before deriving any key material and never falls back to
  unmasked arithmetic;
* deliberately **does not** run `ultra`'s unmasked witness on the masked path (that
  would leak through the unmasked evaluation); uses two independently masked tag
  derivations plus `hardened`'s two-gate `accept_or_reject` instead;
* is **not** wired into crate-root `encrypt`/`decrypt` (so `--all-features` builds
  keep normal speed and callers opt in explicitly via `masking::*`). The exception is
  `examples/xsiv_stdin.rs`: when built with `feature = "masking"`, it imports
  `encrypt`/`decrypt`/`decrypt_in_place_detached` from `masking`, so the new release
  bundle **`xsiv-<short>-ultra-masking.tar.gz`** (built with `--features ultra,masking`)
  runs masked operations in its bundled CLI while producing byte-identical KATs. CI's
  release job now builds, verifies and publishes **four** bundles (`opt-out`,
  `hardened`, `ultra`, `ultra-masking`), gated on a new `test` matrix leg
  (`release, ultra and masking`). `tests/masking.rs` and source-shape guards in
  `tests/security.rs` and `tests/variable_latency.rs` cover the new engine.

Documented limits (README "`masking` (under `ultra`)"): first-order probing model only;
not higher-order, horizontal, glitch or Hertzbleed protection; input key/plaintext and
returned tag/ciphertext/plaintext cross the unmasked API boundary; the mask PRG itself
is unmasked; and **no TVLA / ISO 17825 leakage assessment has been run on hardware**.

### Dependency updates and EasyCrypt archive pin

Merged the weekly Dependabot updates: `cc` 1.14.0 -> 1.15.0 in the root and
`blake3/` locks (#39, #41) and `taiki-e/install-action` 2.91.0 -> 2.91.4 at all
seven sites (#40). Later Dependabot weekly bumps (#43, #44, #45) move
`taiki-e/install-action` 2.91.4 -> 2.91.9 and `cc` 1.15.0 -> 1.16.0 plus `libc`
0.2.191 -> 0.2.192 across all four lockfiles (`Cargo.lock`, `blake3/Cargo.lock`,
`fuzz/Cargo.lock` and `subtle/Cargo.lock`, all of which carry `libc`, and the
three that carry `cc` all keep `cc` on one version). `formal/easycrypt/ci_check.sh` fetches Why3 1.4.0's official
release tarball through opam's content-addressed cache, because GitLab's tag
archive began returning an anti-bot HTML page instead of the tarball; the
SHA-256 pin verifies the archive, and `autoconf` now runs only when the shipped
`configure` script is absent.

### Issue A40/A41 follow-up: whole-copy guard catches method-form and chained copies

The existing `no_wiped_binding_is_rebound_reassigned_or_laundered` guard checked a bare
path, five copying methods on a bare receiver, and four `Call` spellings. Two method-form
twins escaped it and were measured green on `1e806d2`:

* `let stolen: Vec<u8> = subkey.into();` — `into` was in the `Call` whitelist, but a
  method call's receiver is never passed through `root_is`;
* `let stolen: Vec<u8> = subkey.iter().copied().collect();` — the chain root is `iter`,
  which is not a wiped name, and each receiver step was inspected alone.

The guard now matches the whole receiver subtree for copy-producing methods (`into`,
`collect`, `try_into`, `to_string` and the existing copy methods; `copied`/`cloned` are
adapters, and a chain only counts when the final method produces an owned copy such as
`collect`), adds `collect` to the `Call` form, and keeps read-only chains such as
`expected.as_slice().ct_eq(stored)` clean. A synthetic negative-control test,
`the_whole_copy_guard_sees_method_form_and_chained_copies`, pins both original plants
and the broader method/qualified/pointer-read/generic-collect forms, with read-only
controls (`len`, indexing, `ct_eq`, `as_slice`) that must stay quiet. `tests/security.rs`
is now 51 tests on this tree (the original 50 plus the new control). The `build.rs`
manifest parser now also accepts the dotted, quoted and inline-table `[package]` spellings
Cargo accepts (with regression tests, including that dotted keys nested in another table
do not qualify as package identity). Kani's stale "four concrete tag" wording, the
`zeroize_array` production-shape claim, and the shared-hash allocation notes in `lib.rs`
were brought in line with the code. The A4 injectivity tool now verifies the shared
`tag_inner_hash` call for v0.5/v0.6 instead of looking for a per-revision `head` layout
that no longer exists. No production code or wire format changed.

### Review follow-up: shared tag fast path, Kani/Fuzz coverage, and safeguard hardening

A line-by-line review of the v0.6 path found the tag fast-path and formal/fuzz
coverage had not followed the v0.5/v0.6 code split, plus several build/test/proof
gaps. All adopted fixes keep the wire formats unchanged and preserve the
security-first contract:

* **P1/P2 — shared inner tag hash.** `derive_tag`'s contiguous 2–64 KiB fast path
  (with `try_reserve_exact` fallback and `zeroize_slice`) moved into the single
  shared `tag_inner_hash` used by v0.3/v0.4 `derive_tag` and by v0.5/v0.6
  `compute_tag`. The default v0.6/v0.5 tags regain the mid-size BLAKE3 batch
  speedup; the allocation contract in README/crate docs and the wipe-witness table
  were updated. New concrete Kani harnesses `tag_matches_the_model_with_v06_seed_binding`
  and `tag_matches_the_model_with_v05_seed_binding` pin the 64-byte one-block and
  72-byte two-block seed-bound outer layouts and all 65 output bytes (Kani total
  21 harnesses; `COMMITTED_HARNESSES=21`).
* **P3/P8 — zeroization proofs.** `zeroize_array_clears_all_bytes` now also proves
  the production `[u8; 8]`, `[u8; 40]`, `[u8; 64]` and `[u8; 73]` shapes; stale
  8-byte chunk/alignment comments were corrected to the 16-byte `AlignedZero`
  implementation.
* **P4 — fuzz coverage.** `fuzz/fuzz_targets/roundtrip.rs` now checks in-place tag
  equality (`t2 == tag`), `decrypt_bounded_with_aad`'s `AadTooLong`/`MessageTooLong`
  bounds, and every compiled revision through allocating, in-place and both
  bounded entry points. Added fuzz features forwarding `v04`/`v05`/`ultra` with
  dependency default features off; CI/`verify.sh` add a
  `--no-default-features --features v04,v05` run covering root v0.3 and v0.4/v0.5.
* **P5 — build guards.** `build.rs` now validates the vendored `blake3`/`subtle`
  manifests' package name/version against 1.8.7/2.6.1 and watches the `blake3`
  directory (because a missing `rerun-if-changed` path forces a rerun every build)
  so creating/removing `blake3/upstream-sync` triggers the refusal. Added parser
  unit tests.
* **P6/P7/P9/P10/P12 — low-level hardening.** Added API-level doc warnings on the
  opt-in weaker v0.4/v0.5 constructors; made `witness.rs`'s `CvStack` chunk-count
  precondition and `checked_sub` release-effective with an accurate comment;
  narrowed `v03.rs`'s witness import to `ultra`; unified the aarch64 NEON tail gate
  to `n - off >= 256`; replaced production fixed-length `try_into().unwrap()` sites
  with explicit infallible array construction (with a `NONCE_LEN >= 16` const
  assertion); hoisted the scalar-tail 64-byte keystream scratch and wipe out of the
  loop (one wipe instead of per block; `crate::zeroize_*` count 122).
* **P11 — test-hook witnesses.** `Plaintext::drop` now records a post-wipe
  spare-capacity witness used by the spare-tail test; `CORRUPT_CIPHERTEXT` fails
  loudly on an empty ciphertext instead of silently skipping; rejection tests use
  a panic-safe `test_fault::guard` that restores the prior mode on unwind.

### Deep audit runner-flake fix: baseline timeout and shutdown-marker detection

The scheduled `Deep checks` run on `a7d38e1` (50792486979) failed after hosted runners
evicted sweep shards and one shard hit the sweep's own baseline timeout. No crate or wire
format change.

* **`tools/fi_instruction.sh` baseline timeout.** The unpatched `ultra` decision test takes
  about 1 s on an idle host, so four concurrent shards under the fixed 5 s fault timeout
  timed out on a loaded runner; `TimeoutExpired` escaped uncaught from the baseline and
  failed shard 7/20. The baseline now has its own 120 s window and a timeout is classified
  as could-not-run (exit 3), like the containment control, instead of an ordinary shard
  failure.
* **`.github/workflows/retry-runner-shutdown.yml` marker lookup.** GitHub sometimes exposes
  only `"The operation was canceled."` or `"Process completed with exit code 143."` as the
  check-run annotation for a runner-stopped job, while the explicit `"received a shutdown
  signal"` wording remains in the job log. The classifier now checks annotations first and
  falls back to the job log (still requiring the explicit shutdown/lost-communication
  wording, so real verdicts and timeout-minutes hits stay red). The previous annotation-only
  check classified all such stopped shards as `other` and left the run red without retrying.

### Audit follow-up: gate-binding AST guard, dependency tightening, fresh fuzz lock

A second review of `a7d38e1` found one remaining text-guard bypass and several low-risk
dependency/cleanup items; the wire format is unchanged.

* **F-1 (gate provenance).** The gate-shape guard was text-only, so inserting
  `let gates = (gates.0, gates.0);` after the hardened gate block and before
  `accept_or_reject` collapsed the second gate into the first with the whole suite green
  (v03–v06). `tests/security.rs` now has an AST test pinning the single immutable `gates`
  binding, its `(first, second)` block tail, the two `gates.0`/`gates.1` call operands,
  and no shadowing/extra paths. **F-3:** the same AST test pins the top-level secret wipes
  and `scrub_stack()` before the first decision call. **F-2:** allocation spelling lists
  for `src/lib.rs` and the revisions are shared and include `<Vec<u8> as From<&[u8]>>::from`
  / `From::from(`.
* **F-4 (measured cost wording).** Updated the second-gate cost from the stale "1.4 ns"
  to the measured 3.8 ns fold (including barrier) and ~139 ns whole gate (~134 ns of two
  `subtle` passes) in `src/lib.rs`, `README.md`, `performance.md`,
  `SECURITY-ANALYSIS.md` and `tests/decision_scope.rs`.
* **D-1/D-2/D-4 (fork dependency hygiene).** `blake3`'s `constant_time_eq` is now optional
  behind `ct_eq`, enabled by `std` in the fork's own build but not by the parent's
  `default-features = false, features = ["zeroize"]` build, removing `constant_time_eq`,
  `rustversion` and two build scripts from the parent's runtime/build closure; the
  `arrayvec/zeroize` feature was removed (no caller); the `cpufeatures` floor is 0.3.2.
  `fuzz/Cargo.lock` was refreshed (`cpufeatures 0.3.2`, `zeroize 1.9.2`, `cc 1.14.0`,
  `libc 0.2.191`, etc.; the stale `constant_time_eq`/`rustversion` edges are gone).
  **D-3:** `blake3/build.rs` emits rerun directives for toolchain env variables
  (`AR`, `CPPFLAGS`, target-suffixed `CC`/`CFLAGS`/`AR`, etc.).
* **AVX2 XOR/store fast path.** `x86_simd::xor_or_copy_512` handles the 512-byte `blocks8`
  keystream XOR/store at AVX2 width (Separate, InPlace and Keystream inputs) instead of
  routing it through the baseline-compiled generic `xor_or_copy`; no allocation, state or
  wipe change, and the caller still wipes the keystream scratch. `tests/variable_latency.rs`
  and `tests/README.md` record the three added `for` loops and one `match` (all public
  length/variant tests).
* Not adopted: **O1** changes v0.6's documented default no-concat-allocation contract;
  **O4** drops the two-way `subtle` redundancy from gate2; O2b/O3/O5 alter large unsafe or
  wipe-scope surfaces and remain separate design decisions.

### Audit follow-up: corrected v0.6 CMT-3 claim, structural guards, failure-path tests, ctgrind v04/v05, seed-bound Coq

An external audit found two bound claims wrong, four test/documentation gaps and two
coverage gaps; all are fixed here without changing any wire format.

* **A-1/A-2 (bounds).** The claim that `v0.6`'s attacker-chosen CMT-3 is `2^260` (better
  than `v0.4`'s `2^256`) was false: the v0.6 joint outer map is graded — collide
  `(k_out, enc_seed[0..24])` (448 bits, birthday `2^224`), then match the linked-message
  256-bit `X` target at `2^256` — so CMT-3 is `≈2^256`, tying `v0.4`; `2^260` is only the
  generic 520-bit output-collision upper-bound term, and A6⁺ as a generic 704-bit collision
  assumption is invalid at that cost. `v0.5`'s `2^160` is likewise only the generic 320-bit
  state birthday upper bound, not a reached attack, so `v0.5`'s dominance rests on the
  target (`2^-320`/`2^-64` vs `v0.4`'s `2^-512`/`2^-256`), not a CMT-3 comparison. Updated
  `tools/commitment_bound.py` and `tools/tag_state.py` (both now check the graded stage 1/2
  costs and the target-axis dominance, not the old false claims), `tools/ref_impl.py`,
  `src/lib.rs`, `src/v05.rs`, `src/v06.rs`, `Cargo.toml`, `README.md`,
  `SECURITY-ANALYSIS.md` and this changelog.
* **A-3 (structural guards).** The default v0.6 path had no AST/placement guard for the
  entry-point wipes or the second gate's shape, so eight injected faults (constant `cfg`
  disabling decrypt wipes, macro-hidden wipes, reject-only branch wipes, second gate made
  equal to the first, etc.) stayed green. `tests/security.rs` now scans v04/v05/v06 with
  the constant-cfg, macro and `crate::`-qualification checks and adds an AST test requiring
  unconditional top-level wipes/scrubs in all four entry points of every revision;
  `tests/decision_scope.rs` pins the exact two-gate expressions and rejects collapsed
  shapes for all revisions. `src/v04/v05/v06.rs` zeroize calls are `crate::`-qualified so
  the whole-file fallback is shadow-safe.
* **A-4 (model independence wording).** The Rust v04/v05/v06 models link the vendored
  `blake3` path fork (the same dependency as the crate), so they pin construction/layout,
  not primitive independence; docs now say so, with `tools/ref_impl.py` (third-party Python
  `blake3` + hand-written ChaCha20/HChaCha20) and the vector files named as the
  primitive-independent anchor. Also corrected A-5 stale docs: v0.4 has the full API;
  `v0.3` is not the default; the move changed module path/import spelling only (wire
  format/guards unchanged); default v0.6/v0.5 tag hashing allocates no concatenation
  buffer (that window is v0.3/v0.4's `derive_tag` only), so the default decrypt peak is
  `2·len(M)` (`3·len(M)` under `ultra`).
* **A-6/A-7 (tests).** Added `a_rejected_in_place_decrypt_zeroizes_the_buffer` for v05 and
  v06 (tampered ciphertext, tampered tag and wrong AAD); `tests/ctgrind.rs` now exercises
  v04/v05 allocating and in-place entry points on accept and reject paths with poisoned
  secrets, and `tools/ctgrind.sh` enables `v04,v05` in all three configurations and
  requires six tests instead of four.
* **A-8 (Coq scope).** `formal/Commitment.v` gained `Section SeedBoundModel`, proving the
  v0.5/v0.6 seed-bound tag structural case split (`sb_cmt3_needs_seed_bound_collision`
  etc.); its header and `formal/README.md` state that attack costs are not mechanized.
* `formal/Commitment.v` SeedBoundModel is compiled by `coqc`; scripts, fmt, clippy, tests
  and CI re-run.

### Proactive dependency audit: vendored `subtle` fork (upstream #155 and #156)

The dependency closure was audited proactively rather than waiting for upstream
syncs, recursively across the root runtime/build graph, the dev graph, the fuzz
graph and the vendored BLAKE3 fork. Every runtime direct dependency is at its
current crates.io release (`arrayvec 0.7.9`, `cc 1.14.0`, `cfg-if 1.0.5`,
`constant_time_eq 0.6.2`, `cpufeatures 0.3.2`, `getrandom 0.4.4`,
`rustversion 1.0.23`, `subtle 2.6.1`, `zeroize 1.9.2`) and the open issues /
recent fixes for each were read against the surfaces this crate and its fork
use: no applicable defect was found in `constant_time_eq` (its x86/ARM inline-asm
BARRIER path is the one taken on all shipped targets; issue #12 is its
documented `black_box` fallback), `zeroize` (#1616 short-`String` performance and
#653 `Option` are in surfaces not used), `getrandom`, `arrayvec`, `cpufeatures`
(#1598 `vpclmulqdq` is not a feature queried anywhere in the graphs) or `cc`.
Dev dependencies behind latest are intentional (reference/benchmark-only under
the MSRV, or next-major APIs). `blake3` remains the previously documented fork.

`subtle` is in the shipped closure and had two concrete defects, so it is now
vendored as `subtle/` with a patch ledger (`subtle/PATCHES.md`):

* **Upstream #155 (soundness/UB):** `Choice`'s 0/1 invariant was enforced only by
  a `debug_assert!`. In release builds `Choice::from(x)` stored any `u8` through
  the barrier, so safe code could build a non-boolean `Choice`;
  `u8::conditional_select(1, 2, Choice::from(2))` returned `3` (measured) and
  `Ordering::conditional_select` cast an invalid enum discriminant back to
  `Ordering`. `Choice::from` now branchlessly normalizes any nonzero byte to 1
  (`(x | x.wrapping_neg()) >> 7`) before the barrier in every build. Internal
  canonical paths use a private `from_canonical` that keeps the single upstream
  barrier, and `BitAnd`/`BitOr`/`BitXor`/`Not` and
  `ConditionallySelectable for Choice` route through it, so every safe
  constructor preserves 0/1.
* **Upstream #156 (timing hardening):** the `[T]::ct_eq` slice loop accumulated
  `x &= ai.ct_eq(bi).unwrap_u8()` with no barrier on the accumulator; the
  optimizer may use the fact that `x & y` cannot become nonzero after `x == 0`
  to emit a secret-dependent early exit. The accumulator now passes through the
  barrier every iteration (`x = black_box(x & ...)`) and is finalized with
  `Choice::from_canonical`. The parent already enabled the
  `core_hint_black_box` feature; that path now names a `black_box` wrapper over
  `core::hint::black_box`. Upstream PR #147's extra `#[inline(never)] const fn`
  wrapper was evaluated and not adopted: `core::hint::black_box` is the stronger
  barrier and the direct call avoids the out-of-line stack traffic.
* **Wiring and guards:** `[dependencies]` and `[dev-dependencies]` carry direct
  `path = "subtle"` edges and `[patch.crates-io]` redirects the dev graph's
  `chacha20poly1305 -> universal-hash -> subtle` edge to the fork. `build.rs`
  rejects a manifest whose `blake3`/`subtle` dependency or patch edge loses its
  path or whose fork tree is absent; `tests/blake3_fork_equivalence.rs` checks
  both forks through `cargo metadata`, the manifest parser (including
  `[patch.crates-io]`) and `publish = false`, plus a runtime regression for
  `Choice::from(2)`, slice `ct_eq` and `CtOption` Debug redaction; `subtle/` is
  excluded from the root workspace, has its own committed `Cargo.lock`, and is
  audited/denied/formatted in `ci.yml`, `deep.yml`, `verify.sh` and the
  mutator/cache/ctgrind copy lists. `tests/security.rs`'s structural `Choice`
  guard is unchanged and remains as defense in depth, with its rationale updated
  to the fixed fork.

An independent second-pass audit of the vendored fork then found and fixed three
issues that were not upstream tracker entries (`subtle/PATCHES.md` A1-A3):

* **`CtOption<T>` Debug leak.** The derived `Debug` printed the stored `value`
  even when `is_some` was false, contradicting the type's own "never exposed"
  contract for dummy or secret-derived payloads left in a failed operation.
  `Debug` is now manual and redacts the value field to `None` unless `is_some`
  is true; covered in both the fork suite and the root fork-wiring test.
* **Equality-path canonicalization (barrier-preserving).** Primitive
  `ct_eq`/`ct_gt` produce values that are mathematically always 0 or 1 but paid
  `Choice::from`'s full byte normalization on top of the barrier; they now use
  `from_canonical`, keeping the same optimization barrier and removing only the
  redundant arithmetic. A single-barrier slice loop and an 8-byte word-fold
  override were prototyped and rejected on security review: `[T]::ct_eq` keeps
  both the upstream per-element `Choice` barrier and the upstream-#156
  per-iteration accumulator barrier, and keeps the byte-at-a-time shape that the
  parent's `hardened` fault-diversity design pairs with its independently
  written 8-byte `ct_eq_independent` fold. Added length/alignment/mismatch
  coverage for lengths 0..=100.
* **Low-cost hardening.** `BlackBox<T>` now implements `Debug` through its
  barrier instead of a derived unbarriered field read; `ConditionallySelectable
  for Ordering` gained a debug-only discriminant assertion before its existing
  `repr(i8)` cast.

A further independent pass over the manifest guard, the BLAKE3 fork and the
remaining source found and fixed:

* **`build.rs` dependency-provenance parser bypasses.** Aliased dependencies
  (`s2 = { package = "subtle" }`), dotted dependency keys (`subtle.path = …`),
  a `[workspace.dependencies]` decoy, character-level brace counting inside
  strings, quoted/spaced section headers (`[patch."crates-io"]`,
  `[patch . crates-io]`, `["dependencies"]`), and multi-line strings could
  either hide a registry edge behind a passing entry or satisfy `checked`
  without checking the real edge. The parser now lexes quoted/literal/multi-line
  strings, splits dotted keys and quoted headers, ignores `[workspace.dependencies]`
  (not an edge of this package), recognizes dependency-table aliases by
  `package`, and requires every target entry to carry the vendored `path`.
  Seven unit tests inside `build.rs` cover the valid and bypass spellings and
  run in CI and `verify.sh` via `rustc --test build.rs`; the real manifest is
  still checked by both `build.rs` and `tests/blake3_fork_equivalence.rs`.
* **BLAKE3 fork stack-residue wipe pass (`blake3/PATCHES.md` D-hash-wipe-3).**
  Key-derived locals outside the explicit `Zeroize` targets were left on the
  stack: `Hash::from_hex` (both outcomes), key/context word copies in
  `keyed_hash`/`Hasher::new_keyed` and `derive_key`/`Hasher::new_derive_key`,
  `Output::chaining_value`'s local `cv`, both intermediate CV arrays in
  `compress_subtree_to_parent_node`, the temporary `ChunkState`/`Output` in
  `hash_all_at_once`, the chunk/subtree temporaries and replaced `ChunkState`
  in `Hasher::update_with_join`, the replaced `Output`/right CV in
  `Hasher::final_output`, and `OutputReader::fill_one_block`'s 64-byte block.
  All are now wiped with the shared volatile helper after last use; the wire
  bytes and public API are unchanged. This costs about 1.9% in the 64-byte
  callgrind probe (606,046,540 vs 594,885,523 instructions) and is accepted
  as residue hardening rather than traded away for speed. The 51/13, 58/13 and
  50/13 tests of the fork pass with default, `zeroize` and `pure` release
  feature sets.
* **aarch64 short-message scratch gate.** `chacha20_apply`'s NEON four-block
  path now mirrors x86's `n >= 256` guard, so empty/short messages no longer
  zero-fill and wipe a 256-byte keystream scratch the loop never writes. The
  control-flow inventory records this and the `Page::drop` lock-release guard
  (`src/lib.rs` 48 `if`, 16 `while`, 26 `for`, 3 `loop`, 7 `match`; both new
  branches depend only on public values: message length and the page's lock flag).
* **`LockedKey` unwind hardening.** `Page::drop` now releases `mlock` and
  restores dumpability via `unlock_range_with` if construction unwinds after a
  successful lock but before `LockedKey` is returned; the normal `LockedKey::drop`
  still wipes before unlocking and clears the flag so the page is not unlocked
  twice.
* **Default-revision documentation.** The crate-root docs and README opening
  construction now state `v0.6` as the default (with its formula and
  `2^-520` target/`2^-264` expected, CMT-3 `≈2^256` graded/tying v0.4, key route
  `2^384` bounds) and label the existing formula/table as the frozen `v0.3` baseline, which had
  been presented without that distinction; stale "default v0.3 API" comments
  in the module docs and manifest were corrected.

Validation on the NAT host: `subtle`'s own suite 36/36 plus 7 doctests in debug
and in release with `core_hint_black_box`; BLAKE3 fork 51/13 default, 58/13
`--features zeroize`, and 50/13 release `--features pure`; `build.rs` parser
unit tests 7/7; root `cargo test --locked --release --all-features` green (all
21 test binaries and the doc-tests, including `blake3_fork_equivalence` 12/12
and `security` 48/48); root clippy (`-D warnings`, default and `--all-features`)
clean; fmt clean including both forks and the fuzz crate; `cargo doc
--no-deps --all-features` with `-D warnings` clean; `cargo deny --locked check`
and `cargo audit --deny warnings` clean on all four graphs (root with 85 packages,
`fuzz/` 19, `blake3/` 67, `subtle/` 15) with the advisory cache offline;
`tools/ctgrind.sh --no-selftest` clean (exit 0, 147 outside-crate startup
reports ignored in all three configurations and no crate-frame report) in the
default, `--no-default-features` and `--features ultra` configurations;
`tools/stack_residue.sh` PASS in the default and `--ultra` configurations; and
the fork wiring tests in `tests/blake3_fork_equivalence.rs` pass with
`cargo metadata --locked --offline`. Performance: callgrind on the
10,000-iteration 64-byte `examples/profile_probe` moves 589,534,245 ->
606,046,540 instructions (+2.80%) overall: +0.91% for the upstream #156
per-iteration accumulator barrier and +1.88% for the additional BLAKE3 residue
wipes. A single-barrier slice prototype reached 589,644,934 instructions
(-0.88% versus the #156-only fork) but was discarded: it removed the upstream
per-element barrier and therefore lowered constant-time defense-in-depth, which
this audit does not trade for performance. Wall-clock runs of the same probe on
the NAT host were noise-dominated (values for the same binary ranged ~5.4-9.7
us/message), so they do not resolve a <1% difference; the instruction count is
the stable measurement.

A third line-by-line audit covered the remaining crate sources, revisions, witness,
verification scripts, vendored forks and runtime dependency implementations. The
main AES/ChaCha/BLAKE3 paths, all four revision modules, witness cross-checks, length
arithmetic, constant-time gates and input decoding had no new defect found; the
verified fixes were in residual-secret wiping and in gates that could silently under-check:

* **BLAKE3 fork residue pass (`blake3/PATCHES.md` D-hash-wipe-4).** Under `zeroize`,
  `merge_subtrees_inner` left `mode.key_words()` as a stack temporary and
  `merge_subtrees_non_root` dropped the returned `Output` (key words plus child block)
  unwiped; `compress_chunks_parallel` dropped the remainder `ChunkState` and `Output`
  before copying its CV; `compress_subtree_wide` dropped its intermediate `cv_array` of
  keyed CVs at both returns. All now wipe the used range through the shared volatile
  helper after last use. The 64-byte callgrind probe is unchanged at 606,046,595
  instructions (the added wipes are on multi-chunk and public hazmat merge paths, not
  the single-chunk hot path).
* **BLAKE3 C library dispatch race (`c/blake3_dispatch.c`).** Compilers without
  `<stdatomic.h>` fell back to plain non-atomic reads/writes of `g_cpu_features`, racing
  on concurrent first calls. GCC/Clang now use their `__atomic_load_n`/`__atomic_store_n`
  builtins as the fallback (C11 and MSVC paths unchanged); the Rust crate uses
  `cpufeatures` and was unaffected. Recorded as C20 in `blake3/PATCHES.md`.
* **Manifest guard patch-source bypass.** `build.rs` recognized only
  `[patch.crates-io]`, while Cargo also accepts explicit registry URLs such as
  `[patch."https://github.com/rust-lang/crates.io-index"]`; a fork edge could be patched
  outside the checked table. Any `[patch.*]` table is now checked (including the URL
  spelling), with a regression test; parser tests are 8/8.
* **Constant-time report classifier.** `tools/ctgrind.sh` matched a short list of
  memcheck header kinds, so other report kinds (invalid free, overlap, etc.) were counted
  as zero and `--error-exitcode=99` was accepted without a recognised report. Every
  one-space header line is now counted, and exit 99 with zero recognised reports fails
  closed. The default run still passes (149 outside-crate startup reports now counted,
  no crate-frame report).
* **Verification-gate completeness.** `verify.sh` now passes `--require-z3` to the
  width-parametric proof tools under `--deep`/`--all` (so a missing Z3 is a failure, not
  an exit-0 skip), includes `encrypt_fault` in its per-target suite guard, and runs the
  mutation campaign over both `src/lib.rs` and `src/v06.rs` as CI does;
  `tools/mutation_evidence.py` prints the same command. `tools/gen_v04/05/06_vectors.py`
  gained `--check` modes, run reference self-checks before emitting, and are wired into
  `verify.sh` and the CI differential job so stale v0.4–v0.6 fixtures cannot replay
  silently. `tools/cache_profile.sh --trace` now honours `$SETARCH` and probes
  `--addr-no-randomize` like counts mode, mapping an unavailable launcher to exit 3
  instead of a shell failure.
* **Hardware-acceleration dependency assessment.** Runtime dependencies are `blake3`
  (already forked; default features build x86/x86-64 SSE2/SSE4.1/AVX2/AVX-512 C/asm
  kernels and little-endian aarch64 NEON kernels; `pure` is off), `subtle`
  (bitwise constant-time operations), `zeroize` (volatile stores), optional `getrandom`
  (OS syscall/API), and transitive `constant_time_eq` (SSE2/NEON compile-time SIMD),
  `arrayvec`, `cfg-if`, `cpufeatures`, `libc`. No runtime dependency is a pure-software
  crypto primitive lacking an available hardware backend on the supported targets; the
  crate's own ChaCha20 already dispatches x86-64 AVX2/SSE2 and aarch64 NEON. Dev-only
  `chacha20`/`chacha20poly1305`/`proptest`/criterion crates are not shipped and are used
  only as reference models/tests (the Rust v04–v06 models link the vendored `blake3` path
  fork, not an independent primitive; `tools/ref_impl.py` is the primitive-independent anchor).

Validation of this pass on the NAT host: `build.rs` parser tests 8/8; all five vector
fixtures current (25/25/25/49/9 rows) with `ref_impl.self_check()`; BLAKE3 fork
51/13 default, 58/13 `zeroize`, 50/13 `--features pure`; root
`cargo test --locked --offline --release --all-features` green; subtle 36/36 + 7
doctests; fmt, clippy (default and all features), and docs `-D warnings` clean;
`tools/gate_selftest.sh` PASS; `tools/ctgrind.sh --no-selftest` PASS; and
`tools/cache_profile.sh --trace 4` PASS (79,729 enc / 138,220 round-trip accesses).

### Optimization pass: single-block tail, wide wipes, cheaper constant-time barrier

Small-message fixed costs were profiled and attacked at the remaining hot spots without
changing any wire bytes, wipe coverage, or constant-time property:

* **SSE2 single-block ChaCha20 tail (`x86_simd::block1`)**. On x86_64, messages below the
  256-byte SSE2 width (and the leftover blocks/tail of larger messages) used the scalar
  20-round block function. `block1` keeps the four 128-bit state rows in XMM registers and
  runs the ten double rounds with diagonal lane shuffles (`0x39`/`0x4E`/`0x93`), writing
  one 64-byte block into the existing scratch; the scalar `chacha20_block_into` remains
  the reference and the path for non-x86_64 and Kani. The differential kernel test covers
  `block1` at counters `0`, `1`, `9`, and `0xFFFF_FFF0`; `tests/counter_range.rs` and
  `tests/security.rs` pins follow the new call sites and wipe counts. The earlier rejected
  idea of routing the tail through `blocks4` is still recorded beside the dispatch.
* **BLAKE3 fork: one wide volatile wipe for every `Zeroize` impl**. The 16-byte aligned
  volatile-store loop introduced for `Hasher`'s 1760-byte CV stack is now the shared
  `wipe_bytes_volatile`, and it is used for `Hash`, `Aligned64`, `Output` and its
  `root_hash` local `cv`, `ChunkState`'s `cv`, and `Hasher`'s `key` and CV stack instead
  of `zeroize`'s byte-at-a-time array impl on the short fields. `Hash`/`Output`/`ChunkState`
  zeroization still covers the same bytes; `blake3/PATCHES.md` records the extension.
* **`subtle`'s `core_hint_black_box` feature** is enabled in both the dependency and
  dev-dependency declarations (`subtle 2.6.1`). It switches `Choice::from`'s optimization
  barrier from an out-of-line volatile-read `black_box` call (hundreds of calls per
  decrypt) to `core::hint::black_box`, with no change to the `Choice` API or the crate's
  own constant-time guard; all three `tools/ctgrind.sh` configurations remain clean.
* **Range gates on `chacha20_apply`'s wide keystream scratch**. The AVX2 512-byte and SSE2
  256-byte scratch blocks are now entered only when the message can actually fill a block
  (`n >= 512 && has_avx2()`, and `n - off >= 256`), so a short message no longer pays for
  zero-initializing and volatile-wiping a scratch its loop never writes.
* **`tools/ctgrind.sh` self-test planted the wrong copy**. `src/v03.rs` is always compiled
  (as `v03::`) and also carries the two `auth_ok` lines, so the self-test's "first file
  with two anchors" search planted there even when the crate root re-exports `v06`; the
  planted branch never ran and the control could not fail. It now plants every module
  carrying both sites, and all three configurations (default, `--no-default-features`,
  `--features ultra`) report the planted leak on the NAT host (clean valgrind pass
  unchanged; the inline-frame control remains a host valgrind limitation documented by
  the script).

Measured on the NAT host against commit `69c4deb`, with the committed
`examples/profile_probe` (`taskset -c 3`, interleaved A/B, 20,000-iteration runs, ten
pairs): at 64 bytes the allocating round trip's median fell 12.57 -> 8.80 µs (-30%) and
the in-place round trip 11.31 -> 8.85 µs (-22%); at 256 bytes 14.03 -> 10.52 µs (-25%)
and 14.01 -> 10.36 µs (-26%); at 1024 bytes 18.02 -> 15.11 µs (-16%) and
18.07 -> 14.99 µs (-17%). Callgrind on the 10,000-iteration 64-byte probe fell
690.6M -> 589.5M instructions (-14.6%); the remaining top entries are `scrub_stack`
(126.8M, 21.5%), BLAKE3's C `compress_in_place` (116.7M, 19.8%), and
`_blake3_compress_xof_sse41` (57.1M, 9.7%). Guard tables and prose updated:
`tests/counter_range.rs`, `tests/security.rs`, `tests/variable_latency.rs`,
`tests/README.md`.

### Fixed-cost wipe paths: single pass, 16-byte volatile stores

The two wipes that dominate a small-message round trip are now cheaper without
changing which bytes they cover or making any store non-volatile:

* `scrub_stack` used to zero-initialize its 16 KiB local with an implicit `memset` and
  then run the volatile wipe over the same range — two writes of the same 16 KiB on every
  entry point. It now allocates the frame as `MaybeUninit<[u8; SCRUB_LEN]>` and issues one
  volatile wipe, keeping `black_box` on the pointer so the frame cannot be elided.
* `zeroize_raw` (and therefore `zeroize_slice` / `zeroize_array`) now writes 16-byte
  `#[repr(align(16))] AlignedZero` chunks through `write_volatile` instead of one `usize`
  per store, with the leading bytes up to 16-byte alignment written singly and any trailing
  bytes written singly as before. The guard's `write_volatile` count for `zeroize_raw` is
  still the pinned three (leading, wide, trailing), and the primitive-table pin in
  `tests/security.rs` follows the new call spelling in `scrub_stack`.
* The BLAKE3 fork's `Hasher::zeroize` wipes the 1760-byte CV stack with the same shape
  (16-byte aligned volatile stores) instead of one 1760-byte aggregate `write_volatile`,
  which release builds lowered to `memset` + `memcpy` calls into/from a stack temporary.
  `blake3/PATCHES.md` records it.

Measured on the NAT host with the committed `examples/profile_probe` at 64 bytes
(taskset-pinned, interleaved A/B, 40,000-iteration runs, six pairs): against the baseline
before this pass the allocating round trip fell from ~14.4 µs to ~12.1 µs (medians) and the
in-place round trip from ~13.9 µs to ~12.3 µs, with the CV-stack wipe accounting for ~5%
of that on top of the root changes. Callgrind on the 10,000-iteration 64-byte probe put
`scrub_stack` at 164.8M of 709.3M instructions after the single-pass change and 126.8M of
690.6M after the 16-byte store change, with the fork's libc `memset` + `memcpy` dropping
from 82.9M to 8.5M instructions.

Also in this pass: the `encrypt_in_place_detached` doc comments in `src/v05.rs` and
`src/v06.rs` still described the pre-v0.4 "no witness on the in-place path" contract;
they now match the code (the witness recomputes the encryption and checks both tag and
ciphertext, wiping the caller's buffer on disagreement).

### BLAKE3 fork: backport 1.8.8's `Aligned64` alignment (performance, #582)

`ChunkState.buf` and `Output.block` are now `#[repr(align(64))] Aligned64` wrappers around
`[u8; BLOCK_LEN]`, exactly as upstream 1.8.8. glibc's AVX-512 `memcpy` performs a 64-byte
copy with two overlapping unaligned 64-byte stores, and the immediate reload fails
store-to-load forwarding whenever the frame leaves the destination misaligned
(`address & 31 != 0`); the same binary hashed 64-byte inputs 35-45% slower in some
processes than in others (measured on Zen 5). `Aligned64` carries the `zeroize`-feature
wipe so `Output`/`ChunkState` zeroization still covers the block, the fork's
`test_state_blocks_are_64_byte_aligned` pins the alignment and field offsets, and
`blake3/PATCHES.md` records the backport. Nothing about the bytes changes: every KAT,
fixture and stack-residue pattern is unchanged.

### BLAKE3 upstream sync: a triaged upstream version is not re-reported weekly

`tools/sync_blake3_upstream.sh` opens the draft comparison PR whenever upstream's
release is newer than the fork's version string, and the fork deliberately keeps the
`1.8.7` string after backporting the 1.8.8/1.8.9 fixes (`blake3/PATCHES.md`). Closing
a comparison PR with nothing to adopt therefore produced the same draft again the next
Monday (#28 -> #38). The script now skips a version whose comparison PR is already
closed; `workflow_dispatch` with an explicit `version` still forces a fresh comparison.

### CI oracles follow the default construction after the flip

The flip left two tools still modelling `v0.3` while calling (or driving) the crate root,
so both would have failed on the next run:

* `tools/stack_residue.sh` derived `k_in`/`k_out`/`enc_seed` through HChaCha20 and ChaCha20
  blocks and built the tag as `DOM_TAG || X`, then compared the result against the public
  `encrypt` — which is `v0.6` now. Its self-check caught exactly that ("the independently
  derived tag does not match the public encrypt output"). The scanner now transcribes
  `v0.6`'s construction (three keyed-BLAKE3 calls over the full nonce,
  `DOM_TAG || enc_seed[0..24] || X` as a 65-byte XOF output), and the `subkey` pattern —
  a `v0.3`-only intermediate — is replaced by the three material values it stood in for.
  Verified: full runs of the default and `--ultra` scans PASS.
* `tools/broad_differential.py` drove `examples/xsiv_stdin` (root entry points, `v0.6`)
  but compared against `ref_impl.encrypt_x` (`v0.3`), so the next scheduled 4000-vector
  run would have reported every vector as a mismatch. It now compares against
  `encrypt_v06`. The committed `v0.3` fixture and `tests/differential_reference.rs`
  already pin `v03::` and are unchanged; `tools/gen_test_vectors.py` keeps generating that
  fixture through `encrypt_x`.
* The release job built `opt-out` (`--no-default-features`), `hardened` and `ultra`, and
  required all three known-answer outputs to be byte-identical — but the first is the
  `v0.3` format and the other two are now `v0.6`, so publishing failed on the flip. The
  three bundles are the **defence layers of the one default construction**: `opt-out` is
  `--no-default-features --features v06`, which is what the release notes' "identical
  bytes, different defences" claim always meant. `v0.3` remains compiled and tested by
  its own matrix legs; it is a different wire format and is not bundled. The generated
  manifest, the matrix-leg guard and the release notes are updated with it (including the
  stale "the in-place `encrypt_in_place_detached` carries no cross-check" sentence — the
  witness covers every entry point now).

Guard: `tests/locked.rs`'s `the_integrity_tag_is_wiped_in_both_callers` pinned the
pre-hardening spelling of the lock call (`lock_range(...)? }`). The constructor's failure
path now releases the page with `unlock_range` before returning, so the pin follows the
new shape and additionally asserts the release sits between the failed lock and the
early return.

### `v0.6` is the default construction; `v0.3` moves to `v03::`

The crate root's six entry points (`encrypt`, `decrypt`, `encrypt_in_place_detached`,
`decrypt_in_place_detached`, `decrypt_bounded`, `decrypt_bounded_with_aad`) are now
`v0.6`'s, and `v06` is a default feature. `v0.3` is unchanged, still compiled and still
tested: its six entry points moved to `src/v03.rs` and are reachable as `v03::encrypt` (or
by building without the `v06` feature). The earlier reason for shipping the weaker default —
that the wire format was frozen at `v0.3` — does not apply to a 0.1.0 crate that has never
been published: there is no deployed ciphertext to stay compatible with, and a caller who
adds the crate and calls `encrypt` should get the construction this project would
standardize (`2^-520` per-candidate target, CMT-3 `≈2^256` by the graded collision attack
tying `v0.4`, no HChaCha20 in the assumption list) rather than the `2^-256`-target,
`2^128`-route one.

The wire format, guards, wipes and witness cross-checks of either construction did not
change in the move; only the module path and import spelling moved (and v0.4 later gained
its full entry-point set). The guards that read the entry
points (`tests/security.rs`, `tests/decision_scope.rs`, `tests/ultra.rs`,
`tests/variable_latency.rs`, `tests/counter_range.rs`, `tests/construction_inventory.rs`)
now scan `src/lib.rs` and `src/v03.rs` together, so the v0.3 path keeps the same coverage it
had, and `tools/fi_check.sh`'s patches take the file that holds the row's construction.

### `ultra` cross-checks the ciphertext as well as the tag, on every entry point

The `ultra` witness used to cover only the tag on the sending side, and the in-place
encrypt carried no witness at all: a fault in `derive_enc` or in the keystream produced a
ciphertext the *peer* rejected while the local gate passed, and the asymmetry had to be
documented as deliberate. `ultra` is the mode that pays for detection at any cost, so the
asymmetry is closed rather than described:

* `src/witness.rs` gained `encrypt`, `encrypt_v04`, `encrypt_v05` and `encrypt_v06`, which
  write the ciphertext into a caller-supplied slice as well as returning the tag;
  `encrypt_tag` and its revision forms are gone.
* Every encryption entry point — allocating and in-place, in the default API and in each
  revision — now runs the witness and requires agreement on **both** the tag and the bytes
  it is about to emit, through a new slice-shaped independent fold
  (`ct_eq_independent_slice`) alongside `subtle`'s comparison. A disagreement is a local
  rejection; on the in-place paths the caller's buffer is zeroized first, so a caller must
  not assume its plaintext survives a failed call (documented at each entry point).
* `v0.4` gained the in-place detached pair it never had, so all three revisions carry the
  full entry-point set and the same witness coverage.
* Every rejection gate in `src/v04.rs`, `src/v05.rs` and `src/v06.rs` is now two slots
  checked **in series**, like `src/lib.rs`'s — a single corrupted branch can no longer skip
  both rejections, which one combined `decision0.is_err() || decision1.is_err()` allowed.
* The witness buffers are allocated before any key material exists, and both in-place
  buffers exist before the plaintext copy is filled, so an allocation refusal cannot return
  through a live secret or drop a plaintext copy unwiped.

Guards: `tests/decision_scope.rs` pins the new gate sequences, the slice fold's fixed shape
*and* its accumulator; `tests/ultra.rs` pins the call sites in both directions and a new
per-revision gate/witness-shape test; `tests/security.rs`'s wipe and `scrub_stack` tables
cover the revision files, its syn-based guards now parse them too, and two new per-revision
tables pin allocation ordering and every secret buffer's wipe count.
`tools/fi_check.sh` gains two rows (`tests/encrypt_fault.rs`) that make the ciphertext
cross-check a measured property: the same keystream fault fails the detector on `hardened`
and passes it on `ultra`, because the refusal is local rather than a ciphertext the peer
rejects. The slice fold is total: an unequal length is folded into the accumulator instead of
asserted, so no path that decides whether a ciphertext is emitted can panic.

### v0.4's domain literals get an independent anchor

`src/v04.rs` and `src/witness.rs` duplicate `DOM_KIN`/`DOM_KOUT`/`DOM_SEED`, and
`tests/v04.rs`'s Rust model imports the crate's own constants — so a typo made identically
in both implementations passed every test. `tools/ref_impl.py` gained a v0.4 model and
`tools/gen_v04_vectors.py` emits `tests/vectors_v04.txt` (25 rows), replayed byte for byte
by `tests/v04.rs`. `src/lib.rs` also gained an in-crate RFC 8439 §2.3.2 block known-answer
test, because `CHACHA_CONST` exists in three copies and a typo in both `src/lib.rs` copies
was invisible to the witness.

### EasyCrypt game proofs for the mode-level reduction

New `formal/easycrypt/`, checked by EasyCrypt r2022.04 on Why3 1.4.0 + Z3
(built from pinned, checksummed sources by `formal/easycrypt/ci_check.sh`, run
in the Formal workflow and by `verify.sh` when an EasyCrypt binary is
available):

* **`Stream.ec`** — the L1.3 joint *counter-mode encryption from a PRF* as an
  **exact** reduction: the stream scheme's CPA advantage equals the PRF
  advantage of the reduction, which is the game itself (fresh counter per
  query, so the block function is queried at distinct points; no birthday term
  at this step).
* **`SIV.ec`** — correctness, and the perfect CMT-1 core: the recovered
  plaintext is fixed by `(k,n,c,t)` because the keystream is, so two accepting
  decryptions under different AADs return the same message.
* **`Forge.ec`** — for a uniformly random tag, the per-query fresh-tag
  acceptance probability is exactly `mu1 dtag (guessed tag)`, and at most the
  largest atom (`max_mass`); plus the birthday atom, that two independent
  uniform tags coincide with probability at most `max_mass`.
* **`Union.ec`** — the **q-query forgery bound**, adaptively and in two worlds:
  in the random-function world every query is answered with an independent
  fresh uniform tag, and the fundamental lemma (the stdlib `Birthday.ec`
  pattern) gives `Pr[some query accepted] ≤ q · max_mass`; the truncation is
  removed with Birthday's two-step shape. The same file lifts the bound to the
  PRF world — the difference between the two worlds is exactly the PRF
  advantage of the reduction that returns the accept flag — giving
  `Pr[forgery(PRF)] ≤ q · max_mass + Adv_PRF`, with the query budget needed
  only in the ideal world and no termination assumption on the adversary.
* **`Collision.ec`** — the generic L1.3 joint *PRF ⇒ collision resistance* with
  the birthday term explicit: in the random-function ideal world the `!uniq`
  log event has probability `≤ q(q-1)/2 · max_mass` (the stdlib `fel`
  argument), and the real world is that plus the PRF advantage of the
  distinguisher that returns the collision flag. The `q`-query budget is a
  hoare assumption on the adversary.
* **`Target.ec`** — the generic L1.3 joint *PRF ⇒ target unpredictability*: an
  adversary with **no oracle access** outputs a point and a candidate value,
  and the check at that point accepts with probability `≤ max_mass` in the
  ideal world; hence `≤ max_mass + Adv_PRF`. The target is a global, so the
  bound is for the value the adversary actually chose, and the prefix needs
  only partial correctness, so no termination assumption on the adversary is
  used.

`formal/easycrypt/README.md` states what is **not** covered: placing the
construction's tag in the random-function model (the PRF step is A3; A7-tag is
the chosen-key target statement for the direct-derivation revisions), the
numeric specialization of the union bound (`q·2^-256`, `q·2^-520`, `q²/2^257`;
the arithmetic stays in `tools/commitment_bound.py`) and the sum of the two
acceptance routes, the A2′ key-guess route, and any primitive — no PRF or
BLAKE3 formalization. The build patch (dropping two unused dune libraries) is
documented there and touches no `.ec` file. No wire-format change.

### Coq kernel checks for A4, Theorem 5, the counter bound and BLAKE3

New `formal/` directory, checked by `coqc` (Coq 8.15 on the reference host; installed by the
Formal workflow in CI) and run by `verify.sh` when `coqc` is on `PATH`:

* **`formal/Encoding.v`** — A4's length-prefixed encoding is injective for an **arbitrary byte
  type**, any 24-byte nonce, and any injective fixed-width (8-byte) length code, proved with
  only list algebra (no solver). The shipped field order and a length-prefixed-nonce variant
  are both covered.
* **`formal/Commitment.v`** — the Theorem 5 case split as a Coq theorem with the primitives as
  uninterpreted functions: equal `enc_seed` forces equal plaintexts, a CMT-3 pair cannot meet
  both collision-freedom hypotheses, and a CMT-1 pair with collision-freedom of `HC` and of the
  `(k_in, k_out)` map has equal contexts.
* **`formal/Counter.v`** — for **every** `L ≤ 2^38`, the ChaCha20 block count is `≤ 2^32` and
  the last counter `≤ u32::MAX`; `2^38 + 64` bytes need `2^32 + 1` blocks; the inner BLAKE3
  input `2^39 + 48` bytes stays within `2^29 + 1` chunks. The Rust `const` assertion and
  `tests/counter_range.rs` pin the implementation; this is the `∀L` statement they cannot make.
* **`formal/Blake3.v`** — a computable model of BLAKE3 (the seven-round compression function,
  the message permutation, the IV and flag words, chunking, the binary tree with its counter
  offsets, and the extended root output) in `hash`, `keyed_hash` and `derive_key` modes. Words
  are unbounded naturals with explicit 32-bit masking, so `vm_compute` executes it.
* **`formal/Blake3Vectors.v`** — replays the **official BLAKE3 test vectors** against that
  model, checking all 131 output bytes per case. The cases up to 1025 bytes run in all three
  modes (hash, keyed_hash, derive_key), covering empty input, partial and full blocks, the
  two-block tail, a full chunk and the chunk boundary; three larger cases (2048, 4096, 8192
  bytes) run in hash mode to exercise trees of 2, 4 and 8 chunks. `vm_compute` evaluates the model, so a constant,
  schedule or tree-shape error fails the kernel check. The BLAKE3 PRF property itself remains
  assumption A3.
* **`formal/Blake3Struct.v`** — the widths the layout assumes, as theorems: the compression
  output has 16 words, a block is 16 words, `block_bytes` has 4 bytes per word (64 for a full
  block), the `output_wf` invariant is preserved by `parent_output`, and every root output
  block is 64 bytes.
* **`formal/Blake3Tree.v`** — the flag disjointness behind Lemma T: chunk-first, parent and
  root compression points are pairwise distinct, and two parent calls share a point only in
  their message block, i.e. through a chaining-value collision.

`formal/README.md` states what these do **not** cover: the hybrid/DAE reduction's
primitive conjectures and the Z3-owned finite/width-parametric case splits stay outside the
Coq files (the mode-level steps of the reduction are in EasyCrypt, first entry above). No
wire-format change.

### A4 and the structural lemmas are machine-checked beyond inspection

The remaining inspection-level/finite-domain proofs are now checked for arbitrary widths and
lengths, where that is possible without a proof assistant:

* **A4 (encoding injectivity)** — new `tools/encoding_injectivity.py` re-derives the
  `8/24/8/8` head layout from the source, then proves the length-prefixed concatenation
  injective with Z3 over **arbitrary byte sequences**; the 8-byte little-endian length
  encoding's injectivity is proved separately over symbolic 64-bit values.
* **Theorem 5 structural lemma** — `tools/commitment_lemma.py` now runs its case split twice,
  over finite bit-vectors and over **uninterpreted sorts** (no fixed width; the ciphertext XOR
  is an uninterpreted `Xor(C, KS)`). The second run makes each UNSAT a statement for all widths.
* **Lemma T (node-input injectivity)** — `tools/tree_injectivity.py` adds a width-parametric
  Z3 copy over an uninterpreted message sort with integer counters/flags, alongside the finite
  bit-vector check and the explicit case table.
* **Enforced, not skipped** — CI installs `z3-solver` and runs these tools with
  `--require-z3`; `verify.sh` stage 1 runs them too. This closes the previous gap where
  `commitment_lemma.py` silently skipped its Z3 half on a runner without Z3.

Still not done at that point, and not claimed there: L3.4/L3.5's hybrid and the SIV/DAE
instantiation were prose/cited arguments. The mode-level steps of the latter are now checked
in EasyCrypt (first entry above), including the adaptive `q · max_mass` union bound in
`Union.ec` and the generic birthday and target reductions in `Collision.ec` / `Target.ec`;
the numeric specialization of the union bound and the primitive conjectures A1/A2/A3 still
are not. No wire-format change.

### A3′ narrowed to the 512-bit material guard; A1 scoped per revision

Two assumption-scope tightenings, with every security number unchanged and no wire-format
change:

* **A3′ is now the 512-bit `(k_in, k_out)` material second-key guard only.** The old 768-bit
  full-material inequality is dropped: matching all three material values is a *stronger*
  condition than matching the pair, so the pair bound already charges it, and the full-material
  *collision* route is A6's `D` instance, not A3′. The guard is not the target's binding
  statement — **A7-tag** is, and its state is `(k_out, X)` (512 bits in v0.4, 320 in v0.5, the
  520-bit output in v0.6). A3′ is a complete equal-`2^-512` route only for v0.4's empty
  ciphertext; elsewhere it is a guard, not a route, and in v0.6 its `2^-512` is **not** the
  target even though it is numerically larger than `2^-520`, because a pair match alone does not
  produce the seed-bound tag. It is **not** a key-recovery lower bound (the real key matches its
  own pair; key recovery remains key search `2^256`); it is retained as the formal independent
  material guard, not removed to lower a count.
* **A1 is scoped per revision.** v0.3 uses the two material blocks and the message keystream;
  v0.4/v0.5/v0.6 use **only the message-keystream shape**, because their material is keyed
  BLAKE3. The source-level check lives in `tools/reachable_tweaks.py`.

The named-assumption count stays five (`A1, A3, A3′, A6, A7-tag`) for the direct-derivation
revisions; A3′ is strictly weaker, and the target statement no longer depends on it. The
arithmetic checks in `tools/commitment_bound.py` now assert that the A3′ guard is the 512-bit
pair, that the dominated 768-bit inequality is not charged, and that v0.6's target is the
520-bit output rather than the numerically larger pair guard.

### v0.5's target is `2^-320`, not `2^-520`; v0.4 dominates it

A target commitment is not a fresh-tag guess: the adversary is given a *real* tag and must
produce a second key, so the per-candidate probability is set by the tag's **effective state**
`h` (the value fed to the final BLAKE3 compression), not by the 65-byte output. Writing the tag
as `g∘h`, a second key matches it at `2^-|h|` (or `2^-520` for a fresh guess, which is the other
direction); the smaller object sets the bound.

* **v0.4:** `h = (k_out, X)` is 512 bits, so the target is `2^-512` per candidate and `2^-256`
  expected over the key space — for **every** ciphertext length. The earlier "non-empty is
  `2^-520`" was wrong: the 65-byte width does not set a target.
* **v0.5:** `T = B3(k_out, DOM_TAG ‖ enc_seed ‖ X)` is a 72-byte, **two-block** message. BLAKE3's
  root output is `compress(CV₁, tail, c, |tail|, ROOT)` with a 256-bit `CV₁` and the 8-byte
  `X[24..32]` as the tail, so `h` is only **320 bits**. The target is `2^-320` per candidate and
  `2^-64` expected. The generic `q²/2^321 ≈ 2^160` collision birthday is only an upper-bound
  term, not a reached CMT-3 attack cost (the single-ciphertext/message linkage keeps best
  known attacks far above it). The 832-bit `(k_out, enc_seed, X)` input is unreachable for a
  CMT-3 pair (those have different `enc_seed`), so it is not charged.
* **Consequence:** `v0.5` as implemented is **dominated by v0.4 on the target** (`2^-320`/`2^-64`
  vs `2^-512`/`2^-256`), not by a CMT-3 comparison. The minimal repair is a one-block, 64-byte
  outer input (`DOM_TAG ‖ enc_seed[0..24] ‖ X`): a 704-bit state, output-bound at `2^-520` for
  the target; its attacker-chosen CMT-3 is `≈2^256` (graded collision attack, tying v0.4),
  while the `2^260` output birthday is only a generic upper-bound term.
  That repair is now **implemented as the `v0.6` revision** (next entry); `v0.3` is
  unaffected (its 256-bit subkey dominates the 512-bit tag state).

`tools/tag_state.py` re-derives the state sizes from the source layouts and checks every number
(fresh-tag forgery stays `2^-520`); it is gated in `verify.sh` and CI, as is the corrected
`commitment_bound.py --v05`. No wire-format change to `v0.3`/`v0.4`/`v0.5`.

### v0.6 implemented: the one-block seed-bound tag (RFC candidate)

`src/v06.rs` (feature `v06`) is v0.5 with the repaired outer tag input
`T = B3(k_out, DOM_TAG ‖ enc_seed[0..24] ‖ X)`: exactly 64 bytes, one BLAKE3 block. The final
compression sees a **704-bit state** (256-bit key plus the 448 free block bits) against the
520-bit output, so the tag is **output-bound**:

* target commitment `2^-520` per second key (`2^-264` expected over the `2^256` key space),
  through the named A7-tag statement; the 768-bit material route is `2^-768` and does not bind;
* attacker-chosen CMT-3 is **`≈2^256`**, not the 520-bit output birthday `2^260`: the joint
  outer map is graded — collide `(k_out, enc_seed[0..24])` at `2^224`, then match the
  linked-message 256-bit `X` target at `2^256` — tying v0.4; the `2^260` output term is
  only a generic upper-bound figure (not tight; a generic 704-bit A6⁺ assumption is invalid
  at that cost);
* offline forgery stays `2^-256` per query (key guessing), CMT-1 `2^128`, key recovery `2^256`.

Only `enc_seed[0..24]` is tag-bound; the full 32 bytes key the KDF, so a candidate that ignores
the tail produces a different keystream and fails on the recovered message. The revision has the
**full v0.3 entry-point set**, the `ultra` witness, the same five named assumptions as v0.5
(A1, A3, A3′, A6, A7-tag) and the same fail-closed decision shape. RFC-grade anchors:
`tests/v06.rs` (vendored-blake3 Rust reference model, KAT, boundaries/tampering,
in-place/bounded, proptest; the Python reference/vectors are the primitive-independent anchor),
`tests/vectors_v06.txt` (25 rows from `tools/gen_v06_vectors.py` via `tools/ref_impl.py`, whose
primitives self-check against RFC 8439/XChaCha/BLAKE3 vectors), source/counter inventories, the
no_std build, and the qemu cross-architecture matrix. `SECURITY-ANALYSIS.md` §4.14/§4.15 specify
it; `v0.5` stays in the tree, tested, as the documented stepping stone. **`v0.6` is a new
wire format and is not a drop-in for v0.3** (later superseded on the default question: the
`v0.6` default-move entry above makes it the crate-root default while `v0.3` stays at
`v03::`).

### v0.4/v0.5/v0.6 do not improve offline forgery: it stays `2^-256` (correction)

Thm 4′ carried a forgery key-guess term `q·2^-512`, and §4.13 a `2^-320` per-guess figure for
v0.5. Both forgot the cheapest key-guess event: a guessed key equal to the real one forges with
probability `2^-256`. The 512-/320-/520-bit figures are the *distinct-key* events — the target
commitment's second-key counts (`2^-512`/`2^-256` expected in v0.4, `2^-320`/`2^-64` in v0.5,
`2^-520`/`2^-264` in v0.6), where an equal key does not count — not forgery bounds. The auth
bound is `q·2^-256 + q·2^-520 + q²/2^257` plus the A1/A3 losses in every revision, and key
recovery is `2^256`.
v0.4's real gain remains the commitment count (`≈1` → `2^-256`); v0.6's is the target count
(`2^-520`, expected `2^-264`) and its CMT-3 is `≈2^256` by the graded attack, tying v0.4. The mistake was treating a key sweep's
*expected second-key count* as a per-sweep forgery probability (a sweep contains the real key and
forges). No wire-format change.

### A7-tag is the binding v0.4/v0.5/v0.6 target; the assumption count does not fall

The target's tag-state route is the named **A7-tag** statement of §2, not A3′. A3′ is a
hidden-key preimage of the *material* map: in v0.4 it gives the empty-message `(k_in, k_out)`
pair at `2^-512` (otherwise the full 768-bit material at `2^-768`), but it does not fix `X` once
the recovered message can differ, so it cannot supply the non-empty `2^-512` (v0.4), `2^-320`
(v0.5) or `2^-520` (v0.6) bound; v0.5's and v0.6's tags bind `enc_seed`, so even their empty case
needs the tag state. (The top entry later narrows A3′ to the 512-bit pair and drops the dominated
768-bit inequality; the conclusion is unchanged.)
That route is the tag-map target instance, A7-tag — already defined in §2 but previously listed
as dominated; it is *binding* in v0.4/v0.5/v0.6. Consequently the v0.4/v0.5/v0.6 assumption list
is `A1, A3, A3′, A6, A7-tag` versus v0.3's `A1, A2, A2′, A3, A6`: **five either way**.
HChaCha20's two key-direction statements are replaced by two BLAKE3 ones, not by fewer
assumptions. Numbers (`2^-512`/`2^-256`, `2^-320`/`2^-64` and `2^-520`/`2^-264` per target,
expected over the key space); the maps, the §2 revision notes, the §8.1 headline, the README and
the `v04`/`v05`/`v06` rustdoc now list A7-tag. No wire-format change.

### Assumption scopes narrowed to the reachable call set; quantum model pinned

Four scope tightenings, none of which moves a number:

* **A1 (ChaCha20).** Stated only at the three call shapes the construction uses — the material
  block at counter 0 (64 bytes), the material block at counter 1 (32 bytes), and the message
  keystream at distinct counters within one message (`≤ 2^32` blocks, largest counter `u32::MAX`).
  Nothing is claimed at other `(key, nonce, counter)` points.
* **A3 / L3.3 (keyed BLAKE3).** Stated only on the reachable tweak set: chunk counters `≤ 2^29`
  (the inner input is `2·MAX_MSG_SIZE + 48` bytes, since AAD and message are each capped), XOF
  output counters `≤ 1` (65-byte tag; the 44-byte KDF and 32-byte digests use block 0 only), and
  `KEYED_HASH` with the four positional flags. `tools/reachable_tweaks.py` re-derives all of it
  from the source constants and gates it in `verify.sh` and CI.
* **A2 (HChaCha20).** Explicitly distinct `N₁` only, nonce direction only; the attacker-chosen
  commitment games do not use it (their keys are chosen, hence A6).
* **A5 (model).** The two quantum rows are pinned to the quantum random-oracle model (Grover and
  BHT need superposition access, and BHT also needs large quantum memory); they are not combined
  with the classical `q²` bounds. The multi-key unions (`Q·Adv_single`) and the multi-target
  `2^256/Q` are stated once as a cost/union fact, not as extra assumptions.

Two presentational corrections ride along: A6's `D` instance is now the derived triple
`(k_in, k_out, enc_seed)` with the keystream/KDF agreement as its consequence, and its `R` split
names the all-pairs event (CMT-1) and its different-`enc_seed` subset `R_≠` (CMT-3). The L3.4
hybrid's call count is corrected for the AAD: `q_c ≤ (2·MAX_MSG_SIZE + 48)/64 + depth ≤ 2^33 + 28`,
moving the cascade term to `2^-223` and the CV birthday to `2^-191` — still negligible. No
wire-format change.

### A2′/A3′ narrowed to a hidden-key preimage on the derived map

A2′ used to state collision *and* preimage resistance of `K ↦ HC(K, N₁)` over arbitrary keys and
every nonce. What the composition actually uses is one hidden-key search statement on one derived
map: for a uniformly random key `K*` the adversary does not know, at the attacked nonce prefix
`N₁`, `Pr[∃ K′ ≠ K* : HC(K′, N₁) = HC(K*, N₁)] ≤ q/2^256` (`q·Q/2^256` against `Q` hidden keys).
Three halves are dropped: the **collision half** (the attacker-chosen key route is a collision in
this map, but A6's `D` instance already charges it at `2^128`), the **chosen-target form** (the
target game hides the key, so nothing is claimed about adversarially chosen values), and every
other `(key, nonce)` point. A3′ gets the same treatment for `v0.4`/`v0.5`: hidden-key preimage of
the derived triple, `2^-512` for the `(k_in, k_out)` pair on an empty ciphertext and `2^-768` for
the full material.

The one chosen-key *target* statement the document does use is now named: **A7-tag**, the
`2^-520`-per-candidate tag-hit route in the target game (a candidate whose material misses but
whose own tag computation lands on the published `T`). It is dominated, and no attacker-chosen
game uses it; the historical A7 (chosen-key target resistance for the salamander) remains
unnecessary.

The separation from A2/A3 is sharpened: with a public permutation `P`, `G(K, N) = P(K ⊕ N)` is a
permutation in `N` for random `K` — so A2 holds up to `q²/2^{n+1}` — yet one public inversion
recovers the hidden key, so a *bijective* key direction gives no one-wayness at all.
`tools/assumption_separation.py` now runs that family alongside the alias and fixed-value ones,
and `tools/commitment_bound.py` checks the narrowed per-candidate figure, the multi-key cost
`2^256/Q`, and the dominated A7-tag term. No number moves: `2^-256` per candidate (expected `≈1`
second key over the key space), `2^-512` for v0.4, `2^-520` for v0.5. No wire-format change.
(The v0.5 figure is later corrected to `2^-320`/`2^-64` — see the top entry: the 72-byte tag
binds only a 320-bit root state.)

### CMT-3 tightened to `2^256` under A6; A7 demoted to historical

Theorem 5's CMT-3 bound used the 256-bit inner-digest collision `δ_I`, giving `≈2^128`. That
was loose: a CMT-3 win in the `O₁ = O₂` branch requires the 512-bit outer-input pair
`(k_out, X)` to agree, and different messages force different derived material, so the same-
material `X`-collision route is CMT-1 only. The corrected bound is
`Pr[CMT-3] ≤ δ_O + δ_R = 2q²/2^513 = q²/2^512`, i.e. **`≈2^256`**, reaching 1 at `q ≈ 2^256`
and matching the known `2^256` salamander construction. CMT-1 remains `≈2^128` and tight.

The joint requirement is **not a new assumption**: A6 is stated over every map the theorem
collides, including the 512-bit outer map `O(c) = (k_out(c), I(c))`; `A6⁺` is an alias for
that instance, not a seventh conjecture, and `tools/joint_collision_separation.py` shows the
marginal instances do not imply it. Its scope is tightened as well: every CMT-3 pair has
`enc_seed₁ ≠ enc_seed₂` (the common tag plus equal `enc_seed` would force equal KDF keys,
equal keystreams and hence equal plaintexts), so the `O`-instance (A6⁺) is stated only over
those pairs; `enc_seed`-equal `O`-collisions are CMT-1. The `R` map is also used by CMT-1, so
it stays stated over all pairs, and the CMT-3 `R` event (a subset) is covered by that bound.
`tools/commitment_lemma.py` now
checks both directions (Z3: CMT-3 with equal `enc_seed` is UNSAT; toy: every CMT-3 win has
different `enc_seed`). **A7 is not needed** for the upper bound and is now recorded as
historical: it was introduced when CMT-3 was priced with the marginals alone. `SECURITY-ANALYSIS.md` §2 (A6⁺), §4.5,
Theorem 5, §6, §7 and §8.1, `README.md`'s security-level table, and `tools/commitment_bound.py`
(every figure re-checked with exact integer arithmetic) are updated; the Z3/toy lemma now
checks CMT-3 with no `O`/`R` collision as UNSAT under the joint map. This is a proof-level
tightening with no wire-format change. The proof tools are now gated: `verify.sh` stage 1 and
CI's `differential` job run `commitment_bound.py`, `commitment_lemma.py`,
`joint_collision_separation.py`, `tweak_separation.py`, `assumption_separation.py` and
`gap_separation.py`, so a number or assumption that drifts from the prose fails a run.

`v0.3` and `v0.4` have the same CMT-1/CMT-3 structure; `v0.5` adds the seed-bound tag but not
a different commitment shape, so all three revisions inherit the tightened bound.

### v0.5 implemented: seed-bound tag, full entry-point set, and a named A7

`src/v05.rs` (feature `v05`) is v0.4's direct material derivation with the outer tag input
changed to `DOM_TAG ‖ enc_seed ‖ X`. An empty ciphertext no longer bypasses `enc_seed`. (Later
corrected: the 72-byte input is two BLAKE3 blocks, so the tag's effective state is 320 bits and
the target is `2^-320`/`2^-64`; the generic 320-bit collision birthday `2^160` is only an
upper-bound term, no known CMT-3 attack reaches it, and v0.5 is dominated on the target. See
the top entries. The `2^-520`/`2^-264` figures below were the fresh-tag/output-width confusion,
not a target bound.) The
attacker-chosen key route is `2^384`, and
CMT-1/CMT-3 remain `2^128`. Like v0.4's full API it has the full v0.3 entry-point set — allocating,
in-place detached, and both bounded decrypt wrappers — and the `ultra` witness cross-checks
it; the witness's v0.5 material/tag are separate functions with duplicated, unit-pinned
domain literals. Because the material is BLAKE3, v0.5 has no second ChaCha20 use and therefore
no counter-0 derivation/keystream coincidence.

The revision is anchored by `tests/v05.rs` (vendored-blake3 Rust reference model, KAT,
boundaries, in-place/bounded, proptest) and `tests/vectors_v05.txt`, generated by
`tools/gen_v05_vectors.py` from `tools/ref_impl.py` and replayed byte for byte (the Python
reference is the primitive-independent anchor). `tools/commitment_bound.py --v05` checks
every number. `v0.3` was the default at that point (later superseded by the `v0.6` default
entry above); tags and ciphertexts are not interchangeable with v0.3/v0.4.

§2 now defines **A7** (chosen-key target resistance) explicitly: it is what a `2^256` lower
bound on the known salamander route would need, no shipped revision assumes it, and it does
not turn Theorem 5's `2^128` upper bound into `2^256`. The honest residual is a tightness
question, not an unproven security claim: the scheme is 128-bit CMT-3-secure by Theorem 5,
and the best known attack is `2^256`.

*Later revised (see the CMT-3 entry above): A7 is not needed for the upper bound. The tight
bound is `q²/2^512` under A6⁺, so the scheme is 256-bit CMT-3-secure and the gap is closed.*

### L3.3's domain corrected: the tree needs a tweakable compression PRF

The L3.4/L3.5 reduction applies one multi-query L3.3 argument across compression calls whose
chunk counter or XOF output counter differs. A statement that is only a PRF in the *message
block* at a fixed tweak does not compose across those calls: the toy family
`F_c(k,b) = H(k,b) xor c` is a PRF at every fixed `c`, but `F_1 = F_0 xor 1` for every block, so
a two-query cross-counter distinguisher wins with advantage `1 − 2^-n`. L3.3 is therefore stated
over the full compression input `(block, counter, block_len, flags)` — the same primitive
conjecture in the domain BLAKE3 already separates by counters and flags, not a new assumption.
`tools/tweak_separation.py` is the finite witness; §2.1 and §7 record it.

### The v0.4 theorems, and why A6 alone cannot close the CMT-3 gap

§4.12 states the v0.4 reductions at theorem level rather than only the resulting numbers: Lemma V
(three domain-separated A3 calls replace the material, loss `3·Adv^{A3}`), Thm 1′ (no subkey
bottleneck), Thm 2′ (`(q_c+4)·Adv^{A3} + q²/2^257`), Thm 4′ (private `Adv^{A1}+(q_c+5)·Adv^{A3}`,
forgery key-guess `q·2^-512`) and Thm 5′ (CMT-1/CMT-3 still `2^128` through the AAD route; the
key route moves to a `2^256` birthday on the 512-bit `(k_in, k_out)` pair for empty messages, or
`2^384` on the full 768-bit material; the salamander gap is unchanged). The
assumption map is A1+A3+A3′+A6+A7-tag for v0.4 (the A7-tag correction is a later top entry), versus A1+A2+A2′+A3+A6 for v0.3: HChaCha20 is gone,
but the key-direction class does not disappear — A3′ (BLAKE3's key direction, stated in §2)
takes A2′'s place for the target commitment. (Later corrected: the forgery term stays `q·2^-256`
— a guessed key equal to the real one forges — and A3′ was then read as governing the second-key
commitment event, not forgery; see the top entries. The later top entry narrows A3′ to the
512-bit material guard, with A7-tag as the binding target statement.)

§4.5 now names what closing the CMT-3 gap would require. The `2^128` bound is a collision
bound (A6); a `2^256` upper bound needs chosen-key *target* resistance (A7), and collision
resistance does not imply it. `tools/gap_separation.py` is a finite separation: a keyed family
with an identity at key 0 and random Feistel permutations elsewhere has birthday-only collisions
(no within-key collisions) while every target has a one-evaluation preimage under key 0. A7 is
not assumed for either revision, so the `[2^128, 2^256]` interval remains the honest statement.

*Later revised (see the CMT-3 entry above): the interval was a looseness in the marginal bound.
The tight CMT-3 bound is `q²/2^512` under A6⁺, so A7 is not needed and the interval is closed.*

### The v0.4 target is 2^-512 per candidate (expected 2^-256 per key space), not 2^-520

An empty ciphertext never uses `enc_seed`, so a candidate key that reproduces the 512-bit
`(k_in, k_out)` pair opens it: the per-candidate target is `2^-512`, not the `2^-520` an earlier
draft quoted (that figure treated the tag as binding). A key-space sweep therefore expects
`2^-256` second keys, not `2^-264`. This is corrected in §4.11/§4.12, the
`v04` rustdoc, the README, and `tools/commitment_bound.py --v04`. A non-empty ciphertext is
still `2^520` through the tag. (Later corrected: the tag's one-block state is 512 bits, so it
is `2^-512` for every length — see the top entry.) §4.13 records the minimal fix if full tag strength is wanted:
compute `T = B3(k_out, DOM_TAG ‖ enc_seed ‖ X)`, which makes all 768 material bits binding and
restores `2^-520` per candidate (expected `2^-264` second keys per key space, a `2^264` factor
improvement; the per-candidate inverse `2^520` is outside the `2^256` key space) at the cost of
32 bytes in one hash and another wire-format change. It was a design note at the time; it is
now implemented as the separate opt-in `v0.6` revision (see the top entry), while the `v04`
feature pins the §4.11 form.

### Reduced-round experiments for A2′ and A3: the falsifiers are not blind, and the production round counts look random

`tools/reduced_rounds.py` (with `tools/reduced_rounds.c`, pthreads over all cores) runs the
statistical and algebraic tests that detect reduced-round structure against HChaCha20's key
direction (A2′) and BLAKE3's keyed compression (A3): 2^23 one-bit-difference trials, 2^23-sample
32-bit birthday counts, an 18-bit preimage search, and a Z3 partial-key recovery with a verified
model. On an 8-vCPU host (2m47s wall, 19m43s user) the positive controls fire — at HChaCha 2
rounds the differential mean weight is 67.7/256 (128 at 4+ rounds) with 1,240 low-weight trials,
and Z3 recovers a 32-bit key word from the full output in 0.12 s — while HChaCha 20 and B3 7 show
the random-function values in every test (birthday counts 0.989× and 0.998× of 8,192 expected,
Poisson σ≈90). This is evidence that the tests can see reduced-round weakness but find none at
the rounds used; it is not a proof of full-round PRF security (§5.3, row 18).
### A3's tree reduction loss is the number of compression calls, not the tree height

The L3.4 sketch in §2.1 had loss `depth · Adv^{L3.3}` and charged the tag's inner tree as one A3
call (`3·Adv^{A3}` in Thm 4, `2·Adv^{A3}` in Thm 2). That missed the chunk's sequential blocks:
the chunk's first block and every parent use the master key and are one multi-query, but the
later blocks use the previous CV as key and are a cascade of `q_c` L3.3 applications. The
corrected loss is `q_c · Adv^{L3.3} + q_c²/2^257` with
`q_c ≤ MAX_MSG_SIZE/64 + depth ≤ 2^32 + 28`; Thm 2 and Thm 4 now charge `(q_c+1)` and `(q_c+2)`
A3 calls. The final numbers are unchanged — at `q_c ≈ 2^32` the term is `2^-224`, the CV birthday
`2^-193`, both below the tag's `2^128` — but the loss bookkeeping is now correct. (Later
corrected for the AAD: the inner input is `A ‖ M` plus the 48-byte head with each of `A`, `M`
capped at `MAX_MSG_SIZE`, so `q_c ≤ 2^33 + 28`, the term is `2^-223` and the birthday `2^-191`.)

### A2 ⇏ A2′ is now a separation, not only a sentence

The A2′ paragraph said A2 does not imply the key direction. §2.1 now proves it in the
random-function model: alias two keys in a random function (`G(k0,·) = G(k1,·)`), which leaves the
nonce-direction marginal a random function up to `2^-256` but makes the key-direction collision
public; a fixed-value variant separates the preimage part. `tools/assumption_separation.py` is the
finite model. No number in the current scheme changes; the point is that the target commitment's
A2′ is a genuine extra assumption, not a consequence of XChaCha20's nonce-direction PRF.

### A v0.4 revision, implemented behind the opt-in `v04` feature: HChaCha20's A2/A2′ go, the key direction moves to A3′

§4.11 works out the alternative that breaks the 256-bit subkey bottleneck with three
domain-separated keyed-BLAKE3 calls. It removes HChaCha20 and A2/A2′, and with them the
HChaCha20 primitive; the target commitment and key-guess term rest on A3′ (BLAKE3's key
direction, §2), so the key-direction assumption class moves to BLAKE3 rather than disappearing.
The target commitment's
binding object becomes the 512-bit `(k_in, k_out)` pair, because an empty ciphertext never uses
`enc_seed`: the per-candidate route is `2^-512`, so a key-space sweep expects `2^-256` second
keys (a `2^256` factor improvement over v0.3's `≈1`), and the offline key-guess forgery is
`2^-512` per guess (`2^-256` per sweep). (Later corrected: forgery stays `2^-256` per query,
because a guessed key equal to the real one forges; the `2^-512` is the distinct-key commitment
event — see the top entry.) A non-empty ciphertext is `2^-520` through the 65-byte
tag; the worst case is the empty one. (Later corrected to `2^-512` for non-empty too: the width
does not set a target — see the top entry.) The attacker-chosen key route is a `2^256` birthday on
the 512-bit pair for empty messages (or `2^384` on the full material, outside the `2^256`-key
space); the AAD/inner routes stay `2^128`. The cost is a wire-format
change, so it is **additive and opt-in**: `src/v04.rs` (`v04::encrypt`/`v04::decrypt`, later
gaining the full API including the in-place detached pair and bounded wrappers — see the
`v0.4 gained the in-place detached pair` entry above), a dependency-built reference model (the
vendored `blake3` path fork + RustCrypto `chacha20`; the Python fixture is the
primitive-independent anchor) and known-answer test in `tests/v04.rs`, and CI rows for
`--features v04`. `v0.3` was the default at that point (later superseded by the `v0.6`
default entry above) and its bytes, tests and KATs are unchanged; the two revisions'
ciphertexts and tags are not interchangeable. A3 and A3′ reliance is higher in `v0.4` (all derived material, not only the
tag; and the key direction is now BLAKE3's).

### A3 is stated at the 65-byte output the tag consumes, not every XOF prefix

A3 read "including every prefix of the XOF stream". The construction consumes three lengths —
32 (inner digest), 44 (key/nonce) and 65 (tag) — all at or below the tag's 65 bytes, and the
shorter two are prefixes of the same stream. A3 now says the 65-byte output is a PRF and the
shorter outputs are its truncations; no proof term changes, and nothing is claimed about
prefixes longer than 65 bytes.

### A2′ is stated as the collision/preimage property the composition uses, not a key-direction PRF

The document had stated A2′ as "`K ↦ HC(K, N₁)` is indistinguishable from a uniformly random
function" — a key-direction PRF. None of its uses needs that: the target commitment and
Theorem 4's key-guess term are *preimages* of the 256-bit `subkey`, and the attacker-chosen
key route is a *collision* in the map. A2′ is now stated as those two concrete bounds
(`q(q-1)/2^257` for a collision, `≈2^-256` per candidate for a prescribed value), matching what
`README.md` already said. No number changes. The target commitment's `≈0.63` existence /
`≈0.368` exactly-one split is labelled as the random-function model; the conservative claim
the per-candidate bound supports — expected `≤1` second key over the whole key space — is
unchanged.

*Later revised (see the top entry): the collision half is gone — A6's `D` instance charges the
attacker-chosen key route — and the "prescribed value" form is narrowed to the hidden key's own
subkey. The remaining chosen-key target statement is A7's tag instance.*

### The attacker-chosen commitment games now have a bound — and it needs only collisions

Theorem 5 in `SECURITY-ANALYSIS.md` replaces the "priced, not bounded" record for
CMT-1/CMT-3 with an explicit bound. The structural lemma: if one `(C, T)` opens under two
contexts, then either the two inner digests are distinct and equal (an `I`-collision), or the
outer tag inputs differ and the tags are equal (an `R`-collision), or the inner evaluations
coincide — only then can the plaintexts be equal — and the keystreams coincide (a
derived-material collision). A4 makes the last case impossible for different plaintexts, so
CMT-3 is an `I`- or `R`-collision; CMT-1 also has the derived route. In the ideal model,

```
Pr[CMT-1] ≤ 2·q²/2^257 + 2·q²/2^513
Pr[CMT-3] ≤     q²/2^257 +              q²/2^513
```

CMT-1 is tight: the AAD route and the key route each hit `2^128`, one per leading term.
CMT-3's upper bound is `≈2^128`, while the best known construction is `≈2^256`, so its true
cost lies in `[2^128, 2^256]`; closing that gap is open and is recorded as such.

*Later revised (see the CMT-3 entry at the top): the `δ_I` term was the wrong object for
CMT-3. A CMT-3 win needs the 512-bit `(k_out, X)` pair to collide, so the bound is
`q²/2^512` under A6⁺ — `≈2^256`, tight, and the gap is closed.*

The proof uses no PRF hybrid: a win is literally a collision in one of the four maps
(`I`, `O`, `R`, `D`), and the adversary's tuple contains the colliding inputs, so the games
rest on **collision resistance** (A6) rather than A3's PRF claim. A6 is a genuine sixth
assumption — chosen-key collision resistance — not a consequence of the random-key PRF
statements, since the commitment adversary chooses its keys; it is weaker than a chosen-key
PRF, and the tight CMT-3 statement adds A6⁺ on top of it (see the top entry). That
corrects §6's blast radius — a PRF failure that preserves
collisions leaves CMT-1 at `2^128` and CMT-3 at `2^256` under A6⁺, while forgery, MRAE/IND-CPA
and the per-tag separation still fail with A3 — and it leaves the *target* game's
`≈2^-256`-per-candidate bound unchanged.

Checked by `tools/commitment_lemma.py` (a Z3 encoding over finite bit-vectors with uninterpreted
primitives: CMT-3 without an `O`/`R` collision is UNSAT — and the coarser `I`/`R` form is
checked too — CMT-1 without an `I`/`R`/derived collision
is UNSAT, planted collisions are SAT; plus a one-bit concrete model that enumerates every tuple
and classifies every win) and `tools/commitment_bound.py` (exact integer arithmetic; all
assertions hold). No wire-format change.

### The instruction sweep could not outwait `ETXTBSY`, so the scheduled audit reddened

The 2026-11-30 scheduled `Deep` run (46446679784) failed its wide audit with nothing
to audit. The logs that had not expired show three shards -- nop shard 2, bits shards
7 and 10 -- exiting 3 after the tool's three-second retry for `ETXTBSY` ran out ("the
shard binary ... stayed busy (ETXTBSY) for 3 s after each child was reaped, so this
slice cannot be measured on this host"). Nine more bits shards failed with the runner's
own shutdown signal, and ten shard logs had expired by the time this was read, so the
split is not fully classifiable; what matters is that the set was mixed. `Retry a run
the runner shut down` re-runs a failed run only when *every* failed job carries the
shutdown annotation, so the three tool failures blocked the retry the evictions would
have earned, and a shard that exits 3 writes no report, so `wide-verdict` then failed
with `expected one report per shard for shards 1..20, got [1, 3, 4, ...]` -- a missing
shard, not an accepting fault. The counts those shards printed before failing show zero
accepting faults inside the decision.

`ETXTBSY` belongs to the *inode*, not to the path: the sweep has to mutate the
executable in place, and the kernel refuses to open it for writing while any process
still has it mapped as its executable. Most such holders disappear before the retry
runs out; the ones that do not -- a child whose teardown lags, a leaked descendant --
never will, and no retry window can help. After the retry, the shard now writes the
pristine bytes it already holds in memory to a fresh file in the same directory
(`mkstemp`, mode 0755) and `os.replace`s it over the shard binary. The path then names
an inode with no holders by construction, the old holder keeps its inode undisturbed,
and the reopen succeeds. Exit 3 is kept for the case where even a fresh inode refuses
(that is a real host problem). The replacement costs one binary-sized write, paid only
when the race fires, rather than the per-fault copy the header rules out.

Verified by simulating the holder on Linux: a child executing the shard binary holds
it `ETXTBSY` past the retry window, the replacement installs a new inode with the
pristine bytes and mode 0755, no temporary file is left behind, and the reopen
returns a writable handle in ~3 s.

### ctgrind called a host that cannot name inlined frames a lost flag

`tools/ctgrind.sh`'s second self-test plant -- a branch in an `#[inline(always)]`
helper called from `accept_or_reject` -- proves the built binary carries the DWARF
inline information the one-entry suppression rests on: the report must name the
helper, or the entry could cover a branch that is not the decision. Valgrind 3.18.1
(Ubuntu 22.04) does not name inlined frames from rustc's DWARF at all. Measured with
rustc 1.100 and both `-C dwarf-version=4` and the DWARF 5 default: the helper's
`DW_TAG_inlined_subroutine` is in the binary and the branch's decoded line is the
helper's, but the printed frame is `accept_or_reject`, which the one suppression
entry covers. The script read that as "restore the flag" (a defect in the build) and
exited 1, so `verify.sh --deep` on such a host reported a failure of the crate.

The two causes of a missing name are now told apart without trusting the message.
The planted binary is built with `strip=none`, so the check looks for the helper's
DWARF DIE with `readelf --debug-dump=info` (into a temporary file and then a `grep`:
a `readelf | grep -q` pipeline would let grep's early exit SIGPIPE the writer and,
under `set -o pipefail`, fail the pipeline -- the trap the two `printf | grep -q`
sites above already call out). If the DIE is present the flag did its job and this
valgrind cannot read it: the run keeps the constant-time PASS it did establish and
exits 3 ("could not run", the code `verify.sh` maps to SKIPPED and Deep treats as
incomplete), naming the valgrind version and the fix. If the DIE is absent the build
really lost the flag, and the original exit-1 failure stands unchanged. Measured on
Ubuntu 22.04 (valgrind 3.18.1): exit 3 with that diagnosis and the clean check still
PASS; the tooling-hidden contract `tools/gate_selftest.sh` checks is unchanged
(`VALGRIND` pointing nowhere still exits 3 earlier), and `tests/README.md` records the
version requirement.

### The bound that bounded the ciphertext but not the AAD

`decrypt_bounded` caps the ciphertext length before the allocation, but its `aad` slice was
never bounded: a caller who also takes the AAD off the wire and reaches for the only bounded
entry point got half a bound. Changing the existing function's meaning would break every
caller and silently move `aad` from "as long as the caller says" to "at most `max_len`", so
the fix is additive: `decrypt_bounded_with_aad(key, nonce, aad, ciphertext, tag, max_len,
max_aad)` checks `aad.len() > max_aad` first and returns `Error::AadTooLong` before any
allocation, then delegates to `decrypt_bounded` for the ciphertext bound. The ciphertext
bytes are unchanged (this is not a wire-format revision); only the API and the guards around
it move. The new branch is a public-length comparison placed before the allocation, the same
class as `decrypt_bounded`'s own check, so the `variable_latency` control-flow inventory
gains an `if`; the `security` uniqueness list and the `ultra` witness-call-site list gain the
new entry point (it names `witness::` nowhere, because it delegates); and a new test drives
both limits independently, asserting the AAD refusal allocates zero times. `README`,
`SECURITY.md`, and the rustdoc now say that `max_len` does not bound the AAD and point at the
two-limit entry point. The committed `mutants.out/` was regenerated with the command the CI
mutation step runs, because the new function adds four mutants (its `<`, `==` and `>=`
comparisons, all caught, and its function value, unviable) and the old evidence described 17
mutants: the refreshed run reports **21 mutants, 18 caught, 3 unviable, 0 missed**.

### The BLAKE3 equivalence target did not compile without a C compiler

`platforms_to_test` named `Platform::avx512()` by hand under `not(feature = "pure")`, but
that constructor only exists under `#[cfg(blake3_avx512_ffi)]`, which the fork's build script
drops when it falls back to the portable Rust backends -- a fallback the `not(pure)` gate does
not track, because a host with no C compiler falls back with `pure` off. So the very fallback
the crate supports for building broke the test that exercises it. The explicit entry is
removed: `Platform::detect()` already returns the AVX-512 kernel first whenever it is both
compiled in and executable, so the named entry could never add a backend `detect()` had
missed, and the 8-wide peel is still exercised through `detect()` on every host that can run
it.

### The fuzz split selector was a hidden 16-bit cap

The round-trip fuzz target chose the AAD/plaintext split from two bytes, so `split <= 65535`
at every `-max_len`; the >65535 split region the header claimed was exercised widely was
unreachable, which an audit found by decoding the corpus. The selector is now drawn from four
bytes, which removes it as a cap: at a `-max_len` above 65535 the split can reach that whole
range, so the region tracks whatever cap the run sets. (The fuzz crate needs a C++ toolchain
to link `libfuzzer-sys`; the partition logic was validated out of band with a standalone
`rustc` probe that compiles and reaches splits above 65535.)

### CI: the fork's lock carried one advisory that appeared after the last scan

`RUSTSEC-2026-0486` (`rustix` `< 1.1.6`, informational/unsound) landed in the advisory
database on 2026-10-27, after the previous green run. The fork reaches `rustix` through
`tempfile` -- a dev-dependency -- and the advisory is function-specific (`getxattr` and its
five siblings mark bytes the kernel never wrote as initialized when handed a zero-length
buffer), so the fence never called the affected code; the audit nonetheless failed, which is
the intended behaviour for `--deny warnings` on a dev-dependency tree, since a lockfile is not
a call graph. `blake3/Cargo.lock` moves `rustix` 1.1.5 -> 1.1.6 (the patched release; the
0.38 series has no `Buffer` API and is unaffected). Nothing outside the fork's dev-dependency
graph changed: the root and `fuzz/` locks do not contain `rustix`, and the fork's own suite is
46 unit tests plus 13 doctests green on the new lock.

### The two `cc` bumps dependabot opened, taken

PR #18 (root group) and PR #20 (`/blake3` group) both ask for `cc` 1.10.0 -> 1.11.1. Neither
is a code change: `cc` is the fork's C *build* dependency, its manifest requirement is
`1.1.12`, and 1.11.1 satisfies it. `blake3/Cargo.lock` is moved, and the whole chain was
re-measured on the new version: the fork's own suite (46 unit tests plus 13 doctests), the
root crate's `blake3_fork_equivalence` target that compiles against the fork, and
`cargo audit --deny warnings --file blake3/Cargo.lock` (clean). The C kernels are compiled by
`cc`, so a build-dependency bump is exercised by every test that links them -- including the
NEON/AVX2 suites the fork builds for the host.

PR #17 (`taiki-e/install-action` 2.87.31 -> 2.90.2) is a workflow-tool bump and needs no
change here; the workflows pin the action by commit SHA with the version in a comment, so the
bump is a dependabot edit to those two lines, and its effect is exactly "the same installer,
newer". Nothing in this repository constrains the action's version.

### A whitespace spelling that hid a wipe from the text-macro scan

`no_wipe_is_hidden_in_an_unexpanded_macro` looks for `stringify!`, `concat!`,
`format_args!`, `write!`, `writeln!` and `env!` by literal name, so the legal Rust spellings
`core::stringify !(…)`, `stringify! (…)` and `core:: stringify ! (…)` were invisible to it
while `cargo check` compiled them. Measured: replacing `derive_material`'s wipe with `let _ =
core::stringify !(crate::zeroize_array(&mut subkey););` left the guard green.

The table now holds bare names and the scanner reads the `!` and the delimiter with
whitespace allowed on both sides (rejecting anything non-whitespace between them, which is
not an invocation shape). Four spellings are negative controls — `stringify !(`,
`stringify! (`, `stringify!(` and `core:: stringify ! (` — and all four fail the guard now.
A name that continues into an identifier (`write_str`, `overwrite`) is skipped before the
`!` test so the scan does not walk every `write` in the file.

### The `syn` major bump dependabot opened, ported instead of ignored

`dependabot/cargo/syn-3.0.6` (PR #19, against `d55a7d8`) failed CI on **21 of 29 jobs** — every
test leg, the cross builds, the MSRV leg and clippy — because `syn` 3 changed two shapes
`tests/security.rs` reads and the manifest still said `version = "2"`, so nothing local ever
compiled the bump:

  * `Arm::guard` is gone; the guard is a `Pat::Guard` wrapper around the pattern now.
  * `ItemImpl::trait_` is `Option<(Path, Token![for])>` rather than
    `Option<(Option<Token![!]>, Path, Token![for])>`.

Both sites are ported, and the manifest is pinned to `"3"` with the reason written beside it:
this file is compiled *against* the AST one major defines, so tracking a major it has not been
ported to is what made the PR red. `Cargo.lock` still carries `syn 2.0.119` as well —
`zerocopy-derive`'s proc-macro needs `^2.0.46` — so both versions coexist and the dev
dependency's entry moved to 3.0.6, which is what the one-line lock diff shows.

Verified after the port: `tests/security.rs` 40/40 and `tests/decision_scope.rs` 7/7, which
are the two targets that parse with `syn`; the five-configuration test matrix green; fmt and
clippy `-D warnings` clean. The two guards the port touches are the match-guard wipe walk and
the `PartialEq`-impl inventory, so the port is covered by the tests that use them rather than
by a compile check alone.

### A hostile pass over the guards, part three (same base)

Eight more ways to satisfy the verification device without the property holding, found by
attacking it rather than by reading it. Each was reproduced first and closed with a negative
control.

- **An escaped feature name defeats the constant-`cfg` guard.** `#[cfg(all(feature =
  "hardened", not(feature = "\x68ardened")))]` is the same atom twice to rustc, so the arm
  is dead in *every* build — and to the atom comparison it is two different spellings, so the
  cancellation rule did not fire and both cuts read it as a genuine configuration. Measured:
  wrapping `decrypt`'s `check_lengths(...)?` in it compiled the input-length bound out of
  every build with 182 tests, clippy and fmt green. A predicate that spells a name with a
  backslash escape, or as a raw string, is now a finding outright: no legitimate predicate in
  this crate needs one. Both spellings are negative controls, in the tree and in the guard's
  own self-test.
- **A constant *constructor* deadened a wipe as well as a literal.** `if let Ok(()) =
  Err::<(), usize>(total) { … }` around `Plaintext::drop`'s capacity-tail wipe and around
  `derive_tag`'s `zeroize_slice` left the suite green, and the control-flow table unchanged
  because `if let` counts as one `if`. `dead_if_let_rhs` rejected literals and `None…` only;
  it now rejects `Err…`, `Ok…` and `false`, matched on a constructor boundary so a binding
  named `Errno` is not caught. Negative control: the planted `if let` fails naming the wipe.
- **`stringify!` hid four wipes from every rule.** `let _ = core::stringify!(crate::zeroize_array(&mut
  subkey););` in `derive_material` is never executed, and `no_wipe_is_hidden_in_an_unexpanded_macro`
  only walked macros the file *declares*, so a std macro that turns code into data was
  invisible — measured green under the whole suite, clippy, fmt and
  `tools/stack_residue.sh --ultra`. The guard now also scans the arguments of
  `stringify!`/`concat!`/`format_args!`/`write!`/`writeln!`/`env!`. The first version excluded
  `core::`-qualified names from the match and therefore missed the very plant it was written
  for; the negative control caught that.
- **A `compiler_fence` in a never-called closure satisfied the fence rule.** The rule asked
  whether the body contained *any* `compiler_fence` call, so moving `zeroize_raw`'s fence into
  `let _unused = || …;` left the volatile stores unordered and the suite green. The fence must
  now be the last statement of the primitive's body. Negative control: the closure form fails.
- **The wipe counts could not see which binding a wipe targets.** Rebinding a
  just-derived buffer to a zeroed decoy immediately before the unchanged wipe statement
  (`let mut subkey = [0u8; 32];` ahead of `crate::zeroize_array(&mut subkey);`) left 182
  tests, clippy, fmt and `tools/stack_residue.sh --ultra` green while the real bytes were
  never overwritten. `each_wiped_binding_is_declared_once_in_the_block_that_wipes_it` now
  counts `let`s per *block* (the crate legitimately binds `ks` once in each of several
  `#[cfg]`-selected arms of `chacha20_apply`, and only one compiles) and fails when a name
  is bound twice before it is wiped. Negative control: the decoy rebinding fails naming the
  binding.
- **`accept_or_reject`'s `#[inline(never)]` was pinned nowhere in the default build.**- **`accept_or_reject`'s `#[inline(never)]` was pinned nowhere in the default build.**
  Deleting it left the suite and clippy green; only `tools/ctgrind.sh`, on a host with
  valgrind, could have noticed — and the suppression file's whole argument rests on the
  decision being a function of its own. `tests/decision_scope.rs` pins it beside the existing
  `ct_eq_independent` pin. Negative control: deleting the attribute fails that test.

### The residue scanner gains the HChaCha20 subkey — the target for the class the AST rules cannot reach

The guards above judge *names* and *call shapes*. A copy made through a pointer names no wiped
binding, so no syntax rule can see it: `let stolen: [u8; 32] = unsafe { core::mem::transmute(subkey) };`,
`ptr::copy_nonoverlapping(subkey.as_ptr(), …)`, and an escaping `as_ptr()` all left
`tests/security.rs` at 44/44 (measured, one plant each, restored after). The mechanism that
*does* cover that class is the residue scanner, and its pattern list did not include the value
those plants copy: it scanned `k_in`/`k_out`/`enc_seed`/`enc_key`/`enc_nonce` and the locked
tag, but not the HChaCha20 subkey that all of them come from.

Added, with the two controls the tool's own design requires:

* **Positive control.** A materialised 32-byte copy of the subkey in a callee frame with the
  entry point's `scrub_stack` removed is reported, `DERIVED RESIDUE (subkey): 32-byte run` —
  so the pattern is not vacuous. (With the scrub in place the same plant is *clean*, which is
  the mitigation working: the whole point of the scrub is to overwrite the region a callee's
  frame occupied. That is also why the pointer-copy plants above read clean — I nearly
  recorded the pattern as broken before checking both directions.)
* **No false positives.** All three modes are clean on the real tree: default, `--pure`,
  `--ultra`, zero finding lines. The derivations themselves legitimately hold the subkey in a
  local, so the scan relies on the wipe and the scrub, and reports only what outlives both.

One fix to the report while doing it: with six derived patterns, `DERIVED RESIDUE: 32-byte
run` did not say *which* value leaked, and the fix differs (`subkey` and `k_in` are different
code). The message now carries the pattern's name; verified on the positive control, where the
report reads `(k_out)`, `(enc_seed)`, `(enc_key)`, `(enc_nonce)` for the blake3-internal
copies that the scrub does not reach.

The residual gap this closes is the one recorded in the previous entry. What remains outside
every layer: a copy the optimizer keeps only in a register, or one written outside the 1 MiB
painted window. Both are stated in the tool's own output, and the second is what
`stack_requirement_bytes()` and the deep-frame measurement bound.

### A fourth variant: the decoy on a *field* target

`Key::zeroize` wipes `&mut self.0`, not a local, so the rules that judge bare identifiers did
not see `self.0 = [0u8; KEY_LEN];` inserted ahead of its unchanged wipe — measured green on
every target (`security`, `plaintext_wipe`, `plaintext_drop`, `locked`, `decision`). Two
separate reasons, both of the same kind: the target collector only accepted a bare identifier,
and the guard skipped any function whose wipe targets were all non-bare, which is exactly
`Key::zeroize`. Both are fixed: targets are collected as written (`self.0` keeps its dotted
form) and a function is scanned if it wipes anything at all. The assignment rule judges the
right-hand side by *mention* rather than by exact text, so `self.0 = black_box(self.0)` (an
in-place transform) stays green while `self.0 = [0u8; N]` fails.

This one is worth recording twice over, because it was found twice and the first attempt was
green for the wrong reason: `path_text` matched only `syn::Expr::Path`, and `self.0` parses as
`syn::Expr::Field`, so the new field collection returned an empty list and the guard silently
had nothing to check. The plant confirming it was also green. What exposed it was instrumenting
the collector and printing what it saw — every wipe-bearing function reported
`fields=[]` — rather than trusting the negative control, which passed because *nothing* was
being looked at. Negative controls prove a guard can fire; they do not prove it is looking at
the right thing, and this is the first place in this audit where those two came apart.

### Three more variants of the same family, found by attacking the new guards

The third report's mechanism is wider than its three shapes, so I attacked the guards I had
just written. Four more shapes were green on the tree that had them (security 44/44, every
target, clippy and fmt clean), and three of them are closed now.

- **A nested block that re-binds the wiped name.** Wrapping `derive_material`'s four wipes in
  `{ let mut subkey = …; … crate::zeroize_array(&mut subkey); }` leaves every text count
  *identical* — the wipe line is still there, once per name — and the derived buffers survive.
  Nothing else covers it: `tools/stack_residue.sh` has no `subkey` target, and the
  `k_in`/`k_out`/`enc_seed` residues it does look for belong to the entry points' copies, not
  the derivation's. The guard now counts bindings on the wipe's **ancestor chain** (a name
  bound in two sibling `#[cfg]` blocks is once per chain, which is why neither a per-block
  nor a per-function count works), and a shadow at any depth is refused. Negative control:
  the nested-block plant fails; `chacha20_apply`'s five `ks` bindings, one per sibling block,
  stay green.
- **A whole copy of the secret that is never wiped.** `let stolen: [u8; 32] = subkey;`
  (also `subkey.to_vec()`, `Vec::from(subkey)`, `subkey.clone()`) puts a second copy in the
  frame; wiping `subkey` then clears one of two. Measured green. The rule is that a
  whole-name copy must itself be wiped — which is what the crate's own `let orig = s;` in
  `chacha20_block_into` and `let v = s;` in `witness::block` do, so the rule is satisfiable
  and every one of those is already wiped. Three plants refused, those five legitimate copies
  stay green.
- **An exit that skips the wipe.** `if subkey[0] == 0xFF { return; }` ahead of the unchanged
  wipes leaves every count intact and every path that takes the branch un-wiped. The rule is
  that each exit lying between a binding and its wipe must itself be inside a block that wipes
  the same name — which is the shape `encrypt`'s `ultra` rejection path already uses (wipe,
  then return) and which the plant does not. Two plants refused (early `return`, `break`), and
  the "wipe all four, then return" control stays green on this rule (it fails only the
  separate call-count backstop, as an added wipe should).

**One shape is *not* closed, and it is the same limitation the report's own analysis implies:
a copy made through a pointer rather than by name.** `let stolen: [u8; 32] = unsafe {
core::mem::transmute(subkey) }`, `ptr::copy` into a `static`, and `let p = subkey.as_ptr()`
all stay green, because the rules above judge *names* and *call shapes*, and none of those
three mentions `subkey` in a position the scan classifies. That is a real residual: it needs
the scan to track pointer provenance, which a syntax walk cannot do. What covers the class is
`tools/stack_residue.sh` — but its target list is `k_in`/`k_out`/`enc_seed`/`enc_key`/
`enc_nonce` and the locked tag, so a `subkey` copy is exactly the residue it does not look
for. Adding the HChaCha20 subkey to that list is the honest fix and is not done here: the tool
would then need the derivation's subkey recomputed from the documented construction (it
already computes it for the ChaCha20 blocks, so the value is in hand), and every one of its
five cases would need a negative control before the extra pattern means anything. Recorded as
a known gap rather than implied to be covered.

Also corrected while checking: the guard's first version of the exit rule accepted a nested
`if` whose body wiped nothing, because an empty inner frame fell back to the outer block's
wipe list — the plant passed. Found by re-running the plant matrix after writing the rule.

### Two rebinding attacks from the third audit report, and the family behind them

Both reported shapes reproduced on this tree exactly as described (security 41/41, whole suite
green, clippy and fmt clean), and both were about the same thing: a wipe whose *text* is
unchanged while the name it refers to was quietly rebound.

- **A macro can bind a caller's identifier, and the AST cannot see the expansion.** With
  `macro_rules! rebind_decoy { ($n:ident, $t:ty) => { let mut $n = <$t>::default(); }; }`
  defined in `src/lib.rs` and `rebind_decoy!(subkey, [u8; 32]);` placed ahead of
  `derive_material`'s unchanged wipes, the 256-bit HChaCha20 subkey stayed live for the whole
  call. The binding guard counts `Stmt::Local` patterns, and the second binding exists only
  after expansion; every wipe count, the statement walk and `stack_residue.sh` (which does not
  scan for `subkey`) were blind to it. Fixed at the *definition*, where it is decidable:
  `no_macro_in_this_crate_binds_an_identifier_fragment` refuses any `macro_rules!` that puts
  an `:ident`/`:tt` fragment in binding position (`let [mut] $n`, `$n @`, `for $n in`, a
  closure parameter). Hygienic macro bodies have their own syntax context, so passing a
  fragment in binding position is the *only* way a macro can rebind a caller's binding — the
  rule is complete rather than a list of spellings. The crate's three `:ident` fragments
  (`qr128!`/`qr256!`/`qrq!`) only *index* their array and stay legal, and the count of
  fragments is pinned. A self-test drives six synthetic definitions (three binding shapes it
  must report, three reading shapes it must not); collapsing the test to `if false` and
  broadening it to `if true` each fail it.
- **`for`/`while let`/`if let`/`match`-arm/closure patterns bind without a `let`.** Measured:
  replacing the wipe with `for mut subkey in core::iter::once([0u8; 32]) { crate::zeroize_array(&mut subkey); }`
  left the suite 41/41 green with the real subkey never cleared. The new
  `no_wiped_binding_is_rebound_reassigned_or_laundered` rejects a non-`let` pattern that binds
  a wiped name, and — the rest of the same family — a whole-binding assignment
  (`subkey = [0u8; 32];`), and any `&mut <wiped name>` passed to a callee outside a pinned
  whitelist.

That whitelist is the answer to the report's third finding, which is the important one because
it is a *class*: a blacklist plus an exact store count waits for spelling N+1.

- **A function value under another name defeats the store scanner.** `let w: unsafe fn(*mut u8, u8) =
  core::ptr::write;` plus a wide loop through `w` and one redundant volatile store to restore
  the pinned count of three left `every_wipe_store_is_volatile` green: the callee's name is
  `w`, so it is neither a `write_volatile` (the alias check) nor one of the fifteen
  blacklisted names (the offending check) nor an assignment — and the binding is a `let`, not
  a `use`, so the import check never fires. That build's optimizer happened to keep the
  stores, so only an unrelated behavioural test noticed, which is luck rather than coverage.
  Two changes, both whitelist-shaped: every call inside a wipe primitive must be in
  `WIPE_BODY_CALLEES` (the volatile store, the fence, layout arithmetic, slice plumbing, the
  SIMD zero vectors, and a delegation to a sibling primitive), and no `let` in a wipe
  primitive may have a bare path as its initialiser. Adding a *legitimate* new call
  (`spin_loop()`) fails it, which is what a whitelist is supposed to do.

Measured against the new guards: nine plants, all refused — `for` pattern, `while let`,
`match` arm, closure parameter, plain assignment, `mem::replace`, `mem::take`, `ptr::read`,
`mem::swap`, plus a hand-written laundering helper; and one legitimate control
(`subkey = black_box(subkey)`, an in-place transform that still holds the derived bytes)
stays green. `tests/security.rs` is now 44 tests; coverage is 95.83% with the floor at 95%.

Both reports were right about the mechanism and about why the guards missed it. What I did not
take from them: the suggestion to widen the existing store *blacklist*. The measurement above
is the argument — the next spelling is free — so the wipe-body rule is a whitelist instead.

### The three open dependabot pull requests, resolved rather than ignored

- **`cc` 1.10.0 → 1.11.2**, in all three locks. The fork's manifest asks for `1.1.12`, so its
  own lock was already at 1.11.1 and needed only the patch; the root crate's lock was at
  1.10.0 and the fuzz lock at 1.4.7 — dependabot's PR touched the root lock alone, so
  merging it would have left two of the three graphs behind. All three are at 1.11.2 now
  (`cargo update -p cc --precise 1.11.2` per manifest), the fork's 46 unit tests and 13
  doctests pass, the root crate's 18 targets pass in eight configurations, and
  `cargo audit --deny warnings` is clean on all three locks (`deny check` too).
- **`syn` 3.0.6 → 3.0.10** in both locks that carry it (the fuzz graph has no `syn`). This
  one matters for what the crate *is*: `tests/security.rs` parses `src/lib.rs` with `syn`, and
  the major is pinned in `Cargo.toml` with a comment explaining that it must be a deliberate
  port. 3.0.10 is a patch inside that major (`rust-version` 1.71, below the crate's MSRV),
  so the guards keep compiling unchanged — 41/41 in `tests/security.rs`, everything else
  green.
- **`taiki-e/install-action` 2.87.31 → 2.90.4**, all seven sites. The PR proposed 2.90.2;
  the `v2` tag moved to 2.90.4 on the day this was applied, and since every site pins a
  commit SHA with a `# v2` comment, bumping to 2.90.2 would have been stale on arrival. The
  reviewer-visible question for this action is whether the tools stay pinned — they do: every
  `tool:` argument still names an exact version (`cargo-audit@0.22.2`,
  `cargo-deny@0.20.2`, `cargo-fuzz@0.13.2`, `cargo-llvm-cov@0.9.1`, `cargo-mutants@27.1.0`),
  and none of them is in 2.90.4's changed list.

All three PRs become merge commits of the same content and are closed by this commit rather
than left open against a `main` that already contains the change.

**One more guard gap found while doing it.** `build.rs` checked that the `blake3` dependency
carries a `path` by scanning the entry's text, and `tests/blake3_fork_equivalence.rs` had a
second copy of that parser. Neither was depth-aware, so
`blake3 = { version = "1.8.7", note = { path = "blake3" } }` — valid TOML that cargo accepts
with an `unused manifest key` warning, and then resolves from crates.io — satisfied both
while the vendored fork was not linked. Measured: with that manifest the build-script check
stayed silent, and the test-side parser happily reported `Some("blake3")`. Both are
depth-aware now (a key one inline table down is a *value*, not the dependency's key), and the
test-side parser gained `the_manifest_parser_sees_a_nested_path_and_only_an_own_level_one`
with seven cases: the nested decoy is refused, a real `path` after a nested table is still
found, a brace inside a string does not open a table, and an `xpath` key does not answer for
`path`. Two negative controls — deleting the depth test, and deleting the delimiter test —
each fail it. The build-script half was verified end to end on a copy of the tree: the nested
form is refused with a message naming the entry, the real form builds, and the fixed
multi-line form (`note = {` … `}`, `path = "blake3"`) is accepted — the case that a
depth counter which never closes would have falsely refused.

### Two scheduled-audit failures traced to the tools, not the crate

Both were reproduced from the archived job logs (the API token has admin read, so the logs
were fetched rather than guessed at), and neither was a defect in the crate.

- **The ASan step was failed by the statistical timing screen.** `wide audit (scheduled)` for
  run 42619346969 died with `tag-position: t = 15.21, resolution = 5.57 ns/op (means 6429.8
  vs 6438.3)` — a forgery finding reported against a run whose two class means differ by
  0.13%, on the same code that passes `t < 0.4` on a quiet host. Every other instrumented run
  in this repository already passes `-- --skip timing` for exactly this reason (the blocking
  matrix, the MSRV leg, the coverage run, the cross-exec loops); the ASan step was the one
  that did not, which made a known-noisy instrument the verdict on every scheduled run. It
  skips the target now, and the screen still runs on every push (ci.yml's `timing` and
  `timing-instrument`), under `verify.sh` where the host is quiet, and in the cross-exec
  loops. Re-measured locally: the same command, whole suite green; and under the sanitizer
  with 12 spinners on 32 cores the screen read `t = 0.16` — so the failure needs a *biased*
  runner, not merely a loaded one, which is why it only ever reproduced on CI.
- **`tools/fi_instruction.sh` reported infrastructure refusals as findings.** Two escape
  routes, both from real logs:
  * `reopen_for_write`'s ETXTBSY retry gives up after 3 s and `raise`d — and it is called
    from the `finally:` that restores the byte, so the traceback replaced the shard's summary
    and the driver printed "FAIL: a sweep shard failed". Measured on 2026-11-09 (bits shard
    18/20) and on 2026-11-02 (three shards). It now answers exit 3 ("could not run"), which
    `verify.sh` records as a skipped stage, and the restore path maps any other `OSError` the
    same way instead of escaping — an unrestored byte would also leave the same binary
    faulted for every later offset.
  * The containment control (a child allocating 320 MiB against a 256 MiB cap) has
    `timeout=60`, and `TimeoutExpired` escaped uncaught on 2026-11-02 (sweep shard 19/20):
    the shard exited 1 and read as a finding. The probe takes milliseconds; a runner that
    starves it past 60 s has not established that the limits are in effect, which is exit 3.

Both are the same class as the tool defects fixed earlier in this round: an environment
refusal printed as a verdict. Neither changed any number — the archived 18 shard reports,
replayed through `tools/fi_instruction_verdict.py`, still fail only on "shard 10 and 12 did
not run", and a hand-made duplicate of shard 1 is rejected by the offset-digest comparison.

### Three more guard gaps and four stale claims, from a line-by-line pass over `tests/`

- **A `use` alias hid a text macro, and so the wipe inside it.** `no_wipe_is_hidden_in_an_unexpanded_macro`
  looks for `stringify`/`concat`/… by name; `use core::stringify as s2;` then
  `s2!(crate::zeroize_array(&mut subkey););` is the same hiding one rename away. Measured: the
  security target, the default suite, the `ultra` suite and clippy all stayed green with
  `derive_material`'s subkey wipe replaced that way. A `use` that renames any text macro is a
  finding now (there is no legitimate use for one here). Negative control: the alias plant
  fails naming the import.
- **The text-macro scanner had no synthetic self-test, though the CHANGELOG claimed four
  negative controls.** The only caller read the crate, which contains no text macro at all,
  so a regression in the scanner was invisible: putting the table back to `"stringify!"`, or
  dropping the whitespace-before-`!` handling, left the security target 40/40. Both
  regressions now fail `the_text_macro_scan_sees_every_spelling_and_only_those`, which drives
  eleven legal spellings and five shapes that must stay quiet. (A third "control" I first
  claimed — deleting the identifier-continuation guard — does *not* fail it, because the `!`
  test rejects the same shapes; the doc now says so rather than over-claiming.)
- **`tests/counter_range.rs` said its table's sum was asserted, and it was not.** Deleting a
  row made that name's call sites invisible while every remaining assertion held — measured:
  without `("chacha20_keystream(", 2)` a new `chacha20_keystream(key, 5, nonce, input, out)`
  (counter 5, the reuse the file exists to prevent) compiled and passed all five tests.
  `ENUMERATED_NAMES = 8` pins the table's length; removing a row fails the census naming the
  count. Negative control run.
- **Every `src/lib.rs:<n>` in that file's failure messages was one line too far**, because
  the scan prepends a `// ===== src/lib.rs =====` banner. Measured both ways: a planted call
  at 2814 is now reported as 2814 (it was 2815).
- **Three stale claims corrected**: `tests/ultra.rs` said `pure` "costs 24-32%" while
  `Cargo.toml:33` and `README.md` say 19-21% (native 24-26% the other way) — and the same
  sentence claimed those two files agreed with it; `tests/variable_latency.rs` justified a
  count with a `soft_impl` module that does not exist; and
  `tests/differential_reference.rs` described `sweep_message`/`sweep_aad`, both replaced by
  `sweep_sampled_positions` + `RowFields`. `tests/README.md`'s "32 `from_le_bytes` sites
  (counted in the non-test source)" now says the count is by hand and nothing pins it, which
  is what it is.

### Tool defects from a line-by-line pass over `tools/` and `verify.sh`

Seven, each reproduced before it was fixed.

- **The stray-Kani-harness scan was blind to two legal spellings, and its own doc claimed
  otherwise.** `stray_harnesses()` blanked comments and then scanned *lines*, so (a) the
  multi-line attribute `#[\nkani :: proof\n]` — which this same file's `harnesses()`
  accepts — was invisible, and (b) a raw string containing an inner quote and a `/*` began a
  block comment that a later `"*/"` closed, blanking every harness between them. Measured:
  a whole harness written either way outside `src/proofs.rs` left the scan printing nothing
  and exiting 0, so `tools/check_kani_cfg.sh` announced "no stray" about a tree that had
  one. The scan now joins multi-line attributes first, and runs a second, literal-blind pass
  over the raw lines so text it cannot fully parse is reported as a *possible* stray (loud,
  not silent). Five controls: both spellings and a plain stray are reported; a comment and a
  string naming the attribute are not.
- **Three stages could rewrite a committed lock and still pass.** `cargo kani`,
  `cargo +nightly fuzz` and `cargo mutants` are plugins and none accepts `--locked`
  (measured: all three answer `unexpected argument '--locked' found`), so each re-resolves
  the graph — and because they run late, a rewritten lock also makes every earlier
  `--locked` stage's evidence stale. Measured on a scratch crate: `cargo kani --only-codegen`
  added the package back to `Cargo.lock` and exited 0. `verify.sh` now digests the three
  locks before and after each of those stages (`lock_guard_begin`/`lock_guard_end`) and
  fails the stage naming the file. Negative control: appending a line to `Cargo.lock`
  between the two calls fails with the file named; the clean path passes.
- **A cross-build failure escaped as cargo's 101, with the diagnostic two lines below it
  dead.** `exes="$(cargo test ... | sed ...)"` under `set -euo pipefail` aborts inside the
  command substitution, so `[ -n "$exes" ] || { echo ...; exit 1; }` could never run.
  Measured with a stub: rc 101, no message, no `AFTER`. Now `if ! exes="$(...)"; then`.
- **A deleted gate file killed the run with exit 2.** `kani_required="$(sed -n ... )"` —
  `sed` exits 2 on a missing file, so `set -e` aborted before the `case` that reports
  "carries no readable COMMITTED_HARNESSES= line". `|| true` added.
- **A real advisory was reclassified as "could not run".** `audit_with_fallback` kept only
  the *retry's* output and classified on `advisory database`, which also matches
  cargo-audit's ordinary "Fetching advisory database from …" banner. Measured with a stub:
  the online scan found `RUSTSEC-2020-0071`, the cache retry failed to fetch, and the
  function returned a skip. Both attempts are kept now, the skip test requires fetch-failure
  wording *and* the absence of any advisory line, and a four-case unit test drives it
  (clean, real advisory, online finding with a dead cache, both attempts dead).
- **`tools/gen_test_vectors.py --check` on a tree with no fixture raised a traceback and
  exit 1** — the code that file reserves for "the fixture is stale". Exit 3 with a message
  now; the real tree still reports both fixtures current.
- **`tools/fi_instruction.sh --jobs 08`** passed its digit screen and then died in
  `$((JOBS - 1))` with "value too great for base", exiting 1 — a usage error reported as a
  finding. Normalised with `$((10#$JOBS))`, as `verify.sh` already does for `FUZZ_SECONDS`.

`tools/bench_summarise.py` also now reports a missing *crate* row as `INCOMPLETE`: it counted
only the reference implementation, so a campaign whose nine files carried every
`xchacha20-poly1305` row and no `xchacha20-blake3-siv` row printed the full ratio table
filled with `?` and exited 0.

### The verification device's own claims, measured (after `21204e4`)

Eleven claims that the tools were said to support, checked against the tools. Two were false
(the ctgrind index class, and `verify.sh`'s offline note printed before the check that would
justify it), one was true but untested (`per_key` against the page size), two were a missing
`--locked` in a stage CI already locked, and the rest were prose or tools that could have been
deleted, widened or truncated without a red run.

- **ctgrind does report a secret-derived memory index, and the docs said it does not.** The
  header of `tests/ctgrind.rs` and the doc of `secret_dependent_branch` both stated that
  memcheck "tolerates undefined values flowing into address arithmetic", so
  `TABLE[poisoned as usize]` is not reported -- attributing that to a measurement in
  `secret_dependent_branch`, which only ever branched. There was no `TABLE` anywhere in the
  file. Measured with this file's own client-request code, in a standalone binary built from
  it, on valgrind 3.26.0 at `-C opt-level=2` and `=3`: a byte load at an address computed
  from a poisoned byte is reported as `Use of uninitialised value of size 8`, attributed to
  the loading function, with `COUNT_ERRORS` delta 1. Both shapes are now controls in
  `deliberate_leak_is_detected`, asserted separately, and a *third* measured fact is recorded
  with them: the same shape read without `black_box` on the reference is folded away and
  reports nothing (delta 0), which is why the control reads the table through `black_box`.
  Negative controls run: de-tainting the index makes the control fail with its own message;
  planting the same index leak inside `decrypt` makes `tools/ctgrind.sh` report 2 in-crate
  findings. README's "what no tool here detects" paragraph and the historical `CHANGELOG`
  entry that repeated the claim are corrected, the latter annotated rather than rewritten.
- **`per_key` was never compared with the page size.** `tests/locked.rs` computed the VmLck
  delta of one key, asserted it was `> 0`, and compared totals against it -- with a comment
  saying the value "is the kernel's page size (measured rather than assumed)". A two-page
  charge per key satisfied every assertion. It is now compared with `AT_PAGESZ` from
  `/proc/self/auxv` (the same source `locked::page_size` reads; a hard-coded 4096 would fail
  on a 16/64 KiB-page kernel). Negative control: doubling the value the assertion sees fails
  with the measured page size in the message.
- **`verify.sh`'s offline note was printed before the offline check ran.** `deny_check` and
  `audit_with_fallback` both announced "offline: re-checked ... against the cached advisory
  database" *before* the retry, so a run whose retry then failed printed a claim of a verdict
  next to the evidence that none existed. Measured: holding `$CARGO_HOME/advisory-dbs/db.lock`
  for 75 s made `--deep` print exactly that pair and exit 1. Both now print the note only
  when the offline attempt returned 0, `deny_check` retries once after a lock collision, and
  a lock that stays held is reported as "could not read the advisory database ... so no
  advisory verdict exists for that graph" rather than as a cargo-deny failure. A unit test
  with a stubbed `cargo` drives all three outcomes (lock held, offline succeeds, real
  advisory) and asserts the note's presence and absence.
- **`verify.sh`'s deny and Miri stages ran without `--locked`.** CI passes it in both places
  (`ci.yml:1027-1029`, `deep.yml:424-426`, and all six `miri test` invocations in `deep.yml`). Measured on a copy of the
  tree with `cfg-if` pinned to an older version: `cargo deny check` without `--locked` rewrote
  `Cargo.lock`, exited 0 and printed "advisories ok, bans ok, licenses ok, sources ok" — a
  verdict about a graph the repository does not contain, with the evidence CI's `--locked`
  would have flagged destroyed in the process. With `--locked` it refuses
  (`cannot update the lock file ... because --locked was passed`) and leaves the lock alone.
  The same measurement on `cargo +nightly miri test`: the unlocked form rewrote the lock and
  exited 0, the locked form refused with rc 101. Both stages now pass `--locked`.
- **`tools/ctgrind.sh`'s suppression validator accepted valgrind's `...` wildcard.** Its
  comment claimed the general rule rejected a bare `...`; the block-name alternative in that
  rule was `[A-Za-z0-9_.-]+`, which matches three dots. Measured by appending `...` to the real
  `tests/ctgrind.supp`: the validator printed "1 entry/entries, all naming accept_or_reject"
  and went on to build — and put *before* the `fun:` line, the widening direction, it printed
  2 and also went on. A bare `...` is rejected by name now, `tools/gate_selftest.sh` pins both
  placements, and the real file plus a renamed block name are still accepted (so the rule is
  not over-broad).
- **The stray-Kani-harness gate and the harness parser used different grammars.**
  `tools/check_kani_cfg.sh` scanned with `grep '#\[kani::proof\]'`, which missed the legal
  spaced spelling `# [ kani :: proof ]` (so a stray written that way was invisible to the gate
  that exists to find strays *and* to the parser, which reads only `src/proofs.rs`) and
  matched the attribute inside a comment (so a comment made the gate fail on a file with no
  harness). The scan moved into `tools/kani_shards.py --stray`, sharing that file's regex and
  its comment/string blanking. Three controls: a real stray and a spaced spelling are reported
  as `path:line`, a comment spelling it is not.
- **`tools/tsan.sh`'s "run `rustup toolchain install nightly`" message executed rustup.** The
  sentence was a double-quoted string split across two `echo`s, so the backticks were command
  substitution: measured with a stub `rustup` first on `PATH`, the message ran it with the
  arguments `toolchain` and `install nightly` and printed its output instead of the
  instruction. Single-quoted now.
- **Two tools crashed with rc 1 on a shape they document as "could not run" (3).**
  `tools/mutation_evidence.py` reached `scenario["Mutant"]["name"]` on a non-object and raised
  `TypeError`; `tools/fi_instruction_verdict.py` checked that `configs` is an object but not
  that each value is, so an integer config raised `AttributeError`. Both report exit 3 with the
  offending shape named, which is what `verify.sh`'s `run_tool` maps to a skip rather than to
  "FAILED: <tool>". Measured on crafted reports.
- **`tools/bench_summarise.py` reported a designed campaign as if it were a measured one.** Its
  headline printed `len(CONFIGS)*3*len(GROUPS)*len(SIZES)` — a constant 189 — regardless of
  what the run files contained, and the tables below take a median of whichever passes are
  present, so a campaign missing a pass, half its sizes, or with three header-only pass files
  still printed "(median of 3 passes)" over real numbers. Measured on synthetic run
  directories: all three truncations now print "parsed from the run files: N distinct cells,
  M cell-readings (K if every cell had all 3x3)" and an `INCOMPLETE <config>` line; a complete
  campaign prints no such line.
- **Four wrong claims about the witness module, one of them impossible.** `src/lib.rs`'s header
  (item 3 of the tolerated secret-dependent branches) and `SECURITY.md` both named "the
  `witness` module's `Choice`/`Result` handling": `src/witness.rs` contains no `Choice`, no
  `subtle` and no `Result` at all — it computes a tag and returns it, and `src/lib.rs` compares
  it — and `tests/ultra.rs::the_witness_shares_only_the_specification_with_the_crate` exists to
  keep `subtle` out of that file. `README.md`'s "the primitives both call (`subtle`,
  `core::ptr::read_volatile`)" is wrong for the same reason. `tests/security.rs` said
  `src/witness.rs` has no wipe calls (it has 42, pinned by
  `witness_wipe_sites_are_pinned`) and that `src/proofs.rs` has two `zeroize_*` harnesses (it
  has three, now named). `src/witness.rs`'s own `wipe` doc had a correction spliced into the
  middle of the sentence it corrected; rewritten.

- **`tests/locked.rs`'s skip count was wrong in the direction that matters.** Its
  `lock_or_skip` doc said "six tests reach a return through this function or the identical
  branch in `unlocking_restores_core_dump_inclusion`" -- there are six call sites of
  `lock_or_skip`, plus three tests with their own `!SUPPORTED`/refusal branches, nine in
  total. Corrected, with the three named.

### Second hostile pass on the guards (after `d55a7d8`)

No wire-format bytes changed and the AEAD behaviour is identical. Five more ways of
satisfying the verification device without the property holding, each reproduced before it was
closed and each closed with its negative control.

- **A `use` alias made a plain store read as volatile.** `use core::ptr::write as
  write_volatile;` leaves the callee's *name* `write_volatile`, so the store scan counted an
  ordinary `write` as a volatile store, the non-volatile spelling list did not match a name it
  never sees, and the "at least one volatile store" check was satisfied by the same alias:
  measured, `tests/security.rs` stayed 37/37 green with every store in `zeroize_raw` elidable.
  The scan now records each call's **full path** and requires exactly
  `core::ptr::write_volatile` (the inherent method form `p.write_volatile(0)` has no path and
  cannot be shadowed, so it stays legal), and a second rule reports any `use` that binds the
  name to something else, wherever it is written -- reported separately so the failure names
  the import.
- **The `compiler_fence` had no guard.** `write_volatile` does not order ordinary accesses
  across the wipe, so the trailing `compiler_fence(SeqCst)` is the half that stops the
  compiler sinking a copy of the key into a slot the wipe does not cover. Deleting
  `zeroize_raw`'s fence left the suite green, because the bytes are still zero and the stores
  are still volatile. The rule is per store site: a primitive with volatile stores of its own
  must call `compiler_fence`, and one without must call a primitive that does (`zeroize_slice`
  and `zeroize_array` delegate), so it cannot be satisfied by copying a fence into a function
  that needs none.
- **A multi-line `cfg` walked past the per-site table.** `#[cfg(feature = "pure"\n)]` above
  `derive_material`'s `zeroize_array(&mut subkey);` was invisible to the line-based attribute
  walk -- its last line is `)]` and its first begins `#[cfg(feature = "pure"` -- so the wipe
  table never fired; the single-line spelling of the same predicate is caught, so the newline
  was the entire difference. The walk now also reads a balanced `#[…]` group that ends exactly
  where the statement's text begins, so an attribute spread over any number of lines is seen;
  `raw_cfg_predicate_at` reads the predicate from the rest of the file rather than from one
  line (the multi-line spelling used to panic with "unbalanced `cfg(`"). Both the
  single-predicate-per-line and the `all(…
)` shapes are negative controls.
- **A macro body hid a comparison from the equality guard.** `macro_rules! m { ($a:expr,
  $b:expr) => { $a == $b } }` in `Key::eq`, beside a discarded `ct_eq` for the counter, left
  the guard green while the comparison it exists to prevent was the one executed -- the same
  token-stream blind spot the `Choice` guard was just given a fix for; this guard had not
  followed. It now reports any macro body carrying `==`/`!=` or `ct_eq`, and it requires the
  `ct_eq` comparison to be the body's *result*, so a discarded call beside a real `==` fails
  too.
- **Plain stores had spellings the list did not know.** `*(ptr as *mut usize) = 0;` is not a
  call, so the store list missed it; the pinned count caught it, but the message named nothing
  the reader could act on. Assignments inside a wipe primitive are now reported as
  non-volatile stores by name, and the per-primitive volatile counts are pinned (`zeroize_raw`
  must have three) rather than merely required to be positive -- the earlier `> 0` accepted a
  rewrite of the wide loop's store, which is the bulk of the wipe, while the leading and
  trailing loops' stores kept the check green.

The same pass found nothing else: `tools/kani_shards.py`'s committed-harness cross-check, the
call-count backstop (`full_wipe_calls`, which caught a deleted delegating call 81 -> 80), the
`choice` guard's macro rule, and the statement-position rule all held under the shapes tried.

### Whole-tree re-audit (after `127d789`)

No wire-format bytes changed and the AEAD behaviour is identical; every change is to the
verification device, the tools, or documentation. Four of the findings are guards that could
be satisfied while the property they protect was broken — each was measured that way before
being closed.

- **A documented wipe could be deadened by moving it into an expression.** A syn walk over the
  non-test source now requires every counted wipe call to be a statement (or a statement of an
  `if`/`match`/`loop`/`unsafe` block). Measured: replacing `derive_material`'s
  `crate::zeroize_array(&mut subkey);` with
  `let dead = core::hint::black_box(false); let _ = dead && { crate::zeroize_array(&mut subkey); true };`
  — and with a plain `false`, and with `||`, a closure, a call argument or a `?`-propagated
  value — left every other guard in `tests/security.rs` satisfied, the whole `cargo test
  --all-features` run green and `cargo clippy -D warnings` clean, while the wipe never ran. The
  texts those guards read (the counts, the `crate::` qualifier requirement, the
  enclosing-attribute scans, the constant-false block scan, the closure scan) do not move when
  a wipe becomes an operand. `the_statement_position_guard_sees_every_expression_operand_shape`
  drives the new rule with six hostile and seven clean synthetic shapes.
- **Constant-time equality had no guard.** `Plaintext`, `Key` and `locked::LockedKey` hand-write
  `PartialEq` so that `==` on decrypted bytes cannot fall back to the short-circuiting slice
  comparison — the docs say so explicitly — and nothing measured it. Measured: rewriting one body
  as `self.0.as_slice() == other` left `tests/` (security, decision_scope, variable_latency,
  plaintext_wipe) and `--lib` green, because `test_plaintext_eq_semantics` asserts the *answer*
  and no timing screen here can see a few nanoseconds.
  `every_hand_written_partial_eq_compares_in_constant_time` now requires each of the eleven
  hand-written impls to compare through `ct_eq` and never through `==`/`!=`. It also sees the two
  `LockedKey` impls, which no default build type-checks.
- **Volatility had no guard.** Every wipe is `write_volatile`, which is what keeps the optimizer
  from deleting a dead store. Measured: changing `zeroize_raw`'s leading-loop store to
  `core::ptr::write(ptr.add(i), 0)` left `tests/` and `--lib` green (Kani proves only that the
  bytes are zero afterwards, which a plain store also satisfies).
  `every_wipe_store_is_volatile` now scans the ten wipe primitives — including the aarch64 NEON
  wipe and the `witness` helpers, which no build on this host compiles — and rejects fifteen
  non-volatile store spellings.
- **`scrub_stack`'s entry-point count lived only in `tests/ultra.rs`**, which compiles only under
  `--features ultra`, although `scrub_stack` runs in every build. Measured: deleting
  `decrypt_in_place_detached`'s call left the default `cargo test` green. The count is now also
  asserted in `tests/security.rs`, which always compiles.
- **The guards' own bypasses closed.** A hostile review of the verification device itself found
  three ways to satisfy it while the property was broken. (i) `constant_cfg_value` decided a
  predicate by enumerating its atoms under a 16-atom bound, so a **17-atom** contradiction
  (`all(feature = "p0", ..., feature = "p16", not(feature = "p0"))`) placed on `decrypt`'s
  `check_lengths(...)?` left the blanket scan silent — measured green across the whole suite. The
  decision now runs a three-valued (Kleene) pass with a direct polarity-conflict rule *before* the
  enumeration, so a contradiction is decided at any length, and a predicate that is still undecided
  is reported rather than passed: "cannot decide" fails closed, which is what the bound always
  claimed. (ii) The statement rule now also reports a wipe that a *nested item* defines: deleting
  `derive_material`'s `crate::zeroize_array(&mut subkey);` and leaving
  `fn _never_called() { let mut subkey = [0u8; 32]; crate::zeroize_array(&mut subkey); }` in the same
  body kept every count in the file at the same number, measured green, while the derived subkey was
  never cleared. (iii) The `Choice` guard now reads `macro_rules!` token streams: a macro body is a
  token stream rather than an expression tree, and a macro expanding to
  `u8::conditional_select(a, b, c)` with its `use subtle::ConditionallySelectable as _;` inside the
  same body was measured invisible to all three AST rules and to the pinned `from` count. The same
  review's `include!`/`#[path]` evasions are already rejected by `tests/counter_range.rs`, which
  reports both by name, so no second guard was added for them.
- **The six other `strip_comments` copies are pinned.** Five of them had silently lost the
  newline-preserving arm, so every scan's failure message named a source line ~14 lines early
  (measured: a call at `src/lib.rs:3253` reported as `3239`).
  `the_strip_comments_copies_are_one_implementation_or_a_declared_variant` compares the copies as
  normalised text and requires the arm in all of them.
- **Coverage floor kept green with margin.** `Plaintext`'s `Drop` wipes the bytes past `len` as
  well as the bytes in use, a defensive branch no test reached (17 uncovered lines, because the
  only constructor builds `len == cap`). `test_plaintext_drop_wipes_a_spare_capacity_tail`
  executes it over a `Vec` with real spare capacity, writing a sentinel into the tail first; under
  Miri the same test validates the deliberately unaligned raw wipe. Local line coverage over
  `src/lib.rs`/`src/witness.rs` went from 95.14% to 95.67% on the Deep command
  (`cargo llvm-cov --all-features --release --fail-under-lines 95 -- --skip timing`).
- **Tools.** `--locked` was added to fifteen `cargo` invocations across seven tools
  (`cache_profile.sh`, `ctgrind.sh`, `fi_check.sh`, `fi_instruction.sh`, `mutation_check.sh`,
  `stack_residue.sh`, `tsan.sh`, plus the three already in `broad_differential.py`/`bench_3pass.sh`),
  and the two sites where it is deliberately absent now say why (`check_kani_cfg.sh` injects a
  `kani` path dependency into a copy of the manifest, `sync_blake3_upstream.sh` exists to rewrite
  the lock). `tools/kani_shards.py`'s comment stripper is now string- and char-literal aware, and
  the committed-harness cross-check is a hard error (exit 3) when the count cannot be read, rather
  than a silent skip (`--no-committed-check` is the explicit opt-out the sandbox parser controls
  use). `tools/gen_test_vectors.py`, `fi_instruction_verdict.py`, `bench_summarise.py`,
  `sync_blake3_upstream.sh` and `build.sh` now report malformed input as "could not run" (exit 3)
  or bad usage (exit 2) instead of a traceback or a silently ignored argument.
- **CI.** `retry-runner-shutdown.yml` admitted only `failure` at the job level while its
  classifier was written for `cancelled`; the job gate now also admits `timed_out`/`cancelled`,
  and `timed_out` jobs are classified too (a `timeout-minutes` hit previously entered no
  classifier at all, so a re-run could green it by repetition) with the cancelled/timed-out
  infrastructure jobs routed through the all-jobs re-run. `cargo deny check` runs with `--locked`
  in all three graphs. The `no-std` job now also *builds* `thumbv7em-none-eabihf` with default
  features and with `--features pure` (it only checked `--no-default-features` before), and the
  test matrix gained `--no-default-features --features pure` and `--features locked`, both also
  compiled by `verify.sh`.
- **The two new CI matrix legs failed on their first run — which is what they were for.**
  `test (release, no default features with pure)` and `... with locked` reported
  `cargo metadata --locked --offline` failing to download `crunchy v0.2.4`: the wiring check in
  `tests/blake3_fork_equivalence.rs` asked for the **whole** resolved graph, so it needed every
  crate in the lock -- including the bench-only `criterion` -> `half` -> `crunchy` tree -- to be
  present in the local registry cache, and a fresh matrix leg starts with a cold one. The check
  now runs `cargo metadata --locked --offline --no-deps`, which reads this workspace's own
  manifest and nothing else; the fork is excluded from the workspace, so the two `blake3`
  *dependency* objects it matches are necessarily this crate's own edges, and the assertion now
  requires exactly two path-sourced edges rather than merely that no edge is registry-sourced.
  Measured: both legs green (all nine feature combinations locally), and removing a `path` key
  still fails -- cargo itself refuses a manifest whose two `blake3` edges disagree on their
  source path.
- **Two tools that were failing for the wrong reason, both found by the re-run.** `--locked` was
  added to `tools/stack_residue.sh`'s `cargo run` in this round, but that tool builds a throwaway
  project whose `Cargo.toml` it has just written, so there is no lock file to check against and
  cargo refused to create one: every run became exit 3 ("could not run"), and `verify.sh --tools`
  then failed the stage it had been asked to perform. The flag is removed there, with the reason
  recorded. `tools/cache_profile.sh`'s counts mode compared cachegrind counters between two runs
  whose stack layout was left to ASLR; glibc's loader reads one byte past the initial stack's
  string terminator when the layout puts the terminator against the `AT_RANDOM` block and indexes
  a 256-byte class table with that random byte, which showed up as a `D1mr`/`DLmr` difference
  (3019 vs 3004) and failed the tool on unchanged source. Counts mode now runs under
  `setarch --addr-no-randomize` like the trace mode already did, and answers exit 3 when the host
  cannot pin the layout. Its self-test runs the planted-leak copy with the layout left free, so
  the verdict it requires is the planted table's and not the loader's.
- **A test that could not fail.** `tests/locked.rs` compared the `/proc/self/fd` count before and
  after with `assert_eq!`, which flakes (~1 run in 21) because four tests in the same file open
  descriptors concurrently; it now samples until two consecutive readings agree and compares the
  window's minimum, which still fails on a real leak.
- **Docs corrected.** Stale line references: the two `Choice::from(1)` sites (`src/lib.rs:3600` in
  `decrypt`, `:3884` in `decrypt_in_place_detached`), the keyed-seam `zeroize` sites
  (`2269-2270`, `2881-2882`), the planted `scrub_stack` line, `deep.yml`'s deny step, the four
  `cpufeatures::new!` sites, the AVX2 detection range; README's fork counts (46 default-feature
  tests, 47 with `zeroize`) and its "seven third-party reports"; SECURITY.md's name for the third
  tolerated secret-dependent branch (the `witness` module's `Choice`/`Result` handling, not a
  "fold"); `proofs.rs`'s leftover "80-byte" figures; the crate header's Kani sentence, now scoped
  to per-instantiation coverage; and SECURITY-ANALYSIS's "three implementation defects" list, now
  the four `lib.rs` records (three of them in `locked`). `blake3/PATCHES.md` attributes the C
  harness's `malloc` calls to `c/main.c` rather than to `test.py`.
- **Benchmarks.** `benches/compare.rs`'s three in-place arms now use `iter_batched` with a fresh
  plaintext per iteration; they previously encrypted the previous iteration's ciphertext from the
  second iteration on, so the timed input was not the one the round-trip check validates.
  `examples/blake3_guard_probe.rs` documents that its verdict is the process surviving (a missing
  zero-block guard faults and kills it) and lists the widths it actually calls (2/3/4/8).

### AUDIT-REPORT-4 follow-up (full re-scan after `5bec10a`)

No wire-format bytes changed and the AEAD behaviour is identical; the production changes are
hygiene hardening and doc corrections.

- **Source-shape test gaps closed (the largest part).** The decision-scope guards now reject
  a method write between the volatile re-reads and the comparison, a shadow binding in
  `second_gate_comparison`, a rebinding of `agree2` inside `encrypt`, a rebinding of either
  gate parameter, an early exit in `ct_eq_independent`, and a `decision0` arm that returns
  instead of rejecting. `tests/locked.rs` requires the `LockedKey` scrubs at brace depth 1,
  the DODUMP restore to be the *single* statement in its guard, and `LockedKey::drop` to wipe
  before unlocking. `tests/ultra.rs` binds the witness wipes and scrub counts to their entry
  points, rejects a constant-false wrapper, and rejects `recomputed_tag` method writes and
  `use super`/`use ::` escapes. `tests/security.rs`'s cfg scanners now see `# [cfg(…)]`
  whitespace, trailing commas, empty cfg arguments and `r#test`; enclosing-block and
  constant-false wrappers are rejected; the wipe and allocation tables are size-pinned and
  their markers are driven from the table; intact-SIMD-state and primitive wipe counts were
  added.
- **Kani proof gaps.** `zeroize_array` is now proved over the production array types
  (`[u8; 12]`, `[u8; 32]`, `[u8; 44]`, `[u8; 65]`, `[u32; 16]`) and `zeroize_slice` over
  lengths 0..=25 (multi-chunk and tail; the bound is 25 rather than a larger value because
  CBMC ran out of memory at 79 on the CI-sized runner, and 25 still crosses two `usize`
  chunk boundaries); the concrete tag harnesses and the tag KAT use a
  **non-uniform** 24-byte nonce, so a regression that used one nonce byte for all 24 fails
  them. Stale comments claiming a `nz != 0`/tag-byte comparison were removed.
- **Hygiene hardening.** `zeroize_array` is bounded by a private `ZeroizePlain` trait
  (integer arrays only), so a future call with a padded or niche type fails to compile
  instead of invoking UB; `chacha20_state_words` writes through a caller slice instead of
  returning `[u32; 16]` by value; `stack_requirement_bytes()` is computed from `SCRUB_LEN`
  plus a named ordinary-frame budget rather than a repeated literal.
- **Docs corrected.** The 32-byte tag boundary (`at least 32 bytes`, and the pure tag route
  ties the subkey route there), the second-key success probability (existence `≈0.63` vs the
  one-output game `≈0.368`), the `decrypt` peak-memory formula (`3·M+A+48`, `4·M+A+48` under
  `ultra`), `decrypt_bounded`'s allocation-bound wording, `&*pt` (a borrow, not a heap
  allocation), `MAX_MSG_SIZE`'s test reference, missing `# Errors` sections, and the
  `Page::drop` rationale.
- **Coverage floor kept green.** Deep checks enforce a 95% line floor over
  `src/lib.rs`/`src/witness.rs`. The audit's added production lines plus the public-API
  display/borrow spellings left it at 94.84% (below the floor), so
  `public_api_display_and_borrows` now exercises `Error`'s four `Display` messages and
  `Plaintext`/`Key`'s `AsRef`/`PartialEq` spellings, restoring 95.35%.
- **Tools/CI.** `tools/stack_residue.sh` exits 4 when its own positive control does not fire
  (measurement void) and `verify.sh`/CI treat that as a hard failure rather than an advisory;
  the C Makefile sets `-fno-sanitize-recover=all` with `UBSAN_OPTIONS=halt_on_error=1` and
  forces a rebuild so a UBSan diagnostic fails the step; `build.sh debug` no longer passes a
  non-existent `--debug`; `verify.sh` passes `-max_len=8192` to both fuzz runs and audits the
  fuzz lock in its deny stage; several `grep | head` pipelines were made SIGPIPE-safe;
  `build.rs` reads its manifest directory at run time and checks the vendored tree by
  existence (a comment or a reformatted `path = "blake3"` can no longer satisfy it, and a
  stale build-script binary from `cargo package` can no longer misfire); `deny.toml`'s
  duplicate-version note was corrected; the fuzz target's split-selector comment no longer
  implies the >65535 region is reachable; `criterion`/`proptest` dev-dependencies drop their
  unused default/short features (the lock loses `rayon`, `plotters`, `bit-set` and friends).

### AUDIT-REPORT-5 follow-up (lands after `d1d261d`)

No wire-format bytes changed and the AEAD behaviour is identical. This round is about the
*recognition power of the verification device*: the audit's five findings were all in guards
or their documentation, not in the construction.

- **Wipe guards judge reachability, not spelling (high).** The constant-false /
  closure guards in `tests/security.rs` recognised only `black_box(false)`, `if false` and
  `while false` literally, so five equivalent forms kept the entire six-configuration matrix,
  `cargo fmt --check` and `cargo clippy -D warnings` green while the wipe never ran:
  `if 1u8 == 2u8 { … }`, `match 0u8 { 1 => { … }, _ => {} }`, `for _ in 0..0u8 { … }`,
  `let _dead = || { … };`, and the same closure under `black_box`. `constant_false_enclosing_block`
  now decides from the enclosing block's *head* — a constant condition evaluated by
  `constant_condition_value` (literals, `!`, `cfg!(…)`, `==`/`!=` between literals), a
  literal `match` scrutinee, an empty `for` range, or a head ending in `|` (a closure body) —
  and `top_level_count` no longer counts statements inside a closure body, which is one
  brace deep and used to read as a top-level statement. `primitive_wipe_sites_have_a_witness`
  and `simd_kernels_wipe_their_key_state` route through the same scan, and every entry-point
  and site body is also scanned for the wipe primitives its table does not name (which is
  what covers `crate::scrub_stack()`). Each of the five shapes was re-injected as a negative
  control and is now caught; `tools/mutation_check.sh` gained a `wipes` row that injects the
  closure form and requires `--test security` to catch it.
- **The void-measurement status reaches its callers (medium).** `tools/stack_residue.sh`
  grew `exit 4` after an earlier round, but its own wrapper allowed only 0 and 1 through and
  rewrote 4 to 3, so `verify.sh` and `ci.yml`'s `4)` branches were dead code and a blind probe
  was reported as "could not run" (a skipped stage) rather than "the measurement is void".
  The wrapper now whitelists `0|1|4`, and `tools/gate_selftest.sh` check 5b drives it with a
  stub `cargo run` that exits 4 and fails if the status comes back as anything but 4.
- **`build.rs` checks the dependency edge, not only the directory (low).** Existence of
  `blake3/Cargo.toml` does not cover a manifest that drops `path = "blake3"` while leaving
  the tree in place: measured, `cargo build --offline` then linked crates.io BLAKE3 1.8.7 and
  only `blake3_fork_equivalence` noticed. `build.rs` now parses `[dependencies]` /
  `[dev-dependencies]` and requires `path = "blake3"` on every `blake3` entry (structurally,
  so a comment cannot satisfy it), and
  `tests/blake3_fork_equivalence::the_vendored_fork_is_wired_in_by_path` asserts the same
  property (plus `publish = false` on the fork) with the missing-`path` mutation as its
  negative control.
- **Doc numbers corrected.** Three places said the `zeroize_slice` proof covers lengths
  `0..=79`; the harness is `kani::any::<u8>() % 26`, i.e. `0..=25` (CBMC ran out of memory at
  79 on the CI-sized runner). `src/proofs.rs` and `CHANGELOG.md` now say `0..=25` and keep
  the reason. The `unwind(40)` bound is documented against that length (≤3 chunk stores plus
  a tail), including that a future raise of the length bound fails the unwinding assertions
  rather than silently truncating the proof.
- **`Output::root_hash` keeps output-block counter 0**, not the node's chunk counter: both
  the upstream reference implementation and the C library drive the root compression from an
  output-block counter starting at `seek / 64`, so passing `self.counter` (a local change an
  earlier round made) returned a value no implementation agrees with for the deprecated
  `guts::ChunkState::new(k).finalize(true)` at `k != 0`.
  `blake3/src/test.rs::test_root_hash_ignores_the_chunk_counter` pins
  `ChunkState::new(k).finalize(true) == hash(input)` for `k ∈ {0,1,2,7,2^32,u64::MAX}`. The
  fork's own suite is therefore 46 default-feature tests + 13 doctests (47 + 13 with
  `zeroize`), two more than the 44/45 quoted in the earlier entries below.

### AUDIT-REPORT-6 follow-up (after `a45c0d3`)

No wire-format bytes changed. This round's findings were mostly *my own*: the previous
commit's changes to the verification device introduced two immediate failures and left two
of the new guards spoofable.

- **`verify.sh` ran at all again.** Two defects shipped together, neither visible to CI
  (which does not run these stages): `run_tool` was called from the TSAN stage while its
  definition sat in the later tools block, so `--tsan` -- and `--deep`/`--all`, which set
  `RUN_TSAN=1` -- died with `run_tool: command not found` (127) before any later stage ran;
  and the Kani harness count used `"$PYTHON"`, a variable the script never assigned, so
  `--kani-only`/`--deep`/`--all` aborted on `unbound variable` (1) before the count guard it
  was added for. `run_tool` is now defined with the other helpers and `PYTHON` is assigned.
  `tools/gate_selftest.sh` gained a static check (shell functions must be defined before
  their first call; every ALL-CAPS variable the script expands must be assigned, defaulted or
  on an environment allowlist) plus an end-to-end one (with a stub toolchain, `--tsan` and
  `--kani-only` must reach their own logic rather than a shell error). Both were verified by
  reintroducing each defect.
- **The brace-less closure is deadening too.** `let _dead = || crate::zeroize_array(&mut
  enc_key);` has no `{` for the block-head scan to find and still sits at brace depth 1, so
  `encrypt`'s wipe counted as a live top-level statement while never running (measured: the
  whole suite green). `brace_less_closure_head` judges the statement head instead, and
  `top_level_count` no longer counts it.
- **`recomputed_tag` is pinned to its own wipe.** The shape check allowed any occurrence
  followed by `)`, which every call whose last argument is `&mut recomputed_tag` satisfies;
  `(|src, dst| { *dst = *src; })(&computed_tag, &mut recomputed_tag);` degraded `ultra`'s
  second gate to a self-comparison with `ultra` 8/8 and `lib` 74/74 green. The wipe is now
  matched as `crate::zeroize_array(&mut recomputed_tag)`.
- **The manifest checks strip comments.** `build.rs` skipped only whole-line comments, so a
  trailing `# path = "blake3"` satisfied the dependency-edge check while `cargo build` linked
  crates.io BLAKE3 (and the test that was added as its negative control shared the flaw).
  Both strip `#`-to-end-of-line outside string literals now, and the test's *primary* oracle
  is `cargo metadata` -- the resolver itself, which no comment can fool -- asserting that
  `blake3`'s `source` is null. `publish = false` is likewise matched as a key rather than as
  a substring (a commented-out `# publish = false` used to satisfy it).
- **Docs.** The `lock_range` caveat paragraph was duplicated (removed), and the ignored
  `MADV_DODUMP` return value is now stated where the choice is made: a failed restore leaves
  the range non-dumpable for the process's lifetime, which is the fail-safe direction, rather
  than being left to inference.

### Round-7 line-by-line re-scan (same working tree)

No wire-format bytes changed. Findings from a second line-by-line pass over `src/`,
`tests/`, `tools/`, the workflows and the docs; the ones that mattered were in the
verification device again.

- **The wipe guards now judge reachability, not spelling** (see the entry above): constant
  conditions are evaluated (`&&`/`||` with a forcing operand, `==`/`!=`, the ordering
  operators, `!`, `cfg!(…)`), a literal `match` scrutinee, an empty `for` range, a closure
  body and a constant-selected `else` branch are all rejected, and a comparison operand the
  scanner blanked (a char literal) is rejected rather than assumed live. Ten injected
  deadening shapes were confirmed caught, and a legitimate non-constant condition was
  confirmed *not* rejected, before and after each change.
- **`ultra`'s independent recomputation is pinned structurally.** The guard against
  rewriting `recomputed_tag` was a blocklist of method names; `recomputed_tag[..]
  .copy_from_slice(&computed_tag);` walked past it and made the second gate compare the
  stored tag with itself. Every use of the identifier must now be the `derive_tag` binding,
  a `.ct_eq(` read or the wipe's argument.
- **No local `ct_eq` may shadow the constant-time comparison.** A trait or inherent impl
  providing `fn ct_eq(…)` for `[u8; TAG_LEN]` would make `ultra`'s witness agreement a
  constant while every text pin stayed true; the crate's own sources must contain no
  `fn ct_eq(`, no `impl ConstantTimeEq`.
- **`locked`'s per-mapping check can no longer degrade silently.** The probe that decides
  whether `/proc/self/smaps` is informative could fail to lock its own page under a tight
  `RLIMIT_MEMLOCK`, which was read as "this channel says nothing" and fell back to the
  process-wide `VmLck` delta -- satisfied by a lock on a decoy buffer. The probe is a
  tri-state and "could not probe" is now a loud failure, verified at `ulimit -l 4`.
- **`tests/timing.rs`'s presence guard is anchored to definitions.** It searched its own
  file for the screen names, which its own literal array satisfied, so deleting or renaming
  a screen left it green (`cargo test --test timing -- --list` in CI was the only other
  detector). It now requires a column-0 `fn <name>(` definition; renaming a screen fails it.
- **Kani: a harness outside `src/proofs.rs` is refused.** The count, the shard matrix and
  both gates read `proofs.rs` only, so a `#[kani::proof]` elsewhere would never be planned;
  `tools/check_kani_cfg.sh` now rejects that shape (demonstrated on a scratch copy), and
  `verify.sh` reads its harness count from `tools/kani_shards.py --count` instead of a second
  line-anchored regex that rejected legal spellings.
- **Tooling.** `tools/stack_residue.sh` rejects more than one argument (it silently used
  only the first); `tools/{tsan.sh,check.sh}` use here-strings instead of `rustup | grep -q`,
  whose SIGPIPE under `pipefail` could fail a passing check; `tools/ref_impl.py` refuses to
  run under `python -O` (its self-checks are asserts, which `-O` strips); `gen_test_vectors.py`
  reports a missing `blake3` as exit 3 rather than a traceback; `bench_summarise.py` exits
  non-zero on empty input instead of raising; `build.sh` puts `~/.cargo/bin` on `PATH` like
  every other script; a dead no-op block left `tools/fi_instruction_verdict.py`.
- **Fuzzing.** The corpus is cached in CI (it is gitignored, so coverage never accumulated
  across runs), and every rejection assertion now requires `Error::AuthenticationFailed`
  rather than `is_err()`, so a wrong-variant-on-tag-failure regression is visible.
- **Docs.** The dependency count (`85`, was `107`), the test-binary count (`17` link, `15`
  run), the witness's current decryption cost (`11.0x`/`12.4x`, matching `performance.md`,
  not the older `6.3x`/`9.2x`), the `lock_range` rollback's DODUMP caveat, `Plaintext::drop`'s
  `try_reserve_exact` wording, the `zeroize_slice` chunk-store bound and the array-type list
  in `src/proofs.rs`, the `variable_latency.rs` vs `every_source_file_is_accounted_for`
  attribution, and the Cargo.toml note about `blake3::platform` (the library does not call it;
  `examples/blake3_guard_probe.rs` deliberately does).

### Round-8 re-scan: the attribute a per-line guard could not see, and an assembled `xof_many` that wrote for zero blocks

No wire-format bytes changed. A line-by-line pass over the vendored C and assembly, the
`locked` module's raw syscalls and the test guards, plus a re-check of every dependency
advisory in all three lockfiles.

- **`tests/timing.rs`'s presence guard now reads the whole attribute.** Anchoring it to the
  `fn` definition (the round above) still left the *attribute check* per line: a screen
  wrapped in `#[cfg_attr(all(),\n\n    ignore)]` has no line that both starts with `#[` and
  mentions `ignore`, so the guard stayed green while libtest skipped the screen it names.
  The attributes directly above a definition are now gathered by walking back over balanced
  `#[ … ]` groups, whitespace-stripped, and required to be exactly `#[test]`. Reproduced by
  inserting that multi-line attribute (the guard failed) and re-run on the clean file (it
  passed).
- **The six stale copies of `find_cfg_test_attribute` were replaced by the robust one.**
  `tests/locked.rs`, `counter_range.rs`, `decision_scope.rs`, `construction_inventory.rs`,
  `variable_latency.rs` and `ultra.rs` each carried a byte-identical, *older* copy that missed
  the whitespace and `r#` cases `tests/security.rs` already handled, so a decoy attribute could
  satisfy the local copy while the real one was ignored; the robust text replaced all six (a
  `#[cfg(test,)]` decoy next to a `MADV_DODUMP` edit was confirmed caught by the fixed `locked`
  copy). The description here first said the copies "call the robust scanner", which was wrong
  — they were seven byte-identical copies with no shared function, i.e. the same drift that
  created the six stale ones. A dependency report measured the seven files and said so; the
  function now lives once, in `tests/common/mod.rs`, and all seven targets call it.
- **The vendored AVX-512 `xof_many` wrote a full block for a zero-block request.**
  `c/blake3_avx512_x86-64_unix.S`'s single-block tail is reached for `num_outputs == 0` as
  well as `1` (`cmp r10,0x1; ja 2f` falls through for both), so a caller passing an empty
  output slice got 64 bytes written through its zero-length pointer. `Platform::xof_many`
  returns early on an empty slice and the C dispatcher returns early on `outblocks == 0`, but
  the crate-internal `avx512::xof_many` wrapper is `pub` and forwards `out.len() / BLOCK_LEN`
  unchanged, so the hazard was one direct call away. Upstream added the guard (`jb 4f` plus a
  `4:` label) after 1.8.7 and it is adopted verbatim;
  `src/ffi_avx512.rs::test_xof_many_zero_blocks_writes_nothing` pins it — with the two
  instructions removed the canary buffer comes back as 64 bytes of keystream, with them it is
  untouched. See `blake3/PATCHES.md` (C library D-10).
- **The `/proc` reads under `locked` no longer retry forever.** `page_size` and
  `locked_bytes` retried `read(2)` on `EINTR` without a bound, which is a livelock under a
  signal storm; both retry at most 16 times and then report "unknown" (`None`), the answer
  their callers already treat as "use the fallback" (`src/lib.rs:1705`, `:1806`). The bound
  is written as a term of the read loop's exit test (`if n != -4 || tries >=
  MAX_EINTR_RETRIES { break n; }`), so no line of it is unreachable and the coverage floor
  is unaffected (see the coverage entry below for the shape that did trip it). The
  control-flow inventory moves one `loop` and no `if` (`51/14/25/3/9`), re-audited as a
  syscall-progress test.
- **The C library's `storeu` declarations match the widths they write.** `c/blake3_avx512.c`'s
  `storeu_256`/`storeu_512` declare `uint8_t dest[16]` and store 32 and 64 bytes. That is
  inherited from upstream and is documentation only (an array parameter decays to a pointer),
  but the fork had already typed the AVX2 `storeu` as 32 bytes, so the AVX-512 pair now
  matches. `blake3/PATCHES.md`'s D-03 row also claimed the SSE2/SSE4.1 files only *load*
  their narrow arguments with `movzx`; they in fact carry the same two-instruction 2-wide-tail
  fix as the AVX-512 file, and the row now names the sites.
- **Dependencies: every advisory re-checked against actual usage.** `cargo audit` and
  `cargo deny check` are clean on all three graphs (root, `fuzz/`, vendored `blake3/`), and
  the open issues behind the security-relevant crates were read one by one: `subtle`'s 14
  open issues include one soundness report (#155, the invalid `Ordering` discriminant in
  `conditional_select`) and the crate never calls `conditional_select`, `ConditionallySelectable`
  or `CtOption` — only `ConstantTimeEq::ct_eq` on fixed 65-byte arrays and `Choice::from(1)`;
  RustCrypto's 27 open issues cover `zeroize`'s design proposals (#1269 volatile operations,
  #1046 redesign), its derive-macro ergonomics (#1271, #901), a `CString` test failure on i386
  (#774) and `cpufeatures` feature requests; `getrandom`'s 6 open issues are wasm/libc/tracking
  items that do not reach the `rng` path; and `cpufeatures`' #1510 (CPUID leaf 7 read without
  consulting leaf 0) is unreachable as a mis-detection because every feature this crate can
  select is gated on a leaf-1 bit or on `XCR0` (checked against the vendored 0.3.1 source:
  `__xgetbv!` requires `CPUID.1:ECX` bits 26|27 before `_xgetbv`, and `avx2` additionally
  requires leaf-1 ECX bit 28, which only exists on CPUs that have leaf 7). `generic-array`
  #170 affects 1.x only (the graph resolves 0.14.7), and GHSA-3rjw-m598-pq24 is patched in the
  `cmov 0.5.4` the `blake3/` lock resolves. `c/` was also diffed file by file against upstream
  `master`: the only deltas are the documented ones plus the fix above. The one upstream-only
  discrepancy found is `c/cmake/BLAKE3/ContinuousIntegration.cmake`'s appended
  `BLAKE3_TESTING_AMD64_ASM_SOURCES` against the consumed `BLAKE3_AMD64_ASM_SOURCES` — it is
  upstream's own, present in `master`, and harmless: the consumed variable is set globally by
  `c/CMakeLists.txt`, so the testing target still receives the asm sources. (BLAKE3's own
  tracker could not be read this round — the proxy answered GitHub's API with a rate-limit
  error and timed out on the issue pages — so the vendored-tree diff above is what stands in
  for it, and that comparison is the stronger one because it reads the code we actually ship.)
- **Tooling noise.** `tests/blake3_fork_equivalence.rs`'s `extend`s are all target-gated, so
  on any target that is not x86/x86_64 the `let mut platforms` binding is never mutated;
  `cargo check --target aarch64-unknown-linux-gnu` printed that `unused_mut` on every push.
  The allowance is now `cfg_attr`-scoped to exactly those targets.

- **Deep checks' coverage floor, restored after the round's own fix tripped it.** The
  bounded `EINTR` retry above was first written as a second `if` after the retry, which put
  seven lines nothing executes into `src/lib.rs`; Deep's release-gating `cargo llvm-cov
  --fail-under-lines 95` then measured 3107/3275 = 94.87% on the runner (the job that had
  passed at 3107/3268 = 95.07% before) and the workflow went red. Rewriting the bound as a
  term of the loop's exit test removes exactly those lines and covers the ones it keeps:
  locally the same command reports 3125/3268 = 95.62% (was 3121/3275 = 95.30%), and the
  runner's own 14-line deficit against a local run (the `deny_debugging`/`is_dumpable`
  prctl paths, which the hosted runner does not execute) puts it at ~95.20%. The floor is
  unchanged; the code that approached it was.

Verification: `verify.sh --tools` "all requested checks passed", re-run after the coverage
fix above; the mutation campaign "15 caught, 2 unviable"; the cache-profile self-test's
planted leak detected; fmt clean (including the blake3 manifest); clippy `-D warnings`
clean; `cargo deny check` "advisories ok, bans ok, licenses ok, sources ok" in `.`, `fuzz/`
and `blake3/`; stack_residue PASS; `cargo llvm-cov --all-features --release
--fail-under-lines 95 -- --skip timing` green at 95.62% locally; the fork's own suite 46/46
plus doctests with the new guard test; `make test` and `make test_asm` green in `blake3/c`
under ASan/UBSan; no `unused_mut` warning left in the cross-target stage.

### The dependency line-by-line report against `01348ab`: two uncovered graphs in `deep.yml`, and a guard on the one shipped-closure item

No wire-format bytes changed. The report audits the dependency graphs — all 120 `(crate, version)`
entries of the three lockfiles, read line by line or by a declared method — and its supply-chain
facts and coverage limits are honest. Four independent passes re-derived its findings from the
installed sources, reproduced the behavioural ones in offline scratch crates, and re-ran its
commands; the dispositions are in `AUDIT-RESPONSE.md` §6. Two items were actionable.

- **`deep.yml`'s `deny` and `audit` jobs covered only the root graph** (F-07/F-08/F-09). Those
  findings are exactly true at the audited commit: `cargo deny check` inside `blake3/` failed `bans`
  (the `reference_impl` path dev-dependency had no version) and inside `fuzz/` failed `bans` **and**
  `licenses` (the fuzz crate unlicensed; `libfuzzer-sys`'s `(MIT OR Apache-2.0) AND NCSA` not
  allowed). `ci.yml` and `verify.sh --deny` were fixed for this in `8ba999e`; **`deep.yml` was not**,
  and its run is the one the release job polls, so the two graphs' policy failures had nowhere left
  to surface. Both jobs now cover all three graphs (`deep.yml:422-426`), mirroring `ci.yml`; all
  three answer `advisories ok, bans ok, licenses ok, sources ok`.
- **`subtle` is the report's only item in the shipped closure, so its premise is now guarded**
  (F-03). `Choice`'s 0/1 invariant is a `debug_assert!`: in a release build `Choice::from(x)` accepts
  any `u8`, `conditional_select` then returns neither operand (measured
  `u8::conditional_select(1, 2, Choice::from(2)) == 3`), and upstream's open soundness issue is that
  path into `Ordering::conditional_select`, where the result is an invalid enum discriminant. This
  crate is correct — two `Choice::from` sites, both the literal `1`, every other `Choice` from
  `ct_eq` — but that is what a guard is for:
  `tests/security.rs::the_constant_time_selection_api_is_absent_and_choice_constants_are_literal`
  rejects any mention of `conditional_select`/`ConditionallySelectable`/`CtOption` in the crate's own
  non-test sources and pins every `Choice::from` argument to the literal `1`. Negative-controlled
  both ways (`Choice::from(u8::from(true))` fails with the arguments printed; a `#[cfg(any())]`-gated
  `use subtle::ConditionallySelectable as _;` fails naming the API).
- **Verified as non-issues, with the report's verdicts re-derived** (details and evidence in
  `AUDIT-RESPONSE.md` §6.2): F-01 `cipher 0.4.4`'s block-count defect (reproduced; the AEAD path
  goes through `check_remaining` and never the partial path), F-02 `cpufeatures 0.2.17`'s `"avx"`
  gate, F-05 `chacha20`'s unwiped `XChaChaCore::new` subkey, F-06 `generic-array`'s hex panic
  surface, F-10 `zerocopy`'s FIXME, F-12 `zeroize`'s padding, F-13 `arrayvec`'s spare capacity (its
  two printed statements resolve to one), F-14 `block-buffer`'s stale `Clone` SAFETY comment, and the
  two W7 anchors. All are dev-only, unused, or unreachable in the shipped closure.
- **Five statements of the report did not survive re-derivation** (`AUDIT-RESPONSE.md` §6.3):
  F-04's mechanism (an optional dependency creates an *implicit* feature of the same name, so
  `poly1305 0.8.0`'s `zeroize` `Drop` *can* be compiled — measured; the conclusion holds, and the
  correction sharpens it, because that `Drop` is the union-transmute construction upstream removed in
  0.9.1 and enabling the feature is the harmful direction); F-10's line number (`zerocopy/src/lib.rs`
  `:3645`/`:3651`, not `:461`); §5.5's "the only drift is three build-only crates" (true for the
  runtime closure, false for the locks — six dev-only crates also differ, and the root lock's `libc`
  arrives through the dev chain); F-12's sub-assertions (`Option`/`DefaultIsZeroes` write whole
  objects too, and 1.9.1 ships `optimization_barrier`; its open boundary — the fork's padding layout
  — is now closed: 4-7 trailing bytes on the four key-bearing types, no secret-holding field is
  padding, measured with `-Zprint-type-sizes`); and F-13's hedged pair of statements.
- **`cpufeatures` #1510 is settled** rather than left "undeterminable", with the argument written
  out after a later pass pointed out that the first version stated it as a conclusion: the union of
  features anything in the three graphs asks for is `sse2`/`sse4.1`/`avx2`/`avx512f`/`avx512vl`, and
  each is gated on a leaf-1 bit or on `XCR0` (`sse2`/`sse4.1` leaf 1 only; `avx2` the `ymm` `XCR0`
  gate behind `CPUID.1:ECX` bits 26|27 plus leaf-1 ECX bit 28; `avx512f`/`avx512vl` the `zmm`
  `XCR0` bits) — gates no CPU without leaf 7 can satisfy, since XSAVE and AVX both postdate it. The
  five features `cpufeatures` *could* mis-detect from an out-of-range leaf (`bmi1`, `bmi2`, `adx`,
  `sha`, `sgx`) are queried nowhere in the graphs. An unconditional `cpuid(7)` is architecturally
  defined, not UB, and this crate's own AVX2 detection (`src/lib.rs:4449-4503`) checks the maximum
  basic leaf itself.
- **No new fork.** Each candidate fails for a reason the `blake3/` fork's own history makes explicit:
  that fork exists because *shipped* code needed patches. `cipher` is benchmark-only and unreachable;
  `poly1305`/`chacha20` are dev-only (and for `poly1305`, enabling the feature is the harmful
  direction); `subtle` has no defect in this crate's use, and vendoring a constant-time primitive
  library to add a release-mode assertion would trade reviewed upstream code for ours on the axis
  where upstream review is worth most — the guard pins our side instead; and `cpufeatures`/`libc`/
  `constant_time_eq`/`zeroize` are proven unreachable or non-instantiable, so a fork would have
  nothing to fix.

Verification: `verify.sh --tools --deny` "all requested checks passed" (its deny stage prints
`advisories ok, bans ok, licenses ok, sources ok` three times, once per graph); the new guard passes
on the clean tree and fails under both injections; `cargo deny --offline check` green in `.`, `fuzz/`
and `blake3/`; `cargo audit --no-fetch` 0 advisories in all three locks; fmt and clippy
`-D warnings` clean; the three workflow files parse and their `deny`/`audit` steps name all three
graphs.

### The `7ce256e4` pass: the new `Choice` guard made structural, and seven copies made one

No wire-format bytes changed. That report audits the five commits from `01348abe` to
`7ce256e4`: no finding above "low", and all four of them in the previous round's own new
artifacts. Its re-verification of the round's fixes — the `deep.yml` three-graph supply-chain
work, the zero-block `xof_many` guard, the bounded `EINTR` retry — reproduces clean here, and
its three negative controls for the `Choice` guard matched the ones this round ran.

- **The `Choice` guard was text matching, and three spellings walked past it** (F-01). It
  counted the substring `Choice::from(` and sliced the argument out of the text, so
  `use subtle::Choice as C; C::from(2)`, `<subtle::Choice as From<u8>>::from(2)` and
  `Choice :: from(2)` each removed the site from the count while the assertion stayed green —
  the same class the `syn` closure guard closed for wipes, and the same fix. The guard now
  reads the AST: no identifier in the non-test sources may be `conditional_select`,
  `ConditionallySelectable` or `CtOption`; every call whose path, or whose qualified type,
  *names* `Choice` must take a literal `0`/`1`; and a `use … Choice as <other>` or
  `type X = …Choice…` is rejected, because that is how a call stops naming `Choice`. `syn`
  does not resolve names, so two residuals are documented rather than claimed closed (an alias
  of an alias, and a conversion whose type is inferred at the call). All three of the report's
  bypasses are caught now, re-measured, along with the two spellings the text version already
  caught. The five hostile shapes are also *inside* the suite now:
  `the_choice_guard_sees_every_spelling_measured_against_it` points the rules at synthetic
  sources (the clean shape must produce exactly one hit, each hostile one must be visible), so a
  refactor that loses sensitivity fails here instead of in the next report -- verified by
  deleting the alias rule and watching it go red.
- **The guard's failure message named a site that does not exist** (F-02): it called the
  second literal-`1` construction "the witness's `ultra`-off operand", but `src/witness.rs` has
  no `Choice::from` at all. Both are in `src/lib.rs` (`:3600`, `:3884`); the message now names
  them, and the count it pins is per file (2 and 0).
- **`tests/common/mod.rs` now exists** (F-03). This file's previous entry said the six copies
  "call the robust scanner"; they were seven byte-identical copies with no shared function —
  the drift that produced the six stale ones was still one edit away, and nothing enforced the
  copies staying identical. The function moved to `tests/common/mod.rs` (with the history of
  why it is shared) and the seven targets call `crate::common::find_cfg_test_attribute`.
- **`src/witness.rs` is scanned as non-test source in both guards** (Obs-04, over-strict): the
  macro guard and the `Choice` guard used `strip_comments` alone there, so a wipe or a
  `Choice` inside the witness's own `mod tests` would have been rejected, unlike the same
  shapes in `src/lib.rs`, which uses the test-module cut. Both now use `non_test_source_of`,
  the same cut; `src/proofs.rs` has no test module and stays whole.

Verification: `verify.sh --tools --deny` "all requested checks passed"; the `Choice` guard
passes on the clean tree and fails under all five injections (the report's three plus the two
the text version caught), and its self-control test fails when the alias rule is removed;
`tests/security.rs` is 29 tests; `tests/common/mod.rs` is used by all seven targets and each of
them passes with its own feature set (`locked` 13, `ultra` 8, the rest 3-28); fmt and clippy
`-D warnings` clean.

### The full-tree line-by-line pass (eight partitions, and a guard that a repeated atom could talk past)

No wire-format bytes changed. Eight partitions were read line by line — `src/lib.rs` (the
construction, then the subsystems and its in-file tests), `src/witness.rs` + `src/proofs.rs`,
`tests/`, `tools/` + `verify.sh` + the workflows, `examples/`/`benches/`/`fuzz/` + every document,
the vendored `blake3/` fork, and the dependency graphs — and every suspicion was reproduced offline
before it was acted on. The construction itself was re-read line by line and independently reimplemented
in Python from the crate's own documentation (primitives first checked against RFC 8439's block vector
and draft-irtf-cfrg-xchacha-03's HChaCha20 vector): that reimplementation reproduces all **49**
committed differential vectors and all **9** large-fixture digests, byte for byte.

- **The blanket constant-`cfg` guard could be talked past by a predicate naming an atom twice**
  (the pass's one high-severity finding, in the verification device). `all(feature = "ultra",
  not(feature = "ultra"))` is false under every assignment, but the guard's literal folding only
  understands constants, so it saw "unknown atom" and stayed silent: the auditor compiled
  `decrypt`'s `check_lengths(...)?` — the runtime input-length bound — out of every build with the
  whole default suite, `fmt` and `clippy -D warnings` green. A `cfg` predicate is a Boolean formula
  over its distinct atoms, so it is now decided **exactly** by evaluation under every assignment
  when it names at most twelve atoms (the crate's name one to three), with the literal folding kept
  as the fallback. Two supporting changes make that sound: the predicate is read from a
  **literal-intact** cut (`strip_comments` blanks every literal, which collapses
  `feature = "a"`/`feature = "b"` into one atom and would call `all(feature = "a", not(feature =
  "b"))` constant — the false positives that change produced on the real tree are what caught it),
  and the intact scan keeps only attributes the **blanked** cut also sees, so a `#[cfg(…)]` inside a
  string literal is still not an attribute. Negative controls: both planted constant predicates
  (including the reported one) now fail the guard, a real gate and the two multi-feature gates in
  `src/lib.rs` stay green, and the string-literal case stays green; the shapes are also asserted
  inside the suite by `the_constant_cfg_scan_fires_on_constant_predicates_and_only_those`, so a
  refactor that loses the sensitivity fails locally instead of in the next report.
- **`build.rs` refused legal manifest spellings.** `path = 'blake3'` (TOML literal string),
  `path = "./blake3"`, `path = "blake3/"` and a quoted `"path"` key in the `[dependencies.blake3]`
  form all name the vendored fork and all panicked the dependency-edge check; `workspace = true`
  panicked with a message about a missing key that is not missing. Paths are now normalised
  (quotes, a leading `./`, a trailing `/`), the quoted key form is accepted, and a
  workspace-inherited edge says so by name (that table is outside the manifest this check reads).
  Re-measured: the three legal spellings and the exact baseline now build, and the three decoys —
  no `path`, a wrong `path`, and the `# path = "blake3"` comment decoy — still fail.
- **`check.sh`'s artifact-freshness scan counted generated files as inputs.** `blake3/` holds the
  fork's own `target/` and the C harness's `*.o` and `blake3` binary once `verify.sh --tools` (or a
  manual `make -f Makefile.testing test`) has run, and `make` writes them after cargo built the
  rlib — so a healthy tree failed "expected host artifact missing, stale, or not an rlib"
  (measured: one `blake3/c/blake3_sse2.o` was enough). The scan now excludes those paths.
- **`tools/fi_check.sh` copied the tree twice per row and carried `blake3/target`** (553 MiB of the
  fork's build cache): 14 rows plus five cached baselines, each copying that 553 MiB *twice* per
  row — and a full disk turned the *copy* into "the mutated tree does not build", an environment
  failure reported as a verdict. One copy now, with the target directory removed, as
  `tools/mutation_check.sh` already did.
- **`tools/tsan.sh` answered `exit 1` for a missing toolchain** where the repository's convention is
  `3` ("could not run": `ctgrind.sh`, `cache_profile.sh`, `fi_check.sh`, `stack_residue.sh`), so
  `verify.sh` reported a missing nightly as a failure rather than a skip. It answers 3 now — and an
  explicitly requested `--tsan` is still fatal, which is what the strict bookkeeping is for.
- **Two `grep -q` pipelines under `pipefail`** (`check.sh`'s installed-target probe and
  `verify.sh`'s cargo-audit fetch-failure classifier) became here-strings, the same fix the sibling
  checks in both files already carry: `grep -q`'s early exit can SIGPIPE the writer and turn a match
  into a non-match.
- **`Cargo.toml` carried two dev-dependencies that duplicated the normal ones** (`blake3`,
  `subtle`), justified by "Integration tests cannot see the crate's own dependencies" — which is
  false (measured with a scratch crate whose `tests/it.rs` used only its `[dependencies]`). Both
  removed; the comment now says why the tests can name them without a second edge.
- **`examples/profile_probe.rs` timed a round trip it never checked.** A `decrypt` returning `Ok`
  with the wrong bytes would have been reported as a valid probe; both timed loops now follow
  `examples/bench_aead.rs` and assert a correct round trip before timing.
- **The hostile-`comm` test left the process's `comm` modified.** It now reads `comm` first and
  restores it through a `Drop` guard (so the two skip paths restore too), and asserts afterwards
  that the hostile string is gone — a test that mutates process-global state should put it back, and
  prove that it did.
- **`Cargo.toml`'s duplicate dev-dependencies stay, but not for the reason the comment gave.**
  The pass removed the `blake3`/`subtle` dev edges as redundant, which
  `tests/blake3_fork_equivalence.rs::the_vendored_fork_is_wired_in_by_path` rejected at once: that
  guard requires *both* `blake3` entries to carry `path = "blake3"`, on the grounds that a second
  declaration is where a rewritten one would otherwise slip through. They are restored; only the
  comment was wrong ("Integration tests cannot see the crate's own dependencies" is false — a
  `[dependencies]` edge is in scope for every target, measured with a scratch crate whose
  `tests/it.rs` used only its `[dependencies]`), and it now says what the edges are for.
- **Document corrections, each re-read against the code**: `blake3/PATCHES.md`'s D-03 row described
  the SSE2/SSE4.1 `movzx` sites as an `xof_many` tail (those files have no `xof_many`; the sites are
  the single-block `compress_in_place` prologue — verified by locating the enclosing labels) and
  implied a `hash_many` prologue was edited (none was); D-01's over-read offsets are exact for
  AVX-512's 4-wide path and only the `+48` load for AVX2; the `reference_impl/`/`test_vectors/`
  provenance is a partial copy; `blake3/src/platform.rs`'s D-02 rationale still claimed the
  multi-block assembly does not zero-extend (D-03 fixed exactly that);
  `src/witness.rs`'s constant-nonce example named a 24-byte `0x5A` that does not exist, and its
  "wipes every buffer it names" sat above a list of named exceptions; `src/proofs.rs` still said
  `derive_enc`'s key choice is never model-compared, which the concrete harness in the same file
  does; `README.md`, `tests/README.md` and `deep.yml` said the fuzz target rejects "every single-bit
  corruption" when it samples one `(position, bit)` per input; `AUDIT-RESPONSE.md`'s H-5 counts were
  stale (18 rows / 298 positions / 2,384 comparisons, not 16/297/2,376); `deny.toml`'s graph note
  says target-agnostic (it includes `libc`, which `cpufeatures` compiles only off x86_64);
  `verify.sh`'s `--deep` claim is scoped to its own stages rather than to CI's wider set; and the
  `cpufeatures` #1510 disposition now carries the argument (which features are ungated, and that
  none of them is queried) instead of the conclusion.

Verification: `verify.sh --tools --deny` "all requested checks passed" (its deny stage green in all
three graphs); the default suite green, `tests/security.rs` at 30 with the new self-control test and
the seven targets that share `tests/common/mod.rs` unchanged; `cargo fmt --all -- --check` and
`clippy --all-features --all-targets -- -D warnings` clean; the `build.rs` legal spellings and its
three decoys re-measured; the `comm`-restore assertion passing. Eight auditors ran the partitions;
their reports are what the items above come from, and every one was re-derived here before it was
believed — including the one the pass initially got backwards (the dev-dependency removal above).

### AUDIT-REPORT-3 follow-up (`2cf40cc`)

No code or wire-format bytes changed; the production behaviour is identical.

- **Three test-face gaps closed, each verified by the injection that used to stay green.** The
  `ultra` encrypt path's second gate is pinned to
  `let agree2 = ct_eq_independent(&witness_tag, &tag);` (binding it to `agree` now fails
  `tests/decision_scope.rs`); the two `LockedKey` `scrub_stack()` sites (`new` and
  `check_integrity`, the latter on every `as_bytes()`) are counted by both `tests/locked.rs` and
  `tests/ultra.rs` (deleting either now fails); and `MADV_DODUMP` is asserted to be *inside* the
  `if ok(u)` block by brace-block extraction, not by string offsets (an empty guard plus an
  unconditional restore now fails).
- **The cross-nonce KDF-collision figure is corrected.** With the received tag held fixed,
  `DOM_ENC ‖ T` and its 72-bit tail block are fixed too, so the KDF's state collision is over the
  256-bit chaining value (`2^-256` per pair, `2^128` by birthday), not the 328-bit `2^164` of the
  distinct-tag case. The cross-nonce completion still needs the tag match (`k_out` plus `X`,
  `2^-512` per pair, `2^256` by birthday for the attacker-chosen game), so the nonce-only target
  bound (`2^-320` over the `2^192` nonce space) is unchanged.
  `SECURITY-ANALYSIS.md` now states the `T₁ ≠ T₂` qualifier explicitly.
- **`LockedKey`'s per-use cost is corrected to ≈1 µs.** The old `+42 ns` counted only a bare
  32-byte BLAKE3 hash. Measured end to end: 0.84–1.38 µs, of which 0.18–0.22 µs is the tag's
  XOF-plus-wipe and 0.65–1.1 µs is the 16 KiB `scrub_stack`; a locked-key 64-byte encrypt carries
  two scrubs (+16–41% on the measuring host). The 16 KiB frame is now stated on the row as a
  stack requirement, not only as a time cost.
- **`tools/stack_residue.sh --pure` no longer fails a clean tree.** The `blake3-only` control
  itself leaves a 16-byte by-value copy of the master key in the pure backend's frame; that hit
  is now attributed to the dependency (`KEY RESIDUE in blake3 itself`) instead of counted as a
  crate entry point's residue. The same exemption is applied to derived values in that control.
  A planted leak in a real entry point still fails the run (measured in both default and
  `--pure`).
- **The `VmLck` parser's comment matches the kernel.** Linux 6.6 escapes a newline in `comm` to
  the two characters `\` and `n` in `Name:`, so the claimed comm injection does not work there;
  the last-line-start rule stays as defence for unescaped producers, and a live test now sets
  `PR_SET_NAME` and checks the parser against the real `/proc/self/status`. The synthetic
  unescaped-input test is renamed accordingly.
- **The BLAKE3 fork's test count is 44, not 43** (plus 13 doctests; 45 unit tests with
  `zeroize`), in both the README and this changelog.
- **Comments describing `accept_or_reject`'s call sites are corrected:** only the
  `--no-default-features` build passes one `Choice` twice; the default decrypt paths pass
  `gates.0`/`gates.1` and `ultra` encryption passes `agree`/`agree2`.

### MATH-AUDIT follow-up (`453c442`)

No code or wire-format bytes changed.

- **Thm 1 now states the collision level.** The key material is 768 bits of output, but the
  triple is a function of `(subkey, sn)` with the 256-bit `subkey` as the bottleneck; the theorem
  now carries `q(q-1)/2^257` and says
  explicitly that it has a 128-bit collision level (the 256-bit subkey bottleneck), not a
  768-bit one. The proof no longer claims distinct nonces give distinct subkeys or independent
  keys.
- **Thm 2 now states 520-bit output and 128-bit worst-case collision security.** The tag is not
  a strict 520-bit PRF: repeating a nonce fixes `k_out` and leaves the 256-bit inner digest, so
  the `q(q-1)/2^257` term is the repeated-nonce worst case; distinct nonces improve it. Thm 3's
  missing `enc_seed`-uniformity hybrid and Thm 4's "two keys" (there are three derived values)
  were corrected.
- **A2′ is now an explicit assumption.** HChaCha20's key-direction random-function/dual-PRF
  behaviour is not implied by the nonce-direction PRF assumption A2; the target key-commitment
  bound, the attacker-chosen key route and Thm 4's key-guess term are stated as conditional on
  it.
- **Multi-target work is corrected.** §8.1 no longer says total work stays at `2^256`; with
  `Q` targets it is `2^256/Q`, while the single-target cost remains `2^256`.
- **Quantum commitment is corrected.** Grover on the 256-bit `subkey` preimage gives `≈2^128`;
  "the target bound is unaffected" was wrong. A5's scope now points at §8.1's quantum rows.
- **Context commitment is split into AAD and nonce.** The `2^256` target and the `2^128`
  attacker-chosen completion are AAD-only. A nonce change also re-derives the keys and is
  hashed into `X`; a second nonce is bounded by the `k_out`+`X` route at ≤`2^-320` over all
  nonces for a given `(C,T)` (the direct tag match is `2^-328`; same-plaintext needs the
  subkey+`X` route, ≤`2^-384` with `N₂` fixed), and a subkey collision alone does not complete.
  The audit's proposed `2^-128` nonce bound and `2^128` subkey completion were rejected for
  this reason.
- Thm 4's text now says the displayed `q·2^-520` term is present and dominated, rather than
  claiming it was omitted; the §6 "strongest true sentence" carries A2′ and the nonce
  qualification.

### AUDIT-REPORT-2 follow-up (`ed89b05`)

No wire-format bytes changed.

- **Windows CI now exercises the native MSVC assembly.** `--all-features` implicitly
  enabled the parent `pure` feature, which made BLAKE3 skip all C/asm backends; the
  Windows job now uses `--features ultra`, so the Windows guard-page test and the native
  kernels really run.
- **The fork suite compiles under `zeroize`.** The `Platform` pattern use was invalid
  after the opaque-struct change; it is now `PartialEq`. CI runs the fork suite with
  `--features zeroize`, matching the parent's actual dependency feature set.
- **`cargo package` is refused.** `publish = false` does not stop `cargo package`, which
  rewrites the `blake3` path dependency to unpatched crates.io BLAKE3. A build-script
  guard checks the manifest Cargo supplied and fails packaging; the sync candidate
  branch (`blake3/upstream-sync/`) is also refused by the same guard.
- **Fault-injection, ctgrind, mutation and cache-profile scripts copy `build.rs`.** The
  new build-script guard is now part of every throwaway source tree those tools compile;
  without it their baselines and planted copies failed before the detector ran. Both
  `verify the verifier` and `ctgrind` went red on the first push for exactly this reason.
- **The timing presence guard counts libtest's `passed;` field.** The previous parser
  looked for the bare word `passed`, so a healthy `1 passed;` summary was read as zero
  tests and the blocking step failed even though its guard test ran.
- **CMake rejects an explicit big-endian NEON request**, not only the auto-selection path;
  `BLAKE3_BIG_ENDIAN` can now be pinned in the cache so CI can require that rejection on a
  little-endian host. The fork's equivalence tests also name `Platform::avx512()` so the
  8-wide peel runs whenever the host can execute it.
- **The stack budget and package provenance documentation are consistent again:** the
  stale claim that `stack_requirement_bytes()` was zero outside `dual-mac` is gone, the
  32 KiB figure is explicitly the optimized-build requirement, the MRAE auth display
  includes the `q·2^-520` term its surrounding text already described, and the fork
  manifest points `repository`/`documentation` at this repository and `PATCHES.md`
  rather than upstream's docs.rs page. `cargo package --no-verify` is documented as
  bypassing the guard; such an archive is untrusted and never distributed.
- **`lock_range` rollback now checks `munlock`.** It restores `MADV_DODUMP` only when
  the unlock succeeded, matching the documented fail-closed order.
- **Kani shard parser** counts every proof attribute, not one per line, and the
  committed harness count is exact rather than a floor. The timing presence gate now
  requires its one test to execute, and the runner-shutdown retry no longer classifies
  a bare timeout cancellation as infrastructure.
- **Plaintext failure witness** corrupts the ciphertext instead of the tag, so the
  decrypted buffer still contains the 0xA7 sentinel and the wipe check is meaningful.
- **Smaller fixes:** checked AVX-512 tail fallback and 32-bit output-length arithmetic
  in the fork, fallible `locked_bytes` allocation, API-break/provenance notes, LF
  normalization for `standard.txt`, and the audit-response title.

### Default stack scrub, C-library hardening, and release gates (2026-10-27)

No wire-format byte changed.

- **`scrub_stack` is now in every build**, not only `dual-mac`/`ultra`. The default
  and opt-out builds pay the fixed ~16 KiB wipe and the 32 KiB stack budget, and the
  BLAKE3 by-value `k_in` residue is scrubbed after every AEAD entry point. The two
  `LockedKey` entry points that hash the key now scrub too. `stack_requirement_bytes`
  is always 32768.
- **The C library is patched, not just the Rust dispatcher.** `blake3_dispatch.c`
  keeps complete AVX-512/AVX2 groups and sends tails to SSE/portable; the unix
  compress/xof assembly zero-extends its narrow arguments; CMake refuses NEON on
  big-endian targets, `list(APPEND ...)` is used for the C++20 flags, and the AVX2
  `storeu` destination is typed as 32 bytes. CI now runs `make test` and
  `make test_asm` against the official vectors.
- **The stack-residue tool scans derived values.** It computes
  `k_in`/`k_out`/`enc_seed`/`enc_key`/`enc_nonce` independently from the public
  construction and treats a hit as a failure; the `stack residue` CI job is now
  blocking and part of the release gate.
- **Release is gated on same-commit Deep and Formal success.** The release job polls
  the workflow-run API for this SHA and refuses to publish unless both completed
  successfully; the stack-residue job is also in `needs`.
- `wasip2` is pinned to 1.0.0 (the newest release compatible with the declared Rust
  1.85 MSRV) and ignored in Dependabot; the direct `cc` update to 1.10.0 was audited
  and the fork's own suite passes with it.

### Full-tree re-audit after the vendored-BLAKE3 migration

No wire-format byte changed. The changes below close defects and verification gaps
found by a fresh line-by-line audit of the crate, the vendored BLAKE3 fork, every
direct/dev/build dependency, the tests, tooling, workflows and release path.

- **Production code.** `LockedKey::new` rejects an unsupported target with `ENOSYS`
  before allocating a page; `lock_range`'s failure rollback now unlocks before
  `MADV_DODUMP` (a leaked exclusion is recoverable, a locked-and-dumpable key is not);
  the independent tag fold (`ct_eq_independent`) passes the accumulator through
  `core::hint::black_box` on every step so LLVM cannot turn it into an early-exit
  comparison; `encrypt`'s `ultra` cross-check now fills its two gate slots with two
  independently shaped comparisons instead of one `Choice` twice; and the `VmLck`
  parser takes the kernel's last line-start field, so a newline injected through
  `comm` cannot spoof the accounting.
- **Tests.** Removed two test-only reads of dropped/deallocated storage; the drop wipe
  is now observed inside `Drop` through test-only instrumentation. Added direct
  520-bit tests for both gate shapes (a constant fold or a shortened loop now fails),
  in-place failure-buffer wipe checks, equal-length message-swap coverage, full
  byte/bit tag sweeps, and an explicit stack-budget assertion. The plaintext allocator
  witnesses no longer scan unrelated freed buffers, and the `ctgrind` suppression
  parser now rejects a bare `...` wildcard.
- **Vendored BLAKE3.** `Platform` is an opaque struct over a private enum, closing the
  safe-API hole where `Platform::AVX512` could execute unsupported instructions; the
  AVX2 tail falls back to portable when SSE4.1 is absent; `hash_many` asserts its
  whole-block input and output-length contracts in release; `guts::ChunkState::update`
  rejects more than one chunk; `Output::root_hash` uses its counter; and `copy_wide`'s
  stack buffer is 16 KiB. The fork sets `publish = false` and `rust-version = "1.85"`,
  tracks its own lock, and vendors upstream's `reference_impl` and test vectors so its
  44 default-feature tests and 13 doctests run in CI (45 unit tests with `zeroize`).
  `.cargo-ok` and the misleading pristine
  `.cargo_vcs_info.json` are removed. `PATCHES.md` now lists V-03 in `rust_avx2.rs`,
  the safe-API hardening, the remaining C/assembly limitations, and the provenance of
  the added test files.
- **Dependencies.** `aead` and `chacha20poly1305` no longer enable their default
  `rand_core`/`getrandom` features in test builds, removing a second legacy RNG stack
  from `Cargo.lock`; the root and fuzz locks were regenerated. A CI check resolves the
  graph and fails unless exactly one `blake3` is present, it is the path package, its
  `publish` is disabled, and the parent's default feature set still contains
  `hardened`.
- **CI/release.** Every cargo command now uses `--locked`; the release checkout does
  not persist the write token; the three bundles are proven to carry three distinct
  rlibs; a `.crate` in `dist/` is refused; the release gate includes a Windows
  all-features run and a bare-metal `no_std` check. The timing presence gate runs its
  source guard, the `ctgrind` zero-pass exemption requires all five ignored tests, the
  Miri floor is derived from the same target, Kani's version is asserted, and the
  retry workflow ignores fork-controlled annotations and timeout cancellations.
- **Upstream sync.** The sync script verifies the crates.io SHA-256, requires a clean
  relevant tree, works in a detached worktree (local uncommitted work is untouched),
  reports a branch that exists without an open PR instead of silently disabling the
  alarm, uses a scoped commit identity, checks `gh`, and preserves the local patch
  notes. The workflow runs only for `main`.
- **Fault-injection tooling.** `fi_instruction` now classifies every acceptance
  assertion in `tests/decision.rs` as an accepting fault, not a crash; `fi_check`
  recognises OOM/SIGKILL build failures as "could not run"; and `tsan.sh` distinguishes
  a sanitizer that could not run from one that reported no race.
- **Documentation.** Corrected contradicted claims: the `Key` move-copy caveat, zeroed
  RNG failure output, release-profile constant-time/zeroization scope, `ultra` memory
  peaks and allocation behaviour, in-place failure wiping, 64-bit nonce counters,
  current `hardened` performance ratios, `pure`'s measured cost, audit/Kani counts,
  source-only release contents, cross-protocol keystream wording, and `SECURITY.md`'s
  scope references.

### BLAKE3 is a direct path dependency; crates.io is no longer in the graph

The maintained fork in `blake3/` is now a direct `path` dependency of both the parent
and the `fuzz/` workspace. There is no `[patch.crates-io]` and no crates.io `blake3`
dependency to resolve. The package is `publish = false`; the release job ships the
three source-built configuration bundles and no longer produces or attaches a `.crate`.
`check.sh` includes `blake3/` in its stale-input scan, and README/`blake3/PATCHES.md`
describe the source-only distribution instead of a registry fallback.

### Audit follow-up: backend, build, fuzz and verification-gate defects

- The vendored `hash_many` tail now peels one safe 8-wide AVX-512 group before the
  final 1..=7 inputs go to SSE. The previous all-SSE tail was safe but sent 8..=15
  chunk batches to two-to-four 4-wide groups; the guard-page and differential tests
  now exercise every backend the host can execute, including distinct input lanes and
  an independent `compress_xof` reference for `xof_many`.
- `fuzz/` is a separate workspace, so it never inherited the parent's
  `[patch.crates-io]`; its lockfile linked crates.io BLAKE3 1.8.7 and the ASan
  campaign exercised none of the fork's fixes. It now carries the same path patch,
  and `fuzz/Cargo.lock` resolves the vendored package.
- aarch64 without NEON (`-C target-feature=-neon`, soft-float targets) no longer
  references the NEON-only helper or test: both are gated on the feature the module
  requires, matching the scalar fallback.
- `LockedKey::new` reports a failed `/proc/self/auxv` page-size read as `ENOSYS`
  (matching `lock_range`) and an impossible `Layout` as `EINVAL`, instead of
  mislabelling both as `ENOMEM`.
- Verification gates: the Kani parser joins legal multi-line attributes and rejects
  multi-line `cfg`; the CI target pin checks `test`, `src_path`, `required-features`
  and the lib target; the release matrix match no longer accepts a commented-out row;
  `verify.sh` no longer uses `grep -q` at the end of a `pipefail` pipeline; the deep
  trace self-test treats exit 3 as a failure; the zero-test positive control runs the
  real parser; and `gate_selftest.sh` drives verify's per-target zero-pass guard with a
  named target instead of its unattributed fallback.
- The runner-shutdown retry uses `runs/{id}/rerun` (all jobs) when a classified job is
  `cancelled`, because `rerun-failed-jobs` is documented for failed jobs and is not
  guaranteed to restore a cancelled shard; failed-only shutdowns keep the narrower
  endpoint. `verify.sh --kani` uses `-j 2`, matching the sharded formal runs, after the
  all-core default triggered Kani 0.68's internal `No exit code?` panic on a 32-core
  host.

### The BLAKE3 tail fallback cost 3.3x on small messages; the new tail routing restores parity

The vendored BLAKE3 fork's first D-01 fix sent **every** sub-SIMD-group tail to
`portable::hash_many`. That was safe but made 4 KiB keyed BLAKE3 ~3.3x slower (the
audit's V-01): a 4 KiB message hashes four 1 KiB chunks and many 64-byte parent nodes,
and every one of those tail calls became scalar. The hardened AEAD at 4 KiB fell to
~289 MiB/s encrypt / ~107 MiB/s decrypt.

The tail is now routed by the width that matters: complete SIMD groups keep the widest
kernel (AVX-512/AVX2/NEON), sub-group tails use the 4-wide SSE2/SSE4.1 kernels on x86
(their 16-byte loads stay inside the final block, unlike the 32/64-byte AVX loads), and
non-x86 tails stay portable. The first version of this routing used the widest kernel
for 1 KiB tails too; a Linux `PROT_NONE` guard-page test (`tests/blake3_fork_equivalence.rs`)
caught that the AVX loads cross the last block of *any* input, so the SSE path is used
for both widths.

Measured after the fix on this host (`cargo bench --bench compare -- --sample-size 10`,
ratio to XChaCha20-Poly1305): hardened is **1.24x enc / 1.02x dec at 64 B, 0.89x / 0.90x
at 4 KiB, 1.32x / 1.06x at 16 KiB and 1.31x / 1.28x at 1 MiB** — parity or ahead from
16 KiB up, within ~10-25% at 4-5 KiB. The `performance.md` post-fork table is current;
the old three-configuration tables remain as the v0.3 record.

`ultra` is unchanged in kind: its witness is a complete from-scratch **scalar**
implementation, so allocating encrypt/decrypt are 0.21-0.42x / 0.07-0.35x of hardened.
That is a feature-design cost, not a main-path optimization miss; meeting a
50%-of-hardened bound would require a SIMD second implementation or narrowing what the
witness recomputes. In-place encryption does not carry the witness and stays at the
hardened cost plus the other ultra layers.

Also fixed from the same audit: the Rust backends' `hash_many`/`xof_many` counters wrap
at `u64::MAX` like the assembly instead of panicking in debug (V-03); the Linux guard-page
test now covers the D-01 over-read on both input widths (V-04); the CI test-target pin
compares `cargo metadata`'s target set, including the new `blake3_fork_equivalence` and
`plaintext_drop` tests, instead of only checking files exist (CI-02); the retry workflow
exempts the derived `wide audit (sweep verdicts)` job so a shutdown-stopped shard is
re-run rather than vetoed by the verdict's own FAIL (CI-01); and
`decrypt_failure_wipes_internal_plaintext` now requires the plaintext-sized buffer to be
deallocated, so a `mem::forget` leak cannot pass the residue check vacuously (K-03).
The `PATCHES.md`, README and `performance.md` claims about the tail fallback are updated
with the measurements.

Verified: `cargo test --all-features` (69 lib + every integration target, 0 failed),
`--no-default-features` (54 lib), the guard-page test under default/`pure`/all features,
`blake3_fork_equivalence` 7/7, `cargo bench --bench compare`, clippy `-D warnings`, fmt,
and `cargo package` verify.

### The audit of `4e424b3`: the pre-set LLVM deleted, an unenforced safety contract, and five proof/test gaps

An independent line-by-line audit of `4e424b3` found no construction or runtime cryptographic defect — its 8,157 differential vectors, 27,624 tamper attempts, primitive cross-checks, KATs, ctgrind, Miri and fuzz runs agree with the suite here. It did find that several *claims* were stronger than their devices, and a set of test-strength gaps. The in-crate findings are fixed:

- **The second fail-closed pre-set existed only in the source.** `decision0` and `decision1` were both initialised to `Err` before `accept_or_reject`, but LLVM saw that `out0` is written on both paths and deleted the `decision0` store; the release asm carried only one `movb $3` per call site. The audit's machine-code fact was correct and "two rejections before the call" was false there. Both slots are now read through `core::hint::black_box` before the call, which makes the initialisations observable. Re-emitted asm shows two stores per site (a `movb $3` pair in each decrypt entry point: `3645`/`3646` and `4930`/`4931` in the current build, plus the register pair in `encrypt`), and `tests/decision_scope.rs` pins the `black_box` lines and their order at all three call sites.
- **`lock_range`/`unlock_range` were safe functions whose only contract was prose.** A safe caller could pass a dangling pointer, or unlock a live `LockedKey` and clear a `VM_DONTDUMP` it never set. Both are now `pub unsafe fn` with `# Safety` sections: a live allocation, ownership of the lock, and the page-granularity/consequence of `MADV_DODUMP` are conditions, not remarks. `LockedKey` and the tests carry SAFETY comments. The module is also gated on `target_pointer_width = "64"`: on x32 (`x86_64-…-gnux32`) the raw syscall numbers need `__X32_SYSCALL_BIT`, and `SUPPORTED` used to report true while every call would take the wrong number. The 32-bit bare-metal path now takes the documented `ENOSYS` stub.
- **`locked_bytes` returned `None` for a non-UTF-8 `comm`.** Decoding the whole `/proc/self/status` with `str::from_utf8` meant a process name set through `prctl(PR_SET_NAME)` could make a *live locked* process report the same `None` as "the kernel refused". The read is now a loop (short reads and `EINTR`) and the parse is byte-oriented, looking only for a line-start `VmLck:` and its ASCII digits; unit tests feed a status image containing `0xFF 0xFE 0x80`.
- **Kani's model was blind to byte order.** The model XORed each input byte into `acc[n % out_len]`, so swapping two bytes that share a slot canceled: the audit's `input.swap(8, 8 + 44)` in `derive_enc` left `derive_enc_reads_every_tag_byte` SUCCESSFUL while the KATs failed. `fold_byte` now adds the position and rotates by `position % 8` (position-sensitive, and cheaper under CBMC than the multiplication tried first, which made the symbolic harness run for tens of minutes). A new concrete `derive_enc_matches_the_model_on_a_concrete_input` rebuilds `DOM_ENC || tag` and compares all 44 output bytes; the audit's exact mutation now **fails** it (`1 of 934 failed`, 46 s), while the perturbation harness still passes — which is why the concrete harness exists.
- **The tag comparison covered one shape.** The full-width concrete comparison now exists once per empty/non-empty AAD/message combination. A single four-shape harness took ~17 minutes under CBMC, so they are four harnesses in their own `tag-concrete` shard (`jobs=2`; `-j 4` hit Kani 0.68's internal `No exit code?` panic). The suite is 19 harnesses: it also gains a concrete cross-implementation witness anchor (its own `witness-anchor` shard, 3:44 measured) and a `zeroize_array` proof; the symbolic shapes no longer carry the tautological `nz != 0` check.
- **Test-strength gaps closed.** The avalanche bound is per 64-byte ciphertext block (a stuck 64-byte region in a 256-byte message used to pass the 25% whole-message bound) and 40% for the tag; the isolated SSE2/AVX2/NEON kernel tests use non-uniform keys and nonces (an all-equal key hides word-index/lane permutations); the per-position tag sweep covers a 1,100-byte message (past BLAKE3's 1,024-byte chunk); and `tests/plaintext_drop.rs` observes `Plaintext::drop`'s wipe through a watching allocator, with a plain-`Vec` control that must be seen *not* wiped.
- **Documentation corrected where the audit found the claim stronger than the code**: `Eq` does not make these types map keys (no `Hash`/`Ord`); the `random` module's tag comes from keyed BLAKE3, not ChaCha20; the SIMD register/transpose-temporary scope of the wipe guarantee is now stated rather than implied by "every named local"; the nonce is symbolic but not read back by the Kani stub; the unaligned-window harness fits one chunk store, not two; the wipe-site/allocation-caller counts are exact.
- **Tooling:** `tools/stack_residue.sh` probes `cargo fetch --offline` and uses the offline path only when the local cache can resolve its standalone manifest. An unconditional `--offline` fixed the network-less case but broke a cold CI runner (`no matching package named zeroize`) before any measurement ran; the probe keeps both paths working. The auxv read's inner `unsafe` block carries its own SAFETY comment, which clippy 1.99 requires (1.98 accepted the outer statement's comment). `fuzz/Cargo.lock` now pins `zeroize` 1.9.1, matching the root lockfile (the fuzz target was still testing 1.9.0). `benches/compare.rs` validates the in-place encryption/decryption arms it actually times, not only the allocating calls. `tools/broad_differential.py` honors `CARGO_BUILD_TARGET` and reports an artifact it cannot execute as exit 3 rather than a traceback.
- **Upstream blake3 defects:** the audit's D-01/D-02/D-04/D-05/D-06 are fixed in the vendored 1.8.7 fork described in the next entry. The fork also fixes this report's D1: a non-multiple-of-64 `xof_many` output (1..=63 bytes) is computed with `compress_xof` and copied as a prefix, so the single-block AVX-512 path never sees a short slice; `tests/blake3_fork_equivalence.rs` canaries 1..=63 and compares 0..=130 with portable. This crate still never calls `blake3::platform`; it only uses `OutputReader::fill`, which passes whole blocks and handles the remainder separately.
- **The two narrowest gaps closed rather than documented.** `src/witness.rs` now has a concrete Kani anchor: `witness_for_proofs` compiles the second implementation for Kani only, and `tag_matches_the_independent_witness_on_a_concrete_input` compares `derive_tag` (with the hash seam stubbed to the witness) against `witness::tag`, pinning the layout and key choice against a second codebase even if the XOR model were changed with the main path (3:44 measured, own shard). `zeroize_array` now has `zeroize_array_clears_all_bytes`; the generic helper was previously only stubbed out by functional harnesses. What remains outside the proofs is narrower: the XOR model is still not BLAKE3 (the real-BLAKE3 KAT anchors the primitive), the witness's own hash is not anchored to BLAKE3 by Kani, and whether a production wipe call is present is a source-shape property, not a Kani one.

Verified: `cargo test --all-features` (69 lib tests plus every integration target, 0 failed) and `--no-default-features` (54 lib tests plus every integration target, 0 failed), `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --all --check`, `tools/check_kani_cfg.sh` at 19 harnesses (its parser controls still reject cfg/comment-hidden harnesses), the five-harness `tag` Kani shard 5/5 SUCCESSFUL with the new model, the four-harness `tag-concrete` shard 4/4 at `jobs=2`, the witness anchor 1/1, and `zeroize_array` 1/1, `tests/blake3_fork_equivalence.rs` 5/5 (including the short-`xof_many` canary), and `tools/fi_instruction.sh --quick` and `tools/stack_residue.sh` (offline) at rc 0.

### Vendored BLAKE3 1.8.7: the 2/4-wide `hash_many` tail over-read, reproduced and fixed

The external audit's D-01 is real and now reproduced, not merely reasoned about. A
64-byte input placed at the last bytes of a readable page, with the next page
inaccessible, makes `Platform::hash_many` with two inputs read +16/+32/+48 bytes past
the block. On this host `Platform::detect()` is AVX512, and the first `n=2` call died
with `STATUS_ACCESS_VIOLATION` (`0xc0000005`). The reproducer is
`cargo run --release --example blake3_guard_probe`: it crashed before the patch and
returns for `n=2,3,4,8` after it.

`blake3/` is the released 1.8.7 source vendored into this workspace. The fork keeps
complete SIMD groups on the C/assembly kernels and sends the remainder to the portable
implementation, so a 2/4-wide tail never reaches the bad loads;
`tests/blake3_fork_equivalence.rs` compares the result with `Platform::portable()` for
0..=17 inputs and both counter modes. The same fork also fixes D-02 (multi-block
AVX-512 `xof_many` now uses the documented `compress_xof` loop, tested for 1..=4
blocks), D-04 (`reset` clears the hazmat initial chunk counter, reproduced as a
`finalize` assertion failure before the fix), D-05 (`left_subtree_len(u64::MAX)` no
longer wraps; reproduced as `1` instead of `1 << 63`), and D-06 (`position` saturates).
D-03's narrow-argument ABI issue is fixed in this fork (the unix assembly zero-extends `block_len`/`flags`); an earlier revision of this line called it a remaining upstream limitation. D-09's
safe-API hole is closed in this fork: `Platform` is now an opaque struct over a private
enum, and only the feature-checked constructors can name a backend, so safe code cannot
select an ISA the CPU lacks. The parent path reaches neither issue.

The fork is a direct path dependency in both the parent and the fuzz workspace; there
is no crates.io `blake3` fallback. The package is `publish = false`, and CI no longer
packages a `.crate`; the repository source and the three configuration bundles are the
distribution. No wire-format bytes changed: the full
default-feature and `--all-features` suites pass.

### The sweep's children are contained, because an exploding fault was taking the runner with it

`Deep checks` #213 (the dispatch of `7dedb71`, run 39628640338) had **17 of its 42 sweep jobs** end with the runner's own annotation — "The hosted runner lost communication with the server. Anything in your workflow that terminates the runner process, starves it for CPU/Memory, or blocks its network access can cause this error." — between 10 and 51 minutes into the step, in both matrices and both fault models. The sweep was not the finding: the nop shards that finished were green, and a failed bits shard re-run on the development host is clean. What failed was the host: `tools/fi_instruction.sh` ran every faulted child with **no resource limits and captured its output in memory**, so a corrupted instruction that turns a bounded loop into an unbounded one could grow a child to gigabytes inside the five-second window, or hold a core for the full timeout with one child per core, and the kernel or the scheduler then took the runner's agent — losing the rest of that shard's slice, which is the coverage the sweep exists for.

Every child now runs under `RLIMIT_AS` (256 MiB), `RLIMIT_CPU` (15 s), `RLIMIT_FSIZE` (4 MiB), no coredumps, and `nice 10`; its output goes to a capture file truncated per fault, of which up to 1 MiB at each end is examined, so the shard's own memory cannot grow either. The classification is unchanged — a child that hits a limit dies and is counted `crashed`, the verdict a segfault already got, and the decision-scoped gate never read that count — so this is containment, not a coverage change. A **positive control** runs before the sweep: a child allocating 320 MiB must report the refused allocation (exit 7), and any other exit — success included — makes the shard exit 3 (`could not run`) rather than run uncontained. Each limit is clamped to the host's hard limit when that is lower, because a `setrlimit` failure inside the forked child would kill every fault before `exec` and let the map read clean. Verified all three ways: the control passes at the 256 MiB cap, fires at 8 GiB, and still passes with the hard limit lowered to 128 MiB (clamped). A platform that does not enforce the address-space limit therefore refuses the sweep instead of running it unprotected.

Containment was not the whole story, and the logs of the re-run (run 39639772764) say so: 20 sweep jobs were lost, each with the runner's own wording — "The runner has received a shutdown signal. This can happen when the runner service is stopped, or a manually started runner is canceled." — at 15–53 minutes into the step, clustered in windows, with the sweep progressing normally right up to the signal and no OOM, disk or tool message anywhere in the log; 13 more were still "running" 40–115 minutes after they started and the run was cancelled. The runner image in those logs is `ubuntu-24.04` (20261018.339.1), so this is the platform stopping VMs, not the sweep's resource use and not the `ubuntu-latest` migration; a dispatch later that evening then sat `queued` with nothing else running, which is the same capacity constraint seen from the other side. Two changes follow. The two sweep matrices pin `ubuntu-24.04` explicitly, which removes one variable without changing coverage. And `.github/workflows/retry-runner-shutdown.yml` re-runs a failed `Deep checks` run's failed jobs — bounded at four retries, and **only when every failed job carries one of the runner's shutdown annotations**, so a shard that failed for a verdict (a FAIL line, a test failure, the verdict job's arithmetic) is left red rather than re-rolled; the verdict job still requires all twenty reports per model, so the retry restores lost work and never coverage.

Verified against the old code, not only green: a full `--bits` shard 13/20 and a full `--shard 5/20` nop shard both finish at rc 0, and the bits report is **byte-identical** to the same shard's report from the uncontained tool — same `scanned`, `accepting_total`, `accepting_inside_decision` and `offsets_sha256` in all three configurations — so nothing about what the sweep measures moved. The matrix comments in `deep.yml` and `tests/README.md` still said "six shards" after the matrix became twenty; they now say twenty.

### The full-report pass: one guard that could never fire, one gate that failed by construction, and four bypasses of the guards themselves

A full audit of `c18c455` found no cryptographic defect — its own 5,000-vector differential and 7,544 tamper attempts agree with everything here — and found six items in the verification apparatus, four of them new and two of them mine from the previous commit. All six are fixed, and the four previously-reported bypass classes are closed too.

**Two of my own, both of the class this repository keeps removing:**

- **The CI zero-test guard could never fire.** It matched `'… 0 ignored; 0 filtered out'` as one literal string; libtest always prints `0 measured;` between those fields, so the pattern never matched and the guard was dead code — in the commit whose subject was giving every claim a device that can fail. It now parses by field position (`$4`/`$6`/`$8`/`$12`, as `verify.sh` and `tools/fi_check.sh` already did) and carries a **positive control inside the same step**: a synthetic `0 passed; 0 ignored; 0 filtered` line must be rejected, or the step fails because the guard cannot fail. Verified against the four real summary shapes (0/0/0 rejected; real counts, `ignored`-only and `filtered`-only accepted).
- **The bits verdict failed by construction.** `tools/fi_instruction_verdict.py` gated on `ultra`'s total accepting faults being ≤ `hardened`'s — a quantity both `README.md` and `tests/README.md` say is **not comparable** between builds, since the three contain different code. A correct six-shard bits sweep with unordered totals reported `FAIL: ultra accepts more faults than hardened`, i.e. a gate that always fails, which is read as noise and switched off. The verdict now gates on the decision-scoped count (0 in `hardened`/`ultra`; non-zero in the opt-out control **in the `bits` model only**, matching the unsharded tool) and prints the totals as non-comparable information. Verified on the real case: three genuine bits shards — opt-out 4 accepting inside the decision, hardened 0, ultra 0 — pass at rc 0, which is exactly the shape that used to fail.

**Four bypasses of the guards themselves**, each reproduced with the pass's own mutation:

- **Shadowing a wipe with a local item.** A one-line `fn zeroize_array<T>(_: &mut T) {}` at the top of an entry point leaves all thirteen counted occurrences in place textually while every call resolves to the empty local (`security` 17/17, suite green). The witness now rejects any function item inside an entry point or `Drop` impl named after a wipe it performs (`zeroize_array`/`zeroize_slice`/`zeroize_raw`/`scrub_stack`) — verified: the plant fails with a message naming the shadowing declaration.
- **The census's definition-skip matched prefixes.** `fn chacha20_keystream_decoy(…) { chacha20_keystream(k, 7, …); }` was skipped as "the definition", hiding a live counter-7 call (`counter_range` 4/4 green). The skip now requires the whole identifier (the next character cannot continue it) in both `counter_range` and `construction_inventory`; verified: the decoy fails.
- **`decision_scope` could not see a conditional call.** `bool::from(gate0 & gate1).then(_audit_branchy)` raises `accept_or_reject`'s conditional jumps from 2 to 3 in `--emit asm`, and the file stayed 7/7. The body guard now forbids the whole closure-evaluating family (`.then(`, `.then_some(`, `.map_or(`, `.and_then(`, `.or_else(`, `.unwrap_or*`, `.ok_or*`, `.filter(`, `.is_some_and(`, …); verified: the plant fails.
- **The censuses read one file.** A new `src/extra_counter.rs` with a real counter-7 call was invisible (4/4 green); so was `include!`. The census now covers every `src/*.rs`, **fails if `src/` holds a file the list does not name** (`every_source_file_is_scanned`), and rejects `include!`/`#[path]` outright; verified: the new module fails.

**Three smaller:** the `bits` model's "no scheduled entry point" sentence was stale once `wide-sweep-bits` existed; `--shard`/`--report` were missing from the tool's usage and `--report` without `--shard` was silently ignored (now a refusal); and a rustdoc in `decrypt_in_place_detached` pointed at a `tools/README.md` that does not exist. Shard reports also carry a SHA-256 of the offsets they were computed from, and the verdict rejects a report without one and two shards reporting identical slices — still arithmetic, but a copied or invented report no longer passes unremarked.

**And the CPUID guard finally has a device** rather than an argument: the decision moved into a pure `avx2_from_cpuid`, with a ten-row table test covering "max leaf below 7 with AVX set" (the Sandy/Ivy Bridge case), missing OSXSAVE, missing AVX, XCR0 without XMM or YMM state, and leaf 7 without the AVX2 bit. The pass showed that flipping the production guard to a constant left the suite green, because no machine in CI can produce that case; the table can.

Verified: `cargo test --release` and `--features ultra`/`locked`/`--no-default-features`/`--all-features` all green; `cargo fmt --all --check` clean; `cargo clippy --all-targets --all-features -- -D warnings` clean; `tools/gate_selftest.sh` 11/11; `tools/check_kani_cfg.sh` PASS at 13 harnesses; the three-shard `--bits` run and its verdict both pass.

### The pass that asked "what would break if this claim were false?", and everything it found

Four adversarial passes were pointed at the tree, one question each — is any check's scope narrowed or its failure softened (CI and tools); can any test pass for something other than the property it names; where can the code silently do less than it promises; and does every claim have a device that can fail — with an explicit instruction to treat this round's own recent work as the first suspect. That instruction paid: the worst items were in these commits.

**Softened devices, restored to failing**, each with the mutation that shows it:

- The `stack residue (advisory, ultra)` wrappers had turned the tool's exit 1 into a `::warning::` for both builds, leaving the job no path to red; a report is either a real finding or a layout change nobody has looked at, and both earn a red step. Exit 3 (`could not run`) no longer passes either — a step that exists to produce a measurement must not report success when it produced none. The job stays advisory for its documented reason.
- CI's test legs (and the `release` job gated on them) had no ran-count guard: libtest exits 0 on `0 passed`, so an emptied test file, a renamed target, or a binary that was built and never executed kept the leg, the gate and the tag green. Each leg now fails on a target reporting `0 passed; 0 failed; 0 ignored; 0 filtered` and on any binary cargo ran that produced no summary line. The cross-execution job and `verify.sh`'s cross-exec stage require the same of every guest, and the emulated run exports the one consent variable the newly strict `locked` tests need (qemu reports no `VmFlags`: the observation channel is missing, not the behaviour — and the skip is loud and named).
- `verify.sh --deep`/`--all` called itself the invocation "that claims to leave nothing out" while running the instruction sweep only in `--quick`. It now sweeps every symbol-mapped byte in both models, and every sweep label names the region it covered.
- The scheduled sweep had been cut to the decision region to fit a budget — the one change in this round that removed coverage to make a run green. The region is restored and the *work* is sharded: six jobs for the nop model and six for the bits model [superseded — the shard count is twenty, see the entry at the top of this file], each shard sweeping exactly its share, with a verdict job that fails on an incomplete set (a missing shard is not a smaller sweep). The dispatcher-facing shard count was removed with it: coverage is not a knob.
- The ASan step's name now states that doctests are excluded by `--tests`; the scheduled full Miri run has the ran-count floor every other Miri run had; the full bit-flip sweep has a scheduled entry point at all (it had none).

**The wipes now have witnesses.** The crate's documented hygiene had none: deleting twelve wipe statements left the whole `--all-features` suite green, and a *plausible feature* `cfg` (`#[cfg(feature = "pure")]`) could compile a counted wipe out of the consumer's build while every test stayed green. Both are now failed by tests; the two uncounted sites the pass found are either counted (`tag_copy`) or removed with the reason written down (an `O(msg)` wipe of an all-zero buffer); and two sentences that were false as written are corrected — the received tag is not "secret-derived", and the "wiped before the decision" claim now holds where it is stated.

**Tests that passed for something else:** `debug_prints_nothing_derived_from_the_key` rejected three substrings, so appending the key in octal passed (it now pins the exact rendering, as `Key`'s test does); the allocation-spelling ban missed `.collect()`, so an allocation after live key material passed; `test_random_fill_covers_whole_buffer` tolerated four untouched bytes, so a fill writing all but the last 1-4 passed 20/20 (a run-length rule now); three `locked` skip paths returned `ok` with nothing measured and no consent variable; and two name/doc mismatches (the `ultra` smoke test is a smoke test; the SIMD sweep's doc claimed lengths its loop does not reach).

**Claims and numbers:** the tamper cap sentence (the 60000/60001 pair survives it), the stale packaging count, the host-dependent `t = 3244`, the changelog paragraph describing a `full_sweep` dispatch input that no longer exists, and `tests/README`'s "the full sweep runs in the scheduled job" without naming the model — now named, including the fact that the full bit-flip sweep is a scheduled job of its own.

### One shortcut of this round's own, removed: a residue report is not a warning

The `stack residue (advisory, ultra)` job's new wrappers converted the tool's exit 1 into a `::warning::` for both the default and the `ultra` build. That is the same class this round has been removing everywhere else, and it was mine: the tool's assertion is that the **master key** never appears in the call-chain stack region in *any* configuration, so a report means either a real finding or a layout change nobody has looked at yet, and both deserve a red step rather than a yellow one. The steps fail again (the job stays advisory for the documented reason — which frames a compiler leaves is not a property this repository controls), and the only thing the wrapper adds to the tool's own exit code is a message naming *which* of the two exit-1 causes happened: a positive control that did not take (measurement void) or residue reported.

The same pass changed `docs.rs` metadata to build **all** features instead of a hand-picked list: `ultra` was the first idea, and it would have left any feature added later invisible on docs.rs until someone remembered to name it — a documentation setting that reads like a hidden API. Measured with `cargo doc --no-deps --all-features`, which renders `locked` and `random`.

### The instruction sweep is sharded across jobs, because the region is not negotiable

A previous revision of this job ran `--quick` — the decision region alone — to fit a hosted runner's budget. The measurement behind it was real (the sweep step of `Deep checks` #183 ran 2 h 47 min and was killed with the job at five hours; the full region measures about five hours on such a runner) and the conclusion was not: cutting the region removes exactly the evidence the sweep exists for, because its motivating finding — six single-byte faults in `decrypt` that skipped the call and accepted a forgery — came from *outside* the decision. Coverage is not a knob; the budget was the thing to change.

So the work is sharded instead. `tools/fi_instruction.sh --shard I/N --report FILE` sweeps 1/N of every configuration's bytes (core-slices `I-1, I-1+N, …` of the `JOBS*N` the run would otherwise use), and a shard-aware form of the tool's own witness checks each slice: every offset recorded must lie in a covered range and belong to a slice the invocation owns, and each range must have yielded exactly the offsets it owns — a shard cannot sweep another's bytes, skip its own, or sweep a stride the map does not have. `tools/fi_instruction_verdict.py` then reproduces the unsharded verdict from the shards' reports and **refuses an incomplete sweep**: one report per shard exactly, every shard agreeing on the region's size, the summed scanned counts equal to it, no accepting fault inside the decision in `hardened`/`ultra`, and the `bits` model's opt-out control still breakable inside the decision (the totals are printed but not compared). A missing shard is a failure, not a smaller sweep. `Deep checks` runs it as a twenty-way matrix (`wide-sweep`), each shard uploading its numbers, with `wide-verdict` doing the arithmetic.

Measured locally: an unsharded `--quick` run and the three shards of `N = 3` agree exactly — 9+8+8 = 25 of 25 bytes per hardened configuration and 6+6+6 = 18 of 18 for the opt-out build, each shard's witness clean; the verdict passes on all three reports, fails on two of three with the missing-shard hint, and fails on a report carrying an accepting fault inside the decision. A full-mode shard (`1/6`) sweeps exactly a sixth of each configuration (hardened 1074 of 6442, plain 833 of 4995, ultra 1935 of 11609) and the unsharded `--quick --bits` path is unchanged.

### The residue control had to move into the frame it measures, and the exit codes needed the repository's reading

CI's `stack residue (advisory, ultra)` job went red on the commit that lowered the tool's thresholds, and both causes were the reading of a control rather than a finding about the crate:

- **The split positive control was planted into its own function's frame**, which lands inside the painted window only if the compiler assigns it there. On the development host it does; on CI's toolchain it did not, and the tool reported `FAIL: the split positive control -- the key's first and last four bytes ... was NOT found` while the 32-byte and 7-byte plants were found — a control that could not run, indistinguishable in that wording from a scan that cannot see. The three plants are now written into the frame `paint()` returns a pointer into, which *is* the scanned window, so their presence is a property of the construction: the found offsets are the plant offsets (`16`, `128`, `16`) instead of an accident of frame assignment, and both configurations report all three controls found at rc 0 (measured twice).
- **The CI steps let exit 1 fail a step**, although 1 is this repository's "measured, findings reported" code — the one `verify.sh` already reads as ADVISORY, and the one the job's own comment says the default build is *expected* to produce. Both steps now follow the convention (`0` clean, `1` reported, `3` could not run, anything else a failure) and their warnings distinguish "a control did not take, so the measurement is void" from "residue reported", with the matching lines copied into the run summary.

### A self-audit round: what the last commits' own guards were hiding, and the CI job that was eating its budget

Five adversarial passes were pointed at this tree — at the guards the previous two commits had just added, at the seven text-scanning helpers, at the feature matrix and the MSRV, at every claim against the code, and at the API's untouched edges — with one instruction: work from the source rather than from any audit report, and mutate only in copies outside the repository. The ones that mattered were in the new guards.

**The guards this round added were themselves bypassable** (each measured, exit 0 before the fix):

- **Kani's count guard counted source lines.** `#[cfg(any())]` above twelve of the thirteen `#[kani::proof]` harnesses left the count at 13, `tools/check_kani_cfg.sh` green and Kani verifying **one** harness — while the stage printed `all requested checks passed`. The stage now parses Kani's own summary (`N successfully verified harnesses, …`) and requires N to be at least the committed count, and the harness parser (`tools/kani_shards.py`, which the cfg gate uses too) rejects a harness whose attribute run carries a `cfg` at all: no harness has one — the module is `#[cfg(kani)]` in `lib.rs` — so any occurrence is an edit that must change the rule rather than a shape to count silently.
- **`fi_instruction.sh`'s per-shard guards were tautologies**: `offs` and `expected` were the same expansion of the same list, and the driver compared *counts* against a list written from the same source, so truncating every symbol range to four bytes passed both models while the sweep no longer covered the decision function. The driver now re-derives the ranges independently (`objdump -h` + `nm -S`, in shell), `cmp`s them against each shard's own list, and requires every byte of every range to have been swept; three mutations that used to pass now exit 3.
- **`tools/ctgrind.sh`'s own positive control could not detect the `-C debuginfo=2` removal** — it planted its leak in `decrypt`, a shape caught with or without the flag — so the flag's effect was witnessed by nothing. It now also plants an `#[inline(always)]` helper called from `accept_or_reject` and requires the report to *name* it; removing the flag fails the tool.
- **cross-exec's emulator identity check** closes the `/bin/true` misconfiguration (measured) but not a wrapper that impersonates QEMU on stdout (measured); its comment now says exactly that, and why no cheap layer is sound here — the per-architecture test sets legitimately differ between host and guest.
- `tools/stack_residue.sh`'s threshold comment quoted a 64-byte control pattern and seven cases the array does not have. Recomputed on the real patterns (32 bytes, nine cases) the split rule's false alarm is ~1 in 3,200 and the rejected 4-byte rule ~1 in 11 — the decision stands, the arithmetic did not.

**The text scanners had five measured ways past them**, all closed in `tests/`: nested block comments counted as code in three of the seven copies (a wipe could be commented out with `/* /* */ … /* */ */` while every count stayed); a `#[cfg(test)]`-attributed statement — or a second `#[cfg(test)] mod` planted after the real test module — leaving the shipped artifact while the counts stayed; `cfg_attr(all(), cfg(any()))`, an inner `#![cfg(any())]` and `not(true)` past the constant-`cfg` guard; seven standard `div`/`rem` method names missing from the division tripwire; and `decision_scope`'s `Cfg` mode feeding literal payloads into its brace matcher, which moved the cut.

**The long-row tamper sweep was wrong twice.** Both ~1 MiB rows were excluded on a per-position cost claim off by ~20x (a position is eight decryptions — ~0.8 s in a debug build, not ~17 s), and nine fixture rows with `aad_len` 191–257 had **no AAD tamper sweep of any kind**: the message sweep's cap and the AAD sweep's cap are different fields' caps, and those nine fell outside both. It now carries two explicit per-field rules — the message field of all 18 rows with `msg_len > 300` (298 positions, 2384 comparisons) and the AAD field of all 12 rows the exhaustive AAD sweep cannot reach (72 positions, 576 comparisons), with a measured row-level cap above 100 000 bytes. The audit's bit-4 mask on `msg[60000]` and an AAD tamper on one of those nine rows both fail it now, and neither did before.

**Claims the code contradicted**: the tamper-coverage sentences in `README.md` and `tests/README.md`; `k_out`'s `pure`-build figure in `SECURITY-ANALYSIS.md`; `Cargo.toml`'s packaging count (101 of 110 tracked files, with the arithmetic written out); `scrub_stack`'s rustdoc attributing the residue to "the committed 4,096-byte scan" — the committed tool searches 1 MiB for the master key and `locked`'s tag only, and that scan was an audit probe; `Cargo.toml`'s and `README.md`'s `no_std` recipe, which called `hardened,dual-mac,locked` "the equivalent list" when it is `ultra` **minus the witness** (the witness hangs off the `ultra` feature *name*, so no feature list can reach it on a target where `ultra` cannot build); the older changelog entry that still priced the salamander at `2^520`; and the coverage job's comment, whose 95% floor is **two lines** away from what the command measures (95.07% of lines on a fresh run), not "deliberately loose".

**The edges.** `decrypt_in_place_detached`'s refusal wipes the caller's whole buffer before returning a length error — a deliberate contract this repository chose when an earlier audit asked for the unconditional failure wipe — but nothing priced it: measured, refusing a 512 MiB buffer writes 512 MiB of volatile stores (35 ms) against 30 ns for `encrypt_in_place_detached`'s identical refusal, so the guard that exists to reject an oversized input before touching memory is `O(n)` on that path. The doc now says so. `Key`, `Plaintext` and `LockedKey` gained the `Eq` marker their constant-time `PartialEq` impls were missing. Everything else probed clean: a 4000-round panic hunt over every entry point, allocation failure returned rather than aborting under `RLIMIT_AS`, entropy denial under seccomp (with `dest` zeroed and no bytes in the error), wipe-before-free observed at dealloc time, `locked`'s accounting against `/proc/self/smaps`, in-place aliasing and length edges, 26 feature combinations, and the MSRV 1.85 claim verified with the real toolchain.

**The CI line the round also followed.** Nothing on `main` had failed — the two red marks were *cancelled* runs, which is `deep.yml`/`formal.yml`'s documented supersede-on-push behaviour — but the scheduled `wide audit (scheduled)` job had spent **2 h 47 min** in the instruction sweep alone (measured at 5.4 minutes on a 32-core host) inside a single 300-minute budget, with the full Miri suite and the fuzz soak still queued behind it. The arithmetic was already lost: the Miri suite alone measures **61 minutes** on a 32-core host (all 50 library tests under Tree Borrows, single-threaded, so a hosted runner needs about the same), and the sweep had not finished at 2 h 47 min — the job's contents sum to well over four hours against a five-hour budget, which is a cancellation by construction rather than bad luck, and exactly what the Monday cron has shown before. The job is now two: `wide` (reference differential + ASan + the sweep) and `wide-miri-fuzz` (Miri + the fuzz soak), each with its own `timeout-minutes` and running in parallel, and `Deep checks` already instantiates both. **And the sweep itself needed a third fix, measured after the split**: on a hosted runner the *full* region does not fit even a job of its own — `Deep checks` #183's sweep had not finished after 2 h 47 min and died with the job at five hours, while the decision region alone (`--quick`) measures 80 s on two local cores. The schedule therefore runs the whole symbol-mapped region — the shape that found the six accepting faults in `decrypt`. **This paragraph described an intermediate design for a few hours**: a `workflow_dispatch` input named `full_sweep` ran the full region while the schedule ran `--quick`. That was a coverage reduction, and it was replaced by the sharding entry at the top of this file, which restores the full region to the schedule and splits it across six jobs [superseded — twenty, see the entry at the top of this file]; no such input exists in the workflow.

**Verified**: `cargo test --release` and `--features ultra` green; `cargo fmt --all --check` clean; `cargo clippy --all-targets --all-features -- -D warnings` clean — the previous commit was pushed with three clippy lints in it (`doc_lazy_continuation`, `too_many_arguments`, `question_mark`), which is what turned the lint job red and what this entry's commits fix; `tools/gate_selftest.sh` 11/11; `tools/check_kani_cfg.sh` PASS at 13 harnesses and exit 1 on the gated mutant; and every closed bypass carries the mutation that used to be green.

### A fifth third-party pass, line by line over `92c85ad`: seventeen findings adopted, two answered, and four the round found by itself

The report (a fifth, independent, line-by-line pass, delivered as
`XChaCha20-BLAKE3-SIV_独立逐行审计报告_92c85ad.md`) came back with the cryptography
clean by its own independent measurements — 5,411 differential comparisons against a self-written
reference across three configurations with **0 mismatches**, the witness's independence confirmed, 19/19
Kani harnesses with no vacuity — and one release blocker, seven HIGH items and eleven MEDIUM ones in the
verification apparatus and the documents. Every item was reproduced here before it was accepted, and
every fix was verified in both directions: the mutation must fail, the clean tree must pass. **No item
changed a byte of the wire format, and none was a defect in the construction.**

**Verification devices that were weaker than their claims — all reproduced, all closed**

* **ctgrind could not see a branch inlined into the decision** (HIGH). The suppression file matches on
  the innermost frame by symbol, and `tools/ctgrind.sh` built without debuginfo: a secret-dependent
  branch in a helper marked `#[inline(always)]` and called from `accept_or_reject` was attributed to
  `accept_or_reject` and suppressed, so the tool printed PASS. Reproduced, then fixed with
  `-C debuginfo=2` in both build sites (the flags are otherwise unchanged): the same probe now exits 99
  and names the inlined helper, the same tree without the flag passes again, and the clean tree reports
  the same single suppressed decision as before. This was the round's most important item — that recipe
  is this repository's principal mechanical constant-time evidence.
* **The `ultra` witness's agreement could be made vacuous by overwriting its operands** (HIGH). Inserting
  `witness_tag.copy_from_slice(&computed_tag);` before both comparisons left the whole `ultra` suite
  green at 128/0/7. A new source-shape guard requires that the binding the witness result arrives in is
  *mentioned nowhere* between the witness call's terminating `;` and the agreement — a write of any
  spelling has to name its target, so "mentioned nowhere" is the deterministic form of "never written".
  Three adjacent variants were silent too (`computed_tag.copy_from_slice(&witness_tag)`,
  `witness_plaintext.copy_from_slice(...)`, and the third agreement site in `encrypt`, which the report
  did not name); all four now fail the guard.
* **`verify.sh --kani-only` passed with zero harnesses** (HIGH). Emptying `src/proofs.rs` made Kani print
  "No proof harnesses … found", exit 0, and the stage report a pass. The Kani stage now counts
  `#[kani::proof]` in the source, cross-checks that count against `tools/check_kani_cfg.sh`'s
  `COMMITTED_HARNESSES` (a disagreement is reported, not resolved), and greps Kani's own output for the
  zero-harness sentence. Explicitly requested → exit 1; implicit → exit 3, "could not run"; real run
  unchanged: `harness count: 13 … requirement: 13`, 13 verified, rc 0.
* **The tamper sweeps were exhaustive only up to 300 bytes** (HIGH). The report's injection — a
  branchless mask that clears `ct[60000]`'s bit 4 in `derive_tag` — reproduced exactly: that bit's
  tamper is *accepted* and the whole default suite stays green, and the reason is sharper than the
  report states: the only rows reaching byte 60000 are the large fixture's, and
  `pt_for(60000) = 235 = 0b1110_1011` has bit 4 **clear**, so masking it moves nothing (clearing bit 0
  instead is caught). The rows above the caps are now swept by
  `differential_long_rows_sampled_positions_are_authenticated` — all eight bits at the first two and
  last two bytes of each field, up to 16 evenly spaced positions, and bytes 60000/60001 where the field
  holds them, over 16 rows: 297 positions, 2,376 single-bit comparisons, each row anchored against the
  reference and required to round-trip untampered (+4.0 s in debug; the 1 MiB row stays out and is named
  in the docstring, one position costing ~17 s in a debug build). The docstrings and `README.md` /
  `tests/README.md` now state exactly that coverage instead of "every position".
* **The timing position screen could not fail for the leak it named** (HIGH). Its resolution (~24 ns/op
  on the reference host, at `|t| = 10`) is the same order as the tens-of-nanoseconds effect a
  byte-at-a-time comparison would produce: an injected early-exit comparison passes it, and the screen's
  own docstring already said so after an earlier round. The name and the opening claim were what
  remained: renamed to `timing_tag_position_screen_finds_no_gross_difference`, its docstring now leads
  with what the screen can and cannot establish, and `.github/workflows/ci.yml`'s blocking
  existence-check follows the new name. *Not* adopted: making the screen blocking. The CI job's own
  comment carries the measurement — two runs with no possible cause reported `t = 10.96` on a hosted
  runner — so sharpening this screen makes it unusable rather than stronger; the property is held by the
  clock-free gates (ctgrind above, `tools/fi_instruction.sh`, the source-shape pins).
* **A shadow constant made the comparison fold tautological** (MEDIUM), **`XSIV_ALLOW_UNLOCKED` could not
  be set to "no"** (MEDIUM), **`stack_residue.sh`'s threshold missed split and 7-byte residue** (MEDIUM),
  **`fi_instruction.sh`'s `nop` model had no scan-count guard** (MEDIUM), **cross-execution trusted the
  emulator's exit status** (MEDIUM), **the zero-test guard summed over the whole invocation** (MEDIUM),
  **`#[cfg(any())]`-deadened wipes survived** (MEDIUM), **the primitive census could be evaded with a
  function pointer** (MEDIUM), **`detect_avx2` read CPUID leaf 7 without checking the maximum basic leaf**
  (MEDIUM, a SIGILL on Sandy/Ivy Bridge, not a silent wrong answer). Each was reproduced as a mutation
  that left the suite green, and each now fails a named guard: `the_fold_accumulator_is_the_compared_value`,
  an `allow_unlocked()` that accepts only `1`/`true`/`yes` and prints `SKIPPED [<test>]` for every skip
  (matrix: unset/`1`/`0`/empty/`TRUE`/`maybe`), a split rule (two runs totalling ≥8 bytes) plus 7-byte and
  split positive controls — a global 4-byte threshold was measured at ~1 false FAIL per 12 runs over the
  1 MiB paint region and rejected in the comment — per-shard and driver-level scan-count guards, an
  emulator identity check (basename `qemu-*` **and** a QEMU-mentioning `--version`) plus a per-binary
  `test result:` requirement, per-target counts for every suite invocation, a recursive constant-`cfg`
  rejection over `src/lib.rs` and `src/witness.rs`, a census that requires every counted primitive to be
  *called* (never taken as a value), and the standard CPUID maximum-leaf guard.

**Documents that said something false**

* **The stack-residue list omitted the whole 32-byte `k_in`** (HIGH). Measured again here (4,096-byte
  round trip, default build): `k_in` 32/32 bytes, `enc_key` 16/32, `enc_key ‖ enc_nonce` 16/44, `k_out`
  4/32; under `pure`, `k_out` 16/32; `ultra`/`dual-mac` clean. The README bullet, `SECURITY-ANALYSIS.md`'s
  residual entry and `scrub_stack`'s own rustdoc now list the whole derived key — attributed as
  `src/lib.rs`'s `blake3_keyed_multi` comment already attributed it (the dependency's by-value
  temporaries, not a frame this crate can name), which the first draft of this correction got wrong. The
  README also said "a full 44-byte `enc_key ‖ enc_nonce`"; it is a run, 16 of 44 on that scan, and the
  quoted crate claim is now scoped to the copies the crate can *name* rather than reading as "nothing
  derived survives".
* **The salamander was priced `2^264` too high** (HIGH). "The cheapest route we can see is the `2^520`
  search over the tag space" is wrong: equal `k_out` first (a ≈`2^128.5`-key birthday) reduces the
  different-message completion to a **256-bit inner-digest equality** — choose `M₁`, which *chooses* the
  tag by construction, so only the digest is searched, at ≈`2^256` candidates: the key-search level, the
  same 256-bit object as every other route in these documents. Corrected at every live site
  (`SECURITY-ANALYSIS.md`'s Thm 2 bullet, §4.5's two table rows, §5 row 17, §8.1, the preambles and
  closings; `README.md`'s table row, its prose bullet and its security-level summary; `AUDIT-RESPONSE.md`
  §1.C/§2/§4; `src/lib.rs`'s four rustdoc sites). The distinction kept throughout: this is a priced
  *route*, not a proven *bound* — the row said "not analysed", and it now says what is missing is a
  bound. Every remaining `2^520` in the tree is a tag-guess/forgery number and stays.

**The one release item was documentation, not a defect** — the crate is not on crates.io (404, re-checked),
so the README's two `version = "0.1"` snippets pointed at nothing. Both now say so and give the `git`
line that works today, and `[package.metadata.docs.rs] features = ["ultra"]` was added because a default
`cargo doc` renders neither `locked` nor `random` (measured both ways). Publishing to a registry is an
irreversible outward-facing step that belongs to the maintainer, not to CI; the release job
builds and attaches three configuration bundles to a GitHub Release per green push, and
produces no `.crate`.

**What this round found by itself, beyond the report**

* **`non_test_source()` truncated at the first line of `mod tests {` in six test files** — so production
  code appended *after* the test module (legal Rust, compiled in normal builds) was invisible to every
  scan those helpers feed: a helper holding `chacha20_keystream(key, 7, nonce, …)` and called from
  `encrypt` left `tests/security.rs` 4/4 green. All six now brace-match the module's body and blank it
  rather than deleting lines (so failure messages keep pointing at real lines); `decision_scope.rs:952`,
  `security.rs:1184`, `construction_inventory.rs:335`, `ultra.rs:416` and `locked.rs:1242` each fail on an
  appended probe that every one of them used to miss, with the old cut as the control. The same
  truncation survived in `tests/variable_latency.rs`'s three inventories and was closed there too.
* **`src/lib.rs`'s `refuse_skip` still read `XSIV_ALLOW_UNLOCKED` with `is_ok()`** after the test-side
  parser was fixed — the same "the refusal cannot be requested" defect the report opened, one file over.
* **The control-flow census drifted 38 → 39** when the CPUID guard went in; the table and
  `tests/README.md`'s row were moved together, which is what that table is for.

**Verified here**: `check.sh --fast` rc 0 (83 s) and, with `--ctgrind --tools --kani`,
`verify.sh` — stages 1–4, Kani 19/19 with the new count guard, ctgrind, the mutation campaign (all
mutations caught) and the fault-injection campaign, plus the tool gates — the suites green in each
configuration the guards are compiled under (lib 50, security 16, differential 7, decision_scope 7,
locked 11, ultra 8, counter_range 4, variable_latency 3). Each adopted item carries the two-direction
experiment in this entry. **Not run here**: the 4000-vector wide differential, the Miri Tree-Borrows
sweep, the fuzz soak and the cross-execution matrix (all part of `Deep checks`, whose dispatched run is
still in its instruction-level sweep at the time of writing: ten of eleven jobs green, the ASan step that
used to fail among them).

### Deep checks was failing on the one job that only the schedule runs, and a doctest was why

The weekly scheduled audit — `wide audit (scheduled)`, the job behind the Monday cron — has been
failing in **`AddressSanitizer over the whole suite`** with `Process completed with exit code
101`. Measured in run `38245121255` (2026-10-12) and reproduced on the development host:
`RUSTFLAGS=-Zsanitizer=address cargo +nightly test … --doc` cannot link
**`src/lib.rs - decrypt_bounded (line 3058)`** — `undefined symbol: __asan_memcpy` and the rest
of the sanitizer runtime — and exits 101. The cause is that rustdoc builds a doctest as its own
crate and does not put the sanitizer runtime on that link line.

That example is a **running** doctest (a plain fence, added in `ce81ecb`), the only fence in
`src/lib.rs` that is neither `no_run`, `ignore` nor `text` — so the step could not pass, and
nothing said so: the per-push runs skip `wide` (its condition is `schedule ||
workflow_dispatch`), and a skipped job still leaves the run green, which is why the workflow
badge read "passing" until the schedule ran it. The step now passes `--tests`, so the lib's own
tests and every file in `tests/` are sanitized while the doctest — which still runs on every
push, inside the per-push `test` job's `cargo test --release -- --skip timing` — is not linked
here. Verified on this host both ways: with `--tests` the step exits 0, and the doctest phase
alone under ASan exits 101, which is the CI signature.

The job's other steps were exercised locally while diagnosing it: the multi-core fuzz soak
(32 workers, ~220k executions each, no crash artifact), the full instruction-level sweep (its
`nop` summary is the documented `opt-out 17 / hardened 1 / ultra 0`, all outside the decision),
and the whole ASan suite after the fix. Not run here: the Miri Tree Borrows sweep over the full
library (hours) and the 4000-vector differential.

### An independent line-by-line round: two false claims, and one the audit itself introduced

A fresh, adversarial line-by-line pass over the whole tree — deliberately independent of the
previous rounds' own summaries, with every comment and doc sentence treated as a hypothesis
rather than as evidence. It ran as nine parallel audits, **two of which completed** and seven
of which were cut off by an upstream account restriction and by local database contention; the
areas that lost their auditor were then reviewed as a diff. **No wire-format change.**

**Found and fixed by the two audits that completed:**

- **`src/lib.rs` claimed the stack scan exists as a *unit test*.** `derive_enc`'s doc said
  "`tools/stack_residue.sh`'s method, **run as a unit test**" and "the unit test exists as a
  regression check"; there is no such test — not in `mod tests`, not in `tests/`, not in
  `src/proofs.rs`, and `git log --all -- tests/stack_residue.rs` is empty (a path named in an
  even earlier revision and never created). The scan ran from a scratch copy with crate
  internals precisely because neither `enc_key` nor `enc_nonce` is reachable from the public
  API, which is what the tool's own closing note says. Both sentences now say that, and say
  explicitly that `cargo test` has no case that can search for those two values.
- **`decrypt`'s documented peak ignored `ultra`.** `alloc_zeroed`'s doc and `decrypt`'s said
  "twice the message" / "a buffer as large as `ciphertext`"; under `ultra` a **third**
  ciphertext-sized buffer is allocated for the witness's plaintext. Both now name it.
- **`src/proofs.rs`: four harnesses carried no `#[kani::unwind]`** and therefore no unwinding
  assertions, relying on undocumented CBMC behaviour. Checked against the pinned CBMC 6.11.0
  that they were not *vacuous* (concrete-guard loops are fully unwound with or without the
  bound), but a future symbolic-trip loop would have hung instead of failing; all four now carry
  a bound (one re-verified SUCCESSFUL under Kani, 36 s). Also corrected there: a false claim
  that two chunk stores cannot fit at 16 bytes, a stale per-harness timing, a stale count of the
  permutations an end-to-end harness costs, and two over- and under-claims in the module header.
- The same pass confirmed **no Kani harness is vacuous** — checked one by one against what each
  assertion would accept (a constant-returning `derive_tag`, an ignored key, a truncation at 40
  bytes, a missing tail-block advance all fail somewhere) — and found the per-harness premises
  sound.

**One wrong claim introduced by this round's own unfinished work**, caught while reviewing it:

- `performance.md` had been made to say the allocating API costs "**4.0-6.9% across the seven
  tabulated sizes**". Re-derived from the campaign's raw per-pass output (the median-of-three
  rule the file documents), the seven cells are +6.9, +4.6, +4.0, +4.4, +5.2, +5.5 and **-5.3%**
  at 64 B — the allocating API measured *faster* there, inside the file's own noise floor. The
  text now gives the range for the six sizes from 256 B up and says what 64 B actually is. (The
  precise medians added beside it — `1.247 → 1.546` at 256 B and the rest — were checked the
  same way and are correct.)

**From the seven areas whose auditor was cut off** (reviewed as a diff, mechanically verified —
the tree is `fmt`/`clippy`/rustdoc clean and all suites pass — but the injections their comments
describe were not re-run):

- `tests/differential_reference.rs`, `tests/decision.rs`, `tests/mac_commitment.rs`: the
  tamper sweeps now flip **all eight bits** of every position rather than one fixed bit per
  byte (the docstrings claimed the exhaustive form; the sweep was one bit in eight) — of the
  rows below the size caps this entry left in place, which the round at the top of this file
  then closed with a deterministic long-row sweep (the rows above the caps were left to
  random sampling here, and the third-party report on `92c85ad` priced that gap) — and
  `tests/security.rs` asserts per-byte forgeries and adds a **counting global allocator** so
  `decrypt_bounded`'s "the bound is checked before the allocation" is observable rather than
  inferred from the error variant.
- `tests/locked.rs`: `deny_debugging`'s three environment-dependent exits are now refusals
  unless `XSIV_ALLOW_UNLOCKED=1` records the gap, the same convention as `lock_or_skip` — a
  `deny_debugging` changed to `Err(-1)` used to land on one of them and print `ok`.
- `tools/stack_residue.sh` gained a **positive control for the scan itself** (a planted key copy
  the scan must find): a scan reading the wrong memory printed the same PASS line as a clean
  measurement, and the false-positive control cannot catch that because a scan that sees nothing
  produces no false positives either. Verified here: the planted 32-byte run is reported.
- `tools/kani_shards.py`'s harness parser now matches the attribute as a *line prefix* (so
  `#[kani::proof] // why` no longer vanishes) and **cross-checks that every attribute line
  produced a name**, turning any unrecognised shape into a loud error rather than a harness that
  is never sharded and never proven. Verified: `--count` 13, `--plan` consistent.
- `src/lib.rs`/`src/witness.rs` doc corrections (the L3.6 correlation sentence, the `MAX_MSG_SIZE`
  const assertion, `locked`'s availability and `deny_debugging` scope, `lock_range`'s page
  rounding and its un-rolled-back `mlock`); `tests/decision_scope.rs` and friends refined the
  source-shape scanners' function-definition skip to a name-aware rule; `tools/gate_selftest.sh`
  now requires `stack_residue.sh`'s own could-not-run reason, not merely exit 3.

### The v7 pre-emption round: code defects, tests and gates that could not fail, and the forgery term

A seventh audit round (`audit_v7` and a fresh line-by-line report) was in flight while this round
ran; this closes what it had found before it published. Its own full report of `5a48def` records
**0 open findings**, so everything below is either from its working notes or found while verifying
them against the tree. **No wire-format change.**

**Code defects** (each verified against the code, fixed, and checked with an experiment):

- **`lock_range`'s rollback left pages non-dumpable.** When `madvise(MADV_DONTDUMP)` failed the
  function munlocked and returned `Err` — but a partial call can already have flagged the VMAs it
  walked, and `VM_DONTDUMP` is sticky, so a refused lock could leave a buffer `unlock_range` never
  sees permanently out of core dumps. The failure branch now restores `MADV_DODUMP` over the same
  range first. Verified against `VmFlags`: before, `Err(-12)` with `dd` set; after, `Err(-12)`
  with `dd` clear.
- **`/proc` descriptors were opened without `O_CLOEXEC`** (`open_ro`), so a fork/exec from another
  thread between the open and the read could inherit one. Added — `0o2000000`, checked against the
  platform headers and the `libc` crate for x86_64 and aarch64 — and visible in the release
  disassembly as `openat(…, 0x80000)` at both call sites.
- **`ultra`'s rejection paths in `encrypt` left the computed 65-byte tag unwiped**, though they
  wipe `k_in`/`k_out`/`enc_seed` and the ciphertext. It is the KDF's input, and secret-derived; it
  is now wiped on both the `decision0` and `decision1` branches, with a scratch test that observes
  it.
- **`stack_requirement_bytes()` under-reported the `dual-mac` need.** It returned 16 KiB, which is
  the `scrub_stack` *frame* alone (16,408 bytes in a release build); the ordinary frames around it
  were another ~10 KiB — a 4 KiB round trip overflowed a 24,576-byte thread and fitted in 26,624.
  It now reports **32 KiB** (that need with margin), and its doc says what the number covers, what
  it excludes, and that the measurement is a release one. `README.md` and `performance.md` were
  quoting 16 KiB as if it were the budget; they now give the frame and the budget separately.

**Tests that could not fail** — each reproduced by injecting the fault into a throwaway copy, then
shown red after the fix:

- `tests/decision_scope.rs`'s fold-shape test asserted substrings, so `acc |= x;` →
  `acc |= x & 0;` (a constant fold) passed every configuration; the fold is pinned line by line now.
- The `ultra` witness agreement was pinned only by counts and substrings, so a witness whose tag
  ignores the AAD plus both `witness_ok` blocks rewritten to `subtle::Choice::from(1)` passed
  everything; each block's *return value* is pinned now.
- The default build never pinned the second gate's operands, so
  `second_gate_comparison(&computed_tag_copy, &computed_tag_copy)` was accepted by the whole default
  suite; both call sites are pinned.
- Deleting `zeroize_array(&mut enc_key);` from `encrypt` was undetected by all four test files and
  all 50 lib tests; every named secret buffer is now asserted wiped, per entry point.
- The per-position tamper sweeps asserted only `is_err()`, so under a tag computation broken to hash
  an empty message they passed *vacuously* — the only two green tests. Each sweep now authenticates
  the untampered row first.
- `tests/construction_inventory.rs` was a count tripwire (swapping `block0` for `block1` in the
  derivation stayed green) and counted *lines* rather than occurrences; both fixed.
  `tests/counter_range.rs`'s census skipped any line containing `fn `, so a one-line function hid a
  call — the auditor's suggested rule does not close it, a name-aware skip does.
- `tests/locked.rs`'s `XSIV_ALLOW_UNLOCKED` skips and two of `tests/ultra.rs`'s kernel-refusal skips
  now print the `SKIPPED (allowed by …)` line their sibling branches already printed.
- `tests/ctgrind.rs` was a no-op outside valgrind that still reported four `ok`s: its tests are now
  ignored except in the static build `tools/ctgrind.sh` makes, and assert a live valgrind
  client-request path when they do run. `tools/ctgrind.sh` was re-run end to end afterwards.
- `tests/timing.rs`'s tag-position screen could not fail for the leak it names (both classes were
  mixtures over the first-mismatch position, because the received tag feeds the KDF); it now
  encrypts an empty message, which makes the two classes a clean byte-0-vs-byte-64 mismatch. And
  `ci.yml` gained a deterministic blocking step that both screens still *exist* in a release build.

**Gates that could not fail** — each shown able to be neutered, then pinned by a new self-test check:

- `tools/fi_instruction.sh`'s `nop` model could not tell a blind detector from a healthy one:
  blinding every `is_err()` assertion in `tests/decision.rs` produced a byte-identical all-zero map.
  It now runs a **sensitivity control** — a scratch copy with a forced accept, whose forgery the
  decision test must report — before any sweep verdict.
- `tools/mutation_check.sh`'s ctgrind row re-implemented the check instead of running
  `tools/ctgrind.sh`, so replacing the tool with `exit 0` left the row green; it now execs the
  shipped tool (keeping `--no-default-features`, the configuration where the planted leak is visible
  at all).
- `tools/check_kani_cfg.sh` passed with `src/proofs.rs` emptied; it now requires the harness count
  `tools/kani_shards.py` derives to be at least the committed 13, and plants its control inside that
  module.
- `tools/stack_residue.sh` pushed its own snapshot frame — and a `Vec` — into the painted region
  before reading it, so the *shallowest* frames (the freshest residue) were what it overwrote: a
  planted 32-byte copy was visible to an in-place scan and 2 bytes to the snapshot. It now scans in
  place, and finds the plant. Its master-key threshold also dropped from 16 to 8 bytes, so a 12-byte
  run that printed `master: 12 B` now fails instead of passing.
- `verify.sh`: the cargo-test stages had no ran-count guard (emptying a test file left them green);
  `--deep`/`--all` omitted CI's `cache_profile --trace` and `stack_residue --ultra`; a
  `stack_residue` finding could never fail a run even under `--deep`; an exported
  `XSIV_IN_GATE_SELFTEST=1` silently removed verify.sh's own control; and `FUZZ_SECONDS=08` died
  mid-stage. All five fixed, with `tools/gate_selftest.sh` checks that pin them — and its older
  checks now require the guard's own reason, not merely a non-zero exit.

**Claims and mathematics:**

- **The per-query forgery probability was priced only at `2^-520`** (`SECURITY-ANALYSIS.md`'s hop 5,
  the DAE bound, §4.5's table and §5.1; `README.md`'s concrete bound). A query computed *offline
  under a guessed key* is accepted with probability `≈ 2^-256` — the same 256-bit `subkey` object
  the commitment rows were corrected to — so the per-query term is `2^-256 + 2^-520` and the
  multi-key forgery term is `Q·q·2^-256` (`2^-192` at `Q = q = 2^32`, where the document had
  `2^-456`). The *strength* headline, `min(2^256, 2^520) = 2^256`, is unchanged.
- The claimed **L3.6 separation did not separate** the `v0.2` tag: it keyed the hash with `D(K)`
  while the message carried the master `K`, so the composed map is not identically zero. The example
  is scoped to the key-dependent-input shape it does separate, and the gap now rests where it
  belonged — on the reduction-impossibility argument, labelled as such.
- The **context route's obstruction was misattributed**: a cross-nonce `X` collision is still a
  `2^128` birthday; what blocks the completion is that a nonce change also moves the derived
  keystream, unless the KDF itself collides at `≈2^-352`. `README.md` and §4.10 now say so.
- **"success ≈ 0.63"** is `P(at least one second key)`; the single-output game is `≈0.368`. Both are
  stated where the number appears.
- The MITM row's "`2^128` time with `2^128` memory" does not hold for a single target; qualified.
- Plus: `N[16..24]` keys the *derivation* block, not the message cipher's nonce; the fault sweeps
  are one chosen bit per byte, not "every single-bit corruption"; `SECURITY.md`'s "one tolerated
  secret-dependent decision" is scoped to the AEAD path (the crate header names three, and `locked`'s
  `check_integrity` is a fourth that ctgrind never executes — `tests/ctgrind.rs` has no `LockedKey`);
  `deny_debugging` issues two `prctl` calls, not one; the two fault-total runs are labelled so they
  cannot read as a disagreement; and a dozen smaller comment claims (the `vpbroadcastd` count, an
  inverted binomial tail, "every bit position", "a collision in a permutation", the `Plaintext` doc
  attached to the wrong test, the witness's buy-list scope, a `stack_requirement` measurement, a
  weekly-vs-nightly comment).

**Coverage and packaging:** the fuzz target now exercises a second key and nonce (a key-ignoring
build used to survive 275,209 executions), a non-empty-AAD arm, the empty↔non-empty AAD swap, and
`decrypt_bounded`'s two arms; the benchmarks assert correctness before timing rather than only
rejecting `Err`; the round trip's throughput label is `2*size`; `Cargo.toml` gained a
`package.include` list (the published crate was shipping `.github/`, the internal audit documents
and `mutants.out/` — 108 files, now 20); `deny.toml`'s comments match the 12-crate non-dev graph it
actually checks; and `deep.yml`'s "every night" became "weekly" (its cron), its tool versions are
pinned, and its scheduled fuzz run gained the witness-symbol check the other two already had.

### The v5 verification pass: a scale model of the commitment bound, a third silent exit, and a route's name

A fifth audit pass (`audit_v5`) independently verified the three commits above. It re-derived the
corrected commitment bound and confirmed it with a **scaled-down experiment** — truncating
`subkey` to T bits so the whole (now `2^T`) key space can be enumerated for keys that open a given
ciphertext. At T = 12, twenty trials give an extra-key mean of 1.15 and P(≥1 second key) = 0.65; at
T = 16, ten trials give 1.20 and 0.90 — against the corrected `≈ 1` and `≈ 0.63` (`1 − e⁻¹`).
Per-candidate hit rates measured `2.8·10⁻⁴` (T = 12) and `1.8·10⁻⁵` (T = 16) against `2^-T`: the
**state** route's order, not the tag's. Its per-hunk reading of the diff found no defect in the
three commits and confirmed every claimed fix by injection. Two things it did change:

- **A third silent exit in `tests/locked.rs`'s refusal arm.** The fix that made an unexhaustible
  allowance loud covered two branches — an unlimited or unreadable limit, and the loop that runs
  out of headroom — and missed the **per-key probe** between them: if the baseline charge is
  already within a page of the limit, `LockedKey::new(&KEY)` fails, the test printed `SKIPPED` and
  returned, and libtest reports `ok`. The auditor reached it with
  `prlimit --memlock=1024:67108864`, a 1 KiB soft limit under which a single 4 KiB lock fails, and
  no `XSIV_ALLOW_UNEXERCISED_REFUSAL` set. That branch is now loud on the same terms as its two
  siblings, and the comment that claimed this file had two such exits now says three.
- **The `2^-520`-per-candidate route has a name.** It was written as "the second key's tag
  computation landing on the published tag" — which is the name of the *union* event, and that
  event is `≈ 2^-256` per candidate, because the `subkey` route is one of its members. The `2^-520`
  belongs to the **pure tag-collision** route: a candidate whose `subkey` misses and whose tag
  nonetheless lands on the published one (the expected `2^-264` other preimages of the tag over the
  whole `2^256` domain). Renamed in all eleven places that gave that figure the union's name, with
  the distinction spelled out at the main one.

### The acceptance report's 28 findings: two tests a comment could satisfy, a stage that could not fail, and drifted claims

A third-party **acceptance** report on `b418e17` (28 findings) found **no high or medium security
defect and nothing in the implementation**. Its two "medium" items are documentation/evidence
consistency, its three "medium-low" items are tests whose assertions a comment can satisfy and a
verification stage that can pass while checking nothing, and the rest are comment/count drift.
All of them are disposed of here; the report's own severities are used as the headings.

**Test strength — the two 中低 holes, each reproduced by injection into a copy and then fixed with
the same comment-stripping scanner `tests/decision_scope.rs` and `tests/counter_range.rs` already
use:**

- **`tests/ultra.rs`'s `scrub_stack` count could be satisfied by a comment.** `body_of` sliced the
  raw `include_str!` text, so replacing one real call site with
  `// scrub_stack(); (planted)` left `scrub_stack_is_called_at_every_entry_point` green — and
  `scrub_stack` has no behavioural signature, so that count is its only existence witness. Every
  source-shape assertion in the file now reads a comment-stripped, string-blanked view (five
  tests; the one that asserts on *documentation prose* deliberately still reads the raw text, and
  says why). The injection now fails with `must contain 3 scrub_stack(); call sites, found 2`.
- **`tests/locked.rs`'s text-presence assertions likewise** (`unlock[0].contains("if ok(u) {")`
  and its five siblings, plus `brace_blocks`). Making the `munlock`-failure path restore
  `MADV_DODUMP` unconditionally — the exact regression those assertions exist to catch — left
  `the_dump_advice_is_issued_on_the_right_range` green. Now it fails, with the same scanner.
- **The refusal-lock test no longer skips silently.** On a host whose `RLIMIT_MEMLOCK` is large
  enough (or that holds `CAP_IPC_LOCK`) the allowance could not be exhausted, so the test printed
  `SKIPPED` and returned — and under libtest's captured stderr that `ok` is indistinguishable from
  a test that really exercised the refusal path. An unexercised refusal path is now a **failure**,
  with `XSIV_ALLOW_UNEXERCISED_REFUSAL=1` as the explicit opt-out for a host that genuinely cannot
  exercise it (`tests/README.md` documents it).

**A stage that could not fail (中低): `verify.sh`'s Miri stage had no "tests actually ran" guard.**
libtest prints `test result: ok. 0 passed; … N filtered out` and **exits 0** when a filter matches
nothing, so a renamed or `#[cfg]`-ed-out test would have turned the whole UB stage into a pass that
checked no code. Every Miri run now goes through a wrapper that reads the summary line and requires
at least the number of filters named (`tools/ctgrind.sh`, `tools/tsan.sh` and `tools/fi_check.sh`
each already carried an equivalent); the same guard was added to the five filtered Miri steps in
`deep.yml`. `tools/gate_selftest.sh` gained a third check that runs the fault campaign under a
`cargo` stub which *succeeds* and reports zero tests, so deleting `fi_check.sh`'s own guard now
fails the self-test — the auditor had shown that deleting it was invisible.

**The two "medium" documentation/evidence items:**

- **The README's performance summary contradicted `performance.md`'s own table.** It said the
  default build is "ahead of `XChaCha20Poly1305` on encryption from 256 B up (level at 1–4 KiB,
  where the noise floor is a tie)"; the table's `hardened enc` row is 1.25x / 1.16x / **0.87x** /
  1.02x / 1.25x at 64 B–16 KiB, and `performance.md` itself says the build "is the slower of the
  two around 1 KiB". 1 KiB is 13 % behind, well outside the stated 6.8 % median floor. The summary
  now reads ahead at 64–256 B, behind at 1 KiB, level at 4 KiB, ahead from 16 KiB up, and gives
  decryption's crossover as 16 KiB.
- **`mutants.out/` does not describe HEAD, while `tests/README.md` claimed the match was
  enforced.** The recorded coordinates are the run's (`mutants.out/diff`'s hunk headers and
  `unviable.txt` match the `a2a046d` tree; `accept_or_reject` has since moved — +231 lines at
  `ca5b8a8` and +262 at `e340df2`), and `tools/mutation_evidence.py` deliberately keys on
  `(function, genre, replacement, occurrence)` and never reads line/column — so the enforced
  invariant is the **mutant→outcome mapping**, not the coordinates. Regenerating the evidence would
  mean re-running the campaign, and rewriting the line numbers by hand would fabricate outcomes for
  sites that were never mutated, so the **claim**
  was corrected instead, in `tests/README.md` and in the tool's own docstring and messages: the
  mapping is what is checked, an external reader following a recorded line number lands in the
  wrong place, and only a fresh campaign re-syncs the coordinates.

**Everything else (低/信息), each verified against the code before the wording moved:** the README
and `performance.md` said the `hardened` layer adds "two more 65-byte comparisons" where it adds
**three** (the default build runs four subtle-loop passes to the opt-out build's one, plus the
fold) — both files now say three; `README.md` claimed `kat_regression_lock`'s values come "from a
fixture no in-crate change can edit" when they are inlined literals from the same generator (the
claim is now the weaker, accurate one `tests/README.md` already carried); `src/lib.rs`'s qemu note
named two targets where CI runs four; `deep.yml`'s fault-campaign comment called the opt-out row
"the default build"; `tests/timing.rs` said the screen runs in "both release jobs in CI" when every
matrix branch passes `-- --skip timing` (only the advisory job and the `timing-instrument`
calibration job run it — and the header now says plainly which of the three is blocking); the
release note in `ci.yml` said "treat the format as unstable until 1.0" while `README.md` and
`SECURITY.md` say revision `v0.3` is frozen — the note now distinguishes the frozen *wire format*
from the pre-1.0 *Rust API*; `derive_tag`'s doc claimed the input is never concatenated when the
window path deliberately does use one exact-sized, wiped buffer; `accept_or_reject`'s comment said
only `--no-default-features` passes one `Choice` to both gates when `encrypt`'s `ultra` branch does
too; one node said the 65-byte fold costs "tens of nanoseconds" where every other file says 1.4 ns;
the window comment presented `2000..=65488` as the message range when it is the empty-AAD case of
`48 + |A| + |M| ∈ [2048, 65536]`; the `Key`/`LockedKey` comments warned that `==` would silently
fall through to a short-circuiting array comparison, when without the hand-written `PartialEq` it
does not compile at all (only an explicit `*a == *b` or `as_bytes()` reaches that comparison); and
`src/witness.rs`'s new test no longer claims a permuted `hchacha20` order "passes every existing
test" (measured: it fails 8 of 63 lib tests and `tests/ultra.rs`, seven of them surfacing as
`AuthenticationFailed` from the `ultra` cross-check rather than as a named site — what the new test
adds is that the failure lands on the unpacking itself), while the "~30 % wipe cost" it also quoted
is gone: `git log -S` shows the named temporary it referred to was never wiped in any revision, so
the saving is unmeasured here. `tools/kani_shards.py`'s single 1:01 figure and `src/proofs.rs`'s
37 s now agree as a host-dependent range (33–61 s), and `tools/mutation_evidence.py`'s and
`tools/kani_shards.py`'s own wording moved with the claims they support.

**The report's last two 低 items** were fixed in the follow-up commit `4545d8d`, each verified
from the packages rather than from the report. `deny.toml`'s grouped licence examples named the
wrong crates and — the actual error — counted `BSD-3-Clause` as covered by the MIT/Apache pair:
read from `cargo metadata` and the registry manifests, `blake3@1.8.7` is `CC0-1.0 OR
Apache-2.0 OR Apache-2.0 WITH LLVM-exception`, `subtle@2.6.1` is `BSD-3-Clause` and nothing else
(so genuinely required), and `arrayvec@0.7.8` is `MIT OR Apache-2.0`; the allow-list itself was
already sufficient, and `cargo deny --offline check licenses` passes. `Cargo.toml`'s
aarch64-musl note had the mechanism and the target list wrong: only aarch64 is a hard failure
without a cross C toolchain (`blake3` 1.8.7 builds its NEON kernels unconditionally on
little-endian aarch64 when `pure` is off, with no compiler probe on that path), while the x86_64
and i686 paths probe and fall back to the Rust backends.

### The key-commitment target bound is the 256-bit `subkey`, not the 520-bit tag

A further audit pass — the third-party report's still-open item `F-C5b`, confirmed here against
the derivation before anything was changed — found the *key* half of the commitment story still
carrying the reasoning an earlier round had already retracted for the *context* half, in the same
table. **No wire-format change, no code change, and no practical exploitability**: the corrected
number is key-search level, the same tier the context row was corrected to.

- **The target-game bound was stated as `2^-520` per candidate key (`≈ 2^-264` over the key
  space); it is `≈ 2^-256` per candidate key (`≈ 1` second key over the space).** A candidate key
  that is not the real one opens a given ciphertext by reproducing the **256-bit
  `subkey = HC(K′, N₁)`** — that single value fixes `k_in`, `k_out` and `enc_seed`, and with them
  the derived key pair, the recovered message, the inner digest and the tag — so the event is a
  256-bit preimage, not a 520-bit tag hit. Enumerating all `2^256` keys therefore expects **one**
  second key (success `≈ 0.63`), i.e. **key-search level**; `2^-520` per candidate is the *direct*
  tag-hit route, which the `subkey` route dominates. The decision the number was attached to
  survives — a second key is out of reach — but it is not a `2^-264` event, and **the tag width
  does not set it**, which is precisely what the context row already said about the same kind of
  256-bit intermediate. Corrected in `README.md` (the properties list, the key-commitment row,
  the "two games" section, the "`2^128` bounds *collisions*, not *targets*" section and the
  `2^260` post-mortem), `SECURITY-ANALYSIS.md` (Thm 2's commitment bullet, §4.5's preamble, first
  and second consequences and its target-game bullet, §5 rows 3 and 17, §5.1's cost table,
  §5.2's falsifier 4, §8.1's falsification row and quantum row, the reference list, and the
  "strongest true sentence" paragraph), **`src/lib.rs`'s crate docs, [`TAG_LEN`]'s docs,
  `derive_tag`'s docs and two test comments** (the same claim sat in the crate's public
  documentation, where the first sweep — markdown only — missed it) and `AUDIT-RESPONSE.md`.
- **Two smaller errors in the same material, found by the verification pass that checked the
  correction above.** The *context* route was described as usable with "a second AAD **or
  nonce**" in three places (`README.md`, `SECURITY-ANALYSIS.md` §5 row 17 and §5.1's context
  row): it cannot be, because changing the nonce moves `k_in` and `k_out` as well, so the two
  inner digests would be taken under different keys and the `2^128` birthday argument does not
  reach them — the route needs the nonce held fixed, i.e. a second AAD. And §8.1's target row
  said a matching `subkey` "almost surely belongs to a key *other* than the real one": a `subkey`
  has no unique preimage, so the real key is one of them and a sweep expects one more, making a
  match a *different* key about half the time. Neither changes an exponent.
- **What the width buys is narrower than the documents claimed.** It keeps the pure tag-collision
  route (`2^-|T|` per candidate key) from becoming the binding object, which happens below 256
  bits: a 32-byte tag would sit exactly at that level — raising the expected second-key count from
  `≈ 1` to `≈ 2` — and a 16-byte one (the short-tag SIV family's setting) would be `2^-128` per
  candidate and therefore the thing to hit. The width stays because the wire format is frozen and
  because of that threshold, **not** because the target bound depends on it.
- **The mechanism was already anchored, so the correction needed no new test.** The claim it
  rests on — the key enters the derivation only through the `subkey` — is pinned by
  `tests/construction_inventory.rs`, which asserts the source shape
  (`subkey = hchacha20(key, &nonce[0..16])`, both derivation halves taken from `subkey`). What was
  wrong was the number attached to it, not the code it describes.

### An eighth round: a word order no test could see, and a batch of stale figures

An eighth audit round (twelve read-only audits run in parallel — one per file group, three on
the crypto and proof code, and a report-only cross-file verifier) found one coverage gap in
the witness and a batch of stale claims. **No wire-format change**, and no defect in the
crypto logic: the deepest pass over `src/lib.rs` (length and bounds arithmetic, every error
path and its wipe, the accept/reject decision, all feature combinations, every `unsafe`
block, the `locked` page handling) found nothing, and each of the 13 Kani harnesses was
re-checked for vacuity and re-verified SUCCESSFUL.

- **`src/witness.rs`'s `hchacha20` unpacked the key and nonce into state words in an order
  no *unit* test could see.** The code is correct, but every test that calls the witness
  directly feeds constant-byte inputs (`key = [0x42; 32]`, `nonce = [0x5A; 16]`), and with
  all bytes equal any word permutation yields the identical state. An audit permuted the
  unpacking (`s[4 + i]` → `s[4 + (7 - i)]`) and **all six tests that reach the module
  directly stayed green**, including the end-to-end agreement test. The permutation was not
  invisible to the suite as a whole — `tests/ultra.rs`'s
  `every_layer_answers_correctly_in_the_ultra_build` encrypts under a randomly generated key,
  and `ultra`'s encrypt path cross-checks the witness tag, so that test fails — but it fails
  as "the witness disagrees", naming no site, and only because that cross-check exists.
  Added `matches_the_crate_on_distinct_key_and_nonce_bytes`, a unit test that cross-checks
  `block`, `hchacha20`, `keyed_xof` and the whole construction against the crate on
  distinct-byte key/nonce inputs: it fails under the permutation and points at the
  unpacking. (The same permutation in `block` *is* caught by the existing end-to-end test,
  because `block`'s inputs are the derived subkey rather than the master key.)
- **`tools/cache_profile.sh`'s header quoted the `--trace 4` counts as the mode's own**
  (`~69k`/`~117k`) while the mode's default is **12** vectors (which CI passes explicitly);
  `tests/README.md` and the entry above still quoted the **pre-loader-trim** figures
  (`~170k`/`~275k`). Re-measured on this tree: **196,920 / 360,644** at the default of 12
  vectors, 68,904 / 117,295 at 4 and 123,453 / 227,387 at 8 — the last two matching the
  figures the CHANGELOG already carried to within the drift the example's `from_hex` change
  introduces. All four places now agree, and the header records that the count scales with
  the vector count.
- **`README.md`'s `(§§)` note quoted the `hardened` build's bit-flip residual as `1, 0`
  where the sweep measures `5, 0`** (the `1` is the *nop* model's count, one row above in the
  same table). The note now reads `5, 0`, and the sentence that explained the figure as
  `ultra`-only was reworded, since both configurations measure 5.
- **`AUDIT-RESPONSE.md` attributed the `ls -t … | head -1` binary-glob defect to
  `verify.sh`**, which never globbed — it parses cargo's `Executable …` lines. The tool whose
  lookups were `ls -t "$DEPS_DIR/"ctgrind-* | head -1` is `tools/ctgrind.sh`; the fix in
  `e0e1950` also covers the two tools the row already named.
- **`verify.sh`'s skipped-stage hint block could never print the ThreadSanitizer hint.** The
  outer guard listed every optional stage except `RUN_TSAN`, so a run that skipped *only*
  TSAN printed no hint at all, contradicting the block's own comment that each hint is
  printed for the stage that was actually skipped.
- **`performance.md`'s `ChaCha20Poly1305`-vs-`XChaCha20Poly1305` figures were
  unreproducible** — a prior audit measured ~2.7–3.2 % median against the file's 1.6 %/6.1 %,
  and no committed artefact produces them (`tools/bench_summarise.py` has no code path for
  that comparison, and the raw per-pass output is gitignored). The precise percentages are
  gone, replaced by the qualitative statement plus a note that the delta is host- and
  build-dependent and not quoted here. The same pass corrected the `ultra`-cost table's
  method line (it cites the `ultra` campaign's 12.7 % noise floor, not the 6.8 % one above
  it), the rotation order in the protocol description (`hardened`, not the stale `default`),
  a round-trip ratio that contradicted the table below it (0.19x → 0.23x), and the blanket
  "all figures re-measured on 2026-10-03" (the `ultra` figures came the next day).
- **`SECURITY-ANALYSIS.md`**: §4.5's "Four consequences" headed five bullets, and §4.1
  named a collapse ("make `derive_enc` ignore the tag") that the test it cites does *not*
  catch — the two keystreams are keyed differently to begin with, so the refactor the test
  actually catches is pointing the message keystream at `subkey` with the derivation's
  nonce, which is what `src/lib.rs`'s own comment says. A dedicated pass over the
  *mathematics* of the reduction found two more, both real: **the bound charged `Adv^{A1}`
  once where the scheme uses ChaCha20 at two hops** (the key-material block function and the
  message keystream), so the term is `2·Adv^{A1}` — the document's own "where each
  assumption enters" line says so — and hop 2's justification claimed the tags are
  "uniform and independent" *and* collide at `q²/2^257`, which is the real tag's structural
  collision bound rather than a random function's; the independence and the collision are
  now both tied to the 256-bit chaining value. The same pass fixed three numeric or
  attribution slips: "`2^-128` per attempt" at a 256-bit preimage (it is `2^-256` per
  candidate, `~2^-128` over the whole re-split set), "confidentiality and forgery stay at
  128 bits, classically and quantumly" (`2^256` classically, `2^128` under Grover), and
  "the families remain separated by A4" (the separation is S1 — the distinct 8-byte
  prefixes — not the encoding injectivity). The exponents, the hop games, A4 itself, the
  §4.10 pair table and the structural falsification rows were all re-derived and hold.
- **Two benchmark arms discarded the measured call's `Result`**, so an implementation that
  returned `Err` — a stub, or one that had regressed into one — would be timed as the
  (instant) error path and read as a throughput *win*: `benches/bench.rs`'s `encrypt` and
  `decrypt`, and `benches/compare.rs`'s two *reference* encrypt arms. Every other measured
  call site in those files already unwrapped. Added `.unwrap()`, which is a no-op on the
  `Ok` path and so does not change the measured work or any ratio.
- **A batch of smaller stale claims**, each confirmed against the code: `src/lib.rs`'s
  one-body comment called the mutation campaign's build `hardened` (the campaign runs
  `--features ultra`, and `hardened` *is* the default, so "a superset of the default" was
  self-contradictory); `README.md`'s shortened-loop row said *every* gate compares through
  two differently written comparisons (only the second gate does — the first is two `subtle`
  loops of one shape, which is the whole reason the fold was made unconditional); a
  `performance.md` line said the opt-out build makes *two* 65-byte comparison passes (it
  makes one); `CHANGELOG.md` called the third audit round 26 findings (it is 32);
  `verify.sh` listed `fi_check.sh` among "the tools with no exit-3 path" (it has had one
  since the out-of-disk guard); `.cargo/config.toml`'s riscv64 note said "twelve run …
  `ctgrind` is the one exclusion" (the loop also skips `timing`, which is excluded because
  an emulated clock cannot resolve what it measures, not because it cannot run);
  `README.md` and `tests/README.md` listed three qemu targets where CI runs four (ppc64 was
  missing); `src/witness.rs`'s module header omitted two of the sites that build an unnamed
  4-byte key copy while two inline comments claimed no such copy exists at all, and a third
  still referred to the `Vec` the `CvStack` change removed; `tools/bench_3pass.sh`'s
  `run_one` comment mislabelled its arguments (`$2` is the pass, not a cargo arg);
  `tools/bench_summarise.py`'s docstring named a default path the code does not use;
  `tools/fi_check.sh`'s and `tools/gate_selftest.sh`'s "Exit codes" lists omitted the `3`
  those scripts answer; `tools/gate_selftest.sh` claimed `fi_check.sh` "has no exit-3 path";
  and `tests/ctgrind.rs` never said why its valgrind run must be a **release** build
  (`subtle`'s `Choice` carries a `debug_assert!` that branches on the operand, so a debug
  build under valgrind reports 66 memcheck errors from the harness's own taint — now
  measured and written down).

### `cache_profile --trace` was comparing the dynamic loader, not the client

A seventh audit round (five read-only audits run in parallel: the tooling campaign, the
fault-injection campaign, the cross-target campaign, an adversarial review of the new diff,
and a diagnosis of a `--trace` failure) found one more real defect and one more weak
evidence path. **No wire-format change.**

- **`tools/cache_profile.sh --trace` counted accesses the dynamic loader made before the
  example executed a single instruction.** The mode's determinism control (run the same
  input twice; the two address traces must match) was tripping on every run on this host,
  and the first difference was always two one-byte stack loads ~6200 lines into the trace.
  The cause is glibc's loader: it walks a string on the initial stack and, when the layout
  puts that string's terminator against the `AT_RANDOM` block, reads one byte past it and
  indexes a 256-byte class table with *the run's random byte*. So the differing address is a
  function of `AT_RANDOM`, the load is in `ld.so`'s text (`0x0409ba80`; the example's own
  first fetch is ~233,000 trace lines later), and no ASLR setting removes it — an audit
  reproduced it with a C client that does not link this crate, which is what rules out the
  example change that landed just before as the cause. The comparison now starts at the
  client's first instruction fetch (the minimum `I` address in the trace, which under
  `setarch --addr-no-randomize` is the client's entry point). Measured: the mode now passes
  **three runs out of three** where it previously failed every time, the two-key comparison
  covers 68,938 / 117,281 accesses at `--trace 4` and 123,543 / 227,381 at `--trace 8`
  (324,283 / 937,082 under `ultra`), and `--selftest --trace` still catches its planted leak.
  The published counts moved with the fix (they used to include the loader's), which is the
  entry below.
- **`tests/locked.rs`'s new per-mapping check silently degraded under a tight memlock
  allowance.** The check that closes the decoy-lock hole (previous entry) probes whether
  `smaps` reports locks by locking a 4 KiB `Vec` — but a heap allocation is page-aligned
  only by luck, so a buffer starting at an odd offset spans *two* pages, costs two pages of
  `RLIMIT_MEMLOCK`, and fails with ENOMEM under a small allowance while the key's own
  page-aligned lock succeeded. The probe then answered "this channel is unreliable" and the
  test fell back to the process-wide counter that a wrong-address lock satisfies: an audit
  measured the test passing a decoy-lock mutant at `ulimit -l 12`. The probe now takes a
  page-aligned 4 KiB slice inside an over-allocated buffer, so it costs exactly what a
  `LockedKey` costs; re-run against the same mutant, the test fails at 8, 12, 16 and 32 kB.

### Documentation claims that measurement corrected (the same round)

- **The README's quoted `cargo mutants` command could not reproduce its own result.** It
  omitted the `-E 'replace & with \|'` exclusion that the paragraph beneath it describes;
  run literally it reports 27 mutants with the ten `&`→`|` mutants MISSED and exits 2. The
  command in the text now carries the exclusion CI uses.
- **A CHANGELOG entry quoted that same `-E` pattern with an unescaped `|`** (`-E 'replace &
  with |'`), which cargo-mutants compiles as a regex whose second alternative is empty — it
  matches *every* mutant name, so the command tests nothing and exits 0. Escaped.
- **`tools/fi_instruction.sh --nop` does not exist** (three documents cited a "full `--bits`
  and `--nop` sweep"); `nop` is the default model, selected by passing no model flag. The
  references now say "the default (`nop`) model".
- **`tests/differential_reference.rs`'s AAD cap comment** said "seven of the twenty-six
  non-empty rows are outside" the 130-byte cap. Ten rows are outside it; seven is the count
  of *distinct* lengths (191, 192, 193, 255, 256, 257, 300). Corrected with the distinction
  written out, since the sentence exists to be checkable.
- **The counts in the `--trace` entry above** were re-measured after the loader trim, and
  the older figures are recorded there rather than deleted.

### A second adversarial pass: two evidence gaps closed, one example leak, and a batch of stale claims

Ten more read-only audits (SIMD vs scalar; entropy and `random`; length arithmetic on 32-bit;
`locked` and its syscalls; the differential fixtures; benches and examples; the build matrix;
the constant-time evidence; the fuzz target; and the docs, claim by claim). Two of them found
evidence that was weaker than it read, one found a way for the example to print a caller's
byte, and the rest are claims that no longer matched the tree. **No wire-format change.**

- **`the_key_itself_is_locked` could not fail on the bug it exists for.** It consulted the
  per-mapping `Locked:` value only to short-circuit *success*: a `Some(0)` — exactly the
  signature of a lock applied to some other address — was treated as "no information" and the
  test fell through to the process-wide `VmLck` delta, which *any* lock in the process
  satisfies. An audit proved it by making `LockedKey::new` lock a decoy stack buffer: the test
  passed. It now asserts on a `Some(0)` from a channel that demonstrably reports locks (a probe
  range locked by the test itself decides that, so `qemu-user`, which reports nothing per
  mapping, still takes the fallback). Re-run against the same decoy mutant: it fails.
- **The `subtle` comparison test was outside what `tools/ctgrind.sh` can see.** `ct_eq` is
  inlined into the *test* crate, so a report from it is attributed to `subtle`/`ctgrind` and not
  to `xchacha20_blake3_siv` — and the script counts only reports whose stack names this crate,
  so such a report was filed as noise and the run printed PASS. The test now measures the
  comparison with valgrind's own `COUNT_ERRORS` (the technique its negative control already
  uses) and fails on any delta. Verified against a planted branch on a poisoned byte: the
  assertion fires with its own message.
- **`examples/xsiv_stdin.rs` could put a caller's byte into stderr**, which its own doc comment
  promises it cannot: `&field[i..i + 2]` panics on a character boundary and the panic quotes the
  character (measured with a non-ASCII field). The hex decoder now works over bytes, so a
  non-ASCII field reports `msg: non-hex field` and nothing else, and the two round-trip
  assertions use `assert!` rather than `assert_eq!` so a failure cannot print the plaintext.
- **The fuzz target could not produce an AAD longer than 255 bytes** — its split selector was
  one input byte — while its header claimed those lengths were exercised widely (an audit
  decoded the committed corpus: max AAD 255). The selector is now two bytes, and both tag-tamper
  arms use the two-byte index the header already claimed.
- **Stale claims, each verified against the tree:** `SECURITY-ANALYSIS.md` §4.4 described the
  tag head as the pre-`v0.3` 80-byte layout (`8 + 32 + 24 + 8 + 8`, with the key in it) where it
  is 48 (`8 + 24 + 8 + 8`); §4.7 called the truncated-derivation revision's commitment "nominally
  520 bits" when that revision's tag was 32 bytes (256 bits); the README's `rng` example
  `?`-ed `encrypt` into a `random::Error` (they do not convert — the example did not compile);
  `tests/README.md` still called `hardened` something other than the default and listed the
  timing screen under `--test security`; `tests/security.rs` listed a timing test among its own
  contents two paragraphs after saying the screen lives elsewhere; `tests/timing.rs` described a
  "valid vs invalid" decrypt pair in which *both* classes reject, and its header put a `ct_eq` →
  `==` regression at "hundreds of ns ... visible even here" where the same file's tag test says
  tens of ns, at the screen's floor; `tests/variable_latency.rs` called `src/witness.rs`
  "always-compiled" (it is `#[cfg(feature = "ultra")]`) and its tripwire claim covered only
  keyword-written branches; `tests/differential_reference.rs` said the fixture's AADs "go up to
  130" (they go to 300; the largest below its 130 cap is 65) and still called its exact counts
  "floors"; `src/lib.rs` attributed the `locked` module to "the `ultra` feature" and
  `scrub_stack` to "the `ultra` layer" (each is its own feature, which `ultra` merely includes),
  and said `LockedKey`'s key "lives behind a `Box`" (it lives in a page of its own).

### Four audits and a fix round: a fault row that ran no tests, an abort in `ultra`, and nine smaller defects

A fresh adversarial pass over the tree — four independent read-only audits (core construction
and API; witness and Kani; tools and workflows; tests and doc claims), every candidate then
verified here before being fixed or rejected. **No wire-format change.**

- **`tools/fi_check.sh`'s `dual-mac-blocks-tag-substitution` row ran zero tests.** The row
  passed the bare word `ultra` where the argument is a cargo flag string, so `run_row` built
  `cargo test --quiet --release --test decision ultra` — and `ultra` is then a libtest
  *name filter*, matching neither test in `tests/decision.rs`. Zero tests, exit 0, verdict
  `OK`, for as long as the row existed; the README cites the row as the executable evidence
  that `ultra` rejects a stored-tag substitution, and it was testing nothing. Fixed to
  `--features ultra` (the row now genuinely runs and passes), and `run_row`/`baseline_passes`
  now require every log to show a `test result:` line with at least one test executed, so a
  mistyped argument fails loudly instead of reporting a vacuous pass. Re-ran the campaign:
  14/14 rows, including the repaired row.
- **The witness's chaining-value stack was an infallible 2 KiB allocation — an abort, after the
  keys existed.** `witness::Hasher::new_keyed` used `Vec::with_capacity(64)`, reached from all
  three `ultra` entry points *after* `k_in`/`k_out`/`enc_seed` are derived and after the decrypt
  paths have recovered plaintext; an allocator refusal there aborts the process and skips every
  wipe — the exact failure class `derive_tag`'s window buffer was fixed for, reintroduced one
  layer down (and `witness::decrypt`'s own doc claimed the module allocated nothing). The stack
  is now a fixed array with a length (`CvStack`): no allocation anywhere in the witness, no
  abort path, and the module doc is true. Measured cost change is inside the campaign's noise
  floor (3.1% slower at 64 B, 3.0% faster at 1 KiB, opposite signs; `performance.md`'s tables
  stand). The witness's own differential tests, `tests/ultra.rs` and the extended length sweep
  all pass on the reworked stack.
- **`decrypt_in_place_detached` did not wipe the buffer on a length error.** Its contract says
  "on failure the buffer is zeroized", and every other failure path (authentication,
  allocation) did; `AadTooLong`/`MessageTooLong` returned with the caller's bytes untouched.
  The length-error arm now wipes too, so the contract is unconditional. Checked against the
  mutation campaign's scope before and after: the mutant set is still exactly the 17 the
  committed evidence records (the new statements produce no mutants), so the evidence is
  unchanged.
- **`tools/cache_profile.sh` ignored the profiled run's exit status**, in both modes. A client
  that crashed at a key-independent point leaves *identically truncated* traces, so the
  determinism control and the two-key comparison could both pass on a failed run: measured
  with a fake valgrind that prints 50 load lines and exits 1 — two `PASS` lines and exit 0.
  Both modes now capture the client's status (valgrind forwards it) and answer "could not run"
  (exit 3) instead; the fake now exits 3, the real paths still pass, and both `--selftest`
  modes still detect their planted leak.
- **`check.sh` provisioned three of the four emulators.** It stopped as soon as `qemu-aarch64`
  was found and copied only aarch64/i386/ppc64, so a fresh host running the documented
  one-command path (`./check.sh --all`) failed in `verify.sh` where `qemu-riscv64` was then
  missing — on exactly the hosts the provisioning exists for. All four are now checked and
  installed.
- **`tools/stack_residue.sh` never emitted exit 3**, so a build failure (cargo exits 101)
  reached `verify.sh` as "reported a change" — an advisory line about a measurement that never
  happened, which `--deep` cannot fail on. The tool now maps anything but 0 (clean) and 1
  (residue found) to 3 ("could not run"), which `verify.sh` already handles as a recorded skip.
- **`tools/fi_instruction.sh` deleted the evidence its failure message pointed at**: the EXIT
  trap removed `$WORK` unconditionally, and the FAIL line says "see `$WORK/*.accepted_decision`".
  The directory is kept on failure now (as `tools/fi_check.sh` already did), and the message
  prints the real path.
- **`check.sh`'s `--fast --all` comment described the wrong behaviour**: it claimed an
  unavailable miri is a skip under `--fast`, but the stages the expansion names are explicit
  requests to `verify.sh`, and a stage that was named and could not run is a failure. The
  comment now says so.
- **Doc corrections the audits verified one by one:** README and `SECURITY-ANALYSIS.md`
  published the pre-fix fault-sweep counts (3→4 in the decision for the opt-out bit model, and
  `ultra`'s bit-model total 4→5); the `variable_latency` description said it excludes
  `src/witness.rs` (it scans it) and that its allow-list has one entry (it has three);
  the Kani section said no harness reads the nonce back (the concrete
  `tag_matches_the_model_on_a_concrete_input` rebuilds the head with it and compares all 65
  bytes); the harness counts said twelve/six-stubbed (thirteen, seven stubbed); the CHANGELOG
  called `--trace 4` "the script's 4-vector default" (the default is 12); `LockedKey`'s doc still
  warned that `==` short-circuits (it has a constant-time `PartialEq` now); the crate docs gave
  the tag's contiguous-buffer window as "AAD + message" where the predicate is
  `48 + aad + msg`; two `proofs.rs` comments claimed reconstruction-and-compare work that the
  symbolic macro does not do; and the witness test's length sweep did not bracket either flip
  point of that window (now 1986–1988 and 65474–65476, in message lengths for its 13-byte AAD).
- **The Kani involution harness now crosses a block boundary.** Its doc claimed "the same
  sequencing property for the XOR entry point" but its 20-byte buffer was a single partial
  block, so no counter advance was exercised. It now uses 66 bytes (one full block plus a
  tail) and checks byte `i` against the stub for counter `ctr + i/64` — verifying in ~77 s
  locally. (`unwind 200` over 130 bytes exhausted CBMC's memory; the harness doc records the
  boundary that was found.)

### riscv64's one hanging test was a weak-symbol link artefact, and the target executes now

The riscv64 cross-execution recipe had exactly one test that hung
(`tests/ultra.rs::every_layer_answers_correctly_in_the_ultra_build`), and the note in
`.cargo/config.toml` left it unexplained. It is now explained, fixed, and wired in. **No
wire-format change.**

- **The cause was a weak `libc::getrandom`, not the emulator.** The `libc` crate declares musl's
  `getrandom` weak, and a weak undefined reference does not make the linker extract the archive
  member that defines it — so the symbol is unresolved in the self-contained link. On riscv64,
  LLD materialises the *address* of an undefined weak symbol as the current program counter, and
  the `getrandom` crate passes that address as a function pointer: the call jumps to itself.
  Measured: the executed instruction stream is one `auipc ra, 0; jalr ra` pair (15.3M executions
  of a single guest PC). `-C link-arg=--undefined=getrandom` forces the member in and the test
  passes in 0.02 s. aarch64's binary defines `getrandom`, which is why only riscv64 showed the
  symptom — and why the third round's `--features pure` run did not: that configuration does not
  enable `rng`.
- **Two more recipe corrections.** `-C link-self-contained=yes` is *required*, not optional: the
  old comment dismissed it, but without it the link succeeds and produces an entry point of `0`
  (a segfault before the first syscall). The complete recipe — unwinder alias, self-contained
  `-L`, non-PIE link, self-contained crt/libc, forced `getrandom` — is in `.cargo/config.toml`,
  and the whole riscv64 suite passes under `qemu-riscv64`: lib 61/61, security 15/15, locked
  10/10, ultra 8/8, differential 6/6, and timing 3/3 (383 s here).
- **riscv64 is wired in.** `verify.sh --cross-exec` and the `cross-exec` CI job now build and run
  it alongside aarch64, i686 and powerpc64; the job sets the flags in its build step. The scalar
  backend is the reference every other backend's tests compare against, so executing it is the
  point.

### The third round's items: a refusal path with a witness, and four corrections

The third-round review's own summary is that most of its re-runs were negative; the five items
below are the ones that changed something here. **No wire-format change.**

- **`LockedKey::new`'s refusal path has a witness now.** The audit noted that
  `tests/locked.rs` and `tests/ultra.rs` only *skip* when the kernel refuses a lock, so the
  failure arm had no test: an implementation that returned `Ok` holding an unlocked page, or
  that kept the charge while reporting an error, would have read as "not applicable on this
  host". `tests/locked.rs` now exhausts `RLIMIT_MEMLOCK` through the public API — one page per
  key, the limit read *with its unit* off `/proc/self/limits` (this kernel prints bytes there
  while `ulimit -l` answers in kB; taking the number for kB made the loop a million-key OOM in
  the first version) — and asserts the refusal is reported as a negative errno and that the
  accounting is returned: one page charged per holder, nothing charged by the refused call,
  `VmLck` back to its baseline once the holders drop, the call that just failed succeeding again
  with nothing held, and no descriptor leaked. Mutant-checked: a `lock_range` whose error is
  ignored fails it with "the allowance is spent … and yet `LockedKey::new` kept succeeding"
  (0.6 s, holding 64 MiB for its window on this host).
- **A seccomp policy that means to close the entropy fallback has to name three syscalls.** The
  third round measured through real BPF filters that `getrandom`'s fallback to `/dev/urandom`
  opens the file with `openat(2)` under glibc and `open(2)` under static musl, that only
  `EPERM`/`ENOSYS` trigger the fallback at all (`EACCES`/`EIO` are returned as they are), and
  that the zeroed buffer on failure is this crate's `fill_from` rather than the dependency's
  doing. `random::fill`'s docs now say all three, `openat2(2)` included.
- **The cgroup OOM shape is documented.** Under a cgroup v2 `memory.max`, the failure of the
  2–64 KiB window's allocation is a `SIGKILL` — no `Err`, no abort, nothing on stderr — and it
  tracks *newly charged* pages, so a small request the allocator serves from charged heap
  returns normally at the same limit. `decrypt`'s `# Allocation` section now carries the
  measurement and the conclusion the audit drew from it: admission control on the request size
  is the only place this becomes a reportable error.
- **`--trace`'s last prediction is disproved by measurement.** The third round predicted
  `tools/cache_profile.sh --trace` would still FAIL on a pristine tree even with the filter
  fixed, because the example's hex parsing branches on characters (it measured +5,544
  instruction lines between a `00…` and an `ff…` key). Both halves were already handled — the
  guard is value-independent since the previous round, and instruction fetches are excluded from
  an *address* comparison on purpose — and re-measured here both modes PASS on a pristine tree
  (131,292 accesses enc, 179,611 round trip at `--trace 4`; the script's default is 12
  vectors -- an earlier revision of this line called 4 the default; 13 counters identical in
  counts mode at 4 vectors per side).
- **Two figures are now ranges with their spread written down.** `performance.md` records that
  an independent build measured `dual-mac` at 1.69–1.81x where this repository's rows state
  +30–40%, and `ultra`'s 1 KiB allocating decryption at 4.62x against 3.96x here, and states the
  rule the layer rows actually claim: the direction each mechanism predicts is the claim, the
  constants are one host's. `deep.yml` adds one line that llvm-cov's *function* column carries
  its own "functions have mismatched data" warning. The residue comment in
  `blake3_keyed_multi` gains the third round's shapes (the `pure` backend's 16-byte `k_out`
  half, the release/no-default decrypt paths' 8–12 bytes of `enc_nonce`) and the finding that no
  configuration probed left both a whole `k_in` and a whole `k_out` within reach.

### `AUDIT-RESPONSE.md`: the disposition of all five third-party reports

The four reports (the 366-finding line-by-line audit, and the 26-, 58- and 32-finding
incremental rounds) now have one document in the repository root that maps every finding class
to its disposition: what was fixed and where (file, test, commit), and what was not changed and
why — the fault model's single-fault boundary, the opt-out build's role as the campaign's
control, dependency-internal behaviour, the API decisions that are kept, `fork`/`exec` lock
semantics, debug-only residue, riscv64's verified-but-unwired execution, and the informational
results that need no change. It also names what would settle the items left open.

### The scalar-only backend is executed now, and a debug-build residue measured

The third-round review re-ran the items earlier rounds had left limited, and two of its
findings changed something here. **No wire-format change.**

- **`.cargo/config.toml` said riscv64 could not be linked; that was wrong.** The old note
  ("rust-lld: unable to find library -lc … neither `-Clink-self-contained=yes` nor an explicit
  `-L` resolves it") concluded that riscv64 gets type-checking only. An audit linked it — an
  alias `libgcc_s.a` → `libunwind.a`, an explicit `-L` to the target's `self-contained`
  directory (that, not the unwinder, is what resolves `-lc`), and a **non-PIE** link (the
  shipped `libc.a` is non-PIC; a static-PIE binary starts and then segfaults under qemu-user)
  — and ran the suite. Re-verified here: the lib suite 61/61, `security` 15/15, `locked` 9/9
  and every other integration target passes under `qemu-riscv64`, so the scalar-only backend
  *does* execute. The config comment now carries the recipe, and one caveat: one test
  (`tests/ultra.rs::every_layer_answers_correctly_in_the_ultra_build`) hangs under the
  emulator available here (three threads in `futex_wait_queue`, reproducible with that test
  alone, while the same sequence in a dependent test crate passes), so riscv64 execution is
  **not** wired into `verify.sh --cross-exec` or CI until that is understood — the comment
  says so, and the target keeps its type-check stage.
- **The release-only caveat now says what a debug build actually leaks.** An opt-level-0
  build spills whole secrets to dead stack frames — up to six complete copies of `k_out` and
  five of `enc_seed` on the decrypt and small-message paths, where the shipping profile shows
  none of that; a leaked `enc_seed` plus the public tag reconstructs the per-message key
  material. The crate docs already said debug builds are development-only (for `subtle`'s
  `debug_assert!` reasons); they now say this too.
- **The opt-out build's single comparison, quantified.** A fault that NOPs the accumulator
  instruction inside the 65-byte comparison loop accepts **100% of forgeries** on
  `--no-default-features` (legitimate inputs still accepted), while `hardened` and `ultra`
  fail closed on the same patch. That is the documented boundary — the opt-out build is the
  control, its single comparison shape is why, and this is what "not defended" means in
  numbers — and the README's row now carries it.

### `ultra`'s cost table re-measured: 12.4x on 1 MiB decryption, not 10.1x

The three-pass campaign behind `performance.md`'s "what the `ultra` layer costs" table was
re-run after the witness's residue-wipe pass, because that pass added work to the witness's hot
path (the `Output` drop, the streaming locals, the CV stack's preallocation). The result:
`ultra` decryption now costs **2.73x / 3.24x / 3.96x / 6.93x / 10.37x / 11.02x / 12.41x** the
default across 64 B → 1 MiB, against the previously documented 2.46/2.70/3.56/5.81/9.05/10.00/
10.12, and the round trip 2.2-6.5x in place and 2.5-7.1x allocating. The encrypt column stays at
0.92-1.50x (the in-place path carries no witness).

Two honesty notes, both in the file: the campaign ran while the third-party audit was executing
its own suites on this host, so **its own noise floor is larger** (median pass-to-pass spread
12.7%, p90 105%, worst 148%, against 6.8%/10%/15% for the earlier quiet-host campaign) — which
is why only the `ultra` table was taken from it: the 1 MiB decryption move (~23%) is above even
that floor and consistent in all three passes, while the other tables' cells moved by amounts
inside it and are left alone. The README's witness rows and the `performance.md` summary bullet
carry the new figures; the two places that quote "10.1x" as the number that *led* to a finding
say so explicitly.

### `cache_profile.sh --trace` ran for the first time: lackey's lines start with a space

The address-trace mode — the one technique in this repository that can see a
secret-dependent *index* into a cache-resident table, which no counter can — had never
executed. Its filter was `^[ILSM] `, and valgrind's lackey prints ` S <addr>,<size>` /
` L …` / ` M …` **with a leading space** (instruction lines are unindented), so it kept only
the `I` lines, the load/store count below it then found zero, and the mode answered
`SKIPPED: valgrind here cannot start the lackey tool` — a wrong diagnosis of a filter bug,
with a comment explaining that the extracted valgrind cannot start external tools at all.
An audit ran lackey by hand, saw 109,673 load/store lines in the same call shape, and pointed
at the filter. The filter now keeps `L`/`S`/`M` (instruction fetches excluded on purpose:
the example's own hex parsing branches on the *characters* of its input, so including them
would compare the harness's parser rather than the library's accesses), and the mode works:

* `--trace 8` (the mode's default is 12 vectors, which CI passes explicitly): **123,543**
  accesses identical for two different keys (encrypt), and **227,381** for the round trip;
* `XSIV_FEATURES=ultra --trace 8`: **324,283** and **937,082**, identical — the witness's
  access pattern is key-independent too;

(Those four figures were 170,874 / 274,664 / 372,519 / 987,842 before the mode stopped
counting the dynamic loader's own startup accesses — see the entry on the client-prefix
trim below. The counts are the client's now, which is what the comparison is about.)
* `--selftest --trace`: the planted secret-indexed table leak is detected, which is the
  control that says the comparison can fail.

So the "no secret-dependent index" half of the constant-time argument is now a measurement
rather than an argument, in the default and `ultra` configurations. (The mode's caveat is
unchanged and still real: it needs a controlled address layout — `setarch
--addr-no-randomize` — so it is a statement about this code, not about a hostile process.)

**And the first CI run of the fixed mode failed, which was the useful part.** On a GitHub
runner the two traces differ from line 17386 on — one-byte stack loads 107 bytes apart
(`L 1ffeffdfed,1` vs `L 1ffeffe058,1`), layout noise rather than key dependence. The mode now
runs the **same input twice** as a determinism control before it compares two keys: if that
control fails, the environment cannot hold a layout and the answer is "could not run"
(exit 3, a skipped stage in the job) instead of a false leak. A real leak cannot make two
identical runs differ, so the control cannot mask one. On the next CI run the control fired —
the job prints `SKIPPED: the enc address layout is not reproducible here -- two runs of the
same input differ` and the step is skipped, while the counts mode and its self-test still pass
there. So the mode's evidence is a quiet-host measurement (it passes there with ~197k/~361k
identical accesses at the default vector count) and a runner honestly says it cannot conclude. (While testing the control: piping
`diff` into `head` died of SIGPIPE and ended the script with 141 instead of 3 — the same trap
this repository's scripts document elsewhere, fixed by capturing the diff first.)

### `Key` and `LockedKey` compare in constant time now, instead of through `Deref`

The attack review's API-consistency item, fixed rather than documented: `Plaintext` has had
constant-time `PartialEq` impls since an auditor hit the `as_slice() == as_slice()` fallback
trap, while `Key` and `LockedKey` had none — so `key_a == key_b` compiled anyway, by coercing
both sides through `Deref` to `[u8; 32]` and short-circuiting on the first differing byte.
Both types now implement `PartialEq` (and the by-reference spelling) through
`subtle::ConstantTimeEq`; `LockedKey`'s goes through `as_bytes`, so the page's integrity
check still runs and a corrupted page still fails stop. The `Deref` warning that used to
explain the trap now explains `key.clone()` only, and two tests pin the impls by name
(`PartialEq::eq`) so removing one is a compile error rather than a silent fallback.

### The coverage job ran the timing screen instrumented, and called the result a leak

`Deep checks` went red on the commit before this one, and the failing step was the line-floor
step — but not for the line floor. `cargo llvm-cov` instruments every line, making each
operation ~70x more expensive (measured in the job's own log: 23.2 us per 1 KiB decrypt
against ~0.33 us plain), and the statistical timing screen's resolution model does not survive
that: it reported `t = 13.78` (means 23245.9 vs 23288.9 ns/op — a 0.2% difference blown up by
the instrumented fixed costs) and `t = 51.14`, both above its `t < 10` threshold, on the same
code that passes with `t < 0.4` on a quiet host. The screen is advisory in CI **by
measurement** (its own job is `continue-on-error`), and the blocking matrix already runs
`-- --skip timing`; the coverage step now does too. It does not move the denominator: the lcov
report contains only `src/lib.rs` and `src/witness.rs`, so the skipped target contributed no
lines to it. (The coverage floor itself passes locally at 95.65% of lines.)

### The complete attack-review round: a sweep that failed 3/3, and counts that were one short per shard

The complete version of the incremental attack report (14 units, all of the lightweight
version's units at full scale plus the repository's own suites and the verification tool layer)
found no cryptographic defect; what it did find was that one of this repository's own gates
**cannot be run to completion on this host**, and that a published count was systematically low.
Both are fixed here and re-measured; the rest is documentation the new measurements sharpened.
**No wire-format change.**

- **`tools/fi_instruction.sh`'s full `--bits` sweep failed 3/3 for the audit** (and therefore
  could not regenerate the documented opt-out/hardened/ultra residuals at all): four shards
  died on `ETXTBSY` when the `finally:` block reopened the shard's binary to restore the byte it
  had patched (the kernel still had the previous child's image busy — `subprocess.run` reaps its
  child, so this is transient, but it aborted the entire scan and printed no summary), and two
  shards died on `UnicodeDecodeError` because a crashed binary wrote non-UTF-8 to stderr and
  `run()` captured with `text=True`. The reopen now retries a transient `ETXTBSY` (and still
  raises if it persists), and `run()` captures bytes and decodes with `errors="replace"` — the
  verdict looks for one ASCII needle, so a replaced byte cannot change it. Re-run here: the full
  the `--bits` sweep and the default (`nop`) sweep both complete and gate correctly (decision-scoped zero in
  `hardened` and `ultra`, non-zero in the opt-out control).
- **The sweep's "total" undercounted by one per shard file with entries.** The accepted-offset
  files were written with `"\n".join(...)` (no trailing newline) and aggregated with
  `cat shard-*.accepted | grep -c .`, so the last line of one file merged with the first line of
  the next: 4 printed as 3, 15 as 7. The files now always end with a newline, and the numbers
  are re-measured and re-documented (README and `tests/README.md`): `(total, inside the
  decision)` — opt-out `17, 0` (nop) and `163, 4` (bits); `hardened` `1, 0` and `5, 0`; `ultra`
  `0, 0` and `5, 0`.
- **The `k_in` residue's shape depends on the profile, and reaches further than one frame.** The
  audit's full-scale probe: with this crate's release profile (LTO on) the full 32 bytes survive
  in dead frames above ~950-byte inputs; with LTO off it is a 16–24 byte prefix, and the frame
  depth moves with `overflow-checks`. It is also readable across threads, after thread-stack
  reuse, and in a `fork`ed child, until `scrub_stack` (which `ultra` runs) covers it. The
  `blake3_keyed_multi` comment now says all of that instead of "the 32 bytes".
- **Two more claims measured, and corrected where they were too strong or too old**: `--features
  pure` is *not* required for the Miri runs on x86_64 (Miri's CPU-feature detection reports
  nothing, so the C kernels are never dispatched — with or without the feature, the runs pass);
  the scripts keep passing it so the run does not depend on that. And the CBMC cost figures in
  `src/proofs.rs` (≈320 s per concrete permutation, ≈29 s per wipe, "well over 25 minutes" per
  AEAD harness) are an order of magnitude pessimistic on the current toolchain: the one harness
  that runs the real permutation verifies in **37 s**, and the whole 13-harness set is ~875 s
  with the slowest at ~460 s. The design they justify is unchanged; the numbers are marked as
  history. `tests/README.md` also now spells out that the harnesses need the entry points'
  flags (`-Z stubbing -Z unstable-options`) — the bare `cargo kani --features pure` fails to
  compile seven of the thirteen, which is caller knowledge the repo had left implicit.
- **The audit's fault matrix quantified the two-fault boundary the README states.** Two site
  pairs (`c2+ini1`, `ci0+ci1`) are individually invisible and jointly accept every probe — the
  honest ciphertext included — in **all three configurations**; `i1+a` (a shortened second
  comparison plus an inverted first gate) accepts 0.37–0.43% of forgeries on `hardened` and 0 of
  2,000,000 on `ultra`; a fault zeroing `derive_tag`'s stores accepts a zero tag on `hardened`
  and the opt-out build and is rejected on `ultra`. Those numbers now sit in the README's fault
  rows, next to the hand-modelled 2,573-attempt/2,000,000-attempt figures.

### The audit and attack reviews, worked through in parallel: a reachable abort, a lock failure path, and residue the witness claimed to wipe

This entry covers the two third-party reviews end to end: the line-by-line audit's remaining
findings and the incremental attack report's 26. **No wire-format change**; the behavioural
changes are the three below, each with the measurement that found it, and the rest is tests,
gates and claims that could not fail.

- **The `ultra` witness now wipes the copies it named but did not clear**, which is what the
  attack report measured (`k_in` residue, unwiped `Output` nodes and `[u8; 4]` temporaries):
  `Output` gained a `Drop` that wipes its CV and message block (covering the unnamed
  `parent_output(..).chaining_value()` temporary), the CV stack reserves BLAKE3's maximum tree
  depth up front so it can never reallocate out from under a wipe, and the streaming locals in
  `ChunkState::update`/`Hasher::update`/`add_chunk_cv`/`finalize_xof` are wiped. In the two
  hot loops the copies are *eliminated* instead of wiped — the key/nonce words and the
  feed-forward words are read and written byte-wise, so no 4-byte key copy exists — because
  wiping them measured ~30% of `ultra`'s large-message decryption; the residue-wipe pass as a
  whole moved that configuration's 1 MiB decryption ratio from ~11x to ~14x over the default,
  and `performance.md`/README are re-measured below.
- **`tools/ctgrind.sh`'s suppression check now rejects `obj:`/`src:` lines and requires the
  `fun:` value to *end* in the decision** (the `tests/decision_scope.rs` shape, one level up);
  the first draft of that check rejected the real file twice — the mangled symbol carries a
  `*` wildcard and the block's name line is not a valgrind kind — which its own negative
  control caught before commit.
- **`verify.sh`** now resolves its own path before `cd` (a relative `$0` broke `--help`),
  refuses `--kani-only` together with `--deep`/`--all` (the contradiction silently skipped
  stages 1-4), runs the timing target exactly once (`--skip timing_` in the suite runs; it
  used to run four times, three of them alongside the rest of the suite), sweeps ctgrind over
  all three configurations in strict mode, checks the *nightly* toolchain for `rust-src`
  before TSAN, validates `FUZZ_SECONDS` (0 means "no limit" to libFuzzer), pins the fuzz
  target directory it builds and reads (a foreign binary made the witness guard pass or fail
  for the wrong reason), and sanity-checks the cross-executable parse for a partial list.
- **Tests that could not fail, one by one**: `welch_t` returned 0.0 — the *passing* side — for
  two perfectly constant classes with different means (a leak with no jitter), and the three
  timing loops now serialise; the differential fixture's row/position/AAD floors became exact
  counts (49/40/5871/16) so deleting rows fails; the large fixture replays the detached
  in-place pair as well as the allocating one; `LockedKey`'s `Debug` check also rejects the
  decimal spelling of the key byte; the locked tests pin the `munlock`-before-`DODUMP` order
  and the `if ok(u)` gating; `decision_scope` pins the *return* of `plain & also` and the
  `(first, second)` gate pair (both had mutations that passed every count); `encrypt`'s
  witness cross-check, the `witness` module declaration and the "no `bool::from(witness::`"
  spelling are pinned; `ultra`'s `scrub_stack` count is per entry point; `security.rs`'s
  wrong-key property samples the flipped position and its allocation-order test covers all
  three allocating entry points; `counter_range` and `construction_inventory` keep the
  exact-count shape they gained earlier.
- **`src/lib.rs`**: the crate doc's flavour/caveat counts, the `subtle`-plus-independent-fold
  description, `SUBKEY_DOMAIN`'s counter note, `lock_range`'s page-granular advice,
  `deny_debugging`'s 0/1/2 states, the stale "the default build passes the same `Choice`
  twice", the `decrypt_bounded` doctest's stale `matches!` rationale, ChaCha20's feed-forward
  addition no longer called Davies-Meyer, `transpose8x8`'s tautological doc, `nib`'s hex
  helper made loud, and several tests pinned to `AuthenticationFailed` rather than `is_err()`.
  `tests/README.md`'s control-flow counts (37/7), the `qemu -cpu Nehalem` claim that has no
  runner anywhere, and the boundary lists are corrected too.
- Also in this push: the earlier allocation fixes (the 2-64 KiB abort, the `ultra` in-place
  wipe, `unlock_range`'s refused-`munlock` path), the fork/exec/Deref disclosures, the
  random-fill bound and the MSRV `--skip timing`, and `SECURITY-ANALYSIS.md`'s "the key
  search is `2^520`" wording (a *tag guess* is `2^520`; enumerating keys is `≈ 2^-264` over
  `2^256`).

### An abort reachable from the 2–64 KiB window, and a lock failure path that un-dumped a locked page

The incremental attack review (`XChaCha20-BLAKE3-SIV_增量攻击测试报告_8ae80ce`, the follow-up to the
line-by-line audit) found two real defects in the boundary between this crate and the
allocator/kernel, both reproduced here before the fix, plus a set of documentation claims that
measurement contradicted. **No wire-format change.**

- **`derive_tag`'s contiguous buffer aborted the process on refusal.** The 2 KiB..64 KiB
  window (on `48 + aad + msg`) used `Vec::with_capacity`, which aborts rather than returning,
  and an *unauthenticated* ~2 KiB input reaches it (SIV computes the tag before verifying).
  The README promises the opposite for both allocating entry points ("a refusal is
  `Error::AllocationFailed`, not a process `abort`"), and the abort also skipped every wipe on
  the way out — the review's core dumps held the recovered plaintext and `k_in`/`k_out`/
  `enc_seed`. The arm now uses `try_reserve_exact` and falls back to the three-part hash
  (which needs no buffer and hashes the same bytes), so a refusal costs speed for that call
  and nothing else. Measured A/B with a global allocator that refuses anything above 60 000
  bytes: the old shape dies with `memory allocation of 60051 bytes failed` and SIGABRT (exit
  134), the new one completes a legitimate 60 KiB round trip against a tag produced by the
  fast path — the two shapes agree end to end — and rejects a forgery with the buffer
  zeroized.
- **`decrypt_in_place_detached` returned `Err(AllocationFailed)` without zeroizing the
  caller's buffer**, contradicting its own "on failure the buffer is zeroized" and the
  README's version of it, on `ultra`'s two witness allocations. Both failure arms now
  zeroize the buffer before returning. Measured with the same refusing allocator: `Err
  (AllocationFailed)` and the buffer all-zero (it was untouched before).
- **`unlock_range` restored `MADV_DODUMP` even when `munlock` was refused**, so under a
  syscall filter that allows `mlock`/`madvise` and denies `munlock` (the review's seccomp
  experiment) a page could be left *locked and dumpable* — the state the doc claimed "never
  exists" — with the `VmLck` charge never returned. The advice is now restored only when the
  unlock succeeded, so a refused unlock leaks a dump exclusion instead of a key.
- **Claims corrected where measurement contradicted them**: "no copy of the MAC key survives
  the call" (the review measured the 32 bytes of `k_in` in dead stack frames on the default
  build above ~950-byte inputs, from the `blake3` dependency's by-value temporaries; `ultra`'s
  `scrub_stack` covers them); `random::fill`'s "a sandbox that blocks `getrandom(2)`" example
  (the `getrandom` crate falls back to `/dev/urandom` on `EPERM`/`ENOSYS`, so blocking the
  syscall alone is not enough on glibc); `decrypt_bounded`'s bound ("on the ciphertext only —
  it does not bound the AAD, and `max_len` bounds the allocation, not the work");
  `Cargo.toml`'s `i686-unknown-linux-musl` note (with no i686 C toolchain BLAKE3 falls back
  to its Rust backends and the plain build succeeds, so `features pure` is belt-and-braces
  there, and nothing on i686 runs this crate's SIMD — its kernels are x86_64/aarch64).
- **The two source inventories caught the code changes and were updated deliberately**:
  `tests/construction_inventory.rs` (`blake3_keyed_multi(` 4 -> 5 call sites for the same
  three uses; §4.10 now says so) and `tests/variable_latency.rs` (`if` 36 -> 37, `match`
  5 -> 7: the new branches test the allocator's and the `munlock` syscall's return values,
  which are public facts about the process, never key/nonce/AAD/message content). Both are
  exactly the tripwires they exist to be.
- **`fork` is now disclosed as a boundary** (the review's medium-low item): the child inherits
  the key bytes and the `MADV_DONTDUMP` advice but *not* the `mlock` — `VmLck` is per-process —
  so a forked child can read the key and its copy can reach swap after a COW write or once the
  parent drops its own; `execve` also resets the dumpable flag. The `LockedKey` docs, README's
  boundary list and SECURITY-ANALYSIS §8.2 now say so, with the measured rows (child reads the
  plaintext, child `VmLck` = 0, the child's page swaps after one COW write). A service that
  forks should load keys after the fork or re-`mlock` in the child.
- **Two `Deref`/RAII hazards written down** rather than left to be discovered: `Key`'s
  deref target makes `key.clone()` a plain `[u8; 32]` copy that is not wiped on drop (the
  type deliberately has no `Clone` impl; use `Key::from_bytes` for a real copy), and it
  makes `key_a == key_b` a short-circuiting array comparison rather than a `subtle` one;
  `mem::forget`/`Box::leak` on a `LockedKey` leaks the lock quota until the process exits.
- Also on this push: the whole-buffer `random::fill` assertion is a count again (~6e-6
  false-failure bound) instead of demanding zero sentinel matches, which failed ~22% of the
  time on a correct fill and turned two CI jobs red; and the MSRV job now runs
  `-- --skip timing` like the blocking matrix, because the statistical timing screen is
  advisory by measurement and was gating a job whose subject is the minimum toolchain.

### A second `2^128` commitment route, and harnesses that could not fail

A line-by-line audit of `8ae80ce` (the revision the review above was cut from) found four
classes of problem, all reproduced here before the fix. **No wire-format or behavioural
change**: every item is a test, a harness, or a claim about one.

- **The attacker-chosen commitment game has three routes, and two of them are priced.** The
  key route (`subkey` collision, equal material ⇒ equal tags *and* keystreams, same
  plaintext) was already recorded. The **context** route was not: with one key and one
  message, two chosen contexts whose inner digests `X = B3(k_in, DOM_PRE ‖ N ‖ le64|A| ‖ …)`
  collide give the *same tag*, and the KDF's input is the tag rather than the context, so the
  keystream is equal too — one `(C, T)` validates under both contexts for the same plaintext,
  with **no fixed-point step**. That is `2^128` (a birthday over the 256-bit digest), and
  "the completion is a fixed point" was therefore wrong as a general statement. The
  key-holder context target is **`≈ 2^256`** (a preimage of the same digest, no tag width
  involved), so the README's context-commitment row — which quoted `2^-520` per candidate key
  and "the width is what sets it" — described the *key*-search game, not this one. Corrected
  in README's security table and its "two games" section, `SECURITY-ANALYSIS.md` Thm 2's
  commitment bullet and the paragraph that replaced "commitment to the nonce and the
  lengths: same argument, byte for byte", §4.5's table row and completion analysis, §5 row
  17, §5.1's procedure table (a context route next to the key route), and §8.1 (a context row
  of its own; the target row no longer claims contexts).
- **`enc_seed` does not enter the tag**, and the README said it did ("the key material is
  bound into the tag's derivation across three separate values"). It keys the KDF *whose
  input is the tag*, which is the reverse direction; the tag binds `k_in` (inner digest) and
  `k_out` (outer hash). Corrected there and in the "two games" prose.
- **The Kani tag harness could not see a truncated tag or a swapped `k_in`/`k_out`.** The
  stub never checked the *width* of the buffer it was asked to fill, so an outer hash over
  `&mut tag[..40]` passed every assertion, and with symbolic keys nothing said which secret
  belonged to which hash. The stub now asserts 32/44/`TAG_LEN` output widths, and a new
  harness — `tag_matches_the_model_on_a_concrete_input` — reconstructs the expected tag
  through the model on one concrete input and compares all 65 bytes, which catches both the
  swap and a truncation. It is a harness of its own rather than a block in the symbolic one
  because mixing the two pushed that harness's CBMC run past fifteen minutes (measured). The
  macro's comment claimed that reconstruction already happened — it did not; that comment is
  now accurate, as is the module's "not covered" list. Measured on copies: the clean tree
  verifies in 83 s, a `k_in`/`k_out` swap fails the byte comparison in 78 s, and an outer
  hash over `&mut tag[..40]` fails the stub's width assertion in 9 s — where before the
  change both mutants passed every harness in the shard. `tests/README.md` and `tests/decision.rs`'s campaign counts are corrected with it
  (eleven `--test decision` rows of fourteen, not ten of thirteen).
- **Two source-scanning tests could be satisfied by comments.** `tests/counter_range.rs` now
  strips comments *and* string literals with a small scanner (a `//` inside a literal used to
  cut the rest of its line out of the scan, and `/* … */` was scanned as code), tolerates
  whitespace before `(` and calls spanning lines, rejects `use … as …` aliases of a scanned
  name, and asserts an **exact** per-name call census (13 sites) instead of a floor — a
  renamed `chacha20_block` used to drop the count to 11 and still pass. `tests/decision_scope.rs`
  runs every presence/count assertion on comment-stripped **non-test** source, and the
  suppression file must be exactly its five lines with a mangled symbol that ends in
  `accept_or_reject` preceded by its v0 length (`my_accept_or_reject` and `*accept_or_reject*`
  are rejected). Verified by mutation on a copy in each direction (counter `7` fails, the
  rename fails, a multi-line call with a space before `(` is counted).
- **Two gates did not check that their named tests ran.** `tools/ctgrind.sh` and
  `tools/tsan.sh` accepted libtest's "0 passed" — a filter that matches nothing exits 0 and
  valgrind has nothing to report either — so a renamed test would have turned either into a
  silent no-op. Both now require the named tests to appear in the run.
- **Assertions that did not assert**: `fuzz/fuzz_targets/roundtrip.rs` checked the in-place
  wipe only `if ... .is_err()`, so an implementation that wrongly returned `Ok` skipped the
  check; `tests/security.rs` exercised the in-place failure contract only in the
  unstructured (random-tag) rounds, never on the "valid tag, corrupted input" rounds it
  exists for; `tests/mac_commitment.rs`'s early-return arm passed while asserting nothing, so
  any `encrypt` failure satisfied it; `tests/decision.rs` swept all 65 tag bytes through
  `decrypt` but flipped only the last byte through `decrypt_in_place_detached`;
  `src/lib.rs`'s `random::fill` test asserted "some byte changed" (a one-byte fill passed;
  the first fix demanded *zero* sentinel matches, which fails ~22% of the time on a correct
  fill — CI caught that in two jobs — so it is now a count with a ~6e-6 false-failure
  bound, still far below what a prefix-writing fill leaves behind);
  the MSRV job now runs `-- --skip timing` like the blocking matrix does, because the
  statistical timing screen is advisory **by measurement** (a hosted VM reports t ≈ 11 with
  no possible cause, against a threshold of 10) and must not gate a job whose subject is the
  minimum toolchain — that flake turned the MSRV job red on this push;
  its AAD/message coverage test claimed "any bit" while flipping bit 0 of every byte (the bit
  position now rotates); and the in-crate `locked` test returned silently when the kernel
  refused to lock, making "verified" and "never ran" both read `ok` (a runtime refusal is now
  a failure unless `XSIV_ALLOW_UNLOCKED=1`, matching `tests/locked.rs`). `verify.sh` gained
  the missing host-side `cargo test --release --features locked` entry. In `src/witness.rs`,
  `add_chunk_cv`'s comment claimed the popped CV's slot was wiped "as well as the copy" —
  `Vec::pop` does not write the storage it shortens past, so the slot is now zeroed before
  the truncation (the by-value return temporaries the same doc discloses remain disclosed).
- **Doc claims corrected in place**, each with what the code actually does: the crate doc's
  "the detached entry points never allocate" (they make one bounded infallible
  `Vec::with_capacity` in `derive_tag`'s concatenated path, and `ultra`'s
  `decrypt_in_place_detached` allocates two witness buffers fallibly); the "every allocation
  goes through `alloc_zeroed`" note; the in-crate security table's
  "Context / key commitment (CMT-3, CMT-1/CMTk) | `2^-520` per candidate key" row (three rows
  now, matching README); the avalanche test's implication that it covers the ChaCha20 round
  function (an audit's mutation: corrupting the round constant left it green while the KATs
  failed); the stack-requirement test's implication that it locks the 16 KiB constant
  (`need` is 0 without `dual-mac`, and the margin is 4–64× the constant); the large-fixture
  comment's "64 KiB / 65 537" (the switch is on `48 + aad + msg`, so 65488/65489 with an
  empty AAD); and an orphaned half-sentence of a doc comment that had been left glued to the
  length-guard test when the test it described moved.

### Gate defects: a self-test that corrupted the artifact it was testing, and three rows that could pass without running

An audit of the gates themselves (reproduced here before each fix) found defects of the class
this repository has already been bitten by twice — a check whose *verdict* is not about the
current source. **No code or wire-format change**, but `verify.sh --ctgrind`/`--deep`/`--all`
could fail on unchanged source before this.

- **`tools/ctgrind.sh`'s self-test wrote the planted binary into the *main* deps directory.**
  The planted copy is the same crate, so `-C metadata` gives it the same file name as the
  clean one; the main check then found it with `ls -t … | head -1`. Measured in a clean
  clone: run 1 PASSed (and planted), run 2 — for which cargo says Fresh, so nothing was
  rebuilt — reported 8 leaks inside `decrypt_in_place_detached` in **0.8 s**, on source that
  had not changed. The self-test now builds into its own target directory, and both lookups
  ask cargo (`--message-format=json`) for the executable instead of globbing; the main build
  also removes any pre-existing `ctgrind-*` first, which heals a tree that already has one
  (one relink). Verified: two consecutive runs now both exit 0, and the self-test still
  catches the planted leak.
- **`tools/fi_check.sh`** built every row into **one shared target directory**, which makes a
  row's freshness depend on `cp` and `cargo` ordering: a row whose sources are older than the
  shared dir's outputs silently runs the *previous* row's binary. Rows stay ahead of that, but
  the clean baseline added below is built after its row is copied — and the first
  `expect=fail` row then reported "expected fail, got pass" on an unmutated binary. Each row
  (and baseline) now has a private target directory.
- **`tools/fi_check.sh`'s `expect=fail` rows could pass on a *compile failure***: any non-zero
  `cargo test` exit counted as detection. Each row now builds first, so "the detector failed"
  means the test ran and failed; and an `expect=fail` row also requires a cached clean
  baseline, so a detector that already fails unmutated cannot supply a vacuous pass. This
  immediately caught a live one: `wipe-skipped`'s patch used `let _ = &mut buffer;`, which
  does not compile (E0596 — the binding is not `mut`), so **nothing was testing the in-place
  wipe**. The replacement compiles and the row now exercises what it claims.
- **`tools/mutation_check.sh`** had no clean baseline and its KAT row mapped *any* non-zero
  exit to "caught" — including a compile error. Both mutations now run against a baseline
  first, and a mutated tree that does not build is reported as such rather than as a catch.
- **`tools/gate_selftest.sh`** asserted the exit-3 convention by grepping for the text that
  implements it (`if [ "$ctgrind_rc" -eq 3 ]`, `^ *exit 3`), so a behaviour-preserving rewrite
  read as a failure, and it never looked at `tools/fi_check.sh` — an injected `exit 0` skip
  there stayed green. It now checks behaviour: the three tools must answer 3 with the tooling
  hidden, `verify.sh` must *fail* when a stage the caller named is skipped, and `fi_check.sh`
  must not report completion with an unusable toolchain. It also refuses to recurse (running
  it from `verify.sh`, which runs it, spun forever) and runs in 0.4 s instead of 5½ minutes.
- **`verify.sh` under a narrow invocation**: `--ctgrind` with no valgrind printed "all
  requested checks passed, apart from 1 skipped stage" and exited **0**. A stage the caller
  names is now fatal when it does not run; stages skipped without being named are unchanged.
- **`check.sh`** asserted a hard-coded `target/release/…rlib` at the end, which under
  `CARGO_TARGET_DIR` can be an older artifact from a previous run. It is derived from the
  target directory and must be newer than the run's start.
- **The tools honour an explicit `VALGRIND=` strictly** (`ctgrind.sh`,
  `mutation_check.sh`): an unusable value is "could not run" rather than a cue to fall through
  to a system valgrind. That is what makes the gate test's hiding airtight on a machine that
  has one.

### The `2^128` route is a key-commitment break, not a salamander

A reader's independent analysis — matching what §4.5 of `SECURITY-ANALYSIS.md` already said about
the completion being circular — showed that Thm 2's commitment bullet overstated the `v0.3`
regression: it called the `subkey`-collision route "a complete salamander at `2^128`". An
experiment against `tools/ref_impl.py` confirms what the route actually gives:

- **Assuming the collision** (two distinct keys whose HChaCha20 output agrees), both keys open the
  same `(C, T)` — but the two decryptions are **byte-identical**, because identical derived
  material means identical keystreams. That is a **key-commitment** break: one ciphertext, two
  keys, complete and immediate.
- A **_salamander_** needs the two openings to be *different* messages, which needs
  `KS₁(T) ≠ KS₂(T)` and therefore *different* derived material — exactly what this route rules
  out, since it forces `KS₁ = KS₂` and hence `M₁ = M₂`.
- Without a collision the finish condition is precisely the fixed point
  `T = tag(K₂, N, A, C ⊕ KS₂(T))` — the completion §4.5 already recorded as circular — and the
  cheapest route to it we can see is the `2^520` search over the tag space (about one fixed point
  per key pair, if the map behaves as a random function). That is not a proof that no cheaper
  route exists, and the document says so rather than claiming one. (**Superseded on its price:**
  the round at the top of this file constructs a cheaper route — equal `k_out` first, then a
  chosen message that *picks* the tag, leaving a 256-bit inner-digest equality at ≈`2^256` —
  and calls the `2^520` figure an overestimate by `2^264`. The "not a proof that no cheaper
  route exists" half of this bullet is the part that turned out to be load-bearing.)
- **A second `2^128` route, and its completion is not circular either.** The same review's second
  pass priced the *context* half: with one key and one message, two chosen contexts (a different
  AAD or nonce) whose inner digests `X = B3(k_in, DOM_PRE ‖ N ‖ le64|A| ‖ …)` collide give equal
  tags — and the KDF's input is the tag, not the context, so the keystream is equal too. One
  `(C, T)` then validates under both contexts for the **same plaintext**, with no fixed point to
  solve and no second key needed. So the game has three routes, not two: key half `2^128`, context
  half `2^128` (both same-plaintext breaks), different-message salamander not derived. An earlier
  revision of §4.5 and of README called the completion step "a fixed point" without qualification
  and priced only the key half; both now carry all three, and a same-key context move is recorded
  as a **`2^256`** target (a preimage of the 256-bit inner digest) rather than a `2^520` one.

So the accurate statement is: **`v0.3` reopens a key-commitment break at `2^128`, at the cost of
the same plaintext; the salamander half was never at `2^128` and is not analysed.** (Superseded on
its price only: the round at the top of this file prices that route *by construction* at the
key-search level, `≈ 2^256` — what is still missing is a **bound**, not a price. "Not analysed"
here meant "no completion derived"; that part of the sentence is what the later round answered, and
the two documents now say so at every site.) Corrected in
Thm 2's commitment bullet, §5 row 17 and its closing paragraph, and §8.1 — which now carries a
*key-commitment* row and a *salamander* row rather than one row answering `2^128` to both — plus
README's security table and its "two games" section. The error's direction was conservative (it
credited the route with more than it has), but the whole point of this document is which game has
which bound.

**No code or wire-format change.**

### Second audit round: two vacuous proofs, a stack-residue regression, and a set of claims the tools did not support

An adversarial re-audit (a dozen independent passes over the construction, the tests, the
gates and the docs) found no defect in the *construction* — it is byte-for-byte what
`SECURITY-ANALYSIS.md` §1 specifies, reproduced a fourth time here with an OpenSSL-backed
ChaCha20 — but it found real problems in the verification story and one reintroduced
hygiene defect. **No wire-format change.**

- **`witness::material`/`enc_material` returned key material by value** — the exact
  aggregate-return shape `derive_material`/`derive_enc` were rewritten away from, because the
  return temporary is a copy no `wipe` can name. A stack scan on a scratch copy measured
  `k_out` surviving as a full 32-byte run (and `enc_seed` 23–31 bytes) after
  `witness::decrypt`; it was masked in production only by `scrub_stack`. Both now write
  through caller slices.
- **The Kani tag harness was vacuous.** `tag_is_keyed_hash_of_the_whole_context` asserted only
  that the tag was non-zero, and the stub's layout assertions run only if the stub is *called*
  — so a `derive_tag` that returned a constant without reaching the hash passed (reproduced).
  The harness now requires the hash to have been reached, through a call counter the stub
  increments; the mutant now fails and the harness still verifies (284 s).
- **`dual-mac`'s and `ultra`'s wiring was not behaviourally tested.** `fi_check.sh`'s
  stored-tag-substitution row runs on `ultra`, where the witness rejects the fault on its own,
  so a dead `dual-mac` recomputation passed it; and a `Choice::from(1)` rewrite of the witness
  agreement left `cargo test --features ultra` green (both reproduced). A `dual-mac-isolated`
  row now runs on `hardened,dual-mac`, and the shape tests require the wiring tokens, not just
  the calls — each evasion was re-run and now fails.
- **Claims the tools did not support, corrected**: ctgrind's coverage was described as
  secret-dependent *branches* only, with the assertion that memcheck does not report an address
  from a poisoned byte -- **that assertion was wrong, and it had never been measured** (see the
  later entry below, which measured both classes and added the control for the second);
  Kani does not read the nonce back, and reaches neither the contiguous hash shape nor the
  counter wrap; `variable_latency.rs` inventories literal `/`/`%` in `src/lib.rs` only;
  the differential position sweeps now floor their row count so a regenerated fixture cannot
  make them vacuous; and `prop_tag_bit_flip_rejected` samples one position per case rather than
  sweeping all 65.
- **Two documentation self-contradictions in `SECURITY-ANALYSIS.md`** that survived the
  earlier corrections (`§1` still claimed the equal-material route was closed by a "768-bit
  target"; `src/lib.rs` still quoted "`2^520` per attempt" across a line break, which is how a
  single-line grep missed it), the Thm 4 bound now charges the three `Adv^{A3}` applications it
  actually makes, and `§1`'s range notation is defined in one unit.
- **Gate defects fixed**: `verify.sh`'s mutation-evidence gate now *fails* on stale evidence
  instead of printing a note; `cache_profile.sh` and `ctgrind.sh` honour `CARGO_TARGET_DIR`
  instead of profiling a stale `./target` binary; `deep.yml`'s address-trace step is no longer
  `continue-on-error` — and, since a host whose valgrind cannot start `lackey` genuinely cannot
  run it, `cache_profile.sh`'s self-test now propagates exit 3 ("could not run") rather than 1,
  so that host *skips* the trace checks instead of failing them; `fi_check.sh`'s rows are wrapped
  in `timeout` so a cut-off is a failure; and `deny.toml`'s bans/sources lints are `deny`, not
  `warn`.
- **`ultra` needs an OS entropy source** (`rng` → `getrandom`) and does not build on bare-metal
  `no_std`; documented, with the `hardened,dual-mac,locked` alternative.
- **Follow-ups closed**: the witness's primitive-internal state (`block`/`hchacha20`'s `s`/`v`,
  `compress`'s `state`/`m`, and the `Output` compression results) is now wiped — the module had
  disclosed this as a gap and left it to `scrub_stack`; the differential fixture now straddles
  the *actual* contiguous-hash boundary (the switch is on `48 + |A| + |M|`, so the message
  lengths are 2000 and 65488, not 2048 and 65536 — the old pair was 48 bytes off and witnessed
  the switch only *inside* the window); `ref_impl.py`'s independence claim is now scoped to the
  primitive layer it actually is (the construction glue is a transcription, so the differential
  catches divergence, not a shared misreading); the fuzz target also feeds `decrypt` tags and
  ciphertexts taken straight from the fuzzer and requires them to re-encrypt to themselves if
  they authenticate; and `unlock_range` documents that it clears a `VM_DONTDUMP` it did not set.
  Two broken intra-doc links are fixed as well (`[LockedKey]` in `unlock_range`'s new text, and a
  pre-existing `[random::generate_key]` that only resolved under `rng`), so `cargo doc` is clean
  with default features and with `--all-features`.
- **Portability claims aligned with what actually runs.** A dedicated cross-target pass found no
  functional defect — ppc64 big-endian, i686 in release *and* debug (overflow-checked), Miri's
  s390x (64-bit big-endian) and ppc32, aarch64/qemu and a 300-vector native↔ppc64 random
  differential were all byte-identical, and the SIMD-vs-scalar suite already sweeps every length
  0–600 plus the block/SIMD boundaries and counter-carry values — but several claims were not
  backed by any committed entry point: `verify.sh --miri` now really does cross-interpret **s390x**
  and run the boundary corpus there — and the Deep Miri job runs the same step, with its job budget
  raised 60 → 90 minutes in this commit — (README, `tests/README` and `src/lib.rs` described that run
  while nothing executed it); `verify.sh`'s "35 `from_le_bytes`/`to_le_bytes` call sites" is 32;
  `tests/README`'s claim that only four named binaries execute on the big-endian target was wrong
  (every built binary runs; `timing-*` and `ctgrind-*` are the only exclusions); and the NEON
  transpose comment no longer justifies itself with "no qemu", which is false here.
- **Two source-scan tests no longer miss the evasions an audit demonstrated.**
  `tests/counter_range.rs` now scans `chacha20_block(` — the scalar primitive the kernels'
  tails fall through to — so `chacha20_block(key, 7, nonce)` fails it (reproduced on a scratch
  copy); it used to be invisible because the name was not on the list.
  `tests/construction_inventory.rs` now counts `blake3::Hasher::new_keyed(`, the single keyed
  seam, so a second direct keyed-hasher construction is a count change rather than a silent
  eighth use (also reproduced). Both remain name lists — a different spelling could still
  evade them — which `tests/README.md` now says instead of implying the coverage is complete.

### The commitment bound reads "`2^-520` per candidate key", not "`2^520` per attempt"; a flaky test assertion removed

Two findings from an audit pass, one adopted and one corrected — recorded because the first
changed how a *number* is written in five places, and the second was a real test bug.

- **The target-commitment number is now written as a per-candidate probability.** Every site that
  quoted "`2^520` per attempt" meant *"2^520 work to find a second key"*, but "per attempt" reads
  as *"each attempt costs 2^520"*, which is not a probability and invited exactly the confusion an
  auditor then reported: F-C5b argued the target bound is false and that an equal-`subkey` channel
  makes a second key reachable in `2^256`. That channel is real but belongs to the **attacker-chosen**
  game, where the adversary knows `K₁` and can aim at its `subkey`; in the **target** game the
  adversary is given only `(C, T)` and does not know `K₁`, so a candidate key still has to hit the
  given 520-bit tag, `2^-520` per candidate (`2^-264` over the whole key space). Writing the number
  as `2^-520` per candidate key (with the `2^520` search as the equivalent work) removes the
ambiguity. Updated in `README.md` (both tables and the two-games discussion), `SECURITY-ANALYSIS.md`
(§3 Thm 2, §4.5's table and consequence bullets, §5 row 3, §6), and `src/lib.rs`'s security
table. No number changed — only what it is a probability *of*.
- **`prop_nonce_reuse_behavior` and `prop_aad_message_split_is_bound` no longer assert that the
  ciphertexts differ.** SIV guarantees the *tags* differ (`2^-520` per fixed pair); it does not
  guarantee `ct₁ ≠ ct₂`. The ciphertext is `M ⊕ KS(tag)`, so `ct₁ == ct₂` needs
  `KS₁ ⊕ KS₂ == M₁ ⊕ M₂`, a `2^-8·|M|` event — with 1-byte messages, `2^-8`, i.e. a spurious
  failure roughly once in 16,000 runs (deterministically reproducible). The assertion was testing
  something the construction does not promise; the properties that *are* promised — distinct tags,
  and neither context authenticating under the other — are still asserted, and the same
  "distinct tags ⇒ distinct ciphertexts" overstatement in two `src/lib.rs` test comments is
  corrected to say the ciphertext bytes are pinned as a regression input rather than derived.

**No code or wire-format change:** the construction is untouched.

### L3.4 and L3.5 reduced to L3.3, so the assumption list is three primitive conjectures

`SECURITY-ANALYSIS.md` §2.1 previously listed L3.4 ("the BLAKE3 tree preserves PRF-ness") and
L3.5 ("the XOF keeps it past the first output block") as primitive-level conjectures alongside
L3.1–L3.3, with L3.4 described as "an argument, not a proof" and "the one place in this tree where
'it is standard practice' is doing more work than a citation". The argument is now written out as
a reduction:

- **Lemma T (node-input injectivity):** in one keyed BLAKE3 tree every compression call is at a
  distinct point of the compression function's domain, unless two chaining values collide —
  proved by cases, the same kind of inspection-level statement as A4.
- **L3.4 = L3.3 + Lemma T**, by a bottom-up hybrid, loss `depth · Adv^{L3.3} + q²/2^257`
  (`depth ≤ 28` for `MAX_MSG_SIZE`).
- **L3.5 = L3.3**, since successive XOF output blocks are the root compression at distinct
  counters.

So the irreducible primitive conjectures are **L3.1, L3.2 and L3.3** — one per primitive, with
L3.4/L3.5 reduced and A4 proved. The document states two caveats rather than presenting this as a
theorem: the reduction is *this document's own* proof sketch (BCK covers sequential iteration and
says nothing about a tree), and its weight rests on Lemma T, so the nodes stay on the conjecture
list until an independent party checks the sketch. §2.1, §2.2, §2.3, §3 and §6 are updated so
"which assumptions are irreducible" has one answer.

The same section now also answers "BLAKE3 uses fewer rounds than BLAKE2s — should the rounds be
raised?": **no**, because the bounds here are set by key size (`2^256` forgery) and chaining-value
size (`2^128` collision), not by rounds, and because "BLAKE3 with more rounds" would be an
unanalyzed bespoke variant — trading the one body of evidence that supports L3.3 for a
construction with none.

**No code or wire-format change:** this is the security argument, not the construction.

### Both outstanding items done: `performance.md` re-measured for `v0.3`, and `mutants.out/` refreshed

- **Every performance table in `performance.md` is now a `v0.3` three-pass measurement**, made
  with the documented protocol (three configurations × three passes, rotated order, one pinned
  core, criterion `--warm-up-time 2 --measurement-time 4`). The protocol is now a script rather
  than a paragraph: `tools/bench_3pass.sh` produces the raw output per configuration per pass and
  `tools/bench_summarise.py` turns it into the tables, so the numbers can be reproduced instead of
  taken on trust. `README.md`'s performance summary, its witness fault-table row and its
  "cannot fix for you" note are updated to match.
  - The `v0.3` change (one extra keyed-BLAKE3 call, one extra ChaCha20 derivation block, both
    **fixed** per message) moved the small sizes, as predicted: 64 B encryption is now ~1.25x the
    reference against 1.57x before, decryption 64 B is inside the noise floor, and everything from
    16 KiB up is unchanged (1.35x encryption, 1.30x decryption at 1 MiB). `ultra`'s witness is
    ~2.5x at 64 B and ~10.1x at 1 MiB on decryption (was 2.8x/11.3x).
  - The noise floor is re-derived the same way as before (the reference implementation's own
    pass-to-pass spread): median **6.8%**, p90 **10%**, worst **15%** across 63 cells — the same
    shape as the 5.9%/11%/15% this file previously reported.
  - The 12-byte-vs-24-byte Poly1305 comparison is re-derived too: median cell 1.6% (was 1.4%),
    worst 6.1% at 1 KiB decryption (was 8.4%).
- **`mutants.out/` now describes the current source.** The committed evidence predated `v0.3`
  (its diffs still contained `mac_key` and the pre-change `decrypt` body). Re-ran the campaign
  (`cargo mutants --features ultra -f src/lib.rs -F 'decrypt|accept_or_reject' -E 'replace & with \|' -- --test decision --test security`): **17 mutants, 15 caught, 2 unviable**, the same
  outcome vector as before, so the change did not alter the mutation result — but the recorded
  diffs now carry the current function bodies and line numbers, and
  `tools/mutation_evidence.py` reports the committed directory describes the fresh run.

### Production-readiness pass: every gate in the repository passes, and two documentation defects fixed

Ran the repository's own verification, end to end, on this tree. **All of it passes**, and no
functional defect was found:

- `verify.sh --cross-exec --miri --deny --tsan --tools` — cross-architecture *execution* under
  qemu (aarch64 NEON, i686 32-bit, powerpc64 big-endian), Miri on both accelerated targets (SSE2
  and AVX2) over the unsafe paths, `cargo-deny` (advisories, licences, bans, sources),
  ThreadSanitizer with its deliberate-race negative control, and the tool-level gates (the fault
  campaign over all three configurations, the cache/branch-profile self-test, the mutation-evidence
  gate, and the `#[cfg(kani)]` harness type check). "All requested checks passed."
- `tools/ctgrind.sh` in the default and `ultra` configurations — clean, with the control leak
  observed and the self-test confirming the suppression names only the decision.
- `cargo-llvm-cov --all-features` — 96.71% of lines, 97.92% of regions.

Two documentation defects were found and fixed:

- **A duplicated sentence in `lock_range`'s doc comment** (a merge artefact: the same clause
  written twice, once as "Elsewhere locking is unsupported" and once as "Unsupported on this
  target"). Removed; the surviving sentence is the one that matches the `cfg` it documents.
- **The coverage note in `deep.yml` was stale** — it quoted 97.89% (113 of 5353), from before the
  two-level tag change. Refreshed to the measured figures above, stated as both the line and region
  percentages so the reader can see which one `--fail-under-lines` compares against. (The gate
  itself is unchanged at 95 and passed throughout.)

Still outstanding, unchanged from the entries below: `performance.md`'s tables are `v0.2` figures
awaiting a full three-pass re-measurement (the fixed `v0.3` cost is measured and stated in that
file), and `mutants.out/` predates `v0.3`.

### `locked`'s integrity tag survived on the stack — and the scan now measures it

An auditor found the one wipe the `07043de` sweep did not reach, and this is a real leak of key
material, not a documentation point.

- **The defect.** `LockedKey::new` and `LockedKey::check_integrity` each held the integrity tag —
  the first 8 bytes of `BLAKE3(key)`, i.e. a hash of the master key — in a local that was never
  wiped. `check_integrity` is `#[inline(never)]` and runs on **every** `as_bytes()`, so the copy
  sat in its own frame on the ordinary stack on every encryption and decryption through a
  `LockedKey`; and its `panic!` path unwinds without running any later statement, so even a wipe
  placed after the comparison would have covered only the success path. The `07043de` change had
  wiped the *hasher's* state for exactly this reason but not the 8 bytes it produced.
- **The fix, in two parts.** `integrity_tag` now writes through a caller slice rather than
  returning (`fn integrity_tag(key: &[u8], out: &mut [u8; KEY_TAG_LEN])`): a returning version
  kept a copy in *its own* frame, which no caller can reach — confirmed by measurement, not
  assumed. Both callers then wipe their buffer — `new` before its fallible `lock_range` (so the
  `?` cannot return through it) and `check_integrity` before its branch (so the panic path is
  covered).
- **The measurement.** `tools/stack_residue.sh` now scans for `BLAKE3(key)[0..8]` as well as the
  master key, exercises `LockedKey::new`/`as_bytes`, and carries a **blake3-only attribution
  control**: the same XOF call and wipe discipline with no crate code. The control shows the
  remaining 8-byte residue is the `blake3` dependency's XOF output buffer — the same finding the
  README already records for the derived values, in a frame this crate cannot wipe — so the tool
  reports it as attributable rather than as a crate failure. The crate's own copies are gone.
- **The guard.** `tests/locked.rs::the_integrity_tag_is_wiped_in_both_callers` is a source-shape
  assertion (a wiped stack local is not observable from a test): it pins the write-through
  signature, and that each caller's wipe precedes the fallible `?` and the branch respectively.
- **Wire format unchanged.**

### Follow-up audit of `v0.3`: a false commitment number corrected, an aggregate return removed, and consistency fixes

A wide audit of revision `v0.3` (core source, witness, Kani, the test guards, the docs, the
tooling, and an adversarial crypto pass). It found **one substantive defect** — a wrong security
number and a wrong conclusion in the `v0.3` entry itself — and a set of smaller ones. **The wire
format is unchanged** (still `v0.3`): the code changes below are internal.

- **The `v0.3` commitment rationale was wrong, and this is the one that matters.** The entry (and
  `README.md`, `SECURITY-ANALYSIS.md`, `src/lib.rs` and `tools/ref_impl.py`) said the equal-material
  route was closed by requiring a collision in all of `(k_in, k_out, enc_seed)` — "a 768-bit
  birthday (`2^384`)". It is not: all three are deterministic functions of the single **256-bit**
  `subkey = HChaCha20(K, N₁)`, so two keys agreeing on the triple need a `subkey` collision — a
  **`2^128`** birthday, the same order as the tag's own collision bound. Worse, that means `v0.3`
  **reopens a key-commitment break at `2^128`** — equal material ⇒ equal tags *and* equal
  keystreams — that `v0.2`'s `K`-in-input step had closed; the two-level tag does not close it.
  (*Corrected in the `v0.3` review*: this entry first called it "a complete invisible-salamander
  at `2^128`", which overstates the route — equal material means equal keystreams, so the two
  openings share a plaintext and the different-message salamander is not reached at all. See "The
  `2^128` route is a key-commitment break, not a salamander" above.)
  The route is in the *attacker-chosen* commitment game this crate never priced, and it is
  `2^128` (infeasible), so the *target* commitment (`2^-520` per candidate key) is untouched — but
  the claim and the number were both false and are corrected in every file that carried them, with
  the trade recorded rather than described as a free win.
- **`derive_material` no longer returns its keys by value.** It returned a 96-byte aggregate —
  the same shape `derive_enc` was changed away from after a stack scan found the tail of its
  return surviving — and is now a write-through-caller-slices function, so the caller's named
  locals are the only copies. (This function's own residue was not independently measured at the
  time; the shape was, shortly after, when the same audit found `integrity_tag`'s return leaving a
  measured 8-byte run — see the entry above. The fix is the crate's established pattern, and that
  entry is the measurement.)
- **The `ultra` witness tag is now wiped at every call site** (it is a secret-derived MAC); the
  witness's module doc no longer claims every buffer is wiped, since its scalar primitive state
  (`block`/`hchacha20`/`compress`) is not, and no longer claims the domain strings are duplicated
  as literals (they are imported — which is why the cross-check cannot catch a wrong domain, and
  the differential fixture is the anchor for that).
- **`tests/counter_range.rs`'s literal-1 allowance is now scoped by position**, not by function
  name: it must be a `chacha20_keystream_raw` call *inside `derive_material`'s body*, and there
  must be exactly one, so a new helper can no longer inherit the allowance.
- **`tests/construction_inventory.rs`'s lemma S1 now checks the domains are used at the right
  places** (inner head, outer head, key derivation), not only that the constants differ.
- **Kani/proofs corrections**: the module doc no longer claims the nonce `N` is covered by the
  harnesses (it is not — `N` occupies `head[8..32]` and no harness inspects it, so that property
  rests on the differential fixture); the arity comment and the dead contiguous-branch comment are
  corrected.
- **Documentation/consistency**: the benchmark's AAD is **15** bytes, not 16 (an earlier
  correction of "3 → 16" was itself off by one); the `v0.3` cost is **+15%** at 64 B, not +18%;
  the release policy is `v0.3` and "changed twice", not `v0.2`/once; the primitive use count is
  **seven** everywhere; the §4.9 assumption list is A1–A4; `proofs.rs`/`CHANGELOG` no longer name
  the removed `test_tag_binds_the_key_directly`; `tools/broad_differential.py`'s header constant
  is 48 (was 80); the CI release-note prose says the format "changed twice"; `performance.md`'s
  `v0.3` note now states the fixed cost's *relative* fall (≈4% at 4 KiB, ≈2% at 16 KiB) rather
  than "≤2% by 4 KiB".
- **Not changed, recorded**: `mutants.out/` evidence predates `v0.3` and should be regenerated;
  `tools/gen_test_vectors.py`'s `(79,1)/(80,1)/(81,1)` pairs are vestigial but harmless. Neither
  is a defect.

### Wire format: revision `v0.3` — the tag becomes two-level, and the key-dependent-input assumption (L3.6) is removed

**The wire format changes: every tag, and therefore every ciphertext, differs from the previous
revision.** This is a construction change rather than a hardening one, and it is the first
wire-format change since `v0.2`. It is recorded first because a consumer's first question is
always "did the bytes move?" — and here the answer is yes.

**What changed.** The tag was one keyed BLAKE3 in which the master key `K` both keyed the hash
(through `mac_key`) and appeared in its input:

```text
tag = BLAKE3_keyed(mac_key, DOM_TAG || K || N || |A| || |M| || A || M)
```

It is now two keyed BLAKE3 calls (the NMAC shape), and **no hash message contains `K`**:

```text
X   = BLAKE3_keyed(k_in,  DOM_PRE || N || |A| || |M| || A || M)   32 B
tag = BLAKE3_keyed(k_out, DOM_TAG || X)                           65 B
```

The derivation produces three keys instead of two, from two ChaCha20 blocks (counters 0 and 1
under the same subkey nonce): `k_in` and `k_out` from block 0, `enc_seed` from block 1.

**Why.** The single-level form was committing — `K` in the input is what closed the
equal-material route — but it put the hash's *key* and a 32-byte substring of its *message* in the
same call as two correlated functions of one secret. That is a key-dependent-input step (the
document's node **L3.6**): strictly stronger than "keyed BLAKE3 is a PRF", with a separation in
`SECURITY-ANALYSIS.md` §2.1 showing no black-box reduction from it exists, and — unlike HMAC's
two-level structure — with no published theorem in that shape. The two-level form removes the
correlation outright: in both calls the message is a value the reduction can construct, so the
standard PRF and cascade reductions apply and **L3.6 is gone from the assumption list.**

**The commitment trade, stated honestly (an earlier revision of this entry got the number and the
conclusion wrong).** The equal-material route is a chosen-key search for two keys with equal
derived material, which gives one ciphertext that opens under both. `v0.2` defeated it by binding
`K` into the tag input — two keys with equal material still produced different tags. The two-level
tag does not bind `K`, and deriving three values instead of one does **not** restore the closure:
all three are deterministic functions of the single 256-bit `subkey = HChaCha20(K, N₁)`, so the
route costs a `2^128` **subkey** birthday over the `2^256` key space — the same order as the tag's
own collision bound, **not** a 768-bit `2^384` event. So `v0.3` reopens a
**key-commitment break** at `2^128` in the *attacker-chosen* commitment game (the literature's
CMT-1/CMT-3) that `v0.2`'s `K`-in-input had closed — with the two openings sharing a plaintext,
so it is not the different-message salamander this sentence once called it. It is `2^128` — infeasible today — and it is a
game this crate never priced, so the bound it does claim is untouched: the **target** commitment
(a *given* ciphertext) stays `2^-520` per candidate key, and the `2^128` collision bound is
unchanged. The trade for removing L3.6 is real rather than free, and a revision that wanted both
would have to break the `subkey` bottleneck (e.g. derive the tag keys from `K` directly).
`SECURITY-ANALYSIS.md` Thm 1 (c), Thm 2's commitment bullet and §4.10 record it.

**What else moved with it.**

- `DOM_PRE` is a new domain constant (`XSIV-PRE`); `DOM_TAG` now heads the **outer** hash
  (it is that hash's domain prefix; the key is `k_out`).
- `derive_material` returns `(k_in, k_out, enc_seed)` and burns counters 0 and 1 of the derivation
  block, not only counter 0. `tests/counter_range.rs`'s "counter starts at zero" rule now names
  that one scoped exception rather than being loosened.
- Cost: **one extra ChaCha20 block and one extra BLAKE3 call per message** — measured **+15%** on
  64-byte encryption and under 2% from 4 KiB up (see `performance.md`, which carries the figures and
  the outstanding full re-measurement); the message-length-dependent work is unchanged.
- `tools/ref_impl.py` (the independent reference, anchored to the published RFC 8439,
  HChaCha20-draft and official-BLAKE3 vectors) was updated first; the KATs and **both** differential
  fixtures were regenerated from it, and the in-crate accelerated-path corpus digest
  (`src/lib.rs`) was refreshed to match. The duplicated KAT in `tests/security.rs` was regenerated
  too, from the same reference.
- `tests/construction_inventory.rs`'s primitive-call count moved from 13 to 15: two ChaCha20
  derivation blocks (was one) and three BLAKE3 tag calls (was two).

**The security argument's shape changed more than the bytes did.** `SECURITY-ANALYSIS.md` §2, §2.1,
§2.2, §2.3, §4.10 and §6 are updated: the assumption tree now has five primitive conjectures
(L3.1–L3.5) rather than six — *and a later entry, above, reduces L3.4/L3.5 to L3.3, leaving three* —
A5 no longer declares a correlation, the "one layout choice that adds
an assumption" row is gone, and §6's residual-risk entry for L3.6 is removed. The test that pinned
the old design (`test_tag_binds_the_key_directly`) is replaced by
`test_tag_binds_both_derived_keys`, which pins that both derived keys reach the tag — the master
key now reaches it only through the derivation.

### Wire format (the entries below this heading)

**Unchanged.** The entries below — the pre-review sweep and everything after it — do not move the
bytes; the two-level tag above is the only wire-format change in this section. Within those
entries every ciphertext and tag is byte-identical, and the KATs, the differential fixture against
`tools/ref_impl.py` and the accelerated-path corpus all pin the same bytes. They are hardening,
correctness in `ultra`, evidence quality, and corrections to the *documented* security numbers, one
of which (the `locked` layer never issuing `MADV_DODUMP`) was a real bug in a defence rather than
prose.

### Final pre-review sweep: two wipes that a path could skip, two guards satisfied by prose, and six CI/tool defects

A last self-check before external review, run as three audits (core source, tooling/CI,
documentation) plus a manual pass over the parts they flagged. Everything below is a fix from
that pass; the wire format is untouched.

**Core source (`src/lib.rs`)**

- **`Plaintext::drop` cleared its tail with a plain `write_bytes`.** The comment promised a wipe
  the call could not guarantee: a non-volatile store to memory that is about to be freed is a
  dead store the optimizer may drop. No leak today — the only `Plaintext` constructor's `Vec`
  comes from `alloc_zeroed`, so the tail is already zero — but a future constructor that reuses
  capacity would have trusted the comment. It now calls a new `zeroize_raw`, and `zeroize_slice`
  delegates to that same function so the alignment/chunking logic exists once.
- **`locked::integrity_tag` hashed the key through `blake3::hash`, leaving BLAKE3's chaining
  value — a hash of the key — on the stack.** This crate treats "a hash of the key" as key
  material (see `Key`'s redacted `Debug`) and the *keyed* path zeroizes BLAKE3's state for exactly
  this reason, so the unkeyed call now uses an explicit `Hasher` and wipes it. `lock_range`'s
  size check makes the cost invisible (microseconds once per key).
- **`ultra`'s `encrypt` skipped `scrub_stack` on its two witness-rejection paths.** The scrub
  runs after the last derivation on the success path, but the early `return Err` before the
  keystream skipped it, leaving the just-returned `witness::encrypt_tag` frame in the region the
  scrub exists to overwrite. Both arms now scrub. (That `scrub_stack()` was ever reachable on a
  rejection is not something a test can observe; it is a correctness-of-claim fix.)
- **The crate-level "Side channels" doc said "no secret-dependent branches", which was false.**
  It now names the three that exist, including `locked::check_integrity`'s fail-stop panic branch
  — present since the integrity tag was added and never recorded there. It also names the witness's
  `Choice` handling under `ultra`, which is the third.
- **Corrections to claims sharper than the code:** "the second comparison is now in every
  configuration" was false for `--no-default-features` (which compiles neither the fold nor a
  second gate — that is what opt-out means); the boundary is now stated as "every configuration
  that builds the gates". `test_tag_length`'s comment repeated the *old, falsified* birthday
  rationale for the 65-byte width (§4.5 falsifies it), and was rewritten to the target argument.

**Guards that were satisfied by prose rather than by code** — the class this repository keeps
finding, and two more were in the suite:

- `tests/ultra.rs::the_witness_is_called_from_exactly_these_entry_points` grepped the entry-point
  bodies for `"witness::"`, and `decrypt`'s own **doc comment** contains `witness::decrypt` — so
  deleting the real call would have left the assertion true. It now strips `//` comments first
  (verified: renaming the call to `witness ::decrypt`, which compiles and contains no `witness::`
  token, makes the test fail).
- `tests/construction_inventory.rs::the_derivation_nonce_does_not_use_xchacha20s_nul_padding`
  searched the *whole* of `src/lib.rs` for the nonce-domain write, and the same string occurs in
  that file's own `mod tests` — so deleting the real write at `derive_material` left it true. It
  now cuts at `mod tests {` (verified: breaking the real write makes it fail).
- The floor assertion in the same file claimed to stop "deleting the functions" making the
  assertions vacuous; it computes a sum over the test's own table and cannot see the source. Its
  comment now says what it guards (the table), since the per-call equality above already guards
  the source.

**CI and tooling**

- **`tools/cache_profile.sh`'s self-test re-execed `$0`.** With a relative `$0` that resolved to
  the patched copy in a scratch tree by accident; with an absolute `$0` it re-ran the unpatched
  original, which re-ran the self-test, which re-execed — a fork bomb instead of a test. It now
  execs the copy explicitly.
- **`tools/stack_residue.sh`'s PASS line claimed a control it never checked** ("the control shows
  the scan produces no false positives"); the control entry was only printed. A control false
  positive is now a failure, so the sentence is true.
- **`tools/broad_differential.py` reported exit 1 (a *mismatch*) when it could not run** — no
  `blake3` module, or cargo failing to build the example. It now exits 3, which `verify.sh` maps
  to a *skipped* stage, per the repository's convention.
- **`verify.sh`'s "no test binaries" branch expanded `$deps`, which is never assigned**, so
  under `set -u` it died with an unrelated shell error instead of the intended message; and the
  mutation-evidence step collapsed `mutation_evidence.py`'s exit 3 ("could not compare") into the
  stale-evidence branch, printing "commit the fresh run" and silently *not* restoring the
  committed `mutants.out/`. Both fixed. `tools/fi_instruction.sh` and `tools/mutation_check.sh`
  had `ls … | head -1` substitutions without `|| true`, so under `pipefail` an empty glob aborted
  the script before its own "no binary" guard could run.
- **`.github/workflows/deep.yml`'s `wide` job ran only on `schedule`**, while the workflow header
  documents `workflow_dispatch` as the way to "re-run the wide audit on demand" — so dispatching
  ran every job *except* that one. It now runs on both. The job's `cargo fuzz` step never
  installed `cargo-fuzz` (the same "no such command: fuzz" failure the dedicated fuzz job
  documents), so it fuzzed nothing; and the stale row count in its comment ("eleven rows" against
  the campaign's thirteen) was corrected.
- **`deep.yml` and `formal.yml` cancelled in-progress runs on one shared concurrency group**,
  which includes `schedule`. A push landing near 03:00/04:00 killed the *weekly* audit and proof
  run mid-flight *and* shared `refs/heads/main` with it, reporting as "cancelled" — so the missing
  verification read as an infrastructure hiccup. The group is now per-event
  (`…-${{ github.ref }}-${{ github.event_name }}`), which keeps the useful cancellation (a later
  push or PR run supersedes the earlier one for the same event) while giving the scheduled run a
  group of its own that nothing cancels.
- `tests/decision.rs`'s campaign-size comment said "eleven rows" (there are thirteen) and
  `tests/security.rs`'s header listed "statistical-timing" among its contents (the timing screen
  is in `tests/timing.rs`; `ci.yml`'s `--skip timing` for `security-*` is vestigial but harmless,
  and now says so).

### Numeric consistency audit: every number in the documentation, re-derived

The third audit of the round above — the one that checks *numbers* rather than code — did not
return, so this round re-ran it by hand: every security bound, every count, and every benchmark
figure in `README.md`, `SECURITY-ANALYSIS.md`, `performance.md`, `tests/README.md`, the crate
docs and the workflow comments was re-derived from the source or re-measured, and each was
checked against every other place it appears. The security argument came through unchanged, and
that is worth stating as a result rather than a claim: `2^520`/`2^-520`, `≈2^-264` over `2^256`,
`q²/2^257` = `2^-129` at `q = 2^64`, the `2^164` KDF birthday over its 328-bit state, the
`2^176` a 352-bit output would suggest, `MAX_MSG_SIZE = 2^38 = 2^32` blocks, and the multi-key
union bounds `2^-161` and `2^-456` all reconcile with each other **and with the code** — the
KDF's 328-bit state is the 256-bit chaining value plus the 9-byte tail of its
`"XSIV-ENC" ‖ T` (73-byte) input, and the 352-bit output is `km[0..44]`, because `enc_nonce` is
12 bytes, not the 24 the API takes. The counts reconcile too: the control-flow table
(`tests/variable_latency`, 35/10/26/0/5 and 3/5/21/0/0), the 32 `from_le_bytes`/`to_le_bytes`
call sites, the fourteen-row fault campaign (eleven `--test decision`, two `mac_commitment`, one
`security`), the committed mutation evidence (17 mutants, 15 caught, 2 unviable, 0 missed), and
the 95% coverage floor under `--all-features`. `performance.md`'s two tables also validate each
other: dividing its "ultra over default" column into its "over `XChaCha20Poly1305`" column
reproduces the published ultra column at every size.

Seven numbers were wrong, or described a measurement that no longer describes itself:

- **`performance.md` said the benchmark uses 3 bytes of AAD.** It uses **15** — `b"associated
  data"`, in `benches/compare.rs`, in every one of its cells and in every revision of the file.
  (The first correction of this said 16, which was itself wrong: `"associated data"` is 15
  bytes. Corrected again.)
- **Its "the 12-byte `ChaCha20Poly1305` tracks `XChaCha20Poly1305` within about 4%" was
  unsubstantiated**, and the only criterion data on disk (from a later experiment, single-pass)
  disagreed with it, ±16%. Re-measured properly — three passes, all nine sizes, same core —
  the median cell differs by 1.4% and the worst by 8.4% (256 B decryption), which is now what
  the file says, with the date.
- **Its noise floor is "across the 189 cell-runs",** which is 7 sizes × 3 measures × 3
  configurations × 3 passes. The benchmark also runs 700 B and 5000 B, which are not tabulated;
  the file now says so rather than leaving a reproducer to reconcile 27 cells against 21.
- **The README's summary said the default build is "ahead of `XChaCha20Poly1305` from 1 KiB up
  on both encrypt and decrypt".** The table it points at says otherwise: decryption is 0.82x at
  1 KiB and 0.98x at 4 KiB. It is ahead on encryption at every size (level at 1–4 KiB, inside
  the noise floor) and on decryption from 16 KiB up; that is what it says now.
- **"on the host above"** in the fault-injection section pointed at the performance text that
  moved to `performance.md` last round. It points at the file.
- **The same section claimed the second implementation is "worth 4x on a large message."** The
  measurement immediately above it gives 6.3x at 64 KiB and 9.2x at 1 MiB (witness against
  `ultra` minus the witness); 4x matched neither that nor the 11.3x that figure elsewhere in
  the file measures, against a different baseline.
- **`tests/README.md` said CI bounds the fuzzer "by `FUZZ_SECONDS` (default 120 s)".** CI passes
  libFuzzer's `-max_total_time` directly — 300 s for the default build, 150 s for `ultra`,
  900 s in the scheduled job. `FUZZ_SECONDS` is `verify.sh`'s own knob, default 120 s. The row
  also carried a "~1100 exec/s locally" that no longer describes this host — the fuzz stage of
  this round's `verify.sh --all` reports ~4,900/s — and it is gone with the sentence that
  introduced it.

Two attributions and one stale figure, same pass:

- The nonce budget ("2^48 messages … 2^-32", "randomly generate nonces with a CSPRNG", the
  prohibition on XORing a counter with a random value) is quoted from c2sp.org's
  **ChaCha20-Poly1305-SIV** specification, which is vendored here as `standard.txt`; the
  sentences said "the c2sp.org specification this construction extends", which contradicts this
  README's own statement that this is *not* that construction. The document is now named, and
  the numbers were checked against the live text (verbatim, including the NIST link).
- `deep.yml`'s coverage comment quoted 97.46% (1458/1496) from a much older `cargo-llvm-cov`,
  whose line accounting no longer matches. Re-measured with the job's own command:
  **97.89%, 113 of 5353 lines missed**. The comment now states the percentage and notes that
  the total moves with the tool, so it is not a number that has to be hand-edited on upgrade.

A note on **how the last group was found**, because it is the honest part: the audits ran as
read-only subagents, and one of them applied two of its own findings — to
`tools/broad_differential.py` and to the campaign-count comment in `tests/decision.rs` — despite
the instruction not to edit. Both were reviewed line by line against the finding they claim to
fix and against the surrounding code before being kept, and every other file in this round was
diffed to confirm no third-party edit had slipped in; the rest of the list is mine.

### Commitment: `2^520` is a *target* bound, and the literature's games are not that game

An auditor's finding, and a correct one. This repository quoted `2^520` next to the commitment
games the AEAD literature names — **CMT-1/CMT-3**, invisible salamanders — as if the number
belonged to those games. It does not, and the two are not interchangeable:

- **What `2^520` is.** A *target* bound. The adversary is *given* a ciphertext/tag (a published
  one, say) and must find a second key under which that same `(C,T)` validates. It has to hit the
  tag it was given, so it is a target: `2^-520` per candidate key, `≈2^-264` over the whole key
  space. This is correct in its own semantics, and it is what the 65-byte width buys.
- **What CMT-1/CMT-3 are.** *Attacker-chosen* games: the adversary **outputs the whole tuple** —
  two keys/contexts, two messages, and the `(C,T)` — and wins if the one `(C,T)` validates under
  both. There is no fixed value to hit, so a target bound does not describe them.
- **Why they cannot be swapped.** In the attacker-chosen game the adversary may collect tags for
  `q` self-chosen inputs and search for a **collision**, which is `q²/2^257` with birthday point
  **`2^128`** (the chaining-value birthday: keyed BLAKE3's output is a function of its 256-bit
  state, so a state collision gives byte-identical tags). The collision route the target bound
  does not price is exactly what that game offers.
- **What is *not* derived, and is now said to be not derived.** A colliding pair of tags is only
  the *first* step; the completion must also make one `C` consistent with both keys, and that step
  is circular — an adversary who knows both keys can set `M₂ = M₁ ⊕ KS₁ ⊕ KS₂`, but `KS₂` is
  derived from the very tag `T₂ = T₁` it is trying to fix, so the message it must exhibit is the
  message it was choosing. The completion is a fixed point of the tag/keystream coupling, and its
  cost is **not analysed here**. Earlier prose named the literature's games next to `2^520`, which
  implied otherwise.

What changed: `SECURITY-ANALYSIS.md` §4.5 gains a section, *"The two commitment games, kept
apart"*, with a row in its bounds table and a named open obligation in §5 (row 17: "not derived
here"); Thm 2's commitment bullet, the §8.2 attack-class row, the multi-key note, and the §5
falsification row are all scoped to the target game and point at the attacker-chosen gap; and the
README's security table now has a separate row for the attacker-chosen games that reads **"not
derived here"** rather than a number. No bound was weakened — `2^520` was always a target — but the
document no longer lends it to a game it does not answer. (The `K`-in-the-input binding and the
closed derivation route are unchanged and still argued in §4.10.)

### The performance results move to `performance.md`

The README's `## Performance` section — the three-configuration tables, the measured noise floor,
the per-layer cost tables and the "where the headroom is" notes — is now
[`performance.md`](performance.md). The README keeps a short `## Performance` section that states
the two headline results (more per message, less per byte) and the two structural latency
properties, and links out. Cross-references in the README's layer table, `SECURITY-ANALYSIS.md`,
and the release manifest were updated to point at the new file. No number changed.

### `ultra`: the `locked` layer never worked, and now does

Three defects in the same ten lines, none of which any test could see because the one
test that exercised the layer returned early with `ok`:

- **`madvise` was called with two arguments through `syscall2`.** `madvise(addr,
  length, advice)` takes three, so `MADV_DONTDUMP` landed in the *length* slot and
  `advice` was whatever happened to be in `rdx` — undefined at the ABI level.
- **`MADV_DONTDUMP` was 4.** It is 16 (`asm-generic/mman-common.h`); 4 is
  `MADV_DONTNEED`, an advice that *discards* page contents.
- **`madvise` rejects an unaligned address** (unlike `mlock`, which rounds), and the
  call was given a plain slice pointer. The range is now expanded to whole pages
  covering the key, using the page size read from `/proc/self/auxv` — 4096 is not
  safe to assume on aarch64, where 16 and 64 KiB pages exist.

Together these meant `lock_range` returned `EINVAL`, undid the `mlock`, and
`LockedKey::new` refused, which read as "the kernel will not let us lock memory" — a
deployment conclusion rather than a bug report.

`LockedKey` also **heap-allocates the key now**. `mlock` is address-based, and an
earlier version locked a key held in a local and then returned it by value: the move
left the lock on the callee's dead stack slot while the live copy sat on an unlocked
page. `locked_bytes()` went up and the test passed, which is exactly the shape that
hides this class of bug.

### `ultra`: the two gates shared one comparison, and now do not

Both gates, and both of `dual-mac`'s recomputations, called the same
`subtle::ConstantTimeEq` loop. A single fault that shortens that loop therefore
disarmed every gate at once — `dual-mac` included, because it compares through the same
function. Measured: a forgery is accepted after **2,573 attempts** with the comparison
cut to two bytes.

Under *every* configuration, the second gate now `AND`s in `ct_eq_independent`, a
differently *written* constant-time comparison (an 8-byte fold into a `u64`, one
comparison at the end). Re-measured against the same fault: **no forgery in 2,000,000
attempts**. One fault can now only disarm one of the two comparisons, so a forgery needs
two faults — which is the boundary the README's table states.

**The fold was `dual-mac`/`ultra`-only when this entry was first written, and is not any
more.** It moved into the default in the *"One defence was cheap enough to leave `ultra`"*
entry below: one extra 65-byte comparison, measured at **+1.4 ns per decryption (0.1% at
64 B)**, which is worth having in every build rather than behind an opt-in feature. Read
that entry for the current cost and gating; this paragraph is kept only so the sequence of
decisions is legible, and it does **not** describe the default build as it stands. (An
earlier version of this paragraph said the default builds were "deliberately unchanged
here" and quoted "+2.7% at 64 B" — both were true of the intermediate revision and false
of the shipped one, which is how the contradiction with the README's fault table was
found.)

### `ultra`: the stack region the key derivations used is overwritten

New in `ultra`: `scrub_stack()`. Every named local in this crate is wiped, and the
master key never survives a round trip (measured, `tools/stack_residue.sh`) — but the
`blake3` dependency's XOF output block does, holding a full `enc_key ‖ enc_nonce` in
frames this crate cannot name. Those frames *can* be overwritten, because they sit
below the entry point's own frame and are about to be reused: `scrub_stack()` writes 16
KiB of volatile zeros over that range after the last derivation, which is several times
the deepest frame measured.

Measured, same scanner, same four entry points: the default builds still show a 32-byte
`enc_key` run and a 12-byte `enc_nonce` run; `ultra` reports **clean** on all four.
Cost is the 16 KiB write, about 0.5–1 µs per operation — visible in the constant-time
trace (21,980 → 46,050 instructions) and only under `ultra`.

Honest limits, stated where the code is: it is not a proof (a compiler may spill below
the scrubbed distance), it reaches only this thread's stack, and it does nothing about a
value already written to swap — that is what `locked` is for.

### `ultra`: the whole construction is recomputed by an independent implementation

New in `ultra`: `src/witness.rs`, a second implementation of ChaCha20, HChaCha20 and
keyed BLAKE3 (the reference CV-stack tree, the chunk/parent structure, the XOF), plus
the construction over them, written from the specification and sharing no code with the
crate's path — not the `blake3` dependency, not the SIMD kernels, not `derive_tag`, not
the buffering.

Both decrypt entry points require its agreement (`witness_tag == computed_tag` **and**
`witness_plaintext == plaintext`) and `encrypt` cross-checks its tag before returning.
The agreement is a `Choice` folded into the existing second gate rather than a check of
its own: as a separate `if`, it would be a secret-dependent branch outside
`accept_or_reject`, which is what the suppression file forbids (measured: 7 ctgrind
reports, all in `decrypt`), and it would add a branch a single fault could skip.

**The encrypt-side cross-check had exactly that defect, and the new run found it.**
Written as `if !bool::from(witness::encrypt_tag(..).ct_eq(&tag)) { return Err(..) }` it
is a branch on the tag — both operands are secret-derived — and `tools/ctgrind.sh
--features ultra` reported it inside `encrypt`. That is the check the suppression file
may not cover, so the comparison now goes through `accept_or_reject` like the decrypt
side's: two slots written before the call, two serial reject-first checks, and the
caller branches only on a discriminant written as a constant. The encrypt-side refusal
is a fail-safe rather than a forgery defence (a fault there would otherwise emit a
ciphertext the peer refuses, so it is availability, not authenticity) — but the branch
was real, it was on the secret path, and nothing in the repository could see it until
this configuration was run.

**Why this model needs an implementation and not another comparison.** `dual-mac`
derives the tag twice, but both derivations are the same machine code: a fault in
`derive_tag` or the keyed BLAKE3 under it changes both answers *in the same direction*,
which is precisely what the two gates cannot see. The witness closes that, and it is the
mechanism behind every accepting byte `tools/fi_instruction.sh` finds — those live in the
shared KDF/MAC/SIMD code (the accepting sites are the same addresses in the opt-out and
hardened builds, which is how that was established), and none of that code is on the
witness's path.

**Cost**: it is a scalar implementation, so the cost is per byte rather than fixed.
Measured with `examples/bench_aead.rs` (release, this host), `ultra` against
`hardened,dual-mac,locked,rng` — which is `ultra` without the witness: decryption 30.1 →
20.8 MiB/s at 64 B, 259 → 121 at 1 KiB, 1462 → 232 at 64 KiB, 1767 → 192 at 1 MiB.
Cachegrind instruction counts agree in shape: +17 k instructions per 64 B message on the
decrypt path, +64 M on a 1 MiB one. `ultra` is for callers who have decided that is worth
it; the four features can also be listed without the witness. **The witness's buffers are
a second and third copy of the message on the decrypt paths** (three times the message in
flight rather than two), all allocated up front by `src/lib.rs` — `witness::decrypt`
writes into a caller slice rather than allocating, so a refusal is
`Error::AllocationFailed` from the documented place instead of an `abort` inside the
witness.

**Found while wiring it up, and fixed: an allocation that could return through live key
material.** The in-place path's witness buffers were allocated where they are used —
after `derive_material`, `derive_enc` and four live locals — so an `AllocationFailed`
from either `?` returned with the MAC key, the encryption seed, the per-message key and
nonce sitting in the frame, unwiped. This is the same defect `encrypt` was fixed for in
the previous revision (`allocate before deriving`), reintroduced by adding an allocation
below that line. Both buffers now come first, and
`tests/security.rs::every_allocation_happens_before_any_derivation` asserts the ordering
for all three entry points, since nothing outside the crate can observe a stack frame.

What it does **not** buy, stated on the README's row rather than implied: both
implementations run on one CPU and one compiler, so a fault that hits both, or a
systematic error in both, is outside what agreement can detect.

### The security analysis now goes down to each primitive conjecture, and proves the combination adds none

`SECURITY-ANALYSIS.md` had the composition theorem and a per-hazard table; it did not push its
assumptions down to the level where they stop being arguable, and it did not prove the thing a
reviewer asks first about a *new* pairing of two cipher families: that using ChaCha20 and BLAKE3
together in this shape introduces nothing the primitives do not already have. Two sections added.

**§2.1, the assumption tree.** Every claim now descends L0 → L4: the L0 claim (MRAE security),
the L1 composition theorems that carry it (SIV/DAE from Rogaway–Shrimpton 2006; the
key-derived-from-tag variant from GCM-SIV / RFC 8452; the standard reductions used at the
joints — PRF ⇒ collision resistance, PRF output splitting, cascade, counter-mode-from-a-PRF),
the L2 lemmas proved here, and then the L3 primitive conjectures, each with its own falsifier.
Two of those are worth naming because they are usually conflated:

* **L3.1 (the ChaCha20 block function is a PRF) and L3.2 (HChaCha20 is a PRF) are separate
  conjectures**, not one. They are the same permutation in two modes — feed-forward
  (`P(x) + x`, the Even–Mansour shape, a PRF up to the birthday bound and known to fail
  beyond it) versus truncated, unfed output (`trunc(P(y))`, which is *not* a PRF in general
  because a truncated permutation can be distinguished by collision counting). Neither implies
  the other, and this construction uses both.
* **L3.4 (the BLAKE3 tree preserves PRF-ness) is not inherited from Merkle–Damgård results.**
  The theorems that an iterated hash from a PRF compression is a PRF (Bellare–Canetti–Krawczyk
  for HMAC/NMAC) are about sequential iteration. What supports the tree is structural —
  injective node encodings through the chunk counter, block index and flags — and the document
  now says so instead of leaving "BLAKE3 is a PRF" as one unexamined item.

**§4.10, the interaction inventory.** The five uses of the primitives are enumerated with their
keys and inputs; the six values that cross between them are listed; every pair that could share
a key, a domain point or an output is discharged as either an L1 composition, a *structural*
disjointness, or a bounded-probability event. Two of the structural ones are proved outright:
**S1**, the two keyed-BLAKE3 input spaces are disjoint because their 8-byte domain prefixes
differ (so those two uses stay separate even in the impossible case `mac_key = enc_seed`); and
**S2**, for one `(K, N)` the key-material block is at a *different* ChaCha20 domain point than
XChaCha20-Poly1305's first data block, because the label sits exactly where that scheme leaves
NUL padding — a separation by construction, not a coincidence, and the reason a mixed deployment
cannot share keystream. Completeness is the load-bearing part, so it is mechanised:
`tests/construction_inventory.rs` counts the call sites of each primitive and fails when the set
changes, pins both lemmas, and was verified non-vacuous by planting a sixth use of `hchacha20`
and by setting `DOM_ENC = DOM_TAG` (both caught). The *value* half of S2 is a unit test, since
only the crate can reach its internal derivation.

What the document now states explicitly, in §4.10 and §6: a break of this construction must be a
break of L3.1–L3.6 or of an L1 theorem, because the composition itself assumes nothing joint
about the two families. A future cryptanalytic relation between ChaCha20 and BLAKE3 would
present itself as a break of one of those primitive conjectures — the distinction matters
because a composition flaw is this crate's to fix and a primitive break is not. (L3.6 was added
by the external audit below: it is the one conjecture the *encoding* introduces, and it is about
BLAKE3 alone, not about the two families together.)

### The performance table did not describe the shipped build

`README.md`'s head-to-head table against RustCrypto's `chacha20poly1305` was measured
before `hardened` became the default, and its **decrypt** column was never re-measured: it
claimed 1.41x at 64 bytes where the shipped build measures **1.02x**, and 1.28x at 256
bytes against **1.01x**. Both tables are re-measured as a whole now (`cargo bench --bench
compare`, this host, `chacha20poly1305` 0.10.1 / `poly1305` 0.8.0 / `blake3` 1.8.7 from
`Cargo.lock`), the correction is written into the section rather than silently applied,
and the note names both causes: `hardened`'s second gate is fixed per-message work on the
decrypt path — two 65-byte constant-time comparisons, the volatile re-reads, the
fail-closed plumbing and the wipes — so it shows up at 64 bytes and is invisible at
1 MiB; and RustCrypto's own decryption got faster in this dependency set. Encryption is
unchanged within noise (1.53x at 64 B here against 1.54x there, 1.34x at 1 MiB against
1.36x). The general lesson is the one this repository keeps relearning: a number that was
true when it was written is not a number that is true now, and a table is measured as a
whole or not at all.

### Six defects in the *evidence*, found by auditing the verifier instead of the code

Nothing here touches the construction or the wire format. All six are in the machinery
that is supposed to catch defects, which is where this repository has found its worst
bugs before — and one of them was a claim ("`--all` = everything") that was false in the
same way the old "a skipped check counts as a pass" was.

1. **`./verify.sh --all` did not mean everything.** It set `--kani`, `--cross-exec`,
   `--miri` and strict mode, while `--deep` set those *plus* `--ctgrind`, `--deny`,
   `--fuzz` and `--tsan` — and `README.md` described `--all` as "# everything". The two
   names are now one switch set, and both are strict: a run under either refuses to
   finish while any stage was skipped.
2. **No local invocation ran the tool-level gates at all.** The 13-row fault campaign,
   both instruction sweeps, the cache-profile differential (and its planted-leak
   control), the planted-bug checks, the Kani cfg check and the 4000-vector differential
   were wired into CI and into nothing else, so a contributor working locally had no way
   to reproduce the checks the project's claims rest on. New `--tools` stage, included in
   `--deep`/`--all`, with the same exit-3-is-a-skip discipline the tools already follow.
3. **`build.log` and `executables.txt` were committed to the repository.** They are
   byproducts of the `cross-exec` step, which wrote them into the checkout; running the
   step body by hand (which is exactly what this repository's own debugging advice says
   to do — see `tools/README`-style notes in the workflows) dropped them in the working
   tree, and a later `git add -A` swept them in with a host's local paths inside. The
   step writes them to `$RUNNER_TEMP` now, the two files are gone, and `.gitignore`
   covers them so a manual run cannot repeat it.
4. **`mutants.out.old/` was tracked.** `mutants.out/` is committed on purpose — it is
   the evidence the mutation step produces and it must match HEAD — but the *previous*
   run's snapshot is stale by construction: 39 files, ~1 MB, diffs against line numbers
   from an older revision, and in every mutation run's commit. Ignored now, and
   `tests/README.md` says why.
5. **`check.sh` printed `plus: command not found` on every run.** A continuation line in
   its usage block had lost its `#`, so `plus big-endian powerpc64 via qemu-ppc64` was
   executed as a command. It survived only because the block sits above `set -e`.
6. **`check.sh --help` and its own header had drifted**, and `--help` described `--all`
   as "both of the above" long after that stopped being true; `verify.sh` had no `--help`
   at all. Both scripts now print their own header text, so there is one copy of the
   usage to keep true.

7. **"`mutants.out/` must match HEAD" was an aspiration.** The directory is committed as
   evidence, `tests/README.md` requires that it describe the current source, and nothing
   checked it — it was refreshed when someone remembered. The CI mutation job now keeps
   the committed copy aside, runs the campaign, and compares the two with
   `tools/mutation_evidence.py`: same mutant set, same outcomes, and deliberately *not*
   the line numbers, durations or log paths that move on every run. (The comparison was
   verified both ways: a run against its own output passes, and the pre-`ultra` snapshot
   in `mutants.out.old/` fails with the two mutants that no longer exist.) Refreshing
   `mutants.out/` locally after this was measured at 1998 changed lines with *zero*
   change to `caught.txt`/`missed.txt`/`unviable.txt` — which is why the committed copy
   stayed as it was: the gate says it still describes this revision.

8. **The fuzz target never ran under `ultra`.** It is the only configuration that
   exercises `src/witness.rs`, which is new code on the caller-controlled path: it parses
   arbitrary lengths and carries its own ChaCha20 and BLAKE3, so "no panic, no
   out-of-bounds, every corruption rejected" was a claim about code the fuzzer never
   reached. Both the per-push job and the scheduled soak now run the target twice, the
   second time with `xchacha20-blake3-siv/ultra`, and the second run is preceded by an
   `nm` check that the binary really contains witness symbols — a silently dropped
   dependency feature would otherwise turn it into a duplicate of the first run. (That
   guard's own first version had the bug this repository documents in `tools/ctgrind.sh`:
   `nm ... | grep -q` under `set -o pipefail` dies of SIGPIPE on the first match and
   reports failure on a binary that has the symbols. It is `grep -c` and a numeric test
   now, and the failure message says what it checked.)

Also: `ultra`'s central claim — that the witness shares nothing with the crate's path
except the specification — was prose. It is now a test
(`tests/ultra.rs::the_witness_shares_only_the_specification_with_the_crate`) that reads
the module's non-test source and forbids `crate::` beyond the one specification import,
and forbids `blake3`, `subtle`, `zeroize` or `getrandom` entirely; the test was verified
to fail against a planted `crate::TAG_LEN` use, so it is not vacuous.

### The security argument, written out as a reduction — and two properties it needs, tested — and two properties it needs, tested

New: `SECURITY-ANALYSIS.md`. The construction as a tuple of functions; each assumption as
an explicit game (ChaCha20's block function, HChaCha20, keyed BLAKE3 — all three assumed,
and the document says so in those words — plus the injectivity of the encoding, which is
*proved* there by inspection); the SIV/DAE theorem with its five-hop reduction, the bound
(`q²/2^257 + q·2^-520` plus the PRF advantages — the collision term here is the corrected one;
this entry originally recorded `q²/2^521 + q²/2^353`, see the audit entry below), and the place each
assumption enters; every pair of uses of one primitive enumerated with what separates it;
and a falsification table — what would refute each claim, which refutations have been
attempted, and which are out of reach of any test.

Two findings came out of writing it, both recorded rather than fixed:

* **The two ChaCha20 uses share counter 0.** `derive_material` burns counter 0 of
  `(subkey, "XSIV" ‖ N[16..24])` for the key-material block, and the message keystream is
  counter 0 of `(enc_key, enc_nonce)`. They are separated by key and by nonce, not by
  counter, so the separation is a probability statement (`≈ 2^-352`) about two secret
  values — not computable, and not detectable, by anyone without the master key, and the
  format is frozen, so the structural remedy (reserve counter 0, start the message at
  counter 1) is a note for a future revision rather than a change here.
* **Two properties the reduction needs had no test.** `nonce_reuse_does_not_reuse_the_keystream`
  checks the mechanical content of misuse resistance in the form that cannot be fooled by a
  coincidence — under one key and nonce, `ct₁ ⊕ ct₂` must not equal `M₁ ⊕ M₂`, and a change
  confined to the AAD must move the *first block* of the keystream; a scheme whose keystream
  came from `(key, nonce)` alone would fail that assertion while passing every other test in
  the suite. `the_key_material_block_is_not_the_message_keystream` computes both uses of
  ChaCha20 for a spread of inputs and requires them to differ, so the collapse described
  above becomes a test failure rather than a discovery.

### An external audit: four findings, and what each one turned out to be

An independent reader went through `SECURITY-ANALYSIS.md` and `src/lib.rs`. Three of the four
were security claims that were wrong and one was a real bug in `ultra`. All four are answered
here rather than argued away.

**1. The tag's collision bound is `2^128`, not `2^260` — the width never bought collisions.**
Every one of the 65 tag bytes is an output block of the *same* root compression, so the tag is a
function of BLAKE3's root state: the **256-bit chaining value**, the final block, its length, the
counter and the flags. Two inputs that agree on that state have byte-identical tags at *any* width,
which caps *collision* properties at the birthday bound of a 256-bit state — `2^128` — and no
output length can raise it. Worse, the collision is constructible: hold the final block fixed,
vary the prefix, and a chaining-value collision (`2^128` by birthday) makes the two tags equal.
The old rationale ("commitment is a collision property, so an `n`-bit tag caps it at `2^(n/2)`;
65 bytes gives `2^260`") treated the tag as 65 independent random bits, and the derived
`(key, nonce)` term was wrong too, in the same way: `q²/2^353` is the birthday of the *output*
size, while the state the KDF's root compression sees is 328 bits (256-bit chain value plus a
72-bit final block), so that event's own birthday is `2^164` — and it is dominated by the tag
collision, which implies it, so the DAE bound keeps one `q²/2^257` term. Corrected in
`SECURITY-ANALYSIS.md` (§3 Thm 2, §3 Thm 4's bound, §4.5, §4.10's table, §5 row 16, §6), in
`README.md`'s security table, and in `TAG_LEN`'s doc comment. The corrected bound is
`q²/2^257`, i.e. `2^-129` at `q = 2^64` queries. The wire
format is untouched — the frozen `v0.2` tag stays 65 bytes.

Following the correction through exposed one thing the finding got half right, and it is worth
recording because the first draft of this entry got it wrong in the other direction: **commitment
is a *target* problem, so the width was never about collisions at all.** A second key that opens
a given ciphertext must make its tag computation output the *published* tag — a `2^-520` event
per candidate key, so enumerating the entire `2^256` key space succeeds with probability `≈
2^-264` and no second key is in reach. With a 32-byte tag the same enumeration expects `≈ 1`
second key (`2^256 · 2^-256 ≈ 1`), which is the non-committing failure mode of the 16-byte-tag
SIV family. So the tag's width *is* load-bearing — for the commitment, through the target — the
old rationale reached the right decision through the wrong property, and the "33 bytes buy
nothing" line that appeared in a first draft of this correction was itself wrong and has been
removed. What the width genuinely does not buy is collision resistance (`2^128` either way) and
forgery resistance (`2^256` either way, key-search-bound).

**2. Under nonce reuse, a tag collision hands over `M₁ ⊕ M₂`, not just equality.** SIV's misuse
story is "the adversary learns equality, and the length"; the audit pointed out that this holds
*while the tags differ*. If two distinct messages under one nonce collide in the tag — the same
`2^128` event — they are encrypted under the same derived keystream, so every ciphertext pair
satisfies `C₁ ⊕ C₂ = M₁ ⊕ M₂`: a two-time pad, and not one the adversary has to cause, because
whoever observes both ciphertexts gets it. §3's Corollary now states it, `README.md`'s
deterministic-encryption bullet states it, and §5 row 9 no longer reads as if a collision were
merely a duplicated tag.

**3. The master key both keys the tag hash and appears in its input — which is an assumption.**
`derive_tag` feeds `K` into the head *and* uses `mac_key = f(K)` as BLAKE3's key. The document
had been reducing the tag to A3 ("for a uniform key `k`, `x ↦ B3(k, x)` is a PRF"), and that
reduction does not exist: A3's key is independent of its input, while here the key is derived
from a value the input contains. The audit supplied a separation sketch; `SECURITY-ANALYSIS.md`
§2.1 now carries it as **L3.6**, with an explicit counterexample hash that is A3-secure yet makes
the composed map constant (so the gap is real, not a missing paragraph), the reason BLAKE3 is
still believed to satisfy it (the key words *are* the initial state, the keyed mode is
flag-separated, nothing carries message words into the key schedule), and its own falsifier.
§3 Thm 2's proof now names L3.6 as the hop it uses, §4.10's closing claim is narrowed to *no
joint assumption about the two primitives* (L3.6 is about BLAKE3 alone and about this layout),
and §5 gained row 15. The design conclusion stands, and with a sharper reason than before: without
`K` in the head, two keys whose 512-bit key-material blocks collide (`2^256` by birthday) would
give equal tags *and* equal keystreams, so a ciphertext opening under both keys would cost
key-search — not committing. Binding `K` removes that route; the price is one declared
assumption. `TAG_LEN`'s doc comment already pointed at this caveat; the document it points at now
contains it.

**4. `MADV_DODUMP` was named in a commit message and never called — a real bug.** `lock_range`
sets `MADV_DONTDUMP` on the key's page so a core dump cannot capture it; `unlock_range` was
supposed to undo that before the page returned to general use, and did not — the constant existed
nowhere in the source. `VM_DONTDUMP` is a per-mapping flag, it is sticky, and `munlock` does not
clear it, so the effect was a `LockedKey` that silently excluded whatever pages it had touched
from core dumps for the life of the process. `unlock_range` now issues `MADV_DODUMP` (17, from
`asm-generic/mman-common.h`) over the same page-expanded range it unlocks, and
`tests/locked.rs::unlocking_restores_core_dump_inclusion` reads `VmFlags:` for the mapping out of
`/proc/self/smaps` and requires `dd` to be gone. Verified non-vacuous by deleting the call and
watching it fail with `flags: rd wr mr mw me ac dd sd`.

The commit that added that test also found that the check cannot be a *portable* one: under
`qemu-aarch64` a successful `mlock` and `madvise` leave `VmFlags` at `rd wr mr mw`, because the
emulator keeps guest mappings in its own bookkeeping and does not synthesize the field (measured —
and the reason the first draft of the test failed in stage 5 of `verify.sh`). The test now skips
loudly, naming that, when the mapping it read does not even show the `lo` the sibling
`the_key_itself_is_locked` has just observed; and a second test,
`the_dump_advice_is_issued_on_the_right_range`, pins the call against the shipped source instead —
the constants (16/17), the three-argument `madvise`, and the page alignment of both ranges — which
is the half that runs on every host, emulated or not. Both are non-vacuous by construction: two
planted defects (the unlock call reverted to `MADV_DONTDUMP`, and the constant set to 4) each fail
them — the first fails both, the second only the source check, which is the division of labour
between them.

### A second audit's assumption ledger: one item proved, one already falsified, one made precise

A second reader sent a lettered list of assumptions with a verdict per item. Four of the seven
verdicts matched this document exactly; the differences are worth recording because two of them
are corrections *to* it.

* **"The two-level derivation cascade is a PRF"** was listed as assumed, "on record, at the same
  level as XChaCha20 itself". This document does better than assume it: `Thm 1` *proves* it from
  L3.1 + L3.2 by a two-step hybrid (replace the HChaCha20 output by a random function, then each
  block-function evaluation by an independent one — legal because distinct nonces give distinct
  key/point pairs). One fewer assumption than the audit credited, and the proof is three
  sentences because the construction is XChaCha20's own derivation.
* **"The 520-bit XOF output gives more than `2^256` collision resistance"** was marked falsified,
  and that is right — this document had already corrected it (`2^128`, §4.5). What the audit's
  phrasing adds is scope: the falsification is not about this crate's tag encoding but about
  BLAKE3's XOF *as such*, since any two inputs that agree on the final block collide in the
  output as soon as their chain values do. §4.5 now says so, which also answers "could the
  encoding have avoided it?" — only by not being a single-root XOF.
* **"The `K`-in-the-head step needs a proof"** is the one item this round changed. It cannot be
  proved from the primitives' PRF assumptions, and §2.1 now says why in a form an auditor can
  check: the reduction would need the preimage of the challenge key, so no black-box reduction
  exists, and a counterexample hash shows the step is strictly stronger than L3.3. What it *is*
  immediate under is a random-oracle model of keyed BLAKE3 — strictly stronger than the PRF
  assumption — and the document declines to buy the proof at that price and says so. L3.6's
  statement was also rewritten into the well-posed form (`(N, A, M) ↦ T` with the secret inserted
  by the scheme; "a PRF in `K`" over inputs containing `K` is not a game an adversary can even
  play), since the loose phrasing invited exactly the "needs proof" reading.
* **The other four** (ChaCha20 PRF, keyed BLAKE3 PRF, HChaCha20 PRF, SIV composition theorem)
  match L3.1/L3.3–L3.5 and L1.1–L1.3 as assumed-or-cited. The audit's citation "PSV06" for the
  DAE theorem does not resolve to a paper; checking it turned up a real defect *here* — this
  document cited RS06 under a title that is not the paper ("…MAC-then-Encrypt…"). Corrected to
  *Deterministic Authenticated-Encryption: A Provable-Security Treatment of the Key-Wrap Problem*
  (EUROCRYPT 2006; full version ePrint 2006/221), with NRS14 noted as the MRAE formulation §3 uses.

New in the document: **§2.2**, a one-table ledger mapping an auditor's lettered list onto this
document's names and statuses (including the warning that the letters differ from §2's own A1–A5),
so the next reader does not have to reconstruct which items are proved, which are cited, and which
are conjectures with falsifiers. No code and no wire format changed.

### A third audit: two real defects, one false positive in a tripwire, and four gaps closed

Twenty-two items from a third reader. Nine were already fixed or already documented here (the
collision bound, the two-time-pad consequence, the `MADV_DODUMP` call, the unchecked length sum,
the counter-ceiling analysis, the 2× allocation peak, the non-blocking timing/stack jobs, the
self-audit caveat, the post-quantum collision level); the rest are answered below. Two of them
were defects *here*, one was a defect in a *test*, and four were genuine gaps in the
user-facing documentation.

**Fixed in the code:**

* **`Plaintext` had no `PartialEq<Plaintext>`.** Comparing two decrypted values did not
  compile, and the fallback every caller reaches for is `a.as_slice() == b.as_slice()` — a
  short-circuiting comparison, i.e. exactly the leak the rest of the file spends its
  constant-time budget closing. (The reader hit the compile error and took the fallback.) The
  earlier revision left the impl out *deliberately*; the reasoning was sound and the
  consequence was worse than the impl, so both `Plaintext == Plaintext` and the by-reference
  spelling now route through `subtle::ConstantTimeEq` like every other comparison. Covered in
  `test_plaintext_eq_semantics`.
* **`LockedKey` was neither `Send` nor `Sync`** — it owns a raw pointer, so the compiler
  derives neither and the module had not stated either by hand. The effect was that an `ultra`
  user could not hand a locked key to a worker thread: the key-residency feature forced a
  single-threaded shape on the surrounding program. Both impls are now stated, each with a
  `// SAFETY:` argument (uniquely owned allocation, no thread-affine state, `mlock`/`munlock`/
  `madvise` are process-wide, every shared access is an immutable borrow), and
  `a_locked_key_can_move_to_another_thread` exercises the claim by moving a key to another
  thread, reading it there, and dropping it there — which is where the wipe, the `munlock` and
  the `MADV_DODUMP` run. A `SAFETY` comment is not evidence; that test is.

**Fixed in the tests (a false positive, which is worse than a miss):**

* The control-flow tripwire in `tests/variable_latency.rs` skipped `impl` headers with
  `starts_with("impl ")`, so it counted the `for` in `unsafe impl Send for LockedKey` — and in
  the pre-existing `impl<const N: usize> PartialEq<…> for Plaintext` — as loops. Adding two
  `unsafe impl` lines moved the `for` count by two while adding no branch, which is how it was
  found. `is_impl_header` now recognises all three spellings and the count is 26, four phantom
  `for`s lighter (28 → 26; `README`/`tests/README` prose updated with the table). A tripwire
  that fires on false positives is one people learn to update without reading.

**Closed in the documentation** (each was a real gap, not a wording fix):

* **The verification direction is a fixed point, and the lemma's title said it was not.** §3's
  acyclicity lemma was titled "…is a DAG, not a fixed point", which contradicts Thm 2's
  commitment bullet two pages later ("it would have to be a fixed point of that coupling as
  well"). Both are right about different directions, and the document now says so: encryption
  is a DAG (that is what makes it terminate), verification is the fixed-point test
  `T* = F_C(T*)`, and it is single-pass computable because the derived key depends on `T` only,
  not on `M'`.
* **Multi-key deployments were not quantified.** §3 gains a "Multi-key deployments, quantified"
  paragraph: the standard hybrid gives the factor `Q` on every term of Thm 4's bound (the
  collision term becomes `Q·q²/2^257`, i.e. `2^-161` at `2^32` devices × `2^32` messages), the
  commitment properties are per key and do not weaken, collisions do not cross keys — and
  multi-target key search divides the cost (`2^256/Q`, so `2^224` for a `2^32`-device fleet),
  which is the one number in that paragraph a deployment should actually read.
* **L3.6's blast radius is now stated.** §6 says plainly that if L3.6 fails, every tag-derived
  property fails with it — forgery, both commitment properties, and the per-tag key separation
  that makes nonce reuse survivable — while the keystream primitive itself does not depend on
  it. No partial failure: the tag is one object.
* **Replay was never mentioned.** `README.md`'s "cannot fix for you" list and `SECURITY.md`'s
  out-of-scope list now carry it: decryption is a deterministic function of
  `(K, N, A, C, T)`, so a retransmission authenticates forever, "it authenticated" never means
  "it is new", and freshness needs protocol state.
* **The nonce section now says what a repeated nonce can cost**, including the case the reader
  is most likely to build by accident: varying only part of the 24 bytes (a 64-bit counter in
  the last 8 is the common shape) makes the *effective* nonce space that part — collisions after
  2^32 messages rather than 2^96. For SIV that is the survivable case, but the cost of a
  repetition is the equality leak plus, on a tag collision, the two-time pad, and an application
  that believes it has 192 bits of separation when it has 64 should know.
* **The 32-bit length guard is now in `README.md`** rather than only in §4.8 and a test's doc
  comment: `check_lengths` cannot fire on a 32-bit target (the limit exceeds `u32::MAX`), so the
  caller is the limit there.

**Supply chain:** every `uses:` in the three workflows is now pinned to a full commit SHA with
the moving tag in a comment (72 references, resolved through the API and verified against the
`gh api` recipe in the new header comment). The repository argues for reproducible builds and
was executing unpinned third-party code on every push; an auditor was right to flag it.

Not changed, with the reason: the tag's width (it is the commitment — see the earlier entry),
the counter-0 coincidence (§4.1, structural fix costs the format), the `MAX_MSG_SIZE` ceiling
(§4.6, a build-time binding), and the timing/stack-residue jobs staying non-blocking (shared
runners cannot gate on a `t`-test, and the strict form is one flag away).

### The audit's outstanding obligations: independence, determinism under repetition, and the attacker's procedures

A full mathematical audit pass, asking the three questions that are usually left implicit:
are the assumptions simultaneously satisfiable, is any of them redundant, and what *is* the
procedure an attacker would run? Four additions and one real self-contradiction found:

* **§2.3: consistency and non-redundancy of the conjecture set** — new, and the part an
  assumption audit usually skips. *Consistency*: all six hold together if `CC`/`HC` are random
  functions and keyed BLAKE3 is a random oracle, since a random function does not care what its
  input means — which is also the cleanest statement of *why* L3.6 is believed ("close enough to
  an oracle in this one use" rather than "is an oracle"). *Non-redundancy*: a separating object
  for each implication that might have been assumed, e.g. keep BLAKE3's compression but ignore
  half the left chaining value at the root — L3.3 still holds, L3.4 fails *deterministically*, so
  the tree conjecture is not a consequence of the compression conjecture; and the same trick one
  level up for L3.5 (blocks past the first defined as constants). Each of the six is shown to be
  pulling its own weight.
* **§3: a lemma that each hybrid preserves determinism.** Thm 4's comparison is against an ideal
  scheme that is *deterministic in* `(N, A, M)` (repeated queries repeat answers — that is the
  whole content of "misuse degrades to equality"), and the adversary may repeat a nonce. If any
  hop of the chain had replaced its object with per-query freshness, the hybrid would differ from
  the real scheme for exactly the adversary the misuse claim is about, and the bound would be
  vacuous. The lemma shows each hop keeps the oracle a function of the query — with hop 4's
  replacement keyed by the derived pair rather than by the query, which is also what keeps the
  collision event visible to the bound instead of erasing it. This was implicit before; an
  auditor is entitled to it explicitly.
* **§5.1: the falsification procedures, not just their verdicts.** Per claim, the algorithm an
  attacker runs and its per-attempt cost in primitive calls: key search at `2^256` (`2^256/Q`
  multi-target), forgery as a *target* at `2^-520` per fresh tag with key search as the minimum
  (`min(2^520, 2^256)` is the key search), commitment as `2^-520` per candidate key
  (`2^-264` over the whole key space — and `≈ 1` with a 32-byte tag, which is the row that makes
  the width load-bearing), and the tag-collision procedure with the key (2^128 birthday, fixed
  tail) versus the keyless one (wait for it; then the two-time pad is free). Also the
  falsification-of-a-falsification: the derivation route through colliding key-material blocks
  (`≈ 2^256`) *still fails* because `K` is in the tag's head.
* **§5.2: what we cannot run, in the order it would take the argument down** — a full-round
  distinguisher (kills the primitive conjectures), a concrete distinguisher for the composed tag
  map (kills L3.6), a cheaper-than-`2^128` collision search with a fixed tail (kills the
  nonce-reuse story, and it is the smallest number in the table), and a cheap inversion of the
  key/input separation (the other side of L3.6). Plus the record that the programme is not
  vacuous: three implementation defects and one *claim* (the `2^260` bound) were falsified by
  exactly this kind of reading.
* **§6: a self-contradiction removed, found by writing the summary.** The "Not claimed" bullet
  still said, from the first over-corrected draft of the collision fix, that 65 bytes and 32
  bytes are "equivalent in both properties" — which contradicts the target-bound argument given
  three sections earlier (§4.5) and, worse, was the kind of sentence a reader would quote. It now
  says the accurate thing: the width does not raise the *collision* level (2^128 either way) and
  it *is* what carries the target commitment (2^520 vs the key-search-level 2^256), so it is
  load-bearing and the frozen format is the second reason, not the only one.
* **§6: the strongest true sentence about the construction**, in one paragraph: there is no
  standard-model proof and there cannot be one; what is proved is that the composition is not
  where the risk is — every risk is one of six named conjectures with falsifiers, and four of the
  six are about single primitives rather than about this scheme.

Documentation only: no code, no tests, no wire format. The claims themselves are unchanged — this
round adds the obligations that make them *checkable* rather than the conclusions.

### Supply chain: the pinning stays, and the reason it is livable is now automated

The SHA pinning from the previous entry has a real cost, and it is worth naming rather than
leaving implicit: a tag like `@v7` picks up upstream fixes by itself, while a pinned commit does
not — so "we are stuck on an old action and did not notice" is a failure mode *introduced* by
pinning. Both halves are now in place:

* **The pin stays.** Relaxing to `@v7` restores the fix path by handing the decision of *what
  runs in this repository* to whoever can move that tag — the class of attack the pinning exists
  to close, and the one that has actually been used in the wild (an action's tags repointed to
  exfiltrating code, hitting every repository that used them). Here the blast radius is specific
  and worth stating: no repository secrets exist to steal, every job is `contents: read` except
  `release`, and that job holds `contents: write` to attach the built `.crate` to a GitHub
  release — so the asset a repointed tag could tamper with is **the published artifact of a
  cryptographic library**, plus the CI evidence itself.
* **`.github/dependabot.yml` is the other half** — new. `github-actions` updates run weekly and
  rewrite the SHA **and** the `# vX` comment beside it (one grouped PR), so the workflows keep
  both immutability and a visible version; `cargo` updates do the same for the committed
  `Cargo.lock`, with minor/patch grouped and majors in their own PR. That is the sync mechanism:
  an upstream fix arrives as a pull request that CI validates, not as a silent drift.
* **Two repository settings were off, and are now on:** Dependabot alerts and Dependabot
  *security* updates (`security_and_analysis.dependabot_security_updates` read `disabled` before,
  `enabled` after) — the second is the one that proposes a fix promptly when an advisory lands,
  rather than waiting for the weekly batch. Revert with
  `curl -X DELETE .../vulnerability-alerts` and `.../automated-security-fixes` if a deployment
  prefers to track advisories by hand; `cargo audit` already fails the Deep workflow on an
  advisory that reaches a lock file (it, not `cargo-deny`, is the check whose graph includes
  dev and optional crates), so the *detection* half was never missing.
* Not enabled: secret scanning and push protection (both are free for public repositories and
  would have caught a token in a file — the one thing this project's own instructions forbid).
  They are one call each, and they are left to the owner because push protection can also block
  a legitimate push that *looks* like a credential, which is a workflow change rather than a
  hardening toggle.

### The update path found a bug in the pinning, on its first run — which is the point

Dependabot opened five pull requests within minutes of the config landing, and the actions one
was **failing CI** — not because the new actions are bad, but because of a defect in the pinning
it was trying to update:

* `dtolnay/rust-toolchain` takes the toolchain's *name from its ref* (`@nightly`, `@1.85.0`,
  `@stable`). Main's per-branch SHA pins work — verified in the logs, the action resolves the
  toolchain from the pinned SHA's branch — but when Dependabot groups a bump it rewrites *all
  three* refs to the default branch's SHA, so `# nightly` becomes stable. The PR's TSAN job failed
  with `rust-src` missing *for the stable toolchain*: the nightly jobs had silently become stable,
  which would have taken out Miri, `-Zbuild-std` for TSAN, and the MSRV job (1.85.0 → stable)
  had it merged. Detected before merge, by the CI run on the PR — which is exactly what the
  automated update path is for.
* **Fix, in all 20 `uses:` sites:** name the toolchain explicitly (`with: toolchain: nightly` /
  `stable` / `1.85.0`). The ref then only selects *code* for the action, any SHA is safe, and
  Dependabot's grouped bumps become harmless. Verified structurally: a YAML walk over the three
  workflows asserts every `dtolnay/rust-toolchain` step declares its toolchain.
* The other four PRs are ordinary dependency bumps and are left open for review — with one caveat
  worth writing down: `chacha20poly1305` and `aead` are the *benchmark reference* in
  `benches/compare.rs`, so bumping them (0.10 → 0.11 / 0.5 → 0.6) invalidates the head-to-head
  numbers in `README.md` until they are re-measured; that is a "review the diff and re-run the
  benchmark" PR, not a merge. `criterion` (dev-only) and `getrandom` (the optional `rng` feature)
  are the two that are plausibly mechanical.

### The first five Dependabot pull requests: two merged, two closed with measurements, one parked

Handled by the rules the repository already applies to itself ("a release must not exist for a
commit that did not pass" — the same holds for a merge), with the evidence taken from each PR's
own CI run rather than from the version numbers:

* **#1 (actions group: `checkout`, `rust-cache`, `upload-artifact` v4 → v7.0.1) — merged.**
  27 checks green after the toolchains were named explicitly (§ above; before that fix the PR
  was red for a reason that had nothing to do with the new versions). `upload-artifact` v5–v7
  are the Node 24 runtime, ESM and the new direct-upload path; the `name`/`path` inputs this
  repository uses are unchanged, and the coverage job that uploads through them passed.
* **#3 (`getrandom` 0.3.4 → 0.4.3) — merged.** 27 checks green, including the MSRV 1.85 job.
  This is the optional `rng` feature's dependency. One thing worth recording: the crate
  re-exports `getrandom::Error`, so the major bump changes the *identity* of a type in this
  crate's public API for `rng` users — allowed at `0.x`, and now written down rather than
  discovered later.
* **#2 (`aead` 0.5 → 0.6) — closed.** It fails to compile `benches/compare.rs` on four checks
  (`E0599`: `ChaChaPoly1305::new`'s trait bounds were not satisfied — the RustCrypto key/trait
  bounds changed), *and* it is redundant: `chacha20poly1305` 0.11 depends on `aead` 0.6, so the
  same change arrives with #5. Fixing it means editing the benchmark harness, which is a
  measurement change rather than a dependency bump.
* **#4 (`criterion` 0.5 → 0.8) — closed, and ignored in `dependabot.yml` with the reason.**
  criterion 0.8 pulls in `alloca 0.4.0`, whose build script requires a C cross-compiler
  (`aarch64-linux-gnu-gcc`). This repository has none on purpose — that is what the `pure`
  feature and the self-contained musl crates are for — and the bump turned seven checks red
  (Miri, the mutation check, the i686 and aarch64 qemu executions, three cross-checks).
  A benchmark-harness version is not worth provisioning a cross C toolchain for.
* **#5 (`chacha20poly1305` 0.10 → 0.11, + `aead` 0.6) — left open, with the plan in a comment.**
  It is the benchmark *reference*: the README's head-to-head table is a published number about
  a specific version of it, so landing this means (i) adapting `benches/compare.rs` to the 0.11
  API, (ii) re-measuring on the named host with the documented method, and (iii) updating the
  README table in the same commit. Parked as the reminder that the comparison is against
  0.10.1; not ignored, so it comes back as a prompt rather than as a surprise.

The rules this settles, so the next batch is a five-minute decision: green and mechanical →
merge; red → do not; anything touching `chacha20poly1305`, `aead` or `criterion` is an
engineering task about *evidence* (measurements) rather than a dependency bump; and no PR is
merged to empty the list.

### #5 (`chacha20poly1305` 0.11): closed, with the measurement that decided it

The last PR of the batch was parked "with a plan"; it is now closed, and the reason is data
rather than policy. Working the bump in a scratch worktree:

* **It cannot land alone, and the failure is a pairing problem.** `chacha20poly1305` 0.11
  depends on `aead` 0.6, and the PR leaves `aead = "0.5"` — so the bench imports the traits of a
  crates.io `aead` major that the cipher does not implement. That mismatch *is* the `E0599` in
  both this PR and #2. Bumped together, the bench compiles unchanged.
* **Paired, it trips the lint gate.** `aead` 0.6 deprecates `AeadInPlace` and
  `encrypt_in_place_detached`/`decrypt_in_place_detached` in favour of `AeadInOut` and the
  `InOutBuf` shape, so `clippy --all-targets --all-features -- -D warnings` reports nine errors
  in `benches/compare.rs`. Landing it is a code migration of that harness, not a dependency bump.
* **The published numbers do not move.** Measured on this host (median of two alternating runs
  each, `encrypt_in_place_detached`, 2 s measurement): the reference goes 9.78 → 9.65 µs at
  16 KiB and 551.0 → 544.4 µs at 1 MiB — about 1%, inside the noise floor of a two-checkout
  comparison (the *same* crate code measured up to 8% apart between the two trees). The README
  table compares against a version it names (`chacha20poly1305` 0.10.1, with `poly1305` 0.8.0 and
  `blake3` 1.8.7), so it stays correct as published.

So: dev-only, no effect on the shipped crate or on any security claim, no effect on the numbers,
and a real migration to take it. It is now excluded from version updates in
`.github/dependabot.yml` alongside `aead` and `criterion`, each with its measured reason written
next to the entry, and the migration is scheduled implicitly where it belongs: the next time the
performance table is refreshed, which is the commit that re-measures anyway. Advisory detection
for those crates is unaffected — `cargo audit` fails the Deep workflow if an advisory reaches
any of the lock files (its graph includes dev and optional crates; `cargo-deny`'s does not).

### The three configurations are measured, and what a defence costs is now a number

Three things asked for together, and they turned out to be one piece of work: a benchmark against
RustCrypto's `chacha20poly1305`, run *per configuration* (opt-out, `hardened`, `ultra`), so that
"every release has three configurations" is a statement with prices attached rather than a list of
feature flags.

**Measured, one `cargo bench` run per configuration** (`--warm-up-time 2 --measurement-time 4`,
criterion median of 100 samples, 64 B to 1 MiB, shipped release profile, same host as before).
The built-in control is the reference implementation: identical code in all three runs, and it
measured 0.3%–7.5% apart between them — that is the noise floor, and the README now says so
instead of leaving the reader to guess. Ratios against `XChaCha20Poly1305`, `hardened` (default):
encrypt 1.44x at 64 B, 1.00x at 1 KiB, 1.32x at 1 MiB; decrypt 1.12x, 0.83x, 1.38x. What the
configuration comparison *adds* is the price of each defence: `hardened`'s second gate is a fixed
per-message cost on decrypt (0.88 → 1.05 us at 64 B, invisible at 1 MiB), and `ultra`'s witness is
a per-byte cost on decrypt, because it is a scalar re-implementation (2.7x at 64 B, 4.0x at
1 KiB, 10.1x at 64 KiB, 11.5x at 1 MiB — the round trip ends at 0.22x). Both tables in the README
were replaced by these, whole, as the section's own rule requires.

**Finding: the README claimed the witness runs "on every encrypt", and it does not.**
`encrypt_in_place_detached` carries no encrypt-side cross-check; only the allocating `encrypt`
does. It surfaced from the *benchmark*, not from reading: `ultra`'s in-place encryption measured
the same as the default at 1 MiB (377 us against 379 us) while its decryption measured 11.5x
slower — only possible if the encrypt path is not re-hashing the message with the scalar witness.
The asymmetry is defensible (what an encrypt-side witness detects is a fault that produces a
ciphertext the peer rejects: availability, not authenticity; and the check is a full per-byte
re-hash, about +1.2 ms per MiB, on the API a caller picks for speed), so the fix is to state it
rather than to close it in code:

* the README's "What the witness is" now names the paths it covers and gives the reason for the
  one it does not, with the measured cost of the check;
* the fault table's witness row quotes the measured per-configuration numbers instead of an
  unverified "+20% of the encrypt path's instructions", and says which API has the check;
* `tests/ultra.rs::the_witness_is_called_from_exactly_these_entry_points` pins it both ways — a
  witness call added to the in-place path fails the test with a message pointing at the two
  documentation sites that must then change, and a call removed from `encrypt`, `decrypt` or
  `decrypt_in_place_detached` fails it too. Verified non-vacuous by planting a `witness::` token
  inside the in-place body;
* the same round fixed the fault table's sweep scope ("the two entry points" now reads "the two
  *decrypt* entry points — `decrypt` and `decrypt_in_place_detached`").

**The release now carries the three configurations as artifacts, not as prose.** The release job
gains two steps: it builds `--no-default-features`, default and `--features ultra` itself, and
asserts that the `test` matrix still names all three legs (a matrix entry dropped in a refactor
would otherwise take a configuration out of the release gate silently — the same source-shape
idea the tests use, applied to the workflow); and it writes `CONFIGURATIONS.md`, which is attached
to the release next to the `.crate` and is *required* — the publish step fails if it is missing.
The release notes carry the same table. One `.crate` file, three supported configurations, each
built and tested at the tagged commit.

**Bug-hunting round, run alongside the above.** A longer fuzz (2,212,603 executions in 481 s
across 8 workers, no crash, 1400 edges covered), the broad differential at 4000 random vectors
and again at 1500 with `--features pure` (zero mismatches), an exhaustive witness sweep — every
length to 4200 bytes plus the chunk-count boundaries to 200 chunks — as a new test, `clippy -D
warnings` over all targets, and a build matrix of the feature combinations CI does not cover
(`--no-default-features --features locked`, `--features dual-mac` alone, `--no-default-features
--features rng`, `locked,rng` and `--no-default-features --features locked,rng`): all clean. The
one defect found is the witness-coverage finding above.

### Every attack class, against every configuration, with the cost of mounting one

Asked for as a list — differential, linear, rotational, integral, algebraic, slide, meet-in-the-middle,
related-key, length extension, collisions, commitment, forgery, two-time pads, nonce misuse,
timing, cache, microarchitectural, power/EM, faults (single, multiple, laser, DFA, combined with
side channels), Rowhammer, cold boot, swap, core dumps, debuggers, compiler-introduced leaks,
supply chain, replay, length disclosure, the equality oracle, DoS, and the quantum ones — and the
answer is now `SECURITY-ANALYSIS.md` §8, because a list is only useful with the two evaluations
attached.

The section is built around one observation that decides most of it: **the three configurations
are the same object against cryptanalysis** — same construction, same primitives, same bounds —
and differ only where the *machine* or the *observer* is the adversary. So §8.1 is the
cryptanalytic and design-level table (identical in all three: differential to quantum, length
extension to commitment, each row pointing at its bound or its falsifier), §8.2 is the
implementation and physical table where the configurations actually differ (`opt-out` defends no
fault; `hardened` defends the decision against single faults; `ultra` adds the shared derivation,
the rewritten-stored-tag case, swap and core dumps — with the witness's coverage boundary stated
rather than implied), and §8.3 prices each one on two scales, because a birthday search and a
voltage glitch are not comparable: **work** (research-grade, `2^256`, `2^128`, free) and
**access/equipment** (none, co-residency, a few hundred dollars, a laboratory, root).

§8.4 says what the tables mean together: choosing `ultra` does not make a differential attack
harder and `opt-out` does not make one easier, and the four *free* attacks — a repeated nonce, a
replay, an equality oracle, a length leak — are the protocol's business, not a feature's. README's
"What is not defended against" now points at §8 instead of being the only place this is
discussed. No numbers were duplicated in the process: the fault figures stay in README's fault
table, the collision and target bounds stay in §4.5, and §8 names them.

### `ultra` against the attacks it does not answer: one more is now answered in software

Asked which of §8's "not defended" rows a configuration could be made to answer. The honest
answer splits three ways, and each part is now in the document rather than in a reply:

* **Answerable in software, and now answered**: a **debugger**. The kernel already enforces the
  policy — `PTRACE_MODE_ATTACH` fails for a non-dumpable process even from the same user, and
  `/proc/<pid>/mem` goes with it — so `locked::deny_debugging()` issues `prctl(PR_SET_DUMPABLE,
  0)` and the README's layer table gains the row. It is **opt-in, not automatic even under
  `ultra`**, because it is *process* policy: a library that silently removed core dumps and
  blocked `strace`/`gdb` for its host would break crash reporting and the operator's own tooling.
  `deny_debugging_is_enforced_by_the_kernel_and_reversible` reads the flag back from the kernel,
  observes `/proc/self/mem` being refused (measured: it is), and restores the flag on every path,
  because leaving the shared test binary non-dumpable would silently cost every later test its
  core dump. Root, `CAP_SYS_PTRACE`, a hypervisor or a probe are unaffected, and the docs say so.
* **Not answerable here, and the reason is now precise rather than a bare "not defended"**:
  * *speculative execution* — this crate presents no known gadget (no secret-dependent index or
    memory access; the one secret-dependent branch has a *public* outcome, so speculating past it
    reveals what the caller learns anyway). What remains belongs to the CPU, the OS inside the
    process's other code, and to power/frequency channels that constant-time code does not
    address at all. A barrier added here would be theatre, so none was added.
  * *power / EM* — masking is the known mitigation and is **not claimed**: 10–100x cost, a
    compiler free to undo it, and a claim that cannot be falsified without a leakage-assessment
    lab. That belongs in a separate feature with its own measurements, not in a defence list.
  * *multiple / synchronized / laser faults, DFA* — software redundancy (which `ultra` already
    has twice over) cannot cover a fault that hits both computations or the arithmetic beneath
    them; the answers are a validated fault bench and hardware countermeasures, neither of which
    exists here.
  * *cold boot, Rowhammer, hypervisor, root* — memory encryption, ECC/TRR, isolation. A crate can
    shrink the window (wipe early, lock pages, refuse to be debugged) and cannot close it.

§8.2's rows now carry the reason instead of "stated", §8.3 prices the debugger row accordingly
(root or `CAP_SYS_PTRACE` once the process refuses), and §8.4 has the three-way split above.

### "No algorithm exists" was the wrong sentence: the software answers to §8's hard rows

A fair challenge to the previous entry — *are there really no software algorithms for these?* —
and the answer is no, there are plenty. What none of them has is a guarantee outside a **model**,
and several need hardware to falsify. Both of those are now written down instead of being
compressed into "not defended".

* **The correction with the most content: this construction already implements the standard
  software mitigation for DPA — for the payload cipher.** Fresh re-keying (Medwed–Standaert)
  means running each message under a fresh key so that traces cannot be averaged; per-tag key
  derivation *is* that, arrived at here for the commitment and nonce-reuse reasons. Concretely:
  the same nonce and message reproduce one identical trace, a different message is a different
  key, so an attacker cannot average over the payload cipher at all.
  **This paragraph originally said "the residual attackable surface is the per-nonce
  derivation", and an auditor correctly pointed out that it is only true when nonces are not
  reused.** `mac_key` and `enc_seed` are functions of `(K, N)` alone — they must be, or the tag
  would not be deterministic in `(K, N, A, M)` — so `q` messages under one nonce are `q` traces
  of the tag pass and the enc-KDF under *fixed* keys with varying, attacker-chosen input, which
  is the setup CPA/DPA averages; for the tag pass the surface also grows with message length.
  Under nonce reuse, then, the residual is not 1.5 blocks: it is two of the three BLAKE3 uses.
  §8.2's row carries the corrected version, including that this is inherent to the frozen format
  (a revision could re-key the tag from the message and remove it, changing every tag).
  Structural argument, not a measured claim: no leakage assessment has been run.
* **The faults rows gained the same treatment**: classic DFA recovers *long-lived* round keys, and
  nothing here is long-lived beyond the master key — every recoverable intermediate (`enc_key`,
  `enc_nonce`, `mac_key`, the tag) is per message, so a fault-assisted recovery buys one message.
* **New §8.5**, a table of what exists per class, its model and its validation, and why it is not
  in this crate: masking (probing model, TVLA/ISO 17825 — so *falsifiable*, with a lab),
  infective computation, tamper-resilient encodings and AMD codes, index masking / `lfence` /
  Speculative Load Hardening, TRESOR-style register-resident keys, Rowhammer guard pages and
  integrity checks, tracer detection. The pattern: the question is not "can software do
  something" but "is the guarantee unconditional, and can it be falsified here".
* Two rows also got the "what it would take" they were missing: Rowhammer (guard pages, refresh
  re-touch, a key checksum — partial, and a flip that hits the checksum too is invisible) and cold
  boot (TRESOR needs kernel cooperation to be sound on a general-purpose OS).
* One overstatement fixed: the power/EM bullet said a masking claim "cannot be falsified" — it
  can, by TVLA, just not in this repository.

### "All that can be done" for `ultra`: the stored-secret integrity check, and what is deliberately left out

Asked for every defence and mitigation that can be done, the honest answer is not "everything in
§8.5" — several of those need a laboratory, a bench or kernel cooperation to be *validated*, and
shipping an unvalidatable claim is the one thing this project does not do. So this round
implements the one item from §8.5 that is implementable, verifiable here, and cheap, and writes
down why the others are not:

* **Implemented — `LockedKey` now detects a corrupted key page.** An 8-byte BLAKE3 tag of the key
  is stored beside it in the locked page and checked in constant time on every `as_bytes()`, so a
  hardware fault or bit flip turns into a fail-stop panic at the first use instead of a silent
  wrong key — which otherwise shows up as "authentication failed", a message about the ciphertext
  for a fault in the key, and on the encrypt side as ciphertexts the peer rejects. Cost measured
  on this host: **≈1 µs per use**, measured 0.84–1.38 µs end to end — 0.18–0.22 µs for the
  BLAKE3 tag plus 0.65–1.1 µs for the 16 KiB `scrub_stack`, which dominates. That is 20–33x the
  bare-hash figure quoted when this entry was written (an earlier revision counted only the
  hash), and a locked-key 64-byte encrypt carries two scrubs: +0.4–1.0 µs, +16–41% depending on
  API and core contention, negligible at 1 MiB. It also reserves the 16 KiB scrub frame on the
  caller's stack. Confined to `locked`, and therefore to `ultra` (a caller passing a
  `&[u8; 32]` directly pays nothing). What it does *not* cover, stated on the row: a fault that
  rewrites the tag as well, and anything outside the key-and-tag region — the rest of the page is
  never read, so a flip there is harmless by construction and the check deliberately ignores it.
  `a_corrupted_locked_page_is_detected_on_use` covers all three cases (key flip, tag flip, intact
  key) and was verified non-vacuous by removing the check and watching it fail.
* **Deliberately not adopted — infective computation.** §8.5 lists it (randomise the output on a
  detected fault instead of rejecting), and this crate continues to *reject*, for the reason the
  fault table already gives: a rejection is what keeps an encrypt-side fault from turning into a
  ciphertext the caller cannot distinguish from a good one, and the payoff of a recovered
  intermediate here is one message in any case.
* **Deliberately not written — masking, randomised scheduling, guard pages, TRESOR-style
  register-resident keys, speculation barriers.** Each is a real algorithm with a real model and
  none is falsifiable in this repository (no scope, no fault bench, no kernel cooperation); a
  barrier here would serialize a comparison whose outcome is public. §8.5 now says so per row,
  and the faults row records the one piece of the AMD-code idea that *is* in: the tag above.

### One defence was cheap enough to leave `ultra`: the second comparison shape is now the default

Asked which items are expensive and which are cheap, and whether anything cheap belongs in
`hardened`. Costs, measured on this host, for everything the crate does at runtime:

| Defence | Cost | Where it is |
| --- | --- | --- |
| Constant-time discipline, no tables, no secret indices | free (a design property) | all three |
| Volatile wipes | free | all three |
| Second gate (two recomputed comparisons, fail-closed) | +10.8% at 64 B, +0.4% at 1 MiB (**superseded**: re-measured for `v0.3` as +25% at 64 B, +24% at 256 B, +23% at 1 KiB, +11% at 4 KiB, within the noise floor from 16 KiB up — the second comparison was added to every build and the small sizes were re-measured) | `hardened` |
| **Second comparison *shape* (8-byte fold vs `subtle`'s loop)** | **+1.4 ns per decryption (0.1% at 64 B)** | **was `dual-mac`-only; now every gate-building configuration (`hardened` and above — not the opt-out build, which compiles neither gate nor fold)** |
| `deny_debugging` (`prctl`) | one syscall, once, opt-in | `locked` (ultra) |
| Key integrity tag | ≈+1 µs per use (0.18–0.22 µs tag + 0.65–1.1 µs 16 KiB scrub; 0.84–1.38 µs measured) | `locked` (ultra) |
| `mlock` + dump exclusion | ~7 µs once per key | `locked` (ultra) |
| `dual-mac` (second independent tag recomputation) | +24–40% on decryption, per byte | `dual-mac` (ultra) |
| `scrub_stack` | ~0.5–1 µs **and 16 KiB of stack** | `dual-mac` (ultra) |
| `witness` (scalar second implementation) | 2.7x at 64 B, 11.5x at 1 MiB | `witness` (ultra) |

So: exactly one item was cheap enough to move into the default, and it moved.
**`ct_eq_independent` — the differently-written constant-time comparison — is no longer gated on
`dual-mac`.** It costs **1.4 ns**, and the defence it buys was measured by hand: with a single
comparison shape, a fault that shortens it yields a forgery after 2,573 attempts; with both
shapes, none in 2,000,000. A defence with that ratio does not belong behind an opt-in feature.

Why the rest did not move, in cost order: `dual-mac` and `witness` are per-byte (a second hash
pass and a scalar re-implementation); `scrub_stack` is cheap in *time* but reserves 16 KiB of
stack per call, which can fault the very thread it protects, so it stays opt-in; `deny_debugging`
is free but is *process* policy (it removes core dumps for the whole process) and stays a call
the application makes; the key integrity tag protects a page that only `locked` has; and `rng` is
a dependency, kept optional for `no_std` users.

`tests/decision_scope.rs::the_second_gate_uses_two_comparison_shapes_in_every_configuration`
pins the new default: the fold comparison must be unconditional, the `dual-mac`-only placeholder
must not come back, and the fold must not delegate to `subtle` (or there would be one shape
wearing two hats). The README's fault table row for a shortened comparison, and the layer table
row it used to carry under `dual-mac`, moved with it.

### The stack requirement is now a value, and the unvalidatable defences have a validation plan

Continuing the rule from the last two entries — cheap and verifiable goes in, everything else is
written down precisely — two more items land, neither of them a new cipher:

* **`stack_requirement_bytes()` is public.** `dual-mac`'s `scrub_stack` overwrites the derivation
  region with a single **16 KiB frame**, so a thread with less remaining stack faults inside the
  function rather than returning; that was a row in a table, and a row in a table does not fail a
  build. It is now a constant a caller can check — `stack_size(stack_requirement_bytes() + margin)`
  — documented as zero outside `dual-mac`, and `the_reported_stack_requirement_is_sufficient`
  spawns a thread with exactly that budget and runs a round trip on it, so the number the crate
  reports is a measured one rather than advice. (The "too small aborts" half stays a hand
  measurement: a stack overflow kills the process, which is the reason the constant exists rather
  than something a test can assert around.)
* **§9 of `SECURITY-ANALYSIS.md`, "what would validate the defences this repository cannot
  validate"** — for each item §8.5 called unverifiable here (masking, fault tolerance, the
  witness's value under fault, speculative execution, Rowhammer, cold boot, Hertzbleed-class
  frequency channels) it states the *measurement*, the method and standard (TVLA / ISO 17825 for
  leakage, a timed FI bench grid, PoC Spectre harnesses, hammering harnesses, the cold-boot
  procedure, a remote-timing harness), the pass criterion, and **the exact sentence the
  measurement would license** — e.g. "first-order leakage below the detection threshold of
  100 000 traces on <device>", never "resistant to DPA", because a threshold is not a bound and
  higher orders are untested. Until a measurement exists the sentence is written nowhere; that is
  what the section enforces, and it is why the project can say "not validated here" without that
  reading as "not validatable".

Both entries are the same idea applied twice: a claim without its measurement is not made, and a
measurement without a stated criterion is not a result.

### The three configurations re-measured: three passes, rotated order, and a stated noise floor

The published tables were one run per configuration, and the default build's decision path has
changed since (the second comparison shape is no longer `dual-mac`-only), so they were
re-measured — and this time with a method whose error is *stated* rather than hoped for:

* **Three `cargo bench` runs per configuration**, each pinned to one core (`taskset -c 3`), with
  the configuration order **rotated between passes** (`default, opt-out, ultra` / `ultra,
  opt-out, default` / `opt-out, ultra, default`) so no configuration is always measured first or
  last; each cell's published figure is the **median of the three passes**.
* **The noise floor is measured, not assumed**: the reference implementation is the same code in
  all nine runs, so its spread is the floor. Over the 189 cell-runs: median pass-to-pass spread
  **5.9%**, 90th percentile **11%**, worst cell **15%** (small sizes are CPU-boost sensitive,
  1 MiB shares LLC and DRAM with the host's other work). The README now says that differences
  smaller than the floor are the same number, which is why several column pairs read as ties.
* **A fourth table, and one home per number.** The new section adds "what the `ultra` layer
  costs, relative to the default configuration" — because a ratio against the *reference* and a
  ratio against the *default* are different quantities, and the layer and fault rows had been
  quoting the second kind with no table to point at. Those rows now cite that table, and the
  stale figures scattered through the prose (the in-place-encrypt discussion, the "faster end to
  end" bullet, the structural-properties section) were updated to the new values, so a future
  re-measurement has one place to change per quantity.

Headline numbers for the default configuration, median of three passes: encrypt 1.57x the
reference at 64 B and 1.33x at 1 MiB, decrypt 1.10x and 1.32x. `ultra`'s cost relative to the
default: decrypt 2.8x at 64 B rising to 11.3x at 1 MiB, encrypt a tie at 4 KiB and beyond (the
witness runs only on the allocating `encrypt`), round trip 2.3x in place and 2.6x allocating at
64 B.

### Every release ships all three configurations as artifacts, not just the default

Asked for the three configurations to be published rather than only the default build, and the
release job now does that — with a check that could not be made before:

* **One artifact per configuration**, `xsiv-<commit>-{opt-out,hardened,ultra}.tar.gz`, each
  containing that configuration's compiled library, a runnable binary (`xsiv_stdin`, the crate's
  audit CLI), its known-answer output, and a `README.md` with the exact build command, the
  resolved feature set (`cargo tree`), the file digests, and what the configuration adds.
* **The release proves the wire format is identical instead of saying so.** The same fixed vector
  is run through all three bundles' binaries and the outputs are compared; the step fails if any
  two differ, and the digest (`sha256(kat.txt) = 6ffe02e3…`) is printed into every bundle. The
  release is therefore the place where "three configurations, one wire format" stops being a
  claim in prose.
* **The publish step refuses to ship fewer than three.** `dist/*.tar.gz` must be exactly three
  files or the job errors, the same way the configuration manifest is required — a release that
  silently shipped only the default build is the failure this exists to prevent.
* The release notes and the attached `CONFIGURATIONS.md` both name the three bundles, and the
  per-configuration *costs* are in `performance.md` (they were in `README.md`'s tables when this
  entry was written; that section moved — see "The performance results move to `performance.md`").

Verified by running the packaging step locally first: three bundles, identical KAT digest, and
the contents inspected. That dry run caught a real mistake before it reached CI — the vector file
was written with one field per line, while `xsiv_stdin` takes four space-separated fields on one
line, so every configuration produced the *empty* output and the hashes matched for the worst
possible reason. (The empty-output digest is identical across configurations too, which is why
comparing hashes alone would not have caught it; the check now also fails on empty output.)

`.gitignore` covers `/dist/`, so a local dry run cannot be committed by accident.

### Two audit findings against the last two rounds, both valid

* **F-D1 (§8.2's fresh-re-keying claim was over-broad).** The row said the residual DPA surface
  is the per-nonce derivation, ~1.5 blocks under the master key. That is true of the **payload
  cipher** — `enc_key`/`enc_nonce` come from the tag, so they are per message — and false of the
  other two BLAKE3 uses: `mac_key` and `enc_seed` are functions of `(K, N)` alone (they must be,
  or the tag would not be deterministic in the quadruple), so under **nonce reuse** — which SIV
  explicitly supports — `q` messages under one nonce are `q` traces of the tag pass and the
  enc-KDF under *fixed* keys with varying attacker-chosen input, which is precisely what CPA/DPA
  averages, with the tag surface growing in message length. The correction is in §8.2 (and §8.4's
  bullet, and the CHANGELOG entry above that first made the claim), together with two things the
  finding implies: for DPA, nonce reuse is worse than the "leak of equality" the misuse story
  describes; and the exposure is **inherent to the frozen format** (a revision could re-key the
  tag from the message and remove it, at the cost of changing every tag — recorded as a revision
  option, not applied).
* **F-D2 (a test promised three boundary cases and implemented two).** As written,
  `a_corrupted_locked_page_is_detected_on_use`'s doc claimed a flipped key must panic, a flipped
  tag must panic, and a flip in the *unused* remainder must **not** — but case (c) only checked
  an intact key, and it carried a parenthetical describing a write that did not exist (draft
  residue). Worse, the test hook's `assert` refused offsets `>= 40` while its own doc said it
  could hit "the unused remainder of the page": the two disagreed with each other. Neither has a
  security impact, and both are the class this project cares most about — a claim in a comment
  that the code does not keep. Fixed by making the hook accept any offset in the page (and say
  so), implementing case (c) for real (flip the page's last byte, require `as_bytes` to return
  the key untouched), keeping case (d) as the intact-key check, and deleting the false sentence.
  Case (c) was verified non-vacuous the same way the check itself was: making `check_integrity`
  hash the whole page instead of the key makes the test fail.

### Zeroization: two copies the wipes could not reach

Fixed in every configuration, because these are copies the wipes should already have
reached:

- **`derive_enc` wrote through caller slices instead of returning
  `([u8; 32], [u8; 12])`.** A 44-byte aggregate return makes the compiler materialise
  an unnamed temporary, which no `zeroize_array` in the function can name. A stack scan
  found the tail of exactly that value — `enc_key[16..32]` together with the whole
  `enc_nonce` — surviving in the frame after a round trip.
- **`chacha20_rounds` takes `&mut [u32; 16]` instead of the state by value.** `[u32;
  16]` is `Copy`, so the by-value signature gave the callee its own copy of a
  key-bearing state; the caller's wipes never reached it. Found by the same scan, on
  the scalar path used by messages below the SIMD threshold.

Both are the failure mode `chacha20_block`'s own comment records ("wiping a copy is
not wiping the original"). The scan (`tools/stack_residue.sh`) is committed as a tool,
not a gate: what it finds now is dominated by the `blake3` dependency's XOF output
buffer, which lives in frames this crate cannot reach — documented in the README rather
than asserted, because a gate that fails upstream is a gate someone deletes.

### Tests and evidence

- **The evidence set now covers the configuration with the most code in it**, which is
  what the entries below have in common. Each of them found something the default run
  could not: `ctgrind` found the encrypt-side branch above; `fi_instruction` found that the
  extra code the witness adds to the two entry points changes the fault numbers and forced
  the criterion to be scoped to the decision; `cargo mutants` found eight mutants that no
  single feature set could compile, which restructured the gate; `cache_profile` had never
  run `decrypt` at all; the cross-architecture suite had never compiled the witness.
- **The gate is now one expression per configuration, with the configuration a *value*.**
  `witness_ok` is the witness agreement under `ultra` and a constant `true` otherwise, and
  it is folded into the `gate_pair` line that every configuration compiles, rather than
  into a `#[cfg]`-selected third arm of `second`. The reason is `cargo mutants`, which does
  not evaluate `cfg`: with the old three-arm shape its CI run reported eight `&` → `^`
  mutants as MISSED — not gaps in the tests, but lines that were not compiled in the
  configuration under test, and no single run can compile both an arm and its alternatives.
  The mutation run is now `--features ultra` (the set that compiles the most: it implies
  `hardened` and `dual-mac` and adds the witness), and it reports **17 mutants, 15 caught,
  2 unviable, 0 missed** — where the previous shape reported 21 mutants with 8 missed. The
  semantics are unchanged: with `ultra` off the extra operand is `true`, and with `ultra` on
  the arm that had it is the one compiled.
- `tools/ctgrind.sh` now runs in three configurations — default, `--no-default-features`,
  and `--features ultra` — in `deep.yml` and locally. The third is what reported the
  encrypt-side cross-check, and the witness's own code is covered by it too (clean: its
  branches are lengths).
- `tools/fi_instruction.sh` sweeps a third configuration (`ultra`), **attributes every
  accepting fault to the symbol it sits in**, and gates on the *decision-scoped* count. The
  old criterion — "each layer no worse than the one below it", on raw totals — was wrong,
  and the `ultra` row is what showed it: the witness adds code to both entry points (a call,
  an extra gate operand, a ciphertext copy), so a longer swept region collects more
  accepting bytes even when every one of them is outside the decision. Measured, full local
  sweep of the final revision, as `(total, inside the decision)`: opt-out `2, 0` (nop) and
  `117, 3` (bits); `hardened` `0, 0` and `1, 0`; `ultra` `0, 0` and `4, 0`. The property
  that is comparable — and the one the three configurations are about — is the decision:
  **zero accepting faults inside `accept_or_reject` for `hardened` and `ultra` in both
  models**, against three in the opt-out build's bit-flip model, which is also the control
  that the sweep reaches the decision at all (its single `test`/`je` pair is one flipped bit
  from falling through into the accept store). That control is model-specific, and the
  reason is written into the tool: overwriting the `je` with `0x90` makes the following
  bytes decode as a different instruction and the run crashes instead of accepting.
  The sweep also **shards across cores** (`--jobs`, default the core count capped at 16),
  each shard on its own copy of the binary over a disjoint slice of the offsets: the full
  three-configuration `nop` sweep went from ~15 minutes sequential to under two, and the
  `bits` sweep from hours to ~9 minutes.
- `tools/cache_profile.sh` now profiles **two phases** — encrypt-only and round-trip — and
  takes `XSIV_FEATURES` so the same differential can be pointed at any configuration,
  self-test included (`XSIV_FEATURES=ultra ./tools/cache_profile.sh --selftest`). The
  example grew `--roundtrip` for it, and the script refuses to report the second phase
  unless it executed strictly more instructions than the first, so "decrypt is covered" is
  checked rather than assumed. Before this, every cache and branch profile in the
  repository was of `encrypt` alone: the path the crate's whole hardening story is about,
  and the path `ultra` puts a second implementation on, had never been profiled.
- The cross-architecture stage (CI's `cross-exec`, `verify.sh` stage 5) builds with
  `--features ultra,pure` instead of `--features pure`. The witness is hand-written
  byte-order-sensitive code — every ChaCha20 and BLAKE3 word goes through
  `from_le_bytes`/`to_le_bytes`, and the BLAKE3 chunk counter and message length are
  64-bit — and it was the one part of the crate never built or executed on the 32-bit or
  big-endian targets. All three now execute it: aarch64, i686 and powerpc64, 11 binaries
  each.
- `tests/variable_latency.rs` inventories `src/witness.rs` in its own control-flow table
  (3 `if`, 5 `while`, 21 `for`, 0 `loop`, 0 `match`), so the second implementation cannot
  grow a branch unnoticed while the table still covers only `src/lib.rs`.
- `tests/decision_scope.rs` pins the third call site: the encrypt-side cross-check must go
  through `accept_or_reject` (and *not* be an `if` at its own call site), and both of its
  reject paths must wipe the key material they have derived. It also skips the test module
  when counting call sites, so this file's own calls to the witness are not mistaken for
  the crate's.
- `locked_key_is_actually_locked` **fails** when the kernel refuses to lock, instead
  of returning early with `ok`; `XSIV_ALLOW_UNLOCKED=1` is the explicit opt-out. It also
  now asserts the lock is on the *live* key's page (unlocking it must move `VmLck`),
  which is the assertion that catches the moved-after-locking bug above.
- `every_layer_is_compiled_in_under_ultra` and
  `without_dual_mac_there_is_no_second_derivation_on_this_target` asserted that
  `src/lib.rs` *contains* `#[cfg(feature = "dual-mac")]` — true in every build, so they
  could not fail. Replaced with the anonymous `const _: () = { ... }` assertion at the
  top of `tests/ultra.rs` (compile-time `cfg!` checks that panic if any bundled layer is
  off; there is no named test — this entry used to name one,
  `ultra_enables_every_layer_it_bundles`, which does not exist) and
  `every_layer_answers_correctly_in_the_ultra_build` (end-to-end), plus
  `dual_mac_adds_exactly_one_extra_tag_derivation`, a unit test that counts the
  derivations through a test-only counter: 1 + 1 without `dual-mac`, 1 + 2 with it.
- Control-flow inventory 7 -> 9 `while` (the two loops of `ct_eq_independent`), and the
  stale hand counts in `tests/README.md`, `tests/timing.rs` and `deep.yml` corrected —
  the enforced table in `tests/variable_latency.rs` is now the only place a count lives.
- `tests/variable_latency.rs` described an `if decision.is_ok()` shape the code never
  had; the actual reject-first spelling is named instead.

### Documentation

- HChaCha20 was cited as "RFC 8439 §2.8". RFC 8439 contains no HChaCha20; the source
  is draft-irtf-cfrg-xchacha-03 §2.2.
- `Plaintext::drop`'s comment described a `vec![0u8; n]` construction that
  `alloc_zeroed` replaced, which had the memory-exhaustion behaviour backwards.
- The "~9x" fault-rate ratio is 11.7x–15.1x by its own figures; the "115 million fuzz
  executions" is removed — nothing in the repository records that many.
- The fault table gains the comparison-primitive row above, so the boundary is written
  where a reader looking for it will be.


### Input bounding, and where the warning lives

- **`decrypt_bounded(key, nonce, aad, ciphertext, tag, max_len)`**: the caller's
  length policy, checked *before* the plaintext buffer is allocated, returning
  `Error::MessageTooLong` and allocating nothing when it refuses. `decrypt` allocates
  as large as its ciphertext argument (up to `MAX_MSG_SIZE`, 256 GiB), which is the
  most likely way to turn a remote request into memory exhaustion, and a warning in an
  error variant's documentation is not where a caller looks.
- The warning is now on the README's first page and in `decrypt`'s first paragraph,
  next to the entry point it is about; the crate-level API list names
  `decrypt_bounded`; and `Error::MessageTooLong` documents both limits (the format's
  and the caller's).

### `hardened` is the default

- The `hardened` feature is **on by default** (`default = ["hardened"]`). A hardening
  property that most callers never enable is a hardening property most callers do not
  have, and the measured cost is +10.8% at 64 bytes, +8.9% at 256, +3.6% at 1 KiB and
  below +4.5% from 4 KiB up against `--no-default-features` (**superseded**: the `v0.3`
  re-measurement gives +25%/+24%/+23%/+11%, within the noise floor from 16 KiB up). The opt-out is
  `default-features = false`; it stays measured, tested, and covered by its own CI
  runs (`tools/ctgrind.sh --no-default-features`, `tools/fi_check.sh`'s `*-plain`
  rows).
- Every tool that assumed "hardened means `--features hardened`" was updated to the
  new axis: `tools/fi_check.sh`'s rows (including a `clean-plain` row),
  `tools/fi_instruction.sh`'s two scans (now `plain (no hardened)` vs
  `hardened (default)`; the "both 0 accepting bytes" those scans printed at the time
  was the wrong-bytes artefact of the `objdump -h` offset bug — the corrected counts
  and the comparison-based criterion are further down), the ctgrind CI step, and
  `tools/mutation_check.sh`, whose `ct_eq` -> `==` mutation is compiled only in the
  opt-out build and therefore runs there now.

### Release hygiene

- `mutants.out/` is refreshed from HEAD and is now documented as evidence that must
  match it (tests/README.md). Refreshing it immediately found three **uncaught**
  mutants in the new `decrypt_bounded` bound check: the mutation run named only
  `--test decision`, and the suite that witnesses the bound is `tests/security.rs`.
  The run now covers both suites, and is 9 mutants / 7 caught / 2 unviable / 0
  uncaught.
- A doc comment that had been split by an inserted test (`src/lib.rs`, the
  contiguous-buffer tag test) is repaired rather than left as a fragment.
- `.gitignore`: `fuzz/fuzz-*.log` in addition to `/fuzz-*.log` — the fuzz runs write
  their per-worker logs into `fuzz/`, which the old pattern did not match.
- The README now keeps the two version numbers apart explicitly: **construction
  revision** (the bytes, `v0.2`) and **crate version** (the Rust API, `0.1.0`), with
  the freeze and pinning policy stated in both places.

### Gates that were weaker than they claimed

- **The mutation run now covers the decision, and stops discarding killable mutants.**
  Its filter was `decrypt|passed_gates` — `passed_gates` does not exist in the tree, and
  the part that still matched (`decrypt`) had stopped containing the branches when the
  decision moved into `accept_or_reject`. The filter names the decision now, and the
  exclusion is `&` → `|` only: `x | x == x & x` is equivalent, but `x ^ x == 0` makes a
  gate reject everything, which the decision test kills — so the old `[|^]` exclusion
  discarded four killable mutants and the reason given in the README was wrong for half
  of them. Measured after the fix: 13 mutants, 11 caught, 2 unviable, 0 uncaught.
- **`tools/gate_selftest.sh`, and the exit-3 convention it checks.** `tools/ctgrind.sh`
  answered `SKIPPED: valgrind not found` with exit 0, and `verify.sh` — which only
  skipped when the script file was missing — counted the stage as *run and passed*, so
  `--deep` could report a complete run without the constant-time check having executed.
  "Could not run" is now exit 3 in every tool that can say it (ctgrind, cache_profile,
  mutation_check), `verify.sh` maps it to a skipped stage, and the new self-test proves
  it by hiding the tooling (a non-executable `valgrind` stub first on `PATH`, so it
  works on runners that do have a system valgrind).
- **The instruction-level scan's criterion is a comparison, not a threshold of zero.**
  `tools/fi_instruction.sh` requires `hardened ≤ plain` and prints *both* counts, because
  zero accepting faults is unreachable in any of these builds: the accepting sites are in
  the shared KDF/MAC/SIMD code rather than in the gate, so the property the tool can
  enforce is that the second gate never makes the built code worse — and the printed
  numbers are what make a regression visible. (The comparison alone would tolerate equal
  non-zero counts in both builds, which is exactly why the counts are printed rather than
  absorbed by the gate.) This bullet previously claimed the opposite — that the criterion
  had become "zero accepting bytes in both, which is what the README claims" — and
  neither half held: the tool's zero was the *wrong-bytes* artefact of the `objdump -h`
  offset bug (see "Corrected: the instruction-level fault numbers were measured on the
  wrong bytes" below), and the README says neither build reaches zero.
- **The timing screen is split**: `timing-instrument` blocks on the detectability
  control (`timing_screen_can_detect_a_real_difference`, asserted `t > 10`, measured
  3244) on every push, and the two statistical *screens* stay advisory — the same
  measurements as before still rule out gating them on a shared runner, but an
  instrument that has rotted no longer passes silently.
- **The coverage job is a gate**: `--all-features` (the `hardened` and `rng` paths were
  absent from the statistics entirely), a **95%** line floor against a measured 97.46%
  (1458/1496 on the development host), and no `continue-on-error`. The floor is global
  on purpose — a per-target threshold would need exclusions, and a gate satisfiable by
  editing its exclusions is not a gate.
- **`--quick` instruction-level sweep on every push.** The CHANGELOG promised "branches
  on every push" and the tool's header claimed it ran in the mutation job; it only ran
  in the weekly `wide` job. Now it runs in both.

### Claims that did not match the implementation

- `tools/gen_test_vectors.py` now calls `ref_impl.self_check()` before emitting
  anything. Its docstring, `tests/differential_reference.rs` and `tests/README.md` all
  said the reference is self-checked before vectors are produced; only `verify.sh`
  arranged that, so a direct run of the generator produced a fixture from an unanchored
  reference.
- **Two tests are renamed to what they assert.** `test_nonce_misuse_resistance` checked
  that two nonces give two tags (nonce *sensitivity*, not misuse resistance) and
  `test_key_commitment` that two keys give two tags (not commitment). The first is now
  `test_message_swap_under_a_reused_nonce_is_rejected`, which checks the property SIV
  actually provides — a ciphertext must not authenticate under another message's tag —
  and the second is `test_tag_changes_when_only_the_key_changes`, with a pointer to
  `test_tag_binds_the_key_directly` for the mechanism commitment rests on. (That last
  test was later replaced by `test_tag_binds_both_derived_keys` in the v0.3 two-level
  tag change, above.)
- **`kat_regression_lock` is described as a lock, not a witness.** It is a second copy
  from the same generator: it catches an expectation edited in-crate, and its
  independence ends there; the independent witness is the differential fixture against
  `tools/ref_impl.py`.
- **The fuzz loop asserts its own docstring.** `Ok(_) => {}` in the unstructured branch
  is now `panic!("a random tag authenticated")` (2^-520, so it is unreachable), and in
  the structured branch an `Ok` must equal the plaintext that was encrypted.

### Coverage ceilings, written down

`tests/README.md` now records what the checks do not reach: the exhaustive
byte-position scans stop at msg_len ≤ 300 and aad_len ≤ 130 (above that the coverage is
sampling), the differential fixture is 58 vectors and a lock rather than a sample (the
sampling is the scheduled 4000-vector differential and the fuzzing), there is no
performance gate (and why), and the coverage floor is global rather than per-path.

### The call site, and the strongest fault model

Two single-fault attacks that the previous hardening did not cover, both now either
defended or measured:

- **The caller's accept decision was one branch on one value.** Disassembly of the
  previous revision shows exactly what that means: `call accept_or_reject`,
  `cmpb $0xff,0x20(%rsp)`, `je` — one corrupted value, or one flipped bit in that
  jump's opcode (`je` 0x84 / `jne` 0x85), and a forgery is accepted. The decision now
  writes **two slots, one per gate, each written by its own gate's flow**, and the
  caller has **two checks in series that each jump to the rejection**: accepting is
  the fall-through of both. A corrupted value leaves the other slot saying "rejected";
  a corrupted branch opcode lands on the other check; `tools/fi_check.sh`'s new
  `one-check-neutralised` row is that attack and it is rejected, while
  `both-checks-neutralised` (two faults) is accepted and pinned. The wipe moved to the
  caller, so a skipped call still wipes the plaintext it never verified.
- **What is left is measured, not claimed away.** `tools/fi_instruction.sh --bits`
  flips every bit of the decision and its call sites instead of neutralising bytes —
  the symmetric fault model, which the header and the README used to wave at the
  second gate. It runs `--quick` on every push and in full in the scheduled job.
  Result, full sweep: the **default (hardened) build accepts none of 44856** single-bit
  faults; the **opt-out build accepts exactly one**, on the opcode of the decision's own
  arm selection (the `je`/`jne` adjacency), because a single gate has nothing behind it.
  The tool pins that count at 1 — a change that makes it two fails — and the README's
  table records the site. Until this ran, the README *claimed* the second gate covered
  the symmetric case; now the claim is a number, and the number says the claim was right
  for the default build and wrong for the opt-out one.
- The decision's slots are written **inside branch arms**, not selected from a
  tainted condition: `*out = if cond { Ok } else { Err }` compiles to a
  `setcc`/`cmov` on the secret-derived condition, which makes the discriminant
  secret-derived itself — and then the caller's check on it is a secret-dependent
  branch *outside* the one function `tests/ctgrind.supp` permits (measured: six
  memcheck reports against `decrypt`). Written as arms, the byte that lands in a slot
  is a constant each path writes, and ctgrind stays clean in both configurations.
- **`computed_tag` replaced by a constant or by the received tag** is the strongest
  model in the table and it defeats the two gates *together* — they compare the same
  two values, so making them equal satisfies both. The README's row now says that
  plainly, and says what would be needed instead (a second, independent tag
  computation, i.e. a second MAC pass per message) rather than implying the gates
  cover it.

### The length limit and the counter, and the allocating API

- **`MAX_MSG_SIZE` is now bound to the ChaCha20 block counter by a `const` assertion**:
  2^38 bytes is 2^32 blocks, exactly the counter's capacity, and every keystream path
  increments with `ctr.wrapping_add(1)` — so raising the limit by even one block would
  wrap the counter to 0 *inside a single message* and reuse keystream, silently. The
  binding makes that a compile error (verified by changing the constant to `2^38 + 64`
  and watching the build fail, then reverting), and `tests/counter_range.rs` adds the
  run-time arithmetic plus the property the bound rests on: every call site starts the
  counter at zero or forwards its own, so the reachable range is `0 ..= blocks - 1`.
  Before this, the only check was a Kani harness in the Formal job.
- **`encrypt` allocates fallibly too.** It still had a `vec![0u8; plaintext.len()]`,
  which calls the allocation-error handler and aborts the process: an unlucky length
  was a kill no application can catch, on the *encryption* side as well as the
  decryption one. Both entry points now go through one fallible helper, and with that
  change `use alloc::vec` became unused in the library — every allocation in the
  non-test source is fallible by construction, which the lint now says out loud.
- The allocation story is documented where the call is, not only in an error variant:
  `decrypt` holds **twice** the message (the caller's ciphertext plus the plaintext it
  allocates) for the duration of the call, `decrypt_bounded` bounds that second half,
  and the README distinguishes what the crate fixed (an allocator refusal is an error)
  from what no in-process library can (the OOM killer, which sends a signal a process
  cannot intercept).

### `random::fill` no longer leaves a partial buffer on error

`getrandom`'s contract is explicit: "This function returns an error on any failure,
including partial reads. We make no guarantees regarding the contents of `dest` on
error." `random::fill` forwarded that verbatim, so an error could leave a *prefix* of
genuine entropy in the caller's buffer — and a caller that ignores the `Result` (which is
`#[must_use]`, but a warning is not a guarantee) would take those bytes as a key or a
nonce. That is precisely the situation it happens in: early boot and
entropy-blocked sandboxes, where the source does fail. All zeros are not a usable key
either, but they fail the same way every time instead of working *sometimes*, which is
what makes the failure visible. The wipe lives in `fill_from`, a crate-internal function
that takes the source as a parameter — because the platform entropy source cannot be
made to fail on demand, and a guarantee nothing exercises is a comment. The test drives a
source that writes eight bytes and then fails, which is the worst case the contract
permits.

### Corrected: the instruction-level fault numbers were measured on the wrong bytes

`tools/fi_instruction.sh` computed its virtual-to-file mapping from `objdump -h`'s **LMA**
column instead of its **File off** column (`objdump -h` prints `Size VMA LMA File off`; the
script's regex captured the first three numbers and used the third). On these binaries that
is a 4 KiB shift, so every fault landed outside the function the tool claimed to test - and
the tool still printed a plausible map, so the error was invisible. Its "0 accepting faults"
was an artefact, and the README's rows, this changelog and the audit summaries that repeated
it were wrong.

The mapping is now taken from the correct column **and asserted against `objdump -d` before a
single fault is written**, so a wrong offset fails loudly instead of producing a number. With
that fixed, the measured picture (full sweeps, both builds, both models):

| | neutralised byte | single bit flipped |
| --- | --- | --- |
| default (`hardened`) | 1 accepting / 5526 | 13 / 44208 |
| `--no-default-features` | 9 / 4268 | 152 / 34144 |
| RustCrypto `XChaCha20Poly1305` (1081 B of decision code) | 13 / 1081 | 106 / 8648 |

Two things follow, and both are now in the README's table. The accepting sites are the
**same addresses in both builds**, so the class is not the accept/reject gate: it is the
shared KDF/MAC/SIMD code, and the mechanism is mostly decoder desynchronisation - corrupting
the middle byte of a multi-byte instruction makes the following bytes execute as different
instructions. Nothing in the source can prevent that. And the second gate still *buys*
something measurable: the default build's rate is 11.7x lower than the opt-out one on
the neutralised-byte model and 15.1x lower on the bit-flip one (1/5526 against 9/4268,
13/44208 against 152/34144), and ~40x lower than the reference implementation's. (This
sentence said "~9x"; that is not what these counts give, and the two models disagree
with each other as well — see the Documentation entry above.)

The tool's criterion changed with the numbers: it no longer asserts zero (unreachable for any
of these implementations) but that the hardened build is not worse than the opt-out one, with
both counts printed.

### `ultra`: one feature for every defence

- New `ultra` feature = `hardened` + `rng` + `dual-mac` + `locked`, plus the two new opt-in
  layers it composes:
  - **`dual-mac`**: an *independent* recomputation of the tag on the verify path, required to
    agree with both the stored value and the received tag. This is the only software measure
    against "pin the computed tag to a constant, or to the received tag", where the two
    `hardened` gates are satisfied together because they compare the same two values.
    Measured: +21..40% on decryption, +6..25% on a round trip. The recomputed tag is wiped
    like every other secret-derived copy — `tests/ultra.rs` asserts that, and it is how the
    omission was found before it shipped.
  - **`locked`**: `mlock` + `madvise(MADV_DONTDUMP)` for keys, reaching past swap and core
    dumps, which a volatile-store wipe cannot. `LockedKey::new` fails loudly when the kernel
    refuses (`RLIMIT_MEMLOCK` is the usual reason). Raw syscalls, because the crate is
    `no_std`; the numbers come from the kernel's headers, and `tests/ultra.rs` checks the
    &shy;implementation by reading the kernel's own `VmLck` accounting back.
- `pure` is deliberately **not** part of `ultra`: it costs about 19-21% of throughput at the measured points and buys no security.
- The README's `ultra` section states the per-layer cost (all measured) and, in the same
  place, the five attack models that remain out of reach for *any* software build, so the
  feature cannot be read as total immunity.

### Recheck: an empty feature, a stack cost, and two over-strict tests

- **`--features locked` compiled nothing.** `Cargo.toml` exposes `locked` as a feature of its
  own, but the module was gated on `ultra`, so a caller who enabled exactly the layer the
  README's table lists got no module, no error, and no protection. The module is gated on
  `locked` now (`ultra` implies it, so the bundle is unchanged), `tests/locked.rs` covers it
  standalone, and CI has a `--features locked` matrix entry so the empty-feature case cannot
  come back.
- **The `scrub_stack` frame costs ~16 KiB of stack per call, and that was not written down.**
  Measured on a 32 KiB thread stack: the default build still runs with 16 KiB of the stack
  already consumed; a `dual-mac`/`ultra` build fails at 8 KiB. It is a 16 KiB frame, so it can
  fault the thread it is protecting. The README's cost column and the function's own doc now
  say so; a caller that runs AEAD on small-stack threads must size them for it.
- **`dropping_releases_the_lock` was racy and I found it by running the matrix.** `VmLck` is a
  process-wide counter and `cargo test` runs a file's tests concurrently, so a sibling test
  locking a key masked the delta. The file's tests now take a mutex.
- **Two tests were over-strict about documented platform limits.** `SUPPORTED == false` is a
  compile-time property of the target (the syscalls are wired for Linux x86_64/aarch64 only),
  so asserting it is a failure made the i686 job red for a documented limit rather than a
  defect — it skips loudly now, while a *runtime* refusal from the kernel is still a failure.
  And `tests/locked.rs`'s per-mapping `Locked:` check is not populated under `qemu-user`: it
  falls back to the kernel's `VmLck` delta there, and only a failure of *both* evidence
  sources is a failure, so the check stays non-vacuous.
- Missing doc comments on the module's unsupported-target fallbacks (`missing_docs` caught
  them on i686, where that arm compiles and the host arm does not).

### Recheck after the `ultra` work: a page freed unwiped, and a test that restored on one path only

Two defects, both found by reading the code back against what it claims rather than by a
tool — which is the same reason the earlier `Page::drop` gap survived the tests that touch
this module.

- **`Page::drop` freed the page without wiping it.** `LockedKey::drop` wipes the bytes, then
  unlocks and drops the page, so the *normal* path was scrubbed. But `LockedKey::new`'s
  failure path — the key bytes and their integrity tag already written, `mlock` just refused
  — drops the `Page` **directly**, and a `?` there returned through live key material that
  the allocator then handed out again. That is the same defect class the entry points were
  fixed for, in the one place a `Drop` impl could be relied on to cover instead. The wipe is
  now in `Page::drop`, where it cannot be forgotten when another early return is added to
  `new`; it is a **volatile** store for the same reason the other wipes are (`CHANGELOG`,
  *Zeroization: two copies the wipes could not reach*). Cost: one page of volatile stores,
  once per key lifetime.
- **`deny_debugging_is_enforced_by_the_kernel_and_reversible` claimed to restore the process's
  dumpable flag on every path, and restored it on one.** The restore was an explicit call at
  the end of the test; the two assertions between `deny_debugging()` and that call could
  panic straight out through `Drop`, leaving the whole test *binary* non-dumpable — which
  costs every later test its core dump and stops `gdb`/`strace` attaching to a run that is
  failing, exactly when someone wants them. The restore is now an RAII guard armed before the
  first assertion, so "every path restores it" is true by construction. Verified non-vacuous
  with a planted panic: with the guard the probe passes, with the guard's body emptied it
  fails with *"the guard did not restore the flag on the panic path"*.

Both are in the `locked`/`ultra` layer and neither is a wire-format change.

### The release job: six defects, including one that shipped the wrong compiled library

The same re-check went over `.github/workflows/ci.yml`, which had grown the three-configuration
release. Six defects, ordered by what they would have cost:

- **Every bundle shipped the `ultra` `.rlib`.** The packaging loop built only the example
  (`cargo build --release $flags --example xsiv_stdin`) and then copied
  `target/release/libxchacha20_blake3_siv*.rlib`. Building an example does not uplift the lib's
  root `rlib`, so the root artifact left on disk still had the feature set of the last plain
  `cargo build` — the `ultra` one, three steps earlier (measured: after an example-only opt-out
  build the root `rlib` was byte-identical to the `ultra` build's). The `opt-out` and `hardened`
  bundles therefore contained the `ultra` library while their manifest said "the compiled library
  for this configuration", and the three `.rlib` digests in the per-bundle tables would have been
  identical. Fixed by adding `--lib`; running the loop locally, the three `.rlib` digests are now
  distinct, and the three KATs are still byte-identical (`sha256 = 6ffe02e3…`).
- **The "matrix still names them" guard could not fail.** It grepped the workflow for
  `profile: release, default features` and two sibling strings — which appear as literals in the
  loop *doing the grepping*, three lines above the `grep`. So the guard passed unconditionally;
  deleting a configuration's test-matrix leg would still have printed "matrix leg present". Fixed
  by anchoring the search to a matrix row (leading `- ` and end-of-line `$`), so the loop's own
  literals no longer match and the longer `… with rng` row no longer matches the shorter leg.
- **`publish` was not gated on the blocking `timing-instrument` job.** Its `needs` list omitted
  it, so a release could be cut from a commit whose timing instrument had rotted, contradicting
  the comment above `needs` ("a failure anywhere blocks this"). Added.
- **The workflow-level `cancel-in-progress: true` reached the `release` job.** A push to `main`
  while a release was uploading assets cancelled it mid-publish, and `gh release create`/`upload`
  is not atomic — the partial release the publish step otherwise works to prevent. Now
  `cancel-in-progress` is `${{ github.event_name == 'pull_request' }}`: PR runs still cancel,
  `main` runs queue and each publishes its own `sha-<commit>` tag.
- **The cross-configuration failure diagnostic was a no-op.** `diff <(cat dist/*/kat.txt)` passes
  a *single* operand to `diff`, which printed "missing operand" and exited 2 behind `|| true`, so
  the one failure path that matters printed nothing useful. Replaced with a loop that prints all
  three outputs.
- **`$deps` was undefined** in the qemu step's "no binaries ran" branch, so `set -u` aborted with
  an unrelated message instead of the intended diagnosis. Reworded.

Also: each bundle now ships `vector.txt` (the input `kat.txt` is the answer for, with its digest
in the manifest), so a consumer can re-derive the KAT rather than take the bundled digest on
faith.

### Documentation: numbers and claims that disagreed across files

The same pass cross-checked the prose against the code and against itself, and found several
places where a claim was stated twice with different values, or stated more strongly than the
code supports:

- **The changelog contradicted the README and the code** on the second comparison shape: the
  entry still said it was "`dual-mac`/`ultra`"-only and cost "+2.7% at 64 B", while the code
  gates it on `hardened` and the later entry (and the README) say every gate-building
  configuration and "+1.4 ns". The stale paragraph now points forward to the entry that
  superseded it. (A later pass sharpened "every configuration" to "every *gate-building*
  configuration", because `--no-default-features` compiles neither the second gate nor the
  fold — see the recheck entry above.)
- **The `dual-mac` round-trip cost** read "+8–25%" in the README and "+6..25%" in `Cargo.toml`
  and the changelog; the README now matches the other two.
- **"`hardened,dual-mac` (everything `ultra` has except the witness)"** was false — it also drops
  `locked` and `rng`. The README now says what the configuration is, and names
  `hardened,dual-mac,locked,rng` for the "`ultra` minus the witness" configuration.
- **§4.10 said "every cryptographic call in the non-test source is one of these five"**, but
  `locked`'s integrity tag calls unkeyed `blake3::hash` — a sixth call. It is now enumerated as
  "the one call outside the construction" (arguments for why it adds no assumption), counted by
  `tests/construction_inventory.rs`, and the "a seventh thing to assume" slip for L3.6 (which is
  the sixth of L3.1–L3.6) is corrected.
- **§8's Rowhammer rows** (three of them, in §8.2, §8.5 and §9) said a "flipped key page" or
  "corrupted page" is detected; the check covers only the 40-byte key-and-tag region, and a flip
  in the unused remainder is deliberately *not* reported (the test asserts that). Corrected in
  all three, and the "AMD-code" framing for what is an unkeyed hash is qualified.
- **§8.2's DFA row** listed `mac_key` as per-message; it is per-*nonce* (Thm 1), as the power row
  two lines up says. Corrected. The Debugger row's "observes `/proc/self/mem` being refused"
  overstated the test, which reads the flag back but does not assert the procfs refusal.
- **§8.2's "Swap / hibernation"** row now says swap only: `mlock` does not keep a page out of a
  suspend-to-disk image.

### Release policy

- **The byte format is frozen at construction revision `v0.3`.** It will not change
  without a revision bump, a `CHANGELOG` entry and the known-answer vectors updated in
  the same commit; `kat_regression_lock` re-asserts the published bytes from a fixture
  no in-crate change can edit, so the promise is mechanical rather than stated. (Two
  version numbers are in play and are kept apart: the **construction revision**
  `v0.3` is the bytes, and the **crate version** `0.1.0` is the Rust API. The
  construction has changed twice: v0.1 -> v0.2, then v0.2 -> v0.3 with the two-level
  tag.)
- **The crate is `0.x` until a deliberate 1.0**, because the Rust API is not frozen:
  consumers should pin an exact version rather than a range, and treat the API (not
  the bytes) as the unstable part. It is not interoperable with any standard and no
  specification exists for it.
- `hardened` is **on by default**: a hardening property that most callers never enable
  is a hardening property most callers do not have. The opt-out (`default-features =
  false`) exists, is measured, and is covered by the same CI runs as the default.
- **Bound untrusted input before `decrypt`.** It allocates as large as its ciphertext
  argument; `decrypt_bounded(..., max_len)` enforces a caller policy before the
  allocation, `MAX_MSG_SIZE` is public for the pre-read check, and the README states
  this on its first page rather than in an error variant's documentation.

- **The decision is one function body, not two `#[cfg]`-selected definitions.** The
  `hardened` gates now live inside the same `accept_or_reject` the default build
  compiles, with the second gate under `#[cfg(feature = "hardened")]`. Reasons, in
  order of how much they mattered: `cargo mutants` does not evaluate `cfg`, so the
  variant that was not compiled in a run read as an *uncaught mutant* — and a filter
  that still matched the two entry points had already let the decision fall out of
  that campaign silently (`-F 'decrypt|passed_gates'` names a function that no longer
  exists). One body means the hardened build contains every mutatable line the
  default build has, so one ~20-second run covers both: 5 mutants, 4 caught, 1
  unviable, none uncaught. The default build passes the same `Choice` for both gates,
  so it computes one comparison and not two.
- `tests/decision_scope.rs` grew the assertions this needs: exactly one definition,
  exactly two branches of which exactly one is the opt-in gate, and no
  `#[cfg(not(hardened))]` branch of its own.

- **The accept/reject decision is fail-closed.** The outcome is written through a
  parameter the caller initialises to a rejection, instead of being returned by
  value: a fault that *skips the decision call* then accepts nothing, where before
  it accepted whatever the ABI left in the return slot. Found by measurement, not
  reasoning — `tools/fi_instruction.sh` reported six single-byte faults in `decrypt`
  that accepted a forgery with a returned outcome, and none with this shape. It is
  also what makes the `hardened` gates reachable: one skipped call used to bypass
  both of them at once.
- **`random::generate_key` returns a `Key` that zeroizes on drop** (it used to
  return `[u8; 32]` and leave that array to the caller). `Key` derefs to
  `[u8; KEY_LEN]`, so existing call sites are unchanged; `Debug` prints no bytes and
  no fingerprint of them; `Zeroize`/`ZeroizeOnDrop` are implemented. **API change**
  (pre-1.0), and it is the one secret this crate generates that has no other copy
  anywhere.
- **`MAX_MSG_SIZE` is public**, `Error::AllocationFailed` exists, and the plaintext
  buffer is allocated fallibly (`try_reserve_exact`): an allocator refusal is now an
  error a service can report rather than a process abort. `Error` is
  `#[non_exhaustive]` so the next variant is not a breaking change. This does not
  bound the input for the caller — a request the kernel *accepts* can still be
  OOM-killed while it is written to — which is exactly why the constant is public.
- **The `hardened` second gate is guaranteed to be a recomputation**, not a copy:
  both operands are re-read with a volatile read. The two gate expressions are
  identical, so an optimizer was entitled to merge them into one comparison, which
  would have left a single fault carrying both gates. `tests/decision_scope.rs` pins
  the mechanism, and `tools/fi_check.sh` gained the row that makes the claim
  behavioural: with the second gate replaced by a copy of the first, the fault that
  the `gate0-value-forced` row survives now accepts the forgery.
- New tests: `Key` wipe-on-drop (read back out of its storage after an in-place
  drop) and its redacted `Debug`; the fallible allocation; `MAX_MSG_SIZE` reachable
  from outside the crate; the fail-closed decision shape; the volatile re-read of
  the second gate. The control-flow tripwire in `tests/variable_latency.rs` moved
  from 13 to 15 `if`s for the two `if decision.is_ok()` branches it found — the
  tripwire doing its job.
- README: a new "What this crate cannot fix for you" section — deterministic
  encryption, revealed message length, the scope of zeroization (volatile-store
  level: not swap, not core dumps, not cold boot), input bounding, the destroyed
  buffer after a failed in-place decryption, distinguishable length errors, and the
  unfrozen wire format — each stated with where the answer belongs instead.
- The instruction-level fault-scan counts were re-measured after the changes above:
  3920 bytes in the default build, 5680 in the hardened one, none accepting.

- **Fixed: ctgrind's suppression covered whole entry points, not the decision.**
  `tests/ctgrind.supp` named `decrypt` and `decrypt_in_place_detached`, and a
  valgrind entry permits *every* conditional jump in the function it names — so a
  secret-dependent branch added inside `decrypt` passed the check (measured on a
  copy: 6 reports with no suppression file, 0 with it). The decision now lives in
  `accept_or_reject`, a function of its own that both entry points call and that
  returns a `Result` so no caller branches on it a second time; the suppression
  names that function and nothing else. **No wire-format change**, and the decision
  itself is unchanged in structure (including the `hardened` gates, whose
  instruction-level fault scan was re-run: 3920 bytes in the default build and 5680
  in the hardened one, none accepting).
- `tools/ctgrind.sh` now refuses to run unless every suppression entry names
  `accept_or_reject`, and plants a secret-dependent branch inside `decrypt` and
  inside `decrypt_in_place_detached` in a throwaway copy and requires its own check
  to *fail* — the control for the scope of the suppression. It also no longer dies
  silently when it cannot find its test binary (a failed `grep` under
  `set -o pipefail` killed the script before the diagnostic could print).
- `tools/fi_check.sh` and `tools/fi_instruction.sh` follow the decision into its
  own symbol, so both still target it; `tools/mutation_check.sh`'s `ct_eq` → `==`
  mutation is still caught.
- New tests: `tests/decision_scope.rs` (the suppression file may name only the
  decision; the suppressed function's body holds only the decision's branches) and
  a control-flow inventory in `tests/variable_latency.rs` that fails when the crate's
  branch counts change, so the numbers in `README.md` and `SECURITY.md` cannot go
  stale unnoticed — which is how the previous count was found to be stale.
- **Fault-injection hardening** (`hardened` feature, **on by default**): the
  accept/reject decision becomes two independently recomputed checks with separate
  branches, written fail-closed, and the second gate is a guaranteed recomputation
  rather than a copy (see the entries above). **No wire-format change**; the KATs and
  both differential fixtures replay unchanged. Measured cost of the default build
  against `--no-default-features`: +10.8% at 64 bytes, +8.9% at 256, +3.6% at 1 KiB,
  below +4.5% from 4 KiB up. (**Superseded**: the `v0.3` re-measurement gives +25% at 64 B,
  +24% at 256 B, +23% at 1 KiB, +11% at 4 KiB, within the noise floor from 16 KiB up; the
  figures above were taken before the second comparison shape was added to every build.)
- **Fault-injection check** (`tools/fi_check.sh`) plus its detector
  (`tests/decision.rs`), and a CI step for both.
- **Large-message reference vectors** (`tests/vectors_differential_large.txt`):
  nine sizes from 1999 B to 1 MiB as digests, so the sizes around the tag's
  contiguous-buffer threshold are witnessed against the reference implementation
  rather than only against this crate's own two call shapes.
- Lint gates: `clippy::undocumented_unsafe_blocks`, and `missing_docs` for the
  library. `unsafe_op_in_unsafe_fn` is recorded in `Cargo.toml` as deliberately
  pending.
- `SECURITY.md`, and a scheduled "wide audit" job for the checks that are too slow
  or too noisy to gate every push.

## v0.2

- Replaced the v0.1 Poly1305/CTX-tag construction with keyed BLAKE3 and a 65-byte
  tag, and added the contiguous-buffer fast path for mid-sized messages.
  **Wire format changed**: v0.1 ciphertexts and tags do not decrypt.

## v0.1

- Initial construction: XChaCha20 nonce extension (HChaCha20 subkey), Poly1305 with
  a CTX-transformed 32-byte tag.
