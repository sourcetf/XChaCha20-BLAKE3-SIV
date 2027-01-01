# Performance

Provenance and method for every performance number this repository quotes, split
out of [`README.md`](README.md) so the README stays about the construction and the
security argument. The figures, the noise floor and the methodology are unchanged;
the configuration and throughput figures that the README's tables cite resolve to a
table here. (Some per-layer *costs* — the fold's 3.8 ns including its barrier (the whole
second gate is ~139 ns), the integrity tag's ≈0.2 µs hash
(≈1 µs end to end with its 16 KiB scrub), `mlock`'s ~7 µs, `scrub_stack`'s 16 KiB frame —
are stated on the README's layer
rows themselves, because each is a property of one layer rather than a configuration
measurement; those are not repeated here.)

Measured head-to-head against RustCrypto's `chacha20poly1305` — the natural
reference point, since `XChaCha20Poly1305` has the same 24-byte nonce and the same
ChaCha20 core. Reproduce with `cargo bench --bench compare`, which drives both
sides through `aead`'s in-place interface so neither pays for an API shape the
other does not have. Release profile as shipped (`lto`, `codegen-units = 1`), AMD
Ryzen 9 7945HX under WSL2, **15 bytes** of AAD (`b"associated data"`, the benchmark's
single constant), and both sides on their native SIMD backends (BLAKE3's
C/assembly kernels, Poly1305's AVX2 four-block path). The 12-byte-nonce
`ChaCha20Poly1305` is measured too and tracks `XChaCha20Poly1305` closely — the two
differ by only a few percent per cell — so it is not tabulated. That exact delta is
host- and build-dependent and is not quoted here; it was read from the run artefacts
`tools/bench_3pass.sh` writes, which are not committed.

**All figures in this file were re-measured for revision `v0.3`** (the two-level
tag) — the main campaign on 2026-10-03, the `ultra` figures the next day (see the note
below) — by `tools/bench_3pass.sh`, which runs exactly the protocol below and writes the raw
criterion output per configuration per pass; `tools/bench_summarise.py` turns that into the
tables. `v0.3`'s extra keyed-BLAKE3 call and extra ChaCha20 derivation block are a **fixed
per-message cost**, so the change shows at the small sizes and is inside the noise floor from
16 KiB up.

## `masking` (first-order Boolean masking) — cost class

Added 2026-12-30 behind `masking` (`["ultra", "v06"]`), not part of the
`performance.md` bench tables above (those measure unmasked constructions):

* Implementation: `src/masking.rs` (`masking::*`). Every 32-bit addition runs a
  Kogge–Stone prefix of **11 masked ANDs** (`mand`), each consuming one fresh
  PRG word plus two share-refresh words per `madd`, in both BLAKE3 (7 rounds × 8 G
  × 6 adds = 336 masked adds per compression plus prefix overhead) and ChaCha20
  (320 quarter-round adds + feed-forward per 64-byte block).
* Expected magnitude on x86_64 desktop: **on the order of 100–300x** the unmasked
  cost of the corresponding hash/stream operations in release builds (measured
  single-block prototypes before integration were ~10.5 µs per masked BLAKE3
  compression and ~10–14.6 µs per masked ChaCha20 block against ~0.1 µs unmasked,
  i.e. ~100–300x; end-to-end includes `getrandom` seeding and volatile wipes).
* `tests/masking.rs` runs in ~1 s in `cargo test --release --features masking
  --test masking` and ~8 s in a debug build on the reference workstation (sizes
  capped at 4 KiB in the largest integration test precisely so debug
  `--all-features` legs stay fast).


## `blake3` CV-stack wipe skip for short messages — A/B (2027-01-01)

**Context.** External review reported that most of a 64-byte `encrypt` (~1.58 µs on
their faster host) is wipe discipline rather than cipher arithmetic, and proposed
skipping the 1760-byte CV-stack wipe when `cv_stack` was never pushed to. That
matches this crate's call graph: v0.6 makes six `blake3_keyed_multi` calls per
`encrypt`/`decrypt` (three in `derive_material`, inner tag, outer tag and
`derive_enc`), and for a 64-byte message none of their BLAKE3 inputs exceeds one
1024-byte chunk, so `cv_stack` is never written.

**What was implemented.** Only `blake3/src/lib.rs`'s internal `Hasher` gained
`cv_stack_touched: bool`, maintained through one `cv_stack_push` helper used by both
`push_cv` and `merge_cv_stack`. It survives `reset()` (which only calls
`cv_stack.clear()`, leaving stale chaining values in backing slots above `len`) and
is cleared by `zeroize()` after it wipes the full 1760-byte backing. Key,
`chunk_state` and `initial_chunk_counter` are wiped on every call. No entry point,
gate, comparison or `scrub_stack` call in the parent crate changed, and
`size_of::<Hasher>()` is unchanged (the flag reuses trailing padding next to the
existing `zeroized: bool` — layout slack only, never read as a value).

**Measured on this repository's Windows VM** (Rust 1.100.1 gnu, release profile
`opt-level=3, lto=true, codegen-units=1`, AAD = `b"associated data"`, best of 7
inner medians × 5 outer runs, minimum of outer minima — same-clock ratios are the
meaningful part; this VM's effective clock is ~1.1 GHz, so absolute numbers are
higher than a desktop CPU):

| Configuration | Size | Before (µs) | After (µs) | Speedup |
| --- | --- | ---: | ---: | ---: |
| `hardened` encrypt | 64 B | 2.723 | 2.450 | **1.11x (~10%)** |
| `hardened` decrypt | 64 B | 3.315 | 2.969 | **1.12x (~11%)** |
| `hardened` encrypt | 1 KiB | 4.725 | 4.392 | **1.08x (~7%)** |
| `hardened` decrypt | 1 KiB | 5.118 | 4.803 | **1.07x (~6%)** |
| `ultra` encrypt | 64 B | 6.671 | 6.250 | **1.07x (~6%)** |
| `ultra` decrypt | 64 B | 8.171 | 7.803 | **1.05x (~4.7%)** |

At 4 KiB and 1 MiB `cv_stack` is pushed during the inner hash so the wipe runs as
before; measurements there were within run-to-run code-layout noise (±4%).

**Evaluated and rejected at the same time.** Adding an explicit SSE2
`x86_simd::xor_or_copy_256` for `chacha20_apply`'s 256-byte `blocks4` loop did not
help: disassembly of baseline release `chacha20_apply` shows the generic
`xor_or_copy` 256-byte body already compiles to SSE2 (`movups` loads, `pxor`/`xorps`,
`movups` stores) and `Keystream` compiles to `memcpy`, while 64-byte messages never
enter the 256-byte branch at all. On this host explicit `xor_or_copy_256` left 64 B
unchanged (2.72 -> 2.68 µs enc, dec unchanged) and made 1 MiB encryption slower
(1595.6 -> 1740.7 µs). Also confirmed a related rejected hypothesis: writing a
32-byte `write_volatile` value in `zeroize_raw` does not halve `scrub_stack` — LLVM
materialises the 32-byte value in a stack slot and reloads it per volatile store
(~907–930 ns for 16 KiB with `repr(align(32))` vs ~916–1036 ns for 16-byte stores),
so it was left untouched.

## `ultra` scalar witness optimisation — A/B re-measurement (2026-12-31)

**What changed.** Only `src/witness.rs`'s scalar internals changed. The witness is
still a from-scratch, pure-scalar ChaCha20/HChaCha20/keyed-BLAKE3 with no SIMD
kernels, no `target_feature`, no CPU detection, no `blake3` dependency and no
shared code with the main path (beyond the field-width types `NONCE_LEN`/`TAG_LEN`),
and no entry point, gate, `dual-mac` derivation, `ct_eq` comparison, wipe or
`scrub_stack` call in `src/lib.rs` or the revision modules was removed or weakened.
Specifically:

* ChaCha20 (`chacha_block_words`, `block`, `keystream_xor`, `hchacha20`) advances
  sixteen named `u32` locals through value-level quarter rounds (`qval`) and wipes
  its `u32` state arrays with `wipe_words` (16 volatile `u32` stores each) instead
  of byte-at-a-time `wipe` (64 volatile byte stores each). `keystream_xor` XORs
  full 4-byte words via `chunks_exact(4)` and handles at most three tail bytes
  instead of byte-by-byte XOR.
* BLAKE3's seven rounds are expanded with constant message indices from `SCHEDULE`
  (derived at compile time by `const fn build_schedule()` from the literal
  `MSG_PERMUTATION`), removing the per-round stack-array `permute` and the dead
  seventh permutation. The working state lives in 16 scalar locals mixed by value
  (`gval`).
* Full interior blocks of a chunk stream straight from the caller's slice into
  `cv_from_block` (inlined, reading message words directly by constant offset from
  the 64-byte block slice), eliminating the per-block `memcpy` into `self.block`,
  the intermediate `[u32; 16]` word buffer, the `block` re-zeroing and the extra
  temporary wipes per block. Only the chunk's final block (and partial blocks
  awaiting more input) is buffered so `CHUNK_END` still lands on the exact last
  block. Parent CVs use `cv_from_parent` directly on the two CVs. v0.3 `material`
  calls `block` directly instead of XORing against `[0u8; 64]`.
* Disassembly check on x86_64 (`-C opt-level=3 -C codegen-units=1`, `lto = true`):
  the permutation arithmetic in `chacha_block_words` and the BLAKE3 compression
  round bodies compiles to scalar integer instructions with **0 SIMD arithmetic
  instructions** (`paddd`/`pxor`/`pshufd`/shift-by-vector), preserving the witness's
  fault-independence from the main path's AVX2/SSE2/NEON kernels (LLVM's SLP
  auto-vectoriser was checked and does not vectorise the interleaved 4-lane variant
  we rejected on exactly that ground — 4-lane interleaving *was* turned into SSE2
  `paddd`/`pshufd` by SLP, which is why it was not used).

**Measurement protocol and host caveat.** Same host, same compiler (rustc 1.100.0,
`x86_64-pc-windows-gnu`), shipping release profile (`lto = true`,
`codegen-units = 1`, `opt-level = 3`), standalone driver crates linking the library
built from the pre-change commit (`da0eeb4`, labelled `base`) or this change
(labelled `new`), and `hardened` (`features = ["v06", "hardened"]`, no witness) vs
`ultra` (`features = ["v06", "ultra"]`). Each run loops `encrypt`/`decrypt`
(allocating and in-place detached) and takes the best of 9 timed batches (1,000
iterations at 64 B down to 4 at 1 MiB); the table reports the **median of 7
interleaved rounds** whose order rotated every round. **Host caveat:** this
re-measurement ran on a 4-vCPU Intel Xeon Platinum 8173M Windows 10 VM, not the Ryzen
9 7945HX WSL2 benchmark host of the older tables below; serial `imul` latency on
this VM implies an effective clock of **~1.1 GHz** (below its 2.0 GHz nominal), so
**compare within this table's `base` → `new` columns, not against the older tables'
absolute numbers or ratios**.

**Allocating API, crate root (`v06`) — microseconds (median of 7 interleaved rounds):**

| Message | enc hardened | enc `ultra` base → new | dec hardened | dec `ultra` base → new | `ultra`/hardened dec base → new | `ultra` speedup (enc / dec) |
| --- | --- | --- | --- | --- | --- | --- |
| 64 B | 2.58 | 7.01 → 6.45 | 3.14 | 8.67 → 7.87 | 2.76x → 2.52x | 1.09x / 1.10x |
| 1 KiB | 4.59 | 19.89 → 17.00 | 5.14 | 21.05 → 18.34 | 4.10x → 3.68x | 1.17x / 1.15x |
| 4 KiB | 8.76 | 58.34 → 47.40 | 9.49 | 59.30 → 47.52 | 6.25x → 5.03x | 1.23x / 1.25x |
| 16 KiB | 20.02 | 240.30 → 190.13 | 20.42 | 215.62 → 169.13 | 10.56x → 8.14x | 1.26x / 1.27x |
| 64 KiB | 71.84 | 981.89 → 813.45 | 73.20 | 921.93 → 737.64 | 12.59x → 10.24x | 1.21x / 1.25x |
| 1 MiB | 1,465.4 | 15,147.7 → 12,398.6 | 1,442.8 | 14,066.3 → 11,126.7 | 9.75x → 7.08x | 1.22x / 1.26x |

In-place detached on the same host and profile (`v06`, `ultra` speedup over
`base` and `new` ratio against `hardened`): encryption improves **1.10x–1.25x**
across 64 B to 1 MiB and decryption **1.05x–1.26x**; the `ultra`/`hardened` ratio
drops from 12.96x to 10.27x at 64 KiB and from 14.79x to 11.85x at 1 MiB
(`14.23 ms → 11.48 ms` against `0.97 ms` for `hardened`). The v0.3 root (tested via
`v03::encrypt`/`v03::decrypt` in the same binary) shows the same shape: allocating
decryption improves **1.06x–1.25x** (`ultra`/`hardened` at 1 MiB drops from
`9.25x` to `7.70x`).

**What dominates the remaining `ultra` cost on this host** (measured by toggling
individual stages inside a test-only instrumented build at 1 MiB): the witness's
own scalar `decrypt_v06` dropped from **8.32 ms to ~5.4 ms** per MiB (its inner
keyed BLAKE3 pass ~2.5 ms and its ChaCha20 pass ~3.1 ms — near the pure-scalar
register/port floor at this VM's ~1.1 GHz clock), while the other layers `ultra`
adds around it — `witness_plaintext` allocation + volatile wipe (~0.7 ms), the
deliberately byte-serial `subtle` `ct_eq` over the full recovered plaintext
(~2.4 ms; kept unchanged per `subtle/PATCHES.md` A2 so a single fault cannot
shorten both comparisons), and `dual-mac` (~0.3 ms) — are unchanged by design.
The witness is therefore still per-byte scalar work; closing the remaining gap to
`hardened` would require narrowing what the witness recomputes or making the
witness itself SIMD, which would give up its fault-independence from the main
path's SIMD kernels.

## WebAssembly (`wasm32` and `wasm64`) — SIMD128 vs scalar (2026-12-31)

**Why this section exists.** Before 2026-12-31 this crate had **no ChaCha20 SIMD on
any wasm target** (byte-wise XOR + scalar rounds everywhere) and did not enable
BLAKE3's `wasm32_simd` feature, so BLAKE3 also ran portable scalar. Nobody built or
executed the crate itself on wasm in CI either (only a BLAKE3-only `wasm64` probe
existed). On `wasm32` this measured ~60–125 MiB/s scalar BLAKE3 and ~60 MiB/s
end-to-end `hardened` throughput — 4–5x below what the same Wasmtime JIT can do on
SIMD128 kernels.

### What changed

* **ChaCha20 SIMD128 kernels (main path only).**
  * `wasm32` (non-`pure`, non-Kani): `wasm32_simd` in `src/lib.rs` uses pure-Rust
    `core::arch::wasm32` intrinsics (`#[target_feature(enable = "simd128")]`), no C
    compiler needed. The main loop processes **two 64-byte blocks at once** in
    row-major form with **8 vector locals** (`a0..d1`), lane-rotating `b`/`c`/`d`
    with `i32x4.shuffle` and rotating by shifting with `i32x4.shl` / `i32x4.shr_u`
    (logical shift). Tail blocks (`< 128` bytes remaining) use `wasm32_simd::block1`
    (row-major single block, 4 vector locals) and `chacha20_block_into` for a
    final partial block.
  * `wasm64` (non-`pure`, non-Kani, C compiler supporting `-msimd128`): `src/wasm64_chacha.c`
    implements the same two-block row-major shape using `<wasm_simd128.h>`
    (rotates as `shl` | `shr_u` via `wasm_i32x4_shl`/`wasm_u32x4_shr`, because WASM
    SIMD128 has no rotate opcode). `build.rs`
    compiles it with `clang --target=wasm64-... -msimd128` (honouring `CC_<target>`,
    `CC_<underscored>`, `TARGET_CC`, `CC`, then `clang`), wraps the `.o` into an
    `ar` static archive with a symbol index (no `cc` build-dependency, so
    `Cargo.lock` is unchanged) and links it with `cargo:rustc-link-lib`. If the
    probe fails, `build.rs` emits `cargo:warning` and the Rust code falls back to
    the scalar core via cfg — the build never fails for lack of clang.
  * **Why two blocks (128 B) and row-major, not 16-vector column-major.**
    Column-major 16-vector state spills heavily to the stack when Wasmtime's
    Cranelift JIT targets x86-64 (16 XMM registers on x86-64 without AVX-512;
    measured ~84 `movdqu` stack accesses per loop and *slower than scalar*).
    Eight live vector locals fit cleanly in registers: zero stack spills in the
    round loop, measured ~659 MiB/s for raw 2-block ChaCha keystream alone in
    Wasmtime 31 on this host (~1.55 ms/MiB), versus ~285 MiB/s for scalar.
  * **`ultra`'s independent witness (`src/witness.rs`) is deliberately NOT
    vectorised.** It stays pure scalar by design so a fault or compiler vector
    miscompilation does not corrupt both implementations identically; that is why
    `ultra`'s end-to-end speedup below is 1.2–2.1x rather than `hardened`'s 4.7–4.9x.
* **BLAKE3 `wasm32_simd` enabled by default on wasm** (`Cargo.toml` dependency
  `features = ["zeroize", "wasm32_simd"]`, lockfiles unchanged):
  * `wasm32`: BLAKE3 compiles its Rust `core::arch::wasm32` SIMD128 kernels;
    `Platform::detect().simd_degree()` is **4**.
  * `wasm64`: `blake3/build.rs` now probes `-msimd128` support first (using `cc`'s
    `is_flag_supported`). With `clang` it compiles `c/blake3_wasm64_simd.c` and
    `simd_degree()` is **4**; without a supporting compiler it warns and leaves
    `blake3_wasm64_simd` unset, falling back to portable scalar (`simd_degree()`
    `1`) instead of erroring.
* **`pure` disables both.** In this fork `blake3/build.rs` now lets `pure` override
  `wasm32_simd` (previously `pure` + `wasm32_simd` would still enable BLAKE3 wasm
  SIMD), and `src/lib.rs`/`build.rs` gate the crate's ChaCha20 SIMD on
  `not(feature = "pure")`. So `--features pure` produces a module with **zero
  `v128` instructions** (runs with Wasmtime's `simd` proposal disabled), and
  `--all-features` (which includes `pure`) on wasm is scalar by design.
* **No global `+simd128` needed or recommended.** Passing
  `RUSTFLAGS="-C target-feature=+simd128"` globally makes scalar Rust code
  auto-vectorise — on this crate we measured scalar BLAKE3 *slowing down* by
  ~50% (8.1 ms -> 12.1 ms per MiB) from auto-vectorised loops. Enabling
  `simd128` only on the specific intrinsics functions via `#[target_feature]`
  (and in the C file via `-msimd128` on that translation unit) gets the benefit
  without that penalty and keeps `pure` clean.

### Measurements

Host: this repository's maintenance VM (4 vCPUs, effective clock ~1.1–1.3 GHz
during measurement; numbers are most useful *as ratios and as a same-host
snapshot*, not as laptop or server absolute numbers), Wasmtime **31.0.0**
(Cranelift JIT, default flags — no `RUSTFLAGS` overrides), Rust **1.101.0**
(`2026-12-22`), shipping release profile (`opt-level = 3`, `lto = true`,
`codegen-units = 1`). Key = `[0x42; 32]`, nonce = `[0x55; 24]`, AAD =
`b"associated data"`, plaintext = `(i*13 % 251)`.

**`wasm32-wasip1`, `hardened` (default features)** — before (`HEAD` = `05afc1d`,
exported via `git archive`) vs after (working tree), interleaved A/B runs, 3 outer
rounds × 3 inner repetitions each, best-of-inner then median-of-rounds:

| Message size | `hardened` enc before | after | speedup | `hardened` dec before | after | speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B | 6.88 MiB/s (8.87 µs) | 11.74 MiB/s (5.20 µs) | **1.71x** | 6.30 MiB/s (9.69 µs) | 10.61 MiB/s (5.75 µs) | **1.68x** |
| 1 KiB | 43.77 MiB/s (22.31 µs) | 110.53 MiB/s (8.84 µs) | **2.53x** | 42.36 MiB/s (23.06 µs) | 100.94 MiB/s (9.67 µs) | **2.38x** |
| 4 KiB | 60.89 MiB/s (64.16 µs) | 209.20 MiB/s (18.67 µs) | **3.44x** | 62.15 MiB/s (62.85 µs) | 199.52 MiB/s (19.58 µs) | **3.21x** |
| 64 KiB | 72.01 MiB/s (867.9 µs) | 299.50 MiB/s (208.7 µs) | **4.16x** | 64.96 MiB/s (962.2 µs) | 287.68 MiB/s (217.3 µs) | **4.43x** |
| 1 MiB | 63.35 MiB/s (15.78 ms) | 300.44 MiB/s (3.33 ms) | **4.74x** | 59.97 MiB/s (16.67 ms) | 296.49 MiB/s (3.37 ms) | **4.94x** |

**`wasm32-wasip1`, `ultra`** (same interleaved protocol; the scalar independent
witness dominates the per-byte cost):

| Message size | `ultra` enc before | after | speedup | `ultra` dec before | after | speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B | 3.68 MiB/s (16.57 µs) | 4.48 MiB/s (13.62 µs) | **1.22x** | 2.85 MiB/s (21.45 µs) | 3.75 MiB/s (16.29 µs) | **1.32x** |
| 1 KiB | 18.76 MiB/s (52.05 µs) | 28.57 MiB/s (34.19 µs) | **1.52x** | 17.22 MiB/s (56.71 µs) | 26.73 MiB/s (36.54 µs) | **1.55x** |
| 4 KiB | 27.37 MiB/s (142.7 µs) | 39.62 MiB/s (98.6 µs) | **1.45x** | 22.28 MiB/s (175.3 µs) | 39.75 MiB/s (98.27 µs) | **1.78x** |
| 64 KiB | 29.35 MiB/s (2.13 ms) | 44.51 MiB/s (1.40 ms) | **1.52x** | 22.37 MiB/s (2.79 ms) | 47.18 MiB/s (1.32 ms) | **2.11x** |
| 1 MiB | 27.08 MiB/s (36.92 ms) | 40.79 MiB/s (24.52 ms) | **1.51x** | 23.48 MiB/s (42.58 ms) | 41.94 MiB/s (23.84 ms) | **1.79x** |

Component measurement on `wasm32` (`blake3::keyed_hash` on 1 MiB, standalone):
scalar **8.20 ms (~125 MiB/s)** vs `wasm32_simd` **1.30 ms (~769 MiB/s)** — **6.3x**
on BLAKE3 alone.

**`wasm64-unknown-unknown`, `hardened`** — built with nightly `-Z build-std` (rustc
1.101.0) and clang 23.1.2; `wasm64` has no stable `std` target and bare wasm64
has no host clock under Wasmtime's CLI, so timing is measured on the host as
median-of-9 `(wall_time(n) - wall_time(n0)) / (n - n0)` around `--invoke` batches
whose length is auto-calibrated to ~0.3 s (subprocess/JIT overhead cancels in the
subtraction). Comparison is SIMD build (`CC=clang`, `simd_degree() == 4`) vs
same-source build with `CC` pointing to a nonexistent compiler (automatic scalar
fallback, `simd_degree() == 1`):

| Message size | `wasm64` scalar fallback enc | SIMD enc | speedup | scalar fallback dec | SIMD dec | speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 KiB | 30.75 MiB/s (31.76 µs) | 71.62 MiB/s (13.63 µs) | **2.33x** | 29.80 MiB/s (32.77 µs) | 63.73 MiB/s (15.32 µs) | **2.14x** |
| 4 KiB | 44.43 MiB/s (87.92 µs) | 153.14 MiB/s (25.51 µs) | **3.45x** | 41.68 MiB/s (93.73 µs) | 140.28 MiB/s (27.85 µs) | **3.37x** |
| 64 KiB | 49.91 MiB/s (1.25 ms) | 203.74 MiB/s (307 µs) | **4.08x** | 50.11 MiB/s (1.25 ms) | 200.97 MiB/s (311 µs) | **4.01x** |
| 1 MiB | 50.25 MiB/s (19.90 ms) | 220.12 MiB/s (4.54 ms) | **4.38x** | 47.98 MiB/s (20.84 ms) | 214.01 MiB/s (4.67 ms) | **4.46x** |

**What remains slower or unmeasured, stated plainly.** SIMD128 has four 32-bit
lanes per `v128` (half the lane count of AVX2's 256-bit registers), so absolute
throughput (~300 MiB/s `hardened` on this clock-limited VM) is well below native
AVX2 on a desktop Ryzen — that is the wasm sandbox plus 128-bit vectors plus VM
clock, not a missing kernel. V8/browser JITs differ from Cranelift in register
allocation and `i8x16.shuffle` lowering; we chose 8 live vectors specifically to
fit both x86-64's 16 XMM registers and V8's register allocator. Browser JS numbers
were not measured here; Wasmtime 31 was.

### Correctness and CI gates added

* `tools/wasm_check.py --target wasm32-wasip1` (CI job `wasm32-simd`, in `release`'s
  `needs`) runs:
  * 92 unit tests with `--features ultra,v04,v05,v06` (including new
    `wasm32_simd_kernels_match_scalar_blocks` covering raw/separate/in-place
    XOR and counter wrap at `u32::MAX`), plus 122 tests across 11 integration
    targets (including `security` with the cross-backend FNV digest and
    `differential_reference` with the large Python-generated vectors), plus
    `masking`/`locked` suites (24 tests);
  * 59 `pure` unit tests with Wasmtime's `simd` and `relaxed-simd` disabled;
  * `cargo check --locked` on bare `wasm32-unknown-unknown` for default,
    `hardened,dual-mac`, `--no-default-features` and `pure`, plus `no_std` `cdylib`
    KAT checks verifying the default module fails to load with SIMD disabled
    (contains `v128`) and `pure` loads and passes KATs with SIMD disabled;
  * the documented failure of `--features rng` on bare `wasm32-unknown-unknown`
    (pins `getrandom` 0.4's unsupported-target message so the contract cannot
    silently change under us).
* `tools/wasm_check.py --target wasm64-unknown-unknown` (in job `wasm64-simd`,
  keeping the BLAKE3 `hash_many`/`Platform` probe too) builds and executes a
  `no_std` `cdylib` of **this crate** against published `tests/vectors_v06.txt`
  KATs in three modes: clang SIMD (`simd_degree() == 4`, KATs pass, module fails
  with SIMD disabled), nonexistent `CC` fallback (explicit `CC` is honoured rather than falling
  back to `clang` on PATH: `simd_degree() == 1`, ChaCha20 and BLAKE3 both scalar,
  KATs pass both with SIMD on and off, build warnings emitted for both),
  and `pure` with clang present (`simd_degree() == 1`, KATs pass with SIMD off).


## Post-ciphertext-witness re-measurement (2026-12-11)

**What changed.** Under `ultra` the witness now cross-checks the *ciphertext* as well as the
tag on every encryption entry point, and the in-place encryptor carries the witness at all
(it used to be the one path without it). The witness therefore computes a ChaCha20 keystream
over the message on the sending side as well as the tag, so **every `ultra` encrypt cell in
the older tables below predates this change**; the decrypt side is unchanged, and its cells
below move only by host and campaign variance.

The campaign was run with `tools/bench_3pass.sh` (the same protocol: three configurations,
three passes each, order rotated between passes, `taskset -c 3`, `--warm-up-time 2
--measurement-time 4`) and summarised by `tools/bench_summarise.py`. Its noise floor is much
quieter than the 2026-10-04 `ultra` campaign's: **189 reference measurements, 63
pass-to-pass cells, median spread 2.9%, p90 5.4%, worst 9.3%** (the older one measured
12.7% / 105% / 148%).

**What `ultra` costs against the default configuration** (decrypt and encrypt are the
in-place APIs; median of three passes):

| Message | decrypt | encrypt | round trip (in place) | round trip (allocating) |
| --- | --- | --- | --- | --- |
| 64 B | 2.24x | 2.23x | 2.19x | 2.20x |
| 256 B | 2.58x | 2.70x | 2.60x | 2.67x |
| 1 KiB | 4.00x | 4.16x | 4.19x | 4.11x |
| 4 KiB | 6.38x | 6.55x | 6.33x | 6.51x |
| 16 KiB | 11.72x | 11.62x | 11.94x | 10.90x |
| 64 KiB | 13.64x | 13.99x | 13.68x | 13.27x |
| 1 MiB | 19.13x | 18.41x | 18.21x | 16.00x |

The encrypt column is no longer a tie: it tracks the decrypt column, because the sending
side now recomputes the whole encryption — tag *and* keystream — with the scalar witness.
That is the price of catching a keystream fault locally instead of shipping a ciphertext the
peer rejects, and `ultra` is the configuration that pays it.

**Throughput, ratio against `XChaCha20Poly1305`** (> 1 means this crate is faster):

| Message | hardened enc | opt-out enc | ultra enc | hardened dec | opt-out dec | ultra dec |
| --- | --- | --- | --- | --- | --- | --- |
| 64 B | 0.61x | 0.60x | 0.28x | 0.44x | 0.57x | 0.20x |
| 256 B | 0.60x | 0.58x | 0.22x | 0.45x | 0.56x | 0.17x |
| 1 KiB | 0.63x | 0.61x | 0.15x | 0.49x | 0.59x | 0.13x |
| 4 KiB | 0.72x | 0.73x | 0.11x | 0.65x | 0.71x | 0.10x |
| 16 KiB | 1.06x | 1.11x | 0.09x | 1.04x | 1.11x | 0.09x |
| 64 KiB | 1.23x | 1.13x | 0.09x | 1.16x | 1.23x | 0.09x |
| 1 MiB | 1.43x | 1.39x | 0.08x | 1.48x | 1.43x | 0.07x |

**Latency, microseconds** (`ref` is `XChaCha20Poly1305`):

| Operation | Size | hardened | opt-out | ultra | ref |
| --- | --- | --- | --- | --- | --- |
| encrypt | 64 B | 5.18 | 5.36 | 11.56 | 3.18 |
| decrypt | 64 B | 7.30 | 5.83 | 16.36 | 3.24 |
| encrypt | 16 KiB | 33.31 | 32.21 | 387.15 | 35.17 |
| decrypt | 16 KiB | 33.74 | 31.37 | 395.45 | 35.02 |
| encrypt | 1 MiB | 1430.10 | 1444.10 | 26334.00 | 2050.00 |
| decrypt | 1 MiB | 1407.70 | 1423.60 | 26927.00 | 2082.00 |

The round trip against the reference, same campaign: hardened 0.52x at 64 B rising to 1.49x
at 1 MiB, opt-out 0.59x to 1.43x, `ultra` 0.23x down to 0.08x.

## Post-vendored-BLAKE3 re-measurement (2026-10-24)

**Measurement note (2026-10-27):** `scrub_stack` is now in every build, not only
`dual-mac`/`ultra`. The tables in this file were measured before that change, so
the current default pays an additional fixed ~0.5–1 µs per operation (plus the
16 KiB stack frame documented in `README.md`). The small-message ratios below are
therefore conservative for the current default; the large-message conclusions do
not move. A fresh campaign should be run before quoting new small-message ratios.

The tables below were measured for `v0.3`, **before** BLAKE3's 1.8.7 fork was
vendored. The fork's first `hash_many` fix sent every sub-SIMD-group tail to
`portable::hash_many`; the audit measured 4 KiB keyed BLAKE3 ~3.3x slower as a result.
The fork now sends tails to the safe 4-wide SSE2/SSE4.1 kernels and keeps complete
groups on AVX2/AVX-512 (`blake3/PATCHES.md`, D-01). A Linux guard-page test
(`tests/blake3_fork_equivalence.rs::hash_many_tail_does_not_cross_a_guard_page`)
covers both the 64-byte and 1 KiB routes.

`cargo bench --bench compare -- --sample-size 10`, same host and release profile,
ratio against RustCrypto's `XChaCha20Poly1305` (> 1 means this crate is faster):

| Message | **hardened enc** | **hardened dec** |
| --- | --- | --- |
| 64 B | **1.24x** | 1.02x |
| 256 B | **1.11x** | 0.86x |
| 1 KiB | **0.90x** | 0.76x |
| 4 KiB | **0.89x** | 0.90x |
| 5 KiB (non-power-of-two) | 0.82x | 0.75x |
| 16 KiB | **1.32x** | 1.06x |
| 64 KiB | **1.08x** | 1.20x |
| 1 MiB | **1.31x** | 1.28x |

The hardened build is therefore at parity or ahead from 16 KiB up and within
~10–25% at 4–5 KiB; the remaining small-message gap is the extra keyed-BLAKE3
tag and per-message KDF the construction performs, not the tail fallback. The
old table below remains the record for the opt-out and `ultra` v0.3 measurements.

`ultra` is a separate question. `examples/bench_aead.rs` uses the allocating
`encrypt` and `decrypt`; every entry point carries the witness now, in-place ones
included, against the hardened build. **This table predates the ciphertext witness**
(2026-12-11), so its `ultra` encrypt column is stale — the witness now also computes a
keystream over the message on the sending side. The current figures are in the section
above.

| Message | ultra/hardened enc | ultra/hardened dec |
| --- | --- | --- |
| 64 B | 0.42x | 0.35x |
| 256 B | 0.43x | 0.31x |
| 1 KiB | 0.42x | 0.25x |
| 4 KiB | 0.34x | 0.15x |
| 16 KiB | 0.23x | 0.11x |
| 64 KiB | 0.23x | 0.10x |
| 1 MiB | 0.21x | 0.07x |

This is not a missed optimization in the main path: the witness is a complete
from-scratch **scalar** second implementation (its own ChaCha20 and BLAKE3), and its
cost is per byte. A bound of "no more than 50% slower than hardened" is not reachable
by tuning the existing code *to within 1.5x of `hardened`*; the 2026-12-31 scalar
re-implementation below did improve the witness itself by ~1.5x (and `ultra`
end-to-end by 1.05–1.27x) by removing redundant copies and byte-wise wipes while
keeping the scalar second implementation intact, but reaching the main path's
SIMD throughput would still require a SIMD witness or narrowing what the witness
recomputes — both are design changes to the `ultra` layer, not fixes to the
construction. Every entry point pays the scalar witness: the
in-place encryptor takes a plaintext copy before the buffer is overwritten and recomputes
the whole encryption, so its `ultra` cost is the same per-byte second computation the
allocating path pays, plus one copy.

## The three configurations, measured

**Three `cargo bench` runs per configuration**, each pinned to one core (`taskset -c 3`), with
the configuration order rotated between passes (`hardened, opt-out, ultra` then `ultra, opt-out,
hardened` then `opt-out, ultra, hardened`) so no configuration is always measured first or last;
the reported figure per cell is the **median of the three passes**. Criterion's point
estimate over its 100 samples per pass, `--warm-up-time 2 --measurement-time 4`, sizes
64 B to 1 MiB, shipped release profile. The benchmark also runs 700 B and 5000 B — the two non-power-of-two sizes that keep the
SIMD tails visible — and they are not tabulated below; the seven sizes in the tables are the
ones the noise floor was computed over.

**Noise floor, measured rather than assumed**: the reference implementation is the *same code*
in all nine runs (three configurations × three passes), so the spread of its own cells is the
floor. Across the 189 reference measurements (63 pass-to-pass cells, three passes each), the median spread is **6.8%**, the 90th
percentile **10%**, the worst cell **15%** (the small sizes and 1 MiB — the first is CPU-boost
sensitive, the second shares LLC and DRAM with whatever else is on the host). **Differences
smaller than that are the same number**, which is why most of the `hardened`-vs-`opt-out` column
pairs below read as ties and why this section does not quote a figure to three digits.

**The `ultra`-cost table below was re-measured after the witness's residue-wipe pass** (the
copies the audit found unwiped: `Output`'s CV and message block, the streaming locals, the
preallocated CV stack), and that campaign ran while the third-party audit was executing its own
suites on this host, so its **own** noise floor is larger: across its 189 reference
measurements the median pass-to-pass spread is **12.7%**, the 90th percentile **105%** and the
worst cell **148%**. That is why only that table was taken from the noisier campaign: the
witness change moved 1 MiB decryption from 10.1x to 12.4x (~23%, above even that floor, and
consistent in all three passes), while the other tables' cells moved by amounts inside it. A
quieter re-run of the whole campaign is the right way to refresh them.

`opt-out` is `--no-default-features` (one comparison), `hardened` is the default (two gates,
the second independently *shaped*, fail-closed, and both constant-time comparison *shapes*), `ultra` adds
the witness cross-check and the `locked`/`rng`/`dual-mac` layers. All three produce **identical
bytes** — the KATs and the differential fixture pin that in every configuration — so what the
table below prices is exactly the defences.

Throughput, ratio against `XChaCha20Poly1305` (> 1 means this crate is faster):

| Message | opt-out enc | opt-out dec | **hardened enc** | **hardened dec** | ultra enc | ultra dec |
| --- | --- | --- | --- | --- | --- | --- |
| 64 B | 1.25x | 1.13x | **1.25x** | 0.89x | 0.81x | 0.36x |
| 256 B | 1.08x | 1.01x | **1.16x** | 0.88x | 0.76x | 0.29x |
| 1 KiB | 0.86x | 0.84x | 0.87x | 0.70x | 0.67x | 0.21x |
| 4 KiB | 1.02x | 1.02x | 1.02x | 0.91x | 0.83x | 0.15x |
| 16 KiB | 1.23x | 1.21x | **1.25x** | **1.21x** | 1.14x | 0.13x |
| 64 KiB | 1.21x | 1.23x | **1.21x** | **1.19x** | 1.19x | 0.12x |
| 1 MiB | 1.34x | 1.30x | **1.35x** | **1.30x** | 1.29x | 0.13x |

Round trip (encrypt then decrypt, in place), same ratio:

| Message | opt-out | hardened | ultra |
| --- | --- | --- | --- |
| 64 B | 1.23x | **1.00x** | 0.47x |
| 256 B | 1.02x | 0.99x | 0.43x |
| 1 KiB | 0.85x | 0.81x | 0.31x |
| 4 KiB | 1.02x | 0.97x | 0.26x |
| 16 KiB | 1.15x | **1.18x** | 0.24x |
| 64 KiB | 1.19x | **1.19x** | 0.22x |
| 1 MiB | 1.34x | **1.35x** | 0.23x |

Latency in microseconds at three sizes, the three configurations and the
reference (median of the three passes; each pass is criterion's point estimate over
100 samples):

| | opt-out | hardened | ultra | XChaCha20Poly1305 |
| --- | --- | --- | --- | --- |
| encrypt 64 B | 0.95 | 0.94 | 1.46 | 1.17 |
| encrypt 16 KiB | 7.32 | 7.25 | 8.54 | 9.07 |
| encrypt 1 MiB | 370 | 386 | 385 | 522 |
| decrypt 64 B | 1.06 | 1.32 | 3.24 | 1.17 |
| decrypt 16 KiB | 7.62 | 7.81 | 70.7 | 9.44 |
| decrypt 1 MiB | 391 | 394 | 3988 | 511 |

Read both tables as: this crate pays more *per message* (three derived keys, a
65-byte tag, and wiping all of it) and less *per byte* (BLAKE3 beats Poly1305 once
there is enough data to batch). Two costs are visible in the configuration
comparison, and both are the price of a defence rather than an accident:

* **`hardened`'s second gate is a fixed per-message cost on decrypt** — three more
  65-byte constant-time comparisons plus an independently written eight-byte fold
  (the two gates run `subtle`'s byte loop both ways round — four 65-byte comparison
  passes on the default build, against the opt-out build's single pass — plus the
  fold), the volatile re-reads
  and the fail-closed plumbing — so it shows at the small end (1.06 → 1.32 us at 64 B; the
  same campaign's decrypt medians across the rest of the range the `hardened` cost is
  quoted over are 1.247 → 1.546 us at 256 B (+24%), 1.919 → 2.352 at 1 KiB (+23%) and
  3.058 → 3.405 at 4 KiB (+11%), the percentages the README's layer rows carry) and
  its share is inside the noise floor by 1 MiB (391 → 394 us, i.e. a tie inside the
  noise floor). Encryption pays nothing for it: 0.95 → 0.94 us.
* **`ultra`'s witness is a per-byte cost on both sides**, because it is a scalar
  re-implementation: on the 2026-12-11 campaign, **2.2x the default at 64 B, 4.0x at 1 KiB,
  13.6x at 64 KiB, 19.1x at 1 MiB on decryption** and **2.2x / 4.2x / 14.0x / 18.4x on
  in-place encryption**, which no longer has a witness-free column to hide in (the section
  above has the full table). The figures this bullet carried before that campaign — 2.7x /
  4.0x / 11.0x / 12.4x on decryption, with an in-place encrypt column that was a tie — came
  from the noisier 2026-10-04 campaign and predate the ciphertext witness. If a deployment wants the fault model and not
  the cost, `hardened,dual-mac` — `ultra`'s two fault-model layers, without the witness
  and without the `locked`/`rng` layers — is the configuration to measure against; the
  table's `hardened` and `ultra` columns bracket it, since `dual-mac` costs one extra
  tag pass over the default and the witness is what `ultra` adds on top. (`ultra` minus *only* the witness is `hardened,dual-mac,locked,rng`; the
  "what the `ultra` layer costs" table below prices `ultra` — that configuration plus
  the witness — against the default.)

Latency is not throughput divided by size, because the fixed per-message cost
dominates at the small end: at 64 bytes the default build is about as fast as the
reference on encryption (0.94 against 1.17 us) and answers sooner on the round trip,
and it is the slower of the two around 1 KiB, where `Poly1305`'s four-block AVX2 path
is at its best and BLAKE3 has little to batch. **Decryption at 64–256 bytes is within
the noise floor either way** (0.89x, 0.88x), and the small-message decrypt gap is what
the `hardened` decision and the fixed `v0.3` cost add.

**What the `ultra` layer costs, relative to the default configuration** (decrypt and
encrypt are the in-place APIs) — from the
`ultra` campaign noted above, whose own noise floor is larger (median spread 12.7%), so
a ratio within ~13% of 1.00 is a tie.
This is the table the layer and fault rows cite, because a ratio against the
*reference* (above) and a ratio against the *default* are different quantities:

| Message | decrypt | encrypt | round trip (in place) | round trip (allocating) |
| --- | --- | --- | --- | --- |
| 64 B | 2.73x | 1.50x | 2.20x | 2.48x |
| 256 B | 3.24x | 1.32x | 2.44x | 2.87x |
| 1 KiB | 3.96x | 1.43x | 2.82x | 3.30x |
| 4 KiB | 6.93x | 1.28x | 4.02x | 4.96x |
| 16 KiB | 10.37x | 1.05x | 5.46x | 6.65x |
| 64 KiB | 11.02x | 1.05x | 6.06x | 6.59x |
| 1 MiB | 12.41x | 0.92x | 6.47x | 7.07x |

That table predates the ciphertext witness: its encrypt column is a tie at 64 KiB and
beyond because the witness then ran only on the allocating `encrypt`. Since the
2026-12-11 change every encrypt path cross-checks, and the encrypt column tracks the
decrypt one (see the section at the top of this file).

**How far these ratios move between builds.** Every number in this file is one host's, one
compiler's and one harness's. A third-party audit re-measured the layered configurations with
its own probe (process CPU time, five interleaved rounds, its own machine and its own harness)
and got the same *directions* at larger magnitudes: `dual-mac` against the default at 1 KiB came
out at 1.69x on in-place decryption and 1.81x allocating, where the README's layer row states
+30% at 64 B and +40% at 1 KiB on this host; `ultra`'s allocating decryption at 1 KiB at 4.62x,
where the table above says 3.96x in place; and `dual-mac`'s fixed encrypt-side cost at
+43–44% (64 B), +40–42% (1 KiB) and +3–5% (16 KiB), which is the `scrub_stack` row's
~0.5–1 µs per call seen as a percentage. The audit does not attribute the difference to either side's figures, and the
*shape* each mechanism predicts is what the layer rows actually claim — a fixed per-call cost is
largest at the small end and gone by 16 KiB, the second tag pass grows with the message, the
witness is per byte — so read the constants here as one build's and the mechanisms as the claim.
Refreshing the constants for a given deployment means re-running `tools/bench_3pass.sh` on that
host; nothing here is a portable constant.

Two structural properties bound what a caller can do with that latency, and both
follow from the construction rather than from this implementation:

* **Encryption cannot produce its first ciphertext byte until the whole message has
  been hashed.** The tag covers the plaintext, the encryption key is derived from
  the tag, and only then does the ChaCha20 pass start: two serialized passes, no
  early output, and a single message's latency does not shrink with more cores.
  It is still faster end to end — 386 us against 522 us at 1 MiB in the default
  configuration — because BLAKE3
  hashes faster than ChaCha20 streams, but a caller cannot overlap the work with
  its own processing the way a one-pass AEAD allows.
* **Decryption starts immediately but decides late.** The encryption key depends
  only on the tag, which the caller supplies, so the ChaCha20 pass runs at once;
  authentication then hashes the recovered plaintext in full. The plaintext
  therefore exists in the buffer before it is verified, which is why the API wipes
  it and never returns it on failure, and why an application must not act on it
  until `decrypt` returns.

The figures in the latency table are per *sample*, each averaging hundreds of
calls, so they do not show per-call jitter: this host's clock costs ~35 ns per
`Instant::now()`, which is exactly why each sample averages hundreds of calls -- and
a genuine tail-latency measurement still needs bare metal, where the clock and the
scheduler are far quieter than in this container.

The allocating `encrypt`/`decrypt` API costs more than the in-place one on a round
trip, and by how much depends on the allocator: **+4.0 to +6.9% at every size from 256 B
up** in the criterion harness for the
default build (read off the same campaign's `encrypt_then_decrypt` groups, in place against
`(allocating API)`; 64 B is the exception and sits *inside* this file's noise floor, where
the two measured within 5% of each other and of either sign, because the round trip there is
fixed cost rather than allocation. For `ultra` the table above gives its allocating
round trip at 6.65x the default against 5.46x in place at 16 KiB), but up to
**2.5x at 1 MiB in a standalone probe** (`examples/profile_probe.rs`: 2098 us against
843 us per message). The extra
work is real either way -- two 1 MiB allocations, the copies into them, and the
wipe of the `Plaintext` that `decrypt` returns -- and the in-place path touches
none of it. For large messages, use the in-place API.

**Every figure above for this crate is the default build's, except where a column or
table is labelled `opt-out` or `ultra`.** `ultra` is a different trade, measured in
the "what the `ultra` layer costs" table above: its independent second implementation
costs 2.7x at 64 bytes and 12.4x at 1 MiB on decryption, because it is scalar and
re-runs the tag pass per byte. Nothing above changes if you turn `ultra` on and then
off again — the default build's machine code is untouched by the feature.

**Where the remaining headroom is, and where it is not.** Measured, so that nobody
has to rediscover it. The profile behind this list predates the two-level tag: `v0.3`
adds one keyed-BLAKE3 call per direction to the 64-byte round trip the instruction
shares are of (four calls per round trip became six), and those shares have not been
re-measured — the decisions the bullets support do not turn on the exact percentage:

* The ChaCha20 *tail* and the 64-byte key-material block stay scalar, even though a
  four-lane kernel cuts their instruction count by roughly two thirds. Tried:
  callgrind put the scalar rounds at 28% of the instructions in a 64-byte round
  trip, so routing them through `blocks4` looked like free money -- and it measured
  22% *slower* at 64 bytes and 10% slower at 100, because the four-lane kernel
  writes a 256-byte keystream into a scratch that must then be zeroized (64 bytes
  for the scalar block) and transposes lanes the scalar path does not need. A small
  message is latency- and memory-bound, not issue-bound. The comment in
  `chacha20_apply` carries these numbers.
* Wiping BLAKE3's internal state costs 15% of the instructions in a 64-byte round
  trip -- it wipes the whole CV stack, most of which a one-chunk input never
  touched. It stays: it clears the keyed-BLAKE3 state this crate can name, and only
  the dependency can say which of its internal state that covers. It does **not**
  clear by-value temporaries in BLAKE3's own frames. Every build now runs the
  best-effort `scrub_stack` after the last derivation to cover that region; the
  stack-residue tool scans for `k_in`/`k_out`/`enc_seed`/`enc_key`/`enc_nonce`
  independently and reports clean on the reference host.
* Above a few megabytes, intra-message parallelism is real, but it is a policy
  decision rather than an oversight. Hashing 16 MiB with a reused four-thread pool
  measured 3.7x against one thread (8 threads: 4.8x); at 1 MiB the same measurement
  gives 1.02-1.08x, because a single core already runs at ~8.9 GiB/s there and the
  coordination costs what the parallelism buys. (This one is a hand measurement on this
  host, unlike the tables above: no committed script reproduces it, and it is recorded
  because the decision it supports is a design call.) The crate does not do it: it would
  need `std`, a thread pool, and cores the caller may already be using. BLAKE3
  ships threaded hashing (`update_rayon`) as an opt-in feature for the same reason,
  and RustCrypto's ciphers are single-threaded. Parallelise across messages
  instead, and check a workload with `examples/profile_probe.rs` before assuming
  anything here.

Two implementation choices dominate the throughput numbers, both verified to leave
the wire format byte-identical (the KATs, the differential fixture and
`test_all_accelerated_paths_agree_on_a_boundary_corpus` pin every byte, and they
run against both):

* **BLAKE3's native backends, not `pure`.** The `pure` feature selects BLAKE3's
  Rust-intrinsics backends; leaving it off lets BLAKE3 use its C/assembly SIMD
  kernels, measured about 19–21% faster at 4 KiB and 1 MiB (the native build is
  24–26% faster in the other direction). See the note in `Cargo.toml` for
  the portability story (it falls back to the Rust backends when the target has
  no compiler) and for the two cases that still pass `--features pure`.
* **One contiguous buffer for the tag, for mid-sized messages, shared by every
  revision.** BLAKE3's incremental API only takes its batched path when a call
  starts on a chunk boundary, so feeding it `head`, then `aad`, then `msg` dropped
  the whole message onto the one-block-at-a-time path — 2.1–2.3x slower at
  4–16 KiB. The shared inner tag hash (`tag_inner_hash`, used by `derive_tag`
  and by v0.5/v0.6 `compute_tag`) hashes messages from 2 KiB to 64 KiB through
  one exact-sized, wiped buffer (falling back to the three-part call if the
  allocator refuses). That removed the 4 KiB deficit entirely (it was 1.66x
  behind XChaCha20-Poly1305 there; it is now level). Above 64 KiB the copy costs
  more than the batching saves, so the three-part call stays.
