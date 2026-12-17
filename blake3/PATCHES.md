# Vendored BLAKE3 1.8.7 — local patches

Source: the crates.io `blake3 1.8.7` package (published 2026-08-20; archive
SHA-256 `6d9e454fc11f76977dc803893aff6304ed33d6a26efae8696573bea74baa27ae`).
The security-relevant fixes released in 1.8.8 and 1.8.9 (the short-output
`xof_many` soundness fix, the constant-time-ish hex conversion, the AVX2/AVX-512
over-reads, and the `hash_many` N = 0 guard) are backported below, together with
1.8.8's `Aligned64` alignment change (#582), a performance fix (see the table). The
version string stays 1.8.7 because the wire format is unchanged.
The parent `Cargo.toml` depends on this directory **directly by path**; there is no
`[patch.crates-io]` and no crates.io `blake3` dependency to silently fall back to.

Packaging differences from the published archive:

- `Cargo.toml` and `Cargo.toml.orig` set `publish = false` and `rust-version = "1.85"`.
  Publishing this patched tree under upstream's name and version would present local
  changes as pristine `blake3 1.8.7`.
- `.cargo-ok` (a cargo-extraction marker that is not part of the `.crate`) and
  `.cargo_vcs_info.json` (which names the pristine upstream commit and would therefore
  describe this patched tree as unmodified) are removed.
- `Cargo.lock` is tracked so the fork's own test suite is reproducible; it includes the
  path dev-dependency below and is not part of the parent's build graph.
- `repository` and `documentation` name the parent repository and this patch file, not
  upstream's docs.rs page: `cargo metadata`/SBOM output otherwise attributes this patched
  tree to pristine `blake3 1.8.7`.
- `reference_impl/` and `test_vectors/` are partial copies from the upstream git repository at
  `f3149ec5bb5449af877ba20377a11008ff499fa2` (the commit named by the published
  `.crate`): `test_vectors/` carries only `test_vectors.json` and `reference_impl/` only
  its crate (no upstream `README.md`), because those are the two things the fork's suite
  consumes. They restore the published crate's missing test dev-dependency
  (`reference_impl`) and the C test vectors, so the fork's own suite can run.
- `Cargo.toml` (and `Cargo.toml.orig`) require `constant_time_eq = "0.6.2"`, where the
  checksum-matched `blake3 1.8.7` archive requires `0.4.2`. This is the dependency bump
  the parent's `deny.toml` licence note records: `constant_time_eq 0.6.x` is the release
  whose build-dependency graph is `rustversion`-only. `Hash`'s constant-time equality is
  built on this crate (`src/lib.rs`), so the version is visible to an evaluator reading
  the packaging diff and belongs in this list rather than only in the parent.
- `Cargo.lock` pins `ctutils = "0.4.4"`, not the `0.4.2` the archive's lock resolves.
  `ctutils < 0.4.4` is RUSTSEC-2026-0385 (a `crypto-failure`: `Choice` mask generation
  and `u128` comparisons branched on secrets). It reaches this graph through the
  optional `digest`/`traits-preview` feature (`digest 0.11 -> ctutils`) and through the
  fork's `hmac` dev-dependency; the parent never enables `digest`, so its own lock has
  neither `digest` nor `ctutils`, and only this lock could carry the advisory -- which is
  why `verify.sh` and `ci.yml` now audit `blake3/Cargo.lock` alongside the root and fuzz
  locks. `ctutils 0.4.4` requires Rust 1.87, so the `digest`/`traits-preview` feature
  (and this fork's own test build) has a per-feature MSRV of 1.87; the crate's overall
  `rust-version = "1.85"` is unchanged because the parent and every default-feature
  consumer never build it.
- `c/cmake/BLAKE3/{Utils,Examples,Testing}.cmake` are byte-identical to the published
  archive's copies; `ContinuousIntegration.cmake` is **not** any more: an audit found two
  defects in it. (i) `get_target_property(blake3 COMPILE_OPTIONS)` returns `<name>-NOTFOUND`
  when the property is unset, and `if(<name>)` is false for that value, so the sanitizer
  and hardening flags (`-fsanitize=address,undefined`, `-fstack-protector-strong`,
  `-D_FORTIFY_SOURCE=2`, `-fPIE`, `-fvisibility=hidden`) were silently *not* applied to
  `blake3-testing` in the default configuration — the library under test was compiled
  un-instrumented and its ctest still reported green. The flags are now applied
  unconditionally, with the inherited options propagated only when present. (ii) The
  `BLAKE3_NO_AVX2/AVX512/SSE2/SSE41` switches were computed into
  `BLAKE3_TESTING_AMD64_ASM_SOURCES` and then ignored: `target_sources` added the
  unfiltered `BLAKE3_AMD64_ASM_SOURCES` instead. The filtered list is now used. (The
  repository's own CI builds the C suite through `Makefile.testing`, so neither defect was
  exercised there; both are fixed for anyone using the CMake testing harness.) They had been deleted from this tree (the whole
  `c/cmake/` directory was absent), which made `cmake -S c -B <dir>` fail at
  `CMakeLists.txt:32` with `include could not find requested file: BLAKE3/Utils` — so the
  `ci.yml` step that *expects* CMake to refuse big-endian NEON instead got a configure
  error for an unrelated reason and the guard was never actually exercised. Restored, a
  plain configure succeeds and `-DBLAKE3_BIG_ENDIAN=ON -DBLAKE3_SIMD_TYPE=neon-intrinsics`
  fails with the intended message.

| Report ID | File(s) | Change |
| --- | --- | --- |
| Audit 2026-12 (Medium, coverage) | `src/platform.rs`, `src/test.rs`, `Cargo.toml` | Upstream's guard-page regression tests (added with the 1.8.9 assembly over-read fix) are now in this fork: `Platform::all_supported()` (`#[cfg(test)]`) plus the `guard_page` module, which puts `MAX_SIMD_DEGREE` inputs right before a `PROT_NONE`/`PAGE_NOACCESS` page and runs `hash_many` for every input count on every backend this host supports. This is the coverage the parent crate's `hash_many_tail_does_not_cross_a_guard_page` test does not reach (it pins the tail path only). `libc` and `windows-sys` were added as dev-dependencies for it; `page_size` was already there. |
| Audit 2026-12 (Low, semantics) | `src/test.rs` | The fork deliberately does not round a partial `xof_many` output down to whole blocks, so upstream's `test_xof_many_rounds_down` cannot be ported; `test_xof_many_fills_a_partial_output` pins the fork's semantics instead (1/63/64/65/127/128/129/191-byte requests are prefixes of the stream and are non-empty). |
| Audit 2026-12 (Medium, coverage) | `c/test.py` | The C suite only ever asked `blake3_xof_many` for two output blocks (every vector's XOF output is 131 bytes). Each case now also checks that 1, 63, 64, 65, 128, 129, 192, 193, 256, 512, 513 and 1024-byte requests are prefixes of a 1024-byte request, which reaches the 1-, 2-, 3-, 4-, 8- and 16-block assembly paths without needing a longer reference. |
| Audit 2026-12 (Low, consistency) | `src/platform.rs` | `Platform::avx2()` checks only `avx2_detected()`, but the single-block `compress_in_place`/`compress_xof` arms route `PlatformKind::AVX2` to the SSE4.1 kernels — so an explicit `Platform::avx2()` on a CPU without SSE4.1 would execute an unsupported instruction, contradicting the D-09 invariant. Both arms now fall back to the portable kernel when `sse41_detected()` is false, mirroring what `hash_many_tail` already did. No real CPU has AVX2 without SSE4.1; the change makes the stated guarantee true. |
| Audit 2026-12 (Low, consistency) | `c/blake3_dispatch.c` | `blake3_hash_many` required `AVX512F` *and* `AVX512VL`, while `blake3_compress_in_place`, `blake3_compress_xof` and `blake3_xof_many` tested `AVX512VL` alone — and all three kernels execute AVX512F instructions. The same `(features & (AVX512F|AVX512VL)) == (AVX512F|AVX512VL)` predicate is now used everywhere. (Not reachable on shipping CPUs, but `main.c` enumerates every submask of the detected features, so the `AVX512VL`-without-`AVX512F` mask is constructed and now takes a consistent path.) |
| Audit 2026-12 (Low, hygiene) | `src/lib.rs` | Three counter increments in the tree walk (`compress_chunks_parallel`, `compress_subtree_wide`, `update_with_join`) still used non-wrapping `+`, so V-03's "wrapping everywhere" claim was not literally true; a debug build would panic where release wrapped. All three now use `wrapping_add`. Overflow needs ~2^54 chunks, so this is a consistency fix. |
| Audit 2026-12 (Low, dead check) | `src/platform.rs` | `xof_many`'s `debug_assert_eq!(0, out.len() % BLOCK_LEN, "whole blocks only")` sat after the prefix branch, which returns for every non-multiple length, so it could never fire. Replaced with a comment recording that the invariant holds by construction. |
| Audit 2026-12 (Medium, coverage) | `c/test.py` | Every vector's extended output is 131 bytes, so the suite only ever asked `blake3_xof_many` for `outblocks == 2` — the zero-block early return, the single-block path and the partial-block prefix copy were never executed by `make test`/`test_asm` (four of the five `movzx` pairs added by D-03 and the `jb 4f` fix sit on those paths). Each case now also runs `--length` 0, 1, 63, 64, 65, 128 and 131 and checks the result against the prefix of the vector's XOF output. |
| D-01 (Medium) | `src/platform.rs` | `Platform::hash_many` sends complete SIMD groups to the widest kernel; on AVX-512 an 8..=15-input tail peels one safe 8-wide `hash8` group, and the final 1..=7 inputs use the 4-wide SSE2/SSE4.1 kernels (portable elsewhere). The AVX2/AVX-512 2/4-wide tail loads cross the end of the **last 64-byte block of any input** -- for the AVX-512 4-wide path at +16/+32/+48 (64-byte loads), and for the AVX2 2/4-wide paths only at +48 (their +0/+16/+32 loads are 32 bytes, in bounds), which is the offset that made the guard-page reproducer fault (the guard-page reproducer used `n=2` on AVX512; the 16-byte SSE and AVX-512 8-wide loads end exactly at +64). Empty input is a no-op. The first fix sent every tail to `portable::hash_many`; that was safe but made 4 KiB keyed BLAKE3 ~3.3x slower (an audit measured it), so the tail now uses the safe SIMD kernels. The AVX2 tail falls back to portable if SSE4.1 is absent, so an explicit `Platform::avx2()` cannot execute an unsupported SSE4.1 instruction. |
| C library D-01 (Medium) | `c/blake3_dispatch.c` | The C API used to pass arbitrary `num_inputs` to the AVX2/AVX-512 kernels, selecting their over-reading 2/4-wide tails. It now keeps only complete SIMD groups (16 AVX-512, 8 AVX2) on those kernels, routes 4-wide remainders to SSE, and sends 1..3 to SSE/portable. Checked against Python BLAKE3 for every CPU-feature mask, 0..2048 bytes. |
| C library D-03 (Low) | `c/blake3_sse2_x86-64_unix.S`, `c/blake3_sse41_x86-64_unix.S`, `c/blake3_avx512_x86-64_unix.S` | Zero-extend the narrow `block_len`/`flags` arguments (`movzx`) before packing or broadcasting them. Normal C/Rust callers already zero-extend; this removes the hand-written-FFI ABI hazard too. The first pass covered the single-block compress and the AVX-512 `xof_many` (`hash_many` needed nothing: its narrow arguments arrive as byte memory operands and its `r8` is the counter, so no instruction in `blake3_hash_many_avx512` changed -- an earlier wording here named a `hash_many` prologue that was never edited). What the later pass added is the 2-wide and 1-wide `xof_many` tails, which kept `edx` (a 32-bit register whose upper bits are ABI-undefined on entry) and `r8d` unzeroed: `movzx edx,dl` and `movzx r8d,r8b` there. Verified by `objdump -d`: the AVX-512 file (whose `xof_many` is the *only* `xof_many` in the fork's unix assembly) gained five `movzx edx,dl` and five `movzx r8d,r8b` sites, all inside `blake3_xof_many_avx512`. The SSE2/SSE4.1 files have no `xof_many` at all, and gained the same two instructions in the **single-block `compress_in_place` prologue** (`c/blake3_sse2_x86-64_unix.S:2033-2034`, `c/blake3_sse41_x86-64_unix.S:1796-1797` -- an earlier wording here called those an `xof_many` tail, which that function does not exist to be). Their other narrow arguments load as `movzx eax, byte ptr […]` memory operands, which already zero-extend. Re-verified with `make test` / `make test_asm`. |
| C library hygiene | `c/CMakeLists.txt`, `c/blake3_avx2.c`, `c/blake3_avx512.c` | Reject NEON on big-endian targets (`TestBigEndian`), use `list(APPEND ...)` for the C++20 flags, and type the `storeu` destinations by their real width — 32 bytes for the AVX2 `storeu`, 32 and 64 bytes for the AVX-512 `storeu_256`/`storeu_512` — where upstream declares all three as 16. The declaration is documentation only (an array parameter decays to a pointer), but a 32-byte store through a `uint8_t dest[16]` parameter misdescribes the write and misleads any reader or analyser. The same check found `blake3_xof_many`'s output declared `uint8_t out[64]` in `blake3_impl.h` and `blake3_dispatch.c` although it writes `outblocks * 64` bytes; it is now `uint8_t *out`, matching the `blake3_xof_many_avx512` prototype. |
| C library D-10 (Low) | `c/blake3_avx512_x86-64_unix.S`, `src/ffi_avx512.rs` | A zero-block `xof_many` request wrote a full 64-byte block. The dispatcher's `blake3_xof_many` returns early on `outblocks == 0` and `Platform::xof_many` returns early on an empty slice, but the crate-internal `avx512::xof_many` is `pub` and passes `out.len() / BLOCK_LEN` straight through, so a direct caller with an empty slice reached the assembly's single-block tail (`cmp r10,0x1; ja 2f` falls through for 0 as well as 1) and got 64 bytes written through the zero-length slice's pointer. The fix is upstream's own, added after the 1.8.7 release: `jb 4f` after `ja 2f` and a `4:` label immediately before that path's `ret`, so the assembly now matches upstream `master` in this function. Reproduced before the fix and pinned after it by `src/ffi_avx512.rs::test_xof_many_zero_blocks_writes_nothing`, which seeds a 64-byte canary, passes it as a zero-length output slice, and asserts the canary is untouched (pre-fix, with the two instructions removed, the canary came back as 64 bytes of keystream). |
| Upstream 1.8.9 (Medium) | `c/blake3_avx2_x86-64_unix.S`, `c/blake3_avx2_x86-64_windows_gnu.S`, `c/blake3_avx2_x86-64_windows_msvc.asm` | The 2/4-wide `hash_many` tails loaded 32-byte vectors from `[r8/r10+rdx-0x40..-0x10]`; at the last block the `-0x10` load read 16 bytes past a 64-byte input. All four loads per lane are narrowed to 16 bytes, exactly upstream 1.8.9's fix (the extra bytes were discarded, but a guard page after the input faults). The fork's Rust dispatch already avoided these tails (D-01), so this hardens the assembly itself and the C/internal callers that reach it directly. |
| Upstream 1.8.9 (Medium) | `c/blake3_avx512_x86-64_unix.S`, `c/blake3_avx512_x86-64_windows_gnu.S`, `c/blake3_avx512_x86-64_windows_msvc.asm` | The AVX-512 2/4-wide `hash_many` tails loaded 64-byte vectors at the same four offsets; the `-0x10` load read 48 bytes past a 64-byte input. Narrowed to 16-byte loads, as upstream. |
| Upstream 1.8.9 (Medium) | `src/platform.rs` | `Platform::hash_many` is a safe function and `N` is a const generic. `N = 0` with a full SIMD group of empty inputs passed the `N % 64 == 0` and `out.len()` checks, reached a kernel that reads whole blocks, and read past each empty slice. `assert_ne!(N, 0)` rejects it in every build, matching upstream 1.8.9. Regression: `tests/blake3_fork_equivalence.rs::hash_many_rejects_zero_byte_inputs`. |
| Upstream 1.8.8 (Low, timing) | `src/hex.rs`, `src/lib.rs`, `src/test.rs` | `Hash::to_hex` indexed a 16-byte table by each nibble, and `from_hex` returned at the first invalid byte; both depend on the data. The 1.8.8 `nibble_to_hex_constant_time_ish`/`hex_to_nibble_constant_time_ish` functions (adapted from WireGuard's `encoding.c`) replace them: per-nibble encoding is branch-free, and decoding scans all 64 bytes and ORs a sentinel instead of returning early. `HexErrorInner::InvalidByte` no longer carries the offending byte, so the (explicitly unstable) message is `"invalid hex character"`; the fork's test checks both a bad first and a bad last character. |
| Upstream 1.8.8 (performance) | `src/lib.rs`, `src/test.rs` | `Aligned64`: `ChunkState.buf` and `Output.block` are `#[repr(align(64))]` wrappers around `[u8; BLOCK_LEN]`, exactly upstream #582. glibc's AVX-512 `memcpy` writes a 64-byte copy with two overlapping unaligned 64-byte stores, and the immediate reload of the destination then fails store-to-load forwarding whenever the stack frame leaves it misaligned (address `& 31 != 0`), so the same binary hashes 64-byte inputs 35-45% slower in some processes than others (measured on Zen 5). `Output` and `ChunkState` carry `Zeroize` impls under the `zeroize` feature, and `Aligned64` has its own so the block wipe is unchanged. Pinned by `src/test.rs::test_state_blocks_are_64_byte_aligned` (`align_of` 64 for all three types and the field offsets). No wiring changes: the value bytes are identical, so no KAT, fixture or residue pattern moves. |
| Parent audit D-hash-wipe (Medium, residue) | `src/lib.rs`, `src/guts.rs`, `src/test.rs` | `Output::root_hash` took `&self` and left the `Output` it consumed -- the chaining value and the block it had just compressed, both key-derived under a keyed hasher -- plus the local `cv` copy in the caller's frame; `Hasher::finalize` drops the `Output` right there, so nothing else could wipe it, and the XOF path did not have the problem only because `OutputReader` owns the `Output` and zeroizes it. `root_hash` now takes `&mut self` and zeroizes the chaining value, the `Output` and the local copy under the `zeroize` feature (the two `guts.rs` receivers became `mut`). The returned `Hash` is still the caller's to wipe: it is `Copy`, and a type cannot be `Copy` and have a destructor, so `ZeroizeOnDrop` is impossible for it -- the note on `Zeroize for Hash` says so, and the parent crate wipes it at its single keyed seam. Pinned by `test_root_hash_wipes_the_output_it_consumed`. |
| Parent audit D-hash-wipe-2 and follow-up (performance) | `src/lib.rs` | `Hasher::zeroize`'s CV-stack wipe wrote the whole 1760-byte `(MAX_DEPTH + 1) * OUT_LEN` stack as one `write_volatile` of a `[u8; STACK_BYTES]`. In the parent's release build LLVM lowered that aggregate write to a libc `memset` of a 1760-byte stack temporary plus a libc `memcpy` into the CV stack (neither call volatile), which callgrind put at 82.9M of 679.5M instructions on a 10,000-iteration 64-byte encrypt/decrypt probe. It is now a shared `unsafe fn wipe_bytes_volatile(ptr, len)` (leading bytes up to 16-byte alignment singly, then 16-byte stores from a `#[repr(align(16))] AlignedZero16`, then any trailing bytes, followed by a `SeqCst` compiler fence): every store volatile, no temporary, and the same shape is used by all the `Zeroize` impls rather than only the CV stack -- `Hash`, `Aligned64`, `Output` and its `root_hash` local `cv`, `ChunkState`'s `cv`, and `Hasher`'s `key` and CV stack. The short secret fields used to call `zeroize`'s byte-at-a-time array impl (one store per byte); the 1760-byte stack is divisible by 16 so its whole range takes 16-byte stores. The same probe's libc `memset`/`memcpy` fell to 8.5M instructions, the parent's 10,000-iteration probe total fell from 690.6M to 589.5M instructions over the combined optimization pass, and interleaved timing on the same host improved the 64-byte round trips by over 20%. `test_zeroize` (CI runs `cargo test --manifest-path blake3/Cargo.toml --features zeroize`) still checks the wipe; the value bytes are unchanged. |
| Parent audit D-hash-wipe-3 (Medium, residue) | `src/lib.rs` | A second-pass audit found key-derived stack temporaries outside the explicit `Zeroize` targets. Under the existing `zeroize` feature, the local copies in `Hash::from_hex` (success and failure), `keyed_hash`/`Hasher::new_keyed` and `derive_key`/`Hasher::new_derive_key` (key/context words), `Output::chaining_value`'s local `cv`, both intermediate CV arrays in `compress_subtree_to_parent_node`, the temporary `ChunkState`/`Output` and parent CV in `hash_all_at_once`, the `ChunkState`/`Output`/CV temporaries and replaced `ChunkState` while finishing a chunk or single-chunk subtree in `Hasher::update_with_join`, the incrementally replaced `Output` and returned `right_cv` in `Hasher::final_output`, and the 64-byte `output_block` in `OutputReader::fill_one_block` are now wiped through the shared volatile helper after their last use. `parent_node_output` no longer leaves a second `Aligned64` block copy in its frame, and `hash_all_at_once` copies the parent-node block from a wiped local. `Hash::from_hex`'s error path no longer leaves partially decoded bytes behind. `Hasher::reset`'s live CV-stack prefix is not changed here because `src/test.rs::test_zeroize_wipes_the_whole_cv_stack_backing_array` pins `reset`'s clear-without-wipe behavior as the setup for the full-backing wipe test; normal callers zeroize the hasher explicitly. No wire bytes or public signatures change. |
| Upstream #605 (Low, correctness) | `src/lib.rs`, `src/hazmat.rs`, `src/test.rs` | `Zeroize for Hasher` wiped `key`, the chunk-state flags, and the CV stack; a later `update`, `reset`, `finalize`, or `finalize_xof` then hashed with an all-zero key and zeroed flags, returning a digest matching neither `hash` nor `keyed_hash` and reporting no error. A private `zeroized` flag (set after the wipe, and not itself zeroized) makes every state-consuming entry point panic with "…was zeroized and cannot be reused": on `Hasher`, `update`/`update_rayon` through `update_with_join`, `update_reader`/`update_mmap`/`update_mmap_rayon`, `reset`, `finalize`, `finalize_xof`, and the hazmat `set_input_offset`/`finalize_non_root`; on `OutputReader`, `fill` (and therefore `Read::read`) and `set_position` (and therefore `Seek::seek`). Zeroizing twice remains valid. The parent's own use (zeroize after the final read/finalize, then drop) is unaffected; the point is that reuse can no longer return silently wrong output. Upstream issue still open; this is a local hardening of the contract it discusses, pinned by four `#[should_panic]` tests in `src/test.rs`. |
| Upstream #583 (Low, UB) | `c/blake3_sse2.c`, `c/blake3_sse41.c`, `c/blake3_avx2.c`, `c/blake3_avx512.c` | The per-lane `_mm_prefetch` in `hash_many` formed `&inputs[i][block_offset + 256]`, a pointer up to 256 bytes past the end of the last block. Forming that pointer is undefined behaviour in C even though the prefetch never faults on an unmapped address, and compilers are free to assume it does not happen. The six sites now compute `(uintptr_t)inputs[i] + block_offset + 256` and cast back, the same integer arithmetic the Rust backends already use (`wrapping_add`); the prefetched address is unchanged. Upstream issue still open at this writing; the Rust equivalent was its #507. `-fsanitize=undefined` does not diagnose this case (it is not pointer overflow, and the pointee type is `uint8_t`, so there is no array bound to check), so the change is verified by inspection and by the unchanged kernel outputs in `make -f Makefile.testing test`. |
| Upstream #578 (Medium, ABI) | `build.rs`, `src/ffi_avx512.rs`, `src/platform.rs` | `is_windows_target` accepted only `target_os = "windows"`, so `x86_64-pc-cygwin` -- whose `target_os` is `cygwin`, which sets `cfg(unix)`, and which uses the Microsoft x64 calling convention -- assembled the SysV `*_unix.S` kernels and segfaulted on the first hash. It now accepts `cygwin` and selects `*_windows_gnu.S` (`use_msvc_asm` remains false). `is_windows_msvc`/`is_windows_gnu` now read `CARGO_CFG_TARGET_OS`/`CARGO_CFG_TARGET_ENV` instead of indexing the triple, which also removes the `target_components()[3]` panic on the three-component Cygwin triple. The Windows assembly has no `xof_many` kernel, and `cfg(unix)` is true on Cygwin, so the AVX-512 `xof_many` FFI (function, declaration, and its two tests) and the `Platform::xof_many` match arm are now `cfg(all(unix, not(target_os = "cygwin")))`; Cygwin falls back to the `compress_xof` loop, which matches `c/blake3_dispatch.c`'s existing `!defined(__CYGWIN__)` guard and avoids an undefined symbol. Not covered by the Linux CI runner; verified by inspection against the Cygwin target spec and the Windows assembly's export list. |
| D-02 (Low) | `src/platform.rs` | Multi-block `xof_many` uses the documented `compress_xof` loop instead of the unix AVX-512 assembly. The original reason -- that that assembly does not zero-extend `block_len`/`flags` -- no longer holds: the D-03 work zero-extended exactly those sites. The Rust loop is kept deliberately (it is correct either way, it avoids a second code path, and the C library's `blake3_xof_many` still uses that assembly, where its `movzx` fix is what makes it safe). Single-block output is unchanged. |
| Parent audit D1 (Medium) | `src/platform.rs` | A non-multiple-of-64 `xof_many` output (1..=63 bytes) is computed with `compress_xof` and copied as a prefix. The single-block AVX-512 path wrote a full 64-byte block in release (up to 63 bytes past the caller's slice), where the `debug_assert` was compiled out. The same prefix calculation also fixes the under-write the audit found for 65..=127-byte outputs (134 of 137 non-multiples). |
| D-04 (Low) | `src/lib.rs` | `Hasher::reset` clears `initial_chunk_counter` (set by the hazmat `set_input_offset`). Reproduced as a `finalize` assertion failure before the fix. |
| D-05 (Low) | `src/hazmat.rs` | `left_subtree_len` uses `div_ceil(2)`, so `u64::MAX + 1` no longer wraps. Reproduced as `1` instead of `1 << 63`. |
| D-06 (Low) | `src/lib.rs` | `OutputReader::position` uses saturating arithmetic at the end of the addressable stream. |
| V-03 (Low, debug) | `src/portable.rs`, `src/rust_sse2.rs`, `src/rust_sse41.rs`, `src/rust_avx2.rs`, `src/wasm32_simd.rs`, `src/platform.rs`, `src/lib.rs` | `hash_many`/`xof_many` and `OutputReader::fill`/`fill_one_block` use wrapping counter increments. `counter += 1` panicked in debug at `u64::MAX` while the assembly kernels wrapped silently. |
| D-09 (Medium, safety) | `src/platform.rs` | `Platform` is now an opaque struct over a private implementation enum. Upstream exposes the enum variants publicly, so safe code could pass `Platform::AVX512` to a safe method on a CPU without AVX-512 and execute an unsupported instruction. The checked constructors (`detect`, `portable`, `sse2`, `sse41`, `avx2`, `avx512`, `neon`, `wasm32_simd`) are unchanged in name, and the parent's use of `detect()` is unaffected. The enum-to-struct change is a deliberate API break for the doc-hidden benchmark interface; code that matched on `Platform::AVX512` must use the checked constructors instead. |
| Safe-API length checks | `src/platform.rs`, `src/lib.rs` | `Platform::hash_many` now asserts that `N` is a whole number of 64-byte blocks and that `out.len() >= inputs.len() * 32`. Both were `debug_assert!`/documentation-only, so a safe caller with a short `out` could trigger an out-of-bounds write in release. The deprecated `guts::ChunkState::update` rejects input longer than its remaining 1024-byte chunk. |
| Parent audit D2-01 (Low) | `src/lib.rs`, `src/test.rs` | `Output::root_hash` keeps using output-block counter **0** rather than `self.counter`. A local audit change once "unified" it with `root_output_block` (which passes `self.counter`); that is wrong for a root, and it silently changed the value returned by the deprecated `guts::ChunkState::new(k).finalize(true)` for every k != 0. Both the upstream Rust `reference_impl::Output::root_output_bytes` and the C library's `output_root_bytes` drive the root compression from an output-block counter that starts at `seek / 64` and ignore the chunk counter, so for a root the chunk counter must be 0 -- upstream said so with `debug_assert_eq!(self.counter, 0)`. `test_root_hash_ignores_the_chunk_counter` pins `ChunkState::new(k).finalize(true) == hash(input)` for k in {0,1,2,7,2^32,u64::MAX}, against the KAT-verified `hash()`; the negative control (restoring `self.counter`) fails it. `root_output_block`/`OutputReader` are unaffected: every root they see has counter 0, and the reader's counter is the output-block counter, which is 0 for the first block. |
| Small-stack DoS | `src/io.rs` | `copy_wide`'s stack buffer is 16 KiB instead of 64 KiB, so a safe `update_reader` call cannot require 64 KiB of thread stack. |
| Test build hygiene | `c/Makefile.testing` | The `test` and `test_asm` targets built through `all`/`asm` with the sanitizer flags only appended in a prerequisite; a plain `make` earlier in the same tree left un-sanitized objects that the timestamp check considered current, so `test.py` ran against a binary without ASan/UBSan. Both targets now invoke a recursive `$(MAKE) -f Makefile.testing -B` with the sanitizer `CFLAGS` (forced rebuild), set `UBSAN_OPTIONS`/`ASAN_OPTIONS` to halt on the first report, and are `.PHONY` so `clean`/`test` are always run. `test.py` is invoked with `python3` rather than the executable bit. CI (`ci.yml`'s `blake3-c` job) runs both. |

Regression tests live in the parent, `tests/blake3_fork_equivalence.rs`: `hash_many`
against portable on every backend the host can execute (portable, SSE2, SSE4.1, AVX2,
and `detect()`'s widest) for 0..=40 **distinct** inputs at both 64 B and 1 KiB, both
counter modes; Linux `PROT_NONE` and Windows `PAGE_NOACCESS` guard-page tests that put each input at a page boundary
for the tail, the 8-wide AVX-512 peel and full-group sizes (`hash_many::<0>` is rejected
by `hash_many_rejects_zero_byte_inputs`); `hash_many` at counter
`u64::MAX` with distinct lanes; `xof_many` for 1..=4 blocks against independently
computed `compress_xof` blocks; short `xof_many` outputs canaried for 1..=63 and
compared with the same independent reference for 0..=130; `reset` after a hazmat
offset; and `left_subtree_len(u64::MAX)`. The fixed and unfixed `hash_many`/`xof_many`
outputs are byte-identical for valid inputs.

The fork's own upstream suite can also be run now:

```sh
cargo test --manifest-path blake3/Cargo.toml
```

It includes the per-backend `hash_many`/`xof_many`/compression tests and the upstream
reference implementation comparison. It does **not** read `test_vectors/`: those are the
C library's vectors, consumed by `c/test.py`, which CI runs separately through
`make -f Makefile.testing test` and `test_asm` (`ci.yml`'s `blake3-c` job). An earlier
revision of this paragraph attributed them to the Rust suite. The parent's equivalence
tests remain the primary guard for the tail fix because they run on the parent's actual
feature set.

Throughput after the D-01 routing is back within the registry build at
1 KiB/16 KiB/64 KiB/1 MiB; the 4 KiB cell is about 10-20% behind the registry depending
on host load (the audit measured 17-20% at load about 10, inside its noise floor; see
`performance.md`), and the restored AVX-512 8-wide tail keeps 8..=15-chunk batches on
`hash8`.

**Distribution policy.** The parent is source-only (`publish = false`) and depends on
this directory directly by path. A git checkout carries the fork. Do not replace the
path dependency with a registry version; that would remove every fix listed above.
The upstream-sync workflow's comparison branch contains `blake3/upstream-sync/`; the
parent's `build.rs` refuses that directory, so the candidate cannot be built or mistaken
for a merge candidate. `cargo package` is likewise refused by `build.rs` because Cargo
would rewrite this path dependency to unpatched crates.io BLAKE3. `cargo package
--no-verify` writes an archive without running that guard; no such archive is ever
published or attached, and it is untrusted if produced locally.

**The reviewed public C API paths have no known memory-safety or ABI defect in this
tree.** The C dispatch splits groups, the unix compress/xof assembly zero-extends its
narrow arguments, and the C library's own tests run in CI (`make test` and
`make test_asm`). Scope of those C tests, stated rather than implied: they run the
intrinsics and assembly kernels against the reference per input length under
ASan/UBSan, which catches an out-of-bounds *store* or an ASan-poisoned access, but
the C harness (`c/main.c`) allocates its input and output buffers inside one large
`malloc` with no redzone (`c/main.c:116`, `c/main.c:151`) and calls
only a couple of `xof_many` tails, so it does **not** exercise the D-01 over-read
boundary (the 2/4-wide tail loads that cross the last 64-byte block). That boundary
is covered by the parent's Rust tests in `tests/blake3_fork_equivalence.rs`, whose
`PROT_NONE`/`PAGE_NOACCESS` guard-page cases place each input at a page boundary; a
C-side guard-page target would make the C harness prove it too. The backend symbols
(`blake3_hash_many_avx512`, etc.) are internal;
a caller invoking them directly bypasses the safe dispatch and its grouping contract. D-08
(riscv64-musl getrandom) is outside this fork's use. The Rust build still uses only
the assembly kernels through the patched Rust dispatcher; the C library is now a
patched copy too, not merely an unreachable upstream copy.
