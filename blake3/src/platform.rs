use crate::{BLOCK_LEN, CVWords, IncrementCounter, OUT_LEN, portable};

cfg_if::cfg_if! {
    if #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] {
        cfg_if::cfg_if! {
            if #[cfg(blake3_avx512_ffi)] {
                pub const MAX_SIMD_DEGREE: usize = 16;
            } else {
                pub const MAX_SIMD_DEGREE: usize = 8;
            }
        }
    } else if #[cfg(blake3_neon)] {
        pub const MAX_SIMD_DEGREE: usize = 4;
    } else if #[cfg(any(blake3_wasm32_simd, blake3_wasm64_simd))] {
        pub const MAX_SIMD_DEGREE: usize = 4;
    } else {
        pub const MAX_SIMD_DEGREE: usize = 1;
    }
}

// There are some places where we want a static size that's equal to the
// MAX_SIMD_DEGREE, but also at least 2. Constant contexts aren't currently
// allowed to use cmp::max, so we have to hardcode this additional constant
// value. Get rid of this once cmp::max is a const fn.
cfg_if::cfg_if! {
    if #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] {
        cfg_if::cfg_if! {
            if #[cfg(blake3_avx512_ffi)] {
                pub const MAX_SIMD_DEGREE_OR_2: usize = 16;
            } else {
                pub const MAX_SIMD_DEGREE_OR_2: usize = 8;
            }
        }
    } else if #[cfg(blake3_neon)] {
        pub const MAX_SIMD_DEGREE_OR_2: usize = 4;
    } else if #[cfg(any(blake3_wasm32_simd, blake3_wasm64_simd))] {
        pub const MAX_SIMD_DEGREE_OR_2: usize = 4;
    } else {
        pub const MAX_SIMD_DEGREE_OR_2: usize = 2;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform(PlatformKind);

/// The implementation chosen by [`Platform::detect`] or one of its checked
/// constructors. Private on purpose: a caller cannot name an ISA its CPU does not
/// implement and hand it to a safe hashing method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlatformKind {
    Portable,
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    SSE2,
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    SSE41,
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    AVX2,
    #[cfg(blake3_avx512_ffi)]
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    AVX512,
    #[cfg(blake3_neon)]
    NEON,
    #[cfg(blake3_wasm32_simd)]
    #[allow(non_camel_case_types)]
    WASM32_SIMD,
    #[cfg(blake3_wasm64_simd)]
    #[allow(non_camel_case_types)]
    WASM64_SIMD,
}

impl Platform {
    #[allow(unreachable_code)]
    pub fn detect() -> Self {
        #[cfg(miri)]
        {
            return Platform(PlatformKind::Portable);
        }

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            #[cfg(blake3_avx512_ffi)]
            {
                if avx512_detected() {
                    return Platform(PlatformKind::AVX512);
                }
            }
            if avx2_detected() {
                return Platform(PlatformKind::AVX2);
            }
            if sse41_detected() {
                return Platform(PlatformKind::SSE41);
            }
            if sse2_detected() {
                return Platform(PlatformKind::SSE2);
            }
        }
        // We don't use dynamic feature detection for NEON. If the "neon"
        // feature is on, NEON is assumed to be supported.
        #[cfg(blake3_neon)]
        {
            return Platform(PlatformKind::NEON);
        }
        #[cfg(blake3_wasm32_simd)]
        {
            return Platform(PlatformKind::WASM32_SIMD);
        }
        #[cfg(blake3_wasm64_simd)]
        {
            // Like `wasm32_simd` above, SIMD128 support is assumed when the
            // feature is enabled (Wasm has no runtime feature-query instruction).
            return Platform(PlatformKind::WASM64_SIMD);
        }
        Platform(PlatformKind::Portable)
    }

    pub fn simd_degree(&self) -> usize {
        let degree = match self.0 {
            PlatformKind::Portable => 1,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE2 => 4,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE41 => 4,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX2 => 8,
            #[cfg(blake3_avx512_ffi)]
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX512 => 16,
            #[cfg(blake3_neon)]
            PlatformKind::NEON => 4,
            #[cfg(blake3_wasm32_simd)]
            PlatformKind::WASM32_SIMD => 4,
            #[cfg(blake3_wasm64_simd)]
            PlatformKind::WASM64_SIMD => 4,
        };
        debug_assert!(degree <= MAX_SIMD_DEGREE);
        degree
    }

    pub fn compress_in_place(
        &self,
        cv: &mut CVWords,
        block: &[u8; BLOCK_LEN],
        block_len: u8,
        counter: u64,
        flags: u8,
    ) {
        match self.0 {
            PlatformKind::Portable => {
                portable::compress_in_place(cv, block, block_len, counter, flags)
            }
            // Safe because detect() checked for platform support.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE2 => unsafe {
                crate::sse2::compress_in_place(cv, block, block_len, counter, flags)
            },
            // Safe because detect() checked for platform support.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE41 => unsafe {
                crate::sse41::compress_in_place(cv, block, block_len, counter, flags)
            },
            // `Platform::avx2()` checks only AVX2, and this single-block path uses
            // the SSE4.1 kernel, so an explicit `Platform::avx2()` on a CPU without
            // SSE4.1 would execute an unsupported instruction. The fallback keeps the
            // safe API's invariant; on every real AVX2 CPU the SSE4.1 path is taken.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX2 => {
                if sse41_detected() {
                    unsafe { crate::sse41::compress_in_place(cv, block, block_len, counter, flags) }
                } else {
                    portable::compress_in_place(cv, block, block_len, counter, flags)
                }
            }
            // Safe because detect() checked for platform support.
            #[cfg(blake3_avx512_ffi)]
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX512 => unsafe {
                crate::avx512::compress_in_place(cv, block, block_len, counter, flags)
            },
            // No NEON compress_in_place() implementation yet.
            #[cfg(blake3_neon)]
            PlatformKind::NEON => portable::compress_in_place(cv, block, block_len, counter, flags),
            #[cfg(blake3_wasm32_simd)]
            PlatformKind::WASM32_SIMD => {
                crate::wasm32_simd::compress_in_place(cv, block, block_len, counter, flags)
            }
            #[cfg(blake3_wasm64_simd)]
            PlatformKind::WASM64_SIMD => {
                crate::wasm64_simd::compress_in_place(cv, block, block_len, counter, flags)
            }
        }
    }

    pub fn compress_xof(
        &self,
        cv: &CVWords,
        block: &[u8; BLOCK_LEN],
        block_len: u8,
        counter: u64,
        flags: u8,
    ) -> [u8; 64] {
        match self.0 {
            PlatformKind::Portable => portable::compress_xof(cv, block, block_len, counter, flags),
            // Safe because detect() checked for platform support.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE2 => unsafe {
                crate::sse2::compress_xof(cv, block, block_len, counter, flags)
            },
            // Safe because detect() checked for platform support.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE41 => unsafe {
                crate::sse41::compress_xof(cv, block, block_len, counter, flags)
            },
            // See `compress_in_place`: `Platform::avx2()` does not imply SSE4.1.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX2 => {
                if sse41_detected() {
                    unsafe { crate::sse41::compress_xof(cv, block, block_len, counter, flags) }
                } else {
                    portable::compress_xof(cv, block, block_len, counter, flags)
                }
            }
            // Safe because detect() checked for platform support.
            #[cfg(blake3_avx512_ffi)]
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX512 => unsafe {
                crate::avx512::compress_xof(cv, block, block_len, counter, flags)
            },
            // No NEON compress_xof() implementation yet.
            #[cfg(blake3_neon)]
            PlatformKind::NEON => portable::compress_xof(cv, block, block_len, counter, flags),
            #[cfg(blake3_wasm32_simd)]
            PlatformKind::WASM32_SIMD => {
                crate::wasm32_simd::compress_xof(cv, block, block_len, counter, flags)
            }
            #[cfg(blake3_wasm64_simd)]
            PlatformKind::WASM64_SIMD => {
                crate::wasm64_simd::compress_xof(cv, block, block_len, counter, flags)
            }
        }
    }

    // IMPLEMENTATION NOTE
    // ===================
    // hash_many() applies two optimizations. The critically important
    // optimization is the high-performance parallel SIMD hashing mode,
    // described in detail in the spec. This more than doubles throughput per
    // thread. Another optimization is keeping the state vectors transposed
    // from block to block within a chunk. When state vectors are transposed
    // after every block, there's a small but measurable performance loss.
    // Compressing chunks with a dedicated loop avoids this.

    pub fn hash_many<const N: usize>(
        &self,
        inputs: &[&[u8; N]],
        key: &CVWords,
        counter: u64,
        increment_counter: IncrementCounter,
        flags: u8,
        flags_start: u8,
        flags_end: u8,
        out: &mut [u8],
    ) {
        // `N` is the number of bytes per input, and every kernel below reads and
        // compresses whole 64-byte blocks. A non-multiple silently leaves a tail
        // unhashed (or, in the assembly, reads past it), so reject it in every build.
        assert_eq!(
            N % BLOCK_LEN,
            0,
            "hash_many inputs must be whole 64-byte blocks"
        );
        // Some assembly kernels over-read in the N = 0 case (upstream 1.8.9 adds
        // this same check), and `hash_many` is a safe function. N is a const
        // generic, so this assertion compiles out for normal callers.
        assert_ne!(N, 0, "hash_many inputs must be at least one block");
        // The assembly kernels write `inputs.len() * OUT_LEN` bytes unconditionally.
        // This used to be a `debug_assert`, so a safe caller passing a short `out`
        // triggered an out-of-bounds write in release. Keep a real check on this safe
        // API; the tree code always passes at least this much.
        let out_needed = inputs
            .len()
            .checked_mul(OUT_LEN)
            .expect("hash_many input count overflows usize");
        assert!(
            out.len() >= out_needed,
            "hash_many output buffer is too short for the inputs"
        );
        // The C/assembly kernels process a full SIMD group and then a 4/2/1-wide
        // tail. Their 2/4-wide loads read from `inputs[0]` at +16/+32/+48 bytes,
        // which is past the end of a 64-byte block at a page boundary. This was
        // reproduced with a guard page: two inputs, `Platform::detect()` = AVX512,
        // STATUS_ACCESS_VIOLATION in the 2-wide tail.
        //
        // The over-read is not limited to 64-byte parent blocks: a 1 KiB chunk whose
        // last block ends at a page boundary faults on the same +16/+32/+48 loads. An
        // unconditional fallback to portable was safe but made every 4 KiB message's
        // chunk hashing scalar (the audit measured 3.3x slower keyed BLAKE3 at 4 KiB).
        // The tail is therefore routed by width: 8..=15 inputs use the safe 8-wide
        // AVX-512 kernel on that platform, and the final 1..=7 use SSE2/SSE4.1, whose
        // 16-byte loads end at +64.
        let degree = self.simd_degree();
        let full = (inputs.len() / degree) * degree;
        if full > 0 {
            self.hash_many_simd(
                &inputs[..full],
                key,
                counter,
                increment_counter,
                flags,
                flags_start,
                flags_end,
                &mut out[..full * OUT_LEN],
            );
        }
        if full < inputs.len() {
            let tail_counter = match increment_counter {
                IncrementCounter::Yes => counter.wrapping_add(full as u64),
                IncrementCounter::No => counter,
            };
            self.hash_many_tail(
                &inputs[full..],
                key,
                tail_counter,
                increment_counter,
                flags,
                flags_start,
                flags_end,
                &mut out[full * OUT_LEN..],
            );
        }
    }

    /// Hash fewer than one full SIMD group without the AVX2/AVX-512 over-read.
    ///
    /// The over-read is not specific to 64-byte inputs: the 32/64-byte loads of the
    /// AVX2/AVX-512 2/4-wide tails can cross the end of the **last block of any input**,
    /// and a 1 KiB chunk at a page boundary faults just as a 64-byte parent block did in
    /// the audit's reproducer. The 16-byte loads of the SSE2/SSE4.1 kernels stay inside
    /// the block (`+48..+64`), so the final 1..=7 x86 inputs use those 4-wide kernels.
    /// An AVX-512 tail of 8..=15 first peels off one safe 8-wide group (`hash8` loads
    /// also end at +64); complete groups still use the widest kernel. Non-x86 tails stay
    /// portable.
    fn hash_many_tail<const N: usize>(
        &self,
        inputs: &[&[u8; N]],
        key: &CVWords,
        counter: u64,
        increment_counter: IncrementCounter,
        flags: u8,
        flags_start: u8,
        flags_end: u8,
        out: &mut [u8],
    ) {
        debug_assert!(!inputs.is_empty());
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            // AVX-512's 8-wide kernel is safe at both input widths: its loads are
            // 16-byte vectors at +0/+16/+32/+48 of each 64-byte block, ending exactly
            // at the block's last byte. The original D-01 over-read was in the 2/4-wide
            // tails, not in `hash8`. Route 8..=15 inputs through it before falling back
            // to SSE for the last 1..=7, which restores the 8..15-chunk batch
            // throughput without reintroducing the guard-page fault.
            #[cfg(blake3_avx512_ffi)]
            if matches!(self.0, PlatformKind::AVX512) && inputs.len() >= 8 {
                self.hash_many_simd(
                    &inputs[..8],
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    &mut out[..8 * OUT_LEN],
                );
                if inputs.len() == 8 {
                    return;
                }
                let rest_counter = match increment_counter {
                    IncrementCounter::Yes => counter.wrapping_add(8),
                    IncrementCounter::No => counter,
                };
                return self.hash_many_tail(
                    &inputs[8..],
                    key,
                    rest_counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    &mut out[8 * OUT_LEN..],
                );
            }
            match self.0 {
                PlatformKind::SSE41 => unsafe {
                    crate::sse41::hash_many(
                        inputs,
                        key,
                        counter,
                        increment_counter,
                        flags,
                        flags_start,
                        flags_end,
                        out,
                    )
                },
                // AVX2 CPUs in practice all have SSE4.1, but the explicit `PlatformKind::AVX2`
                // constructor does not require it. Falling back to the portable kernel
                // when SSE4.1 is absent keeps the safe API from executing an unsupported
                // instruction; on every AVX2 CPU the SSE4.1 path is still taken.
                PlatformKind::AVX2 => {
                    if sse41_detected() {
                        unsafe {
                            crate::sse41::hash_many(
                                inputs,
                                key,
                                counter,
                                increment_counter,
                                flags,
                                flags_start,
                                flags_end,
                                out,
                            )
                        }
                    } else {
                        portable::hash_many(
                            inputs,
                            key,
                            counter,
                            increment_counter,
                            flags,
                            flags_start,
                            flags_end,
                            out,
                        )
                    }
                }
                // The variant is absent when BLAKE3's Rust-only backends are selected
                // (`pure`); AVX2 still exists there, and the SSE4.1 path is the safe
                // 4-wide tail for it.
                #[cfg(blake3_avx512_ffi)]
                PlatformKind::AVX512 => {
                    if sse41_detected() {
                        unsafe {
                            crate::sse41::hash_many(
                                inputs,
                                key,
                                counter,
                                increment_counter,
                                flags,
                                flags_start,
                                flags_end,
                                out,
                            )
                        }
                    } else {
                        portable::hash_many(
                            inputs,
                            key,
                            counter,
                            increment_counter,
                            flags,
                            flags_start,
                            flags_end,
                            out,
                        )
                    }
                }
                PlatformKind::SSE2 => unsafe {
                    crate::sse2::hash_many(
                        inputs,
                        key,
                        counter,
                        increment_counter,
                        flags,
                        flags_start,
                        flags_end,
                        out,
                    )
                },
                _ => portable::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                ),
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        portable::hash_many(
            inputs,
            key,
            counter,
            increment_counter,
            flags,
            flags_start,
            flags_end,
            out,
        );
    }

    fn hash_many_simd<const N: usize>(
        &self,
        inputs: &[&[u8; N]],
        key: &CVWords,
        counter: u64,
        increment_counter: IncrementCounter,
        flags: u8,
        flags_start: u8,
        flags_end: u8,
        out: &mut [u8],
    ) {
        match self.0 {
            PlatformKind::Portable => portable::hash_many(
                inputs,
                key,
                counter,
                increment_counter,
                flags,
                flags_start,
                flags_end,
                out,
            ),
            // Safe because detect() checked for platform support.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE2 => unsafe {
                crate::sse2::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                )
            },
            // Safe because detect() checked for platform support.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::SSE41 => unsafe {
                crate::sse41::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                )
            },
            // Safe because detect() checked for platform support.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX2 => unsafe {
                crate::avx2::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                )
            },
            // Safe because detect() checked for platform support.
            #[cfg(blake3_avx512_ffi)]
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX512 => unsafe {
                crate::avx512::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                )
            },
            // Assumed to be safe if the "neon" feature is on.
            #[cfg(blake3_neon)]
            PlatformKind::NEON => unsafe {
                crate::neon::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                )
            },
            // Assumed to be safe if the "wasm32_simd" feature is on.
            #[cfg(blake3_wasm32_simd)]
            PlatformKind::WASM32_SIMD => unsafe {
                crate::wasm32_simd::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                )
            },
            // Assumed to be safe if the "wasm32_simd" feature is on (wasm64 backend).
            #[cfg(blake3_wasm64_simd)]
            PlatformKind::WASM64_SIMD => unsafe {
                crate::wasm64_simd::hash_many(
                    inputs,
                    key,
                    counter,
                    increment_counter,
                    flags,
                    flags_start,
                    flags_end,
                    out,
                )
            },
        }
    }

    pub fn xof_many(
        &self,
        cv: &CVWords,
        block: &[u8; BLOCK_LEN],
        block_len: u8,
        mut counter: u64,
        flags: u8,
        out: &mut [u8],
    ) {
        // The safe API accepts any output length, but the SIMD/assembly paths below
        // write whole 64-byte blocks. A partial final block is computed with
        // `compress_xof` and copied as a prefix; the assembly must never see it. (The
        // single-block AVX-512 path writes a full block even when `out` is shorter:
        // the audit measured up to 63 bytes past a 1..=63-byte slice in release, where
        // the old `debug_assert` below was compiled out.)
        if out.len() % BLOCK_LEN != 0 {
            let mut block_index = 0u64;
            let mut written = 0usize;
            while written < out.len() {
                let produced = self.compress_xof(
                    cv,
                    block,
                    block_len,
                    counter.wrapping_add(block_index),
                    flags,
                );
                let take = core::cmp::min(BLOCK_LEN, out.len() - written);
                out[written..written + take].copy_from_slice(&produced[..take]);
                written += take;
                block_index += 1;
            }
            return;
        }
        // Reaching here means `out.len() % BLOCK_LEN == 0` (the prefix branch above
        // returns for every other length), so the whole-block invariant holds by
        // construction; an assert here could never fire.
        if out.is_empty() {
            // The current assembly implementation always outputs at least 1 block.
            return;
        }
        // The unix AVX-512 `xof_many` multi-block path used to leave `block_len`/`flags`
        // un-zero-extended, so dirty high bits in those ABI arguments produced wrong output
        // blocks; the fork's D-03 work added the `movzx` at exactly those sites
        // (`c/blake3_avx512_x86-64_unix.S:2696`, `:3631`, `:4517`), so that reason no longer
        // holds -- this comment kept it after the fix, and PATCHES.md's D-02 row already says
        // so. The Rust construction is kept deliberately: it is correct either way, it avoids
        // a second code path, and the C library's `blake3_xof_many` still uses that assembly,
        // where the `movzx` is what makes it safe. Only the single-block case calls the
        // assembly here.
        if out.len() > BLOCK_LEN {
            let mut counter = counter;
            for out_block in out.chunks_exact_mut(BLOCK_LEN) {
                let out_array: &mut [u8; BLOCK_LEN] = out_block.try_into().unwrap();
                *out_array = self.compress_xof(cv, block, block_len, counter, flags);
                counter = counter.wrapping_add(1);
            }
            return;
        }
        match self.0 {
            // Safe because detect() checked for platform support.
            #[cfg(blake3_avx512_ffi)]
            #[cfg(all(unix, not(target_os = "cygwin")))]
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            PlatformKind::AVX512 => unsafe {
                crate::avx512::xof_many(cv, block, block_len, counter, flags, out)
            },
            _ => {
                // For platforms without an optimized xof_many, fall back to a loop over
                // compress_xof. This is still faster than portable code.
                for out_block in out.chunks_exact_mut(BLOCK_LEN) {
                    // TODO: Use array_chunks_mut here once that's stable.
                    let out_array: &mut [u8; BLOCK_LEN] = out_block.try_into().unwrap();
                    *out_array = self.compress_xof(cv, block, block_len, counter, flags);
                    counter = counter.wrapping_add(1);
                }
            }
        }
    }

    // Explicit platform constructors, for benchmarks.

    pub fn portable() -> Self {
        Self(PlatformKind::Portable)
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub fn sse2() -> Option<Self> {
        if sse2_detected() {
            Some(Self(PlatformKind::SSE2))
        } else {
            None
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub fn sse41() -> Option<Self> {
        if sse41_detected() {
            Some(Self(PlatformKind::SSE41))
        } else {
            None
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub fn avx2() -> Option<Self> {
        if avx2_detected() {
            Some(Self(PlatformKind::AVX2))
        } else {
            None
        }
    }

    #[cfg(blake3_avx512_ffi)]
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub fn avx512() -> Option<Self> {
        if avx512_detected() {
            Some(Self(PlatformKind::AVX512))
        } else {
            None
        }
    }

    #[cfg(blake3_neon)]
    pub fn neon() -> Option<Self> {
        // Assumed to be safe if the "neon" feature is on.
        Some(Self(PlatformKind::NEON))
    }

    #[cfg(blake3_wasm32_simd)]
    pub fn wasm32_simd() -> Option<Self> {
        // Assumed to be safe if the "wasm32_simd" feature is on.
        Some(Self(PlatformKind::WASM32_SIMD))
    }

    #[cfg(blake3_wasm64_simd)]
    pub fn wasm64_simd() -> Option<Self> {
        // Assumed to be safe if the "wasm32_simd" feature is on for wasm64.
        Some(Self(PlatformKind::WASM64_SIMD))
    }

    /// Every backend this host can actually execute, for the guard-page tests.
    #[cfg(test)]
    #[allow(unreachable_code)]
    pub fn all_supported() -> impl Iterator<Item = Self> {
        let mut all = arrayvec::ArrayVec::<_, 5>::new();
        all.push(Platform::portable());
        #[cfg(miri)]
        {
            return all.into_iter();
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if sse2_detected() {
                all.push(Platform::sse2().unwrap());
            }
            if sse41_detected() {
                all.push(Platform::sse41().unwrap());
            }
            if avx2_detected() {
                all.push(Platform::avx2().unwrap());
            }
            #[cfg(blake3_avx512_ffi)]
            {
                if avx512_detected() {
                    all.push(Platform::avx512().unwrap());
                }
            }
        }
        #[cfg(blake3_neon)]
        {
            all.push(Platform::neon().unwrap());
        }
        #[cfg(blake3_wasm32_simd)]
        {
            all.push(Platform::wasm32_simd().unwrap());
        }
        #[cfg(blake3_wasm64_simd)]
        {
            all.push(Platform::wasm64_simd().unwrap());
        }
        all.into_iter()
    }
}

// Note that AVX-512 is divided into multiple featuresets, and we use two of
// them, F and VL.
#[cfg(blake3_avx512_ffi)]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
#[allow(deprecated)] // TODO: revert this after https://github.com/RustCrypto/utils/pull/1515 is released
pub fn avx512_detected() -> bool {
    if cfg!(miri) {
        return false;
    }

    // A testing-only short-circuit.
    if cfg!(feature = "no_avx512") {
        return false;
    }

    cpufeatures::new!(has_avx512, "avx512f", "avx512vl");
    has_avx512::get()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
#[allow(deprecated)] // TODO: revert this after https://github.com/RustCrypto/utils/pull/1515 is released
pub fn avx2_detected() -> bool {
    if cfg!(miri) {
        return false;
    }

    // A testing-only short-circuit.
    if cfg!(feature = "no_avx2") {
        return false;
    }

    cpufeatures::new!(has_avx2, "avx2");
    has_avx2::get()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
#[allow(deprecated)] // TODO: revert this after https://github.com/RustCrypto/utils/pull/1515 is released
pub fn sse41_detected() -> bool {
    if cfg!(miri) {
        return false;
    }

    // A testing-only short-circuit.
    if cfg!(feature = "no_sse41") {
        return false;
    }

    cpufeatures::new!(has_sse41, "sse4.1");
    has_sse41::get()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
#[allow(deprecated)] // TODO: revert this after https://github.com/RustCrypto/utils/pull/1515 is released
pub fn sse2_detected() -> bool {
    if cfg!(miri) {
        return false;
    }

    // A testing-only short-circuit.
    if cfg!(feature = "no_sse2") {
        return false;
    }

    cpufeatures::new!(has_sse2, "sse2");
    has_sse2::get()
}

#[inline(always)]
pub fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0; 8];
    out[0] = u32::from_le_bytes(bytes[0 * 4..][..4].try_into().unwrap());
    out[1] = u32::from_le_bytes(bytes[1 * 4..][..4].try_into().unwrap());
    out[2] = u32::from_le_bytes(bytes[2 * 4..][..4].try_into().unwrap());
    out[3] = u32::from_le_bytes(bytes[3 * 4..][..4].try_into().unwrap());
    out[4] = u32::from_le_bytes(bytes[4 * 4..][..4].try_into().unwrap());
    out[5] = u32::from_le_bytes(bytes[5 * 4..][..4].try_into().unwrap());
    out[6] = u32::from_le_bytes(bytes[6 * 4..][..4].try_into().unwrap());
    out[7] = u32::from_le_bytes(bytes[7 * 4..][..4].try_into().unwrap());
    out
}

#[inline(always)]
pub fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut out = [0; 16];
    out[0] = u32::from_le_bytes(bytes[0 * 4..][..4].try_into().unwrap());
    out[1] = u32::from_le_bytes(bytes[1 * 4..][..4].try_into().unwrap());
    out[2] = u32::from_le_bytes(bytes[2 * 4..][..4].try_into().unwrap());
    out[3] = u32::from_le_bytes(bytes[3 * 4..][..4].try_into().unwrap());
    out[4] = u32::from_le_bytes(bytes[4 * 4..][..4].try_into().unwrap());
    out[5] = u32::from_le_bytes(bytes[5 * 4..][..4].try_into().unwrap());
    out[6] = u32::from_le_bytes(bytes[6 * 4..][..4].try_into().unwrap());
    out[7] = u32::from_le_bytes(bytes[7 * 4..][..4].try_into().unwrap());
    out[8] = u32::from_le_bytes(bytes[8 * 4..][..4].try_into().unwrap());
    out[9] = u32::from_le_bytes(bytes[9 * 4..][..4].try_into().unwrap());
    out[10] = u32::from_le_bytes(bytes[10 * 4..][..4].try_into().unwrap());
    out[11] = u32::from_le_bytes(bytes[11 * 4..][..4].try_into().unwrap());
    out[12] = u32::from_le_bytes(bytes[12 * 4..][..4].try_into().unwrap());
    out[13] = u32::from_le_bytes(bytes[13 * 4..][..4].try_into().unwrap());
    out[14] = u32::from_le_bytes(bytes[14 * 4..][..4].try_into().unwrap());
    out[15] = u32::from_le_bytes(bytes[15 * 4..][..4].try_into().unwrap());
    out
}

#[inline(always)]
pub fn le_bytes_from_words_32(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0; 32];
    *<&mut [u8; 4]>::try_from(&mut out[0 * 4..][..4]).unwrap() = words[0].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[1 * 4..][..4]).unwrap() = words[1].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[2 * 4..][..4]).unwrap() = words[2].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[3 * 4..][..4]).unwrap() = words[3].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[4 * 4..][..4]).unwrap() = words[4].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[5 * 4..][..4]).unwrap() = words[5].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[6 * 4..][..4]).unwrap() = words[6].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[7 * 4..][..4]).unwrap() = words[7].to_le_bytes();
    out
}

#[inline(always)]
pub fn le_bytes_from_words_64(words: &[u32; 16]) -> [u8; 64] {
    let mut out = [0; 64];
    *<&mut [u8; 4]>::try_from(&mut out[0 * 4..][..4]).unwrap() = words[0].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[1 * 4..][..4]).unwrap() = words[1].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[2 * 4..][..4]).unwrap() = words[2].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[3 * 4..][..4]).unwrap() = words[3].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[4 * 4..][..4]).unwrap() = words[4].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[5 * 4..][..4]).unwrap() = words[5].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[6 * 4..][..4]).unwrap() = words[6].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[7 * 4..][..4]).unwrap() = words[7].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[8 * 4..][..4]).unwrap() = words[8].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[9 * 4..][..4]).unwrap() = words[9].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[10 * 4..][..4]).unwrap() = words[10].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[11 * 4..][..4]).unwrap() = words[11].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[12 * 4..][..4]).unwrap() = words[12].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[13 * 4..][..4]).unwrap() = words[13].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[14 * 4..][..4]).unwrap() = words[14].to_le_bytes();
    *<&mut [u8; 4]>::try_from(&mut out[15 * 4..][..4]).unwrap() = words[15].to_le_bytes();
    out
}
