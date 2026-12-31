//! WebAssembly SIMD128 (`v128`) backend for 64-bit Wasm targets (`wasm64`).
//!
//! Rust's `core::arch::wasm32` module only exists when `target_arch = "wasm32"`,
//! and `core::arch::wasm64` is still gated behind the unstable library feature
//! `simd_wasm64` (rust-lang/rust#90599). Rather than require nightly or accept
//! scalar codegen, this module calls into `c/blake3_wasm64_simd.c`, which is
//! compiled with `-msimd128` by `build.rs` and uses WebAssembly `v128` SIMD
//! intrinsics throughout.
//!
//! Its public functions mirror `crate::wasm32_simd` so `platform.rs` can route
//! to either module through the `wasm32_simd` Cargo feature.

use crate::{BLOCK_LEN, CVWords, IncrementCounter, OUT_LEN};

pub const DEGREE: usize = 4;

mod ffi {
    use crate::{BLOCK_LEN, OUT_LEN};

    unsafe extern "C" {
        pub fn blake3_compress_in_place_wasm64_simd(
            cv: *mut u32,
            block: *const u8,
            block_len: u8,
            counter: u64,
            flags: u8,
        );

        pub fn blake3_compress_xof_wasm64_simd(
            cv: *const u32,
            block: *const u8,
            block_len: u8,
            counter: u64,
            flags: u8,
            out: *mut u8,
        );

        pub fn blake3_hash4_wasm64_simd(
            inputs: *const *const u8,
            blocks: usize,
            key: *const u32,
            counter: u64,
            increment_counter: bool,
            flags: u8,
            flags_start: u8,
            flags_end: u8,
            out: *mut u8,
        );
    }

    // Compile-time sanity: constants shared with the C file must match.
    const _: () = assert!(BLOCK_LEN == 64);
    const _: () = assert!(OUT_LEN == 32);
}

#[inline]
pub fn compress_in_place(
    cv: &mut CVWords,
    block: &[u8; BLOCK_LEN],
    block_len: u8,
    counter: u64,
    flags: u8,
) {
    // SAFETY: `cv` is a valid `[u32; 8]` buffer, `block` is a valid 64-byte
    // block, and SIMD128 support is guaranteed on this backend's target when
    // enabled by the `wasm32_simd` feature (same contract as `wasm32_simd`).
    unsafe {
        ffi::blake3_compress_in_place_wasm64_simd(
            cv.as_mut_ptr(),
            block.as_ptr(),
            block_len,
            counter,
            flags,
        );
    }
}

#[inline]
pub fn compress_xof(
    cv: &CVWords,
    block: &[u8; BLOCK_LEN],
    block_len: u8,
    counter: u64,
    flags: u8,
) -> [u8; 64] {
    let mut out = [0u8; 64];
    // SAFETY: `cv` and `block` are live for the duration of the call and `out`
    // is a distinct 64-byte writable buffer (the C function writes exactly
    // 64 bytes and does not alias its inputs with `out`).
    unsafe {
        ffi::blake3_compress_xof_wasm64_simd(
            cv.as_ptr(),
            block.as_ptr(),
            block_len,
            counter,
            flags,
            out.as_mut_ptr(),
        );
    }
    out
}

/// Hash a single byte stream of `blocks` full blocks into `out` (32 bytes).
/// Mirrors `hash1` in `src/wasm32_simd.rs`, using this backend's SIMD compressor.
fn hash_single(
    input: &[u8],
    key: &CVWords,
    counter: u64,
    flags: u8,
    flags_start: u8,
    flags_end: u8,
    out: &mut [u8],
) {
    debug_assert_eq!(input.len() % BLOCK_LEN, 0);
    let mut cv = *key;
    let mut block_flags = flags | flags_start;
    let mut slice = input;
    while slice.len() >= BLOCK_LEN {
        if slice.len() == BLOCK_LEN {
            block_flags |= flags_end;
        }
        let block: &[u8; BLOCK_LEN] = slice[..BLOCK_LEN].try_into().unwrap();
        compress_in_place(&mut cv, block, BLOCK_LEN as u8, counter, block_flags);
        block_flags = flags;
        slice = &slice[BLOCK_LEN..];
    }
    out[..OUT_LEN].copy_from_slice(&crate::platform::le_bytes_from_words_32(&cv));
}

pub unsafe fn hash_many<const N: usize>(
    inputs: &[&[u8; N]],
    key: &CVWords,
    mut counter: u64,
    increment_counter: IncrementCounter,
    flags: u8,
    flags_start: u8,
    flags_end: u8,
    out: &mut [u8],
) {
    assert!(out.len() >= inputs.len() * OUT_LEN);
    assert!(N >= BLOCK_LEN && N % BLOCK_LEN == 0);

    let mut idx = 0usize;
    // Full four-wide groups use the v128 kernel; pointer setup avoids assuming
    // any ABI layout for Rust's fat slice references.
    while idx + DEGREE <= inputs.len() {
        let ptrs: [*const u8; DEGREE] = [
            inputs[idx].as_ptr(),
            inputs[idx + 1].as_ptr(),
            inputs[idx + 2].as_ptr(),
            inputs[idx + 3].as_ptr(),
        ];
        let out_chunk = &mut out[idx * OUT_LEN..(idx + DEGREE) * OUT_LEN];
        // SAFETY: `ptrs` holds four valid pointers to `N` readable bytes each
        // (`blocks = N / BLOCK_LEN` blocks), and `out_chunk` is a 128-byte
        // writable slice disjoint from all inputs. The C kernel reads only
        // whole 16-byte lanes inside each 64-byte block.
        unsafe {
            ffi::blake3_hash4_wasm64_simd(
                ptrs.as_ptr(),
                N / BLOCK_LEN,
                key.as_ptr(),
                counter,
                increment_counter.yes(),
                flags,
                flags_start,
                flags_end,
                out_chunk.as_mut_ptr(),
            );
        }
        if increment_counter.yes() {
            counter = counter.wrapping_add(DEGREE as u64);
        }
        idx += DEGREE;
    }

    // Remaining 0..=3 streams, using the SIMD single-stream loop.
    for &input in &inputs[idx..] {
        let out_chunk = &mut out[idx * OUT_LEN..(idx + 1) * OUT_LEN];
        hash_single(
            input,
            key,
            counter,
            flags,
            flags_start,
            flags_end,
            out_chunk,
        );
        if increment_counter.yes() {
            counter = counter.wrapping_add(1);
        }
        idx += 1;
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_compress() {
        crate::test::test_compress_fn(compress_in_place, compress_xof);
    }

    #[test]
    fn test_hash_many() {
        crate::test::test_hash_many_fn(hash_many, hash_many);
    }

    #[test]
    fn wasm64_simd_is_selected_by_platform_and_matches_portable() {
        assert_eq!(crate::platform::MAX_SIMD_DEGREE, 4);
        let detected = crate::platform::Platform::detect();
        assert_eq!(detected.simd_degree(), DEGREE);
        let explicit = crate::platform::Platform::wasm64_simd().unwrap();
        assert_eq!(detected, explicit);
        assert!(crate::platform::Platform::portable().simd_degree() == 1);

        // Feed the production detect() path non-4-multiple input counts so the
        // 1..=3 tail fallback and full 4-wide SIMD groups are both exercised.
        let mut storage = [0u8; 16384 + 37];
        crate::test::paint_test_input(&mut storage);
        for len in [0usize, 1, 63, 64, 65, 1023, 1024, 1025, 4096, 16384 + 37] {
            let input = &storage[..len];
            let expected = crate::Hasher::new().update(input).finalize();
            let mut h = crate::Hasher::new();
            for chunk in input.chunks(77) {
                h.update(chunk);
            }
            assert_eq!(h.finalize(), expected);
            assert_eq!(blake3_reference(input), expected);
        }
    }

    fn blake3_reference(input: &[u8]) -> crate::Hash {
        let mut r = reference_impl::Hasher::new();
        r.update(input);
        let mut out = [0u8; 32];
        r.finalize(&mut out);
        crate::Hash(out)
    }
}
