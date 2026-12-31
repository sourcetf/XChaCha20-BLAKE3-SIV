/*
 * WebAssembly SIMD128 (v128) implementation for 64-bit Wasm targets (wasm64).
 *
 * Why this file is C rather than a Rust `core::arch` module:
 * Rust's `core::arch::wasm32` module is cfg-gated to `target_arch = "wasm32"`,
 * and `core::arch::wasm64` is still gated behind the unstable feature
 * `simd_wasm64` (rust-lang/rust#90599). Plain `[u32; 4]` arithmetic on stable
 * Rust scalarises into scalar `extract_lane` sequences (verified by
 * disassembly). Compiling this translation unit with `-msimd128` produces real
 * v128 SIMD128 instructions on stable Rust (MSRV 1.85+) for `wasm64` targets.
 *
 * The algorithm below mirrors `src/wasm32_simd.rs` (itself derived from
 * `src/rust_sse2.rs`) step for step. Macros use the exact same lane arguments
 * as `src/wasm32_simd.rs`:
 *   - `SHUFFLE_EPI32(a, I3, I2, I1, I0)` matches
 *     `shuffle_epi32::<I3, I2, I1, I0>(a)` in `wasm32_simd.rs`, which expands to
 *     `i32x4_shuffle::<I0, I1, I2, I3>(a, a)`.
 *   - `SHUFFLE_PS2(a, b, z, y, x, w)` matches `shuffle!(a, b, z, y, x, w)`.
 *
 * Exported entry points (declared in `src/wasm64_simd.rs` and called only when
 * the `wasm32_simd` Cargo feature selected this backend on a wasm64 target):
 *   - blake3_compress_in_place_wasm64_simd
 *   - blake3_compress_xof_wasm64_simd
 *   - blake3_hash4_wasm64_simd
 *
 * Memory safety: every load in `hash4` is a 16-byte unaligned load at offsets
 * +0, +16, +32 and +48 inside each 64-byte block (`block * 64` plus `0..16`, `16..32`,
 * `32..48`, `48..64` from `inputs[k]`), all within the block. Nothing reads
 * past the end of any input block, and `out` writes exactly 128 bytes for four
 * outputs.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <wasm_simd128.h>

#define B3_BLOCK_LEN 64
#define B3_DEGREE 4

static const uint32_t B3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

static const uint8_t B3_MSG_SCHEDULE[7][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
    {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
    {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
    {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
    {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13},
};

static inline __attribute__((always_inline)) v128_t loadu(const uint8_t *src) {
  return wasm_v128_load(src);
}

static inline __attribute__((always_inline)) void storeu(v128_t src, uint8_t *dest) {
  wasm_v128_store(dest, src);
}

static inline __attribute__((always_inline)) v128_t addv(v128_t a, v128_t b) {
  return wasm_i32x4_add(a, b);
}

static inline __attribute__((always_inline)) v128_t xorv(v128_t a, v128_t b) {
  return wasm_v128_xor(a, b);
}

static inline __attribute__((always_inline)) v128_t set1(uint32_t x) {
  return wasm_i32x4_splat((int32_t)x);
}

static inline __attribute__((always_inline)) v128_t set4(uint32_t a, uint32_t b,
                                                        uint32_t c, uint32_t d) {
  return wasm_i32x4_make((int32_t)a, (int32_t)b, (int32_t)c, (int32_t)d);
}

static inline __attribute__((always_inline)) v128_t rot16(v128_t a) {
  return wasm_i8x16_shuffle(a, a, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
}

static inline __attribute__((always_inline)) v128_t rot12(v128_t a) {
  return wasm_v128_or(wasm_u32x4_shr(a, 12), wasm_i32x4_shl(a, 20));
}

static inline __attribute__((always_inline)) v128_t rot8(v128_t a) {
  return wasm_i8x16_shuffle(a, a, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
}

static inline __attribute__((always_inline)) v128_t rot7(v128_t a) {
  return wasm_v128_or(wasm_u32x4_shr(a, 7), wasm_i32x4_shl(a, 25));
}

static inline __attribute__((always_inline)) void g1(v128_t *row0, v128_t *row1,
                                                     v128_t *row2, v128_t *row3,
                                                     v128_t m) {
  *row0 = addv(addv(*row0, m), *row1);
  *row3 = rot16(xorv(*row3, *row0));
  *row2 = addv(*row2, *row3);
  *row1 = rot12(xorv(*row1, *row2));
}

static inline __attribute__((always_inline)) void g2(v128_t *row0, v128_t *row1,
                                                     v128_t *row2, v128_t *row3,
                                                     v128_t m) {
  *row0 = addv(addv(*row0, m), *row1);
  *row3 = rot8(xorv(*row3, *row0));
  *row2 = addv(*row2, *row3);
  *row1 = rot7(xorv(*row1, *row2));
}

/* Matches shuffle_epi32::<I3, I2, I1, I0>(a) -> i32x4_shuffle(a, a, I0, I1, I2, I3). */
#define SHUFFLE_EPI32(a, I3, I2, I1, I0) \
  (wasm_i32x4_shuffle((a), (a), (I0), (I1), (I2), (I3)))

/* Matches shuffle!(a, b, z, y, x, w) -> i32x4_shuffle(a, b, w, x, y+4, z+4). */
#define SHUFFLE_PS2(a, b, z, y, x, w) \
  (wasm_i32x4_shuffle((a), (b), (w), (x), (y) + 4, (z) + 4))

static inline __attribute__((always_inline)) v128_t unpacklo_epi64(v128_t a, v128_t b) {
  return wasm_i64x2_shuffle(a, b, 0, 2);
}

static inline __attribute__((always_inline)) v128_t unpackhi_epi64(v128_t a, v128_t b) {
  return wasm_i64x2_shuffle(a, b, 1, 3);
}

static inline __attribute__((always_inline)) v128_t unpacklo_epi32(v128_t a, v128_t b) {
  return wasm_i32x4_shuffle(a, b, 0, 4, 1, 5);
}

static inline __attribute__((always_inline)) v128_t unpackhi_epi32(v128_t a, v128_t b) {
  return wasm_i32x4_shuffle(a, b, 2, 6, 3, 7);
}

static inline __attribute__((always_inline)) v128_t blend_epi16(v128_t a, v128_t b, int imm8) {
  const v128_t bits = wasm_i16x8_make(0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80);
  v128_t mask = wasm_i16x8_splat((int16_t)imm8);
  mask = wasm_v128_and(mask, bits);
  mask = wasm_i16x8_eq(mask, bits);
  return wasm_v128_bitselect(b, a, mask);
}

static inline __attribute__((always_inline)) void diagonalize(v128_t *row0, v128_t *row2, v128_t *row3) {
  *row0 = SHUFFLE_EPI32(*row0, 2, 1, 0, 3);
  *row3 = SHUFFLE_EPI32(*row3, 1, 0, 3, 2);
  *row2 = SHUFFLE_EPI32(*row2, 0, 3, 2, 1);
}

static inline __attribute__((always_inline)) void undiagonalize(v128_t *row0, v128_t *row2, v128_t *row3) {
  *row0 = SHUFFLE_EPI32(*row0, 0, 3, 2, 1);
  *row3 = SHUFFLE_EPI32(*row3, 1, 0, 3, 2);
  *row2 = SHUFFLE_EPI32(*row2, 2, 1, 0, 3);
}

static void compress_pre(v128_t out_rows[4], const uint32_t cv[8],
                         const uint8_t block[64], uint8_t block_len,
                         uint64_t counter, uint8_t flags) {
  v128_t row0 = loadu((const uint8_t *)(cv + 0));
  v128_t row1 = loadu((const uint8_t *)(cv + 4));
  v128_t row2 = set4(B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3]);
  v128_t row3 = set4((uint32_t)(counter & 0xFFFFFFFFu), (uint32_t)(counter >> 32),
                     (uint32_t)block_len, (uint32_t)flags);

  v128_t m0 = loadu(block + 0 * 4 * B3_DEGREE);
  v128_t m1 = loadu(block + 1 * 4 * B3_DEGREE);
  v128_t m2 = loadu(block + 2 * 4 * B3_DEGREE);
  v128_t m3 = loadu(block + 3 * 4 * B3_DEGREE);

  v128_t t0, t1, t2, t3, tt;

  /* Round 1 */
  t0 = SHUFFLE_PS2(m0, m1, 2, 0, 2, 0);
  g1(&row0, &row1, &row2, &row3, t0);
  t1 = SHUFFLE_PS2(m0, m1, 3, 1, 3, 1);
  g2(&row0, &row1, &row2, &row3, t1);
  diagonalize(&row0, &row2, &row3);
  t2 = SHUFFLE_PS2(m2, m3, 2, 0, 2, 0);
  t2 = SHUFFLE_EPI32(t2, 2, 1, 0, 3);
  g1(&row0, &row1, &row2, &row3, t2);
  t3 = SHUFFLE_PS2(m2, m3, 3, 1, 3, 1);
  t3 = SHUFFLE_EPI32(t3, 2, 1, 0, 3);
  g2(&row0, &row1, &row2, &row3, t3);
  undiagonalize(&row0, &row2, &row3);
  m0 = t0; m1 = t1; m2 = t2; m3 = t3;

  /* Rounds 2..7 */
  for (int r = 1; r < 7; r++) {
    (void)r;
    t0 = SHUFFLE_PS2(m0, m1, 3, 1, 1, 2);
    t0 = SHUFFLE_EPI32(t0, 0, 3, 2, 1);
    g1(&row0, &row1, &row2, &row3, t0);
    t1 = SHUFFLE_PS2(m2, m3, 3, 3, 2, 2);
    tt = SHUFFLE_EPI32(m0, 0, 0, 3, 3);
    t1 = blend_epi16(tt, t1, 0xCC);
    g2(&row0, &row1, &row2, &row3, t1);
    diagonalize(&row0, &row2, &row3);
    t2 = unpacklo_epi64(m3, m1);
    tt = blend_epi16(t2, m2, 0xC0);
    t2 = SHUFFLE_EPI32(tt, 1, 3, 2, 0);
    g1(&row0, &row1, &row2, &row3, t2);
    t3 = unpackhi_epi32(m1, m3);
    tt = unpacklo_epi32(m2, t3);
    t3 = SHUFFLE_EPI32(tt, 0, 1, 3, 2);
    g2(&row0, &row1, &row2, &row3, t3);
    undiagonalize(&row0, &row2, &row3);
    m0 = t0; m1 = t1; m2 = t2; m3 = t3;
  }

  out_rows[0] = row0;
  out_rows[1] = row1;
  out_rows[2] = row2;
  out_rows[3] = row3;
}

void blake3_compress_in_place_wasm64_simd(uint32_t cv[8],
                                         const uint8_t block[64],
                                         uint8_t block_len,
                                         uint64_t counter,
                                         uint8_t flags) {
  v128_t rows[4];
  compress_pre(rows, cv, block, block_len, counter, flags);
  storeu(xorv(rows[0], rows[2]), (uint8_t *)(cv + 0));
  storeu(xorv(rows[1], rows[3]), (uint8_t *)(cv + 4));
}

void blake3_compress_xof_wasm64_simd(const uint32_t cv[8],
                                    const uint8_t block[64],
                                    uint8_t block_len,
                                    uint64_t counter,
                                    uint8_t flags,
                                    uint8_t out[64]) {
  v128_t rows[4];
  compress_pre(rows, cv, block, block_len, counter, flags);
  storeu(xorv(rows[0], rows[2]), out + 0);
  storeu(xorv(rows[1], rows[3]), out + 16);
  storeu(xorv(rows[2], loadu((const uint8_t *)(cv + 0))), out + 32);
  storeu(xorv(rows[3], loadu((const uint8_t *)(cv + 4))), out + 48);
}

static inline __attribute__((always_inline)) void transpose_vecs(v128_t vecs[4]) {
  v128_t ab_01 = unpacklo_epi32(vecs[0], vecs[1]);
  v128_t ab_23 = unpackhi_epi32(vecs[0], vecs[1]);
  v128_t cd_01 = unpacklo_epi32(vecs[2], vecs[3]);
  v128_t cd_23 = unpackhi_epi32(vecs[2], vecs[3]);

  v128_t abcd_0 = unpacklo_epi64(ab_01, cd_01);
  v128_t abcd_1 = unpackhi_epi64(ab_01, cd_01);
  v128_t abcd_2 = unpacklo_epi64(ab_23, cd_23);
  v128_t abcd_3 = unpackhi_epi64(ab_23, cd_23);

  vecs[0] = abcd_0;
  vecs[1] = abcd_1;
  vecs[2] = abcd_2;
  vecs[3] = abcd_3;
}

static void transpose_msg_vecs(v128_t out[16], const uint8_t *const inputs[4], size_t block_offset) {
  v128_t vecs[16] = {
      loadu(inputs[0] + block_offset + 0 * 16),
      loadu(inputs[1] + block_offset + 0 * 16),
      loadu(inputs[2] + block_offset + 0 * 16),
      loadu(inputs[3] + block_offset + 0 * 16),
      loadu(inputs[0] + block_offset + 1 * 16),
      loadu(inputs[1] + block_offset + 1 * 16),
      loadu(inputs[2] + block_offset + 1 * 16),
      loadu(inputs[3] + block_offset + 1 * 16),
      loadu(inputs[0] + block_offset + 2 * 16),
      loadu(inputs[1] + block_offset + 2 * 16),
      loadu(inputs[2] + block_offset + 2 * 16),
      loadu(inputs[3] + block_offset + 2 * 16),
      loadu(inputs[0] + block_offset + 3 * 16),
      loadu(inputs[1] + block_offset + 3 * 16),
      loadu(inputs[2] + block_offset + 3 * 16),
      loadu(inputs[3] + block_offset + 3 * 16),
  };
  transpose_vecs(&vecs[0]);
  transpose_vecs(&vecs[4]);
  transpose_vecs(&vecs[8]);
  transpose_vecs(&vecs[12]);
  for (int i = 0; i < 16; i++) {
    out[i] = vecs[i];
  }
}

static void round_4way(v128_t v[16], const v128_t m[16], int r) {
  const uint8_t *s = B3_MSG_SCHEDULE[r];
  v[0] = addv(v[0], m[s[0]]);
  v[1] = addv(v[1], m[s[2]]);
  v[2] = addv(v[2], m[s[4]]);
  v[3] = addv(v[3], m[s[6]]);
  v[0] = addv(v[0], v[4]);
  v[1] = addv(v[1], v[5]);
  v[2] = addv(v[2], v[6]);
  v[3] = addv(v[3], v[7]);
  v[12] = rot16(xorv(v[12], v[0]));
  v[13] = rot16(xorv(v[13], v[1]));
  v[14] = rot16(xorv(v[14], v[2]));
  v[15] = rot16(xorv(v[15], v[3]));
  v[8] = addv(v[8], v[12]);
  v[9] = addv(v[9], v[13]);
  v[10] = addv(v[10], v[14]);
  v[11] = addv(v[11], v[15]);
  v[4] = rot12(xorv(v[4], v[8]));
  v[5] = rot12(xorv(v[5], v[9]));
  v[6] = rot12(xorv(v[6], v[10]));
  v[7] = rot12(xorv(v[7], v[11]));

  v[0] = addv(v[0], m[s[1]]);
  v[1] = addv(v[1], m[s[3]]);
  v[2] = addv(v[2], m[s[5]]);
  v[3] = addv(v[3], m[s[7]]);
  v[0] = addv(v[0], v[4]);
  v[1] = addv(v[1], v[5]);
  v[2] = addv(v[2], v[6]);
  v[3] = addv(v[3], v[7]);
  v[12] = rot8(xorv(v[12], v[0]));
  v[13] = rot8(xorv(v[13], v[1]));
  v[14] = rot8(xorv(v[14], v[2]));
  v[15] = rot8(xorv(v[15], v[3]));
  v[8] = addv(v[8], v[12]);
  v[9] = addv(v[9], v[13]);
  v[10] = addv(v[10], v[14]);
  v[11] = addv(v[11], v[15]);
  v[4] = rot7(xorv(v[4], v[8]));
  v[5] = rot7(xorv(v[5], v[9]));
  v[6] = rot7(xorv(v[6], v[10]));
  v[7] = rot7(xorv(v[7], v[11]));

  v[0] = addv(v[0], m[s[8]]);
  v[1] = addv(v[1], m[s[10]]);
  v[2] = addv(v[2], m[s[12]]);
  v[3] = addv(v[3], m[s[14]]);
  v[0] = addv(v[0], v[5]);
  v[1] = addv(v[1], v[6]);
  v[2] = addv(v[2], v[7]);
  v[3] = addv(v[3], v[4]);
  v[15] = rot16(xorv(v[15], v[0]));
  v[12] = rot16(xorv(v[12], v[1]));
  v[13] = rot16(xorv(v[13], v[2]));
  v[14] = rot16(xorv(v[14], v[3]));
  v[10] = addv(v[10], v[15]);
  v[11] = addv(v[11], v[12]);
  v[8] = addv(v[8], v[13]);
  v[9] = addv(v[9], v[14]);
  v[5] = rot12(xorv(v[5], v[10]));
  v[6] = rot12(xorv(v[6], v[11]));
  v[7] = rot12(xorv(v[7], v[8]));
  v[4] = rot12(xorv(v[4], v[9]));

  v[0] = addv(v[0], m[s[9]]);
  v[1] = addv(v[1], m[s[11]]);
  v[2] = addv(v[2], m[s[13]]);
  v[3] = addv(v[3], m[s[15]]);
  v[0] = addv(v[0], v[5]);
  v[1] = addv(v[1], v[6]);
  v[2] = addv(v[2], v[7]);
  v[3] = addv(v[3], v[4]);
  v[15] = rot8(xorv(v[15], v[0]));
  v[12] = rot8(xorv(v[12], v[1]));
  v[13] = rot8(xorv(v[13], v[2]));
  v[14] = rot8(xorv(v[14], v[3]));
  v[10] = addv(v[10], v[15]);
  v[11] = addv(v[11], v[12]);
  v[8] = addv(v[8], v[13]);
  v[9] = addv(v[9], v[14]);
  v[5] = rot7(xorv(v[5], v[10]));
  v[6] = rot7(xorv(v[6], v[11]));
  v[7] = rot7(xorv(v[7], v[8]));
  v[4] = rot7(xorv(v[4], v[9]));
}

static void hash4(const uint8_t *const inputs[4], size_t blocks,
                  const uint32_t key[8], uint64_t counter,
                  bool increment_counter, uint8_t flags,
                  uint8_t flags_start, uint8_t flags_end, uint8_t out[128]) {
  v128_t h_vecs[8] = {
      set1(key[0]), set1(key[1]), set1(key[2]), set1(key[3]),
      set1(key[4]), set1(key[5]), set1(key[6]), set1(key[7]),
  };

  /* Wrapping per-lane u64 counter initialisation, identical to load_counters
     in src/wasm32_simd.rs (counter.wrapping_add(0..3)). */
  uint32_t cl[4], ch[4];
  for (uint32_t lane = 0; lane < 4; lane++) {
    uint64_t c = increment_counter ? (counter + (uint64_t)lane) : counter;
    cl[lane] = (uint32_t)(c & 0xFFFFFFFFu);
    ch[lane] = (uint32_t)(c >> 32);
  }
  v128_t counter_low_vec = set4(cl[0], cl[1], cl[2], cl[3]);
  v128_t counter_high_vec = set4(ch[0], ch[1], ch[2], ch[3]);

  uint8_t block_flags = (uint8_t)(flags | flags_start);

  for (size_t block = 0; block < blocks; block++) {
    if (block + 1 == blocks) {
      block_flags = (uint8_t)(block_flags | flags_end);
    }
    v128_t msg_vecs[16];
    transpose_msg_vecs(msg_vecs, inputs, block * (size_t)B3_BLOCK_LEN);

    v128_t v[16] = {
        h_vecs[0], h_vecs[1], h_vecs[2], h_vecs[3],
        h_vecs[4], h_vecs[5], h_vecs[6], h_vecs[7],
        set1(B3_IV[0]), set1(B3_IV[1]), set1(B3_IV[2]), set1(B3_IV[3]),
        counter_low_vec, counter_high_vec,
        set1((uint32_t)B3_BLOCK_LEN), set1((uint32_t)block_flags),
    };
    for (int r = 0; r < 7; r++) {
      round_4way(v, msg_vecs, r);
    }
    for (int i = 0; i < 8; i++) {
      h_vecs[i] = xorv(v[i], v[i + 8]);
    }
    block_flags = flags;
  }

  v128_t first[4] = {h_vecs[0], h_vecs[1], h_vecs[2], h_vecs[3]};
  v128_t second[4] = {h_vecs[4], h_vecs[5], h_vecs[6], h_vecs[7]};
  transpose_vecs(first);
  transpose_vecs(second);

  storeu(first[0], out + 0 * 16);
  storeu(second[0], out + 1 * 16);
  storeu(first[1], out + 2 * 16);
  storeu(second[1], out + 3 * 16);
  storeu(first[2], out + 4 * 16);
  storeu(second[2], out + 5 * 16);
  storeu(first[3], out + 6 * 16);
  storeu(second[3], out + 7 * 16);
}

void blake3_hash4_wasm64_simd(const uint8_t *const inputs[4],
                              size_t blocks,
                              const uint32_t key[8],
                              uint64_t counter,
                              bool increment_counter,
                              uint8_t flags,
                              uint8_t flags_start,
                              uint8_t flags_end,
                              uint8_t out[128]) {
  hash4(inputs, blocks, key, counter, increment_counter, flags, flags_start, flags_end, out);
}
