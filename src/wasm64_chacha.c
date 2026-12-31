/* ChaCha20 (RFC 8439) SIMD128 kernels for wasm64 targets.
 *
 * Compiled only by the parent crate's build.rs when `target_arch = "wasm64"`,
 * the `pure` feature is off, and a C compiler accepting `-msimd128` is available.
 * On `wasm64` Rust's `core::arch::wasm64` module is still unstable
 * (`simd_wasm64`), so these kernels use clang's `<wasm_simd128.h>`.
 *
 * Both functions are constant-time with respect to key, nonce and plaintext:
 * fixed ten double rounds, no secret-dependent branches or indices, and they
 * wipe their stack state before returning.
 */
#include <wasm_simd128.h>
#include <stddef.h>
#include <stdint.h>

#define XSIV_ROT16(x) wasm_v128_or(wasm_i32x4_shl((x), 16), wasm_u32x4_shr((x), 16))
#define XSIV_ROT12(x) wasm_v128_or(wasm_i32x4_shl((x), 12), wasm_u32x4_shr((x), 20))
#define XSIV_ROT8(x)  wasm_v128_or(wasm_i32x4_shl((x), 8),  wasm_u32x4_shr((x), 24))
#define XSIV_ROT7(x)  wasm_v128_or(wasm_i32x4_shl((x), 7),  wasm_u32x4_shr((x), 25))

static inline void xsiv_wipe_vec(v128_t *v, int n) {
    v128_t z = wasm_i32x4_splat(0);
    for (int i = 0; i < n; i++) {
        /* volatile store so the optimizer cannot elide the wipe */
        volatile v128_t *p = (volatile v128_t *)&v[i];
        *p = z;
    }
    __asm__ volatile("" ::: "memory");
}

/* WebAssembly SIMD128 has no rotate instruction: rotl(n) is shl(n) | shr_u(32-n). */
#define XSIV_QR(a, b, c, d)           \
    do {                              \
        (a) = wasm_i32x4_add((a), (b));   \
        (d) = wasm_v128_xor((d), (a));    \
        (d) = XSIV_ROT16(d);          \
        (c) = wasm_i32x4_add((c), (d));   \
        (b) = wasm_v128_xor((b), (c));    \
        (b) = XSIV_ROT12(b);          \
        (a) = wasm_i32x4_add((a), (b));   \
        (d) = wasm_v128_xor((d), (a));    \
        (d) = XSIV_ROT8(d);           \
        (c) = wasm_i32x4_add((c), (d));   \
        (b) = wasm_v128_xor((b), (c));    \
        (b) = XSIV_ROT7(b);           \
    } while (0)

/* Two independent 64-byte blocks advanced together (row-major, 8 vector
 * locals): low register pressure keeps all eight in SIMD registers in both
 * Wasmtime and V8, avoiding stack spills of a 16-vector state. */
void xsiv_chacha20_xor_blocks2_wasm64(
    const uint8_t *key,
    uint32_t counter,
    const uint8_t *nonce,
    const uint8_t *input,
    uint8_t *output,
    size_t len
) {
    const v128_t s0 = wasm_i32x4_make(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574);
    const v128_t s1 = wasm_v128_load(key);
    const v128_t s2 = wasm_v128_load(key + 16);
    const uint32_t n0 = (uint32_t)nonce[0] | ((uint32_t)nonce[1] << 8) | ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
    const uint32_t n1 = (uint32_t)nonce[4] | ((uint32_t)nonce[5] << 8) | ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
    const uint32_t n2 = (uint32_t)nonce[8] | ((uint32_t)nonce[9] << 8) | ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);

    uint32_t ctr = counter;
    size_t off = 0;
    while (off + 128 <= len) {
        const v128_t na = wasm_i32x4_make((int32_t)ctr, (int32_t)n0, (int32_t)n1, (int32_t)n2);
        const v128_t nb = wasm_i32x4_make((int32_t)(ctr + 1u), (int32_t)n0, (int32_t)n1, (int32_t)n2);
        v128_t a0 = s0, b0 = s1, c0 = s2, d0 = na;
        v128_t a1 = s0, b1 = s1, c1 = s2, d1 = nb;
        for (int r = 0; r < 10; r++) {
            XSIV_QR(a0, b0, c0, d0);
            XSIV_QR(a1, b1, c1, d1);
            v128_t b0s = wasm_i32x4_shuffle(b0, b0, 1, 2, 3, 0);
            v128_t c0s = wasm_i32x4_shuffle(c0, c0, 2, 3, 0, 1);
            v128_t d0s = wasm_i32x4_shuffle(d0, d0, 3, 0, 1, 2);
            v128_t b1s = wasm_i32x4_shuffle(b1, b1, 1, 2, 3, 0);
            v128_t c1s = wasm_i32x4_shuffle(c1, c1, 2, 3, 0, 1);
            v128_t d1s = wasm_i32x4_shuffle(d1, d1, 3, 0, 1, 2);
            XSIV_QR(a0, b0s, c0s, d0s);
            XSIV_QR(a1, b1s, c1s, d1s);
            b0 = wasm_i32x4_shuffle(b0s, b0s, 3, 0, 1, 2);
            c0 = wasm_i32x4_shuffle(c0s, c0s, 2, 3, 0, 1);
            d0 = wasm_i32x4_shuffle(d0s, d0s, 1, 2, 3, 0);
            b1 = wasm_i32x4_shuffle(b1s, b1s, 3, 0, 1, 2);
            c1 = wasm_i32x4_shuffle(c1s, c1s, 2, 3, 0, 1);
            d1 = wasm_i32x4_shuffle(d1s, d1s, 1, 2, 3, 0);
        }
        v128_t ks[8] = {
            wasm_i32x4_add(a0, s0), wasm_i32x4_add(b0, s1), wasm_i32x4_add(c0, s2), wasm_i32x4_add(d0, na),
            wasm_i32x4_add(a1, s0), wasm_i32x4_add(b1, s1), wasm_i32x4_add(c1, s2), wasm_i32x4_add(d1, nb),
        };
        for (int j = 0; j < 8; j++) {
            if (input != NULL) {
                v128_t iv = wasm_v128_load(input + off + (size_t)j * 16);
                wasm_v128_store(output + off + (size_t)j * 16, wasm_v128_xor(iv, ks[j]));
            } else {
                wasm_v128_store(output + off + (size_t)j * 16, ks[j]);
            }
        }
        v128_t vstate[8] = {a0, b0, c0, d0, a1, b1, c1, d1};
        xsiv_wipe_vec(vstate, 8);
        xsiv_wipe_vec(ks, 8);
        ctr += 2u;
        off += 128;
    }
}

void xsiv_chacha20_block1_wasm64(
    const uint8_t *key,
    uint32_t counter,
    const uint8_t *nonce,
    uint8_t *out64
) {
    const v128_t s0 = wasm_i32x4_make(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574);
    const v128_t s1 = wasm_v128_load(key);
    const v128_t s2 = wasm_v128_load(key + 16);
    const uint32_t n0 = (uint32_t)nonce[0] | ((uint32_t)nonce[1] << 8) | ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
    const uint32_t n1 = (uint32_t)nonce[4] | ((uint32_t)nonce[5] << 8) | ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
    const uint32_t n2 = (uint32_t)nonce[8] | ((uint32_t)nonce[9] << 8) | ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);
    const v128_t s3 = wasm_i32x4_make((int32_t)counter, (int32_t)n0, (int32_t)n1, (int32_t)n2);

    v128_t a = s0, b = s1, c = s2, d = s3;
    for (int r = 0; r < 10; r++) {
        XSIV_QR(a, b, c, d);
        v128_t bs = wasm_i32x4_shuffle(b, b, 1, 2, 3, 0);
        v128_t cs = wasm_i32x4_shuffle(c, c, 2, 3, 0, 1);
        v128_t ds = wasm_i32x4_shuffle(d, d, 3, 0, 1, 2);
        XSIV_QR(a, bs, cs, ds);
        b = wasm_i32x4_shuffle(bs, bs, 3, 0, 1, 2);
        c = wasm_i32x4_shuffle(cs, cs, 2, 3, 0, 1);
        d = wasm_i32x4_shuffle(ds, ds, 1, 2, 3, 0);
    }
    v128_t words[4] = {
        wasm_i32x4_add(a, s0),
        wasm_i32x4_add(b, s1),
        wasm_i32x4_add(c, s2),
        wasm_i32x4_add(d, s3),
    };
    wasm_v128_store(out64, words[0]);
    wasm_v128_store(out64 + 16, words[1]);
    wasm_v128_store(out64 + 32, words[2]);
    wasm_v128_store(out64 + 48, words[3]);

    v128_t st[8] = {a, b, c, d, words[0], words[1], words[2], words[3]};
    xsiv_wipe_vec(st, 8);
}
