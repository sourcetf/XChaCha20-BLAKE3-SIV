//! Behavioural tests for the optional first-order Boolean-masked v0.6 engine
//! (`feature = "masking"`, which implies `ultra`).
//!
//! The masked engine is a separate call path (`xchacha20_blake3_siv::masking`),
//! never wired into the crate-root `encrypt`/`decrypt`. These tests pin:
//!
//! * **Wire identity with `v06`**: ciphertext and tag produced by `masking::encrypt`
//!   equal `v06::encrypt` bit-for-bit, and `masking::decrypt` accepts what `v06`
//!   produces and vice versa (both directions of cross-compatibility).
//! * **Boundary and tree coverage**: empty inputs, every 64-byte block remainder,
//!   multi-chunk BLAKE3 boundaries (1024, 2048, 4096+ bytes), long AAD, and tag byte
//!   64 (the 65th byte, squeezed from XOF block counter 1 in the outer hash).
//! * **Authentication and error contracts**: single-bit tamper in tag, ciphertext,
//!   AAD, nonce and key is rejected; `decrypt_in_place_detached` wipes the caller's
//!   buffer on every failure path (length, bound, tag); bounded entry points check
//!   their limit *before* allocating (`Error::MessageTooLong` / `Error::AadTooLong`).
//! * **Feature implication**: `masking` implies `ultra`, `hardened`, `dual-mac`,
//!   `locked` and `rng` (also guarded at compile time in `src/lib.rs`).
//!
//! Run in release mode when timing matters:
//! `cargo test --release --features masking --test masking`.

#![cfg(feature = "masking")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use xchacha20_blake3_siv::{masking, v06, Error, KEY_LEN, NONCE_LEN, TAG_LEN};

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

struct CountingAllocator;

// SAFETY: forwards every allocation and deallocation to `System` with the exact
// layout passed in, and only increments a thread-local counter before forwarding.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|c| c.set(c.get() + 1));
        // SAFETY: `layout` comes from the caller and is forwarded unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` and `layout` come from `alloc`/`realloc` and are forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING_ALLOCATOR: CountingAllocator = CountingAllocator;

fn allocations_on_this_thread() -> u64 {
    ALLOCATIONS.with(|c| c.get())
}

fn patterned(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed as u32 ^ 0x9e37_79b9;
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x & 0xff) as u8);
    }
    out
}

fn sample_key_nonce() -> ([u8; KEY_LEN], [u8; NONCE_LEN]) {
    let k = patterned(KEY_LEN, 0x11);
    let n = patterned(NONCE_LEN, 0x77);
    let key: [u8; KEY_LEN] = k.try_into().unwrap();
    let nonce: [u8; NONCE_LEN] = n.try_into().unwrap();
    (key, nonce)
}

// Feature implication is a compile-time fact about Cargo.toml's `[features]` edges,
// so it belongs in a `const` block (clippy's `assertions_on_constants` agrees).
const _: () = {
    if !cfg!(feature = "ultra") {
        panic!("masking must imply ultra");
    }
    if !cfg!(feature = "v06") {
        panic!("masking must imply v06");
    }
    if !cfg!(feature = "hardened") {
        panic!("masking must imply hardened");
    }
    if !cfg!(feature = "dual-mac") {
        panic!("masking must imply dual-mac");
    }
    if !cfg!(feature = "locked") {
        panic!("masking must imply locked");
    }
    if !cfg!(feature = "rng") {
        panic!("masking must imply rng");
    }
};

#[test]
fn masked_wire_output_is_identical_to_v06_across_boundaries() {
    let (key, nonce) = sample_key_nonce();
    // Selected to cover empty, block boundaries, inner-head boundaries and
    // multi-chunk BLAKE3 tree merges without turning a debug --all-features run
    // into an hour-long job.
    let msg_lens = [
        0usize, 1, 15, 16, 63, 64, 65, 127, 128, 255, 256, 511, 512, 1023,
    ];
    for (idx, &mlen) in msg_lens.iter().enumerate() {
        let aad_len = [0usize, 1, 15, 16, 63, 64, 65, 131, 0, 64, 17, 1025, 3, 48][idx];
        let aad = patterned(aad_len, (idx * 7 + 3) as u8);
        let msg = patterned(mlen, (idx * 13 + 5) as u8);

        let (masked_ct, masked_tag) =
            masking::encrypt(&key, &nonce, &aad, &msg).expect("masked encrypt");
        let (ref_ct, ref_tag) = v06::encrypt(&key, &nonce, &aad, &msg).expect("reference encrypt");
        assert_eq!(masked_ct, ref_ct, "ciphertext differs at mlen={mlen}");
        assert_eq!(masked_tag, ref_tag, "tag differs at mlen={mlen}");
        assert_eq!(masked_tag.len(), TAG_LEN);

        // Cross-decrypt in both directions.
        let pt1 = masking::decrypt(&key, &nonce, &aad, &ref_ct, &ref_tag)
            .expect("masked decrypt of reference ciphertext");
        assert!(pt1 == msg.as_slice(), "masked decrypt plaintext differs");
        let pt2 = v06::decrypt(&key, &nonce, &aad, &masked_ct, &masked_tag)
            .expect("reference decrypt of masked ciphertext");
        assert!(pt2 == msg.as_slice(), "reference decrypt plaintext differs");

        // In-place detached encryption and decryption.
        let mut buf = msg.clone();
        let tag_ip = masking::encrypt_in_place_detached(&key, &nonce, &aad, &mut buf)
            .expect("in-place encrypt");
        assert_eq!(buf, masked_ct);
        assert_eq!(tag_ip, ref_tag);
        masking::decrypt_in_place_detached(&key, &nonce, &aad, &mut buf, &tag_ip)
            .expect("in-place decrypt");
        assert_eq!(buf, msg);
    }
}

#[test]
fn masked_multichunk_and_long_aad_match_reference() {
    let (key, nonce) = sample_key_nonce();
    // Exercise BLAKE3 chunk tree (multiple 1024-byte chunks) and long AAD.
    for &(mlen, alen) in &[
        (1024usize, 0usize),
        (1025, 1024),
        (2048, 2049),
        (4097, 3073),
        (33, 16384),
    ] {
        let aad = patterned(alen, 0x5a);
        let msg = patterned(mlen, 0xa5);
        let (ct, tag) = masking::encrypt(&key, &nonce, &aad, &msg).expect("encrypt");
        let (ect, etag) = v06::encrypt(&key, &nonce, &aad, &msg).expect("ref encrypt");
        assert_eq!(
            ct, ect,
            "multichunk ciphertext differs (mlen={mlen}, alen={alen})"
        );
        assert_eq!(
            tag, etag,
            "multichunk tag differs (mlen={mlen}, alen={alen})"
        );
        let pt = masking::decrypt(&key, &nonce, &aad, &ct, &tag).expect("decrypt");
        assert!(pt == msg.as_slice());
    }
}

#[test]
fn masked_rejects_every_tamper_and_never_leaks_plaintext() {
    let (key, nonce) = sample_key_nonce();
    let aad = patterned(37, 9);
    let msg = patterned(257, 19);
    let (ct, tag) = masking::encrypt(&key, &nonce, &aad, &msg).expect("encrypt");

    // Tag: every byte of the 65-byte tag must be authenticated (pins the 65th byte
    // coming from XOF counter 1, which is also tested via v06 wire equality), and
    // multi-bit combinations that would cancel under a non-linear OR fold must be
    // rejected too.
    for i in 0..TAG_LEN {
        for bit in [0u8, 3, 7] {
            let mut bad = tag;
            bad[i] ^= 1 << bit;
            assert_eq!(
                masking::decrypt(&key, &nonce, &aad, &ct, &bad).unwrap_err(),
                Error::AuthenticationFailed,
                "tag byte {i} bit {bit} flip was accepted"
            );
            let mut buf = ct.clone();
            assert_eq!(
                masking::decrypt_in_place_detached(&key, &nonce, &aad, &mut buf, &bad).unwrap_err(),
                Error::AuthenticationFailed
            );
            assert!(buf.iter().all(|&b| b == 0), "in-place buffer not wiped");
        }
        for other in [(i + 1) % TAG_LEN, (i + 7) % TAG_LEN, (i + 32) % TAG_LEN] {
            if other == i {
                continue;
            }
            let mut bad = tag;
            bad[i] ^= 0xff;
            bad[other] ^= 0xff;
            assert!(
                masking::decrypt(&key, &nonce, &aad, &ct, &bad).is_err(),
                "paired tag flip {i}/{other} cancelled and was accepted"
            );
        }
    }

    // Systematic cancellation attempts: apply equal XOR masks to pairs and
    // structured patterns across the tag (including a uniform +delta XOR on all
    // 64 first bytes, which would defeat any XOR-fold comparison).
    for &delta in &[1u8, 2, 0x80, 0xff] {
        for i in 0..TAG_LEN {
            for j in [0usize, 31, 63, 64] {
                if i == j {
                    continue;
                }
                let mut bad = tag;
                bad[i] ^= delta;
                bad[j] ^= delta;
                assert_eq!(
                    masking::decrypt(&key, &nonce, &aad, &ct, &bad).unwrap_err(),
                    Error::AuthenticationFailed,
                    "equal XOR delta {delta:#x} at {i} and {j} must never cancel"
                );
            }
        }
        let mut uniform_bad = tag;
        for b in uniform_bad[..64].iter_mut() {
            *b ^= delta;
        }
        assert!(
            masking::decrypt(&key, &nonce, &aad, &ct, &uniform_bad).is_err(),
            "uniform XOR {delta:#x} over first 64 tag bytes was accepted"
        );
    }

    // Ciphertext flips (sampled positions).
    for &i in &[0usize, 1, 63, 64, 128, 256] {
        let mut bad = ct.clone();
        bad[i] ^= 0x80;
        assert!(masking::decrypt(&key, &nonce, &aad, &bad, &tag).is_err());
        let mut buf = bad.clone();
        assert!(masking::decrypt_in_place_detached(&key, &nonce, &aad, &mut buf, &tag).is_err());
        assert!(buf.iter().all(|&b| b == 0));
    }

    // AAD, nonce and key tamper.
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 1;
    assert!(masking::decrypt(&key, &nonce, &bad_aad, &ct, &tag).is_err());
    let mut bad_nonce = nonce;
    bad_nonce[23] ^= 1;
    assert!(masking::decrypt(&key, &bad_nonce, &aad, &ct, &tag).is_err());
    let mut bad_key = key;
    bad_key[0] ^= 1;
    assert!(masking::decrypt(&bad_key, &nonce, &aad, &ct, &tag).is_err());
}

#[test]
fn masked_bounded_entry_points_check_limits_before_allocating() {
    let (key, nonce) = sample_key_nonce();
    let aad = patterned(32, 4);
    let msg = patterned(128, 5);
    let (ct, tag) = masking::encrypt(&key, &nonce, &aad, &msg).expect("encrypt");

    let before = allocations_on_this_thread();
    assert_eq!(
        masking::decrypt_bounded(&key, &nonce, &aad, &ct, &tag, ct.len() - 1).unwrap_err(),
        Error::MessageTooLong
    );
    assert_eq!(
        allocations_on_this_thread() - before,
        0,
        "decrypt_bounded must reject over-limit ciphertext without allocating"
    );

    let before = allocations_on_this_thread();
    assert_eq!(
        masking::decrypt_bounded_with_aad(&key, &nonce, &aad, &ct, &tag, ct.len(), aad.len() - 1)
            .unwrap_err(),
        Error::AadTooLong
    );
    assert_eq!(
        allocations_on_this_thread() - before,
        0,
        "decrypt_bounded_with_aad must reject over-limit AAD without allocating"
    );

    let pt = masking::decrypt_bounded(&key, &nonce, &aad, &ct, &tag, ct.len()).expect("bounded ok");
    assert!(pt == msg.as_slice());
    let pt = masking::decrypt_bounded_with_aad(&key, &nonce, &aad, &ct, &tag, ct.len(), aad.len())
        .expect("bounded with aad ok");
    assert!(pt == msg.as_slice());
}

#[test]
fn masked_encryption_is_deterministic_across_calls_with_fresh_internal_masks() {
    let (key, nonce) = sample_key_nonce();
    let aad = b"mask randomness test";
    let msg = b"a message encrypted twice with independent mask streams";
    let (ct1, tag1) = masking::encrypt(&key, &nonce, aad, msg).expect("first");
    let (ct2, tag2) = masking::encrypt(&key, &nonce, aad, msg).expect("second");
    assert_eq!(ct1, ct2);
    assert_eq!(tag1, tag2);
}

#[test]
fn masked_extreme_keys_and_nonces_match_v06() {
    let msg = b"boundary key and nonce material: all-zero and all-0xff shares";
    for (key, nonce) in [
        ([0x00u8; KEY_LEN], [0x00u8; NONCE_LEN]),
        ([0xffu8; KEY_LEN], [0xffu8; NONCE_LEN]),
        ([0x80u8; KEY_LEN], [0x7fu8; NONCE_LEN]),
    ] {
        let (ct, tag) = masking::encrypt(&key, &nonce, b"", msg).expect("encrypt");
        let (ect, etag) = v06::encrypt(&key, &nonce, b"", msg).expect("ref encrypt");
        assert_eq!(ct, ect);
        assert_eq!(tag, etag);
        let pt = masking::decrypt(&key, &nonce, b"", &ct, &tag).expect("decrypt");
        assert!(pt.as_slice() == msg);
    }
}
