//! v0.4 acceptance tests, against an independent reference model.
//!
//! The model below uses only the `blake3` and RustCrypto `chacha20` crates and the
//! published domains; it never calls the crate's internal derivation. It is the
//! same kind of check as `tests/vectors_differential.txt` is for v0.3, but computed
//! from the §4.11 formulas rather than recorded from the implementation.
//!
//! Run with: `cargo test --features v04`.

#![cfg(feature = "v04")]

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use proptest::prelude::*;
use xchacha20_blake3_siv::v04::{self, DOM_KIN, DOM_KOUT, DOM_SEED};
use xchacha20_blake3_siv::{Error, DOM_ENC, DOM_PRE, DOM_TAG, NONCE_LEN, TAG_LEN};

fn b3(key: &[u8; 32], parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for p in parts {
        hasher.update(p);
    }
    let mut out = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn model(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    msg: &[u8],
) -> (Vec<u8>, [u8; TAG_LEN]) {
    let mut material_input = [0u8; 8 + NONCE_LEN];
    material_input[8..].copy_from_slice(nonce);

    material_input[..8].copy_from_slice(&DOM_KIN);
    let k_in: [u8; 32] = b3(key, &[&material_input], 32).try_into().unwrap();
    material_input[..8].copy_from_slice(&DOM_KOUT);
    let k_out: [u8; 32] = b3(key, &[&material_input], 32).try_into().unwrap();
    material_input[..8].copy_from_slice(&DOM_SEED);
    let enc_seed: [u8; 32] = b3(key, &[&material_input], 32).try_into().unwrap();

    let mut head = [0u8; 8 + NONCE_LEN + 16];
    head[..8].copy_from_slice(&DOM_PRE);
    head[8..8 + NONCE_LEN].copy_from_slice(nonce);
    head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());

    let x = b3(&k_in, &[&head, aad, msg], 32);
    let tag: [u8; TAG_LEN] = b3(&k_out, &[&DOM_TAG, &x], TAG_LEN).try_into().unwrap();

    let derived = b3(&enc_seed, &[&DOM_ENC, &tag], 44);
    let enc_key: [u8; 32] = derived[..32].try_into().unwrap();
    let enc_nonce: [u8; 12] = derived[32..].try_into().unwrap();

    let mut ct = msg.to_vec();
    let mut cipher = ChaCha20::new((&enc_key).into(), (&enc_nonce).into());
    cipher.apply_keystream(&mut ct);

    (ct, tag)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

const KAT_KEY: [u8; 32] = [0x42u8; 32];
const KAT_NONCE: [u8; NONCE_LEN] = [0x55u8; NONCE_LEN];
const KAT_AAD: &[u8] = b"v0.4 model aad";
const KAT_MSG: &[u8] = b"v0.4 model message";
const KAT_TAG_HEX: &str = concat!(
    "bea73702b1e115d85f7edcd1648f8c22fbd5c5605bd2dee205a80fc257a6b38d",
    "55e71d55f45fe6c817dd8b7a023f1693d95070a98ce2a1284eb9d89cb295e9974f"
);
const KAT_CT_HEX: &str = "3b89fa3f4e34d2859d406eaed395d1d952c0";

#[test]
fn kat() {
    let (ct, tag) = v04::encrypt(&KAT_KEY, &KAT_NONCE, KAT_AAD, KAT_MSG).unwrap();
    assert_eq!(hex(&tag), KAT_TAG_HEX);
    assert_eq!(hex(&ct), KAT_CT_HEX);
    let pt = v04::decrypt(&KAT_KEY, &KAT_NONCE, KAT_AAD, &ct, &tag).unwrap();
    assert_eq!(pt.as_slice(), KAT_MSG);
}

#[test]
fn model_matches_implementation() {
    let key = [0x42u8; 32];
    let nonce = [0x55u8; NONCE_LEN];
    let aad = b"v0.4 model aad";
    let msg = b"v0.4 model message";

    let expected = model(&key, &nonce, aad, msg);
    let got = v04::encrypt(&key, &nonce, aad, msg).unwrap();
    assert_eq!(got, expected);

    let pt = v04::decrypt(&key, &nonce, aad, &got.0, &got.1).unwrap();
    assert_eq!(pt.as_slice(), msg);
}

#[test]
fn round_trip_boundaries() {
    let key = [0x11u8; 32];
    let nonce = [0x22u8; NONCE_LEN];
    let aad = b"boundary aad";

    for len in [
        0usize, 1, 2, 63, 64, 65, 127, 128, 255, 256, 1023, 1024, 2048, 4096, 65536,
    ] {
        let msg = vec![0xA5u8; len];
        let (ct, tag) = v04::encrypt(&key, &nonce, aad, &msg).unwrap();
        assert_eq!(model(&key, &nonce, aad, &msg), (ct.clone(), tag));
        let pt = v04::decrypt(&key, &nonce, aad, &ct, &tag).unwrap();
        assert_eq!(pt.as_slice(), &msg);

        if !ct.is_empty() {
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert_eq!(
                v04::decrypt(&key, &nonce, aad, &bad, &tag),
                Err(Error::AuthenticationFailed)
            );
        }

        let mut bad_tag = tag;
        bad_tag[TAG_LEN - 1] ^= 1;
        assert_eq!(
            v04::decrypt(&key, &nonce, aad, &ct, &bad_tag),
            Err(Error::AuthenticationFailed)
        );
    }
}

#[test]
fn aad_and_nonce_are_bound() {
    let key = [0x33u8; 32];
    let nonce = [0x44u8; NONCE_LEN];
    let msg = b"context binding";

    let (ct, tag) = v04::encrypt(&key, &nonce, b"aad one", msg).unwrap();
    assert_eq!(
        v04::decrypt(&key, &nonce, b"aad two", &ct, &tag),
        Err(Error::AuthenticationFailed)
    );
    assert_eq!(
        v04::decrypt(&key, &nonce, b"aad one", &ct, &tag)
            .unwrap()
            .as_slice(),
        msg
    );

    let mut nonce2 = nonce;
    nonce2[0] ^= 1;
    assert_eq!(
        v04::decrypt(&key, &nonce2, b"aad one", &ct, &tag),
        Err(Error::AuthenticationFailed)
    );
}

proptest! {
    #[test]
    fn proptest_round_trip(
        aad in proptest::collection::vec(any::<u8>(), 0..64),
        msg in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let key = [0x77u8; 32];
        let nonce = [0x88u8; NONCE_LEN];
        let (ct, tag) = v04::encrypt(&key, &nonce, &aad, &msg).unwrap();
        prop_assert_eq!(model(&key, &nonce, &aad, &msg), (ct.clone(), tag));
        let pt = v04::decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
        prop_assert_eq!(pt.as_slice(), msg.as_slice());
    }
}
