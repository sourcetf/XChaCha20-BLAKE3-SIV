//! The *sending* side under a fault, as a test a fault can break.
//!
//! `tools/fi_check.sh` plants one fault here (`encrypt-keystream-corrupted`): a byte of
//! the ciphertext `encrypt` has just produced is flipped after the keystream runs. On a
//! build without the witness that emits a ciphertext the peer rejects, and the round trip
//! below fails; under `ultra` the witness's own ciphertext must agree with the one this
//! call produced, so `encrypt` refuses locally and this test accepts that refusal — and
//! only that refusal, and only under `ultra`.
//!
//! The pair of rows is what makes the ciphertext cross-check a *measured* property rather
//! than a claim: the same fault, the same detector, two builds, opposite expectations.
//! The tag cross-check has the same shape in `tests/mac_commitment.rs`; this file is the
//! sending side's counterpart, and it exists because the encrypt-side witness used to
//! compare the tag only.
use xchacha20_blake3_siv::{decrypt, encrypt, Error};

const KEY: [u8; 32] = [0x33; 32];
const NONCE: [u8; 24] = [0x44; 24];
const AAD: &[u8] = b"encrypt fault";

#[test]
fn a_corrupted_keystream_must_not_reach_the_caller() {
    for len in [1usize, 64, 1024] {
        let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        match encrypt(&KEY, &NONCE, AAD, &pt) {
            Ok((ct, tag)) => {
                // No refusal: the ciphertext this call emitted must round-trip, which is
                // exactly what a fault in the sending keystream breaks.
                assert_eq!(
                    decrypt(&KEY, &NONCE, AAD, &ct, &tag).unwrap().as_slice(),
                    pt.as_slice(),
                    "the emitted ciphertext does not round-trip at length {len}"
                );
            }
            Err(e) => {
                // `if` rather than `assert!`: the condition is a compile-time constant, and
                // clippy's `assertions_on_constants` reads an assertion on one as a mistake.
                if !cfg!(feature = "ultra") {
                    panic!(
                        "encrypt refused a legitimate message outside `ultra` at length {len}: {e:?}"
                    );
                }
                assert!(
                    matches!(e, Error::AuthenticationFailed),
                    "the `ultra` refusal must be the independent implementation disagreeing, \
                     not {e:?}"
                );
            }
        }
    }
}
