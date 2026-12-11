//! The commitment property a second implementation defends, as a detector a *fault* can break.
//!
//! `tools/fi_check.sh` plants a fault that stops the tag from depending on the message — one
//! shadowed binding at the top of `derive_tag`, which is the cheapest way to model "a
//! corrupted pointer or a skipped `update` in the MAC". Every gate in the crate is blind to it:
//! `encrypt` and `decrypt` call the same broken function, so they agree with each other, the
//! computed tag equals the received tag, and `dual-mac`'s recomputation goes through the same
//! function and agrees as well. What breaks is not authentication but **commitment**: a tag
//! observed for one message then authenticates a different one.
//!
//! This file is only that property, and it is deliberately tolerant of the *other* way the
//! fault can be met:
//!
//! * on the `hardened,dual-mac` build, `encrypt` succeeds (nothing notices), the tag is
//!   produced, and it authenticates a message it was not issued for → this test **fails**,
//!   which is the fault being real;
//! * on the `ultra` build, `encrypt` refuses — its independent implementation computes a tag
//!   that *does* depend on the message, the two disagree, and it returns
//!   `AuthenticationFailed` rather than a tag it cannot vouch for. Refusing is the
//!   countermeasure, not a defect, so this test **passes**.
//!
//! Two rows of the campaign therefore differ in exactly the way the feature does, and the
//! contrast is the argument for `ultra`: the same fault is invisible to every gate and is
//! caught only because the second implementation is a different program.
//!
//! Kept in its own binary on purpose: `tests/decision.rs` also exercises the honest path, so
//! under `ultra` *its* tests fail when `encrypt` refuses, and a detector that merely fails is
//! not the same as a detector that says what happened.

use xchacha20_blake3_siv::{decrypt, encrypt, encrypt_in_place_detached};

const KEY: [u8; 32] = [0x11; 32];
const NONCE: [u8; 24] = [0x22; 24];
const AAD: &[u8] = b"commitment";

#[test]
fn a_tag_must_commit_to_the_message_it_was_issued_for() {
    let issued_for = b"the message the tag was issued for";

    let (ct_issued, tag_issued) = match encrypt(&KEY, &NONCE, AAD, issued_for) {
        Ok(pair) => pair,
        // `ultra`'s answer to the planted fault: it will not produce a tag it cannot vouch
        // for, which is a defence. But reaching this arm must not be a silent pass: a
        // bare `return` here would let an `encrypt` that failed for
        // *any* reason (a broken `check_lengths`, an allocation failure, an implementation
        // that always errored) satisfy this test with zero assertions executed. The arm
        // therefore requires the failure to be `AuthenticationFailed`, plus the in-place
        // positive control below.
        //
        // Residual gap, stated rather than implied: under the planted
        // message-independent-tag fault the `ultra` witness disagrees for *every* message,
        // so `encrypt` returns `AuthenticationFailed` for every input — indistinguishable,
        // by construction, from an `encrypt` that unconditionally refuses. The in-place
        // control below no longer separates the two by *working*: it carries the witness
        // too, so it refuses as well. What it separates now is the rejection path's own
        // contract — a witness disagreement zeroizes the caller's buffer, which an
        // unconditional refusal that returns before the keystream does not. No stronger
        // single-build discriminator exists, because the countermeasure and the fault
        // produce the same observable. The behavioural cover for that shape is elsewhere:
        // `tests/decision.rs` and `tools/fi_check.sh`'s `msg-independent-mac-witness` row
        // exercise the success path under `hardened`, where the `.unwrap()`s below run.
        Err(e) => {
            if !cfg!(feature = "ultra") {
                panic!("encrypt refused a legitimate small message outside `ultra`: {e:?}");
            }
            assert!(
                matches!(e, xchacha20_blake3_siv::Error::AuthenticationFailed),
                "the `ultra` refusal must be the independent implementation disagreeing, \
                 not {e:?}"
            );
            // Positive control: an `encrypt` that refuses *every* input encodes
            // `AuthenticationFailed` unconditionally and would satisfy the assertion above
            // without running any commitment check. The in-place entry point carries the
            // witness too, so it refuses the same way; what separates the two is the
            // rejection path's contract -- a witness disagreement zeroizes the caller's
            // buffer, and an unconditional refusal that returned before the keystream
            // would leave the plaintext sitting in it.
            let mut control = issued_for.to_vec();
            let control_err = encrypt_in_place_detached(&KEY, &NONCE, AAD, &mut control)
                .expect_err("the in-place encryptor must refuse under `ultra`, like `encrypt`");
            assert!(
                matches!(control_err, xchacha20_blake3_siv::Error::AuthenticationFailed),
                "the in-place refusal must be the independent implementation disagreeing, not {control_err:?}"
            );
            assert!(
                control.iter().all(|b| *b == 0),
                "a witness rejection must zeroize the caller's buffer: a refusal that returned before touching it is a global break, not the `ultra` countermeasure this test is paired with"
            );
            eprintln!(
                "encrypt refused to issue a tag ({e:?}): the independent implementation \
                 disagreed, which is the countermeasure this test is paired with"
            );
            return;
        }
    };

    // A different message, and a same-length ciphertext that differs in one byte: the two
    // cheap forgeries an uncommitted tag permits.
    let other = b"a completely different message!!";
    let (ct_other, _) = encrypt(&KEY, &NONCE, AAD, other).unwrap();

    assert!(
        decrypt(&KEY, &NONCE, AAD, &ct_other, &tag_issued).is_err(),
        "a tag issued for one message authenticated another message's ciphertext"
    );
    // Every byte position of the ciphertext, not just the first: a tag that stopped
    // committing to the message's tail accepts a flip there and rejects one in byte 0,
    // so a single first-byte flip proves only that the tag depends on the prefix.
    // (Measured: `let msg: &[u8] = &msg[..1.min(msg.len())];` at the top of `derive_tag`
    // — a tag that commits to one byte of the message — passed the first-byte-only
    // version of this file.)
    for pos in 0..ct_issued.len() {
        let mut same_len = ct_issued.clone();
        same_len[pos] ^= 1;
        assert!(
            decrypt(&KEY, &NONCE, AAD, &same_len, &tag_issued).is_err(),
            "a tag issued for one message authenticated a same-length forgery \
             (byte {pos})"
        );
    }

    // The genuine pair still works, so the rejections above are the forgeries rather than a
    // broken harness.
    assert_eq!(
        decrypt(&KEY, &NONCE, AAD, &ct_issued, &tag_issued).unwrap(),
        issued_for
    );
}
