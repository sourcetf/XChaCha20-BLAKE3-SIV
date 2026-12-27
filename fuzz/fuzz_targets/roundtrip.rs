//! Fuzz the AEAD end to end: encrypt then decrypt, decrypt *arbitrary* wire bytes,
//! require the key and nonce (and the empty-vs-non-empty AAD spelling) to be binding,
//! and check that a failed in-place decrypt leaves no plaintext behind.
//!
//! Run:  cargo +nightly fuzz run roundtrip
//!       cargo +nightly fuzz run roundtrip --features ultra
//!       cargo +nightly fuzz run roundtrip --no-default-features --features v04,v05
//!
//! The CI runs pass `-max_len=8192`; see "Coverage scope" at the bottom.
//!
//! Six properties, all of which must hold for *every* input and for every revision the
//! target is built with:
//!
//!   1. **No panic, no out-of-bounds, no hang.** The input is arbitrary bytes,
//!      interpreted as `(key, nonce, aad, plaintext)`; the AAD/plaintext split is a
//!      function of the fuzzer's input, so those lengths are exercised widely,
//!      while key, nonce and tag lengths are fixed by the API's array types.
//!   2. **No plaintext without a valid tag.** When the round trip is corrupted by
//!      a single flipped bit — in the ciphertext, the tag, or the AAD —
//!      decryption must return an error and must not hand back the plaintext.
//!      That is the property an implementation which compared a prefix, or which
//!      returned plaintext before verifying, would violate. (This is now
//!      unconditional: when the field `mode` selects is empty, the tag is corrupted
//!      instead of the check being skipped. The corrupted position is drawn from two
//!      input bytes, so it reaches the tail of fields longer than 86 bytes.)
//!      The same property covers *key* and *nonce* binding — decrypting the honest
//!      ciphertext under a second key or nonce derived from the input must fail —
//!      and the empty-AAD substitution: a tag made under one AAD must not
//!      authenticate under an empty-vs-non-empty swap. A build that ignored its key
//!      entirely (or dropped the nonce, or treated `[]` as "no AAD to check") is
//!      self-consistent under every other arm and otherwise invisible to this
//!      target; only the KATs catch it.
//!   3. **Arbitrary wire bytes neither panic nor authenticate wrongly.** A tag and
//!      ciphertext taken straight from the fuzzer — not the output of `encrypt` —
//!      are fed to `decrypt`, once with an empty AAD and once with a non-empty one.
//!      Either it rejects, or (with the `2^-520` probability a random 65-byte tag
//!      authenticates) it accepts and the recovered plaintext must re-encrypt to
//!      exactly the ciphertext and tag it came with. An earlier version of this
//!      target only ever fed `decrypt` the output of `encrypt` or a one-bit
//!      corruption of it, so a *structurally* invalid tag never reached it, and its
//!      arbitrary-wire class was empty-AAD-only.
//!   4. **A failed in-place decrypt rejects and zeroizes the caller's buffer** —
//!      the rejection itself is asserted, not only the wipe: with
//!      `if ...is_err() { assert!(zeroed) }` an implementation that wrongly
//!      returned `Ok` skipped the whole check.
//!   5. **`decrypt_bounded` and `decrypt_bounded_with_aad` enforce the caller's
//!      policy bounds**: the ciphertext's own length (and AAD's) must be accepted,
//!      and each one byte below its own bound must be refused with `MessageTooLong`
//!      / `AadTooLong` before any allocation. This is the only reachable way to hit
//!      the bounded-wrapper length-error classes.
//!   6. **The in-place paths agree with the allocating ones byte for byte**: the
//!      detached in-place tag equals the allocating tag, and the in-place
//!      ciphertext equals the allocating ciphertext. Without the tag comparison a
//!      divergence between the two entry points would still self-verify in a round
//!      trip and stay invisible here.
//!
//! ## Coverage scope
//!
//! The target always runs the crate-root API and the explicit `v03::` API. The fuzz
//! crate's `v04` and `v05` features forward to the dependency's opt-in revisions and
//! compile those guards in as well; `--features ultra` adds the independent witness.
//! A run with `--no-default-features --features v04,v05` makes the crate root v0.3
//! and adds v0.4/v0.5, so the CI runs cover the default v0.6 root plus v0.3, v0.4 and
//! v0.5 entry points (allocating, in-place and bounded). Without the feature the
//! revision is not compiled at all and is not exercised by that run.
//!
//! Deliberately out of reach: `Error::MessageTooLong`/`Error::AadTooLong` from the
//! *format* limit (`MAX_MSG_SIZE`, 2^38 bytes) and `Error::AllocationFailed` (needs
//! an OOM) — no input this target can be handed reaches them; the `rng` feature's
//! `Key::generate_*` constructors (off in this configuration) are entropy plumbing
//! rather than a property of the input space and are not exercised. Message lengths
//! are capped by libFuzzer's `-max_len` (4096 by default, 8192 in CI), so a fault
//! that only appears on messages above that cap needs the flag raised. The AAD/
//! plaintext split selector is drawn from four bytes, so it is not itself a cap: at
//! a `-max_len` above 65535 the split can reach that whole range too, and the split
//! region simply tracks whatever cap the run sets.
//!
//! Structured rather than raw: the first two bytes choose which field to corrupt,
//! so the fuzzer spends its budget on meaningful cases instead of discarding
//! almost every input as malformed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use xchacha20_blake3_siv::{
    decrypt, decrypt_bounded, decrypt_bounded_with_aad, decrypt_in_place_detached, encrypt,
    encrypt_in_place_detached, v03, Error, Plaintext, KEY_LEN, NONCE_LEN, TAG_LEN,
};

type EncryptFn =
    fn(&[u8; KEY_LEN], &[u8; NONCE_LEN], &[u8], &[u8]) -> Result<(Vec<u8>, [u8; TAG_LEN]), Error>;
type DecryptFn =
    fn(&[u8; KEY_LEN], &[u8; NONCE_LEN], &[u8], &[u8], &[u8; TAG_LEN]) -> Result<Plaintext, Error>;
type EncryptInPlaceFn =
    fn(&[u8; KEY_LEN], &[u8; NONCE_LEN], &[u8], &mut [u8]) -> Result<[u8; TAG_LEN], Error>;
type DecryptInPlaceFn =
    fn(&[u8; KEY_LEN], &[u8; NONCE_LEN], &[u8], &mut [u8], &[u8; TAG_LEN]) -> Result<(), Error>;
type BoundedFn = fn(
    &[u8; KEY_LEN],
    &[u8; NONCE_LEN],
    &[u8],
    &[u8],
    &[u8; TAG_LEN],
    usize,
) -> Result<Plaintext, Error>;
type BoundedAadFn = fn(
    &[u8; KEY_LEN],
    &[u8; NONCE_LEN],
    &[u8],
    &[u8],
    &[u8; TAG_LEN],
    usize,
    usize,
) -> Result<Plaintext, Error>;

#[derive(Clone, Copy)]
struct Api {
    name: &'static str,
    encrypt: EncryptFn,
    decrypt: DecryptFn,
    encrypt_in_place_detached: EncryptInPlaceFn,
    decrypt_in_place_detached: DecryptInPlaceFn,
    decrypt_bounded: BoundedFn,
    decrypt_bounded_with_aad: BoundedAadFn,
}

fn check_api(
    api: Api,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    other_key: &[u8; KEY_LEN],
    other_nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    pt: &[u8],
    mode: u8,
    tweak: usize,
    rest: &[u8],
) {
    let name = api.name;

    // `encrypt` can only fail on allocation failure or a length above `MAX_MSG_SIZE`,
    // neither reachable at fuzz sizes. The silent `return` this replaces let a
    // regression that made `encrypt` refuse a valid input turn all properties
    // vacuously green.
    let (ct, tag) = (api.encrypt)(key, nonce, aad, pt)
        .unwrap_or_else(|e| panic!("{name}: encrypt refuses a valid input: {e:?}"));

    // Property 1: the honest round trip must always succeed and match.
    let back = (api.decrypt)(key, nonce, aad, &ct, &tag)
        .unwrap_or_else(|e| panic!("{name}: round trip must verify: {e:?}"));
    assert_eq!(
        back.as_slice(),
        pt,
        "{name}: round trip must recover the plaintext"
    );

    // Property 2a: the key and the nonce are binding. The ciphertext and tag above
    // were made under `key`/`nonce`; the same wire bytes under either derived value
    // must be rejected. Corrupting ciphertext/tag/AAD (property 2 below) cannot see a
    // key- or nonce-ignoring build: encrypt and decrypt stay mutually consistent.
    assert!(
        (api.decrypt)(other_key, nonce, aad, &ct, &tag) == Err(Error::AuthenticationFailed),
        "{name}: a ciphertext must not authenticate under a different key"
    );
    assert!(
        (api.decrypt)(key, other_nonce, aad, &ct, &tag) == Err(Error::AuthenticationFailed),
        "{name}: a ciphertext must not authenticate under a different nonce"
    );

    // Property 2: corrupt exactly one thing and require rejection. The final arm makes
    // this unconditional -- when the selected field is empty there is nothing to corrupt,
    // so the tag (always `TAG_LEN` bytes) is corrupted instead, rather than the check
    // being skipped as it was before.
    let mut bad_ct = ct.clone();
    let mut bad_tag = tag;
    let mut bad_aad = aad.to_vec();
    let pos = tweak * 256 + mode as usize / 3;
    match mode % 3 {
        0 if !bad_ct.is_empty() => {
            let i = pos % bad_ct.len();
            bad_ct[i] ^= 1 << (mode % 8);
            assert!(
                (api.decrypt)(key, nonce, aad, &bad_ct, &bad_tag)
                    == Err(Error::AuthenticationFailed),
                "{name}: a corrupted ciphertext byte must not authenticate"
            );
        }
        1 => {
            let i = pos % TAG_LEN;
            bad_tag[i] ^= 1 << (mode % 8);
            assert!(
                (api.decrypt)(key, nonce, aad, &ct, &bad_tag) == Err(Error::AuthenticationFailed),
                "{name}: a corrupted tag byte must not authenticate"
            );
        }
        2 if !bad_aad.is_empty() => {
            let i = pos % bad_aad.len();
            bad_aad[i] ^= 1 << (mode % 8);
            assert!(
                (api.decrypt)(key, nonce, &bad_aad, &ct, &tag) == Err(Error::AuthenticationFailed),
                "{name}: a corrupted AAD byte must not authenticate"
            );
        }
        _ => {
            let i = pos % TAG_LEN;
            bad_tag[i] ^= 1 << (mode % 8);
            assert!(
                (api.decrypt)(key, nonce, aad, &ct, &bad_tag) == Err(Error::AuthenticationFailed),
                "{name}: a corrupted tag byte must not authenticate"
            );
        }
    }

    // Property 2b: the empty AAD is a value, not a wildcard. `tag` was made under
    // `aad`; swapping that for an empty AAD (when it was non-empty) or for a
    // non-empty one (when it was empty) must be rejected. The corruption arm above
    // only ever corrupts a *non-empty* AAD -- it has to skip an empty one -- so an
    // implementation that special-cased `[]` as "nothing to bind" stays invisible
    // there.
    let other_aad: &[u8] = if aad.is_empty() { &[0x5A] } else { &[] };
    assert!(
        (api.decrypt)(key, nonce, other_aad, &ct, &tag) == Err(Error::AuthenticationFailed),
        "{name}: a tag bound to one AAD must not authenticate under another (empty is a value)"
    );

    // Property 3: arbitrary wire bytes. Take a tag and ciphertext straight from the
    // fuzzer (not from `encrypt`) and require either rejection, or acceptance that is
    // self-consistent -- the recovered plaintext must re-encrypt to exactly the bytes
    // presented. This is the structurally-invalid input the target never used to reach.
    // Both an empty and a non-empty AAD are tried: with only `b""`, a tag-splice bug
    // conditioned on a non-empty AAD was unreachable.
    if rest.len() >= TAG_LEN {
        let (raw_tag, raw_ct) = rest.split_at(TAG_LEN);
        let raw_tag: [u8; TAG_LEN] = raw_tag.try_into().unwrap();
        // The non-empty choice is `aad` when the split produced one, and the raw tag
        // (always `TAG_LEN` bytes) when it did not.
        let wire_aad: &[u8] = if aad.is_empty() { &raw_tag } else { aad };
        for wire_aad in [b"".as_slice(), wire_aad] {
            if let Ok(recovered) = (api.decrypt)(key, nonce, wire_aad, raw_ct, &raw_tag) {
                let (re_ct, re_tag) = (api.encrypt)(key, nonce, wire_aad, &recovered)
                    .unwrap_or_else(|e| panic!("{name}: re-encrypt must succeed: {e:?}"));
                assert_eq!(
                    re_ct.as_slice(),
                    raw_ct,
                    "{name}: an authenticating ciphertext must re-encrypt to itself"
                );
                assert_eq!(
                    re_tag, raw_tag,
                    "{name}: an authenticating tag must re-encrypt to itself"
                );
            }
        }
    }

    // Property 5: `decrypt_bounded` applies the caller's policy bound before any
    // allocation. The ciphertext's own length is a valid bound and must be accepted;
    // one byte less must be refused with `MessageTooLong`. This is the length-error
    // class the format limit (2^38 bytes) puts out of fuzz reach.
    let bounded = (api.decrypt_bounded)(key, nonce, aad, &ct, &tag, ct.len())
        .unwrap_or_else(|e| panic!("{name}: the ciphertext's own length is a valid bound: {e:?}"));
    assert_eq!(
        bounded.as_slice(),
        pt,
        "{name}: the bounded decrypt must recover the plaintext"
    );
    if !ct.is_empty() {
        assert_eq!(
            (api.decrypt_bounded)(key, nonce, aad, &ct, &tag, ct.len() - 1),
            Err(Error::MessageTooLong),
            "{name}: a bound one byte below the ciphertext must refuse"
        );
    }

    // `decrypt_bounded_with_aad` checks the AAD limit independently and before
    // allocation; at its own bound it accepts, one byte below it refuses with
    // `AadTooLong`, and its ciphertext bound still refuses with `MessageTooLong`.
    let bounded_aad =
        (api.decrypt_bounded_with_aad)(key, nonce, aad, &ct, &tag, ct.len(), aad.len())
            .unwrap_or_else(|e| panic!("{name}: aad.len() is a valid max_aad: {e:?}"));
    assert_eq!(
        bounded_aad.as_slice(),
        pt,
        "{name}: bounded_with_aad must recover the plaintext"
    );
    if !aad.is_empty() {
        assert_eq!(
            (api.decrypt_bounded_with_aad)(key, nonce, aad, &ct, &tag, usize::MAX, aad.len() - 1,),
            Err(Error::AadTooLong),
            "{name}: max_aad one byte below the AAD must refuse with AadTooLong"
        );
    }
    if !ct.is_empty() {
        assert_eq!(
            (api.decrypt_bounded_with_aad)(key, nonce, aad, &ct, &tag, ct.len() - 1, usize::MAX,),
            Err(Error::MessageTooLong),
            "{name}: max_len one byte below the ciphertext must still refuse"
        );
    }

    // The in-place paths, including the wipe-on-failure contract and the agreement
    // of the detached tag with the allocating tag.
    let mut buf = pt.to_vec();
    let t2 = (api.encrypt_in_place_detached)(key, nonce, aad, &mut buf)
        .unwrap_or_else(|e| panic!("{name}: in-place encrypt must succeed: {e:?}"));
    assert_eq!(
        t2, tag,
        "{name}: the detached in-place tag must equal the allocating tag"
    );
    assert_eq!(
        buf, ct,
        "{name}: the in-place ciphertext must equal the allocating ciphertext"
    );

    let mut buf2 = ct.clone();
    match (api.decrypt_in_place_detached)(key, nonce, aad, &mut buf2, &t2) {
        Ok(()) => assert_eq!(buf2, pt, "{name}: honest in-place round trip must match"),
        Err(e) => panic!("{name}: the honest in-place round trip must verify: {e:?}"),
    }

    // Property 4: a failing in-place decrypt must reject *and* leave no plaintext
    // behind. Requiring the rejection -- not merely checking the buffer when one
    // happens -- is the point: with `if ... .is_err() { assert!(zeroed) }` an
    // implementation that wrongly returned `Ok` here skipped the wipe assertion
    // entirely and the target still called it covered. The tag is corrupted
    // unconditionally (it is always `TAG_LEN` bytes), so this runs on every input.
    let mut bad_tag2 = tag;
    bad_tag2[0] ^= 0x01;
    let mut buf3 = ct.clone();
    assert!(
        (api.decrypt_in_place_detached)(key, nonce, aad, &mut buf3, &bad_tag2)
            == Err(Error::AuthenticationFailed),
        "{name}: a corrupted tag must not authenticate in place"
    );
    assert!(
        buf3.iter().all(|&b| b == 0),
        "{name}: a failed in-place decrypt must zeroize the buffer"
    );
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 + KEY_LEN + NONCE_LEN {
        return;
    }

    let mode = data[0];
    // A second selector byte widens the tamper index below: `mode / 3` alone tops
    // out at 85, so bytes past 85 of a long ciphertext or AAD were never corrupted.
    let tweak = data[1] as usize;
    let mut rest = &data[1..];

    let key: [u8; KEY_LEN] = rest[..KEY_LEN].try_into().unwrap();
    rest = &rest[KEY_LEN..];
    let nonce: [u8; NONCE_LEN] = rest[..NONCE_LEN].try_into().unwrap();
    rest = &rest[NONCE_LEN..];

    // Split the remainder into AAD and plaintext at a fuzzer-chosen point, so
    // both are usually non-empty and their relative sizes vary freely. The selector is
    // drawn from *four* bytes, so `split` spans the full 32-bit range rather than
    // `<= 65535`: with fewer bytes the >65535 split region was unreachable at *any*
    // `-max_len`, while the header claimed those lengths were exercised widely (an
    // audit decoded the corpus and found the cap). Four bytes removes the selector as
    // a cap, so the split region now tracks whatever `-max_len` the run sets.
    let (aad, pt) = if rest.len() < 4 {
        (&rest[..0], &rest[..0])
    } else {
        let sel = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let body = &rest[4..];
        let split = sel % (body.len() + 1);
        (&body[..split], &body[split..])
    };

    // A second key and a second nonce, derived from the same input bytes so they vary
    // with it. Everything below used to run with a single key/nonce per input, so a
    // build that ignored its key (or nonce) was self-consistent under every arm;
    // these reach the mismatch class that only the KATs used to catch.
    //
    // The difference is *checked*, not forced by a constant flip: an input-dependent
    // XOR can cancel any fixed bit (the first version flipped `other_key[0] ^= 0x80`
    // after the loop, and the fuzzer found a 60-byte input with `tail[0] == 0x80`
    // that reproduced the original key, making the key-mismatch arm assert on a valid
    // round trip). The equality check is what makes the arm's premise true for every
    // input.
    let mut other_key = key;
    let mut other_nonce = nonce;
    for (dst, src) in other_key
        .iter_mut()
        .chain(other_nonce.iter_mut())
        .zip(rest.iter().copied())
    {
        *dst ^= src;
    }
    if other_key == key {
        other_key[0] ^= 0x80;
    }
    if other_nonce == nonce {
        other_nonce[0] ^= 0x80;
    }

    // `mut` is used only by the revision pushes below; a default build still needs
    // the attribute for the two unconditional entries.
    #[allow(unused_mut)]
    let mut apis = vec![
        Api {
            name: "root",
            encrypt,
            decrypt,
            encrypt_in_place_detached,
            decrypt_in_place_detached,
            decrypt_bounded,
            decrypt_bounded_with_aad,
        },
        Api {
            name: "v03",
            encrypt: v03::encrypt,
            decrypt: v03::decrypt,
            encrypt_in_place_detached: v03::encrypt_in_place_detached,
            decrypt_in_place_detached: v03::decrypt_in_place_detached,
            decrypt_bounded: v03::decrypt_bounded,
            decrypt_bounded_with_aad: v03::decrypt_bounded_with_aad,
        },
    ];
    #[cfg(feature = "v04")]
    apis.push(Api {
        name: "v04",
        encrypt: xchacha20_blake3_siv::v04::encrypt,
        decrypt: xchacha20_blake3_siv::v04::decrypt,
        encrypt_in_place_detached: xchacha20_blake3_siv::v04::encrypt_in_place_detached,
        decrypt_in_place_detached: xchacha20_blake3_siv::v04::decrypt_in_place_detached,
        decrypt_bounded: xchacha20_blake3_siv::v04::decrypt_bounded,
        decrypt_bounded_with_aad: xchacha20_blake3_siv::v04::decrypt_bounded_with_aad,
    });
    #[cfg(feature = "v05")]
    apis.push(Api {
        name: "v05",
        encrypt: xchacha20_blake3_siv::v05::encrypt,
        decrypt: xchacha20_blake3_siv::v05::decrypt,
        encrypt_in_place_detached: xchacha20_blake3_siv::v05::encrypt_in_place_detached,
        decrypt_in_place_detached: xchacha20_blake3_siv::v05::decrypt_in_place_detached,
        decrypt_bounded: xchacha20_blake3_siv::v05::decrypt_bounded,
        decrypt_bounded_with_aad: xchacha20_blake3_siv::v05::decrypt_bounded_with_aad,
    });

    for api in apis {
        check_api(
            api,
            &key,
            &nonce,
            &other_key,
            &other_nonce,
            aad,
            pt,
            mode,
            tweak,
            rest,
        );
    }
});
