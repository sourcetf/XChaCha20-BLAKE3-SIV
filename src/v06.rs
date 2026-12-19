//! Revision v0.6: direct material derivation **and** a one-block seed-bound tag.
//!
//! This is the repaired form of v0.5 sketched in `SECURITY-ANALYSIS.md` §4.13 and
//! specified in §4.15, built on the v0.4 direct derivation:
//!
//! ```text
//! k_in     = B3(K, DOM_KIN  ‖ N, 32)
//! k_out    = B3(K, DOM_KOUT ‖ N, 32)
//! enc_seed = B3(K, DOM_SEED ‖ N, 32)
//! X = B3(k_in,  DOM_PRE ‖ N ‖ ⟨|A|⟩ ‖ ⟨|M|⟩ ‖ A ‖ M)
//! T = B3(k_out, DOM_TAG ‖ enc_seed[0..24] ‖ X)     (65 bytes)
//! (enc_key, enc_nonce) = B3(enc_seed, DOM_ENC ‖ T) (32 + 12 bytes)
//! C = M ⊕ ChaCha20(enc_key, 0, enc_nonce)
//! ```
//!
//! The outer tag input is exactly **64 bytes**: one BLAKE3 block. Its final
//! compression sees the 256-bit key `k_out` plus the 512-bit block minus the fixed
//! 8-byte `DOM_TAG` prefix -- a **704-bit state** against a 520-bit output. The
//! tag is therefore output-bound: the second-key target is `2^-520` per candidate,
//! `2^-264` expected over the `2^256` key space. The attacker-chosen CMT-3 is
//! **not** the `2^260` output birthday: the joint outer map is graded. Collide
//! `(k_out, enc_seed[0..24])` (448 bits, birthday `2^224`), then find the linked
//! message whose inner digest `X` equals the first opening's `X` (a 256-bit
//! target, `2^256`); total `~2^256`, tying v0.4. The `2^260` figure was only the
//! generic 520-bit output-collision upper-bound term, not a CMT-3 attack cost.
//! Binding only `enc_seed[0..24]` is
//! deliberate: it is enough to break v0.4's empty-message shortcut while keeping
//! the input in one block; the full 32-byte seed keys the KDF, which is what binds
//! the keystream material (`SECURITY-ANALYSIS.md` §4.5, §4.15;
//! `tools/tag_state.py`). The assumption list is A1 (ChaCha20 **message keystream only**), A3
//! (keyed BLAKE3, input direction), A3′ (keyed BLAKE3, hidden-key material second-key guard on
//! the 512-bit pair; not a target route here, because the tag also binds `enc_seed[0..24]` and a
//! pair match alone does not produce it), **A7-tag** (the tag-map target
//! instance of §2, which binds the target here) and A6 (chosen-key collision
//! resistance for the commitment games; the `2^260` generic output-collision term
//! is an upper bound, not tight, because the graded attack reaches `~2^256`).
//!
//! HChaCha20 is not used, so the v0.3 counter-0 derivation/keystream coincidence
//! (§4.1) does not exist here: the only ChaCha20 use is the message keystream, so
//! there is no second counter-0 use to coincide with. The master key is the BLAKE3
//! key in every material call; it is never a value inside a hash message.
//!
//! # API and wire format
//!
//! Like v0.5, this revision provides the full v0.3 entry-point set: allocating
//! [`encrypt`]/[`decrypt`], in-place detached [`encrypt_in_place_detached`]/
//! [`decrypt_in_place_detached`], and the bounded decrypt wrappers. Under `ultra`
//! the independent witness is cross-checked on all four — `encrypt`, `decrypt` and both
//! in-place entry points — exactly where v0.3 cross-checks it, and on the encryption side
//! over the ciphertext as well as the tag.
//!
//! The tags and ciphertexts are **not interchangeable** with v0.3, v0.4 or v0.5
//! for the same `(K, N, A, M)`: the derived material and the outer tag input
//! differ. The lengths are unchanged.

use subtle::ConstantTimeEq;

use alloc::vec::Vec;

use crate::{
    alloc_zeroed, blake3_keyed_multi, chacha20_apply, chacha20_keystream, check_lengths,
    derive_enc, Error, Input, Plaintext, DOM_PRE, DOM_TAG, NONCE_LEN, TAG_LEN,
};

/// Domain for `k_in = B3(K, DOM_KIN ‖ N)`.
pub const DOM_KIN: [u8; 8] = *b"XSIV-KIN";
/// Domain for `k_out = B3(K, DOM_KOUT ‖ N)`.
pub const DOM_KOUT: [u8; 8] = *b"XSIV-KOU";
/// Domain for `enc_seed = B3(K, DOM_SEED ‖ N)`.
pub const DOM_SEED: [u8; 8] = *b"XSIV-SED";

/// Derive the three 256-bit material values directly from the master key.
///
/// All three are 32-byte outputs of one keyed-BLAKE3 family at pairwise distinct
/// 8-byte domains, with the full 24-byte nonce in the input. No HChaCha20 and no
/// ChaCha20 block-function key material is involved; the master key is the BLAKE3
/// key, never a value inside a hash message.
fn derive_material(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    k_in: &mut [u8; 32],
    k_out: &mut [u8; 32],
    enc_seed: &mut [u8; 32],
) {
    let mut input = [0u8; 8 + NONCE_LEN];
    input[8..].copy_from_slice(nonce);

    input[0..8].copy_from_slice(&DOM_KIN);
    blake3_keyed_multi(key, &[&input], k_in);

    input[0..8].copy_from_slice(&DOM_KOUT);
    blake3_keyed_multi(key, &[&input], k_out);

    input[0..8].copy_from_slice(&DOM_SEED);
    blake3_keyed_multi(key, &[&input], enc_seed);
}

/// The 65-byte tag with `enc_seed[0..24]` bound into a one-block outer input:
/// `B3(k_out, DOM_TAG ‖ enc_seed[0..24] ‖ B3(k_in, DOM_PRE ‖ … ‖ A ‖ M))`.
fn compute_tag(
    k_in: &[u8; 32],
    k_out: &[u8; 32],
    enc_seed: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    msg: &[u8],
) -> [u8; TAG_LEN] {
    let mut head = [0u8; 8 + NONCE_LEN + 16];
    head[0..8].copy_from_slice(&DOM_PRE);
    head[8..8 + NONCE_LEN].copy_from_slice(nonce);
    head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());

    let mut inner = [0u8; 32];
    blake3_keyed_multi(k_in, &[&head, aad, msg], &mut inner);

    let mut outer = [0u8; 8 + 24 + 32];
    outer[0..8].copy_from_slice(&DOM_TAG);
    outer[8..8 + 24].copy_from_slice(&enc_seed[..24]);
    outer[8 + 24..].copy_from_slice(&inner);

    let mut tag = [0u8; TAG_LEN];
    blake3_keyed_multi(k_out, &[&outer], &mut tag);

    crate::zeroize_array(&mut inner);
    crate::zeroize_array(&mut outer);
    tag
}

/// Encrypt under v0.6, returning `(ciphertext, tag)`.
///
/// The buffer is allocated before any key material exists, for the same reason as
/// the default `encrypt`: an [`Error::AllocationFailed`] must not return through
/// live secrets.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] if an input exceeds
/// [`crate::MAX_MSG_SIZE`]; [`Error::AllocationFailed`] if the ciphertext buffer cannot
/// be allocated. Under `ultra`, [`Error::AuthenticationFailed`] if the independent
/// witness disagrees with the tag computation.
#[must_use = "the returned ciphertext and tag must be handled"]
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), Error> {
    check_lengths(plaintext.len(), aad.len())?;
    let mut ciphertext = alloc_zeroed(plaintext.len())?;
    // The witness's own ciphertext buffer, allocated before any key material exists:
    // an allocation refusal must not return through live secrets.
    #[cfg(feature = "ultra")]
    let mut witness_ciphertext = alloc_zeroed(plaintext.len())?;

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);

    // `mut` is needed only under `ultra`, whose rejection paths wipe the tag.
    #[allow(unused_mut)]
    let mut tag = compute_tag(&k_in, &k_out, &enc_seed, nonce, aad, plaintext);

    #[cfg(feature = "ultra")]
    {
        let mut witness_tag =
            crate::witness::encrypt_v06(key, nonce, aad, plaintext, &mut witness_ciphertext);
        let agree: subtle::Choice = witness_tag.ct_eq(&tag);
        let agree2: subtle::Choice = crate::ct_eq_independent(&witness_tag, &tag);
        crate::zeroize_array(&mut witness_tag);

        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        crate::accept_or_reject(agree, agree2, &mut decision0, &mut decision1);
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut tag);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        if decision1.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut tag);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
    }

    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);

    chacha20_keystream(&enc_key, 0, &enc_nonce, plaintext, &mut ciphertext);

    // The witness's ciphertext must equal the one just produced; a fault in
    // `derive_enc` or in the keystream leaves the tag right and the ciphertext wrong.
    #[cfg(feature = "ultra")]
    {
        let ct_agree: subtle::Choice = witness_ciphertext.as_slice().ct_eq(ciphertext.as_slice());
        let ct_agree2: subtle::Choice =
            crate::ct_eq_independent_slice(&witness_ciphertext, &ciphertext);
        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        crate::accept_or_reject(ct_agree, ct_agree2, &mut decision0, &mut decision1);
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            crate::zeroize_slice(&mut ciphertext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        if decision1.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            crate::zeroize_slice(&mut ciphertext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        crate::zeroize_slice(&mut witness_ciphertext);
    }

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::scrub_stack();

    Ok((ciphertext, tag))
}

/// Encrypt `buffer` in place, returning the detached tag.
///
/// Under `ultra` the witness recomputes the whole encryption from a copy of the
/// plaintext taken before any key material exists, and must agree on both the tag
/// and the ciphertext this call wrote; on disagreement the caller's buffer is wiped
/// and `AuthenticationFailed` is returned.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] before any key material exists,
/// [`Error::AllocationFailed`] for the witness buffers under `ultra`, or
/// [`Error::AuthenticationFailed`] if the witness disagrees.
#[must_use = "the returned tag must be handled"]
pub fn encrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    check_lengths(buffer.len(), aad.len())?;

    // The witness needs the plaintext, which this entry point overwrites in place, so
    // the copy is taken before any key material exists.
    #[cfg(feature = "ultra")]
    let mut witness_plaintext = alloc_zeroed(buffer.len())?;
    #[cfg(feature = "ultra")]
    let mut witness_ciphertext = alloc_zeroed(buffer.len())?;
    // Both buffers exist before the copy is filled: while the second allocation is
    // outstanding `witness_plaintext` holds nothing but zeros, so a refusal drops no
    // plaintext on the floor.
    #[cfg(feature = "ultra")]
    witness_plaintext.copy_from_slice(buffer);

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    // `mut` is needed only under `ultra`, whose rejection path wipes the tag.
    #[allow(unused_mut)]
    let mut tag = compute_tag(&k_in, &k_out, &enc_seed, nonce, aad, buffer);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);

    chacha20_apply(&enc_key, 0, &enc_nonce, &Input::InPlace, buffer);

    #[cfg(feature = "ultra")]
    {
        let mut witness_tag = crate::witness::encrypt_v06(
            key,
            nonce,
            aad,
            &witness_plaintext,
            &mut witness_ciphertext,
        );
        let tag_agree: subtle::Choice = witness_tag.ct_eq(&tag);
        let tag_agree2: subtle::Choice = crate::ct_eq_independent(&witness_tag, &tag);
        let ct_agree: subtle::Choice = witness_ciphertext.as_slice().ct_eq(buffer);
        let ct_agree2: subtle::Choice = crate::ct_eq_independent_slice(&witness_ciphertext, buffer);
        crate::zeroize_array(&mut witness_tag);

        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        crate::accept_or_reject(
            tag_agree & ct_agree,
            tag_agree2 & ct_agree2,
            &mut decision0,
            &mut decision1,
        );
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            crate::zeroize_slice(buffer);
            crate::zeroize_slice(&mut witness_plaintext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        if decision1.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            crate::zeroize_slice(buffer);
            crate::zeroize_slice(&mut witness_plaintext);
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        crate::zeroize_slice(&mut witness_plaintext);
        crate::zeroize_slice(&mut witness_ciphertext);
    }

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::scrub_stack();

    Ok(tag)
}

/// Decrypt under v0.6, verifying the tag.
///
/// The plaintext is never exposed on a verification failure; the buffer is wiped
/// on every rejection path. The two-gate decision is the same `hardened` shape as
/// the default API.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] / [`Error::AllocationFailed`]
/// before any key material exists, or [`Error::AuthenticationFailed`] once the tag
/// attempt has run.
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Plaintext, Error> {
    check_lengths(ciphertext.len(), aad.len())?;
    let mut plaintext = alloc_zeroed(ciphertext.len())?;
    #[cfg(feature = "ultra")]
    let mut witness_plaintext = alloc_zeroed(ciphertext.len())?;

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);

    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, tag, &mut enc_key, &mut enc_nonce);

    chacha20_keystream(&enc_key, 0, &enc_nonce, ciphertext, &mut plaintext);

    let mut computed_tag = compute_tag(&k_in, &k_out, &enc_seed, nonce, aad, &plaintext);

    // dual-mac: an independent recomputation that must agree with both the
    // computed tag and the received one, so a fault that pins the first
    // derivation to a constant cannot satisfy both gates at once. Same measure
    // as the default API's decrypt.
    #[cfg(feature = "dual-mac")]
    let mut recomputed_tag = {
        // The second derivation must be a *second* derivation. Two identical calls with
        // identical arguments are exactly what an optimizer is entitled to merge, and the gate
        // below already argues — and pays — for that with a volatile re-read. Nothing
        // equivalent protected this call: it was not merged only because `compute_tag` wipes
        // through `write_volatile`, which makes it impure, and that is a property of a side
        // effect rather than of this design. A refactor that moved those wipes out of the
        // derivation would let the optimizer fold this call into the first one and reduce
        // `dual-mac` to a no-op, with every test still green. Re-reading one key-derived input
        // through volatile forbids the merge the same way the gate's re-read does: a volatile
        // access is one the language requires to happen, so the two calls are no longer the
        // same expression and the optimizer may not assume the second sees what the first saw.
        //
        // SAFETY: `k_in` is a live local, initialised and aligned for a `[u8; 32]` read for
        // the whole statement; nothing writes through the pointer, and a volatile read of live
        // memory has no effect beyond being the read itself.
        let mut k_in_copy = unsafe { core::ptr::read_volatile(&k_in) };
        let recomputed = compute_tag(&k_in_copy, &k_out, &enc_seed, nonce, aad, &plaintext);
        crate::zeroize_array(&mut k_in_copy);
        recomputed
    };

    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag =
            crate::witness::decrypt_v06(key, nonce, aad, ciphertext, tag, &mut witness_plaintext);
        let agree = witness_tag.ct_eq(&computed_tag)
            & witness_plaintext.as_slice().ct_eq(plaintext.as_slice());
        crate::zeroize_array(&mut witness_tag);
        crate::zeroize_slice(&mut witness_plaintext);
        agree
    };
    #[cfg(all(not(feature = "ultra"), feature = "hardened"))]
    let witness_ok: subtle::Choice = subtle::Choice::from(1);

    #[cfg(feature = "hardened")]
    let gates = {
        let first = computed_tag.ct_eq(tag) & tag.ct_eq(&computed_tag);

        // SAFETY: `computed_tag` is a live local, initialised and aligned for a
        // `[u8; TAG_LEN]` read for the whole statement; nothing writes through the
        // pointer, and a volatile read of live memory has no effect beyond the read.
        let mut computed_tag_copy = unsafe { core::ptr::read_volatile(&computed_tag) };
        // SAFETY: as above, for the caller's reference: `tag` is a live `&[u8;
        // TAG_LEN]` and this only reads through it, so aliasing rules hold.
        let mut tag_copy = unsafe { core::ptr::read_volatile(tag) };
        let gate_pair = crate::second_gate_comparison(&computed_tag_copy, &tag_copy) & witness_ok;
        #[cfg(feature = "dual-mac")]
        let second = gate_pair & recomputed_tag.ct_eq(&computed_tag) & recomputed_tag.ct_eq(tag);
        #[cfg(not(feature = "dual-mac"))]
        let second = gate_pair;
        crate::zeroize_array(&mut computed_tag_copy);
        crate::zeroize_array(&mut tag_copy);
        (first, second)
    };
    #[cfg(not(feature = "hardened"))]
    let auth_ok = computed_tag.ct_eq(tag);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut computed_tag);
    #[cfg(feature = "dual-mac")]
    crate::zeroize_array(&mut recomputed_tag);

    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    #[cfg(not(feature = "hardened"))]
    crate::accept_or_reject(auth_ok, auth_ok, &mut decision0, &mut decision1);
    #[cfg(feature = "hardened")]
    crate::accept_or_reject(gates.0, gates.1, &mut decision0, &mut decision1);

    if decision0.is_err() {
        crate::zeroize_slice(&mut plaintext);
        return Err(Error::AuthenticationFailed);
    }
    if decision1.is_err() {
        crate::zeroize_slice(&mut plaintext);
        return Err(Error::AuthenticationFailed);
    }
    Ok(Plaintext(plaintext))
}

/// Decrypt `buffer` in place, verifying the detached tag.
///
/// On failure the buffer is zeroized, including on the length and allocation
/// failures that return before anything is written; the contract is the same as
/// the default API's in-place decrypt.
pub fn decrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    if let Err(e) = check_lengths(buffer.len(), aad.len()) {
        crate::zeroize_slice(buffer);
        return Err(e);
    }

    #[cfg(feature = "ultra")]
    let mut witness_ciphertext = match alloc_zeroed(buffer.len()) {
        Ok(v) => v,
        Err(e) => {
            crate::zeroize_slice(buffer);
            return Err(e);
        }
    };
    #[cfg(feature = "ultra")]
    let mut witness_plaintext = match alloc_zeroed(buffer.len()) {
        Ok(v) => v,
        Err(e) => {
            crate::zeroize_slice(buffer);
            return Err(e);
        }
    };

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, tag, &mut enc_key, &mut enc_nonce);

    #[cfg(feature = "ultra")]
    witness_ciphertext.copy_from_slice(buffer);

    chacha20_apply(&enc_key, 0, &enc_nonce, &Input::InPlace, buffer);

    let mut computed_tag = compute_tag(&k_in, &k_out, &enc_seed, nonce, aad, buffer);

    // dual-mac: as in decrypt, an independent recomputation that must agree
    // with both the computed tag and the received one.
    #[cfg(feature = "dual-mac")]
    let mut recomputed_tag = {
        // The second derivation must be a *second* derivation. Two identical calls with
        // identical arguments are exactly what an optimizer is entitled to merge, and the gate
        // below already argues — and pays — for that with a volatile re-read. Nothing
        // equivalent protected this call: it was not merged only because `compute_tag` wipes
        // through `write_volatile`, which makes it impure, and that is a property of a side
        // effect rather than of this design. A refactor that moved those wipes out of the
        // derivation would let the optimizer fold this call into the first one and reduce
        // `dual-mac` to a no-op, with every test still green. Re-reading one key-derived input
        // through volatile forbids the merge the same way the gate's re-read does: a volatile
        // access is one the language requires to happen, so the two calls are no longer the
        // same expression and the optimizer may not assume the second sees what the first saw.
        //
        // SAFETY: `k_in` is a live local, initialised and aligned for a `[u8; 32]` read for
        // the whole statement; nothing writes through the pointer, and a volatile read of live
        // memory has no effect beyond being the read itself.
        let mut k_in_copy = unsafe { core::ptr::read_volatile(&k_in) };
        let recomputed = compute_tag(&k_in_copy, &k_out, &enc_seed, nonce, aad, buffer);
        crate::zeroize_array(&mut k_in_copy);
        recomputed
    };

    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag = crate::witness::decrypt_v06(
            key,
            nonce,
            aad,
            &witness_ciphertext,
            tag,
            &mut witness_plaintext,
        );
        let agree = witness_tag.ct_eq(&computed_tag) & witness_plaintext.ct_eq(buffer);
        crate::zeroize_array(&mut witness_tag);
        crate::zeroize_slice(&mut witness_plaintext);
        // witness_ciphertext is a copy of the caller's public ciphertext; it is
        // wiped with the rest for uniformity, as the default API does.
        crate::zeroize_slice(&mut witness_ciphertext);
        agree
    };
    #[cfg(all(not(feature = "ultra"), feature = "hardened"))]
    let witness_ok: subtle::Choice = subtle::Choice::from(1);

    #[cfg(feature = "hardened")]
    let gates = {
        let first = computed_tag.ct_eq(tag) & tag.ct_eq(&computed_tag);
        // SAFETY: as in `decrypt`.
        let mut computed_tag_copy = unsafe { core::ptr::read_volatile(&computed_tag) };
        // SAFETY: as in `decrypt`.
        let mut tag_copy = unsafe { core::ptr::read_volatile(tag) };
        let gate_pair = crate::second_gate_comparison(&computed_tag_copy, &tag_copy) & witness_ok;
        #[cfg(feature = "dual-mac")]
        let second = gate_pair & recomputed_tag.ct_eq(&computed_tag) & recomputed_tag.ct_eq(tag);
        #[cfg(not(feature = "dual-mac"))]
        let second = gate_pair;
        crate::zeroize_array(&mut computed_tag_copy);
        crate::zeroize_array(&mut tag_copy);
        (first, second)
    };
    #[cfg(not(feature = "hardened"))]
    let auth_ok = computed_tag.ct_eq(tag);

    crate::zeroize_array(&mut k_in);
    crate::zeroize_array(&mut k_out);
    crate::zeroize_array(&mut enc_seed);
    crate::zeroize_array(&mut enc_key);
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut computed_tag);
    #[cfg(feature = "dual-mac")]
    crate::zeroize_array(&mut recomputed_tag);
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    #[cfg(not(feature = "hardened"))]
    crate::accept_or_reject(auth_ok, auth_ok, &mut decision0, &mut decision1);
    #[cfg(feature = "hardened")]
    crate::accept_or_reject(gates.0, gates.1, &mut decision0, &mut decision1);

    if decision0.is_err() {
        crate::zeroize_slice(buffer);
        return Err(Error::AuthenticationFailed);
    }
    if decision1.is_err() {
        crate::zeroize_slice(buffer);
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// [`decrypt`] with an allocation bound checked before the buffer is allocated.
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt_bounded(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
    max_len: usize,
) -> Result<Plaintext, Error> {
    if ciphertext.len() > max_len {
        return Err(Error::MessageTooLong);
    }
    decrypt(key, nonce, aad, ciphertext, tag)
}

/// [`decrypt_bounded`] with a separate AAD limit, both checked before allocation.
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt_bounded_with_aad(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
    max_len: usize,
    max_aad: usize,
) -> Result<Plaintext, Error> {
    if aad.len() > max_aad {
        return Err(Error::AadTooLong);
    }
    decrypt_bounded(key, nonce, aad, ciphertext, tag, max_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v06_domains_are_fixed_width_and_distinct() {
        let domains = [
            DOM_KIN,
            DOM_KOUT,
            DOM_SEED,
            DOM_PRE,
            DOM_TAG,
            crate::DOM_ENC,
        ];
        for d in domains {
            assert_eq!(d.len(), 8);
        }
        for i in 0..domains.len() {
            for j in (i + 1)..domains.len() {
                assert_ne!(domains[i], domains[j], "domains {i} and {j} coincide");
            }
        }
    }

    #[test]
    fn empty_message_tag_binds_the_seed_prefix() {
        // v0.6's point: an empty ciphertext no longer bypasses enc_seed, and the
        // one-block input binds exactly enc_seed[0..24]. Bytes 24..32 key the KDF
        // instead, so they must not move the tag.
        let k_in = [0x11u8; 32];
        let k_out = [0x22u8; 32];
        let nonce = [0x33u8; NONCE_LEN];
        let aad = b"empty-message aad";
        let seed_a = [0x44u8; 32];

        let ta = compute_tag(&k_in, &k_out, &seed_a, &nonce, aad, &[]);

        let mut seed_b = seed_a;
        seed_b[0] ^= 1;
        let tb = compute_tag(&k_in, &k_out, &seed_b, &nonce, aad, &[]);
        assert_ne!(ta, tb, "the tag must bind enc_seed[0..24]");

        let mut seed_c = seed_a;
        seed_c[24] ^= 1;
        let tc = compute_tag(&k_in, &k_out, &seed_c, &nonce, aad, &[]);
        assert_eq!(tc, ta, "the tag must not bind enc_seed[24..32]");
    }

    #[test]
    fn v06_round_trip_tamper_and_in_place() {
        let key = [0x42u8; 32];
        let nonce = [0x55u8; NONCE_LEN];
        let aad = b"v0.6 aad";
        let msg = b"v0.6 message";

        let (ct, tag) = encrypt(&key, &nonce, aad, msg).unwrap();
        assert_eq!(decrypt(&key, &nonce, aad, &ct, &tag).unwrap(), msg);

        let mut in_place = msg.to_vec();
        let tag2 = encrypt_in_place_detached(&key, &nonce, aad, &mut in_place).unwrap();
        assert_eq!(in_place, ct);
        assert_eq!(tag2, tag);
        decrypt_in_place_detached(&key, &nonce, aad, &mut in_place, &tag2).unwrap();
        assert_eq!(in_place, msg);

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert_eq!(
            decrypt(&key, &nonce, aad, &ct, &bad_tag),
            Err(Error::AuthenticationFailed)
        );

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        assert_eq!(
            decrypt(&key, &nonce, aad, &bad_ct, &tag),
            Err(Error::AuthenticationFailed)
        );

        assert_eq!(
            decrypt(&key, &nonce, b"other aad", &ct, &tag),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn bounded_wrappers_refuse_before_allocating() {
        let key = [0x01u8; 32];
        let nonce = [0x02u8; NONCE_LEN];
        let (ct, tag) = encrypt(&key, &nonce, b"aad", b"hello").unwrap();
        assert_eq!(
            decrypt_bounded(&key, &nonce, b"aad", &ct, &tag, 4),
            Err(Error::MessageTooLong)
        );
        assert_eq!(
            decrypt_bounded_with_aad(&key, &nonce, b"aad", &ct, &tag, 64, 2),
            Err(Error::AadTooLong)
        );
        assert_eq!(
            decrypt_bounded_with_aad(&key, &nonce, b"aad", &ct, &tag, 64, 3)
                .unwrap()
                .as_slice(),
            b"hello"
        );
    }
}
