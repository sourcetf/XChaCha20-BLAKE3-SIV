//! Revision v0.4: the direct-material variant that removes HChaCha20 and A2/A2′.
//!
//! This module is additive and gated on the `v04` feature; the default `v0.6` API in
//! the crate root is unchanged. It implements the alternative analysed in
//! `SECURITY-ANALYSIS.md` §4.11:
//!
//! ```text
//! k_in     = B3(K, DOM_KIN  ‖ N, 32)
//! k_out    = B3(K, DOM_KOUT ‖ N, 32)
//! enc_seed = B3(K, DOM_SEED ‖ N, 32)
//! X = B3(k_in,  DOM_PRE ‖ N ‖ ⟨|A|⟩ ‖ ⟨|M|⟩ ‖ A ‖ M)
//! T = B3(k_out, DOM_TAG ‖ X)                       (65 bytes)
//! (enc_key, enc_nonce) = B3(enc_seed, DOM_ENC ‖ T) (32 + 12 bytes)
//! C = M ⊕ ChaCha20(enc_key, enc_nonce)
//! ```
//!
//! HChaCha20 is not used, so A2 (the nonce-direction HChaCha20 PRF) and A2′ (its
//! hidden-key subkey preimage property) are gone from this variant's
//! assumption list. The key-direction property the target commitment needs does
//! **not** disappear: it is restated on BLAKE3 as **A3′** (the hidden-key
//! material second-key guard on the 512-bit `(k_in, k_out)` pair; a complete
//! route for the empty ciphertext, a guard otherwise; `SECURITY-ANALYSIS.md` §2).
//! The assumption list
//! is A1 (ChaCha20's **message keystream only**), A3 (keyed BLAKE3, including the tree and XOF
//! reductions of §2.1), A3′ (BLAKE3's hidden-key material second-key guard),
//! **A7-tag** (the tag-map target instance of §2,
//! which binds the target at every length) and A6 (chosen-key
//! collision resistance for the commitment games), with A6⁺ — its 512-bit joint
//! outer-map instance, not a separate assumption — for the tight CMT-3 bound. The target commitment's
//! binding object is
//! the tag's effective state `(k_out, X)` — 512 bits — not the 256-bit `subkey`: a
//! candidate key that reproduces that state opens the ciphertext; the target is
//! `2^-512` per candidate for **every** ciphertext length (expected `2^-256` second
//! keys over the key space; the per-candidate inverse `2^512` is outside that
//! space and is not an available attack). For an empty ciphertext the same state
//! reduces to the `(k_in, k_out)` pair (`enc_seed` is unused), so A3′ supplies an
//! equal `2^-512` route there; a
//! non-empty one does not need `k_in` to match, because `X` is a target the
//! candidate's own inner hash can hit — that is the A7-tag half, and there A3′ is
//! only a guard. A3′ carries the pair inequality only; the dominated 768-bit
//! full-material inequality is not assumed. The 65-byte width
//! does not lower this. See §4.11 for the full comparison
//! and the wire-format cost.
//!
//! # Scope of this module
//!
//! The full entry-point set is provided — allocating [`encrypt`]/[`decrypt`], in-place
//! detached [`encrypt_in_place_detached`]/[`decrypt_in_place_detached`] and the bounded
//! decrypt wrappers — with the same fail-closed two-gate decision as the default API under
//! `hardened`. The `ultra` witness *is* wired into all four: `witness::decrypt_v04` and
//! `witness::encrypt_v04` recompute this revision independently (three domain-separated
//! keyed-BLAKE3 material calls plus the v0.3 two-level tag, and on the encryption side
//! the ciphertext as well as the tag) and their agreement is required before a plaintext
//! is returned or a ciphertext is emitted. The bounded entry points (`decrypt_bounded`,
//! `decrypt_bounded_with_aad`) are provided, so a v0.4 caller can cap the plaintext
//! allocation before it is made rather than relying on the 2^38 message bound alone.
//!
//! The tags and ciphertexts are **not** interchangeable with v0.3 for the same
//! `(K, N, A, M)`: the derived material differs. The lengths are unchanged.

use subtle::ConstantTimeEq;

use alloc::vec::Vec;

use crate::{
    alloc_zeroed, blake3_keyed_multi, chacha20_apply, chacha20_keystream, check_lengths,
    derive_enc, derive_tag, Error, Input, Plaintext, NONCE_LEN, TAG_LEN,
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

/// Encrypt under v0.4, returning `(ciphertext, tag)`.
///
/// **Weaker commitment than the default v0.6:** v0.4's outer tag is
/// `DOM_TAG ‖ X` and does not bind `enc_seed`, so it has the empty-message
/// `(k_in, k_out)` route and is not recommended for new data.
///
/// The buffer is allocated before any key material exists, for the same reason as
/// the default `encrypt`: an [`Error::AllocationFailed`] must not return through
/// live secrets.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] if an input exceeds
/// [`crate::MAX_MSG_SIZE`]; [`Error::AllocationFailed`] if the ciphertext buffer cannot
/// be allocated.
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
    let mut tag = derive_tag(&k_in, &k_out, nonce, aad, plaintext);

    // The `ultra` witness: an independent recomputation of the tag that must agree with
    // this one before anything is emitted. Same shape as `v0.5`/`v0.6`: two comparisons
    // with different fold shapes, two slots pre-set to rejection, accept as the
    // fall-through of both.

    #[cfg(feature = "ultra")]
    {
        let mut witness_tag =
            crate::witness::encrypt_v04(key, nonce, aad, plaintext, &mut witness_ciphertext);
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

/// Decrypt under v0.4, verifying the tag.
///
/// The plaintext is never exposed on a verification failure; the buffer is wiped
/// on every rejection path. The two-gate decision is the same `hardened` shape as
/// the default API: two recomputations with different comparison shapes, two slots
/// pre-set to rejection, and accepting as the fall-through of both checks.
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
    // Allocated before any key material exists, so an allocation refusal returns
    // without a derived key in reach -- the same ordering as the v0.3/v0.5 paths.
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

    let mut computed_tag = derive_tag(&k_in, &k_out, nonce, aad, &plaintext);

    // The `ultra` witness recomputes the whole decryption independently and must agree
    // on both the recovered plaintext and the tag.
    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag =
            crate::witness::decrypt_v04(key, nonce, aad, ciphertext, tag, &mut witness_plaintext);
        let agree = witness_tag.ct_eq(&computed_tag)
            & witness_plaintext.as_slice().ct_eq(plaintext.as_slice());
        crate::zeroize_array(&mut witness_tag);
        crate::zeroize_slice(&mut witness_plaintext);
        agree
    };
    #[cfg(all(not(feature = "ultra"), feature = "hardened"))]
    let witness_ok: subtle::Choice = subtle::Choice::from(1);

    // `dual-mac`: an independent recomputation that must agree with both the
    // computed tag and the received one, so a fault that pins the first
    // derivation to a constant cannot satisfy both gates at once. Same measure
    // as the default API's `decrypt`.
    #[cfg(feature = "dual-mac")]
    let mut recomputed_tag = {
        // The second derivation must be a *second* derivation. Two identical calls with
        // identical arguments are exactly what an optimizer is entitled to merge, and the gate
        // below already argues — and pays — for that with a volatile re-read. Nothing
        // equivalent protected this call: it was not merged only because `derive_tag` wipes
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
        let recomputed = derive_tag(&k_in_copy, &k_out, nonce, aad, &plaintext);
        crate::zeroize_array(&mut k_in_copy);
        recomputed
    };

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
    #[allow(unused_mut)]
    let mut tag = derive_tag(&k_in, &k_out, nonce, aad, buffer);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);

    chacha20_apply(&enc_key, 0, &enc_nonce, &Input::InPlace, buffer);

    #[cfg(feature = "ultra")]
    {
        let mut witness_tag = crate::witness::encrypt_v04(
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

/// Decrypt `buffer` in place, verifying the detached tag.
///
/// On failure the buffer is zeroized, including on the length and allocation
/// failures that return before anything is written.
#[must_use = "the decrypted buffer must be handled"]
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

    let mut computed_tag = derive_tag(&k_in, &k_out, nonce, aad, buffer);

    #[cfg(feature = "dual-mac")]
    let mut recomputed_tag = {
        // The second derivation must be a *second* derivation. Two identical calls with
        // identical arguments are exactly what an optimizer is entitled to merge, and the gate
        // below already argues — and pays — for that with a volatile re-read. Nothing
        // equivalent protected this call: it was not merged only because `derive_tag` wipes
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
        let recomputed = derive_tag(&k_in_copy, &k_out, nonce, aad, buffer);
        crate::zeroize_array(&mut k_in_copy);
        recomputed
    };

    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag = crate::witness::decrypt_v04(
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
        crate::zeroize_slice(&mut witness_ciphertext);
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
    fn empty_message_tag_is_independent_of_enc_seed() {
        // Why the target commitment is 2^512 and not 2^520: for an empty
        // message the KDF/keystream is never touched, so the tag is a function
        // of (k_in, k_out) alone. A candidate key that reproduces that 512-bit
        // pair opens the empty ciphertext whatever its enc_seed is.
        let key = [0x11u8; 32];
        let nonce = [0x22u8; NONCE_LEN];
        let aad = b"empty-message aad";
        let (mut k_in, mut k_out, mut seed) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        derive_material(&key, &nonce, &mut k_in, &mut k_out, &mut seed);
        let manual = crate::derive_tag(&k_in, &k_out, &nonce, aad, &[]);
        let (ct, tag) = encrypt(&key, &nonce, aad, &[]).unwrap();
        assert!(ct.is_empty());
        // The tag is the pair-only derivation: if v0.4 ever bound `enc_seed` into
        // the tag, this would no longer equal `derive_tag(k_in, k_out, ...)`.
        assert_eq!(tag, manual);
    }

    #[test]
    fn v04_domains_are_fixed_width_and_distinct() {
        let domains = [
            DOM_KIN,
            DOM_KOUT,
            DOM_SEED,
            crate::DOM_PRE,
            crate::DOM_TAG,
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
    fn v04_round_trip_and_tamper() {
        let key = [0x42u8; 32];
        let nonce = [0x55u8; NONCE_LEN];
        let aad = b"v0.4 aad";
        let msg = b"v0.4 message";

        let (ct, tag) = encrypt(&key, &nonce, aad, msg).unwrap();
        let pt = decrypt(&key, &nonce, aad, &ct, &tag).unwrap();
        assert_eq!(pt, msg);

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
}
