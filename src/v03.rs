//! The `v0.3` construction: the crate's original default, still compiled and still
//! tested, but no longer the default (see the crate root's re-exports).
//!
//! It moved here so that the crate root can hand its entry-point names to the newest
//! revision without a second copy of anything: `v0.6` is the default now, and this module
//! is what `--no-default-features` (or an explicit `v03::` path) reaches. The wire
//! format, guards, wipes and witness cross-checks are unchanged; only the module path
//! and import spelling moved, and the guards now read this file too.

use alloc::vec::Vec;

use subtle::ConstantTimeEq;

// The two keystream primitives are *not* imported by name: `construction_inventory`'s
// `the_counted_primitives_are_never_taken_as_values` rejects a reference that is not a
// call, and an import is exactly that. They are called through `crate::` instead, the way
// this code called them when it lived in the crate root.
use crate::{
    accept_or_reject, alloc_zeroed, check_lengths, derive_enc, derive_material, derive_tag, Error,
    Input, Plaintext, NONCE_LEN, TAG_LEN,
};

// The witness module is imported under its bare name so the call sites read the same way
// they did in the crate root (`witness::decrypt(...)`), which is what
// `decision_scope`'s binding-shape guard looks for.
#[cfg(feature = "ultra")]
use crate::witness;

// Each of these is used only where its own `cfg` compiles the code that calls it, so the
// import is gated the same way -- an ungated import would be an unused-import warning in
// the configuration that does not reach it.
#[cfg(feature = "hardened")]
use crate::second_gate_comparison;
#[cfg(feature = "ultra")]
use crate::{ct_eq_independent, ct_eq_independent_slice};

/// Encrypt `plaintext` under `(key, nonce, aad)`, returning `(ciphertext, tag)`.
///
/// SIV construction: the tag is computed first, and the per-message encryption
/// key and nonce are derived from it.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] if an input exceeds
/// [`crate::MAX_MSG_SIZE`]; [`Error::AllocationFailed`] if the ciphertext buffer cannot be
/// allocated. Under `ultra`, [`Error::AuthenticationFailed`] if the independent witness
/// disagrees with the tag computation — a fault-detection path, never a property of the
/// caller's input.
#[must_use = "the returned ciphertext and tag must be handled"]
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), Error> {
    check_lengths(plaintext.len(), aad.len())?;

    // The buffer is allocated *first*, before any key material exists: this length is the
    // caller's, so the allocation is the one step that can fail, and taking it here means
    // the `?` cannot return through live secrets. (It did: with the derivation first, an
    // `AllocationFailed` left `k_in`, `k_out`, `enc_seed`, `enc_key` and `enc_nonce` in the
    // frame
    // -- on a path the error type explicitly invites the caller to retry, and which the
    // `ultra` stack scrub would have had to cover as well.)
    let mut ciphertext = alloc_zeroed(plaintext.len())?;
    // The witness's own ciphertext buffer, allocated before any key material exists for
    // the same reason the main one is: an allocation refusal must not return through
    // live secrets.
    #[cfg(feature = "ultra")]
    let mut witness_ciphertext = alloc_zeroed(plaintext.len())?;

    let mut k_in = [0u8; 32];
    let mut k_out = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    derive_material(key, nonce, &mut k_in, &mut k_out, &mut enc_seed);
    // `mut` is needed only under `ultra`, whose rejection paths wipe the tag; the allow
    // keeps the default build's `unused_mut` quiet.
    #[allow(unused_mut)]
    let mut tag = derive_tag(&k_in, &k_out, nonce, aad, plaintext);
    // `ultra`: the independent implementation must produce the same tag. A mismatch is a
    // rejection here rather than a ciphertext the peer will refuse -- and on *this* entry
    // point it is the only way to notice a fault in the tag computation on the sending side
    // at all. `encrypt_in_place_detached` sends too and now cross-checks the tag and the
    // ciphertext it wrote, so the sentence applies to both encryption entry points.
    //
    // The comparison is secret-derived (both operands are), so the branch on it goes through
    // `accept_or_reject` with the decrypt side's rather than standing here as an `if`: a
    // comparison-then-branch at this call site is precisely what the suppression file may not
    // cover, and `tools/ctgrind.sh --features ultra` reports it when it is written that way
    // (measured before this shape: 1 report, inside `encrypt`). What the caller branches on
    // below is a discriminant written as a *constant* by each arm of that function, so the
    // decision is the same one reviewed in `accept_or_reject` and nothing else is suppressed.
    #[cfg(feature = "ultra")]
    {
        // The witness tag is a secret-derived MAC, so it is named and wiped like every other
        // MAC copy in this file rather than left to `scrub_stack` alone.
        let mut witness_tag = witness::encrypt(key, nonce, aad, plaintext, &mut witness_ciphertext);
        let agree: subtle::Choice = witness_tag.ct_eq(&tag);
        // The second gate uses the independently shaped fold, not the same `subtle`
        // loop twice. Passing `agree` to both slots let a single skipped instruction
        // in the witness comparison set both gates at once, which is the exact
        // single-fault case the two gates exist to remove.
        let agree2: subtle::Choice = ct_eq_independent(&witness_tag, &tag);
        crate::zeroize_array(&mut witness_tag);
        // `witness_ciphertext` is kept for the comparison after the keystream below;
        // it is plaintext-derived, so it is wiped on every path out.
        // Two rejections written before the call and checked in series, the same fail-closed
        // shape as both decrypt entry points: a fault that skips the call, or corrupts one
        // outcome, leaves a rejection standing.
        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        // `black_box` makes both pre-sets observable. Without it LLVM sees that
        // `accept_or_reject` writes `out0` on both paths and deletes the `decision0`
        // store -- the release asm then carries only the `decision1` pre-set, so "two
        // rejections written before the call" holds in the source and not in the
        // machine code. An opaque use of the slot forces the initialisation before
        // the call at every optimisation level.
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        accept_or_reject(agree, agree2, &mut decision0, &mut decision1);
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            // The tag is secret-derived -- it is the KDF input for `enc_key`/`enc_nonce`
            // below -- so it is named and wiped with the derived keys on this path, not
            // left to `scrub_stack`.
            crate::zeroize_array(&mut tag);
            // The witness ciphertext is plaintext-derived, so it is wiped here; the
            // main `ciphertext` is not. That buffer comes from `alloc_zeroed` and
            // the keystream that would fill it runs *below* this return, so it is still
            // all zeros: a wipe here is `O(plaintext.len())` volatile stores on a path
            // that must never be taken, protecting nothing. A wipe is deliberately absent
            // here (and in the `decision1` arm below) rather than counted;
            // `tests/security.rs` pins the absence so re-adding it is
            // a decision rather than a hygiene reflex.
            crate::zeroize_slice(&mut witness_ciphertext);
            // `scrub_stack` is called on the *success* path below, after the last
            // derivation; this early return skips it, so the `witness::encrypt` frame
            // that just ran (it held the key and the tag it derived) is left in the region
            // the scrub exists to overwrite. Cheap (0.5-1 us) and only on a path that
            // should never be taken, so it is paid here too.
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
        if decision1.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut tag);
            // No main-`ciphertext` wipe: see the `decision0` arm above -- the buffer is
            // still all zeros here. The witness's own ciphertext is plaintext-derived.
            crate::zeroize_slice(&mut witness_ciphertext);
            crate::scrub_stack();
            return Err(Error::AuthenticationFailed);
        }
    }
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);

    crate::chacha20_keystream(&enc_key, 0, &enc_nonce, plaintext, &mut ciphertext);

    // The witness's own ciphertext must equal the one just produced. This is the half
    // of the cross-check that a tag comparison cannot see: a fault in `derive_enc` or in
    // the keystream leaves the tag correct and the ciphertext wrong, and the caller
    // would otherwise emit a ciphertext the peer refuses. Two gates again, with the
    // same pre-set-rejection shape, so a single fault cannot accept.
    #[cfg(feature = "ultra")]
    {
        let ct_agree: subtle::Choice = witness_ciphertext.as_slice().ct_eq(ciphertext.as_slice());
        let ct_agree2: subtle::Choice = ct_eq_independent_slice(&witness_ciphertext, &ciphertext);
        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        accept_or_reject(ct_agree, ct_agree2, &mut decision0, &mut decision1);
        if decision0.is_err() {
            crate::zeroize_array(&mut k_in);
            crate::zeroize_array(&mut k_out);
            crate::zeroize_array(&mut enc_seed);
            crate::zeroize_array(&mut enc_key);
            crate::zeroize_array(&mut enc_nonce);
            crate::zeroize_array(&mut tag);
            // Both ciphertext buffers hold plaintext-derived bytes at this point, so
            // both are wiped: unlike the tag-rejection path above (where the main
            // buffer is still all zeros) this one is reached after the keystream.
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
            // Both ciphertext buffers hold plaintext-derived bytes at this point, so
            // both are wiped: unlike the tag-rejection path above (where the main
            // buffer is still all zeros) this one is reached after the keystream.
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
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);

    crate::scrub_stack();

    Ok((ciphertext, tag))
}

/// Encrypt `buffer` in place, returning the detached tag.
///
/// **Under `ultra` this entry point cross-checks both the tag and the ciphertext it
/// wrote**, like the allocating [`encrypt`]: the witness recomputes the whole encryption
/// from a plaintext copy taken before the buffer is overwritten, and a disagreement is a
/// local rejection rather than a ciphertext the peer will refuse. The cost is the same
/// second full computation the allocating path pays, plus one plaintext copy — `ultra`
/// buys detection on the sending side at that price, and no entry point is exempt.
///
/// **On that rejection the buffer is zeroized**, so a caller must not assume its plaintext
/// survives a failed call; `tests/ultra.rs`
/// (`the_witness_is_called_from_exactly_these_entry_points`) pins the set of call sites.
///
/// # Allocation
///
/// The message buffer is not allocated here, but this entry point is not
/// allocation-free: `tag_inner_hash`'s contiguous fast path may allocate one bounded
/// temporary (the inner-hash input, 2 KiB..=64 KiB) when the 48-byte head plus the
/// AAD and message lands in that window. A refused allocation falls back to the
/// three-part hash, so it changes performance rather than the result.
///
/// # Errors
///
/// [`Error::MessageTooLong`] / [`Error::AadTooLong`] if an input exceeds
/// [`crate::MAX_MSG_SIZE`]. Under `ultra`, [`Error::AuthenticationFailed`] if the witness's tag or
/// ciphertext disagrees with this call's, in which case the buffer has been zeroized.
#[must_use = "the returned tag must be handled"]
pub fn encrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    check_lengths(buffer.len(), aad.len())?;

    // The witness needs the plaintext, which this entry point overwrites in place, so
    // a copy is taken before any key material exists -- an allocation refusal here
    // therefore cannot return through live secrets.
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
    // `mut` is needed only under `ultra`, whose rejection paths wipe the tag.
    #[allow(unused_mut)]
    let mut tag = derive_tag(&k_in, &k_out, nonce, aad, buffer);
    let mut enc_key = [0u8; 32];
    let mut enc_nonce = [0u8; 12];
    derive_enc(&enc_seed, &tag, &mut enc_key, &mut enc_nonce);

    crate::chacha20_apply(&enc_key, 0, &enc_nonce, &Input::InPlace, buffer);

    // The witness recomputes the whole encryption from the plaintext copy and must
    // agree on the tag *and* on the ciphertext this call just wrote into `buffer`.
    #[cfg(feature = "ultra")]
    {
        let mut witness_tag =
            witness::encrypt(key, nonce, aad, &witness_plaintext, &mut witness_ciphertext);
        let tag_agree: subtle::Choice = witness_tag.ct_eq(&tag);
        let tag_agree2: subtle::Choice = ct_eq_independent(&witness_tag, &tag);
        let ct_agree: subtle::Choice = witness_ciphertext.as_slice().ct_eq(buffer);
        let ct_agree2: subtle::Choice = ct_eq_independent_slice(&witness_ciphertext, buffer);
        crate::zeroize_array(&mut witness_tag);

        let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
        let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
        core::hint::black_box(&mut decision0);
        core::hint::black_box(&mut decision1);
        accept_or_reject(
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
            // The caller's buffer holds the ciphertext this call produced, and the two
            // witness buffers hold plaintext-derived bytes: all three are wiped.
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
            // The caller's buffer holds the ciphertext this call produced, and the two
            // witness buffers hold plaintext-derived bytes: all three are wiped.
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
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);

    crate::scrub_stack();

    Ok(tag)
}

/// Decrypt `ciphertext`, verifying the tag.
///
/// **This allocates a plaintext buffer as large as `ciphertext`** — a second one under
/// `ultra`, for the independent witness's plaintext. When
/// `48 + len(aad) + len(ciphertext)` falls in 2 KiB..=64 KiB, `tag_inner_hash` also allocates
/// a bounded concatenation buffer, so the peak is `3·len(M) + len(A) + 48` (the
/// ciphertext, the plaintext, and that buffer; `4·len(M) + len(A) + 48` under `ultra`,
/// which adds a second plaintext-sized buffer) in that window. Bound untrusted input
/// before calling it: [`crate::MAX_MSG_SIZE`] (256 GiB) is the format's ceiling, not a safe
/// one, and a service that trusts a length field off the wire can be made to
/// allocate that much per request. [`decrypt_bounded`] takes a policy limit and
/// enforces it *before* the allocation; that is the entry point for input whose
/// length came from a network peer, and its limit covers the ciphertext, not the AAD —
/// [`decrypt_bounded_with_aad`] bounds the AAD as well, with its own limit.
///
/// Returns the plaintext in a [`Plaintext`] that zeroizes on drop. A length refusal
/// ([`Error::MessageTooLong`] or [`Error::AadTooLong`]) or an allocation refusal
/// ([`Error::AllocationFailed`]) can be returned before any key material is derived;
/// once the tag attempt has run, the failure is [`Error::AuthenticationFailed`], and
/// the unverified plaintext is never exposed.
#[must_use = "the returned plaintext must be handled"]
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Plaintext, Error> {
    check_lengths(ciphertext.len(), aad.len())?;

    // As in `encrypt`: the fallible step runs before any key material exists, so the error
    // path cannot return through live secrets. `ultra`'s witness needs an output buffer of the
    // same size, so that allocation is taken here too, with the same reasoning -- and it is
    // why `witness::decrypt` writes into a caller slice instead of allocating: an allocation
    // inside it would `abort` on refusal rather than returning `Error::AllocationFailed`.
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

    crate::chacha20_keystream(&enc_key, 0, &enc_nonce, ciphertext, &mut plaintext);

    let mut computed_tag = derive_tag(&k_in, &k_out, nonce, aad, &plaintext);
    // `ultra`: recompute the *entire* decryption with the independent implementation in
    // `witness` and require bit-for-bit agreement — plaintext and tag both. Every other
    // defence compares values produced by one implementation, so a fault that makes that
    // implementation wrong is invisible to all of them; this is the only check that can
    // disagree with it.
    //
    // The agreement is a `Choice` that the gate below absorbs, *not* a branch here: a branch on
    // a secret-derived comparison outside `accept_or_reject` is precisely what
    // `tests/ctgrind.supp` exists to forbid, and the first version of this was written that way
    // — seven memcheck reports against this crate, caught by `tools/ctgrind.sh --features
    // ultra`. Riding the gate keeps one branch site, keeps it fail-closed, and keeps it
    // audited.
    //
    // Without the feature, `witness_ok` is a constant *true* so that the gate below is one
    // expression in every build rather than a `#[cfg]`-selected copy per configuration:
    // `cargo mutants` does not evaluate `cfg`, so a copy that is compiled out in a given run
    // reads there as an uncaught mutant (measured: six `&` -> `^` mutants came back MISSED
    // when these were two arms).
    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag =
            witness::decrypt(key, nonce, aad, ciphertext, tag, &mut witness_plaintext);
        let agree = witness_tag.ct_eq(&computed_tag)
            & witness_plaintext.as_slice().ct_eq(plaintext.as_slice());
        // Both are secret-derived: the witness tag is a MAC, the plaintext is the recovered
        // message. Wiped like the rest of the copies in this function.
        crate::zeroize_array(&mut witness_tag);
        crate::zeroize_slice(&mut witness_plaintext);
        agree
    };
    // The gate's extra operand when `ultra` is off: `Choice::from(1)` is "true", so the
    // `&` it feeds is a no-op the optimizer folds away. Gated on `hardened` as well,
    // because that is what compiles the gate that reads it -- without the gate there is
    // nothing to fold and the binding would be an unused-variable warning.
    #[cfg(all(not(feature = "ultra"), feature = "hardened"))]
    let witness_ok: subtle::Choice = subtle::Choice::from(1);
    // `ultra`/`dual-mac`: recompute the tag *independently* and require the
    // recomputation to agree with both the stored value and the received tag. The two
    // gates above compare the same two values, so a fault that sets the stored tag to
    // the received one satisfies both at once; this is the only software measure that
    // disagrees with such a fault. Measured cost: +21..40% on decryption.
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
        // Two *recomputations*, not one result read twice.  The two gate
        // expressions are identical, and an optimizer is entitled to
        // common-subexpression-eliminate them into a single comparison — at which
        // point one fault would carry both gates and the second gate would have
        // stopped being a second gate.
        //
        // The volatile re-read is what forbids that merge, and it is here rather
        // than `black_box` on purpose: whether `black_box` defeats CSE is a
        // property of the optimizer's choices, not of the program, and this
        // hardening must not rest on the difference between two compilers.  A
        // volatile access is one the language requires to happen.
        //
        // Cost: two 65-byte copies and two wipes, only under this feature.
        let first = computed_tag.ct_eq(tag) & tag.ct_eq(&computed_tag);

        // SAFETY: `computed_tag` is a live local, initialised and aligned for a
        // `[u8; TAG_LEN]` read for the whole statement; nothing writes through the
        // pointer, and a volatile read of live memory has no effect beyond being
        // the read itself.
        let mut computed_tag_copy = unsafe { core::ptr::read_volatile(&computed_tag) };
        // SAFETY: as above, for the caller's reference: `tag` is a live `&[u8;
        // TAG_LEN]` and this only reads through it, so aliasing rules hold.
        let mut tag_copy = unsafe { core::ptr::read_volatile(tag) };
        // The independent recomputation joins the second gate: it must match the
        // stored value *and* the received tag, so a fault that corrupted the stored
        // value (or a silently rewritten constant) is caught here even though both
        // gate expressions read the same memory.
        //
        // `witness_ok` -- `ultra`'s independent-implementation agreement, a constant
        // `true` in every other configuration -- is folded in *here*, on the one line
        // that is compiled in all of them, rather than as a `#[cfg]`-selected copy of the
        // gate below. `cargo mutants` does not evaluate `cfg`: a copy that is not compiled
        // in a given run reads there as an uncaught mutant, and the `&`s it contains are
        // then either reported as gaps that are not gaps or (worse) lose their coverage
        // silently. Measured when this was three arms: six MISSED mutants.
        let gate_pair = second_gate_comparison(&computed_tag_copy, &tag_copy) & witness_ok;
        #[cfg(feature = "dual-mac")]
        let second = gate_pair & recomputed_tag.ct_eq(&computed_tag) & recomputed_tag.ct_eq(tag);
        #[cfg(not(feature = "dual-mac"))]
        let second = gate_pair;

        // `computed_tag_copy` is secret-derived (it is the computed MAC), so it is wiped
        // like every other copy in this function rather than left in the frame of the
        // `hardened` build. `tag_copy` is a copy of the **received** tag, which is public
        // -- it arrived from the caller, and whoever chose it knows it -- so wiping it
        // protects nothing; it is wiped anyway because the two copies are read out
        // together as one comparison's operands, and a rule that lets the public operand
        // of the pair stay un-wiped is the rule a later secret-bearing operand gets filed
        // under. One 65-byte volatile store per message. (This comment called both copies
        // "secret-derived" until an audit pointed out that the received tag is not a
        // secret, and `tests/security.rs` now counts each copy separately.)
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
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut computed_tag);
    // The independent recomputation is the computed MAC too, so it is wiped like the
    // rest -- `tests/ultra.rs` asserts this, which is how the omission was found.
    #[cfg(feature = "dual-mac")]
    crate::zeroize_array(&mut recomputed_tag);

    // Two rejections until the decision proves otherwise, written *before* the call:
    // a fault that skips the call leaves both standing, and a fault that corrupts one
    // outcome leaves the other -- so accepting would take two faults. See the comment
    // on `accept_or_reject`.
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    // Keep both pre-sets in the machine code; see the matching comment in `encrypt`.
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    #[cfg(not(feature = "hardened"))]
    accept_or_reject(auth_ok, auth_ok, &mut decision0, &mut decision1);
    #[cfg(feature = "hardened")]
    accept_or_reject(gates.0, gates.1, &mut decision0, &mut decision1);

    // Two checks in series, each jumping *to the rejection*: accepting is the
    // fall-through of both, so no single corrupted branch accepts -- whichever one is
    // corrupted, the other still rejects. A corrupted jump *target* can skip both,
    // and that residual is measured (`tools/fi_instruction.sh --bits`) and pinned in
    // the README's table rather than claimed away.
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

/// [`decrypt`] with an allocation bound that is checked **before** the buffer is
/// allocated.
///
/// `max_len` is the caller's policy, not the format's: a ciphertext longer than it
/// is refused with [`Error::MessageTooLong`] and nothing is allocated. This exists
/// because [`crate::MAX_MSG_SIZE`] (256 GiB) is a format limit and does not bound a remote
/// request by itself — a service whose message length comes off the wire wants a
/// limit of its own, applied before the bytes are trusted.
///
/// The bound is on the ciphertext, which is the size of the plaintext, so the two
/// are the same number for the caller's purposes. It does **not** bound the AAD:
/// an over-long AAD is refused only by the format limit ([`crate::MAX_MSG_SIZE`]), so a
/// service that reads the AAD off the wire has to cap it separately — `max_len`
/// bounds the ciphertext/plaintext-sized buffers, not the total allocation or work.
/// `tag_inner_hash` may still allocate up to 64 KiB from `aad + ciphertext`, and hashing
/// the AAD is not bounded by `max_len`, so cap the AAD separately as well.
///
/// ```
/// # use xchacha20_blake3_siv::{decrypt_bounded, encrypt, Error};
/// # let key = [0x42u8; 32];
/// # let nonce = [0x55u8; 24];
/// # let (ciphertext, tag) = encrypt(&key, &nonce, b"", b"hello").unwrap();
/// // This service accepts at most 64 KiB, whatever the format would allow.
/// let plaintext = decrypt_bounded(&key, &nonce, b"", &ciphertext, &tag, 64 * 1024).unwrap();
/// assert_eq!(plaintext, b"hello");
///
/// // Longer than the policy: refused before any buffer is allocated. This pins the
/// // error variant with `matches!`.
/// assert_eq!(
///     decrypt_bounded(&key, &nonce, b"", &ciphertext, &tag, 2),
///     Err(Error::MessageTooLong)
/// );
/// # Ok::<(), Error>(())
/// ```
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

/// [`decrypt_bounded`] with a **separate AAD limit**, both checked before the
/// plaintext buffer is allocated.
///
/// [`decrypt_bounded`] bounds only the ciphertext — the plaintext-sized buffers. The
/// AAD is caller data of an unrelated size, so reusing the ciphertext bound for it
/// would reject a legitimate small message whose context is large. This variant takes
/// the two policies independently: `max_len` for the ciphertext (identical in meaning
/// to [`decrypt_bounded`]'s parameter) and `max_aad` for the associated data. An AAD
/// longer than `max_aad` is refused with [`Error::AadTooLong`] *before* any
/// allocation, so a service that reads the AAD off the wire — the case
/// [`decrypt_bounded`] leaves to the caller — can bound it in the same call.
///
/// The two limits are independent: an input may exceed one, the other, or both. The
/// AAD check runs here first; the ciphertext check runs inside the delegated
/// [`decrypt_bounded`], which itself allocates nothing until both policies (and the
/// format limit) have admitted the input.
///
/// ```
/// # use xchacha20_blake3_siv::{decrypt_bounded_with_aad, encrypt, Error};
/// # let key = [0x42u8; 32];
/// # let nonce = [0x55u8; 24];
/// # let (ciphertext, tag) = encrypt(&key, &nonce, b"header", b"hello").unwrap();
/// // At most 64 KiB of ciphertext and 4 KiB of AAD.
/// let plaintext =
///     decrypt_bounded_with_aad(&key, &nonce, b"header", &ciphertext, &tag, 64 * 1024, 4096)
///         .unwrap();
/// assert_eq!(plaintext, b"hello");
///
/// // An AAD over its own bound is refused, before any allocation.
/// assert_eq!(
///     decrypt_bounded_with_aad(&key, &nonce, b"header", &ciphertext, &tag, 64 * 1024, 3),
///     Err(Error::AadTooLong)
/// );
/// # Ok::<(), Error>(())
/// ```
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

/// Decrypt `buffer` in place, verifying the detached tag.
///
/// On failure the buffer is zeroized, so unverified plaintext is never left in
/// place. Note this destroys the caller's buffer on the failure path — including
/// the *length* error below, which returns before anything is written: the wipe
/// is unconditional so that "the call failed" and "the buffer still holds what
/// the caller put there" can never both be true. The cost of that choice is worth
/// stating: a *refusal* is `O(buffer.len())` here, not `O(1)` — measured, refusing a
/// 512 MiB buffer writes 512 MiB of volatile stores (35 ms in a release build against
/// 30 ns for `encrypt_in_place_detached`'s identical refusal, which has nothing to
/// wipe), and at `MAX_MSG_SIZE` it is 256 GiB of stores rather than an immediate
/// error. A caller that wants the refusal to be free checks the length itself first;
/// `MAX_MSG_SIZE` is public for exactly that (`README.md`'s "On a 32-bit target the length
/// guard cannot fire" and its "What this crate cannot fix for you" section carry the same
/// advice).
///
/// # Allocation
///
/// The plaintext buffer is the caller's, but this is not allocation-free: under
/// `ultra` the independent witness needs two buffers of its own, allocated
/// fallibly, so the call can return [`Error::AllocationFailed`] — and on that
/// path the buffer is zeroized, as promised above. `tag_inner_hash`'s concatenated
/// fast path makes one bounded allocation too, but a refusal there degrades to
/// the three-part hash rather than failing or aborting.
pub fn decrypt_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    // The buffer is wiped on *every* failure, including this one: the contract above
    // says so, and an audit found this path returning `AadTooLong`/`MessageTooLong`
    // with the caller's bytes untouched while every other failure path wiped. (No
    // plaintext exists yet here — nothing has been written — but an unconditional
    // contract is the one a caller can rely on, and it matches the allocation-failure
    // arm below.)
    if let Err(e) = check_lengths(buffer.len(), aad.len()) {
        crate::zeroize_slice(buffer);
        return Err(e);
    }

    // `ultra` needs the ciphertext later, and the in-place transform consumes it, so a copy is
    // taken. This was the first version's bug: the witness was handed `buffer` *after* the XOR,
    // so it decrypted plaintext-as-ciphertext and disagreed with everything -- which is at
    // least the right failure (a rejection), but for a reason unrelated to any fault.
    //
    // Both buffers are allocated *before* any derivation, like `encrypt`'s and `decrypt`'s: the
    // `?` here must not return through live key material. It did, while these two were
    // allocated where they are used -- the same defect `encrypt` was fixed for, reintroduced by
    // adding an allocation after the derivations.
    // On a refusal the documented contract is that the buffer is zeroized ("On failure
    // the buffer is zeroized, so unverified plaintext is never left in place" above),
    // and an audit measured this path returning `Err(AllocationFailed)` with the
    // caller's ciphertext still in place. There is no plaintext yet -- these allocations
    // precede the derivation and the XOR -- but a caller may be relying on the wipe to
    // clear what *it* put in the buffer, and a later revision that moved the allocations
    // after the decryption would turn the violated promise into real plaintext residue.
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

    crate::chacha20_apply(&enc_key, 0, &enc_nonce, &Input::InPlace, buffer);

    let mut computed_tag = derive_tag(&k_in, &k_out, nonce, aad, buffer);
    // `ultra`: the independent implementation recomputes the whole decryption from the
    // ciphertext the caller still holds, and its agreement rides the existing gate rather than
    // becoming a branch of its own -- a branch on a secret-derived comparison outside
    // `accept_or_reject` is what `tests/ctgrind.supp` exists to forbid, and the first version
    // of this did exactly that (seven memcheck reports against this crate, caught by
    // `tools/ctgrind.sh --features ultra`). Riding the gate keeps one branch site, keeps it
    // fail-closed, and keeps it audited.
    #[cfg(feature = "ultra")]
    let witness_ok: subtle::Choice = {
        let mut witness_tag = witness::decrypt(
            key,
            nonce,
            aad,
            &witness_ciphertext,
            tag,
            &mut witness_plaintext,
        );
        let agree = witness_tag.ct_eq(&computed_tag) & witness_plaintext.ct_eq(buffer);
        // `witness_tag` and `witness_plaintext` are secret-derived. `witness_ciphertext`
        // is a copy of the caller's *public* ciphertext; it is wiped with them for
        // uniformity, not because it is a secret.
        crate::zeroize_array(&mut witness_tag);
        crate::zeroize_slice(&mut witness_plaintext);
        crate::zeroize_slice(&mut witness_ciphertext);
        agree
    };
    // Constant `true` when `ultra` is off, so the gate below stays one expression; see the
    // matching binding in `decrypt` for the reasoning (cargo-mutants does not read `cfg`).
    #[cfg(all(not(feature = "ultra"), feature = "hardened"))]
    let witness_ok: subtle::Choice = subtle::Choice::from(1);
    // `ultra`/`dual-mac`, as in `decrypt`: an independent recomputation that must agree
    // with both the stored value and the received tag.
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
    #[cfg(feature = "hardened")]
    let gates = {
        // See the matching block in `decrypt`: identical reasoning, and the same
        // volatile re-read, so both entry points get a second gate that is a
        // recomputation rather than a copy of the first.
        let first = computed_tag.ct_eq(tag) & tag.ct_eq(&computed_tag);

        // SAFETY: `computed_tag` is a live local, initialised and aligned for a
        // `[u8; TAG_LEN]` read for the whole statement; nothing writes through the
        // pointer, and a volatile read of live memory has no effect beyond being
        // the read itself.
        let mut computed_tag_copy = unsafe { core::ptr::read_volatile(&computed_tag) };
        // SAFETY: as above, for the caller's reference: `tag` is a live `&[u8;
        // TAG_LEN]` and this only reads through it, so aliasing rules hold.
        let mut tag_copy = unsafe { core::ptr::read_volatile(tag) };
        // The independent recomputation joins the second gate: it must match the
        // stored value *and* the received tag, so a fault that corrupted the stored
        // value (or a silently rewritten constant) is caught here even though both
        // gate expressions read the same memory.
        //
        // `witness_ok` -- `ultra`'s independent-implementation agreement, a constant
        // `true` in every other configuration -- is folded in *here*, on the one line
        // that is compiled in all of them, rather than as a `#[cfg]`-selected copy of the
        // gate below. `cargo mutants` does not evaluate `cfg`: a copy that is not compiled
        // in a given run reads there as an uncaught mutant, and the `&`s it contains are
        // then either reported as gaps that are not gaps or (worse) lose their coverage
        // silently. Measured when this was three arms: six MISSED mutants.
        let gate_pair = second_gate_comparison(&computed_tag_copy, &tag_copy) & witness_ok;
        #[cfg(feature = "dual-mac")]
        let second = gate_pair & recomputed_tag.ct_eq(&computed_tag) & recomputed_tag.ct_eq(tag);
        #[cfg(not(feature = "dual-mac"))]
        let second = gate_pair;

        // `computed_tag_copy` is secret-derived (it is the computed MAC), so it is wiped
        // like every other copy in this function rather than left in the frame of the
        // `hardened` build. `tag_copy` is a copy of the **received** tag, which is public
        // -- it arrived from the caller, and whoever chose it knows it -- so wiping it
        // protects nothing; it is wiped anyway because the two copies are read out
        // together as one comparison's operands, and a rule that lets the public operand
        // of the pair stay un-wiped is the rule a later secret-bearing operand gets filed
        // under. One 65-byte volatile store per message. (This comment called both copies
        // "secret-derived" until an audit pointed out that the received tag is not a
        // secret, and `tests/security.rs` now counts each copy separately.)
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
    // The per-message ChaCha20 nonce is secret-derived too (it comes out of
    // the same XOF call as `enc_key`), so it is wiped with the rest rather
    // than left on the stack.
    crate::zeroize_array(&mut enc_nonce);
    crate::zeroize_array(&mut computed_tag);
    // The independent recomputation is the computed MAC too, so it is wiped like the
    // rest -- `tests/ultra.rs` asserts this, which is how the omission was found.
    #[cfg(feature = "dual-mac")]
    crate::zeroize_array(&mut recomputed_tag);

    // As in `decrypt`: in the `hardened` build, two rejections written first and two
    // serial checks, so a fault that skips the call or corrupts one outcome cannot
    // accept. The opt-out build has one gate, and `accept_or_reject` deliberately writes
    // both slots from it; there the two checks are one check written twice.
    crate::scrub_stack();

    let mut decision0: Result<(), Error> = Err(Error::AuthenticationFailed);
    let mut decision1: Result<(), Error> = Err(Error::AuthenticationFailed);
    // Keep both pre-sets in the machine code; see the matching comment in `encrypt`.
    core::hint::black_box(&mut decision0);
    core::hint::black_box(&mut decision1);
    #[cfg(not(feature = "hardened"))]
    accept_or_reject(auth_ok, auth_ok, &mut decision0, &mut decision1);
    #[cfg(feature = "hardened")]
    accept_or_reject(gates.0, gates.1, &mut decision0, &mut decision1);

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
