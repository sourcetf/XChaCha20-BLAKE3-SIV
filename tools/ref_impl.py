#!/usr/bin/env python3
"""Independent reference implementation of XChaCha20-BLAKE3-SIV.

Written from the RFC 8439 / draft-irtf-cfrg-xchacha-03 pseudocode plus the
BLAKE3 specification: XChaCha20 nonce extension (HChaCha20) for subkey
derivation, and a **two-level keyed BLAKE3** MAC as the tag, whose output also
derives the per-message encryption key and nonce.  The tag is computed in two
levels (NMAC-shaped) so that no hash message contains the master key.

This is deliberately NOT derived from the Rust code under test, and it exists so the
known-answer vectors can be regenerated after any change to the construction.

**How independent it is, stated precisely**, because "independent" invites over-reading.
It is independent at the *primitive* layer: it uses the third-party `blake3` module and
hand-writes ChaCha20/HChaCha20 from the RFCs, and it self-checks against values published
by others (below), so a *primitive* error has to be made twice to slip through. Above that
layer the construction glue -- the domain strings, the counter placement, the field order
and widths, the two-level split -- is a hand transcription of the same design, with no
external anchor. So the differential suite catches **divergence** between this file and
`src/lib.rs`, not a *shared misreading* of the specification: if both were changed to
transcribe the same wrong layout, the vectors would agree and the fixtures would be
regenerated to match. The construction-layer anchor is the specification itself
(`SECURITY-ANALYSIS.md` §1) plus the crate's own KATs, not this file.

Before it emits anything it self-checks against values published by others:

  * RFC 8439 §2.3.2                       ChaCha20 block function
  * draft-irtf-cfrg-xchacha-03 §2.2.1     HChaCha20
  * BLAKE3's official test_vectors.json   keyed BLAKE3 (5 vectors)

The BLAKE3 anchor carries the most weight: the MAC *is* the tag construction, so
without an external check the tag vectors below would only be validated against
this same file. None of these three anchors is the construction glue, for the
reason above.

There is no published full (key, nonce, aad, msg, ct, tag) vector for *this*
construction to replay: the c2sp.org ChaCha20-Poly1305-SIV vectors in `standard.txt`
are a 32-byte-Poly1305-tag scheme this crate is deliberately not interoperable with
(see `README.md`), and the crate's own KATs are generated from this file. So the
composition gets a property check instead -- `self_check_composition` asserts the
two-level NMAC is not reducible to a single keyed BLAKE3 call, which is the least a
faithful transcription of the two-level design must satisfy.

Usage:
    python3 tools/ref_impl.py           # self-checks + prints all vectors
    python3 tools/ref_impl.py --kat     # Rust-ready constants for lib.rs

Requires the `blake3` module (pip install blake3).
"""
import struct
import sys

import blake3

MASK32 = 0xFFFFFFFF
SIGMA = b"expand 32-byte k"

#: Domain-separation constant for the subkey-derivation block.
#:
#: It occupies the first 4 bytes of the 12-byte ChaCha20 *nonce*, with the
#: counter left at 0 -- i.e. exactly the bytes XChaCha20-Poly1305 leaves as NUL
#: padding.  Putting it in the counter slot instead would be a different
#: construction (and a different ciphertext).
SUBKEY_DOMAIN = b"XSIV"


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = rotl32(s[b] ^ s[c], 7)


def chacha20_block(key, counter, nonce12):
    """RFC 8439 §2.3.2 ChaCha20 block function."""
    s = [0] * 16
    s[0:4] = list(struct.unpack("<4I", SIGMA))
    s[4:12] = list(struct.unpack("<8I", key))
    s[12] = counter & MASK32
    s[13:16] = list(struct.unpack("<3I", nonce12))

    w = list(s)
    for _ in range(10):
        qr(w, 0, 4, 8, 12)
        qr(w, 1, 5, 9, 13)
        qr(w, 2, 6, 10, 14)
        qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15)
        qr(w, 1, 6, 11, 12)
        qr(w, 2, 7, 8, 13)
        qr(w, 3, 4, 9, 14)

    out = [(w[i] + s[i]) & MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key, counter, nonce12, data):
    """ChaCha20 keystream XOR over arbitrary length, starting at `counter`."""
    out = bytearray()
    ctr = counter
    i = 0
    while i < len(data):
        ks = chacha20_block(key, ctr, nonce12)
        chunk = data[i:i + 64]
        out.extend(b ^ k for b, k in zip(chunk, ks))
        i += 64
        ctr = (ctr + 1) & MASK32
    return bytes(out)


def hchacha20(key, nonce16):
    """draft-irtf-cfrg-xchacha-03 §2.2: 20 rounds, no feed-forward, words 0-3/12-15."""
    s = [0] * 16
    s[0:4] = list(struct.unpack("<4I", SIGMA))
    s[4:12] = list(struct.unpack("<8I", key))
    s[12:16] = list(struct.unpack("<4I", nonce16))

    for _ in range(10):
        qr(s, 0, 4, 8, 12)
        qr(s, 1, 5, 9, 13)
        qr(s, 2, 6, 10, 14)
        qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15)
        qr(s, 1, 6, 11, 12)
        qr(s, 2, 7, 8, 13)
        qr(s, 3, 4, 9, 14)

    words = s[0:4] + s[12:16]
    return struct.pack("<8I", *words)


# ── Keyed BLAKE3 (the MAC) ──────────────────────────────────────────────

TAG_LEN = 65

#: Fixed-width domain separators.  Must match src/lib.rs.
#:
#: `DOM_PRE` keys the inner (message-absorbing) hash, `DOM_TAG` the outer one
#: that produces the tag, `DOM_ENC` the per-message key/nonce derivation.
DOM_PRE = b"XSIV-PRE"
DOM_TAG = b"XSIV-TAG"
DOM_ENC = b"XSIV-ENC"


def blake3_keyed_xof(key32, data, n):
    """`n` bytes of BLAKE3 in keyed mode (its XOF output).

    Keyed mode (`key=`), not plain hashing: the tag has to be a PRF under a
    secret, because the commitment property rests on an adversary who knows the
    key being unable to invert it.
    """
    return blake3.blake3(data, key=key32).digest(length=n)


def compute_tag(k_in32, k_out32, nonce24, aad, msg):
    """The 520-bit tag, computed in two levels:

        X = BLAKE3_keyed(k_in,  DOM_PRE || N || le64(|A|) || le64(|M|) || A || M)   32 B
        T = BLAKE3_keyed(k_out, DOM_TAG || X)                                       65 B

    Neither hash message contains the master key.  The inner hash absorbs the
    public context (nonce, lengths, AAD, message) under `k_in`; the outer turns
    that 32-byte digest into the tag under the independent key `k_out`.  That is
    the NMAC shape, and it is what keeps the tag's PRF claim free of the
    key-dependent-input correlation a single level with `K` in the input carries.

    The two length fields are what make the encoding unambiguous: without them
    `("ab", "c")` and `("a", "bc")` would hash identically.  BLAKE3 is not
    itself vulnerable to length extension -- its finalisation is flagged, unlike
    Merkle-Damgard constructions -- so this is about ambiguity, not extension.
    """
    inner = blake3_keyed_xof(
        k_in32,
        DOM_PRE + nonce24 + struct.pack("<QQ", len(aad), len(msg)) + aad + msg,
        32,
    )
    return blake3_keyed_xof(k_out32, DOM_TAG + inner, TAG_LEN)


# ── The scheme ──────────────────────────────────────────────────────────


def derive_material(key32, nonce24):
    """XChaCha20-style: HChaCha20(key, nonce[0..16]) then two ChaCha20 blocks
    under SUBKEY_DOMAIN || nonce[16..24], at counters 0 and 1.

    Counter 0 yields the two tag keys (`k_in` for the inner hash, `k_out` for
    the outer); counter 1 yields the encryption seed.  The three are jointly
    pseudorandom for a fixed key, but they are *not* 768 bits of entropy: all of
    them are deterministic functions of the single 256-bit `subkey`, so two keys
    that agree on the whole triple need a `subkey` collision -- a 2^128 birthday,
    the same order as the tag's own collision bound, not a 768-bit one.  This is a
    route in the attacker-chosen commitment game, which the crate's target-only
    commitment claim does not cover."""
    subkey = hchacha20(key32, nonce24[0:16])
    sub_nonce = SUBKEY_DOMAIN + nonce24[16:24]
    block0 = chacha20_block(subkey, 0, sub_nonce)
    block1 = chacha20_block(subkey, 1, sub_nonce)
    return block0[0:32], block0[32:64], block1[0:32]


def derive_enc(enc_seed32, tag):
    """Per-message encryption key and nonce, from the *whole* tag."""
    material = blake3_keyed_xof(enc_seed32, DOM_ENC + tag, 44)
    return material[0:32], material[32:44]


def encrypt_x(key, nonce24, aad, pt):
    k_in, k_out, enc_seed = derive_material(key, nonce24)
    tag = compute_tag(k_in, k_out, nonce24, aad, pt)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    ct = chacha20_xor(enc_key, 0, enc_nonce, pt)
    return ct, tag


def decrypt_x(key, nonce24, aad, ct, tag):
    k_in, k_out, enc_seed = derive_material(key, nonce24)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    pt = chacha20_xor(enc_key, 0, enc_nonce, ct)
    if compute_tag(k_in, k_out, nonce24, aad, pt) != tag:
        return None
    return pt


# ── v0.4: direct material, the v0.3 two-level tag ───────────────────────
#
# v0.4 takes v0.5's material derivation (three domain-separated keyed-BLAKE3
# calls, no HChaCha20) and keeps v0.3's two-level tag, which does not bind the
# encryption seed.  Written out rather than composed from the two neighbours, for
# the same reason the v0.5 functions are kept separate from v0.3's: the point of
# the reference is that it transcribes each revision's formulas independently.


def derive_material_v04(key32, nonce24):
    """v0.4 material: three domain-separated keyed-BLAKE3 calls, no HChaCha20."""
    return (
        blake3_keyed_xof(key32, DOM_KIN + nonce24, 32),
        blake3_keyed_xof(key32, DOM_KOUT + nonce24, 32),
        blake3_keyed_xof(key32, DOM_SEED + nonce24, 32),
    )


def encrypt_v04(key, nonce24, aad, pt):
    k_in, k_out, enc_seed = derive_material_v04(key, nonce24)
    tag = compute_tag(k_in, k_out, nonce24, aad, pt)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    return chacha20_xor(enc_key, 0, enc_nonce, pt), tag


def decrypt_v04(key, nonce24, aad, ct, tag):
    k_in, k_out, enc_seed = derive_material_v04(key, nonce24)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    pt = chacha20_xor(enc_key, 0, enc_nonce, ct)
    if compute_tag(k_in, k_out, nonce24, aad, pt) != tag:
        return None
    return pt


# ── v0.5: direct material and a seed-bound tag ──────────────────────────
#
# Kept separate from the v0.3 functions above rather than parameterised: the
# point of the reference is that it transcribes each revision's formulas
# independently, and the v0.5 formulas differ in both the material derivation
# and the outer tag input.

DOM_KIN = b"XSIV-KIN"
DOM_KOUT = b"XSIV-KOU"
DOM_SEED = b"XSIV-SED"


def derive_material_v05(key32, nonce24):
    """v0.5 material: three domain-separated keyed-BLAKE3 calls, no HChaCha20."""
    return (
        blake3_keyed_xof(key32, DOM_KIN + nonce24, 32),
        blake3_keyed_xof(key32, DOM_KOUT + nonce24, 32),
        blake3_keyed_xof(key32, DOM_SEED + nonce24, 32),
    )


def compute_tag_v05(k_in32, k_out32, enc_seed32, nonce24, aad, msg):
    """v0.5 tag: `B3(k_out, DOM_TAG || enc_seed || X)`.

    The seed is bound into the outer input, so an empty ciphertext cannot bypass
    it.  The 72-byte outer message is two BLAKE3 blocks, so the root depends on a
    320-bit state (256-bit CV plus the 8-byte tail): the target commitment is
    `2^-320` per candidate, *worse* than v0.4's `2^-512`.  The tag map's generic
    birthday upper bound is `2^160`, but no CMT-3 construction is known to reach
    it; v0.5 is dominated by v0.4 on the target axis (`SECURITY-ANALYSIS.md`
    §4.5, `tools/tag_state.py`).
    """
    inner = blake3_keyed_xof(
        k_in32,
        DOM_PRE + nonce24 + struct.pack("<QQ", len(aad), len(msg)) + aad + msg,
        32,
    )
    return blake3_keyed_xof(k_out32, DOM_TAG + enc_seed32 + inner, TAG_LEN)


def encrypt_v05(key, nonce24, aad, pt):
    k_in, k_out, enc_seed = derive_material_v05(key, nonce24)
    tag = compute_tag_v05(k_in, k_out, enc_seed, nonce24, aad, pt)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    return chacha20_xor(enc_key, 0, enc_nonce, pt), tag


def decrypt_v05(key, nonce24, aad, ct, tag):
    k_in, k_out, enc_seed = derive_material_v05(key, nonce24)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    pt = chacha20_xor(enc_key, 0, enc_nonce, ct)
    if compute_tag_v05(k_in, k_out, enc_seed, nonce24, aad, pt) != tag:
        return None
    return pt


# ── v0.6: v0.5's seed binding in one BLAKE3 block ────────────────────────
#
# The tag input is exactly 64 bytes (DOM_TAG 8 + enc_seed[0..24] 24 + X 32),
# so BLAKE3 compresses one block and the root state is
#   key 256 + (block 512 - fixed domain 64) = 704 bits
# against a 520-bit output.  The tag is therefore output-bound: target 2^-520
# per second key (expected 2^-264 over the 2^256 key space).  CMT-3 is *not* the
# 520-bit output birthday 2^260: the joint outer map is graded -- collide
# (k_out, enc_seed[0..24]) (448 bits, birthday 2^224), then find the linked-
# message X equality (256-bit target, 2^256) -- so CMT-3 costs ~2^256, tying
# v0.4.  Only enc_seed[0..24] is tag-bound; the full 32 bytes key the KDF,
# which is what binds the keystream material.

def compute_tag_v06(k_in32, k_out32, enc_seed32, nonce24, aad, msg):
    """v0.6 tag: `B3(k_out, DOM_TAG || enc_seed[0..24] || X)`, a 64-byte input."""
    inner = blake3_keyed_xof(
        k_in32,
        DOM_PRE + nonce24 + struct.pack("<QQ", len(aad), len(msg)) + aad + msg,
        32,
    )
    return blake3_keyed_xof(k_out32, DOM_TAG + enc_seed32[:24] + inner, TAG_LEN)


def encrypt_v06(key, nonce24, aad, pt):
    k_in, k_out, enc_seed = derive_material_v05(key, nonce24)
    tag = compute_tag_v06(k_in, k_out, enc_seed, nonce24, aad, pt)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    return chacha20_xor(enc_key, 0, enc_nonce, pt), tag


def decrypt_v06(key, nonce24, aad, ct, tag):
    k_in, k_out, enc_seed = derive_material_v05(key, nonce24)
    enc_key, enc_nonce = derive_enc(enc_seed, tag)
    pt = chacha20_xor(enc_key, 0, enc_nonce, ct)
    if compute_tag_v06(k_in, k_out, enc_seed, nonce24, aad, pt) != tag:
        return None
    return pt


def hx(b):
    return b.hex()


# ── Self-checks against published vectors ───────────────────────────────
#
# The anchor chain.  Every primitive this file uses is pinned to a value
# published by someone else, so a bug would have to be made independently in
# this file *and* in the relevant standard to slip through:
#
#   ChaCha20 block      RFC 8439 §2.3.2
#   HChaCha20           draft-irtf-cfrg-xchacha-03 §2.2.1
#   keyed BLAKE3        BLAKE3's official test_vectors.json
#
# The keyed-BLAKE3 anchor is the one that matters most here, because the MAC is
# now the whole tag construction: without it, the tag vectors below would only
# be checked against this same file, which proves nothing.

#: From BLAKE3's official test_vectors.json. The key is the file's own key and
#: the inputs follow its `paint_test_input` pattern (byte i is `i % 251`).
BLAKE3_OFFICIAL_KEY = b"whats the Elvish word for friend"
BLAKE3_OFFICIAL_KEYED = [
    (0, "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"),
    (1, "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b"),
    (1024, "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4"),
    (3072, "044a0e7b172a312dc02a4c9a818c036ffa2776368d7f528268d2e6b5df191770"),
    (102400, "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7"),
]


def _official_input(n):
    return bytes(i % 251 for i in range(n))


#: One fixed (key, nonce, aad, msg) for the composition property check. There is no
#: published vector for this 65-byte-tag construction to replay (see the module
#: docstring), so this is a property the construction must have, not a KAT.
COMPOSITION_KEY = bytes(range(0x20))
COMPOSITION_NONCE = bytes(range(0x20, 0x38))
COMPOSITION_AAD = b"composition-anchor"
COMPOSITION_MSG = b"the two levels are not one"


def self_check_composition():
    """The two-level NMAC is not reducible to one keyed BLAKE3 call.

    The inner (message-absorbing) hash has its own key, and the outer hash turns the
    inner *digest* -- not the raw message -- into the tag. A transcription that dropped
    a level (absorbed the message under `k_out` directly, or keyed the whole thing with
    `k_in`) would still produce 65 bytes, but would fail every assertion here. No
    published vector exists to replay for this construction, so this property is the
    composition anchor.
    """
    k_in, k_out, _ = derive_material(COMPOSITION_KEY, COMPOSITION_NONCE)
    inner_msg = (
        DOM_PRE
        + COMPOSITION_NONCE
        + struct.pack("<QQ", len(COMPOSITION_AAD), len(COMPOSITION_MSG))
        + COMPOSITION_AAD
        + COMPOSITION_MSG
    )
    tag = compute_tag(k_in, k_out, COMPOSITION_NONCE, COMPOSITION_AAD, COMPOSITION_MSG)
    # A single-level reduction: absorb the whole message under k_out, prefixed by the
    # outer domain and inner domain as one hash would.
    flat_outer = blake3_keyed_xof(k_out, DOM_TAG + inner_msg, TAG_LEN)
    # ... or key the single call with k_in instead of splitting the two keys.
    flat_inner = blake3_keyed_xof(k_in, inner_msg, TAG_LEN)
    assert tag != flat_outer, "the tag collapsed to one keyed BLAKE3 call under k_out"
    assert tag != flat_inner, "the tag collapsed to one keyed BLAKE3 call under k_in"
    # The inner key must reach the tag: the single-level reduction keyed only by k_out
    # above would ignore k_in entirely, so flipping one byte of k_in must move the tag.
    k_in_flipped = bytes([k_in[0] ^ 1]) + k_in[1:]
    assert (
        compute_tag(k_in_flipped, k_out, COMPOSITION_NONCE, COMPOSITION_AAD, COMPOSITION_MSG)
        != tag
    ), "the inner key does not reach the tag"
    print("two-level composition: not reducible to one keyed BLAKE3 call (not a KAT)")


def self_check():
    # Everything below is an `assert`, and `python -O` (or PYTHONOPTIMIZE) removes asserts
    # entirely: the script would then print PASS having compared nothing. `__debug__` is
    # False exactly in that mode, and this test is a real `if`, so it survives.
    if not __debug__:
        raise RuntimeError(
            "ref_impl.self_check() was imported under python -O/PYTHONOPTIMIZE, which strips "
            "the assertions this function is made of; re-run without -O"
        )
    # RFC 8439 §2.3.2 ChaCha20 block function.
    key = bytes(range(0x00, 0x20))
    nonce = bytes.fromhex("000000090000004a00000000")
    blk = chacha20_block(key, 1, nonce)
    # The whole 64-byte block, not the first 32: this is the anchor the ChaCha20 half of
    # every vector below rests on, and comparing half of a published vector leaves the
    # other half unanchored. (An audit pointed out that only blk[:32] was compared.)
    assert blk.hex() == (
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    ), blk.hex()

    # draft-irtf-cfrg-xchacha-03 §2.2.1 HChaCha20.
    hk = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    hn = bytes.fromhex("000000090000004a0000000031415927")
    got = hchacha20(hk, hn).hex()
    assert got == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", got

    # BLAKE3 official keyed vectors -- the external anchor for the MAC.
    failures = []
    for n, want in BLAKE3_OFFICIAL_KEYED:
        got = blake3.blake3(_official_input(n), key=BLAKE3_OFFICIAL_KEY).hexdigest()
        if got != want:
            failures.append((n, got, want))
    assert not failures, f"BLAKE3 official keyed vectors failed: {failures[:2]}"

    # The construction layer has no external anchor (see the module docstring), so
    # assert the one property a faithful two-level transcription must have.
    self_check_composition()

    print("RFC 8439 / draft-irtf-cfrg-xchacha-03 / BLAKE3-official sanity checks: PASS")
    print(f"  ({len(BLAKE3_OFFICIAL_KEYED)} official BLAKE3 keyed vectors matched)\n")


# ── The 24-byte-nonce vector set ────────────────────────────────

LADUE = bytes.fromhex(
    "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
    "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
    "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
    "637265656e20776f756c642062652069742e"
)

VECTORS = [
    (
        "kat_draft_key",
        "test_xchacha20_blake3_siv_kat_draft_key",
        bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
        bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657"),
        bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
        LADUE,
    ),
    (
        "kat_c2sp_key",
        "test_xchacha20_blake3_siv_kat_c2sp_key",
        bytes.fromhex("1a1ea9537ef6e0587ac4d36d4c73e07b1526e18bf5bb008f63e4a49b2178a8d2"),
        bytes.fromhex("530ee5e3dae7693017d28e5d7c6936ce0001020304050607"),
        b"",
        LADUE,
    ),
    (
        "kat_empty",
        "test_xchacha20_blake3_siv_kat_empty",
        bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
        bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657"),
        b"",
        b"",
    ),
]


def main():
    unknown = [a for a in sys.argv[1:] if a not in ("--kat", "--v04", "--v05", "--v06")]
    if unknown:
        print(f"error: unknown argument(s) {unknown}; usage: "
              "python3 tools/ref_impl.py [--kat] [--v04] [--v05] [--v06]", file=sys.stderr)
        sys.exit(2)
    self_check()

    for name, test_name, k, n, aad, pt in VECTORS:
        ct, tag = encrypt_x(k, n, aad, pt)

        # Round-trip must hold, and a tampered tag must be rejected.
        assert decrypt_x(k, n, aad, ct, tag) == pt, name
        bad = bytearray(tag)
        bad[0] ^= 1
        assert decrypt_x(k, n, aad, ct, bytes(bad)) is None, name

        if "--kat" in sys.argv:
            print(f"// {test_name}")
            print(f"//   key  = {hx(k)}")
            print(f"//   nonce= {hx(n)}")
            print(f"//   aad  = {hx(aad) if aad else '(empty)'}")
            print(f"//   pt   = {hx(pt) if pt else '(empty)'}")
            print(f"expected_ct  = \"{hx(ct)}\"" if ct else "expected_ct  = (empty)")
            print(f"expected_tag = \"{hx(tag)}\"")
            print()
        else:
            print(f"--- {name} ---")
            print(f"ct  = {hx(ct)}")
            print(f"tag = {hx(tag)}")
            print()

    # ── v0.4 vectors (opt-in) ──
    if "--v04" in sys.argv:
        print("=== v0.4 (direct material, v0.3 two-level tag) ===")
        for name, test_name, k, n, aad, pt in VECTORS:
            ct, tag = encrypt_v04(k, n, aad, pt)
            assert decrypt_v04(k, n, aad, ct, tag) == pt, name
            bad = bytearray(tag)
            bad[0] ^= 1
            assert decrypt_v04(k, n, aad, ct, bytes(bad)) is None, name
            print(f"--- {name} ---")
            print(f"ct  = {hx(ct)}")
            print(f"tag = {hx(tag)}")
        print()

    # ── v0.5 vectors (opt-in) ──
    if "--v05" in sys.argv:
        print("=== v0.5 (direct material, seed-bound tag) ===")
        for name, test_name, k, n, aad, pt in VECTORS:
            ct, tag = encrypt_v05(k, n, aad, pt)
            assert decrypt_v05(k, n, aad, ct, tag) == pt, name
            bad = bytearray(tag)
            bad[0] ^= 1
            assert decrypt_v05(k, n, aad, ct, bytes(bad)) is None, name
            print(f"--- {name} ---")
            print(f"ct  = {hx(ct)}")
            print(f"tag = {hx(tag)}")
        # The seed-binding property: for an empty message, changing only the
        # material seed must change the tag.  Derive the seed directly so the
        # check is about the tag formula, not about finding a key collision.
        k, n = VECTORS[0][2], VECTORS[0][3]
        k_in, k_out, seed_a = derive_material_v05(k, n)
        seed_b = bytes([seed_a[0] ^ 1]) + seed_a[1:]
        tag_a = compute_tag_v05(k_in, k_out, seed_a, n, b"", b"")
        tag_b = compute_tag_v05(k_in, k_out, seed_b, n, b"", b"")
        assert tag_a != tag_b, "v0.5 empty-message tag ignores enc_seed"
        print("v0.5 empty-message tag depends on enc_seed (required): True")
        print()

    # ── v0.6 vectors (opt-in; the one-block repair) ──
    if "--v06" in sys.argv:
        print("=== v0.6 (direct material, one-block seed-bound tag) ===")
        for name, test_name, k, n, aad, pt in VECTORS:
            ct, tag = encrypt_v06(k, n, aad, pt)
            assert decrypt_v06(k, n, aad, ct, tag) == pt, name
            bad = bytearray(tag)
            bad[0] ^= 1
            assert decrypt_v06(k, n, aad, ct, bytes(bad)) is None, name
            print(f"--- {name} ---")
            print(f"ct  = {hx(ct)}")
            print(f"tag = {hx(tag)}")
        k, n = VECTORS[0][2], VECTORS[0][3]
        k_in, k_out, seed_a = derive_material_v05(k, n)
        # Bytes 0..24 are tag-bound: changing them changes an empty-message tag.
        seed_b = bytes([seed_a[0] ^ 1]) + seed_a[1:]
        assert compute_tag_v06(k_in, k_out, seed_a, n, b"", b"") != compute_tag_v06(
            k_in, k_out, seed_b, n, b"", b""
        ), "v0.6 empty-message tag ignores enc_seed[0..24]"
        # Byte 24 is *not* tag-bound: the tag is unchanged, while the KDF differs.
        seed_c = seed_a[:24] + bytes([seed_a[24] ^ 1]) + seed_a[25:]
        tag_a = compute_tag_v06(k_in, k_out, seed_a, n, b"", b"")
        tag_c = compute_tag_v06(k_in, k_out, seed_c, n, b"", b"")
        assert tag_a == tag_c, "v0.6 tag must bind only enc_seed[0..24]"
        assert derive_enc(seed_a, tag_a) != derive_enc(seed_c, tag_c), (
            "v0.6 KDF must use the full enc_seed"
        )
        print("v0.6 tag binds enc_seed[0..24] only; the full seed keys the KDF: True")
        print()

    # ── The CMT-3 demonstration: same (K,N,M), different AAD ──
    k, n = VECTORS[0][2], VECTORS[0][3]
    pt = b"context commitment matters"
    ct_a, tag_a = encrypt_x(k, n, b"aad-A", pt)
    ct_b, tag_b = encrypt_x(k, n, b"aad-B", pt)
    print("--- commitment check (same K,N,M; AAD differs) ---")
    print(f"tag(A) = {hx(tag_a)}")
    print(f"tag(B) = {hx(tag_b)}")
    print(f"tags differ: {tag_a != tag_b}")
    print(f"ct   differ: {ct_a != ct_b}")
    print()

    # The tag must depend on the key.  Two keys that collide on all three derived
    # values (k_in, k_out, enc_seed) give equal tags AND equal keystreams, i.e. one
    # ciphertext opening under both -- but that costs a 2^128 *subkey* collision
    # (all three derive from the 256-bit subkey), and it is a route in the
    # attacker-chosen commitment game, not the target one the crate claims.  The
    # check here is only that the key reaches the tag at all.
    k1 = bytes(32)
    k2 = bytes([1] + [0] * 31)
    n = bytes(24)
    _, tag_k1 = encrypt_x(k1, n, b"", b"msg")
    _, tag_k2 = encrypt_x(k2, n, b"", b"msg")
    assert tag_k1 != tag_k2, "tag does not depend on the key"
    print("--- key-binding check (different K, same N/A/M) ---")
    print("tags differ (required): True")

    # AAD/plaintext split ambiguity: two different (A, M) pairs that concatenate
    # to the same bytes must NOT produce the same tag.
    _, tag_split_a = encrypt_x(bytes(32), n, b"ab", b"c")
    _, tag_split_b = encrypt_x(bytes(32), n, b"a", b"bc")
    assert tag_split_a != tag_split_b, "A||M is ambiguous"
    print("--- length-encoding check (A=ab,M=c vs A=a,M=bc) ---")
    print("tags differ (required): True")
    print()


if __name__ == "__main__":
    main()
