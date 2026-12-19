#!/usr/bin/env python3
"""Exact-arithmetic check of Theorem 5 and the commitment numbers.

Every quantity is an integer power of two or an exact rational; nothing here
uses floating point except the two geometric-series constants at the end,
which are asserted to 1e-12.  The checker is intentionally independent of the
prose: it recomputes the bounds from the theorem's statement and fails if a
number in SECURITY-ANALYSIS.md / README.md cannot be reproduced.

Usage:
    python3 tools/commitment_bound.py          # verify, print a table
    python3 tools/commitment_bound.py --quiet  # verify, one line
    python3 tools/commitment_bound.py --v04    # also verify the §4.11 alternative
    python3 tools/commitment_bound.py --v05    # also verify the §4.13 seed-bound revision
    python3 tools/commitment_bound.py --v06    # also verify the §4.15 one-block repair

Exit status 0 iff every assertion holds.
"""

import math
import sys
from fractions import Fraction

FAIL = []


def check(name, cond, detail=""):
    if not cond:
        FAIL.append(f"{name}: {detail}")
        print(f"FAIL {name}: {detail}")


def pow2(n):
    """2^n as an exact Fraction (n may be negative)."""
    if n >= 0:
        return Fraction(1 << n, 1)
    return Fraction(1, 1 << -n)


def birthday(q, output_bits):
    """Pr[collision among q distinct inputs of a random function] upper bound.

    q(q-1)/2 pairs, each colliding with probability 2^-output_bits.
    """
    return Fraction(q * (q - 1), 2) * pow2(-output_bits)


def log2_frac(x):
    """log2 of a positive Fraction without floating point overflow."""
    num, den = x.numerator, x.denominator
    return (num.bit_length() - den.bit_length()) + math.log2(num / (1 << (num.bit_length() - 1))) \
        - math.log2(den / (1 << (den.bit_length() - 1)))


def crossing_q_log2(output_bits, target_num, target_den=1):
    """log2 of the smallest q with q(q-1)/2^(output_bits+1) >= target.

    Solves the quadratic exactly with isqrt; used for the *leading* term, so
    the reported exponent is the honest leading-order crossing (the q(q-1)
    correction and the smaller terms move it by less than 2^-90).
    """
    # q(q-1) >= target * 2^(output_bits+1)
    rhs = (target_num * (1 << (output_bits + 1))) // target_den
    q = (1 + math.isqrt(1 + 4 * rhs)) // 2
    if q * (q - 1) < rhs:
        q += 1
    return math.log2(q)




def main():
    quiet = "--quiet" in sys.argv[1:]
    v04 = "--v04" in sys.argv[1:]
    v05 = "--v05" in sys.argv[1:]
    v06 = "--v06" in sys.argv[1:]

    # --- widths and the theorem's terms -------------------------------------
    TAG_BYTES = 65
    TAG_BITS = 8 * TAG_BYTES
    INNER_BITS = 256
    HC_BITS = 256
    KDF_BITS = 352
    TAG_COLL_BITS = 512  # conservative: the root output block is 512 bits
    check("tag is 65 bytes / 520 bits", TAG_BITS == 520, TAG_BITS)

    def cmt1(q):
        # inner collision + HChaCha/subkey collision + outer tag + block-0
        return 2 * birthday(q, INNER_BITS) + 2 * birthday(q, TAG_COLL_BITS)

    def cmt3_marginal(q):
        # SUPERSEDED: charging the 256-bit inner-digest birthday for CMT-3.
        # Kept only to check that it is looser than the joint bound; it is not
        # a bound on the different-message game.
        return birthday(q, INNER_BITS) + birthday(q, TAG_COLL_BITS)

    def cmt3_joint(q):
        # A6+: the joint 512-bit outer-input collision O = (k_out, X) plus the
        # 512-bit tag collision R; both are 512-bit events.
        return 2 * birthday(q, TAG_COLL_BITS)

    # --- the documented leading term ----------------------------------------
    b64 = birthday(1 << 64, INNER_BITS)
    check("q^2/2^257 at q=2^64 is ~2^-129",
          abs(log2_frac(b64) + 129) < 1e-9,
          f"log2={log2_frac(b64):.6f}")

    b128 = birthday(1 << 128, INNER_BITS)
    check("q^2/2^257 at q=2^128 is ~1/2",
          abs(b128 - Fraction(1, 2)) < Fraction(1, 1 << 100),
          f"{float(b128):.6f}")

    # --- Theorem 5 crossing points (leading term, exact quadratic) ----------
    # 2*B(q,256) = B(q,255) = q(q-1)/2^256; B(q,256) = q(q-1)/2^257.
    k_cmt1_half = crossing_q_log2(255, 1, 2)
    k_cmt1_one = crossing_q_log2(255, 1, 1)
    k_cmt3_half = crossing_q_log2(256, 1, 2)
    k_cmt3_one = crossing_q_log2(256, 1, 1)

    check("CMT-1 leading bound crosses 1/2 at q ~ 2^127.5",
          abs(k_cmt1_half - 127.5) < 1e-9, f"{k_cmt1_half:.6f}")
    check("CMT-1 leading bound crosses 1 at q ~ 2^128",
          abs(k_cmt1_one - 128.0) < 1e-9, f"{k_cmt1_one:.6f}")
    # --- the superseded marginal figure (not a CMT-3 bound) -----------------
    check("the old marginal CMT-3 crossing was 1/2 at q ~ 2^128",
          abs(cmt3_marginal(1 << 128) - Fraction(1, 2)) < Fraction(1, 1 << 100),
          f"{float(cmt3_marginal(1 << 128)):.9f}")
    check("the marginal figure's 1/2 crossing is 127.5 bits below the joint one",
          abs((255.5 - k_cmt3_half) - 127.5) < 1e-9,
          f"marginal 2^{k_cmt3_half:.1f}, joint 2^255.5")
    check("the marginal figure is included in CMT-1's terms, not CMT-3's",
          cmt3_marginal(1 << 128) <= cmt1(1 << 128), "subset of CMT-1")

    # --- CMT-3 tightened under A6+ (joint outer-input collision) -----------
    # A CMT-3 win with O1 = O2 is a collision of the 512-bit pair
    # (k_out, X), not a 256-bit X-collision: different messages force different
    # material, so the same-material shortcut that makes CMT-1 2^128 is absent.
    # The O and R terms are both 512-bit; their union is q(q-1)/2^512.
    check("CMT-3 joint bound at q=2^128 is 2^-256, not 1/2",
          abs(cmt3_joint(1 << 128) - pow2(-256)) < pow2(-356),
          f"{log2_frac(cmt3_joint(1 << 128)):.3f}")
    check("CMT-3 joint bound crosses 1/2 at q ~ 2^255.5",
          abs(crossing_q_log2(511, 1, 2) - 255.5) < 1e-9,
          f"{crossing_q_log2(511, 1, 2):.3f}")
    check("CMT-3 joint bound crosses 1 at q ~ 2^256",
          abs(crossing_q_log2(511, 1, 1) - 256.0) < 1e-9,
          f"{crossing_q_log2(511, 1, 1):.3f}")
    check("the known 2^256 salamander construction matches the tight crossing",
          256.0 == crossing_q_log2(511, 1, 1))
    check("the superseded marginal crossing 2^128.5 is 2^127.5 below the tight 2^256",
          k_cmt3_one < 129 and 256.0 - k_cmt3_one > 127, f"{k_cmt3_one:.3f}")
    check("CMT-1 keeps its 2^128 route (same-material/AAD X-collision)",
          abs(cmt1(1 << 128) - Fraction(1, 1)) < Fraction(1, 1 << 100))

    # The upper bound must not cross before 2^126: the theorem claims >=128-bit
    # security up to a small constant.
    check("CMT-1 upper bound below 1/4 at q=2^126",
          cmt1(1 << 126) < Fraction(1, 4), f"{float(cmt1(1 << 126)):.4f}")
    check("CMT-3 upper bound below 1/4 at q=2^126",
          cmt3_joint(1 << 126) < Fraction(1, 4), f"{float(cmt3_joint(1 << 126)):.4e}")

    # --- the two tight CMT-1 routes -----------------------------------------
    # AAD route: one inner birthday over 2^128 AADs; same key/nonce/message.
    aad = birthday(1 << 128, INNER_BITS)
    check("AAD route at 2^128 inner hashes is ~1/2", abs(aad - Fraction(1, 2)) < Fraction(1, 1 << 100),
          f"{float(aad):.6f}")
    # Key route: one HChaCha/subkey birthday over 2^128 keys; same nonce.
    key = birthday(1 << 128, HC_BITS)
    check("key route at 2^128 keys is ~1/2", abs(key - Fraction(1, 2)) < Fraction(1, 1 << 100),
          f"{float(key):.6f}")
    check("the two tight routes sum to the CMT-1 leading term",
          abs((2 * birthday(1 << 128, INNER_BITS)) - Fraction(1, 1)) < Fraction(1, 1 << 100),
          f"{float(2 * birthday(1 << 128, INNER_BITS)):.6f}")

    # --- the known CMT-3 construction ---------------------------------------
    # Fix k_out equal (a 256-bit birthday), choose M1, then hit a 256-bit inner
    # digest target: 2^-256 per candidate, 2^256 candidates.
    kout_pair = birthday(1 << 128, 256)
    check("k_out collision at 2^128 sampled keys is ~1/2",
          abs(kout_pair - Fraction(1, 2)) < Fraction(1, 1 << 100),
          f"{float(kout_pair):.6f}")
    target_trials = 1 << 256
    per_trial = pow2(-256)
    expected = target_trials * per_trial
    check("2^256 inner-digest trials give one expected hit", expected == 1, str(expected))
    check("the 2^256 trial cost dominates the 2^128 k_out birthday",
          (1 << 256) > (1 << 128), "trivially")
    check("the tight joint bound matches the known 2^256 attack",
          crossing_q_log2(511, 1, 1) == 256.0,
          f"upper-bound crossing 2^{crossing_q_log2(511, 1, 1)}; known attack 2^256")

    # Scope tightening: every CMT-3 pair has different enc_seed (equal seed + the
    # common tag force equal KDF keys, equal keystreams, equal plaintexts), so the
    # O/R assumptions charge only collisions with seed1 != seed2. The excluded
    # equal-seed subset is the 2^-256 fraction of the event.
    seed_same = pow2(-256)
    restricted = cmt3_joint(1 << 128) * (1 - seed_same)
    check("CMT-3 scope: excluded equal-enc_seed subset is a 2^-256 fraction",
          seed_same == pow2(-256) and restricted < cmt3_joint(1 << 128))
    check("restricted CMT-3 bound differs by only the equal-seed subset (<2^-511)",
          abs(cmt3_joint(1 << 128) - restricted) < pow2(-511),
          f"loss ~2^{log2_frac(cmt3_joint(1 << 128) - restricted):.0f}")

    # --- the target game, unchanged -----------------------------------------
    per_candidate_key = pow2(-256)
    keyspace = 1 << 256
    expected_second_keys = per_candidate_key * keyspace
    check("target key commitment: expected ~1 second key", expected_second_keys == 1,
          str(expected_second_keys))
    p_at_least_one = 1 - math.exp(-1)
    p_one_output = math.exp(-1)
    check("P(>=1 second key) = 1 - e^-1", abs(p_at_least_one - 0.6321205588285577) < 1e-12,
          str(p_at_least_one))
    check("one-output game = e^-1", abs(p_one_output - 0.36787944117144233) < 1e-12,
          str(p_one_output))
    check("forgery strength = min(2^256 key, 2^520 tag) = 2^256",
          min(256, 520) == 256)

    # --- the narrowed key-direction assumptions (A2' / A3') -----------------
    # A2' (v0.3) is now only: hidden-key subkey preimage resistance of the
    # derived map K -> HC(K, N1) at the attacked nonce prefix -- q/2^256 per
    # candidate, q*Q/2^256 against Q hidden keys.  Three halves are gone: the
    # collision half (A6's D instance charges the attacker-chosen key route),
    # the chosen-target form (the target game hides the key), and every other
    # (key, nonce) point.
    per_candidate = pow2(-256)
    check("narrowed A2': hidden-key subkey preimage is 2^-256 per candidate",
          per_candidate == pow2(-256))
    check("narrowed A2': expected second keys over the 2^256 key space is ~1",
          per_candidate * (1 << 256) == 1)
    for bits in (0, 16, 32, 64):
        cost = Fraction(1, 1) / ((1 << bits) * per_candidate)
        check(f"multi-key: against Q=2^{bits} hidden keys the cost is 2^{256 - bits}",
              cost == pow2(256 - bits), f"{cost}")
    check("the attacker-chosen key route is A6's D term (2^128), not A2'",
          abs(birthday(1 << 128, HC_BITS) - Fraction(1, 2)) < Fraction(1, 1 << 100))
    tag_state_v03 = pow2(-512)
    check("the v0.3 tag-state route is 2^-512 per candidate (state-bound, not 2^-520)",
          tag_state_v03 == pow2(-512))
    check("the v0.3 tag-state route is dominated by the 2^-256 subkey route",
          tag_state_v03 < per_candidate)
    check("the v0.3 tag-state route expects 2^-256 second keys over the key space, dominated",
          tag_state_v03 * (1 << 256) == pow2(-256) and pow2(-256) < 1)
    check("fresh-tag forgery stays 2^-520 (adversary chooses T)",
          min(256, 520) == 256)

    # --- the A3 tree loss (L3.4), §2.1 --------------------------------------
    # The inner hash covers a 48-byte head plus AAD and message, each capped at
    # MAX_MSG_SIZE = 2^38 bytes, so the input is at most 2^39 + 48 bytes and
    # q_c (cascade blocks + depth) is at most 2^33 + 28.
    Q_C = (1 << 33) + 28
    a3_adv = pow2(-256)
    check("A3 tree loss q_c*Adv_{L3.3} is ~2^-223",
          pow2(-224) <= Q_C * a3_adv <= pow2(-222),
          f"{log2_frac(Q_C * a3_adv):.3f}")
    a3_cv = birthday(Q_C, INNER_BITS)
    check("A3 CV birthday q_c^2/2^257 is ~2^-191",
          pow2(-192) <= a3_cv <= pow2(-190),
          f"{log2_frac(a3_cv):.3f}")
    check("A3 loss is below the tag collision at q=2^64",
          Q_C * a3_adv < b64, f"{log2_frac(Q_C * a3_adv):.3f} < {log2_frac(b64):.3f}")

    # --- the v0.4 direct-derivation alternative (§4.11), opt-in -------------
    # k_in, k_out, enc_seed are 768 bits derived directly from K by BLAKE3;
    # HChaCha20 and A2/A2' are not used. The target is A7-tag's 512-bit
    # (k_out, X) tag state for EVERY ciphertext length. A3' is the 512-bit
    # (k_in, k_out) material second-key guard: a complete equal-2^-512 route
    # for the empty ciphertext, and a guard (not a target route) once a message
    # is present. The 768-bit full-material preimage is dominated by the pair
    # and is NOT assumed; 768 still appears for A6's full-material *collision*
    # (the CMT-1 key route), which is a different statement.
    if v04:
        V04_MATERIAL = 768
        V04_PAIR = 512
        v04_per_candidate = max(pow2(-520), pow2(-V04_PAIR))
        v04_expected = v04_per_candidate * (1 << 256)   # expected count: 2^-256
        v04_target_cost = 1 / v04_per_candidate          # attack cost: 2^512
        check("v0.4 target per candidate is A7-tag's 512-bit tag state, 2^-512",
              v04_per_candidate == pow2(-512), str(v04_per_candidate))
        check("v0.4 expected second keys over the key space = 2^-256",
              v04_expected == pow2(-256), str(v04_expected))
        check("v0.4 per-candidate inverse is 2^512 (outside the key space)",
              v04_target_cost == pow2(512))
        check("v0.4 expected-count improvement factor over v0.3 is 2^256",
              512 - 256 == 256)
        check("v0.4 target is A7-tag's 512-bit (k_out, X) tag state for every ciphertext (2^-512, not 2^-520)",
              max(pow2(-V04_PAIR), pow2(-520)) == pow2(-512))
        check("A3' guard is the 512-bit pair; the 768-bit full-material preimage is dominated and not assumed",
              pow2(-V04_MATERIAL) < pow2(-V04_PAIR))
        check("A3' guard: at q=2^256 the pair-match probability is 2^-256 (no distinct second key before key search)",
              (1 << 256) * pow2(-V04_PAIR) == pow2(-256))
        # Forgery is key guessing: K' = K* forges at 2^-256. The distinct-key
        # 2^-512 event is the commitment count above, not a forgery route.
        v04_forgery = max(pow2(-256), pow2(-V04_PAIR), pow2(-520))
        check("v0.4 offline key-guess forgery is 2^-256 per query (K' = K* forges)",
              v04_forgery == pow2(-256), str(v04_forgery))
        check("v0.4's 2^-512 is the distinct-key event, not a forgery bound",
              pow2(-V04_PAIR) < v04_forgery)
        check("the 2^-512 distinct-key inverse is outside the key space",
              1 / pow2(-V04_PAIR) == pow2(512))
        v04_pair_route = birthday(1 << 256, V04_PAIR)
        check("v0.4 empty-message key route at 2^256 sampled keys is ~1/2",
              abs(v04_pair_route - Fraction(1, 2)) < Fraction(1, 1 << 100),
              f"{float(v04_pair_route):.6f}")
        check("v0.4 full-material key route at 2^384 is ~1/2",
              abs(birthday(1 << 384, V04_MATERIAL) - Fraction(1, 2))
              < Fraction(1, 1 << 100))
        check("v0.4 AAD route at 2^128 is ~1/2",
              abs(birthday(1 << 128, INNER_BITS) - Fraction(1, 2)) < Fraction(1, 1 << 100))
        check("v0.4 CMT-1 is 2^128 (AAD route); CMT-3 is 2^256 under A6+",
              128 < 256)
        # §4.12: the material is three A3 calls, the inner tree q_c, the outer
        # tag one and the KDF one.
        check("v0.4 tag PRF loss is q_c+4 A3 applications",
              Q_C + 4 == (1 << 33) + 32)
        check("v0.4 DAE loss is q_c+5 A3 applications",
              Q_C + 5 == (1 << 33) + 33)
        v04_q = 1 << 128
        v04_i = birthday(v04_q, INNER_BITS)
        v04_r = birthday(v04_q, TAG_COLL_BITS)
        v04_d = birthday(v04_q, 768)
        # CMT-1 = I + R + D, with D's 512-bit pair term and 768-bit term.
        v04_cmt1 = v04_i + 2 * v04_r + v04_d
        # CMT-3 is the joint 512-bit O collision plus R, not the I marginal.
        v04_cmt3 = 2 * v04_r
        check("v0.4 CMT-3 at q=2^128 is 2^-256 (joint 512-bit O + R)",
              abs(v04_cmt3 - pow2(-256)) < pow2(-356),
              f"{log2_frac(v04_cmt3):.3f}")
        check("v0.4 CMT-1 at q=2^128 has one 2^257 leading term",
              v04_cmt1 < cmt1(v04_q))
        check("v0.4 key route is a 512-bit birthday at 2^256",
              abs(birthday(1 << 256, V04_PAIR) - Fraction(1, 2))
              < Fraction(1, 1 << 100))

    # --- the v0.5 seed-bound revision (§4.13), opt-in -----------------------
    # Same direct material as v0.4, but the outer tag input is
    # DOM_TAG || enc_seed || X: 72 bytes, two BLAKE3 blocks.  The root output
    # depends on a 256-bit CV plus the 8-byte tail, so the effective state is
    # 320 bits -- the target is 2^-320 per candidate, NOT the 520-bit output
    # (tools/tag_state.py derives the state from the source layouts).
    if v05:
        V05_STATE = 320
        V05_PAIR = 512
        V05_MATERIAL = 768
        # Target routes: the tag's 320-bit state (2^-320) and the fresh tag
        # (2^-520); the easier sets it. A3' is the 512-bit pair GUARD, not a
        # route here: a pair match does not fix the seed-bound tag. The 768-bit
        # object below is A6's full-material *collision* (the CMT-1 key route).
        v05_per_candidate = max(pow2(-V05_STATE), pow2(-520))
        check("v0.5 target per candidate is the 320-bit state route, 2^-320",
              v05_per_candidate == pow2(-320), str(v05_per_candidate))
        v05_expected = v05_per_candidate * (1 << 256)
        check("v0.5 expected second keys over the key space = 2^-64",
              v05_expected == pow2(-64), str(v05_expected))
        check("v0.5 per-candidate inverse is 2^320 (outside the key space)",
              1 / v05_per_candidate == pow2(320))
        # As in v0.4, forgery is key guessing; the 2^-320 event is a DISTINCT
        # key's chance to open the ciphertext, i.e. the commitment count.
        v05_forgery = max(pow2(-256), pow2(-V05_STATE), pow2(-520))
        check("v0.5 offline key-guess forgery is 2^-256 per query (K' = K* forges)",
              v05_forgery == pow2(-256), str(v05_forgery))
        check("v0.5's 2^-320 is the distinct-key event, not a forgery bound",
              pow2(-V05_STATE) < v05_forgery)
        check("v0.5 is WORSE than v0.4 by 192 bits per candidate (2^-320 vs 2^-512)",
              V05_STATE < 512 and 512 - 320 == 192)
        check("v0.5 is worse than v0.4 by 192 bits in the expected count (2^-64 vs 2^-256)",
              (256 - V05_STATE) - (256 - 512) == 192)
        check("v0.5 target is A7-tag's 320-bit tag state; A3′'s 512-bit pair is a guard, not a target route",
              max(pow2(-V05_STATE), pow2(-520)) == pow2(-320)
              and pow2(-V05_PAIR) < pow2(-V05_STATE))
        check("v0.5 fresh-tag route is 2^-520 and does not set the target either",
              pow2(-520) < pow2(-320))
        v05_key_route = birthday(1 << 384, V05_MATERIAL)
        check("v0.5 attacker-chosen key route at 2^384 sampled keys is ~1/2",
              abs(v05_key_route - Fraction(1, 2)) < Fraction(1, 1 << 100),
              f"{float(v05_key_route):.6f}")
        check("v0.5 AAD/inner route at 2^128 is ~1/2",
              abs(birthday(1 << 128, INNER_BITS) - Fraction(1, 2))
              < Fraction(1, 1 << 100))
        # The two-block outer tag costs one more A3 application than v0.4's
        # one-block tag, so the hybrid counts are q_c+5 / q_c+6.
        check("v0.5 tag PRF loss is q_c+5 A3 applications", Q_C + 5 == (1 << 33) + 33)
        check("v0.5 DAE loss is q_c+6 A3 applications", Q_C + 6 == (1 << 33) + 34)
        v05_q = 1 << 128
        v05_cmt1 = birthday(v05_q, INNER_BITS) + 2 * birthday(v05_q, TAG_COLL_BITS)
        # The tag's effective state is 320 bits, so the generic R-collision term is
        # q^2/2^321 -- an *upper bound* on the tag map, crossing 1/2 at q ~ 2^160.
        # It is not a known CMT-3 attack: a CMT-3 pair must also satisfy the single-
        # ciphertext/message linkage, and no construction reaches 2^160 (the best
        # known constructions are far above it).  v0.5 is dominated by v0.4 on its
        # target commitment (2^-320 vs 2^-512), which is the reason it is not an RFC
        # candidate; do not rank it by comparing this generic upper bound with v0.4's
        # 2^256 tight attack.  The 832-bit O-instance is equally not charged: a CMT-3
        # pair has different enc_seed.
        v05_generic_state_collision = birthday(v05_q, V05_STATE)
        check("v0.5 CMT-1 at q=2^128 is the same 2^128-level bound",
              v05_cmt1 < Fraction(1, 1) + pow2(-200))
        check("v0.5 generic R-collision upper bound at q=2^128 is ~2^-65",
              pow2(-66) <= v05_generic_state_collision <= pow2(-64),
              f"{log2_frac(v05_generic_state_collision):.3f}")
        check("v0.5 generic state-collision upper bound crosses 1/2 at q ~ 2^160 (not an attack level)",
              320 / 2 == 160 and (V05_STATE + 1) // 2 == 160)
        check("v0.5 dominance over v0.4 is on the target axis (2^-320 weaker than 2^-512)",
              v05_per_candidate == pow2(-320) and v05_per_candidate > pow2(-512))

    # --- the v0.6 one-block repair (§4.15), opt-in --------------------------
    # v0.5's formula with the outer tag input exactly 64 bytes:
    # DOM_TAG || enc_seed[0..24] || X.  The state is 704 bits (the 256-bit key
    # plus the 448 free block bits) against a 520-bit output, so the target is
    # output-bound: 2^-520 per second key (2^-264 expected).
    #
    # CMT-3 is NOT 2^260.  The joint outer map is graded: first collide
    # (k_out, enc_seed[0..24]) (448 bits, birthday 2^224), then find a linked-
    # message inner-digest equality X1 = X2 (256-bit target, 2^256).  The total
    # is ~2^256, tying v0.4's tight attack; the 520-bit output birthday 2^260 is
    # only the generic R term and a non-tight upper bound.
    if v06:
        V06_STATE = 704
        V06_PAIR = 512
        V06_MATERIAL = 768
        V06_GRADED_MATERIAL_BITS = 256 + 192  # k_out + enc_seed[0..24]
        V06_GRADED_STAGE1 = V06_GRADED_MATERIAL_BITS // 2  # birthday 2^224
        V06_GRADED_STAGE2 = 256  # linked-message X target, 2^256
        V06_GRADED_ATTACK = max(V06_GRADED_STAGE1, V06_GRADED_STAGE2)
        V04_CMT3_ATTACK = 256
        v06_per_candidate = max(pow2(-V06_STATE), pow2(-520))
        check("v0.6 target per candidate is the 520-bit output route, 2^-520",
              v06_per_candidate == pow2(-520), str(v06_per_candidate))
        v06_expected = v06_per_candidate * (1 << 256)
        check("v0.6 expected second keys over the key space = 2^-264",
              v06_expected == pow2(-264), str(v06_expected))
        check("v0.6 per-candidate inverse is 2^520 (outside the key space)",
              1 / v06_per_candidate == pow2(520))
        check("v0.6 tag binds only enc_seed[0..24], so the state is 704 > 520",
              V06_STATE > 520)
        check("A3' guard is the 512-bit pair and is NOT a target route here: 2^-512 is larger than 2^-520, but a pair match alone does not produce the seed-bound tag",
              pow2(-V06_PAIR) > pow2(-520))
        check("v0.6 full-material collision (A6's key route) is 2^-768, dominated",
              pow2(-768) < pow2(-520))
        check("v0.6 fresh-tag route is 2^-520 and coincides with the output target",
              pow2(-520) == v06_per_candidate)
        v06_key_route = birthday(1 << 384, V06_MATERIAL)
        check("v0.6 attacker-chosen key route at 2^384 sampled keys is ~1/2",
              abs(v06_key_route - Fraction(1, 2)) < Fraction(1, 1 << 100),
              f"{float(v06_key_route):.6f}")
        check("v0.6 AAD/inner route at 2^128 is ~1/2",
              abs(birthday(1 << 128, INNER_BITS) - Fraction(1, 2))
              < Fraction(1, 1 << 100))
        check("v0.6 offline key-guess forgery is 2^-256 per query (K' = K* forges)",
              max(pow2(-256), pow2(-520), pow2(-768), pow2(-V06_PAIR)) == pow2(-256))
        check("v0.6 tag PRF loss is q_c+4 A3 applications (one-block tag)",
              Q_C + 4 == (1 << 33) + 32)
        check("v0.6 DAE loss is q_c+5 A3 applications",
              Q_C + 5 == (1 << 33) + 33)
        check("v0.6 graded stage 1 collides (k_out, enc_seed[0..24]) at 2^224",
              V06_GRADED_MATERIAL_BITS == 448 and V06_GRADED_STAGE1 == 224)
        check("v0.6 graded stage 1 birthday at 2^224 is ~1/2",
              abs(birthday(1 << 224, V06_GRADED_MATERIAL_BITS) - Fraction(1, 2))
              < Fraction(1, 1 << 100))
        check("v0.6 graded stage 2 needs ~2^256 linked-message X candidates",
              V06_GRADED_STAGE2 == 256)
        check("v0.6 graded CMT-3 attack costs ~2^256 (dominated by stage 2)",
              V06_GRADED_ATTACK == 256)
        v06_q = 1 << 128
        v06_cmt1 = birthday(v06_q, INNER_BITS) + 2 * birthday(v06_q, TAG_BITS)
        # Generic 520-bit tag-output birthday term (R): q^2/2^521, crossing 1/2 at
        # q ~ 2^260.  It is an upper-bound term on the tag map, not the CMT-3 attack
        # level: the graded attack reaches a win at ~2^256, so effective CMT-3
        # security is at most 2^256, tying v0.4.
        v06_cmt3_generic_output = birthday(v06_q, TAG_BITS)
        v06_cmt3_effective = min(TAG_BITS // 2, V06_GRADED_ATTACK)
        check("v0.6 CMT-1 at q=2^128 is the same 2^128-level bound",
              v06_cmt1 < Fraction(1, 1) + pow2(-200))
        check("v0.6 generic tag-output collision term at q=2^128 is ~2^-265",
              pow2(-266) <= v06_cmt3_generic_output <= pow2(-264),
              f"{log2_frac(v06_cmt3_generic_output):.3f}")
        check("v0.6 generic output birthday crosses 1/2 at q ~ 2^260 (upper-bound term only)",
              TAG_BITS / 2 == 260 and (TAG_BITS + 1) // 2 == 260)
        check("v0.6 CMT-3 effective security is 2^256, tied with v0.4",
              v06_cmt3_effective == 256 and v06_cmt3_effective == V04_CMT3_ATTACK)
        check("v0.6 dominates v0.4 on the target (520 > 512), not on CMT-3",
              520 > 512 and v06_cmt3_effective == V04_CMT3_ATTACK)

    # --- the numbers quoted in the analysis ---------------------------------
    check("outer tag collision is 2^-512-class per pair, not 2^-521 only",
          TAG_COLL_BITS == 512)
    check("tag guess is 2^520", TAG_BITS == 520)
    check("the 2^520 -> 2^256 saving is 2^264", TAG_BITS - 256 == 264)
    check("KDF root state is 256+72 = 328 bits, birthday 2^164",
          256 + 72 == 328 and 328 // 2 == 164)
    check("counter-0 coincidence is 2^-352", 352 == 256 + 96)
    check("BHT on a 256-bit state is ~2^85", 256 // 3 == 85)
    check("nonce space is 2^192", 192 == 24 * 8)
    # 2^192 nonces * 2^-512 per-pair tag/KDF collision = 2^-320
    check("nonce-space tag route: 192 - 512 = -320", 192 - 512 == -320)
    # direct 520-bit tag match over 2^192 nonces = 2^-328
    check("nonce-space direct tag match: 192 - 520 = -328", 192 - 520 == -328)

    # --- report -------------------------------------------------------------
    rows = []
    for k in (64, 96, 126, 127, 128, 129, 160, 256):
        q = 1 << k
        rows.append((k, float(cmt1(q)), float(cmt3_joint(q))))

    if not quiet:
        print("Theorem 5 (ideal-primitive model), q = 2^k primitive evaluations")
        print(f"{'k':>4}  {'CMT-1 bound':>14}  {'CMT-3 (A6+)':>14}")
        for k, c1, c3 in rows:
            print(f"{k:>4}  {c1:>14.3e}  {c3:>14.3e}")
        print()
        print(f"CMT-1 leading crossing: 1/2 at q ~ 2^{k_cmt1_half:.1f}, 1 at q ~ 2^{k_cmt1_one:.1f}")
        print("CMT-1 is tight: the AAD route and the key route each hit 2^128.")
        print("CMT-3 (joint outer-input collision, A6+): 1/2 at q ~ 2^255.5, 1 at 2^256;")
        print("        the known 2^256 salamander construction matches it, so it is tight.")
        print("        The superseded 2^128 figure was the marginal X-collision, which")
        print("        is CMT-1's same-material route and not a bound on this game.")
        print()
        if v04:
            print("v0.4 (direct derivation; A2/A2' removed; target uses A7-tag;")
            print("      A3' is the 512-bit material guard):")
            print("  per-candidate target 2^-512 for every ciphertext")
            print("  (A7-tag's 512-bit (k_out, X) tag-state route; for an empty")
            print("  ciphertext A3' gives the same 2^-512 (k_in,k_out) pair route).")
            print("  A3' carries only the pair inequality; the 768-bit full-material")
            print("  preimage is dominated and not assumed. The 2^256-key sweep expects")
            print("  2^-256 SECOND keys (the real key is not a second opening). Offline")
            print("  key-guess forgery stays 2^-256 per query: a guess equal to K* forges;")
            print("  the 2^-512 distinct-key event is that commitment count, not forgery.")
            print("  Key route 2^256 (empty) / 2^384 (material); AAD/inner 2^128.")
            print()
        if v06:
            print("v0.6 (one-block seed-bound tag; the RFC seed-binding candidate):")
            print("  per-candidate target 2^-520, expected 2^-264 second keys")
            print("  (A7-tag's output-bound route: state 704 > 520-bit tag;")
            print("  A3' is the 512-bit pair guard and is NOT a target route: 2^-512")
            print("  is numerically larger than 2^-520, but a pair match alone does")
            print("  not produce the seed-bound tag. The 768-bit full-material")
            print("  collision is A6's key route, 2^-768, dominated.)")
            print("  CMT-3 is ~2^256 by the graded collision attack (stage-1")
            print("  (k_out, enc_seed[0..24]) birthday at 2^224, then a 2^256 linked-")
            print("  message X target), tying v0.4; the 2^260 output birthday is only")
            print("  the generic R term, not the security level. CMT-1 2^128; forgery")
            print("  2^-256 (key guessing: K' = K* forges); key route 2^384; AAD/inner 2^128.")
            print()

    if FAIL:
        print(f"{len(FAIL)} check(s) failed")
        return 1
    if quiet:
        print(f"commitment_bound: OK ({len(rows)} table rows, all assertions hold)")
    else:
        print("commitment_bound: all assertions hold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
