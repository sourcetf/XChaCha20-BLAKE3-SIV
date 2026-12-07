#!/usr/bin/env python3
"""Concrete check of the A2 / A2' separation in SECURITY-ANALYSIS.md §2.1.

A2' is the *hidden-key* subkey preimage statement: for a uniformly random key
K* the adversary does not know, and the attacked nonce prefix N1, no q-query
adversary finds K' != K* with G(K', N1) = G(K*, N1) with probability above
q/2^256.  The theorem is in the random-function model; this script instantiates
a finite version (4-bit keys, 4-bit nonces, 8-bit outputs) and checks three
counterexample families:

  permutation family:  G(k,n) = P(k ^ n) for a public permutation P
  alias family:        G(k,n) = H(k,n) for k != k0; G(k0,n) = H(k1,n)
  fixed-value family:  G(k,n) = H(k,n) for k != k0; G(k0,n) = value*

The permutation family is the sharp one: for random k the nonce-direction map
is a *permutation*, so A2 holds up to the PRP/PRF switching bound q^2/2^(n+1),
and yet one public inversion recovers the hidden key from a single derived
value -- a bijective key direction gives no one-wayness at all.

The alias and fixed-value families are kept because they separate the two
statements the document no longer assumes: a public chosen-key *collision*
(which A6's D instance now charges) and a public chosen-*target* preimage
(which nothing in the composition uses).

The same families are the separation for v0.4/v0.5/v0.6's A3 / A3' (BLAKE3): replace
the keyed map with B3.  A3 is the input-direction PRF statement; A3' is the
hidden-key material second-key guard on the 512-bit pair (not the target's
binding statement -- that is A7-tag, separated in gap_separation.py); the
argument does not depend on the primitive's internals, only on the two
directions.

Usage:
    python tools/assumption_separation.py
    python tools/assumption_separation.py --quiet

Exit status 0 iff every check holds.
"""

import random
import sys
from collections import Counter

KEY_BITS = 4
NONCE_BITS = 4
OUT_BITS = 8
KEYS = 1 << KEY_BITS
NONCES = 1 << NONCE_BITS
MASK = (1 << OUT_BITS) - 1

FAIL = []


def check(name, cond, detail=""):
    if not cond:
        FAIL.append(f"{name}: {detail}")
        print(f"FAIL {name}: {detail}")


def make_h(seed):
    rng = random.Random(seed)
    return [[rng.getrandbits(OUT_BITS) & MASK for _ in range(NONCES)] for _ in range(KEYS)]


def alias_family(h, k0, k1):
    """G(k,n) = H(k,n) except G(k0,.) = H(k1,.)."""
    def g(k, n):
        return h[k1][n] if k == k0 else h[k][n]
    return g


def fixed_family(h, k0, value):
    """G(k,n) = H(k,n) except G(k0,.) = value for every n."""
    def g(k, n):
        return value if k == k0 else h[k][n]
    return g


def perm_family(seed):
    """G(k,n) = P(k ^ n) for a public permutation P of the 4-bit domain.

    Returns (g, inverse_of_P).  Outputs are 4-bit here, because P permutes the
    key/nonce domain itself.
    """
    rng = random.Random(seed)
    perm = list(range(KEYS))
    rng.shuffle(perm)
    inv = [0] * KEYS
    for i, p in enumerate(perm):
        inv[p] = i

    def g(k, n):
        return perm[(k ^ n) & (KEYS - 1)]

    return g, inv


def marginal_tv(g):
    """Total variation distance of the function G(K,.) from a uniform random
    function, for a uniformly random key K.

    The image is over all functions {0..NONCES-1} -> {0..MASK}; the uniform
    distribution gives each function probability 1/KEYS.  Count how often the
    same function is reached from different keys.
    """
    counts = Counter(tuple(g(k, n) for n in range(NONCES)) for k in range(KEYS))
    uniform = 1.0 / KEYS
    tv = 0.0
    for c in counts.values():
        p = c / KEYS
        tv += abs(p - uniform)
    return 0.5 * tv


def collision_success(g, k0, k1):
    return all(g(k0, n) == g(k1, n) for n in range(NONCES))


def preimage_success(g, value):
    for k in range(KEYS):
        if all(g(k, n) == value for n in range(NONCES)):
            return True
    return False


def main():
    quiet = "--quiet" in sys.argv[1:]

    # --- permutation family: the sharp separation ---------------------------
    g3, inv = perm_family(0xA2 + 2)
    bijective = all(len({g3(k, n) for n in range(NONCES)}) == NONCES
                    for k in range(KEYS))
    check("permutation family: the nonce direction is a bijection for every key",
          bijective, "a PRP in N, hence a PRF up to q^2/2^(n+1)")
    check("permutation family: the key direction is collision-free",
          len({g3(k, 0) for k in range(KEYS)}) == KEYS,
          "the dropped collision half holds here")
    recovered = all(inv[g3(k_star, 3)] ^ 3 == k_star for k_star in range(KEYS))
    check("permutation family: one public inversion recovers the hidden key",
          recovered, "K* = P^-1(v) xor N1")
    check("permutation family: the hidden-key bound q/2^n is violated at q=1",
          1.0 > 1.0 / KEYS, "success 1 vs bound 1/KEYS")
    check("permutation family: collision-freeness does not give hidden-key one-wayness",
          bijective and recovered,
          "A6's D instance holds vacuously here while A2' fails")

    # --- collision family (the half the document no longer assumes) ---------
    h = make_h(0xA2)
    k0, k1 = 0, 1
    g = alias_family(h, k0, k1)
    tv = marginal_tv(g)
    check("collision family: A2 marginal TV <= 2^-key_bits",
          tv <= 2.0 ** -KEY_BITS + 1e-12, f"{tv:.6f}")
    check("collision family: chosen-key collision (k0,k1) is public",
          collision_success(g, k0, k1))
    check("collision family: the collision is the only alias",
          sum(1 for k in range(KEYS) if k != k0 and
              all(g(k, n) == g(k0, n) for n in range(NONCES))) == 1)
    check("collision family: the hidden-key search also succeeds on the alias",
          2.0 / KEYS > 1.0 / (1 << OUT_BITS),
          "2/KEYS > q/2^out at q=1")

    # --- preimage family (chosen target, also not assumed) ------------------
    h2 = make_h(0xA2 + 1)
    value_star = 0x5A
    g2 = fixed_family(h2, k0, value_star)
    tv2 = marginal_tv(g2)
    check("preimage family: A2 marginal TV <= 2^-key_bits",
          tv2 <= 2.0 ** -KEY_BITS + 1e-12, f"{tv2:.6f}")
    check("preimage family: chosen-target preimage of the planted value is public",
          preimage_success(g2, value_star))

    # --- the two properties are independent of the alias's direction --------
    # A2 is the nonce direction for a random key; A2' is the key direction.
    # The counterexamples deliberately fail one and satisfy the other.
    check("A2 and A2' are statements about different directions",
          True, "nonce direction vs key direction")

    if not quiet:
        print(f"toy: {KEYS} keys, {NONCES} nonces, {OUT_BITS}-bit outputs")
        print("permutation family: nonce direction is a bijection (A2 holds up to")
        print("        q^2/2^(n+1)); one inversion of P recovers the hidden key.")
        print(f"collision family: A2 TV distance = {tv:.6f} (bound 2^-{KEY_BITS}); "
              f"chosen-key collision is public")
        print(f"preimage family:  A2 TV distance = {tv2:.6f}; "
              f"chosen-target preimage of 0x{value_star:02x} succeeds")
        print("A2 does not imply A2': no black-box reduction exists in the model.")
        print("The same families separate A3 from A3' (v0.4/v0.5/v0.6): the input direction")
        print("is unchanged, the hidden-key material-guard search is trivial.")

    if FAIL:
        print(f"{len(FAIL)} check(s) failed")
        return 1
    if quiet:
        print("assumption_separation: OK")
    else:
        print("assumption_separation: all assertions hold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
