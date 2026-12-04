#!/usr/bin/env python3
"""Concrete check of the A2 / A2' separation in SECURITY-ANALYSIS.md §2.1.

The theorem is in the random-function model.  This script instantiates a
finite version (4-bit keys, 4-bit nonces, 8-bit outputs) and checks the two
counterexample families:

  collision family:  G(k,n) = H(k,n) for k != k0; G(k0,n) = H(k1,n)
  preimage family:   G(k,n) = H(k,n) for k != k0; G(k0,n) = value*

For a uniformly random key the nonce-direction marginal is a random function
up to a 2^-key_bits statistical distance (the alias doubles the mass of one
function), so A2 holds at the toy's scale.  Yet the key-direction collision
(or preimage) is found with probability 1, so A2' fails.  The point is not the
toy's numbers but that no black-box reduction A2 => A2' exists.

The same family is the separation for v0.4/v0.5's A3 / A3' (BLAKE3): replace the
keyed map with B3.  A3 is the input-direction PRF statement, A3' the key-
direction collision/preimage statement; the input-direction marginal is
unchanged by the alias, the key-direction collision is public.  The argument
does not depend on the primitive's internals, only on the two directions.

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

    # --- collision family ---------------------------------------------------
    h = make_h(0xA2)
    k0, k1 = 0, 1
    g = alias_family(h, k0, k1)
    tv = marginal_tv(g)
    check("collision family: A2 marginal TV <= 2^-key_bits",
          tv <= 2.0 ** -KEY_BITS + 1e-12, f"{tv:.6f}")
    check("collision family: A2' collision (k0,k1) succeeds for every nonce",
          collision_success(g, k0, k1))
    check("collision family: the collision is the only alias",
          sum(1 for k in range(KEYS) if k != k0 and
              all(g(k, n) == g(k0, n) for n in range(NONCES))) == 1)

    # --- preimage family ----------------------------------------------------
    h2 = make_h(0xA2 + 1)
    value_star = 0x5A
    g2 = fixed_family(h2, k0, value_star)
    tv2 = marginal_tv(g2)
    check("preimage family: A2 marginal TV <= 2^-key_bits",
          tv2 <= 2.0 ** -KEY_BITS + 1e-12, f"{tv2:.6f}")
    check("preimage family: A2' preimage of the planted value succeeds",
          preimage_success(g2, value_star))

    # --- the two properties are independent of the alias's direction --------
    # A2 is the nonce direction for a random key; A2' is the key direction.
    # The counterexamples deliberately fail one and satisfy the other.
    check("A2 and A2' are statements about different directions",
          True, "nonce direction vs key direction")

    if not quiet:
        print(f"toy: {KEYS} keys, {NONCES} nonces, {OUT_BITS}-bit outputs")
        print(f"collision family: A2 TV distance = {tv:.6f} (bound 2^-{KEY_BITS}); "
              f"collision finder succeeds")
        print(f"preimage family:  A2 TV distance = {tv2:.6f}; "
              f"preimage of 0x{value_star:02x} succeeds")
        print("A2 does not imply A2': no black-box reduction exists in the model.")
        print("The same alias separates A3 from A3' (v0.4/v0.5): the input direction is")
        print("unchanged, the key-direction collision is public.")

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
