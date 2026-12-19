#!/usr/bin/env python3
"""Separate marginal collision resistance (A6) from joint collision resistance (A6+).

Why this exists
---------------
Theorem 5's CMT-3 case `O1 = O2` means

    k_out(c1) = k_out(c2)   and   X(c1) = X(c2),

i.e. a collision of the **512-bit outer-input map** `O(c) = (k_out(c), X(c))`.
The earlier bound charged only the 256-bit X-collision marginal `q^2/2^257`,
which is loose by 2^128.  A6 is stated for every map the theorem collides, and
the 512-bit `O` is one of them; an earlier draft called that instance **A6+**.
It is the same collision-resistance property on a wider map, not a seventh
assumption -- but it is not implied by the two marginal instances, and this tool
is the finite witness.  (Every CMT-3 pair has `enc_seed1 != enc_seed2`, so the
instance is only needed over those pairs; this toy ignores the seed, which makes
the separation conservative -- the excluded equal-seed pairs are CMT-1.)
Scope: the 512-bit `(k_out, X)` mapping of v0.3/v0.4. For v0.5/v0.6 the tag binds
seed material, so this 512-bit object does not describe those revisions; see
SECURITY-ANALYSIS.md §4.13/§4.15 and `commitment_bound.py --v05/--v06`.

Toy family
----------
Let H be a random function with n-bit outputs.

  * aligned:      k_out(c) = H(c),      X(c) = H(c)
  * independent:  k_out(c) = H0(c),     X(c) = H1(c)

In both, each marginal is collision-resistant at the birthday level q^2/2^(n+1)
(so A6's per-component form holds).  But the joint map O is only as hard as its
two components: in the aligned family an X collision *is* an O collision, so O
collides at q^2/2^(n+1), not q^2/2^(2n+1).  A finite model, not a statement about
BLAKE3; it says the `O`-instance of A6 is genuinely a separate statement from its
`I`-instance, which is why A6 lists `O` explicitly rather than deriving it.

Usage:
    python3 tools/joint_collision_separation.py
    python3 tools/joint_collision_separation.py --bits 20 --quiet
"""

import argparse
import math
import sys

M64 = (1 << 64) - 1
GOLDEN = 0x9E3779B97F4A7C15


def mix(x):
    x &= M64
    x ^= x >> 30
    x = (x * 0xBF58476D1CE4E5B9) & M64
    x ^= x >> 27
    x = (x * 0x94D049BB133111EB) & M64
    x ^= x >> 31
    return x


def H(seed, c, bits):
    return mix((seed ^ GOLDEN) + ((c + GOLDEN) & M64)) & ((1 << bits) - 1)


def samples_for(bits):
    return 8 * (1 << (bits // 2)) + 64


def count_collisions(pairs):
    pairs.sort()
    total = 0
    run = 1
    for i in range(1, len(pairs)):
        if pairs[i] == pairs[i - 1]:
            run += 1
        else:
            total += run * (run - 1) // 2
            run = 1
    total += run * (run - 1) // 2
    return total


def run(bits, aligned):
    q = samples_for(bits)
    mask = (1 << bits) - 1
    i_vals = []
    o_vals = []
    for c in range(q):
        if aligned:
            x = H(0xC0FFEE, c, bits)
            kout = x
        else:
            kout = H(0xC0FFEE, c, bits)
            x = H(0xBEEF, c, bits)
        i_vals.append(x)
        o_vals.append((kout << bits) | x)  # 2n-bit pair
    return q, count_collisions(i_vals), count_collisions(o_vals), mask


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", type=int, default=16)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    n = args.bits
    q, i_al, o_al, _ = run(n, aligned=True)
    _, i_ind, o_ind, _ = run(n, aligned=False)

    # Expected birthdays: q(q-1)/2 / 2^n for a component, q(q-1)/2 / 2^(2n)
    # for an independent pair.
    def bday(bits):
        return q * (q - 1) / 2 / (1 << bits)

    # The marginals are birthday-limited in both families (within Poisson noise).
    tol_i = 6 * math.sqrt(max(bday(n), 1))
    assert abs(i_al - bday(n)) <= tol_i, (i_al, bday(n))
    assert abs(i_ind - bday(n)) <= tol_i, (i_ind, bday(n))
    # The aligned joint map collides at the marginal rate, not the 2n-bit rate.
    assert o_al > 4 * max(o_ind, 1), (o_al, o_ind)
    assert o_al >= 0.2 * bday(n), (o_al, bday(n))
    assert o_ind <= 4 * bday(2 * n) + 4, (o_ind, bday(2 * n))

    if not args.quiet:
        print(f"n={n}, q={q} samples (8*2^(n/2)+64)")
        print(f"{'family':<12} {'I collisions':>14} {'O collisions':>14} "
              f"{'E[I]':>10} {'E[O]':>10}")
        print(f"{'aligned':<12} {i_al:>14} {o_al:>14} "
              f"{bday(n):>10.2f} {bday(n):>10.2f}")
        print(f"{'independent':<12} {i_ind:>14} {o_ind:>14} "
              f"{bday(n):>10.2f} {bday(2 * n):>10.2f}")
        print()
        print("Both families satisfy the marginal birthday A6. In the aligned")
        print("family an X collision is an O collision, so the joint map is")
        print("birthday-limited at 2^(n/2), not 2^n: marginal collision")
        print("resistance does not imply joint collision resistance. The tight")
        print("CMT-3 bound therefore assumes A6+ on the actual 512-bit")
        print("outer-input map. This is a finite model, not BLAKE3.")

    if args.quiet:
        print("joint_collision_separation: OK (the O-instance is not implied by the marginals)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
