#!/usr/bin/env python3
"""Historical separation: A6 collision resistance does not imply A7 target resistance.

The earlier, marginal-only analysis of Theorem 5 bounded CMT-3 with the
256-bit inner-digest collision and therefore reached for an extra chosen-key
*target* (second-preimage) property (A7) to explain the `2^256` salamander
construction.  The refined bound does not need A7: the CMT-3 `O₁ = O₂` branch
is a collision of the 512-bit pair `(k_out, X)`, so A6's `O`-instance (A6⁺)
closes the upper bound at `2^256` (`joint_collision_separation.py` separates the
marginal instance from that `O`-instance).  This file is retained as the finite
A6-vs-A7 separation, and as the record of why the older analysis reached for a
target assumption. Its scope is the v0.3/v0.4 `(k_out, X)` shape; v0.6's
seed-bound map is graded (`~2^256`), see SECURITY-ANALYSIS.md §4.15.

The toy family is unchanged: it has birthday-only collisions (A6) but every
chosen target has a one-evaluation preimage under key 0 (A7 fails).  That
separates the two assumptions; it is not a statement about BLAKE3.
"""
import argparse
import math
import random

M64 = (1 << 64) - 1
GOLDEN = 0x9E3779B97F4A7C15


def _mix(x):
    x &= M64
    x ^= x >> 30
    x = (x * 0xBF58476D1CE4E5B9) & M64
    x ^= x >> 27
    x = (x * 0x94D049BB133111EB) & M64
    x ^= x >> 31
    return x


def _perm(n, key, x):
    """A 4-round balanced Feistel permutation on n bits (n even)."""
    h = n // 2
    hmask = (1 << h) - 1
    mask = (1 << n) - 1
    left = (x >> h) & hmask
    right = x & hmask
    for i in range(4):
        f = _mix(key ^ (i * GOLDEN) ^ right) & hmask
        left, right = right, left ^ f
    return ((left << h) | right) & mask


def F(n, key, x):
    if key == 0:
        return x & ((1 << n) - 1)
    return _perm(n, key, x)


def collision_experiment(n, q, seed):
    """Sample distinct (key != 0, input) pairs; count birthday collisions."""
    rng = random.Random(seed)
    seen = {}
    collisions = 0
    within_key = 0
    for _ in range(q):
        key = rng.getrandbits(n) | 1  # nonzero, odd: keeps keys distinct-ish
        x = rng.getrandbits(n)
        y = F(n, key, x)
        prev = seen.get(y)
        if prev is not None:
            if prev[0] == key:
                within_key += 1  # a permutation cannot produce this
            else:
                collisions += 1
        else:
            seen[y] = (key, x)
    expected = q * (q - 1) / 2.0 / (1 << n)
    return collisions, within_key, expected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", default="16,20,24", help="comma-separated n")
    ap.add_argument("--seed", type=int, default=0xC0FFEE)
    args = ap.parse_args()
    print("A6 collision behaviour of the toy family (birthday q^2/2^n):")
    print("  n     q        collisions  within-key  expected  ratio")
    for n in [int(s) for s in args.bits.split(",")]:
        q = 1 << (n // 2 + 3)  # ~32 expected collisions
        collisions, within, expected = collision_experiment(n, q, args.seed ^ n)
        ratio = collisions / expected if expected else float("nan")
        print(
            "  %-4d %-8d %10d  %10d  %8.2f  %5.2f"
            % (n, q, collisions, within, expected, ratio)
        )
        if within != 0:
            print("  FAIL: a within-key collision occurred; the Feistel map is not a permutation")
            return 1

    print("\nA7 target behaviour of the same family:")
    for n in [int(s) for s in args.bits.split(",")]:
        y = random.Random(args.seed + n).getrandbits(n)
        # The adversary chooses key 0 and computes one evaluation.
        x = y
        got = F(n, 0, x)
        print(
            "  n=%-3d target y=%0*x  F(0, y)=%0*x  preimage cost = 1 evaluation"
            % (n, (n + 3) // 4, y, (n + 3) // 4, got)
        )
        if got != y:
            print("  FAIL: F(0, x) is not the identity")
            return 1

    print(
        "\nConclusion: the family meets the A6 collision bound (birthday counts match,\n"
        "no within-key collisions) while every target has a one-evaluation preimage\n"
        "under the chosen key 0. A6 does not imply chosen-key target resistance (A7).\n"
        "The refined CMT-3 bound does not need A7: it uses A6+ (joint outer-input\n"
        "collision), which is separated from A6 by joint_collision_separation.py.\n"
        "This file is the historical A6/A7 separation; it says nothing about BLAKE3."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
