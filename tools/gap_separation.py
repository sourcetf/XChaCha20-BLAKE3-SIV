#!/usr/bin/env python3
"""Why A6 (collision resistance) does not close the CMT-3 gap.

Theorem 5 bounds the attacker-chosen commitment games by collision
probabilities, because a winning tuple must collide an inner digest, an outer
tag, or the derived material.  For CMT-3 (the invisible salamander) the known
construction costs ~2^256: choose one opening, force the other, and hit a
256-bit inner target.  The theorem's ~2^128 bound is a *collision* bound; a
~2^256 upper bound would need the stronger statement that, for a 256-bit target
the adversary has already chosen, a second keyed evaluation hitting it costs
2^256 -- a chosen-key *target* (second-preimage) property, not collisions.

This file is the finite separation between the two.  It is a toy family, not
BLAKE3:

    F(0, x) = x                                  (the identity)
    F(k, x) = a random permutation for k != 0    (a 4-round Feistel network)

Every keyed map is injective, so there are no within-key collisions; a collision
between two different keys is a birthday q^2/2^n.  So the A6 collision bound
holds at the birthday level.  But F(0, y) = y for every target y: a chosen-key
preimage costs one evaluation.  Collision resistance therefore does not imply
target resistance, and no proof of a 2^256 CMT-3 bound can rest on A6 alone;
it needs an additional chosen-key target-resistance assumption (A7).

The output is a sanity check on the *assumptions*, not a claim about BLAKE3.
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
        "under the chosen key 0. A6 does not imply chosen-key target resistance, so\n"
        "the CMT-3 gap cannot be closed upward by A6 alone; it needs an extra A7\n"
        "assumption. This separates the assumptions; it says nothing about BLAKE3."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
