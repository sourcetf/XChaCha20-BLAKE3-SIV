#!/usr/bin/env python3
"""Separate L3.3 (message-block PRF at a fixed tweak) from L3.3* (tweakable PRF).

Why this exists
---------------
`SECURITY-ANALYSIS.md` §2.1 reduces the BLAKE3 tree PRF (L3.4) and its XOF
(L3.5) to the compression-function PRF (L3.3).  The first block of every chunk
carries a different chunk counter, and successive XOF output blocks carry
counter 0, 1, 2, ... .  A statement that is only a PRF in the *message block* at
a fixed counter/flags does not compose across those calls: the outputs at
different counters can be correlated in a way that is invisible at each fixed
counter.

The toy family below is the finite witness.  Let H be a random function and set

    F_c(k, b) = H(k, b) xor c          (c is the tweak: counter/flags/... )

* At every fixed c, F_c is a PRF: xor by a public constant changes no
  distinguishing advantage at all.
* Across c = 0 and c = 1, two queries on the same block satisfy
  F_1(k, b) = F_0(k, b) xor 1 with probability 1, while two independent random
  functions satisfy it with probability 2^-n.  A two-query distinguisher
  therefore wins with advantage 1 - 2^-n.

So "PRF in the message block" (for each fixed tweak) does **not** imply the
joint statement over distinct tweaks that the tree hybrid uses.  L3.3 is
therefore stated over the full compression input `(block, counter, block_len,
flags)` — the domain BLAKE3 itself separates by counters and flags — and L3.4/
L3.5 invoke that form.  This is a finite separation of two *statements*, not a
statement about BLAKE3: it says the weaker wording is insufficient, not that
BLAKE3 fails the stronger one.

Usage:
    python3 tools/tweak_separation.py             # verify, print the table
    python3 tools/tweak_separation.py --quiet     # one line
"""

import argparse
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


def H(k, b, bits):
    """A public random-function stand-in: the key is the seed, as in a PRF."""
    return mix((k ^ GOLDEN) + ((b + GOLDEN) & M64)) & ((1 << bits) - 1)


def F(k, b, c, bits):
    """The toy compression family: a PRF at each fixed tweak, shifted by c."""
    return H(k, b, bits) ^ (c & ((1 << bits) - 1))


FAIL = []


def check(name, cond, detail=""):
    if not cond:
        FAIL.append(f"{name}: {detail}")
        print(f"FAIL {name}: {detail}")


def fixed_tweak_advantage(bits, samples):
    """A distinguisher cannot do better than chance at a single fixed tweak.

    F_c(k, b) = H(k, b) xor c is a bijective, constant shift of H for every
    fixed c, so every output distribution and every joint distribution of
    queries at that one c is identical to H's.  The only non-zero term is the
    statistical distance between a uniform n-bit value and itself: zero.  We
    still let a distinguisher see `samples` pairs and count the only relation
    it could use; the expected count is the random-function one.
    """
    mask = (1 << bits) - 1
    hits = 0
    trials = samples
    for i in range(trials):
        k = (i * 0x9E3779B97F4A7C15) & M64
        b0 = (i * 0x100000001B3) & M64
        b1 = (b0 ^ 0xA5A5A5A5A5A5A5A5) & M64
        # At a single fixed counter, ask whether two outputs are equal.  Under
        # H this is a 2^-n event; the shift does not change it.
        if F(k, b0, 7, bits) == F(k, b1, 7, bits):
            hits += 1
    return hits / trials, 1.0 / (1 << bits)


def cross_tweak_relation(bits, samples):
    """Two queries at counters 0 and 1: F_1(b) xor F_0(b) == 1 always."""
    ok = 0
    for i in range(samples):
        k = (i * 0x9E3779B97F4A7C15) & M64
        b = (i * 0x100000001B3) & M64
        if F(k, b, 1, bits) == (F(k, b, 0, bits) ^ 1):
            ok += 1
    return ok / samples


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", type=int, default=32)
    ap.add_argument("--samples", type=int, default=1 << 16)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    fixed_rate, chance = fixed_tweak_advantage(args.bits, args.samples)
    cross_rate = cross_tweak_relation(args.bits, args.samples)

    # At a fixed tweak the family is exactly as distinguishable as a random
    # function: the observed equality rate is the birthday/chance rate, not a
    # structural constant.
    check("fixed-tweak equality rate is the random-function rate",
          abs(fixed_rate - chance) <= 8 * (chance ** 0.5) / (args.samples ** 0.5) + chance,
          f"{fixed_rate:.3e} vs {chance:.3e}")
    # Across the two tweaks the relation holds for every key and block.
    check("cross-tweak relation succeeds with probability 1", cross_rate == 1.0,
          f"{cross_rate}")
    check("the cross-tweak distinguisher beats the random-function chance",
          cross_rate - chance > 0.99,
          f"{cross_rate:.6f} vs {chance:.3e}")

    if not args.quiet:
        print("Toy compression family F_c(k,b) = H(k,b) xor c")
        print(f"{'n':>4}  {'fixed-c equality':>18}  {'random chance':>14}  {'cross-c relation':>18}")
        print(f"{args.bits:>4}  {fixed_rate:>18.3e}  {chance:>14.3e}  {cross_rate:>18.6f}")
        print()
        print("At each fixed counter the family is a PRF (a constant xor changes")
        print("nothing). Across counters 0 and 1 it satisfies F_1 = F_0 xor 1 for")
        print("every block, which no pair of independent random functions does.")
        print("So a message-block-only L3.3 does not imply the joint statement over")
        print("distinct tweaks that L3.4/L3.5 use; the assumption must range over")
        print("(block, counter, block_len, flags). This is a separation of the two")
        print("statements, not a claim about BLAKE3.")

    if FAIL:
        print(f"{len(FAIL)} check(s) failed")
        return 1
    if args.quiet:
        print("tweak_separation: OK (fixed-tweak PRF does not imply cross-tweak)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
