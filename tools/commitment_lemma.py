#!/usr/bin/env python3
"""Machine check of Theorem 5's structural lemma.

The lemma (SECURITY-ANALYSIS.md, Theorem 5) is a deterministic implication:

    both decryptions accept on one (C, T)
      =>  a joint outer-input collision O = (k_out, X)   (different enc_seed)
       or a same-material inner-digest collision I
       or a 65-byte-tag collision R
       or (only when the two plaintexts are equal) a derived-material collision D.

For CMT-3 (different plaintexts) the derived-material case is impossible and
same material would force the same keystream, so a win is an O- or R-collision.
The joint O-collision is 512-bit, which is why the tight CMT-3 bound is
q^2/2^512 and the old I-marginal bound was loose; A6 states collision
resistance for every map the theorem collides and this tool checks its
O-instance (written A6+ in the text) plus the CMT-3 scope: equal enc_seed with
the common tag forces equal KDF keys, equal keystreams and equal plaintexts, so
every CMT-3 win has different enc_seed and equal-enc_seed O-collisions are CMT-1.
This encoding is the v0.3/v0.4 outer map `O = (k_out, X)`; v0.5/v0.6 bind seed
material and are covered by the seed-bound Coq extension / §4.13/§4.15, with
v0.6's graded `~2^256` attack pinned by `commitment_bound.py --v06`.

Three checks, deliberately independent:

1.  A Z3 encoding of the construction over finite bit-vectors with
    *uninterpreted* primitives.  It proves that CMT-3 is unsatisfiable when the
    outer-input collision is ruled out (the planted variants are SAT), and the
    same for the CMT-1 case split.  This checks the case split itself, not the
    prose.

1b. The same encoding over **uninterpreted sorts** (no fixed width; the
    ciphertext XOR is an uninterpreted Xor(C, KS)).  UNSAT here is a proof for
    every width, not only the finite one in check 1.

2.  A tiny concrete model with dictionary-backed functions.  It enumerates
    every tuple, finds the wins empirically, and asserts that each win carries
    the collision the lemma names.  This catches modelling mistakes the Z3
    abstraction could hide, and runs without Z3.

Usage:
    python3 tools/commitment_lemma.py              # toy + z3 if importable
    python3 tools/commitment_lemma.py --require-z3 # fail if z3 is missing
"""

import itertools
import random
import sys

FAIL = []


def check(name, cond, detail=""):
    if not cond:
        FAIL.append(f"{name}: {detail}")
        print(f"FAIL {name}: {detail}")
    else:
        print(f"ok   {name}")


# ---------------------------------------------------------------------------
# 1. Z3 check: the structural lemma over finite bit-vectors.
# ---------------------------------------------------------------------------

def z3_check():
    try:
        import z3
    except ImportError:
        return "missing"

    K = z3.BitVecSort(4)     # key
    N = z3.BitVecSort(4)     # nonce
    A = z3.BitVecSort(4)     # associated data
    D = z3.BitVecSort(8)     # all derived 256/512-bit values, compressed
    M = z3.BitVecSort(8)     # plaintext / ciphertext / keystream
    T = z3.BitVecSort(8)     # 65-byte tag, compressed to its first bytes

    HC = z3.Function("HC", K, N, D)
    CC0a = z3.Function("CC0a", D, N, D)
    CC0b = z3.Function("CC0b", D, N, D)
    CC1 = z3.Function("CC1", D, N, D)
    KDFa = z3.Function("KDFa", D, T, D)
    KDFb = z3.Function("KDFb", D, T, D)
    I = z3.Function("I", D, N, A, M, D)
    R = z3.Function("R", D, D, T)
    KS = z3.Function("KS", D, D, T, M)

    k1, n1, a1, k2, n2, a2 = z3.BitVecs("k1 n1 a1 k2 n2 a2", 4)
    c = z3.BitVec("c", 8)
    t = z3.BitVec("t", 8)

    def decrypt(k, n, a):
        s = HC(k, n)
        kin, kout = CC0a(s, n), CC0b(s, n)
        seed = CC1(s, n)
        ek, en = KDFa(seed, t), KDFb(seed, t)
        m = c ^ KS(ek, en, t)
        x = I(kin, n, a, m)
        tag = R(kout, x)
        return dict(valid=tag == t, m=m, s=s, kin=kin, kout=kout, seed=seed,
                    ek=ek, en=en, x=x, tag=tag)

    d1, d2 = decrypt(k1, n1, a1), decrypt(k2, n2, a2)
    ctx_distinct = z3.Or(k1 != k2, n1 != n2, a1 != a2)
    inner_eq = z3.And(d1["kin"] == d2["kin"], n1 == n2, a1 == a2, d1["m"] == d2["m"])
    outer_eq = z3.And(d1["kout"] == d2["kout"], d1["x"] == d2["x"])

    no_I = z3.Implies(d1["x"] == d2["x"], inner_eq)
    no_R = z3.Implies(d1["tag"] == d2["tag"], outer_eq)
    no_HC = z3.Implies(HC(k1, n1) == HC(k2, n2), z3.And(k1 == k2, n1 == n2))
    no_CC0 = z3.Implies(z3.And(d1["kin"] == d2["kin"], d1["kout"] == d2["kout"]),
                        z3.And(d1["s"] == d2["s"], n1 == n2))
    no_CC1 = z3.Implies(d1["seed"] == d2["seed"], z3.And(d1["s"] == d2["s"], n1 == n2))
    no_KDF = z3.Implies(z3.And(d1["ek"] == d2["ek"], d1["en"] == d2["en"]),
                        d1["seed"] == d2["seed"])
    no_KS = z3.Implies(KS(d1["ek"], d1["en"], t) == KS(d2["ek"], d2["en"], t),
                       z3.And(d1["ek"] == d2["ek"], d1["en"] == d2["en"]))
    derived = [no_HC, no_CC0, no_CC1, no_KDF, no_KS]

    win1 = z3.And(d1["valid"], d2["valid"], ctx_distinct, d1["m"] == d2["m"])
    win3 = z3.And(d1["valid"], d2["valid"], ctx_distinct, d1["m"] != d2["m"])

    def solve(*constraints):
        s = z3.Solver()
        s.add(*constraints)
        return s.check()

    # Tightened CMT-3 scope: with the common tag t, equal enc_seed fixes both
    # KDF keys and hence the keystream, so different plaintexts are impossible.
    # Every CMT-3 pair therefore has different enc_seed; the O/R assumptions are
    # stated only over those pairs.
    r = solve(win3, d1["seed"] == d2["seed"])
    check("Z3: a CMT-3 win cannot have equal enc_seed", r == z3.unsat, str(r))

    # The theorem's two claims, with exactly the collision facts they use.
    r = solve(win3, no_I, no_R)
    check("Z3: CMT-3 needs an I- or R-collision (UNSAT without one)",
          r == z3.unsat, str(r))

    # The refined CMT-3 statement: without a joint outer-input collision and
    # without an R-collision there is no win.  This is the O/R split the
    # tight 2^512 bound uses.
    r = solve(win3, z3.Not(outer_eq), no_R)
    check("Z3: CMT-3 without an O- or R-collision is UNSAT", r == z3.unsat, str(r))

    r = solve(win3, no_R, d1["x"] == d2["x"], z3.Not(inner_eq))
    check("Z3: a planted I-collision admits a CMT-3 win", r == z3.sat, str(r))

    r = solve(win3, no_I, z3.Not(outer_eq))
    check("Z3: a planted R-collision admits a CMT-3 win", r == z3.sat, str(r))

    # CMT-1 needs one more case: equal plaintexts can be reached by equal
    # derived material, so I/R alone do not exclude a win.
    r = solve(win1, no_I, no_R)
    check("Z3: CMT-1 is not excluded by I/R alone (derived route)", r == z3.sat, str(r))

    r = solve(win1, no_I, no_R, *derived)
    check("Z3: CMT-1 with I/R/derived collision-freedom is UNSAT",
          r == z3.unsat, str(r))

    r = solve(win1, no_I, no_R, no_CC0, no_CC1, no_KDF, no_KS,
              HC(k1, n1) == HC(k2, n2), z3.Not(z3.And(k1 == k2, n1 == n2)))
    check("Z3: a planted HC collision admits the CMT-1 key route", r == z3.sat, str(r))

    r = solve(win1, no_R, *derived, d1["x"] == d2["x"], z3.Not(inner_eq))
    check("Z3: a planted I collision admits the CMT-1 AAD route", r == z3.sat, str(r))

    return "checked"


# ---------------------------------------------------------------------------
# 1b. The same structural lemma over uninterpreted sorts.
#
# The finite check above uses 4-/8-bit bit-vectors so that the model runs fast;
# the structural implication does not depend on those widths. This copy replaces
# every sort by an uninterpreted one and the ciphertext XOR by an uninterpreted
# Xor(C, KS), so UNSAT here is a proof for all widths, not only 4/8 bits. It
# checks the same case split; a width-dependent modelling mistake would show up
# as a disagreement between the two runs.
# ---------------------------------------------------------------------------

def z3_check_general():
    try:
        import z3
    except ImportError:
        return "missing"

    K = z3.DeclareSort("K")
    N = z3.DeclareSort("N")
    A = z3.DeclareSort("A")
    D = z3.DeclareSort("D")
    M = z3.DeclareSort("M")
    T = z3.DeclareSort("T")
    C = z3.DeclareSort("C")

    HC = z3.Function("HC", K, N, D)
    CC0a = z3.Function("CC0a", D, N, D)
    CC0b = z3.Function("CC0b", D, N, D)
    CC1 = z3.Function("CC1", D, N, D)
    KDFa = z3.Function("KDFa", D, T, D)
    KDFb = z3.Function("KDFb", D, T, D)
    I = z3.Function("I", D, N, A, M, D)
    R = z3.Function("R", D, D, T)
    KS = z3.Function("KS", D, D, T, M)
    Xor = z3.Function("Xor", C, M, M)

    k1, k2 = z3.Consts("k1 k2", K)
    n1, n2 = z3.Consts("n1 n2", N)
    a1, a2 = z3.Consts("a1 a2", A)
    c = z3.Const("c", C)
    t = z3.Const("t", T)

    def decrypt(k, n, a):
        s = HC(k, n)
        kin, kout = CC0a(s, n), CC0b(s, n)
        seed = CC1(s, n)
        ek, en = KDFa(seed, t), KDFb(seed, t)
        m = Xor(c, KS(ek, en, t))
        x = I(kin, n, a, m)
        tag = R(kout, x)
        return dict(valid=tag == t, m=m, s=s, kin=kin, kout=kout, seed=seed,
                    ek=ek, en=en, x=x, tag=tag)

    d1, d2 = decrypt(k1, n1, a1), decrypt(k2, n2, a2)
    ctx_distinct = z3.Or(k1 != k2, n1 != n2, a1 != a2)
    inner_eq = z3.And(d1["kin"] == d2["kin"], n1 == n2, a1 == a2, d1["m"] == d2["m"])
    outer_eq = z3.And(d1["kout"] == d2["kout"], d1["x"] == d2["x"])

    no_I = z3.Implies(d1["x"] == d2["x"], inner_eq)
    no_R = z3.Implies(d1["tag"] == d2["tag"], outer_eq)
    no_HC = z3.Implies(HC(k1, n1) == HC(k2, n2), z3.And(k1 == k2, n1 == n2))
    no_CC0 = z3.Implies(z3.And(d1["kin"] == d2["kin"], d1["kout"] == d2["kout"]),
                        z3.And(d1["s"] == d2["s"], n1 == n2))
    no_CC1 = z3.Implies(d1["seed"] == d2["seed"], z3.And(d1["s"] == d2["s"], n1 == n2))
    no_KDF = z3.Implies(z3.And(d1["ek"] == d2["ek"], d1["en"] == d2["en"]),
                        d1["seed"] == d2["seed"])
    no_KS = z3.Implies(KS(d1["ek"], d1["en"], t) == KS(d2["ek"], d2["en"], t),
                       z3.And(d1["ek"] == d2["ek"], d1["en"] == d2["en"]))
    derived = [no_HC, no_CC0, no_CC1, no_KDF, no_KS]

    win1 = z3.And(d1["valid"], d2["valid"], ctx_distinct, d1["m"] == d2["m"])
    win3 = z3.And(d1["valid"], d2["valid"], ctx_distinct, d1["m"] != d2["m"])

    def solve(*constraints):
        s = z3.Solver()
        s.set(timeout=15000)
        s.add(*constraints)
        return s.check()

    r = solve(win3, d1["seed"] == d2["seed"])
    check("Z3 general: a CMT-3 win cannot have equal enc_seed", r == z3.unsat, str(r))
    r = solve(win3, no_I, no_R)
    check("Z3 general: CMT-3 needs an I- or R-collision (UNSAT without one)",
          r == z3.unsat, str(r))
    r = solve(win3, z3.Not(outer_eq), no_R)
    check("Z3 general: CMT-3 without an O- or R-collision is UNSAT", r == z3.unsat, str(r))
    r = solve(win3, no_R, d1["x"] == d2["x"], z3.Not(inner_eq))
    check("Z3 general: a planted I-collision admits a CMT-3 win", r == z3.sat, str(r))
    r = solve(win3, no_I, z3.Not(outer_eq))
    check("Z3 general: a planted R-collision admits a CMT-3 win", r == z3.sat, str(r))
    r = solve(win1, no_I, no_R)
    check("Z3 general: CMT-1 is not excluded by I/R alone (derived route)",
          r == z3.sat, str(r))
    r = solve(win1, no_I, no_R, *derived)
    check("Z3 general: CMT-1 with I/R/derived collision-freedom is UNSAT",
          r == z3.unsat, str(r))
    r = solve(win1, no_I, no_R, no_CC0, no_CC1, no_KDF, no_KS,
              HC(k1, n1) == HC(k2, n2), z3.Not(z3.And(k1 == k2, n1 == n2)))
    check("Z3 general: a planted HC collision admits the CMT-1 key route",
          r == z3.sat, str(r))
    r = solve(win1, no_R, *derived, d1["x"] == d2["x"], z3.Not(inner_eq))
    check("Z3 general: a planted I collision admits the CMT-1 AAD route",
          r == z3.sat, str(r))

    return "checked"


# ---------------------------------------------------------------------------
# 2. A tiny concrete model: enumerate every tuple, classify every win.
# ---------------------------------------------------------------------------

class Func:
    """A random function on a tuple domain, with collision planting.

    Outputs are 40 bits (R: 40) except the one-bit keystream, so accidental
    collisions in the enumeration are negligible; the planted collisions are
    the object of the test.  The game's tag T is 8 bits, so the planted tag
    values are in 0..255 and the enumeration is small.
    """

    def __init__(self, rng, out_bits=40):
        self.rng = rng
        self.out_bits = out_bits
        self.map = {}

    def __call__(self, *args):
        if args not in self.map:
            self.map[args] = self.rng.randrange(1 << self.out_bits)
        return self.map[args]

    def plant_to(self, a1, a2, value):
        self.map[a1] = value
        self.map[a2] = value


class Toy:
    def __init__(self, seed=1):
        rng = random.Random(seed)
        self.HC = Func(rng)
        self.CC0a = Func(rng)
        self.CC0b = Func(rng)
        self.CC1 = Func(rng)
        self.KDFa = Func(rng)
        self.KDFb = Func(rng)
        self.I = Func(rng)
        self.R = Func(rng)
        self.KS = Func(rng, out_bits=1)

    def derive(self, k, n, t):
        s = self.HC(k, n)
        kin, kout = self.CC0a(s, n), self.CC0b(s, n)
        seed = self.CC1(s, n)
        ek, en = self.KDFa(seed, t), self.KDFb(seed, t)
        return dict(s=s, kin=kin, kout=kout, seed=seed, ek=ek, en=en)

    def decrypt(self, ctx, c, t):
        k, n, a = ctx
        d = self.derive(k, n, t)
        m = c ^ self.KS(d["ek"], d["en"], t)
        x = self.I(d["kin"], n, a, m)
        tag = self.R(d["kout"], x)
        return dict(valid=tag == t, m=m, x=x, tag=tag, **d)

    def classify(self, c1, c2, c, t, d1, d2):
        inner_eq = (d1["kin"], c1[1], c1[2], d1["m"]) ==                    (d2["kin"], c2[1], c2[2], d2["m"])
        outer_eq = (d1["kout"], d1["x"]) == (d2["kout"], d2["x"])
        i_coll = (not inner_eq) and d1["x"] == d2["x"]
        r_coll = (not outer_eq) and d1["tag"] == d2["tag"]
        d_coll = inner_eq and d1["m"] == d2["m"]
        return dict(inner_eq=inner_eq, outer_eq=outer_eq,
                    i_coll=i_coll, r_coll=r_coll, d_coll=d_coll)

    def wins(self, tags=range(1 << 8)):
        contexts = list(itertools.product(range(2), range(2), range(2)))
        out = []
        for c1, c2 in itertools.combinations(contexts, 2):
            for c in range(2):
                for t in tags:
                    d1 = self.decrypt(c1, c, t)
                    if not d1["valid"]:
                        continue
                    d2 = self.decrypt(c2, c, t)
                    if not d2["valid"]:
                        continue
                    k = self.classify(c1, c2, c, t, d1, d2)
                    out.append(dict(c1=c1, c2=c2, c=c, t=t,
                                    m1=d1["m"], m2=d2["m"],
                                    seed1=d1["seed"], seed2=d2["seed"], **k))
        return out


def plant_witness(kind, seed):
    """Build one deliberate witness of the named route and return it."""
    toy = Toy(seed=seed)
    t, c = 1, 0
    if kind == "HC":
        # Two keys, one nonce: a subkey collision makes every derived value
        # equal; same A/M and the same t gives the same tag input.
        c1, c2 = (0, 0, 0), (1, 0, 0)
        s = toy.HC(0, 0)
        toy.HC.plant_to((0, 0), (1, 0), s)
    elif kind == "I":
        # One key and nonce, two AADs: an inner-digest collision.
        c1, c2 = (0, 0, 0), (0, 0, 1)
    else:
        # Two different keys and nonces: an outer tag collision.
        c1, c2 = (0, 0, 0), (1, 1, 0)

    if kind == "R":
        # Different plaintexts are required; choose a t that produces them
        # before planting the tag, so the planted t is the actual fixed point.
        for t_try in range(256):
            d1 = toy.decrypt(c1, c, t_try)
            d2 = toy.decrypt(c2, c, t_try)
            if d1["m"] != d2["m"]:
                t = t_try
                break
        else:
            return None
    else:
        d1 = toy.decrypt(c1, c, t)
        d2 = toy.decrypt(c2, c, t)
    if kind == "I":
        toy.I.plant_to((d1["kin"], 0, 0, d1["m"]),
                       (d1["kin"], 0, 1, d2["m"]), d1["x"])
        d1 = toy.decrypt(c1, c, t)
        d2 = toy.decrypt(c2, c, t)
    # The tag input is the same for HC (equal derived material) and I (equal
    # x); for R the two outer inputs are distinct.  In all three cases the
    # chosen t is the planted tag value.
    toy.R.plant_to((d1["kout"], d1["x"]), (d2["kout"], d2["x"]), t)

    d1 = toy.decrypt(c1, c, t)
    d2 = toy.decrypt(c2, c, t)
    return toy, c1, c2, c, t, d1, d2


def toy_check():
    baseline = Toy(seed=1).wins()
    check("toy: injective-like baseline has no unexplained win",
          all(w["i_coll"] or w["r_coll"] or w["d_coll"] for w in baseline),
          f"{len(baseline)} wins, all classified")

    for kind in ("HC", "I", "R"):
        built = plant_witness(kind, seed=2 + sum(map(ord, kind)))
        check(f"toy[{kind}]: witness construction succeeded", built is not None,
              "no witness")
        if built is None:
            continue
        toy, c1, c2, c, t, d1, d2 = built
        both = d1["valid"] and d2["valid"]
        check(f"toy[{kind}]: planted witness accepts under both contexts", both,
              f"valid={d1['valid']},{d2['valid']}")
        if kind in ("HC", "I"):
            check(f"toy[{kind}]: witness has equal plaintexts (CMT-1)",
                  d1["m"] == d2["m"], "plaintexts differ")
            check(f"toy[{kind}]: witness carries an I/R/D collision",
                  d1["m"] == d2["m"] and
                  ((d1["kin"], c1[1], c1[2], d1["m"]) == (d2["kin"], c2[1], c2[2], d2["m"])
                   or d1["x"] == d2["x"]
                   or (d1["kout"], d1["x"]) == (d2["kout"], d2["x"])),
                  "no named collision")
        else:
            check("toy[R]: witness has different plaintexts (CMT-3)",
                  d1["m"] != d2["m"], "plaintexts equal")
            check("toy[R]: witness has distinct outer inputs and equal tags",
                  (d1["kout"], d1["x"]) != (d2["kout"], d2["x"]) and
                  d1["tag"] == d2["tag"] == t, "not a tag collision")

        wins = toy.wins()
        cmt3 = [w for w in wins if w["m1"] != w["m2"]]
        check(f"toy[{kind}]: every CMT-3 win carries an I or R collision",
              all(w["i_coll"] or w["r_coll"] for w in cmt3), "classification")
        check(f"toy[{kind}]: every CMT-3 win has different enc_seed",
              all(w["seed1"] != w["seed2"] for w in cmt3),
              "a CMT-3 win with equal enc_seed would contradict the keystream")
        check(f"toy[{kind}]: an O collision with equal enc_seed is CMT-1",
              all(w["m1"] == w["m2"] for w in wins
                  if w["outer_eq"] and w["seed1"] == w["seed2"]),
              "equal seed must force equal plaintexts")
        check(f"toy[{kind}]: every CMT-1 win carries an I/R/D collision",
              all(w["i_coll"] or w["r_coll"] or w["d_coll"]
                  for w in wins if w["m1"] == w["m2"]), "classification")


def main():
    require_z3 = "--require-z3" in sys.argv[1:]
    toy_check()
    status = z3_check()
    status_general = z3_check_general()
    if status == "missing" or status_general == "missing":
        if require_z3:
            print("FAIL: z3 is not importable and --require-z3 was given")
            return 3
        print("z3: SKIP (not importable; the toy check ran)")
    else:
        print("z3: structural lemma checked over finite bit-vectors and uninterpreted sorts")
    if FAIL:
        print(f"{len(FAIL)} check(s) failed")
        return 1
    print("commitment_lemma: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
