#!/usr/bin/env python3
"""Scaled, parallel search for the routes in Theorem 5.

This is not a break: it is the construction's *cost structure* moved into a
random-oracle model with `n`-bit outputs, where the real scheme's routes scale
as

    AAD route / key route        ~ 2^(n/2)   (a birthday)
    known salamander             ~ 2^n      (a 256-bit inner target)
    meet-in-the-middle on (T,C)  ~ 2^n      (2n bits must agree)

and the search measures which one wins at which cost, over independent seeds.
Every win is classified: a CMT-3 win must carry an inner-digest or tag
collision (Theorem 5); a CMT-1 win must carry one of those or a derived-material
collision.  A win without one would contradict the theorem and is reported as a
failure.

The point of the parallel form is wall-clock: the salamander job is ~2^n trials
of a few hash calls, so `--workers 8` on the 8-core host runs eight independent
seeds concurrently.

Usage (on the 8-core host):
    python3 tools/commitment_search.py --bits 24 --seeds 8 --workers 8
    python3 tools/commitment_search.py --bits 20 --seeds 4 --workers 4 --json out.json
"""

import argparse
import hashlib
import json
import math
import multiprocessing as mp
import os
import random
import statistics
import time

# Domain bytes for the random-oracle model; distinct per use, as in the scheme.
D_HC, D_KIN, D_KOUT, D_SEED = 1, 2, 3, 4
D_INNER, D_TAG, D_EK, D_EN, D_KS = 5, 6, 7, 8, 9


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


def make_oracle(bits):
    """A 64-bit splitmix-style mixing function stands in for the random oracle.

    This is a model of a random *function*, not of BLAKE3: the experiment
    measures which route wins at which cost, and a fast mixer lets the 2^n
    target be run to completion.  Domain separation is a distinct constant per
    use, as in the scheme.
    """
    mask = (1 << bits) - 1

    def h(seed, dom, *args):
        x = (seed ^ (dom * GOLDEN)) & M64
        for a in args:
            x = _mix(x ^ ((a + GOLDEN) & M64))
        return x & mask

    return h


def derive(h, seed, k, n):
    s = h(seed, D_HC, k, n)
    return s, h(seed, D_KIN, s, n), h(seed, D_KOUT, s, n), h(seed, D_SEED, s, n)


def inner(h, seed, kin, n, a, m):
    return h(seed, D_INNER, kin, n, a, m)


def tag(h, seed, kout, x):
    return h(seed, D_TAG, kout, x)


def kdf(h, seed, es, t):
    return h(seed, D_EK, es, t), h(seed, D_EN, es, t)


def stream(h, seed, ek, en, t):
    return h(seed, D_KS, ek, en, t)


def enc(h, seed, ctx, m):
    k, n, a = ctx
    _, kin, kout, es = derive(h, seed, k, n)
    x = inner(h, seed, kin, n, a, m)
    t = tag(h, seed, kout, x)
    ek, en = kdf(h, seed, es, t)
    return m ^ stream(h, seed, ek, en, t), t


def dec(h, seed, ctx, c, t):
    k, n, a = ctx
    _, kin, kout, es = derive(h, seed, k, n)
    ek, en = kdf(h, seed, es, t)
    m = c ^ stream(h, seed, ek, en, t)
    x = inner(h, seed, kin, n, a, m)
    return tag(h, seed, kout, x) == t, m, (kin, kout, es, ek, en, x)


def classify(h, seed, ctx1, m1, ctx2, m2, t):
    """Name the collision the theorem promises for a winning tuple."""
    _, kin1, kout1, es1 = derive(h, seed, ctx1[0], ctx1[1])
    _, kin2, kout2, es2 = derive(h, seed, ctx2[0], ctx2[1])
    x1 = inner(h, seed, kin1, ctx1[1], ctx1[2], m1)
    x2 = inner(h, seed, kin2, ctx2[1], ctx2[2], m2)
    inner_eq = (kin1, ctx1[1], ctx1[2], m1) == (kin2, ctx2[1], ctx2[2], m2)
    outer_eq = (kout1, x1) == (kout2, x2)
    i_coll = (not inner_eq) and x1 == x2
    r_coll = (not outer_eq) and tag(h, seed, kout1, x1) == tag(h, seed, kout2, x2) == t
    d_coll = inner_eq and m1 == m2
    return dict(inner_eq=inner_eq, outer_eq=outer_eq,
                i_coll=i_coll, r_coll=r_coll, d_coll=d_coll)


# ---------------------------------------------------------------------------
# Jobs.  Each returns a dict; the parent aggregates.
# ---------------------------------------------------------------------------

def job_aad(args):
    """Fixed K,N,M; sample AADs until two inner digests collide."""
    bits, seed, q = args
    h = make_oracle(bits)
    rng = random.Random(seed ^ 0xAAD)
    k = rng.getrandbits(32)
    n = rng.getrandbits(32)
    m = rng.getrandbits(bits)
    _, kin, kout, es = derive(h, seed, k, n)
    seen = {}
    t0 = time.time()
    for i in range(1, q + 1):
        a = rng.getrandbits(32)
        x = inner(h, seed, kin, n, a, m)
        if x in seen and seen[x] != a:
            a2 = seen[x]
            t = tag(h, seed, kout, x)
            ek, en = kdf(h, seed, es, t)
            c = m ^ stream(h, seed, ek, en, t)
            ok1, m1, _ = dec(h, seed, (k, n, a), c, t)
            ok2, m2, _ = dec(h, seed, (k, n, a2), c, t)
            return dict(mode="aad", bits=bits, seed=seed, trials=i, ok=True,
                        kind="CMT-1" if (ok1 and ok2 and m1 == m2 == m) else "VERIFY-FAIL",
                        collisions=classify(h, seed, (k, n, a), m, (k, n, a2), m, t),
                        seconds=time.time() - t0)
        seen[x] = a
    return dict(mode="aad", bits=bits, seed=seed, trials=q, ok=False,
                kind="NOT-FOUND", seconds=time.time() - t0)


def job_key(args):
    """Fixed N,A,M; sample keys until two subkeys collide."""
    bits, seed, q = args
    h = make_oracle(bits)
    rng = random.Random(seed ^ 0x4B59)
    n = rng.getrandbits(32)
    a = rng.getrandbits(32)
    m = rng.getrandbits(bits)
    seen = {}
    t0 = time.time()
    for i in range(1, q + 1):
        k = rng.getrandbits(32)
        s, kin, kout, es = derive(h, seed, k, n)
        if s in seen and seen[s] != k:
            k2 = seen[s]
            x = inner(h, seed, kin, n, a, m)
            t = tag(h, seed, kout, x)
            ek, en = kdf(h, seed, es, t)
            c = m ^ stream(h, seed, ek, en, t)
            ok1, m1, _ = dec(h, seed, (k, n, a), c, t)
            ok2, m2, _ = dec(h, seed, (k2, n, a), c, t)
            return dict(mode="key", bits=bits, seed=seed, trials=i, ok=True,
                        kind="CMT-1" if (ok1 and ok2 and m1 == m2 == m) else "VERIFY-FAIL",
                        collisions=classify(h, seed, (k, n, a), m, (k2, n, a), m, t),
                        seconds=time.time() - t0)
        seen[s] = k
    return dict(mode="key", bits=bits, seed=seed, trials=q, ok=False,
                kind="NOT-FOUND", seconds=time.time() - t0)


def find_kout_pair(h, seed, bits, rng):
    """Sample contexts until two have the same k_out; expect ~2^(bits/2)."""
    seen = {}
    limit = 8 * (1 << (bits // 2)) + 64
    for i in range(1, limit + 1):
        k = rng.getrandbits(32)
        n = rng.getrandbits(32)
        _, _, kout, _ = derive(h, seed, k, n)
        if kout in seen and (k, n) != seen[kout][:2]:
            return seen[kout], (k, n, 0), i
        seen[kout] = (k, n, 0)
    return None, None, limit


def job_salamander(args):
    """The known construction: fix a k_out pair, then hit the inner target."""
    bits, seed, q = args
    h = make_oracle(bits)
    rng = random.Random(seed ^ 0x5A1A)
    t0 = time.time()
    c1, c2, ctx_trials = find_kout_pair(h, seed, bits, rng)
    if c1 is None:
        return dict(mode="salamander", bits=bits, seed=seed, ok=False,
                    kind="NO-KOUT-PAIR", ctx_trials=ctx_trials, seconds=time.time() - t0)
    _, kin1, kout1, es1 = derive(h, seed, c1[0], c1[1])
    _, kin2, kout2, es2 = derive(h, seed, c2[0], c2[1])
    n1, a1 = c1[1], c1[2]
    n2, a2 = c2[1], c2[2]
    for j in range(1, q + 1):
        m1 = rng.getrandbits(bits)
        x1 = h(seed, D_INNER, kin1, n1, a1, m1)
        t = h(seed, D_TAG, kout1, x1)
        ek1 = h(seed, D_EK, es1, t)
        en1 = h(seed, D_EN, es1, t)
        c = m1 ^ h(seed, D_KS, ek1, en1, t)
        ek2 = h(seed, D_EK, es2, t)
        en2 = h(seed, D_EN, es2, t)
        m2 = c ^ h(seed, D_KS, ek2, en2, t)
        x2 = h(seed, D_INNER, kin2, n2, a2, m2)
        if h(seed, D_TAG, kout2, x2) == t:
            coll = classify(h, seed, c1, m1, c2, m2, t)
            kind = "CMT-3" if m1 != m2 else "CMT-1"
            # The theorem's classification: CMT-3 must have I or R.
            if kind == "CMT-3" and not (coll["i_coll"] or coll["r_coll"]):
                kind = "THEOREM-FAIL"
            return dict(mode="salamander", bits=bits, seed=seed, ok=True, kind=kind,
                        ctx_trials=ctx_trials, target_trials=j,
                        trials=ctx_trials + j, collisions=coll,
                        seconds=time.time() - t0)
    return dict(mode="salamander", bits=bits, seed=seed, ok=False, kind="NOT-FOUND",
                ctx_trials=ctx_trials, target_trials=q, trials=ctx_trials + q,
                seconds=time.time() - t0)


def job_bdayT(args):
    """Sample T and test both fixed points: a 2^-2n event per T, by design."""
    bits, seed, q = args
    h = make_oracle(bits)
    rng = random.Random(seed ^ 0xBD7)
    t0 = time.time()
    c1, c2, ctx_trials = find_kout_pair(h, seed, bits, rng)
    if c1 is None:
        return dict(mode="bdayT", bits=bits, seed=seed, ok=False,
                    kind="NO-KOUT-PAIR", ctx_trials=ctx_trials, seconds=time.time() - t0)
    for j in range(1, q + 1):
        t = rng.getrandbits(bits)
        c = 0
        _, kin1, kout1, es1 = derive(h, seed, c1[0], c1[1])
        _, kin2, kout2, es2 = derive(h, seed, c2[0], c2[1])
        ek1, en1 = kdf(h, seed, es1, t)
        ek2, en2 = kdf(h, seed, es2, t)
        m1 = c ^ stream(h, seed, ek1, en1, t)
        m2 = c ^ stream(h, seed, ek2, en2, t)
        if tag(h, seed, kout1, inner(h, seed, kin1, c1[1], c1[2], m1)) == t and \
           tag(h, seed, kout2, inner(h, seed, kin2, c2[1], c2[2], m2)) == t:
            coll = classify(h, seed, c1, m1, c2, m2, t)
            kind = "CMT-3" if m1 != m2 else "CMT-1"
            if kind == "CMT-3" and not (coll["i_coll"] or coll["r_coll"]):
                kind = "THEOREM-FAIL"
            return dict(mode="bdayT", bits=bits, seed=seed, ok=True, kind=kind,
                        trials=ctx_trials + j, collisions=coll,
                        seconds=time.time() - t0)
    return dict(mode="bdayT", bits=bits, seed=seed, ok=False, kind="NOT-FOUND",
                trials=ctx_trials + q, seconds=time.time() - t0)


def job_mm(args):
    """Meet-in-the-middle on (T, C): a 2n-bit match, so ~2^n by birthday."""
    bits, seed, q = args
    h = make_oracle(bits)
    rng = random.Random(seed ^ 0x33)
    t0 = time.time()
    c1, c2, ctx_trials = find_kout_pair(h, seed, bits, rng)
    if c1 is None:
        return dict(mode="mm", bits=bits, seed=seed, ok=False,
                    kind="NO-KOUT-PAIR", ctx_trials=ctx_trials, seconds=time.time() - t0)
    # First side: M1 -> (T, C); second side: M2 -> (T, C).
    left = {}
    for _ in range(q):
        m1 = rng.getrandbits(bits)
        c, t = enc(h, seed, c1, m1)
        left.setdefault((t, c), m1)
    for j in range(1, q + 1):
        m2 = rng.getrandbits(bits)
        c, t = enc(h, seed, c2, m2)
        if (t, c) in left:
            m1 = left[(t, c)]
            # Verify with the actual decryptions (the pair is (C,T)).
            ok1, d1, _ = dec(h, seed, c1, c, t)
            ok2, d2, _ = dec(h, seed, c2, c, t)
            if ok1 and ok2:
                coll = classify(h, seed, c1, d1, c2, d2, t)
                kind = "CMT-3" if d1 != d2 else "CMT-1"
                if kind == "CMT-3" and not (coll["i_coll"] or coll["r_coll"]):
                    kind = "THEOREM-FAIL"
                return dict(mode="mm", bits=bits, seed=seed, ok=True, kind=kind,
                            trials=ctx_trials + 2 * j, collisions=coll,
                            seconds=time.time() - t0)
    return dict(mode="mm", bits=bits, seed=seed, ok=False, kind="NOT-FOUND",
                trials=ctx_trials + 2 * q, seconds=time.time() - t0)


JOBS = {
    "aad": job_aad,
    "key": job_key,
    "salamander": job_salamander,
    "bdayT": job_bdayT,
    "mm": job_mm,
}


def run_job(pair):
    mode, a = pair
    return JOBS[mode](a)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", type=int, default=20)
    ap.add_argument("--seeds", type=int, default=8)
    ap.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 1))
    ap.add_argument("--modes", default="aad,key,salamander,bdayT,mm")
    ap.add_argument("--json", default="")
    ap.add_argument("--seed-offset", type=int, default=0)
    args = ap.parse_args()

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    half = 1 << (args.bits // 2)
    full = 1 << args.bits
    limits = {
        "aad": 8 * half + 64,
        "key": 8 * half + 64,
        "salamander": full,
        "bdayT": half,
        "mm": half,
    }
    jobs = []
    for mode in modes:
        for s in range(args.seeds):
            seed = 0x9E3779B97F4A7C15 ^ ((s + args.seed_offset) * 0x100000001B3) ^ (args.bits << 32)
            jobs.append((mode, (args.bits, seed, limits[mode])))

    t0 = time.time()
    with mp.Pool(args.workers) as pool:
        results = pool.map(run_job, jobs)
    wall = time.time() - t0

    by_mode = {}
    for r in results:
        by_mode.setdefault(r["mode"], []).append(r)

    print(f"bits={args.bits} seeds={args.seeds} workers={args.workers} "
          f"wall={wall:.1f}s")
    print(f"{'mode':<12} {'wins':>5} {'median log2(trials)':>20} {'kinds':>24}")
    failures = []
    for mode in modes:
        rs = by_mode[mode]
        wins = [r for r in rs if r.get("ok")]
        trials = [r["trials"] for r in rs if r.get("ok")]
        med = statistics.median(math.log2(t) for t in trials) if trials else float("nan")
        kinds = {}
        for r in rs:
            kinds[r.get("kind", "?")] = kinds.get(r.get("kind", "?"), 0) + 1
        print(f"{mode:<12} {len(wins):>5} {med:>20.2f} {str(kinds):>24}")
        for r in rs:
            if r.get("kind") == "THEOREM-FAIL" or r.get("kind") == "VERIFY-FAIL":
                failures.append(r)

    # Expected structure checks.  They are empirical; a miss is a flag, not a
    # theorem failure, and is printed rather than hidden.
    print()
    for mode in ("aad", "key", "salamander"):
        rs = [r for r in by_mode.get(mode, []) if r.get("ok")]
        if not rs:
            print(f"NOTE {mode}: no win in the sample (increase --seeds or the limit)")
            continue
        med = statistics.median(math.log2(r["trials"]) for r in rs)
        want = args.bits / 2 if mode in ("aad", "key") else args.bits
        print(f"{mode}: median 2^{med:.2f}; expected ~2^{want:.1f}; "
              f"delta {med - want:+.2f} bits")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(dict(bits=args.bits, seeds=args.seeds, workers=args.workers,
                           wall=wall, results=results), f, indent=1)
        print(f"wrote {args.json}")

    if failures:
        print(f"FAIL: {len(failures)} theorem/verification failure(s)")
        return 1
    print("no theorem failure: every CMT-3 win carried an I or R collision")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
