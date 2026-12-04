#!/usr/bin/env python3
"""Reduced-round falsification experiments for A2' (HChaCha20 key direction)
and A3/L3.3 (keyed BLAKE3 compression).

This is an *experiment*, not a proof. It has two jobs:

1. Positive control: at reduced round counts the harness must see structure a
   random function would not have (undiffused output bits, differential
   zero-difference probabilities far above 2^-32 per word, truncated-output
   collisions far above the birthday rate, preimages below 2^k trials). If it
   does not, the harness is blind and the negative result means nothing.
2. Negative result: at the round counts the construction uses -- 10 double
   rounds for HChaCha20, 7 rounds for BLAKE3's compression -- the same tests
   should show no deviation beyond their statistical resolution.

The compute kernel is `tools/reduced_rounds.c` (pthreads, one thread per core).
This driver compiles it, cross-checks full-round outputs against an independent
pure-Python implementation, and optionally runs a Z3 partial-key-recovery
experiment on 1-3 round instances.

Run on a machine with a C compiler:
    python3 tools/reduced_rounds.py --threads 8 --json reduced_rounds.json
    python3 tools/reduced_rounds.py --sat-only

The counters are sanity checks, not gates: this tool is not in CI, because a
statistical experiment on shared runners would be a flaky gate rather than
evidence.
"""
import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time

MASK32 = 0xFFFFFFFF

CHACHA_CONST = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
B3_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A]
B3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
B3_ROUNDS = [1, 2, 3, 4, 5, 6, 7]
HCHACHA_ROUNDS = [2, 4, 6, 8, 10, 12, 14, 16, 18, 20]


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def cqr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = rotl(x[b] ^ x[c], 7)


def hchacha_ref(key, nonce, rounds):
    x = list(CHACHA_CONST) + list(key) + list(nonce)
    for _ in range(rounds // 2):
        cqr(x, 0, 4, 8, 12)
        cqr(x, 1, 5, 9, 13)
        cqr(x, 2, 6, 10, 14)
        cqr(x, 3, 7, 11, 15)
        cqr(x, 0, 5, 10, 15)
        cqr(x, 1, 6, 11, 12)
        cqr(x, 2, 7, 8, 13)
        cqr(x, 3, 4, 9, 14)
    return [x[0], x[1], x[2], x[3], x[12], x[13], x[14], x[15]]


def bg(v, a, b, c, d, mx, my):
    v[a] = (v[a] + v[b] + mx) & MASK32
    v[d] = rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & MASK32
    v[b] = rotr(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + my) & MASK32
    v[d] = rotr(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & MASK32
    v[b] = rotr(v[b] ^ v[c], 7)


def b3_round_ref(v, m):
    bg(v, 0, 4, 8, 12, m[0], m[1])
    bg(v, 1, 5, 9, 13, m[2], m[3])
    bg(v, 2, 6, 10, 14, m[4], m[5])
    bg(v, 3, 7, 11, 15, m[6], m[7])
    bg(v, 0, 5, 10, 15, m[8], m[9])
    bg(v, 1, 6, 11, 12, m[10], m[11])
    bg(v, 2, 7, 8, 13, m[12], m[13])
    bg(v, 3, 4, 9, 14, m[14], m[15])


def b3_compress_ref(cv, block, rounds):
    v = list(cv) + list(B3_IV) + [0, 0, 64, 16]
    m = list(block)
    for r in range(rounds):
        b3_round_ref(v, m)
        if r + 1 < rounds:
            m = [m[i] for i in B3_MSG_PERM]
    return [v[i] ^ v[i + 8] for i in range(8)]


def words_from_hex(s):
    return [int(s[i : i + 8], 16) for i in range(0, len(s), 8)]


def find_cc():
    for cc in (os.environ.get("CC"), "gcc", "cc", "clang"):
        if cc and shutil.which(cc):
            return cc
    return None


def compile_kernel(cc, tmpdir):
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reduced_rounds.c")
    exe = os.path.join(tmpdir, "reduced_rounds")
    cmd = [cc, "-O2", "-std=c11", "-Wall", "-Wextra", "-pthread", src, "-o", exe]
    subprocess.run(cmd, check=True)
    return exe


def run_kernel(exe, args):
    out = subprocess.run([exe] + args, check=True, capture_output=True, text=True)
    for line in out.stdout.splitlines():
        if line.startswith("{"):
            yield json.loads(line)


def selftest(exe):
    """Cross-check the C full-round outputs against the Python reference, and
    anchor the Python HChaCha20 at full rounds to the XChaCha draft's §2.2.1
    test vector."""
    key = words_from_hex(
        "03020100070605040b0a09080f0e0d0c13121110171615141b1a19181f1e1d1c"
    )
    nonce = [0x09000000, 0x4A000000, 0x00000000, 0x27594131]
    # The draft prints the returned bytes as 82:41:3b:42 …, i.e. the state words
    # below serialized little-endian; as 32-bit words they are these values.
    want = [
        0x423B4182,
        0xFE7BB227,
        0x50420ED3,
        0x737D878A,
        0xD5E4F9A0,
        0x53A8748A,
        0x13C42EC1,
        0xDCECD326,
    ]
    if hchacha_ref(key, nonce, 20) != want:
        print("SELFTEST FAILED: the Python HChaCha20 disagrees with the XChaCha draft vector")
        return False

    problems = []
    checked = 0
    for alg, rounds in (("hchacha", 20), ("b3", 7)):
        for row in run_kernel(exe, [alg, "kat", "--count", "4"]):
            key = words_from_hex(row["key"])
            nonce = words_from_hex(row["nonce"])
            block = words_from_hex(row["block"])
            got = words_from_hex(row["out"])
            if alg == "hchacha":
                want = hchacha_ref(key, nonce, rounds)
            else:
                want = b3_compress_ref(key, block, rounds)
            checked += 1
            if got != want:
                problems.append(
                    f"{alg} rounds={rounds}: C={got} python={want}"
                )
    if problems:
        print("SELFTEST FAILED: the C kernel disagrees with the Python reference")
        for p in problems:
            print("  " + p)
        return False
    print(f"selftest: {checked} full-round outputs agree with the Python reference")
    return True


def log2_safe(x):
    return math.log2(x) if x > 0 else float("-inf")


def run_statistics(exe, threads, trials, samples, kbits):
    rows = {"avalanche": [], "collisions": [], "preimage": []}
    for alg in ("hchacha", "b3"):
        rows["avalanche"] += list(
            run_kernel(
                exe,
                [alg, "avalanche", "--threads", str(threads), "--trials", str(trials)],
            )
        )
        rows["collisions"] += list(
            run_kernel(
                exe,
                [alg, "collisions", "--threads", str(threads), "--samples", str(samples)],
            )
        )
        rows["preimage"] += list(
            run_kernel(
                exe,
                [
                    alg,
                    "preimage",
                    "--threads",
                    str(threads),
                    "--bits",
                    str(kbits),
                ],
            )
        )
    return rows


def print_tables(rows, kbits):
    print("\nAvalanche / differential (one-bit input difference):")
    print(
        "  alg      rounds  key_never key_always  msg_never msg_always"
        "  key_wmean key_wmin key_le32  msg_wmean msg_wmin msg_le32"
    )
    for r in rows["avalanche"]:
        print(
            "  %-8s %6d  %9d %10d  %9d %10d  %9.2f %8d %8d  %9.2f %8d %8d"
            % (
                r["alg"],
                r["rounds"],
                r["key_never"],
                r["key_always"],
                r["msg_never"],
                r["msg_always"],
                r["key_wmean"],
                r["key_wmin"],
                r["key_le32"],
                r["msg_wmean"],
                r["msg_wmin"],
                r["msg_le32"],
            )
        )

    print("\nTruncated-output collisions (32-bit, birthday expectation ~n^2/2^33):")
    print("  alg      rounds  samples     observed_collisions  expected  obs/exp")
    for r in rows["collisions"]:
        exp = r["expected"]
        ratio = (r["collisions"] / exp) if exp > 0 else float("inf")
        print(
            "  %-8s %6d  %9d  %19d  %8.3f  %.3g"
            % (r["alg"], r["rounds"], r["samples"], r["collisions"], exp, ratio)
        )

    print(f"\nPreimage effort for a {kbits}-bit zero prefix (random baseline 2^{kbits}):")
    print("  alg      rounds  hits     mean_trials   log2(mean)")
    for r in rows["preimage"]:
        print(
            "  %-8s %6d  %8d  %12.1f  %9.3f"
            % (
                r["alg"],
                r["rounds"],
                r["hits"],
                r["mean_trials"],
                log2_safe(r["mean_trials"]),
            )
        )

    print("\nReading:")
    print("  * low rounds must show structure (never/always bits > 0, low-weight")
    print("    output differences above the random rate, obs/exp >> 1, log2(mean) < k,")
    print("    full-zero differences > 0); that is the positive control.")
    print("  * at full rounds (HChaCha 20, B3 7) the valid outcome is the random one:")
    print("    no never/always bits, no low-weight differences, obs/exp ~ 1,")
    print("    log2(mean) ~ k. A large deviation there would be a finding, not a pass.")


def sat_worker(task):
    """One Z3 partial-key-recovery instance. Returns a plain dict (picklable).

    `unknown_words` words of the key are symbolic and the rest are fixed public
    values. The full 256-bit output is constrained. With one or two unknown
    words this is a partial-key recovery rather than a full one; with all eight
    it is the full problem, which the solver does not reach (recorded as such).
    """
    import z3

    alg, rounds, seed, timeout_ms, unknown_words = task
    rng = __import__("random").Random(seed)
    known = [rng.getrandbits(32) for _ in range(8)]
    nonce = [rng.getrandbits(32) for _ in range(4)]
    block = [rng.getrandbits(32) for _ in range(16)]
    if alg == "hchacha":
        target = hchacha_ref(known, nonce, rounds)
    else:
        target = b3_compress_ref(known, block, rounds)

    kv = [z3.BitVec(f"k{i}", 32) for i in range(unknown_words)]
    key = list(kv) + [z3.BitVecVal(w, 32) for w in known[unknown_words:]]
    if alg == "hchacha":
        x = [z3.BitVecVal(c, 32) for c in CHACHA_CONST] + key
        x += [z3.BitVecVal(n, 32) for n in nonce]
        for _ in range(rounds // 2):
            for a, b, c, d in (
                (0, 4, 8, 12),
                (1, 5, 9, 13),
                (2, 6, 10, 14),
                (3, 7, 11, 15),
                (0, 5, 10, 15),
                (1, 6, 11, 12),
                (2, 7, 8, 13),
                (3, 4, 9, 14),
            ):
                x[a] = x[a] + x[b]
                x[d] = z3.RotateLeft(x[d] ^ x[a], 16)
                x[c] = x[c] + x[d]
                x[b] = z3.RotateLeft(x[b] ^ x[c], 12)
                x[a] = x[a] + x[b]
                x[d] = z3.RotateLeft(x[d] ^ x[a], 8)
                x[c] = x[c] + x[d]
                x[b] = z3.RotateLeft(x[b] ^ x[c], 7)
        out = [x[0], x[1], x[2], x[3], x[12], x[13], x[14], x[15]]
    else:
        v = list(key) + [z3.BitVecVal(c, 32) for c in B3_IV]
        v += [z3.BitVecVal(0, 32), z3.BitVecVal(0, 32), z3.BitVecVal(64, 32),
              z3.BitVecVal(16, 32)]
        m = [z3.BitVecVal(w, 32) for w in block]
        for r in range(rounds):
            groups = (
                (0, 4, 8, 12, 0, 1),
                (1, 5, 9, 13, 2, 3),
                (2, 6, 10, 14, 4, 5),
                (3, 7, 11, 15, 6, 7),
                (0, 5, 10, 15, 8, 9),
                (1, 6, 11, 12, 10, 11),
                (2, 7, 8, 13, 12, 13),
                (3, 4, 9, 14, 14, 15),
            )
            for a, b, c, d, i, j in groups:
                v[a] = v[a] + v[b] + m[i]
                v[d] = z3.RotateRight(v[d] ^ v[a], 16)
                v[c] = v[c] + v[d]
                v[b] = z3.RotateRight(v[b] ^ v[c], 12)
                v[a] = v[a] + v[b] + m[j]
                v[d] = z3.RotateRight(v[d] ^ v[a], 8)
                v[c] = v[c] + v[d]
                v[b] = z3.RotateRight(v[b] ^ v[c], 7)
            if r + 1 < rounds:
                m = [m[i] for i in B3_MSG_PERM]
        out = [v[i] ^ v[i + 8] for i in range(8)]

    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    for o, t in zip(out, target):
        solver.add(o == z3.BitVecVal(t, 32))
    start = time.time()
    status = solver.check()
    elapsed = time.time() - start
    verified = False
    if status == z3.sat:
        model = solver.model()
        solved = [model.eval(kv[i]).as_long() for i in range(unknown_words)]
        solved += known[unknown_words:]
        if alg == "hchacha":
            verified = hchacha_ref(solved, nonce, rounds) == target
        else:
            verified = b3_compress_ref(solved, block, rounds) == target
    return {
        "alg": alg,
        "rounds": rounds,
        "unknown_words": unknown_words,
        "seed": seed,
        "status": (
            "sat" if status == z3.sat else "unsat" if status == z3.unsat else "unknown"
        ),
        "seconds": round(elapsed, 3),
        "model_verifies": verified,
    }


def run_sat(timeout_ms):
    try:
        import z3  # noqa: F401
    except ImportError:
        print("Z3 is not installed; skipping the SAT experiment")
        return []
    import multiprocessing as mp

    tasks = []
    for rounds in (2, 4, 6, 20):
        for unknown in (1, 2):
            tasks += [
                ("hchacha", rounds, 1000 + rounds * 10 + unknown + i, timeout_ms, unknown)
                for i in range(2)
            ]
    tasks.append(("hchacha", 2, 1999, timeout_ms, 8))
    for rounds in (1, 2, 3, 7):
        for unknown in (1, 2):
            tasks += [
                ("b3", rounds, 2000 + rounds * 10 + unknown + i, timeout_ms, unknown)
                for i in range(2)
            ]
    tasks.append(("b3", 1, 2999, timeout_ms, 8))
    with mp.Pool(processes=min(8, len(tasks))) as pool:
        results = pool.map(sat_worker, tasks)
    print("\nZ3 key recovery from the full 256-bit output (reduced rounds):")
    print("  alg      rounds  unknown_words  status   seconds  model_verifies")
    for r in sorted(results, key=lambda x: (x["alg"], x["rounds"], x["unknown_words"])):
        print(
            "  %-8s %6d  %13d  %-7s  %7.3f  %s"
            % (
                r["alg"],
                r["rounds"],
                r["unknown_words"],
                r["status"],
                r["seconds"],
                r["model_verifies"],
            )
        )
    print(
        "  Reading: with 1-2 unknown words the encoding should solve reduced rounds"
        " ('sat' and a verifying model is the positive control); 'unknown' at the"
        " timeout as rounds or unknown words grow is the expected wall."
    )
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--threads", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--trials", type=int, default=1 << 21, help="per configuration")
    ap.add_argument("--samples", type=int, default=1 << 22, help="per configuration")
    ap.add_argument("--bits", type=int, default=16, help="preimage prefix length")
    ap.add_argument("--sat-timeout-ms", type=int, default=20000)
    ap.add_argument("--json", help="write the collected rows here")
    ap.add_argument("--sat-only", action="store_true")
    ap.add_argument("--selftest-only", action="store_true")
    args = ap.parse_args()

    cc = find_cc()
    if not cc:
        print("no C compiler found (set CC or install gcc); refusing to fake the experiment")
        return 3
    tmpdir = tempfile.mkdtemp(prefix="reduced-rounds-")
    try:
        exe = compile_kernel(cc, tmpdir)
        if not selftest(exe):
            return 1
        if args.selftest_only:
            return 0
        sat_rows = []
        if not args.sat_only:
            rows = run_statistics(
                exe, args.threads, args.trials, args.samples, args.bits
            )
            print_tables(rows, args.bits)
            if args.json:
                payload = dict(rows)
                payload["settings"] = {
                    "threads": args.threads,
                    "trials": args.trials,
                    "samples": args.samples,
                    "bits": args.bits,
                }
                with open(args.json, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, indent=2)
                print(f"\nwrote {args.json}")
        sat_rows = run_sat(args.sat_timeout_ms)
        if args.json and sat_rows:
            with open(args.json, encoding="utf-8") as fh:
                payload = json.load(fh)
            payload["sat"] = sat_rows
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
        return 0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
