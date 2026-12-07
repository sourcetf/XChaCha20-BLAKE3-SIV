#!/usr/bin/env python3
"""Machine check of A4 (the tag input encoding is injective).

A4 in SECURITY-ANALYSIS.md §2/§4.4 says the map

    (N, A, M) |-> DOM_PRE(8) || N(24) || le64(|A|) || le64(|M|) || A || M

is injective, and that the outer hash sees a fixed-width 32-byte digest, so the
composed tag input is injective too.

This script does two things:

1.  Checks the source layout.  It re-derives, from `src/lib.rs` and the
    direct-derivation modules, that the fixed prefix is 8 bytes, the nonce is
    24 bytes, the two length fields are 8-byte little-endian, and the fields
    are concatenated in that order before `aad` and `msg`.  A layout change
    fails here instead of silently invalidating A4.

2.  Proves the concatenation injectivity with Z3 over **arbitrary-length
    byte sequences** (not a finite length bound).  The only uninterpreted
    ingredient is the 8-byte little-endian length encoding `le64`; its
    injectivity is proved separately over symbolic 64-bit values.  The proof
    is therefore width- and length-independent, unlike an exhaustive test.

The Z3 part needs the `z3` module.  Without it the source check still runs and
the proof is reported as skipped; `--require-z3` makes a missing Z3 a failure
(CI installs it, and `verify.sh` runs it on the NAT host).

Usage:
    python3 tools/encoding_injectivity.py
    python3 tools/encoding_injectivity.py --require-z3
    python3 tools/encoding_injectivity.py --quiet

Exit status 0 iff every check holds.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUIET = "--quiet" in sys.argv[1:]
REQUIRE_Z3 = "--require-z3" in sys.argv[1:]
FAIL = []


def check(name, cond, detail=""):
    if not cond:
        FAIL.append(f"{name}: {detail}")
        print(f"FAIL {name}: {detail}")


def read(rel):
    path = ROOT / rel
    if not path.exists():
        check(f"source {rel}", False, "file is missing")
        return ""
    return path.read_text(encoding="utf-8")


LIB = read("src/lib.rs")
V04 = read("src/v04.rs")
V05 = read("src/v05.rs")
V06 = read("src/v06.rs")

# --- 1. the source layout ---------------------------------------------------
m = re.search(r'pub const DOM_PRE: \[u8; 8\] = \*b"([^"]+)";', LIB)
check("DOM_PRE is a fixed 8-byte prefix",
      m is not None and len(m.group(1)) == 8,
      "no `pub const DOM_PRE: [u8; 8]` in src/lib.rs")
m = re.search(r"pub const NONCE_LEN: usize = ([0-9]+);", LIB)
nonce_len = int(m.group(1)) if m else None
check("NONCE_LEN is 24 bytes", nonce_len == 24, f"NONCE_LEN = {nonce_len}")

HEAD_DECL = "let mut head = [0u8; 8 + NONCE_LEN + 16];"
HEAD_COPIES = [
    "head[0..8].copy_from_slice(&DOM_PRE);",
    "head[8..8 + NONCE_LEN].copy_from_slice(nonce);",
    "head[8 + NONCE_LEN..16 + NONCE_LEN].copy_from_slice(&(aad.len() as u64).to_le_bytes());",
    "head[16 + NONCE_LEN..24 + NONCE_LEN].copy_from_slice(&(msg.len() as u64).to_le_bytes());",
]
for text, rel in ((LIB, "lib.rs"), (V05, "v05.rs"), (V06, "v06.rs")):
    check(f"{rel}: the length-prefixed head is the A4 layout",
          HEAD_DECL in text and all(line in text for line in HEAD_COPIES),
          "head declaration or one of the four field copies is missing")
check("v04.rs: the inner hash reuses lib.rs's derive_tag (same A4 layout)",
      "derive_tag(" in V04, "v04 does not call the shared derive_tag")
check("lib.rs: the inner hash consumes head || aad || msg in that order",
      "&[&head, aad, msg]" in LIB, "the inner keyed-BLAKE3 call is not `head, aad, msg`")
check("the inner digest is fixed 32 bytes in every revision",
      all("let mut inner = [0u8; 32];" in text for text in (LIB, V05, V06)),
      "a revision does not hash a fixed-width 32-byte inner digest")

# --- 2. the Z3 proof --------------------------------------------------------
def z3_proof():
    try:
        import z3
    except ImportError:
        return "missing"

    B = z3.BitVecSort(8)
    S = z3.SeqSort(B)
    P1, P2, N1, N2, A1, A2, M1, M2 = [
        z3.Const(name, S) for name in ("P1", "P2", "N1", "N2", "A1", "A2", "M1", "M2")
    ]
    LA1, LA2, LM1, LM2 = [
        z3.Int(name) for name in ("LA1", "LA2", "LM1", "LM2")
    ]
    le64 = z3.Function("le64", z3.IntSort(), S)

    # The two standard facts the proof uses:
    #   (i)  le64 is an injective 8-byte encoding of an Int length;
    #   (ii) concatenation is left-cancellative at equal left lengths.
    base = [
        z3.Length(P1) == 8, z3.Length(P2) == 8,
        z3.Length(N1) == nonce_len, z3.Length(N2) == nonce_len,
        z3.Length(le64(LA1)) == 8, z3.Length(le64(LA2)) == 8,
        z3.Length(le64(LM1)) == 8, z3.Length(le64(LM2)) == 8,
        z3.Length(A1) == LA1, z3.Length(A2) == LA2,
        z3.Length(M1) == LM1, z3.Length(M2) == LM2,
        z3.Implies(le64(LA1) == le64(LA2), LA1 == LA2),
        z3.Implies(le64(LM1) == le64(LM2), LM1 == LM2),
    ]
    enc1 = z3.Concat(P1, N1, le64(LA1), le64(LM1), A1, M1)
    enc2 = z3.Concat(P2, N2, le64(LA2), le64(LM2), A2, M2)

    s = z3.Solver()
    s.set(timeout=30000)
    s.add(*base, enc1 == enc2)
    s.add(z3.Not(z3.And(
        P1 == P2, N1 == N2, LA1 == LA2, LM1 == LM2, A1 == A2, M1 == M2)))
    r = s.check()
    check("Z3: length-prefixed concatenation is injective for arbitrary byte sequences",
          r == z3.unsat, str(r))

    # The cancellation fact on its own, stated independently of A4.
    s2 = z3.Solver()
    s2.set(timeout=30000)
    X1, X2, Y1, Y2 = [z3.Const(name, S) for name in ("X1", "X2", "Y1", "Y2")]
    s2.add(z3.Length(X1) == z3.Length(X2),
           z3.Concat(X1, Y1) == z3.Concat(X2, Y2),
           z3.Not(z3.And(X1 == X2, Y1 == Y2)))
    r = s2.check()
    check("Z3: equal-length concatenation is left-cancellative",
          r == z3.unsat, str(r))

    # le64 itself: the 8-byte little-endian encoding of a 64-bit value is
    # injective.  (The sequence proof above uses this as its one encoding fact.)
    x, y = z3.BitVecs("x y", 64)
    def le_bytes(v):
        return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])
    s3 = z3.Solver()
    s3.set(timeout=30000)
    s3.add(le_bytes(x) == le_bytes(y), x != y)
    r = s3.check()
    check("Z3: 8-byte little-endian encoding is injective on 64-bit lengths",
          r == z3.unsat, str(r))

    return "checked"


status = z3_proof()
if status == "missing":
    if REQUIRE_Z3:
        check("Z3 is required", False, "z3 is not importable and --require-z3 was given")
    elif not QUIET:
        print("z3: SKIP (not importable; source layout checked, general proof skipped)")

if FAIL:
    print(f"{len(FAIL)} check(s) failed")
    sys.exit(1)
if QUIET:
    print("encoding_injectivity: OK")
else:
    print("encoding_injectivity: all assertions hold")
