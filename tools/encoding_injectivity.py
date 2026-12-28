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
(CI installs it; `verify.sh` runs the tool without the flag).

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
for text, rel in ((LIB, "lib.rs"),):
    check(f"{rel}: the length-prefixed head is the A4 layout",
          HEAD_DECL in text and all(line in text for line in HEAD_COPIES),
          "head declaration or one of the four field copies is missing")
for text, rel in ((V05, "v05.rs"), (V06, "v06.rs")):
    check(f"{rel}: the inner hash uses the shared tag_inner_hash A4 layout",
          "crate::tag_inner_hash(k_in, nonce, aad, msg, &mut inner);" in text,
          "revision no longer calls the shared tag_inner_hash")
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

    # The source check above has already recorded a failure if the layout could
    # not be read; skip the proof rather than crashing on a missing nonce length.
    if nonce_len is None:
        return "skipped"

    B = z3.BitVecSort(8)
    S = z3.SeqSort(B)

    def cancel_step(left_len):
        """One left-cancellation step at a fixed left length: if two strings
        share an equal-length prefix and concatenate equally, the prefix and
        suffix both agree.  `unsat` is the step lemma."""
        P, Q, X, Y = z3.Consts("P Q X Y", S)
        s = z3.Solver()
        s.set(timeout=30000)
        s.add(z3.Length(P) == left_len, z3.Length(Q) == left_len,
              z3.Concat(P, X) == z3.Concat(Q, Y),
              z3.Not(z3.And(P == Q, X == Y)))
        return s.check()

    # The proof is the composition of these ground steps rather than one large
    # query: z3's sequence solver answers the monolithic form `unknown` on some
    # versions, while every step below is decided.  Each step is a universally
    # valid fact about the fixed-width fields of the layout, so together they
    # prove the same implication.
    steps = []
    steps.append(("8-byte domain prefix", cancel_step(8)))
    steps.append((f"{nonce_len}-byte nonce", cancel_step(nonce_len)))
    steps.append(("8-byte |A| length field", cancel_step(8)))
    steps.append(("8-byte |M| length field", cancel_step(8)))

    # After the four fixed-width fields are cancelled, the remaining suffixes
    # start with A1/A2 of equal length (the cancelled |A| fields were equal),
    # so one more cancellation splits them.
    X1, X2, Y1, Y2 = z3.Consts("X1 X2 Y1 Y2", S)
    s = z3.Solver()
    s.set(timeout=30000)
    s.add(z3.Length(X1) == z3.Length(X2),
          z3.Concat(X1, Y1) == z3.Concat(X2, Y2),
          z3.Not(z3.And(X1 == X2, Y1 == Y2)))
    steps.append(("equal-length AAD suffixes", s.check()))

    check("Z3: each cancellation step of the layout is decided",
          all(r == z3.unsat for _, r in steps),
          ", ".join(f"{name}: {r}" for name, r in steps))

    # The cancellation law itself, as a quantified validity (independent of the
    # layout), so the step lemmas above are instances of one fact.
    X1, X2, Y1, Y2 = z3.Consts("X1 X2 Y1 Y2", S)
    law = z3.ForAll(
        [X1, X2, Y1, Y2],
        z3.Implies(
            z3.And(z3.Length(X1) == z3.Length(X2),
                   z3.Concat(X1, Y1) == z3.Concat(X2, Y2)),
            z3.And(X1 == X2, Y1 == Y2)))
    s2 = z3.Solver()
    s2.set(timeout=30000)
    s2.add(z3.Not(law))
    r = s2.check()
    check("Z3: equal-length concatenation is left-cancellative",
          r == z3.unsat, str(r))

    # le64 itself: the 8-byte little-endian encoding of a 64-bit value is
    # injective, so the two cancelled 8-byte length fields determine |A|, |M|.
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
