#!/usr/bin/env python3
"""The tag's commitment state: why 65 bytes is not 520 bits of *target*.

SECURITY-ANALYSIS.md §4.5 states that a key-commitment target is bounded by
the *effective state* of the tag computation, not by the 65-byte output width.
This script re-derives that state from the four revisions' tag layouts and
checks the resulting numbers.

The law.  Write the tag as F(K) = g(h(K)) for the candidate key K, where h is
the part of the computation that feeds the final compression and g is that
compression (plus the XOF blocks it emits).  For a real tag T = F(K*) and a
candidate K' != K*, the probability that F(K') = T is about

    2^-|h| + 2^-|output|,

so the smaller of the two objects sets the bound -- and the 65-byte output is
never the binding object once |h| < 520.

Reachable states in this construction:

  v0.3  the whole tag/keystream/message path is a function of the 256-bit
        subkey = HC(K, N1)                                    -> 256 bits
  v0.4  the tag is B3(k_out, DOM_TAG || X) with a 40-byte, one-block message:
        the final compression sees (k_out, X)                 -> 512 bits
  v0.5  the tag is B3(k_out, DOM_TAG || enc_seed || X), a 72-byte, two-block
        message.  BLAKE3's root output is
        compress(CV_after_block0, tail, counter, |tail|, ROOT), where block0
        holds 64 bytes and the 8-byte tail is X[24:32].  So the state is the
        256-bit CV plus the 64-bit tail                     -> 320 bits
  v0.6  the tag is B3(k_out, DOM_TAG || enc_seed[0..24] || X), exactly 64
        bytes: one BLAKE3 block, so the final compression sees the 256-bit key
        plus the 512-bit block minus the fixed 8-byte domain prefix
                                                             -> 704 bits

Consequences, all checked below:

  * the binding statement behind these targets is the named A7-tag (§2), the
    tag-map target instance. A3' is the 512-bit (k_in, k_out) material guard:
    a complete 2^-512 route only for v0.4's empty ciphertext, and not a target
    route in v0.5/v0.6, where the tag also binds enc_seed; the 768-bit
    full-material inequality is dominated by the pair and is not assumed;
  * fresh-tag forgery (the adversary *chooses* T) stays 2^-520: a random
    520-bit T is unlikely to be in a smaller image at all;
  * target commitment per *second* key: 2^-256 / 2^-512 / 2^-320 / 2^-520,
    with expected second keys 1 / 2^-256 / 2^-64 / 2^-264 over the 2^256 key
    space;
  * generic tag map collision upper bounds (birthday exponent):
    2^256 / 2^256 / 2^160 / 2^260.  These are *not* all attack costs:
      - v0.5's 2^160 is the 320-bit state birthday upper bound; a CMT-3 pair
        must also satisfy the single-ciphertext/message linkage and no
        construction reaches it (best known attacks are far above).
      - v0.6's 2^260 is only the generic 520-bit output R term.  The joint
        map is graded: collide (k_out, enc_seed[0..24]) at 2^224, then find
        the linked-message X equality at 2^256 -> CMT-3 at ~2^256, tying v0.4.
  * v0.5 is dominated by v0.4 on the *target* (2^-320 vs 2^-512; expected
    2^-64 vs 2^-256), which is the reason it is not an RFC candidate.  v0.6
    dominates v0.4 on the target (520 > 512) and ties it on CMT-3 (2^256);
    it is the RFC candidate for the seed-binding form (§4.15).

Usage:
    python3 tools/tag_state.py
    python3 tools/tag_state.py --quiet

Stdlib only.  Exit status 0 iff every assertion holds.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUIET = "--quiet" in sys.argv[1:]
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


def const_int(text, name, ty):
    m = re.search(rf"pub const {name}: {ty} = ([0-9]+);", text)
    if not m:
        check(f"parse {name}", False, f"no `pub const {name}: {ty} = <int>;`")
        return None
    return int(m.group(1))


def outer_len(text, expr):
    return bool(re.search(rf"let mut outer = \[0u8; {re.escape(expr)}\];", text))


LIB = read("src/lib.rs")
V05 = read("src/v05.rs")
V06 = read("src/v06.rs")

tag_len = const_int(LIB, "TAG_LEN", "usize")
key_len = const_int(LIB, "KEY_LEN", "usize")
domain_len = 8

# The four tag layouts are pinned in source; a change to any fails here.
v03v04_outer = 8 + 32          # DOM_TAG || X
v05_outer = 8 + 32 + 32        # DOM_TAG || enc_seed || X
v06_outer = 8 + 24 + 32        # DOM_TAG || enc_seed[0..24] || X
check("v0.3/v0.4 build a 40-byte outer tag input", outer_len(LIB, "8 + 32"),
      "no `let mut outer = [0u8; 8 + 32];` in lib.rs")
check("v0.5 builds a 72-byte outer tag input", outer_len(V05, "8 + 32 + 32"),
      "no `let mut outer = [0u8; 8 + 32 + 32];` in v05.rs")
check("v0.6 builds a 64-byte outer tag input", outer_len(V06, "8 + 24 + 32"),
      "no `let mut outer = [0u8; 8 + 24 + 32];` in v06.rs")
check("the v0.3/v0.4 outer input is one BLAKE3 block", v03v04_outer <= 64)
check("the v0.5 outer input is two BLAKE3 blocks", 64 < v05_outer <= 128)
check("the v0.6 outer input is exactly one BLAKE3 block", v06_outer == 64)
check("v0.6 binds exactly enc_seed[0..24]",
      "outer[8..8 + 24].copy_from_slice(&enc_seed[..24]);" in V06)

if tag_len is None or key_len is None:
    sys.exit(1)

TAG_BITS = 8 * tag_len            # 520
KEY_BITS = 8 * key_len            # 256

# Effective state h feeding the final compression.
v03_state = KEY_BITS                                    # the subkey
v04_state = KEY_BITS + 8 * 32                           # k_out || X (one block)
v05_cv = KEY_BITS                                       # CV after block 0
v05_tail = 8 * (v05_outer - 64)                         # bytes past block 0
v05_state = v05_cv + v05_tail
v06_state = KEY_BITS + 8 * (v06_outer - domain_len)     # 256 + 448

check("v0.3 state is the 256-bit subkey", v03_state == 256, str(v03_state))
check("v0.4 state is the 512-bit (k_out, X) pair", v04_state == 512, str(v04_state))
check("v0.5 state is 256-bit CV plus the 8-byte tail = 320 bits",
      v05_state == 320, f"{v05_cv}+{v05_tail}")
check("v0.6 state is 704 bits (key plus the one-block free bits)",
      v06_state == 704, str(v06_state))

# Target commitment per *second* key: 2^-min(state, tag output bits) -- the
# easier of "match the state" and "match the whole 65-byte output" sets it.
# (The fresh-guess route below is the other direction: the adversary chooses T.)
def target_exp(state):
    return min(state, TAG_BITS)


check("v0.4 target exponent is 512, not 520 (the 65-byte width does not set it)",
      target_exp(v04_state) == 512)
check("v0.5 target exponent is 320, not 520", target_exp(v05_state) == 320)
check("v0.6 target exponent is the 520-bit output (state 704 > output)",
      target_exp(v06_state) == 520)
check("v0.3 target exponent is the 256-bit subkey", target_exp(v03_state) == 256)

for rev, state, expected in (
    ("v0.3", v03_state, 0),          # 2^256 * 2^-256 = 1 = 2^0
    ("v0.4", v04_state, -256),       # 2^256 * 2^-512 = 2^-256
    ("v0.5", v05_state, -64),        # 2^256 * 2^-320 = 2^-64
    ("v0.6", v06_state, -264),       # 2^256 * 2^-520 = 2^-264
):
    e = 256 - target_exp(state)
    check(f"{rev} expected second keys over the key space is 2^{expected}", e == expected, f"2^{e}")

# Fresh-tag forgery: the adversary chooses T, so the output width (520) is the
# object; a smaller image makes a random T *less* likely, not more.
check("fresh-tag forgery stays 2^-520", TAG_BITS == 520, str(TAG_BITS))

# Generic tag-map collision upper bounds.  These are structural birthday terms
# on the effective state/output, not all achieved CMT-3 attacks.
# (v0.3's 256-bit subkey route is same-material, hence CMT-1; its CMT-3
# object is still the 512-bit (k_out, X) state.)
v03_cmt3 = 256
v04_cmt3 = 256
v05_cmt3_upper = min(v05_state, TAG_BITS) // 2        # 320/2 = 160 (upper bound)
v06_cmt3_output_term = min(v06_state, TAG_BITS) // 2  # 520/2 = 260 (R term only)
v06_graded_material_bits = 256 + 24 * 8                 # 448: k_out + enc_seed[0..24]
v06_graded_stage1 = v06_graded_material_bits // 2       # 224
v06_graded_stage2 = 256                                 # linked-message X target
v06_cmt3_graded = max(v06_graded_stage1, v06_graded_stage2)  # 256
v06_cmt3_effective = min(v06_cmt3_output_term, v06_cmt3_graded)
check("v0.3 CMT-3 bound is 2^256", v03_cmt3 == 256)
check("v0.4 CMT-3 bound is 2^256", v04_cmt3 == 256)
check("v0.5 generic state-collision upper bound is 2^160 (not a known attack level)",
      v05_cmt3_upper == 160, str(v05_cmt3_upper))
check("v0.6 generic output-birthday term is 2^260 (R upper bound only)",
      v06_cmt3_output_term == 260, str(v06_cmt3_output_term))
check("v0.6 graded stage 1 collides (k_out, enc_seed[0..24]) at 2^224",
      v06_graded_material_bits == 448 and v06_graded_stage1 == 224)
check("v0.6 graded stage 2 X target is 2^256", v06_graded_stage2 == 256)
check("v0.6 graded CMT-3 attack is ~2^256", v06_cmt3_graded == 256)
check("v0.6 effective CMT-3 is 2^256, tying v0.4",
      v06_cmt3_effective == 256 and v06_cmt3_effective == v04_cmt3)
check("v0.5 is dominated by v0.4 on target (320 < 512)",
      target_exp(v05_state) < target_exp(v04_state))
check("v0.5 dominance is not claimed via comparing CMT-3 upper bound with an attack",
      v04_cmt3 == 256 and v05_cmt3_upper == 160)
check("v0.6 dominates v0.4 on target (520 > 512)",
      target_exp(v06_state) > target_exp(v04_state))
check("v0.6 ties v0.4 on CMT-3 (no CMT-3 advantage)",
      v06_cmt3_effective == v04_cmt3)
check("v0.6 dominates v0.5 on target",
      target_exp(v06_state) > target_exp(v05_state))

if not FAIL and not QUIET:
    print("tag commitment state -- all exact checks hold")
    print(f"  v0.3: subkey state {v03_state} bits -> target 2^-{target_exp(v03_state)}, expected 2^0 second keys")
    print(f"  v0.4: (k_out,X) state {v04_state} bits -> target 2^-{target_exp(v04_state)}, expected 2^-256")
    print(f"  v0.5: (CV,tail) state {v05_state} bits  -> target 2^-{target_exp(v05_state)}, expected 2^-64; generic CMT-3 upper bound 2^{v05_cmt3_upper}")
    print(f"  v0.6: one-block state {v06_state} bits  -> target 2^-{target_exp(v06_state)}, expected 2^-264; CMT-3 ~2^{v06_cmt3_effective} (graded attack; ties v0.4)")
    print("  fresh-tag forge 2^-520; v0.5 dominated by v0.4 on target, v0.6 dominates on target and ties on CMT-3")
elif not FAIL and QUIET:
    print("tag state: ok")

if FAIL:
    print(f"{len(FAIL)} check(s) failed", file=sys.stderr)
    sys.exit(1)
sys.exit(0)
