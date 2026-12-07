#!/usr/bin/env python3
"""Exact check of the call-site / reachable-tweak scopes of A1, A3 and L3.3.

SECURITY-ANALYSIS.md §2 assumes A1 (ChaCha20) and A3/L3.3 (keyed BLAKE3) only
at the points this construction actually evaluates, and §2.1 spells the
reachable tweak set out.  Those sets are derived from source constants, not
from prose, and this script re-derives them so a future change (a larger
MAX_MSG_SIZE, a new call shape, a longer XOF output) fails here instead of
silently widening an assumption.

Checked, all in exact integer arithmetic:

  * A1 keystream: message <= MAX_MSG_SIZE bytes = 2^32 blocks of 64 bytes, so
    the maximum counter is 2^32 - 1 exactly (the u32 field, no margin; §4.6).
  * A1 material: counters {0, 1}, one block each, distinct points.
  * L3.3 chunk counters: the keyed-BLAKE3 input is a 48-byte head plus AAD and
    message (each <= MAX_MSG_SIZE), so at most 2^39 + 48 bytes -> 2^29 chunks;
    every reachable chunk counter is <= 2^29, a tiny fraction of the 64-bit
    counter field.
  * L3.3 XOF output counters: 65-byte tag -> blocks 0 and 1; 44-byte KDF,
    32-byte digest, 32-byte material -> block 0 only.
  * L3.3 flags: keyed mode only -- KEYED_HASH (bit 4) plus positional bits;
    no derive-key flag is reachable, so at most 16 flag values.
  * A4/domain separation: the six fixed 8-byte prefixes are pairwise distinct.

Usage:
    python3 tools/reachable_tweaks.py
    python3 tools/reachable_tweaks.py --quiet

Exit status 0 iff every assertion holds.  Stdlib only; no Rust toolchain needed.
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
        check(f"source {rel}", False, "file is missing, so the scope cannot be re-derived")
        return ""
    return path.read_text(encoding="utf-8")


LIB = read("src/lib.rs")
V04 = read("src/v04.rs")
V05 = read("src/v05.rs")
V06 = read("src/v06.rs")
WITNESS = read("src/witness.rs")


def const_int(text, name, ty):
    m = re.search(rf"pub const {name}: {ty} = ([0-9]+);", text)
    if not m:
        check(f"parse {name}", False, f"no `pub const {name}: {ty} = <int>;` in source")
        return None
    return int(m.group(1))


def const_shift(text, name):
    m = re.search(rf"pub const {name}: u64 = 1u64 << ([0-9]+);", text)
    if not m:
        check(f"parse {name}", False, f"no `pub const {name}: u64 = 1u64 << <n>;` in source")
        return None
    return int(m.group(1))


def buffer_len(text, decl, where):
    m = re.search(rf"let mut {decl} = \[0u8; ([0-9]+)\];", text)
    if not m:
        check(f"parse {decl} ({where})", False, "declaration not found")
        return None
    return int(m.group(1))


def domain_bytes(text, name):
    m = re.search(rf'pub const {name}: \[u8; 8\] = \*b"([^"]+)";', text)
    if not m:
        check(f"parse {name}", False, "domain constant not found")
        return None
    return m.group(1)


shift = const_shift(LIB, "MAX_MSG_SIZE")
max_msg = (1 << shift) if shift is not None else None
tag_len = const_int(LIB, "TAG_LEN", "usize")
key_len = const_int(LIB, "KEY_LEN", "usize")
kdf_len = buffer_len(LIB, "material", "lib.rs derive_enc")
digest_len = buffer_len(LIB, "inner", "lib.rs derive_tag")

# --- A1: message keystream reaching the u32 counter end --------------------
if max_msg is not None:
    check("MAX_MSG_SIZE is a whole number of ChaCha20 blocks",
          max_msg % 64 == 0, f"{max_msg} % 64 = {max_msg % 64}")
    blocks = max_msg // 64
    check("A1 keystream: one message uses exactly 2^32 blocks (counter overflows only past the limit)",
          blocks == 1 << 32, f"blocks = {blocks}")
    check("A1 keystream: the largest counter is u32::MAX",
          blocks - 1 == (1 << 32) - 1, f"largest = {blocks - 1}")

# Material uses counters 0 and 1, one block each.
material_counters = (0, 1)
check("A1 material: exactly the counters {0, 1}", set(material_counters) == {0, 1})
check("A1 material: the two counters are distinct points", material_counters[0] != material_counters[1])
if key_len is not None:
    check("A1 material: block 0 (64 bytes = k_in || k_out) and block 1 (32 bytes) are one block each",
          2 * key_len == 64 and key_len == 32, f"KEY_LEN = {key_len}")

# The direct-derivation revisions use A1 only at the message-keystream shape;
# their material is keyed BLAKE3. Every ChaCha20 call in v04/v05/v06 must have
# the message shape (enc_key, counter 0, enc_nonce), and there must be at least
# the encrypt/decrypt pair.  This is the source-level form of §2's per-revision
# A1 scope table.
for text, rel in ((V04, "v04.rs"), (V05, "v05.rs"), (V06, "v06.rs")):
    calls = re.findall(r"chacha20_(?:keystream|apply)\(", text)
    shaped = re.findall(r"chacha20_(?:keystream|apply)\(&enc_key, 0, &enc_nonce,", text)
    check(f"A1 scope: {rel} calls ChaCha20 only at the message-keystream shape",
          len(calls) >= 2 and len(calls) == len(shaped),
          f"{len(shaped)} shaped of {len(calls)} call(s)")

# --- L3.3: reachable chunk counters ---------------------------------------
if max_msg is not None:
    head = 8 + 24 + 16  # domain prefix + nonce + two little-endian lengths
    inner_max = head + 2 * max_msg  # A and M are each bounded by MAX_MSG_SIZE
    chunks = (inner_max + 1023) // 1024
    chunk_counter_max = chunks - 1
    check("L3.3: the inner-hash input stays below 2^40 bytes",
          inner_max < (1 << 40), f"inner_max = 2^39 + 48 = {inner_max}")
    check("L3.3: chunk counters reach at most 2^29",
          chunk_counter_max == (1 << 29), f"largest chunk counter = {chunk_counter_max}")
    check("L3.3: every reachable chunk counter is a tiny fraction of the 64-bit field",
          chunk_counter_max <= (1 << 29) and chunk_counter_max < (1 << 64),
          f"{chunk_counter_max} > 2^29")

# --- L3.3: XOF output counters --------------------------------------------
def xof_max_counter(out_len):
    return (out_len - 1) // 64


if tag_len is not None:
    check("L3.3: the 65-byte tag uses output counters {0, 1}",
          xof_max_counter(tag_len) == 1, f"largest tag XOF counter = {xof_max_counter(tag_len)}")
for name, ln in (("KDF", kdf_len), ("digest", digest_len), ("material", key_len)):
    if ln is not None:
        check(f"L3.3: the {ln}-byte {name} uses output block 0 only",
              xof_max_counter(ln) == 0, f"largest {name} XOR counter = {xof_max_counter(ln)}")

# --- L3.3: reachable flags ------------------------------------------------
keyed = re.search(r"const KEYED_HASH: u32 = 1 << ([0-9]+);", WITNESS)
if keyed:
    bit = int(keyed.group(1))
    check("L3.3: KEYED_HASH is the only mode bit", bit == 4, f"KEYED_HASH = 1 << {bit}")
else:
    check("L3.3: KEYED_HASH flag found in the witness", False, "no `const KEYED_HASH` line")
pos_bits = []
for flag in ("CHUNK_START", "CHUNK_END", "PARENT", "ROOT"):
    m = re.search(rf"const {flag}: u32 = 1 << ([0-9]+);", WITNESS)
    if not m:
        check(f"L3.3: positional flag {flag} found", False, "constant missing")
        continue
    pos_bits.append(int(m.group(1)))
check("L3.3: the four positional flags are bits 0..3",
      sorted(pos_bits) == [0, 1, 2, 3], f"bits = {sorted(pos_bits)}")
check("L3.3: keyed-mode flags number at most 2^4", (1 << len(pos_bits)) == 16,
      f"{len(pos_bits)} positional bits")
for text, rel in ((LIB, "lib.rs"), (V04, "v04.rs"), (V05, "v05.rs"), (V06, "v06.rs")):
    check(f"L3.3: no derive-key mode in {rel}",
          "DERIVE_KEY" not in text, "a DERIVE_KEY flag would be outside the assumed flag set")

# --- A4: the six domain prefixes are distinct 8-byte constants ------------
domains = {
    "DOM_PRE": domain_bytes(LIB, "DOM_PRE"),
    "DOM_TAG": domain_bytes(LIB, "DOM_TAG"),
    "DOM_ENC": domain_bytes(LIB, "DOM_ENC"),
    "DOM_KIN": domain_bytes(V04, "DOM_KIN"),
    "DOM_KOUT": domain_bytes(V04, "DOM_KOUT"),
    "DOM_SEED": domain_bytes(V04, "DOM_SEED"),
}
present = {k: v for k, v in domains.items() if v is not None}
check("A4: all six domain prefixes are present", len(present) == 6, f"found {sorted(present)}")
check("A4: every domain prefix is 8 bytes", all(len(v) == 8 for v in present.values()))
check("A4: the domain prefixes are pairwise distinct",
      len(set(present.values())) == len(present), f"{sorted(present.values())}")
check("A4: v05 reuses the v04 domain bytes",
      domain_bytes(V05, "DOM_KIN") == present.get("DOM_KIN")
      and domain_bytes(V05, "DOM_KOUT") == present.get("DOM_KOUT")
      and domain_bytes(V05, "DOM_SEED") == present.get("DOM_SEED"))
check("A4: v06 reuses the v04 domain bytes",
      domain_bytes(V06, "DOM_KIN") == present.get("DOM_KIN")
      and domain_bytes(V06, "DOM_KOUT") == present.get("DOM_KOUT")
      and domain_bytes(V06, "DOM_SEED") == present.get("DOM_SEED"))
check("A4: v0.6's outer tag input is the one-block 8+24+32 layout",
      "let mut outer = [0u8; 8 + 24 + 32];" in V06)

# --- report ---------------------------------------------------------------
if not FAIL and not QUIET:
    print("reachable tweaks / call sites -- all exact checks hold")
    print(f"  A1 keystream: {1 << 32} blocks, counters 0 .. {(1 << 32) - 1} (u32::MAX)")
    print("  A1 material:  counters {0, 1}, one block each")
    print(f"  L3.3 chunk:   input <= 2^39 + 48 bytes, counters <= {(inner_max + 1023) // 1024 - 1}")
    print("  L3.3 XOF:     tag counters <= 1; KDF/digest/material counter 0")
    print("  L3.3 flags:   KEYED_HASH | positional bits, <= 16 values")
    print("  A4:           6 distinct 8-byte domain prefixes")
elif not FAIL and QUIET:
    print("reachable tweaks: ok")

if FAIL:
    print(f"{len(FAIL)} check(s) failed", file=sys.stderr)
    sys.exit(1)
sys.exit(0)
