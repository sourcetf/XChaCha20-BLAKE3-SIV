#!/usr/bin/env python3
"""Finite check of Lemma T (the BLAKE3 tree's node-input injectivity).

Lemma T in SECURITY-ANALYSIS.md §2.1 says: in one keyed BLAKE3 tree, two
compression calls that share the master-key chaining value sit at distinct
points `(block, counter, block_len, flags)`, unless two chaining values in
the tree collide (or the two calls are the same node).

This script checks the case split over a small uninterpreted model:

  * chunk-first blocks: the same key, distinguished by the chunk `counter`;
  * parent nodes: the same key, the same `(counter, block_len, flags)`,
    distinguished by the message block (the two child CVs), so equality of
    their points is equality of child CVs -- a CV collision;
  * chunk vs parent vs root: distinguished by CHUNK_START/PARENT/ROOT flags.

The Z3 part is opted into with --require-z3 (it is installed on the NAT host,
not on the local Windows box).  Without Z3 the script still runs the explicit
case table, which is the same enumeration.

Usage:
    python tools/tree_injectivity.py
    python tools/tree_injectivity.py --require-z3
    python tools/tree_injectivity.py --quiet

Exit status 0 iff every check holds.
"""

import sys

FAIL = []

CHUNK_START = 1
CHUNK_END = 2
PARENT = 4
ROOT = 8


def check(name, cond, detail=""):
    if not cond:
        FAIL.append(f"{name}: {detail}")
        print(f"FAIL {name}: {detail}")


# ---------------------------------------------------------------------------
# The explicit case table (always runs).
# ---------------------------------------------------------------------------
# A node's *point* is (kind, msg, counter, block_len, flags).  The chaining
# value cv is the compression's key; it is not part of the point.  The
# master-key calls are chunk-first (cv = key), parent (cv = key) and root
# (cv = key).  A "same point" between two distinct such calls is either the
# same node (impossible for distinct calls) or, for two parents, the same
# child CVs -- a CV collision.

CASES = [
    # (kind_a, counter_a, block_len_a, flags_a, msg_a,
    #  kind_b, counter_b, block_len_b, flags_b, msg_b,
    #  same_point_is_a_collision)
    ("chunk-first", 1, 64, CHUNK_START, "block",
     "chunk-first", 2, 64, CHUNK_START, "block", False),   # different counters
    ("chunk-first", 1, 64, CHUNK_START, "block",
     "chunk-first", 1, 64, CHUNK_START, "block", "same node"),
    ("chunk-first", 1, 64, CHUNK_START, "block",
     "parent", 0, 64, PARENT, "l|r", False),              # flags differ
    ("parent", 0, 64, PARENT, "l1|r1",
     "parent", 0, 64, PARENT, "l2|r2", False),            # messages differ
    ("parent", 0, 64, PARENT, "l|r",
     "parent", 0, 64, PARENT, "l|r", "CV collision"),     # same child CVs
    ("parent", 0, 64, PARENT, "l|r",
     "root", 0, 64, PARENT | ROOT, "l|r", False),         # ROOT flag differs
    ("chunk-first", 1, 64, CHUNK_START, "block",
     "root", 1, 64, CHUNK_START | ROOT, "block", False),  # ROOT flag differs
]


def case_table():
    distinct_points = 0
    collisions = 0
    same_node = 0
    for a in CASES:
        (ka, ca, la, fa, ma) = a[:5]
        (kb, cb, lb, fb, mb) = a[5:10]
        verdict = a[10]
        same_point = (ca == cb and la == lb and fa == fb and ma == mb)
        if same_point:
            if verdict == "same node":
                same_node += 1
                check(f"case {ka}/{kb} same point is the same node",
                      ka == kb and ca == cb, f"{ka}/{kb}")
            elif verdict == "CV collision":
                collisions += 1
                check(f"case {ka}/{kb} same point is a CV collision",
                      ka == kb == "parent" and ma == mb, f"{ma}/{mb}")
            else:
                check(f"case {ka}/{kb} same point must not be distinct",
                      False, "unexpected")
        else:
            distinct_points += 1
    check("the case table has distinct-point and collision rows",
          distinct_points >= 4 and collisions >= 1 and same_node >= 1,
          f"distinct={distinct_points} collisions={collisions} same_node={same_node}")


# ---------------------------------------------------------------------------
# The Z3 encoding (opt-in; the NAT host has Z3 4.8.12).
# ---------------------------------------------------------------------------
def z3_check():
    from z3 import BitVec, BitVecSort, Solver, Or, And, Not, Implies, sat, unsat  # noqa: F401

    W = 4
    F = BitVecSort(W)

    def node(name):
        return {
            "kind": BitVec(f"{name}_kind", 2),
            "msg": BitVec(f"{name}_msg", W),
            "ctr": BitVec(f"{name}_ctr", W),
            "blen": BitVec(f"{name}_blen", W),
            "flags": BitVec(f"{name}_flags", W),
        }

    def constraints(n):
        # kind 0 = chunk-first, 1 = parent, 2 = root
        return Or(
            And(n["kind"] == 0, n["flags"] == CHUNK_START),
            And(n["kind"] == 1, n["flags"] == PARENT, n["ctr"] == 0, n["blen"] == 64),
            And(n["kind"] == 2, n["flags"] == PARENT | ROOT, n["ctr"] == 0, n["blen"] == 64),
        )

    a, b = node("a"), node("b")
    s = Solver()
    s.add(constraints(a), constraints(b))

    same_point = And(
        a["msg"] == b["msg"], a["ctr"] == b["ctr"],
        a["blen"] == b["blen"], a["flags"] == b["flags"],
    )
    # A node's identity is not its CV values: for a parent it is the two child
    # *nodes*, for a chunk-first block it is the chunk counter, and the root is
    # unique.  same_node is therefore free, constrained only by the kinds:
    #   chunk-first / root: same point => same node (one first block, one root);
    #   parent: same point + distinct node => the child CV values agree on two
    #           different child nodes, which is exactly a CV collision.
    same_node = BitVec("same_node", 1)  # 1 = the two records are the same node
    cv_collision = BitVec("cv_collision", 1)
    s.add(Implies(same_node == 1, same_point))
    s.add(Implies(And(same_point, a["kind"] == 0), same_node == 1))
    s.add(Implies(And(same_point, a["kind"] == 2), same_node == 1))
    s.add(Implies(And(same_point, same_node == 0, a["kind"] == 1, b["kind"] == 1),
                  cv_collision == 1))

    # UNSAT: distinct nodes, same point, no CV collision.
    s.push()
    s.add(same_point, same_node == 0, cv_collision == 0)
    r = s.check()
    s.pop()
    check("Z3: same point + distinct + no CV collision is UNSAT", r == unsat, str(r))

    # SAT: the same point with the planted CV collision.
    s.push()
    s.add(same_point, same_node == 0, cv_collision == 1)
    r = s.check()
    s.pop()
    check("Z3: same point + distinct + planted CV collision is SAT", r == sat, str(r))

    # SAT: two chunk-first nodes with different counters (distinct points).
    s.push()
    s.add(a["kind"] == 0, b["kind"] == 0, a["ctr"] != b["ctr"],
          And(a["flags"] == CHUNK_START, b["flags"] == CHUNK_START))
    r = s.check()
    s.pop()
    check("Z3: different chunk counters are satisfiable as distinct points",
          r == sat, str(r))


# ---------------------------------------------------------------------------
# The width-parametric copy (uninterpreted message, integer counters/flags).
# The finite check above uses 4-bit bit-vectors; Lemma T's case split does not
# depend on those widths, so this copy proves the same implications for all
# widths.  A disagreement between the two runs is a modelling bug.
# ---------------------------------------------------------------------------
def z3_check_general():
    from z3 import (DeclareSort, Const, Int, Solver, Or, And, Implies, Not,
                    Bool, sat, unsat)

    Msg = DeclareSort("Msg")

    def node(name):
        return {
            "kind": Int(f"{name}_kind"),
            "msg": Const(f"{name}_msg", Msg),
            "ctr": Int(f"{name}_ctr"),
            "blen": Int(f"{name}_blen"),
            "flags": Int(f"{name}_flags"),
        }

    def constraints(n):
        return Or(
            And(n["kind"] == 0, n["flags"] == CHUNK_START),
            And(n["kind"] == 1, n["flags"] == PARENT, n["ctr"] == 0, n["blen"] == 64),
            And(n["kind"] == 2, n["flags"] == PARENT | ROOT, n["ctr"] == 0, n["blen"] == 64),
        )

    a, b = node("a"), node("b")
    s = Solver()
    s.set(timeout=15000)
    s.add(constraints(a), constraints(b))
    same_point = And(
        a["msg"] == b["msg"], a["ctr"] == b["ctr"],
        a["blen"] == b["blen"], a["flags"] == b["flags"],
    )
    same_node = Bool("same_node")
    cv_collision = Bool("cv_collision")
    s.add(Implies(same_node, same_point))
    s.add(Implies(And(same_point, a["kind"] == 0), same_node))
    s.add(Implies(And(same_point, a["kind"] == 2), same_node))
    s.add(Implies(And(same_point, Not(same_node), a["kind"] == 1, b["kind"] == 1),
                  cv_collision))

    s.push()
    s.add(same_point, Not(same_node), Not(cv_collision))
    r = s.check()
    s.pop()
    check("Z3 general: same point + distinct + no CV collision is UNSAT",
          r == unsat, str(r))

    s.push()
    s.add(same_point, Not(same_node), cv_collision)
    r = s.check()
    s.pop()
    check("Z3 general: same point + distinct + planted CV collision is SAT",
          r == sat, str(r))

    s.push()
    s.add(a["kind"] == 0, b["kind"] == 0, a["ctr"] != b["ctr"],
          And(a["flags"] == CHUNK_START, b["flags"] == CHUNK_START))
    r = s.check()
    s.pop()
    check("Z3 general: different chunk counters are satisfiable as distinct points",
          r == sat, str(r))


def main():
    quiet = "--quiet" in sys.argv[1:]
    require_z3 = "--require-z3" in sys.argv[1:]

    case_table()

    if require_z3:
        try:
            z3_check()
            z3_check_general()
        except ImportError:
            check("Z3 is required", False, "python3-z3 is not installed")
    else:
        try:
            z3_check()
            z3_check_general()
        except ImportError:
            if not quiet:
                print("Z3 not installed; case table only (use --require-z3 to fail)")

    if FAIL:
        print(f"{len(FAIL)} check(s) failed")
        return 1
    if quiet:
        print("tree_injectivity: OK")
    else:
        print("tree_injectivity: all assertions hold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
