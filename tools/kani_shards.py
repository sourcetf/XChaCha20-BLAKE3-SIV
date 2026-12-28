#!/usr/bin/env python3
"""Plan Kani harness shards for CI, by reading the harnesses out of the source.

Why this exists rather than a hardcoded list in the workflow: a list in the
workflow would silently stop covering a newly added harness, and "the proofs
still pass" would quietly mean less than it used to.  Deriving the shard plan
from `src/proofs.rs` means a new `#[kani::proof]` is picked up with no change
here.

Used two ways:

    python3 tools/kani_shards.py --plan       # JSON matrix for the workflow
    python3 tools/kani_shards.py --count      # just the number of harnesses

The shard assignment is by name prefix, and the groups are deliberately unequal
in *cost* rather than in count: `hchacha20_matches_draft_vector` runs the real
ChaCha20 permutation under CBMC and is by far the most expensive harness, so it
gets a runner to itself.
"""
import argparse
import json
import os
import re
import sys

# Legal spellings of the attribute: Rust permits whitespace inside the path and around
# the brackets (`#[kani :: proof]`, `# [kani::proof]`). The old parser required the exact
# `#[kani::proof]` prefix, so a harness written in one of these forms was silently absent
# from the shard plan and the count.
PROOF_ATTR = re.compile(r"#\s*\[\s*kani\s*::\s*proof\s*\]")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PROOFS = os.path.join(ROOT, "src", "proofs.rs")

# The single number `tools/check_kani_cfg.sh` gates on. This tool is what produces
# that count, so a parser that quietly drops a harness would agree with itself and
# come in under this number; reading it here is what turns that into a refusal.
CHECK_KANI_CFG = os.path.join(HERE, "check_kani_cfg.sh")
COMMITTED_RE = re.compile(r"^\s*COMMITTED_HARNESSES=(\d+)\s*$", re.MULTILINE)

#: A char literal: `'x'`, `'\n'`, `'\''`, `'\u{1F600}'`. A bare lifetime (`'a`) has no
#: closing quote, so requiring one keeps a lifetime from being read as the start of a
#: literal and swallowing the code after it up to the next apostrophe.
CHAR_LIT = re.compile(r"'(?:\\.|\\u\{[0-9A-Fa-f_]+\}|[^'\\\n])'")

# Ordered: the first prefix that matches decides the shard.  Prefixes are
# deliberately broad so a new harness lands with the work it belongs to instead
# of failing the "no shard matched" check.  That check is the point: a harness
# that matched nothing would otherwise be silently unproven.
# (shard, prefix list, jobs to run in parallel inside the shard).
#
# `jobs` is per shard because the shards differ in *memory*, not in count: CBMC
# builds a formula over a symbolic key and a symbolic MAC model.  The tag shard
# used to exhaust a hosted runner -- the agent is killed, which surfaces as
#
#     ##[error]The runner has received a shutdown signal.
#
# with the other harnesses in the shard reporting SUCCESSFUL first, measured over
# four consecutive runs. The cause turned out to be in the harness rather than in
# the runner: its input shapes were a loop, so CBMC could not bound the stub's
# per-byte fold statically and unwound it to the harness's unwind bound with a
# symbolic accumulator index -- >30 GB of formula for one harness. Written as
# four separate call sites the same harness needs ~2 GB, so the tag shard can now
# run two at a time. The permutation harness stays sequential: it is the one that
# executes all 20 rounds. All of these figures are with `--extra-pointer-checks`
# on, which CI passes: the flag was never what this shard could not afford.
SHARDS = [
    # The only harness that executes the full 20-round permutation, so it is the
    # one whose cost cannot be argued away by stubbing. Its cost is host- and
    # toolchain-dependent -- 1:01 with a 1.3 GB peak (pointer checks on) is the
    # measurement recorded here, while `src/proofs.rs`'s design note re-measures
    # 37 s with Kani 0.68.0 / CBMC 6.11.0 and an audit host measured 33 s -- so
    # treat it as roughly half a minute to a minute. Sequential because it is the
    # single most expensive harness in the suite, while the others are small
    # enough to pair up.
    ("permutation", ["hchacha20_"], 1),
    # The witness anchor: a concrete cross-implementation comparison that took 3:44
    # measured on the audit host. Its own sequential shard keeps it parallel with the
    # others instead of stretching the tag shard; see the harness's doc comment.
    ("witness-anchor", ["tag_matches_the_independent_witness"], 1),
    # The concrete tag comparisons: four per empty/non-empty AAD/message shape plus the
    # v0.5 72-byte and v0.6 one-block seed-bound outer-layout harnesses. Their prefix must
    # be tested before the broad `tag_` entry below. One harness per shape rather than one
    # merged harness: CBMC took ~17 minutes on the merged version, while each single shape
    # is a few minutes and the six fit in one shard at two jobs at a time.
    # `jobs=2`, not 4: with four CBMC processes Kani 0.68.0 exited with an internal
    # "No exit code?" panic on the audit host after the first harness; two at a time
    # is the same setting the other shards use and completes reliably.
    ("tag-concrete", ["tag_matches_the_model_with_"], 2),
    # The MAC and the tag: what the keyed hash is fed, and what it returns.
    ("tag", ["tag_", "every_tag_byte", "derive_enc_", "every_aad_"], 2),
    ("zeroize-and-limits", ["zeroize_", "check_lengths_", "max_msg_size_"], 4),
    ("stream", ["chacha20_"], 2),
]


def is_cfg_attr(attr):
    """True for an attribute that can remove its item from the build."""
    return re.search(r"#\s*!?\s*\[\s*cfg\s*\(|cfg_attr\s*\(", attr) is not None


def _blank_literal(text):
    """Return `text` with every non-newline character replaced by a space.

    Used for string and char literals, so their contents stop being source while the
    line count (and the line-number cross-checks) survive.
    """
    return "".join("\n" if c == "\n" else " " for c in text)


def _string_end(text, start):
    """Index just past the string literal opening at `start` (a `\"`).

    Escapes are respected so `\\\"` does not close the string. A raw newline ends the
    scan: Rust's ordinary string literals cannot contain one, so hitting it means the
    quote was not a literal opener, and running on would blank the harnesses below.
    """
    i = start + 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        if c == "\n":
            break
        i += 1
    return i


def strip_block_comments(text):
    """Blank `/* ... */` spans, nested, keeping every newline.

    A harness inside a block comment does not exist. The line scan that follows must
    not count it, and blanking rather than deleting keeps the line numbers used by
    `tools/check_kani_cfg.sh`'s cross-check intact.

    String and char literals are blanked the same way, and `//` line comments are
    stepped over first: `/*`, `//` or a `#[cfg(...)]`/`#[kani::proof]` token inside any
    of them is text, not source, so `let s = "/*";` cannot open a block comment that a
    later real `*/` closes (blanking the harnesses in between) and a string that spells
    a cfg attribute cannot trip the cfg guard or add to the proof count. `//` is
    consumed before the quote scan so a quote inside a line comment is not taken for a
    literal opener.
    """
    out = []
    depth = 0
    i = 0
    while i < len(text):
        if depth:
            if text.startswith("/*", i):
                depth += 1
                out.append("  ")
                i += 2
            elif text.startswith("*/", i):
                depth -= 1
                out.append("  ")
                i += 2
            elif text[i] == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif text.startswith("/*", i):
            depth = 1
            out.append("  ")
            i += 2
        elif text.startswith("//", i):
            end = text.find("\n", i)
            if end < 0:
                out.append(text[i:])
                break
            out.append(text[i : end + 1])
            i = end + 1
        elif text[i] == '"':
            end = _string_end(text, i)
            out.append(_blank_literal(text[i:end]))
            i = end
        else:
            m = CHAR_LIT.match(text, i)
            if m is not None:
                # Char literals only: a bare lifetime (`'a`) is left alone, since
                # `CHAR_LIT` requires the closing quote.
                out.append(_blank_literal(text[i : m.end()]))
                i = m.end()
            else:
                out.append(text[i])
                i += 1
    if depth:
        raise SystemExit("error: unterminated block comment in src/proofs.rs")
    return "".join(out)


def _attribute_end(text, start):
    """Return `(index after the matching ']', newlines consumed)`.

    `start` is the `[` of an attribute. Strings and comments are skipped so a `]`
    inside either cannot close the attribute early. The line-oriented parser below
    cannot see a legal attribute split across lines; this scanner is what lets it.
    """
    depth = 0
    i = start
    newlines = 0
    while i < len(text):
        c = text[i]
        if c == "\n":
            newlines += 1
            i += 1
            continue
        if c == '"':
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                if text[i] == "\n":
                    newlines += 1
                i += 1
            continue
        if text.startswith("//", i):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        if text.startswith("/*", i):
            nested = 1
            i += 2
            while i < len(text) and nested:
                if text.startswith("/*", i):
                    nested += 1
                    i += 2
                elif text.startswith("*/", i):
                    nested -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        newlines += 1
                    i += 1
            continue
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i + 1, newlines
        i += 1
    raise SystemExit("error: unterminated attribute in src/proofs.rs")


def join_multi_line_attributes(text):
    """Put every `#[...]`/`#![...]` attribute on one logical line.

    Rust allows whitespace, including newlines, anywhere inside an attribute path:
    `#\\n[\\nkani :: proof\\n]` is legal. The line scanner below used to drop such a
    harness (and the line-based cfg pre-scan missed a multi-line `cfg`), leaving
    Kani's shard matrix one harness short while every count check stayed green.
    Newlines inside an attribute are replaced with spaces, then re-emitted after
    the attribute so the following code keeps its original line number.
    """
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            if end < 0:
                out.append(text[i:])
                break
            out.append(text[i : end + 1])
            i = end + 1
            continue
        if c == '"':
            end = i + 1
            while end < len(text):
                if text[end] == "\\":
                    end += 2
                    continue
                end += 1
                if text[end - 1] == '"':
                    break
            out.append(text[i:end])
            i = end
            continue
        if c == "#":
            j = i + 1
            if j < len(text) and text[j] == "!":
                j += 1
            while j < len(text) and text[j] in " \t\r\n":
                j += 1
            if j < len(text) and text[j] == "[":
                end, newlines = _attribute_end(text, j)
                attr = re.sub(r"\s+", " ", text[i:end]).strip()
                out.append(attr)
                # Keep the total line count: the attribute occupies its first line,
                # and the lines it used to span become blank lines.
                out.append("\n" * newlines)
                i = end
                continue
        out.append(c)
        i += 1
    return "".join(out)


def stray_harnesses():
    """Every `#[kani::proof]` in `src/*.rs` other than `src/proofs.rs`.

    Returns a list of `(path, line, text)`; empty means the convention holds.

    This exists because `tools/check_kani_cfg.sh` used to look for strays with
    `grep -Hn '#\\[kani::proof\\]'`, which is both narrower and wider than this
    file's `PROOF_ATTR`: narrower because `# [ kani :: proof ]` is legal Rust and
    the grep missed it (a stray written that way was invisible to the gate that
    exists to find strays, and to this parser, which only reads `src/proofs.rs`);
    wider because a *comment* spelling the attribute made the grep fail on a file
    that contains no harness. Reading the same regex and the same comment/string
    blanking as `harnesses()` keeps the two readers on one grammar.
    """
    found = []
    for dirpath, _dirnames, filenames in os.walk(os.path.join(ROOT, "src")):
        for name in sorted(filenames):
            if not name.endswith(".rs"):
                continue
            path = os.path.join(dirpath, name)
            if os.path.abspath(path) == os.path.abspath(PROOFS):
                continue
            with open(path, encoding="utf-8") as fh:
                # The same two preprocessing steps `harnesses()` uses, in the same order:
                # blank comments/strings, then join attributes the grammar lets span lines.
                # A line scan alone missed the legal multi-line spelling
                # (`#[\nkani :: proof\n]`, which this file's own `harnesses()` accepts) --
                # measured: a whole harness written that way outside `src/proofs.rs` left
                # this scan silent, so the gate that exists to find strays said "none".
                text = join_multi_line_attributes(strip_block_comments(fh.read()))
            for lineno, line in enumerate(text.splitlines(), 1):
                # A line comment ends the code on that line; the block/string blanking
                # above leaves `//` intact and blanks string contents, so the cut is safe.
                code = line.split("//", 1)[0]
                if PROOF_ATTR.search(code):
                    found.append(
                        (os.path.relpath(path, ROOT), lineno, line.strip())
                    )
            # A raw string with an inner `"` defeats `_string_end`, which then reads the
            # following text as code: `r#"a " and /*"#` opens a block comment that a later
            # `"*/"` closes, blanking every harness in between (measured: a harness placed
            # between the two was invisible). `strip_block_comments` also *errors* on an
            # unbalanced opener, which would be a crash rather than a skip. So the text is
            # scanned a second time with only `//` lines removed -- no literal handling at
            # all -- and a hit there that the first pass did not report is reported as a
            # possible stray: a false positive on a string that spells the attribute is
            # loud (and testable), a false negative is the gate silently not existing.
            with open(path, encoding="utf-8") as fh:
                raw_lines = fh.read().splitlines()
            reported = {ln for _, ln, _ in found}
            for lineno, line in enumerate(raw_lines, 1):
                if lineno in reported:
                    continue
                code = line.split("//", 1)[0]
                if PROOF_ATTR.search(code) or re.search(r"kani\s*::\s*proof", code):
                    found.append(
                        (
                            os.path.relpath(path, ROOT),
                            lineno,
                            "possible stray (inside text this scan cannot fully parse): "
                            + line.strip(),
                        )
                    )
    return found


def harnesses():
    """Return the names of every `#[kani::proof]` harness in src/proofs.rs.

    Deliberately not a regex over the whole file: attribute blocks can have
    comments *between* the attributes (that is exactly how
    `hchacha20_matches_draft_vector` is written), and a single regex that
    assumes `#[...]` lines are adjacent silently drops such harnesses -- which
    is the failure mode this script exists to avoid.  Instead: find a line that
    is the `kani::proof` attribute, then take the next `fn` declaration,
    skipping attribute and comment lines in between.

    The attribute is matched as a line *prefix*, because a trailing comment on
    that line (`#[kani::proof] // why`) is valid Rust and used to drop the
    harness silently; and a count cross-check at the end turns any other shape
    this parser does not understand into a loud error rather than a harness that
    is never sharded and never proven.
    """
    # `encoding="utf-8"` is not optional: proofs.rs contains non-ASCII (em-dashes in
    # comments), and a probe under `LC_ALL=C` without `PYTHONUTF8` raised
    # UnicodeDecodeError here, which verify.sh swallowed into "could not be counted" and
    # the Kani stage skipped (exit 3) -- losing the right diagnosis.
    with open(PROOFS, encoding="utf-8") as fh:
        # A harness inside `/* ... */` is not compiled, but a line scanner sees and
        # counts it: the count floor, the shard matrix and the Formal run then agree on
        # a name Kani never builds. Strip block comments (nested, newlines preserved so
        # line-number cross-checks stay usable), then join attributes the Rust grammar
        # allows to span lines, before looking for harnesses.
        lines = join_multi_line_attributes(strip_block_comments(fh.read())).splitlines()

    # No `cfg` belongs in proofs.rs at all: the module gate is `#[cfg(kani)]` in lib.rs,
    # and a cfg anywhere here can remove a harness while the line scan still counts it.
    # Reject the whole shape (outer module, inner `#![cfg]`, multi-line, whitespace
    # spellings) instead of trying to attribute it to the right harness.
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if re.search(r"#\s*!?\s*\[\s*cfg", stripped):
            raise SystemExit(
                "error: src/proofs.rs carries a cfg attribute; the harness module is"
                " gated in lib.rs, and a cfg here can hide a harness from the Kani"
                " build while this parser still counts it: " + stripped
            )

    names = []
    armed = False
    # The attribute run directly above a harness, so a `cfg` that removes it from the
    # build cannot be counted as if it were verified (see the check below).
    attr_run = []
    for line in lines:
        stripped = line.strip()
        # Comments and blank lines between an attribute run and its item do not detach
        # the attributes. Clearing `attr_run` here was a cfg-guard bypass: a `cfg` above
        # `#[kani::proof]` followed by one comment line was counted as a live harness.
        if not stripped or stripped.startswith("//"):
            continue

        # Find the marker, accepting every legal spelling at line start (`PROOF_ATTR`)
        # and a marker after other attributes on the same line. A `kani::proof` mention
        # this parser cannot place (`cfg_attr`, a macro) is refused rather than silently
        # uncounted.
        proof = PROOF_ATTR.match(stripped)
        if proof is not None:
            prefix = ""
            marker_end = proof.end()
        else:
            marker = stripped.find("#[kani::proof]")
            if marker < 0:
                if "kani::proof" in stripped:
                    raise SystemExit(
                        "error: `kani::proof` appears in a form this parser does not "
                        f"count: {stripped!r}. Write the attribute as `#[kani::proof]` "
                        "(whitespace inside the brackets is accepted) or teach "
                        "`PROOF_ATTR` the shape."
                    )
                marker_end = None
            else:
                prefix = stripped[:marker]
                if not re.fullmatch(r"(?:\s*#\[[^\]]*\]\s*)*", prefix):
                    raise SystemExit(
                        "error: #[kani::proof] appears inside a line that is not an item: "
                        + repr(line)
                    )
                if stripped.count("#[kani::proof]") != 1:
                    raise SystemExit(
                        "error: more than one #[kani::proof] on one line: " + repr(line)
                    )
                marker_end = marker + len("#[kani::proof]")

        if marker_end is not None:
            # A `cfg` above the marker can take the harness out of the build while every
            # count here stays: an audit put `#[cfg(any())]` above twelve of the thirteen
            # and watched this parser report 13, `tools/check_kani_cfg.sh` print PASS and
            # Kani verify **one** harness. No harness in `src/proofs.rs` carries a `cfg`
            # today -- the whole module is `#[cfg(kani)]` in `lib.rs` -- so an occurrence
            # is a deliberate edit that has to change this rule, not a shape to support.
            gated = [a for a in attr_run if is_cfg_attr(a)]
            gated += [a for a in re.findall(r"#\[[^\]]*\]", prefix) if is_cfg_attr(a)]
            if gated:
                raise SystemExit(
                    "error: #[kani::proof] is preceded by "
                    + ", ".join(gated)
                    + "; a harness whose `cfg` the Kani build may not set must not be"
                    " counted as one that will be verified"
                )
            attr_run = []
            # Attributes and comments can share the line; drop them and look for the `fn`.
            tail = stripped[marker_end:]
            # A `cfg` between the marker and the `fn` is just as fatal as one above the
            # marker, and used to be invisible: the old parser only inspected the
            # attribute run *before* `#[kani::proof]`.
            gated = [
                a
                for a in re.findall(r"#\[[^\]]*\]", tail.split("//", 1)[0])
                if is_cfg_attr(a)
            ]
            if gated:
                raise SystemExit(
                    "error: #[kani::proof] is followed by "
                    + ", ".join(gated)
                    + " before its `fn`; that harness may not be compiled into the"
                    " Kani build and must not be counted"
                )
            rest = re.sub(r"#\s*\[[^\]]*\]|//.*", " ", tail)
            m = re.match(r"\s*(?:pub\s+)?fn\s+([A-Za-z0-9_]+)", rest)
            if m:
                names.append(m.group(1))
                armed = False
            else:
                armed = True
            continue

        if stripped.startswith("#[") or stripped.startswith("#!["):
            # Between `#[kani::proof]` and its `fn`, a cfg is the same bypass as one
            # above the marker; refuse it.
            if armed and is_cfg_attr(stripped):
                raise SystemExit(
                    "error: #[kani::proof] is followed by "
                    + stripped
                    + " before its `fn`; that harness may not be compiled into the"
                    " Kani build and must not be counted"
                )
            attr_run.append(stripped)
            continue
        if not armed:
            attr_run = []
            continue
        m = re.match(r"\s*(?:pub\s+)?fn\s+([A-Za-z0-9_]+)", line)
        if m:
            names.append(m.group(1))
            armed = False
            continue
        # Anything else means the attribute was not attached to a function.
        raise SystemExit(
            f"error: #[kani::proof] not followed by a fn; got: {line!r}"
        )

    # The cross-check: every (non-comment) line carrying the attribute must have produced
    # a name. This is what keeps a shape the loop above does not know from disappearing
    # again -- the failure mode this parser exists to prevent, and the one a `>= 17` count
    # floor in `tools/check_kani_cfg.sh` cannot see when the harness that vanishes is a new
    # one. A `// #[kani::proof]` line is a comment, and is not counted.
    # Count every attribute occurrence, not one per line: two `#[kani::proof]` tokens
    # on one line used to produce one name and pass a line-based cross-check, leaving
    # the second harness permanently outside every shard.
    proof_attrs = sum(
        len(PROOF_ATTR.findall(line))
        for line in lines
        if not line.strip().startswith("//")
    )
    if proof_attrs != len(names):
        raise SystemExit(
            f"error: {proof_attrs} #[kani::proof] attribute(s) but {len(names)} "
            f"harness name(s) were parsed -- a harness is being dropped silently"
        )
    if not names:
        raise SystemExit("error: found no Kani harnesses in src/proofs.rs")
    bad = [n for n in names if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n)]
    if bad:
        raise SystemExit(
            "error: harness name(s) contain characters unsafe for the shell matrix: "
            + repr(bad)
        )
    if len(set(names)) != len(names):
        dupes = sorted({n for n in names if names.count(n) > 1})
        raise SystemExit(f"error: duplicate harness names: {dupes}")
    return names


def committed_harness_count():
    """The count `tools/check_kani_cfg.sh` gates on, read from that file.

    One source of truth: the count the gates are written against lives in
    `check_kani_cfg.sh`, and this tool compares against it instead of repeating it.
    Raises `SystemExit(3)` when the file or its `COMMITTED_HARNESSES` line is missing:
    a renamed or moved gate must be a loud failure, not a silently disabled check.
    """
    try:
        with open(CHECK_KANI_CFG, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(
            f"could not run: cannot read the committed harness count from "
            f"{CHECK_KANI_CFG}: {exc} (pass --no-committed-check to skip this "
            "cross-check deliberately)",
            file=sys.stderr,
        )
        sys.exit(3)
    m = COMMITTED_RE.search(text)
    if m is None:
        print(
            f"could not run: no COMMITTED_HARNESSES=<n> line in {CHECK_KANI_CFG} "
            "(pass --no-committed-check to skip this cross-check deliberately)",
            file=sys.stderr,
        )
        sys.exit(3)
    return int(m.group(1))


def check_committed(names):
    """Refuse (exit 3) when the parsed count disagrees with the committed number.

    The count floor in `tools/check_kani_cfg.sh` is `-ne COMMITTED_HARNESSES`, but this
    tool is what produces the count: a parser that silently drops a harness would still
    return a number, and every downstream check would agree with it. Comparing here
    against the one number the gate names is what makes an under-count loud. An absent
    or unreadable gate is refused by `committed_harness_count`; only the explicit
    `--no-committed-check` flag skips the comparison.
    """
    committed = committed_harness_count()
    if len(names) != committed:
        print(
            f"could not run: parsed {len(names)} harness(es) in src/proofs.rs but "
            f"tools/check_kani_cfg.sh commits {committed}; the parser is not seeing the "
            "harness set the gates are written against",
            file=sys.stderr,
        )
        sys.exit(3)
    return names


def assign(names):
    """Group harness names into shards, preserving discovery order."""
    buckets = {name: [] for name, _, _ in SHARDS}
    unassigned = []
    for harness in names:
        for name, prefixes, _ in SHARDS:
            if any(harness.startswith(p) for p in prefixes):
                buckets[name].append(harness)
                break
        else:
            unassigned.append(harness)

    if unassigned:
        raise SystemExit(
            "error: harness(es) match no shard; add a prefix in tools/kani_shards.py:\n"
            + "\n".join(f"  {u}" for u in unassigned)
        )
    return buckets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", action="store_true", help="emit the JSON matrix")
    ap.add_argument("--count", action="store_true", help="emit the harness count")
    ap.add_argument(
        "--stray",
        action="store_true",
        help="list any #[kani::proof] outside src/proofs.rs (empty output = none); "
        "exit 1 if any is found, so a caller can gate on the status",
    )
    ap.add_argument(
        "--no-committed-check",
        action="store_true",
        help="skip the cross-check against check_kani_cfg.sh's COMMITTED_HARNESSES; "
        "only for callers that run this parser without that gate file present (the "
        "sandbox parser controls)",
    )
    args = ap.parse_args()

    if args.stray:
        strays = stray_harnesses()
        for path, lineno, text in strays:
            print(f"{path}:{lineno}: {text}")
        return 1 if strays else 0

    names = harnesses()
    if not args.no_committed_check:
        check_committed(names)

    if args.count:
        print(len(names))
        return

    buckets = assign(names)
    include = [
        {
            "shard": name,
            # Space-separated: consumed with a plain shell loop.
            "harnesses": " ".join(buckets[name]),
            "count": len(buckets[name]),
            "jobs": jobs,
        }
        for name, _, jobs in SHARDS
        if buckets[name]
    ]

    # A total that does not add up means the grouping lost or duplicated work.
    planned = sum(e["count"] for e in include)
    if planned != len(names):
        raise SystemExit(
            f"error: plan covers {planned} harnesses but source has {len(names)}"
        )

    print(json.dumps({"include": include}, separators=(",", ":")))


if __name__ == "__main__":
    sys.exit(main())
