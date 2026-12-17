#!/usr/bin/env python3
"""Compare a fresh `cargo mutants` run against the committed evidence.

`mutants.out/` is committed on purpose (see `tests/README.md`): it is the record of the
run the CI mutation step performs, and what this script — and therefore the CI step —
enforces is that its mutant -> outcome mapping still describes the *current* source.
It does **not** enforce that the recorded line and column numbers still point into the
current file: those are the coordinates of the revision the run was made against, and
they go stale as the source moves above a mutant. Only a fresh campaign re-syncs them.
The staleness that is otherwise invisible is in the mapping — a committed directory
still parses, still says "0 missed", and still names functions that exist, while the
decision it describes has changed shape.

This script is the enforcement. It compares two evidence directories — the committed one
and the one the current run just produced — on the only fields that carry meaning:

    (function name, mutation genre, replacement, occurrence within that triple)
        -> outcome (CaughtMutant / Unviable / MissedMutant / Timeout)

and deliberately not on the fields that move every run: line and column numbers,
durations, timestamps, host paths, log file names. Line numbers in particular shift
whenever a line is added anywhere above a mutant, so comparing them would fail on every
unrelated edit and the gate would be deleted within a week. The consequence is stated
rather than hidden: the committed directory's coordinates are the run's, not HEAD's,
and a reader following them lands in the wrong place.

The key above is exactly what `load` builds, so where this text and the code could
disagree the *code* is authoritative. The occurrence is a 1-based count of earlier
mutants sharing the same (function, genre, replacement), numbered in the order the run
reports them (`outcomes.json`'s list order, which cargo-mutants emits in name order) --
not re-sorted here.

Usage:
    tools/mutation_evidence.py COMMITTED_DIR FRESH_DIR

Exit codes: 0 = the committed evidence describes this run; 1 = it does not (the two
directories disagree, or a mutant changed outcome); 3 = could not compare (a directory is
missing or unparseable), which is "could not run" rather than "found something".
"""
import json
import os
import sys

EXIT_COULD_NOT_RUN = 3


def load(directory):
    """Load one evidence directory.

    Returns `(results, outcomes)`: the joined map described above, and the raw
    `outcomes.json` object (which carries the cargo-mutants version and the missed
    count).
    """
    mutants_path = os.path.join(directory, "mutants.json")
    outcomes_path = os.path.join(directory, "outcomes.json")
    for path in (mutants_path, outcomes_path):
        if not os.path.isfile(path):
            print(f"FAIL: {path} is missing -- is this a cargo-mutants output dir?", file=sys.stderr)
            sys.exit(EXIT_COULD_NOT_RUN)

    try:
        # `encoding="utf-8"`: `mutants.json` carries the mutated source, whose em-dashes
        # are non-ASCII; the locale default raises UnicodeDecodeError under a C locale,
        # which surfaced as exit 1 ("stale evidence") rather than the exit 3 this tool
        # documents for "could not run" (the error was not even in the except tuple).
        with open(mutants_path, encoding="utf-8") as fh:
            mutants = json.load(fh)
        with open(outcomes_path, encoding="utf-8") as fh:
            outcomes = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        print(f"FAIL: {directory} could not be parsed: {e}", file=sys.stderr)
        sys.exit(EXIT_COULD_NOT_RUN)

    # `mutants.json` carries the description of each mutant; `outcomes.json` carries the
    # verdict. Both are keyed by the mutant's `name`, which contains a line number -- so
    # the join is done on the name, and the *reporting* key below drops the line number.
    if not isinstance(mutants, list) or not isinstance(outcomes, dict):
        print(
            f"FAIL: {directory} has an unexpected shape (mutants.json must be a list, "
            f"outcomes.json an object); got {type(mutants).__name__} and "
            f"{type(outcomes).__name__}",
            file=sys.stderr,
        )
        sys.exit(EXIT_COULD_NOT_RUN)
    try:
        by_name = {m["name"]: m for m in mutants}
    except (TypeError, KeyError) as e:
        # Parseable JSON in a shape this tool does not know is "could not compare" (3), not
        # "the evidence is stale" (1): the caller turns 1 into a hard failure that says the
        # committed evidence does not describe this run, which would be wrong.
        print(f"FAIL: {directory}/mutants.json has an unexpected schema: {e}", file=sys.stderr)
        sys.exit(EXIT_COULD_NOT_RUN)
    results = {}
    seen = {}
    # A parseable file in a shape this tool does not know is "could not compare" (3):
    # before this check, `{"outcomes": "oops"}` iterated the string and died with an
    # AttributeError, so `verify.sh` read a schema change as stale evidence (exit 1)
    # rather than as a tool that could not run.
    raw_outcomes = outcomes.get("outcomes")
    if not isinstance(raw_outcomes, list):
        print(
            f"FAIL: {directory}/outcomes.json has no 'outcomes' list -- schema changed? "
            f"(got {type(raw_outcomes).__name__})",
            file=sys.stderr,
        )
        sys.exit(EXIT_COULD_NOT_RUN)
    for outcome in raw_outcomes:
        if not isinstance(outcome, dict):
            print(
                f"FAIL: {directory}/outcomes.json has a non-object entry in 'outcomes' -- "
                f"schema changed? (got {type(outcome).__name__})",
                file=sys.stderr,
            )
            sys.exit(EXIT_COULD_NOT_RUN)
        scenario = outcome.get("scenario")
        if not isinstance(scenario, dict) or "Mutant" not in scenario:
            continue  # the Baseline entry
        # `Mutant` is an object in every cargo-mutants schema this tool has seen, but a
        # *string* there used to reach `["name"]` and raise `TypeError: string indices
        # must be integers` -- exit 1, which verify.sh's `run_tool` reports as "FAILED:
        # <tool>", i.e. a finding about the crate rather than the could-not-run this file
        # documents. The checks around it (`outcomes` is a list, each entry a dict) set the
        # pattern; this is the same check one level down.
        mutant_ref = scenario["Mutant"]
        if not isinstance(mutant_ref, dict) or "name" not in mutant_ref:
            print(
                f"FAIL: {directory}/outcomes.json has a scenario.Mutant that is not an "
                f"object with a 'name' -- schema changed? (got "
                f"{type(mutant_ref).__name__})",
                file=sys.stderr,
            )
            sys.exit(EXIT_COULD_NOT_RUN)
        name = mutant_ref["name"]
        mutant = by_name.get(name)
        if mutant is None:
            print(
                f"FAIL: {directory}/outcomes.json names a mutant that {directory}/mutants.json "
                f"does not describe: {name}",
                file=sys.stderr,
            )
            sys.exit(EXIT_COULD_NOT_RUN)

        function = (mutant.get("function") or {}).get("function_name", "?")
        # Occurrence index within (function, genre, replacement): this is what
        # disambiguates two mutations that produce identical descriptions in one
        # function (two `&` -> `^` on different lines), without depending on the line
        # number itself. The index counts earlier mutants with the same triple in the
        # order `outcomes.json` reports them -- this code does not re-sort by line, so
        # the report's order is what the key encodes (the docstring above follows this).
        base = (function, mutant.get("genre", "?"), mutant.get("replacement", "?"))
        index = seen.get(base, 0)
        seen[base] = index + 1
        results[base + (index,)] = outcome.get("summary", "?")
    return results, outcomes


def describe(key):
    function, genre, replacement, index = key
    return f"{function}: {genre} -> {replacement!r} (occurrence {index + 1})"


def main():
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("usage: tools/mutation_evidence.py COMMITTED_DIR FRESH_DIR", file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    committed_dir, fresh_dir = sys.argv[1], sys.argv[2]

    committed, committed_meta = load(committed_dir)
    fresh, fresh_meta = load(fresh_dir)

    problems = []
    for key in sorted(set(committed) | set(fresh), key=describe):
        old, new = committed.get(key), fresh.get(key)
        if old is None:
            problems.append(f"  new mutant not in the committed evidence: {describe(key)} -> {new}")
        elif new is None:
            problems.append(f"  mutant in the committed evidence no longer exists: {describe(key)} -> {old}")
        elif old != new:
            problems.append(f"  {describe(key)}: committed says {old}, this run says {new}")

    print(
        f"committed: {len(committed)} mutants from cargo-mutants "
        f"{committed_meta.get('cargo_mutants_version', '?')}"
    )
    print(
        f"this run:  {len(fresh)} mutants from cargo-mutants "
        f"{fresh_meta.get('cargo_mutants_version', '?')}"
    )
    if fresh_meta.get("missed"):
        # `outcomes.json` records `missed` as a count, not a list; recover the names from
        # the per-mutant verdicts we already loaded rather than iterating the integer.
        print(f"this run has {fresh_meta['missed']} missed mutant(s):")
        for key in sorted(fresh, key=describe):
            if fresh[key] == "MissedMutant":
                print(f"  {describe(key)}")

    if not fresh and not committed:
        print(
            "FAIL: both evidence directories are empty, so there is nothing to compare; "
            "'the committed evidence's mapping matches this run' would be true of any two "
            "empty sets. Expected at least one mutant on each side.",
            file=sys.stderr,
        )
        sys.exit(EXIT_COULD_NOT_RUN)

    if problems:
        print()
        print("FAIL: the committed evidence does not describe this run:", file=sys.stderr)
        for line in problems:
            print(line, file=sys.stderr)
        print(
            "\n  `mutants.out/` is committed evidence, and its mutant -> outcome mapping\n"
            "  must match this fresh run (tests/README.md). Refresh it by running\n"
            "  the same command the CI mutation step runs, from the repository root, and\n"
            "  committing the result:\n"
            "\n"
            "    cargo mutants --features ultra -f src/lib.rs -f src/v06.rs \\\n"
            "      -F 'decrypt|accept_or_reject' -E 'replace & with \\|' \\\n"
            "      -- --test decision --test security\n",
            file=sys.stderr,
        )
        return 1

    print("PASS: the committed evidence's mutant -> outcome mapping matches this run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
