#!/usr/bin/env bash
# shellcheck disable=SC2329  # the mutate_/run_ functions are invoked indirectly by name
#
# Verify the verifier: inject a known bug into a throwaway copy of the tree and
# require a *named check* to fail.
#
# Why this exists: the ctgrind harness once passed while being completely
# vacuous -- its negative control was compiled into a branchless `setcc` that
# memcheck does not report, and the "must exit 99" check was satisfied by
# unrelated startup noise. Nothing in a normal green run could reveal that. A
# mutation check can: if the check still passes with a deliberate
# constant-time leak in the tree, the check is not measuring anything.
#
# Each mutation names the check that must catch it, so a failure here means
# either the mutation stopped applying (the source moved) or the check stopped
# working. Both need a human.
#
# Usage:  tools/mutation_check.sh            # all mutations
#         tools/mutation_check.sh ctgrind    # one of them (ctgrind|kat|wipes)
#
# Exit codes: 0 all mutations were caught; 1 one was not (or could not be applied);
#             3 a mutation could not be *run* (no valgrind), which is not the same as
#             caught and must not be reported as "all mutations were caught".
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Copy the sources only: the build artefacts are worth nothing here and would
# make the copy slow.
copy_tree() {
  local dest="$1"
  mkdir -p "$dest"
  cp -r src tests tools blake3 subtle Cargo.toml Cargo.lock build.rs benches "$dest/"
  # The vendored fork can carry its own `target/` from a local
  # `cargo test --manifest-path blake3/Cargo.toml` (463 MiB on this host); copying it into
  # every row's tree is pure ballast and filled the /tmp tmpfs once four rows ran
  # (measured: "No space left on device" mid-copy, which read as an unbuildable mutated
  # tree). The rows rebuild what they need.
  rm -rf "$dest/blake3/target" "$dest/subtle/target"
}

# 1. Secret-dependent comparison in both decrypt paths. `ctgrind` must report it.
mutate_ctgrind() {
  local dir="$1"
  # The check runs the opt-out build (`--no-default-features`), whose entry points are
  # `v0.3`'s in `src/v03.rs` since the crate root's names moved to `v0.6`.
  python3 - "$dir" <<'PY'
import sys
p = sys.argv[1] + "/src/v03.rs"
s = open(p).read()
old = "let auth_ok = computed_tag.ct_eq(tag);"
new = "let auth_ok = subtle::Choice::from((computed_tag == *tag) as u8);"
assert s.count(old) == 2, f"expected 2 sites, found {s.count(old)}"
open(p, "w").write(s.replace(old, new))
PY
}

# 2. A changed domain separator. The KATs and the differential fixture must fail.
mutate_kat() {
  local dir="$1"
  python3 - "$dir" <<'PY'
import sys
p = sys.argv[1] + "/src/lib.rs"
s = open(p).read()
old = 'pub const SUBKEY_DOMAIN: [u8; 4] = *b"XSIV";'
assert old in s, "SUBKEY_DOMAIN declaration moved"
open(p, "w").write(s.replace(old, 'pub const SUBKEY_DOMAIN: [u8; 4] = *b"XSIX";'))
PY
}

# 3. A wipe moved into a closure that is never called. The text counts are unchanged and
#    the wipe never runs -- exactly the shape the source-shape guards exist for.
#    `--test security` must catch it: `every_documented_wipe_has_a_witness` and
#    `primitive_wipe_sites_have_a_witness` reject an enclosing block that cannot execute.
#    This row exists because those guards once matched only `black_box(false)` / `if false`
#    literally, so five equivalent forms (`if 1u8 == 2u8`, `match 0u8`, `for _ in 0..0u8`,
#    a bare closure, a black_box-ed closure) all kept the whole suite green. The bare
#    closure is the form injected here.
mutate_dead_wipe() {
  local dir="$1"
  python3 - "$dir" <<'PY'
import sys
p = sys.argv[1] + "/src/lib.rs"
s = open(p).read()
old = (
    "    crate::zeroize_array(&mut subkey);\n"
    "    crate::zeroize_array(&mut subkey_nonce);\n"
    "    crate::zeroize_array(&mut block0);\n"
    "    crate::zeroize_array(&mut block1);\n"
)
# The braced *assignment* closure (a discard `_ = || { … };`), not a `let`-bound one:
# the `let` form was already caught, and the assignment form is the shape a round-`e705a4a`
# audit measured surviving fmt, clippy, `--test security` and `--all-features`. The
# `syn`-based structural check in tests/security.rs is what closes it; this row is the
# mutation that proves the check is load-bearing.
new = (
    "    _ = || {\n"
    "        crate::zeroize_array(&mut subkey);\n"
    "        crate::zeroize_array(&mut subkey_nonce);\n"
    "        crate::zeroize_array(&mut block0);\n"
    "        crate::zeroize_array(&mut block1);\n"
    "    };\n"
)
assert s.count(old) == 1, f"derive_material's wipe block moved (found {s.count(old)})"
open(p, "w").write(s.replace(old, new))
PY
}

# The parameterised-closure spelling: a closure with a parameter list, assigned and never
# called. The `syn`-based guard in `tests/security.rs` rejects a wipe inside *any* closure
# regardless of spelling; this row pins that the parameterised form is one of them.
mutate_dead_wipe_param() {
  local dir="$1"
  python3 - "$dir" <<'PY'
import sys
p = sys.argv[1] + "/src/lib.rs"
s = open(p).read()
old = (
    "    crate::zeroize_array(&mut subkey);\n"
    "    crate::zeroize_array(&mut subkey_nonce);\n"
    "    crate::zeroize_array(&mut block0);\n"
    "    crate::zeroize_array(&mut block1);\n"
)
new = (
    "    _ = |_x: u8| {\n"
    "        crate::zeroize_array(&mut subkey);\n"
    "        crate::zeroize_array(&mut subkey_nonce);\n"
    "        crate::zeroize_array(&mut block0);\n"
    "        crate::zeroize_array(&mut block1);\n"
    "    };\n"
)
assert s.count(old) == 1, f"derive_material's wipe block moved (found {s.count(old)})"
open(p, "w").write(s.replace(old, new))
PY
}

# Returns 1 when the suite fails *as a test failure* (cargo test's exit 101, so the
# mutation was caught), 0 when it passes, 2 when the tree does not build or the suite
# exits with something else (an unrelated panic or a build-step failure reads as "not
# caught" rather than as "caught": the baseline guard prevents a broken suite, but a
# flaky or unrelated failure on the mutated run alone must not masquerade as the
# mutation being caught). Same contract as `run_kat`.
run_security() {
  local dir="$1"
  ( cd "$dir" && CARGO_TARGET_DIR="$dir/target-sec" \
      cargo test --locked --release --test security --no-run >/dev/null 2>&1 ) || return 2
  local status=0
  ( cd "$dir" && CARGO_TARGET_DIR="$dir/target-sec" cargo test --locked --release --test security >/dev/null 2>&1 ) || status=$?
  if [ "$status" -eq 0 ]; then return 0; fi
  if [ "$status" -eq 101 ]; then return 1; fi
  return 2
}

run_shipped_ctgrind() {
  local dir="$1"
  # Valgrind first, before the build: the driver's preflight already answers 3 when
  # none is found, but one that exists and *cannot start* (a broken extracted copy,
  # a missing VALGRIND_LIB) used to be read as "the mutation was not caught" -- the
  # one classification this tool must not confuse, since it is about the detector,
  # not the environment.
  local vg
  vg="$(find_valgrind)"
  if [ -z "$vg" ]; then
    echo "SKIPPED: no valgrind found (see tools/ctgrind.sh --setup)" >&2
    return 3
  fi
  if [ -d "$HOME/valgrind/usr/libexec/valgrind" ]; then
    export VALGRIND_LIB="${VALGRIND_LIB:-$HOME/valgrind/usr/libexec/valgrind}"
  fi
  if ! "$vg" --version >/dev/null 2>&1; then
    echo "SKIPPED: $vg exists but cannot start (missing VALGRIND_LIB? see tools/ctgrind.sh --setup)" >&2
    return 3
  fi
  # Run the *shipped* check -- the copy of `tools/ctgrind.sh` inside the tree under
  # test -- rather than an in-file re-implementation of its valgrind invocation and
  # its `*xchacha20_blake3_siv*` needle. The re-implementation this replaced meant a
  # regression confined to the shipped driver (down to `exit 0`) kept this row green
  # while verify.sh's ctgrind stage silently stopped detecting leaks: the row was
  # validating a copy of the check, not the check. `--no-default-features` is the
  # configuration the in-file row used, and it is the one that sees this mutation:
  # measured on this host, the mutated tree answers 0 (clean) under the default
  # `hardened` build and 99 (leak) under the opt-out build, so dropping the flag
  # would make the row report a regression the detector does not actually have.
  # `--no-selftest` because this row *is* a planted-leak control for exactly this
  # tool (the mutation below is the plant), and the tool's internal control builds a
  # second tree; verify.sh and CI run the selftest itself.
  [ -f "$dir/tools/ctgrind.sh" ] || {
    echo "SKIPPED: $dir/tools/ctgrind.sh is missing, so the check under test does not exist" >&2
    return 3
  }
  local log="$dir.ctgrind.log"
  local rc=0
  set +e
  ( cd "$dir" && VALGRIND="$vg" bash tools/ctgrind.sh --no-selftest --no-default-features ) >"$log" 2>&1
  rc=$?
  set -e
  case "$rc" in
    # The tool's own convention, documented in its header: 0 clean, 1 no
    # clean/leak verdict, 3 could not run, 99 a leak was reported.
    0) return 0 ;;   # clean on the mutated tree: the mutation was not caught
    99) return 1 ;;  # a leak was reported: caught
    3) return 3 ;;   # could not run
    *)               # 1, or anything else: the check did not reach a verdict.
      # 4, not the tool's own code: check_one reads 1 as "caught", and a sanity
      # failure of the check is *not* a caught mutation -- this branch exists so the
      # two cannot be confused when the check itself is broken.
      echo "FAIL: tools/ctgrind.sh did not reach a clean/leak verdict (exit $rc):" >&2
      tail -15 "$log" | sed 's/^/      | /' >&2
      return 4 ;;
  esac
}

# The valgrind to use, or nothing. One function so the preflight in the driver and the
# check itself cannot disagree.
#
# An explicit `VALGRIND=` is honoured *strictly*, the same rule as `tools/ctgrind.sh`: if
# it is set, it is the only candidate, so an unusable value means "could not run" rather
# than a cue to fall through to a system valgrind. Without that, the hiding
# `tools/gate_selftest.sh` does with `VALGRIND=/nonexistent` would be defeated on a
# machine that has one, and the control would report a tool defect that is really a hole
# in the control.
find_valgrind() {
  if [ -n "${VALGRIND:-}" ]; then
    [ -x "$VALGRIND" ] && printf '%s\n' "$VALGRIND"
    return 0
  fi
  local c
  for c in "$HOME/valgrind/usr/bin/valgrind" "$(command -v valgrind 2>/dev/null || true)"; do
    if [ -n "$c" ] && [ -x "$c" ]; then printf '%s\n' "$c"; return 0; fi
  done
  return 0
}

# Returns 1 when the suite fails (the mutation was caught), 0 when it passes.
# The driver's convention is "1 = caught", so cargo's own exit status is mapped
# rather than passed through -- cargo reports 101 for a failing test run, which
# would otherwise read as an unrelated error.
#
# 2 means "the mutated tree does not build". That is *not* a caught mutation: the
# detector never ran, and collapsing a compile error into "caught" is how this row
# could report success while checking nothing (an audit pointed it out). The build is
# therefore separated from the run.
run_kat() {
  local dir="$1"
  ( cd "$dir" && CARGO_TARGET_DIR="$dir/target-kat" \
      cargo test --locked --release --lib --no-run >/dev/null 2>&1 ) || return 2
  local status=0
  ( cd "$dir" && CARGO_TARGET_DIR="$dir/target-kat" cargo test --locked --release --lib >/dev/null 2>&1 ) || status=$?
  if [ "$status" -eq 0 ]; then return 0; fi
  # 101 is `cargo test`'s "a test failed". Anything else (a panic outside a test, a
  # build-step failure after `--no-run` succeeded, SIGKILL) is not evidence that the
  # mutation was caught, so it must not read as a "caught" verdict.
  if [ "$status" -eq 101 ]; then return 1; fi
  return 2
}

check_one() {
  local name="$1" mutation="$2" check="$3"
  local dir="$WORK/$name"
  echo "--- $name ---"
  echo "    mutation: $4"
  echo "    must be caught by: $check"
  # Baseline first: the check must PASS on an unmutated copy. Without it a "caught"
  # verdict cannot be interpreted -- the check could be failing for a reason of its own
  # (an unbuildable tree, a pre-existing test failure, a broken suppression), which
  # would make every mutation look caught. `run_kat` in particular mapped *any*
  # non-zero exit to "caught", so a patch that only broke the build passed this row.
  copy_tree "$dir.baseline"
  set +e
  "$check" "$dir.baseline"
  local base=$?
  set -e
  case "$base" in
    3) echo "    could not run the baseline (tooling unavailable)"; return 3 ;;
    0) echo "    baseline: $check passes on the unmutated tree" ;;
    *) echo "FAIL: $check does not pass on an UNMUTATED tree (exit $base), so a" >&2
       echo "      'caught' verdict for $name would be meaningless. Fix the check" >&2
       echo "      before trusting this row." >&2
       return 1 ;;
  esac
  copy_tree "$dir"
  set +e
  "$mutation" "$dir"
  local patch_status=$?
  set -e
  if [ "$patch_status" -ne 0 ]; then
    echo "FAIL: the mutation for $name could not be applied (patch exited $patch_status," >&2
    echo "      which usually means its anchor moved in the source). The header lists" >&2
    echo "      this as exit 1: it is neither 'caught' nor 'not caught'." >&2
    return 1
  fi
  set +e
  "$check" "$dir"
  local status=$?
  set -e
  case "$status" in
    1) echo "    ok: caught" ;;
    2) echo "FAIL: $check could not produce a verdict on the mutated tree (exit 2 -- the" >&2
       echo "      build failed or the suite exited with something other than a test" >&2
       echo "      failure, e.g. an unrelated panic). This row proves nothing." >&2
       return 1 ;;
    # `return 3`, not a bare `echo`: the driver distinguishes "not caught" from
    # "could not run", and a skip that returns 0 makes the whole tool report
    # "all mutations were caught" without having tested anything.
    3) echo "    could not run (tooling unavailable)"; return 3 ;;
    *) echo "FAIL: $name was NOT caught by $check. Either the mutation no longer" >&2
       echo "      applies or $check stopped working -- both need a human." >&2
       return 1 ;;
  esac
}

want="${1:-all}"
case "$want" in
  all|ctgrind|kat|wipes) ;;
  *)
    echo "FAIL: unknown mutation '$want' (want all, ctgrind, kat or wipes)" >&2
    # Without this the two `if`s below match nothing, nothing runs, and the tool
    # reports "all mutations were caught" -- a green verdict for no work at all.
    exit 1 ;;
esac
rc=0
skipped=0
if [ "$want" = "all" ] || [ "$want" = "ctgrind" ]; then
  # Preflight, so "no valgrind" answers exit 3 *before* the baseline copy, its build and
  # the mutation's build. The lookup cannot disagree with `run_shipped_ctgrind`'s because both
  # call `find_valgrind`. It also keeps `tools/gate_selftest.sh` cheap: it hides valgrind,
  # and without this it would pay two full builds to learn what it already knows.
  if [ -z "$(find_valgrind)" ]; then
    echo "--- ctgrind ---"
    echo "    SKIPPED: no valgrind found (see tools/ctgrind.sh --setup); not running the"
    echo "    baseline or the mutation."
    skipped=$((skipped + 1))
  else
    # `|| status=$?` rather than `set +e; check_one ...; status=$?; set -e`: `check_one`
    # turns errexit back on inside itself (and the `set -e` there is shell-wide), so a
    # failing `return` used to terminate the driver on the spot -- before the
    # classification below and before the "failure comes first" summary at the end.
    # The `||` list is an errexit-exempt context, so the verdict survives to be
    # classified.
    status=0
    check_one ctgrind mutate_ctgrind run_shipped_ctgrind \
      "ct_eq -> == in both decrypt paths" || status=$?
    # `check_one` answers 1 for "not caught" and 3 for "could not run": the first is a
    # finding about the check, the second is a gap in it, and collapsing them into one
    # exit status is how a skipped run becomes a green one.
    if [ "$status" -eq 3 ]; then skipped=$((skipped + 1)); elif [ "$status" -ne 0 ]; then rc=1; fi
  fi
fi
if [ "$want" = "all" ] || [ "$want" = "kat" ]; then
  status=0
  check_one kat mutate_kat run_kat "SUBKEY_DOMAIN XSIV -> XSIX" || status=$?
  if [ "$status" -eq 3 ]; then skipped=$((skipped + 1)); elif [ "$status" -ne 0 ]; then rc=1; fi
fi
if [ "$want" = "all" ] || [ "$want" = "wipes" ]; then
  status=0
  check_one dead_wipe mutate_dead_wipe run_security \
    "derive_material's four wipes moved into a discard-assignment closure nothing calls" || status=$?
  if [ "$status" -eq 3 ]; then skipped=$((skipped + 1)); elif [ "$status" -ne 0 ]; then rc=1; fi
  status=0
  check_one dead_wipe_param mutate_dead_wipe_param run_security \
    "derive_material's four wipes moved into a parameterised closure nothing calls" || status=$?
  if [ "$status" -eq 3 ]; then skipped=$((skipped + 1)); elif [ "$status" -ne 0 ]; then rc=1; fi
fi
# The failure comes first. This used to exit 3 whenever anything was skipped, which
# swallowed a real "NOT caught" into the exit-3 "tooling unavailable" the callers record
# as a skipped stage -- the one direction this repository refuses.
if [ "$rc" -ne 0 ]; then
  echo
  echo "one or more mutations were NOT caught" >&2
  if [ "$skipped" -gt 0 ]; then
    echo "($skipped other mutation(s) could not be run here; that is a gap in this" >&2
    echo " check, not a pass)" >&2
  fi
  exit "$rc"
fi
if [ "$skipped" -gt 0 ]; then
  echo
  echo "$skipped mutation(s) could not be run (tooling unavailable): that is a gap" >&2
  echo "in this check, not a pass." >&2
  exit 3
fi
echo
echo "all mutations were caught"
exit 0
