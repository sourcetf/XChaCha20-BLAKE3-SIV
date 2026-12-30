#!/usr/bin/env bash
#
# Full verification pipeline for XChaCha20-BLAKE3-SIV.
#
# Runs, in order of increasing cost:
#   1. reference-implementation self-checks (python) and fixture freshness
#   2. cargo fmt / clippy
#   3. the unit + differential test suite
#   4. cross-compilation type-checks for aarch64 (gnu + musl) and riscv64
#   5. cross-architecture execution under qemu (aarch64, i686, powerpc64,
#      riscv64; --cross-exec)
#   6. Kani bounded model checking  (slow: minutes; the whole-permutation
#      harnesses dominate; --kani)
#   6b. Miri (slow: minutes; --miri)
#   7. ctgrind constant-time check (--ctgrind)
#   7b. ThreadSanitizer (--tsan)
#   8. cargo-deny and cargo-audit (--deny)
#   9. fuzzing (--fuzz)
#   10. the tool-level gates (--tools)
#
# Usage:
#   ./verify.sh              # stages 1-4: the reference self-checks, fmt/clippy, the
#                            # test suite, and the cross-target type-checks
#   ./verify.sh --kani       # ...plus Kani
#   ./verify.sh --kani-only  # just Kani (after a code change, to re-prove)
#
# Stage switches, all off by default: --cross-exec (aarch64, i686,
# powerpc64 big-endian and riscv64, under qemu), --miri, --ctgrind, --deny, --fuzz,
# --tsan, --tools (the tool-level gates: the fault campaign, the instruction
# sweeps, the cache-profile differential, the planted-bug checks -- the mutation
# campaign and the committed evidence it must match -- the Kani cfg check, the
# broad differential and the stack-residue measurement), --kani.
#
#   ./verify.sh --deep       # all of them
#   ./verify.sh --all        # the same thing; the name says what it means
#   ./verify.sh --deep-no-cross-exec
#                            `--deep`'s set and its strict bookkeeping, minus
#                            cross-architecture execution; the flag
#                            `check.sh --fast --all` delegates with, because a
#                            `--fast` host runs no cross-target work
#
# `--deep`/`--all` are the invocations that claim to leave nothing out, so they
# refuse to finish while any stage was skipped. Until this was fixed, `--all` set
# *fewer* switches than `--deep` (no ctgrind, cargo-deny, fuzzing or TSAN) while
# the README called it "everything", and neither ran the tool-level gates that CI
# runs on every push.
#
# What "nothing" means is **every stage this script has**, not everything CI runs:
# CI additionally builds `--all-features` (tests and clippy), cross-builds the no_std
# target, checks the 1.85 MSRV, enforces a line-coverage floor, rebuilds
# deterministically, assembles the Windows/MSVC asm, refuses big-endian NEON through
# CMake, verifies the dependency sources against the locks, and rejects extra test
# targets. A local `--deep` green is therefore not a CI green -- it is this script's
# own maximum.

set -euo pipefail

# Resolve this script's own path *before* changing directory. `--help` reads the header
# back out of this file, and a relative `$0` that names a directory (e.g.
# `bash repo/verify.sh --help`) stops resolving once the `cd` below has happened --
# measured: `sed: can't read repo/verify.sh`, exit 2, no help text.
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$SELF")"

# rustup's toolchain lives here; the system rustc may be a different (stale)
# toolchain without the cross targets installed.
export PATH="$HOME/.cargo/bin:$PATH"

RUN_KANI=0
KANI_ONLY=0
RUN_CROSS_EXEC=0
RUN_MIRI=0
RUN_CTGRIND=0
RUN_DENY=0
RUN_FUZZ=0
RUN_TSAN=0
RUN_TOOLS=0
STRICT=0
# Stages the caller *named* on the command line (not the ones `--deep`/`--all` switch on).
# A narrow invocation is documented as "run what you can and list the rest", which is why
# a skip is not automatically fatal -- but if the stage you explicitly asked for is the one
# that did not run, exiting 0 reports a success you did not get. `tools/gate_selftest.sh`
# asserts this behaviour rather than the text that implements it.
EXPLICIT_KEYS=()
for arg in "$@"; do
  case "$arg" in
    --kani) RUN_KANI=1; EXPLICIT_KEYS+=(kani) ;;
    --kani-only) RUN_KANI=1; KANI_ONLY=1; EXPLICIT_KEYS+=(kani) ;;
    --cross-exec) RUN_CROSS_EXEC=1; EXPLICIT_KEYS+=(cross-exec) ;;
    # Kept as an alias: the stage used to execute aarch64 only.
    --aarch64-exec) RUN_CROSS_EXEC=1; EXPLICIT_KEYS+=(cross-exec) ;;
    --miri) RUN_MIRI=1; EXPLICIT_KEYS+=(miri) ;;
    --ctgrind) RUN_CTGRIND=1; EXPLICIT_KEYS+=(ctgrind) ;;
    --deny) RUN_DENY=1; EXPLICIT_KEYS+=(deny) ;;
    --fuzz) RUN_FUZZ=1; EXPLICIT_KEYS+=(fuzz) ;;
    --tsan) RUN_TSAN=1; EXPLICIT_KEYS+=(tsan) ;;
    --tools) RUN_TOOLS=1; EXPLICIT_KEYS+=(tools) ;;
    # Same trick as `check.sh`: the usage text is this file's own header, so there is
    # only one copy to keep true. `--help` was not handled at all before, which made
    # `./verify.sh --help` an error rather than an answer.
    -h|--help)
      sed -n '2,/^$/p' "$SELF" | sed 's/^#\{1,\}//; s/^ //'
      exit 0 ;;
    --deep|--all)
      # One set of switches with two names: `--all` used to set fewer of them than
      # `--deep` while being documented as "everything", which is the same class of
      # defect as a skip reported as a pass -- a word claiming more than the code does.
      RUN_KANI=1; RUN_CROSS_EXEC=1; RUN_MIRI=1; RUN_CTGRIND=1
      RUN_DENY=1; RUN_FUZZ=1; RUN_TSAN=1; RUN_TOOLS=1; STRICT=1 ;;
    --deep-no-cross-exec)
      # `--deep`'s set minus the one stage a `--fast` host deliberately cannot run,
      # with STRICT kept. `check.sh --fast --all` delegates here; without the strict
      # bookkeeping, `--all`'s promise ("every verification stage") covered only the
      # named switches, and stages 1-4 could skip while the run still called itself
      # complete. Stage 4's per-target type-checks are strict under this flag too: a
      # cross target that is not installed is a skipped stage, and this invocation
      # claims every stage it can run.
      RUN_KANI=1; RUN_MIRI=1; RUN_CTGRIND=1
      RUN_DENY=1; RUN_FUZZ=1; RUN_TSAN=1; RUN_TOOLS=1; STRICT=1 ;;
    *) echo "unknown option: $arg" >&2; exit 1 ;;
  esac
done

# `--kani-only` and `--deep`/`--all` contradict each other: one runs only Kani, the
# other claims every stage. Left alone, the Kani-only branch skips stages 1-4 without
# recording a skip, so `--deep --kani-only` could print "all requested checks passed"
# over a run that never touched the test suite.
if [ "$KANI_ONLY" -eq 1 ] && [ "$STRICT" -eq 1 ]; then
  echo "conflicting options: --kani-only and --deep/--all cannot be combined" >&2
  exit 1
fi

step() { echo; echo "=== $* ==="; }

# The interpreter the Python tools are run with. Assigned rather than assumed: the Kani
# stage's harness count used `"$PYTHON"` while nothing in this script ever set it, so
# `set -u` aborted `--kani`/`--kani-only` (and `--deep`/`--all`) on an unbound variable
# before the count guard it was added for could run.
PYTHON="${PYTHON:-python3}"

# Skips are recorded, not just printed: a stage that did not run must not be reported
# as one that passed. `--deep` and `--all` claim to have run everything, so they
# refuse to finish while anything was skipped; a narrow invocation lists what it
# skipped and exits 0 -- unless the skipped stage is one the caller named explicitly,
# which would be a success report for something that did not happen.
SKIPPED_STAGES=()
SKIPPED_KEYS=()
STAGE_KEY=""
skip() {
  local stage="$1"; shift
  SKIPPED_STAGES+=("$stage")
  if [ -n "$STAGE_KEY" ]; then
    SKIPPED_KEYS+=("$STAGE_KEY")
    STAGE_KEY=""
  fi
  echo "SKIPPED ($stage): $*"
}

# `run_tool` is defined here, at the top, because it is called from the TSAN stage --
# which runs *before* the `RUN_TOOLS` block. Defining it beside its other callers left
# `verify.sh --tsan` (and therefore `--deep`/`--all`, which set `RUN_TSAN=1`) dying with
# `run_tool: command not found` and exit 127 under `set -e`, before any of the later
# stages ran. Its own comment inside the tools block still explains why the tools go
# through it at all.
run_tool() {  # name, tool-path, args...
  local name="$1" tool="$2"; shift 2
  if [ ! -f "$tool" ]; then
    skip "$name" "$tool is missing"
    return 0
  fi
  local rc=0
  set +e
  case "$tool" in
    *.py) "$PYTHON" "$tool" "$@" ;;
    *)    bash "$tool" "$@" ;;
  esac
  rc=$?
  set -e
  case "$rc" in
    0) : ;;
    # 3 is the documented "could not run"; 127 is the interpreter itself missing,
    # which is the same situation from this script's point of view.
    3|127) skip "$name" "$tool could not run here (its output above says why)" ;;
    *) echo "FAILED: $name (exit $rc)" >&2; exit "$rc" ;;
  esac
}

# A lock digest guard for the three stages that cannot pass `--locked`.
#
# `cargo kani`, `cargo +nightly fuzz` and `cargo mutants` are cargo *plugins*: none of them
# accepts `--locked` (measured: all three answer "unexpected argument '--locked' found"), so
# each resolves the graph itself. On a tree whose committed lock disagrees with its manifest
# that means the stage rewrites `Cargo.lock` / `fuzz/Cargo.lock` mid-run and reports success
# for a graph the repository does not contain -- and, because these stages run late, it also
# leaves every *earlier* `--locked` stage's evidence stale. Measured on a scratch crate with
# a stale lock: `cargo kani --only-codegen` added the package back to `Cargo.lock` and exited
# 0.
#
# So the digest is taken before the stage and compared after. A change is a failure that
# names the file, because the alternative -- silently accepting it -- is the exact
# "green run against an uncommitted graph" this script's `--locked` calls exist to prevent.
# The digest is `cksum`, which is in POSIX and needs no Python.
LOCK_GUARD_FILES="Cargo.lock fuzz/Cargo.lock blake3/Cargo.lock subtle/Cargo.lock"
LOCK_GUARD_BEFORE=""
lock_guard_begin() {
  # `|| true` inside the loop body's list: the loop's exit status is its last command's, and
  # a last file that does not exist would make the assignment itself fail under `set -e`
  # before the guard could ever compare anything.
  LOCK_GUARD_BEFORE="$(for f in $LOCK_GUARD_FILES; do
    if [ -f "$f" ]; then cksum "$f"; fi || true
  done)"
  LOCK_GUARD_BEFORE="${LOCK_GUARD_BEFORE:-none}"
}
lock_guard_end() {  # <stage name>
  local stage="$1" after changed=""
  after="$(for f in $LOCK_GUARD_FILES; do
    if [ -f "$f" ]; then cksum "$f"; fi || true
  done)"
  after="${after:-none}"
  if [ "$after" != "$LOCK_GUARD_BEFORE" ]; then
    # `|| true`: `diff` exits 1 when the files differ, which is the branch this is in, and
    # under `set -e`+`pipefail` that aborted the assignment -- so the guard fired with exit
    # 1 and printed *nothing* (measured). The message is the whole value of the guard.
    changed="$( { diff <(printf '%s\n' "$LOCK_GUARD_BEFORE") <(printf '%s\n' "$after") || true; } \
      | sed -n 's/^> *[0-9]* [0-9]* //p' | tr '\n' ' ' )"
    changed="${changed% }"
    echo "FAILED: $stage rewrote a committed lock file (${changed:-unknown}), and a stage" >&2
    echo "        that re-resolves the graph reports on a tree the repository does not" >&2
    echo "        contain. That plugin does not accept --locked, so the lock has to be" >&2
    echo "        consistent before the stage runs: regenerate it deliberately and commit it." >&2
    exit 1
  fi
}

# Findings from an advisory tool that did not fail the run (`tools/stack_residue.sh`
# measures residue in frames the *compiler* chose, so a narrow run reports instead of
# blocking). The closing summary has to mention them; a run that prints "FAIL: ...
# left key material on the stack" and then "all requested checks passed" reports a
# pass its own log contradicts. Under `--deep`/`--all` the finding is a failure
# instead, and this list is what the narrow-run summary reads.
ADVISORIES=()

# Log files the output-parsing wrappers write and read back. One EXIT trap for all of
# them, so every exit path -- including the early `exit 1`s those wrappers take --
# removes them. `miri_log` is filled in only by the Miri stage; `TEST_LOG` only by the
# test stages' wrapper; `kani_log` only by the Kani stage's output check; `cross_log`
# only by the cross-execution stage, per executed binary.
TEST_LOG=""
miri_log=""
kani_log=""
cross_log=""
cleanup_logs() {
  if [ -n "$TEST_LOG" ]; then rm -f "$TEST_LOG"; fi
  if [ -n "$miri_log" ]; then rm -f "$miri_log"; fi
  if [ -n "$kani_log" ]; then rm -f "$kani_log"; fi
  if [ -n "$cross_log" ]; then rm -f "$cross_log"; fi
  return 0
}
trap cleanup_logs EXIT

# Locate a qemu-user emulator for a target.  Honours `$QEMU_<ARCH>` (e.g.
# `$QEMU_AARCH64`, `$QEMU_I386`) first, then the usual user-local install, then
# whatever is on $PATH.
find_qemu() {
  local name="$1" arch var
  arch="$(printf '%s' "${name#qemu-}" | tr 'a-z-' 'A-Z_')"
  var="QEMU_${arch}"
  if [ -n "${!var:-}" ] && [ -x "${!var}" ]; then
    echo "${!var}"; return 0
  fi
  for c in "$HOME/.local/bin/$name" "$(command -v "$name" 2>/dev/null || true)"; do
    if [ -n "$c" ] && [ -x "$c" ]; then echo "$c"; return 0; fi
  done
  return 1
}

# ...and an executable at that path is not necessarily an emulator. The stage
# cannot tell by exit status: `QEMU_AARCH64=/bin/true` satisfied `find_qemu` (it
# is executable), every `"$QEMU" "$bin"` call returned 0 without executing the
# guest, and the stage printed "executed N <target> test binaries under qemu" four
# times and went green (reproduced: all four `QEMU_<ARCH>` variables pointed at
# /bin/true, exit 0, nothing executed). So a candidate must identify itself before
# any target is built for it: the basename is `qemu-*` (both `find_qemu` and the
# `$QEMU_<ARCH>` hint name the binary that way) and `--version` mentions QEMU,
# which `/bin/true`, `/bin/false` and a wrapper that merely exits 0 do not. A
# misconfigured override is a hard failure, not a skipped stage: "no emulator
# found" is an environment gap, while "your emulator is not an emulator" is a
# broken invocation, and the one reading that must never come back is a pass.
#
# What this closes and what it does not. It closes the *misconfiguration* class --
# measured, `/bin/true` and `/bin/false` overrides are rejected before any target
# is built -- and it raises the bar for a careless stand-in, which must now answer
# `--version` with QEMU's name and then produce libtest-shaped output (the
# per-binary `test result:` grep below). It does **not** close an override that
# *impersonates* an emulator: a wrapper whose basename is `qemu-x` and which
# prints a QEMU-mentioning version and canned summaries passes this whole stage at
# exit 0 (measured). Nothing cheap here can tell that from an emulator, because
# the only evidence this stage reads is the guest's own stdout, and producing that
# stdout is exactly what the wrapper fakes. A count cross-check against the host
# build (each guest's reported total versus the tests cargo lists for the same
# target on the host) is not sound for this crate either: its test sets are
# `#[cfg(target_arch)]`-dependent (tests/locked.rs has x86_64-only and
# aarch64-only tests), so host and guest counts legitimately differ. So the
# residual is stated rather than claimed away: this check witnesses *identity of
# the misconfiguration kind*, and impersonation is left open.
qemu_identity_ok() {  # <path> <expected emulator name>
  local path="$1" name="$2" out
  case "$(basename "$path")" in
    qemu-*) ;;
    *)
      echo "FAILED: $name resolves to $path, whose basename is not qemu-* -- that is" >&2
      echo "        not an emulator. Point QEMU_<ARCH> (or \$PATH) at $name itself," >&2
      echo "        or unset the override to let the usual discovery find it." >&2
      return 1 ;;
  esac
  if ! out="$("$path" --version 2>&1)"; then
    echo "FAILED: $name ($path) does not even answer --version; not an emulator." >&2
    return 1
  fi
  case "$out" in
    *[Qq][Ee][Mm][Uu]*) ;;
    *)
      echo "FAILED: $name ($path) does not identify as QEMU in its --version output." >&2
      echo "        A binary that merely exits 0 cannot execute the guest, and this" >&2
      echo "        stage would have reported its no-op as a pass." >&2
      return 1 ;;
  esac
  return 0
}

# Captured once for both the cross-compilation type-checks (stage 4) and the qemu
# execution stage (stage 5). `--kani-only --cross-exec` skips stage 4, so capturing
# this inside stage 4 left `installed_targets` unset and silently skipped every
# qemu target. Not piped through `grep -q`: this script sets `pipefail`, and `grep -q`
# exits at the first match, which can give rustup's still-writing stdout SIGPIPE
# (141) and make an installed target look missing.
installed_targets="$(rustup target list --installed 2>/dev/null || true)"

if [ "$KANI_ONLY" -eq 0 ]; then
  step "1. reference implementation self-checks"
  if command -v "$PYTHON" >/dev/null 2>&1; then
    # Probe the attribute the tools actually use (`blake3.blake3`), not just `import
    # blake3`. The repo has a `blake3/` directory, which Python treats as a *namespace
    # package* when no real one is installed; from the repo root `import blake3` then
    # succeeds with `__file__ = None` and no attributes, so the probe used to pass and the
    # `tools/ref_impl.py` call below failed instead -- and under `set -e` that aborted the
    # script, leaving the SKIPPED branch unreachable (measured: a pip-less python).
    if "$PYTHON" -c "import blake3; blake3.blake3" 2>/dev/null; then
      "$PYTHON" tools/ref_impl.py >/dev/null
      "$PYTHON" tools/gen_test_vectors.py --check
      "$PYTHON" tools/gen_v04_vectors.py --check
      "$PYTHON" tools/gen_v05_vectors.py --check
      "$PYTHON" tools/gen_v06_vectors.py --check
    else
      echo "         the 'blake3' module (or its 'blake3' attribute) is not usable from $PYTHON: $("$PYTHON" -c 'import blake3; blake3.blake3' 2>&1 | tail -1)" >&2
      skip "reference implementation self-checks" "$PYTHON with the 'blake3' module is required (pip install blake3). The committed fixture is still replayed by cargo test below; what is skipped is its regeneration against the published vectors, which is the anchor the whole fixture rests on."
    fi
  else
    skip "reference implementation self-checks" "$PYTHON is not installed. The committed fixture is still replayed by cargo test below; what is skipped is its regeneration against the published vectors, which is the anchor the whole fixture rests on."
  fi

  # The commitment-analysis tools use only the Python stdlib, so they run even when
  # the `blake3` module above is absent. They are the executable form of the bounds
  # in SECURITY-ANALYSIS.md: Theorem 5 (CMT-1/CMT-3, including the tight
  # `q²/2^512` result under A6⁺), the A6-vs-A6⁺ and A6-vs-A7 separations, A4's
  # encoding injectivity, Lemma T's node-input injectivity, and L3.3's
  # tweak-domain check. Where Z3 is installed the structural checks run
  # width-parametrically; without it the source/arithmetic checks still run.
  # Nothing else in CI runs them, so a stale number in the prose would otherwise
  # pass every gate.
  if command -v "$PYTHON" >/dev/null 2>&1; then
    z3_args=()
    if [ "$STRICT" -eq 1 ]; then
      z3_args=(--require-z3)
    fi
    "$PYTHON" tools/commitment_bound.py --quiet --v04 --v05 --v06
    "$PYTHON" tools/commitment_lemma.py ${z3_args[@]+"${z3_args[@]}"} >/dev/null
    "$PYTHON" tools/joint_collision_separation.py --quiet
    "$PYTHON" tools/tweak_separation.py --quiet
    "$PYTHON" tools/assumption_separation.py >/dev/null
    "$PYTHON" tools/gap_separation.py >/dev/null
    "$PYTHON" tools/reachable_tweaks.py --quiet
    "$PYTHON" tools/tag_state.py --quiet
    "$PYTHON" tools/tree_injectivity.py ${z3_args[@]+"${z3_args[@]}"} --quiet
    "$PYTHON" tools/encoding_injectivity.py ${z3_args[@]+"${z3_args[@]}"} --quiet
  else
    skip "proof-artifact checks" "$PYTHON is not installed; the executable form of Theorem 5 and the assumption separations did not run."
  fi

  # The Coq kernel checks in formal/ are independent of Z3: A4's list algebra,
  # the abstract structural lemma of Theorem 5, the counter bounds for every
  # length up to the limit (the fixed-size tests cannot quantify over lengths),
  # a computable BLAKE3 model replayed against the official test vectors, and
  # the flag disjointness of Lemma T.  They run whenever coqc is on PATH; the
  # Formal workflow installs Coq, so the skip below cannot hide there.
  if command -v coqc >/dev/null 2>&1; then
    make -s -C formal clean
    make -s -C formal
  else
    skip "Coq kernel checks" "coqc is not installed; formal/{Encoding,Commitment,Counter,Blake3,Blake3Vectors,Blake3Tree}.v did not run. The Formal workflow installs Coq, so CI still checks them."
  fi

  # The EasyCrypt game proofs in formal/easycrypt/ cover the mode-level steps:
  # the exact counter-mode-from-PRF reduction, the deterministic/CMT core, the
  # per-query fresh-tag bound, the adaptive union bound and the generic
  # PRF => collision / PRF => target reductions. They need an EasyCrypt binary with a
  # configured prover (Why3 + Z3); `$EASYCRYPT` or `easycrypt` on PATH enables
  # them. formal/easycrypt/ci_check.sh builds the pinned toolchain; the Formal
  # workflow always runs it.
  EASYCRYPT_BIN="${EASYCRYPT:-easycrypt}"
  if command -v "$EASYCRYPT_BIN" >/dev/null 2>&1; then
    for f in SIV Stream Forge Union Collision Target; do
      # -no-eco: recheck the proof instead of trusting a stale .eco cache.
      "$EASYCRYPT_BIN" -no-eco -I formal/easycrypt "formal/easycrypt/$f.ec"
    done
  else
    skip "EasyCrypt game proofs" "easycrypt is not installed; formal/easycrypt/{SIV,Stream,Forge,Union,Collision,Target}.ec did not run. Set EASYCRYPT=<binary> (formal/easycrypt/ci_check.sh builds the pinned toolchain); the Formal workflow always runs them."
  fi

  step "2. formatting and lints"
  cargo fmt --all --check
  # The vendored fork and the fuzz crate are excluded from the workspace
  # (Cargo.toml), so `--all` does not reach them; CI formats them separately and
  # `--deep` must check the same set.
  cargo fmt --manifest-path blake3/Cargo.toml -- --check
  cargo fmt --manifest-path subtle/Cargo.toml -- --check
  cargo fmt --manifest-path fuzz/Cargo.toml -- --check
  # build.rs carries the manifest-parser regressions (aliases, dotted keys,
  # quoted/spaced headers, literal and multi-line strings); cargo builds it as a
  # build script without `#[cfg(test)]`, so run its unit tests directly. Probe
  # the toolchain first so a stub or missing rustc is a recorded skip, not a
  # shell abort before the stage's own skip/verdict logic (gate_selftest.sh).
  if rustc --version >/dev/null 2>&1; then
    build_rs_tests="$(mktemp "${TMPDIR:-/tmp}/xsiv_build_rs_tests.XXXXXX")"
    rustc --edition 2021 --test build.rs -o "$build_rs_tests"
    "$build_rs_tests"
    rm -f "$build_rs_tests"
  else
    skip "build.rs manifest parser tests" "rustc is not available; build.rs unit tests did not run."
  fi
  cargo clippy --locked --all-targets -- -D warnings
  # The `rng` feature adds a public module and a dependency; lint it too, or a
  # warning there would only surface once someone enabled the feature.
  cargo clippy --locked --all-targets --features rng -- -D warnings
  # CI runs `--all-features`; `--deep` must cover the same code or a `-D warnings`
  # violation in `ultra`- or `locked`-only code passes here and fails there.
  # `--all-features` itself is not used: it pulls `pure`, which routes BLAKE3 through
  # its C kernels and changes what the build.rs cfgs see -- the union below is the
  # Rust-feature set CI lints, minus that interaction.
  cargo clippy --locked --all-targets --features ultra,locked -- -D warnings
  cargo clippy --locked --all-targets --features masking -- -D warnings
  # The opt-in `v04` revision is a third feature-gated public module, and CI's
  # `--all-features` leg lints it; lint it here too so a `-D warnings` violation cannot
  # pass `--deep` and fail only in CI.
  cargo clippy --locked --all-targets --features v04 -- -D warnings
  # `v05`/`v06` are the seed-bound opt-in revisions (full entry-point sets); lint them
  # both alone and with the `ultra` witness, since CI's `--all-features` covers both.
  cargo clippy --locked --all-targets --features v05 -- -D warnings
  cargo clippy --locked --all-targets --features v05,ultra -- -D warnings
  cargo clippy --locked --all-targets --features v06 -- -D warnings
  cargo clippy --locked --all-targets --features v06,ultra -- -D warnings
  # The two `--no-default-features` feature pairs the CI test matrix also compiles
  # (`--features pure` and `--features locked` with the defaults off), so every
  # combination that matrix names is compiled here too -- a `-D warnings` violation
  # in either pair would otherwise pass a `--deep` run and fail only in CI.
  cargo clippy --locked --all-targets --no-default-features --features pure -- -D warnings
  cargo clippy --locked --all-targets --no-default-features --features locked -- -D warnings

  # The tools' contract with this script: a gate that could not run answers exit 3,
  # and this script reports that as a skipped stage. Both halves are checked here
  # (seconds), because "a skip counted as a pass" is the failure this script has
  # twice reported as a green run.
  #
  # Guard: `tools/gate_selftest.sh` asserts this script's own skip handling by *running*
  # it, so an unguarded call here recurses (it did: the nested verify.sh started another
  # gate_selftest, and neither terminated). The marker makes the nesting explicit; the
  # inner invocation has nothing to add because the outer one is the assertion.
  if [ "${XSIV_IN_GATE_SELFTEST:-}" = "1" ]; then
    # Recorded as a skipped stage, not just printed. This variable is the recursion
    # marker `tools/gate_selftest.sh` sets while it runs this script; exported by hand
    # (or inherited from an outer context that had it), it used to remove this run's
    # own gate-contract control while the run still reported "all requested checks
    # passed" -- a fully provisioned `--deep` ended green with the control gone. The
    # skip has no caller-named stage key (nothing on the command line asks for it), so
    # a narrow run lists it and a `--deep`/`--all` run fails on it.
    skip "gate contract self-test" "XSIV_IN_GATE_SELFTEST=1 is set, so this verify.sh is being run by tools/gate_selftest.sh (which asserts the contract itself) or by a caller that exported the marker"
  else
    tools/gate_selftest.sh
  fi

  # The seven `cargo test` invocations below used to be judged by exit status alone.
  # libtest exits 0 when a name filter matches nothing and when every test in a
  # target was compiled away (`#![cfg]`), printing "test result: ok. 0 passed" --
  # so emptying a test file, or deleting a target, left these stages green while
  # checking nothing. The first guard that fixed that summed the passed counts over
  # the whole invocation, and that was one target short of a check: with
  # `tests/decision.rs` emptied, the other targets still total thousands of passed
  # tests, so the emptied file was absorbed by the sum (reproduced on a scratch
  # copy: the file reduced to a comment, and the stage printed the totals and the
  # run finished "all requested checks passed"). So the guard is per test binary
  # now: every target the invocation *promises* to run is named at its call site,
  # and the run must report that target's own non-zero passed count. A target that
  # is legitimately empty in a given configuration must therefore *not* be named
  # there (`tests/timing.rs` under `--skip timing_`; the valgrind-only `#[ignore]`s
  # in `tests/ctgrind.rs`; `tests/locked.rs` and `tests/ultra.rs` when their
  # feature is off). A promise list rather than "every target cargo happens to run"
  # is what catches a *deleted* file: no binary is built, so no `Running` line and
  # no `test result:` line exist to be judged, and only an expected name can turn
  # that silence into a failure.
  #
  # A literal `ok.` is not matched: CI sets CARGO_TERM_COLOR=always and libtest
  # then wraps the word in colour codes (the `test result:` prefix and the count
  # stay unpainted); the parser strips ANSI codes for the same reason, and reads
  # the `Running ... (path)` header cargo prints before each test binary, so each
  # count is attributed to its own target. `tee` rather than capturing in a
  # variable, so the test output keeps streaming.
  TEST_LOG="$(mktemp)"
  test_target_counts() {  # reads $TEST_LOG; prints "<target> <passed>" per binary
    sed 's/\x1b\[[0-9;]*m//g' "$TEST_LOG" | awk '
      /^[[:space:]]*Running / {
        t = $0
        sub(/^[[:space:]]*Running /, "", t)
        sub(/[[:space:]]*\(.*$/, "", t)
        # Cargo prints `tests/foo.rs` on Unix and `tests\foo.rs` on Windows. Treat both
        # separators as `/` before stripping: otherwise a Windows run leaves
        # `tests\foo.rs` in the table, every required target reads as missing while the
        # log shows each binary ran (measured on this tree).
        gsub(/\\/, "/", t)
        if (t ~ /^tests\//)         { sub(/^tests\//, "", t); sub(/\.rs$/, "", t) }
        else if (t ~ /^unittests /) { t = "lib" }
        target = t
        next
      }
      /^[[:space:]]*Doc-tests / { target = "doc"; next }
      /test result:/ {
        n = 0
        for (i = 1; i < NF; i++) if ($(i + 1) ~ /^passed/) { n = $i + 0; break }
        # `?` for a summary with no preceding `Running` header, so the count stays
        # in field 2 for the unattributed-total fallback in cargo_test.
        print (target == "" ? "?" : target), n
      }'
  }
  cargo_test() {  # <description> <required targets, space-separated> <cargo args...>
    local what="$1" required="$2"; shift 2
    # The gate selftest's cargo is a stub that does not implement lock resolution.
    local lock=()
    [ "${XSIV_IN_GATE_SELFTEST:-0}" = "1" ] || lock=(--locked)
    if ! cargo "${lock[@]}" "$@" 2>&1 | tee "$TEST_LOG"; then
      echo "FAIL: cargo test for $what exited non-zero" >&2
      exit 1
    fi
    local counts target passed total headers missing="" empty=""
    counts="$(test_target_counts)"
    # Counts can only be attributed per target when cargo names the binaries, and a
    # real `cargo test` prints one `Running ...` header per test binary. A cargo
    # test double that prints a bare summary -- what tools/gate_selftest.sh drives
    # this script with, deliberately, to test the stages after this one without
    # running the suite -- gives no attribution, so there the summed guard (at
    # least one passed test in the invocation) is the best available. It cannot
    # absorb the defect the per-target check exists for: deleting or emptying one
    # test file leaves every other target's header in place, so a real run never
    # takes this branch. `grep -c`, not `grep -q` (which exits at the first match
    # and SIGPIPEs `sed` -- under `set -o pipefail` that failure would flip this
    # branch the wrong way on exactly the large logs it is meant to check; the
    # same trap the fuzz witness guard documents).
    headers="$(sed 's/\x1b\[[0-9;]*m//g' "$TEST_LOG" | grep -c '^[[:space:]]*Running ' || true)"
    if [ "${headers:-0}" -eq 0 ]; then
      total="$(printf '%s\n' "$counts" | awk '{ s += $2 } END { print s + 0 }')"
      if [ "${total:-0}" -lt 1 ]; then
        echo "FAIL: the cargo test run for $what reported no passed test, so every" >&2
        echo "      target was empty, filtered out or compiled away and this stage" >&2
        echo "      checked nothing (libtest exits 0 on '0 passed')." >&2
        exit 1
      fi
      return 0
    fi
    for target in $required; do
      passed="$(printf '%s\n' "$counts" | awk -v t="$target" '$1 == t { print $2 }' | tail -1)"
      if [ -z "$passed" ]; then
        missing="$missing $target"
      elif [ "$passed" -lt 1 ]; then
        empty="$empty $target"
      fi
    done
    if [ -n "$missing" ] || [ -n "$empty" ]; then
      echo "FAIL: the cargo test run for $what did not report every test target it promises:" >&2
      if [ -n "$missing" ]; then
        echo "      no \"test result\" line at all for:$missing -- the test file was" >&2
        echo "      deleted or renamed, or the target list changed." >&2
      fi
      if [ -n "$empty" ]; then
        echo "      zero tests passed for:$empty -- libtest exits 0 on '0 passed', so an" >&2
        echo "      emptied test file would otherwise be absorbed by the other targets." >&2
      fi
      exit 1
    fi
  }

  # The per-invocation promise lists, next to the invocations they belong to. `lib`
  # is cargo's `Running unittests src/lib.rs`; the rest are `tests/<name>.rs`. Not
  # listed: `timing` (filtered out here with `--skip timing_`, and required by its
  # own stage 3c instead), `ctgrind` (all of its tests are `#[ignore]`d outside the
  # static valgrind build, so a plain run reports `0 passed; 5 ignored` on a
  # healthy tree -- an emptied file would look identical, which is why the ctgrind
  # stage's own tool, not this list, is what covers it), and `locked`/`ultra`/`v04`/`v05`/`v06`
  # (whole files `#![cfg(feature = ...)]`-gated off when the feature is not on,
  # which is why each is promised only by the invocation that turns its feature on).
  suite_targets="lib blake3_fork_equivalence construction_inventory counter_range \
decision decision_scope differential_reference encrypt_fault mac_commitment \
plaintext_drop plaintext_wipe security threads variable_latency"
  step "3. test suite"
  # The timing screen is its own target (step 3c) and runs exactly once, there.
  # `cargo test --release` runs every target -- including tests/timing.rs -- and so do
  # the `rng` and `locked` runs, so its microsecond-scale measurements used to run
  # four times, three of them in parallel with the rest of the suite (an interference
  # source the screen's own header discusses). `--skip timing_` keeps it in 3c; no
  # other test name contains `timing_`.
  cargo_test "the default-feature suite" "$suite_targets" test --release -- --skip timing_
  # `rng` gates the `random` module and its tests.
  cargo_test "the rng suite" "$suite_targets" test --release --features rng -- --skip timing_
  # `locked` gates the mlock'd-key type and its in-crate integrity test. The audit
  # found no host-side entry for it (the cross-target job only runs `cargo check`
  # and qemu), so a machine where mlock is refused would never have said so here.
  # The test itself reports a skip to stderr when the platform refuses to lock.
  cargo_test "the locked suite" "$suite_targets locked" test --release --features locked -- --skip timing_

  # `ultra` is the configuration the second decision gate, the witness and the residue
  # wipe are compiled in — and until this stage existed it was the one configuration
  # this script never *ran*: the ctgrind stage ran its tool under `--features ultra`,
  # the cross-target stages type-checked it and the fuzz stage built it, but the test
  # targets themselves ran only in CI's matrix — including `tests/ultra.rs`'s eight,
  # which is also why an emptied `tests/ultra.rs` could not be noticed here. Measured:
  # 3 s on top of a tree the fuzz stage has already built for the same feature set.
  cargo_test "the ultra suite" "$suite_targets ultra" test --release --features ultra -- --skip timing_

  # `masking` implies `ultra` and compiles `tests/masking.rs`, which is
  # `#![cfg(feature = "masking")]` and therefore absent from every leg above.
  cargo_test "the masking suite" "$suite_targets ultra masking" test --release --features ultra,masking -- --skip timing_

  # `v04` is the opt-in direct-material revision. Its whole-file gate is
  # `#![cfg(feature = "v04")]`, so this invocation is the only one that promises it;
  # `v0.3`'s bytes are untouched by the feature, which is why every other suite above
  # runs unchanged alongside it.
  cargo_test "the v04 suite" "$suite_targets v04" test --release --features v04 -- --skip timing_

  # `v05` is the complete opt-in revision, with the full entry-point set and the
  # seed-bound tag. Its whole-file gate is `#![cfg(feature = "v05")]`, so this is the
  # only invocation that promises it; the `v05,ultra` run exercises the witness.
  cargo_test "the v05 suite" "$suite_targets v05" test --release --features v05 -- --skip timing_
  cargo_test "the v05 ultra suite" "$suite_targets v05" test --release --features v05,ultra -- --skip timing_

  # `v06` is the one-block seed-bound revision: the RFC candidate. Its gate is
  # `#![cfg(feature = "v06")]`; the `v06,ultra` run exercises the witness.
  cargo_test "the v06 suite" "$suite_targets v06" test --release --features v06 -- --skip timing_
  cargo_test "the v06 ultra suite" "$suite_targets v06" test --release --features v06,ultra -- --skip timing_

  # The security tests are in `tests/security.rs` and run with the rest above,
  # but they are called out because one of them is a fuzz loop -- if it starts
  # failing, this line says which area to look at.
  step "3b. security tests (property, fuzz)"
  cargo_test "the security tests" "security" test --release --test security

  # The timing screen is its own target, gated `#![cfg(not(debug_assertions))]`,
  # so a release build is what runs it.
  step "3c. timing screen (release builds only)"
  cargo_test "the timing screen" "timing" test --release --test timing

  # `--no-default-features` is how a `no_std` user consumes this crate.
  step "3d. no-default-features build"
  cargo check --locked --no-default-features --all-targets

  step "4. cross-compilation"
  # Type-check against the gnu target (no linker needed), then build the musl
  # target, which is what step 5 executes.  `.cargo/config.toml` selects
  # rust-lld so no cross C toolchain is required.
  # `ultra` is in the feature list alongside `pure` so the witness is type-checked for
  # these targets too; stage 5 below *executes* it on all four of its own targets.
  # (`pure` is what makes BLAKE3's C kernels unnecessary here; see stage 5.)
  if grep -qx 'aarch64-unknown-linux-gnu' <<< "$installed_targets"; then
    cargo check --locked --target aarch64-unknown-linux-gnu --all-targets --features ultra,pure
  else
    skip "aarch64-unknown-linux-gnu type-check" "target not installed"
    echo "         (rustup target add aarch64-unknown-linux-gnu)"
  fi
  if grep -qx 'aarch64-unknown-linux-musl' <<< "$installed_targets"; then
    cargo check --locked --target aarch64-unknown-linux-musl --all-targets --features ultra,pure
  else
    skip "aarch64-unknown-linux-musl type-check" "target not installed"
    echo "         (rustup target add aarch64-unknown-linux-musl)"
  fi
  # riscv64 has no SIMD backend compiled at all, so this type-checks the
  # scalar-only configuration.  Stage 5 (`--cross-exec`) also links and executes
  # it; this entry stays because it is cheap and runs without qemu.
  if grep -qx 'riscv64gc-unknown-linux-musl' <<< "$installed_targets"; then
    cargo check --locked --target riscv64gc-unknown-linux-musl --all-targets --features ultra,pure
  else
    skip "riscv64gc-unknown-linux-musl type-check" "target not installed"
    echo "         (rustup target add riscv64gc-unknown-linux-musl)"
  fi
  # The bare-metal `no_std` target the README names. The `--no-default-features` form is
  # stage 3d's host check (`cargo check --no-default-features --all-targets`); this is the
  # *default-features* form -- the `hardened` decision compiled for a target that has no
  # std at all -- and it is a `build`, not a `check`, so the target's rlib is actually
  # linked. `ultra`/`rng` cannot build here (`getrandom` has no bare-metal backend) and
  # `locked` needs `prctl`, so the default set and `pure` are the configurations to
  # compile. `Cargo.toml`'s note beside the `blake3` dependency points here and at
  # ci.yml's `no-std` job; check.sh provisions this target so a `--deep`/`--all` run
  # does not fail on the skip below.
  if grep -qx 'thumbv7em-none-eabihf' <<< "$installed_targets"; then
    cargo build --locked --target thumbv7em-none-eabihf
    cargo build --locked --target thumbv7em-none-eabihf --features pure
    # `v04` allocates but does not need std, so it is a bare-metal build too.
    cargo build --locked --target thumbv7em-none-eabihf --features v04
    # `v05`/`v06` have the full entry-point set and still allocate only.
    cargo build --locked --target thumbv7em-none-eabihf --features v05
    cargo build --locked --target thumbv7em-none-eabihf --features v06
  else
    skip "thumbv7em-none-eabihf build" "target not installed"
    echo "         (rustup target add thumbv7em-none-eabihf)"
  fi
fi

if [ "$RUN_CROSS_EXEC" -eq 1 ]; then
  STAGE_KEY=cross-exec
  step "5. cross-architecture execution under qemu (aarch64 NEON, i686 32-bit, powerpc64 big-endian, riscv64 scalar)"
  # The configurations that cannot be exercised natively here:
  #
  #   * aarch64 -- the only way the NEON kernel is ever *executed*.  On x86 it is
  #     compiled out entirely, so a type-check says nothing about whether it
  #     computes the right keystream; the crate's own docs flag the NEON scalar
  #     transpose as unverifiable without aarch64 hardware.
  #   * i686 -- the only way the 32-bit code paths run.  `usize` is 32 bits
  #     there, so `check_lengths`, the length fields fed to the tag and every
  #     loop bound take a different route through the same source.
  #   * powerpc64 -- the only way any of this runs on a **big-endian** machine,
  #     where the 32 `from_le_bytes`/`to_le_bytes` call sites in lib.rs have to do
  #     real work instead of being identity functions, and where a four-byte load
  #     is not the `u32` the code assumes.
  #   * riscv64 -- the scalar-only configuration, on a 64-bit RISC-V target.  The
  #     scalar path also runs natively (it is the reference every other backend's
  #     tests compare against), so this adds less than the three above; it is here
  #     because the target links and runs with the recipe below, and a target
  #     that *can* be executed should not be documented as unexecutable.
  #
  # The Miri stage also cross-interprets s390x (64-bit big-endian) and so covers the
  # same byte-order question by *interpretation*, without an emulator; this executes
  # compiled big-endian machine code. Both are run, so neither claim rests on prose.
  #
  # qemu-user closes these gaps for everything except throughput.
  # `--aarch64-exec` is accepted as an alias of `--cross-exec`.
  pair_list="aarch64-unknown-linux-musl:qemu-aarch64 i686-unknown-linux-musl:qemu-i386 powerpc64-unknown-linux-musl:qemu-ppc64 riscv64gc-unknown-linux-musl:qemu-riscv64"
  total=0
  cross_log="$(mktemp)"   # removed by the global EXIT trap at the top
  for pair in $pair_list; do
    target="${pair%%:*}"
    emulator="${pair##*:}"
    if ! QEMU="$(find_qemu "$emulator")"; then
      skip "$target execution" "no $emulator found"
      # Same derivation `find_qemu` uses (`qemu-aarch64` -> `$QEMU_AARCH64`); the
      # hint used to upper-case the whole name and print `$QEMU_QEMU-AARCH64`, a
      # variable nothing reads.
      hint_var="QEMU_$(printf '%s' "${emulator#qemu-}" | tr 'a-z-' 'A-Z_')"
      echo "         Expected \$$hint_var, \$HOME/.local/bin/$emulator, or"
      echo "         $emulator on \$PATH.  On Debian/Ubuntu this needs no root:"
      echo "           apt-get download qemu-user && dpkg-deb -x qemu-user_*.deb ~/.local"
      continue
    fi
    echo
    echo "--- $target ---"
    echo "using emulator: $QEMU"
    # Whatever `find_qemu` returned must be an emulator, not merely executable.
    qemu_identity_ok "$QEMU" "$emulator" || exit 1

    # `--features pure`: BLAKE3 needs a *target* C toolchain for its C kernels on
    # x86_64/aarch64, and this stage exists to execute *this crate's* SIMD code,
    # not BLAKE3's; the wire format is identical either way. `ultra` is added to the
    # build below, where the reason is written out.
    if ! grep -qx "$target" <<< "$installed_targets"; then
      skip "$target execution" "the target is not installed (rustup target add $target)"
      echo "           rustup target add $target"
      continue
    fi

    # The two self-contained-musl targets need no cross toolchain: ppc64 and
    # riscv64 are tier-2, so `rustup target add` brings prebuilt std, and
    # rust-std ships the self-contained crt objects *and* musl's libc, so rust-lld
    # can link them.  The details differ per target, each found by making it work:
    #
    #   * `libgcc_s.a` -- rustc asks for the unwinder under that name, and rust-std
    #     ships the very same library as `libunwind.a`, so this stage makes an
    #     alias instead of demanding a toolchain;
    #   * `-C relocation-model=static` -- the shipped `libc.a` is non-PIC, so a PIE
    #     link dies (ppc64: "R_PPC64_ADDR64 ... recompile with -fPIC") or, on
    #     riscv64, starts under qemu and then segfaults;
    #   * `-L native=` -- a search path for that alias, and on riscv64 also the
    #     `self-contained` directory itself, which is what resolves `-lc`;
    #   * `-C link-self-contained=yes` on riscv64 -- without it the link still
    #     succeeds but produces an entry point of 0 (a segfault before the first
    #     syscall); and `-C link-arg=--undefined=getrandom`, because that symbol is
    #     declared weak and would otherwise be left unresolved, which on riscv64
    #     turns the getrandom call into a branch to itself (the "hang" this stage's
    #     notes used to report).  `.cargo/config.toml` carries the full account.
    #
    # The flags are target-scoped so host crates (proc macros, build scripts) keep
    # the ordinary host linker.
    unset CARGO_TARGET_POWERPC64_UNKNOWN_LINUX_MUSL_LINKER CARGO_TARGET_POWERPC64_UNKNOWN_LINUX_MUSL_RUSTFLAGS
    unset CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS
    case "$target" in
      powerpc64-unknown-linux-musl)
        sysroot="$(rustc --print sysroot)"
        host="$(rustc -vV | sed -n 's/^host: //p')"
        alias_dir="$HOME/.local/share/xsiv-cross"
        mkdir -p "$alias_dir"
        ln -sf "$sysroot/lib/rustlib/$target/lib/self-contained/libunwind.a" "$alias_dir/libgcc_s.a"
        export CARGO_TARGET_POWERPC64_UNKNOWN_LINUX_MUSL_LINKER="$sysroot/lib/rustlib/$host/bin/rust-lld"
        export CARGO_TARGET_POWERPC64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes -C relocation-model=static -L native=$alias_dir"
        ;;
      riscv64gc-unknown-linux-musl)
        sysroot="$(rustc --print sysroot)"
        alias_dir="$HOME/.local/share/xsiv-cross"
        mkdir -p "$alias_dir"
        ln -sf "$sysroot/lib/rustlib/$target/lib/self-contained/libunwind.a" "$alias_dir/libgcc_s.a"
        export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes -C relocation-model=static -C link-arg=--undefined=getrandom -L native=$alias_dir -L native=$sysroot/lib/rustlib/$target/lib/self-contained"
        ;;
    esac

    # Run the built test executables directly rather than through `cargo test --target`,
    # so the emulator is used explicitly and the runner config cannot silently fall back
    # to executing the target code natively.
    #
    # `--features pure` on the build: BLAKE3 needs a *target* C toolchain for its C kernels
    # on x86_64/aarch64, and this stage exists to execute *this crate's* SIMD code, not
    # BLAKE3's; the wire format is identical either way.
    #
    # Every binary this build produced, parsed from cargo's own report, rather than a
    # hand-listed few or a glob over `$deps`. The hand list left `counter_range` (whose
    # 32-bit assertions exist for this run), `locked` (whose syscall numbers are
    # per-architecture), `decision`, `decision_scope`, `ultra` and `variable_latency` built
    # but never executed; the glob additionally picks up artifacts from *earlier* feature
    # configurations, and running those executes stale code -- measured locally, three such
    # binaries failed with counts from an older revision of their tests, which reads as a
    # broken cross target. Two are excluded because the emulator cannot provide what they
    # need: `timing*` a real clock (and `security`'s timing screen with it), `ctgrind*`
    # valgrind on x86_64.
    # `--features ultra,pure,masking,v04,v05,v06`: `pure` because BLAKE3 needs a *target* C toolchain
    # for its C kernels on x86_64/aarch64, and this stage exists to execute *this crate's*
    # SIMD code, not BLAKE3's; the wire format is identical either way. `ultra` because it
    # is the configuration with the most code in it, and its second implementation is
    # hand-written **byte-order-sensitive** code -- `from_le_bytes`/`to_le_bytes` on every
    # word of a ChaCha20 block and a BLAKE3 state -- which is exactly what a big-endian
    # target is here to exercise, and whose 64-bit length and chunk-counter arithmetic is
    # what the 32-bit target exercises.
    # `v04,v05,v06,masking` are required mechanically: `tests/v04.rs`, `tests/v05.rs`,
    # `tests/v06.rs` and `tests/masking.rs` are gated with
    # `#![cfg(feature = "...")]`, so without the features cargo still builds and lists
    # binaries that contain no tests, and the zero-test check below fails the target.
    # With the features on, those binaries test the opt-in revisions and the masked
    # engine on the foreign architectures too.
    # `CARGO_TERM_COLOR=never` because this output is *parsed* and the workflows set
    # `CARGO_TERM_COLOR=always`, which colours cargo's `Executable` lines even through a
    # pipe; `2>&1` because those lines go to **stderr** -- `ci.yml`'s equivalent step had
    # neither and reported "cargo reported no executables" on every cross target for two
    # commits, while this copy worked because the variable is unset locally and the redirect
    # was already here.
    # `if ! ...`, not a bare assignment: under `set -euo pipefail` a cargo failure aborts
    # the script *inside* the command substitution, so the diagnostic below was dead code
    # and the caller saw cargo's 101 -- measured: `exes="$( (echo error >&2; exit 101) |
    # sed ... )"` exits 101 with no message. Same fix as the tool preflights.
    if ! exes="$(CARGO_TERM_COLOR=never cargo test --locked --target "$target" --release --no-run \
            --features ultra,pure,masking,v04,v05,v06 2>&1 \
            | sed -n 's/^ *Executable .*(\(.*\))$/\1/p')"; then
      echo "FAILED: cargo could not build the $target test binaries (exit $?), so there is" >&2
      echo "        nothing to execute under qemu for that target." >&2
      exit 1
    fi
    [ -n "$exes" ] || { echo "cargo reported no $target executables" >&2; exit 1; }
    # The same two sanity greps CI's cross-exec step carries: a non-empty parse can
    # still be a *partial* one, and a partial list would execute and count a subset of
    # the built suite as if it were all of it.
    case "$exes" in
      *xchacha20_blake3_siv-*) ;;
      *) echo "the Executable parse for $target found no library test binary -- the cargo output format may have changed" >&2; exit 1 ;;
    esac
    case "$exes" in
      *differential_reference-*) ;;
      *) echo "the Executable parse for $target found no differential binary -- the cargo output format may have changed" >&2; exit 1 ;;
    esac
    ran=0
    for bin in $exes; do
      case "$(basename "$bin")" in timing-*|ctgrind-*) continue ;; esac
      extra=()
      case "$(basename "$bin")" in security-*) extra=(--skip timing) ;; esac
      echo "--- $(basename "$bin") ---"
      # The run must show the *program's own* output, not just an exit status: the
      # claim this stage makes is that the target code was executed, and a wrapper
      # that exits 0 without executing anything (the /bin/true override above)
      # makes every status look like success. libtest always prints
      # `test result:` for a test binary, even one whose tests are all filtered or
      # ignored, so its absence means the guest never ran -- but a canned summary
      # has that shape too, so this raises the bar to libtest-shaped output without
      # closing the impersonation case; see the note at qemu_identity_ok.
      # `tee` keeps the output streaming; `pipefail` (top of file) makes a non-zero
      # emulator or guest exit fail the `if`.
      #
      # `XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1`, scoped to this emulated invocation: measured
      # on this host, `qemu-aarch64` does not synthesize the guest's `VmFlags` in
      # `/proc/self/smaps` (a successful `mlock`/`madvise` leaves it at `rd wr mr mw`), so
      # `locked`'s `unlocking_restores_core_dump_inclusion` cannot observe `MADV_DODUMP`
      # here -- the *observation channel* is missing, not the behaviour, and the call itself
      # stays pinned against the shipped source by
      # `the_dump_advice_is_issued_on_the_right_range`. That test now fails by default when
      # the channel is missing (a returned test prints `ok`, which is indistinguishable from
      # having observed the effect); with this consent it prints a loud
      # `SKIPPED [unlocking_restores_core_dump_inclusion]: ...` line naming itself and the
      # variable. Deliberately *not* exported for the native stages: there a real
      # `/proc/self/smaps` must keep observing the effect rather than skipping it.
      : > "$cross_log"
      if ! XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1 "$QEMU" "$bin" --test-threads=1 ${extra[@]+"${extra[@]}"} 2>&1 | tee "$cross_log"; then
        echo "FAILED: $(basename "$bin") exited non-zero under $QEMU" >&2
        exit 1
      fi
      if ! grep -q 'test result:' "$cross_log"; then
        echo "FAILED: $(basename "$bin") produced no libtest summary under $QEMU, so the" >&2
        echo "        test binary was not executed: an exit status of 0 from the emulator" >&2
        echo "        is not evidence that anything ran, and this stage exists to execute" >&2
        echo "        the target's code." >&2
        exit 1
      fi
      # A summary line is necessary and not sufficient: libtest prints
      # `test result: ok. 0 passed; 0 failed; 0 ignored; … 0 filtered out` for a binary whose
      # tests were all compiled away, which is a guest that ran *nothing* while this stage
      # reports it as executed. `ignored` counts -- the deliberate-race and valgrind-only
      # tests are legitimately ignored -- so the rule is passed + ignored >= 1.
      if ! awk '/^test result:/ { p = $4 + 0; i = $8 + 0; saw = 1; if (p + i < 1) bad = 1 } END { exit (saw && !bad) ? 0 : 1 }' "$cross_log"; then
        echo "FAILED: $(basename "$bin") ran no test under $QEMU: every summary line says" >&2
        echo "        0 passed and 0 ignored, so the binary was built and executed nothing" >&2
        echo "        (a target whose tests are all cfg'd out looks exactly like this)." >&2
        exit 1
      fi
      ran=$((ran + 1))
    done
    [ "$ran" -gt 0 ] || { echo "no $target test binaries were executed under qemu (the built set was empty, or every binary was excluded)" >&2; exit 1; }
    echo "executed $ran $target test binaries under qemu"
    total=$((total + ran))
  done
  [ "$total" -gt 0 ] || { echo "no cross-architecture emulator available" >&2; exit 1; }
fi

if [ "$RUN_MIRI" -eq 1 ]; then
  STAGE_KEY=miri
  step "6b. Miri (UB detection on the unsafe paths, both accelerated targets)"
  # Miri cannot run `__cpuid_count` (inline asm), so `detect_avx2` falls back to
  # the *compiled* feature set: a default build takes the SSE2 and scalar paths,
  # and `-C target-feature=+avx2` makes Miri execute the AVX2 kernel too (it
  # refuses a `#[target_feature]` call whose feature is not enabled, which is why
  # this is a separate run rather than always on). The aarch64 run interprets the
  # NEON kernel. Slow: minutes, not seconds. Requires `rustup component add miri`.
  if cargo +nightly miri --version >/dev/null 2>&1; then
    MIRI_TESTS=(
      test_zeroize_covers_unaligned_prefix
      test_x86_simd_kernels_match_scalar
      test_simd_xor_matches_scalar_and_raw
      test_empty_inputs
      test_detached_matches_attached
    )
    # A filter that matches nothing makes libtest print "test result: ok. 0 passed;
    # ... N filtered out" and *exit 0* -- and Miri then interprets nothing. Renaming
    # or `#[cfg]`-ing-out one of the names below would turn this whole UB stage into a
    # pass that checked no code; the count in the summary line is the only thing that
    # says the filter matched, so every run below goes through this wrapper and must
    # report at least the number of tests its filter list names. The same guard
    # `tools/ctgrind.sh`, `tools/tsan.sh` and `tools/fi_check.sh` each carry; this
    # stage was the one without it.
    #
    # `tee` instead of capturing the output in a variable: Miri is slow and verbose,
    # so the output is streamed and only the summary is read back from the log.
    # `set -o pipefail` (top of file) makes a non-zero `cargo miri` exit fail the
    # pipeline, which the `if !` below sees -- without pipefail, `tee` exiting 0
    # would hide it. The summary is matched as a substring rather than with `^`
    # because CI sets `CARGO_TERM_COLOR=always` and libtest then wraps the `ok` in
    # colour codes ("test result: <green>ok<reset>. 5 passed"); the prefix and the
    # count are unpainted either way.
    miri_log="$(mktemp)"   # removed by the global EXIT trap at the top
    miri_run() {  # <expected tests> <description> <command...>
      local want="$1" what="$2"; shift 2
      if ! "$@" 2>&1 | tee "$miri_log"; then
        echo "FAIL: the Miri run for $what exited non-zero" >&2
        exit 1
      fi
      local count
      count="$(grep -E 'test result:' "$miri_log" | tail -1 \
        | sed -n 's/.* \([0-9][0-9]*\) passed.*/\1/p' || true)"
      if [ -z "$count" ] || [ "$count" -lt "$want" ]; then
        echo "FAIL: the Miri run for $what reported ${count:-no} passed test(s)," >&2
        echo "      expected at least $want: a renamed or moved test makes the" >&2
        echo "      filter match nothing and this run check no code (libtest exits 0)." >&2
        exit 1
      fi
    }
    # `-Zmiri-strict-provenance` is what actually exercises the raw-pointer
    # arithmetic in the zeroization helpers and the tag-buffer wipe; the Tree
    # Borrows pass is a second opinion, because the two aliasing models do not
    # accept the same programs.
    # One test per filter, so the expected count is the number of filters.
    # `--locked`, like every stage's `cargo test` (see `cargo_test`'s `lock=()` dance) and
    # like `deep.yml`'s own miri steps: without it a stale `Cargo.lock` is silently
    # re-resolved, so the run verifies a graph the repository does not commit -- measured by
    # corrupting a copy's lock, where the unlocked form rewrote it and exited 0 while the
    # locked form refused with rc 101.
    miri_run "${#MIRI_TESTS[@]}" "the five unsafe-path tests (stacked borrows)" \
      env MIRIFLAGS="-Zmiri-disable-isolation -Zmiri-strict-provenance" \
      cargo +nightly miri test --locked --release --features pure --lib -- "${MIRI_TESTS[@]}"
    miri_run "${#MIRI_TESTS[@]}" "the five unsafe-path tests (tree borrows)" \
      env MIRIFLAGS="-Zmiri-disable-isolation -Zmiri-strict-provenance -Zmiri-tree-borrows" \
      cargo +nightly miri test --locked --release --features pure --lib -- "${MIRI_TESTS[@]}"

    echo
    echo "--- Miri, AVX2 kernel (x86_64) ---"
    miri_run 3 "the three AVX2-kernel tests" \
      env MIRIFLAGS="-Zmiri-disable-isolation -Zmiri-strict-provenance" \
      RUSTFLAGS="-C target-feature=+avx2" \
      cargo +nightly miri test --locked --release --features pure --lib -- \
        test_x86_simd_kernels_match_scalar \
        test_simd_xor_matches_scalar_and_raw \
        test_simd_matches_scalar_all_lengths

    echo
    echo "--- Miri, NEON kernel (aarch64, cross-interpreted) ---"
    cargo +nightly miri setup --target aarch64-unknown-linux-gnu >/dev/null
    miri_run 3 "the three aarch64-kernel tests" \
      env MIRIFLAGS="-Zmiri-disable-isolation -Zmiri-strict-provenance" \
      cargo +nightly miri test --locked --release --features pure --target aarch64-unknown-linux-gnu --lib -- \
        test_aarch64_neon_kernel_matches_scalar \
        test_simd_xor_matches_scalar_and_raw \
        test_zeroize_covers_unaligned_prefix

    # Big-endian, by interpretation: no emulator and no cross toolchain needed. This is
    # the run the README and tests/README describe; it used to be claimed but never
    # executed by any committed entry point, which is why it is here now. The boundary
    # corpus is the byte-order-sensitive one: it folds every ciphertext and tag byte of
    # a corpus crossing every internal boundary into a pinned digest, so a big-endian
    # bug in the lengths, the wire format or the SIMD byte order changes it.
    echo
    echo "--- Miri, big-endian (s390x, cross-interpreted) ---"
    cargo +nightly miri setup --target s390x-unknown-linux-gnu >/dev/null
    miri_run 1 "the big-endian boundary-corpus test" \
      env MIRIFLAGS="-Zmiri-disable-isolation -Zmiri-strict-provenance" \
      cargo +nightly miri test --locked --release --features pure --target s390x-unknown-linux-gnu --lib -- \
        test_all_accelerated_paths_agree_on_a_boundary_corpus
  else
    skip "Miri" "the miri component is not installed (rustup +nightly component add miri)"
    echo "         (rustup component add miri --toolchain nightly)"
  fi
fi

if [ "$RUN_CTGRIND" -eq 1 ]; then
  STAGE_KEY=ctgrind
  step "7. ctgrind (constant-time, via valgrind memcheck)"
  # Marks secrets as undefined and lets memcheck report any branch or index that
  # depends on them. Two controls come with it: a deliberate leak in the test
  # binary that valgrind must flag, and a secret-dependent branch planted inside
  # `decrypt`/`decrypt_in_place_detached` in a throwaway copy that must make the
  # check fail -- so neither a poisoning that never took effect nor a suppression
  # wider than the decision can turn into a clean result.
  if [ -x tools/ctgrind.sh ]; then
    # Exit 3 means the tool could not run at all (no valgrind). Until this was
    # handled, `tools/ctgrind.sh` answered "SKIPPED: valgrind not found" with exit 0
    # and this stage was counted as *run and passed* -- the same defect as the skip
    # handling above, one level down, and the reason every tool here now answers 3.
    #
    # `hardened` is the default, so the opt-out configuration is a different code
    # path (the second gate compiled out) and `ultra` adds a second implementation
    # on the key path. CI's ctgrind job runs all three; a `--deep`/`--all` run claims
    # to leave nothing out, so it runs all three too. A narrow `--ctgrind` stays on
    # the default configuration rather than tripling its cost.
    ctgrind_configs=(default)
    if [ "$STRICT" -eq 1 ]; then
      ctgrind_configs=(default opt-out ultra)
    fi
    for cfg in "${ctgrind_configs[@]}"; do
      case "$cfg" in
        default) ctgrind_args=() ;;
        opt-out) ctgrind_args=(--no-default-features) ;;
        ultra)   ctgrind_args=(--features ultra) ;;
      esac
      echo "--- ctgrind configuration: $cfg ---"
      set +e
      tools/ctgrind.sh ${ctgrind_args[@]+"${ctgrind_args[@]}"}
      ctgrind_rc=$?
      set -e
      if [ "$ctgrind_rc" -eq 3 ]; then
        skip "ctgrind" "tools/ctgrind.sh could not run in the $cfg configuration (it needs valgrind; its output above says why)"
        break
      elif [ "$ctgrind_rc" -ne 0 ]; then
        exit "$ctgrind_rc"
      fi
    done
  else
    skip "ctgrind" "tools/ctgrind.sh missing"
  fi
fi

if [ "$RUN_DENY" -eq 1 ]; then
  STAGE_KEY=deny
  step "8. cargo-deny and cargo-audit (advisories, licences, bans, sources)"
  if cargo deny --version >/dev/null 2>&1; then
    # All four crates in the tree: the root workspace excludes `fuzz/` and the vendored
    # `blake3/`/`subtle/`, so `cargo deny check` at the root saw only the root graph's licences, bans
    # and sources. The excluded graphs are checked by running the tool inside their
    # directories (cargo-deny has no `--manifest-path`; it finds the root `deny.toml` by
    # walking up). A git or non-allow-listed-licence dependency added to either would
    # otherwise reach the release-gated supply-chain job unseen (measured).
    #
    # `cargo deny check` fetches the advisory database from GitHub, which is not reachable
    # from every host this certifies on (measured: a local `--deep` ran stages 1-7 green and
    # died here on a 135 s connect timeout while the same check succeeded offline). `--offline`
    # uses the on-disk database the tool already downloaded, so it is the *fallback* rather
    # than the rare case -- mirroring `audit_with_fallback` below. A cold cache is still a
    # failure, not a silent pass: `--offline` cannot invent database content.
    #
    # `--locked` on both attempts, matching `ci.yml:1027-1029` and `deep.yml:424-426`. Without
    # it the check resolves the graph itself and *rewrites* `Cargo.lock` when the committed one
    # disagrees with the manifest, then reports a licence/ban/advisory verdict for a graph the
    # repository does not contain -- and destroys the evidence CI's `--locked` would have
    # flagged. Measured on a copy of this tree with `cfg-if` pinned to an old version: without
    # `--locked`, exit 0, "advisories ok, bans ok, licenses ok, sources ok", lock rewritten;
    # with it, exit 1 and `cannot update the lock file ... because --locked was passed`, lock
    # unchanged.
    deny_check() {  # <dir>
      local dir="$1" online offline
      # Both the online attempt and the offline retry are captured rather than streamed:
      # the note that says which database produced the verdict has to be printed *after*
      # that verdict exists. This function used to print "offline: re-checked $dir against
      # the cached advisory database" before running the offline check, and a run whose
      # offline retry then died on the advisory-database lock printed that sentence, one
      # `failed to acquire advisory database lock` line, and exit 1 -- a claim of a
      # verdict next to the proof that none was produced (measured by holding
      # `$CARGO_HOME/advisory-dbs/db.lock` for 75 s and running `--deep`).
      if online="$( cd "$dir" && cargo deny --locked check 2>&1 )"; then
        printf '%s\n' "$online"
        return 0
      fi
      printf '%s\n' "$online"
      # The lock is held by another cargo-deny (or by a stale process) for a bounded
      # time, and the tool says so in its own words; retrying costs a second and turns
      # a transient local collision back into a verdict.
      local attempt
      for attempt in 1 2; do
        if offline="$( cd "$dir" && cargo deny --locked --offline check 2>&1 )"; then
          printf '%s\n' "$offline"
          # Same caveat as `audit_with_fallback` below: a cached advisory database can be
          # stale, so say which one produced this clean verdict rather than reading it as
          # an online one.
          echo "         (offline: $dir was re-checked against the cached advisory database; a" >&2
          echo "          stale cache can miss a new advisory -- see ${CARGO_HOME:-$HOME/.cargo}/advisory-db)" >&2
          return 0
        fi
        grep -qi "failed to acquire advisory database lock" <<< "$offline" || break
        [ "$attempt" -eq 2 ] && break
        sleep 5
      done
      printf '%s\n' "$offline" >&2
      if grep -qi "failed to acquire advisory database lock" <<< "$offline"; then
        echo "FAILED: cargo-deny in $dir could not read the advisory database (its lock stayed held), so no advisory verdict exists for that graph" >&2
      else
        echo "FAILED: cargo-deny in $dir" >&2
      fi
      return 1
    }
    deny_check .
    deny_check fuzz
    deny_check blake3
    deny_check subtle
  else
    skip "cargo-deny" "not installed (cargo install cargo-deny)"
    echo "         (cargo install cargo-deny --locked)"
  fi
  # `cargo deny`'s advisory check and `cargo audit` read different databases and different
  # graphs: the workspace root's lock excludes `fuzz/` and the vendored `blake3/`/`subtle/`, so their
  # dependencies are audited by the per-lock commands only (CI runs the same three). The
  # `blake3/Cargo.lock` scan found a real advisory the other two cannot see
  # (RUSTSEC-2026-0385 in `ctutils`, pulled by `digest`/`traits-preview` and the fork's dev
  # deps).
  #
  # The three outcomes are kept distinct instead of collapsing into one non-zero exit: an
  # advisory is a hard failure, a missing lock file is a recorded skip, and a fetch that
  # fails with no usable cache is a recorded skip rather than a silent pass. The `--no-fetch`
  # retry keeps an offline host with a cached database usable, but it is reported as such --
  # a stale cache can miss a newly published advisory, so its "clean" verdict is not the
  # same claim as an online one.
  audit_with_fallback() {  # <file>
    local file="$1"
    local label="${file:-the root Cargo.lock}"
    if [ -n "$file" ] && [ ! -f "$file" ]; then
      skip "cargo-audit ($label)" "$label is missing from this tree, so there is nothing to audit"
      return 0
    fi
    # Both attempts' output is kept. The retry used to *overwrite* the online attempt's,
    # so an advisory the online scan found was reclassified as "could not run" whenever the
    # cache retry then failed to reach the database -- and the classifier's
    # `advisory database` alternative also matches cargo-audit's ordinary
    # "Fetching advisory database from ..." banner, which the online attempt always prints.
    # Measured with a stub cargo: online found RUSTSEC-2020-0071, the retry said
    # "couldn't fetch", and the function returned a skip instead of a failure.
    local online offline rc_online rc_offline
    set +e
    if [ -n "$file" ]; then
      online="$(cargo audit --deny warnings --file "$file" 2>&1)"; rc_online=$?
      offline=""
      rc_offline=$rc_online
      if [ "$rc_online" -ne 0 ]; then
        offline="$(cargo audit --no-fetch --deny warnings --file "$file" 2>&1)"; rc_offline=$?
      fi
    else
      online="$(cargo audit --deny warnings 2>&1)"; rc_online=$?
      offline=""
      rc_offline=$rc_online
      if [ "$rc_online" -ne 0 ]; then
        offline="$(cargo audit --no-fetch --deny warnings 2>&1)"; rc_offline=$?
      fi
    fi
    set -e
    printf '%s\n' "$online"
    [ -n "$offline" ] && printf '%s\n' "$offline"
    if [ "$rc_online" -eq 0 ]; then
      return 0
    fi
    if [ "$rc_offline" -eq 0 ]; then
      # The cache answered. The note is printed only for the outcome it describes.
      echo "         (offline: scanned $label against the cached advisory database; a" >&2
      echo "          stale cache can miss a new advisory -- see ${CARGO_HOME:-$HOME/.cargo}/advisory-db)" >&2
      return 0
    fi
    # Neither attempt produced a verdict. Only now may this be a "could not run", and the
    # test is on the two *attempts'* output with the fetch-failure wording, not on the word
    # "advisory database" (which every successful scan's banner carries).
    # A here-string, like the sibling checks: `grep -q` exits at the first match, and under
    # `set -o pipefail` that can kill the writer with SIGPIPE (141).
    if ! grep -qiE "RUSTSEC-[0-9]{4}-[0-9]{4}|denied warning" <<< "$online$offline" \
       && grep -qiE "couldn't fetch|failed to fetch|could not be completed|no such file|failed to (load|open|clone) .*advisory" <<< "$online$offline"; then
      skip "cargo-audit ($label)" "the advisory database could not be fetched and no usable cache is present, so no advisory verdict was produced for $label"
      return 0
    fi
    echo "FAILED: cargo-audit found advisories in $label" >&2
    return 1
  }

  if cargo audit --version >/dev/null 2>&1; then
    audit_with_fallback ""
    audit_with_fallback fuzz/Cargo.lock
    audit_with_fallback blake3/Cargo.lock
    audit_with_fallback subtle/Cargo.lock
  else
    skip "cargo-audit" "not installed (cargo install cargo-audit)"
    echo "         (cargo install cargo-audit --locked)"
  fi
fi

if [ "$RUN_TSAN" -eq 1 ]; then
  STAGE_KEY=tsan
  step "7b. ThreadSanitizer over the concurrency test"
  # `tools/tsan.sh` runs its own negative control first: a deliberately racy test
  # must be *reported* before the crate's own run is allowed to mean anything.
  # It needs nightly and the rust-src component, because std is shipped
  # uninstrumented and mixing it with an instrumented crate is an ABI mismatch
  # ("`-Zsanitizer=thread` in this crate is incompatible with `-Zsanitizer` being
  # unset in dependency `panic_unwind`"), so the run rebuilds std with
  # `-Zbuild-std`.
  # The component is checked for the *nightly* toolchain, which is the one
  # `-Zbuild-std` runs under: `rustup component list --installed` without
  # `--toolchain` answers for the default toolchain, so a machine with rust-src
  # only on stable would pass this guard and then fail the build.
  if cargo +nightly --version >/dev/null 2>&1 && grep -E '^rust-src' >/dev/null <<< "$(rustup component list --installed --toolchain nightly 2>/dev/null)"; then
    # Through `run_tool`, like every other script stage: calling `tools/tsan.sh`
    # directly meant its exit 3 ("the control could not run here") propagated out of
    # verify.sh as a bare `3`, aborting the run mid-stage with no SKIPPED record --
    # which contradicts the "exit 3 is a skipped stage" contract this script documents
    # at the top and uses everywhere else. `run_tool` maps 3/127 to skip and anything
    # else to FAILED.
    run_tool "ThreadSanitizer" tools/tsan.sh
  else
    skip "ThreadSanitizer" "needs the nightly toolchain and rust-src (rustup component add rust-src)"
    echo "           rustup component add rust-src"
  fi
fi

if [ "$RUN_FUZZ" -eq 1 ]; then
  STAGE_KEY=fuzz
  step "9. coverage-guided fuzzing (cargo-fuzz + libFuzzer + ASAN)"
  # Bounded by FUZZ_SECONDS so this stays usable in a pipeline; raise it for a
  # soak run. The target asserts round-trip correctness, rejection of every
  # single-bit corruption, and the wipe-on-failure contract, so any failure here
  # is a real defect rather than a smoke test.
  FUZZ_SECONDS="${FUZZ_SECONDS:-120}"
  # libFuzzer reads `-max_total_time=0` as "no time limit", and an odd 1 would make
  # the second run's half 0; either turns these bounded runs unbounded. Validate.
  case "$FUZZ_SECONDS" in
    ''|*[!0-9]*) echo "FAILED: FUZZ_SECONDS must be a positive integer, got '$FUZZ_SECONDS'" >&2; exit 1 ;;
  esac
  # `10#`: without it, a leading zero is read as an octal literal. `08` passed the
  # digit screen above and then died in `$((FUZZ_SECONDS / 2))` under `set -e` with
  # "value too great for base", mid-stage, under a message that says the value is
  # fine. Normalised rather than rejected, because `08` is 8 seconds by intent.
  FUZZ_SECONDS=$((10#$FUZZ_SECONDS))
  if [ "$FUZZ_SECONDS" -eq 0 ]; then
    echo "FAILED: FUZZ_SECONDS=0 means no time limit to libFuzzer; give a positive number of seconds" >&2
    exit 1
  fi
  if cargo fuzz --version >/dev/null 2>&1 && cargo +nightly --version >/dev/null 2>&1; then
    # One absolute target directory, passed explicitly to every cargo-fuzz command
    # below. cargo-fuzz honours CARGO_TARGET_DIR when no --target-dir is given, and
    # defaults to fuzz/target otherwise; the witness guard used to nm the hard-coded
    # default path, so with CARGO_TARGET_DIR set it read a *foreign* binary -- one
    # left by an earlier ultra build makes a dropped --features pass, and a missing
    # one makes a good build fail.
    if [ -n "${CARGO_TARGET_DIR:-}" ]; then
      case "$CARGO_TARGET_DIR" in
        /*) FUZZ_TARGET_DIR="$CARGO_TARGET_DIR" ;;
        *)  FUZZ_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
      esac
    else
      FUZZ_TARGET_DIR="$PWD/fuzz/target"
    fi
    # `cargo fuzz` is a plugin and takes no `--locked`; guard the lock instead.
    lock_guard_begin
    cargo +nightly fuzz run roundtrip --target-dir "$FUZZ_TARGET_DIR" \
      -- -max_total_time="$FUZZ_SECONDS" -max_len=8192
    # The same target with `ultra`, which is the only configuration that runs the second
    # implementation over the key: new code on the caller-controlled path, so the
    # "no panic, no out-of-bounds, every corruption rejected" assertions apply to it too.
    # Half the budget, because every input does a second full decryption.
    #
    # The fuzz crate's `ultra` feature forwards to `xchacha20-blake3-siv/ultra`; if it were silently dropped
    # this would be a second run of the first configuration. Build first and require the
    # witness symbols to be in the binary, so a dropped flag is a failure rather than a
    # duplicate.
    # `grep -c`, not `nm | grep -q`: this script runs with `set -o pipefail`, and `grep
    # -q` exits at the first match, which kills the writer with SIGPIPE and makes the
    # *pipeline* fail even though the match was found. The first version of this guard
    # did exactly that and reported "the ultra feature did not apply" on a binary that
    # had sixteen witness symbols in it -- the same trap `tools/ctgrind.sh` documents.
    fuzz_bin="$FUZZ_TARGET_DIR/$(rustc +nightly -vV | sed -n 's/^host: //p')/release/roundtrip"
    cargo +nightly fuzz build roundtrip --target-dir "$FUZZ_TARGET_DIR" \
      --features ultra
    # A missing nm or a build that wrote somewhere unexpected used to reach the same
    # "the ultra feature did not apply" branch as a dropped feature; say which is which.
    command -v nm >/dev/null 2>&1 \
      || { echo "FAILED: nm (binutils) is not on PATH, so the fuzz witness guard cannot read $fuzz_bin" >&2; exit 1; }
    [ -f "$fuzz_bin" ] \
      || { echo "FAILED: cargo fuzz build produced no $fuzz_bin, so the witness guard has nothing to read" >&2; exit 1; }
    witness_symbols="$(nm -C "$fuzz_bin" 2>/dev/null | grep -c 'witness::' || true)"
    if [ "${witness_symbols:-0}" -gt 0 ]; then
      echo "fuzz binary has $witness_symbols witness symbol(s): the ultra feature is on"
      fuzz_half=$((FUZZ_SECONDS / 2))
      [ "$fuzz_half" -ge 1 ] || fuzz_half=1
      cargo +nightly fuzz run roundtrip --target-dir "$FUZZ_TARGET_DIR" \
        --features ultra -- -max_total_time="$fuzz_half" -max_len=8192
      # The target always covers root and explicit v0.3; disabling default features
      # makes the root v0.3, and `v04,v05` forwards the opt-in revisions into the same
      # per-input pass so their allocating, in-place and bounded entry points are fuzzed.
      fuzz_rev=$((FUZZ_SECONDS / 2))
      [ "$fuzz_rev" -ge 1 ] || fuzz_rev=1
      cargo +nightly fuzz run roundtrip --no-default-features --features v04,v05 \
        --target-dir "$FUZZ_TARGET_DIR" -- -max_total_time="$fuzz_rev" -max_len=8192
      lock_guard_end "cargo fuzz"
    else
      echo "FAILED: no witness symbols in $fuzz_bin -- the ultra feature did not apply," >&2
      echo "        so this run would test the default configuration twice" >&2
      exit 1
    fi
  else
    skip "fuzzing" "cargo-fuzz and/or the nightly toolchain not available"
    echo "         (cargo install cargo-fuzz; rustup toolchain install nightly)"
  fi
fi

if [ "$RUN_TOOLS" -eq 1 ]; then
  STAGE_KEY=tools
  step "10. tool-level gates (the tools CI's per-push jobs run; the 4000-vector differential is wide-only there)"
  # The vendored BLAKE3 C/assembly backends under ASan/UBSan (CI's `blake3-c` job). The
  # Makefile forces a rebuild with `-fno-sanitize-recover=all`, so a UBSan diagnostic is a
  # non-zero exit rather than a printed warning the step would treat as success.
  if command -v make >/dev/null 2>&1 && command -v cc >/dev/null 2>&1; then
    ( cd blake3/c && make -f Makefile.testing test >/dev/null && make -f Makefile.testing test_asm >/dev/null ) \
      || { echo "FAILED: the C ASan/UBSan suite (blake3/c) failed" >&2; exit 1; }
    echo "C ASan/UBSan suite (intrinsics and assembly): ok"
  else
    skip "C ASan/UBSan suite (blake3/c)" "needs make and a C compiler"
  fi
  # The tools that answer 3 for "could not run" are reported as skipped stages (the
  # convention `tools/gate_selftest.sh` checks). `fi_check.sh` answers 3 only for an
  # environmental build failure and 1 for a patch it cannot apply; `fi_instruction.sh`
  # answers 3 when its sweep examined no instructions (its scan-count guard -- the
  # `nop` model used to print three zero rows and exit 0 with the scan set emptied);
  # `check_kani_cfg.sh` has no exit-3 path at all, and all of them fail loudly when
  # the toolchain is missing rather than exiting 0 -- which is what the gate self-test
  # asserts for `fi_check.sh`. This stage is where the convention is exercised: the
  # tools were all wired into CI before any of them were wired into this script.

  # The fault campaign: fourteen rows, each a source change (or its absence) with an
  # expected effect on a detector. `tools/mutation_check.sh` is the other direction --
  # it plants known bugs and requires the *checks* to fail, because a check that cannot
  # fail is not a check.
  run_tool "planted bugs (mutation check)" tools/mutation_check.sh
  run_tool "fault-injection campaign"      tools/fi_check.sh

  # The instruction-level sweeps. `--quick` covers the decision function; the *whole*
  # symbol-mapped region is what this sweep exists for -- the six single-byte accepting faults
  # it found in `decrypt` came from outside the decision -- so `--deep`/`--all` run that too,
  # and every label says which region it swept. Measured at `--jobs 16` on a 32-core host:
  # about 2 minutes for the nop model, about 9 with `--bits`.
  if [ "$STRICT" -eq 1 ]; then
    run_tool "instruction sweep (nop, every symbol-mapped byte)"  tools/fi_instruction.sh
    run_tool "instruction sweep (bits, every symbol-mapped byte)" tools/fi_instruction.sh --bits
  else
    run_tool "instruction sweep (nop, decision region)"  tools/fi_instruction.sh --quick
    run_tool "instruction sweep (bits, decision region)" tools/fi_instruction.sh --quick --bits
  fi

  # The cache/branch-profile differential, with its planted-leak control, in the two
  # configurations that matter (the default build and `ultra`, which puts a second
  # implementation on the key path).
  run_tool "cache profile"              tools/cache_profile.sh 24
  run_tool "cache profile self-test"    tools/cache_profile.sh --selftest
  XSIV_FEATURES=ultra run_tool "cache profile (ultra)"           tools/cache_profile.sh 24
  XSIV_FEATURES=ultra run_tool "cache profile self-test (ultra)" tools/cache_profile.sh --selftest

  # The counts differential above cannot see a secret-dependent access into a
  # cache-resident table: two runs make the same number of accesses by construction
  # ("the counts called it identical, correctly and uselessly", as cache_profile.sh's
  # own header puts it). `--trace` compares the addresses instead and can see it.
  # CI's Deep job runs the trace mode with its own planted-leak control in both
  # configurations, and `--deep`/`--all` claims to run what CI runs, so the strict
  # set carries all three trace invocations. The `--selftest --trace` pair is the
  # positive control for *this* mode: without it a trace comparison that silently
  # stopped comparing (the mode's own history includes exactly that) would still PASS.
  # A narrow `--tools` stays on the counts differential rather than doubling its cost.
  if [ "$STRICT" -eq 1 ]; then
    run_tool "cache profile (trace)"           tools/cache_profile.sh --trace 12
    run_tool "cache profile self-test (trace)" tools/cache_profile.sh --selftest --trace
    XSIV_FEATURES=ultra run_tool "cache profile (trace, ultra)" tools/cache_profile.sh --trace 12
  fi

  # The mutation campaign over the decision, and the gate that says the committed
  # `mutants.out/` still describes *this* source (tests/README.md calls it evidence that
  # must match HEAD; until `tools/mutation_evidence.py` existed, nothing checked).
  #
  # `cargo mutants` writes `mutants.out/` in place and has no output-directory flag, so
  # the committed directory is kept aside first, the campaign runs, and on success the
  # committed copy is restored -- a verification step that leaves the tree dirty is a
  # step people stop running. On failure the fresh output stays, because that is the file
  # to commit.
  if cargo mutants --version >/dev/null 2>&1; then
    work_mut="$(mktemp -d)"
    if [ -d mutants.out ]; then
      cp -r mutants.out "$work_mut/committed"
      # `cargo mutants` is a plugin and takes no `--locked`; guard the lock instead.
      lock_guard_begin
      set +e
      cargo mutants --features ultra -f src/lib.rs -f src/v06.rs \
        -F 'decrypt|accept_or_reject' -E 'replace & with \|' \
        -- --test decision --test security > "$work_mut/campaign.log" 2>&1
      mut_rc=$?
      set -e
      lock_guard_end "cargo mutants"
      tail -2 "$work_mut/campaign.log"
      if [ "$mut_rc" -ne 0 ]; then
        echo "FAILED: the mutation campaign reported an uncaught mutant (exit $mut_rc)" >&2
        grep -E "MISSED" "$work_mut/campaign.log" | head -5 >&2 || true
        rm -rf "$work_mut"
        exit "$mut_rc"
      fi
      # `mutation_evidence.py` distinguishes three outcomes and so must this gate:
      #   0 = the committed evidence describes this run; restore it over the fresh run.
      #   3 = "could not compare" (missing or unparseable directory). That is a skipped
      #       stage, exactly like every other tool's exit 3 -- recorded so `--deep`/`--all`
      #       refuses to call the run complete rather than printing "all requested checks
      #       passed" over a check that never happened.
      #   1 = the committed evidence is stale. That is the finding this gate exists to
      #       report, so it fails the run; a gate that cannot fail is the bug.
      # `|| ev_rc=$?` rather than a bare call: under `set -e` a non-zero exit (1 *or* 3)
      # would abort the script here before the branches below could run.
      ev_rc=0
      "$PYTHON" tools/mutation_evidence.py "$work_mut/committed" mutants.out || ev_rc=$?
      if [ "$ev_rc" -eq 0 ]; then
        rm -rf mutants.out && cp -r "$work_mut/committed" mutants.out
      elif [ "$ev_rc" -eq 3 ]; then
        skip "mutation evidence" "could not compare the committed evidence with this run (exit 3); mutants.out/ is left as the fresh run rather than pretending it matched"
      else
        echo "FAILED: the committed mutants.out/ does not describe this source (exit $ev_rc)" >&2
        echo "        mutants.out/ now holds the fresh run: commit it, or discard it with" >&2
        echo "        'git checkout -- mutants.out' if this run was not a source change" >&2
        rm -rf "$work_mut"
        exit "$ev_rc"
      fi
    else
      skip "mutation evidence" "mutants.out/ is missing"
    fi
    rm -rf "$work_mut"
  else
    skip "mutation campaign" "cargo-mutants is not installed (cargo install cargo-mutants)"
  fi

  # The Kani harnesses must still fit the crate's internals, and the random differential
  # pushes vectors this crate never committed through the Python reference.
  run_tool "Kani cfg check"     tools/check_kani_cfg.sh
  run_tool "broad differential" tools/broad_differential.py "${BROAD_VECTORS:-4000}"
  # The same vectors through BLAKE3's `pure` backend, which the README claims is compared
  # ("the same script with and without `--features pure`"); no caller passed the flag, so
  # the two-backend comparison the README names was never run (measured).
  run_tool "broad differential (pure backend)" tools/broad_differential.py \
    "${BROAD_VECTORS:-4000}" --features pure

  # What this measures is residue in frames the *compiler* chose, so a change in
  # layout reports instead of blocking -- CI's `stack-residue` job is `continue-on-error`
  # for the same reason, and a narrow `--tools` run keeps an ADVISORY line and exits 0.
  # CI also runs the `--ultra` configuration (`scrub_stack` is what the run shows
  # working), so the strict set does too. Under `--deep`/`--all` (and
  # `--deep-no-cross-exec`) a finding *fails*: those invocations claim to leave nothing
  # out, and a summary line reading "all requested checks passed" over a tool that just
  # printed "FAIL: ... left key material on the stack" is the contradiction this script
  # exists to remove. (The finding is recorded either way, so a narrow run's summary
  # repeats it rather than reporting an unqualified pass.)
  stack_residue_run() {  # <label> [tool args...]
    local label="$1"; shift
    if [ ! -f tools/stack_residue.sh ]; then
      skip "stack residue ($label)" "tools/stack_residue.sh is missing"
      return 0
    fi
    local rc=0
    set +e
    bash tools/stack_residue.sh "$@"
    rc=$?
    set -e
    if [ "$rc" -eq 3 ]; then
      # "Could not run" is a skipped stage, and `--deep`/`--all` refuse to finish while one
      # is recorded. Treating 3 as 0 was the same silence this script removes elsewhere.
      # The tool emits 3 itself when the measurement cannot run (cargo failing to build or
      # start); before it did, a build failure arrived as exit 101 and was read as a
      # measurement change by the branch below.
      skip "stack residue ($label)" "tools/stack_residue.sh could not run (exit 3; see above)"
    elif [ "$rc" -eq 4 ]; then
      # The tool's own positive control did not fire: it did not read the region it
      # claims to scan, so a PASS would be vacuous. This is not a layout finding and must
      # not be downgraded to an advisory.
      echo "FAILED: tools/stack_residue.sh ($label): its positive control did not fire, so" >&2
      echo "        the measurement is void (exit 4). Fix the probe before trusting a PASS." >&2
      exit 4
    elif [ "$rc" -ne 0 ]; then
      ADVISORIES+=("stack residue ($label): tools/stack_residue.sh reported a finding (exit $rc)")
      if [ "$STRICT" -eq 1 ]; then
        echo "FAILED: tools/stack_residue.sh ($label) reported a finding (exit $rc), and" >&2
        echo "        this invocation claims to leave nothing out of its own stages, so it" >&2
        echo "        fails here rather" >&2
        echo "        than under a green summary line." >&2
        exit "$rc"
      fi
      echo "ADVISORY: tools/stack_residue.sh ($label) reported a change (exit $rc) -- see" >&2
      echo "          above. This measures compiler-chosen stack layout, so a narrow run" >&2
      echo "          does not fail on it; CI's stack-residue job is blocking and does." >&2
      echo "          The closing summary repeats this." >&2
    fi
  }
  stack_residue_run default
  if [ "$STRICT" -eq 1 ]; then
    stack_residue_run ultra --ultra
  fi
fi

if [ "$RUN_KANI" -eq 1 ]; then
  STAGE_KEY=kani
  step "6. Kani bounded model checking"
  # `-Z stubbing` is REQUIRED: several harnesses use #[kani::stub] to replace the
  # ChaCha20 permutation, the zeroization helper and the BLAKE3 commitment with
  # cheap stand-ins.  Without the flag Kani rejects the attribute and the suite
  # fails to compile.  See the `proofs` module for the cost model.
  #
  # `--extra-pointer-checks` adds CBMC's pointer-safety checks on top of the
  # harness assertions; it is unstable, hence `-Z unstable-options`.  CI uses the
  # same pair (the Kani version is pinned there so neither can drift).
  # `-j` (the thread pool's default width) is not cosmetic: without it Kani
  # verifies one harness at a time, so the suite spends its life on a single
  # core. With it, the independent harnesses run concurrently.
  #
  # The harness-count guard, taken *before* the run, is a cheap pre-check: it
  # cannot witness the run. Kani's own output is not a witness that anything was
  # proved: with every `#[kani::proof]` gone from `src/proofs.rs` it prints "No
  # proof harnesses ... were found to verify", exits 0, and this stage used to
  # report that as a pass -- a request for the proof stage answered by a run that
  # proved nothing. But the source count is not the requirement either: a
  # `#[cfg(any())]` above a harness leaves the count intact and removes the
  # harness from the build, so with all but one of the committed attributes disabled
  # Kani proves the one that survives and prints "Complete - 1 successfully
  # verified harnesses, 0 failures, 1 total." at exit 0 (measured). The
  # requirement is therefore anchored to the run below: Kani's own summary must
  # report verified >= the committed count, total >= the committed count, and
  # zero failures. The pre-check keeps the source-vs-committed cross-check
  # (the two places that carry the number are the source itself and the
  # `COMMITTED_HARNESSES` floor `tools/check_kani_cfg.sh` is written against;
  # that gate only runs under --tools/--deep). A disagreement is reported rather
  # than resolved by picking one, because either number can be the stale one. A
  # count below the requirement is "could not run" -- exit 3, which this script
  # reports as a skipped stage -- unless Kani was named on the command line,
  # where a skip is exactly the success report the caller asked not to get, so it
  # is a hard failure there instead.
  kani_named=0
  for want in ${EXPLICIT_KEYS[@]+"${EXPLICIT_KEYS[@]}"}; do
    if [ "$want" = kani ]; then kani_named=1; fi
  done
  kani_count_guard() {  # <one-line reason>
    if [ "$kani_named" -eq 1 ]; then
      echo "FAILED: the Kani stage was named on the command line, but it cannot run" >&2
      echo "        meaningfully: $1" >&2
      exit 1
    fi
    # Record the skip and *return* rather than `exit 3`: the closing summary below is
    # what turns a skipped stage in a `--deep`/`--all` run into a FAILED (the stage
    # was named implicitly by the run claiming completeness). `exit 3` here would
    # abort before that summary and print a bare SKIPPED line with no verdict. The
    # guard also sets the flag the rest of this stage checks, so a run the guard
    # declared unusable never reaches `cargo kani`.
    skip "Kani" "$1"
    kani_unusable=1
    return 0
  }
  kani_unusable=0
  # The count comes from the *same parser* the Formal job's shard matrix is planned with
  # (`tools/kani_shards.py --count`), not a second line-anchored regex here. The regex this
  # replaced missed legal spellings the parser accepts -- `#[kani::unwind(9)]` on the line
  # above `#[kani::proof]`, `# [kani :: proof ]` -- so it could report a *smaller* count
  # than the parser and fail the stage for a formatting choice, contradicting the parser's
  # own documented rule. An unreadable file or a parser error leaves the variable empty,
  # which is reported as unparseable below rather than read as a count of zero.
  kani_harnesses="$("$PYTHON" tools/kani_shards.py --count 2>/dev/null || true)"
  # `|| true`: `sed` exits 2 on a missing file, and under `set -e` that aborted the script
  # before the `case` below could report it -- so a deleted gate killed the run with an
  # exit code outside the 0/1/3/4 contract and no message (measured).
  kani_required="$(sed -n 's/^COMMITTED_HARNESSES=\([0-9][0-9]*\)$/\1/p' tools/check_kani_cfg.sh 2>/dev/null || true)"
  echo "harness count: ${kani_harnesses:-?} #[kani::proof] attribute(s) in src/proofs.rs;" \
       "requirement: ${kani_required:-?} (tools/check_kani_cfg.sh)"
  case "$kani_harnesses" in
    ''|*[!0-9]*) kani_count_guard "src/proofs.rs could not be counted (missing or unreadable)" ;;
  esac
  case "$kani_required" in
    ''|*[!0-9]*) kani_count_guard "tools/check_kani_cfg.sh carries no readable COMMITTED_HARNESSES= line, so there is no committed count to require" ;;
  esac
  if [ "$kani_harnesses" -lt "$kani_required" ]; then
    kani_count_guard "src/proofs.rs contains $kani_harnesses #[kani::proof] harness(es), fewer than the $kani_required tools/check_kani_cfg.sh commits; Kani would print 'No proof harnesses ... found' and prove nothing"
  elif [ "$kani_harnesses" -ne "$kani_required" ]; then
    kani_count_guard "src/proofs.rs contains $kani_harnesses #[kani::proof] harness(es) but tools/check_kani_cfg.sh commits $kani_required; the two counts disagree, so the requirement cannot be taken from either without guessing (update the gate in the same change that adds a harness)"
  fi
  if [ "$kani_unusable" -eq 1 ]; then
    : # the guard above already recorded the SKIPPED line; skip the run entirely
  elif ! command -v cargo-kani >/dev/null 2>&1; then
    # Without this, `cargo kani` exits 101 (no such subcommand) and `set -e` fails the whole
    # run -- a request for an optional stage turning into a hard failure, instead of the
    # skipped stage the convention and check.sh's help describe.
    skip "Kani" "cargo-kani is not installed (cargo install --locked kani-verifier && cargo-kani setup)"
  else
    kani_log="$(mktemp)"   # removed by the global EXIT trap at the top
    # `tee` so the output still streams (Kani is slow) while the summary is read back;
    # `set -o pipefail` (top of file) makes a non-zero `cargo kani` fail the pipeline,
    # which the `if !` sees.
    # `-j 2`, not Kani's "one job per core" default: on a 32-core host with a
    # large symbolic harness, the default run of the earlier harness set hit Kani
    # 0.68.0's internal `No exit code?` panic before completion; `-j 2` completed
    # the full suite. The per-shard job counts in `tools/kani_shards.py` are bounded
    # for the same memory reason. `--output-format=terse` is required by `-j > 1`.
    # `cargo kani` is a plugin and takes no `--locked` (measured: "unexpected argument
    # '--locked' found"), so it resolves the graph itself and would rewrite `Cargo.lock` on
    # a tree whose lock is stale -- reporting success for a graph the repository does not
    # contain, and leaving every earlier `--locked` stage's evidence stale. The digest guard
    # fails the stage instead.
    lock_guard_begin
    if ! cargo kani -j 2 --output-format=terse --features pure -Z stubbing -Z unstable-options \
         --extra-pointer-checks 2>&1 | tee "$kani_log"; then
      lock_guard_end "cargo kani"
      echo "FAILED: cargo kani exited non-zero" >&2
      exit 1
    fi
    lock_guard_end "cargo kani"
    # The count above says the source contains harnesses; this says Kani *saw* them.
    # Kani exits 0 with "No proof harnesses ... were found to verify", and the count
    # cannot rule out every way the harnesses fail to reach the build (the module's
    # `#[cfg(kani)]` gate in lib.rs is one). Without this, a zero-harness Kani run
    # would still be reported as a pass.
    if grep -qi 'no proof harnesses' "$kani_log"; then
      echo "FAILED: Kani reports that it found no proof harnesses to verify, although" >&2
      echo "        src/proofs.rs contains $kani_harnesses: they are not reaching the" >&2
      echo "        build (the #[cfg(kani)] module gate?), so this run proved nothing." >&2
      exit 1
    fi
    # ...and the run itself, from Kani's own summary line, because neither the source
    # count above nor the "no proof harnesses" grep can see a harness that is present
    # in the source and absent from this particular run: `#[cfg(any())]` above a
    # `#[kani::proof]` leaves the source count intact while Kani builds and proves one, exits 0
    # and prints "Complete - 1 successfully verified harnesses, 0 failures, 1 total."
    # (measured on a scratch copy with all but one attribute disabled: without this
    # block the stage prints the source count as if it were the run's and "all requested
    # checks passed", exit 0).
    # The summary is the independent witness of what was verified, so it must report at
    # least the committed number of verified harnesses *and* of total harnesses, with
    # no failures. Kani exits non-zero when a harness fails, so the failure count is a
    # second witness rather than the first; the verified/total counts are the part no
    # exit status carries.
    kani_summary="$(grep -oE '[0-9]+ successfully verified harnesses?, [0-9]+ failures?, [0-9]+ total' "$kani_log" | tail -1 || true)"
    if [ -z "$kani_summary" ]; then
      echo "FAILED: Kani's log carries no '<N> successfully verified harnesses, <M>" >&2
      echo "        failures, <T> total' summary line, so there is no evidence of what" >&2
      echo "        this run verified -- and the source count is not a substitute for it." >&2
      exit 1
    fi
    kani_verified="${kani_summary%% *}"
    kani_failures="$(printf '%s\n' "$kani_summary" | sed -n 's/.* \([0-9][0-9]*\) failures\?.*/\1/p')"
    kani_total="$(printf '%s\n' "$kani_summary" | sed -n 's/.* \([0-9][0-9]*\) total.*/\1/p')"
    echo "kani summary: $kani_verified verified harness(es), $kani_failures failure(s)," \
         "$kani_total total (requirement: $kani_required)"
    if [ "${kani_failures:-?}" != 0 ]; then
      echo "FAILED: Kani reports ${kani_failures:-an unreadable number of} failing" >&2
      echo "        harness(es); a run with failures is not a pass, whatever the exit" >&2
      echo "        status said." >&2
      exit 1
    fi
    if [ "${kani_verified:-0}" -lt "$kani_required" ] || [ "${kani_total:-0}" -lt "$kani_required" ]; then
      echo "FAILED: Kani verified $kani_verified of $kani_total harness(es), fewer than the" >&2
      echo "        $kani_required committed. Harness source that is present but not built" >&2
      echo "        (a #[cfg(any())] or similar above a #[kani::proof]) leaves the source" >&2
      echo "        count intact while this run proves less than the gate promises; the run" >&2
      echo "        is the witness, and it disagrees." >&2
      exit 1
    fi
  fi
fi

# Each hint is printed only for the step that was actually skipped.
if [ "$RUN_KANI" -eq 0 ] || [ "$RUN_CROSS_EXEC" -eq 0 ] || [ "$RUN_MIRI" -eq 0 ] \
   || [ "$RUN_CTGRIND" -eq 0 ] || [ "$RUN_DENY" -eq 0 ] || [ "$RUN_FUZZ" -eq 0 ] \
   || [ "$RUN_TOOLS" -eq 0 ] || [ "$RUN_TSAN" -eq 0 ]; then
  echo
  if [ "$RUN_KANI" -eq 0 ]; then
    echo "(Kani skipped; pass --kani to include it.)"
  fi
  if [ "$RUN_CROSS_EXEC" -eq 0 ]; then
    echo "(cross-architecture execution skipped; pass --cross-exec to include it.)"
  fi
  if [ "$RUN_MIRI" -eq 0 ]; then
    echo "(Miri skipped; pass --miri to include it.)"
  fi
  if [ "$RUN_CTGRIND" -eq 0 ]; then
    echo "(ctgrind skipped; pass --ctgrind to include it.)"
  fi
  if [ "$RUN_DENY" -eq 0 ]; then
    echo "(cargo-deny skipped; pass --deny to include it.)"
  fi
  if [ "$RUN_FUZZ" -eq 0 ]; then
    echo "(fuzzing skipped; pass --fuzz to include it.)"
  fi
  if [ "$RUN_TOOLS" -eq 0 ]; then
    echo "(the tool-level gates skipped; pass --tools to include them.)"
  fi
  if [ "$RUN_TSAN" -eq 0 ]; then
    echo "(ThreadSanitizer skipped; it is part of --deep/--all.)"
  fi
  echo "(Pass --deep --tools for Kani + qemu execution + Miri + ctgrind + deny + fuzz +"
  echo " ThreadSanitizer + the tool-level gates; --deep and --all are the same set.)"
fi

# The closing line must not report an unqualified pass while an ADVISORY was printed
# above: a narrow run's stack-residue finding is not a failure (see the tools stage),
# but "all requested checks passed" over a tool that printed "FAIL: ... left key
# material on the stack" is the contradiction this script exists to remove. Under
# STRICT the finding already failed the run inside the tools stage.
ADVISORY_NOTE=""
if [ "${#ADVISORIES[@]}" -gt 0 ]; then
  ADVISORY_NOTE=", with ${#ADVISORIES[@]} advisory finding(s) -- see above"
fi

if [ "${#SKIPPED_STAGES[@]}" -eq 0 ]; then
  step "all requested checks passed${ADVISORY_NOTE}"
elif [ "$STRICT" -eq 1 ]; then
  step "FAILED: ${#SKIPPED_STAGES[@]} stage(s) skipped in a run that claims to be complete"
  for stage in "${SKIPPED_STAGES[@]}"; do echo "  skipped: $stage"; done
  echo
  echo "This invocation (--deep or --all) is the one that is supposed to leave nothing"
  echo "out, so a skipped stage is a failure here rather than a note. Install what is"
  echo "missing, or use the narrower invocation that does not claim to run it."
  exit 1
else
  # A narrow invocation tolerates skips -- but not for a stage it named itself. If
  # `--ctgrind` was asked for and ctgrind could not run, reporting "all requested checks
  # passed" is a success report for something that did not happen, which is the same
  # defect as absorbing a skip into a pass, one level up.
  asked_and_skipped=()
  for want in ${EXPLICIT_KEYS[@]+"${EXPLICIT_KEYS[@]}"}; do
    for got in ${SKIPPED_KEYS[@]+"${SKIPPED_KEYS[@]}"}; do
      if [ "$want" = "$got" ]; then asked_and_skipped+=("$want"); break; fi
    done
  done
  if [ "${#asked_and_skipped[@]}" -gt 0 ]; then
    step "FAILED: ${asked_and_skipped[*]} was named on the command line and did not run"
    for stage in "${SKIPPED_STAGES[@]}"; do echo "  skipped: $stage"; done
    echo
    echo "A narrow invocation may skip stages it did not ask for; a stage the caller"
    echo "named is one this run promised to perform. The SKIPPED line above says what is"
    echo "missing; install it, or drop the flag."
    exit 1
  fi
  step "all requested checks passed, apart from ${#SKIPPED_STAGES[@]} skipped stage(s)${ADVISORY_NOTE}"
  for stage in "${SKIPPED_STAGES[@]}"; do echo "  skipped: $stage"; done
fi

# Repeat the advisory findings under whichever closing line was reached, so the
# summary is self-contained rather than pointing at the middle of the log.
for advisory in ${ADVISORIES[@]+"${ADVISORIES[@]}"}; do
  echo "  advisory: $advisory"
done
