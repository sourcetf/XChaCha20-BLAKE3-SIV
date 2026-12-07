# Coq checks

These files are checked by `coqc` (Coq 8.15 on the reference host; the CI
runner's distro package may differ — the proofs use only long-stable stdlib
lemmas, and the one renamed helper `pow_add` is proved locally as
`pow_add_compat`). They cover the parts of the
analysis that are pure proof, not search; the Z3 tools in `tools/` cover the
finite/width-parametric case splits and the concrete encoding layout.

| File | Claim in `SECURITY-ANALYSIS.md` | What is checked |
| --- | --- | --- |
| `Encoding.v` | A4 (§4.4) | The length-prefixed encoding is injective for an abstract byte type, an arbitrary fixed-width (8-byte), injective length code, and any 24-byte nonce length. Two layouts are proved: the shipped one (`pre ‖ N ‖ le64(|A|) ‖ le64(|M|) ‖ A ‖ M`) and a variant that also length-prefixes `N`. |
| `Commitment.v` | Theorem 5 (§4.10) | (1) equal `enc_seed` forces equal plaintexts, so every CMT-3 pair has different seeds; (2) a CMT-3 pair cannot satisfy both inner-digest and tag collision-freedom; (3) a CMT-1 pair with collision-freedom of `HC` and of the `(k_in, k_out)` map has equal contexts. Primitives are uninterpreted functions; only function congruence is used. |
| `Counter.v` | §4.6 and the `MAX_MSG_SIZE` bound | For every length `L ≤ 2^38`, the ChaCha20 block count is `≤ 2^32` and the last counter is `≤ u32::MAX`; `2^38 + 64` bytes would need `2^32 + 1` blocks. BLAKE3's inner input `2^39 + 48` bytes is at most `2^29 + 1` chunks, so chunk indices stay `≤ 2^29`. Statements spell the limit as `2^32 * 64`; `max_msg_eq` records that this is `2^38`. Large `nat` literals are never unfolded (`Nat.of_num_uint` would become a unary `nat`), so the file is pure symbolic `Nat.pow` arithmetic. |

The Rust crate pins the same counter facts as compile-time assertions
(`src/lib.rs`) and fixed-size tests (`tests/counter_range.rs`); `Counter.v`
generalizes them to every length up to the limit.

## EasyCrypt

The mode-level steps of the SIV/DAE reduction (§3 Thm 4) are checked in
`easycrypt/` (EasyCrypt r2022.04, Why3 1.4.0, Z3): `Stream.ec` proves the
counter-mode-from-PRF joint as an exact reduction, `SIV.ec` the correctness and
perfect CMT-1 core, `Forge.ec` the per-query fresh-tag bound, `Union.ec`
the adaptive `q`-query forgery bound (`q · max_mass`, with the query budget as
a hoare assumption on the adversary) and its lift to the PRF
(`q · max_mass + Adv_PRF`, the real world differing from the ideal one by
exactly the reduction's PRF advantage), `Collision.ec` the generic PRF ⇒
collision reduction with the birthday term `q(q-1)/2 · max_mass` explicit, and
`Target.ec` the generic PRF ⇒ target reduction (`max_mass + Adv_PRF`, no oracle
access and no termination assumption on the adversary). `easycrypt/README.md`
states exactly what remains prose there.

## What is deliberately not here

* The **instantiation** of the generic `Collision.ec`/`Target.ec` reductions
  with the construction's primitives (placing the tag in the random-function
  ideal world is A3, with A7-tag the chosen-key target statement for the
  direct-derivation revisions), the numeric specialization of the
  `q · max_mass` union bound, the A2′ key-guess route, and any formalization of
  a primitive (BLAKE3's tree, ChaCha20) remain outside these tools. The
  EasyCrypt files remove the mode steps and the generic counting, not the
  collision counting of the concrete tag or the primitive conjectures, and the
  text does not claim otherwise.
* The primitive PRF conjectures (A2, A3, A6, A7-tag) are assumptions, not
  theorems, in any of these tools. `tools/*separation*.py` exhibit models in
  which each fails, which is why they are stated as assumptions.
* `Encoding.v`'s `le` is any injective fixed-width code; that the concrete
  little-endian 8-byte code is injective (and that the lengths fit in 64 bits)
  is checked by `tools/encoding_injectivity.py`.

## Running

```
make            # coqc each file
```

`verify.sh` runs this when `coqc` is on `PATH` (a skip notice otherwise), and
the Formal workflow's `coq` job installs Coq and runs `make` on every push, so
the skip cannot hide in CI.
