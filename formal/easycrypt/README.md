# EasyCrypt game proofs

Checked with **EasyCrypt r2022.04** on **Why3 1.4.0** and **Z3 4.8.12**.  The
proofs use only stable EasyCrypt constructs; `formal/easycrypt/ci_check.sh`
rebuilds the exact toolchain from pinned sources and the Formal workflow runs
it on every push.

| File | What is proved |
| --- | --- |
| `SIV.ec` | The deterministic core of the construction: `dec` after `enc` returns the plaintext; the recovered plaintext is fixed by `(k, n, c, t)` (the keystream cannot depend on the AAD), hence two accepting decryptions of the same `(k, n, c, t)` under different AADs return the same message (the perfect CMT-1 core). Primitives are uninterpreted. |
| `Stream.ec` | The L1.3 joint *counter-mode encryption from a PRF / one-time pad with pseudorandom keys*, as an **exact** reduction: the CPA advantage of the stream scheme (fresh counter per query, so the block function is queried at distinct points) equals the PRF advantage of the reduction built in the file, which is the game itself. No probability loss, no birthday term. |
| `Forge.ec` | The per-query fresh-tag check in the random-function model: if the tag function is uniformly random and the evaluation point is fresh, `Pr[check accepts] = mu1 dtag G.t` (equality) and `<= mu1 dtag maxt` (the largest atom). The guessed tag is a global, so the result is for the value the adversary actually chose. It also proves the birthday atom (`pair_collision_le`): two independent uniform tags coincide with probability `<= maxt`'s mass. |
| `Union.ec` | The **q-query forgery bound**, adaptively and in two worlds. In the ideal world every query is answered with an independent fresh uniform tag; the fundamental lemma (`fel`, used exactly as in the stdlib `Birthday.ec`) gives `Pr[any query accepted] <= q * max_mass`, with the truncation at `q` queries removed by the standard budget hoare. The real world evaluates a keyed function at the fresh points; the difference from the ideal world is exactly the PRF advantage of the reduction that runs the forgery game and returns its accept flag, so `Pr[forgery(PRF)] <= q * max_mass + Adv_PRF`. No termination or losslessness of the adversary is assumed, and no query budget is needed in the real-world term. |
| `Collision.ec` | The L1.3 joint *PRF ⇒ collision resistance* with the birthday bound explicit: `Pr[!uniq log(PRF)] <= q(q-1)/2 * max_mass + Adv_PRF(reduction)`. The ideal world is the lazy sampler (a random function on distinct queries), the fundamental lemma gives the `q(q-1)/2 * max_mass` term for the `!uniq` log event, the `q`-query budget is a hoare assumption, and the reduction is the PRF distinguisher returning the collision flag. |
| `Target.ec` | The L1.3 joint *PRF ⇒ target unpredictability*, for an adversary with no oracle access: it outputs a point and a candidate value, and a check evaluates the keyed function there. In the ideal world the check accepts with probability exactly `mu1 dout (guessed value)`, hence `<= max_mass`; the reduction gives `Pr[target(PRF)] <= max_mass + Adv_PRF`. The target sits in a global, so the bound is for the value the adversary actually chose; the prefix needs only partial correctness, so no termination assumption on the adversary is used. |

## What is deliberately not here

* The **instantiation** of the generic reductions with this construction's
  tag. `Collision.ec` proves the birthday counting (the union over the
  `q(q-1)/2` pairs is the `!uniq` log event of the random-function ideal
  world), the per-pair atom (two independent uniform tags coincide with
  probability `≤ max_mass`) is `pair_collision_le` in `Forge.ec`, and
  `Union.ec` proves the adaptive q-query bound **and** its lift from the
  random-function model to the PRF (`q * max_mass + Adv_PRF`). What stays prose
  is placing the construction's tag in that fresh-point model (the PRF step is
  assumption A3; the chosen-key target statement for the direct-derivation
  revisions is A7-tag), the numeric specialisation of the bounds
  (`q · 2^-256`, `q · 2^-520`, `q²/2^257`; arithmetic recomputed by
  `tools/commitment_bound.py`) and the sum of the two per-query acceptance
  routes.
* The **key-guess forgery route** (`q · 2^-256`): that is the A2′ primitive
  assumption (a wrong key whose 256-bit subkey matches), not a mode-level step.
  `Union.ec` bounds the fresh-tag route; the key-guess route is the assumption.
* The primitive assumptions themselves (A1, A3, and the A7-tag target
  statement). `Stream.ec` removes the *mode* step; the primitive conjecture
  remains.

Together with the Coq files (`formal/Encoding.v`, `Commitment.v`,
`Counter.v`) and the Z3 tools, these close every mode-level step of the
reduction, including the generic birthday counting and target reductions. The
remaining prose steps are the numeric specialization and route sum of the
union bound (arithmetic recomputed by `tools/commitment_bound.py`), placing the
construction's tag in the random-function model (A3; A7-tag for the
direct-derivation revisions), and the primitive conjectures; none is claimed
to be checked.

## Running

```
# with EasyCrypt already installed (binary on PATH or $EASYCRYPT):
for f in SIV Stream Forge Union Collision Target; do easycrypt -no-eco -I formal/easycrypt formal/easycrypt/$f.ec; done
```

`verify.sh` runs this when `easycrypt` (or `$EASYCRYPT`) is available and
records a skip otherwise; the Formal workflow always runs
`formal/easycrypt/ci_check.sh`, which builds the pinned toolchain.

## Build note

The 2022.04 release lists `dune-build-info` and `dune-site`, which the Ubuntu
`ocaml-dune` package does not ship.  Neither is needed for proofs:
`src/ecVersion.ml` uses only `Build_info.V1.version` and the relocation code
(`src/ecRelocate.ml`) uses `Sys.executable_name`, not the site mechanism.
`ci_check.sh` applies a minimal, commented patch that removes the two unused
library references and the site stanza; the `.ec` files themselves are
unpatched and run unchanged against a normal opam install.
