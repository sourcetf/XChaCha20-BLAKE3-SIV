# Security analysis: what is proven, what is assumed, and what would refute it

This document is the mathematical treatment of the construction. It has one purpose: to
separate the three kinds of statement this repository makes about itself, so that none of
them is read as another.

1. **Proven here, from explicit assumptions** — the reduction. Given the primitives are
   the PRFs they are believed to be, the composed scheme has the properties claimed, with
   the exact place where each assumption is used and the concrete loss at each hop.
2. **Assumed** — the PRF security of ChaCha20, HChaCha20 and keyed BLAKE3. Nobody can prove
   these; there is no proof of any ARX primitive of this size, and a document that blurred that
   line would be lying by structure rather than by sentence. (Through revision `v0.2` there was a
   seventh item here — L3.6, a statement the tag's layout added on top of those three; `v0.3`'s
   two-level tag removed it, so the assumed list is exactly the primitives' own.)
3. **Neither** — the implementation, the side channels, the fault models. Those are
   covered elsewhere (`README.md`, `SECURITY.md`, `tests/README.md`, and the tools under
   `tools/`), and nothing here should be read as evidence about them.

**What kind of document this is.** It is a specification, a reduction and a test
programme, written alongside the implementation rather than by an independent party. That
limits it in a way no amount of care removes: the reduction can be checked line by line
(which is the point of writing the assumptions as games and naming where each one
enters), and the preconditions can be — and are — enforced by tests, but "the author
checked their own composition" is not an audit. §7 lists what is mechanically pinned, so
a reader can see how much of the argument is enforced by something other than prose.
What has changed since the first revision is that independent readers *have* gone through
this document and the code, and what they found is in `CHANGELOG.md` (the collision bound
of §4.5, the two-time-pad consequence in §3, the L3.6 gap and its removal in `v0.3`, and a
`MADV_DODUMP` that was never called): that is evidence about the *document*, not independent
cryptanalysis of the design, and the distinction is the one this paragraph exists to keep.

The falsification programme is §5: every claim has a stated refutation, and the ones that
can be tested are tested. §4 is the part that answers "does composing these pieces create
new problems" — each hazard is enumerated, and each is either proved away, shown to be a
probability statement about secret values, or recorded as a residual with a number.

---

## 1. The construction

Let `{0,1}^*` mean finite byte strings, `‖` concatenation, `⟨n⟩₆₄` the 8-byte little-endian
encoding of `n`, and `X[a:b]` a range in the unit the surrounding expression uses — bits in
this section, bytes in §4.

**Domains.** `SUBKEY_DOMAIN = "XSIV"` (4 bytes), `DOM_PRE = "XSIV-PRE"`, `DOM_TAG = "XSIV-TAG"`,
`DOM_ENC = "XSIV-ENC"` (8 bytes each). All four are distinct fixed-width byte strings; §4.4 is
about why that matters and §7 about how it is enforced.

**Parameters.** Key `K ∈ {0,1}^256`, nonce `N ∈ {0,1}^192`, associated data `A ∈ {0,1}^*`,
message `M ∈ {0,1}^*` with `|A|, |M| ≤ 2^38`. Tag `T ∈ {0,1}^520`. Ciphertext `C = |M|` bytes.

**Primitives**, named for the analysis:

| Symbol | Primitive | Domain → Range |
| --- | --- | --- |
| `HC` | HChaCha20 (draft-irtf-cfrg-xchacha §2.2) | `{0,1}^256 × {0,1}^128 → {0,1}^256` |
| `CC` | ChaCha20 block function (RFC 8439 §2.3.2) | `{0,1}^256 × {0,1}^96 × {0,1}^32 → {0,1}^512` |
| `B3` | keyed BLAKE3, XOF mode | `{0,1}^256 × {0,1}^* → ({0,1}^8)^ℓ` for any `ℓ` |
| `KS` | ChaCha20 keystream from counter 0 | `{0,1}^256 × {0,1}^96 × ℕ → ({0,1}^8)^*` |

`KS(k, n, ·)` is the concatenation `CC(k, n, 0) ‖ CC(k, n, 1) ‖ CC(k, n, 2) ‖ …`.

**Derivation** (`derive_material`). With `N = N₁ ‖ N₂`, `|N₁| = 128`, `|N₂| = 64`:

```
subkey   = HC(K, N₁)
sn       = SUBKEY_DOMAIN ‖ N₂                     -- 96 bits, public
b0       = CC(subkey, sn, 0)                      -- 512 bits
b1       = CC(subkey, sn, 1)                      -- 512 bits (first 256 used)
k_in     = b0[0:256]    k_out = b0[256:512]    enc_seed = b1[0:256]
```

**Tag** (`derive_tag`), a 520-bit value, computed in **two levels**:

```
X = B3(k_in,  DOM_PRE ‖ N ‖ ⟨|A|⟩₆₄ ‖ ⟨|M|⟩₆₄ ‖ A ‖ M)[0:256]
T = B3(k_out, DOM_TAG ‖ X)[0:520]
```

**Per-message key and nonce** (`derive_enc`), from the *whole* tag:

```
(enc_key, enc_nonce) = B3(enc_seed, DOM_ENC ‖ T)    split 256 / 96
```

**Encryption** (`encrypt`): `C = M ⊕ KS(enc_key, enc_nonce)` truncated to `|M|`.

**Decryption** (`decrypt`): `M' = C ⊕ KS(enc_key(T), enc_nonce(T))`, then accept iff
`T = T(K, N, A, M')` — that is, the tag is recomputed over the *recovered* plaintext and
compared in constant time over all 65 bytes.

Two structural remarks that the rest of the document depends on:

* the tag is computed over the plaintext, and the message is encrypted *with a key derived
  from the tag*: this is the SIV construction (Rogaway–Shrimpton 2006), and the ciphertext
  is not a function of the message alone but of the whole quadruple;
* the tag is computed in **two levels** (the NMAC shape), and **no hash message contains `K`**:
  the inner hash absorbs the public context under `k_in`, the outer turns that digest into the
  tag under `k_out`. SIV does not require this, and it is what makes the tag's PRF/collision
  claim an ordinary keyed-BLAKE3 cascade (§3, Thm 2) rather than a key-dependent-input step. A
  single level with `K` in its input would bind the key more directly
but needs an assumption — L3.6 — that no reduction covers; §2.1 records the change. The
equal-material route is **not** closed here: all three separate derived
values (`k_in`, `k_out`, `enc_seed`) are, for a fixed nonce, functions of the single 256-bit
`subkey` (the 96-bit `sn` is fixed too), so it is a `2^128` subkey birthday in the
attacker-chosen game (§4.5/§4.10), not a structural win.

---

## 2. Assumptions

Each is stated as a game, because an assumption that cannot be written as one is not an
assumption, it is a hope.

> **Revision note (`v0.3`).** A sixth conjecture, **L3.6**, was part of this list through
> revision `v0.2`. It declared the correlation the single-level tag introduced: the master key
> both keyed the tag hash and appeared in that hash's input. Revision `v0.3` replaced the tag with
> a two-level (NMAC-shaped) construction in which **no hash message contains the master key**,
> which removes the correlation and with it L3.6. The node is kept in §2.1 and §2.2 below, marked
> as removed, because its separation is the record of *why* the change was made and because §2.3's
> non-redundancy argument was written against the six-conjecture set. The construction now rests
> on A1–A4 plus the hidden-key assumption A2′ and L3.1–L3.5 alone — of which
> L3.1–L3.3 are irreducible primitive conjectures and L3.4/L3.5 reduce to L3.3 (§2.1) —
> which is exactly what the primitives' own assumptions provide, with nothing added by the
> encoding. The commitment games add no new PRF conjecture: they use **A6**, the collision-
> resistance property of the maps Theorem 5 collides — including, for CMT-3, the
> 512-bit joint outer map, written **A6⁺**. Both ask for less than the PRF statements (no
> indistinguishability) and are stated separately for that reason.

> **Revision note (`v0.4`).** The opt-in `v0.4` revision derives the material from `K` with
> keyed BLAKE3 instead of HChaCha20. It does not use A2 or A2′ at all, and it does not use A1 for
> the material. The target commitment (the *second-key* event) varies the *key* of a keyed hash,
> so it rests on two BLAKE3 key-direction statements: the named **A7-tag** statement of §2 (the
> tag-map target instance) for the tag's `(k_out, X)` state, which is the **binding** object for
> every ciphertext length, and **A3′** (BLAKE3's hidden-key material second-key guard, stated
> immediately after A3) on the 512-bit `(k_in, k_out)` pair. A3′ is a complete route for the
> **empty** ciphertext at `2^-512` (there pair equality forces tag equality) and a formal guard,
> not a target route, once a message is present; the pair is the class A2′ occupies in `v0.3`,
> moved to BLAKE3. A3′ carries only the pair inequality; the 768-bit full-material inequality is
> dominated and is not assumed. The ordinary forgery term is unchanged key guessing (`K′ = K*`
> forges) and uses neither A3′ nor A7-tag. `v0.4` therefore has five named assumptions — A1, A3,
> A3′, A6 and **A7-tag** — versus `v0.3`'s five (A1, A2, A2′, A3, A6); the count does not fall,
> because HChaCha20's two key-direction statements are replaced by two BLAKE3 ones. It removes
> HChaCha20, not the key-direction assumption class. The attacker-chosen commitment games' tight
> CMT-3 statement uses A6's `O`-instance (A6⁺), exactly as in `v0.3`.

> **Revision note (`v0.5`).** The opt-in `v0.5` revision is `v0.4`'s direct derivation with the
> outer tag input changed to `DOM_TAG ‖ enc_seed ‖ X`. The material calls are the same three
> A3 calls, so the assumption list is unchanged (A1, A3, A3′, A6, and the named A7-tag
> statement, which is binding here); A3′ is the 512-bit material second-key guard and does not
> bind the target, because binding `enc_seed` means a pair match alone no longer produces the
> tag. Binding `enc_seed` removes
> the empty-message shortcut, but the 72-byte tag message is **two BLAKE3 blocks**, and the
> commitment target is set by the tag's effective state, not by the 65-byte output: the root
> output is `compress(CV₁, tail, c, |tail|, ROOT)` with a 256-bit `CV₁` and an 8-byte `tail`, so
> the target is **`2^-320` per candidate** (`2^-64` expected over the `2^256` key space)
> (§4.5, §4.13, `tools/tag_state.py`). The generic 320-bit-state collision birthday
> **`2^160`** is only an upper-bound term, not a reached CMT-3 attack cost (the
> single-ciphertext/message linkage keeps best known attacks far above it), so `v0.5`'s
> dominance is on the **target** axis (`2^-320` vs `v0.4`'s `2^-512`). **`v0.5` as
> implemented is dominated by `v0.4`** and does not achieve its goal; §4.13 records the
> one-block 64-byte repair, which is a wire-format change and is implemented separately as
> the opt-in `v0.6` revision (§4.14, §4.15), not by changing `v0.5`.
> Because the material is
> BLAKE3 rather than ChaCha20, `v0.5` also has **no second ChaCha20 counter-0 use**: the only
> ChaCha20 call is the message keystream, so §4.1's derivation/keystream coincidence does not
> exist in this revision. It is implemented behind the opt-in `v05` feature with the full v0.3
> entry-point set and the `ultra` witness; `v0.6` is the default (since the crate root's
> entry points moved to it) and `v0.3` is reachable at `v03::`.

> **Revision note (`v0.6` — the RFC seed-binding candidate).** The `v0.6` revision — the
> crate-root default — is `v0.5` with the repair §4.13 already described: the outer tag
> input is **exactly 64 bytes**, `T = B3(k_out, DOM_TAG ‖ enc_seed[0..24] ‖ X)`. One BLAKE3
> block, so the final compression sees the 256-bit key plus the 448 free block bits: a
> **704-bit state** against the 520-bit output. The tag is therefore **output-bound**:
> target `2^-520` per second key (`2^-264` expected over the `2^256` key space). Its
> attacker-chosen CMT-3 is **`≈2^256`**, not the `2^260` output birthday: a graded
> collision attack first collides `(k_out, enc_seed[0..24])` (448 bits, birthday `2^224`)
> and then matches the linked-message 256-bit inner digest `X` at `2^256`; it ties `v0.4`,
> while `2^260` is only the generic output-birthday upper-bound term. The
> assumption list is the same five as v0.5 (A1, A3, A3′, A6, A7-tag; **A7-tag** binds the tag
> target, while **A3′** is the 512-bit material second-key guard and is not a target route —
> a pair match alone does not produce the tag, which also binds `enc_seed[0..24]`). It binds only `enc_seed[0..24]` in the tag; the full
> 32 bytes key the KDF. Full v0.3 entry-point set, `ultra` witness, vendored-blake3 Rust
> model/KAT and Python vectors; §4.15 is its specification, §4.14 the revision selection.
> `v0.6` is the crate-root default; `v0.5` is retained as a tested stepping stone.

**A1 (ChaCha20 is a PRF / secure stream cipher).** For a uniformly random key `k`, the
function `(n, c) ↦ CC(k, n, c)` is indistinguishable from a uniformly random function
`{0,1}^96 × {0,1}^32 → {0,1}^512` by any adversary making a polynomial number of queries.
Equivalently, and in the form used below: for distinct `(k, n)` pairs the keystreams `KS(k,
n, ·)` are jointly pseudorandom.

*Status*: assumed. Best published cryptanalysis of ChaCha20 reaches a small number of
rounds; the 20-round function is a NIST/IRTF standard and the assumption is the standard
one. It is also assumed by every deployment of ChaCha20-Poly1305 and XChaCha20.

*Call sites — the scope the theorems actually consume.* `CC` is evaluated at exactly three
shapes in `v0.3`; the direct-derivation revisions `v0.4`/`v0.5`/`v0.6` use **only the
message-keystream shape**, because their material is keyed BLAKE3. Each is a distinct-point
multi-query use, and A1 is needed only on the shapes the revision evaluates:

| Shape | Points | Used by | Why it is a distinct-point use |
| --- | --- | --- | --- |
| material block 0 | `CC(subkey, sn, 0)[0..64]` | `v0.3` | one block at counter 0 |
| material block 1 | `CC(subkey, sn, 1)[0..32]` | `v0.3` | one block at counter 1 — a different point from the row above |
| message keystream | `CC(enc_key, enc_nonce, c)`, `0 ≤ c < ⌈|M|/64⌉` | `v0.3`, `v0.4`, `v0.5`, `v0.6` | distinct counters in one message (§4.6, `≤ 2^32` blocks); across messages `(enc_key, enc_nonce)` differs unless the tags are equal (Thm 3) |

Nothing is claimed about `CC` at any other `(key, nonce, counter)`. A1's full statement implies
these uses. For the RFC candidate `v0.6` (and for `v0.4`/`v0.5`) A1 is therefore a
**single-shape** assumption: counter-mode keystream under one `(enc_key, enc_nonce)` per
message, with no material-block claim at all. The narrowing matters at the audit level, because
it says the default construction's security rests on ChaCha20 only as a two-block material PRF
at fixed counters `{0, 1}` plus a counter-mode keystream, not on the block function at arbitrary
points — and the direct-derivation revisions drop even the two material rows.
`tools/reachable_tweaks.py` checks the call shapes from the source.

**A2 (HChaCha20 is a PRF).** For a uniformly random key `K`, the function `N₁ ↦ HC(K, N₁)`
is indistinguishable from a uniformly random function `{0,1}^128 → {0,1}^256`.

*Status*: assumed; same standing as A1, and it is precisely the assumption XChaCha20 rests
on when it uses HChaCha20 to extend the nonce.

*Scope.* Only distinct nonce prefixes `N₁ = N[0:16]` are queried — a repeated `N₁` is the same
point, not a new query — and only in the nonce direction, from the derivation. The
attacker-chosen commitment games do **not** use A2: their keys are chosen, which is why they are
stated under A6 instead.

**A2′ (hidden-key subkey preimage resistance of the derived map — `v0.3`).** Let `K*` be
uniformly random and unknown to the adversary, and let `N₁` be the 128-bit nonce prefix of the
ciphertext under attack. For an adversary making `q` offline evaluations of the derived map
`K ↦ HC(K, N₁)`,

```
Pr[∃ K′ ≠ K* : HC(K′, N₁) = HC(K*, N₁)] ≤ q/2^256,
```

and against `Q` hidden keys (the multi-key setting of §3) `≤ q·Q/2^256`. This one hidden-key
search statement is what the target commitment and Thm 4's key-guess term use.

Three things are deliberately **not** assumed, because nothing in the composition uses them:

* **No collision half.** The attacker-chosen key route *is* a collision in this map, but it is
  charged by A6's `D` instance (Theorem 5's `δ_D`, the 256-bit subkey collision at `2^128`), so
  A2′ says nothing about collisions. An earlier draft assumed both halves; the collision half was
  redundant with A6.
* **No adversarially chosen target.** The target game hides `K*`, so the value to be hit is the
  hidden key's subkey. A statement about *chosen* target values is strictly stronger and is not
  used here. (The one chosen-key target statement the document does use is on the *tag* map —
  A7's tag instance below — and it is dominated.)
* **No other `(key, nonce)` point.** Only the map the construction evaluates at the game's nonce
  prefix enters the bound; nothing is claimed about other nonces or about arbitrary keys.

A2 does **not** imply it, and the separation is sharper than the older alias argument: with a
public permutation `P`, the family `G(K, N) = P(K ⊕ N)` is a permutation in `N` for random `K` —
a PRF up to `q²/2^{n+1}` — yet one inversion of `P` recovers `K*` from a single derived value, so
even a *bijective* key-direction map can be trivially invertible. `tools/assumption_separation.py`
runs both families (the alias one still shows that the dropped collision half was public).

*Status*: assumed in this hidden-key preimage form — the minimum the target commitment needs, and
narrower than the earlier collision-and-preimage statement in all three ways above. The
per-candidate figure is `2^-256`, so over the whole `2^256` key space the expected number of
second keys is `≤ 1`; the random-function model's Poisson split (existence `≈0.63`, exactly one
`≈0.368`) is quoted for intuition, and that expected-count statement is the claim. It is stated
separately because the composition uses this map in a direction A2 does not cover.

**A3 (keyed BLAKE3 is a PRF).** For a uniformly random key `k`, the map `x ↦ B3(k, x)` with
the 65-byte output the tag consumes is indistinguishable from a uniformly random function into
`{0,1}^520`. The construction's shorter outputs — 32 bytes for the inner digest, 44 for the
key/nonce — are prefixes of the same XOF stream, hence truncations of that 65-byte output, and
add no separate assumption. A stronger form — PRF behaviour for every prefix of the XOF stream —
is not assumed: the construction consumes no prefix longer than the 65-byte tag, and nothing here
claims anything about output lengths beyond it.

*Status*: assumed, and the weakest of the three to state in the abstract: BLAKE3's PRF
claim is a design argument (the compression function keyed through its key words, with the
tree's chunk counters and the `CHUNK_END`/`ROOT` flags providing the domain separation
between internal nodes and the root), not a theorem, and tree hashing does not inherit the
Merkle–Damgård PRF proofs. There is no attack; there is also no proof, and this is the
place where the whole construction is most exposed to future cryptanalysis. The
*specification* under this assumption is machine-checked: `formal/Blake3.v` is a computable
model of the compression function, chunking, tree and extended output in all three modes,
`formal/Blake3Vectors.v` replays the official test vectors (every case up to 1025 bytes in
all three modes, plus 2048/4096/8192-byte trees in hash mode) against it with `vm_compute`, and
`formal/Blake3Struct.v` proves the widths the layout assumes (16-word compression output,
64-byte root blocks, the `output_wf` invariant). The kernel evaluates the model, so a
constant, schedule or tree-shape error fails the check. What remains assumed is the PRF
property itself, not the layout the analysis reasons about.

**A3′ (hidden-key material second-key guard of the B3 derived map — `v0.4`/`v0.5`/`v0.6`).** Let
`K*` be uniformly random and unknown, and let `N` be the nonce of the ciphertext under attack.
For `q` offline evaluations of the derived map
`K ↦ (B3(K, DOM_KIN‖N, 32), B3(K, DOM_KOUT‖N, 32), B3(K, DOM_SEED‖N, 32))`,

```
Pr[∃ K′ ≠ K* : (k_in′, k_out′) = (k_in, k_out)] ≤ q/2^512
```

Only the **pair** inequality is stated. Matching all three material values is a *stronger*
condition than matching the pair, so the pair bound already charges every full-material match;
the former 768-bit inequality is dominated and is not assumed here. The full-material
*collision* route is A6's `D` instance, not A3′. The same three omissions as A2′ apply: no
collision half, no adversarially chosen target, and no other nonce.

**Role — guard, not target.** A distinct candidate reproducing the real pair is *necessary* for
a material-derived second opening, but it is not in general *sufficient*: the tag must also
agree. For `v0.4`'s empty ciphertext, pair equality does force tag equality (`X` is the
empty-message inner digest and `enc_seed` is unused), so there A3′ gives a complete `2^-512`
route — and A7-tag's tag state gives the same `2^-512`. For a non-empty `v0.4` ciphertext, and
for `v0.5`/`v0.6`, pair equality does not fix the tag (the tag binds `X`, and in `v0.5`/`v0.6`
also `enc_seed`); there A3′ is a *guard*, not a target route, and the binding target statement
is A7-tag. In particular, `v0.6`'s pair guard is `2^-512`, which is **not** the target even
though it is numerically larger than the `2^-520` tag target: a pair match alone does not
produce the tag.

A3 does **not** imply it — A3 is an input-direction PRF statement for a uniformly random key,
while this is a key-direction search statement at a fixed input — and the same `P(K ⊕ m)` family
separates them (`tools/assumption_separation.py`). This is the direct analogue of A2′ for
BLAKE3, narrowed in the same three ways.

*Status*: assumed as the **material second-key guard** for `v0.4`/`v0.5`/`v0.6`. It is not used
by the target-commitment bound (A7-tag) nor by ordinary forgery (key guessing, `K′ = K*`), and
it is **not a key-recovery lower bound**: the real key always matches its own pair, so key
recovery remains key search at `2^256`. It is retained because it is a formal, independent
statement that the material derivation itself yields no distinct second key, and because it is
the complete `v0.4` empty-message route at `2^-512`. It is not a new primitive — BLAKE3 is
already the tag's primitive — but it is a separate assumption in the key direction, and it takes
exactly the place A2′ occupies in `v0.3`. `v0.4` therefore does **not** eliminate the
key-direction assumption class; it moves it from HChaCha20 to BLAKE3 and narrows it. What it
eliminates is the HChaCha20 primitive (A2 and A2′) entirely.

**A4 (the encodings are injective).** The map `(N, A, M) ↦ DOM_PRE ‖ N ‖ ⟨|A|⟩₆₄ ‖ ⟨|M|⟩₆₄ ‖ A ‖ M`
(the tag's inner-hash input) is injective, and the outer hash is applied to a fixed-width 32-byte
digest, so the composed tag input is injective too.

*Status*: **provable, proven by inspection, and machine-checked for arbitrary field lengths** —
see §4.4. `tools/encoding_injectivity.py` checks the source layout (8-byte prefix, 24-byte
nonce, two 8-byte little-endian lengths, then `A` and `M`) and proves the length-prefixed
concatenation injective with Z3 over arbitrary byte sequences, with the 8-byte little-endian
length encoding's injectivity proved separately over symbolic 64-bit values. `formal/Encoding.v`
proves the same cancellation argument in Coq, for an arbitrary byte type and any injective
fixed-width (8-byte) length code, so the list algebra rests on a kernel check as well. This is the one
assumption that is not about a primitive, and it is the one that is fully discharged here. (It is
also checked from the other side by Kani, see §7.)

**A6 (collision resistance of the maps the theorem uses — the commitment games' assumption).**
The commitment adversary outputs the keys and contexts it uses, so it knows every key; no
secret-key PRF statement applies. What Theorem 5 needs is that each map it collides is
collision-resistant as a *public* function: the inner digest `I` (256 bits), the 65-byte tag
`R` (bounded by its 512-bit root output block; the direct 520-bit collision is smaller), the
derived triple `D(c) = (k_in(c), k_out(c), enc_seed(c))` (in `v0.3` all three values are the
256-bit `subkey`'s output, so a `subkey` collision implies `D`; the 512-bit block-0 event — equal
`(k_in, k_out)` — is the alternative route, and equal keystreams/derived keys are a *consequence*
of `D`, not a separate object), and — for CMT-3 — the **joint outer map**
`O(c) = (k_out(c), I(c))` (512 bits). For a `q`-evaluation adversary, in the ideal model

```
δ_I(q) ≤ q²/2^257        δ_R(q) ≤ q²/2^513
δ_O(q) ≤ q²/2^513        δ_D(q) ≤ q²/2^257 + q²/2^513
```

(In `v0.5`/`v0.6`, whose tags bind seed material, the attacker-chosen map is seed-bound
and graded. For `v0.5`, a CMT-3 pair has different `enc_seed`, so the 832-bit
`(k_out, enc_seed, I)` instance cannot be hit; the generic `R` collision term is
`q²/2^321` (320-bit root state), an upper bound no known CMT-3 attack reaches. For `v0.6`,
`R(k_out, enc_seed[0..24], X)` has a generic 520-bit output-collision bound `q²/2^521`,
but the map is not a generic 704-bit random function: an attacker can first collide the
448-bit `(k_out, enc_seed[0..24])` at `2^224` and then match the linked-message 256-bit `X`
at `2^256`, giving a `≈2^256` CMT-3 attack tying `v0.4`; `2^260` is only the generic
upper-bound term and is not tight. `δ_I` is unchanged.)
This is not a PRF conjecture — it asks only that distinct inputs not collide, not that the
outputs be indistinguishable — but it **is** a sixth assumption, and the random-key PRF
statements above do **not** imply it: the commitment adversary chooses its keys, and collision
resistance with an adversary-known key is stronger in scope than pseudorandomness for one
uniformly random key.
It is weaker than a chosen-key PRF, and it is the minimum Theorem 5 needs. Theorem 5 is its only
consumer: the commitment games therefore survive a PRF failure that preserves collisions, and
fail only if the collision resistance itself fails.

*Scope, tightened for CMT-3.* A CMT-3 win requires `M₁ ≠ M₂`, while both decryptions accept the
same `T`. The KDF input is `DOM_ENC ‖ T`, so equal `enc_seed` gives equal `(enc_key, enc_nonce)`
and equal keystreams, hence `M₁ = M₂`. Therefore every CMT-3 pair has `enc_seed₁ ≠ enc_seed₂`,
and the **`O` collision resistance — which only CMT-3 uses — is assumed only over pairs with
different `enc_seed`**. That is a strictly smaller event than "all `O` collisions": an
`enc_seed`-equal `O`-collision is CMT-1, not CMT-3 (the lemma tool checks that direction). The
excluded subset is a `2^-256` fraction of the `2^-512` per-pair event, so `δ_O ≤ q²/2^513`
stands. The tag map `R` is also used by CMT-1, so it stays stated over all pairs; write `R_≠` for
its different-`enc_seed` subset, the only part CMT-3 uses. `R_≠ ⊆ R`, so
`δ_{R_≠} ≤ δ_R ≤ q²/2^513`: CMT-3's bound charges the larger event and remains valid, while
CMT-1's unaffected.

*Status*: assumed in the chosen-key collision form (the adversary knows the key); the random-key
PRF statements above do not
imply it (the adversary chooses the keys), though it is weaker than a chosen-key PRF. There is
no known collision attack on keyed BLAKE3, HChaCha20 or ChaCha20 at these output sizes. The joint
`O`-instance is **not** implied by the two 256-bit marginals, which is why `O` is listed
explicitly: the CMT-3 case `O₁ = O₂` is a collision of their 512-bit pair, and two
collision-resistant marginals can be equal (`O = (H, H)`); `tools/joint_collision_separation.py`
is the finite witness. The older target-resistance A7 is retained below only as history; it is
not assumed and is no longer needed for the upper bound.

**A6⁺ (alias for the `O`-instance of A6, not a separate assumption).** Where the text writes
A6⁺ it means the collision-resistance statement above for the 512-bit map
`O(c) = (k_out(c), I(c))`, over pairs with different `enc_seed`. It is the same property on a
wider map, not a stronger kind of conjecture: the ideal model makes `O` a 512-bit random
function on different-material contexts, so the instance holds there, while
`tools/joint_collision_separation.py` shows the marginals do not imply it. It is
collision-only, not target resistance. In `v0.5` and `v0.6` a CMT-3 pair always has different
`enc_seed`; the tag binds seed material, so the relevant outer map is seed-bound and the
`O`-instance is not a generic 512/704-bit object. **In `v0.5` the `O`-instance is not used:**
the 832-bit `(k_out, enc_seed, I)` input cannot be collided by a CMT-3 pair, and the
remaining 320-bit root-state `R` bound `δ_R ≤ q²/2^321` is only a generic upper bound, not
a reached attack cost. **In `v0.6` the generic 520-bit output `R` bound `q²/2^521` is an
upper-bound term only:** the seed-bound outer map is graded, and the staged collision attack
of §4.15 (448-bit `(k_out, enc_seed[0..24])` birthday at `2^224`, then linked-message 256-bit
`X` target at `2^256`) ties `v0.4` at `≈2^256`; A6⁺ as a generic 704-bit `O`-collision
assumption does not hold at that cost and is not used that way.

**A7 (chosen-key target resistance — historical, *not* assumed).** Fix a target
`x* ∈ {0,1}^256`. An adversary may make `q` queries `(k_i, m_i)` with keys of its choice and
wins if some `B3(k_i, m_i) = x*`. A7 states that every such adversary wins with probability at
most `q/2^256`. It is strictly stronger than A6: `tools/gap_separation.py`'s toy family
(`F(0,x) = x`, independent random permutations elsewhere) has birthday-only cross-key
collisions and no within-key collisions — so A6 holds — yet every target is hit in one
evaluation under key 0, so A7 fails. A3 does not imply A7 either: a PRF may have a hidden
trapdoor that finds a preimage of a chosen output, and the PRF game does not test that.
A7 was introduced when the CMT-3 bound was stated with the 256-bit marginals alone: under that
analysis the different-message fixed point would have needed chosen-key target resistance to
reach `2^256`. The refined bound uses A6's 512-bit `O`-instance (A6⁺) and closes the upper
bound at `2^256`
(§4.5), so A7 is not needed for the security statement; it is kept because the separation is
real and because it is the property an alternative lower-bound route would use.

**The one A7-shaped statement the document does use (the tag instance).** In the *target* game
the adversary may test candidate keys offline against the published tag, so a candidate whose
derived material does not match the hidden key's can still be accepted if its own tag computation
hits the given 65-byte `T`. That event is a chosen-key preimage of the *tag map* at the game's
`(N, A, C, T)` — write it **A7-tag**. Its per-candidate probability is **not** `2^-520`: the tag
is a function of an *effective state* `h` (§4.5), and a candidate reproduces `T` by matching that
state (cost `2^-|h|`) or the whole output (cost `2^-520`), so the easier of the two sets the
bound: `2^-256` for `v0.3` (everything is a function of the 256-bit subkey), `2^-512` for
`v0.4`, `2^-320` for `v0.5`, and the output-bound `2^-520` for `v0.6`. In `v0.3` the tag route
is *dominated* by the `2^-256` subkey route; in `v0.4` the two routes coincide at `2^-512`; in
`v0.5` the state route `2^-320` is the binding bound; in `v0.6` the 704-bit state exceeds the
output, so the output collision is the binding bound. In `v0.3` the `subkey` preimage inside A2′
bounds the target and this tag route is only an alternative; in `v0.4`/`v0.5`/`v0.6` the
tag-state route **is** the binding one (`2^-512`/`2^-320`/`2^-520` per candidate), so those
revisions carry A7-tag alongside the A3′ guard. A3′ alone gives the 512-bit pair (`2^-512`) and
is a complete route only for `v0.4`'s **empty** ciphertext; it does not fix the tag once a
message is present, and in `v0.5`/`v0.6` the tag also binds `enc_seed`. A7-tag is therefore the
binding target statement in all three revisions, and in `v0.6` the `2^-512` pair guard is **not**
the target despite being numerically larger than the `2^-520` tag target: a pair match alone
does not produce the tag.
The *fresh*-tag forgery — the adversary chooses `T` instead of being given a real one — remains
`2^-520`, because a random 520-bit `T` is unlikely to be in a smaller image at all.

**A5 (standard model, with the quantum rows pinned to their own model).** No related-key or
nonce-respecting-only claims are made here. The classical bounds are stated in the standard model
with classical oracle access to the primitives. The two quantum rows are stated in the **quantum
random-oracle model** — the adversary may query the idealized primitive in superposition — because
that is the model in which Grover (`2^128` on the 256-bit key) and BHT (`≈2^85` collisions in a
256-bit state, and it additionally needs large quantum-addressable memory) are the bounds. The two
models are not combined: a quantum row is the quantum-oracle bound for the same event, not a claim
that the classical `q²` terms carry over, and no reduction in this document mixes them. No
post-quantum claim is made for the wide tag (§4.5 explains why the 256-bit state caps the quantum
collision bound regardless of tag width). The single-level construction also
declared one *correlation* — the master key both keyed the tag derivation and appeared in the
tag's input — as L3.6. The two-level tag removes it (NMAC-shaped) and no
hash message contains the master key, so the tag/encryption assumptions are A1–A4; the target
key-commitment statements additionally use A2′; the attacker-chosen commitment games use A6,
including its `O`-instance A6⁺ (Theorem 5). §2.1 keeps L3.6 and its separation as the
record of *why* that revision was made.

**Multi-key and multi-target — stated once, so no theorem has to hide it.** A1–A3 are single-key
statements ("for a uniformly random key"); A2′/A3′ already carry their multi-key forms
(`q·Q/2^256`; `q·Q/2^512` or `q·Q/2^768`); A6 is per key, because the commitment games output the
keys themselves. The `Q`-device figures in §3's multi-key section are the standard union bound over
independent keys — `Adv_multi ≤ Q·Adv_single` — applied to the theorems as written, not a separate
assumption: no reduction crosses keys. The multi-*target* direction (an adversary content to break
any one of `Q` keys pays `2^256/Q`) is a cost statement about key search, not an assumption, and
it is why the README quotes a per-key strength. Collision/birthday terms do not divide by `Q`:
they too are per key, because a cross-key tag collision derives different keystreams (§3's
multi-key section), so `Q` multiplies the `q²/2^257` term rather than dividing it.

### 2.1 The assumption tree, layer by layer

Numbering the assumptions A1–A4 plus A2′ and A6 (with A5 a standard-model scope statement;
A6 is the collision-resistance assumption on the maps the theorem uses (the adversary knows the
key), not a PRF conjecture) is not enough to audit a
composition: each of those has to be
pushed down until it rests on something that cannot be pushed further — a theorem with a
proof and a citation, or a conjecture about a primitive that nobody has proven. This is that
tree. Every node names its own falsifier, and no node is left as "it's standard".

```
L0  the claim:  MRAE/DAE security of the AEAD                    (§3 Thm 4)
     |
L1  proven composition theorems (no assumption at this level)
     |-- L1.1  SIV/DAE: PRF tag + IND-CPA IV-based encryption => secure
     |         (Rogaway-Shrimpton, EUROCRYPT 2006; MRAE form: Namprempre-Rogaway-Shrimpton,
     |          EUROCRYPT 2014)
     |-- L1.2  ...and its "per-message key derived from the tag" variant, which is what this
     |         construction does (Gueron-Lindell, CCS 2015 / RFC 8452, §4)
     |-- L1.3  the standard reductions used at the joints:
     |         * PRF => collision resistance (q^2/2^s, where `s` is the size of the *state*
     |           the output is a function of -- for an XOF that is the chaining value, not
     |           the output width, see §4.5)
     |         * PRF output splitting: the halves of one PRF output are jointly pseudorandom
     |         * cascade: a PRF keyed by a PRF output is a PRF
     |         * counter-mode encryption from a PRF (a stream cipher is IND-CPA if its block
     |           function is a PRF at distinct counter values) — machine-checked as an exact
     |           reduction, no loss: `formal/easycrypt/Stream.ec`
     |         * one-time-pad with pseudorandom keys
     |
L2  lemmas proved in §3 from L3 (this document's own contribution)
     |-- Thm 1  the key material (k_in, k_out, enc_seed) is a PRF of the nonce up to
     |            the 256-bit subkey-collision event (128-bit collision level)
     |-- Thm 2  the tag is a PRF of (N,A,M) up to the 256-bit inner-digest collision
     |            event, hence 128-bit collision security in the worst case; key-committing
     |            (target) under A2′
     |-- Thm 3  distinct tags => independent (enc_key, enc_nonce)
     |-- A4      the encoding is injective       (proved; machine-checked by encoding_injectivity.py and formal/Encoding.v)
     |-- the counter lemma: no counter value repeats in one message (§4.6)
     |-- the acyclicity lemma: the dependency graph is a DAG  (§3, after Thm 4)
     |-- the two structural separation lemmas                   (§4.10)
     |
L3  primitive-level conjectures -- each one a statement about an object, not a mode
     |-- L3.1  CC(k, n, c) = P(k,n,c) + (k,n,c) is a PRF in (n, c) for random k
     |         [ChaCha20 = counter-mode + Even-Mansour-style feed-forward over the
     |         20-round ARX permutation P]
     |-- L3.2  HChaCha20 = trunc(P(x)) is a PRF in the nonce for random k
     |         [the *same* permutation, no feed-forward, 8 of 16 words]
     |-- L3.3  the BLAKE3 compression function, keyed through its key words with the
     |         KEYED_HASH flag, is a **tweakable** PRF in
     |         `(block, counter, block_len, flags)`: for a uniformly random key, the
     |         map from the full compression input to its 64-byte output is
     |         indistinguishable from a random function, jointly over distinct
     |         tweaks. At a fixed tweak this is the message-block PRF; the joint
     |         statement is what the tree and XOF reductions use (see below).
     |         Assumed only on the reachable tweak set of this construction --
     |         chunk counters <= 2^29, XOF counters <= 1, keyed-mode flags
     |         (scope paragraph below; checked by tools/reachable_tweaks.py)
     |-- L3.4  the BLAKE3 tree preserves PRF-ness: the root node's output is a PRF
     |         [reduced to L3.3 + Lemma T in §2.1; a proof sketch, this document's own]
     |-- L3.5  the BLAKE3 XOF keeps that property past the first output block
     |         [reduced to L3.3 in §2.1: successive output blocks are distinct points]
     |-- L3.6  [REMOVED in revision v0.3] for a uniform `K`, the map
     |         `(N, A, M) ↦ B3(D(K, N), P ‖ K ‖ S)` was a PRF, where `D(K, N)` was the
     |         derived hash key (`mac_key`) and the *scheme* inserted the secret `K` between
     |         a fixed prefix `P` (`DOM_TAG`) and the caller-chosen suffix `S`
     |         (`N ‖ ⟨|A|⟩ ‖ ⟨|M|⟩ ‖ A ‖ M`): the input was a function of the key, a shape
     |         the black-box PRF game does not model and no reduction from L3.3 reaches.
     |         The single-level tag needed it because `K` was in the tag's input; the
     |         two-level tag v0.3 uses has no hash message containing `K`, so the node is
     |         gone. Kept here, with its separation below, as the record of the change
     |
L4  implementation properties (constant-time, no reachable panic, wipes, counter range)
     -- out of scope here; README and tests/README cover them
```

**Why L3.1 and L3.2 are two conjectures and not one.** They are statements about the same
permutation, and it is tempting to think the first implies the second. It does not, and the
literature is the reason: the feed-forward construction `P(x) + x` is a PRF up to the birthday
bound (that is the Even–Mansour story, and it is *false* beyond it), while a truncated
permutation output is not a PRF at all in general — it can be distinguished by collision
counting once more than `2^(output/2)` outputs are available. The two modes have different
proofs, different bounds and different failure modes, so a construction that uses both needs
both. (XChaCha20 needs both, which is why the pair is standard practice rather than a
corollary of anything.)

**Why A2 does not imply A2′ — a separation, not only a caveat.** A2′ is the hidden-key subkey
preimage statement of §2, and A2 does not imply it. The sharpest counterexample needs no planted
collision at all: let `P` be a *public* permutation on `n` bits and define `G(K, N) = P(K ⊕ N)`.
For a uniformly random `K`, `N ↦ G(K, N)` is a permutation of the nonce space — a PRP, hence a
PRF up to `q²/2^{n+1}` — so A2 holds. But the key direction is the same permutation: from one
derived value `v = G(K*, N₁)` the adversary computes `K* = P^{-1}(v) ⊕ N₁` in a single public
inversion. So a *bijective* key-direction map gives no one-wayness at all, and no black-box
reduction from A2 to A2′ exists. The older alias construction (`G(k0, ·) = G(k1, ·)`, with the
nonce-direction marginal a random function up to `2^-256`) still shows that the *collision* half
the document used to assume is public — which is why that half is now dropped and the
attacker-chosen key route is charged by A6's `D` instance instead. `tools/assumption_separation.py`
runs both families. The v0.4 alternative in §4.11 removes A2′ — and A2 — by deriving the
tag/keystream material from `K` directly, and is implemented behind the opt-in `v04` feature; but
it replaces the key-direction assumption with **A3′**, the same hidden-key second-key guard
restricted to the 512-bit pair on BLAKE3's derived map (the same `P(K ⊕ m)` separation applies),
so the assumption class persists — narrowed in the same three ways, and narrowed again by
dropping the dominated 768-bit inequality — and `v0.3` (now reached at `v03::`) keeps the
HChaCha20 form, while the default `v0.6` derives the material directly from `K` and so
removes A2/A2′ entirely (§4.15).

**Why L3.4 is not inherited from Merkle–Damgård results.** There are real theorems that an
iterated hash built from a PRF compression function is a PRF — Bellare–Canetti–Krawczyk for
HMAC/NMAC is the canonical one — but they are about *sequential* iteration. A tree is not
covered. What supports L3.4 here is structural: every node of a BLAKE3 tree is a keyed
compression with a distinct, injectively-encoded input (chunk counter, block index, length,
and the CHUNK_START/CHUNK_END/PARENT/ROOT flags), so two distinct messages cannot produce the
same node input except by colliding inside the compression function itself. That is an
argument rather than a citation, and BCK cannot be pointed at it; so, because it is the one
place in this tree where the document leans on a structural fact rather than a theorem, the
argument is written out as an actual reduction below.

**The reduction: L3.4 follows from L3.3 plus the tree's injectivity.** Two ingredients, one
structural and one primitive-level.

* **Lemma T (node-input injectivity).** In one keyed BLAKE3 tree over an input `M`, every
  compression call sits at a *distinct point* of the compression function's domain — a distinct
  `(block, counter, block_len, flags)` — unless two chaining values in that tree collide.
  *Proof, by cases; inspection-level, the same kind of statement as A4. The case table and a
  width-parametric Z3 encoding are machine-checked by `tools/tree_injectivity.py` (§7): the
  finite bit-vector check and an uninterpreted-sort copy prove the same implication for every
  width.* (i) Within a chunk the
  blocks chain sequentially, and only the first and last carry CHUNK_START/CHUNK_END, so two
  blocks of one chunk share a compression input only if a chaining value repeated — a CV
  collision. (ii) Different chunks carry a different `counter`. (iii) A parent carries `PARENT`,
  which no chunk block has, and `ROOT` marks the root, so parent and chunk calls never coincide.
  (iv) Two parents share an input only if their `(left_cv, right_cv)` pairs are equal — again a
  CV collision. ∎

* **Theorem (L3.4, from L3.3 + Lemma T).** For a uniformly random key `k`, `M ↦ root_output(k, M)`
  is a PRF, with loss `q_c · Adv^{L3.3} + q_c²/2^257`, where `q_c` is the number of compression
  calls whose chaining value is *not* the master key (the cascade blocks of each chunk after its
  first) plus the tree height (a conservative count for the parent levels): for the largest input
  (`2·MAX_MSG_SIZE + 48` bytes, since `A` and `M` are each capped at `MAX_MSG_SIZE` and the head
  adds 48), `q_c ≤ (2·MAX_MSG_SIZE + 48)/64 + depth ≤ 2^33 + 28`.
  *Proof sketch (hybrid, bottom-up).* (1) The first block of every chunk and every parent compress
  with the master key as the chaining value; by Lemma T their inputs are at distinct points — the
  first blocks by the chunk `counter` and `CHUNK_START`/`CHUNK_END`, the parents by their message
  blocks, the two child CVs — so **one** multi-query L3.3 application replaces all of them with
  uniform. (2) The later blocks of each chunk use the previous CV as their key. Once the previous
  output is uniform, each is a fresh L3.3 application; there are `q_c - depth` of them (a cascade),
  and the hybrid pays one advantage per call. (3) The parents at all levels share the master key
  and the parent `(counter, block_len, flags)`, with distinct message blocks; one multi-query
  application covers all of them, so charging one per level (`depth`) is conservative. A parent's
  input `left_cv ‖ right_cv` is a CV collision only if two parents share a message, charged
  `q_c²/2^257` (256-bit CVs). (4) After the root the output is uniform, so the real and ideal trees
  are indistinguishable up to the accumulated terms. ∎

**Why L3.3 must range over the tweak, not only the message block (a corrected statement).**
Steps (1), (3) and (4) apply one multi-query L3.3 argument across calls whose `counter` (and, for
the root, `flags`) differs: the first block of each chunk carries its chunk counter, the parents
share counter 0 but differ from the chunks' first blocks, and the XOF's successive output blocks
carry `counter = 0, 1, 2, …`. A statement that is only a PRF in the message block at a *fixed*
tweak does not compose across those calls, and the difference is not cosmetic. Take any random
function `H` and define the toy family `F_c(k, b) = H(k, b) xor c`. For every fixed `c`, `F_c` is
a PRF with *exactly* the same distinguishing advantage as `H` (a public constant xor changes
nothing). But across `c = 0` and `c = 1`, two queries on the same block satisfy
`F_1(k,b) = F_0(k,b) xor 1` with probability 1, whereas two independent random functions satisfy
it with probability `2^-n`; a two-query distinguisher wins with advantage `1 − 2^-n`. The tree can
place the same first block in two chunks, and the XOF queries successive counters, so the
message-block-only statement is genuinely insufficient for L3.4/L3.5. L3.3 is therefore stated
over the full compression input `(block, counter, block_len, flags)` — the domain BLAKE3's design
already separates by counters and flags, so this is the same primitive conjecture in its correct
form, not an extra assumption. `tools/tweak_separation.py` is the finite witness of the
separation between the two statements; it says nothing about BLAKE3 itself.

**Reachable tweaks — the scope L3.3 is assumed on.** The statement is needed only for the tweaks
keyed BLAKE3 actually emits in this construction, and the assumed set is strictly smaller than the
full `(block, counter, block_len, flags)` domain:

* **`counter`.** The inner hash's input is a 48-byte head plus `A ‖ M`, and each of `A` and `M`
  is separately bounded by `MAX_MSG_SIZE`, so the largest keyed-BLAKE3 input is
  `2·MAX_MSG_SIZE + 48 = 2^39 + 48` bytes: at most `2^29` chunks, i.e. chunk counters `≤ 2^29` —
  a tiny fraction of the 64-bit counter field. Parent nodes use counter 0; the root XOF output
  block is 0 or 1 (65-byte tag) and 0 only for the 44-byte KDF and the 32-byte material/digest. No
  reachable input has a chunk counter above `2^29`, and no XOF counter above 1.
* **`block_len`.** 64 for every block except the last of a chunk, which is shorter; zero-length
  inputs are never hashed (every input carries an 8-byte domain prefix).
* **`flags`.** `KEYED_HASH` combined with the positional bits the tree emits — `CHUNK_START`,
  `CHUNK_END`, `PARENT`, `ROOT` — so at most 16 values; the unkeyed-mode flags are unreachable.
* **`block`.** The message block, which L3.3 ranges over anyway. The domain prefixes
  (`DOM_PRE`/`DOM_TAG`/`DOM_ENC`, and `DOM_KIN`/`DOM_KOUT`/`DOM_SEED` in `v0.4`/`v0.5`/`v0.6`) are message
  bytes, not tweak bits, and the three call shapes differ in their message.

So nothing is assumed for chunk counters `> 2^29`, XOF counters `≥ 2`, or flags outside the
keyed-mode set. `tools/reachable_tweaks.py` re-derives this set from the source constants
(`MAX_MSG_SIZE`, `TAG_LEN`, the 44-byte KDF and 32-byte digests) and fails if a future change
widens it, so the scope cannot drift silently (§7).

So L3.4 is **not a separate primitive conjecture**: it is L3.3 applied to a tree, with Lemma T as
the only construction-specific input. The non-redundancy table in §2.3 is consistent with this and
not contradicted by it — it shows L3.3 *alone* does not imply L3.4, because a *different* root
assembly (one that ignores half a child) still satisfies L3.3 while defeating injectivity; Lemma T
is exactly the hypothesis BLAKE3's own assembly supplies. **L3.5 reduces the same way**: the
successive XOF output blocks are the root compression at `counter = 0, 1, 2, …`, distinct points
by construction, so the whole multi-block stream is one multi-query L3.3 application.

**Two honest caveats, so the reduction is not read as more than it is.** First, this is *this
document's* argument, not a cited or peer-reviewed theorem — BCK covers sequential iteration and
says nothing about a tree, so what is offered is a proof sketch with its kernel named (Lemma T);
the nodes stay on the conjecture list until an independent party checks the sketch. Second, the
loss counts the chunk's later blocks (the cascade) and the parent levels: `q_c` calls, not a
single advantage and not merely the tree height. At `q_c ≈ 2^33` the term is `2^-223` and the CV
birthday `2^-191`, both negligible next to the tag's `2^128` collision, so the qualitative
reduction and the headline are unchanged; an earlier count of `depth` missed the sequential
blocks. The irreducible primitive conjectures are therefore **L3.1, L3.2 and L3.3**; L3.4 and
L3.5 are reductions, and A4 is proved outright.

**Would more rounds help? No, for two independent reasons.** An auditor's natural reading of
A3 ("BLAKE3 uses 7 rounds where BLAKE2s uses 10") is that the primitive is under-margined and one
could simply add rounds. It does not work here. (i) **The bounds this construction is limited by
are not the round count.** Forgery is `2^256` because the key is 256 bits, and collisions are
`2^128` because the output is a function of a 256-bit chaining value (§4.5); neither number moves
when the compression function gets slower or longer-round, because neither is set by the rounds.
More rounds cannot, e.g., turn a 128-bit collision bound into a 160-bit one — the CV is still 32
bytes. (ii) **There is no such primitive to switch to.** "BLAKE3 with more rounds" is not BLAKE3;
it is an unanalyzed bespoke variant, and A3 is defensible *precisely because* it is a standard
primitive that outside cryptanalysts have attacked. A 10-round re-parameterisation would trade the
one body of evidence that supports L3.3 for a construction with none, which is a strict loss of
assurance. What *would* matter is a full-round distinguisher for BLAKE3 as specified — that is the
stated falsifier of L3.1–L3.3 (§5.2, item 1), and it is a break of the primitive, not something a
caller can pre-empt by adding rounds. A deployment that genuinely wants a different margin wants a
*different, independently analyzed* primitive (SHA-3/KMAC, or SHA-512), not a tweaked BLAKE3 — and
that is a wire-format change with its own performance and analysis story, which is a revision
decision rather than a hardening one.

**Why L3.6 was an assumption of its own, and what removed it.** This subsection is kept because
it is the record of a design change: revision `v0.3` replaced the single-level tag with a
two-level one precisely to delete this node, and the separation below is the reason that was a
fix rather than a preference.

First, the statement, because the obvious phrasing of it is not well posed. "The tag is a PRF in
`K`" cannot mean a PRF whose inputs the adversary chooses, since the input contains `K` and the
adversary does not know it. What the single-level tag's reduction needed — and what L3.6
asserted — was the game the theorems used: `K` is drawn uniformly, the adversary chooses
`(N, A, M)`, *the scheme* builds the byte string `DOM_TAG ‖ K ‖ N ‖ ⟨|A|⟩ ‖ ⟨|M|⟩ ‖ A ‖ M` with
the secret inside it, and the output `T = B3(D(K), ·)` must be indistinguishable from a uniformly
random function of `(N, A, M)`. The distinguishing feature of this game, and the reason it is not
L3.3, is that the *key* of the hash and a 32-byte *substring of its input* were two correlated
functions of one secret — the key-dependent-input setting, the cousin of KDM.

It looks like it should follow from L3.3, and it does not. L3.3 is the statement that
`x ↦ B3(k, x)` is a PRF for a key `k` drawn uniformly **and independently of the input**; there
the key was derived from the very value the input contained. The reduction that would close the
gap cannot be written down: it would have to hold `D(K)` as the challenge key of the PRF game
while *placing `K` in the query string*, and the input would have to contain the preimage of a
value the reduction is not given. (Concretely: the reduction's oracle is `B3(k*, ·)` with `k*`
uniform and unknown; to answer a query it must build `D(K) ‖ … ‖ K ‖ …`, which needs `K`, and
`D` is not invertible without `K`.)

What a separation can show here is narrower than it may appear.
Take any keyed hash `B3'` that is L3.3-secure but *notices* its input: `B3'(k, x) = 0` if `k`
occurs in `x`, and `B3(k, x)` otherwise. For a fixed query string that function is still a PRF —
the bad event is that the key occurs anywhere in `x`, at most `|x|` starting positions, so it
costs at most `|x|·2^-256` per query (`≈ 2^-218` at the `2^38`-byte message limit) — and yet the
composed map `K ↦ B3'(K, P ‖ K ‖ S)`, where the *same* secret keys the hash **and** appears in
its message, is the constant zero function: distinguishable from random by a single query. That
separates the **key-dependent-input shape** from L3.3, and no black-box reduction reaches that
shape.

It does **not** separate the `v0.2` tag's composed map, which is the shape L3.6 concerned.
`v0.2` keyed the hash with `mac_key = D(K, N)` while the message held the **master** `K`, so
`D(K, N)` occurring in the message is itself a negligible event, and `K ↦ B3'(D(K), P ‖ K ‖ S)`
is *not* the constant zero function — with this `B3'` it is the actual `v0.2` map up to that
negligible event, so the example exhibits no distinguisher for it. The gap L3.6 names therefore
rests on the reduction-impossibility argument two paragraphs above — the reduction would have to
hold `D(K, N)` as the challenge key while placing `K`, whose image it is, in the query — rather
than on this separation. That argument is heuristic (a reduction cannot be *written*, not a proof
that no distinguisher exists), and `v0.3` removed the construction instead of resolving it.

**How the two-level tag removes it.** The `v0.3` tag is

```text
X   = B3(k_in,  DOM_PRE ‖ N ‖ ⟨|A|⟩ ‖ ⟨|M|⟩ ‖ A ‖ M)          (the inner hash)
tag = B3(k_out, DOM_TAG ‖ X)                                   (the outer hash)
```

In **both** calls the message is a value a reduction can construct: the inner message is public,
and the outer message is the inner digest, which a reduction that has idealised `k_in` (a standard
PRF step at a distinct point, not key-dependent) can compute. Neither call has a secret in its
message, so the key-dependent-input shape is gone, Thm 2's hybrid (i) is the ordinary PRF step,
and the node is deleted. The price the single level paid for its input-side binding — this
assumption — is not paid here, but neither is the route that binding closed: the three separate
derived values are jointly pseudorandom yet, for a fixed nonce, all functions of the single
256-bit `subkey`, so the equal-material route is a `2^128` subkey birthday rather than a structural separation
(§4.5/§4.10, and the §2.3 non-redundancy row).

**What supports the replacement is structural, and it is a stronger statement than the design
argument the single level rested on.** BLAKE3's keyed mode still puts the key words in the initial
state and admits message words only through the round function, but the two-level construction no
longer needs that property to be more than L3.3: it is exactly the NMAC shape, whose PRF security
from a PRF compression function is the standard cascade argument (L1.3), and — unlike HMAC on a
tree hash — it never relies on a theorem about iteration (the outer call is a single short
message; L3.4 covers the inner one).

**What each use of a primitive consumes.**

| Use | Consumes | Because |
| --- | --- | --- |
| `subkey = HC(K, N₁)` | L3.2 | truncated permutation output, keyed by `K` |
| `(k_in, k_out) = CC(subkey, sn, 0)[0..64]` | L3.1 | feed-forward block function, counter 0 |
| `enc_seed = CC(subkey, sn, 1)[0..32]` | L3.1 | the same block function at counter 1 (a distinct point) |
| `X = B3(k_in, DOM_PRE ‖ …)` | L3.3 (and L3.4, = L3.3 + Lemma T) | keyed compression and tree over the public context |
| `T = B3(k_out, DOM_TAG ‖ X)` | L3.3, L3.5 | keyed compression, single short message, 65-byte XOF output |
| `(enc_key, enc_nonce) = B3(enc_seed, …)` | L3.3, L3.5 | keyed compression, 44-byte XOF output |
| `C = M xor KS(enc_key, enc_nonce)` | L3.1 (via L1.3's counter-mode reduction) | distinct counters per block, §4.6 |

No row consumes L3.6, because the construction no longer contains a hash whose key and whose
message share the master key.

**Falsifiers, per node.** L3.1: a distinguisher for ChaCha20's block function (published
cryptanalysis reaches 7–8 of 20 rounds; a full-round distinguisher would falsify it). L3.2: a
distinguisher for HChaCha20 (no published attack beyond the same reduced-round results). L3.3:
a PRF distinguisher for keyed BLAKE3 — the BLAKE2/BLAKE3 literature has boomerang and
rotational attacks on *reduced* rounds only. L3.4: a collision or a PRF distinguisher that
exploits the tree (this would be a structural attack on BLAKE3, and none is known). L3.5: an
XOF distinguisher past the first output block (the output counter is part of the root
compression's input, so this reduces to L3.3/L3.4). **L3.6 (removed)**: its falsifier was any
distinguisher for the composed map `K ↦ B3(D(K), … ‖ K ‖ …)` that was *not* a distinguisher for
`x ↦ B3(k, x)` at a fixed input — a concrete exploit of the key also appearing in the message.
The separation above showed such distinguishers exist for the key-dependent-input shape (the same
secret keying the hash and occurring in its message); the `v0.2` map itself (keyed by `D(K, N)`,
containing `K`) rests on the reduction argument above, not on that example. That is why the node
was treated as a real assumption and why `v0.3` removed it rather than keeping it; no such
structure is known in BLAKE3. A4 (the encoding) is not a conjecture: it is proven in §4.4.

**The honest bottom line.** Every tag/encryption claim in this document rests on **L3.1, L3.2
and L3.3**; the target key-commitment statements additionally rest on **A2′**, the hidden-key
subkey preimage statement of §2, and the attacker-chosen commitment games on **A6**, the
collision-resistance assumption on the maps those games collide (the adversary knows the key).
There is no proof of
any of them, and no test in this
repository — or any other — can establish them, because they are statements about the
infeasibility of computation. What the remainder of the document does is make sure that *nothing
else* is assumed. Three irreducible PRF conjectures — one per primitive — plus A2′
(hidden-key key-direction preimage) and A6 (chosen-key collision resistance over the maps used,
including the 512-bit joint outer map `O`) are the assumptions; A2′ and A6 are not PRF
conjectures, but they
are primitive-family assumptions and are listed
rather than hidden. Unlike revision `v0.2`, which added a sixth (`L3.6`) from a choice of
encoding, revision `v0.3` adds none of its own beyond making A2′ explicit and stating the
commitment games' A6: L3.4 and L3.5 are reduced to L3.3 in §2.1 above (with the
tree's encoding injectivity, Lemma T, as the only construction-specific input), A4 is proved and
machine-checked for arbitrary lengths (`tools/encoding_injectivity.py`, and in Coq by
`formal/Encoding.v`), and the two-level tag's
only further requirement is that the inner digest be a PRF
output, which is L3.3 itself. The distinction §4.10 draws (no *joint* assumption between ChaCha20
and BLAKE3) still holds, and there is now no encoding-introduced assumption on top of it either.

### 2.2 An auditor's lettered list, mapped onto this document

Audits of this construction arrive with their own numbering, and one such list — with the items
ChaCha20-is-a-PRF, keyed-BLAKE3-is-a-PRF, HChaCha20-is-a-PRF, the two-level cascade-is-a-PRF,
"the 520-bit XOF output gives more than `2^256` collision resistance", the SIV composition theorem,
and the `K`-in-the-head key-dependent-input step — maps onto this document as follows. **The
letters below are the auditor's, not §2's**; this section's own A1–A5 are a different list, and the
numbers in `Adv^{A1}`–`Adv^{A3}` in the theorems refer to *this* document's, so the mapping is
worth having in one place:

| Auditor's item | Where it lives here | Status |
| --- | --- | --- |
| ChaCha20 is a secure PRF | L3.1 | assumed (L3.1's standing paragraph; no full-round attack, huge deployment) |
| Keyed BLAKE3 is a secure PRF | L3.3 (with L3.4/L3.5 reduced to it in §2.1) | assumed (design argument, not a theorem; the most exposed of the three) |
| HChaCha20 is a secure PRF | L3.2 | assumed, and a *separate* conjecture from L3.1 though it is the same permutation |
| The two-level derivation cascade is a PRF | **Thm 1** | **proved** here from L3.1 + L3.2, not assumed — the same construction XChaCha20 rests on, but with the argument written out |
| "The 520-bit XOF output gives more than `2^256` collision resistance" | §4.5 | **falsified**: the whole output is a function of a 256-bit chain value, so collisions are `2^128`-class and the width cannot raise them. (The claim was never needed for commitment — that is a *target*, §3 Thm 2 — which is why falsifying it does not weaken the scheme's commitment) |
| The SIV composition theorem applies | L1.1 (RS06), L1.2 (the key-derived-from-tag variant: Gueron–Lindell / RFC 8452), L1.3 | literature, cited; the MRAE form used in §3 is NRS14's |
| The `K`-in-the-head step is sound (KDI/KDM-flavoured) | **L3.6 (removed in `v0.3`)** | **This row was the single-level tag's one added assumption**, and it was *not* implied by L3.3 — there was a separation showing no black-box reduction existed. It was immediate only under a random-oracle model of keyed BLAKE3 (strictly stronger than the PRF assumption). Revision `v0.3` **removed the row's cause**: the two-level tag puts no `K` in any hash message, so the step is no longer taken and the construction assumes nothing beyond the primitives. The row is kept so an auditor holding the old list can see where it went |

Nothing in the table is silently assumed: each row either points at a proof in this document, at
a citation, or at a named conjecture with its own falsifier in §5. In revision `v0.3` **there is no
`K`-in-the-head step to push on** — it was removed rather than argued — and §5's row 15 records
the removal.

### 2.3 Is the conjecture set consistent, and is any conjecture redundant?

An assumption list needs two things beyond each entry: the entries must be *simultaneously
satisfiable* (no contradiction hides in the set) and *non-redundant* (none is a consequence of
another, or it is doing no work and should be deleted). Both are discharged here, which is the
part of an assumption audit that usually goes missing.

**Consistency: the conjectures hold together, in one model.** Take `CC` and `HC` to be independent
random functions of their inputs (each is then a PRF, so L3.1 and L3.2 hold), and take keyed
BLAKE3 to be a random oracle `R(k, x)` whose output stream is uniform and independent for every
distinct `(k, x)`. Then:

* L3.3 holds: at a fixed `x`, `k ↦ R(k, x)` is a random function;
* L3.4 holds: whatever the tree does with chaining values, the root's output is a fresh uniform
  string per distinct root input — there is no structure left to exploit (and §2.1 reduces it to
  L3.3 + Lemma T, so a model of L3.3 that also satisfies Lemma T models it);
* L3.5 holds: later output blocks are part of the same uniform stream;
* A6 holds, including its `O`-instance (A6⁺): distinct `(k, x)` pairs give independent uniform
  outputs, so each marginal is collision-resistant, and the outer-input map
  `O(c) = (k_out(c), I(c))` is a random function on 512 bits across different-material
  contexts — its collisions are `2^-512` per pair, the joint instance A6 states. (Two marginals
  alone would not give this; the random-oracle model does, which is why the idealised world
  models both.)

So no two assumptions contradict each other, and the idealised world the reductions compare
against is itself a model of the assumptions. (In `v0.2` a fourth bullet was needed here, for
L3.6 — that the map `(N, A, M) ↦ R(D(K, N), P ‖ K ‖ S)` was uniform per query and the correlation
between the derived key and the `K` inside the input was invisible to a random function. `v0.3`
removed both the correlation and the bullet.)

**Non-redundancy: no conjecture follows from another.** Each row is a *separating construction* —
an object in which the left-hand assumption holds and the right-hand one fails — so the
implication cannot exist in general. They are sketches, not full definitions, which is what a
separation needs to be when the two statements are about different objects:

| If … held | … would it give …? | No: the separating object |
| --- | --- | --- |
| L3.1 (CC is a PRF) | L3.2 (HC is a PRF) | the object is the *same* permutation `P`; `P(x)+x` is a PRF up to the birthday bound and false beyond it, while `trunc(P(y))` is not a PRF at all (a truncated permutation is distinguished by collision counting). §2.1's "why L3.1 and L3.2 are two conjectures" |
| L3.2 | L3.1 | the same pair, read the other way: dropping the feed-forward is not a strengthening |
| L3.3 (keyed compression is a PRF) | L3.4 (the tree preserves it) | keep BLAKE3's compression, change only the *root's input assembly* so that half of the left chaining value is ignored: the compression is still a PRF, but two messages differing in the ignored half have identical roots *deterministically*, and no PRF does that. So L3.3 **alone** does not give L3.4 — but L3.3 + Lemma T does (§2.1): the separated object is precisely one where Lemma T fails, and BLAKE3's own assembly is one where it holds |
| L3.3 | L3.5 (the XOF keeps it past block 1) | keep the compression and the tree, define output block `i ≥ 1` as a constant: the first block is still a PRF and the tree is untouched, while the multi-block output carries no input-dependence at all. Again L3.3 alone does not give it, but with the output counter in the compression input (BLAKE3's own assembly) the blocks are distinct points and §2.1 reduces it |
| L3.3 | L3.6 (the composed tag map is a PRF) — **the row that motivated `v0.3`** | the grep-the-key hash of §2.1: `B3'(k, x) = 0` if `k` occurs in `x`, else `B3(k, x)`. L3.3 holds up to `|x|·2^-256` per query, and for the **key-dependent-input shape** (`K ↦ B3'(K, P ‖ K ‖ S)`) the composed map is the constant zero function. It does *not* reach the `v0.2` map (`B3'(D(K,N), P ‖ K ‖ S)`), where the value keying the hash does not occur in the message; that gap rests on §2.1's reduction-impossibility argument. This is why the two-level tag exists: it removes the key-dependent-input shape rather than assuming the composed map is a PRF |
| A2 (nonce-direction PRF) | A2′ (hidden-key subkey preimage) | let `P` be a public permutation on `n` bits and set `G(K, N) = P(K ⊕ N)`: for random `K` the nonce-direction map is a permutation (a PRF up to `q²/2^{n+1}`), yet `K* = P^{-1}(v) ⊕ N₁` recovers the hidden key from one derived value, so a bijective key direction is no one-wayness at all. The older alias family (`G(k0, ·) = G(k1, ·)`, nonce-direction marginal random up to `2^-256`) shows the *collision* half — no longer assumed — was public. §2.1's separation; `tools/assumption_separation.py` |
| A3 (input-direction PRF) | A3′ (hidden-key material second-key guard, `v0.4`/`v0.5`/`v0.6`) | the same public-permutation family with `B3` in place of `HC`: `G(K, m) = P(K ⊕ m)` is a permutation in `m` for random `K`, and one inversion of `P` recovers the hidden key from a single derived value. This is why the material derivation still needs a guard and why A3 alone does not imply it. `tools/assumption_separation.py` models the shape; the argument is the §2.1 one |
| A6's `D` instance (collisions in the derived map) | A2′/A3′ (hidden-key preimage of the same map) | the same public-permutation family: `K ↦ P(K ⊕ N₁)` is a *bijection*, so it has no collisions at all — the `D` instance holds vacuously — and yet one inversion of `P` recovers the hidden key, so the preimage statement fails. Collision resistance of the derived map therefore does not give its hidden-key one-wayness; the two halves that used to sit inside one assumption are separate statements, and only the second is the material guard's. (The converse direction is not claimed: a *public* collision pair does hand the adversary a `2^-255` hidden-key shortcut, so a broken `D` instance costs a factor 2 on A2′, which is why the collision half was redundant with A6 rather than with A2′) |
| A6 on the marginals (`I`) | A6 on the joint outer map `O` (A6⁺) | a family whose two marginals are collision-resistant but whose pair map is aligned: `O(c) = (H(c), H(c))` (or an `H` collision made an `O` collision), so the joint birthday is `2^(n/2)` while each marginal matches its ideal rate. The marginal instances hold, the `O`-instance does not. `tools/joint_collision_separation.py` is the finite witness; the two statements are instances of the *same* A6 property on maps of different width, which is why A6 lists `O` explicitly rather than implying it from `I` |
| any of L3.1–L3.3 | any other | different objects: they are statements about three different primitives, so nothing follows in either direction, and the document cites each only for the layer that uses it |

The converse directions are not claimed and not needed: the document never derives a lower layer
from a higher one. What the table buys is the statement §4.10 makes — the composition adds nothing
of its own — with each row shown to be pulling its own weight rather than restating its
neighbour. (Through `v0.2` the sentence read "the composition adds L3.6 and *only* L3.6"; `v0.3`
removed L3.6, and the rows above are kept, marked, because they are the argument for the change.)

### 2.4 What "a conjecture we cannot prove" is backed by

A PRF statement about ChaCha20 or BLAKE3 is not a theorem anyone can prove today — it is an
open problem in cryptanalysis, and a document that claimed to prove it would be lying. So the
argument is not "we proved A1–A3". It is a **conditional theorem plus four independent layers of
evidence about the antecedent**, and the point of this subsection is to say exactly which layer
supports which claim, so that a reader can judge the whole thing rather than take "assumed" on
faith.

1. **The conditional statement is proved, in full.** Everything downstream of the primitives is
   a theorem with explicit constants: *if* A1–A3, A2′/A3′ and A6 hold as stated, *then* the
   bounds of §3–§4 hold — and the mode-level steps, the union and birthday counting, and the
   target reductions are not only derived but machine-checked (`formal/easycrypt/`,
   `formal/*.v`). The logic has no gap the reader has to fill. What is conditional is only the
   antecedent.

2. **The antecedent is stated as a game, at the exact points the construction uses.** "BLAKE3 is
   a PRF" would be both too strong and too vague to audit; §2 instead names the output length,
   the call sites, the distinct-point condition and the tweak set, and `tools/reachable_tweaks.py`
   re-derives those scopes from the source so the assumption cannot silently widen. A smaller
   statement is a weaker thing to have to believe — that is the first line of defence, and it is
   why the assumption list shrank over the revisions (L3.6 removed, A3′ narrowed to the 512-bit
   pair, the `O`-instance scoped to different-`enc_seed` pairs) instead of growing.

3. **The specification the assumption is *about* is machine-checked.** A3 is a claim about
   BLAKE3-as-specified; if this repository's BLAKE3 were not the specified function, the
   assumption would be about the wrong object. `formal/Blake3.v` is an executable model of the
   compression function, chunking, tree and extended output, `formal/Blake3Vectors.v` replays the
   official vectors against it in the kernel, `formal/Blake3Struct.v` proves the widths, and the
   Rust implementation is tied to the same vectors by the differential suite and the `ultra`
   witness. So the chain "assumption → specification → this crate's bytes" is closed at both
   ends; only the cryptanalytic middle is a conjecture. (The same closure exists for ChaCha20
   through the RFC 8439 and XChaCha vectors.)

4. **The antecedent is the standard one, and its standing is external evidence.** A1/A2 are the
   assumptions every XChaCha20 deployment already makes; A3 is the keyed mode of a NIST-adjacent,
   widely deployed hash. The evidence for them is not this document's — it is the published
   cryptanalysis, the absence of a full-round distinguisher, and the breadth of deployment — and
   the honest move is to point at that body of work rather than to manufacture a local "proof".
   §2.1's reduction and §5.3's reduced-round experiment are the two things this repository *can*
   add: a check that the primitives' use composes (reduction), and a check that the falsifiers
   would see structure if it were there at the round counts used (the positive controls fire, the
   production counts read random). Neither is evidence that full-round BLAKE3 is a PRF; both are
   evidence that the argument around it is not blind.

What none of this buys: **a proof.** If BLAKE3's keyed mode falls, §6 says exactly which claims
fall with it (forgery, MRAE, per-tag separation) and which survive (the commitment games, which
need only collision resistance). That split — assumption-by-assumption blast radius, stated in
advance — is the concrete meaning of "we cannot prove it, so here is precisely what we are
betting on and what a loss would cost." A document that instead said "BLAKE3 is secure" and left
it there would be making the same bet without publishing the odds.

---

## 3. What follows

Each theorem names the assumptions it uses. Nothing below is circular, and no step uses a
property of a composed object that was not first established for its parts.

### Theorem 1 (key material is a PRF of the nonce, with a 256-bit subkey bottleneck)

`N ↦ (k_in, k_out, enc_seed)` produces 768 bits, but it is not a 768-bit PRF in the strict
sense: all three values are functions of the single 256-bit `subkey = HC(K, N₁)` and the
96-bit `sn = "XSIV" || N₂`; the 256-bit subkey is the bottleneck. The accurate statement is
that, for any `q` distinct nonces, the `q` triples are jointly
indistinguishable from `q` independent triples of uniform 256-bit strings up to the
subkey-collision term:

```
Adv^{Thm1}(q) ≤ Adv^{A2} + Adv^{A1} + q(q-1)/2^257,
```

The last term is not optional in the strict PRF game: if two nonces have the same `N₂` and
their `N₁` values collide under `HC(K, ·)`, the triples are identical. The collision level of
the triple is therefore `2^128` (a 256-bit subkey birthday), not a 768-bit one; the extra
width is output, not entropy.

*Proof.* Hybrid. (i) Replace `N₁ ↦ HC(K, N₁)` with a uniformly random function `F₁*` (cost
`Adv^{A2}`). For distinct `N₁`, `F₁*` outputs are independent uniform 256-bit values, but they
are not necessarily distinct: for each pair, equality has probability `2^-256`. Let `E` be
the event that some two nonces have equal `N₂` and equal `F₁*` outputs; the union bound is
`q(q-1)/2^257`. Condition on `¬E`. Then the pairs `(subkey, sn)` are distinct: if `N₂` is equal, `¬E` rules out a subkey
collision for distinct `N₁`; if `N₁` is equal, `sn` differs; and the two blocks per nonce use
counters 0 and 1. Apply A1 to the `2q` block queries; they are at
distinct `(subkey, sn, counter)` points, so their outputs are jointly pseudorandom (cost
`Adv^{A1}`, the multi-query advantage for those `2q` block evaluations). The `2q`
blocks give `q` independent uniform 512-bit counter-0/1 pairs, from which
`(k_in, k_out, enc_seed)` are three disjoint 256-bit ranges. On `E`, the bound has already
paid the collision term. ∎

Consequences used below: (a) the values are jointly pseudorandom for a *fixed* key, so nothing is
lost by splitting the counter-0 block into `k_in` and `k_out` instead of deriving them
separately, nor by taking `enc_seed` from the counter-1 block — for an adversary who does not
know the subkey, the three keys are as good as independent; (b) *distinct nonces share the
`subkey` when `N₁` repeats*, and can produce the same triple when `N₁` differs but `N₂`
repeats and the subkey collides; the collision probability over `q` nonces is at most
`q(q-1)/2^257`, and a collision in the two CC blocks is at most `2^-768` per pair, so the
subkey event dominates; (c) **768 bits of output is not 768 bits of entropy, and the
distinction matters here**: the triple is a deterministic function of `(subkey, sn)`, with the
256-bit subkey as the bottleneck, so an adversary who searches *keys* finds two that agree on the whole triple
at a `2^128` subkey birthday over a `2^256` key space — the same order as the tag's own `2^128`
collision bound, **not** a `2^384` event. (The triple has no more entropy than the subkey, and the codomain width is irrelevant
when the domain is 256 bits.) This is the route into the *attacker-chosen* commitment game
discussed in §4.5, and it is the reason the two-level tag is not, by itself, a commitment
improvement over `v0.2` — see Thm 2's commitment bullet.

### Theorem 2 (the tag has 520-bit output; collision security is 2^128 in the worst case)

For a uniformly random `K`, `(N, A, M) ↦ T` produces 520 bits, but it is not a 520-bit PRF: the
adversary can repeat a nonce, which fixes `k_out` and makes the tag a function of the 256-bit
`X`, so a collision search costs a 256-bit birthday (`2^128`). Across *distinct* nonces the
per-pair tag collision is at most the `k_out`-collision + `X`-collision route (`2^-512`) or the
direct outer collision (`2^-520`), so the repeated-nonce case is the worst one. In the
PRF/collision accounting,

```
Adv^{tag}(q) ≤ Adv^{A2} + Adv^{A1} + (q_c+1)·Adv^{A3} + q(q-1)/2^257,
```

where `q_c` bounds the compression calls in the inner tag's BLAKE3 tree (L3.4;
`≤ (2·MAX_MSG_SIZE + 48)/64 + depth ≤ 2^33+28`) and
the outer tag contributes one more A3 call; `q(q-1)/2^257` is that worst-case (repeated-nonce)
upper bound; it is the same
inner-digest collision that appears in Thm 4. The outer 520-bit collision term `q²/2^521` is
dominated by it.

*Proof.* Three hybrids. (i) Replace `N ↦ (k_in, k_out)` with independent uniformly random
functions, so that per distinct nonce the two tag keys are uniform and independent of everything
else. This is the ordinary PRF step — A1/A2 at distinct points, with `k_in` and `k_out` the two
halves of one block, which L1.3's output-splitting covers — and it carries **no key-dependent
input**: the master key is not in either hash message. If `N₁` repeats with different `N₂`, the
subkey is shared and this step is the multi-query A1 statement at distinct `sn` points, not
statistical independence. (ii) With `k_in` uniform and independent of the message,
`X = B3(k_in, DOM_PRE ‖ …)` is a PRF of the public context (A3, with L3.4 for the tree and A4
for the encoding), so `X` may be replaced by a uniformly random function of `(N, A, M)`. This
function is 256-bit. (iii) With `k_out` uniform and `X` a random function of the query,
`T = B3(k_out, DOM_TAG ‖ X)`. Group the queries by nonce: within one nonce `k_out` is fixed, so
an `X` collision gives identical tags (the `q²/2^257` term); across distinct nonces `k_out`
differs, and a tag collision needs either the direct 520-bit outer collision (`2^-520` per
pair) or a `k_out` collision plus an `X` collision (`2^-512` per pair), both dominated by the
repeated-nonce term. The joint statement over repeated `N₁` follows from the same multi-query
A1 step, not from independent keys. ∎ Through `v0.2` step (i) needed L3.6, because the
single-level tag's key and its input were two functions of the one master key; `v0.3`'s
two-level tag removes that, and what remains is the ordinary cascade above plus the
inner-digest collision term.

Consequences. Two different "collision" quantities live here and the numbers differ by 2^264, so
they are stated separately:

* **Collision resistance between two *given* inputs.** For a fixed pair of distinct inputs
  **under the same nonce** (the worst case; different nonces change `k_out`, so the pair is
  bounded by `2^-512 + 2^-520` instead), the two tags agree if the inner 256-bit digest collides
  (`≈2^-256`) or, conditional on distinct digests, if the 520-bit outer outputs collide
  (`2^-520`); the inner-digest event dominates, so the probability is `≈2^-256`, not `2^-520`.
  This is the statement Thm 3 uses. (It is a *target*, not a birthday: the adversary does not get
  to search.)
* **Collision resistance over `q` *chosen* inputs.** Here the tag is not a random 520-bit
  string: with the nonce fixed (the worst case; distinct nonces make `k_out` differ and improve
  the bound), all 65 bytes are functions of BLAKE3's root state — the **256-bit chaining
  value**, the final block, its length, the counter and the flags — so an adversary who holds
  the tail fixed and varies the prefix buys a tag collision for the price of a
  *chaining-value* collision: `q² / 2^257`, i.e. `2^128` at the birthday point, not `2^260`.
  §4.5 carries the argument and §5 its falsifier. This is the number in Thm 4's bound.
* **Commitment to the key.** A tag that is valid under `K₁` is valid under `K₂ ≠ K₁` if the
  second key reproduces the 256-bit `subkey = HC(K₂, N₁)`: that one value fixes `k_in`, `k_out`
  and `enc_seed`, and with them the tag, the derived key pair and the recovered message. So this
  is a *target* problem, not a birthday — and the object to hit is the **subkey, not the 520-bit
  tag**: the attempt succeeds with probability `≈ 2^-256` per candidate key, and enumerating the
  whole `2^256` key space expects `≈ 1` second key — *existence* `P(≥ 1) = 1 − e^-1 ≈ 0.63` — i.e.
  key-search level; a game that requires the adversary to output one key different from `K₁`
  without being given `K₁` wins with `E[N/(1+N)] = e^-1 ≈ 0.368`. (The
  *pure tag-collision* route — a candidate whose `subkey` misses and whose computation still
  lands on the published `T₁` — is `2^-520` per candidate under A7's tag instance in §2 (a
  chosen-key preimage of the tag map) and is dominated by the subkey route. An earlier
  revision of this bullet quoted that one alone, as
  `2^-520` per candidate and `≈ 2^-264` over the key space; §4.5 carries the correction.)
  Neither route is moved by the chaining-value
  correction below, which helps only
  when both sides of a collision are the adversary's to search. (The `T`-coupling makes that
  concrete here: `T` determines the message through the KDF, so a collision found between two
  arbitrary tags is not a ciphertext that opens under two keys — it would have to be a fixed point
  of that coupling as well.) This is the *invisible-salamander* class of attack — one ciphertext
  that opens under two keys — made infeasible **in the target setting, where the adversary attacks
  a ciphertext it is *given***. The literature's commitment games (**CMT-1/CMT-3**) are
  *attacker-chosen*: there the adversary outputs the whole tuple, so there is no fixed tag to hit
  and `2^520` does not describe that game. **Theorem 5 derives its bound** — `Pr[CMT-1] ≤
  δ_I + δ_R + δ_D` and `Pr[CMT-3] ≤ δ_O + δ_R`; CMT-1 is `≈2^128` and tight, and CMT-3 is
  `≈2^256` and tight under A6⁺ (A6's 512-bit joint-map instance), matching the
  `≈2^256` construction §4.5 prices. What keeps a *chosen*-key
  search from being cheaper **is not** the width of the derived material. The route is a search over keys the adversary chooses for two that agree
  on the **whole** derived material (`k_in`, `k_out`, `enc_seed`), which gives equal tags and equal
  keystreams — one ciphertext opening under both, to the *same* plaintext (the bullet below is
  about exactly that qualification). Through `v0.2` the single-level tag defeated that
  route by binding `K` into the hash input: two keys with equal derived material still produced
  *different tags*, at the price of L3.6. The two-level tag does not bind `K`, and deriving three
  values instead of one does **not** compensate, because all three are functions of the single
  256-bit `subkey` (Thm 1, consequence (c)): the route is a `subkey` collision at a `2^128`
  birthday, the same order as the tag's own collision bound — **not** `2^384`.
* **What that route does and does not give, stated precisely**: "a complete salamander at
  `2^128`" overstates it. Equal derived
  material means equal keystreams, so the two keys decrypt the one ciphertext to the *same*
  plaintext. What falls at `2^128` is therefore **key commitment** — one `(C, T)` valid under two
  distinct keys, complete and immediate — and it is **not** a *salamander* in the literature's
  sense, which requires the two openings to be *different* messages `M₁ ≠ M₂`. That form needs
  `KS₁(T) ≠ KS₂(T)`, hence *different* derived material, which is exactly what this route rules
  out: it forces `KS₁ = KS₂` and therefore `M₁ = M₂`. The different-message form is the completion
  §4.5 already records as circular — `T = tag(K₂, N, A, C ⊕ KS₂(T))` — and its price is the
  **key-search level, `≈ 2^256`, not `2^520`**: the cheapest construction this document can find
  never searches the tag space. Fix `k_out₁ = k_out₂` first (a birthday over ≈`2^128.5` sampled
  keys), then choose the message: for a candidate `M₁`, the first opening
  is satisfied *by construction* — `T = tag(K₁, N, A, M₁)` and `C = M₁ ⊕ KS₁(T)` — and the second
  equation becomes `X(k_in₂, C ⊕ KS₂(T)) = X(k_in₁, M₁)`. Equal tag keys make the second tag
  `G(k_out, X(k_in₂, M₂))`, so equal tags reduce to equal **256-bit inner digests**; each
  candidate hits that with probability `2^-256`, ≈`2^256` candidates find one, and `KS₁ ≠ KS₂`
  generically gives `M₁ ≠ M₂`. Searching the 520-bit tag
  space for the fixed point costs `≈ 2^520` — an overestimate by `2^264`, because choosing the message
  chooses the tag: only the digest is searched. The refined Theorem 5 bound makes this
  construction tight up to constants: the CMT-3 object is the 512-bit pair `(k_out, X)`, so
  the upper bound is `q²/2^512`, and this route meets it at `2^256`. So `v0.2`'s `K`-in-input
  had closed the key-commitment break, `v0.3` reopens it at `2^128`, and the salamander half is
  not reached at `2^128` at all. `2^128` is infeasible today, and Theorem 5 bounds the
  attacker-chosen games (CMT-1 `≈2^128` and tight; for `v0.3`/`v0.4` CMT-3 `≈2^256` and tight
  under A6⁺, with `v0.6` tying at `≈2^256` by the graded attack of §4.15; see §4.5), so the
  *target* commitment — the property
  this crate actually claims, `≈ 2^-256`
  per candidate key, key-search level — is a different game and is untouched by that break; its
  *object* did move with the same revision (from the 520-bit tag to the `subkey`, as the correction
  at the head of this bullet records), so the trade for removing L3.6 is real and is recorded here
  rather than described as a free structural win. A revision that wanted both would have to break
  the 256-bit `subkey` bottleneck, e.g. by deriving the tag keys from `K` directly rather than
  through `HChaCha20(K, N₁)` (the direct-derivation alternative is worked out in §4.11 and
  available as the opt-in `v04` feature).
* **Commitment to the nonce, the AAD and the lengths — not "byte for byte".** An earlier
  revision of this bullet said "Same argument, byte for byte", and that is not true of the
  context components, because the context enters the tag's *hash input* (`X`), not the tag's
  *key*. The two games price it separately:
  * *Target, key-holder — AAD only (key and nonce fixed).* A second AAD `A′` that reproduces
    a given inner digest `X = B3(k_in, DOM_PRE ‖ …)` is a preimage of BLAKE3's 256-bit
    chaining value: `≈ 2^256` per success — **not** `2^-520` per candidate, because the object
    that must be reproduced is `X`, not the 520-bit `T`, and no tag width raises a 256-bit
    preimage. The nonce is **not** covered by this `X`-preimage argument: changing it also
    re-derives `k_in`/`k_out` and changes the bytes hashed into `X`, so a second nonce must
    match the tag itself (see §8.1's nonce note). A length re-split has at most ~`2^128`
    candidates, so it cannot reach a 256-bit preimage at all (`2^-256` per candidate and
    ~`2^128` candidates, so a total of ~`2^-128` — no attack); the length-split *binding*
    itself is §4.4's statement and is unaffected.
  * *Attacker-chosen — CMT-3's AAD half (nonce fixed).* Two AADs the adversary chooses,
    colliding in `X` (`q²/2^257`, a `2^128` birthday), give the **same tag** — and the KDF's
    input is the tag, not the context, so the **same keystream**. One `(C, T)` therefore
    validates under both contexts and decrypts to the **same plaintext**: the completion is
    *immediate*, with no fixed point and no second key. The nonce has to be held fixed here:
    a nonce change moves `k_in`/`k_out` and is itself hashed into `X`, so an `X` collision
    under two nonces does not give equal tags. A subkey collision alone does not complete
    either — the nonce bytes in `X` still differ — which is why §5 row 17(b) says the
    cross-nonce completion fails. So the AAD half of the attacker-chosen game is broken at
    `2^128` exactly as the key half is, with the same identical-plaintext qualification; the
    half that needs two *different* messages is priced by construction at `≈2^256` in §4.5,
    and Theorem 5's refined bound (`q²/2^512`) matches it under A6⁺; the `2^128` route here is
    the identical-plaintext CMT-1 case, not the salamander.

### Theorem 3 (per-tag key separation, and keystream binding)

For distinct tags, the derived `(enc_key, enc_nonce)` pairs are jointly pseudorandom; and a
change anywhere in `(K, N, A, M)` changes the tag with probability `1 − O(2^-256)`, hence
changes the keystream entirely.

*Proof.* First replace `(k_in, k_out, enc_seed)` with independent uniform 256-bit values via
Thm 1, including its subkey-collision term; this is needed because A3 is stated for a
uniformly random key and `enc_seed` is only pseudorandom under Thm 1. Then apply A3's
multi-query PRF property at the distinct points `DOM_ENC ‖ T`; Thm 2 supplies the tag
distribution. The fixed-pair statement is `≈2^-256 + 2^-520` **under one nonce** (the worst
case; different nonces make `k_out` differ and give `2^-512`-class instead): the two inputs'
inner digests collide with probability `2^-256`, which dominates the outer 520-bit PRF
collision; the older
`2^-520` figure counted only the latter. It is still not the birthday-level number — an
adversary free to search over many changes gets a collision at `2^128` (§4.5), which is why
that bound, and not this one, appears in Thm 4. ∎

This is the theorem that makes nonce reuse survivable (see the Corollary below) and that
makes the ciphertext
depend on the AAD, the key, the nonce and the message *contents* rather than only on their
lengths.

### Theorem 4 (SIV / deterministic-AE security)

Define the usual MRAE game: the adversary has an encryption oracle `(N, A, M) ↦ (C, T)` and
a decryption oracle, and must distinguish the real scheme from an ideal one whose
encryption is a uniformly random function of `(N, A, M)` (so repeated queries repeat their
answer) with the same length profile. Then

```
Adv^{priv} ≤ 2·Adv^{A1} + Adv^{A2} + (q_c+2)·Adv^{A3} + q²/2^257
Adv^{auth} ≤ 2·Adv^{A1} + Adv^{A2} + (q_c+2)·Adv^{A3} + q·2^-256 + q·2^-520 + q²/2^257
```

where `q` bounds the adversary's oracle queries, `q_c` bounds the compression calls in the tag's
inner BLAKE3 tree (`≤ (2·MAX_MSG_SIZE + 48)/64 + depth ≤ 2^33 + 28`), and each `Adv` is the *multi-query*
PRF advantage of the corresponding assumption (each is already defined for a polynomial query
bound). `Adv^{A1}` is the ChaCha20 term, charged **twice** — the key-material block function
(Thm 1, hop 1) and the message keystream (hop 4) — and `Adv^{A2}` is the HChaCha20 term of the
key derivation (Thm 1); the `Adv^{A3}` term is the three A3 applications the scheme makes — the tag's inner
tree, the outer tag and the per-message key derivation — charged as `(q_c+2)·Adv^{A3}`: the
inner tree is `q_c` compression calls by L3.4, the outer tag and KDF one each. There is no L3.6 term: revision `v0.3`'s
two-level tag puts no master key in any hash message, so the tag is an ordinary A3 cascade.
MRAE security is the pair.

The two forgery routes differ, and the larger is the *key guess*: a decryption
query can be computed **offline under a guessed key** `K′`, and it is accepted whenever `K′`'s
256-bit `subkey` is the real one — `≈ 2^-256` per query, the same event as Thm 2's commitment
bullet (§3, §4.5; the `subkey` reproduction is the hidden-key assumption A2′) — while the
alternative is a **fresh-tag guess** at `2^-520` (a PRF output hit directly, at a point
determined by the guessed `T` itself). The displayed bound keeps both routes, `q·2^-256` and
`q·2^-520`; the fresh-tag term is dominated and may be omitted. Printing
only `q·2^-520` as the per-query bound would omit the key-guess route, which dominates it. The
**strength**
headline is unaffected: it is the minimum of the two, `min(2^256 key search, 2^520 tag guess) =
2^256`, and the key-guess route is a key search.

The bound uses `(q_c+2)·Adv^{A3}` and `q²/2^257`: the inner tag's tree contributes `q_c`
compression calls (L3.4), the outer tag and KDF one each, and `q_c ≤ 2^33+28` puts that term at
`2^-223`, far below the tag's `2^-129` collision at `q = 2^64`. `q²/2^521` would treat the 65-byte tag as 65 independent
random bits, which §4.5 shows it is not; `Adv^{L3.6}` would price the single-level tag's extra
assumption, which the two-level tag removes. Neither change lowers anything that was not already
lower: the `q²/2^257` term is `2^-129` at `q = 2^64`.

*Proof (reduction chain, five hops).*

1. Replace the key derivation with **three** independent random values per nonce — `k_in`,
   `k_out` and `enc_seed` (Thm 1) — not two: hop 3 keys the KDF with `enc_seed`, and A3 needs
   that key uniform, not merely pseudorandom. Nothing observable changes except with the
   stated advantage.
2. Replace the two-level tag function with a uniformly random function (A3, twice: the inner
   hash and the outer, as in Thm 2's cascade). From here, tags are uniform and independent for
   distinct *chaining values* (the tag is a function of the 256-bit state, §4.5); two queries
   collide in the tag with probability `q²/2^257`, the birthday bound of that state, not
   `q²/2^521`.
3. Replace `(enc_key, enc_nonce)` with a uniformly random function of the tag (A3; hop 1
   made `enc_seed` uniform). Tags
   that differ now give independent `(key, nonce)` pairs. A collision in that value is partly
   covered by hop 2 — equal tags give equal pairs by construction — and between *distinct*
   tags it needs a collision in the 328-bit state the KDF's root compression sees (`2^164`,
   §4.5), which is rarer than the tag collision itself, so the bound keeps the one `q²/2^257`
   term. It is *not* the generic `q²/2^353` of a 352-bit output, and it is not a break by
   itself either (it makes two queries share a keystream, which is exactly the event the term
   bounds).
4. Each query's ciphertext is now `M ⊕ KS(k, n)` under a key pair that is *used once*
   across all queries except with the two collision probabilities above. Replace each such
   keystream with an independent uniform string (A1, one query per key): the ciphertexts
   are uniform and independent, with the deterministic exception that a repeated `(N, A,
   M)` query produces a repeated answer — which is exactly what the ideal MRAE scheme does.
5. The two worlds are therefore identical up to the listed terms. For **authenticity**: a
   forgery consists of `(N, A, C, T)` with `T ≠ T(K, N, A, M')` for the recovered `M'` —
   i.e. the adversary must output the value of a PRF at a point it does not get to choose
   directly, since `M'` depends on `T` itself through the KDF. Each decryption query
   succeeds by one of two routes, and the larger is the *key guess*: a query computed
   **offline under a guessed key** `K′` — encrypt a chosen `(N, A, M)` under `K′`, submit the
   tuple — is accepted whenever `K′`'s 256-bit `subkey` is the real one, probability
   `≈ 2^-256` (Thm 2's commitment bullet, §4.5; a tag collision under a wrong key is its
   `2^-520` tail). The pure alternative — no key guess at all — is a **fresh-tag guess**,
   `2^-520`, a PRF output hit directly. So the
   per-query acceptance is at most `2^-256 + 2^-520`, i.e. `q · 2^-256 + q · 2^-520` over `q`
   queries, and the key-guess term dominates. (Quoting the `2^-520` route
   alone would understate the per-query bound.) Hitting a tag the oracle already produced is a
   *target* as well, and the chaining-value shortcut of §4.5 does not apply: it makes pairs of
   *searchable* tags collide cheaply, and here the value to hit is fixed by someone else. The
   self-referential dependence `M'(T)` does not help: inverting it is as hard as inverting the
   KDF, and the key is secret; nor does it impede the key guess, which inverts nothing. The
   **strength** is unchanged — `min(2^256 key search, 2^520 tag guess) = 2^256`, and the
   key guess *is* a key search. ∎

*Where each assumption enters:* A1 in the keystream (hop 4) and in the key material (hop 1);
A2 in the subkey (hop 1); A3 in the tag (hop 2, twice — the two-level cascade) and in the
per-message key derivation (hop 3). **A2′** is the hidden-key subkey preimage assumption behind the
`q·2^-256` key-guess/commitment term; it is not used by the tag PRF itself. There is no L3.6
hop: the tag's two hashes have no secret in their messages, so hop 2 is the ordinary cascade.
A4 is needed for the *statement* of the game (that the encoded input defines the
query) and is discharged in §4.4.

*Machine check (mode level).* The steps of this reduction that are not primitive assumptions
are checked with EasyCrypt r2022.04 in `formal/easycrypt/`. `Stream.ec` proves the
counter-mode-from-PRF joint as an **exact** reduction: the CPA advantage of the stream scheme
(fresh counter per query, so the block function is queried at distinct points) equals the PRF
advantage of the reduction it builds, which is the game itself — no birthday term at this
step. `SIV.ec` proves correctness and the perfect CMT-1 core (two accepting decryptions of one
`(k,n,c,t)` under different AADs return the same message, because the keystream is a function
of `(k,n,t)`), and `Forge.ec` proves, for a uniformly random tag, the per-query acceptance
probability `= mu1 dtag (guessed tag)` and `≤ max_mass`, together with the
birthday atom (two independent uniform tags coincide with probability
`≤ max_mass`). `Union.ec` composes the per-query fact over `q` adaptively
chosen queries — each answered with an independent fresh uniform tag, the
adversary seeing every previous comparison bit — and proves
`Pr[some query accepted] ≤ q · max_mass`, with the `q` budget supplied as the
standard hoare assumption on the adversary and the truncation removed exactly as
in the stdlib `Birthday.ec` (no termination or losslessness of the adversary is
assumed). `Union.ec` also lifts this bound from the random-function world to
the PRF: the real world evaluates the keyed function at the fresh points, so
its difference from the ideal world is exactly the PRF advantage of the
reduction that returns the accept flag, giving
`Pr[forgery(PRF)] ≤ q · max_mass + Adv_PRF` with no extra assumption. The two
generic L1.3 joints are also checked, separately from this construction:
`Collision.ec` proves *PRF ⇒ collision
resistance* with the birthday term explicit,
`Pr[!uniq log(PRF)] ≤ q(q-1)/2 · max_mass + Adv_PRF` (the ideal world samples a
fresh uniform answer per query, so the `!uniq` log event is the union over the
`q(q-1)/2` pairs), and `Target.ec` proves *PRF ⇒ target unpredictability* for an
adversary with no oracle access, `Pr[check accepts] ≤ max_mass + Adv_PRF`, with
no termination assumption on the adversary. The BLAKE3 layer the reduction consumes is
machine-checked at the specification level: `formal/Blake3.v` is a computable model of the
compression function, chunking, tree and extended output in `hash`, `keyed_hash` and
`derive_key` modes, `formal/Blake3Vectors.v` replays the official test vectors against it with
`vm_compute`, `formal/Blake3Struct.v` proves the widths the layout assumes, and
`formal/Blake3Tree.v` proves the flag disjointness behind Lemma T (chunk,
parent and root compression points are pairwise distinct, with two parent calls sharing a point
only through a chaining-value collision). What *remains prose* here, and is
not claimed to be checked: placing this construction's tag in the
random-function ideal world (the PRF step is A3; the chosen-key target
statement for the direct-derivation revisions is A7-tag), the numeric
specialization of the bounds (`q · 2^-256`, `q · 2^-520`, `q²/2^257`;
`tools/commitment_bound.py` recomputes the arithmetic), the sum of the two
per-query acceptance routes, and the key-guess route (A2′). The PRF property of
BLAKE3 — like ChaCha20's — is a conjecture, not a theorem; what is formalized is
the specification, not the conjecture.

### Theorem 5 (the attacker-chosen commitment games: an explicit bound, and what it rests on)

The two commitment games of the literature (§4.5) are *attacker-chosen*: the adversary
outputs the whole tuple, rather than attacking a ciphertext it is given. Write
`c_i = (K_i, N_i, A_i)` and let it output `(c₁, c₂, C, T)` with `c₁ ≠ c₂`, and let
`M_i = Dec(c_i, C, T)`. It wins

* **CMT-1** if both decryptions accept and `M₁ = M₂` (one plaintext, two contexts or keys), and
* **CMT-3** if both accept and `M₁ ≠ M₂` (the invisible salamander).

A winning tuple must collide one of four objects: the **same-material inner digest** `I(k, ·)`
(256 bits, the CMT-1 AAD route), the **joint outer input** `O(c) = (k_out(c), I(c))` across
context pairs with *different* `enc_seed` (512 bits), the **65-byte outer tag** `R(k_out, ·)`
(the tag's second level, bounded by its 512-bit root block), or the **derived material**
`D(c, T)` — the contexts are distinct, the inner evaluations coincide, and `k_in‖k_out` collides
(a 256-bit subkey collision, or a 512-bit `CC` block-0 collision that also contains the
keystream/KDF conditions). Let `δ_I(q)`, `δ_O(q)`, `δ_R(q)`, `δ_D(q)` bound the probabilities of
those events for a `q`-evaluation adversary (assumption **A6** on each map; **A6⁺** names its
`O`-instance, §2). Then

```
Pr[CMT-1] ≤ δ_I(q) + δ_R(q) + δ_D(q)
Pr[CMT-3] ≤ δ_O(q) + δ_R(q)
```

In the ideal-primitive model,

```
Pr[CMT-1] ≤ 2·q²/2^257 + 2·q²/2^513
Pr[CMT-3] ≤ 2·q²/2^513        =  q²/2^512
```

`δ_O` is the *restricted* version from §2: only pairs with `enc_seed₁ ≠ enc_seed₂` are charged.
Every CMT-3 pair has that property (a common `T` and equal `enc_seed` force equal KDF keys,
equal keystreams and hence `M₁ = M₂`), and the excluded equal-`enc_seed` `O`-collisions are
CMT-1; the restriction only shrinks the assumed event. `δ_R` stays stated over all pairs,
because CMT-1 uses it too; the CMT-3 `R` event is a subset.

The `q²/2^257` terms in CMT-1 are the birthday bounds of the 256-bit inner digest and of the
256-bit HChaCha20 subkey (the `D` term's dominant component); the `q²/2^513` terms are the joint
outer input and the 65-byte tag (both 512-bit root-level objects), plus the 512-bit derived
block-0 collision in CMT-1. The keystream and KDF conditions are inside the block-0 term: a `D`
win with a non-colliding subkey already has equal `k_in` and `k_out`, so it is a subset of that
512-bit collision. At `q = 2^128` the CMT-1 bound is `≈ 1` (the two 256-bit terms give
`1 − 2^-128`; the 512-bit terms are `2^-256`), while the CMT-3 bound is only `≈ 2^-256`; CMT-3
reaches 1 at `q ≈ 2^256`. CMT-1 therefore has **128-bit security** (tight), and CMT-3 has
**256-bit security**, matching the known `2^256` salamander construction.

The corrected term is `δ_O`, not `δ_I`, for CMT-3. The older bound used the `X`-collision
marginal `q²/2^257`; but a CMT-3 win in the `O₁ = O₂` branch requires `k_out` *and* `X` to agree,
a 512-bit event across different-material contexts. The same-material case (same `k_out`, `X`
collision, `2^128`) forces the same keystream and hence `M₁ = M₂`, so it is CMT-1, never CMT-3.
This is why CMT-1 stays at `2^128` and CMT-3 moves to `2^256`; the earlier `[2^128, 2^256]`
interval was a looseness of the marginal bound, not a second security level.

*Proof.* The reduction is deterministic and uses no PRF hybrid. **Structural lemma.** Suppose
both decryptions accept on one `(C, T)`, let `X_i` be the inner digest, and let
`O_i = (k_out_i, X_i)` be the outer input of context `i`. Two cases.

1. `O₁ = O₂`. Then `k_out₁ = k_out₂` and `X₁ = X₂`. If the two inner evaluations are
   identical, then `k_in₁ = k_in₂` and the encoded inputs agree, so A4 gives
   `(N₁, A₁, M₁) = (N₂, A₂, M₂)`; in particular `M₁ = M₂`, so this is a CMT-1 win (never
   CMT-3). It is a `D`-collision (a 256-bit subkey collision or the containing 512-bit block-0
   collision), and both decryptions recover that same `M`, so the keystreams agree.
   If the inner evaluations are distinct, `O₁ = O₂` is a joint collision of `(k_out, I)`. For
   CMT-3, `M₁ ≠ M₂`, and same material would force the same keystream and hence `M₁ = M₂`; so
   the contexts have different material, and equal `enc_seed` would also force `M₁ = M₂`, so a
   CMT-3 pair in fact has `enc_seed₁ ≠ enc_seed₂`. This is the restricted cross-material event
   bounded by `δ_O` (512 bits). For CMT-1, the `X`-only collision with the same `k_out` and
   material is the `δ_I` term (the AAD route).
2. `O₁ ≠ O₂`. The two outer inputs are distinct and both tags are `T`, so this is an
   `R`-collision. For CMT-3 the pair again has `enc_seed₁ ≠ enc_seed₂` (otherwise the common
   tag gives equal KDF keys and keystreams), so it is the subset of the `δ_R` collision bound
   with different `enc_seed`.

A CMT-3 win is therefore an `O`- or `R`-collision. The probability statements are the union
bound over the events and the definitions of `δ_O`, `δ_R`, `δ_I`, `δ_D`. For the birthday terms,
condition on the query history: the `i`-th new input of a random 256-bit function collides with
an earlier one with probability `≤ (i−1)/2^256`, so the total is `≤ q(q−1)/2^257`; a 512-bit
object gives `q(q−1)/2^513`. ∎

**CMT-1 is tight.** Both `2^128` routes §4.5 prices are completions of one of the two leading
terms, and neither needs a fixed point. (i) *AAD route*: fix `K, N, M`, choose `A₁ ≠ A₂`; a
birthday over the 256-bit inner digest finds `X₁ = X₂` at `≈2^128` inner hashes, the outer input
is identical, and the KDF's input is the tag, so the same `(C, T)` opens to the same `M` under
both AADs — this saturates `δ_I`. (ii) *Key route*: fix `N`, choose `K₁ ≠ K₂` with
`HC(K₁, N₁) = HC(K₂, N₁)` at `≈2^128` HChaCha evaluations; then `k_in`, `k_out` and `enc_seed`
agree, so the tag and the keystream agree, and the same `(C, T)` opens to the same `M` under
both keys — this saturates `δ_D`'s subkey term. The leading constant 2 is therefore tight up to
the union of the two routes; the `R` and block-0 terms are 512-bit and do not enter at `2^128`.

**CMT-3 is tight at `2^256` under A6⁺ for `v0.3`/`v0.4`.** The joint outer-input collision is a 512-bit event,
so `Pr[CMT-3] ≤ 2q²/2^513 = q²/2^512`: it reaches 1 at `q ≈ 2^256` and is `2^-256` at
`q = 2^128`. The different-message construction of §4.5 — fix `k_out`, choose `M₁`, then hit a
256-bit inner-digest target at `2^-256` per candidate — is a win at `≈2^256`, so the bound is
tight up to constants. The earlier `2^128` bound charged the marginal `X`-collision
(`q²/2^257`) although a CMT-3 win requires the 512-bit pair `(k_out, X)`; it was loose by
`2^128`, not a different security level. The `2^128` route that makes CMT-1 tight is the
same-material one (same `k_out`, `X` collision); it forces the same keystream and hence
`M₁ = M₂`, so it cannot be a CMT-3 win. **The two marginal instances of A6 do not give this
joint bound** — two collision-resistant marginals can be equal, and
`tools/joint_collision_separation.py` is the finite witness — so `O` is listed explicitly as an
A6 instance. That instance (A6⁺) is the same collision-resistance property on a 512-bit map, not
an extra assumption; it is collision-only, not target resistance, and A7 is not needed for the
upper bound. `v0.5` (§4.13) has a seed-bound two-block tag whose generic 320-bit `R` birthday
(`q²/2^321 ≈ 2^160`) is only an upper-bound term, not a reached attack cost; `v0.6` (§4.15)
replaces it with the one-block seed-bound tag, whose attacker-chosen map is graded: the staged
attack collides `(k_out, enc_seed[0..24])` at `2^224` and matches the linked-message 256-bit `X`
at `2^256`, tying the `v0.4` level at `≈2^256` (the generic 520-bit output birthday `2^260` is
not tight), while `v0.6`'s attacker-chosen key route is the 768-bit material birthday `2^384`.

**What the proof rests on, and what it does not.** No step replaces a primitive by a random
function as a *PRF*: a win is literally a collision in `I`, `O`, `R` or `D`, and the adversary's
tuple contains the colliding inputs, so the collision is computable from the tuple. For
`v0.3`/`v0.4`, CMT-1 rests
on the **collision resistance of the maps it collides** (A6), not on A3's PRF claim; CMT-3 rests
on A6's `O`-instance (written A6⁺), the same property on the 512-bit outer map. Both are
collision assumptions — equal outputs, not indistinguishability — and they correct the blast
radius in §6: if keyed BLAKE3 fails as a PRF *without* yielding collisions, forgery, MRAE and
IND-CPA fail, CMT-1 stays at `2^128`, and for `v0.3`/`v0.4` CMT-3 stays at `2^256` provided the
joint collision property A6⁺ holds on the 512-bit map. For `v0.6` the seed-bound map is graded:
its effective CMT-3 is `≈2^256` (matching `v0.4`) by the staged attack of §4.15, and the
`2^260` output birthday is only a generic upper-bound term. A collision-resistance failure in a marginal breaks the corresponding game
(at `2^128` for CMT-1, at `2^256` for the joint CMT-3 object); a joint-collision failure is a
strictly larger break of the pair. The *target* game of §4.5 (a given `(C, T)`) is a different
game: it hits a fixed 256-bit `subkey`, uses A2′, and its `≈2^-256`-per-candidate bound is
unchanged.

*Machine check.* `tools/commitment_lemma.py` encodes the construction with uninterpreted
primitives and checks the case split twice: once over finite bit-vectors and once over
**uninterpreted sorts** (no fixed width, with the ciphertext XOR abstracted as `Xor(C, KS)`).
`CMT-3` with no outer-input (`O`) or tag (`R`) collision is UNSAT (the coarser `I`/`R` form is
checked too, since `O₁ = O₂` implies `X₁ = X₂`); `CMT-1` with no `I`/`R`/derived collision is
UNSAT; a CMT-3 win with equal `enc_seed` is UNSAT (the scope the `O`/`R` assumptions are stated
over, because equal `enc_seed` and the common tag force equal keystreams); planting each
collision makes the corresponding game SAT. The uninterpreted-sort copy makes each UNSAT a
statement for all widths; agreement with the finite run is a check on the model. The same file
carries a concrete one-bit-message model that enumerates every tuple and classifies every win,
and runs without Z3. `formal/Commitment.v` proves the same case split as a Coq theorem with the
primitives as uninterpreted functions: equal `enc_seed` forces equal plaintexts, a CMT-3 pair
with both tags equal to the common `T` cannot satisfy both collision-freedom hypotheses, and a
CMT-1 pair with collision-freedom of `HC` and of the `(k_in, k_out)` map has equal contexts.
That is a kernel check of the implication, not of BLAKE3.
`tools/commitment_bound.py` recomputes every number above in exact integer arithmetic and
fails on a mismatch. (These checks are wired into `verify.sh` stage 1 and CI's `differential`
job, with `--require-z3` in CI, so a number or a skipped proof fails a gate rather than only a
manual run.)
`tools/commitment_search.py` moves the same routes into an `n`-bit
random-oracle model and runs them over independent seeds. At `n = 20` (8 seeds) the AAD and
key routes won 8/8 each at `2^(n/2)`, the salamander 5/8 at `q = 2^n`, and the
`T`-fixed-point and `(T, C)` meet-in-the-middle variants 0/8 at `2^(n/2)`; at `n = 24`
(12 seeds in two batches) the AAD and key routes won 8/8 each at `2^12`-class, the
salamander 10/12 at `q = 2^24`, and the two variants 0/8 at `2^12`. Every CMT-3 win carried
an `O` or `R` collision. The Z3 part is a width-parametric check of the *structural
implication*, not a formalization of BLAKE3; the search is a cost check, not a lower-bound
proof; the probability step is A6 for the marginals and A6⁺ for the joint CMT-3 object.

### Corollary (nonce misuse degrades exactly as SIV does, with one collision-shaped caveat)

If the adversary repeats a nonce, hops 1–3 are unchanged: the per-query tags still determine
independent keystreams (Thm 3), so two *different* `(A, M)` pairs under one nonce are still
encrypted with independent keys. What the adversary learns is:

* whether two `(A, M)` pairs are equal (equal pairs give identical tags, hence identical
  ciphertexts), and
* the message length.

This is the strongest misuse behaviour a deterministic scheme can have, and it is the whole
reason the per-message key is derived from the tag rather than from `(K, N)` alone — a
scheme in which it were derived from `(K, N)` would hand over `M₁ ⊕ M₂` on nonce reuse *by
construction*, and `src/lib.rs`'s `nonce_reuse_does_not_reuse_the_keystream` test exists to
make that failure mode impossible to introduce quietly.

**The caveat, stated rather than implied: `M₁ ⊕ M₂` is still what a tag collision hands over.**
"Degrades to equality" is the statement about what happens *when the tags differ*; it is not a
claim that two-time-pad leakage is impossible. If two distinct `(A, M)` pairs under one nonce
land on the same tag — the `q²/2^257` event of §4.5, and the same one Thm 3 rules out for a
*fixed* pair at `≈2^-256` (the inner-digest collision dominates the outer `2^-520` term) — then the two messages are encrypted under the *same* derived
keystream, and every ciphertext pair satisfies `C₁ ⊕ C₂ = M₁ ⊕ M₂`. An adversary does not even
need to cause the collision: whoever observes both ciphertexts gets the two-time pad, and can
then strip any known plaintext from one message off the other. So the honest statement of
misuse resistance here is: *nonce reuse leaks equality plus, with probability `q²/2^257`, a
two-time pad* — which is negligible for any feasible `q` (`2^-129` at `q = 2^64`), but is a
stronger leak than "equality" alone, and it is why §4.5's collision number matters to the
misuse story and not only to the proof's bookkeeping. A scheme that derived the keystream from
`(K, N)` would hand over the two-time pad *always* under misuse; this one hands it over only
inside an event an attacker cannot reach.

### Lemma (each hybrid preserves determinism — the obligation an MRAE reduction must discharge)

Every hop of Thm 4's chain replaces one object by another, and there is an obligation hiding in
"another" that is easy to miss: the ideal MRAE scheme is *deterministic in `(N, A, M)`* (a
repeated query repeats its answer, which is why equality is the only misuse leak), and the
adversary may repeat a query — including a *nonce*. If any hop replaced its object with
per-query freshness, the hybrid would answer a repeated query differently from the real scheme,
and the comparison would be vacuous for exactly the adversary the misuse claim is about.

The lemma is that no hop does that: after every hop the encryption oracle is still a **function**
of `(N, A, M)`.

* Hop 1 replaces `N₁ ↦ HC(K, N₁)` by a single fixed random function `F*`. A function, not a
  fresh draw: equal `N₁` gives equal subkeys, distinct `N₁` gives independent ones (§3 Thm 1's
  argument uses both halves).
* Hop 2 replaces the tag by `B3(k_N, ·)`, where `k_N` is derived from that fixed `F*`. Equal `N`
  gives equal `k_N`, so the tag remains a function of `(N, A, M)`.
* Hop 3 replaces `(enc_key, enc_nonce)` by a function of the tag, which is itself a function of
  the query.
* Hop 4 replaces each keystream by a uniform string **keyed by the derived pair**, not by the
  query: two queries that reach the same derived pair get the same string, and distinct pairs get
  independent ones. (Keying the replacement by the query instead would be the vacuity the lemma
  exists to rule out, and it would also erase the collision event the bound is counting.)

Determinism is therefore preserved hop by hop, and the *only* behavioural difference the ideal
world has — two distinct queries receiving the same answer — is precisely the collision event
whose probability is the `q²/2^257` term. That is the formal content of the Corollary above, and
it is the reason the bound may be read as "misuse degrades to equality plus a collision term"
rather than as a statement about nonce-respecting adversaries only. ∎

### The acyclicity lemma (encryption is a DAG — while *verification* is deliberately a fixed point)

SIV has an unusual dependency shape, and it is worth isolating because a different shape would
be unbuildable rather than merely weaker:

```
X = B3(k_in,  DOM_PRE || N || |A| || |M| || A || M)             X depends on M
T = B3(k_out, DOM_TAG || X)                                     T depends on X
(enc_key, enc_nonce) = B3(enc_seed, DOM_ENC || T)               the key depends on T
C = M xor KS(enc_key, enc_nonce)                                C depends on M and T
```

*Proof of acyclicity (the encryption direction).* Read the edges: `T -> key -> C`, and
`M -> T`, `M -> C`. There is no edge from `C` or from the derived key back into `T`, so the
graph is a DAG and each value is defined before it is used. ∎

**The *verification* direction is not a DAG, and the difference is load-bearing.** An earlier
revision of this lemma was titled "the construction is a DAG, not a fixed point", which
overclaims in the one direction that matters to the security argument — an auditor reading the
title against Thm 2's commitment bullet (which says a tag collision alone is not a salamander
because it "would have to be a fixed point of that coupling as well") finds the two statements
contradicting each other. They do not, once the directions are separated. A verifier holds
`(C, T *)` and accepts iff

```
T* = F_C(T*),   where  F_C(T) = B3(k_out, DOM_TAG ‖ B3(k_in, … ‖ A ‖ M′(T)))   and
                        M′(T) = C xor KS(B3(enc_seed, DOM_ENC ‖ T))
```

— a fixed-point test, exactly as the commitment argument says. What makes it *usable* rather
than a puzzle is that the fixed point is trivially computable and unique in the only sense the
scheme needs: `F_C(T)` depends on `T` only through the derived key, so a verifier evaluates it
once, in one pass, with no search (`T*` is an input, not an unknown). The DAG property above is
what guarantees *encryption* terminates without equation-solving; the fixed-point shape is what
makes *decryption* single-pass too — and it is also why the decryption entry points decrypt
before they can verify, which is the next bullet.

Two further consequences, both load-bearing:

* **Encryption needs the whole message before it can produce a byte**, because `T` is a
  function of `M` and the keystream is a function of `T`. That is why `encrypt` is two serial
  passes and why its latency does not shrink with more cores (`performance.md`).
* **Decryption must decrypt before it can verify, and cannot be reordered.** The verifier needs
  `T`, `T` needs `M`, and `M` needs the keystream that `T` selects — so the plaintext necessarily
  exists in the buffer before any tag comparison happens. That is a property of the *mode*, not
  of this implementation, and it is the reason the crate wipes the buffer on failure and never
  returns it, and the reason `tests/ctgrind.supp` exists at all: the accept/reject branch is
  unavoidable, so instead of removing it the crate isolates it in one function.

A construction that instead verified a tag *before* decrypting would have to commit to the
ciphertext rather than the plaintext, which is a different mode (and loses the misuse-resistance
argument above, since the tag would no longer bind the message content).

### Multi-key deployments, quantified

Every theorem above is a single-key statement, and the document used to leave the multi-key case
to the reader. It does not need its own analysis — the standard hybrid does it — but the numbers
are worth writing down, because the collision bounds of §4.5 are the ones that move.

Consider `Q` independent keys (one per device is the usual shape), each used for `q` queries, and
an adversary that wins if it breaks *any* of them. A hybrid over the keys — replacing the `i`-th
key's scheme by its ideal counterpart, one key at a time — gives

```
Adv^{priv}_{multi}(Q, q) ≤ Q · Adv^{priv}_{single}(q),      Adv^{auth}_{multi}(Q, q) ≤ Q · Adv^{auth}_{single}(q)
```

so Thm 4's bound gains the factor `Q` on every term, and in particular the collision term becomes
`Q · q²/2^257`. At `Q = 2^32` devices and `q = 2^32` messages each — 2^64 messages in total, well
past any real deployment — that is `2^(32+64-257) = 2^-161`, and the forgery term is dominated
by the key-guess route, `Q·q·2^-256 = 2^-192` (the fresh-tag-guess
route alone, `Q·q·2^-520 = 2^-456`, is not the leading term): the multi-user loss is not
what a deployment size costs.

Two things do *not* follow that factor, and one that does is worth naming separately:

* **The commitment properties (CMT-1/CMT-3) are per key.** A second key that opens a ciphertext
  is a statement about *that* pair of keys; a break for one key says nothing about another, so `Q`
  does not enter the `≈ 2^-256` target bound at all (it enters as "there are `Q` keys to *try* to
  attack", which is the next point). The `Q` factor below is the per-key union bound the theorems
  carry; the *attacker-chosen* commitment game of §4.5 is a separate obligation named there — its
  salamander route is priced by construction there, and Theorem 5 derives the tight `q²/2^512`
  bound under A6⁺.
* **the collision events do not cross keys.** Two tags that collide under *different* keys derive
  *different* keystreams (the KDF is keyed by that key's `enc_seed`), so the two-time-pad event of
  §3's Corollary is per key, and the `Q` factor above is a union bound over independent events,
  not a cross-key collision;
* **multi-target key search does divide the cost.** An adversary who is satisfied with breaking
  *any one* of the `Q` keys — and who has a per-key test, which forgery and the determinism
  property both give — pays `2^256 / Q` instead of `2^256`. That is the standard multi-target
  caveat, it applies to any 256-bit-keyed scheme, and it is the reason the README's table is a
  *per-key* statement: a device fleet of `2^32` should read its key strength as `2^224`, not
  `2^256`.

---

## 4. Composition hazards, and what happens to each

The question "does chaining the assumptions create new problems" has a general answer:
composition is safe when the pieces are used in *disjoint domains*, and unsafe when two
uses of one primitive can collide. Every pair of uses in this construction is enumerated
below. Nothing here is left implicit in the theorems above.

### 4.1 Two ChaCha20 uses at counter 0 — *the one residual, and its number*

`derive_material` burns counter 0 of `(subkey, sn)` for the two tag keys and counter 1 for the
encryption seed; the message keystream is counter 0 of `(enc_key, enc_nonce)`. So the derivation's
counter-0 block and the message keystream are both counter 0, separated by *key* and by *nonce*,
not by counter.

* Is it exploitable? No. For the two keystreams to be equal, `enc_key = subkey` and
  `enc_nonce = sn` must both hold; `(enc_key, enc_nonce)` is a 352-bit KDF output under a
  secret key and `subkey` is an HChaCha20 output under the master key, so the event has
  probability ≈ `2^-352`, and — the part that matters — **it is not computable without `K`**:
  both sides are secret-derived, so an adversary can neither detect it nor cause it. It is a
  statement about two values only the key holder can compute.
* The reason it is worth writing down at all is that it is the only place in the
  construction where a separation rests on a probability rather than on a structural
  disjointness. `src/lib.rs`'s `the_key_material_block_is_not_the_message_keystream` computes
  both keystreams for a spread of inputs and requires them to differ, so the collapse (point the
  message keystream at `subkey` with the derivation's nonce, or otherwise give the two call sites
  the same key and nonce) is a test failure.
* The structural remedy — start the message at a counter the derivation does not use (now
  counter 2, since `v0.3`'s derivation burns 0 and 1) — is **not available**: it changes every
  ciphertext, and the wire format is frozen (see `CHANGELOG.md`). It is recorded here as the one
  thing a future revision could do to convert this paragraph into a disjointness proof. It would
  also shrink the maximum message by two blocks unless the counter arithmetic is re-derived.

### 4.2 The same primitive for two purposes (BLAKE3 twice)

The tag and the per-message key derivation both use keyed BLAKE3, with **different keys**
(the tag's `k_in`/`k_out` vs `enc_seed`, independent by Thm 1) *and* different domain strings
*and* different input layouts. Even in the impossible case two of those keys coincide, the tag
is `B3(k, DOM_PRE ‖ …)` / `B3(k, DOM_TAG ‖ …)` and the key derivation is `B3(k, DOM_ENC ‖ T)`,
so the families remain separated by S1 (their distinct 8-byte prefixes). This is defence in depth: the separation does not depend
on the key derivation being right.

### 4.3 Cross-protocol key reuse (XChaCha20 / XChaCha20-Poly1305)

Standard XChaCha20 leaves the first four bytes of the 12-byte ChaCha20 nonce as zeros when
it extends a 24-byte nonce. If this crate did the same, then for the same `(K, N)` its
subkey would equal XChaCha20's, its two derivation blocks would equal XChaCha20's first two
keystream blocks, and `k_in`/`k_out`/`enc_seed` would coincide with values an XChaCha20
implementation exposes as keystream. The message keystream is *not* automatically shared —
this crate derives `enc_key`/`enc_nonce` from the tag, rather than encrypting under
`subkey` — but the tag keys and derivation blocks would overlap, which is a cross-protocol
hazard even before a tag collision. `SUBKEY_DOMAIN = "XSIV"` occupies those bytes
instead, so the two schedules diverge at the first block. The placement matters as much as
the value: putting the label in the *counter* would not separate this scheme from
XChaCha20-Poly1305, which leaves the counter at 0.
Pinned by `test_subkey_domain_occupies_nonce_not_counter` and
`test_domain_separators_are_pinned`.

This does not make the scheme interoperable with anything — it is *not* a standard, and
`README.md` says so — it makes the two schemes not collide.

### 4.4 Encoding ambiguity

`A ‖ M` alone is ambiguous: `("ab","c")` and `("a","bc")` concatenate identically. The two
`⟨len⟩₆₄` fields remove it, and because every field in the head is fixed width
(`8 + 24 + 8 + 8` — the domain, the nonce, and the two lengths; the key is not in
the encoding), the whole encoding is injective — this is A4, and it is discharged
here rather than assumed:

* the head is a fixed 48-byte layout, so its boundaries do not depend on the data;
* `N` is fixed width; `|A|`, `|M|` are fixed width;
* given the encoding, `|A|` and `|M|` are read off at fixed offsets, so `A` and `M` split
  uniquely;
* hence two different quadruples cannot produce the same byte string. ∎

`tools/encoding_injectivity.py` machine-checks this argument for arbitrary field lengths: it
re-derives the 8/24/8/8 layout from the source and proves the length-prefixed concatenation
injective with Z3 over byte sequences, with the 8-byte little-endian length encoding's
injectivity proved separately. The argument no longer rests on inspection alone.

Trailing zeros are covered by the same argument (`"c"` and `"c\0"` have different `|M|`),
and `test_aad_message_split_is_unambiguous` checks both. BLAKE3 is not length-extendable to
begin with (its finalisation is flagged), but the explicit lengths mean the construction
does not rely on that: even a Merkle–Damgård MAC under this encoding would be unambiguous
*as a function of the encoded input*.

### 4.5 Tag width, and the numbers it does and does not buy

**What the width does not do.** The rationale *commitment is a
collision property, so an `n`-bit tag caps it at `2^(n/2)`; 64 bytes gives exactly `2^256`, so
65 bytes gives `2^260`* is wrong in two ways. It treats commitment as a birthday
problem, where a commitment attack must hit the tag *it published* and is therefore a target
(see the commitment bullet of Thm 2) — the argument names the wrong property even though its
conclusion, "the tag must be wider than 32 bytes", is right for a different reason, given
below. And it treats the tag's 520 bits as independent, which they are not: the number it
produces, `2^260`, is not the birthday level of the v0.3 tag's same-key collision. That
level is where collision resistance lives, and for the v0.3 tag it is `2^128` (the v0.6
attacker-chosen CMT-3 game is different and is reached at `≈2^256` by the graded attack of
§4.15; `2^260` is only the generic output-birthday upper-bound term there). Keyed BLAKE3's
XOF output is

```
compress_xof(cv, tail, |tail|, counter, flags | ROOT)
```

— a function of the **256-bit chaining value**, the final block, its length, the counter and the
flags. Two inputs that agree on that state produce *byte-identical* tags, at every output length,
because every output block of the root is a function of the same state. Colliding that state is
`2^128` in the number of hashes computed, and no tag width can raise it: the tag is not 520
independent bits, it is a 256-bit state observed through a 520-bit window.

**This is not a property of this crate's encoding** — it is a property of BLAKE3's XOF, and the
general claim "a 520-bit XOF output gives more than `2^256` collision resistance" is false for
any input shape an adversary can search: two inputs that agree on the final block collide in the
output as soon as their chaining values do, whatever the caller's layout is. The same statement
holds for the derived `(key, nonce)` pair and for any other multi-block output of the same hash.
What the layout controls is only whether the adversary can hold that tail fixed, and here (as in
most encodings) it can.

**The collision is reachable by construction, which is why this matters.** The adversary does not
have to collide the whole input — only the state that enters a block it holds fixed. Take two
messages of equal length that agree on their final block `S`, and vary the bytes before it: the
chaining value entering `S` is a 256-bit value, so a collision in it costs a birthday search over
that state (`2^128` candidates), and the two colliding inputs then have identical
`(cv, tail, |tail|, counter, flags)` — hence identical tags, and therefore identical derived keys
and keystreams: two equal-length messages under that `(key, nonce)` are a two-time pad
(`C₁ ⊕ C₂ = M₁ ⊕ M₂`), since `derive_enc` is a function of the tag alone. The same argument
applies to a multi-chunk input by fixing the subtree that holds the tail and colliding the
prefix subtree's chaining value. This is a *collision* search, not a
preimage: the adversary needs the two tags to agree *with each other*. A tag that must be hit *as
given* — a forged tag, or a ciphertext that must open under a second key — is still a target, but
the object it hangs from is 256-bit: a second key succeeds by reproducing the 256-bit `subkey`,
with probability `≈ 2^-256` per candidate, so a full enumeration of the `2^256`-key space expects
`≈ 1` second key (existence `≈ 0.63`; a one-output game `≈ 0.368`, Thm 2) — key-search level. The *pure tag-collision* route — a
candidate whose `subkey` misses yet whose tag computation still lands on the given tag — is
`2^-520` per candidate under A7's tag instance (§2) and is dominated by the subkey route (a tag
*guess* is the `2^520` search; a key search cannot run more trials than there are keys).

**Consequently, the numbers are these, and the pair (target, birthday) is now written out
wherever the distinction matters. All of the classical bounds still carry at least 128 bits of
margin** (the BHT row below is the one exception: ≈`2^85` in the quantum random-oracle model
pinned in A5, not a classical bound).

| Event | Bound |
| --- | --- |
| Tag collision, same key and nonce, `q` queries (the worst case) | `q² / 2^257` (≈ `2^128` at the birthday point); distinct nonces improve it to `q²/2^513`-class |
| Derived `(key, nonce)` collision over `q` queries | `q² / 2^257` — see below: the tag term dominates it, and for *distinct* tags the KDF's own birthday is over a 328-bit state (256-bit chain value plus the 72-bit tail block), not the 352-bit output; a *fixed* tag reduces it to the 256-bit chain value (`2^128`) |
| A *second* key's tag agreeing with a given real tag (second open, commitment **against a given ciphertext**) | the object to hit is the tag's **effective state** (§ "The tag's commitment state" below), not the 65-byte output: a second key reproduces it with probability `2^-256` in `v0.3` (the 256-bit subkey, which dominates), `2^-512` in `v0.4` (the `(k_out, X)` block state), `2^-320` in `v0.5` (the 320-bit BLAKE3 root state), and `2^-520` in `v0.6` (the 704-bit one-block state is output-bound) — expected `≈1` / `2^-256` / `2^-64` / `2^-264` second keys over the key space. The *fresh-tag* forgery (adversary chooses `T`) is `2^-520` and is a different game |
| Forgery (one decryption query) | `≈ 2^-256` — a query computed offline under a guessed key, the same 256-bit `subkey` event as the commitment row above — plus the fresh-*tag*-guess route `2^-520`, which it dominates, and the tag-collision terms. **Forgery *strength* is `min(2^256 key search, 2^520 tag guess) = 2^256`** — this row is the per-query acceptance probability, not the strength; §8.1 writes the minimum out |
| **Attacker-chosen commitment game** (CMT-1/CMT-3 as the literature writes them — the adversary *outputs* both keys, both messages and `(C,T)`) | **two of its three routes are priced at `2^128`, both with identical plaintexts**: the *key* route (a `subkey` collision gives equal `k_in`/`k_out`/`enc_seed`) and the *AAD-context* route (an inner-digest collision under a fixed key and nonce gives equal `T`, and the KDF takes `T` rather than the context, so equal keystreams too). Both completions are immediate. A nonce change is **not** this route: it re-derives the keys and is hashed into `X`, so a second nonce must match the tag, and a subkey collision alone does not complete. The **different-message** route — the salamander — is **priced by construction at `≈ 2^256`; Theorem 5's refined bound is `q²/2^512` (the joint 512-bit outer-input collision plus the 512-bit tag), so the route is tight up to constants under A6⁺**: it needs `KS₁ ≠ KS₂`, so two keys, but the cheapest construction this document can find never searches the tag space — equal `k_out` first (a birthday over ≈`2^128.5` sampled keys), then a chosen-message search for the 256-bit inner-digest equality `X(k_in₂, C ⊕ KS₂(T)) = X(k_in₁, M₁)`, which ≈`2^256` candidates hit. See "The two commitment games" below |
| Exhaustive key search | `2^256` |
| Quantum: Grover on the key | `2^128` |
| Quantum: BHT collision finding on the 256-bit state | ≈`2^85` — quantum random-oracle model (A5; it also needs large quantum memory), and a property of *any* 256-bit state, SHA-256's collisions included; see the note below |

**The two commitment games, kept apart — and the one priced by construction rather than by a
bound.** Two different games are both called "commitment", and they do not share a number. Putting
the literature's names (`CMT-1`/`CMT-3`, invisible
salamanders) next to a `2^520` would let the reader assume the number belonged to the named
game. It does not — and, as the first bullet below records, `2^520` is not the *target*
game's number either.

* **The *target* game.** The adversary is *given* a ciphertext/tag
  `(C, T)` (a published one, say) and must produce a second key under which that same `(C, T)`
  validates. It has to hit a *fixed* value, so it is a target — but the value is the **256-bit
  `subkey`**, not the 520-bit tag: a second key whose subkey matches reproduces the derived
  material and everything downstream of it, so the event is `≈ 2^-256` per candidate key and the
  whole key space expects `≈ 1` second key (existence `≈ 0.63`; a one-output game `≈ 0.368`) — key-search level. This is the
  number in Thm 2's commitment bullet, in the table above, and in the README's security table.
  What the wide tag prices in this game is only the *pure tag-collision* route (`2^-520` per
  candidate, A7's tag instance in §2), which the `subkey` route dominates above 256 bits; below
  256 bits the tag itself
  becomes the binding object, which is why the width is not free to shrink (§4.10, and Thm 2's
  commitment bullet on the derivation route).
* **The *attacker-chosen* game — this is what the literature's CMT-1/CMT-3 are.** Those games are
  **not** "given a ciphertext": the adversary *outputs the entire tuple* — two keys (or two
  contexts), two messages, and the `(C, T)` — and wins if the one `(C, T)` validates under both.
  There is no fixed value to hit, so a target bound does not describe it. Theorem 5 supplies the
  number that does: a *collision* bound, not a target, `Pr[CMT-1] ≤ δ_I + δ_R + δ_D` and
  `Pr[CMT-3] ≤ δ_O + δ_R`; CMT-1 is `≈2^128` and tight, CMT-3 is `≈2^256` and tight under A6⁺
  for `v0.3`/`v0.4` (and `v0.6` ties at `≈2^256` by the graded attack of §4.15; `v0.5`'s
  generic `2^160` is only an upper-bound term).
  All three routes are priced just
  below; what Theorem 5 adds is the derivation that every completion *is* one of those
  collisions, so the prices are terms in a bound rather than isolated attacks.

**The tag's commitment state — and why 65 bytes is not 520 bits of *target* (correction).** A
target commitment is not a guess of a fresh tag: the adversary is given a *real* tag
`T = F(K*)` and must produce a second key `K′`. Write `F = g∘h`, with `h` the part of the
computation that feeds the final compression and `g` that compression and its XOF blocks. For
`K′ ≠ K*`, `Pr[g(h(K′)) = g(h(K*))] ≈ 2^-|h| + 2^-|output|`: matching the intermediate `h`
reproduces the tag, so the *smaller* object sets the bound, and once `|h| < 520` the 65-byte
width plays no role. (The fresh-*tag* forgery, where the adversary chooses `T`, is the reverse:
a random 520-bit `T` is unlikely to lie in a smaller image, and that number stays `2^-520`.)

| Revision | tag message | effective state `h` | target per second key | expected second keys | CMT-3 |
| --- | --- | --- | --- | --- | --- |
| `v0.3` | `DOM_TAG ‖ X`, 40 B, one block | the 256-bit `subkey` — everything below it is a function of the subkey | `2^-256` | `≈ 1` | `2^256` |
| `v0.4` | same 40 B | `(k_out, X)`: 256 + 256 bits | `2^-512` | `2^-256` | `2^256` |
| `v0.5` | `DOM_TAG ‖ enc_seed ‖ X`, 72 B, two blocks | BLAKE3 root state `(CV₁, tail)`: 256 + 64 bits | `2^-320` | `2^-64` | `≤ 2^160` (generic upper bound only) |
| `v0.6` | `DOM_TAG ‖ enc_seed[0..24] ‖ X`, 64 B, one block | `(k_out, block)`: 256 key + 448 free block bits | `2^-520` | `2^-264` | `≈ 2^256` (graded attack; ties `v0.4`) |

The `v0.5` row is the correction. BLAKE3's root output for a two-block message is
`compress(CV₁, tail, c, |tail|, ROOT)`, where block 0 is the first 64 bytes of
`DOM_TAG ‖ enc_seed ‖ X` and `tail` is the last 8 bytes of `X`; `CV₁` is 256 bits and the tail
64, so the tag is a function of a 320-bit state. Matching it costs `2^-320`, and the generic
tag-collision birthday is `q²/2^321` (≈`2^160` at `q = 2^160`), but that is only an
upper-bound term: no known CMT-3 attack reaches it, because a CMT-3 pair must also satisfy the
single-ciphertext/message linkage (best known constructions are far above, roughly
`2^289`–`2^320`). The 832-bit `(k_out, enc_seed, X)` input is **not** the binding object: any
collision in it requires `enc_seed₁ = enc_seed₂`, which a CMT-3 win excludes. The earlier
`2^-520`/`2^-264` and "CMT-3 `2^256` tight" statements were therefore wrong for `v0.5`.
**`v0.5` as implemented is dominated by `v0.4` on the target** (`2^-320`/`2^-64` expected vs
`2^-512`/`2^-256`), which is why it is not an RFC candidate; the `2^160` generic upper bound
is not used to reject it. The one-block outer input of exactly 64 bytes —
`DOM_TAG ‖ enc_seed[0..24] ‖ X` — has a 704-bit state, so its 520-bit output becomes the
binding object on the target: the target is restored to `2^-520` (`2^-264` expected). Its
attacker-chosen CMT-3 is **`≈2^256`**, a graded collision attack tying `v0.4` (collide
`(k_out, enc_seed[0..24])` at `2^224`, then match the linked-message 256-bit `X` target at
`2^256`); the 520-bit output birthday `2^260` is only a generic upper-bound term, not a tight
bound or an attack cost. That repair is implemented as the **`v0.6`** revision (§4.14, §4.15),
a separate wire format; `v0.5` is retained unchanged as a tested stepping stone.
`tools/tag_state.py` re-derives all four state sizes from the source layouts and checks every
number in the table.

For `v0.4` the correction is 8 bits: a non-empty ciphertext is `2^-512`, not `2^-520`, because
matching `(k_out, X)` is a 512-bit event; the empty-message `(k_in,k_out)` observation was the
same state bound, not a stronger one. The `v0.4` headline (`2^-512` per candidate, `2^-256`
expected, CMT-3 `2^256`) is unchanged. `v0.3` is unaffected: everything downstream of the
subkey is a function of the 256-bit subkey, so `2^-256` dominates the 512-bit tag state; the
"pure tag-collision" route is `2^-512` per candidate (state-bound), not `2^-520`, and remains
dominated. On the assumption side, the `v0.3` target is `A2′`'s subkey preimage; the
`v0.4`/`v0.5`/`v0.6` binding route is the named **A7-tag** (the tag-state target; output-bound
in `v0.6`), while `A3′` is the 512-bit pair guard — a complete route only for `v0.4`'s empty
ciphertext at `2^-512`, and not the binding route elsewhere. The 768-bit material inequality is
dominated by the pair and is not assumed.

**Why the two cannot be swapped, in one sentence each.** In the attacker-chosen game the adversary
is free to collect tags for `q` inputs *it chooses* and look for a **collision** among them. For
the *same-material* case that is the inner-digest birthday, `q²/2^257` with point **`2^128`** —
the chaining-value birthday of the table's first row, not a 520-bit target, and it is CMT-1's
completion (equal material forces equal keystreams, hence equal plaintexts). For the
*different-message* (CMT-3) case the collision is the joint 512-bit outer-input map or the
65-byte tag, `q²/2^512`, with point `2^256`; the same-material birthday cannot complete it,
because it would also force `M₁ = M₂`. **Theorem 5 derives the bound on completions by showing
that each is a collision in one of `I`/`O`/`R`/`D`; the three route prices below are those
collisions in the concrete construction.**
The completion depends on which route is being completed, and there are three:

* **Two keys whose derived material agrees** (a `subkey` collision). Tags and keystreams agree,
  so the completion is *immediate*: one `(C, T)` opens under both keys to the *same* plaintext.
* **Two contexts under one key whose inner digests agree.** The tag is the same, and the KDF takes
  the tag rather than the context, so the keystream is the same; the completion is *immediate*
  again — one plaintext under two contexts.
* **Two *different* messages.** This is the only circular-looking case: it needs two keys with
  different keystreams, and then an adversary who knows both keys would set
  `M₂ = M₁ ⊕ KS₁ ⊕ KS₂`, but `KS₂` is derived from `T₂ = T₁` — the shared tag — so the message it
  must exhibit to finish is the message it was trying to choose, making the completion look like a
  fixed point of the tag/keystream coupling. (This is the same `T* = F_C(T*)` shape the acyclicity
  lemma in §3 isolates for the *verifier*, where it is benign because `T*` is an input; here `T*`
  is what the attacker is trying to fix.) The construction below prices it without searching the
  tag space: fix `k_out₁ = k_out₂` first, then *choose* `M₁` — the tag is then
  `T = tag(K₁, N, A, M₁)` by construction, not a value to search — and the coupling collapses to
  a 256-bit inner-digest equality, `X(k_in₂, C ⊕ KS₂(T)) = X(k_in₁, M₁)`, which ≈`2^256`
  candidates satisfy.

Whether that last case blocks the completion, and at what cost, is **answered for the route this
document can construct — it does not block at the key-search level.** Fix `k_out₁ = k_out₂` (a
birthday over ≈`2^128.5` sampled keys), then *choose* the message: `M₁` fixes
`T = tag(K₁, N, A, M₁)` and `C = M₁ ⊕ KS₁(T)`, and the second opening needs
`X(k_in₂, C ⊕ KS₂(T)) = X(k_in₁, M₁)` — a `2^-256` event per candidate, ≈`2^256` candidates for a
hit, and `KS₁ ≠ KS₂` generically gives `M₁ ≠ M₂`. So the
honest statement is: *the target bound is `≈ 2^-256` per candidate key — the `subkey` preimage,
not a tag hit — and is proved under A2′; the attacker-chosen game's key and AAD-context routes
are broken at `2^128`, both with identical plaintexts; its different-message route is
**priced by construction at `≈ 2^256`**, and Theorem 5's refined bound (`Pr[CMT-3] ≤ q²/2^512`)
matches it up to constants under A6⁺.* The `2^128` birthday that starts the construction is
the price of one step; the known `≈2^256` completion is an attack that meets the refined upper
bound, so the gap is closed under A6's `O`-instance. §5 row 17 records the bound and the
instance, which is where a reader looking for "what would settle it" should go.

**Five consequences, stated plainly.**

* **The width is *not* what sets the target commitment bound — the 256-bit `subkey` is.** A
  candidate key that is not the real one opens
  a given ciphertext by reproducing the 256-bit `subkey = HC(K′, N₁)` (under A2′; that one value fixes `k_in`,
  `k_out` and `enc_seed`, and with them the derived key pair, the recovered message, the inner
  digest and the tag. So the attempt succeeds with probability `≈ 2^-256`, and enumerating the whole
  `2^256` key space expects **`≈ 1` second key** (existence `≈ 0.63`; a one-output game `≈ 0.368`) — key-search level, the same
  tier as the context route above. The *pure tag-collision* route — a candidate whose `subkey`
  misses and whose tag nonetheless lands on the published one — is `2^-520` per candidate under
  A7's tag instance (§2), and the `subkey` route dominates it. A 32-byte tag
  would raise the expectation from `≈ 1` to `≈ 2` and change nothing else; it is *not* the
  `2^256 · 2^-256 ≈ 1` non-committing failure the SIV literature is about. So the earlier rationale
  reached the right *decision* — a tag must not be short enough for its own guess route to become
  the binding object, which happens below 256 bits — through a *property* this construction does
  not have: the number to quote is the `subkey` preimage, `≈ 2^-256` per candidate key, not
  `2^-520` per candidate and `≈ 2^-264` over the key space, and not a `2^260` tag-collision
  birthday, which the width does not set. (For the v0.6 attacker-chosen game the graded CMT-3
  attack costs `≈2^256`, §4.15.)
* **What the width does *not* buy is collision resistance**, which is `2^128` either way, forgery,
  which is `2^256` either way (bounded by key search, which no tag length raises), or the target
  commitment bound above, which is `subkey`-bound. The width is kept because the format is frozen
  at revision `v0.3` *and* because it keeps the pure tag-collision route from ever being the weakest
  link: at 32 bytes that route would sit exactly at the 256-bit level, and at 16 bytes — the
  short-tag SIV family's setting — it would be `2^-128` per candidate and therefore the binding
  object. It does not by itself settle the *attacker-chosen* games of the literature, but
  Theorem 5 now bounds them (CMT-1 `≈2^128` and tight; for `v0.3`/`v0.4` CMT-3 `≈2^256` and
  tight under A6⁺, with `v0.6` tying at `≈2^256` by the graded attack), so the width
  still does not govern that bound; it prices the route the game would otherwise have to lean on.
* **The KDF's own collision is `2^164`, and it is dominated.** Two *distinct* tags `T₁ ≠ T₂` that
  yield the same derived pair must collide the state the KDF's root sees: the 256-bit chain value
  *and* the 72-bit final block (`T[56:65]` plus padding), so the birthday is over 328 bits —
  `2^164`, not the `2^176` a 352-bit output would suggest and not `2^128` either. It matters
  little, because a *tag* collision implies this one (equal tags ⇒ equal derived pairs) and is
  strictly cheaper at `2^128`, so the bound carries one collision term and the tag's number is
  the right one. What would be wrong is quoting `q²/2^353`: that is the birthday of the output
  size, and the state that produces the output is what constrains it.
  **The `T₁ ≠ T₂` qualifier is load-bearing.** With the tag *fixed* and only `enc_seed` varying —
  the cross-nonce case, where one received `T` must validate under a second nonce — the input
  `DOM_ENC ‖ T`, and therefore the 72-bit tail block, is fixed as well, so the state collision
  reduces to the 256-bit chaining value: `2^-256` per pair (a `2^-256` target per candidate
  nonce in the nonce-only game), a `2^128` birthday, not `2^-328` and not `2^164`. That is the
  same order as the inner-digest collision and *cheaper* than the cross-nonce tag match (`k_out`
  plus `X`, `2^-512` per pair), so the KDF collision is not the obstruction; the tag match is.
  The cheapest completion is a `subkey` collision with the 64-bit `N₂` held equal (`2^-256`,
  which fixes `k_out` and `enc_seed` together) plus the `X` collision the `N₁` change still
  requires (`2^-256`), i.e. `2^-512` per pair and `2^256` by birthday. The nonce-only target
  bound of `2^-320` (§5, §8.1) is untouched: it is a *tag*-match bound (`k_out` plus `X`) over
  the `2^192` nonce space, and the KDF collision is not a completing event on its own.
* **Confidentiality and forgery are not moved by the correction — `2^256` classically, `2^128`
  under Grover** (the number the 256-bit key design targets). The target key commitment is a
  256-bit `subkey` preimage as well, so Grover also gives `≈2^128` there; claw-finding adds no
  known advantage, but the target is **not** "unaffected". What is *not* 128-bit quantum is
  the collision property: a 256-bit state has a ~`2^85` quantum collision search (BHT), which
  is inherent to the state size — SHA-256's collisions have the same quantum bound — and is one
  more reason not to claim that the tag width buys post-quantum margin. The correction changes
  *bounds*, not a security level anyone could have relied on: `2^128` classical collisions were
  never reachable, and `2^-129` at `q = 2^64` queries was never the obstacle.
* **The one property the correction leaves exactly where it was is the escape from a birthday
  shortcut**: forgery and commitment are target problems, and the chaining-value shortcut of the
  first bullet above applies only when the adversary can search *both* sides. What it bounds is
  the adversary's ability to find *two* colliding tags, which is exactly the `q²/2^257` term in
  Thm 4's bounds and the two-time-pad event of §3's Corollary.

### 4.6 Counter discipline

`MAX_MSG_SIZE = 2^38` is exactly `2^32` blocks — the number of values a `u32` counter has,
with no margin. One block more would wrap the counter *inside a single message* and reuse
keystream from the start of that same message: silent, and catastrophic. The binding is a
`const` assertion in `src/lib.rs` (raising the limit does not compile), a run-time check on
every target including the 32-bit ones where `usize` cannot express the limit, a source
scan of every keystream call site (`tests/counter_range.rs`), and a Kani harness.
`formal/Counter.v` quantifies the arithmetic over *every* length: for all `L ≤ 2^38` the
block count is `≤ 2^32` and the last index `≤ u32::MAX`, `2^38 + 64` bytes need `2^32 + 1`
blocks, and the inner BLAKE3 input `2^39 + 48` bytes stays within `2^29 + 1` chunks
(indices `≤ 2^29`). The fixed-size tests pin the implementation; the Coq file is the `∀L`
statement the tests cannot express.

### 4.7 Tag truncation

Consuming only the first 28 tag bytes in the key derivation would leave the last
four bytes of the tag unable to affect the ciphertext — commitment nominally 256
bits and actually 224 (with a 32-byte tag; the 65-byte tag fixes the arithmetic).
`derive_enc` takes the whole tag, `test_every_tag_byte_reaches_the_ciphertext`
checks all 65 positions, and a Kani harness proves every byte is consumed. The same class of
bug in the *tag* input is caught by `test_tag_covers_every_aad_and_message_byte` and by the
Kani layout harnesses.

### 4.8 Lengths, widths and the 32-bit edge

`aad.len() + msg.len()` can exceed `usize` on a 32-bit target (where `check_lengths` cannot
fire, because the limit is larger than any `usize`), so the concatenating fast path uses
`checked_add` and falls back rather than wrapping. A wrapping sum would have picked a
branch by accident; an `overflow-checks` build would have panicked on caller input. This is
an *implementation* hazard that the composition created (the fast path exists only because
two hash call shapes were measured against each other), and it is written down here because
that is exactly how such things get lost.

### 4.9 What the composition does **not** introduce

The tag and encryption reduction uses A1–A4. The target key-commitment and Thm 4's key-guess
forgery term additionally use **A2′**, the hidden-key subkey preimage assumption of §2 (its
collision half is not used — A6's `D` instance charges the attacker-chosen key route);
that is a real extra assumption, not a consequence of A2, and it is listed rather than absorbed
into "A1–A4". The attacker-chosen commitment games use **A6** (Theorem 5), the collision-
resistance property of the maps the theorem collides; **A6⁺** is its 512-bit
outer-map instance, not a second primitive property. (Through `v0.2` there was
also L3.6 in §2.1 — a property of the tag layout rather than a step of the composition;
`v0.3`'s two-level tag removed it. A4 is the injectivity of the encoding, discharged in §4.4.)
In
particular, none of the following is assumed: that `k_in` and `k_out` are *separately*
derived (splitting one PRF block is fine, Thm 1); that a nonce is used once (that is the
misuse case, §3 Corollary); that the encryption is randomized (it is deterministic by
design); that the tag is secret (it is public, and Thm 3 does not need it to be).

---

### 4.10 The interaction inventory: why the combination adds no joint assumption of its own

This is the answer to the question "does putting ChaCha20, HChaCha20 and BLAKE3 together in
*this* way create a problem that none of them has alone?". The answer is a proof obligation,
not an opinion, and it has three parts: enumerate every use, enumerate every value that crosses
between uses, and show that each crossing is either a composition the L1 theorems already cover,
a *structural* disjointness, or a bounded-probability event. The enumeration has to be complete,
so the completeness argument is stated last and it is the part that is mechanised (a test).

**The seven uses.** Every cryptographic call **in the construction** is one of these, and the
inventory test (`tests/construction_inventory.rs`) fails if the set changes. There is one further
cryptographic call in the non-test source that is *not* part of the construction — the unkeyed
BLAKE3 hash behind `locked`'s key-integrity tag — and it is inventoried by the same test and
argued separately below; the sentence here is scoped to the construction because that is what
§4.10's case analysis is about.

| # | Call | Key | Input | Output | Consumed next by |
| --- | --- | --- | --- | --- | --- |
| U1 | `hchacha20` | `K` | `N₁` (16 B) | `subkey` (32 B) | U2 |
| U2 | `chacha20_keystream_raw`, counter 0 | `subkey` | `"XSIV" ‖ N₂` | `k_in ‖ k_out` (64 B) | U3a, U3b |
| U2′ | `chacha20_keystream_raw`, counter 1 | `subkey` | `"XSIV" ‖ N₂` | `enc_seed` (32 B) | U4 |
| U3a | `blake3_keyed_multi` (inner tag hash) | `k_in = U2[0:32]` | `"XSIV-PRE" ‖ N ‖ len ‖ A ‖ M` | `X` (32 B) | U3b |
| U3b | `blake3_keyed_multi` (outer tag hash) | `k_out = U2[32:64]` | `"XSIV-TAG" ‖ X` | `T` (65 B) | U4, and the wire |
| U4 | `blake3_keyed_xof` | `enc_seed = U2′[0:32]` | `"XSIV-ENC" ‖ T` | `enc_key`, `enc_nonce` | U5 |
| U5 | `chacha20_keystream` | `enc_key` | `enc_nonce`, counters 0… | keystream | XOR with `M` |

A *use* is not a call site, and the inventory test counts the latter because that is the
stronger signal: U3a appears as three call sites (the contiguous shape, the three-part shape
and the fallback taken when the allocator refuses the contiguous buffer), all hashing the same
bytes — the shapes are pinned to each other by `test_both_tag_call_shapes_hash_the_same_bytes`
— while U3b and `blake3_keyed_xof`'s single site are one each. The count in
`tests/construction_inventory.rs` therefore moves when a *site* moves, and §4.10's argument
below is about the uses.

**The values that cross.** `subkey` (U1→U2/U2′), `k_in ‖ k_out` (U2→{U3a,U3b}) and `enc_seed`
(U2′→U4), `X` (U3a→U3b), `T` (U3b→U4, and U3b→the wire), and the pair `enc_key`, `enc_nonce`
(U4→U5). Nothing else is passed between the calls, and that is a statement about the code which
the inventory test pins. So the case analysis below is over a finite, known set: no crossing can
be missed by construction.

**The one call outside the construction.** `locked::integrity_tag` calls unkeyed BLAKE3
(`blake3::Hasher::new`, not `blake3::hash` — the explicit hasher is used so its state can be
zeroized)
on the 32-byte key, to store an 8-byte tag beside it in the locked page (`src/lib.rs`, and §8.2's
Rowhammer row). It is inventoried by the same test (so a change to it fails there too), and it is
*not* in the table above because it is not part of the construction's composition: it is unkeyed
(no master key is involved), its input is the key itself rather than anything an adversary
controls, its output is compared and discarded (nothing is derived from it), and it relates no
two primitives. It is not "a second use of BLAKE3" in the sense §4.2 is about, so it adds no
assumption to the tree and no row to the pairwise table.

**Pairwise separation.** For each pair of uses that could in principle share a key, an input
point, or an output, the table says what keeps them apart and what kind of argument that is.

| Pair | Could they collide? | Separation | Kind |
| --- | --- | --- | --- |
| U1, U2/U2′ | no | `subkey` is U1's output and U2/U2′'s key: this is XChaCha20's own structure | composition, L3.2 then L3.1 |
| U2, U2′ | no | same key, same nonce, **different counter** (0 vs 1): distinct points of the block function, so distinct blocks under A1 | structural (counter) + L3.1 |
| U2/U2′ vs U5 | yes, probability `2^-352` | U2 (counter 0 under `subkey`) and U5 (counter 0 under `enc_key`) are both ChaCha20 at counter 0; separated by key *and* nonce, not by counter (§4.1). The event needs `enc_key = subkey` **and** `enc_nonce = "XSIV"‖N₂`, both secret-derived, so no one without `K` can compute or detect it | **bounded event, requires K** |
| U3a, U3b | no | different keys (`k_in` vs `k_out`, jointly pseudorandom by Thm 1) **and** input strings that differ in their first 8 bytes (`DOM_PRE` vs `DOM_TAG`) | structural (prefix) + Thm 1 |
| U3a, U4 | no | different keys and disjoint input spaces (`DOM_PRE` vs `DOM_ENC`) | structural (prefix) + Thm 1 |
| U3b, U4 | no | different keys (`k_out` vs `enc_seed`) and disjoint input spaces (`DOM_TAG` vs `DOM_ENC`) | structural (prefix) + Thm 1 |
| U4, U5 | not a collision but a *composition* | U4's output **is** U5's key; nothing is reused | by construction |
| U3b, U5 | no | `T` is public and U5's key is not derived from it in any invertible way: U5's key is `B3(enc_seed, DOM_ENC‖T)`, a PRF value under an unknown key | L3.3 |
| U1, U3a/U3b/U4/U5 | no | `subkey` never leaves U2/U2′ | structural |
| U3b, U3b (across two messages, same nonce) | yes, `q²/2^257` | tag collisions (§4.5) — the SIV term, not a composition term; the birthday is over the 256-bit chain value, not over the 520-bit output, and a collision here is also the two-time-pad event of §3's Corollary | L1.1 term |
| U4, U4 (two distinct tags, same nonce) | yes, `q²/2^257` | dominated by the tag collision above: two *distinct* tags collide in the derived pair only through the KDF's own 328-bit state (`2^164`), and a tag collision implies this event, so the tag's `2^128` is the binding number — not the generic `q²/2^353` of the 352-bit output | L1.2/L1.3 term |

**Two structural lemmas worth stating on their own**, because both are proved by inspection and
neither depends on a primitive being strong:

*Lemma S1 (the three BLAKE3 input spaces are disjoint).* U3a's input begins with
`DOM_PRE = "XSIV-PRE"`, U3b's with `DOM_TAG = "XSIV-TAG"` and U4's with `DOM_ENC = "XSIV-ENC"`;
all are 8 bytes and pairwise distinct, so no byte string is the input to two of them. Even in the
impossible case two of the keys coincide — `k_in`, `k_out` and `enc_seed` come from two ChaCha20
blocks, so a `2^-256`-class event — the BLAKE3 families remain separated by *input space* rather
than by key. ∎

*Lemma S2 (no cross-scheme keystream reuse with XChaCha20-Poly1305).* For the same `(K, N)`,
HChaCha20 gives both schemes the *same* subkey (both use `HC(K, N₁)` with the same `N₁`), so the
separation has to come from the second half of the nonce. XChaCha20-Poly1305's first data block
is `CC(subkey, 0⁴ ‖ N₂, 0)`; this crate's counter-0 key-material block is `CC(subkey, "XSIV" ‖ N₂, 0)`.
The two nonces differ in four fixed bytes, so these are evaluations of ChaCha20 at **different
points of its domain** — a structural separation, not a probabilistic one. This is why the label
sits in the *nonce* rather than the counter, and why it is a fixpoint of the format (§4.3). ∎ (The
counter-1 block `CC(subkey, "XSIV" ‖ N₂, 1)` is a third point, distinct from both by the counter.)

**Completeness.** The case analysis is exhaustive because (i) the seven uses are all the
cryptographic calls in the construction — mechanically checked — and (ii) the set of values that
flow between them is exactly the ones listed, so any interaction is a pair in the table above.
There is no interaction that the table does not cover, and the table's rows are each discharged
by one of: an L1 theorem, a lemma proved in §3, an inspection-level structural fact, or a
probability bound.

**Therefore the combination introduces no joint assumption of its own.** (A2′ is a direction of
one primitive, not a joint assumption about two.) Every joint use is covered by
the L1 reductions, which need the primitives only with *independent keys*; the keys are derived
and their independence is a theorem (Thm 1) rather than a hope; and the one place where two uses
share a point of a primitive's domain (the counter-0 uses U2/U5) needs the master key even to
detect. Nothing in this construction requires a joint assumption about ChaCha20 and BLAKE3 — no
"these two are unrelated" conjecture, no "this key is safe to use in both" conjecture.

**The one assumption the *encoding* added, and its removal in `v0.3`.** Through revision `v0.2`
the tag's input contained `K` as well as being keyed by `K`'s derivation. That was a property of
the chosen layout, not of BLAKE3, and so it was one further thing to assume on top of L3.1–L3.5 —
the sixth conjecture, L3.6, stated in §2.1 with its separation and its falsifier. It was
deliberately *not* counted as a composition hazard, because it was a statement inside a single
primitive (no ChaCha20 object and no BLAKE3 object were related by it), which is why the sentence
above read "no assumption that relates the two primitives" rather than "no assumption at all".
The two-level tag removes the conjunct: no hash message contains `K`, so there
is no encoding-introduced assumption, and the sentence above is the stronger "no
assumption of its own" in the plain sense. That removal is **not free**: a chosen-key search for
two keys with equal derived material, which gives one ciphertext opening under both, is *not*
closed by the two-level tag — for a fixed nonce, all three
derived values are functions of the single 256-bit `subkey`, so the route costs a `2^128` subkey birthday, not
`2^384` (Thm 1 consequence (c), Thm 2's commitment bullet). The
derivation does stay a standard cascade rather than a key-dependent-input step, which is the
L3.6 removal; the commitment trade is the price, recorded rather than glossed.

**What this does *not* prove, stated plainly.** It does not prove that ChaCha20 and BLAKE3 are
secure, and it cannot rule out a future cryptanalytic relation between them: if someone found a
relation that made this cascade break, that would be a break of L3.3 (the keyed BLAKE3 PRF
assumption) or of L3.1/L3.2, not a flaw in the composition — but the distinction would matter to
a user, so it is written here rather than left to be inferred. "No unknown problem" is not a
theorem anyone can prove about any construction; what is proven here is the weaker and precise
statement that *the composition adds no conjunct of its own*. In `v0.3` that is a literal
statement — the encoding introduces no *new* assumption (the commitment games' A6, §2, is
collision resistance of the maps the construction already uses, stated where Theorem 5 needs
it) — where through `v0.2` it came with the L3.6 caveat this paragraph used to carry.

### 4.11 Replacing A2/A2′: the direct-derivation alternative (implemented as opt-in `v0.4`)

The current derivation is `subkey = HC(K, N₁)`; one 256-bit value fixes `k_in`, `k_out` and
`enc_seed`. That is exactly why the target commitment costs `2^-256` per candidate and why A2′
is needed. A revision could break the bottleneck by deriving the three material values from `K`
directly, with three domain-separated keyed-BLAKE3 calls:

```
k_in     = B3(K, DOM_KIN  ‖ N, 32)
k_out    = B3(K, DOM_KOUT ‖ N, 32)
enc_seed = B3(K, DOM_SEED ‖ N, 32)
```

and then the tag/KDF exactly as now:

```
X = B3(k_in,  DOM_PRE ‖ N ‖ ⟨|A|⟩ ‖ ⟨|M|⟩ ‖ A ‖ M)
T = B3(k_out, DOM_TAG ‖ X)                      (65 bytes)
(enc_key, enc_nonce) = B3(enc_seed, DOM_ENC ‖ T)
C = M ⊕ ChaCha20(enc_key, enc_nonce)
```

HChaCha20 disappears; so do A2 (L3.2) and A2′. The scheme is then keyed by BLAKE3 (A3) for all
material and tag derivation and by ChaCha20 (A1) for the keystream; A6 covers the commitment
games, with its `O`-instance A6⁺ for the tight CMT-3 bound, and **A3′** (BLAKE3's hidden-key
material second-key guard on the 512-bit pair, §2) is the material guard. The **binding** target
statement at every length is the named **A7-tag** of §2 (the tag-map target instance), whose
state is `(k_out, X)`, 512 bits. A3′ is a complete route only for the **empty** ciphertext,
where pair equality forces tag equality; it is a guard, not a target route, once a message is
present (the pair does not fix `X`). The target commitment is the *second-key* event; the
ordinary forgery term is key guessing and uses neither. The figures below are
exact in `tools/commitment_bound.py` (`--v04`):

- **Target commitment.** The binding object is the tag's 512-bit `(k_out, X)` state. For an
  **empty** ciphertext it coincides with the 512-bit `(k_in, k_out)` pair, because `enc_seed` is
  unused and `X` is the empty-message inner digest; there A3′'s pair route and A7-tag's tag-state
  route give the same `2^-512`. For a **non-empty** ciphertext the binding route is A7-tag
  alone: a candidate's own inner hash can hit the `X` target, so `k_in` need not match, and the
  material pair gives only a guard (A3′), not a complete route. The `2^-520` tag *output* is
  rarer than the 512-bit state and does not set the target either.
  Over the actual `2^256`-key space the expected number of *second* keys is
  `2^256 · 2^-512 = 2^-256` (a full sweep contains the real key too, but an equal key is not a
  second opening and does not count); the per-candidate inverse `2^512` is an extrapolation
  **outside** the key space and is not an available attack. (Contrast v0.3: `2^-256` per candidate over `2^256` keys gives
  expected `≈1` *second* keys, so its commitment sits at key-search level.) An earlier revision of
  this subsection quoted the `2^520`/`2^-264` figures; that treated the tag as binding and
  missed the empty-ciphertext route. The 65-byte width sets neither case: the tag binds through
  its 512-bit block state, so the target is `2^-512` for every length.
- **Offline key-guess forgery: no improvement, `2^-256` per query.** A guessed `K′` is accepted
  if the ciphertext/tag it computes validates under the hidden `K*`. The cheapest route is
  `K′ = K*`, which happens with probability `2^-256`; the alternative, `K′ ≠ K*` reproducing the
  512-bit `(k_in, k_out)` pair (the empty-message *second-key* event), is `2^-512` and *smaller*.
  So the per-query forgery probability is `2^-256 + 2^-512` — key-search level, exactly as in
  `v0.3`. The `2^-512` figure is the chance that a *different* key opens the ciphertext; it is
  the commitment event, not a forgery bound, and treating the key sweep's *expected second-key
  count* as a forgery probability was a 256-bit error (a sweep contains `K*` and forges). The
  fresh-tag guess (no key at all) is `2^-520` at any length and is dominated. What `v0.4`
  improves is the target commitment's second-key count (`≈1` → `2^-256`), not forgery or key
  recovery (`2^256` in every revision).
- **Attacker-chosen key route.** For an empty message, two keys with the same 512-bit
  `(k_in, k_out)` open the same empty ciphertext with the same tag, so the key route is a
  **`2^256`** birthday (not `2^128`); the full 768-bit material collision is `2^384` but is not
  reachable within the `2^256`-key space. The AAD-context route remains `2^128`, so CMT-1 is
  `≈2^128`; CMT-3 is `≈2^256` (the joint outer-input collision under A6⁺), and the key route
  meets it.
- **Assumption list.** A1 (ChaCha20 **message keystream only** in this revision; the material is
  BLAKE3), A3 (BLAKE3 input direction: tag and material derivation), **A3′** (the 512-bit
  material second-key guard; a complete route for the empty target at `2^-512`, a guard
  otherwise) and **A7-tag** (the tag-map target instance of §2: the binding target statement at
  every length), plus
  A6 (chosen-key collision resistance for the attacker-chosen games, including the joint outer
  map). The target commitment is the *second-key* event; ordinary forgery is key guessing and
  needs no assumption. The HChaCha-specific
  A2/A2′ are gone, but the key-direction assumption class is **not** eliminated — it moves from
  HChaCha20 to BLAKE3. The A3 tree loss is the corrected `q_c` of §2.1.

The cost is a **wire-format change**: the derived material and therefore the ciphertext/tag
values change (the lengths need not). The current `v0.3` keeps the XChaCha20-style subkey and
A2′, is the original construction, still compiled and tested and reachable at `v03::`; its implementation, tests and KATs are unchanged. The alternative is
implemented additively as the opt-in `v04` feature (`src/v04.rs`, `v04::encrypt`/`v04::decrypt`),
with a dependency-built reference model (the vendored `blake3` path fork + RustCrypto
`chacha20`), a known-answer test (`KAT_TAG_HEX`/`KAT_CT_HEX`),
boundary and AAD/nonce-binding round trips, and `tests/vectors_v04.txt` — 25 rows generated by
`tools/gen_v04_vectors.py` from `tools/ref_impl.py` and replayed byte for byte, which is what
anchors v0.4's three domain literals independently of the crate's own constants (the Rust
model uses the same vendored `blake3` dependency, so the Python fixture is the
primitive-independent cross-language anchor). It provides
the **full v0.3 entry-point set** — allocating, in-place detached and both bounded decrypt
wrappers — with the `ultra` witness cross-checking the tag and the bytes on all four, and its
tags/ciphertexts are *not* interchangeable with `v0.3`'s. `v0.3` (now reached at `v03::`) is
untouched; enabling `v04` adds the module and its tests without changing any existing code
path. The A3 reliance is *higher* in the alternative (all material, not just the tag) and the
A2/A2′ reliance is zero; which is the better trade depends on how much one trusts keyed BLAKE3
relative to HChaCha20's key direction.

### 4.12 The `v0.4` theorems: the same composition with A3 in place of A2/A2′

§4.11 gives the construction and its numbers; this subsection gives the reductions, because the
numbers alone are not a security claim. Write `V(K, N) = (k_in, k_out, enc_seed)` for the three
domain-separated calls, and `Enc'/Dec'` for the v0.4 entry points. The tag, the KDF and the
keystream are *the same functions* as in `v0.3`; only `V` changes.

**Lemma V (the material triple is pseudorandom under A3).** For a uniformly random `K`, the
map `N ↦ (B3(K, DOM_KIN‖N, 32), B3(K, DOM_KOUT‖N, 32), B3(K, DOM_SEED‖N, 32))` is
indistinguishable from three independent uniformly random functions by a `q`-query adversary,
with advantage at most `3·Adv^{A3}(3q)` — one A3 application per component, the factor `3`
being the hybrid over the three domains. The three inputs are distinct for every `N` (the
8-byte domain prefixes differ), and the 32-byte outputs are truncations of A3's 65-byte output,
which A3 covers. The reduction is the ordinary multi-query PRF game: the challenger answers
all three domains, so no key is needed by the reduction.

*Proof.* Hybrid `H_i` for `i = 0,1,2,3`: the first `i` components are replaced by independent
random functions, the rest are the real B3 calls. A distinguisher between `H_{i-1}` and `H_i`
is an A3 distinguisher that forwards every query to the PRF challenger (the same uniformly
random `K` answers all three domains) and uses the challenge answers for domain `i`; its
advantage is at most `Adv^{A3}(3q)`. The triangle inequality over three hybrids gives
`3·Adv^{A3}(3q)`. ∎

**Theorem 1′ (material is a PRF of the nonce).** Under A3, `V(K, ·)` is a PRF; in particular the
256-bit `k_in`, `k_out` and `enc_seed` are each unpredictable, and jointly pseudorandom, at
distinct nonces with the Lemma V loss. There is **no subkey bottleneck**: a candidate key `K′`
is not tested against a single 256-bit `HC(K′, N₁)`; it must reproduce the 768-bit triple (or
collide in the tag). This is the structural change behind the new target number.

**Theorem 2′ (tag PRF).** For a uniformly random `K`,

```
Adv^{tag'}(q) ≤ (q_c+4)·Adv^{A3} + q(q-1)/2^257,
```

with `q_c ≤ (2·MAX_MSG_SIZE + 48)/64 + depth ≤ 2^33 + 28` the inner tree's compression calls
(L3.4) and
the four other A3 applications being the three material calls (Lemma V) and the outer tag. The
`q(q-1)/2^257` term is the same repeated-nonce chaining-value collision as Thm 2: it is a
property of the 256-bit `X`, not of the 65-byte width.

*Proof.* Replace `V` by three independent random functions (Lemma V, `3·Adv^{A3}`). Then `k_in`
is uniform and independent of every query, so `X = B3(k_in, DOM_PRE‖…)` is a PRF of the public
context by A3 (with the tree loss L3.4); replace it by a random function. With `k_out` uniform
and `X` random, `T = B3(k_out, DOM_TAG‖X)` is a PRF by A3. Within one nonce an `X` collision
gives equal tags (`q²/2^257`); across distinct nonces the per-pair route is the `k_out`- and
`X`-collision (`2^-512`) or the direct outer collision (`2^-520`), both dominated. The
accounting is Thm 2's, with `A2 + A1` (one HChaCha and one ChaCha block for the two tag keys)
replaced by the three material A3 calls; the KDF is not part of the tag function. ∎

**Theorem 4′ (SIV / deterministic-AE security).** For the same MRAE game as Thm 4,

```
Adv^{priv'} ≤ Adv^{A1} + (q_c+5)·Adv^{A3} + q²/2^257
Adv^{auth'} ≤ Adv^{A1} + (q_c+5)·Adv^{A3} + q·2^-256 + q·2^-520 + q²/2^257
```

where `q_c` is as above and each `Adv` is a multi-query advantage. The `Adv^{A1}` term is the
message keystream only; the key-material block that Thm 4 charges a second time is gone, because
`V` is BLAKE3. The `q_c+5` is `q_c` (inner tree) + 1 (outer tag) + 1 (KDF) + 3 (material).
The forgery-key-guess term **does not improve**: a guessed `K′` equal to `K*` forges with
probability `2^-256`, so no design can move the auth bound below key-search level. The `2^-512`
figure belongs to the *second-key* (target commitment) event — a guessed key *different* from
`K*` that still opens the ciphertext — not to auth. For the empty ciphertext it is A3′'s pair
route (`(k_in, k_out)` equality forces the tag); for every length it is A7-tag's 512-bit
tag-state route. A3′ is a guard outside the empty case; A7-tag is the binding target statement.
The pure fresh-tag guess is still `q·2^-520` and is dominated. Key recovery
stays `2^256`; the only improvement is the commitment count.

*Proof.* The five hops are Thm 4's with hop 1 replaced: Lemma V gives three independent uniform
values per nonce (instead of the HChaCha subkey plus two ChaCha blocks), at the stated loss.
Hops 2–4 are unchanged (tag cascade; KDF output; one-use keystream). Hop 5's key-guess route is
recomputed: a guessed `K′` is accepted iff its tag matches the real one. The event `K′ = K*`
accounts for `2^-256`; a *different* `K′` needs the 512-bit `(k_in, k_out)` to agree (the
message is recovered under the guessed key, so `k_in` enters the inner digest), `2^-512`, or a
direct 520-bit tag collision, `2^-520`. The first dominates, leaving the same `q·2^-256` term as
`v0.3`; the `2^-512` route is the second-key event and is not a forgery term. The fresh-tag
guess needs no key and is `2^-520` per query. ∎

**Theorem 5′ (commitment).** The structural lemma is Theorem 5's with the joint `O`-collision
added: a winning tuple is an `I`-, `O`-, `R`- or `D`-collision; CMT-3 is `O` or `R`, and CMT-1
is `I`, `R` or `D`. The tag and KDF are unchanged, so `δ_I(q) ≤ q²/2^257` and
`δ_R(q) ≤ q²/2^513` as before; the joint `O` collision is `δ_O(q) ≤ q²/2^513`. `δ_O` charges
only pairs with different `enc_seed`, as in Theorem 5 — every CMT-3 pair has that property, and
the excluded equal-`enc_seed` `O`-collisions are CMT-1. `δ_R` stays over all pairs (CMT-1 uses
it); the CMT-3 `R` event is a subset. The `D` object changes. A same-plaintext (`CMT-1`) completion needs equal tags *and* equal keystreams: for a
non-empty message that requires all three of `k_in`, `k_out`, `enc_seed` (768 bits), but for an
**empty** message `enc_seed` is never used, so a collision in the 512-bit `(k_in, k_out)` pair
suffices. Therefore `δ_D(q) ≤ q²/2^513 + q²/2^769` (the 512-bit term dominates). In the ideal
model,

```
Pr[CMT-1] ≤ δ_I + δ_R + δ_D  =  q²/2^257 + 2·q²/2^513 + q²/2^769
Pr[CMT-3] ≤ δ_O + δ_R        =  2·q²/2^513  =  q²/2^512
```

CMT-1 still has **128-bit security**, and the leading `2^128` is now *one* route (the
AAD/context inner-digest collision) rather than two: the key route is a 512-bit birthday at
`2^256` for empty messages (or a 768-bit birthday at `2^384` for non-empty ones, which is not
reachable within the `2^256`-key space), not a 256-bit subkey birthday at `2^128`. CMT-1 is
tight at `2^128` through the AAD route (fix `K,N,M`, vary `A`); CMT-3 is **`2^256` and tight
under A6⁺** (the joint outer-input collision), matching the known salamander construction —
the same refinement as v0.3's Theorem 5 (§4.5).

**Target commitment and offline forgery for v0.4.** These are not Theorem 5's games; they are
the target games of §4.5, and the binding object is the tag's effective state `(k_out, X)` —
512 bits — for **every** ciphertext length. For an empty ciphertext this is also the 512-bit
`(k_in, k_out)` pair (`enc_seed` is unused); for a non-empty one, matching `(k_out, X)` does not
need `k_in` to match, because `X` is a target the candidate's own inner hash can hit. So the
per-candidate probability is `2^-512` throughout, not `2^-520` for non-empty (§4.5's state
table; the 65-byte width does not set it). Over the actual `2^256`-key
space the expected number of *second* keys is `2^-256` (the real key is in the sweep but is not a
second opening); `2^512` is the per-candidate inverse, an extrapolation outside the key space,
not an attack. Offline key-guess forgery is **not** improved: a guess equal to `K*` forges with
`2^-256`, so the per-query auth probability stays key-search level (`2^-256`; the distinct-key
`2^-512` event is the commitment count above, not a forgery route). Key recovery remains `2^256`.

**Assumption map.**

| | `v0.3` (now `v03::`) | `v0.4` (`v04` feature) |
| --- | --- | --- |
| Key material | A1 + A2 (+ A2′ hidden-key subkey preimage) | A3 (input direction) + A3′ (512-bit material second-key guard; not a target route outside the empty case) |
| Tag | A3 | A3 |
| Keystream | A1 | A1 (message keystream only) |
| Commitment (attacker-chosen) | A6 | A6 |
| Commitment (target) | A2′ (subkey preimage) | A7-tag (the tag's 512-bit state, `2^-512`, binding at every length); A3′ is an equal `2^-512` pair route for the **empty** ciphertext only |
| Tag PRF loss | `Adv^{A2}+Adv^{A1}+(q_c+1)·Adv^{A3}` | `(q_c+4)·Adv^{A3}` |
| DAE private loss | `2·Adv^{A1}+Adv^{A2}+(q_c+2)·Adv^{A3}` | `Adv^{A1}+(q_c+5)·Adv^{A3}` |
| Forgery key guess | `q·2^-256` (key guessing; no assumption) | `q·2^-256` (key guessing; unchanged — `K′ = K*` forges) |
| Target commitment | `2^-256`/candidate, expected `≈1` over the key space | `2^-512`/candidate, expected `2^-256` over the key space (the `(k_out, X)` state for every ciphertext; the empty-message `(k_in,k_out)` observation is the same state bound) |
| Attacker-chosen key route | `2^128` | `2^256` (empty), `2^384` (full material) |
| AAD/context route | `2^128` | `2^128` |

The trade is exact: `v0.4` removes A2 and A2′ (HChaCha20 entirely) and removes A1 from the
material, but it **adds A3′ and the named A7-tag** — two BLAKE3 key-direction statements — in
A2′'s place. The named-assumption count does **not** fall: it stays at five
(`A1, A3, A3′, A6, A7-tag` versus `A1, A2, A2′, A3, A6`), and all key-direction trust moves to
the same primitive as the tag; the class of assumption does not disappear. (A7-tag alone gives the
tag-state target bound for every length; A3′ is retained not as a second target bound but as the
formal 512-bit material guard and the independent empty-message route, now with the dominated
768-bit inequality dropped.) The expected number of
second keys over the key space falls from `≈1` to `2^-256`; offline forgery stays `2^-256` per
query (key guessing — `K′ = K*` forges — so no design can improve it), and key recovery is still
`2^256`. It does not remove A6;
the attacker-chosen games are Theorem 5's in both revisions, with the tight CMT-3 bound adding
A6⁺.

### 4.13 The `v0.5` revision (implemented): seed binding does **not** restore the `2^520` target (correction)

The `2^512` in §4.11 is not a width limit; it is the empty-message shortcut. The opt-in `v0.5`
revision keeps the direct material derivation and computes the tag as

```
T = B3(k_out, DOM_TAG ‖ enc_seed ‖ X)
```

instead of `B3(k_out, DOM_TAG ‖ X)`. An empty ciphertext no longer bypasses `enc_seed`. But the
72-byte outer input is **two BLAKE3 blocks**, and the root output is
`compress(CV₁, tail, c, |tail|, ROOT)` with a 256-bit `CV₁` and an 8-byte tail — a 320-bit
effective state. The target is therefore set by that state (§4.5), not by the 65-byte output:
**`2^-320` per candidate, not `2^-520`.** The proof is §4.12's with the corrected `R` instance.

- **Target commitment:** `2^-320` per candidate (the tag's 320-bit root state, i.e. the named
  **A7-tag** route; A3′'s 512-bit pair guard is not a target route here, because a pair match
  does not fix the tag, which now binds `enc_seed`; the fresh-guess route is `2^-520`), so over
  the `2^256` key space the expected number of second keys is **`2^-64`**, not `2^-264`. That is
  **worse** than v0.4's `2^-512` per candidate / `2^-256` expected, not better: the two-block
  root loses 192 bits of state relative to v0.4's one-block `(k_out, X)`.
- **Offline key-guess forgery:** `2^-256` per query, as in every revision — a guess equal to
  `K*` forges. The `2^-320` state event is a *different* key's chance to open the ciphertext
  (the `2^-64` second-key count above), not a forgery route; the fresh-*tag* guess remains
  `2^-520`. Key recovery stays `2^256`.
- **Attacker-chosen games:** CMT-1 remains `2^128` (the AAD/context inner-digest route; the key
  route is the 768-bit material birthday at `2^384`). The generic 320-bit root-state collision
  birthday for `R` is `q²/2^321` (≈`2^160` at `q = 2^160`), but that is only an upper-bound
  term — no known CMT-3 attack reaches it. The 832-bit `(k_out, enc_seed, X)` input is not the
  binding object (a CMT-3 pair excludes `enc_seed₁ = enc_seed₂`), and the single-ciphertext /
  message linkage keeps the best known constructions far above the generic birthday (roughly
  `2^289`–`2^320`). The known `2^256` salamander construction applies to `v0.3`/`v0.4`; `v0.5`
  has no such reachable attack, and `2^160` must not be quoted as an achieved CMT-3 cost.
- **Status: `v0.5` as implemented is dominated by `v0.4` on the target** (`2^-320` vs `2^-512`
  bits per candidate, `2^-64` vs `2^-256` expected) and does not achieve the goal that
  motivated the seed binding. The minimal repair is a **one-block, 64-byte** outer input —
  `DOM_TAG ‖ enc_seed[0..24] ‖ X` — whose 704-bit state exceeds the 520-bit output, restoring
  `2^-520` per second key / `2^-264` expected; its attacker-chosen CMT-3 is a graded
  `≈2^256` attack tying `v0.4`, with the 520-bit output birthday `2^260` only a generic
  upper-bound term. That repair is **implemented as the `v0.6` revision** (§4.14, §4.15),
  keeping `v0.5` unchanged as a tested stepping stone.
  `tools/tag_state.py` checks every number in this section.
- **No counter-0 coincidence:** because the material is BLAKE3 rather than ChaCha20, the only
  ChaCha20 call is the message keystream. §4.1's `(subkey, sn)`/`(enc_key, enc_nonce)`
  coincidence — a probability statement that exists only in v0.3 — is absent structurally in
  v0.5, not merely bounded.
- **Full API and witness:** `v0.5` provides `encrypt`/`decrypt`, the in-place detached pair,
  and both bounded decrypt wrappers. Under `ultra`, the independent witness cross-checks all
  four: the tag *and* the ciphertext on both encryption entry points, and the whole decryption
  (tag and plaintext) on `decrypt` and the in-place decrypt.
  The witness's v0.5 material and tag functions are separate from its v0.3 ones, and the
  domain literals are duplicated and pinned by a unit test (the witness may share only the
  specification, not the crate's code).
- **Independent anchor:** `tests/v05.rs` is a dependency-built Rust reference model (the
  vendored `blake3` path fork + RustCrypto `chacha20`; it pins construction/layout, not
  primitive independence), a KAT, boundary/tamper/in-place/bounded tests and a property test.
  `tests/vectors_v05.txt` is generated by `tools/gen_v05_vectors.py` from
  `tools/ref_impl.py` and replayed byte for byte, so the construction is anchored in a
  primitive-independent second language as well.
- **Cost/status:** another wire-format change (tags differ from v0.4's), 32 extra bytes in one
  hash, and a KAT/model update. It is implemented behind the opt-in `v05` feature.
  **It is not an RFC candidate as implemented**: the two-block tag drops the target to
  `2^-320` per candidate / `2^-64` expected, weaker than `v0.4`'s `2^-512`/`2^-256` target
  (the generic `2^160` CMT-3 upper bound is not a reached attack cost). The
  RFC choice on commitment strength is between the shipped default, `v0.4`, and the one-block
  seed-binding form `v0.6` (§4.14, §4.15). The 64-byte repair is implemented there as a separate
  wire format; `v0.5` itself is left unchanged as the tested stepping stone.


### 4.14 Revision selection: what to standardize

Four constructions now exist as code. They differ only in the material derivation
and/or the outer tag input; the KDF, the keystream and every length are identical, and the
tags/ciphertexts are **not** interchangeable between revisions.

| Revision | material | tag input | target / expected second keys | CMT-3 | Forgery | API / status |
| --- | --- | --- | --- | --- | --- | --- |
| `v0.3` (`v03::`) | `HChaCha20(K, N₁)` subkey, two ChaCha20 blocks | `DOM_TAG ‖ X`, 40 B | `2^-256` / `≈1` | `2^256` | `2^-256` per query | allocating + in-place + bounded; frozen |
| `v0.4` (`v04`) | three keyed-BLAKE3 calls from `K` | `DOM_TAG ‖ X`, 40 B | `2^-512` / `2^-256` | `2^256` | `2^-256` | full API; minimal-change alternative |
| `v0.5` (`v05`) | same as v0.4 | `DOM_TAG ‖ enc_seed ‖ X`, 72 B | `2^-320` / `2^-64` | `≤2^160` (upper bound only) | `2^-256` | full API; **dominated on target**, kept as a stepping stone |
| `v0.6` (`v06`) | same as v0.4 | `DOM_TAG ‖ enc_seed[0..24] ‖ X`, 64 B | `2^-520` / `2^-264` | `≈2^256` (graded; ties v0.4) | `2^-256` | full API; **default**; seed-binding RFC candidate |

* **`v0.3` is the interoperability baseline, now reached at `v03::`.** Its wire format is
  frozen and was the crate default until `v0.6` took that place (README, "Wire format");
  a caller who wants the `2^-256`-target format opts in explicitly. Its target commitment
  is key-search level (`≈1` second key over the key space), and it is the only revision
  whose counter-0 concern (§4.1) is a probability statement rather than absent.
* **`v0.6` is the default and the seed-binding RFC candidate.** It restores the
  full 520-bit target (`2^-264` expected) and ties `v0.4` on attacker-chosen CMT-3 at
  `≈2^256` (graded collision attack; the `2^260` output birthday is only a generic
  upper-bound term), with the same five named assumptions as v0.5 and no new primitives.
  It is a new wire format; nothing about `v0.3` changes.
* **`v0.4` is for callers who want the direct BLAKE3 material with the smallest code change**
  (full API, including the in-place detached pair and both bounded decrypt wrappers). It
  improves the *second-key* commitment count from `≈1` to `2^-256` but, as corrected in
  §4.11, not forgery.
* **`v0.5` must not be standardized.** Its 72-byte tag leaves a 320-bit target state
  (`2^-320` per candidate, `2^-64` expected), so it is dominated by v0.4 on the target and by
  v0.6 on everything; the generic `2^160` CMT-3 birthday is an upper-bound term, not a
  reached attack cost. It remains in the tree, tested, as the documented origin of the
  repair.

### 4.15 The `v0.6` revision (implemented): the one-block seed-bound tag

This is the repair §4.13 describes, implemented behind the opt-in `v06` feature with the full
`v0.3` entry-point set.

```
k_in     = B3(K, DOM_KIN  ‖ N, 32)
k_out    = B3(K, DOM_KOUT ‖ N, 32)
enc_seed = B3(K, DOM_SEED ‖ N, 32)
X        = B3(k_in, DOM_PRE ‖ N ‖ le64(|A|) ‖ le64(|M|) ‖ A ‖ M, 32)
T        = B3(k_out, DOM_TAG ‖ enc_seed[0..24] ‖ X, 65)
(enc_key, enc_nonce) = B3(enc_seed, DOM_ENC ‖ T, 44)        split 32 / 12
C        = M ⊕ ChaCha20(enc_key, counter 0, enc_nonce)
```

**The one-block budget.** `DOM_TAG` is 8 bytes and `X` is 32; the remaining 24 bytes of the
64-byte block are `enc_seed[0..24]`. This is the only choice that (a) binds key material *other
than* `k_out` into the tag, (b) removes the empty-ciphertext shortcut, and (c) keeps the input
inside one BLAKE3 block. The final compression sees the 256-bit `k_out` and the 512-bit block
minus the fixed 8-byte domain prefix: **704 bits of effective state** against a **520-bit
output**.

**Numbers (exact in `tools/commitment_bound.py --v06` and `tools/tag_state.py`).**

* **Target commitment (second key, `K′ ≠ K*`):** output-bound at **`2^-520` per candidate**;
  over the `2^256` key space the expected number of second keys is **`2^-264`**. The binding
  assumption is the named **A7-tag** (the tag-map target instance of §2) at its output bound;
  A3′'s `2^-512` pair guard is **not** a target route here — a pair match alone does not produce
  the tag, which also binds `enc_seed[0..24]` — and the fresh-tag route coincides at `2^-520`.
* **Key recovery / forgery:** key recovery `2^256`; offline key-guess forgery `2^-256` per query
  (a guessed key equal to `K*` forges — no design improves this), plus the dominated fresh-tag
  `2^-520` and `q²/2^257` collision terms, exactly as in v0.4/v0.5 (§4.12).
* **Attacker-chosen commitment:** CMT-1 `2^128` through the AAD/inner route. CMT-3 is
  **`≈2^256`**, not the tag's `2^260` output birthday. The joint outer map is graded:
  stage 1 collides `(k_out, enc_seed[0..24])` (448 bits, birthday `2^224`); with that
  material pair, the attacker chooses/derives a linked message and searches for the 256-bit
  inner-digest equality `X₁ = X₂`, a 256-bit target costing `≈2^256` (not a `2^128`
  birthday, because the common ciphertext/message schedule links both openings), winning
  with `M₁ ≠ M₂` through the differing full `enc_seed` KDF. Total `≈2^256`, tying `v0.4`'s
  tight attack. The `2^260` figure is only the generic 520-bit output-collision `R`
  upper-bound term, not a tight bound or a security level; A6⁺ as a generic 704-bit `O`-
  collision assumption does not hold at that cost and is not used that way.
* **Assumptions:** A1 (message keystream only), A3, A3′ (the 512-bit material second-key guard,
  not a target route), A6 and A7-tag (the binding tag-state target) — the same five as v0.5. No
  new primitive.
* **Structural cleanliness:** no HChaCha20, so v0.3's counter-0 derivation/keystream
  coincidence (§4.1) is absent, not merely bounded. The master key is the BLAKE3 key in every
  material call and never a hash-message value.
* **What the 24-byte prefix does and does not bind.** `enc_seed[0..24]` is tag-bound, so an
  empty ciphertext no longer bypasses the seed and a second key must match that prefix (or hit
  the 520-bit output). `enc_seed[24..32]` is **not** in the tag, but the full 32-byte seed keys
  the KDF, so a candidate that ignores it produces a different keystream and fails the tag on
  the recovered message; the unit tests pin both halves of this statement.

**Wire format and API.** `K` 32 B, `N` 24 B, `A`/`M` ≤ `2^38` B each, `C` = `|M|` bytes,
`T` 65 B. The tag and ciphertext are **not interchangeable** with v0.3/v0.4/v0.5 for the same
inputs. `v0.6` provides `encrypt`/`decrypt`, the in-place detached pair and both bounded decrypt
wrappers; under `ultra` the independent witness cross-checks the tag *and* the ciphertext on
both encryption entry points and the whole decryption on `decrypt`/in-place decrypt. This is
the same API surface and the same fail-closed decision shape as v0.5.

**RFC-grade anchors.** `tests/v06.rs` is a dependency-built Rust reference model (the vendored
`blake3` path fork + RustCrypto `chacha20`; it pins construction/layout, not primitive
independence), a KAT, boundary/tamper/in-place/bounded tests and a property test;
`tests/vectors_v06.txt` has 25 rows generated by `tools/gen_v06_vectors.py` from
`tools/ref_impl.py` (which self-checks against RFC 8439, the XChaCha draft and BLAKE3's official
vectors first) and is replayed byte for byte — this Python reference is the primitive-independent
cross-language anchor. The primitive call sites are counted by
`tests/construction_inventory.rs`, the counter/tweak scopes by `tools/reachable_tweaks.py`, and
the state/target numbers by `tools/tag_state.py` and `tools/commitment_bound.py --v06`. CI
compiles it natively (default, `ultra`, single-gate), for bare-metal `thumbv7em-none-eabihf`, and
executes its tests under qemu on aarch64/i686/powerpc64/riscv64.

**Residuals, stated rather than implied.** The commitment statements remain a material
second-key guard, a tag-state target assumption and collision assumptions on BLAKE3 (A3′,
A7-tag, A6), not theorems in the standard model; A7-tag is the chosen-key target statement §2
separates from A6 and from A3, and A3′ is a guard, not a key-recovery lower bound. The quantum rows of §5.1 are
unchanged (Grover on the 256-bit key, BHT on the 256-bit chain value); the 520-bit output buys
classical tag-guess margin, not a larger key. `v0.6` inherits every operational caveat of the
default (deterministic encryption, nonce discipline, the counter-0 statement's absence, and the
fault-injection limits of the decision).

**Status.** `v0.6` is the **seed-binding RFC candidate** *and the crate's default*; `v0.3` remains compiled, tested and reachable at `v03::`, and the
interoperability baseline, `v0.5` is retained only as a tested stepping stone.

## 5. Falsification programme

A security claim that cannot say what would refute it is not a claim. Each row states the
refutation, and the status of the attempt.

| # | Claim | What would refute it | Status |
| --- | --- | --- | --- |
| 1 | A1, A2, A3 (PRF security of the primitives) | A distinguisher for ChaCha20 / HChaCha20 / keyed BLAKE3 | **Not attempted, and not attemptable by test**: these are open problems in cryptanalysis. The evidence is the primitives' standing, their published test vectors (replayed here), and the fact that the construction's use of them is standard. Which primitive holds which property, and what each break would cost, is written out for readers in `README.md`'s "Security level" ("On the primitives") — including that the two are ARX relatives rather than independent bets. Row 18's reduced-round experiment is a harness validation and a search for *reduced-round*-style structure; it is not a distinguisher for the full-round primitive |
| 2 | Tag is a PRF over `(N,A,M)` | Two distinct `(N,A,M)` with equal tags under one key | A *fixed* pair is out of reach (`2^-256`, the inner chain-value target); *searching* for a pair is the chain-value birthday, `q²/2^257` (§4.5), also out of reach. *Structural* variants tested: length ambiguity, A/M swap, trailing zeros, single-byte changes in A and M, key and nonce reaching the tag. Not testable: both numbers are bounds on computation |
| 3 | Key commitment **against a given ciphertext** (the target game) | A `(C,T)` that opens under two keys | Against a given `(C,T)` this is a target and stays out of reach — but the object to hit is the 256-bit `subkey`, not the tag: `≈ 2^-256` per candidate key, `≈ 1` second key over the whole key space, key-search level, and not a bound the width sets (§4.5). The *birthday* level for a colliding pair is `2^128` (§4.5), which an invisible-salamander attack against a fixed ciphertext cannot use. *Mechanism* tested: both derived tag keys reach the tag (`test_tag_binds_both_derived_keys`) and Kani proves the inner head's domain/length fields and the outer input are what the spec says (the symbolic harnesses do not vary the nonce; the concrete the `tag_matches_the_model_with_*` harnesses rebuilds the head with it and compares all 65 bytes). **The literature's CMT-1/CMT-3 games are attacker-chosen, not this target; Theorem 5 bounds them** — see the row below and §4.5, "The two commitment games" |
| 4 | Keystream is tag-dependent | `ct₁ ⊕ ct₂ = M₁ ⊕ M₂` under one nonce, or `ct` invariant under an AAD change | **Tested**: `nonce_reuse_does_not_reuse_the_keystream` (message change, AAD change, first-block check, attached and in-place paths) |
| 5 | The two ChaCha20 uses are separate | The key-material block equals the message keystream | **Tested**: `the_key_material_block_is_not_the_message_keystream` (16 trials, key, nonce and keystream compared); the residual is §4.1 |
| 6 | The KDF consumes the whole tag | A tag byte that does not move the derived key | **Proved + tested**: Kani (all 65 bytes consumed), `test_every_tag_byte_reaches_the_ciphertext` |
| 7 | The encoding is unambiguous | Two quadruples with the same encoding | **Proved by inspection** (§4.4) + `test_aad_message_split_is_unambiguous` |
| 8 | The counter cannot wrap inside a message | A message length above the bound that still encrypts | `const` assertion (build failure), `tests/counter_range.rs`, Kani |
| 9 | Nonce reuse leaks only equality | Two distinct `(A,M)` under one nonce with the same tag or keystream | Tested at the keystream level (#4); the tag collision that would *additionally* give `C₁ ⊕ C₂ = M₁ ⊕ M₂` is a `2^128` search (§4.5, §3 Corollary), so that half is a bound rather than a test |
| 10 | Cross-scheme separation | Keystream agreement with XChaCha20-Poly1305 for one `(K,N)` | Tested at the derivation level: the label is in the nonce, not the counter (`test_subkey_domain_occupies_nonce_not_counter`) |
| 11 | The implementation matches the design | A divergence between `src/lib.rs` and the specification above | Differential testing against an independent Python reference, published KATs (RFC 8439, the XChaCha draft, BLAKE3's official keyed vectors), the independent implementation in `src/witness.rs` under `ultra`, and the Kani layout harnesses |
| 12 | An adversary cannot get unverified plaintext | A decryption failure that returns bytes, or that returns them for a moment the caller can observe | `tests/security.rs`, the wipe contracts, and `tools/fi_check.sh`'s `wipe-skipped` row |
| 13 | **The combination needs no joint assumption of its own** (§4.10; A2′ is a key-direction assumption on one primitive, not a joint one) | An unlisted call site of a primitive (the inventory covers the seven construction uses *and* the one standalone unkeyed hash), or two listed uses sharing a key/domain/point in a way the table does not list | **Mechanised**: `tests/construction_inventory.rs` counts the cryptographic call sites in the non-test source and fails if the set changes, and pins the two structural lemmas (S1: the three BLAKE3 input spaces are disjoint by their 8-byte prefixes; S2: this crate's counter-0 key-material block is at a different ChaCha20 point than XChaCha20-Poly1305's first data block, for the same key and nonce) |
| 14 | U2/U5 share counter 0 (§4.1) | The key-material block equals the message keystream for one `(K,N,M)` | **Tested** for a spread of inputs (`the_key_material_block_is_not_the_message_keystream`); a real collision needs the master key to compute, so it is a probability statement (`≈2^-352`) rather than an attack |
| 15 | **L3.6** [REMOVED in `v0.3`]: the tag was a PRF in the master key even though the master key was also in the tag's input (§2.1) | Through `v0.2`: a distinguisher for `K ↦ B3(D(K), … ‖ K ‖ …)` that is not a distinguisher for `x ↦ B3(k, x)` at a fixed input | **No longer a claim.** The two-level tag has no hash message containing `K`, so there is nothing to refute; the row records the removal rather than an attempt. (The `v0.2` evidence was: not attemptable by test — a statement about a primitive's internal structure — supported by BLAKE3's design, a separation showing the black-box reduction cannot exist, and the fact that every `H(k ‖ m)`-shaped MAC rests on the same assumption. `v0.3` removed the assumption instead of arguing it.) |
| 16 | The tag-collision birthday is `2^128`, not `2^260` (§4.5) | An argument that some state other than the 256-bit chain value binds the tag; or a collision search cheaper than `2^128` | **Derived here, not tested**: it is a bound on computation. What the harnesses do pin is the premise — that the tag is exactly the root XOF of the encoded input — through the published keyed-BLAKE3 KATs, the differential reference implementation, and `src/witness.rs` under `ultra` |
| 17 | **Commitment in the attacker-chosen games (CMT-1/CMT-3)** — the adversary outputs both keys (or contexts), both messages and `(C,T)` and wins if one `(C,T)` opens under both (§4.5) | A CMT-3 completion cheaper than `2^256` (i.e. a break of A6's `O`-instance, or of `R` over different-`enc_seed` pairs), or a CMT-1 completion cheaper than its `2^128` AAD/key routes | **Theorem 5 bounds both games: `Pr[CMT-1] ≤ δ_I+δ_R+δ_D` (`≈2^128`, tight), and `Pr[CMT-3] ≤ δ_O+δ_R` (`≈2^256`, tight under A6⁺).** (a) *Key route*: a `subkey` collision at `2^128` gives two keys with identical derived material, hence identical tags *and keystreams*; the two decryptions are byte-identical (Thm 2's commitment bullet). Closed in `v0.2` by the `K`-in-input step, **not** closed by the two-level tag — the honest record of that trade. (b) *Context route*: two chosen contexts (a different AAD, with the key, nonce and message held fixed — a nonce change moves `k_in`/`k_out` *and* `enc_seed`, so equal inner digests would not even give equal tags or keystreams: the cross-key search is still a `2^128` birthday, it just does not complete; a subkey collision alone also does not complete, because `N₁` is hashed into `X` and the tag inputs differ even when the derived keys agree) whose inner digests `X` collide at `2^128` give the same tag, and the KDF takes the tag rather than the context, so the same keystream follows; one `(C,T)` validates under both contexts with the same plaintext and no fixed point (Thm 2's context bullet). (c) *Different-message route* — the salamander: needs two keys with `KS₁ ≠ KS₂`. The cheapest construction this document can find never searches the tag space: fix `k_out₁ = k_out₂` (a birthday over ≈`2^128.5` sampled keys), *choose* `M₁` so the first opening is satisfied by construction (`T = tag(K₁, N, A, M₁)`, `C = M₁ ⊕ KS₁(T)`), then search for a second opening whose 256-bit inner digest agrees, `X(k_in₂, C ⊕ KS₂(T)) = X(k_in₁, M₁)` — ≈`2^256` candidates — which generically gives `M₁ ≠ M₂`; the price is `≈ 2^256`, not `2^520`; Theorem 5's refined upper bound is `q²/2^512`, so this construction meets it up to constants — the earlier `2^128` bound was the marginal `X`-collision, not the 512-bit pair `(k_out,X)`. The target bound (`≈ 2^-256` per candidate key, the `subkey` preimage) does not describe any of the three. **The marginal instances of A6 cannot supply the joint bound:** the two can be equal, so A6 lists the 512-bit outer map `O` explicitly (its `O`-instance is written A6⁺) and `tools/joint_collision_separation.py` shows the marginals do not imply it — the same collision property on a wider map, not a separate conjecture. The `O` term is charged only over pairs with different `enc_seed` (equal `enc_seed` and the common tag force equal keystreams); `R` stays stated over all pairs because CMT-1 uses it, and the CMT-3 `R` event is a subset. `tools/commitment_lemma.py` checks that equal-`enc_seed` CMT-3 is impossible and that every CMT-3 win has different `enc_seed`. A7 is not needed for the upper bound. **For `v0.5` the same lemma applies but its generic `R` state is 320 bits** (72-byte tag, two BLAKE3 blocks, §4.5), and its 832-bit `O` instance cannot be hit, so its generic upper-bound term is `q²/2^321 ≈ 2^160`, not a reached attack cost (the linkage keeps best known attacks far above it); `v0.5` is dominated by `v0.4` on the target. **For `v0.6` the seed-bound outer map is graded:** collide `(k_out, enc_seed[0..24])` at `2^224`, then match the linked-message 256-bit `X` at `2^256`, so CMT-3 costs `≈2^256` and ties `v0.4`; the `2^260` generic output birthday is only an upper-bound term, and A6⁺ as a generic 704-bit collision assumption does not hold at that cost. |
| 18 | **A2/A3 at reduced rounds**: the particular statistical and algebraic falsifiers the experiment runs would see reduced-round-style structure if it were present at the production counts | A deviation from the random baseline at HChaCha 20 / B3 7 in the avalanche, differential, birthday or preimage statistics, or a partial-key SAT recovery there | **Run, negative at the production counts; the positive controls fire** (`tools/reduced_rounds.py` + `tools/reduced_rounds.c`, §5.3): at HChaCha 2 rounds the one-bit input difference has mean weight 67.7/256 and 1,240 of 2^23 trials have ≤32 active bits (4–20 rounds: 128.0, zero); 32-bit birthday counts are 0.97–1.03× expected at every round (HChaCha 20: 8,101 vs 8,192; B3 7: 8,178 vs 8,192, Poisson σ≈90); Z3 recovers a 32-bit key word from the full output in 0.12 s at HChaCha 2 rounds and one B3 1-round instance, then times out at HChaCha 4/6/20 and B3 2/3/7. This does **not** prove full-round PRF security (row 1): it shows these tests are not blind and that they see no structure at the round counts used |

Rows 1, 16 and 17 are the honest boundary: **no test in this repository, and none that could be
written, falsifies or establishes them.** Row 1 is the standing bet that every
symmetric scheme makes; row 16 is a bound derived by hand, and the
tests around it check the premises of the derivation rather than the number; row 17 is now a
*closed* bound statement, not an open gap — Theorem 5 bounds CMT-1 at `2^128` (tight) and CMT-3
at `2^256` (tight under A6⁺), and the known salamander construction matches the latter up to
constants, so there is no interval left to close. What remains assumption-shaped is A6's
`O`-instance (joint outer-input collision resistance), the same public-collision property as
the marginal instances rather than a new conjecture. (Row 15, the `v0.2`
`K`-in-input assumption L3.6, is marked removed above: `v0.3`'s two-level tag no longer takes
that step. Row 17's routes: a `subkey` collision at `2^128` breaks the *key* route completely
and an inner-digest collision between two chosen contexts breaks the *context* route equally
completely, both with the two openings sharing a plaintext; the *different-message* route (the
salamander proper) is priced by the same construction that meets the bound — fix `k_out₁ =
k_out₂`, choose `M₁`, search ≈`2^256` candidates for the 256-bit inner-digest equality — and
Theorem 5's `q²/2^512` charges it under A6⁺, so the price and the bound agree.)

### 5.1 The falsification procedures: what an attacker runs, and what it costs

The table above says what would refute each claim; this says *how* someone would go about
refuting it, so that "out of reach" is a number attached to an algorithm rather than a feeling.
Per-attempt costs are in primitive calls (one HChaCha20, the two ChaCha20 blocks of the
derivation — counter 0 for the two tag keys and counter 1 for `enc_seed` — and the two BLAKE3
hashes for the tag), and the numbers are work, not wall-clock.

| Target | Procedure | Per attempt | Where it dies |
| --- | --- | --- | --- |
| **Confidentiality** (fresh nonce, no plaintext oracle) | guess the key: for each `K′ ∈ {0,1}^256`, recompute the tag of one known `(N, A, M)` and compare; on a hit, decrypt everything | ≈ 4 calls (HC, the derivation's counter-0 block, and the two tag hashes) | `2^256` attempts; `2^256/Q` for an attacker satisfied with any of `Q` devices (§3, multi-key) |
| **Forgery** | submit `(N, A, C, T)` guesses to the decryption oracle, or search the key space and then forge *legitimately* | 1 verify (oracle) or ≈ 4 calls (key search) | `≈ 2^-256` acceptance per query — the tuple can be computed *offline under a guessed key* `K′`, and is accepted when `K′`'s 256-bit `subkey` is the real one — with the blind fresh-*tag* guess at `2^-520` (the tag is a PRF of `(N,A,M)`, Thm 2) dominated, or `2^256` key search. Note the per-query route needs the key: a guess is accepted with probability `≈ 2^-256`, and the oracle is what tells the attacker whether the guess was the key |
| **Key commitment** (a second key that opens a *given* ciphertext) | for each candidate `K′`: derive the material from `subkey = HC(K′, N₁)`, decrypt `C` under the tag-derived key pair, recompute the tag over the recovered `M′`, compare with `T` | ≈ 7 calls (HC, both derivation blocks, the KDF, and the two tag hashes), plus the candidate's keystream and re-hash, which are per byte | under A2′, the chance that any one candidate works is `≈ 2^-256`: it has to reproduce the 256-bit `subkey`, which the derivation makes sufficient (the direct `2^-520` tag hit is dominated by it), so over the whole `2^256` key space the expected number of second keys is `≤ 1` — the random-function model puts the existence probability at `≈ 0.63` and the exactly-one game at `≈ 0.368`, but those are the model's Poisson split, not an extra assumption; the claim is key-search level, not a `2^-264` event. **A 32-byte tag would raise that to `≈ 2`**: the width is not what sets this (§4.5) |
| **Tag collision** (the two-time-pad event of §3's Corollary) | *with the key*: fix `N`, `A`, the lengths and the final block; vary the prefix; hash until two prefixes collide in the 256-bit chaining value. *Without the key*: wait for the birthday event in the traffic | 1 hash per candidate (with the key); zero (without) | `2^128` by birthday. The keyless variant is the one to fear, because at the moment it happens the two-time pad costs the observer *nothing* |
| **The context route to a non-committing ciphertext** (attacker-chosen game, CMT-3's context half) | fix one key, nonce and message; choose two AADs and search for an inner-digest collision `B3(k_in, DOM_PRE ‖ N ‖ le64|A₁| ‖ … ) = B3(k_in, … A₂ …)` (the nonce must be held fixed: a nonce change moves `k_in`/`k_out` *and* `enc_seed`, so equal inner digests would not give equal tags or keystreams and the completion fails — the cross-key digests themselves are still a `2^128` birthday) | 1 inner hash per candidate; the birthday over the 256-bit digest is `2^128` | the tag is `B3(k_out, DOM_TAG ‖ X)`, so equal `X` gives equal `T`; the KDF's input is the tag, not the context, so `(enc_key, enc_nonce)` — and the keystream — are equal too. One `(C,T)` therefore validates under both contexts with the same plaintext: an immediate completion at a `2^128` birthday, no fixed point. It is the *attacker-chosen* game, so the *target* commitment is untouched; the same 256-bit digest is why the *key-holder* target is `≈ 2^256` rather than `2^520` |
| **The derivation route to a non-committing ciphertext** (attacker-chosen game, the key half) | choose `K₁ ≠ K₂` and search for two keys whose derived material agrees — `(k_in, k_out, enc_seed)`, all functions of the 256-bit `subkey = HC(K, N₁)` | 1 HC + 2 CC per candidate key | the triple is a function of the 256-bit `subkey`, so two agreeing keys are a `subkey` **collision at a `2^128` birthday**, and it gives equal tags *and* equal keystreams — one ciphertext opening under both. Through `v0.2` this route was **closed by `K` in the tag input** (equal material still gave different tags); `v0.3`'s two-level tag does **not** close it (Thm 2's commitment bullet, §4.10). It is `2^128` — infeasible — and it is the *attacker-chosen* game, so the *target* commitment (`≈ 2^-256` per candidate key, the `subkey` preimage) is unaffected |
| **Encoding and parsing** (length ambiguity, `A`/`M` re-split, trailing zeros, a tag byte that does not reach the ciphertext) | the differential suite's byte-position scans, the KATs, the Kani layout harnesses | — | §4.4 proves injectivity; §7 names the harnesses; §4.7 records the one member of this class that *was* real (a 28-byte tag truncation) |
| **The implementation** (a divergence from the specification, a secret-dependent branch, a skipped wipe) | `tools/ref_impl.py` differential, `src/witness.rs` under `ultra`, ctgrind, the fault campaign, Kani | — | §7 and `tests/README.md` |

### 5.2 What we cannot run, and in what order the argument would fall

Four programmes are out of reach here, and it is worth naming what each would take down, so the
weight of the claims is visible:

1. **A full-round distinguisher for ChaCha20, HChaCha20 or keyed BLAKE3.** Kills L3.1/L3.2/L3.3 and
   with them every claim in this document. Published cryptanalysis reaches 7–8 of ChaCha20's 20
   rounds and reduced-round BLAKE2/BLAKE3 only; a full-round result would be a major one.
2. **A concrete distinguisher for the *two-level* tag cascade.** Through `v0.2` this item was the
   L3.6 gap: the single-level tag's hash key `D(K, N)` and its message both depended on the master
   `K`, so no black-box reduction from L3.3 was available (this rests on §2.1's
   reduction-impossibility argument; the separation there covers the equal-secret
   key-dependent-input shape, which the `v0.2` map did not literally have). `v0.3` removed that
   construction, so the tag is now an ordinary
   A3 cascade and the only thing that would refute it is a break of A3 (item 1). What remains
   worth naming is narrower: a distinguisher that separates the *cascade* `B3(k_out, DOM ‖ B3(k_in,
   …))` from a random function while leaving `x ↦ B3(k, x)` a PRF — i.e. a failure of the cascade
   lemma for BLAKE3 specifically. That would be a structural property of keyed BLAKE3 the
   assumption list does not name, and none is known.
3. **A collision attack on BLAKE3's 256-bit chaining value cheaper than `2^128`, that can be
   mounted with the final block held fixed.** Kills the collision bound, and with it the
   nonce-reuse story (the two-time pad stops being negligible) — this is the most attractive
   target for a practical attacker, because `2^128` is the smallest *classical* number in
   §4.5's table (the BHT row is smaller but only in the quantum random-oracle model, A5).
4. **Anything that makes the target preimages cheap** — structure in BLAKE3's key-versus-message
   separation that a 520-bit tag *target* search could exploit, or the same in HChaCha20 for the
   256-bit `subkey`, which is what actually sets the key-commitment bound (§4.5). This is the
   inversion question rather than the
   unpredictability one: it would say the tag map is *invertible* where the assumption list says
   only that it is *unpredictable*. (Through `v0.2` this item was paired with L3.6, which said the
   composed map was unpredictable; `v0.3` removed the composed map, so the pair is now A3 against
   its inversion, which is the ordinary PRF-versus-preimage distinction — plus **A2′**, the
   hidden-key subkey preimage statement, which is the tighter of the two and the one the target
   commitment row rests on; `v0.4` replaces that with the named **A7-tag** on the tag map as the
   binding target at every length, plus **A3′** as the 512-bit material second-key guard (and the
   complete empty-message route), so this item reaches v0.4 through A7-tag (binding) and A3′
   (guard) rather than A2′.)

### 5.3 The reduced-round experiment: running the falsifiers on the primitives themselves

Rows 1 and 18 are about the primitives' full-round behaviour, which no test can settle. What
*can* be run is the smaller, honest question: do the statistical and algebraic tests that are
supposed to detect reduced-round structure actually detect it, and do they see any of it at the
round counts this construction uses? `tools/reduced_rounds.c` is the compute kernel (one
pthread per core; no dependencies) and `tools/reduced_rounds.py` compiles it, cross-checks its
full-round outputs against an independent pure-Python implementation, and (with Z3) runs the
algebraic side. Full run on an 8-vCPU host on 2026-12-04:

```
python3 tools/reduced_rounds.py --threads 8 --trials 8388608 --samples 8388608 --bits 18
```

2m47s wall, 19m43s user (7.1 cores busy). Per configuration: 2^23 one-bit-difference trials
(fresh random key/nonce/block each trial), 2^23 birthday samples on the 32-bit truncated output,
and the 18-bit preimage search with 8 hits per configuration.

| Test | HChaCha 2 rounds | HChaCha 4–20 rounds | B3 1 round | B3 2–7 rounds |
| --- | --- | --- | --- | --- |
| Mean differential weight (key direction, of 256) | **102.8** (min 53) | 128.0 (min 82–88) | 126.0 (min 80) | 128.0 (min 83–89) |
| Mean differential weight (input direction) | **67.7** (min 22) | 128.0 (min 81–89) | 126.0 (min 80) | 128.0 (min 84–88) |
| Trials with ≤32 active bits (of 2^23; input direction) | **1,240** | 0 | 0 | 0 |
| 32-bit birthday count vs 8,192 expected | 8,062 / 0.984× | 0.985–1.03× | 8,271 / 1.01× | 0.973–1.01× |
| log2(mean trials) for an 18-bit preimage (baseline 18) | 17.78 | 17.17–18.40 | 18.30 | 17.25–18.89 |
| Z3, 1 unknown key word, full 256-bit output | **sat, 0.12 s, verified** | unknown at 20 s | sat once in 9.7 s (verified), once unknown | unknown at 20 s |
| Z3, 2 unknown words | unknown at 20 s | unknown at 20 s | unknown at 20 s | unknown at 20 s |

The production configurations are HChaCha 20 (twice: the subkey and the two derivation blocks)
and B3 7 (the compression function under both tag keys). At those counts every row is the
random-function value: mean weight 128.0, no low-weight differentials in 2^23 trials, birthday
counts within about one Poisson standard deviation (σ≈90; HChaCha 20 is 8,101 = 0.989×, B3 7 is
8,178 = 0.998×), preimage effort at 2^18, and no partial-key SAT recovery. The positive controls
are in the left and middle columns: at two HChaCha rounds the input-direction differential is
visibly structured, and Z3 recovers a 32-bit key word from the full output in 0.12 s; at one
B3 round it does so once. From four HChaCha rounds (two B3 rounds) this solver is at its wall.

**What this does and does not mean.** It means the falsifiers are not blind — they see the
reduced-round structure they are designed to see — and that they see none of it at the rounds
used. It does **not** mean the primitives are secure: a distinguisher with advantage below the
experiment's resolution, a structure these particular statistics do not look for, or an
algebraic attack better than this Z3 encoding would all be invisible here, and a solver timeout
is a statement about the solver, not a lower bound. Row 1 remains the standing assumption; this
subsection is evidence that the assumption is not being tested with a broken instrument.

Everything else in this document has been attacked with the tools that exist here, and the
record shows the programme is not vacuous: four implementation defects were found and fixed by
exactly this kind of reading (the 28-byte tag truncation in `derive_enc`, and in the `locked`
module the wrong `madvise` arity, the wrong `MADV_DONTDUMP` value and the unaligned `madvise`
range -- the three `locked` defects are the list the `cfg(test)` instrumentation's own doc
records), one *claim* was
falsified and corrected (the `2^260` collision bound,
§4.5), and one assumption was added to the list as a result of an audit rather than being found
missing later (L3.6, §2.1).

---

## 6. Residual risk, in one place

* **Cryptanalytic risk.** The construction is exactly as strong as ChaCha20, HChaCha20 and
  BLAKE3. A break in any of them breaks this; a break in BLAKE3's *keyed* mode is the most
  exposed of the three, because that mode's PRF claim is a design argument rather than an
  inherited proof. **If keyed BLAKE3 fails as a PRF, the tag-derived properties split.** Forgery
  resistance, MRAE/IND-CPA and the per-tag key separation that makes nonce reuse survivable all
  need the PRF claim (A3), and fail with it; the two commitment properties do **not** — Theorem 5
  shows CMT-1/CMT-3 need only collision resistance of the tag maps (A6), so a PRF failure that
  preserves collisions leaves them at `2^128`. A *collision-resistance* failure does break them,
  but that is a strictly larger break: it already breaks the tag's own `2^128` collision bound.
  What does *not* depend on either is the keystream primitive itself (`C = M ⊕ KS(enc_key, …)` is
  the A1/A3 part), which is why the blow-up is "the PRF-derived properties", not "the scheme is
  an XOR cipher". The tag is one object, but the assumptions on it are not one: PRF and collision
  resistance are separate, and Theorem 5 is what separates them here. (Through `v0.2` this
  entry named **L3.6** — a *stronger* statement than the PRF assumption alone, introduced by
  putting `K` in the tag's input — as an additional part of the exposure. `v0.3`'s two-level tag
  removed it, so the exposure is now exactly A3, with no encoding-introduced conjunct on top.)
* **The v0.3 tag's collision properties are 128-bit, not 260-bit, and that is a corrected bound rather than a
  new weakness.** The tag's 65 bytes are a view of a 256-bit chain value (§4.5), so a tag
  collision costs a `2^128` birthday search and the two-time-pad leak of §3's Corollary rides
  on the same event; `q²/2^257` is `2^-129` at `q = 2^64`. The attacker-chosen commitment games
  are bounded by birthday terms too (Theorem 5): CMT-1 `≈2^128` and tight, CMT-3 `≈2^256` and
  tight under A6⁺ for `v0.3`/`v0.4` (the joint outer-input collision), and `≈2^256` for `v0.6`
  by the graded collision attack (§4.15; `2^260` is only an upper-bound term); §4.5's earlier "no bound" is superseded. Forgery and commitment-against-a-given
  tag are target problems. In v0.3 the target commitment is `≈ 2^-256` per candidate key (the
  `subkey` preimage, `≈1` second key over the key space); in v0.4 it is `2^-512`/`2^-256`
  expected; in v0.5 it is `2^-320`/`2^-64` expected, because its 72-byte tag is two BLAKE3
  blocks and only the 320-bit root state (`CV₁` + tail) binds (§4.5); its generic `2^160`
  collision birthday is only an upper-bound term, not a reached attack cost, so dominance is
  on the target (`2^-320`/`2^-64` vs v0.4's `2^-512`/`2^-256`);
  in v0.6, the one-block repair, it is `2^-520`/`2^-264` expected; its attacker-chosen CMT-3
  is `≈2^256` by the graded collision attack, tying `v0.4` (§4.15). Forgery is `2^256` in every
  revision (key search). The width does *not* govern the v0.3 target (§4.5); v0.6 is the
  target-strongest revision and ties v0.4 on CMT-3, while v0.5 is dominated on the target. An
  earlier revision of this document and of `README.md` advertised `2^260` for collisions; that
  was wrong in two places — v0.3's same-key tag collision is `2^128`, and v0.6's attacker-chosen
  CMT-3 is `≈2^256` (the `2^260` output birthday is only a generic upper-bound term) — with the
  mechanisms in §4.5/§4.15 and falsifiers in §5 rows 16 and 17.
* **The counter-0 coincidence** (§4.1): probability `≈ 2^-352` in **v0.3**, not computable
  without the key, not exploitable. The default's wire format is frozen, so it remains there.
  It does **not** exist in `v0.4`/`v0.5`/`v0.6`: their material is BLAKE3, and the only ChaCha20 call
  is the message keystream, so there is no second counter-0 use to coincide with. `v0.5` is
  therefore the structural remedy §4.1 describes, already implemented behind its feature — at
  the cost of the wire format, as predicted.
* **Determinism and length** (§3 Corollary): equal `(K,N,A,M)` ⇒ equal ciphertext forever,
  and the ciphertext length equals the message length. Both are properties of the mode, not
  defects, and both are documented in `README.md`.
* **Stack residue, and the limit of what `scrub_stack` proves.** The crate wipes every
  key-bearing local it can *name*. Before the every-build scrub, four things it cannot
  reach were measured to survive in the call-chain stack: the **whole 32-byte `k_in`** — a derived *key*, left by the
  dependency's by-value temporaries rather than in a frame this crate can name, and the
  largest survivor — the `blake3` dependency's XOF
  output buffer (16 of the 44 bytes of `enc_key ‖ enc_nonce`; a frame this crate does not own),
  `k_out` under the `pure` Rust-backend build (~16 of 32 bytes there, against 4 of 32 on the
  default build), and the
  *return temporaries* of functions
  that return an aggregate by value (which is why `derive_material`/`derive_enc` write through
  caller slices). Every build now calls `scrub_stack` after the last derivation, which
  overwrites the derivation region; that is why the stack scans report clean — but it is a
  **frame-layout heuristic, not a proof**: it is best-effort, compiler-dependent, and covers
  the region the scrubber's own 16 KiB frame happens to reach, not the caller's frames above
  it or values the compiler kept in registers. `README.md`
  ("What this crate cannot fix for you") carries the measurements, and `tools/stack_residue.sh`
  re-runs them from the public construction and now scans the master key, `locked`'s tag,
  and `k_in`/`k_out`/`enc_seed`/`enc_key`/`enc_nonce`; the reference host reports clean.
  A register or a value outside the tool's 1 MiB window remains outside that measurement,
  so the scrub is still a frame-layout heuristic rather than a proof. This is in the
  residual list because it is best-effort and compiler-dependent, not because a known
  derived value survives.
* **Beyond the model.** Side channels, fault injection, a debugger, cold boot, a hostile
  hypervisor: out of scope here and covered where they belong.
* **What "no unknown problem" can and cannot mean.** A break of this construction must be a
  break of L3.1–L3.5 (irreducibly L3.1–L3.3, §2.1) or of an L1 composition theorem; §4.10 proves that the *combination* adds
  no conjunct of its own. Through `v0.2` the encoding added one further conjunct (L3.6, the
  `K`-in-input step); `v0.3`'s two-level tag removed it, so the sentence is now stronger. But a
  proof that no unknown cryptanalytic relation exists between ChaCha20 and BLAKE3 is not something
  any document can supply — such a relation, if found, would present itself as a break of one of
  those primitive conjectures. The distinction is worth stating because the two failures would
  look identical from the outside and have different fixes: a composition flaw is this crate's to
  fix, a primitive break is not.
* **Not claimed:** that this is a standard, that it has been cryptanalysed by anyone else, or that
  the tag width makes forgery harder than `2^256` — it does not, because forgery is bounded by the
  key: key search dominates whatever the tag length is, and a 32-byte tag would be guessed at
  exactly the key-search level. Nor does the width raise the *collision* level: 65 bytes and 32
  bytes both collide at `2^128`, because both are functions of the same 256-bit chaining value
  (§4.5). What the width does *not* buy is the target commitment either: a second key that opens
  a *given* ciphertext costs the same at 65 bytes and at 32 — the `subkey` preimage, key-search
  level — because both attacks bottom out on the same 256-bit intermediates. What the width keeps
  is that its own route never becomes the cheapest one: at 32 bytes the pure tag collision would sit
  exactly at that 256-bit level, and at 16 it would be the binding object. So the width stays
  because the wire format is frozen and because below 256 bits the tag takes over as the thing to
  hit — not because the target bound depends on it. For `v0.5` the target is the tag's 320-bit
  root state (`2^-320` per candidate), not the full 520-bit width: its 72-byte input is two
  BLAKE3 blocks, leaving only `CV₁` and an 8-byte tail to bind (§4.5/§4.13); `v0.6`'s one-block
  repair removes the tail block and its target reaches `2^-520`, the output width. The paragraph
  above describes `v0.3` (now `v03::`), and none of the other revisions makes its frozen
  `2^-256` target width-dependent.

**The strongest true sentence about this construction.** It is worth writing the whole audit's
conclusion as one paragraph, because it is easy to read the rest as more than it is:

> Given the three irreducible primitive conjectures of §2.1 — L3.1, L3.2 and L3.3, with L3.4/L3.5
> reduced to L3.3 there and A4 proved (and machine-checked) — plus **A2′** for the hidden-key
> key-direction commitment statements in `v0.3` (the named **A7-tag** binding every length, with
> **A3′** as the 512-bit material second-key guard, in `v0.4`/`v0.5`/`v0.6`), the scheme is a secure MRAE/DAE
> authenticated encryption: its confidentiality and authenticity follow from those conjectures
> by the reductions in §3, its collision-limited properties sit at `2^128`, its target key and
> AAD commitments at `2^256` in `v0.3` (`2^-512`/`2^-256` expected in `v0.4`; `2^-320`/`2^-64`
> in `v0.5`, whose 72-byte tag binds only a 320-bit root state; `2^-520`/`2^-264` in `v0.6`, the
> one-block repair and seed-binding RFC candidate, §4.5/§4.13/§4.15)
> (nonce-only is stronger: a second nonce requires tag/derived-key agreement, at most `2^-320`, not the AAD `X`-preimage route), and the
> composition adds no assumption beyond A2′ (§2.3, §4.10); the reduction's hybrid chain is valid
> under nonce repetition as well as under nonce uniqueness (§3's lemma).

There is *no* proof of security in the standard model, and there cannot be one: the three
irreducible conjectures are statements about the infeasibility of computation on primitives nobody
has proven anything about, and a document that claimed otherwise would be wrong for a reason no
amount of internal consistency can repair. What the document establishes is the other half — that
the *construction* is not where the risk is: every risk is one of three named conjectures, each with
a falsifier, and all three are about single primitives rather than about this scheme.

---

## 7. Where each claim is enforced, so it cannot quietly change

| Claim | Enforcement |
| --- | --- |
| The tag's exact input layout, and that every field reaches the hash | Kani (`tag_is_keyed_hash_of_the_whole_context`, `every_aad_and_message_byte_reaches_the_tag`, `tag_changes_when_the_key_changes`) for the shared inner domain, key and both lengths; the **nonce** is not varied by those symbolic harnesses, but the concrete comparison the `tag_matches_the_model_with_*` harnesses rebuilds the head with it and compares all 65 tag bytes, including the v0.5 72-byte and v0.6 one-block 64-byte seed-bound outer inputs (`tag_matches_the_model_with_v05_seed_binding`, `tag_matches_the_model_with_v06_seed_binding`), so it is pinned there too (and by `test_tag_matches_blake3_over_the_documented_input`). The contiguous one-part hash shape (2 KiB–64 KiB) is reached by no harness, so it rests on `test_tag_matches_blake3_over_the_documented_input` (the shape equivalence is pinned by `test_both_tag_call_shapes_hash_the_same_bytes`) |
| Every one of the 65 tag bytes is consumed | Kani (`derive_enc_reads_every_tag_byte`), `test_every_tag_byte_reaches_the_ciphertext` |
| The counter never wraps, for every message length | the `const` assertion in `src/lib.rs` and the constant-arithmetic Kani harnesses `max_msg_size_fits_in_the_block_counter` / `max_msg_size_boundary_matches_counter_capacity`, the run-time arithmetic in `tests/counter_range.rs`, and `formal/Counter.v`, which proves for all `L ≤ 2^38` that the block count is `≤ 2^32` (last index `≤ u32::MAX`), that one more block overflows, and that the BLAKE3 chunk index stays `≤ 2^29`. (`chacha20_counter_sequencing_is_exact` pins per-block *sequencing* at a concrete `start = 7`, not the wrap boundary.) |
| Domains are distinct, fixed width, and correctly placed | `test_domain_separators_are_pinned`, `test_subkey_domain_occupies_nonce_not_counter` |
| The AAD and the message are separately bound | `test_aad_message_split_is_unambiguous`, `test_tag_covers_every_aad_and_message_byte` |
| Nonce reuse cannot reuse a keystream | `nonce_reuse_does_not_reuse_the_keystream` |
| The two ChaCha20 uses are separate | `the_key_material_block_is_not_the_message_keystream` |
| The set of primitive uses, and the separations between them | `tests/construction_inventory.rs` |
| The premise of the §4.5 bound — the tag is exactly the root XOF of the encoded input, with no extra step that could add entropy | `test_tag_matches_blake3_over_the_documented_input`, the published keyed-BLAKE3 KATs, `src/witness.rs` under `ultra`, and the Kani layout harnesses (the three-part inner shape plus the v0.5/v0.6 seed-bound outer layouts; the contiguous shape is not reached) |
| The two-level tag's layout — no hash message contains `K`, and both derived tag keys reach the tag | `derive_tag`'s doc comment in `src/lib.rs`, `test_tag_binds_both_derived_keys`, `test_tag_matches_blake3_over_the_documented_input`, §2.1 (the removal of L3.6), §4.10's closing paragraph |
| The design on the wire is the design in the paper | The differential fixtures, the published KATs, and `src/witness.rs` under `ultra` |
| The properties here are not silently weakened by a code change | The source-shape tests in `tests/decision_scope.rs`, `tests/variable_latency.rs`, `tests/counter_range.rs` |
| The tag input encoding is injective (A4) | `tools/encoding_injectivity.py`: checks the source layout (8-byte prefix, 24-byte nonce, two 8-byte little-endian lengths, then `A` and `M`) and proves the length-prefixed concatenation injective with Z3 over **arbitrary byte sequences**; the 8-byte little-endian encoding's injectivity is proved separately over symbolic 64-bit values. `formal/Encoding.v` proves the same cancellation argument in Coq for an **arbitrary byte type** and any injective fixed-width length code. Width- and length-independent, unlike an exhaustive test |
| The structural lemma of Theorem 5 — a winning tuple is a joint outer-input, same-material inner, tag or derived-material collision, and CMT-3 is the first or third | `tools/commitment_lemma.py`: a Z3 encoding with uninterpreted primitives proves `CMT-3 ∧ no O/R collision` UNSAT, `CMT-1 ∧ no I/R/derived collision` UNSAT, and the planted-collision variants SAT — once over finite bit-vectors and once over **uninterpreted sorts**, so the second run is width-independent; a one-bit-message concrete model enumerates every tuple and classifies every win; and `formal/Commitment.v` proves the same case split in Coq (primitives uninterpreted, function congruence only). This is a structural check of the case split, not a formalization of BLAKE3 |
| The mode-level steps of Theorem 4's reduction | `formal/easycrypt/` (EasyCrypt r2022.04, Why3 1.4.0, Z3; built from pinned sources by `ci_check.sh` and run in the Formal workflow) | `Stream.ec`: the counter-mode-from-PRF joint as an **exact** reduction — the stream scheme's CPA advantage equals the PRF advantage of the reduction, with no birthday term. `SIV.ec`: correctness, and the perfect CMT-1 core (one `(k,n,c,t)` cannot recover two different plaintexts, since the keystream is a function of `(k,n,t)`). `Forge.ec`: for a uniformly random tag, the per-query acceptance probability is exactly `mu1 dtag (guessed tag)` and at most `max_mass`, and two independent uniform tags coincide with probability at most `max_mass` (the birthday atom). `Union.ec`: the **q-query forgery bound** — an adversary with a `q`-query budget submits one tag per forgery and sees each comparison bit, and every query is answered with an independent fresh uniform tag; the fundamental lemma (as in the stdlib `Birthday.ec`) gives `Pr[some query accepted] ≤ q · max_mass`, with the truncation removed by the standard budget hoare, and the same file lifts the bound to the PRF world (`Pr[forgery(PRF)] ≤ q · max_mass + Adv_PRF`) by the exact PRF advantage of the reduction that returns the accept flag. `Collision.ec`: the generic *PRF ⇒ collision resistance* reduction with the birthday term explicit, `Pr[!uniq log(PRF)] ≤ q(q-1)/2 · max_mass + Adv_PRF`. `Target.ec`: the generic *PRF ⇒ target unpredictability* reduction with no oracle access, `Pr[check accepts] ≤ max_mass + Adv_PRF`, driven by an adversary whose termination is not assumed. **Not covered, and said so in `formal/easycrypt/README.md`:** placing the construction's tag in the random-function model (the PRF step is A3; A7-tag is the chosen-key target statement for the direct-derivation revisions), the numeric specialization of the union bound (`q · 2^-256`, `q · 2^-520`, `q²/2^257`; arithmetic in `tools/commitment_bound.py`) and the sum of the two acceptance routes, the A2′ key-guess route, and any primitive conjecture — BLAKE3's *specification* is formalized (`formal/Blake3.v`, replayed against the official vectors by `formal/Blake3Vectors.v`, with the structural widths in `formal/Blake3Struct.v` and the Lemma T flag disjointness in `formal/Blake3Tree.v`), but its PRF property is not |
| The arithmetic of Theorem 5's bounds | `tools/commitment_bound.py`: exact integer/`Fraction` recomputation of every term and crossing point; exits nonzero on a mismatch; prints the `q = 2^64 … 2^256` table |
| The route costs are the ones Theorem 5's terms name — AAD/key at the birthday, the salamander at the inner target, and no cheaper birthday completion | `tools/commitment_search.py`: a scaled random-oracle model with `n`-bit outputs, run over independent seeds and classified per win. It measures the cost structure, not the real primitives, and is a falsifier of the route accounting rather than a lower-bound proof |
| The assumption separation — the commitment games need collisions, not a PRF | the structural lemma itself uses no PRF hybrid, and the Z3 encoding has no indistinguishability axiom; if A3 fails without collisions, the games survive. `tools/commitment_lemma.py` is the executable form of that statement |
| The A3 tree reduction's loss — `q_c` compression calls, not `depth` | `tools/commitment_bound.py`: exact `q_c ≤ 2^33+28` (the inner input is `2·MAX_MSG_SIZE + 48` bytes), `q_c·2^-256 ≈ 2^-223`, `q_c²/2^257 ≈ 2^-191`, both below the tag collision at `q = 2^64`; Lemma T itself is checked by `tools/tree_injectivity.py` (next rows) |
| L3.3's domain is the full compression tweak, not only the message block | `tools/tweak_separation.py`: the toy family `F_c(k,b) = H(k,b) xor c` is a PRF at every fixed `c`, yet `F_1 = F_0 xor 1` for every block, so a two-query cross-counter distinguisher wins with advantage `1 − 2^-n`. The tree's chunk counters and the XOF's output counters vary the tweak, so the message-block-only statement is insufficient for L3.4/L3.5; the assumption is stated over `(block, counter, block_len, flags)`. A finite separation of the two statements, not of BLAKE3 |
| A1 and A3/L3.3 are assumed only at the reachable call sites and tweaks | `tools/reachable_tweaks.py`: re-derives the scope from the source constants — `MAX_MSG_SIZE = 2^38` is exactly `2^32` ChaCha20 blocks (largest counter `u32::MAX`), material counters `{0,1}`, inner-hash input `2^39 + 48` bytes (chunk counters `≤ 2^29`, a tiny fraction of the 64-bit field), tag XOF counters `≤ 1` and KDF/digest/material counter 0, keyed-mode flags only (`DERIVE_KEY` absent), six distinct 8-byte domain prefixes. A change that widens any set fails the check instead of silently broadening the assumption |
| The A2 / A2′ separation — A2 does not imply the key direction | `tools/assumption_separation.py`: the public-permutation family `G(K,N) = P(K ⊕ N)` is a permutation in `N` for random `K` (so A2 holds up to `q²/2^{n+1}`) yet one inversion of `P` recovers the hidden key from a single derived value; the older alias family shows the dropped *collision* half was public. A finite model of the counterexamples, not of HChaCha20 |
| The v0.4 direct-derivation alternative's numbers | `tools/commitment_bound.py --v04`: per-candidate target `2^-512` (A7-tag's 512-bit `(k_out, X)` tag state, binding every length; A3′'s 512-bit pair is the guard and the complete empty-message route), expected `2^-256` second keys over the key space; offline key-guess forgery `2^-256` per query (a guess equal to `K*` forges; the `2^-512` distinct-key event is the commitment count, not a forgery route); key route `2^256` (empty) / `2^384` (full material); AAD/inner `2^128`. Implemented additively behind the `v04` feature (`src/v04.rs`; dependency-built reference model + KAT in `tests/v04.rs`, with the Python fixture as primitive-independent anchor); `v0.3` remains reachable at `v03::` |
| The v0.5 revision's numbers, API and anchors | `tools/commitment_bound.py --v05`: per-candidate target `2^-320` (the tag's 320-bit root state, the named A7-tag route, §4.5; A3′'s 512-bit pair is a guard, not a route here because the tag binds `enc_seed`, and the 520-bit tag output is rarer than the 320-bit state), expected `2^-64` *second keys* over the key space, offline key-guess forgery `2^-256` per query (the `2^-320` distinct-key event is that commitment count, not a forgery route), key route `2^384`, AAD/inner `2^128`, CMT-1 `2^128`; the generic CMT-3 `R` birthday `q²/2^321 ≈ 2^160` is only an upper-bound term (no known attack reaches it; best known constructions are roughly `2^289`–`2^320`), so dominance over v0.4 is on the target (`2^-320` vs `2^-512`, expected `2^-64` vs `2^-256`). Implemented behind the `v05` feature with the full entry-point set and the `ultra` witness (`src/v05.rs`; `tests/v05.rs` vendored-blake3 reference model + KAT + in-place/bounded + proptest; `tests/vectors_v05.txt` generated by `tools/gen_v05_vectors.py` from `tools/ref_impl.py` and replayed byte for byte, the primitive-independent anchor). §4.13 |
| The v0.6 one-block repair's numbers, API and anchors (RFC candidate) | `tools/commitment_bound.py --v06` + `tools/tag_state.py`: 64-byte outer input (`DOM_TAG ‖ enc_seed[0..24] ‖ X`), 704-bit state, per-candidate target `2^-520` (A7-tag output-bound), expected `2^-264` second keys, offline key-guess forgery `2^-256` per query, CMT-1 `2^128`, CMT-3 `≈2^256` by the graded collision attack (stage 1 collide `(k_out, enc_seed[0..24])` at `2^224`, stage 2 linked-message `X` target at `2^256`), tying v0.4; the `2^260` generic output birthday is only an upper-bound term, not a security level, key route `2^384`, AAD/inner `2^128`. Implemented behind `v06` with the full entry-point set and the `ultra` witness (`src/v06.rs`; `tests/v06.rs` vendored-blake3 reference model + KAT + in-place/bounded + proptest; `tests/vectors_v06.txt` from `tools/gen_v06_vectors.py`, replayed byte for byte; no_std build and qemu matrix rows). This is the seed-binding form to standardize if that property is wanted; `v0.3` remains reachable at `v03::`. §4.14, §4.15 |
| The reduced-round falsifiers see the structure they are meant to see, and see none at the production round counts | `tools/reduced_rounds.py` + `tools/reduced_rounds.c`: the C kernel's full-round outputs are cross-checked against an independent Python implementation before any statistic is printed (8/8 agree), and the Python HChaCha20 is anchored to the XChaCha draft's §2.2.1 vector; the positive controls are the low-round columns of §5.3 — 2^23-trial avalanches, 2^23-sample birthday counts, 2^18 preimages, and a Z3 partial-key recovery that verifies its model. Run off-CI by design: a statistical experiment on a shared runner would be a flaky gate |
| CMT-3's tight bound needs A6's 512-bit joint-map instance (A6⁺), not only its marginal instances | `tools/joint_collision_separation.py`: two collision-resistant marginals can be equal (`O = (H,H)`), so the marginal instances do not imply the `O`-instance; the aligned toy family has O collisions at the marginal birthday rate rather than the 512-bit rate. A6⁺ is an alias for that instance, not a separate assumption, and it is charged only over pairs with different `enc_seed` (`tools/commitment_lemma.py` checks that CMT-3 with equal `enc_seed` is impossible). Under it the CMT-3 bound is `q²/2^512` and tight at `2^256` for `v0.3`/`v0.4`. In `v0.5` the 832-bit instance cannot be hit (the pair's `enc_seed` differs), and its generic 320-bit `R` birthday `q²/2^321 ≈ 2^160` is only an upper-bound term, not a reached attack cost. In `v0.6` the seed-bound outer map is graded: collide `(k_out, enc_seed[0..24])` at `2^224` and match the linked-message `X` at `2^256`, so CMT-3 is `≈2^256` (tying `v0.4`); the generic 520-bit output term `q²/2^521` (`≤2^260`) is an upper bound only and A6⁺ as a generic 704-bit collision assumption is invalid at that cost (§4.15) |
| Lemma T — the tree's node inputs are distinct unless a CV collides | `tools/tree_injectivity.py`: the explicit case table, a Z3 encoding over finite bit-vectors, and a **width-parametric** Z3 copy over an uninterpreted message sort with integer counters/flags; `same full input ∧ distinct nodes ∧ no CV collision` is UNSAT in both encodings, planted CV collisions are SAT; structural, not a formalization of BLAKE3 |

The rows from "The structural lemma of Theorem 5" onward are about the *proof*, not the
implementation: the Z3 checks pin the case splits over finite, uninterpreted models, the Coq
files in `formal/` check the list algebra, the case split and the counter arithmetic in a
kernel (their README states what they do *not* cover), the EasyCrypt files in
`formal/easycrypt/` check the mode-level reduction steps and their exact loss (their README
states what remains prose), the exact-arithmetic script pins the
numbers, and the scaled search checks the route costs; none is a proof of BLAKE3, and the
probability step remains A6. They are listed here for the same reason
as the other rows — so that a later edit cannot silently change what was checked.

The pattern is deliberate: where a property cannot be proven, it is tested; where it cannot
be tested, it is measured; and where it can be neither, it is written down with its number,
here and in `README.md`.

---

## 8. Attack classes, resistance per configuration, and what mounting one costs

The three configurations — `opt-out` (`--no-default-features`), `hardened` (the default) and
`ultra` — are one wire format and three fault models. That single sentence settles most of this
section: **against cryptanalysis all three are the same object**, because the same construction
and the same primitives are compiled, with the same bounds; what differs is what happens when the
*machine* misbehaves or when an adversary can observe it. So each row below either says "identical
in the three, bounded in §3/§4.5" or names the layer that differs. Numbers are not repeated here
where they have a home: the fault-model figures are the README's fault table, the collision and
target bounds are §4.5's, and each harness named in the last column is described in
`tests/README.md`.

*Note on the fourth release bundle (`ultra-masking`, added 2026-12-30).* CI's release job
also ships a fourth tarball built with `--features ultra,masking`. The three columns
below are deliberately kept as the three *in-place engine* configurations: the fourth
bundle has the same Cargo feature set as `ultra` **plus `masking` (which implies `v06`)**,
but its `xsiv_stdin` CLI and library entry points at `crate::masking::*` call a separate
masked v0.6 implementation (`src/masking.rs`) rather than `v06::*`. Under `masking::*`,
the fault-model column of `ultra` changes in two ways that its module documentation
states explicitly: (i) the unmasked independent witness is **not** run (it would
unmask the computation and leak), and (ii) tag agreement is checked between two
independently masked derivations through `hardened`'s two gates. Wire-format KATs are
identical to the other three.

### 8.1 Cryptanalytic and design-level classes — identical in all three configurations

| Class | What it attacks here | Status |
| --- | --- | --- |
| Differential (incl. truncated, impossible, boomerang, rectangle, higher-order) | ChaCha20's 20 rounds, HChaCha20, BLAKE3's compression and tree | **Out of reach**: published results reach 7–8 of 20 ChaCha rounds and reduced-round BLAKE2/BLAKE3. A full-round distinguisher falsifies L3.1–L3.3 and takes everything with it (§5.2, item 1) |
| Linear (incl. linear hull, zero-correlation, multidimensional) | same | out of reach; same falsifier |
| Rotational / rotational-XOR | the ARX structure itself | out of reach at full rounds — the per-round constants and the tree's counters/flags are what break the symmetry |
| Integral / division-property / cube | ChaCha20, BLAKE3 | out of reach at full rounds |
| Algebraic / SAT / Gröbner | same | no practical result; the systems are far beyond solvable sizes |
| Slide / invariant-subspace | round self-similarity | the same constants and flags make rounds non-identical; no attack |
| Meet-in-the-middle / dissection | key recovery | no published full-round decomposition is known, and there is no key schedule to split: every derived key is a PRF output, so the generic *single-target* cost is `2^256`. A classical time-memory trade-off does not lower that for one target; with `Q` independent targets, an attacker satisfied with any one pays `2^256/Q` total (per-target work stays `2^256`), so `2^128` work appears with `2^128` targets — it does not lower the single-target strength |
| Related-key | key schedule | **not applicable**: the construction is keyed by one uniformly random 256-bit key, and the per-message keys are PRF outputs of distinct nonces (Thm 1). No key class is exposed |
| Length extension | Merkle–Damgård padding | **not applicable**: BLAKE3 finalises with a flag, and the encoding carries explicit `|A|`/`|M|` (§4.4). Its real descendants — re-splitting `A ‖ M`, trailing zeros — are defeated by A4 and pinned by `test_aad_message_split_is_unambiguous` |
| Collision (incl. Joux multicollisions, herding) | the tag | `2^128` by birthday over the 256-bit chain value in the worst case (a repeated nonce), via the fixed-tail procedure of §4.5; distinct nonces improve it (`2^-512`-class per pair). No tag width raises it |
| Commitment **against a given ciphertext** (the target game) | a ciphertext that opens under two keys, with the ciphertext *given* | **`≈ 2^-256` per candidate key under A2′** — the candidate has to reproduce the 256-bit `subkey = HC(K′, N₁)`, which fixes the tag, the derived key pair and the recovered message alike, so over the whole key space the *expected* number of second keys is `≤ 1` (the random-function model puts existence at `≈ 0.63` and exactly-one at `≈ 0.368`; those are the model's Poisson split, not a separate assumption): a target, not a birthday, at key-search level. It is *not* `2^-520` per candidate / `≈ 2^-264` over the space — that is the *pure tag-collision* route, which the `subkey` route dominates — and it is not key recovery either: a `subkey` has no unique preimage — the real key is one, and a sweep of the key space expects **one more** — so in expectation the sweep finds as many second keys as real ones, which is what makes this a second opening rather than a recovery. The wide tag does **not** set this (Thm 2, §4.5); the §4.11 direct-derivation alternative makes the 512-bit `(k_in, k_out)` pair binding for an *empty* ciphertext, at `2^-512` per candidate (expected `2^-256` second keys over the key space; a non-empty one is also `2^-512` via the tag's `(k_out, X)` state), and is available as the opt-in `v04` feature (`v0.3` remains reachable at `v03::`). The §4.13 `v0.5` revision binds `enc_seed` into the tag, so the 512-bit pair no longer suffices for an empty ciphertext; but the binding object is the tag's *effective root state*, and its 72-byte input is two BLAKE3 blocks, so that state is 320 bits (`CV₁` 256 + 8-byte tail, §4.5): the target is `2^-320` per candidate and `2^-64` expected over the key space (tag-output collision, `2^-520`, never binds: it is 200 bits rarer). The generic 320-bit CMT-3 upper-bound term `2^160` is not a reached attack cost (the linkage keeps best known attacks far above it). The target alone makes `v0.5` weaker than `v0.4`, so `v0.5` is not an RFC candidate. Its one-block 64-byte repair (`DOM_TAG ‖ enc_seed[0..24] ‖ X`, 704-bit state) is **implemented as `v0.6`**: target `2^-520` per candidate / `2^-264` expected, attacker-chosen CMT-3 `≈2^256` by the graded collision attack tying `v0.4` (not the generic `2^260` output term), full API and Python-anchored vectors (§4.14/§4.15) |
| Commitment in the **attacker-chosen** games — the **key-commitment** half (one `(C,T)` valid under two keys) | a ciphertext the *adversary* chooses, opening under two keys it also chooses | **`2^128`** — a `subkey` collision (all three derived values are functions of the 256-bit `subkey`) gives two keys with identical material, tags *and* keystreams, so both keys decrypt to the **same plaintext** and the completion is immediate. This was closed in `v0.2` by `K`-in-input and is **not** closed by the two-level tag: the honest record of that trade. §4.5, "The two commitment games", and §5 row 17 |
| Commitment to the **context**, AAD only (key and nonce fixed) | a ciphertext that opens under a second AAD, with the ciphertext *given* (key-holder) or chosen | **`≈ 2^256` target / `2^128` attacker-chosen**, and the 65-byte width does not set either: the AAD enters the tag's hash input `X`, so a second AAD reproducing a given `X` is a preimage of BLAKE3's 256-bit chaining value, and two *chosen* AADs collide in `X` at a `2^128` birthday — after which the tag, the KDF output and the keystream are all equal, so the completion is immediate and the plaintext is the same. A length re-split has too few candidates to reach a 256-bit preimage. §4.5, Thm 2's context bullet, §5 rows 3 and 17. **Nonce-only is not this row:** a nonce change re-derives the keys and is hashed into `X`. For a given `(C,T)`, a second nonce is bounded by the `k_out`-collision + `X`-collision route, `2^-512` per nonce, hence ≤`2^-320` over the 2^192 nonce space (the direct 520-bit tag match is `2^-328`); if the game additionally requires the same plaintext, the simple `subkey`+`X` route is ≤`2^-384` with `N₂` fixed. A subkey collision alone does not complete because the nonce bytes in `X` differ. The 2^256 figure is the AAD route, not a nonce-only bound |

| Commitment in the **attacker-chosen** games — the **salamander** route (one `(C,T)` opening to two *different* messages) | the same, but the two openings must differ: `M₁ ≠ M₂` | **priced by construction at `≈ 2^256`; for `v0.3`/`v0.4` Theorem 5's refined bound `q²/2^512` matches it under A6⁺, so the route is tight up to constants (and `v0.6`'s graded attack also costs `≈2^256`, tying `v0.4`, with the 520-bit output birthday only an upper-bound term); it is not reached by the `2^128` same-plaintext route**: identical derived material forces `KS₁ = KS₂` and hence `M₁ = M₂`, so two messages need a construction that does not search the tag space — fix `k_out₁ = k_out₂` (a birthday over ≈`2^128.5` sampled keys), choose `M₁` (which fixes `T = tag(K₁, N, A, M₁)` and `C`), and search ≈`2^256` candidates for a second opening that collides in the 256-bit inner digest; `KS₁ ≠ KS₂` generically gives `M₁ ≠ M₂`. §4.5, Thm 2's commitment bullet |
| Forgery (tag guess, second preimage) | the tag | `min(2^256 key search, 2^520 tag guess)` = the key search; the fault-assisted variants are §8.2's subject |
| Two-time pad | a tag collision between two messages | the same `2^128` event; when it happens the observer pays nothing (§3's Corollary) |
| Nonce misuse (related nonce, IV reuse) | SIV's misuse model | **by design**: reuse degrades to equality plus the collision term above; a keystream derived from `(K, N)` alone would leak `M₁ ⊕ M₂` always (`nonce_reuse_does_not_reuse_the_keystream`) |
| Quantum: Grover (key) | key search | `2^128` (§4.5) |
| Quantum: BHT (collisions) | the 256-bit state | ≈`2^85`, model-dependent (§4.5) |
| Quantum: Grover/claw-finding (target commitment) | the 256-bit `subkey` preimage | Grover `≈2^128` (the same bound as key search); claw-finding adds no known advantage. It is not "unaffected", and no BHT-style improvement applies to this target |

### 8.2 Implementation and physical classes — this is where the configurations differ

| Class | `opt-out` | `hardened` | `ultra` | Evidence |
| --- | --- | --- | --- | --- |
| Timing: branch on a secret | defended in the AEAD path — constant-time by construction, with no secret-dependent branch apart from the documented decision there; `locked`'s `check_integrity` fail-stop branches on a key-derived tag but is never taken under no-fault operation and is outside the code ctgrind runs (no `LockedKey` in `tests/ctgrind.rs`) | defended; more constant-time work | defended | ctgrind in three configurations, `tests/variable_latency.rs`, the timing screens (advisory in CI, strict under `verify.sh --deep`) |
| Timing: secret-dependent index or memory access | defended — no tables and no secret-dependent index by construction (ARX, no lookup tables) | same | same | the structural argument (no table in the source), `tools/cache_profile.sh --trace` (identical address traces for two keys, both phases), and ctgrind — which *does* report a load whose address comes from a poisoned byte (measured, and asserted separately by the negative control in `tests/ctgrind.rs`) |
| Cache-timing (Prime+Probe, Flush+Reload, Evict+Time) | defended — no tables, no secret-dependent indices | same | same | `tools/cache_profile.sh` (instruction counts invariant for two keys, and identical address traces in `--trace` mode, both phases) |
| Microarchitectural / speculative (Spectre family, port contention, execution-unit timing) | not defended | not defended | not defended — **and the crate contributes no gadget** | Two statements, kept apart because they are different claims. (i) *Here*: the constant-time discipline leaves no secret-dependent index or memory access, and the AEAD path's one secret-dependent branch (the decision) has a **public** outcome, so speculating past it reveals what the caller learns anyway — as does `locked`'s integrity fail-stop, which fires only on detected corruption — there is no `if (secret_index < len) { table[secret_index] }` shape to build a gadget from (the ARX structural argument, and `cache_profile.sh`'s trace mode). Software measures for gadgets — index masking (`array_index_nospec`), `lfence`/`csdb` barriers, LLVM's Speculative Load Hardening — exist and are the right answer *for code that has a gadget*; adding a barrier here would serialize a comparison whose result is already public. (ii) *Elsewhere*: no library can bound the CPU's speculation in other code, nor the non-speculative microarchitectural channels (port contention, and the Hertzbleed-class power/frequency channel that constant-time code does not address at all) |
| Power / EM (SPA, DPA, CPA, templates) | not defended | not defended | not defended by default; **`masking` feature adds first-order Boolean masking at `crate::masking`** (and partly by fresh re-keying — exception below) | needs proximity and equipment, and software algorithms for it exist — §8.5 names them (masking, hiding, fresh re-keying, leakage-resilient designs) with the model each is proven in. **Added 2026-12-30:** the opt-in `masking` feature (`masking = ["ultra", "v06"]`, module `src/masking.rs`) is the first-order Boolean-masking option described in §8.5. When a caller calls `masking::encrypt`/`masking::decrypt` (or runs the `ultra-masking` bundle's `xsiv_stdin`), `k_in`/`k_out`/`enc_seed`/`inner`/`tag`/`enc_key`/`enc_nonce` are computed as two-share Boolean masks via ISW AND (`mand`, `black_box` barriers) and a Kogge–Stone masked adder (`madd`) over masked BLAKE3 and masked ChaCha20, with per-call OS-seeded PRG randomness failing closed as `Error::RandomnessFailed`. It covers the fixed per-nonce tag/KDF keys too — which is the exact gap fresh re-keying leaves under nonce reuse. Its limits are explicit: it is opt-in (`crate::encrypt`/`decrypt` are not changed), input key/plaintext cross the unmasked API boundary, the expanding PRG itself is unmasked, it omits the unmasked `ultra` witness (which would undo masking by running unmasked on the same key), it protects **first order only**, and it has **not** undergone TVLA / ISO 17825 measurement on hardware.  Fresh re-keying (Medwed–Standaert) is *already the shape of this construction* for the **payload cipher**: `enc_key`/`enc_nonce` are derived from the tag, so they are per message, and traces of the XOR pass cannot be averaged across messages (the same nonce *and* message replays one trace; a different message is a different key). **That argument does not extend to the other BLAKE3 uses, and the exception is nonce reuse.** The derived tag keys `k_in`/`k_out` and `enc_seed` are functions of `(K, N)` alone (Thm 1) — they must be, or the tag would not be deterministic in `(K, N, A, M)` — so `q` messages under one nonce hand the attacker `q` traces of **the tag passes and the enc-KDF under fixed keys with varying, attacker-chosen input**: exactly the setup CPA/DPA averages. The surface grows with the number of messages under a reused nonce, and for the tag pass it grows with the *message length*, since the tag hashes the whole message under `k_in`. Under a nonce-respecting deployment every key but the master key is per message, and the residual is the per-nonce derivation (HChaCha20 plus two ChaCha20 blocks, ~2 blocks, under `K`) — which is what this row claimed for *all* cases, and was wrong. Three consequences: for DPA, nonce reuse is worse than the "leak of equality" the misuse story describes; a nonce collision between two messages does the same thing, so the README's low-entropy-nonce warning covers this class too; and the exposure is **inherent to the frozen format** — a revision could re-key the tag's inner key *from the message* (`T = B3(k_out, DOM_TAG ‖ B3(k_in, A ‖ M))` is still deterministic in the quadruple) and remove it, at the price of changing every tag, which is a revision decision rather than a cleanup. No leakage assessment has been run, so this is a structural argument, not a measurement |
| Single fault, decision *value* | **not defended** — accepting sites exist | defended: two gates, separate branches, fail-closed | defended | README fault table; `tools/fi_check.sh` rows per configuration |
| Single fault, decision *instruction* (skip or corrupt a byte/bit) | **not defended** (4 accepting in the bit model, inside the decision) | 0 | 0 | `tools/fi_instruction.sh`, both models |
| Fault that rewrites the stored tag | not defended | not defended | **defended** (`dual-mac`: a second derivation through the shared `derive_tag` path compared against both values) | `dual-mac-blocks-tag-substitution` row |
| Fault in the *shared derivation* (tag, keyed BLAKE3, SIMD) | not defended | not defended | **detected** by the second implementation on every entry point: the tag and the recovered plaintext on both decrypt paths, the tag and the emitted ciphertext on both encrypt paths | README "What the witness is"; `tests/ultra.rs`'s source-shape test |
| Two independent faults, synchronized glitch, laser injection | not defended | not defended | not defended | software redundancy (which `ultra` has twice over — the second gate and the `dual-mac` recomputation — but *diversity* only once, in the witness, since both of those recompute through the same `derive_tag`/BLAKE3/SIMD path) cannot cover a fault that hits both computations or the arithmetic beneath them. Software algorithms in this class do exist — infective computation, randomised scheduling, tamper-resilient encodings, key ratcheting with destructive read-out (§8.5) — and each is proven only in a *model* (bounded faults, unknown location); an attacker with precise, repeated faults defeats any of them, and validation needs a fault bench. Not claimed here |
| Fault-assisted key recovery (DFA) | not defended | not defended | not defended, **with a reduced payoff by construction** | same software caveats as above, plus a structural fact worth stating: classic DFA recovers *long-lived* round keys, and nothing in this construction is long-lived beyond the master key. Every intermediate an attacker could recover by faulting the payload path — `enc_key`/`enc_nonce` and the tag — is **per message** (Thm 3, which covers what is derived from the tag), so it decrypts exactly that message and nothing else. (`k_in`/`k_out`/`enc_seed` are **not** in that list: they are functions of `(K, N)` alone — Thm 1, per *nonce* — as the power row above says, so under nonce reuse they are shared across the messages of that nonce. They sit on the per-nonce derivation's surface, not the per-message one.) The honest DFA targets are the per-nonce derivation (`HChaCha20(K, N₁)`, two ChaCha20 blocks) and the tag passes, where the master key is in use. Faulting those is faulting `ultra`'s *witness* territory and is §8.2's row above |
| Combined fault + side channel | not defended | not defended | not defended | the composition of two out-of-scope models |
| Rowhammer-class hardware faults | not defended | not defended | **detected in the stored key**: `LockedKey` keeps an *unkeyed* 8-byte BLAKE3 tag beside the key and verifies it (constant time) on every use, so a flip **in the key or in its 8-byte tag** panics at first use instead of decrypting with a key that is not the caller's (+≈1 µs per use, measured: 0.18–0.22 µs for the BLAKE3 tag plus 0.65–1.1 µs for the 16 KiB `scrub_stack`, 0.84–1.38 µs end to end; it also reserves the scrub frame on the caller's stack). The tag is unkeyed on purpose — a check against *malfunction*, not a MAC, and an attacker who can read the page already has the key, so keying it buys nothing. Boundaries, stated because an earlier version of this row said "a flipped key page": it does not stop the flips (ECC or TRR does); it does **not** cover a flip outside the key-and-tag region, which is never read (asserted: `a_corrupted_locked_page_is_detected_on_use` case (c)); and it does not cover a fault that rewrites the tag to match a changed key |
| Swap exposure of a key | not defended | not defended | `locked`: `mlock` on the `LockedKey` page. (Not hibernation: `mlock` pins a page against swap, but neither it nor `MADV_DONTDUMP` keeps the page out of a suspend-to-disk image.) | `tests/locked.rs`, read back from the kernel's `VmLck` |
| **`fork` after a key is loaded** | not defended | not defended | **not defended, and now disclosed**: the child gets a copy-on-write copy which it can read (and the integrity tag with it), its own `VmLck` is 0 so the copy is swappable after a COW split or once the parent drops its key, while `MADV_DONTDUMP` and the dumpable flag *are* inherited (so `deny_debugging` still helps, but a dump exclusion is not a lock). `execve` resets dumpable. A forking service should load keys after the fork or re-`mlock` in the child; an incremental review measured the rows of that table (child reads the plaintext, child `VmLck` = 0, child's page swaps after one COW write) and this row is the disclosure it asked for | `src/lib.rs`'s `LockedKey` docs, README's boundary list |
| Core dumps | not defended | not defended | `locked`: `MADV_DONTDUMP`, and `MADV_DODUMP` restores inclusion on unlock | the `VmFlags` test |
| Cold boot / memory remanence | not defended | not defended | not defended | memory encryption at rest, or a key that never exists in the host's RAM (an HSM). The *userspace software* attempt exists — TRESOR and its descendants keep the key in CPU debug registers so it is never in DRAM — and it does not hold on a general-purpose OS: a debug register is readable by any tracer and the kernel may clobber it at a context switch, so it needs kernel cooperation to be sound. The window can be narrowed (wipe early, lock, refuse debugging) and is not closed |
| Debugger, ptrace, `/proc/<pid>/mem` | not defended | not defended | **opt-in defence**: `locked::deny_debugging()` sets `PR_SET_DUMPABLE = 0`, after which the kernel refuses `PTRACE_MODE_ATTACH` and `/proc/<pid>/mem` even for the same user without `CAP_SYS_PTRACE`. Not automatic — it is process-wide policy that also removes core dumps — and root (or `CAP_SYS_PTRACE`, or a hypervisor) is unaffected | `deny_debugging_is_enforced_by_the_kernel_and_reversible` reads the flag back from the kernel and asserts it; it opens `/proc/self/mem` too, but does **not** assert the refusal (procfs behaviour differs across kernels and container configurations), so only the flag check is evidence |
| Wipe optimised away by the compiler | mitigated (volatile stores) | same | same | `zeroize_slice`, Miri tests |
| UB / miscompilation | mitigated | mitigated | mitigated, **and** a divergence between the two implementations is caught — though a systematic miscompile hits both | Miri under two aliasing models, Kani |
| Dependency supply chain | pinned lockfile, `cargo-deny`, Dependabot | same | same | CI + Deep workflow |

### 8.3 What mounting each one costs

Two scales, because one number cannot describe both a birthday search and a voltage glitch:
**work** is compute or cryptanalytic effort; **access** is what the attacker must physically or
administratively have.

| Class | Work | Access / equipment |
| --- | --- | --- |
| Full-round differential, linear, rotational, integral | research-grade — nobody has done it | none, but it is an open problem |
| Key search (`2^256`, `2^256/Q` multi-target) | large-scale compute | none |
| Collision (`2^128` hashes, fixed-tail procedure) | beyond any existing compute | none |
| Commitment break (`≈ 2^-256` per candidate key — `≈ 1` second key over the whole key space, key-search level) | out of reach | none |
| Tag guess (`2^520` tries) | out of reach | a decryption oracle |
| Nonce reuse | **free** — it is a protocol bug | none |
| Replay / reordering / reflection | **free** | network position |
| Equality oracle (deterministic encryption) | **free** for a guesser | a repeated nonce in the protocol |
| Length-disclosure | **free** | network position (unavoidable for a length-preserving AEAD) |
| Timing / cache side channel | low *if a leak exists* — none is present in the code | co-residency, or a shared machine |
| Power / EM | thousands to millions of traces for ARX | proximity plus ≈ 10 k€ of equipment |
| Single voltage or clock glitch | low | physical access plus a few hundred dollars of hardware |
| Laser or EM fault injection | high | a laboratory |
| Debugger / process memory | trivial with privileges — **unless** the process called `locked::deny_debugging()`, after which `ptrace` and `/proc/<pid>/mem` need root or `CAP_SYS_PTRACE` | root or `ptrace`, or a kernel-level vantage point |
| Cold boot | minutes | physical access and cooling |
| Rowhammer | medium | specific DRAM and co-residency |
| Supply chain (unpinned dependencies or actions) | low | —, and mitigated here (pinned SHAs, lockfile, `cargo-deny`) |

### 8.4 Reading the two tables together

**The configurations are not a cryptanalytic choice.** Every row of §8.1 is identical in all
three; choosing `ultra` does not make a differential attack harder, and choosing `opt-out` does
not make one easier. What the configurations buy is in §8.2, and it is narrow on purpose: the
integrity of the *decision* and of the *shared derivation* against single faults, and the
residency of a caller-managed key against swap and core dumps. The `masking` feature sits
*above* `ultra` in Cargo's feature hierarchy (it implies `ultra` and `v06`) rather than adding
another column to this three-column comparison: it changes *which entry points run*
(`masking::*` instead of the root's), so its power/EM posture belongs to its own module
documentation and to §9's masking row. Within the three release columns above, power, EM,
laser, cold boot, debuggers and speculative execution are outside what they attempt; laser,
cold boot, debuggers and speculative execution remain so even with `masking`, which addresses
only a subset of first-order power/EM leakage on the masked call path.

**The cheapest attacks in §8.3 are all in the protocol layer**, and none of them is affected by
any configuration: a repeated nonce (free), a replay (free), an equality oracle for a guesser
(free), a length leak (free). The one that can be catastrophic rather than merely leaky — a tag
collision turning a repeated nonce into a two-time pad — costs `2^128` and is out of reach. So
the deployment decision that matters most is not `opt-out` versus `ultra`; it is whether the
protocol manages nonces, freshness and lengths, which is why those four rows point at
`README.md`'s "What this crate cannot fix for you" and at `SECURITY.md`'s out-of-scope list.

**Which of these could a configuration actually be made to answer?** Asked directly, because the
table's "not defended" is not the same statement as "unanswerable in software". Taking the rows
that no configuration currently covers:

* **Debugger / ptrace** — *done*, above: `PR_SET_DUMPABLE` is the kernel's own enforcement and a
  library can ask for it. It is opt-in because it is process policy.
* **Speculative execution** — *partly structural already*: this crate has no secret-dependent
  index or memory access, so it presents no known Spectre-v1 gadget; the AEAD path's one
  secret-dependent branch (the decision) has a public outcome, and `locked`'s integrity fail-stop
  is never taken under no-fault operation. What remains is not this crate's to fix (the CPU's
  speculation, the OS's mitigations, other code in the process), so a barrier added here would be
  theatre.
* **Power / EM** — *now partially implemented in software behind `masking`, still not claimed as
  hardware-validated*: first-order Boolean masking with fresh per-call randomness is implemented
  in `src/masking.rs` (`masking::*`, feature `masking`, 2026-12-30). Before that feature, masking
  was discussed here only on paper; now the code exists and is testable for functional equivalence
  and structural masking properties, **but its leakage claim still needs a lab**: TVLA / ISO 17825
  measurement on the target hardware has not been run here (§8.5 / §9), the compiler is only
  restrained by `black_box` (not proven non-combining), the PRG expanding masks is unmasked, and
  higher-order/horizontal attacks are out of scope. Its measured cost is larger than the classic
  10–100x estimate for full-word masked software (order **100–300x** on x86_64 desktop release
  builds, because every 32-bit addition is eleven masked ANDs). The mitigation that is present
  in **every** configuration and needs no lab to see: the
  per-tag key derivation is fresh re-keying, so **payload** traces cannot be averaged — with the
  nonce-reuse exception §8.2's row now spells out, where the tag pass and the enc-KDF run under
  fixed per-nonce keys and *are* averageable.
* **Multiple / laser faults, DFA** — *bounded by hardware*: software redundancy (which `ultra`
  already has twice over) cannot cover a fault that hits both computations or the arithmetic
  beneath them. A validated fault bench and hardware countermeasures are the only answers, and
  neither exists in this repository.
* **Cold boot, Rowhammer, a hypervisor, root** — *not software at all*: memory encryption, ECC
  or TRR, and isolation respectively. A crate can shrink the window (wipe early, lock pages,
  refuse to be debugged) and cannot close it.

### 8.5 The software algorithms that do exist for these, and why they are not in this crate

"It cannot be done in software" is the wrong sentence, and this section is the correction. Every
class in §8.2 has *algorithms*, most of them with proofs and a validation methodology; what none
of them has is a proof outside a **model**, and the model is where the attacker who defeats them
lives. The distinction matters because "no algorithm exists" and "the algorithm's guarantee is
conditional, and its validation needs equipment this repository does not have" lead to different
decisions.

| Class | Software algorithms that exist | Model / validation | Why not here |
| --- | --- | --- | --- |
| Power / EM (DPA, CPA) | Boolean and arithmetic **masking** (ISW, threshold implementations, domain-oriented masking); **hiding** (operation shuffling, random delays, dummy rounds); **fresh re-keying** / key ratcheting; leakage-resilient designs | Masking is proven in the **probing model** and evaluated by **TVLA / ISO 17825** on real hardware — so it *is* falsifiable, with a lab | The classic estimate is 10–100x; this crate's full-word Boolean-masked software implementation (`masking`) measures on the order of 100–300x on x86_64 desktop (Kogge–Stone masked addition per 32-bit add); `black_box` barriers resist algebraic cancellation but are not a formal non-combining proof; validation needs a scope and hardware (not done here). **One of these is already in the construction, for the payload cipher** (see the table row above): fresh re-keying is what per-tag key derivation *is* — with the nonce-reuse exception spelled out there, where the tag pass and the enc-KDF revert to fixed per-nonce keys and become averageable |
| Faults (single, multi, laser, DFA) | **Infective computation** (Prouff–Giraud: on detection, randomise the output rather than reject); **redundancy with diversity** and randomised scheduling; **tamper-resilient encodings** and **AMD codes**; key ratcheting with destructive read-out; non-malleable codes for continuous tampering | Proven under models: bounded faults, unknown location, no fault in the verifier, encoded secrets. A bench (laser/EM) is what falsifies a claim | `ultra` has *redundancy* twice over (the second gate; the `dual-mac` recomputation) but *diversity* only once — the witness — since both recompute through the same `derive_tag`/BLAKE3/SIMD path. A **stored-secret integrity check** (the `LockedKey` tag, above) is the implemented kernel of the tamper-detection idea, but it is an *unkeyed* hash, so it is not an AMD code as the literature defines one (AMD codes are keyed primitives). Infectivity is deliberately *not* adopted: this crate's detected faults are rejections rather than randomised outputs, because a rejection is what keeps a fault on the encryption side from becoming a ciphertext the caller cannot distinguish from a good one, and because the payoff of a recovered intermediate here is one message (the row above). The rest — encoded secrets, randomised scheduling, non-malleable codes — needs a bench and a redesign of the key path, not a flag |
| Speculative execution | `array_index_nospec`-style index masking, `lfence`/`csdb` barriers, LLVM **Speculative Load Hardening**, retpolines, dual-page mitigations | Falsified by a PoC gadget on the target microarchitecture | This crate has no gadget to harden (no secret index, no secret-dependent access), and the AEAD path's one secret-dependent branch has a public outcome — as does `locked`'s integrity fail-stop, which reveals only whether corruption was detected; a barrier here would serialize a comparison the attacker already knows the result of |
| Cold boot / remanence | **TRESOR** and descendants (key lives in CPU debug registers, never DRAM), Sentry/AESSE-style page encryption, sealed-key suspend | Soundness depends on the OS: debug registers are readable by any tracer and clobbered at context switches, so it needs kernel cooperation | A library cannot hold a key out of RAM on a general-purpose OS; the honest measures are deployment-level (encrypt the image, lock and wipe early) |
| Rowhammer | Guard-page allocators that keep secrets off vulnerable rows, periodic re-touch to force refreshes, **integrity checks** on stored secrets | Falsified by a flip that also lands in the redundancy; ECC/TRR is the only prevention | **The integrity check is implemented**: `LockedKey` stores an unkeyed 8-byte BLAKE3 tag beside the key and verifies it on every use (+≈1 µs, measured: BLAKE3 tag plus the 16 KiB scrub), so a corrupted **key or tag** region fails loudly at first use (a flip in the unused remainder of the page is not read, so it is not reported). Guard pages and refresh loops are not, because they cannot be validated here and would not stop flips |
| Debugger / ptrace | `PR_SET_DUMPABLE = 0`, `PR_SET_PTRACER`, seccomp/Yama; **tracer detection** (`TracerPid` in `/proc/self/status`) with key destruction on attach | Enforced by the kernel up to `CAP_SYS_PTRACE` | The first is **implemented** (`locked::deny_debugging()`); detection-and-destroy is deliberately not: it races the tracer (who reads the key first), it fires on legitimate profilers, and it is the behaviour of malware rather than of a library |
| Supply chain | Reproducible builds, pinned SHAs, `cargo-deny`, **signed releases** | Falsified by a divergence between source and artefact | Reproducible builds (the Deep `reproducible` job), pinned action SHAs and `--locked` are applied; **release artifacts are NOT signed** (no gpg/cosign/sigstore step exists), so verify a release by its `sha-<short>` commit and per-bundle digests, not by a signature |

The pattern to take away: for each of these the question is not "*can* software do something" but
"**is the guarantee unconditional, and can it be falsified here**". Masking, tamper-resilient
encodings and TRESOR are real answers with real models, and none of them is verifiable in this
repository — no scope, no fault bench, no kernel cooperation. That is a statement about what this
project can *claim*, not about what cryptography can do, and §9 is the other half of it: for each
of these, the measurement that *would* be run, its pass criterion, and the sentence it would
license.

---

## 9. What would validate the defences this repository cannot validate

§8.5 lists software algorithms whose guarantees need equipment this repository does not have.
"Cannot be validated here" is not the end of the argument, though: for each one there is a
*measurement* that would turn it from an unverifiable claim into a stated result, and this
section writes those measurements down — the method, the pass criterion, and **the exact sentence
the measurement would license**. Until a measurement exists, the sentence is not written
anywhere in this repository; that is the rule this section enforces.

| Defence | Measurement | Method / standard | Pass criterion | The sentence it would license |
| --- | --- | --- | --- | --- |
| **Masking** (first-order DPA/CPA) — **implementation present behind `feature = "masking"` (`src/masking.rs`, `masking::*`), measurement not yet run** | Non-specific fixed-vs-random leakage test on the target device, ≥ 100 000 traces per point, at several operating points (voltage, clock, temperature), plus a **second-order** test, because first-order masking is exactly what invites one | TVLA; ISO/IEC 17825 classes; Welch's t-test with the usual multiplicity correction | `|t| < 4.5` at every sample point, both orders, on every configuration of the design under test — and the traces, power model and device published so someone else can re-run it | "First-order (and second-order) leakage is below the detection threshold of 100 000 traces on <device>, at <operating points>. "*Not* "resistant to DPA": a threshold is not a bound, and higher orders are untested |
| **Fault tolerance** (multiple, synchronized, laser) | Timed fault injection across a grid of positions × time offsets × glitch strengths, counting (a) accepting forgeries, (b) observable plaintext on a failed decryption, (c) *undetected* wrong outputs | An FI bench (laser, EM, or voltage/clock) driving the crate through its real entry points; the grid must be published with the result | Zero acceptances and zero observable plaintext over the published grid; for the witness, the undetected rate is reported as a number, not as "zero" | "No accepting fault was found in grid G (positions × timings × strengths) on <device>." The grid's boundary is the claim's boundary |
| **The witness vs `dual-mac` under fault** | Which layer catches which glitch, at what precision, and what the residual undetected rate is | Same bench, both configurations (`hardened,dual-mac` against `ultra`), same grid | A measurable difference in undetected-output rate, which is what the layer's cost is supposed to buy | "The second implementation reduces the undetected-fault rate from X to Y on <device> at <precision>." Today the layer's value is a model, not a measurement |
| **Speculative execution** | A gadget scan of the *compiled crate* in a Spectre harness on the target CPU: does any secret-derived value cross the architected boundary speculatively, and can it be transmitted? | Existing PoC harnesses (Spectre-v1 patterns) applied to the crate's entry points, plus a static scan of the emitted code for the `if (secret < len) { table[secret] }` shape | No gadget found that transmits a secret-derived value; the scan reported with the toolchain and CPU revision | "No speculative gadget was found in this crate's compiled code on <toolchain, CPU>." It says nothing about the rest of the process, which is where the remaining exposure lives |
| **Rowhammer** | Bit-flip rate in the locked key page, with and without the mitigations (guard-page placement, periodic re-touch), and whether the `LockedKey` integrity tag fires | A hammering harness (e.g. the published TRRespass/Drama-style patterns) against the target DRAM, with the crate reading its key on every cycle | Zero flips over N hammer cycles; if a flip occurs **in the key or its 8-byte tag**, the integrity tag must fire — and a flip in the unused remainder of the page must **not** fire, since that region is never read (both halves *are* testable here and are tested, by `a_corrupted_locked_page_is_detected_on_use` cases (a)–(d)) | "No flip was observed in the locked key page over N cycles on <DIMM, machine>; the integrity tag detected the injected faults in the key/tag region and ignored those outside it." |
| **Cold boot** | DRAM remanence window for the deployment's DIMMs: how long after power-off a page is still readable, at which temperatures | The published cold-boot procedure (power off, cold-spray the DIMMs, read them out), with the key page located by a canary | The key page is unrecoverable within the window the deployment's own response time allows — or it is not, and the deployment needs memory encryption or an HSM | "After power-off and <procedure>, the key page was not recoverable within <window> on <machine>." Which is why the honest default remains: memory encryption or no key in host RAM |
| **Power/frequency channels on constant-time code** (Hertzbleed-class) | Whether the same instruction stream has a key-dependent *frequency or thermal* signature a remote observer can measure | A remote-timing harness with frequency monitoring, comparing two keys over many trials, with the workload pinned and the CPU frequency governor reported | No key-dependent difference above the noise floor of the harness, at the tested frequency settings | "No key-dependent frequency signature was detected above X over N trials at <settings>." Constant-time code is not evidence here: the channel does not use branches or indices |

Two defences discussed elsewhere in this document are **not** in the table above, because each has
a committed measurement already: the stack-residue claim is measured by `tools/stack_residue.sh`
(with the residue it cannot reach stated on the row), and the second-comparison-shape defence has
the fold measured at 3.8 ns including its optimizer barrier (the two `subtle` passes in the
same second gate add ~134 ns), and its effect hand-modelled in the README's fault table. (They are not
rows in §8.5 either — §8.5 lists the *unimplemented* algorithms; these two are implemented — which
is why this sentence names them here rather than pointing back at a §8.5 row.) What those two have
in common with the table above is the rule: the claim and the measurement are written next to each
other, and where the measurement is missing the claim is not made.

---

## References

* P. Rogaway, T. Shrimpton, *Deterministic Authenticated-Encryption: A Provable-Security
  Treatment of the Key-Wrap Problem*, EUROCRYPT 2006 (full version: IACR ePrint 2006/221) —
  the DAE/SIV construction and its theorem. (The title is not "…of the
  MAC-then-Encrypt Approach", which is not a paper. This document's §3 uses NRS14's MRAE
  formulation of that theorem.)
* C. Namprempre, P. Rogaway, T. Shrimpton, *Reconsidering Generic Composition*,
  EUROCRYPT 2014 — the MRAE formulation used in §3, which revisits and generalises the DAE
  result of RS06.
* S. Gueron, Y. Lindell, *GCM-SIV: Full Nonce Misuse-Resistant Authenticated Encryption
  at Under One Cycle per Byte*, CCS 2015, and RFC 8452 (*AES-GCM-SIV*) — the same
  "tag first, derive the per-message key from the tag" two-pass structure, with a proof,
  which this construction mirrors with BLAKE3 and ChaCha20 in place of Polyval and AES.
* RFC 8439 (ChaCha20 and Poly1305), draft-irtf-cfrg-xchacha-03 (XChaCha20 and HChaCha20),
  and the BLAKE3 specification — the primitives and the vectors this repository replays.
* Y. Dodis, P. Grubbs, T. Ristenpart, J. Woodage, *Fast Message Franking: From Invisible
  Salamanders to Encryptment*, CRYPTO 2018 — the "invisible salamanders" attack (a ciphertext
  that opens under two keys), which §4.5 discusses. The attack is the *attacker-chosen* form of
  the commitment problem; §4.5's *target* form is a different game, and the two are kept apart
  there (the game the term comes from is not the game this document puts a number on).
* S. Menda, J. Len, P. Grubbs, T. Ristenpart, *Context Discovery and Commitment Attacks*,
  EUROCRYPT 2023 — the context-commitment notion and the modern treatment of the commitment
  games this document refers to by the labels the literature gives them (`CMT-1`/`CMT-2`/`CMT-3`;
  the numbering is that line of work's, and this document uses the labels rather than restating
  the definitions). Those games are *attacker-chosen*: the adversary outputs the whole tuple
  rather than attacking a given ciphertext, which is exactly why §4.5 does not attach its
  target bound to them and derives the attacker-chosen bound in Theorem 5.
