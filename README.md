# XChaCha20-BLAKE3-SIV

Misuse-resistant AEAD with a 24-byte (192-bit) nonce, committing to the key and the
context: a *given* ciphertext cannot be re-opened under another key or AAD below
key-search work; a nonce-only second opening is stronger (it must match the tag, not just the
AAD digest). The crate-root default is `v0.6`: a given ciphertext cannot be re-opened under
another key or context below its output-bound target (`2^-520` per candidate key, `2^-264`
expected over the key space), and the attacker-chosen games the literature names have their
own bound (Theorem 5: CMT-1 `≈2^128` and tight; CMT-3 `≈2^256`, tight for `v0.3`/`v0.4` under
A6⁺, the 512-bit joint-map instance, and matched by a graded collision attack in `v0.6`,
tying `v0.4` — see "Security level").

```rust
use xchacha20_blake3_siv::{encrypt, decrypt};

let key   = [0x42u8; 32];
let nonce = [0x55u8; 24];          // 192-bit nonce
let aad   = b"associated data";

let (ciphertext, tag) = encrypt(&key, &nonce, aad, b"secret message")?;
let plaintext = decrypt(&key, &nonce, aad, &ciphertext, &tag)?;
assert_eq!(plaintext, b"secret message");
# Ok::<(), xchacha20_blake3_siv::Error>(())
```

A detached, in-place API is also available
(`encrypt_in_place_detached` / `decrypt_in_place_detached`) for protocols that
store the tag separately or want to avoid a second *message-sized* allocation.
They do not allocate the message buffer. All revisions share the inner tag hash's
contiguous fast path: when `48 + len(A) + len(M)` lands in 2–64 KiB the tag derivation
may allocate at most one bounded temporary and falls back to the three-part hash if the
allocator refuses (outside that window it streams the parts without a concatenation
buffer). Under `ultra`, `decrypt_in_place_detached` also allocates two message-sized
witness buffers fallibly (it can return `AllocationFailed`), because the independent
check has to recover the plaintext itself. See the `# Allocation` note on
`encrypt_in_place_detached` and the `ultra` section.

> **Bound your input before you decrypt.** `decrypt` allocates a plaintext buffer as large
> as the ciphertext it is handed, so the call holds ciphertext **and** plaintext — at least
> twice the message in memory. All revisions share the inner tag hash's contiguous fast
> path, which additionally allocates one bounded temporary when `48 + len(A) + len(M)` falls
> in 2 KiB..=64 KiB; that window peaks at **`3·len(M) + len(A) + 48`** bytes
> (**`4·len(M) + len(A) + 48`** under `ultra`, which adds a second recovered-plaintext
> buffer), and outside it at **`2·len(M)`** / **`3·len(M)`**. When the AAD dominates, the
> multiple of the message is not the useful figure. The format's ceiling (`MAX_MSG_SIZE`, 256 GiB) is not a
> safe one: it is the largest message the *construction* supports, not the largest a
> service should accept. A caller whose message length comes off the wire must cap it
> itself: `decrypt_bounded(key, nonce, aad, ciphertext, tag, max_len)` enforces the
> caller's ciphertext limit *before* the allocation, and `MAX_MSG_SIZE` is public so a
> length can be rejected before the body is even read. `max_len` does **not** bound the
> AAD; when the AAD is also untrusted,
> `decrypt_bounded_with_aad(key, nonce, aad, ciphertext, tag, max_len, max_aad)` bounds
> it with its own `max_aad` limit, checked before any allocation. Both allocating entry
> points allocate
> *fallibly* — a refusal is `Error::AllocationFailed`, not a process `abort` — but a
> request the kernel accepts can still be killed when the buffer is written to, and no
> in-process library can catch that. This is the misuse this crate cannot catch on the
> caller's behalf.

## Not a standard

**There is no published specification for this construction, and it is not
byte-compatible with anything else.** It combines two published primitives under
a construction of this project's own design:

| Component | Source |
| --- | --- |
| Material derivation | keyed BLAKE3 in `v0.4`–`v0.6`; HChaCha20 nonce extension in `v0.3` ([draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/)) |
| Session key derivation | ChaCha20 keystream ([RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)) |
| Authenticated encryption (the MAC) | [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) in keyed mode |

**The crate-root default is `v0.6`.** Its construction is:

```
K (256-bit)   N (192-bit)   A (associated data)   M (message)

k_in     = B3(K, "XSIV-KIN" || N)          k_out = B3(K, "XSIV-KOU" || N)
enc_seed = B3(K, "XSIV-SED" || N)
X        = B3(k_in,  "XSIV-PRE" || N || le64(|A|) || le64(|M|) || A || M)   32 B
tag      = B3(k_out, "XSIV-TAG" || enc_seed[0..24] || X)                    65 B
km       = B3(enc_seed, "XSIV-ENC" || tag)                                  44 B
enc_key  = km[0..32]          enc_nonce = km[32..44]
C        = ChaCha20(enc_key, counter 0, enc_nonce, M)
```

For `v0.6`, target commitment is output-bound at `2^-520` per candidate key
(`2^-264` expected), attacker-chosen CMT-3 is `≈ 2^256` (a graded collision attack
tying `v0.4`; the `2^260` output birthday is not its cost), key route `2^384`, and
AAD/inner `2^128`; see "A third revision" below and `SECURITY-ANALYSIS.md` §4.15.

The original **`v0.3`** construction (frozen, still reachable at `v03::` and
when `v06` is disabled) is:

```
K (256-bit)   N (192-bit)   A (associated data)   M (message)

1. subkey = HChaCha20(K, N[0..16])
   b0     = ChaCha20_keystream(subkey, counter 0, "XSIV" || N[16..24])   64 B
   b1     = ChaCha20_keystream(subkey, counter 1, "XSIV" || N[16..24])   64 B
   k_in   = b0[0..32]   k_out = b0[32..64]   enc_seed = b1[0..32]

2. X   = BLAKE3_keyed(k_in,  "XSIV-PRE" || N || le64(|A|) || le64(|M|) || A || M)  32 B
   tag = BLAKE3_keyed(k_out, "XSIV-TAG" || X)                                     65 B

3. km      = BLAKE3_keyed(enc_seed, "XSIV-ENC" || tag)                   44 B
   enc_key = km[0..32]             enc_nonce = km[32..44]

4. C = ChaCha20(enc_key, counter 0, enc_nonce, M)
```

Decryption runs step 3 and 4 first (SIV requires the plaintext to recompute the
tag), then recomputes the tag and compares all 65 bytes in constant time.

Three details are load-bearing rather than incidental:

1. **Domain separation of the subkey-derivation block.** XChaCha20-Poly1305
   leaves those 4 bytes as NUL padding; this crate puts `"XSIV"` there, so the
   same `(key, nonce)` produces different derivation material in the two schemes.
   Without it, the same `(key, nonce)` would produce the same HChaCha20 subkey and
   the same counter-0/1 blocks as XChaCha20-Poly1305's Poly1305 key and first data
   block, coupling the two schemes' derivations. The message keystream *here* is
   not one of those blocks — it is derived through the tag KDF — and the master key
   is still reused if a protocol uses one key for both schemes; the domain string
   separates the derived material, not the key.

2. **The tag is two keyed BLAKE3 calls, and no hash message contains the key.**
   The inner hash absorbs the public context (nonce, lengths, AAD, message) under
   `k_in`; the outer turns that 32-byte digest into the tag under the independent
   key `k_out`. This is the NMAC shape. A *single* level keyed by the derived
   `mac_key` would need `K` in its input to stay committing, but that puts the
   hash's key and a 32-byte substring of its message in the same call as two
   correlated functions of one secret — a key-dependent-input step that no
   reduction from "keyed BLAKE3 is a PRF" reaches (`SECURITY-ANALYSIS.md` §2.1,
   node L3.6: the reduction cannot be written, and a separation shows the general
   key-dependent-input shape is genuinely stronger than the PRF assumption). Two
   levels remove the
   correlation outright. They do **not** widen the equal-material route: for a fixed nonce,
   all three derived values are functions of the single 256-bit `subkey`, so two keys agreeing
   on the triple need
   a `subkey` collision — a `2^128` birthday, the same order as the tag's own
   collision bound, not a 768-bit one. In `v0.2` the `K`-in-input step made such a
   collision harmless; here it is not, so a subkey collision yields one ciphertext
   that opens under both keys. That is the *attacker-chosen* commitment game, and
   `SECURITY-ANALYSIS.md` §4.5 prices the routes and Theorem 5 bounds the game: two routes
   at `2^128` (this subkey-collision key route and a chosen-context route, both with the two
   openings decrypting to the *same* plaintext), and the different-message salamander at
   `≈2^256` by construction; Theorem 5's refined bound is `q²/2^512`, so the construction
   meets it up to constants under A6⁺. The *target*
   bound — a given ciphertext, `≈ 2^-256` per candidate key (a
   `subkey` preimage, not a tag hit) — follows from the two-level tag: a matching `subkey`
   is enough because no tag message holds `K′` (if one did, the whole key space would hold
   no second key), making the subkey preimage the route — `≈ 1` second key, key-search level
   (`test_tag_binds_both_derived_keys`).

3. **Both lengths are encoded, and every field is fixed width.** BLAKE3 is not
   vulnerable to length extension (its finalisation is flagged, unlike
   Merkle–Damgård constructions), but `A || M` alone would be ambiguous:
   `("ab", "c")` and `("a", "bc")` would hash identically. The two `u64` length
   fields remove that (`test_aad_message_split_is_unambiguous`).

This is **not** the c2sp.org ChaCha20-Poly1305-SIV construction: it does not use
Poly1305, its tag is 65 bytes rather than 32, and it is not interoperable with
anything.

### Wire format: frozen by revision, and the crate is 0.x

Two version numbers, deliberately kept apart (see `CHANGELOG.md`, which is written
in the same terms):

* **construction revision** — `v0.6` today (the crate root); `v0.3` is the previous
  default, still compiled and reachable at `v03::`. The bytes: domain strings, key
  derivation, tag size. This is what a consumer has to match.
* **crate version** — `0.1.0` in `Cargo.toml`. The Rust API: names, signatures,
  features.

**Each revision's byte format is frozen.** A revision never changes without a bump, a
`CHANGELOG` entry and the known-answer vectors updated in the same commit — and that is
mechanical rather than a promise: `kat_regression_lock` re-asserts `v0.3`'s published
bytes from a second copy of `tools/ref_impl.py`'s output, inlined in the test — it
catches an in-crate expectation edited to match, and its independence ends there —
while the differential fixtures replay `v0.3` against the independent Python reference
and `tests/v06.rs` replays `tests/vectors_v06.txt`, which `tools/gen_v06_vectors.py`
produces from the same reference.

Frozen does not mean finished, or standard: the format is this project's own, it is
**not interoperable with anything**, and until this crate reaches 1.0 it is `0.x`,
so a consumer should pin an exact version rather than a range. A format change
before 1.0 would be a revision bump, not a silent one.

**This crate is source-only.** It is not on crates.io, and its BLAKE3 and `subtle`
dependencies are the maintained forks in `blake3/` and `subtle/` (direct path
dependencies, with `[patch.crates-io]` redirecting the dev graph's transitive
`subtle` edge to the fork), not registry packages. Use the repository at a
`sha-<short>` tag:

```toml
xchacha20-blake3-siv = { git = "https://github.com/sourcetf/XChaCha20-BLAKE3-SIV", rev = "sha-<short>", features = ["ultra"] }
```

The checkout carries `blake3/` and `subtle/`, which Cargo resolves by path. Pin a `rev`
rather than letting a branch float: the release job cuts a `sha-<short>` tag on every
green push to `main`, so there is always a stable revision to name.

## Properties

- **SIV mode** — the tag is computed before encryption, so nonce reuse degrades
  gracefully instead of catastrophically.
- **Key- and context-committing** — the tag binds the key, the nonce, the AAD and the
  message, so a ciphertext cannot be re-opened under another key or context **in the target
  setting, where the attacker is given the ciphertext**: a second key
  succeeds by reproducing the 256-bit derivation that the tag *and* the keystream both come
  from — `subkey = HC(K′, N₁)`, under A2′ (HChaCha20's hidden-key subkey preimage resistance for
  the derived map at the attacked nonce prefix; §2) — which is a `≈ 2^-256` event per candidate key, i.e. `≈ 1`
  second key over the entire key space: key-search level, and **not** a bound the 520-bit
  width sets. A tag short enough for the *pure tag-collision* route to fall below 256 bits would
  be the weakest link instead, which is why the width is at least that; 65 bytes is the frozen
  format. The
  literature's *attacker-chosen* commitment games (CMT-1/CMT-3) are a different game, and
  Theorem 5 in `SECURITY-ANALYSIS.md` gives the bound: `Pr[CMT-1] ≤ δ_I+δ_R+δ_D` and
  `Pr[CMT-3] ≤ δ_O+δ_R`; CMT-1 is `≈2^128` and tight, and for `v0.3`/`v0.4` CMT-3 is
  `≈2^256` and tight under A6⁺ (A6's 512-bit joint-map instance, not a second
  assumption). The default `v0.6`'s seed-bound outer map is graded: colliding
  `(k_out, enc_seed[0..24])` at `2^224` and then matching the linked-message 256-bit `X`
  at `2^256` is a `≈2^256` CMT-3 attack tying `v0.4`, so its `2^260` output-birthday
  figure is not its CMT-3 cost. See "Security level" below, which also separates these
  from the v0.3 tag's `2^128` *collision* bound.
- **Constant-time** — the tag is compared with the vendored fork's
  `subtle::ConstantTimeEq` (see "Vendored subtle" below: `Choice::from` normalizes
  any byte in release builds and the slice accumulator is barred every iteration);
  `Plaintext` compares in constant time too. Decryption is decrypt-then-verify
  (SIV requires the plaintext to recompute the tag), and the unverified
  plaintext is wiped, never returned. These are release-build properties: debug
  builds retain `subtle`'s invariant assertions and unoptimized frames, and are
  development-only.
- **Zeroization** — intermediate secrets are wiped with volatile stores; the
  returned `Plaintext` wipes itself on drop, and so does the `Key` that
  `random::generate_key` returns; and BLAKE3's internal state (which holds the
  keyed-BLAKE3 key material) is explicitly zeroized, since it is unreachable from here and is not cleared
  on drop. It is a *volatile-store* wipe, which is a bound worth stating: it does
  not cover a page that was already swapped out, a core dump, or a cold boot — see
  "What this crate cannot fix for you" below. Debug builds spill additional secret
  copies; do not run them with real keys.
- **`no_std`** — with `alloc`. Every AEAD call uses the 16 KiB `scrub_stack` frame: reserve at least `stack_requirement_bytes()` (32 KiB) of thread stack, including on bare-metal targets.
- **SIMD** — SSE2 / AVX2 on x86-64, NEON on aarch64, and 128-bit `v128` on WebAssembly SIMD128 targets (`wasm32` via Rust `core::arch::wasm32` intrinsics; `wasm64` via a clang-compiled C kernel, falling back to scalar when no `-msimd128` compiler is available — see "WebAssembly (`wasm32` and `wasm64`)" below), with a scalar reference
  fallback on every other target. All backends are held byte-identical to the
  scalar path by differential tests, and to *each other* by
  `test_all_accelerated_paths_agree_on_a_boundary_corpus`, whose expected digest
  was produced identically by AVX2, SSE2-only, NEON, scalar, WebAssembly `v128` and a big-endian
  target. CI runs that test under qemu on aarch64, i686, powerpc64 and riscv64 and under Wasmtime on `wasm32-wasip1`, so
  one backend drifting from the others fails there.
- **No hidden entropy** — `encrypt` is a deterministic function of
  `(key, nonce, aad, plaintext)`; nothing is drawn from a random source
  internally. That is what makes the known-answer vectors and the formal
  harnesses meaningful.

## Security level

**The default construction is `v0.6`** (see "A third revision" above): the crate root's six
entry points are `v06`'s, and `v0.3` is reachable at `v03::` or without the `v06` feature.
The table below is the analysis of the **`v0.3`** construction — the one §1–§4 of
`SECURITY-ANALYSIS.md` prove — and its numbers are the ones a `v03::` caller gets. For the
default (`v0.6`) the binding numbers are in §4.15: target `2^-520` per candidate key
(`2^-264` expected over the key space), CMT-3 `≈2^256` via the graded collision attack
(tying `v0.4`; not the generic `2^260` output-birthday term), key route `2^384`,
AAD/inner `2^128`; `v0.6` also removes HChaCha20 (A2/A2′) from the
assumption list.

| Property | Strength | Determined by |
| --- | --- | --- |
| Confidentiality (plaintext recovery) | 256-bit | the ChaCha20 key |
| Forgery resistance | **256-bit** | BLAKE3 keyed mode as a PRF over a 256-bit key; a *target* problem, so no birthday search applies |
| Keystream reuse (the two-time-pad event) | **`2^128` — set by the 256-bit inner digest, not by the tag width** | the per-message key pair is derived from the tag, so two tags that collide under one nonce force the same `(enc_key, enc_nonce)` and therefore the same keystream: two different plaintexts are then XORed with one pad, and an observer needs no key to exploit it. The tag is `B3(k_out, DOM_TAG ‖ X)`, so a tag collision is an **`X` collision**, and `X` is BLAKE3's 256-bit chaining value — `2^128` by birthday, and no tag width raises it (`SECURITY-ANALYSIS.md` §3's Corollary and §5.1). This is the event to size a key's lifetime against: it is far below the 256-bit key strength and the `≈2^256` attacker-chosen CMT-3 level, and it is the one failure mode whose cost to the attacker is zero once it happens |
| Context commitment (AAD, nonce fixed) | **key-holder target: `≈ 2^256`; attacker-chosen: `2^128`, completion immediate** | The AAD enters the tag's *hash input* (`X`), not the tag's *key*, so the 65-byte width does **not** set this bound: a second AAD that reproduces a given `X` is a preimage of BLAKE3's 256-bit chaining value (`≈ 2^256`), and two *chosen* AADs whose `X` values collide are a `2^128` birthday — after which the tag, and therefore the derived keystream, are equal, so both openings share one plaintext and no fixed point is needed. **This row is AAD-only.** A nonce change also re-derives `k_in`/`k_out`/`enc_seed` *and* is itself hashed into `X`. For a given `(C,T)`, a second nonce is bounded by the `k_out`-collision + `X`-collision route (`2^-512` per nonce), hence ≤`2^-320` over the 2^192 nonce space; the direct 520-bit tag match is `2^-328`. If the game also requires the same plaintext, the simple `subkey`+`X` route is ≤`2^-384` with `N₂` fixed. A `subkey` collision alone does not complete because the nonce bytes in `X` still differ. The 2^256 figure is not a nonce-only bound. The tag-target figure in this revision is state-bound
(`2^-512` for the one-block tag state, §4.5), and the key search is `2^-256`; neither is this row |
| Key commitment **against a given ciphertext** (the target game) | `≈ 2^-256` per candidate key under A2′ — `≈ 1` second key over the whole key space, key-search level | reproducing the 256-bit `subkey = HC(K′, N₁)`: that one value determines `k_in`, `k_out` and `enc_seed`, hence the derived key pair, the recovered message, the inner digest and the tag alike — so the object is 256-bit and **the tag width does not set this bound**, exactly as in the context row above. The "pure tag" route is bounded by the tag's *effective state*, not by its 65 bytes: `2^-512` per candidate for `v0.3`'s one-block `(k_out, X)` state, which the `subkey` route dominates. The key enters the tag through `k_in` (the inner digest) and `k_out` (the tag's own derivation); `enc_seed` does **not** enter the tag at all — it keys the KDF *whose input is the tag*, which is how the tag binds the keystream material too. The literature's CMT-3 is *attacker-chosen*, not this — see below. A v0.4 alternative in `SECURITY-ANALYSIS.md` §4.11 removes A2/A2′ and makes the target `2^-512` per candidate **under the named A7-tag** (the tag's `(k_out, X)` state, binding at every length), with **A3′** retained as the 512-bit material second-key guard and the complete empty-message route (where the pair inequality and the tag state coincide at 512 bits) — so a key-space sweep expects `2^-256` second keys for **every** ciphertext length (not `2^-520` for a non-empty one: the 65-byte width does not set a target) — at the cost of a wire-format change; it is implemented additively behind the opt-in `v04` feature, and `v0.3` remains reachable at `v03::`. The opt-in `v0.5` revision (`SECURITY-ANALYSIS.md` §4.13) binds `enc_seed` into the tag, but its 72-byte message makes the tag a function of a **320-bit** BLAKE3 root state (`256-bit CV + 8-byte tail`): its target is `2^-320` per candidate and `2^-64` expected, **worse** than v0.4 — this target is why it is dominated and not an RFC candidate. Its generic 320-bit collision birthday `2^160` is only an upper-bound term, not a reached CMT-3 attack cost. The one-block 64-byte repair is implemented as `v0.6` (`2^-520`/`2^-264` expected, CMT-3 `≈2^256` graded, tying v0.4; §4.15) |
| Commitment in the **attacker-chosen** games (invisible salamanders, CMT-1/CMT-3) | **Theorem 5 bounds the game: CMT-1 `≈2^128` and tight; for `v0.3`/`v0.4`, CMT-3 `≈2^256` and tight under A6⁺; `v0.6` ties at `≈2^256` by a graded attack; two routes complete at `2^128` with identical plaintexts** | the adversary outputs both keys (or contexts), both messages and `(C,T)`, so `2^520` does not describe it. A `subkey` collision at `2^128` gives two keys whose derived material, tag and keystream all coincide — one `(C,T)` valid under both, decrypting to the **same** plaintext (the key half). A collision of the inner digest `X` between two *chosen AADs* under one key and one nonce does the same for the context half: equal tag, equal KDF output, equal keystream, one plaintext, completion immediate. The salamander — two *different* messages — needs `KS₁ ≠ KS₂`, hence two keys; the cheapest construction this file can find never searches the tag space: equal `k_out` first (a birthday over ≈`2^128.5` sampled keys), then a chosen-message search for the 256-bit inner-digest equality `X(k_in₂, C ⊕ KS₂(T)) = X(k_in₁, M₁)` — ≈`2^256` candidates, key-search level — the best known construction. A CMT-3 win on the outer tag requires the 512-bit pair `(k_out, X)` to collide, so further messages only add `q²/2^513`: Theorem 5's tight bound is `q²/2^512` under A6⁺, meeting the known `2^256` salamander. **For `v0.5`'s two-block tag the generic 320-bit state birthday `2^160` is only an upper-bound term, not a reached CMT-3 attack cost; for `v0.6` the seed-bound outer map is graded and CMT-3 costs `≈2^256`, tying `v0.4`** (§4.5, §4.13, §4.15). `SECURITY-ANALYSIS.md` §4.5, Thm 2, Thm 5 and §8.1 |
| Tag collision resistance (the DAE bound's collision term) | **2^128 worst case** | the *chaining value*, not the tag: keyed BLAKE3's output is a function of its 256-bit state, so a state collision gives byte-identical tags of any length. The worst case is a repeated nonce; distinct nonces make `k_out` differ and improve the bound to `2^-512`-class per pair |

**On forgery: 256 bits is the ceiling, not a choice.** Forgery resistance is
bounded by the key's entropy, so with a 256-bit key it cannot exceed 256 bits.
A longer tag does not raise it.

**A second revision, `v0.4`, is available behind the opt-in `v04` feature.** It derives
`k_in`, `k_out` and `enc_seed` from `K` with three domain-separated keyed-BLAKE3 calls
instead of one `HChaCha20(K, N₁)` subkey, so HChaCha20 and A2/A2′ disappear; the
key-direction assumption the target commitment needs does **not** disappear, it moves to
BLAKE3 as the named **A7-tag** (the tag-map target instance) and **A3′** (the 512-bit
material second-key guard; both §2). Everything after
that (tag, KDF, ChaCha20 keystream) is the same, and **A1 is only the message keystream** in
this revision. Its target
commitment becomes `2^-512` per candidate — the tag's `(k_out, X)` state, binding at every
length. For an empty ciphertext that state reduces to the 512-bit `(k_in, k_out)` pair
(`enc_seed` is unused), so **A3′** supplies a complete equal-`2^-512` route there; once a message
is present, A3′ is a guard, not a target route, and **A7-tag** binds. A3′ carries only the pair
inequality; the dominated 768-bit full-material inequality is not assumed. So a key-space
sweep expects `2^-256` *second* keys for every ciphertext length (the 65-byte width does not set a
target) — while offline key-guess forgery stays `2^-256` per query, as in `v0.3`: a guessed key
equal to the real one forges, and the `2^-512` figure is the *distinct-key* event, i.e. the
commitment count, not a forgery bound. Key recovery stays `2^256` and the
AAD/inner routes stay `2^128`. The price is a wire-format change — its ciphertexts and tags are **not**
interchangeable with `v0.3`'s —
and a larger reliance on BLAKE3 (all derived material and the key direction, not only the
tag). It provides the full v0.3 entry-point set — `v04::encrypt`/`v04::decrypt`, the in-place
detached pair and both bounded decrypt wrappers — and the `ultra` witness on all four;
`tests/v04.rs` carries a dependency-built reference
model (the vendored `blake3` path fork + RustCrypto `chacha20`), a known-answer test and
`tests/vectors_v04.txt`, generated by `tools/gen_v04_vectors.py` from the Python reference
and replayed byte for byte: that fixture is the primitive-independent cross-language anchor
and the anchor for v0.4's three domain literals, which the Rust model cannot be, because it
uses the same vendored `blake3` dependency and reads the crate's own constants.

**A third revision, `v0.5`, is kept behind the opt-in `v05` feature as a tested stepping
stone — not an RFC candidate.** It keeps v0.4's direct material derivation and changes the outer
tag to `T = B3(k_out, DOM_TAG ‖ enc_seed ‖ X)`, removing the empty-ciphertext bypass. But that
72-byte message is **two BLAKE3 blocks**, and the root output depends only on a **320-bit**
state (the 256-bit chaining value after block 0 plus the 8-byte tail), so the commitment
target is `2^-320` per candidate (the named **A7-tag** tag-state route) and `2^-64` expected over
the `2^256` key space — *worse* than v0.4's `2^-512`/`2^-256`, which is the reason it is
dominated and not an RFC candidate. The generic 320-bit-state collision birthday `2^160` is
only an upper-bound term, not a reached CMT-3 attack cost: the single-ciphertext/message
linkage keeps the best known attacks far above it, so no CMT-3 comparison is used to reject
v0.5. The 65-byte tag does not set a target bound; its effective state does
(`SECURITY-ANALYSIS.md` §4.5). **A7-tag** binds the target, **A3′** is the 512-bit material
second-key guard and does not bind here, and **A1** is message-keystream only. It keeps the full
v0.3 entry-point set and the `ultra` witness;
`tests/v05.rs` and `tests/vectors_v05.txt` anchor it.

**`v0.6`, behind the opt-in `v06` feature, is the seed-binding RFC candidate: v0.5 with the
one-block repair.** The outer tag input is exactly 64 bytes,
`T = B3(k_out, DOM_TAG ‖ enc_seed[0..24] ‖ X)`: one BLAKE3 block, a **704-bit** effective state
(the 256-bit `k_out` plus the 448 free block bits) against the 520-bit output. The tag is
therefore **output-bound**: the target is `2^-520` per second key, `2^-264` expected over the
`2^256` key space — strictly better than v0.4 on the target. The attacker-chosen CMT-3 is
`≈2^256`, a graded collision attack tying v0.4 (collide `(k_out, enc_seed[0..24])` at `2^224`,
then match the linked-message 256-bit `X` at `2^256`); the `2^260` output birthday was only a
generic upper-bound term, not an attack cost. Only `enc_seed[0..24]` is tag-bound; the full 32
bytes key the KDF, which keeps the keystream material bound while fitting the input in one
block. Its five named assumptions are unchanged: **A1 message-keystream only**, A3, **A3′** (the
512-bit material second-key guard, not a target route here), A6, and **A7-tag** (the binding
tag-state target). `v0.6` has the **full
v0.3 entry-point set**, the `ultra` witness, a vendored-blake3 Rust reference model/KAT
(`tests/v06.rs`), and `tests/vectors_v06.txt` replayed from the Python reference;
`SECURITY-ANALYSIS.md` §4.15 is its specification and §4.14 the revision-selection summary.
**`v0.6` is the default**: a caller
who adds this crate and calls `encrypt` gets the seed-binding construction, and the crate
root's six entry points are `v06`'s. `v0.3` is still compiled and tested and is reachable at
`v03::encrypt` (or by building without the `v06` feature); the earlier reasoning — that the
wire format was frozen at `v0.3` — does not apply to a 0.1.0 crate that has never been
published, so the weaker default was a choice rather than a constraint.

**On the primitives: four of the seven cryptographic uses are ChaCha20, three are
BLAKE3, and they do not hold the same properties.** (The inventory is
`SECURITY-ANALYSIS.md` §4.10; in the opt-in `v0.4`/`v0.5`/`v0.6` the material calls move to BLAKE3, so
only the message keystream remains ChaCha20 and the B3 reliance — input *and* key
direction — is larger.) The ChaCha20 family is the root — `HChaCha20(K, N₁)`, the
two derivation blocks under it, and the message keystream — so a break of *it* is a break
of everything. **Authenticity rests on keyed BLAKE3 alone** — the inner digest, the tag,
and the tag-keyed KDF that produces the message key — so what a BLAKE3 break costs depends
on which property goes first: a *collision* break (historically the first to fall) costs
the multi-use and misuse guarantees — the `2^128` state birthday, the two-time-pad event
of §3's Corollary, and the attacker-chosen commitment routes — but not single-message
forgery; a break of it *as a keyed PRF* costs forgery, MRAE/IND-CPA and the per-tag
separation, but **not** the commitment games, which need only collision resistance
(Theorem 5);
predicting the KDF's output costs confidentiality too, since that is where the message key
comes from. Nothing here claims primitive *diversity*: BLAKE's round function is ChaCha's
quarter round with two message-word injections and a different permutation, so the two are
relatives rather than independent bets, and a general break of the ARX round would reach
both halves. That is a property of every XChaCha20 + BLAKE3 combination and not of this
one, and it is why §2.1's assumption table names the three PRF conjectures explicitly
instead of leaning on the primitives' standing. **A conjecture cannot be proved here, so the
document says exactly what backs it**: a fully proved conditional theorem, an antecedent
stated at the construction's actual call sites, the specification itself machine-checked
against the official vectors, and an external standing that is cited rather than claimed —
with the per-assumption blast radius of a break written out in advance (§2.4 and §6). A second
*implementation* — `ultra`'s
witness — is not a hedge against any of this: it defends against faults in this crate's
code, not against cryptanalysis of the primitives (see "What the witness is").

**On commitment: the old `2^260` claim was wrong, and the default's CMT-3 is `≈2^256`.** The
reasoning was "commitment is a collision property, so an `n`-bit tag caps it at `2^(n/2)`,
and 65 bytes gives `2^260`". First, the *target* form of commitment is not a birthday problem
at all: an attacker has to make a *given* ciphertext open under a second key. In `v0.3` that
means reproducing the 256-bit `subkey` (`≈ 2^-256` per candidate, key-search level); in `v0.6`,
whose tag binds `enc_seed[0..24]` in one block, the effective state is 704 bits and the
output-bound target is `2^-520` per candidate (`2^-264` expected). Neither number is set by
the tag's collision width. Second, the v0.3 tag's *same-key* collision resistance is `2^128`,
not `2^260`: keyed BLAKE3's XOF output is `compress(cv, tail, |tail|, counter, flags | ROOT)`,
a function of the **256-bit chaining value**, so colliding that state is a `2^128` birthday
and no tag width can raise it. Third, the attacker-chosen CMT-3 game is neither of those: for
`v0.3`/`v0.4` it is the 512-bit joint `(k_out, X)` collision at `2^256` (tight under A6⁺), and
for `v0.6` the seed-bound outer map is graded — collide `(k_out, enc_seed[0..24])` at `2^224`,
then hit the linked-message 256-bit `X` target at `2^256` — so `v0.6` ties `v0.4` at `≈2^256`,
and the `2^260` output birthday is only a generic non-tight upper-bound term.
`SECURITY-ANALYSIS.md` §4.5 and §4.15 carry the arguments.

**That `2^128` is also the bound on the event that matters most in practice: keystream
reuse.** The per-message key pair is derived from the tag, so under one nonce two messages
whose tags collide are encrypted with the *same* keystream — a two-time pad, and the observer
needs no key to use it. A tag collision is an inner-digest (`X`) collision, so the event is
`2^128`, not `2^260`: the 65-byte tag prices a *fresh* tag guess, not this. The table above
carries it as its own row; `SECURITY-ANALYSIS.md` §3's Corollary and §5.1 are the argument,
and §5.1 says plainly that the keyless variant is the one to fear, because at the moment it
happens it costs the observer nothing.

Two consequences:

* the width is **not** what sets the target bound: a candidate key that is not the real one
  opens a given ciphertext by reproducing the
  256-bit `subkey = HC(K′, N₁)`, which determines `k_in`, `k_out`, `enc_seed`, the derived key
  pair, the recovered message, the inner digest and the tag alike — so it succeeds with
  probability `≈ 2^-256`, and enumerating the whole `2^256` key space expects **`≈ 1` second key**
  (existence `P(≥ 1) = 1 − e^-1 ≈ 0.63`; a game that requires one *output* key different from
  `K₁` without giving the adversary `K₁` wins with `E[N/(1+N)] = e^-1 ≈ 0.368`): key-search level,
  the same tier as the context route above. The "pure tag" route is bounded by the tag's
  effective state, not by its 65 bytes: `2^-512` per candidate for `v0.3`'s one-block
  `(k_out, X)` state, which the `subkey` route dominates. (The naming matters: the *union*
  event, "a candidate key's tag computation lands on the published tag", is `≈ 2^-256` per
  candidate, because the `subkey` route is one of its members.) What the width does buy is that
  this route is never the weakest
  link: a
  32-byte tag would put it exactly at the 256-bit level, and a 16-byte one at `2^128`, which is the
  non-committing failure mode of the short-tag SIV family (`AES-GCM-SIV`). So the width stays —
  the format is frozen, and below 256 bits the tag becomes the binding object — but not because
  the width sets a commitment bound;
* what the width does **not** buy is collision resistance (`2^128` either way, state-bound),
  forgery resistance (`2^256` either way, key-search-bound), or the *target* commitment bound
  (`2^256` either way, `subkey`-bound). `2^128` is still far out of reach of
  a practical attack, but it is **below** the construction's 256-bit key strength — so "the tag
  commits more strongly than the key" was never true, and the table now says so.

**Two games are both called "commitment", and neither of them is a `2^520` question.** The
table above draws this distinction explicitly: the literature's names sit next to numbers that
do not cover them — in the target row, the number applies to a game whose object is a 256-bit
`subkey` rather than the
520-bit tag:

* **The target game** — the adversary is *given* a ciphertext/tag, say a published one, and must
  find a second key under which that same `(C, T)` validates. It has to hit a *fixed* value, so it
  is a target — but that value is the **256-bit `subkey = HC(K′, N₁)`**, not the 520-bit tag: a key
  whose subkey matches reproduces the derived material and everything downstream of it, so the
  event is `≈ 2^-256` per candidate key and a full enumeration expects `≈ 1` second key
  (existence `≈ 0.63`; a one-output game `≈ 0.368`, above) — key-search level. **The "pure
  tag" route is `2^-512` per candidate key** (the 512-bit effective tag state for `v0.3`, a
  `subkey` miss whose tag still lands on the published one), **which that same
  enumeration dominates**, and the 65-byte width is not what sets this bound
  (`SECURITY-ANALYSIS.md` §4.5, Thm 2).
* **The attacker-chosen games** — these are the ones the commitment literature formalises as
  `CMT-1`/`CMT-3` (and the "invisible salamanders" attack): the adversary *outputs the entire
  tuple* — two keys (or two contexts), two messages, and the `(C, T)` — and wins if one `(C, T)`
  validates under both. There is no fixed value to hit, so a target bound is the wrong shape for
  it. **For `v0.3`/`v0.4`, Theorem 5 supplies the bound that fits the whole of it:**
  `Pr[CMT-1] ≤ δ_I+δ_R+δ_D`, `Pr[CMT-3] ≤ δ_O+δ_R`; CMT-1 is `≈2^128` and tight, CMT-3 is
  `≈2^256` and tight under A6⁺ (A6's 512-bit joint-map instance; only pairs with different
  `enc_seed` are charged, since equal `enc_seed` and the common tag force equal keystreams —
  see below). For the default `v0.6` the seed-bound outer map replaces that 512-bit object:
  the same `Pr[CMT-3] ≤ δ_O+δ_R` statement has a generic output-birthday term `q²/2^521`, but
  a graded collision attack (collide `(k_out, enc_seed[0..24])` at `2^224`, then match the
  linked-message 256-bit `X` at `2^256`) wins at `≈2^256`, so `v0.6` ties `v0.4` rather than
  improving CMT-3. Two of the three routes complete immediately *because* their plaintexts
  coincide, and the third is priced by construction:
  * the **key** route: a `subkey` collision at `2^128` gives two keys whose derived material, tag
    and keystream all coincide — **key commitment, broken at `2^128`** — and the two keys decrypt
    the one `(C, T)` to the *same* plaintext;
  * the **context** route: two *chosen* contexts under one key **and one nonce** — a second
    AAD — whose inner digests collide at `2^128` give the same tag, and the KDF's input is the
    tag rather than the context, so the keystream is the same too — one `(C, T)`, two contexts,
    one plaintext, no fixed point to solve. (The nonce has to be held fixed, but not because a
    cross-nonce collision is unreachable — an inner-digest collision under *different* tag keys
    is still a `2^128` birthday. Completion is what fails, and it needs two matches: a nonce
    change moves `k_out`, so equal inner digests give equal tags only if `k_out` collides too
    (`2^-256`; the tag's effective `(k_out, X)` state is `2^-512` per pair and the 65-byte output
    does not lower it) — a `2^-512`-per-pair tag
    match with birthday `2^256`; and it moves `enc_seed`, so the derived keystream for the same
    received tag differs unless the KDF collides as well. With the tag held fixed the KDF's
    input `DOM_ENC ‖ T` is fixed, so its 72-bit tail block is fixed and the state collision is
    over the 256-bit chaining value alone — `2^-256` per pair, birthday `2^128`, not the
    `2^-328`/`2^164` of the *distinct*-tag case and not `2^-352` (the output collision, which
    the state collision dominates). That makes the KDF collision cheaper than the tag match,
    not the obstruction; the tag match is. The cheapest known joint route is a `subkey`
    collision with the 64-bit `N₂` held equal (`2^-256`, which fixes `k_out` and `enc_seed`
    together) plus the `X` collision the `N₁` change still requires (`2^-256`): `2^-512` per
    pair, `2^256` by birthday. The one `(C, T)` therefore does not decrypt to the same `M` at the
    price of the tag collision alone. This is CMT-3's context half; pricing only the key route
    would call *all* of the remainder a fixed point, which is true of the different-message case
    alone.)
  * the **salamander** route — two *different* messages — is the one Theorem 5 bounds
    (`Pr[CMT-3] ≤ q²/2^512` under A6⁺), and a construction meets that bound up to constants:
    it needs `KS₁ ≠ KS₂`, hence two keys with different material,
    and the cheapest construction `SECURITY-ANALYSIS.md` can find never searches the 520-bit tag
    space — equal `k_out` first (a birthday over ≈`2^128.5` sampled keys), then *choose* `M₁` (the
    first opening is satisfied by construction: `T = tag(K₁, N, A, M₁)`, `C = M₁ ⊕ KS₁(T)`) and
    search ≈`2^256` candidates for one whose second opening collides in the 256-bit inner digest,
    `X(k_in₂, C ⊕ KS₂(T)) = X(k_in₁, M₁)`; `KS₁ ≠ KS₂` generically gives `M₁ ≠ M₂`. A
    `≈ 2^520` fixed-point route searches the tag space and overestimates by `2^264`; this
    matches Theorem 5's tight `q²/2^512` up to constants under A6⁺ (in `v0.6` the same staged
    construction starts with the 448-bit `(k_out, enc_seed[0..24])` material collision at
    `2^224` and then spends `2^256` on the inner `X` target — stage 2 dominates, so the total
    is `≈2^256`, tying `v0.4`).
  On top of that, the colliding-*tag* search is `q²/2^257` with birthday point `2^128` (the state
  collision above). So the construction's commitment in those games has three priced routes — two
  computed at `2^128` (Thm 2's `k_in`/`k_out` cascade for the key route, the 256-bit inner digest
  for the context route; both same-plaintext) and the different-message case by construction at
  the key-search level (`≈ 2^256`) — and the refined Theorem 5 gives a matching *bound* for the
  third under A6⁺, so the gap is closed rather than merely priced.

**`2^128` bounds *collisions*, not *targets*.** The state shortcut above helps only when
both sides of the collision are the adversary's to search. A tag that has to be hit as
given — a forged tag, or a tag that must also validate under a *second* key — is a target,
and in `v0.3` the object such a target hangs from is 256-bit: forgery is
bounded by key search (`2^256`), and a second key succeeds by reproducing the 256-bit
`subkey`, with probability `≈ 2^-256` per candidate, so a full key-space enumeration expects
`≈ 1` second key. In `v0.6` the tag's 704-bit state is output-bound, so the target is
`2^-520` per candidate (`2^-264` expected). Neither is a tag-collision birthday. That is the
same shape as the context row above — there the object is the 256-bit inner digest `X`, here
in `v0.3` it is the 256-bit `subkey`, and no tag width reaches either; the width prices only
a *fresh* tag guess, `2^-|T|` per attempt, which becomes the weakest link exactly when `|T|`
is below 256 bits. A *target* tag hit is not `2^-|T|` at all: it is set by the tag's effective
state (`2^-512` for `v0.3`'s one-block tag, `2^-520` for `v0.6`'s output-bound one-block tag,
§4.5), which the `v0.3` 256-bit `subkey` route dominates there.
So forgery and commitment *against a given* ciphertext are untouched by the correction.
What `2^128` bounds is the
`q²/2^257` collision term in the DAE bound and the two-time-pad event described under
"Deterministic encryption" below. What `2^128` does *also* bound, in the attacker-chosen game, is the same-plaintext half: Theorem 5 gives
`Pr[CMT-1] ≤ δ_I+δ_R+δ_D` (`≈2^128` and tight) and `Pr[CMT-3] ≤ δ_O+δ_R` (`q²/2^512`,
`≈2^256` and tight under A6⁺, the joint `(k_out, X)` collision); the `2^128` birthday is where
the AAD/key routes start, not where the different-message attack ends.

**What is assumed, and what is not proven.** The figures above rest on BLAKE3
being a secure PRF and collision-resistant, and on ChaCha20 being a secure
stream cipher. The commitment bound of Theorem 5 uses only the collision-resistance
half of that (A6), not the PRF claim; forgery, MRAE/IND-CPA and the per-tag separation
still use the PRF. Those are standard, heavily analysed assumptions — but they are
assumptions, not theorems, and this particular *composition* has no public
specification and has not been independently analysed. The construction does not
bind the key into the tag's *input* in addition to its key derivation: that would
put a derived key and the value it is derived from in one hash call. The
tag is two levels and no hash message contains the master key, so the assumption
list is the primitives' own: three irreducible PRF conjectures — ChaCha20, HChaCha20 and keyed
BLAKE3 — plus **A2′**, HChaCha20's hidden-key subkey preimage resistance for the derived map (no
collision half — the attacker-chosen key route is A6's `D` instance — and no adversarially chosen
target, since the target game hides the key), which the PRF
statement in the nonce direction does not imply and which the target key-commitment claim uses,
and **A6**, the chosen-key collision resistance of the same maps, which is the only assumption
Theorem 5 uses. The only chosen-key *target* statement anywhere is A7's tag instance — the
tag-hit route, bounded by the tag's effective state (`2^-512` for `v0.3`'s one-block state,
dominated there by the `2^-256` subkey route, not `2^-520`; binding in `v0.4`/`v0.5`/`v0.6`, where the
subkey bottleneck is gone; §4.5).
The two BLAKE3 *mode* statements (the tree preserves PRF-ness, the XOF keeps it past the first
block) reduce to the keyed-BLAKE3 conjecture in §2.1 rather than being counted as assumptions of
their own. All of these are assumed only at the points the construction actually evaluates:
ChaCha20 at the two material blocks (counters 0 and 1) and the message keystream; keyed BLAKE3 on
the reachable tweaks (chunk counters `≤ 2^29`, XOF counters `≤ 1`, keyed-mode flags only); HChaCha20
on distinct nonces. `tools/reachable_tweaks.py` re-derives those sets from the source constants and
fails if a change widens one. `SECURITY-ANALYSIS.md` §2.1 keeps the node `L3.6` and
its separation as the record of *why* the single-level form was replaced; §2.2 there
is a ledger mapping an auditor's own lettered list of assumptions onto the document,
so "which of these do you actually assume, and which are proved or falsified?" has a
one-table answer. The formal
harnesses in `src/proofs.rs` prove properties of the implementation (that the fields
reach the hash, that every output byte is used, that the tag reaches the ciphertext),
not cryptographic hardness.

**The reduction, written out.** [SECURITY-ANALYSIS.md](SECURITY-ANALYSIS.md) is the
mathematical treatment: the construction as a tuple of functions, each assumption as an
explicit game, the SIV/DAE theorem with its five-hop reduction and concrete bound
(`q²/2^257 + q·2^-256 + q·2^-520` plus the PRF advantages — `2·Adv^{A1} + Adv^{A2} + (q_c+2)·Adv^{A3}`
(ChaCha20, HChaCha20, and the two-level keyed BLAKE3; `q_c` is the inner tag tree's
compression-call count, L3.4), with **no** `L3.6` term since `v0.3`
removed it; the `q·2^-256` term is
the offline key-guess route to a forgery, which dominates the `q·2^-520` fresh-tag guess), every
pair of uses of one
primitive enumerated with what separates it, and a falsification table — what would refute
each claim, which refutations have been attempted, and which are out of reach of any test.
Two properties it needs are pinned by tests added with it:
`nonce_reuse_does_not_reuse_the_keystream` (the mechanical content of misuse resistance,
which a keystream derived from `(key, nonce)` alone would fail while every other test in
the suite still passed) and `the_key_material_block_is_not_the_message_keystream`.

**What no tool here detects: variable-latency operations on secrets.** ctgrind
reports both a branch on poisoned data and an *address* derived from a poisoned byte —
the negative control in `tests/ctgrind.rs` measures each class separately; a division, a
remainder or a float operation has neither a branch nor a secret-dependent index, and its latency varies inside the ALU with
the operand. Measured, not assumed: with a division by a secret-derived byte planted
inside `decrypt`, ctgrind passes and the release timing screen reports t = 0.22 / 0.48
— the effect on this CPU is a few cycles against a floor of about seventeen. The
control is therefore a list rather than a tool: `tests/variable_latency.rs` inventories
every literal `/` and `%` in the non-test source of `src/lib.rs` **and** `src/witness.rs`
(only the literal operators, not divisions hidden behind a helper) and fails if one
appears that is not in the table with a reason. It makes them visible; it cannot tell
whether one is safe, and the table's three entries today are all compile-time constants —
one alignment, and two `const` assertions that bind the length limit to the block counter.

**What is not defended against.** Fault injection — a voltage, clock or laser
glitch that makes the *hardware* execute something other than what the code says —
is outside this crate's threat model, and outside every tool used to verify it:
Miri, Kani, ctgrind, ThreadSanitizer and libFuzzer all model *correct* execution,
and none of them can observe a glitch. (`SECURITY-ANALYSIS.md` §8 is the systematic
version of this section: every attack class and how each configuration stands
against it, with what it costs to mount one.) The decision a forgery turns on is a branch
on a secret-derived comparison, and no software measure removes that branch; what
*can* be removed is the failure mode where a fault skips the check entirely. The
decision therefore writes its outcome through a parameter the caller initialises to
a rejection, so a fault that never makes the call accepts nothing — that shape is
not decoration: `tools/fi_instruction.sh` measured six single-byte faults in
`decrypt` that skipped the call and accepted a forgery while the outcome was
returned by value. RustCrypto's `chacha20poly1305` still has that by-value shape
(a single branch on one comparison), and neither crate documents fault
countermeasures.

What the construction gives for free is asymmetric: a fault on the *encryption*
side degrades to rejection rather than to forgery, because the tag is computed over
the plaintext (see the SIV property above), so a corrupted keystream, a corrupted
key derivation or a corrupted tag can only produce a message the receiver refuses.
The data path is held to that empirically — the exhaustive sweeps flip **all eight bits**
of every position they reach: every ciphertext and tag byte of the 40 rows with
`msg_len <= 300` (5871 positions, 40 of the fixture's 49 rows), and every AAD byte of the
rows with `aad_len <= 130` (the 16 non-empty rows below that cap). What the caps leave
out is not left to random sampling either: `differential_long_rows_sampled_positions_are_authenticated`
runs two explicit per-field rules, all eight bits at the first two and last two bytes,
up to 16 evenly spaced positions, and bytes 60000/60001 wherever the field holds them —
the **message** field of every row with `msg_len > 300` (18 rows: the 9 above that cap
plus the 9 large-fixture rows: 298 positions, 2384 comparisons) and the **AAD** field of
every row the exhaustive AAD sweep cannot reach (12 rows — the 10 with `aad_len > 130`,
including the nine whose AAD no other sweep touches, plus the large fixture's two
non-empty AADs: 72 positions, 576 comparisons). Each sampled row is anchored against the
reference first and required to round-trip untampered; rows above 100 000 bytes lose their
*spread* — the four end anchors stay, and so does the 60000/60001 pair, which is what those
rows are in the fixture for — because each remaining comparison costs a full
1 000 000-byte decryption (measured, ~115 ms in a debug build). One gap is explicit
rather than implied: the long rows' **tag** bytes are not part of that sampled sweep;
tag-byte coverage on those messages comes from `tests/decision.rs` and the fuzz target,
which flip tag bytes on their own inputs. The sentence above is about the listed
ciphertext and AAD positions, not every byte of every row. The
property tests and the fuzzer *sample* the same space rather than exhausting it (one
`(pos, bit)` per case, their comments say "statistical, not exhaustive"), and every
fuzz run recorded in CI has found no acceptance — but those are *non-physical*
analogues: they show the acceptance predicate is exact where it was probed, not that
the decision survives a glitch.  (This
claimed a specific "115 million fuzz executions".  No artefact in the repository
records that many: the configured budget is 120 s locally and 300 s in CI.  The claim is
removed rather than re-derived, because a number
nobody can reproduce is worth less than no number.)

### The `hardened` decision — on by default

The crate hardens exactly one thing: **the accept/reject decision**, which is the
single-fault point where a forgery is accepted. It is the default configuration, not
an opt-in: the property it protects is the one a forgery turns on, it costs nothing
on large messages, and an opt-in that most callers never enable would mean most
callers are unprotected while this file claims hardening. `default-features = false`
gives the single-gate build back for a caller who has measured the cost. It makes
the decision two comparisons over the same values, the second independently *shaped*,
each with its own branch, so
one skipped instruction reaches the other gate instead of accepting. The second
comparison is load-bearing and is enforced rather than hoped for: the second gate re-reads
both operands with a volatile read, because the two gate expressions are otherwise
identical and an optimizer is entitled to merge them into one comparison — which
would leave one fault carrying both gates. Both combinations use `&` and never
`&&`, so both comparisons always run and the time taken does not reveal which gate
failed; `bool::from` is the conversion `subtle` documents for the end of a
verification, so no new content-dependent branch is introduced.
`tools/ctgrind.sh` checks that mechanically in both configurations, and
`tools/fi_check.sh` writes the faults down as source changes: the opt-out build must
*fail* the decision test when the single gate is skipped or its value corrupted, the
default (hardened) build must pass, and — the row that makes the other two mean
something — it must *fail* when the second gate is replaced by a copy of the first.

| A fault that skips the decision call altogether | **defended** — the caller writes *two* rejections before the call, so skipping it accepts nothing (`tools/fi_instruction.sh` measured six such faults before that shape was adopted, and none after) |
| A fault that corrupts one decision *value* | **defended** — the two gates write two independent slots and the caller rejects if either says so; one corrupted slot leaves the other. `tools/fi_check.sh`'s `one-check-neutralised` row is this attack, and it is rejected |
| Single fault on the decision (a skipped branch, or a corrupted gate *value*) | **defended** — `tools/fi_check.sh` runs this as a campaign row on the hardened build |
| A single corrupted byte or bit **inside the decision function** | **defended, and measured**: `tools/fi_instruction.sh` sweeps every byte of the compiled `accept_or_reject` — both fault models, three configurations — and attributes each accepting fault to the symbol it sits in. Accepting faults inside the decision: **0 in the `hardened` build and 0 in `ultra`, in both models**. The opt-out build has **4** in the bit-flip model, which is the control that the sweep reaches the decision at all: its single `test`/`je` pair is one flipped bit away from falling through into the accept store, and that is precisely the defect the second gate removes |
| A single corrupted byte or bit **anywhere in the swept code** (the two *decrypt* entry points — `decrypt` and `decrypt_in_place_detached` — and the decision) | **measured, and not zero — the mechanism is not the gate**: last full local sweep, `(total, inside the decision)` — opt-out `17, 0` (nop) and `163, 4` (bits); `hardened` `1, 0` and `5, 0`; `ultra` `0, 0` and `5, 0`. (Those numbers are from the local full re-run after both the mapping bug and the driver's aggregation bug were fixed, on the code as of that re-run: a plain `cat` of the shards' accepted-offset files undercounts when their last lines lack a trailing newline: the printed total is `true count − (files with entries − 1)` (4 printed as 3, 15 as 7). `tools/fi_instruction.sh`'s own header still quotes the *earlier* post-mapping-fix run of the same region — hardened `1` in 5526 (nop) and `13` in 44208 (bits), opt-out `9` in 4268 and `152` in 34144, no `ultra` row — which is a different revision, not a disagreement; the counts also move with the code, which is why they are dated "last full local sweep" rather than quoted as constants.) The accepting sites outside the decision are in the shared KDF/MAC/SIMD code, and several are the middle byte of a multi-byte instruction, where corruption desynchronises the decoder and the following bytes execute as different instructions — no source structure prevents that. **The raw totals are not comparable across configurations:** `ultra`'s entry points contain more code than `hardened`'s (the witness call, an extra gate operand, a ciphertext copy), so a longer region naturally collects more accepting bytes even when every one of them is outside the decision. What is comparable is the decision-scoped count, which is why that is what the tool gates on. For scale, the same technique over RustCrypto's `XChaCha20Poly1305` measures 13 of 1081 (nop) and 106 of 8648 (bits) — on a *different region*, its whole tag-verification function rather than a decision helper of 18–25 bytes, so the two are not like-for-like either |
| A fault inside the constant-time comparison itself (a shortened loop, a corrupted bound) | **closed in every configuration that builds the gates — `hardened` (the default) and above — but not in the opt-out build**: the second gate compares the two tags through *two differently written* constant-time comparisons — `subtle`'s per-byte loop and an 8-byte fold into a `u64` — so a fault that shortens one shape leaves the other saying "different", and a forgery needs two faults aimed at two shapes.  The `--no-default-features` build compiles neither the fold nor a second gate, so it keeps its single shape and the accepting sites its own row above reports; that is what "opt-out" means, and the layer table says so — quantified by an audit that NOP-ed the accumulator instruction *inside* that 65-byte comparison loop: **100% of forgeries accepted on the opt-out build** (random tags, mutated tags, ciphertext-bit flips and no-op probes alike) with legitimate inputs still accepted, while the `hardened` and `ultra` builds fail closed on the same patch.  **Hand-modelled, not by a committed tool**: no script in `tools/` shortens those loops — the campaign's faults are source-level changes of other kinds (`tools/mutation_check.sh` plants a `==` where `ct_eq` was, which is not a shortened loop) and `tools/fi_instruction.sh` sweeps the compiled bytes uniformly rather than aiming at a loop bound — so the counts in this row came from cutting the comparison down by hand in a throwaway copy.  Hand-measured against that fault: an accept after **2,573 attempts** when both comparisons were the same shape (which was the `hardened` build until the fold was made unconditional within the gate-building builds), and **no forgery in 2,000,000 attempts** with both shapes present.  The fold alone measured **3.8 ns** including the optimizer barrier (the two `subtle` passes in the same gate add ~134 ns).  Two faults still defeat both, which is the boundary this row states rather than hides — and an audit's full fault matrix put numbers on it: a shortened second comparison **plus** an inverted first gate accepts 0.37–0.43% of forgeries on `hardened` and 0 of 2,000,000 on `ultra`, while two site pairs (`c2+ini1`, `ci0+ci1`) that are **invisible one at a time** jointly accept every probe — including the honest ciphertext — in all three configurations |
| A fault that replaces the computed tag with a constant, or with the received tag | **not defended by `hardened`, closed by `ultra`/`dual-mac`**: with only `hardened` this is the strongest fault model in the table and it defeats the two gates *together* — either gate is `computed_tag ? tag`, so forcing `computed_tag` to equal `tag` satisfies both at once, and two gates over one value are one gate for this attack, not two witnesses. That half is pinned rather than hidden: `tools/fi_check.sh`'s `computed-tag-replaced` row applies exactly this fault to the hardened build and requires it to be accepted, so a change in either direction is noticed. `dual-mac`, part of `ultra`, closes it by computing the tag a second time through the shared `derive_tag` path (catching a post-derivation rewrite of the stored value, not a fault inside the derivation) — a second MAC pass, and the tag pass is a large part of a short message — and requiring the recomputation to agree with the stored value **and** with the received tag (`recomputed_tag.ct_eq(&computed_tag) & recomputed_tag.ct_eq(tag)`, in both decrypt entry points). A rewritten stored tag then disagrees with the recomputation, and `tools/fi_check.sh`'s `dual-mac-blocks-tag-substitution` row runs that same source fault on the `ultra` build and is rejected there. A byte-level probe of the same fault is **profile-dependent**, and worth recording as such: zeroing `derive_tag`'s stores makes a zero tag acceptable on an LTO-off `hardened` build, while under this crate's shipping profile (LTO on) that patch no longer produces a constant tag and all three configurations stay fail-closed — the mechanism claim above is pinned by the *source-level* `computed-tag-replaced` row, not by that probe. The residual is the rest of this row's boundary: two faults, one in each derivation, or one aimed at the arithmetic both derivations share (`derive_tag` and the keyed BLAKE3 under it), still defeat it — that is a synchronized two-glitch bench or precision injection, and the answer for a deployment that faces it is a hardware countermeasure — dual-rail logic, an HSM — rather than software |
| Two independent faults | not defended — this is where the attacker's cost moves to a synchronized two-glitch bench |
| A targeted fault inside the tag computation, making it produce the attacker's tag | not defended — precision injection, laboratory grade |
| Key recovery by differential fault analysis of ChaCha20 | not defended — laboratory grade, and harder against ARX than against AES |
| Extracting unverified plaintext by skipping the failure-path wipe | not defended — needs a read primitive as well as the fault |
| Availability (any single glitch causes a rejection or a crash) | not defended, by anything |

A bounded mutation run over the decision (`cargo mutants -f src/lib.rs -F
'decrypt|accept_or_reject' -E 'replace & with \|' --features ultra -- --test decision --test
security`, in CI -- the `-E` is not optional: without it the ten `&`→`|` mutants that the
paragraph below describes as equivalent are reported MISSED, and the run exits 2)
tests the other half of that: every mutant of the decision and of its caller-visible
limits must be caught, by the decision detector and by the security suite. The `&` → `|`
mutants in the two-comparison expression are excluded as **equivalent under fault-free
testing**, and that exclusion is itself informative: the two comparisons inside a gate
always agree, because they compare the same two arrays, so `x | x == x & x`. The
exclusion is deliberately *only* `|`: excluding `&` → `^` as well would be wrong, since
`x ^ x == 0` makes the gate reject everything, which the decision test kills — the
exclusion would discard killable mutants. The case where a gate's two comparisons *disagree* cannot be reached by
any fault-free test, which is why it is a row of the fault campaign instead.

The feature set is `ultra`, because that is what compiles the *most* of the decision:
`cargo mutants` does not evaluate `cfg`, so a mutant of a cfg'd-out line is built,
tested, passes, and reported as uncaught. Two rounds of that measurement shaped the code
rather than the run. First, with `hardened` alone, four `&` → `^` mutants on the
`dual-mac` line came back MISSED — hence `hardened,dual-mac`. Then, with the witness
added, **eight more** did: `ultra`'s agreement and gate operand sat on `#[cfg]`-selected
lines of their own, and no single run compiles both an arm and its alternatives. The fix
was to make the configuration a *value* instead of an arm: `witness_ok` is the witness
agreement under `ultra` and a constant `true` otherwise, bound in both cases and folded
into the one `gate_pair` line every configuration compiles. There is now exactly one
`second` expression per gate, and no operator left on a line that only one configuration
compiles.

The same question at the level of the *compiled* code: `tools/fi_instruction.sh` damages
one byte — or one bit — of the decision's machine code at a time and re-runs the decision
test, over three configurations, and reports each accepting fault with the symbol it sits
in. The decisive number is the decision-scoped one, `accept_or_reject` itself: **zero
accepting faults there in the `hardened` and `ultra` builds, in both models**, against
four in the opt-out build's bit-flip model — which is both the defect the second gate
removes and this sweep's proof that it reaches the decision at all. The totals over the
whole swept region are not zero and are not comparable between configurations (see the
table above); they live in the shared KDF/MAC/SIMD code and in decoder desynchronisation,
and the tool prints all six counts rather than asserting a number, because the map is of
machine code and a different host and toolchain produce a different one.

Three configurations, and the reason each is there: the opt-out build is the control
(its single gate is one bit from accepting), `hardened` is the default and the property
the second gate exists for, and `ultra` is the build with the most instrumented code —
its *decision-scoped* count is still zero, because the witness adds code to both entry
points without adding an accepting byte to the decision. (Its overall accepting-fault
totals need not be the largest; the opt-out build owns that distinction.) The sweep is
sharded across cores
(`--jobs`, default the core count capped at 16), which is what makes the full
three-configuration sweep a two-minute check instead of a quarter-hour one; the
scheduled run splits it across twenty CI jobs as well (`--shard I/N`), and each
faulted child runs under per-process limits (256 MiB of address space, a capped capture
file, `RLIMIT_CPU`, `nice`) so that a fault which allocates or spins without bound is
counted `crashed` rather than taking the runner's agent down with it. The tool checks
at startup that those limits are enforced and exits 3 (`could not run`) if they are
not, rather than run uncontained.

One more thing the campaign turned up: the failure-path wipe of the *allocating*
`decrypt` is invisible to a test that only inspects the returned error, because the
plaintext is wiped and then freed. It is observed behaviorally by
`tests/plaintext_wipe.rs::decrypt_failure_wipes_internal_plaintext`, whose global
allocator checks the block at `dealloc`. The campaign also mutates the *in-place*
wipe, which the caller's buffer exposes directly, and `tests/decision.rs` asserts that
the caller's buffer is zero after every rejected in-place decrypt.

Measured cost, on the host `performance.md` describes and re-measured on `v0.3` (the gates are
the same code in every revision): the added
work is the **gates' extra comparison passes** — three more 65-byte constant-time comparisons
(the first gate adds one by comparing both ways round, and the second gate's two repeat that)
plus an independently written eight-byte fold (so four 65-byte comparison passes in total on
the default build, against the opt-out build's one) — a fixed per-message cost that does not
scale — **+25% at 64 B, +24% at 256 B, +23% at 1 KiB, +11% at 4 KiB, and
within the noise floor from 16 KiB up** (default over `--no-default-features`; `performance.md`'s
`hardened`-cost bullet carries the campaign medians these are rounded from). Encryption pays nothing for it (flat to the noise
floor at every size), so the in-place *round trip* shows a smaller, noisier fraction of the same
cost. The default build is byte-for-byte identical on the wire (the KATs and
both differential fixtures replay unchanged), which is what keeps every other piece
of evidence in this file valid for it.

**None of that is a claim of fault-injection resistance**, and nothing here has been
validated on a real fault-injection bench. If your adversary can glitch silicon, a
software AEAD is the wrong component: use a secure element or an HSM, whose
protection is a hardware property, and whose per-operation latency is orders of
magnitude worse than what the table above describes.

### `ultra`: every defence layer at once (except `masking`)

`ultra` enables every opt-in layer that wraps the existing entry points
(`hardened`, `dual-mac`, `locked`, `rng` and the independent `ultra` witness).
`masking` is also a Cargo feature **under `ultra`** (`masking` implies `ultra`),
but `ultra` deliberately does **not** imply `masking`: masking replaces the engine
call path (`masking::*` in place of the root's six functions), is ~100–300x slower,
changes the randomness and entropy requirements of a call (OS entropy becomes
mandatory and fails closed), and omits the unmasked witness. If `ultra` implied
`masking`, every existing `ultra` caller's `encrypt`/`decrypt` would either stay
unmasked (contradicting the feature) or silently become 100–300x slower and start
calling `getrandom` mid-operation. `ultra` exists because "turn on all the
security layers that wrap the entry points" should be one word rather than a
checklist someone gets half-right.

```toml
xchacha20-blake3-siv = { git = "https://github.com/sourcetf/XChaCha20-BLAKE3-SIV", rev = "sha-<short>", features = ["ultra"] }
```

(Source-only distribution: depend on the repository at a pinned `sha-<short>` tag;
the checkout carries the maintained `blake3/` and `subtle/` forks.)

`ultra` includes `rng`, which pulls in `getrandom` and therefore needs an OS entropy
source. It **does not build on bare-metal `no_std` targets** (e.g. `--features ultra
--target thumbv7em-none-eabihf` fails with `getrandom`'s "target is not supported"; bare
`wasm32/64-unknown-unknown` also fails without a configured `getrandom` backend —
see "WebAssembly (`wasm32` and `wasm64`)" — while `wasm32-wasip1` works out of the box);
a `no_std` caller that wants those defences without OS randomness should spell them
out as `features = ["hardened", "dual-mac"]` — `ultra` minus the witness, minus
`rng` (which cannot build there), and minus `locked` (functional only on Linux
x86_64/aarch64; its stubs fail closed elsewhere). The `witness` module hangs off
the `ultra` feature *name* rather than off the features it implies, and there is no
`witness` feature, so on a target where `ultra` cannot build there is no way to turn the
second implementation on ("What the witness is" prices that loss).

Every one of those features still runs the unconditional `scrub_stack`: reserve at
least `stack_requirement_bytes()` (32 KiB) for each AEAD call, including on
`thumbv7em-none-eabihf`. The bare-metal CI job is a compile check, not a stack-fit
guarantee; a caller on a small-stack RTOS must size the thread explicitly.

| Layer | What it defends | Cost (measured, this host) |
| --- | --- | --- |
| `hardened` (already default) | a single corrupted decision value or instruction | +25% at 64 B, +24% at 256 B, +23% at 1 KiB, +11% at 4 KiB, and within the noise floor from 16 KiB up (`performance.md`'s `hardened`-cost bullet carries the campaign medians). These figures predate making the scrub below default; the current default also pays that row's fixed cost |
| `hardened` (moved here from `dual-mac`) | a fault inside the shared constant-time comparison (a shortened loop, a corrupted bound): the second gate `AND`s a differently *written* comparison (an 8-byte fold into a `u64`, rather than `subtle`'s per-byte loop), so one fault reaches only one of the two shapes and a forgery needs two faults | **about 139 ns** per decryption for the second gate (the fold ~3.8 ns including its barrier, the two `subtle` passes ~134 ns). It was `dual-mac`-only until the two numbers were put side by side: this cost against a hand-modelled change from "forgery accepted after 2,573 attempts" to "no forgery in 2,000,000" |
| `dual-mac` | the tag being pinned to a constant or to the received tag — the one model the two gates fail *together* on | +30% at 64 B, +40% at 1 KiB, +24% at 1 MiB on decryption (a +21–40% range); +6–25% on a round trip (the two ranges `Cargo.toml` and the changelog state). An independent build measured the same layer higher on its own harness (1.69–1.81x at 1 KiB, and +43–44% on the *encrypt* side at 64 B where the fixed per-call costs dominate); `performance.md` says how far these ratios move between builds. `scrub_stack` is no longer part of this row: it is now in every build |
| **all builds** (including the default) | key residue surviving in stack frames a wipe does not reach — the inner key `k_in`, left by the dependency's by-value temporaries rather than a frame this crate can name, plus the `blake3` dependency's XOF output (a run of `enc_key ‖ enc_nonce`) and, under `pure`, the outer key `k_out` (4,096-byte scan; the list, with the measured lengths, is in "What this crate cannot fix for you"): `scrub_stack()` overwrites the 16 KiB below the entry point after the last derivation | ~16 KiB of volatile stores, ~0.5–1 µs per operation, **and a 16,408-byte frame — 32 KiB of thread stack in all**, the published budget. Measured on a thread with a 32 KiB stack: a build without the scrub still runs after 16 KiB of the stack is already consumed; with it, the call does not survive 8 KiB. A caller that spawns threads with small stacks must size them for it — the scrub is a 16 KiB frame, so it can fault the thread it is protecting. The budget is public as `stack_requirement_bytes()`: **32 KiB**, that frame plus the ordinary frames around it (~10 KiB in the same measurement, which overflowed a 24,576-byte thread and fitted 26,624) with margin. `the_reported_stack_requirement_is_sufficient` pins the exact value and measures that a thread given it plus the test's margin (64 KiB in release, 1 MiB in debug) survives a round trip |
| `witness` (in `ultra` only) | a fault aimed at the **derivation arithmetic both tag computations share** — `derive_tag`, the keyed BLAKE3 under it, and the SIMD kernels: the one model `dual-mac` alone cannot close, and where every accepting fault the sweep finds in the `hardened` build sits | the **`ultra` mode it is part of**, re-measured after the vendored-BLAKE3 tail fix, costs **2.2x at 64 B, 4.2x at 1 KiB, 14.0x at 64 KiB and 18.4x at 1 MiB** against the default configuration on in-place encryption, and **2.2x/4.0x/13.6x/19.1x** on decryption — every entry point cross-checks now, so there is no witness-free column left. Those are the whole bundle, not this row alone; [`performance.md`](performance.md)'s 2026-12-11 section is the source for those figures (median 2.9% noise floor; the later 2026-12-31 section has the post-optimisation re-measurement), and its older ultra-minus-witness measurement put the **witness layer itself** at 1.45x at 64 B, 2.14x at 1 KiB, 6.3x at 64 KiB and 9.2x at 1 MiB on decryption. Those 2026-12-11 ratios predate the 2026-12-31 witness scalar-kernel optimisation (which keeps the witness pure scalar and its fault model unchanged and improved `ultra` end-to-end by 1.05–1.27x on the measurement VM; see [`performance.md`](performance.md)'s 2026-12-31 section for the before/after table). The witness is a complete scalar second implementation, so this is a design cost rather than a main-path regression. It is a *scalar* implementation, so its cost is per byte, and it is present on **every** entry point, encrypt and decrypt, allocating and in-place — see "What the witness is". It does not make the *totals* in the fault table zero — it removes accepting faults from the decision and from the shared derivation, and the `ultra` build has a handful elsewhere (§§) |
| `locked` | key pages readable out of **swap** or a **core dump** | ~7 µs once per key (`mlock`+`munlock`), not per message. The key is heap-allocated so its address is stable: `mlock` is address-based, and a key returned by value moves after being locked, which left this layer protecting a dead stack slot |
| `locked` | a **hardware fault or bit flip in the key page** turning into a silent wrong key | `≈+1 µs` per use, measured (0.84–1.38 µs across runs): an 8-byte BLAKE3 tag of the key is stored beside it and checked (constant time) on every `as_bytes()`, so a corrupted page panics at the first use instead of decrypting with a key that is not the caller's. The tag itself is 0.18–0.22 µs; the 16 KiB `scrub_stack` in `check_integrity` dominates at 0.65–1.1 µs, and a locked-key 64-byte encrypt carries two scrubs (+16–41% on this host, negligible at 1 MiB). It also reserves the 16 KiB scrub frame on the caller's stack. It does not detect a fault that rewrites the tag too, nor one outside the key-and-tag region (the rest of the page is never read) |
| `locked` | a **debugger** attaching to the process, or another process reading its memory | two `prctl` calls in one opt-in function — `PR_GET_DUMPABLE` to read the previous state it returns, then `PR_SET_DUMPABLE` to clear it — via `locked::deny_debugging()`, after which the kernel refuses `PTRACE_MODE_ATTACH` (and `/proc/<pid>/mem`) even to the same user without `CAP_SYS_PTRACE`. Not automatic, not even under `ultra`, because it is *process* policy — it also disables core dumps and breaks crash reporters, which is the application's call rather than a library's |
| `rng` | nothing about the cipher; it is how a caller gets a key at all | — |

The three `locked` rows are Linux x86_64/aarch64 only (`locked::SUPPORTED`): on every
other target `LockedKey::new` and `deny_debugging` return `ENOSYS`, and `locked_bytes` /
`is_dumpable` return `None`. `ultra`'s `locked` layer is inert there; its other layers
still apply.

(§§) Last full sweep, bit-flip model, as `(total, inside the decision)`: the `hardened`
build is `5, 0` and `ultra` is `5, 0`. The 5 in each sit in the entry points' own code —
`ultra`'s hold more of it (the witness call, the extra gate operand, the ciphertext copy),
yet the count is the same — and they are one class: decoder desynchronisation, where
corrupting one byte makes the following bytes execute as different instructions. Nothing at
the source level prevents that; the decision itself stays at 0 accepting faults in both
gate-building configurations.

(§) Measured with `examples/bench_aead.rs`, release, on this host, comparing
`hardened,dual-mac,locked,rng` — which is `ultra` minus the witness — against `ultra`:
decryption 30.1 → 20.8 MiB/s at 64 B, 259 → 121 at 1 KiB, 1462 → 232 at 64 KiB, 1767 → 192
at 1 MiB, and encryption 46.8 → 32.0, 444 → 247, 2089 → 588, 2406 → 610 on the same
sizes. The deterministic half of that measurement (cachegrind instruction counts on
`examples/xsiv_stdin.rs`, per message) agrees: the decrypt path's added work is 17 k
instructions at 64 B and 64 M at 1 MiB, i.e. it grows with the message while every other
layer here is fixed-cost. `ultra` is the mode for callers who have decided that a second
implementation on the path is worth more than throughput; a caller who wants the other
layers without it can spell them out (`features = ["hardened", "dual-mac", "locked",
"rng"]`) or take `--no-default-features --features dual-mac` for the fault-model layers
alone (the second gate plus the second MAC, without the `locked`/`rng` layers or the
witness).

`pure` is deliberately **not** in `ultra`: it forces BLAKE3's portable backends, measured
about 19–21% slower than the native backends at 4 KiB and 1 MiB (native is 24–26% faster
in the other direction), and buys no security — the C/assembly kernels are constant-time
by construction and covered by the same differential tests. `ultra` is about defences, not
about giving up speed for nothing.

**What the witness is, and what "independent" means here.** `src/witness.rs` is a second
implementation of the whole construction — ChaCha20, HChaCha20 and keyed BLAKE3 with the
reference CV-stack tree logic, written from the specification rather than by adapting the
crate's code — and `ultra` compares its answer to the crate's bit for bit on **every entry
point**: each decrypt path on both the tag and the recovered plaintext
(`witness_tag == computed_tag` **and** `witness_plaintext == plaintext`), and each encrypt path
on both the tag and the ciphertext it is about to emit. That holds for the allocating and the
in-place entry points alike, in the default API and in each opt-in revision. It shares no code with
the crate's crypto: not the `blake3` dependency, not the SIMD kernels, not `derive_tag`, not the
buffering. That is exactly what makes the model above reachable — a single fault in the
shared derivation changes one answer and not the other, and the gate that `AND`s the
agreement in rejects. It is not two physically independent machines: same CPU, same
compiler, same source file tree, so a *systematic* fault (a compiler bug, a wrong constant
in both implementations, a fault that hits both code paths in one glitch) is still outside
what this can see. What it does not share, and what makes it worth its price on a large
message, is the *machine code that computes the tag*. The 11.0x/12.4x ratios against `ultra`
minus the witness quoted here earlier came from an older pre-optimisation measurement (on a
quiet benchmark host with a 2.9% noise floor, unlike the 2026-12-31 VM); the current
before/after numbers are in [`performance.md`](performance.md)'s 2026-12-31 section, where
the witness itself still remains pure scalar by design.

**The in-place encrypt carries the witness too, and that asymmetry is closed rather than
documented.** It used to be the one path without an encrypt-side cross-check — measured, when
the three-configuration benchmark showed `ultra`'s in-place encryption costing the same as the
default at 1 MiB while its decryption cost 10.1x (12.4x in the historical post-residue-wipe measurement, on the older benchmark host; current ratios are in `performance.md`).
Two arguments were made for leaving it open: an encrypt-side witness sees a fault that produces
a ciphertext the *peer* will reject, which is availability rather than authenticity, and the
check is a full re-computation with the scalar witness (multi-millisecond per MiB on an ordinary CPU), the wrong trade on the
API a caller picks for speed. Both are true and neither is a reason to leave a path unguarded
under a mode whose whole premise is "at any cost": `ultra` now takes a plaintext copy before
the buffer is overwritten, recomputes the whole encryption with the witness, and requires the
tag *and* the ciphertext to agree — a local rejection instead of a ciphertext the peer refuses.
**On that rejection the caller's buffer is zeroized**, so a caller must not assume its plaintext
survives a failed call. `tests/ultra.rs` pins the call sites in both directions
(`the_witness_is_called_from_exactly_these_entry_points`), so the documentation cannot drift
from the code again.

Two things follow, and both are asserted rather than promised: the agreement is a `Choice`
folded into the second gate (so a disagreement is a rejection on the same branch as
everything else, and no new secret-dependent branch exists — `tools/ctgrind.sh --features
ultra`), and the witness is inventoried like the rest of the crate (`tests/variable_latency.rs`
counts its control flow in its own table; `tools/cache_profile.sh` under `XSIV_FEATURES=ultra`
compares its cache and branch profile for two different keys, in both the encrypt-only and
round-trip phases).

The encrypt-side cross-checks go through `accept_or_reject` too, and that was a finding
rather than an implementation choice: written as a comparison followed by an `if` at its own
call site, it is a branch on the tag — both operands secret-derived — and `tools/ctgrind.sh
--features ultra`, added with this layer, reported exactly that inside `encrypt`. Both gates
are two slots pre-set to rejection and checked in series, like every other decision in the
crate: a single corrupted branch lands on a rejection. The branch is on the secret path where
no suppression entry may reach, so it is the one decision function's business like everything
else.

**What `ultra` still cannot defend against**, because a mode that claims total immunity and
writes down no limits is worse than one that states its boundaries:

- **A fault inside the tag computation itself** that makes it produce the attacker's tag.
  `dual-mac` recomputes the tag a second time and requires the two to agree with each other
  *and* with the received tag, so a corrupted stored value is caught; `ultra` additionally
  requires a second *implementation* to produce the same answer, so a corruption in the
  arithmetic both derivations share is caught too. What is left is a fault that corrupts
  both answers — two independent faults, or one aimed at the code both implementations use,
  which is now only the gate and the caller -- `src/witness.rs` uses neither `subtle` nor
  `read_volatile` (it wipes with `write_volatile` and returns a plain tag), so the
  comparison both sides reach is the caller's `ct_eq` -- rather than the cipher. That is a laboratory bench with
  synchronization, and the answer is a secure element, not software.
- **A debugger, `ptrace`, or `/proc/<pid>/mem`** from a process with the same uid, and a
  hypervisor reading guest memory. `locked` asks the kernel to keep pages out of swap and
  core dumps; it cannot stop a process that is allowed to read this one's memory.
- **Cold-boot remanence.** DRAM keeps its contents briefly without power, and nothing in
  userspace changes that.
- **Deterministic encryption and length disclosure.** Both are the construction, not a
  defect: the same `(key, nonce, aad, message)` gives the same ciphertext forever, and the
  ciphertext is exactly as long as the message.
- **Availability.** Every glitch, every refusal and every refusal-to-allocate is a
  rejection or an error; no mode makes the system keep working.

Where each layer is *verified* rather than asserted: `tests/ultra.rs` (the wiring of each
layer, and that the kernel's own `VmLck` accounting shows a `LockedKey` is really locked),
`tools/ctgrind.sh --features ultra` (no secret-dependent branch in the code the run
executes, with the witness's own code
in the run), `XSIV_FEATURES=ultra tools/cache_profile.sh` (the witness's cache and branch
profile does not depend on the key, with its planted-leak control re-run in the same
configuration), `tools/fi_check.sh` and `tools/fi_instruction.sh` (single-fault behaviour,
both models — the campaign's three configurations are opt-out, `hardened` and `ultra`),
`tests/decision.rs` (forgeries), `tests/decision_scope.rs` (the shape of the decision and
where the witness is folded into it), `tests/security.rs` (lengths, allocation, nonce
reuse).

### `masking` (under `ultra`): first-order Boolean masking of the v0.6 engine

`masking` (`features = ["masking"]` — it implies **`ultra`** and **`v06`**) is the
optional code-level realisation of audit item **2.3a** (power/EM/DPA masking).
It enables a separate engine at **`crate::masking`** (`masking::encrypt`,
`masking::decrypt`, `masking::encrypt_in_place_detached`,
`masking::decrypt_in_place_detached`, `masking::decrypt_bounded`,
`masking::decrypt_bounded_with_aad`) and, in the release bundle built with
`ultra,masking`, makes the bundled `xsiv_stdin` binary call those functions.

```toml
[dependencies]
xchacha20-blake3-siv = { git = "https://github.com/sourcetf/XChaCha20-BLAKE3-SIV", rev = "sha-<short>", features = ["masking"] }
```

```rust,ignore
use xchacha20_blake3_siv::masking;
let (ct, tag) = masking::encrypt(&key, &nonce, aad, plaintext)?;
let pt = masking::decrypt(&key, &nonce, aad, &ct, &tag)?;
```

**What is masked.** The construction is **v0.6's exact wire format** (ciphertext
and tag are byte-identical to `v06::encrypt`, pinned by `tests/masking.rs`), but
every derived secret stays in two-share Boolean form `s = [a, b]` with
`value = a ^ b` from the moment it is derived until it is compared or destroyed:

* master-key words entering BLAKE3, `k_in`, `k_out`, `enc_seed`, every BLAKE3
  chaining value, state word and block word (`inner` never becomes unmasked
  bytes), `enc_key` and `enc_nonce` and the ChaCha20 round state / keystream are
  all masked words;
* non-linear AND is chained **ISW** (`mand`, one fresh random 32-bit mask per
  word, `black_box` barriers on `r` and both output shares against LLVM
  XOR-reassociation cancelling `r`), and 32-bit addition is a **Kogge–Stone
  parallel prefix** over masked `p`/`g` (`madd`, eleven `mand` calls). Rotations,
  XOR and shifts are share-wise. No branch or memory index depends on a share;
* **randomness and fail-closed behaviour**: every operation seeds a `xoshiro128**`
  pool generator from 32 bytes of OS CSPRNG output (`getrandom`). Per-mask syscalls
  are impossible (~thousands of random words per block). If OS entropy fails, the
  call returns the new `Error::RandomnessFailed` **before any key material is
  derived** and never falls back to unmasked arithmetic. PRG state/pool and all
  `[u32; 2]` share buffers are wiped with volatile stores plus `scrub_stack`;
* **fault checks without an unmasked twin**: `ultra`'s independent witness is
  *unmasked*, so running it on a masked call would leak the same key through the
  unmasked evaluation and undo the masking. Instead, `masking::encrypt` and
  `masking::decrypt` compute the tag **twice under independent masks** and feed
  `hardened`'s two-gate `accept_or_reject` decision. This catches transient
  data-path faults, not a persistent algorithmic bug (tests cover that).

**Exact boundaries — read these before turning `masking` on:**

1. **It is not automatic at the crate root.** `encrypt`/`decrypt` and `v06::*`
   stay unmasked even when `masking` is compiled in. Callers opt in explicitly by
   calling `masking::*`, or use the release bundle `xsiv-<sha>-ultra-masking.tar.gz`
   whose `xsiv_stdin` runs the masked path (with `--roundtrip` it runs masked
   decrypt and in-place masked decrypt too). Library callers cannot get masking
   from the `ultra-masking` bundle's `xsiv_stdin` alone — they call `masking::*` in
   their own build with `--features masking`. Keeping root entry points unmasked
   is deliberate: it keeps `--all-features` users from silently paying ~100–300x.
2. **API boundary.** Input `key` bytes arrive unmasked from the caller and are
   shared once into masked words. Public outputs (`tag`, `ciphertext`) and the
   accepted `Plaintext` are unmasked at the boundary; on decryption the candidate
   plaintext exists unmasked in its buffer during keystream XOR (wiped on reject),
   and tag comparison reduces two separate accumulators to one 1-bit outcome.
3. **Unmasked mask PRG.** The `xoshiro128**` generator expanding the per-call OS
   seed runs unmasked. A single leak of its internal state would expose that
   operation's masks, so it must not be treated as a hardware-isolated TRNG.
4. **First-order only — not TVLA-validated, not higher-order.** It addresses
   *first-order* (single-probe) Boolean probing in the software model, plus
   what compiler `black_box` barriers preserve. It does **not** address second- or
   higher-order probing, horizontal averaging across repeated blocks, glitches
   on real silicon, or Hertzbleed-style frequency/thermal channels. **No TVLA or
   ISO/IEC 17825 evaluation has been run on hardware** for this engine; software
   Boolean masking is not a certified circuit and a compiler may spill shares to
   the stack. Treat real-device leakage as unproven until measured on your target
   (the protocol and pass criteria are in `SECURITY-ANALYSIS.md` §9's masking row).
5. **Cost.** Measured on this repository's x86_64 workstation, the masked engine's
   end-to-end round-trip suite runs about **100–300x** the cost of ordinary `ultra`
   on bulk data (exact ratio depends on message size, because per-call setup is
   small compared with per-block masking). It is for low-rate, high-value keys in
   side-channel-exposed environments — not for bulk throughput.

### What this crate cannot fix for you

Properties of the construction or of the machine. They are listed because each one
is a real exposure a user might take for a defect, and because the answer for every
one of them is "somewhere else": the construction, the caller's protocol, or the
deployment.

- **Deterministic encryption.** `encrypt` is a pure function of
  `(key, nonce, aad, plaintext)`: the same four inputs give the same ciphertext and
  tag, forever, with no per-message randomness anywhere. That is what the mode *is*
  (see "No hidden entropy"), and it is why nonce reuse is survivable rather than
  catastrophic — but it also means anyone who can guess a message can confirm it by
  comparing ciphertexts, and equality of two ciphertexts under one `(key, nonce)`
  says their plaintexts are equal. That is a *chosen-plaintext* distinguisher, not
  just a curiosity, whenever the protocol encrypts plaintext the attacker can
  influence under a nonce that repeats: the attacker learns, bit for bit, which
  guesses are right. A protocol that needs ciphertext
  unpredictability has to supply it: a fresh nonce per message (see "Nonces, and
  where randomness comes from"), or its own padding to a fixed length. One caveat
  belongs with the word "survivable": equal tags mean *equal keystreams*, so if two
  distinct messages under one nonce ever collided in the tag — a `2^128` birthday
  search over the tag's 256-bit chain value, `SECURITY-ANALYSIS.md` §4.5 — their
  ciphertexts would satisfy `C₁ ⊕ C₂ = M₁ ⊕ M₂`, which is a two-time pad and not
  merely an equality leak. That event is out of reach (`q²/2^257` in queries, i.e.
  `2^-129` at `q = 2^64`), but "nonce reuse degrades to equality" is only true while
  the tags differ, and the difference is worth stating rather than glossing.
- **Length is revealed.** The ciphertext is exactly as long as the plaintext and the
  tag is fixed-size, so the message length is public to anyone who sees the
  ciphertext. Every length-preserving AEAD has this; hiding a length means padding
  or chunking at the application layer, before the bytes reach this crate.
- **Replay, and freshness.** Decryption is a deterministic function of
  `(key, nonce, aad, ciphertext, tag)`: the same bytes authenticate again, every
  time, forever. A legitimate retransmission and an attacker's replay are
  byte-identical, and no symmetric AEAD can distinguish them — so "this
  authenticated" means "someone holding the key produced it at some point", never
  "this is new". An application that equates the two has a replay hole, and the
  fix is protocol state this crate does not have: a sequence number inside the
  AAD, a challenge the sender must echo, or a timestamp window. (`SECURITY.md`
  lists this under what is explicitly out of scope, so it is not reported as a
  vulnerability.)
- **On a 32-bit target the length guard cannot fire.** `check_lengths` compares
  against `MAX_MSG_SIZE`, which is 2^38 — larger than `u32::MAX`, so on a 32-bit
  target every length a caller can express is accepted and the *caller* is the
  limit. The check is unreachable there rather than untested
  (`test_length_guard_cannot_fire_on_32_bit` records it), the internal arithmetic is
  written to be safe anyway (`checked_add` on every length sum, no wrapping), and
  the practical ceiling is the address space; but a 32-bit deployment that wants a
  bound must impose it itself, e.g. through `decrypt_bounded` and its own check.
- **A stack scan finds the `blake3` dependency's own frame residue, and this crate
  overwrites that region in every build.** `tools/stack_residue.sh` now computes
  `k_in`, `k_out`, `enc_seed`, `enc_key` and `enc_nonce` independently from the public
  construction, in addition to the master key and `locked`'s integrity tag, and scans
  the call-chain stack for all of them. Before the every-build scrub, the derived
  values were measurable; the default (`hardened`) build left the whole 32-byte `k_in`
  from `blake3`'s by-value temporaries, and the tool's control case still demonstrates
  the dependency's 8-byte XOF tag when the crate's scrub is not in the call path.
  Every public entry point now calls `scrub_stack` after its last derivation, and the
  measured entry-point cases report no key or derived-value run at or above the tool's
  thresholds. What remains outside that measurement is a value the compiler kept in a
  register or spilled outside the tool's 1 MiB window: the scrub is a frame-layout
  heuristic, not a proof. This is documented rather than hidden; it is not a known
  surviving derived value. `blake3`'s `zeroize` feature is already on and the crate
  already calls `reader.zeroize(); hasher.zeroize();` on the XOF path and
  `hash.zeroize(); hasher.zeroize();` on the `finalize()` path — the `finalize()` branch
  returns a `blake3::Hash`, which is `Copy` and therefore cannot wipe itself on drop, and
  on the v0.4/v0.5/v0.6 material path that value *is* `k_in`/`k_out`/`enc_seed`. The fork
  also wipes what it can of its own by-value temporaries inside `Output::root_hash`
  (`blake3/PATCHES.md`); `scrub_stack` covers what is left of the dependency's unnamed
  temporaries.
- **Zeroization is a volatile-store wipe.** It clears the bytes this crate owns, when
  it drops them. It does not reach a page that had already been swapped out, a core
  dump or a hibernation image the OS writes, a debugger attached to the process, or
  DRAM remanence after a cold boot. Those are deployment controls — `mlock` and
  `MADV_DONTDUMP` for the process's own buffers, `locked::deny_debugging()` for
  non-root `ptrace`, `RLIMIT_CORE`, suspend and swap
  policy, disk encryption for the image, memory encryption or tamper-resistant
  hardware for the physical end. A library that allocates through `alloc` and runs
  on an OS it does not own is not where they belong, and this one does not pretend
  otherwise.
- **`fork` copies the key and drops the lock.** `mlock` is per-process: a forked child
  inherits the parent's pages (it can read the key bytes, and the integrity tag) but its
  own `VmLck` is zero, so its copy is *not* locked and can reach swap — after a
  copy-on-write split, or once the parent drops its key. What the child does inherit is
  `MADV_DONTDUMP` and the dumpable flag, so `locked::deny_debugging()` still applies, but
  a dump exclusion is not a lock. A service that forks should load keys after the fork
  (or in each child) or re-`mlock` there; `execve` also resets the dumpable flag, so an
  exec'd child is dumpable again until it calls `deny_debugging()` itself. (Measured, not
  assumed: parent locked, child reads the plaintext, child `VmLck` = 0, the child's pages
  swap after one COW write.) `fork` is on this list because it is the one a server actually hits.
- **Bounding the input is the caller's job.** `decrypt` allocates a plaintext buffer as
  large as its ciphertext argument, so the peak is at least twice the message — the
  ciphertext the caller already holds, plus the plaintext. All revisions share the inner
  tag hash (`tag_inner_hash`) and its contiguous fast path: when
  `48 + len(A) + len(M)` falls in 2 KiB..=64 KiB it also allocates one bounded
  concatenation buffer, so that window peaks at `3·len(M) + len(A) + 48` bytes; under
  `ultra` the witness adds a second recovered-plaintext buffer, so
  `4·len(M) + len(A) + 48`. Outside that window the parts stream with no concatenation
  buffer and the peak is `2·len(M)` without the witness and `3·len(M)` with it, plus the
  small fixed buffers. The format's own ceiling is `MAX_MSG_SIZE` (256 GiB, public, so a
  caller can check before it trusts a length off the wire; `decrypt_bounded` enforces a
  ciphertext policy limit before the allocation but does not bound the AAD, and
  `decrypt_bounded_with_aad` bounds both). Both allocating entry points are fallible, so
  an allocator refusal arrives as `Error::AllocationFailed` rather than as an `abort` the
  application cannot catch — but a request the kernel *accepts* can still be OOM-killed
  while the buffer is written to, and no in-process library can prevent that. A service
  that reads unbounded input has to cap it. The entry points' caller-sized buffers (the
  ciphertext, the plaintext, and `ultra`'s witness copies) are allocated before any key
  material exists and fallibly;
  `tests/security.rs::every_allocation_happens_before_any_derivation` pins that. The
  concatenation buffer inside `tag_inner_hash` is allocated after `derive_material`, but
  its `try_reserve_exact` refusal falls back to the three-part hash rather than returning,
  so an allocation refusal there cannot return through live keys in any revision.
- **A failed in-place decryption destroys the caller's buffer.** By design: the
  unverified plaintext must not be readable out of it, so it is wiped to zeros
  before the error is returned. Retry logic needs the ciphertext again; `decrypt`
  is the entry point for a caller that would rather keep its buffer.
- **Length errors and authentication failures are distinguishable.**
  `MessageTooLong`/`AadTooLong` versus `AuthenticationFailed`. Lengths are public
  information, so the distinction reveals nothing that was not already known, and a
  protocol needs it to report a usable failure instead of "something went wrong"; a
  caller that must not distinguish them can collapse the variants itself.
- **`MAX_MSG_SIZE` is exactly the block counter's capacity, and that is enforced.**
  2^38 bytes is 2^32 ChaCha20 blocks — the number of values a `u32` counter has, with
  no margin — so a maximum-length message ends on counter `u32::MAX` and one block more
  would wrap to 0 and reuse keystream *inside one message*. A `const` assertion binds
  the constant to the counter arithmetic, so raising it is a **build** failure rather
  than a silent wrap, and `tests/counter_range.rs` checks the arithmetic at run time
  and that every *message*-keystream call site either starts at zero or forwards its
  own counter (the derivation's two single-block calls at counters 0 and 1 are the one
  scoped exception, and they share no key with the message keystream).
- **The wire format is frozen, and it is not a standard** ("Wire format: frozen by
  revision, and the crate is 0.x" above): the bytes will not move without a revision
  bump, while the *crate* is `0.x`, so the Rust API is the unstable part — and none of
  it is interoperable with any standard, so a consumer on the other end must be this
  crate, or a reimplementation of the same three domain strings and the same tag
  construction.  (This bullet said "not frozen"; that was true before the format was
  frozen, and the sentence was left behind when the section above was
  rewritten.)

## Nonces, and where randomness comes from

The construction needs **no** internal randomness. The nonce is the caller's
responsibility, and it is the easiest thing to get wrong, so:

> A nonce MAY be public and predictable. It **MUST be unique for every
> encryption under the same key.**

Misuse resistance is a fail-safe for an occasional slip, not a licence to
reuse: security degrades with every repetition, and reusing a nonce with the
same key, AAD and plaintext reveals that the same triple was encrypted. That
last sentence is the *equality* leak, and it is not the whole of what a
repeated nonce can cost: if two *distinct* `(A, M)` pairs under one nonce ever
land on the same tag — a `2^128` birthday search over the tag's 256-bit chain
value, `SECURITY-ANALYSIS.md` §4.5 — then both are encrypted with the *same*
derived keystream, and every observer of both ciphertexts gets `C₁ ⊕ C₂ =
M₁ ⊕ M₂`, a two-time pad. The event is out of reach (`q²/2^257`, i.e. `2^-129`
at `q = 2^64` queries), and it is the honest version of "degrades to equality",
which is only true while the tags differ.

**How much of the nonce you vary is how much nonce entropy you have.** The
24 bytes are not interchangeable halves: `N[0..16]` goes through HChaCha20 into
the subkey, and `N[16..24]` is the **derivation block's** nonce — it selects, with the
subkey, the two ChaCha20 blocks that produce `k_in`, `k_out` and `enc_seed`. It is not
the message cipher's nonce: that is `enc_nonce`, derived from the completed tag (see the
construction block above). *All* 192 bits
are live inputs (differential tests cover the tail bytes). But if an
application varies only part of the nonce — the common shape is a 64-bit
counter in the last 8 bytes with the rest fixed — then its effective nonce
space is that part. A 64-bit *counter* is injective: it yields `2^64` distinct
whole nonces and does not repeat before exhaustion. A *random* 64-bit part is
the birthday case: a whole-nonce repetition becomes likely after about `2^32`
messages, not `2^96`. For a SIV construction either repetition is
the survivable case and not a break — that is the point of the mode — but the
cost of the repetition is the one described just above: the equality leak, and
only if two distinct `(A, M)` pairs under that nonce also collide in the tag
(the `2^128` event), the two-time pad. An application that
believes it has 192 bits of separation when it has 64 should know; if the
full separation is wanted, vary all 24 bytes (or derive them from a counter and
a per-key label).

Two acceptable strategies:

- **A counter** — incremented after every encryption, never allowed to wrap.
  Deterministic, testable, and free of any collision bound. Prefer this when
  the application has somewhere to store the counter.
- **Random nonces** — the c2sp.org **ChaCha20-Poly1305-SIV** specification (vendored as
  `standard.txt`; this crate is a different construction from it, but shares its
  misuse-resistant, key-committing design) RECOMMENDS "randomly generate[d] nonces with a
  CSPRNG" and gives the budget as 2^48 messages under one key at a collision probability of
  2^-32, aligning with NIST guidance. (The bare birthday bound for a 192-bit nonce is far more
  generous; the specification's figure is the conservative one.)

Do **not** form a nonce by XORing a counter with a random value: the same specification
calls that out explicitly as unsuitable for commitment.

With the opt-in `rng` feature the crate will draw from the OS CSPRNG for you:

```toml
xchacha20-blake3-siv = { git = "https://github.com/sourcetf/XChaCha20-BLAKE3-SIV", rev = "sha-<short>", features = ["rng"] }
```

(Source-only distribution: use the repository `git` line above, pinned to a tag.)

```rust
use xchacha20_blake3_siv::{encrypt, random};

let key = random::generate_key()?;      // 256-bit
let nonce = random::generate_nonce()?;  // 192-bit
// `encrypt` has its own error type, so it is unwrapped rather than `?`-ed here:
// `random::Error` is `getrandom::Error`, and the two do not convert.
let (ct, tag) = encrypt(&key, &nonce, b"aad", b"message").unwrap();
# Ok::<(), random::Error>(())
```

The feature is off by default so `no_std` users and users who already have an
entropy source pay nothing — not even the dependency. `random::fill` returns a
`Result` rather than panicking, and there is deliberately **no userspace
fallback PRNG**: a silent fallback would turn "the OS had no entropy" into
"your messages are forgeable" without anyone noticing.

## Release bundles (what each `sha-<short>` release attaches)

Every green push to `main` publishes a `sha-<short12>` release with **four**
tarball bundles and `CONFIGURATIONS.md`. All four carry the **v0.6 wire format**
and produce byte-identical `kat.txt` (checked in CI before publishing):

| Bundle | Cargo features | What runs |
| --- | --- | --- |
| `xsiv-<short>-opt-out.tar.gz` | `--no-default-features --features v06` | v0.6, single gate |
| `xsiv-<short>-hardened.tar.gz` | default (`--release`) | v0.6, two gates |
| `xsiv-<short>-ultra.tar.gz` | `--features ultra` | v0.6, two gates + unmasked witness cross-check |
| `xsiv-<short>-ultra-masking.tar.gz` | `--features ultra,masking` | `crate::masking` first-order Boolean-masked v0.6 engine — the bundled `xsiv_stdin` calls `masking::{encrypt,decrypt,decrypt_in_place_detached}` |

For `ultra-masking`, the `.rlib` inside the tarball is compiled with
`ultra,masking`; library consumers still call `masking::*` explicitly in their own
crate (`features = ["masking"]`) because crate-root `encrypt`/`decrypt` never
silently switch to masked arithmetic.

## Verification

Two entry points, both runnable from a fresh checkout:

```sh
./check.sh                  # provision deps, build every target, then verify
./check.sh --all            # ...including qemu execution and Kani

./verify.sh                 # stages 1-4: the reference self-checks, fmt/clippy, the
                            # test suite, and the cross-target type-checks
./verify.sh --cross-exec    # ...plus executing the aarch64/i686/ppc64/riscv64 suites under qemu
./verify.sh --kani          # ...plus Kani bounded model checking (slow)
./verify.sh --tools         # ...plus the tool-level gates: the fourteen-row fault
                            # campaign, both instruction sweeps (quick mode), the
                            # cache-profile differential and its planted-leak control,
                            # the planted-bug checks, the cargo-mutants campaign with
                            # its committed-evidence gate, the Kani cfg check, the
                            # 4000-vector differential against the Python reference
                            # (CI defers that one to its scheduled `wide` job
                            # rather than running it on every push), and the advisory
                            # stack-residue scan.
./verify.sh --deep          # every switch above; `--all` is the same set
```

`--deep` and `--all` are synonyms: both mean the full set — ctgrind, cargo-deny, fuzzing,
TSAN and the tool-level gates that otherwise live only in CI — and a run under either
refuses to finish while any stage was skipped. Stage 1 also runs the Coq kernel checks in
`formal/` when `coqc` is on `PATH`, and the EasyCrypt game proofs in `formal/easycrypt/` when
`easycrypt` (or `$EASYCRYPT`) is available; because a skipped stage fails `--deep`, a full
local run needs both tools — Coq via `apt-get install coq`, and the pinned EasyCrypt toolchain
via `formal/easycrypt/ci_check.sh`. The Formal workflow always runs both, so CI never takes
the skips.

`check.sh` is the "just make it work" wrapper: it installs the optional
dependencies (cross targets, an aarch64 emulator), builds host and cross
targets, and then delegates the verification stages to `verify.sh` — the stage
logic lives in exactly one place so the two cannot drift apart. Use `verify.sh`
directly for the narrow "re-prove after a small edit" case
(`./verify.sh --kani-only`), which is much cheaper.

Neither script needs root. Package downloads use `apt-get download`, which
works unprivileged, and the emulator is extracted into `~/.local/bin`.

- **Published vectors** — RFC 8439 §2.3.2 (ChaCha20 block),
  draft-irtf-cfrg-xchacha-03 §2.2.1 (HChaCha20), and **BLAKE3's official
  `test_vectors.json` keyed vectors**. The last of these is the anchor for the
  new MAC: without an external check, the tag vectors would only be validated
  against this crate's own reference implementation, which proves nothing.
- **Differential testing** — `tools/ref_impl.py` is an independent
  implementation written from the RFC and BLAKE3 specifications, self-checked
  against the published vectors above before it emits anything. It generates
  `tests/vectors_differential.txt` (49 vectors, 65-byte tags), replayed by
  `tests/differential_reference.rs` across every internal length boundary. The
  Python and Rust keyed-BLAKE3 paths were verified byte-identical before relying
  on them.
- **Random differential testing** — `tools/broad_differential.py` drives
  thousands of vectors with arbitrary keys, nonces, AADs and messages, sized to
  straddle every dispatch boundary and with ~5% large enough to take the tag's
  contiguous hash path, and compares each one with that same independent
  reference. It runs the crate through `examples/xsiv_stdin.rs` rather than
  committing a generated fixture — which is the point, because the committed
  fixture reconstructs its inputs from their lengths, and so can never test an
  arbitrary key or an arbitrary byte. The same script with and without
  `--features pure` compares BLAKE3's two backends over identical vectors, and
  both match the reference.
- **Concurrency** — `tests/threads.rs` starts 32 threads that all make their
  first call from cold, so they race the cached AVX2 detection, and requires them
  to agree on every ciphertext and tag; the detached API runs in the same loop.
  `tools/tsan.sh` runs it under ThreadSanitizer, after proving the sanitizer can
  see a race at all: a deliberately racy `#[ignore]`d test must be reported before
  the clean run is allowed to mean anything. The suite also runs under
  AddressSanitizer -- over the test targets in the scheduled `wide` audit and over
  the fuzz target in `deep.yml`, not on every push.
- **Cross-architecture execution** — four configurations are *executed* under
  qemu, not merely type-checked. On x86 the aarch64 (NEON) backend is compiled
  out entirely, so `qemu-aarch64` is the only *per-push* execution of it (a manually
  dispatched Deep checks run also executes an `arm64` job natively on
  `ubuntu-24.04-arm`; the scheduled run does not, see `deep.yml`);
  `qemu-i386` is the only place the 32-bit code paths run, where `usize` is 32 bits
  and every length calculation takes a different route; `qemu-ppc64` is the only
  place the code is *compiled and executed* on a **big-endian** machine (Miri also
  interprets the s390x build), where the `from_le_bytes`/
  `to_le_bytes` conversions are no longer identity functions; and `qemu-riscv64`
  is a second 64-bit non-x86 target, running the scalar-only configuration.
  (`qemu-riscv64`'s link needs its own recipe — a self-contained musl link with
  one weak symbol forced; `.cargo/config.toml` has the account.) `--aarch64-exec` is
  still accepted as an alias of `--cross-exec`.
- **Every accelerated path under Miri** — the SSE2 and scalar paths in a default
  build, the AVX2 kernel with `-C target-feature=+avx2` (Miri refuses a
  `#[target_feature]` call whose feature is not enabled, which is why it is a
  separate run), the NEON kernel by cross-interpreting the aarch64 target, and
  big-endian execution by cross-interpreting s390x (both `verify.sh --miri` and
  the Deep Miri job run all four; the s390x pass executes the boundary corpus,
  which is the byte-order sensitive one).
- **Kani** — bounded model checking of the construction shape: that the domain,
  key and both lengths reach the hash in the layout the spec fixes for the
  three-part inner shape; that a key change moves *some* output byte (that
  harness is one-sided; the concrete `tag_matches_the_model_with_*` comparisons
  check all 65, including the v0.5 72-byte and v0.6 one-block 64-byte seed-bound
  outer inputs); that every byte position of its fixed 4-byte AAD and message
  probes reaches the tag (longer lengths are covered by the runtime sweeps
  `test_tag_covers_every_aad_and_message_byte` and
  `test_tag_depends_on_every_aad_byte`, not by Kani); and that
  `derive_enc` consumes all 65 tag bytes (so the ciphertext commits to all 520
  bits), including the byte-order case the perturbation harness cannot see. Two
  boundaries: the **nonce** is symbolic but not read back by the stub, so its
  *value* is not asserted by a symbolic harness; it is pinned instead by the
  concrete `tag_matches_the_model_with_*` comparisons, whose nonce is
  deliberately non-uniform, so they rebuild the head and compare all 65 tag bytes;
  a regression that dropped a nonce byte, or used one byte for all 24, fails there
  (and by
  `test_tag_matches_blake3_over_the_documented_input` on the same input); the
  construction is also compared against `src/witness.rs`, the independent
  `ultra` implementation, by a concrete harness, so a layout or key-choice change
  cannot be hidden by changing the XOR model with it; and the
  contiguous one-part hash shape (2 KiB–64 KiB) is reached by no harness (its
  stub assertions are documentation, and the shape equivalence is pinned by
  `test_both_tag_call_shapes_hash_the_same_bytes`). Plus the ChaCha20 counter sequencing,
  length-limit harnesses, and a proof of `zeroize_array` over the production array types
  (`[u8; 8]`, `[u8; 12]`, `[u8; 32]`, `[u8; 40]`, `[u8; 44]`, `[u8; 64]`,
  `[u8; 65]`, `[u8; 73]`, `[u32; 16]`). `-Z stubbing` is required, and the MAC is stubbed
  through a single seam so no call site can escape the model. The suite runs with
  CBMC's extra pointer checks, in parallel shards — those checks were
  unaffordable on a hosted runner until the tag harness's input shapes became
  separate call sites, which was a harness bug rather than a runner limit.
- **Constant-time, mechanically** — `tools/ctgrind.sh` marks secrets as undefined
  in valgrind's shadow memory and requires memcheck to report no branch depending
  on them, apart from the one documented SIV accept/reject decision. (Its runs build
  no `LockedKey`, so `locked`'s integrity fail-stop — the crate header's second
  secret-dependent branch — is outside what this check can see; `SECURITY.md` records
  that boundary.) That decision
  lives in `accept_or_reject`, a function of its own, because a valgrind entry
  permits every branch in the function it names — one naming `decrypt` would permit
  anything later added to `decrypt`. The script refuses to run unless the entry
  names nothing else, and plants a secret-dependent branch inside `decrypt` in a
  throwaway copy and requires that run to *fail* before it reports a clean one.
  Reports are classified by whether they touch this crate, so the check does not
  depend on libtest/std/glibc frames; the control verifies itself with valgrind's
  `GET_VBITS` and `COUNT_ERRORS`. Three configurations run it — default, the
  opt-out build, and `ultra`, whose hand-written second implementation is new code
  on the secret path and would be reported if it branched on a key. The same
  question at the level of the compiled code's cache and branch profile is asked by
  `tools/cache_profile.sh`, which now runs both an encrypt-only and a round-trip
  phase (the decrypt path, including the witness under `XSIV_FEATURES=ultra`) and
  re-runs its planted-leak control in whichever configuration it was pointed at.
- **Checks that are not vacuous** — `tools/mutation_check.sh` plants known bugs
  (a `ct_eq` → `==` regression, a changed domain constant) in a throwaway copy and
  requires the relevant check to fail. This exists because one of them was
  silently vacuous once: the ctgrind control was compiled to a branchless `setcc`
  that memcheck does not report, and the guard meant to catch that was satisfied
  by unrelated startup noise.
- **Fuzzing** — `fuzz/fuzz_targets/roundtrip.rs` under `cargo-fuzz` + libFuzzer +
  AddressSanitizer, asserting round-trip correctness, rejection of **a sampled**
  single-bit corruption (one (position, bit) per input, from the fuzzer's bytes;
  the exhaustive cover is the property test in `tests/security.rs` -- the sampling
  cannot claim "every single-bit corruption"), and the wipe-on-failure contract.
- **Dependency hygiene** — `cargo deny check` (advisories, licences, bans,
  sources) over the default non-dev graph, plus `cargo-audit` over the lock
  files (which is what reaches the dev/optional crates `cargo-deny`'s graph
  excludes; see `deny.toml`).
- **Measured performance** — throughput and latency against RustCrypto's
  `chacha20poly1305` in all three configurations, with the noise floor measured
  rather than assumed ([`performance.md`](performance.md)).

Kani proves properties of the *implementation*, not cryptographic hardness.
"An adversary cannot forge a tag" is a claim about computational infeasibility,
which a SAT solver has no model of; that half rests on the underlying primitives
and on using them as specified.

## WebAssembly (`wasm32` and `wasm64`)

`wasm32` and `wasm64` are supported `no_std` (with `alloc`) targets with SIMD128
acceleration on **both** halves of the tag computation (BLAKE3 and ChaCha20). Wire
bytes are identical to every native target — verified on `wasm32-wasip1` by
`test_all_accelerated_paths_agree_on_a_boundary_corpus`, the differential fixtures
and `tests/vectors_v06.txt`, and on `wasm64-unknown-unknown` by `tools/wasm_check.py`
replaying `tests/vectors_v06.txt`.

| Target | `no_std` (no OS entropy) | `rng` / `ultra` / `masking` | ChaCha20 backend (default features) | BLAKE3 backend (`simd_degree()`) |
| --- | --- | --- | --- | --- |
| `wasm32-wasip1` (WASI preview1) | Yes | **Yes** (WASI `random_get` via `getrandom`'s `wasi_p1` backend) | `wasm32_simd` (pure-Rust `core::arch::wasm32` `v128`, 2-block ILP kernel + `block1` tail; no C compiler needed) | `WASM32_SIMD` (`4`), pure-Rust `core::arch::wasm32` |
| `wasm32-unknown-unknown` (browser / bare wasm) | Yes | Only if the host configures a `getrandom` backend (e.g. enabling `getrandom = { version = "0.4", features = ["wasm_js"] }` in the top-level crate, or `--cfg getrandom_backend="custom"` with `__getrandom_v03_custom` supplied by the host — see below) | Same as above (`wasm32_simd`, enabled by default) | `WASM32_SIMD` (`4`) |
| `wasm64-unknown-unknown` | Yes | Same host-`getrandom` requirement as `wasm32-unknown-unknown` (no WASI N64 target is assumed) | `wasm64_simd` **when a C compiler accepting `-msimd128` (clang) is found** (`src/wasm64_chacha.c`, compiled by `build.rs`); otherwise automatic scalar fallback with a `cargo:warning` | `WASM64_SIMD` (`4`) with a `-msimd128` C compiler; otherwise `Portable` (`1`) with a build warning |

**Why `rng` / `ultra` / `masking` do not build on bare `wasm32-unknown-unknown` or
`wasm64-unknown-unknown` out of the box.** This crate's `getrandom` dependency is
declared with `default-features = false` and never enables `wasm_js` on its own:
enabling `wasm_js` would pull `wasm-bindgen`/`js-sys` into consumers' lockfiles and
tie a bare Rust `no_std` build to a JavaScript host. Without a backend,
`getrandom` 0.4 emits `compile_error!("The wasm32/64-unknown-unknown are not
supported by default...")`. The crate never substitutes weak or deterministic
"randomness" to make a feature compile. On `wasm32-wasip1` no extra configuration
is needed (`ultra`, `masking` and `--all-features` build and pass their tests in
Wasmtime). On `wasm32/64-unknown-unknown` in a browser/JS host you can enable
`getrandom`'s `wasm_js` backend from your own crate — Cargo unifies features
across the graph, so this crate's `getrandom` dependency then compiles with
`Crypto.getRandomValues` (`getrandom = { version = "0.4", features = ["wasm_js"] }`;
verified against `getrandom` 0.4.4's `src/backends.rs`). Alternatively, on any
target including bare `no_std` WASM, pass `--cfg getrandom_backend="custom"` in
`RUSTFLAGS` and implement `getrandom`'s `__getrandom_v03_custom` symbol
(`extern "Rust" fn __getrandom_v03_custom(*mut u8, usize) -> Result<(), getrandom::Error>`)
in your crate (or `getrandom_backend="extern_impl"`). Neither path is enabled by default
here because both are host-specific choices that belong to the binary author.

**`pure` disables all WebAssembly SIMD128, not just BLAKE3's.** The `pure` feature
turns off both BLAKE3's `wasm32_simd`/`wasm64_simd` backends and this crate's own
`wasm32_simd`/`wasm64_simd` ChaCha20 kernels (and `blake3/build.rs` in this fork lets
`pure` override `wasm32_simd` rather than panicking on conflicting features). A
`--features pure` module contains **no `v128` instructions**: it runs on runtimes
built without SIMD128, whereas the default module requires Wasmtime/engines with
the `simd` proposal enabled (`wasmtime run --wasm simd`, enabled by default in
current Wasmtime). Use `pure` for JS engines or embedded wasm runtimes with SIMD
disabled; `--all-features` includes `pure`, so `--all-features` on wasm is scalar
by design (CI tests both non-`pure` SIMD and `pure` explicitly).

**`wasm64` toolchain notes.**

* Stable Rust can compile this crate for `wasm64-unknown-unknown` — Rust ships no
  prebuilt `core`/`alloc` for tier-3 `wasm64-unknown-unknown`, so building from
  source needs nightly `-Z build-std=core,alloc,compiler_builtins` (with
  `rust-src`) and `rust-lld` (shipped with Rust as
  `<sysroot>/lib/rustlib/<host>/bin/rust-lld`; pass `-C linker=... -C linker-flavor=wasm-ld`).
  CI's `wasm64-simd` job uses that exact recipe.
* `core::arch::wasm64` is still nightly-only (`simd_wasm64`), so both `wasm64` SIMD
  kernels (`src/wasm64_chacha.c` for ChaCha20 and `blake3/c/blake3_wasm64_simd.c`
  for BLAKE3) are written with clang's `<wasm_simd128.h>` intrinsics.
* Point `CC_wasm64_unknown_unknown` (or `CC_wasm64-unknown-unknown`, `TARGET_CC`,
  `CC`) at `clang` if `clang` is not on `PATH` or your default `cc` is GCC. Our
  `build.rs` never adds a `cc` crate build-dependency (that would change
  `Cargo.lock`); it invokes the compiler directly, writes an `ar` static archive
  with a symbol index in `OUT_DIR`, and links it via `rustc-link-lib`. Compiler
  selection is identical in spirit to `cc`'s: an explicitly set `CC` (or target
  override) is honoured — if it is missing or rejects `-msimd128`, both crates
  emit a warning and fall back to scalar code rather than silently substituting
  another compiler from `PATH`; `clang` on `PATH` is tried only when no `CC`
  variable is set. `tools/wasm_check.py --target
  wasm64-unknown-unknown` verifies SIMD (`simd_degree() == 4`), missing-compiler
  fallback (`simd_degree() == 1`) and `pure` (`simd_degree() == 1`) against the
  published v0.6 KATs.

**Memory and `locked` caveats on wasm.** WASM linear memory is not page-swappable
the way native `mmap` pages are (`locked`'s `mlock`/`MADV_DONTDUMP` implementation
is Linux x86_64/aarch64 only; elsewhere its stubs fail closed, and `ultra` keeps
the `locked` layer's checks rather than failing open). WASI hosts also impose
stack/linear-memory limits: `ultra`/`masking` stack frames need the same
`stack_requirement_bytes()` budget as native builds.

## Performance

Benchmarks — throughput and latency against RustCrypto's `chacha20poly1305` for all three
configurations, the measured noise floor, and the cost of each defence — are in
[`performance.md`](performance.md), split out so this file stays about the construction and
the security argument. The short version, so a reader need not open it: this crate pays
**more per message** (three derived keys, a 65-byte tag, and wiping all of it) and **less
per byte** (BLAKE3 beats Poly1305 once there is data to batch). These figures predate
the every-build stack scrub; the current default adds a fixed ~0.5–1 µs per operation
(see `performance.md`'s measurement note). Before that change, in the default
configuration it was ahead of `XChaCha20Poly1305` on encryption at 64–256 B, behind at
1 KiB (0.90x), level at 4 KiB (0.89x) and ahead from 16 KiB up, and on decryption it
is behind at 1 KiB (0.76x) and 4 KiB (0.90x, within the measured noise floor) and ahead
from 16 KiB up. The current table is `performance.md`'s post-fork one; expect the
small-message cells to be lower now that the scrub is default.
The two costs it prices are a fixed per-message cost on
`hardened` decryption (the gates' four 65-byte constant-time comparison passes — three more
than the opt-out build's single pass, since each gate runs `subtle`'s loop both ways round —
plus the
independently written fold, over the opt-out build; a fixed cost, so its share is inside the
measured noise floor from 16 KiB up) and a per-byte
cost on `ultra` decryption, whose scalar witness still adds a full second per-byte computation (see `performance.md`'s 2026-12-31 table for current ratios; the 2.7x / 12.4x figures quoted here earlier were from an older campaign).

Two structural properties constrain a caller, and both follow from the construction rather
than from this implementation:

* **Encryption cannot emit its first ciphertext byte until the whole message is hashed** —
  the tag covers the plaintext and the encryption key is derived from the tag, so the two
  passes are serialized and a single message's latency does not shrink with more cores.
* **Decryption starts immediately but decides late** — the encryption key depends only on
  the caller-supplied tag, so the ChaCha20 pass runs at once, and the plaintext therefore
  exists in the buffer before it is verified. That is why the API wipes it on failure and
  never returns it, and why an application must not act on it before `decrypt` returns.

`performance.md` states both with their measurements, and records where the remaining
headroom is (and where it is not) so nobody has to rediscover it.

## Vendored BLAKE3 (security patch)

`blake3/` is the released **BLAKE3 1.8.7** source, vendored so the parent can carry
fixes for defects that are not reachable through the lock and cannot be fixed from a
dependent crate:

- **D-01 (Medium, guard-page reproduced).** The AVX2/AVX-512 `hash_many` 2/4-wide
  tail loads from `inputs[0]` at +16/+32/+48 bytes, crossing the last 64-byte block
  of any input. With a 64-byte input ending at a readable page and the next page
  inaccessible, `Platform::hash_many` with two inputs crashed with
  `STATUS_ACCESS_VIOLATION` on this host (`Platform::detect()` = AVX512). The fork
  keeps complete SIMD groups on the widest kernel; on AVX-512 an 8..=15-input tail
  peels one safe 8-wide `hash8` group, and the final 1..=7 inputs use the 4-wide
  SSE2/SSE4.1 kernels (their 16-byte loads end at +64). The chaining values are
  identical. The first fix routed every tail to portable and cost ~3.3x at 4 KiB
  keyed BLAKE3 (audit V-01); the current routing restores it.
  `cargo run --release --example blake3_guard_probe` is the Windows/Linux reproducer,
  and `tests/blake3_fork_equivalence.rs` has Linux `PROT_NONE` and Windows `PAGE_NOACCESS` guard-page tests,
  distinct-lane comparisons against `Platform::portable()` for 0..=40 inputs at both
  64 B and 1 KiB and both counter modes, and an independent `compress_xof` reference
  for `xof_many` (so the same loop is not on both sides).
- **D-02 (Low).** The unix AVX-512 multi-block `xof_many` does not zero-extend
  `block_len`/`flags`; the fork uses the documented `compress_xof` loop for every
  request longer than one block. The equivalence test checks 1..=4 blocks against
  portable.
- **D-04/D-05/D-06/V-03 (Low).** `Hasher::reset` now clears the hazmat
  `initial_chunk_counter`; `left_subtree_len` uses `div_ceil` so `u64::MAX` does not
  overflow; `OutputReader::position` saturates instead of overflowing at the end of
  the addressable stream; and the Rust backends' counter increments wrap like the
  assembly at `u64::MAX` instead of panicking in debug builds.
- **Safe-API hardening.** `Platform` is an opaque struct over a private enum in this
  fork, so safe code can no longer name an ISA its CPU lacks; `hash_many` rejects a
  short `out` and a non-block input length in release; `guts::ChunkState::update`
  rejects more than one chunk; `Output::root_hash` drives a root compression from the
  output-block counter (0 for the first block), not the node's chunk counter; and
  `copy_wide`'s stack buffer is 16 KiB instead of 64 KiB. The fork also vendors upstream's
  `reference_impl` and test vectors, so its own 46 default-feature tests and 13 doctests
  run in CI (47 unit tests with `zeroize`; the source also has feature-gated tests).

The C library is patched too: `blake3/c/blake3_dispatch.c` keeps only complete SIMD
groups on the AVX2/AVX-512 kernels and sends tails to SSE/portable, the unix compress
and xof assembly zero-extends its narrow arguments, and CMake rejects NEON on
big-endian targets. `make test` and `make test_asm` run the official vectors against
the C intrinsics and assembly in CI. The C API therefore has neither the 2/4-wide
over-read nor the D-03 ABI hazard; see `blake3/PATCHES.md`.

The parent depends on this directory **directly by path**: there is no
`[patch.crates-io]` entry for `blake3` and no crates.io `blake3` dependency in either
the library, the tests, or the fuzz workspace. The package is `publish = false` and
distributed as source; a git checkout (or the repository tarball) carries `blake3/`
with it. Consumers must not substitute a registry `blake3`; doing so removes the
fixes above. The git tag is the supported source distribution; the CI release
bundles are binaries built from that tree, and no `.crate` is produced or attached.

## Vendored subtle (security fixes)

`subtle/` is the released **`subtle 2.6.1`** source, vendored for two upstream
defects in the shipped constant-time primitive library plus three issues found by
an independent audit of the fork; `subtle/PATCHES.md` has the full ledger and
negative controls:

- **Upstream #155 (soundness/UB).** `Choice`'s 0/1 invariant was enforced only by
  `debug_assert!`; in release builds `Choice::from(x)` accepted any `u8` through
  the barrier, so safe code could build `Choice(2)` and
  `ConditionallySelectable` returned a bit mixture of both operands (measured
  `u8::conditional_select(1, 2, Choice::from(2)) == 3`); for `Ordering` the cast
  back from `i8` materialized an invalid enum discriminant. The fork normalizes
  every `u8` branchlessly (`(x | x.wrapping_neg()) >> 7`) before the optimization
  barrier in debug and release builds, while internal canonical constructions keep
  the single upstream barrier.
- **Upstream #156 (constant-time hardening).** `impl ConstantTimeEq for [T]`
  accumulated `x &= per-element-choice`; the optimizer is allowed to observe
  that once `x == 0` a bitwise AND can never make it nonzero again and may emit a
  secret-dependent early exit. The fork passes the accumulator through the
  optimization barrier every iteration, and `core_hint_black_box` selects
  `core::hint::black_box` as that barrier (the parent enables the feature).
- **Wiring.** Direct path edges in `[dependencies]` and `[dev-dependencies]`, plus
  `[patch.crates-io] subtle = { path = "subtle" }` so the dev graph's
  `chacha20poly1305 -> universal-hash -> subtle` edge resolves the fork rather than
  crates.io. `build.rs` and `tests/blake3_fork_equivalence.rs` fail the build/test
  if any edge loses its path, if `[patch.crates-io]` disappears, or if the fork
  manifest stops declaring `publish = false`.
- **Independent audit A1 (`CtOption` Debug).** The derived `Debug` printed the
  stored payload even for `None`, contrary to the type's "never exposed" contract;
  `Debug` is manual now and renders the value field as `None` unless `is_some`.
- **Independent audit A2 (equality canonicalization).** Primitive
  `ct_eq`/`ct_gt` results are always 0/1, so they use the canonical constructor
  to skip redundant normalization while keeping the same optimization barrier.
  A faster single-barrier slice loop and word fold were evaluated and rejected:
  `[T]::ct_eq` retains the upstream per-element barrier plus the #156
  accumulator barrier and its per-byte shape, keeping it distinct from the
  crate's 8-byte `ct_eq_independent` hardened gate fold.
- **Independent audit A3 (hardening).** `BlackBox` Debug reads through its
  barrier and `Ordering` conditional selection asserts the valid discriminant in
  debug builds.

The parent keeps the structural guard in `tests/security.rs` that forbids
`conditional_select`/`ConditionallySelectable`/`CtOption` in its own sources and
pins every `Choice::from` there to a literal `0`/`1`; the fork fixes make that
defense in depth, not the sole barrier.

## Layout

```
src/lib.rs                  the construction, the SIMD backends, the test suite
src/wasm64_chacha.c         wasm64 ChaCha20 SIMD128 C kernels (compiled by build.rs with clang)
src/proofs.rs               Kani harnesses (`cfg(kani)` only)
src/witness.rs              the `ultra` build's independent second implementation
src/v04.rs                  the opt-in `v04` direct-material revision (§4.11)
src/v05.rs                  the opt-in `v05` seed-bound revision, full API (§4.13)
src/v06.rs                  the opt-in `v06` one-block seed-bound RFC candidate (§4.15)
src/masking.rs              opt-in `masking` engine: first-order two-share Boolean-masked
                            v0.6 (implies `ultra` and `v06`; `masking::*` entry points)
blake3/                     vendored BLAKE3 1.8.7 with the D-01/D-02/D-04/D-05/D-06/V-03
                            fixes, an opaque (feature-checked) Platform API, and the
                            vendored reference implementation/vectors for its own suite
subtle/                     vendored subtle 2.6.1 with the Choice::from normalization
                            (upstream #155), per-iteration ct_eq accumulator barrier
                            (upstream #156), redacted CtOption Debug and canonical
                            primitive equality results without barrier reduction
tests/                      differential vectors and their replay
tools/ref_impl.py           independent Python reference implementation
tools/gen_test_vectors.py   fixture generator for the differential vectors
tools/kani_shards.py        derives the CI proof shards from src/proofs.rs
tools/wasm_check.py         CI and local wasm32/wasm64 build-and-execute gate
AUDIT-RESPONSE.md           the disposition of the seven third-party audit reports:
                            what was fixed (with commits) and what was not, and why
SECURITY-ANALYSIS.md        the security argument: assumptions, reductions, bounds,
                            attack classes, and what would falsify each claim
performance.md              benchmarks against RustCrypto's chacha20poly1305, the
                            measured noise floor, and the cost of each defence
standard.txt                the c2sp.org / XChaCha specification text the
                            construction was built from.
                            Retained for the RFC 8439 and HChaCha20 test
                            vectors it quotes; it does NOT describe the
                            current construction.
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. This matches the `license = "MIT OR Apache-2.0"` field in
`Cargo.toml`.
