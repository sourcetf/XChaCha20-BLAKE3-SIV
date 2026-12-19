(** The structural lemma behind Theorem 5, proved for an abstract construction.

    SECURITY-ANALYSIS.md §4.10 (Theorem 5) classifies a pair of accepting
    decryptions on one (C, T).  The Z3 tools check the same case split over a
    finite bit-vector model and over uninterpreted sorts; this file proves the
    list-free core in Coq, with the primitives as uninterpreted functions, so
    the argument is checked by a kernel rather than a solver.

    Model.  Keys/nonces/aad are abstract types; every hash/KDF/keystream map is
    an uninterpreted function; the tag is R(k_out, X); the plaintext is
    Xor(C, KS(enc_key, enc_nonce, T)).  Only function congruence is used.

    Proved:

      (1) equal enc_seed  => equal keystream => equal plaintexts,
          so a CMT-3 pair (different plaintexts) always has different enc_seed;
      (2) a CMT-3 pair with both tags equal to T cannot satisfy both
          "X1 = X2 => inner inputs equal" and "tags equal => outer inputs
          equal" -- i.e. it carries an inner-digest or a tag collision;
      (3) a CMT-1 pair (equal plaintexts) with both tags equal to T and with
          collision-freedom of HC and of the (k_in, k_out) map forces the two
          contexts equal -- so a CMT-1 win needs one of those collisions;
      (4) the seed-bound extension (Section SeedBoundModel): the v0.5/v0.6 tag
          map R(kout, bseed(seed), X) cannot be collision-free on
          (kout, bseed(seed), X) while an accepting CMT-3 pair has no inner- or
          outer-input collision -- the seed-binding shape of (2).

    Not mechanized here: the hybrid/DAE game-based reduction (§4.10-§4.12), the
    graded collision *costs* (~2^256 for v0.6), and the primitive PRF
    conjectures; see formal/README.md. *)

Require Import Arith.

Section Model.
  Context {K N A D M C : Type}.

  (** Hash from key and nonce (BLAKE3 in the construction). *)
  Variable HC : K -> N -> D.
  (** The two tag keys and the encryption seed, all derived from HC and N. *)
  Variable CC0a : D -> N -> D.
  Variable CC0b : D -> N -> D.
  Variable CC1  : D -> N -> D.
  (** Header KDF: (enc_seed, T) |-> (enc_key, enc_nonce). *)
  Variable KDFa : D -> D -> D.
  Variable KDFb : D -> D -> D.
  (** Inner digest over (k_in, N, A, M). *)
  Variable I : D -> N -> A -> M -> D.
  (** Tag map over (k_out, X). *)
  Variable R : D -> D -> D.
  (** Keystream at (enc_key, enc_nonce, T). *)
  Variable KS : D -> D -> D -> M.
  (** Ciphertext xor keystream. *)
  Variable Xor : C -> M -> M.

  Definition sub  (k : K) (n : N) : D := HC k n.
  Definition kin  (k : K) (n : N) : D := CC0a (sub k n) n.
  Definition kout (k : K) (n : N) : D := CC0b (sub k n) n.
  Definition seed (k : K) (n : N) : D := CC1  (sub k n) n.
  Definition ek   (k : K) (n : N) (t : D) : D := KDFa (seed k n) t.
  Definition en   (k : K) (n : N) (t : D) : D := KDFb (seed k n) t.
  Definition pt   (k : K) (n : N) (a : A) (c : C) (t : D) : M :=
    Xor c (KS (ek k n t) (en k n t) t).
  Definition xt   (k : K) (n : N) (a : A) (c : C) (t : D) : D :=
    I (kin k n) n a (pt k n a c t).
  Definition tg   (k : K) (n : N) (a : A) (c : C) (t : D) : D :=
    R (kout k n) (xt k n a c t).

  (** (1) Equal enc_seed fixes both KDF keys and hence the keystream, and the
      ciphertext is common, so the plaintexts are equal. *)
  Lemma equal_seed_implies_equal_plaintext :
    forall k1 n1 a1 k2 n2 a2 c t,
      seed k1 n1 = seed k2 n2 ->
      pt k1 n1 a1 c t = pt k2 n2 a2 c t.
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Hseed.
    unfold pt, en, ek.
    rewrite Hseed.
    reflexivity.
  Qed.

  (** Consequently a CMT-3 pair (different plaintexts) never has equal seed. *)
  Corollary cmt3_has_different_seed :
    forall k1 n1 a1 k2 n2 a2 c t,
      pt k1 n1 a1 c t <> pt k2 n2 a2 c t ->
      seed k1 n1 <> seed k2 n2.
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Hneq Hseed.
    apply Hneq. apply equal_seed_implies_equal_plaintext. exact Hseed.
  Qed.

  (** (2) CMT-3: with both tags equal to the common T, collision-freedom of the
      inner digest (X1 = X2 => inner inputs equal) and of the tag map (tags
      equal => outer inputs equal) would force equal plaintexts.  So one of the
      two collision facts must fail. *)
  Theorem cmt3_needs_a_collision :
    forall k1 n1 a1 k2 n2 a2 c t,
      tg k1 n1 a1 c t = t ->
      tg k2 n2 a2 c t = t ->
      pt k1 n1 a1 c t <> pt k2 n2 a2 c t ->
      ~( (xt k1 n1 a1 c t = xt k2 n2 a2 c t ->
          kin k1 n1 = kin k2 n2 /\ n1 = n2 /\ a1 = a2 /\
          pt k1 n1 a1 c t = pt k2 n2 a2 c t)
       /\ (tg k1 n1 a1 c t = tg k2 n2 a2 c t ->
          kout k1 n1 = kout k2 n2 /\ xt k1 n1 a1 c t = xt k2 n2 a2 c t)).
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Ht1 Ht2 Hneq [Hinner Houter].
    assert (Htags : tg k1 n1 a1 c t = tg k2 n2 a2 c t) by congruence.
    destruct (Houter Htags) as [Hko Hx].
    destruct (Hinner Hx) as [_ [_ [_ Hm]]].
    exact (Hneq Hm).
  Qed.

  (** (3) CMT-1: equal plaintexts and both tags equal to T.  If the tag map
      and the inner digest detect collisions (as above) and the (k_in, k_out)
      map is injective on (sub, N) -- and sub is injective in the key -- then
      the two contexts are equal.  A CMT-1 win on distinct contexts therefore
      needs one of those collisions. *)
  Theorem cmt1_forces_equal_context :
    forall k1 n1 a1 k2 n2 a2 c t,
      tg k1 n1 a1 c t = t ->
      tg k2 n2 a2 c t = t ->
      pt k1 n1 a1 c t = pt k2 n2 a2 c t ->
      (tg k1 n1 a1 c t = tg k2 n2 a2 c t ->
        kout k1 n1 = kout k2 n2 /\ xt k1 n1 a1 c t = xt k2 n2 a2 c t) ->
      (xt k1 n1 a1 c t = xt k2 n2 a2 c t ->
        kin k1 n1 = kin k2 n2 /\ n1 = n2 /\ a1 = a2 /\
        pt k1 n1 a1 c t = pt k2 n2 a2 c t) ->
      (kin k1 n1 = kin k2 n2 /\ kout k1 n1 = kout k2 n2 ->
        sub k1 n1 = sub k2 n2 /\ n1 = n2) ->
      (sub k1 n1 = sub k2 n2 -> k1 = k2 /\ n1 = n2) ->
      k1 = k2 /\ n1 = n2 /\ a1 = a2.
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Ht1 Ht2 _ Houter Hinner Hpair Hsub.
    assert (Htags : tg k1 n1 a1 c t = tg k2 n2 a2 c t) by congruence.
    destruct (Houter Htags) as [Hko Hx].
    destruct (Hinner Hx) as [Hki [Hn [Ha _]]].
    destruct (Hpair (conj Hki Hko)) as [Hs Hn2].
    destruct (Hsub Hs) as [Hk Hn1].
    auto.
  Qed.

  (** Rephrased as the impossibility of a CMT-1 win on distinct contexts. *)
  Corollary cmt1_distinct_context_impossible :
    forall k1 n1 a1 k2 n2 a2 c t,
      tg k1 n1 a1 c t = t ->
      tg k2 n2 a2 c t = t ->
      pt k1 n1 a1 c t = pt k2 n2 a2 c t ->
      (tg k1 n1 a1 c t = tg k2 n2 a2 c t ->
        kout k1 n1 = kout k2 n2 /\ xt k1 n1 a1 c t = xt k2 n2 a2 c t) ->
      (xt k1 n1 a1 c t = xt k2 n2 a2 c t ->
        kin k1 n1 = kin k2 n2 /\ n1 = n2 /\ a1 = a2 /\
        pt k1 n1 a1 c t = pt k2 n2 a2 c t) ->
      (kin k1 n1 = kin k2 n2 /\ kout k1 n1 = kout k2 n2 ->
        sub k1 n1 = sub k2 n2 /\ n1 = n2) ->
      (sub k1 n1 = sub k2 n2 -> k1 = k2 /\ n1 = n2) ->
      ~(k1 <> k2 \/ n1 <> n2 \/ a1 <> a2).
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Ht1 Ht2 Hm Ho Hi Hp Hs Hdistinct.
    destruct (cmt1_forces_equal_context k1 n1 a1 k2 n2 a2 c t
                Ht1 Ht2 Hm Ho Hi Hp Hs) as [Hk [Hn Ha]].
    destruct Hdistinct as [Hk' | [Hn' | Ha']]; congruence.
  Qed.

End Model.

(** * Seed-bound tag shape (v0.5 and v0.6)

    The first section models the v0.3/v0.4 tag R(k_out, X).  The opt-in revisions
    bind part or all of the encryption seed inside the outer tag map:

      v0.5:  T = R(k_out, bseed(enc_seed), X) with bseed the full 32-byte seed
      v0.6:  T = R(k_out, bseed(enc_seed), X) with bseed the first 24 bytes

    This section proves the same structural case split for that shape with the
    bound-seed component abstracted as [bseed : D -> P].  It covers the
    seed-bound collision statement at every width; it does **not** formalize the
    graded-collision *costs* (the 2^256 v0.6 attack, the non-tight v0.5 upper
    bound), which are argument/arithmetic in SECURITY-ANALYSIS.md and
    tools/commitment_bound.py. *)

Section SeedBoundModel.
  Context {K N A D M C P : Type}.

  Variable seed : K -> N -> D.
  Variable kout : K -> N -> D.
  Variable kin  : K -> N -> D.
  Variable bseed : D -> P.
  Variable KDFa : D -> D -> D.
  Variable KDFb : D -> D -> D.
  Variable KS : D -> D -> D -> M.
  Variable Xor : C -> M -> M.
  Variable I : D -> N -> A -> M -> D.
  Variable R : D -> P -> D -> D.

  Definition sb_ek (k : K) (n : N) (t : D) : D := KDFa (seed k n) t.
  Definition sb_en (k : K) (n : N) (t : D) : D := KDFb (seed k n) t.
  Definition sb_pt (k : K) (n : N) (a : A) (c : C) (t : D) : M :=
    Xor c (KS (sb_ek k n t) (sb_en k n t) t).
  Definition sb_xt (k : K) (n : N) (a : A) (c : C) (t : D) : D :=
    I (kin k n) n a (sb_pt k n a c t).
  Definition sb_tg (k : K) (n : N) (a : A) (c : C) (t : D) : D :=
    R (kout k n) (bseed (seed k n)) (sb_xt k n a c t).

  (** Equal full enc_seed fixes both KDF keys and therefore the keystream; with a
      common ciphertext the plaintexts agree. *)
  Lemma sb_equal_seed_implies_equal_plaintext :
    forall k1 n1 a1 k2 n2 a2 c t,
      seed k1 n1 = seed k2 n2 ->
      sb_pt k1 n1 a1 c t = sb_pt k2 n2 a2 c t.
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Hseed.
    unfold sb_pt, sb_en, sb_ek.
    rewrite Hseed.
    reflexivity.
  Qed.

  Corollary sb_cmt3_has_different_seed :
    forall k1 n1 a1 k2 n2 a2 c t,
      sb_pt k1 n1 a1 c t <> sb_pt k2 n2 a2 c t ->
      seed k1 n1 <> seed k2 n2.
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Hneq Hseed.
    apply Hneq. apply sb_equal_seed_implies_equal_plaintext. exact Hseed.
  Qed.

  (** A CMT-3 pair for a seed-bound tag cannot satisfy both the inner-digest
      collision-freedom statement and the outer-map collision-freedom statement
      on (k_out, bseed(enc_seed), X): one of them must fail. *)
  Theorem sb_cmt3_needs_seed_bound_collision :
    forall k1 n1 a1 k2 n2 a2 c t,
      sb_tg k1 n1 a1 c t = t ->
      sb_tg k2 n2 a2 c t = t ->
      sb_pt k1 n1 a1 c t <> sb_pt k2 n2 a2 c t ->
      ~( (sb_xt k1 n1 a1 c t = sb_xt k2 n2 a2 c t ->
          kin k1 n1 = kin k2 n2 /\ n1 = n2 /\ a1 = a2 /\
          sb_pt k1 n1 a1 c t = sb_pt k2 n2 a2 c t)
       /\ (sb_tg k1 n1 a1 c t = sb_tg k2 n2 a2 c t ->
          kout k1 n1 = kout k2 n2 /\
          bseed (seed k1 n1) = bseed (seed k2 n2) /\
          sb_xt k1 n1 a1 c t = sb_xt k2 n2 a2 c t)).
  Proof.
    intros k1 n1 a1 k2 n2 a2 c t Ht1 Ht2 Hneq [Hinner Houter].
    assert (Htags : sb_tg k1 n1 a1 c t = sb_tg k2 n2 a2 c t) by congruence.
    destruct (Houter Htags) as [Hko [Hbs Hx]].
    destruct (Hinner Hx) as [_ [_ [_ Hm]]].
    exact (Hneq Hm).
  Qed.
End SeedBoundModel.
