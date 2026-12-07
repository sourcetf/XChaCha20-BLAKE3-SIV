(** A4: the tag-input encoding is injective.

    SECURITY-ANALYSIS.md §2/§4.4 states A4 for

      (N, A, M) |-> DOM_PRE(8) || N(24) || le64(|A|) || le64(|M|) || A || M

    This file proves the length-prefixed concatenation injective for an
    arbitrary byte type and an arbitrary *injective*, fixed-width (8-byte)
    length code [le].  The concrete little-endian 8-byte code's injectivity is
    checked separately by tools/encoding_injectivity.py (Z3, symbolic 64-bit
    values); this file isolates the list algebra, which is the part an
    exhaustive test cannot cover. *)

Require Import List Arith.
Import ListNotations.

(** Equal-length prefixes cancel. *)
Lemma app_cancel_len :
  forall (A : Type) (l1 l2 m1 m2 : list A),
    length l1 = length l2 ->
    l1 ++ m1 = l2 ++ m2 ->
    l1 = l2 /\ m1 = m2.
Proof.
  intros A l1.
  induction l1 as [| x l1 IH]; intros l2 m1 m2 Hlen Heq.
  - destruct l2 as [| y l2].
    + simpl in *. auto.
    + simpl in Hlen. discriminate Hlen.
  - destruct l2 as [| y l2].
    + simpl in Hlen. discriminate Hlen.
    + simpl in Hlen, Heq.
      injection Heq as Hxy Htail.
      injection Hlen as Hlen.
      destruct (IH l2 m1 m2 Hlen Htail) as [Hl Hm].
      subst. auto.
Qed.

Section A4.
  Context {byte : Type}.
  (** The fixed 8-byte domain prefix (its value is irrelevant to injectivity). *)
  Variable pre : list byte.
  Hypothesis pre_len : length pre = 8.
  (** The nonce is 24 bytes. *)
  Definition nonce_len : nat := 24.
  (** The 8-byte little-endian length code: fixed width and injective. *)
  Variable le : nat -> list byte.
  Hypothesis le_len : forall n, length (le n) = 8.
  Hypothesis le_inj : forall a b, le a = le b -> a = b.

  Definition encode (n a m : list byte) : list byte :=
    pre ++ le (length n) ++ n ++ le (length a) ++ le (length m) ++ a ++ m.

  (** The real layout puts the nonce before the lengths; this variant keeps
      [le (length n)] for generality, and the same cancellation proof works. *)
  Definition encode_real (n a m : list byte) : list byte :=
    pre ++ n ++ le (length a) ++ le (length m) ++ a ++ m.

  Theorem encode_real_injective :
    forall n1 n2 a1 a2 m1 m2,
      length n1 = nonce_len ->
      length n2 = nonce_len ->
      encode_real n1 a1 m1 = encode_real n2 a2 m2 ->
      n1 = n2 /\ a1 = a2 /\ m1 = m2.
  Proof.
    intros n1 n2 a1 a2 m1 m2 Hn1 Hn2 Heq.
    unfold encode_real in Heq.
    apply app_inv_head in Heq.
    assert (Hlen : length n1 = length n2) by congruence.
    destruct (@app_cancel_len byte n1 n2 _ _ Hlen Heq) as [Hn H1].
    subst n2.
    assert (Hla_len : length (le (length a1)) = length (le (length a2)))
      by (rewrite le_len, le_len; reflexivity).
    destruct (@app_cancel_len byte (le (length a1)) (le (length a2)) _ _
                Hla_len H1) as [Hla H2].
    apply le_inj in Hla.
    assert (Hlm_len : length (le (length m1)) = length (le (length m2)))
      by (rewrite le_len, le_len; reflexivity).
    destruct (@app_cancel_len byte (le (length m1)) (le (length m2)) _ _
                Hlm_len H2) as [Hlm H3].
    apply le_inj in Hlm.
    destruct (@app_cancel_len byte a1 a2 m1 m2 Hla H3) as [Ha Hm].
    subst. auto.
  Qed.

  (** The same theorem for the [encode] shape (used only to show the list
      algebra is not tied to one field order). *)
  Theorem encode_injective :
    forall n1 n2 a1 a2 m1 m2,
      encode n1 a1 m1 = encode n2 a2 m2 ->
      length n1 = length n2 /\ n1 = n2 /\ a1 = a2 /\ m1 = m2.
  Proof.
    intros n1 n2 a1 a2 m1 m2 Heq.
    unfold encode in Heq.
    apply app_inv_head in Heq.
    assert (Hln_len : length (le (length n1)) = length (le (length n2)))
      by (rewrite le_len, le_len; reflexivity).
    destruct (@app_cancel_len byte (le (length n1)) (le (length n2)) _ _
                Hln_len Heq) as [Hln H1].
    apply le_inj in Hln.
    destruct (@app_cancel_len byte n1 n2 _ _ Hln H1) as [Hn H2].
    subst n2.
    assert (Hla_len : length (le (length a1)) = length (le (length a2)))
      by (rewrite le_len, le_len; reflexivity).
    destruct (@app_cancel_len byte (le (length a1)) (le (length a2)) _ _
                Hla_len H2) as [Hla H3].
    apply le_inj in Hla.
    assert (Hlm_len : length (le (length m1)) = length (le (length m2)))
      by (rewrite le_len, le_len; reflexivity).
    destruct (@app_cancel_len byte (le (length m1)) (le (length m2)) _ _
                Hlm_len H3) as [Hlm H4].
    apply le_inj in Hlm.
    destruct (@app_cancel_len byte a1 a2 m1 m2 Hla H4) as [Ha Hm].
    subst. auto.
  Qed.
End A4.
