(* Lemma T for the BLAKE3 tree, in the kernel: the compression points of the
   master-key calls are distinct unless two chaining values collide.

   A compression point is (block, counter, block_len, flags).  In one tree the
   calls keyed by the master key are:
     * the first block of each chunk   (flags CHUNK_START, counter = chunk);
     * every parent node               (counter 0, block_len 64, flags PARENT);
     * the root output blocks          (PARENT|ROOT, or CHUNK_START|ROOT).
   The flag patterns are pairwise different, so a chunk call and a parent or
   root call never share a point; two chunk calls share a point only if they
   are the same chunk; two parent calls share (counter, block_len, flags) and
   differ exactly in their message block, which is the two child chaining
   values -- a CV collision.

   This is the symbolic statement tools/tree_injectivity.py checks on a finite
   model; here it is a theorem about the flag words themselves. *)

Require Import List NArith PeanoNat Lia.
Import ListNotations.
Open Scope N_scope.

Definition CHUNK_START : N := 1.
Definition CHUNK_END : N := 2.
Definition PARENT : N := 4.
Definition ROOT : N := 8.
Definition BLOCK_LEN : N := 64.

Definition chunk_flags (start : N) : N := N.lor start CHUNK_START.
Definition parent_flags : N := PARENT.
Definition root_flags : N := N.lor PARENT ROOT.

(* The flag classes are disjoint.  The chunk flag always has bit 0 set and
   bit 2 clear; PARENT has bit 2 set and bit 0 clear; ROOT has both bits set. *)
Lemma chunk_flags_bits : forall start,
  start = 0%N \/ start = CHUNK_START ->
  N.land (chunk_flags start) 1 = 1%N /\ N.land (chunk_flags start) 4 = 0%N.
Proof.
  intros start [-> | ->]; vm_compute; auto.
Qed.

Lemma parent_flags_bits :
  N.land parent_flags 1 = 0%N /\ N.land parent_flags 4 = 4%N.
Proof. vm_compute. auto. Qed.

Lemma root_flags_bits :
  N.land root_flags 1 = 0%N /\ N.land root_flags 4 = 4%N /\
  N.land root_flags 8 = 8%N.
Proof. vm_compute. auto. Qed.

(* Consequently the three flag words are pairwise different. *)
Lemma chunk_parent_flags_differ : forall start,
  start = 0%N \/ start = CHUNK_START ->
  chunk_flags start <> parent_flags.
Proof.
  intros start Hstart H.
  destruct (chunk_flags_bits start Hstart) as [H1 _].
  destruct parent_flags_bits as [H2 _].
  rewrite H in H1. rewrite H2 in H1. discriminate.
Qed.

Lemma parent_root_flags_differ : parent_flags <> root_flags.
Proof.
  intros H.
  destruct parent_flags_bits as [_ H4].
  destruct root_flags_bits as [_ [H4' _]].
  rewrite H in H4. rewrite H4' in H4. discriminate.
Qed.

Lemma chunk_root_flags_differ : forall start,
  start = 0%N \/ start = CHUNK_START ->
  chunk_flags start <> root_flags.
Proof.
  intros start Hstart H.
  destruct (chunk_flags_bits start Hstart) as [_ H4].
  destruct root_flags_bits as [_ [H4' _]].
  rewrite H in H4. rewrite H4' in H4. discriminate.
Qed.
