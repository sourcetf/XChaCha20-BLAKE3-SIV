(* Structural facts about the BLAKE3 model that the analysis relies on: the
   compression output is 16 words, a block is always 16 words / 64 bytes, and
   a root output block is always 64 bytes.  These are the widths the
   construction's layout assumes; here they are theorems about the model, not
   test observations. *)

Require Import NArith. Require Import Blake3.
Require Import List PeanoNat Lia.
Import ListNotations.
Open Scope nat_scope.

Lemma map_length_seq : forall (A : Type) (f : nat -> A) (n : nat),
  length (map f (seq 0 n)) = n.
Proof. intros. rewrite map_length, seq_length. lia. Qed.

(* The compression output has 16 words. *)
Lemma compress_16 : forall cv block counter blen flags,
  length cv = 8 ->
  length (Blake3.compress cv block counter blen flags) = 16.
Proof.
  intros cv block counter blen flags Hcv.
  unfold Blake3.compress.
  rewrite app_length, !map_length_seq. lia.
Qed.

Lemma bytes_of_word_4 : forall w, length (Blake3.bytes_of_word w) = 4.
Proof. intros. unfold Blake3.bytes_of_word. reflexivity. Qed.

(* A concatenation of 4-byte words has 4 * length bytes. *)
Lemma concat_words_length : forall l : list N,
  length (concat (map Blake3.bytes_of_word l)) = 4 * length l.
Proof.
  intros l. induction l as [| x xs IH]; simpl.
  - reflexivity.
  - rewrite IH. lia.
Qed.

(* block_bytes yields 4 bytes per word over the first 16 words. *)
Lemma block_bytes_length : forall ws,
  length (Blake3.block_bytes ws) = 4 * length (firstn 16 ws).
Proof.
  intros ws. unfold Blake3.block_bytes.
  change (length (concat (map Blake3.bytes_of_word (firstn 16 ws))) = 4 * length (firstn 16 ws)).
  rewrite concat_words_length. lia.
Qed.

Lemma block_bytes_64 : forall ws, 16 <= length ws ->
  length (Blake3.block_bytes ws) = 64.
Proof.
  intros ws H. rewrite block_bytes_length.
  rewrite firstn_length.
  assert (Hmin : Nat.min 16 (length ws) = 16) by lia.
  rewrite Hmin. lia.
Qed.

(* first8 always has 8 words when the compression has 16. *)
Lemma first8_8 : forall l, 8 <= length l -> length (Blake3.first8 l) = 8.
Proof.
  intros l H. unfold Blake3.first8. rewrite firstn_length.
  assert (Hmin : Nat.min 8 (length l) = 8) by lia.
  rewrite Hmin. reflexivity.
Qed.

(* The output invariant: the chaining value has 8 words and the block has 16.
   It is preserved by the constructors and by the tree; this is the width the
   layout and the root-output proof rely on. *)
Definition output_wf (o : Blake3.output) : Prop :=
  length (Blake3.o_cv o) = 8 /\ length (Blake3.o_block o) = 16.

Lemma parent_output_wf : forall l r key flags,
  length l = 8 -> length r = 8 -> length key = 8 ->
  output_wf (Blake3.parent_output l r key flags).
Proof.
  intros l r key flags Hl Hr Hk. unfold output_wf, Blake3.parent_output. simpl.
  rewrite app_length. lia.
Qed.

(* With the invariant, every root output block is 64 bytes. *)
Lemma root_block_64 : forall o j,
  output_wf o -> length (Blake3.root_block o j) = 64.
Proof.
  intros o j [Hc Hb]. unfold Blake3.root_block.
  apply block_bytes_64.
  rewrite compress_16; [lia | exact Hc].
Qed.
