(** Counter-range arithmetic used by the length limit.

    Rust pins the same facts as compile-time assertions in src/lib.rs
    (MAX_MSG_SIZE = 2^38 is exactly 2^32 ChaCha20 blocks, so the last block
    uses counter u32::MAX and one more block would wrap).  tests/counter_range.rs
    pins the call-site arithmetic.  This file checks the underlying Nat
    inequalities for *every* L up to the limit, which the fixed-size tests
    cannot.

    Everything stays symbolic.  A large nat literal is represented as
    [Nat.of_num_uint], which [reflexivity], [vm_compute] and [lia]'s
    certificate would each expand to a unary nat.  The limit is therefore
    written as the syntactically identical [2 ^ 32 * 64] (block count times
    block size); [max_msg_eq] records that this is 2^38.  The statements avoid
    a defined constant here because [exact] across a delta-step inside [le]
    diverges on the [Nat.pow] term. *)

Require Import Arith.
Require Import Lia.

(** [a ^ (b + c) = a ^ b * a ^ c], proved here rather than taken from the
    library: the stdlib name for this moved between Coq releases ([pow_add_r]
    then [pow_add]), and CI's distro package can be newer than the development
    one. *)
Lemma pow_add_compat : forall a b c : nat, a ^ (b + c) = a ^ b * a ^ c.
Proof.
  intros a b. induction b as [| b IH]; intros c.
  - simpl. rewrite Nat.add_0_r. reflexivity.
  - simpl. rewrite IH. rewrite Nat.mul_assoc. reflexivity.
Qed.

Lemma pow_msg : 2 ^ 38 = 2 ^ 32 * 64.
Proof.
  replace 38 with (6 + 32) by reflexivity.
  rewrite pow_add_compat. rewrite Nat.mul_comm. reflexivity.
Qed.

Lemma pow_blake3 : 2 ^ 39 = 2 ^ 29 * 1024.
Proof.
  replace 39 with (10 + 29) by reflexivity.
  rewrite pow_add_compat. rewrite Nat.mul_comm. reflexivity.
Qed.

Lemma max_msg_eq : 2 ^ 32 * 64 = 2 ^ 38.
Proof. symmetry. apply pow_msg. Qed.

Lemma blake3_max_in_eq : 2 ^ 29 * 1024 + 48 = 2 ^ 39 + 48.
Proof. rewrite pow_blake3. reflexivity. Qed.

(** L <= K * 64 bytes needs at most K blocks (K = 2^32 at the limit). *)
Lemma blocks_aux :
  forall L K : nat, L <= K * 64 -> (L + 64 - 1) / 64 <= K.
Proof.
  intros L K H.
  apply Nat.le_trans with ((63 + K * 64) / 64).
  - apply Nat.div_le_mono; lia.
  - rewrite (Nat.div_add 63 K 64 ltac:(lia)).
    rewrite (Nat.div_small 63 64 ltac:(lia)).
    lia.
Qed.

(** L <= 2^38 bytes needs at most 2^32 blocks. *)
Lemma blocks :
  forall L : nat, L <= 2 ^ 32 * 64 -> (L + 64 - 1) / 64 <= 2 ^ 32.
Proof.
  intros L H. apply (blocks_aux L (2 ^ 32)). exact H.
Qed.

Lemma last_counter_aux :
  forall L K : nat, L <= K * 64 -> (L + 64 - 1) / 64 - 1 <= K - 1.
Proof.
  intros L K H.
  assert (Hb : (L + 64 - 1) / 64 <= K) by (apply blocks_aux; exact H).
  lia.
Qed.

(** For every nonempty message at the limit, the last block index
    (blocks - 1) is <= u32::MAX. *)
Lemma last_counter :
  forall L : nat, 0 < L -> L <= 2 ^ 32 * 64 ->
    (L + 64 - 1) / 64 - 1 <= 2 ^ 32 - 1.
Proof.
  intros L Hpos H. exact (last_counter_aux L (2 ^ 32) H).
Qed.

(** K * 64 bytes occupy exactly K blocks; one extra block of input needs
    K + 1 blocks, which a K-valued counter cannot index. *)
Lemma div_full_blocks : forall K : nat, (K * 64 + 64 - 1) / 64 = K.
Proof.
  intros K.
  replace (K * 64 + 64 - 1) with (63 + K * 64) by lia.
  rewrite (Nat.div_add 63 K 64 ltac:(lia)).
  rewrite (Nat.div_small 63 64 ltac:(lia)).
  lia.
Qed.

Lemma div_full_blocks_succ :
  forall K : nat, (K * 64 + 64 + 64 - 1) / 64 = K + 1.
Proof.
  intros K.
  replace (K * 64 + 64 + 64 - 1) with (127 + K * 64) by lia.
  rewrite (Nat.div_add 127 K 64 ltac:(lia)).
  replace (127 / 64) with 1 by reflexivity.
  lia.
Qed.

Lemma one_more_block_overflows :
  (2 ^ 32 * 64 + 64 - 1) / 64 = 2 ^ 32 /\
  (2 ^ 32 * 64 + 64 + 64 - 1) / 64 = 2 ^ 32 + 1.
Proof.
  split.
  - exact (div_full_blocks (2 ^ 32)).
  - exact (div_full_blocks_succ (2 ^ 32)).
Qed.

(** BLAKE3 side: the inner hash sees AAD || M with |A|, |M| <= 2^38, plus a
    48-byte head, so at most 2^39 + 48 bytes; with 1024-byte chunks that is at
    most K + 1 chunks for K = 2^29, i.e. chunk indices at most 2^29. *)
Lemma blake3_chunks_aux :
  forall K : nat, (K * 1024 + 48 + 1024 - 1) / 1024 <= K + 1.
Proof.
  intros K.
  replace (K * 1024 + 48 + 1024 - 1)
    with (1071 + K * 1024) by lia.
  rewrite (Nat.div_add 1071 K 1024 ltac:(lia)).
  replace (1071 / 1024) with 1 by reflexivity.
  lia.
Qed.

Lemma blake3_chunks :
  (2 ^ 29 * 1024 + 48 + 1024 - 1) / 1024 <= 2 ^ 29 + 1.
Proof. exact (blake3_chunks_aux (2 ^ 29)). Qed.

Lemma blake3_counter_aux :
  forall K : nat, (K * 1024 + 48 + 1024 - 1) / 1024 - 1 <= K.
Proof.
  intros K.
  replace (K * 1024 + 48 + 1024 - 1)
    with (1071 + K * 1024) by lia.
  rewrite (Nat.div_add 1071 K 1024 ltac:(lia)).
  replace (1071 / 1024) with 1 by reflexivity.
  lia.
Qed.

Lemma blake3_max_chunk_counter :
  (2 ^ 29 * 1024 + 48 + 1024 - 1) / 1024 - 1 <= 2 ^ 29.
Proof. exact (blake3_counter_aux (2 ^ 29)). Qed.
