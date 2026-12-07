(* A computable model of BLAKE3 (hash, keyed_hash, derive_key), following the
   specification and the reference implementation.  The PRF properties of the
   primitive are assumptions (A3); this file pins the *specification*: the
   constants, the message schedule, the flags, the tree shape and the extended
   output, all checked against the official test vectors in Blake3Vectors.v.

   Words are N (unbounded naturals) with explicit 32-bit masking, so the model
   is executable by vm_compute and needs no word-size library. *)

Require Import List NArith PeanoNat Lia.
Import ListNotations.
Open Scope N_scope.

Definition mask32 : N := 0xFFFFFFFF.

Definition add32 (a b : N) : N := N.land (a + b) mask32.
Definition rot (x : N) (n : N) : N :=
  N.lor (N.shiftr x n) (N.land (N.shiftl x (32 - n)) mask32).

Definition IV : list N :=
  [0x6A09E667; 0xBB67AE85; 0x3C6EF372; 0xA54FF53A;
   0x510E527F; 0x9B05688C; 0x1F83D9AB; 0x5BE0CD19].

Definition MSG_PERMUTATION : list nat :=
  [2%nat; 6%nat; 3%nat; 10%nat; 7%nat; 0%nat; 4%nat; 13%nat;
   1%nat; 11%nat; 12%nat; 5%nat; 9%nat; 14%nat; 15%nat; 8%nat].

Definition CHUNK_START : N := 1.
Definition CHUNK_END : N := 2.
Definition PARENT : N := 4.
Definition ROOT : N := 8.
Definition KEYED_HASH : N := 16.
Definition DERIVE_KEY_CONTEXT : N := 32.
Definition DERIVE_KEY_MATERIAL : N := 64.

Definition CHUNK_LEN : nat := 1024%nat.
Definition BLOCK_LEN : nat := 64%nat.

Definition nthw (l : list N) (i : nat) : N := nth i l 0%N.
Fixpoint setw (l : list N) (i : nat) (v : N) : list N :=
  match l, i with
  | [], _ => l
  | _ :: tl, 0%nat => v :: tl
  | x :: tl, S j => x :: setw tl j v
  end.

(* The mixing function on four positions of the 16-word state. *)
Definition g (s : list N) (a b c d : nat) (mx my : N) : list N :=
  let sa := add32 (add32 (nthw s a) (nthw s b)) mx in
  let sd := rot (N.lxor (nthw s d) sa) 16 in
  let sc := add32 (nthw s c) sd in
  let sb := rot (N.lxor (nthw s b) sc) 12 in
  let sa' := add32 (add32 sa sb) my in
  let sd' := rot (N.lxor sd sa') 8 in
  let sc' := add32 sc sd' in
  let sb' := rot (N.lxor sb sc') 7 in
  setw (setw (setw (setw s a sa') b sb') c sc') d sd'.

Definition round (s m : list N) : list N :=
  let s := g s 0 4 8 12 (nthw m 0) (nthw m 1) in
  let s := g s 1 5 9 13 (nthw m 2) (nthw m 3) in
  let s := g s 2 6 10 14 (nthw m 4) (nthw m 5) in
  let s := g s 3 7 11 15 (nthw m 6) (nthw m 7) in
  let s := g s 0 5 10 15 (nthw m 8) (nthw m 9) in
  let s := g s 1 6 11 12 (nthw m 10) (nthw m 11) in
  let s := g s 2 7 8 13 (nthw m 12) (nthw m 13) in
  g s 3 4 9 14 (nthw m 14) (nthw m 15).

Definition permute (m : list N) : list N :=
  map (fun i => nthw m i) MSG_PERMUTATION.

Fixpoint rounds (k : nat) (s m : list N) : list N :=
  match k with
  | 0%nat => s
  | S k' => rounds k' (round s m) (permute m)
  end.

Definition compress (cv block : list N) (counter blen flags : N) : list N :=
  let s0 := cv ++ [nthw IV 0; nthw IV 1; nthw IV 2; nthw IV 3;
                   N.land counter mask32; N.shiftr counter 32; blen; flags] in
  let s := rounds 7 s0 block in
  map (fun i => N.lxor (nthw s i) (nthw s (i + 8))) (seq 0 8)
  ++ map (fun i => N.lxor (nthw s (i + 8)) (nthw cv i)) (seq 0 8).

Definition first8 (l : list N) : list N := firstn 8 l.

(* Little-endian byte/word conversions. *)
Definition word_of_bytes (bs : list N) : N :=
  let fix go (bs : list N) (k : nat) : N :=
    match bs with
    | [] => 0%N
    | b :: tl => N.lor (N.shiftl b (8 * N.of_nat k)) (go tl (S k))
    end in
  go bs 0%nat.

Definition bytes_of_word (w : N) : list N :=
  [N.land w 0xFF; N.land (N.shiftr w 8) 0xFF;
   N.land (N.shiftr w 16) 0xFF; N.land (N.shiftr w 24) 0xFF].

Definition groups (n : nat) (l : list N) : list (list N) :=
  let fix go (fuel : nat) (l : list N) : list (list N) :=
    match fuel, l with
    | 0%nat, _ => []
    | S _, [] => []
    | S f, _ => firstn n l :: go f (skipn n l)
    end in
  go (length l) l.

Definition words_of_block (bs : list N) : list N :=
  let bs := bs ++ repeat 0 (BLOCK_LEN - length bs) in
  map word_of_bytes (firstn 16 (groups 4 bs)).

Definition block_bytes (ws : list N) : list N :=
  concat (map bytes_of_word (firstn 16 ws)).

(* An Output: the state just before the final compression, which can yield
   either a chaining value (no ROOT) or the root output stream (ROOT). *)
Record output := {
  o_cv : list N;
  o_block : list N;
  o_counter : N;
  o_blen : N;
  o_flags : N
}.

Definition output_cv (o : output) : list N :=
  first8 (compress (o_cv o) (o_block o) (o_counter o) (o_blen o) (o_flags o)).

(* One chunk: the first blocks are compressed into the chaining value; the
   last block is kept as the output block.  An empty chunk has one empty
   output block (block_len 0). *)
Definition chunk_output (key : list N) (flags counter : N) (bs : list N) : output :=
  let nblocks := Nat.max 1 ((length bs + BLOCK_LEN - 1) / BLOCK_LEN) in
  let fix go (fuel : nat) (k : nat) (cv : list N) (bs : list N) : output :=
    let blk := firstn BLOCK_LEN bs in
    let rest := skipn BLOCK_LEN bs in
    let startf := if Nat.eqb k 0 then CHUNK_START else 0%N in
    if Nat.eqb (k + 1) nblocks then
      {| o_cv := cv;
         o_block := words_of_block blk;
         o_counter := counter;
         o_blen := N.of_nat (length blk);
         o_flags := N.lor flags (N.lor startf CHUNK_END) |}
    else
      match fuel with
      | 0%nat => (* unreachable: fuel starts at nblocks and k+1 < nblocks *) {| o_cv := cv; o_block := []; o_counter := counter; o_blen := 0%N; o_flags := flags |}
      | S f => go f (S k) (first8 (compress cv (words_of_block blk) counter
                                            (N.of_nat BLOCK_LEN) (N.lor flags startf))) rest
      end
  in go nblocks 0%nat key bs.

Definition parent_output (l r key : list N) (flags : N) : output :=
  {| o_cv := key;
     o_block := l ++ r;
     o_counter := 0;
     o_blen := N.of_nat BLOCK_LEN;
     o_flags := N.lor flags PARENT |}.

Definition nchunks (bs : list N) : nat :=
  Nat.max 1 ((length bs + CHUNK_LEN - 1) / CHUNK_LEN).

(* Largest power of two strictly below n (n >= 2): the BLAKE3 left-subtree
   size.  A structural log2, so the definition stays cheap to check. *)
Definition pow2 (k : nat) : nat :=
  let fix go (k : nat) (acc : nat) : nat :=
    match k with 0%nat => acc | S j => go j (Nat.mul 2 acc) end in
  go k 1%nat.

(* Largest power of two strictly below n (n >= 2), by doubling from 1 while
   the next power stays below n.  Fuel is n, so the recursion is structural
   and cheap to check. *)
Definition largest_pow2_lt (n : nat) : nat :=
  let fix go (fuel : nat) (m : nat) : nat :=
    match fuel with
    | 0%nat => m
    | S f => if Nat.ltb (Nat.mul 2 m) n then go f (Nat.mul 2 m) else m
    end in
  go n 1%nat.

Definition tree (key : list N) (flags : N) (bs : list N) : output :=
  let fix go (fuel : nat) (counter : N) (bs : list N) : output :=
    match fuel with
    | 0%nat => chunk_output key flags counter bs
    | S f =>
      if Nat.leb (nchunks bs) 1 then chunk_output key flags counter bs
      else
        let lc := largest_pow2_lt (nchunks bs) in
        let lb := Nat.mul lc CHUNK_LEN in
        let lo := go f counter (firstn lb bs) in
        let ro := go f (N.add counter (N.of_nat lc)) (skipn lb bs) in
        parent_output (output_cv lo) (output_cv ro) key flags
    end in
  go (length bs) 0%N bs.

(* The root output stream: block j is compressed with counter j and ROOT. *)
Definition root_block (o : output) (j : nat) : list N :=
  block_bytes (compress (o_cv o) (o_block o) (N.of_nat j) (o_blen o)
                        (N.lor (o_flags o) ROOT)).

Definition root_bytes (o : output) (k : nat) : list N :=
  firstn k (concat (map (root_block o) (seq 0 ((k + BLOCK_LEN - 1) / BLOCK_LEN)))).

Definition hash_bytes (bs : list N) (k : nat) : list N :=
  root_bytes (tree IV 0 bs) k.

Definition words_of_key (key : list N) : list N :=
  map word_of_bytes (firstn 8 (groups 4 (key ++ repeat 0 (32 - length key)))).

Definition keyed_hash_bytes (key bs : list N) (k : nat) : list N :=
  root_bytes (tree (words_of_key key) KEYED_HASH bs) k.

Definition derive_key_bytes (ctx bs : list N) (k : nat) : list N :=
  let ck := root_bytes (tree IV DERIVE_KEY_CONTEXT ctx) 32 in
  root_bytes (tree (words_of_key ck) DERIVE_KEY_MATERIAL bs) k.
