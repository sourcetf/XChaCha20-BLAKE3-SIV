(* SIV/DAE core, machine-checked in EasyCrypt (r2022.04).

   Scope (also stated in README.md of this directory):
   * deterministic correctness: `dec` after `enc` returns the plaintext;
   * the perfect commitment core of CMT-1: the recovered plaintext is fixed by
     `(k,n,c,t)` because the keystream is a function of `(k,n,t)` and cannot
     depend on the AAD, so two accepting decryptions of the same `(k,n,c,t)`
     under different AADs return the same message.

   The primitives are uninterpreted (abstract keyed functions).  The
   PRF -> keystream reduction is `Stream.ec`; the fresh-tag bounds are
   `Forge.ec` and `Union.ec`. *)

require import AllCore Distr.

(* ------------------------------------------------------------------ *)
(* Types and the abstract SIV construction.                           *)
(* ------------------------------------------------------------------ *)

type key.
type nonce.
type aad.
type msg.
type tag.

(* Tag: a keyed function of (nonce, aad, message). *)
op f_tag : key -> nonce -> aad -> msg -> tag.
(* Message keystream: a keyed function of (nonce, tag). *)
op f_ks  : key -> nonce -> tag -> msg.

(* The OTP group law on msg (XOR in the construction). *)
op xadd : msg -> msg -> msg.
op xsub : msg -> msg -> msg.

axiom xsubK : forall (x y : msg), xsub (xadd x y) y = x.

op tag_of (k : key) (n : nonce) (a : aad) (m : msg) : tag =
  f_tag k n a m.

op ks_of (k : key) (n : nonce) (t : tag) : msg =
  f_ks k n t.

(* SIV encryption: tag first, then encrypt under the tag-derived keystream. *)
op enc (k : key) (n : nonce) (a : aad) (m : msg) : msg * tag =
  let t = tag_of k n a m in
  (xadd m (ks_of k n t), t).

(* Decryption recovers the message with the tag-derived keystream, then
   re-derives the tag over (n, a, m) and checks. *)
op dec (k : key) (n : nonce) (a : aad) (c : msg) (t : tag) : msg option =
  let m = xsub c (ks_of k n t) in
  if tag_of k n a m = t then Some m else None.

(* ------------------------------------------------------------------ *)
(* Deterministic properties.                                         *)
(* ------------------------------------------------------------------ *)

lemma siv_correct (k : key) (n : nonce) (a : aad) (m : msg) :
  dec k n a (fst (enc k n a m)) (snd (enc k n a m)) = Some m.
proof.
  rewrite /enc /dec /=.
  by rewrite xsubK.
qed.

(* The recovered plaintext does not depend on the AAD: it is fixed by
   (k, n, c, t) because the keystream is.  This is the perfect core of CMT-1. *)
lemma siv_dec_plaintext_fixed (k : key) (n : nonce) (a : aad) (c : msg) (t : tag) (m : msg) :
  dec k n a c t = Some m => m = xsub c (ks_of k n t).
proof.
  by rewrite /dec; smt().
qed.

lemma siv_cmt1 (k : key) (n : nonce) (a1 a2 : aad) (c : msg) (t : tag) (m1 m2 : msg) :
  dec k n a1 c t = Some m1 =>
  dec k n a2 c t = Some m2 =>
  m1 = m2.
proof.
  move=> H1 H2.
  have E1 := siv_dec_plaintext_fixed k n a1 c t m1 H1.
  have E2 := siv_dec_plaintext_fixed k n a2 c t m2 H2.
  by rewrite E1 E2.
qed.
