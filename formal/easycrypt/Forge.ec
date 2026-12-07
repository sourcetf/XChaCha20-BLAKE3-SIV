(* Fresh-tag forgery check in the random-function model, machine-checked in
   EasyCrypt (r2022.04).

   Decryption of a forged (c, t) recomputes m from (c, t) and checks
   F(n, a, m) = t.  When F is a uniformly random function and the point is
   fresh, the check accepts with probability at most the largest atom of the
   tag distribution.  This file proves exactly that per-query fact:

     Pr[Check accepts] = mu1 dtag G.t        (an equality, not a bound)
     Pr[Check accepts] <= mu1 dtag maxt      (the max-mass bound)

   The tag the adversary guesses is held in a global `G.t`, so the result is
   stated for the value the adversary actually chose, not a fixed constant.
   The q-fold union over adaptively chosen queries is proved separately in
   Union.ec; the key-guess route is the A2' primitive assumption and is
   likewise outside this file. *)

require import AllCore Distr.

type tag.

op dtag : tag distr.
axiom dtag_ll : is_lossless dtag.

(* A maximum-mass element, as in the stdlib Birthday theory. *)
op maxt : tag.
axiom maxtP (t : tag) : mu1 dtag t <= mu1 dtag maxt.

(* The adversary's tag guess. *)
module G = {
  var t : tag
}.

(* The random-function check at the guessed tag.  A fresh uniform tag is
   sampled and compared with the guess. *)
module Check = {
  proc main() : bool = {
    var r;

    r <$ dtag;
    return r = G.t;
  }
}.

(* Exact acceptance probability. *)
lemma check_prf_bound :
  phoare [Check.main : true ==> res] = (mu1 dtag G.t).
proof.
  by proc; wp; rnd (fun r => r = G.t).
qed.

(* The per-query acceptance bound used by the union bound: no value of the
   adversary's guess has mass above the maximum. *)
lemma check_prf_le :
  phoare [Check.main : true ==> res] <= (mu1 dtag maxt).
proof.
  conseq check_prf_bound.
  smt(maxtP).
qed.

(* The same statement in probability form, for the record. *)
lemma check_prf_le_pr &m :
  Pr[Check.main() @ &m : res] <= mu1 dtag maxt.
proof.
  byphoare (_: true ==> res) => //=.
  by apply check_prf_le.
qed.

(* The birthday atom for the tag-collision term: two independent uniform tags
   coincide with probability at most the largest atom.  The union over the
   q(q-1)/2 pairs is the counting step, not proved here. *)
module Pair = {
  proc main() : bool = {
    var r;

    G.t <$ dtag;
    r <@ Check.main();
    return r;
  }
}.

lemma pair_collision_le &m : Pr[Pair.main() @ &m : res] <= mu1 dtag maxt.
proof.
  byphoare (_: true ==> res) => //=.
  proc; call (check_prf_le).
  by auto.
qed.
