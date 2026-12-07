(* Multi-query forgery acceptance in the random-function model, machine-checked
   in EasyCrypt (r2022.04).

   The per-query fact established in Forge.ec -- a fresh uniform tag is accepted
   with probability at most the largest atom -- is composed here over q
   adaptively chosen queries.  The adversary calls an oracle once per attempted
   forgery; the oracle samples the fresh function value `r <$ dtag`, compares it
   with the tag the adversary submitted, and accumulates a global accept flag.
   Every query gets an independent fresh sample (the CMT-1/CTR-3 freshness
   condition), so the fundamental lemma -- the stdlib `fel` tactic, used exactly
   as in crypto/Birthday.ec -- bounds the run:

     Pr[any of q queries accepted] <= q * max_mass.

   Adaptivity is real: the oracle returns the comparison bit, so the adversary
   may choose each tag after seeing every previous answer.  The proof first
   bounds the truncated event (accept and at most q queries) and then removes the
   truncation with the query-budget hoare, the same two-step shape as Birthday's
   `pr_Sample_le` / `pr_collision`.

   Assumptions: `dtag` lossless with a maximum atom (the random-function model);
   the adversary makes at most q queries, the standard query budget, supplied
   as `A_bounded`.  No termination or losslessness is assumed of the adversary:
   non-terminating runs contribute zero to the event probability.

   Not here, and not claimed: the numeric specializations (2^-256 / 2^-520) or
   the sum of the two per-query acceptance routes (the key-guess route is A2').
   The tag-collision birthday is the generic counting proved in Collision.ec;
   this file removes the adaptive union step itself, and the PRF-to-random-
   function step that puts the tag in this model is A3. *)

require import AllCore Distr List.
require import StdRing StdOrder StdBigop FelTactic.
(*---*) import RField IntOrder RealOrder.
(*---*) import Bigreal.BRA.

op q : { int | 0 <= q } as ge0_q.

type tag.

op dtag : tag distr.
axiom dtag_ll : is_lossless dtag.

(* A maximum-mass element, as in the stdlib Birthday theory. *)
op maxt : tag.
axiom maxtP (t : tag) : mu1 dtag t <= mu1 dtag maxt.

module type OO = { proc query(_ : tag) : bool }.
module type OAdv (O : OO) = { proc run() : unit }.

(* One attempted forgery per call: sample the fresh function value and compare
   it with the submitted tag. *)
module Dec = {
  var b : bool
  var c : int

  proc init() : unit = {
    b <- false;
    c <- 0;
  }

  proc query(t : tag) : bool = {
    var r;

    r <$ dtag;
    b <- b || (r = t);
    c <- c + 1;
    return r = t;
  }
}.

module Game (A : OAdv) = {
  proc main() : bool = {
    Dec.init();
    A(Dec).run();
    return Dec.b;
  }
}.

section.
  declare module A <: OAdv {-Dec}.

  (* Truncated event: the run accepts and the budget is not exceeded.  `fel`
     charges one maximum atom per query. *)
  lemma union_le &m :
    Pr[Game(A).main() @ &m : Dec.b /\ Dec.c <= q] <= q%r * mu1 dtag maxt.
  proof.
    fel 1 Dec.c (fun x => mu1 dtag maxt) q Dec.b []=> //.
    + rewrite (sumri_const (mu1 dtag maxt) 0 q).
      + exact ge0_q.
      by rewrite subr0 RField.intmulr mulrC.
    + by inline*; auto.
    + proc; wp; rnd; skip => // />.
      move=> &hr _ _ nb.
      by exact (maxtP t{hr}).
    by move=> c; proc; auto => /#.
  qed.

  (* The usual query budget: at most q queries are made. *)
  declare axiom A_bounded : hoare [A(Dec).run : Dec.c = 0 ==> Dec.c <= q].

  local lemma union_le_untruncated &m :
    Pr[Game(A).main() @ &m : Dec.b] =
    Pr[Game(A).main() @ &m : Dec.b /\ Dec.c <= q].
  proof.
    byequiv (_: ={glob A} ==> ={Dec.b} /\ Dec.c{2} <= q)=> //=.
    conseq (_: _ ==> ={Dec.b}) _ (_: _ ==> Dec.c <= q)=> //=; 2:by sim.
    by proc; call A_bounded; inline *; auto.
  qed.

  (* The q-query union bound: adaptive, no truncation left. *)
  lemma forgery_union &m :
    Pr[Game(A).main() @ &m : Dec.b] <= q%r * mu1 dtag maxt.
  proof. by rewrite (union_le_untruncated &m); apply (union_le &m). qed.
end section.
