(* Multi-query forgery acceptance: the adaptive union bound and its PRF lift,
   machine-checked in EasyCrypt (r2022.04).

   The per-query fact of Forge.ec -- a fresh uniform tag is accepted with
   probability at most the largest atom -- is composed here over q adaptively
   chosen queries.  The adversary submits one tag per attempted forgery and
   sees each comparison bit.  The function is evaluated at a fresh point per
   attempt: the oracle's counter stands for that fresh point (the CMT-1/CTR-3
   freshness condition), so the q evaluations are at distinct points.

   Two worlds:

     * the ideal world answers each query with an independent fresh uniform
       tag; the fundamental lemma (the stdlib `fel` tactic, used exactly as in
       crypto/Birthday.ec) bounds the run,

         Pr[any of q queries accepted] <= q * max_mass;

     * the real world evaluates a keyed function at the fresh points; the
       difference from the ideal world is exactly the PRF advantage of the
       reduction that runs the forgery game and returns its accept flag.

   Hence

     Pr[forgery(PRF)] <= q * max_mass + Adv_PRF(reduction).

   The query budget is a hoare assumption on the adversary in the ideal world;
   the real-world term is absorbed by the PRF difference, so no budget is
   needed there.  No termination or losslessness is assumed.

   Not here, and not claimed: the numeric specializations (2^-256 / 2^-520),
   the sum of the two per-query acceptance routes (the key-guess route is
   A2'), and the tag-collision birthday (the generic counting in
   Collision.ec).  The step from this fresh-point model to the construction's
   actual tag is the primitive assumption A3. *)

require import AllCore Distr List.
require import StdRing StdOrder StdBigop FelTactic.
(*---*) import RField IntOrder RealOrder.
(*---*) import Bigreal.BRA.

op q : { int | 0 <= q } as ge0_q.

type key.
type tag.

op dkey : key distr.
axiom dkey_ll : is_lossless dkey.

op dtag : tag distr.
axiom dtag_ll : is_lossless dtag.

(* A maximum-mass element, as in the stdlib Birthday theory. *)
op maxt : tag.
axiom maxtP (t : tag) : mu1 dtag t <= mu1 dtag maxt.

(* The keyed function, evaluated at a fresh point per attempt. *)
op f : key -> int -> tag.

module type FI = {
  proc init() : unit
  proc f(_ : int) : tag
}.

module type OO = { proc query(_ : tag) : bool }.
module type OAdv (O : OO) = { proc run() : unit }.
module type Dist (F : FI) = { proc guess() : bool }.

module PRF = {
  var k : key

  proc init() : unit = { k <$ dkey; }
  proc f(i : int) : tag = { return f k i; }
}.

module Sim = {
  proc init() : unit = {}
  proc f(i : int) : tag = { var y; y <$ dtag; return y; }
}.

(* One attempted forgery per call: evaluate the function at the fresh point
   `ctr`, compare it with the submitted tag, and count the query. *)
module Dec (F : FI) = {
  var b : bool
  var ctr : int

  proc init() : unit = {
    F.init();
    b <- false;
    ctr <- 0;
  }

  proc query(t : tag) : bool = {
    var r;

    r <@ F.f(ctr);
    b <- b || (r = t);
    ctr <- ctr + 1;
    return r = t;
  }
}.

module Game (A : OAdv) (F : FI) = {
  proc main() : bool = {
    Dec(F).init();
    A(Dec(F)).run();
    return Dec.b;
  }
}.

(* The PRF distinguisher built from the forgery adversary: run the game with
   the supplied function and return the accept flag. *)
module D (A : OAdv) (F : FI) = {
  proc guess() : bool = {
    Dec(F).init();
    A(Dec(F)).run();
    return Dec.b;
  }
}.

module PRFGame (D : Dist) (F : FI) = {
  proc main() : bool = {
    var b;

    b <@ D(F).guess();
    return b;
  }
}.

section.
  declare module A <: OAdv {-Dec, -PRF, -Sim}.

  (* Truncated event in the ideal world: the run accepts and the budget is not
     exceeded.  `fel` charges one maximum atom per query. *)
  lemma union_le &m :
    Pr[Game(A,Sim).main() @ &m : Dec.b /\ Dec.ctr <= q] <= q%r * mu1 dtag maxt.
  proof.
    fel 1 Dec.ctr (fun x => mu1 dtag maxt) q Dec.b []=> //.
    + rewrite (sumri_const (mu1 dtag maxt) 0 q).
      + exact ge0_q.
      by rewrite subr0 RField.intmulr mulrC.
    + by inline*; auto.
    + proc; inline Sim.f; wp; rnd; wp; skip => // />.
      move=> &hr _ _ nb.
      by exact (maxtP t{hr}).
    by move=> c; proc; inline Sim.f; auto => /#.
  qed.

  (* The usual query budget: at most q queries are made. *)
  declare axiom A_bounded : hoare [A(Dec(Sim)).run : Dec.ctr = 0 ==> Dec.ctr <= q].

  local lemma union_le_untruncated &m :
    Pr[Game(A,Sim).main() @ &m : Dec.b] =
    Pr[Game(A,Sim).main() @ &m : Dec.b /\ Dec.ctr <= q].
  proof.
    byequiv (_: ={glob A} ==> ={Dec.b} /\ Dec.ctr{2} <= q)=> //=.
    conseq (_: _ ==> ={Dec.b}) _ (_: _ ==> Dec.ctr <= q)=> //=; 2:by sim.
    by proc; call A_bounded; inline *; auto.
  qed.

  (* The q-query union bound: adaptive, no truncation left. *)
  lemma forgery_union &m :
    Pr[Game(A,Sim).main() @ &m : Dec.b] <= q%r * mu1 dtag maxt.
  proof. by rewrite (union_le_untruncated &m); apply (union_le &m). qed.

  (* Exact code equivalences: the game's accept flag is the distinguisher's
     output. *)
  lemma game_real &m :
    Pr[Game(A,PRF).main() @ &m : Dec.b] =
    Pr[PRFGame(D(A),PRF).main() @ &m : Dec.b].
  proof. by byequiv => //; proc *; inline *; sim. qed.

  lemma game_ideal &m :
    Pr[Game(A,Sim).main() @ &m : Dec.b] =
    Pr[PRFGame(D(A),Sim).main() @ &m : Dec.b].
  proof. by byequiv => //; proc *; inline *; sim. qed.

  (* Real-world forgery: the ideal union bound plus the PRF advantage of the
     reduction.  This is the fresh-tag route lifted from the random-function
     model to the PRF, with the q * max_mass term explicit. *)
  lemma forgery_prf_bound &m :
    Pr[Game(A,PRF).main() @ &m : Dec.b] <=
    q%r * mu1 dtag maxt
    + `|Pr[PRFGame(D(A),PRF).main() @ &m : Dec.b]
        - Pr[PRFGame(D(A),Sim).main() @ &m : Dec.b]|.
  proof.
    have h1 := game_real &m.
    have h2 := game_ideal &m.
    have hs := forgery_union &m.
    rewrite h1.
    have hle :
      Pr[PRFGame(D(A),PRF).main() @ &m : Dec.b] <=
      Pr[PRFGame(D(A),Sim).main() @ &m : Dec.b]
      + `|Pr[PRFGame(D(A),PRF).main() @ &m : Dec.b]
          - Pr[PRFGame(D(A),Sim).main() @ &m : Dec.b]|
      by smt().
    have hsim :
      Pr[PRFGame(D(A),Sim).main() @ &m : Dec.b]
      <= q%r * mu1 dtag maxt
      by rewrite -(h2); exact hs.
    by smt().
  qed.
end section.
