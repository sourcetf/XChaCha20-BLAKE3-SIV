(* PRF => collision resistance, with the birthday bound, machine-checked in
   EasyCrypt (r2022.04).

   The collision game runs an adversary against an oracle that answers at a
   keyed function's points and appends every answer to a log; the bad event is
   `!uniq log`, i.e. some two answers coincide.  It is a slight
   over-approximation of "two distinct inputs share an output" (a repeated
   query also triggers it), which only makes the bound more conservative: the
   true collision event implies it.  The adversary's query count is bounded by
   `q` (the usual budget, supplied as a hoare).

   Two facts are proved:

     * the ideal world (fresh uniform answers) collides with probability at most
       `q(q-1)/2 * max_mass`, by the fundamental lemma (`fel`, exactly as in the
       stdlib `crypto/Birthday.ec`);
     * the real world (a PRF) differs from the ideal world by exactly the PRF
       advantage of the reduction that returns the flag, so

         Pr[!uniq log(PRF)] <= q(q-1)/2 * max_mass + Adv_PRF(reduction).

   This is L1.3's "PRF => collision resistance" joint, with the birthday term
   explicit.  The random world is the lazy sampler `Sim`; it is a random
   function on distinct queries, which is the shape every construction use has
   (fresh points / distinct counters).  For a repeated query it re-samples, so
   the bound stays valid but is conservative for that over-event. *)

require import AllCore Distr List Mu_mem SmtMap.
require import StdRing StdOrder StdBigop FelTactic.
(*---*) import RField IntOrder RealOrder.
(*---*) import Bigreal.BRA.

op q : { int | 0 <= q } as ge0_q.

type key.
type input.
type output.

op dkey : key distr.
axiom dkey_ll : is_lossless dkey.

op dout : output distr.
axiom dout_ll : is_lossless dout.

op f : key -> input -> output.

(* A maximum-mass element, as in the stdlib Birthday theory. *)
op maxo : output.
axiom maxoP (y : output) : mu1 dout y <= mu1 dout maxo.

module type OI = {
  proc init() : unit
  proc query(_ : input) : output
}.

module type QO = {
  proc query(_ : input) : output
}.

module type Dist (F : OI) = {
  proc guess() : bool
}.

module type Adv (L : QO) = {
  proc run() : unit
}.

(* The real world: a keyed function. *)
module PRF = {
  var k : key

  proc init() : unit = { k <$ dkey; }

  proc query(x : input) : output = { return f k x; }
}.

(* The ideal world: fresh uniform answers (a random function on distinct
   queries; the applications only query fresh points). *)
module Sim = {
  proc init() : unit = {}
  proc query(x : input) : output = { var y; y <$ dout; return y; }
}.

(* The logging oracle the adversary sees. *)
module Log (O : OI) = {
  var l : output list

  proc init() : unit = { O.init(); l <- []; }

  proc query(x : input) : output = {
    var y;

    y <@ O.query(x);
    l <- y :: l;
    return y;
  }
}.

module Game (A : Adv) (O : OI) = {
  proc main() : unit = {
    Log(O).init();
    A(Log(O)).run();
  }
}.

(* The PRF distinguisher built from the collision adversary. *)
module D (A : Adv) (F : OI) = {
  proc guess() : bool = {
    Log(F).init();
    A(Log(F)).run();
    return !uniq Log.l;
  }
}.

module PRFGame (D : Dist) (F : OI) = {
  proc main() : bool = {
    var b;

    b <@ D(F).guess();
    return b;
  }
}.

section.
  declare module A <: Adv {-PRF, -Sim, -Log}.

  (* The standard query budget. *)
  declare axiom A_bounded :
    hoare [A(Log(Sim)).run : Log.l = [] ==> size Log.l <= q].

  (* Ideal birthday bound, Birthday's `fel` proof with this file's names. *)
  lemma sim_birthday &m :
    Pr[Game(A,Sim).main() @ &m : !uniq Log.l /\ size Log.l <= q]
    <= (q*(q-1))%r/2%r * mu1 dout maxo.
  proof.
    fel 1 (size Log.l) (fun x => x%r * mu1 dout maxo) q (!uniq Log.l) []=> //.
    + by rewrite -mulr_suml Bigreal.sumidE 1:ge0_q.
    + by inline*; auto.
    + proc; inline Sim.query; wp; rnd (mem Log.l); wp; skip => // /> &hr H.
      move=> _ Huniq.
      apply (Mu_mem.mu_mem_le_size Log.l{hr} dout (mu1 dout maxo)).
      by move=> z _; apply maxoP.
    + by move=> c; proc; inline Sim.query; auto => /#.
  qed.

  (* Remove the truncation using the budget. *)
  local lemma sim_aux &m :
    Pr[Game(A,Sim).main() @ &m : !uniq Log.l] =
    Pr[Game(A,Sim).main() @ &m : !uniq Log.l /\ size Log.l <= q].
  proof.
    byequiv (_: ={glob A} ==> ={Log.l} /\ size Log.l{2} <= q)=> //=.
    conseq (_: _ ==> ={Log.l}) _
           (_: _ ==> size Log.l <= q)=> //=; 2:by sim.
    by proc; call A_bounded; inline *; auto.
  qed.

  lemma sim_bound &m :
    Pr[Game(A,Sim).main() @ &m : !uniq Log.l]
    <= (q*(q-1))%r/2%r * mu1 dout maxo.
  proof. by rewrite (sim_aux &m); apply (sim_birthday &m). qed.

  (* Exact code equivalences: the game's log event is the distinguisher's
     event. *)
  lemma game_real &m :
    Pr[Game(A,PRF).main() @ &m : !uniq Log.l] =
    Pr[PRFGame(D(A),PRF).main() @ &m : !uniq Log.l].
  proof. by byequiv => //; proc *; inline *; sim. qed.

  lemma game_ideal &m :
    Pr[Game(A,Sim).main() @ &m : !uniq Log.l] =
    Pr[PRFGame(D(A),Sim).main() @ &m : !uniq Log.l].
  proof. by byequiv => //; proc *; inline *; sim. qed.

  (* The reduction: real collisions <= ideal birthday + PRF advantage. *)
  lemma prf_collision_bound &m :
    Pr[Game(A,PRF).main() @ &m : !uniq Log.l] <=
    (q*(q-1))%r/2%r * mu1 dout maxo
    + `|Pr[PRFGame(D(A),PRF).main() @ &m : !uniq Log.l]
        - Pr[PRFGame(D(A),Sim).main() @ &m : !uniq Log.l]|.
  proof.
    have h1 := game_real &m.
    have h2 := game_ideal &m.
    have hs := sim_bound &m.
    rewrite h1.
    have hle :
      Pr[PRFGame(D(A),PRF).main() @ &m : !uniq Log.l] <=
      Pr[PRFGame(D(A),Sim).main() @ &m : !uniq Log.l]
      + `|Pr[PRFGame(D(A),PRF).main() @ &m : !uniq Log.l]
          - Pr[PRFGame(D(A),Sim).main() @ &m : !uniq Log.l]|
      by smt().
    have hsim :
      Pr[PRFGame(D(A),Sim).main() @ &m : !uniq Log.l]
      <= (q*(q-1))%r/2%r * mu1 dout maxo
      by rewrite -(h2); exact hs.
    by smt().
  qed.
end section.
