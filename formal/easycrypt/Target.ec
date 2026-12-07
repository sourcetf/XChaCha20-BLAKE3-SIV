(* PRF => target unpredictability, machine-checked in EasyCrypt (r2022.04).

   An adversary outputs a point and a candidate value; a check procedure
   evaluates the keyed function at that point.  In the ideal world the answer is
   fresh uniform, so the check accepts with probability at most the largest
   atom; in the real world the difference from the ideal world is exactly a PRF
   advantage.  Hence

     Pr[target(PRF)] <= max_mass + Adv_PRF(reduction).

   This is the target half of L1.3 used by the fresh-tag route: hitting a PRF
   output at a point the adversary chose is a target problem, not a collision.
   The game gives the adversary no oracle access; that is the core reduction.
   Oracle access mixes in the multi-query hybrid and is not claimed here. *)

require import AllCore Distr.

type key.
type input.
type output.

op dkey : key distr.
axiom dkey_ll : is_lossless dkey.

op dout : output distr.
axiom dout_ll : is_lossless dout.

op f : key -> input -> output.

op maxo : output.
axiom maxoP (y : output) : mu1 dout y <= mu1 dout maxo.

module type OI = {
  proc init() : unit
  proc query(_ : input) : output
}.

module type AType = {
  proc run() : input * output
}.

module type Dist (F : OI) = {
  proc guess() : bool
}.

module PRF = {
  var k : key

  proc init() : unit = { k <$ dkey; }
  proc query(x : input) : output = { return f k x; }
}.

module Sim = {
  proc init() : unit = {}
  proc query(x : input) : output = { var y; y <$ dout; return y; }
}.

(* The target, held in a global so a `rnd` predicate can name it. *)
module Tgt = { var y : output }.

(* The check at the adversary's point. *)
module Chk (F : OI) = {
  proc main(x : input) : bool = {
    var z;

    z <@ F.query(x);
    return z = Tgt.y;
  }
}.

module D (A : AType) (F : OI) = {
  proc guess() : bool = {
    var x, y, b;

    F.init();
    (x, y) <@ A.run();
    Tgt.y <- y;
    b <@ Chk(F).main(x);
    return b;
  }
}.

module Game (D : Dist) (F : OI) = {
  proc main() : bool = {
    var b;

    b <@ D(F).guess();
    return b;
  }
}.

(* The per-check probability in the ideal world, exactly. *)
lemma chk_sim_eq :
  phoare [Chk(Sim).main : true ==> res] = (mu1 dout Tgt.y).
proof.
  proc; inline Sim.query; wp; rnd (fun z => z = Tgt.y); wp; skip.
  smt().
qed.

(* The max-mass bound used by the reduction. *)
lemma chk_sim_le :
  phoare [Chk(Sim).main : true ==> res] <= (mu1 dout maxo).
proof.
  conseq chk_sim_eq.
  smt(maxoP).
qed.

section.
  declare module A <: AType {-PRF, -Sim, -Chk}.

  (* The whole guess step: the check is the only probabilistic step.  Its
     prefix must only not get in the way -- partial correctness with post
     `true` -- so no termination or losslessness is assumed of the
     adversary. *)
  lemma guess_sim_le :
    phoare [D(A,Sim).guess : true ==> res] <= (mu1 dout maxo).
  proof.
    proc; call (chk_sim_le).
    by auto.
  qed.

  lemma ideal_target &m :
    Pr[Game(D(A),Sim).main() @ &m : res] <= mu1 dout maxo.
  proof.
    byphoare (_: true ==> res) => //=.
    proc; call (guess_sim_le).
    by auto.
  qed.

  lemma target_prf_bound &m :
    Pr[Game(D(A),PRF).main() @ &m : res] <=
    mu1 dout maxo
    + `|Pr[Game(D(A),PRF).main() @ &m : res]
        - Pr[Game(D(A),Sim).main() @ &m : res]|.
  proof.
    have h := ideal_target &m.
    by smt().
  qed.
end section.
