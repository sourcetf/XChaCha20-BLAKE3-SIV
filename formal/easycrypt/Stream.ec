(* Counter-mode stream encryption from a PRF, machine-checked in EasyCrypt
   (r2022.04): the L1.3 joint "counter-mode encryption from a PRF / one-time
   pad with pseudorandom keys".

   The theorem is an *exact* reduction with no probability loss: the CPA
   advantage of the stream scheme (with a fresh counter per query, so the PRF
   is always queried at distinct points) equals the PRF advantage of the
   reduction built here, whose code is the game itself.  The two PRF worlds
   are an uninterpreted keyed function and the usual random-function module.

   The PRF assumption itself (A1/A3) is what remains; this file removes the
   mode-level step. *)

require import AllCore Distr SmtMap.

abstract theory StreamPRF.

type key.
type msg.

(* Key space and message/keystream space; both lossless. *)
op dkey : key distr.
axiom dkey_ll : is_lossless dkey.

op dmsg : msg distr.
axiom dmsg_ll : is_lossless dmsg.

(* The keyed block function, queried at a counter. *)
op block : key -> int -> msg.

(* The OTP group law on msg (XOR in the construction). *)
op xadd : msg -> msg -> msg.

(* ------------------------------------------------------------------ *)
(* PRF and random-function modules, with the conventional interface:   *)
(* the distinguisher is handed the function module and initializes it. *)
(* ------------------------------------------------------------------ *)

module type Function = {
  proc init() : unit
  proc f(_ : int) : msg
}.

module type Oracle = {
  proc f(_ : int) : msg
}.

module type Dist (F : Function) = {
  proc guess() : bool
}.

module PRF = {
  var k : key

  proc init() : unit = {
    k <$ dkey;
  }

  proc f(i : int) : msg = {
    return block k i;
  }
}.

module RF = {
  var m : (int, msg) fmap

  proc init() : unit = {
    m <- empty;
  }

  proc f(i : int) : msg = {
    var r;

    if (i \notin m) {
      r <$ dmsg;
      m.[i] <- r;
    }
    return oget m.[i];
  }
}.

module PRFGame (D : Dist) (F : Function) = {
  proc main() : bool = {
    var b;

    b <@ D(F).guess();
    return b;
  }
}.

(* ------------------------------------------------------------------ *)
(* Stream encryption oracle: a fresh counter per query, so the block   *)
(* function is evaluated at distinct points.                           *)
(* ------------------------------------------------------------------ *)

module type EncOracle = {
  proc f(_ : msg) : msg
}.

module type AdvEnc (O : EncOracle) = {
  proc guess() : bool
}.

module type EncFunction = {
  proc init() : unit
  proc f(_ : msg) : msg
}.

module EncOrcls (F : Function) = {
  var ctr : int

  proc init() : unit = {
    F.init();
    ctr <- 0;
  }

  proc f(m : msg) : msg = {
    var ks;

    ks <@ F.f(ctr);
    ctr <- ctr + 1;
    return xadd m ks;
  }
}.

module EncGame (A : AdvEnc) (G : EncFunction) = {
  proc main() : bool = {
    var b;

    G.init();
    b <@ A(G).guess();
    return b;
  }
}.

(* The reduction: answer the CPA adversary from the PRF oracle. *)
module Red (A : AdvEnc) (F : Function) = {
  proc guess() : bool = {
    var b;

    EncOrcls(F).init();
    b <@ A(EncOrcls(F)).guess();
    return b;
  }
}.

(* ------------------------------------------------------------------ *)
(* Exact code equivalences.  Both sides run: initialize the wrapper,   *)
(* answer the adversary from it, return its bit.                       *)
(* ------------------------------------------------------------------ *)

section Reductions.

  declare module A <: AdvEnc {-PRF, -RF, -EncOrcls, -EncGame, -PRFGame}.

  lemma red_real &m :
    Pr[EncGame(A, EncOrcls(PRF)).main() @ &m : res] =
    Pr[PRFGame(Red(A), PRF).main() @ &m : res].
  proof.
    by byequiv => //; proc *; inline *; sim.
  qed.

  lemma red_rand &m :
    Pr[EncGame(A, EncOrcls(RF)).main() @ &m : res] =
    Pr[PRFGame(Red(A), RF).main() @ &m : res].
  proof.
    by byequiv => //; proc *; inline *; sim.
  qed.

  (* The L1.3 joint, exactly: CPA advantage of the counter-mode stream with
     keyed block function = PRF advantage of the same reduction. *)
  lemma stream_cpa_eq_prf &m :
    `|Pr[EncGame(A, EncOrcls(PRF)).main() @ &m : res] -
      Pr[EncGame(A, EncOrcls(RF)).main() @ &m : res]| =
    `|Pr[PRFGame(Red(A), PRF).main() @ &m : res] -
      Pr[PRFGame(Red(A), RF).main() @ &m : res]|.
  proof.
    by rewrite (red_real &m) (red_rand &m).
  qed.

end section Reductions.

end StreamPRF.
