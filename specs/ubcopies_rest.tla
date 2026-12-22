---- MODULE ubcopies_rest ----
(***************************************************************************)
(* ubcopies.tla from a pool at rest whose slots of the next gen do not     *)
(* read, as writes that failed a lap of the ring ago left them (OPEN-BUGS  *)
(* (fa)): on both devices of a pool of two, on one of a pool of three that *)
(* may be without another. No process has the pool. A commit may have been *)
(* acknowledged there for all an open can read, and before (fa) each       *)
(* refused, for good. Now the open passes over that gen and claims it and  *)
(* the one after, and whatever a cut leaves of the two claims' copies the  *)
(* next open answers: also where that open did without the device whose    *)
(* slot is torn, and the next one has it but not the one that was written. *)
(*                                                                         *)
(* No slot is damaged once it was written here. What needs the second claim*)
(* does (quorum_rest_oneclaim_buggy, roster_rest_oneclaim_buggy).          *)
(***************************************************************************)
EXTENDS ubcopies

ASSUME N \in {2, 3}

RestInit ==
    /\ \E d \in Dev :
         LET torn == IF N = 2 THEN Dev ELSE {d}
             At(e, g) == IF g = 1 /\ e \in torn THEN Torn ELSE Start(e, 0, g)
         IN  disk = [e \in Dev |->
                       [c |-> [g \in Gen |-> [i \in Copy |-> At(e, g)]],
                        m |-> [g \in Gen |-> [i \in Copy |-> {At(e, g)}]],
                        y |-> {}]]
    /\ faults = [n |-> 0, dev |-> 0]
    /\ at = Down
    /\ pub = [gen |-> 0, tree |-> 0]
    /\ freed = {}
    /\ opens = 0 /\ commits = 0

RestSpec == RestInit /\ [][Next]_vars

=============================================================================
