---- MODULE roster_cutrm ----
(***************************************************************************)
(* roster.tla from a pool whose remove crashed: the last of the Old devices *)
(* was leaving, and the remove's final (gen 3, tree 2, the roster without   *)
(* it) reached devices 1 and 2. With CutClaim the old roster's open has     *)
(* crashed too, its claim, gen 3 and tree 1, over device 1's final alone.   *)
(*                                                                         *)
(* OPEN-BUGS (ex), review r2 P2-1. The device that leaves is read and holds *)
(* no claim, and to the new roster's pick it was an unknown vote. Six       *)
(* devices, two of 3, 4 and 5 gone: the old roster's pick took the final,   *)
(* the only content its votes allow, and the new roster's the claim, a tie: *)
(* neither its own, and no roster answered (CutFinal). Five, two gone: the  *)
(* old roster answered, and the new one, short of its quorum, refused the   *)
(* scan by the final (CutPast). Seven, three failing: the old roster's pick *)
(* passed over the final and the new one's took it (ScanReadsAll). From     *)
(* roster.tla's own start six devices are out of reach.                     *)
(* No session here commits or changes the roster. MaxFaults is how many     *)
(* devices ever fail: that many for good, or fewer that come and go.        *)
(***************************************************************************)
EXTENDS roster

CONSTANT CutClaim

ASSUME /\ CutClaim \in BOOLEAN
       /\ Old = 1..Cardinality(Old) /\ Cardinality(Old) >= 4 /\ New = {}
       /\ MaxAdds = 0 /\ MaxCommits = 0 /\ MaxRemoves = 1 /\ MaxGen >= 4

Used == IF CutClaim THEN 4 ELSE 3
CutMaxC == Used + 2 * MaxOpens
CutMaxT == 3
Stay == Old \ {Cardinality(Old)}

CutInit ==
    /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                  CASE g < 3                       -> g
                    [] g = 3 /\ d = 1 /\ CutClaim -> 4
                    [] g = 3 /\ d \in {1, 2}      -> 3
                    [] OTHER                       -> 0]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c = 3                -> Stay
                                      [] c \in (1..Used) \ {3} -> Old
                                      [] OTHER                -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c = 3                -> 2
                                    [] c \in (1..Used) \ {3} -> 1
                                    [] OTHER                -> 0]
    /\ next_c = Used + 1 /\ next_t = 3
    /\ phase = "Down" /\ s_roster = Old /\ s_next = Old /\ s_auth = 1
    /\ s_tree = 1 /\ s_gen = 3 /\ s_c = Used /\ s_fc = 3
    /\ added = {} /\ adds = 0 /\ removes = 1 /\ opens = 0 /\ commits = 0
    /\ pub_g = 1 /\ pub_c = 1 /\ damaged = {}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

CutSpec == CutInit /\ [][Next]_vars

=============================================================================
