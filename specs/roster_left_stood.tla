---- MODULE roster_left_stood ----
(***************************************************************************)
(* roster.tla from a pool of four that removed device 4 (2, 3) and then    *)
(* device 3 (4, 5) and closed: at rest at 5 on devices 1 and 2 of {1, 2},  *)
(* the second remove's final on both, a slot of gen 6 on one of them       *)
(* damaged (Damaged), which nothing was written to.                        *)
(*                                                                         *)
(* The three are still named under the final, by their reservation at 4,   *)
(* and their pick refuses where device 3 is not handed in: that device and *)
(* the damaged slot could hold a commit of theirs at 6. They have none:    *)
(* a quorum of {1, 2} holds the final, so each quorum of the three has a   *)
(* device that does. LeftAnswers: the scan answers whatever is handed in   *)
(* beside the two. Named under a final its quorum holds, every open of the *)
(* two with device 4 refused for good (roster_left_stood_buggy; review ex  *)
(* r5 P2-3).                                                               *)
(***************************************************************************)
EXTENDS roster

ASSUME /\ Old = {1, 2, 3, 4} /\ New = {} /\ MaxAdds = 0 /\ MaxRemoves = 0
       /\ MaxCommits = 0 /\ MaxGen >= 7 /\ MaxHid = 0 /\ MaxTorn = 0

Pair == {1, 2}
Used == 5
StoodMaxC == Used + 2 * MaxOpens
StoodMaxT == 3

StoodRing == [d \in Dev |-> [g \in 1..MaxGen |->
                IF g > 5 \/ (d = 4 /\ g > 3) THEN 0 ELSE g]]

Damaged == { <<1, 6>>, <<2, 6>> }

StoodInit ==
    /\ \E H \in SUBSET Damaged :
          /\ Cardinality(H) <= 1
          /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                        IF <<d, g>> \in H THEN MaxC + 1 + StoodRing[d][g]
                        ELSE StoodRing[d][g]]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c < 3 -> Old
                                      [] c \in {3, 4} -> {1, 2, 3}
                                      [] c = 5 -> Pair
                                      [] OTHER -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c < 3 -> 1
                                    [] c \in {3, 4} -> 2
                                    [] c = 5 -> 3
                                    [] OTHER -> 0]
    /\ next_c = Used + 1 /\ next_t = 4
    /\ phase = "Down" /\ s_roster = Pair /\ s_next = Pair /\ s_auth = 5
    /\ s_tree = 3 /\ s_gen = 5 /\ s_c = Used /\ s_fc = Used
    /\ added = {} /\ adds = 0 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 5 /\ pub_c = Used /\ damaged = {1, 2}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

StoodSpec == StoodInit /\ [][Next]_vars

LeftAnswers ==
    opens = 0 => \A H \in SUBSET Dev : Pair \subseteq H => Answer(H) # {}

=============================================================================
