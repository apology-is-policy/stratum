---- MODULE roster_left ----
(***************************************************************************)
(* roster.tla from a pool of three, device 2 away since its first commit,  *)
(* which has added device 4 and removed device 3 since and committed once  *)
(* more: at rest at 7 on devices 1 and 4 of {1, 2, 4}, and device 3 is gone*)
(* for good. Device 2 is back, showing gen 1 under the three it knew, some of*)
(* its slots around gen 7 torn (Damaged). It names those three, one of them*)
(* gone and one slot of its own not reading: their pick refuses.           *)
(*                                                                         *)
(* That refusal is nothing to the pool: LeftAnswers, the scan of the three *)
(* devices it has answers. Taken to heart because a slot of device 2 does not*)
(* read (NamedHidden), it refused every open for good, one device impaired of*)
(* a pool that can do without one (review ex r5; roster_left_names_buggy). *)
(***************************************************************************)
EXTENDS roster

ASSUME /\ Old = {1, 2, 3} /\ New = {4} /\ MaxAdds = 1 /\ MaxRemoves = 1
       /\ MaxCommits = 0 /\ MaxGen >= 9 /\ MaxHid = 0 /\ MaxTorn = 0

Left == {1, 2, 4}
Used == 7
LeftMaxC == Used + 2 * MaxOpens
LeftMaxT == 5

LeftRing == [d \in Dev |-> [g \in 1..MaxGen |->
               CASE g = 1                       -> IF d = 4 THEN 0 ELSE 1
                 [] d = 2 \/ g > 7              -> 0
                 [] g = 2                       -> IF d = 4 THEN 0 ELSE 2
                 [] g > 5 /\ d = 3              -> 0
                 [] OTHER                       -> g]]

Damaged == { <<2, 6>>, <<2, 7>>, <<2, 8>> }

LeftInit ==
    /\ \E H \in SUBSET Damaged :
          ring = [d \in Dev |-> [g \in 1..MaxGen |->
                     IF <<d, g>> \in H THEN MaxC + 1 + LeftRing[d][g]
                     ELSE LeftRing[d][g]]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c < 3 -> Old
                                      [] c \in {3, 4} -> Dev
                                      [] c \in 5..Used -> Left
                                      [] OTHER -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c < 3 -> 1
                                    [] c \in {3, 4} -> 2
                                    [] c \in {5, 6} -> 3
                                    [] c = 7 -> 4
                                    [] OTHER -> 0]
    /\ next_c = Used + 1 /\ next_t = 5
    /\ phase = "Down" /\ s_roster = Left /\ s_next = Left /\ s_auth = 7
    /\ s_tree = 4 /\ s_gen = 7 /\ s_c = Used /\ s_fc = Used
    /\ added = {4} /\ adds = 1 /\ removes = 1 /\ opens = 0 /\ commits = 0
    /\ pub_g = 7 /\ pub_c = 7 /\ damaged = {1, 2, 3}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

LeftSpec == LeftInit /\ [][Next]_vars

LeftAnswers == opens = 0 => Answer(Left) # {}

=============================================================================
