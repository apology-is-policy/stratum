---- MODULE roster_two_tried ----
(***************************************************************************)
(* roster_two.tla's cut remove with one before it, which a device missed. *)
(* A pool of four removed device 4 (2, 3) while device 2 was out; its      *)
(* remove of device 3 was cut, the final (gen 5, tree 3, roster {1, 2}) on *)
(* device 1 alone. The three then had a claim acknowledged at 5 on devices *)
(* 2 and 3, which freed tree 3, its level at 4 on device 2 first. Only     *)
(* opens from here, with device 2's slots of 4 and 5 and device 1's of 4   *)
(* and 6 each readable or not (Damaged; torn, no read failing, so both     *)
(* scans pass).                                                            *)
(*                                                                         *)
(* Device 3 gone and device 2's slots of 4 and 5 damaged, the newest       *)
(* device 2 shows is gen 1 with the roster of four, and device 1's is the  *)
(* final: no handle's newest carries the three, whose pool it is. Their    *)
(* reservation at 4, under the final on device 1, does; so their pick has  *)
(* to be asked for too (Tries), or nothing refuses and the two mount the   *)
(* freed tree (roster_two_tried_buggy; review ex r5 P2-2).                 *)
(***************************************************************************)
EXTENDS roster

ASSUME /\ Old = {1, 2, 3, 4} /\ New = {} /\ MaxAdds = 0
       /\ MaxCommits = 0 /\ MaxRemoves = 0 /\ MaxGen >= 6
       /\ MaxHid = 0 /\ MaxTorn = 0

Used == 6
Three == {1, 2, 3}
TriedMaxC == Used + 2 * MaxOpens
TriedMaxT == 3

TriedRing == [d \in Dev |-> [g \in 1..MaxGen |->
                CASE g = 1                      -> 1
                  [] g \in {2, 3}               -> IF d = 2 THEN 0 ELSE g
                  [] g = 4 /\ d # 4             -> 4
                  [] g = 5 /\ d = 1             -> 5
                  [] g = 5 /\ d \in {2, 3}      -> 6
                  [] OTHER                      -> 0]]

Damaged == { <<2, 4>>, <<2, 5>>, <<1, 4>>, <<1, 6>> }

TriedInit ==
    /\ \E H \in SUBSET Damaged :
          ring = [d \in Dev |-> [g \in 1..MaxGen |->
                     IF <<d, g>> \in H THEN MaxC + 1 + TriedRing[d][g]
                     ELSE TriedRing[d][g]]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c < 3 -> Old
                                      [] c \in {3, 4, 6} -> Three
                                      [] c = 5 -> {1, 2}
                                      [] OTHER -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c < 3 -> 1
                                    [] c \in {3, 4, 6} -> 2
                                    [] c = 5 -> 3
                                    [] OTHER -> 0]
    /\ next_c = Used + 1 /\ next_t = 4
    /\ phase = "Down" /\ s_roster = Three /\ s_next = Three /\ s_auth = 5
    /\ s_tree = 2 /\ s_gen = 5 /\ s_c = Used /\ s_fc = Used
    /\ added = {} /\ adds = 0 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 5 /\ pub_c = 6 /\ damaged = {1, 3}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

TriedSpec == TriedInit /\ [][Next]_vars

=============================================================================
