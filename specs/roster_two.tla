---- MODULE roster_two ----
(***************************************************************************)
(* roster.tla from a pool of three whose remove of device 3 was cut, its   *)
(* final (gen 3, tree 2, roster {1, 2}) on device 1 alone. The three then  *)
(* had a claim acknowledged at 3 on devices 2 and 3, which freed tree 2,   *)
(* and their next reservation, at 4, reached device 2 alone. Only opens    *)
(* from here, with device 2's slots of 2, 3 and 4 and device 1's of 2 and  *)
(* 4 each readable or not (Damaged; torn, no read failing, so both scans   *)
(* pass).                                                                  *)
(*                                                                         *)
(* A roster of two tolerates no slot unread and vote 213's rule is not     *)
(* asked of it (Unsure): within one roster no open there leaves an older   *)
(* claim above a freed tree. Here one did, over two. While device 2's      *)
(* reservation at 4 reads, the pick of {1, 2} finds it possible for the    *)
(* three and refuses; its slots of 3 and 4 hidden, that pick takes the     *)
(* freed tree. What refuses it is the scan over the open's handles         *)
(* (PlainChecks): the three's own pick refuses, device 3 gone, and what it *)
(* could not read may be a commit of theirs (Poison). Device 2's slot of 2 *)
(* hidden too it shows gen 1, two below the final: what says that the pool *)
(* was the three's until then is their reservation at 2 under the final on *)
(* device 1 (NamedNear; review ex r4 P2-3). With that slot hidden too      *)
(* nothing shows whose the gen under the final was, and the scan refuses   *)
(* (Unsaid).                                                               *)
(***************************************************************************)
EXTENDS roster

ASSUME /\ Old = {1, 2, 3} /\ New = {} /\ MaxAdds = 0
       /\ MaxCommits = 0 /\ MaxRemoves = 0 /\ MaxGen >= 6
       /\ MaxHid = 0 /\ MaxTorn = 0

Used == 5
TwoMaxC == Used + 2 * MaxOpens
TwoMaxT == 3

TwoRing == [d \in Dev |-> [g \in 1..MaxGen |->
              CASE g < 3            -> g
                [] g = 3            -> IF d = 1 THEN 3 ELSE 4
                [] g = 4 /\ d = 2   -> 5
                [] OTHER            -> 0]]

Damaged == { <<2, 2>>, <<2, 3>>, <<2, 4>>, <<1, 2>>, <<1, 4>> }

TwoInit ==
    /\ \E H \in SUBSET Damaged :
          ring = [d \in Dev |-> [g \in 1..MaxGen |->
                     IF <<d, g>> \in H THEN MaxC + 1 + TwoRing[d][g]
                     ELSE TwoRing[d][g]]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c = 3 -> {1, 2}
                                      [] c \in (1..Used) \ {3} -> Old
                                      [] OTHER -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c = 3 -> 2
                                    [] c \in (1..Used) \ {3} -> 1
                                    [] OTHER -> 0]
    /\ next_c = Used + 1 /\ next_t = 3
    /\ phase = "Down" /\ s_roster = Old /\ s_next = Old /\ s_auth = 3
    /\ s_tree = 1 /\ s_gen = 4 /\ s_c = Used /\ s_fc = Used
    /\ added = {} /\ adds = 0 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 3 /\ pub_c = 4 /\ damaged = {2}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

TwoSpec == TwoInit /\ [][Next]_vars

=============================================================================
