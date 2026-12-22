---- MODULE roster_one ----
(***************************************************************************)
(* roster.tla from a pool of one whose add of device 2 was cut, its final  *)
(* (gen 3, tree 2, roster {1, 2}) on device 2 alone. The pool of one went   *)
(* on: its claim, gen 3 too, is acknowledged on device 1 and freed tree 2.  *)
(* Any of device 1's slots read or not (its scan reads either way: torn,   *)
(* no read failing). Only opens from here.                                 *)
(*                                                                         *)
(* Unread, the slot of 3 could have held the final: to the pick of {1, 2} it*)
(* may have been acknowledged. The pick of {1} has one device and does not *)
(* look above its newest by itself: with no other to ask, a power loss in  *)
(* its own final would refuse every open. It looks where device 2 shows a  *)
(* newer gen (LookTo), and then neither answers. By its newest alone       *)
(* (LookToOwn) it answers gen 2, below, and the two mount the freed tree   *)
(* (review ex r4 P2-2). With no slot of device 1 read, the roster {1} is    *)
(* named by nothing and never tried; nothing shows whose the gen under the *)
(* final was, and the scan refuses (Unsaid; review ex r6 P2-1).            *)
(*                                                                         *)
(* MountKeepsPublished is not asked: device 1 alone, the slot of 3 unread, *)
(* opens at 2, and nothing handed in says that it was past that. OneAnswers*)
(* is that it does, and that the two answer where that slot reads: a pick of*)
(* one that always looks above its newest (LookToAlways) refuses the one   *)
(* alone.                                                                  *)
(***************************************************************************)
EXTENDS roster

ASSUME /\ Old = {1} /\ New = {2} /\ MaxAdds = 1
       /\ MaxCommits = 0 /\ MaxRemoves = 0 /\ MaxGen >= 6
       /\ MaxHid = 0 /\ MaxTorn = 0

Used == 4
OneMaxC == Used + 2 * MaxOpens
OneMaxT == 3

OneRing == [d \in Dev |-> [g \in 1..MaxGen |->
              CASE d = 1 /\ g < 3 -> g
                [] g = 3          -> IF d = 1 THEN 4 ELSE 3
                [] OTHER          -> 0]]

OneInit ==
    /\ \E H \in SUBSET { <<1, 1>>, <<1, 2>>, <<1, 3>> } :
          ring = [d \in Dev |-> [g \in 1..MaxGen |->
                     IF <<d, g>> \in H THEN MaxC + 1 + OneRing[d][g]
                     ELSE OneRing[d][g]]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c = 3 -> Dev
                                      [] c \in (1..Used) \ {3} -> Old
                                      [] OTHER -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c = 3 -> 2
                                    [] c \in (1..Used) \ {3} -> 1
                                    [] OTHER -> 0]
    /\ next_c = Used + 1 /\ next_t = 3
    /\ phase = "Down" /\ s_roster = Old /\ s_next = Old /\ s_auth = 3
    /\ s_tree = 1 /\ s_gen = 3 /\ s_c = Used /\ s_fc = Used
    /\ added = {2} /\ adds = 1 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 3 /\ pub_c = 4 /\ damaged = {2}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

OneSpec == OneInit /\ [][Next]_vars

OneAnswers == opens = 0 => /\ (\A g \in 1..2 : ~Hid(1, g)) => Answer({1}) # {}
                           /\ Slot(1, 3) # 0 => Answer(Dev) # {}

LookToAlways(X, H) ==
    IF NewestRead(X, H) < MaxGen THEN NewestRead(X, H) + 1 ELSE NewestRead(X, H)

=============================================================================
