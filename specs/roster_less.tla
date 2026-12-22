---- MODULE roster_less ----
(***************************************************************************)
(* roster_far.tla for a remove (OPEN-BUGS (fd)): a pool of four whose      *)
(* remove of device 4 was cut. The four's final at 1 (tree 1) and          *)
(* reservation at 2 on all; the remove's final at 3 (tree 2, roster        *)
(* {1, 2, 3}) on two or three of those, put there by the commit or by an   *)
(* open's level, and on device 4 or not; and an open's claim of that tree  *)
(* at 4, acknowledged by any two of the three, which freed tree 1. Any     *)
(* slots of 3 and 4 do not read, and all of 2 or none. No step is taken:   *)
(* what the scan of all four answers is asked of the starts.               *)
(*                                                                         *)
(* Two of the three are a quorum of theirs and none of the four's: with    *)
(* two devices' slots of 3 and 4 not reading, the pick of the four saw a   *)
(* vote too few missing and took the freed tree, by the gen it takes       *)
(* (roster_less_top_buggy) or by the gen above one at rest                 *)
(* (roster_less_rest_buggy).                                               *)
(***************************************************************************)
EXTENDS roster

ASSUME Old = {1, 2, 3, 4} /\ New = {} /\ MaxGen = 6 /\ MaxHid = 0 /\ MaxTorn = 0

LessMaxC == 4
LessMaxT == 2
Left == {1, 2, 3}

LessInit ==
    /\ \E F \in SUBSET Dev, K \in SUBSET Left, W \in SUBSET (Dev \X (3..4)),
          two \in BOOLEAN :
          LET at(d, g) == CASE g < 3              -> g
                            [] g = 3 /\ d \in F   -> 3
                            [] g = 4 /\ d \in K   -> 4
                            [] OTHER              -> 0
          IN  /\ Cardinality(F \cap Left) >= 2 /\ Cardinality(K) >= 2
              /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                           IF <<d, g>> \in W \/ (two /\ g = 2)
                           THEN MaxC + 1 + at(d, g) ELSE at(d, g)]]
    /\ croster = [c \in 1..MaxC |-> IF c < 3 THEN Old ELSE Left]
    /\ ctree = [c \in 1..MaxC |-> IF c < 3 THEN 1 ELSE 2]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ next_c = MaxC + 1 /\ next_t = 3
    /\ phase = "Down" /\ s_roster = Left /\ s_next = Left /\ s_auth = 3
    /\ s_tree = 2 /\ s_gen = 4 /\ s_c = 4 /\ s_fc = 3
    /\ added = {} /\ adds = 0 /\ removes = 1 /\ opens = 0 /\ commits = 0
    /\ pub_g = 4 /\ pub_c = 4 /\ damaged = {1}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

LessSpec == LessInit /\ [][Terminating]_vars

LessKept == \A t \in Answer(Dev) : ctree[t[3]] = 2
\* One device damaged, it answers.
LessAnswers ==
    (\E d \in Dev : \A e \in Dev \ {d}, g \in 1..MaxGen : ~Hid(e, g))
        => Answer(Dev) # {}

=============================================================================
