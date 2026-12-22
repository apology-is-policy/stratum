---- MODULE roster_far ----
(***************************************************************************)
(* roster.tla from a pool of two that adds device 3 (OPEN-BUGS (fc)): the  *)
(* two's final at 1 (tree 1) and reservation at 2 on both; the add's final *)
(* at 3 (tree 2, roster {1, 2, 3}) on device 3 and one or both of the two, *)
(* put there by the commit or by an open's level; and an open's claim of   *)
(* that tree at 4, acknowledged by any quorum of the three, which freed    *)
(* tree 1. A claim of the two's own at 3 (content 5, tree 1), cut on the   *)
(* one the final did not reach, or none. Any slots above gen 1 do not      *)
(* read. No step is taken: what the                                        *)
(* scan of all three devices answers is asked of the starts.               *)
(*                                                                         *)
(* A quorum of the three, device 3 and one of the two, is none of the two: *)
(* with that one's slots of 3 and 4 and device 3's not reading, the pick   *)
(* of {1, 2} saw one vote missing and took the freed tree, by the gen it   *)
(* takes (roster_far_top_buggy) or by the gen above one at rest            *)
(* (roster_far_rest_buggy), or by the two's own claim beside them          *)
(* (roster_far_claim_buggy). Device 3 not handed in, nothing tells those   *)
(* slots from old damage, and tree 1 is mounted: not asked here.           *)
(***************************************************************************)
EXTENDS roster

ASSUME Old = {1, 2} /\ New = {3} /\ MaxGen = 6 /\ MaxHid = 0 /\ MaxTorn = 0

FarMaxC == 5
FarMaxT == 2

FarInit ==
    /\ \E F \in { D \in SUBSET Dev : 3 \in D }, K \in SUBSET Dev,
          W \in SUBSET (Dev \X (2..4)), o \in {0} \cup Old :
          LET at(d, g) == CASE g < 3 /\ d \in Old -> g
                            [] g = 3 /\ d \in F   -> 3
                            [] g = 3 /\ d = o     -> 5
                            [] g = 4 /\ d \in K   -> 4
                            [] OTHER              -> 0
          IN  /\ o \notin F /\ Cardinality(F) >= 2 /\ Cardinality(K) >= 2
              /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                           IF <<d, g>> \in W THEN MaxC + 1 + at(d, g) ELSE at(d, g)]]
    /\ croster = [c \in 1..MaxC |-> IF c \in {1, 2, 5} THEN Old ELSE Dev]
    /\ ctree = [c \in 1..MaxC |-> IF c \in {1, 2, 5} THEN 1 ELSE 2]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ next_c = MaxC + 1 /\ next_t = 3
    /\ phase = "Down" /\ s_roster = Dev /\ s_next = Dev /\ s_auth = 3
    /\ s_tree = 2 /\ s_gen = 4 /\ s_c = 4 /\ s_fc = 3
    /\ added = {} /\ adds = 1 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 4 /\ pub_c = 4 /\ damaged = {1}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

FarSpec == FarInit /\ [][Terminating]_vars

FarKept == \A t \in Answer(Dev) : ctree[t[3]] = 2
\* One device damaged, it answers.
FarAnswers ==
    (\E d \in Dev : \A e \in Dev \ {d}, g \in 1..MaxGen : ~Hid(e, g))
        => Answer(Dev) # {}

=============================================================================
