---- MODULE roster_rest ----
(***************************************************************************)
(* quorum_rest.tla over a roster change: a pool of Old whose change to     *)
(* RestTo (the same roster: a plain commit) is acknowledged at 3 (tree 2), *)
(* and what the session went on to leave before a crash, each write on any *)
(* devices: a reservation at 4 and, a quorum holding it, a final at 5 (tree*)
(* 3); or a claim at 4, a reservation at 5 and a final at 6. Only opens    *)
(* from there, up to two slots of the gens above 3 torn (Torn: no read     *)
(* failing, so each scan passes; an open writes over them).                *)
(*                                                                         *)
(* RestAnswers: where the newest gen shown by the devices handed in is     *)
(* that final, a quorum of its roster holds it as read, and none can stand *)
(* unseen two above, the scan answers, whatever the slots of 4 are and     *)
(* whichever other devices are handed in: the one a remove left, without   *)
(* the final, has the roster before picked, which has to pass over 4 too   *)
(* (roster_rest_own_buggy).                                                *)
(***************************************************************************)
EXTENDS roster

ASSUME /\ MaxAdds = 0 /\ MaxRemoves = 0 /\ MaxCommits = 0 /\ MaxGen >= 8
       /\ MaxHid = 0 /\ MaxTorn = 0

RestTo == Old
RestPair == {1, 2}
Used == 6
RestMaxC == Used + 2 * MaxOpens
RestMaxT == 3

\* The starts a cfg takes: all. StartsOrphan: one commit after, its reservation on every
\* device and its final on one, both slots of 4 torn on the others.
Starts(F3, S4, S5, S6, claimed, W) == TRUE
StartsOrphan(F3, S4, S5, S6, claimed, W) ==
    /\ ~claimed /\ F3 = Dev /\ S4 = RestTo /\ Cardinality(S5) = 1
    /\ W = (RestTo \ S5) \X {4}

RestInit ==
    \E F3 \in SUBSET Dev, S4, S5, S6 \in SUBSET RestTo, claimed \in BOOLEAN,
       W \in SUBSET (RestTo \X {4, 5}) :
       LET acked(A) == Cardinality(A \cap RestTo) >= Q(RestTo)
           last     == IF claimed THEN S6 ELSE S5
           at(d, g) == CASE g = 1 -> IF d \in Old THEN 1 ELSE 0
                         [] g = 2 -> IF d \in Old THEN 2 ELSE 0
                         [] g = 3 -> IF d \in F3 THEN 3 ELSE 0
                         [] g = 4 -> IF d \in S4 THEN 4 ELSE 0
                         [] g = 5 -> IF d \in S5 THEN 5 ELSE 0
                         [] g = 6 -> IF d \in S6 THEN 6 ELSE 0
                         [] OTHER -> 0
       IN  /\ Cardinality(W) <= 2
           /\ acked(F3) /\ (RestTo \ Old) \subseteq F3
           /\ Cardinality(F3 \cap Old) >= Q(Old)
           /\ ~acked(S4) => S5 = {}
           /\ ~(claimed /\ acked(S5)) => S6 = {}
           /\ S5 = {} => ~claimed
           /\ Starts(F3, S4, S5, S6, claimed, W)
           /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                        IF <<d, g>> \in W THEN MaxC + 1 + at(d, g) ELSE at(d, g)]]
           /\ croster = [c \in 1..MaxC |-> CASE c < 3 -> Old
                                             [] c \in 3..5 -> RestTo
                                             [] c = 6 /\ claimed -> RestTo
                                             [] OTHER -> {}]
           /\ ctree = [c \in 1..MaxC |-> CASE c < 3 -> 1
                                           [] c \in {3, 4} -> 2
                                           [] c = 5 -> IF claimed THEN 2 ELSE 3
                                           [] c = 6 /\ claimed -> 3
                                           [] OTHER -> 0]
           /\ pub_c = IF acked(last) THEN (IF claimed THEN 6 ELSE 5)
                      ELSE IF claimed /\ acked(S4) THEN 4 ELSE 3
           /\ pub_g = pub_c
           /\ damaged = IF acked(last) THEN {1, 2} ELSE {1}
           /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
           /\ next_c = Used + 1 /\ next_t = 4
           /\ phase = "Down" /\ s_roster = RestTo /\ s_next = RestTo /\ s_auth = 3
           /\ s_tree = 2 /\ s_gen = 3 /\ s_c = 3 /\ s_fc = 3
           /\ added = {} /\ adds = 0 /\ removes = 0 /\ opens = 0 /\ commits = 0
           /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
           /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

RestSpec == RestInit /\ [][Next]_vars

RestOnce == FALSE
RestAnswers ==
    (opens = 0 /\ phase = "Down") => \A H \in SUBSET (Dev \ faulted) :
        (/\ \A d \in H : DevGen(d) <= 3
         /\ Cardinality({ d \in H \cap RestTo : Slot(d, 3) = 3 }) >= Q(RestTo)
         /\ Cardinality({ d \in RestTo : d \notin H \/ Hid(d, 5) }) < Q(RestTo))
        => Answer(H) # {}

=============================================================================
