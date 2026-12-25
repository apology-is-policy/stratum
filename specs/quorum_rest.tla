---- MODULE quorum_rest ----
(***************************************************************************)
(* quorum.tla from a pool whose commit at gen 3 (tree 2) is acknowledged,  *)
(* and whatever a session or two after it left before a crash, each write  *)
(* on any set of the devices: a commit's reservation at 4 and, a quorum    *)
(* holding that, its final at 5 (tree 3); or an open's claim at 4, a       *)
(* reservation at 5 and a final at 6. Only opens from there.               *)
(*                                                                         *)
(* Any slots from gen 3 up may read back wrong at an open, MaxDeep of them *)
(* at a time, whichever gen of a device they are of (quorum.tla's W hides  *)
(* a device's newest alone): a commit unseen two gens above the newest     *)
(* shown takes two slots of one device.                                    *)
(*                                                                         *)
(* RestAnswers is what OPEN-BUGS (fa) asks: where a quorum holds a final   *)
(* as read, a device shows no more one gen above it than its tree's claim  *)
(* or reservation, and none may stand unseen two above, the open takes it  *)
(* whatever the other slots of the gen between are.                        *)
(***************************************************************************)
EXTENDS quorum
CONSTANT MaxDeep

RestMaxGen == 7

\* Which of the starts below a cfg takes: all. StartsOrphan: a commit after the one at
\* 3, its reservation on every device and its final on one (quorum_rest_oneclaim_buggy).
Starts(F3, S4, S5, claimed) == TRUE
StartsOrphan(F3, S4, S5, claimed) ==
    /\ ~claimed /\ F3 = Devices /\ S4 = Devices /\ Cardinality(S5) = 1

RestInit ==
    /\ \E F3, S4, S5, S6 \in SUBSET Devices, claimed \in BOOLEAN :
          LET acked(S) == Cardinality(S) >= QuorumN
              tree3    == IF claimed THEN S6 ELSE S5
          IN  /\ acked(F3) /\ Starts(F3, S4, S5, claimed)
              /\ ~acked(S4) => S5 = {}
              /\ ~(claimed /\ acked(S5)) => S6 = {}
              /\ S4 = {} => ~claimed
              /\ dev_ring = [d \in Devices |-> [g \in 1..MaxGen |->
                    CASE g = 1 -> 1
                      [] g = 2 -> ResTwin(1)
                      [] g = 3 /\ d \in F3 -> FinTwin(2)
                      [] g = 4 /\ d \in S4 -> IF claimed THEN 2 ELSE ResTwin(2)
                      [] g = 5 /\ d \in S5 -> IF claimed THEN ResTwin(2) ELSE FinTwin(3)
                      [] g = 6 /\ d \in S6 -> FinTwin(3)
                      [] OTHER -> 0]]
              /\ pub_gen = IF acked(tree3) THEN (IF claimed THEN 6 ELSE 5)
                           ELSE IF claimed /\ acked(S4) THEN 4 ELSE 3
              /\ pub_content = IF acked(tree3) THEN 3 ELSE 2
              /\ damaged = IF acked(tree3) THEN {1, 2} ELSE {1}
    /\ dev_state = [d \in Devices |-> "ONLINE"]
    /\ coord_phase = "Idle" /\ coord_target_gen = 0 /\ coord_commit_content = 0
    /\ commits_done = MaxCommits /\ retry_count = 0 /\ next_content = 3
    /\ fault_count = 0 /\ mounted = FALSE /\ mount_wrong = FALSE
    /\ mount_lost = FALSE /\ mount_damaged = FALSE /\ disk = dev_ring
RestSpec == RestInit /\ [][Next]_vars

TopsDeep ==
    LET slots == { p \in OnlineDevices \X (3..MaxGen) : dev_ring[p[1]][p[2]] # 0 }
    IN  { W \in SUBSET slots : Cardinality(W) <= MaxDeep }
ShownDeep(d, W) ==
    LET held == { g \in 1..MaxGen : dev_ring[d][g] # 0 /\ <<d, g>> \notin W }
    IN  IF held = {} THEN 0 ELSE CHOOSE g \in held : \A g2 \in held : g2 <= g
UnreadDeep(g, W) == { d \in OnlineDevices : <<d, g>> \in W }

RestOnce == FALSE
\* Without the look two gens above.
RestsBlind(a, hid, W) ==
    /\ a > 0 /\ a = NewestShown(W)
    /\ \E c \in HeldAt(a, hid) :
          IsFinal(c) /\ Cardinality(HoldersOf(a, hid, c)) >= QuorumN
\* Any content a quorum holds, a reservation too, taken for a final.
RestsAny(a, hid, W) ==
    /\ a > 0 /\ a = NewestShown(W)
    /\ \E c \in HeldAt(a, hid) : Cardinality(HoldersOf(a, hid, c)) >= QuorumN
    /\ Cardinality(Unread(a + 2, W)) + Cardinality(Devices \ OnlineDevices) < QuorumN

RestAnswers ==
    (/\ ~mounted /\ coord_phase = "Idle"
     /\ Cardinality(OnlineDevices) >= QuorumN)
    => \A W \in TopsHidden :
          \A a \in {NewestShown(W) - 1, NewestShown(W)} :
              RestsAtFinal(a, Unread(a, W), W) => TakesGen(a, Unread(a, W), W)
====
