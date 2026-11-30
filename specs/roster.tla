------------------------------ MODULE roster ------------------------------
(***************************************************************************)
(* Stratum v2: a device add across a crash, and the open from either      *)
(* roster (OPEN-BUGS (aq), vote 163 Q2 and Q3).                            *)
(*                                                                         *)
(* A pool of the Old devices (roster R0) adds the New devices (roster R1  *)
(* = Old \cup New). The add's commit writes a reservation and a final;    *)
(* a crash can stop it after any device write. An open is either a plain  *)
(* open handed one roster (stm_sync_open_ex; its handles are that         *)
(* roster's devices) or the scan over every device (stm_sync_scan_roster) *)
(* followed by the open of the roster it answers. The open's pick is      *)
(* quorum.tla's ring read, over one roster's devices: the gen a quorum of *)
(* the devices read reaches, refused while unknown votes could raise it, *)
(* and refused when a device read is more than one gen past it (the       *)
(* NewestNearAuth bound); at that gen the content no other content held   *)
(* there could have been acknowledged beside. The open accepts only an    *)
(* uberblock carrying its own roster. It then claims the next gen under   *)
(* its roster, and the session may commit again.                          *)
(*                                                                         *)
(* A content is one uberblock's shared bytes: the roster it carries       *)
(* (croster) and the tree it names (ctree). A reservation names the       *)
(* session's tree, a claim the tree its open mounted, a final a new one.  *)
(* An acknowledged claim frees every tree but the one it mounted, an      *)
(* acknowledged final its base (quorum.tla's damaged).                    *)
(*                                                                         *)
(* Toggles (each FALSE is a design the model refutes or measures):        *)
(*   AddOldRes     TRUE: the add's reservation carries R0 and goes to the *)
(*                 Old devices only (vote 163 Q2); FALSE: it carries R1   *)
(*                 and goes to every device (the code before; (aq)).      *)
(*   FinalNewFirst TRUE: the add's final reaches every New device before  *)
(*                 any Old one.                                           *)
(*   JointAck      TRUE: the add's final is acknowledged once every New   *)
(*                 device and a quorum of the Old hold it; FALSE: at R1's *)
(*                 quorum alone.                                          *)
(*   NewestFirst   TRUE: the scan answers its newest accepted roster      *)
(*                 (vote 163 Q3), refusing two accepted contents at that  *)
(*                 gen; FALSE: exactly one accepted roster, else refuse   *)
(*                 (the scan before).                                     *)
(*   PlainChecks   TRUE: a plain open mounts only what the scan over its  *)
(*                 handles answers; FALSE: its own pick alone.            *)
(*   TiePossible   (NewestFirst) TRUE: of two rosters' contents at the    *)
(*                 newest gen, the one that could have been acknowledged  *)
(*                 in its roster answers (both: refuse; neither: nothing  *)
(*                 there was, either answers); FALSE: any two refuse.     *)
(*                                                                         *)
(* A blank device (no uberblock) names no slot to the scan: it is an      *)
(* unknown vote there. A plain open reads it as a device below gen 1.     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Old, New, MaxGen, MaxOpens, MaxCommits, MaxFaults,
          AddOldRes, FinalNewFirst, JointAck, NewestFirst, PlainChecks,
          TiePossible

ASSUME /\ Old # {} /\ New # {} /\ Old \cap New = {}
       /\ MaxGen \in Nat /\ MaxGen >= 3
       /\ MaxOpens \in Nat /\ MaxCommits \in Nat /\ MaxFaults \in Nat
       /\ AddOldRes \in BOOLEAN /\ FinalNewFirst \in BOOLEAN
       /\ JointAck \in BOOLEAN /\ NewestFirst \in BOOLEAN
       /\ PlainChecks \in BOOLEAN /\ TiePossible \in BOOLEAN

Dev == Old \cup New
Rosters == {"R0", "R1"}
Members(r) == IF r = "R0" THEN Old ELSE Dev
Q(r) == Cardinality(Members(r)) \div 2 + 1

MaxC == 3 + MaxOpens + 2 * (MaxCommits + 1)
MaxT == 2 + MaxCommits

MaxOf(S) == CHOOSE x \in S : \A y \in S : y <= x

Phase == {"Down", "Idle", "Res", "FinNew", "Fin", "Claim", "CRes", "CFin"}

VARIABLES
    ring,       \* [Dev -> [1..MaxGen -> 0..MaxC]]: each ring slot's content
    croster,    \* [1..MaxC -> Rosters \cup {"-"}]
    ctree,      \* [1..MaxC -> 0..MaxT]
    next_c, next_t,
    phase,      \* the session's step ("Down": no session)
    s_roster,   \* the roster the session opened (or became, after the add)
    s_auth,     \* the session's last acknowledged gen
    s_tree,     \* the tree the session's state names
    s_gen,      \* the gen being written
    s_c,        \* the content being written
    s_fc,       \* the final to write after the reservation (add, commit)
    add_tried, opens, commits,
    pub_g, pub_c,   \* the last acknowledged final or claim
    damaged,        \* trees an acknowledged claim or final freed
    faulted, faults,
    bad_lost, bad_damaged   \* history: a mount lost pub, or picked a freed tree

vars == <<ring, croster, ctree, next_c, next_t, phase, s_roster, s_auth,
          s_tree, s_gen, s_c, s_fc, add_tried, opens, commits, pub_g, pub_c,
          damaged, faulted, faults, bad_lost, bad_damaged>>

-----------------------------------------------------------------------------
DevGen(d) ==
    LET held == { g \in 1..MaxGen : ring[d][g] # 0 }
    IN  IF held = {} THEN 0 ELSE MaxOf(held)

Slot(d, g) == IF g = 0 THEN 0 ELSE ring[d][g]

\* The pick of roster X over the devices read H. X's devices not read are
\* unknown votes.
Rd(X, H) == Members(X) \cap H
Unk(X, H) == Members(X) \ H
AtLeast(X, H, g) == Cardinality({ d \in Rd(X, H) : DevGen(d) >= g })
VQG(X, H) ==
    MaxOf({ g \in 0..MaxGen : g = 0 \/ AtLeast(X, H, g) >= Q(X) })
High(X, H) ==
    MaxOf({ g \in 0..MaxGen :
              g = 0 \/ AtLeast(X, H, g) + Cardinality(Unk(X, H)) >= Q(X) })
\* Hidden: a device whose slot of a is torn on every copy (sync.c: a slot
\* read as blank counts nothing). This model writes no torn copy
\* (quorum.tla covers them), so none is hidden.
Hid(X, H, a) == {}
HoldersOf(X, H, a, c) == { d \in Rd(X, H) : Slot(d, a) = c }
HeldAt(X, H, a) ==
    { Slot(d, a) : d \in { e \in Rd(X, H) : Slot(e, a) # 0 } }
Possible(X, H, a, c) ==
    Cardinality(HoldersOf(X, H, a, c)) + Cardinality(Hid(X, H, a))
    + Cardinality(Unk(X, H))

PickOK(X, H) ==
    /\ Cardinality(Rd(X, H)) >= Q(X)
    /\ VQG(X, H) = High(X, H)
    /\ VQG(X, H) > 0
    /\ \A d \in Rd(X, H) : DevGen(d) <= VQG(X, H) + 1

\* The pick's possible answers <<gen, content>>. The ring read admits a
\* content no other content held there could have been acknowledged beside;
\* of several (none possibly acknowledged) the code takes the largest group
\* of holders, the lowest slot index on a tie (any of the tied, here).
RingOK(X, H, a) ==
    { c1 \in HeldAt(X, H, a) :
        \A c2 \in HeldAt(X, H, a) \ {c1} : Possible(X, H, a, c2) < Q(X) }
Picks(X, H) ==
    IF ~PickOK(X, H) THEN {}
    ELSE LET a  == VQG(X, H)
             ok == RingOK(X, H, a)
             n  == IF ok = {} THEN 0
                   ELSE MaxOf({ Cardinality(HoldersOf(X, H, a, c)) : c \in ok })
         IN  { <<a, c>> :
                 c \in { c1 \in ok : Cardinality(HoldersOf(X, H, a, c1)) = n } }

Accepted(X, H) == { p \in Picks(X, H) : croster[p[2]] = X }

\* The scan over handles H: a blank device names no slot.
ScanH(H) == { d \in H : DevGen(d) > 0 }
Named0(H) == { croster[ring[d][DevGen(d)]] : d \in ScanH(H) }
Named(H) ==
    Named0(H) \cup { croster[p[2]] : p \in UNION { Picks(Y, ScanH(H)) :
                                                    Y \in Named0(H) } }
\* The code's pick returns one of Picks; the scan below is taken over every
\* combination of the two rosters' choices (NONE: no pick).
NONE == <<0, 0>>
Opt(X, H) ==
    IF X \in Named(H) /\ Picks(X, ScanH(H)) # {}
    THEN Picks(X, ScanH(H)) ELSE {NONE}
Acc(X, p) == p # NONE /\ croster[p[2]] = X

\* The scan's answer for the choices p0 (R0) and p1 (R1): {} refuses.
Answer(H, p0, p1) ==
    LET acc == { <<X, p[1], p[2]>> : <<X, p>> \in
                   { <<"R0", p0>>, <<"R1", p1>> } }
        ok  == { t \in acc : Acc(t[1], <<t[2], t[3]>>) }
    IN  IF ok = {} THEN {}
        ELSE IF NewestFirst
        THEN LET amax == MaxOf({ t[2] : t \in ok })
                 top  == { t \in ok : t[2] = amax }
                 poss == { t \in top :
                           Possible(t[1], ScanH(H), t[2], t[3]) >= Q(t[1]) }
                 pick == IF Cardinality({ t[3] : t \in top }) = 1 THEN top
                         ELSE IF ~TiePossible THEN {}
                         ELSE IF poss = {} THEN top
                         ELSE IF Cardinality({ t[3] : t \in poss }) = 1
                              THEN poss ELSE {}
             IN  IF \E d \in ScanH(H) : DevGen(d) > amax + 1 THEN {}
                 ELSE pick
        ELSE IF Cardinality(ok) = 1 THEN ok ELSE {}

AnswerSets(H) ==
    { Answer(H, p0, p1) : p0 \in Opt("R0", H), p1 \in Opt("R1", H) }

\* Anything the scan could answer.
ScanAnswers(H) == UNION AnswerSets(H)

-----------------------------------------------------------------------------
Init ==
    /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                  IF d \in Old /\ g = 1 THEN 1 ELSE 0]]
    /\ croster = [c \in 1..MaxC |-> IF c = 1 THEN "R0" ELSE "-"]
    /\ ctree = [c \in 1..MaxC |-> IF c = 1 THEN 1 ELSE 0]
    /\ next_c = 2 /\ next_t = 2
    /\ phase = "Idle" /\ s_roster = "R0" /\ s_auth = 1 /\ s_tree = 1
    /\ s_gen = 0 /\ s_c = 0 /\ s_fc = 0
    /\ add_tried = FALSE /\ opens = 0 /\ commits = 0
    /\ pub_g = 1 /\ pub_c = 1 /\ damaged = {}
    /\ faulted = {} /\ faults = 0
    /\ bad_lost = FALSE /\ bad_damaged = FALSE

ResTargets == IF AddOldRes THEN Old ELSE Dev
ResRoster  == IF AddOldRes THEN "R0" ELSE "R1"

Write(d) == ring' = [ring EXCEPT ![d][s_gen] = s_c]

BeginAdd ==
    /\ phase = "Idle" /\ s_roster = "R0" /\ ~add_tried
    /\ s_auth + 2 <= MaxGen
    /\ croster' = [croster EXCEPT ![next_c] = ResRoster, ![next_c + 1] = "R1"]
    /\ ctree' = [ctree EXCEPT ![next_c] = s_tree, ![next_c + 1] = next_t]
    /\ s_c' = next_c /\ s_fc' = next_c + 1 /\ s_gen' = s_auth + 1
    /\ next_c' = next_c + 2 /\ next_t' = next_t + 1
    /\ phase' = "Res" /\ add_tried' = TRUE
    /\ UNCHANGED <<ring, s_roster, s_auth, s_tree, opens, commits, pub_g,
                   pub_c, damaged, faulted, faults, bad_lost, bad_damaged>>

WriteRes(d) ==
    /\ phase = "Res" /\ d \in ResTargets \ faulted /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_auth,
                   s_tree, s_gen, s_c, s_fc, add_tried, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, bad_lost,
                   bad_damaged>>

CheckRes ==
    /\ phase = "Res"
    /\ Cardinality({ d \in ResTargets : ring[d][s_gen] = s_c })
           >= Q(ResRoster)
    /\ phase' = IF FinalNewFirst THEN "FinNew" ELSE "Fin"
    /\ s_gen' = s_gen + 1 /\ s_c' = s_fc
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_auth,
                   s_tree, s_fc, add_tried, opens, commits, pub_g, pub_c,
                   damaged, faulted, faults, bad_lost, bad_damaged>>

WriteFin(d) ==
    /\ \/ phase = "FinNew" /\ d \in New
       \/ phase = "Fin"
    /\ d \notin faulted /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_auth,
                   s_tree, s_gen, s_c, s_fc, add_tried, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, bad_lost,
                   bad_damaged>>

NewDone ==
    /\ phase = "FinNew" /\ \A d \in New : ring[d][s_gen] = s_c
    /\ phase' = "Fin"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_auth,
                   s_tree, s_gen, s_c, s_fc, add_tried, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, bad_lost,
                   bad_damaged>>

FinAcked ==
    IF JointAck
    THEN /\ \A d \in New : ring[d][s_gen] = s_c
         /\ Cardinality({ d \in Old : ring[d][s_gen] = s_c }) >= Q("R0")
    ELSE Cardinality({ d \in Dev : ring[d][s_gen] = s_c }) >= Q("R1")

CheckFin ==
    /\ phase = "Fin" /\ FinAcked
    /\ pub_g' = s_gen /\ pub_c' = s_c
    /\ damaged' = damaged \cup {s_tree}
    /\ s_roster' = "R1" /\ s_auth' = s_gen /\ s_tree' = ctree[s_c]
    /\ phase' = "Idle"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_gen, s_c, s_fc,
                   add_tried, opens, commits, faulted, faults, bad_lost,
                   bad_damaged>>

\* A crash, or a failed phase (the retry rule wedges; the fs wedges too).
Crash ==
    /\ phase # "Down"
    /\ phase' = "Down"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_auth,
                   s_tree, s_gen, s_c, s_fc, add_tried, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, bad_lost,
                   bad_damaged>>

\* Mount <<a, c>> under roster X and write the claim at a + 1.
MountAs(X, a, c) ==
    /\ a + 1 <= MaxGen
    /\ bad_lost' = (bad_lost \/ a < pub_g \/ (a = pub_g /\ c # pub_c))
    /\ bad_damaged' = (bad_damaged \/ ctree[c] \in damaged)
    /\ croster' = [croster EXCEPT ![next_c] = X]
    /\ ctree' = [ctree EXCEPT ![next_c] = ctree[c]]
    /\ s_c' = next_c /\ next_c' = next_c + 1
    /\ s_roster' = X /\ s_auth' = a /\ s_tree' = ctree[c] /\ s_gen' = a + 1
    /\ phase' = "Claim" /\ opens' = opens + 1
    /\ UNCHANGED <<ring, next_t, s_fc, add_tried, commits, pub_g, pub_c,
                   damaged, faulted, faults>>

PlainOpen(X) ==
    /\ phase = "Down" /\ opens < MaxOpens
    /\ LET H == Members(X) \ faulted
       IN  \E p \in Accepted(X, H) :
              /\ PlainChecks => <<X, p[1], p[2]>> \in ScanAnswers(H)
              /\ MountAs(X, p[1], p[2])

ScanOpen ==
    /\ phase = "Down" /\ opens < MaxOpens
    /\ \E t \in ScanAnswers(Dev \ faulted) : MountAs(t[1], t[2], t[3])

WriteClaim(d) ==
    /\ phase = "Claim" /\ d \in Members(s_roster) \ faulted
    /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_auth,
                   s_tree, s_gen, s_c, s_fc, add_tried, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, bad_lost,
                   bad_damaged>>

CheckClaim ==
    /\ phase = "Claim"
    /\ Cardinality({ d \in Members(s_roster) : ring[d][s_gen] = s_c })
           >= Q(s_roster)
    /\ pub_g' = s_gen /\ pub_c' = s_c
    /\ damaged' = damaged \cup ((1..(next_t - 1)) \ {s_tree})
    /\ s_auth' = s_gen /\ phase' = "Idle"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_tree,
                   s_gen, s_c, s_fc, add_tried, opens, commits, faulted,
                   faults, bad_lost, bad_damaged>>

\* A commit with no roster change: reservation then final, each under the
\* session's roster to its devices, each at its quorum.
BeginCommit ==
    /\ phase = "Idle" /\ commits < MaxCommits /\ s_auth + 2 <= MaxGen
    /\ croster' = [croster EXCEPT ![next_c] = s_roster,
                                  ![next_c + 1] = s_roster]
    /\ ctree' = [ctree EXCEPT ![next_c] = s_tree, ![next_c + 1] = next_t]
    /\ s_c' = next_c /\ s_fc' = next_c + 1 /\ s_gen' = s_auth + 1
    /\ next_c' = next_c + 2 /\ next_t' = next_t + 1
    /\ phase' = "CRes" /\ commits' = commits + 1
    /\ UNCHANGED <<ring, s_roster, s_auth, s_tree, add_tried, opens, pub_g,
                   pub_c, damaged, faulted, faults, bad_lost, bad_damaged>>

WriteCommit(d) ==
    /\ phase \in {"CRes", "CFin"} /\ d \in Members(s_roster) \ faulted
    /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_auth,
                   s_tree, s_gen, s_c, s_fc, add_tried, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, bad_lost,
                   bad_damaged>>

CommitQuorum ==
    Cardinality({ d \in Members(s_roster) : ring[d][s_gen] = s_c })
        >= Q(s_roster)

CheckCRes ==
    /\ phase = "CRes" /\ CommitQuorum
    /\ phase' = "CFin" /\ s_gen' = s_gen + 1 /\ s_c' = s_fc
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_auth,
                   s_tree, s_fc, add_tried, opens, commits, pub_g, pub_c,
                   damaged, faulted, faults, bad_lost, bad_damaged>>

CheckCFin ==
    /\ phase = "CFin" /\ CommitQuorum
    /\ pub_g' = s_gen /\ pub_c' = s_c
    /\ damaged' = damaged \cup {s_tree}
    /\ s_auth' = s_gen /\ s_tree' = ctree[s_c] /\ phase' = "Idle"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_gen,
                   s_c, s_fc, add_tried, opens, commits, faulted, faults,
                   bad_lost, bad_damaged>>

Fault(d) ==
    /\ faults < MaxFaults /\ d \notin faulted
    /\ faulted' = faulted \cup {d} /\ faults' = faults + 1
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, phase, s_roster,
                   s_auth, s_tree, s_gen, s_c, s_fc, add_tried, opens,
                   commits, pub_g, pub_c, damaged, bad_lost, bad_damaged>>

Rejoin(d) ==
    /\ d \in faulted /\ faulted' = faulted \ {d}
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, phase, s_roster,
                   s_auth, s_tree, s_gen, s_c, s_fc, add_tried, opens,
                   commits, pub_g, pub_c, damaged, faults, bad_lost,
                   bad_damaged>>

Next ==
    \/ BeginAdd \/ CheckRes \/ NewDone \/ CheckFin
    \/ \E d \in Dev : WriteRes(d) \/ WriteFin(d) \/ WriteClaim(d)
                      \/ WriteCommit(d) \/ Fault(d) \/ Rejoin(d)
    \/ Crash
    \/ \E X \in Rosters : PlainOpen(X)
    \/ ScanOpen
    \/ CheckClaim \/ BeginCommit \/ CheckCRes \/ CheckCFin

Spec == Init /\ [][Next]_vars

Symmetry == Permutations(Old) \cup Permutations(New)

-----------------------------------------------------------------------------
TypeOK ==
    /\ ring \in [Dev -> [1..MaxGen -> 0..MaxC]]
    /\ phase \in Phase /\ s_roster \in Rosters
    /\ faulted \subseteq Dev

\* No mount loses the last acknowledged final or claim: not below its gen,
\* and at its gen only its content.
MountKeepsPublished == ~bad_lost

\* No mount picks a tree an acknowledged claim or final freed.
MountIntact == ~bad_damaged

\* With no session, every device read and readable, the scan answers.
\* With no session, every device read and readable, the scan answers,
\* whichever answer each roster's pick takes.
ScanNotStuck ==
    (phase = "Down" /\ faulted = {}) => \A A \in AnswerSets(Dev) : A # {}

=============================================================================
