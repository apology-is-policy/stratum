------------------------------ MODULE roster ------------------------------
(***************************************************************************)
(* Stratum v2: roster changes across a crash, and the open from any       *)
(* roster (OPEN-BUGS (aq) and (as), vote 163 Q2 and Q3).                   *)
(*                                                                         *)
(* A pool of the Old devices (roster R0) adds New devices and removes     *)
(* devices, one roster change per commit. A roster is a set of devices    *)
(* (the slots of stm_pool_roster with a handle; a REMOVED slot keeps its  *)
(* index and an add appends, so a device is its slot number in every      *)
(* roster). A commit writes a reservation and a final; a crash can stop   *)
(* it after any device write. An open is either a plain open handed one *)
(* roster (stm_sync_open_ex; its handles are that roster's devices) or    *)
(* the scan over any set of devices the caller hands in                 *)
(* (stm_sync_scan_roster) followed by the open of the roster it answers.  *)
(* The open's pick is quorum.tla's ring read over one roster's devices: the gen a quorum of  *)
(* the devices read reaches, refused while unknown votes could raise it,  *)
(* and refused when a device read is more than one gen past it (the       *)
(* NewestNearAuth bound); at that gen the content no other content held   *)
(* there could have been acknowledged beside, and of several the largest  *)
(* group of holders, the lowest slot on a tie (with StepDown never: the   *)
(* gen below instead, see StepDown) (sync_pick_canonical). The            *)
(* open accepts only an uberblock carrying its own roster. It then claims *)
(* the next gen under its roster, and the session may commit again.       *)
(*                                                                         *)
(* A content is one uberblock's shared bytes: the roster it carries       *)
(* (croster) and the tree it names (ctree). A reservation names the       *)
(* session's tree, a claim the tree its open mounted, a final a new one.  *)
(* An acknowledged claim frees every tree but the one it mounted, an      *)
(* acknowledged final its base (quorum.tla's damaged).                    *)
(*                                                                         *)
(* An add of R to R' = R \cup A: the reservation (AddOldRes: carrying R,  *)
(* to R's devices; else carrying R', to R''s), then the final carrying R' *)
(* (FinalNewFirst: to every added device before any other). A remove of   *)
(* R to R' = R \ {d}: (RemoveLikeAdd FALSE, the code before) reservation  *)
(* and final carry R' and go to R''s devices, each acknowledged at R''s  *)
(* quorum; (TRUE) the reservation carries R and goes to R's devices, the  *)
(* final carries R' and goes to R's devices too (LeaverLast: to d only   *)
(* once a quorum of R' holds it), and is acknowledged as an add's.        *)
(*                                                                         *)
(* Toggles (each FALSE is a design the model refutes or measures):        *)
(*   AddOldRes     the add's reservation carries the old roster (vote 163 *)
(*                 Q2); FALSE: the new one ((aq), the code before).       *)
(*   FinalNewFirst the add's final reaches every added device first.      *)
(*   JointAck      a roster change's final is acknowledged once every     *)
(*                 added device, a quorum of the old roster and a quorum  *)
(*                 of the new hold it; FALSE: at the new quorum alone.    *)
(*   RemoveLikeAdd a remove commits as an add does (above).               *)
(*   LeaverLast    (RemoveLikeAdd) the device a remove leaves gets the    *)
(*                 final only once a quorum of the new roster holds it.   *)
(*   PreferOwn     when nothing at the pick's gen could have been         *)
(*                 acknowledged, the pick takes the largest group         *)
(*                 carrying its own roster if there is one; FALSE: the    *)
(*                 largest group whatever it carries (the code before).   *)
(*                 Under StepDown no such choice is left: moot.           *)
(*   StepDown      ((ej), vote 207) when nothing at the pick's gen could  *)
(*                 have been acknowledged, the open mounts the content of *)
(*                 the newest gen below it where one could have been      *)
(*                 (refusing when two could), claiming at the gen above   *)
(*                 the pick's as before. FALSE: the largest group there   *)
(*                 (PreferOwn), whose tree an acknowledged claim at a     *)
(*                 lower gen may have freed (quorum_free_buggy.cfg; here  *)
(*                 a guided trace only: the BFS is too wide).             *)
(*                 quorum.tla's UnseenCompetes and RefuseUnsure ((ej),    *)
(*                 votes 208 and 213) have no toggle here: Unseen and     *)
(*                 Unsure always hold, and refuse nothing unless a slot   *)
(*                 is hidden (MaxHid, MaxTorn).                            *)
(*   AddMany       FALSE: an add commit adds one device; TRUE: every New  *)
(*                 device at once.                                        *)
(*   NewestFirst   the scan answers its newest accepted roster (vote 163  *)
(*                 Q3); FALSE: exactly one accepted roster, else refuse.  *)
(*   TiePossible   (NewestFirst) of two rosters' contents at the newest   *)
(*                 gen, the one that could have been acknowledged in its  *)
(*                 roster answers (both: refuse; neither: either); FALSE: *)
(*                 any two refuse. Moot under StepDown: each answer could *)
(*                 have been acknowledged at its own gen, so two refuse.  *)
(*   Poison        (NewestFirst) when a roster whose pick refuses refuses *)
(*                 the scan: "none" never; "all" when its unknown votes   *)
(*                 could reach the answer's gen; "named" that, and a      *)
(*                 handle carries it at the answer's gen less one or      *)
(*                 above (NamedNear); "ack" when a content carrying       *)
(*                 it, other than the answer, could have been             *)
(*                 acknowledged at the answer's gen or above (counting    *)
(*                 the holders read); "acknamed" both "ack" and the       *)
(*                 "named" handle.                                        *)
(*   PlainChecks   a plain open mounts only what the scan over its        *)
(*                 handles answers; FALSE: its own pick alone.            *)
(*                                                                         *)
(*   IdentityPlaces (vote 165) a device joins with an identity record    *)
(*                 written before its first uberblock (create: the Old    *)
(*                 devices; an add: the added device at BeginAdd), and    *)
(*                 the scan and the plain open place a device holding no  *)
(*                 uberblock by it: a read vote at gen 0. FALSE: v35, a   *)
(*                 device holding no uberblock names no slot to the scan  *)
(*                 (an unknown vote there), and a plain open reads it as  *)
(*                 a device below gen 1.                                  *)
(*                                                                         *)
(*   QuorumInit    Init is the first commit acknowledged at a quorum of  *)
(*                 Old, the others holding only their identity (vote 165 *)
(*                 retires the need-all first commit); FALSE: every Old  *)
(*                 device holds it (v35 and vote 164).                   *)
(*                                                                         *)
(*   PlaceByUb     (IdentityPlaces) a device with no identity record is  *)
(*                 placed by its uberblocks too (refuted with a Swap).   *)
(*                                                                         *)
(*   NewestPossible (vote 166) the pick takes the newest gen from VQG to  *)
(*                 High at which a content held there could have been    *)
(*                 acknowledged (the unknown votes counted), and that    *)
(*                 content when only one could have been; with none      *)
(*                 above VQG it reads VQG as before. FALSE: vote 153,    *)
(*                 which refuses whenever the unknown votes could raise  *)
(*                 the gen (roster_stall_buggy fails PickNotStuckUnknown).*)
(*                                                                         *)
(*   OwnRoster     (vote 166) a content could have been acknowledged only *)
(*                 by a quorum of the roster it carries: its holders in   *)
(*                 that roster plus that roster's unknown votes. FALSE:   *)
(*                 counted in the roster being picked, so a remove of a   *)
(*                 dead device that crashed mid-final reads its final as  *)
(*                 possibly acknowledged by the dead device's vote, which *)
(*                 the final's roster no longer holds, and the pool never *)
(*                 opens again (roster_dead_ownx_buggy fails              *)
(*                 DeadNotStuck).                                         *)
(*                                                                         *)
(*   MaxDead       (vote 163 Q1, (ap)) devices a dead open may declare.   *)
(*                 A dead open names devices of its roster it cannot read *)
(*                 (any of its unknown votes); the pick still counts them *)
(*                 unknown votes and the session is writable. The session *)
(*                 never writes them, and they do not rejoin while it     *)
(*                 lasts. The declaration lives in its memory alone: its  *)
(*                 claim and commits carry the roster as read, so after a *)
(*                 crash a declared device may come back as itself until  *)
(*                 its remove's final drops it (review round 2 R2-F1: a   *)
(*                 cut claim that recorded the slot FAULTED was adopted   *)
(*                 by a later pick, and the device, back, was never       *)
(*                 written again). A remove of each is the way back, and  *)
(*                 while one is in the roster and still missing the       *)
(*                 session does nothing else (DeadPending).               *)
(*                 MaxDead bounds the declared devices that have not come *)
(*                 back (dead \ back) with the new ones: a declared       *)
(*                 device back as itself and another lost is what a       *)
(*                 second dead open is for (review round 3 R3-F2;         *)
(*                 roster_dead_back).                                     *)
(*   DeadCounted   the dead open counts the dead devices unknown votes.   *)
(*                 FALSE: the survivors alone decide, a smaller quorum    *)
(*                 and no scan check (roster_dead_uncounted_buggy fails   *)
(*                 MountKeepsPublished: a rollback).                      *)
(*   DeadLevels    (review round 1 F1) a dead open whose pick took a gen  *)
(*                 above VQG first writes the content it took at that gen *)
(*                 to its roster's devices until a quorum holds it, then  *)
(*                 claims. FALSE: it claims at once, and a claim cut on   *)
(*                 one device leaves it two gens past every other once    *)
(*                 the unknown votes read again (roster_dead_nolevel_buggy*)
(*                 fails ScanNotStuck). LevelLeans covers it (every open  *)
(*                 that writes levels), so that mutant sets both FALSE.   *)
(*   ScanReadsAll  the scan's pick of a roster reads every handle placed: *)
(*                 a content's possibility (OwnRoster) counts a device of *)
(*                 its roster outside the roster picked as the handle    *)
(*                 read shows it (sync.c sync_far, since review ex r2).   *)
(*                 FALSE: the count before, such a device an unknown vote *)
(*                 (review round 1 F5; roster_cutrm_off_buggy, _far_buggy).*)
(*                                                                         *)
(*   LevelLeans    (OPEN-BUGS (ej)) an open of a roster of more than one   *)
(*                 device first writes its content at the gen it took       *)
(*                 until a quorum holds it, then claims. FALSE: it claims  *)
(*                 at once, and where a vote it could not read made the    *)
(*                 content possible, a claim cut on one device outlives    *)
(*                 the vote it was made on (roster_cut_nolevel_buggy fails *)
(*                 ScanNotStuck, roster_cut_nolevel_freed_buggy           *)
(*                 MountIntact). (What it does for a content in caches     *)
(*                 alone: quorum.tla PowerLoss.)                           *)
(*   SettleTies    (OPEN-BUGS (ex)) a claim, a level and a reservation of   *)
(*                 one gen count as one content where they name one tree   *)
(*                 under one roster (Alike), and of contents that could    *)
(*                 each have been acknowledged a final is not the one      *)
(*                 beside one of those (Tied). Nor is a final short of its *)
(*                 quorum as read where a device read holds a content of   *)
(*                 its gen that is none and carries another roster, in the *)
(*                 pick (CutFinal) and in Poison (CutPast). FALSE: each    *)
(*                 content counts apart, and the pick refuses a tie.       *)
(*   MaxHid        slots that do not read at once, each its device's past  *)
(*                 or future gen, never its newest (as quorum.tla's hid);  *)
(*                 between sessions one stops reading or reads again.      *)
(*   MaxTorn       crashes that tear one of a slot's copies, the slot then *)
(*                 read as one that may hold the gen. 0: as the code reads *)
(*                 it, a slot whose other copies are as they were did not  *)
(*                 take the gen (STM_UB_UNWRITTEN_COPIES, OPEN-BUGS (en)). *)
(*                 1: the read before it (roster_cut_torn_buggy fails      *)
(*                 ScanNotStuck: no fault, two crashes).                   *)
(*                                                                         *)
(* A Swap puts a blank disk in a member's slot: its uberblocks and its    *)
(* identity are gone. A session still writes to the slot; the disk then   *)
(* holds uberblocks but no identity, and stays unknown to the scan and to *)
(* the plain open (vote 165).                                             *)
(* Outside the model: a device whose rings are lost while every identity  *)
(* copy survives (both live in the same labels).                         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Old, New, MaxGen, MaxOpens, MaxCommits, MaxAdds,
          MaxRemoves, MaxFaults, MaxSwaps, IdentityPlaces, QuorumInit,
          PlaceByUb, NewestPossible,
          AddOldRes, FinalNewFirst, JointAck, AddMany, RemoveLikeAdd,
          LeaverLast, PreferOwn, NewestFirst, TiePossible, Poison,
          PlainChecks, OwnRoster, MaxDead, DeadCounted, DeadLevels,
          ScanReadsAll, StepDown, LevelLeans, SettleTies,
          MaxHid, MaxTorn

Dev == Old \cup New

ASSUME /\ Old # {} /\ Old \cap New = {} /\ Dev \subseteq Nat
       /\ \A o \in Old, n \in New : o < n
       /\ MaxGen \in Nat /\ MaxGen >= 3
       /\ { MaxOpens, MaxCommits, MaxAdds, MaxRemoves, MaxFaults,
            MaxSwaps, MaxDead } \subseteq Nat
       /\ OwnRoster \in BOOLEAN /\ DeadCounted \in BOOLEAN
       /\ DeadLevels \in BOOLEAN /\ ScanReadsAll \in BOOLEAN
       /\ StepDown \in BOOLEAN /\ LevelLeans \in BOOLEAN
       /\ SettleTies \in BOOLEAN
       /\ MaxHid \in Nat /\ MaxTorn \in Nat /\ (MaxHid = 0 \/ MaxTorn = 0)
       /\ IdentityPlaces \in BOOLEAN /\ QuorumInit \in BOOLEAN
       /\ PlaceByUb \in BOOLEAN /\ NewestPossible \in BOOLEAN
       /\ { AddOldRes, FinalNewFirst, JointAck, AddMany, RemoveLikeAdd,
            LeaverLast, PreferOwn, NewestFirst, TiePossible, PlainChecks }
              \subseteq BOOLEAN
       /\ Poison \in { "none", "all", "named", "ack", "acknamed" }

Q(r) == Cardinality(r) \div 2 + 1

MaxC == 2 + 2 * MaxOpens + 2 * (MaxCommits + MaxAdds + MaxRemoves)
MaxT == 2 + MaxCommits + MaxAdds + MaxRemoves

MaxOf(S) == CHOOSE x \in S : \A y \in S : y <= x
MinOf(S) == CHOOSE x \in S : \A y \in S : x <= y

Phase == {"Down", "Idle", "Res", "FinNew", "Fin", "Rest", "Level", "Claim",
          "CRes", "CFin"}

VARIABLES
    ring,       \* [Dev -> [1..MaxGen -> 0..MaxC]]: each ring slot's content
    croster,    \* [1..MaxC -> SUBSET Dev]: {} for an unused content
    ctree,      \* [1..MaxC -> 0..MaxT]
    next_c, next_t,
    phase,      \* the session's step ("Down": no session)
    s_roster,   \* the roster the session opened (or became, by a change)
    s_next,     \* the roster a change in flight makes
    s_auth,     \* the session's last acknowledged gen
    s_tree,     \* the tree the session's state names
    s_gen,      \* the gen being written
    s_c,        \* the content being written
    s_fc,       \* the final to write after the reservation
    added, adds, removes, opens, commits,
    pub_g, pub_c,   \* the last acknowledged final or claim
    damaged,        \* trees an acknowledged claim or final freed
    faulted, faults,
    dead,           \* devices a dead open declared whose claim was
                    \* acknowledged (a history: they may come back)
    s_dead,         \* the live session's declaration: never written, no
                    \* rejoin while it lasts; lost with a crash
    back,           \* dead devices that came back (Rejoin) since their
                    \* last acknowledged declaration
    ident,          \* [Dev -> BOOLEAN]: the device holds its identity record
    swaps,          \* Swaps taken
    quiet,          \* the last crash came with no write in flight
    bad_lost, bad_damaged   \* history: a mount lost pub, or picked a freed tree

vars == <<ring, croster, ctree, next_c, next_t, phase, s_roster, s_next,
          s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes, opens,
          commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps, quiet, bad_lost,
          bad_damaged>>

-----------------------------------------------------------------------------
\* A slot that does not read holds MaxC + 1 + c, c what it holds.
Hid(d, g) == g # 0 /\ ring[d][g] > MaxC
Hids == { x \in Dev \X (1..MaxGen) : Hid(x[1], x[2]) }
Slot(d, g) == IF g = 0 THEN 0 ELSE IF Hid(d, g) THEN 0 ELSE ring[d][g]
DevGen(d) ==
    LET held == { g \in 1..MaxGen : Slot(d, g) # 0 }
    IN  IF held = {} THEN 0 ELSE MaxOf(held)

Newest(d) == ring[d][DevGen(d)]   \* only where DevGen(d) > 0
HasUb(d) == DevGen(d) > 0
\* Where the scan and the plain open can place d: v35 by its uberblocks;
\* vote 165 by its identity record alone, since only a device that kept
\* its identity kept its history (PlaceByUb, refuted: by its uberblocks
\* too, so a swapped disk the session wrote reads as a member that missed
\* the gens it lost).
Placed(d) == IF IdentityPlaces THEN ident[d] \/ (PlaceByUb /\ HasUb(d))
             ELSE HasUb(d)

\* The pick of roster X over the devices read H. X's devices not read are
\* unknown votes.
\* sync.c: a device whose slot one or two past its newest does not read
\* (stm_sb_mount_scan_ex) is an unknown vote; one whose slot of another gen
\* does not is hidden at that gen. A torn copy beside blank ones
\* (MaxTorn) leaves its scan reading, and so does a slot that reads back wrong
\* with no read error, the newest too (RingReads <- RingReadsAll, Hideable <-
\* HideAny; OPEN-BUGS (ez)): its device shows an older newest and is no unknown
\* vote.
RingReadsAll(d) == TRUE
RingReads(d) ==
    \/ MaxHid = 0
    \/ /\ HasUb(d) \/ \A g \in 1..MaxGen : ~Hid(d, g)
       /\ \A g \in { DevGen(d) + 1, DevGen(d) + 2 } \cap (1..MaxGen) :
              ~Hid(d, g)
Rd(X, H) == { d \in X \cap H : RingReads(d) }
Unk(X, H) == X \ Rd(X, H)
HidAt(X, H, a) == { d \in Rd(X, H) : Hid(d, a) }
AtLeast(X, H, g) == Cardinality({ d \in Rd(X, H) : DevGen(d) >= g })
VQG(X, H) ==
    MaxOf({ g \in 0..MaxGen : g = 0 \/ AtLeast(X, H, g) >= Q(X) })
High(X, H) ==
    MaxOf({ g \in 0..MaxGen :
              g = 0 \/ AtLeast(X, H, g) + Cardinality(Unk(X, H)) >= Q(X) })
\* quorum.tla LookTo: the highest gen a pick looks at. LookToVotes is the pick
\* before (ez).
NewestRead(X, H) == MaxOf({ DevGen(d) : d \in Rd(X, H) } \cup {0})
\* A roster of one looks above its newest only where a device read beside it shows a
\* newer gen (sync.c sync_far): its own final a power loss tears whole, and no other
\* device says whether that was acknowledged. LookToOwn: never (roster_one.tla).
LookTo(X, H) ==
    LET n == NewestRead(X, H)
    IN  IF /\ n < MaxGen
           /\ \/ Cardinality(X) > 1
              \/ \E d \in H \ X : RingReads(d) /\ DevGen(d) > n
        THEN n + 1 ELSE n
LookToOwn(X, H) ==
    IF Cardinality(X) > 1 /\ NewestRead(X, H) < MaxGen
    THEN NewestRead(X, H) + 1 ELSE NewestRead(X, H)
LookToVotes(X, H) == High(X, H)
\* sync.c: a slot read as blank counts nothing; one that does not read, or
\* that a crash tore, is hidden (HidAt: MaxHid, MaxTorn).
HoldersOf(X, H, a, c) == { d \in Rd(X, H) : Slot(d, a) = c }
HeldAt(X, H, a) ==
    { Slot(d, a) : d \in { e \in Rd(X, H) : Slot(e, a) # 0 } }
\* A final is the first content of its tree: every other names one written
\* before it.
SameTree(c, c2) == ctree[c] = ctree[c2] /\ croster[c] = croster[c2]
IsFinal(c) == \A c2 \in 1..(c - 1) : ctree[c2] # ctree[c]
\* Those that are no final and name one tree count as one (quorum.tla Alike).
Alike(c, c2) ==
    \/ c = c2
    \/ SettleTies /\ ~IsFinal(c) /\ ~IsFinal(c2) /\ SameTree(c, c2)
AlikeHolders(X, H, a, c) ==
    { d \in Rd(X, H) : Slot(d, a) # 0 /\ Alike(c, Slot(d, a)) }
Possible(X, H, a, c) ==
    Cardinality(AlikeHolders(X, H, a, c)) + Cardinality(Unk(X, H))
        + Cardinality(HidAt(X, H, a))

NONE == <<0, 0>>

\* Vote 166: the contents held at g that could have been acknowledged
\* there, and the newest gen from VQG to LookTo at which one could (VQG
\* when none above it could). No acknowledged final or claim of X lies
\* above it: its holders still hold it, and with the unknown votes they
\* make a quorum.
\* (ex) sync.c sync_final_was_cut: a final short of its quorum among the devices
\* I read, where one of them holds a content of its gen that is no final and
\* carries another roster, was not acknowledged; an open may have put it on a
\* quorum since. Every pick reads it alike.
CutAmong(I, g, c) ==
    /\ SettleTies /\ IsFinal(c)
    /\ \E d \in I : /\ Slot(d, g) # 0 /\ ~IsFinal(Slot(d, g))
                   /\ croster[Slot(d, g)] # croster[c]
    /\ Cardinality(HoldersOf(croster[c], I, g, c)) < Q(croster[c])
CutFinal(X, H, g, c) == CutAmong(IF ScanReadsAll THEN H ELSE H \cap X, g, c)
NoCut(X, H, g, c) == FALSE
MayAck(X, H, g, c) ==
    IF OwnRoster
    THEN /\ Possible(croster[c], IF ScanReadsAll THEN H ELSE H \cap X, g, c)
              >= Q(croster[c])
         /\ ~CutFinal(X, H, g, c)
    ELSE Possible(X, H, g, c) >= Q(X)
PossAt(X, H, g) == { c \in HeldAt(X, H, g) : MayAck(X, H, g, c) }
\* Votes 208 and 213 (quorum.tla UnseenPossible, Unsure): the second not on
\* a roster that tolerates none unread. A device of such a roster can hold
\* what a larger one had acknowledged since; PlainChecks and Poison refuse
\* there (roster_two.tla).
Unseen(X, H, g) ==
    g # 0 /\ Cardinality(Unk(X, H)) + Cardinality(HidAt(X, H, g)) >= Q(X)
Unsure(X, H, g) ==
    /\ Cardinality(X) > Q(X)
    /\ Cardinality(Unk(X, H)) + Cardinality(HidAt(X, H, g))
           > Cardinality(X) - Q(X)
    /\ \E c \in PossAt(X, H, g) :
          LET R == croster[c]
              I == IF ScanReadsAll THEN H ELSE H \cap X
          IN  Possible(R, I, g, c) - Cardinality(HidAt(R, I, g)) < Q(R)
AnyAt(X, H, g) == PossAt(X, H, g) # {} \/ Unseen(X, H, g)
\* OPEN-BUGS (fc), (fd): or by a quorum, none of X's, of a roster one change away from X:
\* half of X's devices, where X has an even number, are one of X less a device, and beside
\* a device added one of X and that. Of a pair, only where a device is handed in that may
\* be the one added, or one torn slot of it would refuse every open: X does not name it,
\* and it does not read there. One X names as removed holds nothing later than X
\* (Before: a roster with d was written before X was).
Before(X, d) ==
    \E c \in 1..MaxC : /\ d \in croster[c]
                       /\ \A c2 \in 1..MaxC : croster[c2] = X => c < c2
UnseenOne(X, H, g) ==
    LET n == Cardinality(X)
        c == Cardinality(Unk(X, H)) + Cardinality(HidAt(X, H, g))
    IN  /\ g \in 1..MaxGen /\ n % 2 = 0 /\ 2 * c >= n
        /\ \/ n > 2
           \/ /\ ScanReadsAll
              /\ \E d \in H \ X : (Hid(d, g) \/ ~RingReads(d)) /\ ~Before(X, d)
\* Short of both rosters' quorums when it was cut, the change's final was put on the new
\* one's by an open, and the open's claim of the gen after freed the tree below: so both
\* gens are asked.
UnseenChange(X, H, g) ==
    \/ Unseen(X, H, g)
    \/ /\ UnseenOne(X, H, g) /\ g < MaxGen
       /\ Unseen(X, H, g + 1) \/ UnseenOne(X, H, g + 1)
\* Asked of the gen a pick takes (UnseenTop <- Unseen: roster_far_top_buggy,
\* roster_less_top_buggy) and of the gen above one it passes over (UnseenRest <- Unseen:
\* roster_far_rest_buggy, roster_less_rest_buggy).
UnseenTop(X, H, g) == UnseenChange(X, H, g)
UnseenRest(X, H, g) == UnseenChange(X, H, g)
\* A gen taken for that reason is no answer, whatever shows there: a claim of X's own,
\* cut at the gen of the other's final, is of the tree that other's claim freed
\* (UnseenRefuses <- UnseenTaken: roster_far_claim_buggy).
UnseenRefuses(X, H, a) == a > VQG(X, H) /\ UnseenTop(X, H, a)
UnseenTaken(X, H, a) == FALSE
\* OPEN-BUGS (fa), quorum.tla RestsAtFinal: a quorum of X holds, as read, a final of n,
\* whichever roster it carries; what the devices handed in show at n + 1 is no final and
\* names its tree, and as many slots there do not read as could have acknowledged one
\* more; none is shown at n + 2 or may stand there unseen. What was acknowledged at
\* n + 1, if anything, is a claim or a reservation of that tree. The pick passes over
\* that gen, and the open claims twice (RestTwice). Off here, on in roster_rest.tla.
\* RestsOwn: X's own final only (roster_rest_own_buggy).
RestsOn(X, H, n, own) ==
    LET I == IF ScanReadsAll THEN H ELSE H \cap X
        Shows(g) == { Slot(d, g) : d \in { e \in I : RingReads(e) /\ Slot(e, g) # 0 } }
    IN  /\ Cardinality(X) > 1 /\ n > 0 /\ n + 2 <= MaxGen
        /\ n + 1 >= NewestRead(X, H) /\ UnseenTop(X, H, n + 1)
        /\ Shows(n + 2) = {}
        /\ \E c \in HeldAt(X, H, n) :
              /\ IsFinal(c) /\ Cardinality(HoldersOf(X, H, n, c)) >= Q(X)
              /\ own => croster[c] = X
              /\ \A c2 \in Shows(n + 1) : ~IsFinal(c2) /\ SameTree(c, c2)
        /\ ~UnseenRest(X, H, n + 2)
RestsAtFinal(X, H, n) == RestsOn(X, H, n, FALSE)
RestsOwn(X, H, n) == RestsOn(X, H, n, TRUE)
RestsNever(X, H, n) == FALSE
Rests(X, H, n) == RestsNever(X, H, n)
RestTwice == TRUE
TopG(X, H) ==
    MaxOf({ g \in VQG(X, H)..LookTo(X, H) :
              \/ g = VQG(X, H)
              \/ /\ PossAt(X, H, g) # {} \/ UnseenTop(X, H, g)
                 /\ ~Rests(X, H, g - 1) })
\* The open that takes gen a passes over one a commit may stand at.
PassesOver(X, H, a) == Rests(X, H, a)
PickGen(X, H) == IF NewestPossible THEN TopG(X, H) ELSE VQG(X, H)
\* (ej) The gen whose content the open mounts: a when a content there
\* could have been acknowledged, else the newest gen below a where one
\* could have been (0: none, the pick refuses). Not below an a above VQG: that was
\* taken for what may stand there.
TreeG(X, H, a) ==
    IF ~StepDown \/ (NewestPossible /\ a > VQG(X, H)) THEN a
    ELSE MaxOf({ g \in 0..a : g = 0 \/ AnyAt(X, H, g) })
\* The gen content c was written at: each write is its own content.
CGen(c) == CHOOSE g \in 1..MaxGen : \E d \in Dev : ring[d][g] = c

\* The pick <<gen, content>>, or NONE: the gen the claim goes above, and
\* the content mounted, read at TreeG. The ring read admits a content no
\* other content held there could have been acknowledged beside; of several
\* (none possibly acknowledged; never under StepDown) the largest group of
\* holders, the lowest slot on a tie.
\* Of several that could have been, those a tie settles on (SettleTies).
Tied(X, H, a) ==
    LET P == PossAt(X, H, a)
        L == { c \in P : ~IsFinal(c) }
    IN  IF SettleTies /\ Cardinality(P) > 1 /\ \A c, c2 \in L : SameTree(c, c2)
        THEN L ELSE {}
RingOK(X, H, a) ==
    { c1 \in HeldAt(X, H, a) :
        \A c2 \in HeldAt(X, H, a) \ {c1} :
            ~MayAck(X, H, a, c2) \/ Alike(c1, c2) }
    \cup Tied(X, H, a)
Pick(X, H) ==
    LET a == PickGen(X, H)
        tg == TreeG(X, H, a)
        okq == /\ Cardinality(Rd(X, H)) >= Q(X)
               /\ (NewestPossible \/ a = High(X, H))
               /\ tg > 0 /\ ~Unseen(X, H, tg) /\ ~Unsure(X, H, tg)
               /\ ~UnseenRefuses(X, H, a)
               /\ StepDown => PossAt(X, H, tg) # {}
               /\ \A d \in Rd(X, H) : DevGen(d) <= a + 1
    IN
    IF ~okq THEN NONE
    ELSE LET ok == RingOK(X, H, tg)
             own == { c \in ok : croster[c] = X }
             cs  == IF PreferOwn /\ own # {} THEN own ELSE ok
         IN  IF ok = {} THEN NONE
             ELSE LET n   == MaxOf({ Cardinality(HoldersOf(X, H, tg, c)) :
                                       c \in cs })
                      big == { c \in cs : Cardinality(HoldersOf(X, H, tg, c))
                                            = n }
                      rep == [c \in big |->
                                MinOf(HoldersOf(X, H, tg, c))]
                  IN  <<a, CHOOSE c \in big :
                                \A c2 \in big : rep[c] <= rep[c2]>>

Accepts(X, H) == Pick(X, H) # NONE /\ croster[Pick(X, H)[2]] = X

\* The gen the pick p takes leans on an unknown vote (vote 163): no quorum reaches
\* it, and the slots hidden there do not make its content possible alone
\* (quorum.tla LeansUnknown).
Leans(X, H, p) ==
    /\ p[1] > VQG(X, H)
    /\ Cardinality(AlikeHolders(X, H, p[1], p[2]))
         + Cardinality(HidAt(X, H, p[1])) < Q(X)
\* The open before (ez), with LookToVotes; the builds before the level had no other
\* (quorum.tla LeansAbove).
LeansAbove(X, H, p) == p[1] > VQG(X, H)

\* The scan over handles H: a device it cannot place names no slot.
\* SH = ScanH(H). Only a device holding an uberblock names a roster, and one whose ring
\* does not read holds none the scan can see.
ScanH(H) == { d \in H : Placed(d) }
Named0(SH) ==
    { croster[Newest(d)] : d \in { e \in SH : HasUb(e) /\ RingReads(e) } }
\* A roster a named roster's pick carries is tried too, to four steps: P
\* the rosters reached, F those first reached at the last step.
RECURSIVE Close(_, _, _, _)
Close(SH, P, F, k) ==
    IF k = 0 THEN P
    ELSE LET new == { croster[p[2]] : p \in { Pick(Y, SH) : Y \in F } \ {NONE} }
                    \ P
         IN  Close(SH, P \cup new, new, k - 1)
NamedAt(SH, Y) ==
    { DevGen(d) : d \in { e \in SH : /\ HasUb(e) /\ RingReads(e)
                                     /\ croster[Newest(e)] = Y } }
\* (ex) sync.c sync_cut_by_a_handle: CutAmong over every handle.
CutPast(SH, g, c) == CutAmong(SH, g, c)
NoPast(SH, g, c) == FALSE
\* A content carrying Y other than c could be acknowledged at gen g: one
\* no handle read holds (the unknown votes alone a quorum), or one held.
MayAckAt(Y, SH, g, c) ==
    \/ Cardinality(Unk(Y, SH)) + Cardinality(HidAt(Y, SH, g)) >= Q(Y)
    \/ \E c2 \in HeldAt(Y, SH, g) :
          /\ IF c = 0 THEN TRUE ELSE ~Alike(c2, c)
          /\ croster[c2] = Y /\ Possible(Y, SH, g, c2) >= Q(Y)
          /\ ~CutPast(SH, g, c2)
MayAckFrom(Y, SH, amax, c) ==
    \E g \in amax..MaxGen : MayAckAt(Y, SH, g, IF g = amax THEN c ELSE 0)
\* sync.c sync_answer_stood: the scan's answer c, of gen amax, was held by a quorum of
\* the roster it carries: as read, or because a handle holds a claim or a reservation of
\* that roster one gen above. Stood <- NeverStood: roster_left_stood_buggy.
Stood(SH, amax, c) ==
    LET R  == croster[c]
        HR == { d \in SH : HasUb(d) /\ RingReads(d) }
    IN  \/ Cardinality({ d \in R \cap HR : Slot(d, amax) = c }) >= Q(R)
        \/ /\ amax < MaxGen
           /\ \E d \in HR : LET u == Slot(d, amax + 1)
                            IN  u # 0 /\ ~IsFinal(u) /\ croster[u] = R
NeverStood(SH, amax, c) == FALSE
\* What slots name beside the handles' newest (sync.c sync_name_by_slots): where the
\* answer is a final that has not stood, the rosters any slot from amax - 1 up carries.
\* (A content read below amax is stamped anew by the pick, and is no final then.)
BySlots(SH, amax, c) == IsFinal(c) /\ CGen(c) = amax /\ ~Stood(SH, amax, c)
SlotNames(SH, amax, c) ==
    IF ~BySlots(SH, amax, c) THEN {}
    ELSE { croster[Slot(x[1], x[2])] :
             x \in { y \in { d \in SH : HasUb(d) /\ RingReads(d) }
                           \X ((amax - 1)..(amax + 1)) :
                       y[2] \in 1..MaxGen /\ Slot(y[1], y[2]) # 0 } }
\* Each is tried as the rosters the newest carry are. Tries <- TriesNone: they are
\* named and their picks not asked for (roster_two_tried_buggy).
Tries(SH, amax, c) ==
    IF Poison = "acknamed" THEN SlotNames(SH, amax, c) ELSE {}
TriesNone(SH, amax, c) == {}
\* Y may be the roster the pool had at amax - 1 or since: the newest a handle shows, of
\* such a gen, carries it; or a slot names it. Not by the newest alone (NamedShown,
\* roster_two_names_buggy), nor by a slot that does not read, of a handle whose newest
\* carries Y (NamedHidden, roster_left_names_buggy).
NamedShown(SH, Y, amax, c) == \E g \in NamedAt(SH, Y) : g + 1 >= amax
NamedNear(SH, Y, amax, c) ==
    NamedShown(SH, Y, amax, c) \/ Y \in SlotNames(SH, amax, c)
NamedHidden(SH, Y, amax, c) ==
    \/ \E g \in NamedAt(SH, Y) : g + 1 >= amax
    \/ \E d \in SH : /\ HasUb(d) /\ RingReads(d) /\ croster[Newest(d)] = Y
                     /\ \E g \in (DevGen(d) + 1)..MaxGen :
                           Hid(d, g) /\ g + 1 >= amax /\ g <= amax + 2
\* c is a final that has not stood and no handle shows a content of the gen below it:
\* nothing says whose that was, and the scan refuses (sync.c unsaid). UnsaidNever:
\* roster_two_below_buggy, roster_one_below_buggy.
Unsaid(SH, amax, c) ==
    /\ Poison = "acknamed" /\ amax > 1 /\ BySlots(SH, amax, c)
    /\ \A d \in SH : RingReads(d) => Slot(d, amax - 1) = 0
UnsaidNever(SH, amax, c) == FALSE
Poisons(SH, Y, amax, c) ==
    CASE Poison = "all"      -> High(Y, SH) >= amax
      [] Poison = "named"    -> High(Y, SH) >= amax /\ NamedNear(SH, Y, amax, c)
      [] Poison = "ack"      -> MayAckFrom(Y, SH, amax, c)
      [] Poison = "acknamed" -> MayAckFrom(Y, SH, amax, c)
                                /\ NamedNear(SH, Y, amax, c)
      [] OTHER               -> FALSE

\* The scan's answer: {} refuses, else one <<roster, gen, content>>. Each
\* roster tried (T) is picked once: PK pairs it with its pick. Asked again while the
\* slots name rosters not tried yet (Tries).
RECURSIVE AnswerOf(_, _)
AnswerOf(SH, T) ==
    LET PK == { <<Y, Pick(Y, SH)>> : Y \in T }
        ok == { <<u[1], u[2][1], u[2][2]>> :
                  u \in { v \in PK : v[2] # NONE /\ croster[v[2][2]] = v[1] } }
        refusers == { v[1] : v \in { u \in PK : u[2] = NONE } }
    IN  IF ok = {} THEN {}
        ELSE IF NewestFirst
        THEN LET amax == MaxOf({ t[2] : t \in ok })
                 top  == { t \in ok : t[2] = amax }
                 poss == { t \in top :
                           Possible(t[1], SH, CGen(t[3]), t[3]) >= Q(t[1]) }
                 pick == IF Cardinality({ t[3] : t \in top }) = 1 THEN top
                         ELSE IF ~TiePossible THEN {}
                         ELSE IF poss = {} THEN top
                         ELSE IF Cardinality({ t[3] : t \in poss }) = 1
                              THEN poss ELSE {}
                 more == (UNION { Tries(SH, amax, t[3]) : t \in pick }) \ T
             IN  IF \E d \in SH : DevGen(d) > amax + 1 THEN {}
                 ELSE IF more # {}
                 THEN AnswerOf(SH, Close(SH, T \cup more, more, 4))
                 ELSE IF \E t \in pick : Unsaid(SH, amax, t[3]) THEN {}
                 ELSE IF \E Y \in refusers, t \in pick :
                           Poisons(SH, Y, amax, t[3]) THEN {}
                 \* (neither content of a tie possibly acknowledged: either
                 \* may answer, so both are offered; never under StepDown)
                 ELSE pick
        ELSE IF Cardinality(ok) = 1 THEN ok ELSE {}
Answer(H) ==
    LET SH == ScanH(H)
        N0 == Named0(SH)
    IN  AnswerOf(SH, Close(SH, N0, N0, 4))

Rosters == { croster[c] : c \in 1..MaxC } \ {{}}

-----------------------------------------------------------------------------
Init ==
    /\ \E I \in SUBSET Old :
          /\ IF QuorumInit THEN Cardinality(I) >= Q(Old) ELSE I = Old
          /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                        IF d \in I /\ g = 1 THEN 1 ELSE 0]]
    /\ ident = [d \in Dev |-> d \in Old]
    /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> IF c = 1 THEN Old ELSE {}]
    /\ ctree = [c \in 1..MaxC |-> IF c = 1 THEN 1 ELSE 0]
    /\ next_c = 2 /\ next_t = 2
    /\ phase = "Idle" /\ s_roster = Old /\ s_next = Old /\ s_auth = 1
    /\ s_tree = 1 /\ s_gen = 0 /\ s_c = 0 /\ s_fc = 0
    /\ added = {} /\ adds = 0 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 1 /\ pub_c = 1 /\ damaged = {}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE
    /\ bad_lost = FALSE /\ bad_damaged = FALSE

Write(d) == ring' = [ring EXCEPT ![d][s_gen] = s_c]

\* A roster change R -> R2: reservation carrying rres, then the final
\* carrying R2.
Change(R2, rres) ==
    /\ croster' = [croster EXCEPT ![next_c] = rres, ![next_c + 1] = R2]
    /\ ctree' = [ctree EXCEPT ![next_c] = s_tree, ![next_c + 1] = next_t]
    /\ s_next' = R2
    /\ s_c' = next_c /\ s_fc' = next_c + 1 /\ s_gen' = s_auth + 1
    /\ next_c' = next_c + 2 /\ next_t' = next_t + 1
    /\ phase' = "Res"

\* Vote 163 Q1 ("RW after"): while a device declared dead is in the
\* session's roster and still missing (unreadable, or a disk no identity
\* places: a blank swapped in), the session removes such devices and
\* nothing else (the code: a missing slot keeps the plain open read-only,
\* and a dead open removes before it returns).
Missing(d) == d \in faulted \/ ~Placed(d)
\* Removing a live one first left a roster that holds the dead device: its
\* final, on one survivor, could have been acknowledged with the dead vote
\* and could never be read by its own roster's quorum (DeadNotStuck).
DeadPending == \E d \in dead \cap s_roster : Missing(d)

BeginAdd(d) ==
    /\ phase = "Idle" /\ adds < MaxAdds /\ s_auth + 2 <= MaxGen
    /\ ~DeadPending
    /\ d \in New \ added
    /\ LET A  == IF AddMany THEN New \ added ELSE {d}
           R2 == s_roster \cup A
       IN  /\ Change(R2, IF AddOldRes THEN s_roster ELSE R2)
           /\ added' = added \cup A
           /\ ident' = [e \in Dev |-> ident[e] \/ e \in A]
    /\ adds' = adds + 1
    /\ UNCHANGED <<ring, s_roster, s_auth, s_tree, removes, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, swaps, quiet,
                   bad_lost, bad_damaged>>

BeginRemove(d) ==
    /\ phase = "Idle" /\ removes < MaxRemoves /\ s_auth + 2 <= MaxGen
    /\ d \in s_roster /\ Cardinality(s_roster) >= 2
    /\ DeadPending => (d \in dead /\ Missing(d))
    /\ Change(s_roster \ {d},
              IF RemoveLikeAdd THEN s_roster ELSE s_roster \ {d})
    /\ removes' = removes + 1
    /\ UNCHANGED <<ring, s_roster, s_auth, s_tree, added, adds, opens,
                   commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps, quiet, bad_lost,
                   bad_damaged>>

\* The reservation goes to the devices of the roster it carries.
WriteRes(d) ==
    /\ phase = "Res" /\ d \in croster[s_c] \ faulted /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

IsAdd == ~(s_next \subseteq s_roster)

CheckRes ==
    /\ phase = "Res"
    /\ Cardinality({ d \in croster[s_c] : ring[d][s_gen] = s_c })
           >= Q(croster[s_c])
    /\ phase' = IF IsAdd /\ FinalNewFirst THEN "FinNew" ELSE "Fin"
    /\ s_gen' = s_gen + 1 /\ s_c' = s_fc
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_next,
                   s_auth, s_tree, s_fc, added, adds, removes, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps, quiet, bad_lost,
                   bad_damaged>>

\* The final goes to the new roster's devices, and (RemoveLikeAdd) to the
\* devices a remove leaves.
FinTargets == IF RemoveLikeAdd THEN s_roster \cup s_next ELSE s_next

WriteFin(d) ==
    /\ \/ phase = "FinNew" /\ d \in s_next \ s_roster
       \/ /\ phase = "Fin" /\ d \in FinTargets
          /\ (LeaverLast /\ d \notin s_next) =>
                (Cardinality({ e \in s_next : ring[e][s_gen] = s_c })
                    >= Q(s_next))
    /\ d \notin faulted /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

NewDone ==
    /\ phase = "FinNew" /\ \A d \in s_next \ s_roster : ring[d][s_gen] = s_c
    /\ phase' = "Fin"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

FinAcked ==
    LET hold == { d \in FinTargets : ring[d][s_gen] = s_c }
    IN  IF JointAck /\ (IsAdd \/ RemoveLikeAdd)
        THEN /\ (s_next \ s_roster) \subseteq hold
             /\ Cardinality(hold \cap s_roster) >= Q(s_roster)
             /\ Cardinality(hold \cap s_next) >= Q(s_next)
        ELSE Cardinality(hold \cap s_next) >= Q(s_next)

CheckFin ==
    /\ phase = "Fin" /\ FinAcked
    /\ pub_g' = s_gen /\ pub_c' = s_c
    /\ damaged' = damaged \cup {s_tree}
    /\ s_roster' = s_next /\ s_auth' = s_gen /\ s_tree' = ctree[s_c]
    /\ phase' = "Idle"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_next, s_gen, s_c,
                   s_fc, added, adds, removes, opens, commits, faulted, faults, dead, s_dead, back, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

\* A crash, or a failed phase (the retry rule wedges; the fs wedges too).
Crash ==
    /\ phase # "Down"
    /\ phase' = "Down" /\ quiet' = (phase = "Idle")
    /\ s_dead' = {}
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, back, ident,
                   swaps, bad_lost, bad_damaged>>

\* Mount <<a, c>> under roster X and write the claim at a + 1; read-only
\* (ro), write nothing. Vote 163 Q1 ((an)): a pick above VQG leans on an
\* unknown vote, and the open is read-only (quorum.tla Mount).
MountAs(X, a, c, ro) ==
    /\ a + 1 <= MaxGen
    /\ bad_lost' = (bad_lost \/ a < pub_g \/ CGen(c) < pub_g
                    \/ (CGen(c) = pub_g /\ ~SameTree(c, pub_c)))
    /\ bad_damaged' = (bad_damaged \/ ctree[c] \in damaged)
    /\ opens' = opens + 1
    /\ IF ro
       THEN UNCHANGED <<croster, ctree, s_c, next_c, s_roster, s_next, s_auth,
                        s_tree, s_gen, phase>>
       ELSE /\ croster' = [croster EXCEPT ![next_c] = X]
            /\ ctree' = [ctree EXCEPT ![next_c] = ctree[c]]
            /\ s_c' = next_c /\ next_c' = next_c + 1
            /\ s_roster' = X /\ s_next' = X /\ s_auth' = a
            /\ s_tree' = ctree[c] /\ s_gen' = a + 1 /\ phase' = "Claim"
    /\ UNCHANGED <<ring, next_t, s_fc, added, adds, removes, commits, pub_g,
                   pub_c, damaged, faults, ident, swaps, quiet>>

\* The leveling: the session takes <<a, c>> under X and writes c at a. At rest it may
\* have passed over an acknowledged claim of c's own tree (PassesOver).
LevelAs(X, a, c, rest) ==
    /\ a + (IF rest /\ RestTwice THEN 2 ELSE 1) <= MaxGen
    /\ bad_lost' = (bad_lost
                    \/ IF rest THEN \/ a + 1 < pub_g
                                    \/ a <= pub_g /\ ~SameTree(c, pub_c)
                       ELSE \/ a < pub_g \/ CGen(c) < pub_g
                            \/ (CGen(c) = pub_g /\ ~SameTree(c, pub_c)))
    /\ bad_damaged' = (bad_damaged \/ ctree[c] \in damaged)
    /\ opens' = opens + 1
    /\ s_roster' = X /\ s_next' = X /\ s_auth' = a /\ s_tree' = ctree[c]
    /\ s_gen' = a /\ phase' = IF rest /\ RestTwice THEN "Rest" ELSE "Level"
    /\ IF CGen(c) = a THEN s_c' = c /\ UNCHANGED <<croster, ctree, next_c>>
       ELSE /\ s_c' = next_c /\ next_c' = next_c + 1
            /\ croster' = [croster EXCEPT ![next_c] = X]
            /\ ctree' = [ctree EXCEPT ![next_c] = ctree[c]]
    /\ UNCHANGED <<ring, next_t, s_fc, added, adds,
                   removes, commits, pub_g, pub_c, damaged, faults, ident,
                   swaps, quiet>>

\* An open that takes the pick p of X over H. Read-only where the gen
\* leans; else a quorum holds its content before the claim (LevelLeans):
\* claimed at once, a claim cut on one device outlived the vote its content
\* was mounted on. A roster of one has no other device to level.
OpenAs(X, H, p) ==
    IF LevelLeans /\ ~Leans(X, H, p) /\ Cardinality(X) > 1
    THEN LevelAs(X, p[1], p[2], PassesOver(X, H, p[1]))
    ELSE MountAs(X, p[1], p[2], Leans(X, H, p))

\* A plain open handed any roster an uberblock ever carried.
PlainOpen(X) ==
    /\ phase = "Down" /\ opens < MaxOpens
    /\ LET H == { d \in X \ faulted : Placed(d) \/ ~IdentityPlaces }
           p == Pick(X, H)
       IN  /\ Accepts(X, H)
           /\ PlainChecks => <<X, p[1], p[2]>> \in Answer(H)
           /\ OpenAs(X, H, p)
           /\ UNCHANGED <<faulted, dead, s_dead, back>>

\* The scan over any devices the caller hands in, and the open of its answer, which
\* reads those the answer leaves out too (stm_pool_open_opts' beside).
ScanOpen(H) ==
    /\ phase = "Down" /\ opens < MaxOpens
    /\ \E t \in Answer(H) : OpenAs(t[1], ScanH(H), <<t[2], t[3]>>)
    /\ UNCHANGED <<faulted, dead, s_dead, back>>

\* Vote 163 Q1 ((ap)): an open that declares devices of X it cannot read
\* dead (MaxDead): any of the unknown votes (the code: every missing slot,
\* while a placed device whose ring cannot be read stays an undeclared
\* unknown vote). The pick counts them unknown votes (DeadCounted), so it
\* answers what the plain open would. They stay FAULTED in the session's
\* memory (never written, no Rejoin while s_dead holds them); no claim or
\* commit records the declaration, so a crash loses it and the devices
\* may come back (Rejoin) until a remove's final drops them. A gen above VQG
\* leans on unknown votes, which may then come back: the dead open first
\* makes it visible (DeadLevels), writing the content it took at that gen
\* to its roster's devices until a quorum holds it, and claims after.
\* Claiming straight above VQG, a claim cut on one device left it two gens
\* past every other once the undeclared or not yet dead votes came back,
\* and every open refused (review round 1 F1; roster_dead_nolevel_buggy).
DeadOpen(X) ==
    /\ phase = "Down" /\ opens < MaxOpens
    /\ LET H == { d \in X \ faulted : Placed(d) \/ ~IdentityPlaces }
       IN  \E D \in SUBSET Unk(X, H) :
           LET p == IF DeadCounted THEN Pick(X, H) ELSE Pick(X \ D, H)
           IN  /\ D # {} /\ Cardinality((dead \ back) \cup D) <= MaxDead
               /\ p # NONE /\ croster[p[2]] = X
               /\ (PlainChecks /\ DeadCounted) =>
                     <<X, p[1], p[2]>> \in Answer(H)
               /\ s_dead' = D /\ faulted' = faulted \cup D
               /\ UNCHANGED <<dead, back>>
               /\ IF \/ DeadLevels /\ Leans(X, H, p)
                     \/ LevelLeans /\ Cardinality(X) > 1
                  THEN LevelAs(X, p[1], p[2], PassesOver(X, H, p[1]))
                  ELSE MountAs(X, p[1], p[2], FALSE)

WriteLevel(d) ==
    /\ phase \in {"Rest", "Level"} /\ d \in s_roster \ faulted
    /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults,
                   dead, s_dead, back, ident, swaps, quiet, bad_lost, bad_damaged>>

\* A quorum of the roster holds c at a: the claim at a + 1, under VQG + 1; and where the
\* pool rested the first of two, which the second takes for its level.
CheckLevel ==
    /\ phase \in {"Rest", "Level"}
    /\ Cardinality({ d \in s_roster : ring[d][s_gen] = s_c }) >= Q(s_roster)
    /\ croster' = [croster EXCEPT ![next_c] = s_roster]
    /\ ctree' = [ctree EXCEPT ![next_c] = s_tree]
    /\ s_c' = next_c /\ next_c' = next_c + 1
    /\ s_gen' = s_gen + 1
    /\ phase' = IF phase = "Rest" THEN "Level" ELSE "Claim"
    /\ UNCHANGED <<ring, next_t, s_roster, s_next, s_auth, s_tree, s_fc,
                   added, adds, removes, opens, commits, pub_g, pub_c,
                   damaged, faulted, faults, dead, s_dead, back, ident, swaps, quiet,
                   bad_lost, bad_damaged>>

WriteClaim(d) ==
    /\ phase = "Claim" /\ d \in s_roster \ faulted
    /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

CheckClaim ==
    /\ phase = "Claim"
    /\ Cardinality({ d \in s_roster : ring[d][s_gen] = s_c }) >= Q(s_roster)
    /\ pub_g' = s_gen /\ pub_c' = s_c
    /\ damaged' = damaged \cup ((1..(next_t - 1)) \ {s_tree})
    /\ s_auth' = s_gen /\ phase' = "Idle"
    /\ dead' = dead \cup s_dead /\ back' = back \ s_dead
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_next,
                   s_tree, s_gen, s_c, s_fc, added, adds, removes, opens,
                   commits, faulted, faults, s_dead, ident, swaps, quiet, bad_lost, bad_damaged>>

\* A commit with no roster change: reservation then final, each under the
\* session's roster to its devices, each at its quorum.
BeginCommit ==
    /\ phase = "Idle" /\ commits < MaxCommits /\ s_auth + 2 <= MaxGen
    /\ ~DeadPending
    /\ croster' = [croster EXCEPT ![next_c] = s_roster,
                                  ![next_c + 1] = s_roster]
    /\ ctree' = [ctree EXCEPT ![next_c] = s_tree, ![next_c + 1] = next_t]
    /\ s_c' = next_c /\ s_fc' = next_c + 1 /\ s_gen' = s_auth + 1
    /\ next_c' = next_c + 2 /\ next_t' = next_t + 1
    /\ phase' = "CRes" /\ commits' = commits + 1
    /\ UNCHANGED <<ring, s_roster, s_next, s_auth, s_tree, added, adds,
                   removes, opens, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

WriteCommit(d) ==
    /\ phase \in {"CRes", "CFin"} /\ d \in s_roster \ faulted
    /\ ring[d][s_gen] # s_c
    /\ Write(d)
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

CommitQuorum ==
    Cardinality({ d \in s_roster : ring[d][s_gen] = s_c }) >= Q(s_roster)

CheckCRes ==
    /\ phase = "CRes" /\ CommitQuorum
    /\ phase' = "CFin" /\ s_gen' = s_gen + 1 /\ s_c' = s_fc
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_next,
                   s_auth, s_tree, s_fc, added, adds, removes, opens, commits,
                   pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back, ident, swaps, quiet, bad_lost,
                   bad_damaged>>

CheckCFin ==
    /\ phase = "CFin" /\ CommitQuorum
    /\ pub_g' = s_gen /\ pub_c' = s_c
    /\ damaged' = damaged \cup {s_tree}
    /\ s_auth' = s_gen /\ s_tree' = ctree[s_c] /\ phase' = "Idle"
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, s_roster, s_next,
                   s_gen, s_c, s_fc, added, adds, removes, opens, commits,
                   faulted, faults, dead, s_dead, back, ident, swaps, quiet, bad_lost, bad_damaged>>

Fault(d) ==
    /\ faults < MaxFaults /\ d \notin faulted
    /\ faulted' = faulted \cup {d} /\ faults' = faults + 1
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, phase, s_roster,
                   s_next, s_auth, s_tree, s_gen, s_c, s_fc, added, adds,
                   removes, opens, commits, pub_g, pub_c, damaged, dead, s_dead, back,
                   ident, swaps, quiet, bad_lost, bad_damaged>>

Rejoin(d) ==
    /\ d \in faulted \ s_dead /\ faulted' = faulted \ {d}
    /\ back' = back \cup ({d} \cap dead)
    /\ UNCHANGED <<ring, croster, ctree, next_c, next_t, phase, s_roster,
                   s_next, s_auth, s_tree, s_gen, s_c, s_fc, added, adds,
                   removes, opens, commits, pub_g, pub_c, damaged, faults, dead, s_dead, ident, swaps,
                   quiet, bad_lost, bad_damaged>>

\* A blank disk in d's slot: d's uberblocks and identity are gone.
Swap(d) ==
    /\ swaps < MaxSwaps /\ (ident[d] \/ HasUb(d))
    /\ ring' = [ring EXCEPT ![d] = [g \in 1..MaxGen |-> 0]]
    /\ ident' = [ident EXCEPT ![d] = FALSE] /\ swaps' = swaps + 1
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back,
                   quiet, bad_lost, bad_damaged>>

WriteTargets ==
    CASE phase = "Res"    -> croster[s_c]
      [] phase = "FinNew" -> s_next \ s_roster
      [] phase = "Fin"    -> FinTargets
      [] phase \in {"Rest", "Level", "Claim", "CRes", "CFin"} -> s_roster
      [] OTHER            -> {}

\* A crash in the write of one of a slot's copies (MaxTorn), the slot read
\* as one that could hold the gen: refuted.
Tear(d) ==
    /\ Cardinality(Hids) < MaxTorn
    /\ d \in WriteTargets \ faulted /\ ring[d][s_gen] = 0
    /\ ring' = [ring EXCEPT ![d][s_gen] = MaxC + 1]
    /\ phase' = "Down" /\ quiet' = FALSE /\ s_dead' = {}
    /\ UNCHANGED <<croster, ctree, next_c, next_t, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, back, ident,
                   swaps, bad_lost, bad_damaged>>

\* Between sessions a slot other than its device's newest stops reading, or
\* reads again (MaxHid at once): of a gen up to one above any device's newest, where
\* a write that failed a lap of the ring ago may have left it torn.
HideSet(d, g, v) ==
    /\ phase = "Down" /\ ring' = [ring EXCEPT ![d][g] = v]
    /\ UNCHANGED <<croster, ctree, next_c, next_t, phase, s_roster, s_next,
                   s_auth, s_tree, s_gen, s_c, s_fc, added, adds, removes,
                   opens, commits, pub_g, pub_c, damaged, faulted, faults, dead, s_dead, back,
                   ident, swaps, quiet, bad_lost, bad_damaged>>
Hideable(d, g) == g # DevGen(d)
HideAny(d, g) == TRUE
Hide(d, g) ==
    /\ Cardinality(Hids) < MaxHid /\ ~Hid(d, g) /\ HasUb(d)
    /\ Hideable(d, g) /\ g <= MaxOf({ DevGen(e) : e \in Dev }) + 1
    /\ HideSet(d, g, MaxC + 1 + ring[d][g])
Unhide(d, g) == MaxHid > 0 /\ Hid(d, g) /\ HideSet(d, g, ring[d][g] - MaxC - 1)
\* Nothing hidden but what a crash tore.
SlotsRead == MaxHid = 0 \/ Hids = {}

\* No session open: the one state TLC may stop in (the open budget runs out
\* there). In a session, Crash is always enabled.
Terminating == phase = "Down" /\ UNCHANGED vars

Next ==
    \/ CheckRes \/ NewDone \/ CheckFin
    \/ \E d \in Dev : \/ BeginAdd(d) \/ BeginRemove(d)
                      \/ WriteRes(d) \/ WriteFin(d) \/ WriteClaim(d)
                      \/ WriteCommit(d) \/ Fault(d) \/ Rejoin(d)
                      \/ WriteLevel(d)
                      \/ Swap(d) \/ Tear(d)
                      \/ \E g \in 1..MaxGen : Hide(d, g) \/ Unhide(d, g)
    \/ Crash
    \/ \E X \in Rosters : PlainOpen(X) \/ DeadOpen(X)
    \/ \E H \in SUBSET (Dev \ faulted) : H # {} /\ ScanOpen(H)
    \/ CheckLevel \/ CheckClaim \/ BeginCommit \/ CheckCRes \/ CheckCFin
    \/ Terminating

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeOK ==
    /\ ring \in [Dev -> [1..MaxGen -> 0..(2 * MaxC + 1)]]
    /\ croster \in [1..MaxC -> SUBSET Dev]
    /\ phase \in Phase /\ s_roster \in SUBSET Dev /\ s_roster # {}
    /\ faulted \subseteq Dev /\ dead \subseteq Dev /\ s_dead \subseteq faulted
    /\ back \subseteq dead
    /\ ident \in [Dev -> BOOLEAN]

\* No mount loses the last acknowledged final or claim: not below its gen,
\* and at its gen only its tree, under its roster.
MountKeepsPublished == ~bad_lost

\* No mount picks a tree an acknowledged claim or final freed.
MountIntact == ~bad_damaged

\* With no session and every device handed in and readable, no disk
\* swapped, the scan answers (a member holding only its identity
\* included: vote 165).
ScanNotStuck ==
    (phase = "Down" /\ faulted = {} /\ swaps = 0 /\ SlotsRead)
        => Answer(Dev) # {}

\* (ex): as many devices gone as every roster a content carries can do
\* without, the others read, no disk swapped: the scan answers.
ScanNotStuckGone ==
    (/\ phase = "Down" /\ swaps = 0 /\ SlotsRead
     /\ \A X \in Rosters : Cardinality(X \ faulted) >= Q(X))
        => Answer(Dev \ faulted) # {}

\* (ez): and with slots damaged, their devices and those gone within what every
\* roster can do without. Asked where one device alone has damaged slots, ever.
ScanNotStuckDamaged ==
    LET bad == faulted \cup { x[1] : x \in Hids }
    IN  (/\ phase = "Down" /\ swaps = 0
         /\ \A X \in Rosters : Cardinality(X \ bad) >= Q(X))
            => Answer(Dev \ faulted) # {}

\* (ex): what the scan answers then, the plain open of that roster takes from its
\* own devices.
AnswerOpens ==
    (/\ phase = "Down" /\ swaps = 0 /\ SlotsRead
     /\ \A X \in Rosters : Cardinality(X \ faulted) >= Q(X))
        => \A t \in Answer(Dev \ faulted) :
               /\ Pick(t[1], t[1] \ faulted) = <<t[2], t[3]>>
               /\ t \in Answer(t[1] \ faulted)

\* (ex): the scan answers too where only the roster acknowledged last keeps its
\* quorum, unless what is read of another could have been acknowledged in that
\* one: not a final short of its quorum beside a content that is none.
ScanNotStuckOwn ==
    LET P == croster[pub_c]
        H == Dev \ faulted
        Cut(g, c) == /\ IsFinal(c)
                     /\ \E d \in H : /\ Slot(d, g) # 0 /\ ~IsFinal(Slot(d, g))
                                    /\ croster[Slot(d, g)] # croster[c]
                     /\ Cardinality(HoldersOf(croster[c], H, g, c)) < Q(croster[c])
    IN  (/\ phase = "Down" /\ swaps = 0 /\ SlotsRead
         /\ Cardinality(P \ faulted) >= Q(P)
         /\ \A g \in pub_g..MaxGen : \A c \in HeldAt(Dev, H, g) :
               croster[c] = P \/ Cut(g, c)
                 \/ Possible(croster[c], H, g, c) < Q(croster[c]))
        => Answer(H) # {}

\* Vote 166: after a crash, the session's roster read without one of its
\* devices (faulted, or a disk swapped in), the others placed, one
\* content at the newest gen that could have been acknowledged, no device
\* read past that gen and the next -- the pick answers. Vote 153's rule
\* refused whenever the unknown vote could raise the gen.
PickNotStuckUnknown ==
    LET X == s_roster
        H == { d \in Dev \ faulted : Placed(d) }
        t == TopG(X, H)
    IN  (/\ phase = "Down" /\ SlotsRead
         /\ Cardinality(Unk(X, H)) = 1
         /\ Cardinality(Rd(X, H)) >= Q(X)
         /\ t > 0
         /\ Cardinality(PossAt(X, H, t)) = 1
         /\ \A d \in Rd(X, H) : DevGen(d) <= t + 1)
        => Pick(X, H) # NONE

\* (as): after a crash with no write in flight (so nothing past the last
\* acknowledged commit is on any device), handed every device of the
\* session's roster and any others, the scan answers.
ScanAnswersCurrent ==
    (phase = "Down" /\ faulted = {} /\ swaps = 0 /\ quiet /\ SlotsRead) =>
        \A S \in SUBSET (Dev \ s_roster) : Answer(s_roster \cup S) # {}

\* (ap): every device read but the dead, every disk swapped in among them
\* declared dead too: the scan over every device it can read answers (a
\* declared device that came back is read). A remove of a dead device that
\* crashed mid-change included (OwnRoster). A declared device that came
\* back and is lost again is an ordinary fault until a dead open declares
\* it again (back): two trees cut at one gen are two contents, and a lost
\* vote between them is the documented true tie. (A cut claim and a cut
\* reservation of one tree were one too, review round 3 R3-F1, until
\* SettleTies.)
DeadNotStuck ==
    (/\ phase = "Down" /\ faulted \subseteq dead \ back /\ SlotsRead
     /\ \A d \in (Old \cup added) \ dead : ident[d])
        => Answer(Dev \ faulted) # {}

\* Reachability witness, expected VIOLATED (roster_dead_reach.cfg): a dead
\* device's remove commits.
DeadNeverRemoved ==
    ~(dead # {} /\ phase = "Idle" /\ dead \cap s_roster = {})

\* Reachability witness, expected VIOLATED (roster_dead_back_reach.cfg): a
\* declared device back as itself, then a second dead open's claim
\* acknowledged (MaxDead = 1 orders them).
DeadBackUnreached ==
    ~(back # {} /\ dead \ back # {})

=============================================================================
