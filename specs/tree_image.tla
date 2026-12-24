---------------------------- MODULE tree_image ----------------------------
(* An image tree (docs/reference/33-tree-image.md): the records of a module    *)
(* live in memory, and an engine tree on the disk is their image. It knows     *)
(* which keys were touched since the last commit and writes only those.        *)
(*                                                                           *)
(* What it must never lose: a key whose record in memory differs from the     *)
(* last durable image is touched, or in flight, or everything is (Cover).     *)
(* Then a flush makes the image equal to the memory, and a mount finds what   *)
(* memory held when the last commit that got its quorum was flushed           *)
(* (MountFindsIt).                                                            *)
(*                                                                           *)
(* A key stands for the leaf that holds it. A leaf that no longer reads must  *)
(* not stop a commit (CanFlush): the image is then written anew as a whole,   *)
(* and the old nodes are freed by the list of their places (NothingLeaks).    *)
EXTENDS Naturals, FiniteSets

CONSTANTS Keys, Vals, MaxChanges, MaxCommits, MaxDamage,
          \* The planted faults.
          AbortForgets,        \* an abort does not touch the keys in flight again
          FinalizeForgets,     \* a finalize also forgets what came after the flush
          TouchFailsSilently,  \* a touch without memory for its note says nothing
          ChangeWithoutTouch,  \* a module changes a record and tells nobody
          LeftOutForgets,      \* a commit that leaves the device out forgets its keys
          FailedFlushForgets,  \* a flush that fails half-way forgets what it had done
          FailedFlushKeeps,    \* ... and the engine keeps the half-done tree, forgotten
          NoRebuild,           \* a leaf that does not read stops the commit
          RebuildForgets       \* the rebuild's list misses a node of the old tree

None == 0
Rec  == Vals \cup {None}
ASSUME None \notin Vals

VARIABLES
    ram,        \* the module's records: the truth
    touched,    \* keys noted since the last flush
    all,        \* everything counts as touched
    flight,     \* the keys of the flush that is open
    flightAll,
    tree,       \* what the engine answers: its memory tree, or what it reads back
    dur,        \* the engine's durable root's content
    wrote,      \* what the open flush wrote
    shot,       \* ghost: ram as that flush saw it
    named,      \* what the uberblocks with a quorum name
    truth,      \* ghost: ram as the flush of that commit saw it
    phase,      \* "idle", "flushed", "landed" (the last uberblock has its quorum)
    changes, commits,
    nd, nw, nn, \* where the leaves lie: the durable tree's, the open flush's, the
                \* named one's (the commit that wrote the leaf; 0: there is none)
    used,       \* the places the pool counts as taken
    sup,        \* the places the open commit frees when it is final
    bad         \* leaves of the durable tree that do not read

data   == <<ram, touched, all, flight, flightAll, tree, dur, wrote, shot, named, truth,
            phase, changes, commits>>
places == <<nd, nw, nn, used, sup, bad>>
vars   == <<data, places>>

NoNode    == [k \in Keys |-> 0]
Places(n) == {<<k, n[k]>> : k \in {j \in Keys : n[j] # 0}}

Empty == [k \in Keys |-> None]

TypeOK ==
    /\ ram \in [Keys -> Rec] /\ tree \in [Keys -> Rec] /\ dur \in [Keys -> Rec]
    /\ wrote \in [Keys -> Rec] /\ shot \in [Keys -> Rec]
    /\ named \in [Keys -> Rec] /\ truth \in [Keys -> Rec]
    /\ touched \subseteq Keys /\ flight \subseteq Keys
    /\ all \in BOOLEAN /\ flightAll \in BOOLEAN
    /\ phase \in {"idle", "flushed", "landed"}
    /\ \A n \in {nd, nw, nn} : n \in [Keys -> 0..MaxCommits]
    /\ used \subseteq Keys \X (1..MaxCommits) /\ sup \subseteq used
    /\ bad \subseteq {k \in Keys : nd[k] # 0}

(* A new pool: no record, no tree, and everything touched.                    *)
Init ==
    /\ ram = Empty /\ named = Empty /\ truth = Empty
    /\ tree = Empty /\ dur = Empty
    /\ wrote = Empty /\ shot = Empty
    /\ touched = {} /\ all = TRUE
    /\ flight = {} /\ flightAll = FALSE
    /\ phase = "idle" /\ changes = 0 /\ commits = 0
    /\ nd = NoNode /\ nw = NoNode /\ nn = NoNode
    /\ used = {} /\ sup = {} /\ bad = {}

(* A module changes, adds or drops one record, at any time but inside a flush *)
(* (which reads the records in one hold of the module's lock).                *)
Change(k, v) ==
    /\ changes < MaxChanges /\ ram[k] # v
    /\ ram' = [ram EXCEPT ![k] = v]
    /\ changes' = changes + 1
    /\ \/ /\ touched' = touched \cup {k} /\ UNCHANGED all
       \/ /\ all' = (all \/ ~TouchFailsSilently)        \* no memory for the note
          /\ UNCHANGED touched
       \/ /\ ChangeWithoutTouch /\ UNCHANGED <<touched, all>>
    /\ UNCHANGED <<flight, flightAll, tree, dur, wrote, shot, named, truth, phase, commits, places>>

Due == IF all THEN Keys ELSE touched
Applied(done) == [k \in Keys |-> IF k \in done THEN ram[k] ELSE tree[k]]

Written == [k \in Keys |-> IF k \in Due THEN commits + 1 ELSE nd[k]]

(* A leaf is read before it is written, unless it is in memory: so a flush    *)
(* reaches the bad ones it has a key for.                                     *)
Flush ==
    /\ phase = "idle" /\ commits < MaxCommits /\ Due \cap bad = {}
    /\ commits' = commits + 1
    /\ tree' = Applied(Due) /\ wrote' = Applied(Due) /\ shot' = ram
    /\ flight' = touched /\ flightAll' = all
    /\ touched' = {} /\ all' = FALSE
    /\ phase' = "flushed"
    /\ nw' = Written
    /\ used' = used \cup {<<k, commits + 1>> : k \in Due}
    /\ sup' = {p \in Places(nd) : p[1] \in Due}
    /\ UNCHANGED <<ram, dur, named, truth, changes, nd, nn, bad>>

(* A leaf the flush needs does not read: an empty image, everything touched.  *)
Rebuild ==
    /\ phase = "idle" /\ commits < MaxCommits /\ Due \cap bad # {} /\ ~NoRebuild
    /\ commits' = commits + 1
    /\ tree' = ram /\ wrote' = ram /\ shot' = ram
    /\ flight' = touched /\ flightAll' = TRUE
    /\ touched' = {} /\ all' = FALSE
    /\ phase' = "flushed"
    /\ nw' = [k \in Keys |-> commits + 1]
    /\ used' = used \cup {<<k, commits + 1>> : k \in Keys}
    /\ sup' = {p \in Places(nd) : RebuildForgets => p[1] \notin bad}
    /\ UNCHANGED <<ram, dur, named, truth, changes, nd, nn, bad>>

(* No memory, no room or a write that fails, after some of the keys went in:  *)
(* the engine drops its memory tree and reads the durable one back.           *)
FlushFails ==
    /\ phase = "idle" /\ commits < MaxCommits
    /\ commits' = commits + 1
    /\ \E done \in SUBSET Due :
         /\ tree' = IF FailedFlushKeeps THEN Applied(done) ELSE dur
         /\ IF FailedFlushForgets \/ FailedFlushKeeps
              THEN touched' = Due \ done /\ all' = FALSE
              ELSE UNCHANGED <<touched, all>>
    /\ UNCHANGED <<ram, flight, flightAll, dur, wrote, shot, named, truth, phase, changes, places>>

(* The last uberblock has its quorum: from here a mount finds this commit.    *)
Lands ==
    /\ phase = "flushed"
    /\ named' = wrote /\ truth' = shot /\ phase' = "landed"
    /\ nn' = nw
    /\ UNCHANGED <<ram, touched, all, flight, flightAll, tree, dur, wrote, shot,
                   changes, commits, nd, nw, used, sup, bad>>

Finalize ==
    /\ phase = "landed"
    /\ dur' = wrote /\ flight' = {} /\ flightAll' = FALSE /\ phase' = "idle"
    /\ touched' = IF FinalizeForgets THEN {} ELSE touched
    /\ all' = (all /\ ~FinalizeForgets)
    /\ nd' = nw /\ used' = used \ sup /\ sup' = {}
    /\ bad' = {k \in bad : nw[k] = nd[k]}
    /\ UNCHANGED <<ram, tree, wrote, shot, named, truth, changes, commits, nw, nn>>

Abort ==
    /\ phase = "flushed"
    /\ tree' = dur /\ flight' = {} /\ flightAll' = FALSE /\ phase' = "idle"
    /\ touched' = IF AbortForgets THEN touched ELSE touched \cup flight
    /\ all' = (all \/ (flightAll /\ ~AbortForgets))
    /\ used' = used \ (Places(nw) \ Places(nd)) /\ sup' = {}
    /\ UNCHANGED <<ram, dur, wrote, shot, named, truth, changes, commits, nd, nw, nn, bad>>

(* A commit goes by without this image, its device FAULTED: the roots go on   *)
(* naming the last durable tree. What it finds when the device is back is     *)
(* told by Cover, not by MountFindsIt.                                        *)
LeftOut ==
    /\ phase = "idle" /\ commits < MaxCommits
    /\ commits' = commits + 1
    /\ touched' = IF LeftOutForgets THEN {} ELSE touched
    /\ all' = (all /\ ~LeftOutForgets)
    /\ UNCHANGED <<ram, flight, flightAll, tree, dur, wrote, shot, named, truth, phase, changes, places>>

(* A leaf goes bad. The image learns it only when it wants the leaf.          *)
Damage(k) ==
    /\ Cardinality(bad) < MaxDamage /\ nd[k] # 0 /\ k \notin bad
    /\ bad' = bad \cup {k}
    /\ UNCHANGED <<data, nd, nw, nn, used, sup>>

(* Power is lost, and a mount reads what the uberblocks name, between Lands   *)
(* and Finalize too. It takes as used what it reaches. A mount that cannot    *)
(* read the image is the business of the pool's copies, not of this.          *)
Crash ==
    /\ \A k \in bad : nn[k] # nd[k]
    /\ nd' = nn /\ used' = Places(nn) /\ sup' = {} /\ bad' = {}
    /\ ram' = named
    /\ tree' = named /\ dur' = named
    /\ touched' = {} /\ all' = FALSE /\ flight' = {} /\ flightAll' = FALSE
    /\ phase' = "idle"
    /\ UNCHANGED <<wrote, shot, named, truth, changes, commits, nw, nn>>

Next ==
    \/ \E k \in Keys, v \in Rec : Change(k, v)
    \/ \E k \in Keys : Damage(k)
    \/ Flush \/ Rebuild \/ FlushFails \/ Lands \/ Finalize \/ Abort \/ LeftOut \/ Crash

Spec == Init /\ [][Next]_vars

Cover ==
    /\ \A k \in Keys : ram[k] # dur[k] => all \/ flightAll \/ k \in touched \cup flight
    \* What the open flush did not take is touched for the next one.
    /\ phase # "idle" => \A k \in Keys : ram[k] # wrote[k] => all \/ k \in touched

(* The engine answers from the durable tree, or from the one being committed. *)
TreeIsKnown == tree = IF phase = "idle" THEN dur ELSE wrote

MountFindsIt == named = truth

NothingLeaks ==
    /\ used = Places(nd) \cup (IF phase = "idle" THEN {} ELSE Places(nw))
    /\ phase # "idle" => Places(nw) \cap sup = {}

CanFlush == phase = "idle" /\ commits < MaxCommits => ENABLED (Flush \/ Rebuild)
===========================================================================
