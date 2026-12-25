------------------------------ MODULE free_steps ------------------------------
(* An orphan whose records the pool has no room to drop at once goes a few at
   a time, a commit between (src/fs/fs.c fs_free_orphan, fs_orphan_step;
   src/inode/inode.c stm_inode_orphan_doom).

   One file, `Recs` records keyed by its number (extents, attributes, a
   directory's entries), an epoch with room for `Cap` writes. A free asks for
   all of them and the inode's own record in one span. Where no epoch has
   room for that, a step claims as many as an epoch that holds nothing else
   takes, halving until they fit, and under one lock of the inode index asks
   whether somebody holds the file, raises its generation and ends its
   creator's hold; then it drops them. The span keeps every commit out from
   the raise to the last drop. The inode's own record goes last.

   A fid `knows` the file's number and generation from its walk, and an open
   by them takes the index's lock and waits for nobody: it may come between
   any two steps. A raise makes what a fid knows stale, so it is written here
   as the fid knowing nothing; that no fid from before a rollback has the
   number a raise gives is inode.tla's (Doom). A creator (O_TMPFILE) may give the file a name
   while it holds it. A crash leaves what the last commit held; no fid and no
   creator is left, and a sweep finds the orphan.

   OpenWhole: whoever has the file open reads all of it. NamedWhole: a name
   never leads to a file some records of which are gone. NoneLeaks: no commit
   holds records keyed by an inode that is freed. StepsFew: each step takes a
   good part of an epoch. Goes: an orphan goes in the end.

   Left out: writes, which need an open fid; an area with no room for one
   record's drop, whose orphan stays; a drop that fails, which ends the free;
   a snapshot, under which a step makes no room (Goes is for an epoch whose
   room does not shrink); two frees of one file in turn, where one may find
   nothing left; what a sweep tries first (left_list, left_two). *)
EXTENDS Naturals, FiniteSets

CONSTANTS Fids, Recs, Cap, Crashes,
          BuggyWhole,       \* all at once or not at all, as before (fe)
          BuggyNoRaise,     \* a step leaves the generation as it is
          BuggyRaiseLate,   \* ... or raises it once the records are gone
          BuggyAskedBefore, \* who holds it is asked before the raise's lock
          BuggyKeepsHold,   \* the creator's hold outlives the step
          BuggyOwnFirst,    \* the inode's own record goes first
          BuggyOneByOne     \* a step takes one record

ASSUME Cap >= 2 /\ Recs >= Cap

VARIABLES st, recs,         \* the file, and the records keyed by it
          disk,             \* both, as the last commit has them
          fid, made,        \* what each fid has of it; its creator's hold
          used,             \* what the open epoch has admitted
          pc, own, n, took, \* the free that runs: the creator's own; the
                            \* records its step claimed; steps so far
          crashes
vars == <<st, recs, disk, fid, made, used, pc, own, n, took, crashes>>
file == <<st, recs, disk>>
free == <<pc, own, n, took>>

Open == \E f \in Fids : fid[f] = "open"
Held == Open \/ (made /\ ~own)
Stale == [f \in Fids |-> IF fid[f] = "knows" THEN "none" ELSE fid[f]]
\* No step holds the txn lock.
Unlocked == pc \in {"idle", "try"}
Live == [st |-> st, recs |-> recs]
Fits(k) == used + k <= Cap

\* A creator's fids know the file from its making.
Init == /\ \/ st = "named" /\ made = FALSE /\ fid = [f \in Fids |-> "none"]
           \/ st = "orphan" /\ made = TRUE /\ fid \in [Fids -> {"none", "knows"}]
        /\ recs = Recs /\ disk = Live
        /\ used = 0 /\ pc = "idle" /\ own = FALSE /\ n = 0 /\ took = 0
        /\ crashes = Crashes

-----------------------------------------------------------------------------
(* The clients. *)

Walk(f) ==
    /\ fid[f] = "none" /\ st = "named"
    /\ fid' = [fid EXCEPT ![f] = "knows"]
    /\ UNCHANGED <<file, made, used, free, crashes>>

Opens(f) ==
    /\ fid[f] = "knows"
    /\ fid' = [fid EXCEPT ![f] = IF st = "freed" THEN "none" ELSE "open"]
    /\ UNCHANGED <<file, made, used, free, crashes>>

Close(f) ==
    /\ fid[f] = "open"
    /\ fid' = [fid EXCEPT ![f] = "none"]
    /\ UNCHANGED <<file, made, used, free, crashes>>

\* The creator names it, or lets it go and it is its last close's.
Link ==
    /\ made /\ st = "orphan" /\ Unlocked /\ Fits(1)
    /\ st' = "named" /\ made' = FALSE /\ used' = used + 1
    /\ UNCHANGED <<recs, disk, fid, free, crashes>>

LetGo ==
    /\ made /\ pc = "idle" /\ made' = FALSE
    /\ UNCHANGED <<file, fid, used, free, crashes>>

\* The last name goes. Held, or with no room for its records in this span,
\* the file is an orphan from here.
Unlink ==
    /\ st = "named" /\ Unlocked /\ Fits(1)
    /\ IF Open \/ ~Fits(recs + 1)
       THEN /\ st' = "orphan" /\ used' = used + 1
            /\ UNCHANGED <<recs, fid>>
       ELSE /\ st' = "freed" /\ recs' = 0 /\ used' = used + recs + 1
            /\ fid' = Stale
    /\ UNCHANGED <<disk, made, free, crashes>>

Other ==
    /\ Unlocked /\ Fits(1) /\ used' = used + 1
    /\ UNCHANGED <<file, fid, made, free, crashes>>

Commit ==
    /\ Unlocked /\ used # 0
    /\ used' = 0 /\ disk' = Live
    /\ UNCHANGED <<st, recs, fid, made, free, crashes>>

Crash ==
    /\ crashes > 0 /\ crashes' = crashes - 1
    /\ st' = disk.st /\ recs' = disk.recs /\ UNCHANGED disk
    /\ fid' = [f \in Fids |-> "none"] /\ made' = FALSE
    /\ used' = 0 /\ pc' = "idle" /\ own' = FALSE /\ n' = 0 /\ took' = 0

-----------------------------------------------------------------------------
(* The free: the last close's, the sweep's, the unlink's own, the creator's.
   Its tries take the inode's pin one after another, so one runs at a time. *)

Begin ==
    /\ pc = "idle" /\ (st = "orphan" \/ recs # 0) /\ st # "named" /\ ~Open
    /\ pc' = "try" /\ own' = made /\ took' = 0
    /\ UNCHANGED <<file, fid, made, used, n, crashes>>

Ends == pc' = "idle" /\ own' = FALSE /\ n' = 0 /\ took' = 0

\* Named again, or somebody's: not this free's any more.
Busy ==
    /\ pc = "try" /\ (Held \/ st = "named")
    /\ Ends /\ UNCHANGED <<file, fid, made, used, crashes>>

\* All of it in one span: in this epoch, or in one a commit starts.
Whole ==
    /\ pc = "try" /\ st # "named" /\ ~Held /\ recs + 1 <= Cap
    /\ st' = "freed" /\ recs' = 0 /\ fid' = Stale /\ made' = FALSE
    /\ IF Fits(recs + 1) THEN used' = used + recs + 1 /\ UNCHANGED disk
                         ELSE used' = recs + 1 /\ disk' = Live
    /\ Ends /\ UNCHANGED crashes

\* The first of recs, recs / 2, ... that an epoch of its own has room for.
RECURSIVE Halved(_)
Halved(k) == IF k + 1 <= Cap THEN k ELSE Halved(k \div 2)

Claim ==
    /\ pc = "try" /\ st # "named" /\ ~Held /\ recs + 1 > Cap
    /\ IF BuggyWhole
       THEN Ends /\ UNCHANGED <<used, disk>>
       ELSE LET k == IF BuggyOneByOne THEN 1 ELSE Halved(recs) IN
            /\ used' = k + 1 /\ disk' = Live
            /\ n' = k /\ pc' = "raise" /\ UNCHANGED <<own, took>>
    /\ UNCHANGED <<st, recs, fid, made, crashes>>

\* stm_inode_orphan_doom: one hold of the index's lock.
Raise ==
    /\ pc = "raise"
    /\ IF Held /\ ~BuggyAskedBefore
       THEN Ends /\ UNCHANGED <<st, fid, made>>
       ELSE /\ pc' = "drop"
            /\ fid' = IF BuggyNoRaise \/ BuggyRaiseLate THEN fid ELSE Stale
            /\ made' = (made /\ BuggyKeepsHold)
            /\ st' = IF BuggyOwnFirst THEN "freed" ELSE st
            /\ UNCHANGED <<own, n, took>>
    /\ UNCHANGED <<recs, disk, used, crashes>>

Drop ==
    /\ pc = "drop"
    /\ recs' = recs - n /\ n' = 0 /\ took' = took + 1 /\ own' = FALSE
    /\ pc' = IF BuggyRaiseLate THEN "late" ELSE "try"
    /\ UNCHANGED <<st, disk, fid, made, used, crashes>>

Late ==
    /\ pc = "late" /\ pc' = "try" /\ fid' = Stale
    /\ UNCHANGED <<file, made, used, own, n, took, crashes>>

Goes1 == Busy \/ Whole \/ Claim \/ Raise \/ Drop \/ Late
Next == \/ \E f \in Fids : Walk(f) \/ Opens(f) \/ Close(f)
        \/ Link \/ LetGo \/ Unlink \/ Other \/ Commit \/ Crash
        \/ Begin \/ Goes1
Spec == Init /\ [][Next]_vars
LiveSpec == /\ Spec /\ WF_vars(Begin) /\ WF_vars(Goes1)
            /\ \A f \in Fids : WF_vars(Close(f))

-----------------------------------------------------------------------------

TypeOK == /\ st \in {"named", "orphan", "freed"} /\ recs \in 0..Recs
          /\ used \in 0..Cap /\ n \in 0..Recs
          /\ pc \in {"idle", "try", "raise", "drop", "late"}
OpenWhole == Open => st # "freed" /\ recs = Recs
NamedWhole == st = "named" => recs = Recs
NoneLeaks == disk.st = "freed" => disk.recs = 0
\* A claim that did not fit was Cap records or more; its half is Cap \div 2.
StepsFew == took * (Cap \div 2) < Recs - (Cap - 1) + (Cap \div 2)
Goes == st = "orphan" ~> st # "orphan"
=============================================================================
