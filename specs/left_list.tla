------------------------------ MODULE left_list ------------------------------
(* The list a dataset's sweeps of left orphans work from (T0.28):           *)
(* src/inode/inode.c stm_inode_left_next, stm_inode_left_add, and           *)
(* src/fs/fs.c fs_sweep_after. fid.tla says who is an orphan nobody holds;  *)
(* there the list has no end and a sweep's free always works. Here it holds *)
(* Cap entries a part, some orphans cannot be freed (their free finds no    *)
(* room, or does not read), some are somebody's still, and a sweep ends     *)
(* after Bound that stay, for each may have cost a commit.                  *)
(*                                                                          *)
(*   win    what a scan of the records met, in key order; more: records     *)
(*          past lo may hold others.                                        *)
(*   back   those added one by one since: a free that failed. Oldest first, *)
(*          `seen` if that free began since the sweep that runs did.        *)
(*   lost   back had no room for one; only a scan from the start meets it.  *)
(*          `owed`: for one the sweep that runs has yet to try (lost_tick). *)
(*          A sweep scans so once before what back holds, and again after.  *)
(*                                                                          *)
(* Inos are 1..N in key order. One sweep runs at a time: left_two.tla has   *)
(* those beside each other. A close beside it (`closing`: its free has      *)
(* failed, the orphan is not listed yet) lists one as its free found it, and*)
(* takes a place from one the sweep may have yet to try. An orphan whose    *)
(* close still runs is that close's: pool_order.tla says who waits for it.  *)
(* Not modelled: a scan that fails (its rest waits for the next mount).     *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    N, Cap, Bound,
    BuggyScanWaits,     \* the scan goes on once nothing at all is listed
    BuggyForgets,       \* back drops one and nobody notes it
    BuggyNoSecondScan,  \* ... noted, and no sweep scans again
    BuggyOneScan,       \* ... and a sweep does so once at most
    BuggyScansOn,       \* ... and does so for what it has tried too
    BuggyCloseLate,     \* a close says when it lists one, not when it began
    BuggyOffersAgain,   \* back offers what this sweep added to it
    BuggyCountsHeld,    \* a held one counts as one that stays
    BuggyHeadOnly,      \* a sweep looks no further than back's first
    BuggyScanFirst      \* a scan from the start always comes before back

\* A sweep that gives up after more than the list holds may have lost one to
\* it that it never tried (inode.h STM_INODE_LEFT_MAX, fs.c FS_SWEEP_FULL).
ASSUME Bound <= Cap

Inos == 1..N
Each == 2               \* what a small sweep is offered

VARIABLES
    orph, stays, held,  \* the orphans; those no free takes; those open
    closing,            \* closes that ran, their orphan not listed yet
    win, more, lo, back, lost, owed,
    sw                  \* the sweep that runs; `real`: frees that failed;
                        \* `since`: those tried since the last scan it owed;
                        \* `scans`: those from the start, but for what a
                        \* close beside it adds
list == <<win, more, lo, back, lost, owed>>
vars == <<orph, stays, held, closing, list, sw>>

NoSweep == [on |-> FALSE, full |-> FALSE, again |-> FALSE, went |-> 0,
            stayed |-> 0, real |-> 0, offers |-> 0, there |-> {}, tried |-> {},
            since |-> {}, twice |-> FALSE, scans |-> 0, all |-> TRUE]

Range(q) == {q[k] : k \in 1..Len(q)}
Listed   == {b.ino : b \in Range(back)}
Closing  == {c.ino : c \in closing}
Waiting  == orph \ held

\* The first Cap of S, in key order.
RECURSIVE Take(_, _)
Take(S, n) == IF S = {} \/ n = 0 THEN <<>>
              ELSE LET m == CHOOSE i \in S : \A j \in S : i <= j
                   IN <<m>> \o Take(S \ {m}, n - 1)

Scan(from, past) ==
    LET met == {i \in orph : i > from} \ past
        w   == Take(met, Cap)
    IN [win |-> w, more |-> Cardinality(met) > Cap,
        lo |-> IF w = <<>> THEN from ELSE w[Len(w)]]

\* A mount, or a rollback: nothing is open, and the first scan has run.
Init ==
    /\ orph \in SUBSET Inos
    /\ stays \in SUBSET orph
    /\ held \in SUBSET orph
    /\ LET s == Scan(0, {}) IN win = s.win /\ more = s.more /\ lo = s.lo
    /\ back = <<>> /\ lost = FALSE /\ owed = FALSE
    /\ closing = {}
    /\ sw = NoSweep

\* stm_inode_left_add of i, with the list's parts as given: listed already,
\* the later of the two tries is what counts.
Add(i, seen, wn, b, l, o) ==
    LET there == i \in Range(wn)
                 \/ \E e \in Range(b) : e.ino = i /\ (e.seen \/ ~seen)
        b1    == SelectSeq(b, LAMBDA e : e.ino # i)
        full  == Len(b1) = Cap
    IN IF there THEN [back |-> b, lost |-> l, owed |-> o]
       ELSE [back |-> Append(IF full THEN Tail(b1) ELSE b1,
                             [ino |-> i, seen |-> seen]),
             lost |-> l \/ (full /\ ~BuggyForgets),
             owed |-> o \/ (full /\ ~BuggyForgets /\ ~Head(b1).seen)]

Begin(full) ==
    /\ ~sw.on
    /\ full \/ win # <<>> \/ more \/ back # <<>> \/ lost
    /\ sw' = [NoSweep EXCEPT !.on = TRUE, !.full = full, !.there = Waiting]
    /\ back' = [k \in 1..Len(back) |-> [back[k] EXCEPT !.seen = FALSE]]
    /\ closing' = {[c EXCEPT !.seen = FALSE] : c \in closing}
    /\ owed' = lost
    /\ UNCHANGED <<orph, stays, held, win, more, lo, lost>>

\* What a sweep that freed nothing owes the op: every orphan there was as it
\* began, nobody's still, whose close is done, it tried.
TriedThere == (sw.there \cap Waiting) \ Closing \subseteq sw.tried

Ends(w) == IF w.full THEN w.went = Bound \/ w.stayed = Bound
           ELSE w.offers = Each

\* The free of i, offered by the list with its parts as given.
Free(i, w) ==
    LET s1 == [sw EXCEPT !.offers = IF sw.full THEN 0 ELSE @ + 1,
                         !.tried = @ \cup {i},
                         !.since = w.since \cup {i},
                         !.twice = @ \/ i \in w.since,
                         !.again = w.again, !.scans = w.scans]
    IN /\ win' = w.win /\ more' = w.more /\ lo' = w.lo
       /\ CASE i \notin orph \/ i \in held ->
                  /\ back' = w.back /\ lost' = w.lost /\ owed' = w.owed
                  /\ orph' = orph
                  /\ sw' = IF BuggyCountsHeld /\ i \in held
                           THEN [s1 EXCEPT !.stayed = @ + 1] ELSE s1
            [] i \in Waiting /\ i \in stays ->
                  /\ LET a == Add(i, TRUE, w.win, w.back, w.lost, w.owed)
                     IN back' = a.back /\ lost' = a.lost /\ owed' = a.owed
                  /\ sw' = [s1 EXCEPT !.stayed = @ + 1, !.real = @ + 1]
                  /\ orph' = orph
            [] OTHER ->
                  /\ back' = w.back /\ lost' = w.lost /\ owed' = w.owed
                  /\ orph' = orph \ {i}
                  /\ sw' = [s1 EXCEPT !.went = @ + 1]

\* One stm_inode_left_next, and the free of what it offers.
Next1 ==
    /\ sw.on /\ ~Ends(sw)
    /\ LET scans == win = <<>> /\ (BuggyScanWaits => back = <<>>)
           s1    == IF scans /\ more THEN Scan(lo, Listed)
                    ELSE [win |-> win, more |-> more, lo |-> lo]
           \* in_left_back_find: a close may have listed one behind others
           \* the sweep has added.
           mine  == {k \in 1..Len(back) : /\ ~back[k].seen \/ BuggyOffersAgain
                                          /\ BuggyHeadOnly => k = 1}
           start == /\ scans /\ s1.win = <<>> /\ ~s1.more
                    /\ lost /\ (owed \/ BuggyScansOn)
                    /\ sw.full \/ back = <<>>
                    /\ sw.scans = 0 \/ mine = {} \/ BuggyScanFirst
                    /\ ~BuggyNoSecondScan /\ ~(BuggyOneScan /\ sw.again)
           s     == IF start THEN Scan(0, Listed) ELSE s1
           w     == [win |-> s.win, more |-> s.more, lo |-> s.lo,
                     back |-> back, lost |-> lost /\ ~start,
                     owed |-> owed /\ ~start,
                     since |-> IF start /\ owed THEN {} ELSE sw.since,
                     scans |-> IF start THEN sw.scans + 1 ELSE sw.scans,
                     again |-> BuggyOneScan /\ (sw.again \/ start)]
       IN IF s.win # <<>>
          THEN Free(Head(s.win), [w EXCEPT !.win = Tail(s.win)])
          ELSE IF mine # {}
          THEN LET k == CHOOSE k \in mine : \A j \in mine : k <= j
               IN Free(back[k].ino,
                       [w EXCEPT !.back = SubSeq(back, 1, k - 1)
                                          \o SubSeq(back, k + 1, Len(back))])
          ELSE \* none is left for this sweep
               /\ win' = w.win /\ more' = w.more /\ lo' = w.lo
               /\ back' = back /\ lost' = w.lost /\ owed' = w.owed
               /\ sw' = [NoSweep EXCEPT
                    !.all = sw.full /\ sw.went = 0 => TriedThere]
               /\ UNCHANGED orph
    /\ UNCHANGED <<stays, held, closing>>

\* A full sweep that frees nothing and says so on fewer than Bound that
\* stay is an op's false ENOSPC if something it did not try would go.
End ==
    /\ sw.on /\ Ends(sw)
    /\ sw' = [NoSweep EXCEPT
         !.all = sw.full /\ sw.went = 0 /\ sw.real < Bound => TriedThere]
    /\ UNCHANGED <<orph, stays, held, closing, list>>

\* The last close of an orphan frees it, or finds that it stays; then it
\* lists it.
Close(i) ==
    /\ i \in held
    /\ held' = held \ {i}
    /\ IF i \in stays
       THEN closing' = closing \cup {[ino |-> i, seen |-> sw.on]} /\ orph' = orph
       ELSE orph' = orph \ {i} /\ closing' = closing
    /\ UNCHANGED <<stays, list, sw>>

Lists(c) ==
    /\ c \in closing
    /\ closing' = closing \ {c}
    /\ IF c.ino \notin orph THEN UNCHANGED list
       ELSE LET a == Add(c.ino, IF BuggyCloseLate THEN sw.on ELSE c.seen,
                         win, back, lost, owed)
            IN /\ back' = a.back /\ lost' = a.lost /\ owed' = a.owed
               /\ UNCHANGED <<win, more, lo>>
    \* Tried between the two steps and lost again: it comes round once more.
    \* What it pushes off is worth a scan.
    /\ sw' = [sw EXCEPT !.since = @ \ {c.ino}, !.scans = IF @ = 2 THEN 1 ELSE @]
    /\ UNCHANGED <<orph, stays, held>>

\* What kept an orphan from being freed goes away.
Relents(i) ==
    /\ i \in stays
    /\ stays' = stays \ {i}
    /\ UNCHANGED <<orph, held, closing, list, sw>>

Next ==
    \/ \E full \in BOOLEAN : Begin(full)
    \/ Next1
    \/ End
    \/ \E i \in Inos : Close(i) \/ Relents(i)
    \/ \E c \in closing : Lists(c)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next1) /\ WF_vars(End)
             /\ SF_vars(Begin(TRUE)) /\ WF_vars(\E c \in closing : Lists(c))

-----------------------------------------------------------------------------
TypeOK ==
    /\ Len(win) <= Cap /\ Len(back) <= Cap
    /\ stays \subseteq Inos /\ held \subseteq orph
    /\ Cardinality(Listed) = Len(back)
    /\ Listed \cap Range(win) = {}
    /\ Closing \subseteq Inos /\ (owed => lost)

\* Every orphan nobody holds is listed, ahead of the scan, or known to be
\* lost to the list.
NoneForgotten ==
    \A i \in Waiting : \/ i \in Range(win) \/ (more /\ i > lo)
                       \/ i \in Listed \/ lost \/ i \in Closing

\* A sweep tries one once, but for what it meets again in a scan it owed, or
\* a close lists late.
TriesOnce == ~sw.twice

\* However many stay, a sweep reads all the records twice at most, and once
\* more for each close that lists one beside it.
ScansFew == sw.scans <= 2

\* A full sweep that frees nothing tried every orphan there was, or Bound
\* that stayed.
FullTriesAll == sw.all

\* An orphan that can go goes, whatever stays before it.
AllThatCanGo ==
    \A i \in Inos : (i \in Waiting /\ i \notin stays) ~> i \notin orph
=============================================================================
