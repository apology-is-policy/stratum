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
(*          `seen` once the sweep that runs added it.                       *)
(*   lost   back had no room for one; only a scan from the start meets it.  *)
(*                                                                          *)
(* Inos are 1..N in key order. One sweep runs at a time: left_two.tla has   *)
(* those beside each other. A close beside the sweep that lists an orphan   *)
(* takes a place, and what goes to make room (`off`) may be one the sweep   *)
(* has yet to try: that one alone is excused.                               *)
(* Not modelled: a scan that fails (its rest waits for the next mount).     *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    N, Cap, Bound,
    BuggyScanWaits,     \* the scan goes on once nothing at all is listed
    BuggyForgets,       \* back drops one and nobody notes it
    BuggyNoSecondScan,  \* ... noted, and no sweep scans again
    BuggyOffersAgain,   \* back offers what this sweep added to it
    BuggyCountsHeld,    \* a held one counts as one that stays
    BuggyCloseFirst     \* a close lists its orphan at the head

\* A sweep that gives up after more than the list holds may have lost one to
\* it that it never tried (inode.h STM_INODE_LEFT_MAX, fs.c FS_SWEEP_FULL).
ASSUME Bound <= Cap

Inos == 1..N
Each == 2               \* what a small sweep is offered

VARIABLES
    orph, stays, held,  \* the orphans; those no free takes; those open
    win, more, lo, back, lost,
    sw                  \* the sweep that runs; `real`: frees that failed;
                        \* `beside`: a close listed one meanwhile
vars == <<orph, stays, held, win, more, lo, back, lost, sw>>

NoSweep == [on |-> FALSE, full |-> FALSE, again |-> FALSE, went |-> 0,
            stayed |-> 0, real |-> 0, offers |-> 0, there |-> {}, tried |-> {},
            beside |-> FALSE, off |-> {},
            twice |-> FALSE, all |-> TRUE]

Range(q) == {q[k] : k \in 1..Len(q)}
Listed   == {b.ino : b \in Range(back)}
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
    /\ back = <<>> /\ lost = FALSE
    /\ sw = NoSweep

\* stm_inode_left_add of i, with the list's parts as given.
Add(i, wn, b, l) ==
    IF i \in Range(wn) \/ i \in {e.ino : e \in Range(b)}
    THEN [back |-> b, lost |-> l]
    ELSE LET full == Len(b) = Cap
         IN [back |-> Append(IF full THEN Tail(b) ELSE b,
                             [ino |-> i, seen |-> sw.on]),
             lost |-> l \/ (full /\ ~BuggyForgets)]

Begin(full) ==
    /\ ~sw.on
    /\ full \/ win # <<>> \/ more \/ back # <<>> \/ lost
    /\ sw' = [NoSweep EXCEPT !.on = TRUE, !.full = full, !.there = Waiting]
    /\ back' = [k \in 1..Len(back) |-> [back[k] EXCEPT !.seen = FALSE]]
    /\ UNCHANGED <<orph, stays, held, win, more, lo, lost>>

Ends(w) == IF w.full THEN w.went = Bound \/ w.stayed = Bound
           ELSE w.offers = Each

\* The free of i, offered by the list with its parts as given.
Free(i, w) ==
    LET s1 == [sw EXCEPT !.offers = IF sw.full THEN 0 ELSE @ + 1,
                         !.tried = @ \cup {i},
                         !.twice = @ \/ (i \in sw.tried /\ ~w.again),
                         !.again = w.again]
    IN /\ win' = w.win /\ more' = w.more /\ lo' = w.lo
       /\ CASE i \notin orph \/ i \in held ->
                  /\ back' = w.back /\ lost' = w.lost /\ orph' = orph
                  /\ sw' = IF BuggyCountsHeld /\ i \in held
                           THEN [s1 EXCEPT !.stayed = @ + 1] ELSE s1
            [] i \in Waiting /\ i \in stays ->
                  /\ LET a == Add(i, w.win, w.back, w.lost)
                     IN /\ back' = a.back /\ lost' = a.lost
                        /\ sw' = [s1 EXCEPT !.stayed = @ + 1, !.real = @ + 1,
                             !.off = @ \cup ({e.ino : e \in Range(w.back)} \ {e.ino : e \in Range(a.back)})]
                  /\ orph' = orph
            [] OTHER ->
                  /\ back' = w.back /\ lost' = w.lost
                  /\ orph' = orph \ {i}
                  /\ sw' = [s1 EXCEPT !.went = @ + 1]

\* One stm_inode_left_next, and the free of what it offers.
Next1 ==
    /\ sw.on /\ ~Ends(sw)
    /\ LET scans == win = <<>> /\ (BuggyScanWaits => back = <<>>)
           s1    == IF scans /\ more THEN Scan(lo, Listed)
                    ELSE [win |-> win, more |-> more, lo |-> lo]
           start == /\ scans /\ s1.win = <<>> /\ ~s1.more
                    /\ lost /\ ~sw.again
                    /\ sw.full \/ back = <<>>
                    /\ ~BuggyNoSecondScan
           s     == IF start THEN Scan(0, Listed) ELSE s1
           w     == [win |-> s.win, more |-> s.more, lo |-> s.lo,
                     back |-> back, lost |-> lost /\ ~start,
                     again |-> sw.again \/ start]
       IN IF s.win # <<>>
          THEN Free(Head(s.win), [w EXCEPT !.win = Tail(s.win)])
          ELSE IF back # <<>> /\ (~Head(back).seen \/ BuggyOffersAgain)
          THEN Free(Head(back).ino, [w EXCEPT !.back = Tail(back)])
          ELSE \* none is left for this sweep
               /\ win' = w.win /\ more' = w.more /\ lo' = w.lo
               /\ back' = back /\ lost' = w.lost
               /\ sw' = [NoSweep EXCEPT
                    !.all = sw.full /\ sw.went = 0 =>
                            sw.there \cap Waiting \subseteq sw.tried \cup (IF sw.beside THEN sw.off ELSE {})]
               /\ UNCHANGED orph
    /\ UNCHANGED <<stays, held>>

\* A full sweep that frees nothing and says so on fewer than Bound that
\* stay is an op's false ENOSPC if something it did not try would go.
End ==
    /\ sw.on /\ Ends(sw)
    /\ sw' = [NoSweep EXCEPT
         !.all = sw.full /\ sw.went = 0 /\ sw.real < Bound =>
                     sw.there \cap Waiting \subseteq sw.tried \cup (IF sw.beside THEN sw.off ELSE {})]
    /\ UNCHANGED <<orph, stays, held, win, more, lo, back, lost>>

\* The last close of an orphan frees it, or lists it.
Close(i) ==
    /\ i \in held
    /\ held' = held \ {i}
    /\ IF i \in stays
       THEN LET a0 == Add(i, win, back, lost)
                n0 == Len(a0.back)
                a == IF BuggyCloseFirst /\ n0 > 0 /\ a0.back[n0].ino = i
                     THEN [a0 EXCEPT !.back = <<a0.back[n0]>> \o SubSeq(a0.back, 1, n0 - 1)]
                     ELSE a0
            IN /\ back' = a.back /\ lost' = a.lost /\ orph' = orph
               /\ sw' = [sw EXCEPT !.beside = TRUE,
                      !.off = @ \cup (Listed \ {e.ino : e \in Range(a.back)})]
       ELSE orph' = orph \ {i} /\ UNCHANGED <<back, lost, sw>>
    /\ UNCHANGED <<stays, win, more, lo>>

\* What kept an orphan from being freed goes away.
Relents(i) ==
    /\ i \in stays
    /\ stays' = stays \ {i}
    /\ UNCHANGED <<orph, held, win, more, lo, back, lost, sw>>

Next ==
    \/ \E full \in BOOLEAN : Begin(full)
    \/ Next1
    \/ End
    \/ \E i \in Inos : Close(i) \/ Relents(i)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next1) /\ WF_vars(End)
             /\ SF_vars(Begin(TRUE))

-----------------------------------------------------------------------------
TypeOK ==
    /\ Len(win) <= Cap /\ Len(back) <= Cap
    /\ stays \subseteq Inos /\ held \subseteq orph
    /\ Cardinality(Listed) = Len(back)
    /\ Listed \cap Range(win) = {}

\* Every orphan nobody holds is listed, ahead of the scan, or known to be
\* lost to the list.
NoneForgotten ==
    \A i \in Waiting : \/ i \in Range(win) \/ (more /\ i > lo)
                       \/ i \in Listed \/ lost

\* A sweep tries one once, but for the second scan.
TriesOnce == ~sw.twice

\* A full sweep that frees nothing tried every orphan there was, or Bound
\* that stayed, but for what a close beside it had to make room of.
FullTriesAll == sw.all

\* An orphan that can go goes, whatever stays before it.
AllThatCanGo ==
    \A i \in Inos : (i \in Waiting /\ i \notin stays) ~> i \notin orph
=============================================================================
