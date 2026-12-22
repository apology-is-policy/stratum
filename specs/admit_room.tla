------------------------------ MODULE admit_room ------------------------------
(* What the answer "no room" of a refused op rests on (src/fs/fs.c,
   fs_txn_begin_claim_by, fs_press_admit, fs_migrate_admitted).

   An epoch has room for Cap; an op is admitted while its claim fits beside
   what the epoch already admitted, and a commit starts an epoch with all the
   room back. An op asks inside a shared span of the txn lock. Refused, it
   takes the lock exclusive, asks again if another op's commit moved the epoch
   since, commits, asks again, and keeps the lock as its span. A migrate asks
   step by step; a pass that a fresh epoch bought no step takes one step under
   the lock it commits under.

   AnswersTrue: an op answers "no room" only when its claim does not fit an
   epoch that holds nothing else. ClaimStands: what an op was admitted for is
   in the epoch its span writes in. Ends: each op ends. Ops start again for
   ever, so the epoch fills as often as it can.

   Left out: the sizes a claim is measured again at after a commit, the
   deletes' reserve, the frees a commit gives back only in part. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Ops, Migs, Large, TooLarge, Cap, Steps, None,
          BuggyLetGo,     \* the lock let go between the commit and the asking
          BuggyNoCommit,  \* another's commit is taken for the op's own
          BuggyOutside,   \* the claim asked for before the span, not again in it
          BuggyMigShared, \* the migrate asks after its commit in a shared span only
          BuggyMigAgain   \* ... and commits again until it finds room

VARIABLES pc, used, lock, readers, want, moved, left, fresh, one, none, stepped
vars == <<pc, used, lock, readers, want, moved, left, fresh, one, none, stepped>>

All == Ops \cup Migs
Claim(o) == IF o \in Large THEN 2 ELSE IF o \in TooLarge THEN Cap + 1 ELSE 1
Fits(o) == used + Claim(o) <= Cap
\* A waiting writer goes before the readers that come after it.
Gate == lock = None /\ want = {}

Init == /\ pc = [o \in All |-> "idle"]
        /\ used = 0 /\ lock = None /\ readers = {} /\ want = {}
        /\ moved = [o \in All |-> FALSE]
        /\ left = [m \in Migs |-> 0]
        /\ fresh = [m \in Migs |-> FALSE]
        /\ one = [m \in Migs |-> FALSE]
        /\ none = [m \in Migs |-> FALSE]
        /\ stepped = [m \in Migs |-> FALSE]

MigSame == UNCHANGED <<left, fresh, one, none, stepped>>
To(o, p) == pc' = [pc EXCEPT ![o] = p]

\* A commit gives all the room back and moves the epoch for whoever waits.
Commits == used' = 0 /\ moved' = [o \in All |-> TRUE]

-----------------------------------------------------------------------------
(* An op with one claim. *)

Begin(o) ==
    /\ pc[o] = "idle"
    /\ IF BuggyOutside
       THEN /\ UNCHANGED readers /\ To(o, "ask")
       ELSE /\ Gate /\ readers' = readers \cup {o} /\ To(o, "ask")
    /\ UNCHANGED <<used, lock, want, moved>> /\ MigSame

Ask(o) ==
    /\ pc[o] = "ask"
    /\ IF Fits(o)
       THEN /\ used' = used + Claim(o)
            /\ To(o, IF BuggyOutside THEN "enter" ELSE "span")
            /\ UNCHANGED <<readers, moved>>
       ELSE /\ readers' = readers \ {o}
            /\ To(o, "refused")
            /\ moved' = [moved EXCEPT ![o] = FALSE]
            /\ UNCHANGED used
    /\ UNCHANGED <<lock, want>> /\ MigSame

Enter(o) ==
    /\ pc[o] = "enter" /\ Gate
    /\ readers' = readers \cup {o} /\ To(o, "span")
    /\ UNCHANGED <<used, lock, want, moved>> /\ MigSame

Want(o) ==
    /\ pc[o] = "refused"
    /\ want' = want \cup {o} /\ To(o, "want")
    /\ UNCHANGED <<used, lock, readers, moved>> /\ MigSame

Lock(o) ==
    /\ pc[o] = "want" /\ lock = None /\ readers = {}
    /\ lock' = o /\ want' = want \ {o}
    /\ To(o, IF moved[o] THEN "again" ELSE "commit")
    /\ UNCHANGED <<used, readers, moved>> /\ MigSame

Again(o) ==
    /\ pc[o] = "again"
    /\ IF Fits(o)
       THEN used' = used + Claim(o) /\ To(o, "span") /\ UNCHANGED lock
       ELSE /\ UNCHANGED used
            /\ IF BuggyNoCommit THEN To(o, "noroom") /\ lock' = None
                                ELSE To(o, "commit") /\ UNCHANGED lock
    /\ UNCHANGED <<readers, want, moved>> /\ MigSame

Commit(o) ==
    /\ pc[o] = "commit" /\ Commits
    /\ lock' = IF BuggyLetGo THEN None ELSE lock
    /\ To(o, "pressed")
    /\ UNCHANGED <<readers, want>> /\ MigSame

Pressed(o) ==
    /\ pc[o] = "pressed"
    /\ IF BuggyLetGo
       THEN /\ Gate /\ UNCHANGED lock
            /\ readers' = IF Fits(o) THEN readers \cup {o} ELSE readers
       ELSE /\ lock' = IF Fits(o) THEN lock ELSE None
            /\ UNCHANGED readers
    /\ IF Fits(o) THEN used' = used + Claim(o) /\ To(o, "span")
                  ELSE UNCHANGED used /\ To(o, "noroom")
    /\ UNCHANGED <<want, moved>> /\ MigSame

End(o) ==
    /\ pc[o] = "span"
    /\ IF lock = o THEN lock' = None /\ UNCHANGED readers
                   ELSE readers' = readers \ {o} /\ UNCHANGED lock
    /\ To(o, "idle")
    /\ UNCHANGED <<used, want, moved>> /\ MigSame

Answer(o) ==
    /\ pc[o] = "noroom" /\ To(o, "idle")
    /\ UNCHANGED <<used, lock, readers, want, moved>> /\ MigSame

-----------------------------------------------------------------------------
(* A migrate: Steps claims of one, admitted one by one in a pass. *)

MStart(m) ==
    /\ pc[m] = "idle" /\ To(m, "begin")
    /\ left' = [left EXCEPT ![m] = Steps]
    /\ fresh' = [fresh EXCEPT ![m] = FALSE]
    /\ one' = [one EXCEPT ![m] = FALSE]
    /\ none' = [none EXCEPT ![m] = FALSE]
    /\ stepped' = [stepped EXCEPT ![m] = FALSE]
    /\ UNCHANGED <<used, lock, readers, want, moved>>

MBegin(m) ==
    /\ pc[m] = "begin" /\ Gate
    /\ readers' = readers \cup {m} /\ To(m, "pass")
    /\ UNCHANGED <<used, lock, want, moved>> /\ MigSame

MLeave(m) == IF lock = m THEN lock' = None /\ UNCHANGED readers
                         ELSE readers' = readers \ {m} /\ UNCHANGED lock

MStep(m) ==
    /\ pc[m] = "pass"
    /\ UNCHANGED <<want, moved, fresh, one>>
    /\ IF Fits(m) /\ ~(one[m] /\ stepped[m])
       THEN /\ used' = used + Claim(m)
            /\ left' = [left EXCEPT ![m] = @ - 1]
            /\ stepped' = [stepped EXCEPT ![m] = TRUE]
            /\ UNCHANGED none
            /\ IF left[m] = 1 THEN MLeave(m) /\ To(m, "idle")
                              ELSE UNCHANGED <<lock, readers, pc>>
       ELSE LET n == fresh[m] /\ ~stepped[m] IN
            /\ UNCHANGED <<used, left, stepped>>
            /\ MLeave(m)
            /\ none' = [none EXCEPT ![m] = n]
            /\ To(m, IF n /\ (one[m] \/ BuggyMigShared) THEN "noroom"
                                                       ELSE "refused")

MWant(m) ==
    /\ pc[m] = "refused" /\ To(m, "want") /\ want' = want \cup {m}
    /\ UNCHANGED <<used, lock, readers, moved>> /\ MigSame

MLock(m) ==
    /\ pc[m] = "want" /\ lock = None /\ readers = {}
    /\ lock' = m /\ want' = want \ {m} /\ To(m, "commit")
    /\ UNCHANGED <<used, readers, moved>> /\ MigSame

MCommit(m) ==
    LET keep == none[m] /\ ~BuggyMigAgain IN
    /\ pc[m] = "commit" /\ Commits
    /\ one' = [one EXCEPT ![m] = keep]
    /\ fresh' = [fresh EXCEPT ![m] = TRUE]
    /\ stepped' = [stepped EXCEPT ![m] = FALSE]
    /\ IF keep THEN UNCHANGED lock /\ To(m, "pass")
               ELSE lock' = None /\ To(m, "begin")
    /\ UNCHANGED <<readers, want, left, none>>

MAnswer(m) ==
    /\ pc[m] = "noroom" /\ To(m, "idle")
    /\ UNCHANGED <<used, lock, readers, want, moved>> /\ MigSame

-----------------------------------------------------------------------------

Goes(o) == \/ Ask(o) \/ Enter(o) \/ Want(o) \/ Lock(o) \/ Again(o)
           \/ Commit(o) \/ Pressed(o) \/ End(o) \/ Answer(o)
MGoes(m) == \/ MBegin(m) \/ MStep(m) \/ MWant(m) \/ MLock(m) \/ MCommit(m)
            \/ MAnswer(m)
Next == (\E o \in Ops : Begin(o) \/ Goes(o)) \/ (\E m \in Migs : MStart(m) \/ MGoes(m))
Spec == Init /\ [][Next]_vars

\* The gate lets a waiting writer in before the readers that come after it, but
\* says nothing among writers, nor that a reader finds it open: those two go
\* when they can again and again (SF).
Fair == /\ \A o \in Ops : WF_vars(Goes(o)) /\ SF_vars(Lock(o))
        /\ \A m \in Migs : WF_vars(MGoes(m)) /\ SF_vars(MLock(m)) /\ SF_vars(MBegin(m))
LiveSpec == Spec /\ Fair

TypeOK == used \in 0..Cap /\ (lock # None => readers = {})
AnswersTrue == \A o \in All : pc[o] = "noroom" => Claim(o) > Cap
InSpan == {o \in Ops : pc[o] = "span"}
ClaimStands == Cardinality(InSpan) + Cardinality(InSpan \cap Large) <= used
Ends == \A o \in All : pc[o] # "idle" ~> pc[o] = "idle"
=============================================================================
