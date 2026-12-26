---------------------------- MODULE cold_rollback ----------------------------
(***************************************************************************)
(* How a rollback pays for cold records. dead_tree.tla has the rule for a  *)
(* block, which one entry names; a cold record is named by its hash, and   *)
(* many records may share one. So the store of the dead counts: an entry   *)
(* <<hash, born, died>> says how many records of that hash with those      *)
(* gens were dropped, and each one still owns its reference.               *)
(*                                                                         *)
(* A rollback to snapshot s gives back                                     *)
(*   - what the old tree holds and the view does not, as multisets of      *)
(*     identity: hash and gens, never the key, for COLLAPSE and INSERT     *)
(*     move a record and keep its reference;                               *)
(*   - every entry that died since s and was born since s.                 *)
(* An entry that died since s and was born before it is a record of the    *)
(* view: it lives again, and takes its reference along.                    *)
(*                                                                         *)
(* The old tree is the tree after every drop, so a commit precedes the     *)
(* walks: a drop already paid for must not be found again.                 *)
(*                                                                         *)
(* Left out: a delete frees in steps (dead_tree.tla), here at once. Blocks *)
(* and nodes. Clones (a rollback past a cloned snapshot is refused).       *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    NRecords,
    NHashes,
    NSnaps,
    BuggyOldIsCommitted,    \* the walks read the last committed root
    BuggyMatchByKey,        \* a record partners only at the view's own key
    BuggyMatchByHash,       \* a record partners with any of its hash
    BuggyEntryNotCounted,   \* a second record of the same entry is not added
    BuggyViewGivenBack      \* the entries born before s are given back too

ASSUME NRecords \in Nat /\ NHashes \in Nat \ {0} /\ NSnaps \in Nat

Records == 1..NRecords
Hashes == 1..NHashes
Snaps == 1..NSnaps
Births == 0..NSnaps

VARIABLES
    rc,         \* [Hashes -> Int], the CAS count
    hash,       \* [Records -> 0..NHashes], 0 before it is written
    born,       \* [Records -> Births], `last` when it was written
    live,       \* SUBSET Records
    committed,  \* live as of the last commit
    key,        \* [Records -> 0..1], flipped by a move
    last,       \* the newest snapshot ever taken
    present,    \* SUBSET Snaps
    view,       \* [Snaps -> SUBSET Records]
    viewKey,    \* [Snaps -> [Records -> 0..1]]
    entries     \* [Hashes \X Births \X Snaps -> Nat]

vars == <<rc, hash, born, live, committed, key, last, present, view, viewKey, entries>>

HashCount(set, h) == Cardinality({r \in set: hash[r] = h})
Max0(x) == IF x > 0 THEN x ELSE 0

RECURSIVE Sum(_, _)
Sum(f, set) == IF set = {} THEN 0
               ELSE LET x == CHOOSE x \in set: TRUE IN f[x] + Sum(f, set \ {x})

\* How many records of hash h the entries in `gens` stand for.
Listed(h, gens) == Sum([g \in gens |-> entries[<<h, g[1], g[2]>>]], gens)
Gens == Births \X Snaps

HeldBy(b, d) == {s \in present: b < s /\ s <= d}

Init ==
    /\ rc = [h \in Hashes |-> 0]
    /\ hash = [r \in Records |-> 0]
    /\ born = [r \in Records |-> 0]
    /\ live = {}
    /\ committed = {}
    /\ key = [r \in Records |-> 0]
    /\ last = 0
    /\ present = {}
    /\ view = [s \in Snaps |-> {}]
    /\ viewKey = [s \in Snaps |-> [r \in Records |-> 0]]
    /\ entries = [e \in Hashes \X Births \X Snaps |-> 0]

Write(r, h) ==
    /\ hash[r] = 0
    /\ hash' = [hash EXCEPT ![r] = h]
    /\ born' = [born EXCEPT ![r] = last]
    /\ rc' = [rc EXCEPT ![h] = @ + 1]
    /\ live' = live \union {r}
    /\ UNCHANGED <<committed, key, last, present, view, viewKey, entries>>

(* COLLAPSE or INSERT. *)
Move(r) ==
    /\ r \in live
    /\ key' = [key EXCEPT ![r] = 1 - @]
    /\ UNCHANGED <<rc, hash, born, live, committed, last, present, view, viewKey, entries>>

Drop(r) ==
    /\ r \in live
    /\ live' = live \ {r}
    /\ IF HeldBy(born[r], last) = {}
       THEN /\ rc' = [rc EXCEPT ![hash[r]] = @ - 1]
            /\ UNCHANGED entries
       ELSE /\ entries' = [entries EXCEPT ![<<hash[r], born[r], last>>] =
                               IF BuggyEntryNotCounted THEN 1 ELSE @ + 1]
            /\ UNCHANGED rc
    /\ UNCHANGED <<hash, born, committed, key, last, present, view, viewKey>>

Commit ==
    /\ committed # live
    /\ committed' = live
    /\ UNCHANGED <<rc, hash, born, live, key, last, present, view, viewKey, entries>>

TakeSnap ==
    /\ last < NSnaps
    /\ last' = last + 1
    /\ present' = present \union {last + 1}
    /\ view' = [view EXCEPT ![last + 1] = live]
    /\ viewKey' = [viewKey EXCEPT ![last + 1] = key]
    /\ committed' = live
    /\ UNCHANGED <<rc, hash, born, live, key, entries>>

\* Takes the entries of `gens` out of the store.
Struck(gens) == [e \in DOMAIN entries |-> IF <<e[2], e[3]>> \in gens THEN 0 ELSE entries[e]]

SnapDelete(s) ==
    /\ s \in present
    /\ present' = present \ {s}
    /\ view' = [view EXCEPT ![s] = {}]
    /\ LET free == {g \in Gens: {t \in HeldBy(g[1], g[2]): t # s} = {}}
       IN /\ rc' = [h \in Hashes |-> rc[h] - Listed(h, free)]
          /\ entries' = Struck(free)
    /\ UNCHANGED <<hash, born, live, committed, key, last, viewKey>>

Rollback(s) ==
    /\ s \in present
    /\ LET old == IF BuggyOldIsCommitted THEN committed ELSE live
           same(set, k, h, b, at) ==
               Cardinality({r \in set: /\ hash[r] = h
                                       /\ (BuggyMatchByHash \/ born[r] = b)
                                       /\ (~BuggyMatchByKey \/ k[r] = at)})
           ids == (IF BuggyMatchByHash THEN {0} ELSE Births) \X
                  (IF BuggyMatchByKey THEN 0..1 ELSE {0})
           diverged(h) ==
               Sum([i \in ids |-> Max0(same(old, key, h, i[1], i[2]) -
                                       same(view[s], viewKey[s], h, i[1], i[2]))], ids)
           since == {g \in Gens: g[2] >= s}
           gone == {g \in since: g[1] >= s \/ BuggyViewGivenBack}
       IN /\ rc' = [h \in Hashes |-> rc[h] - diverged(h) - Listed(h, gone)]
          /\ entries' = Struck(since)
    /\ present' = {t \in present: t <= s}
    /\ view' = [t \in Snaps |-> IF t > s THEN {} ELSE view[t]]
    /\ live' = view[s]
    /\ committed' = view[s]
    /\ key' = [r \in Records |-> IF r \in view[s] THEN viewKey[s][r] ELSE key[r]]
    /\ UNCHANGED <<hash, born, last, viewKey>>

\* Each step is one whole API call, so no state is mid-operation and a
\* caller may stop at any of them. This step turns TLC's deadlock check off
\* for the module: a call wedged while its budgets remain shows only
\* through an invariant.
Terminating == UNCHANGED vars

Next ==
    \/ \E r \in Records, h \in Hashes: Write(r, h)
    \/ \E r \in Records: Move(r)
    \/ \E r \in Records: Drop(r)
    \/ Commit
    \/ TakeSnap
    \/ \E s \in Snaps: SnapDelete(s)
    \/ \E s \in Snaps: Rollback(s)
    \/ Terminating

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ rc \in [Hashes -> Int]
    /\ live \subseteq Records
    /\ present \subseteq 1..last
    /\ \A e \in DOMAIN entries: entries[e] \in 0..NRecords

Reachable == live \union UNION {view[s]: s \in present}

(* A record anything can read still has its reference. *)
ReaderSafe ==
    \A h \in Hashes: rc[h] >= HashCount(Reachable, h)

(* A reference for every live record and every one an entry counts, and no *)
(* other: one too many is a chunk nobody ever gives back.                  *)
Counted ==
    \A h \in Hashes: rc[h] = HashCount(live, h) + Listed(h, Gens)

=============================================================================
