------------------------------ MODULE dead_tree ------------------------------
(* What only snapshots name, as one tree whose entries never move.

   Snapshots are numbered 1, 2, ... in the order they were taken; `last` is the
   newest number ever given. A block carries `born`, the value of `last` when it
   was written: snapshot s sees it iff born < s and it was live when s was taken.
   Dropped from the live tree it gets `died`, the value of `last` at the drop. So
   a PRESENT snapshot s still names a dropped block iff born < s <= died, and the
   entry <<born, died>> says for ever who may hold it: a delete moves nothing.
   (The code writes generations for the numbers: the capture's own for s.)

   A drop nobody holds frees the block at once. A delete marks the snapshot and
   leaves `owes`; the entries nobody holds any longer are freed one at a time, in
   later commits, death by death: `reached` is the one the collector stands at.
   It looks at no death twice, though what lies below the deleted snapshot may go
   while it is on its way: that delete has a mark of its own. A rollback to s
   ends the newer snapshots, takes up the live tree of s, and strikes the entries
   of the blocks that live again.

   An action is a commit: entry, live tree and frees reach the disk together. *)
EXTENDS Naturals, FiniteSets
CONSTANTS MaxBlocks, MaxSnaps,
          DropFreesHeld,      \* a drop frees whatever it drops
          DropForgets,        \* a held block dropped gets no entry
          DeleteFreesList,    \* a delete's collector frees all that died under s
          DeleteOwesNothing,  \* a delete leaves no mark: nothing is collected
          CollectSeesOneGap,  \* the collector asks only the deleted one's neighbour below, by number
          CollectLeavesSome,  \* the collector goes on from a death with entries left to free
          CollectStopsAtOwn,  \* the collector ends after the death the snapshot was taken at
          RollbackKeepsEntry, \* an entry stays though its block lives again
          RollbackForgetsNew  \* the live blocks born since are not freed
Blocks == 1..MaxBlocks
Snaps == 1..MaxSnaps
VARIABLES last, present, live, born, died, freed, owes, reached, view
vars == <<last, present, live, born, died, freed, owes, reached, view>>

\* born[b]: MaxSnaps + 1 when never written; died[b]: 0 when there is no entry.
Never == MaxSnaps + 1
Listed == { b \in Blocks : died[b] # 0 }
HeldBy(b, d) == { s \in present : born[b] < s /\ s <= d }

Init == /\ last = 0 /\ present = {} /\ live = {} /\ freed = {} /\ owes = {}
        /\ born = [b \in Blocks |-> Never] /\ died = [b \in Blocks |-> 0]
        /\ reached = [s \in Snaps |-> 0] /\ view = [s \in Snaps |-> {}]

Write(b) == /\ born[b] = Never
            /\ live' = live \cup {b} /\ born' = [born EXCEPT ![b] = last]
            /\ UNCHANGED <<last, present, died, freed, owes, reached, view>>

Drop(b) == /\ b \in live
           /\ live' = live \ {b}
           /\ IF HeldBy(b, last) = {} \/ DropFreesHeld
              THEN freed' = freed \cup {b} /\ died' = died
              ELSE /\ freed' = freed
                   /\ died' = IF DropForgets THEN died ELSE [died EXCEPT ![b] = last]
           /\ UNCHANGED <<last, present, born, owes, reached, view>>

Take == /\ last < MaxSnaps
        /\ last' = last + 1 /\ present' = present \cup {last + 1}
        /\ view' = [view EXCEPT ![last + 1] = live]
        /\ UNCHANGED <<live, born, died, freed, owes, reached>>

Delete(s) == /\ s \in present
             /\ present' = present \ {s} /\ view' = [view EXCEPT ![s] = {}]
             /\ owes' = IF DeleteOwesNothing THEN owes ELSE owes \cup {s}
             /\ reached' = [reached EXCEPT ![s] = s]
             /\ UNCHANGED <<last, live, born, died, freed>>

\* The gap a deleted snapshot left: above the PRESENT one below it, under the next above.
Below(s) == LET o == { p \in present : p < s }
            IN  IF CollectSeesOneGap THEN s - 1
                ELSE IF o = {} THEN 0 ELSE CHOOSE p \in o : \A q \in o : q <= p
Above(s) == LET o == { p \in present : p > s }
            IN  IF o = {} THEN MaxSnaps + 1 ELSE CHOOSE p \in o : \A q \in o : q >= p
Due(s, d) == { b \in Listed : died[b] = d /\ (born[b] >= Below(s) \/ DeleteFreesList) }
Ends(s) == \/ reached[s] >= Above(s) \/ reached[s] > last
           \/ (CollectStopsAtOwn /\ reached[s] > s)

Collect(s) == /\ s \in owes
              /\ LET d == reached[s]  due == Due(s, d)
                 IN  IF Ends(s)
                     THEN /\ owes' = owes \ {s} /\ reached' = [reached EXCEPT ![s] = 0]
                          /\ UNCHANGED <<freed, died>>
                     ELSE IF due = {}
                     THEN reached' = [reached EXCEPT ![s] = d + 1] /\ UNCHANGED <<owes, freed, died>>
                     ELSE \E b \in due : /\ freed' = freed \cup {b}
                                         /\ died' = [died EXCEPT ![b] = 0]
                                         /\ reached' = IF CollectLeavesSome THEN [reached EXCEPT ![s] = d + 1] ELSE reached
                                         /\ owes' = owes
              /\ UNCHANGED <<last, present, live, born, view>>

Rollback(s) == /\ s \in present
               /\ LET newer   == { p \in present : p > s }
                      again   == { b \in Listed : born[b] < s /\ died[b] >= s }
                      dead    == { b \in Listed : born[b] >= s }
                      since   == { b \in live : born[b] >= s }
                  IN  /\ present' = present \ newer
                      /\ view' = [p \in Snaps |-> IF p \in newer THEN {} ELSE view[p]]
                      /\ live' = (live \ since) \cup again
                      /\ freed' = freed \cup dead \cup (IF RollbackForgetsNew THEN {} ELSE since)
                      /\ died' = [b \in Blocks |->
                             IF b \in dead \/ (b \in again /\ ~RollbackKeepsEntry) THEN 0 ELSE died[b]]
                      /\ owes' = { p \in owes : p < s }
                      /\ reached' = [p \in Snaps |-> IF p < s THEN reached[p] ELSE 0]
               /\ UNCHANGED <<last, born>>

Terminating == last = MaxSnaps /\ UNCHANGED vars
Next == \/ \E b \in Blocks : Write(b) \/ Drop(b)
        \/ Take \/ (\E s \in Snaps : Delete(s) \/ Collect(s) \/ Rollback(s))
        \/ Terminating
Spec == Init /\ [][Next]_vars

TypeOK == /\ last \in 0..MaxSnaps /\ present \subseteq 1..last /\ owes \subseteq (1..last) \ present
          /\ live \subseteq Blocks /\ freed \subseteq Blocks
          /\ born \in [Blocks -> 0..Never] /\ died \in [Blocks -> 0..MaxSnaps]
          /\ reached \in [Snaps -> 0..Never]
\* No snapshot, and not the live tree, names a freed block.
NothingHeldIsFree == \A b \in freed : b \notin live /\ \A s \in present : b \notin view[s]
\* The rule itself: who holds a dropped block is read off its entry.
EntrySaysWho == \A s \in present : \A b \in Blocks \ live :
                    (b \in view[s]) <=> (b \in Listed /\ s \in HeldBy(b, died[b]))
\* One owner: live, or listed, or free.
OneOwner == /\ live \cap Listed = {} /\ live \cap freed = {} /\ freed \cap Listed = {}
\* Nothing is lost: what was written is live, listed or free.
NothingLost == \A b \in Blocks : born[b] # Never => b \in live \cup freed \cup Listed
\* A delete frees all it should: with nothing owed, every entry has a holder.
NothingKept == owes = {} => \A b \in Listed : HeldBy(b, died[b]) # {}
\* A rollback gives back the tree the snapshot saw.
ViewIsWhole == \A s \in present : view[s] \cap freed = {} /\ view[s] \subseteq live \cup Listed
=============================================================================
