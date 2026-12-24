------------------------- MODULE tree_image_retry -------------------------
(* The retry of a commit that failed, as one image tree sees it               *)
(* (docs/reference/33-tree-image.md, 33.3). tree_image.tla has the records     *)
(* and the leaves; there each flush writes places of its own. Here the places *)
(* are few and go round, a write may be lost before its barrier, and a failed  *)
(* commit is tried again at the SAME generation.                              *)
(*                                                                           *)
(* A final uberblock begun may stand on some device, and a mount may find it   *)
(* there, though the commit answered an error. So of every final begun the    *)
(* tree must read (Readable), a retry with nothing changed since writes the   *)
(* same final and not a second content (RetrySame), and no place is sealed    *)
(* twice with different content under one generation, the two of them being    *)
(* the seal's nonce (NonceOnce).                                              *)
(*                                                                           *)
(* The image is one node. Who else is in the commit shows only as failures:   *)
(* before this image was asked, after it, at the barrier, at the final.       *)
EXTENDS Naturals, FiniteSets

CONSTANTS Vals, Places, MaxGen, MaxChanges,
          \* The planted faults.
          DropAfterFinal,     \* the image is let go though the final was begun
          KeepBeforeBarrier,  \* it is kept though its node may not be on the medium
          UnaskedLetsGo,      \* a retry that fails before it asks a kept image drops it
          KeepChanged,        \* a kept flush answers though a record changed since
          ReuseSameGen        \* a place goes out again at the generation that freed it

NoNode == [at |-> 0, gen |-> 0, val |-> 0]
Node   == [at : Places, gen : 1..MaxGen, val : Vals]

VARIABLES
    ram, touched,    \* the record, and whether it changed since the last flush
    flight,          \* the open flush took a change
    dur, next,       \* the durable tree's node, the open flush's
    open, kept,
    saw,             \* ghost: ram as this attempt's flush was asked
    shot,            \* ghost: how many changes there were then
    phase,           \* "idle", "flushed", "safe" (past the barrier), "final"
    gen,             \* the generation this attempt and its retries write
    medium, cache,   \* what each place holds, and what is written and not flushed
    used, held,      \* places in use; places freed at this generation
    named,           \* the tree the last commit with a quorum names
    begun,           \* the finals of this generation that some device may hold
    sealed,          \* ghost: every (place, generation, content) sealed
    changes

image  == <<ram, touched, flight, dur, next, open, kept>>
pool   == <<medium, cache, used, held>>
finals == <<named, begun, gen>>
ghosts == <<saw, shot, sealed, changes>>
vars   == <<image, pool, finals, ghosts, phase>>

First == [at |-> CHOOSE p \in Places : TRUE, gen |-> 1, val |-> CHOOSE v \in Vals : TRUE]

(* A pool at rest: one commit has landed.                                     *)
Init ==
    /\ dur = First /\ named = First /\ next = First /\ ram = First.val
    /\ touched = FALSE /\ flight = FALSE /\ open = FALSE /\ kept = FALSE
    /\ saw = First.val /\ shot = 0 /\ changes = 0
    /\ phase = "idle" /\ gen = 2
    /\ medium = [p \in Places |-> IF p = First.at THEN First ELSE NoNode]
    /\ cache = [p \in Places |-> NoNode]
    /\ used = {First.at} /\ held = {} /\ begun = {}
    /\ sealed = {<<First.at, 1, First.val>>}

Change(v) ==
    /\ changes < MaxChanges /\ v # ram
    /\ ram' = v /\ touched' = TRUE /\ changes' = changes + 1
    /\ UNCHANGED <<flight, dur, next, open, kept, pool, finals, saw, shot, sealed, phase>>

Own == IF open /\ next # dur THEN {next.at} ELSE {}

(* The new node is given back: its place is free from the next generation on. *)
LetGo ==
    /\ open' = FALSE /\ kept' = FALSE /\ flight' = FALSE
    /\ touched' = (touched \/ flight)
    /\ used' = used \ Own /\ held' = held \cup Own
    /\ UNCHANGED <<ram, dur, next>>

(* The commit asks the image. A kept flush answers what it answered before if *)
(* nothing changed since; if something did, it is let go and written anew.    *)
Answers == kept /\ (~touched \/ KeepChanged)
Asked   == phase = "idle" /\ gen <= MaxGen /\ saw' = ram /\ shot' = changes
           /\ phase' = "flushed"

AnswersAgain ==
    /\ Asked /\ Answers
    /\ UNCHANGED <<image, pool, finals, sealed, changes>>

NothingDue ==
    /\ Asked /\ ~kept /\ ~touched
    /\ next' = dur /\ open' = TRUE
    /\ UNCHANGED <<ram, touched, flight, dur, kept, pool, finals, sealed, changes>>

Writes(p) ==
    /\ Asked /\ touched /\ ~Answers
    /\ LET gone == held \cup Own
           n    == [at |-> p, gen |-> gen, val |-> ram]
       IN  /\ p \notin used \ Own
           /\ p \in gone => ReuseSameGen
           /\ used' = (used \ Own) \cup {p} /\ held' = gone \ {p}
           /\ next' = n /\ cache' = [cache EXCEPT ![p] = n]
           /\ sealed' = sealed \cup {<<p, gen, ram>>}
    /\ open' = TRUE /\ kept' = FALSE /\ flight' = TRUE /\ touched' = FALSE
    /\ UNCHANGED <<ram, dur, medium, finals, changes>>

Dirty         == {p \in Places : cache[p] # NoNode}
Flushed(lost) == [p \in Places |-> IF p \in Dirty \ lost THEN cache[p] ELSE medium[p]]
Clean         == [p \in Places |-> NoNode]

BarrierHolds ==
    /\ phase = "flushed" /\ phase' = "safe"
    /\ medium' = Flushed({}) /\ cache' = Clean
    /\ UNCHANGED <<image, used, held, finals, ghosts>>

(* What a failed commit does with the image. `safe`: this attempt's barrier    *)
(* held. A final begun at this generation, by this attempt or one before it,  *)
(* is what may stand on a device.                                             *)
Cancel(safe) ==
    /\ phase' = "idle"
    /\ IF /\ open
          /\ \/ KeepBeforeBarrier
             \/ /\ begun # {} /\ ~DropAfterFinal
                /\ safe \/ (kept /\ ~(UnaskedLetsGo /\ phase = "idle"))
       THEN /\ kept' = TRUE
            /\ UNCHANGED <<ram, touched, flight, dur, next, open, used, held>>
       ELSE LetGo

(* Another part of the commit fails: before this image was asked (one is open *)
(* then only if it was kept), after it, or past the barrier.                  *)
Fails ==
    /\ \/ phase = "idle" /\ kept
       \/ phase \in {"flushed", "safe"}
    /\ Cancel(phase = "safe")
    /\ UNCHANGED <<medium, cache, finals, ghosts>>

(* A write that a failed flush lost stays lost: the next flush answers for the *)
(* writes after it alone.                                                     *)
BarrierFails ==
    /\ phase = "flushed"
    /\ \E lost \in SUBSET Dirty : medium' = Flushed(lost)
    /\ cache' = Clean
    /\ Cancel(FALSE)
    /\ UNCHANGED <<finals, ghosts>>

FinalBegins ==
    /\ phase = "safe" /\ phase' = "final"
    /\ begun' = begun \cup {[tree |-> next, shot |-> shot]}
    /\ UNCHANGED <<image, pool, named, gen, ghosts>>

FinalFails ==
    /\ phase = "final" /\ Cancel(TRUE)
    /\ UNCHANGED <<medium, cache, finals, ghosts>>

(* The quorum has it, and the image finalizes: the replaced node is freed at  *)
(* this generation, so the next one may have its place.                       *)
FinalLands ==
    /\ phase = "final" /\ phase' = "idle"
    /\ named' = next /\ dur' = next
    /\ used' = {next.at} /\ held' = {} /\ begun' = {} /\ gen' = gen + 1
    /\ open' = FALSE /\ kept' = FALSE /\ flight' = FALSE
    /\ UNCHANGED <<ram, touched, next, medium, cache, ghosts>>

(* Power is lost. A mount takes the last tree with a quorum, or that of a     *)
(* final begun, if enough devices have it. It claims a generation nobody       *)
(* wrote under before it writes, and what its tree does not reach is free.    *)
Crash ==
    /\ gen <= MaxGen
    /\ \E lost \in SUBSET Dirty : medium' = Flushed(lost)
    /\ cache' = Clean
    /\ \E t \in {named} \cup {b.tree : b \in begun} :
         /\ dur' = t /\ named' = t /\ next' = t /\ ram' = t.val /\ used' = {t.at}
    /\ held' = {} /\ begun' = {} /\ gen' = gen + 1 /\ phase' = "idle"
    /\ touched' = FALSE /\ flight' = FALSE /\ open' = FALSE /\ kept' = FALSE
    /\ UNCHANGED ghosts

Next ==
    \/ \E v \in Vals : Change(v)
    \/ \E p \in Places : Writes(p)
    \/ AnswersAgain \/ NothingDue \/ BarrierHolds \/ BarrierFails \/ Fails
    \/ FinalBegins \/ FinalFails \/ FinalLands \/ Crash

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ ram \in Vals /\ saw \in Vals /\ dur \in Node /\ next \in Node /\ named \in Node
    /\ {touched, flight, open, kept} \subseteq BOOLEAN
    /\ phase \in {"idle", "flushed", "safe", "final"}
    /\ gen \in 2..MaxGen + 1 /\ changes \in 0..MaxChanges /\ shot \in 0..changes
    /\ medium \in [Places -> Node \cup {NoNode}] /\ cache \in [Places -> Node \cup {NoNode}]
    /\ used \subseteq Places /\ held \subseteq Places \ used
    /\ kept => open

Readable == \A t \in {named} \cup {b.tree : b \in begun} :
                medium[t.at] = t /\ cache[t.at] = NoNode

RetrySame == \A a, b \in begun : a.shot = b.shot => a.tree = b.tree

NonceOnce == \A a, b \in sealed : a[1] = b[1] /\ a[2] = b[2] => a[3] = b[3]

(* The tree a commit names is what memory held as the image was asked.        *)
TakesAll == phase # "idle" => next.val = saw

NothingLost  == ram # dur.val => touched \/ flight
NothingLeaks == used = {dur.at} \cup (IF open THEN {next.at} ELSE {})
===========================================================================
