------------------------------ MODULE left_two -------------------------------
(* Sweeps beside each other (T0.28): what an op the pool refused may answer *)
(* while others sweep too. src/inode/inode.c stm_inode_left_next and        *)
(* stm_inode_left_settle, src/fs/fs.c fs_sweep_after. left_list.tla has the *)
(* list's own bounds and one sweep at a time; here the list holds all.      *)
(*                                                                          *)
(* A full sweep is a refused op's: the op reads the counter of what sweeps  *)
(* found gone, is refused, tries each orphan with a commit, and is tried    *)
(* again if one went or the counter moved; else it answers that there is no *)
(* room. A small one follows an op that had room: it tries Each, one added  *)
(* to the list without a commit, and puts back what that did not free.      *)
(*                                                                          *)
(* The code compares times: here a time is the set of the sweeps that began *)
(* after it, which has no end to count to.                                  *)
(*   list   [ino, added, old, put]: `old`, those that began since the last  *)
(*          free with a commit that failed of it was begun; `put`, the      *)
(*          small sweep that put it back without one.                       *)
(*   hand   what a sweep took and has yet to settle; `since`, those that    *)
(*          began since it did. A full sweep with nothing else left is      *)
(*          offered the others', each once (`met`); it is not `own` then.   *)
(*   stays  those no free takes.                                            *)
(*   half   those freed whose blocks are not given back yet: the inode goes *)
(*          first, all under its pin. A second free waits there, also where *)
(*          it finds the inode gone (stm_inode_pin_wait).                   *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Inos, Sweeps, Each, None,
    BuggyNoHands,       \* no sweep is offered what others have in hand
    BuggyUpto,          \* ... but only those taken before it had none left
    BuggyNoCounter,     \* the op asks for its own frees only
    BuggyReadAfter,     \* it reads the counter once it was refused
    BuggyGoneQuiet,     \* one found gone moves no counter
    BuggyLaterTicks,    \* one put back without a commit counts as tried
    BuggySettleTick,    \* a free that failed is timed as it is settled
    BuggyGoneEarly      \* "gone" is said while the one who freed it still
                        \* holds its blocks

VARIABLES orph, half, stays, list, sw, bad
vars == <<orph, half, stays, list, sw, bad>>
Symm == Permutations(Inos) \cup Permutations(Sweeps)

NoHand == [ino |-> None, added |-> FALSE, own |-> FALSE, old |-> {},
           since |-> {}, fate |-> None]
Idle   == [pc |-> "idle", full |-> FALSE, moved |-> FALSE, untried |-> {},
           met |-> {}, late |-> {}, none |-> FALSE, went |-> FALSE,
           offers |-> 0, hand |-> NoHand]

Init ==
    /\ orph = Inos
    /\ half = {}
    /\ stays \in SUBSET Inos
    /\ \E a \in SUBSET Inos :
         list = {[ino |-> i, added |-> i \in a, old |-> {}, put |-> None] : i \in Inos}
    /\ sw = [x \in Sweeps |-> Idle]
    /\ bad = FALSE

\* x begins (on) or ends: it is after every time there is, or no more there.
ListAt(x, on) == {[e EXCEPT !.old = IF on THEN @ \cup {x} ELSE @ \ {x},
                            !.put = IF @ = x THEN None ELSE @] : e \in list}
SwAt(x, on, r) == [y \in Sweeps |-> IF y = x THEN r ELSE
    LET h == sw[y].hand
    IN IF h.ino = None THEN [sw[y] EXCEPT !.met = @ \ {x}, !.late = @ \ {x}]
       ELSE [sw[y] EXCEPT !.met = @ \ {x}, !.late = @ \ {x},
               !.hand.old   = IF on THEN @ \cup {x} ELSE @ \ {x},
               !.hand.since = IF on THEN @ \cup {x} ELSE @ \ {x}]]

\* A refused op reads the counter; a small sweep just begins.
Begin(x) ==
    /\ sw[x].pc = "idle"
    /\ \/ /\ sw' = [sw EXCEPT ![x] = [Idle EXCEPT !.pc = "read", !.full = TRUE]]
          /\ UNCHANGED list
       \/ /\ ~sw[x].full
          /\ sw' = SwAt(x, TRUE, [Idle EXCEPT !.pc = "next"])
          /\ list' = ListAt(x, TRUE)
    /\ UNCHANGED <<orph, half, stays, bad>>

Refused(x) ==
    /\ sw[x].pc = "read"
    /\ sw' = SwAt(x, TRUE, [sw[x] EXCEPT !.untried = orph \cup half,
                               !.pc = IF BuggyReadAfter THEN "late" ELSE "next"])
    /\ list' = ListAt(x, TRUE)
    /\ UNCHANGED <<orph, half, stays, bad>>

ReadLate(x) ==
    /\ sw[x].pc = "late"
    /\ sw' = [sw EXCEPT ![x].pc = "next", ![x].moved = FALSE]
    /\ UNCHANGED <<orph, half, stays, list, bad>>

Mine(x)   == {e \in list : x \in e.old /\ e.put # x}
Others(x) == {y \in Sweeps \ {x} :
                 LET h == sw[y].hand
                 IN /\ h.own /\ y \notin sw[x].met /\ x \in h.old
                    /\ BuggyUpto => y \notin sw[x].late}

\* A new hand, for the sweeps that met x's last one too.
Take(x) ==
    /\ sw[x].pc = "next"
    /\ sw[x].full \/ sw[x].offers < Each
    /\ \E e \in Mine(x) :
         /\ list' = list \ {e}
         /\ sw' = [y \in Sweeps |-> IF y = x
                THEN [sw[x] EXCEPT !.pc = "free",
                        !.offers = IF sw[x].full THEN 0 ELSE @ + 1,
                        !.hand = [NoHand EXCEPT !.ino = e.ino, !.added = e.added,
                                    !.own = TRUE, !.old = e.old]]
                ELSE [sw[y] EXCEPT !.met = @ \ {x},
                        !.late = IF sw[y].none /\ BuggyUpto THEN @ \cup {x} ELSE @]]
    /\ UNCHANGED <<orph, half, stays, bad>>

Borrow(x) ==
    /\ sw[x].pc = "next" /\ sw[x].full /\ Mine(x) = {} /\ ~BuggyNoHands
    /\ \E y \in Others(x) :
         sw' = [sw EXCEPT ![x] = [sw[x] EXCEPT !.pc = "free",
                  !.met = @ \cup {y}, !.none = BuggyUpto,
                  !.hand = [NoHand EXCEPT !.ino = sw[y].hand.ino]]]
    /\ UNCHANGED <<orph, half, stays, list, bad>>

\* The free, under the inode's pin. One with a commit that fails tried it
\* for every op refused before.
Free(x) ==
    /\ sw[x].pc = "free"
    /\ LET i == sw[x].hand.ino
           commit == sw[x].full \/ ~sw[x].hand.added
           To(f) == [sw EXCEPT ![x].pc = "settle", ![x].hand.fate = f]
       IN \/ /\ i \notin orph /\ (i \in half => BuggyGoneEarly)
             /\ sw' = [To(IF BuggyGoneQuiet THEN "passed" ELSE "gone")
                         EXCEPT ![x].went = sw[x].full]
             /\ UNCHANGED <<orph, half>>
          \/ /\ i \in orph \ stays
             /\ orph' = orph \ {i}
             /\ half' = half \cup {i}
             /\ sw' = [sw EXCEPT ![x].pc = "give"]
          \/ /\ i \in orph /\ ~commit
             /\ sw' = To("later")
             /\ UNCHANGED <<orph, half>>
          \/ /\ i \in orph \cap stays /\ commit
             /\ LET t == To("stays")
                IN sw' = [y \in Sweeps |-> [t[y] EXCEPT !.untried = @ \ {i}]]
             /\ UNCHANGED <<orph, half>>
    /\ UNCHANGED <<stays, list, bad>>

\* Its blocks are given back, and the pin with them.
Give(x) ==
    /\ sw[x].pc = "give"
    /\ half' = half \ {sw[x].hand.ino}
    /\ sw' = [sw EXCEPT ![x].pc = "settle", ![x].hand.fate = "gone",
                        ![x].went = sw[x].full]
    /\ UNCHANGED <<orph, stays, list, bad>>

\* One that is on the list already keeps the later time, the fewer since.
Add(i, o, p) ==
    LET was == {e \in list : e.ino = i}
    IN IF \E e \in was : e.old \subseteq o THEN list
       ELSE (list \ was) \cup {[ino |-> i, added |-> TRUE, old |-> o, put |-> p]}

Settle(x) ==
    /\ sw[x].pc = "settle"
    /\ LET h == sw[x].hand
       IN /\ list' = CASE h.fate = "stays" ->
                              Add(h.ino, IF BuggySettleTick THEN {} ELSE h.since, None)
                       [] h.fate = "later" ->
                              IF BuggyLaterTicks THEN Add(h.ino, {}, None)
                              ELSE Add(h.ino, h.old, x)
                       [] OTHER -> list
          /\ sw' = [y \in Sweeps |->
                LET r == IF h.fate = "gone" /\ sw[y].pc # "idle" /\ sw[y].full
                         THEN [sw[y] EXCEPT !.moved = TRUE] ELSE sw[y]
                IN IF y = x THEN [r EXCEPT !.pc = "next", !.hand = NoHand]
                   ELSE [r EXCEPT !.met = @ \ {x}, !.late = @ \ {x}]]
    /\ UNCHANGED <<orph, half, stays, bad>>

\* Nothing is left for it: the op is tried again, or answers.
End(x) ==
    /\ sw[x].pc = "next"
    /\ IF sw[x].full THEN Mine(x) = {} /\ (BuggyNoHands \/ Others(x) = {})
                     ELSE sw[x].offers = Each \/ Mine(x) = {}
    /\ list' = ListAt(x, FALSE)
    /\ IF sw[x].full /\ (sw[x].went \/ (~BuggyNoCounter /\ sw[x].moved))
       THEN sw' = SwAt(x, FALSE, [Idle EXCEPT !.full = TRUE]) /\ UNCHANGED bad
       ELSE /\ sw' = SwAt(x, FALSE, Idle)
            /\ bad' = (sw[x].full /\ sw[x].untried # {})
    /\ UNCHANGED <<orph, half, stays>>

Next == \E x \in Sweeps : Begin(x) \/ Refused(x) \/ ReadLate(x) \/ Take(x) \/
                          Borrow(x) \/ Free(x) \/ Give(x) \/
                          Settle(x) \/ End(x)
Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* An op answers that there is no room only if every orphan there was as it
\* was refused has been tried with a commit since, and stayed.
AnswersTrue == ~bad

\* No orphan is lost: listed once, or in the hand of a sweep.
NoneForgotten ==
    /\ \A i \in orph : \/ \E e \in list : e.ino = i
                       \/ \E x \in Sweeps : sw[x].hand.ino = i
    /\ \A d, e \in list : d.ino = e.ino => d = e
==============================================================================
