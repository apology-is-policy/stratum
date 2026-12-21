------------------------------ MODULE ubcopies ------------------------------
(***************************************************************************)
(* The copies of an uberblock slot, and the order they are written in      *)
(* (OPEN-BUGS (eq)).                                                       *)
(*                                                                         *)
(* quorum.tla takes a device's slot of a generation as one value. A slot   *)
(* is STM_UB_COPIES copies, one in each label, and a power loss can lose,  *)
(* land or tear each copy that was not flushed. A slot of which no copy    *)
(* reads as the generation and more than two copies are torn might have    *)
(* held any content once (stm_sb_gen_read STM_EIO): the open counts it for *)
(* each. So two contents of one generation, each short of a quorum by that *)
(* one vote, refuse every open for good, though no disk failed             *)
(* (NeverStuck). This module writes the copies one device after the other  *)
(* as sync.c does, and asks of every state a kill, a power loss, a failed  *)
(* write or flush, or an absent device can leave whether an open that      *)
(* reads every device still mounts, a whole tree, and no older one than    *)
(* was acknowledged.                                                       *)
(*                                                                         *)
(* One roster of N devices. A copy is what it reads as (c) and the set of  *)
(* what its medium may hold (m): a write adds its content and "torn" to    *)
(* the set, a flush leaves the content alone, a flush that failed          *)
(* leaves the set and no later flush writes the page again (Linux marks it *)
(* clean). So the kernel's own write back, at any moment, is in the set.   *)
(*                                                                         *)
(* The rules, each a constant:                                             *)
(*  - OpenReadsMedium: a writable open flushes every device and drops its  *)
(*    cached pages before it reads, so what it reads is on the medium.     *)
(*  - ClaimInRounds: an open's claim is written in two rounds of two       *)
(*    copies, each flushed, as the level's (stm_sb_ub_level_copies): the   *)
(*    copies that do not settle first, the holders last.                   *)
(*  - HalfReservation: a commit writes two copies of its reservation       *)
(*    before the data barrier, and the other two after it, flushed with    *)
(*    the final. No flush more.                                            *)
(*  - SameHalf: a commit that is tried again writes the same two first:    *)
(*    a barrier that failed may have left them off the medium.             *)
(*  - FinalAfterGap: a device after one that failed, or that the session   *)
(*    does not write, gets its final in two rounds.                        *)
(* A device in `absent` is one a session neither reads nor writes: the     *)
(* code's is FAULTED (a pool short of a device opens read-only), and reads *)
(* it, so the model's opens know less.                                     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS N, MaxOpens, MaxCommits, MaxFaults, MaxAbsent, MaxGen,
          OpenReadsMedium, ClaimInRounds, HalfReservation, SameHalf,
          FinalAfterGap,
          SlotTogether      \* a cut's copies of one slot fare alike (a smaller model)

Dev    == 1 .. N
Quorum == N \div 2 + 1
Copy   == 1 .. 4
Gen    == 0 .. MaxGen

\* A content: its kind, the tree it names, and the attempt that wrote it for
\* a reservation, whose bytes no other shares.
Blank == <<"blank", 0, 0>>
Torn  == <<"torn", 0, 0>>
Held(c) == c \notin {Blank, Torn}

VARIABLES
    disk,       \* [Dev -> [c, m, y]]: what a read of each copy answers, what
                \* its medium may hold, and which copies await a flush
    at,         \* the session, and what it does next
    pub,        \* the newest acknowledged [gen, tree]
    freed,      \* trees whose nodes were given back
    opens, commits, faults

vars == <<disk, at, pub, freed, opens, commits, faults>>

NoHalf == [d \in Dev |-> {}]
Down == [pc |-> "down", d |-> 1, ok |-> 0, gen |-> 0, tree |-> 0,
         what |-> Blank, absent |-> {}, half |-> NoHalf, resok |-> {}]

Init ==
    /\ disk = [d \in Dev |->
                 [c |-> [g \in Gen |-> [i \in Copy |->
                           IF g = 0 THEN <<"final", 0, 0>> ELSE Blank]],
                  m |-> [g \in Gen |-> [i \in Copy |->
                           IF g = 0 THEN {<<"final", 0, 0>>} ELSE {Blank}]],
                  y |-> {}]]
    /\ at = [Down EXCEPT !.pc = "run"]
    /\ pub = [gen |-> 0, tree |-> 0]
    /\ freed = {}
    /\ opens = 0 /\ commits = 0 /\ faults = 0

-----------------------------------------------------------------------------
\* The open's pick (sync_pick_canonical), over the devices not in `absent`.

Max(S) == CHOOSE g \in S : \A h \in S : h <= g

Newest(d) == Max({-1} \cup {g \in Gen : \E i \in Copy : Held(disk[d].c[g][i])})

\* stm_sb_gen_read: the first copy in label order that reads; hidden when
\* some are torn and fewer than two say the slot never took the gen.
SlotRead(d, g) ==
    LET slot == disk[d].c[g]
        H == {i \in Copy : Held(slot[i])}
    IN  IF H # {} THEN slot[CHOOSE i \in H : \A e \in H : i <= e]
        ELSE IF /\ \E i \in Copy : slot[i] = Torn
                /\ Cardinality({i \in Copy : slot[i] = Blank}) < 2
             THEN Torn ELSE Blank

Refuse(why) == [ok |-> FALSE, why |-> why]

Pick(absent) ==
    LET Read   == Dev \ absent
        unk    == Cardinality(absent)
        new    == [d \in Read |-> Newest(d)]
        top    == Max({new[d] : d \in Read})
        Reach(q) == Max({-1} \cup {g \in Gen : Cardinality({d \in Read : new[d] >= g}) >= q})
        vqg    == Reach(Quorum)
        slot   == [g \in Gen |-> [d \in Read |-> SlotRead(d, g)]]
        Votes(g, x) == Cardinality({d \in Read : slot[g][d] = x})
        Hid(g) == Votes(g, Torn) + unk
        Possible(g) == {x \in {slot[g][d] : d \in Read} :
                          Held(x) /\ Votes(g, x) + Hid(g) >= Quorum}
        Unseen(g) == Hid(g) >= Quorum
        Unsure(g) == /\ N # Quorum /\ Hid(g) > N - Quorum
                     /\ \E x \in Possible(g) : Votes(g, x) + unk < Quorum
        Stops  == {g \in 0 .. vqg : Possible(g) # {} \/ Unseen(g)}
        tg     == Max(Stops)
    IN  IF vqg < 0 THEN Refuse("no quorum")
        ELSE IF /\ unk > 0
                /\ \E g \in vqg + 1 .. Reach(Quorum - unk) :
                      g >= top - 1 /\ (Possible(g) # {} \/ Unseen(g))
             THEN Refuse("read-only: leans on an absent device")
        ELSE IF top > vqg + 1 THEN Refuse("a device is past the quorum")
        ELSE IF Stops = {} THEN Refuse("nothing was acknowledged")
        ELSE IF Cardinality(Possible(tg)) > 1 THEN Refuse("two contents")
        ELSE IF Unseen(tg) \/ Unsure(tg) THEN Refuse("the hidden slots decide")
        ELSE [ok |-> TRUE, auth |-> vqg, gen |-> tg,
              what |-> CHOOSE x \in Possible(tg) : TRUE]

-----------------------------------------------------------------------------
\* One device's writes and flushes. A write is <<gen, copies, content>>.

Put(D, w) ==
    LET g == w[1] S == w[2] x == w[3]
        N1 == {i \in S : D.m[g][i] # {x}}      \* those the medium lacks
    IN  [c |-> [D.c EXCEPT ![g] = [i \in Copy |-> IF i \in S THEN x ELSE @[i]]],
         m |-> [D.m EXCEPT ![g] = [i \in Copy |-> IF i \in N1 THEN @[i] \cup {x, Torn} ELSE @[i]]],
         y |-> D.y \cup {<<g, i>> : i \in N1}]

RECURSIVE PutAll(_, _)
PutAll(D, W) == IF W = {} THEN D
                ELSE LET w == CHOOSE w \in W : TRUE IN PutAll(Put(D, w), W \ {w})

Flushed(D) == [D EXCEPT !.y = {}, !.m = [g \in Gen |-> [i \in Copy |->
                 IF <<g, i>> \in D.y THEN {D.c[g][i]} ELSE D.m[g][i]]]]
\* The pages are clean now, whatever the medium took.
FlushFailed(D) == [D EXCEPT !.y = {}]

\* A round is a set of writes and the flush after it. The device after the
\* first k rounds of R.
RECURSIVE After(_, _, _)
After(D, R, k) == IF k = 0 THEN D ELSE Flushed(PutAll(After(D, R, k - 1), R[k]))

\* The writes a round had made when it stopped: of the first copies of each.
Parts(W) == {{<<w[1], w[2] \cap (1 .. n), w[3]>> : w \in W} : n \in 0 .. 4}

InRound(D, R) == {PutAll(After(D, R, k - 1), R[k]) : k \in 1 .. Len(R)}
Killed(D, R)  == UNION {{PutAll(After(D, R, k - 1), W) : W \in Parts(R[k])} : k \in 1 .. Len(R)}
\* A write or the flush of a round failed, and the device was left at that.
Failed(D, R)  == UNION {
      LET B == After(D, R, k - 1)
      IN  {Flushed(PutAll(B, W)) : W \in Parts(R[k]) \ {R[k]}}
            \cup {FlushFailed(PutAll(B, W)) : W \in Parts(R[k])}
      : k \in 1 .. Len(R)}

\* What the media can hold once the power went, or once an open flushed every
\* device and dropped its cached pages: of each copy one of its set.
Lost(D, g, i) == IF D.m[g][i] \ {D.c[g][i], Torn} = {} THEN D.c[g][i]
                 ELSE CHOOSE x \in D.m[g][i] \ {D.c[g][i], Torn} : TRUE
SlotFates(D, g) ==
    LET F == {i \in Copy : Cardinality(D.m[g][i]) > 1}
        S == {i \in Copy : i \notin F}
        Fix(i) == CHOOSE x \in D.m[g][i] : TRUE
    IN  IF F = {} THEN {[i \in Copy |-> Fix(i)]}
        ELSE IF SlotTogether
        THEN {[i \in Copy |-> IF i \in S THEN Fix(i) ELSE D.c[g][i]],
              [i \in Copy |-> IF i \in S THEN Fix(i) ELSE Torn],
              [i \in Copy |-> IF i \in S THEN Fix(i) ELSE Lost(D, g, i)]}
        ELSE {f \in [Copy -> UNION {D.m[g][i] : i \in Copy}] : \A i \in Copy : f[i] \in D.m[g][i]}

Settled(c) == [c |-> c, m |-> [g \in Gen |-> [i \in Copy |-> {c[g][i]}]], y |-> {}]
Open_(D) == {g \in Gen : \E i \in Copy : Cardinality(D.m[g][i]) > 1}

Fates(K) ==       \* K: [Dev -> device]
    LET P == {p \in Dev \X Gen : p[2] \in Open_(K[p[1]])}
        All == UNION {SlotFates(K[p[1]], p[2]) : p \in P}
    IN  {[d \in Dev |-> Settled([g \in Gen |->
             IF <<d, g>> \in P THEN f[<<d, g>>] ELSE K[d].c[g]])] :
           f \in {h \in [P -> All] : \A p \in P : h[p] \in SlotFates(K[p[1]], p[2])}}

\* The session ends with the devices as K has them: the power goes, or the
\* process is killed and the page cache stays.
Ends(K) == /\ at' = Down
           /\ \/ disk' \in Fates(K)
              \/ ~OpenReadsMedium /\ disk' = K
           /\ UNCHANGED <<pub, freed, opens, commits, faults>>

-----------------------------------------------------------------------------
\* The order: of slot g the copies that do not settle, then those that lack
\* x, then the holders (stm_sb_ub_level_copies).
First(d, g, x) ==
    LET slot == disk[d].c[g]
        Rank(i) == IF slot[i] = x THEN 2 ELSE IF slot[i] = Torn THEN 0 ELSE 1
        Before(i, e) == Rank(i) < Rank(e) \/ (Rank(i) = Rank(e) /\ i < e)
    IN  {i \in Copy : Cardinality({e \in Copy : Before(e, i)}) < 2}

InRounds(d, g, x) == LET S == First(d, g, x)
                     IN  <<{<<g, S, x>>}, {<<g, Copy \ S, x>>}>>

\* What device d is written now, in rounds.
Rounds(d) ==
    CASE at.pc = "level" -> (IF OpenReadsMedium THEN <<>> ELSE <<{}>>)
                              \o InRounds(d, at.gen, at.what)
      [] at.pc = "claim" -> IF ClaimInRounds THEN InRounds(d, at.gen, at.what)
                            ELSE <<{<<at.gen, Copy, at.what>>}>>
      [] at.pc = "barrier" -> <<{}>>
      [] at.pc = "final" ->
           LET x == <<"final", at.tree, 0>>
               rest == IF HalfReservation /\ d \in at.resok
                       THEN {<<at.gen - 1, Copy \ at.half[d], at.what>>} ELSE {}
           IN  IF FinalAfterGap /\ at.ok < d - 1
               THEN [InRounds(d, at.gen, x) EXCEPT ![1] = @ \cup rest]
               ELSE <<{<<at.gen, Copy, x>>} \cup rest>>

Writing == at.pc \in {"level", "claim", "barrier", "final"} /\ at.d <= N
Next_(ok) == [at EXCEPT !.d = @ + 1, !.ok = @ + (IF ok THEN 1 ELSE 0)]
Tries == [at EXCEPT !.pc = "failed", !.d = 1, !.ok = 0]

Skip == /\ at.pc \in {"level", "claim", "reserve", "barrier", "final"} /\ at.d \in at.absent
        /\ at' = Next_(FALSE)
        /\ UNCHANGED <<disk, pub, freed, opens, commits, faults>>

Write ==
    /\ Writing /\ at.d \notin at.absent
    /\ LET d == at.d R == Rounds(d) D == disk[d] IN
       \/ /\ disk' = [disk EXCEPT ![d] = After(D, R, Len(R))]
          /\ at' = Next_(TRUE)
          /\ UNCHANGED <<pub, freed, opens, commits, faults>>
       \/ \E E \in InRound(D, R) : Ends([disk EXCEPT ![d] = E])
       \/ ~OpenReadsMedium /\ \E E \in Killed(D, R) :
             /\ disk' = [disk EXCEPT ![d] = E] /\ at' = Down
             /\ UNCHANGED <<pub, freed, opens, commits, faults>>
       \/ /\ faults < MaxFaults
          /\ faults' = faults + 1
          /\ \E E \in Failed(D, R) : disk' = [disk EXCEPT ![d] = E]
          /\ at' = IF at.pc = "barrier" THEN Tries ELSE Next_(FALSE)
          /\ UNCHANGED <<pub, freed, opens, commits>>

\* The reservation, its flush left to the barrier.
Reserve ==
    /\ at.pc = "reserve" /\ at.d <= N /\ at.d \notin at.absent
    /\ LET d == at.d
           half == IF ~HalfReservation THEN Copy
                   ELSE IF SameHalf /\ at.half[d] # {} THEN at.half[d]
                   ELSE First(d, at.gen, at.what)
       IN \/ /\ disk' = [disk EXCEPT ![d] = Put(@, <<at.gen, half, at.what>>)]
             /\ at' = [Next_(TRUE) EXCEPT !.half[d] = half, !.resok = @ \cup {d}]
             /\ UNCHANGED faults
          \/ /\ faults < MaxFaults /\ faults' = faults + 1
             /\ \E W \in Parts({<<at.gen, half, at.what>>}) :
                   disk' = [disk EXCEPT ![d] = PutAll(@, W)]
             /\ at' = [Next_(FALSE) EXCEPT !.half[d] = half, !.resok = @ \ {d}]
    /\ UNCHANGED <<pub, freed, opens, commits>>

AllTrees == 0 .. commits

\* Every device was asked.
Asked ==
    /\ at.d > N /\ at.pc \in {"level", "claim", "reserve", "barrier", "final"}
    /\ UNCHANGED <<disk, opens, commits, faults>>
    /\ LET q == at.ok >= Quorum IN
       CASE at.pc = "level" ->
              /\ at' = IF q THEN [at EXCEPT !.pc = "claim", !.d = 1, !.ok = 0,
                                            !.gen = @ + 1, !.what = <<"claim", at.tree, 0>>]
                       ELSE [Tries EXCEPT !.pc = "closing"]
              /\ UNCHANGED <<pub, freed>>
         [] at.pc \in {"claim", "final"} /\ q ->
              /\ pub' = [gen |-> at.gen, tree |-> at.tree]
              /\ freed' = AllTrees \ {at.tree}
              /\ at' = [Down EXCEPT !.pc = "run", !.absent = at.absent]
         [] at.pc = "claim" /\ ~q ->
              at' = [Tries EXCEPT !.pc = "closing"] /\ UNCHANGED <<pub, freed>>
         [] at.pc = "barrier" ->
              /\ at' = [at EXCEPT !.pc = "final", !.d = 1, !.ok = 0, !.gen = @ + 1]
              /\ UNCHANGED <<pub, freed>>
         [] OTHER ->
              /\ at' = IF at.pc = "reserve" /\ q
                       THEN [at EXCEPT !.pc = "barrier", !.d = 1, !.ok = 0]
                       ELSE [Tries EXCEPT !.gen = pub.gen + 1]
              /\ UNCHANGED <<pub, freed>>

\* A commit, or one that failed tried again: the same reservation, a final
\* of its own.
Commit ==
    /\ at.pc \in {"run", "failed"} /\ commits < MaxCommits
    /\ pub.gen + 2 <= MaxGen
    /\ commits' = commits + 1
    /\ at' = [at EXCEPT !.pc = "reserve", !.d = 1, !.ok = 0, !.gen = pub.gen + 1,
                        !.tree = commits + 1, !.resok = {},
                        !.what = IF at.pc = "failed" THEN @
                                 ELSE <<"reservation", pub.tree, commits + 1>>]
    /\ UNCHANGED <<disk, pub, freed, opens, faults>>

Close == /\ at.pc \in {"run", "failed", "closing"} /\ Ends(disk)

Open ==
    /\ at.pc = "down" /\ opens < MaxOpens
    /\ \E A \in SUBSET Dev :
         /\ Cardinality(A) <= MaxAbsent
         /\ LET p == Pick(A) IN
            /\ p.ok /\ p.auth + 1 <= MaxGen
            /\ at' = [Down EXCEPT !.pc = "level", !.absent = A, !.gen = p.auth,
                                  !.tree = p.what[2],
                                  !.what = IF p.gen = p.auth THEN p.what
                                           ELSE <<"level", p.what[2], 0>>]
    /\ opens' = opens + 1
    /\ UNCHANGED <<disk, pub, freed, commits, faults>>

\* The power goes while no process has the pool.
PowerLoss == ~OpenReadsMedium /\ at.pc = "down" /\ Ends(disk)

\* The model's end: its opens are used up, or its generations.
Terminating ==
    /\ at.pc = "down"
    /\ opens = MaxOpens \/ LET p == Pick({}) IN p.ok /\ p.auth = MaxGen
    /\ UNCHANGED vars

Next == Skip \/ Write \/ Reserve \/ Asked \/ Commit \/ Close \/ Open \/ PowerLoss \/ Terminating

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeOK ==
    /\ \A d \in Dev : \A g \in Gen : \A i \in Copy :
         \/ disk[d].m[g][i] = {disk[d].c[g][i]}
         \/ Cardinality(disk[d].m[g][i]) > 1
    /\ opens \in 0 .. MaxOpens /\ commits \in 0 .. MaxCommits /\ faults \in 0 .. MaxFaults
    /\ pub.gen \in Gen /\ pub.tree \notin freed

\* With every device there, an open mounts: nothing the pool's own writes
\* left refuses every later open.
NeverStuck == at.pc = "down" => Pick({}).ok

\* Whatever device is absent, an open that mounts takes a whole tree, and
\* nothing older than what was acknowledged.
MountIntact ==
    at.pc = "down" => \A A \in SUBSET Dev : Cardinality(A) <= MaxAbsent =>
        LET p == Pick(A) IN p.ok => p.what[2] \notin freed
MountKeepsAcked ==
    at.pc = "down" => \A A \in SUBSET Dev : Cardinality(A) <= MaxAbsent =>
        LET p == Pick(A) IN
        p.ok => /\ p.auth >= pub.gen /\ p.gen >= pub.gen
                /\ (p.gen = pub.gen => p.what[2] = pub.tree)

\* At most two copies of a slot are in flight at once, or not surely on the
\* medium: whatever the power loses, two are left that settle.
TwoAtMost ==
    \A d \in Dev : \A g \in Gen :
        Cardinality({i \in Copy : Cardinality(disk[d].m[g][i]) > 1}) <= 2

=============================================================================
