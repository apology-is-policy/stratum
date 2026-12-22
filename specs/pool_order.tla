----------------------------- MODULE pool_order -----------------------------
(* What a request the pool has no room for is owed by its connection        *)
(* (T0.28, CF2-I9): src/cmd/stratumd/fs_pool.c pool_handle.                 *)
(*                                                                          *)
(* Requests of one connection are popped first in, first out, and run       *)
(* beside each other. A client need not wait for the answer to a close      *)
(* before what it sends next (Thylacine's kernel does not), and a last      *)
(* close may give room back. So a request that is refused, and that was     *)
(* popped as an older close ran, waits for those and is tried once more. Its *)
(* refused try has no effect. Two kinds have one try, and wait before it: a *)
(* close that writes an attribute (`attr`), for its fid goes with it, and a *)
(* request that sets several things (`set`), for a second try would undo    *)
(* what others did after the first of them (stm_9p_server_one_try).         *)
(*                                                                          *)
(* `at[i]`: queued; run (popped, not tried); refused; done (`waits` is a    *)
(* mutant's). A close gives its room back in one step, its last. Room that  *)
(* another connection takes is `Steal`: between those there is no order.    *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    N,                  \* requests, in the order they were sent
    W,                  \* workers
    BuggyNoRetry,       \* one refused says so at once
    BuggyLooksLate,     \* it looks for older closes after its try
    BuggyAttrRuns,      \* what has one try does not wait before it
    BuggyAnyClose       \* a wait is for every close that runs, newer ones too

Reqs == 1..N

VARIABLES
    kind,               \* "close", "attr", "set" or "write"
    at, behind,         \* behind[i]: an older close ran as i was popped
    room,               \* free units; each but a close takes one
    said,               \* "", "ok" or "noroom"
    fair                \* no "noroom" but by a try after every older close
vars == <<kind, at, behind, room, said, fair>>

IsClose(i) == kind[i] \in {"close", "attr"}
Runs(i)    == at[i] \in {"run", "refused", "waits"}
OlderRuns(i) == \E j \in Reqs : j < i /\ IsClose(j) /\ Runs(j)
\* What a wait of i is for.
Awaited(i) == IF BuggyAnyClose THEN \E j \in Reqs \ {i} : IsClose(j) /\ Runs(j)
              ELSE OlderRuns(i)

Init ==
    /\ kind \in [Reqs -> {"close", "attr", "set", "write"}]
    /\ at = [i \in Reqs |-> "queued"]
    /\ behind = [i \in Reqs |-> FALSE]
    /\ room \in 0..1
    /\ said = [i \in Reqs |-> ""]
    /\ fair = TRUE

Pop(i) ==
    /\ at[i] = "queued"
    /\ \A j \in Reqs : j < i => at[j] # "queued"
    /\ Cardinality({j \in Reqs : Runs(j)}) < W
    /\ at' = [at EXCEPT ![i] = "run"]
    /\ behind' = [behind EXCEPT ![i] = OlderRuns(i)]
    /\ UNCHANGED <<kind, room, said, fair>>

Done(i, s) ==
    /\ at' = [at EXCEPT ![i] = "done"]
    /\ said' = [said EXCEPT ![i] = s]

\* A plain close: whatever comes of its free, it is answered.
Close(i) ==
    /\ kind[i] = "close" /\ at[i] = "run"
    /\ Done(i, "ok")
    /\ room' = room + 1
    /\ UNCHANGED <<kind, behind, fair>>

\* The one try of what has no other.
Once(i) ==
    /\ kind[i] \in {"attr", "set"} /\ at[i] = "run"
    /\ behind[i] /\ ~BuggyAttrRuns => ~Awaited(i)
    /\ Done(i, IF room > 0 THEN "ok" ELSE "noroom")
    /\ room' = IF room > 0 THEN room - 1 ELSE room
    /\ fair' = (fair /\ (room = 0 => ~OlderRuns(i)))
    /\ UNCHANGED <<kind, behind>>

\* Its first try. One refused for good was tried after every older close.
Write(i) ==
    /\ kind[i] = "write" /\ at[i] = "run"
    /\ IF room > 0
       THEN Done(i, "ok") /\ room' = room - 1 /\ UNCHANGED fair
       ELSE IF BuggyNoRetry \/ (~BuggyLooksLate /\ ~behind[i])
       THEN Done(i, "noroom") /\ fair' = (fair /\ ~OlderRuns(i))
            /\ UNCHANGED room
       ELSE at' = [at EXCEPT ![i] = "refused"] /\ UNCHANGED <<room, said, fair>>
    /\ UNCHANGED <<kind, behind>>

\* The look after the try, if that is when it looks. One popped as an older
\* close ran had its try beside that one.
LooksLate(i) ==
    /\ BuggyLooksLate /\ at[i] = "refused"
    /\ IF OlderRuns(i)
       THEN at' = [at EXCEPT ![i] = "waits"] /\ UNCHANGED <<said, fair>>
       ELSE Done(i, "noroom") /\ fair' = (fair /\ ~behind[i])
    /\ UNCHANGED <<kind, behind, room>>

\* The second try, once the older closes have ended.
Again(i) ==
    /\ at[i] = IF BuggyLooksLate THEN "waits" ELSE "refused"
    /\ ~Awaited(i)
    /\ Done(i, IF room > 0 THEN "ok" ELSE "noroom")
    /\ room' = IF room > 0 THEN room - 1 ELSE room
    /\ fair' = (fair /\ (room = 0 => ~OlderRuns(i)))
    /\ UNCHANGED <<kind, behind>>

\* Another connection takes some.
Steal ==
    /\ room > 0 /\ room' = room - 1
    /\ UNCHANGED <<kind, at, behind, said, fair>>

Step(i) == Pop(i) \/ Close(i) \/ Once(i) \/ Write(i) \/ LooksLate(i) \/ Again(i)
Next == Steal \/ \E i \in Reqs : Step(i)

Spec == Init /\ [][Next]_vars /\ WF_vars(\E i \in Reqs : Step(i))

-----------------------------------------------------------------------------
TypeOK ==
    /\ at \in [Reqs -> {"queued", "run", "refused", "waits", "done"}]
    /\ behind \in [Reqs -> BOOLEAN]
    /\ room \in 0..N + 1
    /\ said \in [Reqs -> {"", "ok", "noroom"}]
    /\ \A i \in Reqs : (at[i] = "done") = (said[i] # "")

\* None is told that there is no room but by a try that began after every
\* close sent before it had ended.
NoRoomIsAfterTheCloses == fair

\* Every request is answered: no wait goes round in a circle, or keeps a
\* worker that an awaited one needs.
AllAnswered == <>(\A i \in Reqs : at[i] = "done")
=============================================================================
