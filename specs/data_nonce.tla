------------------------------ MODULE data_nonce ------------------------------
(* What a data write is sealed under, and when its blocks may be written again
   (src/sync/sync.c sync_write_encrypt_store_piece, sync_write_reserve_rollback;
   src/extent/extent.c build_nonce; include/stratum/extent.h).

   AEGIS-256 gives its key away to whoever sees two messages under one nonce. A
   data write's nonce is its first block's address, the generation it reserved in
   and a serial: the sync handle counts the pieces it seals from one, and a mount
   begins again. A mount also makes a claim durable before it writes anything,
   which moves the generation past all that a write before it can have had. So
   (generation, serial) names one write, whatever the allocator hands out, and a
   write that a device refused may give its block back at once. (A drain's does. Any
   other's waits for a commit, so that the next one lies elsewhere: it is as if the
   writer held the block until then.)

   A cold chunk's nonce and a tree node's have no serial: theirs is the zero no
   data write takes. A chunk that was refused so waits for a commit, as does a
   block that a record named: a crash brings back the last commit's records.

   A writer holds its block while it seals and stores, and a commit may come
   between any two of its steps. What a refused write left on the block is taken
   to be all of it: the worst for whoever reads there.

   NonceOnce: no nonce is used twice. Opens: a record's block holds what was
   sealed under that record's nonce. OpensAfterCrash: so does that of a record of
   the last commit.

   Left out: replicas, which hold the same bytes; pieces of more than one block,
   whose first one names them; the keys, of which data and chunks have different
   ones: here all is sealed under one; and more than 2^48 writes in one mount,
   which the code refuses (STM_EOVERFLOW). And a write that has answered is over: a
   store that answers with an error and puts the bytes down later could put them on a
   block that another write has had since. *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Blocks, Writers,
          Gens, Serials, Mounts,   \* bounds
          None,
          BuggyNoSerial,           \* every data write has the serial zero
          BuggyNoClaim,            \* a mount goes on at the generation after the last commit's
          BuggyChunkBack,          \* a refused chunk's block is free at once too
          BuggyDropBack            \* so is one that a record named

VARIABLES
    durable,    \* the generation of the last commit, or of the mount's claim
    gen,        \* the one that writes get
    serial,     \* the last one taken since the mount
    mounts,
    space,      \* per block: free, held by a writer, live or pending
    rec,        \* the nonce of the record that names the block, or None
    kept,       \* so in the last commit
    bytes,      \* the nonce that what lies on the block was sealed under, or None
    wr,         \* what each writer does
    used,       \* every nonce sealed under
    twice       \* whether one was, twice

vars == <<durable, gen, serial, mounts, space, rec, kept, bytes, wr, used, twice>>

Nonce == [at: Blocks, gen: 1..Gens, serial: 0..Serials]
Idle  == [step |-> "idle"]
Held  == [step: {"holds", "sealed"}, at: Blocks, gen: 1..Gens, chunk: BOOLEAN,
          serial: 0..Serials]

TypeOK ==
    /\ durable \in 0..Gens
    /\ gen \in 1..Gens /\ gen > durable
    /\ serial \in 0..Serials
    /\ mounts \in 0..Mounts
    /\ space \in [Blocks -> {"free", "held", "live", "pending"}]
    /\ rec \in [Blocks -> Nonce \cup {None}]
    /\ kept \in [Blocks -> Nonce \cup {None}]
    /\ bytes \in [Blocks -> Nonce \cup {None}]
    /\ wr \in [Writers -> {Idle} \cup Held]
    /\ used \subseteq Nonce
    /\ twice \in BOOLEAN

Init ==
    /\ durable = 0 /\ gen = 1 /\ serial = 0 /\ mounts = 0
    /\ space = [b \in Blocks |-> "free"]
    /\ rec   = [b \in Blocks |-> None]
    /\ kept  = [b \in Blocks |-> None]
    /\ bytes = [b \in Blocks |-> None]
    /\ wr    = [w \in Writers |-> Idle]
    /\ used  = {} /\ twice = FALSE

Reserve(w, b, chunk) ==
    /\ wr[w].step = "idle" /\ space[b] = "free"
    /\ space' = [space EXCEPT ![b] = "held"]
    /\ wr' = [wr EXCEPT ![w] = [step |-> "holds", at |-> b, gen |-> gen,
                                chunk |-> chunk, serial |-> 0]]
    /\ UNCHANGED <<durable, gen, serial, mounts, rec, kept, bytes, used, twice>>

Seal(w) ==
    /\ wr[w].step = "holds"
    /\ wr[w].chunk \/ serial < Serials
    /\ LET c == wr[w].chunk
           n == [at |-> wr[w].at, gen |-> wr[w].gen,
                 serial |-> IF c \/ BuggyNoSerial THEN 0 ELSE serial + 1]
       IN  /\ serial' = IF c THEN serial ELSE serial + 1
           /\ wr'     = [wr EXCEPT ![w].step = "sealed", ![w].serial = n.serial]
           /\ bytes'  = [bytes EXCEPT ![n.at] = n]
           /\ used'   = used \cup {n}
           /\ twice'  = (twice \/ n \in used)
    /\ UNCHANGED <<durable, gen, mounts, space, rec, kept>>

Refused(w) ==
    /\ wr[w].step = "sealed"
    /\ space' = [space EXCEPT ![wr[w].at] =
                    IF wr[w].chunk /\ ~BuggyChunkBack THEN "pending" ELSE "free"]
    /\ wr' = [wr EXCEPT ![w] = Idle]
    /\ UNCHANGED <<durable, gen, serial, mounts, rec, kept, bytes, used, twice>>

Indexed(w) ==
    /\ wr[w].step = "sealed"
    /\ space' = [space EXCEPT ![wr[w].at] = "live"]
    /\ rec'   = [rec EXCEPT ![wr[w].at] = [at |-> wr[w].at, gen |-> wr[w].gen,
                                           serial |-> wr[w].serial]]
    /\ wr' = [wr EXCEPT ![w] = Idle]
    /\ UNCHANGED <<durable, gen, serial, mounts, kept, bytes, used, twice>>

Drop(b) ==
    /\ space[b] = "live"
    /\ space' = [space EXCEPT ![b] = IF BuggyDropBack THEN "free" ELSE "pending"]
    /\ rec'   = [rec EXCEPT ![b] = None]
    /\ UNCHANGED <<durable, gen, serial, mounts, kept, bytes, wr, used, twice>>

Commit ==
    /\ gen < Gens
    /\ durable' = gen /\ gen' = gen + 1
    /\ kept' = rec
    /\ space' = [b \in Blocks |-> IF space[b] = "pending" THEN "free" ELSE space[b]]
    /\ UNCHANGED <<serial, mounts, rec, bytes, wr, used, twice>>

(* A crash, or a close, and the next mount. *)
Mount ==
    /\ mounts < Mounts /\ durable + 2 <= Gens
    /\ mounts'  = mounts + 1
    /\ durable' = IF BuggyNoClaim THEN durable ELSE durable + 1
    /\ gen'     = durable' + 1
    /\ serial'  = 0
    /\ rec'     = kept
    /\ space'   = [b \in Blocks |-> IF kept[b] = None THEN "free" ELSE "live"]
    /\ wr'      = [w \in Writers |-> Idle]
    /\ UNCHANGED <<kept, bytes, used, twice>>

Next ==
    \/ \E w \in Writers : Seal(w) \/ Refused(w) \/ Indexed(w)
    \/ \E w \in Writers, b \in Blocks, chunk \in BOOLEAN : Reserve(w, b, chunk)
    \/ \E b \in Blocks : Drop(b)
    \/ Commit
    \/ Mount

Spec == Init /\ [][Next]_vars

Alike == Permutations(Blocks) \cup Permutations(Writers)

NonceOnce       == ~twice
Opens           == \A b \in Blocks : rec[b] # None => bytes[b] = rec[b]
OpensAfterCrash == \A b \in Blocks : kept[b] # None => bytes[b] = kept[b]

=============================================================================
