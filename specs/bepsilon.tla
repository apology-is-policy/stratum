---------------------------- MODULE bepsilon ----------------------------
\* Stratum v2 — Bε message buffer correctness for the lock-free
\* metadata path (Phase 9.8).
\*
\* ARCHITECTURE §3 (write pipeline + buffer-batching); design at
\* `docs/phase-9.8-design.md` section 5.
\*
\* Companion to concurrency_mvcc.tla. This module is focused
\* exclusively on the *correctness of the message buffer + flush
\* protocol* — it ignores concurrency (no readers / writers as
\* separate threads) so the state space stays small enough to
\* exhaustively check the buffer mechanics. concurrency_mvcc.tla
\* covers the orthogonal axis: lock-free reader-vs-writer ordering
\* under MVCC.
\*
\* Smallest system that exhibits the property:
\*
\*   - One internal node (root) with a bounded message buffer, over
\*     one internal node per side (mid[LEFT], mid[RIGHT]) with a
\*     buffer each, over two leaves (LEFT, RIGHT) selected by Sep —
\*     k < Sep -> LEFT.
\*   - Each leaf is a key -> value map (NIL = absent).
\*   - Insert / Delete append a message to the root buffer.
\*   - FlushRoot moves the root's messages into the mids in seq order;
\*     FlushMid applies a mid's messages to its leaf in seq order;
\*     newer overwrites older per key. Either may run between commits
\*     (the size-triggered mini-consolidation flush).
\*   - Commit drains every buffer to the leaves (every commit that
\*     writes leaves nothing buffered: the commit bound owes nothing for
\*     messages at rest after it). A mid holding messages at rest that
\*     the engine has not read since a mount is COLD; the commit must
\*     read it too. A commit with nothing to write -- no message since
\*     the last commit (`wrote`, the engine's mint = base) and nothing
\*     changed in memory (`dirty`, its resident tree clean) -- is IDLE:
\*     it changes nothing and reads nothing, so an older pool's messages
\*     at rest stay until a commit that writes (engine_idle_locked).
\*   - An older pool committed the old way — flushing only a buffer
\*     over its cap — so it can hold messages at rest in any buffer:
\*     OldCommit, until the first mount of the new code (Remount, which
\*     also leaves every mid cold).
\*   - Merge (vote 173: a commit merges an under-full node into its
\*     sibling after the drain) folds both sides into one mid over one
\*     leaf, so every key routes LEFT; only nodes with empty buffers
\*     merge, under a parent whose buffer is empty. Split undoes it, the
\*     mid's buffer partitioned at Sep (node.c eng_split_internal).
\*     Messages route by key when delivered, as the flush does.
\*
\* Proved invariants:
\*
\*   * BufferBounded           — len(root_buffer) ≤ MaxBufferSize
\*   * PerKeyNewestWins        — Lookup(k) returns the value of
\*                                the newest message matching k
\*                                in the buffer, or the leaf's
\*                                value if no message matches
\*   * FlushPreservesNewestWins — when every buffer is empty, the
\*                                leaf's value matches what the
\*                                from-init message stream would
\*                                yield (catches reordering /
\*                                drop bugs)
\*   * DrainedAtCommit         — right after a commit that had
\*                                something to write, no buffer holds a
\*                                message
\*
\* Eight buggy configs each violate one invariant:
\*
\*   * BuggyFlushReorders   — flush applies messages newest-first
\*                             (so the OLDER write overwrites the
\*                             NEWER). Trips PerKeyNewestWins
\*                             via FlushPreservesNewestWins.
\*   * BuggyFlushDrops      — flush drops a message. The dropped
\*                             effect is lost. Trips
\*                             PerKeyNewestWins.
\*   * BuggyOverflow        — Insert/Delete may append even when
\*                             the buffer is at MaxBufferSize.
\*                             Trips BufferBounded.
\*   * BuggyCommitPartial   — Commit flushes only a full root buffer,
\*                             as commits did before. Trips
\*                             DrainedAtCommit.
\*   * BuggyCommitSkipsCold — Commit drains only the mids it has read
\*                             since the mount (or fills itself), so an
\*                             older pool's messages at rest in a cold
\*                             mid stay buffered. Trips DrainedAtCommit.
\*   * BuggyMergeBuffered   — Merge folds the right side in while its
\*                             mid still buffers messages, and loses
\*                             them. Trips PerKeyNewestWins.
\*   * BuggyMergeDropsKeys  — Merge moves none of the right leaf's
\*                             entries. Trips PerKeyNewestWins.
\*   * BuggyIdleIgnoresFlush — Commit is idle whenever no message came
\*                             since the last commit, though a flush
\*                             changed the tree in memory (the engine
\*                             testing its mint counters, not its root's
\*                             dirtiness): a cold mid stays buffered
\*                             after a commit that had a flush to
\*                             write. Trips DrainedAtCommit.

EXTENDS Naturals, FiniteSets, Sequences, TLC

CONSTANTS
    Keys,                   \* set of keys we model
    Values,                 \* set of non-NIL values
    Sep,                    \* split key: k < Sep -> LEFT, else RIGHT
    MaxBufferSize,          \* hard cap on root_buffer length
    MaxOps,                 \* bound on total Insert/Delete ops
    BuggyFlushReorders,
    BuggyFlushDrops,
    BuggyOverflow,
    BuggyCommitPartial,
    BuggyCommitSkipsCold,
    BuggyMergeBuffered,
    BuggyMergeDropsKeys,
    BuggyIdleIgnoresFlush

ASSUME /\ Keys # {}
       /\ Values # {}
       /\ Sep \in Nat
       /\ MaxBufferSize \in Nat \ {0}
       /\ MaxOps \in Nat \ {0}
       /\ BuggyFlushReorders \in BOOLEAN
       /\ BuggyFlushDrops    \in BOOLEAN
       /\ BuggyOverflow      \in BOOLEAN
       /\ BuggyCommitPartial   \in BOOLEAN
       /\ BuggyCommitSkipsCold \in BOOLEAN
       /\ BuggyMergeBuffered   \in BOOLEAN
       /\ BuggyMergeDropsKeys  \in BOOLEAN
       /\ BuggyIdleIgnoresFlush \in BOOLEAN

NIL    == "NIL"
INSERT == "INSERT"
DELETE == "DELETE"
LEFT   == "LEFT"
RIGHT  == "RIGHT"

\* --------------------------------------------------------------------------
\* State.
\* --------------------------------------------------------------------------

VARIABLES
    root_buffer,    \* Seq of messages — newest at end (index Len(buf))
    mid,            \* [{LEFT, RIGHT} -> Seq of messages], newest at end
    left_kv,        \* Keys -> (Values \cup {NIL})
    right_kv,       \* Keys -> (Values \cup {NIL})
    next_seq,       \* monotonic message-seq counter
    op_count,       \* count of Insert + Delete actions (MaxOps bound)
    history,        \* Seq of (op, key, value) — the from-init op stream
                    \* used to define the "logical" reference value
    resident,       \* mids read since the last mount
    old_pool,       \* still on the code that committed the old way
    at_commit,      \* the last action was a Commit
    merged,         \* both sides folded into the LEFT mid and leaf
    wrote,          \* a message came since the last commit
    dirty,          \* a flush, merge or split changed memory since it
    commit_dirty    \* the last Commit had something to write

vars == <<root_buffer, mid, left_kv, right_kv, next_seq, op_count, history,
          resident, old_pool, at_commit, merged, wrote, dirty, commit_dirty>>

\* --------------------------------------------------------------------------
\* Helpers.
\* --------------------------------------------------------------------------

\* The side a key belongs to by Sep, and the side it routes to now.
Target(k) == IF k < Sep THEN LEFT ELSE RIGHT
Route(k)  == IF merged THEN LEFT ELSE Target(k)

Msg(op, key, value, seq) ==
    [op |-> op, key |-> key, value |-> value, seq |-> seq]

LookupChild(target, k) ==
    IF target = LEFT THEN left_kv[k] ELSE right_kv[k]

\* Walk a buffer newest-first; the first message matching k wins. If
\* none matches, fall through to `below` (the next level down). Every
\* root message is newer than every mid message (a root flush moves the
\* whole buffer), so root, then the mid, then the leaf is newest-first.
RECURSIVE WalkBufferRev(_, _, _, _)
WalkBufferRev(buf, idx, k, below) ==
    IF idx = 0 THEN
        below
    ELSE
        LET m == buf[idx]
        IN  IF m.key = k THEN
                IF m.op = INSERT THEN m.value ELSE NIL
            ELSE
                WalkBufferRev(buf, idx - 1, k, below)

Lookup(k) ==
    LET s == Route(k)
    IN  WalkBufferRev(root_buffer, Len(root_buffer), k,
            WalkBufferRev(mid[s], Len(mid[s]), k, LookupChild(s, k)))

AllEmpty ==
    /\ root_buffer = << >>
    /\ mid[LEFT] = << >>
    /\ mid[RIGHT] = << >>

\* Apply a single message to one of two leaves; the OTHER leaf is unchanged.
\* Returns << new_left, new_right >>.
ApplyMsg(left, right, m) ==
    IF Route(m.key) = LEFT THEN
        << [k \in DOMAIN left |->
              IF k = m.key THEN
                  (IF m.op = INSERT THEN m.value ELSE NIL)
              ELSE
                  left[k]],
           right >>
    ELSE
        << left,
           [k \in DOMAIN right |->
              IF k = m.key THEN
                  (IF m.op = INSERT THEN m.value ELSE NIL)
              ELSE
                  right[k]] >>

\* Apply a sequence of messages to (left, right), oldest-first.
\* Walks idx 1 -> Len; newer messages overwrite older.
RECURSIVE ApplyOldestFirst(_, _, _, _)
ApplyOldestFirst(msgs, idx, left, right) ==
    IF idx > Len(msgs) THEN
        << left, right >>
    ELSE
        LET nlnr == ApplyMsg(left, right, msgs[idx])
        IN  ApplyOldestFirst(msgs, idx + 1, nlnr[1], nlnr[2])

\* Apply newest-first — the BuggyFlushReorders variant. Walks
\* idx Len -> 1; the OLDEST message lands last and overwrites
\* every prior application, which is the bug we're testing.
RECURSIVE ApplyNewestFirst(_, _, _, _)
ApplyNewestFirst(msgs, idx, left, right) ==
    IF idx = 0 THEN
        << left, right >>
    ELSE
        LET nlnr == ApplyMsg(left, right, msgs[idx])
        IN  ApplyNewestFirst(msgs, idx - 1, nlnr[1], nlnr[2])

\* Reference: what k holds given the full history from a fresh
\* (all-NIL) state -- its newest message decides.
EmptyKV == [k \in Keys |-> NIL]
RECURSIVE LastOf(_, _, _)
LastOf(h, idx, k) ==
    IF idx = 0 THEN NIL
    ELSE IF h[idx].key = k
         THEN (IF h[idx].op = INSERT THEN h[idx].value ELSE NIL)
         ELSE LastOf(h, idx - 1, k)

LogicalLookup(k) == LastOf(history, Len(history), k)

\* --------------------------------------------------------------------------
\* Initial state.
\* --------------------------------------------------------------------------

Init ==
    /\ root_buffer = << >>
    /\ mid         = [s \in {LEFT, RIGHT} |-> << >>]
    /\ left_kv     = EmptyKV
    /\ right_kv    = EmptyKV
    /\ next_seq    = 1
    /\ op_count    = 0
    /\ history     = << >>
    /\ resident    = {}
    /\ old_pool    = TRUE
    /\ at_commit   = FALSE
    /\ merged      = FALSE
    /\ wrote       = FALSE
    /\ dirty       = FALSE
    /\ commit_dirty = FALSE

\* --------------------------------------------------------------------------
\* Actions.
\* --------------------------------------------------------------------------

Insert(k, v) ==
    /\ op_count < MaxOps
    /\ \/ Len(root_buffer) < MaxBufferSize
       \/ BuggyOverflow
    /\ LET m == Msg(INSERT, k, v, next_seq)
       IN  /\ root_buffer' = Append(root_buffer, m)
           /\ history'     = Append(history, m)
    /\ next_seq' = next_seq + 1
    /\ op_count' = op_count + 1
    /\ at_commit' = FALSE
    /\ wrote' = TRUE
    /\ UNCHANGED <<mid, left_kv, right_kv, resident, old_pool, merged,
                   dirty, commit_dirty>>

Delete(k) ==
    /\ op_count < MaxOps
    /\ \/ Len(root_buffer) < MaxBufferSize
       \/ BuggyOverflow
    /\ LET m == Msg(DELETE, k, NIL, next_seq)
       IN  /\ root_buffer' = Append(root_buffer, m)
           /\ history'     = Append(history, m)
    /\ next_seq' = next_seq + 1
    /\ op_count' = op_count + 1
    /\ at_commit' = FALSE
    /\ wrote' = TRUE
    /\ UNCHANGED <<mid, left_kv, right_kv, resident, old_pool, merged,
                   dirty, commit_dirty>>

\* Drop a message at drop_idx from a sequence, preserving order.
DropAt(buf, drop_idx) ==
    [i \in 1..(Len(buf) - 1) |->
        IF i < drop_idx THEN buf[i] ELSE buf[i + 1]]

\* The messages of buf bound for side s, in order.
Side(buf, s) == SelectSeq(buf, LAMBDA m : Route(m.key) = s)

\* Apply msgs to side s's leaf; the other leaf is unchanged. The bug
\* flags choose the order (BuggyFlushReorders: newest-first, so an older
\* write lands last). Returns << new_left, new_right >>.
ApplySide(msgs, left, right) ==
    IF Len(msgs) = 0 THEN << left, right >>
    ELSE IF BuggyFlushReorders THEN ApplyNewestFirst(msgs, Len(msgs), left, right)
    ELSE ApplyOldestFirst(msgs, 1, left, right)

\* FlushRoot: move every root message into its side's mid, in order
\* (BuggyFlushDrops: one is lost on the way). A mid that receives one
\* is read.
FlushRoot ==
    /\ Len(root_buffer) > 0
    /\ \E drop \in (IF BuggyFlushDrops THEN 1..Len(root_buffer) ELSE {0}) :
         LET moved == IF drop = 0 THEN root_buffer
                      ELSE DropAt(root_buffer, drop)
         IN  /\ mid' = [s \in {LEFT, RIGHT} |-> mid[s] \o Side(moved, s)]
             /\ resident' = resident \cup
                             {s \in {LEFT, RIGHT} : Side(moved, s) # << >>}
    /\ root_buffer' = << >>
    /\ at_commit' = FALSE
    /\ dirty' = TRUE
    /\ UNCHANGED <<left_kv, right_kv, next_seq, op_count, history, old_pool,
                   merged, wrote, commit_dirty>>

\* FlushMid: apply a mid's messages to its leaf, then clear it.
FlushMid(s) ==
    /\ Len(mid[s]) > 0
    /\ LET nlnr == ApplySide(mid[s], left_kv, right_kv)
       IN  /\ left_kv'  = nlnr[1]
           /\ right_kv' = nlnr[2]
    /\ mid' = [mid EXCEPT ![s] = << >>]
    /\ resident' = resident \cup {s}
    /\ at_commit' = FALSE
    /\ dirty' = TRUE
    /\ UNCHANGED <<root_buffer, next_seq, op_count, history, old_pool,
                   merged, wrote, commit_dirty>>

\* Commit (the new code): with something to write, drain the root into
\* the mids, then every mid into its leaf — a cold mid with messages at
\* rest is read for it; with nothing, commit idle and change nothing.
\* BuggyCommitPartial flushes nothing unless the root is full, and
\* drains no mid; BuggyCommitSkipsCold drains only the mids read since
\* the mount or filled by this commit; BuggyIdleIgnoresFlush is idle
\* whenever no message came, dirty or not.
Idle == IF BuggyIdleIgnoresFlush THEN ~wrote ELSE ~wrote /\ ~dirty

Commit ==
    /\ ~old_pool
    /\ commit_dirty' = (wrote \/ dirty)
    /\ wrote' = FALSE
    /\ dirty' = FALSE
    /\ IF Idle THEN UNCHANGED <<root_buffer, mid, left_kv, right_kv, resident>>
       ELSE
       LET full    == Len(root_buffer) >= MaxBufferSize
           flush   == ~BuggyCommitPartial \/ full
           newroot == IF flush THEN << >> ELSE root_buffer
           filled  == IF flush THEN [s \in {LEFT, RIGHT} |->
                                         mid[s] \o Side(root_buffer, s)]
                      ELSE mid
           got     == {s \in {LEFT, RIGHT} :
                           flush /\ Side(root_buffer, s) # << >>}
           drained == IF BuggyCommitPartial THEN {}
                      ELSE IF BuggyCommitSkipsCold THEN resident \cup got
                      ELSE {LEFT, RIGHT}
           l1 == IF LEFT \in drained
                 THEN ApplySide(filled[LEFT], left_kv, right_kv)
                 ELSE << left_kv, right_kv >>
           l2 == IF RIGHT \in drained
                 THEN ApplySide(filled[RIGHT], l1[1], l1[2])
                 ELSE l1
       IN  /\ root_buffer' = newroot
           /\ mid' = [s \in {LEFT, RIGHT} |->
                         IF s \in drained THEN << >> ELSE filled[s]]
           /\ left_kv'  = l2[1]
           /\ right_kv' = l2[2]
           /\ resident' = resident \cup got \cup drained
    /\ at_commit' = TRUE
    /\ UNCHANGED <<next_seq, op_count, history, old_pool, merged>>

\* OldCommit (an older pool's code): flush only a full root buffer;
\* the mids keep their messages at rest.
OldCommit ==
    /\ old_pool
    /\ IF Len(root_buffer) >= MaxBufferSize
       THEN /\ mid' = [s \in {LEFT, RIGHT} |-> mid[s] \o Side(root_buffer, s)]
            /\ root_buffer' = << >>
       ELSE UNCHANGED <<root_buffer, mid>>
    /\ at_commit' = FALSE
    /\ wrote' = FALSE
    /\ dirty' = FALSE
    /\ UNCHANGED commit_dirty
    /\ UNCHANGED <<left_kv, right_kv, next_seq, op_count, history, resident,
                   old_pool, merged>>

\* Remount: nothing stays in memory; the first one runs the new code.
Remount ==
    /\ resident' = {}
    /\ old_pool' = FALSE
    /\ at_commit' = FALSE
    /\ UNCHANGED <<root_buffer, mid, left_kv, right_kv, next_seq, op_count,
                   history, merged, wrote, dirty, commit_dirty>>

\* Merge (inside a commit, after its drain): the right side's mid and
\* leaf fold into the left ones. BuggyMergeBuffered folds the right mid
\* in while it still buffers messages and loses them; BuggyMergeDropsKeys
\* moves none of the right leaf's entries.
Merge ==
    /\ ~merged
    /\ ~old_pool
    /\ root_buffer = << >>
    /\ mid[LEFT] = << >>
    /\ \/ mid[RIGHT] = << >>
       \/ BuggyMergeBuffered
    /\ left_kv'  = IF BuggyMergeDropsKeys THEN left_kv
                   ELSE [k \in Keys |-> IF Target(k) = LEFT THEN left_kv[k]
                                                         ELSE right_kv[k]]
    /\ right_kv' = EmptyKV
    /\ mid'      = [s \in {LEFT, RIGHT} |-> << >>]
    /\ merged'   = TRUE
    /\ resident' = resident \cup {LEFT}
    /\ dirty'    = TRUE
    /\ UNCHANGED <<root_buffer, next_seq, op_count, history, old_pool,
                   at_commit, wrote, commit_dirty>>

\* Split: the merged leaf and its mid split at Sep again; the mid's
\* buffer is partitioned by the separator.
Split ==
    /\ merged
    /\ left_kv'  = [k \in Keys |-> IF Target(k) = LEFT THEN left_kv[k] ELSE NIL]
    /\ right_kv' = [k \in Keys |-> IF Target(k) = RIGHT THEN left_kv[k] ELSE NIL]
    /\ mid'      = [s \in {LEFT, RIGHT} |->
                       SelectSeq(mid[LEFT], LAMBDA m : Target(m.key) = s)]
    /\ merged'   = FALSE
    /\ resident' = resident \cup {LEFT, RIGHT}
    /\ at_commit' = FALSE
    /\ dirty'    = TRUE
    /\ UNCHANGED <<root_buffer, next_seq, op_count, history, old_pool,
                   wrote, commit_dirty>>

\* --------------------------------------------------------------------------
\* Next.
\* --------------------------------------------------------------------------

Next ==
    \/ \E k \in Keys, v \in Values : Insert(k, v)
    \/ \E k \in Keys              : Delete(k)
    \/ FlushRoot
    \/ \E s \in {LEFT, RIGHT}     : FlushMid(s)
    \/ Commit
    \/ OldCommit
    \/ (old_pool \/ resident # {}) /\ Remount
    \/ Merge
    \/ Split

Spec == Init /\ [][Next]_vars

\* --------------------------------------------------------------------------
\* Invariants.
\* --------------------------------------------------------------------------

\* (1) Buffer length never exceeds the cap.
BufferBounded ==
    Len(root_buffer) <= MaxBufferSize

\* (2) Per-key newest-wins. At any state, Lookup(k) — which consults
\* the buffer newest-first, then falls through to the leaf — equals
\* what the from-init replay would yield. This is the headline
\* correctness property: every read returns the logically-correct
\* value, even mid-buffer (no in-flight inconsistency window).
PerKeyNewestWins ==
    \A k \in Keys : Lookup(k) = LogicalLookup(k)

\* (3) FlushPreservesNewestWins: in a post-flush state (every buffer
\* empty), the leaf's value alone must equal the from-init replay.
\* With every buffer empty, Lookup(k) reduces to LookupChild(...). So
\* this is the strict-equality form of PerKeyNewestWins for the
\* post-flush snapshot — a flush that drops or reorders messages
\* trips it even if PerKeyNewestWins held mid-buffer (the buffer
\* was masking the leaf's stale state).
FlushPreservesNewestWins ==
    AllEmpty =>
        \A k \in Keys : LookupChild(Route(k), k) = LogicalLookup(k)

\* (4) DrainedAtCommit: a commit that had something to write leaves no
\* message buffered anywhere, cold mids included — what lets the commit
\* bound charge nothing for messages at rest after it
\* (btree_engine.h stm_btree_engine_debt_after). An idle commit changes
\* nothing; the debt still counts what it left at rest.
DrainedAtCommit ==
    at_commit /\ commit_dirty => AllEmpty

\* --------------------------------------------------------------------------
\* Type correctness.
\* --------------------------------------------------------------------------

Ops == {INSERT, DELETE}
MsgType == [op: Ops, key: Keys,
             value: Values \cup {NIL},
             seq: 1..(MaxOps + 1)]

TypeOK ==
    /\ root_buffer \in Seq(MsgType)
    /\ mid \in [{LEFT, RIGHT} -> Seq(MsgType)]
    /\ history     \in Seq(MsgType)
    /\ resident \subseteq {LEFT, RIGHT}
    /\ old_pool \in BOOLEAN
    /\ at_commit \in BOOLEAN
    /\ merged \in BOOLEAN
    /\ wrote \in BOOLEAN
    /\ dirty \in BOOLEAN
    /\ commit_dirty \in BOOLEAN
    /\ left_kv  \in [Keys -> Values \cup {NIL}]
    /\ right_kv \in [Keys -> Values \cup {NIL}]
    /\ next_seq \in 1..(MaxOps + 1)
    /\ op_count \in 0..MaxOps

Invariants ==
    /\ TypeOK
    /\ BufferBounded
    /\ PerKeyNewestWins
    /\ FlushPreservesNewestWins
    /\ DrainedAtCommit

=============================================================================
