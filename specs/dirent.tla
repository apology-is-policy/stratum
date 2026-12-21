---------------------------- MODULE dirent ----------------------------
\* Stratum v2 Phase 8 — directory entry layer.
\*
\*   ARCHITECTURE §11.4 (Directory format — hash-indexed B-tree).
\*   ARCHITECTURE §11.4.1 (Dirent record + key shape).
\*   ARCHITECTURE §11.4.2 (Lookup protocol — open-addressing).
\*   ARCHITECTURE §11.4.3 (Directory scaling — readdir hash-order range).
\*   ROADMAP    §11.1 (P8 deliverable: dirent layer + readdir).
\*
\* Pin: open-addressing chain integrity AND readdir cursor stability.
\* ARCH §11.4 specifies that a directory entry for `name` lives in the
\* main btree at key
\*
\*     (dir_ino, STM_KEY_DIRENT, fnv1a(name) + probe_offset)
\*
\* with `probe_offset` resolving collisions via open addressing
\* (linear probing). Three integrity invariants (P8-POSIX-2) and
\* three cursor-stability invariants (P8-POSIX-4) must hold:
\*
\*   (1) Unlink leaves a TOMBSTONE marker in the slot — not EMPTY —
\*       when a colliding name living at a higher probe index may
\*       still be reached through it (a live record or whiteout before
\*       the next EMPTY). Otherwise the slot guards nothing: Unlink
\*       empties it, and the tombstones run up against it (before it,
\*       and after it up to an EMPTY) are dead and are emptied too, so
\*       records track live names (OPEN-BUGS (bw), vote 186).
\*   (2) Create locates the install slot via a full chain walk
\*       (first EMPTY/TOMBSTONE/same-name entry from `Hash(name)`).
\*       A bug that writes blindly at slot `Hash(name)` overwrites
\*       a colliding occupant.
\*   (3) Lookup skips TOMBSTONE slots. A bug that treats TOMBSTONE
\*       as EMPTY short-circuits and silently returns ENOENT.
\*   (4) Readdir does NOT emit tombstones — they're internal markers,
\*       not POSIX-visible entries. A bug that emits tombstone slots
\*       would surface the unlink trail to userspace.
\*   (5) Readdir cursor strictly advances past every emitted slot —
\*       same probe never returned twice. A bug that emits without
\*       advancing the cursor would re-emit on the next step.
\*   (6) Readdir scans every reachable slot before terminating —
\*       a live record at a higher probe must be emitted, not skipped.
\*       A bug that skips live records would silently lose entries.
\*
\* These six together let `LookupResult(d, name)` walk the slot table
\* and return the inode that the abstract `links` oracle says is
\* currently linked under `name` — or the NONE sentinel iff no such
\* name is linked — AND let `ReaddirAll(d)` recover the full set of
\* currently-linked entries (over a stable directory).
\*
\* Buggy variants — each maps to one of the six integrity rules:
\*
\*   BuggyUnlinkKeepsDeadTombstone
\*       Unlink always writes a TOMBSTONE (the behaviour before vote
\*       186). Fires NoDeadTombstone: a name with no collision leaves
\*       a tombstone that guards nothing, which no create of another
\*       name ever reuses.
\*
\*   BuggyTrimWhenGuarded
\*       Unlink keeps the slot as a tombstone (a live record follows)
\*       but still empties the tombstones before it. They guard that
\*       record too: fires LookupAgreesWithLinks.
\*
\*   BuggyTrimBeforeDelete (with EnableUnlinkFailModel)
\*       The tombstones before the slot are emptied before the slot's
\*       own delete, and that delete fails. They are on the name's own
\*       chain, so the name is still linked but lookup cannot reach
\*       it: fires LookupAgreesWithLinks.
\*
\*   BuggyUnlinkUsesEmpty
\*       Unlink writes EMPTY to the slot instead of TOMBSTONE. Fires
\*       LookupAgreesWithLinks for any name whose hash collides with
\*       the deleted name AND whose record lives at a higher probe
\*       index — Lookup short-circuits at the empty slot and returns
\*       NotFound despite the link still existing.
\*
\*   BuggyCreateOverwritesNoProbe
\*       Create writes at slot Hash(name) unconditionally (no probing).
\*       Overwrites a colliding occupant. Fires both
\*       SlotsAgreeWithLinks (the overwritten name's record
\*       disappears from slots) and LookupAgreesWithLinks (Lookup of
\*       the overwritten name returns NotFound).
\*
\*   BuggyLookupStopsOnTombstone
\*       Lookup terminates on TOMBSTONE (treats it as EMPTY). Same
\*       failure-mode shape as BuggyUnlinkUsesEmpty but on the read
\*       path rather than the write path — Lookup of a name living
\*       past a tombstone returns NotFound.
\*
\*   BuggyReaddirIncludesTombstones
\*       Readdir emits the tombstone slot value as if it were a live
\*       record. Fires ReaddirNoTombstoneEmitted — userspace would
\*       see synthetic entries with kind="tombstone" and zeroed
\*       (ino, name) fields, breaking POSIX `struct dirent`'s
\*       contract.
\*
\*   BuggyReaddirNoCursorAdvance
\*       Readdir emits a live record but doesn't advance the cursor
\*       past the slot. Fires ReaddirNoDuplicateProbeInLog — the same
\*       (probe, record) tuple is emitted on every subsequent step
\*       until something else advances the cursor (which never
\*       happens), producing infinitely-many duplicates in finite
\*       steps via TLC's exhaustive search. Userspace would see the
\*       same dirent returned over and over.
\*
\*   BuggyCreatePastLast
\*       Create takes a slot past LastProbe. Listed one entry at a time,
\*       the entry at LastProbe ends the listing and the one after it is
\*       missing: fires ReaddirCompleteAtEnd.
\*
\*   BuggyReaddirSkipsLiveRecord
\*       Readdir advances the cursor past a live slot without emitting
\*       its record. Fires ReaddirCompleteAtEnd — when iteration
\*       terminates (cursor = MaxProbe), at least one live record's
\*       probe is missing from the emit log, so userspace would
\*       silently lose entries.
\*
\* Scope. The spec models the open-addressing slot table as a flat
\* function 0..MaxProbe-1 → SlotEntry per directory. It deliberately
\* does NOT model:
\*
\*   - Btree node structure / split / flush ordering. Composes over
\*     btree.tla (a dirent insert/delete is one btree mutation).
\*   - Multi-directory hierarchy / path walking. The spec is
\*     parametric over a single directory's slot table; per-directory
\*     isolation reduces to per-dir by the btree key scheme
\*     (dir_ino prefix in the key).
\*   - rename atomicity. Modeled separately when P8-POSIX-9 extends
\*     this spec.
\*   - P8-POSIX-9b WHITEOUT: a NEW slot kind distinct from
\*     TOMBSTONE used by `renameat2(2) RENAME_WHITEOUT` (overlayfs).
\*     A whiteout slot preserves its name + has ino=0; lookup
\*     returns NONE on a matching whiteout (the name is hidden);
\*     readdir EMITS whiteouts (vs tombstones which are skipped) so
\*     overlayfs userspace can interpret them. Gated by
\*     `EnableWhiteoutModel` so existing cfgs stay un-touched
\*     (same precedent as inode.tla's `EnableOrphanModel`). New
\*     action `Whiteout(d, name)` converts a live record at
\*     `name` to a WHITEOUT slot. New invariant
\*     `ReaddirEmitsWhiteoutsAtEnd` pins that whiteouts are
\*     POSIX-visible. Two new buggy variants:
\*     `BuggyWhiteoutDropsName` (the slot becomes a tombstone
\*     instead, losing the whiteout marker — readdir would then
\*     skip the slot, breaking overlayfs semantics) and
\*     `BuggyLookupReturnsRecordOnWhiteout` (lookup matches the
\*     whiteout's name as if it were a live record, returning the
\*     zero-ino tuple — userspace would see a "ghost" entry).
\*   - case-insensitivity (ARCH §11.4.5). Abstracted via the Hash
\*     function — case-insensitive impl uses Hash(NFKD(lower(name)))
\*     but the chain-integrity properties are identical.
\*   - Concurrent Create/Unlink WITHIN an in-flight readdir. POSIX
\*     allows interleaved mutations during readdir but the resulting
\*     "torn view" is caller-relative — what's load-bearing is that
\*     each individual cursor-advance step preserves the integrity
\*     invariants (no duplicate, no tombstone-as-record, cursor
\*     monotonic). Modeled here via the `iter_active[d]` flag that
\*     gates Create/Unlink: mutations may only fire BETWEEN
\*     iterations, not during. Cross-step interleaving is then a
\*     separate concern (and is verified runtime-side by the C
\*     impl's tests under concurrent fs.c API calls).

EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Dirs,                      \* set of directory inodes
                               \*   (typically {d1}; the spec is
                               \*    parametric over a single dir)
    Names,                     \* set of names that may be linked
    Inos,                      \* set of child inode numbers
    MaxGen,                    \* bound on child_gen (TLC bound)
    MaxProbe,                  \* probe-chain length cap
    Hash,                      \* function Names -> 0..MaxProbe-1
                               \*   (collisions modeled by mapping
                               \*    multiple names to same value)
    NONE,                      \* sentinel for "Lookup returned no result";
                               \*   declared as a separate model value so
                               \*   it compares cleanly against (ino, gen)
                               \*   tuples
    BuggyUnlinkUsesEmpty,
    BuggyCreateOverwritesNoProbe,
    BuggyLookupStopsOnTombstone,
    BuggyReaddirIncludesTombstones,
    BuggyReaddirNoCursorAdvance,
    BuggyReaddirSkipsLiveRecord,

    \* P8-POSIX-9b: gated whiteout state machine. When FALSE, the
    \* Whiteout action is disabled — every existing cfg passes
    \* through with no semantic change.
    EnableWhiteoutModel,
    BuggyWhiteoutDropsName,
    BuggyLookupReturnsRecordOnWhiteout,

    \* Gated failed-swap model (SwapFail). When FALSE every existing
    \* cfg runs as before.
    EnableSwapFailModel,
    BuggySwapHalfUnreported,

    \* Create installs at the first EMPTY/TOMBSTONE even when its own
    \* name's whiteout sits further along the chain.
    BuggyCreateLeavesOwnWhiteout,

    \* Vote 186 trim (OPEN-BUGS (bw)). EnableUnlinkFailModel lets an
    \* unlink's trims stop part way (any subset of the dead tombstones
    \* emptied -- also every state a lockless reader can see between
    \* the C impl's deletes) and lets the slot's own delete fail.
    BuggyUnlinkKeepsDeadTombstone,
    BuggyTrimWhenGuarded,
    BuggyTrimBeforeDelete,
    EnableUnlinkFailModel,

    \* The last slot a create gives (STM_DIRENT_PROBE_LAST; OPEN-BUGS
    \* (dk)). The code's cursor names the probe after the last entry
    \* listed, and its largest value says the listing is done: past an
    \* entry at LastProbe no cursor resumes. MaxProbe - 1 takes the rule
    \* out: every slot has a cursor.
    LastProbe,
    BuggyCreatePastLast

ASSUME /\ Dirs # {}
       /\ Names # {}
       /\ Inos # {}
       /\ MaxGen \in Nat /\ MaxGen >= 0
       /\ MaxProbe \in Nat /\ MaxProbe >= 1
       /\ Hash \in [Names -> 0..MaxProbe-1]
       /\ BuggyUnlinkUsesEmpty \in BOOLEAN
       /\ BuggyCreateOverwritesNoProbe \in BOOLEAN
       /\ BuggyLookupStopsOnTombstone \in BOOLEAN
       /\ BuggyReaddirIncludesTombstones \in BOOLEAN
       /\ BuggyReaddirNoCursorAdvance \in BOOLEAN
       /\ BuggyReaddirSkipsLiveRecord \in BOOLEAN
       /\ EnableWhiteoutModel \in BOOLEAN
       /\ BuggyWhiteoutDropsName \in BOOLEAN
       /\ BuggyLookupReturnsRecordOnWhiteout \in BOOLEAN
       /\ EnableSwapFailModel \in BOOLEAN
       /\ BuggySwapHalfUnreported \in BOOLEAN
       /\ BuggyCreateLeavesOwnWhiteout \in BOOLEAN
       /\ BuggyUnlinkKeepsDeadTombstone \in BOOLEAN
       /\ BuggyTrimWhenGuarded \in BOOLEAN
       /\ BuggyTrimBeforeDelete \in BOOLEAN
       /\ EnableUnlinkFailModel \in BOOLEAN
       /\ LastProbe \in 0..(MaxProbe - 1)
       /\ BuggyCreatePastLast \in BOOLEAN

\* --------------------------------------------------------------------------
\* Hash function override target.
\*
\* TLC's config-file grammar can't express function literals directly,
\* so configs bind `Hash` via operator override (`Hash <- HashAB_C`).
\* HashAB_C encodes the canonical collision pattern: names "n_a" and
\* "n_b" both hash to slot 0 (forced collision so the open-addressing
\* probe loop is exercised); "n_c" sits alone at slot 1. Configs
\* declare `Names = {"n_a", "n_b", "n_c"}` to match.
\* --------------------------------------------------------------------------

HashAB_C ==
    [n \in Names |->
        IF n = "n_a" THEN 0
        ELSE IF n = "n_b" THEN 0
        ELSE 1]

\* n_a and n_b start at slot 1 and n_c at 2: with LastProbe = 2 of four
\* slots, three names want the two slots a create gives there.
HashAB1_C2 ==
    [n \in Names |-> IF n = "n_c" THEN 2 ELSE 1]

\* HashABC_0: all three names collide at slot 0, so n_c's record sits
\* behind two others and a tombstone run of two can stand before it.
HashABC_0 ==
    [n \in Names |-> 0]

\* --------------------------------------------------------------------------
\* Slot encoding.
\*
\* Each slot in the open-addressing chain is one of:
\*
\*   EMPTY      — never used, or freshly compacted (terminates Lookup).
\*   TOMBSTONE  — was used, now Unlinked (skipped by Lookup).
\*   record     — a live dirent: [kind: "record", name, ino, gen].
\* --------------------------------------------------------------------------

\* Slot values are tagged records — same shape across all four
\* variants so TLC's set-of-records inclusion checks succeed
\* regardless of which variant is in the slot. The `name`/`ino`/
\* `gen` fields are present on every variant; for non-record
\* variants they hold sentinel zero values that the slot-walk
\* code never reads (the `kind` discriminator gates access).
\*
\* WHITEOUT (P8-POSIX-9b): a fourth variant. Like TOMBSTONE in
\* that no live record is reachable at the slot's name, but
\* DIFFERENT in that the name field is preserved (so readdir can
\* emit the whiteout marker for overlayfs interpretation) and the
\* slot is reusable as a Create install candidate. ino is set to
\* the WHITEOUT_INO sentinel — distinct from any value in Inos so
\* the (name, WHITEOUT_INO, gen) tuple cannot be confused for a
\* live link in the abstract `links` oracle.
EMPTY ==
    [kind |-> "empty",     name |-> "",  ino |-> "_",  gen |-> 0]
TOMBSTONE ==
    [kind |-> "tombstone", name |-> "",  ino |-> "_",  gen |-> 0]

DirentRec(n, i, g) ==
    [kind |-> "record", name |-> n, ino |-> i, gen |-> g]

WhiteoutRec(n) ==
    [kind |-> "whiteout", name |-> n, ino |-> "_", gen |-> 0]

\* The full SlotEntry type — four tagged variants with a common
\* field shape so TypeOK can express the union as a single set-of-
\* records expression.
SlotEntry ==
    [kind: {"empty", "tombstone", "record", "whiteout"},
     name: Names \cup {""},
     ino:  Inos  \cup {"_"},
     gen:  0..MaxGen]

IsRecord(s)   == s.kind = "record"
IsWhiteout(s) == s.kind = "whiteout"

\* --------------------------------------------------------------------------
\* State.
\*
\*   slots : [Dirs -> [0..MaxProbe-1 -> SlotEntry]]
\*       Per-dir slot table. Each entry is EMPTY, TOMBSTONE, or a
\*       DirentRec.
\*
\*   links : [Dirs -> SUBSET (Names \X Inos \X 0..MaxGen)]
\*       Oracle: the set of currently-linked (name, ino, gen)
\*       tuples. Mutated atomically by Create/Unlink — the
\*       authoritative ground truth that the slot table must
\*       faithfully encode.
\*
\*   iter : [Dirs -> 0..MaxProbe]                 (P8-POSIX-4)
\*       Per-dir readdir cursor. iter[d] = MaxProbe means
\*       "iteration done"; iter[d] < MaxProbe means "next slot
\*       to scan is iter[d]". The C impl's opaque uint64_t cursor
\*       is the same primitive at runtime: the next probe to
\*       consider.
\*
\*   emit_log : [Dirs -> Seq([probe: 0..MaxProbe-1, slot: SlotEntry])]
\*                                                  (P8-POSIX-4)
\*       Per-dir sequence of (probe, slot) pairs emitted by readdir
\*       during the current iteration. A SEQUENCE (not a set) so
\*       duplicate emits — which BuggyReaddirNoCursorAdvance
\*       produces — are observable. Reset to <<>> on ReaddirReset.
\*
\*   iter_active : [Dirs -> BOOLEAN]                 (P8-POSIX-4)
\*       Per-dir flag: TRUE iff a readdir iteration is currently
\*       in flight. Gates Create/Unlink to model "stable
\*       iteration" — POSIX-allowed concurrent mutation is then
\*       a separate concern verified runtime-side by the C tests.
\*
\*   whited : [Dirs -> SUBSET Names]
\*       Oracle: the names currently whited out. Whiteout adds the
\*       name; a Create of the name takes it back out (the record
\*       replaces its whiteout). The whiteout slots must match it.
\*
\*   torn : BOOLEAN
\*       TRUE once a failed swap has reported a half swap (the C
\*       impl's *out_torn). The caller wedges on it, so no further
\*       action runs and nothing commits the half-swapped slots.
\* --------------------------------------------------------------------------

VARIABLES
    slots,
    links,
    iter,
    emit_log,
    iter_active,
    whited,
    torn

vars == <<slots, links, iter, emit_log, iter_active, whited, torn>>

\* --------------------------------------------------------------------------
\* Probe-chain helpers.
\*
\* The chain for `name` is the sequence of slot indices
\*     Hash(name), Hash(name)+1 mod MaxProbe, ..., Hash(name)+MaxProbe-1
\* visited in order. ChainIdx(name, k) returns the k'th index.
\* --------------------------------------------------------------------------

ChainIdx(name, k) == (Hash[name] + k) % MaxProbe

\* The `recursive walker` pattern is used in three places below to
\* express chain-walking as TLC-evaluable functions. Each takes a
\* directory, a name, and a starting probe step `k`; recurses while
\* k < MaxProbe; terminates at the appropriate slot condition.

\* Lookup walker — implements the lookup protocol from ARCH §11.4.2.
\* Returns <<ino, gen>> on the first matching record, NONE on EMPTY
\* short-circuit (or TOMBSTONE under BuggyLookupStopsOnTombstone),
\* NONE on a matching WHITEOUT (the whiteout hides the name from
\* lookup view — overlayfs interprets via readdir), NONE on chain
\* exhaustion.
\*
\* WHITEOUT semantics on the lookup chain (P8-POSIX-9b):
\*   - matching name + healthy: NONE (the whiteout is a "hidden"
\*     marker — overlayfs sees the marker via readdir, not lookup)
\*   - matching name + BuggyLookupReturnsRecordOnWhiteout: returns
\*     <<s.ino, s.gen>> = <<"_", 0>> as if it were a live record;
\*     fires LookupAgreesWithLinks (the abstract oracle says NONE
\*     for a whiteout name; the slot returns a zero-ino tuple)
\*   - non-matching name: continue probing (whiteouts preserve
\*     chain integrity for colliding names just like tombstones)
RECURSIVE LookupWalk(_, _, _)
LookupWalk(d, name, k) ==
    IF k >= MaxProbe THEN NONE
    ELSE LET idx == ChainIdx(name, k)
             s   == slots[d][idx]
         IN IF s = EMPTY THEN NONE
            ELSE IF s = TOMBSTONE
                 THEN IF BuggyLookupStopsOnTombstone
                      THEN NONE
                      ELSE LookupWalk(d, name, k + 1)
            ELSE IF IsWhiteout(s)
                 THEN IF s.name = name
                      THEN IF BuggyLookupReturnsRecordOnWhiteout
                           THEN <<s.ino, s.gen>>
                           ELSE NONE
                      ELSE LookupWalk(d, name, k + 1)
            ELSE IF s.name = name
                 THEN <<s.ino, s.gen>>
            ELSE LookupWalk(d, name, k + 1)

\* Locate the first chain slot suitable for installing `name`
\* (Create takes `name`'s own whiteout first -- InstallSlot below):
\*   - first EMPTY or TOMBSTONE encountered along the chain, OR
\*   - first SAME-NAME WHITEOUT encountered (P8-POSIX-9b R88 P2-1
\*     fix: only same-name whiteouts are install candidates —
\*     overlayfs's "promote NAME from lower to upper layer".
\*     A DIFFERENT-name whiteout MUST be preserved otherwise an
\*     unrelated colliding-name create would silently destroy the
\*     whiteout marker, breaking RENAME_WHITEOUT's persistence
\*     contract), OR
\*   - first record whose `name` matches (overwrite-update path —
\*     unused in healthy Create because of the precondition that
\*     `name` is not already in links).
\* Returns -1 if no such slot exists in the bounded chain, or none that
\* is EMPTY or TOMBSTONE up to LastProbe.
\* Different-name whiteouts (and live records of different names)
\* are skipped past — they preserve the chain for the matching
\* name's slot location, just like in lookup.
\* (No record starts past LastProbe here. In the code an older build may
\* have left one; a rename over it and a rollback that puts it back take the
\* slot it had, stm_dirent_alloc_replacing, which this rule does not bind.)
MayTake(idx) == BuggyCreatePastLast \/ idx <= LastProbe

RECURSIVE FirstInstallSlot(_, _, _)
FirstInstallSlot(d, name, k) ==
    IF k >= MaxProbe THEN -1
    ELSE LET idx == ChainIdx(name, k)
             s   == slots[d][idx]
         IN IF s = EMPTY /\ ~MayTake(idx) THEN -1
            ELSE IF \/ s = EMPTY
                    \/ (s = TOMBSTONE /\ MayTake(idx))
                    \/ (IsWhiteout(s) /\ s.name = name)
                    \/ (IsRecord(s) /\ s.name = name)
            THEN idx
            ELSE FirstInstallSlot(d, name, k + 1)

\* The chain slot holding `name`'s own whiteout, -1 if the chain ends
\* first. A name has at most one live-or-whiteout slot.
RECURSIVE OwnWhiteoutSlot(_, _, _)
OwnWhiteoutSlot(d, name, k) ==
    IF k >= MaxProbe THEN -1
    ELSE LET idx == ChainIdx(name, k)
             s   == slots[d][idx]
         IN IF s = EMPTY THEN -1
            ELSE IF IsWhiteout(s) /\ s.name = name THEN idx
            ELSE OwnWhiteoutSlot(d, name, k + 1)

\* Where Create installs `name`: its own whiteout wherever it sits, or
\* else the first EMPTY/TOMBSTONE. Installing at an earlier tombstone
\* would leave the whiteout beside the new record (the name listed
\* twice, and back as a whiteout after an unlink) --
\* BuggyCreateLeavesOwnWhiteout.
InstallSlot(d, name) ==
    IF ~BuggyCreateLeavesOwnWhiteout /\ OwnWhiteoutSlot(d, name, 0) # -1
    THEN OwnWhiteoutSlot(d, name, 0)
    ELSE FirstInstallSlot(d, name, 0)

\* Locate the first chain slot holding a record with this name.
\* Used by Unlink to find the record to remove. Honors the chain-
\* walk semantics — short-circuits on EMPTY (tombstones are
\* skipped). Returns -1 if not found.
RECURSIVE LiveRecordSlot(_, _, _)
LiveRecordSlot(d, name, k) ==
    IF k >= MaxProbe THEN -1
    ELSE LET idx == ChainIdx(name, k)
             s   == slots[d][idx]
         IN IF s = EMPTY THEN -1
            ELSE IF IsRecord(s) /\ s.name = name THEN idx
            ELSE LiveRecordSlot(d, name, k + 1)

\* --------------------------------------------------------------------------
\* Trim helpers (vote 186). A record a slot can guard lies within the
\* MaxProbe-1 slots after it (its chain starts at or before the slot
\* and is at most MaxProbe long), so walking those slots decides it:
\*   "guard"     -- a live record or whiteout before any EMPTY: keep a
\*                  tombstone here;
\*   "empty"     -- an EMPTY first: nothing past it is reached through
\*                  here, and the tombstones passed are dead too;
\*   "exhausted" -- only tombstones: nothing is guarded, but the
\*                  tombstones passed may guard past the window.
\* --------------------------------------------------------------------------

RECURSIVE FwdWalk(_, _, _)
FwdWalk(d, j, k) ==
    IF k >= MaxProbe THEN "exhausted"
    ELSE LET s == slots[d][(j + k) % MaxProbe]
         IN IF s = EMPTY THEN "empty"
            ELSE IF s = TOMBSTONE THEN FwdWalk(d, j, k + 1)
            ELSE "guard"

\* The tombstones directly after slot j, up to the first other slot.
FwdRun(d, j) ==
    {(j + k) % MaxProbe :
        k \in {kk \in 1..(MaxProbe - 1) :
                \A m \in 1..kk : slots[d][(j + m) % MaxProbe] = TOMBSTONE}}

\* The tombstones directly before slot j.
BackRun(d, j) ==
    {(j - k + MaxProbe) % MaxProbe :
        k \in {kk \in 1..(MaxProbe - 1) :
                \A m \in 1..kk :
                    slots[d][(j - m + MaxProbe) % MaxProbe] = TOMBSTONE}}

\* Unlinking the record at j empties it when nothing past it can be
\* reached through it.
Deletable(d, j) == FwdWalk(d, j, 1) \in {"empty", "exhausted"}

\* The tombstones j's delete leaves dead: the run before it, and the run
\* after it when that run ends at an EMPTY.
DeadAfter(d, j) ==
    (IF FwdWalk(d, j, 1) = "empty" THEN FwdRun(d, j) ELSE {})
        \cup BackRun(d, j)

\* The trims an unlink completes: all of them, or (fail model) any part.
TrimSets(D) == IF EnableUnlinkFailModel THEN SUBSET D ELSE {D}

\* slots[d] with every slot in E set EMPTY.
Emptied(d, E) ==
    [k \in 0..(MaxProbe - 1) |-> IF k \in E THEN EMPTY ELSE slots[d][k]]

\* --------------------------------------------------------------------------
\* Initial state — all slots EMPTY, no links, no readdir in flight.
\* --------------------------------------------------------------------------

Init ==
    /\ slots       = [d \in Dirs |-> [k \in 0..MaxProbe-1 |-> EMPTY]]
    /\ links       = [d \in Dirs |-> {}]
    /\ iter        = [d \in Dirs |-> MaxProbe]   \* sentinel: no iter in flight
    /\ emit_log    = [d \in Dirs |-> <<>>]
    /\ iter_active = [d \in Dirs |-> FALSE]
    /\ whited      = [d \in Dirs |-> {}]
    /\ torn        = FALSE

\* --------------------------------------------------------------------------
\* Actions — write side (Create / Unlink).
\* --------------------------------------------------------------------------

\* Create — link `name` to (ino, gen) in dir `d`.
\*
\* Precondition: `name` not currently in links[d] (the abstract
\* "no-replace create" semantics; replace would be modeled as
\* unlink-then-create). AND no readdir is currently in flight in
\* `d` (P8-POSIX-4: stable-iteration model).
\*
\* Healthy: install at InstallSlot — the name's own whiteout, else
\* the first EMPTY/TOMBSTONE in the chain.
\*
\* BuggyCreateOverwritesNoProbe: install at slot Hash[name]
\* unconditionally, overwriting whatever was there. Models a
\* hypothetical implementation that forgot the probe loop.
Create(d, name, ino, g) ==
    /\ ~iter_active[d]
    /\ ~\E t \in links[d] : t[1] = name
    /\ \/ /\ ~BuggyCreateOverwritesNoProbe
          /\ InstallSlot(d, name) # -1
          /\ slots' = [slots EXCEPT
                          ![d][InstallSlot(d, name)] =
                              DirentRec(name, ino, g)]
       \/ /\ BuggyCreateOverwritesNoProbe
          /\ slots' = [slots EXCEPT
                          ![d][Hash[name]] = DirentRec(name, ino, g)]
    /\ links' = [links EXCEPT
                    ![d] = links[d] \cup {<<name, ino, g>>}]
    /\ whited' = [whited EXCEPT ![d] = @ \ {name}]
    /\ UNCHANGED <<iter, emit_log, iter_active>>

\* Unlink — remove `name` from dir `d`.
\*
\* Precondition: `name` is currently linked in `d`, AND no readdir
\* is in flight (P8-POSIX-4: stable-iteration model).
\*
\* Healthy (vote 186): walk the chain to the live record at j. When a
\* record or whiteout may be reached through j (FwdWalk = "guard"), j
\* becomes a TOMBSTONE. Otherwise j becomes EMPTY and so does every
\* tombstone its delete leaves dead (DeadAfter), all in one step here;
\* the C impl deletes j first and trims after, and the fail model's
\* partial trims are every state in between.
\*
\* BuggyUnlinkUsesEmpty: EMPTY whatever follows -- breaks chain
\* integrity for any colliding name living at a higher probe index.
\* BuggyUnlinkKeepsDeadTombstone: TOMBSTONE whatever follows.
\* BuggyTrimWhenGuarded: j kept as a tombstone, its back run emptied.
Unlink(d, name) ==
    /\ ~iter_active[d]
    /\ \E t \in links[d] : t[1] = name
    /\ LiveRecordSlot(d, name, 0) # -1
    /\ LET j == LiveRecordSlot(d, name, 0)
       IN \/ /\ BuggyUnlinkUsesEmpty
             /\ slots' = [slots EXCEPT ![d][j] = EMPTY]
          \/ /\ ~BuggyUnlinkUsesEmpty
             /\ BuggyUnlinkKeepsDeadTombstone
             /\ slots' = [slots EXCEPT ![d][j] = TOMBSTONE]
          \/ /\ ~BuggyUnlinkUsesEmpty
             /\ ~BuggyUnlinkKeepsDeadTombstone
             /\ Deletable(d, j)
             /\ \E S \in TrimSets(DeadAfter(d, j)) :
                    slots' = [slots EXCEPT ![d] = Emptied(d, S \cup {j})]
          \/ /\ ~BuggyUnlinkUsesEmpty
             /\ ~BuggyUnlinkKeepsDeadTombstone
             /\ ~Deletable(d, j)
             /\ LET back == IF BuggyTrimWhenGuarded THEN BackRun(d, j)
                            ELSE {}
                IN slots' = [slots EXCEPT ![d] =
                                [k \in 0..(MaxProbe - 1) |->
                                    IF k = j THEN TOMBSTONE
                                    ELSE IF k \in back THEN EMPTY
                                    ELSE slots[d][k]]]
    /\ links' = [links EXCEPT
                    ![d] = {t \in links[d] : t[1] # name}]
    /\ UNCHANGED <<iter, emit_log, iter_active, whited>>

\* UnlinkFail (fail model) -- the delete of the record at j fails. The C
\* impl deletes j before any trim, so nothing changed and the name is
\* still linked. BuggyTrimBeforeDelete trimmed j's back run first: those
\* tombstones are on the name's own chain.
UnlinkFail(d, name) ==
    /\ EnableUnlinkFailModel
    /\ ~iter_active[d]
    /\ \E t \in links[d] : t[1] = name
    /\ LiveRecordSlot(d, name, 0) # -1
    /\ LET j == LiveRecordSlot(d, name, 0)
       IN /\ Deletable(d, j)
          /\ slots' = IF BuggyTrimBeforeDelete
                      THEN [slots EXCEPT ![d] = Emptied(d, BackRun(d, j))]
                      ELSE slots
    /\ UNCHANGED <<links, iter, emit_log, iter_active, whited>>

\* P8-POSIX-9b: Swap — atomically swap the (ino, gen) values of two
\* live dirents. Models renameat2(2) RENAME_EXCHANGE.
\*
\* Linux semantics: rename(old, new, RENAME_EXCHANGE) atomically
\* exchanges the inode references at the two paths. After the call:
\*   - `old` refers to what `new` used to refer to (and vice versa)
\*   - both names continue to exist
\*   - no inode is created or freed
\*
\* Spec encoding: the slot positions (chain indices) are determined
\* by the names + don't change. Only the (ino, gen) value at each
\* slot changes. Same-dir + cross-dir cases are unified — d1 = d2 is
\* legal as long as name1 # name2.
\*
\* Precondition: both names live in their respective dirs, and no
\* readdir is in flight in either dir (P8-POSIX-4 stable-iteration
\* model — same gating as Create/Unlink).
\*
\* No buggy variant for Swap itself. The atomic-swap shape doesn't
\* violate the chain-integrity invariants the spec already pins (the
\* slot's hash position + EMPTY/TOMBSTONE/RECORD status are
\* unchanged). A swap whose second slot write fails is SwapFail
\* below.
Swap(d1, name1, d2, name2) ==
    /\ ~iter_active[d1]
    /\ ~iter_active[d2]
    /\ ~ (d1 = d2 /\ name1 = name2)   \* self-swap forbidden
    /\ \E t \in links[d1] : t[1] = name1
    /\ \E t \in links[d2] : t[1] = name2
    /\ LET s1 == LiveRecordSlot(d1, name1, 0)
           s2 == LiveRecordSlot(d2, name2, 0)
       IN
        /\ s1 # -1 /\ s2 # -1
        /\ LET r1 == slots[d1][s1]
               r2 == slots[d2][s2]
           IN slots' =
                IF d1 = d2
                THEN [slots EXCEPT
                          ![d1] = [@ EXCEPT
                                       ![s1] = DirentRec(name1, r2.ino, r2.gen),
                                       ![s2] = DirentRec(name2, r1.ino, r1.gen)]]
                ELSE [slots EXCEPT
                          ![d1][s1] = DirentRec(name1, r2.ino, r2.gen),
                          ![d2][s2] = DirentRec(name2, r1.ino, r1.gen)]
    /\ LET old1 == CHOOSE t \in links[d1] : t[1] = name1
           old2 == CHOOSE t \in links[d2] : t[1] = name2
       IN links' =
            IF d1 = d2
            THEN [links EXCEPT
                      ![d1] = (links[d1] \ {old1, old2}) \cup
                                {<<name1, old2[2], old2[3]>>,
                                 <<name2, old1[2], old1[3]>>}]
            ELSE [links EXCEPT
                      ![d1] = (links[d1] \ {old1}) \cup
                                {<<name1, old2[2], old2[3]>>},
                      ![d2] = (links[d2] \ {old2}) \cup
                                {<<name2, old1[2], old1[3]>>}]
    /\ UNCHANGED <<iter, emit_log, iter_active, whited>>

\* A swap whose second slot write fails. The C impl puts the first
\* record back, so the slots are as they were -- unless that put fails
\* too, which leaves the half swap: name1 already names name2's child,
\* name2 still names it, and name1's child has no name. That case is
\* reported (torn), and the caller wedges. links never changes: the
\* rename failed.
\*
\* BuggySwapHalfUnreported: the half swap is left without the report
\* (no undo, or an undo failure not passed up), so later actions --
\* and a commit -- run on it. Fires IndexFaithfulUnlessTorn.
SwapFail(d1, name1, d2, name2) ==
    /\ EnableSwapFailModel
    /\ ~iter_active[d1]
    /\ ~iter_active[d2]
    /\ ~ (d1 = d2 /\ name1 = name2)
    /\ \E t \in links[d1] : t[1] = name1
    /\ \E t \in links[d2] : t[1] = name2
    /\ LET s1 == LiveRecordSlot(d1, name1, 0)
           s2 == LiveRecordSlot(d2, name2, 0)
       IN
        /\ s1 # -1 /\ s2 # -1
        /\ LET r2 == slots[d2][s2]
           IN \/ UNCHANGED <<slots, torn>>
              \/ /\ slots' = [slots EXCEPT
                                 ![d1][s1] = DirentRec(name1, r2.ino, r2.gen)]
                 /\ torn' = ~BuggySwapHalfUnreported
    /\ UNCHANGED <<links, iter, emit_log, iter_active, whited>>

\* P8-POSIX-9b: Whiteout — convert a live record at `name` in dir `d`
\* to a WHITEOUT slot. Models renameat2(2) RENAME_WHITEOUT's
\* effect on the SOURCE name (the destination's installation is
\* covered by Create).
\*
\* Linux semantics: rename(src, dst, RENAME_WHITEOUT) moves the
\* inode reference from `src` to `dst`, then leaves a whiteout
\* marker at `src` (overlayfs interprets the marker as "lower
\* layer's same name is hidden"). At the dirent level, the source
\* name's slot transitions from RECORD to WHITEOUT (preserving
\* the slot position in the chain + the name field; clearing
\* ino/gen).
\*
\* Healthy: replace slot with WhiteoutRec(name) — the name field
\* is preserved so readdir can emit the marker, but ino/gen are
\* cleared (no live record to address). Removes (name, ino, gen)
\* from links[d] (the abstract oracle says the name is no longer
\* mapped to its prior ino).
\*
\* BuggyWhiteoutDropsName: replace slot with TOMBSTONE instead.
\* Fires ReaddirEmitsWhiteoutsAtEnd — readdir would skip the
\* slot (tombstones aren't emitted) so overlayfs userspace would
\* miss the whiteout marker, breaking the layered-fs semantics.
\*
\* Precondition: `name` is currently a live record in `d`, AND
\* no readdir is in flight (P8-POSIX-4 stable-iteration model).
\*
\* The action is gated by EnableWhiteoutModel — when FALSE, the
\* action is disabled (existing cfgs that don't fire Whiteout
\* are unaffected).
Whiteout(d, name) ==
    /\ EnableWhiteoutModel
    /\ ~iter_active[d]
    /\ \E t \in links[d] : t[1] = name
    /\ LiveRecordSlot(d, name, 0) # -1
    /\ LET marker == IF BuggyWhiteoutDropsName
                     THEN TOMBSTONE
                     ELSE WhiteoutRec(name)
       IN slots' = [slots EXCEPT
                       ![d][LiveRecordSlot(d, name, 0)] = marker]
    /\ links' = [links EXCEPT
                    ![d] = {t \in links[d] : t[1] # name}]
    /\ whited' = [whited EXCEPT ![d] = @ \cup {name}]
    /\ UNCHANGED <<iter, emit_log, iter_active>>

\* --------------------------------------------------------------------------
\* Actions — read side (P8-POSIX-4 readdir).
\*
\* Three actions model a full readdir cycle:
\*   ReaddirReset   — start a new iteration (iter -> 0, emit_log -> <<>>)
\*   ReaddirStep    — advance the cursor by one slot, conditionally emit
\*   ReaddirEnd     — terminate the iteration (clears iter_active so
\*                    Create / Unlink can fire again)
\*
\* The C impl's `stm_dirent_readdir` collapses Reset+Step*+End into
\* a single call boundary; the spec splits them so TLC can interleave
\* multiple step firings within one iteration.
\* --------------------------------------------------------------------------

\* Begin a new readdir iteration in dir `d`. Resets cursor + log;
\* sets iter_active so concurrent Create/Unlink is blocked until
\* ReaddirEnd fires.
ReaddirReset(d) ==
    /\ ~iter_active[d]
    /\ iter'        = [iter EXCEPT ![d] = 0]
    /\ emit_log'    = [emit_log EXCEPT ![d] = <<>>]
    /\ iter_active' = [iter_active EXCEPT ![d] = TRUE]
    /\ UNCHANGED <<slots, links, whited>>

\* The cursor after an entry emitted at k: the next slot, or "done".
AfterEmit(k) == IF k >= LastProbe THEN MaxProbe ELSE k + 1

\* Advance the cursor by one slot. Three cases on slots[d][iter[d]]:
\*
\*   - record: emit + advance cursor. Buggy variants:
\*       BuggyReaddirNoCursorAdvance — emit but DON'T advance
\*           (re-emits same probe on next step → duplicate in log).
\*       BuggyReaddirSkipsLiveRecord — advance WITHOUT emitting
\*           (live record lost from log → completeness violated).
\*
\*   - tombstone: skip + advance cursor. Buggy variant:
\*       BuggyReaddirIncludesTombstones — emit tombstone slot value
\*           as if it were a record (tombstone leaks to userspace).
\*
\*   - empty: skip + advance cursor (no buggy variant — EMPTY is
\*       indistinguishable from "no record at this probe" and the
\*       C impl never emits anything for EMPTY).
ReaddirStep(d) ==
    /\ iter_active[d]
    /\ iter[d] < MaxProbe
    /\ LET k == iter[d]
           s == slots[d][k]
       IN \/ \* Record at k
             /\ IsRecord(s)
             /\ \/ /\ ~BuggyReaddirNoCursorAdvance
                   /\ ~BuggyReaddirSkipsLiveRecord
                   /\ iter'     = [iter EXCEPT ![d] = AfterEmit(k)]
                   /\ emit_log' = [emit_log EXCEPT
                                       ![d] = Append(emit_log[d],
                                                     [probe |-> k,
                                                      slot  |-> s])]
                \/ /\ BuggyReaddirNoCursorAdvance
                   /\ iter'     = iter   \* don't advance
                   /\ emit_log' = [emit_log EXCEPT
                                       ![d] = Append(emit_log[d],
                                                     [probe |-> k,
                                                      slot  |-> s])]
                \/ /\ BuggyReaddirSkipsLiveRecord
                   /\ iter'     = [iter EXCEPT ![d] = k + 1]
                   /\ emit_log' = emit_log   \* don't emit
          \/ \* Tombstone at k
             /\ s = TOMBSTONE
             /\ \/ /\ ~BuggyReaddirIncludesTombstones
                   /\ iter'     = [iter EXCEPT ![d] = k + 1]
                   /\ emit_log' = emit_log
                \/ /\ BuggyReaddirIncludesTombstones
                   /\ iter'     = [iter EXCEPT ![d] = k + 1]
                   /\ emit_log' = [emit_log EXCEPT
                                       ![d] = Append(emit_log[d],
                                                     [probe |-> k,
                                                      slot  |-> s])]
          \/ \* Empty at k
             /\ s = EMPTY
             /\ iter'     = [iter EXCEPT ![d] = k + 1]
             /\ emit_log' = emit_log
          \/ \* Whiteout at k (P8-POSIX-9b)
             \* Always emit + advance — whiteouts are POSIX-visible.
             \* No buggy variant on the read side; the buggy shape
             \* lives on the write side via BuggyWhiteoutDropsName
             \* (which converts the slot to TOMBSTONE so readdir
             \* skips it — same observable as "readdir doesn't emit
             \* whiteouts" but the bug is in the write path).
             /\ IsWhiteout(s)
             /\ iter'     = [iter EXCEPT ![d] = AfterEmit(k)]
             /\ emit_log' = [emit_log EXCEPT
                                 ![d] = Append(emit_log[d],
                                               [probe |-> k,
                                                slot  |-> s])]
    /\ UNCHANGED <<slots, links, iter_active, whited>>

\* Terminate the iteration — only enabled when cursor reached the
\* end. Clears iter_active so subsequent Create/Unlink can fire.
\* The cursor + emit_log are preserved across End so post-iteration
\* invariants (e.g., ReaddirCompleteAtEnd) can be evaluated at the
\* terminal state.
ReaddirEnd(d) ==
    /\ iter_active[d]
    /\ iter[d] = MaxProbe
    /\ iter_active' = [iter_active EXCEPT ![d] = FALSE]
    /\ UNCHANGED <<slots, links, iter, emit_log, whited>>

\* --------------------------------------------------------------------------
\* Next.
\* --------------------------------------------------------------------------

IndexNext ==
    \/ \E d \in Dirs, name \in Names, ino \in Inos, g \in 0..MaxGen :
           Create(d, name, ino, g)
    \/ \E d \in Dirs, name \in Names :
           Unlink(d, name)
    \/ \E d \in Dirs, name \in Names :
           UnlinkFail(d, name)
    \/ \E d1, d2 \in Dirs, name1, name2 \in Names :
           Swap(d1, name1, d2, name2)
    \/ \E d \in Dirs, name \in Names :
           Whiteout(d, name)
    \/ \E d \in Dirs : ReaddirReset(d)
    \/ \E d \in Dirs : ReaddirStep(d)
    \/ \E d \in Dirs : ReaddirEnd(d)

\* A reported half swap wedges the caller: nothing runs after it.
IndexStep == ~torn /\ IndexNext /\ UNCHANGED torn

SwapFailStep ==
    /\ ~torn
    /\ \E d1, d2 \in Dirs, name1, name2 \in Names :
           SwapFail(d1, name1, d2, name2)

Next == IndexStep \/ SwapFailStep

Spec == Init /\ [][Next]_vars

\* --------------------------------------------------------------------------
\* Invariants — write side (existing P8-POSIX-2 set).
\* --------------------------------------------------------------------------

\* Type correctness.
TypeOK ==
    /\ slots \in [Dirs -> [0..MaxProbe-1 -> SlotEntry]]
    /\ links \in [Dirs ->
                    SUBSET (Names \X Inos \X (0..MaxGen))]
    /\ iter \in [Dirs -> 0..MaxProbe]
    /\ iter_active \in [Dirs -> BOOLEAN]
    /\ whited \in [Dirs -> SUBSET Names]
    /\ torn \in BOOLEAN
    /\ emit_log \in [Dirs ->
                       Seq([probe: 0..MaxProbe-1, slot: SlotEntry])]

\* HEADLINE INVARIANT — Lookup, walking the chain per the protocol,
\* returns the (ino, gen) tuple that the abstract `links` oracle
\* says is currently linked under `name` — or the NONE sentinel
\* iff no such name is linked.
\*
\* This is the single property that makes dirents correct: the
\* slot table is a faithful encoding of the logical name → ino
\* mapping. Every buggy write-side variant fires this invariant
\* via a differently-shaped chain-integrity violation.
LookupAgreesWithLinks ==
    \A d \in Dirs, name \in Names :
        LET expected ==
                IF \E t \in links[d] : t[1] = name
                THEN LET t == CHOOSE x \in links[d] : x[1] = name
                     IN <<t[2], t[3]>>
                ELSE NONE
        IN LookupWalk(d, name, 0) = expected

\* No two slots in the same dir hold records with the same name.
\* Sanity check on Create — given the "name not in links"
\* precondition, this can only be violated by an implementation
\* that decouples slot writes from the precondition check.
NoDuplicateRecord ==
    \A d \in Dirs :
        \A k1, k2 \in 0..MaxProbe-1 :
            ~(/\ k1 # k2
              /\ IsRecord(slots[d][k1])
              /\ IsRecord(slots[d][k2])
              /\ slots[d][k1].name = slots[d][k2].name)

\* The set of (name, ino, gen) tuples sitting in slots equals
\* links — so the slot view and the abstract oracle agree on
\* membership. Fires for BuggyCreateOverwritesNoProbe (a colliding
\* occupant gets overwritten and disappears from slots) and for
\* any future bug that decouples slot mutations from links.
SlotsAgreeWithLinks ==
    \A d \in Dirs :
        LET slot_records ==
                {slots[d][k] : k \in {kk \in 0..MaxProbe-1 :
                                         IsRecord(slots[d][kk])}}
            slot_tuples ==
                {<<r.name, r.ino, r.gen>> : r \in slot_records}
        IN slot_tuples = links[d]

\* The slot table encodes links faithfully except after a reported
\* half swap, which stops every later action (the caller wedges).
IndexFaithfulUnlessTorn ==
    torn \/ (LookupAgreesWithLinks /\ SlotsAgreeWithLinks)

\* --------------------------------------------------------------------------
\* Invariants — read side (P8-POSIX-4 readdir).
\* --------------------------------------------------------------------------

\* No tombstone ever appears in emit_log. Tombstones are an internal
\* chain-integrity primitive (preserve reachability of colliding
\* names past unlinks) and must not surface as POSIX dirents.
\* Fired by BuggyReaddirIncludesTombstones.
ReaddirNoTombstoneEmitted ==
    \A d \in Dirs :
        \A i \in DOMAIN emit_log[d] :
            emit_log[d][i].slot.kind # "tombstone"

\* No probe appears twice in emit_log within a single iteration.
\* The cursor's strict-monotone advance guarantees this: once
\* iter[d] crosses k, future ReaddirSteps fire at k' > k. Fired
\* by BuggyReaddirNoCursorAdvance — the same record at probe k
\* is appended on every step until the cursor advances (which it
\* never does under the bug, so duplicate appearances accumulate
\* until TLC catches the second occurrence).
ReaddirNoDuplicateProbeInLog ==
    \A d \in Dirs :
        \A i, j \in DOMAIN emit_log[d] :
            i # j => emit_log[d][i].probe # emit_log[d][j].probe

\* emit_log is sorted strictly by probe — direct consequence of
\* cursor monotonicity. Defense-in-depth invariant; fires for
\* the same buggy variants as NoDuplicateProbeInLog and would
\* also fire for any future bug that emits out-of-order (e.g.,
\* an impl that returns to a previous slot via cursor reset).
ReaddirCursorMonotonicEmits ==
    \A d \in Dirs :
        \A i, j \in DOMAIN emit_log[d] :
            i < j => emit_log[d][i].probe < emit_log[d][j].probe

\* Completeness at termination: when the iteration ends (cursor
\* reached MaxProbe AND iter_active still TRUE just before End),
\* every live record's probe in slots[d] is in emit_log[d]. Stable
\* because Create/Unlink can't fire while iter_active is TRUE.
\* Fired by BuggyReaddirSkipsLiveRecord — cursor advances past a
\* live slot without emitting, so the live record's probe is
\* missing from the log when iter reaches MaxProbe.
ReaddirCompleteAtEnd ==
    \A d \in Dirs :
        (iter_active[d] /\ iter[d] = MaxProbe) =>
            \A k \in 0..MaxProbe-1 :
                IsRecord(slots[d][k]) =>
                    \E i \in DOMAIN emit_log[d] :
                        emit_log[d][i].probe = k

\* P8-POSIX-9b: whiteouts are POSIX-visible (Linux DT_WHT) — every
\* whiteout slot's probe MUST appear in emit_log when iteration
\* terminates. Fires for `BuggyWhiteoutDropsName` indirectly: the
\* buggy whiteout converts the slot to TOMBSTONE, the spec stays
\* logically consistent (no whiteout in slots → no whiteout
\* required in emit_log), so this invariant alone doesn't fire
\* under the buggy variant. The OBSERVABLE failure of
\* BuggyWhiteoutDropsName is detected by adding (under
\* EnableWhiteoutModel) the symmetric write-side check:
\* `WhiteoutsExistInSlotsWhenLinksRemoved` — every name removed
\* from links via the Whiteout action MUST leave a whiteout slot
\* (not a tombstone) in the chain. Together the two pin the
\* whiteout marker's persistence end-to-end.
ReaddirEmitsWhiteoutsAtEnd ==
    \A d \in Dirs :
        (iter_active[d] /\ iter[d] = MaxProbe) =>
            \A k \in 0..MaxProbe-1 :
                IsWhiteout(slots[d][k]) =>
                    \E i \in DOMAIN emit_log[d] :
                        emit_log[d][i].probe = k

\* P8-POSIX-9b: every WHITEOUT slot has its name field preserved
\* + the name is NOT in links (the abstract oracle agrees that
\* the name has been removed). This pins the whiteout slot's
\* shape — name preserved (so readdir can emit it), ino cleared
\* (so it's not confused for a live record).
WhiteoutSlotShape ==
    \A d \in Dirs, k \in 0..MaxProbe-1 :
        IsWhiteout(slots[d][k]) =>
            /\ slots[d][k].name \in Names
            /\ slots[d][k].ino = "_"
            /\ slots[d][k].gen = 0
            /\ ~\E t \in links[d] : t[1] = slots[d][k].name

\* The whiteout slots name exactly the names the oracle says are whited
\* out. Fires for BuggyWhiteoutDropsName (a TOMBSTONE where the
\* whiteout should be) and BuggyCreateLeavesOwnWhiteout (a whiteout
\* left beside the record that replaced it).
WhiteoutsAgreeWithOracle ==
    \A d \in Dirs :
        {slots[d][k].name : k \in {kk \in 0..MaxProbe-1 :
                                     IsWhiteout(slots[d][kk])}} = whited[d]

\* Vote 186: every tombstone guards a record or whiteout reachable
\* through it. Fires BuggyUnlinkKeepsDeadTombstone. Not asserted under
\* the fail model, where a trim may stop part way (a dead tombstone is
\* harmless; the other invariants say so).
NoDeadTombstone ==
    \A d \in Dirs, k \in 0..(MaxProbe - 1) :
        slots[d][k] = TOMBSTONE => FwdWalk(d, k, 1) = "guard"

\* NoDeadTombstone as the bundle asserts it, named so a cfg can list it.
NoDeadTombstoneOutsideFailModel == EnableUnlinkFailModel \/ NoDeadTombstone

\* --------------------------------------------------------------------------
\* All invariants bundle.
\* --------------------------------------------------------------------------

Invariants ==
    /\ TypeOK
    /\ IndexFaithfulUnlessTorn
    /\ NoDuplicateRecord
    /\ ReaddirNoTombstoneEmitted
    /\ ReaddirNoDuplicateProbeInLog
    /\ ReaddirCursorMonotonicEmits
    /\ ReaddirCompleteAtEnd
    /\ ReaddirEmitsWhiteoutsAtEnd
    /\ WhiteoutSlotShape
    /\ WhiteoutsAgreeWithOracle
    /\ NoDeadTombstoneOutsideFailModel

=============================================================================
