------------------------------ MODULE quorum ------------------------------
(***************************************************************************)
(* Stratum v2 multi-device commit — quorum + content-agreement model.       *)
(*                                                                           *)
(* Covers ARCH §4 (storage pool roster) and §5.5-5.8 (quorum semantics,     *)
(* multi-device commit protocol, device rejoin/reconcile). Sister to       *)
(* sync.tla (single-device four-phase).                                    *)
(*                                                                           *)
(* R14 extension (2026-04-22): each device's UB carries BOTH a gen AND a   *)
(* content tag. The content tag represents the shared bytes the coordinator*)
(* wrote during that commit attempt (key-schema root paddr, alloc-tree root*)
(* paddr, merkle root, etc. — everything that should be byte-identical    *)
(* across every device at a given gen). The spec invariant                 *)
(* ContentAgreementAtGen says every device at the same gen must have the  *)
(* same content; this captures the correctness condition that a crash +   *)
(* remount can load a consistent view without having to reconcile        *)
(* disagreements between quorum members.                                    *)
(*                                                                           *)
(* R14 P1 is the bug caught by this extension: under non-idempotent retry *)
(* (e.g., stm_keyschema_commit reserves a fresh paddr on every call), two *)
(* retry attempts at the same target_gen write DIFFERENT content bytes on *)
(* different devices; on remount the cross-check detects a divergence at  *)
(* the quorum gen and refuses to mount.                                    *)
(*                                                                           *)
(* CONSTANT IdempotentRetry toggles the behavior of RetryPhase3:           *)
(*   - TRUE  (fixed impl):     retry reuses coord_commit_content;         *)
(*                               re-writes produce byte-identical UBs.     *)
(*   - FALSE (buggy impl):     retry bumps coord_commit_content;          *)
(*                               re-writes produce divergent UBs.          *)
(*                                                                           *)
(* Mount (2026-11-24, Stratum vote 153): a mount reads the newest          *)
(* uberblock of the ONLINE devices only. A FAULTED device -- one whose     *)
(* scan refused (stm_sync_open_ex), or one that is gone (stm_pool_open     *)
(* admits a FAULTED slot with no device) -- is an UNKNOWN vote: a device   *)
(* of a multi-device pool can miss writes, so its generations need not be  *)
(* contiguous, and nothing bounds what an unreadable slot holds. The       *)
(* mount takes the highest gen a quorum of the devices it read reaches     *)
(* (VisibleQuorumGen) and refuses while the unknown votes could put the    *)
(* authoritative gen above it (MountHigh). The model before read every     *)
(* device, FAULTED ones included (an oracle the implementation cannot      *)
(* read), so it could not see an acknowledged commit lost to one           *)
(* unreadable device. CONSTANT MountCountsUnknown toggles the refusal:     *)
(* FALSE is the implementation before the fix.                             *)
(*                                                                         *)
(* The ring (2026-11-24, OPEN-BUGS (ah)): a device keeps one uberblock   *)
(* per generation, in that generation's ring slot (dev_ring; MaxGen < 63, *)
(* so the model's ring never comes round), and one moved past a gen still *)
(* holds that gen's uberblock. The open picks the content it mounts from  *)
(* the slots of the gen it mounts (RingRead TRUE): the one content held   *)
(* there that could have been acknowledged there, counting with its       *)
(* holders the devices whose slot of that gen it could not read (hid:     *)
(* torn or unreadable copies, a read error at the open included, so any   *)
(* device but one whose newest is the gen, chosen per gen) and the        *)
(* unknown votes (RingCountsHidden FALSE leaves hid out: buggy). A slot   *)
(* another lap holds reads as nothing, and no gen the open reads can hold  *)
(* one. A content a quorum holds is one, and then no other is.            *)
(* With none, nothing at the gen was acknowledged, but a content held      *)
(* there need not name a whole tree (OPEN-BUGS (ej)): an open that took    *)
(* the gen can leave its claim above it on one device, a later open that   *)
(* could not read that device take a lower gen, and its claim,             *)
(* acknowledged, free the tree the stale claim names. So the open mounts   *)
(* the tree of the newest gen below where a content could have been        *)
(* acknowledged, re-stamped at the gen it takes, whose claim lands where   *)
(* it did (TreeGen; StepDown FALSE took any content held there,            *)
(* quorum_free_buggy.cfg fails MountIntact). A content held only on slots  *)
(* the open cannot read competes too: when the hidden slots and the        *)
(* unknown votes at a gen could make a quorum, the one acknowledged        *)
(* content may be among them, and the open refuses there (UnseenCompetes,  *)
(* Stratum vote 208; FALSE mounted the content it saw,                     *)
(* quorum_unseen_buggy.cfg fails MountKeepsPublished). Vote 207 chose the  *)
(* step down. With more slots unread at a gen (hidden or unknown) than the *)
(* pool tolerates, a content there may count as possibly acknowledged on   *)
(* the hidden ones alone: an older claim, its tree since freed, whose      *)
(* other slots a later open wrote over. Where the count turns on them the  *)
(* open refuses (Unsure, RefuseUnsure, Stratum votes 210 and 213; FALSE    *)
(* mounts the freed tree, quorum_unsure_buggy.cfg fails MountIntact). Not  *)
(* on a pool that tolerates none unread (two devices): an open there reads *)
(* every device, so none leaves a claim above another's, and one damaged   *)
(* slot refused every open for good (MountNotStuckHidden, quorum_two.cfg). *)
(* An open of more than one device first writes the content it takes at    *)
(* the gen it takes until a quorum holds it, then claims (Leveling,        *)
(* LevelLeans, OPEN-BUGS (ej)): a hidden or an unknown slot may have made  *)
(* it possible, and read again without it. FALSE fails over a second roster *)
(* (roster_cut's mutants) and over one at five devices                    *)
(* (quorum_cut_nolevel_buggy.cfg, from a commit and a claim cut short).    *)
(* With it no open leaves a claim above a tree a later one frees, so the   *)
(* free choice and the unsure count do no harm on a pool written under it: *)
(* StepDown and RefuseUnsure then guard pools written before it:           *)
(* quorum_stale.tla starts from one, with the level on; from an empty pool *)
(* their mutants set LevelLeans FALSE (quorum_free_buggy.cfg,              *)
(* quorum_unsure_buggy.cfg).                                               *)
(*                                                                         *)
(* A slot that reads back wrong (TopsHidden, OPEN-BUGS (ez)): a device's    *)
(* newest uberblock too, and then its scan shows the one before it, with   *)
(* nothing to say it was ever past that. Hidden slots counted only at the   *)
(* gens below a device's newest, the model could not lose the commit the    *)
(* code did: acknowledged on two devices of three, one of them damaged      *)
(* there, no gen a quorum of the devices shows is that commit's, and the    *)
(* open looked no higher but for an unknown vote (LookTo).                  *)
(*                                                                         *)
(* Caches (PowerLoss, OPEN-BUGS (ej)): a device's writes are readable at   *)
(* once and on its medium (disk) when it is flushed, or before. A crash    *)
(* keeps what is readable; a power loss (PowerCut) keeps the medium alone. *)
(* The reservation is written unflushed and flushed by the barrier before  *)
(* the final (DoFlush); a level's, a claim's or a final's write counts     *)
(* once its device is flushed. LevelAll FALSE levels only where the slots  *)
(* read fall short of a quorum: an open then claims above a reservation    *)
(* its quorum holds in caches alone, the claim is durable on one device    *)
(* when the power fails, and that device stands two gens past the others:  *)
(* every open refuses, with no fault (quorum_power_buggy.cfg fails         *)
(* MountNotStuck).                                                         *)
(* RingRead FALSE is the open before (ah): of the newest uberblocks at    *)
(* exactly the gen, a quorum's content, and fewer must all agree          *)
(* (MinorityMustAgree; FALSE takes any, the implementation before (r)     *)
(* round 1 F2). It refuses where a slot holds the answer, and with three  *)
(* devices every open can refuse while every device is online             *)
(* (quorum_ring_buggy.cfg fails MountNotStuck).                           *)
(*                                                                         *)
(* The newest possible (2026-12-01, Stratum vote 166): with an unknown    *)
(* vote the mount no longer refuses whenever the unknowns could raise the *)
(* gen. It takes the newest gen, from VisibleQuorumGen to MountHigh, at   *)
(* which a content held there could have been acknowledged (counting the  *)
(* unknown votes and the hidden slots), and mounts it when only one could *)
(* have been (RingPick there); with none above VisibleQuorumGen it reads  *)
(* that gen as before. A device more than one gen past the gen taken      *)
(* refuses it, as the code's handle bound does. A mount may then take a   *)
(* commit nothing acknowledged above the authoritative gen, never one     *)
(* below it. CONSTANT MountNewestPossible: FALSE is vote 153's rule, which *)
(* refuses a pool one unknown vote leaves with one answer                 *)
(* (quorum_stall_buggy.cfg fails MountNotStuckUnknown).                    *)
(*                                                                         *)
(* The claim is written device by device (WriteClaim) and acknowledged    *)
(* once a quorum holds it (CheckClaimQuorum): a crash or a fault in       *)
(* between leaves it on fewer, beside whatever the others hold there.     *)
(*                                                                         *)
(* A content names a tree: a final a new one, a claim the tree the open   *)
(* mounted, a reservation the tree of the last acknowledged final or      *)
(* claim. The code groups uberblocks by their bytes, which also record    *)
(* the allocator's statistics when written: a reservation is its own      *)
(* content (ResTwin below), and merged with the claim of its tree it hid  *)
(* the free choice's failure (OPEN-BUGS (ej)). An acknowledged content is *)
(* one its quorum shares; with every device read and every slot readable  *)
(* no content is possible but a quorum's, so the code mounts there too.   *)
(*                                                                         *)
(* Lost trees (damaged, history): an acknowledged claim frees the nodes   *)
(* of every tree but the one its open mounted (the open's sweep, and the  *)
(* trees it never saw are free to it), an acknowledged final those of its *)
(* base (a node a commit frees goes back at a later commit only).         *)
(* MountIntact: no mount picks a lost tree.                               *)
(*                                                                         *)
(* CONSTANT StrictFinal: TRUE = a final is acknowledged when a quorum     *)
(* holds this attempt's content at the target, as the code counts one     *)
(* write's confirmations; FALSE = when a quorum reached the target gen,   *)
(* whatever it holds there (quorum_buggy.cfg). With IdempotentRetry the   *)
(* two agree. The code's retried final need not repeat the first          *)
(* attempt's bytes (it rebuilds after a failed final): quorum_retry.cfg   *)
(* pairs IdempotentRetry FALSE with StrictFinal TRUE.                     *)
(*                                                                         *)
(* CONSTANT StrictReservation: TRUE = a reservation is confirmed when a   *)
(* quorum holds its bytes at its gen, as write_ub_to_all_devices and      *)
(* sync_write_change count one write's confirmations; FALSE = when a      *)
(* quorum reached its gen, whatever each holds there: a device with an    *)
(* older final at that gen counts, and the final then stands on a          *)
(* reservation short of a quorum (quorum_resloose_buggy.cfg fails          *)
(* ReservationHeld). The step down leans on that quorum: with RefuseUnsure *)
(* and LevelLeans off too, an open that could not read the two devices of  *)
(* four that held it took an older claim's freed tree.                     *)
(*                                                                         *)
(* Invariants proved:                                                       *)
(*   * TypeOK                — variable domains stable.                    *)
(*   * QuorumSafety           — phase=Published ⇒ quorum at target_gen.   *)
(*   * AuthoritativeMono      — auth gen never regresses.                  *)
(*   * CommitAtomic           — auth ≥ 2·commits_done.                     *)
(*   * OrphansNotAuthoritative — partial-Phase-3 gens held by <quorum     *)
(*                                devices never become authoritative.      *)
(*   * LiveCoordTargetValid   — in-flight target_gen ≥ auth.               *)
(*   * QuorumDurability       — committed commits stay authoritative.      *)
(*   * MountGenBumpMulti      -- post-mount target >= every DevGen(d).     *)
(*   * ContentQuorumAtGen     -- an acknowledged final or claim is held at *)
(*                               its gen by a quorum, one content (R14 P1).*)
(*   * MountAtAuthoritative   -- a mount takes the authoritative gen       *)
(*                               (vote 153); with MountNewestPossible, no  *)
(*                               gen below it (vote 166).                  *)
(*   * MountKeepsPublished    -- a mount never loses an acknowledged       *)
(*                               commit or claim: not below its gen, and   *)
(*                               at its gen only its content.              *)
(*   * MountNotStuck          -- every device online and every slot        *)
(*                               readable, the open mounts (OPEN-BUGS (ah)).*)
(*   * MountNotStuckUnknown   -- one device unknown and one content that   *)
(*                               could have been acknowledged at the       *)
(*                               newest gen one could, the open mounts     *)
(*                               (vote 166).                               *)
(*   * MountIntact            -- no mount picks a tree an acknowledged      *)
(*                               claim or final freed.                     *)
(*   * ReservationHeld        -- past its confirmation, a quorum holds the *)
(*                               reservation's bytes until the final is    *)
(*                               written.                                  *)
(*   * NewestNearAuth         -- no device is more than one gen past the   *)
(*                               authoritative gen (a ring come round past *)
(*                               the mount's gen is a rollback's or a      *)
(*                               fault's).                                 *)
(***************************************************************************)

EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Devices,          \* finite set of device ids, e.g. {1, 2, 3}
    MaxCommits,       \* bound on the number of commit attempts
    MaxFaults,        \* bound on concurrent device faults
    MaxRetries,       \* bound on retries per commit (state-space cap)
    IdempotentRetry,  \* BOOLEAN: TRUE = fixed impl, FALSE = buggy impl
    MountCountsUnknown, \* BOOLEAN: TRUE = a mount refuses while unknown
                      \* votes could change the gen; FALSE = buggy impl
    MinorityMustAgree, \* BOOLEAN (RingRead FALSE): TRUE = fewer than quorum
                      \* at the mount's gen must agree; FALSE = buggy impl
    RingRead,         \* BOOLEAN: TRUE = the open reads each device's slot of
                      \* the gen it mounts; FALSE = its newest only (before (ah))
    StrictFinal,      \* BOOLEAN: TRUE = a final is acknowledged on a quorum
                      \* holding its content; FALSE = on a quorum at its gen
    StrictReservation, \* BOOLEAN: TRUE = a reservation is confirmed on a
                      \* quorum holding its bytes; FALSE = on a quorum at its gen
    RingCountsHidden, \* BOOLEAN: TRUE = a moved-on device whose slot the open
                      \* could not read may have confirmed; FALSE = buggy impl
    MountNewestPossible, \* BOOLEAN: TRUE = the mount takes the newest gen a
                      \* content could have been acknowledged at (vote 166);
                      \* FALSE = vote 153's rule
    StepDown,         \* BOOLEAN: TRUE = with none possibly acknowledged at the
                      \* gen taken, the tree of the newest gen below where one
                      \* could have been (vote 207); FALSE = any content there
    UnseenCompetes,   \* BOOLEAN: TRUE = a content only unreadable slots could
                      \* hold competes (vote 208); FALSE = buggy impl
    RefuseUnsure,     \* BOOLEAN: TRUE = past the pool's tolerance the open
                      \* refuses a gen whose hidden slots decide what could
                      \* have been acknowledged (vote 213); FALSE = buggy impl
    SettleTies,       \* BOOLEAN: TRUE = a claim, a level and a reservation of
                      \* one tree count as one content (Alike), and of two that
                      \* could each have been acknowledged a final is not the
                      \* one beside one of those ((ex), Tied); FALSE = each
                      \* content counts apart and the mount refuses both
    DeadOpens,        \* BOOLEAN: TRUE = an open may declare the devices it
                      \* cannot read dead, and writes at a gen that leans on
                      \* them; they may come back (stm_sync_open_dead)
    LevelLeans,       \* BOOLEAN: TRUE = the open writes its content to a
                      \* quorum at the gen it takes before it claims; FALSE =
                      \* it claims at once
    LevelAll,         \* BOOLEAN (LevelLeans): TRUE = at every open of more
                      \* than one device; FALSE = only a content short of its
                      \* quorum on the slots read
    PowerLoss         \* BOOLEAN: TRUE = writes sit in caches until flushed,
                      \* and a power loss takes what does; FALSE = each write
                      \* durable as it is made

ASSUME /\ Devices # {}
       /\ Cardinality(Devices) >= 1
       /\ MaxCommits \in Nat \ {0}
       /\ MaxFaults  \in Nat
       /\ MaxRetries \in Nat
       /\ IdempotentRetry \in BOOLEAN
       /\ StrictFinal \in BOOLEAN
       /\ StrictReservation \in BOOLEAN
       /\ MountCountsUnknown \in BOOLEAN
       /\ MinorityMustAgree \in BOOLEAN
       /\ RingRead \in BOOLEAN
       /\ RingCountsHidden \in BOOLEAN
       /\ MountNewestPossible \in BOOLEAN
       /\ StepDown \in BOOLEAN
       /\ UnseenCompetes \in BOOLEAN
       /\ RefuseUnsure \in BOOLEAN
       /\ LevelLeans \in BOOLEAN
       /\ LevelAll \in BOOLEAN
       /\ PowerLoss \in BOOLEAN

(***************************************************************************)
(* Quorum threshold: ⌊N/2⌋+1.                                              *)
(***************************************************************************)

QuorumN == (Cardinality(Devices) \div 2) + 1

(***************************************************************************)
(* Device state. ONLINE accepts writes; FAULTED refuses I/O. UB ring       *)
(* state persists across FAULTED→ONLINE transitions.                       *)
(***************************************************************************)

DevState == {"ONLINE", "FAULTED"}

Phase == {"Idle", "Resting", "Leveling", "Claiming", "Reserving", "Flushing", "Finalizing", "Published"}

(***************************************************************************)
(* Content space. A content names a tree. Each commit attempt gets a     *)
(* distinct one for its final (one per retry too, in the buggy model); a *)
(* claim names the tree its open mounted, a reservation the tree of the  *)
(* last acknowledged final or claim. A reservation's bytes are its own:   *)
(* it stamps the session's allocator statistics (ub_free_blocks) when it  *)
(* is written, so it is ResTwin of its tree, never the claim of that tree *)
(* at the same gen (OPEN-BUGS (ej): merged, the two hid a freed tree's    *)
(* mount). A tree taken below the gen the open takes and levelled there   *)
(* is a third (LevTwin): that gen's stamp on the older bytes. TreeOf maps *)
(* each back to the tree. 0 is an empty slot.                              *)
(***************************************************************************)

FormatContent == 1  \* the tree a fresh pool starts with

(***************************************************************************)
(* Each commit may retry up to MaxRetries times (bounded). Each commit    *)
(* advances gen by 2 (reservation + final). Claim uses 1 gen.              *)
(***************************************************************************)

MaxGen == 2 * (MaxCommits + 1)

\* One content per commit attempt, one more per retry that bumps it. An
\* attempt ends published, aborted (after a fault) or crashed (a mount,
\* which raises the gen, comes before the next), so attempts number at
\* most MaxCommits + MaxFaults + MaxGen + 1.
MaxContent == 1 + (MaxCommits + MaxFaults + MaxGen + 1) * (MaxRetries + 1)

ResTwin(t) == t + MaxContent
LevTwin(t) == t + 2 * MaxContent
\* A final is told from a claim by its bytes alone (it stamps its own gen as
\* the repair log's root gen; a claim, a level and a reservation carry the
\* older one of the content they copy).
FinTwin(t) == t + 3 * MaxContent
IsFinal(c) == c > 3 * MaxContent
TreeOf(c) == IF c > 3 * MaxContent THEN c - 3 * MaxContent
             ELSE IF c > 2 * MaxContent THEN c - 2 * MaxContent
             ELSE IF c > MaxContent THEN c - MaxContent ELSE c

VARIABLES
    dev_ring,          \* [Devices -> [1..MaxGen -> 0..MaxContent]]: each
                       \* ring slot's content (0: none)
    dev_state,         \* [Devices -> DevState]
    coord_phase,       \* Phase
    coord_target_gen,  \* 0..MaxGen
    coord_commit_content, \* 0..MaxContent: the current commit's final, or
                          \* the claim's (Claiming)
    commits_done,      \* 0..MaxCommits
    retry_count,       \* 0..MaxRetries (retries within the CURRENT commit)
    next_content,      \* 0..MaxContent — monotonic content-id allocator
    fault_count,       \* 0..MaxFaults
    mounted,           \* BOOLEAN
    mount_wrong,       \* BOOLEAN: a mount took another gen than
                       \* AuthoritativeGen (vote 153's open) or one below
                       \* ContentAuthoritativeGen (MountNewestPossible)
                       \* (history; never cleared)
    pub_gen,           \* 0..MaxGen: the gen of the last acknowledged
                       \* final or claim
    pub_content,       \* 0..MaxContent: its content; mounted, the tree the
                       \* next reservation names
    mount_lost,        \* BOOLEAN: a mount lost it (history; never cleared)
    damaged,           \* trees an acknowledged claim or final freed (history)
    mount_damaged,     \* BOOLEAN: a mount picked one (history; never cleared)
    disk               \* [Devices -> [1..MaxGen -> 0..MaxContent]]: what each
                       \* device's medium holds (PowerLoss; else as at Init)

vars == <<disk, dev_ring, dev_state, coord_phase, coord_target_gen,
           coord_commit_content, commits_done, retry_count,
           next_content, fault_count, mounted, mount_wrong,
           pub_gen, pub_content, mount_lost, damaged, mount_damaged>>

(***************************************************************************)
(* Helpers.                                                                  *)
(***************************************************************************)

OnlineDevices == { d \in Devices : dev_state[d] = "ONLINE" }

\* A device's newest uberblock: the highest gen its ring holds.
DevGen(d) ==
    LET held == { g \in 1..MaxGen : dev_ring[d][g] # 0 }
    IN  IF held = {} THEN 0 ELSE CHOOSE g \in held : \A g2 \in held : g2 <= g

DevContent(d) == IF DevGen(d) = 0 THEN 0 ELSE dev_ring[d][DevGen(d)]

\* What device d's slot of gen g holds (0: none -- blank, or in the code a
\* lap of the ring before or after).
Slot(d, g) == IF g = 0 THEN 0 ELSE dev_ring[d][g]

DevicesAtGen(g) == { d \in Devices : DevGen(d) = g }
DevicesAtLeastGen(g) == { d \in Devices : DevGen(d) >= g }

GenCommitted(g) ==
    g > 0 /\ Cardinality(DevicesAtLeastGen(g)) >= QuorumN

AuthoritativeGen ==
    LET committed == { g \in 0..MaxGen : GenCommitted(g) }
    IN  IF committed = {} THEN 0
        ELSE CHOOSE g \in committed :
                  \A g2 \in committed : g2 <= g

\* The newest gen whose slots hold one content on a quorum of the devices,
\* the unreadable ones included (OPEN-BUGS (ed)). AuthoritativeGen counts
\* devices by their newest gen whatever they hold there, so a minority
\* final and a minority claim at one gen count together; this does not.
\* A content a quorum holds at g is possible there for every open (its
\* holders, hidden or not, and the unknown votes count), so every open
\* takes a gen >= this one under either pick, no claim lands at or below
\* it, and it never falls.
ContentAuthoritativeGen ==
    LET ok == { g \in 1..MaxGen :
                  \E c \in { dev_ring[d][g] : d \in Devices } \ {0} :
                      Cardinality({ d \in Devices : dev_ring[d][g] = c })
                          >= QuorumN }
    IN  IF ok = {} THEN 0 ELSE CHOOSE g \in ok : \A g2 \in ok : g2 <= g

(***************************************************************************)
(* What a mount can know (vote 153). It reads the ONLINE devices; each    *)
(* FAULTED device is an unknown vote, as high as any gen. Of a device whose *)
(* newest uberblock's slot reads back wrong (W, OPEN-BUGS (ez)) its scan    *)
(* shows the one before: the mount knows no more than that. (One whose slot *)
(* past its newest fails its reads is an unknown vote.)                     *)
(***************************************************************************)

\* The sets W a mount may meet: none, or (TopsHidden <- TopsHiddenAny) any, or
\* (TopsHiddenOne) at most one device's.
TopsHidden == {{}}
TopsHiddenAny == SUBSET { d \in OnlineDevices : DevGen(d) > 0 }
TopsHiddenOne == {{}} \cup { {d} : d \in { e \in OnlineDevices : DevGen(e) > 0 } }

Shown(d, W) ==
    IF d \notin W THEN DevGen(d)
    ELSE LET held == { g \in 1..(DevGen(d) - 1) : dev_ring[d][g] # 0 }
         IN  IF held = {} THEN 0 ELSE CHOOSE g \in held : \A g2 \in held : g2 <= g

ShownAtLeast(g, W) == Cardinality({ d \in OnlineDevices : Shown(d, W) >= g })

\* The highest gen a quorum of the devices read reaches (0 if none): the
\* implementation's compute_auth_gen over the scans that succeeded.
ShownQuorumGen(W) ==
    LET ok == { g \in 0..MaxGen : g = 0 \/ ShownAtLeast(g, W) >= QuorumN }
    IN  CHOOSE g \in ok : \A g2 \in ok : g2 <= g
VisibleQuorumGen == ShownQuorumGen({})

\* The highest gen a quorum could reach if every unknown vote were as high
\* as any. AuthoritativeGen lies in VisibleQuorumGen..MountHigh.
ShownHigh(W) ==
    LET ok == { g \in 0..MaxGen :
                  g = 0 \/ ShownAtLeast(g, W)
                           + Cardinality(Devices \ OnlineDevices) >= QuorumN }
    IN  CHOOSE g \in ok : \A g2 \in ok : g2 <= g
MountHigh == ShownHigh({})

\* The highest gen a mount of vote 166 looks at: one past the newest any device
\* read shows. A content acknowledged above that was written by a session that had
\* a quorum confirm that gen too, so the devices of that quorum are hidden there
\* or unknown, and the mount refuses (UnseenPossible). A pool of one device has no
\* other to ask. LookToVotes is the open before (ez), which looked only as high as
\* the unknown votes reach: a slot damaged on one of the two devices holding a
\* commit, it went on from the one before (quorum_hidtop_buggy.cfg fails
\* MountKeepsPublished). LookToNewest passes over one no device shows
\* (quorum_above_buggy.cfg, the same).
NewestShown(W) ==
    LET at == { Shown(d, W) : d \in OnlineDevices } \cup {0}
    IN  CHOOSE g \in at : \A g2 \in at : g2 <= g
LookTo(W) ==
    IF Cardinality(Devices) > 1 /\ NewestShown(W) < MaxGen
    THEN NewestShown(W) + 1 ELSE NewestShown(W)
LookToNewest(W) == NewestShown(W)
LookToVotes(W) == ShownHigh(W)

(***************************************************************************)
(* Init.                                                                     *)
(***************************************************************************)

Init ==
    /\ dev_ring             = [d \in Devices |-> [g \in 1..MaxGen |-> 0]]
    /\ dev_state            = [d \in Devices |-> "ONLINE"]
    /\ coord_phase          = "Idle"
    /\ coord_target_gen     = 0
    /\ coord_commit_content = 0
    /\ commits_done         = 0
    /\ retry_count          = 0
    /\ next_content         = FormatContent
    /\ fault_count          = 0
    /\ mounted              = FALSE
    /\ mount_wrong          = FALSE
    /\ pub_gen              = 0
    /\ pub_content          = 0
    /\ mount_lost           = FALSE
    /\ damaged = {}
    /\ mount_damaged = FALSE
    /\ disk = dev_ring

(***************************************************************************)
(* The open (stm_sync_open_ex): scan, pick the content to mount, and      *)
(* write the claim at auth+1, naming the tree it mounts.                  *)
(***************************************************************************)

\* The devices read whose slot of gen a holds a's uberblock, hid aside
\* (the devices whose slot of a the open could not read).
Holders(a, hid) == { d \in OnlineDevices \ hid : Slot(d, a) # 0 }
HoldersOf(a, hid, c) == { d \in Holders(a, hid) : Slot(d, a) = c }
HeldAt(a, hid) == { Slot(d, a) : d \in Holders(a, hid) }

\* How many devices could have confirmed content c at gen a: its holders,
\* the devices whose slot of a the open could not read, and the unknown
\* votes. A device that took an acknowledged c at a still holds it there: a
\* claim or a commit writes a only from an open below a, which
\* MountKeepsPublished excludes, and an open that takes a levels the one
\* content possible there, which is then c.
\* (ex) A claim, a level and a reservation of one gen that name one tree are one
\* content for the count (Alike): a mount takes any of them and writes it over
\* the others. Counted apart, a claim a quorum had acknowledged and a reservation
\* written over part of it had a quorum neither, and the mount went below the
\* acknowledged gen (quorum_ex5_apart_buggy.cfg, Alike <- SameBytes).
\* Of contents that could each have been acknowledged (Tied), a final is not the
\* one beside one of those: the session that wrote the other there first read a
\* quorum and mounted no content of a, and an acknowledged final would have been
\* possible to it. Asked only of a tie. (Asked of every final beside a claim,
\* StruckAlways, it drops one a dead open has put on a quorum since:
\* quorum_cut_dead_struck_buggy.cfg.)
SameBytes(c, c2) == c = c2
OneTree(c, c2) == TreeOf(c) = TreeOf(c2)
Later(c) == ~IsFinal(c)
Alike(c, c2) == \/ c = c2
                \/ SettleTies /\ Later(c) /\ Later(c2) /\ OneTree(c, c2)
AlikeHolders(a, hid, c) == { d \in Holders(a, hid) : Alike(c, Slot(d, a)) }
Struck(a, hid, c) == FALSE
StruckAlways(a, hid, c) ==
    IsFinal(c) /\ \E c2 \in HeldAt(a, hid) : ~IsFinal(c2)
Possible(a, hid, c) ==
    IF Struck(a, hid, c) THEN 0
    ELSE Cardinality(AlikeHolders(a, hid, c))
         + (IF RingCountsHidden THEN Cardinality(hid) ELSE 0)
         + Cardinality(Devices \ OnlineDevices)
Tied(a, hid) ==
    LET P == { c \in HeldAt(a, hid) : Possible(a, hid, c) >= QuorumN }
        L == { c \in P : Later(c) }
    IN  IF SettleTies /\ Cardinality(P) > 1 /\ \A c, c2 \in L : OneTree(c, c2)
        THEN L ELSE {}

\* The ring read: a content held at a, and no other held there could have
\* been acknowledged. A content a quorum holds is one (any other's holders,
\* hid and unknown votes are the rest of the devices, fewer than a
\* quorum); with none possible, nothing at a was, and any held there is
\* admitted (the free choice; under StepDown the open reads no such gen).
RingPick(a, hid, c) ==
    /\ c \in HeldAt(a, hid)
    /\ UnseenCompetes =>
          Cardinality(hid) + Cardinality(Devices \ OnlineDevices) < QuorumN
    /\ \/ \A c2 \in HeldAt(a, hid) \ {c} :
              Possible(a, hid, c2) < QuorumN \/ Alike(c, c2)
       \/ c \in Tied(a, hid)

\* Before (ah): the newest uberblocks at exactly gen a; a quorum of them
\* must agree, fewer all.
NewestPick(a, c) ==
    LET at    == DevicesAtGen(a) \cap OnlineDevices
        agree == { e \in at : DevContent(e) = c }
    IN  /\ agree # {}
        /\ IF Cardinality(at) >= QuorumN
           THEN Cardinality(agree) >= QuorumN
           ELSE MinorityMustAgree => agree = at

\* Gen 0 is a fresh pool: nothing to pick.
MountPick(a, hid, c) ==
    IF a = 0 THEN c = 0
    ELSE IF RingRead THEN RingPick(a, hid, c)
    ELSE hid = {} /\ NewestPick(a, c)

MountTree(a, c) == IF a = 0 THEN FormatContent ELSE TreeOf(c)

\* The devices whose slot of gen g the open may not read (torn or
\* unreadable copies, none settling as g; a read error at the open is
\* one): any device read but one whose newest is g, which its scan read.
\* The code finds them per device and gen; possibility only grows with
\* them (review (ej) F3: a set chosen once among the devices moved past
\* VisibleQuorumGen left out the gens below it the step-down reads). Those of W
\* whose newest is g are hidden there whatever else is.
Hideable(g, W) == { d \in OnlineDevices : DevGen(d) # g /\ Shown(d, W) # g }
Unread(g, W) == { d \in W : DevGen(d) = g }
HidSets(g, W) == { h \cup Unread(g, W) : h \in SUBSET Hideable(g, W) }

\* The contents held at g that could have been acknowledged there, hid
\* the slots of g the open cannot read.
PossibleAt(g, hid) ==
    { c \in HeldAt(g, hid) : Possible(g, hid, c) >= QuorumN }

\* (ej) A content no slot the open reads holds could have been acknowledged
\* at g: the hidden slots there and the unknown votes make a quorum.
UnseenPossible(g, hid) ==
    Cardinality(hid) + Cardinality(Devices \ OnlineDevices) >= QuorumN
AnyPossible(g, hid) ==
    PossibleAt(g, hid) # {} \/ (UnseenCompetes /\ UnseenPossible(g, hid))

\* Vote 213: more slots of g unread (hid and the unknown votes) than the
\* pool tolerates, and a content held there possibly acknowledged with the
\* hidden ones counted and not without: how they read decides the mount. It
\* cannot matter where the pool tolerates none: an open there reads every
\* device and takes a gen no more than one below any's newest, so its claim
\* lands on or above each one's newest and no older claim outlives it. That
\* is within one roster: a device can hold what a larger roster had
\* acknowledged since, and there the scan over the handles and its poison
\* refuse (roster_two.tla).
Unsure(g, hid) ==
    LET unk == Cardinality(Devices \ OnlineDevices)
    IN  /\ RefuseUnsure
        /\ Cardinality(Devices) > QuorumN
        /\ Cardinality(hid) + unk > Cardinality(Devices) - QuorumN
        /\ \E c \in HeldAt(g, hid) :
              LET lo == Cardinality(AlikeHolders(g, hid, c)) + unk
              IN  lo < QuorumN /\ lo + Cardinality(hid) >= QuorumN

\* Every slot read: the newest gen from VisibleQuorumGen to MountHigh at
\* which a content could have been acknowledged (VisibleQuorumGen when none
\* above it could), and the gen whose tree the open mounts.
TopGen ==
    CHOOSE g \in VisibleQuorumGen..MountHigh :
        /\ g = VisibleQuorumGen \/ AnyPossible(g, {})
        /\ \A g2 \in (g + 1)..MountHigh : ~AnyPossible(g2, {})
MountGen == IF MountNewestPossible THEN TopGen ELSE VisibleQuorumGen
TreeGen(auth) ==
    IF ~StepDown THEN auth
    ELSE CHOOSE g \in 0..auth :
            /\ g = 0 \/ AnyPossible(g, {})
            /\ \A g2 \in (g + 1)..auth : ~AnyPossible(g2, {})

\* OPEN-BUGS (fa): the pool rests at gen a: a quorum of the devices holds, as read, a
\* final of a, and what any shows one gen above is no final and names its tree, or none
\* shows anything. So does then what may have been acknowledged there unseen: a final
\* there follows a reservation confirmed at a, where this quorum holds the final. So the
\* open passes over that gen; not where a device shows the gen two above or a quorum may
\* stand unseen there, at another tree's final. It claims twice (RestTwice), at a + 1 and
\* once that is confirmed at a + 2, and frees nothing before: a final a crashed session
\* left at a + 2 on a device that is gone stands beside the second claim, and not a gen
\* past the only one (quorum_rest_oneclaim_buggy.cfg). RestsNever: as before (fa).
RestsAtFinal(a, hid, W) ==
    LET top == NewestShown(W) IN
    /\ Cardinality(Devices) > 1 /\ a > 0 /\ a \in {top - 1, top}
    /\ a < top => \E h \in HidSets(a + 1, W) : UnseenPossible(a + 1, h)
    /\ \E c \in HeldAt(a, hid) :
          /\ IsFinal(c) /\ Cardinality(HoldersOf(a, hid, c)) >= QuorumN
          /\ a < top => \A c2 \in HeldAt(top, Unread(top, W)) : Later(c2) /\ OneTree(c, c2)
    /\ Cardinality(Unread(a + 2, W)) + Cardinality(Devices \ OnlineDevices) < QuorumN
RestsNever(a, hid, W) == FALSE
Rests(a, hid, W) == RestsNever(a, hid, W)
\* It rests where it must, and it may where slots that hold nothing do not read either.
RestChoices(a, hid, W) ==
    IF ~Rests(a, hid, W) THEN {FALSE}
    ELSE IF AnyPossible(a + 1, Unread(a + 1, W)) THEN {TRUE} ELSE {TRUE, FALSE}
RestTwice == TRUE

\* Vote 166: the open may take gen auth, hA the slots of auth it cannot
\* read, when auth is the newest gen from ShownQuorumGen to LookTo at
\* which a content could have been acknowledged (ShownQuorumGen when
\* none above it could). No acknowledged final or claim lies above it:
\* its holders still hold it, and with the hidden slots and the unknown
\* votes they make a quorum. Above auth the slots read as the open needs
\* them to (none hidden but W's: the least it can see).
TakesGen(auth, hA, W) ==
    IF MountNewestPossible
    THEN /\ auth = ShownQuorumGen(W) \/ AnyPossible(auth, hA)
         /\ \A g2 \in (auth + 1)..LookTo(W) :
               ~AnyPossible(g2, Unread(g2, W)) \/ Rests(auth, hA, W)
    ELSE auth = ShownQuorumGen(W)

\* (ej) It then mounts the tree of gen tg, hT the slots of tg it cannot
\* read: auth itself when a content there could have been acknowledged,
\* else the newest gen below where one could have been, the gens between
\* read with none hidden but W's (0: none, a fresh pool). Never below
\* ContentAuthoritativeGen: a quorum holds a content there, so one could
\* have been for any hT.
TreeAt(auth, hA, tg, hT, W) ==
    IF ~StepDown \/ auth = 0 \/ AnyPossible(auth, hA)
    THEN tg = auth /\ hT = hA
    ELSE /\ tg < auth
         /\ IF tg = 0 THEN hT = {} ELSE AnyPossible(tg, hT)
         /\ \A g2 \in (tg + 1)..(auth - 1) : ~AnyPossible(g2, Unread(g2, W))

\* Whether the open may take a: vote 153 refuses while an unknown vote
\* could raise the gen; vote 166 refuses a device read more than one gen
\* past a (the code's handle bound).
MountMayTake(a, W) ==
    IF MountNewestPossible
    THEN \A d \in OnlineDevices : Shown(d, W) <= a + 1
    ELSE MountCountsUnknown => ShownQuorumGen(W) = ShownHigh(W)

\* Whether the open levels the content c of gen tg before it claims.
\* LevelAll FALSE: only when the slots read that hold it are short of a
\* quorum, so that one that did not read made it possible.
Levels(tg, hid, c) ==
    /\ LevelLeans /\ tg > 0
    /\ \/ LevelAll /\ Cardinality(Devices) > 1
       \/ Cardinality(HoldersOf(tg, hid, c)) < QuorumN

\* Vote 163 Q1 ((an)): an open whose content c at gen a, above the one a quorum
\* reaches, is possible only by an unknown vote leans on it and is read-only: it
\* writes no claim. One the slots hidden there make possible alone it writes
\* (LevelLeans puts it on a quorum, those slots among it).
LeansUnknown(a, hid, c, W) ==
    /\ a > ShownQuorumGen(W)
    /\ Cardinality(AlikeHolders(a, hid, c))
         + (IF RingCountsHidden THEN Cardinality(hid) ELSE 0) < QuorumN
\* The open before (ez), with LookToVotes: read-only wherever it takes a gen above
\* that one. The builds before the level had no other (LevelLeans FALSE): written
\* there and claimed at once, a claim stays on one device, above every gen a quorum
\* held, and a final acknowledged at its gen later is taken for the one it cut
\* (quorum_writes_nolevel_buggy.cfg).
LeansAbove(a, hid, c, W) == a > ShownQuorumGen(W)

Mount ==
    /\ ~mounted
    /\ coord_phase = "Idle"
    /\ Cardinality(OnlineDevices) >= QuorumN
    /\ \E W \in TopsHidden :
       \E auth \in ShownQuorumGen(W)..LookTo(W) : \E hA \in HidSets(auth, W) :
       /\ TakesGen(auth, hA, W)
       /\ ~Unsure(auth, hA)
       /\ MountMayTake(auth, W)
       /\ \E rest \in RestChoices(auth, hA, W) :
          \E tg \in 0..auth : \E hid \in HidSets(tg, W) :
              /\ auth + (IF rest /\ RestTwice THEN 2 ELSE 1) <= MaxGen
              /\ TreeAt(auth, hA, tg, hid, W)
              /\ ~Unsure(tg, hid)
              /\ \E c \in HeldAt(tg, {}) \cup {0} :
                 \E ro \in IF LeansUnknown(auth, hid, c, W) THEN {TRUE, ~DeadOpens}
                          ELSE {FALSE} :
                   /\ MountPick(tg, hid, c)
                   /\ mount_lost' =
                          (mount_lost \/
                           IF rest THEN \/ auth + 1 < pub_gen
                                        \/ auth <= pub_gen /\ TreeOf(c) # pub_content
                           ELSE \/ auth < pub_gen \/ tg < pub_gen
                                \/ (tg = pub_gen /\ TreeOf(c) # pub_content))
                   /\ coord_commit_content' =
                          IF ro THEN coord_commit_content
                          ELSE IF ~Levels(tg, hid, c) THEN MountTree(tg, c)
                          ELSE IF tg = auth THEN c ELSE LevTwin(TreeOf(c))
                   /\ coord_target_gen' = IF ro THEN coord_target_gen
                                          ELSE IF Levels(tg, hid, c) THEN auth
                                          ELSE auth + 1
                   /\ coord_phase' = IF ro THEN coord_phase
                                     ELSE IF rest /\ RestTwice THEN "Resting"
                                     ELSE IF Levels(tg, hid, c) THEN "Leveling"
                                     ELSE "Claiming"
                   /\ mount_damaged' = (mount_damaged \/ (tg > 0 /\ TreeOf(c) \in damaged))
              /\ mount_wrong' = (mount_wrong \/
                                 IF MountNewestPossible
                                 THEN auth + (IF rest THEN 1 ELSE 0) < ContentAuthoritativeGen
                                 ELSE auth # AuthoritativeGen)
    /\ UNCHANGED <<damaged, dev_ring, dev_state, commits_done, retry_count,
                    next_content, fault_count, mounted, pub_gen, pub_content>>

\* One write's confirmations: the devices whose slot of g holds c, each
\* flushed since (PowerLoss: nothing of it in a cache alone).
Synced(d) == PowerLoss => disk[d] = dev_ring[d]
Confirmed(g, c) ==
    Cardinality({ d \in Devices : dev_ring[d][g] = c /\ Synced(d) }) >= QuorumN

\* Whether an open's level or claim may end, a quorum holding it: at once. The code
\* ends neither before every device it reaches took the write (AllTook;
\* write_ub_to_all_devices, and one that fails it is OnlineDevices' no more). Only
\* what quorum_cut.tla says of a pair that fails for good needs that.
PhaseMayEnd == TRUE
AllTook == \A d \in OnlineDevices :
               dev_ring[d][coord_target_gen] = coord_commit_content

\* The content taken, at the gen taken, on one device the open reaches. (A
\* device that holds it already is written again in the code, copy by copy
\* after a flush and under two more: no change here but the flush, WriteBack.)
WriteLevel(d) ==
    /\ coord_phase \in {"Resting", "Leveling"}
    /\ dev_state[d] = "ONLINE"
    /\ dev_ring[d][coord_target_gen] # coord_commit_content
    /\ dev_ring' = [dev_ring EXCEPT ![d][coord_target_gen] = coord_commit_content]
    /\ UNCHANGED <<damaged, mount_damaged, dev_state, coord_phase, coord_target_gen,
                    coord_commit_content, commits_done, retry_count,
                    next_content, fault_count, mounted, mount_wrong,
                    pub_gen, pub_content, mount_lost>>

\* A quorum holds it: the claim, of its tree, one gen up; and where the pool rested,
\* the first of two, which the second takes for its level.
CheckLevelQuorum ==
    /\ coord_phase \in {"Resting", "Leveling"}
    /\ Confirmed(coord_target_gen, coord_commit_content) /\ PhaseMayEnd
    /\ coord_phase' = IF coord_phase = "Resting" THEN "Leveling" ELSE "Claiming"
    /\ coord_target_gen' = coord_target_gen + 1
    /\ coord_commit_content' = TreeOf(coord_commit_content)
    /\ UNCHANGED <<damaged, mount_damaged, dev_ring, dev_state, commits_done, retry_count,
                    next_content, fault_count, mounted, mount_wrong,
                    pub_gen, pub_content, mount_lost>>

\* write_ub_to_all_devices: the claim on one device the open reaches,
\* over whatever that device's slot of the claim gen held (an orphan final
\* of a commit that failed, a claim an earlier open left).
WriteClaim(d) ==
    /\ coord_phase = "Claiming"
    /\ dev_state[d] = "ONLINE"
    /\ dev_ring[d][coord_target_gen] # coord_commit_content
    /\ dev_ring' = [dev_ring EXCEPT ![d][coord_target_gen] = coord_commit_content]
    /\ UNCHANGED <<damaged, mount_damaged, dev_state, coord_phase, coord_target_gen,
                    coord_commit_content, commits_done, retry_count,
                    next_content, fault_count, mounted, mount_wrong,
                    pub_gen, pub_content, mount_lost>>

\* A quorum holds the claim: the open returns, the claim acknowledged.
CheckClaimQuorum ==
    /\ coord_phase = "Claiming"
    /\ Confirmed(coord_target_gen, coord_commit_content) /\ PhaseMayEnd
    /\ mounted' = TRUE
    /\ coord_phase' = "Idle"
    /\ coord_commit_content' = 0
    /\ pub_gen' = coord_target_gen
    /\ pub_content' = coord_commit_content
    /\ damaged' = damaged \cup ((1..next_content) \ {coord_commit_content})
    /\ UNCHANGED <<mount_damaged, dev_ring, dev_state, coord_target_gen, commits_done,
                    retry_count, next_content, fault_count, mount_wrong,
                    mount_lost>>

\* Too few devices online to take it: the open fails, nothing mounted.
AbortClaim ==
    /\ coord_phase \in {"Resting", "Leveling", "Claiming"}
    /\ Cardinality(OnlineDevices) < QuorumN
    /\ coord_phase' = "Idle"
    /\ coord_target_gen' = 0
    /\ coord_commit_content' = 0
    /\ UNCHANGED <<damaged, mount_damaged, dev_ring, dev_state, commits_done, retry_count,
                    next_content, fault_count, mounted, mount_wrong,
                    pub_gen, pub_content, mount_lost>>

(***************************************************************************)
(* BeginCommit — coordinator picks target = auth+2, fresh content.         *)
(***************************************************************************)

BeginCommit ==
    /\ mounted
    /\ coord_phase = "Idle"
    /\ commits_done < MaxCommits
    \* Require visible quorum: the impl's write_ub_to_all_devices needs
    \* quorum of ONLINE devices to confirm. A pool with fewer online
    \* devices cannot start a commit — caller would get STM_EQUORUM on
    \* Phase 1 immediately. Gating here matches impl liveness.
    /\ Cardinality(OnlineDevices) >= QuorumN
    /\ LET next_gen == AuthoritativeGen + 2
       IN  /\ next_gen <= MaxGen
           /\ coord_target_gen' = next_gen
           /\ coord_phase' = "Reserving"
           /\ next_content' = next_content + 1
           /\ coord_commit_content' = FinTwin(next_content + 1)
           /\ retry_count' = 0
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, commits_done, fault_count, mounted>>

(***************************************************************************)
(* WriteReservation -- names the tree of the last acknowledged final or   *)
(* claim (build_uberblock from the session's mirrors, gen bumped).        *)
(* write_ub_to_all_devices writes every device it reaches, whatever that  *)
(* device's slot held.                                                     *)
(***************************************************************************)

WriteReservation(d) ==
    /\ coord_phase = "Reserving"
    /\ dev_state[d] = "ONLINE"
    /\ dev_ring[d][coord_target_gen - 1] # ResTwin(pub_content)
    /\ dev_ring' = [dev_ring EXCEPT ![d][coord_target_gen - 1] = ResTwin(pub_content)]
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_state, coord_phase, coord_target_gen,
                    coord_commit_content, commits_done, retry_count,
                    next_content, fault_count, mounted>>

\* A reservation's confirmation: StrictReservation counts the devices holding
\* its bytes at its gen (the code counts one write's confirmations), else
\* every device that reached its gen.
ResConfirmed ==
    IF StrictReservation
    THEN Cardinality({ d \in Devices :
                         dev_ring[d][coord_target_gen - 1] = ResTwin(pub_content) })
             >= QuorumN
    ELSE Cardinality(DevicesAtLeastGen(coord_target_gen - 1)) >= QuorumN

CheckReservationQuorum ==
    /\ coord_phase = "Reserving"
    /\ ResConfirmed
    /\ coord_phase' = "Flushing"
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, coord_target_gen, coord_commit_content,
                    commits_done, retry_count, next_content, fault_count, mounted>>

AbortReservation ==
    /\ coord_phase = "Reserving"
    /\ Cardinality(OnlineDevices) < QuorumN
    /\ coord_phase' = "Idle"
    /\ coord_target_gen' = 0
    /\ coord_commit_content' = 0
    /\ retry_count' = 0
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, commits_done, next_content,
                    fault_count, mounted>>

\* The barrier: the reservation, written unflushed, on a quorum's media.
DoFlush ==
    /\ coord_phase = "Flushing"
    /\ PowerLoss => Confirmed(coord_target_gen - 1, ResTwin(pub_content))
    /\ coord_phase' = "Finalizing"
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, coord_target_gen, coord_commit_content,
                    commits_done, retry_count, next_content, fault_count, mounted>>

(***************************************************************************)
(* WriteFinal — stamps coord_commit_content. This is the content-diverg-  *)
(* ence surface: under buggy impl, retry bumps coord_commit_content so    *)
(* consecutive WriteFinal firings on the same target_gen can stamp        *)
(* different content bytes on different devices.                           *)
(*                                                                           *)
(* Unlike reservation/claim, final UB content is commit-specific (new     *)
(* paddrs, new merkle, new counters). Retries in the buggy impl generate *)
(* fresh content; retries in the fixed impl reuse the prior content.     *)
(***************************************************************************)

WriteFinal(d) ==
    /\ coord_phase = "Finalizing"
    /\ dev_state[d] = "ONLINE"
    /\ dev_ring[d][coord_target_gen] # coord_commit_content
    /\ dev_ring' = [dev_ring EXCEPT ![d][coord_target_gen] = coord_commit_content]
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_state, coord_phase, coord_target_gen,
                    coord_commit_content, commits_done, retry_count,
                    next_content, fault_count, mounted>>

\* A final's acknowledgement: StrictFinal counts the devices holding this
\* attempt's content at the target (the code counts one write's
\* confirmations), else every device that reached the target gen.
FinalAcked ==
    IF StrictFinal
    THEN Confirmed(coord_target_gen, coord_commit_content)
    ELSE Cardinality(DevicesAtLeastGen(coord_target_gen)) >= QuorumN

CheckFinalQuorum ==
    /\ coord_phase = "Finalizing"
    /\ FinalAcked
    \* The base's nodes this commit freed go back at the next commit.
    /\ damaged' = damaged \cup {pub_content}
    \* All quorum-member devices at target_gen must agree on content.
    \* The actual impl's cross-check at mount enforces this; failure to
    \* agree in TLA space manifests as the ContentAgreement invariant
    \* violation, which is what we want to catch under the buggy model.
    /\ coord_phase' = "Published"
    /\ commits_done' = commits_done + 1
    /\ pub_gen' = coord_target_gen
    /\ pub_content' = TreeOf(coord_commit_content)
    /\ UNCHANGED <<mount_damaged, mount_wrong, mount_lost, dev_ring, dev_state, coord_target_gen, coord_commit_content,
                    retry_count, next_content, fault_count, mounted>>

AbortFinal ==
    /\ coord_phase = "Finalizing"
    /\ Cardinality(OnlineDevices) < QuorumN
    /\ coord_phase' = "Idle"
    /\ coord_target_gen' = 0
    /\ coord_commit_content' = 0
    /\ retry_count' = 0
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, commits_done, next_content,
                    fault_count, mounted>>

(***************************************************************************)
(* RetryPhase3 — the P5-2 impl's caller-level retry after STM_EQUORUM.    *)
(* Transitions Finalizing → Reserving WITHOUT resetting target_gen. The   *)
(* IdempotentRetry constant controls whether content is preserved (fixed *)
(* impl) or bumped (buggy impl — keyschema_commit allocates fresh paddr). *)
(***************************************************************************)

RetryPhase3 ==
    /\ coord_phase = "Finalizing"
    /\ Cardinality(OnlineDevices) >= QuorumN   \* if below, AbortFinal takes over
    /\ ~FinalAcked
    /\ retry_count < MaxRetries
    /\ retry_count' = retry_count + 1
    /\ coord_phase' = "Reserving"
    /\ IF IdempotentRetry
       THEN /\ coord_commit_content' = coord_commit_content
            /\ next_content' = next_content
       ELSE /\ coord_commit_content' = FinTwin(next_content + 1)
            /\ next_content' = next_content + 1
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, coord_target_gen, commits_done,
                    fault_count, mounted>>

Publish ==
    /\ coord_phase = "Published"
    /\ coord_phase' = "Idle"
    /\ coord_target_gen' = 0
    /\ coord_commit_content' = 0
    /\ retry_count' = 0
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, commits_done, next_content,
                    fault_count, mounted>>

(***************************************************************************)
(* Device failure + rejoin + reconcile + crash.                             *)
(***************************************************************************)

DeviceFail(d) ==
    /\ dev_state[d] = "ONLINE"
    /\ fault_count < MaxFaults
    /\ dev_state' = [dev_state EXCEPT ![d] = "FAULTED"]
    /\ fault_count' = fault_count + 1
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, coord_phase, coord_target_gen, coord_commit_content,
                    commits_done, retry_count, next_content, mounted>>

DeviceRejoin(d) ==
    /\ dev_state[d] = "FAULTED"
    /\ dev_state' = [dev_state EXCEPT ![d] = "ONLINE"]
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, coord_phase, coord_target_gen, coord_commit_content,
                    commits_done, retry_count, next_content, fault_count, mounted>>

\* Reconcile a BEHIND ONLINE device: write the session's last acknowledged
\* uberblock into its slot (ARCH section 5.8's replay-missed-commits step).
\* The implementation has none yet (only write_ub_to_all_devices writes an
\* uberblock); the one it builds must copy that canonical uberblock, since
\* a device's uberblock at auth_gen may be an orphan's.
Reconcile(d) ==
    /\ mounted
    /\ dev_state[d] = "ONLINE"
    /\ coord_phase = "Idle"
    /\ pub_gen > 0
    /\ DevGen(d) < pub_gen
    /\ \E e \in Devices :
          /\ TreeOf(Slot(e, pub_gen)) = pub_content
          /\ dev_ring' = [dev_ring EXCEPT ![d][pub_gen] = Slot(e, pub_gen)]
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_state, coord_phase, coord_target_gen, coord_commit_content,
                    commits_done, retry_count, next_content, fault_count, mounted>>

\* A crash, of a mounted session or of an open mid-level or mid-claim.
Crash ==
    /\ mounted \/ coord_phase \in {"Resting", "Leveling", "Claiming"}
    /\ coord_phase'          = "Idle"
    /\ coord_target_gen'     = 0
    /\ coord_commit_content' = 0
    /\ retry_count'          = 0
    /\ mounted'              = FALSE
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, commits_done, next_content, fault_count>>

\* A slot reaches the medium: by a flush of its device, or before one, in
\* any order.
WriteBack(d, g) ==
    /\ PowerLoss
    /\ disk[d][g] # dev_ring[d][g]
    /\ disk' = [disk EXCEPT ![d][g] = dev_ring[d][g]]
    /\ UNCHANGED <<damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_ring, dev_state, coord_phase, coord_target_gen, coord_commit_content,
                    commits_done, retry_count, next_content, fault_count, mounted>>

\* The power fails under every device at once: what no flush reached is gone,
\* and the coordinator with it.
PowerCut ==
    /\ PowerLoss
    /\ disk # dev_ring
    /\ dev_ring'             = disk
    /\ coord_phase'          = "Idle"
    /\ coord_target_gen'     = 0
    /\ coord_commit_content' = 0
    /\ retry_count'          = 0
    /\ mounted'              = FALSE
    /\ UNCHANGED <<disk, damaged, mount_damaged, mount_wrong, pub_gen, pub_content, mount_lost, dev_state, commits_done, next_content, fault_count>>

(***************************************************************************)
(* Next-state.                                                              *)
(***************************************************************************)

\* An idle, unmounted pool: the one state TLC may stop in (the commit and
\* gen budgets run out there). Whether such a pool must mount is the
\* MountNotStuck invariants' question. In flight, Crash is always enabled.
Terminating == ~mounted /\ coord_phase = "Idle" /\ UNCHANGED vars

NextRing ==
    \/ Mount
    \/ \E d \in Devices : WriteLevel(d)
    \/ CheckLevelQuorum
    \/ \E d \in Devices : WriteClaim(d)
    \/ CheckClaimQuorum
    \/ AbortClaim
    \/ BeginCommit
    \/ \E d \in Devices : WriteReservation(d)
    \/ CheckReservationQuorum
    \/ AbortReservation
    \/ DoFlush
    \/ \E d \in Devices : WriteFinal(d)
    \/ CheckFinalQuorum
    \/ AbortFinal
    \/ RetryPhase3
    \/ Publish
    \/ \E d \in Devices : DeviceFail(d)
    \/ \E d \in Devices : DeviceRejoin(d)
    \/ \E d \in Devices : Reconcile(d)
    \/ Crash
    \/ Terminating

Next ==
    \/ NextRing /\ UNCHANGED disk
    \/ \E d \in Devices, g \in 1..MaxGen : WriteBack(d, g)
    \/ PowerCut

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* The state space without what no step can read (cfg VIEW View). A ring  *)
(* slot below ContentAuthoritativeGen (CAG) is read by nothing but DevGen, *)
(* and only as the device's newest, unless it is pub_gen's. Every open    *)
(* takes a gen >= CAG and mounts the tree of one >= CAG: CAG's content is *)
(* possible there with nothing hidden (QuorumN devices hold it and an     *)
(* online one does, QuorumN being online of at most 2 * QuorumN - 1), so  *)
(* TopGen, TakesGen and the gens TreeAt passes stop there at the lowest;  *)
(* at CAG itself, with any hidden set, it is still possible, or the hidden *)
(* slots and the unknown votes make a quorum (UnseenCompetes; without it,  *)
(* quorum_unseen_buggy may step below CAG, a mutant seen to fail). What    *)
(* the open takes depends only on slots at and above                       *)
(* its tree's gen: TopGen reads AnyPossible above its answer and at it,   *)
(* TreeGen from its answer down to its own, the pick the slots of the     *)
(* tree's gen, and the vote-153 open takes VisibleQuorumGen =             *)
(* MountHigh >= CAG. Every write and its guard is at the gen the open     *)
(* takes (its level: CAG's own content when that gen is CAG, the one      *)
(* possible there), at the claim gen (above it), the reservation's or the *)
(* final's (above AuthoritativeGen >= CAG), or at pub_gen (Reconcile).    *)
(* Neither CAG nor a newest falls,                                         *)
(* and pub_gen moves only to a gen being written, so a slot read by       *)
(* nothing stays so. Two states that differ only there have the same      *)
(* futures and the same invariants. Keyed on AuthoritativeGen, as before   *)
(* (ed), the view zeroed slots a newest-possible open reads (its answer   *)
(* may lie below AuthoritativeGen). A cfg with MountCountsUnknown = FALSE  *)
(* and MountNewestPossible = FALSE mounts below CAG and must not use the  *)
(* view. A mutant whose open can may miss its case under the view, so    *)
(* each mutant must be seen to fail. Nor may a PowerLoss cfg use it: a    *)
(* power loss takes a content a quorum held in caches, and CAG falls.     *)
(***************************************************************************)

LiveSlot(d, g) == g >= ContentAuthoritativeGen \/ g = pub_gen \/ g = DevGen(d)

\* Nothing in the spec tells one device from another but its state (cfg
\* SYMMETRY Symmetry, Devices a set of model values).
Symmetry == Permutations(Devices)

View == <<[d \in Devices |-> [g \in 1..MaxGen |->
                                IF LiveSlot(d, g) THEN dev_ring[d][g] ELSE 0]],
          dev_state, coord_phase, coord_target_gen, coord_commit_content,
          commits_done, retry_count, next_content, fault_count, mounted,
          mount_wrong, pub_gen, pub_content, mount_lost, damaged, mount_damaged,
          disk>>

(***************************************************************************)
(* Invariants.                                                              *)
(***************************************************************************)

TypeOK ==
    /\ dev_ring \in [Devices -> [1..MaxGen -> 0..(4 * MaxContent)]]
    /\ disk \in [Devices -> [1..MaxGen -> 0..(4 * MaxContent)]]
    /\ dev_state \in [Devices -> DevState]
    /\ coord_phase \in Phase
    /\ coord_target_gen \in 0..MaxGen
    /\ coord_commit_content \in 0..(4 * MaxContent)
    /\ commits_done \in 0..MaxCommits
    /\ retry_count \in 0..MaxRetries
    /\ next_content \in 0..MaxContent
    /\ fault_count \in 0..MaxFaults
    /\ mounted \in BOOLEAN
    /\ mount_wrong \in BOOLEAN
    /\ pub_gen \in 0..MaxGen
    /\ pub_content \in 0..MaxContent
    /\ mount_lost \in BOOLEAN
    /\ mount_damaged \in BOOLEAN
    /\ damaged \subseteq 1..MaxContent

QuorumSafety ==
    (coord_phase = "Published") =>
        Cardinality(DevicesAtLeastGen(coord_target_gen)) >= QuorumN

AuthoritativeMono ==
    /\ commits_done = 0 \/ AuthoritativeGen >= 2
    /\ \A d \in Devices :
          DevGen(d) > 0 =>
             AuthoritativeGen >= 2 \/ commits_done = 0
                              \/ DevGen(d) < 2

CommitAtomic ==
    AuthoritativeGen >= 2 * commits_done

OrphansNotAuthoritative ==
    \A d \in Devices :
        DevGen(d) > AuthoritativeGen =>
            Cardinality(DevicesAtLeastGen(DevGen(d))) < QuorumN

LiveCoordTargetValid ==
    (mounted /\ coord_phase # "Idle") =>
        coord_target_gen >= AuthoritativeGen

QuorumDurability == AuthoritativeGen >= 2 * commits_done

MountGenBumpMulti ==
    mounted => \A d \in Devices :
                   DevGen(d) <= coord_target_gen \/ coord_phase = "Idle"

(***************************************************************************)
(* R14 P1: ContentQuorumAtGen.                                             *)
(*                                                                         *)
(* An acknowledged final or claim is held at its gen by a quorum sharing  *)
(* its content: what a retry that writes the same bytes keeps (the buggy  *)
(* retry acknowledges a quorum at the gen holding divergent contents).    *)
(* Until OPEN-BUGS (ah) it read: where a quorum of devices sit at exactly *)
(* a gen, a quorum of them agree on content (NewestContentQuorum below),  *)
(* what the open's newest-only check needed. That does not hold: a claim  *)
(* the next reservation moved past, or a claim left on fewer than a       *)
(* quorum beside an orphan final, leaves a quorum at the gen with no      *)
(* content quorum among them. What the open needs is the ring read        *)
(* (Mount, MountKeepsPublished, MountNotStuck).                            *)
(***************************************************************************)

\* Set of distinct contents observed on devices at exactly gen g.
ContentsAtGen(g) == { DevContent(d) : d \in DevicesAtGen(g) }

\* Does gen g have content-quorum — some content c held by >= quorum
\* of the devices at exactly g?
ContentQuorumAt(g) ==
    \E c \in ContentsAtGen(g) :
        Cardinality({ d \in DevicesAtGen(g) : DevContent(d) = c }) >= QuorumN

NewestContentQuorum ==
    \A g \in 1..MaxGen :
        Cardinality(DevicesAtGen(g)) >= QuorumN => ContentQuorumAt(g)

\* Aspirational (not enforced): stricter agreement. All devices at the
\* same gen have the same content. Held under idempotent retry WITHOUT
\* device-fault scenarios; violated under legitimate fault-orphan cases
\* where a FAULTED device keeps an older UB while online devices accept
\* a new claim at the same gen.
ContentAgreementAtGen ==
    \A d, e \in Devices :
        /\ DevGen(d) > 0
        /\ DevGen(d) = DevGen(e)
        => DevContent(d) = DevContent(e)

\* Vote 153: what a mount takes is what a quorum holds -- never an older
\* gen read past an unreadable device that may hold a newer commit. A
\* check of the model's own open, which cannot fail it: MountHigh >= CAG
\* (a quorum holds CAG's content, and the online holders and the unknown
\* votes reach it), CAG's content is possible there with nothing hidden
\* (an online device holds it: QuorumN online of at most 2 * QuorumN - 1),
\* so TakesGen stops at CAG or above; and vote 153's open takes
\* VisibleQuorumGen = MountHigh, between which AuthoritativeGen lies. It
\* fails without vote 153's refusal (quorum_mount_auth_buggy.cfg, review
\* (dt) P3-1).
MountAtAuthoritative == ~mount_wrong

\* Round 1 F2/F5: what a mount loses. MountAtAuthoritative forbids every
\* mount below the gen a quorum holds, a rollback past a reservation (which
\* loses nothing) included; this names the loss itself: an acknowledged
\* final or claim mounted past, or at its gen another content picked.
MountKeepsPublished == ~mount_lost

\* Review round 1 F4 (OPEN-BUGS (ah)): the fallback mounts a content
\* nothing acknowledged; its tree must still be whole.
MountIntact == ~mount_damaged

ContentQuorumAtGen ==
    pub_gen > 0 =>
        Cardinality({ d \in Devices : TreeOf(Slot(d, pub_gen)) = pub_content })
            >= QuorumN

\* A final is written over a reservation a quorum holds: what a later open
\* that hides the final's devices at the reservation's gen can count on.
ReservationHeld ==
    coord_phase \in {"Flushing", "Finalizing"} =>
        Cardinality({ d \in Devices :
                        Slot(d, coord_target_gen - 1) = ResTwin(pub_content) })
            >= QuorumN

\* OPEN-BUGS (ah): every device online, every slot readable, no
\* coordinator in flight -- the open mounts: no device further past the gen
\* it takes than the bound allows, and a content there to pick.
MountNotStuck ==
    (/\ ~mounted
     /\ coord_phase = "Idle"
     /\ OnlineDevices = Devices
     /\ VisibleQuorumGen + 1 <= MaxGen)
    => /\ MountMayTake(VisibleQuorumGen, {})
       /\ \E c \in HeldAt(TreeGen(VisibleQuorumGen), {}) \cup {0} :
              MountPick(TreeGen(VisibleQuorumGen), {}, c)

\* Vote 166: one device unknown, the others online, no coordinator in
\* flight, and one content at the newest gen that could have been
\* acknowledged -- the open mounts (vote 153 refused whenever the unknown
\* vote could raise the gen). Only a tie there may refuse. That gen is the
\* tree's: below the gen taken when nothing there could have been (the
\* step-down; review (ej) F5).
MountNotStuckUnknown ==
    (/\ ~mounted
     /\ coord_phase = "Idle"
     /\ Cardinality(Devices \ OnlineDevices) = 1
     /\ Cardinality(OnlineDevices) >= QuorumN
     /\ MountHigh + 1 <= MaxGen
     /\ Cardinality(PossibleAt(TreeGen(MountGen), {})) = 1
     /\ \A d \in OnlineDevices : DevGen(d) <= TopGen + 1)
    => /\ MountMayTake(MountGen, {})
       /\ \E c \in HeldAt(TreeGen(MountGen), {}) :
              MountPick(TreeGen(MountGen), {}, c)

\* (ex) As many devices gone as leave a quorum, every other slot readable: the
\* open mounts, whatever crashes left.
MountNotStuckGone ==
    (/\ ~mounted
     /\ coord_phase = "Idle"
     /\ Cardinality(OnlineDevices) >= QuorumN
     /\ MountHigh + 1 <= MaxGen)
    => /\ MountMayTake(MountGen, {})
       /\ \E c \in HeldAt(TreeGen(MountGen), {}) \cup {0} :
              MountPick(TreeGen(MountGen), {}, c)

\* The same with slots of the tree's gen unread too, gone and unread together
\* within the tolerance.
MountNotStuckWithin ==
    (/\ ~mounted
     /\ coord_phase = "Idle"
     /\ Cardinality(OnlineDevices) >= QuorumN
     /\ MountHigh + 1 <= MaxGen)
    => LET tg == TreeGen(MountGen)
       IN  \A hid \in SUBSET Hideable(tg, {}) :
              (tg > 0 /\ Cardinality(hid) + Cardinality(Devices \ OnlineDevices)
                            <= Cardinality(Devices) - QuorumN)
              => /\ ~Unsure(tg, hid)
                 /\ \E c \in HeldAt(tg, hid) : MountPick(tg, hid, c)

\* Slots damaged, the newest of a device among them (W), at every gen the mount can
\* come to: it picks a content wherever one could have been acknowledged, and no
\* device stands past the handle bound. Asked where the devices that fail, ever,
\* are one set the pool tolerates (quorum_cut.tla DamagedFailing): three that take
\* turns, one at a time, can leave a pool of three that refuses.
MountPicks(W) ==
    LET top  == LookTo(W)
        Comes(g) == \A g2 \in (g + 1)..top : ~AnyPossible(g2, Unread(g2, W))
    IN  /\ \A g \in 1..top : Comes(g) =>
              \A hid \in HidSets(g, W) : AnyPossible(g, hid) =>
                 /\ ~Unsure(g, hid)
                 /\ \E c \in HeldAt(g, hid) : MountPick(g, hid, c)
                 /\ g > ShownQuorumGen(W) => MountMayTake(g, W)
        /\ Comes(ShownQuorumGen(W)) => MountMayTake(ShownQuorumGen(W), W)
MountNotStuckDamaged ==
    (/\ ~mounted
     /\ coord_phase = "Idle"
     /\ Cardinality(OnlineDevices) >= QuorumN)
    => \A W \in TopsHidden : MountPicks(W)

\* One slot damaged, every device online, no coordinator in flight: the open
\* mounts where one content could have been acknowledged and no unseen one.
\* One slot is within the tolerance of three devices or more; on two it was
\* past it, and the open refused for good.
MountNotStuckHidden ==
    (/\ ~mounted
     /\ coord_phase = "Idle"
     /\ OnlineDevices = Devices
     /\ VisibleQuorumGen + 1 <= MaxGen)
    => LET tg == TreeGen(VisibleQuorumGen)
       IN  \A d \in Hideable(tg, {}) :
              (/\ tg > 0
               /\ Cardinality(PossibleAt(tg, {d})) = 1
               /\ ~UnseenPossible(tg, {d}))
              => /\ ~Unsure(tg, {d})
                 /\ \E c \in HeldAt(tg, {d}) : MountPick(tg, {d}, c)

\* Every write of a gen comes from a session whose open took the gen below
\* it or more, and every open that writes takes VisibleQuorumGen, which is
\* AuthoritativeGen or below: vote 153's took it only when the unknown votes
\* could not raise it; vote 166's writes only when it takes it, and then no
\* gen above it could have been acknowledged, so none was (devices there
\* may still hold contents none of which was, enough of them to raise
\* AuthoritativeGen: OPEN-BUGS (ed)). No device is more than one gen past
\* AuthoritativeGen. (Vote 166's open writing at a gen above
\* VisibleQuorumGen climbed one device's ring with claims while the unknown
\* vote stayed away; once it was read again, every open refused by the
\* handle bound: quorum_faults, 2026-12-01.)
NewestNearAuth == \A d \in Devices : DevGen(d) <= AuthoritativeGen + 1

Invariants ==
    /\ TypeOK
    /\ QuorumSafety
    /\ AuthoritativeMono
    /\ CommitAtomic
    /\ OrphansNotAuthoritative
    /\ LiveCoordTargetValid
    /\ QuorumDurability
    /\ MountGenBumpMulti
    /\ ContentQuorumAtGen
    /\ ReservationHeld
    /\ MountAtAuthoritative
    /\ MountKeepsPublished
    /\ MountNotStuck
    /\ MountNotStuckUnknown
    /\ MountIntact
    /\ NewestNearAuth

(***************************************************************************)
(* Vote 209: five devices tolerate two faults, and a search from an empty  *)
(* pool stops short of two commits beside two devices that saw neither.   *)
(* FaultsFirst (a cfg CONSTRAINT) makes the faults the first steps.        *)
(***************************************************************************)

FaultsFirst ==
    \/ fault_count = MaxFaults
    \/ /\ ~mounted /\ coord_phase = "Idle"
       /\ \A d \in Devices : DevGen(d) = 0

\* Reachability witness, expected VIOLATED (quorum_five_reach.cfg): the
\* devices that failed first saw none of two acknowledged commits, and an
\* open takes a gen above the one a quorum of the others reaches.
FiveUnreached ==
    ~(/\ ~mounted /\ coord_phase = "Idle" /\ commits_done >= 2
      /\ Cardinality(Devices \ OnlineDevices) = 2
      /\ \A d \in Devices \ OnlineDevices : DevGen(d) < pub_gen
      /\ MountGen > VisibleQuorumGen)

=============================================================================
