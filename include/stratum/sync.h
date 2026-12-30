/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Commit protocol — single-device (sync.tla) + multi-device quorum
 * (quorum.tla).
 *
 *   see specs/sync.tla         -- single-device four-phase spec.
 *   see specs/quorum.tla       -- multi-device quorum spec (P5-0).
 *   see ARCHITECTURE §3.7, §5.6   — commit + uberblock ring.
 *   see ARCHITECTURE §7.4         — nonce uniqueness + MountGenBump.
 *
 * `stm_sync` owns the uberblock ring across a pool's devices and
 * orchestrates the commit protocol. It sits above `stm_alloc`
 * (allocator state + data-area tree persistence) and below future
 * per-FS machinery.
 *
 * Commit protocol (P5-2 multi-device, two-phase):
 *
 *   Reservation — write UB at gen=auth+1 to every pool device,
 *                  fsync each, wait for quorum (⌊N/2⌋+1) of
 *                  confirmations. Reservation UB content = copy of
 *                  the previous authoritative UB with ub_gen bumped
 *                  (pre-flush roots; rollback target if Phase 3
 *                  fails). If quorum is not reached, commit aborts;
 *                  no flush occurs.
 *   Flush        — persist dirty data + new tree nodes. Driven by
 *                  stm_keyschema_commit + stm_alloc_flush (each at
 *                  gen=target_gen=auth+2). Per-block writes do not
 *                  require quorum — their durability is anchored by
 *                  the final UB referencing them.
 *   Final        — write UB at gen=target to every pool device,
 *                  fsync each, wait for quorum. Final UB content =
 *                  post-flush roots + post-flush Merkle root. This
 *                  is the commit point.
 *   Publish      — in-RAM auth_gen := target. current_gen := auth+2.
 *
 *   Each commit therefore advances the authoritative gen by 2.
 *   Mount-claim advances it by 1.
 *
 *   The first commit on a fresh pool (auth==0) is 1-phase: only the
 *   final UB is written at gen=1. There's no "pre-flush" state to
 *   preserve. Subsequent commits are full 2-phase.
 *
 * Mount logic (P5-2): for each pool device, scan every label × 63
 * commit-ring slot; collect valid uberblocks. The authoritative gen
 * is the highest gen G with |{device : ub_device.gen >= G}| >=
 * ⌊N/2⌋+1. If no quorum exists, mount fails. Otherwise the mount
 * writes a claim UB at auth+1 on every online device and requires
 * quorum. This protects nonce uniqueness across crash recovery (R9
 * P0-1) and the MountGenBumpMulti invariant in quorum.tla.
 *
 * Ring rotation (per device, deterministic):
 *   label = gen % STM_LABELS_PER_DEVICE
 *   slot  = gen % STM_UB_SLOTS_PER_LABEL
 */
#ifndef STRATUM_V2_SYNC_H
#define STRATUM_V2_SYNC_H

#include <stratum/types.h>
#include <stratum/pool.h>      /* stm_pool_device — used in replace_device_online */
#include <stratum/extent.h>    /* stm_extent_record: the promote gate */
#include <stratum/snapshot.h>  /* stm_snapshot_entry: what may go live */
#include <stratum/tree_image.h>    /* stm_tree_image_size: the stores */

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;         typedef struct stm_bdev  stm_bdev;
struct stm_alloc;        typedef struct stm_alloc stm_alloc;
struct stm_hybrid_keys;  typedef struct stm_hybrid_keys stm_hybrid_keys;
struct stm_janus_client;

/* ========================================================================= */
/* Redundancy profile (P5-3a).                                                */
/* ========================================================================= */

/*
 * Pool-wide redundancy profile (ARCH §4.5). Declared at pool format,
 * persisted in every uberblock's ub_redundancy_kind + ub_redundancy_params,
 * and consumed by the allocator + write path.
 *
 * P5-3a: plumbing only — the profile is carried through sync and stamped
 * into every UB. Actual use (mirror reservation + fan-out) lands in P5-3c.
 *
 * Param encoding, per kind:
 *   STM_RED_NONE:   all 15 params bytes zero.
 *   STM_RED_MIRROR: params[0] = n (replica count, 1..64).
 *                   params[1..15] zero.
 *   STM_RED_RS / STM_RED_LRC: reserved (refused with STM_ENOTSUPPORTED
 *                              at create; mount decodes but treats as
 *                              forward-incompatible).
 *
 * Validation (sync_create + sync_open):
 *   - kind in {NONE, MIRROR}; RS / LRC → STM_ENOTSUPPORTED.
 *   - if MIRROR: n in [1 .. stm_pool_device_count(pool)]. n=1 is allowed
 *     (degenerate "mirror of one" — equivalent to NONE but intentional,
 *     useful for testing the mirror write path on single-device pools).
 *   - tail params bytes must be zero (rejects encoding drift + tamper).
 */
typedef struct {
    uint8_t kind;              /* stm_redundancy_kind */
    uint8_t mirror_n;          /* valid when kind == STM_RED_MIRROR */
} stm_redundancy_profile;

/* ========================================================================= */
/* Opaque handle + info.                                                      */
/* ========================================================================= */

typedef struct stm_sync stm_sync;

typedef struct {
    /* Authoritative gen — the gen of the most recent committed final
     * UB with quorum. Includes mount-claim UBs (which advance auth
     * by 1 without flushing data, or by 2: stm_sync_open_ex, a pool at
     * rest). 0 on a fresh handle before the
     * first commit. */
    uint64_t auth_gen;

    /* Next commit's final gen:
     *   - fresh (auth=0):  1 (first commit is 1-phase at gen=1).
     *   - otherwise:       auth + 2 (2-phase; reservation at auth+1,
     *                                final at auth+2).
     * Kept as `current_gen` for API continuity; reflects "gen the
     * NEXT commit will end up at" (matches pre-P5-2 semantic). */
    uint64_t current_gen;

    /* Highest gen with quorum on-disk at the last open/mount. */
    uint64_t mount_max_durable_gen;

    /* Most-recent final UB's ring slot. The same slot in every label of
     * every pool device (rotation is gen-indexed, each label holds a
     * copy, and per-device rings are synchronized at every commit). */
    uint32_t live_slot_idx;

    /* Allocator-tree root paddr recorded in the last committed uberblock.
     * 0 if no commits yet. */
    uint64_t alloc_root_paddr;

    /* The handle refuses writes (STM_EROFS): of the devices its open's
     * claim was written to (FAULTED and REMOVED slots are not), every one
     * that did not take it answered read-only (whether or not it was
     * opened so), at least one did, and fewer than quorum took it. */
    bool read_only;
} stm_sync_info;

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

/*
 * Create a fresh pool's sync state. Borrows `a` and `p` (not owned);
 * `a` must already be open via stm_alloc_create. Writes NO initial
 * uberblock — callers should call stm_sync_commit to land the first
 * durable checkpoint. Writes every live device's identity record
 * (stm_sb_join_device: its labels cleared, so a create over a used
 * device leaves none of its uberblocks), after every check that writes
 * nothing; a create that fails after a join leaves devices holding an
 * identity and no uberblock, which no open takes for a pool.
 *
 * `p` (P5-1): supplies pool identity (pool_uuid, per-device uuid,
 * role, class, state, size) and the block devices written during
 * commit. The uberblock's ub_pool_uuid / ub_device_uuid / roster /
 * class / role fields are populated from `p`. `p` must have at least
 * one device; P5-1 writes to device 0 (degenerate N=1). Multi-device
 * quorum commit lands in P5-2.
 *
 * `wk` (P4-4a): the hybrid wrap key-pair. `wk->pk` is used at
 * format time to PQ-hybrid-wrap the pool's dataset key. `wk->sk`
 * must also be populated so the handle can operate without needing
 * a separate unwrap call (a fresh pool uses the dataset key
 * immediately for metadata encryption).
 *
 * `profile` (P5-3a): pool-wide redundancy profile. NULL == treat as
 * {kind = STM_RED_NONE}. Validated per `stm_redundancy_profile`
 * contract above; invalid inputs return STM_EINVAL /
 * STM_ENOTSUPPORTED before any on-disk state is created.
 *
 * `cipher`: what all of the pool's metadata and data are sealed with, for good
 * (ub_cipher). STM_AEAD_INVALID leaves the choice to this machine
 * (stm_aead_autodetect).
 *
 * Before writing anything, a slot not REMOVED refuses the create when its
 * device cannot be joined: STM_ENODEV when it is gone (a FAULTED slot
 * with no bdev), STM_EIO when FAULTED, STM_EROFS when read-only. A join
 * that fails returns its status (stm_sb_join_device).
 */
STM_MUST_USE
stm_status stm_sync_create(stm_pool *p, stm_alloc *a,
                            const stm_hybrid_keys *wk,
                            const stm_redundancy_profile *profile,
                            stm_aead_mode cipher,
                            stm_sync **out_sync);

/* TLY-A1: set the pool's 16-byte binding anchor. Must be called
 * AFTER stm_sync_create + BEFORE stm_sync_commit so the value lands
 * in the first uberblock. Caller passes 16 bytes (typically CSPRNG-
 * generated; all-zero is legal and means "unbound" — back-compat
 * with pre-Thylacine pools). Post-commit, the field is write-once;
 * subsequent calls on the same handle replace the in-RAM cache but
 * the on-disk value persists from the first commit forward. NULL
 * `s` or `serial` is a no-op. */
void stm_sync_set_pool_serial(stm_sync *s, const uint8_t serial[16]);

/* Accessor: copies the 16-byte pool_serial last written to / read from
 * the uberblock into `out`. NULL fs/out is a no-op. Surfaces the
 * binding anchor for /ctl/ admin views per TLY-A1. */
void stm_sync_pool_serial(const stm_sync *s, uint8_t out[16]);

/*
 * Mount-time open. Flushes each device opened writable and drops what the
 * system caches of it (stm_bdev_settle: one flush, a second where that fails),
 * so that what it reads, and writes over for it, is what a power loss would
 * leave (so no other session may be writing through one of them). Then scans all
 * labels x commit ring slots and picks the authoritative uberblock (vote 166;
 * quorum.tla Mount, roster.tla Pick):
 *   - the gen: of the devices read, a quorum reaches VQG (the quorum-th
 *     highest of their newest gens); a device whose scan refused, or a
 *     live slot with no device placed, is an unknown vote, as high as any
 *     (a device of a multi-device pool can miss writes). The open takes
 *     the newest gen above VQG at which a content held could have been
 *     acknowledged -- by a quorum of the roster that content carries,
 *     counting its holders there and, as high as any, that roster's slots
 *     this open cannot read (roster.tla OwnRoster) -- and VQG when none
 *     could. Only a device's newest gen and the one below it can be taken
 *     above VQG (a device more than one gen past the gen taken refuses,
 *     below). Fewer devices read than a quorum: STM_EQUORUM, but none
 *     read holding an uberblock: STM_EIO when the unknown votes outnumber
 *     the blank disks, STM_ENOENT otherwise;
 *   - the content: the one held at that gen that could have been
 *     acknowledged, counted as above (its holders: each device whose
 *     newest is that gen, and each other whose ring slot of it decodes as
 *     it; a device whose slot of it stm_sb_gen_read cannot tell, STM_EIO,
 *     counts as high as any). With none (at VQG only), the tree of the
 *     newest gen below where one could have been, no lower than every ring
 *     still holds (vote 207, quorum.tla TreeGen). Refuses STM_EIO, writing
 *     nothing, when two could have been; when the slots of that gen it
 *     cannot read are a quorum by themselves, so an acknowledged content
 *     may be one it does not see (vote 208); or when they are more than the
 *     roster tolerates and whether a content could have been turns on them
 *     (vote 213; not on a roster that tolerates none). Refuses
 *     STM_EBADVERSION when a slot it reads holds a newer build's uberblock;
 *   - refuses STM_EIO, writing nothing, when a device's newest is more
 *     than one gen past the gen it takes: no write puts a device there
 *     past a quorum of the roster it was written under (quorum.tla
 *     NewestNearAuth), so the roster handed in is not the one the newest
 *     commit was made under (or a fault), and mounting would roll that
 *     commit back;
 *   - places each device by its identity record (stm_sb_join_device,
 *     vote 165): a device whose identity names the pool and its slot
 *     votes with its uberblocks, or as a member that missed every commit
 *     (gen 0) when it holds none; one without a readable identity is
 *     missing (an unknown vote) whatever uberblocks it holds, since only
 *     a device that kept its identity kept its history
 *     (specs/roster.tla, PlaceByUb refuted); refuses STM_ECORRUPT when a
 *     device's identity, or a placed device's uberblocks, name another
 *     pool or device (the handle is not the device the roster names
 *     there), and STM_EBADVERSION at a newer build's identity record;
 *   - refuses STM_EROFS, writing nothing, when a slot not REMOVED is
 *     missing (no device: a FAULTED one, which stm_pool_open admits; or
 *     one its identity does not place: a blank disk put in the slot), or
 *     the gen taken is above VQG (it leans on an unknown vote), and a
 *     device there was opened writable: such a pool opens read-only only
 *     (vote 163 Q1, OPEN-BUGS (an)). Above VQG a writable open's claims
 *     could climb one device's ring past every gen a quorum held while the
 *     vote stayed away, and once it read again every open would refuse
 *     (quorum.tla NewestNearAuth); stm_sync_open_dead is the way back to
 *     a writable pool;
 *   - on a pool of more than one live device, first writes the content at
 *     the gen taken to every device not REMOVED or FAULTED, and requires a
 *     quorum of them written and flushed (quorum.tla LevelLeans, PowerLoss):
 *     what it read may have been made possible by a slot that did not read,
 *     or be in caches alone. No quorum takes it: as for the claim, below. It
 *     goes, and then the claim, first to the devices whose slot of the gen
 *     holds another content, next to those that may hide a vote, then to the
 *     rest, two copies and a flush at a time (ubcopies.tla OpenOrder), and to
 *     none that takes writes once those left cannot make a quorum;
 *   - passes over the gen above a final a quorum holds where slots or votes that do not
 *     read could hide a content there (a pool at rest: it could only be of that final's
 *     trees), and, writing, claims two gens then, the second once a quorum has the
 *     first (quorum.tla Rests, OPEN-BUGS (fa));
 *   - writes a claim at authoritative_gen + 1 to every device not REMOVED
 *     or FAULTED, per the MountGenBump invariant (sync.tla). With quorum,
 *     auth_gen becomes the claim's gen and current_gen the claim's + 2.
 *     When fewer than quorum took it, no device failed other than
 *     read-only and one answered read-only, the pool opens read-only with
 *     auth_gen unchanged (every mutating call then answers STM_EROFS).
 *     Otherwise the open fails STM_EQUORUM, or, when no device confirmed
 *     it and none answered read-only, the error a device returned.
 *   - if the uberblock carries a valid `ub_alloc_root`, calls
 *     stm_alloc_load(a, root) to rehydrate the tree.
 *
 * `a` must be opened via stm_alloc_open_blank (the allocator handle
 * starts with an empty tree; this function loads it from the
 * uberblock's ub_alloc_root).
 *
 * Returns STM_ENOENT when no valid uberblock exists on the device
 * (operator needs stm_sync_create, not _open). Returns STM_ECORRUPT
 * if the selected uberblock's ub_alloc_root has a nonzero paddr but
 * the wrong kind (tampering indicator). Returns STM_ERANGE if the
 * durable gen is UINT64_MAX or UINT64_MAX-1 (cannot MountGenBump).
 *
 * On ANY failure, `*a` may hold the tree this open read (a load that fails
 * changes nothing, one that did not is not taken back); callers should
 * discard the handle via stm_alloc_close and not reuse it.
 */
/*
 * TLY-A3-keyslot: optional corvus key-agent config for the mount-time
 * unwrap of keyschema slots tagged STM_KS_WRAPPER_CORVUS. Passed to
 * stm_sync_open alongside `wk` / `janus`. NULL → no corvus configured:
 * a CURRENT corvus-wrapped slot then aborts the mount (fail-fast,
 * key_schema.tla::MountResolvesKeyBeforeData); RETIRED/PRUNING corvus
 * slots soft-skip exactly like an unwrap failure.
 *
 * corvus is NOT mutually exclusive with `wk` / `janus`: a pool's
 * metadata key (0,0) and any legacy/passphrase/janus dataset slots
 * resolve via the local path, while per-dataset CORVUS slots resolve
 * over corvus — the wrapper_identity tag routes each slot. The token
 * is borrowed: caller keeps it valid (and SHOULD keep it mlock'd) for
 * the duration of the stm_sync_open call; it is not referenced after.
 */
typedef struct {
    /* AF_UNIX path of the corvus socket. REQUIRED: a NULL or empty
     * path is refused with STM_EINVAL by the corvus transport — there
     * is no default-path substitution (only the timeouts below carry
     * a 0 → default rule). The v1.0 corvus convention is
     * "/srv/corvus/ops/unwrap"; the operator passes it explicitly. */
    const char    *socket_path;
    /* Session token — exactly STM_CORVUS_TOKEN_LEN (33) bytes.
     * Borrowed; sensitive. NULL → corvus is treated as not
     * configured. */
    const uint8_t *session_token;
    /* Transport timeouts / retry budget. 0 timeouts → the corvus
     * client substitutes a production-safe default (R144 P2-1). */
    uint32_t       connect_timeout_ms;
    uint32_t       io_timeout_ms;
    uint32_t       n_retries;
} stm_corvus_mount_cfg;

/*
 * P4-4b: `wk` and `janus` are mutually exclusive — exactly one must
 * be non-NULL. `wk` uses the in-process unwrap path (keyfile / legacy);
 * `janus` routes the unwrap over the 9P socket to a remote daemon.
 *
 * TLY-A3-keyslot: `corvus` is optional (NULL = none) and additive —
 * see stm_corvus_mount_cfg above.
 */
STM_MUST_USE
stm_status stm_sync_open(stm_pool *p, stm_alloc *a,
                          const stm_hybrid_keys *wk,
                          struct stm_janus_client *janus,
                          const stm_corvus_mount_cfg *corvus,
                          stm_sync **out_sync);

/*
 * stm_sync_open, and `why`, if not NULL, says which uberblock slot a scan
 * refused on (see stm_sb_mount_scan_ex): on a pool with one live device
 * an unreadable one (STM_EIO, why->gen), on any pool one holding a newer
 * build's uberblock (STM_EBADVERSION, why->version). Zeroed at entry; gen
 * and version stay 0 otherwise. A multi-device pool's STM_EIO for an
 * unknown vote leaves gen 0: the refusal is the pool's, not one copy's.
 * With more than one device handle the open also runs
 * stm_sync_scan_roster's rule over its handles, those the pool was opened
 * beside among them (stm_pool_open_opts), and refuses, writing nothing,
 * with that scan's refusal, or STM_EIO when the content its pick took is
 * not one that scan answers (OPEN-BUGS (aw), roster.tla PlainChecks): an
 * older roster a disk left behind could otherwise mount below a commit
 * another roster's quorum acknowledged. An uberblock could have been acknowledged
 * only by a quorum of the roster it carries (roster.tla OwnRoster). When
 * nothing at the gen it takes could have been, the pick mounts the tree of
 * the newest gen below where one could have been, stamped with the gen it
 * takes (vote 207). A live slot without a device may be presented FAULTED where
 * the canonical uberblock records another state (stm_sync_scan_roster's
 * answer does): the pool is that roster still, the slot an unknown vote,
 * and the open read-only (OPEN-BUGS (an)); stm_sync_open_dead removes it.
 * STM_EBUSY, writing nothing, on a handle a failed stm_sync_open_dead
 * spent (stm_pool_spend): close the pool and open it again.
 */
struct stm_sb_scan_refusal;
STM_MUST_USE
stm_status stm_sync_open_ex(stm_pool *p, stm_alloc *a,
                             const stm_hybrid_keys *wk,
                             struct stm_janus_client *janus,
                             const stm_corvus_mount_cfg *corvus,
                             struct stm_sb_scan_refusal *why,
                             stm_sync **out_sync);

/*
 * stm_sync_open_ex, declaring the slots of `dead` (bit i: slot i) dead
 * (vote 163 Q1, OPEN-BUGS (ap); specs/roster.tla DeadOpen): slots whose
 * devices are missing, every missing slot among them. The pick counts them
 * unknown votes, as stm_sync_open_ex does, so the open mounts what a plain
 * open would. Then it writes: the dead slots turn FAULTED (no write reaches
 * them again), the claim, and for each dead slot in turn its removal (as
 * stm_sync_remove_device, but the pool's record of its tree is dropped,
 * not drained) and the commit that acknowledges it. Until each is removed
 * the open does nothing else (roster.tla DeadPending: a roster change that
 * kept a dead slot could leave a final no quorum of its roster can read).
 * Blocks that records still place on a removed slot are ghosts: reads,
 * frees, reflinks and scrub skip them. Every record's first replica is on
 * device 0, which cannot be declared dead, so no block loses its last copy.
 * The session returned has no dead slot and is writable. When the gen the
 * pick takes is above VQG (leaning on the dead slots' votes, or on a placed
 * device whose ring did not read), the open first writes the content it
 * took, at its own gen, to the devices it writes until a quorum holds it,
 * and claims only then (roster.tla DeadLevels): a declared device may
 * come back, and a claim written straight above, cut on one device, left
 * that device two gens past every gen a quorum held once a vote it leaned
 * on read again, and every open refused. An EVACUATING slot may be
 * declared (its evacuation abandoned once it is removed: a refusal before
 * that leaves it EVACUATING on disk), and a dead slot's removal goes on
 * beside another slot's evacuation, which counts as leaving against the
 * floor. The declaration lives in the session's memory alone: the claim
 * and every commit before a slot's removal record the roster as read, so
 * until the removal's commit records the slot REMOVED, a dead open that
 * fails or crashes leaves nothing durable of it and the disk may come
 * back as itself. Once REMOVED, a disk declared dead comes back only as a
 * new device (stm_pool_add_device and a commit, or
 * stm_sync_replace_device_online).
 *
 * Returns as stm_sync_open_ex, and:
 *   STM_EINVAL         dead == 0; a bit past the roster; a slot REMOVED;
 *                      a slot whose device the pick places (not missing);
 *                      the devices that stay (neither REMOVED, EVACUATING
 *                      nor declared) would number fewer than
 *                      redundancy_floor or the pool's mirror width (the
 *                      next open requires the width: OPEN-BUGS (bg)).
 *   STM_ENOTSUPPORTED  bit 0 (the metadata primary).
 *   STM_EROFS          a missing slot not in `dead`; a device the open
 *                      writes (neither declared nor FAULTED) opened
 *                      read-only.
 *   STM_EBUSY          a replace in flight on this pool handle (any slot
 *                      claimed): resume it, or close the pool and open
 *                      it again; or a handle an earlier refusal spent.
 *                      Before any write.
 *   STM_EQUORUM        the devices left cannot reach a quorum of the
 *                      roster with the dead slots in it (the leveling,
 *                      the claim), or of the roster without one (its
 *                      removal's commit): a pool of two devices can never
 *                      declare one dead.
 *   a removal's or a commit's refusal (as stm_sync_remove_device's and
 *   stm_sync_commit's), the session closed. Open again, declaring the
 *   slots still missing that are not yet REMOVED.
 * On any refusal after the pick the pool's dead slots may be FAULTED in
 * memory, and one whose removal failed after the pool took it out
 * REMOVED: the handle is then spent (stm_pool_spend), and every later
 * open on it refuses STM_EBUSY. Close the pool.
 */
STM_MUST_USE
stm_status stm_sync_open_dead(stm_pool *p, stm_alloc *a,
                              const stm_hybrid_keys *wk,
                              struct stm_janus_client *janus,
                              const stm_corvus_mount_cfg *corvus,
                              uint64_t dead, size_t redundancy_floor,
                              struct stm_sb_scan_refusal *why,
                              stm_sync **out_sync);

/*
 * The pool to open on devs[0..ndevs) (stm_pool_open, then stm_sync_open),
 * writing nothing (specs/roster.tla Answer, vote 164), though a handle opened
 * for writing is flushed first, which can put a dead process's last writes on
 * its medium, and has its cached pages dropped (stm_bdev_settle). Each device's
 * newest uberblock names a roster, tried newest first, and so do the
 * uberblock each roster's pick takes and, under an answer that is a commit's
 * final no quorum is known to have held, those in the slots around its gen;
 * with each roster the open's pick
 * runs over the devices, a slot matched to the device whose identity
 * record names it (vote 165). A slot not REMOVED that no device matches
 * (absent, a blank disk, its labels unreadable) is an unknown vote, and
 * so is a matched device whose ring does not read; a matched device
 * holding no uberblock is a known vote of nothing (gen 0). A
 * roster is accepted when the uberblock its pick takes carries it, or a
 * roster differing from it only in FAULTED/EVACUATING/ONLINE. The answer
 * is the newest accepted, the one whose pick takes the highest gen: the
 * roster a quorum acknowledged a commit under last picks at least as
 * high (quorum.tla NewestNearAuth, per roster). Of several uberblocks
 * accepted at that gen the scan refuses STM_EIO: each pick takes only one
 * that could have been acknowledged in its own roster. A roster whose pick
 * refuses refuses the scan only when it could hold a commit at the
 * answer's gen or above: an uberblock carrying it, other than the answer,
 * could have been acknowledged at that gen or one of the next two, and it may be
 * the roster the pool had at that gen less one or since: the newest uberblock of a
 * handle, of such a gen, carries it; or the answer is a commit's final no quorum is
 * known to have held, and one in any slot does. Under such a final the scan also
 * refuses (STM_EIO) where no handle shows an uberblock of the gen below it: a roster
 * change may have been cut there, and nothing says whose the pool was.
 * No session may be writing through a handle handed in, whatever pool it is of: the
 * flush answers for a write that session lost, and its commit would not hear of it.
 * out: the pool uuid, the device count and the devices of the answer's
 * roster, each bdev the matched handle, or NULL with a live slot presented
 * FAULTED (stm_pool_open admits a live slot without a device only so, and
 * the open reads it as the roster the answer carries: OPEN-BUGS (an));
 * read_only false, the caller's to set; a handle of the pool that no slot
 * matches in `beside`, which the open reads: leave it there and the handle
 * open, or the open can refuse what the scan answered. out_auth_gen, if
 * not NULL: the gen the open would take (the session's; the tree it mounts
 * may be a lower gen's, sync_pick_canonical's step-down). why: as
 * stm_sync_open_ex's, for the refusal returned.
 *   STM_EINVAL   devs or out NULL, ndevs 0 or over STM_POOL_DEVICES_MAX, a
 *                NULL handle, handles of two pools or two of one device.
 *   STM_ENOENT   no device holds an uberblock; a device's scan refusal
 *                otherwise, the first in devs order.
 *   STM_EIO      two uberblocks at the answer's gen could each have been
 *                acknowledged in its own roster (the final of an add or
 *                a remove some devices hold, which no device handed in
 *                shows acknowledged or not); a device handed in is more
 *                than one gen past the answer's gen (a write no roster
 *                read takes); or none is accepted and a device was past
 *                one's pick. Hand in every device of the pool you have: a
 *                device no roster read names cannot vote, and one an add
 *                brought says, unreadable too, that a commit may stand on
 *                it: left out, a tree that commit freed can be the answer.
 *   STM_ECORRUPT none is accepted and no device was past one, or a roster
 *                read names a device in two slots.
 *   otherwise    a roster's pick refused (stm_sync_open_ex's refusals:
 *                STM_EIO for an unknown vote, STM_EQUORUM, ...): with none
 *                accepted, the first in the order tried; else one that
 *                could hold a commit at the answer's gen (above).
 */
STM_MUST_USE
stm_status stm_sync_scan_roster(stm_bdev *const devs[], size_t ndevs,
                                struct stm_sb_scan_refusal *why,
                                stm_pool_open_opts *out,
                                uint64_t *out_auth_gen);

/*
 * Commit. Writes Phase 1 reservation UB at auth+1, flushes, writes
 * Phase 3 final UB at auth+2, to every pool device in parallel.
 * Each phase requires quorum (⌊N/2⌋+1) of fsync confirmations, of two
 * copies a device for the reservation (the other two go with the final) and
 * of all four for the final; if either phase lacks quorum, the commit aborts
 * with STM_EQUORUM.
 * What a mount would take is unchanged (auth_gen, current_gen, the
 * roots); the attempt's allocator and engine effects stay in RAM, and
 * the reservation it wrote or tried is kept for the retry.
 *
 * A retry after any failure past the reservation's build (its write,
 * the barrier, the final) reserves at the same gen and writes the
 * reservation the last attempt to get that far wrote or tried, byte for
 * byte. Until that retry is acknowledged, stm_sync_remove_device,
 * stm_sync_finish_evacuation and stm_sync_replace_device_online refuse
 * STM_EBUSY: the stashed reservation's roster carries the quorum it was
 * written under. A retry that finds the pool's slots changed in between
 * anyway (stm_pool_add_device, or a pool primitive's removal) writes
 * nothing, wedges the handle and answers STM_EWEDGED. While a retry
 * waits, a commit takes no clean-commit skip. It does not write over the
 * metadata nodes the failed attempt wrote, being sealed at the same gen: with
 * the area nearly full it can answer STM_ENOSPC where the first did not, and
 * then only opening the pool again gives those nodes back.
 *
 * A device whose flush failed with file data or a tree in flight (a commit's
 * barrier, a flush of file data since the last commit, or a final's, data
 * written beside it) may have lost writes that no
 * later flush tells of. Every commit fails STM_EIO at its barrier from then on,
 * a retry too, until the device is out (stm_pool_fail_device: its barrier is
 * not asked for; stm_pool_rejoin_device then takes it back, stale, or
 * stm_pool_begin_evacuation to empty it) or the
 * pool is opened again. Device 0 and one being evacuated cannot be taken out,
 * so for those it is the second. A device left out, or back, is named with the
 * last allocator tree of its own that a commit landed with (stm_alloc_flush),
 * and the next commit that writes it brings that up to date.
 *
 * A roster change (specs/roster.tla, vote 164): the pool's live slots
 * against the roster last acknowledged (the open's claim, each final).
 * More than one slot added, removed or given another device: STM_EBUSY,
 * nothing written. An added device FAULTED, without a bdev or opened
 * read-only: STM_EIO, nothing written. Writable devices (a bdev, not FAULTED, not opened
 * read-only) short of the old roster's quorum or the new one's:
 * STM_EQUORUM, nothing written (a pool short of its quorum takes no
 * roster change; rejoin the device). The reservation carries the roster
 * acknowledged, to
 * its devices (the device a remove takes out among them) at its quorum;
 * the final carries the new roster, an add's to the added device first
 * (no further if that fails), a remove's to the staying devices and to
 * the device leaving only once a quorum of the new roster holds it; it
 * is acknowledged once the added device, a quorum of the old roster and
 * a quorum of the new hold it. A change commit that fails after any of
 * its writes wedges the handle (STM_EWEDGED after); reopen.
 *
 * On STM_OK, auth_gen has advanced by 2 (one commit; to 1 for a fresh
 * pool's first) and the pool's devices hold quorum-confirmed UBs at the
 * reservation and final gens (the final alone for a fresh pool's
 * first); or nothing changed since the last final this session
 * acknowledged, no failed attempt waits, and nothing was written. An
 * engines' finalize failure (after the final reached quorum, or on that
 * clean skip) wedges the handle.
 *
 * The first commit on a fresh pool (auth_gen==0) is 1-phase: only
 * the final UB is written at gen=1, acknowledged at a quorum like any
 * (specs/roster.tla's Init: the create wrote every device's identity, so
 * a member it missed is a known vote of nothing). There is no pre-flush
 * state to preserve on rollback. Its retry after a failed write rebuilds
 * that final but waits as a reservation's does: the same refusals, and a
 * retry under changed slots wedges. A retry whose final differs from the
 * one tried wedges before writing an uberblock: the failed final may sit
 * on some devices with no older generation beneath it, and a second
 * content at gen 1 could leave a pool every open refuses. It differs whenever the
 * caller changed anything between the attempts, and whenever the failed
 * attempt flushed a dataset engine (the abort frees the flushed nodes,
 * which gen 1 cannot reuse, so the retry writes them anew). Reopen: the
 * open answers the final tried when a quorum took it, and its claim
 * reaches the rest; with fewer it answers STM_EQUORUM, and with none
 * STM_ENOENT (STM_EIO while a device cannot be read; create the pool
 * again, nothing was acknowledged).
 *
 * A 2-phase commit's retry rebuilds its final. When the caller
 * changed anything between the attempts, the final's gen can hold two
 * contents, the failed attempt's on the devices the retry missed; an
 * open that cannot read a device holding the acknowledged final may
 * then count both possible and refuse STM_EIO. It never mounts the
 * failed attempt's (OPEN-BUGS (av)).
 *
 * Known MVP caveat (R7d P0-2): a crash between the internal
 * bootstrap commit and the Phase 3
 * UB writes leaks bootstrap-pool bitmap bits for the tree nodes
 * written for the in-flight commit. The next mount picks the Phase
 * 1 reservation (CommitAtomic holds — orphan tree nodes are
 * unreachable), but the bitmap bits remain allocated until a future
 * fsck pass reconciles. Leak-on-failure, not corruption.
 */
/* STM_ERANGE: no device confirmed and one was shorter than its layout (an
 * image cut under the open pool takes no uberblock); or the metadata
 * primary was, whatever the others confirmed: every later open refuses
 * its layout, so a generation it misses can never be mounted. The handle
 * then wedges (every later call answers STM_EWEDGED). */
STM_MUST_USE
stm_status stm_sync_commit(stm_sync *s);

/*
 * stm_sync_commit holding a floor on device 0's bootstrap, the area every
 * metadata tree reserves from: a reserve in this commit that would leave
 * fewer than `floor_nodes` available nodes refuses with STM_ENOSPC and the
 * commit fails as any reserve failure does (stm_bootstrap_commit_set_floor).
 * stm_sync_commit's floor is 0.
 */
STM_MUST_USE
stm_status stm_sync_commit_floored(stm_sync *s, uint64_t floor_nodes);

/* CF-4 C: total PENDING free blocks across every attached device
 * allocator that no hold keeps (stm_alloc_pending_unheld_blocks): what
 * commits can give back of them, so a send's held runs are not in it. What
 * a refused reserve commits for is asked by generation, with the two below
 * (fs_reclaim_due). Counter reads
 * while nothing is held; with a hold, a walk of
 * each PENDING list, no tree scan. Caller holds fs->global (which
 * stabilizes the attached-alloc set); this takes s->lock + each
 * a->lock in the canonical fs->global -> s->lock -> a->lock order.
 * Returns 0 for a NULL sync. */
uint64_t stm_sync_pending_free_blocks(stm_sync *s);

/* Of those, the ones freed at generation `gen` or before: what an op refused then
 * waits for, whatever others free meanwhile. A walk of each PENDING list. */
uint64_t stm_sync_pending_freed_by(stm_sync *s, uint64_t gen);
/* Of the latter, those that a record had named (stm_alloc_pending_named_by). */
uint64_t stm_sync_pending_named_by(stm_sync *s, uint64_t gen);

/* How often a device had no room (STM_ENOSPC) for data the calling thread wrote outside a
 * drain: tells such a write's STM_ENOSPC from the pool's own. */
uint64_t stm_sync_device_full_here(void);

/* The blocks those allocators' sweeps have given back so far: more after a
 * commit than before it says that the commit swept. Same locks. */
uint64_t stm_sync_swept_blocks(stm_sync *s);

/* Device 0's room for an ordinary allocation (stm_alloc_avail_blocks), with no
 * commit part way: one under way holds s->lock from its first store to its
 * last, and what it frees in between is counted when this answers. */
uint64_t stm_sync_avail_blocks(stm_sync *s);

/*
 * Device 0's bootstrap, where every metadata tree reserves: the nodes a
 * commit starting now would find available (stm_bootstrap_avail). Takes the
 * pool lock shared and s->lock, so it waits out a running commit.
 */
STM_MUST_USE
stm_status stm_sync_meta_avail(stm_sync *s, uint64_t *out_nodes);

/*
 * What freeing the one-node reservations at `paddrs` gives device 0's
 * bootstrap for the commit after the one that frees them
 * (stm_bootstrap_free_credit); a paddr on another device counts nothing.
 * Takes the pool lock shared and s->lock.
 */
STM_MUST_USE
stm_status stm_sync_meta_free_credit(stm_sync *s, const uint64_t *paddrs,
                                     size_t n, uint64_t *out_nodes);

/*
 * What the frees of the one-node reservations at `paddrs` stamped with the
 * sync's current gen gave device 0's bootstrap for the commit after the
 * next (stm_bootstrap_freed_gain); a paddr on another device counts
 * nothing. Takes the pool lock shared and s->lock.
 */
STM_MUST_USE
stm_status stm_sync_meta_freed_gain(stm_sync *s, const uint64_t *paddrs,
                                    size_t n, uint64_t *out_nodes);

/*
 * Free runs over every data device now (stm_alloc_free_runs). Until the
 * next commit no write can take more pieces beyond the first of each
 * reservation than this: each such piece is a whole run, frees wait for
 * the commit, and no reserve or give-back cuts a new run but one that a
 * drain's pass was admitted (stm_sync_drain_pass). Takes the pool lock
 * shared and s->lock.
 */
STM_MUST_USE
stm_status stm_sync_meta_free_runs(stm_sync *s, uint64_t *out_runs);

/* The stores: the trees on device 0's bootstrap that are images of an index in
 * memory (tree_image.h), and what the next commit changes in them of itself. */
typedef struct {
    stm_tree_image_size roots;      /* the allocators' */
    stm_tree_image_size datasets, snapshots, cas;
    stm_tree_image_size alloc;      /* device 0's allocator */
    stm_tree_image_size keys, repairs;
    stm_btree_engine_debt lists;    /* what only snapshots name */
    uint64_t views;     /* snapshots, with the deleted ones that owe entries */
    uint64_t devices;   /* with an allocator: a root each */
    uint64_t copies;    /* of a block, at most: one a device */
    uint64_t clones;    /* datasets made of a snapshot */
    uint64_t most_keys; /* one dataset has */
    uint64_t unref;     /* chunks no record refers to, taken out and freed */
    uint64_t swept;     /* entries the last commit's sweep took, which no op claims */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    uint64_t lists_last;    /* the last commit's nodes for `lists` */
#endif
} stm_sync_stores;

/* Takes each store's lock in turn; the caller excludes commits. */
STM_MUST_USE
stm_status stm_sync_meta_stores(stm_sync *s, stm_sync_stores *out);

/* What changes in the stores before the next commit, at most. A record
 * counts among those made when it may take more of its leaf: one that gets
 * longer, and one written out of line that gets shorter. */
typedef struct {
    uint64_t data_pieces;   /* runs reserved: on device 0 one each, as the
                             * replicas of a piece stand on distinct devices */
    uint64_t data_drops;    /* extent records dropped, or shared once more: a
                             * count of a run or of a chunk goes up or down */
    uint64_t data_frees;    /* such counts that go down where no snapshot can
                             * name what is let go */
    uint64_t chunks;        /* cold chunks made */
    uint64_t trees;         /* datasets whose tree the commit writes: the root
                             * in its record */
    uint64_t tree_drops;    /* nodes those trees let go of */
    uint64_t datasets, dataset_edits;   /* records made; changed or gone */
    uint64_t clones;        /* of those made */
    uint64_t snapshots, snapshot_edits;
    uint64_t list_takes, list_leaves;   /* entries of deleted snapshots given
                                         * back, and the leaves they lie in */
    uint64_t keys, key_edits;
} stm_sync_store_growth;

typedef struct {
    uint64_t writes;        /* nodes the next commit reserves for them at most */
    uint64_t grows;         /* by which they have more nodes after it at most:
                             * all others it writes take the place of one that
                             * the commit after it finds free */
    stm_sync_stores after;  /* them then, at most */
} stm_sync_store_price;

/* `g` NULL: nothing. Repairs ask nobody before they write the log, so `writes`
 * holds its room until it is full, and that of its own rewrite. */
void stm_sync_meta_price(const stm_sync_stores *z, const stm_sync_store_growth *g,
                         stm_sync_store_price *out);

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Whether the commit that left `now` wrote no store's key and no node beyond
 * what `g` upon `z` says; if not, `why` names the first (its size: `len`). */
bool stm_sync_stores_kept_for_test(const stm_sync_stores *z,
                                   const stm_sync_store_growth *g,
                                   const stm_sync_stores *now,
                                   char *why, size_t len);
#endif

/* An advisory read-hit write (a COLD record's promote heat) is made only
 * when the gate returns true for `enter`; after that write the gate is
 * called again with `enter` false. NULL (the default): always. */
typedef bool (*stm_sync_read_hit_gate)(void *arg, uint64_t dataset_id,
                                       bool enter);
void stm_sync_set_read_hit_gate(stm_sync *s, stm_sync_read_hit_gate gate,
                                void *arg);

/*
 * A send's hold on the blocks it collected (send.c): every attached
 * allocator's barrier (stm_alloc_barrier_raise) from begin until settle,
 * and a pin per run it was handed until end. In RAM only.
 *
 * begin raises the barriers before the send looks anything up: a run
 * that goes PENDING after begin waits. A run goes PENDING only after the
 * record naming it has left every tree a send reads, or in one s->lock
 * hold with that (the code's obligation; allocator.tla's
 * DeindexBeforeFree), so a record found after begin still has its blocks
 * when pin comes. pin takes the replicas of one record (a HOT extent's
 * paddrs, a CAS chunk's): STM_OK if at least one was pinned;
 * STM_ECORRUPT if none was (no attached allocator up since begin holds a
 * run starting at any of them: blocks freed under their record, as an
 * evacuation step frees what it moved (T0.89), or on a device attached
 * or replaced after begin (T0.90)). That refusal is best-effort: a block
 * given out again since is pinned on the new write's run, and the
 * stream's tag check refuses it. settle drops the barriers
 * once every run is pinned. end drops what is left and frees the hold;
 * a NULL hold is a no-op. Each takes s->lock (then the allocators'
 * locks), never while the caller holds the extent index's.
 */
typedef struct stm_sync_send_hold stm_sync_send_hold;
STM_MUST_USE
stm_status stm_sync_send_hold_begin(stm_sync *s, stm_sync_send_hold **out);
STM_MUST_USE
stm_status stm_sync_send_hold_pin(stm_sync *s, stm_sync_send_hold *h,
                                  const uint64_t *paddrs, size_t n);
void stm_sync_send_hold_settle(stm_sync *s, stm_sync_send_hold *h);
void stm_sync_send_hold_end(stm_sync *s, stm_sync_send_hold *h);

/* The dirty reservation across the pool (stm_alloc_dirty_reserve): every
 * attached allocator carries it, since a drained extent takes a replica on
 * each of the first n devices. stm_sync_set_dirty_guard guards every
 * attached allocator and every later attach; an attach carries the
 * reservation over. stm_sync_dirty_reserve takes nblocks on every attached
 * allocator or on none (STM_ENOSPC); stm_sync_dirty_release gives them
 * back and settles the drain's blocks in flight. Between
 * stm_sync_drain_begin and stm_sync_drain_end the calling thread's data
 * allocations spend the reservation (stm_alloc_reserve_for_drain); the
 * caller runs one drain at a time. Each takes s->lock, then a->lock. */
void stm_sync_set_dirty_guard(stm_sync *s, bool guarded);
STM_MUST_USE
stm_status stm_sync_dirty_reserve(stm_sync *s, uint64_t nblocks);
void stm_sync_dirty_release(stm_sync *s, uint64_t nblocks);
uint64_t stm_sync_dirty_reserved(stm_sync *s);
void stm_sync_drain_begin(stm_sync *s);
void stm_sync_drain_end(stm_sync *s);
/* After a drain that failed: have the next one look for its place behind the one
 * where a device refused this one's write, until the next commit (stm_alloc_drain_pass).
 * STM_ENOENT: no place did. STM_ENOSPC: the next place is not cut out of a gap unless
 * the caller admits one more free run in this epoch and calls stm_sync_drain_cut. */
STM_MUST_USE
stm_status stm_sync_drain_pass(stm_sync *s);
void stm_sync_drain_cut(stm_sync *s);
/* The ranges of the last drain that are free again only after a commit, though no
 * record names them: other writers fenced them. Each is an entry of its allocator's
 * tree until then. */
STM_MUST_USE
uint64_t stm_sync_drain_spent(const stm_sync *s);
/* Wedge the handle: every later mutating call, stm_sync_commit among
 * them, answers STM_EWEDGED. One-way. Takes s->lock, so a commit either
 * finished before the wedge or refuses after it. stm_fs wedges its sync
 * along with itself, so a committer that checked the fs before the wedge
 * still cannot commit after it. NULL is a no-op. */
void stm_sync_mark_wedged(stm_sync *s);

/* Called, with s->lock held, whenever the handle wedges: by
 * stm_sync_mark_wedged, or by an op of its own (a commit, or a data op
 * whose index change failed part way). It may take no lock. stm_fs sets
 * its own wedged flag from it. NULL clears it. */
typedef void (*stm_sync_wedge_fn)(void *user);
void stm_sync_set_wedge_hook(stm_sync *s, stm_sync_wedge_fn fn, void *user);

/*
 * Release the handle. Does NOT commit; callers who need durability
 * must call stm_sync_commit first. Does NOT close the underlying
 * stm_alloc nor one attached to it (stm_sync_attach_alloc): the caller
 * owns their lifecycle, and closes them after the sync, whose close still
 * reads and settles each.
 *
 * Callers must ensure no other thread is using `s` at close time.
 * close does not self-quiesce and destroys the internal mutex
 * (destroying a locked mutex is undefined behavior per POSIX).
 *
 * Lifetime contract (R13 P2-1): the stm_pool * passed to
 * stm_sync_create / stm_sync_open is borrowed and dereferenced on
 * every commit. It MUST remain valid until stm_sync_close returns;
 * do not call stm_pool_close on the pool until the sync handle has
 * been closed.
 */
void stm_sync_close(stm_sync *s);

/* ========================================================================= */
/* P5-durable-cursors — scrub state durable bytes (push from scrub).          */
/* ========================================================================= */

/* Update the 64-byte durable scrub-state region that sync persists
 * on the next stm_sync_commit. The bytes must match the layout
 * documented for `stm_uberblock.ub_scrub_state[64]` (see
 * stm_ub_scrub_state_pack in <stratum/super.h>).
 *
 * Push-from-scrub design (vs a sync→scrub callback): scrub.c calls
 * this after every state-changing op (Start, Pause, Resume, Reset,
 * Restart, Step, ...). The setter takes sync's internal lock
 * briefly to memcpy the bytes; sync_commit reads from its buffer
 * with no further coordination. Avoids the lock inversion that a
 * sync→scrub callback would create (sync_commit holds sync.lock
 * and would need scrub's lock; scrub_step holds sc.lock and calls
 * sync functions that take sync.lock).
 *
 * Caller must already hold its own scrub-side lock (if any) when
 * computing the bytes; this function does not coordinate with the
 * scrub side.
 *
 * Lock order: sc.lock (caller-held) OUTER → sync.lock INNER (taken
 * briefly by this setter).
 *
 * Returns STM_EINVAL on NULL args.
 */
STM_MUST_USE
stm_status stm_sync_set_scrub_durable_bytes(stm_sync     *s,
                                              const uint8_t bytes[64]);

/* Read back the durable scrub-state bytes that sync currently holds.
 * After sync_open, this returns the bytes that were on disk in the
 * authoritative UB at mount time — useful for stm_scrub_create to
 * restore the in-RAM state at handle init.
 *
 * Always succeeds for a valid handle; never blocks (reads under the
 * sync lock briefly). Buffer is exactly 64 bytes.
 */
void stm_sync_get_scrub_durable_bytes(const stm_sync *s,
                                        uint8_t out[64]);

/* ========================================================================= */
/* Inspection.                                                                */
/* ========================================================================= */

/*
 * The fields of one moment: as the last commit to finish left them, or the
 * create or open before it. Waits for no commit.
 */
STM_MUST_USE
stm_status stm_sync_info_get(const stm_sync *s, stm_sync_info *out);

/*
 * Return the pool's redundancy profile (set at create from the
 * caller-supplied profile, at open from the mounted UB). Always
 * returns STM_OK — the profile is always well-formed past
 * sync_create / sync_open success (their validation rejects
 * malformed profiles up-front).
 */
STM_MUST_USE
stm_status stm_sync_redundancy_get(const stm_sync *s,
                                     stm_redundancy_profile *out);

/*
 * P5-5-α: scrub support. Return borrowed pointers to sync-owned state
 * that the scrub subsystem reads. Both are const-correct snapshot reads:
 * the pool and allocs are borrowed, not owned.
 *
 * `stm_sync_pool`  — the pool handle (always non-NULL post-create/open).
 * `stm_sync_alloc` — the alloc attached at `device_id`, or NULL if none
 *                     is attached (REMOVED slot, or never attached).
 *                     Takes no lock and waits for no commit (allocs[] is
 *                     stable between attach/detach events; the caller
 *                     is responsible for handling transient NULLs in a
 *                     concurrent remove scenario).
 *
 * Lifetime: the returned pointers are valid until the NEXT operation
 * that could change sync's attach table (attach_alloc, finish_evacuation,
 * replace_device_online) completes. For scrub — which drives steps
 * serially and holds no long-lived pointer — this is sufficient.
 */
stm_pool  *stm_sync_pool(const stm_sync *s);
stm_alloc *stm_sync_alloc(const stm_sync *s, uint16_t device_id);

/* Whether slot device_id left the pool (REMOVED) as s knows it: a block
 * address there is a ghost (vote 166 Q2), which frees pass over. */
bool stm_sync_slot_left(const stm_sync *s, uint16_t device_id);

/*
 * P7-7: pool-wide metadata key accessor (read-only). Returns the
 * 32-byte AEAD key sync uses for extent encrypt/decrypt. Intended
 * for the send/recv module — send decrypts source extents under this
 * key; recv re-encrypts under its own pool's key. Caller MUST NOT
 * persist or transmit the returned bytes; the key is sensitive
 * material kept in RAM. Returns NULL on NULL arg.
 *
 * Lifetime: pointer is valid for the lifetime of `s` (key is set at
 * sync_create + restored at sync_open; never mutated thereafter).
 */
const uint8_t *stm_sync_metadata_key(const stm_sync *s);

/* The pool's cipher (ub_cipher), as fixed as its key; STM_AEAD_INVALID for NULL. */
stm_aead_mode stm_sync_cipher(const stm_sync *s);

/*
 * P7-8: read-only snapshot of sync's current_gen. Returned value
 * is the gen at which the next extent-write will land — the same
 * value `stm_sync_write_extent` stamps into `extent.gen`. Callers
 * use this to capture an extent-txg-bound for a fresh snapshot via
 * `stm_snapshot_create`'s `extent_txg` argument; the captured value
 * then bounds `extent.gen` for snap-bounded send filtering.
 *
 * Returns 0 on NULL arg. Otherwise the caller's snapshot of
 * s->current_gen taken under sync's lock — value is valid as of
 * the call's instant; concurrent commits may advance it before the
 * caller observes the return.
 */
uint64_t stm_sync_current_gen(const stm_sync *s);

/* The next dataset id the last commit recorded: every dataset with a
 * lower id is in it, and one made since has this id or a higher one. */
uint64_t stm_sync_durable_next_dataset_id(const stm_sync *s);

/* #791: count of crash-orphaned bootstrap (metadata) nodes the mount-time
 * reconcile reclaimed at stm_sync_open. 0 on a cleanly-unmounted pool (every
 * allocated node was reachable from the durable UB). Diagnostic + the
 * completeness regression oracle: a clean remount MUST report 0, else the
 * reconcile under-marked (swept a live node). */
uint64_t stm_sync_reconcile_freed_nodes(const stm_sync *s);

/* ========================================================================= */
/* P5-3c: multi-device alloc attach + mirror APIs.                             */
/* ========================================================================= */

/*
 * Attach `alloc` to sync as the allocator for `device_id`. The
 * primary alloc (device 0) is set at stm_sync_create / _open time;
 * use this to register additional per-device allocators for mirror
 * (n>1) reservations.
 *
 * Prerequisites:
 *   - device_id in (0, stm_pool_device_count(pool)); device_id == 0
 *     is already attached and cannot be replaced.
 *   - `alloc` MUST have its device_id set via stm_alloc_set_device_id
 *     to match the argument here.
 *   - The attached alloc is BORROWED; caller owns its lifecycle and
 *     must keep it alive until stm_sync_close returns.
 *   - The attached alloc MUST NOT already be registered for another
 *     device_id.
 *   - MUST be called before the first stm_sync_commit that writes
 *     durable state referencing device_id's alloc tree.
 *
 * On a mounted, writable pool the attach reconciles `alloc`'s bootstrap
 * after loading the device's tree, before any reserve (the tree is all
 * it holds): orphans are reclaimed, and nodes of the tree a bitmap the
 * alloc's open could not confirm (stm_bootstrap_bitmap_unconfirmed)
 * marks free are taken back. An alloc carried over from an earlier
 * session, not reopened, keeps the frees its commits left pending
 * allocated until a commit releases them, but for those of the tree
 * loaded: a commit that answered as failed and reached the devices all
 * the same left them. A pass that does not complete fails the attach,
 * with the pass's error, only over such a bitmap or such an alloc.
 *
 * Returns STM_EEXIST if a slot is already filled for device_id.
 * Returns STM_EINVAL on range / shape violations.
 * Returns STM_ENODEV for a FAULTED slot whose device is gone.
 */
STM_MUST_USE
stm_status stm_sync_attach_alloc(stm_sync *s, uint16_t device_id,
                                   stm_alloc *alloc);

/*
 * Mirror reservation. Reserves `nblocks` blocks on each of the first
 * `n_replicas` devices in the pool, returning their paddrs in
 * `out_paddrs[0..n_replicas-1]`. Each paddr's top 16 bits encode its
 * device_id.
 *
 * `n_replicas` MUST equal the pool's declared `mirror_n` (set at
 * create via profile). STM_EINVAL on mismatch.
 *
 * Each target device MUST have an attached alloc (via
 * stm_sync_attach_alloc or as the primary). STM_EINVAL on any missing
 * alloc.
 *
 * Atomicity: partial-failure cleanup. If any per-device reserve
 * fails, every already-reserved paddr is freed before returning the
 * error. On success, all n_replicas reservations are live and
 * consistent.
 */
STM_MUST_USE
stm_status stm_sync_reserve_mirror(stm_sync *s, uint64_t nblocks,
                                      size_t n_replicas,
                                      uint64_t out_paddrs[]);

/*
 * Write `buf[0..len)` to every paddr in `paddrs[0..n)`, fsyncing
 * each device after its write. Returns STM_OK if at least
 * ⌊n/2⌋+1 devices confirmed (write + fsync both STM_OK). `out_n_
 * confirmed` (may be NULL) receives the actual confirmation count.
 *
 * `len` MUST be a multiple of STM_UB_SIZE (4096). Each paddr's top
 * 16 bits select the target device; the low 48 bits are the starting
 * block offset. No length / range validation of the paddrs happens
 * here — caller typically got them from stm_sync_reserve_mirror.
 *
 * Returns STM_EQUORUM on sub-quorum confirmation (pool left with
 * some replicas durable, others not; scrub / retry reconciles).
 */
STM_MUST_USE
stm_status stm_sync_mirror_write(stm_sync *s, const uint64_t paddrs[],
                                    size_t n, const void *buf, size_t len,
                                    size_t *out_n_confirmed);

/*
 * Read from any of the `n` replicas into `buf`. Tries paddrs in
 * order; on each read, verifies BLAKE3-256(buf) against
 * `expected_csum`. First match wins. Returns STM_OK on success (buf
 * holds the verified replica). STM_ECORRUPT if NO replica produces
 * a csum match.
 *
 * `expected_csum` is typically the parent bptr's bp_csum, i.e., the
 * plaintext csum of what was written via stm_sync_mirror_write.
 * AEAD-layered callers (future extent manager) use AEAD decryption
 * as the integrity gate; for this layer we expose the plaintext
 * csum primitive.
 *
 * On read I/O failure for an individual replica (not ECORRUPT),
 * the loop proceeds to the next replica. Only surfaces the I/O
 * error if every replica fails AND no replica produced a csum
 * match.
 */
STM_MUST_USE
stm_status stm_sync_mirror_read(stm_sync *s, const uint64_t paddrs[],
                                   size_t n, void *buf, size_t len,
                                   const uint8_t expected_csum[32]);

/*
 * P5-4b-ii-α: evacuate one allocated range from `target_device_id`
 * onto `survivor_device_id`.
 *
 * The target must be in STM_DEV_STATE_EVACUATING (set by
 * stm_pool_begin_evacuation). The survivor must be ONLINE with an
 * attached alloc and must not be the target. Each call:
 *   1) picks the lowest-start allocated range on the target's alloc
 *      tree (stm_alloc_first_allocated);
 *   2) reads length_blocks × STM_UB_SIZE bytes from the target bdev;
 *   3) reserves `length_blocks` on the survivor's alloc;
 *   4) writes the bytes + fsyncs the survivor;
 *   5) frees the range from the target's tree (marks PENDING so the
 *      next sync_commit sweeps it per allocator.tla).
 *
 * The entire step runs under sync's lock so the read / reserve /
 * write / free sequence is atomic w.r.t. other sync callers. At the
 * spec level (specs/evac.tla), this corresponds to EvacuateAtomic:
 * replicas[b] = (replicas[b] \ {target}) ∪ {survivor} in one step.
 *
 * The caller owns survivor selection because at this layer we cannot
 * see which devices already hold OTHER replicas of the block: picking
 * a survivor that happens to already hold b would collapse two
 * replicas onto one device (violating evac.tla's `s \notin
 * replicas[b]` precondition). Caller derives the survivor from its
 * bptr / replica-list: any device except target and except the
 * current holders of b.
 *
 * The caller MUST call stm_sync_commit to persist the migration (the
 * survivor reservation + target free both live in in-RAM alloc state
 * until then). Crash between evacuation_step and commit loses the
 * survivor write (block is still on target) — safe but wasted work.
 *
 * On STM_OK, `*out_old_paddr` and `*out_new_paddr` are populated.
 * Any higher-layer reference to *out_old_paddr must be rewritten to
 * *out_new_paddr before the next sync_commit.
 *
 * Returns:
 *   STM_OK        — one range evacuated; paddrs populated.
 *   STM_ENOENT    — target alloc tree has no live allocated entries
 *                    (tree empty or all PENDING), or no allocator is
 *                    attached for it and the pool records no tree for
 *                    it. Caller finalizes via stm_sync_finish_evacuation
 *                    + sync_commit (the pool primitive skips the drain
 *                    check).
 *   STM_EBUSY     -- no allocator is attached for the target and the pool
 *                    records a tree for it: it cannot be shown drained
 *                    (attach it and retry).
 *   STM_EINVAL    — target not EVACUATING, survivor not ONLINE or is
 *                    the target, out-of-range ids, shape errors.
 *   STM_EROFS     — pool opened read_only.
 *   STM_EWEDGED   — sync handle wedged (post-quorum-loss state).
 *   STM_EQUORUM / STM_EIO / STM_ENOMEM — backend failures; no state
 *                    change on target's tree (rolled back). A failure
 *                    reading the pool's record of the target's tree
 *                    (stm_alloc_roots_get) is answered as it is.
 */
STM_MUST_USE
stm_status stm_sync_evacuation_step(stm_sync *s, uint16_t target_device_id,
                                       uint16_t survivor_device_id,
                                       uint64_t *out_old_paddr,
                                       uint64_t *out_new_paddr);

/*
 * R17 P1-2 safe wrapper over stm_pool_remove_device. Verifies the
 * target's alloc tree is drained (no ALLOCATED entries) before
 * flipping the slot to REMOVED. Callers that skip evacuation on a
 * data-bearing device would silently violate evac.tla's
 * NoTargetReplicasAfterComplete; this wrapper returns STM_EBUSY
 * instead.
 *
 * On STM_OK the pool's slot no longer holds the device's bdev, but the
 * commit that acknowledges the removal writes to it (its reservation;
 * its final once a quorum of the staying devices holds it): the caller
 * keeps that bdev open until a commit acknowledges the removal or the
 * handle is closed. Likewise stm_sync_finish_evacuation.
 *
 * Returns:
 *   STM_OK             — slot flipped to REMOVED.
 *   STM_EBUSY          — target has allocated data; call
 *                         stm_pool_begin_evacuation → evacuation_step
 *                         loop → stm_sync_finish_evacuation.
 *                         Also when no allocator is attached for it and
 *                         the pool records a tree for it (a FAULTED
 *                         device that is gone among them): it cannot be
 *                         shown drained.
 *                         Also while a commit that failed past its
 *                         reservation's build waits for its retry (see
 *                         stm_sync_commit): commit again first.
 *                         Also while a roster change no commit has
 *                         acknowledged is pending (one device per
 *                         change): commit first.
 *   STM_EWEDGED        -- the sync handle is wedged.
 *   STM_ENOTSUPPORTED  — device_id == 0 (metadata primary; P5-4c).
 *   STM_EINVAL / STM_EROFS — as for stm_pool_remove_device, the floor
 *                         never below the pool's mirror width: the
 *                         next open requires that many live devices
 *                         (OPEN-BUGS (bg)).
 *   A failure reading the pool's record of the tree
 *   (stm_alloc_roots_get) is answered as it is.
 */
STM_MUST_USE
stm_status stm_sync_remove_device(stm_sync *s, uint16_t device_id,
                                     size_t redundancy_floor);

/*
 * R17 P2-5 safe wrapper over stm_pool_finish_evacuation. Verifies
 * the target's alloc tree is drained, then finalizes the EVACUATING
 * → REMOVED transition via the pool primitive, then detaches the
 * target's alloc handle from sync's internal table (s->allocs[X] =
 * NULL) so subsequent sync_commit loops skip it.
 *
 * **Ownership semantics (R18 P2-4)**: on STM_OK, the `stm_alloc *`
 * previously attached via `stm_sync_attach_alloc` is DETACHED from
 * sync but NOT closed. Ownership reverts to the caller. The caller
 * MUST close the alloc (stm_alloc_close) BEFORE closing the device's
 * underlying `stm_bdev`, and MUST NOT perform any further alloc
 * operation (commit / reserve / free / lookup) on it — the alloc's
 * cached bdev pointer targets the now-removed device, so any bdev
 * I/O against it is UB from the pool's perspective.
 *
 * In practice most callers pair finish_evacuation with alloc_close
 * immediately:
 *
 *     if (stm_sync_finish_evacuation(s, id) == STM_OK) {
 *         stm_alloc_close(attached_alloc_for_id);
 *     }
 *
 * The device's `stm_bdev` itself stays open until a commit acknowledges
 * the removal or the sync handle is closed: that commit writes the device
 * (its reservation; its final once a quorum of the staying devices holds
 * it), through the bdev the sync kept when the pool cleared the slot.
 *
 * Returns:
 *   STM_OK             — slot flipped to REMOVED; alloc detached.
 *                         Caller owns the detached alloc; close it.
 *   STM_EBUSY          — target tree still has allocated ranges
 *                         (more evacuation_step calls needed); also when
 *                         no allocator is attached for it and the pool
 *                         records a tree for it (it cannot be shown
 *                         drained); and while a failed commit waits for
 *                         its retry, or a roster change is pending, as
 *                         for stm_sync_remove_device.
 *   STM_EWEDGED        -- the sync handle is wedged.
 *   STM_EINVAL         — slot not EVACUATING or out-of-range; or the
 *                         live devices left would number fewer than
 *                         the pool's mirror width (OPEN-BUGS (bg)).
 *   STM_EROFS          — RO pool.
 *   A failure reading the pool's record of the tree
 *   (stm_alloc_roots_get) is answered as it is.
 */
STM_MUST_USE
stm_status stm_sync_finish_evacuation(stm_sync *s, uint16_t device_id);

/*
 * P5-4c-α: ONLINE → ONLINE device replacement. Composes add_device +
 * begin_evacuation + evacuation_step* + finish_evacuation + intervening
 * commits, returning STM_OK only after the full sequence durably
 * lands. Drives the exact pattern any application would write by
 * hand — bundled for correctness + audit focus.
 *
 * Pre:
 *   - `old_device_id != 0` (R17 P1-1: metadata primary guarded).
 *   - Slot at `old_device_id` is ONLINE. (FAULTED → new reconstruct
 *     is a distinct primitive — P5-4c-β, needs bptr-layer iteration.
 *     Returns STM_ENOTSUPPORTED here.)
 *   - `new_device` / `new_alloc` are a fresh pair the caller owns.
 *     `new_device->bdev` valid. `new_alloc` must be freshly created
 *     (empty tree, root_paddr=0) — the wrapper stamps its device_id
 *     internally to match the actual slot it lands at (caller cannot
 *     predict the slot under concurrent callers).
 *   - Pool has headroom: device_count < STM_POOL_DEVICES_MAX.
 *
 * Sequence:
 *   1. stm_pool_add_device(new_device)        — new device appended.
 *   2. stm_sync_attach_alloc(new_slot, new_alloc).
 *   3. stm_sync_commit                          — persists ADD.
 *   4. stm_pool_begin_evacuation(old, floor).
 *   5. stm_sync_commit                          — persists EVACUATING.
 *   6. Loop: stm_sync_evacuation_step(old, new_slot, ...) until
 *      STM_ENOENT.
 *   7. stm_sync_commit                          — persists migrations.
 *   8. stm_sync_finish_evacuation(old)         — EVACUATING → REMOVED.
 *   9. stm_sync_commit                          — persists REMOVED.
 *
 * **Recovery semantics (R19 + R22)**:
 * - Failure BEFORE step 1's pool mutation (wedged/RO guards, old not
 *   ONLINE, etc): nothing durable or in-RAM-mutated. Retry freely.
 * - Failure AT step 1 (`stm_pool_add_device_locked`): the mutation
 *   didn't take effect. Retry with the same or different args.
 * - Failure AT step 2a/2b (set_device_id / attach_alloc): step 1's
 *   add is rolled back via `replace_rollback_or_wedge`. Retry.
 * - Failure AT step 3 (first sync_commit): in-RAM roster has new
 *   slot at ONLINE with new_alloc attached; old_device_id still
 *   ONLINE; no durable progress.  **R22 resume path**: retry
 *   with the same `new_device` and `new_alloc` succeeds. The wrapper
 *   detects the UUID+alloc-identity match and skips steps 1+2a+2b.
 *   See the "Resume criterion" paragraph below for its semantics.
 *   That holds when step 3 fails before any uberblock lands. Step 3 is
 *   a roster change (stm_sync_commit): failing after one of its
 *   uberblock writes, it wedges the handle (STM_EWEDGED after); reopen
 *   (stm_sync_scan_roster decides whether the add was acknowledged),
 *   reattach, and re-invoke (OPEN-BUGS (ax)). Step 9 likewise; until the
 *   handle is closed, keep the old device's bdev open (step 9's commit
 *   writes it).
 * - Failure AFTER step 3 commit + BEFORE step 5 (EVACUATING durable):
 *   symmetric to step-3 failure — the wrapper still detects the
 *   added slot and retries from step 3.
 * - Failure AFTER step 5 (old is EVACUATING on disk): retry
 *   supported via the R19 EVACUATING-resume path. Re-invoke with
 *   same `old_device_id` + same `new_alloc`; the wrapper detects
 *   EVACUATING + already-attached alloc and resumes from step 6.
 * - Failure of a flush, at any step from 3 on: what it lost no later flush
 *   tells, so each retry on this handle fails STM_EIO at its next commit
 *   (stm_sync_commit; the claim keeps the new device from being taken out).
 *   Reopen and re-invoke.
 * - STM_EBUSY at step 6 after a reopen whose caller did not attach the
 *   old device's allocator: the old device cannot be shown drained, and
 *   nothing past step 5 is durable. Attach it (stm_sync_attach_alloc)
 *   and re-invoke, which resumes from step 6.
 *
 * **Resume criterion** (R22 P3-2 / P3-5 — clarifies the "retry with
 * same args" contract):
 *
 * The resume detection checks ONLY (a) UUID match and (b) alloc-
 * identity match against the attached slot. Other fields in
 * `new_device` (role, class_, state) and the `old_device_id` /
 * `redundancy_floor` arguments are NOT compared against the prior
 * failed call. Concretely:
 *
 * - Changing `new_device->role` / `class_` on retry: silently
 *   ignored (the step-1 add stamped role/class once; they persist
 *   in the roster and are not re-stamped on resume).
 * - Changing `old_device_id` on retry: the retry runs steps 4-9
 *   against the NEW old, not the one the prior failed call named.
 *   If the user mistypes `old_device_id`, the retry replaces a
 *   different device than originally intended.
 * - Changing `redundancy_floor`: used by step 4 (begin_evacuation);
 *   the retry uses the new value.
 *
 * Callers that need strict "retry replays exactly the prior call"
 * semantics must track their own retry cookie at the admin layer.
 * The wrapper's contract is: "given a new_alloc already attached
 * at an ONLINE slot, finish the replace as specified by the
 * current call's old_device_id + redundancy_floor."
 *
 * **Slot-0 refusal (R22 P3-1)**: the resume path refuses to target
 * slot 0 (the metadata primary). A caller whose `new_device->uuid`
 * happens to equal device 0's UUID and whose `new_alloc` equals
 * `s->allocs[0]` cannot use this function to drain data onto the
 * primary. Returns STM_EEXIST. Symmetric with
 * `stm_sync_attach_alloc`'s "primary is fixed" rule.
 *
 * **Concurrent-caller protection (P5-8 + R23 P1-1 / P2-3)**: the
 * partial in-RAM state across a failed step-3 (or step-5) and the
 * subsequent retry is protected by a per-pool replace-in-flight
 * claim.  While the claim is held on `new_slot`:
 *
 *   - Public pool mutators on `new_slot` refuse STM_EBUSY:
 *     `stm_pool_remove_device`, `stm_pool_begin_evacuation`,
 *     `stm_pool_finish_evacuation`, `stm_pool_fail_device`,
 *     `stm_pool_rejoin_device`.  `stm_pool_add_device` refuses
 *     while ANY claim is held.
 *   - The `_locked` pool variants bypass — replace's own internal
 *     ops use them, so the wrapper can proceed past its own
 *     guard.  The sync-layer safe wrappers
 *     (`stm_sync_remove_device`, `stm_sync_finish_evacuation`)
 *     also use `_locked` variants; callers MUST NOT invoke those
 *     on `new_slot` while a replace is in flight, or the partial
 *     state will be torn down behind the replace.
 *
 * Resume detection + claim acquisition are atomic under one
 * pool.wrlock + sync.lock CS (R23 P1-1), so a concurrent
 * `stm_sync_remove_device(new_slot)` cannot land between detection
 * and claim-set.  The claim persists across failed-call → retry
 * windows (idempotent same-slot reclaim on retry); released on full
 * success of step 9, or by the rollback of a failed step 2a/2b (which
 * wedges the sync when it cannot remove the new slot).
 *
 * **Alloc ownership after OK**: the OLD device's alloc (attached via
 * `stm_sync_attach_alloc` before this call) is detached on success
 * (via the internal `stm_sync_finish_evacuation`); the caller owns
 * it and MUST `stm_alloc_close` it before closing the old device's
 * bdev. The NEW device's alloc stays attached at `*out_new_device_id`
 * until the caller explicitly detaches (via another finish_evacuation)
 * or closes the sync handle.
 *
 * Slot semantics (caveat): `new_slot` is a NEW roster index, not a
 * reuse of `old_device_id`. `old_device_id` becomes a REMOVED
 * tombstone; `new_device`'s UUID occupies a fresh slot. For a true
 * "swap into old's slot" variant (ARCH §4.7.3 full intent), slot
 * reuse requires either burning the old UUID entirely or a dedicated
 * refactor — deferred.
 *
 * `*out_new_device_id` receives the new slot index (if non-NULL).
 *
 * Returns:
 *   STM_OK             — replacement complete + durable.
 *   STM_ENOTSUPPORTED  — old slot FAULTED (reconstruct path unimplemented)
 *                         or old_device_id == 0.
 *   STM_EINVAL         — shape / state errors.
 *   STM_EBUSY          -- another slot is EVACUATING; or, before the add,
 *                         a commit that failed waits for its retry (see
 *                         stm_sync_commit), or a roster change no commit
 *                         has acknowledged is pending: commit first.
 *   STM_ENOSPC         — roster at STM_POOL_DEVICES_MAX.
 *   STM_EEXIST         — new_device->uuid collides with roster.
 *   STM_EROFS          — RO pool.
 *   STM_EWEDGED        — sync handle wedged (either before call, or
 *                         wedged during this call because a rollback
 *                         itself failed; R19 P2-2).
 *   STM_ECORRUPT       — drain loop exceeded STM_REPLACE_DRAIN_MAX_STEPS
 *                         without converging (100M steps cap; R19 P2-5).
 */
STM_MUST_USE
stm_status stm_sync_replace_device_online(
    stm_sync *s, uint16_t old_device_id,
    const stm_pool_device *new_device,
    stm_alloc *new_alloc,
    size_t redundancy_floor,
    uint16_t *out_new_device_id);

/* ========================================================================= */
/* Per-dataset key management (P4-4c).                                        */
/* ========================================================================= */

/*
 * Maximum valid `dataset_id` for every sync-layer key API. Mirrors
 * the janus qid-path dataset field's 28-bit range so a pool created
 * via keyfile-only mode stays mountable via janus on a different
 * host. Values above this are refused STM_ERANGE at the FS boundary.
 */
#define STM_SYNC_DATASET_ID_MAX   UINT64_C(0x0FFFFFFF)

/*
 * Add a new dataset with a freshly-generated DEK. Inserts
 * (dataset_id, key_id=0, CURRENT) into the key-schema sub-tree and
 * stashes the plaintext DEK in the in-RAM map.
 *
 * Exactly one of {wk, janus} must be non-NULL (mirrors stm_sync_open).
 * For the keyfile path, `stm_sync` uses libsodium CSPRNG to generate
 * the DEK and `stm_hybrid_wrap` to produce the wrapped blob. For the
 * janus path, the daemon's CSPRNG is the DEK source and the backend's
 * wrap fn produces the wrapped blob; see `stm_janus_client_rotate`.
 *
 * `dataset_id == 0` is reserved for the pool's metadata key and is
 * refused here (STM_EINVAL). The metadata key is installed by
 * `stm_sync_create` during formatting.
 *
 * Returns STM_EEXIST if a CURRENT entry already exists for
 * `dataset_id` (use `stm_sync_rotate_dataset_key` to advance key_id).
 * STM_ENOSPC, with nothing changed, when the schema is full.
 */
STM_MUST_USE
stm_status stm_sync_add_dataset_key(stm_sync *s,
                                      uint64_t dataset_id,
                                      const stm_hybrid_keys *wk,
                                      struct stm_janus_client *janus,
                                      uint64_t *out_new_key_id);

/*
 * Rotate a dataset's key (ARCH §7.7.2). Generates a new DEK, wraps
 * it, and atomically inserts (dataset_id, new_key_id, CURRENT) +
 * retires the existing CURRENT entry in one schema mutation. The
 * change becomes durable on the next `stm_sync_commit`.
 *
 * Exactly one of {wk, janus} must be non-NULL.
 *
 * `dataset_id == 0` (pool metadata key) is refused — rotating it
 * would leave existing metadata nodes un-decryptable. Metadata-key
 * rotation (with an accompanying re-encrypt sweep) is future work.
 *
 * The old DEK stays resident in the sync handle's RAM so readers of
 * data encrypted under it can still decrypt. It is removed only by
 * `stm_sync_keyschema_sweep` (RETIRED → PRUNING → deleted).
 *
 * A dataset whose CURRENT key is user-sealed (STM_KS_WRAPPER_CORVUS) is
 * refused with STM_ENOTSUPPORTED: this path wraps with wk or janus, which
 * would take the new key out of its user's seal.
 *
 * It grows the key schema by one entry. An fs op that calls this claims
 * that first (stm_sync_store_growth's `keys`), as the dataset creates do;
 * none does yet. STM_ENOSPC, with nothing changed, when the schema is full.
 *
 * On success, `*out_new_key_id` and `*out_old_key_id` are populated.
 */
STM_MUST_USE
stm_status stm_sync_rotate_dataset_key(stm_sync *s,
                                         uint64_t dataset_id,
                                         const stm_hybrid_keys *wk,
                                         struct stm_janus_client *janus,
                                         uint64_t *out_new_key_id,
                                         uint64_t *out_old_key_id);

/*
 * Whether `dataset_id`'s CURRENT key is sealed by its user (corvus,
 * STM_KS_WRAPPER_CORVUS): `*out_sealed` is true if so, false for any other
 * wrapper and for a dataset with no CURRENT key. A dataset with a slot in
 * the DEK map is answered from its first slot's class, lock-free (a short
 * EBR pin, so the caller must hold none); any other takes s->lock and asks
 * the keyschema. A dataset's keys share one class, except in a pool where
 * a library caller rotated a user-sealed dataset's key under the pool's
 * wrapper before rotation refused that: there an older key's slot may
 * answer true for a CURRENT key that is not sealed, which errs toward
 * refusing. Returns STM_EINVAL on
 * NULL, or the keyschema's error (STM_ECORRUPT for two CURRENT keys).
 */
STM_MUST_USE
stm_status stm_sync_dataset_key_user_sealed(stm_sync *s, uint64_t dataset_id,
                                            bool *out_sealed);

/*
 * Whether `dataset_id` is LOCKED: its CURRENT key is sealed by its user
 * and no session has installed it (the mount had no token for it, or
 * stm_sync_evict_dek took it out). False for every other dataset, a
 * dataset with no key included. Lock-free (a short EBR pin over the
 * published DEK map), so the caller must hold no EBR pin; a thread with
 * no EBR handle takes s->lock instead.
 */
bool stm_sync_dataset_locked(stm_sync *s, uint64_t dataset_id);

/*
 * Whether `dataset_id` is DAMAGED: its live tree failed its check at
 * this mount (stm_extent_index_mount_validate's extent sweep, or a
 * read-write open's bootstrap reconcile, which walks every node), so the
 * pool mounted without it and every read or write of its tree refuses
 * STM_ECORRUPT. Fixed for the sync's life; lock-free.
 * stm_sync_dataset_damaged_why answers the status its walk met (STM_EIO
 * for a read the device failed; STM_OK for a dataset that is whole);
 * stm_sync_damaged_count answers how many there are.
 */
bool       stm_sync_dataset_damaged(stm_sync *s, uint64_t dataset_id);
stm_status stm_sync_dataset_damaged_why(stm_sync *s, uint64_t dataset_id);
size_t     stm_sync_damaged_count(stm_sync *s);

/*
 * What this open found that contradicts itself (stm_extent_index_mount_validate).
 * Only an open for which no device takes writes goes on over that, so for any
 * other, and for a sound pool, every count is 0. Written before the open
 * returns and never after: no lock. NULL for a NULL `s`.
 */
const stm_extent_conflicts *stm_sync_conflicts(const stm_sync *s);

/*
 * Whether the tree of snapshot `snap` may be made a live one: beside all of them, as a clone's,
 * or `instead` of its dataset's own, as a rollback does. STM_ECORRUPT where
 *   - the next mount that writes would refuse the pool with it (stm_extent_index_validate_with);
 *   - it names a block that no allocator holds, or only for a shorter write: the next write
 *     might be given that; or a chunk that is not there;
 *   - a block of it is on a list, which frees it one day, and not because the last live record
 *     of that write went after the capture. Those that the rollback itself takes are not asked:
 *     it frees nothing that this tree names.
 * The blocks of the devices that a mount asks are asked, but for those of the tree's own nodes,
 * which a mount takes back. Other statuses as stm_extent_index_validate_with; STM_EINVAL for a
 * NULL argument. Nothing changes, but that a node of the lists that fails two readings is left
 * out from then on. The caller lets no writer in, and holds no lock of `s`.
 */
STM_MUST_USE
stm_status stm_sync_may_go_live(stm_sync *s, const stm_snapshot_entry *snap, bool instead);

/*
 * How this open's bootstrap reconcile ended: STM_OK it swept the
 * metadata nodes no tree holds; STM_EROFS it did not run (read-only);
 * any other status is why the pass stopped, and nothing was swept. Until
 * an open completes it, the nodes each mount's last commit freed (open
 * rebuilds no pending free), crash orphans, and the node-list frees of
 * every snapshot delete and rollback stay allocated. Fixed for the
 * sync's life.
 */
stm_status stm_sync_reconcile_status(stm_sync *s);

/*
 * A count of the evicts (stm_sync_evict_dek) that have taken a key out of
 * the DEK map since the mount. Lock-free. With
 * stm_sync_dataset_evicted_since, a holder of keys it copied out can tell
 * whether a logout came after the copy, even if a login followed it.
 */
uint64_t stm_sync_dek_evict_seq(stm_sync *s);

/*
 * Whether `dataset_id` is locked, or an evict has taken its key out of the
 * map after stm_sync_dek_evict_seq read `seq`. Lock-free, as
 * stm_sync_dataset_locked, and the caller must hold no EBR pin. An evict
 * publishes the map that shows it before it moves the count, so a reader
 * that reads the count and then asks the lock misses no evict: one whose
 * count it read shows the dataset locked, one after moves the count past
 * `seq`.
 */
bool stm_sync_dataset_evicted_since(stm_sync *s, uint64_t dataset_id,
                                    uint64_t seq);

/*
 * Whether `dataset_id` holds any COLD extent: stm_extent_ds_has_cold on the
 * sync's extent index, which takes no lock (not s->lock either), so a
 * commit or an extent writer never waits for it. Returns STM_EINVAL on NULL
 * or dataset 0, or the extent index's error.
 */
STM_MUST_USE
stm_status stm_sync_dataset_has_cold(stm_sync *s, uint64_t dataset_id,
                                     bool *out_has);

/*
 * TLY-A3-keyslot-wrap: add a new dataset's key via the corvus WRAP
 * verb — the provisioning-time counterpart of stm_sync_add_dataset_key
 * for a corvus-encrypted dataset.
 *
 * Like stm_sync_add_dataset_key this is strictly "new dataset": it
 * refuses (STM_EEXIST) if `dataset_id` already has any keyschema
 * entry. Use stm_sync_rotate_dataset_key for an existing dataset.
 *
 * Flow: generate a fresh 32-byte DEK (CSPRNG) -> stm_corvus_wrap seals
 * it into an opaque envelope bound (AEAD-AD) to `corvus_dataset_path`
 * -> the envelope is stored as the dataset's CURRENT keyschema slot
 * tagged STM_KS_WRAPPER_CORVUS with the path recorded -> the plaintext
 * DEK is installed into the in-RAM DEK map so the dataset is
 * immediately usable. The schema change becomes durable on the next
 * stm_sync_commit.
 *
 * `corvus_dataset_path` is corvus's stable AEAD-AD-bound identity for
 * the dataset (STRATUM-API-V1.md §5.10) — REQUIRED, non-NULL, length
 * 1..STM_KEYSCHEMA_CORVUS_PATH_MAX (255), and content-validated:
 * control bytes (< 0x20, == 0x7F) and embedded NUL are refused
 * (R148 P2-2). It is recorded verbatim in the slot so a later mount
 * sends corvus the same binding (key_schema.tla::UnwrapUsesWrapBinding).
 *
 * `corvus` carries the corvus socket path + session token + transport
 * budget (same struct the mount path uses). The token is BORROWED —
 * kept valid only for the duration of the call. Both `corvus` and
 * `corvus->session_token` MUST be non-NULL (a WRAP needs a token).
 *
 * `dataset_id == 0` (pool metadata key) is refused (STM_EINVAL).
 *
 * On success `*out_new_key_id` is set to 0 (a dataset's first key).
 * Returns STM_EINVAL on NULL / out-of-range path / missing token,
 * STM_ERANGE if `dataset_id` exceeds the janus qid cap, STM_EEXIST if
 * a slot already exists, STM_ENOSPC if the schema is full, STM_EWEDGED / STM_EROFS on a non-writable
 * handle, STM_ECORVUS* / STM_EBACKEND / STM_EPROTOCOL if the corvus
 * WRAP fails, or a keyschema-layer error.
 */
STM_MUST_USE
stm_status stm_sync_add_dataset_key_corvus(stm_sync *s,
                                             uint64_t dataset_id,
                                             const char *corvus_dataset_path,
                                             size_t corvus_dataset_path_len,
                                             const stm_corvus_mount_cfg *corvus,
                                             uint64_t *out_new_key_id);

/*
 * Sweep every RETIRED key for `dataset_id`, transitioning each
 * through PRUNING and deleting it. In-RAM DEKs for the pruned entries
 * are wiped. Phase 4 has no extent layer referencing these keys, so
 * the sweep is always safe; Phase 6's extent manager will own the
 * refcount check before calling this API.
 *
 * On success, `*out_pruned_count` is set to the number of retired
 * keys pruned. STM_OK on empty sweeps (no retired entries — result
 * is idempotent).
 *
 * Like rotate/add, the on-disk change lands on the next commit.
 */
STM_MUST_USE
stm_status stm_sync_keyschema_sweep(stm_sync *s,
                                      uint64_t dataset_id,
                                      size_t *out_pruned_count);

/* How many keys `dataset_id` has, whatever their state: what a purge deletes. */
uint64_t stm_sync_dataset_key_count(stm_sync *s, uint64_t dataset_id);

/*
 * Delete every key of `dataset_id`, whatever its state, and wipe each
 * in-RAM DEK: the dataset is being destroyed and nothing names them
 * (stm_keyschema_purge_dataset). A DEK not in RAM (a locked dataset's)
 * has nothing to wipe. The decrypted-extent cache is drained. Refuses
 * STM_EWEDGED / STM_EROFS, and STM_ENOMEM, before anything changes; past
 * the first change it cannot fail. `*out_purged` (may be NULL) counts the
 * keys. Lands on the next commit.
 */
STM_MUST_USE
stm_status stm_sync_purge_dataset_keys(stm_sync *s, uint64_t dataset_id,
                                       size_t *out_purged);

/* A HOT replica a record names, with the record's gen. */
typedef struct {
    uint64_t paddr;
    uint64_t gen;
} stm_sync_hot_ref;

/* What stm_sync_drop_dataset_records did; a failed drop leaks its block. */
typedef struct {
    uint64_t hot_dropped, hot_failed;
    uint64_t cold_dropped, cold_failed;
} stm_sync_drop_report;

/*
 * Let go of each record of `dataset_id`'s tree a dataset destroy found,
 * exactly as an overwrite lets go of the records it replaces: each HOT
 * replica through the allocator's count rules and each COLD record's CAS
 * reference through the snapshot routing, so a clone's record of a block
 * its origin snapshot holds spends nothing. The dataset must still be
 * PRESENT: the routing reads its origin from its entry. Every free is
 * pending at the current gen. A drop that fails is counted and leaks its
 * block; the rest go on. Refuses STM_EWEDGED / STM_EROFS / STM_EINVAL
 * before anything. `out` non-NULL.
 */
STM_MUST_USE
stm_status stm_sync_drop_dataset_records(stm_sync *s, uint64_t dataset_id,
                                         const stm_sync_hot_ref *hot,
                                         size_t n_hot,
                                         const stm_extent_cold_ref *cold,
                                         size_t n_cold,
                                         stm_sync_drop_report *out);

/*
 * Look up a DEK by (dataset_id, key_id). Copies 32 bytes into
 * `out_dek`. Returns STM_ENOENT if the key is not present in the
 * in-RAM map (never generated, never unwrapped, or swept away).
 *
 * Primarily used by tests and by the extent layer (Phase 6) to pick
 * the right DEK for reads of extents that carry the key_id in their
 * AD struct.
 */
/*
 * As stm_sync_get_dek, but tells why a key is not in RAM: a dataset's
 * CURRENT key (a locked dataset's, until its DEK is installed) answers
 * STM_ELOCKED; any other key the keyschema has (a RETIRED one the mount
 * could not unwrap) STM_ECORRUPT; STM_ENOENT only for a key the pool does
 * not have. Takes s->lock.
 */
STM_MUST_USE
stm_status stm_sync_get_dek_or_locked(const stm_sync *s,
                                      uint64_t dataset_id, uint64_t key_id,
                                      uint8_t out_dek[32]);

STM_MUST_USE
stm_status stm_sync_get_dek(const stm_sync *s,
                              uint64_t dataset_id, uint64_t key_id,
                              uint8_t out_dek[32]);

/*
 * Number of slots in the in-RAM DEK map (across all datasets +
 * key_ids), a LOCKED dataset's keyless slot included. Tests use this
 * to confirm rotations add and sweeps remove the expected counts.
 */
size_t stm_sync_dek_count(const stm_sync *s);

/*
 * TLY-A5b deferred-unwrap runtime DEK install / evict (per-user
 * encrypted home). After stm_sync_open soft-skips a corvus-sealed
 * dataset (mounted present-but-LOCKED because no session token was
 * held), the long-lived coordinator installs the dataset's DEK at
 * runtime when the owning user logs in, and evicts it at logout.
 *
 * stm_sync_install_dek resolves the dataset's CURRENT corvus keyslot,
 * UNWRAPs it over the corvus key agent with the caller-supplied session
 * token (the login-forwarded bearer credential -- the socket comes from
 * `corvus` because stm_sync does not retain the mount cfg), and installs
 * the plaintext DEK into the in-RAM map. The keyslot already exists, so
 * nothing durable changes (no commit). An already-installed dataset still
 * requires UNWRAP and constant-time equality with its live DEK; a bad proof
 * or mismatched key leaves the live key unchanged. CORVUS-only: STM_EINVAL
 * on a keyfile/janus dataset (those resolve only at mount). STM_ENOENT
 * if the dataset has no CURRENT keyslot; the typed corvus errors
 * (STM_ECORVUSAUTH / STM_ECORVUSPERM / ...) on an UNWRAP rejection.
 *
 * stm_sync_evict_dek takes the dataset's DEK out of reach, returning it to
 * the LOCKED posture (a subsequent read/write yields STM_ELOCKED, and
 * stm_sync_dataset_locked answers true). Its bytes and the cached cleartext
 * are retired, and wiped when the caller has seen to that behind its locks
 * (stm_ebr_settle), as stm_fs_evict_dek does. STM_ENOMEM leaves the key
 * installed, and retires the cleartext all the same. Idempotent
 * (already-evicted -> STM_OK); CORVUS-only
 * (evicting a local dataset's DEK would leave it permanently unreadable
 * -- no runtime re-install path exists for the keyfile/janus sources).
 */
STM_MUST_USE
stm_status stm_sync_install_dek(stm_sync *s, uint64_t dataset_id,
                                  const stm_corvus_mount_cfg *corvus);
STM_MUST_USE
stm_status stm_sync_evict_dek(stm_sync *s, uint64_t dataset_id);

/* Forward decls for index accessors below. */
struct stm_dataset_index;  typedef struct stm_dataset_index  stm_dataset_index;
struct stm_snapshot_index; typedef struct stm_snapshot_index stm_snapshot_index;

/*
 * P6-persist: borrowed handles on the sync-owned dataset + snapshot
 * indices. Lifetime is the sync handle's — caller MUST NOT close them.
 * Both are non-NULL post-sync_create / post-sync_open.
 *
 * The dataset index always has the root dataset (id=1) populated (fresh
 * pool: from sync_create's seed; mounted pool: from on-disk via
 * stm_dataset_index_load).  The snapshot index is empty on a fresh
 * pool, populated from on-disk on a mounted pool.
 *
 * Mutations made on these indices between sync_open and sync_close
 * persist on the next sync_commit (which calls _commit on each handle).
 *
 * **Concurrency contract (R31 P1-1):** the dataset/snapshot indices
 * have their own internal mutexes; their public mutators are
 * thread-safe with respect to each other. They are NOT, however,
 * coordinated with stm_sync's internal commit/retry state machine.
 * A caller that mutates an index while stm_sync_commit is in flight,
 * or between consecutive stm_sync_commit calls that retry on
 * STM_EQUORUM, can introduce content divergence at the same target_gen
 * across devices, violating quorum.tla::ContentQuorumAtGen. Pattern
 * to follow: serialize index mutations against commit at the
 * application layer (e.g., a single "fs writer" thread that owns the
 * sync handle), or quiesce all mutators before invoking
 * stm_sync_commit and until it returns success (or the operator
 * abandons after STM_EQUORUM). Internal Stratum modules (alloc,
 * keyschema) avoid this hazard by mutating only through stm_sync
 * APIs that take s->lock; dataset/snapshot mutations bypass s->lock.
 */
stm_dataset_index  *stm_sync_dataset_index(stm_sync *s);
stm_snapshot_index *stm_sync_snapshot_index(stm_sync *s);

/*
 * P7-3: extent-index handle. Same lifetime + thread-safety contract
 * as the dataset / snapshot accessors above.
 */
struct stm_extent_index;
typedef struct stm_extent_index stm_extent_index;
stm_extent_index *stm_sync_extent_index(stm_sync *s);

/*
 * P7-15: repair-log index handle. Same lifetime + thread-safety
 * contract as the other index accessors above. Production callers
 * never emit directly — entries are appended by the scrub β
 * verify-callback (`sync_scrub_verify_cb`) on every successful
 * Phase-3 rewrite. Tests can reach the handle to inspect the in-
 * RAM list or drive `stm_repair_log_index_emit` synthetically;
 * any emit persists on the next `stm_sync_commit`.
 */
struct stm_repair_log_index;
typedef struct stm_repair_log_index stm_repair_log_index;
stm_repair_log_index *stm_sync_repair_log_index(stm_sync *s);

/*
 * P7-CAS: CAS-tier index handle. Same lifetime + thread-safety contract
 * as the other index accessors above. The CAS index is owned by sync
 * and persists across commits via the lifecycle wiring; migration /
 * rehydration paths (the future P7-CAS-2 chunk) will operate on it
 * via the higher-level stm_sync_migrate_to_cold / _rehydrate APIs.
 */
struct stm_cas_index;
typedef struct stm_cas_index stm_cas_index;
stm_cas_index *stm_sync_cas_index(stm_sync *s);

/*
 * P8-POSIX-1b: per-pool inode index handle. Same lifetime + thread-
 * safety contract as the other index accessors above. The inode
 * index is owned by sync and persists across commits via the
 * lifecycle wiring (set_storage / set_crypt_ctx in sync_create,
 * load_at on mount, commit + UB stamping in sync_commit). Higher-
 * level POSIX-surface APIs (P8-POSIX-2 dirent layer + downstream
 * chunks) operate on it via fs.c wrappers; tests reach it directly
 * to roundtrip persistence + verify the sync-layer wiring.
 */
struct stm_inode_index;
typedef struct stm_inode_index stm_inode_index;
stm_inode_index *stm_sync_inode_index(stm_sync *s);

/*
 * P8-POSIX-2: per-pool dirent index handle. Same lifetime + thread-
 * safety contract as the other index accessors above. The dirent
 * index is owned by sync and persists across commits via the
 * lifecycle wiring (set_storage / set_crypt_ctx in sync_create,
 * load_at on mount, commit + UB stamping in sync_commit). Higher-
 * level POSIX-surface APIs (P8-POSIX-2b fs wrappers + downstream
 * chunks) operate on it via fs.c wrappers; tests reach it directly
 * to roundtrip persistence + verify the sync-layer wiring.
 */
struct stm_dirent_index;
typedef struct stm_dirent_index stm_dirent_index;
stm_dirent_index *stm_sync_dirent_index(stm_sync *s);

/*
 * #343: decrypted-extent cache statistics (read-only introspection). A read
 * that hits the cache serves the slice with no disk read + no AEAD decrypt;
 * a miss decrypts the whole covering extent (the slice is memcpy'd, the
 * plaintext cached). `out_hits` / `out_misses` are the lifetime read-slice
 * counts; `out_cached_bytes` is the resident plaintext the cache currently
 * pins (bounded by the 128 MiB ceiling). Any out-param may be NULL. Snapshot
 * is taken under s->lock. This is the supported observability path (the
 * STM_DCACHE_STATS periodic stderr line is a compile-time dev convenience).
 */
void stm_sync_dcache_stats(stm_sync *s, uint64_t *out_hits,
                           uint64_t *out_misses, size_t *out_cached_bytes);

/*
 * P8-POSIX-6: per-pool xattr index handle. Same lifetime + thread-
 * safety contract as the other index accessors above. The xattr index
 * is owned by sync and persists across commits via the lifecycle
 * wiring (set_storage / set_crypt_ctx in sync_create, load_at on
 * mount, commit + UB stamping in sync_commit). The fs APIs
 * stm_fs_setxattr / _getxattr / _listxattr / _removexattr operate on
 * it via fs.c wrappers; tests reach it directly to roundtrip
 * persistence + verify the sync-layer wiring.
 */
struct stm_xattr_index;
typedef struct stm_xattr_index stm_xattr_index;
stm_xattr_index *stm_sync_xattr_index(stm_sync *s);

/*
 * P7-CAS-5: trigger one CAS auto-GC sweep cycle out-of-band from
 * `stm_sync_commit`. Takes `sync->lock` internally; safe to call
 * from any context that does NOT already hold sync->lock (notably:
 * scrub orchestrators, periodic timers, manual-trigger fs-level
 * APIs).
 *
 * The sweep walks the cas-index for refcount=0 entries and reclaims
 * them via the same two-phase shape `stm_sync_commit` uses (cas_gc
 * first → alloc_free per paddr; FAULTED/REMOVED-device skip;
 * STM_EBUSY/ENOENT skip-clean on concurrent ref/gc). Reclaimed
 * paddrs go to PENDING with `free_gen = s->current_gen` (the
 * NEXT-target gen — sync_commit advances current_gen to target+2
 * post-commit, so between commits this reads as the next commit's
 * target). The alloc-tree sweep predicate is
 * `free_gen < committed_gen`; with free_gen = NEXT_target and the
 * next commit at committed_gen = NEXT_target, the predicate is
 * false → entries persist. The commit AFTER that
 * (`committed_gen = NEXT_target + 2`) satisfies the predicate and
 * reclaims them. Same delay-by-one-cycle cadence as the in-commit
 * invocation.
 *
 * Use cases:
 *   - Scrub-driver orchestrators that interleave `stm_scrub_step`
 *     with cas-gc so cold-tier reclamation keeps pace with scrub
 *     passes (the natural place for periodic invocation).
 *   - Manual triggers from a `/ctl/.../cas-gc` admin path.
 *   - Test harnesses that want to exercise sweep behavior without
 *     waiting for a sync_commit.
 *
 * Returns:
 *   STM_OK         — sweep ran (possibly with zero entries).
 *   STM_EWEDGED    — fs is wedged; sweep refused.
 *   STM_EROFS      — fs is read-only; sweep refused (CAS GC
 *                    mutates alloc state which is RW-only).
 *   STM_EINVAL     — NULL `s`.
 *   other          — first per-tuple non-OK status (idempotent
 *                    retry: re-call to resume after transient
 *                    failures).
 *
 * Spec: cas.tla::GC (atomic remove-and-mark-freed). The semantics
 * are identical whether invoked from `stm_sync_commit` or from
 * this entry point — the cas_idx.lock per-call serialization
 * ensures no race window between observation of refcount=0 and
 * entry removal.
 */
STM_MUST_USE
stm_status stm_sync_cas_gc_sweep(stm_sync *s);

/* Forward decl for stm_sync_scrub_install_production_cb below. The
 * full type lives in <stratum/scrub.h>; including it here would create
 * a cycle (scrub.h includes types.h which already pulls sync's deps).
 */
struct stm_scrub;
typedef struct stm_scrub stm_scrub;

/*
 * P7-CAS-6: scrub-orchestrator wrapper. Drives one `stm_scrub_step`
 * call and, if the step transitions the scrub state from RUNNING to
 * COMPLETED, fires `stm_sync_cas_gc_sweep(s)` to reclaim refcount=0
 * CAS entries accumulated during the just-finished pass. This keeps
 * cold-tier reclamation in pace with scrub passes — the natural
 * cadence for an orchestrator that already drives scrub.
 *
 * Semantics:
 *   - Pre-step: capture scrub state via `stm_scrub_status_get`.
 *   - Call `stm_scrub_step(sc)`. Return its status if non-OK; the
 *     sweep is NOT fired in that case (scrub failure is the
 *     load-bearing signal).
 *   - Post-step: capture state again. If pre==RUNNING and
 *     post==COMPLETED, the pass just finished — fire the sweep.
 *   - The sweep's status is reported via `*out_cas_gc_err` (best-
 *     effort: a sweep error doesn't promote to the wrapper's return
 *     value, since the scrub step itself succeeded). Pass NULL to
 *     suppress.
 *
 * Lock posture: each underlying call takes its own locks
 * sequentially; no nested holding. `stm_scrub_step` takes
 * `sc->lock + pool->rdlock`; `stm_scrub_status_get` takes only
 * its copy's leaf lock; `stm_sync_cas_gc_sweep` takes
 * `pool.rdlock + sync.lock`. All released between calls — no
 * lock-graph cycle.
 *
 * **Concurrency posture (R57 P3-1+P3-2 closed by P7-CAS-15)**:
 * the wrapper is robust to concurrent `stm_scrub_start` /
 * `stm_scrub_pause` / `stm_scrub_reset` calls on `sc` from other
 * threads. The transition detection uses the sticky completion-
 * signal bit (`stm_scrub_consume_completion_signal`): the bit is
 * set by `stm_scrub_step` at the cursor-drained transition under
 * `sc->lock`, and start/pause/resume/reset deliberately do not
 * touch it. The wrapper's consume call atomically reads + clears
 * the bit, so a transition during step-N's invocation always
 * fires the sweep on the immediately-following consume regardless
 * of intervening state mutations. The pre-P7-CAS-15 wrapper used
 * a before/after status_get comparison which was vulnerable to
 * the race the sticky bit closes.
 *
 * Returns:
 *   STM_OK     — step ran (possibly with sweep also firing); check
 *                `*out_cas_gc_err` for sweep status.
 *   STM_EINVAL — NULL `s` or `sc`. `*out_cas_gc_err` is set to
 *                STM_OK before the NULL check (uniform contract:
 *                the out-param always reflects "no sweep error"
 *                when the wrapper returns; on STM_EINVAL the
 *                wrapper hasn't run, so STM_OK is the right
 *                placeholder).
 *   other      — passthrough from `stm_scrub_step` or
 *                `stm_scrub_status_get`. Sweep not fired.
 *
 * Use cases:
 *   - Production scrub-runner orchestrators (the main use case).
 *   - Test harnesses that want to drive a scrub pass and observe
 *     CAS reclamation in lockstep.
 *
 * Direct callers of `stm_scrub_step` who don't want the auto-sweep
 * behavior can continue to use `stm_scrub_step` directly + invoke
 * `stm_sync_cas_gc_sweep` on their own cadence.
 */
STM_MUST_USE
stm_status stm_sync_scrub_step_with_cas_gc(stm_sync *s, stm_scrub *sc,
                                              stm_status *out_cas_gc_err);

/*
 * P7-4: POSIX-shape extent write/read with full COW routing.
 *
 * `stm_sync_write_extent` reserves blocks for a fresh extent,
 * AEAD-encrypts the plaintext, writes ciphertext+tag to disk,
 * inserts the extent record, and routes any dropped paddrs through
 * the snapshot index, which frees each or gives it an entry (extent.tla::
 * Overwrite + dead_tree.tla::Drop + allocator.tla::Free).
 *
 * `stm_sync_read_extent` looks up the extent covering `off`, reads
 * ciphertext+tag, AEAD-decrypts, and copies the bytes from `off` to the
 * extent's end, at most `len`. At a hole it answers zeros from `off` to
 * the next extent's start, at most `len` (all of `len` past the last
 * extent). So one call answers one extent's bytes or one hole's, and a
 * caller that wants `len` reads on from `off + *out_read`.
 *
 * The write's constraints (P7-4; cap lifted at P7-CAS-16):
 *   - len > 0, multiple of 4 KiB, ≤ STM_FS_RECORDSIZE_MAX (8 MiB
 *     since UB v23; 128 KiB at v22 and earlier).
 *   - off must be 4 KiB aligned.
 * The read takes any off and len (len == 0 answers no bytes): a record
 * off the 4 KiB grid, which a pool that received one before the receive
 * refused them may hold, reads whole.
 *
 * The write's replicas, as many as the redundancy profile asks or as
 * there are, go to the first slots, ascending, holding an allocator and
 * a device; so does a chunk migrated cold. A slot that left the pool
 * takes none (OPEN-BUGS (be)); one FAULTED or EVACUATING while its device
 * is present still does (OPEN-BUGS (ao)).
 *
 * P7-10: encryption uses the dataset's CURRENT DEK from the
 * keyschema. The write path resolves (key_id, DEK) for `dataset_id`
 * via the in-RAM DEK map (populated at sync_open by the unwrap iter
 * + sync_create's auto-install of root and pool DEKs); encrypts
 * under the DEK; stamps key_id on the extent record. Read path
 * looks up DEK by the extent's stamped key_id, so RETIRED keys
 * still decrypt their original extents. Pre-P7-10 used the per-
 * pool `metadata_key` for every dataset's data; the new behaviour
 * gives proper key isolation + enables key rotation. Datasets
 * whose CURRENT DEK is missing (caller forgot to call
 * stm_sync_add_dataset_key on a non-root dataset) get STM_ENOENT
 * from write_extent. A CURRENT key the keyschema has and the RAM map
 * lacks (a locked dataset, until its DEK is installed) answers
 * STM_ELOCKED, from write_extent and the read paths alike: the live and
 * the snapshot read refuse a locked dataset whole, a COLD extent and a
 * hole included. A read of a record whose RETIRED key the mount could
 * not unwrap answers STM_ECORRUPT.
 *
 * An index change that fails part way (a record the extent overlaps
 * not deleted, or a replaced block's drop failing) wedges the handle
 * and answers STM_EWEDGED; the blocks the index names stay allocated.
 *
 * A write that no free run can hold is written in pieces, each on its
 * own run (the longest that fits, halving down to one 4 KiB block of
 * data), which replace the old records in one index step
 * (stm_extent_overwrite_pieces): a fragmented pool with the blocks free
 * answers STM_ENOSPC only when the pieces do not fit either. Each extra
 * piece costs its own tag block.
 *
 * Thread safety: the write is serialized by sync's internal mutex. The
 * read (RC-2) holds no sync lock on its common path; with no EBR handle
 * or no extent index it reads under that mutex. Composes with
 * sync_commit's idempotent persistence — every commit captures all
 * writes since the prior commit.
 */
STM_MUST_USE
stm_status stm_sync_write_extent(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                                    uint64_t off, const void *buf, size_t len);

STM_MUST_USE
stm_status stm_sync_read_extent(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                                   uint64_t off, void *buf, size_t len,
                                   size_t *out_read);

/*
 * As stm_sync_read_extent; on a failure, *out_record_bad (when non-NULL)
 * says whether it is the record's own: no replica gave its bytes on the
 * second of two reads of each (they failed their check, or a sector
 * answered STM_EIO on a device that still reads its labels, or the
 * replica's device is gone from the pool), its content entry is gone or
 * does not match it, or the key it names is missing (to this mount: a
 * session-token mount may hold a key a keyfile mount lacks). A failure of
 * the pool's metadata (an index or content-index node), a device error
 * other than EIO on the second pass, EIO from a device that reads none of
 * its labels, or a locked dataset leaves it false. With out_record_bad
 * NULL each replica is read once; with it a failing replica is read twice,
 * under s->lock on the locked path, and an EIO on the second read costs up
 * to four more reads (each label's mirror slot until one answers), under
 * s->lock too: on a device in error recovery each can take seconds. On a
 * buffered backend (the host page cache; a QEMU drive with
 * cache=writeback) that probe can be answered from the cache while the
 * reads that reach the device fail, so an outage there can drop a run. A
 * covering write's drain drops its run only on such a failure (fs).
 */
STM_MUST_USE
stm_status stm_sync_read_extent_ex(stm_sync *s, uint64_t dataset_id,
                                   uint64_t ino, uint64_t off, void *buf,
                                   size_t len, size_t *out_read,
                                   bool *out_record_bad);

/*
 * 9.7-impl-5b: snap-view EXTENT-mode file content read.
 *
 * Looks up the EXTENT record covering `(ino, off)` inside the FROZEN
 * tree at `(root_paddr, root_gen, root_csum)`, AEAD-decrypts the
 * extent under the SAME HOT-path / COLD-path code path the live
 * `stm_sync_read_extent` uses, and copies the requested slice to
 * `buf`. The lookup-vs-decrypt split shares the decrypt body with
 * the live read (a single AEAD path; no second AEAD implementation
 * to keep in sync with the write side).
 *
 * The throwaway-engine open + Merkle/AEAD-AD validation are the
 * cross-dataset / tampering / wrong-gen defenses; passing the wrong
 * `dataset_id` (the AEAD-AD's tree-id binding) is structurally
 * refused at the engine open layer with STM_EBADTAG.
 *
 * As the live read, one call answers one extent's bytes or one hole's:
 * at a hole (no extent at this `(ino, off)` in the frozen tree) STM_OK
 * with zeros from `off` to the frozen tree's next extent of the inode,
 * at most `len`; at an extent, its bytes from `off` to its end.
 *
 * The COLD promote-read-hit bump that the live read path uses is
 * intentionally OMITTED: snap views are frozen, and the heuristic
 * counts dirty the LIVE extent_idx — meaningless for a frozen
 * snapshot view (R167 P3-3 doctrine carry).
 *
 * As the live read, it takes any off.
 *
 * `len == 0` is permitted and returns STM_OK with `*out_read = 0`.
 *
 * An all-zero (paddr, gen) triple is the "empty dataset" sentinel —
 * returns STM_OK with `*out_read = len` and the buffer zero-filled.
 *
 * Returns STM_EINVAL on NULL s / NULL buf / NULL out_read /
 * NULL root_csum / dataset_id == 0 / ino == 0,
 * STM_EWEDGED when the sync is wedged, STM_ECORRUPT / STM_EBADTAG
 * on a value-decode / AEAD / Merkle failure, device errors
 * otherwise.
 *
 * Thread safety: as the live read (RC-2), it holds no sync lock on its
 * common path, and the frozen-tree lookup holds no lock across its walk:
 * the caller keeps the snapshot from its delete for the call (fs_read
 * holds fs->global SH). With no EBR handle or no extent index it reads
 * under sync's internal mutex.
 */
STM_MUST_USE
stm_status stm_sync_read_extent_at_snap(stm_sync *s, uint64_t dataset_id,
                                           uint64_t root_paddr,
                                           uint64_t root_gen,
                                           const uint8_t root_csum[32],
                                           uint64_t ino, uint64_t off,
                                           void *buf, size_t len,
                                           size_t *out_read);

/*
 * P7-9: POSIX-shape truncate. Shrinks (dataset_id, ino) to `new_size`
 * bytes.
 *
 * new_size here is `size` rounded up to a block. Drops every live extent
 * whose `off >= new_size`. If exactly one extent crosses the boundary
 * (`off < new_size < off+len`), or `size` falls in an extent's last block, it is
 * SHRUNK to `[off, new_size)` by reading + decrypting its full
 * plaintext, slicing to the kept prefix, and re-encrypting the
 * prefix under a FRESH AEAD nonce, at fresh paddrs and with a serial
 * of its own — the original extent's replica paddrs flow through
 * dead-list / free per the COW path.
 * Spec: `extent.tla::Truncate`.
 *
 * MVP constraints:
 *   - A size inside a block keeps that block, rewritten with zeros past
 *     the size. Those bytes stay on disk past EOF, so a later grow or append
 *     reads them as zeros.
 *   - **P7-11**: holds the sync handle's internal lock across all
 *     three phases (lookup → read+re-encrypt → past-extent drop +
 *     drop-route). This makes truncate atomic w.r.t. concurrent
 *     `stm_sync_commit` and `stm_sync_write_extent` — closes
 *     **R41 P3-1 case (a)** (concurrent commit between Phase 2 and
 *     Phase 3) and **R41 P3-2** (same gap, scrub-flavored).
 *   - **P7-12**: pre-allocates Phase 3's working buffers (drop_idx
 *     + paddrs) BEFORE Phase 2's overwrite, via `stm_extent_truncate_
 *     peek`. Phase 3 then calls `stm_extent_truncate_into`, which
 *     needs no buffer of its own. Closes
 *     **R41 P3-1 case (b)** (Phase 3 alloc failure leaves Phase 2's
 *     prefix-shrink committable): on pre-alloc ENOMEM, Phase 2 has
 *     not yet run and the index is unchanged.
 *   - Trade-off: longer lock-hold duration (decrypt + encrypt +
 *     bdev I/O all under s->lock); the lift to 8 MiB recordsize at
 *     P7-CAS-16 (UB v23) extends the lock window proportionally
 *     versus the 128 KiB MVP. Cascade: scrub's verify cb takes
 *     s->lock briefly to look up the per-extent DEK, so concurrent
 *     truncate extends scrub-step latency by the same window (no
 *     deadlock — lock-graph stays acyclic).
 *   - Concurrent-write atomicity (POSIX truncate-vs-write at the FS
 *     boundary) remains the caller's responsibility — Stratum's sync
 *     layer doesn't model the FS-layer file-handle locks that POSIX
 *     specifies.
 *   - Phase 3's index drop and per-paddr drop-route (R36 P1-1 /
 *     P2-1) run to the end: a record's delete or a paddr's drop that
 *     fails doesn't stop the others. With no record gone and no
 *     prefix written the index is unchanged and that status is
 *     returned; otherwise the handle wedges and the call answers
 *     STM_EWEDGED, since a caller reading the failure as nothing done
 *     would commit a half-truncated file. A leaked paddr is not a
 *     corruption hazard (it's still allocated in the bitmap).
 *
 * *out_changed (NULL allowed) is true when the call changed the extent
 * index and false when it changed nothing; it is false on any failure,
 * since one after a change answers STM_EWEDGED. A caller whose own update
 * fails after a call that changed nothing has nothing to undo.
 *
 * Returns:
 *   STM_OK             — truncate complete.
 *   STM_EINVAL         -- bad args (NULL s; ds/ino == 0; a size past the
 *                         last block boundary).
 *   STM_ENOSPC         -- nothing changed: the rewrite found no room, or a
 *                         snapshot's cold dead list is full. A caller may make
 *                         room and call again.
 *   STM_EWEDGED        -- sync wedged, before or by this call (an
 *                         index change that failed part way).
 *   STM_EROFS          -- read-only.
 *   STM_ENOMEM / STM_EIO / STM_EBADTAG / ... -- bubbled from the
 *                         underlying read+write of the crossing extent
 *                         or the alloc/bdev layer.
 */
STM_MUST_USE
stm_status stm_sync_truncate(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                                uint64_t size, bool *out_changed);

/*
 * Drops the first extent records of (ds, ino) in key order, at most `max`
 * (*out_n: how many went), and what they name, as stm_sync_truncate does:
 * for a file nobody can read, which may go a few records at a time.
 * STM_EWEDGED: sync wedged, before or by this call (some went and one did
 * not).
 */
STM_MUST_USE
stm_status stm_sync_drop_some(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                              size_t max, size_t *out_n);

/*
 * P8-POSIX-7b: punch a hole [off, off+len) in (ds, ino). Drops every
 * fully-contained HOT extent + routes their paddrs through the
 * snapshot dead-list + alloc free, mirroring stm_sync_truncate's
 * pattern. Refuses STM_ENOTSUPPORTED on:
 *   - any extent crossing either boundary (sub-block split is not
 *     in MVP scope),
 *   - any COLD extent overlapping the range (cold-tier dead-list
 *     bookkeeping for partial CAS-chunk dereferencing is not yet
 *     wired through this primitive — fs-layer callers MUST promote
 *     the range to HOT first via stm_fs_promote_to_hot, OR use
 *     the existing stm_sync_truncate path which DOES handle COLD).
 *
 * Refusals:
 *   - NULL s (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 OR len == 0 (STM_EINVAL).
 *   - off + len overflows uint64_t (STM_EOVERFLOW).
 *   - Wedged (STM_EWEDGED), read-only (STM_EROFS).
 *   - Any crossing-boundary OR COLD extent (STM_ENOTSUPPORTED).
 *
 * An index change that fails part way (some records deleted and one
 * not, or a dropped block's drop failing) wedges the handle and
 * answers STM_EWEDGED.
 *
 * *out_changed (NULL allowed) is true when the call changed the extent
 * index and false when it changed nothing; it is false on any failure,
 * since one after a change answers STM_EWEDGED. A caller whose own update
 * fails after a call that changed nothing has nothing to undo.
 */
STM_MUST_USE
stm_status stm_sync_punch_range(stm_sync *s,
                                      uint64_t dataset_id, uint64_t ino,
                                      uint64_t off, uint64_t len,
                                      bool *out_changed);

/*
 * P7-16: stm_sync_reflink — POSIX-shape FICLONE at the sync layer.
 * Replaces dst's empty extent tree with a reflink-share of src's
 * extent tree. For each (src_dataset_id, src_ino) extent E, this
 * inserts a sibling extent at (dst_dataset_id, dst_ino, E.off,
 * E.len, E.replicas, E.gen, E.key_id) with origin INHERITED from E
 * (so AEGIS-256 verify succeeds for both siblings reading the shared
 * ciphertext). Allocator refcounts on the shared paddrs are bumped
 * once per replica per src extent — when one side is later COW'd
 * the allocator's `stm_alloc_free` decrements; when the refcount
 * reaches zero (last reference dropped), the paddr is reclaimed.
 *
 * Same-dataset reflinks only at v1 MVP. Cross-dataset reflinks
 * require both datasets to share an encryption key; deferred per
 * ARCH §11.12.3.
 *
 * Refusals:
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - src and dst are the same (ds, ino) (STM_EINVAL — no self-reflink).
 *   - dataset_id is not the same for src and dst (STM_EXDEV — cross-
 *     dataset reflinks deferred to a future chunk).
 *   - dst_ino has any extent (STM_EEXIST — caller MUST clear dst first;
 *     truncate to 0 plus re-create is the typical pattern but in MVP
 *     we just refuse).
 *   - Any allocator refcount-bump fails (its error; should never happen
 *     for live extents; rolls back any prior bumps).
 *   - An extent record of unknown kind (STM_ECORRUPT; the sync wedges, so
 *     no commit persists beside the corrupt record).
 *   - Wedged or read-only (standard guards).
 *
 * Atomicity: holds sync->lock across all extent-tree mutations and
 * refcount bumps. On partial failure, every successful refcount bump
 * is rolled back (stm_alloc_free for a hot replica, stm_cas_deref for a
 * cold record) + every successful extent-tree
 * insert is removed via stm_extent_delete_file (delete_file is the
 * cheapest "drop everything for this dst_ino" given dst_ino was
 * required to be empty at entry). When that delete or an undo of a bump
 * fails, the sync wedges and the call answers STM_EWEDGED: a refcount left
 * over would persist, a leak once src goes.
 *
 * Models extent.tla::Reflink iterated over every (src_dataset_id,
 * src_ino) extent; lock-graph: sync.lock OUTER → extent_idx.lock +
 * per-device alloc.lock INNER. fs->lock is the outermost layer when
 * called via stm_fs_reflink (P7-16's public surface).
 *
 * *out_changed (NULL allowed) is true when the call changed the extent
 * index and false when it changed nothing; it is false on any failure,
 * since one after a change answers STM_EWEDGED. A caller whose own update
 * fails after a call that changed nothing has nothing to undo.
 */
STM_MUST_USE
stm_status stm_sync_reflink(stm_sync *s,
                              uint64_t src_dataset_id, uint64_t src_ino,
                              uint64_t dst_dataset_id, uint64_t dst_ino,
                              bool *out_changed);

/*
 * P7-CAS-2: stm_sync_migrate_to_cold — POSIX-shape "make this file
 * cold" at the sync layer. Walks every HOT extent at (ds, ino) and
 * converts each to a COLD extent that references a CAS chunk:
 *
 *   For each hot extent E:
 *     1. Read E's plaintext (decrypt under the dataset's DEK at the
 *        AEAD AD reconstructed from E.origin_*).
 *     2. BLAKE3-256(plaintext) → content_hash.
 *     3. CAS lookup the hash:
 *        HIT  : bump CAS refcount on the existing entry.
 *        MISS : reserve fresh hot-side replica paddrs, AEAD-encrypt
 *               the plaintext under CAS AD = (pool_uuid, content_hash)
 *               onto the fresh paddrs, write the ciphertext + tag,
 *               insert a new CAS index entry. (HotColdReplicasDisjoint
 *               is enforced by allocator-issued fresh paddrs +
 *               cas.tla::CASReplicasDisjoint scan inside stm_cas_insert
 *               — closes R49 P2-1 forward-note.)
 *     4. Atomically swap the HOT extent for a COLD extent at the same
 *        (ds, ino, off, len) referencing content_hash. (
 *        stm_extent_migrate_to_cold preserves NoOverlapWithinIno.)
 *     5. Drop-route the source HOT extent's replicas via
 *        sync_drop_paddr_locked (refcount-aware: reflink-shared paddrs
 *        DecRef; otherwise dead-list / alloc_free).
 *
 * Atomicity: holds sync->lock across every (ds, ino) extent's
 * migration. Concurrent stm_sync_write_extent / commit / scrub on a
 * different (ds, ino) is unaffected; same (ds, ino) write/read
 * serializes behind us. On a per-extent failure (read-decrypt error,
 * AEAD-encrypt error, CAS insert error, swap error), already-migrated
 * extents stay migrated (each per-extent migration is committed
 * before the next one starts). The caller can retry the whole call
 * to migrate the remaining extents — every step is idempotent at the
 * (ds, ino, off) granularity (re-hashing the same plaintext yields
 * the same hash; a CAS-hit just bumps refcount; the swap refuses if
 * the source is already COLD with STM_EINVAL — caller treats as
 * "already migrated" via STM_OK normalization).
 *
 * MVP constraints:
 *   - Same-dataset / same-pool only (CAS chunks shared across
 *     datasets is the dedup property; the per-dataset DEK does NOT
 *     bind CAS chunks — they encrypt under the pool metadata key per
 *     ARCH §7.6.3's CAS AD shape).
 *   - One BLAKE3 hash per HOT extent (extent-granularity dedup).
 *     FastCDC sub-chunking — slicing one HOT extent into multiple
 *     variable-size COLD chunks — is a P7-CAS-3+ refinement.
 *   - Snapshot interaction: snapshots that capture cold extents are
 *     NOT supported in P7-CAS-2 MVP (snap_idx doesn't track CAS
 *     hashes, so auto-GC may reclaim chunks still referenced by a
 *     snapshot's view). Future work integrates CAS hash refcounts
 *     with snap_idx.
 *
 * Refusals:
 *   - NULL s (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - Wedged or read-only (STM_EWEDGED / STM_EROFS).
 *   - Errors from stm_sync_read_extent_locked (decrypt failure,
 *     STM_EBADTAG, STM_ENOMEM, STM_EIO) bubble up — the partially-
 *     migrated state is durable across the failure (per-extent
 *     atomicity).
 *
 * Models cas.tla::MigrateToCold iterated over every (ds, ino) hot
 * extent; lock-graph: sync.lock OUTER → extent_idx.lock + cas_idx.lock
 * + per-device alloc.lock INNER. fs->lock is the outermost layer when
 * called via stm_fs_migrate_to_cold.
 */
STM_MUST_USE
stm_status stm_sync_migrate_to_cold(stm_sync *s,
                                       uint64_t dataset_id, uint64_t ino);

/*
 * Asked under s->lock before a migrate writes: with every hot record of
 * the inode for the whole-inode path, with one record before each
 * per-extent step, and the most chunks (each a cold record and a CAS
 * piece) the migrate cuts those records into. A refusal ends the migrate
 * with it, every earlier step done, except that a whole refused with
 * STM_ENOTSUPPORTED moves to the per-extent path. The gate may not call
 * the sync.
 */
typedef stm_status (*stm_sync_migrate_gate)(void *ctx,
                                            const stm_extent_record *recs,
                                            size_t n, uint64_t chunks);

/* stm_sync_migrate_to_cold, asking `gate` (when non-NULL) first. */
STM_MUST_USE
stm_status stm_sync_migrate_to_cold_gated(stm_sync *s, uint64_t dataset_id,
                                          uint64_t ino,
                                          stm_sync_migrate_gate gate,
                                          void *gate_ctx);

/*
 * P7-CAS-7: candidate descriptor returned by
 * stm_sync_migrate_policy_collect. (ino, total HOT bytes for that
 * ino at collection time). The (ino)-ascending order matches
 * stm_extent_iter_ds.
 */
typedef struct {
    uint64_t ino;
    uint64_t bytes;
} stm_sync_migrate_candidate;

/*
 * P7-CAS-7: walk dataset_id's live extents under sync->lock and
 * return the inos whose every extent is HOT and whose newest
 * link_gen <= cutoff_link_gen. The candidates are heap-allocated
 * (caller MUST free *out_cands) in (ino)-ascending order — the
 * order in which stm_extent_iter_ds delivered them.
 *
 * `out_inos_visited` (optional, may be NULL) receives the total
 * number of distinct inos visited (eligible or not) — informational
 * counter for the policy step's stats.
 *
 * Lock posture: takes sync->lock internally → calls stm_extent_iter_ds.
 *
 * Refusals:
 *   - NULL s OR NULL out_cands OR NULL out_n_cands (STM_EINVAL).
 *   - dataset_id == 0 (STM_EINVAL).
 *   - Wedged (STM_EWEDGED) — the policy is read-only against sync
 *     state, but a wedged handle's extent_idx may be inconsistent.
 *   - STM_ENOMEM if the candidate buffer cannot grow.
 *   - Errors from stm_extent_iter_ds bubble up.
 *
 * On non-OK returns *out_cands is NULL, *out_n_cands is 0, and
 * *out_inos_visited (if non-NULL) is 0 — every non-NULL out-param
 * is initted before any return path so a caller can rely on the
 * defined-value contract regardless of which validation step
 * rejected the call.
 *
 * No format break, no spec extension — the heuristic is composition
 * over the existing extent index iteration plus the migrate
 * primitive. The decision is purely policy and does NOT introduce
 * a new invariant (worst case: suboptimal placement, never data
 * corruption — the migrate primitive's invariants are unchanged).
 */
STM_MUST_USE
stm_status stm_sync_migrate_policy_collect(
        stm_sync *s,
        uint64_t dataset_id,
        uint64_t cutoff_link_gen,
        stm_sync_migrate_candidate **out_cands,
        size_t *out_n_cands,
        uint64_t *out_inos_visited);

/*
 * P7-CAS-9: stm_sync_recv_cold_extent — receiver-side cold-extent
 * application. Used by stm_recv_apply when a wire record carries
 * STM_SEND_FLAG_COLD: the receiver has the plaintext + the source's
 * claimed BLAKE3-256 content_hash and needs to install a COLD extent
 * record on the target.
 *
 * Behavior under sync->lock:
 *   1. Verify BLAKE3-256(plain, plain_len) == claimed_hash. Mismatch
 *      → STM_EBADTAG. Without this verify, a malicious or buggy
 *      sender could violate the CAS invariant
 *      "hash X stores bytes hashing to X" — future readers seeing
 *      hash X would AEAD-decrypt successfully (cipher was valid)
 *      but the plaintext-vs-hash binding would be broken at the
 *      semantic layer.
 *   2. CAS lookup-or-insert (mirrors stm_sync_migrate_to_cold's
 *      per-chunk `cas_chunk_intern_locked`). On hit, bump
 *      cas_ref. On miss, reserve fresh paddrs across the pool's
 *      redundancy profile, AEAD-encrypt the plaintext under
 *      `stm_ad_cas(pool_uuid, content_hash)` + the pool metadata
 *      key, write to the fresh replicas, insert the CAS entry.
 *   3. Insert a COLD extent record at (target_ds, ino, off, len)
 *      via stm_extent_write_cold, stamping target's current_gen +
 *      origin = (target_ds, ino, off) (fresh write — recv treats
 *      every received extent as a fresh local write semantically).
 *
 * On any failure after step 2's potential CAS-insert, the orphaned
 * cas_ref (or freshly inserted entry with refcount=1) is rolled
 * back via stm_cas_deref so the cas_idx state is unchanged on
 * failure.
 *
 * Lock posture: takes sync->lock OUTER → cas_idx + alloc + extent
 * locks INNER (matches stm_sync_migrate_to_cold's posture). Caller
 * MUST NOT hold sync->lock.
 *
 * Refusals:
 *   - NULL s, NULL plain, NULL claimed_hash (STM_EINVAL).
 *   - target_dataset_id == 0 OR ino == 0 OR plain_len == 0
 *     (STM_EINVAL).
 *   - off or len not a multiple of 4 KiB (STM_EINVAL): every producer
 *     keeps records on that grid.
 *   - Wedged or read-only (STM_EWEDGED / STM_EROFS).
 *   - !s->cas_idx (STM_EINVAL — cas_idx must be initialized).
 *   - Hash mismatch (STM_EBADTAG).
 *   - Errors from cas_chunk_intern_locked / stm_extent_write_cold
 *     bubble up (STM_ENOMEM, STM_ENOSPC, STM_EIO, STM_EEXIST).
 *
 * Composition: pure caller of cas_chunk_intern_locked +
 * stm_extent_write_cold. The hash-verify step is the only new
 * semantic; everything else mirrors the migrate-to-cold path's
 * MISS branch. cas.tla::MigrateToCold's invariants
 * (HotColdReplicasDisjoint, CASReplicasDisjoint) are preserved by
 * the allocator-fresh paddrs reserved on miss + the cas_insert
 * runtime check on insert. No spec extension required.
 */
STM_MUST_USE
stm_status stm_sync_recv_cold_extent(
        stm_sync *s,
        uint64_t target_dataset_id,
        uint64_t ino,
        uint64_t off,
        uint64_t len,
        const uint8_t claimed_hash[32],
        const void *plain,
        size_t plain_len);

/*
 * P7-CAS-10: out-of-band chunk store recv primitives. Split
 * stm_sync_recv_cold_extent's "intern + write extent record" into
 * two callable steps so the recv state machine can:
 *
 *   1. Receive a STM_SEND_REC_CHUNK record → call
 *      stm_sync_recv_cold_chunk to BLAKE3-verify + intern the
 *      plaintext into the target's CAS index.
 *
 *   2. Receive a COLD STM_SEND_REC_EXTENT record (carrying just
 *      ino/off/len/gen + content_hash, NO plaintext at v2) → call
 *      stm_sync_recv_cold_extent_ref to bump the chunk's refcount
 *      + insert a COLD extent record at (target_ds, ino, off, len).
 *
 *   3. After the END record + recv_finish: per chunk interned via
 *      stm_sync_recv_cold_chunk, call
 *      stm_sync_recv_cold_chunk_release to undo the intern's
 *      built-in refcount bump (cas_chunk_intern_locked bumps to
 *      1 on MISS or += 1 on HIT). After all releases, the
 *      refcount equals (number of COLD extents in the stream
 *      that referenced the hash) — same final invariant as
 *      stm_sync_recv_cold_extent's atomic intern+write-extent path.
 *
 * Lifecycle invariant: every successful stm_sync_recv_cold_chunk
 * call MUST be balanced by exactly one stm_sync_recv_cold_chunk_release
 * call before recv_close returns OK; otherwise the chunk is leaked
 * at refcount = (extents referencing) + 1, which the next
 * cas_auto_gc_sweep won't reclaim. The per-stream `chunks_seen`
 * tracking in stm_recv_handle enforces this.
 *
 * Why the split: under the "single-API" P7-CAS-9 shape, every COLD
 * EXTENT record on the wire carried its full plaintext, so a stream
 * of N cold extents sharing one chunk shipped N copies of the
 * plaintext. Splitting CHUNK out of EXTENT lets the sender ship
 * each unique chunk hash once + N small EXTENT records by hash —
 * delivering the on-wire dedup ratio that mirrors the at-rest
 * dedup ratio. Composition over the same `cas.tla::MigrateToCold`
 * primitive — no spec extension required.
 *
 * Lock posture (each function): takes sync->lock OUTER → cas_idx
 * + alloc + extent locks INNER. Caller MUST NOT hold sync->lock.
 */
STM_MUST_USE
stm_status stm_sync_recv_cold_chunk(
        stm_sync *s,
        const uint8_t claimed_hash[32],
        const void *plain,
        size_t plain_len);

/*
 * Refusals:
 *   - NULL s, NULL claimed_hash, NULL plain (STM_EINVAL).
 *   - plain_len == 0 (STM_EINVAL).
 *   - Wedged or read-only (STM_EWEDGED / STM_EROFS).
 *   - !s->cas_idx (STM_EINVAL).
 *   - BLAKE3-256(plain, plain_len) != claimed_hash (STM_EBADTAG).
 *   - Errors from cas_chunk_intern_locked bubble up (STM_ENOMEM,
 *     STM_ENOSPC, STM_EIO, STM_EEXIST).
 *
 * On STM_OK: the CAS index has the chunk at refcount ≥ 1. The
 * intern's bump is recorded by the caller (recv handle's chunks_seen
 * set) and must be undone via stm_sync_recv_cold_chunk_release at
 * recv_close.
 */

STM_MUST_USE
stm_status stm_sync_recv_cold_extent_ref(
        stm_sync *s,
        uint64_t target_dataset_id,
        uint64_t ino,
        uint64_t off,
        uint64_t len,
        const uint8_t claimed_hash[32]);

/*
 * Refusals:
 *   - NULL s, NULL claimed_hash (STM_EINVAL).
 *   - target_dataset_id == 0 OR ino == 0 OR len == 0 (STM_EINVAL).
 *   - off or len not a multiple of 4 KiB (STM_EINVAL): every producer
 *     keeps records on that grid.
 *   - Wedged or read-only (STM_EWEDGED / STM_EROFS).
 *   - !s->cas_idx (STM_EINVAL).
 *   - claimed_hash not present in CAS (STM_ECORRUPT — the wire
 *     stream emitted a COLD EXTENT referencing a hash whose CHUNK
 *     record hasn't been received in this stream OR was never
 *     emitted; either way the protocol-ordering invariant is
 *     violated).
 *   - cas_rec.length != len (STM_ECORRUPT — defensive against torn
 *     cas_idx records or hash collision; the sender shouldn't
 *     emit a COLD EXTENT whose len mismatches the chunk's bytes).
 *   - Errors from stm_cas_ref / stm_extent_write_cold bubble up
 *     (STM_ENOMEM, STM_EOVERFLOW, STM_EEXIST).
 *
 * On STM_OK: the CAS chunk's refcount is incremented by 1 and a
 * COLD extent record is installed at (target_ds, ino, off, len)
 * referencing claimed_hash. On any failure after step 2's cas_ref,
 * the cas_ref is rolled back via cas_deref so the cas_idx state is
 * unchanged on failure.
 */

STM_MUST_USE
stm_status stm_sync_recv_cold_chunk_release(
        stm_sync *s,
        const uint8_t claimed_hash[32]);

/*
 * P7-CAS-11 / P7-CAS-12: decay window (in txgs) for the per-COLD-
 * extent read-frequency counter. The counter is reset to 1 when a
 * read occurs after `window` or more txgs of read inactivity (i.e.
 * `current_gen - last_read_gen > window`); within the window each
 * read saturating-increments the counter.
 *
 * The compile-time default is `STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS`
 * = 1024. Per-dataset override available via the
 * `STM_PROP_PROMOTE_DECAY_WINDOW` property (P7-CAS-12); effective
 * value 0 = use compile-time default; non-zero = use that window.
 *
 * A larger window means the counter accumulates over a longer
 * history (more "memory" for the heuristic); a smaller window means
 * recent read patterns dominate. It counts commits, by 2 for each that
 * writes, and no time: 1024 is 512 commits. Under stratumd's periodic
 * commit (5 s) a pool that is always written to gets there in 43 minutes,
 * and an idle one never.
 */
#define STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS  ((uint64_t)1024u)

/*
 * P7-CAS-11: per-ino promotion data plane. Walks every COLD extent
 * at (`dataset_id`, `ino`) and converts each one to a HOT extent
 * occupying the same coordinates. Inverse of stm_sync_migrate_to_cold.
 *
 * Per-extent pipeline:
 *   1. Read+decrypt the cold chunk's plaintext via the source CAS
 *      replicas + pool metadata key + stm_ad_cas.
 *   2. Reserve fresh paddrs across the pool's redundancy profile
 *      from the allocator.
 *   3. AEAD-encrypt the SAME plaintext under the new (paddr_0,
 *      write_gen, serial) nonce + stm_ad_extent + the dataset's CURRENT
 *      DEK; replicate the ciphertext+tag bytewise to every replica.
 *      write_gen is the gen the reservation was made in; the HOT
 *      record is stamped with it.
 *   4. Atomic swap via `stm_extent_promote_swap_to_hot` (drops
 *      COLD record, inserts HOT at the same coords). Returns the
 *      dropped COLD's content_hash.
 *   5. `stm_cas_deref` the dropped hash; the chunk's refcount
 *      drops by one. If it reaches zero AND no other live cold
 *      extent references it, the next commit's auto_gc reclaims.
 *
 * Each extent holds s->lock only to decide (step 2's reservation, for
 * every part, in one hold) and to publish (step 4); steps 1 and 3 run
 * unlocked, as a write's encrypt and store do (RC-3), but for a step 1
 * that failed: it is taken again in a hold, with step 2, and only that
 * read's error is about the record. The swap takes the
 * record only if it is still the one read: an extent overwritten,
 * promoted, moved or dropped meanwhile is left as it is. A key retired
 * and pruned, or a commit that closed the gen the parts were written in,
 * rolls the parts back and the extent goes again, four tries, then fully
 * locked.
 *
 * Wedged / read-only refused with STM_EWEDGED / STM_EROFS. The
 * data plane composes the same `cas.tla::RehydrateOnWrite`
 * transition as the existing auto-rehydrate path (no new
 * state-machine semantics; no spec extension required).
 *
 * Refusals:
 *   - NULL s, dataset_id == 0, ino == 0 (STM_EINVAL).
 *   - Wedged or read-only (STM_EWEDGED / STM_EROFS).
 *   - !s->cas_idx (STM_EINVAL).
 *   - An extent that fails (STM_EBADTAG / STM_EIO / STM_ENOSPC /
 *     STM_ECORRUPT, ...) is left COLD and the next is tried; the
 *     first error is returned. A failed extent's reserved blocks are
 *     freed; the extents promoted before it stay HOT.
 *
 * On STM_OK: every COLD extent listed at entry and unchanged at its
 * swap has been replaced by a HOT extent. Subsequent reads go through the HOT path (no CAS
 * lookup, no metadata-key decrypt). Returns STM_ENOENT if the ino
 * has no live extents OR every extent is already HOT.
 */
STM_MUST_USE
stm_status stm_sync_promote_to_hot(stm_sync *s,
                                      uint64_t dataset_id,
                                      uint64_t ino);

/* Asked before each COLD extent's promote, with no sync lock held and
 * every block an earlier one reserved indexed or given back (or, once the
 * handle wedged, held by no commit): a caller that keeps commits out of
 * the promote (stm_fs_promote_to_hot's txn span) can let one in there, and
 * admit what the extent's promote writes. A status other than STM_OK
 * stops the promote with it, the extent untried. */
typedef stm_status (*stm_sync_promote_gate)(void *ctx,
                                            const stm_extent_record *r);

/*
 * stm_sync_promote_to_hot, asking `gate` (when non-NULL) before each
 * extent's promote.
 */
STM_MUST_USE
stm_status stm_sync_promote_to_hot_yielding(stm_sync *s, uint64_t dataset_id,
                                            uint64_t ino,
                                            stm_sync_promote_gate gate,
                                            void *ctx);

/* What one step of stm_sync_promote_to_hot_bounded did. */
typedef struct stm_sync_promote_step {
    uint64_t bytes;   /* moved */
    uint64_t tried;   /* moved, or failed and passed over */
    uint64_t next;    /* where the next step starts */
    bool     more;    /* a COLD extent at or past `next` is left */
} stm_sync_promote_step;

/*
 * stm_sync_promote_to_hot in steps: the ino's COLD extents starting at or
 * past `from`, in offset order, until the next would take the bytes tried
 * past `max_bytes` (one extent at least), each promoted as
 * stm_sync_promote_to_hot's are. An extent that fails, or changed since
 * the step listed it, is passed over and counts as tried (a changed one's
 * bytes not as moved), so the next step,
 * from `out->next`, does not try it again; an error the next extent would
 * meet too (the pool's or the dataset's: STM_ENOSPC, STM_ELOCKED,
 * STM_EWEDGED, STM_EROFS) stops the step and is returned,
 * else the first error. STM_OK with nothing tried for an ino with no COLD
 * extent there. STM_EINVAL on NULL, dataset or ino 0, or max_bytes 0.
 */
STM_MUST_USE
stm_status stm_sync_promote_to_hot_bounded(stm_sync *s, uint64_t dataset_id,
                                           uint64_t ino, uint64_t from,
                                           uint64_t max_bytes,
                                           stm_sync_promote_gate gate,
                                           void *ctx,
                                           stm_sync_promote_step *out);

/*
 * Promote the COLD record covering `off` of (dataset_id, ino), if one does:
 * STM_OK for a HOT record or a hole, which it leaves. A record longer than
 * the recordsize (the cold tier made them before it capped its chunks at
 * it) goes back as several HOT extents of at most the recordsize, in one
 * index step. Each part is reserved as a write is: one run, or pieces
 * where no free run holds it. The covering write and truncate use it to
 * split such a record before they rewrite part of it. A record whose
 * origin is another, user-sealed dataset is refused (STM_ENOTSUPPORTED):
 * its bytes would go under this dataset's key. It holds s->lock as
 * stm_sync_promote_to_hot's extents do, only to decide and to publish: a
 * read that failed is taken again in a hold, by the locked body's checks
 * and read on the record at `off` then, and so is the record of a refused
 * reservation that does not read (one that reads answers the
 * reservation's error); a record that reads there is written and
 * published with the lock released again. A record changed meanwhile
 * goes again; a fifth try runs the fully locked body. *out_record_bad is
 * set by the checks of its first hold or by a later hold's checks or read
 * (the read comes before its reserve), never by an unlocked read. Errors
 * as stm_sync_promote_to_hot's, and STM_ESTALE where a range shift moved
 * the record during the fully locked body (only a sync-direct caller can
 * meet it);
 * *out_record_bad (when non-NULL) as stm_sync_read_extent_ex's, for the
 * record's read.
 */
STM_MUST_USE
stm_status stm_sync_promote_cold_at(stm_sync *s, uint64_t dataset_id,
                                    uint64_t ino, uint64_t off,
                                    bool *out_record_bad);

/*
 * P7-CAS-11: candidate descriptor for the promote policy step.
 * Mirrors `stm_sync_migrate_candidate`'s shape.
 */
typedef struct {
    uint64_t ino;
    uint64_t bytes;          /* sum of len for COLD extents at (ds, ino) */
    uint32_t max_read_count; /* max(read_count) over (ds, ino)'s COLD set */
    uint64_t newest_read_gen;/* max(last_read_gen) over (ds, ino)'s COLD set */
} stm_sync_promote_candidate;

/*
 * P7-CAS-11: candidate-collect helper. Walks the dataset's extent
 * index under sync->lock + extent_idx.lock, aggregates per-ino
 * COLD-extent stats (max read_count, newest last_read_gen, total
 * bytes), and emits a candidate for every ino satisfying:
 *   - At least one COLD extent at (ds, ino).
 *   - max(read_count) >= min_read_count.
 *   - max(last_read_gen) >= cutoff_recency_gen.
 *
 * Mixed (HOT+COLD) inos: included if the COLD subset satisfies the
 * thresholds. Promotion converts each COLD extent to HOT regardless
 * of HOT siblings (HOT extents are left intact).
 *
 * Out-param contract (R57 P3-5 et al.): `*out_cands`,
 * `*out_n_cands`, `*out_inos_visited` are zero-init BEFORE arg
 * validation. Caller frees `*out_cands` (malloc'd geometrically).
 *
 * Refusals:
 *   - NULL s, dataset_id == 0, NULL out_cands, NULL out_n_cands,
 *     NULL out_inos_visited (STM_EINVAL).
 *   - Wedged sync (STM_EWEDGED) — RO is acceptable since collect
 *     is read-only.
 *
 * Concurrency: takes sync->lock + extent_idx.lock; releases both
 * before returning. Caller MAY proceed without sync->lock for the
 * subsequent per-ino promotions (the pass is INTERRUPTIBLE — same
 * shape as stm_sync_migrate_policy_collect).
 */
STM_MUST_USE
stm_status stm_sync_promote_policy_collect(stm_sync *s,
                                              uint64_t dataset_id,
                                              uint32_t min_read_count,
                                              uint64_t cutoff_recency_gen,
                                              stm_sync_promote_candidate **out_cands,
                                              size_t *out_n_cands,
                                              uint64_t *out_inos_visited);

/*
 * Refusals:
 *   - NULL s, NULL claimed_hash (STM_EINVAL).
 *   - !s->cas_idx (STM_EINVAL).
 *   - claimed_hash not present (STM_ENOENT — bookkeeping error;
 *     never expected when called by recv_close after a balanced
 *     intern). Notably this function does NOT refuse on
 *     wedged/read-only — a recv_close path for an aborted recv
 *     must drain its chunks_seen even if the sync layer subsequently
 *     wedged, so the cas_idx isn't left holding orphan refs from
 *     this stream.
 *
 * On STM_OK: the chunk's refcount is decremented by 1. If the
 * decrement brings the refcount to 0 AND no live cold extent
 * references the chunk, the next cas_auto_gc_sweep at commit will
 * reclaim it.
 */

/*
 * P7-5: install the production scrub β verify-callback on `sc`.
 *
 * The cb resolves each `paddr` against `sync`'s extent index via
 * `stm_extent_lookup_by_paddr`:
 *
 *   - paddr is a live extent's first replica -> read every replica
 *     and AEAD-verify each (the nonce and AD shape of
 *     `stm_sync_write_extent`). All verify: STM_SCRUB_VERIFY_OK. Some
 *     fail and one verifies: each that failed is rewritten from it and
 *     read back, STM_SCRUB_VERIFY_REPAIRED. None verifies, a failed
 *     replica's block cannot be written (its device is not ONLINE, or
 *     the allocator holds no live run starting there long enough for
 *     the ciphertext), or a rewrite fails: STM_SCRUB_VERIFY_UNREPAIRABLE (bptr.tla's
 *     `NoOriginalOKMeansUnrepairable` and `WriteVerifyMandatory`).
 *     The extent's other replicas answer OK; its first one carries
 *     the verdict.
 *
 *   - paddr does NOT match a live extent (mid-extent block, metadata
 *     tree node, bootstrap block, scrub durable region, etc.) →
 *     STM_SCRUB_VERIFY_OK. Mid-extent blocks are covered by the AEAD
 *     verify of the containing extent at its base. Non-extent
 *     allocated blocks (metadata, bootstrap) have no extent-level
 *     verify path in this MVP — operator-visible coverage is
 *     "extent-data only" until per-block-kind verify lands.
 *
 * Transient-error caveat (R37 P2-1): the cb does not distinguish
 * between persistent corruption (AEAD-tag failure on quiescent
 * data) and transient failures (`malloc` returning NULL,
 * `stm_bdev_read` returning STM_EIO, the device's bdev disappearing
 * mid-step). All six transient modes -- a buffer `malloc` failing,
 * bdev_read non-OK, NULL bdev from `stm_pool_device_bdev`, zero
 * `stm_aead_tag_len`, and the second look's lookup failing (no EBR
 * handle, or an error such as ENOMEM, EIO or ECORRUPT) -- charge to
 * STM_SCRUB_VERIFY_UNREPAIRABLE,
 * which is semantically a permanent data-loss attestation per ARCH
 * section 7.16.2. Operators MUST NOT alert solely on `blocks_unrepairable`
 * -- a near-OOM scrub run will libel healthy blocks. A future API
 * extension (transient outcome enum + separate counter) will give
 * operators a clean signal; until then, treat
 * `blocks_unrepairable` as a "investigate, don't auto-replace"
 * threshold.
 *
 * Concurrency: scrub may run beside writes and commits. The cb looks
 * twice. The first look takes the record by value under the extent
 * index's own lock and reads with no lock held; by then the extent
 * may have been written again and its blocks given to another extent
 * by two commits, so it answers only "every replica verified". Any
 * other result is judged again under `sync->lock`, without which no
 * block that a record named becomes free: the record at the copy's
 * (dataset, ino, offset), by the lock-free lookup, must be the copy's
 * write -- the same blocks, generation, serial, length, key and origin --
 * else the cb answers OK, the copy's blocks not being that extent's
 * now. A record moved with its blocks to other coordinates (a key
 * shift, a reflink sibling) is judged at them on a later pass. An
 * unchanged record can still name a block it no longer owns: a device
 * evacuation frees each range it moves without rewriting the records
 * that name it. So a failed replica is rewritten only when its device
 * is ONLINE and the allocator holds a live run starting at its block,
 * long enough for the ciphertext; otherwise it is left unwritten and
 * the extent is UNREPAIRABLE. That rests on the allocator being right
 * about the device, which it is not after a device faulted across a
 * commit is remounted and rejoined: commits skip a faulted allocator
 * and a rejoin does not reconcile it, so its blocks are given out again
 * under the records naming them (an open defect of that path, which
 * harms every writer). The rewrite copies the first look's verified
 * replica, so the second look reads nothing: its cost under the lock is
 * the lookup (a few records near the offset, with no allocation), then
 * per failed replica an allocator lookup, one write and one read back,
 * once per extent the first look found wanting, per pass. A
 * missing key answers OK at either look: a key pruned once nothing
 * live used it, or a locked dataset, leaves nothing to verify, which
 * is not damage.
 *
 * Lifetime contract: `sync` is borrowed (the cb's ctx) and MUST
 * outlive `sc`. Callers MUST close scrub BEFORE closing sync (per
 * scrub.h "Borrowed references"). Re-installing or clearing the cb
 * on `sc` follows the standard `stm_scrub_set_verify_cb` rules.
 *
 * Returns STM_EINVAL on NULL args; otherwise the
 * `stm_scrub_set_verify_cb` return code.
 */
STM_MUST_USE
stm_status stm_sync_scrub_install_production_cb(stm_sync *sync, stm_scrub *sc);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_SYNC_H */
