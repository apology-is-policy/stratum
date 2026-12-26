/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Stratum v2 — inode layer (P8-POSIX-1).
 *
 * Implements the on-disk inode struct and the in-memory inode index
 * per ARCHITECTURE §11.3. The index is the canonical mapping from
 * `(dataset_id, ino)` → 256-byte inode value, plus the allocator
 * state machine (`stm_inode_alloc` / `stm_inode_free`) that maintains
 * the (ino, si_gen) tuple-uniqueness invariant pinned by inode.tla.
 *
 * Spec-to-code: this file realizes the allocator state machine modeled
 * in `specs/inode.tla`. Each new public action below maps to a TLA+
 * action of the same name. The two buggy configs in the spec
 * enumerate the canonical allocator failure modes the reviewer must
 * rule out — `BuggyReuseNoGenBump` (silent (ino, gen) aliasing) and
 * `BuggyDoubleAllocate` (double-issue without intervening free).
 *
 * MVP scope (P8-POSIX-1):
 *   - In-memory only. Persistence (per-dataset inode tree backed by
 *     the existing btree_store envelope) lands at P8-POSIX-1b
 *     alongside the STM_UB_VERSION 23 → 24 format break.
 *   - (HISTORICAL — superseded; R175 SA-2) "Alloc-fresh only" was
 *     the P8-POSIX-1 MVP state. FREED-ino reuse with si_gen += 1
 *     (inode.tla's AllocReused) IS implemented today — see the
 *     "Allocation policy" section below (in_find_freed: prefer
 *     reuse, fall back to `next_ino++`). The (ino, si_gen)
 *     tuple-uniqueness invariant holds on both paths.
 *   - No nlink-driven cascade-free yet — caller-driven Free only.
 *     nlink semantics + auto-delete on nlink == 0 land at P8-POSIX-3.
 *   - No tagged data union state machine (extent vs inline vs
 *     symlink vs device) — the inode value carries the bytes but
 *     no helper APIs flip kinds yet. P8-POSIX-5 covers
 *     inline-to-extent.
 *
 * Out of scope here:
 *   - `stm_fs_lookup` / `stm_fs_create_file` / etc. — those are
 *     dirent-layer ops at P8-POSIX-2.
 *   - xattr / ACL — P8-POSIX-6.
 *   - Persistence + sync_commit hookup — P8-POSIX-1b.
 */
#ifndef STRATUM_V2_INODE_H
#define STRATUM_V2_INODE_H

#include <stratum/types.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Forward-decl (9.7-impl-1c-ii): the inode module borrows a dataset
 * index via stm_inode_index_attach_dataset_index. */
struct stm_dataset_index;
typedef struct stm_dataset_index stm_dataset_index;

/* Forward-decl (9.8-LF-3): per-thread EBR handle for the wait-free
 * lookup variant. The opaque type lives in stratum/ebr.h; callers that
 * use stm_inode_lookup_concurrent pull in that header themselves. */
struct stm_ebr_thread;
typedef struct stm_ebr_thread stm_ebr_thread;

/* ========================================================================= */
/* On-disk inode value. ARCH §11.3.                                          */
/* ========================================================================= */

#define STM_INODE_SIZE_BYTES 256u

/* Tagged data-union variants. Stored in `si_data_kind`. */
#define STM_DATA_EXTENT   0x01u   /* `si_data.extent_tree` is valid */
#define STM_DATA_INLINE   0x02u   /* `si_data.inline_data[si_data_len]` is valid */
#define STM_DATA_SYMLINK  0x03u   /* `si_data.symlink_target[si_data_len]` is valid */
#define STM_DATA_DEVICE   0x04u   /* `si_data.device.{dev_major, dev_minor}` valid */

/* Cap on inline data + symlink target (ARCH §11.3.3). */
#define STM_INODE_INLINE_MAX 100u

/*
 * `si_flags` is a 32-bit field. Bit allocation (R82 P3-2,
 * P8-POSIX-7a-anon update):
 *
 *   bits  0..2   ext-style flags (IMMUTABLE / APPEND / NODUMP) — defined
 *   bits  3..7   reserved for future ext-style flag bits (DIRSYNC,
 *                NOATIME, etc.); must be zero on writes today
 *   bits  8..12  P8-POSIX-7a-seals SEAL_* (SEAL / SHRINK / GROW / WRITE
 *                / FUTURE_WRITE)
 *   bits 13..29  reserved-zero — not yet allocated to any feature; must
 *                be zero on writes; future feature blocks claim these
 *   bit  30      STM_INO_FLAG_ORPHAN — internal allocator state for
 *                an inode without a name (ALLOCATED + nlink=0): one
 *                P8-POSIX-7a-anon O_TMPFILE made, or one whose last name
 *                went while it was open. Cleared on stm_inode_materialize.
 *                Caller MUST NOT set via stm_inode_set; alloc_anon,
 *                unlink and materialize manage it.
 *   bit  31      STM_INO_FLAG_FREED — internal allocator state encoding
 *                (FREED ⇔ ALLOCATED). Caller MUST NOT set via stm_inode_set;
 *                the write paths protect against this.
 */

/* Common file flags (subset of v1's set; extends as needed). */
#define STM_INO_FLAG_IMMUTABLE  0x00000001u
#define STM_INO_FLAG_APPEND     0x00000002u
#define STM_INO_FLAG_NODUMP     0x00000004u

/*
 * P8-POSIX-7a-seals: per-inode file seals (Linux memfd_create
 * F_SEAL_* surface; POSIX shape via fcntl(F_ADD_SEALS, F_GET_SEALS)).
 * Seals are sticky additions on a per-inode basis — they can only be
 * ADDED, never cleared. Once `STM_INO_FLAG_SEAL_SEAL` is set, no
 * further seal additions are accepted (refused with STM_EPERM at the
 * fs-layer wrapper).
 *
 * Bit layout (bits 8..12 inside the 32-bit `si_flags`):
 *
 *   - SEAL_SEAL          (0x100u): refuse further seal additions.
 *   - SEAL_SHRINK        (0x200u): refuse truncate-down.
 *   - SEAL_GROW          (0x400u): refuse truncate-up + write past EOF
 *                                  (any size-extending operation).
 *   - SEAL_WRITE         (0x800u): refuse all content modification —
 *                                  write, truncate (any direction).
 *   - SEAL_FUTURE_WRITE  (0x1000u): semantically identical to SEAL_WRITE
 *                                  in v2 MVP (no mmap surface yet);
 *                                  the bit is published so future mmap
 *                                  support can distinguish "block new
 *                                  writers" from "block all writes" per
 *                                  Linux fcntl(2) F_SEAL_FUTURE_WRITE.
 *
 * Bits 3..7 are reserved for future ext-style flag bits (DIRSYNC,
 * NOATIME, etc.) so that the seal block is contiguous + non-colliding.
 *
 * Spec posture: seals compose over inode.tla — adding a flag bit
 * doesn't change the alloc/free/link/unlink state machine; the
 * write/truncate refusal is enforced at the fs-layer wrapper which
 * sits above the inode-tree state machine.
 */
#define STM_INO_FLAG_SEAL_SEAL          0x00000100u
#define STM_INO_FLAG_SEAL_SHRINK        0x00000200u
#define STM_INO_FLAG_SEAL_GROW          0x00000400u
#define STM_INO_FLAG_SEAL_WRITE         0x00000800u
#define STM_INO_FLAG_SEAL_FUTURE_WRITE  0x00001000u

#define STM_INO_FLAG_SEAL_MASK          (STM_INO_FLAG_SEAL_SEAL | \
                                         STM_INO_FLAG_SEAL_SHRINK | \
                                         STM_INO_FLAG_SEAL_GROW | \
                                         STM_INO_FLAG_SEAL_WRITE | \
                                         STM_INO_FLAG_SEAL_FUTURE_WRITE)

/*
 * Orphan-inode marker: an ALLOCATED record with no name, nlink 0. Set
 * by `stm_inode_alloc_anon` (Linux O_TMPFILE) and by the unlink of the
 * last name of an inode that is open (T0.28, stm_inode_unlink_open).
 * Cleared by `stm_inode_materialize` when a name is linked to it.
 *
 * The orphan state is the ONLY way an ALLOCATED inode can have
 * nlink = 0. An orphan nobody holds (stm_inode_open_ref; an anonymous
 * one's creator holds it) is garbage: a crash or a failed free left it,
 * and the next frees and creates in its dataset sweep it
 * (stm_inode_left_next). Models inode.tla's `~ever_linked` shadow var.
 *
 * stm_inode_set cannot change this bit.
 */
#define STM_INO_FLAG_ORPHAN     0x40000000u

/*
 * Reserved internal flag — set on a record whose ino has been freed
 * and is eligible for AllocReused. Since vote 186 the fs retires a
 * freed ino (stm_inode_retire deletes its record) once nothing is keyed
 * to it, except the dataset's highest, which stays FREED as the anchor;
 * a freed ino whose cleanup left a record, and pools from before vote
 * 186, keep more. Encodes the inode.tla FREED state
 * inline within the existing 256-byte struct (no separate state byte
 * in the persisted format). Distinct from si_nlink == 0 which can
 * also represent "unlinked but still open" — the FREED flag is set
 * only when the ino number itself is eligible for reuse with a
 * bumped si_gen.
 *
 * Caller-visible `si_flags` value MUST NOT include this bit; the
 * stm_inode_set / _alloc paths protect callers from setting it.
 */
#define STM_INO_FLAG_FREED      0x80000000u

/*
 * 256-byte inode value. Layout per ARCH §11.3.
 *
 * v2 simplification vs ARCH §11.3.1: the extent-tree-root variant
 * stores `(paddr, gen)` (16 bytes) rather than ARCH's `struct stm_bptr`
 * (57 bytes). v2's existing dataset / extent / cas / snapshot trees
 * also reference their roots by `(paddr, gen)` — AEAD MAC-tag
 * verification at read time replaces v1's BLAKE3 csum field, so the
 * stm_bptr's separate csum is redundant. The 41 bytes saved become
 * additional padding in `si_reserved`.
 *
 * All multi-byte integer fields use the `le*` host-to-LE wrappers
 * defined in `stratum/types.h` so on-disk persistence is endian-stable.
 */
struct __attribute__((packed)) stm_inode_value {
    /* Identity + ownership — 40 bytes. */
    le64    si_ino;            /* inode number (unique within dataset) */
    le64    si_dataset_id;     /* dataset containing this inode */
    le64    si_gen;            /* generation counter (P8-POSIX-1: 0 always) */
    le32    si_mode;           /* file type + permissions (POSIX mode_t) */
    le32    si_uid;            /* owner UID */
    le32    si_gid;            /* owner GID */
    le32    si_nlink;          /* hard-link count */

    /* Timestamps — 48 bytes (4 × 12 each: 8B sec + 4B nsec). */
    le64    si_btime_sec;      /* creation time (immutable; ARCH §11.3) */
    le32    si_btime_nsec;
    le64    si_atime_sec;      /* access time */
    le32    si_atime_nsec;
    le64    si_mtime_sec;      /* content modification */
    le32    si_mtime_nsec;
    le64    si_ctime_sec;      /* metadata change */
    le32    si_ctime_nsec;

    /* Size + flags — 24 bytes. */
    le64    si_size;           /* logical size in bytes */
    le64    si_allocated;      /* blocks actually allocated */
    uint8_t si_data_kind;      /* STM_DATA_* */
    uint8_t si_data_len;       /* bytes of inline / symlink storage used (≤100) */
    le16    si_xattr_count;    /* quick count (auth via xattr-tree walk) */
    le32    si_flags;          /* STM_INO_FLAG_* */

    /* Tagged data union — 100 bytes. */
    union {
        struct {
            le64    paddr;     /* tree root paddr */
            le64    gen;       /* tree root gen for AEAD nonce reconstruction */
            uint8_t pad[84];
        } extent_tree;                      /* STM_DATA_EXTENT */
        uint8_t inline_data[STM_INODE_INLINE_MAX];     /* STM_DATA_INLINE */
        uint8_t symlink_target[STM_INODE_INLINE_MAX];  /* STM_DATA_SYMLINK */
        struct {
            le32    dev_major;
            le32    dev_minor;
            uint8_t pad[92];
        } device;                           /* STM_DATA_DEVICE */
    } si_data;

    /* Content-version (L1/Larder). Bumped on every content/metadata
     * mutation via the single stm_inode_set choke point; monotonic across
     * ino reuse (AllocReused seeds prior+1); preserved through free.
     * DECOUPLED from si_gen — si_gen is the inode-LIFECYCLE generation
     * (fid-staleness), si_cvers is the CONTENT version. Surfaced as the 9P
     * qid.version so a guest cache validates close-to-open (Plan 9 cfs).
     * Carved from the former si_reserved[44]; old pools read 0 (a valid
     * starting version). u32 matches the 9P qid.version width — a wrap
     * after 2^32 mutations to one inode is the inherent-9P v1.x seam. */
    le32    si_cvers;

    /* Reserved (40 bytes) — padding to STM_INODE_SIZE_BYTES. */
    uint8_t si_reserved[40];
};

STM_STATIC_ASSERT(sizeof(struct stm_inode_value) == STM_INODE_SIZE_BYTES,
                  "stm_inode_value must be exactly STM_INODE_SIZE_BYTES (256)");

/* ========================================================================= */
/* In-memory inode index.                                                    */
/* ========================================================================= */

struct stm_inode_index;
typedef struct stm_inode_index stm_inode_index;

/*
 * P9.5-PARALLEL-3 impl-1: opaque per-inode lock handle.
 *
 * `stm_inode_pin` returns a handle that holds a stable mutex for the
 * named inode. The fs.c layer uses this to serialize compound ops on
 * the same inode while allowing concurrent compound ops on disjoint
 * inodes to proceed in parallel.
 *
 * The handle's mutex storage is owned by the inode index — pin bumps
 * its refcount, unpin drops it; when the refcount hits zero, the
 * mutex slot is destroyed and reclaimed. Callers do not free the
 * handle directly.
 */
struct stm_inode_handle;
typedef struct stm_inode_handle stm_inode_handle;

/*
 * Create an empty inode index. The returned handle owns its lock and
 * its records array; callers must `stm_inode_index_close` to free.
 *
 * Returns NULL on allocation failure.
 */
stm_inode_index *stm_inode_index_create(void);

/* The largest ino a create issues: 9P's qid.path carries 48 bits of it
 * (9p.h STM_9P_QID_INO_BITS), so a larger ino would have no qid.path.
 * Retired numbers are never issued again, so a dataset that has taken
 * this many fresh numbers can only reuse FREED records. */
#define STM_INODE_INO_MAX 0xFFFFFFFFFFFFull

/* FREED records a dataset keeps for reuse (vote 189): stm_inode_retire
 * deletes a record only while the dataset holds more FREED records than
 * min(STM_INODE_FREED_RESERVE, live inodes / STM_INODE_FREED_RESERVE_DIV),
 * so in a dataset of 16 or more live inodes a create-and-replace save
 * reuses a number instead of taking a fresh one; below 16 the reserve is
 * 0. Sized from the live inodes now because a kept record holds its
 * space, at any next_ino (vote 190): while a dataset holds more than its
 * share, each free retires one more (stm_inode_freed_surplus), so the
 * reserve shrinks as the dataset does, and an emptied dataset gives its
 * records back to the pool. */
#define STM_INODE_FREED_RESERVE     4096u
#define STM_INODE_FREED_RESERVE_DIV 16u

/* Close + free the index. Safe with NULL. */
void stm_inode_index_close(stm_inode_index *idx);

/*
 * Allocate a fresh inode in `dataset_id`, returning the new inode
 * number in `*out_ino`. `mode` / `uid` / `gid` populate the initial
 * inode value's identity fields; `nlink` starts at 1, all timestamps
 * at 0 (caller is expected to stamp them on the next set), data_kind
 * = STM_DATA_INLINE with len=0 (empty inline file).
 *
 * Ino `0` is reserved (caller-rejected at every public API). No ino above
 * STM_INODE_INO_MAX is issued, fresh or reused: once next_ino passes it,
 * alloc answers STM_ENOSPC unless a FREED record at or below it can be
 * reused, so 9P's qid.path, which carries 48 bits of the ino, never
 * aliases two inos of one dataset (votes 189, 190, 191).
 *
 * Allocation policy: prefer reuse of FREED inos (with si_gen bumped
 * by 1 — models inode.tla's AllocReused action and preserves the
 * (ino, gen) tuple-uniqueness invariant); fall back to a fresh ino
 * at `next_ino[dataset_id]++` when no FREED slot is available
 * (models inode.tla's AllocFresh action with si_gen = 0). The
 * caller cannot select between paths — the allocator picks
 * deterministically based on the FREED set.
 *
 * Refusals:
 *   - NULL idx OR NULL out_ino (STM_EINVAL).
 *   - dataset_id == 0 (STM_EINVAL — root dataset id reserved).
 *   - mode == 0 (STM_EINVAL — non-zero mode required; full S_IFMT
 *     file-type validation is the dirent layer's responsibility at
 *     P8-POSIX-2, since the inode allocator alone cannot distinguish
 *     a regular-file create from a mkdir from a special-file mknod).
 *     [R69 P2-1: contract reconciled — impl checks non-zero, this
 *      docstring previously claimed "file type bits required" which
 *      didn't match the impl. Until P8-POSIX-2 lands the dirent
 *      layer, callers asking for an inode are trusted with mode.]
 *   - STM_ENOMEM if records array can't grow.
 */
STM_MUST_USE
stm_status stm_inode_alloc(stm_inode_index *idx, uint64_t dataset_id,
                              uint32_t mode, uint32_t uid, uint32_t gid,
                              uint64_t *out_ino);

/*
 * P8-POSIX-7a-anon: allocate an ANONYMOUS (orphan) inode. Mirrors
 * `stm_inode_alloc`'s allocation policy (AllocReused-from-FREED
 * preferred, AllocFresh-from-next_ino fallback) but produces an
 * inode with `nlink = 0` and `STM_INO_FLAG_ORPHAN` set in
 * `si_flags`. The orphan state encodes inode.tla's
 * `~ever_linked` shadow var: an orphan inode is ALLOCATED but
 * has never been linked to a dirent.
 *
 * Models inode.tla's `AllocAnon` action. The (ino, si_gen) tuple
 * is unique-across-time per `TupleUniqueAllTime`; gen bumps on the
 * AllocReused path same as `stm_inode_alloc`.
 *
 * Lifecycle: an orphan inode lives until either:
 *   - `stm_inode_materialize` flips it to linked (nlink := 1,
 *     ORPHAN flag cleared) — models `Materialize`.
 *   - `stm_inode_free` frees it explicitly — models `FreeAnon`.
 *
 * NB: regular `stm_inode_link` / `_unlink` REJECT orphan inodes
 * (the orphan must materialize first). The fs.c-layer wrappers
 * route through the appropriate path.
 *
 * Refusals: same shape as `stm_inode_alloc`.
 */
STM_MUST_USE
stm_status stm_inode_alloc_anon(stm_inode_index *idx, uint64_t dataset_id,
                                   uint32_t mode, uint32_t uid, uint32_t gid,
                                   uint64_t *out_ino);

/*
 * P8-POSIX-7a-anon: materialize an orphan inode — flip nlink 0→1
 * and clear `STM_INO_FLAG_ORPHAN` in `si_flags`. Models
 * inode.tla's `Materialize` action: ALLOCATED + nlink=0 +
 * ~ever_linked → ALLOCATED + nlink=1 + ever_linked=TRUE.
 *
 * `si_gen` is preserved (matches the inode.tla's
 * `TupleUniqueAllTime` invariant — the (ino, gen) tuple identity
 * is stable across materialization).
 *
 * Refusals:
 *   - NULL idx OR dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - No record at (dataset_id, ino) OR record FREED (STM_ENOENT).
 *   - Record is NOT in the orphan state (i.e., `STM_INO_FLAG_ORPHAN`
 *     not set OR nlink != 0) — STM_EINVAL. Caller must use
 *     `stm_inode_link` for already-linked inodes.
 */
STM_MUST_USE
stm_status stm_inode_materialize(stm_inode_index *idx, uint64_t dataset_id,
                                    uint64_t ino);

/*
 * Free the inode at (dataset_id, ino): sets `STM_INO_FLAG_FREED` in
 * `si_flags` and clears `si_nlink` to 0, the record's `si_gen`
 * preserved so the next AllocReused at this ino bumps it by 1 —
 * preserving the (ino, gen) tuple-uniqueness invariant from inode.tla
 * (Free). A free at or above the dataset's highest record makes it the
 * anchor; stm_inode_retire may delete a FREED record below it later.
 *
 * Refusals:
 *   - NULL idx OR dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - No record at (dataset_id, ino) OR record already FREED (STM_ENOENT).
 */
/*
 * Bump nlink on (dataset_id, ino). Models inode.tla's `Link` action:
 * ALLOCATED + nlink ≥ 1 + nlink < UINT32_MAX → nlink := nlink + 1.
 * Used by stm_fs_link to add a second-or-later dirent referencing
 * an existing inode (POSIX hard link).
 *
 * Refusals:
 *   - NULL idx OR dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - No record at (dataset_id, ino) OR record FREED (STM_ENOENT).
 *   - nlink at UINT32_MAX (STM_EOVERFLOW — caller must enforce the
 *     POSIX LINK_MAX cap before reaching this).
 */
STM_MUST_USE
stm_status stm_inode_link(stm_inode_index *idx, uint64_t dataset_id,
                              uint64_t ino);

/*
 * Decrement nlink on (dataset_id, ino). Models inode.tla's `Unlink`
 * action: ALLOCATED + nlink ≥ 1 → nlink := nlink - 1. If nlink
 * reaches 0, the inode is freed as stm_inode_free frees it (the
 * record kept FREED with `si_gen` preserved). Caller can detect the cascade-free via *out_freed (if
 * non-NULL) — true iff this unlink was the last reference.
 *
 * Refusals:
 *   - NULL idx OR dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - No record at (dataset_id, ino) OR record FREED (STM_ENOENT).
 *   - nlink at 0 (STM_ECORRUPT — invariant violation; healthy paths
 *     never reach this).
 */
STM_MUST_USE
stm_status stm_inode_unlink(stm_inode_index *idx, uint64_t dataset_id,
                                uint64_t ino, bool *out_freed);

/* What an unlink made of the inode. */
typedef enum {
    STM_INODE_FATE_LINKED   = 0,    /* it has other names */
    STM_INODE_FATE_FREED    = 1,
    STM_INODE_FATE_ORPHANED = 2,    /* open: its last close frees it */
} stm_inode_fate;

/*
 * stm_inode_unlink that says what became of the inode. The last name of
 * an inode somebody holds open (below) leaves an orphan; so does `keep`,
 * for a caller that has not claimed what a free drops -- the count it
 * decided on may have fallen since, and an orphan nobody holds by now
 * goes on the dataset's list for the next sweep (fid.tla UnlinkCommit).
 * The refusals are stm_inode_unlink's, and STM_ENOMEM with nothing
 * changed.
 */
STM_MUST_USE
stm_status stm_inode_unlink_open(stm_inode_index *idx, uint64_t dataset_id,
                                 uint64_t ino, bool keep,
                                 stm_inode_fate *out_fate);

/* Frees the inode whoever holds it: for a create that takes back its own
 * unnamed child. An orphan goes through stm_inode_free_orphan. */
STM_MUST_USE
stm_status stm_inode_free(stm_inode_index *idx, uint64_t dataset_id,
                             uint64_t ino);

/* ========================================================================= */
/* Open inodes (T0.28, vote 69 of 2026-11-05; specs/fid.tla's open model).   */
/*                                                                            */
/* An inode is HELD while a client has it open, on any connection: the index */
/* counts the opens, in RAM, beside the inode's lock slot. An anonymous      */
/* inode is also held by its creator, from stm_inode_alloc_anon until        */
/* stm_inode_materialize, the free or stm_inode_anon_release: that           */
/* incarnation alone, for a rollback can give the ino to another inode. A    */
/* held inode is never freed: its last name's unlink leaves an orphan, and   */
/* the last close frees that. The count and the record change under one      */
/* lock, the index's, so counting an open or a close neither takes the       */
/* per-inode lock nor waits for a writer. (The free after a last close, the  */
/* caller's, takes that lock.)                                               */
/* ========================================================================= */

/*
 * Counts an open of the inode, if it is the incarnation `gen`, and
 * returns its record in *out_value (may be NULL). Wait-free of fs->global:
 * the record is read under `ebr`, the calling thread's handle, not
 * entered; STM_EBUSY or STM_ECORRUPT from that read asks for
 * stm_inode_open_ref_locked, whose caller holds fs->global.
 * Refusals: no such inode, or FREED (STM_ENOENT); another incarnation
 * (STM_ESTALE); STM_ENOMEM; STM_EOVERFLOW at 2^32 - 1 opens.
 */
STM_MUST_USE
stm_status stm_inode_open_ref(stm_inode_index *idx, stm_ebr_thread *ebr,
                              uint64_t dataset_id, uint64_t ino, uint64_t gen,
                              struct stm_inode_value *out_value);
STM_MUST_USE
stm_status stm_inode_open_ref_locked(stm_inode_index *idx,
                                     uint64_t dataset_id, uint64_t ino,
                                     uint64_t gen,
                                     struct stm_inode_value *out_value);

/*
 * Drops one open. Returns true when it was the last hold on an inode that
 * is an orphan, or whose record could not be read: the caller frees it
 * (stm_inode_free_orphan), which looks again. An inode a rollback or its
 * dataset's destruction took away has nothing to free.
 */
STM_MUST_USE
bool stm_inode_open_unref(stm_inode_index *idx, stm_ebr_thread *ebr,
                          uint64_t dataset_id, uint64_t ino);

/* Whether anybody holds the inode's incarnation `gen`. Under its exclusive
 * pin the answer can still change; a write that rests on it asks again
 * under the index's lock (stm_inode_unlink_open, stm_inode_free_orphan). */
STM_MUST_USE
bool stm_inode_is_held(stm_inode_index *idx, uint64_t dataset_id,
                       uint64_t ino, uint64_t gen);

/*
 * Frees the orphan: ALLOCATED + ORPHAN -> FREED. `creator` (or NULL): the
 * caller created the anonymous inode, that incarnation, and its own hold
 * does not count and ends. Refusals: no record, FREED, or not the
 * creator's incarnation (STM_ENOENT); not an orphan (STM_EINVAL); held
 * (STM_EBUSY: the last close frees it); engine errors verbatim. The caller
 * has the exclusive pin.
 */
STM_MUST_USE
stm_status stm_inode_free_orphan(stm_inode_index *idx, uint64_t dataset_id,
                                 uint64_t ino, const uint64_t *creator);

/*
 * Before records keyed by an orphan go while its own stays (a free in
 * steps): raises its generation, so that no open by the one it had finds it
 * (STM_ESTALE), and ends its creator's hold. Refuses as
 * stm_inode_free_orphan, under the same lock hold as the raise. The caller
 * has the exclusive pin.
 */
STM_MUST_USE
stm_status stm_inode_orphan_doom(stm_inode_index *idx, uint64_t dataset_id,
                                 uint64_t ino, const uint64_t *creator);

/* Whether an anonymous inode's creator holds this ino, and in *out_gen
 * which incarnation. */
STM_MUST_USE
bool stm_inode_anon_gen(stm_inode_index *idx, uint64_t dataset_id,
                        uint64_t ino, uint64_t *out_gen);

/* The end of the creator's hold on the incarnation `gen`: somebody else has
 * the inode open, or it is gone. False: that incarnation has none. */
bool stm_inode_anon_release(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino, uint64_t gen);

/* How many of a dataset's left orphans the index lists at once, in each of
 * its two parts. A full sweep that gives up after more that stay could have
 * lost one to the list that it never tried (left_list.tla, Bound <= Cap). */
#define STM_INODE_LEFT_MAX  64u

/* One sweep of a dataset's left orphans; zeroed but for `full` and `epoch`
 * before its first stm_inode_left_next. The index points at it from an offer
 * to its stm_inode_left_settle. */
typedef struct stm_inode_left_sweep {
    bool     full;      /* for an op the pool has no room for */
    bool     added;     /* the one in hand was added, not scanned */
    bool     scanned;   /* it has scanned from the start for lost ones */
    uint64_t epoch;     /* not full: what found no room in it is passed over */
    uint64_t tick;      /* which sweep it is */
    uint64_t ds, ino;   /* the one in hand; ino 0: none */
    uint64_t from;      /* its tick on the list, 0 from a scan */
    uint64_t take;      /* which taking it is; 0: it is in another's hand */
    uint64_t at;        /* the latest tick as it was offered */
    uint64_t met;       /* the last of the others' in hand it was offered */
    struct stm_inode_left_sweep *next;
} stm_inode_left_sweep;

/* What became of an orphan a sweep had in hand. */
typedef enum {
    STM_INODE_LEFT_GONE,    /* it is freed: by this sweep, or before it came */
    STM_INODE_LEFT_PASSED,  /* somebody holds it: his close frees it */
    STM_INODE_LEFT_STAYS,   /* its free failed: listed for a later sweep */
    STM_INODE_LEFT_LATER,   /* it was not tried with a commit: listed as it was */
} stm_inode_left_fate;

/*
 * The orphans left for somebody to free: those the dataset's first
 * allocation or free after a mount (or a rollback) found, and those
 * stm_inode_left_add names. Those are a free's that failed: `tick`, what
 * stm_inode_left_tick was as it began (0: none with a commit was tried), and
 * `epoch`, if it was for want of room, the one it began in
 * (specs/left_list.tla, left_two.tla).
 * stm_inode_left_next takes one off the list into the sweep's hand, and the
 * caller says with stm_inode_left_settle what became of it before it asks for
 * the next; *out_ino 0: this sweep has been offered all. A full sweep starts
 * the first scan if nothing has, and another for those the list had no room
 * for as long as it has yet to try one, and is offered at last what other
 * sweeps have in hand: the caller's
 * free of one waits for theirs at the inode's pin. When it ends at 0 with
 * nothing freed, fewer than STM_INODE_LEFT_MAX that stay, and
 * stm_inode_left_freed as it was before the op was refused, every orphan of
 * the dataset nobody held since then has had a free with a commit fail, but
 * for one whose last close still runs: that close frees or lists it.
 * A scan that fails is given up: the rest of its orphans wait for the next
 * one from the start, or the next mount.
 * stm_inode_left_any says, lock-free, whether any dataset lists one;
 * stm_inode_left_freed counts those sweeps have freed or found freed, and
 * the steps of a free that dropped records (stm_inode_left_went).
 */
STM_MUST_USE
bool stm_inode_left_any(const stm_inode_index *idx);
STM_MUST_USE
uint64_t stm_inode_left_freed(const stm_inode_index *idx);
void stm_inode_left_went(stm_inode_index *idx);
STM_MUST_USE
stm_status stm_inode_left_next(stm_inode_index *idx, uint64_t dataset_id,
                               stm_inode_left_sweep *sw, uint64_t *out_ino);
void stm_inode_left_settle(stm_inode_index *idx, stm_inode_left_sweep *sw,
                           stm_inode_left_fate fate, uint64_t epoch);
STM_MUST_USE
uint64_t stm_inode_left_tick(stm_inode_index *idx);
void stm_inode_left_add(stm_inode_index *idx, uint64_t dataset_id,
                        uint64_t ino, uint64_t tick, uint64_t epoch);

/*
 * Retire the FREED record of (dataset_id, ino): delete it, so the ino is
 * never issued again (vote 186, OPEN-BUGS (bw); inode.tla Retire). Call
 * it only once nothing else is keyed to the ino (xattrs, dirents,
 * extents): an unretired FREED record is reused, and the create that
 * reuses it clears what is left.
 * The record stays FREED, and this answers STM_OK, when any of these
 * holds (vote 189):
 *   - it is the dataset's highest record, the anchor the next alloc
 *     takes: next_ino is derived from the highest record at mount, so it
 *     must outlive every retired ino;
 *   - the dataset holds at most min(STM_INODE_FREED_RESERVE, live
 *     inodes / STM_INODE_FREED_RESERVE_DIV) FREED records, this one
 *     included.
 * A retire raises the dataset's retired floors past the record's si_gen
 * and si_cvers; stm_inode_dsstate_raise_floors folds them in, because
 * the scan of a tree a rollback discards cannot see a deleted record.
 * Refusals: NULL idx, dataset_id or ino 0, no dataset index (STM_EINVAL);
 * no FREED record (STM_ENOENT); engine errors verbatim.
 */
STM_MUST_USE
stm_status stm_inode_retire(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino);

/*
 * The FREED record of dataset_id a free should retire beyond its own,
 * while the dataset holds more FREED records than its reserve (above):
 * one below the highest record, never `skip_ino`, reusable or not, in
 * key order from past the one offered last, so a record that cannot go
 * does not hold back the others; that one again once no other is left.
 * *out_ino 0: none (within the reserve, or no candidate). The caller pins it (stm_inode_pin_freed_try),
 * checks nothing is keyed to it, and calls stm_inode_retire, which
 * decides again under the index lock.
 * Refusals: NULL idx or out_ino, dataset_id 0, no dataset index
 * (STM_EINVAL); engine errors verbatim.
 */
STM_MUST_USE
stm_status stm_inode_freed_surplus(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t skip_ino, uint64_t *out_ino);

/*
 * Look up the inode at (dataset_id, ino). Returns the 256-byte value
 * via `*out_value`.
 *
 * Refusals:
 *   - NULL idx OR NULL out_value (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - No record OR record FREED (STM_ENOENT).
 */
STM_MUST_USE
stm_status stm_inode_lookup(const stm_inode_index *idx,
                               uint64_t dataset_id, uint64_t ino,
                               struct stm_inode_value *out_value);

/*
 * 9.8-LF-3: wait-free sibling of stm_inode_lookup. Same semantics, same
 * arg shape, but skips the inode-index internal mutex and reads through
 * the engine's lock-free concurrent path. Used by stm_fs_stat / _lookup /
 * other LF-3 ported read ops.
 *
 * Caller contract:
 *   - `ebr` is the calling thread's registered EBR handle; the caller
 *     MUST have already called stm_ebr_enter(ebr) before this call and
 *     MUST call stm_ebr_exit(ebr) after. Composability across multiple
 *     subsystem reads in one fs op (e.g. dirent+inode for lookup) — one
 *     enter spans them all, but each call may drop and re-enter the pin
 *     while it resolves the dataset engine
 *     (stm_dataset_index_get_engine_pinned): carry only copied values,
 *     never an EBR-protected pointer, from one call to the next.
 *   - Returns IDENTICAL refusal codes to stm_inode_lookup.
 *
 * Reader-vs-writer caveat (LF-2 carry, lifted at LF-BE-prepend): the
 * inode index's internal mutex normally serialises mutators (set / alloc
 * / free) against lookup. The concurrent variant skips that mutex; a
 * concurrent writer's stm_btree_engine_insert mutates base nodes in
 * place, which can tear the reader's descent. The LF-2 substrate's
 * mvcc_root publish + EBR pin protects against retired-node UAF but not
 * against in-flight base-node mutation. BE-prepend closes the gap by
 * shifting writers to chain-prepend instead of in-place mutate. Pre-LF-
 * BE-prepend, callers should expect to OCCASIONALLY surface
 * STM_ECORRUPT under contention; the v1.0 audit (R171) pins the gap.
 */
STM_MUST_USE
stm_status stm_inode_lookup_concurrent(const stm_inode_index *idx,
                                          stm_ebr_thread *ebr,
                                          uint64_t dataset_id, uint64_t ino,
                                          struct stm_inode_value *out_value);

/*
 * Replace the inode value at (dataset_id, ino). The caller-provided
 * `in_value` MUST have `si_ino` and `si_dataset_id` matching the
 * lookup key; `si_gen` MUST match the record's stored gen (so callers
 * cannot accidentally overwrite the spec's tuple-uniqueness invariant
 * via a buggy gen value); `si_data_kind` MUST be one of STM_DATA_*.
 * The 40-byte `si_reserved` region is zeroed on every successful
 * Set so a future format extension reading those bytes inherits a
 * defined-zero value rather than caller-controlled noise. [R69 P3-2
 * + P3-3: reserved-passthrough + data_kind-passthrough hardened.]
 *
 * L1/Larder: `si_cvers` (the content-version) is OWNED by this path,
 * not the caller — the caller-provided si_cvers is ignored; Set
 * preserves the stored value across a no-op and bumps it by one on a
 * real (non-elided) write. si_gen stays the caller-matched lifecycle
 * generation (a reuse raises it, and stm_inode_orphan_doom).
 *
 * Refusals:
 *   - NULL idx OR NULL in_value (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - in_value->si_ino mismatch (STM_EINVAL).
 *   - in_value->si_dataset_id mismatch (STM_EINVAL).
 *   - in_value->si_gen mismatch (STM_EINVAL — protects the tuple
 *     uniqueness invariant from caller error).
 *   - in_value->si_data_kind not in {STM_DATA_EXTENT, STM_DATA_INLINE,
 *     STM_DATA_SYMLINK, STM_DATA_DEVICE} (STM_EINVAL — protects
 *     downstream union readers from undefined kind values).
 *   - No record OR record FREED (STM_ENOENT).
 */
STM_MUST_USE
stm_status stm_inode_set(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino,
                            const struct stm_inode_value *in_value);

/* ========================================================================= */
/* Per-inode locks (P9.5-PARALLEL-3 impl-1).                                 */
/*                                                                            */
/* `stm_inode_pin` acquires a per-inode lock for (dataset_id, ino) and        */
/* returns an opaque handle. While an EXCLUSIVE handle is held, no other pin  */
/* on the SAME (dataset_id, ino) succeeds — pins on disjoint inodes proceed   */
/* in parallel. RC-2 made the slot lock a rwlock: `stm_inode_pin_shared`      */
/* takes the read side (same-inode shared pins coexist; either side excludes  */
/* the other). The slot is allocated from a hash-keyed pool owned by the      */
/* inode index; slots are refcounted and reclaimed when the last unpin drops  */
/* the refcount to zero.                                                      */
/*                                                                            */
/* Spec composition: realizes the `inode_lock_holder[i] = w` action of        */
/* `specs/compound_ops_per_inode.tla` -- the writer acquires the per-inode  */
/* lock and HOLDS it for the full body of the compound op.                   */
/*                                                                            */
/* Lock-order discipline (caller's responsibility): for multi-inode ops the   */
/* caller MUST pin in ASCENDING (dataset_id, ino) order. The spec's           */
/* `NoCircularWait` invariant relies on this discipline; out-of-order         */
/* acquisition produces the canonical 2-cycle deadlock between writers.       */
/*                                                                            */
/* TOCTOU posture: pin re-validates (dataset_id, ino) exists AND is not       */
/* FREED while holding both the inode index's internal lock AND the per-     */
/* inode mutex. A successful pin guarantees that, until the matching         */
/* unpin, no other writer can mutate the inode's value via stm_inode_set     */
/* (the writer-must-hold-inode-lock-for-mutation discipline).                 */
/* ========================================================================= */

/*
 * Acquire the per-inode mutex for (dataset_id, ino) and return a handle
 * via `*out_handle`.
 *
 * Blocks if another caller holds the lock for the same (dataset_id, ino);
 * proceeds immediately if a different inode's lock is held by another
 * caller.
 *
 * Refusals:
 *   - NULL idx OR NULL out_handle (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - No record at (dataset_id, ino) OR record FREED (STM_ENOENT).
 *   - STM_ENOMEM if the lock-slot pool can't grow.
 *
 * Lock-order: this function takes idx's internal mutex briefly to bump
 * the slot's refcount, releases it, then acquires the per-inode mutex,
 * then re-takes idx's mutex briefly to verify the inode is still
 * allocated. The full pin DOES NOT compose with any caller-held lock
 * (it must be the outermost layer of any compound op's lock chain
 * INSIDE fs->global SH).
 */
STM_MUST_USE
stm_status stm_inode_pin(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino, stm_inode_handle **out_handle);

/* Counts an open of the inode `handle` pins (stm_inode_open_ref): a
 * create's, before its child can be unlinked. */
void stm_inode_open_pinned(stm_inode_index *idx, stm_inode_handle *handle);

/*
 * stm_inode_pin that never waits for the per-inode lock: when another
 * holder has it, returns STM_EBUSY with nothing pinned. Every other
 * refusal is stm_inode_pin's (whose index waits a seal out, so STM_EBUSY
 * means only the held lock). For a caller that may hold what the lock's
 * holder waits for.
 */
STM_MUST_USE
stm_status stm_inode_pin_try(stm_inode_index *idx, uint64_t dataset_id,
                                uint64_t ino, stm_inode_handle **out_handle);

/*
 * stm_inode_pin_try for a FREED record: the same per-inode lock, held
 * while the record is FREED, so a create that reuses the ino waits for it
 * before touching what is keyed to the ino. STM_ENOENT when there is no
 * FREED record (an allocated one included), STM_EBUSY when held.
 */
STM_MUST_USE
stm_status stm_inode_pin_freed_try(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t ino,
                                   stm_inode_handle **out_handle);

/* Wait out whoever holds inode `ino`'s pin exclusive, or waits to; shared holders
 * are not waited for. A pin of one that is gone answers STM_ENOENT at once, though
 * whoever freed it may still be giving back what it held. This blocks as a pin
 * does: the caller holds no pin, and no lock a pin's holder waits for. */
void stm_inode_pin_wait(stm_inode_index *idx, uint64_t dataset_id, uint64_t ino);

/*
 * RC-2: acquire the per-inode lock SHARED for (dataset_id, ino).
 *
 * The reader-side pin of docs/rc-design.md RC-I2: the extent read path
 * holds this across its whole multi-extent read so a same-inode
 * write/truncate/punch (which hold the EXCLUSIVE pin) cannot interleave
 * mid-read — the read observes either the pre-image or the post-image,
 * never a mix. Same-inode SHARED pins coexist (concurrent readers of
 * one file proceed in parallel); disjoint inodes never contend.
 *
 * Identical refusals + TOCTOU re-validation as stm_inode_pin (a reader
 * pinning a freed/missing inode gets STM_ENOENT). Release with the same
 * stm_inode_unpin (mode-blind). A thread MUST NOT take a shared pin on
 * an inode it already holds exclusively (same-thread rd-after-wr is
 * EDEADLK/deadlock); no in-tree path does — the shared pin's callers
 * are stm_fs_read and stm_fs_listxattr's SH fallback, neither invoked
 * under a held pin.
 *
 * Writer starvation posture: the slot lock prefers writers on every C
 * library (stm_rwlock), so a stream of readers cannot starve a pinned
 * mutator. Documented in docs/reference/29-concurrency.md.
 */
STM_MUST_USE
stm_status stm_inode_pin_shared(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t ino,
                                   stm_inode_handle **out_handle);

/*
 * Release the per-inode lock held by `handle` (either mode). Safe with
 * NULL handle (no-op). After return the handle is invalid — do not
 * dereference.
 *
 * If this unpin drops the slot's refcount to zero, the slot is freed.
 * If other pinners hold references (refcount > 0 after decrement), the
 * slot remains for them; their unpin will eventually reclaim it.
 */
void stm_inode_unpin(stm_inode_index *idx, stm_inode_handle *handle);

/*
 * P9.5-PARALLEL-3 impl-2: pin two inodes safely.
 *
 * Acquires per-inode mutexes for BOTH `(ds_a, ino_a)` AND `(ds_b, ino_b)`
 * in canonical ASCENDING `(dataset_id, ino)` order, regardless of the
 * order the caller specifies them. Returns the handles in the order the
 * caller passed: `*out_a` corresponds to `(ds_a, ino_a)` and `*out_b` to
 * `(ds_b, ino_b)`.
 *
 * The ascending-order rule is the canonical Linux vnode lock-ordering
 * discipline (matches `lock_two_inodes` in `fs/inode.c`). Two writers
 * pinning the same pair via this helper cannot cycle — they both
 * acquire `ino_min` before `ino_max`, so a 2-cycle is impossible.
 *
 * Spec composition: realizes the `compound_ops_per_inode.tla` lock-
 * acquisition rule that writers acquire each target inode in ascending
 * order from their `op_targets[w]` set. Single-call helper for the
 * common 2-inode case (unlink, mkdir, link).
 *
 * Permitted SAME-(ds, ino) call: when `ds_a == ds_b AND ino_a == ino_b`
 * this is REFUSED with STM_EINVAL — the caller would otherwise deadlock
 * on the second pin (same slot mutex, same thread, ERRORCHECK aborts).
 * Use a single `stm_inode_pin` for that case.
 *
 * Refusals:
 *   - NULL idx OR NULL out_a OR NULL out_b (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 on either pair (STM_EINVAL).
 *   - ds_a == ds_b AND ino_a == ino_b (STM_EINVAL — see above).
 *   - Either record missing or FREED (STM_ENOENT; the function rolls
 *     back the first pin on second-pin failure).
 *   - STM_ENOMEM if the lock-slot pool can't grow.
 *
 * On any non-OK return, BOTH `*out_a` and `*out_b` are set to NULL and
 * no pin is held.
 */
STM_MUST_USE
stm_status stm_inode_pin_two(stm_inode_index *idx,
                                uint64_t ds_a, uint64_t ino_a,
                                uint64_t ds_b, uint64_t ino_b,
                                stm_inode_handle **out_a,
                                stm_inode_handle **out_b);

/*
 * P9.5-PARALLEL-3 impl-3: pin N inodes safely (generalised pin_two).
 *
 * Caller provides `requests[]` of length `n`; the function pins each
 * `(dataset_id, ino)` in canonical ASCENDING `(dataset_id, ino)` order
 * regardless of the order they appear in `requests[]`, and returns
 * `out_handles[]` in CALLER SLOT ORDER (i.e., `out_handles[k]` is the
 * handle for `requests[k]`).
 *
 * The ascending-order rule scales pin_two's canonical Linux vnode
 * lock-ordering discipline to arbitrary N. Two writers pinning the
 * SAME `requests[]` set (in any order) cannot deadlock — they both
 * acquire in (ds, ino) ascending order from their set. Writers with
 * different but OVERLAPPING sets cannot cycle either, because every
 * pair on both writers' acquisition stacks is ascending.
 *
 * Permitted N: `1 <= n <= STM_INODE_PIN_MANY_MAX` (defined below as
 * 16; ample for the 4-inode rename case + any forward-noted op).
 *
 * Refusals:
 *   - NULL idx, NULL requests, NULL out_handles (STM_EINVAL).
 *   - n == 0 OR n > STM_INODE_PIN_MANY_MAX (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 on ANY request (STM_EINVAL).
 *   - DUPLICATE `(dataset_id, ino)` pair in `requests[]` (STM_EINVAL —
 *     same posture as pin_two; the caller would deadlock on the
 *     duplicate's per-slot ERRORCHECK mutex). Callers MUST dedupe
 *     upstream (the rename impl does this when src_parent ==
 *     dst_parent OR ino_a == ino_b).
 *   - Any record missing or FREED at pin time (STM_ENOENT; previously-
 *     acquired pins are released).
 *   - STM_ENOMEM if the lock-slot pool can't grow.
 *
 * On any non-OK return, EVERY entry in `out_handles[0..n-1]` is set to
 * NULL and no pin is held.
 *
 * For N=2 callers should prefer `stm_inode_pin_two` (more readable, no
 * internal sort). For N=1, prefer `stm_inode_pin`. This helper exists
 * for N=3 and N=4 (rename) + future ops.
 */
#define STM_INODE_PIN_MANY_MAX 16u

struct stm_inode_pin_request {
    uint64_t dataset_id;
    uint64_t ino;
};

STM_MUST_USE
stm_status stm_inode_pin_many(stm_inode_index *idx,
                                 const struct stm_inode_pin_request *requests,
                                 size_t n,
                                 stm_inode_handle **out_handles);

/*
 * Count ALLOCATED inodes in `dataset_id`. FREED records are excluded.
 *
 * Refusals:
 *   - NULL idx OR NULL out_count (STM_EINVAL).
 *   - dataset_id == 0 (STM_EINVAL).
 */
STM_MUST_USE
stm_status stm_inode_count_for_ds(const stm_inode_index *idx,
                                     uint64_t dataset_id,
                                     size_t *out_count);

/*
 * Read the per-dataset `next_ino` high-water mark — the value the
 * NEXT alloc would return for a fresh slot (i.e., when no FREED ino
 * is available for reuse). FREED inos are reused with a bumped gen
 * before next_ino is touched.
 *
 * With no dataset index attached, a dataset no op has touched answers
 * 0. Otherwise an unseeded dataset is seeded first, with a scan of its
 * live engine borrowed from the dataset index: the caller holds
 * fs->global (SH is enough), which keeps a rollback or destroy from
 * retiring that engine under the scan. The answer is then past every
 * ino the dataset's records hold and every ino this mount issued in
 * it. A dataset that holds allocator state but that the seed cannot
 * find (STM_ENOENT) answers that state's high-water mark.
 *
 * Refusals:
 *   - NULL idx OR NULL out_next (STM_EINVAL).
 *   - dataset_id == 0 (STM_EINVAL).
 *   - a seed that fails, except with STM_ENOENT for a dataset that
 *     holds allocator state: the seed's status (STM_ECORRUPT for a
 *     record that fails validation, STM_EBUSY, STM_ENOMEM, a backend
 *     error).
 *   - a dataset no op has touched since the mount, whose seed fails:
 *     the seed's status (STM_ENOENT for a dataset that does not
 *     exist), and no state is kept for it.
 */
STM_MUST_USE
stm_status stm_inode_next_ino(const stm_inode_index *idx,
                                 uint64_t dataset_id,
                                 uint64_t *out_next);

/*
 * Drop the cached per-dataset alloc seed (next_ino high-water +
 * freed-reuse gate) so the NEXT alloc-shaped op re-seeds from the LIVE
 * engine. Call after an engine-root swap discards the tree the seed
 * was derived from — stm_fs_rollback_snapshot's set_engine_root is the
 * caller (9.8-BE chunk 9b; the Area-S audit F1 / "inode twin of
 * Area-D F2" closure from phase-9.8-design.md 5.1.1).
 *
 * next_ino itself stays MONOTONE across the re-seed (the seed takes
 * max with the in-RAM value, which stm_inode_dsstate_raise_floors has
 * lifted past every ino of the discarded tree, seeded or not): a
 * rollback never makes an ino the discarded tree handed out FRESH again. An ino the rolled-back tree
 * holds FREED is reused as usual; stm_inode_dsstate_raise_floors, run
 * before the swap, keeps that reuse from re-issuing an identity. The
 * re-seed makes the freed_count / freed_scan_lo reuse gate exact again.
 *
 * A dataset with no cached seed is a no-op. NULL idx / dataset_id 0
 * are no-ops (nothing to invalidate).
 */
void stm_inode_dsstate_invalidate(stm_inode_index *idx, uint64_t dataset_id);

/* Drop dataset `dataset_id`'s allocation state: the dataset is destroyed
 * and its id is never reused. */
void stm_inode_dsstate_forget(stm_inode_index *idx, uint64_t dataset_id);

/*
 * Run just before an engine-root swap discards a dataset's tree (the
 * snapshot rollback): scans that tree's INODE subspace and raises the
 * dataset's floors past the largest si_gen and si_cvers any record in it
 * holds, and lifts next_ino past every ino in it. For the rest of the
 * mount a reuse stamps si_gen >= the gen floor, every si_cvers stamp
 * (reuse or stm_inode_set) is >= the cvers floor and no ino the tree
 * held is FRESH again (even in a mount that had not yet seeded the
 * dataset's allocator), so no (ino, si_gen) or (ino, si_cvers) the
 * discarded tree issued, which a live 9P fid or a Larder entry may still
 * hold, is issued again. The floors live in RAM only (a remount ends the 9P
 * sessions that hold either) and only ever rise. A tree with no records
 * raises nothing from the scan.
 * The retired floors (stm_inode_retire) are folded in on every call that
 * reaches the dataset's state, whatever the scan finds or answers: the
 * scan cannot see a record a retire deleted this mount.
 *
 * Returns STM_EINVAL on NULL idx / dataset_id 0 / no dataset index,
 * STM_ENOMEM, or the scan's error (STM_ECORRUPT on a bad record; a seal
 * is waited out); on a scan error only the retired floors
 * have been folded in.
 */
STM_MUST_USE
stm_status stm_inode_dsstate_raise_floors(stm_inode_index *idx,
                                         uint64_t dataset_id);

/* ========================================================================= */
/* Persistence (9.7-impl-1c-ii: per-dataset metadata-tree engines).            */
/*                                                                            */
/* As of 9.7-impl-1c-ii the inode module owns NO storage of its own. Each    */
/* dataset's inode records live in that dataset's per-dataset btree_engine   */
/* (the substrate from 9.7-impl-1c-i), keyed by `stm_metakey_compose`:       */
/*                                                                            */
/*   key (9 bytes): le8 STM_METAKEY_KIND_INODE || be64 ino                  */
/*   value (256 bytes): the full struct stm_inode_value (FREED state         */
/*   inline via STM_INO_FLAG_FREED in si_flags; a free upserts the FREED     */
/*   record, so AllocReused can re-issue the ino with a bumped gen, and only */
/*   stm_inode_retire engine-deletes one).                                    */
/*                                                                            */
/* The dataset id is folded into the engine's AEAD additional-data via the   */
/* engine's tree_id; cross-dataset substitution attacks fail decrypt.        */
/* That is why the key no longer carries the dataset_id prefix it had at    */
/* P8-POSIX-1b / 9.6-impl-4b-ii.                                              */
/*                                                                            */
/* The pool-global `ub_inode_root` / `ub_inode_root_gen` / `ub_inode_csum`   */
/* fields are stamped ZERO at 1c-ii; the inode_csum slot in the pool        */
/* Merkle root is also zero. The per-dataset engine roots are transitively  */
/* covered by `main_csum` (the dataset_index tree's root csum, which        */
/* serializes each slot's (di_tree_root, di_root_gen, di_root_csum)         */
/* triple). Full UB field retirement to reserved-on-the-wire happens at    */
/* 1c-vi when all four pool-global engines (inode, dirent, xattr, extent)  */
/* are retired together.                                                    */
/*                                                                            */
/* `next_ino` per-dataset high-water mark stays in RAM, lazily seeded on   */
/* first alloc-shaped op per dataset via an engine_scan over that dataset's */
/* INODE subspace.                                                           */
/* ========================================================================= */

/*
 * 9.7-impl-1c-ii: attach the dataset index. The inode module borrows the
 * `ds_idx` pointer; the caller MUST keep it alive for the inode index's
 * lifetime. The attach is one-time — re-binding returns STM_EINVAL.
 *
 * Lifetime: idx and ds_idx are typically both owned by stm_sync; they
 * are created together at open and destroyed together at close. The
 * borrow is safe by construction in the production path.
 *
 * Every public inode op resolves the dataset's per-dataset engine via
 * the attached ds_idx, lazily opening the engine on first use per
 * `stm_dataset_index_get_engine`.
 *
 * Refusals:
 *   - NULL idx OR NULL ds_idx (STM_EINVAL).
 *   - Re-attach (STM_EINVAL — the attach is one-time).
 */
STM_MUST_USE
stm_status stm_inode_index_attach_dataset_index(stm_inode_index *idx,
                                                stm_dataset_index *ds_idx);

/* ========================================================================= */
/* 9.7-impl-5: readable .snaps support — frozen-tree inode lookup.            */
/* ========================================================================= */

/*
 * Look up the inode at `ino` in the FROZEN tree rooted at
 * `(root_paddr, root_gen, root_csum)`. Opens a THROWAWAY read-only engine
 * via the attached `ds_idx`, performs one `stm_btree_engine_lookup` on the
 * KIND_INODE metakey, decodes + validates the 256-byte inode value, and
 * destroys the engine. No live engine is touched; no slot is materialized.
 *
 * Used by `stm_fs_stat` and friends on synthetic snapshot-view inodes
 * (the `.snaps/<name>/...` mount surface — design §8). The triple is the
 * snapshot's captured tree-root from `stm_snapshot_entry`. `dataset_id`
 * is the snapshot's dataset (used as the AEAD `tree_id`).
 *
 * The decoder runs the SAME full structural validation as the live
 * `stm_inode_lookup` (R69/R70/R71/R77/R85 carry) — a corrupt frozen
 * record is surfaced as STM_ECORRUPT.
 *
 * An all-zero triple (the "empty dataset" sentinel) returns STM_ENOENT
 * (no inodes in an empty tree).
 *
 * Refusals:
 *   - NULL idx / out_value / dataset_id == 0 / ino == 0 / no ds_idx
 *     attached → STM_EINVAL.
 *   - STM_ENOENT if no inode record at `ino` in the frozen tree.
 *   - STM_ECORRUPT on Merkle / decoder failure; STM_EBADTAG on AEAD.
 */
STM_MUST_USE
stm_status stm_inode_lookup_at_root(const stm_inode_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       uint64_t ino,
                                       struct stm_inode_value *out_value);

/*
 * Every inode record of `dataset_id`'s tree at an arbitrary triple (a
 * snapshot's) decodes as a lookup would have it: STM_ECORRUPT at the first
 * that does not; a node that does not read answers as the scan does. An
 * all-zero triple is the empty tree (STM_OK). Takes the index's lock, then
 * the dataset index's.
 */
STM_MUST_USE
stm_status stm_inode_verify_engine_at(stm_inode_index *idx, uint64_t dataset_id,
                                      uint64_t root_paddr, uint64_t root_gen,
                                      const uint8_t root_csum[32]);

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Every inode record of the dataset (*out_total) and the FREED ones
 * among them (*out_freed), from a scan of its INODE subspace. */
STM_MUST_USE
stm_status stm_inode_records_for_test(stm_inode_index *idx,
                                      uint64_t dataset_id,
                                      size_t *out_total, size_t *out_freed);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_INODE_H */
