# 07 — Superblock + sync (commit protocol)

## Purpose

Two tightly coupled modules:

- **`sb`** — the on-disk superblock layout: 4-region label layout,
  4 KiB uberblock structure, commit-ring slot addressing, encode /
  decode / csum. Pure format. No I/O of its own — it speaks bytes
  to `bdev` via sync.
- **`sync`** — the commit-protocol coordinator: drives the 2-phase
  multi-device quorum commit, manages the uberblock ring rotation,
  hosts the per-dataset keyschema, mediates between alloc + pool +
  keyschema during commit and mount.

Together these implement ARCHITECTURE §5 (Superblock + quorum) and
§3.7 (Commit protocol).

## Label + ring layout (sb)

```
Per-device regions (ARCH §5.3.1):

  [ Label 0 | Label 1 |   margin   | Bootstrap pool | data area | Label 2 | Label 3 ]
  ^         ^         ^            ^                ^           ^         ^
  0         256K      512K         1 MiB            bpool_end   end-512K  end-256K

  end = the size the device's roster entry recorded when it joined the
  pool (since v35), not its current size.

Each label (256 KiB) is 63 uberblock slots + 1 mirror slot:

  Slot 0:  ub_gen % slots_per_label == 0 landing pad
  Slot 1:  ub_gen % slots_per_label == 1 landing pad
  ...
  Slot 62: ub_gen % slots_per_label == 62 landing pad
  Slot 63: the device's identity record (since v36; the slot was
           reserved for a pool-config mirror no version wrote)
```

Layout constants (`include/stratum/super.h:103-107`):

| Constant | Value | Meaning |
|---|---|---|
| `STM_UB_SIZE` | 4096 | One uberblock. |
| `STM_LABEL_SIZE` | 256 KiB (64 × UB) | One label region. |
| `STM_LABELS_PER_DEVICE` | 4 | 2 at head, 2 at tail. |
| `STM_UB_SLOTS_PER_LABEL` | 63 | Commit-ring slots. |
| `STM_UB_MIRROR_SLOT` | 63 | Not a ring slot: the identity record (v36). |
| `STM_DEVICE_MIN_BYTES` | 8 MiB | Minimum device size. |

Ring placement per generation (since v34):

```
slot = gen % STM_UB_SLOTS_PER_LABEL          // 0..62, in every label
```

Each generation's uberblock goes to that slot of all four labels: its
`STM_UB_COPIES` copies, two to a flush or four ("A slot's copies in
flight", below). A device confirms the write only when all four copies
were written and flushed (`STM_UB_COPIES_REQUIRED`; a reservation is
confirmed with two, and has four once its final has), so a
successful write leaves no other bytes at the slot, and copies of one
generation differ only after a write that failed. The ring holds 63
generations, about 31 commits (a commit spends a reservation and a
final). Before v34 each generation went to one label (label gen % 4),
one copy, 252 generations; a v34 build reads no earlier pool.

### Identity record (v36, vote 165)

Slot 63 of every label holds `stm_dev_identity` (`include/stratum/super.h`):
`id_magic` "STRATIDN" (not `STM_UB_MAGIC`, so no ring scan takes it for an
uberblock), `id_version` 1, `id_flags` 0, `id_pool_uuid`,
`id_device_uuid`, `id_device_bytes` (the size the device joined with:
the layout of labels 2 and 3 when it holds no uberblock), reserved bytes
zero, and `id_csum`, BLAKE3-256 of [0, 4064). `stm_id_decode` answers
STM_ENOENT without the magic, STM_EBADVERSION at another record version,
STM_ECORRUPT at a csum that fails or a verified record no build writes
(nonzero flags or reserved bytes, a zero uuid, a size no layout has).

`stm_sb_join_device(d, pool_uuid, device_uuid)` makes a device a member,
once, before its first uberblock: zero all four labels at its layout,
fsync, write the record to slot 63 of each, fsync (`JOIN_DEVICE_OPS` = 10
device ops in the tests). Create joins every live slot after its no-write
checks (a live slot without a bdev STM_ENODEV, FAULTED STM_EIO, read-only
STM_EROFS); `stm_pool_add_device` joins the device before appending it,
so add and replace's add step write it too. Nothing rewrites it. A crash
before the second fsync leaves a device with no record (missing at the
open, below); writing the record first could leave this pool's record
beside another pool's ring. Creating or adding over a used disk clears
its old uberblocks (closes OPEN-BUGS (bb); `stm_fs_format` no longer
wipes labels itself).

`stm_sb_identity_read(d, out)` reads labels 0 and 1, then labels 2 and 3
at the device's layout; a tail copy must also lie where its own
`id_device_bytes` puts it. The first copy that decodes is the record
(copies are written alike and never rewritten); with none: STM_EIO if a
copy could not be read, else STM_ECORRUPT, else STM_EBADVERSION, else
STM_ENOENT. Out of scope, as ZFS's label: a device that loses every ring
slot while every record copy survives (they share each label).

## Uberblock format (4096 bytes)

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 8 | `ub_magic` | `0x324d555441525453` (ASCII "STRATUM2"); every version keeps it here (ARCH section 5.4.1). |
| 8 | 4 | `ub_version` | `STM_UB_VERSION = 40`, and so `STM_UB_VERSION_MIN_COMPAT`: this build reads v40 alone; pools of earlier versions are re-created. Every version keeps it here. |
| 12–20 | 12 | feature flags | `compat` / `ro_compat` / `incompat` (ARCH §5.2). |
| 24 | 16 | `ub_pool_uuid` | Pool identity. |
| 40 | 16 | `ub_device_uuid` | This device's identity. |
| 56 | 8 | `ub_gen` | Monotonic per-commit counter. |
| 64 | 8 | `ub_txg` | Transaction-group counter (currently == gen). |
| 72 | 8 | `ub_roster_hash` | le64 truncation of BLAKE3 over `ub_roster[2048]`. |
| 80 | 2 | `ub_device_count` | Roster size. |
| 82 | 2 | `ub_device_id` | This device's slot in the roster. |
| 84 | 1 | `ub_cipher` | v39: the `stm_aead_mode` all of the pool is sealed in, chosen when it is made (`01-crypto.md`). An open refuses 0 as damage and an unknown one as not supported, 2 among them (XChaCha20-SIV with another MAC). |
| 96 | 64 | `ub_main_root` | v9+: bptr to the dataset-index tree (`STM_BPTR_KIND_DATASET`). |
| 160 | 64 | `ub_alloc_root` | v7+: points at alloc-roots object (`STM_BPTR_KIND_ALLOC_ROOTS`). |
| 224 | 64 | `ub_snap_root` | v9+: bptr to the snapshot-index tree (`STM_BPTR_KIND_SNAP`). |
| 288 | 64 | `ub_cas_index_root` | v18+: bptr to the CAS index's tree (`STM_BPTR_KIND_CAS`). |
| 352 | 32 | `ub_merkle_root` | Root of the Merkle chain over all metadata. |
| 384–416 | 32 | pool counters | `next_ino`, `next_dataset_id`, `next_snap_id`, `total_blocks`. |
| 416 | 8 | `ub_free_blocks` | Free-block accounting. |
| 424 | 1 | `ub_redundancy_kind` | `NONE / MIRROR / RS / LRC`. |
| 425 | 15 | `ub_redundancy_params` | Mode-specific parameters. |
| 440 | 512 | `ub_key_schema` | Header + bptr into the key schema's tree, and the generation its root was written at (`ks_root_gen`, 80–88). `ks_version` is 3. |
| 952 | 1 | `ub_device_class` | `SSD / HDD / PMEM / ZNS`. |
| 953 | 1 | `ub_device_role` | `DATA / LOG / CACHE / SPARE`. |
| 960 | 2048 | `ub_roster[2048]` | 64 × 32 B roster entries. |
| 3008 | 32 | `ub_merkle_root_salt` | Per-pool random salt. |
| 3040 | 8 | `ub_alloc_root_gen` | Gen at which alloc-root tree was encrypted. |
| 3048 | 64 | `ub_scrub_state` | v8: durable scrub state (P5-durable-cursors). Layout: u8 state + u8 reserved + le16 cursor_device_id + 4 reserved + le64 cursor_start_block + le64 ×6 counters (verified, failed, repaired, unrepairable, ranges_processed, snapshot_cursor). Pack/unpack via `stm_ub_scrub_state_pack/_unpack`. Refreshed at every `sync_commit` if a scrub handle is bound (cb registered via `stm_sync_set_scrub_persist_cb`); otherwise round-trips. |
| 3112 | 8 | `ub_main_root_gen` | v9: gen at which `ub_main_root`'s tree was AEAD-encrypted. Symmetric to `ub_alloc_root_gen`. |
| 3120 | 8 | `ub_snap_root_gen` | v9: gen at which `ub_snap_root`'s tree was AEAD-encrypted. |
| 3128 | 936 | `ub_reserved` | Future fields. |
| 4064 | 32 | `ub_csum` | BLAKE3 over bytes [0, 4064). |

`_Static_assert(sizeof(stm_uberblock) == 4096)` catches accidental
padding on build.

### Roster entry (32 B each, 64-entry fixed array)

```
[0..16)   uuid[16]
[16..24)  size_bytes (le64)
[24..25)  role                 (stm_device_role)
[25..26)  class                (stm_device_class)
[26..27)  state                (stm_device_state)
[27..32)  reserved
```

`ub_roster_hash` (le64 truncation of BLAKE3-256 over the 2048-byte
roster array) provides a quick-check at mount: the in-RAM pool
must have a matching `roster_hash` or sync refuses to proceed
(P5-1 roster-consistency check).

### Block pointer (stm_bptr, 64 B)

```
bp_paddr    (le64)         // (device_id << 48) | block_offset
bp_kind     (u8)           // stm_bptr_kind — INTERNAL / LEAF / EXTENT / ALLOC / SNAP / CAS / KEYSCHEMA / ALLOC_ROOTS
bp_flags    (u8)
bp_reserved1[6]
bp_csum[32]                // BLAKE3-256 over referenced node/extent (AEAD tag for encrypted targets)
bp_reserved2[16]
```

Paddr = (16-bit device, 48-bit offset-in-blocks). Top 16 bits
encode which device holds the block. Helpers:
`stm_paddr_make(dev, offset)`, `stm_paddr_device(p)`,
`stm_paddr_offset(p)`.

### Encoding / decoding

```c
// Encode stm_uberblock struct → 4 KiB buffer. Finalizes ub_csum.
stm_status stm_ub_encode(const stm_uberblock *ub, void *buf, size_t buf_len);

// Decode 4 KiB → struct. Verifies magic, version, csum.
// Returns STM_ENOENT on magic-mismatch (empty slot),
//         STM_EBADVERSION on a version outside MIN_COMPAT..STM_UB_VERSION,
//         STM_ECORRUPT on csum mismatch,
//         STM_ERANGE on size mismatch.
stm_status stm_ub_decode(const void *buf, size_t buf_len, stm_uberblock *out_ub);
```

`ub_encode` writes `ub_csum`, the BLAKE3-256 of bytes [0, 4064), the
bytes before it (every version keeps that, ARCH section 5.4.1).
`ub_decode` rejects `ub_gen == 0` (R14 P3-3 -- zero-gen sentinel) and
accepts versions `STM_UB_VERSION_MIN_COMPAT`..`STM_UB_VERSION`; any other
is STM_EBADVERSION, and `stm_ub_is_newer` and `stm_ub_is_older` tell a
newer or an older build's uberblock from a torn one (below).

### Label scanning

```c
// Compute the byte offsets of the 4 label regions given the device's layout
// size (stm_bdev_layout_bytes: its recorded size once a scan has read it).
stm_status stm_label_offsets(uint64_t dev_size, uint64_t out_offsets[STM_LABELS_PER_DEVICE]);

// The size ub's roster records for ub's own device; STM_ECORRUPT when it
// has no slot for it or the size cannot hold the labels.
stm_status stm_ub_device_bytes(const stm_uberblock *ub, uint64_t *out_bytes);

// Read a single uberblock from (label, slot). Fast-path for targeted reads.
stm_status stm_sb_label_read(stm_bdev *d, uint32_t label, uint32_t slot, stm_uberblock *out);
stm_status stm_sb_label_write(stm_bdev *d, uint32_t label, uint32_t slot, const stm_uberblock *ub);

// Write a generation's uberblock to ring slot `slot` of every label, then
// fsync once. STM_OK only when STM_UB_COPIES_REQUIRED copies (all four)
// were written and the fsync succeeded.
stm_status stm_sb_ub_write_copies(stm_bdev *d, uint32_t slot, const stm_uberblock *ub);

// Two of the four copies, no fsync. *half: the labels of the first half, 0 to
// have them chosen (torn or unreadable copies first, then those that lack the
// bytes); other: the two the set leaves.
stm_status stm_sb_ub_write_half(stm_bdev *d, uint32_t slot, const stm_uberblock *ub,
                                uint8_t *half, bool other);
// A half, an fsync, the other half, an fsync.
stm_status stm_sb_ub_level_copies(stm_bdev *d, uint32_t slot, const stm_uberblock *ub);
// What the device's slot of ub's gen holds beside ub: another content (RIVAL),
// a slot that could count for any (MAY_HIDE), neither (CLEAR). An open writes
// its devices in that order.
stm_ub_slot_class stm_sb_ub_slot_class(stm_bdev *d, const stm_uberblock *ub);

// Scan every (label, slot) on a device, return the single uberblock with
// highest valid ub_gen. Used at mount. Returns STM_ENOENT if no valid UB,
// STM_EIO if no slot decoded and the device failed a read, or if a slot
// that could hold a newer commit still fails after two re-reads (below),
// STM_EBADVERSION at a newer build's uberblock, or when nothing decodes
// and a copy held another build's uberblock. one_device: the device is
// the pool's only one. why: which copy refused (gen for STM_EIO, version
// for STM_EBADVERSION).
stm_status stm_sb_mount_scan_ex(stm_bdev *d, bool one_device,
                                stm_uberblock *out, uint32_t *out_lbl,
                                uint32_t *out_slot, stm_sb_scan_refusal *why);
// The strict rule (one_device false), for a device of a multi-device pool.
stm_status stm_sb_mount_scan(stm_bdev *d,
                              stm_uberblock *out, uint32_t *out_lbl, uint32_t *out_slot);
```

An uberblock a newer build wrote refuses the mount (STM_EBADVERSION): the
magic, a version above `STM_UB_VERSION` and a csum that verifies
(`stm_ub_is_newer`; every version keeps those three fields, and its
uberblocks in the commit-ring slots, where they are: ARCH section 5.4.1).
The scan reads every copy in every commit-ring slot once and, when any
holds one, refuses naming the first in scan order; it refuses too when a
re-read of a copy at slot(best+1) or slot(best+2) finds one, or the
one-device read of slot(best-1)'s copies (made when slot(best+1) does not
settle and best is not a final by its mark). `why` names the copy
and the version, and stratumd says so. The newer build's commits may lie
past every generation this one can read, wherever its layout puts them, so
mounting what it reads would roll the pool back and the claim would
overwrite one of them. The rule is stricter than ZFS's, which judges only
the best uberblock's version: any slot, any generation, read-only mounts
too.

Labels 2 and 3 end at the size the device's roster entry recorded when it
joined the pool (v35, operator vote 161; ARCH sections 4.3.1, 5.3.1). The
scan reads labels 0 and 1 first, whose offsets do not depend on the size,
takes the size their newest uberblock records for the device
(`stm_ub_device_bytes`) and sets the device's layout to it
(`stm_bdev_set_layout_bytes`) before reading labels 2 and 3; every label
offset, the device probe (`stm_bdev_reads_a_label`) and the allocator's data
area use that layout. With no head copy decoding, the layout stays as the
handle had it: the size the caller's roster records once `stm_pool_open`
has run (it lays each live device out at its roster size, and
`stm_pool_add_device` at the size it records for the new device), the
current size on a fresh handle (the fs mount's peek scan). A head
label's offset needs no layout, so labels 0 and 1 are read whatever the
handle's layout is; `stm_pool_open` refuses (STM_EINVAL) a live device
whose recorded size cannot hold a layout, and `stm_sync_create` checks the
primary allocator as `stm_sync_open` does. It refuses:

- `STM_ERANGE` when the recorded size exceeds the device's (`why` names
  both sizes and the head copy): the device's labels 2 and 3 and the end of
  its data area are gone. The layout is set first, so a writer that runs
  anyway (a multi-device pool mounted without the device) aims past the
  device's end, never at its data. `stm_sb_ub_write_copies` writes no
  copy to a device shorter than its layout (`STM_ERANGE`), judged by the
  file's length now (`stm_bdev_current_bytes`, so a cut under an open
  handle counts) and by the handle's size (so a file grown back under a
  handle opened short still counts), and asked again after the copies
  (they never reach the layout's end, so a cut during them shows). Not
  even labels 0 and 1 take a copy: the device never counts toward a
  commit's quorum, and no copy becomes a vote if its tail comes back. A
  one-device pool's commit then fails `STM_ERANGE`, and so does a
  multi-device pool's when that device is the metadata primary, whatever
  the others confirm (OPEN-BUGS (r)): every later open refuses its layout,
  so no generation it misses can be mounted. The handle then wedges. `stm_bdev_write` refuses any write past a device's end
  (`STM_EINVAL`); a file-backed device keeps the size it was cut to. On a pool with one live device `stm_sync_open` returns
  the scan's STM_ERANGE, and the STM_ECORRUPT below, as they are.
- `STM_ECORRUPT` when the uberblock it would mount, or the newest head copy,
  records no valid size or another size than the layout labels 2 and 3
  were read by (`why` names the copy and its generation): every uberblock
  of a device records the same size.

A device that grew keeps its layout and leaves the new space unused; a v34
build read labels 2 and 3 at the new end, where one blank copy settled a
successor slot and rolled the mount back past an acknowledged generation
once the head copies of it were unreadable (F1c review X1).

Its limits. A newer uberblock goes unseen only when every read of every
copy of it fails: each generation has four copies (since v34), so one
failed read no longer hides it. And the rule protects only the builds that
have it: a build before it skips a newer uberblock as torn and mounts the
newest it decodes. A v34 pool gives such a build nothing to decode: format
zeroes all four labels and v34 reads no earlier pool, so its labels hold
v34 uberblocks only, and every earlier build answers STM_EBADVERSION
(nothing decodes and a slot held another version).

An uberblock below `STM_UB_VERSION_MIN_COMPAT` (39, this build's own; on-disk
breaks are free until the format freezes, operator decision 2026-11-05, so an
earlier pool is re-created) is skipped like a torn one. When nothing decodes and a copy held one, the
scan refuses STM_EBADVERSION naming the first (`stm_ub_is_older`: the
magic, a version below MIN_COMPAT, a csum that verifies), and stratumd
says the pool was written by an older build and must be re-created.

A copy that fails to decode is skipped: a torn write, or a durable copy
gone bad, which the scan cannot tell apart. Each generation's uberblock is
in slot gen % 63 of every label (`stm_sb_ring_slot_for_gen`, super.h;
every writer puts it there, `stm_sb_ub_write_copies` or `_write_half`), so an
uberblock that decodes in another generation's slot came from a
misdirected read or write: it is no candidate, and the copy counts as one
that did not decode (a device holding only such uberblocks answers
STM_ECORRUPT, never STM_ENOENT, the fresh device's answer). Copies of one
generation can differ only after a write of it that failed part-way: the
scan takes the first in label order. Either names an intact tree, because
the fs writes nothing after a failed uberblock write until a remount (a
failed commit wedges the fs, R154; a failed claim fails the mount), and the
remount's claim replaces every copy of its slot. A multi-device pool
carries on past a device whose write failed while quorum holds, and a
library caller's retry can rewrite a generation with new content, so that
device may hold copies of one generation naming different trees: its pick
is only its vote, and the content-quorum check at mount treats a
dissenting device as an orphan, as it did when each generation had one
copy.

A copy the device fails to READ is different: a commit newer than the best
one found can only follow it, at best+1 (best's final when best is a
reservation; otherwise a reservation or a claim, which carry best's trees)
or at best+2 (the final after a reservation at best+1). If the device
cannot read the copies where it would be, mounting the best would roll the
pool back past an acknowledged commit, and the mount's claim at best+1
would overwrite it for good. So the scan settles each copy of such a slot
(below) and the slot with them. The slot settles when
`STM_UB_SETTLE_COPIES` copies hold an older generation of the slot (the
ring came round) or read back blank: a generation this device confirmed
is in `STM_UB_COPIES_REQUIRED` copies, all four, so one copy without it
proves the device never confirmed it (on a multi-device pool the others
may have, by quorum: this device then votes behind). Not so a reservation
whose final did not follow: a barrier confirms two copies of it, and nothing
is acknowledged by a reservation alone. While the slot is not settled and a copy stays
unreadable, the scan refuses (STM_EIO). It settles every copy even once one
settles the slot, since another may hold a newer build's uberblock or a
later generation. A copy that decodes a newer generation moves the best,
and its successors are checked in turn.

Where it refuses depends on the pool. One device writes its generations in
order, each only after the one before is durable (a final waits for its
reservation's barrier). A reservation or a claim carries its predecessor's
`ub_merkle_root` unchanged and an older `ub_final_gen`, while every
final stamps `ub_final_gen` with its own generation (its mark). So
on a one-device pool (`stm_sync_open` and `stm_fs_mount` pass `one_device`)
the scan refuses at slot(best+1) only when best may be a reservation: neither
its mark nor a copy of best-1 decoding as gen best-1 with other trees (and
none with best's) says final. A claim reads as a reservation, so an
unsettled slot after a claim still refuses (a session that crashed before
its first commit leaves one). It refuses at slot(best+2) only when
slot(best+1) did not settle (a blank copy settles it, since format zeroes
the labels; a copy with no magic and other bytes may be a generation whose
magic rotted, so it does not). A read can come back wrong with no error (all zero
from a lost mapping, another sector's bytes from a misdirected read, a
garble), so before a successor copy counts as anything but valid it is read
again: it counts as blank only after two reads came back all zero, as torn
after two reads came back wrong otherwise (one of them may be zero), and as
unreadable when three reads brought neither two such reads nor a decode (a
failed read counts toward unreadable). Each blank successor copy costs one
more 4 KiB read: four a mount on one device whose ring has not come round.
A device on which nothing decoded at the first read is not blank until its
copies settle the same way: each copy that read back zero, wrong or not at
all is read again (the head labels' before the layout is taken from them,
the tail labels' after the pass), so a read that came back zero once does
not make a device that holds the newest commit a known vote of nothing
(Stratum (r) round 1 F1). A blank device costs one more read per copy,
252, and a dead one (every read failing) two more, 504, since a copy
whose first read failed is read again too: on media that fail slowly the
open waits about three times as long on a dead member, the price of
mounting a ring whose every copy failed its first read and then reads
whole (one read of each answered STM_EIO). A copy that reads zero and
then never again answers STM_EIO, where it answered STM_ENOENT
(Stratum (r) round 2 O1, O2).
A device of a multi-device pool can miss writes while quorum holds (a
FAULTED slot, a failed write), so its generations need not be contiguous
and the newest it confirmed can be in any slot: under the strict rule
every slot must settle, and any that stays unsettled with a copy
unreadable refuses (`why->gen` the first generation past best that slot
can hold); a re-read that finds a newer generation moves best and every
slot is asked again. That costs one more read per blank copy of every
slot: up to 248 (about 1 MiB) on a device whose ring has not come round.
A refusing device is then an unknown vote (the mount flow, step 2), never
a vote for the older generation it read (a stale vote could make a false
quorum). On one device an unreadable copy past best+2 costs nothing. A refusal says which copy
(`stm_sb_scan_refusal`: the generation, label, slot, byte offset and the
best generation read;
`stm_fs_mount_opts.scan_refusal`, filled by the mount's first scan or by
`stm_sync_open_ex`'s own), and stratumd prints it.

With four copies a refusal needs every copy of the successor slot torn
or unreadable, at least one unreadable; one copy per generation (before
v34) refused at one unreadable sector. While it lasts every mount refuses
(a refused mount writes nothing, so nothing rewrites the copies) until the
operator zeroes any one copy of the slot (any will do; the one stratumd
names may refuse writes too), accepting the loss of at most the newest
commit.

The write side pays for it. A label sector that refuses writes fails every
commit whose reservation or final lands on its slot (a commit writes two
generations, so about one commit in 31), and the fs wedges; a mount whose
claim lands there fails once (the next takes that claim as its best: its
other copies landed). A whole label region that refuses writes leaves the
device unmountable read-write, since every reservation and every claim
fails (read-only mounts still work); requiring three copies would ride
through one dead label but needs a same-generation discriminator in the
uberblock, since the first-of-differing pick and the final test trust that
a confirmed write replaced every copy. Transient write errors meet four
writes per uberblock instead of one. In a multi-device pool such a device
fails to confirm and quorum carries on. An explicit opt-in mount that takes the newest readable generation is
enqueued for the operator. (o1c review rounds 1 and 2, F1; btrfs's
`usebackuproot` and ZFS's `zpool import -F` are likewise explicit opt-ins
to a rollback, never a silent one.)

## Commit protocol (sync)

### Multi-device 2-phase (P5-2, quorum-backed)

```
Fresh pool (auth_gen == 0):   1-phase -- write UB at gen=1 to every
                              device not REMOVED or FAULTED, acknowledged
                              at a quorum like any commit (vote 165;
                              roster.tla's QuorumInit): the create wrote
                              every device's identity, so a member the
                              commit missed is a known vote of nothing
                              (gen 0) that the open places, and the
                              reopen's claim reaches it like any device.
                              Its final is stashed before the write, as a
                              reservation is: a failed first commit's retry
                              waits as one does (Phase 1' below).
                              A retry of a failed first commit writes the
                              same final, or wedges (STM_EWEDGED) when its
                              final differs from the one tried: the failed
                              final may sit on some devices with no older
                              generation beneath it, and a second content
                              at gen 1 could refuse every open (vote 164
                              review round 2 F2). It differs whenever the
                              failed attempt flushed a dataset engine (the
                              abort frees the flushed nodes, which gen 1
                              cannot reuse, so the retry writes them anew),
                              not only when the caller changed state
                              (round 3 F4).
                              A pool whose first commit failed opens if
                              that commit reached a quorum (its scan
                              answers gen 1). With fewer, every open
                              answers STM_EQUORUM, and with none
                              STM_ENOENT (STM_EIO while a device cannot
                              be read): create the pool again, nothing
                              was acknowledged.
Subsequent commits:           2-phase, in the CF-4 B order below.

Phase 2: Flush (first; its node writes and fsyncs go into the defer window)
    stm_keyschema_flush(ks, target_gen)        // an image; its nodes plaintext
    For each attached alloc in allocs[]:
        stm_alloc_flush(alloc, target_gen)     // the device's tree, an image too
        stm_bootstrap_commit(its bootstrap)    // RECORDED, as below
    stm_alloc_roots_flush(roots, target_gen)   // the roots object: an image,
                                               //   finalized with the engines
    stm_dataset_index_commit_engines_flush(target_gen)
    stm_dataset_index_flush(target_gen)        // an image too; its records
                                               //   hold the engines' roots
    stm_snapshot_index_flush(target_gen)       // the third image
    stm_repair_log_index_flush(target_gen)     // an image too
    stm_cas_index_flush(target_gen)            // the fourth
    stm_extent_index_commit_flush(target_gen)  // 9.6-impl-4d: btree_engine FLUSH
                                               //   -> PROSPECTIVE root triple
    stm_inode_index_commit_flush(target_gen)   // 9.6-impl-4b-iii: btree_engine
                                               //   FLUSH -> PROSPECTIVE triple
    stm_dirent_index_commit_flush(target_gen)  // 9.6-impl-4c: btree_engine FLUSH
    stm_xattr_index_commit_flush(target_gen)   // 9.6-impl-4c: btree_engine FLUSH
    compute_merkle_root(... every index csum, incl. extent/inode/dirent/xattr
                            prospective triples ...)
    stm_bootstrap_commit(boot, target_gen)     // RECORDED into the defer
                                               // window (no COW yet)

Phase 1': Reservation (after the flush, before the barrier)
    Content built before the flush: the previous authoritative UB's
    content with gen bumped -- pre-flush roots; the rollback target.
    A roster change (a slot added or removed since the roster last
    acknowledged, the claim's or a final's) commits as roster.tla's,
    vote 164; see "Roster changes" below. Otherwise:
    For each pool device:
        slot = (auth+1) % 63
        build per-device UB (shared bytes + per-device uuid, device_id)
        stm_sb_ub_write_half(bd, slot, ub, &half[i], false)
                                               // two of the 4 labels; its
                                               // fsync is the barrier's
    Wait for quorum = floor(N/2) + 1 confirmations.
    If sub-quorum: abort; return STM_EQUORUM.
    A retry after any failure past the reservation's build (its write,
    the barrier, the final) reserves at the same gen (current_gen moves
    only when a final is acknowledged), where a quorum may hold the
    first attempt's reservation: it writes the bytes it wrote or tried
    there again (a fail, rejoin or the start of an evacuation moves
    only state bytes, the quorum unchanged). A rebuild records other
    allocator statistics or another roster, and one power loss in its
    write could leave two contents at an acknowledged gen, a device
    each, which no open could pick between (review (ah) round 2 F1).
    A removal or an add changes the quorum, so the sync's
    stm_sync_remove_device, stm_sync_finish_evacuation and
    stm_sync_replace_device_online wait for that retry, refusing
    STM_EBUSY: a retry acknowledged by the new roster's quorum need not
    hold a quorum of the stashed roster, whose own pick then takes the
    first attempt's reservation (one gen below) or orphan final (at the
    acknowledged gen), and an open from that roster claimed over the
    acknowledged commit (review (s)(t)(u)(v) round 4 F1: four devices,
    a removal, the retry's final missed by one of the three left; round
    6 F1: one device added, the rebuilt retry acknowledged by the
    larger quorum, OPEN-BUGS (ak)). A retry that finds the pool's slots
    changed anyway (the pool primitives: a slot the stashed roster names
    removed, or one added) writes nothing, wedges and answers
    STM_EWEDGED. While a retry waits a commit takes no clean-commit
    skip: that skip compares with the last acknowledged final, and a
    rejoin could bring the roster back to it while the failed attempt's
    reservation, carrying the FAULTED state, was the newest on disk
    (round 5 F2: the commit answered STM_OK writing nothing and the
    guard held for good). An engines' finalize failing after the final
    reached quorum wedges the sync, as one on the clean skip does: the
    failed engine stays pending and refuses every later flush, so the
    handle no longer agrees with the pool it wrote.

Roster changes (specs/roster.tla; vote 164; OPEN-BUGS (aq))
    The sync keeps the roster last acknowledged (the claim's at open,
    each acknowledged final's). A commit whose pool differs from it in
    more than one live slot (a slot that is REMOVED in one and not the
    other, or a slot whose device uuid changed) refuses STM_EBUSY before
    writing anything (AddMany FALSE: two added at once, acknowledged by
    the new roster's quorum, can leave the old roster's pick a quorum of
    its own below it, roster_k2_buggy.cfg). One whose writable devices
    (not FAULTED, a bdev; the device a remove leaves through the bdev it
    kept) cannot reach the old roster's quorum or the new one's refuses
    STM_EQUORUM before writing (review round 1 F3: it wrote, failed and
    wedged). So a pool short of its quorum takes no roster change: two
    devices, one FAULTED, can neither add a device nor remove that one
    (the reservation needs both of the old roster's); rejoin it
    (stm_sync_open_dead cannot remove it either: STM_EQUORUM).
    stm_sync_remove_device, stm_sync_finish_evacuation and
    stm_sync_replace_device_online refuse STM_EBUSY while a change no
    commit has acknowledged is pending. A removal that would leave fewer
    live devices than the larger of the caller's floor and the pool's
    mirror width refuses STM_EINVAL before writing (sync_removal_floor;
    OPEN-BUGS (bg): committed, it left a pool every later open refused
    STM_ECORRUPT, since the open decodes the redundancy profile against
    the live devices). An
    added device that is FAULTED, has no bdev or was opened read-only
    refuses STM_EIO before any write (review round 3 F2: a read-only one
    took the reservation, failed the final STM_EROFS and wedged). While a failed commit's retry is pending the change is
    not classified: the retry rewrites its own reservation (above).
    Reservation: it carries the roster acknowledged and goes to that
    roster's devices, the device a remove takes out among them, and
    needs that roster's quorum (AddOldRes, RemoveLikeAdd). Carrying the
    new roster at the new roster's quorum, beside the old roster's pick
    a gen below, let an open of either roll the other back
    (roster_today_buggy.cfg, roster_rm_today_buggy.cfg, OPEN-BUGS (aq)).
    Final: it carries the new roster. An add's goes to the added device
    before any other, and no further if that fails (FinalNewFirst: old
    devices first, the old roster's pick took the final while the new
    roster's, its added device missing it, landed below, in the pick
    before (ez), roster_oldfirst_buggy.cfg). A remove's goes to the staying devices,
    then to the device leaving only once a quorum of the new roster
    holds it (LeaverLast: the leaver holding the final beside the
    reservation, a crash wedged the pool for the pick before (ez),
    roster_leaverfirst_buggy.cfg). The pick as it is finds the pool with
    either order wrong in every state searched (3,939,393 and 5,460,274,
    not all there are); the orders stay for the builds before it.
    The device leaving is written through the bdev the remove found in
    its slot (the pool's remove clears the slot's bdev): the caller
    keeps that bdev open until a commit acknowledges the remove or the
    sync handle is closed.
    It is acknowledged once the added device, a quorum of the old roster
    and a quorum of the new hold it (JointAck: no run reached with one
    device per change needs it; adding two at once does,
    roster_q1ack_buggy.cfg). A FAULTED device takes no write.
    A change commit that fails after any of its writes wedges the sync
    (STM_EWEDGED after): roster.tla writes one reservation and one
    final per change and models no retry of either, so the sync tries
    none; a reopen scans the pool as it stands.

Barrier
    Stage each bootstrap's one slot-pair COW, then one data barrier per
    device: the reservation's first two copies, the staged pair and every
    flushed node are durable strictly BEFORE the final UB write. A failed
    barrier aborts the commit.

Phase 3: Final
    Build final UB: post-flush roots + post-flush Merkle.
    For each pool device, before the next one is written: the
    reservation's other two copies and two of the final's, an fsync, the
    final's other two, an fsync; on a pool of one device alone the
    final's four at once, one fsync ("A slot's copies in flight").
    Wait for quorum confirmations.
    If sub-quorum: abort; in-RAM state unchanged (rollback UB at auth+1 is durable).
    stm_extent_index_commit_finalize()         // 9.6-impl-4d: adopt the
                                               // flushed extent root, post-UB
    stm_inode_index_commit_finalize()          // 9.6-impl-4b-iii: adopt the
                                               // flushed inode root, post-UB
    stm_dirent_index_commit_finalize()         // 9.6-impl-4c: adopt the
                                               // flushed dirent root, post-UB
    stm_xattr_index_commit_finalize()          // 9.6-impl-4c: adopt the
                                               // flushed xattr root, post-UB

Phase 4: Publish
    auth_gen := auth + 2
    current_gen := auth + 2       // "next commit's final gen"
```

Each commit advances `auth_gen` by 2. Mount-claim advances by 1.

### A slot's copies in flight (OPEN-BUGS (eq), (ew))

A slot torn in all four copies, or three, reads as one that may have
confirmed any content of its gen: the open counts it for each
(`stm_sb_gen_read` STM_EIO, the hidden votes of the pick). So two contents
of one gen, each short of a quorum by that one vote, refuse every open for
good, and no disk has failed. Until (eq) power cuts alone could leave that. A
commit's reservation went to every device with one flush at the end: cut
there, it was whole on one device, torn on a second, and nowhere on the
third, and the next open's claim at that gen, on the third, was the second
content.

Nor need there be two contents. A device gone for good is a vote nobody can
read, as a slot torn whole is. Of three devices the two are a quorum: together
they might have acknowledged a content no one sees, and every open refuses,
read-only ones too (`sync_unseen_may_ack`, vote 208). Until (ew) the power lost
as one device had its final under one flush, and then the loss of a second while
the third held that final whole, did that, the commit acknowledged or not. Of two
devices neither need be gone: a slot of the one that a failed write tore a lap of
the ring ago, and the final a power loss tore whole on the other, are the two.

The rules are two. A device has at most two copies of a slot in flight: a power
loss then leaves two that settle, if they did before, and the slot says what it
held or that it never took the gen (`STM_UB_UNWRITTEN_COPIES`). And an open
writes first where another content stands. By writer (`sync_ub_how`):

| Written | How | Flushes a device |
|---|---|---|
| An open's level and its claim | two copies, a flush, the other two, a flush; the devices in the order below | 2 each |
| A reservation | two copies before the data barrier, two with the final | none of its own |
| A final | as a claim, device after device | 2 |
| A final of a pool of one device alone | four copies, one flush | 1 |
| Every final of a roster change | as a claim, in the change's own order of the devices | 2 |

A pool of one device alone never had a second, removed or not, and was opened with
none beside it (`sync_final_how`). It is let off the first rule because its open does
not look above the newest gen it shows ("Mount flow", step 2), so the slot a cut
tears refuses nothing. Where another roster names that device with a second, that
roster's pick does look, and a slot of the second's that does not read is enough to
refuse (test two_power_losses_pair_beside, on two devices and one beside them).

**Where an open writes first** (`stm_sb_ub_slot_class`, asked of every device
that is not FAULTED before the first is written, for the level's gen and then
for the claim's):

1. The devices whose slot of the gen holds another content: a commit's
   reservation or final, or an open's, that a crash left short of a quorum.
   Each write there takes a vote from that content as it gives the open's one.
   Written before them, a device that never took the gen would hold the open's
   content beside the other, and one vote nobody can read, a slot hidden or a
   device gone, could complete either. After, the other content is left where a
   write of the open failed at most, on the one bad device.
2. Those whose slot may hide a vote (`stm_sb_gen_read` STM_EIO). An add's final
   goes to the device added first, and a crash can leave it there alone. The
   roster before the add does not name that device, so its open never writes it:
   another content that stays. On a pool of two with a slot hidden on one, the
   open's content on the other then stood beside that final, and the hidden slot
   was either's. So it is healed before the content goes anywhere else.
3. The rest, which never took the gen.

And no device is written once those left cannot make a quorum with the ones that
took it: on a pool of two, where the hidden slot's device fails that write, the
content goes nowhere. A device that takes no write is asked all the same. That is
how an open learns that it is read-only, and one FAULTED device beside one that is
gone leave a pool of three a single device to ask
(a_read_only_open_beside_a_faulted_device_and_a_gone_one_mounts).

One device can hide a slot at any time. A device whose write failed while the
others were a quorum keeps that slot torn until the ring's 63 slots are back at
it, some 31 commits later, and it then counts for any content before the gen is
written anywhere; and it can fail its writes again. A reservation is in flight on
every device at once, and a roster change writes in an order of its own, so a cut
may leave another content on any device but the first an open would come to by
slot number. In slot order the claim then landed on a device without it, the
other content stayed where it was, and the hidden vote was either's. So no commit
asks what its slots held before: a pool with a bad device or a FAULTED one
commits with the flushes of a healthy one.

**What is written first** of a slot (mount.c, `sb_choose_half`): two copies, those
that are torn or do not read, then those that lack the bytes, then those that
hold them. Always two and two: a copy that lacks the bytes alone goes with one
that holds them, for with the three others in one round a cut could tear three,
and a lap later the slot would hide. Of equals, one at
each end of the disk: a reservation stands on its first two copies until its
final, and damage to one end must not take both.

**A commit tried again** writes the two its first attempt chose (`res_half`): a
barrier that failed may have left them off the medium while they read right,
and the other two would then be in flight beside them. Two that a barrier
confirmed it leaves alone (`res_on_medium`), for the other two, which went with
a final that failed, are the ones in doubt. The barrier it asks for all the
same: file data may have been written since. (That second rule is for a pool of
two: on three or more a commit that came to its finals fails only with two bad
devices.)

**The medium, not the cache.** All of it takes what was read to be what the
medium holds. Pages a process killed before its flush left in the cache are
written by the next flush; pages a flush failed on are not, by any (Linux marks
them clean). So whatever opens a device to write settles it before its first
read (`stm_bdev_settle`: a flush, a second if that fails, and the cached pages
dropped; `stm_fs_mount`, `stm_bootstrap_open`, `stm_sync_scan_roster` and
`stm_sync_open` each ask, and it happens once until something is written). It answers
for a write lost before, so none of them may be given a handle another session is
writing through. The devices a pool was opened beside are the exception, since one of
them may have joined another pool in the meantime: the open asks each whose it is, and
again where that does not read, and leaves another pool's as it is
(`sync_beside_of_pool`). The
bootstrap is one of those: the header and bitmap pair it takes for live is the
one a commit does not write, and taken from the cache alone it could be a pair
no medium has. A flush that fails later drops the cache too. A device opened
read-only is asked for neither: nothing is written over what it shows. Limits:
macOS is asked to drop nothing, and a guest cannot drop what the host of its
virtual disk caches, so there a flush that failed can still be read as done.

**The cost** over a build before (eq). An open: one flush a device more, or
two on a pool of one live device, which has no level; each writable open drops
what the system caches of the device; and an allocator opened for another device
after the claim (`stm_bootstrap_open`, for `stm_sync_attach_alloc`) finds the
handle written since and settles it again, one more of each there. A commit: one
flush a device more, three for two (so a pool of three waits for nine flushes, one
after another, where it waited for six), and one for a roster change's; none on one
device alone; no other whatever another device did. And a
commit reads the four copies of a slot it is about to write over in halves, 4 KiB
each, on every device: the reservation's slot, and but on one device alone the
final's (up to three times each while the ring's slots are still blank, the first
31 commits of a pool). On a pool of one device no difference is measured: 35.4 to
35.8 ms a commit of metadata alone, before and after (`tests/bench_commit.c`, five
runs of each in turn on a Pi's SD card).

**What it covers.** Of three devices or more, one that fails its writes and
flushes, now or a lap ago, is out of a session, is taken out of the pool, is gone
for good, or all of these, cannot leave a pool that no open answers, with it
there or without it (device 0 apart, which has the pool's metadata: without it
nothing mounts, whatever the slots say). A pool short of a device answers
read-only.

Two devices can leave such a pool: two that each fail a write or a
flush, or one that does and another out of a session, with the power lost twice
around them, which is past what three tolerate.

Five that lose two at once need more than an order of writes (OPEN-BUGS (ex)): a
crash leaves a commit's reservation or final on two devices, the next open dies when
its claim has taken over the first, and two that never took the gen are gone. Each
content has one holder and two votes nobody can read, a quorum of three for either.
What the pick knows of a claim settles it ("Mount flow" below). A roster change cut
so is no different: while every roster an uberblock names can do without the devices
gone, or, the old roster's claim beside the cut final, the old one can, the pool
opens. (A remove cut with nothing written since may have been acknowledged: five
that became four then tolerate one. Of three that became two, one of them unable to
write that slot, the two open read-only until it can: the final may be on both.)

The two are one pair for good. An open or a commit writes every device it reaches
before it goes on, so what stands beside a gen's content is on that pair alone, in
whatever order the devices are written. Devices that take turns, more of them in all
than the pool tolerates, are past that, however few of them are gone or unread at any
one time. Three of five can leave two claims of two trees at one gen, each a quorum's
with the votes that do not read, and then every open refuses until one of those reads
again: no count of what the devices hold tells such claims apart. Around a cut roster
change turns can do worse. A remove from four was cut, and the two devices that three
cannot both spare did not read, one and then the other, over three opens: an open
could mount a tree the claim of another had freed. So could the pick before these
rules.

A slot that is damaged where a commit was acknowledged counts as one that may hold
it, also where no device shows the commit ("Mount flow", step 2). Within the
tolerance the open reads the commit on the others. Past it the open refuses. A
search of roster changes on two, three and four devices, any of which may fail (two
opens after the change, a third asked), found an acknowledged commit passed over in
silence only past what a roster tolerates. For instance, one of the rosters is one
device, which has no other to ask. Or an add to two put its final on one of them and
on the device it brought, not on the other, so the commit failed, and the claim of the
next open was acknowledged on those two; the one it brought is gone since, and the slots
of both on the one of the two are damaged: what is left reads as the two did before the
add. Or two of the three
devices a remove from four leaves held its final and the claim after it, one of them
is gone since, and the slots of both on the other are damaged. A freed tree was mounted
only where a cut change's smaller roster failed as above.

Models: `ubcopies.tla` (10-specs), one roster of two, three and five devices, one
of them lost (`OneGone`). Tests:
two_power_losses_*, a test a first operation, each of which cuts it and the
open after it before every flush, each slot in flight whole, not there or torn,
and asks with a device gone too:
a plain commit on two, three and four devices, one whose final fails on a device,
one beside a FAULTED device or
a slot torn a lap ago, one of two devices whose final comes to such a slot on the
other or on a device beside them, the add of a third device beside such a slot, the removal
of a FAULTED device that has one, and
of a sound one while another's slot takes no write, of three devices and of five,
and a commit after which a device is gone for good and the open declares it dead;
an_open_writes_first_where_another_content_stands,
an_open_stops_where_no_quorum_is_left,
a_commits_flushes_follow_the_roster,
a_retry_leaves_a_half_its_barrier_kept, a_claim_is_written_in_halves,
a_retried_reservation_writes_the_same_half_first,
a_half_is_chosen_for_each_reservation,
a_roster_change_writes_its_finals_in_halves,
a_half_of_a_reservation_that_fails, an_open_judges_the_medium_not_the_cache, and
fs_a_mount_reads_nothing_before_it_settles_the_device.

### A flush that failed (OPEN-BUGS (eu), (ev))

A system tells of a lost write once, to the first flush after it. An
evacuation's step flushes the survivor itself, and could take the answer meant
for the commit's barrier. Nor does a commit's own barrier that failed leave
anything for the next: a commit tried again would name the file data the first
flush lost, and be acknowledged. So once a flush of a device failed with data in
flight, each barrier of it fails (`stm_bdev_barrier_defer_end`, 02-block) and no
commit is acknowledged, until an open reads the device anew, or it has been out
of the pool and back, stale as any that missed writes. A commit that finds
nothing to write asks for no barrier and answers STM_OK: it says no more than the
last one did. One after damage was found in the snapshots' lists writes all the
same (31-durability-commit.md, 31.2.1), so it can fail, and `stm_fs` wedges on it
as on any. While it is out (FAULTED)
its barrier is not asked for, so a pool goes on without a disk whose flushes
fail. Taken back to be emptied (`stm_pool_begin_evacuation`) it answers for its
loss as one that rejoins does. Device 0, which holds the pool's metadata, and one being evacuated cannot
be taken out: there, and in `stm_fs`, which wedges on any commit that fails, the
pool is opened again. The uberblocks of a commit past its barrier are vouched
writes: a flush that loses those alone is the quorum's to answer for, and fails
no later commit.

One flush of a pool's device is made under no lock of the pool's: an allocator
opened to be attached settles its device, and may beside a commit. The system
then tells that flush, not the commit's, what of the commit's writes it lost. So
the commit's barrier, and each write of an uberblock's copies, fails when any
flush of the device failed since it began (`stm_bdev_flush_fails`, 02-block;
a_flush_beside_a_commit_answers_for_its_copies).

A barrier is owed to every device a commit writes, though its half of the
reservation failed or was left alone: its file data has no other flush before
the final.

**The tree a device is named with.** What a device missed while FAULTED is
stale, and a replica answers for it. Its allocator's tree has no replica: one
copy, on that device. A commit writes it before the barrier, so a barrier that
fails, or that is never asked for because another device's failed first, may
leave it on no medium. So a tree is the allocator's own only once a commit has
landed with it, or an open has loaded it (`stm_alloc_finalize`,
`stm_alloc_load`). A commit that fails gives its trees back, and where a device
is left out of the next one the roots name the tree before: its nodes are all
still there, since they are freed when their successors land. The content is not
undone, and the device's next commit writes it anew. A device no commit has
landed with leaves the roots.
Tests: a_device_is_named_with_a_tree_its_medium_has (the flush's writes really
lost; the device back at once, after a commit, or not at all; asked or never
asked; one commit or two; from a loaded tree and from a pool's first commit),
alloc_a_flush_given_up_leaves_the_tree_before, a_flush_that_failed_before_a_commit_fails_it.

### Extent / inode / dirent / xattr indices — three-phase commit (9.6-impl-4b-iii + 4c + 4d)

The extent, inode, dirent, and xattr modules are all `btree_engine`-
backed (incremental-COW B+tree); each commit is split across
`stm_sync_commit`'s phases. In Phase 2 each `_commit_flush` writes the
dirty nodes to fresh paddrs and yields the PROSPECTIVE root triple —
which feeds `compute_merkle_root` + the final uberblock exactly as a
finished root would. In Phase 3, after the final UB is durable, each
`_commit_finalize` adopts that root + deferred-frees the superseded
nodes. Every error path between flush and finalize runs `_commit_abort`
for every engine whose flush has already succeeded — discarding the
flush(es) and reverting the in-memory tree(s). The abort cascade
(extent flushes first, then inode, then dirent, then xattr):

| failure point                          | abort set                                |
|----------------------------------------|------------------------------------------|
| extent flush                           | (none — self-reverts)                    |
| inode flush                            | extent                                   |
| dirent flush                           | extent + inode                           |
| xattr flush                            | extent + inode + dirent                  |
| anything between xattr flush + UB write | extent + inode + dirent + xattr (all 4) |
| post-UB write (any finalize failure)   | (none — commit point passed; fs wedges) |

A failed `stm_sync_commit` is crash-equivalent — fs.c MUST wedge the fs
(R154 doctrine carry). Every fs wedge wedges the sync as well
(`stm_sync_mark_wedged`, under `s->lock`): from then on `stm_sync_commit`
and the other mutating calls answer `STM_EWEDGED`, so a committer that
checked the fs before the wedge cannot commit after it.

The other way round, the sync wedges itself when a data op's index change
fails part way -- a write, truncate, punch or cold migration that changed
some records and not another, or released some blocks it no longer names
and not another -- and answers `STM_EWEDGED`. Before, it answered the cause (`STM_ENOMEM`),
the fs took that as nothing done, and the next commit took a half change:
a truncate the caller was told had failed read back as zeros. Every wedge
calls the hook `stm_sync_set_wedge_hook` sets, from which `stm_fs` sets its
own flag, so a write after the wedge is refused rather than acknowledged
into a pool that can no longer commit.

The explicit `stm_bootstrap_commit` at the end of Phase 2 is the
durable-bitmap barrier. Every engine's flush set node bits in the
bootstrap bitmap in RAM; that bitmap MUST be made durable strictly
BEFORE the final UB write. Bitmap-then-UB is crash-safe — a crash with
the bitmap durable but the UB stale only leaks the freshly-flushed
nodes (bounded, non-corrupting); the reverse order would let a later
`reserve` re-hand a still-rooted paddr and corrupt the tree
(9.6-impl-4b design §5.2 case A). At 4d the extent module's monolithic
`_commit` internal `stm_bootstrap_commit` is retired from this code
path (the test-only `stm_extent_index_commit` still calls it for
unit-test isolation); the repair log still calls
`stm_bootstrap_commit` internally, so the explicit call is redundant-but-cheap for it —
harmless since the call is idempotent at the same gen.

### A data write in pieces

`stm_sync_write_extent` reserves every replica's blocks before it
encrypts. It first asks each device for one run holding the whole
record (data plus tag). When any device has none, the record is written
in pieces, each its own record with its own tag on every replica
(`sync_write_reserve_pieces_locked`): device 0 gives its first free run
of at least 2 blocks, up to the blocks left plus one
(`stm_alloc_reserve_upto`), the piece carries one block fewer of data,
and every other replica reserves the piece's blocks, or a run 1 block
longer where that is all it has. A replica with no run that long is
probed for its first free run, which sets the next try's length, and
device 0 may then take a run 1 block longer than the piece; a piece holds
at least 1 block of data, so a mirror spends at most 3 blocks per block
of data on any device. When the probe finds no run of 2 blocks, or none
shorter than the piece it refused, the write fails. The room is checked
before every piece, so a write refused for want of room, not of a run,
takes no piece. A rollback gives a piece back free at once
(`stm_alloc_unreserve_joining`), written to or not: no record names it, and
the next write there is sealed under a serial of its own (`write_serial`,
`01-crypto.md`). A piece whose place a device refused goes PENDING, unless it is
a drain's: free, it would be the first gap that the next write takes. That a
device has no room (`STM_ENOSPC`) says nothing about the place: such a piece is
free at once, and the thread counts it (`stm_sync_device_full_here`), so that the
file layer can tell the device's want of room from the pool's
(`31-durability-commit.md`). One that others have fenced in on both sides meanwhile
goes PENDING too, since it would be a free run that the commit did not
count: it costs its blocks until a commit, and a drain's an entry in the allocator's
tree that no claim names (`stm_sync_drain_spent`). All that is given up so is marked as
it waits, for no record ever named it (`stm_alloc_free_unnamed`).

Where a device refused the write of a drain, the drain writes the same bytes
there again (`sync_drain_store_apart`), from the front, 64 KiB at a time. Where
all of it goes through, the run stands. Else the first part refused says where
the next place has to lie behind: passed by are those 64 KiB where the end of the
range takes a write, and else the whole range. The file layer
offers the run up to 16 places in one drain, 64 in the last
(`fs_drain_run`), each behind the last that refused
(`stm_sync_drain_pass`); from the second refusal in a row on as much again is
passed by as the row has come, so 1 MiB of bad blocks is 9 places for a 4 KiB
run (`05-bootstrap-alloc.md`). What stays free in front is a free run more
than the admission counted: it is admitted before a range is placed behind it
(`fs_drain_goes_on`, `stm_alloc_drain_cut`), or the next place is one that
cuts no gap.

The pieces replace the old records in one index step
(`stm_extent_overwrite_pieces`, `14-extent.md`); a failure after the
first record went answers `STM_EWEDGED` and the sync wedges.

### Mount flow

```
1. For each device in pool: its identity record (stm_sb_identity_read),
   then stm_sb_mount_scan_ex -> (highest valid ub_gen, ub); one_device
   when the pool has had one device only (a roster of one slot: a device
   a remove left alone may have missed writes while the others were
   there).
   Placement (vote 165, sync_device_placed): a device whose record names
   the pool and the slot's device uuid is placed. A record naming another
   pool or device refuses the open STM_ECORRUPT (the handle is not the
   device the roster names there), as does a placed device whose newest
   uberblock names another; a newer build's record refuses
   STM_EBADVERSION. A device with no readable record (STM_ENOENT: a blank
   disk, or one that lost its labels; STM_EIO; STM_ECORRUPT) is missing:
   an unknown vote, however many uberblocks it holds, since a disk
   swapped in under a live session takes uberblocks but no record
   (roster.tla, roster_swap_ubplace_buggy.cfg).
   A placed device whose scan refuses (STM_EIO; on a pool with more than
   one live device STM_ERANGE and STM_ECORRUPT too) is an unknown vote;
   one placed with no uberblock (STM_ENOENT) is a member that missed
   every commit, a known vote of gen 0.
   A slot not REMOVED whose device is missing, or that has none (a
   FAULTED slot whose device is gone: stm_pool_open admits one with no
   bdev), may have confirmed a commit the others did not. Such a pool
   opens only read-only, every device there opened read-only: STM_EROFS
   otherwise, writing nothing (vote 163 Q1, OPEN-BUGS (an)). The way out
   is stm_sync_open_dead, which declares such slots dead and removes them
   (below, OPEN-BUGS (ap)).
   If no device gave a uberblock and one refused, the open answers
   STM_EIO, not STM_ENOENT (an unreadable pool is not a fresh one), and
   STM_ENOENT when every unknown vote is a blank disk (no record, no
   uberblock: no pool here); a pool with one live device answers its
   STM_ERANGE or STM_ECORRUPT as it is.
2. Compute authoritative gen:
     sort valid gens desc
     auth = gens[quorum - 1]        // kth largest, where k = floor(N/2)+1
   Quorum < k: return STM_EQUORUM.
   Unknown votes (votes 153 and 166; quorum.tla Mount, TopGen) could each
   be as high as any, and a device whose slot of a gen does not read
   shows a newest below that gen, so a commit above auth may have been
   acknowledged. From one above the highest gen read down to auth + 1
   (three gens at most: a device more than one past the gen taken
   refuses, below) the pick looks for a gen at which a content could have
   been acknowledged (step 3's rule), one it holds or one no device
   shows, and takes the newest such gen instead of auth, with its content
   when only one could have been there (two, or one no device shows:
   STM_EIO, writing nothing). With none, auth, as before.
   It looked only as high as the unknown votes reached, and a commit
   acknowledged on two devices of three, one slot of which was damaged
   since, was passed over with every device in: the open claimed over it
   (OPEN-BUGS (ez); quorum_hidtop_buggy.cfg, test
   an_open_never_passes_over_a_commit_one_slot_of_which_is_damaged).
   One above the highest gen read, because a commit's two holders can be
   one that is gone and one whose slot of it is damaged: no device shows
   that gen, and the open refuses (quorum_above_buggy.cfg, test
   an_open_refuses_where_a_commit_no_device_shows_could_be). No higher: a
   session writes a gen only once a quorum confirmed the one before, so
   a commit further up leaves enough slots hidden or unknown at that gen
   already.
   One gen is passed over all the same: the one above a final that a quorum holds as
   read, a pool at rest (`sync_rests`, OPEN-BUGS (fa); quorum.tla Rests), where a
   content could stand unseen but only of that final's own tree. A final there would
   have followed a reservation a quorum confirmed at the gen of this one, where a
   quorum holds this one. So what may have been acknowledged there is a claim or a
   reservation over the same trees, and to go on from the final loses nothing. Not where
   a device shows there a final, or a content of other trees (no session leaves either
   beside such a final). Nor where a device shows the gen after, or as many slots do not
   read there as could have acknowledged one: that one could be the next commit's. A
   claim or a reservation that a quorum holds is no rest, whatever the slots above it: the
   two read alike, and after a reservation the next gen may be the final it was made for.
   Without the rule three devices, one gone and one slot of another torn a lap of the ring
   ago, opened not even read-only once the pool stood one gen below that slot; and of two
   devices with such a slot each, no open answered again, with nothing to lose
   (quorum_rest_off_buggy.cfg, ubcopies_rest_off_buggy.cfg; test
   a_pool_at_rest_opens_whatever_the_next_gen_reads). Whichever roster the final
   carries: beside the device a remove left, which did not take it, the roster before is
   picked too, and its refusal refused the scan (roster_rest_own_buggy.cfg). An open that
   writes claims two gens then (step 5).
   What stands unseen may be another roster's (`sync_unseen_at`, OPEN-BUGS (fc), (fd)). A
   roster change's final that was cut, a later open can put on a quorum of the new roster,
   and its claim one gen up on another; from that claim on the tree below is freed. Where
   this roster has an even number of live devices, half of them are such a quorum: of the
   roster less one device, or, beside a device added, of the roster with one more. So half
   of them unread at a gen and at the next refuse, here and two gens above a final at
   rest, where a quorum was asked before and the pick mounted the freed tree
   (roster_less_top_buggy.cfg, roster_less_rest_buggy.cfg; test
   a_cut_removes_damaged_slots_count). Half is more than an even number tolerates. A gen
   taken for that reason is refused whatever shows there: a claim of this roster's own, cut
   at the gen of the other's final, is of the freed tree (roster_far_claim_buggy.cfg; test
   a_claim_beside_an_unseen_change_is_refused). Of a
   pair, whose one torn slot would refuse every open, only where a device is handed in that
   the roster does not name and that does not read there or does not scan, or one whose
   identity does not read, which may be any (roster_far_top_buggy.cfg,
   roster_far_rest_buggy.cfg; test an_added_devices_damaged_slot_counts). Two histories
   are left that read as a pair with old damage, and open on the older tree: an add whose
   device is not handed in, so hand in every device of the pool; and a remove from two to
   one that was cut, whether or not a device was added since, with the slots of the one
   left damaged at every gen since: past what a pool of two, or of one, tolerates.
   A roster of one live device is asked above its newest only where a device
   beside it shows a newer gen (`sync_far`). With no other to ask, a power loss in
   its own final would leave a pool that never opens. A newer gen beside it is an
   add's that was cut: the pool of one went on, its claim at that gen freed the add's
   tree, and with that claim's slot damaged the two opened and mounted it while the
   one answered the gen below (roster_one_own_buggy.cfg, test
   a_pool_of_one_never_opens_a_cut_adds_freed_tree). Now neither answers.
   An add that was acknowledged leaves the same disks when the first device's slot of
   its final is damaged afterwards, so there too the two together refuse, read-only
   opens included, and stay so: nothing on them says which it was. Who ran the add
   can say. If it reported success, the first device must not be opened alone: that
   opens the pool of one a gen back, writable, and the add with what was written to
   it is gone. If it failed or was cut, the first device alone is the pool.
   Vote 153
   refused (STM_EIO) whenever the unknown votes could raise the gen, and a
   pool one unknown vote left with a single possible answer never opened
   (quorum_stall_buggy.cfg, roster_stall_buggy.cfg). Where an unknown
   vote alone makes the content taken above auth possible, the open is
   read-only (a writable
   one refuses STM_EROFS, writing nothing; vote 163 Q1): writable, it
   claimed on the devices it read, each open one gen higher, until the
   unknown device came back beside a ring every open then refused by the
   bound below (quorum.tla NewestNearAuth, a finding of the model). One
   the damaged slots of devices read make possible is written: the open
   first puts it on a quorum, those slots written too but a FAULTED device's
   (step 3, the level).
   The gen taken is never below an acknowledged commit; above auth it may be
   one nothing acknowledged, which the read-only open loses nothing by
   reading.
   A device read whose newest is more than one gen past the gen taken: return
   STM_EIO, writing nothing. No write puts a device more than one gen
   past a quorum of the roster it was written under (quorum.tla
   NewestNearAuth: the claim and a reservation go to auth + 1, the final
   to auth + 2 only once a quorum confirmed the reservation), so another
   roster moved the pool on (a remove some devices took, after an add
   others did not) or a fault: auth would roll an acknowledged commit
   back. Review round 2 F1: the open from the two-device roster that a
   device which missed an add and a remove still showed mounted gen 1
   under an acknowledged gen 3, and claimed over it.
3. Content pick (OPEN-BUGS (ah); quorum.tla Mount, RingPick):
     Holders: each device read whose newest is auth_gen, and each other
     whose ring slot of auth_gen decodes as that gen (stm_sb_gen_read,
     every copy read until it settles: past auth_gen, or below it after
     a misread in its scan, copies read back zero or one settled beside
     unreadable ones), grouped by byte-equal shared fields; a holder that
     confirmed nothing can only add a group that could have been, never
     take one away. Hidden: a device whose slot of auth_gen
     has a copy that settles torn or unreadable and none decoding as
     auth_gen, moved past auth_gen or below it (a confirmed auth_gen
     torn on every copy leaves the scan's newest below, OPEN-BUGS (ai)).
     (No device reaches the pick more than one gen past auth_gen, step 2,
     so none whose ring came round.) A
     device two of whose copies of the slot
     (STM_UB_UNWRITTEN_COPIES), or all of them, settle blank or as an
     older lap did not take auth_gen, short of a fault on each of those
     (a confirmed write replaces every copy), and counts nothing. Review
     round 1 F1: counting one blank copy beside three damaged ones, or a
     device below auth_gen, as nothing dropped a confirmer of an
     acknowledged claim, and the open mounted the orphan beside it.
     Asked of every copy, one torn by a power loss hid a device that
     confirmed nothing: an add's final on two devices of five, the old
     roster's claim at the same gen on two others, the fifth's first copy
     torn, and each content could have been acknowledged by that vote, so
     no open mounted a pool no disk of which had failed (OPEN-BUGS (en),
     roster_cut_torn_buggy.cfg, test
     one_torn_copy_and_no_failing_disk_leaves_a_pool_that_opens). The
     price left is liveness: a final alone at its gen is written four
     copies to a flush, so a power loss can tear three of them or all
     four, and that slot still reads as one that may have confirmed;
     while it could hide a confirmer the open refuses STM_EIO, writing
     nothing, and only an open that goes on rewrites the slot, by its
     level (below) (OPEN-BUGS (ai), vote 152).
     A device that confirmed an acknowledged content at auth_gen keeps
     it in that slot. Three things write auth_gen later: a claim or a
     commit of an open below it, which this pick and vote 153 exclude;
     the retry of the commit that wrote it, and a retried reservation is
     written byte for byte again, or nothing when the pool's slots
     changed between the attempts (Phase 1' above), while an acknowledged
     final is not retried; and the level of an open that takes auth_gen,
     which writes the one content that could have been acknowledged there
     and leaves the copies that hold it alone.
     A group could have been acknowledged when its holders, the hidden
     devices and the unknown votes reach a quorum of the roster its
     uberblock carries (vote 166, roster.tla OwnRoster,
     sync_group_may_ack): its holders in that roster, that roster's
     hidden and unknown slots, and its slots that are none of the roster
     picked (REMOVED here, another device uuid, past the roster picked)
     where no device read is theirs, or its slot of the gen does not
     read, count, against that roster's live slots; a roster that does not decode
     counts as possible. The scan hands each roster's pick the devices it
     read that are none of that roster's (`sync_far`, roster.tla
     `ScanReadsAll`): they count for a content of a roster that has them,
     and what they hold can put a cut final out (below); no more. One whose
     ring does not scan is not among them. The scan names them beside its answer
     (`stm_pool_open_opts.beside`), and the open of that answer reads them
     too, in its own pick and its own scan, and writes none of them.
     Without them it could refuse what the scan had answered, each time
     anew (a remove that leaves two devices, cut, one slot damaged; test
     two_power_losses_remove_1_final). A pool handle filled
     by hand has none, and may refuse more.
     Counted in the roster picked, a remove of a
     missing device that crashed with its final on one device read that
     final as possibly acknowledged through the missing vote, which the
     final's own roster no longer holds, and no roster's pick ever took
     its own content again (roster_dead_ownx_buggy.cfg).
     Claims, levels and reservations of one gen are one group where they
     name the same trees under rosters a pick reads alike
     (`sync_ub_counts_as`, OPEN-BUGS (ex), quorum.tla and roster.tla `Alike`):
     over one base they differ in the allocator's totals, the scrub's state
     and a slot's state other than REMOVED. An open takes any one of them, the
     one most of the group's devices hold, and writes it over the others.
     A device that does not read is a vote for the group, so a reservation on
     one device and a claim on another can make a plain open read-only until
     that device reads or is declared dead, as two holders of one of them do.
     (A device whose identity reads and whose slots do not cannot be declared
     dead: take it out first.) That is the price of a case past the
     tolerance, devices that fail by turns.
     Counted apart, a claim a quorum had acknowledged and a reservation
     levelled over part of it had two holders each on five devices; neither
     could have been, and the pick went below the acknowledged gen
     (quorum_ex5_apart_buggy.cfg, test
     a_claim_and_a_reservation_of_one_tree_count_as_one). A final is a
     group of its own. The bytes tell it: it alone stamps
     ub_final_gen with its own gen (`sync_ub_is_final`; sb/mount.c
     holds the proof to the versions decoded).
     Two groups that could each have been are a tie. A final is not the one
     beside a claim, a level or a reservation of that gen
     (`sync_settle_tie`, `Tied`): the session that wrote the other there
     first read a quorum and mounted no content of the gen, and an
     acknowledged final would have been possible to it. Two trees that are no
     final still refuse. Without this, five devices that lost two after two
     crashes refused every open for good (quorum_cut_ex5_off_buggy.cfg,
     quorum_ex3_apart_buggy.cfg, test
     five_devices_two_crashes_and_two_gone_still_open). A final gives way in
     a tie only. Put out beside every claim, one that a dead open had since
     put on a quorum was dropped; the next open went on from the older tree,
     and its claim and the dead open's were two trees at one gen
     (quorum_cut_dead_struck_buggy.cfg, test
     a_final_a_dead_open_levelled_stands).
     Of two rosters more is asked. A final short of its roster's quorum among
     the devices read, where one of them holds a content of its gen that is no
     final and carries another roster, could not have been acknowledged, a tie
     or not (`sync_final_was_cut`, OPEN-BUGS (ex), roster.tla `CutFinal`): the
     same proof, and an open that has taken that final since has put it on
     every device it reached. The two rosters' picks did not agree on such a
     gen. A remove from six was cut with its final on two devices, the old
     roster's claim cut over one of them, and two more were gone: the old
     roster's pick took the final, the only content its votes allowed, the new
     one's the claim, to which the device that leaves was an unknown vote, and
     no roster answered, for good (roster_cutrm_off_buggy.cfg, test
     a_cut_roster_change_and_two_gone_still_open). With that device read the
     new roster answered, and its plain open refused
     (roster_cutrm_plain_buggy.cfg); without it, two answers
     (roster_cutrm_far_buggy.cfg, test
     a_claim_on_the_device_that_leaves_counts_for_both_rosters). Past the tolerance a tie that
     settles mounts where a refusal stood, by the accident of the tie: three
     devices of five impaired can bring back a tree a later claim freed.
     A content no
     device read holds could have been too when the hidden devices and
     the unknown votes reach a quorum of the roster picked
     (sync_unseen_may_ack, vote 208): the step-2 search stops at such a
     gen. At a gen: one group that could have been is canonical (a group
     of quorum holders is one, and then no other is); two, or an unseen
     quorum: STM_EIO, writing nothing, the slots the pick cannot read
     could decide it (counting only the contents it read, the pick
     mounted the one orphan it could read, read-write, beside a claim
     acknowledged on slots it could not: quorum_unseen_buggy.cfg). A
     group that could have been only by counting the hidden devices
     refuses STM_EIO too once more slots of that gen cannot be read,
     hidden or unknown, than the roster tolerates (its live slots less a
     quorum; sync_unsure, votes 210 and 213): it may be an older claim
     whose tree a later claim freed, its other slots written over since,
     and the pick mounted that tree (quorum_unsure_buggy.cfg, on a pool
     written before the open levelled, below). A roster of two tolerates
     none and is left out: an open there reads both devices and claims on
     or above each one's newest, so no older claim outlives a later one,
     and with the rule one damaged slot refused every open for good
     (quorum.tla MountNotStuckHidden, quorum_two.cfg; test
     two_devices_and_one_damaged_slot_open). Over two rosters one can: what
     refuses there is the scan over the open's handles and its poison
     (roster_two.tla; test
     two_devices_never_open_a_final_another_roster_freed). None:
     nothing at that gen was acknowledged, and the pick reads the gen
     below, gen by gen, to the newest where one group could have been
     (vote 207, quorum.tla TreeGen), no lower than every device's ring
     still holds (newest - 62; below, a slot is a later lap's and a vote
     would read as none: STM_EIO), and mounts that tree re-stamped at
     auth_gen (ub_gen, ub_txg); the claim goes to auth_gen + 1 as
     before. A gen step 2 took above vqg had a content that could have
     been; one found with none on the second read refuses STM_EIO (the
     reads changed between). The price is liveness where reads fail: a
     three-device pool with one device missing and another whose newest
     slot is torn refuses even a read-only open (the torn slot and the
     missing vote make the quorum), and so does a four-device pool with
     one device missing and a slot the count turns on unreadable on
     another (two slots, one tolerated).
     A writable open of more than one live device then writes that content
     itself, at auth_gen and to every device it writes, until a quorum has
     it written and flushed, and claims after (roster.tla LevelLeans; a dead
     open too, DeadLevels). Each device's copies go down in two rounds of
     two with a flush after each: first those that are torn or do not read,
     then those that lack the bytes, the holders last
     (stm_sb_ub_level_copies), and the devices in the order "A slot's copies
     in flight" gives: the holders read may be the only ones left of
     an acknowledged content, and a power loss during a rewrite of all four
     copies could take them (test a_level_never_risks_every_copy_of_a_holder);
     on a device that held none of the bytes it could tear the whole slot,
     which then counts as a vote for any content, and two contents with such
     votes refused every open (test
     sb_a_level_cut_in_either_round_leaves_a_slot_that_reads). One label sector
     that refuses writes at that slot keeps its device from confirming the
     level: a pool with no device to spare stays read-only until that disk's
     contents are copied to a sound one (a replace needs a writable pool).
     A copy that reads back right is written all the same, and only what the
     open flushed counts (test a_level_counts_only_what_it_flushed): it may
     be a killed process's, or one whose flush failed, in the page cache
     alone. Claimed at once above such a gen, the claim was durable on the
     first device when the power failed, that device stood two gens past the
     others, and every open refused though no disk had failed
     (quorum_power_buggy.cfg, test a_claim_waits_for_a_quorum_flushed). It
     costs a mount two flushes a device; one device needs none.
     A slot or a device that did not read can make a content possible too.
     Claimed at once, a claim cut on one device outlived the vote it was
     made on. That vote read again without the content: every roster's
     pick then refused, the cut claim two gens past one and possible to
     none, with every device in (roster_cut_nolevel_buggy.cfg; tests
     a_cut_add_and_two_cut_claims_leave_a_pool_that_opens and
     a_final_a_dead_open_levelled_stands). Or a later open
     blind to the cut claim had its own acknowledged a gen below it and
     freed its tree, and a scan that read the cut one mounted that tree
     (roster_cut_nolevel_freed_buggy.cfg, test
     devices_that_come_back_never_bring_back_a_freed_tree); at five
     devices without a roster change too (quorum_cut_nolevel_buggy.cfg).
     A level no quorum takes, some device read-only, leaves the session
     read-only and writes no claim (test
     a_level_no_quorum_takes_leaves_no_claim); a read-only open levels
     nothing. A tree taken below auth_gen is levelled at auth_gen (test
     a_tree_taken_below_is_levelled_at_the_gen_taken).
     Before (ej), with none possible the largest group (of those
     carrying the pick's own roster first, vote 164, roster.tla
     PreferOwn; roster_largest_buggy.cfg, test
     pick_prefers_its_own_roster) was canonical, on the argument that its
     tree was whole: an open frees nodes of trees but the one it mounts
     only once its claim is acknowledged, and a node a commit frees goes
     back only at a commit after its final was acknowledged
     (stm_alloc_flush's free_gen < committed_gen; an evacuation step's
     frees go back sooner, on a device that takes no reservation
     again), so a content that lost nodes sat beside a claim
     acknowledged at auth_gen or below a gen acknowledged above. The
     case it missed: a stale claim an open left ABOVE the gen a later
     open's acknowledged claim took, naming the tree that claim freed; a
     reservation stamps the session's allocator statistics, so it groups
     apart from a claim of its tree whenever the session allocated
     between, and the largest group was that stale claim
     (quorum_free_buggy.cfg; tests
     open_steps_down_past_a_gen_nothing_acknowledged and
     open_refuses_where_unreadable_slots_could_hold_the_acknowledged,
     each failing STM_ECORRUPT against the old pick: it mounted the
     freed tree, whose nodes the acknowledged session had reused).
     Every device read and every copy settled blank or valid, the open
     mounts (MountNotStuck). Before, the check read only the devices whose
     newest was auth_gen: a quorum of them had to agree, and fewer all
     of them; with three devices a claim the next reservation moved
     past, beside an orphan final, or an open's claim that reached one
     device beside a commit's final that reached another, refused
     every open (quorum_ring_buggy.cfg), and with four or more a
     disagreeing minority refused.
     Devices outside the canonical group are orphans (ARCH section 5.8):
     the next commit's writes leave them behind.
4. Roster consistency:
     ub_pool_uuid == pool.uuid
     ub_device_uuid == pool.devices[ub.device_id].uuid
     ub_roster_hash == BLAKE3(pool.roster_bytes)
   Any mismatch -> STM_ECORRUPT.
   Then every live device is laid out at the size the canonical roster
   records: a dissenting device's own copy, or a scan that read no head
   copy, does not place the pool's writes. The primary allocator's data
   area must be the one its own device's layout gives (stm_alloc_check_layout):
   STM_EINVAL when it was opened before the layout was set on a device
   that grew (it would put data on the tail labels), STM_ERANGE when the
   device is smaller than its layout (stm_sync_attach_alloc checks the
   same).
   Then, with more than one device handle present, the scan of the pool
   to open (below) runs over those handles, and the content the pick
   took must be one it answers, else STM_EIO, writing nothing
   (roster.tla PlainChecks; OPEN-BUGS (aw)). The devices beside the pool
   are among those handles. Handed a roster, the open
   picks only among that roster's devices, and an older roster a disk
   left behind could take a content below a commit another roster's
   quorum acknowledged (roster_plain_buggy.cfg: an open of the old
   roster took a final on a tie beside an acknowledged claim). With one
   handle the scan would answer what the pick took (that device's newest
   names the one roster tried), and a pool of one slot reads its device
   leniently (one_device), which the scan does not, so it is not run.
5. MountGenBump + claim:
     claim_gen = auth + 1
     (At rest, step 2: a claim at auth + 1 and, once a quorum confirmed it, one at
     auth + 2, claim_gen below. Nothing is freed or written before the second. The
     session before may have left its next final at auth + 2 on a device that is gone,
     short of a quorum, its reservation on the slots passed over. Beside one claim that
     final is a gen past the pool, and once the device is back and others are gone an
     open took it, its tree freed; beside a claim of its own gen no final answers
     (step 3): quorum_rest_oneclaim_buggy.cfg, roster_rest_oneclaim_buggy.cfg, test
     an_open_at_rest_claims_over_a_final_it_cannot_see.)
     For each device not REMOVED or FAULTED: write a claim UB at claim_gen.
     The claim needs no device in particular (vote 165 retired vote
     164's need passes): a member placed with no uberblock takes it like
     any device, and a missing one is never written, the open being
     read-only then (step 1).
     A pool whose live devices sit at different gens (a write some took
     and others missed, then a crash) with a slot missing opens
     read-only at the newest gen at which one content could have been
     acknowledged (step 2; roster.tla PickNotStuckUnknown), or two that
     settle (step 3), and refuses every open (STM_EIO) when two that do
     not could have been there: the missing slot is an unknown vote that
     could decide between them.
     If quorum confirmed it, and every device the claim needs did:
         auth_gen := claim_gen.
         current_gen := claim_gen + 2            // next commit's target
     Else, if no device written failed other than read-only and one
     answered read-only (STM_EROFS; REMOVED and FAULTED slots are not
     written, so not counted): mount read-only, auth_gen stays the durable
     gen (a device that took the claim keeps a copy at claim_gen that no
     quorum makes authoritative; of the two claims at rest a quorum may have
     the first, which names the same trees).
     Else refuse the open (STM_EQUORUM; with no device confirming and
     none answering read-only, the error a device returned).
6. stm_keyschema_load(root triple of ub_key_schema)
7. stm_alloc_roots_load(ub.ub_alloc_root)
   For each roots-object entry (dev, tree_paddr, csum, tree_gen):
       stm_alloc_load(allocs[dev], (tree_paddr, tree_gen, csum))
```

`MountGenBump` (sync.tla) is the invariant: every mount must advance
the durable gen past any in-flight gens that could have been written
by a previous process. Prevents crash-recovery nonce reuse.

### The pool to open (OPEN-BUGS (s), (aq), (as); vote 164)

The open takes the pool it is handed and refuses (STM_ECORRUPT) when the
uberblock its pick takes carries another roster. A caller holding only
devices cannot take the roster from one device's newest uberblock: that
can be an orphan of a commit that failed (after a fail, an evacuation or
an add, its roster is not the quorum's), or a device that missed commits
can show an older one.

```c
stm_status stm_sync_scan_roster(stm_bdev *const devs[], size_t ndevs,
                                stm_sb_scan_refusal *why,
                                stm_pool_open_opts *out,
                                uint64_t *out_auth_gen);
```

It writes nothing (specs/roster.tla `Answer`). Each device's newest
uberblock names a roster; the rosters are tried newest first, then each
roster an uberblock a pick takes carries (the pool's roster may be no
device's newest), and, where the answer is a final no quorum is known to
have held, each roster a slot around its gen carries (below). With each roster the open's pick (steps 1 to 3 above,
`sync_pick_canonical`) runs over the devices, a slot matched to the
device whose identity record carries the pool uuid and its device uuid
(vote 165: never by uberblocks, which a disk swapped in under a live
session also takes). A slot not REMOVED that no device matches (absent,
blank, or its record unreadable) is an unknown vote; a handle holding
uberblocks but no record answers as unreadable (STM_ECORRUPT) and names
no roster. Handles of two pools, or two naming one device, refuse
STM_EINVAL; a handle whose uberblocks name another pool or device than
its record refuses STM_ECORRUPT, and a newer build's record
STM_EBADVERSION. A roster is accepted when the uberblock its pick takes
carries it, or a roster it picks as: rosters that differ only in
FAULTED/EVACUATING/ONLINE give one pick (a state counts there only as
REMOVED or not), and one of them is tried for all. `out` gets the pool
uuid, the device count and the devices of the answer's own roster, each
bdev the matched handle or NULL, ready for `stm_pool_open`. A live slot
with no handle is presented FAULTED (`stm_pool_open` refuses an ONLINE slot
without a bdev, OPEN-BUGS (an)). A handle that is no slot of the answer,
the device a remove took out or an add did not bring in, goes to
`out->beside`; the caller keeps those open as long as the pool, as it does
the pool's own. The open takes the answer as the
uberblock's roster all the same (`sync_pool_is_ub_roster`: the rosters
differ only in slots FAULTED here with no bdev), the slot an unknown vote.

The answer is the newest accepted roster, the one whose pick takes the
highest gen. A write of gen g comes from a session whose authoritative
gen was g - 1 (a claim, a reservation) or g - 2 with the reservation at
g - 1 confirmed by a quorum (a final), so the roster a quorum
acknowledged a commit under last is one whose pick lands at least as
high (quorum.tla NewestNearAuth, per roster). Refusing whenever more
than one roster was accepted refused opens the design must answer
(roster_oldscan_buggy.cfg). Of the uberblocks accepted at that gen:

- one: it answers;
- several: STM_EIO. Each pick takes only an uberblock that could have
  been acknowledged in its own roster (its holders, the hidden devices
  and the unknown votes reach that roster's quorum) at the gen it read it
  at (vote 207, OPEN-BUGS (ej)), so whether the final of an add or a
  remove some devices hold was acknowledged no device handed in shows.
  Before the step-down a pick could take one nothing could have
  acknowledged, and the scan let the one that could answer, or of two
  that could not the first tried; refusing every tie then wedged the pool
  (roster_strict_tie_buggy.cfg, which keeps that pick). roster.tla's
  `TiePossible` is moot under `StepDown`: each answer is possible at its
  own gen by construction.

A device handed in more than one gen past the answer's gen holds a write
no roster read takes: STM_EIO. No write puts a device more than one gen
past a quorum of the roster it was written under (quorum.tla
NewestNearAuth).

A roster whose pick refuses (a device read is past it, two of its
uberblocks could have been acknowledged, fewer than a quorum read)
refuses the scan, with its pick's status, only when it could hold a
commit at the answer's gen or above (roster.tla Poison "acknamed",
`sync_poisons`):

- an uberblock carrying it, other than the answer, could have been
  acknowledged at the answer's gen or one of the two above (two: no device
  shows a gen that high, and a commit may stand there still; test
  a_claim_made_on_a_cut_final_is_never_passed_over): its unknown votes
  alone are a quorum of it, or devices read hold one at that gen and,
  with the unknown votes and the devices whose copies of that gen read
  neither blank nor valid, reach its quorum; and
- it may be the roster the pool had at the answer's gen less one or since. The newest
  uberblock a handle shows, of such a gen, carries it. Or the answer is a final no
  quorum is known to have held (`sync_answer_stood`: fewer than a quorum of its roster
  hold it as read, and no handle holds a claim or a reservation of that roster one gen
  above), and a slot names it (`sync_name_by_slots`): any slot of a handle holds an
  uberblock of such a gen that carries it. Under such a final the pool may have gone on under the roster before, which
  frees the final's tree. By the newest each handle
  shows alone, three devices whose remove of one was cut, their claim acknowledged on
  the other two, one of those gone and the other's last two slots damaged, were not
  named, though the device with the final held their reservation under it, and the two
  mounted the final's freed tree (roster_two_names_buggy.cfg, test
  the_gen_under_a_final_names_the_roster_before_it). A roster a slot names is tried as
  the others are: where the damaged device had missed a remove before the cut one, no
  handle's newest carried the three, and named without their pick asked for they
  refused nothing (roster_two_tried_buggy.cfg, test
  the_roster_under_a_cut_final_is_tried). Under a final its quorum holds slots name
  nothing: each quorum of the roster before has a device that holds it, so none went
  on, and a pair closed after its second remove refused every open for a damaged slot
  nothing was written to, the disk of the first handed in
  (roster_left_stood_buggy.cfg, test a_final_its_quorum_holds_is_nobody_elses).
  A slot that does not read says nothing here: taken for what the device's newest carries, a device away while the pool
  added one device and removed another refused every open when it was back with such a
  slot (roster_left_names_buggy.cfg, test
  a_device_out_over_two_changes_holds_nothing_against_the_pool). A device that kept its
  identity and whose every slot is damaged names nothing. With it and one of the other
  two gone, the reservation under the final still refuses. A pair just out of its remove
  from three, one ring lost whole, reads the same and refuses as well, every open: past
  what two devices tolerate. The device removed, handed in, answers for it. Once an open
  has claimed after a change, a ring lost refuses nothing.

Under such a final, where no handle shows an uberblock of the gen below it either,
nothing says whose the pool was, and the scan refuses (STM_EIO; roster.tla `Unsaid`).
Within what the rosters tolerate a handle shows one: a quorum of the roster before holds
the reservation, more devices than a roster one device from it can spare. Past it the
pool's own roster need be none of those tried. A pool of one whose add was cut went on,
and its ring was damaged whole: the pair alone was tried, off the device the add
brought, and mounted the add's freed tree (roster_one_below_buggy.cfg, test
a_pool_of_one_never_opens_a_cut_adds_freed_tree); three devices whose remove was cut
did, that slot of the final's own device damaged as well (roster_two_below_buggy.cfg).
A pair just out of its add, the first device's ring lost before the next open's claim,
reads the same and refuses. A pool's first gen is no change's, and stands by itself.

A final short of its quorum among the devices read does not count there where a
handle holds a content of its gen, of another roster, that is no final
(`sync_cut_by_a_handle`, OPEN-BUGS (ex), roster.tla `CutPast`). It refused the scan
of five devices whose remove of one was cut, two gone, though the five answered
(roster_cutrm_five_poison_buggy.cfg).

Ignoring every refusal lost an acknowledged commit before the own-roster
rule and the settled tie (roster_nopoison_buggy.cfg, which sets `OwnRoster`
and `SettleTies` FALSE). With them, a
pool of two, two slots of it unread, still mounted a final a larger roster
had freed (roster_two_nopoison_buggy.cfg; test
two_devices_never_open_a_final_another_roster_freed). Refusing on any, the scan refused every open
of a pool that removed a device while another was absent (OPEN-BUGS
(as)). The second condition answers a pool of five devices that removed
four, one at a time, handed device 0 and the disk the first remove left:
the four-device roster that disk names has three unknown votes, a quorum
of it, but the disk names it at gen 3, far below the answer's 9. No TLC
bound reaches five devices; it is argued by hand and tested
(`scan_roster_answers_a_pool_that_removed_four`). Hand in every device of
the pool you have; a device no roster read here names cannot vote.

No roster accepted: the first roster's refusal in the order tried, else
STM_EIO when a device was past one, else STM_ECORRUPT. STM_EINVAL for
handles of two pools or two of one device; STM_ECORRUPT for a roster
naming a device in two slots (two votes); STM_ENOENT when no device holds
an uberblock, else the first device's own scan refusal. A refusal no
roster's pick makes alike (a newer build's uberblock, a device smaller
than its layout, a roster that does not decode, the gen clamp) refuses
the scan as it comes.

The open runs the same scan over the devices it is handed (mount flow
step 4; OPEN-BUGS (aw)), so an open and a scan of the same devices
mount the same content.

### Declaring a device dead (OPEN-BUGS (ap); vote 163 Q1, vote 166)

A slot whose device is missing keeps every open read-only (mount flow
step 1), and replace refuses a FAULTED slot, so a dead disk needs its own
way out: `stm_sync_open_dead`, an open that names the missing slots dead
(`dead`, bit i for slot i; specs/roster.tla `DeadOpen`).

- The pick runs as the plain open's, the dead slots unknown votes
  (`DeadCounted`): it mounts what a plain open would, never a gen the
  survivors alone would answer below an acknowledged commit
  (`roster_dead_uncounted_buggy.cfg`: a rollback).
- The dead mask names missing slots only and all of them (a placed slot,
  a REMOVED one or a bit past the roster: STM_EINVAL; a missing slot left
  out: STM_EROFS), never slot 0, which holds every metadata block's first
  copy (STM_ENOTSUPPORTED), and the devices that stay (neither REMOVED,
  EVACUATING nor declared) must keep the larger of the floor and the
  mirror width (STM_EINVAL). A device the open writes (neither declared
  nor FAULTED) opened read-only refuses STM_EROFS: its claim could not
  reach it. These checks run before any write.
- It writes: each dead slot turns FAULTED (`stm_pool_declare_dead_locked`,
  from any live state, an evacuation in flight abandoned; no write
  reaches it again); when the gen taken is above VQG, the content taken
  at that gen to the devices it writes until a quorum holds it
  (`DeadLevels`); the claim; then for each dead slot in turn its removal
  (`sync_remove_dead`: as `stm_sync_remove_device`, but the slot's
  allocator is detached and its tree dropped from the roots object, not
  drained, and beside another slot's evacuation, which counts as leaving:
  `stm_pool_remove_dead_locked`) and the commit that acknowledges it. The
  removal's final never reaches the leaver (`sync_leaver_bdev` is NULL),
  and the joint acknowledgement counts the survivors.
- The leveling: a declared device may come back until its removal is
  recorded (below), and a placed device whose ring does not read is an
  unknown vote never declared. A claim written straight above VQG and cut
  on one device left
  that device two gens past every gen a quorum held once such a vote read
  again, and every open refused STM_EIO (review round 1 F1;
  `roster_dead_nolevel_buggy.cfg`;
  `a_dead_open_levels_before_it_claims_above`,
  `a_dead_open_levels_past_votes_that_come_back`). Leveled, the claim
  lands one past a gen a quorum holds.
- The declaration lives in the session's memory alone: a declared slot is
  FAULTED in the pool, and the roster the pool encodes and hashes, which
  the claim and each removal's commit record, keeps the state the
  canonical uberblock gave it until its removal's commit records it
  REMOVED (`stm_pool_declare_dead_locked`). A claim whose roster carried
  the slot FAULTED, cut on one device, was adopted by a later pick: the
  disk, back as itself, was presented FAULTED and never written, and with
  another device lost no open could level onto it (STM_EQUORUM) or hand it
  in ONLINE (STM_ECORRUPT), though two devices of three were present
  (review round 2 R2-F1;
  `a_cut_dead_claim_leaves_the_declared_disk_itself`).
- A replace in flight on the pool handle, whatever slot it claims,
  refuses the open STM_EBUSY before any write: declaring its new slot
  would tear its partial state down, and removing its evacuating old slot
  strands its claim (`a_dead_open_refuses_beside_a_replace_in_flight`).
- The session it returns has no dead slot and is writable. Until the last
  dead slot is removed the session does
  nothing else (`DeadPending`): a roster change that kept a dead slot
  could leave a final no quorum of its own roster can read (a finding of
  the model, `roster_dead.cfg` before the rule).
- The removed slot's blocks stay in the records that place them, ghosts
  (vote 166 Q2): reads, frees, reflinks and scrub skip a slot that left
  (`sync_slot_left_locked`, from the session's own record of the slots
  that left, `s->left`, set under `s->lock` by every removal, finish and
  rollback; `stm_sync_slot_left` for the fs's snapshot delete). Every record's first replica is on device 0,
  so no block loses its last copy; the redundancy the dead device held is
  not restored (OPEN-BUGS (bf)).
- A removal or commit that fails closes the session and returns its
  refusal; open again, declaring the slots still missing that are not yet
  REMOVED (`a_dead_open_reopens_after_its_removal_crashed`), on a new pool
  handle: a dead open that fails once it declared or removed a slot leaves
  the handle's roster ahead of the disks, spent (`stm_pool_spend`), and
  every later open on it refuses STM_EBUSY, writing nothing (review round
  3 R3-F4: it answered STM_ECORRUPT, a caller error read as corruption;
  `a_handle_reused_after_a_failed_dead_open_is_refused`). A two-device
  pool can never declare one dead: the open needs a quorum of the roster
  with the dead slot in it, both devices (STM_EQUORUM).
- The contract on the caller: while the dead open's session lasts a
  declared disk is not reattached (`Rejoin` requires a device outside the
  session's declaration, `s_dead`). Once its removal's commit records the
  slot REMOVED it comes back only as a new device, added after its
  removal; before that, after a dead open that failed or crashed, it may
  come back as itself.
- A documented limit (review round 3, probe R3-PE): a declared disk that
  comes back holding a claim of another tree at the claim's gen, which no
  quorum acknowledged, with another device lost, is a true tie between the
  two, and every open refuses until the removal's reservation lands on a
  device the open reads. (A final there gives way to the claim, and a
  reservation or a claim of its tree is one content with it: "Mount flow",
  step 3.) The model's `DeadNotStuck` treats a declared device that came
  back and is lost again as an ordinary fault (`back`) for that reason.

### Uberblock build helper

```c
static stm_status build_uberblock(stm_sync *s, uint64_t gen, uint16_t target_device_id,
                                   stm_uberblock *ub);
```

Fills in shared bytes (pool_uuid, roster, counters, merkle_root,
bptrs) from sync's in-RAM state, then stamps per-device bytes
(`ub_device_uuid`, `ub_device_id`). Used for both reservation and
final UBs — the two differ only in `ub_gen` and the root bptrs
(pre-flush vs post-flush).

Critical: reservation UB carries the PREVIOUS authoritative UB's
roots (pre-flush state). Final UB carries the NEW roots (post-
flush). The reservation is the rollback target — if Phase 3 fails,
the reservation UB at auth+1 is the pool's durable state.

### Attach APIs for multi-device

```c
stm_status stm_sync_attach_alloc(stm_sync *s, uint16_t device_id, stm_alloc *alloc);

stm_status stm_sync_reserve_mirror(stm_sync *s, uint64_t nblocks,
                                      size_t n_replicas, uint64_t out_paddrs[]);

stm_status stm_sync_mirror_write(stm_sync *s, const uint64_t paddrs[],
                                    size_t n, const void *buf, size_t len,
                                    size_t *out_confirmed);

stm_status stm_sync_mirror_read (stm_sync *s, const uint64_t paddrs[],
                                    size_t n, void *buf, size_t len,
                                    const uint8_t expected_csum[32]);
```

See [08-pool-redundancy.md](08-pool-redundancy.md) for the mirror
protocol details.

### Per-dataset keys

```c
stm_status stm_sync_add_dataset_key       (s, dataset_id, wk_or_janus, &new_key_id);
stm_status stm_sync_add_dataset_key_corvus(s, dataset_id, corvus_path, path_len,
                                           corvus_cfg, &new_key_id);
stm_status stm_sync_rotate_dataset_key    (s, dataset_id, wk_or_janus, &new_key_id, &old_key_id);
stm_status stm_sync_keyschema_sweep       (s, dataset_id, &pruned_count);
stm_status stm_sync_get_dek               (s, dataset_id, key_id, dek_out[32]);
size_t     stm_sync_dek_count             (const stm_sync *s);
```

`wk_or_janus` is a union — exactly one must be non-NULL. `wk` is
the in-process keyfile path; `janus` routes through the remote
unwrap daemon (see [janus](#janus-interaction) below).

`stm_sync_add_dataset_key_corvus` (TLY-A3-keyslot-wrap chunk 5a) is
the corvus provisioning variant of `_add_dataset_key`: it generates a
fresh DEK, seals it via the corvus WRAP verb (`stm_corvus_wrap`) into
an opaque envelope bound to `corvus_path`, stores the envelope as a
`STM_KS_WRAPPER_CORVUS` keyschema slot with the path recorded, and
installs the live DEK. A later mount resolves the slot over the
corvus UNWRAP verb (`sync_unwrap_cb`). Strictly "new dataset" — same
`STM_EEXIST` posture as `_add_dataset_key`.
`stm_fs_create_dataset_corvus` is the fs-layer wrapper; the one-shot
`stratumd --provision-corvus-dataset` CLI is the operator surface
(see [21-stratumd.md](21-stratumd.md)).

### Scrub + device-lifecycle composition

```c
stm_pool  *stm_sync_pool (const stm_sync *s);        // P5-5-α scrub
stm_alloc *stm_sync_alloc(const stm_sync *s, uint16_t dev);  // no lock

stm_status stm_sync_evacuation_step (s, target, survivor, &old_paddr, &new_paddr);
stm_status stm_sync_remove_device   (s, device_id, redundancy_floor);
stm_status stm_sync_finish_evacuation(s, device_id);
stm_status stm_sync_replace_device_online(s, old_id, new_device, new_alloc, floor, &new_id);
```

See [08-pool-redundancy.md](08-pool-redundancy.md).

## Lock composition

`sync` owns an internal `pthread_mutex_t`. Global lock order (from
`pool.h`):

```
POOL  (rwlock)   ← outer
SYNC  (mutex)
ALLOC (mutex)
```

Every sync API that touches pool state wraps the critical section:

```c
stm_pool_lock_shared(s->pool);      // POOL OUTER
pthread_mutex_lock(&s->lock);       // SYNC INNER
... do work ...
pthread_mutex_unlock(&s->lock);
stm_pool_unlock_shared(s->pool);
```

Safe-removal wrappers (`stm_sync_remove_device`,
`stm_sync_finish_evacuation`) hold pool.wrlock + sync.lock
atomically so add / attach / commit / detach composes in one step.

## Spec cross-reference

| Spec | Pins |
|---|---|
| `sync.tla` | Single-device four-phase commit (legacy; superseded by quorum.tla in P5-2 but kept for spec-to-code clarity). `DoFlush / DoFinal / DoPublish`, `MountGenBump`. |
| `quorum.tla` | Multi-device 2-phase + mount-claim, each device's ring kept slot by slot, the claim written device by device. `QuorumSafety`, `AuthoritativeMono`, `CommitAtomic`, `OrphansNotAuthoritative`, `ContentQuorumAtGen`, `LiveCoordTargetValid`, `QuorumDurability`, `MountGenBumpMulti`, `MountAtAuthoritative`, `MountKeepsPublished`, `MountNotStuck`. See [10-specs](10-specs.md) for the configs and their counts; `quorum_buggy.cfg` (`IdempotentRetry=FALSE`) reproduces R14 P1 content-divergence at spec level. |
| `merkle.tla` | Merkle chain integrity: tamper of any covered node changes `ub_merkle_root`. |

## Tests

| Suite | Count | Coverage |
|---|---|---|
| `test_sb` | 75 | Encode / decode roundtrip; csum tamper rejected; magic tamper -> STM_ENOENT; version tamper -> STM_EBADVERSION; zero-gen rejected; label offsets; label_read / label_write; mount_scan picks highest valid; the bytes every version keeps (magic, version, the csum's domain, read without `stm_ub_csum`; an uberblock of those fields alone is a newer build's); a newer build's uberblock refuses the mount and the refusal names its slot (best+1, one of the kept fields alone, two in other slots naming the first, re-reads at best+1 and best+2, the one-device read of best-1; a torn one and an older one do not); every generation in all four labels: the write puts every copy and fails when one fails, a generation is found by any copy, one copy settles a slot, the first of differing copies is taken (in the first pass and when re-reads find them), a later copy beats a blank one before it, a refusal names the first unreadable copy, the one-device final call needs no copy of best-1 with best's trees, an older build's pool is named; the layout (v35): a grown device's tail labels are read where it joined (an acknowledged generation found there, a later write lands there, the new end stays blank; control: not grown), a device smaller than recorded refuses naming both sizes (a newer build's head copy refuses first), with no head copy the tail is read at the current size, and an uberblock recording another size, or none, refuses (a roster counting more than its 64 slots too); a handle laid out at a size no layout can have still reads its head labels.; a device shorter than its layout (cut under the handle, cut before the open, grown back under a handle opened short, cut while its copies are written) takes no copy, read-only answers STM_EROFS; vote 153: on a multi-device pool any slot unsettled with a copy unreadable refuses, naming the first generation past best it can hold (a device that missed gens: one device mounts best past it; a copy failing once is re-read and moves best across the gap; one copy unreadable costs nothing); round 1: a move asks the slots behind it again (one unreadable between the old best and the new refuses), a ring whose every copy read back zero once is settled and its newest found by either rule (a blank ring so read still answers STM_ENOENT), a grown device's head copies read back zero once are settled before the tail is laid out, and with the head blank the tail's copies so read are settled after the pass; round 2: copies that read back zero once and then fail answer STM_EIO, on a device holding a commit and on a blank one; a newer build's uberblock behind a zero read refuses, named from the head and, the head blank, from the tail; copies whose first read failed are read again and the newest found. OPEN-BUGS (ah): `stm_sb_gen_read` takes gen's uberblock from any copy, each read again until it settles (a first read back zero or failed), the first of differing copies in label order; takes gen's copy beside one blank or holding another lap; answers STM_ENOENT when every copy settles blank or as another lap, and STM_EIO when a copy does not settle or settles torn and none decodes as gen (unreadable, torn, zero then failing, one copy blank beside three unreadable or torn); a newer build's uberblock in any copy refuses, behind a zero read too, `why` naming the copy and its version.; the identity record (v36): encode / decode and every refusal, the join (labels cleared, then the record; a failure at each of its steps), the read's statuses and its tail copy placed by its own size; a slot of a gen two of whose copies settle blank or as another lap, the others torn or unreadable, answers STM_ENOENT, and with one such STM_EIO; the halves of a slot (OPEN-BUGS (eq)): over every state of its four copies the torn go first, holders only when all hold, one at each end of the disk among equals, and the slot is said to hide when fewer than two of the rest settle |
| `test_sync` | 65 | Single-device commit + remount; MountGenBump; alloc-root tree encoded under correct key; version boundary refusals; every ring write lands in all four labels, a mount finds the newest generation by any copy, and no one unreadable label hides a commit; an allocator opened before the scan on a device that grew is refused, writing nothing (control: not grown); a device smaller than its recorded size refuses the open (STM_ERANGE), writing nothing; a pool made on a device larger than its roster records is laid out at the recorded size (its uberblock copies at the recorded tail, its data area below them), and an allocator made before stm_pool_open is refused; a one-device layout refusal keeps its status (STM_ECORRUPT) and names its copy.; a one-device pool's image cut under the open pool fails the next commit STM_ERANGE and is not regrown. |
| `test_sync_multi` | 215 | 3-device quorum roundtrip; 1-of-3 device loss tolerated; sub-quorum refused (STM_EQUORUM); orphan-ahead-of-quorum ignored; content-quorum tested; alloc-roots indirection; v5/v6/v7 version refusals (the v5 test exercises one prior version; the decode accepts only `STM_UB_VERSION_MIN_COMPAT`..`STM_UB_VERSION`, and a newer build's uberblock refuses the pool); mirror(2) + mirror(3) roundtrips + tampered-replica fallback; reserve refuses NONE profile; attach_alloc arg validation; RO pool refuses write ops; wedge refusal; keyschema idempotent commit produces byte-identical UBs; replace_device_online resume from step-3 commit failure; same-uuid-different-alloc refused; slot-0 spoofing refused; multi-retry converges; **commit succeeds with one FAULTED device** (R21 P1); replace-claim blocks concurrent mutators on the claimed slot via sync-wrapper bypass-closed (R23 P3-4).; a replace whose rollback cannot remove the new slot wedges and answers the wedge; a newer build's uberblock on one device refuses the open and names its slot; attach refuses an allocator whose data area runs past its device's layout, and one on a device smaller than its layout; a dissenting device's own recorded size does not place the pool's writes on it; a device truncated below its recorded size gets no uberblock, keeps that size through the pool's open and commit, and never counts toward a commit's quorum; a read-only open of a pool holding a REMOVED slot, or a FAULTED one, mounts read-only and reads a block committed before (control: read-write, the same roster opens and claims); a commit that two FAULTED slots of three leave short of quorum fails STM_EQUORUM; vote 153, its rule inverted by vote 166: a commit acknowledged by two devices of three, one of them unreadable at the next open, refuses the writable open STM_EROFS, writing nothing, and mounts read-only (`mount_survives_single_device_loss_read_only`; control: healthy, it mounts; with the third device holding it too, the unknown vote cannot change the gen and it mounts), an attach over a bitmap open could not confirm reconciles it before any reserve (every node of the device's tree held after; a commit and a remount after), and a device removes left alone keeps the strict scan (a slot unreadable past best+2 refuses); (r): the metadata primary cut under the open pool fails the commit STM_ERANGE and wedges (control: another device cut, the commit is acknowledged and the next open mounts it); round 1: a device whose every ring copy read back zero once is settled and the open mounts the acknowledged gen over it; two devices at auth_gen, fewer than quorum, disagreeing (an orphan final and the acknowledged claim, four devices) refuse STM_EQUORUM by either device order, with or without reuse (control: they agree and the claim mounts); an attach reconciles a confirmed bitmap too (the bootstrap holds the tree's nodes alone after); both attach tests run on a tree of three nodes; round 2: a device whose every ring copy reads back zero once and then fails is an unknown vote, and the writable open refuses STM_EROFS, writing nothing (vote 166); an attach of an alloc carried over from an earlier session leaves its bootstrap as it was, the frees its commits left pending kept for the commit that releases them, and the commits and a remount after keep every node of the tree (control: reopened blank, those frees are reclaimed). OPEN-BUGS (ah): three devices, every one online, the claim a device moved past beside an orphan final mounts (it refused every open), and refuses STM_EIO, writing nothing, when that device's slot is torn or its scan refuses, and so when its newest is more than one past (67 and 68 alike: review round 2 F1); an orphan final and an open's claim each on one device mount the lower index's, and so with a device moved past whose slot was never written; a device lagging at gen 3 with its slot of 5 blank counts nothing and its own uberblock is no candidate; a confirmer of the acknowledged claim whose slot of 5 is torn (its scan reads 4) or, moved past 5, reads one copy back zero and three unreadable is counted hidden: STM_EIO, nothing written, where the open mounted the orphan or failed STM_ECORRUPT (controls: the slot intact, the one zero copy beside three holding the claim, and the slot its scan read back zero, so newest 4, decoding after: a holder below auth_gen, the claim mounts); a newer build in the slot read past the scan refuses STM_EBADVERSION, `why` naming the copy, its version and the device's newest; four devices, the minority test now mounts the claim from the moved-on devices' slots, with one of them torn too, and refuses STM_EIO with both, nothing written; three distinct contents at auth_gen mount device 0's (the largest group, the lowest index on a tie), where R14 P1 refused; a commit retried after its final failed writes its reservation's bytes again (an allocator reserve between the attempts; the first commit after an open, whose phase 2 sweeps the frees the session before it left pending; a device failed between the attempts; a first attempt whose reservation write itself failed), and one power loss in that write, tearing one device, leaves a pool that mounts the reservation's trees (control: nothing between the attempts, the bytes already the same); a device added between the attempts (stm_pool_add_device) makes the retry write nothing and wedge, the two-device pool reopening at the reservation (review (s)(t)(u)(v) round 6 F1: the retry rebuilt, and acknowledged by the three-device quorum it rolled back under an open from device 0's roster). OPEN-BUGS (t): device 2 failed, rejoined, and gens 4 and 5 acknowledged without device 0: an open from device 0's roster with device 2 gone counts it an unknown vote and refuses STM_EIO, writing nothing, where counting it nothing mounted gen 3 and claimed over device 1's gen 4 (controls: device 2 there, read, STM_ECORRUPT; device 1's roster, gen 5 mounts); a pool whose FAULTED device is gone opens read-only, reads a block mirrored before and refuses a commit, and read-write refuses STM_EROFS, writing nothing (OPEN-BUGS (ao)); the gone slot refuses rejoin, the start of an evacuation and an allocator (STM_ENODEV); a device there whose allocator was not attached is not removed (STM_EBUSY) nor called drained by an evacuation step (STM_EBUSY) (control: attached, its tree empty, it is removed); a device never attached, for which the pool records no tree, an evacuation step calls drained (STM_ENOENT) and the evacuation finishes; a create over a gone FAULTED slot refuses STM_ENODEV (control: the device there, it creates). OPEN-BUGS (s): `stm_sync_scan_roster`: after a failed commit whose reservation only device 0 holds (another roster), the open from device 0's roster refuses STM_ECORRUPT, and the scan answers the quorum's roster in either order of the handles, the pool opening from it at the last acknowledged gen and committing; after a rejoin device 0 missed it answers device 1's roster at gen 5, and with device 2 gone refuses STM_EIO; a gone FAULTED slot is answered with no device and the pool opens without it read-only (read-write STM_EROFS); around an add, reached by every device it answers the three-device roster; with device 1 missing it the two-device roster (its pick at gen 1 beside device 0 at 3) is passed over and the three-device roster answers at 3 (it refused STM_EIO, two rosters), the plain open from device 1's two-device roster refusing STM_EIO and writing nothing (device 0 exactly two past: it mounted gen 1 and claimed over gen 3; the bound loosened to two passes it), and without device 2 STM_EIO (the three-device roster's pick refuses: answering the two-device one mounted gen 1 under an acknowledged gen 3); with the add's final written nowhere both rosters are the pool's, STM_EIO; a roster no device's newest names, which the pick takes, is tried and answered; STM_EINVAL for no handles, too many, a NULL one, no out, one device twice and two pools (each beside its control; the other pool's device alone scans as its one-device pool), the first device's refusal when every ring is unreadable, STM_ENOENT for blank devices; a roster naming one device in two slots refuses STM_ECORRUPT (it would give that device two votes); after an add devices 0 and 2 acknowledged and a remove whose reservation reached device 0 alone, the scan without device 2 refuses STM_EIO (device 0's gen 4 is more than one past the answer; without that bound it took the two-device roster at gen 1), and with it the add's roster answers at 3, the remove's reservation unacknowledged (control: every write landed, the remove's roster at 5 opens); the plain open from device 1's own newest roster (two devices, gen 1) refuses STM_EIO, writing nothing (review round 2 F1: it mounted gen 1 and claimed over device 0's gen 4; control: every write landed, device 1's roster is the remove's and mounts 5); a one-device pool that took two devices and removed one, device 0 missing gens 2 to 5 and device 1 gen 5, refuses STM_EIO without device 2 (the remove's roster passed over in its pick; device 1, which device 0's one-device roster does not name, holds gen 4) and with it answers the add's roster at 3 (control: every write landed, the remove's roster at 5); a disk a failed add left behind, attached, names the two-device roster: once device 0 is two past it that roster is passed over and each scan answers the one-device pool, opened and committed three times (it refused every scan after the first); a two-device pool that acknowledged gen 3 and took a third device whose reservation reached it alone, device 1 having lost gen 3 on every copy, refuses STM_EIO: the added device's gen 4 is more than one past the answer's gen 2 (control: device 1 kept gen 3, the two-device roster at 3 opens); an add's final on the added device alone (the commit failed) leaves the two-device roster passed over and the three-device one answering at 2, its reservation (review round 4 F3); a crafted pool where devices 0 and 1 hold a removal's final at 5 beside the four-device roster's reservation at 4 on every device refuses STM_EIO without device 1 (the removal's roster's pick refuses on that unknown vote; passing it over answered the four-device roster at 4, review round 4 F2), and with device 1's slot of 5 blank answers that roster at 4 (control). Round 4 F1: a removal (stm_sync_remove_device, stm_sync_finish_evacuation) while a failed commit waits for its retry refuses STM_EBUSY and changes nothing; after the retry, its final missing device 2, it removes, and the scan and an open from device 2's own roster mount the acknowledged 5 (that open refuses STM_ECORRUPT, writing nothing, when the evacuation's start between the attempts put another roster in 5); the pool primitive's removal there makes the retry write nothing, wedge and answer STM_EWEDGED (control: the same removal after the retry, and the next commit rebuilds); round 5: with a fifth device added and devices 3 and 2 removed through the pool between the attempts, the retry, rebuilding for the larger count, still writes nothing and wedges (control: the same after the retry, and it commits); a wedged handle's remove and finish answer STM_EWEDGED; a device failed, a commit failed, the device rejoined (the roster the last acknowledged final's again): the next commit writes the retry and the removal proceeds, the pool opening at 5 (it answered STM_OK writing nothing, and the guard held); round 6: stm_sync_replace_device_online refuses STM_EBUSY while a failed commit waits for its retry, adding nothing, and after the retry the same replace completes. Vote 164 (roster.tla): the scan around an add and a remove, its states built by failing chosen devices' writes of chosen gens so the commit's own order makes each one (the add's final on the added device alone answers the reservation; a final a staying device missed keeps the leaver at the reservation); the poison (a refusing roster refuses only when it could hold a commit at the answer's gen and a handle names it near); the handle bound; one device per change (the second remove STM_EBUSY, two changes through the pool primitives refuse the commit STM_EBUSY writing nothing); five devices that removed four answer at 9 (OPEN-BUGS (as)); the largest_buggy trace answers the claim at 3 (PreferOwn); a change commit failing after a write wedges at once (control: the same failure with no change retries); the first change after a reopen reserves the claim's roster to all three devices; an added FAULTED device refuses STM_EIO writing nothing (control: rejoined, it commits); vote 165 reworked the tests vote 164's review rounds 1 to 5 pinned on the blank-member rules it retired: a fresh pool's first commit is acknowledged at a quorum, a member it missed a known vote of gen 0 the reopen claims to (control: devices 1 and 2 failing, STM_EQUORUM); a change short of a quorum refuses STM_EQUORUM writing nothing, the handle usable; a FAULTED slot handed a blank disk is missing: the writable open refuses STM_EROFS, writing nothing, and read-only it mounts gen 3 (control: the FAULTED device with its identity opens writable); a fresh retry after a state change, or after engine data, wedges with no uberblock written; a change counts no read-only device; a member whose labels cannot be read is missing (STM_EROFS writable, read-only it mounts); an added read-only device refuses the add; a read-only leaver counts no vote; a member holding only a copy outside its slot is placed by its identity, an unknown vote (gen 1: the open claims gen 2; split: the scan answers gen 4 and the open refuses writable STM_EROFS); a blank disk swapped in is missing (split: the scan answers gen 4, read-only; no open mounts below gen 3). Vote 166: the newest possible pick (a single unknown vote at split gens mounts read-only: mount_survives_single_device_loss_read_only), a content counted in its own roster, a hidden slot at the newest possible gen; ghosts: a block on a slot that left is passed over by frees, reflinks and scrub; a device that left takes no replica (OPEN-BUGS (be)); a removal keeps the mirror width (OPEN-BUGS (bg)). The dead open ((ap)): it removes a missing device (gone or a blank disk; split: above the quorum gen), refuses what it cannot declare, reopens after its removal crashed, leaves ghosts of the dead devices' blocks; review round 1: it levels the content it took before claiming above the quorum gen, and past votes that come back (F1: a claim cut on device 0 left every open refusing once the vote returned), refuses a read-only survivor before writing but counts no device it never writes, and removes beside an evacuation, an evacuating dead slot too (F2); review round 2: a dead open's claim cut on one device leaves the declared disk itself (the scan presents it ONLINE, and with another device lost the dead open of that one levels onto it and commits: R2-F1), and a replace in flight on the pool handle, on any slot, refuses the dead open STM_EBUSY before any write (R2-F4, R2-F5); review round 3: a pool handle reused after a dead open that failed once it declared a slot (its claim cut) or removed one (the removal's commit cut) refuses every open STM_EBUSY, writing nothing (it answered STM_ECORRUPT: R3-F4; controls: a fresh handle over the same disks opens, and a refusal before any declaration, a replace in flight, leaves the handle usable once the claim clears). Vote 165: a device whose uberblocks name another slot is refused, writing nothing (the pick's check and the scan's each back the other), and over one live slot by the pick's check alone (no scan runs); a handle without an identity names no roster and counts for no bound (the scan answers as without it). Votes 207, 208 and 213 (OPEN-BUGS (ej)): an open steps down past a gen nothing acknowledged, no lower than the ring holds, and refuses STM_EIO where unreadable slots could hold the acknowledged content, or, past the pool's tolerance, decide which could have been. A crashed add, four devices and a fifth: a cut claim made while a device or a slot did not read leaves a pool that opens and never brings back a freed tree (the content is written to a quorum before the claim); a scan never answers a tree a later claim freed (OPEN-BUGS (em)); one torn copy with no failing disk leaves a pool that opens (OPEN-BUGS (en); control: three torn, STM_EIO). A slot's copies in flight (OPEN-BUGS (eq), (eu), (ew)): the tests that section names |

## Status

- [x] Uberblock encode / decode / csum / magic / version.
- [x] Label offsets + label read / write / mount_scan.
- [x] Single-device 4-phase commit (P3).
- [x] Multi-device 2-phase quorum commit (P5-2).
- [x] Content-quorum agreement check (R14).
- [x] Mount-claim + MountGenBump.
- [x] Attach-alloc + reserve-mirror + mirror_write + mirror_read.
- [x] Per-dataset key add / corvus-provision / rotate / sweep / get_dek.
- [x] Device-lifecycle composition (evac / remove / replace / fail / rejoin).
- [x] Wedge + read-only guards.
- [x] Per-pool rwlock composition (P5-4b-ii-β).
- [x] Scrub accessors (`stm_sync_pool`, `stm_sync_alloc`).
- [ ] **RS / LRC redundancy profiles**: `STM_RED_RS`, `STM_RED_LRC`
      refused with `STM_ENOTSUPPORTED` at create-time. Post-P5 work.
- [ ] **Async commit fan-out**: sync ops today. `block.h` async API
      is wired but sync_commit doesn't use it. Phase 6+ perf pass.
- [ ] **Pool-config mirror** in slot 63: reserved, unused.
- [ ] **Dynamic metadata primary**: sync hard-codes device 0 as the
      metadata primary (keyschema lives on device 0's bootstrap,
      alloc-roots lives on device 0). Cannot remove device 0 today
      (`STM_ENOTSUPPORTED`). Refactor deferred to post-P5.

## Janus interaction

The `janus` module (`src/janus/`, `include/stratum/janus.h`) is the
remote key-wrap daemon client. Every key operation in sync can
route either through `wk` (in-process keyfile) or `janus` (9P
over Unix socket to a separate daemon process). The two paths
are mutually exclusive per call — `sync_create` / `_open` /
`_add_dataset_key` / `_rotate_dataset_key` all take both and refuse
unless exactly one is non-NULL.

Janus provides stronger security (the daemon can hold the wrap
SK in a separately-privileged process; the filesystem never sees
it in plaintext). Keyfile is simpler (good for local tests).

Not in scope for this reference — see ARCHITECTURE §7.7.3 for the
daemon design.

## Known caveats

- **First commit is 1-phase** (`auth == 0`). Subsequent commits are
  2-phase. The asymmetry is unusual but intentional -- there's no
  pre-flush state to preserve on rollback for a fresh pool. It is
  acknowledged at a quorum (vote 165; vote 164 needed every live
  device). A failed
  first commit's retry rebuilds its final (the flush runs again) but
  waits as a reservation's retry does: removal, finish-evacuation and
  replace refuse STM_EBUSY, and a retry under changed slots wedges
  (review (s)(t)(u)(v) round 7 F1: an add or a removal between the
  attempts let the retry be acknowledged under the new roster while an
  open from the old one took the first attempt's final at gen 1 and
  claimed over it).
- **A 2-phase retry rebuilds its final** (a 1-phase one wedges when its
  final differs, above). With nothing changed between the attempts the bytes
  are the same: from the moment a final is begun (`fin_begun`) the stores'
  images keep what they wrote for the retry (33-tree-image.md, `keep`), and a
  retry that fails sooner keeps what it answered of them. An open dataset
  engine has lost its records with the abort, and its dataset's record goes
  back, so there the final differs. When the caller changed anything between the
  attempts, the final's gen can hold two
  contents, the failed attempt's on the devices the retry missed; an
  open that cannot read a device holding the acknowledged final may then
  count both possible and refuse STM_EIO. It never mounts the failed
  attempt's: that one sits on at most N - quorum devices and the
  acknowledged one on a quorum, whose unreadable holders count as
  unknown votes for it (review (s)(t)(u)(v) round 8 F1; OPEN-BUGS (av)).
- **Per-device tree gens can diverge** when `stm_alloc_flush` finds
  nothing changed on a device (R7c P2-5). `ub_alloc_root_gen`
  (v3→) and per-entry `root_gen` in the alloc-roots object
  (v6→v7) carry the correct gen for AEAD decryption at mount.
- **Content-quorum check is byte-level** on shared UB bytes — any
  non-determinism in `build_uberblock` (e.g. uninitialized padding)
  would cause false divergence. Tests pin that UBs are byte-
  identical across devices at the same gen.
- **The scan refuses two rosters** (`stm_sync_scan_roster`, OPEN-BUGS
  (s)): around an add or a remove whose commit's reservation some devices
  hold and whose final none does, both rosters can be self-consistent and
  nothing on disk says which one was acknowledged: STM_EIO. A roster whose
  own pick refuses refuses the scan only where it could hold a commit at the
  answer's gen or above ("The pool to open"). Hand in every device of the pool you have, or open
  with a roster known otherwise (the open refuses STM_EIO, writing
  nothing, when a device it reads is more than one gen past the gen it
  takes).
- **Mount-claim requires quorum** — if a majority of devices are
  down or corrupt at mount time, mount fails. ARCH §5.11 describes
  a future emergency-mount mode that accepts sub-quorum with admin
  opt-in; not yet implemented.
- **`ub_reserved[1016]`** is the migration reserve for future
  format fields. Adding a field carves from this region, bumps
  `STM_UB_VERSION`, and gates the v(n)→v(n+1) migration at mount.
