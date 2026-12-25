# 33 -- The tree image: an index in memory and its tree on the disk

`include/stratum/tree_image.h`, `src/tree_image/tree_image.c`. Model:
`tree_image.tla`.

## 33.1 What it is for

The allocators, the allocator roots, the dataset, snapshot and CAS indexes, the
key schema and the repair log hold their whole content in memory. Lookups and changes never read the disk;
what is on it is made of the memory at a commit and read once at a mount. Up to
v37 each of them wrote its tree whole, in 128 KiB nodes, at every commit that
found it changed. An image writes the 16 KiB nodes that changed, through the engine (`24-btree-engine.md`).

All seven have moved (v38). A device's allocator has its image in that device's
own bootstrap pool, the other six in device 0's.

## 33.2 The parts

An image is an engine tree and a set of **touched** keys. The index says
`stm_tree_image_touch(key)` whenever the record of a key changes, comes or goes.
A commit asks the index for the record each touched key has now, inserts it or,
where there is none, deletes the key, and flushes the engine.

The index gives the image a `stm_tree_image_source`: the record of a key, every
key in ascending order, and their count. An index with no record has a tree of one
empty leaf. Keys sort as bytes, so a number goes into
one with its high byte first (`stm_tree_image_key_put`): records made one after
another then lie side by side.

**Cover** is the invariant all of it rests on: a key whose record in memory is
not the one of the last durable image is touched, or is in the flush that is
open, or everything counts as touched.

So the records are the truth and the tree is a copy:

- `touch` cannot fail. Without memory for the note, everything is touched, and
  the next commit compares every record with the tree and writes what differs.
- A flush that fails, and an abort, forget nothing: the keys are touched again.
- A leaf that no longer reads does not stop the commit that would write it anew.
  The flush makes a new tree of all the records, and the old one's places are
  freed when that lands. For this the image keeps the place of each of its nodes.

## 33.3 The commit

| Step | When (`31-durability-commit.md`) | What |
|---|---|---|
| `flush` | after the index has its last change of this commit | Writes what is due and answers the root the tree would have. With nothing due it answers the durable root and writes nothing. |
| `finalize` | the final uberblock has its quorum, or the commit was found clean | The new root is the durable one; the nodes it replaced are freed at its generation. |
| `abort` | any failure before that | The new nodes are given back, the durable root stands, the keys are touched. |

One failure is another case. A commit that fails while its final uberblock is
being written may leave it on some device, and its retry is at the same
generation (`07-sb-sync.md`): with nothing changed it writes the same bytes, so the
generation holds one content. (A new pool's first commit writes them or none.)
There the flush is **kept**: `stm_tree_image_keep` leaves it open, and the retry's
flush answers the same root if nothing was touched since. (A dataset engine that had
written has lost its records with the abort, and its dataset's record goes back, so
there the retry's final differs.) Its nodes were behind
the commit's barrier. A retry that fails before its own keeps what was kept, whether
it had asked the image yet or not, and gives back what it wrote (`durable` false).
After every other failure the nodes may not have reached the medium, and are written
anew. What a flush given up has written is freed at its own generation, so no place
goes out twice under one. `tree_image_retry.tla` is the model of this.

No device can leave between a commit and its retry (the slots are compared,
`07-sb-sync.md`), but one can fail there. A FAULTED device is written nothing, and has one copy of its allocator's tree,
its own. The commit aborts what an attempt before left open there and names the
durable root, which no commit since has freed a node of. The changes stay
touched, and the device's next commit writes them.

Each other flush that succeeds is followed by one of the two. The datasets' engines
have the same three steps at the same places; the difference is that an engine
that aborts has lost records, since it holds the only copy, and an image has not.

Between the final uberblock and the next commit the replaced nodes are pending
in memory only. After a crash there the mount finds them allocated and unnamed,
and its reconcile frees them (`05-bootstrap-alloc.md`).

For the admission, `stm_tree_image_measure` takes an image's size once -- the shape
of its durable tree, its records, the keys due, and what a record takes at most --
and two pure functions price a claim on it: `stm_tree_image_size_bound`, the nodes
the next flush can reserve, and `stm_tree_image_size_after`, the size then and by
how many nodes the image grew. A claim counts records of two kinds, *adds* (made, or
longer) and *edits* (gone, or changed and no longer): only a leaf that grows can
split. A leaf is priced by the bytes a record takes of it at most, which one just
short of spilling takes, and a record that spills by its blocks besides. A flush that
has to write the tree anew for a leaf it cannot read needs more, and fails without.

## 33.4 Memory

The index holds the records already, so the image does not keep a second copy:
after a load and after each finalize the leaves the last commit did not write
are dropped. The inner nodes stay.

## 33.5 Whose nodes they are

A node's header names its tree by a number, sealed with the rest, so that a node
of one tree does not pass for one of another. A dataset's engine has the dataset's id. The images
have numbers of their own from `STM_TREE_IMAGE_ID_MIN` (2^64 - 16) up, and
dataset ids end below it (STM_EOVERFLOW).

An image compares the number of each node it reads with its own
(`stm_btree_engine_own_nodes_only`) and answers `STM_ECORRUPT` for another. The
seal does not do that: its nonce is of the node's place, generation and pool. A
dataset's engine must take foreign numbers, because a clone's tree begins as its
origin's.

The key schema's nodes are plaintext: it holds the wrapped metadata key that
opens all the others ([06-keyschema.md](06-keyschema.md)). Its image is placed
with a crypt context that says so by name (`03-btree.md`). The other six are
sealed.

## 33.6 Tests

| Suite | What it shows |
|---|---|
| `test_tree_image` | A commit writes only what was touched, a key touched twice once; a tree with a leaf that does not read is written anew; without memory at any step nothing is lost; a tree that was refused leaves nothing in the image, whose next commit writes every record; a verify reads every node; in 600 rounds of random changes, commits, failures at any write, damage and crashes the tree equals the records and the pool holds its nodes and no other; and no flush takes more than its price: records that go or get no longer add no node, a record out of line pays for its own nodes each time it is written, and what a commit settled is not paid for again. |
| `test_alloc`, `test_alloc_roots`, `test_dataset`, `test_snapshot`, `test_cas_index`, `test_keyschema_tree`, `test_repair_log` | The indexes on it (`05-bootstrap-alloc.md`, `06-keyschema.md`, `09-scrub.md`, `12-dataset.md`, `13-snapshot.md`, `15-cas.md`): each kind of change alone in its commit, with every record compared after it. |
| every suite that closes a pool | A test build compares each image with its index then (`stm_tree_image_check`), and ends the test when a record differs: a change that did not touch its key. |
| `test_sync` | Each tree of a pool is sealed under its own number, and none reads as another (`sync_each_tree_is_sealed_under_its_own_number`). A tree that cannot take its last step after the final uberblock ends the session (`sync_a_tree_that_cannot_take_its_last_step_wedges`). A root pointer that names no tree, or is of another tree's kind, is refused (`sync_open_refuses_a_root_that_names_no_tree`); a mount that runs out of memory at any allocation of a load answers STM_ENOMEM, never STM_ECORRUPT (`sync_open_without_memory_calls_nothing_corrupt`). |
| `test_sync_multi` | A device left out of commits is named with a tree its medium has (`a_device_is_named_with_a_tree_its_medium_has`). |
| `test_commit_cuts` | The power goes before any one write of two commits in a row: each time the pool mounts with what it held before that commit or with all of it, and goes on. |
