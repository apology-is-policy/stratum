/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Thylacine block backend - in-process userspace virtio-blk driver.
 *
 * Lands as P6 sub-chunk 16b-beta of the Thylacine roadmap (the OS this
 * arm targets). Backs the "stratumd-as-driver" architectural choice
 * (delta of POUCH-DESIGN.md sec 14 row 16): stratumd holds CAP_HW_CREATE
 * granted by joey at spawn and drives the QEMU virt virtio-mmio block
 * device directly. No daemon protocol seam to virtio-blk; mount + I/O
 * proceed entirely in-process via the stm_bdev vtable.
 *
 * The C body ports the one-shot Rust test driver at
 *   thylacine/usr/virtio-blk-rw/src/main.rs
 * into a long-lived stm_bdev backend. Same VIRTIO 1.2 init recipe,
 * same descriptor-chain idiom (3 descriptors: req-header / data /
 * status), same IRQ-driven completion. Differences from the test
 * driver:
 *
 *   - We expose blocking read/write/fsync/fdatasync ops via the
 *     stm_bdev_ops vtable rather than a single 3-pass main().
 *   - We chop each public stm_bdev_read / stm_bdev_write into
 *     SECTORS_PER_REQUEST-sector chunks (1 MiB per virtqueue
 *     transaction) and serialise them through a per-bdev mutex.
 *   - One outstanding virtqueue request at a time. Multi-request
 *     pipelining is a future enhancement; v1.0 mount path is
 *     single-threaded so the bottleneck is far from here.
 *   - async submit_* and fsync wire to the sync path with a
 *     synchronous-completion stub: the callback fires inside submit
 *     before submit returns. This is sound because stm_bdev's public
 *     contract is "completions may fire on a thread other than the
 *     submitter" - the submitter-thread case satisfies that.
 *
 * Invariants:
 *   B-1  Offset + length passed to read/write are SECTOR_SIZE
 *        multiples; otherwise STM_EINVAL. (The mount path uses 4 KiB-
 *        aligned ops via the page allocator; this is a safe floor.)
 *   B-2  At most one virtqueue request in flight per bdev. The
 *        per-bdev mutex enforces.
 *   B-3  All kobj handles (mmio, irq, dma) and their mappings that open
 *        acquired are released in close, and by an open that fails, after
 *        a reset of the device: it writes into the DMA pages until then.
 *   B-4  avail.idx counts requests modulo 2^16, as the device's own
 *        index does; every index comparison is wrap-safe. A device
 *        re-init resets both ends to 0, and zeroes the ring before the
 *        device may read it again.
 *   B-5  DSB SY at submission time guarantees all descriptor + ring
 *        writes are visible to the device before the virtqueue
 *        notification kicks the doorbell.
 *   B-6  A bdev holds one page of the MMIO bank, the one its disk's slot
 *        is in, from open to close. A claim is exclusive, so two processes
 *        can each serve a disk if the disks are in slots of different
 *        pages (8 slots a page).
 *
 * The driver is intentionally minimal: no discard support; no resize.
 * VIRTIO_BLK_F_FLUSH is negotiated when the device offers it, and
 * op_fsync then issues a real flush barrier.
 *
 * See thylacine/docs/reference/86-pouch-stratumd-boot.md for the
 * cross-cut design rationale and the audit-trigger rows ("stratumd
 * HW-cap spawn" + "stratumd virtio-blk driver arm").
 */
#include "bdev_internal.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

/* Pouch musl exposes __NR_mmio_create..__NR_dma_map via the
 * 0008-pouch-hw-syscalls.patch in usr/lib/pouch/patches/.
 * The numbers match kernel/include/thylacine/syscall.h: 2-7. */
#ifndef __NR_mmio_create
#  error "pouch's bits/syscall.h.in must define the HW syscall numbers (sub-chunk 16b-beta)"
#endif

/* ------------------------------------------------------------------------- */
/* virtio-mmio bank constants.                                                */
/*                                                                            */
/* Mirror of usr/virtio-blk-rw/src/main.rs constants. Kept in lockstep with   */
/* the Rust driver - if QEMU's virt machine moves the bank, both files       */
/* update.                                                                    */
/* ------------------------------------------------------------------------- */

#define THYLA_PAGE_SIZE              0x1000ull

#define VIRTIO_MMIO_BASE_PA          0x0a000000ull
#define VIRTIO_MMIO_SLOT_STRIDE      0x200ull
#define VIRTIO_MMIO_NUM_SLOTS        32u
#define VIRTIO_MMIO_SLOTS_PER_PAGE   ((uint32_t)(THYLA_PAGE_SIZE / VIRTIO_MMIO_SLOT_STRIDE))
#define VIRTIO_MMIO_GIC_SPI_BASE     16u
#define VIRTIO_MMIO_GIC_INTID_BASE   (32u + VIRTIO_MMIO_GIC_SPI_BASE)

/* User-VA layout. Chosen disjoint from stratumd's other mappings:
 *   0x00500000.. 4 pages   MMIO bank, of which the claimed page is mapped
 *                                             (R+W, no exec)
 *   0x00600000.. 1 page    ring DMA           (R+W)
 *   0x00700000.. 256 pages data DMA (1 MiB)   (R+W)
 *
 * The pouch musl heap (mallocng) requests anonymous mappings via
 * SYS_BURROW_ATTACH; the kernel chooses VA placement and never picks
 * <0x01000000 (it draws from BURROW_VA_BASE in mm/burrow.c). So these
 * fixed VAs are reservation-safe.
 */
#ifndef THYLA_BDEV_FAKE_DEVICE
#define THYLA_MMIO_USER_VA           0x00500000ull
#define THYLA_RING_USER_VA           0x00600000ull
#define THYLA_DATA_USER_VA           0x00700000ull
#endif

/* VirtIO MMIO register offsets. */
#define VREG_MAGIC_VALUE             0x000
#define VREG_VERSION                 0x004
#define VREG_DEVICE_ID               0x008
#define VREG_DEVICE_FEATURES         0x010
#define VREG_DEVICE_FEATURES_SEL     0x014
#define VREG_DRIVER_FEATURES         0x020
#define VREG_DRIVER_FEATURES_SEL     0x024
#define VREG_QUEUE_SEL               0x030
#define VREG_QUEUE_NUM_MAX           0x034
#define VREG_QUEUE_NUM               0x038
#define VREG_QUEUE_READY             0x044
#define VREG_QUEUE_NOTIFY            0x050
#define VREG_INTERRUPT_STATUS        0x060
#define VREG_INTERRUPT_ACK           0x064
#define VREG_STATUS                  0x070
#define VREG_QUEUE_DESC_LOW          0x080
#define VREG_QUEUE_DESC_HIGH         0x084
#define VREG_QUEUE_DRIVER_LOW        0x090
#define VREG_QUEUE_DRIVER_HIGH       0x094
#define VREG_QUEUE_DEVICE_LOW        0x0a0
#define VREG_QUEUE_DEVICE_HIGH       0x0a4
#define VREG_CONFIG                  0x100

#define VIRTIO_MMIO_MAGIC            0x74726976u
#define VIRTIO_MMIO_VERSION_MODERN   2u
#define VIRTIO_DEVICE_ID_BLK         2u

#define VSTATUS_ACKNOWLEDGE          1u
#define VSTATUS_DRIVER               2u
#define VSTATUS_DRIVER_OK            4u
#define VSTATUS_FEATURES_OK          8u
#define VSTATUS_DEVICE_NEEDS_RESET   64u
#define VSTATUS_FAILED               128u

#define VIRTIO_F_VERSION_1_BIT_BANK1 (1u << 0)

#define VIRTQ_DESC_F_NEXT            1u
#define VIRTQ_DESC_F_WRITE           2u

#define VIRTIO_BLK_T_IN              0u
#define VIRTIO_BLK_T_OUT             1u
#define VIRTIO_BLK_T_FLUSH           4u
#define VIRTIO_BLK_S_OK              0u
#define VIRTIO_BLK_S_IOERR           1u
#define VIRTIO_BLK_S_UNSUPP          2u
/* The pre-poison: no status the device writes. */
#define VIRTIO_BLK_S_UNWRITTEN       0xffu

/* VIRTIO_BLK_F_FLUSH (feature bit 9, bank 0): the device has a writeback
 * cache and honors VIRTIO_BLK_T_FLUSH. Negotiating it lets op_fsync issue a
 * real durability barrier instead of relying on the launch cache mode. */
#define VIRTIO_BLK_F_FLUSH_BIT       (1u << 9)

/* VIRTIO_BLK_F_RO (feature bit 5, bank 0): every write fails. It is read,
 * not negotiated. */
#define VIRTIO_BLK_F_RO_BIT          (1u << 5)

/* Request kind for the single-virtqueue submit path. READ/WRITE carry a
 * data descriptor; FLUSH is a header->status chain with no data. */
typedef enum { REQ_READ, REQ_WRITE, REQ_FLUSH } req_kind;

/* Virtqueue dimensions + ring DMA layout. */
#define VQ_QUEUE_SIZE                16u
#define VQ_RING_DMA_SIZE             THYLA_PAGE_SIZE

#define VQ_DESC_OFF                  0x000
#define VQ_AVAIL_OFF                 0x100
#define VQ_USED_OFF                  0x200
#define VQ_REQ_OFF                   0x300
#define VQ_STATUS_OFF                0x310

/* Data DMA = 1 MiB; 2048 sectors per virtqueue request. */
#define SECTOR_SIZE                  512ull
#define VQ_DATA_DMA_SIZE             (1ull << 20)
#define SECTORS_PER_REQUEST          (VQ_DATA_DMA_SIZE / SECTOR_SIZE)

/* Cap on wakes that bring an interrupt but no answer (another
 * completion's stale bit, a configuration change). */
#define MAX_NON_USED_BUFFER_WAKES    16u

/* Each IRQ wait returns within BDEV_IRQ_WAIT_NS, and every wake asks the
 * used ring first, as Linux's vring_interrupt does: the request is done
 * when used.idx has moved off d->avail_idx, whatever the interrupt status
 * says. That status can hold another completion's bit (a completion that
 * lands after a timed-out wait's status read can leave its bit, and the
 * kernel's count of its edge, to the next request) or a configuration
 * change's. An unanswered request then goes down the transport
 * path on DEVICE_NEEDS_RESET (VIRTIO 1.2 2.1: the device met an error it
 * cannot recover from), and otherwise waits on. The wait has no end, as in
 * Linux's virtio-blk (no blk-mq timeout handler): a slow host is not a
 * failed device, and a reset cannot hurry a request QEMU is still running
 * (its reset drains it). A request outstanding BDEV_SLOW_LINE_WAITS
 * timed-out waits gets a line, and another every BDEV_STILL_WAITING_WAITS. */
#define BDEV_IRQ_WAIT_NS             1000000000ull
#define BDEV_SLOW_LINE_WAITS         30u
#define BDEV_STILL_WAITING_WAITS     300u
_Static_assert(BDEV_IRQ_WAIT_NS == 1000000000ull,
               "the wait lines count timed-out waits as seconds");

/* Bounded transient-fault recovery: a failed request triggers up to this
 * many (device re-init + re-submit) cycles before the bdev is latched
 * permanently. A transient virtio hiccup self-heals on the first re-init;
 * a genuinely dead device exhausts the budget + latches (Area F #2). */
#define DO_REQUEST_MAX_REINIT        2u

/* A READ or WRITE the device failed alone is re-submitted on the
 * consistent ring up to this many times before it answers STM_EIO. */
#define DO_REQUEST_MAX_RESUBMIT      2u

/* Lines per request kind for requests the device failed alone, and lines
 * for transport failures, before each goes quiet: a bad sector read again
 * and again must not flood the console, nor hide a later failed flush. */
#define BDEV_REQUEST_ERROR_LINES_MAX 32u
#define BDEV_TRANSPORT_LINES_MAX     32u
/* The same, each kind apart, for slow lines and for completions found on
 * a timed-out wait. The line every BDEV_STILL_WAITING_WAITS has no cap: it
 * is the only sign of a device that stopped answering. */
#define BDEV_WAIT_LINES_MAX          32u

/* Reads of the status register after a reset, waiting for it to read 0. */
#define RESET_READBACK_MAX           1000000u

/* Thylacine kobj-rights bits. Mirror of kernel/include/thylacine/handle.h
 * (and libthyla_rs / libt). The kernel reserves (1u << 3) for
 * RIGHT_TRANSFER and (1u << 4) for RIGHT_DMA; do NOT collide. */
#define T_RIGHT_READ                 (1u << 0)
#define T_RIGHT_WRITE                (1u << 1)
#define T_RIGHT_MAP                  (1u << 2)
#define T_RIGHT_SIGNAL               (1u << 5)

/* Thylacine PROT bits for MMIO/DMA mapping. */
#define T_PROT_READ                  1u
#define T_PROT_WRITE                 2u

/* Compile-time pin on the ring layout. The descriptor-table region must
 * fit ahead of avail; avail before used; used before the inline request
 * header; status byte trails. Drift here would silently corrupt the
 * device's view of the rings. */
_Static_assert(VQ_DESC_OFF  + (VQ_QUEUE_SIZE * 16) <= VQ_AVAIL_OFF,  "desc/avail overlap");
_Static_assert(VQ_AVAIL_OFF + 4 + (VQ_QUEUE_SIZE * 2) <= VQ_USED_OFF, "avail/used overlap");
_Static_assert(VQ_USED_OFF  + 4 + (VQ_QUEUE_SIZE * 8) <= VQ_REQ_OFF,  "used/req overlap");
_Static_assert(VQ_REQ_OFF   + 16 <= VQ_STATUS_OFF,                    "req/status overlap");
_Static_assert(VQ_STATUS_OFF + 1 <= VQ_RING_DMA_SIZE,                 "status/end overlap");
_Static_assert(VQ_RING_DMA_SIZE % 8u == 0,                            "ring zeroed in 8-byte words");

/* ------------------------------------------------------------------------- */
/* Backing struct.                                                            */
/* ------------------------------------------------------------------------- */

typedef struct {
    stm_bdev         base;          /* MUST be first */

    /* The single descriptor chain is shared across all callers; this
     * mutex serialises every read/write/fsync request. Invariant B-2. */
    pthread_mutex_t  lock;
    bool             lock_inited;

    /* kobj handles. -1 sentinel = not yet allocated. */
    int64_t          mmio_handle;
    int64_t          irq_handle;
    int64_t          ring_handle;
    int64_t          data_handle;

    /* DMA bus addresses (kernel-stamped on SYS_DMA_MAP). */
    uint64_t         ring_pa;
    uint64_t         data_pa;

    /* Where each is mapped. 0 = not mapped. */
    uint64_t         mmio_va;
    uint64_t         ring_va;
    uint64_t         data_va;

    /* The device has been told of the DMA pages. */
    bool             dma_known;

    /* Selected virtio-blk slot. */
    uint64_t         slot_va;
    uint32_t         slot;
    uint32_t         intid;

    /* avail.idx counter, modulo 2^16; invariant B-4. Reset to 0 by a
     * device re-init (the recovery path), which also resets the device's
     * own idx via a VIRTIO reset. */
    uint16_t         avail_idx;
    /* Latched PERMANENTLY only after the transport fails AND the bounded
     * re-init recovery (reinit_device_locked + retry) has been exhausted
     * -- i.e. a genuinely dead device, not a transient hiccup (R4-F1
     * recovery, Area F #2). A request the device fails alone (a bad
     * sector) never sets it. Once true, every op short-circuits to
     * STM_EIO. */
    bool             failed;
    uint64_t         reinit_count;  /* diagnostics: device recoveries fired */
    /* diagnostics: submissions the device failed alone, per req_kind */
    uint64_t         request_errors[3];
    uint64_t         transport_fails; /* diagnostics: transport failures (io-fail + flush-lost lines, capped) */
    uint64_t         slow_lines;      /* diagnostics: slow lines (capped) */
    uint64_t         late_completions; /* diagnostics: completions found on a timed-out wait (their lines capped) */

    /* VIRTIO_BLK_F_FLUSH negotiated at init -> op_fsync issues a real
     * VIRTIO_BLK_T_FLUSH barrier. When false (device offers no cache),
     * every completed write is already durable + op_fsync is a no-op.
     * Re-derived on every (re)init so a recovered device keeps it correct. */
    bool             flush_supported;
} thyla_bdev;

/* ------------------------------------------------------------------------- */
/* Thylacine syscall wrappers - raw __NR_ via pouch's bits/syscall.h.in.      */
/*                                                                            */
/* Each answers what syscall() does: not negative on success; -1 on failure,  */
/* with the kernel's reason in errno.                                         */
/* ------------------------------------------------------------------------- */

static inline int64_t t_mmio_create(uint64_t pa, uint64_t size, uint32_t rights)
{
    return syscall(__NR_mmio_create, pa, size, (long)rights);
}

static inline int64_t t_mmio_map(int64_t handle, uint64_t vaddr, uint32_t prot)
{
    return syscall(__NR_mmio_map, (long)handle, vaddr, (long)prot);
}

static inline int64_t t_irq_create(uint32_t intid, uint32_t rights)
{
    return syscall(__NR_irq_create, (long)intid, (long)rights);
}

static inline int64_t t_irq_wait(int64_t handle, uint64_t timeout_ns)
{
    /* SYS_IRQ_WAIT takes x1 = timeout_ns (0 = wait forever; Thylacine kernel
       F-A1) and answers 0 when it times out. musl's varargs syscall() loads x1
       from the 2nd arg, so it MUST be passed explicitly here -- an omitted arg
       leaves x1 indeterminate. */
    return syscall(__NR_irq_wait, (long)handle, (long)timeout_ns);
}

static inline int64_t t_dma_create(uint64_t size, uint32_t rights)
{
    return syscall(__NR_dma_create, size, (long)rights);
}

static inline int64_t t_dma_map(int64_t handle, uint64_t vaddr, uint32_t prot)
{
    return syscall(__NR_dma_map, (long)handle, vaddr, (long)prot);
}

/* A page of the MMIO bank or a DMA buffer, by the address and the length it
 * was mapped with. */
static inline int64_t t_unmap(uint64_t vaddr, uint64_t size)
{
    return syscall(__NR_munmap, vaddr, size);
}

/* A handle is no file descriptor of the C library's, so this is not close(). */
static inline int64_t t_close(int64_t handle)
{
    return syscall(__NR_close, (long)handle);
}

/* ------------------------------------------------------------------------- */
/* MMIO + DMA accessors.                                                      */
/*                                                                            */
/* volatile loads/stores at the requested width. dsb_sy() is the              */
/* descriptor-to-doorbell barrier (DMB OSHST would suffice but DSB SY         */
/* matches the Rust driver and is the strongest acceptable choice).           */
/*                                                                            */
/* A host test (tests/test_bdev_thylacine.c) defines THYLA_BDEV_FAKE_DEVICE   */
/* and supplies the VAs and these accessors, behind which it runs a scripted  */
/* device.                                                                    */
/* ------------------------------------------------------------------------- */

#ifndef THYLA_BDEV_FAKE_DEVICE
static inline uint32_t mmio_read32(uint64_t addr)
{
    return *(volatile uint32_t *)addr;
}
static inline void mmio_write32(uint64_t addr, uint32_t val)
{
    *(volatile uint32_t *)addr = val;
}
static inline void mmio_write16(uint64_t addr, uint16_t val)
{
    *(volatile uint16_t *)addr = val;
}
static inline uint16_t mmio_read16(uint64_t addr)
{
    return *(volatile uint16_t *)addr;
}
static inline void mmio_write64(uint64_t addr, uint64_t val)
{
    *(volatile uint64_t *)addr = val;
}
static inline uint8_t mmio_read_u8(uint64_t addr)
{
    return *(volatile uint8_t *)addr;
}
static inline void dsb_sy(void)
{
    __asm__ __volatile__("dsb sy" ::: "memory");
}
/* Reader-side barrier between observing used.idx advance and reading
 * used-ring entries / device-written data (VIRTIO 1.2 2.7.14, receiving
 * used buffers): DMB ISHLD orders those loads after the used.idx load. */
static inline void virtio_rmb(void)
{
    __asm__ __volatile__("dmb ishld" ::: "memory");
}
#endif

/* ------------------------------------------------------------------------- */
/* The disk's slot, and the page of the MMIO bank that it is in.              */
/* ------------------------------------------------------------------------- */

/* Unmap and close what `va` and `handle` name, if there is anything. */
static void give_back(uint64_t *va, uint64_t size, int64_t *handle)
{
    if (*va) (void)t_unmap(*va, size);
    if (*handle >= 0) (void)t_close(*handle);
    *va = 0;
    *handle = -1;
}

static bool claim_page(thyla_bdev *d, uint32_t page)
{
    uint64_t off = (uint64_t)page * THYLA_PAGE_SIZE;
    d->mmio_handle = t_mmio_create(VIRTIO_MMIO_BASE_PA + off, THYLA_PAGE_SIZE,
                                   T_RIGHT_READ | T_RIGHT_WRITE | T_RIGHT_MAP);
    if (d->mmio_handle < 0) return false;
    if (t_mmio_map(d->mmio_handle, THYLA_MMIO_USER_VA + off,
                   T_PROT_READ | T_PROT_WRITE) < 0) return false;
    d->mmio_va = THYLA_MMIO_USER_VA + off;
    return true;
}

/* The slot that a path names: "/dev/virtio-blk/<slot>", in decimal and
 * without a zero before it. -1 for "/dev/virtio-blk" and for no path. */
static bool slot_of_path(const char *path, int *slot)
{
    static const char dev[] = "/dev/virtio-blk";
    *slot = -1;
    if (!path) return true;
    if (strncmp(path, dev, sizeof dev - 1u) != 0) return false;
    path += sizeof dev - 1u;
    if (*path == '\0') return true;
    if (*path++ != '/') return false;
    if (*path < '0' || *path > '9' || (path[0] == '0' && path[1] != '\0'))
        return false;
    uint32_t n = 0;
    for (; *path >= '0' && *path <= '9' && n < VIRTIO_MMIO_NUM_SLOTS; path++)
        n = n * 10u + (uint32_t)(*path - '0');
    if (*path != '\0' || n >= VIRTIO_MMIO_NUM_SLOTS) return false;
    *slot = (int)n;
    return true;
}

/* Claim the page of the slot `want`, which must have a disk, or with -1 of
 * the highest slot that has one. QEMU's virt machine gives slot 31 to the
 * first virtio-mmio device of its command line, 30 to the second, and so
 * on, unless a device names its bus (virtio-mmio-bus.<slot>).
 *
 * A page without a disk is given back before the next is claimed. One that
 * another process holds ends the search: the disk may be in it. */
static stm_status claim_disk(thyla_bdev *d, int want)
{
    uint32_t slot = want < 0 ? VIRTIO_MMIO_NUM_SLOTS - 1u : (uint32_t)want;
    uint32_t last = want < 0 ? 0u : slot;
    for (;; slot--) {
        d->slot = slot;
        if (!d->mmio_va && !claim_page(d, slot / VIRTIO_MMIO_SLOTS_PER_PAGE))
            return STM_EBACKEND;
        uint64_t sv = THYLA_MMIO_USER_VA + (uint64_t)slot * VIRTIO_MMIO_SLOT_STRIDE;
        if (mmio_read32(sv + VREG_MAGIC_VALUE) == VIRTIO_MMIO_MAGIC &&
            mmio_read32(sv + VREG_DEVICE_ID)   == VIRTIO_DEVICE_ID_BLK) {
            d->slot_va = sv;
            d->intid   = VIRTIO_MMIO_GIC_INTID_BASE + slot;
            return STM_OK;
        }
        if (slot == last) return STM_ENODEV;
        if (slot % VIRTIO_MMIO_SLOTS_PER_PAGE == 0)
            give_back(&d->mmio_va, THYLA_PAGE_SIZE, &d->mmio_handle);
    }
}

/* Reset, and wait for it to finish: VIRTIO 1.2 2.4.2 has the driver consider
 * a reset complete when it reads device status back as 0. */
static bool reset_device(uint64_t slot_va)
{
    mmio_write32(slot_va + VREG_STATUS, 0);
    for (uint32_t reads = 0; reads < RESET_READBACK_MAX; reads++)
        if (mmio_read32(slot_va + VREG_STATUS) == 0) return true;
    return false;
}

/* Everything open took, in the state that open got to. A device that does
 * not answer its reset may write into the DMA pages still, so they stay
 * this process's, and so does the slot: the kernel resets the devices of a
 * process that ends before it takes its pages back. */
static void release_all(thyla_bdev *d)
{
    if (d->dma_known && !reset_device(d->slot_va)) return;
    d->dma_known = false;
    give_back(&d->data_va, VQ_DATA_DMA_SIZE, &d->data_handle);
    give_back(&d->ring_va, VQ_RING_DMA_SIZE, &d->ring_handle);
    if (d->irq_handle >= 0) (void)t_close(d->irq_handle);
    d->irq_handle = -1;
    give_back(&d->mmio_va, THYLA_PAGE_SIZE, &d->mmio_handle);
}

/* ------------------------------------------------------------------------- */
/* VirtIO 1.2 init (sec 3.1.1).                                               */
/* ------------------------------------------------------------------------- */

static void init_descriptors(uint64_t ring_va, uint64_t ring_pa, uint64_t data_pa);

static bool init_device(uint64_t slot_va, uint64_t ring_pa, uint64_t data_pa,
                        bool *out_flush_supported, bool *out_no_writes)
{
    *out_flush_supported = false;
    *out_no_writes = false;

    /* A device that resets late could still be completing an abandoned
     * request into the ring zeroed below. */
    if (!reset_device(slot_va)) return false;

    /* Zero the queue memory and build the descriptor chain before the
     * device may read the ring (VIRTIO 1.2 4.2.3.2 step 4). After a re-init
     * the ring page still holds avail.idx at the old count, every entry
     * head 0 and the abandoned request's header, and a device may process
     * the queue as DRIVER_OK is written (QEMU kicks it as it starts
     * ioeventfd): it would run the abandoned request again, answered as
     * the re-submit's, or find more heads than the queue holds. */
    for (uint64_t o = 0; o < VQ_RING_DMA_SIZE; o += 8u)
        mmio_write64(THYLA_RING_USER_VA + o, 0);
    init_descriptors(THYLA_RING_USER_VA, ring_pa, data_pa);
    dsb_sy();
    mmio_write32(slot_va + VREG_STATUS, VSTATUS_ACKNOWLEDGE);
    mmio_write32(slot_va + VREG_STATUS, VSTATUS_ACKNOWLEDGE | VSTATUS_DRIVER);

    /* Read both feature banks (per sec 3.1.1 step 4). Bank 0 carries the
     * blk feature bits (VIRTIO_BLK_F_FLUSH = bit 9); bank 1 carries
     * VIRTIO_F_VERSION_1. */
    mmio_write32(slot_va + VREG_DEVICE_FEATURES_SEL, 0);
    uint32_t dev_feat_lo = mmio_read32(slot_va + VREG_DEVICE_FEATURES);
    mmio_write32(slot_va + VREG_DEVICE_FEATURES_SEL, 1);
    uint32_t dev_feat_hi = mmio_read32(slot_va + VREG_DEVICE_FEATURES);
    if ((dev_feat_hi & VIRTIO_F_VERSION_1_BIT_BANK1) == 0) {
        mmio_write32(slot_va + VREG_STATUS, VSTATUS_FAILED);
        return false;
    }

    /* Negotiate VIRTIO_F_VERSION_1 (bank 1, mandatory) + VIRTIO_BLK_F_FLUSH
     * (bank 0) iff the device offers it. The flush is what makes op_fsync a
     * real durability barrier instead of relying on the launch cache mode.
     * We never request a feature the device did not offer, so FEATURES_OK
     * cannot be refused on our account. */
    bool flush = (dev_feat_lo & VIRTIO_BLK_F_FLUSH_BIT) != 0;
    mmio_write32(slot_va + VREG_DRIVER_FEATURES_SEL, 0);
    mmio_write32(slot_va + VREG_DRIVER_FEATURES, flush ? VIRTIO_BLK_F_FLUSH_BIT : 0u);
    mmio_write32(slot_va + VREG_DRIVER_FEATURES_SEL, 1);
    mmio_write32(slot_va + VREG_DRIVER_FEATURES, VIRTIO_F_VERSION_1_BIT_BANK1);

    /* FEATURES_OK readback. */
    mmio_write32(slot_va + VREG_STATUS,
                 VSTATUS_ACKNOWLEDGE | VSTATUS_DRIVER | VSTATUS_FEATURES_OK);
    uint32_t status = mmio_read32(slot_va + VREG_STATUS);
    if ((status & VSTATUS_FEATURES_OK) == 0) return false;

    /* QueueNumMax check. */
    mmio_write32(slot_va + VREG_QUEUE_SEL, 0);
    uint32_t num_max = mmio_read32(slot_va + VREG_QUEUE_NUM_MAX);
    if (num_max < VQ_QUEUE_SIZE) {
        mmio_write32(slot_va + VREG_STATUS, VSTATUS_FAILED);
        return false;
    }
    mmio_write32(slot_va + VREG_QUEUE_NUM, VQ_QUEUE_SIZE);

    /* Program the ring addresses. */
    uint64_t desc_pa  = ring_pa + VQ_DESC_OFF;
    uint64_t avail_pa = ring_pa + VQ_AVAIL_OFF;
    uint64_t used_pa  = ring_pa + VQ_USED_OFF;
    mmio_write32(slot_va + VREG_QUEUE_DESC_LOW,    (uint32_t)(desc_pa  & 0xFFFFFFFFu));
    mmio_write32(slot_va + VREG_QUEUE_DESC_HIGH,   (uint32_t)(desc_pa  >> 32));
    mmio_write32(slot_va + VREG_QUEUE_DRIVER_LOW,  (uint32_t)(avail_pa & 0xFFFFFFFFu));
    mmio_write32(slot_va + VREG_QUEUE_DRIVER_HIGH, (uint32_t)(avail_pa >> 32));
    mmio_write32(slot_va + VREG_QUEUE_DEVICE_LOW,  (uint32_t)(used_pa  & 0xFFFFFFFFu));
    mmio_write32(slot_va + VREG_QUEUE_DEVICE_HIGH, (uint32_t)(used_pa  >> 32));

    /* QueueReady = 1, DRIVER_OK. */
    mmio_write32(slot_va + VREG_QUEUE_READY, 1);
    mmio_write32(slot_va + VREG_STATUS,
                 VSTATUS_ACKNOWLEDGE | VSTATUS_DRIVER |
                 VSTATUS_FEATURES_OK | VSTATUS_DRIVER_OK);
    *out_flush_supported = flush;
    *out_no_writes = (dev_feat_lo & VIRTIO_BLK_F_RO_BIT) != 0;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Descriptor table - 3-entry chain (req-header / data / status).             */
/*                                                                            */
/* desc[0] (req header) is OUT, addr/len/flags stable.                        */
/* desc[1] (data) addr stable; len (0 until then) and flags (NEXT, or         */
/*               NEXT|WRITE) set per request in do_request_once.              */
/* desc[2] (status) is WRITE (device-writable), addr/len/flags stable.        */
/* ------------------------------------------------------------------------- */

static void init_descriptors(uint64_t ring_va, uint64_t ring_pa, uint64_t data_pa)
{
    uint64_t desc_va = ring_va + VQ_DESC_OFF;

    /* desc[0]: req header (OUT). */
    mmio_write64(desc_va +  0, ring_pa + VQ_REQ_OFF);
    mmio_write32(desc_va +  8, 16);
    mmio_write16(desc_va + 12, VIRTQ_DESC_F_NEXT);
    mmio_write16(desc_va + 14, 1);

    /* desc[1]: data; len + flags filled per request. */
    mmio_write64(desc_va + 16, data_pa);
    mmio_write32(desc_va + 24, 0);
    /* desc[1].flags written in do_request_once(). */
    mmio_write16(desc_va + 30, 2);

    /* desc[2]: status (WRITE). */
    mmio_write64(desc_va + 32, ring_pa + VQ_STATUS_OFF);
    mmio_write32(desc_va + 40, 1);
    mmio_write16(desc_va + 44, VIRTQ_DESC_F_WRITE);
    mmio_write16(desc_va + 46, 0);
}

/* ------------------------------------------------------------------------- */
/* Single virtqueue request submit + complete.                                */
/*                                                                            */
/* Caller holds d->lock. lba is the sector number; sector_count is the        */
/* request size in sectors. The data DMA buffer at THYLA_DATA_USER_VA holds   */
/* the bytes to write (for OUT) or receives the bytes read (for IN).          */
/* ------------------------------------------------------------------------- */

/* Recover a failed virtio device IN PLACE. init_device writes STATUS=0
 * first -- a full VIRTIO 1.2 reset (sec 4.2.3.1 / 2.1: the device MUST
 * re-initialise all state, dropping any in-flight request and resetting
 * its avail/used idx to 0) -- then zeroes the ring page, rebuilds the
 * 3-entry chain, re-negotiates + re-programs the rings; avail_idx resets
 * to 0 to match the freshly-reset device. The MMIO page + DMA mappings persist
 * (claimed once at open; invariant B-6) -- only the device-side state
 * machine + the rings reset, so the data DMA buffer's contents survive
 * (a re-submit re-uses them). This is the recovery the R4-F1 latch always
 * assumed ("Stratum tears down + re-opens") but which no caller ever
 * drove -- done in place so a transient hiccup self-heals before the FS
 * sees EIO (Area F #2). Returns false iff the re-negotiation fails (an
 * unrecoverable device). Caller holds d->lock. */
static bool reinit_device_locked(thyla_bdev *d)
{
    /* An fsync reads flush_supported without the lock. init_device starts from
     * false, and a barrier skipped on that would be reported durable. */
    bool flush, no_writes;
    if (!init_device(d->slot_va, d->ring_pa, d->data_pa, &flush, &no_writes))
        return false;
    if (flush != d->flush_supported) d->flush_supported = flush;
    d->avail_idx = 0;
    d->reinit_count++;
    return true;
}

/* BDEVDIAG: which do_request_once check failed, for the recovery/latch
 * diagnostics in do_request. A bdev that silently latches dead is
 * undiagnosable in the field -- one line per recovery attempt + one on
 * the permanent latch names the failing arm. Emitted via raw write(2)
 * (no stdio: I/O runs on server worker threads; a bounded stack buffer
 * + one write syscall is thread-safe and allocation-free). */
typedef struct {
    uint8_t  arm;        /* 0=none 1=spurious 2=irqwait 3=used_idx 4=used_id
                          * 5=status 6=needs-reset */
    uint8_t  st;         /* device status byte (arm 5) */
    int64_t  irq_rc;     /* t_irq_wait return (arm 2) */
    uint16_t used_idx;   /* observed used.idx (arm 3) */
    uint16_t want_idx;   /* expected used.idx (arm 3) */
    bool     own;        /* arm 5, the request's own failure: ring advanced */
} bdev_fail_info;

static const char *bdev_fail_arm_str(uint8_t arm)
{
    switch (arm) {
    case 1:  return "spurious-wakes";
    case 2:  return "irq-wait";
    case 3:  return "used-idx";
    case 4:  return "used-id";
    case 5:  return "status";
    case 6:  return "needs-reset";
    default: return "none";
    }
}

static void bdev_diag(thyla_bdev *d, const char *what, uint64_t lba,
                      uint32_t sector_count, req_kind kind,
                      uint32_t attempt, const bdev_fail_info *fi)
{
    /* The longest line (the longest `what`, every number at full width) is
     * under 300 bytes. */
    char buf[320];
    uint64_t reqerrs = d->request_errors[REQ_READ] +
                       d->request_errors[REQ_WRITE] +
                       d->request_errors[REQ_FLUSH];
    int n = snprintf(buf, sizeof buf,
                     "BDEVDIAG: %s kind=%c lba=%llu n=%u attempt=%u "
                     "arm=%s st=%u irq_rc=%lld used=%u want=%u reinits=%llu "
                     "reqerrs=%llu late=%llu slot=%u\n",
                     what,
                     (kind == REQ_WRITE) ? 'W' : (kind == REQ_FLUSH) ? 'F' : 'R',
                     (unsigned long long)lba, sector_count, attempt,
                     bdev_fail_arm_str(fi->arm), fi->st,
                     (long long)fi->irq_rc, fi->used_idx, fi->want_idx,
                     (unsigned long long)d->reinit_count,
                     (unsigned long long)reqerrs,
                     (unsigned long long)d->late_completions, d->slot);
    if (n > 0) {
        /* snprintf returns the length it wanted, not what fits. */
        size_t len = ((size_t)n < sizeof buf) ? (size_t)n : sizeof buf - 1u;
        ssize_t w = write(2, buf, len);
        (void)w;
    }
}

/* The n-th line of one kind about waiting: shown up to
 * BDEV_WAIT_LINES_MAX, then `quiet` once. Caller holds d->lock. */
static void bdev_wait_diag(thyla_bdev *d, uint64_t n, const char *what,
                           const char *quiet, uint64_t lba,
                           uint32_t sector_count, req_kind kind,
                           uint32_t attempt)
{
    bdev_fail_info none = {0};
    if (n <= BDEV_WAIT_LINES_MAX)
        bdev_diag(d, what, lba, sector_count, kind, attempt, &none);
    else if (n == BDEV_WAIT_LINES_MAX + 1u)
        bdev_diag(d, quiet, lba, sector_count, kind, attempt, &none);
}

/* A non-OK status the device wrote on a consistent ring is the request's
 * own failure: IOERR, UNSUPP, or a value VIRTIO 1.2 5.2.6 does not name
 * (Linux's virtblk_result answers that one IOERR too). Only the 0xff
 * pre-poison is the transport's: the device never wrote the byte. */
static bool blk_status_is_requests_own(uint8_t st)
{
    return st != VIRTIO_BLK_S_UNWRITTEN;
}

/* Submit one virtqueue request + wait for completion. STM_OK on a clean
 * completion. A completion whose status is the request's own failure
 * returns STM_EIO with the ring advanced and fi->own set (UNSUPP too: the
 * driver sends only the request types the device offers, so a caller has
 * no "unsupported" to act on). Any other failure returns STM_EIO WITHOUT
 * latching -- the recovery / latch decision is do_request()'s. On failure
 * `fi` names the failing arm (BDEVDIAG). Caller holds d->lock. */
static stm_status do_request_once(thyla_bdev *d, uint64_t lba,
                                   uint32_t sector_count, req_kind kind,
                                   uint32_t attempt, bdev_fail_info *fi)
{
    /* Pre-poison status byte so a missing device write surfaces. */
    *(volatile uint8_t *)(THYLA_RING_USER_VA + VQ_STATUS_OFF) =
        VIRTIO_BLK_S_UNWRITTEN;

    /* Update request header (type + sector). FLUSH ignores the sector. */
    uint64_t req_va  = THYLA_RING_USER_VA + VQ_REQ_OFF;
    uint32_t req_type = (kind == REQ_WRITE) ? VIRTIO_BLK_T_OUT
                      : (kind == REQ_FLUSH) ? VIRTIO_BLK_T_FLUSH
                      :                       VIRTIO_BLK_T_IN;
    mmio_write32(req_va + 0, req_type);
    mmio_write32(req_va + 4, 0);
    mmio_write64(req_va + 8, (kind == REQ_FLUSH) ? 0u : lba);

    uint64_t desc_va = THYLA_RING_USER_VA + VQ_DESC_OFF;
    if (kind == REQ_FLUSH) {
        /* FLUSH carries no data buffer: chain header -> status directly by
         * repointing desc[0].next from 1 to 2, skipping desc[1]. The head
         * (id 0) + the terminal status descriptor (id 2) are unchanged, so
         * the completion checks below hold identically. (VIRTIO 1.2 5.2.6.) */
        mmio_write16(desc_va + 14, 2);
    } else {
        /* Header -> data -> status. Restore desc[0].next to 1 in case a
         * prior FLUSH repointed it, then set desc[1].len to exactly the
         * request size (not the full DMA region) + the direction flag. */
        mmio_write16(desc_va + 14, 1);
        mmio_write32(desc_va + 16 + 8, sector_count * (uint32_t)SECTOR_SIZE);
        uint16_t data_flags = (kind == REQ_WRITE)
            ? VIRTQ_DESC_F_NEXT
            : (VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
        mmio_write16(desc_va + 16 + 12, data_flags);
    }

    /* avail.ring[(avail_idx) % QUEUE_SIZE] = head id (= 0). */
    uint64_t avail_va = THYLA_RING_USER_VA + VQ_AVAIL_OFF;
    uint16_t slot     = d->avail_idx % VQ_QUEUE_SIZE;
    mmio_write16(avail_va + 4 + slot * 2, 0);

    /* All descriptor + ring writes visible before avail.idx bump. */
    dsb_sy();

    /* Publish the new avail.idx, then kick the doorbell. */
    uint16_t new_idx = (uint16_t)(d->avail_idx + 1);
    mmio_write16(avail_va + 2, new_idx);
    dsb_sy();
    mmio_write32(d->slot_va + VREG_QUEUE_NOTIFY, 0);

    /* Wait for the answer: the used ring holds d->avail_idx until the
     * device answers this request. See BDEV_IRQ_WAIT_NS. */
    uint64_t used_va = THYLA_RING_USER_VA + VQ_USED_OFF;
    uint32_t spurious = 0;
    uint32_t waits = 0;
    bool     late = false;
    for (;;) {
        if (spurious >= MAX_NON_USED_BUFFER_WAKES) {
            fi->arm = 1;
            goto io_fail;
        }
        int64_t count = t_irq_wait(d->irq_handle, BDEV_IRQ_WAIT_NS);
        if (count < 0) {
            fi->arm = 2;
            fi->irq_rc = count;
            goto io_fail;
        }

        uint32_t int_status = mmio_read32(d->slot_va + VREG_INTERRUPT_STATUS);
        mmio_write32(d->slot_va + VREG_INTERRUPT_ACK, int_status);
        virtio_rmb();
        if (mmio_read16(used_va + 2) != d->avail_idx) {
            late = count == 0;
            break;
        }
        if (mmio_read32(d->slot_va + VREG_STATUS) & VSTATUS_DEVICE_NEEDS_RESET) {
            fi->arm = 6;
            goto io_fail;
        }
        if (count == 0) {
            waits++;
            if (waits == BDEV_SLOW_LINE_WAITS) {
                bdev_wait_diag(d, ++d->slow_lines,
                               "slow (outstanding 30 s, still waiting)",
                               "slow lines (later ones not shown)",
                               lba, sector_count, kind, attempt);
            } else if (waits % BDEV_STILL_WAITING_WAITS == 0) {
                char what[48];
                bdev_fail_info none = {0};
                snprintf(what, sizeof what, "still waiting (at least %u s)",
                         waits);
                bdev_diag(d, what, lba, sector_count, kind, attempt, &none);
            }
            continue;
        }
        spurious++;
    }

    /* used.idx must equal expected. */
    uint16_t used_idx = mmio_read16(used_va + 2);
    /* Barrier between observing used.idx advance and reading used-ring
     * + data payload. */
    virtio_rmb();
    if (used_idx != new_idx) {
        /* One request is in flight: a used ring that moved anywhere else
         * is the transport's failure. */
        fi->arm = 3;
        fi->used_idx = used_idx;
        fi->want_idx = new_idx;
        goto io_fail;
    }
    if (late) {
        bdev_wait_diag(d, ++d->late_completions,
                       "irq-late (completion found on a timed-out wait)",
                       "irq-late lines (later ones not shown)",
                       lba, sector_count, kind, attempt);
    }

    /* used.ring[(new_idx - 1) % QUEUE_SIZE].id must be 0 (the head). */
    uint32_t used_slot = (uint32_t)(new_idx - 1) % VQ_QUEUE_SIZE;
    uint32_t used_id   = *(volatile uint32_t *)(used_va + 4 + used_slot * 8);
    if (used_id != 0) {
        fi->arm = 4;
        goto io_fail;
    }

    /* Status byte. */
    uint8_t st = mmio_read_u8(THYLA_RING_USER_VA + VQ_STATUS_OFF);
    if (st != VIRTIO_BLK_S_OK) {
        fi->arm = 5;
        fi->st = st;
        if (blk_status_is_requests_own(st)) {
            /* The device consumed the request and answered it on a
             * consistent ring (used.idx and the used id both matched), so
             * the ring moves on as for a success. */
            fi->own = true;
            d->avail_idx = new_idx;
            return STM_EIO;
        }
        goto io_fail;
    }

    /* Advance the bdev's counter. avail_idx wraps on uint16_t which
     * matches the device's 16-bit idx; invariant B-4 wrap-safe. */
    d->avail_idx = new_idx;
    return STM_OK;

io_fail:
    /* The avail.idx was published but the outcome is uncertain. Surface
     * STM_EIO to do_request(), which owns the re-init recovery + the
     * permanent latch -- a re-init resets both ends to idx 0, so this
     * uncertain state cannot strand a re-submitted request. */
    return STM_EIO;
}

/* One line for each of the first BDEV_REQUEST_ERROR_LINES_MAX submissions
 * of a kind the device failed alone, then one saying later ones of that
 * kind go unshown. Per kind, so reads of a bad sector cannot use up the
 * lines a failed flush (which wedges the commit) is owed. Caller holds
 * d->lock. */
static void bdev_request_error(thyla_bdev *d, uint64_t lba,
                               uint32_t sector_count, req_kind kind,
                               uint32_t attempt, bool final,
                               const bdev_fail_info *fi)
{
    uint64_t n = ++d->request_errors[kind];
    if (n <= BDEV_REQUEST_ERROR_LINES_MAX)
        bdev_diag(d, final ? "request-error" : "request-error (re-submitting)",
                  lba, sector_count, kind, attempt, fi);
    else if (n == BDEV_REQUEST_ERROR_LINES_MAX + 1u)
        bdev_diag(d, "request-error (later ones of this kind not shown)", lba,
                  sector_count, kind, attempt, fi);
}

/* The same bound for transport failures a re-init heals: over a process's
 * life, hiccups must not flood the console either. The latch lines are
 * written once (a latched device takes no more requests). Caller holds
 * d->lock. */
static void bdev_transport_diag(thyla_bdev *d, const char *what, uint64_t lba,
                                uint32_t sector_count, req_kind kind,
                                uint32_t attempt, const bdev_fail_info *fi)
{
    uint64_t n = ++d->transport_fails;
    if (n <= BDEV_TRANSPORT_LINES_MAX)
        bdev_diag(d, what, lba, sector_count, kind, attempt, fi);
    else if (n == BDEV_TRANSPORT_LINES_MAX + 1u)
        bdev_diag(d, "transport failure (later ones not shown)", lba,
                  sector_count, kind, attempt, fi);
}

/* Submit a request with bounded recovery. Two kinds of failure.
 *
 * The device answered the request itself with a failure status on a
 * consistent ring (used.idx and the used id match; fi.own): a bad sector,
 * a host I/O error. The ring is in step, so there is no re-init. A READ or
 * WRITE is re-submitted up to DO_REQUEST_MAX_RESUBMIT times, since a
 * one-time fault clears (ZFS's zio_vdev_io_assess retries every failed I/O
 * once); both are idempotent, the same LBA from the unchanged data DMA
 * buffer. Then it fails alone: no latch, and the caller judges it. A FLUSH
 * is never re-submitted: one the device failed may have lost cached writes,
 * which a second flush would then report durable.
 *
 * Anything else is the transport's (wakes with no used buffer past the cap,
 * a used ring out of step, a device asking to be reset, a status byte the
 * device never wrote): re-init the
 * device (both ends back to idx 0) and re-submit, up to
 * DO_REQUEST_MAX_REINIT times, then latch the bdev PERMANENTLY (d->failed:
 * every later op answers STM_EIO; R4-F1, Area F #2). A FLUSH is re-inited
 * for the ring's sake but answers STM_EIO without a re-submit: the device
 * may have consumed and failed it. Caller holds d->lock (invariant B-2), so
 * the latch and the counters are single-writer here. */
static stm_status do_request(thyla_bdev *d, uint64_t lba,
                              uint32_t sector_count, req_kind kind)
{
    /* Already permanently dead (recovery previously exhausted). R4-F1:
     * never re-publish onto a device whose ring state we abandoned. */
    if (d->failed) return STM_EIO;

    uint32_t reinits = 0;
    uint32_t resubmits = 0;
    for (uint32_t attempt = 0; ; attempt++) {
        bdev_fail_info fi = {0};
        stm_status s = do_request_once(d, lba, sector_count, kind, attempt,
                                       &fi);
        if (s == STM_OK) return STM_OK;

        if (fi.own) {
            bool again = (kind != REQ_FLUSH &&
                          resubmits < DO_REQUEST_MAX_RESUBMIT);
            bdev_request_error(d, lba, sector_count, kind, attempt, !again,
                               &fi);
            if (!again) return s;
            resubmits++;
            continue;
        }

        bdev_transport_diag(d, "io-fail", lba, sector_count, kind, attempt,
                            &fi);

        if (reinits >= DO_REQUEST_MAX_REINIT) {
            /* Recovery budget exhausted -- the device is genuinely dead.
             * Latch so every later op short-circuits + the FS surfaces
             * the durable failure. */
            bdev_diag(d, "LATCHED-DEAD", lba, sector_count, kind, attempt, &fi);
            d->failed = true;
            return STM_EIO;
        }
        if (!reinit_device_locked(d)) {
            /* The device cannot even be re-negotiated -- unrecoverable. */
            bdev_diag(d, "LATCHED-DEAD (reinit failed)", lba, sector_count,
                      kind, attempt, &fi);
            d->failed = true;
            return STM_EIO;
        }
        reinits++;
        if (kind == REQ_FLUSH) {
            bdev_transport_diag(d, "flush-lost (not re-submitted)", lba,
                                sector_count, kind, attempt, &fi);
            return STM_EIO;
        }
        /* Re-submit against the freshly reset rings. */
    }
}

/* ------------------------------------------------------------------------- */
/* Public sync ops.                                                           */
/* ------------------------------------------------------------------------- */

static stm_status op_read(stm_bdev *base, uint64_t off, void *buf, size_t len)
{
    if ((off % SECTOR_SIZE) != 0) return STM_EINVAL;
    /* `len` need NOT be a SECTOR_SIZE multiple. Stratum's extent layer
     * reads/writes (block-aligned-plaintext + AEAD-tag), e.g. 4096+32 =
     * 4128 -- never sector-aligned because of the trailing tag. The
     * posix backend (pread) accepts arbitrary lengths; we honor the same
     * bdev contract by rounding the final partial sector UP to a whole
     * sector for the device transfer, then copying out only `len` real
     * bytes. Reading the extra tail bytes is safe: every Stratum extent
     * is reserved as N block-aligned blocks (N*4096 >= round_up(len,512)),
     * so the rounded read stays within the extent + on-device. */
    thyla_bdev *d = (thyla_bdev *)base;
    /* Bound the (rounded-up) device span against the device's sector
     * capacity, so an out-of-range LBA is a deterministic local reject
     * rather than a device-dependent EIO. The partial-sector round-up
     * can enlarge the addressed span by up to one sector. */
    if (off / SECTOR_SIZE + (uint64_t)((len + SECTOR_SIZE - 1) / SECTOR_SIZE)
        > d->base.caps.size_bytes / SECTOR_SIZE) {
        return STM_EINVAL;
    }
    uint8_t *p = buf;
    uint64_t cur_off = off;

    pthread_mutex_lock(&d->lock);
    while (len > 0) {
        size_t chunk_bytes = (len > VQ_DATA_DMA_SIZE) ? (size_t)VQ_DATA_DMA_SIZE : len;
        uint64_t lba       = cur_off / SECTOR_SIZE;
        uint32_t sectors   = (uint32_t)((chunk_bytes + SECTOR_SIZE - 1) / SECTOR_SIZE);

        stm_status s = do_request(d, lba, sectors, REQ_READ);
        if (s != STM_OK) { pthread_mutex_unlock(&d->lock); return s; }

        memcpy(p, (const void *)THYLA_DATA_USER_VA, chunk_bytes);

        p       += chunk_bytes;
        cur_off += chunk_bytes;
        len     -= chunk_bytes;
    }
    pthread_mutex_unlock(&d->lock);
    return STM_OK;
}

static stm_status op_write(stm_bdev *base, uint64_t off, const void *buf, size_t len)
{
    if ((off % SECTOR_SIZE) != 0) return STM_EINVAL;
    if (len == 0) return STM_OK;
    /* `len` need NOT be a SECTOR_SIZE multiple. The extent layer writes
     * (block-aligned-plaintext + AEAD-tag), e.g. 4128 B. A block device can
     * only transfer whole sectors, so the final partial sector is handled by
     * READ-MODIFY-WRITE: read the on-disk sector, overlay the real bytes,
     * write it back. This preserves the bytes beyond `len` in that sector,
     * matching the posix backend's byte-granular pwrite. The prior approach
     * (round up + zero-pad the tail) CLOBBERED those bytes; Stratum packs an
     * adjacent object / extent into the same sector, so the zero-pad
     * destroyed a neighbour's bytes -> read-back AEAD failure (STM_EBADTAG).
     * A whole-sector zero-pad is correct ONLY when `len` is a sector multiple;
     * for any partial tail, RMW is mandatory on a block backend that cannot
     * write sub-sector. (posix pwrite is byte-granular and never had this.) */
    thyla_bdev *d = (thyla_bdev *)base;
    /* Bound the (rounded-up) device span against the device's sector
     * capacity -- see op_read. */
    if (off / SECTOR_SIZE + (uint64_t)((len + SECTOR_SIZE - 1) / SECTOR_SIZE)
        > d->base.caps.size_bytes / SECTOR_SIZE) {
        return STM_EINVAL;
    }
    const uint8_t *p = buf;
    uint64_t cur_off = off;
    size_t aligned = (len / SECTOR_SIZE) * SECTOR_SIZE; /* whole-sector prefix */
    size_t tail    = len - aligned;                     /* 0 .. SECTOR_SIZE-1  */

    pthread_mutex_lock(&d->lock);

    /* 1. Whole-sector prefix, chunked by the DMA buffer size. Every transfer
     *    here is an exact sector multiple -- no padding, no RMW. */
    size_t remaining = aligned;
    while (remaining > 0) {
        size_t   chunk   = (remaining > VQ_DATA_DMA_SIZE) ? (size_t)VQ_DATA_DMA_SIZE : remaining;
        uint32_t sectors = (uint32_t)(chunk / SECTOR_SIZE);
        memcpy((void *)THYLA_DATA_USER_VA, p, chunk);
        dsb_sy();
        stm_status s = do_request(d, cur_off / SECTOR_SIZE, sectors, REQ_WRITE);
        if (s != STM_OK) { pthread_mutex_unlock(&d->lock); return s; }
        p        += chunk;
        cur_off  += chunk;
        remaining -= chunk;
    }

    /* 2. Partial tail sector: read-modify-write to preserve [tail, SECTOR_SIZE).
     *    The lock is held across the read+write so no concurrent op can touch
     *    this sector (or the shared DMA buffer) between them. */
    if (tail > 0) {
        uint64_t lba = cur_off / SECTOR_SIZE;
        stm_status rs = do_request(d, lba, 1, REQ_READ);
        if (rs != STM_OK) { pthread_mutex_unlock(&d->lock); return rs; }
        memcpy((void *)THYLA_DATA_USER_VA, p, tail);
        dsb_sy();
        stm_status ws = do_request(d, lba, 1, REQ_WRITE);
        if (ws != STM_OK) { pthread_mutex_unlock(&d->lock); return ws; }
    }

    pthread_mutex_unlock(&d->lock);
    return STM_OK;
}

static stm_status op_fsync(stm_bdev *base)
{
    thyla_bdev *d = (thyla_bdev *)base;

    /* A permanently-latched device cannot honestly report a flush as durable
     * -- fail closed so the latch is consistent across the whole vtable, not
     * just read/write (Area F #2 makes d->failed a reachable long-lived
     * state). */
    if (d->failed) return STM_EIO;

    /* Device negotiated no writeback cache (VIRTIO_BLK_F_FLUSH absent): every
     * completed op_write is already durable, so there is nothing to flush.
     * This also keeps a writethrough-only device (no FLUSH offered) correct. */
    if (!d->flush_supported) return STM_OK;

    /* Issue VIRTIO_BLK_T_FLUSH: the device flushes its writeback cache so
     * every previously-completed write becomes durable. This makes Stratum's
     * durability SELF-CONTAINED -- the commit's write-then-fsync barriers
     * (src/sync/sync.c + src/bootstrap/pool.c) are real on-device regardless
     * of the launch cache mode, rather than silently depending on
     * cache=writethrough (RW-8 R4-F3). lba/sector_count are unused for FLUSH.
     * d->lock serialises the shared descriptor chain (invariant B-2), exactly
     * as read/write do. A flush is never re-submitted: one the device failed
     * (IOERR), or whose completion the transport lost (do_request re-inits
     * the ring and stops), answers STM_EIO and the commit wedges. */
    pthread_mutex_lock(&d->lock);
    stm_status s = do_request(d, 0, 0, REQ_FLUSH);
    pthread_mutex_unlock(&d->lock);
    return s;
}

static stm_status op_fdatasync(stm_bdev *base)
{
    return op_fsync(base);
}

static stm_status op_discard(stm_bdev *base, uint64_t off, uint64_t len)
{
    (void)base; (void)off; (void)len;
    return STM_ENOTSUPPORTED;
}

static stm_status op_resize(stm_bdev *base, uint64_t new_size)
{
    (void)base; (void)new_size;
    return STM_ENOTSUPPORTED;
}

/* ------------------------------------------------------------------------- */
/* Async ops: synchronous-completion stubs.                                   */
/*                                                                            */
/* stm_bdev's public contract is "completions may fire on a thread other      */
/* than the submitter". The submitter-thread case (fire inside submit)        */
/* satisfies that. v1.0 ships the simplest correct shape.                     */
/* ------------------------------------------------------------------------- */

static stm_status op_submit_read(stm_bdev *base, uint64_t off, void *buf,
                                  size_t len,
                                  stm_bdev_completion_cb cb, void *user)
{
    stm_status s = op_read(base, off, buf, len);
    stm_op_result r = { .kind   = STM_OP_READ,
                         .status = s,
                         .bytes  = (s == STM_OK) ? len : 0,
                         .user   = user };
    cb(&r);
    return STM_OK;
}

static stm_status op_submit_write(stm_bdev *base, uint64_t off, const void *buf,
                                   size_t len,
                                   stm_bdev_completion_cb cb, void *user)
{
    stm_status s = op_write(base, off, buf, len);
    stm_op_result r = { .kind   = STM_OP_WRITE,
                         .status = s,
                         .bytes  = (s == STM_OK) ? len : 0,
                         .user   = user };
    cb(&r);
    return STM_OK;
}

static stm_status op_submit_fsync(stm_bdev *base,
                                   stm_bdev_completion_cb cb, void *user)
{
    stm_status s = op_fsync(base);
    stm_op_result r = { .kind = STM_OP_FSYNC, .status = s,
                         .bytes = 0, .user = user };
    cb(&r);
    return STM_OK;
}

static int op_poll(stm_bdev *base, int max_events)
{
    (void)base; (void)max_events;
    return 0;  /* completions fire synchronously inside submit_*. */
}

static int op_wait(stm_bdev *base, int max_events)
{
    (void)base; (void)max_events;
    /* There's nothing to wait for - completions already fired. Return
     * 0 rather than blocking forever; callers that arrive here have
     * a logic bug, but blocking would deadlock the mount path. */
    return 0;
}

static stm_status op_register_buffers(stm_bdev *base, void **bufs,
                                       uint32_t nbufs, size_t buf_len)
{
    (void)base; (void)bufs; (void)nbufs; (void)buf_len;
    return STM_ENOTSUPPORTED;
}

/* ------------------------------------------------------------------------- */
/* Close.                                                                     */
/*                                                                            */
/* The kobj handles auto-release when the process exits (stratumd is a        */
/* single-bdev process). Explicit close() is for completeness + future        */
/* multi-bdev contexts. We free what we can; kernel-side handle cleanup       */
/* on process exit covers the rest.                                           */
/* ------------------------------------------------------------------------- */

static void op_close(stm_bdev *base)
{
    thyla_bdev *d = (thyla_bdev *)base;

    release_all(d);
    if (d->lock_inited) pthread_mutex_destroy(&d->lock);
    free(d->base.path);
    free(d);
}

/* ------------------------------------------------------------------------- */
/* Ops vtable + open.                                                         */
/* ------------------------------------------------------------------------- */

static const struct stm_bdev_ops g_thylacine_ops = {
    .read              = op_read,
    .write             = op_write,
    .fsync             = op_fsync,
    .fdatasync         = op_fdatasync,
    .discard           = op_discard,
    .resize            = op_resize,
    .submit_read       = op_submit_read,
    .submit_write      = op_submit_write,
    .submit_fsync      = op_submit_fsync,
    .poll              = op_poll,
    .wait              = op_wait,
    .register_buffers  = op_register_buffers,
    .close             = op_close,
};

/* Why the disk that `path` names is not served, for whoever reads the log:
 * the caller has one status for most of these. `err` is the kernel's reason
 * if it refused something. */
static void say_not_served(const char *path, uint32_t slot, const char *why, int err)
{
    char buf[160], reason[24] = "";
    if (err != 0) (void)snprintf(reason, sizeof reason, ", errno %d", err);
    int n = snprintf(buf, sizeof buf, "BDEVDIAG: %.32s is not served: %s (slot %u%s)\n",
                     path ? path : "/dev/virtio-blk", why, slot, reason);
    if (n > 0) {
        ssize_t w = write(2, buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1u);
        (void)w;
    }
}

stm_status stm_bdev_open_thylacine(const char *path,
                                    const stm_bdev_open_opts *opts,
                                    stm_bdev **out)
{
    if (!out) return STM_EINVAL;
    int want;
    if (!slot_of_path(path, &want)) return STM_EINVAL;

    thyla_bdev *d = calloc(1, sizeof *d);
    if (!d) return STM_ENOMEM;

    d->mmio_handle = -1;
    d->irq_handle  = -1;
    d->ring_handle = -1;
    d->data_handle = -1;

    if (pthread_mutex_init(&d->lock, NULL) != 0) {
        free(d);
        return STM_EBACKEND;
    }
    d->lock_inited = true;

    /* What a failure from here on is about. A call that succeeds leaves errno. */
    const char *why = "its page was refused";
    errno = 0;

    /* Phases 1 and 2: the slot, and its page of the MMIO bank. */
    stm_status s = claim_disk(d, want);
    if (s == STM_ENODEV) why = "there is no disk";
    if (s != STM_OK) goto fail;
    s = STM_EBACKEND;

    /* Phase 3: version check (refuses legacy mode). */
    why = "its transport is not version 2";
    if (mmio_read32(d->slot_va + VREG_VERSION) != VIRTIO_MMIO_VERSION_MODERN)
        goto fail;

    /* Phase 4: IRQ handle. */
    why = "its interrupt was refused";
    d->irq_handle = t_irq_create(d->intid, T_RIGHT_SIGNAL);
    if (d->irq_handle < 0) goto fail;

    /* Phase 5: ring DMA (4 KiB). */
    why = "it gets no memory";
    d->ring_handle = t_dma_create(VQ_RING_DMA_SIZE,
                                   T_RIGHT_READ | T_RIGHT_WRITE | T_RIGHT_MAP);
    if (d->ring_handle < 0) goto fail;
    int64_t rpa = t_dma_map(d->ring_handle, THYLA_RING_USER_VA,
                             T_PROT_READ | T_PROT_WRITE);
    if (rpa < 0) goto fail;
    d->ring_va = THYLA_RING_USER_VA;
    d->ring_pa = (uint64_t)rpa;

    /* Phase 6: data DMA (1 MiB). */
    d->data_handle = t_dma_create(VQ_DATA_DMA_SIZE,
                                   T_RIGHT_READ | T_RIGHT_WRITE | T_RIGHT_MAP);
    if (d->data_handle < 0) goto fail;
    int64_t dpa = t_dma_map(d->data_handle, THYLA_DATA_USER_VA,
                             T_PROT_READ | T_PROT_WRITE);
    if (dpa < 0) goto fail;
    d->data_va = THYLA_DATA_USER_VA;
    d->data_pa = (uint64_t)dpa;

    /* Pre-touch DMA pages so the kernel's userland_demand_page
     * installs the per-VA mappings before the descriptor / pattern
     * writes that follow. The Burrow demand-page path handles this
     * lazily; the touch loop just forces it eagerly so no later store
     * traps mid-state-machine. Mirror of the Rust driver. */
    for (uint64_t o = 0; o < VQ_RING_DMA_SIZE; o += THYLA_PAGE_SIZE)
        *(volatile uint8_t *)(THYLA_RING_USER_VA + o) = 0;
    for (uint64_t o = 0; o < VQ_DATA_DMA_SIZE; o += THYLA_PAGE_SIZE)
        *(volatile uint8_t *)(THYLA_DATA_USER_VA + o) = 0;

    /* Phase 7: VirtIO init (zeroes the ring, builds the descriptor chain). */
    why = "it does not start";
    d->dma_known = true;
    bool no_writes;
    if (!init_device(d->slot_va, d->ring_pa, d->data_pa, &d->flush_supported,
                     &no_writes))
        goto fail;

    /* A disk that takes no writes is served read-only or not at all. */
    bool read_only = opts ? opts->read_only : false;
    if (no_writes && !read_only) {
        why = "it takes no writes";
        s = STM_EROFS;
        goto fail;
    }

    /* Phase 9: device capacity -> caps.size_bytes. VirtIO blk config
     * sec 5.2.4 - u64 capacity at config-space offset 0, in 512-byte
     * sectors. */
    uint64_t cap_lo = mmio_read32(d->slot_va + VREG_CONFIG + 0);
    uint64_t cap_hi = mmio_read32(d->slot_va + VREG_CONFIG + 4);
    uint64_t cap_sectors = cap_lo | (cap_hi << 32);

    d->base.ops       = &g_thylacine_ops;
    d->base.read_only = read_only;
    d->base.path      = strdup(path ? path : "/dev/virtio-blk");
    if (!d->base.path) { why = "no memory"; goto fail; }

    d->base.caps.backend            = STM_BDEV_BACKEND_THYLACINE;
    d->base.caps.size_bytes         = cap_sectors * SECTOR_SIZE;
    d->base.caps.block_size         = (uint32_t)SECTOR_SIZE;
    d->base.caps.max_io_bytes       = (uint32_t)VQ_DATA_DMA_SIZE;
    d->base.caps.queue_depth        = 1;
    d->base.caps.has_discard        = false;
    d->base.caps.has_sqpoll         = false;
    d->base.caps.has_dax            = false;
    d->base.caps.has_fixed_buffers  = false;

    d->avail_idx = 0;

    *out = &d->base;
    return STM_OK;

fail:
    say_not_served(path, d->slot, why, errno);
    release_all(d);
    pthread_mutex_destroy(&d->lock);
    free(d->base.path);
    free(d);
    return s;
}
