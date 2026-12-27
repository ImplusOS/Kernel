#include "Compat/Linux/Linux_Uring.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "Compat/Linux/Linux_FdTable.h"
#include "Compat/Linux/Linux_UringInternal.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include "Core/Memory/SharedMemory.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_Epoll.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Timer/Timer.h"
#include "Core/Usercopy/Usercopy.h"
#include "SMP/SMP.h"
#include "Core/VFS/VFS.h"
#include "MMU/Paging.h"

#define ENTRIES_MAX            32768u
#define COMPLETION_ENTRIES_MAX (2u * ENTRIES_MAX)

#define SETUP_KNOWN (URING_SETUP_IOPOLL | URING_SETUP_SQPOLL | URING_SETUP_SQ_AFF | URING_SETUP_CQSIZE | \
                     URING_SETUP_CLAMP | URING_SETUP_ATTACH_WQ | URING_SETUP_R_DISABLED | \
                     URING_SETUP_SUBMIT_ALL | URING_SETUP_COOP_TASKRUN | \
                     URING_SETUP_TASKRUN_FLAG | URING_SETUP_SQE128 | URING_SETUP_CQE32 | \
                     URING_SETUP_SINGLE_ISSUER | URING_SETUP_DEFER_TASKRUN)

#define FEATURE_SINGLE_MMAP      (1u << 0)
#define FEATURE_NODROP           (1u << 1)
#define FEATURE_SUBMIT_STABLE    (1u << 2)
#define FEATURE_RW_CUR_POS       (1u << 3)
#define FEATURE_FAST_POLL        (1u << 5)
#define FEATURE_POLL_32BITS      (1u << 6)
#define FEATURE_SQPOLL_NONFIXED  (1u << 7)
#define FEATURE_EXT_ARG          (1u << 8)
#define FEATURE_NATIVE_WORKERS   (1u << 9)
#define FEATURE_CQE_SKIP         (1u << 11)
#define FEATURE_LINKED_FILE      (1u << 12)
#define FEATURES (FEATURE_SINGLE_MMAP | FEATURE_NODROP | FEATURE_SUBMIT_STABLE | \
                  FEATURE_RW_CUR_POS | FEATURE_FAST_POLL | FEATURE_POLL_32BITS | \
                  FEATURE_SQPOLL_NONFIXED | FEATURE_EXT_ARG | FEATURE_NATIVE_WORKERS | \
                  FEATURE_CQE_SKIP | FEATURE_LINKED_FILE)

#define OFFSET_SQ_RING 0ull
#define OFFSET_CQ_RING 0x8000000ull
#define OFFSET_ENTRIES 0x10000000ull

#define SQ_NEED_WAKEUP 0x1u
#define SQ_OVERFLOW    0x2u
#define CQ_EVENTFD_OFF 0x1u

#define ENTER_GETEVENTS 0x1u
#define ENTER_SQ_WAKEUP 0x2u
#define ENTER_SQ_WAIT   0x4u
#define ENTER_EXT_ARG   0x8u
#define ENTER_KNOWN     0xFu

#define AT_SQ_HEAD     0u
#define AT_SQ_TAIL     64u
#define AT_CQ_HEAD     128u
#define AT_CQ_TAIL     192u
#define AT_SQ_MASK     256u
#define AT_CQ_MASK     260u
#define AT_SQ_ENTRIES  264u
#define AT_CQ_ENTRIES  268u
#define AT_SQ_DROPPED  272u
#define AT_SQ_FLAGS    276u
#define AT_CQ_FLAGS    280u
#define AT_CQ_OVERFLOW 284u
#define AT_CQES        320u

#define CQE_BYTES   16u
#define ENTRY_BYTES 64u

#define WORKER_NONE     0
#define WORKER_STARTING (-1)

#define NS_PER_MS          1000000ull
#define WAIT_SLICE_MS      1000u
#define WORKER_IDLE_NS     (2000ull * NS_PER_MS)
#define WORKER_TURN_NS     (4ull * NS_PER_MS)
#define SQPOLL_SPIN_NS     (1ull * NS_PER_MS)
#define POLL_SLICE_MS      4u
#define POLL_SLICE_MAX_MS  32u
#define SIGNAL_SET_BYTES   8u
#define FILE_ID_BASE       0xE2000000ull

typedef struct {
    uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, reserved;
    uint64_t user_addr;
} sq_offsets_t;

typedef struct {
    uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, reserved;
    uint64_t user_addr;
} cq_offsets_t;

typedef struct {
    uint32_t sq_entries;
    uint32_t cq_entries;
    uint32_t flags;
    uint32_t sq_thread_cpu;
    uint32_t sq_thread_idle;
    uint32_t features;
    uint32_t wq_fd;
    uint32_t reserved[3];
    sq_offsets_t sq;
    cq_offsets_t cq;
} setup_params_t;

_Static_assert(sizeof(setup_params_t) == 120u, "io_uring parameters");

typedef struct {
    uint64_t sigmask;
    uint32_t sigmask_size;
    uint32_t min_wait_usec;
    uint64_t timeout;
} enter_argument_t;

static spinlock_t g_rings_lock;
static uring_t *g_rings;
static uint64_t g_next_id;

static bool ring_file_close(vfs_file_t *file);
static uint32_t ring_file_poll(vfs_file_t *file, uint32_t events);
static int64_t ring_file_mmap(vfs_file_t *file, uint64_t offset, uint64_t length, uint64_t prot,
                              uint64_t flags);

static int64_t ring_file_read(vfs_file_t *file, uint8_t *buffer, uint64_t length,
                              uint32_t nonblock)
{
    (void)file;
    (void)buffer;
    (void)length;
    (void)nonblock;
    return URING_EINVAL;
}

static const vfs_driver_t g_ring_files = {
    .fs_type = "io_uring",
    .close_file = ring_file_close,
    .dev_read = ring_file_read,
    .dev_poll = ring_file_poll,
    .dev_mmap = ring_file_mmap,
};

uint64_t uring_enter_lock(uring_t *ring)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&ring->lock);
    return flags;
}

void uring_leave_lock(uring_t *ring, uint64_t flags)
{
    spinlock_unlock(&ring->lock);
    irq_restore(flags);
}

static uint64_t rings_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_rings_lock);
    return flags;
}

static void rings_unlock(uint64_t flags)
{
    spinlock_unlock(&g_rings_lock);
    irq_restore(flags);
}

static void *at(const uring_memory_t *memory, uint32_t offset)
{
    return memory->pages[offset / PAGE_SIZE] + offset % PAGE_SIZE;
}

static uint32_t shared_get(const uring_t *ring, uint32_t offset)
{
    return __atomic_load_n((const uint32_t *)at(&ring->rings, offset), __ATOMIC_ACQUIRE);
}

static void shared_set(const uring_t *ring, uint32_t offset, uint32_t value)
{
    __atomic_store_n((uint32_t *)at(&ring->rings, offset), value, __ATOMIC_RELEASE);
}

static void shared_flag(const uring_t *ring, uint32_t offset, uint32_t bit, bool on)
{
    uint32_t *word = at(&ring->rings, offset);
    if (on) {
        (void)__atomic_or_fetch(word, bit, __ATOMIC_SEQ_CST);
    } else {
        (void)__atomic_and_fetch(word, ~bit, __ATOMIC_SEQ_CST);
    }
}

static bool memory_create(uring_memory_t *memory, uint64_t bytes)
{
    const uint32_t pages = (uint32_t)((bytes + PAGE_SIZE - 1u) / PAGE_SIZE);
    memory->bytes = pages * (uint32_t)PAGE_SIZE;
    memory->handle = shared_memory_create(memory->bytes);
    if (memory->handle <= 0) {
        memory->handle = 0;
        return false;
    }
    (void)shared_memory_set_public(memory->handle);
    memory->pages = malloc(pages * sizeof(*memory->pages));
    for (uint32_t i = 0; memory->pages != NULL && i < pages; ++i) {
        memory->pages[i] = shared_memory_sparse_page(memory->handle, i);
    }
    return memory->pages != NULL;
}

static void memory_destroy(uring_memory_t *memory)
{
    free(memory->pages);
    if (memory->handle != 0) {
        (void)shared_memory_release(memory->handle);
    }
}

static uint32_t g_abandoned;

static uring_t *ring_of(int32_t number)
{
    vfs_file_t file;
    if (number < 0 || syscall_file_get_file_info(number, &file, NULL) != 0 ||
        file.fs_driver != &g_ring_files) {
        return NULL;
    }
    return file.driver_data;
}

bool uring_is_ring(int32_t number)
{
    return ring_of(number) != NULL;
}

uring_t *uring_find(int32_t number)
{
    uring_t *const wanted = ring_of(number);
    const uint64_t flags = rings_lock();
    uring_t *ring = g_rings;
    while (ring != NULL && ring != wanted) {
        ring = ring->next;
    }
    if (ring != NULL) {
        ++ring->refs;
    }
    rings_unlock(flags);
    return ring;
}

static void ring_free(uring_t *ring)
{
    while (ring->overflow_head != NULL) {
        uring_overflow_t *next = ring->overflow_head->next;
        free(ring->overflow_head);
        ring->overflow_head = next;
    }
    memory_destroy(&ring->rings);
    memory_destroy(&ring->entries);
    free(ring);
}

static void rings_unlink_locked(uring_t *ring)
{
    uring_t **link = &g_rings;
    while (*link != NULL && *link != ring) {
        link = &(*link)->next;
    }
    if (*link != NULL) {
        *link = ring->next;
    }
}

void uring_drop(uring_t *ring)
{
    const uint64_t flags = rings_lock();
    const bool last = --ring->refs == 0u;
    if (last) {
        rings_unlink_locked(ring);
    }
    rings_unlock(flags);
    if (last) {
        uring_release_tables(ring);
        ring_free(ring);
    }
}

void uring_release_file(const uring_t *ring, int32_t number)
{
    if (!lxfd_release_held(number)) {
        return;
    }
    if (process_task_is_live(ring->owner)) {
        linux_close_number(number);
    } else {
        linux_exit_number(number);
    }
}

static bool completion_room(const uring_t *ring)
{
    return ring->cq_tail - shared_get(ring, AT_CQ_HEAD) < ring->cq_entries;
}

static void write_completion(uring_t *ring, const uring_cqe_t *cqe)
{
    const uint32_t stride = (ring->flags & URING_SETUP_CQE32) != 0u ? 2u * CQE_BYTES : CQE_BYTES;
    uint8_t *slot = at(&ring->rings,
                       AT_CQES + (ring->cq_tail & (ring->cq_entries - 1u)) * stride);
    memset(slot, 0, stride);
    memcpy(slot, cqe, sizeof(*cqe));
    shared_set(ring, AT_CQ_TAIL, ++ring->cq_tail);
}

static void flush_overflow_locked(uring_t *ring)
{
    while (ring->overflow_head != NULL && completion_room(ring)) {
        uring_overflow_t *entry = ring->overflow_head;
        write_completion(ring, &entry->cqe);
        ring->overflow_head = entry->next;
        free(entry);
        if (ring->overflow_head == NULL) {
            ring->overflow_tail = NULL;
            shared_flag(ring, AT_SQ_FLAGS, SQ_OVERFLOW, false);
        }
    }
}

static void tell_waiters(uring_t *ring)
{
    poll_wait_notify_chan(&ring->waiters);
    if (__atomic_load_n(&ring->watched, __ATOMIC_ACQUIRE)) {
        poll_wait_notify();
    }
    const int32_t number = __atomic_load_n(&ring->eventfd, __ATOMIC_ACQUIRE);
    if (number != URING_NO_FILE && (shared_get(ring, AT_CQ_FLAGS) & CQ_EVENTFD_OFF) == 0u &&
        (!ring->eventfd_async || process_get_current_tid() == ring->worker)) {
        const uint64_t one = 1u;
        (void)syscall_eventfd_write(number, (const uint8_t *)&one, sizeof(one));
    }
}

bool uring_post(uring_t *ring, uint64_t user_data, int32_t result, uint32_t flags, bool overflow)
{
    const uring_cqe_t cqe = { .user_data = user_data, .result = result, .flags = flags };
    const uint64_t irq = uring_enter_lock(ring);
    bool posted = !ring->closing;
    if (posted) {
        flush_overflow_locked(ring);
        if (ring->overflow_head == NULL && completion_room(ring)) {
            write_completion(ring, &cqe);
        } else {
            uring_overflow_t *entry = overflow ? malloc(sizeof(*entry)) : NULL;
            posted = entry != NULL;
            if (posted) {
                entry->next = NULL;
                entry->cqe = cqe;
                if (ring->overflow_tail != NULL) {
                    ring->overflow_tail->next = entry;
                } else {
                    ring->overflow_head = entry;
                }
                ring->overflow_tail = entry;
                shared_flag(ring, AT_SQ_FLAGS, SQ_OVERFLOW, true);
            } else if (overflow) {
                shared_set(ring, AT_CQ_OVERFLOW, shared_get(ring, AT_CQ_OVERFLOW) + 1u);
            }
        }
    }
    uring_leave_lock(ring, irq);
    if (posted) {
        tell_waiters(ring);
    }
    return posted;
}

static uint32_t completions_waiting(uring_t *ring)
{
    const uint64_t flags = uring_enter_lock(ring);
    flush_overflow_locked(ring);
    const uint32_t count = ring->cq_tail - shared_get(ring, AT_CQ_HEAD);
    uring_leave_lock(ring, flags);
    return count < ring->cq_entries ? count : ring->cq_entries;
}

void uring_append(uring_list_t *list, uring_request_t *request)
{
    request->next = NULL;
    if (list->tail != NULL) {
        list->tail->next = request;
    } else {
        list->head = request;
    }
    list->tail = request;
}

bool uring_unlink(uring_list_t *list, uring_request_t *request)
{
    uring_request_t *before = NULL;
    uring_request_t *entry = list->head;
    while (entry != NULL && entry != request) {
        before = entry;
        entry = entry->next;
    }
    if (entry == NULL) {
        return false;
    }
    if (before != NULL) {
        before->next = entry->next;
    } else {
        list->head = entry->next;
    }
    if (list->tail == entry) {
        list->tail = before;
    }
    entry->next = NULL;
    return true;
}

uring_request_t *uring_take(uring_t *ring, uring_list_t *list)
{
    const uint64_t flags = uring_enter_lock(ring);
    uring_request_t *request = list->head;
    if (request != NULL) {
        (void)uring_unlink(list, request);
    }
    uring_leave_lock(ring, flags);
    return request;
}

static bool sqpoll(const uring_t *ring)
{
    return (ring->flags & URING_SETUP_SQPOLL) != 0u;
}

static uint32_t entries_waiting(const uring_t *ring)
{
    const uint32_t count = shared_get(ring, AT_SQ_TAIL) - ring->sq_head;
    return count < ring->sq_entries ? count : ring->sq_entries;
}

static bool run_async(uring_t *ring)
{
    const uint64_t flags = uring_enter_lock(ring);
    uring_request_t *request = ring->async.head;
    if (request != NULL) {
        (void)uring_unlink(&ring->async, request);
        ring->running = request;
    }
    uring_leave_lock(ring, flags);
    if (request == NULL) {
        return false;
    }
    (void)uring_execute(ring, request);
    return true;
}

static uint32_t interest(const uring_request_t *request)
{
    return request->want | URING_EVENT_ERR | URING_EVENT_HUP;
}

static bool scan_waiting(uring_t *ring)
{
    bool busy = false;
    uint64_t flags = uring_enter_lock(ring);
    uring_request_t *request = ring->waiting.head;
    const uring_request_t *const last = ring->waiting.tail;
    while (request != NULL) {
        uring_request_t *const next = request != last ? request->next : NULL;
        uring_leave_lock(ring, flags);
        const bool ready = request->cancelled ||
                           syscall_poll_one_fd(request->file, interest(request)) != 0u;
        if (ready) {
            flags = uring_enter_lock(ring);
            (void)uring_unlink(&ring->waiting, request);
            ring->running = request;
            uring_leave_lock(ring, flags);
            busy = uring_execute(ring, request) || busy;
        }
        flags = uring_enter_lock(ring);
        request = next;
    }
    uring_leave_lock(ring, flags);
    return busy;
}

static bool timer_has_counted(const uring_t *ring, const uring_request_t *request)
{
    return request->counts &&
           ring->completions - request->base >= (uint32_t)request->sqe.off;
}

static bool timer_is_due(const uring_t *ring, const uring_request_t *request, uint64_t now)
{
    return request->cancelled || (request->deadline != 0u && request->deadline <= now) ||
           timer_has_counted(ring, request);
}

static int32_t timer_result(const uring_t *ring, const uring_request_t *request)
{
    if (request->cancelled) {
        return URING_ECANCELED;
    }
    return timer_has_counted(ring, request) ? 0 : URING_ETIME;
}

static bool scan_timers(uring_t *ring, uint64_t *nearest)
{
    bool busy = false;
    for (;;) {
        const uint64_t now = timer_monotonic_ns();
        const uint64_t flags = uring_enter_lock(ring);
        uring_request_t *request = ring->timers.head;
        *nearest = 0u;
        while (request != NULL && !timer_is_due(ring, request, now)) {
            if (request->deadline != 0u && (*nearest == 0u || request->deadline < *nearest)) {
                *nearest = request->deadline;
            }
            request = request->next;
        }
        if (request == NULL) {
            uring_leave_lock(ring, flags);
            return busy;
        }
        (void)uring_unlink(&ring->timers, request);
        ring->counting -= request->counts ? 1u : 0u;
        const int32_t result = timer_result(ring, request);
        uring_request_t *const target = request->guards;
        if (target != NULL) {
            target->guard = NULL;
            target->cancelled = true;
        }
        uring_leave_lock(ring, flags);
        request->guards = NULL;
        uring_complete(ring, request, result, 0u);
        busy = true;
    }
}

static bool run_submissions(uring_t *ring)
{
    if (!sqpoll(ring) || ring->disabled || entries_waiting(ring) == 0u) {
        return false;
    }
    int32_t error = 0;
    sleep_lock_take(&ring->submitting);
    const uint32_t count = uring_submit(ring, ring->sq_entries, &error);
    sleep_lock_drop(&ring->submitting);
    if (count != 0u) {
        poll_wait_notify_chan(&ring->waiters);
    }
    return count != 0u;
}

static void yield_turn(void)
{
    (void)process_park_current();
}

static uint32_t worker_slice(const uring_t *ring, uint64_t nearest)
{
    uint32_t slice = ring->waiting.head != NULL
                         ? poll_wait_idle_slice(POLL_SLICE_MS, POLL_SLICE_MAX_MS) : WAIT_SLICE_MS;
    const uint64_t now = timer_monotonic_ns();
    if (nearest != 0u) {
        const uint64_t left = nearest > now ? (nearest - now + NS_PER_MS - 1u) / NS_PER_MS : 1u;
        slice = left < slice ? (uint32_t)left : slice;
    }
    return slice != 0u ? slice : 1u;
}

static bool worker_retires(uring_t *ring, uint32_t kicks)
{
    const uint64_t flags = uring_enter_lock(ring);
    const bool leaves = !ring->closing && kicks == ring->kicks && ring->ready.head == NULL &&
                        ring->async.head == NULL && ring->waiting.head == NULL &&
                        ring->timers.head == NULL;
    if (leaves) {
        ring->worker = WORKER_NONE;
    }
    uring_leave_lock(ring, flags);
    return leaves;
}

static void worker_sleep(uring_t *ring, uint64_t generation, uint32_t kicks, uint64_t nearest)
{
    const int32_t self = process_get_current_tid();
    if (poll_wait_park(generation, worker_slice(ring, nearest)) == 0) {
        return;
    }
    if (__atomic_load_n(&ring->kicks, __ATOMIC_ACQUIRE) != kicks) {
        (void)process_wake_pid(self);
    }
    (void)process_park_current();
}

static void worker_main(void *argument)
{
    uring_t *ring = argument;
    __atomic_store_n(&ring->worker, process_get_current_tid(), __ATOMIC_RELEASE);
    uint64_t quiet_since = timer_monotonic_ns();
    uint64_t turn_since = quiet_since;
    bool asked_wakeup = false;
    while (!__atomic_load_n(&ring->closing, __ATOMIC_ACQUIRE)) {
        const uint64_t generation = poll_wait_generation();
        const uint32_t kicks = __atomic_load_n(&ring->kicks, __ATOMIC_ACQUIRE);
        uint64_t nearest = 0u;
        bool busy = run_submissions(ring);
        uring_run_ready(ring);
        busy = run_async(ring) || busy;
        busy = scan_waiting(ring) || busy;
        busy = scan_timers(ring, &nearest) || busy;
        const uint64_t now = timer_monotonic_ns();
        if (busy) {
            poll_wait_idle_reset();
            quiet_since = now;
            if (asked_wakeup) {
                shared_flag(ring, AT_SQ_FLAGS, SQ_NEED_WAKEUP, false);
                asked_wakeup = false;
            }
            if (now - turn_since >= WORKER_TURN_NS) {
                yield_turn();
                turn_since = timer_monotonic_ns();
            }
            continue;
        }
        if (sqpoll(ring) && !ring->disabled) {
            if (now - quiet_since < SQPOLL_SPIN_NS) {
                yield_turn();
                continue;
            }
            if (!asked_wakeup) {
                shared_flag(ring, AT_SQ_FLAGS, SQ_NEED_WAKEUP, true);
                asked_wakeup = true;
                continue;
            }
        } else if (!sqpoll(ring) && now - quiet_since >= WORKER_IDLE_NS &&
                   worker_retires(ring, kicks)) {
            uring_drop(ring);
            return;
        }
        worker_sleep(ring, generation, kicks, nearest);
        turn_since = timer_monotonic_ns();
    }
    uring_discard_all(ring);
    uring_drop(ring);
}

bool uring_worker_ready(uring_t *ring)
{
    uint64_t flags = uring_enter_lock(ring);
    const bool starts = ring->worker == WORKER_NONE && !ring->closing;
    if (starts) {
        ring->worker = WORKER_STARTING;
    }
    uring_leave_lock(ring, flags);
    if (!starts) {
        return !ring->closing;
    }
    flags = rings_lock();
    ++ring->refs;
    rings_unlock(flags);
    if (process_start_worker(worker_main, ring, "iou-wrk") >= 0) {
        return true;
    }
    __atomic_store_n(&ring->worker, WORKER_NONE, __ATOMIC_RELEASE);
    uring_drop(ring);
    return false;
}

void uring_kick(uring_t *ring)
{
    const int32_t worker = __atomic_load_n(&ring->worker, __ATOMIC_ACQUIRE);
    if (worker > 0 && worker == process_get_current_tid()) {
        return;
    }
    (void)__atomic_add_fetch(&ring->kicks, 1u, __ATOMIC_ACQ_REL);
    if (worker > 0) {
        (void)process_wake_pid(worker);
    }
}

void uring_enable(uring_t *ring)
{
    ring->disabled = false;
    if (sqpoll(ring)) {
        (void)uring_worker_ready(ring);
        uring_kick(ring);
    }
}

static bool ring_file_close(vfs_file_t *file)
{
    uring_t *ring = file->driver_data;
    const uint64_t flags = uring_enter_lock(ring);
    ring->closing = true;
    ring->open = false;
    ring->abandoned = true;
    uring_leave_lock(ring, flags);
    (void)__atomic_add_fetch(&g_abandoned, 1u, __ATOMIC_ACQ_REL);
    return true;
}

static uring_t *take_abandoned(void)
{
    const uint64_t flags = rings_lock();
    uring_t *ring = g_rings;
    while (ring != NULL && !ring->abandoned) {
        ring = ring->next;
    }
    if (ring != NULL) {
        ring->abandoned = false;
        (void)__atomic_sub_fetch(&g_abandoned, 1u, __ATOMIC_ACQ_REL);
    }
    rings_unlock(flags);
    return ring;
}

void linux_uring_reap(void)
{
    while (__atomic_load_n(&g_abandoned, __ATOMIC_ACQUIRE) != 0u) {
        uring_t *ring = take_abandoned();
        if (ring == NULL) {
            return;
        }
        const int32_t worker = __atomic_load_n(&ring->worker, __ATOMIC_ACQUIRE);
        if (worker == WORKER_STARTING || (worker > 0 && process_task_is_live(worker))) {
            uring_kick(ring);
        } else {
            uring_discard_all(ring);
        }
        poll_wait_notify_chan(&ring->waiters);
        uring_drop(ring);
    }
}

static uint32_t ring_file_poll(vfs_file_t *file, uint32_t events)
{
    uring_t *ring = file->driver_data;
    __atomic_store_n(&ring->watched, true, __ATOMIC_RELEASE);
    uint32_t ready = 0u;
    if (completions_waiting(ring) != 0u) {
        ready |= URING_EVENT_IN;
    }
    if (entries_waiting(ring) < ring->sq_entries) {
        ready |= URING_EVENT_OUT;
    }
    return ready & events;
}

static int64_t ring_file_mmap(vfs_file_t *file, uint64_t offset, uint64_t length, uint64_t prot,
                              uint64_t flags)
{
    (void)prot;
    (void)flags;
    const uring_t *ring = file->driver_data;
    const uring_memory_t *memory = offset == OFFSET_SQ_RING || offset == OFFSET_CQ_RING
                                       ? &ring->rings
                                       : offset == OFFSET_ENTRIES ? &ring->entries : NULL;
    if (memory == NULL || length > memory->bytes) {
        return URING_EINVAL;
    }
    void *mapped = shared_memory_map_new(memory->handle);
    return mapped != NULL ? (int64_t)(uintptr_t)mapped : URING_ENOMEM;
}

static uint32_t round_up_power(uint32_t value)
{
    uint32_t power = 1u;
    while (power < value) {
        power <<= 1;
    }
    return power;
}

static int32_t choose_sizes(uint32_t entries, const setup_params_t *params, uring_t *ring)
{
    const bool clamp = (params->flags & URING_SETUP_CLAMP) != 0u;
    if (entries == 0u || (entries > ENTRIES_MAX && !clamp)) {
        return URING_EINVAL;
    }
    ring->sq_entries = round_up_power(entries < ENTRIES_MAX ? entries : ENTRIES_MAX);
    ring->cq_entries = 2u * ring->sq_entries;
    if ((params->flags & URING_SETUP_CQSIZE) != 0u) {
        const uint32_t wanted = params->cq_entries;
        if (wanted == 0u || (wanted > COMPLETION_ENTRIES_MAX && !clamp)) {
            return URING_EINVAL;
        }
        ring->cq_entries = round_up_power(wanted < COMPLETION_ENTRIES_MAX
                                              ? wanted : COMPLETION_ENTRIES_MAX);
        if (ring->cq_entries < ring->sq_entries) {
            return URING_EINVAL;
        }
    }
    return 0;
}

static int32_t check_flags(const setup_params_t *params)
{
    const uint32_t flags = params->flags;
    if (params->reserved[0] != 0u || params->reserved[1] != 0u || params->reserved[2] != 0u ||
        (flags & ~SETUP_KNOWN) != 0u ||
        ((flags & URING_SETUP_SQ_AFF) != 0u && params->sq_thread_cpu >= smp_get_cpu_count())) {
        return URING_EINVAL;
    }
    const uint32_t cooperative = URING_SETUP_COOP_TASKRUN | URING_SETUP_DEFER_TASKRUN;
    if (((flags & URING_SETUP_SQ_AFF) != 0u && (flags & URING_SETUP_SQPOLL) == 0u) ||
        ((flags & URING_SETUP_TASKRUN_FLAG) != 0u && (flags & cooperative) == 0u) ||
        ((flags & URING_SETUP_DEFER_TASKRUN) != 0u &&
         (flags & URING_SETUP_SINGLE_ISSUER) == 0u) ||
        ((flags & URING_SETUP_SQPOLL) != 0u &&
         (flags & (cooperative | URING_SETUP_TASKRUN_FLAG)) != 0u)) {
        return URING_EINVAL;
    }
    if ((flags & URING_SETUP_ATTACH_WQ) != 0u && !uring_is_ring(lxfd_get((int32_t)params->wq_fd))) {
        return lxfd_get((int32_t)params->wq_fd) < 0 ? URING_EBADF : URING_EINVAL;
    }
    return 0;
}

static bool prepare_memory(uring_t *ring)
{
    const uint32_t completion = (ring->flags & URING_SETUP_CQE32) != 0u ? 2u * CQE_BYTES
                                                                        : CQE_BYTES;
    const uint32_t entry = (ring->flags & URING_SETUP_SQE128) != 0u ? 2u * ENTRY_BYTES
                                                                    : ENTRY_BYTES;
    ring->sq_array = (AT_CQES + ring->cq_entries * completion + 63u) & ~63u;
    if (!memory_create(&ring->rings, (uint64_t)ring->sq_array + 4u * ring->sq_entries) ||
        !memory_create(&ring->entries, (uint64_t)ring->sq_entries * entry)) {
        return false;
    }
    shared_set(ring, AT_SQ_MASK, ring->sq_entries - 1u);
    shared_set(ring, AT_CQ_MASK, ring->cq_entries - 1u);
    shared_set(ring, AT_SQ_ENTRIES, ring->sq_entries);
    shared_set(ring, AT_CQ_ENTRIES, ring->cq_entries);
    return true;
}

static void describe(const uring_t *ring, setup_params_t *params)
{
    params->sq_entries = ring->sq_entries;
    params->cq_entries = ring->cq_entries;
    params->features = FEATURES;
    params->sq = (sq_offsets_t){
        .head = AT_SQ_HEAD, .tail = AT_SQ_TAIL, .ring_mask = AT_SQ_MASK,
        .ring_entries = AT_SQ_ENTRIES, .flags = AT_SQ_FLAGS, .dropped = AT_SQ_DROPPED,
        .array = ring->sq_array,
    };
    params->cq = (cq_offsets_t){
        .head = AT_CQ_HEAD, .tail = AT_CQ_TAIL, .ring_mask = AT_CQ_MASK,
        .ring_entries = AT_CQ_ENTRIES, .overflow = AT_CQ_OVERFLOW, .cqes = AT_CQES,
        .flags = AT_CQ_FLAGS,
    };
}

static int32_t ring_install(uring_t *ring)
{
    vfs_file_t file;
    memset(&file, 0, sizeof(file));
    file.driver_data = ring;
    file.fs_driver = &g_ring_files;
    const uint64_t flags = rings_lock();
    file.internal_id = FILE_ID_BASE | (g_next_id++ & 0xFFFFFFu);
    ring->next = g_rings;
    g_rings = ring;
    rings_unlock(flags);
    return syscall_file_install_dev(&file);
}

int64_t linux_uring_setup(uint64_t entries, uint64_t params_at)
{
    setup_params_t params;
    linux_uring_reap();
    if (PROCESS_ABI_IS_COMPAT32(process_get_current_abi_mode())) {
        return -38;
    }
    if (copy_from_user(&params, (const void *)(uintptr_t)params_at, sizeof(params)) != 0u) {
        return URING_EFAULT;
    }
    int32_t error = check_flags(&params);
    if (error != 0) {
        return error;
    }
    uring_t *ring = malloc(sizeof(*ring));
    if (ring == NULL) {
        return URING_ENOMEM;
    }
    memset(ring, 0, sizeof(*ring));
    spinlock_init(&ring->lock);
    ring->refs = 1u;
    ring->flags = params.flags;
    ring->owner = process_get_current_pid();
    ring->issuer = (params.flags & URING_SETUP_R_DISABLED) == 0u ? process_get_current_tid() : 0;
    ring->eventfd = URING_NO_FILE;
    ring->open = true;
    ring->disabled = (params.flags & URING_SETUP_R_DISABLED) != 0u;
    error = choose_sizes((uint32_t)entries, &params, ring);
    if (error == 0 && !prepare_memory(ring)) {
        error = URING_ENOMEM;
    }
    describe(ring, &params);
    if (error == 0 &&
        copy_to_user((void *)(uintptr_t)params_at, &params, sizeof(params)) != 0u) {
        error = URING_EFAULT;
    }
    if (error != 0) {
        ring_free(ring);
        return error;
    }
    const int32_t number = ring_install(ring);
    if (number < 0) {
        uring_drop(ring);
        return URING_ENFILE;
    }
    const int32_t fd = lxfd_install(number, 1, 0);
    if (fd < 0) {
        linux_close_number(number);
        return fd;
    }
    if (!ring->disabled) {
        uring_enable(ring);
    }
    return fd;
}

static bool read_entry(uring_t *ring, uring_sqe_t *out)
{
    const uint32_t slot = ring->sq_head & (ring->sq_entries - 1u);
    const uint32_t index = shared_get(ring, ring->sq_array + 4u * slot);
    const bool valid = index < ring->sq_entries;
    if (valid) {
        const uint32_t stride = (ring->flags & URING_SETUP_SQE128) != 0u ? 2u * ENTRY_BYTES
                                                                         : ENTRY_BYTES;
        memcpy(out, at(&ring->entries, index * stride), sizeof(*out));
    } else {
        shared_set(ring, AT_SQ_DROPPED, shared_get(ring, AT_SQ_DROPPED) + 1u);
    }
    shared_set(ring, AT_SQ_HEAD, ++ring->sq_head);
    return valid;
}

bool uring_next_entry(uring_t *ring, uring_sqe_t *out)
{
    while (entries_waiting(ring) != 0u) {
        if (read_entry(ring, out)) {
            return true;
        }
    }
    return false;
}

static bool signal_waits(void)
{
    return (process_get_current_pending_signals() & ~process_signal_get_mask()) != 0u;
}

static int32_t wait_completions(uring_t *ring, uint32_t wanted, uint64_t deadline)
{
    if (wanted > ring->cq_entries) {
        wanted = ring->cq_entries;
    }
    for (;;) {
        const uint64_t sequence = poll_wait_chan_seq(&ring->waiters);
        if (completions_waiting(ring) >= wanted) {
            return 0;
        }
        if (ring->closing) {
            return URING_EBADF;
        }
        if (signal_waits()) {
            return URING_EINTR;
        }
        uint64_t slice = WAIT_SLICE_MS;
        if (deadline != 0u) {
            const uint64_t now = timer_monotonic_ns();
            if (now >= deadline) {
                return URING_ETIME;
            }
            const uint64_t left = (deadline - now + NS_PER_MS - 1u) / NS_PER_MS;
            slice = left < slice ? left : slice;
        }
        if (poll_wait_park_chan(&ring->waiters, sequence, (uint32_t)slice) != 0) {
            (void)process_park_current();
        }
    }
}

static int32_t wait_for_room(uring_t *ring)
{
    for (;;) {
        const uint64_t sequence = poll_wait_chan_seq(&ring->waiters);
        if (entries_waiting(ring) < ring->sq_entries) {
            return 0;
        }
        if (signal_waits()) {
            return URING_EINTR;
        }
        if (poll_wait_park_chan(&ring->waiters, sequence, WAIT_SLICE_MS) != 0) {
            (void)process_park_current();
        }
    }
}

static int32_t read_argument(uint64_t flags, uint64_t argument, uint64_t size,
                             enter_argument_t *out, uint64_t *deadline)
{
    memset(out, 0, sizeof(*out));
    *deadline = 0u;
    if ((flags & ENTER_EXT_ARG) == 0u) {
        out->sigmask = argument;
        out->sigmask_size = (uint32_t)size;
        return 0;
    }
    if (size != sizeof(*out)) {
        return URING_EINVAL;
    }
    if (copy_from_user(out, (const void *)(uintptr_t)argument, sizeof(*out)) != 0u) {
        return URING_EFAULT;
    }
    if (out->timeout != 0u) {
        int64_t time[2];
        if (copy_from_user(time, (const void *)(uintptr_t)out->timeout, sizeof(time)) != 0u) {
            return URING_EFAULT;
        }
        const uint64_t now = timer_monotonic_ns();
        if (time[0] < 0 || time[1] < 0) {
            *deadline = now;
        } else if ((uint64_t)time[0] < (UINT64_MAX - now) / 2000000000ull) {
            *deadline = now + (uint64_t)time[0] * 1000000000ull + (uint64_t)time[1];
        }
    }
    return 0;
}

static int64_t wait_with_mask(uring_t *ring, uint32_t wanted, uint64_t flags, uint64_t argument,
                              uint64_t size)
{
    enter_argument_t extra;
    uint64_t deadline;
    const int32_t error = read_argument(flags, argument, size, &extra, &deadline);
    if (error != 0) {
        return error;
    }
    if (extra.sigmask == 0u) {
        return wait_completions(ring, wanted, deadline);
    }
    uint64_t mask;
    if (extra.sigmask_size != SIGNAL_SET_BYTES) {
        return URING_EINVAL;
    }
    if (copy_from_user(&mask, (const void *)(uintptr_t)extra.sigmask, sizeof(mask)) != 0u) {
        return URING_EFAULT;
    }
    process_signal_mask_swap_begin(mask);
    const int32_t result = wait_completions(ring, wanted, deadline);
    process_signal_mask_swap_end();
    return result;
}

static bool is_issuer(const uring_t *ring)
{
    return (ring->flags & URING_SETUP_SINGLE_ISSUER) == 0u ||
           ring->issuer == process_get_current_tid();
}

static uint32_t reachable_completions(uring_t *ring, uint32_t wanted)
{
    if ((ring->flags & URING_SETUP_IOPOLL) == 0u ||
        __atomic_load_n(&ring->active, __ATOMIC_ACQUIRE) != 0u) {
        return wanted;
    }
    const uint32_t waiting = completions_waiting(ring);
    return waiting < wanted ? waiting : wanted;
}

static int64_t submit_entries(uring_t *ring, uint32_t wanted)
{
    if (sqpoll(ring)) {
        return (int64_t)wanted;
    }
    if (wanted == 0u) {
        return 0;
    }
    if (!is_issuer(ring)) {
        return URING_EEXIST;
    }
    if (ring->owner != process_get_current_pid() || ring->gone) {
        return URING_EPERM;
    }
    int32_t error = 0;
    sleep_lock_take(&ring->submitting);
    const uint32_t count = uring_submit(ring, wanted, &error);
    sleep_lock_drop(&ring->submitting);
    return count != 0u ? (int64_t)count : error;
}

int64_t linux_uring_enter(uint64_t fd, uint64_t to_submit, uint64_t min_complete, uint64_t flags,
                          uint64_t argument, uint64_t argument_size)
{
    if ((flags & ~(uint64_t)ENTER_KNOWN) != 0u) {
        return URING_EINVAL;
    }
    const int32_t number = lxfd_get((int32_t)fd);
    if (number < 0) {
        return URING_EBADF;
    }
    uring_t *ring = uring_find(number);
    if (ring == NULL) {
        return URING_ENOTSUP;
    }
    int64_t result = ring->disabled ? URING_EBADFD : submit_entries(ring, (uint32_t)to_submit);
    if (result >= 0 && sqpoll(ring)) {
        if ((flags & ENTER_SQ_WAKEUP) != 0u) {
            uring_kick(ring);
        }
        if ((flags & ENTER_SQ_WAIT) != 0u && wait_for_room(ring) != 0) {
            result = URING_EINTR;
        }
    }
    if (result >= 0 && (flags & ENTER_GETEVENTS) != 0u) {
        const bool allowed = (ring->flags & URING_SETUP_DEFER_TASKRUN) == 0u || is_issuer(ring);
        const uint32_t wanted = reachable_completions(ring, (uint32_t)min_complete);
        const int64_t waited = !allowed ? URING_EEXIST
                                        : wait_with_mask(ring, wanted, flags, argument,
                                                         argument_size);
        result = result == 0 ? waited : result;
    }
    uring_drop(ring);
    return result;
}

void linux_uring_process_gone(int32_t pid)
{
    linux_uring_reap();
    for (;;) {
        const uint64_t flags = rings_lock();
        uring_t *ring = g_rings;
        while (ring != NULL && (ring->owner != pid || ring->gone)) {
            ring = ring->next;
        }
        if (ring != NULL) {
            ring->gone = true;
            ring->closing = true;
            ring->worker = WORKER_NONE;
            ring->refs = ring->open ? 2u : 1u;
        }
        rings_unlock(flags);
        if (ring == NULL) {
            return;
        }
        uring_discard_all(ring);
        uring_release_tables(ring);
        uring_drop(ring);
    }
}
