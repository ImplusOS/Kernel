#include "Syscall_Main.h"
#include "Syscall_Epoll.h"
#include "kernel/config.h"
#include "kernel/status.h"
#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "Core/timer/Timer.h"
#include "Poll_Wait.h"
#include "IPC/UnixSocket.h"
#include "Syscall_Socket.h"
#include "interfaces/hal_cpu.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * epoll/eventfd - TODO_Chromium_LinuxABI.md section 3.4.
 *
 * epoll_wait() readiness is now computed for real (each registered fd is
 * polled via the same syscall_file_poll()/syscall_socket_poll()/eventfd
 * readiness checks used elsewhere), instead of unconditionally reporting
 * every registered fd as ready every call.
 *
 * True "block inside this syscall until a wakeup or the timeout, then
 * resume this exact call" is not something this kernel's scheduler
 * supports, and it is worth being precise about why, because the obvious
 * fix -- scan, park, scan again, all inside the syscall -- was tried and
 * is much worse than what is here.
 *
 * process_sleep_current_ms() does not block. It marks the caller
 * PROCESS_STATE_BLOCKED, records a wake deadline and asks for a
 * reschedule, then *returns*; the switch happens on the way back out to
 * userspace, because process_run_next_on_current_cpu() reaches another
 * process by a one-way enter_user_mode() jump, never by a call that
 * returns. So a loop around it does not sleep between rounds -- it spins
 * at full speed with the process marked blocked, re-arming its own wake
 * deadline every iteration. Measured, that turned every X11 round trip
 * into seconds (the request sat in the socket while the server burned a
 * CPU pretending to wait for it) and a 20 s X server startup into 170 s.
 * See Docs/Others/TODO_Chromium_LinuxABI.md section 10.-5.
 *
 * So instead of busy-spinning with hal_cpu_pause() (100% CPU, the
 * pre-existing behavior) or claiming to honor the full timeout in one
 * shot (impossible here), epoll_wait sleeps for a short bounded slice and
 * returns 0 ("nothing ready yet") slightly before the caller's requested
 * timeout when nothing is ready, actually yielding the CPU via
 * process_sleep_current_ms()+request_switch in the meantime. This is
 * safe for any well-behaved event loop - including Chromium's - because
 * real epoll_wait() can already return early due to EINTR and all
 * production callers already loop on their own deadline rather than
 * trusting a single call to sleep the exact requested duration.
 *
 * That slice is a *ceiling*, not a fixed cost: the sleep is registered with
 * Core/syscall/Poll_Wait.h, so anything that makes an fd ready cuts it short
 * immediately. Without that the slice was a hard latency floor under every
 * readiness event in the system and X11 round trips cost ~16 ms each no
 * matter how fast the machine was.
 */

/*
 * One epoll instance per thread that runs a message loop, and Chromium has
 * far more than sixteen of those once it is not being told to switch its
 * subsystems off: with the first-run flow, Sync, background networking and
 * the component updater all running, epoll_create1() started returning EMFILE
 * about six minutes in and the browser died on
 *   Check failed: epoll_.is_valid(). : Too many open files (24)
 * (message_pump_epoll.cc).
 *
 * The epfd numbering is 0x4000 + index and must stay below
 * EPOLL_EVENTFD_FD_BASE (0x5000), so the instance count has 4096 of headroom.
 *
 * An interest list is on the heap and doubles as it fills. It was an array of
 * 192, which is more than any one program watches for itself -- but wineserver
 * watches a request pipe for every thread of every Windows program, and the
 * Steam client with its Chromium is about 300 threads. epoll_ctl() then said
 * ENOMEM, on which wineserver gives epoll up for good and uses poll() on the
 * whole set. The limit that is left only bounds what a process can make the
 * kernel allocate; it is above what a process can have open (LXFD_MAX).
 */
#define EPOLL_MAX_INSTANCES   128
#define EPOLL_FIRST_ENTRIES   32u
#define EPOLL_MAX_ENTRIES     8192u
/* How many entries a readiness pass copies out of the list at a time. */
#define EPOLL_SCAN_BATCH      64u
/* eventfd is how Chromium signals between its threads; 32 is a handful of
 * WaitableEvents. */
#define EVENTFD_MAX_INSTANCES 128
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3

#define EPOLLIN      0x001u
#define EPOLLOUT     0x004u
#define EPOLLERR     0x008u
#define EPOLLHUP     0x010u
#define EPOLLET      (1u << 31)

/* Bounded slice a single epoll_wait() parks for when nothing is ready and
 * the caller allows blocking (timeout_ms != 0).
 *
 * This is a ceiling on an *idle* wait, not a latency floor. Anything that
 * makes an fd ready calls poll_wait_notify(), which ends the park on the
 * spot, so an event-driven program never pays the slice -- that was the
 * whole point of Poll_Wait.c. What an idle waiter does pay is a full
 * readiness rescan every time the slice expires, and the slices were so
 * short that they were the machine's dominant cost: profiling an idle
 * Chromium on QEMU showed 95% of every syscall it made was a wait
 * (epoll_wait 59%, ppoll 22%, poll 14%) -- roughly ten thousand parks a
 * second, each one scanning its whole fd set, being scheduled, taking a
 * timer interrupt and being scheduled again, for a system that had
 * nothing whatever to wait for.
 *
 * 4 ms keeps the rescan rate reasonable (250/s) while ensuring even
 * un-notified readiness sources (timerfd, signalfd - see
 * TODO_Performance_LinuxApps.md §8) add at most 4 ms of latency. This is
 * well within one 60 Hz frame (16.6 ms) and brings the worst-case
 * key-to-pixel path for un-notified sources down from ~16 ms to ~4 ms.
 *
 * It is the *base* slice: poll_wait_idle_slice() stretches a thread that
 * keeps waking up with nothing ready up to EPOLL_POLL_SLICE_MAX_MS (and the
 * wait path caps that at the nearest armed timerfd deadline, so stretching
 * cannot delay a timer). Everything that can notify still cuts the park
 * short on the spot; only the pure-idle rescan rate changes. */
#define EPOLL_POLL_SLICE_MS 4u
#define EPOLL_POLL_SLICE_MAX_MS 32u



#define EPOLL_EVENTFD_FD_BASE 0x5000
/* epoll descriptors themselves: 0x4000 + instance index. */
#define EPOLL_FD_BASE 0x4000
/* How deep an epoll may sit inside other epolls (Linux: EP_MAX_NESTS, 4).
 * Bounds the readiness recursion, which also makes a cycle harmless. */
#define EPOLL_MAX_NEST 4u

#define LINUX_EFD_SEMAPHORE 1u

typedef struct {
    int      fd;
    uint32_t events;
    uint64_t data;
    /* EPOLLET bookkeeping: the readiness mask last reported for this fd.
     * In edge-triggered mode an entry is only returned when it has ready
     * bits that were not set at the previous report (a rising edge); the
     * mask is cleared again once the fd stops being ready. Unused for
     * level-triggered entries. */
    uint32_t last_ready;
    /* ...and the fd's arrival counter as of that report, where it has one.
     *
     * A rising edge in the sampled readiness mask is not the same event Linux
     * arms an edge-triggered fd on. Linux arms on arrival; this poller only
     * sees the level, and a second arrival while the fd is already readable
     * does not change it. The X server registers its client sockets
     * edge-triggered, so one short read left 20 bytes of a Chromium request
     * queued in the kernel with no further edge ever reported and both
     * processes asleep -- the machine idle and the browser hung. Comparing
     * the arrival counter recovers the missing event.
     * See TODO_Chromium_LinuxABI.md section 10.-5. */
    uint32_t last_seq;
} epoll_entry_t;

/* `refs` counts the processes holding a descriptor for the instance. There
 * was no close at all before: every epoll_create1() leaked its slot for the
 * life of the system, which is what actually exhausted the table in a long
 * Chromium session (one instance per message-loop thread, and threads come
 * and go). A fork() that hands the descriptor to the child is a second
 * reference; the instance goes away with the last one. */
typedef struct {
    uint8_t       used;
    uint32_t      refs;
    int32_t       owner_pid;   /* process that created it (memory owner) */
    uint32_t      count;
    uint32_t      capacity;    /* of entries; 0 until the first one is added */
    epoll_entry_t *entries;    /* heap; order kept, removals only move entries
                                * to lower indices (epoll_check_once()) */
} epoll_instance_t;

typedef struct {
    uint8_t  used;
    uint32_t refs;
    uint64_t counter;
    int      flags;
    /* Writes so far: the arrival counter edge-triggered epoll compares
     * (epoll_fd_ready_seq()). */
    uint32_t write_seq;
} eventfd_instance_t;

static epoll_instance_t  g_epoll_instances[EPOLL_MAX_INSTANCES];
static eventfd_instance_t g_eventfd_instances[EVENTFD_MAX_INSTANCES];
static spinlock_t        g_epoll_lock;
static spinlock_t        g_eventfd_lock;
static int               g_epoll_initialized = 0;

extern uint32_t syscall_file_poll(int32_t fd, uint32_t events);
extern uint32_t syscall_socket_poll(int32_t fd, uint32_t events);
/* Declared in Syscall_File.h; spelled out here the same way the two above
 * are, since this file deliberately carries its own externs (see the note at
 * the top of the file about the fd tables' numeric ranges). */
extern bool syscall_timerfd_deadline_ms(int32_t fd, uint64_t *deadline_ms_out);
extern uint32_t syscall_file_ready_seq(int32_t fd);

static void epoll_ensure_init(void)
{
    if (!g_epoll_initialized) {
        spinlock_init(&g_epoll_lock);
        spinlock_init(&g_eventfd_lock);
        for (int i = 0; i < EPOLL_MAX_INSTANCES; ++i) {
            g_epoll_instances[i].used     = 0;
            g_epoll_instances[i].count    = 0;
            g_epoll_instances[i].capacity = 0;
            g_epoll_instances[i].entries  = NULL;
        }
        for (int i = 0; i < EVENTFD_MAX_INSTANCES; ++i) {
            g_eventfd_instances[i].used = 0;
        }
        g_epoll_initialized = 1;
    }
}

int32_t syscall_epoll_create(uint64_t flags)
{
    (void)flags;
    epoll_ensure_init();
    spinlock_lock(&g_epoll_lock);
    for (int i = 0; i < EPOLL_MAX_INSTANCES; ++i) {
        if (!g_epoll_instances[i].used) {
            g_epoll_instances[i].used  = 1;
            g_epoll_instances[i].refs  = 1;
            g_epoll_instances[i].owner_pid =
                process_memory_owner_pid_of(process_get_current_pid());
            g_epoll_instances[i].count = 0;
            spinlock_unlock(&g_epoll_lock);
            return (int32_t)(0x4000 + i);
        }
    }
    spinlock_unlock(&g_epoll_lock);
    return -24;
}

int syscall_epoll_is_valid(int32_t epfd)
{
    int idx = epfd - 0x4000;
    if (idx < 0 || idx >= EPOLL_MAX_INSTANCES) return 0;
    epoll_ensure_init();
    spinlock_lock(&g_epoll_lock);
    int used = g_epoll_instances[idx].used;
    spinlock_unlock(&g_epoll_lock);
    return used;
}

/* One more process holds this epoll descriptor (fork). */
void syscall_epoll_addref(int32_t epfd)
{
    int idx = epfd - 0x4000;
    if (idx < 0 || idx >= EPOLL_MAX_INSTANCES) return;
    epoll_ensure_init();
    spinlock_lock(&g_epoll_lock);
    if (g_epoll_instances[idx].used) ++g_epoll_instances[idx].refs;
    spinlock_unlock(&g_epoll_lock);
}

/* close(2) of an epoll descriptor: drop one reference, free on the last. */
int32_t syscall_epoll_close(int32_t epfd)
{
    int idx = epfd - 0x4000;
    if (idx < 0 || idx >= EPOLL_MAX_INSTANCES) return -9;
    epoll_ensure_init();
    spinlock_lock(&g_epoll_lock);
    epoll_instance_t *inst = &g_epoll_instances[idx];
    if (!inst->used) {
        spinlock_unlock(&g_epoll_lock);
        return -9;
    }
    epoll_entry_t *entries = NULL;
    if (inst->refs > 1u) {
        --inst->refs;
    } else {
        entries = inst->entries;
        inst->used = 0;
        inst->refs = 0;
        inst->count = 0;
        inst->capacity = 0;
        inst->entries = NULL;
    }
    spinlock_unlock(&g_epoll_lock);
    if (entries != NULL) {
        free(entries);
    }
    return 0;
}

/* A process has closed its last descriptor for `fd`: take it out of that
 * process's interest lists.
 * Linux does this implicitly when the open file description goes away. Here
 * descriptor numbers are recycled, so a stale entry would go on to watch
 * whatever object is handed that number next. */
void syscall_epoll_forget_fd_for(int32_t fd, int32_t owner_pid)
{
    epoll_ensure_init();
    spinlock_lock(&g_epoll_lock);
    for (int i = 0; i < EPOLL_MAX_INSTANCES; ++i) {
        epoll_instance_t *inst = &g_epoll_instances[i];
        if (!inst->used) continue;
        /* Only the closing process's own interest lists: another process
         * that still holds the object is still legitimately watching it. */
        if (inst->owner_pid != owner_pid) continue;
        uint32_t w = 0;
        for (uint32_t r = 0; r < inst->count; ++r) {
            if (inst->entries[r].fd == fd) continue;
            if (w != r) inst->entries[w] = inst->entries[r];
            ++w;
        }
        inst->count = w;
    }
    spinlock_unlock(&g_epoll_lock);
}

static epoll_instance_t *epoll_lookup(int32_t epfd)
{
    int idx = epfd - 0x4000;
    if (idx < 0 || idx >= EPOLL_MAX_INSTANCES) return NULL;
    return g_epoll_instances[idx].used ? &g_epoll_instances[idx] : NULL;
}

static uint32_t epoll_fd_ready_seq(int32_t fd);

static int epoll_fd_is_epoll(int32_t fd)
{
    return fd >= EPOLL_FD_BASE && fd < EPOLL_FD_BASE + EPOLL_MAX_INSTANCES;
}

/* Could `fd` ever name something one of the fd tables owns?
 *
 * epoll_ctl() on Linux rejects a bad fd with EBADF; this accepted anything.
 * That mattered because epoll_poll_fd() answers EPOLLERR for an fd it cannot
 * place, and EPOLLERR is always reported -- so one junk entry made
 * epoll_wait() return an event immediately, forever. Xorg's dbus-core module
 * does exactly this: its bus connection fails, it hands the failed call's
 * negative return to SetNotifyFd() as an fd, and the X server then spun a
 * whole CPU re-entering epoll_wait and starved every client on the machine
 * (Chromium among them). See TODO_Chromium_LinuxABI.md section 10.-5. */
static int epoll_fd_is_addressable(int32_t fd)
{
    if (fd < 0) {
        return 0;
    }
    if (fd < (int32_t)OS_CONFIG_FILE_MAX_FD) {
        return 1;
    }
    if (syscall_socket_fd_in_range(fd)) {
        return 1;
    }
    if (fd >= EPOLL_EVENTFD_FD_BASE &&
        fd < EPOLL_EVENTFD_FD_BASE + EVENTFD_MAX_INSTANCES) {
        return 1;
    }
    /* Another epoll (nested epoll; see epoll_nested_poll()). The caller holds
     * g_epoll_lock. */
    if (epoll_fd_is_epoll(fd)) {
        return g_epoll_instances[fd - EPOLL_FD_BASE].used != 0u;
    }
    return unix_socket_fd_in_range(fd);
}

/* Room for one more entry in epfd's interest list. The heap is not called with
 * g_epoll_lock held, so the caller starts over afterwards: the instance may
 * have changed in between, which the next round finds out. */
static int32_t epoll_grow(int32_t epfd, uint32_t full_capacity)
{
    if (full_capacity >= EPOLL_MAX_ENTRIES) {
        return -28; /* ENOSPC, as for Linux's max_user_watches */
    }
    const uint32_t capacity = full_capacity == 0u ? EPOLL_FIRST_ENTRIES
                                                  : full_capacity * 2u;
    epoll_entry_t *grown = malloc(capacity * sizeof(*grown));
    if (grown == NULL) {
        return -12; /* ENOMEM */
    }
    epoll_entry_t *unused = grown;
    spinlock_lock(&g_epoll_lock);
    epoll_instance_t *inst = epoll_lookup(epfd);
    if (inst != NULL && inst->capacity == full_capacity) {
        if (inst->count != 0u) {
            memcpy(grown, inst->entries, inst->count * sizeof(*grown));
        }
        unused = inst->entries;
        inst->entries = grown;
        inst->capacity = capacity;
    }
    spinlock_unlock(&g_epoll_lock);
    if (unused != NULL) {
        free(unused);
    }
    return 0;
}

int32_t syscall_epoll_ctl(int32_t epfd, int32_t op, int32_t fd,
                          const epoll_event_t *event)
{
    epoll_ensure_init();
again:
    spinlock_lock(&g_epoll_lock);
    epoll_instance_t *inst = epoll_lookup(epfd);
    if (!inst) {
        spinlock_unlock(&g_epoll_lock);
        return -9;
    }

    if (!epoll_fd_is_addressable(fd)) {
        spinlock_unlock(&g_epoll_lock);
        return -9; /* EBADF */
    }
    if (fd == epfd) {
        spinlock_unlock(&g_epoll_lock);
        return -22; /* EINVAL: an epoll cannot watch itself */
    }

    uint32_t found = inst->count;
    for (uint32_t i = 0; i < inst->count; ++i) {
        if (inst->entries[i].fd == fd) {
            found = i;
            break;
        }
    }

    if (op == EPOLL_CTL_ADD) {
        if (found != inst->count) {
            spinlock_unlock(&g_epoll_lock);
            return -17; /* EEXIST */
        }
        if (inst->count >= inst->capacity) {
            const uint32_t full = inst->capacity;
            spinlock_unlock(&g_epoll_lock);
            const int32_t rc = epoll_grow(epfd, full);
            if (rc != 0) {
                return rc;
            }
            goto again;
        }
        epoll_entry_t *e = &inst->entries[inst->count++];
        e->fd     = fd;
        e->events = event ? event->events : (EPOLLIN | EPOLLOUT);
        e->data   = event ? event->data : 0;
        e->last_ready = 0u;
        e->last_seq   = epoll_fd_ready_seq(fd);
    } else if (op == EPOLL_CTL_DEL) {
        if (found == inst->count) {
            spinlock_unlock(&g_epoll_lock);
            return -2; /* ENOENT */
        }
        inst->entries[found] = inst->entries[--inst->count];
    } else if (op == EPOLL_CTL_MOD) {
        if (found == inst->count) {
            spinlock_unlock(&g_epoll_lock);
            return -2; /* ENOENT */
        }
        inst->entries[found].events =
            event ? event->events : (EPOLLIN | EPOLLOUT);
        inst->entries[found].data = event ? event->data : 0;
        inst->entries[found].last_ready = 0u; /* re-arm the edge */
        inst->entries[found].last_seq = epoll_fd_ready_seq(fd);
    } else {
        spinlock_unlock(&g_epoll_lock);
        return -22; /* EINVAL */
    }

    spinlock_unlock(&g_epoll_lock);
    return 0;
}

/* EPOLLIN/EPOLLOUT readiness for an eventfd; caller already range-checked
 * `fd` against EPOLL_EVENTFD_FD_BASE..+EVENTFD_MAX_INSTANCES. */
static uint32_t eventfd_poll_locked(int32_t fd, uint32_t requested)
{
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    spinlock_lock(&g_eventfd_lock);
    eventfd_instance_t *e = &g_eventfd_instances[idx];
    uint32_t ready = 0;
    if (e->used) {
        if ((requested & EPOLLIN) != 0u && e->counter != 0u) ready |= EPOLLIN;
        /* Writes saturate rather than block (see syscall_eventfd_write),
         * so an eventfd is always writable in this implementation. */
        if ((requested & EPOLLOUT) != 0u) ready |= EPOLLOUT;
    } else {
        ready = EPOLLERR;
    }
    spinlock_unlock(&g_eventfd_lock);
    return ready;
}

/* Dispatches a readiness check to whichever fd-table `fd` actually lives
 * in (regular/pipe/timerfd/memfd/signalfd, socket, or eventfd - these are
 * disjoint numeric ranges, see kernel/config.h's OS_CONFIG_FILE_MAX_FD
 * comment. */
/* The fd's arrival counter, or 0 for a kind of fd that does not keep one.
 * An fd with no counter keeps the pre-existing level-transition behaviour:
 * its seq never changes, so it never forces an edge on its own. */
static uint32_t epoll_fd_ready_seq(int32_t fd)
{
    if (unix_socket_fd_in_range(fd)) {
        return unix_socket_rx_seq(fd);
    }
    /* TCP/UDP: the same gap, on the network side. tokio reads until a short
     * read and then waits for an edge; a segment that came in before the
     * next epoll_wait() kept the socket readable, so no edge was ever seen
     * and an HTTPS download stalled half-way (Discord's installer). */
    if (syscall_socket_fd_in_range(fd)) {
        return syscall_socket_event_seq(fd);
    }
    /* eventfd: every write is an event. mio (tokio) registers its waker
     * eventfd EPOLLIN|EPOLLET and never reads it back down, so the counter
     * stays non-zero after the first wake and the level never drops again:
     * every later wake was lost, and the runtime's I/O thread slept until
     * its next timer. The Discord installer sat at "Checking for updates..."
     * for 90 s (its request timeout) after each response. */
    if (fd >= EPOLL_EVENTFD_FD_BASE &&
        fd < EPOLL_EVENTFD_FD_BASE + EVENTFD_MAX_INSTANCES) {
        spinlock_lock(&g_eventfd_lock);
        const eventfd_instance_t *e =
            &g_eventfd_instances[fd - EPOLL_EVENTFD_FD_BASE];
        uint32_t seq = e->used ? e->write_seq : 0u;
        spinlock_unlock(&g_eventfd_lock);
        return seq;
    }
    /* Pipes: the same, for a self-pipe woken more often than it is read. */
    if (fd >= 0 && fd < (int32_t)OS_CONFIG_FILE_MAX_FD) {
        return syscall_file_ready_seq(fd);
    }
    return 0u;
}

static uint32_t epoll_poll_fd_at(int32_t fd, uint32_t requested,
                                 uint32_t depth);

/* Readiness of an epoll descriptor that is itself registered in an epoll (or
 * passed to poll()): readable when an epoll_wait() on it would return
 * something right now.
 *
 * Electron needs this. Its embed thread (NodeBindingsLinux::PollEvents)
 * sleeps in epoll_wait(maxevents 1) on an epoll of its own, whose only member
 * is libuv's backend epoll; when that wakes, it hands the main thread a
 * uv_run(). epoll_ctl() refused the inner epoll with EBADF, so the outer set
 * stayed empty: libuv work in a renderer (fs, child processes, async
 * handles) ran only when a libuv timer happened to expire, and the embed
 * thread never woke at all with no timer armed. Discord's main window then
 * built its login page in the DOM and froze: shutting the bindings down
 * wrote libuv's async eventfd and joined the embed thread, which slept on.
 *
 * A peek: the inner set's edge-trigger bookkeeping belongs to whoever waits
 * on the inner epoll, so it is computed the same way but not recorded.
 * Entries are copied out one at a time instead of snapshotted as
 * epoll_check_once() does, to keep the stack small at each nesting level.
 * The wakeup needs nothing extra: every waiter parks in the global
 * poll_wait set, so the notify that makes an inner member ready also wakes
 * the outer waiter, which rescans through here. */
static uint32_t epoll_nested_poll(int32_t epfd, uint32_t requested,
                                  uint32_t depth)
{
    if ((requested & EPOLLIN) == 0u || depth >= EPOLL_MAX_NEST) {
        return 0u;
    }
    for (uint32_t i = 0;; ++i) {
        spinlock_lock(&g_epoll_lock);
        epoll_instance_t *inst = epoll_lookup(epfd);
        if (inst == NULL || i >= inst->count) {
            spinlock_unlock(&g_epoll_lock);
            return 0u;
        }
        epoll_entry_t e = inst->entries[i];
        spinlock_unlock(&g_epoll_lock);

        uint32_t want = e.events & (EPOLLIN | EPOLLOUT);
        if (want == 0u) {
            want = EPOLLIN | EPOLLOUT;
        }
        uint32_t ready = epoll_poll_fd_at(e.fd, want, depth + 1u) &
                         (e.events | EPOLLERR | EPOLLHUP);
        if ((e.events & EPOLLET) != 0u) {
            uint32_t seq = epoll_fd_ready_seq(e.fd);
            uint32_t since_report = (seq != e.last_seq) ? ready : 0u;
            ready = (ready & ~e.last_ready) | since_report |
                    (ready & (EPOLLERR | EPOLLHUP));
        }
        if (ready != 0u) {
            return EPOLLIN;
        }
    }
}

static uint32_t epoll_poll_fd(int32_t fd, uint32_t requested)
{
    return epoll_poll_fd_at(fd, requested, 0u);
}

static uint32_t epoll_poll_fd_at(int32_t fd, uint32_t requested,
                                 uint32_t depth)
{
    /* Sockets first: their low ranges (inet 512..767, AF_UNIX 768..1023) sit
     * inside the file table's numeric span (files are 0..511 and
     * 1024..OS_CONFIG_FILE_MAX_FD-1). */
    if (unix_socket_fd_in_range(fd)) {
        return unix_socket_poll(fd, requested);
    }
    if (syscall_socket_fd_in_range(fd)) {
        return syscall_socket_poll(fd, requested);
    }
    if (fd >= 0 && fd < (int32_t)OS_CONFIG_FILE_MAX_FD) {
        return syscall_file_poll(fd, requested);
    }
    if (fd >= EPOLL_EVENTFD_FD_BASE &&
        fd < EPOLL_EVENTFD_FD_BASE + EVENTFD_MAX_INSTANCES) {
        return eventfd_poll_locked(fd, requested);
    }
    if (epoll_fd_is_epoll(fd)) {
        /* A closed inner epoll is dropped from its holder's sets on close
         * (syscall_epoll_forget_fd_for()); one that is gone anyway reports
         * nothing rather than an EPOLLERR that would never clear. */
        return epoll_nested_poll(fd, requested, depth);
    }
    if (unix_socket_fd_in_range(fd)) {
        return unix_socket_poll(fd, requested);
    }
    return EPOLLERR;
}

/* Public one-shot readiness probe for a single fd, used by the Linux
 * compat layer's poll(2)/ppoll(2). `events`/return use the EPOLL* bit
 * values, which are numerically identical to the POLL* ones
 * (IN=0x1, OUT=0x4, ERR=0x8, HUP=0x10). Never blocks. */
uint32_t syscall_poll_one_fd(int32_t fd, uint32_t events)
{
    epoll_ensure_init();
    return epoll_poll_fd(fd, events);
}

/* One non-blocking readiness pass over every fd registered on `epfd`.
 * Returns the number of ready entries written to `events` (capped at
 * maxevents), or <0 on error.
 *
 * When `timerfd_deadline_out` is not NULL it receives the earliest armed
 * timerfd deadline among the registered fds, or 0 when there is none. The
 * caller needs it to cap its park: a timerfd goes ready on the clock, not on
 * a poll_wait_notify(), so a long idle sleep must end at that deadline. */
static int32_t epoll_check_once(int32_t epfd, epoll_event_t *events,
                                int32_t maxevents,
                                uint64_t *timerfd_deadline_out)
{
    if (timerfd_deadline_out != NULL) {
        *timerfd_deadline_out = 0u;
    }
    spinlock_lock(&g_epoll_lock);
    epoll_instance_t *inst = epoll_lookup(epfd);
    if (!inst) {
        spinlock_unlock(&g_epoll_lock);
        return -9;
    }
    spinlock_unlock(&g_epoll_lock);

    int32_t n = 0;
    uint64_t nearest_timerfd = 0u;

    /* Copy a batch out under the lock, then poll each fd without it --
     * syscall_file_poll()/syscall_socket_poll() take their own locks and must
     * not be called while holding this one.
     *
     * Another thread may change the list between two batches. Removals only
     * move entries to lower indices and additions go to the end, so no entry
     * is seen twice; one that moved below `base` is missed by this pass, and
     * the epoll_ctl()/close() that did it is as good as simultaneous with the
     * wait: the next pass has it. */
    for (uint32_t base = 0; n < maxevents;) {
        epoll_entry_t snapshot[EPOLL_SCAN_BATCH];
        uint32_t      et_ready[EPOLL_SCAN_BATCH];
        uint32_t      et_seq[EPOLL_SCAN_BATCH];
        uint64_t      et_mask = 0u;     /* entries whose edge state to record */

        spinlock_lock(&g_epoll_lock);
        inst = epoll_lookup(epfd);
        uint32_t count = 0u;
        if (inst != NULL && base < inst->count) {
            count = inst->count - base;
            if (count > EPOLL_SCAN_BATCH) {
                count = EPOLL_SCAN_BATCH;
            }
            memcpy(snapshot, inst->entries + base, count * sizeof(snapshot[0]));
        }
        spinlock_unlock(&g_epoll_lock);
        if (count == 0u) {
            break;
        }

        for (uint32_t i = 0; i < count && n < maxevents; ++i) {
            if (timerfd_deadline_out != NULL) {
                uint64_t deadline = 0u;
                if (syscall_timerfd_deadline_ms(snapshot[i].fd, &deadline) &&
                    (nearest_timerfd == 0u || deadline < nearest_timerfd)) {
                    nearest_timerfd = deadline;
                }
            }
            uint32_t requested = snapshot[i].events & (EPOLLIN | EPOLLOUT);
            if (requested == 0u) {
                requested = EPOLLIN | EPOLLOUT; /* Always watch for errors/hup. */
            }
            uint32_t ready = epoll_poll_fd(snapshot[i].fd, requested);
            ready &= (snapshot[i].events | EPOLLERR | EPOLLHUP);

            uint32_t deliver = ready;
            if ((snapshot[i].events & EPOLLET) != 0u) {
                /* Edge-triggered: surface bits that were not ready at the
                 * previous report, plus everything still ready if something
                 * has arrived since -- that arrival is the edge, and the level
                 * alone cannot show it. EPOLLERR/EPOLLHUP are always surfaced
                 * (Linux delivers them regardless; over-notification is safe
                 * for a correct drain-until-EAGAIN consumer). Record both, so
                 * the fd must go quiet, or take a fresh arrival, before it can
                 * edge again. */
                uint32_t seq = epoll_fd_ready_seq(snapshot[i].fd);
                uint32_t since_report = (seq != snapshot[i].last_seq) ? ready : 0u;
                deliver = (ready & ~snapshot[i].last_ready) | since_report |
                          (ready & (EPOLLERR | EPOLLHUP));
                et_ready[i] = ready;
                et_seq[i]   = seq;
                et_mask    |= 1ULL << i;
            }

            if (deliver != 0u) {
                events[n].events = deliver;
                events[n].data   = snapshot[i].data;
                ++n;
            }
        }

        if (et_mask != 0u) {
            spinlock_lock(&g_epoll_lock);
            inst = epoll_lookup(epfd);
            for (uint32_t i = 0; inst != NULL && i < count; ++i) {
                if ((et_mask & (1ULL << i)) == 0u) {
                    continue;
                }
                /* Where it was, unless the list changed meanwhile. */
                uint32_t j = base + i;
                if (j >= inst->count || inst->entries[j].fd != snapshot[i].fd) {
                    for (j = 0; j < inst->count; ++j) {
                        if (inst->entries[j].fd == snapshot[i].fd) break;
                    }
                }
                if (j < inst->count) {
                    inst->entries[j].last_ready = et_ready[i];
                    inst->entries[j].last_seq   = et_seq[i];
                }
            }
            spinlock_unlock(&g_epoll_lock);
        }
        base += count;
    }

    if (timerfd_deadline_out != NULL) {
        *timerfd_deadline_out = nearest_timerfd;
    }
    return n;
}

int32_t syscall_epoll_wait(int32_t epfd, epoll_event_t *events,
                           int32_t maxevents, int32_t timeout_ms)
{
    int should_switch = 0;
    return syscall_epoll_wait_ex(epfd, events, maxevents, timeout_ms,
                                 &should_switch);
}

int32_t syscall_epoll_wait_ex(int32_t epfd, epoll_event_t *events,
                              int32_t maxevents, int32_t timeout_ms,
                              int *should_switch_out)
{
    epoll_ensure_init();
    *should_switch_out = 0;

    if (!events || maxevents <= 0) {
        return -22;
    }

    /* Taken before the readiness scan so a wakeup that lands during the scan
     * is not lost -- see Poll_Wait.h. */
    uint64_t generation = poll_wait_generation();

    uint64_t timerfd_deadline = 0u;
    int32_t n = epoll_check_once(epfd, events, maxevents, &timerfd_deadline);
    if (n != 0) {
        if (n > 0) {
            /* Work to do: this thread is not idle, so its next park goes back
             * to the base slice. */
            poll_wait_idle_reset();
        }
        return n; /* Ready (n>0) or an error (n<0): return immediately. */
    }
    if (timeout_ms == 0) {
        return 0; /* Pure poll: caller asked to never block. */
    }

    /* Stretches (4 -> 32 ms) while consecutive waits expire with nothing
     * ready; anything that becomes ready still ends the park immediately
     * through poll_wait_notify(). */
    uint32_t slice_ms = poll_wait_idle_slice(EPOLL_POLL_SLICE_MS,
                                             EPOLL_POLL_SLICE_MAX_MS);
    if (timeout_ms > 0 && (uint32_t)timeout_ms < slice_ms) {
        slice_ms = (uint32_t)timeout_ms;
    }
    /* An armed timerfd in this set fires on the clock alone - nothing calls
     * poll_wait_notify() for it - so the park must not run past its
     * deadline. (One that is already due was reported ready by the scan
     * above.) Clamp to 1 ms so a deadline that passes between the scan and
     * here cannot turn into a zero-length park + rescan spin. */
    if (timerfd_deadline != 0u) {
        uint64_t now_ms = timer_monotonic_ns() / 1000000ULL;
        if (timerfd_deadline > now_ms) {
            uint64_t wait_ms = timerfd_deadline - now_ms;
            if (wait_ms < (uint64_t)slice_ms) {
                slice_ms = wait_ms < 1u ? 1u : (uint32_t)wait_ms;
            }
        }
    }
    if (poll_wait_park(generation, slice_ms) != 0) {
        *should_switch_out = 1;
    }
    return 0;
}

int32_t syscall_eventfd(uint64_t initval, uint64_t flags)
{
    epoll_ensure_init();
    spinlock_lock(&g_eventfd_lock);
    for (int i = 0; i < EVENTFD_MAX_INSTANCES; ++i) {
        if (!g_eventfd_instances[i].used) {
            g_eventfd_instances[i].used    = 1;
            g_eventfd_instances[i].refs    = 1;
            g_eventfd_instances[i].counter = initval;
            g_eventfd_instances[i].flags   = (int)flags;
            spinlock_unlock(&g_eventfd_lock);
            return (int32_t)(EPOLL_EVENTFD_FD_BASE + i);
        }
    }
    spinlock_unlock(&g_eventfd_lock);
    return -24;
}

int syscall_eventfd_is_valid(int32_t fd)
{
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return 0;
    spinlock_lock(&g_eventfd_lock);
    int used = g_eventfd_instances[idx].used;
    spinlock_unlock(&g_eventfd_lock);
    return used;
}

int64_t syscall_eventfd_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    if (len < 8u || buffer == NULL) return -22; /* EINVAL */
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return -9; /* EBADF */

    spinlock_lock(&g_eventfd_lock);
    eventfd_instance_t *e = &g_eventfd_instances[idx];
    if (!e->used) {
        spinlock_unlock(&g_eventfd_lock);
        return -9;
    }
    if (e->counter == 0u) {
        spinlock_unlock(&g_eventfd_lock);
        /* Real Linux would block here (or EAGAIN if O_NONBLOCK); this
         * implementation only supports the non-blocking style (see
         * header comment) since Chromium/glibc always pair eventfd with
         * epoll and only read after epoll reports EPOLLIN. */
        return -11; /* EAGAIN */
    }
    uint64_t value;
    if ((e->flags & (int)LINUX_EFD_SEMAPHORE) != 0) {
        value = 1u;
        e->counter -= 1u;
    } else {
        value = e->counter;
        e->counter = 0u;
    }
    spinlock_unlock(&g_eventfd_lock);

    memcpy(buffer, &value, sizeof(value));
    return (int64_t)sizeof(value);
}

int64_t syscall_eventfd_write(int32_t fd, const uint8_t *buffer, uint64_t len)
{
    if (len < 8u || buffer == NULL) return -22;
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return -9;

    uint64_t value;
    memcpy(&value, buffer, sizeof(value));
    if (value == 0xFFFFFFFFFFFFFFFFULL) return -22; /* Linux disallows this. */

    spinlock_lock(&g_eventfd_lock);
    eventfd_instance_t *e = &g_eventfd_instances[idx];
    if (!e->used) {
        spinlock_unlock(&g_eventfd_lock);
        return -9;
    }
    uint64_t new_counter = e->counter + value;
    if (new_counter < e->counter) {
        /* Would overflow: real Linux blocks the writer until there is
         * room. Saturate instead of blocking (see header comment on why
         * this kernel cannot suspend mid-syscall); a wraparound this
         * large in practice means something is already very wrong. */
        new_counter = 0xFFFFFFFFFFFFFFFEULL;
    }
    e->counter = new_counter;
    ++e->write_seq;
    spinlock_unlock(&g_eventfd_lock);
    /* An eventfd write is the entire point of an eventfd: it exists to break
     * somebody out of an epoll_wait(). */
    poll_wait_notify();
    return (int64_t)sizeof(value);
}

int32_t syscall_eventfd_close(int32_t fd)
{
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return -9;
    spinlock_lock(&g_eventfd_lock);
    if (g_eventfd_instances[idx].refs > 1u) {
        --g_eventfd_instances[idx].refs;
    } else {
        g_eventfd_instances[idx].used = 0;
        g_eventfd_instances[idx].refs = 0;
    }
    spinlock_unlock(&g_eventfd_lock);
    return 0;
}

/* One more process holds this eventfd (fork). */
void syscall_eventfd_addref(int32_t fd)
{
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return;
    spinlock_lock(&g_eventfd_lock);
    if (g_eventfd_instances[idx].used) ++g_eventfd_instances[idx].refs;
    spinlock_unlock(&g_eventfd_lock);
}
