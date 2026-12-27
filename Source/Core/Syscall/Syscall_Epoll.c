#include "Core/Usercopy/Usercopy.h"
#include "Syscall.h"
#include "Syscall_Epoll.h"
#include "Kernel/Config.h"
#include "Kernel/Status.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Poll_Wait.h"
#include "IPC/UnixSocket.h"
#include "Syscall_Socket.h"
#include "Interfaces/HAL_CPU.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EPOLL_MAX_INSTANCES   128
#define EPOLL_FIRST_ENTRIES   32u
#define EPOLL_MAX_ENTRIES     8192u

#define EPOLL_SCAN_BATCH      64u

#define EVENTFD_MAX_INSTANCES 128
#define EVENTFD_COUNTER_MAX (UINT64_MAX - 1u)
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3

#define EPOLLIN      0x001u
#define EPOLLOUT     0x004u
#define EPOLLERR     0x008u
#define EPOLLHUP     0x010u
#define EPOLLET      (1u << 31)

#define EPOLL_POLL_SLICE_MS 4u
#define EPOLL_POLL_SLICE_MAX_MS 32u

#define EPOLL_EVENTFD_FD_BASE 0x5000

#define EPOLL_FD_BASE 0x4000

#define EPOLL_MAX_NEST 4u

#define LINUX_EFD_SEMAPHORE 1u
#define LINUX_EFD_NONBLOCK  0x800u

typedef struct {
    int      fd;
    int32_t  name;
    uint32_t events;
    uint64_t data;

    uint32_t last_ready;

    uint32_t last_seq;
} epoll_entry_t;

typedef struct {
    uint8_t       used;
    uint32_t      refs;
    int32_t       owner_pid;
    uint32_t      count;
    uint32_t      capacity;
    epoll_entry_t *entries;

} epoll_instance_t;

typedef struct {
    uint8_t  used;
    uint32_t refs;
    uint64_t counter;
    int      flags;

    uint32_t write_seq;
} eventfd_instance_t;

static epoll_instance_t  g_epoll_instances[EPOLL_MAX_INSTANCES];
static eventfd_instance_t g_eventfd_instances[EVENTFD_MAX_INSTANCES];
static spinlock_t        g_epoll_lock;
static spinlock_t        g_eventfd_lock;
static int               g_epoll_initialized = 0;

extern uint32_t syscall_file_poll(int32_t fd, uint32_t events);
extern uint32_t syscall_socket_poll(int32_t fd, uint32_t events);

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

void syscall_epoll_addref(int32_t epfd)
{
    int idx = epfd - 0x4000;
    if (idx < 0 || idx >= EPOLL_MAX_INSTANCES) return;
    epoll_ensure_init();
    spinlock_lock(&g_epoll_lock);
    if (g_epoll_instances[idx].used) ++g_epoll_instances[idx].refs;
    spinlock_unlock(&g_epoll_lock);
}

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

void syscall_epoll_forget_fd_for(int32_t fd, int32_t owner_pid)
{
    epoll_ensure_init();
    spinlock_lock(&g_epoll_lock);
    for (int i = 0; i < EPOLL_MAX_INSTANCES; ++i) {
        epoll_instance_t *inst = &g_epoll_instances[i];
        if (!inst->used) continue;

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

    if (epoll_fd_is_epoll(fd)) {
        return g_epoll_instances[fd - EPOLL_FD_BASE].used != 0u;
    }
    return unix_socket_fd_in_range(fd);
}

static int32_t epoll_grow(int32_t epfd, uint32_t full_capacity)
{
    if (full_capacity >= EPOLL_MAX_ENTRIES) {
        return -28;
    }
    const uint32_t capacity = full_capacity == 0u ? EPOLL_FIRST_ENTRIES
                                                  : full_capacity * 2u;
    epoll_entry_t *grown = malloc(capacity * sizeof(*grown));
    if (grown == NULL) {
        return -12;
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

int32_t syscall_epoll_ctl(int32_t epfd, int32_t op, int32_t fd, int32_t name,
                          const epoll_event_t *event)
{
    epoll_ensure_init();
    epoll_event_t wanted = { .events = EPOLLIN | EPOLLOUT };
    if (event != NULL && op != EPOLL_CTL_DEL &&
        copy_from_user(&wanted, event, sizeof(wanted)) != 0u) {
        return -14;
    }
again:
    spinlock_lock(&g_epoll_lock);
    epoll_instance_t *inst = epoll_lookup(epfd);
    if (!inst) {
        spinlock_unlock(&g_epoll_lock);
        return -9;
    }

    if (!epoll_fd_is_addressable(fd)) {
        spinlock_unlock(&g_epoll_lock);
        return -9;
    }
    if (fd == epfd) {
        spinlock_unlock(&g_epoll_lock);
        return -22;
    }

    uint32_t found = inst->count;
    for (uint32_t i = 0; i < inst->count; ++i) {
        if (inst->entries[i].fd == fd && inst->entries[i].name == name) {
            found = i;
            break;
        }
    }

    if (op == EPOLL_CTL_ADD) {
        if (found != inst->count) {
            spinlock_unlock(&g_epoll_lock);
            return -17;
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
        e->name   = name;
        e->events = wanted.events;
        e->data   = wanted.data;
        e->last_ready = 0u;
        e->last_seq   = epoll_fd_ready_seq(fd);
    } else if (op == EPOLL_CTL_DEL) {
        if (found == inst->count) {
            spinlock_unlock(&g_epoll_lock);
            return -2;
        }
        inst->entries[found] = inst->entries[--inst->count];
    } else if (op == EPOLL_CTL_MOD) {
        if (found == inst->count) {
            spinlock_unlock(&g_epoll_lock);
            return -2;
        }
        inst->entries[found].events = wanted.events;
        inst->entries[found].data = wanted.data;
        inst->entries[found].last_ready = 0u;
        inst->entries[found].last_seq = epoll_fd_ready_seq(fd);
    } else {
        spinlock_unlock(&g_epoll_lock);
        return -22;
    }

    spinlock_unlock(&g_epoll_lock);
    return 0;
}

static uint32_t eventfd_poll_locked(int32_t fd, uint32_t requested)
{
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    spinlock_lock(&g_eventfd_lock);
    eventfd_instance_t *e = &g_eventfd_instances[idx];
    uint32_t ready = 0;
    if (e->used) {
        if ((requested & EPOLLIN) != 0u && e->counter != 0u) ready |= EPOLLIN;

        if ((requested & EPOLLOUT) != 0u && e->counter < EVENTFD_COUNTER_MAX) ready |= EPOLLOUT;
    } else {
        ready = EPOLLERR;
    }
    spinlock_unlock(&g_eventfd_lock);
    return ready;
}

static uint32_t epoll_fd_ready_seq(int32_t fd)
{
    if (unix_socket_fd_in_range(fd)) {
        return unix_socket_rx_seq(fd);
    }

    if (syscall_socket_fd_in_range(fd)) {
        return syscall_socket_event_seq(fd);
    }

    if (fd >= EPOLL_EVENTFD_FD_BASE &&
        fd < EPOLL_EVENTFD_FD_BASE + EVENTFD_MAX_INSTANCES) {
        spinlock_lock(&g_eventfd_lock);
        const eventfd_instance_t *e =
            &g_eventfd_instances[fd - EPOLL_EVENTFD_FD_BASE];
        uint32_t seq = e->used ? e->write_seq : 0u;
        spinlock_unlock(&g_eventfd_lock);
        return seq;
    }

    if (fd >= 0 && fd < (int32_t)OS_CONFIG_FILE_MAX_FD) {
        return syscall_file_ready_seq(fd);
    }
    return 0u;
}

static uint32_t epoll_poll_fd_at(int32_t fd, uint32_t requested,
                                 uint32_t depth);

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

        return epoll_nested_poll(fd, requested, depth);
    }
    if (unix_socket_fd_in_range(fd)) {
        return unix_socket_poll(fd, requested);
    }
    return EPOLLERR;
}

uint32_t syscall_fd_ready_seq(int32_t fd)
{
    epoll_ensure_init();
    return epoll_fd_ready_seq(fd);
}

uint32_t syscall_poll_one_fd(int32_t fd, uint32_t events)
{
    epoll_ensure_init();
    return epoll_poll_fd(fd, events);
}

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

    for (uint32_t base = 0; n < maxevents;) {
        epoll_entry_t snapshot[EPOLL_SCAN_BATCH];
        uint32_t      et_ready[EPOLL_SCAN_BATCH];
        uint32_t      et_seq[EPOLL_SCAN_BATCH];
        uint64_t      et_mask = 0u;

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
                requested = EPOLLIN | EPOLLOUT;
            }
            uint32_t ready = epoll_poll_fd(snapshot[i].fd, requested);
            ready &= (snapshot[i].events | EPOLLERR | EPOLLHUP);

            uint32_t deliver = ready;
            if ((snapshot[i].events & EPOLLET) != 0u) {

                uint32_t seq = epoll_fd_ready_seq(snapshot[i].fd);
                uint32_t since_report = (seq != snapshot[i].last_seq) ? ready : 0u;
                deliver = (ready & ~snapshot[i].last_ready) | since_report |
                          (ready & (EPOLLERR | EPOLLHUP));
                et_ready[i] = ready;
                et_seq[i]   = seq;
                et_mask    |= 1ULL << i;
            }

            if (deliver != 0u) {
                epoll_event_t report = { .events = deliver };
                report.data = snapshot[i].data;
                if (copy_to_user(&events[n], &report, sizeof(report)) != 0u) {
                    return n != 0 ? n : -14;
                }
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

    uint64_t generation = poll_wait_generation();

    uint64_t timerfd_deadline = 0u;
    int32_t n = epoll_check_once(epfd, events, maxevents, &timerfd_deadline);
    if (n != 0) {
        if (n > 0) {

            poll_wait_idle_reset();
        }
        return n;
    }
    if (timeout_ms == 0) {
        return 0;
    }

    uint32_t slice_ms = poll_wait_idle_slice(EPOLL_POLL_SLICE_MS,
                                             EPOLL_POLL_SLICE_MAX_MS);
    if (timeout_ms > 0 && (uint32_t)timeout_ms < slice_ms) {
        slice_ms = (uint32_t)timeout_ms;
    }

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

int32_t syscall_eventfd_get_status_flags(int32_t fd)
{
    const int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return -9;
    spinlock_lock(&g_eventfd_lock);
    const eventfd_instance_t *e = &g_eventfd_instances[idx];
    const int waits = process_current_never_blocks() ? (int)LINUX_EFD_NONBLOCK : 0;
    const int32_t result = e->used ? (2 | waits | (e->flags & (int)LINUX_EFD_NONBLOCK)) : -9;
    spinlock_unlock(&g_eventfd_lock);
    return result;
}

int32_t syscall_eventfd_set_status_flags(int32_t fd, uint32_t flags)
{
    const int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return -9;
    int32_t result = -9;
    spinlock_lock(&g_eventfd_lock);
    eventfd_instance_t *e = &g_eventfd_instances[idx];
    if (e->used) {
        e->flags = (e->flags & ~(int)LINUX_EFD_NONBLOCK) | (int)(flags & LINUX_EFD_NONBLOCK);
        result = 0;
    }
    spinlock_unlock(&g_eventfd_lock);
    return result;
}

int64_t syscall_eventfd_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    if (len < 8u || buffer == NULL) return -22;
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return -9;

    spinlock_lock(&g_eventfd_lock);
    eventfd_instance_t *e = &g_eventfd_instances[idx];
    if (!e->used) {
        spinlock_unlock(&g_eventfd_lock);
        return -9;
    }
    if (e->counter == 0u) {
        spinlock_unlock(&g_eventfd_lock);

        return -11;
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
    if (value == 0xFFFFFFFFFFFFFFFFULL) return -22;

    spinlock_lock(&g_eventfd_lock);
    eventfd_instance_t *e = &g_eventfd_instances[idx];
    if (!e->used) {
        spinlock_unlock(&g_eventfd_lock);
        return -9;
    }
    if (value > EVENTFD_COUNTER_MAX - e->counter) {
        spinlock_unlock(&g_eventfd_lock);
        return -11;
    }
    e->counter += value;
    ++e->write_seq;
    spinlock_unlock(&g_eventfd_lock);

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

void syscall_eventfd_addref(int32_t fd)
{
    int idx = fd - EPOLL_EVENTFD_FD_BASE;
    if (idx < 0 || idx >= EVENTFD_MAX_INSTANCES) return;
    spinlock_lock(&g_eventfd_lock);
    if (g_eventfd_instances[idx].used) ++g_eventfd_instances[idx].refs;
    spinlock_unlock(&g_eventfd_lock);
}
