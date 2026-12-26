#include "Core/Process/ProcessTimers.h"

#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Timer/Timer.h"

#define TIMER_MAX          512u
#define TIMER_PER_PROCESS  64u
#define TIMER_FIRED_MAX    16u
#define TIMER_NOT_INTERVAL 0xFFu
#define SIGNAL_ALARM       14
#define SIGNAL_VIRTUAL     26
#define SIGNAL_PROFILE     27
#define ERROR_AGAIN        (-11)
#define ERROR_INVALID      (-22)

typedef struct {
    bool          used;
    uint8_t       interval_kind;
    timer_clock_t clock;
    int32_t       pid;
    int32_t       thread;
    int32_t       signum;
    int32_t       overrun;
    uint64_t      value;
    uint64_t      deadline_ns;
    uint64_t      interval_ns;
} timer_entry_t;

typedef struct {
    int32_t           target;
    int32_t           signum;
    bool              group;
    process_siginfo_t info;
} fired_t;

static timer_entry_t g_timers[TIMER_MAX];
static spinlock_t    g_timers_lock;
static uint32_t      g_timers_armed;

static uint64_t clock_now(const timer_entry_t *t, uint64_t monotonic_ns)
{
    switch (t->clock) {
        case TIMER_CLOCK_REALTIME:    return (uint64_t)clock_realtime_ns();
        case TIMER_CLOCK_PROCESS_CPU: return process_group_cpu_ns(t->pid);
        default:                      return monotonic_ns;
    }
}

static void arm(timer_entry_t *t, uint64_t deadline_ns, uint64_t interval_ns)
{
    const bool was = t->deadline_ns != 0u;
    const bool is = deadline_ns != 0u;
    t->deadline_ns = deadline_ns;
    t->interval_ns = interval_ns;
    if (is && !was) {
        (void)__atomic_add_fetch(&g_timers_armed, 1u, __ATOMIC_ACQ_REL);
    } else if (was && !is) {
        (void)__atomic_sub_fetch(&g_timers_armed, 1u, __ATOMIC_ACQ_REL);
    }
}

static process_timer_value_t remaining(const timer_entry_t *t, uint64_t now_ns)
{
    process_timer_value_t left = { .interval_ns = t->interval_ns };
    if (t->deadline_ns != 0u) {
        left.left_ns = t->deadline_ns > now_ns ? t->deadline_ns - now_ns : 1u;
    }
    return left;
}

static void change(timer_entry_t *t, const process_timer_value_t *value, bool absolute,
                   process_timer_value_t *old, uint64_t now_ns)
{
    if (old != NULL) {
        *old = remaining(t, now_ns);
    }
    uint64_t deadline = 0u;
    if (value->left_ns != 0u) {
        deadline = absolute ? value->left_ns
                 : value->left_ns > UINT64_MAX - now_ns ? UINT64_MAX : now_ns + value->left_ns;
    }
    t->overrun = 0;
    arm(t, deadline, value->interval_ns);
}

static timer_entry_t *interval_timer(int32_t pid, uint32_t kind)
{
    for (uint32_t i = 0u; i < TIMER_MAX; ++i) {
        if (g_timers[i].used && g_timers[i].pid == pid && g_timers[i].interval_kind == kind) {
            return &g_timers[i];
        }
    }
    return NULL;
}

static timer_entry_t *take_entry(int32_t pid)
{
    timer_entry_t *free_entry = NULL;
    uint32_t owned = 0u;
    for (uint32_t i = 0u; i < TIMER_MAX; ++i) {
        if (!g_timers[i].used) {
            free_entry = free_entry != NULL ? free_entry : &g_timers[i];
        } else if (g_timers[i].pid == pid) {
            ++owned;
        }
    }
    if (free_entry == NULL || owned >= TIMER_PER_PROCESS) {
        return NULL;
    }
    memset(free_entry, 0, sizeof(*free_entry));
    free_entry->used = true;
    free_entry->pid = pid;
    free_entry->interval_kind = TIMER_NOT_INTERVAL;
    return free_entry;
}

static uint64_t lock_timers(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_timers_lock);
    return flags;
}

static void unlock_timers(uint64_t flags)
{
    spinlock_unlock(&g_timers_lock);
    irq_restore(flags);
}

int32_t process_interval_timer_set(uint32_t kind, const process_timer_value_t *value,
                                   process_timer_value_t *old)
{
    static const int32_t signals[PROCESS_TIMER_INTERVAL_KINDS] = {
        SIGNAL_ALARM, SIGNAL_VIRTUAL, SIGNAL_PROFILE,
    };
    if (kind >= PROCESS_TIMER_INTERVAL_KINDS) {
        return ERROR_INVALID;
    }
    const int32_t pid = process_get_current_pid();
    const uint64_t flags = lock_timers();
    timer_entry_t *t = interval_timer(pid, kind);
    if (t == NULL && value->left_ns != 0u) {
        t = take_entry(pid);
        if (t == NULL) {
            unlock_timers(flags);
            return ERROR_AGAIN;
        }
        t->interval_kind = (uint8_t)kind;
        t->signum = signals[kind];
        t->clock = kind == PROCESS_TIMER_REAL ? TIMER_CLOCK_MONOTONIC : TIMER_CLOCK_PROCESS_CPU;
    }
    if (t != NULL) {
        change(t, value, false, old, clock_now(t, timer_monotonic_ns()));
        t->used = t->deadline_ns != 0u;
    } else if (old != NULL) {
        memset(old, 0, sizeof(*old));
    }
    unlock_timers(flags);
    return 0;
}

void process_interval_timer_get(uint32_t kind, process_timer_value_t *out)
{
    memset(out, 0, sizeof(*out));
    const uint64_t flags = lock_timers();
    const timer_entry_t *t = interval_timer(process_get_current_pid(), kind);
    if (t != NULL) {
        *out = remaining(t, clock_now(t, timer_monotonic_ns()));
    }
    unlock_timers(flags);
}

int32_t process_timer_create(const process_timer_event_t *event)
{
    const uint64_t flags = lock_timers();
    timer_entry_t *t = take_entry(process_get_current_pid());
    int32_t id = ERROR_AGAIN;
    if (t != NULL) {
        id = (int32_t)(t - g_timers);
        t->clock = event->clock;
        t->signum = event->signum;
        t->thread = event->thread;
        t->value = event->use_id ? (uint64_t)(uint32_t)id : event->value;
    }
    unlock_timers(flags);
    return id;
}

static timer_entry_t *own_timer(int32_t id)
{
    if (id < 0 || (uint32_t)id >= TIMER_MAX) {
        return NULL;
    }
    timer_entry_t *t = &g_timers[id];
    return t->used && t->pid == process_get_current_pid() &&
           t->interval_kind == TIMER_NOT_INTERVAL ? t : NULL;
}

int32_t process_timer_set(int32_t id, const process_timer_value_t *value, bool absolute,
                          process_timer_value_t *old)
{
    const uint64_t flags = lock_timers();
    timer_entry_t *t = own_timer(id);
    if (t != NULL) {
        change(t, value, absolute, old, clock_now(t, timer_monotonic_ns()));
    }
    unlock_timers(flags);
    return t != NULL ? 0 : ERROR_INVALID;
}

int32_t process_timer_get(int32_t id, process_timer_value_t *out)
{
    const uint64_t flags = lock_timers();
    const timer_entry_t *t = own_timer(id);
    if (t != NULL) {
        *out = remaining(t, clock_now(t, timer_monotonic_ns()));
    }
    unlock_timers(flags);
    return t != NULL ? 0 : ERROR_INVALID;
}

int32_t process_timer_overrun(int32_t id)
{
    const uint64_t flags = lock_timers();
    const timer_entry_t *t = own_timer(id);
    const int32_t overrun = t != NULL ? t->overrun : ERROR_INVALID;
    unlock_timers(flags);
    return overrun;
}

static void drop(timer_entry_t *t)
{
    arm(t, 0u, 0u);
    t->used = false;
}

int32_t process_timer_delete(int32_t id)
{
    const uint64_t flags = lock_timers();
    timer_entry_t *t = own_timer(id);
    if (t != NULL) {
        drop(t);
    }
    unlock_timers(flags);
    return t != NULL ? 0 : ERROR_INVALID;
}

void process_timers_release(int32_t pid, bool keep_interval_timers)
{
    const uint64_t flags = lock_timers();
    for (uint32_t i = 0u; i < TIMER_MAX; ++i) {
        timer_entry_t *t = &g_timers[i];
        if (t->used && t->pid == pid &&
            !(keep_interval_timers && t->interval_kind != TIMER_NOT_INTERVAL)) {
            drop(t);
        }
    }
    unlock_timers(flags);
}

static void fire(timer_entry_t *t, uint32_t index, uint64_t now_ns, fired_t *out)
{
    const bool interval = t->interval_kind != TIMER_NOT_INTERVAL;
    uint64_t missed = 0u;
    uint64_t next = 0u;
    if (t->interval_ns != 0u) {
        missed = (now_ns - t->deadline_ns) / t->interval_ns;
        next = t->deadline_ns + (missed + 1u) * t->interval_ns;
    }
    t->overrun = missed > INT32_MAX ? INT32_MAX : (int32_t)missed;
    *out = (fired_t){
        .target = t->thread != 0 ? t->thread : t->pid,
        .signum = t->signum,
        .group = t->thread == 0,
        .info = {
            .code = interval ? PROCESS_SI_KERNEL : PROCESS_SI_TIMER,
            .pid = interval ? 0 : (int32_t)index,
            .uid = interval ? 0u : (uint32_t)t->overrun,
            .value = t->value,
        },
    };
    arm(t, next, t->interval_ns);
}

void process_timers_tick(uint64_t now_ns)
{
    if (__atomic_load_n(&g_timers_armed, __ATOMIC_ACQUIRE) == 0u) {
        return;
    }
    fired_t fired[TIMER_FIRED_MAX];
    uint32_t count = 0u;
    uint64_t flags = lock_timers();
    for (uint32_t i = 0u; i < TIMER_MAX && count < TIMER_FIRED_MAX; ++i) {
        timer_entry_t *t = &g_timers[i];
        if (!t->used || t->deadline_ns == 0u) {
            continue;
        }
        const uint64_t now = clock_now(t, now_ns);
        if (now >= t->deadline_ns) {
            fire(t, i, now, &fired[count++]);
        }
    }
    unlock_timers(flags);
    for (uint32_t i = 0u; i < count; ++i) {
        if (fired[i].signum != 0) {
            (void)process_signal_send(fired[i].target, fired[i].signum, &fired[i].info,
                                      fired[i].group ? 1 : 0);
        }
    }
}
