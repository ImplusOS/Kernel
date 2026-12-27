#include "Core/Perf/PerfInternal.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Ebpf/EbpfProgram.h"
#include "Core/Memory/SharedMemory.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessTable.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Timer/Timer.h"
#include "Interfaces/HAL_CPU.h"
#include "Kernel/Config.h"
#include "MMU/Paging.h"
#include "SMP/SMP.h"

#define ERROR_NO_PROCESS (-3)
#define ERROR_BAD_FILE   (-9)
#define ERROR_NO_MEMORY  (-12)
#define ERROR_EXISTS     (-17)
#define ERROR_NOT_FOUND  (-2)
#define ERROR_TOO_BIG    (-7)
#define ERROR_UNSUPPORTED (-95)
#define ERROR_PERMISSION (-1)
#define ERROR_INVALID    (-22)
#define ERROR_NO_SPACE   (-28)

#define NS_PER_SECOND    1000000000ull
#define PERIOD_MIN_NS    10000ull
#define TICK_SLACK_NS    1000000ull
#define CPU_UNKNOWN      UINT32_MAX
#define VALUES_EACH_MAX  5u
#define RAW_BYTES_MAX    60000u

#define POLL_IN          0x01u
#define POLL_HANGUP      0x10u

#define PAGE_VERSION_AT  0u
#define PAGE_INDEX_AT    12u
#define PAGE_ENABLED_AT  24u
#define PAGE_RUNNING_AT  32u
#define PAGE_ABLE_AT     40u
#define PAGE_SIZE_AT     72u
#define PAGE_HEAD_AT     1024u
#define PAGE_TAIL_AT     1032u
#define PAGE_DATA_AT     1040u
#define PAGE_LENGTH_AT   1048u
#define PAGE_FIXED_BYTES 96u
#define PAGE_ABLE_KNOWN  2u

typedef struct {
    perf_event_t *events;
    uint32_t      cpu;
    bool          on;
} watched_task_t;

uint32_t g_perf_watchers;

static spinlock_t g_lock;
static uint64_t g_next_id = 1u;
static perf_event_t *g_open;
static perf_event_t *g_ended;
static perf_ring_t *g_rings;
static perf_ring_t *g_ended_rings;
static watched_task_t g_tasks[PROCESS_MAX_COUNT_CONFIG];
static perf_event_t *g_cpu_events[OS_CONFIG_SMP_MAX_CPUS];
static uint8_t g_tick_due[OS_CONFIG_SMP_MAX_CPUS];
static uint32_t g_wake_due;

static uint64_t perf_lock(void)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    return flags;
}

static void perf_unlock(uint64_t flags)
{
    spinlock_unlock(&g_lock);
    irq_restore(flags);
}

static bool task_in_range(int32_t task)
{
    return task >= 0 && task < (int32_t)PROCESS_MAX_COUNT_CONFIG;
}

void perf_task_ids(int32_t task, uint32_t *pid, uint32_t *tid)
{
    process_t *proc = task >= 0 ? process_table_at(task) : NULL;
    *pid = proc == NULL ? 0u : proc->is_thread ? (uint32_t)proc->memory_owner_pid : (uint32_t)task;
    *tid = proc == NULL ? 0u : (uint32_t)task;
}

static perf_context_t context_of(int32_t task, const perf_registers_t *registers)
{
    perf_context_t at = { .task = task, .cpu = smp_get_current_cpu_id(),
                          .now = timer_monotonic_ns(), .idle = task < 0,
                          .registers = registers,
                          .user_registers = registers != NULL && registers->user ? registers : NULL };
    perf_task_ids(task, &at.pid, &at.tid);
    return at;
}

static bool is_clock(const perf_event_t *event)
{
    return event->attributes.type == PERF_TYPE_SOFTWARE &&
           (event->attributes.config == PERF_CPU_CLOCK || event->attributes.config == PERF_TASK_CLOCK);
}

static perf_event_t **list_of(const perf_event_t *event)
{
    return event->task >= 0 ? &g_tasks[event->task].events : &g_cpu_events[event->cpu];
}

static void settle(perf_event_t *event, uint64_t now)
{
    if (now <= event->since) return;
    const uint64_t passed = now - event->since;
    event->since = now;
    if (!event->ticking) return;
    event->enabled += passed;
    if (!event->counting) return;
    event->running += passed;
    if (is_clock(event)) event->count += passed;
}

static void apply(perf_event_t *event, uint64_t now)
{
    settle(event, now);
    const bool wanted = event->state == PERF_STATE_ON && event->leader->state == PERF_STATE_ON;
    const watched_task_t *task = event->task >= 0 ? &g_tasks[event->task] : NULL;
    event->ticking = wanted && (task == NULL || task->on);
    event->counting = event->ticking &&
                      (task == NULL || event->cpu < 0 || (uint32_t)event->cpu == task->cpu);
}

static void apply_list(perf_event_t *list, uint64_t now)
{
    for (perf_event_t *event = list; event != NULL; event = event->next) {
        apply(event, now);
    }
}

static perf_event_t *find_open(uint64_t id)
{
    perf_event_t *event = g_open;
    while (event != NULL && event->id != id) event = event->next_open;
    return event;
}

static void link_target(perf_event_t *event)
{
    perf_event_t **at = list_of(event);
    while (*at != NULL) at = &(*at)->next;
    event->next = NULL;
    *at = event;
    (void)__atomic_add_fetch(&g_perf_watchers, 1u, __ATOMIC_RELAXED);
}

static void unlink_target(perf_event_t *event)
{
    if (event->state == PERF_STATE_ENDED) return;
    for (perf_event_t **at = list_of(event); *at != NULL; at = &(*at)->next) {
        if (*at == event) {
            *at = event->next;
            (void)__atomic_sub_fetch(&g_perf_watchers, 1u, __ATOMIC_RELAXED);
            break;
        }
    }
    event->next = NULL;
}

static void ring_drop(perf_ring_t *ring)
{
    if (ring == NULL || --ring->refs != 0u) return;
    for (perf_ring_t **at = &g_rings; *at != NULL; at = &(*at)->next) {
        if (*at == ring) {
            *at = ring->next;
            break;
        }
    }
    ring->next = g_ended_rings;
    g_ended_rings = ring;
}

static void discard(perf_event_t *event)
{
    event->next = g_ended;
    g_ended = event;
}

static void ring_free(perf_ring_t *ring)
{
    if (ring == NULL) return;
    if (ring->memory > 0) (void)shared_memory_release(ring->memory);
    free(ring->pages);
    free(ring);
}

static void collect(void)
{
    const uint64_t flags = perf_lock();
    perf_event_t *event = g_ended;
    perf_ring_t *ring = g_ended_rings;
    g_ended = NULL;
    g_ended_rings = NULL;
    perf_unlock(flags);
    while (event != NULL) {
        perf_event_t *next = event->next;
        if (event->program != NULL) ebpf_object_drop(&event->program->object, false);
        free(event);
        event = next;
    }
    while (ring != NULL) {
        perf_ring_t *next = ring->next;
        ring_free(ring);
        ring = next;
    }
}

void perf_ring_ready(perf_ring_t *ring)
{
    ring->ready = true;
    ring->ready_until = ring->head;
    __atomic_store_n(&g_wake_due, 1u, __ATOMIC_RELEASE);
}

void perf_events_deliver(void)
{
    if (__atomic_exchange_n(&g_wake_due, 0u, __ATOMIC_ACQ_REL) != 0u) {
        poll_wait_notify();
    }
}

static void store_page(uint8_t *page, uint32_t at, uint64_t value)
{
    memcpy(page + at, &value, sizeof(value));
}

static void refresh_page(const perf_event_t *event)
{
    const perf_ring_t *ring = event->ring;
    if (ring == NULL || event->root != NULL) return;
    store_page(ring->pages[0], PAGE_ENABLED_AT, event->enabled + event->past_enabled);
    store_page(ring->pages[0], PAGE_RUNNING_AT, event->running + event->past_running);
}

static void add_totals(perf_event_t *event, bool with_children, uint64_t totals[4], uint64_t now)
{
    settle(event, now);
    totals[0] = event->count + event->past_count;
    totals[1] = event->enabled + event->past_enabled;
    totals[2] = event->running + event->past_running;
    totals[3] = event->lost;
    for (perf_event_t *child = event->children; with_children && child != NULL;
         child = child->next_child) {
        settle(child, now);
        totals[0] += child->count;
        totals[1] += child->enabled;
        totals[2] += child->running;
        totals[3] += child->lost;
    }
}

static uint64_t shown_id(const perf_event_t *event)
{
    return event->root != NULL ? event->root->id : event->id;
}

static perf_event_t *next_in_group(perf_event_t *from, const perf_event_t *leader)
{
    const bool is_child = leader->root != NULL;
    while (from != NULL && (from == leader || from->leader != leader)) {
        from = is_child ? from->next : from->next_open;
    }
    return from;
}

static perf_event_t *first_in_group(const perf_event_t *leader)
{
    return next_in_group(leader->root != NULL ? *list_of(leader) : g_open, leader);
}

static perf_event_t *following_in_group(perf_event_t *event, const perf_event_t *leader)
{
    return next_in_group(leader->root != NULL ? event->next : event->next_open, leader);
}

uint32_t perf_event_values(perf_event_t *event, bool with_children, uint64_t *words, uint32_t room)
{
    const uint64_t format = event->attributes.read_format;
    const bool grouped = (format & PERF_FORMAT_GROUP) != 0u;
    const uint64_t now = timer_monotonic_ns();
    uint64_t totals[4];
    uint32_t used = grouped ? 1u : 0u;
    uint64_t members = 0u;
    perf_event_t *member = grouped ? event->leader : event;
    const perf_event_t *leader = member;
    while (member != NULL) {
        if (used + VALUES_EACH_MAX > room) break;
        add_totals(member, with_children, totals, now);
        if (!grouped) words[used++] = totals[0];
        if (members == 0u && (format & PERF_FORMAT_ENABLED) != 0u) words[used++] = totals[1];
        if (members == 0u && (format & PERF_FORMAT_RUNNING) != 0u) words[used++] = totals[2];
        if (grouped) words[used++] = totals[0];
        if ((format & PERF_FORMAT_ID) != 0u) words[used++] = shown_id(member);
        if ((format & PERF_FORMAT_LOST) != 0u) words[used++] = totals[3];
        ++members;
        member = !grouped ? NULL
                 : member == leader ? first_in_group(leader) : following_in_group(member, leader);
    }
    if (grouped) words[0] = members;
    return used;
}

static void set_state(perf_event_t *event, perf_state_t state, uint64_t now)
{
    if (event->state == PERF_STATE_ENDED) return;
    settle(event, now);
    event->state = state;
    apply(event, now);
    if (event->leader == event && event->task < 0) apply_list(g_cpu_events[event->cpu], now);
    if (event->leader == event && event->task >= 0) apply_list(g_tasks[event->task].events, now);
    refresh_page(event);
}

static bool is_sampling(const perf_event_t *event)
{
    return event->attributes.period != 0u;
}

static bool is_excluded(const perf_event_t *event, const perf_context_t *at)
{
    return perf_event_has(event, at->registers->user ? PERF_ATTR_EXCLUDE_USER
                                                     : PERF_ATTR_EXCLUDE_KERNEL) ||
           (at->idle && perf_event_has(event, PERF_ATTR_EXCLUDE_IDLE));
}

static bool program_wants_sample(const perf_event_t *event, const perf_context_t *at,
                                 const perf_sample_t *sample)
{
    const ebpf_program_t *program = event->root != NULL ? event->root->program : event->program;
    if (program == NULL) return true;
    uint64_t context[PERF_REGISTER_MAX + 3u];
    uint32_t words = perf_registers_for_program(at->registers, context, PERF_REGISTER_MAX + 1u);
    context[words++] = sample->period;
    context[words++] = sample->address;
    const ebpf_input_t input = {
        .context = (uint8_t *)context, .context_size = words * (uint32_t)sizeof(uint64_t),
        .user_registers = at->user_registers, .under_perf_lock = true,
    };
    return (uint32_t)ebpf_program_run(program, &input).value != 0u;
}

static void overflow(perf_event_t *event, const perf_context_t *at, uint64_t period, uint64_t address)
{
    const perf_sample_t sample = { .period = period, .address = address };
    event->sampled_at = at->now;
    if (event->limited && event->limit != 0u && --event->limit == 0u) {
        event->limited = false;
        if (event->ring != NULL) perf_ring_ready(event->ring);
        set_state(event, PERF_STATE_OFF, at->now);
    }
    if (program_wants_sample(event, at, &sample)) (void)perf_write_sample(event, at, &sample);
}

static uint64_t wanted_interval_ns(const perf_event_t *event)
{
    return perf_event_has(event, PERF_ATTR_FREQ) ? NS_PER_SECOND / event->attributes.period
                                                 : event->attributes.period;
}

static void sample_clock(perf_event_t *event, const perf_context_t *at)
{
    if (!is_clock(event) || !is_sampling(event) || !event->counting) return;
    settle(event, at->now);
    uint64_t wanted = wanted_interval_ns(event);
    if (wanted < PERIOD_MIN_NS) wanted = PERIOD_MIN_NS;
    const uint64_t gained = event->count - event->sampled;
    if (is_excluded(event, at)) {
        event->sampled = event->count;
    } else if (gained + TICK_SLACK_NS >= wanted) {
        event->sampled = event->count;
        overflow(event, at, gained, 0u);
    }
}

static void bump(perf_event_t *event, uint32_t kind, const perf_context_t *at, uint64_t address)
{
    if (event->attributes.type != PERF_TYPE_SOFTWARE || event->attributes.config != kind ||
        !event->counting || is_excluded(event, at)) {
        return;
    }
    ++event->count;
    if (!is_sampling(event)) return;
    const uint64_t gained = event->count - event->sampled;
    if (perf_event_has(event, PERF_ATTR_FREQ)
            ? event->sampled_at != 0u && at->now - event->sampled_at < wanted_interval_ns(event)
            : gained < event->attributes.period) {
        return;
    }
    event->sampled = event->count;
    overflow(event, at, gained, address);
}

static void bump_lists(uint32_t kind, const perf_context_t *at, uint64_t address)
{
    perf_event_t *event = at->task >= 0 ? g_tasks[at->task].events : NULL;
    for (; event != NULL; event = event->next) bump(event, kind, at, address);
    for (event = g_cpu_events[at->cpu]; event != NULL; event = event->next) {
        bump(event, kind, at, address);
    }
}

void perf_events_note_tick(void)
{
    if (perf_events_watching()) g_tick_due[smp_get_current_cpu_id()] = 1u;
}

void perf_events_interrupted(const void *frame)
{
    const uint32_t cpu = smp_get_current_cpu_id();
    if (g_tick_due[cpu] == 0u) return;
    g_tick_due[cpu] = 0u;
    perf_registers_t registers;
    perf_registers_take(frame, &registers);
    const uint64_t flags = perf_lock();
    const perf_context_t at = context_of(process_scheduler_running_pid(cpu), &registers);
    perf_event_t *event = at.task >= 0 ? g_tasks[at.task].events : NULL;
    for (; event != NULL; event = event->next) sample_clock(event, &at);
    for (event = g_cpu_events[cpu]; event != NULL; event = event->next) sample_clock(event, &at);
    perf_unlock(flags);
}

static void write_switches(const perf_context_t *at, bool leaving, bool preempted, int32_t other)
{
    uint32_t ids[2];
    perf_task_ids(other, &ids[0], &ids[1]);
    perf_event_t *event = at->task >= 0 ? g_tasks[at->task].events : NULL;
    for (; event != NULL; event = event->next) {
        if (event->counting && perf_event_has(event, PERF_ATTR_CONTEXT_SWITCH)) {
            perf_write_switch(event, at, leaving, preempted, ids);
        }
    }
    for (event = g_cpu_events[at->cpu]; event != NULL; event = event->next) {
        if (event->counting && perf_event_has(event, PERF_ATTR_CONTEXT_SWITCH)) {
            perf_write_switch(event, at, leaving, preempted, ids);
        }
    }
}

void perf_events_task_leave(int32_t task, int32_t next, bool preempted)
{
    if (!task_in_range(task)) return;
    const process_t *proc = process_table_at(task);
    perf_registers_t user;
    perf_registers_t kernel;
    memset(&user, 0, sizeof(user));
    memset(&kernel, 0, sizeof(kernel));
    if (proc != NULL && proc->is_worker == 0u) perf_registers_of_task(proc, &user);
    kernel.ip = (uint64_t)(uintptr_t)perf_events_task_leave;
    const uint64_t flags = perf_lock();
    perf_context_t at = context_of(task, &kernel);
    at.user_registers = user.user ? &user : NULL;
    bump_lists(PERF_CONTEXT_SWITCHES, &at, 0u);
    write_switches(&at, true, preempted, next);
    g_tasks[task].on = false;
    apply_list(g_tasks[task].events, at.now);
    perf_unlock(flags);
}

void perf_events_task_enter(int32_t task, int32_t previous)
{
    if (!task_in_range(task)) return;
    perf_registers_t kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.ip = (uint64_t)(uintptr_t)perf_events_task_enter;
    const uint64_t flags = perf_lock();
    const perf_context_t at = context_of(task, &kernel);
    const uint32_t before = g_tasks[task].cpu;
    g_tasks[task].cpu = at.cpu;
    g_tasks[task].on = true;
    apply_list(g_tasks[task].events, at.now);
    if (before != CPU_UNKNOWN && before != at.cpu) bump_lists(PERF_CPU_MIGRATIONS, &at, 0u);
    write_switches(&at, false, false, previous);
    perf_unlock(flags);
}

uint64_t perf_events_disk_mark(void)
{
    const process_t *proc = perf_events_watching() ? process_table_at(process_get_current_tid()) : NULL;
    return proc != NULL ? proc->disk_read_bytes : 0u;
}

void perf_events_fault(const perf_registers_t *registers, uint64_t address, uint64_t disk_mark)
{
    const uint32_t size = perf_events_disk_mark() != disk_mark ? PERF_PAGE_FAULTS_MAJOR
                                                               : PERF_PAGE_FAULTS_MINOR;
    const uint64_t flags = perf_lock();
    const perf_context_t at = context_of(process_get_current_tid(), registers);
    bump_lists(PERF_PAGE_FAULTS, &at, address);
    bump_lists(size, &at, address);
    perf_unlock(flags);
}

static bool reports(const perf_event_t *event, uint64_t kinds)
{
    return event->counting && perf_event_has(event, kinds);
}

static void report_task(const perf_context_t *at, bool is_exit, int32_t task, int32_t parent)
{
    enum { TASK_KINDS = PERF_ATTR_COMM | PERF_ATTR_MMAP | PERF_ATTR_MMAP2 | PERF_ATTR_MMAP_DATA |
                        PERF_ATTR_TASK };
    uint32_t ids[4];
    perf_task_ids(task, &ids[0], &ids[2]);
    perf_task_ids(parent, &ids[1], &ids[3]);
    for (perf_event_t *event = g_tasks[at->task].events; event != NULL; event = event->next) {
        if (reports(event, TASK_KINDS)) perf_write_task(event, at, is_exit, ids);
    }
    for (perf_event_t *event = g_cpu_events[at->cpu]; event != NULL; event = event->next) {
        if (reports(event, TASK_KINDS)) perf_write_task(event, at, is_exit, ids);
    }
}

static perf_event_t *inherited_at(int32_t task, uint32_t index, bool is_thread)
{
    perf_event_t *event = g_tasks[task].events;
    for (; event != NULL; event = event->next) {
        if (perf_event_has(event, PERF_ATTR_INHERIT) &&
            (is_thread || !perf_event_has(event, PERF_ATTR_INHERIT_THREAD)) && index-- == 0u) {
            break;
        }
    }
    return event;
}

static perf_event_t *root_of(perf_event_t *event)
{
    return event->root != NULL ? event->root : event;
}

static void inherit(perf_event_t *child, perf_event_t *from, int32_t task)
{
    perf_event_t *root = root_of(from);
    child->attributes = from->attributes;
    child->id = g_next_id++;
    child->task = task;
    child->cpu = from->cpu;
    child->state = from->state;
    child->root = root;
    child->leader = child;
    for (perf_event_t *other = g_tasks[task].events; other != NULL; other = other->next) {
        if (other->root == root_of(from->leader)) child->leader = other;
    }
    child->since = timer_monotonic_ns();
    child->next_child = root->children;
    root->children = child;
    link_target(child);
}

void perf_events_fork(int32_t parent, int32_t child, bool is_thread)
{
    if (!perf_events_watching() || !task_in_range(parent) || !task_in_range(child)) return;
    uint64_t flags = perf_lock();
    g_tasks[child].on = false;
    g_tasks[child].cpu = CPU_UNKNOWN;
    perf_unlock(flags);
    for (uint32_t index = 0u;; ++index) {
        perf_event_t *fresh = malloc(sizeof(*fresh));
        if (fresh == NULL) break;
        memset(fresh, 0, sizeof(*fresh));
        flags = perf_lock();
        perf_event_t *from = inherited_at(parent, index, is_thread);
        if (from != NULL) inherit(fresh, from, child);
        perf_unlock(flags);
        if (from == NULL) {
            free(fresh);
            break;
        }
    }
    flags = perf_lock();
    const perf_context_t at = context_of(parent, NULL);
    report_task(&at, false, child, parent);
    perf_unlock(flags);
}

static void detach_child(perf_event_t *event)
{
    perf_event_t *root = event->root;
    for (perf_event_t **at = &root->children; *at != NULL; at = &(*at)->next_child) {
        if (*at == event) {
            *at = event->next_child;
            break;
        }
    }
    root->past_count += event->count;
    root->past_enabled += event->enabled;
    root->past_running += event->running;
    root->lost += event->lost;
}

static void end_events(int32_t task, uint64_t now)
{
    perf_event_t *event = g_tasks[task].events;
    while (event != NULL) {
        perf_event_t *next = event->next;
        settle(event, now);
        refresh_page(event);
        unlink_target(event);
        event->ticking = false;
        event->counting = false;
        event->state = PERF_STATE_ENDED;
        if (event->root != NULL) {
            detach_child(event);
            discard(event);
        }
        __atomic_store_n(&g_wake_due, 1u, __ATOMIC_RELEASE);
        event = next;
    }
    g_tasks[task].events = NULL;
    g_tasks[task].on = false;
}

void perf_events_exit(int32_t task)
{
    if (!perf_events_watching() || !task_in_range(task)) return;
    const process_t *proc = process_table_at(task);
    const int32_t parent = proc == NULL ? -1 : proc->is_thread ? proc->memory_owner_pid : proc->parent_pid;
    const uint64_t flags = perf_lock();
    const perf_context_t at = context_of(task, NULL);
    report_task(&at, true, task, parent);
    for (perf_event_t *event = g_tasks[task].events; event != NULL; event = event->next) {
        if (event->root != NULL && perf_event_has(event, PERF_ATTR_INHERIT_STAT)) {
            perf_write_read(event, &at);
        }
    }
    end_events(task, at.now);
    perf_unlock(flags);
    collect();
}

void perf_events_forget(int32_t task)
{
    if (!task_in_range(task) || g_tasks[task].events == NULL) return;
    const uint64_t flags = perf_lock();
    end_events(task, timer_monotonic_ns());
    perf_unlock(flags);
}

void perf_events_named(int32_t task, bool by_exec)
{
    const process_t *proc = perf_events_watching() && task_in_range(task) ? process_table_at(task) : NULL;
    if (proc == NULL) return;
    char name[16];
    strncpy(name, proc->name, sizeof(name) - 1u);
    name[sizeof(name) - 1u] = '\0';
    const uint64_t flags = perf_lock();
    const perf_context_t at = context_of(task, NULL);
    perf_event_t *event = g_tasks[task].events;
    for (; event != NULL; event = event->next) {
        if (reports(event, PERF_ATTR_COMM)) perf_write_name(event, &at, name, by_exec);
    }
    for (event = g_cpu_events[at.cpu]; event != NULL; event = event->next) {
        if (reports(event, PERF_ATTR_COMM)) perf_write_name(event, &at, name, by_exec);
    }
    perf_unlock(flags);
}

static bool wants_mapping(const perf_event_t *event, const vma_view_t *view)
{
    return reports(event, (view->flags & VMA_EXEC) != 0u ? PERF_ATTR_MMAP | PERF_ATTR_MMAP2
                                                         : PERF_ATTR_MMAP_DATA);
}

static void report_mapping(int32_t task, const vma_view_t *view)
{
    const uint64_t flags = perf_lock();
    const perf_context_t at = context_of(task, NULL);
    perf_event_t *event = g_tasks[task].events;
    for (; event != NULL; event = event->next) {
        if (wants_mapping(event, view)) perf_write_mapping(event, &at, view);
    }
    for (event = g_cpu_events[at.cpu]; event != NULL; event = event->next) {
        if (wants_mapping(event, view)) perf_write_mapping(event, &at, view);
    }
    perf_unlock(flags);
}

static int32_t memory_owner(int32_t task)
{
    uint32_t pid;
    uint32_t tid;
    perf_task_ids(task, &pid, &tid);
    return (int32_t)pid;
}

static void report_mappings(int32_t task, uint64_t from, bool only_first)
{
    vma_view_t *view = malloc(sizeof(*view));
    while (view != NULL && vma_describe(memory_owner(task), from, view)) {
        report_mapping(task, view);
        from = view->end;
        if (only_first) break;
    }
    free(view);
}

void perf_events_mapped(int32_t task, uint64_t address)
{
    if (perf_events_watching() && task_in_range(task)) report_mappings(task, address, true);
}

void perf_events_exec(int32_t task)
{
    if (!perf_events_watching() || !task_in_range(task)) return;
    const uint64_t flags = perf_lock();
    const uint64_t now = timer_monotonic_ns();
    for (perf_event_t *event = g_tasks[task].events; event != NULL; event = event->next) {
        if (perf_event_has(event, PERF_ATTR_ENABLE_ON_EXEC) && event->state == PERF_STATE_OFF) {
            event->attributes.flags &= ~PERF_ATTR_ENABLE_ON_EXEC;
            set_state(event, PERF_STATE_ON, now);
        }
        if (perf_event_has(event, PERF_ATTR_REMOVE_ON_EXEC)) set_state(event, PERF_STATE_OFF, now);
    }
    perf_unlock(flags);
    perf_events_named(task, true);
    report_mappings(task, 0u, false);
}

static void note_where_it_runs(int32_t task)
{
    g_tasks[task].on = false;
    g_tasks[task].cpu = CPU_UNKNOWN;
    for (uint32_t cpu = 0u; cpu < smp_get_possible_cpu_count(); ++cpu) {
        if (process_scheduler_running_pid(cpu) == task) {
            g_tasks[task].on = true;
            g_tasks[task].cpu = cpu;
        }
    }
}

static int32_t join_group(perf_event_t *event, uint64_t group)
{
    perf_event_t *leader = group != 0u ? find_open(group) : event;
    if (leader == NULL) return ERROR_BAD_FILE;
    if (leader != event &&
        (leader->leader != leader || leader->task != event->task || leader->cpu != event->cpu ||
         perf_event_has(event, PERF_ATTR_PINNED | PERF_ATTR_EXCLUSIVE) ||
         perf_event_has(leader, PERF_ATTR_INHERIT) != perf_event_has(event, PERF_ATTR_INHERIT))) {
        return ERROR_INVALID;
    }
    event->leader = leader;
    return 0;
}

static int32_t share_ring(perf_event_t *event, perf_event_t *other)
{
    if (other == event) return ERROR_INVALID;
    if (other != NULL &&
        (other->cpu != event->cpu || (other->cpu < 0 && other->task != event->task) ||
         other->attributes.clock != event->attributes.clock ||
         perf_event_has(other, PERF_ATTR_WRITE_BACKWARD) !=
             perf_event_has(event, PERF_ATTR_WRITE_BACKWARD))) {
        return ERROR_INVALID;
    }
    perf_ring_t *ring = other != NULL ? other->ring : NULL;
    if (ring != NULL) ++ring->refs;
    ring_drop(event->ring);
    event->ring = ring;
    return 0;
}

int32_t perf_event_create(const perf_attributes_t *attributes, int32_t task, int32_t cpu,
                          uint64_t group, uint64_t output, uint64_t *id_out)
{
    perf_event_t *event = malloc(sizeof(*event));
    if (event == NULL) return ERROR_NO_MEMORY;
    memset(event, 0, sizeof(*event));
    event->attributes = *attributes;
    event->task = task;
    event->cpu = cpu;
    event->state = perf_event_has(event, PERF_ATTR_DISABLED) ? PERF_STATE_OFF : PERF_STATE_ON;
    const uint64_t table_flags = process_table_enter();
    const process_t *proc = task >= 0 ? process_table_at(task) : NULL;
    const bool gone = task >= 0 && (proc == NULL || proc->state == PROCESS_STATE_UNUSED ||
                                    proc->state == PROCESS_STATE_DEAD ||
                                    proc->state == PROCESS_STATE_ZOMBIE);
    const uint64_t flags = perf_lock();
    int32_t rc = gone ? ERROR_NO_PROCESS : join_group(event, group);
    perf_event_t *shown = rc == 0 && output != 0u ? find_open(output) : NULL;
    if (rc == 0 && output != 0u) rc = shown != NULL ? share_ring(event, shown) : ERROR_BAD_FILE;
    if (rc == 0) {
        event->id = g_next_id++;
        event->since = timer_monotonic_ns();
        event->next_open = NULL;
        perf_event_t **at = &g_open;
        while (*at != NULL) at = &(*at)->next_open;
        *at = event;
        if (task >= 0) note_where_it_runs(task);
        link_target(event);
        apply(event, event->since);
        *id_out = event->id;
    }
    perf_unlock(flags);
    process_table_leave(table_flags);
    if (rc != 0) free(event);
    return rc;
}

void perf_event_close(uint64_t id)
{
    const uint64_t flags = perf_lock();
    perf_event_t *event = find_open(id);
    if (event != NULL) {
        while (event->children != NULL) {
            perf_event_t *child = event->children;
            event->children = child->next_child;
            unlink_target(child);
            for (perf_event_t *other = *list_of(child); other != NULL; other = other->next) {
                if (other->leader == child) other->leader = other;
            }
            discard(child);
        }
        unlink_target(event);
        for (perf_event_t **at = &g_open; *at != NULL; at = &(*at)->next_open) {
            if (*at == event) {
                *at = event->next_open;
                break;
            }
        }
        for (perf_event_t *other = g_open; other != NULL; other = other->next_open) {
            if (other->leader == event) other->leader = other;
        }
        ring_drop(event->ring);
        discard(event);
    }
    perf_unlock(flags);
    collect();
}

static uint32_t words_needed(const perf_event_t *event)
{
    const uint64_t format = event->attributes.read_format;
    const uint32_t each = 1u + ((format & PERF_FORMAT_ID) != 0u ? 1u : 0u) +
                          ((format & PERF_FORMAT_LOST) != 0u ? 1u : 0u);
    uint32_t words = ((format & PERF_FORMAT_ENABLED) != 0u ? 1u : 0u) +
                     ((format & PERF_FORMAT_RUNNING) != 0u ? 1u : 0u);
    if ((format & PERF_FORMAT_GROUP) == 0u) return words + each;
    words += 1u + each;
    for (perf_event_t *member = first_in_group(event); member != NULL;
         member = following_in_group(member, event)) {
        words += each;
    }
    return words;
}

int32_t perf_event_read(uint64_t id, uint64_t *words, uint32_t room, uint32_t *used)
{
    const uint64_t flags = perf_lock();
    perf_event_t *event = find_open(id);
    const uint32_t needed = event != NULL ? words_needed(event) : 0u;
    const int32_t rc = event == NULL ? ERROR_BAD_FILE : needed > room ? ERROR_NO_SPACE : 0;
    if (rc == 0) *used = perf_event_values(event, true, words, PERF_READ_WORDS_MAX);
    perf_unlock(flags);
    return rc;
}

static int32_t control_one(perf_event_t *event, uint32_t action, uint64_t value, uint64_t now)
{
    switch (action) {
    case PERF_CONTROL_ENABLE:
    case PERF_CONTROL_DISABLE:
        set_state(event, action == PERF_CONTROL_ENABLE ? PERF_STATE_ON : PERF_STATE_OFF, now);
        break;
    case PERF_CONTROL_REFRESH:
        event->limit += (uint32_t)value;
        event->limited = true;
        set_state(event, PERF_STATE_ON, now);
        break;
    case PERF_CONTROL_RESET:
        settle(event, now);
        event->count = 0u;
        event->sampled = 0u;
        break;
    case PERF_CONTROL_PERIOD:
        settle(event, now);
        event->attributes.period = value;
        event->sampled = event->count;
        break;
    default:
        return ERROR_INVALID;
    }
    return 0;
}

static int32_t control_with_children(perf_event_t *event, uint32_t action, uint64_t value,
                                     uint64_t now)
{
    const int32_t rc = control_one(event, action, value, now);
    for (perf_event_t *child = event->children; rc == 0 && child != NULL; child = child->next_child) {
        (void)control_one(child, action, value, now);
    }
    return rc;
}

static int32_t check_control(const perf_event_t *event, uint32_t action, uint64_t value)
{
    if (event == NULL) return ERROR_BAD_FILE;
    if (action == PERF_CONTROL_REFRESH &&
        (perf_event_has(event, PERF_ATTR_INHERIT) || !is_sampling(event))) {
        return ERROR_INVALID;
    }
    if (action == PERF_CONTROL_PAUSE) return event->ring != NULL ? 0 : ERROR_INVALID;
    if (action != PERF_CONTROL_PERIOD) return 0;
    const bool by_rate = perf_event_has(event, PERF_ATTR_FREQ);
    return !is_sampling(event) || value == 0u || (by_rate && value > PERF_RATE_MAX) ||
                   (!by_rate && (value >> 63) != 0u)
               ? ERROR_INVALID : 0;
}

int32_t perf_event_control(uint64_t id, uint32_t action, bool group, uint64_t value)
{
    const uint64_t flags = perf_lock();
    const uint64_t now = timer_monotonic_ns();
    perf_event_t *event = find_open(id);
    int32_t rc = check_control(event, action, value);
    if (rc == 0 && action == PERF_CONTROL_PAUSE) {
        event->ring->paused = value != 0u;
    } else if (rc == 0) {
        if (group) event = event->leader;
        rc = control_with_children(event, action, value, now);
        for (perf_event_t *member = group ? first_in_group(event) : NULL; member != NULL;
             member = following_in_group(member, event)) {
            (void)control_with_children(member, action, value, now);
        }
    }
    perf_unlock(flags);
    return rc;
}

void perf_events_control_task(int32_t task, bool enable)
{
    if (!perf_events_watching() || !task_in_range(task)) return;
    const uint64_t flags = perf_lock();
    const uint64_t now = timer_monotonic_ns();
    for (perf_event_t *event = g_tasks[task].events; event != NULL; event = event->next) {
        set_state(event, enable ? PERF_STATE_ON : PERF_STATE_OFF, now);
    }
    perf_unlock(flags);
}

int32_t perf_event_share_ring(uint64_t id, uint64_t other)
{
    const uint64_t flags = perf_lock();
    perf_event_t *event = find_open(id);
    perf_event_t *from = other != 0u ? find_open(other) : NULL;
    const int32_t rc = event == NULL || (other != 0u && from == NULL) ? ERROR_BAD_FILE
                                                                      : share_ring(event, from);
    perf_unlock(flags);
    collect();
    return rc;
}

int32_t perf_event_set_program(uint64_t id, ebpf_program_t *program)
{
    ebpf_program_t *dropped = program;
    if (program != NULL) ebpf_object_hold(&program->object, false);
    const uint64_t flags = perf_lock();
    perf_event_t *event = find_open(id);
    int32_t rc = event == NULL ? ERROR_BAD_FILE : 0;
    if (rc == 0 && program != NULL && event->program != NULL) rc = ERROR_EXISTS;
    if (rc == 0) {
        dropped = event->program;
        event->program = program;
    }
    perf_unlock(flags);
    if (dropped != NULL) ebpf_object_drop(&dropped->object, false);
    return rc;
}

int32_t perf_event_write_raw(uint64_t id, const void *data, uint32_t size,
                             const perf_registers_t *registers, bool locked)
{
    static const perf_registers_t nowhere;
    if (size > RAW_BYTES_MAX) return ERROR_TOO_BIG;
    const uint64_t flags = locked ? 0u : perf_lock();
    perf_event_t *event = find_open(id);
    int32_t rc = 0;
    if (event == NULL || event->attributes.type != PERF_TYPE_SOFTWARE ||
        event->attributes.config != PERF_BPF_OUTPUT) {
        rc = event == NULL ? ERROR_NOT_FOUND : ERROR_INVALID;
    } else if (!event->counting || (event->cpu >= 0 && (uint32_t)event->cpu != smp_get_current_cpu_id())) {
        rc = ERROR_UNSUPPORTED;
    } else {
        const perf_context_t at = context_of(process_scheduler_running_pid(smp_get_current_cpu_id()),
                                             registers != NULL ? registers : &nowhere);
        const perf_sample_t sample = { .raw = data, .raw_bytes = size };
        rc = perf_write_sample(event, &at, &sample) ? 0 : ERROR_NO_SPACE;
    }
    if (!locked) perf_unlock(flags);
    return rc;
}

static perf_ring_t *ring_create(uint32_t pages, bool writable)
{
    perf_ring_t *ring = malloc(sizeof(*ring));
    if (ring == NULL) return NULL;
    memset(ring, 0, sizeof(*ring));
    ring->refs = 1u;
    ring->data_pages = pages - 1u;
    ring->overwrites = !writable;
    ring->memory = shared_memory_create(pages * (uint32_t)PAGE_SIZE);
    ring->pages = ring->memory > 0 ? malloc(pages * sizeof(*ring->pages)) : NULL;
    if (ring->pages == NULL) {
        ring_free(ring);
        return NULL;
    }
    (void)shared_memory_set_public(ring->memory);
    for (uint32_t i = 0u; i < pages; ++i) {
        ring->pages[i] = shared_memory_sparse_page(ring->memory, i);
        memset(ring->pages[i], 0, PAGE_SIZE);
    }
    const uint32_t fixed = PAGE_FIXED_BYTES;
    memcpy(ring->pages[0] + PAGE_SIZE_AT, &fixed, sizeof(fixed));
    store_page(ring->pages[0], PAGE_ABLE_AT, PAGE_ABLE_KNOWN);
    store_page(ring->pages[0], PAGE_DATA_AT, PAGE_SIZE);
    store_page(ring->pages[0], PAGE_LENGTH_AT, (uint64_t)ring->data_pages * PAGE_SIZE);
    return ring;
}

static uint64_t pages_of(uint32_t owner)
{
    uint64_t pages = 0u;
    for (const perf_ring_t *ring = g_rings; ring != NULL; ring = ring->next) {
        if (ring->owner == owner) pages += ring->data_pages + 1u;
    }
    return pages;
}

static void adopt_ring(perf_event_t *event, perf_ring_t *ring, uint32_t owner)
{
    const uint32_t half = ring->data_pages * (uint32_t)PAGE_SIZE / 2u;
    const bool by_bytes = perf_event_has(event, PERF_ATTR_WATERMARK) && event->attributes.wakeup != 0u;
    ring->watermark = by_bytes && event->attributes.wakeup < half ? event->attributes.wakeup : half;
    ring->backward = perf_event_has(event, PERF_ATTR_WRITE_BACKWARD);
    ring->owner = owner;
    ring->next = g_rings;
    g_rings = ring;
    ring_drop(event->ring);
    event->ring = ring;
    settle(event, timer_monotonic_ns());
    refresh_page(event);
}

int32_t perf_event_map(uint64_t id, uint64_t bytes, bool writable, uint64_t allowed_pages,
                       void **mapped)
{
    const uint64_t pages = bytes / PAGE_SIZE;
    const uint64_t data = pages - 1u;
    if (bytes % PAGE_SIZE != 0u || pages == 0u || pages > UINT32_MAX / PAGE_SIZE ||
        (data & (data - 1u)) != 0u) {
        return ERROR_INVALID;
    }
    const uint32_t owner = process_access_uid(process_get_current_pid());
    uint64_t flags = perf_lock();
    const perf_event_t *event = find_open(id);
    perf_ring_t *ring = event != NULL ? event->ring : NULL;
    const bool reuse = ring != NULL && shared_memory_mapping_count(ring->memory) != 0u;
    int32_t rc = event == NULL ? ERROR_BAD_FILE
                 : event->cpu < 0 && perf_event_has(event, PERF_ATTR_INHERIT) ? ERROR_INVALID
                 : reuse && ring->data_pages != data ? ERROR_INVALID
                 : !reuse && pages_of(owner) + pages > allowed_pages ? ERROR_PERMISSION : 0;
    const int32_t memory = reuse ? ring->memory : 0;
    perf_unlock(flags);
    if (rc != 0) return rc;
    if (reuse) {
        *mapped = shared_memory_map_new(memory);
        return *mapped != NULL ? 0 : ERROR_NO_MEMORY;
    }
    ring = ring_create((uint32_t)pages, writable);
    if (ring == NULL) return ERROR_NO_MEMORY;
    *mapped = shared_memory_map_new(ring->memory);
    if (*mapped == NULL) {
        ring_free(ring);
        return ERROR_NO_MEMORY;
    }
    flags = perf_lock();
    perf_event_t *target = find_open(id);
    if (target != NULL) adopt_ring(target, ring, owner);
    perf_unlock(flags);
    if (target == NULL) {
        ring_free(ring);
        return ERROR_BAD_FILE;
    }
    collect();
    return 0;
}

static bool ring_is_ready(perf_ring_t *ring)
{
    if (!ring->ready) return false;
    if (ring->overwrites) {
        ring->ready = false;
        return true;
    }
    uint64_t tail;
    memcpy(&tail, ring->pages[0] + PAGE_TAIL_AT, sizeof(tail));
    ring->ready = tail < ring->ready_until;
    return ring->ready;
}

uint32_t perf_event_poll(uint64_t id)
{
    const uint64_t flags = perf_lock();
    perf_event_t *event = find_open(id);
    uint32_t events = POLL_HANGUP;
    if (event != NULL && event->ring != NULL &&
        (event->state != PERF_STATE_ENDED || event->children != NULL)) {
        events = ring_is_ready(event->ring) ? POLL_IN : 0u;
    }
    perf_unlock(flags);
    return events;
}
