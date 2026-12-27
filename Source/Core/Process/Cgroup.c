#include "Core/Process/CgroupInternal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Memory/Numa.h"
#include "Core/Ebpf/EbpfCgroup.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessTable.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Timer/Timer.h"
#include "Core/VFS/FsNotify.h"
#include "SMP/SMP.h"

#define REFRESH_NS         (5ull * 1000ull * 1000ull)
#define SETTLE_NS          (20ull * 1000ull * 1000ull)
#define SIGNAL_KILL        9

static cgroup_t g_root = {
    .state = CGROUP_LIVE,
    .depth_max = UINT32_MAX,
    .descendants_max = UINT32_MAX,
    .pids_max = CGROUP_UNLIMITED,
    .cpu = { .weight = CGROUP_WEIGHT_DEFAULT, .quota_ns = CGROUP_UNLIMITED,
             .period_ns = CGROUP_PERIOD_DEFAULT },
    .memory = { .high = CGROUP_UNLIMITED, .max = CGROUP_UNLIMITED,
                .swap_max = CGROUP_UNLIMITED, .victim = -1 },
    .folder = { .mode = 0755u },
};
static cgroup_t *g_groups[CGROUP_MAX] = { &g_root };
static uint32_t g_limit = 1u;
static uint32_t g_serial;
static uint64_t g_refresh_after_ns;
static uint32_t g_refreshing;

cgroup_t *cgroup_at(uint32_t group)
{
    return group == CGROUP_ROOT ? &g_root : g_groups[group];
}

uint32_t cgroup_limit(void)
{
    return __atomic_load_n(&g_limit, __ATOMIC_ACQUIRE);
}

bool cgroup_is_live(uint32_t group)
{
    return group < cgroup_limit() && cgroup_at(group) != NULL &&
           cgroup_at(group)->state == CGROUP_LIVE;
}

bool cgroup_holds(uint32_t top, uint32_t group)
{
    while (group != top && group != CGROUP_ROOT) {
        group = cgroup_at(group)->parent;
    }
    return group == top;
}

uint8_t cgroup_offered(uint32_t group)
{
    return group == CGROUP_ROOT ? CGROUP_ALL : cgroup_at(cgroup_at(group)->parent)->enabled;
}

uint32_t cgroup_current(void)
{
    const process_t *self = process_table_at(process_get_current_tid());
    return self != NULL ? self->cgroup : CGROUP_ROOT;
}

uint32_t cgroup_child(uint32_t parent, const char *name)
{
    for (uint32_t i = 1u; i < cgroup_limit(); ++i) {
        const cgroup_t *at = cgroup_at(i);
        if (at->state == CGROUP_LIVE && at->parent == parent && strcmp(at->name, name) == 0) {
            return i;
        }
    }
    return CGROUP_MAX;
}

uint32_t cgroup_find(const char *path)
{
    uint32_t group = CGROUP_ROOT;
    char name[CGROUP_NAME_MAX];
    while (*path == '/') ++path;
    while (*path != '\0' && group < CGROUP_MAX) {
        const char *end = strchr(path, '/');
        const size_t length = end != NULL ? (size_t)(end - path) : strlen(path);
        if (length >= sizeof(name)) {
            return CGROUP_MAX;
        }
        memcpy(name, path, length);
        name[length] = '\0';
        group = cgroup_child(group, name);
        path += length;
        while (*path == '/') ++path;
    }
    return group;
}

static void build_path(uint32_t top, uint32_t group, char *out, uint32_t cap)
{
    uint32_t start = cap - 1u;
    out[start] = '\0';
    while (group != top && group != CGROUP_ROOT) {
        const cgroup_t *at = cgroup_at(group);
        const uint32_t length = (uint32_t)strlen(at->name);
        if (length + 1u > start) {
            break;
        }
        start -= length;
        memcpy(out + start, at->name, length);
        out[--start] = '/';
        group = at->parent;
    }
    if (out[start] == '\0' && start != 0u) {
        out[--start] = '/';
    }
    memmove(out, out + start, cap - start);
}

void cgroup_path(uint32_t group, char *out, uint32_t cap)
{
    build_path(CGROUP_ROOT, group, out, cap);
}

void cgroup_describe(int32_t pid, uint32_t viewer_root, char *out, uint32_t cap)
{
    const uint64_t irq = process_table_enter();
    process_t *proc = process_table_at(pid);
    const process_t *owner = proc != NULL ? process_table_owner_of(proc) : NULL;
    const uint32_t group = owner != NULL ? owner->cgroup : CGROUP_ROOT;
    uint32_t used = 0u;
    uint32_t top = viewer_root;
    for (; !cgroup_holds(top, group); top = cgroup_at(top)->parent) {
        used += (uint32_t)snprintf(out + used, cap - used, used + 4u < cap ? "/.." : "");
    }
    if (used == 0u || top != group) {
        build_path(top, group, out + used, cap - used);
    }
    if (cgroup_at(group)->state != CGROUP_LIVE) {
        const size_t length = strlen(out);
        (void)snprintf(out + length, cap - length, " (deleted)");
    }
    process_table_leave(irq);
}

int32_t process_cgroup_of(int32_t pid)
{
    int32_t group = -1;
    const uint64_t irq = process_table_enter();
    process_t *proc = process_table_at(pid);
    const process_t *owner = proc != NULL ? process_table_owner_of(proc) : NULL;
    if (owner != NULL && owner->state != PROCESS_STATE_UNUSED) {
        group = owner->cgroup;
    }
    process_table_leave(irq);
    return group;
}

uint32_t cgroup_live_count(void)
{
    uint32_t live, dying;
    cgroup_count_descendants(CGROUP_ROOT, &live, &dying);
    return live + 1u;
}

int32_t cgroup_set_for_child(uint32_t group)
{
    int32_t rc = 0;
    const uint64_t irq = process_table_enter();
    process_t *self = process_table_at(process_get_current_tid());
    if (self == NULL || !cgroup_is_live(group)) {
        rc = CGROUP_ERROR_NOT_FOUND;
    } else if (group != CGROUP_ROOT && cgroup_at(group)->enabled != 0u) {
        rc = CGROUP_ERROR_BUSY;
    } else {
        self->child_cgroup = (uint16_t)(group + 1u);
    }
    process_table_leave(irq);
    return rc;
}

static bool is_task(const process_t *proc)
{
    return proc->state != PROCESS_STATE_UNUSED && proc->state != PROCESS_STATE_DEAD;
}

static bool is_alive(const process_t *proc)
{
    return is_task(proc) && proc->state != PROCESS_STATE_ZOMBIE;
}

static uint64_t count_tasks_locked(uint32_t group)
{
    uint64_t count = 0u;
    for (int32_t i = 1; i < process_table_size(); ++i) {
        const process_t *proc = process_table_at(i);
        count += is_task(proc) && proc->cgroup != CGROUP_ROOT && cgroup_holds(group, proc->cgroup);
    }
    return count;
}

uint64_t cgroup_count_tasks(uint32_t group)
{
    const uint64_t irq = process_table_enter();
    const uint64_t count = count_tasks_locked(group);
    process_table_leave(irq);
    return count;
}

bool cgroup_admits_locked(uint32_t group)
{
    for (uint32_t at = group; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        cgroup_t *limits = cgroup_at(at);
        const uint64_t count = count_tasks_locked(at) + 1u;
        if (count > limits->pids_max) {
            ++limits->pids_events;
            for (; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
                ++cgroup_at(at)->pids_seq;
            }
            return false;
        }
        if (count > limits->pids_peak) {
            limits->pids_peak = count;
        }
    }
    return true;
}

static bool freezes(uint32_t group)
{
    for (; group != CGROUP_ROOT; group = cgroup_at(group)->parent) {
        if (cgroup_at(group)->wants_freeze) {
            return true;
        }
    }
    return false;
}

uint8_t cgroup_freeze_bit(const process_t *proc)
{
    return freezes(proc->cgroup) ? PROCESS_STOPPED_FREEZE : 0u;
}

static void measure_freeze_locked(uint32_t group, uint64_t now)
{
    cgroup_t *at = cgroup_at(group);
    if (freezes(group)) {
        at->freeze_start_ns = at->freeze_start_ns != 0u ? at->freeze_start_ns : now;
    } else if (at->freeze_start_ns != 0u) {
        at->frozen_ns += now - at->freeze_start_ns;
        at->freeze_start_ns = 0u;
    }
}

uint64_t cgroup_frozen_ns(uint32_t group)
{
    const uint64_t irq = process_table_enter();
    const cgroup_t *at = cgroup_at(group);
    const uint64_t since = at->freeze_start_ns;
    const uint64_t total = at->frozen_ns + (since != 0u ? timer_monotonic_ns() - since : 0u);
    process_table_leave(irq);
    return total;
}

static void note_member_locked(uint32_t group)
{
    for (; group != CGROUP_ROOT; group = cgroup_at(group)->parent) {
        cgroup_t *at = cgroup_at(group);
        if (!at->populated) {
            at->populated = true;
            __atomic_add_fetch(&at->event_seq, 1u, __ATOMIC_RELEASE);
        }
    }
}

void cgroup_adopt_locked(process_t *proc, uint32_t group)
{
    note_member_locked(group);
    proc->cgroup = (uint16_t)group;
    proc->cgroup_cpus = cgroup_at(group)->cpus_allowed;
    proc->cgroup_nodes = cgroup_at(group)->nodes_allowed;
    if (proc->cgroup_cpus != 0u && (proc->cpu_mask & proc->cgroup_cpus) == 0u) {
        proc->cpu_mask = 0u;
    }
    proc->stopped &= (uint8_t)~PROCESS_STOPPED_FREEZE;
    proc->stopped |= cgroup_freeze_bit(proc);
}

uint32_t cgroup_for_child_locked(process_t *caller)
{
    const uint32_t chosen = caller->child_cgroup;
    caller->child_cgroup = 0u;
    return chosen != 0u && cgroup_is_live(chosen - 1u) ? chosen - 1u : caller->cgroup;
}

static bool is_in_group(const process_t *proc, int32_t leader)
{
    return is_task(proc) && (process_table_pid_of(proc) == leader ||
                             (proc->is_thread && proc->memory_owner_pid == leader));
}

static void settle_locked(int32_t pid)
{
    const process_t *proc = process_table_at(pid);
    if (proc->state == PROCESS_STATE_READY && proc->stopped == 0u) {
        process_scheduler_kick_for_task(pid);
    } else {
        process_scheduler_kick_cpu_of(pid);
    }
}

static bool holds_processes_locked(uint32_t group)
{
    for (int32_t i = 1; i < process_table_size(); ++i) {
        const process_t *proc = process_table_at(i);
        if (is_alive(proc) && proc->cgroup == group) {
            return true;
        }
    }
    return false;
}

int32_t cgroup_move_process(uint32_t group, int32_t pid)
{
    int32_t rc = 0;
    const uint64_t irq = process_table_enter();
    process_t *proc = process_table_at(pid);
    process_t *owner = proc != NULL ? process_table_owner_of(proc) : NULL;
    if (!cgroup_is_live(group)) {
        rc = CGROUP_ERROR_NOT_FOUND;
    } else if (owner == NULL || !is_alive(owner)) {
        rc = CGROUP_ERROR_NO_PROCESS;
    } else if (process_table_pid_of(owner) <= 1) {
        rc = group == CGROUP_ROOT ? 0 : CGROUP_ERROR_INVALID;
    } else if (group != CGROUP_ROOT && cgroup_at(group)->enabled != 0u) {
        rc = CGROUP_ERROR_BUSY;
    } else {
        const int32_t leader = process_table_pid_of(owner);
        for (int32_t i = 1; i < process_table_size(); ++i) {
            process_t *thread = process_table_at(i);
            if (is_in_group(thread, leader)) {
                cgroup_charge_run(thread, timer_monotonic_ns());
                cgroup_adopt_locked(thread, group);
                settle_locked(i);
            }
        }
    }
    process_table_leave(irq);
    g_refresh_after_ns = 0u;
    return rc;
}

void cgroup_count_descendants(uint32_t group, uint32_t *live, uint32_t *dying)
{
    *live = 0u;
    *dying = 0u;
    for (uint32_t i = 1u; i < cgroup_limit(); ++i) {
        const cgroup_t *at = cgroup_at(i);
        if (at->state != CGROUP_FREE && i != group && cgroup_holds(group, i)) {
            *(at->state == CGROUP_LIVE ? live : dying) += 1u;
        }
    }
}

static bool is_a_namespace_root_locked(uint32_t group)
{
    for (int32_t i = 1; i < process_table_size(); ++i) {
        const process_t *proc = process_table_at(i);
        if (is_task(proc) && proc->namespaces.cgroup_root == group) {
            return true;
        }
    }
    return false;
}

static void collect_dying_locked(void)
{
    for (bool again = true; again;) {
        again = false;
        for (uint32_t i = 1u; i < g_limit; ++i) {
            cgroup_t *at = g_groups[i];
            if (at->state == CGROUP_DYING && at->held_by == 0u && cgroup_memory_is_empty(at) &&
                count_tasks_locked(i) == 0u && !is_a_namespace_root_locked(i)) {
                at->state = CGROUP_FREE;
                --cgroup_at(at->parent)->held_by;
                again = true;
            }
        }
    }
}

static bool has_room_locked(uint32_t parent)
{
    const uint32_t depth = cgroup_at(parent)->depth + 1u;
    for (uint32_t at = parent;; at = cgroup_at(at)->parent) {
        const cgroup_t *limits = cgroup_at(at);
        uint32_t live, dying;
        cgroup_count_descendants(at, &live, &dying);
        if (live >= limits->descendants_max || depth - limits->depth > limits->depth_max) {
            return false;
        }
        if (at == CGROUP_ROOT) {
            return true;
        }
    }
}

static uint32_t free_place_locked(cgroup_t **spare)
{
    collect_dying_locked();
    for (uint32_t i = 1u; i < g_limit; ++i) {
        if (g_groups[i]->state == CGROUP_FREE) {
            return i;
        }
    }
    if (g_limit >= CGROUP_MAX || *spare == NULL) {
        return CGROUP_MAX;
    }
    (*spare)->state = CGROUP_FREE;
    g_groups[g_limit] = *spare;
    *spare = NULL;
    __atomic_store_n(&g_limit, g_limit + 1u, __ATOMIC_RELEASE);
    return g_limit - 1u;
}

static void prepare_locked(cgroup_t *at, uint32_t parent, const char *name, uint32_t uid,
                           uint32_t gid)
{
    const uint32_t event_seq = at->event_seq;
    memset(at, 0, sizeof(*at));
    at->parent = (uint16_t)parent;
    at->depth = (uint16_t)(cgroup_at(parent)->depth + 1u);
    at->serial = ++g_serial;
    at->event_seq = event_seq + 1u;
    at->event_seen = at->event_seq;
    at->depth_max = UINT32_MAX;
    at->descendants_max = UINT32_MAX;
    at->pids_max = CGROUP_UNLIMITED;
    at->cpus_allowed = cgroup_at(parent)->cpus_allowed;
    at->nodes_allowed = cgroup_at(parent)->nodes_allowed;
    cgroup_cpu_reset(&at->cpu);
    cgroup_memory_reset(&at->memory);
    memcpy(at->name, name, strlen(name) + 1u);
    at->folder = (cgroup_owner_t){ uid, gid, 0755u };
    for (uint32_t i = 0u; i < CGROUP_FILE_KINDS; ++i) {
        at->file[i] = (cgroup_owner_t){ uid, gid, 0u };
    }
    at->state = CGROUP_LIVE;
}

int32_t cgroup_make(uint32_t parent, const char *name, uint32_t uid, uint32_t gid)
{
    if (name[0] == '\0' || strlen(name) >= CGROUP_NAME_MAX || strchr(name, '\n') != NULL) {
        return CGROUP_ERROR_INVALID;
    }
    cgroup_t *spare = malloc(sizeof(*spare));
    if (spare != NULL) {
        memset(spare, 0, sizeof(*spare));
    }
    int32_t rc = 0;
    const uint64_t irq = process_table_enter();
    if (!cgroup_is_live(parent)) {
        rc = CGROUP_ERROR_NOT_FOUND;
    } else if (cgroup_child(parent, name) < CGROUP_MAX) {
        rc = CGROUP_ERROR_EXISTS;
    } else if (!has_room_locked(parent)) {
        rc = CGROUP_ERROR_AGAIN;
    } else {
        const uint32_t place = free_place_locked(&spare);
        rc = place < CGROUP_MAX ? (int32_t)place : CGROUP_ERROR_NO_MEMORY;
        if (rc > 0) {
            prepare_locked(g_groups[place], parent, name, uid, gid);
            ++cgroup_at(parent)->held_by;
            measure_freeze_locked(place, timer_monotonic_ns());
            cgroup_weights_changed_locked();
        }
    }
    process_table_leave(irq);
    free(spare);
    return rc;
}

int32_t cgroup_remove(uint32_t group)
{
    if (group == CGROUP_ROOT) {
        return CGROUP_ERROR_BUSY;
    }
    int32_t rc = 0;
    const uint64_t irq = process_table_enter();
    uint32_t live = 0u;
    uint32_t dying = 0u;
    if (!cgroup_is_live(group)) {
        rc = CGROUP_ERROR_NOT_FOUND;
    } else {
        cgroup_count_descendants(group, &live, &dying);
        if (live != 0u || holds_processes_locked(group)) {
            rc = CGROUP_ERROR_BUSY;
        } else {
            cgroup_at(group)->state = CGROUP_DYING;
            ++cgroup_at(group)->event_seq;
            ebpf_cgroup_forget(group);
            collect_dying_locked();
            cgroup_weights_changed_locked();
        }
    }
    process_table_leave(irq);
    if (rc == 0) {
        poll_wait_notify();
    }
    return rc;
}

static void drop_settings(cgroup_t *at, uint8_t controllers)
{
    if ((controllers & CGROUP_CPU) != 0u) {
        at->cpu.weight = CGROUP_WEIGHT_DEFAULT;
        at->cpu.burst_ns = 0u;
        cgroup_cpu_set_quota(at, CGROUP_UNLIMITED, CGROUP_PERIOD_DEFAULT);
    }
    if ((controllers & CGROUP_MEMORY) != 0u) {
        at->memory.min = 0u;
        at->memory.low = 0u;
        at->memory.high = CGROUP_UNLIMITED;
        at->memory.max = CGROUP_UNLIMITED;
        at->memory.swap_max = CGROUP_UNLIMITED;
        at->memory.kills_all = false;
    }
    if ((controllers & CGROUP_PIDS) != 0u) {
        at->pids_max = CGROUP_UNLIMITED;
    }
}

int32_t cgroup_enable(uint32_t group, uint8_t on, uint8_t off)
{
    int32_t rc = 0;
    const uint64_t irq = process_table_enter();
    cgroup_t *at = cgroup_at(group);
    const uint8_t fresh = on & (uint8_t)~at->enabled;
    const uint8_t gone = off & at->enabled;
    if (!cgroup_is_live(group)) {
        rc = CGROUP_ERROR_NOT_FOUND;
    } else if ((fresh & (uint8_t)~cgroup_offered(group)) != 0u) {
        rc = CGROUP_ERROR_NOT_FOUND;
    } else if (group != CGROUP_ROOT && fresh != 0u && holds_processes_locked(group)) {
        rc = CGROUP_ERROR_BUSY;
    }
    for (uint32_t i = 1u; rc == 0 && gone != 0u && i < g_limit; ++i) {
        const cgroup_t *child = g_groups[i];
        if (child->state == CGROUP_LIVE && child->parent == group && (child->enabled & gone) != 0u) {
            rc = CGROUP_ERROR_BUSY;
        }
    }
    if (rc == 0) {
        at->enabled = (uint8_t)((at->enabled | fresh) & ~gone);
        for (uint32_t i = 1u; gone != 0u && i < g_limit; ++i) {
            if (g_groups[i]->state == CGROUP_LIVE && g_groups[i]->parent == group) {
                drop_settings(g_groups[i], gone);
            }
        }
        cgroup_weights_changed_locked();
    }
    process_table_leave(irq);
    if (rc == 0 && (gone & CGROUP_CPUSET) != 0u) {
        for (uint32_t i = 1u; i < cgroup_limit(); ++i) {
            if (cgroup_is_live(i) && cgroup_at(i)->parent == group) {
                (void)cgroup_set_cpus(i, 0u);
                (void)cgroup_set_nodes(i, 0u);
            }
        }
    }
    return rc;
}

void cgroup_freeze(uint32_t group, bool frozen)
{
    const uint64_t irq = process_table_enter();
    const bool before = freezes(group);
    cgroup_at(group)->wants_freeze = frozen;
    if (freezes(group) == before) {
        ++cgroup_at(group)->event_seq;
    }
    const uint64_t now = timer_monotonic_ns();
    for (uint32_t i = 1u; i < g_limit; ++i) {
        if (g_groups[i]->state == CGROUP_LIVE) {
            measure_freeze_locked(i, now);
        }
    }
    for (int32_t i = 1; i < process_table_size(); ++i) {
        process_t *proc = process_table_at(i);
        if (is_task(proc) && proc->cgroup != CGROUP_ROOT && cgroup_holds(group, proc->cgroup)) {
            cgroup_adopt_locked(proc, proc->cgroup);
            settle_locked(i);
        }
    }
    process_table_leave(irq);
    g_refresh_after_ns = 0u;
}

uint32_t cgroup_signal_all(uint32_t group, int32_t signum)
{
    uint32_t sent = 0u;
    const process_siginfo_t info = { .code = PROCESS_SI_KERNEL };
    const uint64_t irq = process_table_enter();
    for (int32_t i = 2; i < process_table_size(); ++i) {
        process_t *proc = process_table_at(i);
        if (is_alive(proc) && !proc->is_thread && proc->cgroup != CGROUP_ROOT &&
            cgroup_holds(group, proc->cgroup)) {
            (void)process_table_signal(proc, signum, &info, true);
            ++sent;
        }
    }
    process_table_leave(irq);
    return sent;
}

void cgroup_end_for_memory(uint32_t group)
{
    const process_siginfo_t info = { .code = PROCESS_SI_KERNEL };
    const uint64_t irq = process_table_enter();
    for (int32_t i = 2; i < process_table_size(); ++i) {
        process_t *proc = process_table_at(i);
        if (is_alive(proc) && !proc->is_thread && proc->cgroup != CGROUP_ROOT &&
            cgroup_holds(group, proc->cgroup) &&
            proc->memory_kill_bias > -PROCESS_MEMORY_KILL_BIAS_MAX) {
            cgroup_note_memory(proc->cgroup, &cgroup_at(proc->cgroup)->memory.kill_events);
            (void)process_table_signal(proc, SIGNAL_KILL, &info, true);
        }
    }
    process_table_leave(irq);
}

static bool has_come_to_rest(const process_t *proc)
{
    if ((proc->stopped & PROCESS_STOPPED_FREEZE) == 0u) {
        return false;
    }
    return (proc->stopped & PROCESS_STOPPED_TRACE) != 0u ||
           !process_scheduler_pid_in_use_on_any_cpu(process_table_pid_of(proc));
}

typedef struct {
    uint16_t alive[CGROUP_MAX];
    uint16_t moving[CGROUP_MAX];
} census_t;

static void take_census_locked(census_t *census)
{
    memset(census, 0, sizeof(*census));
    for (int32_t i = 1; i < process_table_size(); ++i) {
        const process_t *proc = process_table_at(i);
        if (!is_alive(proc) || proc->cgroup == CGROUP_ROOT) {
            continue;
        }
        const uint32_t moves = has_come_to_rest(proc) ? 0u : 1u;
        for (uint32_t at = proc->cgroup; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
            ++census->alive[at];
            census->moving[at] = (uint16_t)(census->moving[at] + moves);
        }
    }
}

void cgroup_count(uint32_t group, bool *populated, bool *frozen)
{
    census_t census;
    const uint64_t irq = process_table_enter();
    take_census_locked(&census);
    *populated = census.alive[group] != 0u;
    *frozen = freezes(group) && census.moving[group] == 0u;
    process_table_leave(irq);
}

static void tell(uint32_t group, const char *file)
{
    char path[sizeof(CGROUP_MOUNT) + CGROUP_PATH_MAX + 32u];
    char inside[CGROUP_PATH_MAX];
    cgroup_path(group, inside, sizeof(inside));
    (void)snprintf(path, sizeof(path), CGROUP_MOUNT "%s/%s", inside, file);
    fsnotify_emit(path, FSNOTIFY_MODIFY, false);
}

static bool is_still_settling(cgroup_t *at, bool moving, uint64_t now)
{
    if (!moving) {
        at->settling_since_ns = 0u;
        return false;
    }
    at->settling_since_ns = at->settling_since_ns != 0u ? at->settling_since_ns : now;
    return now - at->settling_since_ns < SETTLE_NS;
}

static bool report_changes(const census_t *census, uint64_t now)
{
    bool changed = false;
    for (uint32_t i = 1u; i < cgroup_limit(); ++i) {
        cgroup_t *at = cgroup_at(i);
        if (at->state != CGROUP_LIVE) {
            continue;
        }
        const bool populated = census->alive[i] != 0u;
        const bool frozen = freezes(i) && census->moving[i] == 0u;
        if (populated != at->populated || frozen != at->frozen) {
            at->populated = populated;
            at->frozen = frozen;
            __atomic_add_fetch(&at->event_seq, 1u, __ATOMIC_RELEASE);
        }
        const bool settling = is_still_settling(at, freezes(i) && census->moving[i] != 0u, now);
        if (at->event_seen != at->event_seq && !settling) {
            at->event_seen = at->event_seq;
            tell(i, "cgroup.events");
            changed = true;
        }
        if (at->memory_seen != at->memory_seq) {
            at->memory_seen = at->memory_seq;
            tell(i, "memory.events");
            changed = true;
        }
        if (at->pids_seen != at->pids_seq) {
            at->pids_seen = at->pids_seq;
            tell(i, "pids.events");
            changed = true;
        }
    }
    return changed;
}

void cgroup_refresh(void)
{
    if (cgroup_limit() <= 1u) {
        return;
    }
    const uint64_t now = timer_monotonic_ns();
    if (now < __atomic_load_n(&g_refresh_after_ns, __ATOMIC_RELAXED) ||
        __atomic_exchange_n(&g_refreshing, 1u, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }
    g_refresh_after_ns = now + REFRESH_NS;
    census_t census;
    const uint64_t irq = process_table_enter();
    take_census_locked(&census);
    process_table_leave(irq);
    if (report_changes(&census, now)) {
        fsnotify_wake_readers();
        poll_wait_notify();
    }
    __atomic_store_n(&g_refreshing, 0u, __ATOMIC_RELEASE);
}

uint32_t cgroup_list(uint32_t group, bool threads, int32_t *out, uint32_t cap)
{
    uint32_t count = 0u;
    const uint64_t irq = process_table_enter();
    for (int32_t i = 1; i < process_table_size() && count < cap; ++i) {
        const process_t *proc = process_table_at(i);
        if (is_alive(proc) && proc->cgroup == group && (threads || !proc->is_thread)) {
            out[count++] = i;
        }
    }
    process_table_leave(irq);
    return count;
}

static uint64_t online_cpus(void)
{
    const uint32_t count = smp_get_cpu_count();
    return count >= 64u ? UINT64_MAX : (1ull << count) - 1ull;
}

static void spread_sets_locked(uint32_t depth)
{
    bool deeper = false;
    for (uint32_t i = 1u; i < g_limit; ++i) {
        cgroup_t *at = g_groups[i];
        if (at->state == CGROUP_FREE || at->depth != depth) {
            deeper = deeper || (at->state != CGROUP_FREE && at->depth > depth);
            continue;
        }
        const uint64_t above = cgroup_at(at->parent)->cpus_allowed;
        const uint64_t from = above != 0u ? above : online_cpus();
        const uint64_t own = at->cpus & from;
        at->cpus_allowed = own != 0u && own != online_cpus() ? own : above;
        const uint8_t all_nodes = numa_nodes_with_memory();
        const uint8_t nodes_above = cgroup_at(at->parent)->nodes_allowed;
        const uint8_t own_nodes = at->nodes & (nodes_above != 0u ? nodes_above : all_nodes);
        at->nodes_allowed = own_nodes != 0u && own_nodes != all_nodes ? own_nodes : nodes_above;
    }
    if (deeper) {
        spread_sets_locked(depth + 1u);
    }
}

static void apply_sets_locked(uint32_t group)
{
    spread_sets_locked(1u);
    for (int32_t i = 1; i < process_table_size(); ++i) {
        process_t *proc = process_table_at(i);
        if (is_task(proc) && proc->cgroup != CGROUP_ROOT && cgroup_holds(group, proc->cgroup)) {
            cgroup_adopt_locked(proc, proc->cgroup);
            settle_locked(i);
        }
    }
}

bool cgroup_set_cpus(uint32_t group, uint64_t cpus)
{
    if ((cpus & ~online_cpus()) != 0u) {
        return false;
    }
    const uint64_t irq = process_table_enter();
    cgroup_at(group)->cpus = cpus;
    apply_sets_locked(group);
    process_table_leave(irq);
    return true;
}

bool cgroup_set_nodes(uint32_t group, uint64_t nodes)
{
    if ((nodes & ~(uint64_t)numa_nodes_with_memory()) != 0u) {
        return false;
    }
    const uint64_t irq = process_table_enter();
    cgroup_at(group)->nodes = (uint8_t)nodes;
    apply_sets_locked(group);
    process_table_leave(irq);
    return true;
}
