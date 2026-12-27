#include "Core/VFS/CgroupFiles.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/VFS/VFS_Access.h"
#include "Core/Memory/Swap.h"
#include "Core/Timer/Timer.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"

#define IN_ROOT    1u
#define IN_OTHERS  2u
#define EVERYWHERE 3u

#define NS_PER_US     1000ull
#define PERIOD_US_MIN 1000ull
#define PERIOD_US_MAX 1000000ull
#define QUOTA_US_MAX  (1000000ull * 3600ull)
#define WEIGHT_MAX    10000u
#define DEPTH_ANY     UINT32_MAX
#define SIGNAL_KILL   9

typedef enum {
    MEMORY_MIN, MEMORY_LOW, MEMORY_HIGH, MEMORY_MAX, MEMORY_SWAP_MAX, MEMORY_CURRENT,
    MEMORY_PEAK, MEMORY_SWAP_CURRENT, MEMORY_SWAP_PEAK, MEMORY_STORED,
} memory_value_t;

typedef struct {
    const char *name;
    uint8_t bit;
} controller_t;

static const controller_t g_controllers[] = {
    { "cpuset", CGROUP_CPUSET },
    { "cpu", CGROUP_CPU },
    { "memory", CGROUP_MEMORY },
    { "pids", CGROUP_PIDS },
};
#define CONTROLLER_COUNT (sizeof(g_controllers) / sizeof(g_controllers[0]))

static void put(cgroup_text_t *out, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    const int n = vsnprintf(out->text + out->used, out->cap - out->used, format, args);
    va_end(args);
    if (n > 0 && (uint32_t)n < out->cap - out->used) {
        out->used += (uint32_t)n;
    }
}

static void put_limit(cgroup_text_t *out, uint64_t value)
{
    if (value == CGROUP_UNLIMITED) {
        put(out, "max\n");
    } else {
        put(out, "%llu\n", (unsigned long long)value);
    }
}

static const char *skip_blanks(const char *at)
{
    while (*at == ' ' || *at == '\t' || *at == '\n') ++at;
    return at;
}

static bool read_number(const char **at, uint64_t *value)
{
    const char *p = skip_blanks(*at);
    uint64_t sum = 0u;
    if (*p < '0' || *p > '9') {
        return false;
    }
    for (; *p >= '0' && *p <= '9'; ++p) {
        if (sum > (UINT64_MAX - 9u) / 10u) {
            return false;
        }
        sum = sum * 10u + (uint64_t)(*p - '0');
    }
    *value = sum;
    *at = p;
    return true;
}

static bool is_end(const char *at)
{
    return *skip_blanks(at) == '\0';
}

static bool read_limit(const char **at, uint64_t *value)
{
    const char *p = skip_blanks(*at);
    if (strncmp(p, "max", 3) == 0) {
        *value = CGROUP_UNLIMITED;
        *at = p + 3;
        return true;
    }
    return read_number(at, value);
}

static bool read_bytes(const char *text, uint64_t *value)
{
    if (!read_limit(&text, value)) {
        return false;
    }
    if (*value != CGROUP_UNLIMITED) {
        static const char units[] = "KMGT";
        const char upper = *text >= 'a' && *text <= 'z' ? (char)(*text - 'a' + 'A') : *text;
        const char *unit = upper != '\0' ? strchr(units, upper) : NULL;
        if (unit != NULL) {
            const uint32_t shift = 10u * ((uint32_t)(unit - units) + 1u);
            if (*value > UINT64_MAX >> shift) {
                return false;
            }
            *value <<= shift;
            ++text;
        }
        *value &= ~((uint64_t)PAGE_SIZE - 1u);
    }
    return is_end(text);
}

static bool read_flag(const char *text, bool *value)
{
    uint64_t number;
    if (!read_number(&text, &number) || number > 1u || !is_end(text)) {
        return false;
    }
    *value = number != 0u;
    return true;
}

static void show_controllers(uint32_t group, uint32_t enabled, cgroup_text_t *out)
{
    const uint8_t mask = enabled != 0u ? cgroup_at(group)->enabled : cgroup_offered(group);
    const char *gap = "";
    for (uint32_t i = 0u; i < CONTROLLER_COUNT; ++i) {
        if ((mask & g_controllers[i].bit) != 0u) {
            put(out, "%s%s", gap, g_controllers[i].name);
            gap = " ";
        }
    }
    put(out, "\n");
}

static int32_t store_controllers(uint32_t group, uint32_t which, const char *text)
{
    uint8_t on = 0u;
    uint8_t off = 0u;
    (void)which;
    for (text = skip_blanks(text); *text != '\0'; text = skip_blanks(text)) {
        const char sign = *text++;
        const size_t length = strcspn(text, " \t\n");
        uint8_t bit = 0u;
        for (uint32_t i = 0u; i < CONTROLLER_COUNT; ++i) {
            if (strlen(g_controllers[i].name) == length &&
                strncmp(text, g_controllers[i].name, length) == 0) {
                bit = g_controllers[i].bit;
            }
        }
        if (bit == 0u || (sign != '+' && sign != '-')) {
            return CGROUP_ERROR_INVALID;
        }
        on = (uint8_t)(sign == '+' ? on | bit : on & ~bit);
        off = (uint8_t)(sign == '-' ? off | bit : off & ~bit);
        text += length;
    }
    return cgroup_enable(group, on, off);
}

static void show_members(uint32_t group, uint32_t threads, cgroup_text_t *out)
{
    int32_t *members = malloc(OS_CONFIG_PROCESS_MAX_COUNT * sizeof(*members));
    if (members == NULL) {
        return;
    }
    const uint32_t count = cgroup_list(group, threads != 0u, members, OS_CONFIG_PROCESS_MAX_COUNT);
    for (uint32_t i = 0u; i < count; ++i) {
        put(out, "%d\n", (int)process_pid_as_seen_by_current(members[i]));
    }
    free(members);
}

static bool read_member(const char *text, int32_t *pid)
{
    uint64_t number;
    if (!read_number(&text, &number) || !is_end(text) || number > INT32_MAX) {
        return false;
    }
    *pid = number == 0u ? process_get_current_tid()
                        : process_pid_from_current_view((int32_t)number);
    return true;
}

static int32_t store_member(uint32_t group, uint32_t threads, const char *text)
{
    int32_t pid;
    if (!read_member(text, &pid)) {
        return CGROUP_ERROR_INVALID;
    }
    const int32_t before = process_cgroup_of(pid);
    if (before < 0) {
        return CGROUP_ERROR_NO_PROCESS;
    }
    if (threads != 0u) {
        return (uint32_t)before == group ? 0 : CGROUP_ERROR_REFUSED;
    }
    return cgroup_move_process(group, pid);
}

static void show_type(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)group;
    (void)which;
    put(out, "domain\n");
}

static int32_t store_type(uint32_t group, uint32_t which, const char *text)
{
    (void)group;
    (void)which;
    const char *at = skip_blanks(text);
    return strncmp(at, "threaded", 8) == 0 && is_end(at + 8) ? CGROUP_ERROR_REFUSED
                                                            : CGROUP_ERROR_INVALID;
}

static void show_events(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    bool populated, frozen;
    (void)which;
    cgroup_count(group, &populated, &frozen);
    put(out, "populated %d\nfrozen %d\n", populated ? 1 : 0, frozen ? 1 : 0);
}

static void show_structure(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    uint32_t live, dying;
    (void)which;
    cgroup_count_descendants(group, &live, &dying);
    put(out, "nr_descendants %u\nnr_dying_descendants %u\n", live, dying);
}

static void show_frozen_time(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)which;
    put(out, "frozen_usec %llu\n", (unsigned long long)(cgroup_frozen_ns(group) / NS_PER_US));
}

static void show_bound(uint32_t group, uint32_t depth, cgroup_text_t *out)
{
    const cgroup_t *at = cgroup_at(group);
    const uint32_t value = depth != 0u ? at->depth_max : at->descendants_max;
    put_limit(out, value == DEPTH_ANY ? CGROUP_UNLIMITED : value);
}

static int32_t store_bound(uint32_t group, uint32_t depth, const char *text)
{
    uint64_t value;
    if (!read_limit(&text, &value) || !is_end(text)) {
        return CGROUP_ERROR_INVALID;
    }
    if (value != CGROUP_UNLIMITED && value > INT32_MAX) {
        return CGROUP_ERROR_RANGE;
    }
    cgroup_t *at = cgroup_at(group);
    uint32_t *place = depth != 0u ? &at->depth_max : &at->descendants_max;
    *place = value == CGROUP_UNLIMITED ? DEPTH_ANY : (uint32_t)value;
    return 0;
}

static void show_freeze(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)which;
    put(out, "%d\n", cgroup_at(group)->wants_freeze ? 1 : 0);
}

static int32_t store_freeze(uint32_t group, uint32_t which, const char *text)
{
    bool frozen;
    (void)which;
    if (!read_flag(text, &frozen)) {
        return CGROUP_ERROR_INVALID;
    }
    cgroup_freeze(group, frozen);
    return 0;
}

static int32_t store_kill(uint32_t group, uint32_t which, const char *text)
{
    bool kill;
    (void)which;
    if (!read_flag(text, &kill)) {
        return CGROUP_ERROR_INVALID;
    }
    if (!kill) {
        return CGROUP_ERROR_RANGE;
    }
    (void)cgroup_signal_all(group, SIGNAL_KILL);
    return 0;
}

static uint64_t whole_system_ns(void)
{
    const uint32_t cpus = smp_get_cpu_count();
    uint64_t idle = 0u;
    for (uint32_t i = 0u; i < cpus; ++i) {
        idle += process_scheduler_get_idle_ns(i);
    }
    const uint64_t all = timer_monotonic_ns() * cpus;
    return all > idle ? all - idle : 0u;
}

static void show_cpu_stat(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    const cgroup_cpu_t *cpu = &cgroup_at(group)->cpu;
    const uint64_t usage = (group == CGROUP_ROOT ? whole_system_ns() : cpu->usage_ns) / NS_PER_US;
    (void)which;
    put(out, "usage_usec %llu\nuser_usec %llu\nsystem_usec 0\nnice_usec %llu\n",
        (unsigned long long)usage, (unsigned long long)usage,
        (unsigned long long)(cpu->nice_ns / NS_PER_US));
    if (group != CGROUP_ROOT && (cgroup_offered(group) & CGROUP_CPU) != 0u) {
        put(out, "nr_periods %llu\nnr_throttled %llu\nthrottled_usec %llu\n",
            (unsigned long long)cpu->periods, (unsigned long long)cpu->stopped_periods,
            (unsigned long long)(cpu->stopped_ns / NS_PER_US));
    }
}

static void show_weight(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)which;
    put(out, "%u\n", cgroup_at(group)->cpu.weight);
}

static int32_t store_weight(uint32_t group, uint32_t which, const char *text)
{
    uint64_t weight;
    (void)which;
    if (!read_number(&text, &weight) || !is_end(text)) {
        return CGROUP_ERROR_INVALID;
    }
    if (weight == 0u || weight > WEIGHT_MAX) {
        return CGROUP_ERROR_RANGE;
    }
    cgroup_at(group)->cpu.weight = (uint32_t)weight;
    return 0;
}

static uint32_t weight_of_nice(int32_t nice)
{
    uint64_t weight = CGROUP_WEIGHT_DEFAULT * 1024ull;
    for (int32_t i = nice; i > 0; --i) weight = weight * 4u / 5u;
    for (int32_t i = nice; i < 0; ++i) weight = weight * 5u / 4u;
    weight = (weight + 512u) / 1024u;
    return weight == 0u ? 1u : weight > WEIGHT_MAX ? WEIGHT_MAX : (uint32_t)weight;
}

static void show_weight_nice(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    const uint32_t weight = cgroup_at(group)->cpu.weight;
    int32_t best = 0;
    uint32_t least = UINT32_MAX;
    (void)which;
    for (int32_t nice = -20; nice <= 19; ++nice) {
        const uint32_t at = weight_of_nice(nice);
        const uint32_t distance = at > weight ? at - weight : weight - at;
        if (distance < least) {
            least = distance;
            best = nice;
        }
    }
    put(out, "%d\n", (int)best);
}

static int32_t store_weight_nice(uint32_t group, uint32_t which, const char *text)
{
    uint64_t number;
    (void)which;
    text = skip_blanks(text);
    const bool negative = *text == '-';
    text += negative ? 1 : 0;
    if (!read_number(&text, &number) || !is_end(text)) {
        return CGROUP_ERROR_INVALID;
    }
    if (number > (negative ? 20u : 19u)) {
        return CGROUP_ERROR_RANGE;
    }
    cgroup_at(group)->cpu.weight = weight_of_nice(negative ? -(int32_t)number : (int32_t)number);
    return 0;
}

static void show_quota(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    const cgroup_cpu_t *cpu = &cgroup_at(group)->cpu;
    (void)which;
    if (cpu->quota_ns == CGROUP_UNLIMITED) {
        put(out, "max %llu\n", (unsigned long long)(cpu->period_ns / NS_PER_US));
    } else {
        put(out, "%llu %llu\n", (unsigned long long)(cpu->quota_ns / NS_PER_US),
            (unsigned long long)(cpu->period_ns / NS_PER_US));
    }
}

static int32_t store_quota(uint32_t group, uint32_t which, const char *text)
{
    cgroup_t *at = cgroup_at(group);
    uint64_t quota;
    uint64_t period = at->cpu.period_ns / NS_PER_US;
    (void)which;
    if (!read_limit(&text, &quota) || (!is_end(text) && !read_number(&text, &period)) ||
        !is_end(text) || period < PERIOD_US_MIN || period > PERIOD_US_MAX ||
        (quota != CGROUP_UNLIMITED && (quota < PERIOD_US_MIN || quota > QUOTA_US_MAX))) {
        return CGROUP_ERROR_INVALID;
    }
    if (quota != CGROUP_UNLIMITED && at->cpu.burst_ns > quota * NS_PER_US) {
        return CGROUP_ERROR_INVALID;
    }
    cgroup_cpu_set_quota(at, quota == CGROUP_UNLIMITED ? quota : quota * NS_PER_US,
                         period * NS_PER_US);
    return 0;
}

static void show_burst(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)which;
    put(out, "%llu\n", (unsigned long long)(cgroup_at(group)->cpu.burst_ns / NS_PER_US));
}

static int32_t store_burst(uint32_t group, uint32_t which, const char *text)
{
    cgroup_cpu_t *cpu = &cgroup_at(group)->cpu;
    uint64_t burst;
    (void)which;
    if (!read_number(&text, &burst) || !is_end(text) || burst > QUOTA_US_MAX ||
        (cpu->quota_ns != CGROUP_UNLIMITED && burst * NS_PER_US > cpu->quota_ns)) {
        return CGROUP_ERROR_INVALID;
    }
    cpu->burst_ns = burst * NS_PER_US;
    return 0;
}

static void show_cpus(uint32_t group, uint32_t effective, cgroup_text_t *out)
{
    const uint32_t count = smp_get_cpu_count();
    const uint64_t online = count >= 64u ? UINT64_MAX : (1ull << count) - 1ull;
    uint64_t mask = effective != 0u ? cgroup_at(group)->cpus_allowed : cgroup_at(group)->cpus;
    const char *gap = "";
    if (effective != 0u && mask == 0u) {
        mask = online;
    }
    for (uint32_t cpu = 0u; cpu < 64u; ++cpu) {
        if ((mask & (1ull << cpu)) == 0u) {
            continue;
        }
        const uint32_t first = cpu;
        while (cpu + 1u < 64u && (mask & (1ull << (cpu + 1u))) != 0u) ++cpu;
        put(out, first == cpu ? "%s%u" : "%s%u-%u", gap, first, cpu);
        gap = ",";
    }
    put(out, "\n");
}

static bool read_cpu_list(const char *text, uint64_t *mask)
{
    *mask = 0u;
    if (is_end(text)) {
        return true;
    }
    for (;;) {
        uint64_t first, last;
        if (!read_number(&text, &first)) {
            return false;
        }
        last = first;
        if (*text == '-') {
            ++text;
            if (!read_number(&text, &last)) {
                return false;
            }
        }
        if (last < first || last >= 64u) {
            return false;
        }
        for (uint64_t cpu = first; cpu <= last; ++cpu) {
            *mask |= 1ull << cpu;
        }
        if (*text != ',') {
            return is_end(text);
        }
        ++text;
    }
}

static int32_t store_cpus(uint32_t group, uint32_t which, const char *text)
{
    uint64_t mask;
    (void)which;
    return read_cpu_list(text, &mask) && cgroup_set_cpus(group, mask) ? 0 : CGROUP_ERROR_INVALID;
}

static void show_nodes(uint32_t group, uint32_t effective, cgroup_text_t *out)
{
    (void)group;
    put(out, effective != 0u ? "0\n" : "\n");
}

static int32_t store_nodes(uint32_t group, uint32_t which, const char *text)
{
    uint64_t node;
    (void)group;
    (void)which;
    return is_end(text) || (read_number(&text, &node) && node == 0u && is_end(text))
               ? 0 : CGROUP_ERROR_INVALID;
}

static uint64_t *memory_place(cgroup_memory_t *memory, uint32_t which)
{
    switch (which) {
        case MEMORY_MIN:      return &memory->min;
        case MEMORY_LOW:      return &memory->low;
        case MEMORY_HIGH:     return &memory->high;
        case MEMORY_MAX:      return &memory->max;
        case MEMORY_SWAP_MAX: return &memory->swap_max;
        default:              return NULL;
    }
}

static void show_memory(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    cgroup_t *at = cgroup_at(group);
    const uint64_t *place = memory_place(&at->memory, which);
    if (place != NULL) {
        put_limit(out, *place);
        return;
    }
    const uint64_t value = which == MEMORY_CURRENT ? cgroup_memory_used(at)
                           : which == MEMORY_PEAK  ? at->memory.peak
                           : which == MEMORY_STORED ? at->memory.stored_bytes
                           : which == MEMORY_SWAP_PEAK
                               ? at->memory.stored_peak
                               : at->memory.stored_pages * PAGE_SIZE;
    put(out, "%llu\n", (unsigned long long)value);
}

static int32_t store_memory(uint32_t group, uint32_t which, const char *text)
{
    uint64_t *place = memory_place(&cgroup_at(group)->memory, which);
    uint64_t value;
    if (place == NULL || !read_bytes(text, &value)) {
        return CGROUP_ERROR_INVALID;
    }
    *place = value;
    if (which == MEMORY_MAX || which == MEMORY_HIGH) {
        cgroup_memory_enforce(group);
    }
    return 0;
}

static int32_t store_reclaim(uint32_t group, uint32_t which, const char *text)
{
    uint64_t bytes;
    (void)which;
    if (!read_bytes(text, &bytes) || bytes == CGROUP_UNLIMITED) {
        return CGROUP_ERROR_INVALID;
    }
    const uint64_t pages = bytes / PAGE_SIZE;
    return cgroup_memory_reclaim(group, pages) >= pages ? 0 : CGROUP_ERROR_AGAIN;
}

static void show_memory_events(uint32_t group, uint32_t local, cgroup_text_t *out)
{
    uint64_t sums[5] = { 0 };
    for (uint32_t i = 0u; i < cgroup_limit(); ++i) {
        const cgroup_t *at = cgroup_at(i);
        if (at->state == CGROUP_FREE || (i != group && (local != 0u || !cgroup_holds(group, i)))) {
            continue;
        }
        const cgroup_memory_t *memory = &at->memory;
        sums[0] += memory->high_events;
        sums[1] += memory->max_events;
        sums[2] += memory->oom_events;
        sums[3] += memory->kill_events;
        sums[4] += memory->group_kill_events;
    }
    put(out, "low 0\nhigh %llu\nmax %llu\noom %llu\noom_kill %llu\noom_group_kill %llu\n",
        (unsigned long long)sums[0], (unsigned long long)sums[1], (unsigned long long)sums[2],
        (unsigned long long)sums[3], (unsigned long long)sums[4]);
}

static void show_swap_events(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)which;
    put(out, "high 0\nmax %llu\nfail 0\n",
        (unsigned long long)cgroup_at(group)->memory.stored_max_events);
}

static void show_memory_stat(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    const cgroup_memory_t *memory = &cgroup_at(group)->memory;
    (void)which;
    const uint64_t shared = memory->shared_pages;
    const uint64_t pages = memory->pages;
    if (group == CGROUP_ROOT) {
        swap_stats_t swap;
        swap_get_stats(&swap);
        put(out, "anon %llu\nfile 0\nshmem 0\nzswap %llu\nzswapped %llu\n",
            (unsigned long long)((get_total_memory_pages() - memory_free_pages()) * PAGE_SIZE),
            (unsigned long long)(swap.pool_pages * PAGE_SIZE),
            (unsigned long long)(swap.used_pages * PAGE_SIZE));
        return;
    }
    put(out, "anon %llu\nfile %llu\nkernel 0\nshmem %llu\nzswap %llu\nzswapped %llu\n",
        (unsigned long long)((pages > shared ? pages - shared : 0u) * PAGE_SIZE),
        (unsigned long long)(shared * PAGE_SIZE), (unsigned long long)(shared * PAGE_SIZE),
        (unsigned long long)memory->stored_bytes,
        (unsigned long long)(memory->stored_pages * PAGE_SIZE));
}

static void show_kills_all(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)which;
    put(out, "%d\n", cgroup_at(group)->memory.kills_all ? 1 : 0);
}

static int32_t store_kills_all(uint32_t group, uint32_t which, const char *text)
{
    bool all;
    (void)which;
    if (!read_flag(text, &all)) {
        return CGROUP_ERROR_INVALID;
    }
    cgroup_at(group)->memory.kills_all = all;
    return 0;
}

static void show_pids(uint32_t group, uint32_t peak, cgroup_text_t *out)
{
    put(out, "%llu\n", (unsigned long long)(peak != 0u ? cgroup_at(group)->pids_peak
                                                       : cgroup_count_tasks(group)));
}

static void show_pids_max(uint32_t group, uint32_t which, cgroup_text_t *out)
{
    (void)which;
    put_limit(out, cgroup_at(group)->pids_max);
}

static int32_t store_pids_max(uint32_t group, uint32_t which, const char *text)
{
    uint64_t value;
    (void)which;
    if (!read_limit(&text, &value) || !is_end(text) ||
        (value != CGROUP_UNLIMITED && value > INT32_MAX)) {
        return CGROUP_ERROR_INVALID;
    }
    cgroup_at(group)->pids_max = value;
    return 0;
}

static void show_pids_events(uint32_t group, uint32_t local, cgroup_text_t *out)
{
    uint64_t refused = cgroup_at(group)->pids_events;
    for (uint32_t i = 1u; local == 0u && i < cgroup_limit(); ++i) {
        const cgroup_t *at = cgroup_at(i);
        if (i != group && at->state != CGROUP_FREE && cgroup_holds(group, i)) {
            refused += at->pids_events;
        }
    }
    put(out, "max %llu\n", (unsigned long long)refused);
}

#define PROCS_FILE 0u

static const cgroup_file_t g_files[] = {
    { "cgroup.procs", 0u, EVERYWHERE, 0644u, 0u, show_members, store_member },
    { "cgroup.controllers", 0u, EVERYWHERE, 0444u, 0u, show_controllers, NULL },
    { "cgroup.subtree_control", 0u, EVERYWHERE, 0644u, 1u, show_controllers, store_controllers },
    { "cgroup.threads", 0u, EVERYWHERE, 0644u, 1u, show_members, store_member },
    { "cgroup.stat", 0u, EVERYWHERE, 0444u, 0u, show_structure, NULL },
    { "cgroup.stat.local", 0u, IN_OTHERS, 0444u, 0u, show_frozen_time, NULL },
    { "cgroup.max.depth", 0u, EVERYWHERE, 0644u, 1u, show_bound, store_bound },
    { "cgroup.max.descendants", 0u, EVERYWHERE, 0644u, 0u, show_bound, store_bound },
    { "cgroup.type", 0u, IN_OTHERS, 0644u, 0u, show_type, store_type },
    { "cgroup.events", 0u, IN_OTHERS, 0444u, 0u, show_events, NULL },
    { "cgroup.freeze", 0u, IN_OTHERS, 0644u, 0u, show_freeze, store_freeze },
    { "cgroup.kill", 0u, IN_OTHERS, 0200u, 0u, NULL, store_kill },
    { "cpu.stat", 0u, EVERYWHERE, 0444u, 0u, show_cpu_stat, NULL },
    { "cpu.weight", CGROUP_CPU, IN_OTHERS, 0644u, 0u, show_weight, store_weight },
    { "cpu.weight.nice", CGROUP_CPU, IN_OTHERS, 0644u, 0u, show_weight_nice, store_weight_nice },
    { "cpu.max", CGROUP_CPU, IN_OTHERS, 0644u, 0u, show_quota, store_quota },
    { "cpu.max.burst", CGROUP_CPU, IN_OTHERS, 0644u, 0u, show_burst, store_burst },
    { "cpuset.cpus", CGROUP_CPUSET, IN_OTHERS, 0644u, 0u, show_cpus, store_cpus },
    { "cpuset.cpus.effective", CGROUP_CPUSET, EVERYWHERE, 0444u, 1u, show_cpus, NULL },
    { "cpuset.mems", CGROUP_CPUSET, IN_OTHERS, 0644u, 0u, show_nodes, store_nodes },
    { "cpuset.mems.effective", CGROUP_CPUSET, EVERYWHERE, 0444u, 1u, show_nodes, NULL },
    { "memory.current", CGROUP_MEMORY, IN_OTHERS, 0444u, MEMORY_CURRENT, show_memory, NULL },
    { "memory.peak", CGROUP_MEMORY, IN_OTHERS, 0444u, MEMORY_PEAK, show_memory, NULL },
    { "memory.min", CGROUP_MEMORY, IN_OTHERS, 0644u, MEMORY_MIN, show_memory, store_memory },
    { "memory.low", CGROUP_MEMORY, IN_OTHERS, 0644u, MEMORY_LOW, show_memory, store_memory },
    { "memory.high", CGROUP_MEMORY, IN_OTHERS, 0644u, MEMORY_HIGH, show_memory, store_memory },
    { "memory.max", CGROUP_MEMORY, IN_OTHERS, 0644u, MEMORY_MAX, show_memory, store_memory },
    { "memory.reclaim", CGROUP_MEMORY, IN_OTHERS, 0200u, 0u, NULL, store_reclaim },
    { "memory.oom.group", CGROUP_MEMORY, IN_OTHERS, 0644u, 0u, show_kills_all, store_kills_all },
    { "memory.events", CGROUP_MEMORY, IN_OTHERS, 0444u, 0u, show_memory_events, NULL },
    { "memory.events.local", CGROUP_MEMORY, IN_OTHERS, 0444u, 1u, show_memory_events, NULL },
    { "memory.stat", CGROUP_MEMORY, EVERYWHERE, 0444u, 0u, show_memory_stat, NULL },
    { "memory.swap.current", CGROUP_MEMORY, IN_OTHERS, 0444u, MEMORY_SWAP_CURRENT, show_memory, NULL },
    { "memory.swap.peak", CGROUP_MEMORY, IN_OTHERS, 0444u, MEMORY_SWAP_PEAK, show_memory, NULL },
    { "memory.swap.max", CGROUP_MEMORY, IN_OTHERS, 0644u, MEMORY_SWAP_MAX, show_memory, store_memory },
    { "memory.swap.events", CGROUP_MEMORY, IN_OTHERS, 0444u, 0u, show_swap_events, NULL },
    { "memory.zswap.current", CGROUP_MEMORY, IN_OTHERS, 0444u, MEMORY_STORED, show_memory, NULL },
    { "pids.current", CGROUP_PIDS, IN_OTHERS, 0444u, 0u, show_pids, NULL },
    { "pids.peak", CGROUP_PIDS, IN_OTHERS, 0444u, 1u, show_pids, NULL },
    { "pids.max", CGROUP_PIDS, IN_OTHERS, 0644u, 0u, show_pids_max, store_pids_max },
    { "pids.events", CGROUP_PIDS, IN_OTHERS, 0444u, 0u, show_pids_events, NULL },
    { "pids.events.local", CGROUP_PIDS, IN_OTHERS, 0444u, 1u, show_pids_events, NULL },
};
#define FILE_COUNT ((uint32_t)(sizeof(g_files) / sizeof(g_files[0])))
_Static_assert(sizeof(g_files) / sizeof(g_files[0]) <= CGROUP_FILE_KINDS, "too many files");

static bool may_change_members(uint32_t group, uint32_t uid)
{
    const cgroup_owner_t *owner = &cgroup_at(group)->file[PROCS_FILE];
    uint32_t mode = owner->mode != 0u ? owner->mode : g_files[PROCS_FILE].mode;
    if (owner->uid == uid) {
        mode >>= 6u;
    } else if (process_in_group(owner->gid)) {
        mode >>= 3u;
    }
    return uid == 0u || (mode & VFS_MAY_WRITE) != 0u;
}

bool cgroup_opener_may(uint32_t kind, uint32_t group, uint32_t uid, const char *text)
{
    int32_t pid;
    if (g_files[kind].store != store_member || !read_member(text, &pid)) {
        return true;
    }
    const int32_t before = process_cgroup_of(pid);
    uint32_t shared = before > 0 ? (uint32_t)before : CGROUP_ROOT;
    while (!cgroup_holds(shared, group)) {
        shared = cgroup_at(shared)->parent;
    }
    return before < 0 || may_change_members(shared, uid);
}

uint32_t cgroup_file_count(void)
{
    return FILE_COUNT;
}

const cgroup_file_t *cgroup_file_at(uint32_t kind)
{
    return &g_files[kind];
}

bool cgroup_file_is_in(uint32_t kind, uint32_t group)
{
    const cgroup_file_t *file = &g_files[kind];
    const uint32_t place = group == CGROUP_ROOT ? IN_ROOT : IN_OTHERS;
    return (file->places & place) != 0u &&
           (file->controller == 0u || (cgroup_offered(group) & file->controller) != 0u);
}
