#include "Core/Process/CgroupInternal.h"

#include <string.h>

#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"

#define LAG_MAX_NS (24ull * 1000ull * 1000ull)

static spinlock_t g_lock;
static bool g_weights_matter;
static uint32_t g_quota_groups;
static uint16_t g_own_tasks[CGROUP_MAX];

static uint64_t enter(void)
{
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_lock);
    return irq;
}

static void leave(uint64_t irq)
{
    spinlock_unlock(&g_lock);
    irq_restore(irq);
}

void cgroup_cpu_reset(cgroup_cpu_t *cpu)
{
    memset(cpu, 0, sizeof(*cpu));
    cpu->weight = CGROUP_WEIGHT_DEFAULT;
    cpu->quota_ns = CGROUP_UNLIMITED;
    cpu->period_ns = CGROUP_PERIOD_DEFAULT;
}

void cgroup_cpu_set_quota(cgroup_t *group, uint64_t quota_ns, uint64_t period_ns)
{
    const uint64_t irq = enter();
    cgroup_cpu_t *cpu = &group->cpu;
    const bool had = cpu->quota_ns != CGROUP_UNLIMITED;
    const bool has = quota_ns != CGROUP_UNLIMITED;
    cpu->quota_ns = quota_ns;
    cpu->period_ns = period_ns;
    cpu->period_start_ns = timer_monotonic_ns();
    cpu->left_ns = has ? (int64_t)quota_ns : 0;
    cpu->stopped_until_ns = 0u;
    if (has != had) {
        __atomic_store_n(&g_quota_groups, g_quota_groups + (has ? 1u : UINT32_MAX),
                         __ATOMIC_RELEASE);
    }
    leave(irq);
}

static void renew_locked(cgroup_cpu_t *cpu, uint64_t now)
{
    if (now < cpu->period_start_ns + cpu->period_ns) {
        return;
    }
    const uint64_t passed = (now - cpu->period_start_ns) / cpu->period_ns;
    const int64_t most = (int64_t)(cpu->quota_ns + cpu->burst_ns);
    const uint64_t enough = (uint64_t)(most - cpu->left_ns) / cpu->quota_ns + 1u;
    cpu->period_start_ns += passed * cpu->period_ns;
    cpu->left_ns += (int64_t)((passed < enough ? passed : enough) * cpu->quota_ns);
    cpu->left_ns = cpu->left_ns > most ? most : cpu->left_ns;
    cpu->periods += passed;
}

static void spend_locked(cgroup_cpu_t *cpu, uint64_t ran, uint64_t now)
{
    renew_locked(cpu, now);
    cpu->left_ns -= (int64_t)ran;
    if (cpu->left_ns > 0 || cpu->stopped_until_ns > now) {
        return;
    }
    const uint64_t wait = (uint64_t)-cpu->left_ns / cpu->quota_ns + 1u;
    cpu->stopped_until_ns = cpu->period_start_ns + wait * cpu->period_ns;
    cpu->stopped_periods += wait;
    cpu->stopped_ns += cpu->stopped_until_ns - now;
}

uint32_t cgroup_weight_home(uint32_t group)
{
    return cgroup_at(group)->weight_home;
}

void cgroup_weights_changed_locked(void)
{
    bool matter = false;
    for (uint32_t depth = 1u, more = 1u; more != 0u; ++depth) {
        more = 0u;
        for (uint32_t i = 1u; i < cgroup_limit(); ++i) {
            cgroup_t *at = cgroup_at(i);
            if (at->state == CGROUP_FREE || at->depth != depth) {
                more |= at->state != CGROUP_FREE && at->depth > depth ? 1u : 0u;
                continue;
            }
            const cgroup_t *parent = cgroup_at(at->parent);
            const bool counts = (parent->enabled & CGROUP_CPU) != 0u &&
                                parent->weight_home == at->parent;
            at->weight_home = counts ? (uint16_t)i : parent->weight_home;
            matter = matter || counts;
        }
    }
    __atomic_store_n(&g_weights_matter, matter, __ATOMIC_RELEASE);
}

bool cgroup_weights_matter(void)
{
    return __atomic_load_n(&g_weights_matter, __ATOMIC_ACQUIRE);
}

static void add_run_locked(uint32_t group, uint64_t ran)
{
    const uint32_t home = cgroup_at(group)->weight_home;
    const uint32_t sharers = g_own_tasks[home] != 0u ? g_own_tasks[home] : 1u;
    cgroup_at(home)->cpu.own_run += ran / sharers;
    for (uint32_t at = home; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        cgroup_cpu_t *cpu = &cgroup_at(at)->cpu;
        cpu->run += ran * CGROUP_WEIGHT_DEFAULT / cpu->weight;
    }
}

void cgroup_charge_run(process_t *proc, uint64_t now)
{
    const uint64_t since = proc->last_scheduled_ns > proc->cgroup_charged_ns
                               ? proc->last_scheduled_ns : proc->cgroup_charged_ns;
    if (proc->last_scheduled_ns == 0u || now <= since ||
        (proc->cgroup == CGROUP_ROOT && !cgroup_weights_matter())) {
        return;
    }
    const uint64_t ran = now - since;
    proc->cgroup_charged_ns = now;
    const uint64_t irq = enter();
    for (uint32_t at = proc->cgroup; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        cgroup_cpu_t *cpu = &cgroup_at(at)->cpu;
        cpu->usage_ns += ran;
        cpu->nice_ns += proc->nice > 0 ? ran : 0u;
        if (cpu->quota_ns != CGROUP_UNLIMITED) {
            spend_locked(cpu, ran, now);
        }
    }
    if (cgroup_weights_matter()) {
        add_run_locked(proc->cgroup, ran);
    }
    leave(irq);
}

static bool is_out_of_quota(uint32_t group)
{
    if (group == CGROUP_ROOT || __atomic_load_n(&g_quota_groups, __ATOMIC_ACQUIRE) == 0u) {
        return false;
    }
    const uint64_t now = timer_monotonic_ns();
    for (; group != CGROUP_ROOT; group = cgroup_at(group)->parent) {
        const cgroup_cpu_t *cpu = &cgroup_at(group)->cpu;
        if (cpu->quota_ns != CGROUP_UNLIMITED &&
            __atomic_load_n(&cpu->stopped_until_ns, __ATOMIC_RELAXED) > now) {
            return true;
        }
    }
    return false;
}

bool cgroup_run_is_over(const process_t *proc)
{
    return is_out_of_quota(proc->cgroup);
}

bool cgroup_refuses_cpu(const process_t *proc, uint32_t cpu)
{
    return (proc->cgroup_cpus != 0u && (proc->cgroup_cpus & (1ull << cpu)) == 0u) ||
           is_out_of_quota(proc->cgroup);
}

static uint64_t bounded(uint64_t *run, uint64_t least)
{
    const uint64_t floor = least > LAG_MAX_NS ? least - LAG_MAX_NS : 0u;
    if (*run < floor) {
        *run = floor;
    }
    return *run;
}

int32_t cgroup_choose_by_weight(const int16_t *candidates, const uint16_t *runnable)
{
    bool reaches[CGROUP_MAX] = { false };
    const uint32_t limit = cgroup_limit();
    for (uint32_t i = 0u; i < limit; ++i) {
        g_own_tasks[i] = runnable[i];
        if (candidates[i] < 0) {
            continue;
        }
        for (uint32_t at = i; !reaches[at]; at = cgroup_at(at)->parent) {
            reaches[at] = true;
        }
    }
    if (!reaches[CGROUP_ROOT]) {
        return -1;
    }
    const uint64_t irq = enter();
    uint32_t top = CGROUP_ROOT;
    int32_t chosen = -1;
    while (chosen < 0) {
        cgroup_cpu_t *here = &cgroup_at(top)->cpu;
        uint32_t next = CGROUP_MAX;
        uint64_t least = UINT64_MAX;
        if (candidates[top] >= 0) {
            least = bounded(&here->own_run, here->least_run);
            next = top;
        }
        for (uint32_t i = 1u; i < limit; ++i) {
            cgroup_t *at = cgroup_at(i);
            if (reaches[i] && i != top && at->parent == top && at->weight_home == i) {
                const uint64_t run = bounded(&at->cpu.run, here->least_run);
                if (run < least) {
                    least = run;
                    next = i;
                }
            }
        }
        if (next == CGROUP_MAX) {
            break;
        }
        here->least_run = least > here->least_run ? least : here->least_run;
        if (next == top) {
            chosen = candidates[top];
        }
        top = next;
    }
    leave(irq);
    return chosen;
}
