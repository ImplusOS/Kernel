#include "ProcessScheduler.h"

#include <string.h>

#include "Core/Process/Cgroup.h"
#include "Core/Timer/Timer.h"
#include "Network/Network.h"
#include "SMP/SMP.h"

static int32_t g_current_pid_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
static int32_t g_last_pick_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
static int32_t g_leaving_pid_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
static uint8_t g_resched_per_cpu[OS_CONFIG_SMP_MAX_CPUS];

static uint32_t g_slice_left_per_cpu[OS_CONFIG_SMP_MAX_CPUS];

#define CPU_BUSY    0u
#define CPU_POLLING 1u
#define CPU_HALTED  2u
static volatile uint8_t g_cpu_idle[OS_CONFIG_SMP_MAX_CPUS];
static bool g_cpu_has_no_task[OS_CONFIG_SMP_MAX_CPUS];

#define IDLE_POLL_MAX_NS 200000u
static uint32_t g_idle_poll_ns[OS_CONFIG_SMP_MAX_CPUS];

static process_t *g_scheduler_processes;
static uint32_t g_timeslice_ticks = 6;
static uint64_t g_cpu_idle_ns[OS_CONFIG_SMP_MAX_CPUS];

static uint32_t scheduler_cpu_id(void)
{
    uint32_t cpu = smp_get_current_cpu_id();
    if (cpu >= OS_CONFIG_SMP_MAX_CPUS) {
        cpu = 0;
    }
    return cpu;
}

static int scheduler_pid_running_on_other_cpu(const process_t *processes,
                                              int32_t capacity,
                                              int32_t pid,
                                              uint32_t current_cpu)
{
    if (processes == 0 || pid < 0 || pid >= capacity) {
        return 0;
    }
    uint32_t num_cpus = smp_get_cpu_count();
    if (num_cpus <= 1u) {
        return 0;
    }
    if (num_cpus > (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
        num_cpus = (uint32_t)OS_CONFIG_SMP_MAX_CPUS;
    }
    for (uint32_t cpu = 0; cpu < num_cpus; ++cpu) {
        if (cpu == current_cpu) {
            continue;
        }

        if (g_current_pid_per_cpu[cpu] == pid ||
            g_leaving_pid_per_cpu[cpu] == pid) {
            return 1;
        }
    }
    return 0;
}

int scheduler_pid_held_for_fork(const process_t *processes, int32_t capacity,
                                int32_t pid)
{
    if (processes == 0 || pid < 0 || pid >= capacity) {
        return 0;
    }
    int32_t owner = processes[pid].is_thread ? processes[pid].memory_owner_pid
                                             : pid;
    if (owner < 0 || owner >= capacity) {
        return 0;
    }
    int32_t holder = processes[owner].fork_hold_tid;
    return holder >= 0 && holder != pid;
}

static uint32_t scheduler_timeslice_for_process(const process_t *proc)
{
    if (proc == NULL) {
        return g_timeslice_ticks;
    }
    uint32_t base = g_timeslice_ticks;
    switch (proc->priority) {
    case 0:  break;
    case 1:  base += base / 2; break;
    case 2:  base *= 2u; break;
    default: base *= 3u; break;
    }
    if (proc->nice == 0) {
        return base;
    }
    uint32_t scaled = base * 1024u;
    for (int step = proc->nice; step > 0; --step) {
        scaled = scaled * 4u / 5u;
    }
    for (int step = proc->nice; step < 0; ++step) {
        scaled = scaled * 5u / 4u;
    }
    const uint32_t ticks = scaled / 1024u;
    const uint32_t most = base * 8u;
    return ticks == 0u ? 1u : (ticks > most ? most : ticks);
}

int process_scheduler_cpu_allowed(const process_t *proc, uint32_t cpu)
{
    return (proc->cpu_mask == 0u || (proc->cpu_mask & (1ULL << cpu)) != 0u) &&
           !cgroup_refuses_cpu(proc, cpu);
}

void process_scheduler_init(uint32_t timeslice_ticks)
{
    g_timeslice_ticks = timeslice_ticks != 0u ? timeslice_ticks : 1u;
    for (uint32_t i = 0; i < OS_CONFIG_SMP_MAX_CPUS; ++i) {
        g_current_pid_per_cpu[i] = -1;
        g_last_pick_per_cpu[i] = -1;
        g_leaving_pid_per_cpu[i] = -1;
        g_resched_per_cpu[i] = 0;
        g_cpu_idle_ns[i] = 0;
    }
}

void process_scheduler_set_leaving_pid(int32_t pid)
{
    uint32_t cpu = scheduler_cpu_id();
    g_leaving_pid_per_cpu[cpu] = pid;
}

void process_scheduler_clear_leaving_pid(void)
{
    uint32_t cpu = scheduler_cpu_id();
    int32_t pid = g_leaving_pid_per_cpu[cpu];
    if (pid < 0) {
        return;
    }
    __atomic_store_n(&g_leaving_pid_per_cpu[cpu], -1, __ATOMIC_SEQ_CST);

    const process_t *processes = g_scheduler_processes;
    if (processes != NULL &&
        __atomic_load_n(&processes[pid].state, __ATOMIC_SEQ_CST) ==
            PROCESS_STATE_READY) {
        process_scheduler_kick_idle_cpu();
    }
}

int process_scheduler_pid_in_use_on_any_cpu(int32_t pid)
{
    if (pid < 0) {
        return 0;
    }
    for (uint32_t cpu = 0; cpu < OS_CONFIG_SMP_MAX_CPUS; ++cpu) {
        if (g_current_pid_per_cpu[cpu] == pid ||
            g_leaving_pid_per_cpu[cpu] == pid) {
            return 1;
        }
    }
    return 0;
}

void process_scheduler_release_stale_pid(int32_t pid)
{
    if (pid < 0) {
        return;
    }
    uint32_t self = scheduler_cpu_id();
    for (uint32_t cpu = 0; cpu < OS_CONFIG_SMP_MAX_CPUS; ++cpu) {
        if (cpu != self && g_current_pid_per_cpu[cpu] == pid) {

            g_current_pid_per_cpu[cpu] = -1;
        }
        if (g_leaving_pid_per_cpu[cpu] == pid) {
            g_leaving_pid_per_cpu[cpu] = -1;
        }
    }
}

int32_t process_scheduler_current_pid(void)
{
    return g_current_pid_per_cpu[scheduler_cpu_id()];
}

void process_scheduler_set_current_pid(int32_t pid)
{
    uint32_t cpu = scheduler_cpu_id();
    g_current_pid_per_cpu[cpu] = pid;
    g_last_pick_per_cpu[cpu] = pid;
    smp_set_current_pid(pid);
}

int32_t g_process_slot_limit;

static bool may_stay(const process_t *processes, int32_t capacity, int32_t pid, uint32_t cpu)
{
    const process_t *proc = &processes[pid];
    return proc->stopped == 0u && (cpu == 0u || pid > 1) &&
           (proc->state == PROCESS_STATE_RUNNING || proc->state == PROCESS_STATE_READY) &&
           process_scheduler_cpu_allowed(proc, cpu) &&
           !scheduler_pid_held_for_fork(processes, capacity, pid) &&
           !scheduler_pid_running_on_other_cpu(processes, capacity, pid, cpu);
}

#define PASSED_OVER_MAX 8u

static bool belongs_elsewhere(const process_t *proc, uint32_t cpu)
{
    return numa_is_active() && proc->ran_on_node != 0u && proc->passed_over < PASSED_OVER_MAX &&
           proc->ran_on_node != numa_node_of_cpu(cpu) + 1u;
}

static int32_t g_last_of_group[CGROUP_MAX];

static bool comes_first(const process_t *processes, int32_t scan, int32_t last, int32_t idx,
                        int32_t other)
{
    if (other < 0) {
        return true;
    }
    if (processes[idx].wake_boost != processes[other].wake_boost) {
        return processes[idx].wake_boost > processes[other].wake_boost;
    }
    return (idx + scan - last - 1) % scan < (other + scan - last - 1) % scan;
}

static int32_t pick_by_weight(const process_t *processes, int32_t scan, int32_t start,
                              uint32_t cpu, int32_t current_pid)
{
    int16_t candidates[CGROUP_MAX];
    uint16_t runnable[CGROUP_MAX] = { 0 };
    memset(candidates, 0xFF, sizeof(candidates));
    for (int32_t step = 1; step <= scan; ++step) {
        const int32_t idx = (start + step) % scan;
        const process_t *c = &processes[idx];
        const uint32_t home = cgroup_weight_home(c->cgroup);
        if (c->stopped != 0u ||
            (c->state != PROCESS_STATE_READY && c->state != PROCESS_STATE_RUNNING)) {
            continue;
        }
        ++runnable[home];
        if (c->state != PROCESS_STATE_READY || idx == current_pid ||
            !may_stay(processes, scan, idx, cpu)) {
            continue;
        }
        if (c->rt_policy != 0u) {
            return idx;
        }
        if (comes_first(processes, scan, g_last_of_group[home] % scan, idx, candidates[home])) {
            candidates[home] = (int16_t)idx;
        }
    }
    if (current_pid >= 0 && current_pid < scan && may_stay(processes, scan, current_pid, cpu)) {
        const uint32_t home = cgroup_weight_home(processes[current_pid].cgroup);
        if (candidates[home] < 0) {
            candidates[home] = (int16_t)current_pid;
        }
    }
    const int32_t chosen = cgroup_choose_by_weight(candidates, runnable);
    if (chosen >= 0) {
        g_last_of_group[cgroup_weight_home(processes[chosen].cgroup)] = chosen;
    }
    return chosen;
}

int32_t process_scheduler_pick_next(process_t *processes,
                                    int32_t capacity,
                                    int32_t current_pid)
{
    if (processes == 0 || capacity <= 0) {
        return -1;
    }
    g_scheduler_processes = processes;

    int32_t scan = capacity;
    if (g_process_slot_limit >= 2 && g_process_slot_limit < scan) {
        scan = g_process_slot_limit;
    }

    uint32_t cpu = scheduler_cpu_id();
    int32_t start = current_pid;
    if (start < 0 || start >= scan) {
        start = g_last_pick_per_cpu[cpu];
    }
    if (start < 0 || start >= scan) {
        uint32_t online = smp_get_cpu_count();
        if (online == 0u) {
            online = 1u;
        }
        start = (int32_t)(((uint64_t)scan * cpu) / online);
        if (start >= scan) {
            start = scan - 1;
        }
    }

    if (cgroup_weights_matter()) {
        return pick_by_weight(processes, scan, start, cpu, current_pid);
    }

    int32_t first_woken = -1;
    int32_t first_any = -1;
    int32_t far_woken = -1;
    int32_t far_any = -1;
    for (int32_t step = 1; step <= scan; ++step) {
        int32_t idx = (start + step) % scan;
        const process_t *c = &processes[idx];
        if (c->state != PROCESS_STATE_READY || c->stopped != 0u) continue;
        if (cpu != 0u && (idx == 0 || idx == 1)) continue;
        if (!process_scheduler_cpu_allowed(c, cpu)) continue;
        const int rt = c->rt_policy != 0u;
        const int woken = c->wake_boost != 0u;
        if (!rt && (first_woken >= 0 || !woken) && first_any >= 0) {
            continue;
        }
        if (scheduler_pid_held_for_fork(processes, capacity, idx) ||
            scheduler_pid_running_on_other_cpu(processes, capacity, idx, cpu)) {
            continue;
        }
        if (rt) {
            return idx;
        }
        if (belongs_elsewhere(c, cpu)) {
            far_woken = woken && far_woken < 0 ? idx : far_woken;
            far_any = far_any < 0 ? idx : far_any;
            continue;
        }
        if (woken && first_woken < 0) {
            first_woken = idx;
        }
        if (first_any < 0) {
            first_any = idx;
        }
    }
    if (first_woken >= 0) {
        return first_woken;
    }
    if (far_woken >= 0) {
        return far_woken;
    }
    if (first_any >= 0) {
        if (far_any >= 0) {
            ++processes[far_any].passed_over;
        }
        return first_any;
    }
    if (far_any >= 0) {
        return far_any;
    }

    if (current_pid >= 0 && current_pid < capacity &&
        processes[current_pid].stopped == 0u &&
        process_scheduler_cpu_allowed(&processes[current_pid], cpu) &&
        !scheduler_pid_held_for_fork(processes, capacity, current_pid) &&
        !scheduler_pid_running_on_other_cpu(processes, capacity,
                                            current_pid, cpu) &&
        (processes[current_pid].state == PROCESS_STATE_RUNNING ||
         processes[current_pid].state == PROCESS_STATE_READY)) {
        if (cpu != 0u && (current_pid == 0 || current_pid == 1)) {
            return -1;
        }
        return current_pid;
    }

    return -1;
}

static void charge_tick(process_t *proc)
{
    if (proc->state == PROCESS_STATE_RUNNING &&
        (proc->cgroup != CGROUP_ROOT || cgroup_weights_matter())) {
        cgroup_charge_run(proc, timer_monotonic_ns());
        if (cgroup_run_is_over(proc)) {
            process_scheduler_request_reschedule();
        }
    }
}

void process_scheduler_on_tick(process_t *processes, int32_t capacity)
{
    int32_t pid = process_scheduler_current_pid();
    if (processes == 0 || pid < 0 || pid >= capacity) {
        return;
    }

    process_t *proc = &processes[pid];
    if (proc->state != PROCESS_STATE_RUNNING) {
        return;
    }

    charge_tick(proc);
    proc->total_ticks++;
    if (proc->timeslice == 0u) {
        proc->timeslice = scheduler_timeslice_for_process(proc);
    }
    if (proc->timeslice > 0u) {
        proc->timeslice--;
        if (proc->timeslice == 0u) {
            process_scheduler_request_reschedule();
        }
    }
}

void process_scheduler_request_reschedule(void)
{
    g_resched_per_cpu[scheduler_cpu_id()] = 1u;
}

int process_scheduler_consume_reschedule(void)
{
    uint32_t cpu = scheduler_cpu_id();
    int pending = g_resched_per_cpu[cpu] != 0u;
    g_resched_per_cpu[cpu] = 0u;
    return pending;
}

void process_scheduler_prepare_run(process_t *proc)
{
    if (proc == 0) {
        return;
    }
    __atomic_store_n(&g_cpu_idle[scheduler_cpu_id()], CPU_BUSY, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_cpu_has_no_task[scheduler_cpu_id()], false, __ATOMIC_RELEASE);
    proc->state = PROCESS_STATE_RUNNING;
    proc->wake_boost = 0u;
    proc->ran_on_node = (uint8_t)(numa_node_of_cpu(scheduler_cpu_id()) + 1u);
    proc->passed_over = 0u;
    proc->timeslice = scheduler_timeslice_for_process(proc);
    g_slice_left_per_cpu[scheduler_cpu_id()] = proc->timeslice;
    g_resched_per_cpu[scheduler_cpu_id()] = 0u;
}

void process_scheduler_tick_cpu(void)
{
    uint32_t cpu = scheduler_cpu_id();
    if (g_current_pid_per_cpu[cpu] < 0) {
        return;
    }
    if (g_scheduler_processes != NULL) {
        charge_tick(&g_scheduler_processes[g_current_pid_per_cpu[cpu]]);
    }
    uint32_t left = g_slice_left_per_cpu[cpu];
    if (left > 1u) {
        g_slice_left_per_cpu[cpu] = left - 1u;
        return;
    }
    g_slice_left_per_cpu[cpu] = 0u;
    g_resched_per_cpu[cpu] = 1u;
}

void process_scheduler_add_idle_ns(uint64_t ns)
{
    uint32_t cpu = scheduler_cpu_id();
    g_cpu_idle_ns[cpu] += ns;
}

uint64_t process_scheduler_get_idle_ns(uint32_t cpu)
{
    if (cpu >= (uint32_t)OS_CONFIG_SMP_MAX_CPUS) return 0;
    return g_cpu_idle_ns[cpu];
}

uint32_t process_scheduler_max_cpus(void)
{
    return (uint32_t)OS_CONFIG_SMP_MAX_CPUS;
}

void process_scheduler_debug_dump_cpus(void)
{
    extern void serial_write_string(const char *str);
    extern void serial_write_uint64(uint64_t value);
    serial_write_string("[CPUS] ");
    for (uint32_t cpu = 0; cpu < OS_CONFIG_SMP_MAX_CPUS; ++cpu) {
        if (cpu != 0u) {
            serial_write_string(" ");
        }
        serial_write_uint64((uint64_t)(uint32_t)g_current_pid_per_cpu[cpu]);
        serial_write_string("/");
        serial_write_uint64((uint64_t)(uint32_t)g_leaving_pid_per_cpu[cpu]);
    }
    serial_write_string("\n");
}

#if defined(__x86_64__) || defined(__aarch64__)
extern void smp_send_resched_ipi(uint32_t cpu);
#endif

void process_scheduler_idle_enter(void)
{
    __atomic_store_n(&g_cpu_has_no_task[scheduler_cpu_id()], true, __ATOMIC_RELEASE);
    __atomic_store_n(&g_cpu_idle[scheduler_cpu_id()], CPU_POLLING,
                     __ATOMIC_SEQ_CST);
}

int32_t process_scheduler_running_pid(uint32_t cpu)
{
    return __atomic_load_n(&g_cpu_has_no_task[cpu], __ATOMIC_ACQUIRE) ? -1
                                                                    : g_current_pid_per_cpu[cpu];
}

int32_t process_scheduler_busy_pid(uint32_t cpu, int32_t *leaving_out)
{
    *leaving_out = g_leaving_pid_per_cpu[cpu];
    return __atomic_load_n(&g_cpu_idle[cpu], __ATOMIC_SEQ_CST) == CPU_BUSY
               ? g_current_pid_per_cpu[cpu] : -1;
}

#if defined(__aarch64__)
static int idle_irq_pending(void)
{
    uint64_t isr;
    __asm__ volatile("mrs %0, isr_el1" : "=r"(isr));
    return isr != 0u;
}

static int idle_poll(uint32_t cpu, uint32_t budget_ns)
{
    const uint64_t start = timer_monotonic_ns();
    do {
        for (uint32_t i = 0; i < 16u; ++i) {
            if (__atomic_load_n(&g_cpu_idle[cpu], __ATOMIC_ACQUIRE) == CPU_BUSY ||
                idle_irq_pending()) {
                return 1;
            }
            __asm__ volatile("yield");
        }
    } while (timer_monotonic_ns() - start < budget_ns);
    return 0;
}
#endif

void process_scheduler_idle_wait(void)
{
    uint32_t cpu = scheduler_cpu_id();

#if defined(__x86_64__)
    __asm__ volatile("cli" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("msr daifset, #2" ::: "memory");
#endif
    if (network_stack_check_poll()) {
        network_stack_poll();
    }
    cgroup_refresh();

#if defined(__aarch64__)
    const uint64_t start = timer_monotonic_ns();
    const uint32_t budget = g_idle_poll_ns[cpu];
    if (budget == 0u || !idle_poll(cpu, budget)) {
        uint8_t polling = CPU_POLLING;
        if (__atomic_compare_exchange_n(&g_cpu_idle[cpu], &polling, CPU_HALTED,
                                        0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            __asm__ volatile("dsb sy; wfi" ::: "memory");
        }
    }
    g_idle_poll_ns[cpu] =
        __atomic_load_n(&g_cpu_idle[cpu], __ATOMIC_SEQ_CST) == CPU_BUSY &&
        timer_monotonic_ns() - start <= IDLE_POLL_MAX_NS ? IDLE_POLL_MAX_NS : 0u;
    __asm__ volatile("msr daifclr, #2; isb" ::: "memory");
#elif defined(__x86_64__)
    uint8_t polling = CPU_POLLING;
    if (__atomic_compare_exchange_n(&g_cpu_idle[cpu], &polling, CPU_HALTED,
                                    0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        __asm__ volatile("sti; hlt" ::: "memory");
    } else {
        __asm__ volatile("sti" ::: "memory");
    }
#endif
    __atomic_store_n(&g_cpu_idle[cpu], CPU_BUSY, __ATOMIC_SEQ_CST);
}

#if defined(__x86_64__) || defined(__aarch64__)
static int scheduler_claim_idle_cpu(uint32_t c, int halted_too)
{
    uint8_t seen = __atomic_load_n(&g_cpu_idle[c], __ATOMIC_SEQ_CST);
    if (seen == CPU_BUSY || (seen == CPU_HALTED && !halted_too)) {
        return 0;
    }
    seen = __atomic_exchange_n(&g_cpu_idle[c], CPU_BUSY, __ATOMIC_SEQ_CST);
    if (seen == CPU_HALTED && c != scheduler_cpu_id()) {
        smp_send_resched_ipi(c);
    }
    return seen != CPU_BUSY;
}
#endif

void process_scheduler_kick_idle_cpu(void)
{
#if defined(__x86_64__) || defined(__aarch64__)
    uint32_t me = scheduler_cpu_id();
    uint32_t n = smp_get_cpu_count();
    if (n > (uint32_t)OS_CONFIG_SMP_MAX_CPUS) n = (uint32_t)OS_CONFIG_SMP_MAX_CPUS;

    if (me < n && scheduler_claim_idle_cpu(me, 1)) {
        return;
    }
    for (int halted = 0; halted < 2; ++halted) {
        for (uint32_t c = 0; c < n; ++c) {
            if (c != me && scheduler_claim_idle_cpu(c, halted)) {
                return;
            }
        }
    }
#endif
}

void process_scheduler_kick_for_task(int32_t pid)
{
#if defined(__x86_64__) || defined(__aarch64__)
    uint32_t n = smp_get_cpu_count();
    if (n > (uint32_t)OS_CONFIG_SMP_MAX_CPUS) n = (uint32_t)OS_CONFIG_SMP_MAX_CPUS;
    for (uint32_t c = 0; c < n; ++c) {
        if (g_current_pid_per_cpu[c] == pid) {
            (void)scheduler_claim_idle_cpu(c, 1);
            return;
        }
    }
    const process_t *processes = g_scheduler_processes;
    if (processes != NULL && pid >= 0 &&
        (processes[pid].cpu_mask != 0u || processes[pid].cgroup_cpus != 0u)) {
        for (uint32_t c = 0; c < n; ++c) {
            if (process_scheduler_cpu_allowed(&processes[pid], c) &&
                scheduler_claim_idle_cpu(c, 1)) {
                return;
            }
        }
        return;
    }
    if (numa_is_active() && processes != NULL && pid >= 0) {
        for (uint32_t c = 0; c < n; ++c) {
            if (!belongs_elsewhere(&processes[pid], c) && scheduler_claim_idle_cpu(c, 1)) {
                return;
            }
        }
    }
#endif
    process_scheduler_kick_idle_cpu();
}

void process_scheduler_kick_cpu_of(int32_t pid)
{
#if defined(__x86_64__) || defined(__aarch64__)
    const uint32_t me = scheduler_cpu_id();
    for (uint32_t c = 0; c < (uint32_t)OS_CONFIG_SMP_MAX_CPUS; ++c) {
        if (g_current_pid_per_cpu[c] == pid) {
            g_resched_per_cpu[c] = 1u;
            if (!scheduler_claim_idle_cpu(c, 1) && c != me) {
                smp_send_resched_ipi(c);
            }
            return;
        }
    }
#else
    (void)pid;
#endif
}

void process_scheduler_kick_for_rt(const process_t *processes, int32_t capacity,
                                   int32_t pid)
{
#if defined(__x86_64__) || defined(__aarch64__)
    uint32_t me = scheduler_cpu_id();
    uint32_t n = smp_get_cpu_count();
    if (n > (uint32_t)OS_CONFIG_SMP_MAX_CPUS) n = (uint32_t)OS_CONFIG_SMP_MAX_CPUS;
    for (uint32_t c = 0; c < n; ++c) {
        if (g_current_pid_per_cpu[c] == pid) {
            (void)scheduler_claim_idle_cpu(c, 1);
            return;
        }
    }
    for (uint32_t c = 0; c < n; ++c) {
        if (c == me || !process_scheduler_cpu_allowed(&processes[pid], c)) continue;
        if (scheduler_claim_idle_cpu(c, 1)) {
            return;
        }
    }

    for (uint32_t c = 0; c < n; ++c) {
        if (c == me || !process_scheduler_cpu_allowed(&processes[pid], c)) continue;
        int32_t running = g_current_pid_per_cpu[c];
        if (running >= 0 && running < capacity &&
            processes[running].rt_policy == 0u) {
            smp_send_resched_ipi(c);
            return;
        }
    }
#else
    (void)processes;
    (void)capacity;
    (void)pid;
#endif
}
