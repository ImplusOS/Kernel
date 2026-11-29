#include "ProcessScheduler.h"

#include <string.h>

#include "smp/SMP_Main.h"

static int32_t g_current_pid_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
static int32_t g_last_pick_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
static int32_t g_leaving_pid_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
static uint8_t g_resched_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
/* Ticks left in the slice of whatever this CPU is running. CPU0 accounts
 * through process_scheduler_on_tick() (under the process table lock, with
 * the per-process fields); the APs, whose timer interrupts used to be
 * dropped outright, count here without taking the lock. */
static uint32_t g_slice_left_per_cpu[OS_CONFIG_SMP_MAX_CPUS];
/* Set while a CPU sits in hlt waiting for work (process_scheduler_idle_wait),
 * so a wakeup can kick it rather than leave the woken task waiting for that
 * CPU's next timer tick. */
static volatile uint8_t g_cpu_idle[OS_CONFIG_SMP_MAX_CPUS];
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
        /* "Leaving" counts as running. A CPU that has already picked its next
         * task still returns out of the scheduler, through syscall_dispatch,
         * on the previous task's kernel stack until syscall_entry loads the
         * new RSP -- and a vCPU can be descheduled by the host for
         * milliseconds anywhere in that stretch. Picking the task here
         * meanwhile put two CPUs on one stack: the second one's frames
         * overwrote the first one's return address, which then "returned" to
         * 0x8000 and ran the SMP trampoline as 64-bit code (RSP 0, RBP still
         * inside the other CPU's live frame) -- the reset, double fault or
         * whole-guest hang in Chromium's first second. syscall_entry clears
         * the marker the moment the new RSP is loaded, so this refusal lasts
         * only for that stretch. */
        if (g_current_pid_per_cpu[cpu] == pid ||
            g_leaving_pid_per_cpu[cpu] == pid) {
            return 1;
        }
    }
    return 0;
}

/* Is `pid` a thread whose process is being forked by a different thread?
 * See process_t.fork_hold_tid. */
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
    case 0:  return base;
    case 1:  return base + base / 2;
    case 2:  return base * 2u;
    default: return base * 3u;
    }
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
    g_leaving_pid_per_cpu[cpu] = -1;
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
            /* A process runs on one CPU at a time; if another CPU still names
             * it as current while it is exiting here, that is a stale pick.
             * Leaving it set makes process_waitpid() refuse to reap the
             * zombie forever -- Xorg's Pclose() then polls wait4() until the
             * heat death of the universe instead of finishing input init. */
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

/* One past the highest process slot in use, kept by find_free_slot() under
 * the process table lock (0 until the table exists). */
int32_t g_process_slot_limit;

int32_t process_scheduler_pick_next(process_t *processes,
                                    int32_t capacity,
                                    int32_t current_pid)
{
    if (processes == 0 || capacity <= 0) {
        return -1;
    }
    /* Only slots below the allocator's high-water mark can be in use (see
     * g_process_slot_limit). process_t is ~3.7 KB, so every slot looked at is
     * a cache miss and nearly always a TLB miss: three passes over all 1024
     * slots took 60-90 us a pick, under the process table lock, on every
     * context switch. */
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

    /* Real-time tasks first, then tasks just woken from a block, then the
     * ordinary round robin, each class in turn from the same rotating start
     * so tasks within a class still take turns. One pass finds all three:
     * the first eligible real-time task ends it, and the first woken and the
     * first of any class are remembered on the way. */
    int32_t first_woken = -1;
    int32_t first_any = -1;
    for (int32_t step = 1; step <= scan; ++step) {
        int32_t idx = (start + step) % scan;
        const process_t *c = &processes[idx];
        if (c->state != PROCESS_STATE_READY) continue;
        if (cpu != 0u && (idx == 0 || idx == 1)) continue;
        const int rt = c->rt_policy != 0u;
        const int woken = c->wake_boost != 0u;
        if (!rt && (first_woken >= 0 || !woken) && first_any >= 0) {
            continue; /* cannot beat what is already found */
        }
        if (scheduler_pid_held_for_fork(processes, capacity, idx) ||
            scheduler_pid_running_on_other_cpu(processes, capacity, idx, cpu)) {
            continue;
        }
        if (rt) {
            return idx;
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
    if (first_any >= 0) {
        return first_any;
    }

    if (current_pid >= 0 && current_pid < capacity &&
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
    proc->state = PROCESS_STATE_RUNNING;
    proc->wake_boost = 0u;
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

void process_scheduler_idle_wait(void)
{
    uint32_t cpu = scheduler_cpu_id();
    __atomic_store_n(&g_cpu_idle[cpu], 1u, __ATOMIC_SEQ_CST);
    /* sti; hlt as one sequence: an interrupt (the kick IPI) that becomes
     * pending between the two is taken after the hlt starts, so it wakes it
     * instead of being consumed before the CPU goes to sleep. */
#if defined(__x86_64__)
    __asm__ volatile("sti; hlt" ::: "memory");
#elif defined(__aarch64__)
    /* WFI wakes on a pending IRQ even while PSTATE.I masks it, so waiting
     * first and unmasking afterwards has the same no-lost-wakeup property. */
    __asm__ volatile("dsb sy; wfi; msr daifclr, #2" ::: "memory");
#endif
    __atomic_store_n(&g_cpu_idle[cpu], 0u, __ATOMIC_SEQ_CST);
}

void process_scheduler_kick_idle_cpu(void)
{
#if defined(__x86_64__) || defined(__aarch64__)
    uint32_t me = scheduler_cpu_id();
    uint32_t n = smp_get_cpu_count();
    if (n > (uint32_t)OS_CONFIG_SMP_MAX_CPUS) n = (uint32_t)OS_CONFIG_SMP_MAX_CPUS;
    for (uint32_t c = 0; c < n; ++c) {
        if (c == me) continue;
        if (__atomic_exchange_n(&g_cpu_idle[c], 0u, __ATOMIC_SEQ_CST) != 0u) {
            smp_send_resched_ipi(c);
            return;
        }
    }
#endif
}

void process_scheduler_kick_for_rt(const process_t *processes, int32_t capacity)
{
#if defined(__x86_64__) || defined(__aarch64__)
    uint32_t me = scheduler_cpu_id();
    uint32_t n = smp_get_cpu_count();
    if (n > (uint32_t)OS_CONFIG_SMP_MAX_CPUS) n = (uint32_t)OS_CONFIG_SMP_MAX_CPUS;
    for (uint32_t c = 0; c < n; ++c) {
        if (c == me) continue;
        if (__atomic_exchange_n(&g_cpu_idle[c], 0u, __ATOMIC_SEQ_CST) != 0u) {
            smp_send_resched_ipi(c);
            return;
        }
    }
    /* Nobody idle: take a CPU from a task that is not real-time. The IPI
     * makes it reschedule on return to user mode, where the pick order puts
     * the woken real-time task first. */
    for (uint32_t c = 0; c < n; ++c) {
        if (c == me) continue;
        int32_t pid = g_current_pid_per_cpu[c];
        if (pid >= 0 && pid < capacity && processes[pid].rt_policy == 0u) {
            smp_send_resched_ipi(c);
            return;
        }
    }
#else
    (void)processes;
    (void)capacity;
#endif
}
