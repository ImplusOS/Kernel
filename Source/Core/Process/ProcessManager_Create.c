#include "Compat/Linux/Linux_CoreDump.h"
#include "Core/Process/Cgroup.h"
#include "Core/Process/ProcessHandle.h"
#include "Core/Process/ProcessTable.h"
#include "Core/Process/ProcessTimers.h"
#include "Core/Process/ProcessTrace.h"
#include "Core/Perf/PerfEvents.h"
#include "Core/VFS/MountTable.h"
#include "ProcessManager.h"
#include "ProcessScheduler.h"
#include "Core/Debug/FlightRec.h"

#include "IPC/IPC.h"
#include "IPC/PnP_Notifications.h"
#include "IPC/UnixSocket.h"
#include "Core/VFS/ProcFS.h"
#include "Core/ELF/ELF_Loader.h"
#include "Core/Memory/SharedFile.h"
#include "Core/Memory/SharedMemory.h"
#include "Compat/Linux/SysvShm.h"
#include "Compat/Linux/Linux_FdTable.h"
#include "Core/Memory/FileMap.h"
#include "Core/Hardening/Seccomp.h"
#include "Core/Memory/Vma.h"
#include "Core/VFS/TmpFS.h"
#include "Compat/Linux/Syscall_LinuxCompat.h"
#include <stdio.h>
#include <stdarg.h>
#include "Core/VFS/VFS.h"
#include "Core/VFS/VFS_Access.h"
#include "CPU/GDT.h"
#include "MemoryManagement/Memory.h"
#include "MMU/Paging.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Core/Syscall/Syscall_Socket.h"
#include "Core/Syscall/Syscall.h"
#include "Core/Syscall/Syscall_Futex.h"
#include "Core/Syscall/Syscall_Desktop.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/Timer/Timer.h"
#include "Core/Random/Random.h"
#include "Interfaces/HAL_CPU.h"
#include "Interfaces/ArchOps.h"
#include "SMP/SMP.h"
#include <string.h>
#include "Debug/Serial/Serial.h"
#if defined(__aarch64__)
#include "CPU/Exception.h"
#endif

#include <stddef.h>
#include <stdint.h>
#include "Core/DRM/DRM_Kms.h"
#include "Core/DRM/DRM_Client.h"
#include "Core/TTY/Pty.h"
#include "Core/Memory/Compact.h"
#include "Core/Memory/Swap.h"

#define PROCESS_RFLAGS_DEFAULT 0x202ULL
#define PROCESS_GUARD_PAGE_SIZE PAGE_SIZE
#define PROCESS_INITIAL_USER_STACK_SIZE (16ULL * PAGE_SIZE)
#define PROCESS_THREAD_STACK_SIZE (8ULL * 1024ULL * 1024ULL)
#define PROCESS_THREAD_STACK_REGION_SIZE \
    (PROCESS_THREAD_STACK_SIZE + PROCESS_GUARD_PAGE_SIZE)

#if defined(__aarch64__)
#define PROCESS_CONTEXT_QWORDS ((uint32_t)(sizeof(arm64_exception_frame_t) / sizeof(uint64_t)))
#else
#define PROCESS_CONTEXT_QWORDS SYSCALL_FRAME_QWORDS
#endif

#define PROCESS_ELF_MAX_SIZE (768ULL * 1024ULL * 1024ULL)

#define IA32_KERNEL_GS_BASE 0xC0000102U

static inline uint64_t rdmsr_fs_base(void)
{
    return hal_cpu_read_fs_base();
}

static inline void wrmsr_fs_base(uint64_t val)
{
    hal_cpu_write_fs_base(val);
}

static inline void wrmsr_gs_base(uint64_t val)
{
    hal_cpu_write_gs_base(val);
}

static inline uint64_t rdmsr_kernel_gs_base(void)
{
#if defined(__aarch64__)
    return 0;
#else
    return hal_cpu_read_msr(IA32_KERNEL_GS_BASE);
#endif
}

static inline void wrmsr_kernel_gs_base(uint64_t val)
{
#if defined(__aarch64__)
    (void)val;
#else
    hal_cpu_write_msr(IA32_KERNEL_GS_BASE, val);
#endif
}

static inline void process_cpu_halt(void)
{
    hal_cpu_halt();
}

static inline void process_fpu_save(uint8_t *state)
{
    hal_cpu_save_fpu(state);
}

static inline void process_fpu_restore(uint8_t *state)
{
    hal_cpu_restore_fpu(state);
}

typedef struct {
    uint64_t a_type;
    uint64_t a_val;
} process_auxv_t;

enum {
    PROCESS_AT_NULL   = 0,
    PROCESS_AT_PHDR   = 3,
    PROCESS_AT_PHENT  = 4,
    PROCESS_AT_PHNUM  = 5,
    PROCESS_AT_PAGESZ = 6,
    PROCESS_AT_BASE   = 7,
    PROCESS_AT_ENTRY  = 9,
    PROCESS_AT_HWCAP  = 16,
    PROCESS_AT_CLKTCK = 17,
    PROCESS_AT_UID    = 11,
    PROCESS_AT_EUID   = 12,
    PROCESS_AT_GID    = 13,
    PROCESS_AT_EGID   = 14,
    PROCESS_AT_SECURE = 23,
    PROCESS_AT_RANDOM = 25,
    PROCESS_AT_EXECFN = 31,
    PROCESS_AT_PLATFORM = 15,
    PROCESS_AT_HWCAP2 = 26,
};

#define PROCESS_ARM64_HWCAP_FP    (1ULL << 0)
#define PROCESS_ARM64_HWCAP_ASIMD (1ULL << 1)
#define PROCESS_ARM64_HWCAP_AES   (1ULL << 3)
#define PROCESS_ARM64_HWCAP_PMULL (1ULL << 4)
#define PROCESS_ARM64_HWCAP_LRCPC  (1ULL << 15)
#define PROCESS_ARM64_HWCAP_ILRCPC (1ULL << 26)

static uint64_t process_arm64_hwcap(void)
{
    uint64_t hwcap = PROCESS_ARM64_HWCAP_FP | PROCESS_ARM64_HWCAP_ASIMD;
#if defined(__aarch64__)
    uint64_t isar0;
    __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
    const uint64_t aes = (isar0 >> 4) & 0xFu;
    if (aes >= 1u) {
        hwcap |= PROCESS_ARM64_HWCAP_AES;
    }
    if (aes >= 2u) {
        hwcap |= PROCESS_ARM64_HWCAP_PMULL;
    }

    uint64_t isar1;
    __asm__ volatile("mrs %0, id_aa64isar1_el1" : "=r"(isar1));
    const uint64_t lrcpc = (isar1 >> 20) & 0xFu;
    if (lrcpc >= 1u) {
        hwcap |= PROCESS_ARM64_HWCAP_LRCPC;
    }
    if (lrcpc >= 2u) {
        hwcap |= PROCESS_ARM64_HWCAP_ILRCPC;
    }
#endif
    return hwcap;
}

static process_t *g_processes = NULL;
static int32_t g_process_capacity = 0;
static uint64_t *g_sleep_deadline_ns = NULL;
static spinlock_t g_process_table_lock;
static uint32_t g_timeslice_ticks = 6;

static void initialize_fpu_state(uint8_t *fpu_state)
{
    if (fpu_state == NULL) {
        return;
    }

    memset(fpu_state, 0, PROCESS_FPU_STATE_SIZE);
    fpu_state[0] = 0x7F;
    fpu_state[1] = 0x03;
    fpu_state[24] = 0x80;
    fpu_state[25] = 0x1F;
}

int32_t current_pid_get(void)
{
    return process_scheduler_current_pid();
}

static inline void current_pid_set(int32_t pid)
{
    process_scheduler_set_current_pid(pid);
}

typedef struct {
    void    *base;
    uint64_t top;
} parked_stack_t;

static parked_stack_t g_parked_stack[OS_CONFIG_SMP_MAX_CPUS];

static void process_release_parked_stack(void)
{
    uint32_t cpu = smp_get_current_cpu_id();
    if (cpu >= (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
        return;
    }
    void *base = g_parked_stack[cpu].base;
    if (base == NULL) {
        return;
    }

    uint64_t here = (uint64_t)(uintptr_t)&base;
    if (here >= (uint64_t)(uintptr_t)base && here < g_parked_stack[cpu].top) {
        return;
    }
    g_parked_stack[cpu].base = NULL;
    g_parked_stack[cpu].top = 0;
    free(base);
}

static int is_valid_pid(int32_t pid);

static void deferred_space_drain(void);

static void process_detach_dead_current_locked(void)
{
    int32_t pid = current_pid_get();
    if (!is_valid_pid(pid)) {
        return;
    }
    process_t *proc = &g_processes[pid];
    if (proc->state != PROCESS_STATE_ZOMBIE &&
        proc->state != PROCESS_STATE_DEAD &&
        proc->state != PROCESS_STATE_UNUSED) {
        return;
    }

    {
        uint32_t cpu = smp_get_current_cpu_id();
        if (cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS &&
            proc->kernel_stack_base != NULL) {
            g_parked_stack[cpu].base = proc->kernel_stack_base;
            g_parked_stack[cpu].top = proc->kernel_stack_top;
            proc->kernel_stack_base = NULL;
            proc->kernel_stack_top = 0u;
        }
    }

    if (paging_get_active_cr3() != paging_get_kernel_cr3()) {

        paging_switch_cr3(paging_get_kernel_cr3());
    }
    current_pid_set(-1);

    deferred_space_drain();
}

static void halt_forever(void)
{
    hal_cpu_disable_interrupts();
    while (1) {
        process_cpu_halt();
    }
}

void process_broadcast_shutdown(void)
{
    uint32_t signal = IPC_SIGNAL_SHUTDOWN;
    for (int32_t i = 0; i < g_process_capacity; ++i) {
        if (g_processes[i].state == PROCESS_STATE_RUNNING ||
            g_processes[i].state == PROCESS_STATE_READY ||
            g_processes[i].state == PROCESS_STATE_BLOCKED) {
            if (i != current_pid_get()) {
                ipc_send_message(i, &signal, sizeof(uint32_t));
            }
        }
    }

    for (int retry = 0; retry < 100; retry++) {
        int all_dead = 1;
        for (int32_t i = 0; i < g_process_capacity; ++i) {
            if (i == current_pid_get()) continue;
            if (g_processes[i].state != PROCESS_STATE_UNUSED &&
                g_processes[i].state != PROCESS_STATE_DEAD) {
                all_dead = 0;
                break;
            }
        }
        if (all_dead) break;

        process_cpu_halt();
    }
}

static int align_up_u64_checked(uint64_t value, uint64_t align, uint64_t *result_out)
{
    if (result_out == NULL || align == 0 || (align & (align - 1ULL)) != 0) {
        return -1;
    }

    uint64_t addend = align - 1ULL;
    if (value > (UINT64_MAX - addend)) {
        return -1;
    }

    *result_out = (value + addend) & ~addend;
    return 0;
}

static int is_valid_user_entry(uint64_t entry)
{

    return (entry >= 0x1000) &&
           ((entry < USER_STACK_BASE) ||
            (entry >= USER_MMAP_BASE && entry < USER_MMAP_LIMIT));
}

static int process_table_ready(void)
{
    return g_processes != NULL && g_process_capacity > 0;
}

static void process_clear_sleep_deadline_for_proc_locked(const process_t *proc)
{
    if (g_sleep_deadline_ns == NULL || g_processes == NULL ||
        proc == NULL || g_process_capacity <= 0) {
        return;
    }

    uintptr_t base = (uintptr_t)g_processes;
    uintptr_t end = base + (uintptr_t)g_process_capacity * sizeof(process_t);
    uintptr_t value = (uintptr_t)proc;
    if (value < base || value >= end) {
        return;
    }

    uintptr_t offset = value - base;
    if ((offset % sizeof(process_t)) != 0u) {
        return;
    }

    size_t index = (size_t)(offset / sizeof(process_t));
    g_sleep_deadline_ns[index] = 0u;
}

static uint64_t process_deadline_after_ns(uint64_t now_ns, uint64_t delay_ns)
{
    if (UINT64_MAX - now_ns < delay_ns) {
        return UINT64_MAX;
    }
    return now_ns + delay_ns;
}

static uint64_t process_perf_now_ns(void)
{
    return timer_monotonic_ns();
}

static uint64_t g_launch_start_ns[PROCESS_MAX_COUNT_CONFIG];

#define FOREIGN_LOG_LINE_MAX 256u

typedef struct {
    char     buf[FOREIGN_LOG_LINE_MAX];
    uint32_t len;
} foreign_log_line_t;

static void foreign_log_str(foreign_log_line_t *line, const char *text)
{
    if (text == NULL) {
        text = "(null)";
    }
    while (*text != '\0' && line->len + 1u < FOREIGN_LOG_LINE_MAX) {
        line->buf[line->len++] = *text++;
    }
    line->buf[line->len] = '\0';
}

static void foreign_log_dec(foreign_log_line_t *line, uint64_t value)
{
    char digits[24];
    uint32_t n = 0;
    do {
        digits[n++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u && n < sizeof(digits));
    while (n != 0u && line->len + 1u < FOREIGN_LOG_LINE_MAX) {
        line->buf[line->len++] = digits[--n];
    }
    line->buf[line->len] = '\0';
}

static void foreign_log_emit(foreign_log_line_t *line)
{
    foreign_log_str(line, "\n");
    serial_write_string(line->buf);
    serial_applog_write(line->buf);
}

static void foreign_launch_log_start(int32_t pid, const char *what,
                                     const char *path, const char *arg,
                                     uint8_t linux_abi)
{
    uint64_t now_ns = process_perf_now_ns();
    if (pid >= 0 && pid < PROCESS_MAX_COUNT_CONFIG) {
        g_launch_start_ns[pid] = now_ns;
    }
    if (!OS_CONFIG_FOREIGN_LAUNCH_LOG || !linux_abi) {
        return;
    }

    foreign_log_line_t line = { {0}, 0u };
    foreign_log_str(&line, "[app] ");
    foreign_log_str(&line, what);
    foreign_log_str(&line, " pid=");
    foreign_log_dec(&line, (uint64_t)(uint32_t)pid);
    foreign_log_str(&line, " path=");
    foreign_log_str(&line, path);
    if (arg != NULL && arg[0] != '\0') {
        foreign_log_str(&line, " args='");
        foreign_log_str(&line, arg);
        foreign_log_str(&line, "'");
    }
    foreign_log_str(&line, " at=");
    foreign_log_dec(&line, now_ns / 1000000ULL);
    foreign_log_str(&line, "ms");
    foreign_log_emit(&line);
}

static void foreign_launch_log_exit(int32_t pid, int32_t status,
                                    uint8_t linux_abi)
{

    uint64_t started_ns = 0u;
    if (pid >= 0 && pid < PROCESS_MAX_COUNT_CONFIG) {
        started_ns = g_launch_start_ns[pid];
        g_launch_start_ns[pid] = 0u;
    }

    if (!OS_CONFIG_FOREIGN_LAUNCH_LOG || !linux_abi) {
        return;
    }

    foreign_log_line_t line = { {0}, 0u };
    foreign_log_str(&line, "[app] exit pid=");
    foreign_log_dec(&line, (uint64_t)(uint32_t)pid);
    foreign_log_str(&line, " status=");
    foreign_log_dec(&line, (uint64_t)(uint32_t)status);
    if (started_ns != 0u) {
        foreign_log_str(&line, " lived=");
        foreign_log_dec(&line, (process_perf_now_ns() - started_ns) / 1000000ULL);
        foreign_log_str(&line, "ms");
    }
    foreign_log_emit(&line);
}

static void process_perf_reset(process_t *proc)
{
    if (proc == NULL) {
        return;
    }
    proc->runtime_ns = 0;
    proc->ready_wait_ns = 0;
    proc->max_ready_wait_ns = 0;
    proc->context_switches = 0;
    proc->voluntary_switches = 0;
    proc->involuntary_switches = 0;
    proc->syscalls = 0;
    proc->ipc_send = 0;
    proc->ipc_recv = 0;
    proc->block_count = 0;
    proc->wake_count = 0;
    proc->blocked_ns = 0;
    proc->display_present_calls = 0;
    proc->display_rects = 0;
    proc->display_bytes = 0;
    proc->disk_read_bytes = 0;
    proc->disk_write_bytes = 0;
    proc->gpu_3d_ns = 0;
    proc->gpu_copy_ns = 0;
    proc->last_scheduled_ns = 0;
    proc->ready_since_ns = 0;
    proc->blocked_since_ns = 0;
    proc->page_fault_count = 0;
    proc->last_pf_addr = 0;
    proc->last_pf_rip = 0;
    proc->last_pf_error = 0;
    proc->has_crashed = 0;
    proc->crash_reason[0] = '\0';
}

static void process_perf_account_runtime_locked(process_t *proc, uint64_t now_ns)
{
    if (proc == NULL || proc->last_scheduled_ns == 0u) {
        return;
    }
    cgroup_charge_run(proc, now_ns);
    if (now_ns >= proc->last_scheduled_ns) {
        proc->runtime_ns += now_ns - proc->last_scheduled_ns;
    }
    proc->last_scheduled_ns = 0u;
}

static void process_perf_mark_ready_locked(process_t *proc, uint64_t now_ns)
{
    if (proc == NULL) {
        return;
    }
    if (proc->ready_since_ns == 0u) {
        proc->ready_since_ns = now_ns;
    }
}

static void process_perf_prepare_run_locked(process_t *proc,
                                            uint64_t now_ns,
                                            int involuntary)
{
    if (proc == NULL) {
        return;
    }
    if (proc->ready_since_ns != 0u && now_ns >= proc->ready_since_ns) {
        uint64_t wait_ns = now_ns - proc->ready_since_ns;
        proc->ready_wait_ns += wait_ns;
        if (wait_ns > proc->max_ready_wait_ns) {
            proc->max_ready_wait_ns = wait_ns;
        }
    }
    proc->ready_since_ns = 0u;
    proc->last_scheduled_ns = now_ns;
    proc->context_switches++;
    if (involuntary) {
        proc->involuntary_switches++;
    } else {
        proc->voluntary_switches++;
    }
}

static void process_wake_sleepers_locked(uint64_t now_ns)
{
    if (g_sleep_deadline_ns == NULL || !process_table_ready()) {
        return;
    }

    for (int32_t i = 0; i < g_process_capacity; ++i) {
        uint64_t deadline_ns = g_sleep_deadline_ns[i];
        if (deadline_ns == 0u) {
            continue;
        }

        process_t *proc = &g_processes[i];
        if (proc->state != PROCESS_STATE_BLOCKED) {
            g_sleep_deadline_ns[i] = 0u;
            continue;
        }
        if (now_ns < deadline_ns) {
            continue;
        }

        g_sleep_deadline_ns[i] = 0u;
        if (proc->blocked_since_ns != 0u &&
            now_ns >= proc->blocked_since_ns) {
            proc->blocked_ns += now_ns - proc->blocked_since_ns;
        }
        proc->blocked_since_ns = 0u;
        proc->wake_count++;
        proc->state = PROCESS_STATE_READY;
        process_perf_mark_ready_locked(proc, now_ns);
        process_scheduler_request_reschedule();
        process_scheduler_kick_for_task(i);
    }
}

static void note_switch(int32_t from, int32_t to, bool preempted)
{
    if (!perf_events_watching() || from == to) {
        return;
    }
    perf_events_task_leave(from, to, preempted);
    perf_events_task_enter(to, from);
}

static int process_group_on_cpu_locked(int32_t pid);

static int is_valid_pid(int32_t pid)
{
    return process_table_ready() && pid >= 0 && pid < g_process_capacity;
}

static void save_syscall_frame_to_process(process_t *proc, uint64_t current_saved_rsp)
{
    if (proc == NULL || current_saved_rsp == 0) return;
    proc->saved_rsp = current_saved_rsp;
}

#define USER_ALLOCS_BYTES \
    ((size_t)PROCESS_USER_ALLOC_MAX * sizeof(user_alloc_t))

static void user_allocs_clear(process_t *proc)
{
    if (proc->user_allocs != NULL) {
        memset(proc->user_allocs, 0, USER_ALLOCS_BYTES);
    }
}

static void user_allocs_release(process_t *proc)
{
    user_alloc_t *table = proc->user_allocs;
    proc->user_allocs = NULL;
    free(table);
}

static user_alloc_t *user_allocs_get_locked(process_t *proc)
{
    if (proc->user_allocs == NULL) {
        user_alloc_t *table = (user_alloc_t *)malloc(USER_ALLOCS_BYTES);
        if (table != NULL) {
            memset(table, 0, USER_ALLOCS_BYTES);
        }
        proc->user_allocs = table;
    }
    return proc->user_allocs;
}

#define USER_HOLE_MIN_SIZE (1ULL << 20)

static void user_holes_clear(process_t *proc)
{
    memset(proc->user_mmap_holes, 0, sizeof(proc->user_mmap_holes));
}

static int user_holes_contain(const process_t *proc, uint64_t start, uint64_t end)
{
    for (uint32_t i = 0; i < PROCESS_MMAP_HOLES; ++i) {
        const user_hole_t *hole = &proc->user_mmap_holes[i];
        if (hole->start <= start && end <= hole->end) {
            return 1;
        }
    }
    return 0;
}

static void user_holes_insert(process_t *proc, uint64_t start, uint64_t end)
{
    user_hole_t *smallest = &proc->user_mmap_holes[0];
    for (uint32_t i = 1; i < PROCESS_MMAP_HOLES; ++i) {
        user_hole_t *hole = &proc->user_mmap_holes[i];
        if (hole->end - hole->start < smallest->end - smallest->start) {
            smallest = hole;
        }
    }
    if (end - start > smallest->end - smallest->start) {
        smallest->start = start;
        smallest->end = end;
    }
}

static void user_holes_carve(process_t *proc, uint64_t start, uint64_t end)
{
    for (uint32_t i = 0; i < PROCESS_MMAP_HOLES; ++i) {
        user_hole_t *hole = &proc->user_mmap_holes[i];
        if (hole->end <= start || hole->start >= end) {
            continue;
        }
        const user_hole_t old = *hole;
        hole->start = 0;
        hole->end = 0;
        if (old.start < start) {
            user_holes_insert(proc, old.start, start);
        }
        if (old.end > end) {
            user_holes_insert(proc, end, old.end);
        }
    }
}

static uint64_t user_holes_take_ending_at(process_t *proc, uint64_t end)
{
    for (uint32_t i = 0; i < PROCESS_MMAP_HOLES; ++i) {
        user_hole_t *hole = &proc->user_mmap_holes[i];
        if (hole->end == end && hole->start < end) {
            end = hole->start;
            hole->start = 0;
            hole->end = 0;
        }
    }
    return end;
}

static void user_holes_add(process_t *proc, uint64_t start, uint64_t end)
{
    for (uint32_t i = 0; i < PROCESS_MMAP_HOLES; ++i) {
        user_hole_t *hole = &proc->user_mmap_holes[i];
        if (hole->end == 0u || hole->end < start || hole->start > end) {
            continue;
        }
        start = hole->start < start ? hole->start : start;
        end = hole->end > end ? hole->end : end;
        hole->start = 0;
        hole->end = 0;
    }
    user_holes_insert(proc, start, end);
}

static void signal_state_clear_locked(process_t *proc);

#define SIGNALS_WITHOUT_QUEUE 0x7FFFFFFFull

static void inherit_seccomp(process_t *proc, const process_t *from)
{
    seccomp_filter_t *held = proc->seccomp;
    seccomp_filter_hold(from->seccomp);
    proc->seccomp = from->seccomp;
    proc->seccomp_mode = from->seccomp_mode;
    proc->no_new_privs = from->no_new_privs;
    seccomp_filter_drop(held);
}

static void inherit_mounts(process_t *proc, const process_t *from)
{
    const int32_t owner = from->memory_owner_pid;
    mount_table_t *held = proc->mounts;
    proc->mounts = mount_table_hold(is_valid_pid(owner) ? g_processes[owner].mounts
                                                        : from->mounts);
    mount_table_drop(held);
}

static bool split_namespaces(namespace_set_t *set, uint32_t options)
{
    if ((options & PROCESS_FORK_NEWUTS) != 0u && !namespace_split_uts(set)) return false;
    if ((options & PROCESS_FORK_NEWIPC) != 0u) set->ipc = namespace_new_id();
    if ((options & PROCESS_FORK_NEWNET) != 0u) set->net = namespace_new_id();
    if ((options & PROCESS_FORK_NEWUSER) != 0u) set->user = namespace_new_id();
    if ((options & PROCESS_FORK_NEWNS) != 0u) set->mount = namespace_new_id();
    if ((options & PROCESS_FORK_NEWPID) != 0u) set->pid = namespace_new_id();
    if ((options & PROCESS_FORK_NEWCGROUP) != 0u) {
        set->cgroup = namespace_new_id();
        set->cgroup_root = cgroup_current();
    }
    return true;
}

#define COMMAND_LINE_MAX 4096u

static void replace_command_line(process_t *proc, char *text, uint32_t size)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    char *old = proc->command_line;
    proc->command_line = text;
    proc->command_line_size = text != NULL ? size : 0u;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    free(old);
}

static void remember_command_line(process_t *proc, bool translated, uint64_t argc,
                                  const char *const *argv)
{
    uint32_t size = 0u;
    char *text = NULL;
    for (uint32_t pass = 0u; pass < 2u; ++pass) {
        uint32_t at = 0u;
        for (uint64_t i = translated ? 2u : 0u; i < argc && argv[i] != NULL; ++i) {
            if (translated && i == 3u) {
                continue;
            }
            uint32_t length = (uint32_t)strlen(argv[i]) + 1u;
            if (length > COMMAND_LINE_MAX - at) {
                break;
            }
            if (text != NULL) {
                memcpy(text + at, argv[i], length);
            }
            at += length;
        }
        if (pass == 0u) {
            size = at;
            text = size != 0u ? malloc(size) : NULL;
            if (text == NULL) {
                break;
            }
        }
    }
    replace_command_line(proc, text, size);
}

static void process_inherit_identity(process_t *proc, const process_t *from)
{
    inherit_seccomp(proc, from);
    memcpy(proc->groups, from->groups, sizeof(proc->groups));
    proc->group_count = from->group_count;
    proc->umask = from->umask;
    proc->memory_kill_bias = from->memory_kill_bias;
    proc->personality = from->personality;
    proc->limits = from->limits;
    inherit_mounts(proc, from);
    namespace_set_share(&proc->namespaces, is_valid_pid(from->memory_owner_pid)
                                               ? &g_processes[from->memory_owner_pid].namespaces
                                               : &from->namespaces);
    proc->linux_capabilities = from->linux_capabilities;
    proc->uid_map = from->uid_map;
    proc->gid_map = from->gid_map;
    if (from->userns != 0u) {
        memcpy(proc->outer_groups, from->outer_groups, sizeof(proc->outer_groups));
        proc->outer_group_count = from->outer_group_count;
    } else {
        memcpy(proc->outer_groups, from->groups, sizeof(proc->outer_groups));
        proc->outer_group_count = from->group_count;
    }
    proc->nice = from->nice;
    proc->cpu_mask = from->cpu_mask;
    proc->numa_policy = from->numa_policy;
    proc->ruid = from->ruid;
    proc->rgid = from->rgid;
    proc->fsuid = from->fsuid;
    proc->fsgid = from->fsgid;
    proc->outer_uid = from->userns != 0u ? from->outer_uid : from->uid;
    proc->outer_gid = from->userns != 0u ? from->outer_gid : from->gid;
}

static void reset_process_slot(process_t *proc)
{
    if (proc == NULL) {
        return;
    }
    perf_events_forget((int32_t)(proc - g_processes));

    process_clear_sleep_deadline_for_proc_locked(proc);
    process_handle_forget_locked(proc);
    proc->ended = 0u;

    if (proc->is_thread && is_valid_pid(proc->memory_owner_pid)) {
        g_processes[proc->memory_owner_pid].dead_threads_ns += proc->runtime_ns;
    }
    proc->dead_threads_ns = 0u;
    proc->children_ns = 0u;
    proc->limits.chosen = 0u;
    memset(&proc->trace, 0, sizeof(proc->trace));
    proc->state = PROCESS_STATE_UNUSED;
    seccomp_filter_drop(proc->seccomp);
    proc->seccomp = NULL;
    proc->seccomp_mode = SECCOMP_MODE_OFF;
    proc->no_new_privs = 0;
    mount_table_drop(proc->mounts);
    proc->mounts = NULL;
    free(proc->command_line);
    proc->command_line = NULL;
    proc->command_line_size = 0u;
    namespace_set_drop(&proc->namespaces);
    proc->full_restore = 0;
    proc->rt_policy = 0;
    proc->rt_priority = 0;
    proc->wake_boost = 0;
    proc->is_thread = 0;
    proc->thread_detached = 0;
    proc->is_worker = 0;
    proc->never_blocks = 0;
    proc->serves_files = 0;
    proc->worker_entry = NULL;
    proc->worker_argument = NULL;
    proc->user_stack_exchanged = 0;
    proc->capability_mask = 0;
    proc->entry = 0;
    proc->saved_rsp = 0;
    proc->saved_user_rsp = 0;
    proc->parked_stack = 0;

    initialize_fpu_state(proc->fpu_state);

    proc->fs_base = 0;
    proc->gs_base = 0;
    proc->full_rcx = 0;
    proc->full_r11 = 0;
    memset(proc->compat_tls, 0, sizeof(proc->compat_tls));
    proc->compat_fs_sel = 0;
    proc->compat_gs_sel = 0;
    if (proc->compat_vm_map != NULL) {
        free(proc->compat_vm_map);
        proc->compat_vm_map = NULL;
    }

    proc->cr3 = 0;

    proc->user_code_base = 0;
    proc->user_code_limit = 0;
    proc->user_heap_base = 0;
    proc->user_heap_cursor = 0;
    proc->user_heap_limit = 0;
    proc->user_heap_alloc_limit = 0;
    proc->user_brk_base = 0;
    proc->user_brk_cursor = 0;
    proc->user_brk_limit = 0;
    proc->user_heap_guard_page = 0;
    proc->user_stack_base = 0;
    proc->user_stack_top = 0;
    proc->user_mmap_cursor = 0;
    user_holes_clear(proc);
    proc->user_stack_guard_page = 0;
    proc->timeslice = 0;
    proc->total_ticks = 0;
    process_perf_reset(proc);
    memset(proc->name, 0, sizeof(proc->name));
    memset(proc->cwd, 0, sizeof(proc->cwd));
    proc->cwd[0] = '/';
    memset(proc->root_path, 0, sizeof(proc->root_path));
    proc->fs_share_pid = -1;
    proc->pidns_init = -1;
    proc->fork_hold_tid = -1;
    proc->swap_hand = 0;
    proc->uid = 0u;
    proc->gid = 0u;
    proc->ruid = 0u;
    proc->rgid = 0u;
    proc->fsuid = 0u;
    proc->fsgid = 0u;
    proc->suid = 0u;
    proc->sgid = 0u;
    proc->userns = 0u;
    capability_set_fill(&proc->linux_capabilities);
    proc->uses_real_paths = false;
    memset(&proc->uid_map, 0, sizeof(proc->uid_map));
    memset(&proc->gid_map, 0, sizeof(proc->gid_map));
    proc->outer_group_count = 0u;
    proc->group_count = 0u;
    proc->umask = PROCESS_UMASK_DEFAULT;
    proc->memory_kill_bias = 0;
    proc->personality = 0;
    proc->start_vector_at = 0;
    proc->start_vector_size = 0;
    proc->nice = 0;
    proc->cpu_mask = 0u;
    memset(&proc->numa_policy, 0, sizeof(proc->numa_policy));
    proc->numa_turn = 0u;
    proc->cgroup_nodes = 0u;
    proc->ran_on_node = 0u;
    proc->passed_over = 0u;
    proc->cgroup = CGROUP_ROOT;
    proc->child_cgroup = 0u;
    proc->cgroup_cpus = 0u;
    proc->cgroup_charged_ns = 0u;
    memset(proc->exe_path, 0, sizeof(proc->exe_path));
    memset(proc->launch_argument, 0, sizeof(proc->launch_argument));
    proc->parent_pid = -1;
    proc->pgid = -1;
    proc->sid = -1;
    proc->teardown_pending = 0u;
    proc->memory_owner_pid = -1;
    proc->exit_status = 0;
    proc->exit_by_signal = 0;
    proc->exit_left_core = 0;
    proc->undumpable = 0;
    proc->core_thread = 0;
    proc->exit_term_signal = 0;
    proc->pdeath_signal = 0;
    proc->thread_stack_region_base = 0;
    proc->thread_stack_region_size = 0;
    user_allocs_release(proc);
    for (uint32_t i = 0; i < PROCESS_SIGNAL_MAX; ++i) {
        proc->signal_handlers[i] = 0;
        proc->signal_flags[i] = 0;
        proc->signal_sa_mask[i] = 0;
        proc->signal_restorer[i] = 0;
    }
    proc->altstack_sp = 0;
    proc->altstack_size = 0;
    proc->altstack_flags = 2u;
    proc->signal_mask = 0;
    signal_state_clear_locked(proc);
    proc->clear_child_tid = 0;
    proc->robust_list_head = 0;
    proc->robust_list_length = 0;
    proc->rseq_area = 0;
    proc->rseq_sig = 0;
    proc->wake_pending = 0;
}

#define DEFERRED_SPACE_MAX 256
static uint64_t g_deferred_space[DEFERRED_SPACE_MAX];

static uint64_t g_held_space[OS_CONFIG_SMP_MAX_CPUS];

static bool space_is_held(uint64_t space)
{
    for (uint32_t cpu = 0; cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS; ++cpu) {
        if (__atomic_load_n(&g_held_space[cpu], __ATOMIC_ACQUIRE) == space) {
            return true;
        }
    }
    return false;
}

static void deferred_space_add(uint64_t cr3)
{
    for (uint32_t i = 0; i < DEFERRED_SPACE_MAX; ++i) {
        if (g_deferred_space[i] == 0u) {
            g_deferred_space[i] = cr3;
            return;
        }
    }

    serial_write_string("[OS] [PROC] deferred address-space queue full: leaking one\n");
}

static void deferred_space_drain(void)
{
    for (uint32_t i = 0; i < DEFERRED_SPACE_MAX; ++i) {
        const uint64_t cr3 = g_deferred_space[i];
        if (cr3 == 0u || paging_space_active_on_any_cpu(cr3) || space_is_held(cr3)) {
            continue;
        }

        int referenced = 0;
        for (int32_t k = 0; k < g_process_capacity && !referenced; ++k) {
            const process_t *p = &g_processes[k];
            referenced = p->cr3 == cr3 && p->state != PROCESS_STATE_UNUSED &&
                         p->state != PROCESS_STATE_DEAD &&
                         p->state != PROCESS_STATE_ZOMBIE;
        }
        if (referenced) {
            continue;
        }

        for (int32_t k = 0; k < g_process_capacity; ++k) {
            if (g_processes[k].cr3 == cr3) {
                g_processes[k].cr3 = 0u;
            }
        }
        g_deferred_space[i] = 0u;
        flight_rec(FR_TAG_DESTROY, cr3, 0xFFFFFFFFu);
        paging_destroy_process_space(cr3);
    }
}

static void release_thread_resources(process_t *proc, int unmap_user_stack)
{
    if (proc == NULL || !proc->is_thread) {
        return;
    }

    if (unmap_user_stack && proc->cr3 != 0 &&
        proc->thread_stack_region_base != 0 &&
        proc->thread_stack_region_size != 0) {
        (void)paging_unmap_range(proc->cr3,
                                 proc->thread_stack_region_base,
                                 proc->thread_stack_region_size);
    }

    proc->cr3 = 0;
    proc->thread_stack_region_base = 0;
    proc->thread_stack_region_size = 0;
    deferred_space_drain();
}

static void release_process_resources(process_t *proc)
{
    if (proc == NULL) {
        return;
    }

    if (proc->is_thread) {
        release_thread_resources(proc, 1);
        return;
    }

    int32_t owner_pid = -1;
    if (g_processes != NULL && proc >= g_processes &&
        proc < (g_processes + g_process_capacity)) {
        owner_pid = (int32_t)(proc - g_processes);
    }

    int threads_still_running = 0;
    if (owner_pid >= 0) {
        for (int32_t i = 1; i < g_process_capacity; ++i) {
            process_t *thread = &g_processes[i];
            if (thread != proc && thread->is_thread &&
                thread->memory_owner_pid == owner_pid &&
                thread->state != PROCESS_STATE_UNUSED) {
                if (process_scheduler_pid_in_use_on_any_cpu(i)) {
                    threads_still_running = 1;
                    continue;
                }
                release_thread_resources(thread, 0);
                reset_process_slot(thread);
            }
        }
    }

    if (proc->cr3 != 0) {
        if (!threads_still_running && !space_is_held(proc->cr3)) {
            flight_rec(FR_TAG_DESTROY, proc->cr3, (uint64_t)(uint32_t)owner_pid);
            paging_destroy_process_space(proc->cr3);
        } else {
            deferred_space_add(proc->cr3);
        }
        proc->cr3 = 0;
    }
    deferred_space_drain();

    proc->capability_mask = 0;
    proc->user_code_base = 0;
    proc->user_code_limit = 0;
    proc->user_heap_base = 0;
    proc->user_heap_cursor = 0;
    proc->user_heap_limit = 0;
    proc->user_heap_alloc_limit = 0;
    proc->user_brk_base = 0;
    proc->user_brk_cursor = 0;
    proc->user_brk_limit = 0;
    proc->user_heap_guard_page = 0;
    proc->user_stack_base = 0;
    proc->user_stack_top = 0;
    proc->user_mmap_cursor = 0;
    user_holes_clear(proc);
    proc->user_stack_guard_page = 0;
    if (proc->compat_vm_map != NULL) {
        free(proc->compat_vm_map);
        proc->compat_vm_map = NULL;
    }
    user_allocs_release(proc);
    for (uint32_t i = 0; i < PROCESS_SIGNAL_MAX; ++i) {
        proc->signal_handlers[i] = 0;
        proc->signal_flags[i] = 0;
        proc->signal_sa_mask[i] = 0;
        proc->signal_restorer[i] = 0;
    }
    proc->altstack_sp = 0;
    proc->altstack_size = 0;
    proc->altstack_flags = 2u;
    proc->signal_mask = 0;
    signal_state_clear_locked(proc);
    proc->clear_child_tid = 0;
    proc->robust_list_head = 0;
    proc->robust_list_length = 0;
    proc->rseq_area = 0;
    proc->rseq_sig = 0;
}

static process_t *process_memory_owner_locked(process_t *proc)
{
    if (proc == NULL) {
        return NULL;
    }
    if (!proc->is_thread) {
        return proc;
    }
    if (!is_valid_pid(proc->memory_owner_pid)) {
        return NULL;
    }
    process_t *owner = &g_processes[proc->memory_owner_pid];
    if (owner->state == PROCESS_STATE_UNUSED || owner->is_thread) {
        return NULL;
    }
    return owner;
}

#define LINUX_SA_SIGINFO   0x00000004u
#define LINUX_SA_ONSTACK   0x08000000u
#define LINUX_SA_RESTART   0x10000000u
#define LINUX_SA_NODEFER   0x40000000u
#define LINUX_SA_RESETHAND 0x80000000u

#define LINUX_SS_ONSTACK 1u
#define LINUX_SS_DISABLE 2u

#define LINUX_SIGSEGV 11
#define LINUX_SIGBUS  7

typedef struct {
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rdi, rsi, rbp, rbx, rdx, rax, rcx;
} linux_gpregs_t;

typedef struct {
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp;
    uint64_t rip;
    uint64_t eflags;
    uint16_t cs, gs, fs, ss;
    uint64_t err;
    uint64_t trapno;
    uint64_t oldmask;
    uint64_t cr2;
    uint64_t fpstate;
    uint64_t reserved1[8];
} linux_sigcontext_t;

typedef struct {
    uint64_t ss_sp;
    int32_t ss_flags;
    int32_t __pad;
    uint64_t ss_size;
} linux_stack_t;

typedef struct {
    uint64_t uc_flags;
    uint64_t uc_link;
    linux_stack_t uc_stack;
    linux_sigcontext_t uc_mcontext;
    uint8_t uc_sigmask[128];
} linux_ucontext_t;

typedef struct {
    int32_t si_signo;
    int32_t si_errno;
    int32_t si_code;
    int32_t __pad0;
    uint64_t si_addr;
    uint64_t si_value;
    uint8_t __pad1[128 - 32];
} linux_siginfo_t;

typedef struct {
    uint64_t pretcode;
    linux_ucontext_t uc;
    linux_siginfo_t info;
} linux_rt_sigframe_t;

static int signal_prepare_user_range(process_t *proc, uint64_t lo, uint64_t hi)
{
    char line[160];
    if (!process_user_buffer_is_valid((void *)(uintptr_t)lo, hi - lo)) {
        snprintf(line, sizeof(line),
                 "[OS] [SIG] pid %d: no signal frame: %llx..%llx is not its memory\n",
                 (int)(proc - g_processes), (unsigned long long)lo,
                 (unsigned long long)hi);
        serial_write_string(line);
        return -1;
    }
    for (uint64_t pg = lo & ~0xFFFULL; pg < hi; pg += 0x1000u) {
        if (paging_virt_to_phys(proc->cr3, pg) == 0u &&
            paging_handle_swap_fault(proc->cr3, pg) <= 0) {
            snprintf(line, sizeof(line),
                     "[OS] [SIG] pid %d: no signal frame: page %llx could not be made present\n",
                     (int)(proc - g_processes), (unsigned long long)pg);
            serial_write_string(line);
            return -1;
        }
    }
    if (paging_user_range_break_cow(proc->cr3, lo, hi - lo) < 0 ||
        !paging_user_range_is_writable(proc->cr3, lo, hi - lo)) {
        snprintf(line, sizeof(line),
                 "[OS] [SIG] pid %d: no signal frame: %llx..%llx cannot be written\n",
                 (int)(proc - g_processes), (unsigned long long)lo,
                 (unsigned long long)hi);
        serial_write_string(line);
        return -1;
    }
    return 0;
}

#define LINUX_SIGFRAME_FPSTATE_SIZE 512u

static process_t *signal_table(const process_t *proc)
{
    process_t *slot = &g_processes[proc - g_processes];
    process_t *owner = process_memory_owner_locked(slot);
    return owner != NULL ? owner : slot;
}

static uint64_t signal_frame_mask(process_t *proc)
{
    if (proc->signal_mask_swapped != 0u) {
        return proc->saved_signal_mask;
    }
    return proc->signal_mask;
}

static int write_signal_frame_locked(process_t *proc, int32_t signum,
                                     uint64_t handler,
                                     const linux_gpregs_t *regs,
                                     uint64_t old_rip, uint64_t old_rsp,
                                     uint64_t old_rflags, uint64_t si_addr,
                                     int32_t si_code,
                                     const uint8_t *fxstate,
                                     uint64_t trapno, uint64_t err,
                                     const process_siginfo_t *info,
                                     uint64_t *out_new_rip,
                                     uint64_t *out_new_rsp)
{
    if (proc == NULL || regs == NULL || out_new_rip == NULL ||
        out_new_rsp == NULL) {
        return -1;
    }

    uint64_t flags = signal_table(proc)->signal_flags[(uint32_t)signum];
    uint64_t restorer = signal_table(proc)->signal_restorer[(uint32_t)signum];
    int use_altstack =
        (flags & LINUX_SA_ONSTACK) != 0u &&
        (proc->altstack_flags & LINUX_SS_DISABLE) == 0u &&
        (old_rsp < proc->altstack_sp ||
         old_rsp >= proc->altstack_sp + proc->altstack_size);

    uint64_t base;
    if (use_altstack) {
        base = proc->altstack_sp + proc->altstack_size;
    } else {
        base = old_rsp - 128ULL;
    }

    uint64_t fp_addr = 0;
    uint64_t sp = base;
    if (fxstate != NULL) {
        sp -= LINUX_SIGFRAME_FPSTATE_SIZE;
        sp &= ~0x3FULL;
        fp_addr = sp;
    }
    sp -= sizeof(linux_rt_sigframe_t);
    sp &= ~0xFULL;
    sp -= 8ULL;

    if (sp >= base || (use_altstack && sp < proc->altstack_sp)) {
        return -1;
    }

    linux_rt_sigframe_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.pretcode = (restorer != 0u) ? restorer : old_rip;

    frame.uc.uc_flags = 0;
    frame.uc.uc_link = 0;
    frame.uc.uc_stack.ss_sp = proc->altstack_sp;
    frame.uc.uc_stack.ss_flags =
        (int32_t)((proc->altstack_flags & LINUX_SS_DISABLE) != 0u ? 2 : 0);
    frame.uc.uc_stack.ss_size = proc->altstack_size;

    linux_sigcontext_t *mc = &frame.uc.uc_mcontext;
    mc->r8 = regs->r8;   mc->r9 = regs->r9;   mc->r10 = regs->r10;
    mc->r11 = regs->r11; mc->r12 = regs->r12; mc->r13 = regs->r13;
    mc->r14 = regs->r14; mc->r15 = regs->r15;
    mc->rdi = regs->rdi; mc->rsi = regs->rsi; mc->rbp = regs->rbp;
    mc->rbx = regs->rbx; mc->rdx = regs->rdx; mc->rax = regs->rax;
    mc->rcx = regs->rcx; mc->rsp = old_rsp;    mc->rip = old_rip;
    mc->eflags = old_rflags;
    mc->cs = 0; mc->gs = 0; mc->fs = 0; mc->ss = 0;
    mc->err = err; mc->trapno = trapno;
    const uint64_t frame_mask = signal_frame_mask(proc);
    mc->oldmask = frame_mask;
    mc->cr2 = (trapno == 14u) ? si_addr : 0;
    mc->fpstate = fp_addr;

    memcpy(frame.uc.uc_sigmask, &frame_mask, sizeof(frame_mask));

    frame.info.si_signo = signum;
    frame.info.si_errno = 0;
    frame.info.si_code = si_code;
    frame.info.si_addr = si_addr;
    if (info != NULL) {
        frame.info.si_code = info->code;
        frame.info.si_errno = info->errnum;
        frame.info.si_addr = (uint64_t)(uint32_t)info->pid |
                             ((uint64_t)info->uid << 32);
        frame.info.si_value = info->value;
    }

    uint64_t old_cr3 = paging_get_active_cr3();
    paging_switch_cr3(proc->cr3);
    int copy_ok = signal_prepare_user_range(proc, sp, base) == 0;
    if (copy_ok) {
        copy_ok = user_space_write(sp, &frame, sizeof(frame)) &&
                  (fp_addr == 0u ||
                   user_space_write(fp_addr, fxstate, LINUX_SIGFRAME_FPSTATE_SIZE));
    }
    paging_switch_cr3(old_cr3);
    if (!copy_ok) {
        return -1;
    }

    uint64_t new_mask = proc->signal_mask | signal_table(proc)->signal_sa_mask[(uint32_t)signum];
    if ((flags & LINUX_SA_NODEFER) == 0u) {
        new_mask |= (1ULL << ((uint32_t)signum - 1u));
    }
    new_mask &= ~((1ULL << (9u - 1u)) | (1ULL << (19u - 1u)));
    proc->signal_mask = new_mask;
    proc->signal_mask_swapped = 0u;

    if ((flags & LINUX_SA_RESETHAND) != 0u) {
        signal_table(proc)->signal_handlers[(uint32_t)signum] = 0;
    }

    *out_new_rip = handler;
    *out_new_rsp = sp;
    return 0;
}

static volatile uint32_t g_teardown_pending;

#define TEARDOWN_QUEUED  1u
#define TEARDOWN_RUNNING 2u

#define EXIT_SIBLING_WAIT_NS (20ULL * 1000ULL * 1000ULL)

static void process_mark_threads_dead_locked(int32_t leader, int32_t except_tid)
{
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        process_t *t = &g_processes[i];
        if (i != except_tid && i != leader && t->is_thread &&
            t->memory_owner_pid == leader &&
            t->state != PROCESS_STATE_UNUSED) {
            t->state = PROCESS_STATE_DEAD;
        }
    }
}

#define CORE_SIGNALS                                                                        \
    (PROCESS_SIGNAL_BIT(3) | PROCESS_SIGNAL_BIT(4) | PROCESS_SIGNAL_BIT(5) |                \
     PROCESS_SIGNAL_BIT(6) | PROCESS_SIGNAL_BIT(7) | PROCESS_SIGNAL_BIT(8) |                \
     PROCESS_SIGNAL_BIT(11) | PROCESS_SIGNAL_BIT(24) | PROCESS_SIGNAL_BIT(25) |             \
     PROCESS_SIGNAL_BIT(31))

int process_end_code(const process_t *proc)
{
    return proc->exit_by_signal == 0u  ? PROCESS_CLD_EXITED
           : proc->exit_left_core != 0u ? PROCESS_CLD_DUMPED : PROCESS_CLD_KILLED;
}

static bool leaves_core_locked(const process_t *owner, int32_t signum)
{
    return (PROCESS_SIGNAL_BIT(signum) & CORE_SIGNALS) != 0u && owner->undumpable == 0u &&
           PROCESS_ABI_IS_LINUX(owner->abi_mode) && owner->abi_mode != PROCESS_ABI_LINUX_I386 &&
           (owner->limits.chosen & (1u << PROCESS_LIMIT_CORE)) != 0u &&
           owner->limits.value[PROCESS_LIMIT_CORE].soft != 0u;
}

static void process_signal_kill_locked(process_t *proc, int32_t signum)
{
    process_t *owner = process_memory_owner_locked(proc);
    if (owner == NULL) owner = proc;
    if (owner->state != PROCESS_STATE_ZOMBIE || owner->teardown_pending) {
        owner->exit_status = 128 + signum;
        owner->exit_by_signal = 1u;
        owner->exit_term_signal = (uint8_t)signum;
    }
    proc->exit_status = owner->exit_status;
    proc->exit_by_signal = owner->exit_by_signal;
    proc->exit_term_signal = owner->exit_term_signal;
    if (owner->state != PROCESS_STATE_ZOMBIE && !owner->teardown_pending) {
        owner->teardown_pending = TEARDOWN_QUEUED;
        owner->core_thread = leaves_core_locked(owner, signum) ? (int32_t)(proc - g_processes) : 0;
        __atomic_fetch_add(&g_teardown_pending, 1u, __ATOMIC_RELEASE);

        process_mark_threads_dead_locked((int32_t)(owner - g_processes),
                                         (int32_t)(proc - g_processes));
    }
    owner->state = PROCESS_STATE_ZOMBIE;
    proc->state = PROCESS_STATE_ZOMBIE;
}

#define LINUX_SA_RESTORER 0x04000000u
#define LINUX_SA_RESTART  0x10000000u
#define LINUX_SA_NOCLDSTOP 0x00000001u
#define LINUX_SA_NOCLDWAIT 0x00000002u

#define SIGPAGE_I386_SIGRETURN     0u
#define SIGPAGE_I386_RT_SIGRETURN 16u
#define SIGPAGE_ARM64_RT_SIGRETURN 0u

#if defined(__x86_64__)
static void compat32_capture_selectors(process_t *proc);
#endif

int linux_signal_interrupts_wait(int32_t tid, uint64_t frame_num,
                                 uint64_t frame_rip, int restartable);
uint64_t linux_signal_sleep_remainder(int32_t tid, int64_t remain_out[2]);

static void compat_signal_enter_handler_locked(process_t *proc, int32_t signum)
{
    uint64_t flags = signal_table(proc)->signal_flags[(uint32_t)signum];
    uint64_t new_mask = proc->signal_mask | signal_table(proc)->signal_sa_mask[(uint32_t)signum];
    if ((flags & LINUX_SA_NODEFER) == 0u) {
        new_mask |= (1ULL << ((uint32_t)signum - 1u));
    }
    new_mask &= ~((1ULL << (9u - 1u)) | (1ULL << (19u - 1u)));
    proc->signal_mask = new_mask;
    proc->signal_mask_swapped = 0u;
    if ((flags & LINUX_SA_RESETHAND) != 0u) {
        signal_table(proc)->signal_handlers[(uint32_t)signum] = 0;
    }
}

static int64_t signal_interrupted_result_locked(process_t *proc)
{
    const uint64_t done = proc->lx_write_done;
    proc->lx_write_key = 0u;
    proc->lx_write_done = 0u;
    return done != 0u ? (int64_t)done : -4;
}

static uint64_t compat_signal_stack_top(const process_t *proc, int32_t signum,
                                        uint64_t sp, int *on_altstack)
{
    uint64_t flags = signal_table(proc)->signal_flags[(uint32_t)signum];
    int use_alt = (flags & LINUX_SA_ONSTACK) != 0u &&
                  (proc->altstack_flags & LINUX_SS_DISABLE) == 0u &&
                  proc->altstack_size != 0u &&
                  (sp < proc->altstack_sp ||
                   sp >= proc->altstack_sp + proc->altstack_size);
    *on_altstack = use_alt;
    return use_alt ? proc->altstack_sp + proc->altstack_size : sp;
}

#if defined(__x86_64__)

typedef struct __attribute__((packed)) {
    uint16_t gs, gsh, fs, fsh, es, esh, ds, dsh;
    uint32_t edi, esi, ebp, esp, ebx, edx, ecx, eax;
    uint32_t trapno, err, eip;
    uint16_t cs, csh;
    uint32_t eflags, esp_at_signal;
    uint16_t ss, ssh;
    uint32_t fpstate, oldmask, cr2;
} linux32_sigcontext_t;

typedef struct __attribute__((packed)) {
    uint32_t ss_sp;
    int32_t  ss_flags;
    uint32_t ss_size;
} linux32_stack_t;

typedef struct __attribute__((packed)) {
    uint32_t uc_flags;
    uint32_t uc_link;
    linux32_stack_t uc_stack;
    linux32_sigcontext_t uc_mcontext;
    uint32_t uc_sigmask[2];
} linux32_ucontext_t;

typedef struct __attribute__((packed)) {
    int32_t  si_signo;
    int32_t  si_errno;
    int32_t  si_code;
    uint32_t si_addr;
    uint32_t si_uid;
    uint32_t si_value;
    uint8_t  __pad[128 - 24];
} linux32_siginfo_t;

#define LINUX32_FPSTATE_SIZE   624u
#define LINUX32_FPSTATE_FXSAVE 112u
#define LINUX32_FPSTATE_MAGIC  110u

typedef struct __attribute__((packed)) {
    uint32_t pretcode;
    int32_t  sig;
    linux32_sigcontext_t sc;
    uint8_t  fpstate_unused[LINUX32_FPSTATE_SIZE];
    uint32_t extramask;
    uint8_t  retcode[8];
} linux32_sigframe_t;

typedef struct __attribute__((packed)) {
    uint32_t pretcode;
    int32_t  sig;
    uint32_t pinfo;
    uint32_t puc;
    linux32_siginfo_t info;
    linux32_ucontext_t uc;
    uint8_t  retcode[8];
} linux32_rt_sigframe_t;

_Static_assert(sizeof(linux32_sigcontext_t) == 88, "i386 sigcontext");
_Static_assert(sizeof(linux32_ucontext_t) == 116, "i386 ucontext");
_Static_assert(sizeof(linux32_sigframe_t) == 732, "i386 sigframe");
_Static_assert(sizeof(linux32_rt_sigframe_t) == 268, "i386 rt_sigframe");

typedef struct {
    uint32_t eax, ebx, ecx, edx, esi, edi, ebp, esp, eip, eflags;
} compat32_regs_t;

#define USER32_CS ((uint16_t)(GDT_USER_COMPAT_CODE | 3u))
#define USER32_DS ((uint16_t)(GDT_USER_DATA | 3u))

static int write_signal_frame32_locked(process_t *proc, int32_t signum,
                                       uint64_t handler,
                                       const compat32_regs_t *r,
                                       uint32_t si_addr, int32_t si_code,
                                       const uint8_t *fxstate,
                                       uint32_t trapno, uint32_t err,
                                       const process_siginfo_t *info,
                                       compat32_regs_t *out)
{
    uint64_t flags = signal_table(proc)->signal_flags[(uint32_t)signum];
    uint64_t restorer = signal_table(proc)->signal_restorer[(uint32_t)signum];
    int rt = (flags & LINUX_SA_SIGINFO) != 0u;
    int on_alt = 0;
    uint64_t base = compat_signal_stack_top(proc, signum, r->esp, &on_alt);

    uint64_t sp = base - LINUX32_FPSTATE_SIZE;
    sp &= ~0x3FULL;
    uint64_t fp_addr = sp;
    sp -= rt ? sizeof(linux32_rt_sigframe_t) : sizeof(linux32_sigframe_t);
    sp = ((sp + 4u) & ~0xFULL) - 4u;
    if (sp < USER32_WINDOW_BASE || base > USER32_WINDOW_LIMIT || sp >= base) {
        return -1;
    }

    linux32_sigcontext_t sc;
    memset(&sc, 0, sizeof(sc));
    sc.gs = proc->compat_gs_sel;
    sc.fs = proc->compat_fs_sel;
    sc.es = USER32_DS;
    sc.ds = USER32_DS;
    sc.edi = r->edi; sc.esi = r->esi; sc.ebp = r->ebp; sc.esp = r->esp;
    sc.ebx = r->ebx; sc.edx = r->edx; sc.ecx = r->ecx; sc.eax = r->eax;
    sc.trapno = trapno;
    sc.err = err;
    sc.eip = r->eip;
    sc.cs = USER32_CS;
    sc.eflags = r->eflags;
    sc.esp_at_signal = r->esp;
    sc.ss = USER32_DS;
    sc.fpstate = (uint32_t)fp_addr;
    const uint64_t frame_mask = signal_frame_mask(proc);
    sc.oldmask = (uint32_t)frame_mask;
    sc.cr2 = (trapno == 14u) ? si_addr : 0u;

    uint8_t fp[LINUX32_FPSTATE_SIZE];
    memset(fp, 0, sizeof(fp));
    if (fxstate != NULL) {

        uint32_t cw = (uint32_t)fxstate[0] | ((uint32_t)fxstate[1] << 8);
        uint32_t sw = (uint32_t)fxstate[2] | ((uint32_t)fxstate[3] << 8);
        memcpy(fp + 0, &cw, 4u);
        memcpy(fp + 4, &sw, 4u);
        uint32_t tag = 0xFFFFu;
        memcpy(fp + 8, &tag, 4u);
        memcpy(fp + 108, &sw, 2u);
        memcpy(fp + LINUX32_FPSTATE_FXSAVE, fxstate, 512u);
        memset(fp + LINUX32_FPSTATE_FXSAVE + 464u, 0, 48u);
    }
    uint16_t magic = fxstate != NULL ? 0x0000u : 0xFFFFu;
    memcpy(fp + LINUX32_FPSTATE_MAGIC, &magic, 2u);

    uint32_t pretcode = (uint32_t)(USER32_SIGPAGE +
        (rt ? SIGPAGE_I386_RT_SIGRETURN : SIGPAGE_I386_SIGRETURN));
    if ((flags & LINUX_SA_RESTORER) != 0u && restorer != 0u) {
        pretcode = (uint32_t)restorer;
    }

    union {
        linux32_sigframe_t legacy;
        linux32_rt_sigframe_t rt;
    } frame;
    memset(&frame, 0, sizeof(frame));
    uint32_t pinfo = 0, puc = 0;
    if (rt) {
        frame.rt.pretcode = pretcode;
        frame.rt.sig = signum;
        pinfo = (uint32_t)(sp + offsetof(linux32_rt_sigframe_t, info));
        puc = (uint32_t)(sp + offsetof(linux32_rt_sigframe_t, uc));
        frame.rt.pinfo = pinfo;
        frame.rt.puc = puc;
        frame.rt.info.si_signo = signum;
        frame.rt.info.si_code = si_code;
        frame.rt.info.si_addr = si_addr;
        if (info != NULL) {
            frame.rt.info.si_code = info->code;
            frame.rt.info.si_errno = info->errnum;
            frame.rt.info.si_addr = (uint32_t)info->pid;
            frame.rt.info.si_uid = info->uid;
            frame.rt.info.si_value = (uint32_t)info->value;
        }
        frame.rt.uc.uc_stack.ss_sp = (uint32_t)proc->altstack_sp;
        frame.rt.uc.uc_stack.ss_flags =
            (proc->altstack_flags & LINUX_SS_DISABLE) != 0u ? 2 : (on_alt ? 1 : 0);
        frame.rt.uc.uc_stack.ss_size = (uint32_t)proc->altstack_size;
        frame.rt.uc.uc_mcontext = sc;
        frame.rt.uc.uc_sigmask[0] = (uint32_t)frame_mask;
        frame.rt.uc.uc_sigmask[1] = (uint32_t)(frame_mask >> 32);
        static const uint8_t rc[8] = { 0xB8, 0xAD, 0, 0, 0, 0xCD, 0x80, 0 };
        memcpy(frame.rt.retcode, rc, sizeof(rc));
    } else {
        frame.legacy.pretcode = pretcode;
        frame.legacy.sig = signum;
        frame.legacy.sc = sc;
        frame.legacy.extramask = (uint32_t)(frame_mask >> 32);
        static const uint8_t rc[8] = { 0x58, 0xB8, 0x77, 0, 0, 0, 0xCD, 0x80 };
        memcpy(frame.legacy.retcode, rc, sizeof(rc));
    }
    uint64_t frame_size = rt ? sizeof(linux32_rt_sigframe_t)
                             : sizeof(linux32_sigframe_t);

    uint64_t old_cr3 = paging_get_active_cr3();
    paging_switch_cr3(proc->cr3);
    int ok = signal_prepare_user_range(proc, sp, fp_addr + sizeof(fp)) == 0;
    if (ok) {
        ok = user_space_write(sp, &frame, frame_size) &&
             user_space_write(fp_addr, fp, sizeof(fp));
    }
    paging_switch_cr3(old_cr3);
    if (!ok) {
        return -1;
    }

    compat_signal_enter_handler_locked(proc, signum);

    *out = *r;
    out->eip = (uint32_t)handler;
    out->esp = (uint32_t)sp;
    out->eax = (uint32_t)signum;
    out->edx = pinfo;
    out->ecx = puc;
    out->eflags = r->eflags & ~(0x400u | 0x100u);
    return 0;
}

static int push_signal_frame32_locked(process_t *proc, int32_t signum,
                                      uint64_t handler,
                                      const process_siginfo_t *info)
{
    uint64_t *frame = (uint64_t *)(uintptr_t)proc->saved_rsp;
    if (frame == NULL) {
        return -1;
    }

    const int restartable =
        (signal_table(proc)->signal_flags[(uint32_t)signum] & LINUX_SA_RESTART) != 0u;
    if (linux_signal_interrupts_wait((int32_t)(proc - g_processes),
                                     frame[SYSCALL_FRAME_RAX],
                                     frame[SYSCALL_FRAME_RCX],
                                     restartable && proc->lx_write_done == 0u)) {
        frame[SYSCALL_FRAME_RAX] =
            (uint32_t)signal_interrupted_result_locked(proc);
        frame[SYSCALL_FRAME_RCX] += 2u;
    }

    compat32_regs_t r;
    r.eax = (uint32_t)frame[SYSCALL_FRAME_RAX];
    r.ebx = (uint32_t)frame[SYSCALL_FRAME_RBX];
    r.ecx = (uint32_t)proc->full_rcx;
    r.edx = (uint32_t)frame[SYSCALL_FRAME_RDX];
    r.esi = (uint32_t)frame[SYSCALL_FRAME_RSI];
    r.edi = (uint32_t)frame[SYSCALL_FRAME_RDI];
    r.ebp = (uint32_t)frame[SYSCALL_FRAME_RBP];
    r.esp = (uint32_t)proc->saved_user_rsp;
    r.eip = (uint32_t)frame[SYSCALL_FRAME_RCX];
    r.eflags = (uint32_t)frame[SYSCALL_FRAME_R11];

    compat32_regs_t out;
    if (write_signal_frame32_locked(proc, signum, handler, &r, 0u, 0  ,
                                    proc->fpu_state, 0u, 0u, info, &out) < 0) {
        return -1;
    }
    frame[SYSCALL_FRAME_RCX] = out.eip;
    frame[SYSCALL_FRAME_R11] = out.eflags;
    frame[SYSCALL_FRAME_RAX] = out.eax;
    frame[SYSCALL_FRAME_RDX] = out.edx;
    proc->full_restore = 1;
    proc->full_rcx = out.ecx;
    proc->saved_user_rsp = out.esp;
    return 0;
}
#endif

#if defined(__aarch64__)

#define ARM64_SIGFRAME_SIGINFO   0u
#define ARM64_SIGFRAME_UC        128u
#define ARM64_UC_SIGMASK         40u
#define ARM64_UC_MCONTEXT        176u
#define ARM64_MC_FAULT_ADDRESS   0u
#define ARM64_MC_REGS            8u
#define ARM64_MC_SP              256u
#define ARM64_MC_PC              264u
#define ARM64_MC_PSTATE          272u
#define ARM64_MC_RESERVED        288u
#define ARM64_SIGFRAME_SIZE      (ARM64_SIGFRAME_UC + ARM64_UC_MCONTEXT + \
                                  ARM64_MC_RESERVED + 4096u)
#define ARM64_FPSIMD_MAGIC       0x46508001u
#define ARM64_FPSIMD_SIZE        528u
#define ARM64_SIGFRAME_USED      (ARM64_SIGFRAME_UC + ARM64_UC_MCONTEXT + \
                                  ARM64_MC_RESERVED + ARM64_FPSIMD_SIZE + 16u)
#define ARM64_PSTATE_USER_MASK   0xF0000000ULL

static int push_signal_frame_arm64_locked(process_t *proc, int32_t signum,
                                          uint64_t handler,
                                          arm64_exception_frame_t *f,
                                          uint64_t old_sp,
                                          uint64_t si_addr, int32_t si_code,
                                          const uint8_t *fpu,
                                          const process_siginfo_t *sent)
{
    uint64_t flags = signal_table(proc)->signal_flags[(uint32_t)signum];
    uint64_t restorer = signal_table(proc)->signal_restorer[(uint32_t)signum];
    int on_alt = 0;
    uint64_t top = compat_signal_stack_top(proc, signum, old_sp, &on_alt);

    uint64_t record = (top - 16u) & ~0xFULL;
    uint64_t sp = record - ARM64_SIGFRAME_SIZE;
    if (sp >= top) {
        return -1;
    }

    uint8_t base[ARM64_SIGFRAME_USED];
    memset(base, 0, sizeof(base));

    linux_siginfo_t info;
    memset(&info, 0, sizeof(info));
    info.si_signo = signum;
    info.si_code = si_code;
    info.si_addr = si_addr;
    if (sent != NULL) {
        info.si_code = sent->code;
        info.si_errno = sent->errnum;
        info.si_addr = (uint64_t)(uint32_t)sent->pid | ((uint64_t)sent->uid << 32);
        info.si_value = sent->value;
    }
    memcpy(base + ARM64_SIGFRAME_SIGINFO, &info, sizeof(info));

    uint8_t *uc = base + ARM64_SIGFRAME_UC;
    linux_stack_t st;
    st.ss_sp = proc->altstack_sp;
    st.ss_flags = (proc->altstack_flags & LINUX_SS_DISABLE) != 0u ? 2 : (on_alt ? 1 : 0);
    st.__pad = 0;
    st.ss_size = proc->altstack_size;
    memcpy(uc + 16u, &st, sizeof(st));
    const uint64_t frame_mask = signal_frame_mask(proc);
    memcpy(uc + ARM64_UC_SIGMASK, &frame_mask, sizeof(uint64_t));

    uint8_t *mc = uc + ARM64_UC_MCONTEXT;
    memcpy(mc + ARM64_MC_FAULT_ADDRESS, &si_addr, 8u);
    memcpy(mc + ARM64_MC_REGS, f->x, sizeof(f->x));
    memcpy(mc + ARM64_MC_SP, &old_sp, 8u);
    memcpy(mc + ARM64_MC_PC, &f->elr_el1, 8u);
    memcpy(mc + ARM64_MC_PSTATE, &f->spsr_el1, 8u);

    uint8_t *fp = mc + ARM64_MC_RESERVED;
    uint32_t head[4] = { ARM64_FPSIMD_MAGIC, ARM64_FPSIMD_SIZE, 0u, 0u };
    memcpy(&head[2], fpu + 512u, 4u);
    memcpy(&head[3], fpu + 520u, 4u);
    memcpy(fp, head, sizeof(head));
    memcpy(fp + 16u, fpu, 512u);

    uint64_t rec[2] = { f->x[29], f->x[30] };

    const uint64_t old_cr3 = paging_get_active_cr3();
    paging_switch_cr3(proc->cr3);
    const bool written = signal_prepare_user_range(proc, sp, record + 16u) == 0 &&
                         user_space_write(sp, base, sizeof(base)) &&
                         user_space_write(record, rec, sizeof(rec));
    paging_switch_cr3(old_cr3);
    if (!written) {
        return -1;
    }

    compat_signal_enter_handler_locked(proc, signum);

    f->x[0] = (uint64_t)(uint32_t)signum;
    if ((flags & LINUX_SA_SIGINFO) != 0u) {
        f->x[1] = sp + ARM64_SIGFRAME_SIGINFO;
        f->x[2] = sp + ARM64_SIGFRAME_UC;
    }
    f->x[29] = record;
    f->x[30] = ((flags & LINUX_SA_RESTORER) != 0u && restorer != 0u) ?
        restorer : (USER_ARM64_SIGPAGE + SIGPAGE_ARM64_RT_SIGRETURN);
    f->elr_el1 = handler;
    f->spsr_el1 &= ARM64_PSTATE_USER_MASK;
    f->sp_el0 = sp;
    proc->saved_user_rsp = sp;
    return 0;
}
#endif

static void signal_store_sleep_remainder_locked(process_t *proc)
{
    int64_t remain[2];
    const uint64_t at = linux_signal_sleep_remainder((int32_t)(proc - g_processes), remain);
    if (at == 0u) {
        return;
    }
    const uint64_t old_cr3 = paging_get_active_cr3();
    paging_switch_cr3(proc->cr3);
    if (signal_prepare_user_range(proc, at, at + sizeof(remain)) == 0) {
        (void)user_space_write(at, remain, sizeof(remain));
    }
    paging_switch_cr3(old_cr3);
}

static int process_push_signal_frame_locked(process_t *proc, int32_t signum,
                                            const process_siginfo_t *info)
{
    const uint64_t handler = signal_table(proc)->signal_handlers[(uint32_t)signum];
    const int restartable =
        (signal_table(proc)->signal_flags[(uint32_t)signum] & LINUX_SA_RESTART) != 0u;

#if defined(__x86_64__)
    if (PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {
        if (push_signal_frame32_locked(proc, signum, handler, info) < 0) {
            process_signal_kill_locked(proc, signum);
            return -1;
        }
        return 0;
    }

    uint64_t *frame = (uint64_t *)(uintptr_t)proc->saved_rsp;
    if (frame == NULL) {
        process_signal_kill_locked(proc, signum);
        return -1;
    }

    if (!proc->full_restore &&
        linux_signal_interrupts_wait((int32_t)(proc - g_processes),
                                     frame[SYSCALL_FRAME_RAX],
                                     frame[SYSCALL_FRAME_RCX],
                                     restartable && proc->lx_write_done == 0u)) {
        frame[SYSCALL_FRAME_RAX] =
            (uint64_t)signal_interrupted_result_locked(proc);
        frame[SYSCALL_FRAME_RCX] += 2u;
        signal_store_sleep_remainder_locked(proc);
    }

    linux_gpregs_t regs;
    memset(&regs, 0, sizeof(regs));
    regs.r8  = frame[SYSCALL_FRAME_R8];
    regs.r9  = frame[SYSCALL_FRAME_R9];
    regs.r10 = frame[SYSCALL_FRAME_R10];
    regs.r12 = frame[SYSCALL_FRAME_R12];
    regs.r13 = frame[SYSCALL_FRAME_R13];
    regs.r14 = frame[SYSCALL_FRAME_R14];
    regs.r15 = frame[SYSCALL_FRAME_R15];
    regs.rdi = frame[SYSCALL_FRAME_RDI];
    regs.rsi = frame[SYSCALL_FRAME_RSI];
    regs.rbp = frame[SYSCALL_FRAME_RBP];
    regs.rbx = frame[SYSCALL_FRAME_RBX];
    regs.rdx = frame[SYSCALL_FRAME_RDX];
    regs.rax = frame[SYSCALL_FRAME_RAX];

    if (proc->full_restore) {
        regs.rcx = proc->full_rcx;
        regs.r11 = proc->full_r11;
        proc->full_restore = 0;
    }

    uint64_t old_rip = frame[SYSCALL_FRAME_RCX];
    uint64_t old_rflags = frame[SYSCALL_FRAME_R11];
    uint64_t old_rsp = proc->saved_user_rsp;

    uint64_t new_rip = 0, new_rsp = 0;
    if (write_signal_frame_locked(proc, signum, handler, &regs, old_rip,
                                  old_rsp, old_rflags, 0, 0  ,
                                  proc->fpu_state, 0, 0, info,
                                  &new_rip, &new_rsp) < 0) {
        process_signal_kill_locked(proc, signum);
        return -1;
    }

    frame[SYSCALL_FRAME_RCX] = new_rip;

    frame[SYSCALL_FRAME_R11] = old_rflags & ~(0x400ULL | 0x100ULL);
    frame[SYSCALL_FRAME_RDI] = (uint64_t)(uint32_t)signum;
    if ((signal_table(proc)->signal_flags[(uint32_t)signum] & LINUX_SA_SIGINFO) != 0u) {

        frame[SYSCALL_FRAME_RSI] = new_rsp + offsetof(linux_rt_sigframe_t, info);
        frame[SYSCALL_FRAME_RDX] = new_rsp + offsetof(linux_rt_sigframe_t, uc);
    }
    proc->saved_user_rsp = new_rsp;
    return 0;
#elif defined(__aarch64__)
    arm64_exception_frame_t *f = (arm64_exception_frame_t *)(uintptr_t)proc->saved_rsp;
    if (proc->abi_mode != PROCESS_ABI_LINUX_ARM64 || f == NULL) {
        process_signal_kill_locked(proc, signum);
        return -1;
    }

    if (linux_signal_interrupts_wait((int32_t)(proc - g_processes),
                                     f->x[8], f->elr_el1,
                                     restartable && proc->lx_write_done == 0u)) {
        f->x[0] = (uint64_t)signal_interrupted_result_locked(proc);
        f->elr_el1 += 4u;
        signal_store_sleep_remainder_locked(proc);
    }
    if (push_signal_frame_arm64_locked(proc, signum, handler, f,
                                       proc->saved_user_rsp, 0u, 0  ,
                                       proc->fpu_state, info) < 0) {
        process_signal_kill_locked(proc, signum);
        return -1;
    }
    return 0;
#else
    process_signal_kill_locked(proc, signum);
    return -1;
#endif
}

#define PROCESS_SIGNAL_UNBLOCKABLE (PROCESS_SIGNAL_BIT(9) | PROCESS_SIGNAL_BIT(19))
#define SIGNAL_STOP_SET (PROCESS_SIGNAL_BIT(19) | PROCESS_SIGNAL_BIT(20) | \
                         PROCESS_SIGNAL_BIT(21) | PROCESS_SIGNAL_BIT(22))
#define SIGNAL_CHLD 17
#define SIGNAL_CONT 18

#define SIGNAL_QUEUE_MAX 1024

enum {
    SIGNAL_ACTION_TERMINATE,
    SIGNAL_ACTION_IGNORE,
    SIGNAL_ACTION_STOP,
};

enum {
    STOP_REPORT_NONE,
    STOP_REPORT_STOPPED,
    STOP_REPORT_CONTINUED,
};

typedef struct {
    process_siginfo_t info;
    int32_t next;
    uint8_t signum;
    uint8_t used;
} signal_node_t;

static signal_node_t g_signal_nodes[SIGNAL_QUEUE_MAX];
static int32_t g_signal_node_hint;

static int signal_default_action(int32_t signum)
{
    switch (signum) {
        case 17: case 18: case 23: case 28:
            return SIGNAL_ACTION_IGNORE;
        case 19: case 20: case 21: case 22:
            return SIGNAL_ACTION_STOP;
        default:
            return SIGNAL_ACTION_TERMINATE;
    }
}

static int process_signal_blocked_locked(const process_t *proc, int32_t signum)
{
    return (proc->signal_mask & ~PROCESS_SIGNAL_UNBLOCKABLE &
            PROCESS_SIGNAL_BIT(signum)) != 0u;
}

static bool signal_waits_for_delivery_locked(process_t *proc)
{
    return ((proc->pending_signals | signal_table(proc)->shared_signals) &
            (~proc->signal_mask | PROCESS_SIGNAL_UNBLOCKABLE)) != 0u;
}

static void signal_queue_drop_locked(int32_t *head, uint64_t signals)
{
    int32_t *link = head;
    while (*link > 0) {
        signal_node_t *node = &g_signal_nodes[*link - 1];
        if ((signals & PROCESS_SIGNAL_BIT(node->signum)) == 0u) {
            link = &node->next;
            continue;
        }
        *link = node->next;
        node->used = 0u;
    }
}

static int signal_queue_add_locked(int32_t *head, int32_t signum,
                                   const process_siginfo_t *info)
{
    for (int32_t n = 0; n < SIGNAL_QUEUE_MAX; ++n) {
        const int32_t at = (g_signal_node_hint + n) % SIGNAL_QUEUE_MAX;
        signal_node_t *node = &g_signal_nodes[at];
        if (node->used != 0u) {
            continue;
        }
        node->used = 1u;
        node->signum = (uint8_t)signum;
        node->info = *info;
        node->next = 0;
        int32_t *link = head;
        while (*link > 0) {
            link = &g_signal_nodes[*link - 1].next;
        }
        *link = at + 1;
        g_signal_node_hint = (at + 1) % SIGNAL_QUEUE_MAX;
        return 0;
    }
    return -1;
}

static int signal_post_locked(uint64_t *pending, process_siginfo_t *classic,
                              int32_t *queue, int32_t signum,
                              const process_siginfo_t *info)
{
    const uint64_t bit = PROCESS_SIGNAL_BIT(signum);
    if (signum < PROCESS_SIGNAL_CLASSIC) {
        if ((*pending & bit) == 0u) {
            classic[signum] = *info;
        }
    } else if (signal_queue_add_locked(queue, signum, info) < 0) {
        return -11;
    }
    *pending |= bit;
    return 0;
}

static int signal_collect_locked(uint64_t *pending, process_siginfo_t *classic,
                                 int32_t *queue, int32_t signum,
                                 process_siginfo_t *info)
{
    const uint64_t bit = PROCESS_SIGNAL_BIT(signum);
    if ((*pending & bit) == 0u) {
        return 0;
    }
    if (signum < PROCESS_SIGNAL_CLASSIC) {
        *info = classic[signum];
        *pending &= ~bit;
        return 1;
    }
    memset(info, 0, sizeof(*info));
    int found = 0;
    int more = 0;
    int32_t *link = queue;
    while (*link > 0) {
        signal_node_t *node = &g_signal_nodes[*link - 1];
        if (node->signum == (uint8_t)signum) {
            if (found) {
                more = 1;
                break;
            }
            *info = node->info;
            *link = node->next;
            node->used = 0u;
            found = 1;
            continue;
        }
        link = &node->next;
    }
    if (!more) {
        *pending &= ~bit;
    }
    return 1;
}

static int signal_take_locked(process_t *proc, int32_t signum,
                              process_siginfo_t *info)
{
    process_t *owner = signal_table(proc);
    return signal_collect_locked(&proc->pending_signals, proc->signal_info,
                                 &proc->signal_queue, signum, info) ||
           signal_collect_locked(&owner->shared_signals, owner->shared_info,
                                 &owner->shared_queue, signum, info);
}

static void signal_drop_locked(process_t *proc, uint64_t signals)
{
    proc->pending_signals &= ~signals;
    proc->shared_signals &= ~signals;
    signal_queue_drop_locked(&proc->signal_queue, signals);
    signal_queue_drop_locked(&proc->shared_queue, signals);
}

static void signal_state_clear_locked(process_t *proc)
{
    signal_drop_locked(proc, ~0ULL);
    proc->signal_queue = 0;
    proc->shared_queue = 0;
    proc->signal_mask_swapped = 0u;
    proc->stopped &= PROCESS_STOPPED_FREEZE | PROCESS_STOPPED_SLEEP;
    proc->stop_signal = 0u;
    proc->stop_report = STOP_REPORT_NONE;
}

static int signal_in_group(const process_t *p, int32_t leader)
{
    return p->state != PROCESS_STATE_UNUSED && p->state != PROCESS_STATE_DEAD &&
           ((int32_t)(p - g_processes) == leader ||
            (p->is_thread && p->memory_owner_pid == leader));
}

static int process_wake_locked(process_t *proc);

static void process_wake_kick(int32_t pid, int kick)
{
    if (kick == 2) {
        process_scheduler_kick_for_rt(g_processes, g_process_capacity, pid);
    } else if (kick) {
        process_scheduler_kick_for_task(pid);
    }
}

static int signal_send_locked(process_t *target, int32_t signum,
                              const process_siginfo_t *info, int whole_group,
                              int32_t *kick_pid, int *kick);

static void signal_report_child_locked(process_t *child, int32_t code,
                                       int32_t status)
{
    const int32_t ppid = child->parent_pid;
    if (!is_valid_pid(ppid)) {
        return;
    }
    process_t *parent = &g_processes[ppid];
    if (parent->state == PROCESS_STATE_UNUSED ||
        parent->state == PROCESS_STATE_DEAD ||
        parent->state == PROCESS_STATE_ZOMBIE) {
        return;
    }
    parent = signal_table(parent);
    const uint64_t flags = parent->signal_flags[SIGNAL_CHLD];
    if (code >= PROCESS_CLD_STOPPED && (flags & LINUX_SA_NOCLDSTOP) != 0u) {
        return;
    }
    const process_siginfo_t info = {
        .code = code,
        .pid = (int32_t)(child - g_processes),
        .uid = child->ruid,
        .value = (uint64_t)(uint32_t)status,
    };
    int32_t kick_pid = -1;
    int kick = 0;
    (void)signal_send_locked(parent, SIGNAL_CHLD, &info, 1, &kick_pid, &kick);
    if (code < PROCESS_CLD_STOPPED &&
        (parent->signal_handlers[SIGNAL_CHLD] == 1u ||
         (flags & LINUX_SA_NOCLDWAIT) != 0u)) {
        child->parent_pid = -1;
    }
}

static void process_notify_parent_sigchld_locked(process_t *child)
{
    signal_report_child_locked(
        child, process_end_code(child),
        child->exit_by_signal ? (int32_t)child->exit_term_signal
                              : (child->exit_status & 0xFF));
}

static void signal_stop_group_locked(process_t *owner, int32_t signum)
{
    const int32_t leader = (int32_t)(owner - g_processes);
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        if (signal_in_group(&g_processes[i], leader)) {
            g_processes[i].stopped |= PROCESS_STOPPED_GROUP;
        }
    }
    owner->stop_signal = (uint8_t)signum;
    owner->stop_report = STOP_REPORT_STOPPED;
    process_scheduler_request_reschedule();
    signal_report_child_locked(owner, PROCESS_CLD_STOPPED, signum);
}

static void signal_continue_group_locked(process_t *owner, int report)
{
    const int32_t leader = (int32_t)(owner - g_processes);
    const int was_stopped = (owner->stopped & PROCESS_STOPPED_GROUP) != 0u;
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        if (signal_in_group(&g_processes[i], leader)) {
            g_processes[i].stopped &= (uint8_t)~PROCESS_STOPPED_GROUP;
        }
    }
    owner->stop_signal = 0u;
    if (!was_stopped) {
        return;
    }
    process_scheduler_request_reschedule();
    owner->stop_report = report ? STOP_REPORT_CONTINUED : STOP_REPORT_NONE;
    if (report) {
        signal_report_child_locked(owner, PROCESS_CLD_CONTINUED, SIGNAL_CONT);
    }
}

static void signal_end_trace_stops_locked(process_t *owner)
{
    const int32_t leader = (int32_t)(owner - g_processes);
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        process_t *thread = &g_processes[i];
        if (!signal_in_group(thread, leader)) {
            continue;
        }
        thread->stopped &= (uint8_t)~PROCESS_STOPPED_FREEZE;
        if (thread->trace.stopped != 0u) {
            thread->trace.stopped = 0u;
            thread->trace.due = 0u;
            thread->stopped = 0u;
        }
    }
}

static void signal_drop_group_locked(process_t *owner, uint64_t signals)
{
    const int32_t leader = (int32_t)(owner - g_processes);
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        if (signal_in_group(&g_processes[i], leader)) {
            signal_drop_locked(&g_processes[i], signals);
        }
    }
}

static int signal_send_locked(process_t *target, int32_t signum,
                              const process_siginfo_t *info, int whole_group,
                              int32_t *kick_pid, int *kick)
{
    process_t *owner = signal_table(target);
    const int32_t leader = (int32_t)(owner - g_processes);
    const uint64_t handler = owner->signal_handlers[signum];

    if (signum == SIGNAL_CONT || signum == 9) {
        if (signum == SIGNAL_CONT) {
            signal_drop_group_locked(owner, SIGNAL_STOP_SET);
        }
        const int was_stopped = owner->stopped != 0u;
        signal_continue_group_locked(owner, signum == SIGNAL_CONT);
        if (signum == 9) {
            signal_end_trace_stops_locked(owner);
        }
        if (was_stopped) {
            *kick_pid = leader;
            *kick = 1;
        }
    } else if ((PROCESS_SIGNAL_BIT(signum) & SIGNAL_STOP_SET) != 0u) {
        signal_drop_group_locked(owner, PROCESS_SIGNAL_BIT(SIGNAL_CONT));
    }

    process_t *runner = target;
    if (whole_group) {
        runner = owner;
        for (int32_t i = 1;
             i < g_process_capacity && process_signal_blocked_locked(runner, signum);
             ++i) {
            process_t *thread = &g_processes[i];
            if (thread->is_thread && signal_in_group(thread, leader) &&
                thread->state != PROCESS_STATE_ZOMBIE &&
                !process_signal_blocked_locked(thread, signum)) {
                runner = thread;
            }
        }
    }
    const int blocked = process_signal_blocked_locked(runner, signum);
    if (!blocked && signum != 9 && signum != 19 && runner->trace.tracer == 0 &&
        (handler == 1u ||
         (handler == 0u && signal_default_action(signum) == SIGNAL_ACTION_IGNORE))) {
        return 0;
    }

    const int rc = whole_group
        ? signal_post_locked(&owner->shared_signals, owner->shared_info,
                             &owner->shared_queue, signum, info)
        : signal_post_locked(&target->pending_signals, target->signal_info,
                             &target->signal_queue, signum, info);
    if (rc < 0) {
        return rc;
    }
    if (!blocked && runner->state == PROCESS_STATE_BLOCKED) {
        *kick = process_wake_locked(runner);
        *kick_pid = (int32_t)(runner - g_processes);
    }
    return 0;
}

int process_signal_send(int32_t pid, int32_t signum,
                        const process_siginfo_t *info, int whole_group)
{
    if (signum < 0 || signum >= PROCESS_SIGNAL_MAX) {
        return -22;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (pid == 0 && whole_group) {
        pid = current_pid_get();
    }
    process_t *target = is_valid_pid(pid) ? &g_processes[pid] : NULL;
    if (target == NULL || target->state == PROCESS_STATE_UNUSED ||
        target->state == PROCESS_STATE_DEAD ||
        target->state == PROCESS_STATE_ZOMBIE) {
        const bool uncollected = target != NULL && target->state == PROCESS_STATE_ZOMBIE &&
                                 !target->is_thread && target->parent_pid >= 0;
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return uncollected ? 0 : -3;
    }

    int rc = 0;
    int32_t kick_pid = -1;
    int kick = 0;
    if (signum != 0) {
        process_siginfo_t own = { .code = PROCESS_SI_KERNEL };
        if (info == NULL && is_valid_pid(current_pid_get())) {
            const process_t *self = signal_table(&g_processes[current_pid_get()]);
            own.code = whole_group ? PROCESS_SI_USER : PROCESS_SI_TKILL;
            own.pid = (int32_t)(self - g_processes);
            own.uid = self->ruid;
        }
        rc = signal_send_locked(target, signum, info != NULL ? info : &own,
                                whole_group, &kick_pid, &kick);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    process_wake_kick(kick_pid, kick);
    poll_wait_notify();
    return rc;
}

void process_signal_force_current(int32_t signum, const process_siginfo_t *info, bool fatal)
{
    const process_siginfo_t plain = { .code = PROCESS_SI_KERNEL };
    const uint64_t bit = PROCESS_SIGNAL_BIT(signum);
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t tid = current_pid_get();
    if (is_valid_pid(tid)) {
        process_t *thread = &g_processes[tid];
        process_t *owner = signal_table(thread);
        if (fatal || (thread->signal_mask & bit) != 0u || owner->signal_handlers[signum] == 1u) {
            owner->signal_handlers[signum] = 0u;
            thread->signal_mask &= ~bit;
        }
        signal_drop_locked(thread, bit);
        (void)signal_post_locked(&thread->pending_signals, thread->signal_info,
                                 &thread->signal_queue, signum, info != NULL ? info : &plain);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

uint8_t process_seccomp_mode(void)
{
    const int32_t tid = current_pid_get();
    return is_valid_pid(tid) ? g_processes[tid].seccomp_mode : (uint8_t)SECCOMP_MODE_OFF;
}

seccomp_filter_t *process_seccomp_filter(void)
{
    const int32_t tid = current_pid_get();
    return is_valid_pid(tid) ? __atomic_load_n(&g_processes[tid].seccomp, __ATOMIC_ACQUIRE) : NULL;
}

int process_seccomp_set_strict(void)
{
    const int32_t tid = current_pid_get();
    if (!is_valid_pid(tid) || g_processes[tid].seccomp_mode == SECCOMP_MODE_FILTER) {
        return -22;
    }
    g_processes[tid].seccomp_mode = SECCOMP_MODE_STRICT;
    return 0;
}

int32_t process_seccomp_install(seccomp_filter_t *filter, bool whole_group)
{
    int32_t blocker = 0;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t tid = current_pid_get();
    process_t *self = is_valid_pid(tid) ? &g_processes[tid] : NULL;
    if (self == NULL || self->seccomp_mode == SECCOMP_MODE_STRICT) {
        blocker = -1;
    }
    const int32_t leader = blocker == 0 ? (int32_t)(signal_table(self) - g_processes) : -1;
    for (int32_t i = 1; whole_group && blocker == 0 && i < g_process_capacity; ++i) {
        const process_t *other = &g_processes[i];
        if (i != tid && signal_in_group(other, leader) &&
            (other->seccomp_mode == SECCOMP_MODE_STRICT ||
             !seccomp_filter_extends(filter, other->seccomp))) {
            blocker = i;
        }
    }
    for (int32_t i = 1; blocker == 0 && i < g_process_capacity; ++i) {
        process_t *thread = &g_processes[i];
        if (i != tid && !(whole_group && signal_in_group(thread, leader))) continue;
        seccomp_filter_t *held = thread->seccomp;
        if (i != tid) seccomp_filter_hold(filter);
        __atomic_store_n(&thread->seccomp, filter, __ATOMIC_RELEASE);
        thread->seccomp_mode = SECCOMP_MODE_FILTER;
        thread->no_new_privs |= self->no_new_privs;
        seccomp_filter_drop(held);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return blocker;
}

bool process_no_new_privs(void)
{
    const int32_t tid = current_pid_get();
    return is_valid_pid(tid) && g_processes[tid].no_new_privs != 0u;
}

void process_set_no_new_privs(void)
{
    const int32_t tid = current_pid_get();
    if (is_valid_pid(tid)) g_processes[tid].no_new_privs = 1u;
}

void process_seccomp_describe(int32_t pid, uint8_t *mode, bool *no_new_privs)
{
    *mode = is_valid_pid(pid) ? g_processes[pid].seccomp_mode : (uint8_t)SECCOMP_MODE_OFF;
    *no_new_privs = is_valid_pid(pid) && g_processes[pid].no_new_privs != 0u;
}

static void process_deliver_pending_signals_locked(process_t *proc)
{
    if (proc == NULL || proc->parked_stack != 0u) {
        return;
    }
    for (;;) {
        process_t *owner = signal_table(proc);
        const uint64_t ready = (proc->pending_signals | owner->shared_signals) &
                               (~proc->signal_mask | PROCESS_SIGNAL_UNBLOCKABLE);
        const bool killed = (ready & PROCESS_SIGNAL_BIT(9)) != 0u;
        if (proc->state == PROCESS_STATE_ZOMBIE || proc->state == PROCESS_STATE_DEAD ||
            (!killed && (proc->stopped != 0u || process_trace_stops_locked(proc)))) {
            return;
        }
        process_siginfo_t info;
        int32_t signum = killed ? 0 : process_trace_delivered_signal_locked(proc, &info);
        if (signum == 0) {
            if (ready == 0u) {
                return;
            }
            if (!killed) {
                process_trace_leave_syscall_locked(proc);
                if (process_trace_stops_locked(proc)) {
                    return;
                }
            }
            signum = killed ? 9 : __builtin_ctzll(ready) + 1;
            if (!signal_take_locked(proc, signum, &info) ||
                process_trace_signal_locked(proc, signum, &info)) {
                return;
            }
        }
        uint64_t handler = owner->signal_handlers[signum];
        if ((PROCESS_SIGNAL_BIT(signum) & PROCESS_SIGNAL_UNBLOCKABLE) != 0u) {
            handler = 0u;
        }
        if (handler == 1u) {
            continue;
        }
        if (handler == 0u) {
            const int action = signal_default_action(signum);
            if (action == SIGNAL_ACTION_IGNORE) {
                continue;
            }
            if (action == SIGNAL_ACTION_STOP) {
                signal_stop_group_locked(owner, signum);
                process_trace_group_stop_locked(proc, signum);
                return;
            }
            owner->core_info = info;
            process_signal_kill_locked(proc, signum);
        } else {
            (void)process_push_signal_frame_locked(proc, signum, &info);
        }
        if (proc->state == PROCESS_STATE_ZOMBIE) {
            owner = process_memory_owner_locked(proc);
            if (owner == NULL || !owner->teardown_pending) {
                process_notify_parent_sigchld_locked(proc);
            }
            return;
        }
    }
}

#if defined(__x86_64__)

int process_signal_deliver_trap_now(int32_t pid, int32_t signum,
                                    int32_t si_code, uint64_t si_addr,
                                    uint64_t trapno,
                                    uint64_t *kernel_regs,
                                    uint64_t *cpu_frame)
{
    if (kernel_regs == NULL || cpu_frame == NULL || signum <= 0 ||
        signum >= PROCESS_SIGNAL_MAX) {
        return 0;
    }

    enum {
        KR_R15 = 0, KR_R14, KR_R13, KR_R12, KR_R11, KR_R10, KR_R9, KR_R8,
        KR_RBP, KR_RDI, KR_RSI, KR_RDX, KR_RCX, KR_RBX, KR_RAX
    };

    enum { CF_ERR = 0, CF_RIP, CF_CS, CF_RFLAGS, CF_RSP, CF_SS };

    uint8_t fxstate[512] __attribute__((aligned(16)));
    hal_cpu_save_fpu(fxstate);

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }
    process_t *proc = &g_processes[pid];
    uint64_t handler = (signum > 0 && signum < PROCESS_SIGNAL_MAX) ?
        signal_table(proc)->signal_handlers[(uint32_t)signum] : 0;

    int blocked = (proc->signal_mask & (1ULL << ((uint32_t)signum - 1u))) != 0u;
    if (handler == 0 || handler == 1u || blocked) {

        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }

    if (PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {
        compat32_regs_t r32;
        r32.eax = (uint32_t)kernel_regs[KR_RAX];
        r32.ebx = (uint32_t)kernel_regs[KR_RBX];
        r32.ecx = (uint32_t)kernel_regs[KR_RCX];
        r32.edx = (uint32_t)kernel_regs[KR_RDX];
        r32.esi = (uint32_t)kernel_regs[KR_RSI];
        r32.edi = (uint32_t)kernel_regs[KR_RDI];
        r32.ebp = (uint32_t)kernel_regs[KR_RBP];
        r32.esp = (uint32_t)cpu_frame[CF_RSP];
        r32.eip = (uint32_t)cpu_frame[CF_RIP];
        r32.eflags = (uint32_t)cpu_frame[CF_RFLAGS];

        compat32_capture_selectors(proc);
        compat32_regs_t out;
        if (write_signal_frame32_locked(proc, signum, handler, &r32,
                                        (uint32_t)si_addr, si_code, fxstate,
                                        (uint32_t)trapno,
                                        (uint32_t)cpu_frame[CF_ERR], NULL,
                                        &out) < 0) {
            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            return 0;
        }
        kernel_regs[KR_RAX] = out.eax;
        kernel_regs[KR_RDX] = out.edx;
        kernel_regs[KR_RCX] = out.ecx;
        cpu_frame[CF_RIP] = out.eip;
        cpu_frame[CF_RSP] = out.esp;
        cpu_frame[CF_RFLAGS] = out.eflags;
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 1;
    }

    linux_gpregs_t regs;
    regs.r8 = kernel_regs[KR_R8];   regs.r9 = kernel_regs[KR_R9];
    regs.r10 = kernel_regs[KR_R10]; regs.r11 = kernel_regs[KR_R11];
    regs.r12 = kernel_regs[KR_R12]; regs.r13 = kernel_regs[KR_R13];
    regs.r14 = kernel_regs[KR_R14]; regs.r15 = kernel_regs[KR_R15];
    regs.rdi = kernel_regs[KR_RDI]; regs.rsi = kernel_regs[KR_RSI];
    regs.rbp = kernel_regs[KR_RBP]; regs.rbx = kernel_regs[KR_RBX];
    regs.rdx = kernel_regs[KR_RDX]; regs.rax = kernel_regs[KR_RAX];
    regs.rcx = kernel_regs[KR_RCX];

    uint64_t old_rip = cpu_frame[CF_RIP];
    uint64_t old_rflags = cpu_frame[CF_RFLAGS];
    uint64_t old_rsp = cpu_frame[CF_RSP];

    uint64_t new_rip = 0, new_rsp = 0;
    if (write_signal_frame_locked(proc, signum, handler, &regs, old_rip,
                                  old_rsp, old_rflags, si_addr, si_code,
                                  fxstate, trapno, cpu_frame[CF_ERR], NULL,
                                  &new_rip, &new_rsp) < 0) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }

    kernel_regs[KR_RDI] = (uint64_t)(uint32_t)signum;
    if ((signal_table(proc)->signal_flags[(uint32_t)signum] & LINUX_SA_SIGINFO) != 0u) {
        kernel_regs[KR_RSI] = new_rsp + offsetof(linux_rt_sigframe_t, info);
        kernel_regs[KR_RDX] = new_rsp + offsetof(linux_rt_sigframe_t, uc);
    }
    cpu_frame[CF_RIP] = new_rip;
    cpu_frame[CF_RSP] = new_rsp;

    cpu_frame[CF_RFLAGS] = old_rflags & ~(0x400ULL | 0x100ULL);

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 1;
}

int process_signal_deliver_fault_now(int32_t pid, int32_t signum,
                                     uint64_t fault_addr,
                                     uint64_t *kernel_regs,
                                     uint64_t *cpu_frame)
{

    const int32_t code = (cpu_frame[0] & 1u) != 0u || vma_covers(pid, fault_addr, 1u) ? 2 : 1;
    return process_signal_deliver_trap_now(pid, signum, code, fault_addr, 14u,
                                           kernel_regs, cpu_frame);
}
#endif

int64_t process_signal_rt_sigreturn(uint64_t saved_rsp)
{
#if defined(__x86_64__)

    uint64_t *frame = (uint64_t *)(uintptr_t)saved_rsp;
    if (frame == NULL) {
        return -1;
    }

    uint64_t uc_ptr = syscall_get_user_rsp();

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    process_t *proc = &g_processes[current_pid_get()];
    uint64_t cr3 = proc->cr3;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    linux_ucontext_t uc;
    uint64_t old_cr3 = paging_get_active_cr3();
    paging_switch_cr3(cr3);
    int copy_ok = process_user_buffer_is_valid((const void *)(uintptr_t)uc_ptr,
                                               sizeof(uc)) &&
                  user_space_read(&uc, uc_ptr, sizeof(uc));
    paging_switch_cr3(old_cr3);
    if (!copy_ok) {
        return -1;
    }

    const linux_sigcontext_t *mc = &uc.uc_mcontext;

    {
        uint64_t top = mc->rip >> 47;
        if (top != 0u) {
            process_exit_current_signaled(11  );
            return -1;
        }
    }

    if (mc->fpstate != 0u) {
        uint8_t fx[512] __attribute__((aligned(16)));
        int fp_ok = 0;
        paging_switch_cr3(cr3);
        if (process_user_buffer_is_valid((const void *)(uintptr_t)mc->fpstate,
                                         sizeof(fx))) {
            fp_ok = user_space_read(fx, mc->fpstate, sizeof(fx));
        }
        paging_switch_cr3(old_cr3);
        if (fp_ok) {
            uint32_t mxcsr;
            memcpy(&mxcsr, fx + 24, sizeof(mxcsr));
            mxcsr &= 0x0000FFFFu;
            memcpy(fx + 24, &mxcsr, sizeof(mxcsr));
            hal_cpu_restore_fpu(fx);
        }
    }

    uint64_t user_rflags = (mc->eflags & 0x50CD5ULL) | 0x202ULL;

    frame[SYSCALL_FRAME_R8]  = mc->r8;
    frame[SYSCALL_FRAME_R9]  = mc->r9;
    frame[SYSCALL_FRAME_R10] = mc->r10;
    frame[SYSCALL_FRAME_R12] = mc->r12;
    frame[SYSCALL_FRAME_R13] = mc->r13;
    frame[SYSCALL_FRAME_R14] = mc->r14;
    frame[SYSCALL_FRAME_R15] = mc->r15;
    frame[SYSCALL_FRAME_RDI] = mc->rdi;
    frame[SYSCALL_FRAME_RSI] = mc->rsi;
    frame[SYSCALL_FRAME_RBP] = mc->rbp;
    frame[SYSCALL_FRAME_RBX] = mc->rbx;
    frame[SYSCALL_FRAME_RDX] = mc->rdx;
    frame[SYSCALL_FRAME_RAX] = mc->rax;
    frame[SYSCALL_FRAME_RCX] = mc->rip;
    frame[SYSCALL_FRAME_R11] = user_rflags;
    syscall_set_user_rsp(mc->rsp);

    uint64_t restored_mask;
    memcpy(&restored_mask, uc.uc_sigmask, sizeof(restored_mask));
    const uint64_t unmaskable = (1ULL << (9u - 1u)) | (1ULL << (19u - 1u));

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *self = &g_processes[current_pid_get()];
        self->signal_mask = restored_mask & ~unmaskable;

        self->full_restore = 1;
        self->full_rcx = mc->rcx;
        self->full_r11 = mc->r11;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    return (int64_t)mc->rax;
#else
    (void)saved_rsp;
    return -1;
#endif
}

static void compat_signal_restore_mask(uint64_t mask)
{
    const uint64_t unmaskable = (1ULL << (9u - 1u)) | (1ULL << (19u - 1u));
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        g_processes[current_pid_get()].signal_mask = mask & ~unmaskable;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

#if defined(__x86_64__)

int64_t process_signal_sigreturn_compat32(uint64_t saved_rsp, int rt)
{
    uint64_t *frame = (uint64_t *)(uintptr_t)saved_rsp;
    if (frame == NULL) {
        return -1;
    }
    uint64_t esp = syscall_get_user_rsp();
    linux32_sigcontext_t sc;
    uint64_t mask;
    if (rt) {
        linux32_rt_sigframe_t f;
        if (copy_from_user(&f, (const void *)(uintptr_t)(esp - 4u), sizeof(f)) != 0u) {
            process_exit_current_signaled(11  );
            return -1;
        }
        sc = f.uc.uc_mcontext;
        mask = (uint64_t)f.uc.uc_sigmask[0] | ((uint64_t)f.uc.uc_sigmask[1] << 32);
    } else {
        linux32_sigframe_t f;
        if (copy_from_user(&f, (const void *)(uintptr_t)(esp - 8u), sizeof(f)) != 0u) {
            process_exit_current_signaled(11  );
            return -1;
        }
        sc = f.sc;
        mask = (uint64_t)sc.oldmask | ((uint64_t)f.extramask << 32);
    }

    if (sc.fpstate != 0u) {
        uint8_t fp[LINUX32_FPSTATE_SIZE];
        uint16_t magic = 0xFFFFu;
        if (copy_from_user(fp, (const void *)(uintptr_t)sc.fpstate, sizeof(fp)) == 0u) {
            memcpy(&magic, fp + LINUX32_FPSTATE_MAGIC, sizeof(magic));
        }
        if (magic == 0x0000u) {
            uint8_t fx[512] __attribute__((aligned(16)));
            memcpy(fx, fp + LINUX32_FPSTATE_FXSAVE, sizeof(fx));
            uint32_t mxcsr;
            memcpy(&mxcsr, fx + 24, sizeof(mxcsr));
            mxcsr &= 0x0000FFFFu;
            memcpy(fx + 24, &mxcsr, sizeof(mxcsr));
            hal_cpu_restore_fpu(fx);
        }
    }

    frame[SYSCALL_FRAME_RAX] = sc.eax;
    frame[SYSCALL_FRAME_RBX] = sc.ebx;
    frame[SYSCALL_FRAME_RDX] = sc.edx;
    frame[SYSCALL_FRAME_RSI] = sc.esi;
    frame[SYSCALL_FRAME_RDI] = sc.edi;
    frame[SYSCALL_FRAME_RBP] = sc.ebp;
    frame[SYSCALL_FRAME_RCX] = sc.eip;

    frame[SYSCALL_FRAME_R11] = (sc.eflags & 0x50CD5u) | 0x202u;
    syscall_set_user_rsp(sc.esp);

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *self = &g_processes[current_pid_get()];
        self->full_restore = 1;
        self->full_rcx = sc.ecx;
        self->full_r11 = 0;
        self->compat_fs_sel = sc.fs;
        self->compat_gs_sel = sc.gs;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    compat_signal_restore_mask(mask);
    return (int64_t)(uint32_t)sc.eax;
}
#endif

#if defined(__aarch64__)

int64_t process_signal_rt_sigreturn_arm64(uint64_t saved_rsp)
{
    arm64_exception_frame_t *f = (arm64_exception_frame_t *)(uintptr_t)saved_rsp;
    if (f == NULL) {
        return -1;
    }
    uint64_t sp = f->sp_el0;
    uint8_t mc[ARM64_MC_RESERVED + ARM64_FPSIMD_SIZE];
    uint64_t mask = 0;
    if ((sp & 0xFu) != 0u ||
        copy_from_user(&mask, (const void *)(uintptr_t)(sp + ARM64_SIGFRAME_UC +
                                                        ARM64_UC_SIGMASK),
                       sizeof(mask)) != 0u ||
        copy_from_user(mc, (const void *)(uintptr_t)(sp + ARM64_SIGFRAME_UC +
                                                     ARM64_UC_MCONTEXT),
                       sizeof(mc)) != 0u) {
        process_exit_current_signaled(11  );
        return -1;
    }

    uint64_t pstate, pc, new_sp;
    memcpy(&pstate, mc + ARM64_MC_PSTATE, 8u);
    memcpy(&pc, mc + ARM64_MC_PC, 8u);
    memcpy(&new_sp, mc + ARM64_MC_SP, 8u);

    if ((pstate & 0x1FULL) != 0u) {
        process_exit_current_signaled(11  );
        return -1;
    }
    memcpy(f->x, mc + ARM64_MC_REGS, sizeof(f->x));
    f->elr_el1 = pc;
    f->spsr_el1 = pstate & ARM64_PSTATE_USER_MASK;
    f->sp_el0 = new_sp;
    syscall_set_user_rsp(new_sp);

    uint32_t head[4];
    memcpy(head, mc + ARM64_MC_RESERVED, sizeof(head));
    if (head[0] == ARM64_FPSIMD_MAGIC && head[1] >= ARM64_FPSIMD_SIZE) {
        uint8_t fpu[PROCESS_FPU_STATE_SIZE] __attribute__((aligned(16)));
        memset(fpu, 0, sizeof(fpu));
        memcpy(fpu, mc + ARM64_MC_RESERVED + 16u, 512u);
        memcpy(fpu + 512u, &head[2], 4u);
        memcpy(fpu + 520u, &head[3], 4u);
        hal_cpu_restore_fpu(fpu);
    }
    compat_signal_restore_mask(mask);
    return (int64_t)f->x[0];
}

int process_signal_deliver_trap_now_arm64(arm64_exception_frame_t *f,
                                          int32_t signum, int32_t si_code,
                                          uint64_t si_addr)
{
    if (f == NULL || signum <= 0 || signum >= PROCESS_SIGNAL_MAX) {
        return 0;
    }
    uint8_t fpu[PROCESS_FPU_STATE_SIZE] __attribute__((aligned(16)));
    hal_cpu_save_fpu(fpu);

    {
        const int32_t self = process_get_current_pid();
        const uint64_t space = process_get_current_cr3();
        const int32_t tid = current_pid_get();
        if (self >= 0 && space != 0u && is_valid_pid(tid)) {
            int alt = 0;
            const uint64_t top = compat_signal_stack_top(&g_processes[tid], signum, f->sp_el0, &alt);
            const uint64_t lo = ((top - 16u) & ~0xFULL) - ARM64_SIGFRAME_SIZE;
            for (uint64_t pg = lo & ~0xFFFULL; lo < top && pg < top; pg += 0x1000u) {
                if (paging_virt_to_phys(space, pg) == 0u &&
                    filemap_handle_fault(self, space, pg) <= 0) {
                    (void)paging_handle_swap_fault(space, pg);
                }
            }
        }
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t pid = current_pid_get();
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }
    process_t *proc = &g_processes[pid];
    uint64_t handler = signal_table(proc)->signal_handlers[(uint32_t)signum];
    int blocked = (proc->signal_mask & (1ULL << ((uint32_t)signum - 1u))) != 0u;
    if (proc->abi_mode != PROCESS_ABI_LINUX_ARM64 || handler <= 1u || blocked) {
        const int abi = proc->abi_mode;
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        if (abi == PROCESS_ABI_LINUX_ARM64) {

            char line[160];
            snprintf(line, sizeof(line),
                     "[OS] [SIG] signal %d not delivered: %s (handler %llx)\n", (int)signum,
                     blocked ? "blocked" : "no handler", (unsigned long long)handler);
            serial_write_string(line);
        }
        return 0;
    }
    int rc = push_signal_frame_arm64_locked(proc, signum, handler, f, f->sp_el0,
                                            si_addr, si_code, fpu, NULL);
    const uint64_t alt_sp = proc->altstack_sp, alt_size = proc->altstack_size;
    const uint32_t alt_flags = proc->altstack_flags;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (rc != 0) {
        char line[200];
        snprintf(line, sizeof(line),
                 "[OS] [SIG] signal %d not delivered: no room for the frame (sp %llx,"
                 " altstack %llx+%llx flags %x)\n", (int)signum,
                 (unsigned long long)f->sp_el0, (unsigned long long)alt_sp,
                 (unsigned long long)alt_size, (unsigned)alt_flags);
        serial_write_string(line);
    }
    return rc == 0 ? 1 : 0;
}
#endif

static void release_process_table(void)
{
    if (!process_table_ready()) {
        if (g_sleep_deadline_ns != NULL) {
            free(g_sleep_deadline_ns);
            g_sleep_deadline_ns = NULL;
        }
        return;
    }

    for (int32_t i = 0; i < g_process_capacity; ++i) {
        if (g_processes[i].state != PROCESS_STATE_UNUSED) {
            release_process_resources(&g_processes[i]);
            reset_process_slot(&g_processes[i]);
        }
    }

    free(g_processes);
    g_processes = NULL;
    free(g_sleep_deadline_ns);
    g_sleep_deadline_ns = NULL;
    g_process_capacity = 0;
    process_scheduler_init(g_timeslice_ticks);
}

#define PROCESS_PID_REUSE_COOLDOWN_NS (3000ull * 1000ull * 1000ull)

static bool core_needs_thread(const process_t *thread)
{
    return thread->is_thread && is_valid_pid(thread->memory_owner_pid) &&
           g_processes[thread->memory_owner_pid].core_thread != 0;
}

static int32_t find_free_slot(void)
{
    if (!process_table_ready()) {
        return -1;
    }

    const uint64_t now_ns = process_perf_now_ns();
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        if (g_processes[i].state == PROCESS_STATE_DEAD && !core_needs_thread(&g_processes[i]) &&
            !process_group_on_cpu_locked(i)) {
            release_process_resources(&g_processes[i]);
            reset_process_slot(&g_processes[i]);
            g_processes[i].slot_freed_ns = now_ns;
        } else if (g_processes[i].state == PROCESS_STATE_ZOMBIE &&
                   g_processes[i].teardown_pending == 0u &&
                   !process_group_on_cpu_locked(i)) {
            int32_t pp = g_processes[i].parent_pid;
            if (pp < 0 || !is_valid_pid(pp) ||
                g_processes[pp].state == PROCESS_STATE_UNUSED ||
                g_processes[pp].state == PROCESS_STATE_DEAD) {
                release_process_resources(&g_processes[i]);
                reset_process_slot(&g_processes[i]);
                g_processes[i].slot_freed_ns = now_ns;
            }
        }
    }

    int32_t limit = g_process_slot_limit > g_process_capacity ? g_process_capacity
                                                              : g_process_slot_limit;
    while (limit > 2 && g_processes[limit - 1].state == PROCESS_STATE_UNUSED) {
        --limit;
    }

    int32_t fallback = -1;
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        if (g_processes[i].state != PROCESS_STATE_UNUSED) {
            continue;
        }
        const uint64_t freed = g_processes[i].slot_freed_ns;
        if (freed != 0u && now_ns - freed < PROCESS_PID_REUSE_COOLDOWN_NS) {
            if (fallback < 0) {
                fallback = i;
            }
            continue;
        }

        g_process_slot_limit = i + 1 > limit ? i + 1 : limit;
        return i;
    }
    if (fallback >= 0) {
        g_process_slot_limit = fallback + 1 > limit ? fallback + 1 : limit;
        return fallback;
    }
    g_process_slot_limit = limit;
    return -1;
}

static void process_kstack_arm(process_t *proc)
{
    if (proc == NULL || proc->kernel_stack_base == NULL) {
        return;
    }
    volatile uint64_t *bottom = (volatile uint64_t *)(uintptr_t)proc->kernel_stack_base;
    bottom[0] = PROCESS_KSTACK_CANARY;
    bottom[1] = PROCESS_KSTACK_CANARY;
}

static void process_kstack_canary_check(const process_t *proc)
{
    if (proc == NULL || proc->kernel_stack_base == NULL) {
        return;
    }
    const volatile uint64_t *bottom =
        (const volatile uint64_t *)(uintptr_t)proc->kernel_stack_base;
    if (bottom[0] != PROCESS_KSTACK_CANARY || bottom[1] != PROCESS_KSTACK_CANARY) {
        extern void kernel_panic(const char *module_name, const char *message);
        serial_write_string("[OS] [KSTACK] kernel stack overflow pid=");
        serial_write_uint64((uint64_t)(uint32_t)(int32_t)(proc - g_processes));
        serial_write_string(" name=");
        serial_write_string(proc->name[0] ? proc->name : "?");
        serial_write_string(" base=");
        serial_write_uint64((uint64_t)(uintptr_t)proc->kernel_stack_base);
        serial_write_string("\n");
        kernel_panic("KSTACK", "kernel stack overflow");
    }
}

#if defined(__x86_64__)

static inline uint16_t x86_read_fs_selector(void)
{
    uint16_t v;
    __asm__ volatile("mov %%fs, %0" : "=r"(v));
    return v;
}

static inline uint16_t x86_read_gs_selector(void)
{
    uint16_t v;
    __asm__ volatile("mov %%gs, %0" : "=r"(v));
    return v;
}

static int compat32_selector_base(const process_t *proc, uint16_t sel,
                                  uint64_t *base_out)
{
    *base_out = 0;
    if ((sel & 0xFFFCu) == 0u) {
        return 0;
    }
    if ((sel & 3u) != 3u || (sel & 4u) != 0u) {
        return -1;
    }
    uint16_t idx = (uint16_t)(sel >> 3);
    if (idx == (GDT_USER_DATA >> 3) || idx == (GDT_USER_COMPAT_CODE >> 3)) {
        return 1;
    }
    if (idx >= GDT_TLS_ENTRY_MIN && idx < GDT_TLS_ENTRY_MIN + GDT_TLS_ENTRIES) {
        uint64_t d = proc->compat_tls[idx - GDT_TLS_ENTRY_MIN];
        if ((d & (1ULL << 47)) == 0u ||
            ((d >> 45) & 3u) != 3u ||
            (d & (1ULL << 44)) == 0u) {
            return -1;
        }
        *base_out = ((d >> 16) & 0xFFFFFFULL) | (((d >> 56) & 0xFFULL) << 24);
        return 1;
    }
    return -1;
}

static void compat32_capture_selectors(process_t *proc)
{
    if (proc != NULL && PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {
        proc->compat_fs_sel = x86_read_fs_selector();
        proc->compat_gs_sel = x86_read_gs_selector();
    }
}

static void compat32_load_segments(process_t *proc)
{
    gdt_set_tls_entries(proc->compat_tls);

    uint64_t base = 0;
    uint16_t fs = proc->compat_fs_sel;
    if (compat32_selector_base(proc, fs, &base) < 0) {
        fs = 0;
        base = 0;
    }
    proc->fs_base = base;
    __asm__ volatile("mov %0, %%fs" :: "r"(fs) : "memory");

    uint16_t gs = proc->compat_gs_sel;
    if (compat32_selector_base(proc, gs, &base) < 0) {
        gs = 0;
        base = 0;
    }
    proc->gs_base = base;
    __asm__ volatile("swapgs\n\t"
                     "mov %0, %%gs\n\t"
                     "swapgs" :: "r"(gs) : "memory");
}
#endif

static void rseq_store_cpu(const process_t *proc)
{
    const uint64_t area = proc->rseq_area;
    if (area == 0u ||
        !paging_is_user_range_mapped(proc->cr3, area, PROCESS_RSEQ_AREA_SIZE)) {
        return;
    }
    const uint32_t cpu[2] = {smp_get_current_cpu_id(), smp_get_current_cpu_id()};
    (void)user_space_write(area + PROCESS_RSEQ_CPU_ID_START, cpu, sizeof(cpu));
}

static void activate_process_context(process_t *proc)
{
    flight_rec(FR_TAG_SWITCH,
               (uint64_t)(uint32_t)(proc != NULL ? (int32_t)(proc - g_processes) : -1),
               proc != NULL ? proc->cr3 : 0u);
    process_kstack_canary_check(proc);
    if (paging_get_active_cr3() != proc->cr3) {
        paging_switch_cr3(proc->cr3);
    }
    syscall_set_kernel_rsp(proc->kernel_stack_top);
    syscall_set_user_rsp(proc->saved_user_rsp);
    gdt_set_kernel_rsp0(proc->kernel_stack_top);

#if defined(__x86_64__)
    const int compat32 = PROCESS_ABI_IS_COMPAT32(proc->abi_mode);
    if (compat32) {
        compat32_load_segments(proc);
    }
#endif
    wrmsr_fs_base(proc->fs_base);
    wrmsr_kernel_gs_base(proc->gs_base);
    hal_cpu_step_user(proc->trace.stepping != 0u);
#if defined(__x86_64__)

    syscall_set_user_segments(compat32);
    syscall_set_full_restore(proc->full_restore || compat32, proc->full_rcx,
                             proc->full_r11);
    proc->full_restore = 0;
#endif
}

void process_activate_boot_process(void)
{
    const int32_t pid = current_pid_get();
    if (is_valid_pid(pid)) {
        activate_process_context(&g_processes[pid]);
    }
}

static void mark_process_runnable(process_t *proc, uint64_t entry, int32_t parent_pid)
{
    if (proc == NULL) {
        return;
    }

    uint64_t now_ns = process_perf_now_ns();
    proc->entry = entry;
    proc->parent_pid = parent_pid;

    proc->pgid = (int32_t)(proc - g_processes);
    proc->sid = proc->pgid;

    if (is_valid_pid(parent_pid)) {
        process_t *parent = process_memory_owner_locked(&g_processes[parent_pid]);
        if (parent != NULL) {
            proc->uid = parent->uid;
            proc->gid = parent->gid;
            proc->suid = parent->suid;
            proc->sgid = parent->sgid;
            proc->userns = parent->userns;
            process_inherit_identity(proc, parent);
        }
    }
    proc->timeslice = g_timeslice_ticks;
    proc->state = PROCESS_STATE_READY;
    process_perf_mark_ready_locked(proc, now_ns);
    process_scheduler_request_reschedule();
}

static int initialize_raw_user_stack(process_t *proc)
{
    if (proc == NULL || proc->cr3 == 0 || proc->user_stack_top <= proc->user_stack_base) {
        return -1;
    }

    uint64_t user_rsp = proc->user_stack_top - sizeof(uint64_t);
    uint64_t old_cr3 = paging_get_active_cr3();
    paging_switch_cr3(proc->cr3);
    const uint64_t zero = 0u;
    const bool written = user_space_write(user_rsp, &zero, sizeof(zero));
    paging_switch_cr3(old_cr3);
    if (!written) {
        return -1;
    }

    proc->saved_user_rsp = user_rsp;
    return 0;
}

#define EXECVE_ARG_MAX 256

#define EXECVE_STRTOTAL_MAX 16384

#define SPAWN_ENV_MAX 64
#define SPAWN_ENV_STRTOTAL_MAX 4096

#define LINUX_ENV_DEFAULT_MAX 24
#define LINUX_ENV_MERGED_MAX (SPAWN_ENV_MAX + LINUX_ENV_DEFAULT_MAX + 2)

#define TRANSLATOR_PATH_MAX 96u

static bool process_foreign_translator(const char *path, char *out,
                                       uint32_t out_size, const char **lib_path)
{
    static const char dir[] = OS_CONFIG_TRANSLATOR_DIR;
    if (dir[0] == '\0' || path == NULL) {
        return false;
    }
    vfs_file_t f;
    memset(&f, 0, sizeof(f));
    if (!vfs_find_file(path, &f)) {
        return false;
    }
    uint8_t h[20];
    bool ok = f.size >= 64u && vfs_read_at(&f, 0u, h, sizeof(h));
    (void)vfs_close_file(&f);
    if (!ok || h[0] != 0x7Fu || h[1] != 'E' || h[2] != 'L' || h[3] != 'F' ||
        h[4] != 2u   || h[5] != 1u  ) {
        return false;
    }
    const uint16_t machine = (uint16_t)(h[18] | (h[19] << 8));
    const char *isa = NULL;
    const char *lib = NULL;
    if (machine != hal_arch_get_elf_machine()) {
        if (machine == 62u) {
            isa = "x86_64";
            lib = OS_CONFIG_LINUX_RUNTIME_LIB_PATH;
        } else if (machine == 183u) {
            isa = "aarch64";
            lib = OS_CONFIG_LINUX_RUNTIME_LIB_PATH_ARM64;
        }
    }
    if (isa == NULL) {
        return false;
    }
    size_t dl = strlen(dir), il = strlen(isa);
    if (dl + 1u + il + 5u >= out_size) {
        return false;
    }
    memcpy(out, dir, dl);
    out[dl] = '/';
    memcpy(out + dl + 1u, isa, il);
    memcpy(out + dl + 1u + il, ".elf", 5u);
    vfs_file_t tf;
    memset(&tf, 0, sizeof(tf));
    if (!vfs_find_file(out, &tf)) {
        return false;
    }
    (void)vfs_close_file(&tf);
    if (lib_path != NULL) {
        *lib_path = lib;
    }
    return true;
}

static uint32_t linux_env_key_length(const char *entry)
{
    uint32_t i = 0;
    while (entry[i] != '\0' && entry[i] != '=') {
        ++i;
    }
    return (entry[i] == '=') ? i : (uint32_t)-1;
}

static int linux_env_same_key(const char *a, const char *b)
{
    uint32_t la = linux_env_key_length(a);
    uint32_t lb = linux_env_key_length(b);
    if (la == (uint32_t)-1 || la != lb) {
        return 0;
    }
    for (uint32_t i = 0; i < la; ++i) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

static int count_user_string_array(const char *const *user_array,
                                    uint64_t *count_out,
                                    uint64_t *total_strlen_out)
{
    *count_out = 0;
    *total_strlen_out = 0;
    if (!user_array) return 0;

    for (uint64_t i = 0; i < EXECVE_ARG_MAX; ++i) {
        if (!process_user_buffer_is_valid(&user_array[i], sizeof(const char *)))
            return -1;
        const char *str_ptr = NULL;
        if (copy_from_user(&str_ptr, &user_array[i], sizeof(const char *)) != 0)
            return -1;
        if (!str_ptr) return 0;
        uint64_t len = 0;
        if (process_user_cstring_length(str_ptr, EXECVE_STRTOTAL_MAX, &len) < 0)
            return -1;
        *total_strlen_out += len + 1;
        if (*total_strlen_out > EXECVE_STRTOTAL_MAX) return -1;
        (*count_out)++;
    }
    return -1;
}

static int copy_user_strings(const char *const *user_array,
                              uint64_t count,
                              char *buf, uint64_t buf_size,
                              uint64_t *offsets)
{
    uint64_t pos = 0;
    for (uint64_t i = 0; i < count; ++i) {
        const char *str_ptr = NULL;
        if (copy_from_user(&str_ptr, &user_array[i], sizeof(const char *)) != 0)
            return -1;
        if (!str_ptr) return -1;
        uint64_t len = 0;
        if (process_user_cstring_length(str_ptr, EXECVE_STRTOTAL_MAX, &len) < 0)
            return -1;
        if (pos + len + 1 > buf_size) return -1;
        if (copy_from_user(buf + pos, str_ptr, len + 1) != 0)
            return -1;
        offsets[i] = pos;
        pos += len + 1;
    }
    return 0;
}

static int initialize_elf_user_stack_ex(
    process_t *proc,
    const elf_loaded_image_info_t *image_info,
    const char *exec_path,
    uint64_t argc, const char *const *argv_kernel,
    uint64_t envc, const char *const *envp_kernel);

static int initialize_elf_user_stack(process_t *proc,
                                     const elf_loaded_image_info_t *image_info,
                                     const char *exec_path)
{
    return initialize_elf_user_stack_ex(proc, image_info, exec_path,
                                        0, NULL, 0, NULL);
}

static bool push_user_word(uint64_t *at, uint64_t value)
{
    const bool ok = user_space_write(*at, &value, sizeof(value));
    *at += sizeof(value);
    return ok;
}

static int initialize_elf_user_stack32(
    process_t *proc,
    const elf_loaded_image_info_t *image_info,
    const char *exec_path,
    uint64_t argc, const char *const *argv_kernel,
    uint64_t envc, const char *const *envp_kernel)
{
    uint64_t sp = proc->user_stack_top;
    size_t exec_path_len = strlen(exec_path) + 1u;
    uint8_t random_bytes[16];
    kernel_random_bytes(random_bytes, sizeof(random_bytes));
    static const char platform[] = "i686";

    uint32_t cpuid_edx = 0;
    hal_cpu_get_id(1u, 0u, NULL, NULL, NULL, &cpuid_edx);
    uint32_t at_clktck = (uint32_t)timer_hz();
    if (at_clktck == 0u) {
        at_clktck = 100u;
    }

    uint64_t total_strings = exec_path_len + sizeof(platform) + 16u + 64u;
    for (uint64_t i = 0; i < argc; ++i) {
        total_strings += strlen(argv_kernel[i]) + 1u;
    }
    for (uint64_t i = 0; i < envc; ++i) {
        total_strings += strlen(envp_kernel[i]) + 1u;
    }
    const uint64_t auxv_pairs = 18u;
    uint64_t words = 1u + argc + 1u + envc + 1u + 2u * auxv_pairs;
    if (total_strings + words * 4u + 64u > PROCESS_INITIAL_USER_STACK_SIZE) {
        return -1;
    }

    uint64_t old_cr3 = paging_get_active_cr3();
    paging_switch_cr3(proc->cr3);
    bool ok = true;

    sp -= exec_path_len;
    ok = user_space_write(sp, exec_path, exec_path_len) && ok;
    uint32_t execfn_addr = (uint32_t)sp;
    sp -= sizeof(platform);
    ok = user_space_write(sp, platform, sizeof(platform)) && ok;
    uint32_t platform_addr = (uint32_t)sp;
    sp &= ~0xFULL;
    sp -= sizeof(random_bytes);
    ok = user_space_write(sp, random_bytes, sizeof(random_bytes)) && ok;
    uint32_t random_addr = (uint32_t)sp;

    uint32_t envp_addr[LINUX_ENV_MERGED_MAX + EXECVE_ARG_MAX];
    uint32_t argv_addr[EXECVE_ARG_MAX];
    if (argc > EXECVE_ARG_MAX || envc > (uint64_t)(LINUX_ENV_MERGED_MAX + EXECVE_ARG_MAX)) {
        paging_switch_cr3(old_cr3);
        return -1;
    }
    for (uint64_t i = envc; i-- > 0;) {
        size_t len = strlen(envp_kernel[i]) + 1u;
        sp -= len;
        ok = user_space_write(sp, envp_kernel[i], len) && ok;
        envp_addr[i] = (uint32_t)sp;
    }
    for (uint64_t i = argc; i-- > 0;) {
        size_t len = strlen(argv_kernel[i]) + 1u;
        sp -= len;
        ok = user_space_write(sp, argv_kernel[i], len) && ok;
        argv_addr[i] = (uint32_t)sp;
    }

    const uint32_t auxv[2u * 18u] = {
        PROCESS_AT_PHDR,     (uint32_t)image_info->phdr_vaddr,
        PROCESS_AT_PHENT,    (uint32_t)image_info->phent,
        PROCESS_AT_PHNUM,    (uint32_t)image_info->phnum,
        PROCESS_AT_PAGESZ,   (uint32_t)PAGE_SIZE,
        PROCESS_AT_BASE,     (uint32_t)image_info->interp_base,
        PROCESS_AT_ENTRY,    (uint32_t)image_info->main_entry,
        PROCESS_AT_HWCAP,    cpuid_edx,
        PROCESS_AT_HWCAP2,   0u,
        PROCESS_AT_CLKTCK,   at_clktck,
        PROCESS_AT_UID,      proc->ruid,
        PROCESS_AT_EUID,     proc->uid,
        PROCESS_AT_GID,      proc->rgid,
        PROCESS_AT_EGID,     proc->gid,
        PROCESS_AT_SECURE,   0u,
        PROCESS_AT_RANDOM,   random_addr,
        PROCESS_AT_PLATFORM, platform_addr,
        PROCESS_AT_EXECFN,   execfn_addr,
        PROCESS_AT_NULL,     0u,
    };

    sp -= words * 4u;
    sp &= ~0xFULL;
    const uint32_t argc_word = (uint32_t)argc;
    const uint32_t zero = 0u;
    uint64_t at = sp;
    ok = user_space_write(at, &argc_word, 4u) && ok;
    at += 4u;
    ok = user_space_write(at, argv_addr, argc * 4u) && ok;
    at += argc * 4u;
    ok = user_space_write(at, &zero, 4u) && ok;
    at += 4u;
    ok = user_space_write(at, envp_addr, envc * 4u) && ok;
    at += envc * 4u;
    ok = user_space_write(at, &zero, 4u) && ok;
    at += 4u;
    proc->start_vector_at = at;
    proc->start_vector_size = (uint32_t)sizeof(auxv);
    ok = user_space_write(at, auxv, sizeof(auxv)) && ok;

    paging_switch_cr3(old_cr3);
    if (!ok) {
        return -1;
    }
    proc->saved_user_rsp = sp;
    return 0;
}

static int initialize_elf_user_stack_ex(
    process_t *proc,
    const elf_loaded_image_info_t *image_info,
    const char *exec_path,
    uint64_t argc, const char *const *argv_kernel,
    uint64_t envc, const char *const *envp_kernel)
{
    if (proc == NULL || image_info == NULL || exec_path == NULL || proc->cr3 == 0) {
        return -1;
    }
    if (image_info->abi_mode == PROCESS_ABI_LINUX_I386) {
        return initialize_elf_user_stack32(proc, image_info, exec_path,
                                           argc, argv_kernel, envc, envp_kernel);
    }

    uint64_t old_cr3 = paging_get_active_cr3();
    uint64_t sp = proc->user_stack_top;
    size_t exec_path_len = 0;
    while (exec_path[exec_path_len] != '\0') {
        ++exec_path_len;
    }
    ++exec_path_len;

    uint8_t random_bytes[16];
    kernel_random_bytes(random_bytes, sizeof(random_bytes));

    uint32_t cpuid_edx = 0;
    hal_cpu_get_id(1u, 0u, NULL, NULL, NULL, &cpuid_edx);
    uint64_t at_hwcap = (uint64_t)cpuid_edx;
    if (image_info->abi_mode == PROCESS_ABI_LINUX_ARM64) {
        at_hwcap = process_arm64_hwcap();
    }
    uint64_t at_clktck = (uint64_t)timer_hz();
    if (at_clktck == 0u) {
        at_clktck = 100u;
    }

    paging_switch_cr3(proc->cr3);
    bool ok = true;

    sp -= (uint64_t)exec_path_len;
    ok = user_space_write(sp, exec_path, exec_path_len) && ok;
    uint64_t execfn_addr = sp;

    sp &= ~0xFULL;
    sp -= sizeof(random_bytes);
    ok = user_space_write(sp, random_bytes, sizeof(random_bytes)) && ok;
    uint64_t random_addr = sp;

    uint64_t total_argv_strlen = 0;
    for (uint64_t i = 0; i < argc; ++i) {
        total_argv_strlen += (argv_kernel ? strlen(argv_kernel[i]) : 0) + 1;
    }
    uint64_t total_envp_strlen = 0;
    for (uint64_t i = 0; i < envc; ++i) {
        total_envp_strlen += (envp_kernel ? strlen(envp_kernel[i]) : 0) + 1;
    }

    sp &= ~0xFULL;
    sp -= total_envp_strlen;
    uint64_t envp_strings_base = sp;
    for (uint64_t i = 0; i < envc; ++i) {
        uint64_t len = strlen(envp_kernel[i]) + 1;
        ok = user_space_write(sp, envp_kernel[i], len) && ok;
        sp += len;
    }
    sp = envp_strings_base;

    sp &= ~0xFULL;
    sp -= total_argv_strlen;
    uint64_t argv_strings_base = sp;
    for (uint64_t i = 0; i < argc; ++i) {
        uint64_t len = strlen(argv_kernel[i]) + 1;
        ok = user_space_write(sp, argv_kernel[i], len) && ok;
        sp += len;
    }
    sp = argv_strings_base;

    process_auxv_t auxv[] = {
        { PROCESS_AT_PHDR,   image_info->phdr_vaddr },
        { PROCESS_AT_PHENT,  image_info->phent },
        { PROCESS_AT_PHNUM,  image_info->phnum },
        { PROCESS_AT_PAGESZ, PAGE_SIZE },
        { PROCESS_AT_BASE,   image_info->interp_base },
        { PROCESS_AT_ENTRY,  image_info->main_entry },
        { PROCESS_AT_HWCAP,  at_hwcap },
        { PROCESS_AT_CLKTCK, at_clktck },
        { PROCESS_AT_UID,     proc->ruid },
        { PROCESS_AT_EUID,    proc->uid },
        { PROCESS_AT_GID,     proc->rgid },
        { PROCESS_AT_EGID,    proc->gid },
        { PROCESS_AT_SECURE, 0 },
        { PROCESS_AT_RANDOM, random_addr },
        { PROCESS_AT_EXECFN, execfn_addr },
        { PROCESS_AT_NULL,   0 },
    };

    uint64_t auxv_count = sizeof(auxv) / sizeof(auxv[0]);
    uint64_t auxv_words = auxv_count * 2U;

    uint64_t stack_words_total =
        1ULL + argc + 1ULL + envc + 1ULL + auxv_words + 1ULL;

    sp &= ~0xFULL;
    sp -= stack_words_total * sizeof(uint64_t);
    sp &= ~0xFULL;
    if (!image_info->linux_abi) {
        sp -= 8ULL;
    }

    uint64_t at = sp;

    ok = push_user_word(&at, argc) && ok;

    uint64_t argv_base = argv_strings_base;
    for (uint64_t i = 0; i < argc; ++i) {
        ok = push_user_word(&at, argv_base) && ok;
        argv_base += strlen(argv_kernel[i]) + 1;
    }
    ok = push_user_word(&at, 0) && ok;

    uint64_t envp_base = envp_strings_base;
    for (uint64_t i = 0; i < envc; ++i) {
        ok = push_user_word(&at, envp_base) && ok;
        envp_base += strlen(envp_kernel[i]) + 1;
    }
    ok = push_user_word(&at, 0) && ok;

    proc->start_vector_at = at;
    proc->start_vector_size = (uint32_t)sizeof(auxv);
    for (uint64_t i = 0; i < auxv_count; ++i) {
        ok = push_user_word(&at, auxv[i].a_type) && ok;
        ok = push_user_word(&at, auxv[i].a_val) && ok;
    }
    ok = push_user_word(&at, 0u) && ok;

    paging_switch_cr3(old_cr3);
    if (!ok) {
        return -1;
    }
    proc->saved_user_rsp = sp;
    return 0;
}

static uint64_t address_slide(const process_t *proc, uint64_t range, uint64_t step)
{
    return (proc->personality & PROCESS_PERSONALITY_FIXED_ADDRESSES) != 0u
               ? 0u : kernel_random_slide(range, step);
}

static uint8_t *kernel_stack_new(void)
{
    uint8_t *stack = malloc_unscattered(PROCESS_KERNEL_STACK_SIZE);
    if (stack == NULL && memory_compact_for_heap(PROCESS_KERNEL_STACK_SIZE)) {
        stack = malloc_unscattered(PROCESS_KERNEL_STACK_SIZE);
    }
    return stack != NULL ? stack : malloc(PROCESS_KERNEL_STACK_SIZE);
}

static int initialize_process_memory(process_t *proc,
                                     uint64_t entry,
                                     uint64_t arg1,
                                     uint64_t arg2,
                                     uint64_t arg3,
                                     uint64_t arg4)
{
    if (proc == NULL) {
        return -1;
    }

    if (proc->kernel_stack_base == NULL) {
        proc->kernel_stack_base = kernel_stack_new();
        if (!proc->kernel_stack_base) {
            return -1;
        }
        proc->kernel_stack_top =
            ((uint64_t)(uintptr_t)(proc->kernel_stack_base +
                                   PROCESS_KERNEL_STACK_SIZE)) & ~0xFULL;
    }
    process_kstack_arm(proc);

    proc->cr3 = paging_create_process_space();
    if (!proc->cr3) {
        return -1;
    }

    proc->user_code_base = USER_CODE_BASE;
    proc->user_code_limit = USER_CODE_LIMIT;
    proc->user_heap_base = USER_HEAP_BASE;
    proc->user_heap_cursor = USER_HEAP_BASE;
    proc->user_heap_limit = USER_HEAP_LIMIT;
    proc->user_stack_base = USER_STACK_BASE;
    proc->user_stack_top = USER_STACK_TOP - address_slide(proc, USER_STACK_SLIDE, PAGE_SIZE);
    proc->user_mmap_cursor = USER_MMAP_BASE + address_slide(proc, USER_MMAP_SLIDE, USER_MMAP_SLIDE_STEP);
    user_holes_clear(proc);
    proc->capability_mask = PROCESS_CAP_DEFAULT_MASK;

    if (proc->user_code_limit <= proc->user_code_base ||
        proc->user_heap_limit <= proc->user_heap_base ||
        proc->user_stack_top <= proc->user_stack_base ||
        proc->user_code_limit > proc->user_heap_base ||
        proc->user_heap_limit > proc->user_stack_base) {
        return -1;
    }

    if ((proc->user_heap_limit - proc->user_heap_base) <= PROCESS_GUARD_PAGE_SIZE ||
        (proc->user_stack_top - proc->user_stack_base) <= PROCESS_GUARD_PAGE_SIZE) {
        return -1;
    }

    proc->user_heap_guard_page = proc->user_heap_limit - PROCESS_GUARD_PAGE_SIZE;
    proc->user_heap_limit -= PROCESS_GUARD_PAGE_SIZE;
    uint64_t thread_reserve =
        (uint64_t)g_process_capacity * PROCESS_THREAD_STACK_REGION_SIZE;
    if (thread_reserve >= (proc->user_heap_limit - proc->user_heap_base)) {
        return -1;
    }
    proc->user_heap_alloc_limit = proc->user_heap_limit - thread_reserve;

    if (USER_BRK_WINDOW_SIZE >=
        (proc->user_heap_alloc_limit - proc->user_heap_base)) {
        return -1;
    }
    proc->user_brk_limit  = proc->user_heap_alloc_limit;
    proc->user_heap_alloc_limit = proc->user_brk_limit - USER_BRK_WINDOW_SIZE;
    proc->user_brk_base   = proc->user_heap_alloc_limit +
                            address_slide(proc, USER_BRK_SLIDE, PAGE_SIZE);
    proc->user_brk_cursor = proc->user_brk_base;

    proc->user_stack_guard_page = proc->user_stack_base;
    proc->user_stack_base += PROCESS_GUARD_PAGE_SIZE;

    if (proc->user_heap_limit <= proc->user_heap_cursor ||
        proc->user_stack_top <= proc->user_stack_base ||
        proc->user_heap_limit > proc->user_stack_base) {
        return -1;
    }

    uint64_t initial_stack_base = proc->user_stack_top - PROCESS_INITIAL_USER_STACK_SIZE;
    if (initial_stack_base < proc->user_stack_base) {
        return -1;
    }

    if (paging_map_user_range_alloc(proc->cr3,
                                    initial_stack_base,
                                    PROCESS_INITIAL_USER_STACK_SIZE,
                                    PAGE_RW | PAGE_USER) < 0) {
        return -1;
    }

    initialize_fpu_state(proc->fpu_state);

    proc->fs_base = 0;
    proc->gs_base = 0;

    uint64_t *kstack = (uint64_t *)proc->kernel_stack_top;
    kstack -= PROCESS_CONTEXT_QWORDS;

    for (uint32_t i = 0; i < PROCESS_CONTEXT_QWORDS; ++i) {
        kstack[i] = 0;
    }

#if defined(__aarch64__)
    arm64_exception_frame_t *frame = (arm64_exception_frame_t *)kstack;
    frame->x[0] = arg1;
    frame->x[1] = arg2;
    frame->x[2] = arg3;
    frame->x[3] = arg4;
    frame->elr_el1 = entry;
    frame->spsr_el1 = 0;
    proc->saved_rsp = (uint64_t)(uintptr_t)frame;
#else
    kstack[SYSCALL_FRAME_RCX] = entry;
    kstack[SYSCALL_FRAME_RDI] = arg1;
    kstack[SYSCALL_FRAME_RSI] = arg2;
    kstack[SYSCALL_FRAME_RDX] = arg3;
    kstack[SYSCALL_FRAME_R8]  = arg4;
    kstack[SYSCALL_FRAME_R11] = PROCESS_RFLAGS_DEFAULT;
    proc->saved_rsp = (uint64_t)(uintptr_t)kstack;
#endif
    if (initialize_raw_user_stack(proc) < 0) {
        return -1;
    }
#if defined(__aarch64__)
    frame->sp_el0 = proc->saved_user_rsp;
#endif
    proc->timeslice = g_timeslice_ticks;

    return 0;
}

void *process_user_mmap(uint64_t length, uint64_t flags)
{
    (void)flags;
    if (!is_valid_pid(current_pid_get()) || length == 0) {
        return NULL;
    }

    uint64_t aligned_len = 0;
    if (align_up_u64_checked(length, PAGE_SIZE, &aligned_len) < 0) {
        return NULL;
    }

    if (aligned_len == 0) {
        return NULL;
    }

    swap_make_room(aligned_len / PAGE_SIZE);
    if (PROCESS_ABI_IS_COMPAT32(process_get_current_abi_mode())) {
        void *va = process_user_reserve(aligned_len);
        if (va == NULL) {
            return NULL;
        }
        if (paging_map_user_range_alloc(process_get_current_cr3(),
                                        (uint64_t)(uintptr_t)va, aligned_len,
                                        PAGE_RW | PAGE_USER) < 0) {
            process_user_compat_release((uint64_t)(uintptr_t)va, aligned_len);
            return NULL;
        }
        return va;
    }

    return process_user_alloc(aligned_len);
}

static int process_map_sigpage(process_t *proc)
{
    if (proc == NULL || proc->cr3 == 0) {
        return -1;
    }
    uint8_t code[32];
    memset(code, 0, sizeof(code));
    uint64_t va;
    if (PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {
        static const uint8_t i386_sigreturn[] = {
            0x58, 0xB8, 0x77, 0x00, 0x00, 0x00, 0xCD, 0x80 };
        static const uint8_t i386_rt_sigreturn[] = {
            0xB8, 0xAD, 0x00, 0x00, 0x00, 0xCD, 0x80 };
        memcpy(code + SIGPAGE_I386_SIGRETURN, i386_sigreturn,
               sizeof(i386_sigreturn));
        memcpy(code + SIGPAGE_I386_RT_SIGRETURN, i386_rt_sigreturn,
               sizeof(i386_rt_sigreturn));
        va = USER32_SIGPAGE;
    } else if (proc->abi_mode == PROCESS_ABI_LINUX_ARM64) {
        static const uint32_t arm64_rt_sigreturn[] = {
            0xD2801168u,
            0xD4000001u,
        };
        memcpy(code + SIGPAGE_ARM64_RT_SIGRETURN, arm64_rt_sigreturn,
               sizeof(arm64_rt_sigreturn));
        va = USER_ARM64_SIGPAGE;
    } else {
        return 0;
    }

    if (paging_map_user_range_alloc(proc->cr3, va, PAGE_SIZE,
                                    PAGE_RW | PAGE_USER) < 0) {
        return -1;
    }
    uint64_t phys = paging_virt_to_phys(proc->cr3, va);
    if (phys == 0u) {
        return -1;
    }

    char *page = (char *)user_page_ptr(phys & ~0xFFFULL);
    memcpy(page, code, sizeof(code));
#if defined(__aarch64__)
    __builtin___clear_cache(page, page + sizeof(code));
#endif

    return paging_protect_user_range(proc->cr3, va, PAGE_SIZE, PAGE_USER) < 0 ? -1 : 0;
}

#define COMPAT32_MAP_PAGES ((USER32_MMAP_LIMIT - USER32_MMAP_BASE) / PAGE_SIZE)
#define COMPAT32_MAP_WORDS ((COMPAT32_MAP_PAGES + 63u) / 64u)

static uint64_t *compat32_vm_map_alloc(const uint64_t *copy_from)
{
    uint64_t *map = (uint64_t *)malloc(COMPAT32_MAP_WORDS * sizeof(uint64_t));
    if (map == NULL) {
        return NULL;
    }
    if (copy_from != NULL) {
        memcpy(map, copy_from, COMPAT32_MAP_WORDS * sizeof(uint64_t));
    } else {
        memset(map, 0, COMPAT32_MAP_WORDS * sizeof(uint64_t));
    }
    return map;
}

static void compat32_vm_mark(uint64_t *map, uint64_t first, uint64_t count,
                             int used)
{
    for (uint64_t i = first; i < first + count && i < COMPAT32_MAP_PAGES; ++i) {
        if (used) {
            map[i >> 6] |= 1ULL << (i & 63u);
        } else {
            map[i >> 6] &= ~(1ULL << (i & 63u));
        }
    }
}

static int64_t compat32_vm_find(const uint64_t *map, uint64_t count)
{
    uint64_t run = 0;
    for (uint64_t i = 0; i < COMPAT32_MAP_PAGES; ++i) {
        if ((i & 63u) == 0u && map[i >> 6] == ~0ULL) {
            run = 0;
            i += 63u;
            continue;
        }
        if ((map[i >> 6] & (1ULL << (i & 63u))) != 0u) {
            run = 0;
            continue;
        }
        if (++run == count) {
            return (int64_t)(i + 1u - count);
        }
    }
    return -1;
}

static int process_apply_compat32_layout(process_t *proc,
                                         const elf_loaded_image_info_t *image)
{
    if (proc == NULL || proc->cr3 == 0 || image == NULL) {
        return -1;
    }

    const uint64_t unused_stack_top = proc->user_stack_top;
    proc->user_code_base = USER32_WINDOW_BASE;
    proc->user_code_limit = USER32_IMAGE_LIMIT;
    proc->user_heap_base = USER32_HEAP_BASE;
    proc->user_heap_cursor = USER32_HEAP_BASE;
    proc->user_heap_guard_page = USER32_HEAP_LIMIT - PROCESS_GUARD_PAGE_SIZE;
    proc->user_heap_limit = USER32_HEAP_LIMIT - PROCESS_GUARD_PAGE_SIZE;
    proc->user_heap_alloc_limit = proc->user_heap_limit;

    uint64_t brk = (image->image_end + PAGE_SIZE - 1u) & ~(PAGE_SIZE - 1u);
    if (brk < USER32_WINDOW_BASE || brk > USER32_IMAGE_LIMIT) {
        brk = USER32_IMAGE_LIMIT;
    }
    proc->user_brk_base = brk;
    proc->user_brk_cursor = brk;
    proc->user_brk_limit = USER32_IMAGE_LIMIT;

    proc->user_stack_guard_page = USER32_STACK_BASE;
    proc->user_stack_base = USER32_STACK_BASE + PROCESS_GUARD_PAGE_SIZE;
    proc->user_stack_top = USER32_STACK_TOP;
    proc->user_mmap_cursor = USER32_MMAP_BASE;
    user_holes_clear(proc);
    user_allocs_clear(proc);

    uint64_t *map = compat32_vm_map_alloc(NULL);
    if (map == NULL) {
        return -1;
    }
    if (proc->compat_vm_map != NULL) {
        free(proc->compat_vm_map);
    }
    proc->compat_vm_map = map;

    memset(proc->compat_tls, 0, sizeof(proc->compat_tls));
    proc->compat_fs_sel = 0;
    proc->compat_gs_sel = 0;
    proc->full_rcx = 0;
    proc->full_r11 = 0;

    (void)paging_unmap_range(proc->cr3,
                             unused_stack_top - PROCESS_INITIAL_USER_STACK_SIZE,
                             PROCESS_INITIAL_USER_STACK_SIZE);
    if (paging_map_user_range_alloc(proc->cr3,
                                    USER32_STACK_TOP - PROCESS_INITIAL_USER_STACK_SIZE,
                                    PROCESS_INITIAL_USER_STACK_SIZE,
                                    PAGE_RW | PAGE_USER) < 0) {
        return -1;
    }
    return process_map_sigpage(proc);
}

void process_user_compat_release(uint64_t addr, uint64_t length)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = is_valid_pid(current_pid_get()) ?
        process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (proc != NULL && proc->compat_vm_map != NULL && length != 0u) {
        uint64_t start = addr & ~(PAGE_SIZE - 1u);
        uint64_t end = (addr + length + PAGE_SIZE - 1u) & ~(PAGE_SIZE - 1u);
        if (start < USER32_MMAP_BASE) start = USER32_MMAP_BASE;
        if (end > USER32_MMAP_LIMIT) end = USER32_MMAP_LIMIT;
        if (end > start) {
            compat32_vm_mark(proc->compat_vm_map,
                             (start - USER32_MMAP_BASE) / PAGE_SIZE,
                             (end - start) / PAGE_SIZE, 0);
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

void process_user_compat_claim(uint64_t addr, uint64_t length)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = is_valid_pid(current_pid_get()) ?
        process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (proc != NULL && proc->compat_vm_map != NULL && length != 0u) {
        uint64_t start = addr & ~(PAGE_SIZE - 1u);
        uint64_t end = (addr + length + PAGE_SIZE - 1u) & ~(PAGE_SIZE - 1u);
        if (start < USER32_MMAP_BASE) start = USER32_MMAP_BASE;
        if (end > USER32_MMAP_LIMIT) end = USER32_MMAP_LIMIT;
        if (end > start) {
            compat32_vm_mark(proc->compat_vm_map,
                             (start - USER32_MMAP_BASE) / PAGE_SIZE,
                             (end - start) / PAGE_SIZE, 1);
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

int process_user_addr_in_mmap_arena(uint64_t addr, uint64_t length)
{

    if (PROCESS_ABI_IS_COMPAT32(process_get_current_abi_mode())) {
        return addr >= USER32_WINDOW_BASE && addr < USER32_WINDOW_LIMIT &&
               length <= USER32_WINDOW_LIMIT - addr;
    }
    if (length == 0u) {
        return addr >= USER_MMAP_BASE && addr < USER_MMAP_FIXED_LIMIT;
    }
    if (addr < USER_MMAP_BASE) {
        return 0;
    }
    if (addr > (0xFFFFFFFFFFFFFFFFULL - length)) {
        return 0;
    }
    return (addr + length) <= USER_MMAP_FIXED_LIMIT;
}

#define USER_ARENA_FIXED_REACH (64ULL << 30)

int process_user_arena_fixed(uint64_t addr, uint64_t length, int noreplace)
{
    if (length == 0u || addr < USER_MMAP_BASE || addr >= USER_MMAP_LIMIT) {
        return 0;
    }
    uint64_t end = addr + length;
    if (end < addr || end > USER_MMAP_LIMIT) {
        end = USER_MMAP_LIMIT;
    }
    int rc = 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = is_valid_pid(current_pid_get()) ?
        process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (proc != NULL && !PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {
        uint64_t cursor = proc->user_mmap_cursor;
        if (cursor < USER_MMAP_BASE || cursor >= USER_MMAP_LIMIT) {
            cursor = USER_MMAP_BASE;
        }
        if (noreplace && user_holes_contain(proc, addr, end)) {
            user_holes_carve(proc, addr, end);
        } else if (noreplace &&
                   (addr < cursor || addr - cursor >= USER_ARENA_FIXED_REACH)) {
            rc = -1;
        } else {
            user_holes_carve(proc, addr, end);
            if (end > cursor) {
                proc->user_mmap_cursor = (end + 0xFFFFULL) & ~0xFFFFULL;
            }
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

void process_user_arena_released(int32_t pid, uint64_t start, uint64_t end)
{
    if (start < USER_MMAP_BASE || start >= USER_MMAP_LIMIT || end <= start) {
        return;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = is_valid_pid(current_pid_get()) ?
        process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    uint64_t cursor = 0;
    if (proc != NULL && !PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {
        cursor = proc->user_mmap_cursor;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (cursor <= start || cursor > USER_MMAP_LIMIT) {
        return;
    }
    const int below_cursor = cursor > end;
    if (below_cursor && end - start < USER_HOLE_MIN_SIZE) {
        return;
    }
    if (filemap_range_has_records(pid, start, below_cursor ? end : cursor)) {
        return;
    }
    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    proc = is_valid_pid(current_pid_get()) ?
        process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;

    if (proc != NULL && below_cursor && proc->user_mmap_cursor >= end) {
        user_holes_add(proc, start, end);
    } else if (proc != NULL && proc->user_mmap_cursor == cursor) {
        user_holes_carve(proc, start, USER_MMAP_LIMIT);
        proc->user_mmap_cursor = user_holes_take_ending_at(proc, start);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

static void *reserve_addresses(uint64_t length)
{
    if (length == 0u) {
        return NULL;
    }

    uint64_t aligned_len = 0;
    if (align_up_u64_checked(length, PAGE_SIZE, &aligned_len) < 0 ||
        aligned_len == 0u) {
        return NULL;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }
    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    if (proc == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    if (PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {

        int64_t first = proc->compat_vm_map != NULL ?
            compat32_vm_find(proc->compat_vm_map, aligned_len / PAGE_SIZE) : -1;
        if (first < 0) {
            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            return NULL;
        }
        compat32_vm_mark(proc->compat_vm_map, (uint64_t)first,
                         aligned_len / PAGE_SIZE, 1);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return (void *)(uintptr_t)(USER32_MMAP_BASE + (uint64_t)first * PAGE_SIZE);
    }

    uint64_t cursor = proc->user_mmap_cursor;
    if (cursor < USER_MMAP_BASE || cursor >= USER_MMAP_LIMIT) {
        cursor = USER_MMAP_BASE;
    }

    cursor = (cursor + 0xFFFFULL) & ~0xFFFFULL;

    if (aligned_len > (USER_MMAP_LIMIT - cursor)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    uint64_t base = cursor;
    proc->user_mmap_cursor = cursor + aligned_len;

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    return (void *)(uintptr_t)base;
}

void *process_user_reserve(uint64_t length)
{
    void *base = reserve_addresses(length);
    if (base != NULL && vma_set(process_get_current_pid(), (uint64_t)(uintptr_t)base, length,
                                VMA_PROT) < 0) {
        return NULL;
    }
    return base;
}

static int range_within(uint64_t addr, uint64_t len, uint64_t start, uint64_t end)
{
    if (len == 0) {
        return 1;
    }
    if (addr > (0xFFFFFFFFFFFFFFFFULL - len)) {
        return 0;
    }
    uint64_t addr_end = addr + len;
    return (addr >= start) && (addr_end <= end);
}

void process_manager_init(void)
{
    int32_t desired_capacity = PROCESS_MAX_COUNT_CONFIG;
    if (desired_capacity < 1) {
        desired_capacity = 1;
    }

    process_scheduler_init(g_timeslice_ticks);

    release_process_table();

    uint64_t table_size_u64 = (uint64_t)desired_capacity * (uint64_t)sizeof(process_t);
    if (table_size_u64 == 0 || table_size_u64 > 0xFFFFFFFFULL) {
        halt_forever();
    }

    g_processes = (process_t *)malloc((size_t)table_size_u64);
    if (g_processes == NULL) {
        halt_forever();
    }

    memset(g_processes, 0, (size_t)table_size_u64);

    uint64_t sleep_table_size_u64 =
        (uint64_t)desired_capacity * (uint64_t)sizeof(uint64_t);
    if (sleep_table_size_u64 == 0 || sleep_table_size_u64 > 0xFFFFFFFFULL) {
        halt_forever();
    }

    g_sleep_deadline_ns = (uint64_t *)malloc((size_t)sleep_table_size_u64);
    if (g_sleep_deadline_ns == NULL) {
        halt_forever();
    }
    memset(g_sleep_deadline_ns, 0, (size_t)sleep_table_size_u64);

    g_process_capacity = desired_capacity;
    for (int32_t i = 0; i < g_process_capacity; ++i) {
        reset_process_slot(&g_processes[i]);
    }

    g_processes[0].state = PROCESS_STATE_RUNNING;
    g_processes[0].parent_pid = -1;
    g_processes[0].memory_owner_pid = 0;
    g_processes[0].capability_mask = PROCESS_CAP_DEFAULT_MASK;
    g_processes[0].last_scheduled_ns = process_perf_now_ns();

    initialize_fpu_state(g_processes[0].fpu_state);
    g_processes[0].fs_base = 0;
    g_processes[0].gs_base = 0;
    g_processes[0].cr3 = paging_get_kernel_cr3();

    current_pid_set(0);
    spinlock_init(&g_process_table_lock);
}

void process_set_current_fs_base(uint64_t fs_base)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (is_valid_pid(current_pid_get())) {
        g_processes[current_pid_get()].fs_base = fs_base;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    wrmsr_fs_base(fs_base);
}

uint64_t process_get_current_fs_base(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    uint64_t val = 0;
    if (is_valid_pid(current_pid_get())) {
        val = g_processes[current_pid_get()].fs_base;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return val;
}

void process_set_current_gs_base(uint64_t gs_base)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (is_valid_pid(current_pid_get())) {
        g_processes[current_pid_get()].gs_base = gs_base;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    wrmsr_kernel_gs_base(gs_base);
}

uint64_t process_get_current_gs_base(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    uint64_t val = 0;
    if (is_valid_pid(current_pid_get())) {
        val = g_processes[current_pid_get()].gs_base;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return val;
}

uint8_t process_get_current_abi_mode(void)
{
    int32_t cur = current_pid_get();
    if (!is_valid_pid(cur)) {
        return PROCESS_ABI_IMPLUS;
    }
    return __atomic_load_n(&g_processes[cur].abi_mode, __ATOMIC_RELAXED);
}

void process_set_current_abi_mode(uint8_t mode)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (is_valid_pid(current_pid_get())) {
        g_processes[current_pid_get()].abi_mode = mode;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

bool process_get_signal_sets(int32_t pid, process_signal_sets_t *out)
{
    memset(out, 0, sizeof(*out));
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const bool known = is_valid_pid(pid) && g_processes[pid].state != PROCESS_STATE_UNUSED;
    if (known) {
        process_t *thread = &g_processes[pid];
        const process_t *table = signal_table(thread);
        out->pending = thread->pending_signals;
        out->shared_pending = table->shared_signals;
        out->blocked = thread->signal_mask;
        for (uint32_t signum = 1u; signum < PROCESS_SIGNAL_MAX && signum <= 64u; ++signum) {
            const uint64_t handler = table->signal_handlers[signum];
            const uint64_t bit = 1ull << (signum - 1u);
            out->ignored |= handler == 1u ? bit : 0u;
            out->caught |= handler > 1u ? bit : 0u;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return known;
}

uint64_t process_get_current_pending_signals(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    uint64_t pending = 0;
    if (is_valid_pid(current_pid_get())) {
        process_t *self = &g_processes[current_pid_get()];
        pending = self->pending_signals | signal_table(self)->shared_signals;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return pending;
}

int process_signal_take(uint64_t set, process_siginfo_t *info_out)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int taken = 0;
    if (is_valid_pid(current_pid_get())) {
        process_t *self = &g_processes[current_pid_get()];
        const uint64_t ready =
            (self->pending_signals | signal_table(self)->shared_signals) & set &
            ~PROCESS_SIGNAL_UNBLOCKABLE;
        if (ready != 0u) {
            const int32_t signum = __builtin_ctzll(ready) + 1;
            if (signal_take_locked(self, signum, info_out)) {
                taken = signum;
            }
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return taken;
}

void process_signal_mask_swap_begin(uint64_t mask)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *self = &g_processes[current_pid_get()];
        if (self->signal_mask_swapped == 0u) {
            self->saved_signal_mask = self->signal_mask;
            self->signal_mask_swapped = 1u;
        }
        self->signal_mask = mask & ~PROCESS_SIGNAL_UNBLOCKABLE;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

void process_signal_mask_swap_end(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *self = &g_processes[current_pid_get()];
        const process_t *owner = signal_table(self);
        uint64_t ready = (self->pending_signals | owner->shared_signals) &
                         ~self->signal_mask;
        while (ready != 0u && owner->signal_handlers[__builtin_ctzll(ready) + 1] <= 1u) {
            ready &= ready - 1u;
        }
        if (self->signal_mask_swapped != 0u && ready == 0u) {
            self->signal_mask = self->saved_signal_mask;
            self->signal_mask_swapped = 0u;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

int process_set_current_name(const char *name, uint32_t max_len)
{
    if (name == NULL || max_len == 0u) {
        return -22;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int result = -22;
    if (is_valid_pid(current_pid_get())) {
        process_t *proc = &g_processes[current_pid_get()];
        uint32_t copy_len = max_len;
        if (copy_len >= sizeof(proc->name)) {
            copy_len = sizeof(proc->name) - 1u;
        }
        for (uint32_t i = 0; i < copy_len; ++i) {
            if (name[i] == '\0') {
                copy_len = i;
                break;
            }
        }
        memcpy(proc->name, name, copy_len);
        proc->name[copy_len] = '\0';
        result = 0;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (result == 0) {
        perf_events_named(process_get_current_tid(), false);
    }
    return result;
}

int process_get_current_name(char *out, uint32_t capacity)
{
    if (out == NULL || capacity == 0u) {
        return -22;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int result = -22;
    if (is_valid_pid(current_pid_get())) {
        process_t *proc = &g_processes[current_pid_get()];
        uint32_t len = 0;
        while (len + 1u < capacity && proc->name[len] != '\0') {
            ++len;
        }
        memcpy(out, proc->name, len);
        out[len] = '\0';
        result = 0;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return result;
}

int process_set_current_cwd(const char *cwd)
{
    if (cwd == NULL || cwd[0] == '\0' || cwd[0] != '/') {
        return -22;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int result = -22;
    if (is_valid_pid(current_pid_get())) {
        process_t *proc = &g_processes[current_pid_get()];
        uint32_t len = 0;
        while (cwd[len] != '\0' && len + 1u < sizeof(proc->cwd)) {
            ++len;
        }
        memcpy(proc->cwd, cwd, len);
        proc->cwd[len] = '\0';
        result = 0;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return result;
}

int process_set_current_root(const char *root)
{
    if (root == NULL || root[0] != '/') {
        return -22;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int result = -22;
    if (is_valid_pid(current_pid_get())) {
        process_t *proc =
            process_memory_owner_locked(&g_processes[current_pid_get()]);
        if (proc != NULL) {
            if (root[1] == '\0') {
                proc->root_path[0] = '\0';
            } else {
                uint32_t len = 0;
                while (root[len] != '\0' && len + 1u < sizeof(proc->root_path)) {
                    ++len;
                }

                while (len > 1u && root[len - 1u] == '/') {
                    --len;
                }
                memcpy(proc->root_path, root, len);
                proc->root_path[len] = '\0';
            }

            if (is_valid_pid(proc->fs_share_pid)) {
                process_t *partner =
                    process_memory_owner_locked(&g_processes[proc->fs_share_pid]);
                if (partner != NULL && partner != proc) {
                    memcpy(partner->root_path, proc->root_path,
                           sizeof(partner->root_path));
                }
            }
            result = 0;
        }
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return result;
}

#define PIDNS_DEPTH_MAX 32u

static int32_t process_pidns_init_locked(int32_t pid)
{
    if (!is_valid_pid(pid)) {
        return -1;
    }
    process_t *owner = process_memory_owner_locked(&g_processes[pid]);
    return owner != NULL ? owner->pidns_init : -1;
}

static bool process_is_visible_locked(int32_t pid, int32_t init)
{
    for (uint32_t depth = 0u; init >= 0 && depth < PIDNS_DEPTH_MAX; ++depth) {
        const int32_t own = process_pidns_init_locked(pid);
        if (own == init) return true;
        if (own < 0) return false;
        pid = g_processes[own].parent_pid;
    }
    return init < 0;
}

int process_get_credentials(int32_t pid, uint32_t *uid, uint32_t *gid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int rc = -1;
    if (is_valid_pid(pid)) {
        process_t *owner = process_memory_owner_locked(&g_processes[pid]);
        if (owner != NULL) {
            if (uid) *uid = owner->uid;
            if (gid) *gid = owner->gid;
            rc = 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

#define ID_UNCHANGED 0xFFFFFFFFu

static uint32_t access_uid_of(const process_t *owner)
{
    return owner->userns != 0u ? owner->outer_uid : owner->fsuid;
}

uint32_t process_access_uid(int32_t pid)
{
    uint32_t uid = 0u;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(pid)) {
        const process_t *owner = process_memory_owner_locked(&g_processes[pid]);
        if (owner != NULL) uid = access_uid_of(owner);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return uid;
}

uint32_t process_access_gid(int32_t pid)
{
    uint32_t gid = 0u;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(pid)) {
        const process_t *owner = process_memory_owner_locked(&g_processes[pid]);
        if (owner != NULL) gid = owner->userns != 0u ? owner->outer_gid : owner->fsgid;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return gid;
}

static uint32_t acting_uid_of(const process_t *owner)
{
    return owner->userns != 0u ? owner->outer_uid : owner->uid;
}

static uint32_t real_uid_of(const process_t *owner)
{
    return owner->userns != 0u ? owner->outer_uid : owner->ruid;
}

bool process_may_signal(int32_t pid)
{
    bool allowed = true;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *self = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    const process_t *owner = is_valid_pid(pid)
        ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (self != NULL && owner != NULL && self != owner && acting_uid_of(self) != 0u) {
        const uint32_t mine[2] = { acting_uid_of(self), real_uid_of(self) };
        const uint32_t real = real_uid_of(owner);
        allowed = mine[0] == real || mine[0] == owner->suid ||
                  mine[1] == real || mine[1] == owner->suid;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return allowed;
}

bool process_get_ids(int32_t pid, process_ids_t *out)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
                                 ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        *out = (process_ids_t){
            .uid = { owner->ruid, owner->uid, owner->suid },
            .gid = { owner->rgid, owner->gid, owner->sgid },
            .file_uid = owner->fsuid,
            .file_gid = owner->fsgid,
        };
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return owner != NULL;
}

static bool holds_root_locked(const process_t *owner)
{
    return owner->ruid == 0u || owner->uid == 0u || owner->suid == 0u;
}

int process_set_current_credentials(uint32_t uid, uint32_t gid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int rc = -1;
    int32_t pid = current_pid_get();
    if (is_valid_pid(pid)) {
        process_t *owner = process_memory_owner_locked(&g_processes[pid]);
        if (owner != NULL) {
            bool root = owner->uid == 0u;
            bool uid_ok = uid == 0xFFFFFFFFu || root || uid == owner->uid || uid == owner->suid;
            bool gid_ok = gid == 0xFFFFFFFFu || root || gid == owner->gid || gid == owner->sgid;
            if (uid_ok && gid_ok) {
                if (uid != 0xFFFFFFFFu) {
                    const uint32_t old_uid = owner->uid;
                    const bool had_root = holds_root_locked(owner);
                    owner->uid = uid;
                    owner->ruid = uid;
                    owner->fsuid = uid;
                    owner->suid = uid;
                    capability_set_ids_changed(&owner->linux_capabilities, had_root, old_uid,
                                               uid == 0u, uid);
                }
                if (gid != 0xFFFFFFFFu) {
                    owner->gid = gid;
                    owner->rgid = gid;
                    owner->fsgid = gid;
                    owner->sgid = gid;
                }
                rc = 0;
            }
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

struct mount_table *process_current_mounts(void)
{
    const int32_t pid = current_pid_get();
    if (g_processes == NULL || !is_valid_pid(pid)) {
        return NULL;
    }
    const int32_t owner = g_processes[pid].memory_owner_pid;
    return g_processes[is_valid_pid(owner) ? owner : pid].mounts;
}

void process_replace_mounts(struct mount_table *table)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t pid = current_pid_get();
    process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    mount_table_t *held = table;
    if (owner != NULL) {
        held = owner->mounts;
        owner->mounts = table;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    mount_table_drop(held);
}

namespace_set_t *process_namespaces(void)
{
    const int32_t pid = current_pid_get();
    if (g_processes == NULL || !is_valid_pid(pid)) {
        return NULL;
    }
    const int32_t owner = g_processes[pid].memory_owner_pid;
    return &g_processes[is_valid_pid(owner) ? owner : pid].namespaces;
}

bool process_namespaces_of(int32_t pid, namespace_set_t *out)
{
    if (!is_valid_pid(pid) || g_processes[pid].state == PROCESS_STATE_UNUSED) {
        return false;
    }
    const int32_t owner = g_processes[pid].memory_owner_pid;
    *out = g_processes[is_valid_pid(owner) ? owner : pid].namespaces;
    return true;
}

bool process_split_namespaces(uint32_t options)
{
    namespace_set_t *set = process_namespaces();
    if (set == NULL || !split_namespaces(set, options & ~PROCESS_FORK_NEWPID)) {
        return false;
    }
    if ((options & PROCESS_FORK_NEWPID) != 0u) {
        set->children_get_pid = true;
        set->children_init = -1;
    }
    return true;
}

bool process_get_id_map(int32_t pid, bool is_gid, id_map_t *out)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
                                 ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    const bool inside = owner != NULL && owner->userns != 0u;
    if (inside) *out = is_gid ? owner->gid_map : owner->uid_map;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return inside;
}

int32_t process_set_id_map(int32_t pid, bool is_gid, const id_map_t *wanted)
{
    const uint32_t caller = process_access_uid(current_pid_get());
    int32_t rc = -1;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL && owner->userns != 0u && (caller == 0u || caller == owner->outer_uid)) {
        id_map_t *map = is_gid ? &owner->gid_map : &owner->uid_map;
        uint32_t *id = is_gid ? &owner->gid : &owner->uid;
        uint32_t *saved = is_gid ? &owner->sgid : &owner->suid;
        uint32_t *first = is_gid ? &owner->rgid : &owner->ruid;
        const uint32_t real = is_gid ? owner->outer_gid : owner->outer_uid;
        const uint32_t base = id_map_real(map, wanted->outside);
        const uint32_t shown = wanted->inside + (real - base);
        if (map->may_be_set && wanted->count != 0u &&
            (caller == 0u || (wanted->count == 1u && base == real))) {
            *map = (id_map_t){wanted->inside, base, wanted->count, false};
            *id = real - base < wanted->count ? shown : NAMESPACE_ID_UNKNOWN;
            *saved = *id;
            *first = *id;
            *(is_gid ? &owner->fsgid : &owner->fsuid) = *id;
            rc = 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

bool process_groups_are_fixed(int32_t pid)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
                                 ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    const bool fixed = owner != NULL && owner->userns != 0u && owner->outer_uid != 0u;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return fixed;
}

bool process_uses_real_paths(void)
{
    const int32_t pid = current_pid_get();
    return is_valid_pid(pid) && g_processes[pid].uses_real_paths;
}

void process_use_real_paths(bool enable)
{
    const int32_t pid = current_pid_get();
    if (is_valid_pid(pid)) {
        g_processes[pid].uses_real_paths = enable;
    }
}

bool process_ipc_namespace_is_used(uint32_t id, int32_t except_pid)
{
    for (int32_t pid = 0; pid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT; ++pid) {
        if (pid != except_pid && g_processes[pid].state != PROCESS_STATE_UNUSED &&
            g_processes[pid].memory_owner_pid != except_pid &&
            g_processes[pid].namespaces.ipc == id) {
            return true;
        }
    }
    return false;
}

int32_t process_join_namespace(int32_t pid, uint32_t option)
{
    namespace_set_t *set = process_namespaces();
    mount_table_t *held = NULL;
    int32_t rc = 0;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *self = is_valid_pid(current_pid_get())
                          ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    process_t *target = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (set == NULL || self == NULL || target == NULL || target->state == PROCESS_STATE_UNUSED) {
        rc = -3;
    } else if (option == PROCESS_FORK_NEWUTS) {
        namespace_join_uts(set, &target->namespaces);
    } else if (option == PROCESS_FORK_NEWIPC) {
        set->ipc = target->namespaces.ipc;
    } else if (option == PROCESS_FORK_NEWNET) {
        set->net = target->namespaces.net;
    } else if (option == PROCESS_FORK_NEWCGROUP) {
        set->cgroup = target->namespaces.cgroup;
        set->cgroup_root = target->namespaces.cgroup_root;
    } else if (option == PROCESS_FORK_NEWNS) {
        held = self->mounts;
        self->mounts = mount_table_hold(target->mounts);
        set->mount = target->namespaces.mount;
    } else if (option == PROCESS_FORK_NEWPID && target->pidns_init >= 0) {
        set->children_get_pid = target->namespaces.pid != set->pid;
        set->children_init = target->pidns_init;
        set->children_pid = target->namespaces.pid;
    } else {
        rc = -22;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    mount_table_drop(held);
    return rc;
}

bool process_in_userns(void)
{
    const int32_t pid = current_pid_get();
    const process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid])
                                               : NULL;
    return owner != NULL && owner->userns != 0u;
}

bool process_may_administer(void)
{
    process_ids_t ids;
    return process_get_ids(process_get_current_pid(), &ids) && ids.uid[1] == 0u &&
           !process_in_userns();
}

bool process_read_capability_set(int32_t pid, capability_set_t *out)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
                                 ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    const bool known = owner != NULL && owner->state != PROCESS_STATE_UNUSED;
    if (known) *out = owner->linux_capabilities;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return known;
}

bool process_has_capability(uint32_t capability)
{
    capability_set_t set;
    return process_read_capability_set(current_pid_get(), &set) &&
           capability_set_has(&set, capability);
}

void process_store_capability_set(const capability_set_t *set)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *owner = is_valid_pid(current_pid_get())
                           ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (owner != NULL) owner->linux_capabilities = *set;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

void process_enter_userns(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t pid = current_pid_get();
    process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        if (owner->userns == 0u) {
            owner->outer_uid = owner->uid;
            owner->outer_gid = owner->gid;
            memcpy(owner->outer_groups, owner->groups, sizeof(owner->outer_groups));
            owner->outer_group_count = owner->group_count;
            owner->userns = 1u;
        }
        owner->uid_map.may_be_set = true;
        owner->gid_map.may_be_set = true;
        capability_set_fill(&owner->linux_capabilities);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

static bool is_one_of(uint32_t id, const uint32_t *held, uint32_t count)
{
    bool found = id == ID_UNCHANGED;
    for (uint32_t i = 0; !found && i < count; ++i) found = held[i] == id;
    return found;
}

int process_linux_set_ids(process_id_call_t call, bool is_uid, uint32_t real, uint32_t effective,
                          uint32_t saved)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int rc = -1;
    const int32_t pid = current_pid_get();
    process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        uint32_t *const ids[3] = { is_uid ? &owner->ruid : &owner->rgid,
                                   is_uid ? &owner->uid : &owner->gid,
                                   is_uid ? &owner->suid : &owner->sgid };
        const uint32_t held[3] = { *ids[0], *ids[1], *ids[2] };
        const uint32_t kept[2] = { held[0], held[2] };
        const uint32_t old_uid = owner->uid;
        const bool had_root = holds_root_locked(owner);
        const bool privileged = capability_set_has(&owner->linux_capabilities,
                                                   is_uid ? CAPABILITY_SETUID : CAPABILITY_SETGID);
        bool ok = privileged;
        if (call == PROCESS_IDS_ONE) {
            ok = ok || is_one_of(effective, kept, 2u);
            real = saved = privileged ? effective : ID_UNCHANGED;
        } else if (call == PROCESS_IDS_TWO) {
            ok = ok || (is_one_of(real, held, 2u) && is_one_of(effective, held, 3u));
            if (real != ID_UNCHANGED || (effective != ID_UNCHANGED && effective != held[0])) {
                saved = effective != ID_UNCHANGED ? effective : held[1];
            }
        } else {
            ok = ok || (is_one_of(real, held, 3u) && is_one_of(effective, held, 3u) &&
                        is_one_of(saved, held, 3u));
        }
        if (ok) {
            if (real != ID_UNCHANGED) *ids[0] = real;
            if (effective != ID_UNCHANGED) *ids[1] = effective;
            *(is_uid ? &owner->fsuid : &owner->fsgid) = *ids[1];
            if (saved != ID_UNCHANGED) *ids[2] = saved;
            if (is_uid) {
                capability_set_ids_changed(&owner->linux_capabilities, had_root, old_uid,
                                           holds_root_locked(owner), owner->uid);
            }
            rc = 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

uint32_t process_set_file_id(bool is_uid, uint32_t id)
{
    uint32_t before = 0u;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t pid = current_pid_get();
    process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        uint32_t *current = is_uid ? &owner->fsuid : &owner->fsgid;
        const uint32_t held[4] = { is_uid ? owner->ruid : owner->rgid,
                                   is_uid ? owner->uid : owner->gid,
                                   is_uid ? owner->suid : owner->sgid, *current };
        before = *current;
        if (id != ID_UNCHANGED &&
            (is_one_of(id, held, 4u) ||
             capability_set_has(&owner->linux_capabilities,
                                is_uid ? CAPABILITY_SETUID : CAPABILITY_SETGID))) {
            *current = id;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return before;
}

void process_mark_pidns_init(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(pid)) {
        g_processes[pid].pidns_init = pid;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

int32_t process_pid_as_seen_by_current(int32_t real)
{
    if (real <= 0) {
        return real;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t init = process_pidns_init_locked(current_pid_get());
    const bool gone = !is_valid_pid(real) || g_processes[real].state == PROCESS_STATE_UNUSED ||
                      g_processes[real].state == PROCESS_STATE_DEAD;
    const bool visible = gone || process_is_visible_locked(real, init);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return real == init ? 1 : visible ? real : 0;
}

int32_t process_pid_from_current_view(int32_t seen)
{
    if (seen <= 0) {
        return seen;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t init = process_pidns_init_locked(current_pid_get());
    const int32_t real = seen == 1 && init >= 0 ? init : seen;
    const bool visible = process_is_visible_locked(real, init);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return visible ? real : INT32_MAX;
}

int process_current_is_pidns_init(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t pid = current_pid_get();
    int32_t init = process_pidns_init_locked(pid);
    int32_t owner = -1;
    if (is_valid_pid(pid)) {
        process_t *o = process_memory_owner_locked(&g_processes[pid]);
        owner = o ? (int32_t)(o - g_processes) : -1;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return init >= 0 && owner == init;
}

int process_set_fs_share(int32_t child_pid, int32_t partner_pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int result = -1;
    if (is_valid_pid(child_pid) && is_valid_pid(partner_pid)) {
        g_processes[child_pid].fs_share_pid = partner_pid;
        result = 0;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return result;
}

int process_get_current_root(char *out, uint32_t capacity)
{
    if (out == NULL || capacity == 0u) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int result = -1;
    out[0] = '\0';
    if (is_valid_pid(current_pid_get())) {
        process_t *proc =
            process_memory_owner_locked(&g_processes[current_pid_get()]);
        if (proc != NULL) {
            uint32_t len = 0;
            while (proc->root_path[len] != '\0' && len + 1u < capacity) {
                out[len] = proc->root_path[len];
                ++len;
            }
            out[len] = '\0';
            result = (int)len;
        }
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return result;
}

int process_get_current_cwd(char *out, uint32_t capacity)
{
    if (out == NULL || capacity == 0u) {
        return -22;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int result = -22;
    if (is_valid_pid(current_pid_get())) {
        process_t *proc = &g_processes[current_pid_get()];
        uint32_t len = 0;
        while (len + 1u < capacity && proc->cwd[len] != '\0') {
            ++len;
        }
        memcpy(out, proc->cwd, len);
        out[len] = '\0';
        result = 0;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return result;
}

int process_set_clear_child_tid(uint64_t address)
{
    if (address != 0u &&
        !process_user_buffer_is_valid((void *)(uintptr_t)address,
                                      sizeof(uint32_t))) {
        return -14;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    g_processes[current_pid_get()].clear_child_tid = address;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int process_set_clear_child_tid_for(int32_t pid, uint64_t address)
{
    if (address != 0u &&
        !process_user_buffer_is_valid((void *)(uintptr_t)address,
                                      sizeof(uint32_t))) {
        return -14;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    g_processes[pid].clear_child_tid = address;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int32_t process_memory_owner_pid_of(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t owner = -1;
    if (is_valid_pid(pid)) {
        owner = g_processes[pid].is_thread &&
                        is_valid_pid(g_processes[pid].memory_owner_pid)
                    ? g_processes[pid].memory_owner_pid
                    : pid;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return owner;
}

int process_set_robust_list(uint64_t head, uint64_t length)
{
    if (length != 24u || head == 0u ||
        !process_user_buffer_is_valid((void *)(uintptr_t)head, length)) {
        return -22;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    process_t *thread = &g_processes[current_pid_get()];
    thread->robust_list_head = head;
    thread->robust_list_length = length;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int process_rseq_register(uint64_t area, uint32_t sig)
{
    if (area == 0u || (area & (PROCESS_RSEQ_AREA_SIZE - 1u)) != 0u) {
        return -22;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    process_t *proc = &g_processes[current_pid_get()];
    if (proc->rseq_area != 0u) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -16;
    }
    proc->rseq_area = area;
    proc->rseq_sig = sig;
    uint64_t cr3 = proc->cr3;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (cr3 != 0u &&
        paging_is_user_range_mapped(cr3, area, PROCESS_RSEQ_AREA_SIZE)) {
        uint32_t cpu = smp_get_current_cpu_id();
        (void)user_space_write(area + PROCESS_RSEQ_CPU_ID_START, &cpu, sizeof(cpu));
        (void)user_space_write(area + PROCESS_RSEQ_CPU_ID, &cpu, sizeof(cpu));
    }
    return 0;
}

int process_rseq_unregister(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    g_processes[current_pid_get()].rseq_area = 0;
    g_processes[current_pid_get()].rseq_sig = 0;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

uint64_t process_take_current_write_progress(uint64_t key)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    uint64_t done = 0;
    const int32_t pid = current_pid_get();
    if (is_valid_pid(pid)) {
        if (g_processes[pid].lx_write_key == key) {
            done = g_processes[pid].lx_write_done;
        }
        g_processes[pid].lx_write_key = 0;
        g_processes[pid].lx_write_done = 0;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return done;
}

void process_set_current_write_progress(uint64_t key, uint64_t done)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t pid = current_pid_get();
    if (is_valid_pid(pid)) {
        g_processes[pid].lx_write_key = key;
        g_processes[pid].lx_write_done = done;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

uint64_t process_get_current_rseq_area(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    uint64_t area = 0;
    if (is_valid_pid(current_pid_get())) {
        area = g_processes[current_pid_get()].rseq_area;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return area;
}

static int32_t process_create_user_internal(uint64_t entry,
                                            uint64_t arg1,
                                            uint64_t arg2,
                                            uint64_t arg3,
                                            uint64_t arg4,
                                            int start_ready)
{
    if (!process_table_ready() || !is_valid_user_entry(entry)) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    process_t *const creator = is_valid_pid(current_pid_get()) ? &g_processes[current_pid_get()] : NULL;
    const uint32_t group = creator != NULL ? cgroup_for_child_locked(creator) : CGROUP_ROOT;
    int32_t pid = cgroup_admits_locked(group) ? find_free_slot() : -1;
    if (pid < 0) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    process_t *proc = &g_processes[pid];
    reset_process_slot(proc);

    proc->state = PROCESS_STATE_INIT;
    proc->memory_owner_pid = pid;
    cgroup_adopt_locked(proc, group);

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (initialize_process_memory(proc, entry, arg1, arg2, arg3, arg4) < 0) {
        irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    int32_t parent_pid = process_get_current_pid();

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (proc->state != PROCESS_STATE_INIT || proc->memory_owner_pid != pid) {
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    proc->entry = entry;
    proc->timeslice = g_timeslice_ticks;
    proc->priority = 1;
    proc->parent_pid = parent_pid;
    proc->pgid = pid;
    proc->sid = pid;
    if (is_valid_pid(parent_pid)) {
        process_t *parent = process_memory_owner_locked(&g_processes[parent_pid]);
        if (parent != NULL) {
            proc->uid = parent->uid;
            proc->gid = parent->gid;
            proc->suid = parent->suid;
            proc->sgid = parent->sgid;
            proc->userns = parent->userns;
            process_inherit_identity(proc, parent);
        }
    }
    if (start_ready) {
        proc->state = PROCESS_STATE_READY;
        process_perf_mark_ready_locked(proc, process_perf_now_ns());
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    ipc_init_process_queue(pid);

    return pid;
}

int32_t process_create_user(uint64_t entry)
{
    return process_create_user_internal(entry, 0, 0, 0, 0, 1);
}

int32_t process_create_user_ex(uint64_t entry,
                               uint64_t arg1,
                               uint64_t arg2,
                               uint64_t arg3,
                               uint64_t arg4)
{
    return process_create_user_internal(entry, arg1, arg2, arg3, arg4, 1);
}

int32_t process_create_thread(uint64_t entry,
                              uint64_t arg1,
                              uint64_t arg2,
                              uint64_t arg3,
                              uint64_t arg4)
{
    if (!process_table_ready() || !is_valid_user_entry(entry)) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t current_tid = current_pid_get();
    if (!is_valid_pid(current_tid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    process_t *current = &g_processes[current_tid];
    process_t *owner = process_memory_owner_locked(current);
    if (owner == NULL || owner->cr3 == 0 ||
        owner->state == PROCESS_STATE_UNUSED ||
        owner->state == PROCESS_STATE_DEAD ||
        owner->state == PROCESS_STATE_ZOMBIE) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    int32_t tid = cgroup_admits_locked(owner->cgroup) ? find_free_slot() : -1;
    if (tid < 0) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    int32_t owner_pid = (int32_t)(owner - g_processes);
    uint64_t region_top =
        owner->user_heap_limit -
        ((uint64_t)tid * PROCESS_THREAD_STACK_REGION_SIZE);
    uint64_t region_base = region_top - PROCESS_THREAD_STACK_REGION_SIZE;
    if (region_top <= region_base ||
        region_base < owner->user_heap_alloc_limit ||
        region_base < owner->user_heap_cursor) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    process_t *thread = &g_processes[tid];
    reset_process_slot(thread);
    thread->state = PROCESS_STATE_INIT;
    cgroup_adopt_locked(thread, owner->cgroup);
    thread->is_thread = 1;
    thread->memory_owner_pid = owner_pid;
    thread->parent_pid = owner_pid;
    thread->pgid = owner->pgid;
    thread->sid = owner->sid;
    thread->cr3 = owner->cr3;
    thread->capability_mask = owner->capability_mask;
    thread->user_code_base = owner->user_code_base;
    thread->user_code_limit = owner->user_code_limit;
    thread->user_heap_base = owner->user_heap_base;
    thread->user_heap_cursor = owner->user_heap_cursor;
    thread->user_heap_limit = owner->user_heap_limit;
    thread->user_heap_alloc_limit = owner->user_heap_alloc_limit;
    thread->user_brk_base = owner->user_brk_base;
    thread->user_brk_cursor = owner->user_brk_cursor;
    thread->user_brk_limit = owner->user_brk_limit;
    thread->user_heap_guard_page = owner->user_heap_guard_page;
    thread->user_stack_guard_page = region_base;
    thread->user_stack_base = region_base + PROCESS_GUARD_PAGE_SIZE;
    thread->user_stack_top = region_top;
    thread->user_mmap_cursor = owner->user_mmap_cursor;
    user_holes_clear(thread);
    thread->thread_stack_region_base = region_base;
    thread->thread_stack_region_size = PROCESS_THREAD_STACK_REGION_SIZE;
    memcpy(thread->signal_handlers, owner->signal_handlers,
           sizeof(thread->signal_handlers));
    memcpy(thread->signal_flags, owner->signal_flags,
           sizeof(thread->signal_flags));
    memcpy(thread->signal_sa_mask, owner->signal_sa_mask,
           sizeof(thread->signal_sa_mask));
    memcpy(thread->signal_restorer, owner->signal_restorer,
           sizeof(thread->signal_restorer));

    thread->altstack_sp = 0;
    thread->altstack_size = 0;
    thread->altstack_flags = 2u;
    thread->signal_mask = current->signal_mask;
    thread->nice = current->nice;
    thread->cpu_mask = current->cpu_mask;
    thread->numa_policy = current->numa_policy;
    inherit_seccomp(thread, current);
    thread->abi_mode = owner->abi_mode;
    thread->priority = owner->priority;
    strncpy(thread->name, owner->name, sizeof(thread->name) - 1);
    thread->name[sizeof(thread->name) - 1] = '\0';

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    thread->kernel_stack_base = kernel_stack_new();
    if (thread->kernel_stack_base == NULL) {
        goto fail;
    }
    thread->kernel_stack_top =
        ((uint64_t)(uintptr_t)(thread->kernel_stack_base +
                               PROCESS_KERNEL_STACK_SIZE)) & ~0xFULL;
    process_kstack_arm(thread);

    if (paging_map_user_range_alloc(thread->cr3,
                                    thread->user_stack_base,
                                    PROCESS_THREAD_STACK_SIZE,
                                    PAGE_RW | PAGE_USER) < 0) {
        goto fail;
    }

    initialize_fpu_state(thread->fpu_state);
    thread->fs_base = current->fs_base;
    thread->gs_base = current->gs_base;

    uint64_t *kstack = (uint64_t *)thread->kernel_stack_top;
    kstack -= PROCESS_CONTEXT_QWORDS;
    for (uint32_t i = 0; i < PROCESS_CONTEXT_QWORDS; ++i) {
        kstack[i] = 0;
    }

#if defined(__aarch64__)
    arm64_exception_frame_t *frame = (arm64_exception_frame_t *)kstack;
    frame->x[0] = arg1;
    frame->x[1] = arg2;
    frame->x[2] = arg3;
    frame->x[3] = arg4;
    frame->elr_el1 = entry;
    frame->spsr_el1 = 0;
    thread->saved_rsp = (uint64_t)(uintptr_t)frame;
#else
    kstack[SYSCALL_FRAME_RCX] = entry;
    kstack[SYSCALL_FRAME_RDI] = arg1;
    kstack[SYSCALL_FRAME_RSI] = arg2;
    kstack[SYSCALL_FRAME_RDX] = arg3;
    kstack[SYSCALL_FRAME_R8] = arg4;
    kstack[SYSCALL_FRAME_R11] = PROCESS_RFLAGS_DEFAULT;
    thread->saved_rsp = (uint64_t)(uintptr_t)kstack;
#endif

    if (initialize_raw_user_stack(thread) < 0) {
        goto fail;
    }
#if defined(__aarch64__)
    frame->sp_el0 = thread->saved_user_rsp;
#endif

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (thread->state != PROCESS_STATE_INIT ||
        thread->memory_owner_pid != owner_pid) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        goto fail;
    }
    thread->entry = entry;
    thread->timeslice = g_timeslice_ticks;
    thread->state = PROCESS_STATE_READY;
    process_perf_mark_ready_locked(thread, process_perf_now_ns());
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return tid;

fail:
    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    release_thread_resources(thread, 1);
    reset_process_slot(thread);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return -1;
}

int32_t process_create_thread_clone(uint64_t parent_frame, uint64_t user_sp,
                                    int has_tls, uint64_t tls_value,
                                    const uint64_t *compat_tls)
{
    if (!process_table_ready() || parent_frame == 0u || user_sp == 0u) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t current_tid = current_pid_get();
    if (!is_valid_pid(current_tid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    process_t *current = &g_processes[current_tid];
    process_t *owner = process_memory_owner_locked(current);
    if (owner == NULL || owner->cr3 == 0 ||
        owner->state == PROCESS_STATE_UNUSED ||
        owner->state == PROCESS_STATE_DEAD ||
        owner->state == PROCESS_STATE_ZOMBIE) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    int32_t tid = cgroup_admits_locked(owner->cgroup) ? find_free_slot() : -1;
    if (tid < 0) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    int32_t owner_pid = (int32_t)(owner - g_processes);
    process_t *thread = &g_processes[tid];
    reset_process_slot(thread);
    thread->state = PROCESS_STATE_INIT;
    cgroup_adopt_locked(thread, owner->cgroup);
    thread->is_thread = 1;
    thread->thread_detached = 1;
    thread->memory_owner_pid = owner_pid;
    thread->parent_pid = owner_pid;
    thread->pgid = owner->pgid;
    thread->sid = owner->sid;
    thread->uid = owner->uid;
    thread->gid = owner->gid;
    thread->ruid = owner->ruid;
    thread->rgid = owner->rgid;
    thread->fsuid = owner->fsuid;
    thread->fsgid = owner->fsgid;
    thread->suid = owner->suid;
    thread->sgid = owner->sgid;
    thread->userns = owner->userns;
    thread->cr3 = owner->cr3;
    thread->capability_mask = owner->capability_mask;
    thread->user_code_base = owner->user_code_base;
    thread->user_code_limit = owner->user_code_limit;
    thread->user_heap_base = owner->user_heap_base;
    thread->user_heap_cursor = owner->user_heap_cursor;
    thread->user_heap_limit = owner->user_heap_limit;
    thread->user_heap_alloc_limit = owner->user_heap_alloc_limit;
    thread->user_brk_base = owner->user_brk_base;
    thread->user_brk_cursor = owner->user_brk_cursor;
    thread->user_brk_limit = owner->user_brk_limit;
    thread->user_heap_guard_page = owner->user_heap_guard_page;
    thread->user_stack_base = owner->user_stack_base;
    thread->user_stack_top = owner->user_stack_top;
    thread->user_stack_guard_page = owner->user_stack_guard_page;
    thread->user_mmap_cursor = owner->user_mmap_cursor;
    user_holes_clear(thread);
    thread->thread_stack_region_base = 0;
    thread->thread_stack_region_size = 0;
    memcpy(thread->signal_handlers, owner->signal_handlers,
           sizeof(thread->signal_handlers));
    memcpy(thread->signal_flags, owner->signal_flags,
           sizeof(thread->signal_flags));
    memcpy(thread->signal_sa_mask, owner->signal_sa_mask,
           sizeof(thread->signal_sa_mask));
    memcpy(thread->signal_restorer, owner->signal_restorer,
           sizeof(thread->signal_restorer));
    thread->altstack_sp = 0;
    thread->altstack_size = 0;
    thread->altstack_flags = 2u;
    thread->signal_mask = current->signal_mask;
    thread->nice = current->nice;
    thread->cpu_mask = current->cpu_mask;
    thread->numa_policy = current->numa_policy;
    inherit_seccomp(thread, current);
    thread->abi_mode = owner->abi_mode;
    thread->priority = owner->priority;
    memcpy(thread->compat_tls, compat_tls != NULL ? compat_tls : current->compat_tls,
           sizeof(thread->compat_tls));
    thread->compat_fs_sel = current->compat_fs_sel;
    thread->compat_gs_sel = current->compat_gs_sel;
    thread->full_restore = 1;
    thread->full_rcx = current->full_rcx;
    thread->full_r11 = current->full_r11;
    strncpy(thread->name, owner->name, sizeof(thread->name) - 1);
    thread->name[sizeof(thread->name) - 1] = '\0';
    memcpy(thread->cwd, owner->cwd, sizeof(thread->cwd));
    memcpy(thread->root_path, owner->root_path, sizeof(thread->root_path));
    memcpy(thread->exe_path, owner->exe_path, sizeof(thread->exe_path));

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (thread->kernel_stack_base == NULL) {
        thread->kernel_stack_base = kernel_stack_new();
        if (thread->kernel_stack_base == NULL) {
            goto fail;
        }
    }
    thread->kernel_stack_top =
        ((uint64_t)(uintptr_t)(thread->kernel_stack_base +
                               PROCESS_KERNEL_STACK_SIZE)) & ~0xFULL;
    process_kstack_arm(thread);

    process_fpu_save(thread->fpu_state);
#if defined(__aarch64__)
    thread->fs_base = has_tls ? tls_value : rdmsr_fs_base();
#else
    thread->fs_base = has_tls ? tls_value : current->fs_base;
    thread->gs_base = current->gs_base;
#endif

    uint64_t *kstack = (uint64_t *)thread->kernel_stack_top;
    kstack -= PROCESS_CONTEXT_QWORDS;
    const uint64_t *src = (const uint64_t *)(uintptr_t)parent_frame;
    for (uint32_t i = 0; i < PROCESS_CONTEXT_QWORDS; ++i) {
        kstack[i] = src[i];
    }
    uint64_t return_pc;
#if defined(__aarch64__)
    arm64_exception_frame_t *frame = (arm64_exception_frame_t *)kstack;
    frame->x[0] = 0;
    frame->sp_el0 = user_sp;
    return_pc = frame->elr_el1;
#else
    kstack[SYSCALL_FRAME_RAX] = 0;
    return_pc = kstack[SYSCALL_FRAME_RCX];
    if (!PROCESS_ABI_IS_COMPAT32(thread->abi_mode)) {
        thread->full_rcx = return_pc;
        thread->full_r11 = kstack[SYSCALL_FRAME_R11];
    }
#endif
    thread->saved_rsp = (uint64_t)(uintptr_t)kstack;
    thread->saved_user_rsp = user_sp;

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (thread->state != PROCESS_STATE_INIT ||
        thread->memory_owner_pid != owner_pid) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        goto fail;
    }
    thread->entry = return_pc;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return tid;

fail:
    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    release_thread_resources(thread, 0);
    reset_process_slot(thread);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return -1;
}

int process_start_thread(int32_t tid)
{
    perf_events_fork(process_get_current_tid(), tid, true);
    int rc = -1;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *thread = is_valid_pid(tid) ? &g_processes[tid] : NULL;
    if (thread != NULL && thread->is_thread && thread->state == PROCESS_STATE_INIT) {
        thread->timeslice = g_timeslice_ticks;
        thread->state = PROCESS_STATE_READY;
        process_perf_mark_ready_locked(thread, process_perf_now_ns());
        if (is_valid_pid(current_pid_get())) {
            process_trace_child_locked(&g_processes[current_pid_get()], thread);
        }
        rc = 0;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    process_scheduler_request_reschedule();
    return rc;
}

void process_discard_thread(int32_t tid)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *thread = is_valid_pid(tid) ? &g_processes[tid] : NULL;
    if (thread != NULL && thread->is_thread && thread->state == PROCESS_STATE_INIT) {
        thread->state = PROCESS_STATE_DEAD;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

void process_compat32_note_syscall_entry(uint64_t ecx)
{
#if defined(__x86_64__)
    uint64_t irq_flags = irq_save_disable();
    int32_t cur = current_pid_get();
    if (is_valid_pid(cur)) {
        process_t *proc = &g_processes[cur];
        proc->full_restore = 1;
        proc->full_rcx = (uint32_t)ecx;
        proc->full_r11 = 0;
        compat32_capture_selectors(proc);
    }
    irq_restore(irq_flags);
#else
    (void)ecx;
#endif
}

int process_compat32_get_tls(uint64_t out[3])
{
    uint64_t irq_flags = irq_save_disable();
    int32_t cur = current_pid_get();
    int rc = -1;
    if (is_valid_pid(cur)) {
        memcpy(out, g_processes[cur].compat_tls, sizeof(g_processes[cur].compat_tls));
        rc = 0;
    }
    irq_restore(irq_flags);
    return rc;
}

int process_compat32_set_tls(const uint64_t desc[3])
{
    uint64_t irq_flags = irq_save_disable();
    int32_t cur = current_pid_get();
    int rc = -1;
    if (is_valid_pid(cur)) {
        memcpy(g_processes[cur].compat_tls, desc, sizeof(g_processes[cur].compat_tls));
#if defined(__x86_64__)

        gdt_set_tls_entries(g_processes[cur].compat_tls);
#endif
        rc = 0;
    }
    irq_restore(irq_flags);
    return rc;
}

int32_t process_spawn_user_elf_with_arg(const char *path,
                                        const char *launch_argument)
{
    return process_spawn_user_elf_with_env(path, launch_argument, NULL);
}

static void spawn_fail_log(const char *path, const char *why)
{
    serial_write_string("[app] spawn failed: ");
    serial_write_string(path != NULL ? path : "(null)");
    serial_write_string(": ");
    serial_write_string(why);
    serial_write_string("\n");
}

int32_t process_spawn_user_elf_with_env(const char *path,
                                        const char *launch_argument,
                                        const char *const *user_envp)
{
    return process_spawn_user_elf_with_stdio(path, launch_argument, user_envp,
                                             NULL);
}

int32_t process_spawn_user_elf_with_stdio(const char *path,
                                          const char *launch_argument,
                                          const char *const *user_envp,
                                          const int32_t stdio[3])
{

    char env_strings[SPAWN_ENV_STRTOTAL_MAX];
    uint64_t env_offsets[SPAWN_ENV_MAX];
    const char *env_ptrs[SPAWN_ENV_MAX];
    uint64_t user_envc = 0u;
    memset(env_strings, 0, sizeof(env_strings));
    if (user_envp != NULL) {
        uint64_t env_strtotal = 0u;
        if (count_user_string_array(user_envp, &user_envc, &env_strtotal) < 0 ||
            user_envc > (uint64_t)SPAWN_ENV_MAX ||
            env_strtotal > (uint64_t)SPAWN_ENV_STRTOTAL_MAX) {
            spawn_fail_log(path, "environment too large");
            return -1;
        }
        if (user_envc > 0u &&
            copy_user_strings(user_envp, user_envc, env_strings,
                              sizeof(env_strings), env_offsets) < 0) {
            spawn_fail_log(path, "unreadable environment");
            return -1;
        }
        for (uint64_t i = 0; i < user_envc; ++i) {
            env_ptrs[i] = env_strings + env_offsets[i];
        }
    }

    if (!path || path[0] == '\0') {
        return -1;
    }
    if (syscall_file_ask_to_run(path) != 0) {
        spawn_fail_log(path, "refused by a file monitor");
        return -1;
    }
    int32_t pid = process_create_user_internal(USER_CODE_BASE, 0, 0, 0, 0, 0);
    if (pid < 0) {
        spawn_fail_log(path, "no process slot");
        return -1;
    }

    process_t *proc = &g_processes[pid];

    const char *name_ptr = path;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' && *(p+1) != '\0') name_ptr = p + 1;
    }
    strncpy(proc->name, name_ptr, sizeof(proc->name) - 1);
    proc->name[sizeof(proc->name) - 1] = '\0';
    strncpy(proc->exe_path, path, sizeof(proc->exe_path) - 1u);
    proc->exe_path[sizeof(proc->exe_path) - 1u] = '\0';

    {
        uint32_t slash = 0u;
        for (uint32_t i = 0u; path[i] != '\0' && i < sizeof(proc->cwd) - 1u; ++i) {
            if (path[i] == '/') {
                slash = i;
            }
        }
        if (slash == 0u) {
            proc->cwd[0] = '/';
            proc->cwd[1] = '\0';
        } else {
            memcpy(proc->cwd, path, slash);
            proc->cwd[slash] = '\0';
        }
    }

    if (launch_argument) {
        strncpy(proc->launch_argument, launch_argument,
                sizeof(proc->launch_argument) - 1u);
        proc->launch_argument[sizeof(proc->launch_argument) - 1u] = '\0';
    }

    elf_load_policy_t policy = {
        .max_file_size = PROCESS_ELF_MAX_SIZE,
        .min_vaddr = USER_FOREIGN_BASE,
        .max_vaddr = USER_CODE_LIMIT,
    };
    elf_loaded_image_info_t image_info = {0};

    char tpath[TRANSLATOR_PATH_MAX];
    const bool translated = process_foreign_translator(path, tpath, sizeof(tpath), NULL);
    const char *load_path = translated ? tpath : path;

    if (!elf_loader_load_from_path(proc->cr3, pid, load_path, &policy, &image_info)) {
        {
            const char *why = elf_loader_last_error();
            spawn_fail_log(load_path, why != NULL ? why : "ELF load failed");
        }
        filemap_release_pid(pid);
        ipc_cleanup_process_queue(pid);
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    proc->abi_mode = image_info.abi_mode;
    proc->main_phdr_vaddr = image_info.phdr_vaddr;
    proc->main_phent = image_info.phent;
    proc->main_phnum = image_info.phnum;
    if ((PROCESS_ABI_IS_COMPAT32(proc->abi_mode) &&
         process_apply_compat32_layout(proc, &image_info) < 0) ||
        (proc->abi_mode == PROCESS_ABI_LINUX_ARM64 &&
         process_map_sigpage(proc) < 0)) {
        filemap_release_pid(pid);
        ipc_cleanup_process_queue(pid);
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    foreign_launch_log_start((int32_t)(proc - g_processes),
                             translated ? "spawn (translated)" : "spawn", name_ptr,
                             launch_argument, image_info.linux_abi);
    if (PROCESS_ABI_IS_LINUX(proc->abi_mode)) {

        #define LINUX_ARGV_MAX 32u
        const char *linux_argv[LINUX_ARGV_MAX];
        char argsplit[sizeof(proc->launch_argument)];
        linux_argv[0] = name_ptr;
        uint64_t linux_argc = 1;
        if (translated) {
            linux_argv[0] = tpath;
            linux_argv[1] = "-0";
            linux_argv[2] = name_ptr;
            linux_argv[3] = path;
            linux_argc = 4;
        }
        if (launch_argument != NULL && launch_argument[0] != '\0') {
            strncpy(argsplit, launch_argument, sizeof(argsplit) - 1u);
            argsplit[sizeof(argsplit) - 1u] = '\0';
            char *s = argsplit;
            while (*s != '\0' && linux_argc < LINUX_ARGV_MAX) {
                while (*s == ' ' || *s == '\t' || *s == '\n') {
                    *s++ = '\0';
                }
                if (*s == '\0') {
                    break;
                }

                if (*s == '"') {
                    char *close = s + 1;
                    while (*close != '\0' && *close != '"') {
                        ++close;
                    }
                    if (*close == '"' &&
                        (close[1] == '\0' || close[1] == ' ' ||
                         close[1] == '\t' || close[1] == '\n')) {
                        *close = '\0';
                        linux_argv[linux_argc++] = s + 1;
                        s = close + 1;
                        continue;
                    }
                }
                linux_argv[linux_argc++] = s;
                while (*s != '\0' && *s != ' ' && *s != '\t' && *s != '\n') {
                    ++s;
                }
            }
        }

        static const char *linux_envp_defaults[] = {
            "PATH=/bin:/usr/bin",
            "HOME=/tmp",
            "USER=root",
            "LOGNAME=root",
            "SHELL=/bin/sh",
            "LANG=C.UTF-8",
            "LC_ALL=C.UTF-8",
            "TZ=UTC",
            "TERM=xterm",
            "XDG_RUNTIME_DIR=/tmp",
            "XDG_CACHE_HOME=/tmp/.cache",
            "XDG_CONFIG_HOME=/tmp/.config",
            "XDG_DATA_DIRS=/usr/share",
            "XDG_CONFIG_DIRS=/etc/xdg",
            NULL,
        };
        static const char linux_envp_ld_path_x86_64[] =
            "LD_LIBRARY_PATH=" OS_CONFIG_LINUX_RUNTIME_LIB_PATH;
        static const char linux_envp_ld_path_i386[] =
            "LD_LIBRARY_PATH=" OS_CONFIG_LINUX_RUNTIME_LIB_PATH_I386;
        static const char linux_envp_ld_path_arm64[] =
            "LD_LIBRARY_PATH=" OS_CONFIG_LINUX_RUNTIME_LIB_PATH_ARM64;
        const char *linux_envp_ld_path =
            proc->abi_mode == PROCESS_ABI_LINUX_I386 ? linux_envp_ld_path_i386 :
            proc->abi_mode == PROCESS_ABI_LINUX_ARM64 ? linux_envp_ld_path_arm64 :
                                                        linux_envp_ld_path_x86_64;

        const char *family_ld_path = NULL;
        if (translated) {
            family_ld_path = hal_arch_get_elf_machine() == 183u
                                 ? linux_envp_ld_path_x86_64
                                 : linux_envp_ld_path_arm64;
        } else {
            const char *ip = image_info.interp_path;
            for (uint32_t i = 0; i + 2 < sizeof(image_info.interp_path) &&
                                 ip[i] != '\0'; ++i) {
                if (ip[i] == 'l' && ip[i + 1] == 'd' && ip[i + 2] == '-') {
                    family_ld_path = linux_envp_ld_path;
                    break;
                }
            }
        }

        const char *merged_env[LINUX_ENV_MERGED_MAX];
        uint64_t merged_envc = 0u;
        for (uint64_t i = 0; i < user_envc &&
                            merged_envc < (uint64_t)LINUX_ENV_MERGED_MAX; ++i) {
            merged_env[merged_envc++] = env_ptrs[i];
        }

        int ld_path_given = 0;
        for (uint64_t u = 0; u < user_envc; ++u) {
            if (family_ld_path != NULL &&
                linux_env_same_key(family_ld_path, env_ptrs[u])) {
                ld_path_given = 1;
            }
        }

        for (uint64_t d = 0; linux_envp_defaults[d] != NULL &&
                            merged_envc < (uint64_t)LINUX_ENV_MERGED_MAX; ++d) {
            const char *candidate = linux_envp_defaults[d];
            for (uint64_t u = 0; u < user_envc; ++u) {
                if (linux_env_same_key(candidate, env_ptrs[u])) {
                    candidate = NULL;
                    break;
                }
            }
            if (candidate != NULL) {
                merged_env[merged_envc++] = candidate;
            }
        }
        if (family_ld_path != NULL && !ld_path_given &&
            merged_envc < (uint64_t)LINUX_ENV_MERGED_MAX) {
            merged_env[merged_envc++] = family_ld_path;
        }
        remember_command_line(proc, translated, linux_argc, linux_argv);
        if (initialize_elf_user_stack_ex(proc, &image_info, path,
                                         linux_argc, linux_argv,
                                         merged_envc, merged_env) < 0) {
            filemap_release_pid(pid);
            ipc_cleanup_process_queue(pid);
            uint64_t irq_flags = irq_save_disable();
            spinlock_lock(&g_process_table_lock);
            release_process_resources(proc);
            reset_process_slot(proc);
            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            return -1;
        }
    } else if (initialize_elf_user_stack(proc, &image_info, path) < 0) {
        filemap_release_pid(pid);
        ipc_cleanup_process_queue(pid);
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    if (stdio != NULL &&
        (!PROCESS_ABI_IS_LINUX(proc->abi_mode) ||
         lxfd_give_stdio(pid, stdio) < 0)) {
        spawn_fail_log(path, "standard descriptors could not be passed");
        filemap_release_pid(pid);
        ipc_cleanup_process_queue(pid);
        uint64_t fail_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(fail_flags);
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();

#if defined(__aarch64__)
    arm64_exception_frame_t *frame =
        (arm64_exception_frame_t *)(uintptr_t)proc->saved_rsp;
    frame->elr_el1 = image_info.entry;
    frame->sp_el0 = proc->saved_user_rsp;
#else
    uint64_t *kstack = (uint64_t *)(uintptr_t)proc->saved_rsp;
    kstack[SYSCALL_FRAME_RCX] = image_info.entry;
#endif

    spinlock_lock(&g_process_table_lock);
    mark_process_runnable(proc, image_info.entry, proc->parent_pid);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    return pid;
}

int32_t process_spawn_user_elf(const char *path)
{
    return process_spawn_user_elf_with_arg(path, NULL);
}

static int process_copy_user_page(uint64_t child_cr3, uint64_t vaddr,
                                   uint64_t parent_phys)
{
    void *child_page = alloc_user_page(vaddr);
    if (!child_page) return -1;
    memcpy(user_page_ptr((uint64_t)(uintptr_t)child_page), user_page_ptr(parent_phys), PAGE_SIZE);
    int ret = paging_map_user_page(child_cr3, vaddr,
                                    (uint64_t)(uintptr_t)child_page,
                                    PAGE_PRESENT | PAGE_RW | PAGE_USER);
    if (ret < 0) {
        pmm_free_pages(child_page, 1);
    }
    return ret;
}

static int process_clone_address_space(process_t *child, process_t *parent)
{
    int clone_rc;

    if (PROCESS_ABI_IS_COMPAT32(parent->abi_mode) &&
        paging_prepare_compat32_window(child->cr3) < 0) {
        return -1;
    }

    if (PROCESS_ABI_IS_LINUX(parent->abi_mode)) {
#if KERNEL_COW_FORK

        if (paging_cow_clone_user_range(child->cr3, parent->cr3,
                                        USER_FOREIGN_BASE,
                                        USER_STACK_TOP) == 0 &&
            paging_cow_clone_user_range(child->cr3, parent->cr3,
                                        USER_MMAP_BASE, USER_MMAP_FIXED_LIMIT) == 0) {
            clone_rc = 0;
            goto done;
        }
#endif
#if defined(__aarch64__)

        clone_rc = paging_copy_present_user_range(child->cr3, parent->cr3,
                                                  USER_CODE_BASE,
                                                  USER_STACK_TOP);
#else
        clone_rc = paging_copy_present_user_range(child->cr3, parent->cr3,
                                                  USER_FOREIGN_BASE,
                                                  USER_STACK_TOP);
#endif
        if (clone_rc == 0) {

            clone_rc = paging_copy_present_user_range(child->cr3, parent->cr3,
                                                      USER_MMAP_BASE,
                                                      USER_MMAP_FIXED_LIMIT);
        }
        goto done;
    }

    clone_rc = 0;
    uint64_t parent_cr3 = parent->cr3;
    uint64_t child_cr3 = child->cr3;

    for (uint64_t vaddr = USER_CODE_BASE; vaddr < USER_CODE_LIMIT;
         vaddr += PAGE_SIZE) {
        uint64_t phys = paging_virt_to_phys(parent_cr3, vaddr);
        if (phys == 0) continue;
        if (process_copy_user_page(child_cr3, vaddr, phys) < 0) return -1;
    }

    for (uint64_t vaddr = USER_HEAP_BASE; vaddr < parent->user_heap_cursor;
         vaddr += PAGE_SIZE) {
        uint64_t phys = paging_virt_to_phys(parent_cr3, vaddr);
        if (phys == 0) continue;
        if (process_copy_user_page(child_cr3, vaddr, phys) < 0) return -1;
    }

    for (uint64_t vaddr = parent->user_stack_base;
         vaddr < parent->user_stack_top; vaddr += PAGE_SIZE) {
        uint64_t phys = paging_virt_to_phys(parent_cr3, vaddr);
        if (phys == 0) continue;
        if (process_copy_user_page(child_cr3, vaddr, phys) < 0) return -1;
    }

done:
    return clone_rc;
}

int process_fork_hold_acquire(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t self = current_pid_get();
    int ready = 0;
    if (is_valid_pid(self)) {
        process_t *owner = process_memory_owner_locked(&g_processes[self]);
        if (owner != NULL) {
            int32_t owner_pid = (int32_t)(owner - g_processes);
            if (owner->fork_hold_tid >= 0 && owner->fork_hold_tid != self) {
                ready = 0;
            } else {
                owner->fork_hold_tid = self;
                ready = 1;
                for (int32_t i = 0; i < g_process_capacity; ++i) {
                    process_t *p = &g_processes[i];
                    if (i == self || p->state == PROCESS_STATE_UNUSED ||
                        p->state == PROCESS_STATE_DEAD) {
                        continue;
                    }
                    int32_t eff = p->is_thread ? p->memory_owner_pid : i;

                    if (eff == owner_pid && p->state == PROCESS_STATE_RUNNING &&
                        process_scheduler_pid_in_use_on_any_cpu(i)) {
                        ready = 0;
                        break;
                    }
                }
            }
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return ready;
}

void process_fork_hold_release(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t self = current_pid_get();
    if (is_valid_pid(self)) {
        process_t *owner = process_memory_owner_locked(&g_processes[self]);
        if (owner != NULL && owner->fork_hold_tid == self) {
            owner->fork_hold_tid = -1;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

static process_lifecycle_hook_t g_fork_hook;
static process_lifecycle_hook_t g_exit_hook;

void process_register_lifecycle_hooks(process_lifecycle_hook_t on_fork,
                                      process_lifecycle_hook_t on_exit)
{
    g_fork_hook = on_fork;
    g_exit_hook = on_exit;
}

static int32_t process_fork_impl(uint64_t child_user_rsp, uint32_t opts,
                                 uint64_t child_settid,
                                 uint64_t child_cleartid);

int32_t process_fork(void)
{
    return process_fork_impl(0u, 0u, 0u, 0u);
}

int32_t process_fork_with_stack(uint64_t child_user_rsp)
{
    return process_fork_impl(child_user_rsp, 0u, 0u, 0u);
}

int32_t process_fork_ex(uint64_t child_user_rsp, uint32_t opts)
{
    return process_fork_impl(child_user_rsp, opts, 0u, 0u);
}

int32_t process_fork_ex_tid(uint64_t child_user_rsp, uint32_t opts,
                            uint64_t child_settid, uint64_t child_cleartid)
{
    return process_fork_impl(child_user_rsp, opts, child_settid,
                             child_cleartid);
}

static int process_poke_user_u32(uint64_t cr3, uint64_t addr, uint32_t value)
{
    if (cr3 == 0u || addr < 0x1000u || (addr & 3u) != 0u) {
        return -1;
    }
    if (paging_virt_to_phys(cr3, addr) == 0u &&
        paging_handle_swap_fault(cr3, addr) <= 0) {
        return -1;
    }
#if KERNEL_COW_FORK
    if (paging_user_range_break_cow(cr3, addr, sizeof(value)) < 0) {
        return -1;
    }
#endif
    uint64_t phys = paging_virt_to_phys(cr3, addr);
    if (phys == 0u) {
        return -1;
    }
    *(volatile uint32_t *)user_page_ptr(phys) = value;
    return 0;
}

#define PROCESS_HOLD_SWAP INT32_MAX
#define SWAP_STOP_WAIT_NS (30ull * 1000ull * 1000ull)
#define SWAP_LOCK_TRIES 100000u
#define SWAP_STOP_POLL_PAUSES 2000u

static uint8_t g_swap_group_busy[OS_CONFIG_PROCESS_MAX_COUNT];
static uint8_t g_swap_waiting_pid[OS_CONFIG_PROCESS_MAX_COUNT];

static bool swap_lock_table(bool wait)
{
    if (wait) {
        spinlock_lock(&g_process_table_lock);
        return true;
    }
    for (uint32_t i = 0; i < SWAP_LOCK_TRIES; ++i) {
        if (spinlock_try_lock(&g_process_table_lock)) {
            return true;
        }
        smp_tlb_poll();
        hal_cpu_pause();
    }
    return false;
}

static void swap_mark_busy_locked(int32_t pid, int32_t caller)
{
    if (!is_valid_pid(pid) || pid == caller) {
        return;
    }
    const process_t *owner = process_memory_owner_locked(&g_processes[pid]);
    if (owner != NULL) {
        g_swap_group_busy[owner - g_processes] = 1u;
    }
}

static int32_t swap_slot_limit(void)
{
    return g_process_slot_limit > g_process_capacity ? g_process_capacity : g_process_slot_limit;
}

static void swap_find_busy_locked(int32_t caller)
{
    memset(g_swap_group_busy, 0, sizeof(g_swap_group_busy));
    memset(g_swap_waiting_pid, 0, sizeof(g_swap_waiting_pid));
    for (uint32_t cpu = 0; cpu < process_scheduler_max_cpus(); ++cpu) {
        int32_t leaving;
        const int32_t running = process_scheduler_busy_pid(cpu, &leaving);
        swap_mark_busy_locked(leaving, caller);
        if (swap_cpu_is_waiting(cpu) && is_valid_pid(running)) {
            g_swap_waiting_pid[running] = 1u;
        } else {
            swap_mark_busy_locked(running, caller);
        }
    }
    for (int32_t i = 0; i < swap_slot_limit(); ++i) {
        const process_t *p = &g_processes[i];
        if (p->state == PROCESS_STATE_UNUSED || p->state == PROCESS_STATE_DEAD) {
            continue;
        }
        if (p->state == PROCESS_STATE_RUNNING && g_swap_waiting_pid[i] != 0u) {
            continue;
        }
        const bool at_rest = p->state == PROCESS_STATE_READY ||
                             p->state == PROCESS_STATE_BLOCKED ||
                             ((p->state == PROCESS_STATE_ZOMBIE ||
                               p->state == PROCESS_STATE_INIT) && p->is_thread);
        if (!at_rest || p->parked_stack != 0u) {
            swap_mark_busy_locked(i, caller);
        }
    }
}

static void swap_claim_locked(process_swap_claim_t *claim, process_t *owner,
                              uint64_t *space_out)
{
    claim->pid = (int32_t)(owner - g_processes);
    claim->space = owner->cr3;
    claim->hand = &owner->swap_hand;
    claim->hold = owner->fork_hold_tid;
    claim->keep_hold = false;
    __atomic_store_n(space_out, owner->cr3, __ATOMIC_SEQ_CST);
}

static bool is_in_scope(const process_t *proc, const process_swap_scope_t *scope)
{
    if (scope == NULL) {
        return true;
    }
    return scope->group != CGROUP_ROOT ? cgroup_holds(scope->group, proc->cgroup)
                                       : !cgroup_is_protected(proc->cgroup, scope->urgent);
}

bool process_swap_claim(process_swap_claim_t *claim, int32_t from, bool caller_is_clean,
                        const process_swap_scope_t *scope, uint64_t *space_out)
{
    if (!process_table_ready()) {
        return false;
    }
    bool found = false;
    const uint64_t irq = irq_save_disable();
    if (swap_lock_table(caller_is_clean)) {
        const int32_t caller = caller_is_clean ? current_pid_get() : -1;
        const int32_t limit = swap_slot_limit();
        swap_find_busy_locked(caller);
        for (int32_t step = 0; step < limit && !found; ++step) {
            process_t *p = &g_processes[(uint32_t)(from + step) % (uint32_t)limit];
            if (p->is_thread || p->cr3 == 0u || p->fork_hold_tid >= 0 ||
                p->state == PROCESS_STATE_UNUSED || p->state == PROCESS_STATE_DEAD ||
                g_swap_group_busy[p - g_processes] != 0u || !is_in_scope(p, scope)) {
                continue;
            }
            p->fork_hold_tid = PROCESS_HOLD_SWAP;
            swap_claim_locked(claim, p, space_out);
            found = true;
        }
        spinlock_unlock(&g_process_table_lock);
    }
    irq_restore(irq);
    return found;
}

static void swap_kick_group_locked(int32_t owner_pid, int32_t caller)
{
    for (int32_t i = 0; i < swap_slot_limit(); ++i) {
        const process_t *p = &g_processes[i];
        if (i != caller && p->state == PROCESS_STATE_RUNNING &&
            (i == owner_pid || (p->is_thread && p->memory_owner_pid == owner_pid))) {
            process_scheduler_kick_cpu_of(i);
        }
    }
}

bool process_swap_claim_own(process_swap_claim_t *claim, uint64_t *space_out)
{
    const int32_t self = current_pid_get();
    if (!is_valid_pid(self)) {
        return false;
    }
    const uint64_t deadline = timer_monotonic_ns() + SWAP_STOP_WAIT_NS;
    bool held = false;
    bool found = false;
    bool held_before = false;
    for (;;) {
        const uint64_t irq = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        process_t *owner = process_memory_owner_locked(&g_processes[self]);
        const bool usable = owner != NULL && owner->cr3 != 0u &&
                            owner->state != PROCESS_STATE_ZOMBIE &&
                            (held || owner->fork_hold_tid < 0 || owner->fork_hold_tid == self);
        if (usable) {
            held_before = held_before || (!held && owner->fork_hold_tid == self);
            swap_find_busy_locked(self);
            const int32_t owner_pid = (int32_t)(owner - g_processes);
            owner->fork_hold_tid = self;
            if (g_swap_group_busy[owner_pid] == 0u) {
                swap_claim_locked(claim, owner, space_out);
                claim->keep_hold = held_before;
                found = true;
            } else if (!held) {
                swap_kick_group_locked(owner_pid, self);
            }
            held = true;
        }
        const bool late = !found && timer_monotonic_ns() >= deadline;
        if (late && held && usable && !held_before) {
            owner->fork_hold_tid = -1;
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq);
        if (found || late || !usable) {
            return found;
        }
        for (uint32_t i = 0; i < SWAP_STOP_POLL_PAUSES; ++i) {
            smp_tlb_poll();
            hal_cpu_pause();
        }
    }
}

void process_swap_unclaim(const process_swap_claim_t *claim)
{
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *owner = &g_processes[claim->pid];
    if (!claim->keep_hold && owner->fork_hold_tid == claim->hold) {
        owner->fork_hold_tid = -1;
    }
    for (int32_t i = 0; i < swap_slot_limit(); ++i) {
        const process_t *p = &g_processes[i];
        if (p->state == PROCESS_STATE_READY &&
            (i == claim->pid || (p->is_thread && p->memory_owner_pid == claim->pid))) {
            process_scheduler_kick_for_task(i);
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
}

static int32_t process_fork_impl(uint64_t child_user_rsp, uint32_t opts,
                                 uint64_t child_settid,
                                 uint64_t child_cleartid)
{
    namespace_set_t spaces = {0};
    mount_table_t *own_mounts = NULL;
    if (!process_table_ready()) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t current_pid = current_pid_get();
    if (!is_valid_pid(current_pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }

    process_t *caller = &g_processes[current_pid];
    process_t *owner = process_memory_owner_locked(caller);
    if (!owner || owner->state == PROCESS_STATE_UNUSED) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }

    if (owner->is_thread) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -38;
    }
    process_t *parent = owner;

    const uint32_t group = cgroup_for_child_locked(caller);
    int32_t child_pid = cgroup_admits_locked(group) ? find_free_slot() : -1;
    if (child_pid < 0) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    process_t *child = &g_processes[child_pid];
    reset_process_slot(child);
    child->state = PROCESS_STATE_INIT;
    child->memory_owner_pid = child_pid;
    cgroup_adopt_locked(child, group);

    int32_t parent_pid_saved = (int32_t)(parent - g_processes);
    if (parent->namespaces.children_get_pid && parent->namespaces.children_init < 0) {
        opts |= PROCESS_FORK_NEWPID;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    child->kernel_stack_base = kernel_stack_new();
    if (!child->kernel_stack_base) goto fail_free;
    child->kernel_stack_top =
        (((uint64_t)(uintptr_t)(child->kernel_stack_base +
                                 PROCESS_KERNEL_STACK_SIZE)) & ~0xFULL);
    process_kstack_arm(child);

    child->cr3 = paging_create_process_space();
    if (!child->cr3) goto fail_free_kstack;

    child->user_code_base = parent->user_code_base;
    child->user_code_limit = parent->user_code_limit;
    child->user_heap_base = parent->user_heap_base;
    child->user_heap_cursor = parent->user_heap_cursor;
    child->user_heap_limit = parent->user_heap_limit;
    child->user_heap_alloc_limit = parent->user_heap_alloc_limit;
    child->user_brk_base = parent->user_brk_base;
    child->user_brk_cursor = parent->user_brk_cursor;
    child->user_brk_limit = parent->user_brk_limit;
    child->user_heap_guard_page = parent->user_heap_guard_page;
    child->user_stack_base = parent->user_stack_base;
    child->user_stack_top = parent->user_stack_top;
    child->undumpable = parent->undumpable;
    child->start_vector_at = parent->start_vector_at;
    child->start_vector_size = parent->start_vector_size;
    child->user_mmap_cursor = parent->user_mmap_cursor;
    memcpy(child->user_mmap_holes, parent->user_mmap_holes, sizeof(child->user_mmap_holes));
    child->user_stack_guard_page = parent->user_stack_guard_page;

    if (PROCESS_ABI_IS_LINUX(parent->abi_mode) &&
        shared_memory_clone_mappings(parent_pid_saved, child_pid, child->cr3) < 0) {
        goto fail_free_space;
    }
    if (process_clone_address_space(child, parent) < 0) goto fail_free_space;

    if (filemap_clone_for_fork(parent_pid_saved, child_pid) < 0) {
        goto fail_free_space;
    }

    syscall_file_fork_inherit(parent_pid_saved, child_pid);

    unix_socket_fork_inherit(parent_pid_saved, child_pid);

    syscall_socket_fork_inherit(parent_pid_saved, child_pid);

    if (g_fork_hook != NULL) {
        g_fork_hook(parent_pid_saved, child_pid);
    }
    perf_events_fork((int32_t)(caller - g_processes), child_pid, false);

    if (parent->user_allocs != NULL) {
        child->user_allocs = (user_alloc_t *)malloc(USER_ALLOCS_BYTES);
        if (child->user_allocs == NULL) {
            goto fail_free_space;
        }
        memcpy(child->user_allocs, parent->user_allocs, USER_ALLOCS_BYTES);
    }

    child->capability_mask = parent->capability_mask;
    child->abi_mode = parent->abi_mode;
    child->priority = parent->priority;

    child->rseq_area = caller->rseq_area;
    child->rseq_sig = caller->rseq_sig;
    child->fs_base = caller->fs_base;

    child->gs_base = caller->gs_base;
    process_fpu_save(child->fpu_state);

    memcpy(child->compat_tls, caller->compat_tls, sizeof(child->compat_tls));
    child->compat_fs_sel = caller->compat_fs_sel;
    child->compat_gs_sel = caller->compat_gs_sel;
    if (PROCESS_ABI_IS_COMPAT32(parent->abi_mode)) {
        child->full_restore = 1;
        child->full_rcx = caller->full_rcx;
        child->full_r11 = caller->full_r11;
        if (parent->compat_vm_map != NULL) {
            child->compat_vm_map = compat32_vm_map_alloc(parent->compat_vm_map);
            if (child->compat_vm_map == NULL) {
                goto fail_free_space;
            }
        }
    }

    uint64_t *parent_kstack = (uint64_t *)(uintptr_t)caller->saved_rsp;
    uint64_t *child_kstack = (uint64_t *)(uintptr_t)child->kernel_stack_top;
    child_kstack -= PROCESS_CONTEXT_QWORDS;
    for (uint32_t i = 0; i < PROCESS_CONTEXT_QWORDS; ++i) {
        child_kstack[i] = parent_kstack ? parent_kstack[i] : 0;
    }
    child_kstack[SYSCALL_FRAME_RAX] = 0;

    child->saved_rsp = (uint64_t)(uintptr_t)child_kstack;
    child->saved_user_rsp = child_user_rsp != 0u ? child_user_rsp
                                                 : syscall_get_user_rsp();
#if defined(__aarch64__)

    ((arm64_exception_frame_t *)child_kstack)->sp_el0 = child->saved_user_rsp;
#endif

    if (child_settid != 0u) {
        uint32_t tid_seen = (opts & PROCESS_FORK_NEWPID) ? 1u
                                                          : (uint32_t)child_pid;
        (void)process_poke_user_u32(child->cr3, child_settid, tid_seen);
    }

    namespace_set_share(&spaces, &parent->namespaces);
    if (!split_namespaces(&spaces, opts)) goto fail_free_namespaces;
    if ((opts & PROCESS_FORK_NEWNS) != 0u) {
        own_mounts = mount_table_copy(parent->mounts, spaces.user);
        if (own_mounts == NULL) goto fail_free_namespaces;
    }

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (child->state != PROCESS_STATE_INIT) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        goto fail_free_namespaces;
    }

    child->entry = parent->entry;
    child->parent_pid = parent_pid_saved;
    child->pdeath_signal = 0;
    child->pgid = parent->pgid >= 0 ? parent->pgid : parent_pid_saved;
    child->sid = parent->sid >= 0 ? parent->sid : parent_pid_saved;
    child->timeslice = g_timeslice_ticks;
    child->state = PROCESS_STATE_READY;
    process_perf_mark_ready_locked(child, process_perf_now_ns());

    memcpy(child->name, parent->name, sizeof(child->name));
    memcpy(child->cwd, parent->cwd, sizeof(child->cwd));
    memcpy(child->root_path, parent->root_path, sizeof(child->root_path));
    child->pidns_init = (opts & PROCESS_FORK_NEWPID) != 0u ? child_pid
                        : parent->namespaces.children_get_pid ? parent->namespaces.children_init
                                                              : parent->pidns_init;
    if ((opts & PROCESS_FORK_NEWPID) != 0u && parent->namespaces.children_get_pid) {
        parent->namespaces.children_init = child_pid;
        parent->namespaces.children_pid = spaces.pid;
    }
    child->fs_share_pid = (opts & PROCESS_FORK_SHARE_FS)
                              ? (int32_t)(caller - g_processes) : -1;
    child->uid = parent->uid;
    child->gid = parent->gid;
    child->suid = parent->suid;
    child->sgid = parent->sgid;
    process_inherit_identity(child, parent);
    child->nice = caller->nice;
    child->cpu_mask = caller->cpu_mask;
    child->numa_policy = caller->numa_policy;
    child->userns = (opts & PROCESS_FORK_NEWUSER) ? 1u : parent->userns;
    if ((opts & PROCESS_FORK_NEWUSER) != 0u) {
        capability_set_fill(&child->linux_capabilities);
        child->uid_map.may_be_set = true;
        child->gid_map.may_be_set = true;
    }
    namespace_set_drop(&child->namespaces);
    child->namespaces = spaces;
    if (own_mounts != NULL) {
        mount_table_drop(child->mounts);
        child->mounts = own_mounts;
    }

    child->clear_child_tid = child_cleartid;
    memcpy(child->exe_path, parent->exe_path, sizeof(child->exe_path));
    memcpy(child->launch_argument, parent->launch_argument,
           sizeof(child->launch_argument));
    const process_t *named = process_memory_owner_locked(parent);
    if (named != NULL && named->command_line != NULL) {
        child->command_line = malloc(named->command_line_size);
        if (child->command_line != NULL) {
            memcpy(child->command_line, named->command_line, named->command_line_size);
            child->command_line_size = named->command_line_size;
        }
    }

    for (uint32_t i = 0; i < PROCESS_SIGNAL_MAX; ++i) {
        child->signal_handlers[i] = parent->signal_handlers[i];
        child->signal_flags[i] = parent->signal_flags[i];
        child->signal_sa_mask[i] = parent->signal_sa_mask[i];
        child->signal_restorer[i] = parent->signal_restorer[i];
    }
    child->altstack_sp = parent->altstack_sp;
    child->altstack_size = parent->altstack_size;
    child->altstack_flags = parent->altstack_flags;
    child->signal_mask = caller->signal_mask;
    signal_state_clear_locked(child);
    process_trace_child_locked(caller, child);

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    ipc_init_process_queue(child_pid);

    return child_pid;

fail_free_namespaces:
    namespace_set_drop(&spaces);
    mount_table_drop(own_mounts);
fail_free_space:

    shared_memory_cleanup_process(child_pid);
    filemap_release_pid(child_pid);
    syscall_socket_close_all_for_pid(child_pid);
    paging_destroy_process_space(child->cr3);
    child->cr3 = 0;
fail_free_kstack:
    free(child->kernel_stack_base);
    child->kernel_stack_base = NULL;
fail_free:
    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    reset_process_slot(child);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return -1;
}

int32_t process_execve(const char *path, const char *const *argv,
                       const char *const *envp)
{
    if (!path) return -14;

    char path_buf[256];
    uint64_t path_len = 0;
    if (process_user_cstring_length(path, sizeof(path_buf) - 1, &path_len) < 0) {
        return -14;
    }
    if (path_len == 0u) {
        return -2;
    }
    if (copy_from_user(path_buf, path, path_len + 1) != 0) {
        return -14;
    }

    if (strncmp(path_buf, "/proc/", 6) == 0) {
        char target[256];
        if (procfs_readlink(path_buf, target, sizeof(target)) == 0 &&
            target[0] == '/') {
            size_t tlen = strlen(target);
            if (tlen < sizeof(path_buf)) {
                memcpy(path_buf, target, tlen + 1u);
                path_len = tlen;
            }
        }
    }

    const int64_t located = linux_executable_path(path_buf, sizeof(path_buf));
    if (located < 0) {
        return (int32_t)located;
    }
    return process_execve_located(path_buf, argv, envp);
}

int32_t process_execve_located(const char *located_path, const char *const *argv,
                               const char *const *envp)
{
    char path_buf[256];
    uint64_t path_len = strlen(located_path);
    if (path_len >= sizeof(path_buf)) {
        return -36;
    }
    memcpy(path_buf, located_path, path_len + 1u);

    if (path_buf[0] != '/') {
        char cwd_buf[256];
        if (process_get_current_cwd(cwd_buf, sizeof(cwd_buf)) != 0) {
            return -36;
        }
        uint32_t cwd_len = (uint32_t)strlen(cwd_buf);
        while (cwd_len > 1u && cwd_buf[cwd_len - 1u] == '/') {
            cwd_buf[cwd_len - 1u] = '\0';
            --cwd_len;
        }
        if ((uint64_t)cwd_len + path_len + 2u > sizeof(path_buf)) {
            return -36;
        }
        memmove(path_buf + cwd_len + 1u, path_buf, path_len + 1u);
        memcpy(path_buf, cwd_buf, cwd_len);
        path_buf[cwd_len] = '/';
        path_len += (uint64_t)cwd_len + 1u;
    }

    vfs_canonicalize_path(path_buf);
    path_len = strlen(path_buf);

    uint64_t argc = 0;
    uint64_t envc = 0;
    uint64_t argv_strtotal = 0;
    uint64_t envp_strtotal = 0;

    if (count_user_string_array(argv, &argc, &argv_strtotal) < 0) {
        return -22;
    }
    if (count_user_string_array(envp, &envc, &envp_strtotal) < 0) {
        return -22;
    }

    (void)argv_strtotal;

    char strings_buf[EXECVE_STRTOTAL_MAX];
    uint64_t offsets[EXECVE_ARG_MAX];
    char *argv_ptrs[EXECVE_ARG_MAX];
    char *envp_ptrs[EXECVE_ARG_MAX];

    char shebang_line[256];

    memset(strings_buf, 0, sizeof(strings_buf));

    if (argc > 0) {
        if (copy_user_strings(argv, argc, strings_buf, sizeof(strings_buf), offsets) < 0) {
            return -14;
        }
        for (uint64_t i = 0; i < argc; ++i)
            argv_ptrs[i] = strings_buf + offsets[i];
    }

    if (envc > 0) {
        uint64_t argv_len = (argc > 0) ? (offsets[argc - 1] + strlen(argv_ptrs[argc - 1]) + 1) : 0;
        if (argv_len + envp_strtotal > sizeof(strings_buf))
            return -22;
        if (copy_user_strings(envp, envc, strings_buf + argv_len, sizeof(strings_buf) - argv_len, offsets) < 0)
            return -14;
        for (uint64_t i = 0; i < envc; ++i)
            envp_ptrs[i] = strings_buf + argv_len + offsets[i];
    }

    {
        vfs_file_t sb_file;
        memset(&sb_file, 0, sizeof(sb_file));
        if (!vfs_may(path_buf, VFS_MAY_EXECUTE)) {
            return -13;
        }
        if (syscall_file_ask_to_run(path_buf) != 0) {
            return (int32_t)OS_STATUS_NOT_PERMITTED;
        }
        if (vfs_find_file(path_buf, &sb_file)) {
            uint32_t want = sb_file.size < sizeof(shebang_line)
                                ? (uint32_t)sb_file.size
                                : (uint32_t)sizeof(shebang_line);
            bool is_script = want >= 2u &&
                vfs_read_at(&sb_file, 0u, (uint8_t *)shebang_line, want) &&
                shebang_line[0] == '#' && shebang_line[1] == '!';
            vfs_release_lookup(&sb_file);
            if (is_script) {

                uint32_t eol = 2u;
                while (eol < want && shebang_line[eol] != '\n' &&
                       shebang_line[eol] != '\0') {
                    ++eol;
                }
                if (eol >= sizeof(shebang_line)) {
                    eol = (uint32_t)sizeof(shebang_line) - 1u;
                }
                shebang_line[eol] = '\0';

                uint32_t p = 2u;
                while (shebang_line[p] == ' ' || shebang_line[p] == '\t') ++p;
                uint32_t interp_start = p;
                while (shebang_line[p] != '\0' && shebang_line[p] != ' ' &&
                       shebang_line[p] != '\t') {
                    ++p;
                }
                uint32_t interp_end = p;
                while (shebang_line[p] == ' ' || shebang_line[p] == '\t') ++p;
                uint32_t arg_start = p;
                uint32_t arg_end = (uint32_t)strlen(shebang_line);
                while (arg_end > arg_start &&
                       (shebang_line[arg_end - 1u] == ' ' ||
                        shebang_line[arg_end - 1u] == '\t' ||
                        shebang_line[arg_end - 1u] == '\r')) {
                    --arg_end;
                }
                shebang_line[interp_end] = '\0';
                int have_arg = (arg_end > arg_start);
                if (have_arg) {
                    shebang_line[arg_end] = '\0';
                }

                char *sb_interp = &shebang_line[interp_start];
                uint64_t il = strlen(sb_interp);
                uint64_t extra = 1u + (have_arg ? 1u : 0u);
                uint64_t orig_rest = (argc > 1u) ? (argc - 1u) : 0u;
                uint64_t new_argc = extra + 1u   + orig_rest;

                if (interp_end > interp_start && il < sizeof(path_buf) &&
                    new_argc <= EXECVE_ARG_MAX) {

                    uint64_t used = 0;
                    for (uint64_t i = 0; i < argc; ++i) {
                        uint64_t e = (uint64_t)(argv_ptrs[i] - strings_buf) +
                                     strlen(argv_ptrs[i]) + 1u;
                        if (e > used) used = e;
                    }
                    for (uint64_t i = 0; i < envc; ++i) {
                        uint64_t e = (uint64_t)(envp_ptrs[i] - strings_buf) +
                                     strlen(envp_ptrs[i]) + 1u;
                        if (e > used) used = e;
                    }

                    uint64_t spl = strlen(path_buf);
                    const char *sb_arg = have_arg ? &shebang_line[arg_start] : "";
                    uint64_t al = have_arg ? strlen(sb_arg) + 1u : 0u;
                    if (used + spl + 1u + il + 1u + al <= sizeof(strings_buf)) {
                        char *script_copy = strings_buf + used;
                        memcpy(script_copy, path_buf, spl + 1u);
                        char *interp_copy = script_copy + spl + 1u;
                        memcpy(interp_copy, sb_interp, il + 1u);
                        char *arg_copy = interp_copy + il + 1u;
                        if (have_arg) {
                            memcpy(arg_copy, sb_arg, al);
                        }

                        if (orig_rest > 0) {
                            memmove(&argv_ptrs[extra + 1u], &argv_ptrs[1],
                                    (size_t)orig_rest * sizeof(char *));
                        }
                        argv_ptrs[0] = interp_copy;
                        if (have_arg) {
                            argv_ptrs[1] = arg_copy;
                        }
                        argv_ptrs[extra] = script_copy;
                        argc = new_argc;

                        memcpy(path_buf, sb_interp, il + 1u);
                        const int64_t found = linux_executable_path(path_buf, sizeof(path_buf));
                        if (found < 0) {
                            return (int32_t)found;
                        }
                        if (syscall_file_ask_to_run(path_buf) != 0) {
                            return (int32_t)OS_STATUS_NOT_PERMITTED;
                        }
                        path_len = strlen(path_buf);
                    }
                }
            }
        }
    }

    char guest_path[256];
    guest_path[0] = '\0';
    {
        char tpath[TRANSLATOR_PATH_MAX];
        if (argc + 3u <= EXECVE_ARG_MAX &&
            process_foreign_translator(path_buf, tpath, sizeof(tpath), NULL)) {
            uint64_t used = 0;
            for (uint64_t k = 0; k < argc; ++k) {
                uint64_t e = (uint64_t)(argv_ptrs[k] - strings_buf) +
                             strlen(argv_ptrs[k]) + 1u;
                if (e > used) used = e;
            }
            for (uint64_t k = 0; k < envc; ++k) {
                uint64_t e = (uint64_t)(envp_ptrs[k] - strings_buf) +
                             strlen(envp_ptrs[k]) + 1u;
                if (e > used) used = e;
            }
            size_t tl = strlen(tpath);
            if (used + tl + 1u <= sizeof(strings_buf)) {
                char *tcopy = strings_buf + used;
                memcpy(tcopy, tpath, tl + 1u);
                memcpy(guest_path, path_buf, path_len + 1u);
                char *argv0 = argc > 0u ? argv_ptrs[0] : guest_path;
                uint64_t rest = argc > 1u ? argc - 1u : 0u;
                if (rest > 0u) {
                    memmove(&argv_ptrs[4], &argv_ptrs[1], (size_t)rest * sizeof(char *));
                }
                argv_ptrs[0] = tcopy;
                argv_ptrs[1] = (char *)"-0";
                argv_ptrs[2] = argv0;
                argv_ptrs[3] = guest_path;
                argc = rest + 4u;
                memcpy(path_buf, tpath, tl + 1u);
                path_len = tl;
            } else {

                serial_write_string("[app] exec: no room for the translator path, used=");
                serial_write_uint64(used);
                serial_write_string(" argc=");
                serial_write_uint64(argc);
                serial_write_string(" envc=");
                serial_write_uint64(envc);
                serial_write_string("\n");
                return -7;
            }
        }
    }

    {
        vfs_file_t probe;
        memset(&probe, 0, sizeof(probe));
        if (!vfs_find_file(path_buf, &probe)) {
            const int32_t directory = vfs_opendir(path_buf);
            if (directory < 0) {
                return -2;
            }
            (void)vfs_closedir(directory);
            return -13;
        }
        uint8_t magic[4];
        const bool is_program = probe.size >= sizeof(magic) &&
                                vfs_read_at(&probe, 0u, magic, sizeof(magic)) &&
                                magic[0] == 0x7Fu && magic[1] == 'E' && magic[2] == 'L' &&
                                magic[3] == 'F';
        vfs_release_lookup(&probe);
        if (!is_program) {
            return -8;
        }
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t pid = current_pid_get();
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    process_t *proc = process_memory_owner_locked(&g_processes[pid]);
    if (!proc || proc->state == PROCESS_STATE_UNUSED) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }

    int32_t proc_pid = (int32_t)(proc - g_processes);

    if (!lxfd_table_exists(proc_pid)) {
        syscall_file_close_cloexec_for_pid(proc_pid);
        process_timers_release(proc_pid, true);
    }
    shared_memory_cleanup_process(proc_pid);
    shared_file_unmapped();
    linux_sysv_shm_cleanup_process(proc_pid);

    for (uint32_t sig = 0; sig < PROCESS_SIGNAL_MAX; ++sig) {
        if (proc->signal_handlers[sig] > 1u) {
            proc->signal_handlers[sig] = 0u;
            proc->signal_flags[sig] = 0u;
            proc->signal_sa_mask[sig] = 0u;
            proc->signal_restorer[sig] = 0u;
        }
    }
    const process_t *caller = &g_processes[pid];
    const uint64_t kept_mask = caller->signal_mask_swapped != 0u ? caller->saved_signal_mask
                                                                 : caller->signal_mask;
    if (caller != proc) {
        proc->pending_signals |= caller->pending_signals & SIGNALS_WITHOUT_QUEUE;
    }
    proc->signal_mask_swapped = 0u;
    proc->suid = proc->uid;
    proc->sgid = proc->gid;
    proc->fsuid = proc->uid;
    proc->fsgid = proc->gid;
    capability_set_exec(&proc->linux_capabilities, proc->ruid, proc->uid);
    proc->altstack_sp = 0;
    proc->altstack_size = 0;
    proc->altstack_flags = 0;

    filemap_release_pid(proc_pid);

    uint64_t old_cr3 = proc->cr3;
    proc->cr3 = 0;
    proc->rseq_area = 0;
    proc->rseq_sig = 0;

    int exec_siblings = 0;
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        process_t *t = &g_processes[i];
        if (i != pid && i != proc_pid && t->is_thread &&
            t->memory_owner_pid == proc_pid &&
            t->state != PROCESS_STATE_UNUSED && t->state != PROCESS_STATE_DEAD) {
            t->state = PROCESS_STATE_DEAD;
            exec_siblings = 1;
        }
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    drm_kms_notify_process_exit(proc_pid);
    drm_client_notify_process_exit(proc_pid);

    int old_space_deferred = 0;
    if (exec_siblings) {
        const uint64_t wait_until = timer_monotonic_ns() + EXIT_SIBLING_WAIT_NS;
        int on_cpu;
        for (;;) {
            on_cpu = 0;
            irq_flags = irq_save_disable();
            spinlock_lock(&g_process_table_lock);
            for (int32_t i = 1; i < g_process_capacity && !on_cpu; ++i) {
                const process_t *t = &g_processes[i];
                on_cpu = i != pid && t->is_thread && t->memory_owner_pid == proc_pid &&
                         t->cr3 == old_cr3 && t->state == PROCESS_STATE_DEAD &&
                         process_scheduler_pid_in_use_on_any_cpu(i) != 0;
            }
            on_cpu = on_cpu || space_is_held(old_cr3);
            if (!on_cpu || timer_monotonic_ns() >= wait_until) {
                break;
            }
            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            hal_cpu_pause();
        }
        if (on_cpu) {

            deferred_space_add(old_cr3);
            old_space_deferred = 1;
        } else {

            for (int32_t i = 1; i < g_process_capacity; ++i) {
                process_t *t = &g_processes[i];
                if (i != pid && t->is_thread && t->memory_owner_pid == proc_pid &&
                    t->cr3 == old_cr3 && t->state == PROCESS_STATE_DEAD) {
                    t->cr3 = 0;
                    t->thread_stack_region_base = 0;
                    t->thread_stack_region_size = 0;
                }
            }
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
    }

    if (!old_space_deferred) {
        paging_destroy_process_space(old_cr3);
    }

    uint64_t new_cr3 = paging_create_process_space();
    if (!new_cr3) {

        serial_write_string("[app] exec failed: create_space\n");
        process_exit_current_with_status(127);
        return -1;
    }

    proc->cr3 = new_cr3;
    proc->user_code_base = USER_CODE_BASE;
    proc->user_code_limit = USER_CODE_LIMIT;
    proc->user_heap_base = USER_HEAP_BASE;
    proc->user_heap_cursor = USER_HEAP_BASE;
    proc->user_heap_limit = USER_HEAP_LIMIT;
    proc->user_stack_base = USER_STACK_BASE;
    proc->user_stack_top = USER_STACK_TOP - address_slide(proc, USER_STACK_SLIDE, PAGE_SIZE);
    proc->user_mmap_cursor = USER_MMAP_BASE + address_slide(proc, USER_MMAP_SLIDE, USER_MMAP_SLIDE_STEP);
    user_holes_clear(proc);

    proc->user_heap_guard_page = proc->user_heap_limit - PROCESS_GUARD_PAGE_SIZE;
    proc->user_heap_limit -= PROCESS_GUARD_PAGE_SIZE;
    uint64_t thread_reserve =
        (uint64_t)g_process_capacity * PROCESS_THREAD_STACK_REGION_SIZE;
    if (thread_reserve >= (proc->user_heap_limit - proc->user_heap_base)) {
        paging_destroy_process_space(new_cr3);
        proc->cr3 = 0;

        serial_write_string("[app] exec failed: thread_reserve\n");
        process_exit_current_with_status(127);
        return -1;
    }
    proc->user_heap_alloc_limit = proc->user_heap_limit - thread_reserve;

    if (USER_BRK_WINDOW_SIZE >=
        (proc->user_heap_alloc_limit - proc->user_heap_base)) {
        return -1;
    }
    proc->user_brk_limit  = proc->user_heap_alloc_limit;
    proc->user_heap_alloc_limit = proc->user_brk_limit - USER_BRK_WINDOW_SIZE;
    proc->user_brk_base   = proc->user_heap_alloc_limit +
                            address_slide(proc, USER_BRK_SLIDE, PAGE_SIZE);
    proc->user_brk_cursor = proc->user_brk_base;

    proc->user_stack_guard_page = proc->user_stack_base;
    proc->user_stack_base += PROCESS_GUARD_PAGE_SIZE;

    uint64_t initial_stack_base =
        proc->user_stack_top - PROCESS_INITIAL_USER_STACK_SIZE;
    if (initial_stack_base < proc->user_stack_base ||
        paging_map_user_range_alloc(proc->cr3, initial_stack_base,
                                     PROCESS_INITIAL_USER_STACK_SIZE,
                                     PAGE_RW | PAGE_USER) < 0) {
        paging_destroy_process_space(new_cr3);
        proc->cr3 = 0;

        serial_write_string("[app] exec failed: initial_stack\n");
        process_exit_current_with_status(127);
        return -1;
    }

    const char *shown_path = guest_path[0] != '\0' ? guest_path : path_buf;
    const char *name_ptr = shown_path;
    for (const char *p = shown_path; *p; ++p) {
        if (*p == '/' && *(p+1) != '\0') name_ptr = p + 1;
    }
    strncpy(proc->name, name_ptr, sizeof(proc->name) - 1);
    proc->name[sizeof(proc->name) - 1] = '\0';
    strncpy(proc->exe_path, shown_path, sizeof(proc->exe_path) - 1u);
    proc->exe_path[sizeof(proc->exe_path) - 1u] = '\0';

    user_allocs_clear(proc);

    elf_load_policy_t elf_policy = {
        .max_file_size = PROCESS_ELF_MAX_SIZE,
        .min_vaddr = USER_FOREIGN_BASE,
        .max_vaddr = USER_CODE_LIMIT,
    };
    elf_loaded_image_info_t image_info = {0};
    if (!elf_loader_load_from_path(proc->cr3, proc_pid, path_buf,
                                    &elf_policy, &image_info)) {
        filemap_release_pid(proc_pid);
        paging_destroy_process_space(new_cr3);
        proc->cr3 = 0;

        const char *why = elf_loader_last_error();
        serial_write_string("[app] exec failed: ");
        serial_write_string(why != NULL ? why : "elf_load");
        serial_write_string("\n");
        process_exit_current_with_status(127);
        return -1;
    }

    proc->abi_mode = image_info.abi_mode;
    proc->main_phdr_vaddr = image_info.phdr_vaddr;
    proc->main_phent = image_info.phent;
    proc->main_phnum = image_info.phnum;

    if (!PROCESS_ABI_IS_COMPAT32(proc->abi_mode)) {
        if (proc->compat_vm_map != NULL) {
            free(proc->compat_vm_map);
            proc->compat_vm_map = NULL;
        }
        memset(proc->compat_tls, 0, sizeof(proc->compat_tls));
        proc->compat_fs_sel = 0;
        proc->compat_gs_sel = 0;
    }
    if ((PROCESS_ABI_IS_COMPAT32(proc->abi_mode) &&
         process_apply_compat32_layout(proc, &image_info) < 0) ||
        (proc->abi_mode == PROCESS_ABI_LINUX_ARM64 &&
         process_map_sigpage(proc) < 0)) {
        filemap_release_pid(proc_pid);
        paging_destroy_process_space(new_cr3);
        proc->cr3 = 0;
        serial_write_string("[app] exec failed: abi_layout\n");
        process_exit_current_with_status(127);
        return -1;
    }
    if (!image_info.linux_abi) {

        uint32_t at = 0;
        for (uint32_t ai = 1; ai < (uint32_t)argc && argv_ptrs[ai] != NULL; ++ai) {
            const char *a = argv_ptrs[ai];
            if (ai > 1 && at + 1u < sizeof(proc->launch_argument)) {
                proc->launch_argument[at++] = ' ';
            }

            if (a[0] != '/' && a[0] != '-' && a[0] != '\0' &&
                strstr(a, "://") == NULL && proc->cwd[0] == '/') {
                const char *c = proc->cwd;
                while (*c != '\0' && at + 1u < sizeof(proc->launch_argument)) {
                    proc->launch_argument[at++] = *c++;
                }
                if (strcmp(a, ".") == 0) {
                    a += 1;
                } else {
                    if (at > 0 && proc->launch_argument[at - 1u] != '/' &&
                        at + 1u < sizeof(proc->launch_argument)) {
                        proc->launch_argument[at++] = '/';
                    }
                    if (a[0] == '.' && a[1] == '/') a += 2;
                }
            }
            while (*a != '\0' && at + 1u < sizeof(proc->launch_argument)) {
                proc->launch_argument[at++] = *a++;
            }
        }
        proc->launch_argument[at] = '\0';
    }
    foreign_launch_log_start((int32_t)(proc - g_processes),
                             guest_path[0] != '\0' ? "exec (translated)" : "exec",
                             shown_path, NULL, image_info.linux_abi);
    remember_command_line(proc, guest_path[0] != '\0', argc, (const char *const *)argv_ptrs);
    perf_events_exec(process_get_current_tid());

    if (initialize_elf_user_stack_ex(proc, &image_info, path_buf,
                                      argc, (const char *const *)argv_ptrs,
                                      envc, (const char *const *)envp_ptrs) < 0) {
        paging_destroy_process_space(new_cr3);
        proc->cr3 = 0;
        process_exit_current_with_status(127);
        return -1;
    }

    uint64_t kstack_saved = proc->saved_rsp;
    if (kstack_saved != 0) {
#if defined(__aarch64__)

        arm64_exception_frame_t *frame =
            (arm64_exception_frame_t *)(uintptr_t)kstack_saved;
        memset(frame->x, 0, sizeof(frame->x));
        frame->elr_el1 = image_info.entry;
        frame->sp_el0 = proc->saved_user_rsp;
        frame->spsr_el1 = 0;
#else
        uint64_t *kstack = (uint64_t *)(uintptr_t)kstack_saved;
        if (image_info.linux_abi) {

            for (uint32_t i = 0; i < SYSCALL_FRAME_QWORDS; ++i) {
                kstack[i] = 0;
            }
            kstack[SYSCALL_FRAME_R11] = PROCESS_RFLAGS_DEFAULT;
            proc->full_rcx = 0;
            proc->full_r11 = 0;
        }
        kstack[SYSCALL_FRAME_RCX] = image_info.entry;
#endif
    }

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (proc->state != PROCESS_STATE_INIT &&
        proc->state != PROCESS_STATE_READY &&
        proc->state != PROCESS_STATE_RUNNING) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        process_exit_current_with_status(127);
        return -1;
    }
    proc->entry = image_info.entry;
    proc->timeslice = g_timeslice_ticks;
    proc->state = PROCESS_STATE_READY;
    proc->user_stack_exchanged = 1;
    proc->ready_since_ns = process_perf_now_ns();
    for (uint32_t i = 0; i < PROCESS_SIGNAL_MAX; ++i) {
        proc->signal_handlers[i] = proc->signal_handlers[i] == 1u ? 1u : 0u;
        proc->signal_flags[i] = 0;
        proc->signal_sa_mask[i] = 0;
        proc->signal_restorer[i] = 0;
    }
    proc->altstack_sp = 0;
    proc->altstack_size = 0;
    proc->altstack_flags = 2u;
    proc->signal_mask = kept_mask;
    proc->fs_base = 0;
    proc->gs_base = 0;
    proc->undumpable = 0;
    if (pid == current_pid_get()) {
        wrmsr_fs_base(0u);
        wrmsr_kernel_gs_base(0u);
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    return 0;
}

int32_t process_copy_launch_argument_of(int32_t pid, char *out, uint32_t capacity)
{
    if (!out || capacity == 0u) return -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = is_valid_pid(pid) ? &g_processes[pid] : NULL;
    proc = process_memory_owner_locked(proc);
    if (!proc) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    uint32_t length = 0u;
    while (length + 1u < capacity &&
           proc->launch_argument[length] != '\0') {
        out[length] = proc->launch_argument[length];
        ++length;
    }
    out[length] = '\0';
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return (int32_t)length;
}

uint32_t process_copy_command_line_of(int32_t pid, char *out, uint32_t capacity)
{
    uint32_t size = 0u;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
                                 ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL && owner->command_line != NULL) {
        size = owner->command_line_size < capacity ? owner->command_line_size : capacity;
        memcpy(out, owner->command_line, size);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return size;
}

int32_t process_copy_exe_path_of(int32_t pid, char *out, uint32_t capacity)
{
    if (!out || capacity == 0u) return -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = is_valid_pid(pid) ? &g_processes[pid] : NULL;
    proc = process_memory_owner_locked(proc);
    if (!proc) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    uint32_t length = 0u;
    while (length + 1u < capacity && proc->exe_path[length] != '\0') {
        out[length] = proc->exe_path[length];
        ++length;
    }
    out[length] = '\0';
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return (int32_t)length;
}

int32_t process_debug_name_state_of(int32_t pid, char *out, uint32_t capacity)
{
    if (!out || capacity == 0u) return -1;
    out[0] = '\0';
    if (!is_valid_pid(pid)) return -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *proc = &g_processes[pid];
    int32_t state = (int32_t)proc->state;
    uint32_t length = 0u;
    while (length + 1u < capacity && proc->name[length] != '\0') {
        out[length] = proc->name[length];
        ++length;
    }
    out[length] = '\0';
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return state;
}

int32_t process_copy_launch_argument(char *out, uint32_t capacity)
{
    return process_copy_launch_argument_of(current_pid_get(), out, capacity);
}

int32_t process_copy_exe_path(char *out, uint32_t capacity)
{
    return process_copy_exe_path_of(current_pid_get(), out, capacity);
}

int64_t process_get_main_image_info(uint64_t *phdr_vaddr,
                                    uint64_t *phent,
                                    uint64_t *phnum)
{
    if (phdr_vaddr == NULL || phent == NULL || phnum == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    process_t *proc = is_valid_pid(current_pid_get()) ?
        &g_processes[current_pid_get()] : NULL;
    proc = process_memory_owner_locked(proc);
    if (proc == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return (int64_t)OS_STATUS_FAULT;
    }
    *phdr_vaddr = proc->main_phdr_vaddr;
    *phent = proc->main_phent;
    *phnum = proc->main_phnum;

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int32_t process_register_boot_process(const char *path, uint64_t *entry_out)
{    int32_t pid = process_spawn_user_elf(path);
    if (pid < 0) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = &g_processes[pid];
    proc->state = PROCESS_STATE_RUNNING;
    current_pid_set(pid);
    proc->timeslice = g_timeslice_ticks;
    proc->ready_since_ns = 0u;
    proc->last_scheduled_ns = process_perf_now_ns();
    process_scheduler_consume_reschedule();
    if (entry_out) {
        *entry_out = proc->entry;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    return pid;
}

int32_t process_register_boot_process_from_memory(const void *data, uint64_t size, uint64_t *entry_out)
{
    if (!data || size == 0) return -1;

    int32_t pid = process_create_user_internal(USER_CODE_BASE, 0, 0, 0, 0, 0);
    if (pid < 0) {
        return -1;
    }

    process_t *proc = &g_processes[pid];
    strncpy(proc->name, OS_CONFIG_USERLAND_INIT_NAME, sizeof(proc->name) - 1);
    proc->name[sizeof(proc->name) - 1] = '\0';

    elf_load_policy_t policy = {
        .max_file_size = PROCESS_ELF_MAX_SIZE,
        .min_vaddr = USER_CODE_BASE,
        .max_vaddr = USER_CODE_LIMIT,
    };
    elf_loaded_image_info_t image_info = {0};

    if (!elf_loader_load_from_memory(proc->cr3, data, size, &policy, &image_info)) {
        ipc_cleanup_process_queue(pid);
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    proc->main_phdr_vaddr = image_info.phdr_vaddr;
    proc->main_phent = image_info.phent;
    proc->main_phnum = image_info.phnum;

    if (initialize_elf_user_stack(proc, &image_info,
                                 OS_CONFIG_USERLAND_INIT_PATH) < 0) {
        ipc_cleanup_process_queue(pid);
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        release_process_resources(proc);
        reset_process_slot(proc);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();

#if defined(__aarch64__)
    arm64_exception_frame_t *frame =
        (arm64_exception_frame_t *)(uintptr_t)proc->saved_rsp;
    frame->elr_el1 = image_info.entry;
    frame->sp_el0 = proc->saved_user_rsp;
#else
    uint64_t *kstack = (uint64_t *)(uintptr_t)proc->saved_rsp;
    kstack[SYSCALL_FRAME_RCX] = image_info.entry;
#endif

    spinlock_lock(&g_process_table_lock);
    proc->state = PROCESS_STATE_RUNNING;
    current_pid_set(pid);
    proc->timeslice = g_timeslice_ticks;
    proc->ready_since_ns = 0u;
    proc->last_scheduled_ns = process_perf_now_ns();
    process_scheduler_consume_reschedule();
    if (entry_out) {
        *entry_out = image_info.entry;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    return pid;
}

static int process_group_has_living_member_locked(int32_t leader_pid);

static void process_teardown(int32_t pid_to_exit);

void process_exit_current(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }

    process_t *current = &g_processes[current_pid_get()];
    process_t *owner = process_memory_owner_locked(current);
    if (owner == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }
    int32_t pid_to_exit = (int32_t)(owner - g_processes);

    if (owner->state == PROCESS_STATE_ZOMBIE) {
        if (current != owner) {
            current->state = PROCESS_STATE_DEAD;
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }

    owner->state = PROCESS_STATE_ZOMBIE;

    int32_t self_pid = current_pid_get();
    process_mark_threads_dead_locked(pid_to_exit, self_pid);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    const uint64_t wait_until = timer_monotonic_ns() + EXIT_SIBLING_WAIT_NS;
    for (;;) {
        bool sibling_on_cpu = false;
        irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        for (int32_t i = 1; i < g_process_capacity && !sibling_on_cpu; ++i) {
            const process_t *t = &g_processes[i];
            if (i == self_pid || t->state == PROCESS_STATE_UNUSED) {
                continue;
            }
            if (i != pid_to_exit &&
                !(t->is_thread && t->memory_owner_pid == pid_to_exit)) {
                continue;
            }
            sibling_on_cpu = process_scheduler_pid_in_use_on_any_cpu(i) != 0;
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        if (!sibling_on_cpu || timer_monotonic_ns() >= wait_until) {
            break;
        }
        hal_cpu_pause();
    }

    process_teardown(pid_to_exit);
}

static void process_teardown(int32_t pid_to_exit)
{
    uint64_t irq_flags;
    process_t *owner = &g_processes[pid_to_exit];
    int32_t exit_status_log = owner->exit_status;
    uint8_t abi_mode_log = PROCESS_ABI_IS_LINUX(owner->abi_mode) ? 1u : 0u;

    foreign_launch_log_exit(pid_to_exit, exit_status_log, abi_mode_log);
    if (owner->core_thread != 0) {
        owner->exit_left_core =
            linux_core_write(pid_to_exit, owner->core_thread,
                             owner->limits.value[PROCESS_LIMIT_CORE].soft) ? 1u : 0u;
        owner->core_thread = 0;
    }

    perf_events_exit(process_get_current_tid());
    perf_events_exit(pid_to_exit);

    uint32_t closed_fds = 0;
    uint32_t closed_dirs = 0;
    syscall_file_close_all_for_pid(pid_to_exit, &closed_fds, &closed_dirs);
    process_timers_release(pid_to_exit, false);
    syscall_socket_close_all_for_pid(pid_to_exit);
    unix_socket_close_all_for_pid(pid_to_exit);
    if (g_exit_hook != NULL) {
        g_exit_hook(pid_to_exit, -1);
    }
    shared_memory_cleanup_process(pid_to_exit);
    shared_file_unmapped();
    linux_sysv_shm_cleanup_process(pid_to_exit);
    drm_kms_notify_process_exit(pid_to_exit);
    drm_client_notify_process_exit(pid_to_exit);
    filemap_release_pid(pid_to_exit);

    pty_forget_process(pid_to_exit);

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    g_processes[pid_to_exit].state = PROCESS_STATE_ZOMBIE;
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        if (g_processes[i].is_thread &&
            g_processes[i].memory_owner_pid == pid_to_exit &&
            g_processes[i].state != PROCESS_STATE_UNUSED) {
            g_processes[i].state = PROCESS_STATE_DEAD;
        }
    }

    if (current_pid_get() == pid_to_exit) {
        process_scheduler_release_stale_pid(pid_to_exit);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    pnp_notifications_cleanup_process(pid_to_exit);
    ipc_cleanup_process_queue(pid_to_exit);
    desktop_forget(pid_to_exit);

    extern void linux_compat_mshared_release_pid(int32_t pid);
    linux_compat_mshared_release_pid(pid_to_exit);

    for (;;) {
        int32_t victims[32];
        uint8_t sigs[32];
        uint32_t nv = 0;
        irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        for (int32_t i = 1; i < g_process_capacity && nv < 32u; ++i) {
            process_t *c = &g_processes[i];
            if (!c->is_thread && c->parent_pid == pid_to_exit && c->pdeath_signal != 0u &&
                c->state != PROCESS_STATE_UNUSED && c->state != PROCESS_STATE_DEAD &&
                c->state != PROCESS_STATE_ZOMBIE) {
                victims[nv] = i;
                sigs[nv] = c->pdeath_signal;
                c->pdeath_signal = 0;
                ++nv;
            }
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        for (uint32_t k = 0; k < nv; ++k) {
            (void)process_signal_deliver_group(victims[k], sigs[k]);
        }
        if (nv < 32u) {
            break;
        }
    }

#if PAGING_TRACKS_ACTIVE_SPACE

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const uint64_t dead_cr3 = g_processes[pid_to_exit].cr3;
    if (dead_cr3 != 0u && g_processes[pid_to_exit].state == PROCESS_STATE_ZOMBIE) {
        for (int32_t i = 1; i < g_process_capacity; ++i) {
            process_t *p = &g_processes[i];
            if ((i == pid_to_exit || (p->is_thread && p->memory_owner_pid == pid_to_exit)) &&
                p->cr3 == dead_cr3) {
                p->cr3 = 0u;
                p->thread_stack_region_base = 0u;
                p->thread_stack_region_size = 0u;
            }
        }
        deferred_space_add(dead_cr3);
        deferred_space_drain();
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
#endif

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_trace_tracer_ended_locked(pid_to_exit);
    g_processes[pid_to_exit].teardown_pending = 0u;
    g_processes[pid_to_exit].ended = 1u;
    process_trace_tell_end_locked(&g_processes[pid_to_exit]);
    process_notify_parent_sigchld_locked(&g_processes[pid_to_exit]);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    poll_wait_notify();
}

int process_set_pdeath_signal(int32_t signum)
{
    if (signum < 0 || signum >= (int32_t)PROCESS_SIGNAL_MAX) {
        return -1;
    }
    int rc = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *owner = process_memory_owner_locked(&g_processes[current_pid_get()]);
        if (owner != NULL) {
            owner->pdeath_signal = (uint8_t)signum;
            rc = 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

int32_t process_get_pdeath_signal(void)
{
    int32_t sig = 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *owner = process_memory_owner_locked(&g_processes[current_pid_get()]);
        if (owner != NULL) {
            sig = owner->pdeath_signal;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return sig;
}

void process_run_pending_teardowns(void)
{
    while (__atomic_load_n(&g_teardown_pending, __ATOMIC_ACQUIRE) != 0u) {
        int32_t victim = -1;
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        for (int32_t i = 1; i < g_process_capacity; ++i) {
            process_t *p = &g_processes[i];
            if (p->teardown_pending == TEARDOWN_QUEUED && !p->is_thread &&
                !process_group_on_cpu_locked(i)) {
                p->teardown_pending = TEARDOWN_RUNNING;
                victim = i;
                break;
            }
        }
        if (victim >= 0) {
            __atomic_fetch_sub(&g_teardown_pending, 1u, __ATOMIC_ACQ_REL);
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        if (victim < 0) {
            return;
        }
        process_teardown(victim);
    }
}

void process_exit_current_signaled(int32_t signum)
{

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *owner =
            process_memory_owner_locked(&g_processes[current_pid_get()]);

        if (owner != NULL && owner->state != PROCESS_STATE_ZOMBIE) {
            owner->exit_status = 128 + signum;
            owner->exit_by_signal = 1u;
            owner->exit_term_signal = (uint8_t)signum;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    process_exit_current();
}

void process_exit_current_with_status(int32_t exit_status)
{

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *owner =
            process_memory_owner_locked(&g_processes[current_pid_get()]);

        if (owner != NULL && owner->state != PROCESS_STATE_ZOMBIE) {
            owner->exit_status = exit_status;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    process_exit_current();
}

static void process_robust_handle_entry_current(uint64_t entry,
                                                int64_t futex_offset,
                                                int32_t tid)
{
    if (entry == 0u) {
        return;
    }
    uint64_t uaddr = entry + (uint64_t)futex_offset;
    uint32_t word = 0;
    if (copy_from_user(&word, (const void *)(uintptr_t)uaddr,
                       sizeof(word)) != 0u) {
        return;
    }
    if ((int32_t)(word & 0x3FFFFFFFu) != tid) {
        return;
    }
    uint32_t newword = (word & 0x80000000u) | 0x40000000u;
    if (copy_to_user((void *)(uintptr_t)uaddr, &newword, sizeof(newword)) != 0u) {
        return;
    }
    if ((word & 0x80000000u) != 0u) {
        (void)syscall_futex(uaddr, 1u  , 1u, 0u, 0u, 0u);
    }
}

static void process_run_robust_list_current(uint64_t head_ptr, int32_t tid)
{
    if (head_ptr == 0u) {
        return;
    }

    uint64_t next = 0u;
    uint64_t pending = 0u;
    int64_t futex_offset = 0;
    if (copy_from_user(&next, (const void *)(uintptr_t)head_ptr,
                       sizeof(next)) != 0u ||
        copy_from_user(&futex_offset,
                       (const void *)(uintptr_t)(head_ptr + 8u),
                       sizeof(futex_offset)) != 0u ||
        copy_from_user(&pending,
                       (const void *)(uintptr_t)(head_ptr + 16u),
                       sizeof(pending)) != 0u) {
        return;
    }

    uint32_t limit = 2048u;
    uint64_t entry = next;
    while (entry != head_ptr && entry != 0u && limit-- != 0u) {
        if (entry != pending) {
            process_robust_handle_entry_current(entry, futex_offset, tid);
        }
        uint64_t chain = 0u;
        if (copy_from_user(&chain, (const void *)(uintptr_t)entry,
                           sizeof(chain)) != 0u) {
            break;
        }
        entry = chain;
    }
    if (pending != 0u) {
        process_robust_handle_entry_current(pending, futex_offset, tid);
    }
}

void process_retire_current_thread(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t tid = current_pid_get();
    if (is_valid_pid(tid) && g_processes[tid].is_thread) {
        uint8_t st = g_processes[tid].state;
        if (st == PROCESS_STATE_RUNNING || st == PROCESS_STATE_READY ||
            st == PROCESS_STATE_BLOCKED) {
            g_processes[tid].state = PROCESS_STATE_DEAD;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

void process_thread_exit_current(int32_t exit_status)
{
    perf_events_exit(process_get_current_tid());
    uint64_t clear_child_tid = 0;
    uint64_t robust_head = 0;
    int32_t group_leader = -1;
    bool watched = false;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t tid = current_pid_get();
    if (is_valid_pid(tid) && g_processes[tid].is_thread) {
        process_t *thread = &g_processes[tid];
        watched = thread->handle != PROCESS_HANDLE_NONE;
        process_t *owner = process_memory_owner_locked(thread);
        if (owner != NULL) {
            group_leader = (int32_t)(owner - g_processes);
        }
        clear_child_tid = thread->clear_child_tid;
        thread->clear_child_tid = 0;
        robust_head = thread->robust_list_head;
        thread->robust_list_head = 0;
        thread->robust_list_length = 0;
        thread->exit_status = exit_status;
        thread->state = thread->thread_detached ?
                        PROCESS_STATE_DEAD : PROCESS_STATE_ZOMBIE;
        process_trace_tell_end_locked(thread);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (watched) {
        poll_wait_notify();
    }

    if (robust_head != 0u && is_valid_pid(tid)) {

        process_run_robust_list_current(robust_head,
                                        process_pid_as_seen_by_current(tid));
    }

    if (clear_child_tid != 0u) {
        uint32_t zero = 0;
        if (copy_to_user((void *)(uintptr_t)clear_child_tid,
                         &zero, sizeof(zero)) == 0u) {
            (void)syscall_futex(clear_child_tid, 1u, 1u, 0u, 0u, 0u);
        }
    }

    if (group_leader >= 0 &&
        !process_group_has_living_member_locked(group_leader)) {
        process_exit_current();
    }
}

static int process_group_has_living_member_locked(int32_t leader_pid)
{
    if (!is_valid_pid(leader_pid)) {
        return 0;
    }
    process_t *leader = &g_processes[leader_pid];
    if (leader->state != PROCESS_STATE_UNUSED &&
        leader->state != PROCESS_STATE_DEAD &&
        leader->state != PROCESS_STATE_ZOMBIE) {
        return 1;
    }
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        process_t *thread = &g_processes[i];
        if (thread->is_thread && !thread->is_worker &&
            thread->memory_owner_pid == leader_pid &&
            thread->state != PROCESS_STATE_UNUSED &&
            thread->state != PROCESS_STATE_DEAD &&
            thread->state != PROCESS_STATE_ZOMBIE) {
            return 1;
        }
    }
    return 0;
}

int32_t process_get_current_pid(void)
{
    int32_t cur = current_pid_get();
    if (!is_valid_pid(cur)) {
        return -1;
    }
    process_t *owner = process_memory_owner_locked(&g_processes[cur]);
    return owner != NULL ? (int32_t)(owner - g_processes) : -1;
}

int32_t process_get_current_tid(void)
{

    int32_t tid = current_pid_get();
    return is_valid_pid(tid) ? tid : -1;
}

int process_thread_join(int32_t tid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t current_tid = current_pid_get();
    if (!is_valid_pid(current_tid) || !is_valid_pid(tid) ||
        tid == current_tid || !g_processes[tid].is_thread) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -22;
    }

    process_t *current_owner =
        process_memory_owner_locked(&g_processes[current_tid]);
    process_t *thread = &g_processes[tid];
    if (current_owner == NULL ||
        thread->memory_owner_pid != (int32_t)(current_owner - g_processes) ||
        thread->thread_detached) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    if (thread->state != PROCESS_STATE_ZOMBIE) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -11;
    }
    if (process_scheduler_pid_in_use_on_any_cpu(tid)) {
        thread->state = PROCESS_STATE_DEAD;
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }

    release_thread_resources(thread, 1);
    reset_process_slot(thread);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int process_thread_detach(int32_t tid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t current_tid = current_pid_get();
    if (!is_valid_pid(current_tid) || !is_valid_pid(tid) ||
        !g_processes[tid].is_thread) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }

    process_t *current_owner =
        process_memory_owner_locked(&g_processes[current_tid]);
    process_t *thread = &g_processes[tid];
    if (current_owner == NULL ||
        thread->memory_owner_pid != (int32_t)(current_owner - g_processes) ||
        thread->thread_detached) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -22;
    }

    thread->thread_detached = 1;
    if (thread->state == PROCESS_STATE_ZOMBIE) {
        thread->state = PROCESS_STATE_DEAD;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

uint64_t process_get_current_saved_rsp(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }
    uint64_t saved_rsp = g_processes[current_pid_get()].saved_rsp;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return saved_rsp;
}

uint64_t process_get_current_user_rsp(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }
    uint64_t rsp = g_processes[current_pid_get()].saved_user_rsp;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rsp;
}

uint64_t process_get_current_cr3(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return paging_get_kernel_cr3();
    }
    uint64_t cr3 = g_processes[current_pid_get()].cr3;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return cr3;
}

const char *process_get_current_name_str(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return "none";
    }
    const char *name = g_processes[current_pid_get()].name;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return name;
}

uint64_t process_get_current_kernel_stack_base(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }
    uint64_t base = (uint64_t)(uintptr_t)
        g_processes[current_pid_get()].kernel_stack_base;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return base;
}

void process_debug_dump_current(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t pid = current_pid_get();
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }
    process_t *proc = &g_processes[pid];
    extern void serial_write_uint64(uint64_t value);
    extern void serial_write_string(const char *str);
    serial_write_string("[PFDBG] pid=");
    serial_write_uint64((uint64_t)(uint32_t)pid);
    serial_write_string(" name=");
    serial_write_string(proc->name);
    serial_write_string(" is_thread=");
    serial_write_uint64((uint64_t)proc->is_thread);
    serial_write_string(" owner=");
    serial_write_uint64((uint64_t)(uint32_t)proc->memory_owner_pid);
    serial_write_string(" saved_rsp=");
    serial_write_uint64(proc->saved_rsp);
    serial_write_string(" saved_user_rsp=");
    serial_write_uint64(proc->saved_user_rsp);
    serial_write_string(" stack_top=");
    serial_write_uint64(proc->user_stack_top);
    serial_write_string(" heap_limit=");
    serial_write_uint64(proc->user_heap_limit);
    if (proc->saved_rsp != 0u) {
        const uint64_t *kf = (const uint64_t *)(uintptr_t)proc->saved_rsp;
        serial_write_string(" kf_rcx=");
        serial_write_string(" ");
        serial_write_uint64(kf[SYSCALL_FRAME_RCX]);
        serial_write_string(" kf_r11=");
        serial_write_uint64(kf[SYSCALL_FRAME_R11]);
        serial_write_string(" kf_rax=");
        serial_write_uint64(kf[SYSCALL_FRAME_RAX]);
    }
    serial_write_string("\n");
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

void process_debug_dump_slot_no_lock(int32_t pid)
{
    extern void serial_write_string(const char *str);
    extern void serial_write_uint64(uint64_t value);
    if (!is_valid_pid(pid)) {
        return;
    }
    process_t *proc = &g_processes[pid];
    serial_write_string("[SLOT] pid=");
    serial_write_uint64((uint64_t)(uint32_t)pid);
    serial_write_string(" name=");
    serial_write_string(proc->name);
    serial_write_string(" is_thread=");
    serial_write_uint64((uint64_t)proc->is_thread);
    serial_write_string(" owner=");
    serial_write_uint64((uint64_t)(uint32_t)proc->memory_owner_pid);
    serial_write_string(" parent=");
    serial_write_uint64((uint64_t)(uint32_t)proc->parent_pid);
    serial_write_string(" state=");
    serial_write_uint64((uint64_t)(uint32_t)proc->state);
    serial_write_string(" saved_rsp=");
    serial_write_uint64(proc->saved_rsp);
    serial_write_string(" saved_user_rsp=");
    serial_write_uint64(proc->saved_user_rsp);
    serial_write_string(" kstack_base=");
    serial_write_uint64((uint64_t)(uintptr_t)proc->kernel_stack_base);
    serial_write_string(" kstack_top=");
    serial_write_uint64(proc->kernel_stack_top);
    serial_write_string(" cr3=");
    serial_write_uint64(proc->cr3);
    serial_write_string("\n");
}

void process_debug_dump_pid(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }
    process_t *proc = &g_processes[pid];
    extern void serial_write_uint64(uint64_t value);
    extern void serial_write_string(const char *str);
    serial_write_string("[PFDBG] pid=");
    serial_write_uint64((uint64_t)(uint32_t)pid);
    serial_write_string(" name=");
    serial_write_string(proc->name);
    serial_write_string(" is_thread=");
    serial_write_uint64((uint64_t)proc->is_thread);
    serial_write_string(" owner=");
    serial_write_uint64((uint64_t)(uint32_t)proc->memory_owner_pid);
    serial_write_string(" state=");
    serial_write_uint64((uint64_t)(uint32_t)proc->state);
    serial_write_string(" saved_rsp=");
    serial_write_uint64(proc->saved_rsp);
    serial_write_string(" saved_user_rsp=");
    serial_write_uint64(proc->saved_user_rsp);
    serial_write_string(" stack_top=");
    serial_write_uint64(proc->user_stack_top);
    serial_write_string(" heap_limit=");
    serial_write_uint64(proc->user_heap_limit);
    if (proc->saved_rsp != 0u) {
        const uint64_t *kf = (const uint64_t *)(uintptr_t)proc->saved_rsp;
        serial_write_string(" kf_rcx=");
        serial_write_string(" ");
        serial_write_uint64(kf[SYSCALL_FRAME_RCX]);
        serial_write_string(" kf_r11=");
        serial_write_uint64(kf[SYSCALL_FRAME_R11]);
        serial_write_string(" kf_rax=");
        serial_write_uint64(kf[SYSCALL_FRAME_RAX]);
        serial_write_string(" kf_rdi=");
        serial_write_uint64(kf[SYSCALL_FRAME_RDI]);
        serial_write_string(" kf_rsi=");
        serial_write_uint64(kf[SYSCALL_FRAME_RSI]);
        serial_write_string(" kf_rdx=");
        serial_write_uint64(kf[SYSCALL_FRAME_RDX]);
        serial_write_string(" kf_r8=");
        serial_write_uint64(kf[SYSCALL_FRAME_R8]);
    }
    serial_write_string("\n");
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

static int process_is_dead(const process_t *proc)
{
    return proc->state == PROCESS_STATE_ZOMBIE ||
           proc->state == PROCESS_STATE_DEAD;
}

static int process_signal_picked_locked(int32_t pid)
{
    const int32_t was = current_pid_get();
    current_pid_set(pid);
    process_deliver_pending_signals_locked(&g_processes[pid]);
    current_pid_set(was);
    return !process_is_dead(&g_processes[pid]) && g_processes[pid].stopped == 0u;
}

static int32_t process_pick_next_locked(void)
{
    for (;;) {
        int32_t pid = process_scheduler_pick_next(g_processes,
                                                  g_process_capacity,
                                                  current_pid_get());
        if (pid < 0) {
            return -1;
        }
        if (process_signal_picked_locked(pid)) {
            return pid;
        }
    }
}

static void process_leave_dead_current(void);
static void process_vacate_if_misplaced_locked(void);

static uint64_t process_unpark_locked(process_t *proc)
{
    const uint64_t stack = proc->parked_stack;
    proc->parked_stack = 0u;
    return stack;
}

static void process_resume_parked(uint64_t stack)
{
    if (stack != 0u) {
        arch_ops_get()->resume_context(stack);
    }
}

uint64_t process_schedule_on_syscall(uint64_t current_saved_rsp,
                                     uint64_t current_user_rsp,
                                     int request_switch,
                                     uint64_t *next_user_rsp_out)
{
    if (next_user_rsp_out != NULL) {
        *next_user_rsp_out = current_user_rsp;
    }

    process_release_parked_stack();

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_scheduler_clear_leaving_pid();
    uint64_t now_ns = process_perf_now_ns();
    int do_switch = (request_switch & PROCESS_SCHEDULE_REQUEST_SWITCH) != 0;
    int involuntary = (request_switch & PROCESS_SCHEDULE_REQUEST_INVOLUNTARY) != 0;

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return current_saved_rsp;
    }

    process_t *current = &g_processes[current_pid_get()];
    if (do_switch) {
        process_perf_account_runtime_locked(current, now_ns);
    }
    if (current->state == PROCESS_STATE_RUNNING ||
        current->state == PROCESS_STATE_READY ||
        current->state == PROCESS_STATE_BLOCKED) {
        uint8_t original_state = current->state;
        save_syscall_frame_to_process(current, current_saved_rsp);
        if (current_user_rsp != 0 && current->user_stack_exchanged == 0) {
            current->saved_user_rsp = current_user_rsp;
        }
        current->user_stack_exchanged = 0;
        process_fpu_save(current->fpu_state);

        current->fs_base = rdmsr_fs_base();
        current->gs_base = rdmsr_kernel_gs_base();
#if defined(__x86_64__)
        compat32_capture_selectors(current);
#endif

        if (do_switch && original_state != PROCESS_STATE_BLOCKED) {
            current->state = PROCESS_STATE_READY;
            process_perf_mark_ready_locked(current, now_ns);
        } else if (original_state == PROCESS_STATE_BLOCKED &&
                   signal_waits_for_delivery_locked(current)) {
            (void)process_wake_locked(current);
        }
    }

    if (!do_switch &&
        scheduler_pid_held_for_fork(g_processes, g_process_capacity,
                                    current_pid_get())) {
        do_switch = 1;
        if (current->state == PROCESS_STATE_RUNNING) {
            current->state = PROCESS_STATE_READY;
            process_perf_mark_ready_locked(current, now_ns);
        }
    }

    if (!do_switch &&
        (current->state == PROCESS_STATE_RUNNING ||
         current->state == PROCESS_STATE_READY)) {
        process_deliver_pending_signals_locked(current);
        if (current->state != PROCESS_STATE_ZOMBIE && current->stopped != 0u) {
            current->state = PROCESS_STATE_READY;
            process_perf_mark_ready_locked(current, now_ns);
        } else if (current->state != PROCESS_STATE_ZOMBIE) {
            uint64_t return_saved_rsp = current->saved_rsp;
            uint64_t return_user_rsp = current->saved_user_rsp;
            current->state = PROCESS_STATE_RUNNING;

            process_fpu_restore(current->fpu_state);
            activate_process_context(current);

            spinlock_unlock(&g_process_table_lock);
            rseq_store_cpu(current);
            irq_restore(irq_flags);

            if (next_user_rsp_out != NULL) {
                *next_user_rsp_out = return_user_rsp;
            }
            return return_saved_rsp;
        }

        process_perf_account_runtime_locked(current, now_ns);
    }

    process_detach_dead_current_locked();

    const int32_t ran_pid = current_pid_get();
    int32_t next_pid = process_pick_next_locked();
    const bool rests = next_pid < 0;
    if (perf_events_watching() && next_pid != ran_pid) {
        perf_events_task_leave(ran_pid, next_pid, involuntary);
    }

    while (next_pid < 0) {

        process_detach_dead_current_locked();
        process_vacate_if_misplaced_locked();
        process_scheduler_idle_enter();
        spinlock_unlock(&g_process_table_lock);
        uint64_t idle_start_ns = timer_monotonic_ns();
        process_scheduler_idle_wait();
        process_scheduler_add_idle_ns(timer_monotonic_ns() - idle_start_ns);
        hal_cpu_disable_interrupts();
        spinlock_lock(&g_process_table_lock);

        now_ns = process_perf_now_ns();
        process_wake_sleepers_locked(now_ns);
        next_pid = process_pick_next_locked();
    }

    int32_t old_pid = current_pid_get();
    if (next_pid >= 0 && next_pid != old_pid && old_pid >= 0) {
        process_scheduler_set_leaving_pid(old_pid);
    }

    current_pid_set(next_pid);
    process_t *next = &g_processes[current_pid_get()];
    process_perf_prepare_run_locked(next, now_ns, involuntary);
    if (perf_events_watching() && (rests || next_pid != ran_pid)) {
        perf_events_task_enter(next_pid, ran_pid);
    }
    process_scheduler_prepare_run(next);

    uint64_t next_saved_rsp = next->saved_rsp;
    const uint64_t parked = process_unpark_locked(next);
    uint64_t next_user_rsp = next->saved_user_rsp;

    process_fpu_restore(next->fpu_state);
    activate_process_context(next);

    spinlock_unlock(&g_process_table_lock);
    rseq_store_cpu(next);
    irq_restore(irq_flags);

    process_resume_parked(parked);
    if (next_user_rsp_out != NULL) {
        *next_user_rsp_out = next_user_rsp;
    }
    return next_saved_rsp;
}

uint64_t process_schedule_after_exit(uint64_t *next_user_rsp_out)
{
    if (next_user_rsp_out != NULL) {
        *next_user_rsp_out = 0;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_scheduler_clear_leaving_pid();
    uint64_t now_ns = process_perf_now_ns();

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        halt_forever();
    }

    process_perf_account_runtime_locked(&g_processes[current_pid_get()], now_ns);

    int32_t next_pid = process_pick_next_locked();
    if (next_pid < 0) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        halt_forever();
    }

    int32_t old_pid = current_pid_get();
    if (next_pid >= 0 && next_pid != old_pid && old_pid >= 0) {
        process_scheduler_set_leaving_pid(old_pid);
    }

    note_switch(old_pid, next_pid, false);
    current_pid_set(next_pid);
    process_t *next = &g_processes[current_pid_get()];
    process_perf_prepare_run_locked(next, now_ns, 0);
    process_scheduler_prepare_run(next);

    uint64_t next_saved_rsp = next->saved_rsp;
    const uint64_t parked = process_unpark_locked(next);
    uint64_t next_user_rsp = next->saved_user_rsp;
    process_fpu_restore(next->fpu_state);
    activate_process_context(next);
    spinlock_unlock(&g_process_table_lock);
    rseq_store_cpu(next);
    irq_restore(irq_flags);

    process_resume_parked(parked);
    if (next_user_rsp_out != NULL) {
        *next_user_rsp_out = next_user_rsp;
    }
    return next_saved_rsp;
}

void process_on_timer_tick(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_wake_sleepers_locked(process_perf_now_ns());
    process_scheduler_on_tick(g_processes, g_process_capacity);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    process_timers_tick(process_perf_now_ns());
}

static uint64_t task_cpu_ns(const process_t *proc, uint64_t now_ns)
{
    const uint64_t since = __atomic_load_n(&proc->last_scheduled_ns, __ATOMIC_RELAXED);
    const uint64_t before = __atomic_load_n(&proc->runtime_ns, __ATOMIC_RELAXED);
    return before + (proc->state == PROCESS_STATE_RUNNING && since != 0u && now_ns > since
                         ? now_ns - since : 0u);
}

uint64_t process_thread_cpu_ns(int32_t tid)
{
    return is_valid_pid(tid) ? task_cpu_ns(&g_processes[tid], process_perf_now_ns()) : 0u;
}

uint64_t process_swapped_pages(int32_t pid)
{
    uint64_t count = 0;
    swap_stats_t swap;
    swap_get_stats(&swap);
    if (swap.used_pages == 0u) {
        return 0u;
    }
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(pid) && g_processes[pid].state != PROCESS_STATE_ZOMBIE) {
        count = paging_count_swapped_pages(g_processes[pid].cr3);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
    return count;
}

uint64_t process_children_cpu_ns(int32_t pid)
{
    return is_valid_pid(pid) ? __atomic_load_n(&g_processes[pid].children_ns, __ATOMIC_RELAXED)
                             : 0u;
}

uint64_t process_group_cpu_ns(int32_t pid)
{
    if (!is_valid_pid(pid)) {
        return 0u;
    }
    const uint64_t now_ns = process_perf_now_ns();
    uint64_t total = __atomic_load_n(&g_processes[pid].dead_threads_ns, __ATOMIC_RELAXED);
    for (int32_t i = 0; i < g_process_capacity; ++i) {
        const process_t *proc = &g_processes[i];
        if (proc->state != PROCESS_STATE_UNUSED &&
            (i == pid || (proc->is_thread && proc->memory_owner_pid == pid))) {
            total += task_cpu_ns(proc, now_ns);
        }
    }
    return total;
}

int process_timeslice_expired(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int pending = process_scheduler_consume_reschedule();
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return pending;
}

static void process_leave_dead_current(void)
{
    while (!process_run_next_on_current_cpu()) {
        process_scheduler_idle_wait();
        hal_cpu_disable_interrupts();
    }
}

static void process_vacate_idle_loop(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t pid = current_pid_get();
    current_pid_set(-1);
    const int ready = is_valid_pid(pid) &&
                      g_processes[pid].state == PROCESS_STATE_READY;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (ready) {
        process_scheduler_kick_for_task(pid);
    }
    process_leave_dead_current();
    halt_forever();
}

static void process_vacate_if_misplaced_locked(void)
{
    static uint8_t *stacks[OS_CONFIG_SMP_MAX_CPUS];
    const uint32_t cpu = smp_get_current_cpu_id();
    const int32_t pid = current_pid_get();
    if (!is_valid_pid(pid) || cpu >= (uint32_t)OS_CONFIG_SMP_MAX_CPUS ||
        process_scheduler_cpu_allowed(&g_processes[pid], cpu)) {
        return;
    }
    if (stacks[cpu] == NULL) {
        stacks[cpu] = malloc(PROCESS_KERNEL_STACK_SIZE);
        if (stacks[cpu] == NULL) {
            return;
        }
    }
    if (paging_get_active_cr3() != paging_get_kernel_cr3()) {
        paging_switch_cr3(paging_get_kernel_cr3());
    }
    spinlock_unlock(&g_process_table_lock);
    const uint64_t top = ((uint64_t)(uintptr_t)stacks[cpu] +
                          PROCESS_KERNEL_STACK_SIZE) & ~0xFULL;
    arch_ops_get()->run_on_stack(top, process_vacate_idle_loop);
}

static int process_signal_waits(const process_t *proc)
{
    const uint64_t pending = proc->pending_signals | signal_table(proc)->shared_signals;
    return (pending & (~proc->signal_mask | PROCESS_SIGNAL_UNBLOCKABLE)) != 0u ||
           proc->stopped != 0u || process_trace_waits_locked(proc) ||
           scheduler_pid_held_for_fork(g_processes, g_process_capacity,
                                       (int32_t)(proc - g_processes)) ||
           !process_scheduler_cpu_allowed(proc, smp_get_current_cpu_id());
}

static int32_t process_pick_preempting_locked(int32_t cur)
{
    for (;;) {
        int32_t pid = process_scheduler_pick_next(g_processes,
                                                  g_process_capacity, cur);
        if (pid < 0 || pid == cur) {
            return -1;
        }
        if (process_signal_picked_locked(pid)) {
            return pid;
        }
    }
}

static int32_t process_signal_preempted_locked(int32_t cur)
{
    process_deliver_pending_signals_locked(&g_processes[cur]);
    if (process_is_dead(&g_processes[cur])) {
        spinlock_unlock(&g_process_table_lock);
        process_leave_dead_current();
    }
    if (g_processes[cur].stopped == 0u &&
        !scheduler_pid_held_for_fork(g_processes, g_process_capacity, cur) &&
        process_scheduler_cpu_allowed(&g_processes[cur], smp_get_current_cpu_id())) {
        return cur;
    }
    for (;;) {
        const int32_t next = process_pick_next_locked();
        if (next >= 0) {
            if (next != cur) {
                process_scheduler_set_leaving_pid(cur);
            }
            return next;
        }
        if (process_is_dead(&g_processes[cur])) {
            spinlock_unlock(&g_process_table_lock);
            process_leave_dead_current();
        }
        process_vacate_if_misplaced_locked();
        process_scheduler_idle_enter();
        spinlock_unlock(&g_process_table_lock);
        process_scheduler_idle_wait();
        hal_cpu_disable_interrupts();
        spinlock_lock(&g_process_table_lock);
        process_wake_sleepers_locked(process_perf_now_ns());
    }
}

#if defined(__x86_64__)

void process_preempt_from_user_irq(uint64_t *isr_regs)
{
    enum {
        IR_R15 = 0, IR_R14, IR_R13, IR_R12, IR_R11, IR_R10, IR_R9, IR_R8,
        IR_RBP, IR_RDI, IR_RSI, IR_RDX, IR_RCX, IR_RBX, IR_RAX,
        IR_RIP, IR_CS, IR_RFLAGS, IR_RSP, IR_SS, IR_COUNT
    };

    if (isr_regs == NULL || !process_table_ready() ||
        (isr_regs[IR_CS] & 3u) != 3u) {
        return;
    }
    if (!is_valid_pid(current_pid_get())) {
        return;
    }
    if (process_is_dead(&g_processes[current_pid_get()])) {
        process_leave_dead_current();
    }

    if (!process_scheduler_consume_reschedule() &&
        !process_signal_waits(&g_processes[current_pid_get()])) {
        return;
    }

    uint64_t r[IR_COUNT];
    memcpy(r, isr_regs, sizeof(r));

    {
        int32_t self = current_pid_get();
        uint64_t area = is_valid_pid(self) ? g_processes[self].rseq_area : 0u;
        uint64_t cs_ptr = 0;
        if (area != 0u &&
            copy_from_user(&cs_ptr,
                           (const void *)(uintptr_t)(area + PROCESS_RSEQ_CS),
                           sizeof(cs_ptr)) == 0u &&
            cs_ptr != 0u) {
            struct {
                uint32_t version, flags;
                uint64_t start_ip, post_commit_offset, abort_ip;
            } cs;
            if (copy_from_user(&cs, (const void *)(uintptr_t)cs_ptr,
                               sizeof(cs)) == 0u &&
                r[IR_RIP] - cs.start_ip < cs.post_commit_offset) {
                uint32_t sig = 0;
                if (cs.abort_ip >= 4u &&
                    copy_from_user(&sig,
                                   (const void *)(uintptr_t)(cs.abort_ip - 4u),
                                   sizeof(sig)) == 0u &&
                    sig == g_processes[self].rseq_sig) {
                    r[IR_RIP] = cs.abort_ip;
                }
            }
            uint64_t zero = 0;
            (void)copy_to_user((void *)(uintptr_t)(area + PROCESS_RSEQ_CS),
                               &zero, sizeof(zero));
        }
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t cur = current_pid_get();
    if (!is_valid_pid(cur) ||
        g_processes[cur].state != PROCESS_STATE_RUNNING ||
        g_processes[cur].kernel_stack_top == 0u) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }
    process_t *current = &g_processes[cur];

    int32_t next_pid = process_pick_preempting_locked(cur);
    if (process_is_dead(current)) {

        spinlock_unlock(&g_process_table_lock);
        process_leave_dead_current();
    }
    if (next_pid < 0 && !process_signal_waits(current)) {

        process_scheduler_prepare_run(current);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }

    uint64_t now_ns = process_perf_now_ns();

    uint64_t *frame = (uint64_t *)(uintptr_t)
        ((current->kernel_stack_top & ~0xFULL) -
         (uint64_t)SYSCALL_FRAME_QWORDS * sizeof(uint64_t));
    frame[SYSCALL_FRAME_RAX] = r[IR_RAX];
    frame[SYSCALL_FRAME_RDX] = r[IR_RDX];
    frame[SYSCALL_FRAME_RSI] = r[IR_RSI];
    frame[SYSCALL_FRAME_RDI] = r[IR_RDI];
    frame[SYSCALL_FRAME_R8]  = r[IR_R8];
    frame[SYSCALL_FRAME_R9]  = r[IR_R9];
    frame[SYSCALL_FRAME_R10] = r[IR_R10];
    frame[SYSCALL_FRAME_R12] = r[IR_R12];
    frame[SYSCALL_FRAME_R13] = r[IR_R13];
    frame[SYSCALL_FRAME_R14] = r[IR_R14];
    frame[SYSCALL_FRAME_R15] = r[IR_R15];
    frame[SYSCALL_FRAME_RBX] = r[IR_RBX];
    frame[SYSCALL_FRAME_RBP] = r[IR_RBP];
    frame[SYSCALL_FRAME_RCX] = r[IR_RIP];
    frame[SYSCALL_FRAME_R11] = r[IR_RFLAGS];

    current->saved_rsp = (uint64_t)(uintptr_t)frame;
    current->saved_user_rsp = r[IR_RSP];
    current->user_stack_exchanged = 0;
    current->full_restore = 1;
    current->full_rcx = r[IR_RCX];
    current->full_r11 = r[IR_R11];
    process_fpu_save(current->fpu_state);
    current->fs_base = rdmsr_fs_base();
    current->gs_base = rdmsr_kernel_gs_base();
    compat32_capture_selectors(current);

    process_perf_account_runtime_locked(current, now_ns);
    current->state = PROCESS_STATE_READY;
    process_perf_mark_ready_locked(current, now_ns);

    if (next_pid < 0) {
        next_pid = process_signal_preempted_locked(cur);
    } else {

        process_scheduler_set_leaving_pid(cur);
    }

    note_switch(cur, next_pid, true);
    current_pid_set(next_pid);
    process_t *next = &g_processes[next_pid];
    process_perf_prepare_run_locked(next, now_ns, 1);
    process_scheduler_prepare_run(next);

    uint64_t next_saved_rsp = next->saved_rsp;
    const uint64_t parked = process_unpark_locked(next);
    uint64_t next_user_rsp = next->saved_user_rsp;
    uint64_t next_cr3 = next->cr3;
    process_fpu_restore(next->fpu_state);
    activate_process_context(next);
    spinlock_unlock(&g_process_table_lock);
    rseq_store_cpu(next);
    (void)irq_flags;
    process_resume_parked(parked);

    const arch_ops_t *ops = arch_ops_get();
    ops->enter_user_mode(next_saved_rsp, next_user_rsp, next_cr3);
}
#endif

#if defined(__aarch64__)

void process_preempt_from_user_irq_arm64(arm64_exception_frame_t *frame)
{
    if (frame == NULL || !process_table_ready()) {
        return;
    }
    if (!is_valid_pid(current_pid_get())) {
        return;
    }
    if (process_is_dead(&g_processes[current_pid_get()])) {
        process_leave_dead_current();
    }

    if (!process_scheduler_consume_reschedule() &&
        !process_signal_waits(&g_processes[current_pid_get()])) {
        return;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t cur = current_pid_get();
    if (!is_valid_pid(cur) ||
        g_processes[cur].state != PROCESS_STATE_RUNNING ||
        g_processes[cur].kernel_stack_top == 0u) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }
    process_t *current = &g_processes[cur];

    int32_t next_pid = process_pick_preempting_locked(cur);
    if (process_is_dead(current)) {

        spinlock_unlock(&g_process_table_lock);
        process_leave_dead_current();
    }
    if (next_pid < 0 && !process_signal_waits(current)) {
        process_scheduler_prepare_run(current);
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return;
    }

    uint64_t now_ns = process_perf_now_ns();

    current->saved_rsp = (uint64_t)(uintptr_t)frame;
    current->saved_user_rsp = frame->sp_el0;
    current->user_stack_exchanged = 0;
    process_fpu_save(current->fpu_state);
    current->fs_base = rdmsr_fs_base();

    process_perf_account_runtime_locked(current, now_ns);
    current->state = PROCESS_STATE_READY;
    process_perf_mark_ready_locked(current, now_ns);

    if (next_pid < 0) {
        next_pid = process_signal_preempted_locked(cur);
    } else {

        process_scheduler_set_leaving_pid(cur);
    }

    note_switch(cur, next_pid, true);
    current_pid_set(next_pid);
    process_t *next = &g_processes[next_pid];
    process_perf_prepare_run_locked(next, now_ns, 1);
    process_scheduler_prepare_run(next);

    uint64_t next_saved_rsp = next->saved_rsp;
    const uint64_t parked = process_unpark_locked(next);
    uint64_t next_user_rsp = next->saved_user_rsp;
    uint64_t next_cr3 = next->cr3;
    process_fpu_restore(next->fpu_state);
    activate_process_context(next);
    spinlock_unlock(&g_process_table_lock);
    rseq_store_cpu(next);
    (void)irq_flags;
    process_resume_parked(parked);

    const arch_ops_t *ops = arch_ops_get();
    ops->enter_user_mode(next_saved_rsp, next_user_rsp, next_cr3);
}
#endif

int process_run_next_on_current_cpu(void)
{
    if (!process_table_ready()) {
        process_scheduler_idle_enter();
        return 0;
    }

    process_release_parked_stack();

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_scheduler_clear_leaving_pid();

    int32_t current_pid = current_pid_get();
    int32_t next_pid = process_pick_next_locked();
    if (next_pid < 0) {

        process_detach_dead_current_locked();
        process_scheduler_idle_enter();
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }

    if (next_pid != current_pid && current_pid >= 0) {
        process_scheduler_set_leaving_pid(current_pid);
    }

    note_switch(-1, next_pid, false);
    current_pid_set(next_pid);
    process_t *next = &g_processes[next_pid];
    process_perf_prepare_run_locked(next, process_perf_now_ns(), 0);
    process_scheduler_prepare_run(next);

    uint64_t next_saved_rsp = next->saved_rsp;
    const uint64_t parked = process_unpark_locked(next);
    uint64_t next_user_rsp = next->saved_user_rsp;
    uint64_t next_cr3 = next->cr3;
    process_fpu_restore(next->fpu_state);

    activate_process_context(next);
    spinlock_unlock(&g_process_table_lock);
    rseq_store_cpu(next);
    irq_restore(irq_flags);

    process_resume_parked(parked);
    const arch_ops_t *ops = arch_ops_get();
    if (ops != NULL && ops->enter_user_mode != NULL) {
        ops->enter_user_mode(next_saved_rsp, next_user_rsp, next_cr3);
    }
    return 0;
}

int process_user_buffer_is_writable(const void *ptr, uint64_t len)
{
    if (len == 0) {
        return 1;
    }
    if (!process_user_buffer_is_valid(ptr, len)) {
        return 0;
    }
    uint64_t cr3 = process_get_current_cr3();
    if (cr3 == 0) {
        return 1;
    }
#if KERNEL_COW_FORK
    if (paging_user_range_break_cow(cr3, (uint64_t)(uintptr_t)ptr, len) < 0) {
        return 0;
    }
#endif
    return paging_user_range_is_writable(cr3, (uint64_t)(uintptr_t)ptr, len);
}

int process_user_break_cow(const void *ptr, uint64_t len)
{
#if KERNEL_COW_FORK
    if (ptr == NULL || len == 0u) {
        return 0;
    }
    uint64_t cr3 = process_get_current_cr3();
    if (cr3 == 0u) {
        return 0;
    }
    return paging_user_range_break_cow(cr3, (uint64_t)(uintptr_t)ptr, len);
#else
    (void)ptr;
    (void)len;
    return 0;
#endif
}

static int process_user_range_absent_file_backed(uint64_t cr3, uint64_t addr,
                                                 uint64_t len)
{
    const int32_t owner = process_get_current_pid();
    if (owner < 0) {
        return 0;
    }
    const uint64_t first = addr & ~0xFFFULL;
    const uint64_t last = (addr + len - 1u) & ~0xFFFULL;
    for (uint64_t page = first;; page += 0x1000ULL) {

        if (!paging_is_user_range_mapped(cr3, page, 1u) &&
            filemap_addr_is_file_backed(owner, page) <= 0 &&
            paging_shadow_page_reserved(cr3, page) != 1) {
            return 0;
        }
        if (page == last) {
            break;
        }
    }
    return 1;
}

int process_user_buffer_is_valid(const void *ptr, uint64_t len)
{
    if (len == 0) {
        return 1;
    }

    uint64_t irq_flags = irq_save_disable();
    int32_t pid = current_pid_get();
    if (!is_valid_pid(pid)) {
        irq_restore(irq_flags);
        return 0;
    }

    const process_t *proc = &g_processes[pid];
    uint64_t addr           = (uint64_t)(uintptr_t)ptr;
    uint64_t code_base      = proc->user_code_base;
    uint64_t code_limit     = proc->user_code_limit;
    uint64_t heap_base      = proc->user_heap_base;
    uint64_t heap_limit     = proc->user_heap_limit;
    uint64_t stack_base     = proc->user_stack_base;
    uint64_t stack_top      = proc->user_stack_top;
    uint64_t process_cr3    = proc->cr3;
    uint8_t  abi_mode       = proc->abi_mode;

    uint64_t owner_stack_base = stack_base;
    uint64_t owner_stack_top  = stack_top;
    if (proc->is_thread && is_valid_pid(proc->memory_owner_pid)) {
        const process_t *owner = &g_processes[proc->memory_owner_pid];
        owner_stack_base = owner->user_stack_base;
        owner_stack_top  = owner->user_stack_top;
    }
    irq_restore(irq_flags);

    if (range_within(addr, len, USER_MMAP_BASE, USER_MMAP_FIXED_LIMIT)) {
        return 1;
    }

    if (PROCESS_ABI_IS_COMPAT32(abi_mode)) {
        return range_within(addr, len, USER32_WINDOW_BASE, USER32_WINDOW_LIMIT);
    }

    if (PROCESS_ABI_IS_LINUX(abi_mode)) {
        if (addr < USER_FOREIGN_BASE) {
            return 0;
        }

        if (range_within(addr, len, USER_FOREIGN_BASE, USER_STACK_TOP)) {
            if (paging_is_user_range_mapped(process_cr3, addr, len)) {
                return 1;
            }
            return process_user_range_absent_file_backed(process_cr3, addr, len);
        }
        return 0;
    }

    if (range_within(addr, len, code_base, code_limit)) {
        return paging_is_user_range_mapped(process_cr3, addr, len);
    }
    if (range_within(addr, len, heap_base, heap_limit)) {
        return paging_is_user_range_mapped(process_cr3, addr, len);
    }
    if (range_within(addr, len, stack_base, stack_top)) {
        return paging_is_user_range_mapped(process_cr3, addr, len);
    }
    if (owner_stack_top != stack_top &&
        range_within(addr, len, owner_stack_base, owner_stack_top)) {
        return paging_is_user_range_mapped(process_cr3, addr, len);
    }
    return 0;
}

int process_user_cstring_length(const char *str, uint64_t max_len, uint64_t *len_out)
{
    if (str == NULL || max_len == 0) {
        return -1;
    }

    uint64_t current_page = (uint64_t)(uintptr_t)str & ~0xFFFULL;
    if (!process_user_buffer_is_valid((const void *)(uintptr_t)current_page, 1)) {
        return -1;
    }

    for (uint64_t i = 0; i < max_len; ++i) {
        uint64_t addr = (uint64_t)(uintptr_t)&str[i];
        if ((addr & ~0xFFFULL) != current_page) {
            current_page = addr & ~0xFFFULL;
            if (!process_user_buffer_is_valid((const void *)(uintptr_t)current_page, 1)) {
                return -1;
            }
        }

        char ch = '\0';
        if (copy_from_user(&ch, &str[i], 1u) != 0u) {
            return -1;
        }

        if (ch == '\0') {
            if (len_out != NULL) {
                *len_out = i;
            }
            return 0;
        }
    }
    return -1;
}

void *process_user_alloc(uint64_t size)
{
    if (size == 0) {
        return NULL;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    if (proc == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }
    if (proc->user_heap_base == 0 ||
        proc->user_heap_limit <= proc->user_heap_base ||
        proc->user_heap_alloc_limit <= proc->user_heap_base ||
        proc->user_heap_cursor < proc->user_heap_base ||
        proc->user_heap_cursor > proc->user_heap_alloc_limit) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    uint64_t alloc_size = 0;
    if (align_up_u64_checked((uint64_t)size, PAGE_SIZE, &alloc_size) < 0 ||
        alloc_size == 0 || user_allocs_get_locked(proc) == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    for (uint32_t i = 0; i < PROCESS_USER_ALLOC_MAX; ++i) {
        user_alloc_t *slot = &proc->user_allocs[i];
        if (!slot->used && slot->size != 0 && slot->size >= alloc_size) {
            slot->used = 1;
            uint64_t addr = slot->addr;
            uint64_t slot_size = slot->size;
            uint64_t cr3 = proc->cr3;
            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            if (paging_map_user_range_alloc(cr3, addr, alloc_size, PAGE_RW | PAGE_USER) < 0) {
                irq_flags = irq_save_disable();
                spinlock_lock(&g_process_table_lock);
                if (is_valid_pid(current_pid_get())) {
                    process_t *rollback_proc =
                        process_memory_owner_locked(
                            &g_processes[current_pid_get()]);
                    if (rollback_proc == NULL ||
                        rollback_proc->user_allocs == NULL) {
                        spinlock_unlock(&g_process_table_lock);
                        irq_restore(irq_flags);
                        return NULL;
                    }
                    for (uint32_t j = 0; j < PROCESS_USER_ALLOC_MAX; ++j) {
                        if (rollback_proc->user_allocs[j].addr == addr &&
                            rollback_proc->user_allocs[j].size == slot_size) {
                            rollback_proc->user_allocs[j].used = 0;
                            break;
                        }
                    }
                }
                spinlock_unlock(&g_process_table_lock);
                irq_restore(irq_flags);
                return NULL;
            }
            return (void *)(uintptr_t)addr;
        }
    }

    uint32_t new_slot = PROCESS_USER_ALLOC_MAX;
    for (uint32_t i = 0; i < PROCESS_USER_ALLOC_MAX; ++i) {
        if (proc->user_allocs[i].size == 0) {
            new_slot = i;
            break;
        }
    }
    if (new_slot == PROCESS_USER_ALLOC_MAX) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    uint64_t addr = 0;
    if (align_up_u64_checked(proc->user_heap_cursor, PAGE_SIZE, &addr) < 0) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }
    uint64_t next = addr + alloc_size;
    if (next <= addr || next > proc->user_heap_alloc_limit) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    uint64_t cr3 = proc->cr3;
    proc->user_heap_cursor = next;
    proc->user_allocs[new_slot].used = 1;
    proc->user_allocs[new_slot].addr = addr;
    proc->user_allocs[new_slot].size = alloc_size;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (paging_map_user_range_alloc(cr3, addr, alloc_size, PAGE_RW | PAGE_USER) < 0) {
        irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        if (is_valid_pid(current_pid_get())) {
            process_t *rollback_proc =
                process_memory_owner_locked(&g_processes[current_pid_get()]);
            if (rollback_proc == NULL || rollback_proc->user_allocs == NULL) {
                spinlock_unlock(&g_process_table_lock);
                irq_restore(irq_flags);
                return NULL;
            }
            user_alloc_t *rollback_slot = &rollback_proc->user_allocs[new_slot];
            if (rollback_proc->cr3 == cr3 &&
                rollback_slot->used &&
                rollback_slot->addr == addr &&
                rollback_slot->size == alloc_size) {
                rollback_slot->used = 0;
                rollback_slot->addr = 0;
                rollback_slot->size = 0;
                if (rollback_proc->user_heap_cursor == next) {
                    rollback_proc->user_heap_cursor = addr;
                }
            }
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return NULL;
    }

    return (void *)(uintptr_t)addr;
}

int process_user_free(void *ptr)
{
    if (ptr == NULL) {
        return 0;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    if (proc == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    uint64_t addr = (uint64_t)(uintptr_t)ptr;

    for (uint32_t i = 0; proc->user_allocs != NULL &&
                         i < PROCESS_USER_ALLOC_MAX; ++i) {
        user_alloc_t *slot = &proc->user_allocs[i];
        if (slot->used && slot->addr == addr) {
            uint64_t cr3 = proc->cr3;
            uint64_t size = slot->size;

            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            (void)paging_unmap_range(cr3, addr, size);
            irq_flags = irq_save_disable();
            spinlock_lock(&g_process_table_lock);
            if (is_valid_pid(current_pid_get())) {
                process_t *owner =
                    process_memory_owner_locked(&g_processes[current_pid_get()]);
                if (owner != NULL && owner->user_allocs != NULL) {
                    for (uint32_t j = 0; j < PROCESS_USER_ALLOC_MAX; ++j) {
                        user_alloc_t *candidate = &owner->user_allocs[j];
                        if (candidate->used && candidate->addr == addr &&
                            candidate->size == size) {
                            candidate->used = 0;
                            break;
                        }
                    }
                }
            }
            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            return 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return -1;
}

int process_user_munmap(void *ptr, uint64_t length)
{
    if (ptr == NULL || length == 0) {
        return 0;
    }

    uint64_t start = (uint64_t)(uintptr_t)ptr & PAGE_MASK;
    uint64_t end = ((uint64_t)(uintptr_t)ptr + length + PAGE_SIZE - 1ULL) & PAGE_MASK;
    if (end <= start) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    if (proc == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    uint64_t cr3 = proc->cr3;
    const int32_t owner_pid = (int32_t)(proc - g_processes);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    vma_clear(owner_pid, start, end - start);
    int result = paging_unmap_range(cr3, start, end - start);

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        process_t *owner =
            process_memory_owner_locked(&g_processes[current_pid_get()]);

        if (owner != NULL && owner->compat_vm_map != NULL) {
            uint64_t lo = start < USER32_MMAP_BASE ? USER32_MMAP_BASE : start;
            uint64_t hi = end > USER32_MMAP_LIMIT ? USER32_MMAP_LIMIT : end;
            if (hi > lo) {
                compat32_vm_mark(owner->compat_vm_map,
                                 (lo - USER32_MMAP_BASE) / PAGE_SIZE,
                                 (hi - lo) / PAGE_SIZE, 0);
            }
        }
        if (owner != NULL && owner->user_allocs != NULL) {
            for (uint32_t i = 0; i < PROCESS_USER_ALLOC_MAX; ++i) {
                user_alloc_t *slot = &owner->user_allocs[i];
                if (slot->size == 0) {
                    continue;
                }
                uint64_t slot_start = slot->addr;
                uint64_t slot_end = slot->addr + slot->size;
                if (slot_start >= start && slot_end <= end) {
                    slot->used = 0;
                }
            }
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return result;
}

uint64_t process_get_heap_cursor(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    uint64_t cursor = 0;
    if (is_valid_pid(current_pid_get())) {
        cursor = g_processes[current_pid_get()].user_heap_cursor;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return cursor;
}

uint64_t process_get_brk(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    uint64_t brk = 0;
    if (is_valid_pid(current_pid_get())) {
        process_t *proc =
            process_memory_owner_locked(&g_processes[current_pid_get()]);
        if (proc != NULL) {
            brk = proc->user_brk_cursor;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return brk;
}

int process_set_brk(uint64_t addr)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    if (proc == NULL || proc->user_brk_base == 0u ||
        addr < proc->user_brk_base || addr > proc->user_brk_limit) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    uint64_t old_brk = proc->user_brk_cursor;
    uint64_t cr3 = proc->cr3;
    if (addr <= old_brk) {
        proc->user_brk_cursor = addr;
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }

    uint64_t map_start = (old_brk + PAGE_SIZE - 1u) & ~(PAGE_SIZE - 1u);
    uint64_t map_end = (addr + PAGE_SIZE - 1u) & ~(PAGE_SIZE - 1u);
    proc->user_brk_cursor = addr;

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (map_end > map_start &&
        paging_map_user_range_alloc(cr3, map_start, map_end - map_start,
                                    PAGE_RW | PAGE_USER) < 0) {
        irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        if (is_valid_pid(current_pid_get())) {
            process_t *rollback =
                process_memory_owner_locked(&g_processes[current_pid_get()]);
            if (rollback != NULL && rollback->cr3 == cr3 &&
                rollback->user_brk_cursor == addr) {
                rollback->user_brk_cursor = old_brk;
            }
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    return 0;
}

int process_set_heap_cursor(uint64_t addr)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    uint64_t grow = 0;
    if (proc != NULL &&
        addr >= proc->user_heap_base &&
        addr <= proc->user_heap_alloc_limit) {
        if (addr > proc->user_heap_cursor) {
            grow = addr - proc->user_heap_cursor;
        } else {
            proc->user_heap_cursor = addr;
        }
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (grow != 0u) {
        if (process_user_alloc((uint32_t)grow) == NULL) {
            return -1;
        }
    }
    return 0;
}

void process_set_thread_user_rsp(int32_t tid, uint64_t user_rsp)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (is_valid_pid(tid)) {
        g_processes[tid].saved_user_rsp = user_rsp;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

uint64_t process_signal_set_handler(int32_t signum, uint64_t handler)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return (uint64_t)-1;
    }
    if (signum <= 0 || signum >= PROCESS_SIGNAL_MAX) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return (uint64_t)-1;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (handler > 1u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)handler, 1)) {
        return (uint64_t)-1;
    }

    irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return (uint64_t)-1;
    }
    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    if (proc == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return (uint64_t)-1;
    }
    uint64_t previous = proc->signal_handlers[(uint32_t)signum];
    proc->signal_handlers[(uint32_t)signum] = handler;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return previous;
}

int process_signal_get_action(int32_t signum, uint64_t *handler_out,
                              uint64_t *flags_out, uint64_t *mask_out,
                              uint64_t *restorer_out)
{
    if (signum <= 0 || signum >= PROCESS_SIGNAL_MAX) {
        return -1;
    }
    int rc = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(current_pid_get())) {
        const process_t *owner = signal_table(&g_processes[current_pid_get()]);
        *handler_out = owner->signal_handlers[signum];
        *flags_out = owner->signal_flags[signum];
        *mask_out = owner->signal_sa_mask[signum];
        *restorer_out = owner->signal_restorer[signum];
        rc = 0;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

uint64_t process_signal_get_handler(int32_t signum)
{
    if (signum <= 0 || signum >= PROCESS_SIGNAL_MAX) return (uint64_t)-1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = NULL;
    if (is_valid_pid(current_pid_get())) {
        proc = process_memory_owner_locked(&g_processes[current_pid_get()]);
    }
    uint64_t handler = proc != NULL ?
        proc->signal_handlers[(uint32_t)signum] : (uint64_t)-1;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return handler;
}

int process_signal_set_handler_ex(int32_t signum, uint64_t handler,
                                  uint64_t flags, uint64_t mask,
                                  uint64_t restorer,
                                  uint64_t *old_handler_out,
                                  uint64_t *old_flags_out,
                                  uint64_t *old_mask_out,
                                  uint64_t *old_restorer_out)
{
    if (signum <= 0 || signum >= PROCESS_SIGNAL_MAX) {
        return -1;
    }
    if (handler > 1u &&
        !process_user_buffer_is_valid((const void *)(uintptr_t)handler, 1)) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    process_t *proc =
        process_memory_owner_locked(&g_processes[current_pid_get()]);
    if (proc == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    if (old_handler_out != NULL) *old_handler_out = proc->signal_handlers[(uint32_t)signum];
    if (old_flags_out != NULL) *old_flags_out = proc->signal_flags[(uint32_t)signum];
    if (old_mask_out != NULL) *old_mask_out = proc->signal_sa_mask[(uint32_t)signum];
    if (old_restorer_out != NULL) *old_restorer_out = proc->signal_restorer[(uint32_t)signum];
    proc->signal_handlers[(uint32_t)signum] = handler;
    proc->signal_flags[(uint32_t)signum] = flags;
    proc->signal_sa_mask[(uint32_t)signum] = mask;
    proc->signal_restorer[(uint32_t)signum] = restorer;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int process_sigaltstack(uint64_t new_sp, uint64_t new_size, uint32_t new_flags,
                        int has_new, uint64_t *old_sp_out,
                        uint64_t *old_size_out, uint32_t *old_flags_out)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    process_t *proc = &g_processes[current_pid_get()];

    int on_stack = (proc->altstack_flags & LINUX_SS_DISABLE) == 0u &&
                   proc->saved_user_rsp >= proc->altstack_sp &&
                   proc->saved_user_rsp < proc->altstack_sp + proc->altstack_size;

    if (old_sp_out != NULL) *old_sp_out = proc->altstack_sp;
    if (old_size_out != NULL) *old_size_out = proc->altstack_size;
    if (old_flags_out != NULL) {
        *old_flags_out = proc->altstack_flags |
            (uint32_t)(on_stack ? LINUX_SS_ONSTACK : 0u);
    }

    if (has_new) {
        if (on_stack) {
            spinlock_unlock(&g_process_table_lock);
            irq_restore(irq_flags);
            return -1;
        }
        if ((new_flags & LINUX_SS_DISABLE) != 0u) {
            proc->altstack_flags = LINUX_SS_DISABLE;
            proc->altstack_sp = 0;
            proc->altstack_size = 0;
        } else {
            if (new_size < 2048u ||
                !process_user_buffer_is_valid((void *)(uintptr_t)new_sp, new_size)) {
                spinlock_unlock(&g_process_table_lock);
                irq_restore(irq_flags);
                return -1;
            }
            proc->altstack_sp = new_sp;
            proc->altstack_size = new_size;
            proc->altstack_flags = 0;
        }
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

uint64_t process_signal_get_mask(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    uint64_t mask = 0;
    if (is_valid_pid(current_pid_get())) {
        mask = g_processes[current_pid_get()].signal_mask;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return mask;
}

int process_signal_set_mask(uint64_t mask)
{
    const uint64_t unmaskable =
        (1ULL << (9u - 1u)) | (1ULL << (19u - 1u));
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    g_processes[current_pid_get()].signal_mask = mask & ~unmaskable;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

static int process_signal_default_terminates(int32_t signum)
{
    return signum > 0 && signum < PROCESS_SIGNAL_MAX &&
           signal_default_action(signum) == SIGNAL_ACTION_TERMINATE;
}

int process_signal_maybe_self_terminate(int32_t signum)
{
    if (!process_signal_default_terminates(signum)) {
        return 0;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int is_default = 1;
    if (is_valid_pid(current_pid_get())) {
        process_t *owner =
            process_memory_owner_locked(&g_processes[current_pid_get()]);

        if ((owner != NULL && (owner->signal_handlers[signum] != 0u ||
                               leaves_core_locked(owner, signum))) ||
            g_processes[current_pid_get()].trace.tracer != 0 ||
            process_signal_blocked_locked(&g_processes[current_pid_get()], signum)) {
            is_default = 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    if (!is_default) {
        return 0;
    }
    process_exit_current_signaled(signum);
    return 1;
}

int process_signal_deliver(int32_t pid, int32_t signum)
{
    return process_signal_send(pid, signum, NULL, 0);
}

int process_signal_validate_group(int32_t tgid, int32_t tid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int valid = 0;
    if (is_valid_pid(tgid) && is_valid_pid(tid)) {
        process_t *thread = &g_processes[tid];
        if (thread->state != PROCESS_STATE_UNUSED &&
            thread->state != PROCESS_STATE_DEAD &&
            thread->state != PROCESS_STATE_ZOMBIE) {
            process_t *owner = process_memory_owner_locked(thread);
            if (owner != NULL &&
                (int32_t)(owner - g_processes) == tgid) {
                valid = 1;
            }
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return valid;
}

static process_t *pg_owner_locked(int32_t pid)
{
    if (!is_valid_pid(pid)) return NULL;
    process_t *p = &g_processes[pid];
    if (p->state == PROCESS_STATE_UNUSED || p->state == PROCESS_STATE_DEAD) {
        return NULL;
    }
    return process_memory_owner_locked(p);
}

int32_t process_get_pgid(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *p = pg_owner_locked(pid == 0 ? current_pid_get() : pid);
    int32_t r = -1;
    if (p != NULL) r = p->pgid >= 0 ? p->pgid : (int32_t)(p - g_processes);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return r;
}

int32_t process_get_sid(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *p = pg_owner_locked(pid == 0 ? current_pid_get() : pid);
    int32_t r = -1;
    if (p != NULL) r = p->sid >= 0 ? p->sid : (int32_t)(p - g_processes);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return r;
}

int32_t process_set_pgid(int32_t pid, int32_t pgid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *self = pg_owner_locked(current_pid_get());
    process_t *p = pg_owner_locked(pid == 0 ? current_pid_get() : pid);
    int32_t r = 0;
    if (self == NULL || p == NULL) {
        r = -3;
    } else if (p != self && p->parent_pid != (int32_t)(self - g_processes)) {
        r = -3;
    } else if (pgid < 0) {
        r = -22;
    } else {
        int32_t target = (int32_t)(p - g_processes);
        p->pgid = (pgid == 0) ? target : pgid;
        if (p->sid < 0) p->sid = self->sid >= 0 ? self->sid : target;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return r;
}

int32_t process_setsid(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *self = pg_owner_locked(current_pid_get());
    int32_t r = -1;
    const int32_t own = self != NULL ? (int32_t)(self - g_processes) : -1;
    bool leads_group = false;
    for (int32_t i = 1; own >= 0 && i < g_process_capacity && !leads_group; ++i) {
        const process_t *other = &g_processes[i];
        leads_group = other->state != PROCESS_STATE_UNUSED && !other->is_thread &&
                      other->pgid == own;
    }
    if (self != NULL && !leads_group) {
        r = own;
        self->pgid = r;
        self->sid = r;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return r;
}

int process_signal_deliver_pgrp(int32_t pid, int32_t signum)
{
    int32_t self = current_pid_get();
    int32_t own_pgid = process_get_pgid(0);
    int32_t own_sid = process_get_sid(0);
    int32_t targets[OS_CONFIG_PROCESS_MAX_COUNT];
    int32_t count = 0;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *me = pg_owner_locked(self);
    for (int32_t i = 1; i < g_process_capacity &&
                        count < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT; ++i) {
        process_t *p = &g_processes[i];
        if (p->is_thread || p->state == PROCESS_STATE_UNUSED ||
            p->state == PROCESS_STATE_DEAD || p->state == PROCESS_STATE_ZOMBIE) {
            continue;
        }
        bool match;
        if (pid == 0) {
            match = p->pgid == own_pgid;
        } else if (pid == -1) {
            match = p->sid == own_sid && p != me;
        } else {
            match = p->pgid == -pid;
        }
        if (match) targets[count++] = i;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    int delivered = 0;
    for (int32_t i = 0; i < count; ++i) {
        if (process_may_signal(targets[i]) &&
            process_signal_deliver_group(targets[i], signum) == 0) delivered = 1;
    }
    return delivered ? 0 : -1;
}

int process_signal_deliver_session(int32_t sid, int32_t signum)
{
    if (sid <= 0) return -1;
    int32_t targets[OS_CONFIG_PROCESS_MAX_COUNT];
    int32_t count = 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    for (int32_t i = 1; i < g_process_capacity &&
                        count < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT; ++i) {
        process_t *p = &g_processes[i];
        if (p->is_thread || p->state == PROCESS_STATE_UNUSED ||
            p->state == PROCESS_STATE_DEAD || p->state == PROCESS_STATE_ZOMBIE) {
            continue;
        }
        if (p->sid == sid || p->pgid == sid) targets[count++] = i;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (count == 0) return -1;
    if (signum == 0) return 0;
    int delivered = 0;
    for (int32_t i = 0; i < count; ++i) {
        if (process_may_signal(targets[i]) && process_signal_deliver_group(targets[i], signum) == 0) delivered = 1;
    }
    return delivered ? 0 : -1;
}

static bool is_group_member_locked(int32_t pid, int32_t group)
{
    const process_t *p = &g_processes[pid];
    return !p->is_thread && p->state != PROCESS_STATE_UNUSED && p->state != PROCESS_STATE_DEAD &&
           p->state != PROCESS_STATE_ZOMBIE && (p->pgid >= 0 ? p->pgid : pid) == group;
}

void process_signal_group_members(int32_t group, int32_t signum)
{
    for (int32_t next = 1; next > 0;) {
        int32_t found = -1;
        const uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_process_table_lock);
        for (int32_t i = next; found < 0 && i < g_process_capacity; ++i) {
            if (is_group_member_locked(i, group)) found = i;
        }
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        if (found > 0) (void)process_signal_deliver_group(found, signum);
        next = found + 1;
    }
}

int32_t process_session_of_group(int32_t group)
{
    int32_t session = -1;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    for (int32_t i = 1; session < 0 && i < g_process_capacity; ++i) {
        if (is_group_member_locked(i, group)) {
            session = g_processes[i].sid >= 0 ? g_processes[i].sid : i;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return session;
}

int process_signal_deliver_group(int32_t pid, int32_t signum)
{
    return process_signal_send(pid, signum, NULL, 1);
}

int process_is_current_thread(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int is_thread = is_valid_pid(current_pid_get()) &&
                    g_processes[current_pid_get()].is_thread;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return is_thread;
}

int process_is_guard_page_fault(uint64_t fault_addr)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }

    const process_t *proc = &g_processes[current_pid_get()];
    uint64_t fault_page = fault_addr & PAGE_MASK;
    int is_guard = (fault_page == proc->user_heap_guard_page ||
                    fault_page == proc->user_stack_guard_page);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return is_guard;
}

process_capability_mask_t process_default_capabilities(void)
{
    return PROCESS_CAP_DEFAULT_MASK;
}

process_capability_mask_t process_get_current_capabilities(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(current_pid_get())) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }
    process_capability_mask_t mask = g_processes[current_pid_get()].capability_mask;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return mask;
}

int process_current_has_capability(process_capability_mask_t capability)
{
    if (capability == 0) {
        return 1;
    }

    process_capability_mask_t current = process_get_current_capabilities();
    return ((current & capability) == capability);
}

int process_set_capabilities(int32_t pid, process_capability_mask_t capabilities)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    g_processes[pid].capability_mask = capabilities & PROCESS_CAP_DEFAULT_MASK;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int process_get_capabilities(int32_t pid, process_capability_mask_t *capabilities_out)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(pid) || capabilities_out == NULL) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    *capabilities_out = g_processes[pid].capability_mask;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int process_set_priority(int32_t pid, uint8_t priority)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    g_processes[pid].priority = priority;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

static int nice_matches_locked(const process_t *proc, int kind, uint32_t id)
{
    if (proc->state == PROCESS_STATE_UNUSED || proc->state == PROCESS_STATE_DEAD ||
        proc->state == PROCESS_STATE_ZOMBIE) {
        return 0;
    }
    switch (kind) {
    case PROCESS_NICE_OF_THREAD: return (uint32_t)(proc - g_processes) == id;
    case PROCESS_NICE_OF_GROUP:  return proc->pgid >= 0 && (uint32_t)proc->pgid == id;
    default:                     return proc->ruid == id;
    }
}

int process_get_nice(int kind, uint32_t id, int *nice_out)
{
    int rc = -3;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        const process_t *proc = &g_processes[i];
        if (nice_matches_locked(proc, kind, id) && (rc != 0 || proc->nice < *nice_out)) {
            *nice_out = proc->nice;
            rc = 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

int process_set_nice(int kind, uint32_t id, int nice)
{
    int rc = -3;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *self = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    for (int32_t i = 1; self != NULL && i < g_process_capacity; ++i) {
        process_t *proc = &g_processes[i];
        if (!nice_matches_locked(proc, kind, id)) {
            continue;
        }
        const process_t *owner = process_memory_owner_locked(proc);
        if (self->uid != 0u && (owner == NULL ||
                                 (owner->uid != self->uid && owner->ruid != self->uid))) {
            rc = -1;
        } else if (self->uid != 0u && nice < proc->nice) {
            rc = -13;
        } else {
            proc->nice = (int8_t)nice;
            rc = rc == -3 ? 0 : rc;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

static uint64_t process_online_cpus(void)
{
    uint32_t count = smp_get_cpu_count();
    if (count == 0u) {
        count = 1u;
    }
    if (count > (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
        count = (uint32_t)OS_CONFIG_SMP_MAX_CPUS;
    }
    return (1ULL << count) - 1u;
}

static uint64_t cpus_offered_to(const process_t *proc)
{
    return proc->cgroup_cpus != 0u ? proc->cgroup_cpus & process_online_cpus()
                                   : process_online_cpus();
}

int process_get_affinity(int32_t tid, uint64_t *mask_out)
{
    int rc = -3;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (is_valid_pid(tid) && g_processes[tid].state != PROCESS_STATE_UNUSED) {
        const uint64_t mask = g_processes[tid].cpu_mask;
        const uint64_t offered = cpus_offered_to(&g_processes[tid]);
        *mask_out = mask == 0u ? offered : mask & offered;
        rc = 0;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

static uint8_t nodes_offered_to(const process_t *proc)
{
    const uint8_t all = numa_nodes_with_memory();
    const uint8_t kept = proc != NULL ? proc->cgroup_nodes & all : 0u;
    return kept != 0u ? kept : all;
}

numa_task_t process_current_numa(bool take_turn)
{
    const int32_t tid = current_pid_get();
    process_t *proc = is_valid_pid(tid) ? &g_processes[tid] : NULL;
    numa_task_t task = { .allowed = nodes_offered_to(proc) };
    if (proc != NULL) {
        task.policy = proc->numa_policy;
        task.turn = proc->numa_turn;
        proc->numa_turn += take_turn ? 1u : 0u;
    }
    return task;
}

void process_set_current_numa(numa_policy_t policy)
{
    const int32_t tid = current_pid_get();
    if (is_valid_pid(tid)) {
        g_processes[tid].numa_policy = policy;
        g_processes[tid].numa_turn = 0u;
    }
}

uint8_t process_numa_nodes_of(int32_t pid)
{
    return nodes_offered_to(is_valid_pid(pid) ? &g_processes[pid] : NULL);
}

numa_policy_t process_numa_policy_of(int32_t pid)
{
    return is_valid_pid(pid) ? g_processes[pid].numa_policy : (numa_policy_t){ 0 };
}

int process_set_affinity(int32_t tid, uint64_t mask)
{
    const uint64_t online = process_online_cpus();
    if ((mask & online) == 0u) {
        return -22;
    }
    int rc = -3;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = is_valid_pid(tid) ? &g_processes[tid] : NULL;
    const process_t *self = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (proc != NULL && self != NULL && proc->state != PROCESS_STATE_UNUSED &&
        !process_is_dead(proc)) {
        const process_t *owner = process_memory_owner_locked(proc);
        if (self->uid != 0u && (owner == NULL ||
                                 (owner->uid != self->uid && owner->ruid != self->uid))) {
            rc = -1;
        } else if ((mask & cpus_offered_to(proc)) == 0u) {
            rc = -22;
        } else {
            proc->cpu_mask = (mask & online) == online ? 0u : mask & online;
            rc = 0;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (rc == 0 && tid != current_pid_get()) {
        process_scheduler_kick_cpu_of(tid);
    }
    return rc;
}

int process_set_groups(const uint32_t *groups, uint32_t count)
{
    if (count > PROCESS_GROUPS_MAX) {
        return -22;
    }
    int rc = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *owner = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (owner != NULL && access_uid_of(owner) == 0u) {
        memcpy(owner->groups, groups, count * sizeof(groups[0]));
        owner->group_count = count;
        rc = 0;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return rc;
}

uint32_t process_get_groups(int32_t pid, uint32_t *groups, uint32_t capacity)
{
    uint32_t count = 0u;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
        ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        count = owner->group_count;
        memcpy(groups, owner->groups,
               (count < capacity ? count : capacity) * sizeof(groups[0]));
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return count;
}

bool process_in_group(uint32_t gid)
{
    bool found = process_access_gid(current_pid_get()) == gid;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (owner != NULL) {
        const bool outer = owner->userns != 0u;
        const uint32_t *groups = outer ? owner->outer_groups : owner->groups;
        const uint32_t count = outer ? owner->outer_group_count : owner->group_count;
        for (uint32_t i = 0; !found && i < count; ++i) {
            found = groups[i] == gid;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return found;
}

#define MEMORY_KILL_FIRST_PID 1
#define MEMORY_KILL_SIGNAL    9
#define MEMORY_KILL_WAIT_NS   (3ull * 1000ull * 1000ull * 1000ull)
#define MEMORY_RETRY_NS       (500ull * 1000ull * 1000ull)
#define MEMORY_WAIT_GAP_NS    (1000ull * 1000ull * 1000ull)

static int32_t  g_memory_victim = -1;
static uint64_t g_memory_victim_space;
static uint64_t g_memory_victim_ns;

static int64_t memory_kill_points_locked(const process_t *proc)
{
    uint64_t shared = 0;
    uint64_t tables = 0;
    const uint64_t resident = paging_debug_count_user_pages(proc->cr3, &shared, &tables);
    const int64_t held = (int64_t)(resident - shared + tables + paging_count_swapped_pages(proc->cr3));
    return held + (int64_t)proc->memory_kill_bias *
                      (int64_t)(get_total_memory_pages() / PROCESS_MEMORY_KILL_BIAS_MAX);
}

static bool may_be_killed_for_memory(const process_t *proc)
{
    return !proc->is_thread && proc->cr3 != 0u && proc->state != PROCESS_STATE_UNUSED &&
           proc->state != PROCESS_STATE_DEAD && proc->state != PROCESS_STATE_ZOMBIE &&
           proc->memory_kill_bias > -PROCESS_MEMORY_KILL_BIAS_MAX;
}

static int32_t choose_memory_victim_locked(uint32_t group)
{
    int32_t victim = -1;
    int64_t most = 0;
    for (int32_t i = MEMORY_KILL_FIRST_PID + 1; i < g_process_capacity; ++i) {
        const process_t *proc = &g_processes[i];
        if (!may_be_killed_for_memory(proc) || !cgroup_holds(group, proc->cgroup)) {
            continue;
        }
        const int64_t points = memory_kill_points_locked(proc);
        if (points > most) {
            most = points;
            victim = i;
        }
    }
    return victim;
}

static bool memory_wait_is_over(process_t *proc, uint64_t address, uint64_t most_ns)
{
    const uint64_t now = timer_monotonic_ns();
    if (proc->memory_wait_address != address || now - proc->memory_wait_last_ns > MEMORY_WAIT_GAP_NS) {
        proc->memory_wait_address = address;
        proc->memory_wait_since_ns = now;
    }
    proc->memory_wait_last_ns = now;
    return now - proc->memory_wait_since_ns >= most_ns;
}

static bool memory_is_being_given_back_locked(void)
{
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        if (g_processes[i].teardown_pending != 0u) {
            return true;
        }
    }
    return false;
}

static bool memory_victim_is_leaving_locked(uint64_t now)
{
    if (!is_valid_pid(g_memory_victim) || now - g_memory_victim_ns >= MEMORY_KILL_WAIT_NS) {
        return false;
    }
    const process_t *proc = &g_processes[g_memory_victim];
    return proc->state != PROCESS_STATE_UNUSED && proc->cr3 == g_memory_victim_space;
}

static bool has_left_locked(const process_group_kill_t *kill, uint64_t now)
{
    if (!is_valid_pid(*kill->victim) || now - *kill->since_ns >= MEMORY_KILL_WAIT_NS) {
        return true;
    }
    const process_t *proc = &g_processes[*kill->victim];
    return proc->state == PROCESS_STATE_UNUSED || proc->cr3 != *kill->space;
}

static void report_memory_kill(int32_t victim, const char *name, const char *reason)
{
    serial_write_string(reason);
    serial_write_uint32((uint32_t)victim);
    serial_write_string(" ");
    serial_write_string(name);
    serial_write_string("\n");
}

int32_t process_kill_in_cgroup(const process_group_kill_t *kill)
{
    int32_t from = -1;
    char name[sizeof(g_processes[0].name)] = { 0 };
    int32_t victim = -1;
    const uint64_t now = timer_monotonic_ns();
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (has_left_locked(kill, now)) {
        victim = choose_memory_victim_locked(kill->group);
        *kill->victim = victim;
        if (victim >= 0) {
            *kill->space = g_processes[victim].cr3;
            *kill->since_ns = now;
            from = g_processes[victim].cgroup;
            memcpy(name, g_processes[victim].name, sizeof(name) - 1u);
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
    if (victim < 0) {
        return -1;
    }
    report_memory_kill(victim, name, "[mem] cgroup over its limit: ending pid ");
    const process_siginfo_t info = { .code = PROCESS_SI_KERNEL };
    (void)process_signal_send(victim, MEMORY_KILL_SIGNAL, &info, 1);
    return from;
}

bool process_free_memory_by_kill(int32_t pid, uint64_t address, uint64_t error_code)
{
    if (!is_valid_pid(pid) || vma_refuses(pid, address, error_code) ||
        (!vma_covers(pid, address, 1u) &&
         paging_page_is_held(process_get_current_cr3(), address) == 0)) {
        return false;
    }
    const int32_t tid = current_pid_get();
    if (!is_valid_pid(tid)) {
        return false;
    }
    if (!swap_memory_is_short()) {
        return !memory_wait_is_over(&g_processes[tid], address, MEMORY_RETRY_NS);
    }
    if (swap_last_effort()) {
        return true;
    }
    const bool may_wait = !memory_wait_is_over(&g_processes[tid], address, MEMORY_KILL_WAIT_NS);
    char name[sizeof(g_processes[0].name)] = { 0 };
    int32_t victim = -1;
    const uint64_t now = timer_monotonic_ns();
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const bool leaving = memory_victim_is_leaving_locked(now) ||
                         (may_wait && memory_is_being_given_back_locked());
    if (!leaving) {
        victim = choose_memory_victim_locked(CGROUP_ROOT);
        g_memory_victim = victim;
        if (victim >= 0) {
            g_memory_victim_space = g_processes[victim].cr3;
            g_memory_victim_ns = now;
            memcpy(name, g_processes[victim].name, sizeof(name) - 1u);
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
    if (leaving) {
        return true;
    }
    if (victim < 0) {
        return false;
    }
    report_memory_kill(victim, name, "[mem] out of memory: ending pid ");
    const process_siginfo_t info = { .code = PROCESS_SI_KERNEL };
    return process_signal_send(victim, MEMORY_KILL_SIGNAL, &info, 1) == 0;
}

uint32_t process_memory_kill_score(int32_t pid)
{
    int64_t points = 0;
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
        ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL && pid != MEMORY_KILL_FIRST_PID && may_be_killed_for_memory(owner)) {
        points = memory_kill_points_locked(owner);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
    return points > 0 ? (uint32_t)((uint64_t)points * PROCESS_MEMORY_KILL_BIAS_MAX /
                                   get_total_memory_pages()) : 0u;
}

bool process_get_dumpable(void)
{
    const int32_t pid = current_pid_get();
    const process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid])
                                               : NULL;
    return owner == NULL || owner->undumpable == 0u;
}

void process_set_dumpable(bool dumpable)
{
    const int32_t pid = current_pid_get();
    process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        owner->undumpable = (uint8_t)(dumpable ? 0u : 1u);
    }
}

bool process_core_takes_fault(int32_t signum, int32_t code, uint64_t address)
{
    const process_siginfo_t info = {
        .code = code,
        .pid = (int32_t)(uint32_t)address,
        .uid = (uint32_t)(address >> 32),
    };
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t tid = current_pid_get();
    const process_t *thread = is_valid_pid(tid) ? &g_processes[tid] : NULL;
    const process_t *owner = thread != NULL ? signal_table(&g_processes[tid]) : NULL;
    const bool takes = owner != NULL && leaves_core_locked(owner, signum) &&
                       (owner->signal_handlers[signum] <= 1u ||
                        process_signal_blocked_locked(thread, signum) != 0);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (takes) {
        process_signal_force_current(signum, &info, false);
    }
    return takes;
}

uint32_t process_get_personality(void)
{
    const int32_t pid = current_pid_get();
    return is_valid_pid(pid) ? g_processes[pid].personality : 0u;
}

void process_set_personality(uint32_t personality)
{
    const int32_t pid = current_pid_get();
    if (is_valid_pid(pid)) {
        g_processes[pid].personality = personality;
    }
}

uint32_t process_get_start_vector(int32_t pid, uint64_t *address_out)
{
    uint32_t size = 0;
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
        ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        *address_out = owner->start_vector_at;
        size = owner->start_vector_size;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
    return size;
}

int32_t process_get_memory_kill_bias(int32_t pid)
{
    int32_t bias = 0;
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
        ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        bias = owner->memory_kill_bias;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
    return bias;
}

bool process_set_memory_kill_bias(int32_t pid, int32_t bias)
{
    if (bias < -PROCESS_MEMORY_KILL_BIAS_MAX || bias > PROCESS_MEMORY_KILL_BIAS_MAX) {
        return false;
    }
    const bool privileged = process_has_capability(CAPABILITY_SYS_RESOURCE);
    bool allowed = false;
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    const process_t *self = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (owner != NULL && self != NULL) {
        allowed = privileged || (self->uid == owner->uid && bias >= owner->memory_kill_bias);
        if (allowed) {
            owner->memory_kill_bias = bias;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq);
    return allowed;
}

uint64_t process_table_enter(void)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    return irq_flags;
}

void process_table_leave(uint64_t irq_flags)
{
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

int32_t process_table_size(void)
{
    return g_process_capacity;
}

process_t *process_table_at(int32_t pid)
{
    return is_valid_pid(pid) && g_processes[pid].state != PROCESS_STATE_UNUSED
               ? &g_processes[pid] : NULL;
}

process_t *process_table_owner_of(process_t *proc)
{
    return process_memory_owner_locked(proc);
}

int32_t process_table_pid_of(const process_t *proc)
{
    return (int32_t)(proc - g_processes);
}

void process_table_wake(process_t *proc)
{
    const int kick = process_wake_locked(proc);
    process_scheduler_request_reschedule();
    process_wake_kick(process_table_pid_of(proc), kick != 0 ? kick : 1);
}

int process_table_signal(process_t *target, int32_t signum, const process_siginfo_t *info,
                         bool whole_group)
{
    const process_siginfo_t plain = { .code = PROCESS_SI_KERNEL };
    int32_t kick_pid = -1;
    int kick = 0;
    const int rc = signal_send_locked(target, signum, info != NULL ? info : &plain,
                                      whole_group ? 1 : 0, &kick_pid, &kick);
    process_wake_kick(kick_pid, kick);
    return rc;
}

bool process_space_hold(int32_t pid, uint64_t *space)
{
    const uint32_t cpu = smp_get_current_cpu_id();
    const uint64_t irq_flags = process_table_enter();
    process_t *proc = process_table_at(pid);
    const process_t *owner = proc != NULL ? process_memory_owner_locked(proc) : NULL;
    const bool usable = owner != NULL && owner->cr3 != 0u && owner->teardown_pending == 0u &&
                        owner->state != PROCESS_STATE_ZOMBIE &&
                        owner->state != PROCESS_STATE_DEAD;
    if (usable) {
        *space = owner->cr3;
        __atomic_store_n(&g_held_space[cpu], owner->cr3, __ATOMIC_RELEASE);
    }
    process_table_leave(irq_flags);
    return usable;
}

void process_space_release(void)
{
    __atomic_store_n(&g_held_space[smp_get_current_cpu_id()], 0u, __ATOMIC_RELEASE);
}

uint32_t process_get_umask(int32_t pid)
{
    uint32_t mask = PROCESS_UMASK_DEFAULT;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid)
        ? process_memory_owner_locked(&g_processes[pid]) : NULL;
    if (owner != NULL) {
        mask = owner->umask;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return mask;
}

process_limit_t process_get_limit(int32_t pid, uint32_t resource)
{
    process_limit_t limit = process_limit_default(resource);
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const process_t *owner = is_valid_pid(pid) ? process_memory_owner_locked(&g_processes[pid])
                                               : NULL;
    if (owner != NULL && resource < PROCESS_LIMIT_COUNT &&
        (owner->limits.chosen & (1u << resource)) != 0u) {
        limit = owner->limits.value[resource];
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return limit;
}

void process_set_limit(uint32_t resource, process_limit_t limit)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *owner = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (owner != NULL && resource < PROCESS_LIMIT_COUNT) {
        owner->limits.value[resource] = limit;
        owner->limits.chosen |= 1u << resource;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
}

uint32_t process_set_umask(uint32_t mask)
{
    uint32_t old = PROCESS_UMASK_DEFAULT;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *owner = is_valid_pid(current_pid_get())
        ? process_memory_owner_locked(&g_processes[current_pid_get()]) : NULL;
    if (owner != NULL) {
        old = owner->umask;
        owner->umask = mask & 0777u;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return old;
}

int process_is_stopped(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int stopped = is_valid_pid(pid) && g_processes[pid].stopped != 0u &&
                        !process_is_dead(&g_processes[pid]);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return stopped;
}

bool process_awaits_collection(int32_t pid)
{
    return is_valid_pid(pid) && g_processes[pid].state == PROCESS_STATE_ZOMBIE;
}

int process_is_alive(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int alive = 0;
    if (is_valid_pid(pid)) {
        uint8_t state = g_processes[pid].state;
        alive = (state != PROCESS_STATE_UNUSED && state != PROCESS_STATE_DEAD && state != PROCESS_STATE_ZOMBIE);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return alive;
}

int process_sleep_current_ms(uint64_t ms)
{
    if (ms == 0u) {
        return 0;
    }

    uint64_t delay_ns;
    if (ms > (UINT64_MAX / 1000000ULL)) {
        delay_ns = UINT64_MAX;
    } else {
        delay_ns = ms * 1000000ULL;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t pid = current_pid_get();
    if (!is_valid_pid(pid) || g_sleep_deadline_ns == NULL ||
        g_processes[pid].state == PROCESS_STATE_UNUSED ||
        g_processes[pid].state == PROCESS_STATE_DEAD ||
        g_processes[pid].state == PROCESS_STATE_ZOMBIE) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    uint64_t now_ns = process_perf_now_ns();
    g_sleep_deadline_ns[pid] = process_deadline_after_ns(now_ns, delay_ns);
    g_processes[pid].state = PROCESS_STATE_BLOCKED;
    g_processes[pid].block_count++;
    g_processes[pid].blocked_since_ns = now_ns;
    g_processes[pid].ready_since_ns = 0u;
    process_scheduler_request_reschedule();

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

static void process_run_others(void)
{
    for (;;) {
        (void)process_run_next_on_current_cpu();
        const uint64_t idle_start_ns = timer_monotonic_ns();
        process_scheduler_idle_wait();
        process_scheduler_add_idle_ns(timer_monotonic_ns() - idle_start_ns);
        hal_cpu_disable_interrupts();
        spinlock_lock(&g_process_table_lock);
        process_vacate_if_misplaced_locked();
        process_wake_sleepers_locked(process_perf_now_ns());
        spinlock_unlock(&g_process_table_lock);
    }
}

int process_park_current(void)
{
    const uint64_t irq_flags = irq_save_disable();
    const int32_t tid = current_pid_get();
    if (!is_valid_pid(tid) || g_processes[tid].kernel_stack_top == 0u) {
        irq_restore(irq_flags);
        return -1;
    }
    process_t *self = &g_processes[tid];
    spinlock_lock(&g_process_table_lock);
    if (process_is_dead(self)) {
        spinlock_unlock(&g_process_table_lock);
        process_leave_dead_current();
    }
    if (self->user_stack_exchanged == 0u) {
        self->saved_user_rsp = syscall_get_user_rsp();
    }
    process_fpu_save(self->fpu_state);
    self->fs_base = rdmsr_fs_base();
    self->gs_base = rdmsr_kernel_gs_base();
#if defined(__x86_64__)
    compat32_capture_selectors(self);
    if (syscall_get_full_restore(&self->full_rcx, &self->full_r11)) {
        self->full_restore = 1;
    }
#endif
    const uint64_t now_ns = process_perf_now_ns();
    process_perf_account_runtime_locked(self, now_ns);
    if (perf_events_watching()) {
        perf_events_task_leave(tid, -1, false);
    }
    if (self->state == PROCESS_STATE_RUNNING) {
        self->state = PROCESS_STATE_READY;
        process_perf_mark_ready_locked(self, now_ns);
    }
    spinlock_unlock(&g_process_table_lock);

    arch_ops_get()->park_context(&self->parked_stack, process_run_others);

    process_scheduler_clear_leaving_pid();
    irq_restore(irq_flags);
    return 0;
}

static void process_worker_begin(void)
{
    process_scheduler_clear_leaving_pid();
    const process_t *self = &g_processes[current_pid_get()];
    void (*const entry)(void *) = self->worker_entry;
    void *const argument = self->worker_argument;
    hal_cpu_enable_interrupts();
    entry(argument);
    hal_cpu_disable_interrupts();
    process_retire_current_thread();
    process_leave_dead_current();
}

int32_t process_start_worker(void (*entry)(void *argument), void *argument, const char *name)
{
    static const uint64_t no_frame[PROCESS_CONTEXT_QWORDS];
    const int32_t tid = process_create_thread_clone((uint64_t)(uintptr_t)no_frame, PAGE_SIZE,
                                                    1, 0u, NULL);
    if (tid < 0) {
        return -1;
    }
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *worker = &g_processes[tid];
    worker->is_worker = 1;
    worker->worker_entry = entry;
    worker->worker_argument = argument;
    worker->signal_mask = ~PROCESS_SIGNAL_UNBLOCKABLE;
    strncpy(worker->name, name, sizeof(worker->name) - 1);
    worker->name[sizeof(worker->name) - 1] = '\0';
    worker->parked_stack = arch_ops_get()->prepare_context(worker->saved_rsp,
                                                           process_worker_begin);
    worker->timeslice = g_timeslice_ticks;
    worker->state = PROCESS_STATE_READY;
    process_perf_mark_ready_locked(worker, process_perf_now_ns());
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    process_scheduler_request_reschedule();
    return tid;
}

void process_hold_for_sleep(bool hold)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t self = current_pid_get();
    for (int32_t pid = 0; pid < g_process_capacity; ++pid) {
        process_t *proc = &g_processes[pid];
        if (!hold) {
            proc->stopped &= (uint8_t)~PROCESS_STOPPED_SLEEP;
        } else if (pid != self && proc->state != PROCESS_STATE_UNUSED) {
            proc->stopped |= PROCESS_STOPPED_SLEEP;
            if (proc->state == PROCESS_STATE_RUNNING) {
                process_scheduler_kick_cpu_of(pid);
            }
        }
    }
    process_scheduler_request_reschedule();
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (!hold) {
        for (uint32_t cpu = 0u; cpu < smp_get_cpu_count(); ++cpu) {
            process_scheduler_kick_idle_cpu();
        }
    }
}

uint32_t process_end_programs(int32_t signum, bool file_servers)
{
    uint32_t living = 0u;
    for (int32_t pid = 2; pid < g_process_capacity; ++pid) {
        const process_t *proc = &g_processes[pid];
        if (!proc->is_thread && PROCESS_ABI_IS_LINUX(proc->abi_mode) &&
            (proc->serves_files != 0u) == file_servers && process_task_is_live(pid)) {
            ++living;
            if (signum != 0) {
                (void)process_signal_send(pid, signum, NULL, 1);
            }
        }
    }
    return living;
}

void process_current_serves_files(void)
{
    const int32_t pid = process_get_current_pid();
    if (is_valid_pid(pid)) {
        g_processes[pid].serves_files = 1u;
    }
}

bool process_others_run(void)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t self = current_pid_get();
    bool found = false;
    for (int32_t pid = 1; pid < g_process_capacity && !found; ++pid) {
        found = pid != self && g_processes[pid].state == PROCESS_STATE_RUNNING;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return found;
}

int process_current_set_never_blocks(int on)
{
    const int32_t tid = current_pid_get();
    if (!is_valid_pid(tid)) {
        return 0;
    }
    const int before = g_processes[tid].never_blocks;
    g_processes[tid].never_blocks = on != 0 ? 1u : 0u;
    return before;
}

int process_current_never_blocks(void)
{
    const int32_t tid = current_pid_get();
    return is_valid_pid(tid) && g_processes[tid].never_blocks != 0u;
}

int process_task_is_live(int32_t tid)
{
    return is_valid_pid(tid) && g_processes[tid].state != PROCESS_STATE_UNUSED &&
           !process_is_dead(&g_processes[tid]);
}

int process_fatal_signal_waits(void)
{
    int fatal = 0;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t tid = current_pid_get();
    if (is_valid_pid(tid)) {
        const process_t *owner = signal_table(&g_processes[tid]);
        uint64_t ready = (g_processes[tid].pending_signals | owner->shared_signals) &
                         (~g_processes[tid].signal_mask | PROCESS_SIGNAL_UNBLOCKABLE);
        for (; ready != 0u && !fatal; ready &= ready - 1u) {
            const int32_t signum = __builtin_ctzll(ready) + 1;
            const int action = signal_default_action(signum);
            fatal = signum == 9 || (owner->signal_handlers[signum] == 0u &&
                                    action != SIGNAL_ACTION_IGNORE &&
                                    action != SIGNAL_ACTION_STOP);
        }
        fatal = fatal || process_is_dead(&g_processes[tid]);
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return fatal;
}

int process_block_current(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    int32_t pid = current_pid_get();
    if (!is_valid_pid(pid) ||
        g_processes[pid].state == PROCESS_STATE_UNUSED ||
        g_processes[pid].state == PROCESS_STATE_DEAD ||
        g_processes[pid].state == PROCESS_STATE_ZOMBIE) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    if (g_processes[pid].wake_pending > 0u) {
        g_processes[pid].wake_pending--;
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return 0;
    }

    uint64_t now_ns = process_perf_now_ns();
    if (g_sleep_deadline_ns != NULL) {
        g_sleep_deadline_ns[pid] = 0u;
    }
    g_processes[pid].state = PROCESS_STATE_BLOCKED;
    g_processes[pid].block_count++;
    g_processes[pid].blocked_since_ns = now_ns;
    g_processes[pid].ready_since_ns = 0u;
    process_scheduler_request_reschedule();
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

static int process_wake_locked(process_t *proc)
{
    const int32_t pid = (int32_t)(proc - g_processes);
    if (g_sleep_deadline_ns != NULL) {
        g_sleep_deadline_ns[pid] = 0u;
    }
    if (proc->state == PROCESS_STATE_BLOCKED) {
        uint64_t now_ns = process_perf_now_ns();
        if (proc->blocked_since_ns != 0u && now_ns >= proc->blocked_since_ns) {
            proc->blocked_ns += now_ns - proc->blocked_since_ns;
        }
        proc->blocked_since_ns = 0u;
        proc->wake_count++;
        proc->state = PROCESS_STATE_READY;
        proc->wake_boost = 1u;
        process_perf_mark_ready_locked(proc, now_ns);
        process_scheduler_request_reschedule();
        return proc->rt_policy != 0u ? 2 : 1;
    }
    if (proc->state != PROCESS_STATE_UNUSED && proc->state != PROCESS_STATE_DEAD &&
        proc->state != PROCESS_STATE_ZOMBIE) {
        proc->wake_pending = 1u;
    }
    return 0;
}

int process_wake_pid(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(pid)) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    const int kick = process_wake_locked(&g_processes[pid]);
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    process_wake_kick(pid, kick);
    return 0;
}

int process_set_rt_policy(int32_t tid, uint8_t policy, uint8_t priority)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(tid) || g_processes[tid].state == PROCESS_STATE_UNUSED) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    g_processes[tid].rt_policy = policy;
    g_processes[tid].rt_priority = priority;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int process_get_rt_policy(int32_t tid, uint8_t *policy, uint8_t *priority)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (!is_valid_pid(tid) || g_processes[tid].state == PROCESS_STATE_UNUSED) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -3;
    }
    if (policy) *policy = g_processes[tid].rt_policy;
    if (priority) *priority = g_processes[tid].rt_priority;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int32_t process_waitpid(int32_t pid, int32_t *status_out, int32_t options)
{
    return process_waitpid_ex(pid, status_out, options, NULL);
}

static int process_group_on_cpu_locked(int32_t pid)
{
    if (process_scheduler_pid_in_use_on_any_cpu(pid)) {
        return 1;
    }
    for (int32_t i = 0; i < g_process_capacity; ++i) {
        const process_t *t = &g_processes[i];
        if (t->is_thread && t->memory_owner_pid == pid &&
            t->state != PROCESS_STATE_UNUSED &&
            process_scheduler_pid_in_use_on_any_cpu(i)) {
            return 1;
        }
    }
    return 0;
}

static int wait_child_matches(const process_t *child, int32_t my_pid, int kind,
                              int32_t id)
{
    if (child->state == PROCESS_STATE_UNUSED || child->state == PROCESS_STATE_DEAD ||
        child->is_thread || child->parent_pid != my_pid) {
        return 0;
    }
    if (kind == PROCESS_WAIT_PID) {
        return (int32_t)(child - g_processes) == id;
    }
    if (kind == PROCESS_WAIT_GROUP) {
        const int32_t pgid = child->pgid >= 0 ? child->pgid
                                              : (int32_t)(child - g_processes);
        return pgid == id;
    }
    return 1;
}

static bool traced_matches(const process_t *proc, int kind, int32_t id)
{
    if (kind == PROCESS_WAIT_PID) {
        return (int32_t)(proc - g_processes) == id;
    }
    return kind != PROCESS_WAIT_GROUP || proc->pgid == id;
}

int32_t process_wait_child(int kind, int32_t id, uint32_t what,
                           process_wait_result_t *out)
{
    const int32_t my_pid = process_get_current_pid();
    if (my_pid < 0) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t found = -1;
    bool watched = false;
    out->settling = false;
    for (int32_t i = 1; i < g_process_capacity; ++i) {
        process_t *child = &g_processes[i];
        if (child->trace.tracer != 0 && child->state != PROCESS_STATE_UNUSED &&
            child->trace.tracer == my_pid && traced_matches(child, kind, id)) {
            found = found < 0 ? 0 : found;
            out->pid = i;
            out->uid = child->uid;
            out->runtime_ns = child->runtime_ns;
            if (process_trace_report_locked(child, my_pid, what, out) != 0) {
                found = i;
                break;
            }
        }
        if (i == my_pid || !wait_child_matches(child, my_pid, kind, id)) {
            continue;
        }
        if (found < 0) {
            found = 0;
        }
        out->pid = i;
        out->uid = child->uid;
        out->runtime_ns = child->runtime_ns + child->dead_threads_ns + child->children_ns;
        if (child->state == PROCESS_STATE_ZOMBIE) {
            if ((what & PROCESS_WAIT_EXITED) == 0u || child->teardown_pending ||
                (child->trace.tracer != 0 && child->trace.tracer != my_pid) ||
                process_group_on_cpu_locked(i)) {
                out->settling |= child->ended != 0u && (what & PROCESS_WAIT_EXITED) != 0u &&
                                 (child->trace.tracer == 0 || child->trace.tracer == my_pid);
                continue;
            }
            out->code = process_end_code(child);
            out->status = child->exit_by_signal ? (int32_t)child->exit_term_signal
                                                : child->exit_status;
            if ((what & PROCESS_WAIT_KEEP) == 0u) {
                g_processes[my_pid].children_ns += out->runtime_ns;
                watched = child->handle != PROCESS_HANDLE_NONE;
                release_process_resources(child);
                reset_process_slot(child);
                child->slot_freed_ns = process_perf_now_ns();
            }
            found = i;
            break;
        }
        if (child->stop_report == STOP_REPORT_STOPPED &&
            (what & PROCESS_WAIT_STOPPED) != 0u) {
            out->code = PROCESS_CLD_STOPPED;
            out->status = child->stop_signal;
        } else if (child->stop_report == STOP_REPORT_CONTINUED &&
                   (what & PROCESS_WAIT_CONTINUED) != 0u) {
            out->code = PROCESS_CLD_CONTINUED;
            out->status = SIGNAL_CONT;
        } else {
            continue;
        }
        if ((what & PROCESS_WAIT_KEEP) == 0u) {
            child->stop_report = STOP_REPORT_NONE;
        }
        found = i;
        break;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    if (watched) {
        poll_wait_notify();
    }
    return found;
}

int32_t process_waitpid_ex(int32_t pid, int32_t *status_out, int32_t options,
                           int32_t *term_signal_out)
{
    (void)options;
    if (term_signal_out != NULL) {
        *term_signal_out = 0;
    }
    process_wait_result_t result;
    const int32_t child = process_wait_child(pid > 0 ? PROCESS_WAIT_PID : PROCESS_WAIT_ANY,
                                             pid, PROCESS_WAIT_EXITED, &result);
    if (child <= 0) {
        return child;
    }
    const int signaled = result.code == PROCESS_CLD_KILLED || result.code == PROCESS_CLD_DUMPED;
    if (status_out != NULL) {
        *status_out = signaled ? 128 + result.status : result.status;
    }
    if (term_signal_out != NULL && signaled) {
        *term_signal_out = result.status;
    }
    return child;
}

int32_t process_getppid(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t pid = current_pid_get();
    int32_t ppid = -1;
    if (is_valid_pid(pid)) {
        process_t *owner = process_memory_owner_locked(&g_processes[pid]);
        if (owner != NULL) {
            ppid = owner->parent_pid;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return ppid;
}

int32_t process_get_parent_pid(int32_t pid)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t ppid = -1;
    if (is_valid_pid(pid)) {
        ppid = g_processes[pid].parent_pid;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return ppid;
}
int32_t process_terminate(int32_t pid)
{
    if (pid < 0 || pid >= g_process_capacity) return -1;
    if (pid == current_pid_get()) {
        process_exit_current();
        return 0;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = &g_processes[pid];
    if (proc->state == PROCESS_STATE_UNUSED || proc->state == PROCESS_STATE_DEAD) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    proc->state = PROCESS_STATE_DEAD;
    if (!process_scheduler_pid_in_use_on_any_cpu(pid)) {
        release_process_resources(proc);
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int32_t process_get_full_info(int32_t pid, void *info_out)
{
    if (pid < 0 || pid >= g_process_capacity) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = &g_processes[pid];
    if (proc->state == PROCESS_STATE_UNUSED) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    struct full_info {
        int32_t pid;
        int32_t parent_pid;
        uint8_t state;
        uint8_t reserved[7];
        char    name[64];
        uint64_t total_ticks;
        uint64_t memory_usage;
    } *info = info_out;

    info->pid = pid;
    info->parent_pid = proc->parent_pid;
    info->state = proc->state;

    info->reserved[0] = proc->priority;
    for (int i = 0; i < 64; i++) info->name[i] = proc->name[i];
    info->total_ticks = proc->total_ticks;

    uint64_t usage = 0;
    if (proc->user_heap_cursor > proc->user_heap_base) {
        usage += (proc->user_heap_cursor - proc->user_heap_base);
    }
    if (proc->user_stack_top > proc->user_stack_base) {
        usage += (proc->user_stack_top - proc->user_stack_base);
    }
    info->memory_usage = usage;

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

static uint64_t process_memory_usage_locked(const process_t *proc)
{
    if (proc == NULL) {
        return 0;
    }
    uint64_t usage = 0;
    if (proc->user_heap_cursor > proc->user_heap_base) {
        usage += (proc->user_heap_cursor - proc->user_heap_base);
    }
    if (proc->user_stack_top > proc->user_stack_base) {
        usage += (proc->user_stack_top - proc->user_stack_base);
    }
    return usage;
}

static uint64_t g_memreport_last_ns;
static spinlock_t g_memreport_lock;

static void memreport_line(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

static void memreport_line(const char *fmt, ...)
{
    char line[224];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    serial_write_string(line);
}

#define MEMREPORT_KIB(pages) ((unsigned long long)((pages) * (PAGE_SIZE / 1024u)))
#define MEMREPORT_MIB(bytes) ((unsigned long long)((bytes) >> 20))

void process_debug_memory_report(const char *why, int force)
{
    const uint64_t now = timer_monotonic_ns();
    if (!force) {
        const uint64_t last = __atomic_load_n(&g_memreport_last_ns, __ATOMIC_RELAXED);
        if (last != 0u && now - last < 5000000000ull) {
            return;
        }
    }

    if (__atomic_exchange_n(&g_memreport_lock.value, 1u, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }
    __atomic_store_n(&g_memreport_last_ns, now, __ATOMIC_RELAXED);

    uint32_t tmpfs_files = 0, eager_count = 0;
    uint64_t tmpfs_shared = 0, eager_bytes = 0;
    const uint64_t tmpfs_bytes = tmpfs_debug_bytes(&tmpfs_files, &tmpfs_shared);
    linux_mmap_debug_eager_stats(&eager_count, &eager_bytes);
    memreport_line("[mem] report (%s) at %llu ms: free %llu MiB of %llu MiB; "
                   "kernel heap used %llu MiB\n",
                   why != NULL ? why : "-", (unsigned long long)(now / 1000000ull),
                   MEMREPORT_MIB(memory_free_pages() * PAGE_SIZE),
                   MEMREPORT_MIB(get_total_memory_pages() * PAGE_SIZE),
                   MEMREPORT_MIB(get_used_memory()));
    memreport_line("[mem]   tmpfs %llu MiB in %u files (+%llu MiB mapped shared); "
                   "shm objects %llu MiB in %u\n",
                   MEMREPORT_MIB(tmpfs_bytes), tmpfs_files, MEMREPORT_MIB(tmpfs_shared),
                   MEMREPORT_MIB(shared_memory_debug_pages() * PAGE_SIZE),
                   shared_memory_object_count());
    swap_stats_t swap;
    swap_get_stats(&swap);
    memreport_line("[mem]   swap %llu MiB held in %llu MiB; pages out %llu, in %llu\n",
                   MEMREPORT_MIB(swap.used_pages * PAGE_SIZE),
                   MEMREPORT_MIB(swap.pool_pages * PAGE_SIZE),
                   (unsigned long long)swap.pages_out, (unsigned long long)swap.pages_in);
    uint32_t cache_unmapped = 0;
    const uint32_t cache_pages = filemap_debug_shared_pages(&cache_unmapped);
    memreport_line("[mem]   filemap %u/%u records; file maps read eagerly for want of "
                   "a record: %u (%llu MiB); shared file pages %llu MiB "
                   "(%llu MiB unmapped)\n",
                   filemap_debug_count(-1), filemap_debug_capacity(),
                   eager_count, MEMREPORT_MIB(eager_bytes),
                   MEMREPORT_MIB((uint64_t)cache_pages * PAGE_SIZE),
                   MEMREPORT_MIB((uint64_t)cache_unmapped * PAGE_SIZE));
    uint64_t rs[3];
    filemap_debug_read_stats(rs);
    memreport_line("[mem]   file faults %llu read %llu MiB in %llu ms; cow copies %llu\n",
                   (unsigned long long)rs[0], MEMREPORT_MIB(rs[1] * PAGE_SIZE),
                   (unsigned long long)(rs[2] / 1000000ull),
                   (unsigned long long)paging_debug_cow_copies());
    uint64_t cs[8];
    filemap_debug_cache_stats(cs);
    memreport_line("[mem]   file page cache: %llu hits, %llu inserts, %llu refused (full); "
                   "%llu sweeps (%llu ms) freed %llu; dropped on file change %llu, "
                   "stale reads not entered %llu\n",
                   (unsigned long long)cs[0], (unsigned long long)cs[1],
                   (unsigned long long)cs[2], (unsigned long long)cs[3],
                   (unsigned long long)(cs[4] / 1000000ull), (unsigned long long)cs[5],
                   (unsigned long long)cs[6], (unsigned long long)cs[7]);

    uint64_t irq = irq_save_disable();
    if (__atomic_exchange_n(&g_process_table_lock.value, 1u, __ATOMIC_ACQUIRE) != 0u) {
        irq_restore(irq);
        serial_write_string("[mem]   (process table busy: no per-process breakdown)\n");
        __atomic_store_n(&g_memreport_lock.value, 0u, __ATOMIC_RELEASE);
        return;
    }
    uint64_t total_own = 0, total_shared = 0, total_tables = 0;
    uint32_t spaces = 0;
    for (int32_t i = 0; i < g_process_capacity; ++i) {
        const process_t *p = &g_processes[i];
        if (p->state == PROCESS_STATE_UNUSED || p->cr3 == 0u) {
            continue;
        }

        int seen = 0;
        uint32_t threads = 0;
        for (int32_t j = 0; j < g_process_capacity; ++j) {
            const process_t *q = &g_processes[j];
            if (q->state == PROCESS_STATE_UNUSED || q->cr3 != p->cr3) continue;
            if (j < i) { seen = 1; break; }
            ++threads;
        }
        if (seen) {
            continue;
        }
        uint64_t shared = 0, tables = 0;
        const uint64_t own = paging_debug_count_user_pages(p->cr3, &shared, &tables);
        total_own += own;
        total_shared += shared;
        total_tables += tables;
        ++spaces;
        memreport_line("[mem]   pid %3d %-24.24s st=%u thr=%2u rss %7llu KiB (shared %7llu) "
                       "tables %5llu KiB filemap %u\n",
                       (int)i, p->name, (unsigned)p->state, threads,
                       MEMREPORT_KIB(own), MEMREPORT_KIB(shared), MEMREPORT_KIB(tables),
                       filemap_debug_count(i));
    }
    __atomic_store_n(&g_process_table_lock.value, 0u, __ATOMIC_RELEASE);
    irq_restore(irq);
    memreport_line("[mem]   %u address spaces: rss %llu MiB (of it shared by fork or the "
                   "file page cache %llu MiB, counted once per sharer), page tables %llu MiB\n",
                   spaces, MEMREPORT_MIB(total_own * PAGE_SIZE),
                   MEMREPORT_MIB(total_shared * PAGE_SIZE),
                   MEMREPORT_MIB(total_tables * PAGE_SIZE));
    __atomic_store_n(&g_memreport_lock.value, 0u, __ATOMIC_RELEASE);
}

int32_t process_get_perf_info(int32_t pid, process_perf_info_t *info_out)
{
    if (info_out == NULL || pid < 0 || pid >= g_process_capacity) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = &g_processes[pid];
    if (proc->state == PROCESS_STATE_UNUSED) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    uint64_t now_ns = process_perf_now_ns();
    uint64_t runtime_ns = proc->runtime_ns;
    if (proc->state == PROCESS_STATE_RUNNING &&
        proc->last_scheduled_ns != 0u &&
        now_ns >= proc->last_scheduled_ns) {
        runtime_ns += now_ns - proc->last_scheduled_ns;
    }
    uint64_t blocked_ns = proc->blocked_ns;
    if (proc->state == PROCESS_STATE_BLOCKED &&
        proc->blocked_since_ns != 0u &&
        now_ns >= proc->blocked_since_ns) {
        blocked_ns += now_ns - proc->blocked_since_ns;
    }

    memset(info_out, 0, sizeof(*info_out));
    info_out->pid = pid;
    info_out->parent_pid = proc->parent_pid;
    info_out->state = proc->state;
    memcpy(info_out->name, proc->name, sizeof(info_out->name));
    info_out->runtime_ns = runtime_ns;
    info_out->ready_wait_ns = proc->ready_wait_ns;
    info_out->max_ready_wait_ns = proc->max_ready_wait_ns;
    info_out->context_switches = proc->context_switches;
    info_out->voluntary_switches = proc->voluntary_switches;
    info_out->involuntary_switches = proc->involuntary_switches;
    info_out->syscalls = proc->syscalls;
    info_out->ipc_send = proc->ipc_send;
    info_out->ipc_recv = proc->ipc_recv;
    info_out->block_count = proc->block_count;
    info_out->wake_count = proc->wake_count;
    info_out->blocked_ns = blocked_ns;
    info_out->display_present_calls = proc->display_present_calls;
    info_out->display_rects = proc->display_rects;
    info_out->display_bytes = proc->display_bytes;
    info_out->memory_usage = process_memory_usage_locked(proc);
    info_out->page_fault_count = proc->page_fault_count;
    process_t *owner = process_memory_owner_locked(proc);
    info_out->owner_pid = (owner != NULL && owner != proc)
                              ? (int32_t)(owner - g_processes) : pid;
    info_out->is_thread = proc->is_thread ? 1u : 0u;
    info_out->priority = proc->priority;
    info_out->abi_mode = proc->abi_mode;
    info_out->disk_read_bytes = proc->disk_read_bytes;
    info_out->disk_write_bytes = proc->disk_write_bytes;
    info_out->gpu_3d_ns = proc->gpu_3d_ns;
    info_out->gpu_copy_ns = proc->gpu_copy_ns;

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return 0;
}

void process_perf_note_syscall(int32_t pid)
{
    if (is_valid_pid(pid)) {
        __atomic_fetch_add(&g_processes[pid].syscalls, 1u, __ATOMIC_RELAXED);
    }
}

void process_debug_note_syscall(int32_t pid, uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3)
{
    if (is_valid_pid(pid)) {
        process_t *p = &g_processes[pid];
        p->dbg_sys[0] = nr; p->dbg_sys[1] = a1; p->dbg_sys[2] = a2; p->dbg_sys[3] = a3;
    }
}

void process_debug_task_report(void)
{
    uint64_t now_ns = process_perf_now_ns();
    for (int32_t pid = 0; pid < g_process_capacity; ++pid) {
        process_t *p = &g_processes[pid];
        uint32_t st = (uint32_t)p->state;
        if (st == PROCESS_STATE_UNUSED) {
            continue;
        }
        uint64_t rt = p->runtime_ns;
        if (st == PROCESS_STATE_RUNNING && p->last_scheduled_ns != 0u && now_ns >= p->last_scheduled_ns) {
            rt += now_ns - p->last_scheduled_ns;
        }
        uint64_t bl = (st == PROCESS_STATE_BLOCKED && p->blocked_since_ns != 0u && now_ns >= p->blocked_since_ns)
                          ? (now_ns - p->blocked_since_ns) / 1000000u : 0u;
        memreport_line("[task] %d %.24s st=%u own=%d thr=%u rt=%llums bl=%llums sc=%llu cs=%llu/%llu wk=%llu pf=%llu sys=%llu(%llx,%llx,%llx)\n",
               pid, p->name, st, p->memory_owner_pid, (unsigned)p->is_thread,
               (unsigned long long)(rt / 1000000u), (unsigned long long)bl,
               (unsigned long long)p->syscalls,
               (unsigned long long)p->voluntary_switches, (unsigned long long)p->involuntary_switches,
               (unsigned long long)p->wake_count, (unsigned long long)p->page_fault_count,
               (unsigned long long)p->dbg_sys[0], (unsigned long long)p->dbg_sys[1],
               (unsigned long long)p->dbg_sys[2], (unsigned long long)p->dbg_sys[3]);
        if (st == PROCESS_STATE_BLOCKED && (p->dbg_sys[0] == 98u || p->dbg_sys[0] == 202u) && p->cr3 != 0u) {
            uint64_t va = p->dbg_sys[1];
            const uint64_t leaf = paging_debug_leaf_pte(p->cr3, va & ~0xFFFull);
            uint64_t ph = (leaf & PAGE_PRESENT) != 0u ? leaf & PAGE_FRAME_MASK : 0u;
            if (ph != 0u && (va & 0xFFFull) <= 0xFF0ull) {
                const uint32_t *w = (const uint32_t *)user_page_ptr((ph & ~0xFFFull) + (va & 0xFFFull));
                memreport_line("[task]   futex@%llx: %08x %08x %08x %08x\n", (unsigned long long)va,
                               w[0], w[1], w[2], w[3]);
            }
        }
    }
}

void process_perf_note_ipc_send(int32_t pid)
{
    if (is_valid_pid(pid)) {
        __atomic_fetch_add(&g_processes[pid].ipc_send, 1u, __ATOMIC_RELAXED);
    }
}

void process_perf_note_ipc_recv(int32_t pid)
{
    if (is_valid_pid(pid)) {
        __atomic_fetch_add(&g_processes[pid].ipc_recv, 1u, __ATOMIC_RELAXED);
    }
}

void process_perf_note_display(int32_t pid, uint32_t rect_count, uint64_t bytes)
{
    if (is_valid_pid(pid)) {
        process_t *proc = &g_processes[pid];
        __atomic_fetch_add(&proc->display_present_calls, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&proc->display_rects, rect_count, __ATOMIC_RELAXED);
        __atomic_fetch_add(&proc->display_bytes, bytes, __ATOMIC_RELAXED);
    }
}

void process_perf_note_disk(int32_t pid, bool write, uint64_t bytes)
{
    if (is_valid_pid(pid)) {
        process_t *proc = &g_processes[pid];
        __atomic_fetch_add(write ? &proc->disk_write_bytes
                                 : &proc->disk_read_bytes,
                           bytes, __ATOMIC_RELAXED);
    }
}

void process_perf_note_gpu(int32_t pid, uint32_t engine, uint64_t busy_ns)
{
    if (is_valid_pid(pid) && busy_ns != 0u) {
        process_t *proc = &g_processes[pid];
        __atomic_fetch_add(engine == PROCESS_GPU_ENGINE_3D ? &proc->gpu_3d_ns
                                                           : &proc->gpu_copy_ns,
                           busy_ns, __ATOMIC_RELAXED);
    }
}

int32_t process_get_capacity(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    int32_t capacity = g_process_capacity;
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return capacity;
}

int32_t process_count_threads(int32_t owner_pid)
{
    if (owner_pid < 0) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    if (owner_pid >= g_process_capacity) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }
    int32_t count = 0;
    for (int32_t i = 0; i < g_process_capacity; ++i) {
        process_t *proc = &g_processes[i];
        if (proc->state == PROCESS_STATE_UNUSED ||
            proc->state == PROCESS_STATE_DEAD) {
            continue;
        }
        int32_t effective_owner = proc->is_thread ? proc->memory_owner_pid : i;
        if (effective_owner == owner_pid) {
            ++count;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return count;
}

int32_t process_next_thread_of(int32_t owner_pid, int32_t after)
{
    if (owner_pid < 0) {
        return -1;
    }
    int32_t start = (after < 0) ? 0 : after + 1;
    if (start < 0) {
        return -1;
    }
    int32_t found = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    for (int32_t i = start; i < g_process_capacity; ++i) {
        process_t *proc = &g_processes[i];
        if (proc->state == PROCESS_STATE_UNUSED ||
            proc->state == PROCESS_STATE_DEAD ||
            (proc->is_thread && proc->state == PROCESS_STATE_ZOMBIE)) {
            continue;
        }
        int32_t effective_owner = proc->is_thread ? proc->memory_owner_pid : i;
        if (effective_owner == owner_pid) {
            found = i;
            break;
        }
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return found;
}

int32_t process_next_live_pid(int32_t after)
{
    int32_t start = (after < 0) ? 0 : after + 1;
    if (start < 0) {
        return -1;
    }
    int32_t found = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    const int32_t init = process_pidns_init_locked(current_pid_get());
    for (int32_t i = start; i < g_process_capacity; ++i) {
        uint8_t state = g_processes[i].state;
        if (state == PROCESS_STATE_UNUSED || state == PROCESS_STATE_DEAD ||
            state == PROCESS_STATE_ZOMBIE) {
            continue;
        }
        if (g_processes[i].is_thread || !process_is_visible_locked(i, init)) {
            continue;
        }
        found = i;
        break;
    }
    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);
    return found;
}

void process_record_page_fault(int32_t pid, uint64_t fault_addr, uint64_t rip,
                               uint32_t error_code, int is_guard)
{
    if (pid < 0 || pid >= g_process_capacity) return;
    process_t *proc = &g_processes[pid];
    __atomic_fetch_add(&proc->page_fault_count, 1u, __ATOMIC_RELAXED);
    proc->last_pf_addr = fault_addr;
    proc->last_pf_rip = rip;
    proc->last_pf_error = error_code;
    proc->has_crashed = 1;
    if (is_guard) {
        strncpy(proc->crash_reason, "STACK_OVERFLOW", sizeof(proc->crash_reason) - 1);
    } else {
        strncpy(proc->crash_reason, "PAGE_FAULT", sizeof(proc->crash_reason) - 1);
    }
}

typedef struct {
    int32_t pid;
    int32_t parent_pid;
    uint8_t state;
    uint8_t reserved[7];
    char name[64];
    uint64_t page_fault_count;
    uint64_t last_pf_addr;
    uint64_t last_pf_rip;
    uint32_t last_pf_error;
    uint8_t has_crashed;
    char crash_reason[64];
    int32_t exit_status;
} process_debug_info_kernel_t;

typedef struct {
    uint64_t total_page_faults;
    uint32_t process_count;
    uint64_t uptime_ms;
    uint64_t total_memory;
    uint64_t used_memory;
} os_debug_info_kernel_t;

int32_t process_get_debug_info(int32_t pid, void *info_out)
{
    if (info_out == NULL || pid < 0 || pid >= g_process_capacity) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);
    process_t *proc = &g_processes[pid];
    if (proc->state == PROCESS_STATE_UNUSED) {
        spinlock_unlock(&g_process_table_lock);
        irq_restore(irq_flags);
        return -1;
    }

    process_debug_info_kernel_t di = {0};
    di.pid = pid;
    di.parent_pid = proc->parent_pid;
    di.state = proc->state;
    memcpy(di.name, proc->name, sizeof(di.name));
    di.page_fault_count = proc->page_fault_count;
    di.last_pf_addr = proc->last_pf_addr;
    di.last_pf_rip = proc->last_pf_rip;
    di.last_pf_error = proc->last_pf_error;
    di.has_crashed = proc->has_crashed;
    memcpy(di.crash_reason, proc->crash_reason, sizeof(di.crash_reason));
    di.exit_status = proc->exit_status;

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    memcpy(info_out, &di, sizeof(di));
    return 0;
}

int32_t process_get_os_debug(void *info_out)
{
    if (info_out == NULL) return -1;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_process_table_lock);

    os_debug_info_kernel_t od = {0};
    uint64_t now_ns = process_perf_now_ns();
    for (int32_t i = 0; i < g_process_capacity; ++i) {
        process_t *proc = &g_processes[i];
        if (proc->state == PROCESS_STATE_UNUSED) continue;
        od.total_page_faults += proc->page_fault_count;
        od.process_count++;
    }

    spinlock_unlock(&g_process_table_lock);
    irq_restore(irq_flags);

    od.uptime_ms = now_ns / 1000000ULL;
    od.total_memory = get_total_memory_pages() * 4096ULL;
    od.used_memory = get_used_memory();

    memcpy(info_out, &od, sizeof(od));
    return 0;
}
