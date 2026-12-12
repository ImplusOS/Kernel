#pragma once

#include <stdint.h>
#include "kernel/config.h"
#include "ProcessManager.h"

/* Per-process/-thread kernel stack. This is the stack the CPU switches to on a
 * syscall (SYSCALL_KERNEL_RSP) and on an interrupt/exception from CPL3
 * (TSS.RSP0). It is a plain heap allocation with NO guard page, so an overflow
 * silently corrupts adjacent heap objects and surfaces later as a random panic
 * or triple-fault reboot. The Linux-ABI compat layer plus Chromium's deeply
 * nested glibc syscalls (and fault handlers that now run scheduler/demand-page
 * code on this stack) blew past the old 32 KiB. 128 KiB gives real headroom;
 * process_kstack_canary_check() converts any residual overflow into a clean,
 * deterministic panic instead of heap corruption. */
#define PROCESS_KERNEL_STACK_SIZE (128 * 1024)

/* Sentinel written to the lowest 16 bytes of every kernel stack right after
 * allocation; checked on each context switch. If it is gone, something wrote
 * past the bottom of the stack. */
#define PROCESS_KSTACK_CANARY 0x9E3779B97F4A7C15ULL
#define PROCESS_USER_ALLOC_MAX 4096
#define PROCESS_SIGNAL_MAX 32
#define PROCESS_FPU_STATE_SIZE 544U

#define PROCESS_STATE_UNUSED  0
#define PROCESS_STATE_READY   1
#define PROCESS_STATE_RUNNING 2
#define PROCESS_STATE_DEAD    3
#define PROCESS_STATE_INIT    4
#define PROCESS_STATE_ZOMBIE  5
#define PROCESS_STATE_BLOCKED 6

#ifndef PROCESS_ABI_IMPLUS
#define PROCESS_ABI_IMPLUS 0
#endif
#ifndef PROCESS_ABI_LINUX
#define PROCESS_ABI_LINUX  1
#endif

typedef struct {
    uint8_t used;
    uint64_t addr;
    uint64_t size;   /* was uint32_t: mmap() reservations can exceed 4 GiB */
} user_alloc_t;

typedef struct __attribute__((aligned(16))) {
    uint8_t state;
    uint8_t is_thread;
    uint8_t thread_detached;
    uint8_t abi_mode;
    uint8_t user_stack_exchanged;
    process_capability_mask_t capability_mask;
    uint64_t entry;
    uint64_t saved_rsp;
    uint64_t saved_user_rsp;
    uint64_t main_phdr_vaddr;
    uint64_t main_phent;
    uint64_t main_phnum;
    uint8_t  fpu_state[PROCESS_FPU_STATE_SIZE] __attribute__((aligned(16)));

    uint64_t fs_base;
    uint64_t gs_base;
    /* Set when saved_rsp's frame alone cannot resume this task: it was
     * preempted by the timer in user mode, or rt_sigreturn is putting back a
     * context interrupted there. The frame's RCX/R11 slots then carry
     * RIP/RFLAGS as usual, and these carry the task's real RCX/R11, handed to
     * the exit path via syscall_set_full_restore() when it next runs. */
    uint8_t  full_restore;
    uint64_t full_rcx;
    uint64_t full_r11;
    /* Linux i386 (PROCESS_ABI_LINUX_I386) threads, x86_64 only: the three
     * set_thread_area() descriptors (raw GDT entries 12..14, loaded into the
     * CPU's GDT whenever the thread runs) and the FS/GS selectors it last
     * had loaded -- glibc keeps its thread pointer in %gs. A 32-bit task
     * always returns through IRETQ with full_rcx as its real ECX, so every
     * entry from it keeps full_rcx current. */
    uint64_t compat_tls[3];
    uint16_t compat_fs_sel;
    uint16_t compat_gs_sel;
    /* Linux i386, memory owner only: which pages of [USER32_MMAP_BASE,
     * USER32_MMAP_LIMIT) are handed out (one bit per page), so munmap()ed
     * address space can be reused -- the 64-bit arena is a bump cursor over
     * 15 TiB, which a 32-bit window cannot afford. */
    uint64_t *compat_vm_map;

    uint64_t cr3;
    uint8_t *kernel_stack_base;
    uint64_t kernel_stack_top;
    uint64_t user_code_base;
    uint64_t user_code_limit;
    uint64_t user_heap_base;
    uint64_t user_heap_cursor;
    uint64_t user_heap_limit;
    uint64_t user_heap_alloc_limit;
    uint64_t user_heap_guard_page;
    /* The program break (brk/sbrk), which glibc's malloc grows as one
     * contiguous arena. It gets a window of its own, disjoint from the
     * user_heap_cursor bump allocator: those two used to share a cursor, so a
     * dlopen()ed shared object could be mapped straight on top of memory
     * malloc had already handed out. See process_set_heap_cursor(). */
    uint64_t user_brk_base;
    uint64_t user_brk_cursor;
    uint64_t user_brk_limit;
    uint64_t user_stack_base;
    uint64_t user_stack_top;
    uint64_t user_stack_guard_page;
    /* Bump cursor into the USER_MMAP anon arena (lazily-committed mmap()).
     * Shared across threads of a process (they share the address space);
     * copied on fork. */
    uint64_t user_mmap_cursor;
    uint32_t timeslice;
    uint8_t  priority;
    /* sched_setscheduler(SCHED_FIFO/SCHED_RR): picked ahead of everything
     * else, and a wakeup gets it a CPU at once (see
     * process_scheduler_pick_next / process_scheduler_kick_for). Chromium's
     * audio threads ask for this; without it their replies to the audio
     * service arrived after its deadline and came out as silence. */
    uint8_t  rt_policy;     /* 0 = SCHED_OTHER, 1 = FIFO, 2 = RR */
    uint8_t  rt_priority;
    /* Set when a blocked task is woken, cleared when it next runs: such a
     * task is picked ahead of ones that were merely preempted, which keeps
     * event-driven threads (input, compositing, IPC) responsive under load. */
    uint8_t  wake_boost;
    uint64_t total_ticks;
    uint64_t runtime_ns;
    uint64_t ready_wait_ns;
    uint64_t max_ready_wait_ns;
    uint64_t context_switches;
    uint64_t voluntary_switches;
    uint64_t involuntary_switches;
    uint64_t syscalls;
    uint64_t ipc_send;
    uint64_t ipc_recv;
    uint64_t block_count;
    uint64_t wake_count;
    uint64_t blocked_ns;
    /* Wake-ahead-of-block credits. process_wake_pid() bumps this when the
     * target has not reached PROCESS_STATE_BLOCKED yet (it is still racing
     * towards process_block_current()); process_block_current() consumes a
     * credit instead of sleeping so a wake can never be lost to that window.
     * Both sides run under g_process_table_lock, so check-and-block and
     * check-and-wake are each atomic with respect to one another. */
    uint32_t wake_pending;
    uint64_t display_present_calls;
    uint64_t display_rects;
    uint64_t display_bytes;
    /* Bytes this task's requests moved to and from disks (IO_Stats.c), and
     * the GPU engine time its work occupied (GpuStats.c). */
    uint64_t disk_read_bytes;
    uint64_t disk_write_bytes;
    uint64_t gpu_3d_ns;
    uint64_t gpu_copy_ns;
    uint64_t last_scheduled_ns;
    /* When this slot -- and so this pid -- was last given back (find_free_slot
     * sweep). reset_process_slot() leaves it alone. 0 = never used. */
    uint64_t slot_freed_ns;
    uint64_t ready_since_ns;
    uint64_t blocked_since_ns;
    char     name[64];
    char     cwd[256];
    /* chroot(2). Empty means "/" -- the ordinary case. When set, every
     * absolute path a Linux-ABI process resolves is taken relative to this
     * directory, which is what makes Chromium's sandbox able to prove it has
     * dropped filesystem access: it chroots to an empty directory and then
     * CHECKs that /proc is no longer there. Inherited across fork and kept
     * across execve, as on Linux. */
    char     root_path[256];
    /* CLONE_FS: the process this one shares its filesystem root with, or -1.
     * clone(CLONE_FS) means "we two have one root and one cwd", and Chromium's
     * sandbox depends on it -- it does the chroot in a short-lived helper
     * cloned with CLONE_FS and expects the caller to come out chrooted. A
     * CLONE_VM clone is a separate process here (see linux_clone), so the
     * root has to be propagated explicitly rather than shared by construction. */
    int32_t  fs_share_pid;
    /* PID namespace: the real pid of the "init" of the namespace this process
     * lives in, or -1 for the root namespace. Inside a namespace that init
     * sees itself as pid 1 and everyone else keeps their real number; see
     * process_pid_as_seen_by_current(). That is all Chromium's sandbox asks
     * of a namespace -- its zygote and each renderer CHECK getpid() == 1 --
     * and it is not isolation: kill() and /proc still reach every process. */
    int32_t  pidns_init;
    /* fork() in progress (on the memory owner): the thread doing it, or -1.
     * While set, no other thread of the process is scheduled. Copy-on-write
     * fork rewrites the parent's page tables in place, and a sibling thread
     * that meanwhile unmapped a range (freeing a page table the walk was
     * about to write into) or took a fault on a page being downgraded left a
     * page table reused as data -- the corruption that killed Chromium's
     * zygote. Linux gets the same guarantee from holding mmap_lock across
     * fork. */
    int32_t  fork_hold_tid;
    /* Credentials a Linux program sees: getuid()/getgid() and friends, the
     * owner stat() reports for files, SCM_CREDENTIALS. Nothing in the kernel
     * enforces them; they exist because programs make decisions on them --
     * Chromium refuses to start its sandbox as root ("Running as root without
     * --no-sandbox is not supported"). 0 unless a launcher set them; passed on
     * to spawned and forked children and kept across execve. */
    uint32_t uid;
    uint32_t gid;
    /* Saved set-user/group-ID (POSIX). `uid`/`gid` stand for both the real
     * and the effective id; these are what a process may go back to. A
     * process whose uid is not 0 may only set its ids to uid or suid (gid or
     * sgid) -- see process_linux_set_ids(). Inherited like uid/gid. */
    uint32_t suid;
    uint32_t sgid;
    /* Entered a user namespace of its own (clone/unshare CLONE_NEWUSER):
     * it is root inside it and may set any id there, as on Linux --
     * Chromium's namespace sandbox does. Inherited. */
    uint8_t  userns;
    /* Absolute path the process was exec'd from. Backs /proc/self/exe (glibc /
     * Chromium read it via readlink to locate their own asset directory) and
     * argv[0] for Linux-ABI binaries. Empty for the idle/kernel tasks. */
    char     exe_path[256];
    char     launch_argument[512];
    int32_t parent_pid;
    /* POSIX process group and session (the leader's pid). A spawned program
     * starts both of its own; fork() inherits them; setpgid()/setsid()
     * change them. kill(0 / -pgid) reaches every process in a group. */
    int32_t pgid;
    int32_t sid;
    /* Killed by a signal; process_run_pending_teardowns() still has to
     * close what it held. Not reapable until it has. */
    uint8_t teardown_pending;
    int32_t memory_owner_pid;
    int32_t exit_status;
    /* Termination cause for POSIX wait-status encoding (wait4/waitid in the
     * Linux ABI). When exit_by_signal != 0 the process died from signal
     * exit_term_signal; otherwise exit_status carries the exit_group() code.
     * The native waitpid path ignores these and keeps its legacy convention. */
    uint8_t  exit_by_signal;
    uint8_t  exit_term_signal;
    /* prctl(PR_SET_PDEATHSIG): sent to this process when its parent exits.
     * Not inherited by fork. */
    uint8_t  pdeath_signal;
    uint64_t thread_stack_region_base;
    uint64_t thread_stack_region_size;
    /* The process's allocation table, PROCESS_USER_ALLOC_MAX entries (96 KiB),
     * on the heap. NULL until the process first allocates (or inherits one
     * through fork), and always NULL for a thread -- every user of it goes
     * through the memory owner. It used to be an array inside process_t,
     * which made the table 100 KiB per *slot*: every thread carried an
     * unused copy, ~50 MiB of kernel heap at 512 slots. */
    user_alloc_t *user_allocs;
    uint64_t signal_handlers[PROCESS_SIGNAL_MAX];
    /* Extended per-signal sigaction(2) state (TODO_Chromium_LinuxABI.md
     * 3.5): flags (SA_SIGINFO/SA_ONSTACK/SA_RESTART/SA_NODEFER/...),
     * sa_mask (blocked while the handler runs), and sa_restorer (glibc
     * always supplies one; used as the frame's return trampoline so a
     * plain `ret` from the handler reaches rt_sigreturn(2) instead of
     * jumping straight back into interrupted user code). */
    uint64_t signal_flags[PROCESS_SIGNAL_MAX];
    uint64_t signal_sa_mask[PROCESS_SIGNAL_MAX];
    uint64_t signal_restorer[PROCESS_SIGNAL_MAX];
    uint64_t altstack_sp;
    uint64_t altstack_size;
    uint32_t altstack_flags; /* 0, SS_DISABLE(2), or SS_ONSTACK(1, read-only/reported) */
    uint64_t signal_mask;
    uint32_t pending_signals;
    uint64_t clear_child_tid;
    uint64_t robust_list_head;
    uint64_t robust_list_length;
    uint64_t rseq_area;
    uint32_t rseq_sig;
    /* A blocking write(2)/writev(2) to a pipe that filled the pipe and is
     * being restarted to wait for room: which call (a hash of its number and
     * arguments) and how many bytes it has already written. See
     * linux_pipe_write_all() in Compat/Linux/Syscall_LinuxCompat.c. */
    uint64_t lx_write_key;
    uint64_t lx_write_done;

    uint64_t page_fault_count;
    uint64_t dbg_sys[4]; /* XLTDBG: last syscall nr + 3 args */
    uint64_t last_pf_addr;
    uint64_t last_pf_rip;
    uint32_t last_pf_error;
    uint8_t  has_crashed;
    char     crash_reason[64];
} process_t;

void process_scheduler_init(uint32_t timeslice_ticks);
int32_t process_scheduler_current_pid(void);
void process_scheduler_set_current_pid(int32_t pid);
void process_scheduler_set_leaving_pid(int32_t pid);
void process_scheduler_release_stale_pid(int32_t pid);
void process_scheduler_clear_leaving_pid(void);
int process_scheduler_pid_in_use_on_any_cpu(int32_t pid);
int32_t process_scheduler_pick_next(process_t *processes,
                                    int32_t capacity,
                                    int32_t current_pid);
void process_scheduler_on_tick(process_t *processes, int32_t capacity);
void process_scheduler_request_reschedule(void);
int process_scheduler_consume_reschedule(void);
void process_scheduler_prepare_run(process_t *proc);
/* Timer tick on an AP: counts down the running task's slice and requests a
 * reschedule on this CPU when it runs out. Lock-free, interrupt context. */
void process_scheduler_tick_cpu(void);
/* Idle this CPU until an interrupt (sti; hlt), marked as idle meanwhile. */
void process_scheduler_idle_wait(void);
/* A task just became ready: wake one idle CPU (if any) to run it. */
/* One past the highest process-table slot in use: slots at or above it are
 * all UNUSED, so the scheduler's pick scans only below it. Maintained by
 * find_free_slot() under the process table lock. */
extern int32_t g_process_slot_limit;
void process_scheduler_kick_idle_cpu(void);
/* Like process_scheduler_kick_idle_cpu(), for a real-time task: with no CPU
 * idle, preempt one that is running a non-real-time task. */
void process_scheduler_kick_for_rt(const process_t *processes, int32_t capacity);
void process_scheduler_add_idle_ns(uint64_t ns);
uint64_t process_scheduler_get_idle_ns(uint32_t cpu);
uint32_t process_scheduler_max_cpus(void);
void process_scheduler_debug_dump_cpus(void);

int scheduler_pid_held_for_fork(const process_t *processes, int32_t capacity,
                                int32_t pid);
