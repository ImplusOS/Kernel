#pragma once

#include "Core/Memory/Numa.h"
#include "Core/Process/ProcessTrace.h"
#include <stdint.h>
#include "Core/Process/Capability.h"
#include "Kernel/Config.h"
#include "ProcessLimits.h"
#include "ProcessManager.h"

#define PROCESS_KERNEL_STACK_SIZE (128 * 1024)

#define PROCESS_KSTACK_CANARY 0x9E3779B97F4A7C15ULL
#define PROCESS_USER_ALLOC_MAX 4096
#define PROCESS_SIGNAL_MAX 65
#define PROCESS_SIGNAL_CLASSIC 32
#define PROCESS_SIGNAL_BIT(n) (1ULL << ((uint32_t)(n) - 1u))
#define PROCESS_FPU_STATE_SIZE 544U

#define PROCESS_GROUPS_MAX 64u
#define PROCESS_UMASK_DEFAULT 022u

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

#define PROCESS_MMAP_HOLES 8

typedef struct {
    uint64_t start;
    uint64_t end;
} user_hole_t;

typedef struct {
    uint8_t used;
    uint64_t addr;
    uint64_t size;
} user_alloc_t;

#define PROCESS_STOPPED_GROUP 1u
#define PROCESS_STOPPED_TRACE 2u
#define PROCESS_STOPPED_FREEZE 4u
#define PROCESS_STOPPED_SLEEP 8u

typedef struct __attribute__((aligned(16))) process {
    uint8_t state;
    uint8_t is_thread;
    uint8_t thread_detached;
    uint8_t is_worker;
    uint8_t never_blocks;
    uint8_t abi_mode;
    uint8_t user_stack_exchanged;
    uint8_t serves_files;
    process_capability_mask_t capability_mask;
    uint64_t entry;
    uint64_t saved_rsp;
    uint64_t saved_user_rsp;
    uint64_t parked_stack;
    void (*worker_entry)(void *argument);
    void *worker_argument;
    uint64_t main_phdr_vaddr;
    uint64_t main_phent;
    uint64_t main_phnum;
    uint8_t  fpu_state[PROCESS_FPU_STATE_SIZE] __attribute__((aligned(16)));

    uint64_t fs_base;
    uint64_t gs_base;

    uint8_t  full_restore;
    uint64_t full_rcx;
    uint64_t full_r11;

    uint64_t compat_tls[3];
    uint16_t compat_fs_sel;
    uint16_t compat_gs_sel;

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

    uint64_t user_brk_base;
    uint64_t user_brk_cursor;
    uint64_t user_brk_limit;
    uint64_t user_stack_base;
    uint64_t user_stack_top;
    uint64_t user_stack_guard_page;

    uint64_t user_mmap_cursor;
    user_hole_t user_mmap_holes[PROCESS_MMAP_HOLES];
    uint32_t timeslice;
    uint8_t  priority;
    int8_t   nice;
    uint64_t cpu_mask;
    numa_policy_t numa_policy;
    uint32_t numa_turn;
    uint8_t  cgroup_nodes;
    uint8_t  ran_on_node;
    uint8_t  passed_over;

    uint16_t cgroup;
    uint16_t child_cgroup;
    uint64_t cgroup_cpus;
    uint64_t cgroup_charged_ns;

    uint8_t  rt_policy;
    uint8_t  rt_priority;

    uint8_t  wake_boost;
    uint64_t total_ticks;
    uint64_t runtime_ns;
    uint64_t dead_threads_ns;
    uint64_t children_ns;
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

    uint32_t wake_pending;
    uint64_t display_present_calls;
    uint64_t display_rects;
    uint64_t display_bytes;

    uint64_t disk_read_bytes;
    uint64_t disk_write_bytes;
    uint64_t gpu_3d_ns;
    uint64_t gpu_copy_ns;
    uint64_t last_scheduled_ns;

    uint64_t slot_freed_ns;
    uint64_t ready_since_ns;
    uint64_t blocked_since_ns;
    char     name[64];
    char     cwd[256];

    char     root_path[256];
    struct mount_table *mounts;
    namespace_set_t namespaces;

    int32_t  fs_share_pid;

    int32_t  pidns_init;

    int32_t  fork_hold_tid;
    uint64_t swap_hand;

    uint32_t uid;
    uint32_t gid;

    uint32_t ruid;
    uint32_t rgid;

    uint32_t fsuid;
    uint32_t fsgid;

    uint32_t suid;
    uint32_t sgid;

    uint32_t groups[PROCESS_GROUPS_MAX];
    uint32_t group_count;
    uint32_t umask;
    int32_t memory_kill_bias;
    uint64_t memory_wait_address;
    uint64_t memory_wait_since_ns;
    uint64_t memory_wait_last_ns;
    uint32_t personality;
    uint64_t start_vector_at;
    uint32_t start_vector_size;
    process_limits_t limits;

    uint8_t  userns;
    capability_set_t linux_capabilities;
    bool uses_real_paths;
    uint32_t outer_uid;
    uint32_t outer_gid;
    id_map_t uid_map;
    id_map_t gid_map;
    uint32_t outer_groups[PROCESS_GROUPS_MAX];
    uint32_t outer_group_count;

    char     exe_path[256];
    char     launch_argument[512];
    char    *command_line;
    uint32_t command_line_size;
    int32_t parent_pid;

    int32_t pgid;
    int32_t sid;

    uint8_t teardown_pending;
    uint8_t ended;
    int32_t handle;
    int32_t memory_owner_pid;
    int32_t exit_status;

    uint8_t  exit_by_signal;
    uint8_t  exit_term_signal;
    uint8_t  exit_left_core;
    uint8_t  undumpable;
    int32_t  core_thread;
    process_siginfo_t core_info;

    uint8_t  pdeath_signal;
    uint64_t thread_stack_region_base;
    uint64_t thread_stack_region_size;

    user_alloc_t *user_allocs;
    uint64_t signal_handlers[PROCESS_SIGNAL_MAX];

    uint64_t signal_flags[PROCESS_SIGNAL_MAX];
    uint64_t signal_sa_mask[PROCESS_SIGNAL_MAX];
    uint64_t signal_restorer[PROCESS_SIGNAL_MAX];
    uint64_t altstack_sp;
    uint64_t altstack_size;
    uint32_t altstack_flags;
    uint64_t signal_mask;
    uint64_t saved_signal_mask;
    uint8_t  signal_mask_swapped;
    uint64_t pending_signals;
    uint64_t shared_signals;
    process_siginfo_t signal_info[PROCESS_SIGNAL_CLASSIC];
    process_siginfo_t shared_info[PROCESS_SIGNAL_CLASSIC];
    int32_t  signal_queue;
    int32_t  shared_queue;

    uint8_t  stopped;
    process_trace_t trace;
    uint8_t  stop_signal;
    uint8_t  stop_report;
    uint64_t clear_child_tid;
    uint64_t robust_list_head;
    uint64_t robust_list_length;
    uint64_t rseq_area;
    uint32_t rseq_sig;

    struct seccomp_filter *seccomp;
    uint8_t  seccomp_mode;
    uint8_t  no_new_privs;

    uint64_t lx_write_key;
    uint64_t lx_write_done;

    uint64_t page_fault_count;
    uint64_t dbg_sys[4];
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
int process_scheduler_cpu_allowed(const process_t *proc, uint32_t cpu);
void process_scheduler_kick_cpu_of(int32_t pid);
int32_t process_scheduler_pick_next(process_t *processes,
                                    int32_t capacity,
                                    int32_t current_pid);
void process_scheduler_on_tick(process_t *processes, int32_t capacity);
void process_scheduler_request_reschedule(void);
int process_scheduler_consume_reschedule(void);
void process_scheduler_prepare_run(process_t *proc);

void process_scheduler_tick_cpu(void);

void process_scheduler_idle_enter(void);
void process_scheduler_idle_wait(void);

extern int32_t g_process_slot_limit;
void process_scheduler_kick_idle_cpu(void);
void process_scheduler_kick_for_task(int32_t pid);

void process_scheduler_kick_for_rt(const process_t *processes, int32_t capacity,
                                   int32_t pid);
void process_scheduler_add_idle_ns(uint64_t ns);
uint64_t process_scheduler_get_idle_ns(uint32_t cpu);
uint32_t process_scheduler_max_cpus(void);
void process_scheduler_debug_dump_cpus(void);

int32_t process_scheduler_running_pid(uint32_t cpu);
int32_t process_scheduler_busy_pid(uint32_t cpu, int32_t *leaving_out);

int scheduler_pid_held_for_fork(const process_t *processes, int32_t capacity,
                                int32_t pid);
