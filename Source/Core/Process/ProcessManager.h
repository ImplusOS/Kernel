#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "Core/Memory/Numa.h"
#include "Kernel/Config.h"
#include "Core/Process/Capability.h"
#include "Core/Process/Namespace.h"

#define USER_FOREIGN_BASE 0x0000000000001000ULL

#define USER_CODE_BASE    0x0000004000000000ULL
#define USER_CODE_LIMIT   0x0000004080000000ULL
#define USER_HEAP_BASE    0x0000004100000000ULL
#define USER_STACK_SIZE   (32 * 1024 * 1024ULL)
#define USER_STACK_TOP    0x0000004800000000ULL
#define USER_STACK_BASE   (USER_STACK_TOP - USER_STACK_SIZE)
#define USER_HEAP_LIMIT   USER_STACK_BASE

#define USER_DISPLAY_FB_BASE  USER_STACK_TOP
#if defined(PLATFORM_ARM64)
#define USER_DISPLAY_FB_LIMIT 0x0000008000000000ULL
#else
#define USER_DISPLAY_FB_LIMIT (USER_STACK_TOP + 0x40000000ULL)
#endif

#define USER_BRK_WINDOW_SIZE (8ULL * 1024ULL * 1024ULL * 1024ULL)
#define USER_BRK_SLIDE       (1ULL << 30)
#define USER_STACK_SLIDE     (16ULL << 20)
#define USER_MMAP_SLIDE      (1ULL << 40)
#define USER_MMAP_SLIDE_STEP (2ULL << 20)
#define USER_IMAGE_SLIDE     (1ULL << 30)
#define USER_INTERP_SLIDE    (64ULL << 20)

#define USER_MMAP_BASE    0x0000010000000000ULL
#define USER_MMAP_LIMIT   0x0000100000000000ULL

#if defined(PLATFORM_ARM64)
#define USER_MMAP_FIXED_LIMIT 0x0000800000000000ULL
#else
#define USER_MMAP_FIXED_LIMIT 0x00007FFFFFFFF000ULL
#endif

#if (USER_CODE_BASE >= USER_CODE_LIMIT)
#error "Invalid user code range"
#endif

#if (USER_HEAP_BASE >= USER_HEAP_LIMIT)
#error "Invalid user heap range"
#endif

#if (USER_STACK_BASE >= USER_STACK_TOP)
#error "Invalid user stack range"
#endif

#if (USER_MMAP_BASE >= USER_MMAP_LIMIT) || (USER_MMAP_BASE < USER_STACK_TOP)
#error "Invalid user mmap range"
#endif

#ifndef PROCESS_ABI_IMPLUS
#define PROCESS_ABI_IMPLUS      0
#endif
#ifndef PROCESS_ABI_LINUX
#define PROCESS_ABI_LINUX       1
#endif
#define PROCESS_ABI_LINUX_I386  2
#define PROCESS_ABI_LINUX_ARM64 3
static inline int process_abi_is_linux(uint8_t mode)
{
    return mode >= PROCESS_ABI_LINUX && mode <= PROCESS_ABI_LINUX_ARM64;
}
#define PROCESS_ABI_IS_LINUX(m) process_abi_is_linux((uint8_t)(m))
#define PROCESS_ABI_IS_COMPAT32(m) ((m) == PROCESS_ABI_LINUX_I386)

#define USER32_WINDOW_BASE   OS_CONFIG_LINUX_I386_WINDOW_BASE
#define USER32_WINDOW_SIZE   OS_CONFIG_LINUX_I386_WINDOW_SIZE
#define USER32_WINDOW_LIMIT  (USER32_WINDOW_BASE + USER32_WINDOW_SIZE)
#define USER32_SIGPAGE       (USER32_WINDOW_LIMIT - 0x1000ULL)
#define USER32_STACK_TOP     (USER32_WINDOW_LIMIT - 0x10000ULL)
#define USER32_STACK_SIZE    (8ULL * 1024ULL * 1024ULL)
#define USER32_STACK_BASE    (USER32_STACK_TOP - USER32_STACK_SIZE)
#define USER32_INTERP_BASE   ((USER32_STACK_BASE - 0x900000ULL) & ~0xFFFFFULL)
#define USER32_INTERP_LIMIT  (USER32_STACK_BASE - 0x10000ULL)
#define USER32_HEAP_SIZE     (16ULL * 1024ULL * 1024ULL)
#define USER32_HEAP_BASE     (USER32_INTERP_BASE - USER32_HEAP_SIZE)
#define USER32_HEAP_LIMIT    USER32_INTERP_BASE
#define USER32_IMAGE_LIMIT   (USER32_WINDOW_BASE + USER32_WINDOW_SIZE / 4ULL)
#define USER32_PIE_BIAS      (USER32_WINDOW_BASE + 0x200000ULL)
#define USER32_MMAP_BASE     USER32_IMAGE_LIMIT
#define USER32_MMAP_LIMIT    USER32_HEAP_BASE

#if OS_CONFIG_LINUX_I386_WINDOW_SIZE != 0
#if (OS_CONFIG_LINUX_I386_WINDOW_SIZE < 0x4000000ULL) || \
    ((OS_CONFIG_LINUX_I386_WINDOW_SIZE & 0x1FFFFFULL) != 0) || \
    ((OS_CONFIG_LINUX_I386_WINDOW_BASE & 0x1FFFFFULL) != 0) || \
    (OS_CONFIG_LINUX_I386_WINDOW_BASE + OS_CONFIG_LINUX_I386_WINDOW_SIZE > 0x80000000ULL)

#error "OS_CONFIG_LINUX_I386_WINDOW_*: 2 MiB aligned, >= 64 MiB, below 2 GiB"
#endif
#endif

#define USER_ARM64_SIGPAGE   USER_CODE_LIMIT

typedef uint64_t process_capability_mask_t;

#define PROCESS_CAP_SERIAL  (1ULL << 0)
#define PROCESS_CAP_PROCESS (1ULL << 1)
#define PROCESS_CAP_FILE    (1ULL << 2)
#define PROCESS_CAP_MEMORY  (1ULL << 3)
#define PROCESS_CAP_INPUT   (1ULL << 4)
#define PROCESS_CAP_SIGNAL  (1ULL << 5)
#define PROCESS_CAP_IPC     (1ULL << 6)
#define PROCESS_CAP_NETWORK (1ULL << 7)
#define PROCESS_CAP_DISPLAY (1ULL << 8)

#define PROCESS_CAP_DEFAULT_MASK \
    (PROCESS_CAP_SERIAL | PROCESS_CAP_PROCESS | PROCESS_CAP_FILE | PROCESS_CAP_MEMORY | PROCESS_CAP_INPUT | PROCESS_CAP_SIGNAL | PROCESS_CAP_IPC | PROCESS_CAP_NETWORK | PROCESS_CAP_DISPLAY)

#define PROCESS_RSEQ_AREA_SIZE          32u
#define PROCESS_RSEQ_CPU_ID_START       0u
#define PROCESS_RSEQ_CPU_ID             4u
#define PROCESS_RSEQ_CS                 8u
#define PROCESS_RSEQ_CS_SIG             0u
#define PROCESS_RSEQ_CS_FLAGS           4u
#define PROCESS_RSEQ_CS_FLAG_NO_RESTART_ON_PREEMPT 1u

typedef struct {
    int32_t pid;
    int32_t parent_pid;
    uint8_t state;
    uint8_t reserved[7];
    char name[64];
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
    uint64_t display_present_calls;
    uint64_t display_rects;
    uint64_t display_bytes;
    uint64_t memory_usage;
    uint64_t page_fault_count;

    int32_t  owner_pid;
    uint8_t  is_thread;
    uint8_t  priority;
    uint8_t  abi_mode;
    uint8_t  reserved2;
    uint64_t disk_read_bytes;
    uint64_t disk_write_bytes;
    uint64_t gpu_3d_ns;
    uint64_t gpu_copy_ns;
} process_perf_info_t;

#define PROCESS_SCHEDULE_REQUEST_SWITCH      1
#define PROCESS_SCHEDULE_REQUEST_INVOLUNTARY 2

void process_manager_init(void);
int32_t process_register_boot_process(const char *path, uint64_t *entry_out);
int32_t process_create_user(uint64_t entry);
int32_t process_create_user_ex(uint64_t entry,
                               uint64_t arg1,
                               uint64_t arg2,
                               uint64_t arg3,
                               uint64_t arg4);
int32_t process_create_thread(uint64_t entry,
                              uint64_t arg1,
                              uint64_t arg2,
                              uint64_t arg3,
                              uint64_t arg4);

int32_t process_spawn_user_elf(const char *path);
int32_t process_spawn_user_elf_with_arg(const char *path,
                                        const char *launch_argument);

int32_t process_spawn_user_elf_with_env(const char *path,
                                        const char *launch_argument,
                                        const char *const *user_envp);

int32_t process_spawn_user_elf_with_stdio(const char *path,
                                          const char *launch_argument,
                                          const char *const *user_envp,
                                          const int32_t stdio[3]);

typedef void (*process_lifecycle_hook_t)(int32_t pid, int32_t other);
void process_register_lifecycle_hooks(process_lifecycle_hook_t on_fork,
                                      process_lifecycle_hook_t on_exit);
int32_t process_fork(void);
int32_t process_fork_with_stack(uint64_t child_user_rsp);
#define PROCESS_FORK_NEWPID   0x1u
#define PROCESS_FORK_SHARE_FS 0x2u
#define PROCESS_FORK_NEWUSER  0x4u
#define PROCESS_FORK_NEWNS    0x8u
#define PROCESS_FORK_NEWUTS   0x10u
#define PROCESS_FORK_NEWIPC   0x20u
#define PROCESS_FORK_NEWNET   0x40u
#define PROCESS_FORK_NEWCGROUP 0x80u
#define PROCESS_NEW_NAMESPACES (PROCESS_FORK_NEWPID | PROCESS_FORK_NEWUSER | PROCESS_FORK_NEWNS | \
                                PROCESS_FORK_NEWUTS | PROCESS_FORK_NEWIPC | PROCESS_FORK_NEWNET | \
                                PROCESS_FORK_NEWCGROUP)
int32_t process_fork_ex(uint64_t child_user_rsp, uint32_t opts);

int32_t process_fork_ex_tid(uint64_t child_user_rsp, uint32_t opts,
                            uint64_t child_settid, uint64_t child_cleartid);
void process_retire_current_thread(void);

int process_fork_hold_acquire(void);
void process_fork_hold_release(void);

typedef struct {
    uint64_t space;
    uint64_t *hand;
    int32_t pid;
    int32_t hold;
    bool keep_hold;
} process_swap_claim_t;

typedef struct {
    uint32_t group;
    bool urgent;
} process_swap_scope_t;

typedef struct {
    uint32_t group;
    int32_t *victim;
    uint64_t *space;
    uint64_t *since_ns;
} process_group_kill_t;

int32_t process_kill_in_cgroup(const process_group_kill_t *kill);
bool process_swap_claim(process_swap_claim_t *claim, int32_t from, bool caller_is_clean,
                        const process_swap_scope_t *scope, uint64_t *space_out);
bool process_swap_claim_own(process_swap_claim_t *claim, uint64_t *space_out);
void process_swap_unclaim(const process_swap_claim_t *claim);
uint64_t process_swapped_pages(int32_t pid);
int32_t process_execve(const char *path, const char *const *argv,
                       const char *const *envp);
int32_t process_execve_located(const char *located_path, const char *const *argv,
                               const char *const *envp);
int32_t process_copy_launch_argument(char *out, uint32_t capacity);
int32_t process_copy_exe_path(char *out, uint32_t capacity);
int32_t process_copy_launch_argument_of(int32_t pid, char *out, uint32_t capacity);
uint32_t process_copy_command_line_of(int32_t pid, char *out, uint32_t capacity);
int32_t process_copy_exe_path_of(int32_t pid, char *out, uint32_t capacity);

int32_t process_debug_name_state_of(int32_t pid, char *out, uint32_t capacity);
void process_exit_current_with_status(int32_t exit_status);
void process_exit_current_signaled(int32_t signum);
void process_exit_current(void);
void process_thread_exit_current(int32_t exit_status);
int32_t process_get_current_pid(void);
int32_t process_get_current_tid(void);
int process_thread_join(int32_t tid);
int process_thread_detach(int32_t tid);
void process_set_current_fs_base(uint64_t fs_base);
uint64_t process_get_current_fs_base(void);
void process_set_current_gs_base(uint64_t gs_base);
uint64_t process_get_current_gs_base(void);
int64_t process_get_main_image_info(uint64_t *phdr_vaddr,
                                    uint64_t *phent,
                                    uint64_t *phnum);
int process_set_clear_child_tid(uint64_t address);
int process_set_clear_child_tid_for(int32_t pid, uint64_t address);
int32_t process_memory_owner_pid_of(int32_t pid);
int process_set_robust_list(uint64_t head, uint64_t length);
int process_rseq_register(uint64_t area, uint32_t sig);
int process_rseq_unregister(void);
uint64_t process_get_current_rseq_area(void);

uint64_t process_take_current_write_progress(uint64_t key);
void process_set_current_write_progress(uint64_t key, uint64_t done);
uint8_t process_get_current_abi_mode(void);
void process_set_current_abi_mode(uint8_t mode);
uint64_t process_get_current_saved_rsp(void);
uint64_t process_get_current_user_rsp(void);
uint64_t process_get_current_cr3(void);
const char *process_get_current_name_str(void);
uint64_t process_get_current_kernel_stack_base(void);
uint64_t process_schedule_on_syscall(uint64_t current_saved_rsp,
                                     uint64_t current_user_rsp,
                                     int request_switch,
                                     uint64_t *next_user_rsp_out);
uint64_t process_schedule_after_exit(uint64_t *next_user_rsp_out);
int process_user_buffer_is_valid(const void *ptr, uint64_t len);

int process_user_buffer_is_writable(const void *ptr, uint64_t len);

int process_user_break_cow(const void *ptr, uint64_t len);
int process_user_cstring_length(const char *str, uint64_t max_len, uint64_t *len_out);
void *process_user_alloc(uint64_t size);
uint64_t process_get_heap_cursor(void);

uint64_t process_get_brk(void);
int process_set_brk(uint64_t addr);
int process_set_heap_cursor(uint64_t addr);
void process_set_thread_user_rsp(int32_t tid, uint64_t user_rsp);
int process_user_free(void *ptr);
void process_activate_boot_process(void);

void *process_user_mmap(uint64_t length, uint64_t flags);

void *process_user_reserve(uint64_t length);

int process_user_arena_fixed(uint64_t addr, uint64_t length, int noreplace);

void process_user_arena_released(int32_t pid, uint64_t start, uint64_t end);
int   process_user_addr_in_mmap_arena(uint64_t addr, uint64_t length);
int process_user_munmap(void *ptr, uint64_t length);
typedef struct {
    int32_t  code;
    int32_t  pid;
    uint32_t uid;
    int32_t  errnum;
    uint64_t value;
} process_siginfo_t;

#define PROCESS_SI_USER          0
#define PROCESS_SI_KERNEL        0x80
#define PROCESS_SI_QUEUE         (-1)
#define PROCESS_SI_TIMER         (-2)
#define PROCESS_SI_TKILL         (-6)
#define PROCESS_CLD_EXITED       1
#define PROCESS_CLD_KILLED       2
#define PROCESS_CLD_DUMPED       3
#define PROCESS_PERSONALITY_FIXED_ADDRESSES 0x00040000u
#define PROCESS_CLD_TRAPPED      4
#define PROCESS_CLD_STOPPED      5
#define PROCESS_CLD_CONTINUED    6

uint64_t process_signal_set_handler(int32_t signum, uint64_t handler);
uint64_t process_signal_get_handler(int32_t signum);
int process_signal_get_action(int32_t signum, uint64_t *handler_out,
                              uint64_t *flags_out, uint64_t *mask_out,
                              uint64_t *restorer_out);
int process_signal_set_handler_ex(int32_t signum, uint64_t handler,
                                  uint64_t flags, uint64_t mask,
                                  uint64_t restorer,
                                  uint64_t *old_handler_out,
                                  uint64_t *old_flags_out,
                                  uint64_t *old_mask_out,
                                  uint64_t *old_restorer_out);
int process_sigaltstack(uint64_t new_sp, uint64_t new_size, uint32_t new_flags,
                        int has_new, uint64_t *old_sp_out,
                        uint64_t *old_size_out, uint32_t *old_flags_out);
int64_t process_signal_rt_sigreturn(uint64_t saved_rsp);

int64_t process_signal_sigreturn_compat32(uint64_t saved_rsp, int rt);
int64_t process_signal_rt_sigreturn_arm64(uint64_t saved_rsp);

int process_start_thread(int32_t tid);
int32_t process_create_thread_clone(uint64_t parent_frame, uint64_t user_sp,
                                    int has_tls, uint64_t tls_value,
                                    const uint64_t *compat_tls);

void process_compat32_note_syscall_entry(uint64_t ecx);
int  process_compat32_get_tls(uint64_t out[3]);
int  process_compat32_set_tls(const uint64_t desc[3]);
void process_user_compat_release(uint64_t addr, uint64_t length);
void process_user_compat_claim(uint64_t addr, uint64_t length);
#if defined(__x86_64__)
int process_signal_deliver_fault_now(int32_t pid, int32_t signum,
                                     uint64_t fault_addr,
                                     uint64_t *kernel_regs,
                                     uint64_t *cpu_frame);

int process_signal_deliver_trap_now(int32_t pid, int32_t signum,
                                    int32_t si_code, uint64_t si_addr,
                                    uint64_t trapno,
                                    uint64_t *kernel_regs,
                                    uint64_t *cpu_frame);

void process_preempt_from_user_irq(uint64_t *isr_regs);
#endif
uint64_t process_signal_get_mask(void);
int process_signal_set_mask(uint64_t mask);
int process_signal_deliver(int32_t pid, int32_t signum);
int process_signal_deliver_group(int32_t pid, int32_t signum);
int process_signal_send(int32_t pid, int32_t signum,
                        const process_siginfo_t *info, int whole_group);
int process_signal_take(uint64_t set, process_siginfo_t *info_out);
void process_signal_force_current(int32_t signum, const process_siginfo_t *info, bool fatal);

struct seccomp_filter;
uint8_t process_seccomp_mode(void);
struct seccomp_filter *process_seccomp_filter(void);
int process_seccomp_set_strict(void);
int32_t process_seccomp_install(struct seccomp_filter *filter, bool whole_group);
bool process_no_new_privs(void);
void process_set_no_new_privs(void);
void process_seccomp_describe(int32_t pid, uint8_t *mode, bool *no_new_privs);
void process_signal_mask_swap_begin(uint64_t mask);
void process_signal_mask_swap_end(void);

int process_set_pdeath_signal(int32_t signum);
int32_t process_get_pdeath_signal(void);
int process_signal_deliver_pgrp(int32_t pid, int32_t signum);
int process_signal_deliver_session(int32_t sid, int32_t signum);
void process_signal_group_members(int32_t group, int32_t signum);
int32_t process_session_of_group(int32_t group);
void process_run_pending_teardowns(void);
int32_t process_get_pgid(int32_t pid);
int32_t process_get_sid(int32_t pid);
int32_t process_set_pgid(int32_t pid, int32_t pgid);
int32_t process_setsid(void);
int process_signal_maybe_self_terminate(int32_t signum);
int process_signal_validate_group(int32_t tgid, int32_t tid);
void process_discard_thread(int32_t tid);
int process_is_current_thread(void);
uint64_t process_get_current_pending_signals(void);

typedef struct {
    uint64_t pending;
    uint64_t shared_pending;
    uint64_t blocked;
    uint64_t ignored;
    uint64_t caught;
} process_signal_sets_t;

bool process_get_signal_sets(int32_t pid, process_signal_sets_t *out);
int process_set_current_name(const char *name, uint32_t max_len);
int process_get_current_name(char *out, uint32_t capacity);
int process_set_current_cwd(const char *cwd);
int process_get_current_cwd(char *out, uint32_t capacity);

int process_set_current_root(const char *root);
int process_get_current_root(char *out, uint32_t capacity);

int process_set_fs_share(int32_t child_pid, int32_t partner_pid);

void process_mark_pidns_init(int32_t pid);

int process_get_credentials(int32_t pid, uint32_t *uid, uint32_t *gid);
int process_set_current_credentials(uint32_t uid, uint32_t gid);
typedef struct {
    uint32_t uid[3];
    uint32_t gid[3];
    uint32_t file_uid;
    uint32_t file_gid;
} process_ids_t;

typedef enum {
    PROCESS_IDS_ONE,
    PROCESS_IDS_TWO,
    PROCESS_IDS_THREE,
} process_id_call_t;

bool process_get_ids(int32_t pid, process_ids_t *out);
int process_linux_set_ids(process_id_call_t call, bool is_uid, uint32_t real, uint32_t effective,
                          uint32_t saved);
uint32_t process_set_file_id(bool is_uid, uint32_t id);

void process_enter_userns(void);
bool process_read_capability_set(int32_t pid, capability_set_t *out);
void process_store_capability_set(const capability_set_t *set);
bool process_has_capability(uint32_t capability);
namespace_set_t *process_namespaces(void);
bool process_namespaces_of(int32_t pid, namespace_set_t *out);
bool process_split_namespaces(uint32_t options);
bool process_ipc_namespace_is_used(uint32_t id, int32_t except_pid);
int32_t process_join_namespace(int32_t pid, uint32_t option);
bool process_may_administer(void);
bool process_in_userns(void);
struct mount_table *process_current_mounts(void);
bool process_uses_real_paths(void);
bool process_get_id_map(int32_t pid, bool is_gid, id_map_t *out);
int32_t process_set_id_map(int32_t pid, bool is_gid, const id_map_t *wanted);
bool process_groups_are_fixed(int32_t pid);
void process_use_real_paths(bool enable);
void process_replace_mounts(struct mount_table *table);
uint32_t process_access_uid(int32_t pid);
uint32_t process_access_gid(int32_t pid);
bool process_may_signal(int32_t pid);
int32_t process_pid_as_seen_by_current(int32_t real);

int process_set_rt_policy(int32_t tid, uint8_t policy, uint8_t priority);
int process_get_rt_policy(int32_t tid, uint8_t *policy, uint8_t *priority);
int32_t process_pid_from_current_view(int32_t seen);
int process_current_is_pidns_init(void);
int32_t process_waitpid(int32_t pid, int32_t *status_out, int32_t options);

#define PROCESS_WAIT_ANY   0
#define PROCESS_WAIT_PID   1
#define PROCESS_WAIT_GROUP 2

#define PROCESS_WAIT_EXITED    0x1u
#define PROCESS_WAIT_STOPPED   0x2u
#define PROCESS_WAIT_CONTINUED 0x4u
#define PROCESS_WAIT_KEEP      0x8u

typedef struct {
    int32_t  pid;
    uint32_t uid;
    int32_t  code;
    int32_t  status;
    uint64_t runtime_ns;
    bool     settling;
} process_wait_result_t;

int32_t process_wait_child(int kind, int32_t id, uint32_t what,
                           process_wait_result_t *out);

int32_t process_waitpid_ex(int32_t pid, int32_t *status_out, int32_t options,
                           int32_t *term_signal_out);
int32_t process_getppid(void);
int32_t process_get_parent_pid(int32_t pid);
int process_is_guard_page_fault(uint64_t fault_addr);
process_capability_mask_t process_default_capabilities(void);
process_capability_mask_t process_get_current_capabilities(void);
int process_current_has_capability(process_capability_mask_t capability);
int process_set_capabilities(int32_t pid, process_capability_mask_t capabilities);
int process_get_capabilities(int32_t pid, process_capability_mask_t *capabilities_out);
int process_set_priority(int32_t pid, uint8_t priority);

enum {
    PROCESS_NICE_OF_THREAD,
    PROCESS_NICE_OF_GROUP,
    PROCESS_NICE_OF_USER,
};
int process_get_nice(int kind, uint32_t id, int *nice_out);
int process_set_nice(int kind, uint32_t id, int nice);

int process_get_affinity(int32_t tid, uint64_t *mask_out);
int process_set_affinity(int32_t tid, uint64_t mask);

numa_task_t process_current_numa(bool take_turn);
void process_set_current_numa(numa_policy_t policy);
uint8_t process_numa_nodes_of(int32_t pid);
numa_policy_t process_numa_policy_of(int32_t pid);

int process_set_groups(const uint32_t *groups, uint32_t count);
uint32_t process_get_groups(int32_t pid, uint32_t *groups, uint32_t capacity);
bool process_in_group(uint32_t gid);
#define PROCESS_MEMORY_KILL_BIAS_MAX 1000

bool process_free_memory_by_kill(int32_t pid, uint64_t address, uint64_t error_code);
uint32_t process_memory_kill_score(int32_t pid);
int32_t process_get_memory_kill_bias(int32_t pid);
bool process_get_dumpable(void);
void process_set_dumpable(bool dumpable);
bool process_core_takes_fault(int32_t signum, int32_t code, uint64_t address);
uint32_t process_get_personality(void);
void process_set_personality(uint32_t personality);
uint32_t process_get_start_vector(int32_t pid, uint64_t *address_out);
bool process_set_memory_kill_bias(int32_t pid, int32_t bias);

uint32_t process_get_umask(int32_t pid);
uint32_t process_set_umask(uint32_t mask);
int process_is_stopped(int32_t pid);
void process_on_timer_tick(void);
uint64_t process_group_cpu_ns(int32_t pid);
uint64_t process_children_cpu_ns(int32_t pid);
uint64_t process_thread_cpu_ns(int32_t tid);
int  process_timeslice_expired(void);
int process_run_next_on_current_cpu(void);
void process_debug_dump_slot_no_lock(int32_t pid);
void process_debug_dump_current(void);
void process_debug_dump_pid(int32_t pid);
int32_t current_pid_get(void);
int process_is_alive(int32_t pid);
bool process_awaits_collection(int32_t pid);

int process_sleep_current_ms(uint64_t ms);
int process_park_current(void);
int32_t process_start_worker(void (*entry)(void *argument), void *argument, const char *name);
void process_hold_for_sleep(bool hold);
bool process_others_run(void);
uint32_t process_end_programs(int32_t signum, bool file_servers);
void process_current_serves_files(void);
int process_current_set_never_blocks(int on);
int process_current_never_blocks(void);
int process_task_is_live(int32_t tid);
int process_fatal_signal_waits(void);
int process_block_current(void);
int process_wake_pid(int32_t pid);

int32_t process_terminate(int32_t pid);
int32_t process_get_full_info(int32_t pid, void *info_out);
int32_t process_get_perf_info(int32_t pid, process_perf_info_t *info_out);

void process_debug_memory_report(const char *why, int force);
int32_t process_get_capacity(void);
int32_t process_count_threads(int32_t owner_pid);

int32_t process_next_thread_of(int32_t owner_pid, int32_t after);
int32_t process_next_live_pid(int32_t after);
void process_perf_note_syscall(int32_t pid);
void process_debug_note_syscall(int32_t pid, uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3);
void process_debug_task_report(void);
void process_perf_note_ipc_send(int32_t pid);
void process_perf_note_ipc_recv(int32_t pid);
void process_perf_note_display(int32_t pid, uint32_t rect_count, uint64_t bytes);

void process_perf_note_disk(int32_t pid, bool write, uint64_t bytes);

#define PROCESS_GPU_ENGINE_3D   0u
#define PROCESS_GPU_ENGINE_COPY 1u
void process_perf_note_gpu(int32_t pid, uint32_t engine, uint64_t busy_ns);
void process_record_page_fault(int32_t pid, uint64_t fault_addr, uint64_t rip,
                               uint32_t error_code, int is_guard);
int32_t process_get_debug_info(int32_t pid, void *info_out);
int32_t process_get_os_debug(void *info_out);
