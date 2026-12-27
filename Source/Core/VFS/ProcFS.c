#include "Compat/Linux/Linux_CoreDump.h"
#include "Core/Process/ProcessHandle.h"
#include "Core/Process/Cgroup.h"
#include "Core/VFS/BpfFS.h"
#include "Core/Memory/Numa.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/NumberSet.h"
#include "Core/VFS/ProcNuma.h"
#include "Core/VFS/Volume.h"
#include "ProcFS.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Process/ProcessLimits.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessTrace.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Syscall/Syscall_File.h"
#include "Core/Syscall/Syscall_Socket.h"
#include "IPC/UnixSocket.h"
#include "Core/Timer/Timer.h"
#include "Core/Random/Random.h"
#include "Core/Sync/Spinlock.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"
#include "Interfaces/CPU_Topology.h"
#include "MMU/Paging.h"
#include "Kernel/Config.h"
#include "Core/Process/Capability.h"
#include "Core/VFS/VFS.h"
#include "Network/Forward.h"
#include "Core/Memory/FileMap.h"
#include "Core/Memory/Vma.h"
#include "Core/Memory/Compact.h"
#include "Core/Memory/Swap.h"

#define PROCFS_OOM_ADJ_MAX 15
#define PROCFS_MEMORY_BYTES (1ull << 47)
#define PROCFS_NAMESPACE_BASE 4026532000u
#define PROCFS_BUFFER_CAP 4096u
#define PROCFS_NUMBER_MAX 1000000
#define PROCFS_MAPS_LINE 160u
#define PROCFS_MAPS_NAME_AT 73

#define PROCFS_NET_BUFFER_CAP (160u * 1024u)

static int32_t (*g_procfs_fd_translate)(int32_t pid, int32_t fd);
static int32_t (*g_procfs_fd_next)(int32_t pid, int32_t after);

void procfs_set_fd_hooks(int32_t (*translate)(int32_t pid, int32_t fd),
                         int32_t (*next)(int32_t pid, int32_t after))
{
    g_procfs_fd_translate = translate;
    g_procfs_fd_next = next;
}

static int (*g_procfs_nofile)(int32_t pid, uint32_t *cur, uint32_t *max);

void procfs_set_nofile_hook(int (*get)(int32_t pid, uint32_t *cur, uint32_t *max))
{
    g_procfs_nofile = get;
}

static bool (*g_procfs_net_gen)(const char *name, char *buf, uint32_t cap,
                                uint32_t *size_out);

void procfs_set_net_hook(bool (*gen)(const char *name, char *buf, uint32_t cap,
                                     uint32_t *size_out))
{
    g_procfs_net_gen = gen;
}

static int32_t procfs_global_fd(int32_t pid, int32_t fd)
{
    if (g_procfs_fd_translate != NULL) {
        int32_t g = g_procfs_fd_translate(pid, fd);
        if (g != -2) {
            return g;
        }
    }
    return fd;
}

typedef struct {
    uint8_t *data;
    uint32_t size;
    int32_t map_owner;
    int32_t bias_owner;
    int32_t memory_owner;
    bool map_is_gid;
    bool forwarding;
} procfs_open_t;

static bool procfs_outlives_memory(const char *suffix)
{
    static const char *const kept[] = { "", "stat", "status", "comm", "cgroup" };
    for (uint32_t i = 0u; i < sizeof(kept) / sizeof(kept[0]); ++i) {
        if (strcmp(suffix, kept[i]) == 0) {
            return true;
        }
    }
    return false;
}

static int32_t procfs_resolve_pid(const char *path, const char **suffix_out)
{
    const char *prefix = "/proc/";
    size_t prefix_len = strlen(prefix);
    if (strncmp(path, prefix, prefix_len) != 0) {
        return -1;
    }
    const char *rest = path + prefix_len;
    int32_t current = process_get_current_pid();

    if (strncmp(rest, "self/", 5) == 0) {
        *suffix_out = rest + 5;
        return current;
    }
    if (strcmp(rest, "self") == 0) {
        *suffix_out = rest + 4;
        return current;
    }

    if (strncmp(rest, "thread-self/", 12) == 0) {
        *suffix_out = rest + 12;
        return current;
    }
    if (strcmp(rest, "thread-self") == 0) {
        *suffix_out = rest + 11;
        return current;
    }

    const char *cursor = rest;
    int32_t pid = 0;
    int had_digit = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        pid = pid * 10 + (*cursor - '0');
        ++cursor;
        had_digit = 1;
    }
    if (!had_digit || (*cursor != '/' && *cursor != '\0')) {
        return -1;
    }

    int32_t real = process_pid_from_current_view(pid);
    const char *suffix = (*cursor == '/') ? cursor + 1 : cursor;
    if (real != current && !process_is_alive(real) &&
        !(process_awaits_collection(real) && procfs_outlives_memory(suffix))) {
        return -1;
    }
    *suffix_out = suffix;
    return real;
}

static int32_t procfs_resolve_task(const char *path, const char **suffix_out)
{
    const int32_t pid = procfs_resolve_pid(path, suffix_out);
    if (pid < 0 || strncmp(*suffix_out, "task/", 5) != 0) {
        return pid;
    }
    const char *cursor = *suffix_out + 5;
    int32_t tid = 0;
    const char *digits = cursor;
    while (*cursor >= '0' && *cursor <= '9' && cursor - digits < 9) {
        tid = tid * 10 + (*cursor++ - '0');
    }
    tid = process_pid_from_current_view(tid);
    if (cursor == digits || (*cursor != '/' && *cursor != '\0') ||
        (tid != pid && process_next_thread_of(pid, tid - 1) != tid)) {
        return -1;
    }
    *suffix_out = *cursor == '/' ? cursor + 1 : cursor;
    return tid;
}

static void procfs_pid_name(int32_t pid, char *out, uint32_t capacity)
{
    if (capacity == 0u) {
        return;
    }
    if (pid == process_get_current_pid() &&
        process_get_current_name(out, capacity) >= 0 && out[0] != '\0') {
        return;
    }
    process_perf_info_t info;
    if (process_get_perf_info(pid, &info) == 0 && info.name[0] != '\0') {
        strncpy(out, info.name, capacity - 1u);
        out[capacity - 1u] = '\0';
        return;
    }
    strncpy(out, "implusos", capacity - 1u);
    out[capacity - 1u] = '\0';
}

typedef struct {
    const char *name;
    uint32_t option;
    uint32_t first;
} procfs_namespace_t;

static const procfs_namespace_t g_namespaces[] = {
    { "pid", PROCESS_FORK_NEWPID, 4026531836u },
    { "user", PROCESS_FORK_NEWUSER, 4026531837u },
    { "uts", PROCESS_FORK_NEWUTS, 4026531838u },
    { "ipc", PROCESS_FORK_NEWIPC, 4026531839u },
    { "net", PROCESS_FORK_NEWNET, 4026531840u },
    { "mnt", PROCESS_FORK_NEWNS, 4026531841u },
    { "cgroup", PROCESS_FORK_NEWCGROUP, 4026531835u },
};

static const procfs_namespace_t *procfs_find_namespace(const char *name)
{
    for (uint32_t i = 0u; i < sizeof(g_namespaces) / sizeof(g_namespaces[0]); ++i) {
        if (strcmp(name, g_namespaces[i].name) == 0) return &g_namespaces[i];
    }
    return NULL;
}

static int32_t procfs_parse_number(const char *number)
{
    int32_t value = 0;
    for (; *number >= '0' && *number <= '9' && value < PROCFS_NUMBER_MAX; ++number) {
        value = value * 10 + (*number - '0');
    }
    return value;
}

static uint32_t procfs_describe_process_descriptor(int32_t pid, const char *number, char *out,
                                                   uint32_t cap)
{
    process_handle_info_t info;
    const int32_t global = procfs_global_fd(pid, procfs_parse_number(number));
    if (!process_handle_describe(syscall_file_process_handle(global), &info)) {
        return 0u;
    }
    const int32_t seen = info.pid >= 0 ? process_pid_as_seen_by_current(info.pid) : -1;
    return (uint32_t)snprintf(out, cap, "Pid:\t%d\nNSpid:\t%d\n", (int)seen, (int)seen);
}

static uint32_t procfs_mount_of_descriptor(int32_t pid, const char *number)
{
    char path[256];
    int32_t fd = procfs_parse_number(number);
    fd = pid == process_get_current_pid() ? procfs_global_fd(pid, fd) : -1;
    const bool named = fd >= 0 && (syscall_file_get_dir_path(fd, path, sizeof(path)) == 0 ||
                                   syscall_file_get_path(fd, path, sizeof(path)));
    return vfs_mount_id(named ? path : "/");
}

static int32_t procfs_describe_namespace(int32_t pid, const char *name, char *out, uint32_t cap)
{
    namespace_set_t set;
    const procfs_namespace_t *space = procfs_find_namespace(name);
    if (space == NULL || !process_namespaces_of(pid, &set)) {
        return -1;
    }
    uint32_t id = 0u;
    switch (space->option) {
        case PROCESS_FORK_NEWPID:  id = set.pid; break;
        case PROCESS_FORK_NEWUSER: id = set.user; break;
        case PROCESS_FORK_NEWUTS:  id = set.uts_id; break;
        case PROCESS_FORK_NEWIPC:  id = set.ipc; break;
        case PROCESS_FORK_NEWNET:  id = set.net; break;
        case PROCESS_FORK_NEWNS:   id = set.mount; break;
        case PROCESS_FORK_NEWCGROUP: id = set.cgroup; break;
        default: break;
    }
    return snprintf(out, cap, "%s:[%u]", name,
                    (unsigned)(id == 0u ? space->first : PROCFS_NAMESPACE_BASE + id));
}

static const char *real_path(const char *path, char *moved, size_t capacity)
{
    bool read_only = false;
    return mount_translate(path, moved, capacity, &read_only) ? moved : path;
}

bool procfs_is_process_folder(const char *path, int32_t *pid_out)
{
    const char *suffix = NULL;
    char moved[256];
    const char *real = real_path(path, moved, sizeof(moved));
    if (strncmp(real, "/proc/", 6u) != 0 || strchr(real + 6u, '/') != NULL ||
        (real[6] != 's' && (real[6] < '0' || real[6] > '9'))) {
        return false;
    }
    *pid_out = procfs_resolve_pid(real, &suffix);
    return *pid_out >= 0 || real[6] != 's';
}

bool procfs_parse_namespace_path(const char *path, int32_t *pid_out, uint32_t *option_out)
{
    const char *suffix = NULL;
    char moved[256];
    const int32_t pid = procfs_resolve_task(real_path(path, moved, sizeof(moved)), &suffix);
    if (pid < 0 || strncmp(suffix, "ns/", 3u) != 0) {
        return false;
    }
    const procfs_namespace_t *space = procfs_find_namespace(suffix + 3);
    if (space == NULL || space->option == 0u) {
        return false;
    }
    *pid_out = pid;
    *option_out = space->option;
    return true;
}

static uint32_t procfs_build_start_vector(int32_t pid, char *buf, uint32_t cap)
{
    uint64_t address = 0;
    const uint32_t size = process_get_start_vector(pid, &address);
    if (size == 0u || size > cap || !process_may_inspect(pid)) {
        return 0u;
    }
    return (uint32_t)process_memory_read(pid, address, buf, size);
}

static uint32_t maps_line(char *buf, uint32_t cap, const vma_view_t *view)
{
    const uint32_t minor = (view->device & 0xFFu) | ((view->device >> 12) & 0xFFF00u);
    int n = snprintf(buf, cap, "%08llx-%08llx %c%c%c%c %08llx %02x:%02x %llu ",
                     (unsigned long long)view->start, (unsigned long long)view->end,
                     (view->flags & VMA_READ) != 0u ? 'r' : '-',
                     (view->flags & VMA_WRITE) != 0u ? 'w' : '-',
                     (view->flags & VMA_EXEC) != 0u ? 'x' : '-',
                     (view->flags & VMA_SHARED) != 0u ? 's' : 'p',
                     (unsigned long long)view->offset, (unsigned)((view->device >> 8) & 0xFFFu),
                     (unsigned)minor, (unsigned long long)view->inode);
    const int aligned = view->path[0] == '\0' || n >= PROCFS_MAPS_NAME_AT ? n : PROCFS_MAPS_NAME_AT;
    while (n < aligned && (uint32_t)n + 1u < cap) buf[n++] = ' ';
    n += snprintf(buf + n, cap - (uint32_t)n, "%s\n", view->path);
    return (uint32_t)n < cap ? (uint32_t)n : cap - 1u;
}

typedef struct {
    char      *buf;
    uint32_t   cap;
    uint32_t   used;
    vma_view_t named[2];
    vma_view_t gap;
} maps_writer_t;

static void maps_put(maps_writer_t *out, const vma_view_t *view)
{
    if (out->used + PROCFS_MAPS_LINE < out->cap) {
        out->used += maps_line(out->buf + out->used, out->cap - out->used, view);
    }
}

static void maps_fill_gap(maps_writer_t *out, uint64_t from, uint64_t to)
{
    for (uint32_t i = 0u; i < 2u; ++i) {
        out->gap = out->named[i];
        out->gap.start = out->gap.start > from ? out->gap.start : from;
        out->gap.end = out->gap.end < to ? out->gap.end : to;
        if (out->gap.start < out->gap.end) maps_put(out, &out->gap);
    }
}

static void maps_take_name(const maps_writer_t *out, vma_view_t *view)
{
    for (uint32_t i = 0u; i < 2u && view->path[0] == '\0'; ++i) {
        if (view->start >= out->named[i].start && view->end <= out->named[i].end) {
            memcpy(view->path, out->named[i].path, sizeof(view->path));
        }
    }
}

static uint32_t procfs_build_maps(int32_t pid, char *buf, uint32_t cap)
{
    maps_writer_t *out = malloc(sizeof(*out));
    vma_view_t *view = malloc(sizeof(*view));
    uint32_t used = 0u;
    if (out != NULL && view != NULL) {
        memset(out, 0, sizeof(*out));
        out->buf = buf;
        out->cap = cap;
        out->named[0] = (vma_view_t){ .flags = VMA_READ | VMA_WRITE, .path = "[heap]" };
        out->named[1] = (vma_view_t){ .flags = VMA_READ | VMA_WRITE, .path = "[stack]" };
        process_heap_range(pid, &out->named[0].start, &out->named[0].end);
        process_stack_range(pid, &out->named[1].start, &out->named[1].end);
        uint64_t from = 0u;
        for (; vma_describe(pid, from, view); from = view->end) {
            maps_fill_gap(out, from, view->start);
            maps_take_name(out, view);
            maps_put(out, view);
        }
        maps_fill_gap(out, from, UINT64_MAX);
        used = out->used;
    }
    free(view);
    free(out);
    return used;
}

static char procfs_state(int32_t pid)
{
    process_perf_info_t perf;
    if (process_trace_is_stopped(pid)) {
        return 't';
    }
    if (process_is_stopped(pid)) {
        return 'T';
    }
    if (process_get_perf_info(pid, &perf) != 0) {
        return 'S';
    }
    switch (perf.state) {
    case PROCESS_STATE_READY:
    case PROCESS_STATE_RUNNING:
    case PROCESS_STATE_INIT:
        return 'R';
    case PROCESS_STATE_ZOMBIE:
        return 'Z';
    case PROCESS_STATE_DEAD:
        return 'X';
    default:
        return 'S';
    }
}

static int procfs_tracer(int32_t pid)
{
    const int32_t tracer = process_trace_tracer_of(pid);
    return tracer > 0 ? (int)process_pid_as_seen_by_current(tracer) : 0;
}

static const char *procfs_state_text(char state)
{
    switch (state) {
    case 'R': return "R (running)";
    case 'T': return "T (stopped)";
    case 't': return "t (tracing stop)";
    case 'Z': return "Z (zombie)";
    case 'X': return "X (dead)";
    default:  return "S (sleeping)";
    }
}

static uint32_t procfs_build_status(int32_t pid, char *buf, uint32_t cap)
{
    char name[64];
    procfs_pid_name(pid, name, sizeof(name));
    int32_t threads = process_count_threads(pid);
    if (threads < 1) {
        threads = 1;
    }
    uint64_t rss_kb = 0;
    process_perf_info_t info;
    if (process_get_perf_info(pid, &info) == 0) {
        rss_kb = info.memory_usage / 1024u;
    }
    uint64_t text_kb = (USER_CODE_LIMIT - USER_CODE_BASE) / 1024u;
    uint64_t vm_kb = rss_kb + text_kb;
    int32_t ppid = process_get_parent_pid(pid);
    process_ids_t ids = {0};
    (void)process_get_ids(pid, &ids);
    int32_t seen = process_pid_as_seen_by_current(pid);
    int32_t seen_ppid = ppid > 0 ? process_pid_as_seen_by_current(ppid) : 0;

    uint32_t group_ids[8];
    const uint32_t group_count = process_get_groups(pid, group_ids, 8u);
    char groups[104] = "";
    for (uint32_t i = 0, at = 0; i < group_count && i < 8u; ++i) {
        at += (uint32_t)snprintf(groups + at, sizeof(groups) - at, "%u ", group_ids[i]);
    }
    uint64_t cpus = 0u;
    (void)process_get_affinity(pid, &cpus);
    const uint8_t nodes = process_numa_nodes_of(pid);
    char cpu_list[NUMBER_SET_TEXT_MAX];
    char node_list[NUMBER_SET_TEXT_MAX];
    (void)number_set_text(cpus, cpu_list, sizeof(cpu_list));
    (void)number_set_text(nodes, node_list, sizeof(node_list));
    uint8_t seccomp_mode = 0u;
    bool no_new_privs = false;
    process_seccomp_describe(pid, &seccomp_mode, &no_new_privs);
    capability_set_t caps = { 0 };
    (void)process_read_capability_set(pid, &caps);

    process_signal_sets_t signals;
    (void)process_get_signal_sets(pid, &signals);
    char nspid[32];
    if (seen != pid) {
        snprintf(nspid, sizeof(nspid), "%d\t%d", (int)pid, (int)seen);
    } else {
        snprintf(nspid, sizeof(nspid), "%d", (int)pid);
    }
    return (uint32_t)snprintf(buf, cap,
        "Name:\t%s\n"
        "Umask:\t%04o\n"
        "State:\t%s\n"
        "Tgid:\t%d\n"
        "Ngid:\t0\n"
        "Pid:\t%d\n"
        "PPid:\t%d\n"
        "TracerPid:\t%d\n"
        "Uid:\t%u\t%u\t%u\t%u\n"
        "Gid:\t%u\t%u\t%u\t%u\n"
        "FDSize:\t1024\n"
        "Groups:\t%s\n"
        "NStgid:\t%s\n"
        "NSpid:\t%s\n"
        "NSpgid:\t%s\n"
        "NSsid:\t%s\n"
        "VmPeak:\t%8llu kB\n"
        "VmSize:\t%8llu kB\n"
        "VmLck:\t       0 kB\n"
        "VmPin:\t       0 kB\n"
        "VmHWM:\t%8llu kB\n"
        "VmRSS:\t%8llu kB\n"
        "RssAnon:\t%8llu kB\n"
        "RssFile:\t       0 kB\n"
        "RssShmem:\t       0 kB\n"
        "VmData:\t%8llu kB\n"
        "VmStk:\t     132 kB\n"
        "VmExe:\t%8llu kB\n"
        "VmLib:\t       0 kB\n"
        "VmPTE:\t       0 kB\n"
        "VmSwap:\t%8llu kB\n"
        "HugetlbPages:\t       0 kB\n"
        "CoreDumping:\t0\n"
        "THP_enabled:\t0\n"
        "Threads:\t%d\n"
        "SigQ:\t0/4096\n"
        "SigPnd:\t%016llx\n"
        "ShdPnd:\t%016llx\n"
        "SigBlk:\t%016llx\n"
        "SigIgn:\t%016llx\n"
        "SigCgt:\t%016llx\n"
        "CapInh:\t%016llx\n"
        "CapPrm:\t%016llx\n"
        "CapEff:\t%016llx\n"
        "CapBnd:\t%016llx\n"
        "CapAmb:\t%016llx\n"
        "NoNewPrivs:\t%d\n"
        "Seccomp:\t%d\n"
        "Speculation_Store_Bypass:\tthread vulnerable\n"
        "SpeculationIndirectBranch:\tconditional enabled\n"
        "Cpus_allowed:\t%llx\n"
        "Cpus_allowed_list:\t%s\n"
        "Mems_allowed:\t%x\n"
        "Mems_allowed_list:\t%s\n"
        "voluntary_ctxt_switches:\t0\n"
        "nonvoluntary_ctxt_switches:\t0\n",
        name, process_get_umask(pid), procfs_state_text(procfs_state(pid)),
        seen, seen, seen_ppid, procfs_tracer(pid), 
        ids.uid[0], ids.uid[1], ids.uid[2], ids.file_uid,
        ids.gid[0], ids.gid[1], ids.gid[2], ids.file_gid, groups,
        nspid, nspid, nspid, nspid,
        (unsigned long long)vm_kb, (unsigned long long)vm_kb,
        (unsigned long long)rss_kb, (unsigned long long)rss_kb,
        (unsigned long long)rss_kb, (unsigned long long)rss_kb,
        (unsigned long long)text_kb,
        (unsigned long long)(process_swapped_pages(pid) * (PAGE_SIZE / 1024u)),
        threads, (unsigned long long)signals.pending, (unsigned long long)signals.shared_pending,
        (unsigned long long)signals.blocked, (unsigned long long)signals.ignored,
        (unsigned long long)signals.caught, (unsigned long long)caps.inheritable,
        (unsigned long long)caps.permitted, (unsigned long long)caps.effective,
        (unsigned long long)caps.bounding, (unsigned long long)caps.ambient, no_new_privs ? 1 : 0, (int)seccomp_mode,
        (unsigned long long)cpus, cpu_list, (unsigned)nodes, node_list);
}

static uint32_t procfs_build_stat(int32_t pid, char *buf, uint32_t cap)
{
    char name[64];
    procfs_pid_name(pid, name, sizeof(name));
    int32_t ppid = process_get_parent_pid(pid);
    uint64_t ticks = timer_ticks();
    const int32_t threads = process_count_threads(pid);

    process_perf_info_t perf;
    const char state = procfs_state(pid);
    int nice = 0;
    (void)process_get_nice(PROCESS_NICE_OF_THREAD, (uint32_t)pid, &nice);
    unsigned long long minflt = 0;
    unsigned long long utime = 0;
    if (process_get_perf_info(pid, &perf) == 0) {
        minflt = (unsigned long long)perf.page_fault_count;
        utime = (unsigned long long)(perf.runtime_ns / 10000000ull);
    }
    return (uint32_t)snprintf(buf, cap,
        "%d (%s) %c %d %d %d 0 -1 4194304 %llu 0 0 0 %llu 0 0 0 %d %d %d 0 %llu "
        "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        process_pid_as_seen_by_current(pid), name, state,
        ppid > 0 ? process_pid_as_seen_by_current(ppid) : 0,
        process_pid_as_seen_by_current(pid),
        process_pid_as_seen_by_current(pid), minflt, utime, 20 + nice, nice,
        threads > 0 ? threads : 1,
        (unsigned long long)ticks);
}

static uint32_t procfs_build_cmdline(int32_t pid, char *buf, uint32_t cap)
{
    uint32_t used = process_copy_command_line_of(pid, buf, cap);
    if (used != 0u) {
        return used;
    }
    char path[256];
    if (process_copy_exe_path_of(pid, path, sizeof(path)) <= 0) {
        strcpy(path, OS_CONFIG_USERLAND_INIT_PATH);
    }
    used = (uint32_t)snprintf(buf, cap, "%s", path) + 1u;
    char argument[512];
    if (used < cap && process_copy_launch_argument_of(pid, argument, sizeof(argument)) > 0) {
        used += (uint32_t)snprintf(buf + used, cap - used, "%s", argument) + 1u;
    }
    return used < cap ? used : cap;
}

static uint32_t procfs_build_id_map(int32_t pid, bool is_gid, char *buf, uint32_t cap)
{
    id_map_t map = { 0u, 0u, UINT32_MAX, false };
    if (process_get_id_map(pid, is_gid, &map) && map.count == 0u) {
        return 0u;
    }
    return (uint32_t)snprintf(buf, cap, "%10u %10u %10u\n", map.inside, map.outside, map.count);
}

static uint32_t procfs_build_setgroups(int32_t pid, char *buf, uint32_t cap)
{
    return (uint32_t)snprintf(buf, cap, process_groups_are_fixed(pid) ? "deny\n" : "allow\n");
}

static uint32_t procfs_build_comm(int32_t pid, char *buf, uint32_t cap)
{
    char name[64];
    procfs_pid_name(pid, name, sizeof(name));
    return (uint32_t)snprintf(buf, cap, "%s\n", name);
}

static uint32_t procfs_build_statm(int32_t pid, char *buf, uint32_t cap)
{
    uint64_t bytes = 0u;
    process_perf_info_t info;
    if (process_get_perf_info(pid, &info) == 0) {
        bytes = info.memory_usage;
    }
    uint64_t pages = bytes / PAGE_SIZE;
    uint64_t text = (USER_CODE_LIMIT - USER_CODE_BASE) / PAGE_SIZE;
    return (uint32_t)snprintf(buf, cap, "%llu %llu 0 %llu 0 %llu 0\n",
                              (unsigned long long)(pages + text),
                              (unsigned long long)pages,
                              (unsigned long long)text,
                              (unsigned long long)pages);
}

typedef struct {
    const char *path;
    const char *type;
    const char *options;
} procfs_mount_t;

static const procfs_mount_t g_procfs_mounts[] = {
    { "/", "rootfs", "rw" },
    { "/proc", "proc", "rw,nosuid,nodev,noexec" },
    { "/sys", "sysfs", "rw,nosuid,nodev,noexec" },
    { CGROUP_MOUNT, "cgroup2", "rw,nosuid,nodev,noexec" },
    { BPF_FS_MOUNT, "bpf", "rw,nosuid,nodev,noexec" },
    { "/dev", "devtmpfs", "rw,nosuid" },
    { "/dev/shm", "tmpfs", "rw,nosuid,nodev" },
    { "/tmp", "tmpfs", "rw,nosuid,nodev" },
    { "/run", "tmpfs", "rw,nosuid,nodev" },
    { "/var", "tmpfs", "rw,nosuid,nodev" },
};

static uint32_t procfs_add_mount(char *buf, uint32_t cap, uint32_t used, const char *device,
                                 const char *path, const char *type,
                                 const char *options, bool as_mountinfo)
{
    const uint32_t id = vfs_device_of_source(path);
    const int n = as_mountinfo
        ? snprintf(buf + used, cap - used, "%u %u 0:%u / %s %s - %s %s rw\n", id,
                   id == 1u ? 0u : 1u, id, path, options, type, device)
        : snprintf(buf + used, cap - used, "%s %s %s %s 0 0\n", device, path, type, options);
    return n > 0 && (uint32_t)n < cap - used ? used + (uint32_t)n : used;
}

static uint32_t procfs_build_mounts(char *buf, uint32_t cap, bool as_mountinfo)
{
    const uint32_t fixed = (uint32_t)(sizeof(g_procfs_mounts) / sizeof(g_procfs_mounts[0]));
    uint32_t used = 0u;
    if (mount_replaces_root()) {
        return mount_describe(buf, cap, as_mountinfo);
    }
    for (uint32_t i = 0u; i < fixed; ++i) {
        const procfs_mount_t *m = &g_procfs_mounts[i];
        if (i != 0u && !vfs_has_mount(m->path)) {
            continue;
        }
        used = procfs_add_mount(buf, cap, used, m->type, m->path, m->type, m->options,
                                as_mountinfo);
    }
    volume_info_t volume;
    for (uint32_t i = 0u; volume_get(i, &volume); ++i) {
        if ((volume.flags & VOLUME_FLAG_MOUNTED) == 0u) {
            continue;
        }
        char path[sizeof(VOLUME_MOUNT_ROOT) + VOLUME_NAME_MAX];
        char device[VOLUME_NAME_MAX];
        (void)snprintf(path, sizeof(path), VOLUME_MOUNT_ROOT "/%s", volume.name);
        volume_device_path(&volume, device, sizeof(device));
        used = procfs_add_mount(buf, cap, used, device, path, volume.fs_type,
                                (volume.flags & VOLUME_FLAG_READ_ONLY) != 0u ? "ro" : "rw",
                                as_mountinfo);
    }
    return used + mount_describe(buf + used, cap - used, as_mountinfo);
}

static uint32_t procfs_build_meminfo(char *buf, uint32_t cap)
{

    uint64_t total_kb = get_total_memory_pages() * (PAGE_SIZE / 1024u);
    uint64_t free_kb = memory_free_pages() * (PAGE_SIZE / 1024u);
    if (free_kb > total_kb) {
        free_kb = total_kb;
    }
    const uint64_t cached_kb = filemap_reclaimable_pages() * (PAGE_SIZE / 1024u);
    uint64_t available_kb = free_kb + cached_kb;
    if (available_kb > total_kb) {
        available_kb = total_kb;
    }

    swap_stats_t swap;
    swap_get_stats(&swap);
    return (uint32_t)snprintf(buf, cap,
        "MemTotal:       %llu kB\n"
        "MemFree:        %llu kB\n"
        "MemAvailable:   %llu kB\n"
        "Cached:         %llu kB\n"
        "SwapTotal:      %llu kB\n"
        "SwapFree:       %llu kB\n"
        "Zswap:          %llu kB\n"
        "Zswapped:       %llu kB\n",
        (unsigned long long)total_kb,
        (unsigned long long)free_kb,
        (unsigned long long)available_kb,
        (unsigned long long)cached_kb,
        (unsigned long long)(swap.total_pages * (PAGE_SIZE / 1024u)),
        (unsigned long long)((swap.total_pages - swap.used_pages) * (PAGE_SIZE / 1024u)),
        (unsigned long long)(swap.pool_pages * (PAGE_SIZE / 1024u)),
        (unsigned long long)(swap.used_pages * (PAGE_SIZE / 1024u)));
}

static uint32_t procfs_build_swaps(char *buf, uint32_t cap)
{
    swap_stats_t swap;
    swap_get_stats(&swap);
    return (uint32_t)snprintf(buf, cap,
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
        "compressed-memory                       partition\t%llu\t\t%llu\t\t100\n",
        (unsigned long long)(swap.total_pages * (PAGE_SIZE / 1024u)),
        (unsigned long long)(swap.used_pages * (PAGE_SIZE / 1024u)));
}

static uint32_t procfs_build_vmstat(char *buf, uint32_t cap)
{
    swap_stats_t swap;
    swap_get_stats(&swap);
    uint64_t compacted, failed;
    memory_compact_get_stats(&compacted, &failed);
    return (uint32_t)snprintf(buf, cap,
        "nr_free_pages %llu\n"
        "pgpgin 0\n"
        "pgpgout 0\n"
        "pswpin %llu\n"
        "pswpout %llu\n"
        "compact_stall %llu\n"
        "compact_fail %llu\n"
        "compact_success %llu\n",
        (unsigned long long)memory_free_pages(),
        (unsigned long long)swap.pages_in, (unsigned long long)swap.pages_out,
        (unsigned long long)(compacted + failed), (unsigned long long)failed,
        (unsigned long long)compacted);
}

static uint32_t procfs_build_cpuinfo(char *buf, uint32_t cap)
{
    uint32_t used = 0u;
    const uint32_t cpus = smp_get_cpu_count();
    for (uint32_t cpu = 0u; cpu < cpus && used + 512u < cap; ++cpu) {
        cpu_place_t place;
        cpu_topology_place(cpu, &place);
        used += (uint32_t)snprintf(buf + used, cap - used,
                                   "processor\t: %u\n"
                                   "vendor_id\t: GenuineIntel\n"
                                   "model name\t: ImplusOS Virtual CPU\n"
                                   "cpu MHz\t\t: 2000.000\n"
                                   "cache size\t: 8192 KB\n"
                                   "physical id\t: %u\n"
                                   "core id\t\t: %u\n"
                                   "flags\t\t: fpu sse sse2\n\n",
                                   cpu, place.package, place.core);
    }
    return used;
}

static uint32_t procfs_build_stat_system(char *buf, uint32_t cap)
{
    uint64_t ticks = timer_ticks();
    return (uint32_t)snprintf(buf, cap,
        "cpu  %llu 0 0 0 0 0 0 0 0 0\n"
        "btime %llu\n"
        "processes %d\n",
        (unsigned long long)ticks, (unsigned long long)ticks,
        (int)process_get_capacity());
}

static uint32_t procfs_build_version(char *buf, uint32_t cap)
{
    return (uint32_t)snprintf(buf, cap,
        "Linux version 6.1.0-implus (build@implusos) "
        "(gcc (ImplusOS x86_64-elf-gcc)) #1 SMP ImplusOS\n");
}

static uint32_t procfs_build_boot_id(char *buf, uint32_t cap)
{
    static spinlock_t boot_id_lock;
    static uint8_t boot_id[16];
    static uint8_t boot_id_ready;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&boot_id_lock);
    if (boot_id_ready == 0u) {
        kernel_random_bytes(boot_id, sizeof(boot_id));

        boot_id[6] = (uint8_t)((boot_id[6] & 0x0fu) | 0x40u);
        boot_id[8] = (uint8_t)((boot_id[8] & 0x3fu) | 0x80u);
        boot_id_ready = 1u;
    }
    uint8_t id[16];
    memcpy(id, boot_id, sizeof(id));
    spinlock_unlock(&boot_id_lock);
    irq_restore(irq_flags);

    return (uint32_t)snprintf(buf, cap,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-"
        "%02x%02x-%02x%02x%02x%02x%02x%02x\n",
        id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7],
        id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]);
}

static uint32_t procfs_build_overcommit_memory(char *buf, uint32_t cap)
{
    return (uint32_t)snprintf(buf, cap, "0\n");
}

static uint32_t procfs_build_uptime(char *buf, uint32_t cap)
{
    uint32_t hz = timer_hz();
    if (hz == 0u) {
        hz = 60u;
    }
    uint64_t ticks = timer_ticks();
    uint64_t whole = ticks / hz;
    uint64_t frac = ((ticks % hz) * 100u) / hz;
    return (uint32_t)snprintf(buf, cap, "%llu.%02llu %llu.%02llu\n",
                              (unsigned long long)whole, (unsigned long long)frac,
                              (unsigned long long)whole, (unsigned long long)frac);
}

static uint32_t procfs_build_loadavg(char *buf, uint32_t cap)
{
    return (uint32_t)snprintf(buf, cap, "0.00 0.00 0.00 1/%d %d\n",
                              (int)process_get_capacity(),
                              (int)process_get_current_pid());
}

static uint32_t procfs_build_cgroup(int32_t pid, char *buf, uint32_t cap)
{
    char path[CGROUP_PATH_MAX + sizeof(" (deleted)")];
    const namespace_set_t *here = process_namespaces();
    cgroup_describe(pid, here != NULL ? here->cgroup_root : CGROUP_ROOT, path, sizeof(path));
    const int n = snprintf(buf, cap, "0::%s\n", path);
    return n > 0 && (uint32_t)n < cap ? (uint32_t)n : 0u;
}

static uint32_t procfs_build_controllers(char *buf, uint32_t cap)
{
    const uint32_t groups = cgroup_live_count();
    const int n = snprintf(buf, cap, "#subsys_name\thierarchy\tnum_cgroups\tenabled\n"
                           "cpuset\t0\t%u\t1\ncpu\t0\t%u\t1\nmemory\t0\t%u\t1\npids\t0\t%u\t1\n",
                           groups, groups, groups, groups);
    return n > 0 && (uint32_t)n < cap ? (uint32_t)n : 0u;
}

static uint32_t procfs_build_filesystems(char *buf, uint32_t cap)
{

    uint32_t written = 0;
    int count = vfs_driver_count_get();
    for (int i = 0; i < count && written < cap; ++i) {
        const vfs_driver_t *drv = vfs_driver_get_by_index(i);
        if (drv == NULL || drv->fs_type == NULL) {
            continue;
        }

        const char *nodev_prefix =
            (drv->media_kind == VFS_MEDIA_KIND_OPTICAL ||
             drv->media_kind == VFS_MEDIA_KIND_DISK) ? "\t" : "nodev\t";
        int n = snprintf(buf + written, cap > written ? cap - written : 0,
                         "%s%s\n", nodev_prefix, drv->fs_type);
        if (n < 0 || (uint32_t)n >= (cap > written ? cap - written : 0)) {
            break;
        }
        written += (uint32_t)n;
    }
    return written;
}

static uint32_t procfs_build_self_limits(int32_t pid, char *buf, uint32_t cap)
{
    uint32_t nofile_cur = (uint32_t)OS_CONFIG_FILE_MAX_FD;
    uint32_t nofile_max = (uint32_t)OS_CONFIG_FILE_MAX_FD;
    if (g_procfs_nofile != NULL && g_procfs_nofile(pid, &nofile_cur, &nofile_max) != 0) {
        nofile_cur = nofile_max = (uint32_t)OS_CONFIG_FILE_MAX_FD;
    }
    static const struct {
        const char *name;
        const char *unit;
    } rows[PROCESS_LIMIT_COUNT] = {
        { "Max cpu time", "seconds" },          { "Max file size", "bytes" },
        { "Max data size", "bytes" },           { "Max stack size", "bytes" },
        { "Max core file size", "bytes" },      { "Max resident set", "bytes" },
        { "Max processes", "processes" },       { "Max open files", "files" },
        { "Max locked memory", "bytes" },       { "Max address space", "bytes" },
        { "Max file locks", "locks" },          { "Max pending signals", "signals" },
        { "Max msgqueue size", "bytes" },       { "Max nice priority", "" },
        { "Max realtime priority", "" },        { "Max realtime timeout", "us" },
    };
    int n = snprintf(buf, cap, "%-26s%-21s%-21s%-10s\n", "Limit", "Soft Limit", "Hard Limit",
                     "Units");
    uint32_t used = n > 0 && (uint32_t)n < cap ? (uint32_t)n : 0u;
    for (uint32_t i = 0u; i < PROCESS_LIMIT_COUNT; ++i) {
        process_limit_t limit = process_get_limit(pid, i);
        if (i == PROCESS_LIMIT_NOFILE) {
            limit = (process_limit_t){ nofile_cur, nofile_max };
        }
        char soft[24] = "unlimited";
        char hard[24] = "unlimited";
        if (limit.soft != PROCESS_LIMIT_NONE) {
            (void)snprintf(soft, sizeof(soft), "%llu", (unsigned long long)limit.soft);
        }
        if (limit.hard != PROCESS_LIMIT_NONE) {
            (void)snprintf(hard, sizeof(hard), "%llu", (unsigned long long)limit.hard);
        }
        n = snprintf(buf + used, cap - used, "%-26s%-21s%-21s%-10s\n", rows[i].name, soft, hard,
                     rows[i].unit);
        if (n < 0 || (uint32_t)n >= cap - used) {
            break;
        }
        used += (uint32_t)n;
    }
    return used;
}

#define IP_FORWARD_PATH "/proc/sys/net/ipv4/ip_forward"

typedef struct {
    const char *path;
    const char *value;
} procfs_static_scalar_t;

static const procfs_static_scalar_t g_procfs_static_scalars[] = {
    { "/proc/sys/kernel/threads-max",        "16384\n" },
    { "/proc/sys/kernel/core_pattern",       LINUX_CORE_PATTERN "\n" },
    { "/proc/sys/kernel/perf_event_paranoid", "2\n" },
    { "/proc/sys/kernel/unprivileged_bpf_disabled", "2\n" },
    { "/proc/sys/kernel/perf_event_max_sample_rate", "250\n" },
    { "/proc/sys/kernel/perf_event_mlock_kb", "516\n" },
    { "/proc/sys/kernel/perf_event_max_stack", "127\n" },
    { "/proc/sys/kernel/perf_event_max_contexts_per_stack", "8\n" },
    { "/proc/sys/kernel/perf_cpu_time_max_percent", "25\n" },
    { "/proc/sys/kernel/pid_max",            "65536\n" },
    { "/proc/sys/kernel/randomize_va_space", "2\n" },
    { "/proc/sys/kernel/osrelease",          "6.1.0-implus\n" },
    { "/proc/sys/kernel/ostype",             "Linux\n" },
    { "/proc/sys/kernel/cap_last_cap",       "40\n" },
    { "/proc/sys/kernel/overflowuid",        "65534\n" },
    { "/proc/sys/kernel/overflowgid",        "65534\n" },
    { "/proc/sys/kernel/ngroups_max",        "65536\n" },
    { "/proc/sys/kernel/yama/ptrace_scope",  "0\n" },
    { "/proc/sys/vm/max_map_count",          "1048576\n" },
    { "/proc/sys/vm/overcommit_ratio",       "50\n" },
    { "/proc/sys/vm/mmap_min_addr",          "65536\n" },
    { "/proc/sys/net/core/somaxconn",        "128\n" },
    { "/proc/sys/net/ipv6/bindv6only",       "0\n" },
    { "/proc/sys/net/ipv6/conf/all/disable_ipv6",     "0\n" },
    { "/proc/sys/net/ipv6/conf/default/disable_ipv6", "0\n" },
    { "/proc/sys/net/ipv6/conf/eth0/disable_ipv6",    "0\n" },
    { "/proc/sys/fs/pipe-max-size",          "1048576\n" },
    { "/proc/sys/fs/fanotify/max_queued_events", "16384\n" },
    { "/proc/sys/fs/fanotify/max_user_groups",   "128\n" },
    { "/proc/sys/fs/fanotify/max_user_marks",    "65536\n" },
    { "/proc/sys/fs/file-max",               "65536\n" },
    { "/proc/sys/fs/nr_open",                "1048576\n" },
};

static bool procfs_generate(const char *path, char *buf, uint32_t cap,
                            uint32_t *size_out)
{
    const char *suffix = NULL;
    int32_t pid = procfs_resolve_task(path, &suffix);

    if (g_procfs_net_gen != NULL) {
        if (strncmp(path, "/proc/net/", 10) == 0) {
            return g_procfs_net_gen(path + 10, buf, cap, size_out);
        }
        if (pid >= 0 && strncmp(suffix, "net/", 4) == 0) {
            return g_procfs_net_gen(suffix + 4, buf, cap, size_out);
        }
    }
    if (pid >= 0) {
        if (strcmp(suffix, "auxv") == 0) {
            *size_out = procfs_build_start_vector(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "maps") == 0) {
            if (!process_may_inspect(pid)) {
                return false;
            }
            *size_out = procfs_build_maps(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "numa_maps") == 0) {
            if (!process_may_inspect(pid)) {
                return false;
            }
            *size_out = proc_numa_maps(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "status") == 0) {
            *size_out = procfs_build_status(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "stat") == 0) {
            *size_out = procfs_build_stat(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "cmdline") == 0) {
            *size_out = procfs_build_cmdline(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "limits") == 0) {
            *size_out = procfs_build_self_limits(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "oom_score") == 0) {
            *size_out = (uint32_t)snprintf(buf, cap, "%u\n", process_memory_kill_score(pid));
            return true;
        }
        if (strcmp(suffix, "oom_score_adj") == 0) {
            *size_out = (uint32_t)snprintf(buf, cap, "%d\n", process_get_memory_kill_bias(pid));
            return true;
        }
        if (strcmp(suffix, "oom_adj") == 0) {
            *size_out = (uint32_t)snprintf(buf, cap, "%d\n", process_get_memory_kill_bias(pid) *
                                           PROCFS_OOM_ADJ_MAX / PROCESS_MEMORY_KILL_BIAS_MAX);
            return true;
        }
        if (strcmp(suffix, "comm") == 0) {
            *size_out = procfs_build_comm(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "statm") == 0) {
            *size_out = procfs_build_statm(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "uid_map") == 0 || strcmp(suffix, "gid_map") == 0) {
            *size_out = procfs_build_id_map(pid, suffix[0] == 'g', buf, cap);
            return true;
        }
        if (strcmp(suffix, "setgroups") == 0) {
            *size_out = procfs_build_setgroups(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "cgroup") == 0) {
            *size_out = procfs_build_cgroup(pid, buf, cap);
            return true;
        }
        if (strcmp(suffix, "mounts") == 0 || strcmp(suffix, "mountinfo") == 0) {
            *size_out = procfs_build_mounts(buf, cap, strcmp(suffix, "mountinfo") == 0);
            return true;
        }
        if (strncmp(suffix, "ns/", 3) == 0) {
            const int32_t length = procfs_describe_namespace(pid, suffix + 3, buf, cap);
            *size_out = length > 0 ? (uint32_t)length : 0u;
            return length > 0;
        }
        if (strncmp(suffix, "fdinfo/", 7) == 0 && suffix[7] >= '0' &&
            suffix[7] <= '9' &&
            strspn(suffix + 7, "0123456789") == strlen(suffix + 7)) {

            *size_out = (uint32_t)snprintf(buf, cap, "pos:\t0\nflags:\t02\nmnt_id:\t%u\n",
                                           procfs_mount_of_descriptor(pid, suffix + 7));
            *size_out += procfs_describe_process_descriptor(pid, suffix + 7, buf + *size_out,
                                                            cap - *size_out);
            return true;
        }
        return false;
    }

    if (strcmp(path, "/proc/sys/kernel/hostname") == 0 ||
        strcmp(path, "/proc/sys/kernel/domainname") == 0) {
        char name[NAMESPACE_NAME_MAX];
        namespace_uts_read(process_namespaces(),
                           strcmp(path, "/proc/sys/kernel/hostname") == 0 ? UTS_HOST_NAME
                                                                          : UTS_DOMAIN_NAME, name);
        *size_out = (uint32_t)snprintf(buf, cap, "%s\n", name);
        return true;
    }
    if (strcmp(path, "/proc/uptime") == 0) {
        *size_out = procfs_build_uptime(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/loadavg") == 0) {
        *size_out = procfs_build_loadavg(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/mounts") == 0 || strcmp(path, "/proc/self/mounts") == 0) {
        *size_out = procfs_build_mounts(buf, cap, false);
        return true;
    }
    if (strcmp(path, "/proc/cgroups") == 0) {
        *size_out = procfs_build_controllers(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/filesystems") == 0) {
        *size_out = procfs_build_filesystems(buf, cap);
        return true;
    }
    for (size_t i = 0;
         i < sizeof(g_procfs_static_scalars) / sizeof(g_procfs_static_scalars[0]);
         ++i) {
        if (strcmp(path, g_procfs_static_scalars[i].path) == 0) {
            *size_out = (uint32_t)snprintf(buf, cap, "%s",
                                           g_procfs_static_scalars[i].value);
            return true;
        }
    }

    if (strcmp(path, "/proc/meminfo") == 0) {
        *size_out = procfs_build_meminfo(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/swaps") == 0) {
        *size_out = procfs_build_swaps(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/vmstat") == 0) {
        *size_out = procfs_build_vmstat(buf, cap);
        return true;
    }

    if (strcmp(path, "/proc/memdebug") == 0) {
        process_debug_memory_report("/proc/memdebug", 1);
        *size_out = (uint32_t)snprintf(buf, cap, "see the serial log\n");
        return true;
    }
    if (strcmp(path, "/proc/taskdebug") == 0) {
        process_debug_task_report();
        *size_out = (uint32_t)snprintf(buf, cap, "see the serial log\n");
        return true;
    }
    if (strcmp(path, "/proc/cpuinfo") == 0) {
        *size_out = procfs_build_cpuinfo(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/stat") == 0) {
        *size_out = procfs_build_stat_system(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/version") == 0) {
        *size_out = procfs_build_version(buf, cap);
        return true;
    }
    if (strcmp(path, "/proc/sys/kernel/random/boot_id") == 0) {
        *size_out = procfs_build_boot_id(buf, cap);
        return true;
    }
    if (strcmp(path, IP_FORWARD_PATH) == 0) {
        *size_out = (uint32_t)snprintf(buf, cap, "%d\n", forward_enabled() ? 1 : 0);
        return true;
    }
    if (strcmp(path, "/proc/sys/vm/overcommit_memory") == 0) {
        *size_out = procfs_build_overcommit_memory(buf, cap);
        return true;
    }
    return false;
}

#define PROCFS_DIR_HANDLE_MAX 128u

enum {
    PROCFS_DIR_ROOT = 1,
    PROCFS_DIR_FD,
    PROCFS_DIR_TASK,
    PROCFS_DIR_PID,
    PROCFS_DIR_NAMESPACES,
};

typedef struct {
    const char *name;
    bool is_directory;
} procfs_name_t;

static const procfs_name_t g_procfs_root_names[] = {
    { "cgroups", false }, { "cpuinfo", false }, { "filesystems", false }, { "loadavg", false },
    { "meminfo", false }, { "mounts", false },      { "stat", false },
    { "swaps", false },   { "uptime", false },      { "version", false },
    { "vmstat", false },  { NULL, false },
};

static const procfs_name_t g_procfs_pid_names[] = {
    { "auxv", false },    { "cgroup", false },  { "cmdline", false },   { "comm", false },
    { "cwd", false },     { "exe", false },       { "fd", true },
    { "fdinfo", true },   { "gid_map", false },   { "limits", false },
    { "maps", false },    { "mountinfo", false }, { "mounts", false },
    { "ns", true },       { "numa_maps", false }, { "oom_score", false }, { "oom_score_adj", false }, { "root", false },
    { "setgroups", false }, { "stat", false },    { "statm", false },
    { "mem", false },     { "status", false },  { "task", true },       { "uid_map", false },
    { NULL, false },
};

static const procfs_name_t g_procfs_namespace_names[] = {
    { "cgroup", false }, { "ipc", false },  { "mnt", false }, { "net", false }, { "pid", false },
    { "user", false }, { "uts", false }, { NULL, false },
};

enum {
    PROCFS_ROOT_STAGE_SELF = 0,
    PROCFS_ROOT_STAGE_PIDS,
    PROCFS_ROOT_STAGE_FILES,
};

enum {
    PROCFS_FD_STAGE_FILE = 0,
    PROCFS_FD_STAGE_UNIX,
    PROCFS_FD_STAGE_INET,
    PROCFS_FD_STAGE_DONE,
};

typedef struct {
    uint8_t used;
    uint8_t kind;
    uint8_t stage;
    uint8_t dots;
    int32_t pid;
    int32_t cursor;
} procfs_dir_t;

static procfs_dir_t g_procfs_dirs[PROCFS_DIR_HANDLE_MAX];

static uint8_t procfs_dir_kind(const char *path, int32_t *pid_out)
{
    if (path == NULL) {
        return 0u;
    }
    char trimmed[128];
    size_t len = strlen(path);
    while (len > 1u && path[len - 1u] == '/') {
        --len;
    }
    if (len >= sizeof(trimmed)) {
        return 0u;
    }
    memcpy(trimmed, path, len);
    trimmed[len] = '\0';

    if (strcmp(trimmed, "/proc") == 0) {
        *pid_out = -1;
        return PROCFS_DIR_ROOT;
    }
    const char *suffix = NULL;
    int32_t pid = procfs_resolve_task(trimmed, &suffix);
    if (pid < 0 || suffix == NULL) {
        return 0u;
    }
    *pid_out = pid;
    if (suffix[0] == '\0') {
        return PROCFS_DIR_PID;
    }
    if (strcmp(suffix, "fd") == 0 || strcmp(suffix, "fdinfo") == 0) {
        return PROCFS_DIR_FD;
    }
    if (strcmp(suffix, "ns") == 0) {
        return PROCFS_DIR_NAMESPACES;
    }
    if (strcmp(suffix, "task") == 0) {
        return PROCFS_DIR_TASK;
    }
    return 0u;
}

static int32_t procfs_dir_next_fd(procfs_dir_t *dir)
{
    while (dir->stage != PROCFS_FD_STAGE_DONE) {
        int32_t next = -1;
        switch (dir->stage) {
            case PROCFS_FD_STAGE_FILE:
                next = syscall_file_next_open_fd(dir->pid, dir->cursor);
                break;
            case PROCFS_FD_STAGE_UNIX:
                next = unix_socket_next_open_fd(dir->pid, dir->cursor);
                break;
            default:
                next = syscall_socket_next_open_fd(dir->pid, dir->cursor);
                break;
        }
        if (next >= 0) {
            dir->cursor = next;
            return next;
        }
        ++dir->stage;
        dir->cursor = -1;
    }
    return -1;
}

static bool open_memory(int32_t pid, vfs_file_t *out_file)
{
    procfs_open_t *entry = process_may_inspect(pid) ? malloc(sizeof(*entry)) : NULL;
    if (entry == NULL) {
        return false;
    }
    memset(entry, 0, sizeof(*entry));
    entry->map_owner = -1;
    entry->bias_owner = -1;
    entry->memory_owner = pid;
    out_file->internal_id = (uint64_t)(uintptr_t)entry;
    out_file->size = PROCFS_MEMORY_BYTES;
    out_file->driver_data = entry;
    return true;
}

static bool procfs_vfs_find_file(const char *path, vfs_file_t *out_file)
{
    const char *suffix = NULL;
    const int32_t owner = procfs_resolve_pid(path, &suffix);
    uint32_t cap = strstr(path, "/net/") != NULL ? PROCFS_NET_BUFFER_CAP : PROCFS_BUFFER_CAP;
    if (owner >= 0 && (strcmp(suffix, "maps") == 0 || strcmp(suffix, "numa_maps") == 0)) {
        cap += (vma_count(owner) + 64u) * PROCFS_MAPS_LINE;
    }
    const char *task_suffix = NULL;
    const int32_t task = procfs_resolve_task(path, &task_suffix);
    if (task >= 0 && strcmp(task_suffix, "mem") == 0) {
        return open_memory(task, out_file);
    }
    char *buffer = (char *)malloc(cap);
    if (buffer == NULL) {
        return false;
    }
    uint32_t size = 0;
    if (!procfs_generate(path, buffer, cap, &size)) {
        free(buffer);
        return false;
    }
    procfs_open_t *open_entry = (procfs_open_t *)malloc(sizeof(procfs_open_t));
    if (open_entry == NULL) {
        free(buffer);
        return false;
    }
    open_entry->data = (uint8_t *)buffer;
    open_entry->size = size;
    const bool is_gid = owner >= 0 && strcmp(suffix, "gid_map") == 0;
    open_entry->map_owner = is_gid || (owner >= 0 && strcmp(suffix, "uid_map") == 0) ? owner : -1;
    open_entry->map_is_gid = is_gid;
    open_entry->memory_owner = -1;
    open_entry->forwarding = strcmp(path, IP_FORWARD_PATH) == 0;
    open_entry->bias_owner = owner >= 0 && strcmp(suffix, "oom_score_adj") == 0 ? owner : -1;
    out_file->internal_id = (uint64_t)(uintptr_t)open_entry;
    out_file->size = size;
    out_file->driver_data = open_entry;
    return true;
}

static bool procfs_vfs_read_at(vfs_file_t *file, uint64_t offset,
                               uint8_t *buffer, uint32_t size)
{
    if (file == NULL || file->driver_data == NULL || buffer == NULL) {
        return false;
    }
    procfs_open_t *entry = (procfs_open_t *)file->driver_data;
    if (entry->memory_owner >= 0) {
        return process_may_inspect(entry->memory_owner) &&
               process_memory_read(entry->memory_owner, offset, buffer, size) == size;
    }
    if (offset > entry->size || size > entry->size - offset) {
        return false;
    }
    memcpy(buffer, entry->data + offset, size);
    return true;
}

static bool procfs_vfs_read_file(vfs_file_t *file, uint8_t *buffer)
{
    return procfs_vfs_read_at(file, 0, buffer, file != NULL ? (uint32_t)file->size : 0u);
}

static bool procfs_vfs_write_file(vfs_file_t *file, const uint8_t *buffer)
{
    (void)file;
    (void)buffer;
    return false;
}

static bool write_memory_kill_bias(int32_t pid, const uint8_t *text, uint32_t size)
{
    uint32_t at = 0;
    const bool negative = size != 0u && text[0] == '-';
    at += negative ? 1u : 0u;
    const uint32_t first = at;
    int32_t bias = 0;
    for (; at < size && text[at] >= '0' && text[at] <= '9'; ++at) {
        bias = bias * 10 + (text[at] - '0');
        if (bias > PROCESS_MEMORY_KILL_BIAS_MAX) {
            return false;
        }
    }
    return at != first && process_set_memory_kill_bias(pid, negative ? -bias : bias);
}

static bool procfs_vfs_write_at(vfs_file_t *file, uint64_t offset,
                                const uint8_t *buffer, uint32_t size)
{
    const procfs_open_t *entry = file != NULL ? (const procfs_open_t *)file->driver_data : NULL;
    if (entry != NULL && entry->memory_owner >= 0) {
        return process_may_inspect(entry->memory_owner) &&
               process_memory_write(entry->memory_owner, offset, buffer, size, true) == size;
    }
    if (entry != NULL && entry->bias_owner >= 0) {
        return write_memory_kill_bias(entry->bias_owner, buffer, size);
    }
    if (entry != NULL && entry->forwarding) {
        if (size == 0u || (buffer[0] != '0' && buffer[0] != '1') ||
            !process_has_capability(CAPABILITY_NET_ADMIN)) {
            return false;
        }
        forward_set_enabled(buffer[0] == '1');
        return true;
    }
    if (entry == NULL || entry->map_owner < 0) {
        return true;
    }
    id_map_t map = { 0u, 0u, 0u, false };
    uint32_t *const fields[3] = { &map.inside, &map.outside, &map.count };
    uint32_t at = 0u;
    for (uint32_t i = 0u; i < 3u; ++i) {
        while (at < size && (buffer[at] == ' ' || buffer[at] == '\t')) ++at;
        const uint32_t start = at;
        for (; at < size && buffer[at] >= '0' && buffer[at] <= '9'; ++at) {
            *fields[i] = *fields[i] * 10u + (uint32_t)(buffer[at] - '0');
        }
        if (at == start) return false;
    }
    return offset == 0u && process_set_id_map(entry->map_owner, entry->map_is_gid, &map) == 0;
}

static bool procfs_vfs_truncate(vfs_file_t *file, uint64_t new_size)
{
    (void)file;
    (void)new_size;
    return true;
}

static uint64_t procfs_vfs_get_file_size(vfs_file_t *file)
{
    return file != NULL ? file->size : 0u;
}

static bool procfs_vfs_creat(const char *path)
{
    (void)path;
    return false;
}

static bool procfs_vfs_mkdir(const char *path)
{
    (void)path;
    return false;
}

static int32_t procfs_vfs_opendir(const char *path)
{
    int32_t pid = -1;
    uint8_t kind = procfs_dir_kind(path, &pid);
    if (kind == 0u) {
        return -1;
    }
    for (uint32_t i = 0; i < PROCFS_DIR_HANDLE_MAX; ++i) {
        if (g_procfs_dirs[i].used != 0u) {
            continue;
        }
        g_procfs_dirs[i].used = 1u;
        g_procfs_dirs[i].kind = kind;
        g_procfs_dirs[i].stage = PROCFS_FD_STAGE_FILE;
        g_procfs_dirs[i].dots = 0u;
        g_procfs_dirs[i].pid = pid;
        g_procfs_dirs[i].cursor = -1;
        return (int32_t)i;
    }
    return -1;
}

static int32_t procfs_next_name(procfs_dir_t *dir, const procfs_name_t *names,
                                vfs_dirent_t *out_entry)
{
    const procfs_name_t *next = &names[dir->cursor + 1];
    if (next->name == NULL) {
        return 0;
    }
    ++dir->cursor;
    snprintf(out_entry->name, sizeof(out_entry->name), "%s", next->name);
    out_entry->is_directory = next->is_directory;
    return 1;
}

static int32_t procfs_vfs_readdir(int32_t handle, vfs_dirent_t *out_entry)
{
    if (handle < 0 || (uint32_t)handle >= PROCFS_DIR_HANDLE_MAX ||
        out_entry == NULL) {
        return -1;
    }
    procfs_dir_t *dir = &g_procfs_dirs[handle];
    if (dir->used == 0u) {
        return -1;
    }
    out_entry->size = 0u;
    if (dir->dots < 2u) {
        const char *name = (dir->dots == 0u) ? "." : "..";
        ++dir->dots;
        strncpy(out_entry->name, name, sizeof(out_entry->name) - 1u);
        out_entry->name[sizeof(out_entry->name) - 1u] = '\0';
        out_entry->is_directory = true;
        return 1;
    }

    switch (dir->kind) {
        case PROCFS_DIR_NAMESPACES:
            return procfs_next_name(dir, g_procfs_namespace_names, out_entry);
        case PROCFS_DIR_PID:
            return procfs_next_name(dir, g_procfs_pid_names, out_entry);
        case PROCFS_DIR_ROOT: {
            if (dir->stage == PROCFS_ROOT_STAGE_FILES) {
                return procfs_next_name(dir, g_procfs_root_names, out_entry);
            }
            if (dir->stage == PROCFS_ROOT_STAGE_SELF) {
                dir->stage = PROCFS_ROOT_STAGE_PIDS;
                strncpy(out_entry->name, "self", sizeof(out_entry->name) - 1u);
                out_entry->name[sizeof(out_entry->name) - 1u] = '\0';
                out_entry->is_directory = true;
                out_entry->type = VFS_TYPE_LINK;
                return 1;
            }
            int32_t pid = process_next_live_pid(dir->pid);
            if (pid < 0) {
                dir->stage = PROCFS_ROOT_STAGE_FILES;
                return procfs_next_name(dir, g_procfs_root_names, out_entry);
            }
            dir->pid = pid;
            snprintf(out_entry->name, sizeof(out_entry->name), "%d",
                     (int)process_pid_as_seen_by_current(pid));
            out_entry->is_directory = true;
            return 1;
        }
        case PROCFS_DIR_FD: {
            int32_t fd = -1;
            int per_process = 0;
            if (g_procfs_fd_next != NULL) {
                int32_t next = g_procfs_fd_next(dir->pid, dir->cursor);
                if (next != -2) {
                    per_process = 1;
                    fd = next;
                    if (fd >= 0) {
                        dir->cursor = fd;
                    }
                }
            }
            if (!per_process) {
                fd = procfs_dir_next_fd(dir);
            }
            if (fd < 0) {
                return 0;
            }
            snprintf(out_entry->name, sizeof(out_entry->name), "%d", (int)fd);

            out_entry->is_directory =
                syscall_file_is_dir(procfs_global_fd(dir->pid, fd)) > 0;
            out_entry->type = VFS_TYPE_LINK;
            return 1;
        }
        default: {
            int32_t tid = process_next_thread_of(dir->pid, dir->cursor);
            if (tid < 0) {
                return 0;
            }
            dir->cursor = tid;
            snprintf(out_entry->name, sizeof(out_entry->name), "%d",
                     (int)process_pid_as_seen_by_current(tid));
            out_entry->is_directory = true;
            return 1;
        }
    }
}

static int32_t procfs_vfs_closedir(int32_t handle)
{
    if (handle < 0 || (uint32_t)handle >= PROCFS_DIR_HANDLE_MAX) {
        return -1;
    }
    g_procfs_dirs[handle].used = 0u;
    return 0;
}

static bool procfs_vfs_close_file(vfs_file_t *file)
{
    if (file == NULL || file->driver_data == NULL) {
        return true;
    }
    procfs_open_t *entry = (procfs_open_t *)file->driver_data;
    free(entry->data);
    free(entry);
    file->driver_data = NULL;
    return true;
}

static void procfs_vfs_release_lookup(vfs_file_t *file)
{
    (void)procfs_vfs_close_file(file);
}

static bool procfs_vfs_unlink(const char *path)
{
    (void)path;
    return false;
}

static void procfs_vfs_list_root(void)
{
}

static void procfs_vfs_set_case_sensitive(bool enabled)
{
    (void)enabled;
}

static bool procfs_vfs_get_case_sensitive(void)
{
    return true;
}

static bool procfs_vfs_get_owner(const char *path, vfs_file_t *file, uint32_t *uid, uint32_t *gid)
{
    (void)file;
    const char *suffix = NULL;
    const int32_t pid = path != NULL ? procfs_resolve_task(path, &suffix) : -1;
    return pid >= 0 && process_get_credentials(pid, uid, gid) == 0;
}

static const vfs_driver_t g_procfs_vfs_driver = {
    .get_owner = procfs_vfs_get_owner,
    .fs_type = "procfs",
    .media_kind = VFS_MEDIA_KIND_PSEUDO,
    .prefix = NULL,
    .find_file = procfs_vfs_find_file,
    .read_file = procfs_vfs_read_file,
    .write_file = procfs_vfs_write_file,
    .read_at = procfs_vfs_read_at,
    .write_at = procfs_vfs_write_at,
    .truncate = procfs_vfs_truncate,
    .get_file_size = procfs_vfs_get_file_size,
    .creat = procfs_vfs_creat,
    .mkdir = procfs_vfs_mkdir,
    .opendir = procfs_vfs_opendir,
    .readdir = procfs_vfs_readdir,
    .closedir = procfs_vfs_closedir,
    .close_file = procfs_vfs_close_file,
    .release_lookup = procfs_vfs_release_lookup,
    .unlink = procfs_vfs_unlink,
    .list_root = procfs_vfs_list_root,
    .set_case_sensitive = procfs_vfs_set_case_sensitive,
    .get_case_sensitive = procfs_vfs_get_case_sensitive,
};

bool procfs_file_is_memory(const vfs_file_t *file)
{
    return file->fs_driver != NULL && file->fs_driver->read_at == procfs_vfs_read_at &&
           file->driver_data != NULL &&
           ((const procfs_open_t *)file->driver_data)->memory_owner >= 0;
}

uint64_t procfs_read_memory(const vfs_file_t *file, uint64_t address, uint8_t *buffer,
                            uint32_t size)
{
    const int32_t owner = ((const procfs_open_t *)file->driver_data)->memory_owner;
    return process_may_inspect(owner) ? process_memory_read(owner, address, buffer, size) : 0u;
}

void procfs_init(void)
{
}

const vfs_driver_t *procfs_vfs_get_driver(void)
{
    return &g_procfs_vfs_driver;
}

static int32_t procfs_fd_suffix_to_fd(const char *suffix)
{
    if (suffix == NULL || strncmp(suffix, "fd/", 3) != 0) {
        return -1;
    }
    const char *num = suffix + 3;
    int32_t fd = 0;
    int had_digit = 0;
    while (*num >= '0' && *num <= '9') {
        fd = fd * 10 + (*num - '0');
        ++num;
        had_digit = 1;
    }
    if (!had_digit || *num != '\0') {
        return -1;
    }
    return fd;
}

int32_t procfs_parse_fd_path(const char *path)
{
    if (path == NULL) {
        return -1;
    }
    char moved[256];
    const char *suffix = NULL;
    int32_t pid = procfs_resolve_pid(real_path(path, moved, sizeof(moved)), &suffix);
    if (pid < 0 || suffix == NULL) {
        return -1;
    }

    if (pid != process_get_current_pid()) {
        return -1;
    }
    int32_t fd = procfs_fd_suffix_to_fd(suffix);
    if (fd < 0) {
        return -1;
    }

    return procfs_global_fd(pid, fd);
}

static bool procfs_name_descriptor(int32_t fd, char *out, uint32_t capacity)
{
    static const char *const fixed[] = {
        [DESCRIPTOR_MEMORY] = "/memfd: (deleted)",
        [DESCRIPTOR_TIMER] = "anon_inode:[timerfd]",
        [DESCRIPTOR_SIGNAL] = "anon_inode:[signalfd]",
        [DESCRIPTOR_INOTIFY] = "anon_inode:inotify",
        [DESCRIPTOR_FANOTIFY] = "anon_inode:[fanotify]",
        [DESCRIPTOR_PROCESS] = "anon_inode:[pidfd]",
        [DESCRIPTOR_EVENT] = "anon_inode:[eventfd]",
        [DESCRIPTOR_EPOLL] = "anon_inode:[eventpoll]",
        [DESCRIPTOR_OTHER] = NULL,
    };
    uint64_t number = 0u;
    const descriptor_kind_t kind = syscall_file_kind(fd, &number);
    if (kind == DESCRIPTOR_PIPE || kind == DESCRIPTOR_SOCKET) {
        (void)snprintf(out, capacity, "%s:[%llu]", kind == DESCRIPTOR_PIPE ? "pipe" : "socket",
                       (unsigned long long)number + 1u);
        return true;
    }
    if (fixed[kind] == NULL) {
        return false;
    }
    (void)snprintf(out, capacity, "%s", fixed[kind]);
    return true;
}

int procfs_readlink(const char *path, char *out, uint32_t capacity)
{
    char moved[256];
    const char *suffix = NULL;
    path = real_path(path, moved, sizeof(moved));
    int32_t pid = procfs_resolve_pid(path, &suffix);
    if (pid < 0 || suffix == NULL) {
        return -1;
    }
    if (strcmp(suffix, "cwd") == 0 || strcmp(suffix, "root") == 0) {

        if (strcmp(suffix, "cwd") == 0 && pid == process_get_current_pid() &&
            process_get_current_cwd(out, capacity) == 0 && out[0] != '\0') {
            return 0;
        }
        strncpy(out, "/", capacity - 1u);
        out[capacity - 1u] = '\0';
        return 0;
    }
    if (strncmp(suffix, "ns/", 3u) == 0) {
        return procfs_describe_namespace(pid, suffix + 3, out, capacity) > 0 ? 0 : -1;
    }
    if (strcmp(suffix, "exe") == 0) {

        char arg[256];
        if (process_copy_exe_path_of(pid, arg, sizeof(arg)) <= 0 || arg[0] == '\0') {
            if (process_copy_launch_argument_of(pid, arg, sizeof(arg)) < 0 ||
                arg[0] == '\0') {
                strncpy(arg, OS_CONFIG_USERLAND_INIT_PATH, sizeof(arg) - 1u);
                arg[sizeof(arg) - 1u] = '\0';
            }
        }
        strncpy(out, arg, capacity - 1u);
        out[capacity - 1u] = '\0';
        return 0;
    }
    {
        int32_t fd = procfs_fd_suffix_to_fd(suffix);
        if (fd < 0) {
            return -1;
        }
        int32_t global = procfs_global_fd(pid, fd);
        if (global < 0) {
            return -1;
        }
        fd = global;
        if (procfs_name_descriptor(fd, out, capacity)) {
            return 0;
        }
        if (syscall_file_get_link(fd, out, capacity)) {
            const int32_t owner = procfs_resolve_task(out, &suffix);
            if (owner >= 0 && strncmp(suffix, "ns/", 3u) == 0) {
                char name[32];
                (void)snprintf(name, sizeof(name), "%s", suffix + 3);
                (void)procfs_describe_namespace(owner, name, out, capacity);
            }
            return 0;
        }
        vfs_file_t vf;
        if (syscall_file_get_file_info(fd, &vf, NULL) == 0) {

            snprintf(out, capacity, "anon_inode:%s",
                     vf.fs_driver != NULL && vf.fs_driver->fs_type != NULL ? vf.fs_driver->fs_type : "[file]");
            return 0;
        }
        if (fd <= 2) {
            snprintf(out, capacity, "/dev/console");
            return 0;
        }
        return -1;
    }
}
