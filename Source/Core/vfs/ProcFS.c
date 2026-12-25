#include "ProcFS.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/process/ProcessManager.h"
#include "Core/process/ProcessScheduler.h"
#include "Core/syscall/Syscall_File.h"
#include "Core/syscall/Syscall_Socket.h"
#include "IPC/UnixSocket.h"
#include "Core/timer/Timer.h"
#include "Core/random/Random.h"
#include "Core/sync/Spinlock.h"
#include "MemoryManagement/Memory_Main.h"
#include "mmu/Paging_Main.h"
#include "kernel/config.h"
#include "Core/vfs/VFS.h"

#define PROCFS_BUFFER_CAP 4096u
 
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
} procfs_open_t;

 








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
    if (real != current && !process_is_alive(real)) {
        return -1;
    }
    *suffix_out = (*cursor == '/') ? cursor + 1 : cursor;
    return real;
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

static uint32_t procfs_build_maps(int32_t pid, char *buf, uint32_t cap)
{
    (void)pid;
    uint64_t heap_cursor = process_get_heap_cursor();
    if (heap_cursor < USER_HEAP_BASE) {
        heap_cursor = USER_HEAP_BASE;
    }
    int n = 0;
    n += snprintf(buf + n, cap - (uint32_t)n,
                  "%016llx-%016llx r-xp 00000000 00:00 0 [code]\n",
                  (unsigned long long)USER_CODE_BASE,
                  (unsigned long long)USER_CODE_LIMIT);
    if (heap_cursor > USER_HEAP_BASE) {
        n += snprintf(buf + n, cap - (uint32_t)n,
                      "%016llx-%016llx rw-p 00000000 00:00 0 [heap]\n",
                      (unsigned long long)USER_HEAP_BASE,
                      (unsigned long long)heap_cursor);
    }
    n += snprintf(buf + n, cap - (uint32_t)n,
                  "%016llx-%016llx rw-p 00000000 00:00 0 [stack]\n",
                  (unsigned long long)USER_STACK_BASE,
                  (unsigned long long)USER_STACK_TOP);
    return (uint32_t)n;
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
    uint32_t uid = 0, gid = 0;
    (void)process_get_credentials(pid, &uid, &gid);
    int32_t seen = process_pid_as_seen_by_current(pid);
    int32_t seen_ppid = ppid > 0 ? process_pid_as_seen_by_current(ppid) : 0;
     

    char nspid[32];
    if (seen != pid) {
        snprintf(nspid, sizeof(nspid), "%d\t%d", (int)pid, (int)seen);
    } else {
        snprintf(nspid, sizeof(nspid), "%d", (int)pid);
    }
    return (uint32_t)snprintf(buf, cap,
        "Name:\t%s\n"
        "Umask:\t0022\n"
        "State:\tR (running)\n"
        "Tgid:\t%d\n"
        "Ngid:\t0\n"
        "Pid:\t%d\n"
        "PPid:\t%d\n"
        "TracerPid:\t0\n"
        "Uid:\t%u\t%u\t%u\t%u\n"
        "Gid:\t%u\t%u\t%u\t%u\n"
        "FDSize:\t1024\n"
        "Groups:\t\n"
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
        "VmSwap:\t       0 kB\n"
        "HugetlbPages:\t       0 kB\n"
        "CoreDumping:\t0\n"
        "THP_enabled:\t0\n"
        "Threads:\t%d\n"
        "SigQ:\t0/4096\n"
        "SigPnd:\t0000000000000000\n"
        "ShdPnd:\t0000000000000000\n"
        "SigBlk:\t0000000000000000\n"
        "SigIgn:\t0000000000000000\n"
        "SigCgt:\t0000000000000000\n"
        "CapInh:\t0000000000000000\n"
        "CapPrm:\t000001ffffffffff\n"
        "CapEff:\t000001ffffffffff\n"
        "CapBnd:\t000001ffffffffff\n"
        "CapAmb:\t0000000000000000\n"
        "NoNewPrivs:\t0\n"
        "Seccomp:\t0\n"
        "Seccomp_filters:\t0\n"
        "Speculation_Store_Bypass:\tthread vulnerable\n"
        "SpeculationIndirectBranch:\tconditional enabled\n"
        "Cpus_allowed:\tf\n"
        "Cpus_allowed_list:\t0-3\n"
        "Mems_allowed:\t1\n"
        "Mems_allowed_list:\t0\n"
        "voluntary_ctxt_switches:\t0\n"
        "nonvoluntary_ctxt_switches:\t0\n",
        name, seen, seen, seen_ppid, uid, uid, uid, uid, gid, gid, gid, gid,
        nspid, nspid, nspid, nspid,
        (unsigned long long)vm_kb, (unsigned long long)vm_kb,
        (unsigned long long)rss_kb, (unsigned long long)rss_kb,
        (unsigned long long)rss_kb, (unsigned long long)rss_kb,
        (unsigned long long)text_kb, threads);
}

static uint32_t procfs_build_stat(int32_t pid, char *buf, uint32_t cap)
{
    char name[64];
    procfs_pid_name(pid, name, sizeof(name));
    int32_t ppid = process_get_parent_pid(pid);
    uint64_t ticks = timer_ticks();

     


    process_perf_info_t perf;
    char state = 'S';
    unsigned long long minflt = 0;
    unsigned long long utime = 0;
    if (process_get_perf_info(pid, &perf) == 0) {
        switch (perf.state) {
        case PROCESS_STATE_READY:
        case PROCESS_STATE_RUNNING:
        case PROCESS_STATE_INIT:
            state = 'R';
            break;
        case PROCESS_STATE_ZOMBIE:
            state = 'Z';
            break;
        case PROCESS_STATE_DEAD:
            state = 'X';
            break;
        default:
            state = 'S';
            break;
        }
        minflt = (unsigned long long)perf.page_fault_count;
        utime = (unsigned long long)(perf.runtime_ns / 10000000ull);
    }
    return (uint32_t)snprintf(buf, cap,
        "%d (%s) %c %d %d %d 0 -1 4194304 %llu 0 0 0 %llu 0 0 0 0 0 1 0 %llu "
        "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        process_pid_as_seen_by_current(pid), name, state,
        ppid > 0 ? process_pid_as_seen_by_current(ppid) : 0,
        process_pid_as_seen_by_current(pid),
        process_pid_as_seen_by_current(pid), minflt, utime,
        (unsigned long long)ticks);
}

static uint32_t procfs_build_cmdline(int32_t pid, char *buf, uint32_t cap)
{
    char arg[512];
    if (process_copy_launch_argument_of(pid, arg, sizeof(arg)) < 0 || arg[0] == '\0') {
        strncpy(arg, OS_CONFIG_USERLAND_INIT_PATH, sizeof(arg) - 1u);
        arg[sizeof(arg) - 1u] = '\0';
    }
    uint32_t len = (uint32_t)strlen(arg);
    if (len + 1u > cap) {
        len = cap - 1u;
    }
    memcpy(buf, arg, len);
    buf[len] = '\0';  
    return len + 1u;
}

 



static uint32_t procfs_build_id_map(char *buf, uint32_t cap)
{
    return (uint32_t)snprintf(buf, cap, "%10u %10u %10u\n", 0u, 0u, 4294967295u);
}

static uint32_t procfs_build_setgroups(char *buf, uint32_t cap)
{
    return (uint32_t)snprintf(buf, cap, "allow\n");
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

 


static uint32_t procfs_build_mounts(char *buf, uint32_t cap)
{
    return (uint32_t)snprintf(buf, cap,
        "rootfs / rootfs rw 0 0\n"
        "proc /proc proc rw,nosuid,nodev,noexec 0 0\n"
        "devfs /dev devfs rw,nosuid 0 0\n"
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
        "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"
        "tmpfs /run tmpfs rw,nosuid,nodev 0 0\n"
        "tmpfs /var tmpfs rw,nosuid,nodev 0 0\n");
}

static uint32_t procfs_build_meminfo(char *buf, uint32_t cap)
{
     





    uint64_t total_kb = get_total_memory_pages() * (PAGE_SIZE / 1024u);
    uint64_t free_kb = memory_free_pages() * (PAGE_SIZE / 1024u);
    if (free_kb > total_kb) {
        free_kb = total_kb;
    }
     


    return (uint32_t)snprintf(buf, cap,
        "MemTotal:       %llu kB\n"
        "MemFree:        %llu kB\n"
        "MemAvailable:   %llu kB\n"
        "SwapTotal:      0 kB\n"
        "SwapFree:       0 kB\n",
        (unsigned long long)total_kb,
        (unsigned long long)free_kb,
        (unsigned long long)free_kb);
}

static uint32_t procfs_build_cpuinfo(char *buf, uint32_t cap)
{
    int n = 0;
    n += snprintf(buf + n, cap - (uint32_t)n,
                  "processor\t: 0\n"
                  "vendor_id\t: GenuineIntel\n"
                  "model name\t: ImplusOS Virtual CPU\n"
                  "cpu MHz\t\t: 2000.000\n"
                  "cache size\t: 8192 KB\n"
                  "flags\t\t: fpu sse sse2\n\n");
    return (uint32_t)n;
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
    return (uint32_t)snprintf(buf, cap,
        "Limit                     Soft Limit           Hard Limit           Units\n"
        "Max cpu time              unlimited            unlimited            seconds\n"
        "Max file size             unlimited            unlimited            bytes\n"
        "Max data size             unlimited            unlimited            bytes\n"
        "Max stack size            8388608              unlimited            bytes\n"
        "Max core file size        0                    0                    bytes\n"
        "Max resident set          unlimited            unlimited            bytes\n"
        "Max processes             %-20d %-20d processes\n"
        "Max open files            %-20d %-20d files\n"
        "Max locked memory         unlimited            unlimited            bytes\n"
        "Max address space         unlimited            unlimited            bytes\n"
        "Max file locks            unlimited            unlimited            locks\n"
        "Max pending signals       %-20d %-20d signals\n"
        "Max msgqueue size         819200               819200               bytes\n"
        "Max nice priority         0                    0\n"
        "Max realtime priority     0                    0\n"
        "Max realtime timeout      unlimited            unlimited            us\n",
        (int)process_get_capacity(), (int)process_get_capacity(),
        (int)nofile_cur, (int)nofile_max,
        4096, 4096);
}

typedef struct {
    const char *path;
    const char *value;
} procfs_static_scalar_t;

static const procfs_static_scalar_t g_procfs_static_scalars[] = {
    { "/proc/sys/kernel/threads-max",        "16384\n" },
    { "/proc/sys/kernel/pid_max",            "65536\n" },
    { "/proc/sys/kernel/osrelease",          "6.1.0-implus\n" },
    { "/proc/sys/kernel/ostype",             "Linux\n" },
    { "/proc/sys/kernel/hostname",           "implusos\n" },
    { "/proc/sys/kernel/cap_last_cap",       "40\n" },
    { "/proc/sys/kernel/ngroups_max",        "65536\n" },
    { "/proc/sys/kernel/yama/ptrace_scope",  "0\n" },
    { "/proc/sys/vm/max_map_count",          "1048576\n" },
    { "/proc/sys/vm/overcommit_ratio",       "50\n" },
    { "/proc/sys/vm/mmap_min_addr",          "65536\n" },
    { "/proc/sys/net/core/somaxconn",        "128\n" },
    { "/proc/sys/fs/pipe-max-size",          "1048576\n" },
    { "/proc/sys/fs/file-max",               "65536\n" },
    { "/proc/sys/fs/nr_open",                "1048576\n" },
};

 





static bool procfs_generate(const char *path, char *buf, uint32_t cap,
                            uint32_t *size_out)
{
    const char *suffix = NULL;
    int32_t pid = procfs_resolve_pid(path, &suffix);
     
    if (g_procfs_net_gen != NULL) {
        if (strncmp(path, "/proc/net/", 10) == 0) {
            return g_procfs_net_gen(path + 10, buf, cap, size_out);
        }
        if (pid >= 0 && strncmp(suffix, "net/", 4) == 0) {
            return g_procfs_net_gen(suffix + 4, buf, cap, size_out);
        }
    }
    if (pid >= 0) {
        if (strcmp(suffix, "maps") == 0) {
            *size_out = procfs_build_maps(pid, buf, cap);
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
        if (strcmp(suffix, "oom_score") == 0 ||
            strcmp(suffix, "oom_score_adj") == 0 ||
            strcmp(suffix, "oom_adj") == 0) {
            *size_out = (uint32_t)snprintf(buf, cap, "0\n");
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
            *size_out = procfs_build_id_map(buf, cap);
            return true;
        }
        if (strcmp(suffix, "setgroups") == 0) {
            *size_out = procfs_build_setgroups(buf, cap);
            return true;
        }
        if (strcmp(suffix, "cgroup") == 0) {
            *size_out = (uint32_t)snprintf(buf, cap, "0::/\n");
            return true;
        }
        if (strcmp(suffix, "mounts") == 0 || strcmp(suffix, "mountinfo") == 0) {
            *size_out = procfs_build_mounts(buf, cap);
            return true;
        }
        if (strncmp(suffix, "ns/", 3) == 0) {
             






            const char *type = suffix + 3;
            if (strcmp(type, "user") == 0 || strcmp(type, "pid") == 0 ||
                strcmp(type, "net") == 0 || strcmp(type, "mnt") == 0 ||
                strcmp(type, "ipc") == 0 || strcmp(type, "uts") == 0 ||
                strcmp(type, "cgroup") == 0) {
                *size_out = (uint32_t)snprintf(buf, cap, "%s:[4026531836]\n",
                                               type);
                return true;
            }
            return false;
        }
        if (strncmp(suffix, "fdinfo/", 7) == 0 && suffix[7] >= '0' &&
            suffix[7] <= '9' &&
            strspn(suffix + 7, "0123456789") == strlen(suffix + 7)) {
             

             


            *size_out = (uint32_t)snprintf(buf, cap,
                                           "pos:\t0\nflags:\t02\nmnt_id:\t1\n");
            return true;
        }
        return false;  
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
        *size_out = procfs_build_mounts(buf, cap);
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
    if (strcmp(path, "/proc/sys/vm/overcommit_memory") == 0) {
        *size_out = procfs_build_overcommit_memory(buf, cap);
        return true;
    }
    return false;
}

 

















#define PROCFS_DIR_HANDLE_MAX 16u

enum {
    PROCFS_DIR_ROOT = 1,
    PROCFS_DIR_FD,
    PROCFS_DIR_TASK,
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
    int32_t pid = procfs_resolve_pid(trimmed, &suffix);
    if (pid < 0 || suffix == NULL) {
        return 0u;
    }
    *pid_out = pid;
    if (strcmp(suffix, "fd") == 0 || strcmp(suffix, "fdinfo") == 0) {
        return PROCFS_DIR_FD;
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

static bool procfs_vfs_find_file(const char *path, vfs_file_t *out_file)
{
    const uint32_t cap = strstr(path, "/net/") != NULL ? PROCFS_NET_BUFFER_CAP
                                                     : PROCFS_BUFFER_CAP;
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
    out_file->internal_id = (uint64_t)(uintptr_t)open_entry;
    out_file->size = size;
    out_file->driver_data = open_entry;
    return true;
}

static bool procfs_vfs_read_at(vfs_file_t *file, uint32_t offset,
                               uint8_t *buffer, uint32_t size)
{
    if (file == NULL || file->driver_data == NULL || buffer == NULL) {
        return false;
    }
    procfs_open_t *entry = (procfs_open_t *)file->driver_data;
    if (offset > entry->size || size > entry->size - offset) {
        return false;
    }
    memcpy(buffer, entry->data + offset, size);
    return true;
}

static bool procfs_vfs_read_file(vfs_file_t *file, uint8_t *buffer)
{
    return procfs_vfs_read_at(file, 0, buffer, file != NULL ? file->size : 0u);
}

static bool procfs_vfs_write_file(vfs_file_t *file, const uint8_t *buffer)
{
    (void)file;
    (void)buffer;
    return false;
}

static bool procfs_vfs_write_at(vfs_file_t *file, uint32_t offset,
                                const uint8_t *buffer, uint32_t size)
{
    (void)file;
    (void)offset;
    (void)buffer;
    (void)size;
    return true;  
}

 



static bool procfs_vfs_truncate(vfs_file_t *file, uint32_t new_size)
{
    (void)file;
    (void)new_size;
    return true;
}

static uint32_t procfs_vfs_get_file_size(vfs_file_t *file)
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
        return 0;
    }

    switch (dir->kind) {
        case PROCFS_DIR_ROOT: {
            if (dir->cursor == -1) {
                dir->cursor = 0;
                strncpy(out_entry->name, "self", sizeof(out_entry->name) - 1u);
                out_entry->name[sizeof(out_entry->name) - 1u] = '\0';
                out_entry->is_directory = true;
                return 0;
            }
            int32_t pid = process_next_live_pid(dir->pid);
            if (pid < 0) {
                return -1;
            }
            dir->pid = pid;
            snprintf(out_entry->name, sizeof(out_entry->name), "%d", (int)pid);
            out_entry->is_directory = true;
            return 0;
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
                return -1;
            }
            snprintf(out_entry->name, sizeof(out_entry->name), "%d", (int)fd);
             


            out_entry->is_directory =
                syscall_file_is_dir(procfs_global_fd(dir->pid, fd)) > 0;
            return 0;
        }
        default: {
            int32_t tid = process_next_thread_of(dir->pid, dir->cursor);
            if (tid < 0) {
                return -1;
            }
            dir->cursor = tid;
            snprintf(out_entry->name, sizeof(out_entry->name), "%d", (int)tid);
            out_entry->is_directory = true;
            return 0;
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

static const vfs_driver_t g_procfs_vfs_driver = {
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
    const char *suffix = NULL;
    int32_t pid = procfs_resolve_pid(path, &suffix);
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

int procfs_readlink(const char *path, char *out, uint32_t capacity)
{
    const char *suffix = NULL;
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
        {
             

            extern int unix_socket_fd_in_range(int32_t fd);
            if (unix_socket_fd_in_range(global)) {
                snprintf(out, capacity, "socket:[%d]", (int)global);
                return 0;
            }
        }
        fd = global;
        vfs_file_t vf;
        if (syscall_file_get_file_info(fd, &vf, NULL) == 0) {
             



            snprintf(out, capacity, "anon_inode:[implusos-fd%d]", (int)fd);
            return 0;
        }
        return -1;
    }
}
