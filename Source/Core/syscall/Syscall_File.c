#include <string.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <math.h>
#include <assert.h>

#include "Syscall_File.h"
#include "Poll_Wait.h"
#include "FileLock.h"

#include "kernel/status.h"
#include "Core/vfs/VFS.h"
#include "Core/vfs/DevFS.h"
#include "Core/vfs/ProcFS.h"
#include "Core/vfs/TmpFS.h"
#include "kernel/config.h"
#include "Core/process/ProcessManager.h"
#include "Core/process/ProcessScheduler.h"
#include "Core/sync/Spinlock.h"
#include "Core/timer/Timer.h"
#include "Core/syscall/Syscall_Clock.h"
#include "Core/memory/SharedMemory.h"
#include "IPC/UnixSocket.h"
#include "Debug/serial/Serial.h"

enum {
    FILE_MAX_FD = FILE_MAX_FD_CONFIG,
    FILE_MAX_DIR_HANDLE = FILE_MAX_DIR_HANDLE_CONFIG
};

#define FILE_IO_CHUNK_SIZE   (128U * 1024U)
#define FILE_READ_CACHE_SIZE 4096U
/* Descriptor numbers the table never hands out: the inet and AF_UNIX socket
 * ranges (see OS_CONFIG_FILE_MAX_FD in kernel/config.h). */
#define FILE_FD_HOLE_START 512U
#define FILE_FD_HOLE_END   1024U
#define FILE_READ_DIRECT_THRESHOLD FILE_READ_CACHE_SIZE
#define FILE_SEEK_SET        0
#define FILE_SEEK_CUR        1
#define FILE_SEEK_END        2
#define FILE_O_ACCMODE       0x0003u
#define FILE_O_WRONLY        0x0001u
#define FILE_O_RDWR          0x0002u
#define FILE_O_TRUNC         0x0200u
#define FILE_O_APPEND        0x0400u
#define FILE_O_NONBLOCK      0x0800u
#define FILE_O_CLOEXEC       0x80000u

/* memfd seals (linux/fcntl.h). */
#define FILE_SEAL_SEAL         0x0001u
#define FILE_SEAL_SHRINK       0x0002u
#define FILE_SEAL_GROW         0x0004u
#define FILE_SEAL_WRITE        0x0008u
#define FILE_SEAL_FUTURE_WRITE 0x0010u
#define FILE_SEAL_ALL          0x001Fu
#define FILE_FD_CLOEXEC      0x0001u

/* System-wide pipes, not per-process: every pipe() in the machine takes one
 * slot and gives it back when both ends close.
 *
 * 16 was enough for one GUI process plus a shell, and it is not enough for a
 * browser. Firefox gives each of its processes a GLib main loop (a wakeup pipe
 * apiece), wraps GTK's init pipe in a GIOChannel, and runs Breakpad on top --
 * the parent alone held ten slots, and when a freshly spawned Socket process
 * asked for one it got EMFILE back. That is not an errno its caller can
 * handle: the pipe goes into
 *
 *   MOZ_RELEASE_ASSERT(!NS_FAILED(rv))
 *
 * inside libxul's GTK init, so a full table turned into an assertion in a
 * foreign binary with no way to report it.
 *
 * 256 was then too few for Wine: every Wine thread has two pipes of its own
 * (wineserver's reply to it and its wakeups), so the whole machine could run
 * about 128 Wine threads. The Steam client has ~100 by itself, and once its
 * web helper (Chromium) started its processes, each new thread and process
 * died on "wine client error: pipe: Too many open files" -- the GPU process
 * three times over, and the client shut down. A slot is ~100 bytes; the
 * PIPE_BUF_SIZE buffer comes from the heap only while the pipe exists. The
 * descriptor table (OS_CONFIG_FILE_MAX_FD) is the bound past this: two
 * descriptors a pipe. */
#define PIPE_MAX_COUNT       2048
/* Linux's default pipe capacity. It was 4 KiB, and a blocking write larger
 * than the free space came back short -- legal for a pipe only past
 * PIPE_BUF, but Wine sends every wineserver request with one write() and
 * treats a short one as fatal ("wine client error:24: partial write 4096"),
 * and requests carrying a process's startup environment are well over 4 KiB.
 * The buffer is allocated per pipe (see syscall_pipe_create) rather than
 * kept in BSS. */
#define PIPE_BUF_SIZE        65536u

/* Extra owners of a descriptor slot, beyond `owner_pid`.
 *
 * fd numbers are global in this table, so a forked child cannot be given its
 * own copy at the same number -- yet POSIX requires it to see exactly the same
 * fds. Instead the slot records every process that holds it: fork sets the
 * child's bit, close/exit clears one bit, and the backing object is torn down
 * only when the last owner lets go. Parent and child therefore share the open
 * file description (offset included), which is what POSIX specifies anyway.
 *
 * The bitmap is empty for every descriptor that was never inherited, so the
 * behaviour of everything that does not fork is bit-for-bit unchanged. */
#define FD_OWNER_WORDS ((OS_CONFIG_PROCESS_MAX_COUNT + 63) / 64)

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    int32_t open_index;
    uint32_t status_flags;
    uint32_t descriptor_flags;
    /* SCM_RIGHTS messages that carry this slot and have not been received
     * yet (syscall_file_pass_hold()). While any are queued the slot outlives
     * its last owner, with owner_pid -1 meaning "held by no process". */
    uint32_t inflight;
    uint64_t extra_owners[FD_OWNER_WORDS];
} kernel_file_t;

typedef struct {
    uint8_t used;
    uint8_t writable;
    vfs_file_t file;
    uint32_t offset;
    uint32_t refcount;
    uint8_t cache_valid;
    uint32_t cache_generation; /* vfs_content_generation() when it was read */
    uint32_t cache_offset;
    uint32_t cache_size;
    /* Serialises offset, read cache and write-extension of one open file.
     * Threads of a process share the description, and Chromium does pread/
     * pwrite on one fd from several threads at once (disk cache, parkable-
     * image store); unserialised, one thread's refill of cache_data ran under
     * another's memcpy out of it. Never held across anything that blocks. */
    spinlock_t io_lock;
    /* FILE_READ_CACHE_SIZE bytes, allocated on the first cached read and
     * freed with the open file: most descriptors (shared memory, sockets'
     * backing files, devices) never read through it, and 4 KiB inline in
     * every slot of the enlarged table would be 8 MiB of kernel image. */
    uint8_t *cache_data;
} kernel_open_file_t;

#define FILE_DIR_PATH_MAX 256u

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    int32_t vfs_handle;
    /* The directory this handle was opened on. Kept so the Linux compat layer
     * can resolve a relative path against a real dirfd -- openat/unlinkat/
     * fstatat with anything other than AT_FDCWD had to answer ENOTSUP without
     * it, which is how base::DeleteFile's directory walk failed in Chromium. */
    char path[FILE_DIR_PATH_MAX];
    /* One entry read from the VFS and handed back unconsumed
     * (syscall_file_unget_dir_dirent): getdents64 reads an entry before it
     * knows whether it fits the caller's buffer, and must not lose it. */
    uint8_t has_pending;
    vfs_dirent_t pending;
} kernel_dir_t;

typedef struct {
    uint8_t  in_use;
    uint8_t *data;       /* PIPE_BUF_SIZE bytes, heap */
    uint32_t read_pos;
    uint32_t write_pos;
    uint32_t count;
    uint16_t reader_count;
    uint16_t writer_count;
    spinlock_t lock;
    /* Threads blocked in read() (rchan) or write() (wchan) on this pipe:
     * only this pipe's writes and drains wake them, not every event in the
     * system (Poll_Wait.h). */
    poll_wait_chan_t rchan;
    poll_wait_chan_t wchan;
    /* Writes so far: edge-triggered epoll's arrival counter for the read end
     * (syscall_file_ready_seq()). */
    uint32_t write_seq;
} kernel_pipe_t;

enum {
    FILE_USED_FILE     = 1,
    FILE_USED_PIPE_R   = 2,
    FILE_USED_PIPE_W   = 3,
    FILE_USED_DIR      = 4,
    FILE_USED_TIMERFD  = 5,
    FILE_USED_MEMFD    = 6,
    FILE_USED_SIGNALFD = 7,
};

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    uint64_t next_deadline_ms;
    uint64_t interval_ms;
    /* Armed separately from interval_ms: a one-shot timer (it_interval == 0)
     * is armed but never repeats. Using `interval_ms != 0` as the armed flag
     * -- as this file originally did -- meant a one-shot timer was never
     * readable and its read() always reported EAGAIN, which is not a corner
     * case: it is how Chromium (and anything else driving delayed work off a
     * timerfd) arms every single timer. Cleared when a one-shot expires. */
    uint8_t armed;
    /* Counts CLOCK_REALTIME: only matters for an absolute deadline. */
    uint8_t realtime;
} kernel_timerfd_t;

typedef struct {
    uint8_t used;
    uint8_t *data;         /* legacy heap backing (only if shm_handle < 0) */
    uint32_t size;
    uint32_t capacity;
    uint32_t offset;
    /* When >= 0 the memfd is backed by a cross-process shared-memory object
     * (Kernel/Core/memory/SharedMemory.c) instead of `data`. This is what
     * makes mmap(MAP_SHARED) coherent between processes and lets the fd be
     * handed to another process via SCM_RIGHTS - the path Wayland's wl_shm
     * needs. Promoted on the first non-zero ftruncate(). The object holds
     * one shared_memory reference for as long as any descriptor names it
     * (released when the last one closes). */
    int32_t shm_handle;
    /* F_ADD_SEALS state (F_SEAL_SEAL/SHRINK/GROW/WRITE/FUTURE_WRITE). Chromium
     * seals every shared-memory region right after ftruncate() and treats a
     * failure as "this kernel has no usable memfd", falling back to a temp
     * file. Only SEAL_SEAL and SHRINK/GROW are enforced here; the WRITE seals
     * are recorded and reported so callers see what they set. */
    uint32_t seals;
    /* Descriptors currently naming this object. One memfd is one Linux
     * inode: memfd_create(), a /proc/self/fd read-only reopen of it and any
     * dup all share size, seals and the shm promotion, so the state lives
     * here rather than being copied per descriptor. */
    uint32_t refs;
} kernel_memfd_t;

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    uint64_t mask;
} kernel_signalfd_t;

/* Which of fds 0/1/2 a process has explicitly close()d, one bit each.
 *
 * This table has no entries for the standard descriptors: an unallocated 0/1/2
 * means "the console" (write() falls back to the serial port), which is what
 * every process starts with. That convention collides with POSIX in exactly
 * one place, and it is the place a terminal emulator lives in: the child of a
 * fork does
 *
 *     for (i = 0; i <= 2; i++) { close(i); dup(ttyfd); }
 *
 * to put the tty on its stdin/stdout/stderr, and that only works because dup()
 * returns the LOWEST free descriptor. Allocating from 3 unconditionally handed
 * the child fds 3,4,5 instead and left its stdio pointing at the console, so
 * the shell xterm started wrote its prompt to the serial port and read EOF
 * immediately (see Docs/Others/TODO_Terminal_xterm.md).
 *
 * Handing out 0/1/2 to any dup() would be worse -- every process has them
 * "free" by that test. So a standard descriptor becomes allocatable only for
 * the process that closed it, which is precisely the POSIX rule. Inherited
 * across fork and exec (close-on-exec is about open descriptors, not closed
 * ones), cleared when the process exits or the descriptor is bound again. */
static uint8_t g_std_closed[OS_CONFIG_PROCESS_MAX_COUNT];

static kernel_file_t g_files[FILE_MAX_FD];
static kernel_open_file_t g_open_files[FILE_MAX_FD];
static kernel_dir_t g_dirs[FILE_MAX_DIR_HANDLE];
/* g_dirs[].used: a native directory handle (opendir syscall) belongs to the
 * process that opened it and goes when that process exits. A handle behind a
 * directory *descriptor* (open(dir), O_DIRECTORY) lives exactly as long as
 * the descriptor, which fork() shares between processes and
 * release_fd_locked() frees with the last owner. Sweeping those by creator
 * pid closed them under a forked child: wineserver daemonizes, its parent
 * exits, and the daemon's fchdir(config_dir_fd) failed with EBADF. */
#define DIR_USED_BY_HANDLE 1u
#define DIR_USED_BY_FD     2u
static kernel_pipe_t g_pipes[PIPE_MAX_COUNT];
static kernel_timerfd_t g_timerfds[FILE_MAX_FD];
static kernel_memfd_t *g_memfds[FILE_MAX_FD];
static kernel_signalfd_t g_signalfds[FILE_MAX_FD];

/* A fresh memfd object: one Linux inode's worth of state, owned jointly by
 * every descriptor that names it. Allocating outside the file-table lock
 * (the callers are in irq-disabled sections) and failing cleanly when the
 * heap cannot give us one. */
static kernel_memfd_t *memfd_new(void)
{
    kernel_memfd_t *m = (kernel_memfd_t *)malloc(sizeof(*m));
    if (m == NULL) {
        return NULL;
    }
    memset(m, 0, sizeof(*m));
    m->used = 1u;
    m->shm_handle = -1;
    m->refs = 1u;
    return m;
}

/* Bind `m` to another descriptor (dup, /proc/self/fd reopen). Returns it, so
 * a caller can write `g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);`. */
static kernel_memfd_t *memfd_alias(kernel_memfd_t *m)
{
    if (m != NULL) {
        ++m->refs;
    }
    return m;
}

/* Drop one descriptor's claim. The object -- and with it the heap buffer or
 * the shared-memory reference, whichever backs it -- goes away with the last
 * descriptor that names it, which is what makes a promotion survive every
 * alias taken around it. */
static void memfd_release_obj(kernel_memfd_t *m)
{
    if (m == NULL) {
        return;
    }
    if (m->refs > 0u) {
        --m->refs;
    }
    if (m->refs != 0u) {
        return;
    }
    if (m->shm_handle >= 0) {
        (void)shared_memory_release(m->shm_handle);
    } else if (m->data != NULL) {
        free(m->data);
    }
    free(m);
}
static spinlock_t g_file_table_lock;
static spinlock_t g_dir_table_lock;

static kernel_pipe_t *find_pipe_for_fd(int32_t fd, int *is_read_end);
static void release_fd_locked(int32_t fd);
static int  fd_extra_owner_test(const kernel_file_t *f, int32_t pid);
static void fd_extra_owner_clear(kernel_file_t *f, int32_t pid);
static int  fd_promote_owner_locked(kernel_file_t *f);
static int64_t syscall_pipe_read(int32_t fd, uint8_t *buffer, uint64_t len);
static int64_t syscall_pipe_write(int32_t fd, const uint8_t *buffer, uint64_t len);

/* Same monotonic base as Syscall_Clock.c's CLOCK_MONOTONIC, so a timerfd
 * armed with TFD_TIMER_ABSTIME from a clock_gettime() reading fires when the
 * caller meant it to. */
static uint64_t timer_ms_now(void)
{
    return timer_monotonic_ns() / 1000000ULL;
}

__attribute__((unused))
static uint32_t count_used_file_slots(void)
{
    uint32_t used = 0;
    for (int32_t fd = 0; fd < FILE_MAX_FD; ++fd) {
        if (g_files[fd].used != 0) {
            ++used;
        }
    }
    return used;
}

__attribute__((unused))
static uint32_t count_used_dir_slots(void)
{
    uint32_t used = 0;
    for (int32_t i = 0; i < FILE_MAX_DIR_HANDLE; ++i) {
        if (g_dirs[i].used != 0) {
            ++used;
        }
    }
    return used;
}

static void open_file_cache_invalidate(kernel_open_file_t *file)
{
    if (file == NULL) {
        return;
    }

    file->cache_valid = 0;
    file->cache_offset = 0;
    file->cache_size = 0;
}

/* An open file's size is a copy taken at open(); another descriptor of the
 * same file may have changed it since. Bring the copy up to date before it is
 * used as the file's size. (On FAT32 it stayed what it was at open(): a
 * process that had a file open while another one extended it saw it end where
 * it used to.) */
static void open_file_sync_size(kernel_open_file_t *file)
{
    if (file == NULL || file->file.fs_driver == NULL) {
        return;
    }
    uint32_t now;
    if (file->file.fs_driver->media_kind == VFS_MEDIA_KIND_DISK &&
        file->file.fs_driver->get_file_size != NULL) {
        now = vfs_get_file_size(&file->file);
    } else if (!tmpfs_file_size_now(&file->file, &now)) {
        return;
    }
    if (now != file->file.size) {
        file->file.size = now;
        open_file_cache_invalidate(file);
    }
}

static int open_file_cache_refill(kernel_open_file_t *file, uint32_t offset)
{
    if (file == NULL) {
        return 0;
    }

    if (offset >= file->file.size) {
        open_file_cache_invalidate(file);
        return 1;
    }

    uint32_t remaining = file->file.size - offset;
    uint32_t to_cache = remaining;
    if (to_cache > FILE_READ_CACHE_SIZE) {
        to_cache = FILE_READ_CACHE_SIZE;
    }

    if (file->cache_data == NULL) {
        file->cache_data = malloc(FILE_READ_CACHE_SIZE);
        if (file->cache_data == NULL) {
            open_file_cache_invalidate(file);
            return 0;
        }
    }
    if (!vfs_read_at(&file->file, offset, file->cache_data, to_cache)) {
        open_file_cache_invalidate(file);
        return 0;
    }

    file->cache_valid = 1;
    file->cache_offset = offset;
    file->cache_size = to_cache;
    return 1;
}

static int std_fd_is_closed_by(int32_t fd, int32_t pid)
{
    if (fd < 0 || fd > 2 || pid < 0 || pid >= OS_CONFIG_PROCESS_MAX_COUNT) {
        return 0;
    }
    return (g_std_closed[pid] & (uint8_t)(1u << (uint32_t)fd)) != 0u;
}

static void std_fd_mark_closed(int32_t fd, int32_t pid)
{
    if (fd >= 0 && fd <= 2 && pid >= 0 && pid < OS_CONFIG_PROCESS_MAX_COUNT) {
        g_std_closed[pid] |= (uint8_t)(1u << (uint32_t)fd);
    }
}

static void std_fd_mark_open(int32_t fd, int32_t pid)
{
    if (fd >= 0 && fd <= 2 && pid >= 0 && pid < OS_CONFIG_PROCESS_MAX_COUNT) {
        g_std_closed[pid] &= (uint8_t)~(1u << (uint32_t)fd);
    }
}

/* Whether `pid` may hold number `fd` of this table. The socket ranges (inet
 * 512.., AF_UNIX 768..1023) sit inside its numeric span and are never files:
 * close() routes a number in there to the socket. (A memfd numbered like a
 * socket was once a second name for it, and closing it tore Chromium's X
 * connection down.) Past them only Linux-ABI processes: they see per-process
 * numbers (Linux_FdTable.c), whereas native programs see these global ones
 * and the POSIX layer indexes 1024-entry tables by them. */
static int fd_in_unix_hole_for(int32_t pid, int32_t fd)
{
    if (fd >= (int32_t)FILE_FD_HOLE_START && fd < (int32_t)FILE_FD_HOLE_END) {
        return 1;
    }
    if (fd >= (int32_t)FILE_FD_HOLE_END) {
        return !(pid == process_get_current_pid() &&
                 PROCESS_ABI_IS_LINUX(process_get_current_abi_mode()));
    }
    return 0;
}

static int fd_in_unix_hole(int32_t fd)
{
    return fd_in_unix_hole_for(process_get_current_pid(), fd);
}

static kernel_open_file_t *fd_open_file(int32_t fd);

/* The table is system-wide, so "Too many open files" in one process is
 * usually another process's doing. Say who holds the slots: the three
 * biggest holders (main owner; a slot shared by fork or SCM_RIGHTS counts
 * once, for its main owner), and the slots no process holds but a queued
 * AF_UNIX message still carries. Rate-limited -- a full table fails every
 * allocation until something closes. Caller holds g_file_table_lock. */
static void report_table_full_locked(int high_range)
{
    static uint32_t failures;
    if (failures++ % 512u != 0u) {
        return;
    }
    static uint16_t per_owner[OS_CONFIG_PROCESS_MAX_COUNT];
    memset(per_owner, 0, sizeof(per_owner));
    uint32_t used = 0, orphaned = 0, inflight = 0;
    for (int32_t fd = 0; fd < FILE_MAX_FD; ++fd) {
        if (g_files[fd].used == 0) {
            continue;
        }
        ++used;
        inflight += g_files[fd].inflight;
        int32_t o = g_files[fd].owner_pid;
        if (o < 0) {
            ++orphaned;
        } else if (o < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT) {
            ++per_owner[o];
        }
    }
    int32_t top[3] = {-1, -1, -1};
    for (int32_t p = 0; p < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT; ++p) {
        if (per_owner[p] == 0u) continue;
        for (int k = 0; k < 3; ++k) {
            if (top[k] < 0 || per_owner[p] > per_owner[top[k]]) {
                for (int m = 2; m > k; --m) top[m] = top[m - 1];
                top[k] = p;
                break;
            }
        }
    }
    char line[220];
    snprintf(line, sizeof(line),
             "[OS] [FILE] descriptor table full for %s programs (%u failures): %u used, "
             "%u held only by "
             "queued messages, %u in flight; top owners pid %d:%u pid %d:%u pid %d:%u\n",
             high_range ? "Linux" : "native", failures, used, orphaned, inflight,
             top[0], top[0] >= 0 ? per_owner[top[0]] : 0u,
             top[1], top[1] >= 0 ? per_owner[top[1]] : 0u,
             top[2], top[2] >= 0 ? per_owner[top[2]] : 0u);
    serial_write_string(line);
}

/* The one place that picks a free number of this table, at or above
 * `minimum`, for the calling process `pid`. Returns -1 when there is none.
 * Caller holds g_file_table_lock.
 *
 * A Linux-ABI process gets one past the socket ranges, always: it never sees
 * the number, and the low ones are all that native programs can use. They
 * used to share the low ones, lowest first, until those ran out. The Steam
 * client alone holds about 1800 descriptors, and with it open no native
 * program could open a file any more -- the desktop started nothing.
 *
 * A native process gets a low one. 0..2 only if it closed that standard
 * descriptor itself (see g_std_closed); they are the console otherwise. */
static int32_t allocate_fd_locked(int32_t minimum, int32_t pid)
{
    const int high = FILE_MAX_FD > (int32_t)FILE_FD_HOLE_END &&
                     !fd_in_unix_hole_for(pid, (int32_t)FILE_FD_HOLE_END);
    int32_t fd = minimum < 0 ? 0 : minimum;
    if (high && fd < (int32_t)FILE_FD_HOLE_END) {
        fd = (int32_t)FILE_FD_HOLE_END;
    }
    for (; fd < FILE_MAX_FD; ++fd) {
        if (g_files[fd].used != 0 || fd_in_unix_hole_for(pid, fd)) {
            continue;
        }
        if (fd <= 2 && !std_fd_is_closed_by(fd, pid)) {
            continue;
        }
        return fd;
    }
    report_table_full_locked(high);
    return -1;
}

static kernel_open_file_t *fd_open_file(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1) {
        return NULL;
    }

    int32_t open_index = g_files[fd].open_index;
    if (open_index < 0 || open_index >= FILE_MAX_FD ||
        g_open_files[open_index].used == 0) {
        return NULL;
    }

    return &g_open_files[open_index];
}

static int32_t allocate_open_file_locked(void)
{
    for (int32_t i = 0; i < FILE_MAX_FD; ++i) {
        if (g_open_files[i].used == 0) {
            return i;
        }
    }
    return -1;
}

/* One reference to an open file description less; the last one closes it. */
static void put_open_file_locked(int32_t open_index)
{
    kernel_open_file_t *open_file = &g_open_files[open_index];
    if (open_file->refcount > 0) {
        --open_file->refcount;
    }
    if (open_file->refcount != 0) {
        return;
    }
    file_lock_forget_description(open_index);
    vfs_close_file(&open_file->file);
    free(open_file->cache_data);
    memset(open_file, 0, sizeof(*open_file));
}

/* POSIX: a process that closes any descriptor of a file loses its record
 * locks on that file, whichever descriptor they were taken through. */
static void drop_record_locks_locked(int32_t fd, int32_t pid)
{
    const kernel_open_file_t *open_file = fd_open_file(fd);
    if (open_file != NULL && file_lock_any()) {
        file_lock_forget_file(open_file->file.fs_driver,
                              open_file->file.internal_id, pid);
    }
}

void syscall_file_drop_record_locks(int32_t fd)
{
    if (!file_lock_any()) {
        return;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    drop_record_locks_locked(fd, process_get_current_pid());
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
}

/* Drop one owner's claim on `fd`. The backing object is released only when
 * nobody else holds the slot -- after fork both parent and child own it, and
 * either closing must not pull it out from under the other. */
static void release_fd_locked_for(int32_t fd, int32_t pid)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0) {
        return;
    }
    drop_record_locks_locked(fd, pid);
    if (g_files[fd].owner_pid == pid) {
        if (fd_promote_owner_locked(&g_files[fd])) {
            return; /* another process still holds this descriptor */
        }
    } else if (fd_extra_owner_test(&g_files[fd], pid)) {
        fd_extra_owner_clear(&g_files[fd], pid);
        return;
    }
    if (g_files[fd].inflight != 0u) {
        /* The last process let go, but a message on an AF_UNIX socket still
         * carries it: the receiver becomes its owner. */
        g_files[fd].owner_pid = -1;
        return;
    }
    release_fd_locked(fd);
}

static void release_fd_locked(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0) {
        return;
    }

    if (g_files[fd].used == 1) {
        int32_t open_index = g_files[fd].open_index;
        if (open_index >= 0 && open_index < FILE_MAX_FD &&
            g_open_files[open_index].used != 0) {
            put_open_file_locked(open_index);
        }
    } else if (g_files[fd].used == 2 || g_files[fd].used == 3) {
        int32_t pipe_index = g_files[fd].open_index;
        if (pipe_index >= 0 && pipe_index < PIPE_MAX_COUNT &&
            g_pipes[pipe_index].in_use != 0u) {
            kernel_pipe_t *pipe = &g_pipes[pipe_index];
            if (g_files[fd].used == 2 && pipe->reader_count > 0u) {
                --pipe->reader_count;
            } else if (g_files[fd].used == 3 && pipe->writer_count > 0u) {
                --pipe->writer_count;
            }
            if (pipe->reader_count == 0u && pipe->writer_count == 0u) {
                free(pipe->data);
                memset(pipe, 0, sizeof(*pipe));
            }
        }
    } else if (g_files[fd].used == 4) {
        int32_t dir_index = g_files[fd].open_index;
        if (dir_index >= 0 && dir_index < FILE_MAX_DIR_HANDLE &&
            g_dirs[dir_index].used != 0u) {
            (void)vfs_closedir(g_dirs[dir_index].vfs_handle);
            memset(&g_dirs[dir_index], 0, sizeof(g_dirs[dir_index]));
        }
    } else if (g_files[fd].used == 5) {
        memset(&g_timerfds[fd], 0, sizeof(g_timerfds[fd]));
    } else if (g_files[fd].used == 6) {
        memfd_release_obj(g_memfds[fd]);
        g_memfds[fd] = NULL;
    } else if (g_files[fd].used == 7) {
        memset(&g_signalfds[fd], 0, sizeof(g_signalfds[fd]));
    }

    memset(&g_files[fd], 0, sizeof(g_files[fd]));
    g_files[fd].open_index = -1;
}

static int fd_extra_owner_test(const kernel_file_t *f, int32_t pid)
{
    if (pid < 0 || pid >= OS_CONFIG_PROCESS_MAX_COUNT) return 0;
    return (f->extra_owners[pid >> 6] >> (pid & 63)) & 1u ? 1 : 0;
}

static void fd_extra_owner_set(kernel_file_t *f, int32_t pid)
{
    if (pid < 0 || pid >= OS_CONFIG_PROCESS_MAX_COUNT) return;
    f->extra_owners[pid >> 6] |= (1ULL << (pid & 63));
}

static void fd_extra_owner_clear(kernel_file_t *f, int32_t pid)
{
    if (pid < 0 || pid >= OS_CONFIG_PROCESS_MAX_COUNT) return;
    f->extra_owners[pid >> 6] &= ~(1ULL << (pid & 63));
}

/* Hands `owner_pid` over to one of the extra owners, clearing that bit.
 * Returns 1 if a successor was found, 0 if this was the last owner. */
static int fd_promote_owner_locked(kernel_file_t *f)
{
    for (int32_t pid = 0; pid < OS_CONFIG_PROCESS_MAX_COUNT; ++pid) {
        if (fd_extra_owner_test(f, pid)) {
            fd_extra_owner_clear(f, pid);
            f->owner_pid = pid;
            return 1;
        }
    }
    return 0;
}

static int fd_is_owned_by_current_process(int32_t fd)
{
    int32_t current_pid = process_get_current_pid();
    if (current_pid < 0) {
        return 0;
    }
    return (g_files[fd].owner_pid == current_pid) ||
           fd_extra_owner_test(&g_files[fd], current_pid);
}

static int dir_is_owned_by_current_process(int32_t dir_handle)
{
    int32_t current_pid = process_get_current_pid();
    if (current_pid < 0) {
        return 0;
    }
    return (g_dirs[dir_handle].owner_pid == current_pid);
}

void syscall_file_init(void)
{
    spinlock_init(&g_file_table_lock);
    spinlock_init(&g_dir_table_lock);
    memset(g_files, 0, sizeof(g_files));
    memset(g_open_files, 0, sizeof(g_open_files));
    memset(g_dirs, 0, sizeof(g_dirs));
    memset(g_pipes, 0, sizeof(g_pipes));
    for (int32_t fd = 0; fd < FILE_MAX_FD; ++fd) {
        g_files[fd].open_index = -1;
    }
}

/*
 * Reopen a descriptor this process already holds under a fresh fd, which is
 * what open() on /proc/self/fd/<n> means on Linux.
 *
 * Chromium's shared memory needs exactly this and nothing else works: a region
 * is a memfd, created O_RDWR, and the read-only half of a
 * ReadOnlySharedMemoryRegion is open("/proc/self/fd/<n>", O_RDONLY|O_CLOEXEC)
 * on that same memfd (base::subtle::CreateAnonymousRegion). The two fds have
 * to name one object -- a copy would leave the reader looking at a snapshot --
 * and PlatformSharedMemoryRegion::TakeOrFail() then checks the reopened one
 * with fcntl(F_GETFL) and CHECK-fails the browser if it does not read back as
 * O_RDONLY. So: alias the same object, record the caller's access mode.
 *
 * Unlike Linux this shares the open file description with the source fd rather
 * than making a new one, so the two fds share a file offset. That is invisible
 * for the memfd case (mapping goes through the shm handle, not the offset) and
 * keeps the single owner of the underlying vfs_file_t, so there is no
 * double-close to get wrong. `writable` also stays as the description has it:
 * a read-only reopen is reported as read-only but not enforced on write().
 */
int32_t syscall_file_reopen_fd(int32_t oldfd, uint64_t flags)
{
    if (oldfd < 0 || oldfd >= FILE_MAX_FD) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);

    if (g_files[oldfd].used == 0 || g_files[oldfd].used == FILE_USED_DIR ||
        !fd_is_owned_by_current_process(oldfd)) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_NOT_FOUND;
    }

    kernel_open_file_t *open_file = NULL;
    if (g_files[oldfd].used == FILE_USED_FILE) {
        open_file = fd_open_file(oldfd);
        if (open_file == NULL) {
            spinlock_unlock(&g_file_table_lock);
            irq_restore(irq_flags);
            return (int32_t)OS_STATUS_NOT_FOUND;
        }
    }

    int32_t self_pid = process_get_current_pid();
    int32_t newfd = allocate_fd_locked(0, self_pid);
    if (newfd < 0) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    memcpy(&g_files[newfd], &g_files[oldfd], sizeof(g_files[newfd]));
    g_files[newfd].inflight = 0u; /* the queued messages name oldfd */
    g_files[newfd].owner_pid = self_pid;
    memset(g_files[newfd].extra_owners, 0, sizeof(g_files[newfd].extra_owners));
    /* A reopen is an open(): the caller's flags decide the access mode and
     * whether the descriptor is close-on-exec, not the source fd's. */
    g_files[newfd].status_flags = (uint32_t)flags;
    g_files[newfd].descriptor_flags =
        ((flags & FILE_O_CLOEXEC) != 0u) ? FILE_FD_CLOEXEC : 0u;
    std_fd_mark_open(newfd, self_pid);

    if (g_files[newfd].used == FILE_USED_TIMERFD) {
        g_timerfds[newfd] = g_timerfds[oldfd];
    } else if (g_files[newfd].used == FILE_USED_MEMFD) {
        /* Same object, not a copy of it: a reopen taken before the first
         * ftruncate must still see the promotion afterwards (this is the
         * read-only half of Firefox's SharedStringMap, which is frozen
         * before it is sized -- on Linux all of these are one inode). */
        g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);
    } else if (g_files[newfd].used == FILE_USED_SIGNALFD) {
        g_signalfds[newfd] = g_signalfds[oldfd];
    }

    if (open_file != NULL) {
        open_file->refcount++;
    } else {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            if (g_files[newfd].used == FILE_USED_PIPE_R) ++pipe->reader_count;
            else ++pipe->writer_count;
        }
    }

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return newfd;
}

int32_t syscall_file_open(const char *path, uint64_t flags)
{
    vfs_file_t file;
    int32_t current_pid = process_get_current_pid();

    if (path == NULL || path[0] == '\0' || current_pid < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    /* /proc/self/fd/<n> is a descriptor, not a file: reopen rather than read.
     * Ahead of the VFS lookup because procfs generates its files at open()
     * time and has no content to generate for one of these. */
    {
        int32_t procfs_fd = procfs_parse_fd_path(path);
        if (procfs_fd >= 0) {
            return syscall_file_reopen_fd(procfs_fd, flags);
        }
    }

    if (!vfs_find_file(path, &file)) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    /* Deliberately before the table lock: a driver's open hook may allocate
     * (a pty pair does) and must not run with interrupts off. Everything that
     * fails after this point has to vfs_close_file() to unwind it. */
    if (!vfs_open_file(&file, flags)) {
        return (int32_t)OS_STATUS_IO_ERROR;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    /* fd 0/1/2 are console fds unless this process closed them; see
     * g_std_closed. Everything else allocates from 3 as before. */
    {
        int32_t fd = allocate_fd_locked(0, current_pid);
        if (fd >= 0) {
            int32_t open_index = allocate_open_file_locked();
            if (open_index < 0) {
                spinlock_unlock(&g_file_table_lock);
                irq_restore(irq_flags);
                (void)vfs_close_file(&file);
                return (int32_t)OS_STATUS_LIMIT_REACHED;
            }

            memset(&g_open_files[open_index], 0, sizeof(g_open_files[open_index]));
            g_open_files[open_index].used = 1;
            uint32_t access_mode = (uint32_t)flags & FILE_O_ACCMODE;
            g_open_files[open_index].writable =
                (access_mode == FILE_O_WRONLY || access_mode == FILE_O_RDWR) ? 1u : 0u;
            g_open_files[open_index].file = file;
            g_open_files[open_index].offset = 0;
            g_open_files[open_index].refcount = 1;
            open_file_cache_invalidate(&g_open_files[open_index]);

            g_files[fd].used = 1;
            g_files[fd].owner_pid = current_pid;
            g_files[fd].open_index = open_index;
            g_files[fd].status_flags = (uint32_t)flags;
            std_fd_mark_open(fd, current_pid);
            int do_truncate = ((flags & FILE_O_TRUNC) != 0u &&
                               g_open_files[open_index].writable != 0u &&
                               g_open_files[open_index].file.size != 0u);
            spinlock_unlock(&g_file_table_lock);
            irq_restore(irq_flags);
            /* O_TRUNC was accepted and then ignored, so fopen(path, "w") over
             * an existing file kept whatever the old contents were past the
             * end of the new ones. Xorg retries its keymap compile, and the
             * second xkbcomp run rewriting /var/lib/xkb/server-0.xkm left the
             * longer first attempt's tail glued on -- an .xkm the server then
             * could not load. Done outside the table lock: vfs_truncate() can
             * reach a filesystem driver that blocks. */
            if (do_truncate) {
                (void)syscall_file_truncate(fd, 0u);
            }
            return fd;
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    (void)vfs_close_file(&file);
    return (int32_t)OS_STATUS_LIMIT_REACHED;
}

int32_t syscall_file_creat_ex(const char *path, uint64_t flags)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (!vfs_creat(path)) {
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    /* Open with the flags the caller asked for, not a hardcoded O_WRONLY.
     * open(path, O_RDWR|O_CREAT) that happened to create the file used to come
     * back reporting O_WRONLY, and Chromium CHECK-fails the browser over
     * exactly that: PlatformSharedMemoryRegion::TakeOrFail() reads the access
     * mode back with fcntl(F_GETFL) and requires O_RDWR on a writable shared
     * memory region. */
    return syscall_file_open(path, flags);
}

/* open(O_CREAT|O_EXCL): create `path` only if nothing is there, then open
 * it. The check and the creation are one step (vfs_creat_excl()); separately
 * they let two processes both "create" the file -- Xorg's temp lock file,
 * whose loser then wrote its pid over the winner's. */
int32_t syscall_file_creat_excl(const char *path, uint64_t flags)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t rc = vfs_creat_excl(path, NULL, 0u);
    if (rc == -17) {
        return (int32_t)OS_STATUS_ALREADY_EXISTS;
    }
    if (rc < 0) {
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    return syscall_file_open(path, flags);
}

int32_t syscall_file_creat(const char *path)
{
    /* POSIX creat(): open(path, O_WRONLY|O_CREAT|O_TRUNC). */
    return syscall_file_creat_ex(path, 1ULL);
}

/* Install a driver-supplied vfs_file_t as a descriptor: syscall_file_open()
 * without the lookup. Used for objects that have no path -- a PRIME dma-buf
 * fd is one, and routing it through open() would mean inventing a /dev node
 * that anybody could open and steal another process's buffer out of.
 *
 * Deliberately does NOT call the open_file hook: the caller has already built
 * the node up (there is nothing to set up -- the prime table entry exists
 * before this is called), and running DevFS's open switch on a kind that is
 * not in the node table would only confuse it. close_file() runs as usual,
 * once, from release_fd_locked_for(). */
int32_t syscall_file_install_dev(const vfs_file_t *file)
{
    int32_t current_pid = process_get_current_pid();
    if (file == NULL || file->fs_driver == NULL || current_pid < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);

    int32_t fd = allocate_fd_locked(0, current_pid);
    if (fd < 0) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    int32_t open_index = allocate_open_file_locked();
    if (open_index < 0) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    memset(&g_open_files[open_index], 0, sizeof(g_open_files[open_index]));
    g_open_files[open_index].used = 1;
    g_open_files[open_index].writable = 1u;
    g_open_files[open_index].file = *file;
    g_open_files[open_index].offset = 0;
    g_open_files[open_index].refcount = 1;
    open_file_cache_invalidate(&g_open_files[open_index]);

    g_files[fd].used = 1;
    g_files[fd].owner_pid = current_pid;
    g_files[fd].open_index = open_index;
    g_files[fd].status_flags = FILE_O_RDWR;
    std_fd_mark_open(fd, current_pid);

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return fd;
}

/* Regular-file read at `position` through the open file's read cache.
 * Caller holds file->io_lock. *end_out receives the position after the read. */
static int64_t open_file_read_at_locked(kernel_open_file_t *file,
                                        uint32_t position, uint8_t *buffer,
                                        uint64_t len, uint32_t *end_out)
{
    *end_out = position;
    uint32_t live_size;
    if (tmpfs_file_size_now(&file->file, &live_size)) {
        /* tmpfs: the contents are memory already, and another descriptor of
         * the file can rewrite them at any time -- a cached copy here would
         * go stale without notice. Read the file itself, to its size now. */
        file->file.size = live_size;
        open_file_cache_invalidate(file);
        if (position >= live_size) {
            return 0;
        }
        uint64_t to_read = (uint64_t)live_size - (uint64_t)position;
        if (len < to_read) {
            to_read = len;
        }
        if (to_read < FILE_READ_DIRECT_THRESHOLD) {
            /* Through the cache buffer, as before: the caller's memory is
             * touched outside the filesystem's lock. Kept only for this read. */
            if (file->cache_data == NULL) {
                file->cache_data = malloc(FILE_READ_CACHE_SIZE);
                if (file->cache_data == NULL) {
                    return (int64_t)OS_STATUS_LIMIT_REACHED;
                }
            }
            if (!vfs_read_at(&file->file, position, file->cache_data,
                             (uint32_t)to_read)) {
                return (int64_t)OS_STATUS_IO_ERROR;
            }
            memcpy(buffer, file->cache_data, (size_t)to_read);
            *end_out = position + (uint32_t)to_read;
            return (int64_t)to_read;
        }
        uint64_t done = 0;
        while (done < to_read) {
            uint64_t chunk = to_read - done;
            if (chunk > FILE_IO_CHUNK_SIZE) {
                chunk = FILE_IO_CHUNK_SIZE;
            }
            if (!vfs_read_at(&file->file, position + (uint32_t)done,
                             buffer + (size_t)done, (uint32_t)chunk)) {
                break; /* truncated meanwhile: what was read stands */
            }
            done += chunk;
        }
        if (done == 0u) {
            return (int64_t)OS_STATUS_IO_ERROR;
        }
        *end_out = position + (uint32_t)done;
        return (int64_t)done;
    }
    open_file_sync_size(file);
    /* What an earlier read left in the cache, if nobody changed the file
     * since: through this descriptor, another one or a mapping. */
    const uint32_t generation = vfs_content_generation(&file->file);
    if (generation == 0u || generation != file->cache_generation) {
        open_file_cache_invalidate(file);
        file->cache_generation = generation;
    }
    if (position >= file->file.size) {
        return 0;
    }

    uint64_t remaining = (uint64_t)file->file.size - (uint64_t)position;
    uint64_t to_read = (len < remaining) ? len : remaining;
    uint64_t read_total = 0;
    uint32_t cursor = position;

    while (read_total < to_read) {
        uint32_t cache_end = file->cache_offset + file->cache_size;
        if (file->cache_valid != 0 &&
            cursor >= file->cache_offset &&
            cursor < cache_end) {
            uint32_t cache_index = cursor - file->cache_offset;
            uint32_t available = cache_end - cursor;
            uint64_t remaining_request = to_read - read_total;
            uint32_t chunk = available;
            if (remaining_request < (uint64_t)chunk) {
                chunk = (uint32_t)remaining_request;
            }

            memcpy(buffer + (size_t)read_total,
                   file->cache_data + cache_index,
                   (size_t)chunk);

            read_total += (uint64_t)chunk;
            cursor += chunk;
            continue;
        }

        uint64_t remaining_request = to_read - read_total;
        if (remaining_request >= FILE_READ_DIRECT_THRESHOLD) {
            uint64_t chunk64 = remaining_request;
            if (chunk64 > FILE_IO_CHUNK_SIZE) {
                chunk64 = FILE_IO_CHUNK_SIZE;
            }

            uint32_t chunk = (uint32_t)chunk64;
            if (!vfs_read_at(&file->file,
                             cursor,
                             buffer + (size_t)read_total,
                             chunk)) {
                return (int64_t)OS_STATUS_IO_ERROR;
            }
            open_file_cache_invalidate(file);
            read_total += (uint64_t)chunk;
            cursor += chunk;
            continue;
        }

        if (!open_file_cache_refill(file, cursor)) {
            return (int64_t)OS_STATUS_IO_ERROR;
        }
        if (file->cache_size == 0) {
            break;
        }
    }

    *end_out = cursor;
    return (int64_t)read_total;
}

int64_t syscall_file_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    if (fd < 0 || fd >= FILE_MAX_FD || buffer == NULL || g_files[fd].used == 0) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (!fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    if (len == 0) {
        return 0;
    }
    if (g_files[fd].used == 2) {
        return syscall_pipe_read(fd, buffer, len);
    }
    if (g_files[fd].used == 5) {
        return syscall_timerfd_read(fd, buffer, len);
    }
    if (g_files[fd].used == 6) {
        return syscall_memfd_read(fd, buffer, len);
    }
    if (g_files[fd].used == 7) {
        return syscall_signalfd_read(fd, buffer, len);
    }
    if (g_files[fd].used != 1) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }

    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    /* Character devices (/dev/dri/card0, /dev/input/event*) manage their own
     * variable-length record streams; the size/EOF model below does not fit. */
    if (file->file.fs_driver != NULL && file->file.fs_driver->dev_read != NULL) {
        uint32_t nonblock =
            (g_files[fd].status_flags & FILE_O_NONBLOCK) ? 1u : 0u;
        return vfs_dev_read(&file->file, buffer, len, nonblock);
    }

    spinlock_lock(&file->io_lock);
    uint32_t end = file->offset;
    int64_t rc = open_file_read_at_locked(file, file->offset, buffer, len, &end);
    if (rc >= 0) {
        file->offset = end;
    }
    spinlock_unlock(&file->io_lock);
    return rc;
}

/* pread(): read at `position` without touching the descriptor's offset. */
int64_t syscall_file_pread(int32_t fd, uint8_t *buffer, uint64_t len,
                           uint64_t position)
{
    if (fd < 0 || fd >= FILE_MAX_FD || buffer == NULL || g_files[fd].used == 0) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (!fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    if (g_files[fd].used == FILE_USED_MEMFD) {
        return syscall_memfd_pread(fd, buffer, len, position);
    }
    if (g_files[fd].used != FILE_USED_FILE) {
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (file->file.fs_driver != NULL && file->file.fs_driver->dev_read != NULL) {
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    open_file_sync_size(file);
    if (len == 0 || position >= (uint64_t)file->file.size) {
        return 0;
    }
    uint32_t end = 0;
    spinlock_lock(&file->io_lock);
    int64_t rc = open_file_read_at_locked(file, (uint32_t)position, buffer, len,
                                          &end);
    spinlock_unlock(&file->io_lock);
    return rc;
}

/* Write data used to come in from user memory through a 512-byte (Linux
 * write()) or 4 KiB stack chunk, one syscall_file_write() per chunk. On
 * FAT32 a 512-byte write is a read-modify-write of a whole 4 KiB cluster,
 * so every Linux program's file writes cost eight times the data written
 * plus a read for each write (~5 MB/s; a Wine prefix took over ten
 * minutes). A small pool of 64 KiB buffers lets each write go down in
 * large pieces without allocating on every call. */
#define IO_BOUNCE_SLOTS 16u
#define IO_BOUNCE_BYTES (64u * 1024u)

static uint8_t   *g_io_bounce[IO_BOUNCE_SLOTS];
static uint32_t   g_io_bounce_busy;
static spinlock_t g_io_bounce_lock;

uint8_t *syscall_io_bounce_get(uint64_t *bytes_out)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_io_bounce_lock);
    uint32_t slot = IO_BOUNCE_SLOTS;
    for (uint32_t i = 0u; i < IO_BOUNCE_SLOTS; ++i) {
        if ((g_io_bounce_busy & (1u << i)) == 0u) {
            g_io_bounce_busy |= 1u << i;
            slot = i;
            break;
        }
    }
    spinlock_unlock(&g_io_bounce_lock);
    irq_restore(irq_flags);
    if (slot == IO_BOUNCE_SLOTS) {
        return NULL;
    }
    if (g_io_bounce[slot] == NULL) {
        /* Only the slot's owner touches the pointer while it is busy. */
        g_io_bounce[slot] = malloc(IO_BOUNCE_BYTES);
        if (g_io_bounce[slot] == NULL) {
            irq_flags = irq_save_disable();
            spinlock_lock(&g_io_bounce_lock);
            g_io_bounce_busy &= ~(1u << slot);
            spinlock_unlock(&g_io_bounce_lock);
            irq_restore(irq_flags);
            return NULL;
        }
    }
    if (bytes_out != NULL) {
        *bytes_out = IO_BOUNCE_BYTES;
    }
    return g_io_bounce[slot];
}

void syscall_io_bounce_put(uint8_t *buffer)
{
    if (buffer == NULL) {
        return;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_io_bounce_lock);
    for (uint32_t i = 0u; i < IO_BOUNCE_SLOTS; ++i) {
        if (g_io_bounce[i] == buffer) {
            g_io_bounce_busy &= ~(1u << i);
            break;
        }
    }
    spinlock_unlock(&g_io_bounce_lock);
    irq_restore(irq_flags);
}

static file_write_observer_t g_file_write_observer;

void syscall_file_set_write_observer(file_write_observer_t observer)
{
    g_file_write_observer = observer;
}

uint64_t syscall_file_identity(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1) {
        return 0u;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL || file->file.driver_data == NULL) {
        return 0u;
    }
    return (uint64_t)(uintptr_t)file->file.driver_data;
}

/* Why growing `file` by up to `bytes` failed: the filesystems only say that
 * it did. An installer told EIO takes the disk for broken; ENOSPC it can
 * explain (Discord's, with Steam on the same disk). */
static os_status_t open_file_write_error(kernel_open_file_t *file, uint64_t bytes)
{
    uint64_t total = 0, available = 0;
    if (vfs_file_get_space(&file->file, &total, &available) && available < bytes) {
        return OS_STATUS_NO_SPACE;
    }
    return OS_STATUS_IO_ERROR;
}

/* Regular-file write at `position`. Caller holds file->io_lock. What went in
 * before an error counts as written; the next call meets the error again. */
static int64_t open_file_write_at_locked(kernel_open_file_t *file,
                                         uint32_t position,
                                         const uint8_t *buffer, uint64_t len)
{
    uint64_t write_total = 0;

    while (write_total < len) {
        uint64_t chunk64 = len - write_total;
        if (chunk64 > FILE_IO_CHUNK_SIZE) {
            chunk64 = FILE_IO_CHUNK_SIZE;
        }

        uint32_t chunk = (uint32_t)chunk64;
        uint32_t write_offset = position + (uint32_t)write_total;
        if (!vfs_write_at(&file->file,
                            write_offset,
                            buffer + (size_t)write_total,
                            chunk)) {
            open_file_cache_invalidate(file);
            return write_total != 0u ? (int64_t)write_total
                                     : (int64_t)open_file_write_error(file, chunk);
        }

        write_total += (uint64_t)chunk;
    }

    open_file_cache_invalidate(file);
    return (int64_t)len;
}

int64_t syscall_file_write(int32_t fd, const uint8_t *buffer, uint64_t len)
{
    if (fd < 0 || fd >= FILE_MAX_FD || buffer == NULL || g_files[fd].used == 0) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (!fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    if (g_files[fd].used == 3) {
        return syscall_pipe_write(fd, buffer, len);
    }
    if (g_files[fd].used == 6) {
        return syscall_memfd_write(fd, buffer, len);
    }
    if (g_files[fd].used != 1) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }

    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    if (file->writable == 0) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    if (len == 0) {
        return 0;
    }

    /* Character devices with their own write path (a pty) take short writes
     * and manage their own back-pressure; the offset/size model below does not
     * apply to them. */
    if (vfs_file_has_dev_write(&file->file)) {
        uint32_t nonblock =
            (g_files[fd].status_flags & FILE_O_NONBLOCK) ? 1u : 0u;
        return vfs_dev_write(&file->file, buffer, len, nonblock);
    }
    if ((uint64_t)file->offset + len > 0xFFFFFFFFull) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    spinlock_lock(&file->io_lock);
    if ((g_files[fd].status_flags & FILE_O_APPEND) != 0u) {
        open_file_sync_size(file);
        file->offset = file->file.size;
    }
    uint32_t write_start = file->offset;
    int64_t rc = open_file_write_at_locked(file, write_start, buffer, len);
    if (rc > 0) {
        file->offset = write_start + (uint32_t)rc;
    }
    spinlock_unlock(&file->io_lock);
    file_write_observer_t observer = g_file_write_observer;
    if (rc > 0 && observer != NULL) {
        observer(fd, write_start, buffer, (uint64_t)rc);
    }
    return rc;
}

/* pwrite(): write at `position` without touching the descriptor's offset. */
int64_t syscall_file_pwrite(int32_t fd, const uint8_t *buffer, uint64_t len,
                            uint64_t position)
{
    if (fd < 0 || fd >= FILE_MAX_FD || buffer == NULL || g_files[fd].used == 0) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (!fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    if (g_files[fd].used == FILE_USED_MEMFD) {
        return syscall_memfd_pwrite(fd, buffer, len, position);
    }
    if (g_files[fd].used != FILE_USED_FILE) {
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (file->writable == 0) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }
    if (len == 0) {
        return 0;
    }
    if (vfs_file_has_dev_write(&file->file)) {
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    if (position + len > 0xFFFFFFFFull) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    spinlock_lock(&file->io_lock);
    int64_t rc = open_file_write_at_locked(file, (uint32_t)position, buffer, len);
    spinlock_unlock(&file->io_lock);
    file_write_observer_t observer = g_file_write_observer;
    if (rc > 0 && observer != NULL) {
        observer(fd, (uint32_t)position, buffer, (uint64_t)rc);
    }
    return rc;
}

int64_t syscall_file_seek(int32_t fd, int64_t offset, int32_t whence)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (!fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }

    if (g_files[fd].used == 6) {
        kernel_memfd_t *memfd = g_memfds[fd];
        if (memfd == NULL) {
            return (int64_t)OS_STATUS_INVALID_ARG;
        }
        int64_t base = 0;
        switch (whence) {
            case FILE_SEEK_SET:
                base = 0;
                break;
            case FILE_SEEK_CUR:
                base = (int64_t)memfd->offset;
                break;
            case FILE_SEEK_END:
                base = (int64_t)memfd->size;
                break;
            default:
                return (int64_t)OS_STATUS_INVALID_ARG;
        }
        int64_t next = base + offset;
        if (next < 0 || (uint64_t)next > (uint64_t)memfd->size) {
            return (int64_t)OS_STATUS_INVALID_ARG;
        }
        memfd->offset = (uint32_t)next;
        return next;
    }

    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    spinlock_lock(&file->io_lock);
    int64_t base = 0;
    switch (whence) {
        case FILE_SEEK_SET:
            base = 0;
            break;
        case FILE_SEEK_CUR:
            base = (int64_t)file->offset;
            break;
        case FILE_SEEK_END:
            open_file_sync_size(file);
            base = (int64_t)file->file.size;
            break;
        default:
            spinlock_unlock(&file->io_lock);
            return (int64_t)OS_STATUS_INVALID_ARG;
    }

    /* Seeking past the end is legal, as on Linux: a read there returns 0 and
     * a write fills the gap with zeros. Refusing it broke every SQLite
     * database Chromium creates -- SQLite reads the header of a new, empty
     * file at offset 24 and a journal at its page size, both past the end,
     * pread() came back EINVAL instead of 0, and the database failed to open
     * ("Failed to load tokens (invalid SQL statement)", "Something went
     * wrong when opening your profile"). */
    int64_t next = base + offset;
    if (next < 0 || (uint64_t)next > 0xFFFFFFFFull) {
        spinlock_unlock(&file->io_lock);
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    file->offset = (uint32_t)next;
    spinlock_unlock(&file->io_lock);
    return next;
}

/* SCM_RIGHTS keeps what it carries alive by itself, the way a file
 * reference in a queued skb does on Linux. Without that, a descriptor in
 * flight lived only as long as some process still owned its slot: the sender
 * closes its copy as soon as sendmsg() returns, and a receiver that held the
 * same slot by inheritance can drop it before the message arrives -- an
 * Electron renderer started with --no-zygote is forked from the browser
 * holding all of the browser's descriptors and closes the close-on-exec ones
 * at exec. The slot was then freed, the receiver was handed a dead number,
 * and every /dev/shm region the browser sent it failed fcntl(F_GETFL) with
 * EBADF (Discord's main window never rendered). */
int32_t syscall_file_pass_hold(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t rc = (int32_t)OS_STATUS_INVALID_ARG;
    if (g_files[fd].used != 0) {
        ++g_files[fd].inflight;
        rc = 0;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return rc;
}

/* The message carrying `fd` was received by the calling process, `pid`: its
 * hold becomes one of pid's claims on the slot. Returns the number pid knows
 * the file by: the same slot, unless pid is a native program and cannot use
 * it (a Linux client's wl_shm pool arriving at the window manager). Then it
 * is a duplicate in the native range. */
int32_t syscall_file_pass_adopt(int32_t fd, int32_t pid)
{
    if (fd < 0 || fd >= FILE_MAX_FD || pid < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t rc = (int32_t)OS_STATUS_INVALID_ARG;
    if (g_files[fd].used != 0 && g_files[fd].inflight != 0u) {
        --g_files[fd].inflight;
        if (g_files[fd].owner_pid < 0) {
            g_files[fd].owner_pid = pid;
        } else if (g_files[fd].owner_pid != pid &&
                   !fd_extra_owner_test(&g_files[fd], pid)) {
            fd_extra_owner_set(&g_files[fd], pid);
        }
        rc = 0;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    if (rc != 0) {
        return rc;
    }
    if (!fd_in_unix_hole_for(pid, fd)) {
        return fd;
    }
    const int32_t own = syscall_file_dup(fd);
    (void)syscall_file_close(fd);
    return own;
}

/* The message carrying `fd` is gone unreceived (its socket was destroyed, or
 * the receiver had no room for it). */
void syscall_file_pass_drop(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) {
        return;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    if (g_files[fd].used != 0 && g_files[fd].inflight != 0u) {
        --g_files[fd].inflight;
        if (g_files[fd].inflight == 0u && g_files[fd].owner_pid < 0) {
            release_fd_locked(fd);
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
}

/* Let `pid` use a file-table descriptor it did not open. Same mechanism
 * fork() uses to share a descriptor. */
int32_t syscall_file_grant(int32_t fd, int32_t pid)
{
    if (fd < 0 || fd >= FILE_MAX_FD || pid < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t rc = (int32_t)OS_STATUS_INVALID_ARG;
    if (g_files[fd].used != 0) {
        if (g_files[fd].owner_pid != pid &&
            !fd_extra_owner_test(&g_files[fd], pid)) {
            fd_extra_owner_set(&g_files[fd], pid);
        }
        rc = 0;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return rc;
}

int32_t syscall_file_close(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (g_files[fd].used == 0) {
        /* Closing a standard descriptor that has no table entry is closing the
         * console, and it has to succeed: the caller is about to dup() a tty
         * onto it. Remembering it is what makes that dup() land on fd 0. */
        if (fd <= 2) {
            int32_t pid = process_get_current_pid();
            std_fd_mark_closed(fd, pid);
            return 0;
        }
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (!fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }

    int32_t self = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    release_fd_locked_for(fd, self);
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return 0;
}

/* Walk this process's open file descriptors in ascending order: pass -1 to
 * start, then the previous result, until -1 comes back. /proc/<pid>/fd is the
 * only caller, and it is not optional -- Crashpad's StartHandler() enumerates
 * that directory to decide which descriptors to close in the handler it is
 * about to exec, and treats a directory it cannot read as a hard failure
 * ("opendir /proc/self/fd", then CHECK(client.StartHandler(...))).
 * Descriptors shared with the caller through fork() count as open here, the
 * same way they do on Linux. */
int32_t syscall_file_next_open_fd(int32_t pid, int32_t after)
{
    int32_t fd = (after < 0) ? 0 : after + 1;
    if (fd < 0) {
        return -1;
    }
    int32_t found = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    for (; fd < FILE_MAX_FD; ++fd) {
        const kernel_file_t *entry = &g_files[fd];
        if (entry->used == 0) {
            continue;
        }
        if (entry->owner_pid != pid && !fd_extra_owner_test(entry, pid)) {
            continue;
        }
        found = fd;
        break;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return found;
}

int32_t syscall_file_mkdir(const char *path)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    if (vfs_mkdir(path)) {
        return 0;
    }
    /* Why not, as mkdir(2) has to say. EEXIST for a name that is taken -- a
     * directory an earlier run or another process made -- is what lets
     * every "create unless present" caller go on: mkdir -p, and Chromium's
     * crashpad, which CHECK()-aborts the browser when "Crash Reports/new"
     * cannot be made. Every failure used to be EIO; nobody noticed while
     * the boot medium was read-only, because programs then kept their files
     * in tmpfs, where mkdir always succeeds. */
    vfs_file_t file;
    if (vfs_find_file(path, &file)) {
        (void)vfs_close_file(&file);
        return (int32_t)OS_STATUS_ALREADY_EXISTS;
    }
    int32_t dir = vfs_opendir(path);
    if (dir >= 0) {
        (void)vfs_closedir(dir);
        return (int32_t)OS_STATUS_ALREADY_EXISTS;
    }
    /* ENOENT when the parent is missing, which mkdir -p relies on too. */
    char parent[256];
    size_t len = strlen(path);
    if (len < sizeof(parent)) {
        memcpy(parent, path, len + 1u);
        while (len > 1u && parent[len - 1u] == '/') parent[--len] = '\0';
        char *slash = strrchr(parent, '/');
        if (slash != NULL && slash != parent) {
            *slash = '\0';
            int32_t pdir = vfs_opendir(parent);
            if (pdir < 0) {
                return (int32_t)OS_STATUS_NOT_FOUND;
            }
            (void)vfs_closedir(pdir);
        }
    }
    return (int32_t)OS_STATUS_IO_ERROR;
}

int32_t syscall_file_opendir(const char *path)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    int32_t vfs_handle = vfs_opendir(path);
    if (vfs_handle < 0) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }

    int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_dir_table_lock);
    for (int32_t i = 0; i < FILE_MAX_DIR_HANDLE; ++i) {
        if (g_dirs[i].used == 0) {
            g_dirs[i].used = 1;
            g_dirs[i].owner_pid = current_pid;
            g_dirs[i].vfs_handle = vfs_handle;
            spinlock_unlock(&g_dir_table_lock);
            irq_restore(irq_flags);
            return i;
        }
    }
    spinlock_unlock(&g_dir_table_lock);
    irq_restore(irq_flags);

    (void)vfs_closedir(vfs_handle);
    return (int32_t)OS_STATUS_LIMIT_REACHED;
}

int32_t syscall_file_readdir(int32_t dir_handle, vfs_dirent_t *out_entry)
{
    if (dir_handle < 0 || dir_handle >= FILE_MAX_DIR_HANDLE || out_entry == NULL ||
        g_dirs[dir_handle].used == 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (!dir_is_owned_by_current_process(dir_handle)) {
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }

    return vfs_readdir(g_dirs[dir_handle].vfs_handle, out_entry);
}

int32_t syscall_file_closedir(int32_t dir_handle)
{
    if (dir_handle < 0 || dir_handle >= FILE_MAX_DIR_HANDLE || g_dirs[dir_handle].used == 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (!dir_is_owned_by_current_process(dir_handle)) {
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }

    (void)vfs_closedir(g_dirs[dir_handle].vfs_handle);
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_dir_table_lock);
    memset(&g_dirs[dir_handle], 0, sizeof(g_dirs[dir_handle]));
    spinlock_unlock(&g_dir_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int32_t syscall_file_unlink(const char *path)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    return vfs_unlink(path) ? 0 : (int32_t)OS_STATUS_IO_ERROR;
}

int32_t syscall_file_rename(const char *old_path, const char *new_path)
{
    if (old_path == NULL || new_path == NULL ||
        old_path[0] == '\0' || new_path[0] == '\0' ||
        process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    /* A negative errno, which is what os_status_t codes are. */
    return vfs_rename(old_path, new_path);
}

/* link(2): no true hard links in the pseudo filesystems, so implement it as a
 * content copy. Sufficient for the one real consumer -- the X server's
 * LockServer() (os/utils.c) writes /tmp/.tXn-lock then link()s it to
 * /tmp/.Xn-lock and re-reads the pid. Fails with EXDEV for anything the VFS
 * cannot both read and (re)create. */
#define SYSCALL_LINK_MAX_BYTES 65536u

int32_t syscall_file_link(const char *old_path, const char *new_path)
{
    if (old_path == NULL || new_path == NULL ||
        old_path[0] == '\0' || new_path[0] == '\0' ||
        process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    vfs_file_t src;
    if (!vfs_find_file(old_path, &src)) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    uint32_t size = src.size;
    if (size > SYSCALL_LINK_MAX_BYTES) {
        vfs_release_lookup(&src);
        return (int32_t)OS_STATUS_IO_ERROR; /* -EXDEV-ish: too big to fake */
    }

    uint8_t *buf = NULL;
    if (size > 0u) {
        buf = (uint8_t *)malloc(size);
        if (buf == NULL) {
            vfs_release_lookup(&src);
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        if (!vfs_read_at(&src, 0u, buf, size)) {
            free(buf);
            vfs_release_lookup(&src);
            return (int32_t)OS_STATUS_IO_ERROR;
        }
    }

    /* The new name appears with its content, and only if it was free, in
     * one step. EEXIST, not EINVAL, when it is taken: Xorg's LockServer()
     * links its temp file onto /tmp/.Xn-lock and only goes on to check
     * whether the lock is stale -- and take it over -- when link() fails
     * with EEXIST; anything else is fatal, so a lock left by a killed server
     * made that display number unusable until reboot. As a check, a create
     * and a write, two servers started together could both link, or one
     * could read the other's lock while it was still empty, take it for a
     * corrupt lock and delete it -- two servers on one display. */
    int32_t rc = vfs_creat_excl(new_path, buf, size);
    free(buf);
    if (rc == -17) {
        return (int32_t)OS_STATUS_ALREADY_EXISTS;
    }
    if (rc == 0) {
        /* A hard link is the same inode, so the new name shows the same
         * access and modification times. */
        vfs_times_t times;
        if (vfs_get_times(old_path, &src, &times)) {
            (void)vfs_set_times(new_path, NULL, &times.atime, &times.mtime);
        }
    }
    vfs_release_lookup(&src);
    return rc < 0 ? (int32_t)OS_STATUS_IO_ERROR : 0;
}

void syscall_file_close_all_for_pid(int32_t pid, uint32_t *closed_fds_out, uint32_t *closed_dirs_out)
{
    if (pid >= 0 && pid < OS_CONFIG_PROCESS_MAX_COUNT) {
        g_std_closed[pid] = 0u; /* the pid is about to be reused */
    }
    if (closed_fds_out != NULL) {
        *closed_fds_out = 0;
    }
    if (closed_dirs_out != NULL) {
        *closed_dirs_out = 0;
    }

    if (pid < 0) {
        return;
    }

    uint32_t closed_fds = 0;
    uint32_t closed_dirs = 0;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    for (int32_t fd = 0; fd < FILE_MAX_FD; ++fd) {
        if (g_files[fd].used != 0 &&
            (g_files[fd].owner_pid == pid ||
             fd_extra_owner_test(&g_files[fd], pid))) {
            release_fd_locked_for(fd, pid);
            ++closed_fds;
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    file_lock_forget_process(pid);

    irq_flags = irq_save_disable();
    spinlock_lock(&g_dir_table_lock);
    for (int32_t i = 0; i < FILE_MAX_DIR_HANDLE; ++i) {
        if (g_dirs[i].used == DIR_USED_BY_HANDLE && g_dirs[i].owner_pid == pid) {
            (void)vfs_closedir(g_dirs[i].vfs_handle);
            memset(&g_dirs[i], 0, sizeof(g_dirs[i]));
            ++closed_dirs;
        }
    }
    spinlock_unlock(&g_dir_table_lock);
    irq_restore(irq_flags);

    if (closed_fds_out != NULL) {
        *closed_fds_out = closed_fds;
    }
    if (closed_dirs_out != NULL) {
        *closed_dirs_out = closed_dirs;
    }
}

void syscall_file_close_cloexec_for_pid(int32_t pid)
{
    if (pid < 0) {
        return;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    for (int32_t fd = 0; fd < FILE_MAX_FD; ++fd) {
        if (g_files[fd].used != 0 &&
            (g_files[fd].owner_pid == pid ||
             fd_extra_owner_test(&g_files[fd], pid)) &&
            (g_files[fd].descriptor_flags & FILE_FD_CLOEXEC) != 0u) {
            release_fd_locked_for(fd, pid);
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

    irq_flags = irq_save_disable();
    spinlock_lock(&g_dir_table_lock);
    for (int32_t i = 0; i < FILE_MAX_DIR_HANDLE; ++i) {
        if (g_dirs[i].used == DIR_USED_BY_HANDLE && g_dirs[i].owner_pid == pid) {
            (void)vfs_closedir(g_dirs[i].vfs_handle);
            memset(&g_dirs[i], 0, sizeof(g_dirs[i]));
        }
    }
    spinlock_unlock(&g_dir_table_lock);
    irq_restore(irq_flags);
}

int32_t syscall_file_pipe(int32_t fds_out[2])
{
    if (fds_out == NULL) {
        return (int32_t)OS_STATUS_FAULT;
    }

    /* The ring first, outside the lock. */
    uint8_t *data = (uint8_t *)malloc(PIPE_BUF_SIZE);
    if (data == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    /* The pipe slot is chosen and claimed under the same lock that frees
     * one (release_fd_locked). It used to be picked with no lock at all and
     * marked in use only after both descriptors were set up, so two pipe()
     * calls at the same moment could take the same slot. Their descriptors
     * then shared one pipe, and when the first process closed its ends the
     * slot was freed under the other one's open descriptors: every read and
     * write on them failed with EIO. Two explorer.exe starting together hit
     * this ("wine client error: wakeup read: Input/output error"), and the
     * Wine session never got a desktop. */
    int32_t read_fd = -1, write_fd = -1, pipe_idx = -1;
    int32_t current_pid = process_get_current_pid();

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    for (int32_t i = 0; i < PIPE_MAX_COUNT; ++i) {
        if (g_pipes[i].in_use == 0) {
            pipe_idx = i;
            break;
        }
    }
    if (pipe_idx >= 0) {
        read_fd = allocate_fd_locked(3, current_pid);
        if (read_fd >= 0) {
            write_fd = allocate_fd_locked(read_fd + 1, current_pid);
        }
    }
    if (pipe_idx < 0 || read_fd < 0 || write_fd < 0) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        free(data);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    kernel_pipe_t *pipe = &g_pipes[pipe_idx];
    memset(pipe, 0, sizeof(*pipe));
    spinlock_init(&pipe->lock);
    pipe->data = data;
    pipe->reader_count = 1u;
    pipe->writer_count = 1u;
    pipe->in_use = 1;

    memset(&g_files[read_fd], 0, sizeof(g_files[read_fd]));
    g_files[read_fd].used = 2;
    g_files[read_fd].owner_pid = current_pid;
    g_files[read_fd].open_index = pipe_idx;
    g_files[read_fd].status_flags = 0u;

    memset(&g_files[write_fd], 0, sizeof(g_files[write_fd]));
    g_files[write_fd].used = 3;
    g_files[write_fd].owner_pid = current_pid;
    g_files[write_fd].open_index = pipe_idx;
    g_files[write_fd].status_flags = FILE_O_WRONLY;

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

    fds_out[0] = read_fd;
    fds_out[1] = write_fd;

    return 0;
}

static kernel_pipe_t *find_pipe_for_fd(int32_t fd, int *is_read_end)
{
    if (fd < 0 || fd >= FILE_MAX_FD ||
        (g_files[fd].used != 2 && g_files[fd].used != 3)) {
        return NULL;
    }
    int32_t index = g_files[fd].open_index;
    if (index < 0 || index >= PIPE_MAX_COUNT || g_pipes[index].in_use == 0u) {
        return NULL;
    }
    if (is_read_end) *is_read_end = (g_files[fd].used == 2);
    return &g_pipes[index];
}

/* Longest a blocking pipe read waits for a writer before giving up. Only a
 * backstop against wedging the caller forever if the writer dies without
 * closing; real transfers complete in milliseconds. */
/* Deadlock escape hatch only -- a blocking pipe end has no business timing
 * out, and EAGAIN on a blocking fd is a lie every caller mishandles. It has to
 * outlast the slowest legitimate peer: under TCG, xkbcomp spends ~20-30 s just
 * dynamic-linking before it reads its first byte of the keymap Xorg is feeding
 * it through a 4 KiB pipe, and 30 s was close enough to that to trip. */
#define PIPE_READ_WAIT_MAX_MS 180000u

static int64_t syscall_pipe_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    int is_read = 0;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &is_read);
    if (pipe == NULL || !is_read) return (int64_t)OS_STATUS_IO_ERROR;

    uint64_t waited_ms = 0;
    for (;;) {
        /* Read before looking at the ring, so a write that lands during this
         * iteration cancels the sleep below rather than being missed. */
        uint64_t generation = poll_wait_generation();
        const uint64_t rseq = poll_wait_chan_seq(&pipe->rchan);
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&pipe->lock);

        const bool was_full = pipe->count >= PIPE_BUF_SIZE;
        uint64_t bytes_read = 0;
        while (bytes_read < len && pipe->count > 0) {
            buffer[bytes_read++] = pipe->data[pipe->read_pos];
            pipe->read_pos = (pipe->read_pos + 1u) % PIPE_BUF_SIZE;
            pipe->count--;
        }
        uint16_t writers = pipe->writer_count;

        spinlock_unlock(&pipe->lock);
        irq_restore(irq_flags);

        if (bytes_read > 0u) {
            /* Draining makes room: wake a writer blocked on this pipe. A
             * poller waiting for POLLOUT can only be parked on a pipe that
             * was full when it looked, so the global notify is needed only
             * then -- every read of a Wine server reply used to wake every
             * parked thread in the system. */
            poll_wait_notify_chan(&pipe->wchan);
            if (was_full) {
                poll_wait_notify();
            }
            return (int64_t)bytes_read;
        }
        /* An empty pipe is only end-of-file once every writer has closed.
         * Returning 0 regardless meant a reader that got there first saw EOF
         * on a pipe that was about to be filled -- which is how xkbcomp, run
         * by Xorg through Popen(), read an "empty" stdin and reported
         * "syntax error: line 1 of stdin". */
        if (writers == 0u) {
            return 0;
        }
        if ((g_files[fd].status_flags & FILE_O_NONBLOCK) != 0u) {
            return -11; /* EAGAIN */
        }
        if (waited_ms >= PIPE_READ_WAIT_MAX_MS) {
            return -11;
        }
        /* A Linux task waits by being parked once and re-running the
         * syscall (linux_unix_block_retry() turns this EAGAIN on a blocking
         * pipe into sleep-and-restart). poll_wait_park() only marks the task
         * blocked -- the sleep itself happens on the way out of the syscall
         * -- so looping here never slept at all: it was a busy loop of up to
         * PIPE_READ_WAIT_MAX_MS iterations, and a thread parked on a pipe for
         * good (Chromium's shutdown detector, every glib/libevent wakeup
         * pipe) kept a CPU spinning. The registration made here is what lets
         * the writer's poll_wait_notify() cut the sleep short. */
        if (PROCESS_ABI_IS_LINUX(process_get_current_abi_mode())) {
            (void)generation;
            (void)poll_wait_park_chan(&pipe->rchan, rseq, 20u);
            return -11;
        }
        /* Cut short by syscall_pipe_write()'s poll_wait_notify(), so the 1 ms
         * is a ceiling rather than a per-round-trip cost. Xorg pipes a whole
         * keymap (tens of KB) to xkbcomp through a 4 KiB pipe, which is
         * hundreds of round trips for one keyboard. */
        (void)poll_wait_park(generation, 1u);
        waited_ms += 1u;
    }
}

/* Blocks until the pipe has room for at least one byte, then writes what
 * fits. Returns EAGAIN for a non-blocking fd, or if the reader never drains
 * within PIPE_READ_WAIT_MAX_MS, or once every reader has gone (SIGPIPE). */
static int64_t syscall_pipe_write_wait(int32_t fd, kernel_pipe_t *pipe,
                                       const uint8_t *buffer, uint64_t len)
{
    if ((g_files[fd].status_flags & FILE_O_NONBLOCK) != 0u) {
        return -11; /* EAGAIN */
    }

    uint64_t waited_ms = 0;
    for (;;) {
        if (waited_ms >= PIPE_READ_WAIT_MAX_MS) {
            return -11; /* EAGAIN */
        }
        /* Cut short by the reader's poll_wait_notify() the moment it drains a
         * byte: for a 4 KiB pipe carrying tens of KB this is the difference
         * between one round trip per millisecond and one per read. */
        uint64_t generation = poll_wait_generation();
        const uint64_t wseq = poll_wait_chan_seq(&pipe->wchan);
        if (waited_ms != 0u &&
            PROCESS_ABI_IS_LINUX(process_get_current_abi_mode())) {
            /* Same as the read side: park once (on this pipe), then let the
             * Linux layer sleep and restart the write rather than spin. */
            (void)poll_wait_park_chan(&pipe->wchan, wseq, 20u);
            return -11;
        }
        (void)poll_wait_park(generation, 1u);
        waited_ms += 1u;

        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&pipe->lock);

        if (pipe->reader_count == 0u) {
            spinlock_unlock(&pipe->lock);
            irq_restore(irq_flags);
            int32_t self = process_get_current_pid();
            if (self >= 0) {
                (void)process_signal_deliver(self, 13 /* SIGPIPE */);
            }
            return (int64_t)OS_STATUS_BROKEN_PIPE;
        }

        uint64_t bytes_written = 0;
        while (bytes_written < len && pipe->count < PIPE_BUF_SIZE) {
            pipe->data[pipe->write_pos] = buffer[bytes_written++];
            pipe->write_pos = (pipe->write_pos + 1u) % PIPE_BUF_SIZE;
            pipe->count++;
        }
        if (bytes_written > 0u) ++pipe->write_seq;

        spinlock_unlock(&pipe->lock);
        irq_restore(irq_flags);

        if (bytes_written > 0u) {
            poll_wait_notify_chan(&pipe->rchan);
            poll_wait_notify();
            return (int64_t)bytes_written;
        }
    }
}

static int64_t syscall_pipe_write(int32_t fd, const uint8_t *buffer, uint64_t len)
{
    int is_read = 0;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &is_read);
    if (pipe == NULL || is_read) return (int64_t)OS_STATUS_IO_ERROR;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&pipe->lock);

    if (pipe->reader_count == 0u) {
        /* POSIX: write to a pipe with no readers raises SIGPIPE (default
         * action terminates; if caught or ignored the write fails with
         * EPIPE). Post the signal to the current process and return EPIPE -
         * the pending-signal path applies the correct disposition. */
        spinlock_unlock(&pipe->lock);
        irq_restore(irq_flags);
        int32_t self = process_get_current_pid();
        if (self >= 0) {
            (void)process_signal_deliver(self, 13 /* SIGPIPE */);
        }
        return (int64_t)OS_STATUS_BROKEN_PIPE;
    }

    uint64_t bytes_written = 0;
    while (bytes_written < len && pipe->count < PIPE_BUF_SIZE) {
        pipe->data[pipe->write_pos] = buffer[bytes_written++];
        pipe->write_pos = (pipe->write_pos + 1u) % PIPE_BUF_SIZE;
        pipe->count++;
    }
    if (bytes_written > 0u) ++pipe->write_seq;

    spinlock_unlock(&pipe->lock);
    irq_restore(irq_flags);

    if (bytes_written > 0u) {
        /* The read end is now readable: wake a reader blocked on this pipe,
         * and pollers (poll/epoll/select park globally). */
        poll_wait_notify_chan(&pipe->rchan);
        poll_wait_notify();
        return (int64_t)bytes_written;
    }

    /* The buffer was full, so not one byte went in. Returning 0 is not an
     * option: a blocking write(2) never reports 0 for a non-empty request, and
     * glibc's _IO_new_file_write loops `while (to_do > 0)` on the result --
     * a 0 leaves to_do unchanged and spins the caller forever. Wait for the
     * reader to make room, exactly as syscall_pipe_read() waits for a writer.
     * Xorg hits this every time it feeds a keymap (tens of KB) to xkbcomp
     * through a 4 KiB pipe. */
    return syscall_pipe_write_wait(fd, pipe, buffer, len);
}

int syscall_file_is_pipe(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) return 0;
    return (g_files[fd].used == 2 || g_files[fd].used == 3);
}

/* ---- mmap(2) references on the open file description -------------------
 * A mapping outlives the fd it was made from (glibc's loader closes the fd as
 * soon as the shared object is mapped), so demand-paged file mappings hold a
 * reference on the kernel_open_file_t rather than on the fd. See
 * Core/memory/FileMap.c. */

/* A file whose bytes can be published as shared pages, so that every mapping
 * of them -- in this process or another -- sees the same content. The
 * capability is the filesystem's, declared by providing vfs_driver_t::
 * share_map; nothing in this layer names a filesystem. A MAP_SHARED mapping
 * of such a file without it falls back to a private snapshot, which silently
 * breaks whoever was meant to share it (Compat/Linux/Syscall_LinuxCompat.c
 * says so when it happens). */
int syscall_file_is_shareable(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_FILE) {
        return 0;
    }
    kernel_open_file_t *open_file = fd_open_file(fd);
    return open_file != NULL && open_file->file.fs_driver != NULL &&
           open_file->file.fs_driver->share_map != NULL;
}

int32_t syscall_file_share_pages(int32_t fd, uint64_t length)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_FILE ||
        !fd_is_owned_by_current_process(fd)) {
        return -1;
    }
    kernel_open_file_t *open_file = fd_open_file(fd);
    if (open_file == NULL || open_file->file.fs_driver == NULL ||
        open_file->file.fs_driver->share_map == NULL) {
        return -1;
    }
    int32_t handle = open_file->file.fs_driver->share_map(&open_file->file,
                                                          length);
    if (handle > 0) {
        /* Reads now go through the shared pages; a cached copy would be stale
         * the moment anything writes through a mapping. */
        open_file_cache_invalidate(open_file);
    }
    return handle;
}

int32_t syscall_file_mmap_acquire(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_FILE ||
        !fd_is_owned_by_current_process(fd)) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t open_index = g_files[fd].open_index;
    int32_t result = -1;
    if (open_index >= 0 && open_index < FILE_MAX_FD &&
        g_open_files[open_index].used != 0) {
        ++g_open_files[open_index].refcount;
        result = open_index;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return result;
}

int32_t syscall_file_mmap_reacquire(int32_t handle)
{
    if (handle < 0 || handle >= FILE_MAX_FD) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t result = -1;
    if (g_open_files[handle].used != 0) {
        ++g_open_files[handle].refcount;
        result = handle;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return result;
}

const vfs_file_t *syscall_file_mmap_file(int32_t handle)
{
    if (handle < 0 || handle >= FILE_MAX_FD || g_open_files[handle].used == 0) {
        return NULL;
    }
    return &g_open_files[handle].file;
}

int64_t syscall_file_mmap_read(int32_t handle, uint64_t offset,
                               uint8_t *kernel_buffer, uint32_t length)
{
    /* Deliberately lock-free: this is called from the #PF handler, and the
     * only fields touched are the immutable `file` descriptor of an entry the
     * caller holds a reference on. */
    if (handle < 0 || handle >= FILE_MAX_FD || kernel_buffer == NULL) {
        return -1;
    }
    kernel_open_file_t *open_file = &g_open_files[handle];
    if (open_file->used == 0) {
        return -1;
    }
    /* Its size now, on a disk: the copy is as old as the open(). */
    const struct vfs_driver *fs = open_file->file.fs_driver;
    const uint64_t size = fs != NULL && fs->media_kind == VFS_MEDIA_KIND_DISK &&
                          fs->get_file_size != NULL ?
        vfs_get_file_size(&open_file->file) : open_file->file.size;
    if (offset >= size) {
        return 0; /* wholly past EOF: caller keeps the zero-filled page */
    }
    uint64_t remaining = size - offset;
    if ((uint64_t)length > remaining) {
        length = (uint32_t)remaining;
    }
    if (length == 0u) {
        return 0;
    }
    if (!vfs_read_at(&open_file->file, (uint32_t)offset, kernel_buffer, length)) {
        return -1;
    }
    return (int64_t)length;
}

int syscall_file_mmap_identity(int32_t handle, uint64_t *mount_out,
                               uint64_t *id_out)
{
    if (handle < 0 || handle >= FILE_MAX_FD || mount_out == NULL ||
        id_out == NULL) {
        return 0;
    }
    const kernel_open_file_t *open_file = &g_open_files[handle];
    const struct vfs_driver *fs = open_file->file.fs_driver;
    if (open_file->used == 0 || fs == NULL ||
        (fs->media_kind != VFS_MEDIA_KIND_OPTICAL &&
         fs->media_kind != VFS_MEDIA_KIND_DISK) ||
        open_file->file.internal_id == 0u) {
        return 0;
    }
    *mount_out = (uint64_t)(uintptr_t)fs;
    *id_out = open_file->file.internal_id;
    return 1;
}

int syscall_file_lock_target(int32_t fd, file_lock_target_t *out)
{
    int rc = -1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    if (fd >= 0 && fd < FILE_MAX_FD && g_files[fd].used != 0 &&
        fd_is_owned_by_current_process(fd)) {
        const kernel_open_file_t *open_file = fd_open_file(fd);
        rc = 0;
        if (open_file != NULL && open_file->file.internal_id != 0u) {
            out->mount = open_file->file.fs_driver;
            out->id = open_file->file.internal_id;
            out->description = g_files[fd].open_index;
            out->offset = open_file->offset;
            out->size = open_file->file.size;
            rc = 1;
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return rc;
}

void syscall_file_mmap_release(int32_t handle)
{
    if (handle < 0 || handle >= FILE_MAX_FD) {
        return;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    if (g_open_files[handle].used != 0) {
        put_open_file_locked(handle);
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
}

int syscall_file_is_dir(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) return 0;
    return (g_files[fd].used == FILE_USED_DIR &&
            fd_is_owned_by_current_process(fd)) ? 1 : 0;
}

/* An arrival counter for edge-triggered epoll: Linux wakes a pipe's
 * EPOLLET waiters on every write, not only when the pipe goes from empty to
 * readable, and event loops that wake each other through a pipe they do not
 * drain at once depend on it (see epoll_fd_ready_seq()). The write count of
 * a pipe's read end; 0 for anything else. */
uint32_t syscall_file_ready_seq(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return 0u;
    }
    if (g_files[fd].used == 1 || g_files[fd].used >= 4) {
        return 0u;
    }
    int is_read_end = 0;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &is_read_end);
    if (pipe == NULL || !is_read_end) return 0u;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&pipe->lock);
    uint32_t seq = pipe->write_seq;
    spinlock_unlock(&pipe->lock);
    irq_restore(irq_flags);
    return seq;
}

uint32_t syscall_file_poll(int32_t fd, uint32_t events)
{
    enum {
        POLL_IN = 0x0001u,
        POLL_OUT = 0x0004u,
        POLL_ERROR = 0x0008u,
        POLL_INVALID = 0x0020u
    };
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd))
        return POLL_INVALID;

    if (g_files[fd].used == 1) {
        kernel_open_file_t *file = fd_open_file(fd);
        if (file == NULL) return POLL_ERROR;
        if (file->file.fs_driver != NULL && file->file.fs_driver->dev_poll != NULL) {
            return vfs_dev_poll(&file->file, events);
        }
        uint32_t ready = 0u;
        if ((events & POLL_IN) != 0u) ready |= POLL_IN;
        if ((events & POLL_OUT) != 0u && file->writable != 0u)
            ready |= POLL_OUT;
        return ready;
    }

    if (g_files[fd].used == 4) {
        uint32_t ready = 0u;
        if ((events & POLL_IN) != 0u) ready |= POLL_IN;
        if ((events & POLL_OUT) != 0u) ready |= POLL_OUT;
        return ready;
    }
    if (g_files[fd].used == 5) {
        kernel_timerfd_t *timerfd = &g_timerfds[fd];
        uint64_t now_ms = timer_ms_now();
        uint32_t ready = 0u;
        if ((events & POLL_IN) != 0u && timerfd->armed != 0u &&
            timerfd->next_deadline_ms <= now_ms) {
            ready |= POLL_IN;
        }
        if ((events & POLL_OUT) != 0u) ready |= POLL_OUT;
        return ready;
    }
    if (g_files[fd].used == 6) {
        uint32_t ready = 0u;
        if ((events & POLL_IN) != 0u) ready |= POLL_IN;
        if ((events & POLL_OUT) != 0u) ready |= POLL_OUT;
        return ready;
    }
    if (g_files[fd].used == 7) {
        uint32_t ready = 0u;
        if ((events & POLL_IN) != 0u) {
            kernel_signalfd_t *signalfd = &g_signalfds[fd];
            if (signalfd->mask != 0u &&
                ((uint64_t)process_get_current_pending_signals() & signalfd->mask) != 0u) {
                ready |= POLL_IN;
            }
        }
        return ready;
    }

    int is_read_end = 0;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &is_read_end);
    if (pipe == NULL) return POLL_ERROR;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&pipe->lock);
    uint32_t ready = 0u;
    if (is_read_end && (events & POLL_IN) != 0u && pipe->count != 0u)
        ready |= POLL_IN;
    if (!is_read_end && (events & POLL_OUT) != 0u && pipe->count < PIPE_BUF_SIZE)
        ready |= POLL_OUT;
    /* The other end is gone: Linux reports POLLHUP on a read end whose
     * writers have all closed (read() then returns 0), and POLLERR on a
     * write end with no readers -- whether or not they were asked for.
     * Neither was reported, so a poller only learnt of a closed pipe by
     * reading it. wineserver learns that a client process has died exactly
     * this way (its request pipe hangs up); without it a dead process stayed
     * alive in the server and everything waiting for it -- wineboot for the
     * rundll32 that installs the prefix -- waited forever. */
    if (is_read_end && pipe->writer_count == 0u)
        ready |= 0x0010u; /* POLLHUP */
    if (!is_read_end && pipe->reader_count == 0u)
        ready |= POLL_ERROR;
    spinlock_unlock(&pipe->lock);
    irq_restore(irq_flags);
    return ready;
}

int32_t syscall_file_dup(int32_t oldfd)
{
    if (oldfd < 0 || oldfd >= FILE_MAX_FD) {
        return (int32_t)OS_STATUS_FAULT;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);

    if (g_files[oldfd].used == 0 || !fd_is_owned_by_current_process(oldfd)) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_FAULT;
    }

    kernel_open_file_t *open_file = NULL;
    if (g_files[oldfd].used == 1) {
        open_file = fd_open_file(oldfd);
    }
    if (g_files[oldfd].used == 1 && open_file == NULL) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_FAULT;
    }

    int32_t self_pid = process_get_current_pid();
    int32_t newfd = allocate_fd_locked(0, self_pid);

    if (newfd < 0) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    memcpy(&g_files[newfd], &g_files[oldfd], sizeof(g_files[newfd]));
    g_files[newfd].inflight = 0u; /* the queued messages name oldfd */
    /* A dup is a new descriptor in the CALLING process, so it starts with
     * exactly one owner. Carrying the source's inherited-owner set over would
     * leave the copy attributed to whoever else held the original -- after
     * which the caller's own close could not release it, and the next process
     * to want the slot would be refused it. */
    g_files[newfd].owner_pid = self_pid;
    memset(g_files[newfd].extra_owners, 0, sizeof(g_files[newfd].extra_owners));
    /* POSIX: the copy never inherits FD_CLOEXEC. Carrying it over is how a
     * child that dup()s a close-on-exec fd onto its stdio loses that stdio at
     * the exec it was setting it up for. */
    g_files[newfd].descriptor_flags &= ~(uint32_t)FILE_FD_CLOEXEC;
    std_fd_mark_open(newfd, self_pid);
    if (g_files[newfd].used == 5) g_timerfds[newfd] = g_timerfds[oldfd];
    else if (g_files[newfd].used == 6) g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);
    else if (g_files[newfd].used == 7) g_signalfds[newfd] = g_signalfds[oldfd];
    if (open_file != NULL) {
        open_file->refcount++;
    } else {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            if (g_files[newfd].used == 2) ++pipe->reader_count;
            else ++pipe->writer_count;
        }
    }

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

    return newfd;
}

int32_t syscall_file_dup2(int32_t oldfd, int32_t newfd)
{
    if (oldfd < 0 || oldfd >= FILE_MAX_FD || newfd < 0 || newfd >= FILE_MAX_FD ||
        fd_in_unix_hole(newfd)) {
        return (int32_t)OS_STATUS_FAULT;
    }
    if (oldfd == newfd) return newfd;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);

    if (g_files[oldfd].used == 0 || !fd_is_owned_by_current_process(oldfd)) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_FAULT;
    }

    kernel_open_file_t *open_file = NULL;
    if (g_files[oldfd].used == 1) {
        open_file = fd_open_file(oldfd);
    }
    if (g_files[oldfd].used == 1 && open_file == NULL) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_FAULT;
    }
    
    /* Owners of the slot we are about to rebind. A forked child inherits its
     * parent's descriptors as extra owners, so `owner_pid` alone is the wrong
     * test: it rejected the one case dup2 exists for, the Popen()/fork() child
     * doing dup2(pipe, 0) before exec, with EACCES. Test the full owner set.
     *
     * fd numbers are global in this table, so a rebind is visible to every
     * co-owner -- the slot cannot hold two bindings at once. That is accepted
     * rather than worked around: the reference counts below are per-slot, so
     * carrying the co-owners onto the new binding keeps the accounting exact,
     * and fds 0/1/2 (the only realistic targets, and the only ones open() and
     * pipe() never hand out) are console descriptors with no table entry to
     * lose. Anything not owned by the caller is still refused outright. */
    int32_t self_pid = process_get_current_pid();
    uint64_t inherited_owners[FD_OWNER_WORDS];
    int32_t inherited_primary = -1;
    memset(inherited_owners, 0, sizeof(inherited_owners));

    if (g_files[newfd].used != 0) {
        if (!fd_is_owned_by_current_process(newfd) ||
            g_files[newfd].inflight != 0u) {
            /* A slot a queued SCM_RIGHTS message names cannot be rebound
             * under it: the receiver would get the new binding. */
            spinlock_unlock(&g_file_table_lock);
            irq_restore(irq_flags);
            return (int32_t)OS_STATUS_ACCESS_DENIED;
        }
        memcpy(inherited_owners, g_files[newfd].extra_owners,
               sizeof(inherited_owners));
        inherited_primary = g_files[newfd].owner_pid;
        /* Drops the slot's claim on the old backing object for all of them. */
        drop_record_locks_locked(newfd, self_pid);
        release_fd_locked(newfd);
    }

    memcpy(&g_files[newfd], &g_files[oldfd], sizeof(g_files[newfd]));
    g_files[newfd].inflight = 0u; /* the queued messages name oldfd */
    /* A dup is a new descriptor in the CALLING process, so it starts with
     * exactly one owner. Carrying the source's inherited-owner set over would
     * leave the copy attributed to whoever else held the original -- after
     * which the caller's own close could not release it, and the next process
     * to want the slot would be refused it. */
    g_files[newfd].owner_pid = self_pid;
    memcpy(g_files[newfd].extra_owners, inherited_owners,
           sizeof(g_files[newfd].extra_owners));
    /* POSIX: dup2() clears FD_CLOEXEC on the target. */
    g_files[newfd].descriptor_flags &= ~(uint32_t)FILE_FD_CLOEXEC;
    std_fd_mark_open(newfd, self_pid);
    fd_extra_owner_clear(&g_files[newfd], self_pid);
    if (inherited_primary >= 0 && inherited_primary != self_pid) {
        fd_extra_owner_set(&g_files[newfd], inherited_primary);
    }
    if (g_files[newfd].used == 5) g_timerfds[newfd] = g_timerfds[oldfd];
    else if (g_files[newfd].used == 6) g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);
    else if (g_files[newfd].used == 7) g_signalfds[newfd] = g_signalfds[oldfd];
    if (open_file != NULL) {
        open_file->refcount++;
    } else {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            if (g_files[newfd].used == 2) ++pipe->reader_count;
            else ++pipe->writer_count;
        }
    }

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

    return newfd;
}

int32_t syscall_file_dup_at_least(int32_t oldfd, int32_t minimum_fd)
{
    if (oldfd < 0 || oldfd >= FILE_MAX_FD ||
        minimum_fd < 0 || minimum_fd >= FILE_MAX_FD) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    if (g_files[oldfd].used == 0 || !fd_is_owned_by_current_process(oldfd)) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_FAULT;
    }

    /* Descriptors 0/1/2 are stdin/stdout/stderr and are handled outside this
     * table, so its first three slots look free -- but handing one out to a
     * process that never closed them is wrong, and a foreign program has no
     * way to know. libwayland asks for fcntl(fd, F_DUPFD_CLOEXEC, 0) before
     * passing a wl_shm pool over SCM_RIGHTS; getting 0 back, it sent the
     * compositor "fd 0" and every pool arrived without a file at all. That is
     * exactly the case allocate_fd_locked() excludes: only a standard
     * descriptor this process closed itself is a candidate. */
    int32_t self_pid = process_get_current_pid();
    int32_t newfd = allocate_fd_locked(minimum_fd, self_pid);
    if (newfd < 0) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    memcpy(&g_files[newfd], &g_files[oldfd], sizeof(g_files[newfd]));
    g_files[newfd].inflight = 0u; /* the queued messages name oldfd */
    /* A dup is a new descriptor in the CALLING process, so it starts with
     * exactly one owner. Carrying the source's inherited-owner set over would
     * leave the copy attributed to whoever else held the original -- after
     * which the caller's own close could not release it, and the next process
     * to want the slot would be refused it. */
    g_files[newfd].owner_pid = self_pid;
    memset(g_files[newfd].extra_owners, 0, sizeof(g_files[newfd].extra_owners));
    /* POSIX: F_DUPFD clears FD_CLOEXEC on the copy. F_DUPFD_CLOEXEC sets it
     * again in the compat layer. */
    g_files[newfd].descriptor_flags &= ~(uint32_t)FILE_FD_CLOEXEC;
    std_fd_mark_open(newfd, self_pid);
    if (g_files[newfd].used == 1) {
        kernel_open_file_t *open_file = fd_open_file(newfd);
        if (open_file == NULL) {
            memset(&g_files[newfd], 0, sizeof(g_files[newfd]));
            g_files[newfd].open_index = -1;
            spinlock_unlock(&g_file_table_lock);
            irq_restore(irq_flags);
            return (int32_t)OS_STATUS_FAULT;
        }
        ++open_file->refcount;
    } else if (g_files[newfd].used == FILE_USED_MEMFD) {
        /* A memfd keeps its state in a parallel table, so the copy above
         * duplicated the descriptor and left the duplicate with no file
         * behind it. Bind the same object: either descriptor's close()
         * drops one reference and the last one frees it. Without this the
         * dup that libwayland passes over SCM_RIGHTS was not recognisable
         * as shm-backed at the far end. */
        g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);
    } else {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            if (g_files[newfd].used == 2) ++pipe->reader_count;
            else ++pipe->writer_count;
        }
    }

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return newfd;
}

int32_t syscall_file_truncate(int32_t fd, uint64_t length)
{
    if (length > UINT32_MAX || fd < 0 || fd >= FILE_MAX_FD ||
        g_files[fd].used == 0 || !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (g_files[fd].used == 6) {
        kernel_memfd_t *memfd = g_memfds[fd];
        if (memfd == NULL) {
            return (int32_t)OS_STATUS_INVALID_ARG;
        }
        uint32_t new_size = (uint32_t)length;
        if ((new_size < memfd->size && (memfd->seals & FILE_SEAL_SHRINK) != 0u) ||
            (new_size > memfd->size && (memfd->seals & FILE_SEAL_GROW) != 0u)) {
            return (int32_t)OS_STATUS_ACCESS_DENIED; /* EPERM in Linux terms */
        }
        if (memfd->shm_handle >= 0) {
            /* Backed by a shared-memory object. The object itself cannot be
             * resized once other processes may have it mapped, so growth is
             * served out of the headroom reserved when the memfd was promoted
             * (see below). Within that, growing is just a bookkeeping change:
             * the pages are already there and every existing mapping already
             * covers them. Beyond it there is nothing honest to do.
             *
             * A wl_shm pool is grown, not recreated: libwayland-cursor and
             * GDK both call posix_fallocate() on the same fd and then send
             * wl_shm_pool.resize, so refusing to grow left every Wayland
             * client without buffers. */
            uint32_t capacity = shared_memory_size(memfd->shm_handle);
            if (new_size > capacity) {
                return (int32_t)OS_STATUS_NOT_SUPPORTED;
            }
            memfd->size = new_size;
            return 0;
        }
        if (new_size == 0u) {
            memfd->size = 0u;
            memfd->offset = 0u;
            return 0;
        }
        /* First non-zero size: promote to a shared-memory backing so the
         * mapping is cross-process coherent and the fd is SCM_RIGHTS-able.
         * Reserve headroom while we still can -- the object is unmapped and
         * unshared at this instant, and it is the last moment at which its
         * size can change (see the grow path above). Round up to a power of
         * two, at least 1 MiB: a wl_shm pool starts at one buffer and grows
         * as the surface does, and every doubling then costs nothing. */
        uint32_t reservation = 1u << 20;
        while (reservation < new_size) {
            if (reservation > (UINT32_MAX >> 1)) { reservation = new_size; break; }
            reservation <<= 1;
        }
        int32_t handle = shared_memory_create(reservation);
        if (handle < 0) {
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        if (memfd->data != NULL) {
            /* Anything written before the promotion is dropped here: a memfd
             * is sized (ftruncate/fallocate) before it is filled on every
             * path that reaches us, and shared pages start zeroed. */
            free(memfd->data);
            memfd->data = NULL;
            memfd->capacity = 0u;
        }
        memfd->shm_handle = handle;
        memfd->size = new_size;
        memfd->offset = 0u;
        return 0;
    }
    if (g_files[fd].used != 1) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL || file->writable == 0u) {
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    if (!vfs_truncate(&file->file, (uint32_t)length)) {
        return length > file->file.size
                   ? (int32_t)open_file_write_error(file, length - file->file.size)
                   : (int32_t)OS_STATUS_IO_ERROR;
    }
    file->file.size = (uint32_t)length;
    if (file->offset > file->file.size) file->offset = file->file.size;
    open_file_cache_invalidate(file);
    return 0;
}

/* fcntl(F_ADD_SEALS). Seals only exist on memfds; everything else is EINVAL,
 * which is what Linux says too. Adding to an already-F_SEAL_SEAL'd memfd is
 * refused. Returns 0, or a negative os_status_t. */
int32_t syscall_memfd_add_seals(int32_t fd, uint32_t seals)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_MEMFD ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if ((seals & ~FILE_SEAL_ALL) != 0u) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t rc = 0;
    if ((g_memfds[fd]->seals & FILE_SEAL_SEAL) != 0u) {
        rc = (int32_t)OS_STATUS_ACCESS_DENIED;
    } else {
        g_memfds[fd]->seals |= seals;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return rc;
}

/* fcntl(F_GET_SEALS). Returns the seal mask, or a negative os_status_t. */
int32_t syscall_memfd_get_seals(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_MEMFD ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    return (int32_t)g_memfds[fd]->seals;
}

/* 1 when `fd` is one of 0/1/2 still naming the console for the calling
 * process (no table entry, and not closed by it) -- see g_std_closed. */
int syscall_file_std_is_console(int32_t fd)
{
    if (fd < 0 || fd > 2 || g_files[fd].used != 0) {
        return 0;
    }
    return !std_fd_is_closed_by(fd, process_get_current_pid());
}

int32_t syscall_file_get_status_flags(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_FAULT;
    }
    return (int32_t)g_files[fd].status_flags;
}

int32_t syscall_file_set_status_flags(int32_t fd, uint32_t flags)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_FAULT;
    }
    uint32_t preserved = g_files[fd].status_flags & FILE_O_ACCMODE;
    g_files[fd].status_flags =
        preserved | (flags & (FILE_O_APPEND | FILE_O_NONBLOCK));
    return 0;
}

int32_t syscall_file_get_descriptor_flags(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_FAULT;
    }
    return (int32_t)g_files[fd].descriptor_flags;
}

int32_t syscall_file_set_descriptor_flags(int32_t fd, uint32_t flags)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_FAULT;
    }
    g_files[fd].descriptor_flags = flags & FILE_FD_CLOEXEC;
    return 0;
}

int64_t syscall_file_available(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_FAULT;
    }
    if (g_files[fd].used == 1) {
        kernel_open_file_t *file = fd_open_file(fd);
        if (file == NULL) return (int64_t)OS_STATUS_FAULT;
        open_file_sync_size(file);
        return file->offset < file->file.size ?
            (int64_t)(file->file.size - file->offset) : 0;
    }
    if (g_files[fd].used == 5) {
        kernel_timerfd_t *timerfd = &g_timerfds[fd];
        uint64_t now_ms = timer_ms_now();
        if (timerfd->armed != 0u && timerfd->next_deadline_ms <= now_ms) {
            if (timerfd->interval_ms == 0u) {
                return 1; /* one-shot: exactly one expiration pending */
            }
            uint64_t extra = (now_ms - timerfd->next_deadline_ms) / timerfd->interval_ms + 1u;
            return (int64_t)extra;
        }
        return 0;
    }
    if (g_files[fd].used == 6) {
        kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
        return memfd->offset < memfd->size ? (int64_t)(memfd->size - memfd->offset) : 0;
    }
    if (g_files[fd].used == 7) {
        kernel_signalfd_t *signalfd = &g_signalfds[fd];
        if (signalfd->mask != 0u &&
            ((uint64_t)process_get_current_pending_signals() & signalfd->mask) != 0u) {
            return 1;
        }
        return 0;
    }
    int is_read_end = 0;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &is_read_end);
    if (pipe == NULL || !is_read_end) return 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&pipe->lock);
    int64_t available = (int64_t)pipe->count;
    spinlock_unlock(&pipe->lock);
    irq_restore(irq_flags);
    return available;
}

int64_t syscall_timerfd_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    kernel_timerfd_t *timerfd = &g_timerfds[fd];
    uint64_t now_ms = timer_ms_now();
    uint64_t expirations = 0;

    if (timerfd->armed != 0u && timerfd->next_deadline_ms <= now_ms) {
        if (timerfd->interval_ms == 0u) {
            /* One-shot: fires once, then disarms. Re-arming is
             * timerfd_settime()'s job, and the caller will do exactly that
             * after reading the expiration - that is the whole pattern. */
            expirations = 1u;
            timerfd->armed = 0u;
            timerfd->next_deadline_ms = 0u;
        } else {
            expirations = (now_ms - timerfd->next_deadline_ms) / timerfd->interval_ms + 1u;
            timerfd->next_deadline_ms =
                timerfd->next_deadline_ms + expirations * timerfd->interval_ms;
            if (timerfd->next_deadline_ms <= now_ms) {
                timerfd->next_deadline_ms = now_ms + timerfd->interval_ms;
            }
        }
    }

    if (expirations == 0u || len < sizeof(uint64_t)) {
        return (int64_t)OS_STATUS_WOULD_BLOCK;
    }
    uint64_t raw_value = expirations;
    memcpy(buffer, &raw_value, sizeof(raw_value));
    return (int64_t)sizeof(raw_value);
}

int64_t syscall_memfd_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (memfd->shm_handle >= 0) {
        /* shm-backed memfds are meant to be mmap'd, not read()/write()'n.
         * No consumer does this today (Wayland's wl_shm always mmaps). */
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    if (memfd->offset >= memfd->size) {
        return 0;
    }
    uint64_t avail = (uint64_t)(memfd->size - memfd->offset);
    if (len > avail) len = avail;
    memcpy(buffer, memfd->data + memfd->offset, (size_t)len);
    memfd->offset += (uint32_t)len;
    return (int64_t)len;
}

int64_t syscall_memfd_write(int32_t fd, const uint8_t *buffer, uint64_t len)
{
    /* A memfd sealed against writes must refuse them. Linux answers EPERM, and
     * Mojo depends on it: mojo::core::CreateSealedMemFD() seals the buffer and
     * then CHECKs that the seal actually bites (channel_linux.cc:947). */
    if (fd >= 0 && fd < FILE_MAX_FD && g_memfds[fd] != NULL &&
        (g_memfds[fd]->seals & (FILE_SEAL_WRITE | FILE_SEAL_FUTURE_WRITE)) != 0u) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }

    kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (memfd->shm_handle >= 0) {
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    uint64_t end = (uint64_t)memfd->offset + len;
    if (end > (uint64_t)memfd->capacity) {
        uint32_t new_capacity = memfd->capacity == 0u ? 4096u : memfd->capacity;
        while ((uint64_t)new_capacity < end) {
            new_capacity *= 2u;
        }
        uint8_t *resized = malloc(new_capacity);
        if (resized == NULL) {
            return (int64_t)OS_STATUS_LIMIT_REACHED;
        }
        if (memfd->data != NULL) {
            memcpy(resized, memfd->data, memfd->size);
            free(memfd->data);
        }
        memfd->data = resized;
        memfd->capacity = new_capacity;
    }
    memcpy(memfd->data + memfd->offset, buffer, (size_t)len);
    memfd->offset += (uint32_t)len;
    if (memfd->offset > memfd->size) {
        memfd->size = memfd->offset;
    }
    return (int64_t)len;
}

int64_t syscall_memfd_pread(int32_t fd, uint8_t *buffer, uint64_t len,
                            uint64_t position)
{
    kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (memfd->shm_handle >= 0) {
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    if (position >= (uint64_t)memfd->size) {
        return 0;
    }
    uint64_t avail = (uint64_t)memfd->size - position;
    if (len > avail) len = avail;
    memcpy(buffer, memfd->data + position, (size_t)len);
    return (int64_t)len;
}

int64_t syscall_memfd_pwrite(int32_t fd, const uint8_t *buffer, uint64_t len,
                             uint64_t position)
{
    if (position > 0xFFFFFFFFull) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    uint32_t saved = memfd->offset;
    memfd->offset = (uint32_t)position;
    int64_t rc = syscall_memfd_write(fd, buffer, len);
    memfd->offset = saved;
    return rc;
}

int64_t syscall_signalfd_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    kernel_signalfd_t *signalfd = &g_signalfds[fd];
    if (len < 128u) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    uint64_t pending = process_get_current_pending_signals() & signalfd->mask;
    int32_t signum = -1;
    for (uint32_t bit = 1; bit < 64u; ++bit) {
        if ((pending & (1u << bit)) != 0u) {
            signum = (int32_t)bit;
            break;
        }
    }
    if (signum < 0) {
        return (int64_t)OS_STATUS_WOULD_BLOCK;
    }
    (void)process_consume_pending_signal(signum);

    memset(buffer, 0, 128u);
    uint32_t *fields = (uint32_t *)(void *)buffer;
    fields[0] = (uint32_t)signum;
    fields[1] = 0;
    fields[2] = 1;
    fields[3] = (uint32_t)process_get_current_pid();
    fields[4] = 0;
    fields[6] = (uint32_t)process_get_current_tid();
    return 128;
}

int32_t syscall_file_register_dir(const char *path)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t vfs_handle = vfs_opendir(path);
    if (vfs_handle < 0) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }

    int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd >= 0) {
        g_files[fd].used = FILE_USED_DIR;
        g_files[fd].owner_pid = current_pid;
        g_files[fd].open_index = -1;
        g_files[fd].status_flags = 0;
        g_files[fd].descriptor_flags = 0;
        result = fd;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

    if (result >= 0) {
        uint64_t dir_irq = irq_save_disable();
        spinlock_lock(&g_dir_table_lock);
        for (int32_t i = 0; i < FILE_MAX_DIR_HANDLE; ++i) {
            if (g_dirs[i].used == 0) {
                /* 2 = owned by a descriptor (see DIR_USED_BY_FD). */
                g_dirs[i].used = DIR_USED_BY_FD;
                g_dirs[i].owner_pid = current_pid;
                g_dirs[i].vfs_handle = vfs_handle;
                strncpy(g_dirs[i].path, path, FILE_DIR_PATH_MAX - 1u);
                g_dirs[i].path[FILE_DIR_PATH_MAX - 1u] = '\0';
                spinlock_lock(&g_file_table_lock);
                g_files[result].open_index = i;
                spinlock_unlock(&g_file_table_lock);
                spinlock_unlock(&g_dir_table_lock);
                irq_restore(dir_irq);
                return result;
            }
        }
        spinlock_unlock(&g_dir_table_lock);
        irq_restore(dir_irq);
        (void)syscall_file_close(result);
        result = (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    if (result < 0) {
        (void)vfs_closedir(vfs_handle);
    }
    return result;
}

int32_t syscall_file_get_dir_path(int32_t fd, char *out, uint32_t size)
{
    if (fd < 0 || fd >= FILE_MAX_FD || out == NULL || size == 0u ||
        g_files[fd].used != FILE_USED_DIR ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t dir_index = g_files[fd].open_index;
    if (dir_index < 0 || dir_index >= FILE_MAX_DIR_HANDLE ||
        g_dirs[dir_index].used == 0 || g_dirs[dir_index].path[0] == '\0') {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_dir_table_lock);
    strncpy(out, g_dirs[dir_index].path, size - 1u);
    out[size - 1u] = '\0';
    spinlock_unlock(&g_dir_table_lock);
    irq_restore(irq_flags);
    return 0;
}

int32_t syscall_file_get_dir_dirent(int32_t fd, vfs_dirent_t *out_entry)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_DIR ||
        out_entry == NULL || !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t dir_index = g_files[fd].open_index;
    if (dir_index < 0 || dir_index >= FILE_MAX_DIR_HANDLE ||
        g_dirs[dir_index].used == 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (g_dirs[dir_index].has_pending != 0u) {
        *out_entry = g_dirs[dir_index].pending;
        g_dirs[dir_index].has_pending = 0u;
        return 1;
    }
    return vfs_readdir(g_dirs[dir_index].vfs_handle, out_entry);
}

int32_t syscall_file_unget_dir_dirent(int32_t fd, const vfs_dirent_t *entry)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_DIR ||
        entry == NULL || !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t dir_index = g_files[fd].open_index;
    if (dir_index < 0 || dir_index >= FILE_MAX_DIR_HANDLE ||
        g_dirs[dir_index].used == 0 || g_dirs[dir_index].has_pending != 0u) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    g_dirs[dir_index].pending = *entry;
    g_dirs[dir_index].has_pending = 1u;
    return 0;
}

int32_t syscall_file_get_file_info(int32_t fd, vfs_file_t *file_out,
                                   uint32_t *writable_out)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (g_files[fd].used == FILE_USED_MEMFD) {
        kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
        if (file_out != NULL) {
            memset(file_out, 0, sizeof(*file_out));
            file_out->size = memfd->size;
        }
        if (writable_out != NULL) *writable_out = 1u;
        return 0;
    }
    if (g_files[fd].used != FILE_USED_FILE) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    open_file_sync_size(file);
    if (file_out != NULL) *file_out = file->file;
    if (writable_out != NULL) *writable_out = file->writable;
    return 0;
}

int32_t syscall_file_create_timerfd(bool realtime)
{
    int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd >= 0) {
        g_files[fd].used = FILE_USED_TIMERFD;
        g_files[fd].owner_pid = current_pid;
        g_files[fd].open_index = -1;
        g_files[fd].status_flags = 0;
        g_files[fd].descriptor_flags = 0;
        memset(&g_timerfds[fd], 0, sizeof(g_timerfds[fd]));
        g_timerfds[fd].used = 1;
        g_timerfds[fd].owner_pid = current_pid;
        g_timerfds[fd].realtime = realtime ? 1u : 0u;
        result = fd;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return result;
}

/* Whole milliseconds, rounded up: a timer may expire late (this one counts
 * in ms) but never early. Rounding down made a 16.6 ms frame timer fire at
 * 16 ms, and a loop that then re-armed it for the 0.6 ms left got a
 * deadline of "now" -- a spin until the real deadline passed. */
static uint64_t timerfd_ms_ceil(uint64_t sec, uint64_t nsec)
{
    return sec * 1000u + (nsec + 999999u) / 1000000u;
}

int32_t syscall_file_timerfd_settime(int32_t fd,
                                     uint32_t flags,
                                     uint64_t it_value_sec,
                                     uint64_t it_value_nsec,
                                     uint64_t it_interval_sec,
                                     uint64_t it_interval_nsec)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_TIMERFD ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    kernel_timerfd_t *timerfd = &g_timerfds[fd];
    uint64_t interval_ms = timerfd_ms_ceil(it_interval_sec, it_interval_nsec);
    if (it_value_sec == 0u && it_value_nsec == 0u) {
        timerfd->next_deadline_ms = 0;
        timerfd->interval_ms = 0;
        timerfd->armed = 0;
        return 0;
    }
    uint64_t now_ms = timer_ms_now();
    uint64_t value_ms = timerfd_ms_ceil(it_value_sec, it_value_nsec);
    if ((flags & SYSCALL_FILE_TIMERFD_ABSTIME) != 0u) {
        /* An absolute time on the timer's clock: the monotonic clock is
         * timer_ms_now() itself; a realtime one is converted through the
         * current offset between the two. A deadline already past expires
         * at once, as on Linux. */
        uint64_t clock_now_ms = now_ms;
        if (timerfd->realtime != 0u) {
            int64_t real_ns = clock_realtime_ns();
            clock_now_ms = real_ns > 0 ? (uint64_t)real_ns / 1000000u : 0u;
        }
        timerfd->next_deadline_ms = value_ms > clock_now_ms ?
            now_ms + (value_ms - clock_now_ms) : now_ms;
    } else {
        timerfd->next_deadline_ms = now_ms + value_ms;
    }
    timerfd->interval_ms = interval_ms;
    timerfd->armed = 1;
    return 0;
}

/* True when `fd` is a timerfd with an armed deadline; *deadline_ms_out (when
 * not NULL) receives the absolute ms time of its next expiration.
 *
 * The wait paths (epoll_wait/ppoll/select) use this to cap their park: a
 * timerfd is the one readiness source that cannot call poll_wait_notify() --
 * it becomes readable when its deadline passes, and nothing runs at that
 * instant to say so. Every other source either notifies or is readable by
 * inspection, so capping at the nearest armed deadline costs nothing and
 * lets the idle backoff sleep through everything else. */
bool syscall_timerfd_deadline_ms(int32_t fd, uint64_t *deadline_ms_out)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_TIMERFD) {
        return false;
    }
    kernel_timerfd_t *timerfd = &g_timerfds[fd];
    if (timerfd->armed == 0u) {
        return false;
    }
    if (deadline_ms_out != NULL) {
        *deadline_ms_out = timerfd->next_deadline_ms;
    }
    return true;
}

int32_t syscall_file_timerfd_gettime(int32_t fd,
                                     uint64_t *it_value_sec_out,
                                     uint64_t *it_value_nsec_out,
                                     uint64_t *it_interval_sec_out,
                                     uint64_t *it_interval_nsec_out)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_TIMERFD ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    kernel_timerfd_t *timerfd = &g_timerfds[fd];
    uint64_t now_ms = timer_ms_now();
    uint64_t remain_ms = 0;
    if (timerfd->armed != 0u && timerfd->next_deadline_ms > now_ms) {
        remain_ms = timerfd->next_deadline_ms - now_ms;
    }
    if (it_value_sec_out != NULL) *it_value_sec_out = remain_ms / 1000u;
    if (it_value_nsec_out != NULL) *it_value_nsec_out = (remain_ms % 1000u) * 1000000u;
    if (it_interval_sec_out != NULL) *it_interval_sec_out = timerfd->interval_ms / 1000u;
    if (it_interval_nsec_out != NULL) {
        *it_interval_nsec_out = (timerfd->interval_ms % 1000u) * 1000000u;
    }
    return 0;
}

int32_t syscall_file_create_memfd(const char *name)
{
    (void)name;
    /* Allocated outside the table lock: this call arrives with interrupts
     * off, and the kernel heap has no business being reached from there. */
    kernel_memfd_t *obj = memfd_new();
    if (obj == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd >= 0) {
        g_files[fd].used = FILE_USED_MEMFD;
        g_files[fd].owner_pid = current_pid;
        g_files[fd].open_index = -1;
        g_files[fd].status_flags = FILE_O_RDWR;
        g_files[fd].descriptor_flags = 0;
        g_memfds[fd] = obj;
        result = fd;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    if (result < 0) {
        memfd_release_obj(obj); /* no descriptor took it */
    }
    return result;
}

/* True when `fd` names a memfd, promoted to shared memory or not. */
/* For diagnostics only: what kind of object global fd `fd` is, as a letter --
 * 'f' file (tmpfs 't'), 'd' directory, 'r'/'w' pipe end, 'T' timerfd,
 * 'm' memfd, 's' signalfd, '?' anything else in this table, 0 unused. */
char syscall_file_debug_kind(int32_t fd, const char **prefix_out, uint32_t *size_out)
{
    if (prefix_out != NULL) *prefix_out = NULL;
    if (size_out != NULL) *size_out = 0u;
    if (fd < 0 || fd >= FILE_MAX_FD) {
        return 0;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    char k = 0;
    switch (g_files[fd].used) {
    case 0: k = 0; break;
    case FILE_USED_FILE: {
        /* tmpfs by its share_map hook: a mounted driver is a copy, so its
         * address never matches tmpfs_vfs_get_driver() (TmpFS.c). */
        kernel_open_file_t *of = fd_open_file(fd);
        const vfs_driver_t *drv = of != NULL ? of->file.fs_driver : NULL;
        k = (drv != NULL && drv->share_map == tmpfs_share_mapping) ? 't' : 'f';
        if (drv != NULL && prefix_out != NULL) *prefix_out = drv->prefix;
        if (of != NULL && size_out != NULL) *size_out = of->file.size;
        break;
    }
    case 2: k = 'r'; break;
    case 3: k = 'w'; break;
    case FILE_USED_DIR: k = 'd'; break;
    case FILE_USED_TIMERFD: k = 'T'; break;
    case FILE_USED_MEMFD: k = 'm'; break;
    case FILE_USED_SIGNALFD: k = 's'; break;
    default: k = '?'; break;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return k;
}

int syscall_file_is_memfd(int32_t fd)
{
    return fd >= 0 && fd < FILE_MAX_FD && g_files[fd].used == FILE_USED_MEMFD;
}

/* Handle of the shared-memory object backing memfd `fd` (owned by the
 * caller), or -1 if `fd` is not an shm-backed memfd. */
int32_t syscall_memfd_shm_handle(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t handle = -1;
    /* Ownership has to be the same test every other fd operation uses: a
     * descriptor belongs to a process, and this kernel gives each thread its
     * own pid, so a raw owner_pid comparison refused the very handoff this
     * function exists for -- GTK creates the wl_shm memfd on one thread and
     * passes it over AF_UNIX from another. */
    if (g_files[fd].used == FILE_USED_MEMFD &&
        fd_is_owned_by_current_process(fd)) {
        handle = g_memfds[fd]->shm_handle;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return handle;
}

int32_t syscall_memfd_install_shm(int32_t handle, uint32_t status_flags)
{
    kernel_memfd_t *obj = memfd_new();
    if (obj == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    /* Already shm-backed from birth: there is no promotion to wait for. */
    obj->shm_handle = handle;
    obj->size = shared_memory_size(handle);
    int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd >= 0) {
        g_files[fd].used = FILE_USED_MEMFD;
        g_files[fd].owner_pid = current_pid;
        g_files[fd].open_index = -1;
        /* As given: O_RDONLY is 0 and must survive (see UnixSocket.c). */
        g_files[fd].status_flags = status_flags;
        g_files[fd].descriptor_flags = 0;
        g_memfds[fd] = obj;
        result = fd;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    if (result < 0) {
        /* The shared-memory reference this object adopted is the caller's
         * to hand over, so drop it here -- and let go of the object. */
        obj->shm_handle = -1;
        memfd_release_obj(obj);
    }
    return result;
}

/* Send-side counterpart of syscall_memfd_shm_handle(): wrap a shared-memory
 * object the caller owns in a fresh memfd so it can be passed to another
 * process over SCM_RIGHTS. Takes its own reference, so closing the fd (or the
 * process dying) leaves the caller's original handle intact. */
int32_t syscall_memfd_from_shm(int32_t handle)
{
    if (handle < 0 || shared_memory_size(handle) == 0u) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (shared_memory_addref(handle) != 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    int32_t fd = syscall_memfd_install_shm(handle, FILE_O_RDWR);
    if (fd < 0) {
        (void)shared_memory_release(handle);
    }
    return fd;
}

int32_t syscall_file_create_signalfd(uint64_t mask)
{
    int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd >= 0) {
        g_files[fd].used = FILE_USED_SIGNALFD;
        g_files[fd].owner_pid = current_pid;
        g_files[fd].open_index = -1;
        g_files[fd].status_flags = 0;
        g_files[fd].descriptor_flags = 0;
        memset(&g_signalfds[fd], 0, sizeof(g_signalfds[fd]));
        g_signalfds[fd].used = 1;
        g_signalfds[fd].owner_pid = current_pid;
        g_signalfds[fd].mask = mask;
        result = fd;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return result;
}

int32_t syscall_file_signalfd_set_mask(int32_t fd, uint64_t mask)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_SIGNALFD ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    g_signalfds[fd].mask = mask;
    return 0;
}

/* ---- character-device fds (/dev/dri/card0, /dev/input/event*) ------------ */

/* A pty fd has to be recognised before the Linux compat layer's blanket
 * "no fd here is a real tty" answer for TCGETS/TIOCGWINSZ/... -- that answer
 * is right for a serial console fd and wrong for the one thing in the system
 * that IS a terminal. */
int32_t syscall_file_is_pty(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1 ||
        !fd_is_owned_by_current_process(fd)) {
        return 0;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    return (file != NULL && devfs_file_is_pty(&file->file)) ? 1 : 0;
}

int32_t syscall_file_is_chardev(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1 ||
        !fd_is_owned_by_current_process(fd)) {
        return 0;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    return (file != NULL && vfs_file_is_chardev(&file->file)) ? 1 : 0;
}

int64_t syscall_file_ioctl(int32_t fd, uint64_t request, uint64_t arg)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    return vfs_dev_ioctl(&file->file, request, arg);
}

int64_t syscall_file_dev_mmap(int32_t fd, uint64_t offset, uint64_t length,
                              uint64_t prot, uint64_t flags)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    return vfs_dev_mmap(&file->file, offset, length, prot, flags);
}

void syscall_file_fork_inherit(int32_t parent_pid, int32_t child_pid)
{
    if (parent_pid < 0 || child_pid < 0) {
        return;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    for (int32_t fd = 0; fd < FILE_MAX_FD; ++fd) {
        if (g_files[fd].used == 0) continue;
        if (g_files[fd].owner_pid != parent_pid &&
            !fd_extra_owner_test(&g_files[fd], parent_pid)) {
            continue;
        }
        fd_extra_owner_set(&g_files[fd], child_pid);
    }
    /* A closed descriptor stays closed across fork, like an open one stays
     * open: the child of xterm's fork closes 0/1/2 *after* forking, but a
     * child that inherits an already-closed stdio must see it closed too. */
    if (parent_pid < OS_CONFIG_PROCESS_MAX_COUNT &&
        child_pid < OS_CONFIG_PROCESS_MAX_COUNT) {
        g_std_closed[child_pid] = g_std_closed[parent_pid];
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

    /* Directory handles are per-process and not shared: POSIX opendir() state
     * is not inherited in a useful way here, and nothing in tree relies on it. */
}
