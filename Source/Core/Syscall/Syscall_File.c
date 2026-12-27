#include <string.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <math.h>
#include <assert.h>

#include "Syscall_File.h"
#include "Poll_Wait.h"
#include "FileLock.h"

#include "Kernel/Status.h"
#include "Core/VFS/VFS.h"
#include "Core/VFS/MemfdFS.h"
#include "Core/VFS/VFS_Access.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/DevFS.h"
#include "Core/VFS/ProcFS.h"
#include "Core/VFS/TmpFS.h"
#include "Core/Process/ProcessHandle.h"
#include "Core/Syscall/Syscall_Epoll.h"
#include "Core/Syscall/Syscall_Socket.h"
#include "Core/VFS/Fanotify.h"
#include "Core/VFS/FsNotify.h"
#include "Kernel/Config.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessScheduler.h"
#include "Core/Sync/SleepLock.h"
#include "Core/Sync/Spinlock.h"
#include "Core/Timer/Timer.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Core/Memory/SharedMemory.h"
#include "IPC/UnixSocket.h"
#include "Debug/Serial/Serial.h"

enum {
    FILE_MAX_FD = FILE_MAX_FD_CONFIG,
    FILE_MAX_DIR_HANDLE = FILE_MAX_DIR_HANDLE_CONFIG
};

#define FILE_MESSAGE_MAX  (64u * 1024u)
#define MESSAGE_NONE      (-11)
#define MESSAGE_NO_MEMORY (-12)
#define MESSAGE_FAULT     (-14)

#define FILE_IO_CHUNK_SIZE   (128U * 1024U)
#define FILE_READ_CACHE_SIZE 4096U

#define FILE_FD_HOLE_START 512U
#define FILE_FD_HOLE_END   1024U
#define FILE_READ_DIRECT_THRESHOLD FILE_READ_CACHE_SIZE
#define FILE_SEEK_SET        0
#define FILE_SEEK_CUR        1
#define FILE_SEEK_END        2
#define FILE_SEEK_DATA       3
#define FILE_SEEK_HOLE       4
#define FILE_NO_SUCH_OFFSET  (-6)
#define FILE_O_ACCMODE       0x0003u
#define FILE_O_WRONLY        0x0001u
#define FILE_O_RDWR          0x0002u
#define FILE_O_TRUNC         0x0200u
#define FILE_O_APPEND        0x0400u
#define FILE_O_NONBLOCK      0x0800u
#define FILE_O_CLOEXEC       0x80000u
#define FILE_O_PATH          0x200000u

#define FILE_SEAL_SEAL         0x0001u
#define FILE_SEAL_SHRINK       0x0002u
#define FILE_SEAL_GROW         0x0004u
#define FILE_SEAL_WRITE        0x0008u
#define FILE_SEAL_FUTURE_WRITE 0x0010u
#define FILE_SEAL_ALL          0x001Fu
#define FILE_FD_CLOEXEC      0x0001u
#define MEMFD_COPY_MAX         (64u << 20)

#define PIPE_MAX_COUNT       2048
#define DIR_DOT_ENTRIES      2u
#define DIR_CANNOT_READ      (-21)

#define PIPE_BUF_SIZE        65536u
#define PIPE_ATOMIC_SIZE     4096u
#define PIPE_SIGNAL_BROKEN   13
#define PIPE_NO_READER       (-6)
#define PIPE_NO_PEER_YET     (-11)
#define PIPE_CANNOT_SEEK     (-29)
#define PIPE_CAPACITY_MAX    (1024u * 1024u)

#define FD_OWNER_WORDS ((OS_CONFIG_PROCESS_MAX_COUNT + 63) / 64)

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    int32_t open_index;
    uint32_t status_flags;
    uint32_t descriptor_flags;

    uint32_t inflight;
    uint32_t writers_seen;
    uint64_t extra_owners[FD_OWNER_WORDS];
} kernel_file_t;

typedef struct {
    uint8_t used;
    uint8_t writable;
    bool gone;
    vfs_file_t file;
    uint64_t offset;
    uint32_t refcount;
    uint8_t cache_valid;
    uint32_t cache_generation;
    uint64_t cache_offset;
    uint32_t cache_size;

    sleep_lock_t io_lock;

    uint8_t *cache_data;

    char *path;
    char *real_path;
    bool behind_read_only_mount;
    bool quiet;
} kernel_open_file_t;

#define FILE_DIR_PATH_MAX 256u

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    int32_t vfs_handle;

    char path[FILE_DIR_PATH_MAX];
    char real_path[FILE_DIR_PATH_MAX];
    bool quiet;

    uint8_t has_pending;
    vfs_dirent_t pending;
    uint64_t position;
} kernel_dir_t;

typedef struct {
    uint8_t  in_use;
    uint8_t *data;
    uint32_t read_pos;
    uint32_t write_pos;
    uint32_t count;
    uint16_t reader_count;
    uint16_t writer_count;
    spinlock_t lock;

    poll_wait_chan_t rchan;
    poll_wait_chan_t wchan;

    uint32_t write_seq;
    uint32_t capacity;
    uint32_t reader_opens;
    uint32_t writer_opens;
    uint64_t number;

    char *path;
    vfs_file_t node;
} kernel_pipe_t;

enum {
    PIPE_READS = 1u,
    PIPE_WRITES = 2u,
};

typedef struct {
    int32_t pipe;
    int32_t owner_pid;
    uint32_t ends;
    uint32_t peers_seen;
} pipe_opening_t;

enum {
    FILE_USED_FILE     = 1,
    FILE_USED_PIPE_R   = 2,
    FILE_USED_PIPE_W   = 3,
    FILE_USED_DIR      = 4,
    FILE_USED_TIMERFD  = 5,
    FILE_USED_MEMFD    = 6,
    FILE_USED_SIGNALFD = 7,
    FILE_USED_INOTIFY  = 8,
    FILE_USED_FANOTIFY = 9,
    FILE_USED_PROCESS  = 10,
    FILE_USED_PIPE_BOTH = 11,
};

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    uint64_t next_deadline_ns;
    uint64_t interval_ns;

    uint8_t armed;

    uint8_t realtime;
} kernel_timerfd_t;

typedef struct {
    uint8_t *data;
    uint32_t size;
    uint32_t capacity;
    int32_t shm_handle;
    uint32_t seals;
    uint32_t refs;
    uint64_t number;
} memfd_content_t;

typedef struct {
    memfd_content_t *content;
    uint32_t offset;
    uint32_t refs;
} kernel_memfd_t;

typedef struct {
    uint8_t used;
    int32_t owner_pid;
    uint64_t mask;
} kernel_signalfd_t;

#define SIGNALFD_RECORD_BYTES 128u

static uint8_t g_std_closed[OS_CONFIG_PROCESS_MAX_COUNT];

static kernel_file_t g_files[FILE_MAX_FD];
static kernel_open_file_t g_open_files[FILE_MAX_FD];
static kernel_dir_t g_dirs[FILE_MAX_DIR_HANDLE];

#define DIR_USED_BY_HANDLE 1u
#define DIR_USED_BY_FD     2u
static kernel_pipe_t g_pipes[PIPE_MAX_COUNT];
static pipe_opening_t g_pipe_openings[OS_CONFIG_PROCESS_MAX_COUNT];
static int32_t g_pipe_left;
static kernel_timerfd_t g_timerfds[FILE_MAX_FD];
static kernel_memfd_t *g_memfds[FILE_MAX_FD];
static kernel_signalfd_t g_signalfds[FILE_MAX_FD];

static void memfd_content_release(memfd_content_t *content)
{
    if (content == NULL || --content->refs != 0u) {
        return;
    }
    if (content->shm_handle >= 0) {
        (void)shared_memory_release(content->shm_handle);
    } else {
        free(content->data);
    }
    free(content);
}

static kernel_memfd_t *memfd_view(memfd_content_t *content)
{
    kernel_memfd_t *m = (kernel_memfd_t *)malloc(sizeof(*m));
    if (m == NULL) {
        return NULL;
    }
    memset(m, 0, sizeof(*m));
    m->content = content;
    m->refs = 1u;
    ++content->refs;
    return m;
}

static uint64_t next_object_number(void)
{
    static uint64_t last;
    return __atomic_add_fetch(&last, 1u, __ATOMIC_RELAXED);
}

static kernel_memfd_t *memfd_new(void)
{
    memfd_content_t *content = (memfd_content_t *)malloc(sizeof(*content));
    if (content == NULL) {
        return NULL;
    }
    memset(content, 0, sizeof(*content));
    content->shm_handle = -1;
    content->number = next_object_number();
    kernel_memfd_t *m = memfd_view(content);
    if (m == NULL) {
        free(content);
    }
    return m;
}

static kernel_memfd_t *memfd_alias(kernel_memfd_t *m)
{
    if (m != NULL) {
        ++m->refs;
    }
    return m;
}

static void memfd_release_obj(kernel_memfd_t *m)
{
    if (m == NULL || --m->refs != 0u) {
        return;
    }
    memfd_content_release(m->content);
    free(m);
}
static spinlock_t g_file_table_lock;
static spinlock_t g_dir_table_lock;

static kernel_pipe_t *find_pipe_for_fd(int32_t fd, uint32_t *ends_out);
static void pipe_join(kernel_pipe_t *pipe, uint32_t ends);
static void pipe_leave(int32_t index, uint32_t ends);
static uint32_t pipe_ends(uint32_t used);
static void pipe_wake_after_leaving(void);
static void pipe_opening_drop_locked(pipe_opening_t *opening);
static int32_t open_named_pipe(const char *path, vfs_file_t *node, uint64_t flags);
static void release_fd_locked(int32_t fd);
static int  fd_extra_owner_test(const kernel_file_t *f, int32_t pid);
static void fd_extra_owner_clear(kernel_file_t *f, int32_t pid);
static int  fd_promote_owner_locked(kernel_file_t *f);
static int64_t syscall_pipe_read(int32_t fd, uint8_t *buffer, uint64_t len);

static bool fd_never_waits(int32_t fd)
{
    return (g_files[fd].status_flags & FILE_O_NONBLOCK) != 0u || process_current_never_blocks();
}

static int64_t syscall_pipe_write(int32_t fd, const uint8_t *buffer, uint64_t len);

static int64_t dir_seek(int32_t fd, int64_t offset, int32_t whence);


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

static void open_file_sync_size(kernel_open_file_t *file)
{
    if (file == NULL || file->file.fs_driver == NULL) {
        return;
    }
    uint64_t now;
    if (file->file.fs_driver->media_kind == VFS_MEDIA_KIND_LIVE) {
        now = vfs_get_file_size(&file->file);
        file->file.size = now == VFS_SIZE_GONE ? 0u : now;
        file->gone = now == VFS_SIZE_GONE;
        open_file_cache_invalidate(file);
        return;
    }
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

static int open_file_cache_refill(kernel_open_file_t *file, uint64_t offset)
{
    if (file == NULL) {
        return 0;
    }

    if (offset >= file->file.size) {
        open_file_cache_invalidate(file);
        return 1;
    }

    const uint64_t remaining = file->file.size - offset;
    const uint32_t to_cache = remaining > FILE_READ_CACHE_SIZE ?
        (uint32_t)FILE_READ_CACHE_SIZE : (uint32_t)remaining;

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

static bool is_device(const vfs_file_t *file)
{
    const vfs_driver_t *driver = file->fs_driver;
    return driver != NULL &&
           (driver->dev_read != NULL || driver->dev_write != NULL || driver->block_device);
}

static void emit_for(const kernel_open_file_t *open_file, const char *path, uint32_t mask)
{
    if (open_file->quiet) {
        return;
    }
    if (is_device(&open_file->file)) {
        fsnotify_emit_device(path, mask);
    } else {
        fsnotify_emit(path, mask, false);
    }
}

static int32_t register_dir_as(const char *path, bool quiet);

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
    if (open_file->path != NULL) {
        emit_for(open_file, open_file->path,
                 open_file->writable != 0u ? FSNOTIFY_CLOSE_WRITE : FSNOTIFY_CLOSE_NOWRITE);
        free(open_file->path);
        free(open_file->real_path);
    }
    vfs_close_file(&open_file->file);
    free(open_file->cache_data);
    memset(open_file, 0, sizeof(*open_file));
}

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

static void release_fd_locked_for(int32_t fd, int32_t pid)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0) {
        return;
    }
    drop_record_locks_locked(fd, pid);
    if (g_files[fd].owner_pid == pid) {
        if (fd_promote_owner_locked(&g_files[fd])) {
            return;
        }
    } else if (fd_extra_owner_test(&g_files[fd], pid)) {
        fd_extra_owner_clear(&g_files[fd], pid);
        return;
    }
    if (g_files[fd].inflight != 0u) {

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
    } else if (pipe_ends(g_files[fd].used) != 0u) {
        pipe_leave(g_files[fd].open_index, pipe_ends(g_files[fd].used));
    } else if (g_files[fd].used == 4) {
        int32_t dir_index = g_files[fd].open_index;
        if (dir_index >= 0 && dir_index < FILE_MAX_DIR_HANDLE &&
            g_dirs[dir_index].used != 0u) {
            (void)vfs_closedir(g_dirs[dir_index].vfs_handle);
            if (!g_dirs[dir_index].quiet) {
                fsnotify_emit(g_dirs[dir_index].path, FSNOTIFY_CLOSE_NOWRITE, true);
            }
            memset(&g_dirs[dir_index], 0, sizeof(g_dirs[dir_index]));
        }
    } else if (g_files[fd].used == 5) {
        memset(&g_timerfds[fd], 0, sizeof(g_timerfds[fd]));
    } else if (g_files[fd].used == 6) {
        memfd_release_obj(g_memfds[fd]);
        g_memfds[fd] = NULL;
    } else if (g_files[fd].used == 7) {
        memset(&g_signalfds[fd], 0, sizeof(g_signalfds[fd]));
    } else if (g_files[fd].used == FILE_USED_INOTIFY) {
        fsnotify_release(g_files[fd].open_index);
    } else if (g_files[fd].used == FILE_USED_FANOTIFY) {
        fanotify_release(g_files[fd].open_index);
    } else if (g_files[fd].used == FILE_USED_PROCESS) {
        process_handle_release(g_files[fd].open_index);
    }

    memset(&g_files[fd], 0, sizeof(g_files[fd]));
    g_files[fd].open_index = -1;
}

static bool retain_instance(const kernel_file_t *file)
{
    switch (file->used) {
        case FILE_USED_INOTIFY:  fsnotify_retain(file->open_index); return true;
        case FILE_USED_FANOTIFY: fanotify_retain(file->open_index); return true;
        case FILE_USED_PROCESS:  process_handle_retain(file->open_index); return true;
        default: return false;
    }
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
    kernel_memfd_t *view = g_files[oldfd].used == FILE_USED_MEMFD
                               ? memfd_view(g_memfds[oldfd]->content) : NULL;
    int32_t newfd = g_files[oldfd].used != FILE_USED_MEMFD || view != NULL
                        ? allocate_fd_locked(0, self_pid) : -1;
    if (newfd < 0) {
        memfd_release_obj(view);
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    memcpy(&g_files[newfd], &g_files[oldfd], sizeof(g_files[newfd]));
    g_files[newfd].inflight = 0u;
    g_files[newfd].owner_pid = self_pid;
    memset(g_files[newfd].extra_owners, 0, sizeof(g_files[newfd].extra_owners));

    g_files[newfd].status_flags = (uint32_t)flags;
    g_files[newfd].descriptor_flags =
        ((flags & FILE_O_CLOEXEC) != 0u) ? FILE_FD_CLOEXEC : 0u;
    std_fd_mark_open(newfd, self_pid);

    if (g_files[newfd].used == FILE_USED_TIMERFD) {
        g_timerfds[newfd] = g_timerfds[oldfd];
    } else if (g_files[newfd].used == FILE_USED_MEMFD) {
        g_memfds[newfd] = view;
    } else if (g_files[newfd].used == FILE_USED_SIGNALFD) {
        g_signalfds[newfd] = g_signalfds[oldfd];
    } else {
        (void)retain_instance(&g_files[newfd]);
    }

    if (open_file != NULL) {
        open_file->refcount++;
    } else {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            const uint32_t access = (uint32_t)flags & FILE_O_ACCMODE;
            g_files[newfd].used = access == FILE_O_RDWR     ? FILE_USED_PIPE_BOTH
                                  : access == FILE_O_WRONLY ? FILE_USED_PIPE_W
                                                            : FILE_USED_PIPE_R;
            g_files[newfd].writers_seen = pipe->writer_opens;
            pipe_join(pipe, pipe_ends(g_files[newfd].used));
        }
    }

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return newfd;
}

#define DELETED_MARK " (deleted)"

static char *path_copy(const char *path)
{
    const size_t bytes = strlen(path) + 1u;
    char *copy = (char *)malloc(bytes);
    if (copy != NULL) {
        memcpy(copy, path, bytes);
    }
    return copy;
}

static char *real_path_copy(const char *path)
{
    char moved[FILE_DIR_PATH_MAX];
    bool read_only = false;
    return mount_translate(path, moved, sizeof(moved), &read_only) ? path_copy(moved) : NULL;
}

static void show_as_opened(int32_t fd, char *out, uint32_t size)
{
    if (strncmp(out, MOUNT_TMPFS_ROOT "/", sizeof(MOUNT_TMPFS_ROOT)) != 0) {
        return;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const kernel_open_file_t *file = fd_open_file(fd);
    if (file != NULL && file->path != NULL && strlen(file->path) < size) {
        strcpy(out, file->path);
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
}

bool syscall_file_get_path(int32_t fd, char *out, uint32_t size)
{
    char real[FILE_DIR_PATH_MAX];
    bool found = false;
    real[0] = '\0';
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const kernel_open_file_t *open_file = fd_open_file(fd);
    if (open_file != NULL && open_file->path != NULL && open_file->path[0] != '\0' &&
        strlen(open_file->path) < size) {
        strcpy(out, open_file->path);
        const char *from = open_file->real_path != NULL ? open_file->real_path : out;
        if (strlen(from) < sizeof(real)) strcpy(real, from);
        found = true;
    } else {
        const kernel_pipe_t *pipe = find_pipe_for_fd(fd, NULL);
        found = pipe != NULL && pipe->path != NULL && strlen(pipe->path) < size;
        if (found) (void)snprintf(real, sizeof(real), "%s", pipe->path);
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    if (found) {
        mount_express(real, out, size);
    }
    return found;
}

static void notify_open_file(int32_t fd, uint32_t mask)
{
    if (!fsnotify_active()) {
        return;
    }
    char path[FILE_DIR_PATH_MAX];
    const kernel_open_file_t *open_file = fd_open_file(fd);
    if (open_file != NULL && !open_file->quiet &&
        syscall_file_get_path(fd, path, sizeof(path))) {
        emit_for(open_file, path, mask);
        fsnotify_wake_readers();
    }
}

static bool may_read_now(int32_t fd)
{
    char path[FILE_DIR_PATH_MAX];
    const kernel_open_file_t *open_file = fanotify_active() ? fd_open_file(fd) : NULL;
    return open_file == NULL || open_file->quiet || is_device(&open_file->file) ||
           !syscall_file_get_path(fd, path, sizeof(path)) ||
           fanotify_ask(path, FANOTIFY_ACCESS_PERMISSION, false);
}

static bool path_is_dir(const char *path)
{
    const int32_t handle = vfs_opendir(path);
    if (handle < 0) {
        return false;
    }
    (void)vfs_closedir(handle);
    return true;
}

static bool path_is_file(const char *path)
{
    vfs_file_t file;
    if (!vfs_find_file(path, &file)) {
        return false;
    }
    vfs_release_lookup(&file);
    return true;
}

bool syscall_file_current_path(int32_t fd, char *out, uint32_t size)
{
    if (syscall_file_get_dir_path(fd, out, size) == 0) {
        return path_is_dir(out);
    }
    vfs_file_t opened;
    vfs_file_t named;
    if (syscall_file_is_chardev(fd) || syscall_file_get_file_info(fd, &opened, NULL) != 0 ||
        !syscall_file_get_path(fd, out, size) || !vfs_find_file(out, &named)) {
        return false;
    }
    const bool same = named.fs_driver == opened.fs_driver &&
                      named.internal_id == opened.internal_id;
    vfs_release_lookup(&named);
    return same;
}

bool syscall_file_get_link(int32_t fd, char *out, uint32_t size)
{
    if (syscall_file_get_dir_path(fd, out, size) == 0) {
        return true;
    }
    if (!syscall_file_get_path(fd, out, size)) {
        return false;
    }
    show_as_opened(fd, out, size);
    const bool is_device = strncmp(out, "/dev/", 5u) == 0;
    const size_t length = strlen(out);
    if (!is_device && !path_is_file(out) && length + sizeof(DELETED_MARK) <= size) {
        memcpy(out + length, DELETED_MARK, sizeof(DELETED_MARK));
    }
    return true;
}

static bool path_exists(const char *path)
{
    return path_is_file(path) || path_is_dir(path);
}

void syscall_file_notify_path(const char *path, uint32_t mask)
{
    if (!fsnotify_active()) {
        return;
    }
    fsnotify_emit(path, mask, !path_is_file(path) && path_is_dir(path));
    fsnotify_wake_readers();
}

void syscall_file_notify_fd(int32_t fd, uint32_t mask)
{
    notify_open_file(fd, mask);
}

static bool opens_for_writing(uint64_t flags)
{
    return (flags & (FILE_O_ACCMODE | FILE_O_TRUNC)) != 0u;
}

static bool may_open(const char *path, uint64_t flags)
{
    if ((flags & FILE_O_PATH) != 0u) return true;
    const uint64_t mode = flags & FILE_O_ACCMODE;
    uint32_t want = mode == FILE_O_WRONLY ? 0u : VFS_MAY_READ;
    if (mode != 0u || (flags & FILE_O_TRUNC) != 0u) want |= VFS_MAY_WRITE;
    return vfs_may(path, want);
}

static int32_t install_memfd_locked(kernel_memfd_t *memfd, uint32_t status_flags)
{
    const int32_t current_pid = process_get_current_pid();
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd < 0) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    g_files[fd].used = FILE_USED_MEMFD;
    g_files[fd].owner_pid = current_pid;
    g_files[fd].open_index = -1;
    g_files[fd].status_flags = status_flags;
    g_files[fd].descriptor_flags = 0;
    g_memfds[fd] = memfd;
    return fd;
}

static int32_t open_file_as(const char *path, uint64_t flags, bool quiet)
{
    vfs_file_t file;
    char named[FILE_DIR_PATH_MAX];
    int32_t current_pid = process_get_current_pid();

    if (path == NULL || path[0] == '\0' || current_pid < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    {
        int32_t procfs_fd = procfs_parse_fd_path(path);
        if (procfs_fd >= 0 && procfs_fd <= 2 && g_files[procfs_fd].used == 0) {
            return open_file_as("/dev/console", flags, quiet);
        }
        if (procfs_fd >= 0) {
            if (!syscall_file_current_path(procfs_fd, named, sizeof(named)) ||
                !vfs_may_reach(named)) {
                return syscall_file_reopen_fd(procfs_fd, flags);
            }
            path = named;
        }
    }

    if (strncmp(path, MEMFD_FS_PREFIX "/", sizeof(MEMFD_FS_PREFIX)) == 0) {
        return memfd_fs_open(path, flags);
    }

    if (!vfs_may_reach(path)) {
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    if (!vfs_find_file(path, &file)) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    if (!may_open(path, flags)) {
        vfs_release_lookup(&file);
        return (int32_t)(opens_for_writing(flags) ? vfs_refusal(path) : OS_STATUS_ACCESS_DENIED);
    }

    const uint32_t special = (flags & FILE_O_PATH) == 0u ? vfs_special_type(NULL, &file) : 0u;
    if (special == VFS_TYPE_PIPE) {
        return open_named_pipe(path, &file, quiet ? flags | FILE_O_NONBLOCK : flags);
    }
    if (special != 0u) {
        vfs_release_lookup(&file);
        return PIPE_NO_READER;
    }
    const bool one_user = file.fs_driver->block_device ||
                          (file.fs_driver == devfs_vfs_get_driver() && devfs_file_is_taken(&file));
    if (!vfs_open_file(&file, flags)) {
        return (int32_t)(one_user ? OS_STATUS_BUSY : OS_STATUS_IO_ERROR);
    }
    if (!quiet && !is_device(&file) && !fanotify_ask(path, FANOTIFY_OPEN_PERMISSION, false)) {
        (void)vfs_close_file(&file);
        return (int32_t)OS_STATUS_NOT_PERMITTED;
    }

    char *path_kept = path_copy(path);
    char *real_kept = real_path_copy(path);
    const bool read_only = vfs_is_read_only(path);
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);

    {
        int32_t fd = allocate_fd_locked(0, current_pid);
        if (fd >= 0) {
            int32_t open_index = allocate_open_file_locked();
            if (open_index < 0) {
                spinlock_unlock(&g_file_table_lock);
                irq_restore(irq_flags);
                (void)vfs_close_file(&file);
                free(path_kept);
                free(real_kept);
                return (int32_t)OS_STATUS_LIMIT_REACHED;
            }

            memset(&g_open_files[open_index], 0, sizeof(g_open_files[open_index]));
            g_open_files[open_index].used = 1;
            uint32_t access_mode = (uint32_t)flags & FILE_O_ACCMODE;
            g_open_files[open_index].writable =
                (access_mode == FILE_O_WRONLY || access_mode == FILE_O_RDWR) ? 1u : 0u;
            g_open_files[open_index].file = file;
            g_open_files[open_index].path = path_kept;
            g_open_files[open_index].real_path = real_kept;
            g_open_files[open_index].behind_read_only_mount = read_only;
            g_open_files[open_index].quiet = quiet;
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

            if (do_truncate) {
                (void)syscall_file_truncate(fd, 0u);
            }
            notify_open_file(fd, FSNOTIFY_OPEN);
            return fd;
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    (void)vfs_close_file(&file);
    free(path_kept);
    free(real_kept);
    return (int32_t)OS_STATUS_LIMIT_REACHED;
}

int32_t syscall_file_open(const char *path, uint64_t flags)
{
    return open_file_as(path, flags, false);
}

int32_t syscall_file_open_quietly(const char *path, uint64_t flags)
{
    const int32_t fd = open_file_as(path, flags, true);
    const bool may_be_folder = fd == (int32_t)OS_STATUS_NOT_FOUND &&
                               (flags & (FILE_O_ACCMODE | FILE_O_TRUNC)) == 0u;
    return may_be_folder ? register_dir_as(path, true) : fd;
}

int32_t syscall_file_ask_to_run(const char *path)
{
    if (!fsnotify_active() || !path_is_file(path)) {
        return 0;
    }
    if (!fanotify_ask(path, FANOTIFY_OPEN_EXEC_PERMISSION, false) ||
        !fanotify_ask(path, FANOTIFY_OPEN_PERMISSION, false)) {
        return (int32_t)OS_STATUS_NOT_PERMITTED;
    }
    fsnotify_emit(path, FSNOTIFY_OPEN | FANOTIFY_OPEN_EXEC, false);
    fsnotify_emit(path, FSNOTIFY_ACCESS, false);
    fsnotify_emit(path, FSNOTIFY_CLOSE_NOWRITE, false);
    fsnotify_wake_readers();
    return 0;
}

int32_t syscall_file_creat_ex(const char *path, uint64_t flags)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const bool existed = path_is_file(path);
    if (existed ? !vfs_may(path, VFS_MAY_WRITE) : !vfs_may_change_entry(path)) {
        return (int32_t)vfs_refusal(path);
    }
    if (!vfs_creat(path)) {
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    fsnotify_emit(path, existed ? FSNOTIFY_MODIFY : FSNOTIFY_CREATE, false);
    fsnotify_wake_readers();

    return syscall_file_open(path, flags);
}

int32_t syscall_file_creat_excl(const char *path, uint64_t flags)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (path_exists(path)) {
        return (int32_t)(vfs_may_reach(path) ? OS_STATUS_ALREADY_EXISTS : OS_STATUS_ACCESS_DENIED);
    }
    if (!vfs_may_change_entry(path)) {
        return (int32_t)vfs_refusal(path);
    }
    int32_t rc = vfs_creat_excl(path, NULL, 0u);
    if (rc == -17) {
        return (int32_t)OS_STATUS_ALREADY_EXISTS;
    }
    if (rc < 0) {
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    fsnotify_emit(path, FSNOTIFY_CREATE, false);
    fsnotify_wake_readers();
    return syscall_file_open(path, flags);
}

int32_t syscall_file_make_special(const char *path, uint32_t mode)
{
    if (path_exists(path)) {
        return (int32_t)(vfs_may_reach(path) ? OS_STATUS_ALREADY_EXISTS : OS_STATUS_ACCESS_DENIED);
    }
    if (!vfs_may_change_entry(path)) {
        return (int32_t)vfs_refusal(path);
    }
    const int32_t rc = vfs_create_special(path, mode);
    if (rc == 0) {
        fsnotify_emit(path, FSNOTIFY_CREATE, false);
        fsnotify_wake_readers();
    }
    return rc;
}

int32_t syscall_file_creat(const char *path)
{

    return syscall_file_creat_ex(path, 1ULL);
}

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

static int64_t open_file_read_at_locked(kernel_open_file_t *file,
                                        uint64_t position, uint8_t *buffer,
                                        uint64_t len, uint64_t *end_out)
{
    *end_out = position;
    if (procfs_file_is_memory(&file->file)) {
        const uint32_t part = len < FILE_IO_CHUNK_SIZE ? (uint32_t)len : FILE_IO_CHUNK_SIZE;
        const uint64_t got = procfs_read_memory(&file->file, position, buffer, part);
        *end_out = position + got;
        return got != 0u ? (int64_t)got : (int64_t)OS_STATUS_IO_ERROR;
    }
    uint64_t live_size;
    if (tmpfs_file_size_now(&file->file, &live_size)) {

        file->file.size = live_size;
        open_file_cache_invalidate(file);
        if (position >= live_size) {
            return 0;
        }
        uint64_t to_read = live_size - position;
        if (len < to_read) {
            to_read = len;
        }
        if (to_read < FILE_READ_DIRECT_THRESHOLD) {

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
            *end_out = position + to_read;
            return (int64_t)to_read;
        }
        uint64_t done = 0;
        while (done < to_read) {
            uint64_t chunk = to_read - done;
            if (chunk > FILE_IO_CHUNK_SIZE) {
                chunk = FILE_IO_CHUNK_SIZE;
            }
            if (!vfs_read_at(&file->file, position + done,
                             buffer + (size_t)done, (uint32_t)chunk)) {
                break;
            }
            done += chunk;
        }
        if (done == 0u) {
            return (int64_t)OS_STATUS_IO_ERROR;
        }
        *end_out = position + done;
        return (int64_t)done;
    }
    open_file_sync_size(file);
    if (file->gone) {
        return (int64_t)OS_STATUS_NO_DEVICE;
    }

    const uint32_t generation = vfs_content_generation(&file->file);
    if (generation == 0u || generation != file->cache_generation) {
        open_file_cache_invalidate(file);
        file->cache_generation = generation;
    }
    if (position >= file->file.size) {
        return 0;
    }

    uint64_t remaining = file->file.size - position;
    uint64_t to_read = (len < remaining) ? len : remaining;
    uint64_t read_total = 0;
    uint64_t cursor = position;

    while (read_total < to_read) {
        const uint64_t cache_end = file->cache_offset + file->cache_size;
        if (file->cache_valid != 0 &&
            cursor >= file->cache_offset &&
            cursor < cache_end) {
            const uint32_t cache_index = (uint32_t)(cursor - file->cache_offset);
            const uint32_t available = (uint32_t)(cache_end - cursor);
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
    if (g_files[fd].used == FILE_USED_PROCESS) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (len == 0) {
        return 0;
    }
    if ((pipe_ends(g_files[fd].used) & PIPE_READS) != 0u) {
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
    if (g_files[fd].used == FILE_USED_INOTIFY) {
        return fsnotify_read(g_files[fd].open_index, buffer, len);
    }
    if (g_files[fd].used == FILE_USED_DIR) {
        return (int64_t)DIR_CANNOT_READ;
    }
    if (g_files[fd].used != FILE_USED_FILE ||
        ((g_files[fd].status_flags & FILE_O_ACCMODE) == FILE_O_WRONLY &&
         PROCESS_ABI_IS_LINUX(process_get_current_abi_mode()))) {
        return (int64_t)OS_STATUS_BAD_HANDLE;
    }

    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    if (file->file.fs_driver != NULL && file->file.fs_driver->dev_read != NULL) {
        const uint32_t nonblock = fd_never_waits(fd) ? 1u : 0u;
        return vfs_dev_read(&file->file, buffer, len, nonblock);
    }
    if (!may_read_now(fd)) {
        return (int64_t)OS_STATUS_NOT_PERMITTED;
    }

    sleep_lock_take(&file->io_lock);
    uint64_t end = file->offset;
    int64_t rc = open_file_read_at_locked(file, file->offset, buffer, len, &end);
    if (rc >= 0) {
        file->offset = end;
    }
    sleep_lock_drop(&file->io_lock);
    if (rc > 0) {
        notify_open_file(fd, FSNOTIFY_ACCESS);
    }
    return rc;
}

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
    if (!may_read_now(fd)) {
        return (int64_t)OS_STATUS_NOT_PERMITTED;
    }
    open_file_sync_size(file);
    if (!file->gone && (len == 0 || position >= (uint64_t)file->file.size)) {
        return 0;
    }
    uint64_t end = 0;
    sleep_lock_take(&file->io_lock);
    int64_t rc = open_file_read_at_locked(file, position, buffer, len,
                                          &end);
    sleep_lock_drop(&file->io_lock);
    if (rc > 0) {
        notify_open_file(fd, FSNOTIFY_ACCESS);
    }
    return rc;
}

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

static os_status_t open_file_write_error(kernel_open_file_t *file, uint64_t bytes)
{
    uint64_t total = 0, available = 0;
    if (vfs_file_get_space(&file->file, &total, &available) && available < bytes) {
        return OS_STATUS_NO_SPACE;
    }
    return OS_STATUS_IO_ERROR;
}

static int64_t open_file_write_at_locked(kernel_open_file_t *file,
                                         uint64_t position,
                                         const uint8_t *buffer, uint64_t len)
{
    const uint64_t limit = vfs_max_file_size(&file->file);
    if (position >= limit) {
        return (int64_t)OS_STATUS_FILE_TOO_LARGE;
    }
    if (len > limit - position) {
        len = limit - position;
    }
    uint64_t write_total = 0;

    while (write_total < len) {
        uint64_t chunk64 = len - write_total;
        if (chunk64 > FILE_IO_CHUNK_SIZE) {
            chunk64 = FILE_IO_CHUNK_SIZE;
        }

        uint32_t chunk = (uint32_t)chunk64;
        const uint64_t write_offset = position + write_total;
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
    if (g_files[fd].used == FILE_USED_PROCESS) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if ((pipe_ends(g_files[fd].used) & PIPE_WRITES) != 0u) {
        return syscall_pipe_write(fd, buffer, len);
    }
    if (g_files[fd].used == 6) {
        return syscall_memfd_write(fd, buffer, len);
    }
    if (g_files[fd].used != 1) {
        return (int64_t)OS_STATUS_BAD_HANDLE;
    }

    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    if (file->writable == 0) {
        return (int64_t)OS_STATUS_BAD_HANDLE;
    }
    if (len == 0 && !vfs_file_takes_messages(&file->file)) {
        return 0;
    }

    if (vfs_file_has_dev_write(&file->file)) {
        const uint32_t nonblock = fd_never_waits(fd) ? 1u : 0u;
        return vfs_dev_write(&file->file, buffer, len, nonblock);
    }
    sleep_lock_take(&file->io_lock);
    if ((g_files[fd].status_flags & FILE_O_APPEND) != 0u) {
        open_file_sync_size(file);
        file->offset = file->file.size;
    }
    const uint64_t write_start = file->offset;
    int64_t rc = open_file_write_at_locked(file, write_start, buffer, len);
    if (rc > 0) {
        file->offset = write_start + (uint64_t)rc;
    }
    sleep_lock_drop(&file->io_lock);
    file_write_observer_t observer = g_file_write_observer;
    if (rc > 0 && observer != NULL) {
        observer(fd, write_start, buffer, (uint64_t)rc);
    }
    if (rc > 0) {
        notify_open_file(fd, FSNOTIFY_MODIFY);
    }
    return rc;
}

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
        return (int64_t)OS_STATUS_BAD_HANDLE;
    }
    if (len == 0) {
        return 0;
    }
    if (vfs_file_has_dev_write(&file->file)) {
        return (int64_t)OS_STATUS_NOT_SUPPORTED;
    }
    sleep_lock_take(&file->io_lock);
    int64_t rc = open_file_write_at_locked(file, position, buffer, len);
    sleep_lock_drop(&file->io_lock);
    file_write_observer_t observer = g_file_write_observer;
    if (rc > 0 && observer != NULL) {
        observer(fd, position, buffer, (uint64_t)rc);
    }
    if (rc > 0) {
        notify_open_file(fd, FSNOTIFY_MODIFY);
    }
    return rc;
}

static int64_t seek_in_solid_file(uint64_t size, int64_t offset, int32_t whence)
{
    if (offset < 0 || (uint64_t)offset >= size) {
        return FILE_NO_SUCH_OFFSET;
    }
    return whence == FILE_SEEK_DATA ? offset : (int64_t)size;
}

int64_t syscall_file_seek(int32_t fd, int64_t offset, int32_t whence)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (!fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_ACCESS_DENIED;
    }

    if (g_files[fd].used == FILE_USED_DIR) {
        return dir_seek(fd, offset, whence);
    }
    if (pipe_ends(g_files[fd].used) != 0u) {
        return (int64_t)PIPE_CANNOT_SEEK;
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
                base = (int64_t)memfd->content->size;
                break;
            case FILE_SEEK_DATA:
            case FILE_SEEK_HOLE:
                offset = seek_in_solid_file(memfd->content->size, offset, whence);
                if (offset < 0) {
                    return offset;
                }
                break;
            default:
                return (int64_t)OS_STATUS_INVALID_ARG;
        }
        int64_t next = base + offset;
        if (next < 0 || (uint64_t)next > (uint64_t)memfd->content->size) {
            return (int64_t)OS_STATUS_INVALID_ARG;
        }
        memfd->offset = (uint32_t)next;
        return next;
    }

    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    sleep_lock_take(&file->io_lock);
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
        case FILE_SEEK_DATA:
        case FILE_SEEK_HOLE:
            open_file_sync_size(file);
            offset = seek_in_solid_file(file->file.size, offset, whence);
            if (offset < 0) {
                sleep_lock_drop(&file->io_lock);
                return offset;
            }
            break;
        default:
            sleep_lock_drop(&file->io_lock);
            return (int64_t)OS_STATUS_INVALID_ARG;
    }

    int64_t next = base + offset;
    if (next < 0) {
        sleep_lock_drop(&file->io_lock);
        return (int64_t)OS_STATUS_INVALID_ARG;
    }

    file->offset = (uint64_t)next;
    sleep_lock_drop(&file->io_lock);
    return next;
}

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
    pipe_wake_after_leaving();
    fsnotify_wake_readers();
    return 0;
}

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

static bool is_live(const char *path)
{
    const vfs_driver_t *driver = vfs_driver_of_path(path);
    return driver != NULL && driver->media_kind == VFS_MEDIA_KIND_LIVE;
}

int32_t syscall_file_mkdir(const char *path)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    if (path_exists(path)) {
        return (int32_t)(vfs_may_reach(path) ? OS_STATUS_ALREADY_EXISTS : OS_STATUS_ACCESS_DENIED);
    }
    if (!vfs_may_change_entry(path)) {
        return (int32_t)vfs_refusal(path);
    }
    if (vfs_mkdir(path)) {
        fsnotify_emit(path, FSNOTIFY_CREATE, true);
        fsnotify_wake_readers();
        return 0;
    }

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
    return (int32_t)(is_live(path) ? OS_STATUS_WOULD_BLOCK : OS_STATUS_IO_ERROR);
}

int32_t syscall_file_opendir(const char *path)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    if (!vfs_may_reach(path)) {
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    int32_t vfs_handle = vfs_opendir(path);
    if (vfs_handle < 0) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    if (!vfs_may(path, VFS_MAY_READ)) {
        (void)vfs_closedir(vfs_handle);
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    if (!fanotify_ask(path, FANOTIFY_OPEN_PERMISSION, true)) {
        (void)vfs_closedir(vfs_handle);
        return (int32_t)OS_STATUS_NOT_PERMITTED;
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
    const bool is_dir = fsnotify_active() && !path_is_file(path) && path_is_dir(path);
    if (!vfs_may_change_entry(path)) {
        return (int32_t)vfs_refusal(path);
    }
    if (!vfs_unlink(path)) {
        if (is_live(path)) {
            return (int32_t)(path_is_dir(path) ? OS_STATUS_BUSY : OS_STATUS_ACCESS_DENIED);
        }
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    fsnotify_emit_removed(path, is_dir);
    fsnotify_wake_readers();
    return 0;
}

static void open_files_renamed(const char *old_path, const char *new_path)
{
    const size_t old_len = strlen(old_path);
    const size_t new_len = strlen(new_path);
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    for (int32_t i = 0; i < FILE_MAX_FD; ++i) {
        kernel_open_file_t *open_file = &g_open_files[i];
        if (open_file->used == 0u || open_file->path == NULL ||
            strncmp(open_file->path, old_path, old_len) != 0 ||
            (open_file->path[old_len] != '\0' && open_file->path[old_len] != '/')) {
            continue;
        }
        const size_t rest = strlen(open_file->path + old_len);
        char *moved = (char *)malloc(new_len + rest + 1u);
        if (moved == NULL) {
            continue;
        }
        memcpy(moved, new_path, new_len);
        memcpy(moved + new_len, open_file->path + old_len, rest + 1u);
        free(open_file->path);
        free(open_file->real_path);
        open_file->path = moved;
        open_file->real_path = NULL;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
}

int32_t syscall_file_rename(const char *old_path, const char *new_path)
{
    if (old_path == NULL || new_path == NULL ||
        old_path[0] == '\0' || new_path[0] == '\0' ||
        process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    const bool is_dir =
        fsnotify_active() && !path_is_file(old_path) && path_is_dir(old_path);
    if (!vfs_may_change_entry(old_path) || !vfs_may_change_entry(new_path)) {
        return (int32_t)(vfs_is_read_only(old_path) ? OS_STATUS_READ_ONLY
                                                    : vfs_refusal(new_path));
    }
    const bool replaced = fsnotify_active() && path_exists(new_path);
    const int32_t rc = vfs_rename(old_path, new_path);
    if (rc == 0) {
        open_files_renamed(old_path, new_path);
        fsnotify_emit_renamed(old_path, new_path, is_dir, replaced);
        fsnotify_wake_readers();
    }
    return rc;
}

#define SYSCALL_LINK_MAX_BYTES 65536u

int32_t syscall_file_link(const char *old_path, const char *new_path)
{
    if (old_path == NULL || new_path == NULL ||
        old_path[0] == '\0' || new_path[0] == '\0' ||
        process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    if (!vfs_may(old_path, VFS_MAY_READ) || !vfs_may_change_entry(new_path)) {
        return (int32_t)vfs_refusal(new_path);
    }
    const int32_t linked = vfs_link(old_path, new_path);
    if (linked != VFS_LINK_NOT_SUPPORTED) {
        if (linked == 0) {
            fsnotify_emit(new_path, FSNOTIFY_CREATE, false);
            fsnotify_emit(old_path, FSNOTIFY_ATTRIB, false);
            fsnotify_wake_readers();
        }
        return linked;
    }

    vfs_file_t src;
    if (!vfs_find_file(old_path, &src)) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    if (src.size > SYSCALL_LINK_MAX_BYTES) {
        vfs_release_lookup(&src);
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    const uint32_t size = (uint32_t)src.size;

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

    int32_t rc = vfs_creat_excl(new_path, buf, size);
    free(buf);
    if (rc == -17) {
        return (int32_t)OS_STATUS_ALREADY_EXISTS;
    }
    if (rc == 0) {

        vfs_times_t times;
        if (vfs_get_times(old_path, &src, &times)) {
            (void)vfs_set_times(new_path, NULL, &times.atime, &times.mtime);
        }
    }
    vfs_release_lookup(&src);
    if (rc == 0) {
        fsnotify_emit(new_path, FSNOTIFY_CREATE, false);
        fsnotify_wake_readers();
    }
    return rc < 0 ? (int32_t)OS_STATUS_IO_ERROR : 0;
}

void syscall_file_close_all_for_pid(int32_t pid, uint32_t *closed_fds_out, uint32_t *closed_dirs_out)
{
    if (pid >= 0 && pid < OS_CONFIG_PROCESS_MAX_COUNT) {
        g_std_closed[pid] = 0u;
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
    for (int32_t tid = 0; tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT; ++tid) {
        if (g_pipe_openings[tid].owner_pid == pid) {
            pipe_opening_drop_locked(&g_pipe_openings[tid]);
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    file_lock_forget_process(pid);
    pipe_wake_after_leaving();
    fsnotify_wake_readers();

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
    fsnotify_wake_readers();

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

    uint8_t *data = (uint8_t *)malloc(PIPE_BUF_SIZE);
    if (data == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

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
    pipe->capacity = PIPE_BUF_SIZE;
    pipe->in_use = 1;
    pipe->number = next_object_number();
    pipe_join(pipe, PIPE_READS | PIPE_WRITES);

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

static uint32_t pipe_ends(uint32_t used)
{
    switch (used) {
        case FILE_USED_PIPE_R:    return PIPE_READS;
        case FILE_USED_PIPE_W:    return PIPE_WRITES;
        case FILE_USED_PIPE_BOTH: return PIPE_READS | PIPE_WRITES;
        default:                  return 0u;
    }
}

static kernel_pipe_t *find_pipe_for_fd(int32_t fd, uint32_t *ends_out)
{
    if (fd < 0 || fd >= FILE_MAX_FD || pipe_ends(g_files[fd].used) == 0u) {
        return NULL;
    }
    int32_t index = g_files[fd].open_index;
    if (index < 0 || index >= PIPE_MAX_COUNT || g_pipes[index].in_use == 0u) {
        return NULL;
    }
    if (ends_out != NULL) *ends_out = pipe_ends(g_files[fd].used);
    return &g_pipes[index];
}

static void pipe_join(kernel_pipe_t *pipe, uint32_t ends)
{
    if ((ends & PIPE_READS) != 0u) {
        ++pipe->reader_count;
        ++pipe->reader_opens;
    }
    if ((ends & PIPE_WRITES) != 0u) {
        ++pipe->writer_count;
        ++pipe->writer_opens;
    }
}

static void pipe_leave(int32_t index, uint32_t ends)
{
    if (index < 0 || index >= PIPE_MAX_COUNT || g_pipes[index].in_use == 0u) {
        return;
    }
    kernel_pipe_t *pipe = &g_pipes[index];
    if ((ends & PIPE_READS) != 0u && pipe->reader_count > 0u) --pipe->reader_count;
    if ((ends & PIPE_WRITES) != 0u && pipe->writer_count > 0u) --pipe->writer_count;
    if (pipe->reader_count == 0u && pipe->writer_count == 0u) {
        free(pipe->data);
        if (pipe->path != NULL) {
            free(pipe->path);
            (void)vfs_close_file(&pipe->node);
        }
        memset(pipe, 0, sizeof(*pipe));
    } else if (pipe->reader_count == 0u || pipe->writer_count == 0u) {
        __atomic_store_n(&g_pipe_left, 1, __ATOMIC_RELEASE);
    }
}

static void pipe_wake_after_leaving(void)
{
    if (__atomic_exchange_n(&g_pipe_left, 0, __ATOMIC_ACQ_REL) == 0) {
        return;
    }
    for (int32_t i = 0; i < PIPE_MAX_COUNT; ++i) {
        kernel_pipe_t *pipe = &g_pipes[i];
        if (pipe->in_use != 0u && (pipe->reader_count == 0u || pipe->writer_count == 0u)) {
            poll_wait_notify_chan(&pipe->rchan);
            poll_wait_notify_chan(&pipe->wchan);
        }
    }
    poll_wait_notify();
}

static void pipe_opening_drop_locked(pipe_opening_t *opening)
{
    if (opening->pipe != 0) {
        const int32_t index = opening->pipe - 1;
        const uint32_t ends = opening->ends;
        memset(opening, 0, sizeof(*opening));
        pipe_leave(index, ends);
    }
}

static pipe_opening_t *pipe_opening_of_current(void)
{
    const int32_t tid = process_get_current_tid();
    return tid >= 0 && tid < (int32_t)OS_CONFIG_PROCESS_MAX_COUNT ? &g_pipe_openings[tid] : NULL;
}

bool syscall_file_is_opening(void)
{
    const pipe_opening_t *opening = pipe_opening_of_current();
    return opening != NULL && opening->pipe != 0;
}

void syscall_file_abandon_opening(void)
{
    if (!syscall_file_is_opening()) {
        return;
    }
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    pipe_opening_drop_locked(pipe_opening_of_current());
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    pipe_wake_after_leaving();
}

static int32_t find_named_pipe_locked(const vfs_file_t *node)
{
    for (int32_t i = 0; i < PIPE_MAX_COUNT; ++i) {
        if (g_pipes[i].in_use != 0u && g_pipes[i].path != NULL &&
            g_pipes[i].node.fs_driver == node->fs_driver &&
            g_pipes[i].node.internal_id == node->internal_id) {
            return i;
        }
    }
    return -1;
}

static int32_t find_free_pipe_locked(void)
{
    for (int32_t i = 0; i < PIPE_MAX_COUNT; ++i) {
        if (g_pipes[i].in_use == 0u) {
            return i;
        }
    }
    return -1;
}

typedef struct {
    vfs_file_t node;
    uint8_t *data;
    char *path;
    uint64_t flags;
    uint32_t ends;
    bool waits;
} pipe_request_t;

static int32_t pipe_begin_opening_locked(pipe_request_t *request, pipe_opening_t *opening,
                                         int32_t index)
{
    const bool only_writes = request->ends == PIPE_WRITES;
    if (only_writes && !request->waits && (index < 0 || g_pipes[index].reader_count == 0u)) {
        return PIPE_NO_READER;
    }
    if (index < 0) {
        index = find_free_pipe_locked();
        if (index < 0 || request->data == NULL || request->path == NULL) {
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        kernel_pipe_t *fresh = &g_pipes[index];
        memset(fresh, 0, sizeof(*fresh));
        spinlock_init(&fresh->lock);
        fresh->data = request->data;
        fresh->path = request->path;
        fresh->node = request->node;
        fresh->capacity = PIPE_BUF_SIZE;
        fresh->number = next_object_number();
        fresh->in_use = 1u;
        request->data = NULL;
        request->path = NULL;
    }
    kernel_pipe_t *pipe = &g_pipes[index];
    opening->pipe = index + 1;
    opening->owner_pid = process_get_current_pid();
    opening->ends = request->ends;
    opening->peers_seen = only_writes ? pipe->reader_opens : pipe->writer_opens;
    pipe_join(pipe, request->ends);
    return 0;
}

static int32_t pipe_finish_opening_locked(const pipe_request_t *request, pipe_opening_t *opening)
{
    kernel_pipe_t *pipe = &g_pipes[opening->pipe - 1];
    const bool only_writes = request->ends == PIPE_WRITES;
    const uint32_t peers = only_writes ? pipe->reader_count : pipe->writer_count;
    const uint32_t peer_opens = only_writes ? pipe->reader_opens : pipe->writer_opens;
    if (request->waits && request->ends != (PIPE_READS | PIPE_WRITES) && peers == 0u &&
        peer_opens == opening->peers_seen) {
        return PIPE_NO_PEER_YET;
    }
    const int32_t pid = process_get_current_pid();
    const int32_t fd = allocate_fd_locked(0, pid);
    if (fd < 0) {
        pipe_opening_drop_locked(opening);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    g_files[fd].used = request->ends == PIPE_READS    ? FILE_USED_PIPE_R
                       : request->ends == PIPE_WRITES ? FILE_USED_PIPE_W
                                                      : FILE_USED_PIPE_BOTH;
    g_files[fd].owner_pid = pid;
    g_files[fd].open_index = opening->pipe - 1;
    g_files[fd].status_flags = (uint32_t)request->flags;
    g_files[fd].writers_seen = opening->peers_seen;
    std_fd_mark_open(fd, pid);
    memset(opening, 0, sizeof(*opening));
    return fd;
}

static int32_t open_named_pipe(const char *path, vfs_file_t *node, uint64_t flags)
{
    const uint32_t access = (uint32_t)flags & FILE_O_ACCMODE;
    pipe_opening_t *opening = pipe_opening_of_current();
    pipe_request_t request = {
        .node = *node,
        .flags = flags,
        .ends = access == FILE_O_RDWR     ? PIPE_READS | PIPE_WRITES
                : access == FILE_O_WRONLY ? PIPE_WRITES
                                          : PIPE_READS,
        .waits = (flags & FILE_O_NONBLOCK) == 0u && !process_current_never_blocks() &&
                 PROCESS_ABI_IS_LINUX(process_get_current_abi_mode()),
    };
    if (opening == NULL || !vfs_open_file(&request.node, 0u)) {
        vfs_release_lookup(node);
        return (int32_t)OS_STATUS_IO_ERROR;
    }
    request.data = (uint8_t *)malloc(PIPE_BUF_SIZE);
    request.path = path_copy(path);

    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t index = find_named_pipe_locked(&request.node);
    if (opening->pipe != 0 && (index != opening->pipe - 1 || opening->ends != request.ends)) {
        pipe_opening_drop_locked(opening);
        index = find_named_pipe_locked(&request.node);
    }
    int32_t result = opening->pipe != 0 ? 0 : pipe_begin_opening_locked(&request, opening, index);
    const bool joined = result == 0 && request.waits;
    if (result == 0) {
        result = pipe_finish_opening_locked(&request, opening);
    }
    const bool kept_node = index < 0 && request.path == NULL;
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

    free(request.data);
    free(request.path);
    if (!kept_node) {
        (void)vfs_close_file(&request.node);
    }
    if (joined || result >= 0) {
        poll_wait_notify();
    }
    return result;
}

bool syscall_file_named_pipe(int32_t fd, vfs_file_t *node_out)
{
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const kernel_pipe_t *pipe = find_pipe_for_fd(fd, NULL);
    const bool named = pipe != NULL && pipe->path != NULL;
    if (named && node_out != NULL) *node_out = pipe->node;
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return named;
}

int64_t syscall_file_pipe_capacity(int32_t fd, uint64_t wanted)
{
    if (!syscall_file_is_pipe(fd)) {
        return (int64_t)OS_STATUS_NOT_FOUND;
    }
    uint32_t size = PIPE_ATOMIC_SIZE;
    while (size < wanted && size < PIPE_CAPACITY_MAX) size *= 2u;
    if (size < wanted) {
        return (int64_t)OS_STATUS_NOT_PERMITTED;
    }
    uint8_t *data = wanted != 0u ? (uint8_t *)malloc(size) : NULL;
    if (wanted != 0u && data == NULL) {
        return (int64_t)OS_STATUS_LIMIT_REACHED;
    }
    int64_t result = (int64_t)OS_STATUS_INVALID_ARG;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, NULL);
    if (pipe != NULL) {
        spinlock_lock(&pipe->lock);
        if (wanted == 0u) {
            result = (int64_t)pipe->capacity;
        } else if (pipe->count > size) {
            result = (int64_t)OS_STATUS_BUSY;
        } else {
            for (uint32_t i = 0; i < pipe->count; ++i) {
                data[i] = pipe->data[(pipe->read_pos + i) % pipe->capacity];
            }
            uint8_t *old = pipe->data;
            pipe->data = data;
            data = old;
            pipe->read_pos = 0u;
            pipe->write_pos = pipe->count % size;
            pipe->capacity = size;
            result = (int64_t)size;
        }
        spinlock_unlock(&pipe->lock);
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    free(data);
    if (wanted != 0u) poll_wait_notify();
    return result;
}

static uint64_t pipe_put_locked(kernel_pipe_t *pipe, const uint8_t *buffer, uint64_t len)
{
    const uint32_t room = pipe->capacity - pipe->count;
    if (len <= PIPE_ATOMIC_SIZE && room < len) {
        return 0u;
    }
    uint64_t written = 0u;
    while (written < len && pipe->count < pipe->capacity) {
        pipe->data[pipe->write_pos] = buffer[written++];
        pipe->write_pos = (pipe->write_pos + 1u) % pipe->capacity;
        pipe->count++;
    }
    if (written > 0u) ++pipe->write_seq;
    return written;
}

#define PIPE_READ_WAIT_MAX_MS 180000u

static int64_t syscall_pipe_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    uint32_t ends = 0u;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &ends);
    if (pipe == NULL || (ends & PIPE_READS) == 0u) return (int64_t)OS_STATUS_IO_ERROR;

    uint64_t waited_ms = 0;
    for (;;) {

        uint64_t generation = poll_wait_generation();
        const uint64_t rseq = poll_wait_chan_seq(&pipe->rchan);
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&pipe->lock);

        const bool was_full = pipe->capacity - pipe->count < PIPE_ATOMIC_SIZE;
        uint64_t bytes_read = 0;
        while (bytes_read < len && pipe->count > 0) {
            buffer[bytes_read++] = pipe->data[pipe->read_pos];
            pipe->read_pos = (pipe->read_pos + 1u) % pipe->capacity;
            pipe->count--;
        }
        uint16_t writers = pipe->writer_count;

        spinlock_unlock(&pipe->lock);
        irq_restore(irq_flags);

        if (bytes_read > 0u) {

            poll_wait_notify_chan(&pipe->wchan);
            if (was_full) {
                poll_wait_notify();
            }
            return (int64_t)bytes_read;
        }

        if (writers == 0u) {
            return 0;
        }
        if (fd_never_waits(fd)) {
            return -11;
        }
        if (waited_ms >= PIPE_READ_WAIT_MAX_MS) {
            return -11;
        }

        if (PROCESS_ABI_IS_LINUX(process_get_current_abi_mode())) {
            (void)generation;
            (void)poll_wait_park_chan(&pipe->rchan, rseq, 20u);
            return -11;
        }

        (void)poll_wait_park(generation, 1u);
        waited_ms += 1u;
    }
}


static int64_t pipe_broken(void)
{
    const int32_t self = process_get_current_pid();
    if (self >= 0 && PROCESS_ABI_IS_LINUX(process_get_current_abi_mode())) {
        (void)process_signal_deliver(self, PIPE_SIGNAL_BROKEN);
    }
    return (int64_t)OS_STATUS_BROKEN_PIPE;
}

static int64_t syscall_pipe_write_wait(int32_t fd, kernel_pipe_t *pipe,
                                       const uint8_t *buffer, uint64_t len)
{
    if (fd_never_waits(fd)) {
        return -11;
    }

    uint64_t waited_ms = 0;
    for (;;) {
        if (waited_ms >= PIPE_READ_WAIT_MAX_MS) {
            return -11;
        }

        uint64_t generation = poll_wait_generation();
        const uint64_t wseq = poll_wait_chan_seq(&pipe->wchan);
        if (waited_ms != 0u &&
            PROCESS_ABI_IS_LINUX(process_get_current_abi_mode())) {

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
            return pipe_broken();
        }

        const uint64_t bytes_written = pipe_put_locked(pipe, buffer, len);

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
    uint32_t ends = 0u;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &ends);
    if (pipe == NULL || (ends & PIPE_WRITES) == 0u) return (int64_t)OS_STATUS_IO_ERROR;

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&pipe->lock);

    if (pipe->reader_count == 0u) {

        spinlock_unlock(&pipe->lock);
        irq_restore(irq_flags);
        return pipe_broken();
    }

    const uint64_t bytes_written = pipe_put_locked(pipe, buffer, len);

    spinlock_unlock(&pipe->lock);
    irq_restore(irq_flags);

    if (bytes_written > 0u) {

        poll_wait_notify_chan(&pipe->rchan);
        poll_wait_notify();
        return (int64_t)bytes_written;
    }

    return syscall_pipe_write_wait(fd, pipe, buffer, len);
}

int syscall_file_is_pipe(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) return 0;
    return pipe_ends(g_files[fd].used) != 0u;
}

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

    if (handle < 0 || handle >= FILE_MAX_FD || kernel_buffer == NULL) {
        return -1;
    }
    kernel_open_file_t *open_file = &g_open_files[handle];
    if (open_file->used == 0) {
        return -1;
    }

    const struct vfs_driver *fs = open_file->file.fs_driver;
    const uint64_t size = fs != NULL && fs->media_kind == VFS_MEDIA_KIND_DISK &&
                          fs->get_file_size != NULL ?
        vfs_get_file_size(&open_file->file) : open_file->file.size;
    if (offset >= size) {
        return 0;
    }
    uint64_t remaining = size - offset;
    if ((uint64_t)length > remaining) {
        length = (uint32_t)remaining;
    }
    if (length == 0u) {
        return 0;
    }
    if (!vfs_read_at(&open_file->file, offset, kernel_buffer, length)) {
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

uint32_t syscall_file_ready_seq(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return 0u;
    }
    uint32_t ends = 0u;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &ends);
    if (pipe == NULL || (ends & PIPE_READS) == 0u) return 0u;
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
        POLL_HANG_UP = 0x0010u,
        POLL_INVALID = 0x0020u
    };
    if (syscall_file_std_is_console(fd)) {
        return events & (fd == 0 ? POLL_IN : POLL_OUT);
    }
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
        if ((events & POLL_OUT) != 0u) ready |= POLL_OUT;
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
        uint64_t now_ns = timer_monotonic_ns();
        uint32_t ready = 0u;
        if ((events & POLL_IN) != 0u && timerfd->armed != 0u &&
            timerfd->next_deadline_ns <= now_ns) {
            ready |= POLL_IN;
        }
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
    if (g_files[fd].used == FILE_USED_INOTIFY) {
        return (events & POLL_IN) != 0u &&
               fsnotify_pending_bytes(g_files[fd].open_index) != 0u ? POLL_IN : 0u;
    }
    if (g_files[fd].used == FILE_USED_FANOTIFY) {
        return (events & POLL_IN) != 0u &&
               fanotify_pending_bytes(g_files[fd].open_index) != 0u ? POLL_IN : 0u;
    }
    if (g_files[fd].used == FILE_USED_PROCESS) {
        process_handle_info_t info;
        if (!process_handle_describe(g_files[fd].open_index, &info) ||
            info.state == PROCESS_HANDLE_RUNNING) {
            return 0u;
        }
        return (events & POLL_IN) | (info.state == PROCESS_HANDLE_COLLECTED ? POLL_HANG_UP : 0u);
    }

    uint32_t ends = 0u;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &ends);
    if (pipe == NULL) return POLL_ERROR;
    const bool reads = (ends & PIPE_READS) != 0u;
    const bool writes = (ends & PIPE_WRITES) != 0u;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&pipe->lock);
    uint32_t ready = 0u;
    if (reads && pipe->count != 0u) ready |= events & POLL_IN;
    if (writes && (pipe->capacity - pipe->count >= PIPE_ATOMIC_SIZE)) ready |= events & POLL_OUT;
    if (reads && pipe->writer_count == 0u && pipe->writer_opens != g_files[fd].writers_seen)
        ready |= POLL_HANG_UP;
    if (writes && pipe->reader_count == 0u)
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
    g_files[newfd].inflight = 0u;

    g_files[newfd].owner_pid = self_pid;
    memset(g_files[newfd].extra_owners, 0, sizeof(g_files[newfd].extra_owners));

    g_files[newfd].descriptor_flags &= ~(uint32_t)FILE_FD_CLOEXEC;
    std_fd_mark_open(newfd, self_pid);
    if (g_files[newfd].used == 5) g_timerfds[newfd] = g_timerfds[oldfd];
    else if (g_files[newfd].used == 6) g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);
    else if (g_files[newfd].used == 7) g_signalfds[newfd] = g_signalfds[oldfd];
    else (void)retain_instance(&g_files[newfd]);
    if (open_file != NULL) {
        open_file->refcount++;
    } else {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            pipe_join(pipe, pipe_ends(g_files[newfd].used));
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

    int32_t self_pid = process_get_current_pid();
    uint64_t inherited_owners[FD_OWNER_WORDS];
    int32_t inherited_primary = -1;
    memset(inherited_owners, 0, sizeof(inherited_owners));

    if (g_files[newfd].used != 0) {
        if (!fd_is_owned_by_current_process(newfd) ||
            g_files[newfd].inflight != 0u) {

            spinlock_unlock(&g_file_table_lock);
            irq_restore(irq_flags);
            return (int32_t)OS_STATUS_ACCESS_DENIED;
        }
        memcpy(inherited_owners, g_files[newfd].extra_owners,
               sizeof(inherited_owners));
        inherited_primary = g_files[newfd].owner_pid;

        drop_record_locks_locked(newfd, self_pid);
        release_fd_locked(newfd);
    }

    memcpy(&g_files[newfd], &g_files[oldfd], sizeof(g_files[newfd]));
    g_files[newfd].inflight = 0u;

    g_files[newfd].owner_pid = self_pid;
    memcpy(g_files[newfd].extra_owners, inherited_owners,
           sizeof(g_files[newfd].extra_owners));

    g_files[newfd].descriptor_flags &= ~(uint32_t)FILE_FD_CLOEXEC;
    std_fd_mark_open(newfd, self_pid);
    fd_extra_owner_clear(&g_files[newfd], self_pid);
    if (inherited_primary >= 0 && inherited_primary != self_pid) {
        fd_extra_owner_set(&g_files[newfd], inherited_primary);
    }
    if (g_files[newfd].used == 5) g_timerfds[newfd] = g_timerfds[oldfd];
    else if (g_files[newfd].used == 6) g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);
    else if (g_files[newfd].used == 7) g_signalfds[newfd] = g_signalfds[oldfd];
    else (void)retain_instance(&g_files[newfd]);
    if (open_file != NULL) {
        open_file->refcount++;
    } else {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            pipe_join(pipe, pipe_ends(g_files[newfd].used));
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

    int32_t self_pid = process_get_current_pid();
    int32_t newfd = allocate_fd_locked(minimum_fd, self_pid);
    if (newfd < 0) {
        spinlock_unlock(&g_file_table_lock);
        irq_restore(irq_flags);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }

    memcpy(&g_files[newfd], &g_files[oldfd], sizeof(g_files[newfd]));
    g_files[newfd].inflight = 0u;

    g_files[newfd].owner_pid = self_pid;
    memset(g_files[newfd].extra_owners, 0, sizeof(g_files[newfd].extra_owners));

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

        g_memfds[newfd] = memfd_alias(g_memfds[oldfd]);
    } else if (g_files[newfd].used == FILE_USED_TIMERFD) {
        g_timerfds[newfd] = g_timerfds[oldfd];
    } else if (g_files[newfd].used == FILE_USED_SIGNALFD) {
        g_signalfds[newfd] = g_signalfds[oldfd];
    } else if (!retain_instance(&g_files[newfd])) {
        kernel_pipe_t *pipe = find_pipe_for_fd(newfd, NULL);
        if (pipe != NULL) {
            pipe_join(pipe, pipe_ends(g_files[newfd].used));
        }
    }

    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return newfd;
}

int32_t syscall_file_truncate(int32_t fd, uint64_t length)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 || !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (g_files[fd].used == 6) {
        kernel_memfd_t *memfd = g_memfds[fd];
        if (memfd == NULL) {
            return (int32_t)OS_STATUS_INVALID_ARG;
        }
        if (length > UINT32_MAX) {
            return (int32_t)OS_STATUS_FILE_TOO_LARGE;
        }
        uint32_t new_size = (uint32_t)length;
        if ((new_size < memfd->content->size && (memfd->content->seals & FILE_SEAL_SHRINK) != 0u) ||
            (new_size > memfd->content->size && (memfd->content->seals & FILE_SEAL_GROW) != 0u)) {
            return (int32_t)OS_STATUS_NOT_PERMITTED;
        }
        if (memfd->content->shm_handle >= 0) {

            uint32_t capacity = shared_memory_size(memfd->content->shm_handle);
            if (new_size > capacity && shared_memory_grow(memfd->content->shm_handle, new_size) < 0) {
                return (int32_t)OS_STATUS_NO_SPACE;
            }
            (void)shared_memory_clear(memfd->content->shm_handle, memfd->content->size,
                                      new_size < capacity ? new_size : capacity);
            memfd->content->size = new_size;
            return 0;
        }
        if (new_size == 0u) {
            memfd->content->size = 0u;
            memfd->offset = 0u;
            return 0;
        }

        uint32_t reservation = 1u << 20;
        while (reservation < new_size) {
            if (reservation > (UINT32_MAX >> 1)) { reservation = new_size; break; }
            reservation <<= 1;
        }
        int32_t handle = shared_memory_create(reservation);
        if (handle < 0) {
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        if (memfd->content->data != NULL) {
            const uint32_t kept = memfd->content->size < new_size ? memfd->content->size : new_size;
            (void)shared_memory_copy_in(handle, 0u, memfd->content->data, kept);
            free(memfd->content->data);
            memfd->content->data = NULL;
            memfd->content->capacity = 0u;
        }
        memfd->content->shm_handle = handle;
        memfd->content->size = new_size;
        return 0;
    }
    if (g_files[fd].used != 1) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    if (file == NULL || file->writable == 0u) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (length > vfs_max_file_size(&file->file)) {
        return (int32_t)OS_STATUS_FILE_TOO_LARGE;
    }
    if (!vfs_truncate(&file->file, length)) {
        return length > file->file.size
                   ? (int32_t)open_file_write_error(file, length - file->file.size)
                   : (int32_t)OS_STATUS_IO_ERROR;
    }
    file->file.size = length;
    open_file_cache_invalidate(file);
    notify_open_file(fd, FSNOTIFY_MODIFY);
    return 0;
}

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
    if ((g_memfds[fd]->content->seals & FILE_SEAL_SEAL) != 0u) {
        rc = (int32_t)OS_STATUS_NOT_PERMITTED;
    } else {
        g_memfds[fd]->content->seals |= seals;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return rc;
}

int32_t syscall_memfd_get_seals(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_MEMFD ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    return (int32_t)g_memfds[fd]->content->seals;
}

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
    return (int32_t)(g_files[fd].status_flags |
                     (process_current_never_blocks() ? FILE_O_NONBLOCK : 0u));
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
        uint64_t now_ns = timer_monotonic_ns();
        if (timerfd->armed != 0u && timerfd->next_deadline_ns <= now_ns) {
            if (timerfd->interval_ns == 0u) {
                return 1;
            }
            uint64_t extra = (now_ns - timerfd->next_deadline_ns) / timerfd->interval_ns + 1u;
            return (int64_t)extra;
        }
        return 0;
    }
    if (g_files[fd].used == 6) {
        kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
        return memfd->offset < memfd->content->size ? (int64_t)(memfd->content->size - memfd->offset) : 0;
    }
    if (g_files[fd].used == 7) {
        kernel_signalfd_t *signalfd = &g_signalfds[fd];
        if (signalfd->mask != 0u &&
            ((uint64_t)process_get_current_pending_signals() & signalfd->mask) != 0u) {
            return 1;
        }
        return 0;
    }
    if (g_files[fd].used == FILE_USED_INOTIFY) {
        return (int64_t)fsnotify_pending_bytes(g_files[fd].open_index);
    }
    if (g_files[fd].used == FILE_USED_FANOTIFY) {
        return (int64_t)fanotify_pending_bytes(g_files[fd].open_index);
    }
    uint32_t ends = 0u;
    kernel_pipe_t *pipe = find_pipe_for_fd(fd, &ends);
    if (pipe == NULL || (ends & PIPE_READS) == 0u) return 0;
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
    uint64_t now_ns = timer_monotonic_ns();
    uint64_t expirations = 0;

    if (timerfd->armed != 0u && timerfd->next_deadline_ns <= now_ns) {
        if (timerfd->interval_ns == 0u) {

            expirations = 1u;
            timerfd->armed = 0u;
            timerfd->next_deadline_ns = 0u;
        } else {
            expirations = (now_ns - timerfd->next_deadline_ns) / timerfd->interval_ns + 1u;
            timerfd->next_deadline_ns =
                timerfd->next_deadline_ns + expirations * timerfd->interval_ns;
            if (timerfd->next_deadline_ns <= now_ns) {
                timerfd->next_deadline_ns = now_ns + timerfd->interval_ns;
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

uint64_t syscall_memfd_size(const void *memory)
{
    return ((const memfd_content_t *)memory)->size;
}

int64_t syscall_memfd_copy_out(const void *memory, uint64_t position, uint8_t *buffer,
                               uint64_t len)
{
    const memfd_content_t *memfd = memory;
    if (position >= (uint64_t)memfd->size) {
        return 0;
    }
    const uint64_t available = (uint64_t)memfd->size - position;
    len = len < available ? len : available;
    if (memfd->shm_handle < 0) {
        memcpy(buffer, memfd->data + position, (size_t)len);
        return (int64_t)len;
    }
    const int32_t rc = shared_memory_copy_out(memfd->shm_handle, (uint32_t)position, buffer,
                                              (uint32_t)len);
    return rc < 0 ? (int64_t)rc : (int64_t)len;
}

bool syscall_file_left_its_path(int32_t fd)
{
    char path[FILE_DIR_PATH_MAX];
    if (!syscall_file_get_path(fd, path, sizeof(path))) {
        return false;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const kernel_open_file_t *file = fd_open_file(fd);
    const bool was_read_only = file != NULL && file->behind_read_only_mount;
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return !path_is_file(path) || (was_read_only && !vfs_is_read_only(path));
}

void *syscall_memfd_copy_of(int32_t fd)
{
    vfs_file_t file;
    if (syscall_file_get_file_info(fd, &file, NULL) != 0 || file.size == 0u ||
        file.size > MEMFD_COPY_MAX) {
        return NULL;
    }
    const uint32_t size = (uint32_t)file.size;
    kernel_memfd_t *view = memfd_new();
    uint8_t *data = view != NULL ? (uint8_t *)malloc(size) : NULL;
    uint32_t done = 0u;
    while (data != NULL && done < size) {
        const int64_t rc = syscall_file_pread(fd, data + done, size - done, done);
        if (rc <= 0) {
            break;
        }
        done += (uint32_t)rc;
    }
    if (data == NULL || done != size) {
        free(data);
        memfd_release_obj(view);
        return NULL;
    }
    memfd_content_t *content = view->content;
    content->data = data;
    content->size = size;
    content->capacity = size;
    content->seals = FILE_SEAL_SEAL | FILE_SEAL_SHRINK | FILE_SEAL_GROW | FILE_SEAL_WRITE;
    ++content->refs;
    memfd_release_obj(view);
    return content;
}

void *syscall_memfd_hold(int32_t fd)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    memfd_content_t *held = NULL;
    if (fd >= 0 && fd < FILE_MAX_FD && g_files[fd].used == FILE_USED_MEMFD &&
        fd_is_owned_by_current_process(fd)) {
        held = g_memfds[fd]->content;
        ++held->refs;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return held;
}

void syscall_memfd_drop(void *memory)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    memfd_content_release(memory);
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
}

int32_t syscall_memfd_open(void *memory, uint64_t flags)
{
    if (opens_for_writing(flags)) {
        return (int32_t)OS_STATUS_TEXT_BUSY;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    kernel_memfd_t *view = memfd_view(memory);
    const int32_t fd = view != NULL ? install_memfd_locked(view, (uint32_t)flags)
                                    : (int32_t)OS_STATUS_LIMIT_REACHED;
    if (fd < 0) {
        memfd_release_obj(view);
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return fd;
}

int64_t syscall_memfd_read(int32_t fd, uint8_t *buffer, uint64_t len)
{
    kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    const int64_t done = syscall_memfd_copy_out(memfd->content, memfd->offset, buffer, len);
    if (done > 0) {
        memfd->offset += (uint32_t)done;
    }
    return done;
}

int64_t syscall_memfd_write(int32_t fd, const uint8_t *buffer, uint64_t len)
{
    if (!opens_for_writing(g_files[fd].status_flags)) {
        return (int64_t)OS_STATUS_BAD_HANDLE;
    }

    if (fd >= 0 && fd < FILE_MAX_FD && g_memfds[fd] != NULL &&
        (g_memfds[fd]->content->seals & (FILE_SEAL_WRITE | FILE_SEAL_FUTURE_WRITE)) != 0u) {
        return (int64_t)OS_STATUS_NOT_PERMITTED;
    }

    kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t end = (uint64_t)memfd->offset + len;
    if (memfd->content->shm_handle >= 0) {
        if (end > UINT32_MAX ||
            (end > shared_memory_size(memfd->content->shm_handle) &&
             shared_memory_grow(memfd->content->shm_handle, end) < 0) ||
            shared_memory_clear(memfd->content->shm_handle, memfd->content->size,
                                memfd->offset) < 0 ||
            shared_memory_copy_in(memfd->content->shm_handle, memfd->offset, buffer,
                                  (uint32_t)len) < 0) {
            return (int64_t)OS_STATUS_NO_SPACE;
        }
        memfd->offset = (uint32_t)end;
        memfd->content->size = memfd->content->size > memfd->offset ? memfd->content->size : memfd->offset;
        return (int64_t)len;
    }
    if (end > (uint64_t)memfd->content->capacity) {
        uint32_t new_capacity = memfd->content->capacity == 0u ? 4096u : memfd->content->capacity;
        while ((uint64_t)new_capacity < end) {
            new_capacity *= 2u;
        }
        uint8_t *resized = malloc(new_capacity);
        if (resized == NULL) {
            return (int64_t)OS_STATUS_LIMIT_REACHED;
        }
        if (memfd->content->data != NULL) {
            memcpy(resized, memfd->content->data, memfd->content->size);
            free(memfd->content->data);
        }
        memfd->content->data = resized;
        memfd->content->capacity = new_capacity;
    }
    memcpy(memfd->content->data + memfd->offset, buffer, (size_t)len);
    memfd->offset += (uint32_t)len;
    if (memfd->offset > memfd->content->size) {
        memfd->content->size = memfd->offset;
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
    return syscall_memfd_copy_out(memfd->content, position, buffer, len);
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
    if (len < SIGNALFD_RECORD_BYTES) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    uint64_t done = 0u;
    while (len - done >= SIGNALFD_RECORD_BYTES) {
        process_siginfo_t info;
        const int signum = process_signal_take(g_signalfds[fd].mask, &info);
        if (signum == 0) {
            break;
        }
        uint32_t record[SIGNALFD_RECORD_BYTES / sizeof(uint32_t)];
        memset(record, 0, sizeof(record));
        record[0] = (uint32_t)signum;
        record[2] = (uint32_t)info.code;
        record[3] = (uint32_t)info.pid;
        record[4] = info.uid;
        record[10] = (uint32_t)info.value;
        record[11] = (uint32_t)info.value;
        memcpy(&record[12], &info.value, sizeof(info.value));
        memcpy(buffer + done, record, sizeof(record));
        done += SIGNALFD_RECORD_BYTES;
    }
    return done != 0u ? (int64_t)done : (int64_t)OS_STATUS_WOULD_BLOCK;
}

static int32_t register_dir_as(const char *path, bool quiet)
{
    if (path == NULL || path[0] == '\0' || process_get_current_pid() < 0) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    if (!vfs_may_reach(path)) {
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    int32_t vfs_handle = vfs_opendir(path);
    if (vfs_handle < 0) {
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    if (!vfs_may(path, VFS_MAY_READ)) {
        (void)vfs_closedir(vfs_handle);
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    if (!quiet && !fanotify_ask(path, FANOTIFY_OPEN_PERMISSION, true)) {
        (void)vfs_closedir(vfs_handle);
        return (int32_t)OS_STATUS_NOT_PERMITTED;
    }

    char real_path[FILE_DIR_PATH_MAX];
    bool read_only = false;
    if (!mount_translate(path, real_path, sizeof(real_path), &read_only)) {
        real_path[0] = '\0';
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

                g_dirs[i].used = DIR_USED_BY_FD;
                g_dirs[i].owner_pid = current_pid;
                g_dirs[i].vfs_handle = vfs_handle;
                strncpy(g_dirs[i].path, path, FILE_DIR_PATH_MAX - 1u);
                g_dirs[i].path[FILE_DIR_PATH_MAX - 1u] = '\0';
                strcpy(g_dirs[i].real_path, real_path);
                g_dirs[i].quiet = quiet;
                spinlock_lock(&g_file_table_lock);
                g_files[result].open_index = i;
                spinlock_unlock(&g_file_table_lock);
                spinlock_unlock(&g_dir_table_lock);
                irq_restore(dir_irq);
                if (!quiet) {
                    fsnotify_emit(path, FSNOTIFY_OPEN, true);
                    fsnotify_wake_readers();
                }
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

int32_t syscall_file_register_dir(const char *path)
{
    return register_dir_as(path, false);
}

void syscall_file_notify_listing(int32_t fd)
{
    char path[FILE_DIR_PATH_MAX];
    if (fsnotify_active() && syscall_file_get_dir_path(fd, path, sizeof(path)) == 0 &&
        !g_dirs[g_files[fd].open_index].quiet) {
        fsnotify_emit(path, FSNOTIFY_ACCESS, true);
        fsnotify_wake_readers();
    }
}

bool syscall_file_may_list(int32_t fd)
{
    char path[FILE_DIR_PATH_MAX];
    return !fanotify_active() || syscall_file_get_dir_path(fd, path, sizeof(path)) != 0 ||
           g_dirs[g_files[fd].open_index].quiet ||
           fanotify_ask(path, FANOTIFY_ACCESS_PERMISSION, true);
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
    char real[FILE_DIR_PATH_MAX];
    strncpy(out, g_dirs[dir_index].path, size - 1u);
    out[size - 1u] = '\0';
    strcpy(real, g_dirs[dir_index].real_path[0] != '\0' ? g_dirs[dir_index].real_path
                                                        : g_dirs[dir_index].path);
    spinlock_unlock(&g_dir_table_lock);
    irq_restore(irq_flags);
    mount_express(real, out, size);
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
    kernel_dir_t *dir = &g_dirs[dir_index];
    if (dir->position < DIR_DOT_ENTRIES) {
        memset(out_entry, 0, sizeof(*out_entry));
        strcpy(out_entry->name, dir->position == 0u ? "." : "..");
        out_entry->is_directory = true;
        ++dir->position;
        return 1;
    }
    if (dir->has_pending != 0u) {
        *out_entry = dir->pending;
        dir->has_pending = 0u;
        ++dir->position;
        return 1;
    }
    const int32_t rc = vfs_readdir(dir->vfs_handle, out_entry);
    if (rc > 0) ++dir->position;
    return rc;
}

int64_t syscall_file_dir_position(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_DIR ||
        !fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    const int32_t index = g_files[fd].open_index;
    return index >= 0 && index < FILE_MAX_DIR_HANDLE && g_dirs[index].used != 0u
               ? (int64_t)g_dirs[index].position : (int64_t)OS_STATUS_INVALID_ARG;
}

static int64_t dir_seek(int32_t fd, int64_t offset, int32_t whence)
{
    const int64_t now = syscall_file_dir_position(fd);
    if (now < 0) {
        return now;
    }
    const int64_t target = whence == FILE_SEEK_SET   ? offset
                           : whence == FILE_SEEK_CUR ? now + offset : -1;
    if (target < 0) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    if (target == now) {
        return now;
    }
    kernel_dir_t *dir = &g_dirs[g_files[fd].open_index];
    const int32_t fresh = vfs_opendir(dir->path);
    if (fresh < 0) {
        return (int64_t)OS_STATUS_NOT_FOUND;
    }
    (void)vfs_closedir(dir->vfs_handle);
    dir->vfs_handle = fresh;
    dir->has_pending = 0u;
    dir->position = 0u;
    vfs_dirent_t skipped;
    while (dir->position < (uint64_t)target && syscall_file_get_dir_dirent(fd, &skipped) > 0) {
    }
    return target;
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
    kernel_dir_t *dir = &g_dirs[dir_index];
    if (dir->position > DIR_DOT_ENTRIES) {
        dir->pending = *entry;
        dir->has_pending = 1u;
    }
    if (dir->position > 0u) --dir->position;
    return 0;
}

int32_t syscall_file_get_file_info(int32_t fd, vfs_file_t *file_out,
                                   uint32_t *writable_out)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used == 0 ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    vfs_file_t node;
    if (syscall_file_named_pipe(fd, &node)) {
        if (file_out != NULL) *file_out = node;
        if (writable_out != NULL) *writable_out = 1u;
        return 0;
    }
    if (g_files[fd].used == FILE_USED_MEMFD) {
        kernel_memfd_t *memfd = g_memfds[fd];
    if (memfd == NULL) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
        if (file_out != NULL) {
            memset(file_out, 0, sizeof(*file_out));
            file_out->size = memfd->content->size;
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

#define NANOSECONDS_PER_SECOND 1000000000ull
#define TIMERFD_SECONDS_MAX    (INT64_MAX / NANOSECONDS_PER_SECOND / 2u)

static uint64_t timerfd_ns(uint64_t sec, uint64_t nsec)
{
    return (sec < TIMERFD_SECONDS_MAX ? sec : TIMERFD_SECONDS_MAX) * NANOSECONDS_PER_SECOND + nsec;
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
    uint64_t interval_ns = timerfd_ns(it_interval_sec, it_interval_nsec);
    if (it_value_sec == 0u && it_value_nsec == 0u) {
        timerfd->next_deadline_ns = 0;
        timerfd->interval_ns = interval_ns;
        timerfd->armed = 0;
        return 0;
    }
    uint64_t now_ns = timer_monotonic_ns();
    uint64_t value_ns = timerfd_ns(it_value_sec, it_value_nsec);
    if ((flags & SYSCALL_FILE_TIMERFD_ABSTIME) != 0u) {

        uint64_t clock_now_ns = now_ns;
        if (timerfd->realtime != 0u) {
            int64_t real_ns = clock_realtime_ns();
            clock_now_ns = real_ns > 0 ? (uint64_t)real_ns : 0u;
        }
        timerfd->next_deadline_ns = value_ns > clock_now_ns ?
            now_ns + (value_ns - clock_now_ns) : now_ns;
    } else {
        timerfd->next_deadline_ns = now_ns + value_ns;
    }
    timerfd->interval_ns = interval_ns;
    timerfd->armed = 1;
    return 0;
}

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
        *deadline_ms_out = (timerfd->next_deadline_ns + 999999u) / 1000000u;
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
    const uint64_t now_ns = timer_monotonic_ns();
    uint64_t remain_ns = 0u;
    if (timerfd->armed != 0u && timerfd->next_deadline_ns > now_ns) {
        remain_ns = timerfd->next_deadline_ns - now_ns;
    } else if (timerfd->armed != 0u && timerfd->interval_ns != 0u) {
        remain_ns = timerfd->interval_ns -
                    (now_ns - timerfd->next_deadline_ns) % timerfd->interval_ns;
    }
    if (it_value_sec_out != NULL) *it_value_sec_out = remain_ns / NANOSECONDS_PER_SECOND;
    if (it_value_nsec_out != NULL) *it_value_nsec_out = remain_ns % NANOSECONDS_PER_SECOND;
    if (it_interval_sec_out != NULL) {
        *it_interval_sec_out = timerfd->interval_ns / NANOSECONDS_PER_SECOND;
    }
    if (it_interval_nsec_out != NULL) {
        *it_interval_nsec_out = timerfd->interval_ns % NANOSECONDS_PER_SECOND;
    }
    return 0;
}

int32_t syscall_file_create_memfd(const char *name)
{
    (void)name;

    kernel_memfd_t *obj = memfd_new();
    if (obj == NULL) {
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const int32_t result = install_memfd_locked(obj, FILE_O_RDWR);
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    if (result < 0) {
        memfd_release_obj(obj);
    }
    return result;
}

char syscall_file_debug_kind(int32_t fd, const char **prefix_out, uint64_t *size_out)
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

int32_t syscall_memfd_shm_handle(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD) {
        return -1;
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t handle = -1;

    if (g_files[fd].used == FILE_USED_MEMFD &&
        fd_is_owned_by_current_process(fd)) {
        handle = g_memfds[fd]->content->shm_handle;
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

    obj->content->shm_handle = handle;
    obj->content->size = shared_memory_size(handle);
    int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    int32_t result = (int32_t)OS_STATUS_LIMIT_REACHED;
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd >= 0) {
        g_files[fd].used = FILE_USED_MEMFD;
        g_files[fd].owner_pid = current_pid;
        g_files[fd].open_index = -1;

        g_files[fd].status_flags = status_flags;
        g_files[fd].descriptor_flags = 0;
        g_memfds[fd] = obj;
        result = fd;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    if (result < 0) {

        obj->content->shm_handle = -1;
        memfd_release_obj(obj);
    }
    return result;
}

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

static int32_t install_watcher(uint8_t used, int32_t instance, uint32_t status_flags)
{
    const int32_t current_pid = process_get_current_pid();
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const int32_t fd = allocate_fd_locked(3, current_pid);
    if (fd >= 0) {
        g_files[fd].used = used;
        g_files[fd].owner_pid = current_pid;
        g_files[fd].open_index = instance;
        g_files[fd].status_flags = status_flags;
        g_files[fd].descriptor_flags = 0u;
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return fd;
}

int32_t syscall_file_create_inotify(uint32_t status_flags)
{
    const int32_t instance = fsnotify_create();
    const int32_t fd = instance < 0 ? instance
                                    : install_watcher(FILE_USED_INOTIFY, instance, status_flags);
    if (instance >= 0 && fd < 0) {
        fsnotify_release(instance);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    return fd;
}

int32_t syscall_file_create_fanotify(const fanotify_options_t *options, uint32_t status_flags)
{
    const int32_t instance = fanotify_create(options);
    const int32_t fd = instance < 0 ? instance
                                    : install_watcher(FILE_USED_FANOTIFY, instance, status_flags);
    if (instance >= 0 && fd < 0) {
        fanotify_release(instance);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    return fd;
}

int32_t syscall_file_create_process(int32_t handle, uint32_t status_flags)
{
    const int32_t fd = install_watcher(FILE_USED_PROCESS, handle, status_flags);
    if (fd < 0) {
        process_handle_release(handle);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    return fd;
}

int32_t syscall_file_process_handle(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_PROCESS) {
        return PROCESS_HANDLE_NONE;
    }
    return g_files[fd].open_index;
}

bool syscall_file_never_changes_readiness(int32_t fd)
{
    char path[FILE_DIR_PATH_MAX];
    if (syscall_file_is_dir(fd) > 0) {
        return true;
    }
    if (fd < 0 || fd >= FILE_MAX_FD) {
        return false;
    }
    if (g_files[fd].used == FILE_USED_MEMFD) {
        return true;
    }
    const kernel_open_file_t *file = g_files[fd].used == FILE_USED_FILE ? fd_open_file(fd) : NULL;
    if (file == NULL || is_device(&file->file) || file->file.fs_driver == NULL ||
        file->file.fs_driver->dev_poll != NULL || !syscall_file_get_path(fd, path, sizeof(path))) {
        return false;
    }
    return strncmp(path, "/proc/", 6u) != 0 && strncmp(path, "/sys/", 5u) != 0;
}

descriptor_kind_t syscall_file_kind(int32_t fd, uint64_t *number_out)
{
    descriptor_kind_t kind = DESCRIPTOR_OTHER;
    process_handle_info_t process;
    *number_out = 0u;
    if (unix_socket_fd_in_range(fd) || syscall_socket_fd_in_range(fd)) {
        *number_out = (uint64_t)(uint32_t)fd;
        return DESCRIPTOR_SOCKET;
    }
    if (syscall_eventfd_is_valid(fd)) {
        return DESCRIPTOR_EVENT;
    }
    if (syscall_epoll_is_valid(fd)) {
        return DESCRIPTOR_EPOLL;
    }
    if (process_handle_describe(syscall_file_process_handle(fd), &process)) {
        *number_out = process.serial;
        return DESCRIPTOR_PROCESS;
    }
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const kernel_pipe_t *pipe = find_pipe_for_fd(fd, NULL);
    if (pipe != NULL && pipe->path == NULL) {
        kind = DESCRIPTOR_PIPE;
        *number_out = pipe->number;
    } else if (pipe == NULL && fd >= 0 && fd < FILE_MAX_FD) {
        switch (g_files[fd].used) {
            case FILE_USED_MEMFD:
                kind = DESCRIPTOR_MEMORY;
                *number_out = g_memfds[fd] != NULL ? g_memfds[fd]->content->number : 0u;
                break;
            case FILE_USED_TIMERFD:  kind = DESCRIPTOR_TIMER; break;
            case FILE_USED_SIGNALFD: kind = DESCRIPTOR_SIGNAL; break;
            case FILE_USED_INOTIFY:  kind = DESCRIPTOR_INOTIFY; break;
            case FILE_USED_FANOTIFY: kind = DESCRIPTOR_FANOTIFY; break;
            default: break;
        }
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return kind;
}

int32_t syscall_file_fanotify_instance(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_FANOTIFY ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    return g_files[fd].open_index;
}

int32_t syscall_file_inotify_instance(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != FILE_USED_INOTIFY ||
        !fd_is_owned_by_current_process(fd)) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    return g_files[fd].open_index;
}

bool syscall_file_takes_messages(int32_t fd)
{
    const kernel_open_file_t *file =
        fd >= 0 && fd < FILE_MAX_FD && g_files[fd].used == FILE_USED_FILE ? fd_open_file(fd)
                                                                          : NULL;
    return file != NULL && vfs_file_takes_messages(&file->file);
}

int64_t syscall_file_read_message(int32_t fd, void *user_buffer, uint64_t size)
{
    kernel_open_file_t *file = syscall_file_takes_messages(fd) ? fd_open_file(fd) : NULL;
    if (file == NULL || !fd_is_owned_by_current_process(fd)) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    const bool waits = !fd_never_waits(fd);
    const uint64_t capacity = size < FILE_MESSAGE_MAX ? size : FILE_MESSAGE_MAX;
    for (;;) {
        int64_t rc = waits ? vfs_dev_wait(&file->file) : 0;
        if (rc < 0) {
            return rc;
        }
        uint8_t *message = (uint8_t *)malloc((size_t)capacity);
        if (message == NULL) {
            return MESSAGE_NO_MEMORY;
        }
        rc = syscall_file_read(fd, message, capacity);
        if (rc > 0 && copy_to_user_trusted(user_buffer, message, (uint64_t)rc) != 0u) {
            rc = MESSAGE_FAULT;
        }
        free(message);
        if (rc != MESSAGE_NONE || !waits) {
            return rc;
        }
    }
}

int64_t syscall_file_write_message(int32_t fd, const void *user_buffer, uint64_t size)
{
    if (size > FILE_MESSAGE_MAX) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    uint8_t *message = (uint8_t *)malloc((size_t)size + 1u);
    if (message == NULL) {
        return MESSAGE_NO_MEMORY;
    }
    const int64_t rc = copy_from_user_trusted(message, user_buffer, size) != 0u
                           ? MESSAGE_FAULT : syscall_file_write(fd, message, size);
    free(message);
    return rc;
}

bool syscall_file_is_event_source(int32_t fd)
{
    return fd >= 0 && fd < FILE_MAX_FD &&
           (g_files[fd].used == FILE_USED_TIMERFD ||
            g_files[fd].used == FILE_USED_SIGNALFD ||
            g_files[fd].used == FILE_USED_INOTIFY ||
            g_files[fd].used == FILE_USED_FANOTIFY);
}

int32_t syscall_file_is_pty(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1 ||
        !fd_is_owned_by_current_process(fd)) {
        return 0;
    }
    kernel_open_file_t *file = fd_open_file(fd);
    return (file != NULL && devfs_file_is_pty(&file->file)) ? 1 : 0;
}

int32_t syscall_file_is_block(int32_t fd)
{
    if (fd < 0 || fd >= FILE_MAX_FD || g_files[fd].used != 1 ||
        !fd_is_owned_by_current_process(fd)) {
        return 0;
    }
    const kernel_open_file_t *file = fd_open_file(fd);
    return file != NULL && file->file.fs_driver != NULL &&
           file->file.fs_driver->block_device ? 1 : 0;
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

#define FILE_IOCTL_NONBLOCK 0x5421u

static int64_t pipe_set_nonblock(int32_t fd, uint64_t arg)
{
    int32_t on = 0;
    if (copy_from_user(&on, (const void *)(uintptr_t)arg, sizeof(on)) != 0u) {
        return (int64_t)OS_STATUS_FAULT;
    }
    if (on != 0) {
        g_files[fd].status_flags |= FILE_O_NONBLOCK;
    } else {
        g_files[fd].status_flags &= ~FILE_O_NONBLOCK;
    }
    return 0;
}

int64_t syscall_file_ioctl(int32_t fd, uint64_t request, uint64_t arg)
{
    if (request == FILE_IOCTL_NONBLOCK && find_pipe_for_fd(fd, NULL) != NULL &&
        fd_is_owned_by_current_process(fd)) {
        return pipe_set_nonblock(fd, arg);
    }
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

int32_t syscall_file_share_with(int32_t fd, int32_t pid)
{
    if (fd < 0 || fd >= FILE_MAX_FD) return (int32_t)OS_STATUS_INVALID_ARG;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    const int allowed = g_files[fd].used != 0 && fd_is_owned_by_current_process(fd);
    if (allowed) fd_extra_owner_set(&g_files[fd], pid);
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
    return allowed ? 0 : (int32_t)OS_STATUS_ACCESS_DENIED;
}

void syscall_file_unshare_with(int32_t fd, int32_t pid)
{
    if (fd < 0 || fd >= FILE_MAX_FD) return;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_file_table_lock);
    fd_extra_owner_clear(&g_files[fd], pid);
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);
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

    if (parent_pid < OS_CONFIG_PROCESS_MAX_COUNT &&
        child_pid < OS_CONFIG_PROCESS_MAX_COUNT) {
        g_std_closed[child_pid] = g_std_closed[parent_pid];
    }
    spinlock_unlock(&g_file_table_lock);
    irq_restore(irq_flags);

}
