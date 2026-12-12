#pragma once

#include <stdint.h>
#include "Core/vfs/VFS.h"

void syscall_file_init(void);
int32_t syscall_file_open(const char *path, uint64_t flags);
int32_t syscall_file_creat(const char *path);

/* creat() the file, then open it with `flags` -- the create half of
 * open(path, ...|O_CREAT) on a path that does not exist yet. */
int32_t syscall_file_creat_ex(const char *path, uint64_t flags);
/* open(O_CREAT|O_EXCL): OS_STATUS_ALREADY_EXISTS when the name is taken. */
int32_t syscall_file_creat_excl(const char *path, uint64_t flags);

/* fcntl(F_ADD_SEALS) / fcntl(F_GET_SEALS) on a memfd. */
int32_t syscall_memfd_add_seals(int32_t fd, uint32_t seals);
int32_t syscall_memfd_get_seals(int32_t fd);

/* Install a driver-supplied vfs_file_t as a descriptor: syscall_file_open()
 * without the lookup. Used for objects that have no path -- a PRIME dma-buf
 * fd is one, and routing it through open() would mean inventing a /dev node
 * that anybody could open and steal another process's buffer out of.
 * The descriptor is RDWR and takes ownership of `file` (the caller must not
 * use it again), and the driver's close_file hook runs exactly once -- when
 * the last descriptor naming it goes away. Returns the fd, or a negative
 * os_status_t when no slot was free (in which case the caller still owns
 * `file`). */
int32_t syscall_file_install_dev(const vfs_file_t *file);

int64_t syscall_file_read(int32_t fd, uint8_t *buffer, uint64_t len);
int64_t syscall_file_write(int32_t fd, const uint8_t *buffer, uint64_t len);
int64_t syscall_file_seek(int32_t fd, int64_t offset, int32_t whence);
/* Positional read/write (pread/pwrite): the descriptor's offset is left
 * alone, and concurrent callers on one open file are serialised. */
int64_t syscall_file_pread(int32_t fd, uint8_t *buffer, uint64_t len,
                           uint64_t position);
int64_t syscall_file_pwrite(int32_t fd, const uint8_t *buffer, uint64_t len,
                            uint64_t position);

/* A kernel buffer to copy a write's data into from user memory before any
 * filesystem or block-layer lock is taken: a fault on the user buffer under
 * those locks could come back into the filesystem through a file-backed
 * mapping. Returns NULL (callers fall back to a small stack chunk) when all
 * are in use; *bytes_out is its size. Every buffer taken goes back with
 * syscall_io_bounce_put(). */
uint8_t *syscall_io_bounce_get(uint64_t *bytes_out);
void     syscall_io_bounce_put(uint8_t *buffer);
int32_t syscall_file_close(int32_t fd);
int32_t syscall_file_mkdir(const char *path);
int32_t syscall_file_opendir(const char *path);
int32_t syscall_file_readdir(int32_t dir_handle, vfs_dirent_t *out_entry);
int32_t syscall_file_closedir(int32_t dir_handle);
int32_t syscall_file_unlink(const char *path);
int32_t syscall_file_rename(const char *old_path, const char *new_path);
/* link(2) emulated as a content copy (pseudo-fs only). See Syscall_File.c. */
int32_t syscall_file_link(const char *old_path, const char *new_path);
void syscall_file_close_all_for_pid(int32_t pid, uint32_t *closed_fds_out, uint32_t *closed_dirs_out);
/* execve(2) path: close only the descriptors marked FD_CLOEXEC (O_CLOEXEC /
 * fcntl(F_SETFD)), leaving inherited fds (stdin/out/err, explicitly-passed
 * pipes and sockets) open across the exec. Directory handles are always
 * dropped (POSIX opendir() is implicitly close-on-exec). */
void syscall_file_close_cloexec_for_pid(int32_t pid);
int32_t syscall_file_pipe(int32_t fds_out[2]);
int32_t syscall_file_dup(int32_t oldfd);

/* A value identifying the file behind `fd` -- equal for every open of the
 * same file -- or 0 when it cannot be told (not a regular file, no backing
 * object). Used to find a file's memory mappings from a write to it. */
uint64_t syscall_file_identity(int32_t fd);

/* What a lock on `fd` is on (FileLock.h). 1: filled in; 0: something that has
 * no file behind it to lock (a pipe, a memfd, a directory); -1: not open. */
typedef struct {
    const void *mount;
    uint64_t id;
    int32_t description;    /* the open file description */
    uint64_t offset;
    uint64_t size;
} file_lock_target_t;
int syscall_file_lock_target(int32_t fd, file_lock_target_t *out);
/* The caller closed one of several numbers it has for `fd` (which
 * syscall_file_close() does not hear of): its record locks on the file go. */
void syscall_file_drop_record_locks(int32_t fd);

/* Called after every successful write to a regular file, with the offset the
 * write started at and the bytes written (`data` is whatever buffer the
 * caller passed in). One observer; NULL removes it. */
typedef void (*file_write_observer_t)(int32_t fd, uint32_t offset,
                                      const uint8_t *data, uint64_t len);
void syscall_file_set_write_observer(file_write_observer_t observer);
int32_t syscall_file_dup2(int32_t oldfd, int32_t newfd);
int32_t syscall_file_dup_at_least(int32_t oldfd, int32_t minimum_fd);

/* Reopen an existing descriptor under a new fd with `flags` as its access
 * mode -- the meaning of open() on /proc/self/fd/<n>. See the definition. */
int32_t syscall_file_reopen_fd(int32_t oldfd, uint64_t flags);
int32_t syscall_file_truncate(int32_t fd, uint64_t length);
/* True for either end of a pipe (see syscall_file_pipe()). The Linux compat
 * layer needs it to tell a pipe's EAGAIN -- which a blocking fd must never
 * see -- apart from a socket's. */
int syscall_file_is_pipe(int32_t fd);
/* True when `fd` is one end of a pseudo-terminal (/dev/ptmx or /dev/pts/N).
 * The Linux compat layer routes terminal ioctls on such an fd to the pty
 * instead of answering ENOTTY for everything. */
int32_t syscall_file_is_pty(int32_t fd);
/* Bitmask of which syscall_file_is_pty() checks passed; see the definition. */
int32_t syscall_file_get_status_flags(int32_t fd);
int syscall_file_std_is_console(int32_t fd);
int32_t syscall_file_set_status_flags(int32_t fd, uint32_t flags);
int32_t syscall_file_get_descriptor_flags(int32_t fd);
int32_t syscall_file_set_descriptor_flags(int32_t fd, uint32_t flags);
int64_t syscall_file_available(int32_t fd);
uint32_t syscall_file_poll(int32_t fd, uint32_t events);
/* Write count of a pipe's read end (edge-triggered epoll); 0 otherwise. */
uint32_t syscall_file_ready_seq(int32_t fd);
int32_t syscall_file_register_dir(const char *path);
int32_t syscall_file_get_dir_dirent(int32_t fd, vfs_dirent_t *out_entry);
/* Hand back the entry the last get_dir_dirent() returned, unconsumed: the
 * next call returns it again. One entry deep. */
int32_t syscall_file_unget_dir_dirent(int32_t fd, const vfs_dirent_t *entry);
/* The path a directory fd was opened on, so the Linux compat layer can turn
 * openat(dirfd, "relative", ...) into an absolute path. 0 on success. */
int32_t syscall_file_get_dir_path(int32_t fd, char *out, uint32_t size);
int32_t syscall_file_get_file_info(int32_t fd, vfs_file_t *file_out,
                                   uint32_t *writable_out);
/* `realtime`: the timer counts CLOCK_REALTIME (an absolute deadline given
 * to syscall_file_timerfd_settime() is then wall-clock time); otherwise
 * CLOCK_MONOTONIC/CLOCK_BOOTTIME. */
int32_t syscall_file_create_timerfd(bool realtime);
/* True when `fd` is a timerfd with an armed deadline; *deadline_ms_out gets
 * the absolute ms time of the next expiration. Used by the park paths to cap
 * a wait at the nearest timerfd deadline -- see the definition. */
bool syscall_timerfd_deadline_ms(int32_t fd, uint64_t *deadline_ms_out);
/* SYSCALL_FILE_TIMERFD_ABSTIME in `flags`: it_value is an absolute time on
 * the timer's clock (TFD_TIMER_ABSTIME) rather than a delay. */
#define SYSCALL_FILE_TIMERFD_ABSTIME 1u
int32_t syscall_file_timerfd_settime(int32_t fd,
                                     uint32_t flags,
                                     uint64_t it_value_sec,
                                     uint64_t it_value_nsec,
                                     uint64_t it_interval_sec,
                                     uint64_t it_interval_nsec);
int32_t syscall_file_timerfd_gettime(int32_t fd,
                                     uint64_t *it_value_sec_out,
                                     uint64_t *it_value_nsec_out,
                                     uint64_t *it_interval_sec_out,
                                     uint64_t *it_interval_nsec_out);
int32_t syscall_file_create_memfd(const char *name);
/* Diagnostics: a letter for the kind of global fd `fd` ('f' file, 't' tmpfs
 * file, 'd' dir, 'r'/'w' pipe, 'T' timerfd, 'm' memfd, 's' signalfd), 0 if
 * unused; for a file also its mount prefix and size. */
char syscall_file_debug_kind(int32_t fd, const char **prefix_out, uint32_t *size_out);
/* True when `fd` names a memfd, promoted to shared memory or not. */
int syscall_file_is_memfd(int32_t fd);
/* Shared-memory handle backing an shm-promoted memfd, or -1. */
int32_t syscall_memfd_shm_handle(int32_t fd);
/* Install a memfd fd in the current process wrapping an existing shared
 * memory handle (adopts one reference). Returns fd or negative os_status_t. */
int32_t syscall_memfd_install_shm(int32_t handle, uint32_t status_flags);
/* Install a memfd fd wrapping a shared-memory object the caller already
 * owns, taking a reference of its own. This is the send-side counterpart of
 * syscall_memfd_shm_handle(): a native process that has no memfd_create()
 * needs a memfd to hand a shared buffer to a foreign client over SCM_RIGHTS
 * (the Wayland compositor's wl_keyboard.keymap). Returns fd or negative. */
int32_t syscall_memfd_from_shm(int32_t handle);
int32_t syscall_file_create_signalfd(uint64_t mask);
int32_t syscall_file_signalfd_set_mask(int32_t fd, uint64_t mask);
int64_t syscall_timerfd_read(int32_t fd, uint8_t *buffer, uint64_t len);
int64_t syscall_memfd_read(int32_t fd, uint8_t *buffer, uint64_t len);
int64_t syscall_memfd_write(int32_t fd, const uint8_t *buffer, uint64_t len);
int64_t syscall_memfd_pread(int32_t fd, uint8_t *buffer, uint64_t len,
                            uint64_t position);
int64_t syscall_memfd_pwrite(int32_t fd, const uint8_t *buffer, uint64_t len,
                             uint64_t position);
int64_t syscall_signalfd_read(int32_t fd, uint8_t *buffer, uint64_t len);

/* mmap(2) references on the open file description. A mapping must survive the
 * caller closing its fd, so demand-paged file mappings (Core/memory/FileMap.c)
 * hold one of these instead. `acquire` takes a reference from an fd,
 * `reacquire` takes another on a handle already held (fork), `read` fills a
 * KERNEL buffer from the mapped file, `release` drops one reference. */
int32_t syscall_file_mmap_acquire(int32_t fd);
/* Whether this file's bytes can be published as shared pages, and the call
 * that publishes them. Both key off vfs_driver_t::share_map -- a capability
 * the filesystem declares -- so neither names a filesystem. Returns 0 / <= 0
 * when `fd` is not such a file. See the Linux-ABI mmap MAP_SHARED path. */
int syscall_file_is_shareable(int32_t fd);
int32_t syscall_file_share_pages(int32_t fd, uint64_t length);
int32_t syscall_file_mmap_reacquire(int32_t handle);
/* The file behind a reference from syscall_file_mmap_acquire(), NULL if it is
 * not one. Valid while the reference is held. */
const vfs_file_t *syscall_file_mmap_file(int32_t handle);
int64_t syscall_file_mmap_read(int32_t handle, uint64_t offset,
                               uint8_t *kernel_buffer, uint32_t length);
void    syscall_file_mmap_release(int32_t handle);
/* For FileMap's shared page cache: 1 when the mmap'd file lives on a
 * block-device filesystem (a mount whose vfs_media_kind_t is DISK or
 * OPTICAL), whose bytes change only through the VFS -- which tells FileMap
 * (vfs_set_content_watch()) -- so one physical copy of each page may serve
 * every process; *mount_out and *id_out then name the file (the mount's
 * driver copy and the filesystem's internal id). 0 otherwise: pseudo
 * filesystems (tmpfs, devfs, ...) share their pages their own way. Lock-free,
 * like syscall_file_mmap_read(): the caller holds a reference. */
int     syscall_file_mmap_identity(int32_t handle, uint64_t *mount_out,
                                   uint64_t *id_out);

/* Returns 1 if `fd` is a directory handle (opendir/O_DIRECTORY open) owned by
 * the calling process. Used by the Linux compat fstat/statx path so opendir()
 * -- which fstat()s its own fd and bails unless S_ISDIR -- works for foreign
 * binaries (Xorg's module loader walks modules/ with opendir/readdir). */
int syscall_file_is_dir(int32_t fd);
/* Give another process a claim on a file-table descriptor (SCM_RIGHTS). */
int32_t syscall_file_grant(int32_t fd, int32_t pid);
/* SCM_RIGHTS: a queued message's own reference on a file-table slot. hold at
 * send, then exactly one of adopt (received by the calling process, pid; the
 * number it knows the file by is returned) or drop (discarded). */
int32_t syscall_file_pass_hold(int32_t fd);
int32_t syscall_file_pass_adopt(int32_t fd, int32_t pid);
void syscall_file_pass_drop(int32_t fd);
/* Ascending walk of a process's open descriptors; -1 to start, -1 when done.
 * Backs /proc/<pid>/fd -- see the definition. */
int32_t syscall_file_next_open_fd(int32_t pid, int32_t after);

/* Character-device fds (devfs /dev/dri/card0, /dev/input/event*). Returns 1 if
 * `fd` is an open on a devfs node exposing the vfs_driver_t dev_* hooks. */
int32_t syscall_file_is_chardev(int32_t fd);
/* ioctl(2) on such an fd: Linux _IOC-encoded request. -25 (ENOTTY) if the
 * backing driver has no dev_ioctl. */
int64_t syscall_file_ioctl(int32_t fd, uint64_t request, uint64_t arg);
/* mmap(2) on such an fd: map device memory at file `offset` for `length`
 * bytes into the caller. Returns user VA or -errno. */
int64_t syscall_file_dev_mmap(int32_t fd, uint64_t offset, uint64_t length,
                              uint64_t prot, uint64_t flags);

/* fork(2): give `child_pid` the same descriptors as `parent_pid`. fd numbers
 * are global here, so the child is recorded as an additional owner of each
 * slot rather than getting copies; the backing object survives until the last
 * owner closes it. Without this a forked child cannot use any inherited fd --
 * dup2() on the pipe Popen() hands it fails with EFAULT. */
void syscall_file_fork_inherit(int32_t parent_pid, int32_t child_pid);
