#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "Core/sync/Mutex.h"
#include "kernel/interfaces/vfs_file.h"
#include "kernel/interfaces/vfs_dirent.h"
#include "kernel/interfaces/vfs_times.h"

struct vfs_driver;

typedef struct vnode {
    uint64_t inode_num;
    uint32_t size;
    uint32_t type;
    const struct vfs_driver *fs;
    void *fs_priv;
    uint32_t refcount;
    mutex_t lock;
} vnode_t;

typedef struct file {
    vnode_t *vnode;
    uint64_t offset;
    uint32_t mode;
    uint32_t refcount;
    vfs_file_t legacy_file;
    mutex_t lock;
} file_t;

/* vfs_dirent_t and vfs_media_kind_t now live in
 * kernel/interfaces/vfs_dirent.h (included above) so a filesystem driver
 * module can see them without dragging in vnode_t/file_t's Mutex.h. */

typedef struct vfs_driver {
    const char *fs_type;
    const char *prefix;
    vfs_media_kind_t media_kind;
    bool (*find_file)(const char *path, vfs_file_t *out_file);
    bool (*read_file)(vfs_file_t *file, uint8_t *buffer);
    bool (*write_file)(vfs_file_t *file, const uint8_t *buffer);
    bool (*read_at)(vfs_file_t *file, uint32_t offset, uint8_t *buffer, uint32_t size);
    bool (*write_at)(vfs_file_t *file, uint32_t offset, const uint8_t *buffer, uint32_t size);
    bool (*truncate)(vfs_file_t *file, uint32_t new_size);
    uint32_t (*get_file_size)(vfs_file_t *file);
    bool (*creat)(const char *path);
    bool (*mkdir)(const char *path);
    int32_t (*opendir)(const char *path);
    int32_t (*readdir)(int32_t handle, vfs_dirent_t *out_entry);
    int32_t (*closedir)(int32_t handle);
    bool (*close_file)(vfs_file_t *file);
    bool (*unlink)(const char *path);
    void (*list_root)(void);
    void (*set_case_sensitive)(bool enabled);
    bool (*get_case_sensitive)(void);

    /* Optional character-device hooks (devfs only, all may be NULL). A driver
     * that sets any of these is telling the syscall file layer that fds opened
     * on its nodes are character devices: read()/poll() prefer dev_read/dev_poll
     * over read_at, and ioctl()/mmap() are routed to dev_ioctl/dev_mmap instead
     * of failing. Used by /dev/dri/card0 (DRM/KMS) and /dev/input/event* (evdev)
     * for the foreign-X-server path -- see TODO_Doom_Xorg_MethodA.md M2/M3.
     *   dev_ioctl : Linux _IOC-encoded request; returns >=0 or -errno.
     *   dev_read  : like read(2); returns byte count or -errno (-11 = EAGAIN).
     *   dev_poll  : returns POLLIN(0x1)/POLLOUT(0x4)/... bits currently ready.
     *   dev_mmap  : map device memory for `length` bytes at file `offset` into
     *               the caller's address space; returns user VA or -errno. */
    int64_t (*dev_ioctl)(vfs_file_t *file, uint64_t request, uint64_t arg);
    int64_t (*dev_read)(vfs_file_t *file, uint8_t *buffer, uint64_t length,
                        uint32_t nonblock);
    uint32_t (*dev_poll)(vfs_file_t *file, uint32_t events);
    int64_t (*dev_mmap)(vfs_file_t *file, uint64_t offset, uint64_t length,
                        uint64_t prot, uint64_t flags);
    /*   dev_write : like write(2); returns byte count or -errno. Unlike
     *               dev_read's user pointer, `buffer` is KERNEL memory --
     *               syscall_file_write() stages the user bytes first, the
     *               same contract write_at has. A device that can accept a
     *               short write (a pty whose output ring is full) needs this
     *               instead of write_at, which is all-or-nothing. */
    int64_t (*dev_write)(vfs_file_t *file, const uint8_t *buffer,
                         uint64_t length, uint32_t nonblock);

    /* Optional. Called by the fd layer once find_file() has been accepted for
     * a real open(2), and paired with close_file(). Filesystems whose nodes
     * are stateless do not need it; /dev/ptmx does, because "look this path
     * up" (stat, access, a path-exists probe -- none of which close what they
     * find) must not be what allocates a pseudo-terminal.
     *   flags : the open(2) flags, so a device can honour O_NOCTTY.
     *   false : refuse the open; close_file() is NOT called. */
    bool (*open_file)(vfs_file_t *file, uint64_t flags);

    /* Optional symbolic links (both NULL for a filesystem without them, which
     * is how the read-only boot media and the generated pseudo-filesystems
     * answer). tmpfs, ext2/3/4 and FAT32 (as "XSym" files) implement them,
     * which covers the trees real Linux programs put links in (/tmp, /run,
     * /var, /home) -- Chromium's ProcessSingleton refuses to start a browser
     * when it cannot create <user-data-dir>/SingletonLock.
     *   symlink  : create `linkpath` pointing at `target`; false if it exists
     *              or the path is not ours.
     *   readlink : copy the target into `buf` (NOT NUL-terminated, same as
     *              readlink(2)); returns the byte count, or -1 when `path` is
     *              not a symlink on this filesystem. */
    bool (*symlink)(const char *target, const char *linkpath);
    int32_t (*readlink)(const char *path, char *buf, uint32_t size);

    /* Optional POSIX permission bits (both NULL for a filesystem that has no
     * per-node mode, which is every read-only and generated one here). The
     * VFS mkdir/creat hooks take no mode, so the syscall layer applies the
     * caller's mode with set_mode() right after creating the node.
     *   set_mode : store `mode` (the low 12 bits) for an existing node.
     *   get_mode : the stored bits, or <0 when this filesystem has no node
     *              there -- the caller then falls back to its default.
     * Both take `file` (an open file of this filesystem) when non-NULL, else
     * `path`: fstat(2) and fchmod(2) have only the open file.
     * Chromium needs this: mkdtemp() creates its ProcessSingleton socket
     * directory 0700 and then CHECK()s that stat() reports exactly 0700.
     * And archive extractors (Rust's tar crate, as Discord's updater uses
     * it) create a file 0644 and fchmod() it to its archived mode, which is
     * how the program they unpacked gets its execute bits. */
    bool (*set_mode)(const char *path, vfs_file_t *file, uint32_t mode);
    int32_t (*get_mode)(const char *path, vfs_file_t *file);

    /* Optional. Publish a file's bytes as shared pages so every mapping of
     * the result -- in this process or any other -- sees the same content,
     * instead of the private snapshot a plain read-into-a-new-mapping gives.
     * A filesystem opts in simply by providing the hook; the syscall layer
     * asks for it by capability and never names a filesystem (Core/syscall/
     * Syscall_File.c: syscall_file_is_shareable / syscall_file_share_pages).
     *   returns : a shared-memory handle (> 0) on success, <= 0 when this
     *             file cannot be shared (not this driver's file, a directory,
     *             no room, ...).
     * tmpfs implements it, which is what makes Chromium's /dev/shm buffers
     * actually shared; a driver whose nodes live in page cache could as well. */
    int32_t (*share_map)(vfs_file_t *file, uint64_t length);

    /* Optional. Create `path` holding `size` bytes of `data` only if nothing
     * is there yet, as one step: no other caller can create the same name in
     * between, and nobody can see the file before its content is in it.
     *   returns : 0 created, -17 (EEXIST) when the name exists, another
     *             negative value when this filesystem cannot (not its path,
     *             no room).
     * open(O_CREAT|O_EXCL) needs the first half and link() both -- they are
     * the two halves of Xorg's LockServer(). With a check-then-create in their
     * place, servers started together each "created" the same temp lock file
     * and "linked" it into place, or read the lock while it was still empty,
     * took it for a corrupt one and deleted it; two servers then ran on one
     * display. tmpfs implements it; vfs_creat_excl() falls back to
     * check-then-create for a filesystem that does not. */
    int32_t (*creat_excl)(const char *path, const uint8_t *data, uint32_t size);

    /* Optional timestamps (kernel/interfaces/vfs_times.h). `file`, when not
     * NULL, is a file of this filesystem that find_file() returned -- open or
     * not -- and `path` may then be NULL (fstat); otherwise `path` names any
     * node, directories and symlinks included, and is not followed.
     *   get_times : fill *out; false when this filesystem has no such node or
     *               records no times for it -- vfs_get_times() then answers
     *               with the boot time.
     *   set_times : utimensat(2). A NULL atime/mtime is left as it is; ctime
     *               becomes the current time. false when the node is not
     *               this filesystem's or it cannot store times.
     * Every filesystem used to report the current time for all three, so a
     * file looked modified each time anybody asked: Wine, which keeps
     * wine.inf's mtime in its prefix and updates the prefix when they
     * differ, rebuilt it on every start, and caches keyed on mtimes
     * (fontconfig, GTK's icon cache) never validated. */
    bool (*get_times)(const char *path, vfs_file_t *file, vfs_times_t *out);
    bool (*set_times)(const char *path, vfs_file_t *file,
                      const vfs_timespec_t *atime, const vfs_timespec_t *mtime);

    /* Optional rename(2) within this filesystem: the node -- a file, a
     * symlink or a whole directory tree -- keeps its identity (open
     * descriptors, data, mode, times) and only changes its name, replacing
     * what `new_path` named as rename(2) does. 0, or a negative errno:
     * VFS_RENAME_NOT_MINE (-EXDEV) when either path is not on this
     * filesystem, so vfs_rename() asks the next one or falls back to copying
     * a regular file. Without it a directory could not be renamed at all --
     * vfs_rename() only knows how to copy a file's contents -- and installers
     * that unpack into a staging directory and rename it into place failed
     * with EIO (Discord's updater, TODO_Discord_LinuxABI.md). */
    int32_t (*rename)(const char *old_path, const char *new_path);

    /* Optional. Write back whatever this filesystem still holds and leave
     * its volumes consistent on disk (marked clean). vfs_sync() calls it for
     * every mounted filesystem: sync(2)/syncfs(2) and before power-off or
     * reboot. A filesystem that writes through needs nothing here; the ext
     * driver marks its volumes clean. */
    void (*sync)(void);

    /* Optional. Undo a find_file() that was only a lookup -- stat(2),
     * access(2), an exists probe -- and never became an open(2): free what
     * find_file() allocated for it, and nothing else. NULL for a filesystem
     * whose lookups allocate nothing (close_file() is not a substitute: on
     * devfs it releases the device a real open holds). vfs_release_lookup()
     * calls it. The module bridge allocates a handle on every lookup, and on
     * FAT32 that handle stays on the open-file list until it is released --
     * an unlinked file's clusters are only freed once none is left -- so a
     * probe that never gave its lookup back kept a deleted file's space
     * allocated for good, besides leaking the heap. */
    void (*release_lookup)(vfs_file_t *file);

    /* Optional. Size and free space, in bytes, of the volume holding `path`,
     * or `file` when that is not NULL. statfs(2) reports it, and a write
     * that failed for want of space is told from a failing disk by it. */
    bool (*get_space)(const char *path, vfs_file_t *file,
                      uint64_t *total_bytes, uint64_t *free_bytes);
} vfs_driver_t;

#define VFS_RENAME_NOT_MINE (-18)
