#pragma once

/*
 * fs_module_ops_t -- the single structure every filesystem driver module
 * (FAT32_Driver.ELF, exFAT_Driver.ELF, ISO9660_Driver.ELF, ...) exports to
 * the kernel as its driver_module_descriptor_t.driver_api, replacing the
 * three bespoke per-filesystem vtables (fat32_driver_t / exfat_driver_t /
 * iso9660_driver_t) and the three near-identical kernel-resident
 * *_VFS_Bridge.c files that used to translate each of them into a
 * vfs_driver_t. There is now one kernel-side bridge,
 * Kernel/Drivers/Module/FS_VFS_Bridge.c, driven entirely by this struct.
 * See Docs/Others/TODO_OS_Refactor.md 6.2.
 *
 * Design points that let a single generic bridge do the job the per-fs
 * bridges used to:
 *
 *  - A file is an opaque `void *handle`. The module never sees vfs_file_t.
 *    The bridge allocates `handle_size` bytes before calling find_file()
 *    and frees them (after the optional release() hook) on close; the
 *    module just fills that buffer with whatever its private per-open file
 *    state is (the former FAT32_FILE / exFAT_FILE / ISO9660_FILE).
 *
 *  - readdir() fills a vfs_dirent_t directly, so the FAT-attribute /
 *    is_directory-flag / 64-bit-size-clamp conversions that used to live in
 *    the bridges move into the module, next to the on-disk format they
 *    describe.
 *
 *  - Every hook except find_file/init may be NULL. A read-only filesystem
 *    leaves the write side (write_file/write_at/truncate/creat/mkdir/unlink)
 *    NULL; the bridge reports failure for those exactly as the old
 *    read-only stubs did.
 *
 *  - `fs_type` / `media_kind` are copied into the vfs_driver_t the bridge
 *    hands to vfs_mount(), so VFS boot-time policy (vfs_set_default_fs* )
 *    keeps working unchanged.
 */

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "kernel/interfaces/vfs_dirent.h"
#include "kernel/interfaces/vfs_times.h"

typedef struct fs_module_ops {
    const char      *fs_type;      /* human-readable label, e.g. "fat32" */
    vfs_media_kind_t media_kind;   /* VFS boot-time policy hint */
    uint32_t         handle_size;  /* sizeof the module's private per-open file handle */

    /* Resolve/mount the backing partition. Called (once, lazily) by the
     * bridge before any other hook; re-run if the module is reloaded. */
    bool (*init)(void);

    /* ---- path-based ---- */
    /* Populate the caller-provided `handle` (handle_size bytes) and report a
     * stable per-file identity in *out_id (used as st_ino by the Linux
     * compat layer -- must not collide between distinct files) and the file
     * size in *out_size. */
    bool (*find_file)(const char *path, void *handle,
                      uint64_t *out_id, uint32_t *out_size);
    bool (*creat)(const char *path);
    bool (*mkdir)(const char *path);
    bool (*unlink)(const char *path);

    /* ---- handle-based (handle == the buffer find_file filled) ---- */
    bool     (*read_file)(void *handle, uint8_t *buffer);
    bool     (*write_file)(void *handle, const uint8_t *buffer);
    bool     (*read_at)(void *handle, uint32_t offset, uint8_t *buffer, uint32_t size);
    bool     (*write_at)(void *handle, uint32_t offset, const uint8_t *buffer, uint32_t size);
    bool     (*truncate)(void *handle, uint32_t new_size);
    uint32_t (*get_file_size)(void *handle);
    void     (*release)(void *handle);  /* optional teardown before the bridge free()s handle */

    /* ---- directories ---- */
    int32_t (*opendir)(const char *path);
    int32_t (*readdir)(int32_t handle, vfs_dirent_t *out_entry);
    int32_t (*closedir)(int32_t handle);

    /* ---- misc (all optional) ---- */
    void (*list_root)(void);
    void (*set_case_sensitive)(bool enabled);
    bool (*get_case_sensitive)(void);

    /* Media probing: called by the block layer (IO_Main.c) to ask whether
     * this filesystem recognizes the given partition's on-disk format.
     * `read_sector` is a callback to read one 512-byte sector from the
     * device (LBA 0 = partition start). The implementation should read
     * only what it needs to recognize its format and return true/false.
     * May be NULL if the filesystem does not support on-disk detection
     * (e.g., pseudo filesystems). */
    bool (*probe_media)(bool (*read_sector)(uint64_t lba, uint8_t *buffer),
                        uint64_t partition_lba);

    /* ---- timestamps (optional) ----
     * The module side of vfs_driver_t::get_times / ::set_times. `handle`,
     * when not NULL, is a buffer find_file() filled (and `path` may be NULL);
     * otherwise `path` names any node, directories included.
     *   get_times : false when there is no such node or the format records
     *               no times for it (a FAT root directory).
     *   set_times : a NULL atime/mtime is left as it is. NULL hook on
     *               read-only media. */
    bool (*get_times)(const char *path, void *handle, vfs_times_t *out);
    bool (*set_times)(const char *path, void *handle,
                      const vfs_timespec_t *atime, const vfs_timespec_t *mtime);

    /* ---- added with the ext2/3/4 module (all optional) ----
     * Like get_times/set_times before them, appended and read without a
     * size check: filesystem modules are built and staged with the kernel
     * (driver API 2.7), so a module built against the shorter struct must
     * not be loaded by this kernel. Each mirrors the vfs_driver_t hook of the same name (Core/vfs/
     * vfs_types.h), with the module's handle in place of a vfs_file_t.
     *   mount_prefix : where the bridge mounts the module; NULL or "" is the
     *                  catch-all root the boot filesystems share. Paths
     *                  reach the module whole, prefix included.
     *   open         : a find_file() handle became an open(2) descriptor;
     *                  paired with release(). A plain lookup (stat) never
     *                  calls it, so it is where "this file is open" is known.
     *   set_mode, get_mode : `handle` (non-NULL) or `path`.
     *   sync         : make what was written durable and the volumes clean
     *                  (sync(2), shutdown). */
    const char *mount_prefix;
    bool    (*open)(void *handle, uint64_t flags);
    bool    (*symlink)(const char *target, const char *linkpath);
    int32_t (*readlink)(const char *path, char *buf, uint32_t size);
    bool    (*set_mode)(const char *path, void *handle, uint32_t mode);
    int32_t (*get_mode)(const char *path, void *handle);
    int32_t (*rename)(const char *old_path, const char *new_path);
    int32_t (*creat_excl)(const char *path, const uint8_t *data, uint32_t size);
    void    (*sync)(void);

    /* ---- appended the same way (optional) ----
     *   release_id : release(), and whether the id find_file() gave the
     *                handle is retired with it. FAT32 names a file by its
     *                directory slot and keeps that id for the handles of a
     *                file renamed or deleted while open, so it stays unique
     *                and stable while open as an inode number does; once
     *                the last of those handles goes, the slot's next file
     *                may be given the id. The bridge then reports it as
     *                changed (vfs_note_content_changed()), so nothing
     *                cached under it -- FileMap's shared pages of the old
     *                file -- is served for the new one. A module with this
     *                hook leaves release() NULL. */
    bool    (*release_id)(void *handle);
    /*   get_space  : size of the volume that holds `path`, or the open file
     *                `handle` when that is not NULL, and what is free on it,
     *                both in bytes. */
    bool    (*get_space)(const char *path, void *handle,
                         uint64_t *total_bytes, uint64_t *free_bytes);
} fs_module_ops_t;

/*
 * Small helper for a module's readdir() shim: copy an on-disk name (which
 * may be longer than vfs_dirent_t.name and is not guaranteed to fit) into
 * out_entry->name, always NUL-terminated. Lives here rather than in each
 * module because driver modules link -nostdlib and only get memset/memcpy
 * from the kernel API -- no strncpy.
 */
static inline void fs_dirent_set_name(vfs_dirent_t *out_entry, const char *name)
{
    size_t i = 0;
    for (; i + 1u < sizeof(out_entry->name) && name[i] != '\0'; ++i) {
        out_entry->name[i] = name[i];
    }
    out_entry->name[i] = '\0';
}
