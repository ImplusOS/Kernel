#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "Core/Sync/Mutex.h"
#include "Kernel/Interfaces/VFS_File.h"
#include "Kernel/Interfaces/VFS_Dirent.h"
#include "Kernel/Interfaces/VFS_Times.h"

struct vfs_driver;

typedef struct vnode {
    uint64_t inode_num;
    uint64_t size;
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

typedef struct vfs_driver {
    const char *fs_type;
    const char *prefix;
    vfs_media_kind_t media_kind;
    uint64_t max_file_size;
    bool block_device;
    bool (*find_file)(const char *path, vfs_file_t *out_file);
    bool (*read_file)(vfs_file_t *file, uint8_t *buffer);
    bool (*write_file)(vfs_file_t *file, const uint8_t *buffer);
    bool (*read_at)(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size);
    bool (*write_at)(vfs_file_t *file, uint64_t offset, const uint8_t *buffer, uint32_t size);
    bool (*truncate)(vfs_file_t *file, uint64_t new_size);
    uint64_t (*get_file_size)(vfs_file_t *file);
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

    int64_t (*dev_ioctl)(vfs_file_t *file, uint64_t request, uint64_t arg);
    int64_t (*dev_read)(vfs_file_t *file, uint8_t *buffer, uint64_t length,
                        uint32_t nonblock);
    uint32_t (*dev_poll)(vfs_file_t *file, uint32_t events);
    int64_t (*dev_mmap)(vfs_file_t *file, uint64_t offset, uint64_t length,
                        uint64_t prot, uint64_t flags);

    int64_t (*dev_write)(vfs_file_t *file, const uint8_t *buffer,
                         uint64_t length, uint32_t nonblock);

    int64_t (*dev_wait)(vfs_file_t *file);

    bool (*open_file)(vfs_file_t *file, uint64_t flags);

    bool (*symlink)(const char *target, const char *linkpath);
    int32_t (*readlink)(const char *path, char *buf, uint32_t size);

    bool (*set_mode)(const char *path, vfs_file_t *file, uint32_t mode);
    int32_t (*get_mode)(const char *path, vfs_file_t *file);

    int32_t (*share_map)(vfs_file_t *file, uint64_t length);

    int32_t (*creat_excl)(const char *path, const uint8_t *data, uint32_t size);

    bool (*get_times)(const char *path, vfs_file_t *file, vfs_times_t *out);
    bool (*set_times)(const char *path, vfs_file_t *file,
                      const vfs_timespec_t *atime, const vfs_timespec_t *mtime);

    int32_t (*rename)(const char *old_path, const char *new_path);
    int32_t (*link)(const char *old_path, const char *new_path);
    uint32_t (*get_links)(const char *path, vfs_file_t *file);

    void (*sync)(void);

    void (*release_lookup)(vfs_file_t *file);

    bool (*get_space)(const char *path, vfs_file_t *file,
                      uint64_t *total_bytes, uint64_t *free_bytes);

    bool (*get_owner)(const char *path, vfs_file_t *file,
                      uint32_t *uid_out, uint32_t *gid_out);
    bool (*set_owner)(const char *path, vfs_file_t *file,
                      uint32_t uid, uint32_t gid);
} vfs_driver_t;

#define VFS_RENAME_NOT_MINE (-18)
#define VFS_LINK_NOT_SUPPORTED (-1000)
