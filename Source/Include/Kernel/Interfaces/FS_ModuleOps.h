#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "Kernel/Interfaces/VFS_Dirent.h"
#include "Kernel/Interfaces/VFS_Times.h"
#include "Kernel/VolumeInfo.h"

typedef struct {
    uint32_t    disk;
    uint64_t    first_sector;
    uint64_t    sector_count;
    bool        writable;
    const char *name;
} fs_volume_source_t;

typedef struct {
    bool    (*probe)(const fs_volume_source_t *source,
                     char type_out[VOLUME_TYPE_MAX], char label_out[VOLUME_LABEL_MAX]);
    int32_t (*mount)(const fs_volume_source_t *source, bool *read_only_out);
    int32_t (*unmount)(const char *name);
    int32_t (*format)(const fs_volume_source_t *source, const char *fs_type,
                      const char *label);
} fs_volume_ops_t;

typedef struct fs_module_ops {
    const char      *fs_type;
    vfs_media_kind_t media_kind;
    uint32_t         handle_size;
    uint64_t         max_file_size;

    bool (*init)(void);

    bool (*find_file)(const char *path, void *handle,
                      uint64_t *out_id, uint64_t *out_size);
    bool (*creat)(const char *path);
    bool (*mkdir)(const char *path);
    bool (*unlink)(const char *path);

    bool     (*read_file)(void *handle, uint8_t *buffer);
    bool     (*write_file)(void *handle, const uint8_t *buffer);
    bool     (*read_at)(void *handle, uint64_t offset, uint8_t *buffer, uint32_t size);
    bool     (*write_at)(void *handle, uint64_t offset, const uint8_t *buffer, uint32_t size);
    bool     (*truncate)(void *handle, uint64_t new_size);
    uint64_t (*get_file_size)(void *handle);
    void     (*release)(void *handle);

    int32_t (*opendir)(const char *path);
    int32_t (*readdir)(int32_t handle, vfs_dirent_t *out_entry);
    int32_t (*closedir)(int32_t handle);

    void (*list_root)(void);
    void (*set_case_sensitive)(bool enabled);
    bool (*get_case_sensitive)(void);

    bool (*probe_media)(bool (*read_sector)(uint64_t lba, uint8_t *buffer),
                        uint64_t partition_lba);

    bool (*get_times)(const char *path, void *handle, vfs_times_t *out);
    bool (*set_times)(const char *path, void *handle,
                      const vfs_timespec_t *atime, const vfs_timespec_t *mtime);

    const char *mount_prefix;
    bool    (*open)(void *handle, uint64_t flags);
    bool    (*symlink)(const char *target, const char *linkpath);
    int32_t (*readlink)(const char *path, char *buf, uint32_t size);
    bool    (*set_mode)(const char *path, void *handle, uint32_t mode);
    int32_t (*get_mode)(const char *path, void *handle);
    int32_t (*rename)(const char *old_path, const char *new_path);
    int32_t (*creat_excl)(const char *path, const uint8_t *data, uint32_t size);
    void    (*sync)(void);

    bool    (*release_id)(void *handle);

    bool    (*get_space)(const char *path, void *handle,
                         uint64_t *total_bytes, uint64_t *free_bytes);

    bool    (*get_owner)(const char *path, void *handle,
                         uint32_t *uid_out, uint32_t *gid_out);
    bool    (*set_owner)(const char *path, void *handle,
                         uint32_t uid, uint32_t gid);

    const fs_volume_ops_t *volumes;
    bool    (*root_first_sector)(uint64_t *out_sector);
} fs_module_ops_t;

static inline void fs_dirent_set_name(vfs_dirent_t *out_entry, const char *name)
{
    size_t i = 0;
    for (; i + 1u < sizeof(out_entry->name) && name[i] != '\0'; ++i) {
        out_entry->name[i] = name[i];
    }
    out_entry->name[i] = '\0';
}
