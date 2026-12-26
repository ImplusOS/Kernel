#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "Kernel/Interfaces/VFS_Dirent.h"
#include "Kernel/Interfaces/VFS_Times.h"
#include "Kernel/Interfaces/FS_ModuleOps.h"

#define EXTFS_HANDLE_MAGIC  0x45585446u

typedef struct {
    uint32_t magic;
    uint32_t ino;
    uint32_t gen;
    uint8_t  vol;
    uint8_t  opened;
    uint16_t reserved;
} extfs_handle_t;

bool     extfs_op_volume_probe(const fs_volume_source_t *source,
                               char type_out[VOLUME_TYPE_MAX],
                               char label_out[VOLUME_LABEL_MAX]);
int32_t  extfs_op_volume_mount(const fs_volume_source_t *source, bool *read_only_out);
int32_t  extfs_op_volume_unmount(const char *name);
bool     extfs_op_init(void);
bool     extfs_op_find_file(const char *path, void *handle, uint64_t *out_id,
                            uint64_t *out_size);
bool     extfs_op_open(void *handle, uint64_t flags);
void     extfs_op_release(void *handle);
bool     extfs_op_read_file(void *handle, uint8_t *buffer);
bool     extfs_op_write_file(void *handle, const uint8_t *buffer);
bool     extfs_op_read_at(void *handle, uint64_t offset, uint8_t *buffer,
                          uint32_t size);
bool     extfs_op_write_at(void *handle, uint64_t offset, const uint8_t *buffer,
                           uint32_t size);
bool     extfs_op_truncate(void *handle, uint64_t new_size);
uint64_t extfs_op_get_file_size(void *handle);

bool     extfs_op_creat(const char *path);
int32_t  extfs_op_creat_excl(const char *path, const uint8_t *data, uint32_t size);
bool     extfs_op_mkdir(const char *path);
bool     extfs_op_unlink(const char *path);
int32_t  extfs_op_rename(const char *old_path, const char *new_path);
bool     extfs_op_symlink(const char *target, const char *linkpath);
int32_t  extfs_op_readlink(const char *path, char *buf, uint32_t size);
bool     extfs_op_set_mode(const char *path, void *handle, uint32_t mode);
int32_t  extfs_op_get_mode(const char *path, void *handle);
bool     extfs_op_get_owner(const char *path, void *handle,
                            uint32_t *uid_out, uint32_t *gid_out);
bool     extfs_op_set_owner(const char *path, void *handle, uint32_t uid, uint32_t gid);
bool     extfs_op_get_times(const char *path, void *handle, vfs_times_t *out);
bool     extfs_op_set_times(const char *path, void *handle,
                            const vfs_timespec_t *atime, const vfs_timespec_t *mtime);

int32_t  extfs_op_opendir(const char *path);
int32_t  extfs_op_readdir(int32_t handle, vfs_dirent_t *out_entry);
int32_t  extfs_op_closedir(int32_t handle);

bool     extfs_op_get_space(const char *path, void *handle,
                            uint64_t *total_bytes, uint64_t *free_bytes);
void     extfs_op_sync(void);

void     extfs_op_shutdown(void);

int      extfs_op_last_error(void);
