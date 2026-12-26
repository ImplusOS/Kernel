#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Interfaces/VFS_Types.h"

#define FUSE_FS_PREFIX     "/.fuse"
#define FUSE_DEVICE_PREFIX "/dev/fuse"

const vfs_driver_t *fuse_fs_get_vfs_driver(void);
const vfs_driver_t *fuse_device_get_vfs_driver(void);

bool fuse_fs_type(const char *type);
int64_t fuse_fs_mount(const vfs_file_t *device, const char *options, uint32_t owner, char *path,
                      uint32_t cap);
void fuse_fs_daemon_gone(const vfs_file_t *device);
bool fuse_fs_allow_other(const char *path);
int64_t fuse_fs_unmount(const char *path, bool force);
