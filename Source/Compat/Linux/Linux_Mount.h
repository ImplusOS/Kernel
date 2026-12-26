#pragma once

#include <stdint.h>

#include "Kernel/Interfaces/VFS_File.h"

int64_t linux_mount(const char *source, const char *target, const char *type, uint64_t flags);
int64_t linux_mount_fuse(const vfs_file_t *device, const char *source, const char *target,
                         const char *type, const char *options, uint64_t flags);
int64_t linux_mount_share(const char *target);
void linux_mount_collect(void);
int64_t linux_umount(const char *target, uint64_t flags);
int64_t linux_pivot_root(const char *new_root, const char *put_old);
