#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Interfaces/VFS_Types.h"

#define MEMFD_FS_PREFIX "/.memfd"

const vfs_driver_t *memfd_fs_get_vfs_driver(void);

int32_t memfd_fs_publish(int32_t fd, char *path, uint32_t capacity);
void memfd_fs_settle(int32_t publisher);
int32_t memfd_fs_open(const char *path, uint64_t flags);
