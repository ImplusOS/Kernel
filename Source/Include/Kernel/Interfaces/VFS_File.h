#pragma once

#include <stdint.h>

struct vfs_driver;

#define VFS_FILE_SIZE_MAX  0xFFFFFFFF000ull
#define VFS_FILE_SIZE_4GIB 0xFFFFFFFFull

typedef struct vfs_file {
    uint64_t internal_id;
    uint64_t size;
    void *driver_data;
    const struct vfs_driver *fs_driver;
} vfs_file_t;
