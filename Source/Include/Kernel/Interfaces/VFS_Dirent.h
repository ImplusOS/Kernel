#pragma once

#include <stdint.h>
#include <stdbool.h>

#define VFS_DIRENT_LINK 0120000u

typedef struct vfs_dirent {
    char name[256];
    bool is_directory;
    uint64_t size;
    uint32_t type;
    uint64_t id;
} vfs_dirent_t;

typedef enum {
    VFS_MEDIA_KIND_UNKNOWN = 0,
    VFS_MEDIA_KIND_OPTICAL,
    VFS_MEDIA_KIND_DISK,
    VFS_MEDIA_KIND_PSEUDO,
    VFS_MEDIA_KIND_LIVE,
} vfs_media_kind_t;
