#pragma once

 











#include <stdint.h>
#include <stdbool.h>

typedef struct vfs_dirent {
    char name[256];
    bool is_directory;
    uint32_t size;
} vfs_dirent_t;

 











typedef enum {
    VFS_MEDIA_KIND_UNKNOWN = 0,
    VFS_MEDIA_KIND_OPTICAL,   
    VFS_MEDIA_KIND_DISK,      
    VFS_MEDIA_KIND_PSEUDO,    
} vfs_media_kind_t;
