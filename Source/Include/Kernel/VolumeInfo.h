#pragma once

#include <stdint.h>

#define VOLUME_NAME_MAX   32u
#define VOLUME_LABEL_MAX  64u
#define VOLUME_TYPE_MAX   16u
#define VOLUME_MOUNT_ROOT "/mnt"

#define VOLUME_FLAG_MOUNTED       (1u << 0)
#define VOLUME_FLAG_READ_ONLY     (1u << 1)
#define VOLUME_FLAG_SYSTEM        (1u << 2)
#define VOLUME_FLAG_DISK_WRITABLE (1u << 3)
#define VOLUME_FLAG_EFI           (1u << 4)
#define VOLUME_FLAG_WHOLE_DISK    (1u << 5)
#define VOLUME_FLAG_CAN_MOUNT     (1u << 6)
#define VOLUME_FLAG_FOREIGN       (1u << 7)

#define VOLUME_MOUNT_READ_ONLY    (1u << 0)

#define VOLUME_CONTROL_MOUNT      1u
#define VOLUME_CONTROL_UNMOUNT    2u
#define VOLUME_CONTROL_FORMAT     3u
#define VOLUME_CONTROL_RESCAN     4u

typedef struct {
    uint32_t id;
    uint32_t disk;
    uint32_t partition;
    uint32_t flags;
    uint64_t first_sector;
    uint64_t sector_count;
    uint64_t total_bytes;
    uint64_t free_bytes;
    char     name[VOLUME_NAME_MAX];
    char     label[VOLUME_LABEL_MAX];
    char     fs_type[VOLUME_TYPE_MAX];
} volume_info_t;
