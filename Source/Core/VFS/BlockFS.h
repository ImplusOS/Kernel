#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/VFS/VFS.h"

#define BLOCKFS_PREFIX "/dev/disk"
#define BLOCKFS_MAJOR  259u

typedef struct {
    uint32_t disk;
    uint32_t partition;
    uint64_t first_sector;
    uint64_t sector_count;
} blockfs_location_t;

const vfs_driver_t *blockfs_get_vfs_driver(void);
bool blockfs_locate(const char *path, blockfs_location_t *out);
uint32_t blockfs_minor(uint32_t disk, uint32_t partition);
bool blockfs_name(uint32_t index, char *out, uint32_t cap);
bool blockfs_has_writer(uint32_t disk, uint64_t first_sector, uint64_t sector_count);
bool blockfs_file_rdev(const vfs_file_t *file, uint64_t *rdev_out);
