#pragma once

#include <stdint.h>

#include "Kernel/Interfaces/VFS_Types.h"

const vfs_driver_t *cgroupfs_vfs_get_driver(void);
uint32_t cgroupfs_group_of(const char *path);
uint64_t cgroupfs_identity(uint32_t group);
