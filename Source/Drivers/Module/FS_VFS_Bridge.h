#pragma once

#include <stdbool.h>

#include <stdint.h>

#include "Core/VFS/VFS.h"
#include "Kernel/Interfaces/FS_ModuleOps.h"

bool fs_bridge_mount_all(void);
const fs_volume_ops_t *fs_bridge_volume_ops(uint32_t index);
bool fs_bridge_root_first_sector(uint64_t *out_sector);
bool fs_bridge_restart_root(void);
