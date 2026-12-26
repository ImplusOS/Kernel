#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Interfaces/VFS_Types.h"

bool sys_block_owns(const char *path);
bool sys_block_text(const char *path, char *out, uint32_t cap);
bool sys_block_link(const char *path, char *out, uint32_t cap);
bool sys_block_is_directory(const char *path);
bool sys_block_entry(const char *path, uint32_t index, vfs_dirent_t *out);
