#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Interfaces/VFS_Types.h"

bool sys_power_owns(const char *path);
bool sys_power_text(const char *path, char *out, uint32_t cap);
bool sys_power_is_directory(const char *path);
bool sys_power_entry(const char *path, uint32_t index, vfs_dirent_t *out);
int64_t sys_power_write(uint64_t id, const uint8_t *data, uint64_t size);
uint64_t sys_power_write_id(const char *path);
