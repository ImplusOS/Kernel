#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/Interfaces/VFS_Types.h"

#define SYS_MACHINE_ROOT "/sys/devices/system"

bool sys_machine_owns(const char *path);
bool sys_machine_text(const char *path, char *out, uint32_t cap);
bool sys_machine_link(const char *path, char *out, uint32_t cap);
bool sys_machine_is_directory(const char *path);
bool sys_machine_entry(const char *path, uint32_t index, vfs_dirent_t *out);
