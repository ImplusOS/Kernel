#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "Kernel/BootInfo.h"

void boot_trust_init(const BOOT_INFO *boot_info);
bool boot_trust_admit(const char *path, const void *data, size_t size);
bool boot_trust_admit_file(const char *path);
