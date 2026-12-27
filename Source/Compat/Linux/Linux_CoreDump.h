#pragma once

#include <stdbool.h>
#include <stdint.h>

#define LINUX_CORE_DIRECTORY "/var/crash"
#define LINUX_CORE_PATTERN   LINUX_CORE_DIRECTORY "/core.%e.%p"

void linux_core_init(void);
bool linux_core_write(int32_t pid, int32_t faulting_tid, uint64_t size_limit);
