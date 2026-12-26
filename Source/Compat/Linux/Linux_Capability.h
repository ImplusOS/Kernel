#pragma once

#include <stdbool.h>
#include <stdint.h>

int64_t linux_capget(uint64_t header_ptr, uint64_t data_ptr);
int64_t linux_capset(uint64_t header_ptr, uint64_t data_ptr);
bool linux_capability_prctl(uint64_t option, uint64_t arg2, uint64_t arg3, int64_t *result);
