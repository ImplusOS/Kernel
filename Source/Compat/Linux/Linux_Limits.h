#pragma once

#include <stdint.h>

int64_t linux_limit(uint64_t resource, uint64_t new_ptr, uint64_t old_ptr);
