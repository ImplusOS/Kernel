#pragma once

#include <stdint.h>

uint32_t proc_numa_maps(int32_t pid, char *out, uint32_t cap);
