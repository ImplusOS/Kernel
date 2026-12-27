#pragma once

#include <stdbool.h>
#include <stdint.h>

void memory_compact_init(void);
void *memory_compact_alloc(uint64_t pages);
uint8_t *memory_compact_scratch(void);
bool memory_compact_for_heap(uint64_t bytes);
void memory_compact_get_stats(uint64_t *succeeded, uint64_t *failed);
