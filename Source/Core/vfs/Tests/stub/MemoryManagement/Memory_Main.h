#pragma once
/* The page allocator for the tmpfs harness: page runs from the host heap,
 * counted so the test can see leaks and inject failures. */
#include <stdint.h>
void *alloc_contiguous_pages(uint32_t page_count, uint32_t align_pages);
void free_contiguous_pages(void *addr, uint32_t page_count);
uint64_t get_total_memory_pages(void);
uint64_t memory_free_pages(void);
