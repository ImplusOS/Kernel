#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

bool dma_init(void);
void* dma_alloc(size_t bytes, uint64_t *phys_out);
void* dma_alloc_ex(size_t bytes, size_t alignment, uint64_t max_address,
                   uint64_t *phys_out);
void dma_free(void *virt, size_t bytes);
void *device_pages_alloc(size_t bytes);
void device_pages_free(void *memory, size_t bytes);
bool dma_visit_segments(bool (*visit)(uint64_t address, uint64_t bytes, void *context),
                        void *context);
uint64_t virt_to_phys(void *virt);
void dma_dump_stats(void);
