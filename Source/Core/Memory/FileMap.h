#pragma once

#include <stdbool.h>
#include <stdint.h>

int  filemap_register(int32_t pid, uint64_t start, uint64_t length,
                      int32_t file_handle, uint64_t file_offset,
                      uint64_t page_flags);

int  filemap_register_zero(int32_t pid, uint64_t start, uint64_t length);

int  filemap_handle_fault(int32_t pid, uint64_t cr3, uint64_t fault_addr);

void filemap_unregister_range(int32_t pid, uint64_t start, uint64_t length);

int  filemap_addr_is_file_backed(int32_t pid, uint64_t addr);

int  filemap_range_has_records(int32_t pid, uint64_t start, uint64_t end);

uint32_t filemap_debug_count(int32_t pid);
uint32_t filemap_debug_capacity(void);

uint64_t filemap_reclaim_shared_pages(void);
uint64_t filemap_trim(uint64_t pages);
uint64_t filemap_reclaimable_pages(void);
bool     filemap_frame_is_cached(uint64_t phys);
void     filemap_visit_cached(uint64_t (*visit)(void *, uint64_t), void *context);

uint32_t filemap_debug_shared_pages(uint32_t *unmapped_out);

void filemap_debug_cache_stats(uint64_t out[8]);

void filemap_debug_read_stats(uint64_t out[3]);

void filemap_release_pid(int32_t pid);

int  filemap_clone_for_fork(int32_t parent_pid, int32_t child_pid);
