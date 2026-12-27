#pragma once

#include <stdint.h>

int32_t shared_memory_create(uint32_t size);
int32_t shared_memory_grow(int32_t handle, uint64_t size);
int32_t shared_memory_at(uint64_t address, uint64_t length, uint64_t *offset_out);
int32_t shared_memory_grant(int32_t handle, int32_t pid);
void *shared_memory_map(int32_t handle);

void *shared_memory_map_new(int32_t handle);
int32_t shared_memory_unmap(int32_t handle, void *address);

void *shared_memory_map_fixed(int32_t handle, uint64_t address,
                              uint64_t offset, uint64_t length);
int32_t shared_memory_close(int32_t handle);

int shared_memory_unmap_any(void *address);

#define SHARED_MEMORY_UNMAPPED_FIXED 1
#define SHARED_MEMORY_UNMAPPED_OWN   2
int shared_memory_unmap_range(void *address, uint64_t length);

int shared_memory_replace_range(uint64_t address, uint64_t length);

int shared_memory_addr_is_mapped(uint64_t addr);

uint64_t shared_memory_addr_key(uint64_t addr);

void shared_memory_cleanup_process(int32_t pid);

int32_t shared_memory_addref(int32_t handle);

int32_t shared_memory_release(int32_t handle);

int32_t shared_memory_clear(int32_t handle, uint32_t from, uint32_t to);

uint32_t shared_memory_size(int32_t handle);

uint32_t shared_memory_object_count(void);

uint64_t shared_memory_debug_pages(void);

uint32_t shared_memory_mapping_count(int32_t handle);

int32_t shared_memory_set_public(int32_t handle);

int32_t shared_memory_copy_in(int32_t handle, uint32_t offset,
                              const uint8_t *data, uint32_t len);
int32_t shared_memory_copy_out(int32_t handle, uint32_t offset,
                               uint8_t *out, uint32_t len);

int32_t shared_memory_create_sparse(void);

int32_t shared_memory_create_anonymous(uint64_t length);
int shared_memory_fault(int32_t pid, uint64_t space, uint64_t address);
int shared_memory_clone_mappings(int32_t parent, int32_t child, uint64_t child_space);

int shared_memory_sparse_extend(int32_t handle, uint32_t page_count);

uint8_t *shared_memory_sparse_page(int32_t handle, uint32_t page);

void shared_memory_sparse_set_page(int32_t handle, uint32_t page, void *frame);

int shared_memory_take_unmapped(int32_t handle);

int shared_memory_find_mapping(int32_t handle, uint64_t start, uint64_t length,
                               uint64_t *address_out, uint64_t *offset_out);
