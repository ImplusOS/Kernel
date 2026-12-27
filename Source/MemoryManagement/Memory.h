#ifndef MEMORY_H
#define MEMORY_H

#include <stdint.h>
#include <stddef.h>

void* malloc(uint64_t size);
void* malloc_unscattered(uint64_t size);
void* malloc_sensitive(uint64_t size);
void  free(void* ptr);
void  free_sensitive(void* ptr);
void* calloc(uint64_t num, uint64_t size);
void* realloc(void* ptr, uint64_t new_size);

void memory_init(void);
void init_physical_memory(void *memory_map, size_t map_size, size_t desc_size, uint64_t detected_pages);
void physical_memory_reserve_region(uint64_t base, uint64_t size);

void physical_memory_add_user_pool(uint64_t base, uint64_t size);

void physical_memory_reclaim_boot(const void *memory_map, size_t map_size, size_t desc_size);

int  physical_memory_region_is_free(uint64_t base, uint64_t size);

uint64_t physical_memory_unused_by_kernel_until(uint64_t base, uint64_t limit);

void* alloc_page(void);
void* alloc_user_page(uint64_t address);
void* alloc_user_frame(void);
void* alloc_movable_pages(uint32_t want, uint32_t *got);
void  free_page(void* addr);
void* alloc_contiguous_pages(uint32_t page_count, uint32_t align_pages);
void  free_contiguous_pages(void* addr, uint32_t page_count);

void     memory_add_node_range(uint32_t node, uint64_t base, uint64_t size);
uint32_t memory_node_of(uint64_t phys);
void     memory_node_pages(uint32_t node, uint64_t *total, uint64_t *unused);
void*    memory_take_on_node(uint32_t node, uint32_t want, uint32_t *got, int user_only_too);

void     memory_init_page_refcounts(void);
void     pmm_page_ref_inc(uint64_t phys_addr);
uint32_t pmm_page_ref_dec(uint64_t phys_addr);
uint32_t pmm_page_ref_get(uint64_t phys_addr);

uint64_t get_free_memory(void);
uint64_t get_used_memory(void);

uint64_t memory_free_pages(void);
uint64_t memory_free_user_only_pages(void);
int      memory_heap_add(void *region, uint32_t pages);
void     memory_set_page_reclaimer(uint64_t (*reclaim)(void));
uint64_t memory_double_frees(void);

int pmm_page_is_allocated(uint64_t phys);
int pmm_page_is_user_only(uint64_t phys);

int pmm_reserve_free_page(uint64_t phys);

uint64_t get_total_memory_pages(void);

uint64_t get_physical_address_pages(void);
void     memory_dump_virtual(const void *addr, uint32_t bytes);
void     memory_dump_physical(uint64_t phys_addr, uint32_t bytes);

#endif
