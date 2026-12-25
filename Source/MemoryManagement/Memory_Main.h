#ifndef MEMORY_MAIN_H
#define MEMORY_MAIN_H

#include <stdint.h>
#include <stddef.h>

void* malloc(uint64_t size);
void* malloc_sensitive(uint64_t size);
void  free(void* ptr);
void  free_sensitive(void* ptr);
void* calloc(uint64_t num, uint64_t size);
void* realloc(void* ptr, uint64_t new_size);

void memory_init(void);
void init_physical_memory(void *memory_map, size_t map_size, size_t desc_size, uint64_t detected_pages);
void physical_memory_reserve_region(uint64_t base, uint64_t size);

/* Set RAM aside for user pages only: alloc_user_page() hands it out. */
void physical_memory_add_user_pool(uint64_t base, uint64_t size);

/* The firmware's boot services are gone, and once init_paging() has run nothing
   uses their memory any more. */
void physical_memory_reclaim_boot(const void *memory_map, size_t map_size, size_t desc_size);

int  physical_memory_region_is_free(uint64_t base, uint64_t size);

void* alloc_page(void);
/* The physical address of a page meant for user mode. The kernel must not use it
   as a pointer: a process may have its own mapping there. user_page_ptr() of the
   architecture's paging code gives the address to use. Freed by free_page(). */
void* alloc_user_page(void);
void  free_page(void* addr);
void* alloc_contiguous_pages(uint32_t page_count, uint32_t align_pages);
void  free_contiguous_pages(void* addr, uint32_t page_count);

void     memory_init_page_refcounts(void);
void     pmm_page_ref_inc(uint64_t phys_addr);
uint32_t pmm_page_ref_dec(uint64_t phys_addr);
uint32_t pmm_page_ref_get(uint64_t phys_addr);

uint64_t get_free_memory(void);
uint64_t get_used_memory(void);

uint64_t memory_free_pages(void);
uint64_t memory_double_frees(void);

int pmm_page_is_allocated(uint64_t phys);

int pmm_reserve_free_page(uint64_t phys);

uint64_t get_total_memory_pages(void);

uint64_t get_physical_address_pages(void);
void     memory_dump_virtual(const void *addr, uint32_t bytes);
void     memory_dump_physical(uint64_t phys_addr, uint32_t bytes);

#endif
