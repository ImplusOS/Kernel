#pragma once
#ifndef ARM64_PAGING_H
#define ARM64_PAGING_H

#include <stddef.h>
#include <stdint.h>

#define PAGE_PRESENT  (1ULL << 0)
#define PAGE_RW       (1ULL << 1)
#define PAGE_USER     (1ULL << 2)
#define PAGE_PWT      (1ULL << 3)
#define PAGE_PCD      (1ULL << 4)
#define PAGE_PS       (1ULL << 7)
#define PAGE_SWAPPED  (1ULL << 9)
#define PAGE_EXTERNAL (1ULL << 10)
#define PAGE_NX       (1ULL << 54)
#define PAGE_SIZE     4096ULL
#define PAGE_MASK     0xFFFFFFFFFFFFF000ULL
#define PAGE_FRAME_MASK 0x0000FFFFFFFFF000ULL

void init_paging(void);
void *map_mmio_virt(uint64_t phys_addr);
void *map_mmio_wc_virt(uint64_t phys_addr);
uint64_t paging_get_kernel_cr3(void);
uint64_t paging_get_active_cr3(void);
void paging_switch_cr3(uint64_t address_space);
uint64_t paging_create_process_space(void);
void paging_destroy_process_space(uint64_t address_space);

int paging_space_active_on_any_cpu(uint64_t address_space);
#define PAGING_TRACKS_ACTIVE_SPACE 1
int paging_protect_user_range(uint64_t address_space, uint64_t start, uint64_t size,
                              uint64_t flags);
int paging_unmap_range(uint64_t address_space, uint64_t start, uint64_t size);
int paging_is_user_range_mapped(uint64_t address_space, uint64_t start, uint64_t size);
int paging_map_user_page(uint64_t address_space, uint64_t virt_addr, uint64_t phys_addr, uint64_t flags);

int paging_map_user_page_cow(uint64_t address_space, uint64_t virt_addr,
                             uint64_t phys_addr, uint64_t flags);
int paging_map_user_range_alloc(uint64_t address_space, uint64_t start, uint64_t size, uint64_t flags);
int paging_copy_present_user_range(uint64_t child_ttbr0, uint64_t parent_ttbr0,
                                   uint64_t start, uint64_t end);
int paging_map_kernel_range(uint64_t start, uint64_t size, uint64_t flags);
int paging_handle_swap_fault(uint64_t address_space, uint64_t fault_addr);
int paging_swap_in(uint64_t space, uint64_t va);
uint64_t paging_swap_out(uint64_t space, uint64_t *hand, uint64_t pages, uint64_t *scan);
void paging_visit_private_pages(uint64_t space, uint64_t (*visit)(void *, uint64_t),
                                void *context);
uint64_t paging_count_swapped_pages(uint64_t space);
int paging_page_is_held(uint64_t space, uint64_t va);
int paging_handle_access_flag(uint64_t address_space, uint64_t fault_addr);
void *pmm_alloc_pages(size_t num_pages);
void pmm_free_pages(void *virt, size_t num_pages);
uint64_t get_phys_base(void);
uint64_t get_virt_base(void);
uint64_t paging_virt_to_phys(uint64_t address_space, uint64_t virt_addr);

int paging_cow_clone_user_range(uint64_t child_ttbr0, uint64_t parent_ttbr0,
                                uint64_t start, uint64_t end);
int paging_handle_cow_fault(uint64_t address_space, uint64_t fault_addr);
int paging_user_range_break_cow(uint64_t address_space, uint64_t start, uint64_t len);

int paging_user_range_is_writable(uint64_t address_space, uint64_t start, uint64_t len);

uint64_t paging_debug_leaf_pte(uint64_t address_space, uint64_t virt_addr);
uint64_t paging_unmapped_span_end(uint64_t address_space, uint64_t va);

uint64_t paging_debug_cow_copies(void);
uint64_t paging_debug_count_user_pages(uint64_t address_space,
                                       uint64_t *shared_out,
                                       uint64_t *tables_out);

int paging_fault_sync(uint64_t address_space, uint64_t virt_addr);

#define ARM64_KERNEL_ALIAS 0xFFFF000000000000ULL
static inline void *user_page_ptr(uint64_t phys)
{
    return (void *)(uintptr_t)(ARM64_KERNEL_ALIAS | phys);
}

int paging_addr_is_user(uint64_t virt_addr);
void paging_invalidate_page(uint64_t vaddr);

void paging_get_secondary_config(uint64_t *ttbr0, uint64_t *ttbr1,
                                 uint64_t *tcr, uint64_t *mair, uint64_t *sctlr);

int paging_access_is_now_permitted(uint64_t address_space, uint64_t vaddr,
                                   uint64_t error_code);

#define PAGING_UWIN_LOW_BASE          0x70000000ULL
#define PAGING_UWIN_LOW_LIMIT         0x80000000ULL

extern volatile uint64_t g_paging_uwin_low_base;
void paging_uwin_low_window_set(uint64_t base);

#define PAGING_UWIN_EXE_BASE          0x00010000ULL
#define PAGING_UWIN_EXE_LIMIT         0x08000000ULL
extern volatile int g_paging_uwin_exe_window;
void paging_uwin_exe_window_set(int enabled);

#define PAGING_UWIN_HOLE_FIRST        0x10000000ULL
#define PAGING_UWIN_HOLE_LIMIT        0x3EFF0000ULL
extern volatile uint64_t g_paging_uwin_hole_base;
extern volatile uint64_t g_paging_uwin_hole_limit;
void paging_uwin_hole_window_set(uint64_t base, uint64_t limit);

#define PAGING_UWIN_HIGH_FIRST        0x80000000ULL
#define PAGING_UWIN_HIGH_LIMIT        0x100000000ULL
extern volatile uint64_t g_paging_uwin_high_base;
extern volatile uint64_t g_paging_uwin_high_limit;
void paging_uwin_high_window_set(uint64_t base, uint64_t limit);

#define PAGING_UWIN_4G_BASE           0x100000000ULL
extern volatile uint64_t g_paging_uwin_4g_limit;
void paging_uwin_4g_window_set(uint64_t limit);

static inline int paging_is_user_shadow_window(uint64_t va)
{
    const uint64_t base = g_paging_uwin_low_base;
    return (base != 0u && va >= base && va < PAGING_UWIN_LOW_LIMIT) ||
           (g_paging_uwin_exe_window &&
            va >= PAGING_UWIN_EXE_BASE && va < PAGING_UWIN_EXE_LIMIT) ||
           (va >= g_paging_uwin_hole_base && va < g_paging_uwin_hole_limit) ||
           (va >= g_paging_uwin_high_base && va < g_paging_uwin_high_limit) ||
           (va >= PAGING_UWIN_4G_BASE && va < g_paging_uwin_4g_limit);
}

int paging_reserve_shadow_range(uint64_t address_space, uint64_t start, uint64_t size,
                                int accessible);

int paging_shadow_page_reserved(uint64_t address_space, uint64_t va);

int paging_user_fixed_range_allowed(uint64_t addr, uint64_t len);

static inline int paging_compat32_window_available(void)
{
    return 0;
}

static inline int paging_prepare_compat32_window(uint64_t address_space)
{
    (void)address_space;
    return -1;
}

#endif
