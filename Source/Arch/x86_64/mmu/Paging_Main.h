#pragma once
#ifndef PAGING_MAIN_H
#define PAGING_MAIN_H

#include <stdint.h>
#include <stddef.h>
#include "kernel/config.h"

#define PAGE_PRESENT (1ULL << 0)
#define PAGE_RW      (1ULL << 1)
#define PAGE_USER    (1ULL << 2)
#define PAGE_PWT     (1ULL << 3)
#define PAGE_PCD     (1ULL << 4)
#define PAGE_PS      (1ULL << 7)
#define PAGE_PAT     (1ULL << 12)
#define PAGE_EXTERNAL (1ULL << 10)

#define PAGE_COW     (1ULL << 11)
/* Set on every page a process space maps for user mode, also while mprotect()
   has taken PAGE_USER away. Present entries without it are identity map. */
#define PAGE_OWNED   (1ULL << 52)
#define PAGE_NX      (1ULL << 63)
#define PAGE_SIZE 4096ULL
#define PAGE_MASK 0xFFFFFFFFFFFFF000ULL
#define PAGE_FRAME_MASK 0x000FFFFFFFFFF000ULL

#define PAGING_LEGACY_ET_EXEC_BASE  0x00400000ULL
#define PAGING_LEGACY_ET_EXEC_SIZE  0x00400000ULL
#define PAGING_LEGACY_ET_EXEC_LIMIT (PAGING_LEGACY_ET_EXEC_BASE + PAGING_LEGACY_ET_EXEC_SIZE)

#define PAGING_LOW_ET_EXEC_BASE  0x00200000ULL
#define PAGING_LOW_ET_EXEC_SIZE  0x00200000ULL
#define PAGING_LOW_ET_EXEC_LIMIT (PAGING_LOW_ET_EXEC_BASE + PAGING_LOW_ET_EXEC_SIZE)
extern volatile int g_paging_low_et_exec_ready;
/* Kernel address of any page of RAM. Unlike the physical address itself it is
   valid in every address space, whatever a process maps at low addresses. */
#define PAGING_DIRECT_MAP_BASE 0xFFFF808000000000ULL
static inline void *user_page_ptr(uint64_t phys)
{
    return (void *)(uintptr_t)(PAGING_DIRECT_MAP_BASE + phys);
}

void paging_low_et_exec_window_set_available(int available);

#define PAGING_TOP_2G_WINDOW_BASE  0x7FFE0000ULL
#define PAGING_TOP_2G_WINDOW_SIZE  0x00020000ULL
#define PAGING_TOP_2G_WINDOW_LIMIT (PAGING_TOP_2G_WINDOW_BASE + PAGING_TOP_2G_WINDOW_SIZE)

extern volatile int g_paging_compat32_window_ready;
int paging_compat32_window_available(void);
void paging_compat32_window_set_available(int available);

int paging_prepare_compat32_window(uint64_t cr3);

static inline int paging_is_user_shadow_window(uint64_t va)
{
    return (va >= PAGING_LEGACY_ET_EXEC_BASE && va < PAGING_LEGACY_ET_EXEC_LIMIT) ||
           (g_paging_low_et_exec_ready &&
            va >= PAGING_LOW_ET_EXEC_BASE && va < PAGING_LOW_ET_EXEC_LIMIT) ||
           (va >= PAGING_TOP_2G_WINDOW_BASE && va < PAGING_TOP_2G_WINDOW_LIMIT) ||
           (g_paging_compat32_window_ready &&
            va >= OS_CONFIG_LINUX_I386_WINDOW_BASE &&
            va < OS_CONFIG_LINUX_I386_WINDOW_BASE + OS_CONFIG_LINUX_I386_WINDOW_SIZE);
}

static inline int paging_reserve_shadow_range(uint64_t address_space, uint64_t start,
                                              uint64_t size, int accessible)
{
    (void)address_space; (void)start; (void)size; (void)accessible;
    return -1;
}
static inline int paging_shadow_page_reserved(uint64_t address_space, uint64_t va)
{
    (void)address_space; (void)va;
    return 0;
}

static inline int paging_user_fixed_range_allowed(uint64_t addr, uint64_t len)
{
    (void)addr;
    (void)len;
    return 1;
}

#define PML4_INDEX(x) (((x) >> 39) & 0x1FF)
#define PDPT_INDEX(x) (((x) >> 30) & 0x1FF)
#define PD_INDEX(x)   (((x) >> 21) & 0x1FF)
#define PT_INDEX(x)   (((x) >> 12) & 0x1FF)

void init_paging(void);

void paging_cpu_init(void);

int paging_map_kernel_range(uint64_t start, uint64_t size, uint64_t flags);

int paging_fault_sync(uint64_t cr3, uint64_t virt_addr);
void *map_mmio_virt(uint64_t phys_addr);
void *map_mmio_wc_virt(uint64_t phys_addr);

void paging_setup_pat(void);
uint64_t paging_get_kernel_cr3(void);
uint64_t paging_get_active_cr3(void);
void paging_switch_cr3(uint64_t cr3);
uint64_t paging_create_process_space(void);
void paging_destroy_process_space(uint64_t cr3);

static inline int paging_space_active_on_any_cpu(uint64_t cr3)
{
    (void)cr3;
    return 1;
}
#define PAGING_TRACKS_ACTIVE_SPACE 0

uint64_t paging_count_user_pages(uint64_t cr3, uint64_t *priv_out,
                                 uint64_t *ext_out);
int paging_protect_user_range(uint64_t cr3, uint64_t start, uint64_t size,
                              uint64_t flags);
int paging_unmap_range(uint64_t cr3, uint64_t start, uint64_t size);
int paging_is_user_range_mapped(uint64_t cr3, uint64_t start, uint64_t size);
int paging_copy_present_user_range(uint64_t child_cr3, uint64_t parent_cr3,
                                   uint64_t start, uint64_t end);

int paging_cow_clone_user_range(uint64_t child_cr3, uint64_t parent_cr3,
                                uint64_t start, uint64_t end);

int paging_handle_cow_fault(uint64_t cr3, uint64_t fault_addr);

int paging_user_range_break_cow(uint64_t cr3, uint64_t start, uint64_t len);
int paging_map_user_page(uint64_t cr3,
                         uint64_t virt_addr,
                         uint64_t phys_addr,
                         uint64_t flags);

int paging_map_user_page_cow(uint64_t cr3, uint64_t virt_addr,
                             uint64_t phys_addr, uint64_t flags);
int paging_map_user_range_alloc(uint64_t cr3,
                                uint64_t start,
                                uint64_t size,
                                uint64_t flags);
int paging_handle_swap_fault(uint64_t cr3, uint64_t fault_addr);
void *pmm_alloc_pages(size_t num_pages);
void pmm_free_pages(void *virt, size_t num_pages);
uint64_t get_phys_base(void);
uint64_t get_virt_base(void);
uint64_t paging_virt_to_phys(uint64_t cr3, uint64_t virt_addr);

int paging_user_range_is_writable(uint64_t cr3, uint64_t start, uint64_t len);

uint64_t paging_debug_leaf_pte(uint64_t cr3, uint64_t virt_addr);

uint64_t paging_debug_cow_copies(void);
uint64_t paging_debug_count_user_pages(uint64_t cr3, uint64_t *shared_out,
                                       uint64_t *tables_out);

int paging_addr_is_user(uint64_t virt_addr);

void paging_invalidate_page(uint64_t vaddr);

int paging_access_is_now_permitted(uint64_t cr3, uint64_t vaddr,
                                   uint64_t error_code);

#endif
