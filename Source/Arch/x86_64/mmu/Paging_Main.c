#include <string.h>
#include <stddef.h>
#include <stdlib.h>
#include <math.h>
#include <assert.h>

#include "Paging_Main.h"
#include "MemoryManagement/Memory_Main.h"
#include "MemoryManagement/KernelImage.h"
#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "kernel/config.h"

#include <stddef.h>
#include <stdint.h>

#define GB (1024ULL * 1024ULL * 1024ULL)
#define MB2 (2ULL * 1024ULL * 1024ULL)
#define MAX_PDPT_ENTRIES (((USER_STACK_TOP >> 30) & 0x1FF) + 1)
#define MMIO_WINDOW_BASE 0xFFFF800000000000ULL
#define MMIO_WINDOW_SLOTS 512

#define PAGING_BOOT_IDENTITY_GB 4ULL
#define SWAP_TRACK_MAX 4096
#define PAGE_SWAP (1ULL << 9)

#define PAGE_SIZE_BYTES 4096ULL
#define IA32_PAT_MSR 0x277u

typedef struct {
    uint8_t used;
    uint64_t cr3;
    uint64_t *pml4;
    uint64_t *pdpt;
    uint64_t *pd_tables[MAX_PDPT_ENTRIES];
} paging_space_t;

static uint64_t g_kernel_pml4[512] __attribute__((aligned(4096)));
static uint64_t g_kernel_pdpt[512] __attribute__((aligned(4096)));
static uint64_t g_kernel_pd[MAX_PDPT_ENTRIES][512] __attribute__((aligned(4096)));
static uint64_t g_mmio_pdpt[512] __attribute__((aligned(4096)));
static uint64_t g_mmio_pd[512] __attribute__((aligned(4096)));
static uint64_t g_image_pdpt[512] __attribute__((aligned(4096)));
static uint64_t g_image_pd[512] __attribute__((aligned(4096)));
static uint64_t g_mmio_phys_base[MMIO_WINDOW_SLOTS];
static uint8_t g_mmio_is_wc[MMIO_WINDOW_SLOTS];
static uint32_t g_mmio_slots_used = 0;
static uint64_t g_kernel_identity_entries = PAGING_BOOT_IDENTITY_GB;
static paging_space_t g_process_spaces_static[OS_CONFIG_PROCESS_MAX_COUNT];
static paging_space_t *g_process_spaces = g_process_spaces_static;
static uint32_t g_process_spaces_capacity = OS_CONFIG_PROCESS_MAX_COUNT;
static spinlock_t g_paging_space_lock;

typedef struct {
    uint8_t  used;
    uint8_t  reserved[7];
    void    *phys_page;
} swap_slot_t;

typedef struct {
    uint8_t used;
    uint8_t swapped;
    uint16_t reserved0;
    uint32_t slot_index;
    uint64_t cr3;
    uint64_t virt_addr;
} swap_track_t;

static swap_track_t g_swap_tracks[SWAP_TRACK_MAX];
static uint8_t g_swap_enabled = 1;
static spinlock_t g_swap_lock;

static uint8_t g_swap_track_active = 0;

#define SWAP_SLOT_COUNT 128
static swap_slot_t g_swap_slots[SWAP_SLOT_COUNT];

#include "interfaces/hal_cpu.h"

static inline uint64_t read_cr3(void)
{
    return hal_cpu_read_cr(3);
}

static inline void write_cr3(uint64_t value)
{
    hal_cpu_write_cr(3, value);
}

static inline void enable_paging(void)
{
    uint64_t cr4 = hal_cpu_read_cr(4);
    cr4 |= (1ULL << 5);
    hal_cpu_write_cr(4, cr4);

    uint64_t cr0 = hal_cpu_read_cr(0);
    cr0 |= (1ULL << 31);
    hal_cpu_write_cr(0, cr0);
}

static inline void invlpg_addr(uint64_t addr)
{
    hal_mmu_invalidate_tlb(addr);
}

#include "smp/SMP_Main.h"

static void copy_page_entries(uint64_t *dst, const uint64_t *src)
{
    for (uint32_t i = 0; i < 512; ++i) {
        dst[i] = src[i];
    }
}

static void copy_page_bytes(uint8_t *dst, const uint8_t *src)
{
    for (uint64_t i = 0; i < PAGE_SIZE_BYTES; ++i) {
        dst[i] = src[i];
    }
}

static spinlock_t g_page_table_lock;

static uint64_t *alloc_zeroed_page_table(void)
{
    uint64_t *table = (uint64_t *)alloc_page();
    if (table == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < 512; ++i) {
        table[i] = 0;
    }
    return table;
}

static paging_space_t *find_space_by_cr3(uint64_t cr3)
{
    for (uint32_t i = 0; i < g_process_spaces_capacity; ++i) {
        if (g_process_spaces[i].used && g_process_spaces[i].cr3 == cr3) {
            return &g_process_spaces[i];
        }
    }
    return NULL;
}

static paging_space_t *find_free_space_slot(void)
{
    for (uint32_t i = 0; i < g_process_spaces_capacity; ++i) {
        if (!g_process_spaces[i].used) {
            return &g_process_spaces[i];
        }
    }
    return NULL;
}

static int ensure_kernel_pdpt_entry(uint64_t pdpt_index)
{
    if (pdpt_index >= MAX_PDPT_ENTRIES) {
        return -1;
    }

    if ((g_kernel_pdpt[pdpt_index] & PAGE_PRESENT) != 0) {
        return 0;
    }

    uint64_t base = pdpt_index * GB;
    for (uint64_t j = 0; j < 512; ++j) {
        g_kernel_pd[pdpt_index][j] = (base + (j * MB2)) | PAGE_PRESENT | PAGE_RW | PAGE_PS;
    }
    g_kernel_pdpt[pdpt_index] = kernel_image_to_phys(g_kernel_pd[pdpt_index]) | PAGE_PRESENT | PAGE_RW;

    if (pdpt_index + 1 > g_kernel_identity_entries) {
        g_kernel_identity_entries = pdpt_index + 1;
    }
    return 0;
}

static int pd_table_has_user_pages(const uint64_t *pd_table)
{
    for (uint32_t i = 0; i < 512; ++i) {
        if ((pd_table[i] & PAGE_PRESENT) != 0 &&
            (pd_table[i] & PAGE_USER) != 0) {
            return 1;
        }
    }
    return 0;
}

static uint64_t *walk_pd_table(uint64_t cr3, uint64_t virt_addr)
{
    if (cr3 == 0) {
        return NULL;
    }
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t e4 = pml4[PML4_INDEX(virt_addr)];
    if ((e4 & PAGE_PRESENT) == 0) {
        return NULL;
    }
    uint64_t *pdpt = (uint64_t *)(uintptr_t)(e4 & PAGE_FRAME_MASK);
    uint64_t e3 = pdpt[PDPT_INDEX(virt_addr)];
    if ((e3 & PAGE_PRESENT) == 0 || (e3 & PAGE_PS) != 0) {
        return NULL;
    }
    return (uint64_t *)(uintptr_t)(e3 & PAGE_FRAME_MASK);
}

static int refresh_pdpt_entry(uint64_t cr3, uint64_t virt_addr,
                              uint64_t *pd_table)
{
    if (cr3 == 0 || pd_table == NULL) {
        return -1;
    }
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t e4 = pml4[PML4_INDEX(virt_addr)];
    if ((e4 & PAGE_PRESENT) == 0) {
        return -1;
    }
    uint64_t *pdpt = (uint64_t *)(uintptr_t)(e4 & PAGE_FRAME_MASK);
    uint64_t flags = PAGE_PRESENT | PAGE_RW;
    if (pd_table_has_user_pages(pd_table)) {
        flags |= PAGE_USER;
    }
    pdpt[PDPT_INDEX(virt_addr)] =
        ((uint64_t)(uintptr_t)pd_table) | flags;
    return 0;
}

/* Takes a table pointer as the page walks produce it: a physical address. */
static int is_kernel_table(const void *table)
{
    const uint64_t phys = (uint64_t)(uintptr_t)table;
    if (phys == kernel_image_to_phys(g_kernel_pdpt)) {
        return 1;
    }
    for (uint32_t i = 0; i < MAX_PDPT_ENTRIES; ++i) {
        if (phys == kernel_image_to_phys(g_kernel_pd[i])) {
            return 1;
        }
    }
    return 0;
}

static int split_huge_page(uint64_t *pd, uint64_t pd_index)
{
    uint64_t pde = pd[pd_index];

    if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) == 0) {
        return 0;
    }

    uint64_t *pt = alloc_zeroed_page_table();
    if (pt == NULL) {
        return -1;
    }

    uint64_t phys_base = pde & PAGE_FRAME_MASK & ~(MB2 - 1ULL);

    uint64_t inherit = pde & (PAGE_RW | PAGE_USER |
                              (1ULL << 3) |
                              (1ULL << 4) |
                              (1ULL << 8));

    for (uint64_t i = 0; i < 512; ++i) {
        pt[i] = (phys_base + i * PAGE_SIZE_BYTES) | PAGE_PRESENT | inherit;
    }

    pd[pd_index] = ((uint64_t)pt) | PAGE_PRESENT | PAGE_RW |
                   (pde & PAGE_USER);

    return 0;
}

static int resolve_user_pte_slot(uint64_t cr3,
                                 uint64_t virt_addr,
                                 uint64_t **pte_out)
{
    if (cr3 == 0 || pte_out == NULL) {
        return -1;
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t pml4e = pml4[PML4_INDEX(virt_addr)];
    if ((pml4e & PAGE_PRESENT) == 0 || (pml4e & PAGE_USER) == 0) {
        return -1;
    }

    uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4e & PAGE_FRAME_MASK);
    uint64_t pdpte = pdpt[PDPT_INDEX(virt_addr)];
    if ((pdpte & PAGE_PRESENT) == 0 || (pdpte & PAGE_USER) == 0) {
        return -1;
    }

    uint64_t *pd = (uint64_t *)(uintptr_t)(pdpte & PAGE_FRAME_MASK);
    uint64_t pde = pd[PD_INDEX(virt_addr)];
    if ((pde & PAGE_PRESENT) == 0) {
        return -1;
    }

    if ((pde & PAGE_USER) == 0) {
        return -1;
    }

    if ((pde & PAGE_PS) != 0) {
        *pte_out = &pd[PD_INDEX(virt_addr)];
        return 0;
    }

    uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
    *pte_out = &pt[PT_INDEX(virt_addr)];
    return 0;
}

static int is_user_virtual_address(uint64_t virt_addr)
{
    return ((virt_addr >= USER_CODE_BASE && virt_addr < USER_CODE_LIMIT) ||
            (virt_addr >= USER_HEAP_BASE && virt_addr < USER_HEAP_LIMIT) ||
            (virt_addr >= USER_STACK_BASE && virt_addr < USER_STACK_TOP) ||
            (virt_addr >= USER_MMAP_BASE  && virt_addr < USER_MMAP_LIMIT));
}

static int is_user_cow_address(uint64_t virt_addr)
{
    return is_user_virtual_address(virt_addr) ||
           (virt_addr >= USER_FOREIGN_BASE && virt_addr < USER_CODE_BASE);
}

static int copy_present_page(uint64_t child_cr3, uint64_t vaddr,
                             uint64_t parent_phys)
{
    void *child_page = pmm_alloc_pages(1);
    if (!child_page) return -1;
    memcpy(child_page, (void *)(uintptr_t)parent_phys, PAGE_SIZE);
    int ret = paging_map_user_page(child_cr3, vaddr,
                                    (uint64_t)(uintptr_t)child_page,
                                    PAGE_PRESENT | PAGE_RW | PAGE_USER);
    if (ret < 0) {
        pmm_free_pages(child_page, 1);
    }
    return ret;
}

int paging_copy_present_user_range(uint64_t child_cr3, uint64_t parent_cr3,
                                   uint64_t start, uint64_t end)
{
    if (child_cr3 == 0 || parent_cr3 == 0 || end <= start) {
        return -1;
    }

    uint64_t first = start & PAGE_MASK;
    uint64_t last = (end - 1) & PAGE_MASK;

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(parent_cr3 & PAGE_FRAME_MASK);
    uint64_t pml4_first = PML4_INDEX(first);
    uint64_t pml4_last = PML4_INDEX(last);

    for (uint64_t i = pml4_first; i <= pml4_last; ++i) {
        uint64_t pml4e = pml4[i];
        if ((pml4e & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER)) continue;

        uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4e & PAGE_FRAME_MASK);
        uint64_t pdpt_first = (i == pml4_first) ? PDPT_INDEX(first) : 0;
        uint64_t pdpt_last = (i == pml4_last) ? PDPT_INDEX(last) : 511;

        for (uint64_t j = pdpt_first; j <= pdpt_last; ++j) {
            uint64_t pdpte = pdpt[j];
            if ((pdpte & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER)) continue;

            uint64_t *pd = (uint64_t *)(uintptr_t)(pdpte & PAGE_FRAME_MASK);
            uint64_t pd_first = (i == pml4_first && j == pdpt_first)
                                    ? PD_INDEX(first) : 0;
            uint64_t pd_last = (i == pml4_last && j == pdpt_last)
                                    ? PD_INDEX(last) : 511;

            for (uint64_t k = pd_first; k <= pd_last; ++k) {
                uint64_t pde = pd[k];
                if ((pde & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER)) continue;

                uint64_t region_base =
                    (i << 39) | (j << 30) | (k << 21);

                if ((pde & PAGE_PS) != 0) {
                    for (uint64_t off = 0; off < 0x200000; off += PAGE_SIZE) {
                        uint64_t v = region_base + off;
                        if (v < first || v > last) continue;
                        if (copy_present_page(child_cr3, v,
                                                   (pde & PAGE_FRAME_MASK) + off) < 0) {
                            return -1;
                        }
                    }
                    continue;
                }

                uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
                uint64_t pt_first = (i == pml4_first && j == pdpt_first &&
                                     k == pd_first) ? PT_INDEX(first) : 0;
                uint64_t pt_last = (i == pml4_last && j == pdpt_last &&
                                    k == pd_last) ? PT_INDEX(last) : 511;

                for (uint64_t l = pt_first; l <= pt_last; ++l) {
                    uint64_t pte = pt[l];
                    if ((pte & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER)) continue;
                    uint64_t v = region_base + (l << 12);
                    if (v < first || v > last) continue;
                    if (copy_present_page(child_cr3, v,
                                               pte & PAGE_FRAME_MASK) < 0) {
                        return -1;
                    }
                }
            }
        }
    }

    return 0;
}

static int resolve_fault_leaf_entry(uint64_t cr3, uint64_t virt_addr,
                                    uint64_t **pml4e_out, uint64_t **pdpte_out,
                                    uint64_t **pde_out, uint64_t **entry_out);

static int cow_share_one_page(uint64_t child_cr3, uint64_t v,
                              uint64_t *parent_pte)
{
    uint64_t pte = *parent_pte;
    uint64_t phys = pte & PAGE_FRAME_MASK;

    if ((pte & PAGE_EXTERNAL) != 0u) {
        return copy_present_page(child_cr3, v, phys);
    }

    int was_writable = (pte & PAGE_RW) != 0u;

    int shared_cow = (pte & PAGE_COW) != 0u;
    uint64_t child_flags = PAGE_PRESENT | PAGE_USER | (pte & PAGE_NX);
    if (was_writable || shared_cow) {
        child_flags |= PAGE_COW;
    }

    pmm_page_ref_inc(phys);

    if (paging_map_user_page(child_cr3, v, phys, child_flags) < 0) {

        (void)pmm_page_ref_dec(phys);
        return -1;
    }

    if (was_writable) {

        *parent_pte = (pte & ~PAGE_RW) | PAGE_COW;
    }
    return 0;
}

int paging_cow_clone_user_range(uint64_t child_cr3, uint64_t parent_cr3,
                                uint64_t start, uint64_t end)
{
    if (child_cr3 == 0 || parent_cr3 == 0 || end <= start) {
        return -1;
    }

    uint64_t first = start & PAGE_MASK;
    uint64_t last = (end - 1) & PAGE_MASK;

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(parent_cr3 & PAGE_FRAME_MASK);
    uint64_t pml4_first = PML4_INDEX(first);
    uint64_t pml4_last = PML4_INDEX(last);

    for (uint64_t i = pml4_first; i <= pml4_last; ++i) {
        uint64_t pml4e = pml4[i];
        if ((pml4e & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER)) continue;
        uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4e & PAGE_FRAME_MASK);
        uint64_t pdpt_first = (i == pml4_first) ? PDPT_INDEX(first) : 0;
        uint64_t pdpt_last = (i == pml4_last) ? PDPT_INDEX(last) : 511;

        for (uint64_t j = pdpt_first; j <= pdpt_last; ++j) {
            uint64_t pdpte = pdpt[j];
            if ((pdpte & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER)) continue;
            uint64_t *pd = (uint64_t *)(uintptr_t)(pdpte & PAGE_FRAME_MASK);
            uint64_t pd_first = (i == pml4_first && j == pdpt_first)
                                    ? PD_INDEX(first) : 0;
            uint64_t pd_last = (i == pml4_last && j == pdpt_last)
                                    ? PD_INDEX(last) : 511;

            for (uint64_t k = pd_first; k <= pd_last; ++k) {
                uint64_t pde = pd[k];
                if ((pde & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER)) continue;
                uint64_t region_base = (i << 39) | (j << 30) | (k << 21);

                if ((pde & PAGE_PS) != 0) {

                    for (uint64_t off = 0; off < 0x200000; off += PAGE_SIZE) {
                        uint64_t v = region_base + off;
                        if (v < first || v > last) continue;
                        if (copy_present_page(child_cr3, v,
                                              (pde & PAGE_FRAME_MASK) + off) < 0) {
                            return -1;
                        }
                    }
                    continue;
                }

                uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
                uint64_t pt_first = (i == pml4_first && j == pdpt_first &&
                                     k == pd_first) ? PT_INDEX(first) : 0;
                uint64_t pt_last = (i == pml4_last && j == pdpt_last &&
                                    k == pd_last) ? PT_INDEX(last) : 511;

                for (uint64_t l = pt_first; l <= pt_last; ++l) {

                    if ((pt[l] & (PAGE_PRESENT | PAGE_USER)) !=
                        (PAGE_PRESENT | PAGE_USER)) continue;
                    uint64_t v = region_base + (l << 12);
                    if (v < first || v > last) continue;
                    if (cow_share_one_page(child_cr3, v, &pt[l]) < 0) {
                        return -1;
                    }
                }
            }
        }
    }

    smp_tlb_shootdown_cr3(parent_cr3, 0u, 0u);
    return 0;
}

int paging_addr_is_user(uint64_t virt_addr)
{
    return is_user_virtual_address(virt_addr);
}

uint64_t paging_debug_cow_copies(void)
{
    return 0;
}

uint64_t paging_debug_count_user_pages(uint64_t cr3, uint64_t *shared_out,
                                       uint64_t *tables_out)
{
    uint64_t own = 0, shared = 0, tables = 0;
    paging_space_t *space = (cr3 != 0u) ? find_space_by_cr3(cr3) : NULL;
    if (space != NULL) {
        for (uint64_t i = 0; i < MAX_PDPT_ENTRIES; ++i) {
            const uint64_t *pd = space->pd_tables[i];
            if (pd == NULL || pmm_page_is_allocated((uint64_t)(uintptr_t)pd) != 1) {
                continue;
            }
            ++tables;
            for (uint64_t j = 0; j < 512; ++j) {
                const uint64_t pde = pd[j];
                if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) != 0 ||
                    pmm_page_is_allocated(pde & PAGE_FRAME_MASK) != 1) {
                    continue;
                }
                ++tables;
                const uint64_t *pt = (const uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
                for (uint64_t k = 0; k < 512; ++k) {
                    const uint64_t pte = pt[k];
                    if ((pte & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER) ||
                        (pte & PAGE_EXTERNAL) != 0u) {
                        continue;
                    }
                    ++own;
                    if (pmm_page_ref_get(pte & PAGE_FRAME_MASK) > 1u) ++shared;
                }
            }
        }
    }
    if (shared_out != NULL) *shared_out = shared;
    if (tables_out != NULL) *tables_out = tables;
    return own;
}

uint64_t paging_debug_leaf_pte(uint64_t cr3, uint64_t virt_addr)
{
    uint64_t *pml4e = NULL, *pdpte = NULL, *pde = NULL, *pte = NULL;
    if (cr3 == 0 ||
        resolve_fault_leaf_entry(cr3, virt_addr & PAGE_MASK,
                                 &pml4e, &pdpte, &pde, &pte) < 0 ||
        pte == NULL) {
        return 0;
    }
    return *pte;
}

static spinlock_t g_cow_fault_lock;

int paging_handle_cow_fault(uint64_t cr3, uint64_t fault_addr)
{
    if (cr3 == 0) return 0;

    uint64_t v = fault_addr & PAGE_MASK;
    if (!is_user_cow_address(v)) {
        return 0;
    }

    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_cow_fault_lock);

    uint64_t *pml4e = NULL, *pdpte = NULL, *pde = NULL, *pte = NULL;
    if (resolve_fault_leaf_entry(cr3, v, &pml4e, &pdpte, &pde, &pte) < 0 ||
        pte == NULL) {
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        return 0;
    }
    uint64_t entry = *pte;
    if ((entry & PAGE_PRESENT) != 0 && (entry & PAGE_USER) != 0 &&
        (entry & PAGE_RW) != 0) {

        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        if (cr3 == read_cr3()) invlpg_addr(v);
        return 1;
    }
    if ((entry & PAGE_PRESENT) == 0 || (entry & PAGE_COW) == 0 ||
        (entry & PAGE_USER) == 0) {
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        return 0;
    }

    uint64_t old_phys = entry & PAGE_FRAME_MASK;
    uint64_t keep_flags = entry & (PAGE_USER | PAGE_NX | PAGE_PWT | PAGE_PCD);

    if (pmm_page_ref_get(old_phys) <= 1u) {

        *pte = (old_phys | keep_flags | PAGE_PRESENT | PAGE_RW);
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        if (cr3 == read_cr3()) invlpg_addr(v);
        return 1;
    }

    void *fresh = alloc_page();
    if (fresh == NULL) {
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        return 0;
    }
    memcpy(fresh, (const void *)(uintptr_t)old_phys, PAGE_SIZE_BYTES);
    *pte = (((uint64_t)(uintptr_t)fresh) & PAGE_FRAME_MASK) |
           keep_flags | PAGE_PRESENT | PAGE_RW;
    spinlock_unlock(&g_cow_fault_lock);
    irq_restore(irq);

    smp_tlb_shootdown_cr3(cr3, v, 1u);

    free_page((void *)(uintptr_t)old_phys);
    return 1;
}

static int resolve_fault_leaf_entry(uint64_t cr3,
                                    uint64_t virt_addr,
                                    uint64_t **pml4e_out,
                                    uint64_t **pdpte_out,
                                    uint64_t **pde_out,
                                    uint64_t **entry_out)
{
    if (cr3 == 0 || pml4e_out == NULL || pdpte_out == NULL ||
        pde_out == NULL || entry_out == NULL) {
        return -1;
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t *pml4e = &pml4[PML4_INDEX(virt_addr)];
    if ((*pml4e & PAGE_PRESENT) == 0) {
        return -1;
    }

    uint64_t *pdpt = (uint64_t *)(uintptr_t)(*pml4e & PAGE_FRAME_MASK);
    uint64_t *pdpte = &pdpt[PDPT_INDEX(virt_addr)];
    if ((*pdpte & PAGE_PRESENT) == 0) {
        return -1;
    }

    uint64_t *pd = (uint64_t *)(uintptr_t)(*pdpte & PAGE_FRAME_MASK);
    uint64_t *pde = &pd[PD_INDEX(virt_addr)];
    if ((*pde & PAGE_PRESENT) == 0) {
        return -1;
    }

    uint64_t *entry = NULL;
    if ((*pde & PAGE_PS) != 0) {
        entry = pde;
    } else {
        uint64_t *pt = (uint64_t *)(uintptr_t)(*pde & PAGE_FRAME_MASK);
        entry = &pt[PT_INDEX(virt_addr)];
    }

    *pml4e_out = pml4e;
    *pdpte_out = pdpte;
    *pde_out = pde;
    *entry_out = entry;
    return 0;
}

static int swap_alloc_slot(void)
{
    spinlock_lock(&g_swap_lock);
    for (uint32_t i = 0; i < SWAP_SLOT_COUNT; ++i) {
        if (!g_swap_slots[i].used) {
            void *page = alloc_page();
            if (page == NULL) {
                spinlock_unlock(&g_swap_lock);
                return -1;
            }
            g_swap_slots[i].used       = 1;
            g_swap_slots[i].phys_page  = page;
            spinlock_unlock(&g_swap_lock);
            return (int)i;
        }
    }
    spinlock_unlock(&g_swap_lock);
    return -1;
}

static void swap_free_slot(uint32_t slot)
{
    if (slot >= SWAP_SLOT_COUNT) {
        return;
    }
    spinlock_lock(&g_swap_lock);
    if (g_swap_slots[slot].used && g_swap_slots[slot].phys_page != NULL) {
        free_page(g_swap_slots[slot].phys_page);
        g_swap_slots[slot].phys_page = NULL;
    }
    g_swap_slots[slot].used = 0;
    spinlock_unlock(&g_swap_lock);
}

static swap_track_t *swap_find_track(uint64_t cr3, uint64_t virt_addr)
{
    if (!g_swap_track_active) {
        return NULL;
    }
    for (uint32_t i = 0; i < SWAP_TRACK_MAX; ++i) {
        if (g_swap_tracks[i].used &&
            g_swap_tracks[i].cr3 == cr3 &&
            g_swap_tracks[i].virt_addr == virt_addr) {
            return &g_swap_tracks[i];
        }
    }
    return NULL;
}

static void swap_forget_track(uint64_t cr3, uint64_t virt_addr)
{
    swap_track_t *track = swap_find_track(cr3, virt_addr);
    if (track == NULL) {
        return;
    }
    if (track->swapped) {
        swap_free_slot(track->slot_index);
    }
    track->used = 0;
    track->swapped = 0;
    track->slot_index = 0;
    track->cr3 = 0;
    track->virt_addr = 0;
}

static void swap_track_page(uint64_t cr3, uint64_t virt_addr)
{
    if (!g_swap_track_active) {
        return;
    }
    virt_addr &= PAGE_MASK;
    swap_track_t *existing = swap_find_track(cr3, virt_addr);
    if (existing != NULL) {
        if (existing->swapped) {
            swap_free_slot(existing->slot_index);
            existing->swapped = 0;
            existing->slot_index = 0;
        }
        existing->used = 1;
        return;
    }

    for (uint32_t i = 0; i < SWAP_TRACK_MAX; ++i) {
        if (!g_swap_tracks[i].used) {
            g_swap_tracks[i].used = 1;
            g_swap_tracks[i].swapped = 0;
            g_swap_tracks[i].slot_index = 0;
            g_swap_tracks[i].cr3 = cr3;
            g_swap_tracks[i].virt_addr = virt_addr;
            return;
        }
    }
}

static void paging_identity_mark_2mb_uncached(uint64_t phys_addr)
{
    uint64_t base = phys_addr & ~(MB2 - 1ULL);
    uint64_t pdpt_index = base / GB;
    uint64_t pd_index = (base - pdpt_index * GB) / MB2;

    if (pdpt_index >= MAX_PDPT_ENTRIES) {
        return;
    }
    if (ensure_kernel_pdpt_entry(pdpt_index) < 0) {
        return;
    }
    g_kernel_pd[pdpt_index][pd_index] |= PAGE_PCD | PAGE_PWT;
    invlpg_addr(base);
}

void paging_setup_pat(void)
{
    uint64_t pat = hal_cpu_read_msr(IA32_PAT_MSR);
    bool changed = false;

    uint64_t entry5 = (pat >> 40) & 0xFFULL;
    if (entry5 != 0x01ULL) {
        pat = (pat & ~(0xFFULL << 40)) | (0x01ULL << 40);
        changed = true;
    }

    uint64_t entry1 = (pat >> 8) & 0xFFULL;
    if (entry1 != 0x01ULL) {
        pat = (pat & ~(0xFFULL << 8)) | (0x01ULL << 8);
        changed = true;
    }
    if (changed) {
        hal_cpu_write_msr(IA32_PAT_MSR, pat);
    }
}

static void *map_mmio_virt_internal(uint64_t phys_addr, bool write_combining)
{
    if ((phys_addr & ~(PAGE_FRAME_MASK | (PAGE_SIZE_BYTES - 1ULL))) != 0u) {
        return NULL;
    }

    if (!write_combining && phys_addr < (g_kernel_identity_entries * GB)) {
        paging_identity_mark_2mb_uncached(phys_addr);
        return (void *)(uintptr_t)phys_addr;
    }

    uint64_t phys_base = phys_addr & ~(MB2 - 1ULL);
    uint64_t offset = phys_addr - phys_base;

    for (uint32_t i = 0; i < g_mmio_slots_used; ++i) {
        if (g_mmio_phys_base[i] == phys_base &&
            g_mmio_is_wc[i] == (write_combining ? 1u : 0u)) {
            uint64_t virt_base = MMIO_WINDOW_BASE + ((uint64_t)i * MB2);
            return (void *)(uintptr_t)(virt_base + offset);
        }
    }

    if (g_mmio_slots_used >= MMIO_WINDOW_SLOTS) {
        return NULL;
    }

    uint64_t virt_base = MMIO_WINDOW_BASE + ((uint64_t)g_mmio_slots_used * MB2);
    uint64_t pdpt_index = (virt_base >> 30) & 0x1FFULL;
    uint64_t pd_index = (virt_base >> 21) & 0x1FFULL;

    if (PML4_INDEX(virt_base) != PML4_INDEX(MMIO_WINDOW_BASE) ||
        pdpt_index != PDPT_INDEX(MMIO_WINDOW_BASE)) {
        return NULL;
    }

    if ((g_kernel_pml4[PML4_INDEX(MMIO_WINDOW_BASE)] & PAGE_PRESENT) == 0) {
        g_kernel_pml4[PML4_INDEX(MMIO_WINDOW_BASE)] =
            kernel_image_to_phys(g_mmio_pdpt) | PAGE_PRESENT | PAGE_RW;
    }
    if ((g_mmio_pdpt[pdpt_index] & PAGE_PRESENT) == 0) {
        g_mmio_pdpt[pdpt_index] = kernel_image_to_phys(g_mmio_pd) | PAGE_PRESENT | PAGE_RW;
    }

    uint64_t cache_flags = write_combining ? (PAGE_PWT | PAGE_PAT)
                                           : (PAGE_PCD | PAGE_PWT);
    g_mmio_pd[pd_index] = phys_base | PAGE_PRESENT | PAGE_RW | PAGE_PS | cache_flags;

    invlpg_addr(virt_base);

    g_mmio_phys_base[g_mmio_slots_used] = phys_base;
    g_mmio_is_wc[g_mmio_slots_used] = write_combining ? 1u : 0u;
    g_mmio_slots_used++;

    return (void *)(uintptr_t)(virt_base + offset);
}

void *map_mmio_virt(uint64_t phys_addr)
{
    return map_mmio_virt_internal(phys_addr, false);
}

void *map_mmio_wc_virt(uint64_t phys_addr)
{
    return map_mmio_virt_internal(phys_addr, true);
}

/* The image lies in one 1 GiB slot, 2 MiB aligned at both ends of the mapping
   (kernel_image_init() checks that), so one page directory is enough. Process
   spaces copy the PML4 entry and share these tables. */
static void map_kernel_image(void)
{
    const uint64_t virt = kernel_image_virt_base();
    const uint64_t phys = kernel_image_phys_base();

    for (uint64_t off = 0; off < kernel_image_size(); off += MB2) {
        g_image_pd[PD_INDEX(virt + off)] =
            (phys + off) | PAGE_PRESENT | PAGE_RW | PAGE_PS;
    }
    g_image_pdpt[PDPT_INDEX(virt)] =
        kernel_image_to_phys(g_image_pd) | PAGE_PRESENT | PAGE_RW;
    g_kernel_pml4[PML4_INDEX(virt)] =
        kernel_image_to_phys(g_image_pdpt) | PAGE_PRESENT | PAGE_RW;
}

void init_paging(void)
{

    paging_setup_pat();

    uint32_t msr = 0xC0000080;
    uint64_t efer = hal_cpu_read_msr(msr);
    efer |= (1 << 11);
    hal_cpu_write_msr(msr, efer);

    memset(g_kernel_pml4, 0, sizeof(g_kernel_pml4));
    memset(g_kernel_pdpt, 0, sizeof(g_kernel_pdpt));
    memset(g_kernel_pd, 0, sizeof(g_kernel_pd));
    memset(g_mmio_pdpt, 0, sizeof(g_mmio_pdpt));
    memset(g_mmio_pd, 0, sizeof(g_mmio_pd));
    memset(g_image_pdpt, 0, sizeof(g_image_pdpt));
    memset(g_image_pd, 0, sizeof(g_image_pd));
    memset(g_mmio_phys_base, 0, sizeof(g_mmio_phys_base));
    memset(g_mmio_is_wc, 0, sizeof(g_mmio_is_wc));
    memset(g_swap_slots, 0, sizeof(g_swap_slots));
    memset(g_swap_tracks, 0, sizeof(g_swap_tracks));
    spinlock_init(&g_paging_space_lock);
    spinlock_init(&g_page_table_lock);
    spinlock_init(&g_swap_lock);

    for (uint32_t i = 0; i < g_process_spaces_capacity; ++i) {
        g_process_spaces[i].used = 0;
        g_process_spaces[i].cr3  = 0;
        g_process_spaces[i].pml4 = NULL;
        g_process_spaces[i].pdpt = NULL;
        for (uint32_t j = 0; j < MAX_PDPT_ENTRIES; ++j) {
            g_process_spaces[i].pd_tables[j] = NULL;
        }
    }
    g_mmio_slots_used = 0;
    g_kernel_identity_entries = PAGING_BOOT_IDENTITY_GB;

    uint64_t total_pages = get_physical_address_pages();
    if (total_pages > 0) {
        uint64_t total_bytes = total_pages * PAGE_SIZE_BYTES;
        uint64_t required_entries = (total_bytes + GB - 1ULL) / GB;
        if (required_entries > g_kernel_identity_entries) {
            g_kernel_identity_entries = required_entries;
        }
    }
    if (g_kernel_identity_entries > 256) {
        g_kernel_identity_entries = 256;
    }

    g_kernel_pml4[0] = kernel_image_to_phys(g_kernel_pdpt) | PAGE_PRESENT | PAGE_RW;
    g_kernel_pml4[PML4_INDEX(MMIO_WINDOW_BASE)] =
        kernel_image_to_phys(g_mmio_pdpt) | PAGE_PRESENT | PAGE_RW;
    g_mmio_pdpt[PDPT_INDEX(MMIO_WINDOW_BASE)] =
        kernel_image_to_phys(g_mmio_pd) | PAGE_PRESENT | PAGE_RW;

    for (uint64_t i = 0; i < g_kernel_identity_entries; ++i) {
        if (ensure_kernel_pdpt_entry(i) < 0) {
            break;
        }
    }

    map_kernel_image();

    write_cr3(kernel_image_to_phys(g_kernel_pml4));
}

uint64_t paging_get_kernel_cr3(void)
{
    return kernel_image_to_phys(g_kernel_pml4);
}

uint64_t paging_get_active_cr3(void)
{
    return read_cr3();
}

int paging_user_range_break_cow(uint64_t cr3, uint64_t start, uint64_t len)
{
    if (cr3 == 0 || len == 0) {
        return 0;
    }
    uint64_t first = start & PAGE_MASK;
    uint64_t last  = (start + len - 1ULL) & PAGE_MASK;
    if (last < first) {
        return 0;
    }
    if (!is_user_cow_address(first)) {
        return 0;
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    for (uint64_t page = first; ; page += PAGE_SIZE_BYTES) {
        uint64_t e = pml4[PML4_INDEX(page)];
        if ((e & PAGE_PRESENT) != 0) {
            uint64_t *pdpt = (uint64_t *)(uintptr_t)(e & PAGE_FRAME_MASK);
            e = pdpt[PDPT_INDEX(page)];
            if ((e & PAGE_PRESENT) != 0 && (e & PAGE_PS) == 0) {
                uint64_t *pd = (uint64_t *)(uintptr_t)(e & PAGE_FRAME_MASK);
                e = pd[PD_INDEX(page)];
                if ((e & PAGE_PRESENT) != 0 && (e & PAGE_PS) == 0) {
                    uint64_t *pt = (uint64_t *)(uintptr_t)(e & PAGE_FRAME_MASK);
                    uint64_t pte = pt[PT_INDEX(page)];
                    if ((pte & PAGE_PRESENT) != 0 && (pte & PAGE_RW) == 0 &&
                        (pte & PAGE_COW) != 0) {
                        if (paging_handle_cow_fault(cr3, page) <= 0) {
                            return -1;
                        }
                    }
                }
            }
        }
        if (page == last) {
            break;
        }
    }
    return 0;
}

int paging_user_range_is_writable(uint64_t cr3, uint64_t start, uint64_t len)
{
    if (cr3 == 0 || len == 0) {
        return 1;
    }
    uint64_t first = start & PAGE_MASK;
    uint64_t last  = (start + len - 1ULL) & PAGE_MASK;

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    for (uint64_t page = first; ; page += PAGE_SIZE_BYTES) {
        uint64_t e = pml4[PML4_INDEX(page)];
        if ((e & PAGE_PRESENT) != 0) {
            uint64_t *pdpt = (uint64_t *)(uintptr_t)(e & PAGE_FRAME_MASK);
            e = pdpt[PDPT_INDEX(page)];
            if ((e & PAGE_PRESENT) != 0 && (e & PAGE_PS) == 0) {
                uint64_t *pd = (uint64_t *)(uintptr_t)(e & PAGE_FRAME_MASK);
                e = pd[PD_INDEX(page)];
                if ((e & PAGE_PRESENT) != 0 && (e & PAGE_PS) == 0) {
                    uint64_t *pt = (uint64_t *)(uintptr_t)(e & PAGE_FRAME_MASK);
                    uint64_t pte = pt[PT_INDEX(page)];

                    if ((pte & PAGE_PRESENT) != 0 && (pte & PAGE_RW) == 0 &&
                        (pte & PAGE_COW) == 0) {
                        return 0;
                    }
                }
            }
        }
        if (page == last) {
            break;
        }
    }
    return 1;
}

void paging_invalidate_page(uint64_t vaddr)
{
    invlpg_addr(vaddr & PAGE_MASK);
}

int paging_access_is_now_permitted(uint64_t cr3, uint64_t vaddr,
                                   uint64_t error_code)
{
    if (cr3 == 0) {
        return 0;
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t entry = pml4[PML4_INDEX(vaddr)];
    if ((entry & PAGE_PRESENT) == 0) return 0;
    uint64_t path = entry;

    uint64_t *pdpt = (uint64_t *)(uintptr_t)(entry & PAGE_FRAME_MASK);
    entry = pdpt[PDPT_INDEX(vaddr)];
    if ((entry & PAGE_PRESENT) == 0) return 0;
    path &= entry;

    if ((entry & PAGE_PS) == 0) {
        uint64_t *pd = (uint64_t *)(uintptr_t)(entry & PAGE_FRAME_MASK);
        entry = pd[PD_INDEX(vaddr)];
        if ((entry & PAGE_PRESENT) == 0) return 0;
        path &= entry;

        if ((entry & PAGE_PS) == 0) {
            uint64_t *pt = (uint64_t *)(uintptr_t)(entry & PAGE_FRAME_MASK);
            entry = pt[PT_INDEX(vaddr)];
            if ((entry & PAGE_PRESENT) == 0) return 0;
            path &= entry;
        }
    }

    if ((error_code & 0x2ULL) != 0u && (path & PAGE_RW) == 0) return 0;
    if ((error_code & 0x4ULL) != 0u && (path & PAGE_USER) == 0) return 0;
    if ((error_code & 0x10ULL) != 0u && (entry & PAGE_NX) != 0) return 0;

    if ((error_code & 0x2ULL) != 0u && (entry & PAGE_COW) != 0) return 0;

    return 1;
}

uint64_t paging_virt_to_phys(uint64_t cr3, uint64_t virt_addr)
{
    if (cr3 == 0) {
        return 0;
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t pml4e = pml4[PML4_INDEX(virt_addr)];
    if ((pml4e & PAGE_PRESENT) == 0) {
        return 0;
    }

    uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4e & PAGE_FRAME_MASK);
    uint64_t pdpte = pdpt[PDPT_INDEX(virt_addr)];
    if ((pdpte & PAGE_PRESENT) == 0) {
        return 0;
    }

    if ((pdpte & PAGE_PS) != 0) {
        uint64_t phys_base = pdpte & PAGE_FRAME_MASK & ~(GB - 1ULL);
        return phys_base | (virt_addr & (GB - 1ULL));
    }

    uint64_t *pd = (uint64_t *)(uintptr_t)(pdpte & PAGE_FRAME_MASK);
    uint64_t pde = pd[PD_INDEX(virt_addr)];
    if ((pde & PAGE_PRESENT) == 0) {
        return 0;
    }

    if ((pde & PAGE_PS) != 0) {
        uint64_t phys_base = pde & PAGE_FRAME_MASK & ~(MB2 - 1ULL);
        return phys_base | (virt_addr & (MB2 - 1ULL));
    }

    uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
    uint64_t pte = pt[PT_INDEX(virt_addr)];
    if ((pte & PAGE_PRESENT) == 0) {
        return 0;
    }

    return (pte & PAGE_FRAME_MASK) | (virt_addr & (PAGE_SIZE_BYTES - 1ULL));
}

void paging_switch_cr3(uint64_t cr3)
{
    if (cr3 == 0) {
        return;
    }
    write_cr3(cr3);

    smp_note_cr3(cr3);
}

uint64_t paging_create_process_space(void)
{
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_paging_space_lock);
    paging_space_t *space = find_free_space_slot();
    if (space == NULL) {
        spinlock_unlock(&g_paging_space_lock);
        irq_restore(irq_flags);
        return 0;
    }
    memset(space, 0, sizeof(*space));

    space->used = 1;
    space->cr3 = UINT64_MAX;
    paging_space_t *space_ptr = space;
    spinlock_unlock(&g_paging_space_lock);
    irq_restore(irq_flags);

    space_ptr->pml4 = alloc_zeroed_page_table();
    if (!space_ptr->pml4) {
        uint64_t err_irq = irq_save_disable();
        spinlock_lock(&g_paging_space_lock);
        space_ptr->used = 0;
        space_ptr->cr3  = 0;
        spinlock_unlock(&g_paging_space_lock);
        irq_restore(err_irq);
        return 0;
    }

    copy_page_entries(space_ptr->pml4, g_kernel_pml4);

    space_ptr->pdpt = alloc_zeroed_page_table(); if (!space_ptr->pdpt) { uint64_t err_irq = irq_save_disable(); spinlock_lock(&g_paging_space_lock); free_page(space_ptr->pml4); space_ptr->used = 0; space_ptr->cr3 = 0; spinlock_unlock(&g_paging_space_lock); irq_restore(err_irq); return 0; } copy_page_entries(space_ptr->pdpt, g_kernel_pdpt);
    space_ptr->pml4[0] = ((uint64_t)(uintptr_t)space_ptr->pdpt) | PAGE_PRESENT | PAGE_RW | PAGE_USER;

    for (uint64_t i = 0; i < MAX_PDPT_ENTRIES; ++i) {
        space_ptr->pd_tables[i] = NULL;
    }

    uint64_t irq_flags_final = irq_save_disable();
    spinlock_lock(&g_paging_space_lock);
    space_ptr->cr3 = (uint64_t)space_ptr->pml4;
    spinlock_unlock(&g_paging_space_lock);
    irq_restore(irq_flags_final);
    return space_ptr->cr3;
}

void paging_destroy_process_space(uint64_t cr3)
{
    if (cr3 == 0 || cr3 == kernel_image_to_phys(g_kernel_pml4)) {
        return;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_paging_space_lock);
    paging_space_t *space = find_space_by_cr3(cr3);
    if (space == NULL) {
        spinlock_unlock(&g_paging_space_lock);
        irq_restore(irq_flags);
        return;
    }
    paging_space_t space_copy = *space;
    space->used = 0;
    space->cr3 = 0;
    spinlock_unlock(&g_paging_space_lock);
    irq_restore(irq_flags);

    if (read_cr3() == cr3) {
        write_cr3(kernel_image_to_phys(g_kernel_pml4));
        smp_note_cr3(kernel_image_to_phys(g_kernel_pml4));
    }

    smp_tlb_shootdown_cr3(cr3, 0u, 0u);

    for (uint64_t i = 0; i < MAX_PDPT_ENTRIES; ++i) {
        if (space_copy.pd_tables[i] == NULL) {
            continue;
        }

        for (uint64_t j = 0; j < 512; ++j) {
            uint64_t pde = space_copy.pd_tables[i][j];
            if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) != 0) {
                continue;
            }

            uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
            for (uint64_t k = 0; k < 512; ++k) {
                uint64_t pte = pt[k];
                if ((pte & PAGE_USER) == 0) {
                    continue;
                }
                uint64_t virt_addr = (i << 30) | (j << 21) | (k << 12);
                if ((pte & PAGE_PRESENT) != 0) {
                    if ((pte & PAGE_EXTERNAL) == 0) {
                        free_page((void *)(uintptr_t)(pte & PAGE_FRAME_MASK));
                    }
                } else if ((pte & PAGE_SWAP) != 0) {
                    uint32_t slot = (uint32_t)((pte & PAGE_FRAME_MASK) >> 12);
                    swap_free_slot(slot);
                }
                swap_forget_track(cr3, virt_addr);
                pt[k] = 0;
            }
            free_page(pt);
        }

        free_page(space_copy.pd_tables[i]);
    }
    if (space_copy.pdpt != NULL && !is_kernel_table(space_copy.pdpt)) {
        free_page(space_copy.pdpt);
    }
    if (space_copy.pml4 != NULL) {
        free_page(space_copy.pml4);
    }

    for (uint32_t i = 0; i < SWAP_TRACK_MAX; ++i) {
        if (g_swap_tracks[i].used && g_swap_tracks[i].cr3 == cr3) {
            swap_forget_track(cr3, g_swap_tracks[i].virt_addr);
        }
    }
}

uint64_t paging_count_user_pages(uint64_t cr3, uint64_t *priv_out,
                                 uint64_t *ext_out)
{
    uint64_t priv = 0;
    uint64_t ext = 0;
    if (cr3 == 0 || cr3 == kernel_image_to_phys(g_kernel_pml4)) {
        if (priv_out) *priv_out = 0;
        if (ext_out) *ext_out = 0;
        return 0;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_paging_space_lock);
    paging_space_t *space = find_space_by_cr3(cr3);
    if (space == NULL) {
        spinlock_unlock(&g_paging_space_lock);
        irq_restore(irq_flags);
        if (priv_out) *priv_out = 0;
        if (ext_out) *ext_out = 0;
        return 0;
    }
    paging_space_t snap = *space;
    spinlock_unlock(&g_paging_space_lock);
    irq_restore(irq_flags);

    for (uint64_t i = 0; i < MAX_PDPT_ENTRIES; ++i) {
        if (snap.pd_tables[i] == NULL) {
            continue;
        }
        for (uint64_t j = 0; j < 512; ++j) {
            uint64_t pde = snap.pd_tables[i][j];
            if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) != 0) {
                continue;
            }
            uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
            for (uint64_t k = 0; k < 512; ++k) {
                uint64_t pte = pt[k];
                if ((pte & PAGE_USER) == 0) {
                    continue;
                }
                if ((pte & PAGE_PRESENT) != 0) {
                    if ((pte & PAGE_EXTERNAL) != 0) {
                        ++ext;
                    } else {
                        ++priv;
                    }
                }
            }
        }
    }
    if (priv_out) *priv_out = priv;
    if (ext_out) *ext_out = ext;
    return priv + ext;
}

int paging_set_user_access(uint64_t cr3,
                           uint64_t start,
                           uint64_t size,
                           int enable_user)
{
    if (cr3 == 0 || size == 0)
        return -1;

    uint64_t end = start + size;
    if (end <= start)
        return -1;

    uint64_t aligned_start = start & ~(PAGE_SIZE_BYTES - 1ULL);
    uint64_t aligned_end   = (end + PAGE_SIZE_BYTES - 1ULL) & ~(PAGE_SIZE_BYTES - 1ULL);
    if (aligned_end < end) return -1;

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);

    for (uint64_t addr = aligned_start; addr < aligned_end; addr += PAGE_SIZE_BYTES)
    {
        uint64_t pml4_index = (addr >> 39) & 0x1FFULL;
        uint64_t pdpt_index = (addr >> 30) & 0x1FFULL;
        uint64_t pd_index   = (addr >> 21) & 0x1FFULL;
        uint64_t pt_index   = (addr >> 12) & 0x1FFULL;

        if ((pml4[pml4_index] & PAGE_PRESENT) == 0) {
            return -1;
        }
        if (enable_user) {
            pml4[pml4_index] |= PAGE_USER;
        }

        uint64_t *pd_table = walk_pd_table(cr3, addr);
        if (pd_table == NULL) {
            if (cr3 == kernel_image_to_phys(g_kernel_pml4)) {
                if (ensure_kernel_pdpt_entry(pdpt_index) < 0) {
                    return -1;
                }
                pd_table = (uint64_t *)(uintptr_t)
                    kernel_image_to_phys(g_kernel_pd[pdpt_index]);
            } else {
                uint64_t irq_f = irq_save_disable();
                spinlock_lock(&g_paging_space_lock);
                paging_space_t *space = find_space_by_cr3(cr3);
                if (space == NULL) {
                    spinlock_unlock(&g_paging_space_lock);
                    irq_restore(irq_f);
                    return -1;
                }
                pd_table = alloc_zeroed_page_table();
                if (pd_table == NULL) {
                    spinlock_unlock(&g_paging_space_lock);
                    irq_restore(irq_f);
                    return -1;
                }

                {
                    uint64_t *live_pml4 =
                        (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
                    uint64_t e4 = live_pml4[PML4_INDEX(addr)];
                    if ((e4 & PAGE_PRESENT) == 0) {
                        free_page(pd_table);
                        spinlock_unlock(&g_paging_space_lock);
                        irq_restore(irq_f);
                        return -1;
                    }
                    uint64_t *live_pdpt =
                        (uint64_t *)(uintptr_t)(e4 & PAGE_FRAME_MASK);
                    uint64_t ent = ((uint64_t)(uintptr_t)pd_table) |
                                   PAGE_PRESENT | PAGE_RW;
                    if (enable_user) {
                        ent |= PAGE_USER;
                    }
                    live_pdpt[PDPT_INDEX(addr)] = ent;
                    if (PML4_INDEX(addr) == 0u &&
                        pdpt_index < MAX_PDPT_ENTRIES) {
                        space->pd_tables[pdpt_index] = pd_table;
                    }
                }
                spinlock_unlock(&g_paging_space_lock);
                irq_restore(irq_f);
            }
        }

        if ((pd_table[pd_index] & PAGE_PRESENT) != 0 &&
            (pd_table[pd_index] & PAGE_PS) != 0) {
            if (split_huge_page(pd_table, pd_index) < 0) {
                return -1;
            }
        }

        if ((pd_table[pd_index] & PAGE_PRESENT) == 0) {
            if (!enable_user) {
                if (refresh_pdpt_entry(cr3, addr, pd_table) < 0) {
                    return -1;
                }
                continue;
            }

            uint64_t *pt = alloc_zeroed_page_table();
            if (pt == NULL) {
                return -1;
            }

            void *phys_page = alloc_page();
            if (phys_page == NULL) {
                free_page(pt);
                return -1;
            }
            memset(phys_page, 0, PAGE_SIZE_BYTES);

            pt[pt_index] = ((uint64_t)(uintptr_t)phys_page) |
                           PAGE_PRESENT |
                           PAGE_RW |
                           PAGE_USER;

            pd_table[pd_index] = ((uint64_t)pt) |
                                 PAGE_PRESENT |
                                 PAGE_RW |
                                 PAGE_USER;

        } else {
            uint64_t *pt = (uint64_t *)(uintptr_t)(pd_table[pd_index] & PAGE_FRAME_MASK);
            uint64_t pte = pt[pt_index];

            if ((pte & PAGE_PRESENT) == 0 && (pte & PAGE_SWAP) == 0) {
                if (enable_user) {
                    void *phys_page = alloc_page();
                    if (phys_page == NULL) {
                        return -1;
                    }
                    memset(phys_page, 0, PAGE_SIZE_BYTES);
                    pte = ((uint64_t)(uintptr_t)phys_page) |
                          PAGE_PRESENT |
                          PAGE_RW |
                          PAGE_USER;
                    pt[pt_index] = pte;
                }
            } else {
                if (enable_user) {
                    pte |= PAGE_USER;
                    pte |= PAGE_RW;
                } else {
                    pte &= ~PAGE_USER;
                }
                pt[pt_index] = pte;
            }

            if (enable_user) {
                pd_table[pd_index] |= PAGE_RW;
                pd_table[pd_index] |= PAGE_USER;
            } else {
                int any_user = 0;
                for (uint32_t k = 0; k < 512; ++k) {
                    if (((pt[k] & PAGE_PRESENT) != 0 ||
                         (pt[k] & PAGE_SWAP) != 0) &&
                        (pt[k] & PAGE_USER) != 0) {
                        any_user = 1;
                        break;
                    }
                }
                if (!any_user) {
                    pd_table[pd_index] &= ~PAGE_USER;
                }
            }
        }

        if (refresh_pdpt_entry(cr3, addr, pd_table) < 0) {
            return -1;
        }
    }

    if (read_cr3() == cr3)
        write_cr3(cr3);

    return 0;
}

static int paging_protect_user_range_locked(uint64_t cr3, uint64_t start,
                                           uint64_t size, uint64_t flags,
                                           uint64_t *shoot_start,
                                           uint64_t *shoot_end)
{
    if (cr3 == 0 || size == 0 || (start & (PAGE_SIZE_BYTES - 1ULL)) != 0)
        return -1;
    uint64_t end = (start + size + PAGE_SIZE_BYTES - 1ULL) &
                   ~(PAGE_SIZE_BYTES - 1ULL);
    if (end <= start) return -1;

    const int lenient = is_user_virtual_address(start);
    uint64_t narrowed_start = 0, narrowed_end = 0;
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    for (uint64_t address = start; address < end; address += PAGE_SIZE_BYTES) {
        uint64_t i4 = PML4_INDEX(address);
        uint64_t i3 = PDPT_INDEX(address);
        uint64_t i2 = PD_INDEX(address);
        uint64_t i1 = PT_INDEX(address);
        if ((pml4[i4] & PAGE_PRESENT) == 0) {
            if (!lenient) return -1;
            address = ((address >> 39) << 39) + 0x8000000000ULL - PAGE_SIZE_BYTES;
            continue;
        }
        uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4[i4] & PAGE_FRAME_MASK);
        if ((pdpt[i3] & PAGE_PRESENT) == 0) {
            if (!lenient) return -1;
            address = ((address >> 30) << 30) + 0x40000000ULL - PAGE_SIZE_BYTES;
            continue;
        }
        uint64_t *pd = (uint64_t *)(uintptr_t)(pdpt[i3] & PAGE_FRAME_MASK);
        if ((pd[i2] & PAGE_PRESENT) == 0) {
            if (!lenient) return -1;
            address = ((address >> 21) << 21) + 0x200000ULL - PAGE_SIZE_BYTES;
            continue;
        }
        if ((pd[i2] & PAGE_PS) != 0 && split_huge_page(pd, i2) < 0) return -1;
        uint64_t *pt = (uint64_t *)(uintptr_t)(pd[i2] & PAGE_FRAME_MASK);
        uint64_t entry = pt[i1];
        if ((entry & PAGE_PRESENT) == 0) { if (lenient) continue; return -1; }
        uint64_t old_entry = entry;
        uint64_t new_flags = flags & (PAGE_RW | PAGE_USER | PAGE_NX);
        uint64_t cow = 0u;

        if ((new_flags & PAGE_RW) != 0u) {
            uint64_t frame = entry & PAGE_FRAME_MASK;
            if ((entry & PAGE_COW) != 0u ||
                ((entry & PAGE_EXTERNAL) == 0u && pmm_page_ref_get(frame) > 1u)) {
                new_flags &= ~PAGE_RW;
                cow = PAGE_COW;
            }
        }
        entry &= ~(PAGE_RW | PAGE_USER | PAGE_NX | PAGE_COW);
        entry |= new_flags | cow;
        pt[i1] = entry;
        if ((flags & PAGE_USER) != 0u) {
            pml4[i4] |= PAGE_USER | PAGE_RW;
            pdpt[i3] |= PAGE_USER | PAGE_RW;
            pd[i2] |= PAGE_USER | PAGE_RW;
        }
        invlpg_addr(address);
        if (entry != old_entry) {
            if (narrowed_start == 0u || address < narrowed_start) {
                narrowed_start = address;
            }
            if (address + PAGE_SIZE_BYTES > narrowed_end) {
                narrowed_end = address + PAGE_SIZE_BYTES;
            }
        }
    }

    *shoot_start = narrowed_start;
    *shoot_end = narrowed_end;
    return 0;
}

int paging_protect_user_range(uint64_t cr3, uint64_t start, uint64_t size,
                              uint64_t flags)
{
    uint64_t shoot_start = 0, shoot_end = 0;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_page_table_lock);
    int rc = paging_protect_user_range_locked(cr3, start, size, flags,
                                              &shoot_start, &shoot_end);
    spinlock_unlock(&g_page_table_lock);
    irq_restore(irq);

    if (shoot_end > shoot_start) {
        uint64_t pages = (shoot_end - shoot_start) / PAGE_SIZE_BYTES;

        smp_tlb_shootdown_cr3(cr3, shoot_start, pages > 64u ? 0u : pages);
    }
    return rc;
}

#define PAGING_DEFERRED_FREE_MAX 128u
typedef struct {
    void    *frames[PAGING_DEFERRED_FREE_MAX];
    uint32_t count;
} paging_deferred_frees_t;

static int paging_unmap_range_locked(uint64_t cr3, uint64_t start, uint64_t size,
                                     paging_deferred_frees_t *deferred,
                                     uint64_t *resume_addr)
{
    if (cr3 == 0 || size == 0) {
        return -1;
    }

    uint64_t end = start + size;
    if (end <= start) {
        return -1;
    }

    uint64_t aligned_start = start & ~(PAGE_SIZE_BYTES - 1ULL);
    uint64_t aligned_end = (end + PAGE_SIZE_BYTES - 1ULL) & ~(PAGE_SIZE_BYTES - 1ULL);
    if (aligned_end < end) return -1;

    for (uint64_t addr = aligned_start; addr < aligned_end; addr += PAGE_SIZE_BYTES) {
        uint64_t pdpt_index = (addr >> 30) & 0x1FFULL;
        uint64_t pd_index = (addr >> 21) & 0x1FFULL;
        uint64_t pt_index = (addr >> 12) & 0x1FFULL;

        uint64_t *pd_table = walk_pd_table(cr3, addr);
        if (pd_table == NULL) {

            addr = ((addr >> 30) << 30) + 0x40000000ULL - PAGE_SIZE_BYTES;
            continue;
        }

        uint64_t pde = pd_table[pd_index];
        if ((pde & PAGE_PRESENT) == 0) {
            addr = ((addr >> 21) << 21) + 0x200000ULL - PAGE_SIZE_BYTES;
            continue;
        }

        if ((pde & PAGE_PS) != 0) {
            if (split_huge_page(pd_table, pd_index) < 0) {
                return -1;
            }
            pde = pd_table[pd_index];
        }

        if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) != 0) {
            continue;
        }

        if (deferred->count + 2u > PAGING_DEFERRED_FREE_MAX) {
            *resume_addr = addr;
            return 1;
        }

        uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
        uint64_t old_pte = pt[pt_index];
        if ((old_pte & (PAGE_PRESENT | PAGE_USER)) == PAGE_PRESENT) {
            continue;
        }
        if ((old_pte & PAGE_SWAP) != 0 && (old_pte & PAGE_PRESENT) == 0) {
            uint32_t slot = (uint32_t)((old_pte & PAGE_FRAME_MASK) >> 12);
            swap_free_slot(slot);
        } else if ((old_pte & PAGE_PRESENT) != 0 && (old_pte & PAGE_USER) != 0) {
            uint64_t old_phys = old_pte & PAGE_FRAME_MASK;
            if ((old_pte & PAGE_EXTERNAL) == 0) {
                deferred->frames[deferred->count++] =
                    (void *)(uintptr_t)old_phys;
            }
        }
        swap_forget_track(cr3, addr);
        if (addr < 0x4000000000ULL &&
            (old_pte & PAGE_PRESENT) != 0 &&
            (old_pte & PAGE_FRAME_MASK) == (addr & PAGE_MASK)) {
            pt[pt_index] = (addr & PAGE_FRAME_MASK) | PAGE_PRESENT | PAGE_RW;
        } else {
            pt[pt_index] = 0;
        }

        int any_present = 0;
        for (uint64_t i = 0; i < 512; ++i) {
            if ((pt[i] & PAGE_PRESENT) != 0 || (pt[i] & PAGE_SWAP) != 0) {
                any_present = 1;
                break;
            }
        }

        if (!any_present) {
            deferred->frames[deferred->count++] = pt;
            pd_table[pd_index] = 0;
        }
        if (refresh_pdpt_entry(cr3, addr, pd_table) < 0) {
            return -1;
        }
    }

    return 0;
}

int paging_unmap_range(uint64_t cr3, uint64_t start, uint64_t size)
{
    uint64_t end = start + size;
    uint64_t pos = start;
    int rc = 0;
    for (;;) {
        paging_deferred_frees_t deferred;
        deferred.count = 0u;
        uint64_t resume = end;

        uint64_t irq = irq_save_disable();
        spinlock_lock(&g_page_table_lock);
        int step = (pos < end) ?
            paging_unmap_range_locked(cr3, pos, end - pos, &deferred, &resume) : 0;
        spinlock_unlock(&g_page_table_lock);
        irq_restore(irq);

        smp_tlb_shootdown_cr3(cr3, 0u, 0u);
        for (uint32_t i = 0; i < deferred.count; ++i) {
            free_page(deferred.frames[i]);
        }

        if (step < 0) {
            rc = -1;
            break;
        }
        if (step == 0) {
            break;
        }
        pos = resume;
    }
    return rc;
}

int paging_is_user_range_mapped(uint64_t cr3, uint64_t start, uint64_t size)
{
    if (size == 0) {
        return 1;
    }
    if (cr3 == 0) {
        return 0;
    }

    uint64_t end = start + size;
    if (end <= start) {
        return 0;
    }

    uint64_t aligned_start = start & ~(PAGE_SIZE_BYTES - 1ULL);
    uint64_t aligned_end = (end + PAGE_SIZE_BYTES - 1ULL) & ~(PAGE_SIZE_BYTES - 1ULL);
    if (aligned_end < end) return 0;

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t *pdpt = NULL;
    uint64_t *pd = NULL;
    uint16_t cached_i3 = 0xFFFFu;
    uint16_t cached_i2 = 0xFFFFu;

    for (uint64_t addr = aligned_start; addr < aligned_end; addr += PAGE_SIZE_BYTES) {
        uint64_t pml4e = pml4[PML4_INDEX(addr)];
        if ((pml4e & PAGE_PRESENT) == 0 || (pml4e & PAGE_USER) == 0) {
            return 0;
        }

        uint16_t i3 = PDPT_INDEX(addr);
        if (pdpt == NULL || i3 != cached_i3) {
            pdpt = (uint64_t *)(uintptr_t)(pml4e & PAGE_FRAME_MASK);
            cached_i3 = i3;
            pd = NULL;
            cached_i2 = 0xFFFFu;
        }
        uint64_t pdpte = pdpt[i3];
        if ((pdpte & PAGE_PRESENT) == 0 || (pdpte & PAGE_USER) == 0) {
            return 0;
        }

        uint16_t i2 = PD_INDEX(addr);
        if (pd == NULL || i2 != cached_i2) {
            pd = (uint64_t *)(uintptr_t)(pdpte & PAGE_FRAME_MASK);
            cached_i2 = i2;
        }
        uint64_t pde = pd[i2];
        if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_USER) == 0) {
            return 0;
        }

        if ((pde & PAGE_PS) != 0) {
            continue;
        }

        uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
        uint64_t pte = pt[PT_INDEX(addr)];
        if ((pte & PAGE_PRESENT) == 0) {
            if (((pte & PAGE_SWAP) == 0) || ((pte & PAGE_USER) == 0)) {
                return 0;
            }
        } else if ((pte & PAGE_USER) == 0) {
            return 0;
        }
    }

    return 1;
}

void *pmm_alloc_pages(size_t num_pages)
{
    return alloc_contiguous_pages(num_pages, 1);
}

static int paging_map_user_page_locked(uint64_t cr3,
                                      uint64_t virt_addr,
                                      uint64_t phys_addr,
                                      uint64_t flags,
                                      int *replaced_out,
                                      void **old_frame_out)
{
    if (cr3 == 0) {
        return -1;
    }
    *replaced_out = 0;
    *old_frame_out = NULL;

    uint64_t saved_cr3 = read_cr3();
    uint64_t kernel_cr3 = paging_get_kernel_cr3();

    if (saved_cr3 != kernel_cr3) {
        write_cr3(kernel_cr3);
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint16_t i4 = PML4_INDEX(virt_addr);
    uint16_t i3 = PDPT_INDEX(virt_addr);
    uint16_t i2 = PD_INDEX(virt_addr);
    uint16_t i1 = PT_INDEX(virt_addr);

    uint64_t *pdpt = NULL;
    uint64_t *pd   = NULL;
    uint64_t *pt   = NULL;
    paging_space_t *space = find_space_by_cr3(cr3);

    if ((pml4[i4] & PAGE_PRESENT) == 0) {
        pdpt = alloc_zeroed_page_table();
        if (pdpt == NULL) {
            if (saved_cr3 != kernel_cr3) write_cr3(saved_cr3);
            return -1;
        }
        pml4[i4] = ((uint64_t)pdpt) | PAGE_PRESENT | PAGE_RW | PAGE_USER;
        if (space != NULL) {
            space->pdpt = pdpt;
        }
    } else {
        pdpt = (uint64_t *)(uintptr_t)(pml4[i4] & PAGE_FRAME_MASK);

        if (is_kernel_table(pdpt)) {
            uint64_t *cloned = alloc_zeroed_page_table();
            if (cloned == NULL) {
                if (saved_cr3 != kernel_cr3) write_cr3(saved_cr3);
                return -1;
            }
            copy_page_entries(cloned, pdpt);
            pdpt = cloned;
            pml4[i4] = ((uint64_t)pdpt) | PAGE_PRESENT | PAGE_RW | PAGE_USER;

            if (space != NULL) {
                space->pdpt = cloned;
            }
        } else {
            pml4[i4] |= PAGE_USER;
        }
    }

    if ((pdpt[i3] & PAGE_PRESENT) == 0) {
        pd = alloc_zeroed_page_table();
        if (pd == NULL) {
            if (saved_cr3 != kernel_cr3) write_cr3(saved_cr3);
            return -1;
        }
        pdpt[i3] = ((uint64_t)pd) | PAGE_PRESENT | PAGE_RW | PAGE_USER;
    } else {
        pd = (uint64_t *)(uintptr_t)(pdpt[i3] & PAGE_FRAME_MASK);

        if (is_kernel_table(pd)) {
            uint64_t *cloned = alloc_zeroed_page_table();
            if (cloned == NULL) {
                if (saved_cr3 != kernel_cr3) write_cr3(saved_cr3);
                return -1;
            }
            copy_page_entries(cloned, pd);
            pd = cloned;
            pdpt[i3] = ((uint64_t)pd) | PAGE_PRESENT | PAGE_RW | PAGE_USER;

            if (space != NULL && i3 < MAX_PDPT_ENTRIES) {
                space->pd_tables[i3] = cloned;
            }
        } else {
            pdpt[i3] |= PAGE_USER;
        }
    }
    if (space != NULL && i3 < MAX_PDPT_ENTRIES) {
        space->pd_tables[i3] = pd;
    }

    if ((pd[i2] & PAGE_PRESENT) != 0 && (pd[i2] & PAGE_PS) != 0) {
        if (split_huge_page(pd, i2) < 0) {
            if (saved_cr3 != kernel_cr3) write_cr3(saved_cr3);
            return -1;
        }
        pd[i2] |= PAGE_USER;
    }

    if ((pd[i2] & PAGE_PRESENT) == 0) {
        pt = alloc_zeroed_page_table();
        if (pt == NULL) {
            if (saved_cr3 != kernel_cr3) write_cr3(saved_cr3);
            return -1;
        }
        pd[i2] = ((uint64_t)pt) | PAGE_PRESENT | PAGE_RW | PAGE_USER;
    } else {
        pd[i2] |= PAGE_USER;
        pt = (uint64_t *)(uintptr_t)(pd[i2] & PAGE_FRAME_MASK);
    }

    uint64_t old_pte = pt[i1];

    if ((old_pte & (PAGE_PRESENT | PAGE_USER)) == PAGE_PRESENT) {
        uint64_t old_phys = old_pte & PAGE_FRAME_MASK;
        int can_map_identity_frame =
            cr3 != kernel_cr3 && space != NULL &&
            virt_addr < 0x4000000000ULL &&
            old_phys == (virt_addr & PAGE_MASK) &&
            (phys_addr & PAGE_FRAME_MASK) == old_phys &&
            pmm_page_is_allocated(old_phys) == 1;
        int can_shadow_legacy_et_exec =
            cr3 != kernel_cr3 && space != NULL &&
            paging_is_user_shadow_window(virt_addr) &&
            old_phys == (virt_addr & PAGE_MASK) &&
            pmm_page_is_allocated(old_phys) == 1;
        if (can_map_identity_frame == 0 &&
            can_shadow_legacy_et_exec == 0) {
            if (saved_cr3 != kernel_cr3) {
                write_cr3(saved_cr3);
            }
            return -1;
        }
    }

    int replaced_live_mapping = (old_pte & PAGE_PRESENT) != 0;
    if ((old_pte & PAGE_PRESENT) != 0 && (old_pte & PAGE_USER) != 0) {
        if ((old_pte & PAGE_EXTERNAL) == 0) {

            *old_frame_out = (void *)(uintptr_t)(old_pte & PAGE_FRAME_MASK);
        }
    } else if ((old_pte & PAGE_SWAP) != 0 && (old_pte & PAGE_USER) != 0) {
        uint32_t slot = (uint32_t)((old_pte & PAGE_FRAME_MASK) >> 12);
        swap_free_slot(slot);
    }

    pt[i1] = (phys_addr & PAGE_FRAME_MASK) |
             PAGE_PRESENT |
             PAGE_USER |
             (flags & (PAGE_RW | PAGE_PWT | PAGE_PCD | PAGE_EXTERNAL | PAGE_NX |
                       PAGE_COW));
    swap_track_page(cr3, virt_addr);

    if (saved_cr3 != kernel_cr3) {
        write_cr3(saved_cr3);
    }

    if (cr3 == read_cr3()) {
        invlpg_addr(virt_addr & PAGE_MASK);
    }
    *replaced_out = replaced_live_mapping;
    return 0;
}

static int paging_leaf_table_ready(uint64_t cr3, uint64_t virt_addr,
                                   uint64_t **out_pt)
{
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);

    uint64_t e4 = pml4[PML4_INDEX(virt_addr)];
    if ((e4 & (PAGE_PRESENT | PAGE_USER | PAGE_RW)) !=
        (PAGE_PRESENT | PAGE_USER | PAGE_RW)) return 0;
    uint64_t *pdpt = (uint64_t *)(uintptr_t)(e4 & PAGE_FRAME_MASK);
    if (is_kernel_table(pdpt)) return 0;

    uint64_t e3 = pdpt[PDPT_INDEX(virt_addr)];
    if ((e3 & PAGE_PS) != 0 ||
        (e3 & (PAGE_PRESENT | PAGE_USER | PAGE_RW)) !=
        (PAGE_PRESENT | PAGE_USER | PAGE_RW)) return 0;
    uint64_t *pd = (uint64_t *)(uintptr_t)(e3 & PAGE_FRAME_MASK);
    if (is_kernel_table(pd)) return 0;

    uint64_t e2 = pd[PD_INDEX(virt_addr)];
    if ((e2 & PAGE_PS) != 0 ||
        (e2 & (PAGE_PRESENT | PAGE_USER | PAGE_RW)) !=
        (PAGE_PRESENT | PAGE_USER | PAGE_RW)) return 0;
    uint64_t *pt = (uint64_t *)(uintptr_t)(e2 & PAGE_FRAME_MASK);
    if (is_kernel_table(pt)) return 0;

    *out_pt = pt;
    return 1;
}

int paging_map_user_page_cow(uint64_t cr3, uint64_t virt_addr,
                             uint64_t phys_addr, uint64_t flags)
{
    uint64_t f = flags & ~(uint64_t)PAGE_RW;
    if ((flags & PAGE_RW) != 0u) {
        f |= PAGE_COW;
    }
    return paging_map_user_page(cr3, virt_addr, phys_addr, f);
}

int paging_map_user_page(uint64_t cr3,
                         uint64_t virt_addr,
                         uint64_t phys_addr,
                         uint64_t flags)
{
    if (cr3 == 0) {
        return -1;
    }

#ifndef PAGING_LEAF_FASTPATH
#define PAGING_LEAF_FASTPATH 1
#endif
#if PAGING_LEAF_FASTPATH
    {
        uint64_t *pt = NULL;
        uint64_t irq = irq_save_disable();
        spinlock_lock(&g_page_table_lock);
        int ready = paging_leaf_table_ready(cr3, virt_addr, &pt);
        if (ready) {
            uint64_t i1 = PT_INDEX(virt_addr);
            uint64_t old = pt[i1];
            if ((old & PAGE_PRESENT) == 0) {
                pt[i1] = (phys_addr & PAGE_FRAME_MASK) | PAGE_PRESENT |
                         PAGE_USER |
                         (flags & (PAGE_RW | PAGE_PWT | PAGE_PCD |
                                   PAGE_EXTERNAL | PAGE_NX | PAGE_COW));
                swap_track_page(cr3, virt_addr);
                if (cr3 == read_cr3()) {
                    invlpg_addr(virt_addr & PAGE_MASK);
                }
                spinlock_unlock(&g_page_table_lock);
                irq_restore(irq);
                return 0;
            }

        }
        spinlock_unlock(&g_page_table_lock);
        irq_restore(irq);
    }
#endif

    int replaced = 0;
    void *old_frame = NULL;
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_page_table_lock);
    int rc = paging_map_user_page_locked(cr3, virt_addr, phys_addr, flags,
                                         &replaced, &old_frame);
    spinlock_unlock(&g_page_table_lock);
    irq_restore(irq);

    if (rc == 0 && replaced) {

        smp_tlb_shootdown_cr3(cr3, virt_addr & PAGE_MASK, 1ULL);
    }
    if (old_frame != NULL) {
        free_page(old_frame);
    }
    return rc;
}

int paging_map_user_range_alloc(uint64_t cr3,
                                uint64_t start,
                                uint64_t size,
                                uint64_t flags)
{
    if (cr3 == 0 || size == 0) {
        return -1;
    }

    uint64_t end = start + size;
    if (end <= start) {
        return -1;
    }

    uint64_t aligned_start = start & ~(PAGE_SIZE_BYTES - 1ULL);
    uint64_t aligned_end = (end + PAGE_SIZE_BYTES - 1ULL) & ~(PAGE_SIZE_BYTES - 1ULL);
    if (aligned_end < end) return -1;

    for (uint64_t addr = aligned_start; addr < aligned_end; addr += PAGE_SIZE_BYTES) {
        void *phys_page = NULL;
        if (addr < 0x4000000000ULL) {
            uint64_t pte = paging_debug_leaf_pte(cr3, addr);
            if ((pte & (PAGE_PRESENT | PAGE_USER)) == PAGE_PRESENT) {
                uint64_t identity_phys = pte & PAGE_FRAME_MASK;
                if ((pte & PAGE_PS) != 0u) {
                    identity_phys =
                        (identity_phys & ~(MB2 - 1ULL)) |
                        (addr & (MB2 - 1ULL));
                }
                if (identity_phys == (addr & PAGE_MASK)) {
                    if (paging_is_user_shadow_window(addr)) {

                    } else {

                        if (pmm_reserve_free_page(identity_phys) < 0) {
                            return -1;
                        }
                        phys_page = (void *)(uintptr_t)identity_phys;
                    }
                }
            }
        }
        if (phys_page == NULL) {
            phys_page = alloc_page();
        }
        if (phys_page == NULL) {
            return -1;
        }

        memset(phys_page, 0, PAGE_SIZE_BYTES);

        int map_rc = paging_map_user_page(cr3,
                                          addr,
                                          (uint64_t)(uintptr_t)phys_page,
                                          flags);
        if (map_rc < 0) {
            free_page(phys_page);
            return -1;
        }
    }

    return 0;
}

void paging_swap_set_enabled(int enable)
{
    g_swap_enabled = (enable != 0) ? 1u : 0u;
}

int paging_swap_reclaim_one_page(void)
{
    return 0;
}

static spinlock_t g_demand_fault_lock;

volatile int g_paging_low_et_exec_ready = 0;

void paging_low_et_exec_window_set_available(int available)
{
    g_paging_low_et_exec_ready = available ? 1 : 0;
}

volatile int g_paging_compat32_window_ready = 0;

int paging_compat32_window_available(void)
{
    return g_paging_compat32_window_ready != 0;
}

void paging_compat32_window_set_available(int available)
{
    g_paging_compat32_window_ready = available ? 1 : 0;
}

static int compat32_window_contains(uint64_t va)
{
    return g_paging_compat32_window_ready &&
           va >= USER32_WINDOW_BASE && va < USER32_WINDOW_LIMIT;
}

int paging_prepare_compat32_window(uint64_t cr3)
{
    if (!g_paging_compat32_window_ready || cr3 == 0 ||
        cr3 == paging_get_kernel_cr3()) {
        return -1;
    }

    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_page_table_lock);
    uint64_t saved_cr3 = read_cr3();
    uint64_t kernel_cr3 = paging_get_kernel_cr3();
    if (saved_cr3 != kernel_cr3) {
        write_cr3(kernel_cr3);
    }

    int rc = 0;
    paging_space_t *space = find_space_by_cr3(cr3);
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    for (uint64_t va = USER32_WINDOW_BASE; va < USER32_WINDOW_LIMIT; va += MB2) {
        uint16_t i4 = (uint16_t)PML4_INDEX(va);
        uint16_t i3 = (uint16_t)PDPT_INDEX(va);
        uint16_t i2 = (uint16_t)PD_INDEX(va);

        if ((pml4[i4] & PAGE_PRESENT) == 0) {
            continue;
        }
        uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4[i4] & PAGE_FRAME_MASK);
        if (is_kernel_table(pdpt)) {
            uint64_t *cloned = alloc_zeroed_page_table();
            if (cloned == NULL) { rc = -1; break; }
            copy_page_entries(cloned, pdpt);
            pdpt = cloned;
            pml4[i4] = ((uint64_t)(uintptr_t)pdpt) | PAGE_PRESENT | PAGE_RW | PAGE_USER;
            if (space != NULL) {
                space->pdpt = cloned;
            }
        }
        if ((pdpt[i3] & PAGE_PRESENT) == 0) {
            continue;
        }
        if ((pdpt[i3] & PAGE_PS) != 0) {
            rc = -1;
            break;
        }
        uint64_t *pd = (uint64_t *)(uintptr_t)(pdpt[i3] & PAGE_FRAME_MASK);
        if (is_kernel_table(pd)) {
            uint64_t *cloned = alloc_zeroed_page_table();
            if (cloned == NULL) { rc = -1; break; }
            copy_page_entries(cloned, pd);
            pd = cloned;
            pdpt[i3] = ((uint64_t)(uintptr_t)pd) | PAGE_PRESENT | PAGE_RW | PAGE_USER;
        } else {
            pdpt[i3] |= PAGE_USER;
        }
        if (space != NULL && i3 < MAX_PDPT_ENTRIES) {
            space->pd_tables[i3] = pd;
        }

        uint64_t pde = pd[i2];
        if ((pde & PAGE_PRESENT) == 0) {
            continue;
        }
        if ((pde & PAGE_PS) != 0) {
            if ((pde & PAGE_USER) == 0) {
                pd[i2] = 0;
            }
            continue;
        }

        uint64_t kernel_pde = (i3 < MAX_PDPT_ENTRIES) ? g_kernel_pd[i3][i2] : 0u;
        if ((pde & PAGE_FRAME_MASK) == (kernel_pde & PAGE_FRAME_MASK)) {
            pd[i2] = 0;
            continue;
        }
        uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
        for (uint32_t j = 0; j < 512u; ++j) {
            if ((pt[j] & PAGE_PRESENT) != 0 && (pt[j] & PAGE_USER) == 0) {
                pt[j] = 0;
            }
        }
        pd[i2] |= PAGE_USER;
    }

    write_cr3(saved_cr3);
    spinlock_unlock(&g_page_table_lock);
    irq_restore(irq);
    return rc;
}

static int compat32_window_fault(uint64_t cr3, uint64_t virt_addr)
{
    uint64_t *pml4e = NULL, *pdpte = NULL, *pde = NULL, *pte = NULL;

    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_demand_fault_lock);
    int leaf_res = resolve_fault_leaf_entry(cr3, virt_addr, &pml4e, &pdpte,
                                            &pde, &pte);
    if (leaf_res >= 0 && pte != NULL) {
        uint64_t entry = *pte;
        if ((entry & PAGE_PRESENT) != 0 ||
            ((entry & PAGE_SWAP) != 0 && (entry & PAGE_USER) != 0)) {
            spinlock_unlock(&g_demand_fault_lock);
            irq_restore(irq);
            if ((entry & PAGE_PRESENT) == 0) {
                return -1;
            }

            return 0;
        }
    }

    void *phys_page = alloc_page();
    if (phys_page == NULL) {
        spinlock_unlock(&g_demand_fault_lock);
        irq_restore(irq);
        return 0;
    }
    memset(phys_page, 0, PAGE_SIZE_BYTES);
    if (paging_map_user_page(cr3, virt_addr, (uint64_t)(uintptr_t)phys_page,
                             PAGE_RW) < 0) {
        free_page(phys_page);
        spinlock_unlock(&g_demand_fault_lock);
        irq_restore(irq);
        return 0;
    }
    spinlock_unlock(&g_demand_fault_lock);
    irq_restore(irq);
    if (cr3 == read_cr3()) {
        invlpg_addr(virt_addr);
    }
    return 1;
}

int paging_handle_swap_fault(uint64_t cr3, uint64_t fault_addr)
{
    if (cr3 == 0) return 0;

    uint64_t virt_addr = fault_addr & PAGE_MASK;

    if (!is_user_virtual_address(virt_addr)) {
        if (!compat32_window_contains(virt_addr)) {
            return 0;
        }
        int handled = compat32_window_fault(cr3, virt_addr);
        if (handled >= 0) {
            return handled;
        }

    }

    uint64_t *pml4e = NULL, *pdpte = NULL, *pde = NULL, *pte = NULL;
    int leaf_res = resolve_fault_leaf_entry(cr3, virt_addr, &pml4e, &pdpte, &pde, &pte);

    if (leaf_res < 0 || pte == NULL || ((*pte & PAGE_PRESENT) == 0 && (*pte & PAGE_SWAP) == 0)) {
        uint64_t dz_irq = irq_save_disable();
        spinlock_lock(&g_demand_fault_lock);

        pml4e = pdpte = pde = pte = NULL;
        leaf_res = resolve_fault_leaf_entry(cr3, virt_addr, &pml4e, &pdpte,
                                            &pde, &pte);
        if (leaf_res >= 0 && pte != NULL &&
            ((*pte & PAGE_PRESENT) != 0 || (*pte & PAGE_SWAP) != 0)) {
            spinlock_unlock(&g_demand_fault_lock);
            irq_restore(dz_irq);
            if (cr3 == read_cr3()) {
                invlpg_addr(virt_addr);
            }
            return 1;
        }

        void *phys_page = alloc_page();
        if (phys_page == NULL) {
            spinlock_unlock(&g_demand_fault_lock);
            irq_restore(dz_irq);
            return 0;
        }

        memset(phys_page, 0, PAGE_SIZE_BYTES);

        if (paging_map_user_page(cr3, virt_addr, (uint64_t)(uintptr_t)phys_page, PAGE_RW) < 0) {
            free_page(phys_page);
            spinlock_unlock(&g_demand_fault_lock);
            irq_restore(dz_irq);
            return 0;
        }

        spinlock_unlock(&g_demand_fault_lock);
        irq_restore(dz_irq);

        if (cr3 == read_cr3()) {
            invlpg_addr(virt_addr);
        }

        return 1;
    }

    int repaired_permissions = 0;
    if ((*pml4e & PAGE_USER) == 0) { *pml4e |= PAGE_USER; repaired_permissions = 1; }
    if ((*pdpte & PAGE_USER) == 0) { *pdpte |= PAGE_USER; repaired_permissions = 1; }
    if ((*pde & PAGE_USER) == 0)   { *pde |= PAGE_USER; repaired_permissions = 1; }

    uint64_t entry = *pte;
    if ((entry & PAGE_PRESENT) != 0) {
        if ((entry & PAGE_USER) == 0) {
            *pte = entry | PAGE_USER;
            repaired_permissions = 1;
        }

        if (repaired_permissions) {
            if (cr3 == read_cr3()) invlpg_addr(virt_addr);
            return 1;
        }
        return 0;
    }

    if ((entry & PAGE_SWAP) == 0 || !g_swap_enabled) {
        return 0;
    }

    spinlock_lock(&g_swap_lock);
    uint32_t slot = (uint32_t)((entry & PAGE_FRAME_MASK) >> 12);
    if (slot >= SWAP_SLOT_COUNT || !g_swap_slots[slot].used) {
        spinlock_unlock(&g_swap_lock);
        return 0;
    }

    void *phys_page = alloc_page();
    if (phys_page == NULL) {
        spinlock_unlock(&g_swap_lock);
        return 0;
    }

    copy_page_bytes((uint8_t *)phys_page, g_swap_slots[slot].phys_page);
    swap_free_slot(slot);

    uint64_t flags = entry & PAGE_RW;
    *pte = ((uint64_t)(uintptr_t)phys_page) | PAGE_PRESENT | PAGE_USER | flags;

    spinlock_lock(&g_swap_lock);
    swap_track_t *track = swap_find_track(cr3, virt_addr);
    if (track != NULL) {
        track->swapped = 0;
        track->slot_index = 0;
    } else {
        swap_track_page(cr3, virt_addr);
    }
    spinlock_unlock(&g_swap_lock);

    if (cr3 == read_cr3()) {
        invlpg_addr(virt_addr);
    }
    return 1;
}

void pmm_free_pages(void *virt, size_t num_pages)
{
    if (virt == NULL || num_pages == 0) return;

    uint8_t *p = (uint8_t *)virt;
    for (size_t i = 0; i < num_pages; ++i) {
        free_page(p + i * PAGE_SIZE_BYTES);
    }
}

uint64_t get_phys_base(void)
{
    return 0ULL;
}

uint64_t get_virt_base(void)
{
    return 0ULL;
}
