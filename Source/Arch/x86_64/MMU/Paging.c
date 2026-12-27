#include <string.h>
#include <stddef.h>
#include <stdlib.h>
#include <math.h>
#include <assert.h>

#include "Paging.h"
#include "MemoryManagement/Memory.h"
#include "MemoryManagement/KernelImage.h"
#include "Core/Memory/FileMap.h"
#include "Core/Memory/Swap.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "CPU/EntryData.h"
#include "Debug/Serial/Serial.h"
#include "Kernel/Config.h"
#include "Core/Usercopy/Usercopy.h"

#include <stddef.h>
#include <stdint.h>

#define GB (1024ULL * 1024ULL * 1024ULL)
#define MB2 (2ULL * 1024ULL * 1024ULL)
#define MAX_PDPT_ENTRIES (((USER_STACK_TOP >> 30) & 0x1FF) + 1)
#define MMIO_WINDOW_BASE 0xFFFF800000000000ULL
#define MMIO_WINDOW_SLOTS 512

#define PAGING_BOOT_IDENTITY_GB 4ULL

#define PAGE_SIZE_BYTES 4096ULL
#define IA32_PAT_MSR 0x277u

#define USER_LOW_LIMIT 0x4000000000ULL
#define USER_LOW_PDPT_ENTRIES (USER_LOW_LIMIT / GB)

typedef struct {
    uint8_t used;
    uint64_t cr3;
} paging_space_t;

static uint64_t g_kernel_pml4[2 * 512] __attribute__((aligned(8192)));
static uint64_t g_kernel_pdpt[512] __attribute__((aligned(4096)));
static uint64_t g_mmio_pdpt[512] __attribute__((aligned(4096)));
static uint64_t g_mmio_pd[512] __attribute__((aligned(4096)));
static uint64_t g_image_pdpt[512] __attribute__((aligned(4096)));
static uint64_t g_image_pd[512] __attribute__((aligned(4096)));
static uint64_t g_image_pt[512] __attribute__((aligned(4096)));
static uint64_t g_mmio_phys_base[MMIO_WINDOW_SLOTS];
static uint8_t g_mmio_is_wc[MMIO_WINDOW_SLOTS];
static uint32_t g_mmio_slots_used = 0;
static uint64_t g_kernel_identity_entries = PAGING_BOOT_IDENTITY_GB;
static paging_space_t g_process_spaces[OS_CONFIG_PROCESS_MAX_COUNT];
static const uint32_t g_process_spaces_capacity = OS_CONFIG_PROCESS_MAX_COUNT;
static spinlock_t g_paging_space_lock;
static spinlock_t g_kpti_lock;

ENTRY_DATA uint64_t g_kpti_user_bits;
ENTRY_DATA uint64_t g_kpti_noflush;

static uint64_t *g_user_image_pdpt;

#include "Interfaces/HAL_CPU.h"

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

#include "SMP/SMP.h"

static void copy_page_entries(uint64_t *dst, const uint64_t *src)
{
    for (uint32_t i = 0; i < 512; ++i) {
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
    if (pdpt_index >= USER_LOW_PDPT_ENTRIES) {
        return -1;
    }

    if ((g_kernel_pdpt[pdpt_index] & PAGE_PRESENT) != 0) {
        return 0;
    }

    uint64_t *pd = alloc_zeroed_page_table();
    if (pd == NULL) {
        return -1;
    }
    uint64_t base = pdpt_index * GB;
    for (uint64_t j = 0; j < 512; ++j) {
        pd[j] = (base + (j * MB2)) | PAGE_PRESENT | PAGE_RW | PAGE_PS | PAGE_NX;
    }
    g_kernel_pdpt[pdpt_index] = (uint64_t)(uintptr_t)pd | PAGE_PRESENT | PAGE_RW;

    if (pdpt_index + 1 > g_kernel_identity_entries) {
        g_kernel_identity_entries = pdpt_index + 1;
    }
    return 0;
}

static uint64_t *kernel_pd(uint64_t pdpt_index)
{
    if ((g_kernel_pdpt[pdpt_index] & PAGE_PRESENT) == 0) {
        return NULL;
    }
    return (uint64_t *)(uintptr_t)(g_kernel_pdpt[pdpt_index] & PAGE_FRAME_MASK);
}

static int pd_is_kernel(uint64_t virt_addr, const uint64_t *pd)
{
    return virt_addr < USER_LOW_LIMIT && pd == kernel_pd(PDPT_INDEX(virt_addr));
}

static int pt_is_kernel(uint64_t virt_addr, uint64_t pde)
{
    if (virt_addr >= USER_LOW_LIMIT) {
        return 0;
    }
    const uint64_t *kpd = kernel_pd(PDPT_INDEX(virt_addr));
    if (kpd == NULL) {
        return 0;
    }
    const uint64_t kpde = kpd[PD_INDEX(virt_addr)];
    return (kpde & PAGE_PRESENT) != 0 && (kpde & PAGE_PS) == 0 &&
           (kpde & PAGE_FRAME_MASK) == (pde & PAGE_FRAME_MASK);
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
                              (1ULL << 8) |
                              PAGE_NX);

    for (uint64_t i = 0; i < 512; ++i) {
        pt[i] = (phys_base + i * PAGE_SIZE_BYTES) | PAGE_PRESENT | inherit;
    }

    pd[pd_index] = ((uint64_t)pt) | PAGE_PRESENT | PAGE_RW |
                   (pde & PAGE_USER);

    return 0;
}

static uint64_t *leaf_pte(uint64_t cr3, uint64_t virt_addr)
{
    uint64_t *pd = walk_pd_table(cr3, virt_addr);
    if (pd == NULL) {
        return NULL;
    }
    const uint64_t pde = pd[PD_INDEX(virt_addr)];
    if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) != 0) {
        return NULL;
    }
    return &((uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK))[PT_INDEX(virt_addr)];
}

static int kpti_sync_page(uint64_t cr3, uint64_t virt_addr)
{
    if (g_kpti_user_bits == 0 || cr3 == 0) {
        return 0;
    }
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t *user_pml4 = pml4 + 512;
    const uint64_t i4 = PML4_INDEX(virt_addr);
    const uint64_t i3 = PDPT_INDEX(virt_addr);
    if (pml4 == (uint64_t *)(uintptr_t)kernel_image_to_phys(g_kernel_pml4) ||
        i4 >= 256) {
        return 0;
    }

    int rc = 0;
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_kpti_lock);
    if (i4 != 0) {
        user_pml4[i4] = pml4[i4];
        goto out;
    }

    uint64_t *user_pdpt = (uint64_t *)(uintptr_t)(user_pml4[0] & PAGE_FRAME_MASK);
    if (i3 >= USER_LOW_PDPT_ENTRIES) {
        const uint64_t *pdpt = (const uint64_t *)(uintptr_t)(pml4[0] & PAGE_FRAME_MASK);
        user_pdpt[i3] = pdpt[i3];
        goto out;
    }

    const uint64_t *main_pte = leaf_pte(cr3, virt_addr);
    uint64_t pte = main_pte != NULL ? *main_pte : 0u;
    if ((pte & (PAGE_PRESENT | PAGE_USER | PAGE_OWNED)) !=
        (PAGE_PRESENT | PAGE_USER | PAGE_OWNED)) {
        pte = 0;
    }

    const uint64_t table_flags = PAGE_PRESENT | PAGE_RW | PAGE_USER;
    uint64_t *slot = &user_pdpt[i3];
    for (int level = 0; level < 2; ++level) {
        if ((*slot & PAGE_PRESENT) == 0) {
            if (pte == 0) {
                goto out;
            }
            uint64_t *table = alloc_zeroed_page_table();
            if (table == NULL) {
                rc = -1;
                goto out;
            }
            *slot = (uint64_t)(uintptr_t)table | table_flags;
        }
        uint64_t *table = (uint64_t *)(uintptr_t)(*slot & PAGE_FRAME_MASK);
        slot = &table[level == 0 ? PD_INDEX(virt_addr) : PT_INDEX(virt_addr)];
    }
    *slot = pte;
out:
    spinlock_unlock(&g_kpti_lock);
    irq_restore(irq);
    return rc;
}

int paging_fault_sync(uint64_t cr3, uint64_t virt_addr)
{
    return virt_addr < USER_LOW_LIMIT ? kpti_sync_page(cr3, virt_addr) : 0;
}

static inline int pte_is_swapped(uint64_t pte)
{
    return (pte & (PAGE_PRESENT | PAGE_SWAPPED)) == PAGE_SWAPPED;
}

static inline uint64_t swapped_slot(uint64_t pte)
{
    return (~pte & PAGE_FRAME_MASK) >> 12;
}

static inline uint64_t swapped_pte(uint64_t pte, uint64_t slot)
{
    return (pte & ~(PAGE_FRAME_MASK | PAGE_PRESENT | PAGE_ACCESSED)) | PAGE_SWAPPED |
           (~(slot << 12) & PAGE_FRAME_MASK);
}

static void forget_swapped(uint64_t pte)
{
    if (pte_is_swapped(pte)) {
        swap_release(swapped_slot(pte));
    }
}

static int is_user_virtual_address(uint64_t virt_addr)
{
    return ((virt_addr >= USER_CODE_BASE && virt_addr < USER_CODE_LIMIT) ||
            (virt_addr >= USER_HEAP_BASE && virt_addr < USER_HEAP_LIMIT) ||
            (virt_addr >= USER_STACK_BASE && virt_addr < USER_STACK_TOP) ||
            (virt_addr >= USER_MMAP_BASE  && virt_addr < USER_MMAP_FIXED_LIMIT));
}

static int is_user_cow_address(uint64_t virt_addr)
{
    return is_user_virtual_address(virt_addr) ||
           (virt_addr >= USER_FOREIGN_BASE && virt_addr < USER_CODE_BASE);
}

static int copy_present_page(uint64_t child_cr3, uint64_t vaddr,
                             uint64_t parent_phys)
{
    void *child_page = alloc_user_page(vaddr);
    if (!child_page) return -1;
    memcpy(user_page_ptr((uint64_t)(uintptr_t)child_page), user_page_ptr(parent_phys), PAGE_SIZE);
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
                    if (pte_is_swapped(pt[l]) &&
                        paging_swap_in(parent_cr3, region_base + (l << 12)) < 0) {
                        return -1;
                    }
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

static int cow_share_one_page(uint64_t child_cr3, uint64_t parent_cr3,
                              uint64_t v, uint64_t *parent_pte)
{
    uint64_t pte = *parent_pte;
    uint64_t phys = pte & PAGE_FRAME_MASK;
    const int no_access = (pte & PAGE_USER) == 0u;

    if ((pte & PAGE_EXTERNAL) != 0u) {
        const uint64_t *shared = leaf_pte(child_cr3, v);
        if (shared != NULL && (*shared & PAGE_PRESENT) != 0u) {
            return 0;
        }
        if (copy_present_page(child_cr3, v, phys) < 0) {
            return -1;
        }
    } else {
        const int was_writable = (pte & PAGE_RW) != 0u;
        uint64_t child_flags = PAGE_PRESENT | PAGE_USER | (pte & PAGE_NX);
        if (was_writable || (pte & PAGE_COW) != 0u) {
            child_flags |= PAGE_COW;
        }

        pmm_page_ref_inc(phys);
        if (paging_map_user_page(child_cr3, v, phys, child_flags) < 0) {
            (void)pmm_page_ref_dec(phys);
            return -1;
        }

        if (was_writable) {
            *parent_pte = (pte & ~PAGE_RW) | PAGE_COW;
            if (v < USER_LOW_LIMIT) {
                (void)kpti_sync_page(parent_cr3, v);
            }
        }
    }

    if (no_access) {
        uint64_t *child_pte = leaf_pte(child_cr3, v);
        if (child_pte != NULL) {
            *child_pte &= ~PAGE_USER;
            (void)kpti_sync_page(child_cr3, v);
        }
    }
    return 0;
}

static int share_swapped_page(uint64_t child_cr3, uint64_t va, uint64_t pte)
{
    if (paging_map_user_page(child_cr3, va, 0u, PAGE_USER | PAGE_EXTERNAL) < 0) {
        return -1;
    }
    swap_retain(swapped_slot(pte));
    *leaf_pte(child_cr3, va) = pte;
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
                    if (pte_is_swapped(pt[l])) {
                        const uint64_t swapped_va = region_base + (l << 12);
                        if (swapped_va >= first && swapped_va <= last &&
                            share_swapped_page(child_cr3, swapped_va, pt[l]) < 0) {
                            return -1;
                        }
                        continue;
                    }
                    if ((pt[l] & (PAGE_PRESENT | PAGE_OWNED)) !=
                        (PAGE_PRESENT | PAGE_OWNED)) continue;
                    uint64_t v = region_base + (l << 12);
                    if (v < first || v > last) continue;
                    if (cow_share_one_page(child_cr3, parent_cr3, v, &pt[l]) < 0) {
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

static uint64_t g_cow_copies;

uint64_t paging_debug_cow_copies(void)
{
    return __atomic_load_n(&g_cow_copies, __ATOMIC_RELAXED);
}

static uint64_t space_walk(uint64_t cr3, void (*visit)(void *ctx, uint64_t pte),
                           void *ctx, int free_tables)
{
    uint64_t tables = 0;
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    for (uint64_t i4 = 0; i4 < 256; ++i4) {
        if ((pml4[i4] & PAGE_PRESENT) == 0) continue;
        uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4[i4] & PAGE_FRAME_MASK);
        ++tables;
        for (uint64_t i3 = 0; i3 < 512; ++i3) {
            const uint64_t va3 = (i4 << 39) | (i3 << 30);
            if ((pdpt[i3] & PAGE_PRESENT) == 0) continue;
            uint64_t *pd = (uint64_t *)(uintptr_t)(pdpt[i3] & PAGE_FRAME_MASK);
            if (pd_is_kernel(va3, pd)) continue;
            ++tables;
            for (uint64_t i2 = 0; i2 < 512; ++i2) {
                const uint64_t pde = pd[i2];
                if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) != 0 ||
                    pt_is_kernel(va3 | (i2 << 21), pde)) continue;
                uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
                ++tables;
                for (uint64_t i1 = 0; i1 < 512; ++i1) {
                    if ((pt[i1] & (PAGE_PRESENT | PAGE_OWNED)) ==
                        (PAGE_PRESENT | PAGE_OWNED)) {
                        visit(ctx, pt[i1]);
                    } else if (free_tables) {
                        forget_swapped(pt[i1]);
                    }
                }
                if (free_tables) free_page(pt);
            }
            if (free_tables) free_page(pd);
        }
        if (free_tables) free_page(pdpt);
    }
    return tables;
}

typedef struct {
    uint64_t priv;
    uint64_t external;
    uint64_t shared;
} space_page_counts_t;

static void space_count_page(void *ctx, uint64_t pte)
{
    space_page_counts_t *counts = ctx;
    if ((pte & PAGE_EXTERNAL) != 0) {
        ++counts->external;
        return;
    }
    ++counts->priv;
    if (pmm_page_ref_get(pte & PAGE_FRAME_MASK) > 1u) ++counts->shared;
}

static void space_release_page(void *ctx, uint64_t pte)
{
    (void)ctx;
    if ((pte & PAGE_EXTERNAL) == 0) {
        free_page((void *)(uintptr_t)(pte & PAGE_FRAME_MASK));
    }
}

uint64_t paging_debug_count_user_pages(uint64_t cr3, uint64_t *shared_out,
                                       uint64_t *tables_out)
{
    space_page_counts_t counts = {0};
    uint64_t tables = 0;
    if (cr3 != 0u && find_space_by_cr3(cr3) != NULL) {
        tables = 1u + space_walk(cr3, space_count_page, &counts, 0);
    }
    if (shared_out != NULL) *shared_out = counts.shared;
    if (tables_out != NULL) *tables_out = tables;
    return counts.priv;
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

uint64_t paging_unmapped_span_end(uint64_t cr3, uint64_t va)
{
    static const unsigned shifts[] = { 39u, 30u, 21u };
    const uint64_t *table = (const uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    for (unsigned level = 0u; level < 3u; ++level) {
        const uint64_t entry = table[(va >> shifts[level]) & 0x1FFu];
        if ((entry & PAGE_PRESENT) == 0u || (level > 0u && (entry & PAGE_PS) != 0u)) {
            return ((va >> shifts[level]) + 1u) << shifts[level];
        }
        table = (const uint64_t *)(uintptr_t)(entry & PAGE_FRAME_MASK);
    }
    return va + PAGE_SIZE_BYTES;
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
    if ((entry & (PAGE_PRESENT | PAGE_USER | PAGE_RW | PAGE_OWNED)) ==
        (PAGE_PRESENT | PAGE_USER | PAGE_RW | PAGE_OWNED)) {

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
    uint64_t keep_flags = entry & (PAGE_USER | PAGE_OWNED | PAGE_NX | PAGE_PWT | PAGE_PCD);

    if (pmm_page_ref_get(old_phys) <= 1u) {

        *pte = (old_phys | keep_flags | PAGE_PRESENT | PAGE_RW);
        (void)paging_fault_sync(cr3, v);
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        if (cr3 == read_cr3()) invlpg_addr(v);
        return 1;
    }

    void *fresh = alloc_user_page(v);
    if (fresh == NULL) {
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        return 0;
    }
    memcpy(user_page_ptr((uint64_t)(uintptr_t)fresh), user_page_ptr(old_phys), PAGE_SIZE_BYTES);
    *pte = (((uint64_t)(uintptr_t)fresh) & PAGE_FRAME_MASK) |
           keep_flags | PAGE_PRESENT | PAGE_RW;
    (void)paging_fault_sync(cr3, v);
    ++g_cow_copies;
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

static void paging_identity_mark_2mb_uncached(uint64_t phys_addr)
{
    uint64_t base = phys_addr & ~(MB2 - 1ULL);
    uint64_t pdpt_index = base / GB;

    if (ensure_kernel_pdpt_entry(pdpt_index) < 0) {
        return;
    }
    kernel_pd(pdpt_index)[PD_INDEX(base)] |= PAGE_PCD | PAGE_PWT;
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
    g_mmio_pd[pd_index] = phys_base | PAGE_PRESENT | PAGE_RW | PAGE_PS | PAGE_NX | cache_flags;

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

extern char _kernel_start[];
extern char _text_end[];
extern char _data_start[];

static uint64_t image_page_rights(uint64_t virt)
{
    if (virt < (uint64_t)(uintptr_t)_text_end) {
        return PAGE_PRESENT;
    }
    if (virt < (uint64_t)(uintptr_t)_data_start) {
        return PAGE_PRESENT | PAGE_NX;
    }
    return PAGE_PRESENT | PAGE_RW | PAGE_NX;
}

static void map_kernel_image(void)
{
    const uint64_t virt = kernel_image_virt_base();
    const uint64_t phys = kernel_image_phys_base();

    for (uint64_t i = 0; i < 512; ++i) {
        const uint64_t off = i * PAGE_SIZE_BYTES;
        g_image_pt[i] = (phys + off) | image_page_rights(virt + off);
    }
    g_image_pd[PD_INDEX(virt)] =
        kernel_image_to_phys(g_image_pt) | PAGE_PRESENT | PAGE_RW;
    for (uint64_t off = MB2; off < kernel_image_size(); off += MB2) {
        g_image_pd[PD_INDEX(virt + off)] =
            (phys + off) | PAGE_PRESENT | PAGE_RW | PAGE_PS | PAGE_NX;
    }
    g_image_pdpt[PDPT_INDEX(virt)] =
        kernel_image_to_phys(g_image_pd) | PAGE_PRESENT | PAGE_RW;
    g_kernel_pml4[PML4_INDEX(virt)] =
        kernel_image_to_phys(g_image_pdpt) | PAGE_PRESENT | PAGE_RW;
}

static int user_image_map_page(uint64_t virt)
{
    uint64_t *table = g_user_image_pdpt;
    const uint64_t index[2] = { PDPT_INDEX(virt), PD_INDEX(virt) };
    for (int level = 0; level < 2; ++level) {
        uint64_t *slot = &table[index[level]];
        if ((*slot & PAGE_PRESENT) == 0) {
            uint64_t *next = alloc_zeroed_page_table();
            if (next == NULL) {
                return -1;
            }
            *slot = (uint64_t)(uintptr_t)next | PAGE_PRESENT | PAGE_RW;
        }
        table = (uint64_t *)(uintptr_t)(*slot & PAGE_FRAME_MASK);
    }
    table[PT_INDEX(virt)] =
        kernel_image_to_phys((const void *)(uintptr_t)virt) | image_page_rights(virt);
    return 0;
}

#define CPUID_7_EBX_SMEP     (1u << 7)
#define CPUID_7_EBX_SMAP     (1u << 20)
#define CPUID_7_EDX_ARCHCAP  (1u << 29)
#define CPUID_1_ECX_PCID     (1u << 17)
#define IA32_ARCH_CAPABILITIES 0x10Au
#define ARCH_CAP_RDCL_NO     (1ULL << 0)
#define CR0_WP               (1ULL << 16)
#define CR4_PCIDE            (1ULL << 17)
#define CR4_SMEP             (1ULL << 20)
#define CR4_SMAP             (1ULL << 21)

static uint32_t cpuid7(uint32_t *edx_out)
{
    uint32_t max = 0, ebx = 0, ecx = 0, edx = 0;
    hal_cpu_get_id(0, 0, &max, NULL, NULL, NULL);
    if (max >= 7u) {
        hal_cpu_get_id(7, 0, NULL, &ebx, &ecx, &edx);
    }
    *edx_out = edx;
    return ebx;
}

static int cpu_needs_kpti(void)
{
#if OS_CONFIG_KPTI == 0
    return 0;
#elif OS_CONFIG_KPTI >= 2
    return 1;
#else
    uint32_t ebx = 0, ecx = 0, edx = 0, features = 0;
    hal_cpu_get_id(0, 0, NULL, &ebx, &ecx, &edx);
    if (ebx != 0x756E6547u || edx != 0x49656E69u || ecx != 0x6C65746Eu) {
        return 0;
    }
    (void)cpuid7(&features);
    if ((features & CPUID_7_EDX_ARCHCAP) != 0u &&
        (hal_cpu_read_msr(IA32_ARCH_CAPABILITIES) & ARCH_CAP_RDCL_NO) != 0u) {
        return 0;
    }
    return 1;
#endif
}

static void kpti_init(void)
{
    if (!cpu_needs_kpti()) {
        return;
    }
    g_user_image_pdpt = alloc_zeroed_page_table();
    int ok = g_user_image_pdpt != NULL;
    for (uint64_t va = (uint64_t)(uintptr_t)_entry_text_start;
         ok && va < (uint64_t)(uintptr_t)_entry_text_end; va += PAGE_SIZE_BYTES) {
        ok = user_image_map_page(va) == 0;
    }
    for (uint64_t va = (uint64_t)(uintptr_t)_entry_data_start;
         ok && va < (uint64_t)(uintptr_t)_entry_data_end; va += PAGE_SIZE_BYTES) {
        ok = user_image_map_page(va) == 0;
    }
    if (!ok) {
        serial_write_string("[OS] [KPTI] no memory for the user-half tables; off\n");
        return;
    }
    uint32_t ecx = 0;
    hal_cpu_get_id(1, 0, NULL, NULL, &ecx, NULL);
    const int pcid = OS_CONFIG_KPTI_PCID && (ecx & CPUID_1_ECX_PCID) != 0u;
    g_kpti_noflush = pcid ? (1ULL << 63) : 0u;
    g_kpti_user_bits = PAGE_SIZE_BYTES | (pcid ? 1u : 0u);
}

void paging_cpu_init(void)
{
    hal_cpu_write_cr(0, hal_cpu_read_cr(0) | CR0_WP);

    uint32_t edx = 0;
    uint64_t cr4 = hal_cpu_read_cr(4);
    if ((cpuid7(&edx) & CPUID_7_EBX_SMEP) != 0u) {
        cr4 |= CR4_SMEP;
    }
    if (OS_CONFIG_USER_GUARD != 0 && (cpuid7(&edx) & CPUID_7_EBX_SMAP) != 0u) {
        cr4 |= CR4_SMAP;
        user_guard_enable();
    }
    if (g_kpti_noflush != 0u) {
        cr4 |= CR4_PCIDE;
    }
    hal_cpu_write_cr(4, cr4);
}

void init_paging(void)
{

    paging_setup_pat();

    uint32_t msr = 0xC0000080;
    uint64_t efer = hal_cpu_read_msr(msr);
    efer |= (1 << 11);
    hal_cpu_write_msr(msr, efer);

    spinlock_init(&g_paging_space_lock);
    spinlock_init(&g_page_table_lock);
    spinlock_init(&g_kpti_lock);

    g_kernel_identity_entries = PAGING_BOOT_IDENTITY_GB;

    uint64_t total_pages = get_physical_address_pages();
    if (total_pages > 0) {
        uint64_t total_bytes = total_pages * PAGE_SIZE_BYTES;
        uint64_t required_entries = (total_bytes + GB - 1ULL) / GB;
        if (required_entries > g_kernel_identity_entries) {
            g_kernel_identity_entries = required_entries;
        }
    }
    if (g_kernel_identity_entries > USER_LOW_PDPT_ENTRIES) {
        g_kernel_identity_entries = USER_LOW_PDPT_ENTRIES;
    }

    g_kernel_pml4[0] = kernel_image_to_phys(g_kernel_pdpt) | PAGE_PRESENT | PAGE_RW;
    g_kernel_pml4[PML4_INDEX(PAGING_DIRECT_MAP_BASE)] = g_kernel_pml4[0];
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
    kpti_init();

    write_cr3(kernel_image_to_phys(g_kernel_pml4));
    paging_cpu_init();

    if (paging_map_kernel_range(kernel_image_phys_base(),
                                (uint64_t)(_data_start - _kernel_start),
                                PAGE_NX) < 0) {
        serial_write_string("[OS] [W^X] identity alias of the kernel text stays writable\n");
    }

    serial_write_string("[OS] [W^X] kernel text RX, constants RO, everything else NX\n");
    serial_write_string(g_kpti_user_bits == 0u ?
        "[OS] [KPTI] off (this CPU does not need it)\n" :
        g_kpti_noflush != 0u ? "[OS] [KPTI] on, with PCID\n"
                             : "[OS] [KPTI] on, without PCID\n");
}

int paging_map_kernel_range(uint64_t start, uint64_t size, uint64_t flags)
{
    const uint64_t end = (start + size + PAGE_SIZE_BYTES - 1ULL) & PAGE_MASK;
    start &= PAGE_MASK;
    if (size == 0 || end <= start || end > USER_LOW_LIMIT) {
        return -1;
    }
    const uint64_t rights = flags & (PAGE_RW | PAGE_NX);
    int rc = 0;

    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_page_table_lock);
    for (uint64_t va = start; va < end; va += PAGE_SIZE_BYTES) {
        const uint64_t i3 = PDPT_INDEX(va), i2 = PD_INDEX(va), i1 = PT_INDEX(va);
        if (ensure_kernel_pdpt_entry(i3) < 0) {
            rc = -1;
            break;
        }
        uint64_t *kpd = kernel_pd(i3);
        const uint64_t old_pde = kpd[i2];
        if (split_huge_page(kpd, i2) < 0) {
            rc = -1;
            break;
        }
        uint64_t *kpt = (uint64_t *)(uintptr_t)(kpd[i2] & PAGE_FRAME_MASK);
        kpt[i1] = (kpt[i1] & ~(PAGE_RW | PAGE_NX)) | rights;

        spinlock_lock(&g_paging_space_lock);
        for (uint32_t i = 0; i < g_process_spaces_capacity; ++i) {
            const uint64_t cr3 = g_process_spaces[i].cr3;
            if (!g_process_spaces[i].used || cr3 == UINT64_MAX) continue;
            uint64_t *pd = walk_pd_table(cr3, va);
            if (pd == NULL || pd == kpd) continue;
            if (((pd[i2] ^ old_pde) & (PAGE_FRAME_MASK | PAGE_PRESENT | PAGE_PS)) == 0) {
                pd[i2] = kpd[i2];
                continue;
            }
            uint64_t *pte = leaf_pte(cr3, va);
            if (pte != NULL && (*pte & (PAGE_PRESENT | PAGE_OWNED)) == PAGE_PRESENT) {
                *pte = (*pte & ~(PAGE_RW | PAGE_NX)) | rights;
            }
        }
        spinlock_unlock(&g_paging_space_lock);
    }
    spinlock_unlock(&g_page_table_lock);
    irq_restore(irq);

    smp_tlb_shootdown_all();
    return rc;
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
                    if (pte_is_swapped(pte)) {
                        if (paging_swap_in(cr3, page) < 0) {
                            return -1;
                        }
                    } else if ((pte & PAGE_PRESENT) != 0 && (pte & PAGE_RW) == 0 &&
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

                    if ((pte & (PAGE_PRESENT | PAGE_SWAPPED)) != 0 && (pte & PAGE_RW) == 0 &&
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
    if (pte_is_swapped(pte)) {
        if (paging_swap_in(cr3, virt_addr) < 0) {
            return 0;
        }
        pte = pt[PT_INDEX(virt_addr)];
    }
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
    const int isolated = g_kpti_user_bits != 0u;
    const uint32_t pml4_pages = isolated ? 2u : 1u;
    uint64_t *pml4 = (uint64_t *)alloc_contiguous_pages(pml4_pages, pml4_pages);
    uint64_t *pdpt = alloc_zeroed_page_table();
    uint64_t *user_pdpt = isolated ? alloc_zeroed_page_table() : NULL;
    paging_space_t *space = NULL;

    if (pml4 != NULL && pdpt != NULL && (!isolated || user_pdpt != NULL)) {
        copy_page_entries(pml4, g_kernel_pml4);
        copy_page_entries(pdpt, g_kernel_pdpt);
        pml4[0] = ((uint64_t)(uintptr_t)pdpt) | PAGE_PRESENT | PAGE_RW | PAGE_USER;
        if (isolated) {
            uint64_t *user_pml4 = pml4 + 512;
            memset(user_pml4, 0, PAGE_SIZE_BYTES);
            user_pml4[0] = ((uint64_t)(uintptr_t)user_pdpt) |
                           PAGE_PRESENT | PAGE_RW | PAGE_USER;
            user_pml4[PML4_INDEX(kernel_image_virt_base())] =
                (uint64_t)(uintptr_t)g_user_image_pdpt | PAGE_PRESENT | PAGE_RW;
        }

        const uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_paging_space_lock);
        space = find_free_space_slot();
        if (space != NULL) {
            space->used = 1;
            space->cr3 = (uint64_t)(uintptr_t)pml4;
        }
        spinlock_unlock(&g_paging_space_lock);
        irq_restore(irq_flags);
    }

    if (space == NULL) {
        if (pml4 != NULL) free_contiguous_pages(pml4, pml4_pages);
        if (pdpt != NULL) free_page(pdpt);
        if (user_pdpt != NULL) free_page(user_pdpt);
        return 0;
    }
    return (uint64_t)(uintptr_t)pml4;
}

void paging_destroy_process_space(uint64_t cr3)
{
    if (cr3 == 0 || cr3 == kernel_image_to_phys(g_kernel_pml4)) {
        return;
    }
    swap_wait_for_space(cr3);

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&g_paging_space_lock);
    paging_space_t *space = find_space_by_cr3(cr3);
    if (space != NULL) {
        space->used = 0;
        space->cr3 = 0;
    }
    spinlock_unlock(&g_paging_space_lock);
    irq_restore(irq_flags);
    if (space == NULL) {
        return;
    }

    if (read_cr3() == cr3) {
        write_cr3(kernel_image_to_phys(g_kernel_pml4));
        smp_note_cr3(kernel_image_to_phys(g_kernel_pml4));
    }

    smp_tlb_shootdown_cr3(cr3, 0u, 0u);

    uint64_t *pml4 = (uint64_t *)(uintptr_t)cr3;
    (void)space_walk(cr3, space_release_page, NULL, 1);

    if (g_kpti_user_bits != 0u) {
        uint64_t *user_pdpt = (uint64_t *)(uintptr_t)(pml4[512] & PAGE_FRAME_MASK);
        for (uint64_t i3 = 0; i3 < USER_LOW_PDPT_ENTRIES; ++i3) {
            if ((user_pdpt[i3] & PAGE_PRESENT) == 0) continue;
            uint64_t *pd = (uint64_t *)(uintptr_t)(user_pdpt[i3] & PAGE_FRAME_MASK);
            for (uint64_t i2 = 0; i2 < 512; ++i2) {
                if ((pd[i2] & PAGE_PRESENT) != 0) {
                    free_page((void *)(uintptr_t)(pd[i2] & PAGE_FRAME_MASK));
                }
            }
            free_page(pd);
        }
        free_page(user_pdpt);
        free_contiguous_pages(pml4, 2u);
    } else {
        free_page(pml4);
    }
}

uint64_t paging_count_user_pages(uint64_t cr3, uint64_t *priv_out,
                                 uint64_t *ext_out)
{
    space_page_counts_t counts = {0};
    if (cr3 != 0 && cr3 != kernel_image_to_phys(g_kernel_pml4)) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&g_paging_space_lock);
        const int known = find_space_by_cr3(cr3) != NULL;
        spinlock_unlock(&g_paging_space_lock);
        irq_restore(irq_flags);
        if (known) {
            (void)space_walk(cr3, space_count_page, &counts, 0);
        }
    }
    if (priv_out) *priv_out = counts.priv;
    if (ext_out) *ext_out = counts.external;
    return counts.priv + counts.external;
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

    uint64_t narrowed_start = 0, narrowed_end = 0;
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    for (uint64_t address = start; address < end; address += PAGE_SIZE_BYTES) {
        uint64_t i4 = PML4_INDEX(address);
        uint64_t i3 = PDPT_INDEX(address);
        uint64_t i2 = PD_INDEX(address);
        uint64_t i1 = PT_INDEX(address);
        if ((pml4[i4] & PAGE_PRESENT) == 0) {
            address = ((address >> 39) << 39) + 0x8000000000ULL - PAGE_SIZE_BYTES;
            continue;
        }
        uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4[i4] & PAGE_FRAME_MASK);
        if ((pdpt[i3] & PAGE_PRESENT) == 0) {
            address = ((address >> 30) << 30) + 0x40000000ULL - PAGE_SIZE_BYTES;
            continue;
        }
        uint64_t *pd = (uint64_t *)(uintptr_t)(pdpt[i3] & PAGE_FRAME_MASK);
        if ((pd[i2] & PAGE_PRESENT) == 0) {
            address = ((address >> 21) << 21) + 0x200000ULL - PAGE_SIZE_BYTES;
            continue;
        }
        if ((pd[i2] & PAGE_PS) != 0) {
            address = ((address >> 21) << 21) + 0x200000ULL - PAGE_SIZE_BYTES;
            continue;
        }
        uint64_t *pt = (uint64_t *)(uintptr_t)(pd[i2] & PAGE_FRAME_MASK);
        uint64_t entry = pt[i1];
        if (pte_is_swapped(entry)) {
            pt[i1] = (entry & ~(PAGE_RW | PAGE_USER | PAGE_NX | PAGE_COW)) |
                     (flags & (PAGE_RW | PAGE_USER | PAGE_NX));
            pml4[i4] |= flags & (PAGE_RW | PAGE_USER);
            pdpt[i3] |= flags & (PAGE_RW | PAGE_USER);
            pd[i2] |= flags & (PAGE_RW | PAGE_USER);
            (void)kpti_sync_page(cr3, address);
            continue;
        }
        if ((entry & (PAGE_PRESENT | PAGE_OWNED)) != (PAGE_PRESENT | PAGE_OWNED)) continue;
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
            if (address >= USER_LOW_LIMIT) {
                (void)kpti_sync_page(cr3, address);
            }
        }
        if (address < USER_LOW_LIMIT) {
            (void)kpti_sync_page(cr3, address);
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
    uint32_t changed;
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
        uint64_t *pd_table = walk_pd_table(cr3, addr);
        if (pd_table == NULL) {

            addr = ((addr >> 30) << 30) + 0x40000000ULL - PAGE_SIZE_BYTES;
            continue;
        }

        const uint64_t pd_index = PD_INDEX(addr);
        const uint64_t pde = pd_table[pd_index];
        if ((pde & PAGE_PRESENT) == 0 || (pde & PAGE_PS) != 0 ||
            pt_is_kernel(addr, pde)) {
            addr = ((addr >> 21) << 21) + 0x200000ULL - PAGE_SIZE_BYTES;
            continue;
        }

        if (deferred->count + 2u > PAGING_DEFERRED_FREE_MAX) {
            *resume_addr = addr;
            return 1;
        }

        uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
        const uint64_t old_pte = pt[PT_INDEX(addr)];
        if ((old_pte & (PAGE_PRESENT | PAGE_OWNED)) == (PAGE_PRESENT | PAGE_OWNED)) {
            const uint64_t old_phys = old_pte & PAGE_FRAME_MASK;
            deferred->changed = 1u;
            if ((old_pte & PAGE_EXTERNAL) == 0) {
                deferred->frames[deferred->count++] = (void *)(uintptr_t)old_phys;
            }
            pt[PT_INDEX(addr)] = (addr < USER_LOW_LIMIT && old_phys == addr) ?
                addr | PAGE_PRESENT | PAGE_RW | PAGE_NX : 0u;
            if (addr < USER_LOW_LIMIT) {
                (void)kpti_sync_page(cr3, addr);
            }
        } else if (pte_is_swapped(old_pte)) {
            pt[PT_INDEX(addr)] = 0u;
            forget_swapped(old_pte);
        }

        if (PT_INDEX(addr) != 511u && addr + PAGE_SIZE_BYTES < aligned_end &&
            deferred->count + 2u <= PAGING_DEFERRED_FREE_MAX) {
            continue;
        }

        int any_present = 0;
        for (uint64_t i = 0; i < 512; ++i) {
            if ((pt[i] & (PAGE_PRESENT | PAGE_SWAPPED)) != 0) {
                any_present = 1;
                break;
            }
        }
        if (!any_present) {
            deferred->frames[deferred->count++] = pt;
            pd_table[pd_index] = 0;
            deferred->changed = 1u;
        }
        if (refresh_pdpt_entry(cr3, addr, pd_table) < 0) {
            return -1;
        }
        if (addr >= USER_LOW_LIMIT) {
            (void)kpti_sync_page(cr3, addr);
        }
    }

    return 0;
}

int paging_unmap_range(uint64_t cr3, uint64_t start, uint64_t size)
{
    uint64_t end = start + size;
    uint64_t pos = start;
    int rc = 0;
    swap_wait_for_space(cr3);
    for (;;) {
        paging_deferred_frees_t deferred;
        deferred.count = 0u;
        deferred.changed = 0u;
        uint64_t resume = end;

        uint64_t irq = irq_save_disable();
        spinlock_lock(&g_page_table_lock);
        int step = (pos < end) ?
            paging_unmap_range_locked(cr3, pos, end - pos, &deferred, &resume) : 0;
        spinlock_unlock(&g_page_table_lock);
        irq_restore(irq);

        if (deferred.changed != 0u) {
            smp_tlb_shootdown_cr3(cr3, 0u, 0u);
        }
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
        if ((pte & (PAGE_PRESENT | PAGE_SWAPPED)) == 0u ||
            (pte & (PAGE_USER | PAGE_OWNED)) != (PAGE_USER | PAGE_OWNED)) {
            return 0;
        }
    }

    return 1;
}

void *pmm_alloc_pages(size_t num_pages)
{
    return alloc_contiguous_pages(num_pages, 1);
}

static uint64_t user_pte(uint64_t phys_addr, uint64_t flags)
{
    return (phys_addr & PAGE_FRAME_MASK) | PAGE_PRESENT | PAGE_USER | PAGE_OWNED |
           (flags & (PAGE_RW | PAGE_PWT | PAGE_PCD | PAGE_EXTERNAL | PAGE_NX |
                     PAGE_COW));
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

    const uint64_t kernel_cr3 = paging_get_kernel_cr3();
    if (cr3 == kernel_cr3 || find_space_by_cr3(cr3) == NULL) {
        return -1;
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    const uint64_t table_flags = PAGE_PRESENT | PAGE_RW | PAGE_USER;
    uint16_t i4 = PML4_INDEX(virt_addr);
    uint16_t i3 = PDPT_INDEX(virt_addr);
    uint16_t i2 = PD_INDEX(virt_addr);
    uint16_t i1 = PT_INDEX(virt_addr);

    uint64_t *pdpt = NULL;
    uint64_t *pd   = NULL;
    uint64_t *pt   = NULL;

    if (i4 >= 256) {
        return -1;
    }
    if ((pml4[i4] & PAGE_PRESENT) == 0) {
        pdpt = alloc_zeroed_page_table();
        if (pdpt == NULL) {
            return -1;
        }
        pml4[i4] = (uint64_t)(uintptr_t)pdpt | table_flags;
    } else {
        pdpt = (uint64_t *)(uintptr_t)(pml4[i4] & PAGE_FRAME_MASK);
        pml4[i4] |= PAGE_USER;
    }

    if ((pdpt[i3] & PAGE_PRESENT) == 0) {
        pd = alloc_zeroed_page_table();
        if (pd == NULL) {
            return -1;
        }
        pdpt[i3] = (uint64_t)(uintptr_t)pd | table_flags;
    } else {
        pd = (uint64_t *)(uintptr_t)(pdpt[i3] & PAGE_FRAME_MASK);

        if (pd_is_kernel(virt_addr, pd)) {
            uint64_t *cloned = alloc_zeroed_page_table();
            if (cloned == NULL) {
                return -1;
            }
            copy_page_entries(cloned, pd);
            pd = cloned;
            pdpt[i3] = (uint64_t)(uintptr_t)pd | table_flags;
        } else {
            pdpt[i3] |= PAGE_USER;
        }
    }

    if (split_huge_page(pd, i2) < 0) {
        return -1;
    }
    if ((pd[i2] & PAGE_PRESENT) == 0) {
        pt = alloc_zeroed_page_table();
        if (pt == NULL) {
            return -1;
        }
        pd[i2] = (uint64_t)(uintptr_t)pt | table_flags;
    } else {
        pt = (uint64_t *)(uintptr_t)(pd[i2] & PAGE_FRAME_MASK);
        if (pt_is_kernel(virt_addr, pd[i2])) {
            uint64_t *cloned = alloc_zeroed_page_table();
            if (cloned == NULL) {
                return -1;
            }
            copy_page_entries(cloned, pt);
            pt = cloned;
        }
        pd[i2] = (uint64_t)(uintptr_t)pt | table_flags;
    }

    uint64_t old_pte = pt[i1];

    if ((old_pte & (PAGE_PRESENT | PAGE_OWNED)) == PAGE_PRESENT) {
        uint64_t old_phys = old_pte & PAGE_FRAME_MASK;
        int can_map_identity_frame =
            virt_addr < USER_LOW_LIMIT &&
            old_phys == (virt_addr & PAGE_MASK) &&
            (phys_addr & PAGE_FRAME_MASK) == old_phys &&
            pmm_page_is_allocated(old_phys) == 1;
        int can_shadow_window =
            paging_is_user_shadow_window(virt_addr) &&
            old_phys == (virt_addr & PAGE_MASK);
        if (can_map_identity_frame == 0 &&
            can_shadow_window == 0) {
            return -1;
        }
    }

    if ((old_pte & (PAGE_PRESENT | PAGE_OWNED)) == (PAGE_PRESENT | PAGE_OWNED) &&
        (old_pte & PAGE_EXTERNAL) == 0) {
        *old_frame_out = (void *)(uintptr_t)(old_pte & PAGE_FRAME_MASK);
    }

    pt[i1] = user_pte(phys_addr, flags);
    if (kpti_sync_page(cr3, virt_addr) < 0) {
        pt[i1] = old_pte;
        *old_frame_out = NULL;
        return -1;
    }
    forget_swapped(old_pte);

    if (cr3 == read_cr3()) {
        invlpg_addr(virt_addr & PAGE_MASK);
    }
    *replaced_out = (old_pte & PAGE_PRESENT) != 0;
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

    uint64_t e3 = pdpt[PDPT_INDEX(virt_addr)];
    if ((e3 & PAGE_PS) != 0 ||
        (e3 & (PAGE_PRESENT | PAGE_USER | PAGE_RW)) !=
        (PAGE_PRESENT | PAGE_USER | PAGE_RW)) return 0;
    uint64_t *pd = (uint64_t *)(uintptr_t)(e3 & PAGE_FRAME_MASK);
    if (pd_is_kernel(virt_addr, pd)) return 0;

    uint64_t e2 = pd[PD_INDEX(virt_addr)];
    if ((e2 & PAGE_PS) != 0 ||
        (e2 & (PAGE_PRESENT | PAGE_USER | PAGE_RW)) !=
        (PAGE_PRESENT | PAGE_USER | PAGE_RW)) return 0;
    uint64_t *pt = (uint64_t *)(uintptr_t)(e2 & PAGE_FRAME_MASK);
    if (pt_is_kernel(virt_addr, e2)) return 0;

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
                pt[i1] = user_pte(phys_addr, flags);
                forget_swapped(old);
                (void)paging_fault_sync(cr3, virt_addr);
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
            if ((pte & (PAGE_PRESENT | PAGE_OWNED)) == PAGE_PRESENT) {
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
            phys_page = alloc_user_page(addr);
        }
        if (phys_page == NULL) {
            return -1;
        }

        memset(user_page_ptr((uint64_t)(uintptr_t)phys_page), 0, PAGE_SIZE_BYTES);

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

static spinlock_t g_demand_fault_lock;

volatile int g_paging_low_et_exec_ready = 0;
volatile uint64_t g_paging_et_exec_limit = PAGING_LEGACY_ET_EXEC_LIMIT;

void paging_et_exec_window_set_limit(uint64_t limit)
{
    g_paging_et_exec_limit = limit;
}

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

    int rc = 0;
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4[0] & PAGE_FRAME_MASK);
    for (uint64_t va = USER32_WINDOW_BASE; va < USER32_WINDOW_LIMIT; va += MB2) {
        const uint64_t i3 = PDPT_INDEX(va);
        const uint64_t i2 = PD_INDEX(va);
        if ((pdpt[i3] & PAGE_PRESENT) == 0) {
            continue;
        }
        uint64_t *pd = (uint64_t *)(uintptr_t)(pdpt[i3] & PAGE_FRAME_MASK);
        if (pd_is_kernel(va, pd)) {
            uint64_t *cloned = alloc_zeroed_page_table();
            if (cloned == NULL) { rc = -1; break; }
            copy_page_entries(cloned, pd);
            pd = cloned;
            pdpt[i3] = ((uint64_t)(uintptr_t)pd) | PAGE_PRESENT | PAGE_RW | PAGE_USER;
        } else {
            pdpt[i3] |= PAGE_USER;
        }

        const uint64_t pde = pd[i2];
        if ((pde & PAGE_PRESENT) == 0) {
            continue;
        }
        if ((pde & PAGE_PS) != 0 || pt_is_kernel(va, pde)) {
            pd[i2] = 0;
            continue;
        }
        uint64_t *pt = (uint64_t *)(uintptr_t)(pde & PAGE_FRAME_MASK);
        for (uint32_t j = 0; j < 512u; ++j) {
            if ((pt[j] & (PAGE_PRESENT | PAGE_OWNED)) == PAGE_PRESENT) {
                pt[j] = 0;
            }
        }
        pd[i2] |= PAGE_USER;
    }

    spinlock_unlock(&g_page_table_lock);
    irq_restore(irq);
    smp_tlb_shootdown_cr3(cr3, 0u, 0u);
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
        if ((*pte & PAGE_PRESENT) != 0) {
            spinlock_unlock(&g_demand_fault_lock);
            irq_restore(irq);
            return 0;
        }
    }

    void *phys_page = alloc_user_page(virt_addr);
    if (phys_page == NULL) {
        spinlock_unlock(&g_demand_fault_lock);
        irq_restore(irq);
        return 0;
    }
    memset(user_page_ptr((uint64_t)(uintptr_t)phys_page), 0, PAGE_SIZE_BYTES);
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

int paging_swap_in(uint64_t cr3, uint64_t va)
{
    va &= PAGE_MASK;
    if (cr3 == 0u || !is_user_virtual_address(va)) {
        return 0;
    }
    const uint64_t *seen = leaf_pte(cr3, va);
    const uint64_t entry = seen != NULL ? *seen : 0u;
    if (!pte_is_swapped(entry)) {
        return 0;
    }
    void *page = alloc_user_page(va);
    if (page == NULL) {
        return -1;
    }
    const uint64_t phys = (uint64_t)(uintptr_t)page;
    const int loaded = swap_load(swapped_slot(entry), user_page_ptr(phys));
    const uint64_t writable = (entry & (PAGE_RW | PAGE_COW)) != 0u ? PAGE_RW : 0u;

    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_page_table_lock);
    uint64_t *pte = leaf_pte(cr3, va);
    const int same = pte != NULL && *pte == entry;
    if (same && loaded == 0) {
        *pte = (entry & ~(PAGE_FRAME_MASK | PAGE_SWAPPED | PAGE_COW)) | phys | writable |
               PAGE_PRESENT | PAGE_ACCESSED;
    }
    spinlock_unlock(&g_page_table_lock);
    irq_restore(irq);
    if (same && loaded == 0) {
        swap_release(swapped_slot(entry));
        return 1;
    }
    free_page(page);
    return same ? -1 : 1;
}

static int pte_may_be_swapped_out(uint64_t pte)
{
    return (pte & (PAGE_PRESENT | PAGE_OWNED | PAGE_EXTERNAL)) == (PAGE_PRESENT | PAGE_OWNED) &&
           pmm_page_ref_get(pte & PAGE_FRAME_MASK) <= 1u;
}

static int pte_maps_cached_file(uint64_t pte)
{
    return (pte & (PAGE_PRESENT | PAGE_OWNED | PAGE_EXTERNAL)) == (PAGE_PRESENT | PAGE_OWNED) &&
           filemap_frame_is_cached(pte & PAGE_FRAME_MASK);
}

static int pte_may_be_moved(uint64_t pte)
{
    return pte_may_be_swapped_out(pte) || pte_maps_cached_file(pte) ||
           ((pte & (PAGE_PRESENT | PAGE_OWNED | PAGE_EXTERNAL)) == (PAGE_PRESENT | PAGE_OWNED) && (pte & PAGE_COW) != 0u);
}

#define SWAP_OUT_FRAMES 64u

uint64_t paging_swap_out(uint64_t cr3, uint64_t *hand, uint64_t pages, uint64_t *scan)
{
    void *frames[SWAP_OUT_FRAMES];
    uint64_t out = 0;
    int changed = 0;
    uint64_t va = *hand < USER_CODE_BASE ? USER_CODE_BASE : *hand;
    if (cr3 == kernel_image_to_phys(g_kernel_pml4)) {
        va = USER_MMAP_FIXED_LIMIT;
    }
    if (pages > SWAP_OUT_FRAMES) {
        pages = SWAP_OUT_FRAMES;
    }
    while (va < USER_MMAP_FIXED_LIMIT && out < pages && *scan != 0u) {
        --*scan;
        uint64_t *pte = leaf_pte(cr3, va);
        if (pte == NULL) {
            va = paging_unmapped_span_end(cr3, va);
            continue;
        }
        const uint64_t entry = *pte;
        if (is_user_virtual_address(va) && pte_may_be_swapped_out(entry)) {
            if ((entry & PAGE_ACCESSED) != 0u) {
                *pte = entry & ~(PAGE_ACCESSED | PAGE_INCOMPRESSIBLE);
            } else if ((entry & PAGE_INCOMPRESSIBLE) == 0u &&
                       swap_wants_frame(entry & PAGE_FRAME_MASK)) {
                const uint64_t phys = entry & PAGE_FRAME_MASK;
                const uint64_t slot = swap_store(user_page_ptr(phys), phys);
                if (slot == SWAP_NO_ROOM) {
                    break;
                }
                if (slot != SWAP_NONE) {
                    *pte = swapped_pte(entry, slot);
                    frames[out++] = (void *)(uintptr_t)phys;
                } else {
                    *pte = entry | PAGE_INCOMPRESSIBLE;
                }
            }
            changed = 1;
        } else if (is_user_virtual_address(va) && pte_maps_cached_file(entry)) {
            if ((entry & PAGE_ACCESSED) != 0u) {
                *pte = entry & ~PAGE_ACCESSED;
                changed = 1;
            } else if (swap_may_drop_file_page(va)) {
                *pte = 0u;
                frames[out++] = (void *)(uintptr_t)(entry & PAGE_FRAME_MASK);
                changed = 1;
            }
        }
        va += PAGE_SIZE_BYTES;
    }
    *hand = va < USER_MMAP_FIXED_LIMIT ? va : 0u;
    if (changed != 0) {
        smp_tlb_shootdown_cr3(cr3, 0u, 0u);
    }
    for (uint64_t i = 0; i < out; ++i) {
        swap_take_frame((uint64_t)(uintptr_t)frames[i]);
    }
    return out;
}

void paging_visit_private_pages(uint64_t space, uint64_t (*visit)(void *, uint64_t),
                                void *context)
{
    int changed = 0;
    if (space == 0u || space == kernel_image_to_phys(g_kernel_pml4)) {
        return;
    }
    for (uint64_t va = USER_CODE_BASE; va < USER_MMAP_FIXED_LIMIT;) {
        uint64_t *pte = leaf_pte(space, va);
        if (pte == NULL) {
            va = paging_unmapped_span_end(space, va);
            continue;
        }
        const uint64_t entry = *pte;
        if (is_user_virtual_address(va) && pte_may_be_moved(entry)) {
            const uint64_t phys = entry & PAGE_FRAME_MASK;
            const uint64_t target = visit(context, phys);
            if (target != 0u) {
                *pte = (entry & ~PAGE_FRAME_MASK) | target;
                changed = 1;
            }
        }
        va += PAGE_SIZE_BYTES;
    }
    if (changed != 0) {
        smp_tlb_shootdown_cr3(space, 0u, 0u);
    }
}

uint64_t paging_count_swapped_pages(uint64_t cr3)
{
    uint64_t count = 0;
    if (cr3 == 0u || cr3 == kernel_image_to_phys(g_kernel_pml4)) {
        return 0u;
    }
    for (uint64_t va = USER_CODE_BASE; va < USER_MMAP_FIXED_LIMIT;) {
        const uint64_t *pte = leaf_pte(cr3, va);
        if (pte == NULL) {
            va = paging_unmapped_span_end(cr3, va);
            continue;
        }
        count += pte_is_swapped(*pte) ? 1u : 0u;
        va += PAGE_SIZE_BYTES;
    }
    return count;
}

int paging_page_is_held(uint64_t cr3, uint64_t va)
{
    const uint64_t *pte = cr3 != 0u ? leaf_pte(cr3, va) : NULL;
    return pte != NULL ? (*pte & (PAGE_PRESENT | PAGE_SWAPPED)) != 0u
                       : paging_virt_to_phys(cr3, va) != 0u;
}

int paging_handle_swap_fault(uint64_t cr3, uint64_t fault_addr)
{
    if (cr3 == 0) return 0;

    const uint64_t virt_addr = fault_addr & PAGE_MASK;
    const int swapped = paging_swap_in(cr3, virt_addr);
    if (swapped != 0) {
        return swapped > 0 ? 1 : 0;
    }

    if (!is_user_virtual_address(virt_addr)) {
        return compat32_window_contains(virt_addr) ?
            compat32_window_fault(cr3, virt_addr) : 0;
    }

    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_demand_fault_lock);

    const uint64_t *pte = leaf_pte(cr3, virt_addr);
    if (pte != NULL && (*pte & PAGE_PRESENT) != 0) {
        spinlock_unlock(&g_demand_fault_lock);
        irq_restore(irq);
        return 0;
    }

    void *phys_page = alloc_user_page(virt_addr);
    if (phys_page != NULL) {
        memset(user_page_ptr((uint64_t)(uintptr_t)phys_page), 0, PAGE_SIZE_BYTES);
        if (paging_map_user_page(cr3, virt_addr, (uint64_t)(uintptr_t)phys_page,
                                 PAGE_RW) < 0) {
            free_page(phys_page);
            phys_page = NULL;
        }
    }

    spinlock_unlock(&g_demand_fault_lock);
    irq_restore(irq);
    return phys_page != NULL ? 1 : 0;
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
