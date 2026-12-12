#include <string.h>
#include <stddef.h>
#include <stdlib.h>
#include <math.h>
#include <assert.h>

#include "Paging_Main.h"
#include "MemoryManagement/Memory_Main.h"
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
/* The low identity map covers the 32-bit MMIO hole and every physical
 * address that holds RAM (see init_paging()); MMIO above that goes through
 * the MMIO window. It used to be a flat 64 GiB, and since process page
 * tables carry it, those 64 GiB of address space were unusable to every
 * Linux program: Wine places each 64-bit DLL "anywhere above 4 GiB" by
 * probing upwards 64 KiB at a time, and on an 8 GiB machine spent ~900,000
 * failed mmap() calls per DLL crossing 55 GiB of identity map with no RAM
 * behind it. */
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

/* Swap-out does not exist yet: swap_alloc_slot() has no caller, nothing ever
 * sets PAGE_SWAP on a PTE, and paging_swap_reclaim_one_page() returns 0 -- so
 * a track can never hold a swapped page and the table answers nothing.
 *
 * It was still being consulted on every map, every fault and every unmap, and
 * worst of all once per PTE while an address space is torn down: each of those
 * is a linear walk of all SWAP_TRACK_MAX (4096) entries, ~96 KB, twice for a
 * page that has to be inserted (a miss scans the whole table, then the insert
 * loop scans it again). Measured on QEMU that is ~10-20 us per page, i.e. about
 * half of an ELF load's map phase (1.6-2.2 s of 3.6 s loading Chromium's
 * 333 MB of PT_LOAD), the same again on every page fault, and a second full
 * scan for every page of every process being reaped. Set this when an actual
 * swap-out path lands; until then the walks are pure overhead. */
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

/*
 * Serialises structural changes to a page table: installing a PDPT/PD/PT,
 * freeing one, splitting a huge page, and writing leaf entries.
 *
 * Every demand fault ends up here, and the two fault paths that lead to it --
 * filemap_handle_fault() and the demand-zero branch of
 * paging_handle_swap_fault() -- hold different locks from each other, so they
 * were free to walk and edit the same tables at the same time. Two CPUs
 * finding the same PML4 slot empty would each allocate a PDPT and each store
 * it; the loser's table, and every mapping already installed through it, just
 * disappeared. What the process saw afterwards was memory that had quietly
 * reverted to demand-zero -- pointers reading back as NULL, structures full of
 * zeroes -- which is the shape of the corruption Chromium died of under
 * `-smp >1`.
 *
 * Taken with interrupts off, and never while holding it is anything else
 * acquired, so it cannot deadlock against the fault locks above it.
 */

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
    g_kernel_pdpt[pdpt_index] = ((uint64_t)g_kernel_pd[pdpt_index]) | PAGE_PRESENT | PAGE_RW;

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



/*
 * The page directory that maps `virt_addr` in `cr3`, read out of the live
 * tables.
 *
 * This replaces a version that indexed a per-address-space cache
 * (paging_space_t::pd_tables) with bits 30-38 of the address alone, which
 * quietly folded every PML4 slot onto one 512-entry array. That was survivable while every user mapping lived below
 * 512 GiB, and stopped being survivable when the mmap arena moved to
 * USER_MMAP_BASE (1 TiB, PML4 slot 2): an arena address resolved to the page
 * directory of an unrelated address in PML4 slot 0. munmap() in the arena then
 * walked that directory instead -- freeing the frames the executable had
 * mapped there, and finally clearing the PD entry outright, which is why 2 MiB
 * of Chromium's image would disappear and fault back in as demand-zero pages.
 * PartitionAlloc unmaps from the arena continuously, so the damage tracked how
 * far the browser got rather than anything about the addresses involved.
 */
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

/* Rewrite the PDPT entry covering `virt_addr` to point at `pd_table`, with the
 * user bit set only if the directory still has user pages under it. The
 * Addressed by virtual address rather than by a bits-30-38 index, for the
 * reason spelled out on walk_pd_table(). */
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

static int is_kernel_table(const void *table)
{
    if (table == (const void *)g_kernel_pdpt) {
        return 1;
    }
    for (uint32_t i = 0; i < MAX_PDPT_ENTRIES; ++i) {
        if (table == (const void *)g_kernel_pd[i]) {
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

/* The windows above are where a *native* process is laid out. A Linux-ABI
 * image keeps its own link addresses instead: the loader's policy for one
 * accepts anything from USER_FOREIGN_BASE up (process_spawn_user_elf_with_arg
 * / process_execve), and the static busybox behind /bin/sh is non-PIE at
 * 0x400000. fork() shares that whole window copy-on-write, and
 * process_user_buffer_is_valid() accepts pointers into it, so the COW paths
 * have to recognise it too -- without this a forked busybox died on the first
 * write to its own .data (SIGSEGV, error 0x7, PTE COW=1: the break was
 * declined because the address was not "user"), which is what stopped the
 * shell, and with it xterm, from coming up.
 *
 * Deliberately not folded into is_user_virtual_address(): the kernel
 * identity-maps physical memory over the same range, so a low address is NOT
 * user memory by virtue of its value, and the demand-zero handler must go on
 * refusing it. Only callers that then require PAGE_USER (and PAGE_COW) on the
 * leaf may use this -- resolve_fault_leaf_entry() rejects a non-user walk, and
 * the kernel never marks its own mappings COW. */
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

/* Copy the USER pages present in [start, end) from one address space to
 * another (fork).
 *
 * Every level is filtered on PAGE_USER, not just PAGE_PRESENT. A process's
 * page tables also carry the kernel's own mappings, and the kernel
 * identity-maps all physical memory (PAGING_BOOT_IDENTITY_GB at least) at low
 * virtual addresses -- squarely inside the range fork walks. Without the
 * filter this function walked into those kernel tables and copied physical
 * memory into the child until the machine ran out: a measured fork spent
 * 345 s and died with 94 MB free, and the cost tracked installed RAM rather
 * than anything about the process being forked.
 * (paging_destroy_process_space() has always applied the same filter.) */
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

/* --- Copy-on-write fork support (TODO_Chromium_LinuxABI.md bucket B) --- */

static int resolve_fault_leaf_entry(uint64_t cr3, uint64_t virt_addr,
                                    uint64_t **pml4e_out, uint64_t **pdpte_out,
                                    uint64_t **pde_out, uint64_t **entry_out);

static int cow_share_one_page(uint64_t child_cr3, uint64_t v,
                              uint64_t *parent_pte)
{
    uint64_t pte = *parent_pte;
    uint64_t phys = pte & PAGE_FRAME_MASK;

    /* Externally-owned frames (shared memory / MMIO mapped into user space)
     * have their own lifecycle - never fold them into COW, deep-copy as the
     * old path did. */
    if ((pte & PAGE_EXTERNAL) != 0u) {
        return copy_present_page(child_cr3, v, phys);
    }

    int was_writable = (pte & PAGE_RW) != 0u;
    /* A page an *earlier* fork already downgraded is read-only but still
     * writable as far as the program is concerned -- it is waiting for a
     * write to trap. Without this, the second fork of a process that has not
     * written to the page since the first one shared it on as a plain
     * read-only page, and the new child took an unrecoverable SIGSEGV the
     * moment it touched it. (Xorg forks xkbcomp twice: the first keymap
     * compiled, the second died in glibc's post-fork code.) */
    int shared_cow = (pte & PAGE_COW) != 0u;
    uint64_t child_flags = PAGE_PRESENT | PAGE_USER | (pte & PAGE_NX);
    if (was_writable || shared_cow) {
        child_flags |= PAGE_COW; /* read-only in the child until it writes */
    }

    /* Account for the extra mapping BEFORE publishing it, so a concurrent
     * free on the parent side can never drop the frame while the child
     * references it. */
    pmm_page_ref_inc(phys);

    if (paging_map_user_page(child_cr3, v, phys, child_flags) < 0) {
        /* undo the ref we just took */
        (void)pmm_page_ref_dec(phys);
        return -1;
    }

    if (was_writable) {
        /* Downgrade the parent's mapping to read-only + COW so its next
         * write also traps into paging_handle_cow_fault(). */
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
                    /* 2 MiB huge page: fall back to per-4K deep copy (rare in
                     * user space here, and splitting it for COW is not worth
                     * the complexity). */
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
                    /* PAGE_USER on the leaf too, as the eager copy does. A
                     * page table under the low identity map holds a process
                     * page only where it shadows a reserved window (Wine's
                     * 0x7FFE0000 shared data, a fixed-address ET_EXEC); its
                     * other entries are the kernel's own direct-map pages.
                     * Sharing those failed the fork -- every fork of a Wine
                     * process came back EAGAIN, so wineserver never
                     * started -- after already downgrading the parent's
                     * kernel mappings to read-only COW. */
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

    /* The parent may be running threads on other CPUs with stale writable
     * TLB entries for the pages just downgraded - flush every CPU that is on
     * the parent's address space, and wait for them. */
    smp_tlb_shootdown_cr3(parent_cr3, 0u, 0u);
    return 0;
}

/* The leaf PTE for `virt_addr`, or 0 when the walk stops short.
 *
 * For diagnostics only: a kernel-mode fault at a user address says nothing on
 * its own -- "absent" is demand paging, "present but read-only" is a write to
 * a mapping the program asked to be read-only, and the two need opposite
 * responses. The flags are the only way to tell them apart in the report. */
/* Is `virt_addr` inside one of the user address-space windows? Exposed for the
 * fault handler, which has to tell "a syscall touching a user buffer it may
 * not touch" (the process's problem) from "a wild kernel pointer" (the
 * kernel's), and must not answer the first one with a panic. */
int paging_addr_is_user(uint64_t virt_addr)
{
    return is_user_virtual_address(virt_addr);
}

/* See the header. Unlocked, like its arm64 twin: only allocated frames are
 * followed as tables, so a space torn down meanwhile reads as smaller, not
 * as a wild pointer. */
uint64_t paging_debug_cow_copies(void)
{
    return 0;   /* not counted on x86_64 */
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

/* Serialises COW breaks. Two threads of one process writing the same shared
 * page at once (a mutex word both are spinning on is the classic case) both
 * fault; without this each copied the page and installed its own copy, so
 * the second PTE store threw away every write the first thread had already
 * made to its copy -- and both dropped a reference to the old frame, which
 * could then be freed while the fork parent still mapped it. */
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
        /* Another CPU broke it while we were on our way here: nothing to do
         * but drop our stale read-only translation and retry the write. */
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        if (cr3 == read_cr3()) invlpg_addr(v);
        return 1;
    }
    if ((entry & PAGE_PRESENT) == 0 || (entry & PAGE_COW) == 0 ||
        (entry & PAGE_USER) == 0) {
        spinlock_unlock(&g_cow_fault_lock);
        irq_restore(irq);
        return 0; /* not a writable-intent COW page we downgraded */
    }

    uint64_t old_phys = entry & PAGE_FRAME_MASK;
    uint64_t keep_flags = entry & (PAGE_USER | PAGE_NX | PAGE_PWT | PAGE_PCD);

    if (pmm_page_ref_get(old_phys) <= 1u) {
        /* Sole remaining owner: just take write access back, no copy. A peer
         * CPU's stale read-only entry for the same frame is harmless: its
         * next write faults and finds the page writable. */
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
        return 0; /* OOM: let it become a fault/SIGSEGV */
    }
    memcpy(fresh, (const void *)(uintptr_t)old_phys, PAGE_SIZE_BYTES);
    *pte = (((uint64_t)(uintptr_t)fresh) & PAGE_FRAME_MASK) |
           keep_flags | PAGE_PRESENT | PAGE_RW;
    spinlock_unlock(&g_cow_fault_lock);
    irq_restore(irq);

    /* The page moved to a new frame. Every CPU running a thread of this
     * address space may still translate it to the old, shared one -- and
     * would go on reading (and, being read-only there, re-faulting on) data
     * this thread's writes no longer reach. That is how a thread came to
     * see its PI mutex word as 0 while a sibling held the lock, and glibc
     * aborted on the resulting FUTEX_UNLOCK_PI EPERM. Flush them all before
     * the old frame can be reused. */
    smp_tlb_shootdown_cr3(cr3, v, 1u);

    /* Drop this address space's reference to the old shared frame. free_page()
     * consults the refcount: it retains the frame for the other owner(s) and
     * only releases it when the last reference goes away. */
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

/* Program the PAT so the WC MMIO windows below are actually WC (see
 * Paging_Main.h). Must run on every CPU: the PAT MSR is per-CPU, and the
 * kernel page tables (including the MMIO window) are shared -- an AP that
 * never reprogrammed it would resolve the same PTE bits through the
 * power-on WT entry. */
void paging_setup_pat(void)
{
    uint64_t pat = hal_cpu_read_msr(IA32_PAT_MSR);
    bool changed = false;

    /* PAT index = (PAT bit << 2) | (PCD bit << 1) | PWT bit.
     * The WC mappings in this file set PWT=1, PCD=0, PAT=1
     * (PAGE_PWT | PAGE_PAT), which selects entry 5 -- not entry 1, as the
     * old helper assumed. With the power-on defaults (entry 1 = entry 5 =
     * 0x04, WT) the framebuffer therefore came up WRITE-THROUGH: invisible
     * under QEMU (it ignores PAT for its RAM-backed framebuffer), but on
     * real hardware every 16-byte non-temporal store in the display blit
     * became a partial-line write. */
    uint64_t entry5 = (pat >> 40) & 0xFFULL;
    if (entry5 != 0x01ULL) {
        pat = (pat & ~(0xFFULL << 40)) | (0x01ULL << 40); /* entry 5 -> WC */
        changed = true;
    }
    /* Entry 1 (PWT=1, PCD=0, PAT=0) is what this file previously declared
     * WC; nothing selects it today, but a PWT-only mapping would otherwise
     * silently fall back to the power-on WT. */
    uint64_t entry1 = (pat >> 8) & 0xFFULL;
    if (entry1 != 0x01ULL) {
        pat = (pat & ~(0xFFULL << 8)) | (0x01ULL << 8); /* entry 1 -> WC */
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

    /* PAT has already been programmed per-CPU (init_paging for the BSP,
     * ap_entry_c for every AP), so the pages can simply carry the
     * PAGE_PWT | PAGE_PAT bits. */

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
            ((uint64_t)g_mmio_pdpt) | PAGE_PRESENT | PAGE_RW;
    }
    if ((g_mmio_pdpt[pdpt_index] & PAGE_PRESENT) == 0) {
        g_mmio_pdpt[pdpt_index] = ((uint64_t)g_mmio_pd) | PAGE_PRESENT | PAGE_RW;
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

void init_paging(void)
{
    /* PAT before the first WC/UC mapping exists: BSP programming, mirrored
     * by ap_entry_c for every AP (the MSR is per-CPU). */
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
    /* Address bound, not an amount of RAM: the identity map has to cover the
     * PCI hole too, which get_total_memory_pages() deliberately does not. */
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

    g_kernel_pml4[0] = ((uint64_t)g_kernel_pdpt) | PAGE_PRESENT | PAGE_RW;
    g_kernel_pml4[PML4_INDEX(MMIO_WINDOW_BASE)] =
        ((uint64_t)g_mmio_pdpt) | PAGE_PRESENT | PAGE_RW;
    g_mmio_pdpt[PDPT_INDEX(MMIO_WINDOW_BASE)] =
        ((uint64_t)g_mmio_pd) | PAGE_PRESENT | PAGE_RW;

    for (uint64_t i = 0; i < g_kernel_identity_entries; ++i) {
        if (ensure_kernel_pdpt_entry(i) < 0) {
            break;
        }
    }

    write_cr3((uint64_t)g_kernel_pml4);
}

uint64_t paging_get_kernel_cr3(void)
{
    return (uint64_t)g_kernel_pml4;
}

uint64_t paging_get_active_cr3(void)
{
    return read_cr3();
}

/*
 * 1 if the page tables, as they stand right now, already allow the access that
 * just faulted -- in other words the fault was spurious.
 *
 * This is required on SMP, not a nicety. When one CPU makes a page present (or
 * widens its permissions), the other CPUs may still hold a stale TLB entry for
 * that address and fault on it; x86 permits that and expects the OS to notice
 * and resume. Chromium is where it shows: dozens of threads share one address
 * space and hammer the same freshly-mapped PartitionAlloc slots, so what looks
 * like a wild pointer is often a translation from a moment ago. Terminating on
 * one of these is why the browser died only under -smp >1.
 *
 * `error_code` is the #PF error code: bit0 present, bit1 write, bit2 user,
 * bit4 instruction fetch.
 */
/*
 * 1 if a user-mode write to every page of [start, start+len) would be allowed
 * by the current tables.
 *
 * Pages that are not present pass: they fault in writable through the
 * demand-zero path, so refusing them would break every write into a
 * lazily-committed buffer. Present pages must carry PAGE_RW | PAGE_USER.
 *
 * The kernel needs this because it can write through a read-only user mapping
 * without trapping, and Linux does not: read(2) into a PROT_READ page returns
 * EFAULT. Chromium checks exactly that -- base/memory/protected_memory_posix.cc
 * reads /dev/zero into memory it has just mprotect()ed read-only and CHECKs
 * that the call fails with EFAULT -- and takes the process down when it does
 * not.
 */
/*
 * Give this address space private copies of every copy-on-write page in a
 * range, before the kernel writes into it.
 *
 * User-mode writes to a COW page trap and are repaired by
 * paging_handle_cow_fault(). Kernel-mode writes do not: CR0.WP is clear here,
 * so a memcpy() into a user buffer goes straight through a read-only mapping
 * -- into the frame the parent and child are still sharing. A read(2) landing
 * in a freshly forked process's buffer would write the parent's memory too.
 *
 * So the sharing is broken up front, at the points where the kernel is about
 * to write (and at the point where it decides whether a buffer is writable at
 * all -- a COW page is writable, it just needs unsharing first, and answering
 * EFAULT there is what made Xorg unable to read back the keymap xkbcomp had
 * just compiled for it).
 *
 * Returns 0, or -1 when a page could not be unshared (no memory for the copy):
 * the caller must not write then -- nothing would stop the write from landing
 * in the shared frame.
 */
int paging_user_range_break_cow(uint64_t cr3, uint64_t start, uint64_t len)
{
    if (cr3 == 0 || len == 0) {
        return 0;
    }
    uint64_t first = start & PAGE_MASK;
    uint64_t last  = (start + len - 1ULL) & PAGE_MASK;
    if (last < first) {
        return 0; /* wrapped: not a range worth touching */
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
                    /* Only the leaf, and only its write bit. The upper levels
                     * carry a user bit this kernel installs lazily (the fault
                     * handlers repair it on the way past), so folding those in
                     * would reject writes that are perfectly legal. */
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

/* Drop this CPU's TLB entry for one page. */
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

    /* Permission bits are the AND down the walk, except NX which is the OR. */
    if ((error_code & 0x2ULL) != 0u && (path & PAGE_RW) == 0) return 0;
    if ((error_code & 0x4ULL) != 0u && (path & PAGE_USER) == 0) return 0;
    if ((error_code & 0x10ULL) != 0u && (entry & PAGE_NX) != 0) return 0;
    /* A copy-on-write page still owes the write a private copy; that is the COW
     * handler's job, not a stale translation. */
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
    /* Tell the shootdown code which address space this CPU is on, so a
     * shootdown for any other one need not wait for it. */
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
    if (cr3 == 0 || cr3 == (uint64_t)g_kernel_pml4) {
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
        write_cr3((uint64_t)g_kernel_pml4);
        smp_note_cr3((uint64_t)g_kernel_pml4);
    }

    /* The page tables below are about to be freed. Anyone still on this
     * address space has to have dropped its translations first. */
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
    if (space_copy.pdpt != NULL && space_copy.pdpt != g_kernel_pdpt) {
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

/* Resident user pages owned by `cr3`, split into private (*priv_out) and
 * shared/external (*ext_out) -- PAGE_EXTERNAL marks shared-memory frames that
 * are charged to the object, not to this address space, and copy-on-write
 * frames that another address space also maps.
 *
 * Exists so a memory report can attribute the PMM's usage per address space.
 * "free_pages=0" alone says nothing about *which* process ate the machine,
 * and this walk (same shape as paging_destroy_process_space()) is the only
 * place that knows. Diagnostic only: it takes the paging lock for its whole
 * run, so callers must not be on a hot path. */
uint64_t paging_count_user_pages(uint64_t cr3, uint64_t *priv_out,
                                 uint64_t *ext_out)
{
    uint64_t priv = 0;
    uint64_t ext = 0;
    if (cr3 == 0 || cr3 == (uint64_t)g_kernel_pml4) {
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
            if (cr3 == (uint64_t)g_kernel_pml4) {
                if (ensure_kernel_pdpt_entry(pdpt_index) < 0) {
                    return -1;
                }
                pd_table = g_kernel_pd[pdpt_index];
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
                /* Install into the live tables, addressed properly. The
                 * cache below is only meaningful for PML4 slot 0, which is
                 * what paging_destroy_process_space() walks. */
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

    /* mprotect() over a lazily-committed anonymous range (USER_MMAP arena, or
     * any not-yet-faulted user page) must not fail just because pages are not
     * resident: the protection request is advisory until the demand-zero
     * fault, which always brings the page in RW. Skip absent pages for user
     * addresses; a genuinely bogus (non-user) address still errors. */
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
        /* PAGE_COW means "writable, but shared with another address space
         * until the first write". So:
         *  - write access requested on a page that is (or may still be)
         *    shared: mark it COW and leave RW clear, so the first write traps
         *    into paging_handle_cow_fault() and gets a private copy. Setting
         *    RW directly would let two address spaces write one frame.
         *  - write access removed: drop COW as well. Keeping it made a page
         *    mprotect()ed read-only after a fork still count as writable,
         *    and the kernel unshared it and wrote through -- Chromium's
         *    protected-memory self-check (read() into a PROT_READ page must
         *    fail with EFAULT) CHECK-failed in every zygote child. */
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

    /* One shootdown for the whole changed span rather than one per page, and
     * outside the lock. A PartitionAlloc decommit mprotects megabytes at a
     * time, and a synchronous IPI round trip per 4 KiB page is enough on its
     * own to stop a browser from making progress. */
    if (shoot_end > shoot_start) {
        uint64_t pages = (shoot_end - shoot_start) / PAGE_SIZE_BYTES;
        /* Past a certain size, telling each CPU to drop everything beats
         * walking it through hundreds of individual invalidations. */
        smp_tlb_shootdown_cr3(cr3, shoot_start, pages > 64u ? 0u : pages);
    }
    return rc;
}

/* Frames a locked unmap took out of the page tables. Another CPU running the
 * same address space may still reach them through its TLB (or its cached
 * paging-structure entries) until the shootdown that follows the unlock, so
 * they are freed only after it. Freeing first handed a page straight back to
 * the allocator while a sibling thread could still write to it: Chromium's
 * heap metadata came back overwritten with pixel data, resource text and -1,
 * and PartitionAlloc crashed on the next free. */
#define PAGING_DEFERRED_FREE_MAX 128u
typedef struct {
    void    *frames[PAGING_DEFERRED_FREE_MAX];
    uint32_t count;
} paging_deferred_frees_t;

/* Returns 0 when the whole range is done, 1 when `deferred` filled up and the
 * walk stopped before `*resume_addr` (nothing at or past it was touched), and
 * -1 on error. */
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
            /* Whole 1 GiB not mapped (unmap of a lazily-reserved mmap arena
             * range that was never touched). Jump to the next 1 GiB boundary
             * instead of a million per-page no-ops. */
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

        /* Room for this page's frame and, if it empties, its table. */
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

        /* Every CPU on this address space, not just this one, and not until
         * they have actually done it -- and only then may the frames go back
         * to the allocator (see paging_deferred_frees_t). Outside the lock,
         * since the CPUs being waited on may want it themselves. */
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
    /* Most low identity mappings must remain the same physical frame in
     * every process: kernel code uses those virtual addresses as its direct
     * physical-memory pointers. The one exception is the reserved legacy
     * ET_EXEC window. Its physical frames are withheld from the allocator
     * before heap init, so no kernel object can live behind an address that a
     * fixed-address executable needs to shadow with private process pages. */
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
    /* Replacing a live translation, not filling a hole: every other CPU may
     * still hold the old one, and the frame under it is freed just below and
     * handed straight back to the allocator. A thread on another CPU then
     * keeps reading (and writing) a page that now belongs to something else --
     * which is how a fully populated GL dispatch table read back as a NULL
     * entry in one thread while the page tables said otherwise. */
    int replaced_live_mapping = (old_pte & PAGE_PRESENT) != 0;
    if ((old_pte & PAGE_PRESENT) != 0 && (old_pte & PAGE_USER) != 0) {
        if ((old_pte & PAGE_EXTERNAL) == 0) {
            /* Freed by the caller once the shootdown is done. */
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

/* 1 if every level above the leaf already exists and belongs to this address
 * space, so mapping the page is a single store into an existing table.
 * `out_pt` receives the leaf table. */
static int paging_leaf_table_ready(uint64_t cr3, uint64_t virt_addr,
                                   uint64_t **out_pt)
{
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & PAGE_FRAME_MASK);
    /* PAGE_RW as well as PAGE_USER at every level: the CPU ANDs the write bit
     * down the walk, so a leaf marked writable under a read-only directory
     * still faults -- forever, since nothing in the fast path repairs it. */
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

    /* Fast path: nothing structural to change, so the operation is one
     * aligned 64-bit store into an existing leaf table.  The table walk still
     * has to be protected by g_page_table_lock, however.  A different CPU can
     * concurrently clone a shared kernel PDPT/PD, or tear down an address
     * space, while this walk is in progress.  Without the lock this code could
     * write through a stale PT pointer after the live hierarchy had changed;
     * that corrupts an unrelated user page and typically surfaces later as a
     * NULL write from glibc/Xorg/Chromium. */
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
            /* Replacing a live mapping frees a frame: that needs the lock and
             * the shootdown, so fall through to the slow path. */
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

    /* Outside the lock: the shootdown waits for other CPUs, and one of them
     * may be waiting for this very lock to service its own fault. */
    if (rc == 0 && replaced) {
        /* The frame that was here may go straight back to the allocator, so
         * the other CPUs running this address space have to drop it before we
         * return -- but only this page, not their whole TLB. */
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
                        /* This physical window was reserved before the
                         * kernel heap was created. Do not use the identity
                         * frame as userspace backing: allocate a private page
                         * and let the leaf mapper shadow this reserved VA in
                         * this process only. */
                    } else {
                        /* Outside the dedicated legacy ET_EXEC window, the
                         * kernel's direct-map pointer must keep its identity
                         * translation. Reuse the exact frame only when it is
                         * free and can be claimed atomically. */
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

/* Demand faulting is not per-address-space serialised anywhere else, and two
 * threads of one process (llvmpipe's worker pool, say) fault on the same page
 * routinely. Without this lock both allocate a zeroed page and both map it:
 * the second map overwrites the first one's PTE, so every write the first
 * thread already made lands in a page nothing points at any more, and the
 * other CPUs keep a TLB entry for it. That is how a fully populated glvnd GL
 * dispatch table read back as a NULL entry and Doom jumped to address 0. */
static spinlock_t g_demand_fault_lock;

/* ------------------------------------------------------------------------ */
/* Linux i386 address window (OS_CONFIG_LINUX_I386_WINDOW_*, USER32_*).     */
/*                                                                          */
/* A 32-bit process can only use the low 4 GiB, all of which every address */
/* space here carries as the kernel's identity map. kernel_main withholds   */
/* the window's physical frames from the allocator at boot (so no kernel   */
/* object, page table or user page can ever be reached through an address */
/* in it) and only then marks it available; an i386 process's page tables */
/* then have the window's identity entries removed outright                */
/* (paging_prepare_compat32_window), which leaves it a hole the process    */
/* fills with private pages: its image, mmap() and stack, demand-zero on   */
/* first touch from user or kernel mode alike.                              */
/* ------------------------------------------------------------------------ */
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
            rc = -1; /* a 1 GiB identity page: never built by init_paging() */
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
                pd[i2] = 0; /* the 2 MiB identity block */
            }
            continue;
        }
        /* A page table: the kernel's own (split for an attribute change and
         * inherited through the PD copy) is simply dropped; a private one
         * keeps its user pages and loses only identity entries. */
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

    /* Reloading CR3 drops this CPU's translations (no PGE, no PCID); a
     * fresh address space is not live on any other CPU yet. */
    write_cr3(saved_cr3);
    spinlock_unlock(&g_page_table_lock);
    irq_restore(irq);
    return rc;
}

/* A fault in the window: demand-zero where the process has nothing at all,
 * which is exactly where paging_prepare_compat32_window() removed the
 * identity map (a 64-bit process still has it there, present and
 * supervisor-only, and is refused). Returns 1 handled, 0 refused, -1 for a
 * swapped-out page the generic path below brings back. */
static int compat32_window_fault(uint64_t cr3, uint64_t virt_addr)
{
    uint64_t *pml4e = NULL, *pdpte = NULL, *pde = NULL, *pte = NULL;
    /* Decide and fill under one hold of the lock: two threads faulting on
     * the same page must not both map one (see g_demand_fault_lock). */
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
                return -1; /* swapped out */
            }
            /* Present: a protection fault, the identity map of a 64-bit
             * process (not ours to replace), or a page another CPU just
             * filled -- page_fault_handler() checks for that last case
             * itself once the handlers have declined. */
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
        /* swapped out: the generic swap-in below */
    }

    uint64_t *pml4e = NULL, *pdpte = NULL, *pde = NULL, *pte = NULL;
    int leaf_res = resolve_fault_leaf_entry(cr3, virt_addr, &pml4e, &pdpte, &pde, &pte);

    if (leaf_res < 0 || pte == NULL || ((*pte & PAGE_PRESENT) == 0 && (*pte & PAGE_SWAP) == 0)) {
        uint64_t dz_irq = irq_save_disable();
        spinlock_lock(&g_demand_fault_lock);

        /* Re-walk under the lock: another CPU may have filled this page in
         * while we were on our way here, in which case there is nothing to do
         * but drop our own stale translation. */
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

    // Clear the PTE so that subsequent attempts to access this page
    // MUST go through paging_handle_swap_fault again until swap-in completes.
    // However, if we're setting it to a phys_page immediately, we can
    // directly update the PTE.
    
    // Ensure all modifications to PTE are atomic with respect to the swap state
    // AND synchronized across TLB.
    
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

    /* The page just became present: no other CPU can hold a translation that
     * is now wrong, only one that says "not present", and that costs at most a
     * spurious fault. A local invalidation is all this needs. */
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
