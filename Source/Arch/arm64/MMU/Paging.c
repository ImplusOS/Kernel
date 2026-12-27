#include "Paging.h"

#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "MemoryManagement/Memory.h"
#include "MemoryManagement/KernelImage.h"
#include "Arch/arm64/MMU/BootMMU.h"
#include "Arch/arm64/CPU/EntryData.h"
#include "Arch/arm64/CPU/Exception.h"
#include "Debug/Serial/Serial.h"
#include "Arch/arm64/SMP/SMP.h"
#include "Interfaces/HAL_CPU.h"
#include "Interfaces/MMU_Ops.h"
#include "Kernel/Config.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Memory/FileMap.h"
#include "Core/Memory/Swap.h"

#define ARM64_DESC_VALID            (1ULL << 0)
#define ARM64_DESC_TABLE_OR_PAGE    (1ULL << 1)
#define ARM64_DESC_AF               (1ULL << 10)
#define ARM64_DESC_NG               (1ULL << 11)
#define ARM64_DESC_SH_INNER         (3ULL << 8)
#define ARM64_DESC_AP_EL1_RW        (0ULL << 6)
#define ARM64_DESC_AP_EL0_RW        (1ULL << 6)
#define ARM64_DESC_AP_EL1_RO        (2ULL << 6)
#define ARM64_DESC_AP_EL0_RO        (3ULL << 6)
#define ARM64_DESC_ATTRIDX_DEVICE   (0ULL << 2)
#define ARM64_DESC_ATTRIDX_NORMAL   (1ULL << 2)
#define ARM64_DESC_ATTRIDX_NORMAL_NC (2ULL << 2)
#define ARM64_DESC_PXN              (1ULL << 53)
#define ARM64_DESC_UXN              (1ULL << 54)
#define ARM64_DESC_EXTERNAL         (1ULL << 55)

#define ARM64_DESC_COW              (1ULL << 56)
#define ARM64_DESC_ADDR_MASK        0x0000FFFFFFFFF000ULL

#define ARM64_DESC_OWNED            (1ULL << 57)

#define ARM64_PTE_SHADOW_RESERVED   (1ULL << 58)

#define ARM64_PTE_SHADOW_NOACCESS   (ARM64_PTE_SHADOW_RESERVED | (1ULL << 57))

#define ARM64_PTE_SWAPPED           (1ULL << 59)
#define ARM64_PTE_INCOMPRESSIBLE    (1ULL << 60)

static inline int pte_is_swapped(uint64_t d)
{
    return (d & (ARM64_DESC_VALID | ARM64_PTE_SWAPPED)) == ARM64_PTE_SWAPPED;
}

static inline uint64_t swapped_slot(uint64_t d)
{
    return (d & ARM64_DESC_ADDR_MASK) >> 12;
}

static inline uint64_t swapped_pte(uint64_t d, uint64_t slot)
{
    return (d & ~(ARM64_DESC_ADDR_MASK | ARM64_DESC_VALID)) | ARM64_PTE_SWAPPED |
           ((slot << 12) & ARM64_DESC_ADDR_MASK);
}

static inline int pte_replace(uint64_t *pte, uint64_t from, uint64_t to)
{
    return __atomic_compare_exchange_n(pte, &from, to, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static void forget_swapped(uint64_t d)
{
    if (pte_is_swapped(d)) {
        swap_release(swapped_slot(d));
    }
}

static inline int pte_is_shadow_reserved(uint64_t d)
{
    return d == ARM64_PTE_SHADOW_RESERVED || d == ARM64_PTE_SHADOW_NOACCESS;
}

#define ARM64_L0_SHIFT              39U
#define ARM64_L1_SHIFT              30U
#define ARM64_L2_SHIFT              21U
#define ARM64_L3_SHIFT              12U
#define ARM64_INDEX_MASK            0x1FFULL
#define ARM64_TABLE_ENTRIES         512U
#define ARM64_L1_BLOCK_SIZE         (1ULL << ARM64_L1_SHIFT)
#define ARM64_L2_BLOCK_SIZE         (1ULL << ARM64_L2_SHIFT)

#define ARM64_USER_L1_FIRST         256U
#define ARM64_USER_L1_LIMIT         512U
_Static_assert(((uint64_t)ARM64_USER_L1_FIRST << ARM64_L1_SHIFT) == USER_CODE_BASE,
               "ARM64_USER_L1_FIRST must start at USER_CODE_BASE");
_Static_assert(((uint64_t)ARM64_USER_L1_LIMIT << ARM64_L1_SHIFT) == USER_DISPLAY_FB_LIMIT,
               "ARM64_USER_L1_LIMIT must end at USER_DISPLAY_FB_LIMIT");

typedef struct {
    uint8_t used;
    uint64_t ttbr0;
    uint64_t *l0;
    uint64_t *l1;
} arm64_space_t;

static uint64_t g_kernel_l0[ARM64_TABLE_ENTRIES] __attribute__((aligned(4096)));
static uint64_t g_kernel_l1[ARM64_TABLE_ENTRIES] __attribute__((aligned(4096)));
static uint64_t g_kernel_ttbr = 0;
static uint64_t g_kernel_ttbr1 = 0;

extern uint64_t arm64_boot_high_l0[3u * ARM64_TABLE_ENTRIES];
extern uint64_t arm64_boot_identity_l0[ARM64_TABLE_ENTRIES];
extern char _data_start[];
extern char _kernel_start[];

uint32_t g_kpti_on;
static spinlock_t g_kpti_lock;
static arm64_space_t g_spaces_static[OS_CONFIG_PROCESS_MAX_COUNT];
static spinlock_t g_space_lock;
static spinlock_t g_demand_fault_lock;

static uint64_t g_mmu_mair;
static uint64_t g_mmu_tcr;
static uint64_t g_mmu_sctlr;

static volatile uint64_t g_cpu_ttbr0[OS_CONFIG_SMP_MAX_CPUS];

static inline void write_ttbr0(uint64_t value)
{
    __asm__ volatile("dsb ishst\n"
                     "msr TTBR0_EL1, %0\n"
                     "isb\n"
                     "tlbi vmalle1\n"
                     "dsb nsh\n"
                     "isb" :: "r"(value) : "memory");
    uint32_t cpu = smp_get_current_cpu_id();
    if (cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS) {
        __atomic_store_n(&g_cpu_ttbr0[cpu], value, __ATOMIC_RELEASE);
        syscall_note_address_space(cpu, value);
    }
}

int paging_space_active_on_any_cpu(uint64_t address_space)
{
    if (address_space == 0u) {
        return 0;
    }
    for (uint32_t cpu = 0; cpu < (uint32_t)OS_CONFIG_SMP_MAX_CPUS; ++cpu) {
        if (__atomic_load_n(&g_cpu_ttbr0[cpu], __ATOMIC_ACQUIRE) == address_space) {
            return 1;
        }
    }
    return 0;
}

static inline void write_ttbr1(uint64_t value)
{
    __asm__ volatile("msr TTBR1_EL1, %0; dsb ish; isb" :: "r"(value) : "memory");
}

static inline void write_tcr(uint64_t value)
{
    __asm__ volatile("msr TCR_EL1, %0" :: "r"(value) : "memory");
}

static inline void write_mair(uint64_t value)
{
    __asm__ volatile("msr MAIR_EL1, %0" :: "r"(value) : "memory");
}

static inline uint64_t read_sctlr(void)
{
    uint64_t value;
    __asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(value));
    return value;
}

static inline void write_sctlr(uint64_t value)
{
    __asm__ volatile("msr SCTLR_EL1, %0; isb" :: "r"(value) : "memory");
}

#define SCTLR_SPAN (1ULL << 23)

static int cpu_has_pan(void)
{
    uint64_t features;
    __asm__ volatile("mrs %0, id_aa64mmfr1_el1" : "=r"(features));
    return ((features >> 20) & 0xFu) != 0u;
}

static inline uint64_t level_index(uint64_t va, unsigned shift)
{
    return (va >> shift) & ARM64_INDEX_MASK;
}

static inline int desc_is_valid(uint64_t desc)
{
    return (desc & ARM64_DESC_VALID) != 0;
}

static inline int shadow_desc_is_process(uint64_t desc, uint64_t va)
{
    (void)va;
    return (desc & (ARM64_DESC_VALID | ARM64_DESC_OWNED)) ==
           (ARM64_DESC_VALID | ARM64_DESC_OWNED);
}

static inline int desc_is_table(uint64_t desc, unsigned level)
{
    if (!desc_is_valid(desc)) {
        return 0;
    }
    if (level == 3) {
        return 0;
    }
    return (desc & ARM64_DESC_TABLE_OR_PAGE) != 0;
}

static inline uint64_t *desc_to_table(uint64_t desc)
{
    return (uint64_t *)(uintptr_t)(desc & ARM64_DESC_ADDR_MASK);
}

static inline uint64_t table_desc(uint64_t table)
{
    return (table & ARM64_DESC_ADDR_MASK) | ARM64_DESC_VALID | ARM64_DESC_TABLE_OR_PAGE;
}

static inline uint64_t block_or_page_desc(uint64_t phys, uint64_t flags, int user)
{
    uint64_t ap = ARM64_DESC_AP_EL1_RW;
    uint64_t xn = ARM64_DESC_PXN | ARM64_DESC_UXN;

    if ((flags & PAGE_RW) == 0) {
        ap = user ? ARM64_DESC_AP_EL0_RO : ARM64_DESC_AP_EL1_RO;
    } else if (user) {
        ap = ARM64_DESC_AP_EL0_RW;
    }

    if ((flags & PAGE_NX) == 0) {
        xn &= ~ARM64_DESC_UXN;
        if (!user) {
            xn &= ~ARM64_DESC_PXN;
        }
    }
    if (user) {
        xn |= ARM64_DESC_PXN;
    }

    uint64_t attr = (flags & PAGE_PCD) ? ARM64_DESC_ATTRIDX_DEVICE
                                       : ((flags & PAGE_PWT) ?
                                          ARM64_DESC_ATTRIDX_NORMAL_NC :
                                          ARM64_DESC_ATTRIDX_NORMAL);
    uint64_t sh = (flags & PAGE_PCD) ? 0 : ARM64_DESC_SH_INNER;

    return (phys & ARM64_DESC_ADDR_MASK) |
           ARM64_DESC_VALID |
           ARM64_DESC_TABLE_OR_PAGE |
           ARM64_DESC_AF |
           ARM64_DESC_NG |
           sh |
           ap |
           attr |
           xn |
           ((flags & PAGE_EXTERNAL) ? ARM64_DESC_EXTERNAL : 0u);
}

static inline uint64_t kernel_block_desc(uint64_t phys, int device)
{
    return (phys & ARM64_DESC_ADDR_MASK & ~(ARM64_L1_BLOCK_SIZE - 1ULL)) |
           ARM64_DESC_VALID |
           ARM64_DESC_AF |
           ARM64_DESC_NG |
           ARM64_DESC_SH_INNER |
           ARM64_DESC_AP_EL1_RW |
           (device ? ARM64_DESC_ATTRIDX_DEVICE : ARM64_DESC_ATTRIDX_NORMAL) |
           ARM64_DESC_PXN |
           ARM64_DESC_UXN;
}

static uint64_t *alloc_zeroed_table(void)
{
    uint64_t *table = (uint64_t *)alloc_page();
    if (table == NULL) {
        return NULL;
    }
    memset(table, 0, PAGE_SIZE);
    return table;
}

static uint64_t *ensure_l1_table(uint64_t *l0, uint64_t l0_index)
{
    uint64_t desc = l0[l0_index];
    if (desc_is_table(desc, 0)) {
        return desc_to_table(desc);
    }

    uint64_t *l1 = alloc_zeroed_table();
    if (l1 == NULL) {
        return NULL;
    }

    l0[l0_index] = table_desc((uint64_t)(uintptr_t)l1);
    return l1;
}

static arm64_space_t *find_space(uint64_t ttbr0)
{
    for (uint32_t i = 0; i < OS_CONFIG_PROCESS_MAX_COUNT; ++i) {
        if (g_spaces_static[i].used && g_spaces_static[i].ttbr0 == ttbr0) {
            return &g_spaces_static[i];
        }
    }
    return NULL;
}

static arm64_space_t *find_free_space(void)
{
    for (uint32_t i = 0; i < OS_CONFIG_PROCESS_MAX_COUNT; ++i) {
        if (!g_spaces_static[i].used) {
            return &g_spaces_static[i];
        }
    }
    return NULL;
}

static uint64_t *ensure_l2_table(uint64_t *l1, uint64_t l1_index)
{
    uint64_t desc = l1[l1_index];
    if (desc_is_table(desc, 1)) {
        return desc_to_table(desc);
    }

    uint64_t *l2 = alloc_zeroed_table();
    if (l2 == NULL) {
        return NULL;
    }

    l1[l1_index] = table_desc((uint64_t)(uintptr_t)l2);
    return l2;
}

static uint64_t *ensure_l2_table_preserve_block(uint64_t *l1, uint64_t l1_index)
{
    uint64_t desc = l1[l1_index];
    if (desc_is_table(desc, 1)) {
        return desc_to_table(desc);
    }

    uint64_t *l2 = alloc_zeroed_table();
    if (l2 == NULL) {
        return NULL;
    }

    if (desc_is_valid(desc)) {
        uint64_t block_base = desc & ARM64_DESC_ADDR_MASK & ~(ARM64_L1_BLOCK_SIZE - 1ULL);
        uint64_t attrs = desc & ~ARM64_DESC_ADDR_MASK;
        for (uint32_t i = 0; i < ARM64_TABLE_ENTRIES; ++i) {
            uint64_t phys = block_base + ((uint64_t)i * ARM64_L2_BLOCK_SIZE);
            l2[i] = (phys & ~(ARM64_L2_BLOCK_SIZE - 1ULL)) | attrs;
        }
    }

    l1[l1_index] = table_desc((uint64_t)(uintptr_t)l2);
    return l2;
}

static uint64_t *ensure_l3_table(uint64_t *l2, uint64_t l2_index)
{
    uint64_t desc = l2[l2_index];
    if (desc_is_table(desc, 2)) {
        return desc_to_table(desc);
    }

    uint64_t *l3 = alloc_zeroed_table();
    if (l3 == NULL) {
        return NULL;
    }

    l2[l2_index] = table_desc((uint64_t)(uintptr_t)l3);
    return l3;
}

static uint64_t *ensure_l3_table_preserve_block(uint64_t *l2, uint64_t l2_index)
{
    uint64_t desc = l2[l2_index];
    if (desc_is_table(desc, 2)) {
        return desc_to_table(desc);
    }

    uint64_t *l3 = alloc_zeroed_table();
    if (l3 == NULL) {
        return NULL;
    }

    if (desc_is_valid(desc)) {
        uint64_t block_base = desc & ARM64_DESC_ADDR_MASK & ~(ARM64_L2_BLOCK_SIZE - 1ULL);
        uint64_t attrs = desc & ~ARM64_DESC_ADDR_MASK;
        for (uint32_t i = 0; i < ARM64_TABLE_ENTRIES; ++i) {
            uint64_t phys = block_base + ((uint64_t)i * PAGE_SIZE);
            l3[i] = (phys & ARM64_DESC_ADDR_MASK) | attrs | ARM64_DESC_TABLE_OR_PAGE;
        }
    }

    l2[l2_index] = table_desc((uint64_t)(uintptr_t)l3);
    return l3;
}

static uint64_t *walk_l3_preserve_blocks(uint64_t ttbr0, uint64_t va, int create)
{
    uint64_t *l0 = (uint64_t *)(uintptr_t)(ttbr0 & PAGE_MASK);
    if (l0 == NULL) {
        return NULL;
    }

    uint64_t l0_index = level_index(va, ARM64_L0_SHIFT);
    uint64_t l1_index = level_index(va, ARM64_L1_SHIFT);
    uint64_t l2_index = level_index(va, ARM64_L2_SHIFT);
    uint64_t l3_index = level_index(va, ARM64_L3_SHIFT);

    uint64_t *l1 = create ? ensure_l1_table(l0, l0_index) : NULL;
    if (!create) {
        if (!desc_is_table(l0[l0_index], 0)) {
            return NULL;
        }
        l1 = desc_to_table(l0[l0_index]);
    }
    if (l1 == NULL) {
        return NULL;
    }

    uint64_t *l2 = create ? ensure_l2_table_preserve_block(l1, l1_index) : NULL;
    if (!create) {
        if (!desc_is_table(l1[l1_index], 1)) {
            return NULL;
        }
        l2 = desc_to_table(l1[l1_index]);
    }
    if (l2 == NULL) {
        return NULL;
    }

    uint64_t *l3 = create ? ensure_l3_table_preserve_block(l2, l2_index) : NULL;
    if (!create) {
        if (!desc_is_table(l2[l2_index], 2)) {
            return NULL;
        }
        l3 = desc_to_table(l2[l2_index]);
    }
    if (l3 == NULL) {
        return NULL;
    }

    return &l3[l3_index];
}

static uint64_t *walk_l3(uint64_t ttbr0, uint64_t va, int create)
{
    uint64_t *l0 = (uint64_t *)(uintptr_t)(ttbr0 & PAGE_MASK);
    if (l0 == NULL) {
        return NULL;
    }

    uint64_t l0_index = level_index(va, ARM64_L0_SHIFT);
    uint64_t l1_index = level_index(va, ARM64_L1_SHIFT);
    uint64_t l2_index = level_index(va, ARM64_L2_SHIFT);
    uint64_t l3_index = level_index(va, ARM64_L3_SHIFT);

    uint64_t *l1 = create ? ensure_l1_table(l0, l0_index) : NULL;
    if (!create) {
        if (!desc_is_table(l0[l0_index], 0)) {
            return NULL;
        }
        l1 = desc_to_table(l0[l0_index]);
    }
    if (l1 == NULL) {
        return NULL;
    }

    uint64_t *l2 = create ? ensure_l2_table(l1, l1_index) : NULL;
    if (!create) {
        if (!desc_is_table(l1[l1_index], 1)) {
            return NULL;
        }
        l2 = desc_to_table(l1[l1_index]);
    }
    if (l2 == NULL) {
        return NULL;
    }

    uint64_t *l3 = create ? ensure_l3_table(l2, l2_index) : NULL;
    if (!create) {
        if (!desc_is_table(l2[l2_index], 2)) {
            return NULL;
        }
        l3 = desc_to_table(l2[l2_index]);
    }
    if (l3 == NULL) {
        return NULL;
    }

    return &l3[l3_index];
}

static void free_l1_subtree(uint64_t *l1, uint32_t first, uint32_t limit)
{
    for (uint32_t i = first; i < limit; ++i) {
        uint64_t l1_desc = l1[i];
        if (!desc_is_table(l1_desc, 1)) {
            continue;
        }

        uint64_t *l2 = desc_to_table(l1_desc);
        for (uint32_t j = 0; j < ARM64_TABLE_ENTRIES; ++j) {
            uint64_t l2_desc = l2[j];
            if (!desc_is_table(l2_desc, 2)) {
                continue;
            }
            uint64_t *l3 = desc_to_table(l2_desc);
            for (uint32_t k = 0; k < ARM64_TABLE_ENTRIES; ++k) {
                if (desc_is_valid(l3[k]) &&
                    (l3[k] & ARM64_DESC_EXTERNAL) == 0u) {
                    free_page((void *)(uintptr_t)
                              (l3[k] & ARM64_DESC_ADDR_MASK));
                }
                forget_swapped(l3[k]);
            }
            free_page(l3);
        }
        free_page(l2);
        l1[i] = 0;
    }
}

static int kpti_sync_page(uint64_t address_space, uint64_t virt_addr)
{
    if (g_kpti_on == 0u || address_space == 0u || address_space == g_kernel_ttbr) {
        return 0;
    }
    const uint64_t *l0 = (const uint64_t *)(uintptr_t)(address_space & PAGE_MASK);
    uint64_t *user_l0 = (uint64_t *)(uintptr_t)((address_space & PAGE_MASK) + PAGE_SIZE);
    const uint64_t i0 = level_index(virt_addr, ARM64_L0_SHIFT);
    const uint64_t i1 = level_index(virt_addr, ARM64_L1_SHIFT);

    int rc = 0;
    uint64_t *slot;
    uint64_t desc;
    const uint64_t irq_flags = hal_cpu_save_interrupts();
    spinlock_lock(&g_kpti_lock);
    if (i0 != 0u) {
        slot = &user_l0[i0];
        desc = l0[i0] == g_kernel_l0[i0] ? 0u : l0[i0];
    } else if (i1 >= ARM64_USER_L1_FIRST) {
        slot = &desc_to_table(user_l0[0])[i1];
        desc = desc_to_table(l0[0])[i1];
    } else {
        const uint64_t *pte = walk_l3(address_space, virt_addr, 0);
        desc = pte != NULL ? *pte : 0u;
        const uint64_t ap = desc & (3ULL << 6);
        if (!desc_is_valid(desc) ||
            (ap != ARM64_DESC_AP_EL0_RW && ap != ARM64_DESC_AP_EL0_RO)) {
            desc = 0;
        }
        slot = &desc_to_table(user_l0[0])[i1];
        for (unsigned level = 1; level < 3u; ++level) {
            if (!desc_is_valid(*slot)) {
                if (desc == 0u) {
                    goto out;
                }
                uint64_t *table = alloc_zeroed_table();
                if (table == NULL) {
                    rc = -1;
                    goto out;
                }
                __asm__ volatile("dsb ishst" ::: "memory");
                *slot = table_desc((uint64_t)(uintptr_t)table);
            }
            slot = &desc_to_table(*slot)[level_index(virt_addr, level == 1u ? ARM64_L2_SHIFT
                                                                            : ARM64_L3_SHIFT)];
        }
    }
    if (*slot != desc) {
        *slot = desc;
        rc = desc_is_valid(desc) ? 1 : 0;
    }
out:
    __asm__ volatile("dsb ishst; isb" ::: "memory");
    spinlock_unlock(&g_kpti_lock);
    hal_cpu_restore_interrupts(irq_flags);
    return rc;
}

int paging_fault_sync(uint64_t address_space, uint64_t virt_addr)
{
    return kpti_sync_page(address_space, virt_addr);
}

static int cpu_needs_kpti(void)
{
#if OS_CONFIG_KPTI == 0
    return 0;
#elif OS_CONFIG_KPTI >= 2
    return 1;
#else
    uint64_t pfr0, midr;
    __asm__ volatile("mrs %0, ID_AA64PFR0_EL1" : "=r"(pfr0));
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
    if ((pfr0 >> 60) != 0u) {
        return 0;
    }
    if (((midr >> 24) & 0xFFu) == 0x41u) {
        switch ((midr >> 4) & 0xFFFu) {
        case 0xD03:
        case 0xD04:
        case 0xD05:
        case 0xD07:
        case 0xD08:
        case 0xD09:
            return 0;
        default:
            break;
        }
    }
    return 1;
#endif
}

static int kpti_expose_image_page(uint64_t va)
{
    uint64_t *table = arm64_boot_high_l0 + ARM64_TABLE_ENTRIES;
    static const unsigned shifts[3] = { ARM64_L0_SHIFT, ARM64_L1_SHIFT, ARM64_L2_SHIFT };
    for (unsigned level = 0; level < 3u; ++level) {
        uint64_t *slot = &table[level_index(va, shifts[level])];
        if (!desc_is_valid(*slot)) {
            uint64_t *next = alloc_zeroed_table();
            if (next == NULL) {
                return -1;
            }
            *slot = table_desc((uint64_t)(uintptr_t)next);
        }
        table = desc_to_table(*slot);
    }
    const int text = va < (uint64_t)(uintptr_t)_entry_text_end;
    table[level_index(va, ARM64_L3_SHIFT)] = block_or_page_desc(
        kernel_image_to_phys((const void *)(uintptr_t)va),
        text ? 0u : (PAGE_RW | PAGE_NX), 0) | ARM64_DESC_UXN;
    return 0;
}

static void kpti_init(void)
{
    spinlock_init(&g_kpti_lock);
    if (!cpu_needs_kpti()) {
        return;
    }
    int rc = 0;
    for (uint64_t va = (uint64_t)(uintptr_t)_entry_text_start;
         rc == 0 && va < (uint64_t)(uintptr_t)_entry_text_end; va += PAGE_SIZE) {
        rc = kpti_expose_image_page(va);
    }
    for (uint64_t va = (uint64_t)(uintptr_t)_entry_data_start;
         rc == 0 && va < (uint64_t)(uintptr_t)_entry_data_end; va += PAGE_SIZE) {
        rc = kpti_expose_image_page(va);
    }
    if (rc != 0) {
        serial_write_string("[OS] [KPTI] no memory for the user-half tables; off\n");
        return;
    }
    g_kpti_on = 1u;
}

void init_paging(void)
{
    memset(g_kernel_l0, 0, sizeof(g_kernel_l0));
    memset(g_kernel_l1, 0, sizeof(g_kernel_l1));
    memset(g_spaces_static, 0, sizeof(g_spaces_static));
    spinlock_init(&g_space_lock);
    spinlock_init(&g_demand_fault_lock);

    for (uint64_t i = 0; i < ARM64_TABLE_ENTRIES; ++i) {
        g_kernel_l1[i] = kernel_block_desc(i * ARM64_L1_BLOCK_SIZE, i == 0 ? 1 : 0);
    }

    g_kernel_l0[0] = table_desc(kernel_image_to_phys(g_kernel_l1));
    g_kernel_ttbr = kernel_image_to_phys(g_kernel_l0);

    g_mmu_mair = ARM64_BOOT_MAIR;
    g_mmu_tcr = ARM64_BOOT_TCR;
    if (cpu_has_pan() && OS_CONFIG_USER_GUARD != 0) {
        write_sctlr(read_sctlr() & ~SCTLR_SPAN);
        user_guard_enable();
    }
    g_mmu_sctlr = read_sctlr();
    g_kernel_ttbr1 = kernel_image_to_phys(arm64_boot_high_l0);
    arm64_boot_high_l0[0] = g_kernel_l0[0];

    __asm__ volatile("dsb ish\n"
                     "msr ttbr0_el1, %0\n"
                     "isb\n"
                     "tlbi vmalle1\n"
                     "dsb ish\n"
                     "isb\n"
                     :
                     : "r"(g_kernel_ttbr)
                     : "memory");

    kpti_init();
    arm64_exception_init();

    if (paging_map_kernel_range(kernel_image_phys_base(),
                                (uint64_t)(_data_start - _kernel_start),
                                PAGE_NX) < 0) {
        serial_write_string("[OS] [W^X] identity alias of the kernel text stays writable\n");
    }
    serial_write_string("[OS] [W^X] kernel text RX, constants RO, everything else NX\n");
    serial_write_string(g_kpti_on != 0u ? "[OS] [KPTI] on\n"
                                        : "[OS] [KPTI] off (this CPU does not need it)\n");
}

#define ARM64_HIGH_MMIO_BASE   0x0000004000000000ULL

static void *map_mmio_with_flags(uint64_t phys_addr, uint64_t flags)
{
    const uint64_t mmio_window_size = 1024ULL * 1024ULL;
    uint64_t base = phys_addr & ~(PAGE_SIZE - 1ULL);
    if (phys_addr >= ARM64_HIGH_MMIO_BASE) {
        flags |= PAGE_PCD;
    } else if (phys_addr >= ARM64_L1_BLOCK_SIZE && (flags & (PAGE_PCD | PAGE_PWT)) == 0u) {
        return (void *)(uintptr_t)phys_addr;
    }
    if (paging_map_kernel_range(base, mmio_window_size, flags) < 0) {
        return NULL;
    }
    if (phys_addr >= ARM64_HIGH_MMIO_BASE) {
        return (void *)(uintptr_t)(ARM64_KERNEL_ALIAS | phys_addr);
    }
    return (void *)(uintptr_t)phys_addr;
}

void *map_mmio_virt(uint64_t phys_addr)
{
    return map_mmio_with_flags(phys_addr, PAGE_RW | PAGE_NX);
}

void *map_mmio_wc_virt(uint64_t phys_addr)
{
    return map_mmio_with_flags(phys_addr, PAGE_RW | PAGE_NX | PAGE_PWT);
}

void paging_get_secondary_config(uint64_t *ttbr0, uint64_t *ttbr1,
                                 uint64_t *tcr, uint64_t *mair, uint64_t *sctlr)
{
    *ttbr0 = kernel_image_to_phys(arm64_boot_identity_l0);
    *ttbr1 = g_kernel_ttbr1;
    *tcr = g_mmu_tcr;
    *mair = g_mmu_mair;
    *sctlr = g_mmu_sctlr;
}

uint64_t paging_get_kernel_cr3(void)
{
    return g_kernel_ttbr;
}

uint64_t paging_get_active_cr3(void)
{
    return hal_cpu_read_cr(3);
}

void paging_switch_cr3(uint64_t address_space)
{
    if (address_space == 0) {
        return;
    }
    write_ttbr0(address_space);
}

volatile uint64_t g_paging_uwin_low_base;
volatile int g_paging_uwin_exe_window;
volatile uint64_t g_paging_uwin_hole_base;
volatile uint64_t g_paging_uwin_hole_limit;

void paging_uwin_hole_window_set(uint64_t base, uint64_t limit)
{
    if (limit <= base) {
        base = limit = 0u;
    }

    g_paging_uwin_hole_limit = 0u;
    g_paging_uwin_hole_base = base;
    g_paging_uwin_hole_limit = limit;
}

void paging_uwin_exe_window_set(int enabled)
{
    g_paging_uwin_exe_window = enabled ? 1 : 0;
}

volatile uint64_t g_paging_uwin_4g_limit;

void paging_uwin_4g_window_set(uint64_t limit)
{
    g_paging_uwin_4g_limit = limit;
}

volatile uint64_t g_paging_uwin_high_base;
volatile uint64_t g_paging_uwin_high_limit;

void paging_uwin_high_window_set(uint64_t base, uint64_t limit)
{
    g_paging_uwin_high_limit = 0u;
    g_paging_uwin_high_base = base;
    g_paging_uwin_high_limit = limit;
}

void paging_uwin_low_window_set(uint64_t base)
{
    g_paging_uwin_low_base = base;
}

static int va_in_user_window(uint64_t va)
{

    return (va >= USER_CODE_BASE && va < USER_DISPLAY_FB_LIMIT) ||
           (va >= USER_MMAP_BASE && va < USER_MMAP_FIXED_LIMIT);
}

int paging_user_fixed_range_allowed(uint64_t addr, uint64_t len)
{
    if (len == 0u) {
        return 1;
    }
    uint64_t end = addr + len;
    if (end < addr) {
        return 0;
    }
    uint64_t first = addr & PAGE_MASK;
    uint64_t last = (end - 1u) & PAGE_MASK;

    if (va_in_user_window(first) && va_in_user_window(last) &&
        (first >= 0x0000010000000000ULL) == (last >= 0x0000010000000000ULL)) {
        return 1;
    }
    for (uint64_t va = first;; va += PAGE_SIZE) {
        if (!va_in_user_window(va) && !paging_is_user_shadow_window(va)) {
            return 0;
        }
        if (va == last) {
            break;
        }
    }
    return 1;
}

static uint64_t *kernel_identity_l2(uint64_t i1);

static void free_l0(uint64_t *l0)
{
    if (g_kpti_on != 0u) {
        free_contiguous_pages(l0, 2u);
    } else {
        free_page(l0);
    }
}

uint64_t paging_create_process_space(void)
{
    const int isolated = g_kpti_on != 0u;
    uint64_t *l0 = isolated ? (uint64_t *)alloc_contiguous_pages(2u, 1u)
                            : (uint64_t *)alloc_page();
    uint64_t *l1 = alloc_zeroed_table();
    uint64_t *user_l1 = isolated ? alloc_zeroed_table() : NULL;
    arm64_space_t *space = NULL;

    if (l0 != NULL && l1 != NULL && (!isolated || user_l1 != NULL)) {
        if (isolated) {
            memset(l0 + ARM64_TABLE_ENTRIES, 0, PAGE_SIZE);
            l0[ARM64_TABLE_ENTRIES] = table_desc((uint64_t)(uintptr_t)user_l1);
        }

        const uint64_t irq_flags = hal_cpu_save_interrupts();
        spinlock_lock(&g_space_lock);
        space = find_free_space();
        if (space != NULL) {
            memcpy(l0, g_kernel_l0, sizeof(g_kernel_l0));
            memcpy(l1, g_kernel_l1, sizeof(g_kernel_l1));
            for (uint64_t i = ARM64_USER_L1_FIRST; i < ARM64_USER_L1_LIMIT; ++i) {
                l1[i] = 0;
            }
            l0[0] = table_desc((uint64_t)(uintptr_t)l1);
            space->used = 1;
            space->l0 = l0;
            space->l1 = l1;
            space->ttbr0 = (uint64_t)(uintptr_t)l0;
        }
        spinlock_unlock(&g_space_lock);
        hal_cpu_restore_interrupts(irq_flags);
    }

    if (space == NULL) {
        if (l0 != NULL) free_l0(l0);
        if (l1 != NULL) free_page(l1);
        if (user_l1 != NULL) free_page(user_l1);
        return 0;
    }
    return (uint64_t)(uintptr_t)l0;
}

void paging_destroy_process_space(uint64_t address_space)
{
    if (address_space == 0 || address_space == g_kernel_ttbr) {
        return;
    }
    swap_wait_for_space(address_space);

    uint64_t irq_flags = hal_cpu_save_interrupts();

    arm64_space_t dying_copy;
    arm64_space_t *space = NULL;
    spinlock_lock(&g_space_lock);
    arm64_space_t *slot = find_space(address_space);
    if (slot != NULL) {
        dying_copy = *slot;
        memset(slot, 0, sizeof(*slot));
        space = &dying_copy;
    }
    spinlock_unlock(&g_space_lock);
    hal_cpu_restore_interrupts(irq_flags);

    if (space == NULL) {
        return;
    }

    if (paging_get_active_cr3() == address_space) {
        write_ttbr0(g_kernel_ttbr);
    }

    if (space->l1 != NULL) {
        free_l1_subtree(space->l1, ARM64_USER_L1_FIRST, ARM64_USER_L1_LIMIT);

        for (uint32_t i = 0; i < ARM64_USER_L1_FIRST; ++i) {
            uint64_t d1 = space->l1[i];
            if (d1 == g_kernel_l1[i] || !desc_is_table(d1, 1)) {
                continue;
            }
            uint64_t *l2 = desc_to_table(d1);

            const uint64_t *k2 = kernel_identity_l2(i);
            for (uint32_t j = 0; j < ARM64_TABLE_ENTRIES; ++j) {
                if (!desc_is_table(l2[j], 2) || (k2 != NULL && l2[j] == k2[j])) {
                    continue;
                }
                uint64_t *l3 = desc_to_table(l2[j]);
                for (uint32_t k = 0; k < ARM64_TABLE_ENTRIES; ++k) {
                    const uint64_t va = ((uint64_t)i << ARM64_L1_SHIFT) |
                                        ((uint64_t)j << ARM64_L2_SHIFT) |
                                        ((uint64_t)k << ARM64_L3_SHIFT);
                    if (shadow_desc_is_process(l3[k], va) &&
                        (l3[k] & ARM64_DESC_EXTERNAL) == 0u) {
                        free_page((void *)(uintptr_t)(l3[k] & ARM64_DESC_ADDR_MASK));
                    }
                }
                free_page(l3);
            }
            free_page(l2);
            space->l1[i] = g_kernel_l1[i];
        }
        free_page(space->l1);
    }
    if (space->l0 != NULL) {

        for (uint32_t i = 1; i < ARM64_TABLE_ENTRIES; ++i) {
            uint64_t desc = space->l0[i];
            if (!desc_is_table(desc, 0) || desc == g_kernel_l0[i]) {
                continue;
            }
            uint64_t *l1 = desc_to_table(desc);
            free_l1_subtree(l1, 0, ARM64_TABLE_ENTRIES);
            free_page(l1);
        }
        if (g_kpti_on != 0u) {
            uint64_t *user_l1 = desc_to_table(space->l0[ARM64_TABLE_ENTRIES]);
            for (uint32_t i = 0; i < ARM64_USER_L1_FIRST; ++i) {
                if (!desc_is_valid(user_l1[i])) continue;
                uint64_t *l2 = desc_to_table(user_l1[i]);
                for (uint32_t j = 0; j < ARM64_TABLE_ENTRIES; ++j) {
                    if (desc_is_valid(l2[j])) free_page(desc_to_table(l2[j]));
                }
                free_page(l2);
            }
            free_page(user_l1);
        }
        free_l0(space->l0);
    }

}

int paging_protect_user_range(uint64_t address_space, uint64_t start, uint64_t size,
                              uint64_t flags)
{
    if (address_space == 0 || size == 0 || (start & (PAGE_SIZE - 1ULL)) != 0)
        return -1;
    uint64_t end = (start + size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    if (end <= start) return -1;

    const int low = start < (uint64_t)ARM64_USER_L1_FIRST * ARM64_L1_BLOCK_SIZE;
    if (low && !paging_user_fixed_range_allowed(start, end - start)) return -1;

    for (uint64_t va = start; va < end; va += PAGE_SIZE) {
        uint64_t *pte = walk_l3_preserve_blocks(address_space, va, 0);
        if (low && pte != NULL && desc_is_valid(*pte) &&
            !shadow_desc_is_process(*pte, va)) {
            continue;
        }
        if (pte != NULL && pte_is_shadow_reserved(*pte)) {

            *pte = (flags & PAGE_USER) != 0u ? ARM64_PTE_SHADOW_RESERVED
                                             : ARM64_PTE_SHADOW_NOACCESS;
            (void)kpti_sync_page(address_space, va);
            continue;
        }

        if (pte == NULL) {
            const uint64_t next = paging_unmapped_span_end(address_space, va);
            va = next > va ? next - PAGE_SIZE : va;
            continue;
        }
        int still_swapped = 0;
        for (uint64_t old = *pte; pte_is_swapped(old) && !still_swapped; old = *pte) {
            const uint64_t with_rights = block_or_page_desc(0u, flags, (flags & PAGE_USER) != 0u) |
                                         ARM64_DESC_OWNED;
            still_swapped = pte_replace(pte, old, swapped_pte(with_rights, swapped_slot(old)));
        }
        if (still_swapped || !desc_is_valid(*pte)) continue;
        uint64_t physical = *pte & ARM64_DESC_ADDR_MASK;
        int user = (flags & PAGE_USER) != 0u;
        uint64_t page_flags = flags;
        const int external = (*pte & ARM64_DESC_EXTERNAL) != 0;
        if (external) page_flags |= PAGE_EXTERNAL;

        uint64_t cow = 0;
        if ((page_flags & PAGE_RW) != 0u && user && !external &&
            pmm_page_ref_get(physical) > 1u) {
            page_flags &= ~(uint64_t)PAGE_RW;
            cow = ARM64_DESC_COW;
        }
        *pte = block_or_page_desc(physical, page_flags, user) | ARM64_DESC_OWNED | cow;
        (void)kpti_sync_page(address_space, va);
    }
    __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
    return 0;
}

uint64_t paging_unmapped_span_end(uint64_t address_space, uint64_t va)
{
    static const unsigned shifts[] = { ARM64_L0_SHIFT, ARM64_L1_SHIFT, ARM64_L2_SHIFT };
    const uint64_t *table = (const uint64_t *)(uintptr_t)(address_space & PAGE_MASK);
    for (unsigned level = 0u; level < 3u; ++level) {
        const uint64_t desc = table[level_index(va, shifts[level])];
        if (!desc_is_table(desc, level)) {
            return ((va >> shifts[level]) + 1u) << shifts[level];
        }
        table = desc_to_table(desc);
    }
    return va + PAGE_SIZE;
}

int paging_unmap_range(uint64_t address_space, uint64_t start, uint64_t size)
{
    if (address_space == 0 || size == 0) {
        return -1;
    }

    uint64_t end = (start + size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    if (end < start) {
        return -1;
    }

    int changed = 0;
    uint64_t next = 0;
    swap_wait_for_space(address_space);
    for (uint64_t va = start & ~(PAGE_SIZE - 1ULL); va < end; va = next) {
        next = va + PAGE_SIZE;
        uint64_t *pte = walk_l3(address_space, va, 0);
        if (pte == NULL) {
            next = paging_unmapped_span_end(address_space, va);
            continue;
        }
        if (pte_is_shadow_reserved(*pte)) {

            *pte = block_or_page_desc(va, PAGE_RW | PAGE_NX, 0);
            changed = 1;
            continue;
        }
        if (pte_is_swapped(*pte)) {
            forget_swapped(__atomic_exchange_n(pte, 0u, __ATOMIC_ACQ_REL));
            changed = 1;
            continue;
        }
        if (!desc_is_valid(*pte)) {
            continue;
        }
        if (!va_in_user_window(va)) {

            if (!shadow_desc_is_process(*pte, va)) {
                continue;
            }
            if ((*pte & ARM64_DESC_EXTERNAL) == 0u) {
                free_page((void *)(uintptr_t)(*pte & ARM64_DESC_ADDR_MASK));
            }
            *pte = block_or_page_desc(va, PAGE_RW | PAGE_NX, 0);
            (void)kpti_sync_page(address_space, va);
            changed = 1;
            continue;
        }
        if ((*pte & ARM64_DESC_EXTERNAL) == 0u) {
            free_page((void *)(uintptr_t)(*pte & ARM64_DESC_ADDR_MASK));
        }
        *pte = 0;
        changed = 1;
    }

    if (changed) {
        __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
    }
    return 0;
}

int paging_is_user_range_mapped(uint64_t address_space, uint64_t start, uint64_t size)
{
    if (address_space == 0 || size == 0) {
        return 0;
    }

    uint64_t end = (start + size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    if (end < start) {
        return 0;
    }

    for (uint64_t va = start & ~(PAGE_SIZE - 1ULL); va < end; va += PAGE_SIZE) {
        uint64_t *pte = walk_l3(address_space, va, 0);
        const uint64_t desc = pte != NULL ? *pte : 0u;
        if (!desc_is_valid(desc) && !pte_is_swapped(desc)) {
            return 0;
        }
        uint64_t ap = desc & (3ULL << 6);
        if (ap != ARM64_DESC_AP_EL0_RW && ap != ARM64_DESC_AP_EL0_RO) {
            return 0;
        }
    }
    return 1;
}

static uint64_t *kernel_identity_l2(uint64_t i1)
{
    return desc_is_table(g_kernel_l1[i1], 1) ? desc_to_table(g_kernel_l1[i1]) : NULL;
}

static int shadow_unshare_path(uint64_t *l1, uint64_t va)
{
    const uint64_t i1 = level_index(va, ARM64_L1_SHIFT);
    const uint64_t i2 = level_index(va, ARM64_L2_SHIFT);
    uint64_t *k2 = kernel_identity_l2(i1);
    if (k2 == NULL || !desc_is_table(l1[i1], 1)) {
        return 0;
    }
    int changed = 0;
    if (l1[i1] == g_kernel_l1[i1]) {
        uint64_t *n2 = alloc_zeroed_table();
        if (n2 == NULL) {
            return -1;
        }
        memcpy(n2, k2, PAGE_SIZE);
        __asm__ volatile("dsb ishst" ::: "memory");
        l1[i1] = table_desc((uint64_t)(uintptr_t)n2);
        changed = 1;
    }
    uint64_t *l2 = desc_to_table(l1[i1]);
    if (desc_is_table(l2[i2], 2) && l2[i2] == k2[i2]) {
        uint64_t *n3 = alloc_zeroed_table();
        if (n3 == NULL) {
            return -1;
        }
        memcpy(n3, desc_to_table(k2[i2]), PAGE_SIZE);
        __asm__ volatile("dsb ishst" ::: "memory");
        l2[i2] = table_desc((uint64_t)(uintptr_t)n3);
        changed = 1;
    }
    return changed;
}

static uint64_t *shadow_pte_for_map(uint64_t address_space, uint64_t virt_addr)
{
    if (!paging_is_user_shadow_window(virt_addr) || address_space == g_kernel_ttbr) {
        return NULL;
    }
    uint64_t *l0 = (uint64_t *)(uintptr_t)(address_space & PAGE_MASK);
    uint64_t *l1 = desc_to_table(l0[0]);
    const uint64_t i1 = level_index(virt_addr, ARM64_L1_SHIFT);
    const int unshared = shadow_unshare_path(l1, virt_addr);
    if (unshared < 0) {
        return NULL;
    }
    const int split = unshared > 0 || !desc_is_table(l1[i1], 1) ||
        !desc_is_table(desc_to_table(l1[i1])[level_index(virt_addr, ARM64_L2_SHIFT)], 2);
    uint64_t *spte = walk_l3_preserve_blocks(address_space, virt_addr, 1);
    if (spte == NULL) {
        return NULL;
    }
    if (split) {
        __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
    }
    if (shadow_desc_is_process(*spte, virt_addr) &&
        (*spte & ARM64_DESC_EXTERNAL) == 0u) {
        free_page((void *)(uintptr_t)(*spte & ARM64_DESC_ADDR_MASK));
    }
    return spte;
}

int paging_reserve_shadow_range(uint64_t address_space, uint64_t start, uint64_t size,
                                int accessible)
{
    if (address_space == 0 || address_space == g_kernel_ttbr || size == 0 ||
        (start & (PAGE_SIZE - 1ULL)) != 0) {
        return -1;
    }
    const uint64_t end = (start + size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    if (end <= start) {
        return -1;
    }
    for (uint64_t va = start; va < end; va += PAGE_SIZE) {
        if (!paging_is_user_shadow_window(va)) {
            return -1;
        }
    }
    int rc = 0;
    uint64_t irq_flags = hal_cpu_save_interrupts();
    spinlock_lock(&g_demand_fault_lock);
    for (uint64_t va = start; va < end; va += PAGE_SIZE) {

        uint64_t *spte = shadow_pte_for_map(address_space, va);
        if (spte == NULL) {
            rc = -1;
            break;
        }
        *spte = accessible ? ARM64_PTE_SHADOW_RESERVED : ARM64_PTE_SHADOW_NOACCESS;
        (void)kpti_sync_page(address_space, va);
    }
    spinlock_unlock(&g_demand_fault_lock);
    hal_cpu_restore_interrupts(irq_flags);
    __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
    return rc;
}

int paging_shadow_page_reserved(uint64_t address_space, uint64_t va)
{
    if (address_space == 0 || !paging_is_user_shadow_window(va)) {
        return 0;
    }
    uint64_t *pte = walk_l3(address_space, va & PAGE_MASK, 0);
    if (pte == NULL) {
        return 0;
    }
    return *pte == ARM64_PTE_SHADOW_RESERVED ? 1 : *pte == ARM64_PTE_SHADOW_NOACCESS ? 2 : 0;
}

int paging_map_user_page(uint64_t address_space, uint64_t virt_addr, uint64_t phys_addr, uint64_t flags)
{
    if (address_space == 0) {
        return -1;
    }

    if (!va_in_user_window(virt_addr)) {

        if (!paging_is_user_shadow_window(virt_addr) ||
            address_space == g_kernel_ttbr) {
            return -1;
        }
        uint64_t *spte = shadow_pte_for_map(address_space, virt_addr);
        if (spte == NULL) {
            return -1;
        }
        *spte = block_or_page_desc(phys_addr, flags, 1) | ARM64_DESC_OWNED;
        (void)kpti_sync_page(address_space, virt_addr);
        hal_mmu_invalidate_tlb(virt_addr & PAGE_MASK);
        return 0;
    }

    uint64_t *pte = walk_l3(address_space, virt_addr, 1);
    if (pte == NULL) {
        return -1;
    }

    if (desc_is_valid(*pte) && (*pte & ARM64_DESC_ADDR_MASK) != 0 &&
        (*pte & ARM64_DESC_EXTERNAL) == 0u) {
        free_page((void *)(uintptr_t)(*pte & ARM64_DESC_ADDR_MASK));
    }

    forget_swapped(__atomic_exchange_n(pte, block_or_page_desc(phys_addr, flags, 1) |
                                                ARM64_DESC_OWNED, __ATOMIC_ACQ_REL));
    (void)kpti_sync_page(address_space, virt_addr);
    hal_mmu_invalidate_tlb(virt_addr & PAGE_MASK);
    return 0;
}

int paging_map_user_page_cow(uint64_t address_space, uint64_t virt_addr,
                             uint64_t phys_addr, uint64_t flags)
{
    if (address_space == 0) {
        return -1;
    }
    uint64_t *pte;
    if (va_in_user_window(virt_addr)) {
        pte = walk_l3(address_space, virt_addr, 1);
        if (pte == NULL) {
            return -1;
        }
        if (desc_is_valid(*pte) && (*pte & ARM64_DESC_ADDR_MASK) != 0 &&
            (*pte & ARM64_DESC_EXTERNAL) == 0u) {
            free_page((void *)(uintptr_t)(*pte & ARM64_DESC_ADDR_MASK));
        }
    } else {

        pte = shadow_pte_for_map(address_space, virt_addr);
        if (pte == NULL) {
            return -1;
        }
    }

    uint64_t desc = block_or_page_desc(phys_addr, flags & ~(uint64_t)PAGE_RW, 1) |
                    ARM64_DESC_OWNED;
    if ((flags & PAGE_RW) != 0u) {
        desc |= ARM64_DESC_COW;
    }
    forget_swapped(__atomic_exchange_n(pte, desc, __ATOMIC_ACQ_REL));
    (void)kpti_sync_page(address_space, virt_addr);
    hal_mmu_invalidate_tlb(virt_addr & PAGE_MASK);
    return 0;
}

int paging_map_user_range_alloc(uint64_t address_space, uint64_t start, uint64_t size, uint64_t flags)
{
    if (address_space == 0 || size == 0) {
        return -1;
    }

    uint64_t end = (start + size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    if (end < start) {
        return -1;
    }

    for (uint64_t va = start & ~(PAGE_SIZE - 1ULL); va < end; va += PAGE_SIZE) {
        void *page = alloc_user_page(va);
        if (page == NULL) {
            return -1;
        }
        memset(user_page_ptr((uint64_t)(uintptr_t)page), 0, PAGE_SIZE);
        if (paging_map_user_page(address_space, va, (uint64_t)(uintptr_t)page, flags) < 0) {
            free_page(page);
            return -1;
        }
    }

    return 0;
}

static int copy_present_page(uint64_t child_ttbr0, uint64_t vaddr,
                             uint64_t parent_phys)
{
    void *child_page = alloc_user_page(vaddr);
    if (child_page == NULL) {
        return -1;
    }
    memcpy(user_page_ptr((uint64_t)(uintptr_t)child_page), user_page_ptr(parent_phys), PAGE_SIZE);
    int ret = paging_map_user_page(child_ttbr0, vaddr,
                                   (uint64_t)(uintptr_t)child_page,
                                   PAGE_RW | PAGE_USER);
    if (ret < 0) {
        free_page(child_page);
    }
    return ret;
}

int paging_copy_present_user_range(uint64_t child_ttbr0, uint64_t parent_ttbr0,
                                   uint64_t start, uint64_t end)
{
    if (child_ttbr0 == 0 || parent_ttbr0 == 0 || end <= start) {
        return -1;
    }

    uint64_t first = start & PAGE_MASK;
    uint64_t last = (end - 1) & PAGE_MASK;

    uint64_t *l0 = (uint64_t *)(uintptr_t)(parent_ttbr0 & PAGE_MASK);
    if (l0 == NULL) {
        return -1;
    }

    uint64_t l0_first = level_index(first, ARM64_L0_SHIFT);
    uint64_t l0_last = level_index(last, ARM64_L0_SHIFT);
    uint64_t l1_first = level_index(first, ARM64_L1_SHIFT);
    uint64_t l1_last = level_index(last, ARM64_L1_SHIFT);
    uint64_t l2_first = level_index(first, ARM64_L2_SHIFT);
    uint64_t l2_last = level_index(last, ARM64_L2_SHIFT);
    uint64_t l3_first = level_index(first, ARM64_L3_SHIFT);
    uint64_t l3_last = level_index(last, ARM64_L3_SHIFT);

    for (uint64_t i = l0_first; i <= l0_last; ++i) {
        if (!desc_is_table(l0[i], 0)) {
            continue;
        }
        uint64_t *l1 = desc_to_table(l0[i]);

        uint64_t j_first = (i == l0_first) ? l1_first : 0;
        uint64_t j_last = (i == l0_last) ? l1_last : ARM64_TABLE_ENTRIES - 1;

        for (uint64_t j = j_first; j <= j_last; ++j) {
            uint64_t l1_desc = l1[j];
            if (!desc_is_valid(l1_desc) || !desc_is_table(l1_desc, 1)) {
                continue;
            }
            uint64_t *l2 = desc_to_table(l1_desc);

            uint64_t k_first = (i == l0_first && j == j_first) ? l2_first : 0;
            uint64_t k_last = (i == l0_last && j == j_last) ? l2_last
                                                            : ARM64_TABLE_ENTRIES - 1;

            for (uint64_t k = k_first; k <= k_last; ++k) {
                uint64_t l2_desc = l2[k];
                if (!desc_is_valid(l2_desc)) {
                    continue;
                }
                uint64_t region_base = (i << ARM64_L0_SHIFT) |
                                       (j << ARM64_L1_SHIFT) |
                                       (k << ARM64_L2_SHIFT);

                uint64_t l_first = (i == l0_first && j == j_first && k == k_first)
                                       ? l3_first : 0;
                uint64_t l_last = (i == l0_last && j == j_last && k == k_last)
                                      ? l3_last : ARM64_TABLE_ENTRIES - 1;

                if (!desc_is_table(l2_desc, 2)) {

                    if ((l2_desc & ARM64_DESC_AP_EL0_RW) == 0u) {
                        continue;
                    }
                    uint64_t block_base = l2_desc & ARM64_DESC_ADDR_MASK;
                    for (uint64_t l = l_first; l <= l_last; ++l) {
                        uint64_t v = region_base + (l << ARM64_L3_SHIFT);
                        if (v < first || v > last) {
                            continue;
                        }
                        if (copy_present_page(child_ttbr0, v,
                                              block_base + (l << ARM64_L3_SHIFT)) < 0) {
                            return -1;
                        }
                    }
                    continue;
                }

                uint64_t *l3 = desc_to_table(l2_desc);
                for (uint64_t l = l_first; l <= l_last; ++l) {
                    if (pte_is_swapped(l3[l]) &&
                        paging_swap_in(parent_ttbr0, region_base + (l << ARM64_L3_SHIFT)) < 0) {
                        return -1;
                    }
                    uint64_t l3_desc = l3[l];
                    if (!desc_is_valid(l3_desc) ||
                        (l3_desc & ARM64_DESC_AP_EL0_RW) == 0u) {
                        continue;
                    }
                    uint64_t v = region_base + (l << ARM64_L3_SHIFT);
                    if (v < first || v > last) {
                        continue;
                    }
                    if (copy_present_page(child_ttbr0, v,
                                          l3_desc & ARM64_DESC_ADDR_MASK) < 0) {
                        return -1;
                    }
                }
            }
        }
    }

    return 0;
}

static void refresh_identity(uint64_t *l1, uint64_t va)
{
    const uint64_t i1 = level_index(va, ARM64_L1_SHIFT);
    const uint64_t i2 = level_index(va, ARM64_L2_SHIFT);
    if (!desc_is_table(l1[i1], 1) || l1[i1] == g_kernel_l1[i1]) {
        l1[i1] = g_kernel_l1[i1];
        return;
    }
    uint64_t *l2 = desc_to_table(l1[i1]);
    const uint64_t *k2 = desc_to_table(g_kernel_l1[i1]);
    if (!desc_is_table(l2[i2], 2) || l2[i2] == k2[i2]) {
        l2[i2] = k2[i2];
        return;
    }
    uint64_t *l3 = desc_to_table(l2[i2]);
    const uint64_t *k3 = desc_to_table(k2[i2]);
    const uint64_t base = va & ~(ARM64_L2_BLOCK_SIZE - 1ULL);
    for (uint64_t k = 0; k < ARM64_TABLE_ENTRIES; ++k) {
        if (desc_is_valid(l3[k]) &&
            !shadow_desc_is_process(l3[k], base + (k << ARM64_L3_SHIFT))) {
            l3[k] = k3[k];
        }
    }
}

int paging_map_kernel_range(uint64_t start, uint64_t size, uint64_t flags)
{
    if (size == 0) {
        return -1;
    }

    uint64_t end = (start + size + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
    if (end < start) {
        return -1;
    }

    for (uint64_t va = start & ~(PAGE_SIZE - 1ULL); va < end; va += PAGE_SIZE) {
        uint64_t *pte = walk_l3_preserve_blocks(g_kernel_ttbr, va, 1);
        if (pte == NULL) {
            return -1;
        }
        *pte = block_or_page_desc(va, flags, 0);
    }

    uint64_t first_l0 = level_index(start, ARM64_L0_SHIFT);
    uint64_t last_l0 = level_index(end - 1ULL, ARM64_L0_SHIFT);
    if (last_l0 >= first_l0) {
        uint64_t irq_flags = hal_cpu_save_interrupts();
        spinlock_lock(&g_space_lock);
        const uint64_t image_l0 = level_index(kernel_image_virt_base(), ARM64_L0_SHIFT);
        for (uint64_t l0i = first_l0; l0i <= last_l0 && l0i < image_l0; ++l0i) {
            arm64_boot_high_l0[l0i] = g_kernel_l0[l0i];
        }
        for (uint32_t i = 0; i < OS_CONFIG_PROCESS_MAX_COUNT; ++i) {
            arm64_space_t *space = &g_spaces_static[i];
            if (!space->used || space->l0 == NULL) {
                continue;
            }
            for (uint64_t l0i = first_l0; l0i <= last_l0 && l0i < ARM64_TABLE_ENTRIES; ++l0i) {
                if (l0i != 0) {
                    space->l0[l0i] = g_kernel_l0[l0i];
                }
            }
            if (first_l0 == 0u) {
                for (uint64_t va = start & ~(ARM64_L2_BLOCK_SIZE - 1ULL);
                     va < end && level_index(va, ARM64_L1_SHIFT) < ARM64_USER_L1_FIRST &&
                     va < (1ULL << ARM64_L0_SHIFT); va += ARM64_L2_BLOCK_SIZE) {
                    refresh_identity(space->l1, va);
                }
            }
        }
        spinlock_unlock(&g_space_lock);
        hal_cpu_restore_interrupts(irq_flags);
    }

    __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
    return 0;
}

int paging_swap_in(uint64_t address_space, uint64_t va)
{
    va &= PAGE_MASK;
    if (address_space == 0u || !va_in_user_window(va)) {
        return 0;
    }
    uint64_t *pte = walk_l3(address_space, va, 0);
    const uint64_t entry = pte != NULL ? __atomic_load_n(pte, __ATOMIC_ACQUIRE) : 0u;
    if (!pte_is_swapped(entry)) {
        return 0;
    }
    void *page = alloc_user_page(va);
    if (page == NULL) {
        return -1;
    }
    const uint64_t phys = (uint64_t)(uintptr_t)page;
    char *bytes = user_page_ptr(phys);
    const int loaded = swap_load(swapped_slot(entry), bytes);
    if ((entry & ARM64_DESC_UXN) == 0u) {
        __builtin___clear_cache(bytes, bytes + PAGE_SIZE);
    }
    uint64_t desc = (entry & ~(ARM64_DESC_ADDR_MASK | ARM64_PTE_SWAPPED | ARM64_DESC_COW)) |
                    phys | ARM64_DESC_VALID | ARM64_DESC_AF;
    if ((entry & ARM64_DESC_COW) != 0u) {
        desc = (desc & ~(3ULL << 6)) | ARM64_DESC_AP_EL0_RW;
    }
    __asm__ volatile("dsb ishst" ::: "memory");
    if (loaded == 0 && pte_replace(pte, entry, desc)) {
        __asm__ volatile("dsb ishst; isb" ::: "memory");
        swap_release(swapped_slot(entry));
        return 1;
    }
    free_page(page);
    return __atomic_load_n(pte, __ATOMIC_ACQUIRE) == entry ? -1 : 1;
}

static int pte_may_be_swapped_out(uint64_t desc)
{
    return (desc & (ARM64_DESC_VALID | ARM64_DESC_OWNED | ARM64_DESC_EXTERNAL)) ==
               (ARM64_DESC_VALID | ARM64_DESC_OWNED) &&
           pmm_page_ref_get(desc & ARM64_DESC_ADDR_MASK) <= 1u;
}

static int pte_maps_cached_file(uint64_t desc)
{
    return (desc & (ARM64_DESC_VALID | ARM64_DESC_OWNED | ARM64_DESC_EXTERNAL)) == (ARM64_DESC_VALID | ARM64_DESC_OWNED) &&
           filemap_frame_is_cached(desc & ARM64_DESC_ADDR_MASK);
}

static int pte_may_be_moved(uint64_t desc)
{
    return pte_may_be_swapped_out(desc) || pte_maps_cached_file(desc) ||
           ((desc & (ARM64_DESC_VALID | ARM64_DESC_OWNED | ARM64_DESC_EXTERNAL)) == (ARM64_DESC_VALID | ARM64_DESC_OWNED) && (desc & ARM64_DESC_COW) != 0u);
}

#define SWAP_OUT_FRAMES 64u

uint64_t paging_swap_out(uint64_t address_space, uint64_t *hand, uint64_t pages, uint64_t *scan)
{
    void *frames[SWAP_OUT_FRAMES];
    uint64_t out = 0;
    int changed = 0;
    uint64_t va = *hand < USER_CODE_BASE ? USER_CODE_BASE : *hand;
    if (address_space == g_kernel_ttbr) {
        va = USER_MMAP_FIXED_LIMIT;
    }
    if (pages > SWAP_OUT_FRAMES) {
        pages = SWAP_OUT_FRAMES;
    }
    while (va < USER_MMAP_FIXED_LIMIT && out < pages && *scan != 0u) {
        --*scan;
        uint64_t *pte = walk_l3(address_space, va, 0);
        if (pte == NULL) {
            va = paging_unmapped_span_end(address_space, va);
            continue;
        }
        const uint64_t desc = *pte;
        if (va_in_user_window(va) && pte_may_be_swapped_out(desc)) {
            if ((desc & ARM64_DESC_AF) != 0u) {
                *pte = desc & ~(ARM64_DESC_AF | ARM64_PTE_INCOMPRESSIBLE);
            } else if ((desc & ARM64_PTE_INCOMPRESSIBLE) == 0u &&
                       swap_wants_frame(desc & ARM64_DESC_ADDR_MASK)) {
                const uint64_t phys = desc & ARM64_DESC_ADDR_MASK;
                const uint64_t slot = swap_store(user_page_ptr(phys), phys);
                if (slot == SWAP_NO_ROOM) {
                    break;
                }
                if (slot != SWAP_NONE) {
                    *pte = swapped_pte(desc, slot);
                    frames[out++] = (void *)(uintptr_t)phys;
                } else {
                    *pte = desc | ARM64_PTE_INCOMPRESSIBLE;
                }
            }
            changed = 1;
        } else if (va_in_user_window(va) && pte_maps_cached_file(desc)) {
            if ((desc & ARM64_DESC_AF) != 0u) {
                *pte = desc & ~ARM64_DESC_AF;
                changed = 1;
            } else if (swap_may_drop_file_page(va)) {
                *pte = 0u;
                frames[out++] = (void *)(uintptr_t)(desc & ARM64_DESC_ADDR_MASK);
                changed = 1;
            }
        }
        va += PAGE_SIZE;
    }
    *hand = va < USER_MMAP_FIXED_LIMIT ? va : 0u;
    if (changed != 0) {
        __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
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
    if (space == 0u || space == g_kernel_ttbr) {
        return;
    }
    for (uint64_t va = USER_CODE_BASE; va < USER_MMAP_FIXED_LIMIT;) {
        uint64_t *pte = walk_l3(space, va, 0);
        if (pte == NULL) {
            va = paging_unmapped_span_end(space, va);
            continue;
        }
        const uint64_t entry = *pte;
        if (va_in_user_window(va) && pte_may_be_moved(entry)) {
            const uint64_t phys = entry & ARM64_DESC_ADDR_MASK;
            const uint64_t target = visit(context, phys);
            if (target != 0u) {
                if ((entry & ARM64_DESC_UXN) == 0u) {
                    char *bytes = user_page_ptr(target);
                    __builtin___clear_cache(bytes, bytes + PAGE_SIZE);
                }
                *pte = (entry & ~ARM64_DESC_ADDR_MASK) | target;
                changed = 1;
            }
        }
        va += PAGE_SIZE;
    }
    if (changed != 0) {
        __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
    }
}

uint64_t paging_count_swapped_pages(uint64_t address_space)
{
    uint64_t count = 0;
    if (address_space == 0u || address_space == g_kernel_ttbr) {
        return 0u;
    }
    for (uint64_t va = USER_CODE_BASE; va < USER_MMAP_FIXED_LIMIT;) {
        const uint64_t *pte = walk_l3(address_space, va, 0);
        if (pte == NULL) {
            va = paging_unmapped_span_end(address_space, va);
            continue;
        }
        count += pte_is_swapped(*pte) ? 1u : 0u;
        va += PAGE_SIZE;
    }
    return count;
}

int paging_page_is_held(uint64_t address_space, uint64_t va)
{
    const uint64_t *pte = address_space != 0u ? walk_l3(address_space, va, 0) : NULL;
    return (pte != NULL && pte_is_swapped(*pte)) ||
           paging_virt_to_phys(address_space, va) != 0u;
}

int paging_handle_access_flag(uint64_t address_space, uint64_t fault_addr)
{
    const uint64_t va = fault_addr & PAGE_MASK;
    if (address_space == 0u || !va_in_user_window(va)) {
        return 0;
    }
    uint64_t *pte = walk_l3(address_space, va, 0);
    for (;;) {
        const uint64_t desc = pte != NULL ? __atomic_load_n(pte, __ATOMIC_ACQUIRE) : 0u;
        if (!desc_is_valid(desc)) {
            return 0;
        }
        if ((desc & ARM64_DESC_AF) != 0u || pte_replace(pte, desc, desc | ARM64_DESC_AF)) {
            __asm__ volatile("dsb ishst; isb" ::: "memory");
            return 1;
        }
    }
}

int paging_handle_swap_fault(uint64_t address_space, uint64_t fault_addr)
{
    if (address_space == 0) {
        return 0;
    }
    uint64_t va = fault_addr & PAGE_MASK;
    if (!paging_addr_is_user(va)) {
        return 0;
    }
    const int swapped = paging_swap_in(address_space, va);
    if (swapped != 0) {
        return swapped > 0 ? 1 : 0;
    }
    int reclaimed = 0;

again:;
    uint64_t irq_flags = hal_cpu_save_interrupts();
    spinlock_lock(&g_demand_fault_lock);

    uint64_t *pte = walk_l3(address_space, va, 0);
    if (pte != NULL && *pte == ARM64_PTE_SHADOW_NOACCESS) {

        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        return 0;
    }
    if (pte != NULL && desc_is_valid(*pte)) {
        uint64_t ap = *pte & (3ULL << 6);
        if (ap != ARM64_DESC_AP_EL0_RW && ap != ARM64_DESC_AP_EL0_RO) {

            spinlock_unlock(&g_demand_fault_lock);
            hal_cpu_restore_interrupts(irq_flags);
            return 0;
        }

        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        hal_mmu_invalidate_tlb(va);
        return 1;
    }

    void *page = alloc_user_page(va);
    if (page == NULL) {
        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);

        if (!reclaimed && filemap_reclaim_shared_pages() > 0u) {
            reclaimed = 1;
            goto again;
        }
        serial_write_string("[OS] [PF] demand-zero: no free page, free=");
        serial_write_uint64(memory_free_pages());
        serial_write_string("\n");
        process_debug_memory_report("demand-zero fault", 0);
        return 0;
    }
    memset(user_page_ptr((uint64_t)(uintptr_t)page), 0, PAGE_SIZE);
    if (paging_map_user_page(address_space, va, (uint64_t)(uintptr_t)page,
                             PAGE_RW | PAGE_USER) < 0) {
        free_page(page);
        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        serial_write_string("[OS] [PF] demand-zero: map failed va=");
        serial_write_uint64(va);
        serial_write_string(" free=");
        serial_write_uint64(memory_free_pages());
        serial_write_string("\n");
        return 0;
    }
    spinlock_unlock(&g_demand_fault_lock);
    hal_cpu_restore_interrupts(irq_flags);
    return 1;
}

#define PF_ERR_WRITE (1ULL << 1)
#define PF_ERR_USER  (1ULL << 2)
#define PF_ERR_INSTR (1ULL << 4)

int paging_access_is_now_permitted(uint64_t address_space, uint64_t vaddr,
                                   uint64_t error_code)
{
    if (address_space == 0) {
        return 0;
    }
    uint64_t *pte = walk_l3(address_space, vaddr & PAGE_MASK, 0);
    if (pte == NULL || !desc_is_valid(*pte)) {
        return 0;
    }
    uint64_t desc = *pte;
    uint64_t ap = desc & (3ULL << 6);
    int el0 = (ap == ARM64_DESC_AP_EL0_RW || ap == ARM64_DESC_AP_EL0_RO);
    int ro = (ap == ARM64_DESC_AP_EL0_RO || ap == ARM64_DESC_AP_EL1_RO);
    if ((error_code & PF_ERR_USER) != 0 && !el0) {
        return 0;
    }
    if ((error_code & PF_ERR_WRITE) != 0 && ro) {
        return 0;
    }
    if ((error_code & PF_ERR_INSTR) != 0) {
        uint64_t xn = ((error_code & PF_ERR_USER) != 0) ? ARM64_DESC_UXN
                                                         : ARM64_DESC_PXN;
        if ((desc & xn) != 0) {
            return 0;
        }
    }
    return 1;
}

void *pmm_alloc_pages(size_t num_pages)
{
    return alloc_contiguous_pages((uint32_t)num_pages, 1);
}

void pmm_free_pages(void *virt, size_t num_pages)
{
    free_contiguous_pages(virt, (uint32_t)num_pages);
}

uint64_t get_phys_base(void)
{
    return 0;
}

uint64_t get_virt_base(void)
{
    return 0;
}

uint64_t paging_virt_to_phys(uint64_t address_space, uint64_t virt_addr)
{
    if (address_space == 0) {
        return 0;
    }
    if (kernel_image_contains(virt_addr)) {
        return kernel_image_to_phys((const void *)(uintptr_t)virt_addr);
    }

    uint64_t *l0 = (uint64_t *)(uintptr_t)(address_space & PAGE_MASK);
    if (l0 == NULL) {
        return 0;
    }

    uint64_t l0_desc = l0[level_index(virt_addr, ARM64_L0_SHIFT)];
    if (!desc_is_table(l0_desc, 0)) {
        return 0;
    }

    uint64_t *l1 = desc_to_table(l0_desc);
    uint64_t l1_desc = l1[level_index(virt_addr, ARM64_L1_SHIFT)];
    if (!desc_is_valid(l1_desc)) {
        return 0;
    }
    if (!desc_is_table(l1_desc, 1)) {
        return (l1_desc & ARM64_DESC_ADDR_MASK & ~(ARM64_L1_BLOCK_SIZE - 1ULL)) |
               (virt_addr & (ARM64_L1_BLOCK_SIZE - 1ULL));
    }

    uint64_t *l2 = desc_to_table(l1_desc);
    uint64_t l2_desc = l2[level_index(virt_addr, ARM64_L2_SHIFT)];
    if (!desc_is_valid(l2_desc)) {
        return 0;
    }
    if (!desc_is_table(l2_desc, 2)) {

        return (l2_desc & ARM64_DESC_ADDR_MASK & ~(ARM64_L2_BLOCK_SIZE - 1ULL)) |
               (virt_addr & (ARM64_L2_BLOCK_SIZE - 1ULL));
    }

    uint64_t *l3 = desc_to_table(l2_desc);
    uint64_t l3_desc = l3[level_index(virt_addr, ARM64_L3_SHIFT)];
    if (pte_is_swapped(l3_desc)) {
        if (paging_swap_in(address_space, virt_addr) < 0) {
            return 0;
        }
        l3_desc = l3[level_index(virt_addr, ARM64_L3_SHIFT)];
    }
    if (!desc_is_valid(l3_desc)) {
        return 0;
    }

    return (l3_desc & ARM64_DESC_ADDR_MASK) | (virt_addr & (PAGE_SIZE - 1ULL));
}

static inline uint64_t desc_user_page_flags(uint64_t desc)
{
    uint64_t flags = PAGE_USER;
    if ((desc & ARM64_DESC_UXN) != 0u) flags |= PAGE_NX;
    const uint64_t attr = desc & (7ULL << 2);
    if (attr == ARM64_DESC_ATTRIDX_DEVICE) flags |= PAGE_PCD;
    else if (attr == ARM64_DESC_ATTRIDX_NORMAL_NC) flags |= PAGE_PWT;
    return flags;
}

static int cow_share_one_page(uint64_t child_ttbr0, uint64_t parent_ttbr0,
                              uint64_t va, uint64_t *parent_pte)
{
    const uint64_t desc = *parent_pte;
    const uint64_t phys = desc & ARM64_DESC_ADDR_MASK;
    const uint64_t rights = desc & (3ULL << 6);
    if ((desc & ARM64_DESC_EXTERNAL) != 0u) {
        const uint64_t *shared = walk_l3(child_ttbr0, va, 0);
        if (shared != NULL && desc_is_valid(*shared) && (*shared & ARM64_DESC_EXTERNAL) != 0u) {
            return 0;
        }
    }
    if (rights == ARM64_DESC_AP_EL1_RW || rights == ARM64_DESC_AP_EL1_RO) {
        if ((desc & ARM64_DESC_EXTERNAL) != 0u) {
            return 0;
        }
        pmm_page_ref_inc(phys);
        uint64_t *cpte = NULL;
        if (paging_map_user_page(child_ttbr0, va, phys, PAGE_USER | PAGE_NX) == 0) {
            cpte = walk_l3(child_ttbr0, va, 0);
        }
        if (cpte == NULL) {
            (void)pmm_page_ref_dec(phys);
            return -1;
        }
        *parent_pte = (desc & ~(3ULL << 6)) | ARM64_DESC_AP_EL1_RO;
        *cpte = *parent_pte;
        (void)kpti_sync_page(child_ttbr0, va);
        return 0;
    }
    if ((desc & ARM64_DESC_EXTERNAL) != 0u) {

        return copy_present_page(child_ttbr0, va, phys);
    }
    const uint64_t ap = desc & (3ULL << 6);
    const int writable = ap == ARM64_DESC_AP_EL0_RW;

    const int cow = writable || (desc & ARM64_DESC_COW) != 0u;

    pmm_page_ref_inc(phys);
    if (paging_map_user_page(child_ttbr0, va, phys, desc_user_page_flags(desc)) < 0) {
        (void)pmm_page_ref_dec(phys);
        return -1;
    }
    if (cow) {
        uint64_t *cpte = walk_l3(child_ttbr0, va, 0);
        if (cpte != NULL && desc_is_valid(*cpte)) {
            *cpte |= ARM64_DESC_COW;
        }
    }
    if (writable) {
        *parent_pte = (desc & ~(3ULL << 6)) | ARM64_DESC_AP_EL0_RO | ARM64_DESC_COW;
        (void)kpti_sync_page(parent_ttbr0, va);
    }
    return 0;
}

int paging_cow_clone_user_range(uint64_t child_ttbr0, uint64_t parent_ttbr0,
                                uint64_t start, uint64_t end)
{
    if (child_ttbr0 == 0 || parent_ttbr0 == 0 || end <= start) {
        return -1;
    }
    const uint64_t first = start & PAGE_MASK;
    const uint64_t last = (end - 1) & PAGE_MASK;
    uint64_t *l0 = (uint64_t *)(uintptr_t)(parent_ttbr0 & PAGE_MASK);
    int rc = 0;

    uint64_t irq_flags = hal_cpu_save_interrupts();
    spinlock_lock(&g_demand_fault_lock);
    for (uint64_t i = level_index(first, ARM64_L0_SHIFT);
         i <= level_index(last, ARM64_L0_SHIFT) && rc == 0; ++i) {
        if (!desc_is_table(l0[i], 0)) continue;
        uint64_t *l1 = desc_to_table(l0[i]);
        for (uint64_t j = 0; j < ARM64_TABLE_ENTRIES && rc == 0; ++j) {
            const uint64_t base1 = (i << ARM64_L0_SHIFT) | (j << ARM64_L1_SHIFT);
            if (base1 + ARM64_L1_BLOCK_SIZE <= first || base1 > last) continue;
            if (!desc_is_valid(l1[j]) || !desc_is_table(l1[j], 1)) continue;
            uint64_t *l2 = desc_to_table(l1[j]);
            for (uint64_t k = 0; k < ARM64_TABLE_ENTRIES && rc == 0; ++k) {
                const uint64_t base2 = base1 | (k << ARM64_L2_SHIFT);
                if (base2 + (1ULL << ARM64_L2_SHIFT) <= first || base2 > last) continue;
                const uint64_t d2 = l2[k];
                if (!desc_is_valid(d2)) continue;
                if (!desc_is_table(d2, 2)) {

                    if ((d2 & ARM64_DESC_AP_EL0_RW) == 0u) continue;
                    for (uint64_t l = 0; l < ARM64_TABLE_ENTRIES && rc == 0; ++l) {
                        const uint64_t v = base2 | (l << ARM64_L3_SHIFT);
                        if (v < first || v > last) continue;
                        rc = copy_present_page(child_ttbr0, v,
                                               (d2 & ARM64_DESC_ADDR_MASK) + (l << ARM64_L3_SHIFT));
                    }
                    continue;
                }
                uint64_t *l3 = desc_to_table(d2);
                for (uint64_t l = 0; l < ARM64_TABLE_ENTRIES && rc == 0; ++l) {
                    const uint64_t v = base2 | (l << ARM64_L3_SHIFT);
                    if (v < first || v > last) continue;
                    const uint64_t d3 = l3[l];
                    if (pte_is_shadow_reserved(d3)) {

                        uint64_t *cpte = shadow_pte_for_map(child_ttbr0, v);
                        if (cpte == NULL) {
                            rc = -1;
                        } else {
                            *cpte = d3;
                        }
                        continue;
                    }
                    if (pte_is_swapped(d3)) {
                        uint64_t *cpte = walk_l3(child_ttbr0, v, 1);
                        if (cpte == NULL) {
                            rc = -1;
                        } else {
                            swap_retain(swapped_slot(d3));
                            forget_swapped(__atomic_exchange_n(cpte, d3, __ATOMIC_ACQ_REL));
                            (void)kpti_sync_page(child_ttbr0, v);
                        }
                        continue;
                    }
                    if (!desc_is_valid(d3)) continue;
                    if (!va_in_user_window(v) &&
                        (!paging_is_user_shadow_window(v) || !shadow_desc_is_process(d3, v))) {
                        continue;
                    }
                    rc = cow_share_one_page(child_ttbr0, parent_ttbr0, v, &l3[l]);
                }
            }
        }
    }
    spinlock_unlock(&g_demand_fault_lock);
    hal_cpu_restore_interrupts(irq_flags);

    __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
    return rc;
}

static uint64_t g_cow_copies;

uint64_t paging_debug_cow_copies(void)
{
    return __atomic_load_n(&g_cow_copies, __ATOMIC_RELAXED);
}

int paging_handle_cow_fault(uint64_t address_space, uint64_t fault_addr)
{
    if (address_space == 0) {
        return 0;
    }
    const uint64_t va = fault_addr & PAGE_MASK;
    if (!paging_addr_is_user(va)) {
        return 0;
    }
    int reclaimed = 0;
again:;
    uint64_t irq_flags = hal_cpu_save_interrupts();
    spinlock_lock(&g_demand_fault_lock);
    uint64_t *pte = walk_l3(address_space, va, 0);
    if (pte == NULL || !desc_is_valid(*pte)) {
        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        return 0;
    }
    const uint64_t desc = *pte;
    const uint64_t ap = desc & (3ULL << 6);
    if (ap == ARM64_DESC_AP_EL0_RW) {

        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        hal_mmu_invalidate_tlb(va);
        return 1;
    }
    if ((desc & ARM64_DESC_COW) == 0u || ap != ARM64_DESC_AP_EL0_RO) {
        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        return 0;
    }
    const uint64_t old_phys = desc & ARM64_DESC_ADDR_MASK;
    const uint64_t rw = (desc & ~(3ULL << 6) & ~ARM64_DESC_COW) | ARM64_DESC_AP_EL0_RW;
    if (pmm_page_ref_get(old_phys) <= 1u) {

        *pte = rw;
        (void)kpti_sync_page(address_space, va);
        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        hal_mmu_invalidate_tlb(va);
        return 1;
    }
    void *fresh = alloc_user_page(va);
    if (fresh == NULL) {
        spinlock_unlock(&g_demand_fault_lock);
        hal_cpu_restore_interrupts(irq_flags);
        if (!reclaimed && filemap_reclaim_shared_pages() > 0u) {
            reclaimed = 1;
            goto again;
        }
        serial_write_string("[OS] [PF] copy-on-write: no free page\n");
        process_debug_memory_report("copy-on-write fault", 0);
        return 0;
    }
    memcpy(user_page_ptr((uint64_t)(uintptr_t)fresh), user_page_ptr(old_phys), PAGE_SIZE);
    __atomic_add_fetch(&g_cow_copies, 1u, __ATOMIC_RELAXED);
    __asm__ volatile("dsb ishst" ::: "memory");
    *pte = (rw & ~ARM64_DESC_ADDR_MASK) | ((uint64_t)(uintptr_t)fresh & ARM64_DESC_ADDR_MASK);
    (void)kpti_sync_page(address_space, va);
    spinlock_unlock(&g_demand_fault_lock);
    hal_cpu_restore_interrupts(irq_flags);

    hal_mmu_invalidate_tlb(va);
    free_page((void *)(uintptr_t)old_phys);
    return 1;
}

int paging_user_range_break_cow(uint64_t address_space, uint64_t start, uint64_t len)
{
    if (address_space == 0 || len == 0) {
        return 0;
    }
    const uint64_t end = start + len;
    if (end < start) {
        return -1;
    }
    for (uint64_t va = start & PAGE_MASK; va < end; va += PAGE_SIZE) {
        if (paging_swap_in(address_space, va) < 0) {
            return -1;
        }
        uint64_t *pte = walk_l3(address_space, va, 0);
        if (pte != NULL && desc_is_valid(*pte) && (*pte & ARM64_DESC_COW) != 0u) {
            if (paging_handle_cow_fault(address_space, va) <= 0) {
                return -1;
            }
        }
    }
    return 0;
}

int paging_user_range_is_writable(uint64_t address_space, uint64_t start, uint64_t len)
{
    if (address_space == 0 || len == 0) {
        return 1;
    }
    uint64_t first = start & PAGE_MASK;
    uint64_t last = (start + len - 1ULL) & PAGE_MASK;
    for (uint64_t page = first; ; page += PAGE_SIZE) {
        uint64_t *pte = walk_l3(address_space, page, 0);
        if (pte != NULL && desc_is_valid(*pte)) {
            uint64_t ap = *pte & (3ULL << 6);
            if (ap == ARM64_DESC_AP_EL0_RO || ap == ARM64_DESC_AP_EL1_RO) {
                return 0;
            }
        } else if (pte != NULL && pte_is_swapped(*pte) && (*pte & ARM64_DESC_COW) == 0u &&
                   (*pte & (3ULL << 6)) != ARM64_DESC_AP_EL0_RW) {
            return 0;
        }
        if (page == last) {
            break;
        }
    }
    return 1;
}

uint64_t paging_debug_leaf_pte(uint64_t address_space, uint64_t virt_addr)
{
    if (address_space == 0) {
        return 0;
    }
    uint64_t desc = 0;
    uint64_t frame = 0;
    {

        uint64_t *l0 = (uint64_t *)(uintptr_t)(address_space & PAGE_MASK);
        uint64_t d = l0[level_index(virt_addr, ARM64_L0_SHIFT)];
        if (!desc_is_table(d, 0)) return 0;
        d = desc_to_table(d)[level_index(virt_addr, ARM64_L1_SHIFT)];
        if (!desc_is_valid(d)) return 0;
        if (!desc_is_table(d, 1)) {
            desc = d;
            frame = ((d & ARM64_DESC_ADDR_MASK) & ~(ARM64_L1_BLOCK_SIZE - 1ULL)) |
                    (virt_addr & (ARM64_L1_BLOCK_SIZE - 1ULL) & PAGE_MASK);
        } else {
            d = desc_to_table(d)[level_index(virt_addr, ARM64_L2_SHIFT)];
            if (!desc_is_valid(d)) return 0;
            if (!desc_is_table(d, 2)) {
                desc = d;
                frame = ((d & ARM64_DESC_ADDR_MASK) & ~(ARM64_L2_BLOCK_SIZE - 1ULL)) |
                        (virt_addr & (ARM64_L2_BLOCK_SIZE - 1ULL) & PAGE_MASK);
            } else {
                d = desc_to_table(d)[level_index(virt_addr, ARM64_L3_SHIFT)];
                if (pte_is_swapped(d)) return PAGE_SWAPPED | PAGE_USER;
                if (!desc_is_valid(d)) return 0;
                desc = d;
                frame = d & ARM64_DESC_ADDR_MASK;
            }
        }
    }
    uint64_t ap = desc & (3ULL << 6);
    uint64_t out = frame | PAGE_PRESENT;
    if (ap == ARM64_DESC_AP_EL0_RW || ap == ARM64_DESC_AP_EL1_RW) {
        out |= PAGE_RW;
    }
    if (ap == ARM64_DESC_AP_EL0_RW || ap == ARM64_DESC_AP_EL0_RO) {
        out |= PAGE_USER;
    }
    if ((desc & ARM64_DESC_UXN) != 0) {
        out |= PAGE_NX;
    }
    if ((desc & ARM64_DESC_EXTERNAL) != 0) {
        out |= PAGE_EXTERNAL;
    }
    return out;
}

static int debug_table_ok(uint64_t desc)
{
    return pmm_page_is_allocated(desc & ARM64_DESC_ADDR_MASK) == 1;
}

static void debug_count_l3(const uint64_t *l3, int el0_only,
                           uint64_t *own, uint64_t *shared)
{
    for (uint32_t k = 0; k < ARM64_TABLE_ENTRIES; ++k) {
        const uint64_t d = l3[k];
        if (!desc_is_valid(d) || (d & ARM64_DESC_EXTERNAL) != 0u) continue;
        const uint64_t ap = d & (3ULL << 6);
        if (el0_only && ap != ARM64_DESC_AP_EL0_RW && ap != ARM64_DESC_AP_EL0_RO) continue;
        ++*own;
        if (pmm_page_ref_get(d & ARM64_DESC_ADDR_MASK) > 1u) ++*shared;
    }
}

static void debug_count_l1(const uint64_t *l1, uint32_t first, uint32_t limit,
                           int identity, uint64_t *own, uint64_t *shared,
                           uint64_t *tables)
{
    for (uint32_t i = first; i < limit; ++i) {
        const uint64_t d1 = l1[i];
        if (!desc_is_table(d1, 1) || !debug_table_ok(d1)) continue;
        if (identity && d1 == g_kernel_l1[i]) continue;
        const uint64_t *l2 = desc_to_table(d1);
        const uint64_t *k2 = identity ? kernel_identity_l2(i) : NULL;
        ++*tables;
        for (uint32_t j = 0; j < ARM64_TABLE_ENTRIES; ++j) {
            const uint64_t d2 = l2[j];
            if (!desc_is_table(d2, 2) || !debug_table_ok(d2)) continue;
            if (k2 != NULL && d2 == k2[j]) continue;
            ++*tables;
            debug_count_l3(desc_to_table(d2), identity, own, shared);
        }
    }
}

uint64_t paging_debug_count_user_pages(uint64_t address_space,
                                       uint64_t *shared_out,
                                       uint64_t *tables_out)
{
    uint64_t own = 0, shared = 0, tables = 0;
    if (address_space != 0u && address_space != g_kernel_ttbr &&
        debug_table_ok(address_space)) {
        const uint64_t *l0 = (const uint64_t *)(uintptr_t)(address_space & PAGE_MASK);
        tables = 1;
        if (desc_is_table(l0[0], 0) && debug_table_ok(l0[0])) {
            const uint64_t *l1 = desc_to_table(l0[0]);
            ++tables;
            debug_count_l1(l1, ARM64_USER_L1_FIRST, ARM64_USER_L1_LIMIT, 0,
                           &own, &shared, &tables);
            debug_count_l1(l1, 0, ARM64_USER_L1_FIRST, 1, &own, &shared, &tables);
        }
        for (uint32_t i = 1; i < ARM64_TABLE_ENTRIES; ++i) {
            const uint64_t d0 = l0[i];
            if (!desc_is_table(d0, 0) || d0 == g_kernel_l0[i] || !debug_table_ok(d0)) {
                continue;
            }
            ++tables;
            debug_count_l1(desc_to_table(d0), 0, ARM64_TABLE_ENTRIES, 0,
                           &own, &shared, &tables);
        }
    }
    if (shared_out != NULL) *shared_out = shared;
    if (tables_out != NULL) *tables_out = tables;
    return own;
}

int paging_addr_is_user(uint64_t virt_addr)
{
    return va_in_user_window(virt_addr) || paging_is_user_shadow_window(virt_addr);
}

void paging_invalidate_page(uint64_t vaddr)
{
    hal_mmu_invalidate_tlb(vaddr & PAGE_MASK);
}

static const mmu_ops_t g_arm64_mmu_ops = {
    .init = init_paging,
    .map_mmio = map_mmio_virt,
    .kernel_address_space = paging_get_kernel_cr3,
    .active_address_space = paging_get_active_cr3,
    .switch_address_space = paging_switch_cr3,
    .create_address_space = paging_create_process_space,
    .destroy_address_space = paging_destroy_process_space,
    .map_user_page = paging_map_user_page,
    .map_user_range_alloc = paging_map_user_range_alloc,
    .unmap_range = paging_unmap_range,
    .virt_to_phys = paging_virt_to_phys,
};

const mmu_ops_t *mmu_ops_get(void)
{
    return &g_arm64_mmu_ops;
}
