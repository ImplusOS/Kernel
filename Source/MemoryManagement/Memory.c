#include "Memory.h"
#include "Core/Memory/Numa.h"
#include "Core/Process/Cgroup.h"
#include "Kernel/Bits.h"
#include "KernelImage.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Debug/Serial/Serial.h"
#include "SMP/SMP.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PAGE_SIZE 4096
#define MAX_PAGES_HARD_LIMIT 8388608ULL

static uint8_t  *g_page_bitmap     = NULL;
static uint64_t  g_max_pages       = 0;

static uint64_t  g_usable_pages    = 0;

static uint8_t  *g_page_refcount   = NULL;
static uint64_t  g_page_refcount_pages = 0;
static spinlock_t g_page_refcount_lock;

#define USER_POOL_MAX_REGIONS 8U
typedef struct {
    uint64_t first;
    uint64_t end;
} user_pool_region_t;
static user_pool_region_t g_user_pool[USER_POOL_MAX_REGIONS];
static uint32_t  g_user_pool_regions = 0;
static uint8_t  *g_user_pool_bitmap  = NULL;
static uint64_t  g_user_pool_free    = 0;
static uint64_t  g_user_pool_hint    = 0;

#define NODE_RANGES_MAX 32U
typedef struct {
    uint64_t first;
    uint64_t end;
    uint64_t top;
    uint64_t pool_from;
    uint64_t usable;
    uint32_t node;
} node_range_t;
static node_range_t g_node_ranges[NODE_RANGES_MAX];
static uint32_t  g_node_range_count = 0;

static const uint8_t *g_boot_map     = NULL;
static size_t    g_boot_map_size     = 0;
static size_t    g_boot_map_step     = 0;
static uint64_t  g_general_free      = 0;

enum {
    EFI_LOADER_CODE        = 1,
    EFI_LOADER_DATA        = 2,
    EFI_BOOT_SERVICES_CODE = 3,
    EFI_BOOT_SERVICES_DATA = 4,
    EFI_CONVENTIONAL_MEMORY = 7,
    EFI_ACPI_MEMORY_NVS    = 10
};

#define HEAP_MAGIC      0x1BADB002
#define HEAP_MAGIC_FREE 0x2BADB002
#define HEAP_MAGIC_FENCE 0x3BADB002

typedef struct __attribute__((aligned(16))) memory_block {
    uint32_t magic;
    uint64_t size;
    uint8_t  is_free;
    uint8_t  is_sensitive;
    uint16_t reserved;
    struct memory_block *prev;
    struct memory_block *next;
} memory_block_t;

_Static_assert((sizeof(memory_block_t) % 16u) == 0u,
               "heap metadata must preserve malloc alignment");

static memory_block_t *heap_start       = NULL;
static memory_block_t *heap_search_hint = NULL;
static uint32_t        heap_initialized = 0;
static uint64_t        used_memory      = 0;

#define HEAP_PAGE_COUNT_MIN   4096U
#define HEAP_PAGE_COUNT_MAX   262144U
#define HEAP_INITIAL_PAGES    4096U
#define HEAP_GROW_PAGES       2048U
#define HEAP_GROW_LEAST_PAGES 128U
#define HEAP_MAX_REGIONS      128U
#define HEAP_HEADROOM_BYTES   (4ULL * 1024ULL * 1024ULL)

typedef struct {
    uintptr_t start;
    uintptr_t end;
} heap_region_t;

static heap_region_t     heap_regions[HEAP_MAX_REGIONS];

static volatile uint32_t heap_region_count = 0;
static volatile uint32_t heap_growing      = 0;
static uint64_t          heap_total_bytes  = 0;
static uint32_t          heap_page_limit   = HEAP_PAGE_COUNT_MIN;

static spinlock_t heap_lock;
static spinlock_t page_lock;
static uint32_t   page_alloc_hint = 0;
static uint64_t   g_movable_top   = UINT64_MAX;
static uint32_t   g_oom_malloc    = 0;
static uint32_t   g_oom_pages     = 0;
static uint64_t   g_double_frees  = 0;

#define MIN_ALLOC_ALIGN    16u
#define MOVABLE_SCAN_PAGES 16384u
#define MIN_SPLIT_REMAINDER 64u

static inline uint64_t align_up(uint64_t value, uint64_t align)
{
    return (value + align - 1ull) & ~(align - 1ull);
}

static inline uint64_t align_page_index_up(uint64_t value, uint32_t align_pages)
{
    uint64_t align = (align_pages == 0) ? 1ULL : (uint64_t)align_pages;
    uint64_t rem = value % align;
    return (rem == 0) ? value : (value + align - rem);
}

static inline uint8_t bitmap_get(const uint8_t *bitmap, uint64_t page_index)
{
    return (uint8_t)((bitmap[page_index >> 3] >> (page_index & 7u)) & 1u);
}

static inline void bitmap_set(uint8_t *bitmap, uint64_t page_index, uint8_t used)
{
    uint8_t bit_mask = (uint8_t)(1u << (page_index & 7u));
    if (used != 0u) {
        bitmap[page_index >> 3] |= bit_mask;
    } else {
        bitmap[page_index >> 3] &= (uint8_t)~bit_mask;
    }
}

static inline uint8_t page_bitmap_get(uint64_t page_index)
{
    return bitmap_get(g_page_bitmap, page_index);
}

static inline void page_bitmap_set(uint64_t page_index, uint8_t used)
{
    const uint8_t was = bitmap_get(g_page_bitmap, page_index);
    bitmap_set(g_page_bitmap, page_index, used);
    if (was != 0u && used == 0u) {
        ++g_general_free;
    } else if (was == 0u && used != 0u) {
        --g_general_free;
    }
}

static int user_pool_contains(uint64_t page_index)
{
    for (uint32_t i = 0; i < g_user_pool_regions; ++i) {
        if (page_index >= g_user_pool[i].first && page_index < g_user_pool[i].end) {
            return 1;
        }
    }
    return 0;
}

int pmm_page_is_allocated(uint64_t phys)
{
    if (g_page_bitmap == NULL) {
        return -1;
    }
    uint64_t page_index = phys / PAGE_SIZE;
    if (page_index >= g_max_pages) {
        return -1;
    }
    return bitmap_get(user_pool_contains(page_index) ? g_user_pool_bitmap
                                                     : g_page_bitmap,
                      page_index) ? 1 : 0;
}

int pmm_page_is_user_only(uint64_t phys)
{
    const uint64_t page_index = phys / PAGE_SIZE;
    return page_index < g_max_pages && user_pool_contains(page_index) ? 1 : 0;
}

int pmm_reserve_free_page(uint64_t phys)
{
    if (g_page_bitmap == NULL) {
        return -1;
    }
    uint64_t page_index = phys / PAGE_SIZE;
    if (page_index >= g_max_pages) {
        return -1;
    }

    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    if (page_bitmap_get(page_index) != 0u) {
        spinlock_unlock(&page_lock);
        irq_restore(irq_flags);
        return -1;
    }
    page_bitmap_set(page_index, 1u);
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
    return 0;
}

uint64_t memory_free_user_only_pages(void)
{
    return __atomic_load_n(&g_user_pool_free, __ATOMIC_RELAXED);
}

uint64_t memory_free_pages(void)
{
    return __atomic_load_n(&g_general_free, __ATOMIC_RELAXED) +
           __atomic_load_n(&g_user_pool_free, __ATOMIC_RELAXED);
}

static memory_block_t *split_block_if_needed(memory_block_t *block, uint64_t size)
{
    if (block->size >= size + sizeof(memory_block_t) + MIN_SPLIT_REMAINDER) {
        memory_block_t *new_block =
            (memory_block_t *)((uint8_t *)block + sizeof(memory_block_t) + size);
        new_block->magic     = HEAP_MAGIC_FREE;
        new_block->size      = block->size - size - sizeof(memory_block_t);
        new_block->is_free   = 1;
        new_block->is_sensitive = 0;
        new_block->prev      = block;
        new_block->next      = block->next;
        if (new_block->next != NULL) {
            new_block->next->prev = new_block;
        }

        block->size = size;
        block->next = new_block;

        memory_block_t *after = new_block->next;
        if (after != NULL && after->is_free) {
            new_block->size += sizeof(memory_block_t) + after->size;
            new_block->next  = after->next;
            if (new_block->next != NULL) {
                new_block->next->prev = new_block;
            }
            if (heap_search_hint == after) {
                heap_search_hint = new_block;
            }
        }
    }
    return block;
}

static void *malloc_locked(uint64_t size)
{
    if (heap_search_hint == NULL) {
        heap_search_hint = heap_start;
    }

    memory_block_t *start   = heap_search_hint;
    memory_block_t *current = start;
    int wrapped = 0;

    while (current != NULL) {
        if (current->is_free && current->size >= size) {
            current = split_block_if_needed(current, size);
            current->is_free      = 0;
            current->is_sensitive = 0;
            current->magic        = HEAP_MAGIC;
            used_memory += current->size;
            heap_search_hint = (current->next != NULL) ? current->next : heap_start;
            return (void *)((uint8_t *)current + sizeof(memory_block_t));
        }

        current = current->next;
        if (current == NULL && !wrapped) {
            current = heap_start;
            wrapped = 1;
        }
        if (wrapped && current == start) {
            break;
        }
    }
    return NULL;
}

static void mark_pages(uint64_t start_page, uint64_t page_count, uint8_t used)
{
    if (g_page_bitmap == NULL || start_page >= g_max_pages) return;
    uint64_t end_page = start_page + page_count;
    if (end_page > g_max_pages) end_page = g_max_pages;
    for (uint64_t i = start_page; i < end_page; i++) {
        page_bitmap_set(i, used);
    }
}

static uint64_t bitmap_find_free_between(const uint8_t *bitmap, uint64_t from, uint64_t end)
{
    for (uint64_t page = from; page < end;) {
        const uint64_t word = ((const uint64_t *)bitmap)[page >> 6] |
                              ((1ULL << (page & 63ULL)) - 1ULL);
        if (word != UINT64_MAX) {
            const uint32_t bit = (uint32_t)__builtin_ctzll(~word);
            const uint64_t found = (page & ~63ULL) + bit;
            return found < end ? found : UINT64_MAX;
        }
        page = (page | 63ULL) + 1ULL;
    }
    return UINT64_MAX;
}

static uint64_t bitmap_find_free(const uint8_t *bitmap, uint64_t hint)
{
    if (bitmap == NULL || g_max_pages == 0) {
        return UINT64_MAX;
    }

    uint64_t total_words = (g_max_pages + 63ULL) >> 6;
    uint64_t start_word = hint >> 6;

    for (uint64_t pass = 0; pass < total_words; ++pass) {
        uint64_t word_index = (start_word + pass) % total_words;
        uint64_t base_page = word_index << 6;
        uint64_t word = ((const uint64_t *)bitmap)[word_index];
        if (word == UINT64_MAX) {
            continue;
        }

        if (word_index == start_word) {
            uint64_t start_bit = hint & 63ULL;
            if (start_bit != 0) {
                uint64_t low_mask = (1ULL << start_bit) - 1ULL;
                word |= low_mask;
            }
        }

        uint64_t free_bits = ~word;
        if (free_bits != 0ULL) {
            uint32_t bit = (uint32_t)__builtin_ctzll(free_bits);
            uint64_t page = base_page + (uint64_t)bit;
            if (page < g_max_pages) {
                return page;
            }
        }
    }

    return UINT64_MAX;
}

static uint64_t page_bitmap_find_free_from_hint(uint64_t hint)
{
    return bitmap_find_free(g_page_bitmap, hint);
}

static int is_usable_memory_type(uint32_t type)
{
    return (type == EFI_CONVENTIONAL_MEMORY);
}

typedef struct {
    uint32_t Type; uint32_t Pad;
    uint64_t PhysicalStart;
    uint64_t VirtualStart;
    uint64_t NumberOfPages;
    uint64_t Attribute;
} efi_memory_desc_t;

#define EFI_MEMORY_RUNTIME_ATTR (1ULL << 63)
#define LOW_MEMORY_PAGES        256ULL

static uint64_t find_bitmap_pages(const uint8_t *map, size_t map_size,
                                  size_t desc_size, uint64_t pages)
{
    const uint64_t image_first = kernel_image_phys_base() / PAGE_SIZE;
    const uint64_t image_end = (kernel_image_phys_base() + kernel_image_size() +
                                PAGE_SIZE - 1u) / PAGE_SIZE;
    uint64_t best = 0;
    for (size_t offset = 0; offset + desc_size <= map_size; offset += desc_size) {
        const efi_memory_desc_t *desc = (const efi_memory_desc_t *)(map + offset);
        if (!is_usable_memory_type(desc->Type)) continue;
        uint64_t first = desc->PhysicalStart / PAGE_SIZE;
        const uint64_t end = first + desc->NumberOfPages;
        if (first < LOW_MEMORY_PAGES) first = LOW_MEMORY_PAGES;
        if (first < image_end && end > image_first) {
            if (first < image_first && image_first - first >= pages) {
                if (image_first - pages > best) best = image_first - pages;
                continue;
            }
            first = image_end;
        }
        if (end > first && end - first >= pages && end - pages > best &&
            end <= g_max_pages) {
            best = end - pages;
        }
    }
    return best;
}

void init_physical_memory(void *memory_map, size_t map_size, size_t desc_size,
                          uint64_t detected_pages)
{
    uint64_t max_pages = detected_pages;
    g_boot_map = (const uint8_t *)memory_map;
    g_boot_map_size = map_size;
    g_boot_map_step = desc_size;

    if ((max_pages == 0) && memory_map != NULL && desc_size != 0) {
        uint8_t *map = (uint8_t *)memory_map;
        for (size_t offset = 0; offset + desc_size <= map_size; offset += desc_size) {
            efi_memory_desc_t *desc = (efi_memory_desc_t *)(map + offset);
            uint64_t end_page = (desc->PhysicalStart / PAGE_SIZE) + desc->NumberOfPages;
            if (end_page > max_pages) max_pages = end_page;
        }
    }

    if (max_pages == 0 || max_pages > MAX_PAGES_HARD_LIMIT) {
        max_pages = MAX_PAGES_HARD_LIMIT;
    }

    g_max_pages = max_pages;

    const uint64_t bitmap_bytes = ((max_pages + 63ULL) >> 6) * 8ULL;
    const uint64_t bitmap_pages = (2ULL * bitmap_bytes + PAGE_SIZE - 1ULL) / PAGE_SIZE;
    const uint64_t bitmap_first = memory_map != NULL && desc_size != 0
        ? find_bitmap_pages((const uint8_t *)memory_map, map_size, desc_size, bitmap_pages)
        : 0u;
    if (bitmap_first == 0u) {
        return;
    }
    g_page_bitmap      = (uint8_t *)(uintptr_t)(bitmap_first * PAGE_SIZE);
    g_user_pool_bitmap = g_page_bitmap + bitmap_bytes;
    memset(g_page_bitmap, 0xFF, bitmap_pages * PAGE_SIZE);

    g_usable_pages = 0;
    if (memory_map != NULL && desc_size != 0) {
        uint8_t *map = (uint8_t *)memory_map;
        for (size_t offset = 0; offset + desc_size <= map_size; offset += desc_size) {
            efi_memory_desc_t *desc = (efi_memory_desc_t *)(map + offset);
            if (is_usable_memory_type(desc->Type)) {
                uint64_t start_page = desc->PhysicalStart / PAGE_SIZE;
                mark_pages(start_page, desc->NumberOfPages, 0);
                g_usable_pages += desc->NumberOfPages;
            }
        }
    }

    uint64_t kernel_start_page = kernel_image_phys_base() / PAGE_SIZE;
    uint64_t kernel_end_page   = (kernel_image_phys_base() + kernel_image_size() +
                                  PAGE_SIZE - 1) / PAGE_SIZE;
    mark_pages(kernel_start_page, kernel_end_page - kernel_start_page, 1);
    mark_pages(bitmap_first, bitmap_pages, 1);

    uint64_t free_pages = 0;
    for (uint64_t i = 0; i < g_max_pages; i++) {
        if (page_bitmap_get(i) == 0u) free_pages++;
    }

    if (g_max_pages > 0) {
        page_bitmap_set(0, 1u);
    }

    heap_page_limit = HEAP_PAGE_COUNT_MIN;
    {
        uint64_t candidate = free_pages / 8;
        if (candidate < 32768u && free_pages / 4 > candidate) {
            candidate = free_pages / 4 < 32768u ? free_pages / 4 : 32768u;
        }
        if (candidate > (uint64_t)HEAP_PAGE_COUNT_MAX) candidate = (uint64_t)HEAP_PAGE_COUNT_MAX;
        if (candidate > (uint64_t)HEAP_PAGE_COUNT_MIN) {
            heap_page_limit = (uint32_t)candidate;
        }
    }
}

static bool boot_map_page_leaves_kernel(uint64_t page)
{
    if (g_boot_map == NULL || g_boot_map_step == 0u) {
        return false;
    }
    for (size_t offset = 0; offset + g_boot_map_step <= g_boot_map_size;
         offset += g_boot_map_step) {
        const efi_memory_desc_t *desc =
            (const efi_memory_desc_t *)(g_boot_map + offset);
        const uint64_t first = desc->PhysicalStart / PAGE_SIZE;
        if (page < first || page - first >= desc->NumberOfPages) {
            continue;
        }
        return desc->Type == EFI_ACPI_MEMORY_NVS ||
               ((desc->Type == EFI_BOOT_SERVICES_CODE ||
                 desc->Type == EFI_BOOT_SERVICES_DATA) &&
                (desc->Attribute & EFI_MEMORY_RUNTIME_ATTR) == 0u);
    }
    return false;
}

uint64_t physical_memory_unused_by_kernel_until(uint64_t base, uint64_t limit)
{
    uint64_t page = base / PAGE_SIZE;
    if (g_page_bitmap == NULL) {
        return base;
    }
    while (page < limit / PAGE_SIZE && page < g_max_pages &&
           (page_bitmap_get(page) == 0u || boot_map_page_leaves_kernel(page))) {
        ++page;
    }
    return page * PAGE_SIZE;
}

int physical_memory_region_is_free(uint64_t base, uint64_t size)
{
    if (g_page_bitmap == NULL || size == 0) {
        return 0;
    }
    uint64_t start_page = base / PAGE_SIZE;
    uint64_t end_page = (base + size + PAGE_SIZE - 1ULL) / PAGE_SIZE;
    if (end_page <= start_page || end_page > g_max_pages) {
        return 0;
    }
    for (uint64_t page = start_page; page < end_page; ++page) {
        if (page_bitmap_get(page) != 0u) {
            return 0;
        }
    }
    return 1;
}

void physical_memory_reserve_region(uint64_t base, uint64_t size)
{
    if (g_page_bitmap == NULL || size == 0) {
        return;
    }

    uint64_t start_page = base / PAGE_SIZE;
    uint64_t end_page = (base + size + PAGE_SIZE - 1ULL) / PAGE_SIZE;
    if (end_page <= start_page) {
        return;
    }

    mark_pages(start_page, end_page - start_page, 1);
}

void physical_memory_add_user_pool(uint64_t base, uint64_t size)
{
    const uint64_t first = (base + PAGE_SIZE - 1ULL) / PAGE_SIZE;
    uint64_t end = (base + size) / PAGE_SIZE;
    if (g_page_bitmap == NULL || end <= first || first >= g_max_pages) {
        return;
    }
    if (end > g_max_pages) end = g_max_pages;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    for (uint32_t i = 0; i < g_node_range_count; ++i) {
        g_node_ranges[i].pool_from = g_node_ranges[i].first;
    }
    if (g_user_pool_regions < USER_POOL_MAX_REGIONS) {
        for (uint64_t page = first; page < end; ++page) {
            if (page_bitmap_get(page) == 0u) {
                page_bitmap_set(page, 1u);
                bitmap_set(g_user_pool_bitmap, page, 0u);
                ++g_user_pool_free;
            }
        }
        g_user_pool[g_user_pool_regions].first = first;
        g_user_pool[g_user_pool_regions].end = end;
        ++g_user_pool_regions;
        g_user_pool_hint = first;
    } else {
        mark_pages(first, end - first, 1);
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
}

static node_range_t *node_range_of(uint64_t page)
{
    for (uint32_t i = 0; i < g_node_range_count; ++i) {
        if (page >= g_node_ranges[i].first && page < g_node_ranges[i].end) {
            return &g_node_ranges[i];
        }
    }
    return NULL;
}

static void release_page_locked(uint64_t page)
{
    const int pooled = user_pool_contains(page);
    if (bitmap_get(pooled ? g_user_pool_bitmap : g_page_bitmap, page) == 0u) {
        ++g_double_frees;
        return;
    }
    cgroup_uncharge_frame(page * PAGE_SIZE);
    node_range_t *range = node_range_of(page);
    if (range != NULL && pooled && page < range->pool_from) {
        range->pool_from = page;
    }
    if (range != NULL && !pooled && page >= range->top) {
        range->top = page + 1u;
    }
    if (pooled) {
        bitmap_set(g_user_pool_bitmap, page, 0u);
        ++g_user_pool_free;
        if (page < g_user_pool_hint) g_user_pool_hint = page;
        return;
    }
    page_bitmap_set(page, 0u);
    if (page < (uint64_t)page_alloc_hint) {
        page_alloc_hint = (uint32_t)page;
    }
    if (g_movable_top == UINT64_MAX || page > g_movable_top) {
        g_movable_top = page;
    }
}

void physical_memory_reclaim_boot(const void *memory_map, size_t map_size, size_t desc_size)
{
    if (g_page_bitmap == NULL || memory_map == NULL || desc_size == 0) {
        return;
    }
    uint64_t pages = 0;
    const uint8_t *map = (const uint8_t *)memory_map;
    for (size_t offset = 0; offset + desc_size <= map_size; offset += desc_size) {
        const efi_memory_desc_t *desc = (const efi_memory_desc_t *)(map + offset);
        if ((desc->Type != EFI_BOOT_SERVICES_CODE && desc->Type != EFI_BOOT_SERVICES_DATA) ||
            (desc->Attribute & EFI_MEMORY_RUNTIME_ATTR) != 0u) {
            continue;
        }
        uint64_t first = desc->PhysicalStart / PAGE_SIZE;
        uint64_t end = first + desc->NumberOfPages;
        if (first < LOW_MEMORY_PAGES) first = LOW_MEMORY_PAGES;
        if (end > g_max_pages) end = g_max_pages;
        if (end <= first) continue;
        const uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&page_lock);
        for (uint64_t page = first; page < end; ++page) {
            release_page_locked(page);
        }
        g_usable_pages += end - first;
        spinlock_unlock(&page_lock);
        irq_restore(irq_flags);
        pages += end - first;
    }
    serial_write_string("[OS] [mem] firmware boot memory reclaimed, pages: ");
    serial_write_uint32((uint32_t)pages);
    serial_write_string("\n");
}

static void heap_add_region(void *base, uint32_t pages)
{
    const uint64_t bytes = (uint64_t)pages * PAGE_SIZE;
    memory_block_t *fence = (memory_block_t *)base;
    memory_block_t *block = fence + 1;

    fence->magic        = HEAP_MAGIC_FENCE;
    fence->size         = 0;
    fence->is_free      = 0;
    fence->is_sensitive = 0;
    fence->next         = block;
    block->magic        = HEAP_MAGIC_FREE;
    block->size         = bytes - 2u * sizeof(memory_block_t);
    block->is_free      = 1;
    block->is_sensitive = 0;
    block->prev         = fence;

    fence->prev = NULL;
    block->next = heap_start;
    if (heap_start != NULL) {
        heap_start->prev = block;
    }
    heap_start       = fence;
    heap_search_hint = block;

    uint32_t slot = 0;
    while (slot < heap_region_count && heap_regions[slot].end != 0u) ++slot;
    heap_regions[slot].start = (uintptr_t)base;
    __atomic_store_n(&heap_regions[slot].end, (uintptr_t)base + bytes, __ATOMIC_RELEASE);
    if (slot == heap_region_count) {
        __atomic_store_n(&heap_region_count, heap_region_count + 1u, __ATOMIC_RELEASE);
    }
    heap_total_bytes += bytes;
}

static int heap_owns(uintptr_t addr)
{
    const uint32_t n = __atomic_load_n(&heap_region_count, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < n; ++i) {
        if (addr >= heap_regions[i].start + 2u * sizeof(memory_block_t) &&
            addr < heap_regions[i].end) {
            return 1;
        }
    }
    return 0;
}

static int heap_has_region_slot(void)
{
    if (heap_region_count < HEAP_MAX_REGIONS) return 1;
    for (uint32_t i = 0; i < HEAP_MAX_REGIONS; ++i) {
        if (heap_regions[i].end == 0u) return 1;
    }
    return 0;
}

static void *heap_detach_region(memory_block_t *block, uint32_t *pages_out)
{
    memory_block_t *fence = block->prev;
    if (fence == NULL || fence->magic != HEAP_MAGIC_FENCE) return NULL;
    for (uint32_t i = 0; i < heap_region_count; ++i) {
        if (heap_regions[i].end == 0u || heap_regions[i].start != (uintptr_t)fence) continue;
        const uint64_t bytes = heap_regions[i].end - heap_regions[i].start;
        if (block->size != bytes - 2u * sizeof(memory_block_t) ||
            heap_total_bytes - bytes < used_memory + 2u * HEAP_HEADROOM_BYTES) {
            return NULL;
        }
        if (fence->prev != NULL) fence->prev->next = block->next;
        else heap_start = block->next;
        if (block->next != NULL) block->next->prev = fence->prev;
        heap_search_hint = heap_start;
        __atomic_store_n(&heap_regions[i].end, 0u, __ATOMIC_RELEASE);
        heap_regions[i].start = 0u;
        heap_total_bytes -= bytes;
        *pages_out = (uint32_t)(bytes / PAGE_SIZE);
        return fence;
    }
    return NULL;
}

int memory_heap_add(void *region, uint32_t pages)
{
    int added = 0;
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&heap_lock);
    if (heap_has_region_slot() && heap_total_bytes / PAGE_SIZE + pages <= heap_page_limit) {
        heap_add_region(region, pages);
        added = 1;
    }
    spinlock_unlock(&heap_lock);
    irq_restore(irq_flags);
    return added;
}

static int heap_grow(uint64_t size, int must, uint64_t least)
{
    const uint64_t need = (size + 2u * sizeof(memory_block_t) + PAGE_SIZE - 1u) / PAGE_SIZE;
    const uint64_t have = heap_total_bytes / PAGE_SIZE;
    if (need > heap_page_limit || have + need > heap_page_limit) {
        return 0;
    }
    if (!must && __atomic_load_n(&heap_growing, __ATOMIC_ACQUIRE) != 0u) {
        return 0;
    }
    uint64_t pages = have / 8u > HEAP_GROW_PAGES ? have / 8u : HEAP_GROW_PAGES;
    if (need > pages) pages = need;
    if (have + pages > heap_page_limit) {
        pages = heap_page_limit - have;
    }
    __atomic_add_fetch(&heap_growing, 1u, __ATOMIC_ACQ_REL);
    void *region = alloc_contiguous_pages((uint32_t)pages, 1);
    if (least < need) least = need;
    while (region == NULL && must && pages > least) {
        const uint64_t half = pages / 2u;
        pages = half >= HEAP_GROW_LEAST_PAGES && half > least ? half : least;
        region = alloc_contiguous_pages((uint32_t)pages, 1);
    }
    const int grown = region != NULL && memory_heap_add(region, (uint32_t)pages);
    if (region != NULL && !grown) {
        free_contiguous_pages(region, (uint32_t)pages);
    }
    __atomic_sub_fetch(&heap_growing, 1u, __ATOMIC_ACQ_REL);
    return grown;
}

void memory_init(void)
{
    if (heap_initialized) {
        return;
    }

    spinlock_init(&heap_lock);
    spinlock_init(&page_lock);

    uint32_t pages = heap_page_limit < HEAP_INITIAL_PAGES ? heap_page_limit
                                                          : HEAP_INITIAL_PAGES;
    void *region = alloc_contiguous_pages(pages, 1);
    while (region == NULL && pages > HEAP_PAGE_COUNT_MIN) {
        pages /= 2u;
        region = alloc_contiguous_pages(pages, 1);
    }
    if (region == NULL) {
        return;
    }
    heap_add_region(region, pages);
    heap_search_hint  = heap_start;

    heap_initialized  = 1;
    used_memory       = 0;
    g_oom_malloc      = 0;
    g_oom_pages       = 0;
}

static void *heap_alloc(uint64_t size, uint64_t least_grow_pages)
{
    if (!heap_initialized) return NULL;
    if (size == 0) return NULL;
    if (size > (uint64_t)heap_page_limit * PAGE_SIZE) {
        ++g_oom_malloc;
        return NULL;
    }
    size = align_up(size, MIN_ALLOC_ALIGN);
    if (used_memory + size + HEAP_HEADROOM_BYTES > heap_total_bytes) {
        (void)heap_grow(size, 0, 0u);
    }
    for (int tries = 0; tries < 2; ++tries) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&heap_lock);
        void *ptr = malloc_locked(size);
        spinlock_unlock(&heap_lock);
        irq_restore(irq_flags);
        if (ptr != NULL) return ptr;
        if (!heap_grow(size, 1, least_grow_pages)) break;
    }
    ++g_oom_malloc;
    return NULL;
}

void *malloc(uint64_t size)
{
    return heap_alloc(size, 0u);
}

void *malloc_unscattered(uint64_t size)
{
    return heap_alloc(size, HEAP_GROW_LEAST_PAGES);
}

void free(void *ptr)
{
    if (ptr == NULL) return;
    if (!heap_initialized || heap_start == NULL) return;
    uintptr_t addr = (uintptr_t)ptr;
    if (!heap_owns(addr)) return;
    memory_block_t *block = (memory_block_t *)(addr - sizeof(memory_block_t));
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&heap_lock);
    if (block->magic != HEAP_MAGIC || block->is_free) {
        spinlock_unlock(&heap_lock);
        irq_restore(irq_flags);
        serial_write_string("[OS] [mem] free() of a block that is not allocated\n");
        return;
    }
    block->is_free = 1;
    block->magic   = HEAP_MAGIC_FREE;
    used_memory   -= block->size;
    if (block->is_sensitive) {
        uint8_t *payload = (uint8_t *)ptr;
        for (uint64_t i = 0; i < block->size; i++) payload[i] = 0;
        block->is_sensitive = 0;
    }
    if (block->next != NULL && block->next->is_free) {
        block->size += sizeof(memory_block_t) + block->next->size;
        block->next  = block->next->next;
        if (block->next != NULL) {
            block->next->prev = block;
        }
    }
    if (block->prev != NULL && block->prev->is_free) {
        block->prev->size += sizeof(memory_block_t) + block->size;
        block->prev->next = block->next;
        if (block->next != NULL) {
            block->next->prev = block->prev;
        }
        block = block->prev;
    }
    heap_search_hint = block;
    uint32_t spare_pages = 0;
    void *spare = heap_detach_region(block, &spare_pages);
    spinlock_unlock(&heap_lock);
    irq_restore(irq_flags);
    if (spare != NULL) {
        free_contiguous_pages(spare, spare_pages);
    }
}

void *malloc_sensitive(uint64_t size) {
    void *ptr = malloc(size);
    if (ptr == NULL) return NULL;
    memory_block_t *block = (memory_block_t *)((uintptr_t)ptr - sizeof(memory_block_t));
    block->is_sensitive = 1;
    return ptr;
}

void free_sensitive(void *ptr) {
    if (ptr == NULL) return;
    memory_block_t *block = (memory_block_t *)((uintptr_t)ptr - sizeof(memory_block_t));
    if (block->magic == HEAP_MAGIC) block->is_sensitive = 1;
    free(ptr);
}

void *calloc(uint64_t num, uint64_t size) {
    if (num != 0 && size > UINT64_MAX / num) return NULL;
    uint64_t total_size = num * size;
    void *ptr = malloc(total_size);
    if (ptr != NULL) {
        memset(ptr, 0, total_size);
    }
    return ptr;
}

void *realloc(void *ptr, uint64_t new_size) {
    if (ptr == NULL) return malloc(new_size);
    if (new_size == 0) { free(ptr); return NULL; }
    if (new_size > (uint64_t)heap_page_limit * PAGE_SIZE || !heap_owns((uintptr_t)ptr)) {
        return NULL;
    }
    new_size = align_up(new_size, MIN_ALLOC_ALIGN);
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&heap_lock);
    memory_block_t *block = (memory_block_t *)((uintptr_t)ptr - sizeof(memory_block_t));
    if (block->magic != HEAP_MAGIC || block->is_free) {
        spinlock_unlock(&heap_lock);
        irq_restore(irq_flags);
        return NULL;
    }
    uint64_t old_size    = block->size;
    uint8_t  was_sensitive = block->is_sensitive;
    if (new_size <= old_size) {

        uint64_t before = block->size;
        split_block_if_needed(block, new_size);
        if (block->size < before) {
            used_memory -= (before - block->size);
        }
        spinlock_unlock(&heap_lock);
        irq_restore(irq_flags);
        return ptr;
    }
    if (block->next != NULL && block->next->is_free && block->size + sizeof(memory_block_t) + block->next->size >= new_size) {

        memory_block_t *absorbed = block->next;
        uint64_t added = sizeof(memory_block_t) + absorbed->size;
        block->size += added;
        block->next  = absorbed->next;
        if (block->next != NULL) {
            block->next->prev = block;
        }

        if (heap_search_hint == absorbed) {
            heap_search_hint = block;
        }
        used_memory += added;
        {

            uint64_t before = block->size;
            split_block_if_needed(block, new_size);
            if (block->size < before) {
                used_memory -= (before - block->size);
            }
        }
        spinlock_unlock(&heap_lock);
        irq_restore(irq_flags);
        return ptr;
    }
    spinlock_unlock(&heap_lock);
    irq_restore(irq_flags);
    void *new_ptr = malloc(new_size);
    if (new_ptr == NULL) return NULL;
    memcpy(new_ptr, ptr, old_size);
    if (was_sensitive) {
        memory_block_t *nb = (memory_block_t *)((uintptr_t)new_ptr - sizeof(memory_block_t));
        nb->is_sensitive = 1;
    }
    free(ptr);
    return new_ptr;
}

uint64_t get_total_memory_pages(void)
{
    return g_usable_pages != 0 ? g_usable_pages : g_max_pages;
}

uint64_t get_physical_address_pages(void) { return g_max_pages; }

uint64_t get_free_memory(void) {
    if (!heap_initialized) return 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&heap_lock);
    uint64_t free_memory = 0;
    memory_block_t *current = heap_start;
    while (current != NULL) {
        if (current->is_free) free_memory += current->size;
        current = current->next;
    }
    spinlock_unlock(&heap_lock);
    irq_restore(irq_flags);
    return free_memory;
}

uint64_t get_used_memory(void) {
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&heap_lock);
    uint64_t used = used_memory;
    spinlock_unlock(&heap_lock);
    irq_restore(irq_flags);
    return used;
}

static uint64_t (*g_page_reclaimer)(void);

void memory_set_page_reclaimer(uint64_t (*reclaim)(void))
{
    __atomic_store_n(&g_page_reclaimer, reclaim, __ATOMIC_RELEASE);
}

static int page_alloc_reclaim(void)
{
    uint64_t (*reclaim)(void) = __atomic_load_n(&g_page_reclaimer, __ATOMIC_ACQUIRE);
    return reclaim != NULL && reclaim() > 0u;
}

static void *alloc_page_once(void) {
    if (g_page_bitmap == NULL) return NULL;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    uint64_t page = page_bitmap_find_free_from_hint((uint64_t)page_alloc_hint);
    if (page != UINT64_MAX) {
        page_bitmap_set(page, 1u);
        page_alloc_hint  = (uint32_t)((page + 1ULL) % g_max_pages);
        spinlock_unlock(&page_lock);
        irq_restore(irq_flags);
        return (void *)(page * PAGE_SIZE);
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
    return NULL;
}

void *alloc_page(void) {
    void *page = alloc_page_once();
    if (page == NULL && page_alloc_reclaim()) {
        page = alloc_page_once();
    }
    if (page == NULL) ++g_oom_pages;
    return page;
}

static uint64_t find_run_below(uint64_t low, uint64_t *top, uint32_t want, uint32_t *got)
{
    const uint64_t *words = (const uint64_t *)g_page_bitmap;
    uint64_t highest_free = UINT64_MAX;
    uint64_t start = 0;
    uint32_t best = 0;
    uint32_t run = 0;
    for (uint64_t next = *top; next > low && best < want;) {
        const uint64_t page = next - 1u;
        if (highest_free != UINT64_MAX && highest_free - page > MOVABLE_SCAN_PAGES) {
            break;
        }
        if ((page & 63u) == 63u && words[page >> 6] == UINT64_MAX) {
            run = 0;
            next = page - 63u;
            continue;
        }
        next = page;
        if (page_bitmap_get(page) != 0u) {
            run = 0;
            continue;
        }
        if (highest_free == UINT64_MAX) {
            highest_free = page;
        }
        if (++run > best) {
            best = run;
            start = page;
        }
    }
    *top = best == 0u ? low : highest_free < start + best ? start : highest_free + 1u;
    *got = best;
    return start;
}

static uint64_t find_run_from_top_locked(uint32_t want, uint32_t *got)
{
    uint64_t top = g_movable_top < g_max_pages ? g_movable_top + 1u : g_max_pages;
    const uint64_t start = find_run_below(0u, &top, want, got);
    if (*got != 0u) {
        g_movable_top = top != 0u ? top - 1u : 0u;
    }
    return start;
}

static uint64_t take_pooled_locked(node_range_t *range)
{
    const uint64_t page = bitmap_find_free_between(g_user_pool_bitmap, range->pool_from, range->end);
    range->pool_from = page != UINT64_MAX ? page + 1u : range->end;
    if (page != UINT64_MAX) {
        bitmap_set(g_user_pool_bitmap, page, 1u);
        --g_user_pool_free;
    }
    return page;
}

static uint64_t take_run_locked(node_range_t *range, uint32_t want, uint32_t *got)
{
    const uint64_t start = find_run_below(range->first, &range->top, want, got);
    for (uint32_t i = 0; i < *got; ++i) {
        page_bitmap_set(start + i, 1u);
    }
    return *got != 0u ? start : UINT64_MAX;
}

void *memory_take_on_node(uint32_t node, uint32_t want, uint32_t *got, int user_only_too)
{
    uint64_t page = UINT64_MAX;
    *got = 0u;
    if (g_page_bitmap == NULL || want == 0u) {
        return NULL;
    }
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    for (uint32_t i = 0; user_only_too && page == UINT64_MAX && i < g_node_range_count; ++i) {
        if (g_node_ranges[i].node == node) {
            page = take_pooled_locked(&g_node_ranges[i]);
            *got = page != UINT64_MAX ? 1u : 0u;
        }
    }
    for (uint32_t i = g_node_range_count; page == UINT64_MAX && i > 0u; --i) {
        if (g_node_ranges[i - 1u].node == node) {
            page = take_run_locked(&g_node_ranges[i - 1u], want, got);
        }
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
    return page != UINT64_MAX ? (void *)(uintptr_t)(page * PAGE_SIZE) : NULL;
}

static uint64_t boot_map_usable_between(uint64_t first, uint64_t end)
{
    uint64_t pages = 0;
    for (size_t at = 0; g_boot_map != NULL && g_boot_map_step != 0u &&
                        at + g_boot_map_step <= g_boot_map_size; at += g_boot_map_step) {
        const efi_memory_desc_t *desc = (const efi_memory_desc_t *)(g_boot_map + at);
        const uint64_t low = desc->PhysicalStart / PAGE_SIZE;
        const uint64_t high = low + desc->NumberOfPages;
        const uint64_t from = low > first ? low : first;
        const uint64_t to = high < end ? high : end;
        if (from < to && (desc->Type == EFI_CONVENTIONAL_MEMORY ||
                          desc->Type == EFI_BOOT_SERVICES_CODE ||
                          desc->Type == EFI_BOOT_SERVICES_DATA)) {
            pages += to - from;
        }
    }
    return pages;
}

void memory_add_node_range(uint32_t node, uint64_t base, uint64_t size)
{
    const uint64_t first = base / PAGE_SIZE;
    uint64_t end = (base + size) / PAGE_SIZE;
    if (end > g_max_pages) end = g_max_pages;
    if (first >= end || g_node_range_count >= NODE_RANGES_MAX || node_range_of(first) != NULL) {
        return;
    }
    uint32_t at = g_node_range_count;
    for (; at != 0u && g_node_ranges[at - 1u].first > first; --at) {
        g_node_ranges[at] = g_node_ranges[at - 1u];
    }
    g_node_ranges[at] = (node_range_t){ .first = first, .end = end, .top = end, .pool_from = first,
                                        .usable = boot_map_usable_between(first, end), .node = node };
    ++g_node_range_count;
}

uint32_t memory_node_of(uint64_t phys)
{
    const node_range_t *range = node_range_of(phys / PAGE_SIZE);
    return range != NULL ? range->node : 0u;
}

static uint64_t free_between(const uint8_t *bitmap, uint64_t first, uint64_t end)
{
    uint64_t pages = 0;
    for (uint64_t page = first; page < end;) {
        const uint64_t next = (page | 63u) + 1u;
        uint64_t word = ~((const uint64_t *)bitmap)[page >> 6] & ~((1ULL << (page & 63u)) - 1ULL);
        if (next > end) word &= (1ULL << (end & 63u)) - 1ULL;
        pages += bits_set(word);
        page = next;
    }
    return pages;
}

void memory_node_pages(uint32_t node, uint64_t *total, uint64_t *unused)
{
    *total = 0;
    *unused = 0;
    if (g_node_range_count == 0u) {
        *total = node == 0u ? g_usable_pages : 0u;
        *unused = node == 0u ? memory_free_pages() : 0u;
        return;
    }
    for (uint32_t i = 0; i < g_node_range_count; ++i) {
        const node_range_t *range = &g_node_ranges[i];
        if (range->node == node) {
            *total += range->usable;
            *unused += free_between(g_page_bitmap, range->first, range->end) +
                       free_between(g_user_pool_bitmap, range->first, range->end);
        }
    }
}

static void *alloc_movable_once(uint32_t want, uint32_t *got)
{
    *got = 0u;
    if (g_page_bitmap == NULL || g_max_pages == 0u || want == 0u) {
        return NULL;
    }
    const uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    const uint64_t start = find_run_from_top_locked(want, got);
    for (uint32_t i = 0; i < *got; ++i) {
        page_bitmap_set(start + i, 1u);
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
    return *got != 0u ? (void *)(uintptr_t)(start * PAGE_SIZE) : NULL;
}

void *alloc_movable_pages(uint32_t want, uint32_t *got)
{
    void *pages = numa_is_active() ? numa_take_pages(want, got, false) : NULL;
    if (pages == NULL) pages = alloc_movable_once(want, got);
    if (pages == NULL && page_alloc_reclaim()) {
        pages = alloc_movable_once(want, got);
    }
    if (pages == NULL) ++g_oom_pages;
    return pages;
}

static void *alloc_any_user_frame(void)
{
    if (g_user_pool_free != 0u) {
        const uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&page_lock);
        const uint64_t page = g_user_pool_free != 0u
            ? bitmap_find_free(g_user_pool_bitmap, g_user_pool_hint) : UINT64_MAX;
        if (page != UINT64_MAX) {
            bitmap_set(g_user_pool_bitmap, page, 1u);
            --g_user_pool_free;
            g_user_pool_hint = page + 1u < g_max_pages ? page + 1u : 0u;
        }
        spinlock_unlock(&page_lock);
        irq_restore(irq_flags);
        if (page != UINT64_MAX) {
            return (void *)(uintptr_t)(page * PAGE_SIZE);
        }
    }
    uint32_t got = 0;
    return alloc_movable_pages(1u, &got);
}

void *alloc_user_frame(void)
{
    uint32_t got = 0;
    void *frame = numa_is_active() ? numa_take_pages(1u, &got, true) : NULL;
    return frame != NULL ? frame : alloc_any_user_frame();
}

void *alloc_user_page(uint64_t address)
{
    void *frame = numa_is_active() ? numa_take_user_page(address) : NULL;
    if (frame == NULL) {
        frame = alloc_any_user_frame();
    }
    if (frame != NULL) {
        cgroup_charge_frame((uint64_t)(uintptr_t)frame, false);
    }
    return frame;
}

static void *alloc_contiguous_once(uint32_t page_count, uint32_t align_pages) {
    if (g_page_bitmap == NULL || page_count == 0) {
        return NULL;
    }
    if ((uint64_t)page_count > g_max_pages) {
        return NULL;
    }
    if (align_pages == 0) align_pages = 1;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    uint64_t limit = g_max_pages - (uint64_t)page_count;
    uint64_t start = align_page_index_up((uint64_t)page_alloc_hint, align_pages);
    if (start > limit) start = 0;
    uint64_t wrapped_limit = start;
    int wrapped = 0;
    while (start <= limit) {
        if (wrapped && start >= wrapped_limit) break;
        if (page_bitmap_get(start) != 0u) {
            uint64_t next = page_bitmap_find_free_from_hint(start + 1ULL);
            if (next == UINT64_MAX || next <= start) {
                if (wrapped) break;
                start = 0;
                wrapped = 1;
                continue;
            }
            start = align_page_index_up(next, align_pages);
            if (start > limit) {
                if (wrapped) break;
                start = 0;
                wrapped = 1;
            }
            continue;
        }
        uint32_t run = 1;
        while (run < page_count && page_bitmap_get(start + run) == 0u) ++run;
        if (run != page_count) { start += run; continue; }
        for (uint32_t i = 0; i < page_count; ++i) page_bitmap_set(start + i, 1u);
        page_alloc_hint = (uint32_t)((start + page_count) % g_max_pages);
        spinlock_unlock(&page_lock);
        irq_restore(irq_flags);
        return (void *)((uintptr_t)start * PAGE_SIZE);
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
    return NULL;
}

void *alloc_contiguous_pages(uint32_t page_count, uint32_t align_pages) {
    void *pages = alloc_contiguous_once(page_count, align_pages);
    if (pages == NULL && page_alloc_reclaim()) {
        pages = alloc_contiguous_once(page_count, align_pages);
    }
    if (pages == NULL) ++g_oom_pages;
    return pages;
}

void memory_init_page_refcounts(void)
{
    if (g_page_refcount != NULL || g_max_pages == 0) {
        return;
    }
    spinlock_init(&g_page_refcount_lock);
    uint64_t bytes = g_max_pages;
    uint64_t need_pages = (bytes + PAGE_SIZE - 1ULL) / PAGE_SIZE;
    if (need_pages == 0 || need_pages > 0xFFFFFFFFULL) {
        return;
    }
    void *mem = alloc_contiguous_pages((uint32_t)need_pages, 1);
    if (mem == NULL) {
        return;
    }
    memset(mem, 0, (size_t)(need_pages * PAGE_SIZE));
    g_page_refcount = (uint8_t *)mem;
    g_page_refcount_pages = g_max_pages;
}

void pmm_page_ref_inc(uint64_t phys_addr)
{
    if (g_page_refcount == NULL) return;
    uint64_t idx = phys_addr / PAGE_SIZE;
    if (idx >= g_page_refcount_pages) return;
    uint64_t f = irq_save_disable();
    spinlock_lock(&g_page_refcount_lock);
    uint8_t v = g_page_refcount[idx];
    if (v < 2u) {
        g_page_refcount[idx] = 2u;
    } else if (v < 255u) {
        g_page_refcount[idx] = (uint8_t)(v + 1u);
    }
    spinlock_unlock(&g_page_refcount_lock);
    irq_restore(f);
}

uint32_t pmm_page_ref_dec(uint64_t phys_addr)
{
    if (g_page_refcount == NULL) return 0u;
    uint64_t idx = phys_addr / PAGE_SIZE;
    if (idx >= g_page_refcount_pages) return 0u;
    uint64_t f = irq_save_disable();
    spinlock_lock(&g_page_refcount_lock);
    uint8_t v = g_page_refcount[idx];
    uint32_t out;
    if (v <= 1u) {
        out = 0u;
    } else if (v == 255u) {
        out = 255u;
    } else {
        v = (uint8_t)(v - 1u);
        g_page_refcount[idx] = v;
        if (v == 1u) {
            g_page_refcount[idx] = 0u;
        }
        out = v;
    }
    spinlock_unlock(&g_page_refcount_lock);
    irq_restore(f);
    return out;
}

uint32_t pmm_page_ref_get(uint64_t phys_addr)
{
    if (g_page_refcount == NULL) return 0u;
    uint64_t idx = phys_addr / PAGE_SIZE;
    if (idx >= g_page_refcount_pages) return 0u;
    return g_page_refcount[idx];
}

static int page_ref_still_held(uint64_t page_num)
{
    if (g_page_refcount == NULL || page_num >= g_page_refcount_pages) {
        return 0;
    }
    uint64_t rf = irq_save_disable();
    spinlock_lock(&g_page_refcount_lock);
    uint8_t v = g_page_refcount[page_num];
    const int keep = v >= 2u;
    if (keep && v != 255u) {
        v = (uint8_t)(v - 1u);
        g_page_refcount[page_num] = (v == 1u) ? 0u : v;
    }
    spinlock_unlock(&g_page_refcount_lock);
    irq_restore(rf);
    return keep;
}

void free_page(void *addr) {
    if (addr == NULL || g_page_bitmap == NULL) return;
    uint64_t page_num = (uint64_t)(uintptr_t)addr / PAGE_SIZE;
    if (page_ref_still_held(page_num)) return;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    if (page_num < g_max_pages) {
        release_page_locked(page_num);
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
}

void free_contiguous_pages(void *addr, uint32_t page_count) {
    if (addr == NULL || page_count == 0 || g_page_bitmap == NULL) return;
    uint64_t start_page = (uint64_t)(uintptr_t)addr / PAGE_SIZE;
    if (start_page >= g_max_pages) return;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    uint64_t max_pages_left = g_max_pages - start_page;
    if ((uint64_t)page_count > max_pages_left) page_count = (uint32_t)max_pages_left;
    for (uint32_t i = 0; i < page_count; ++i) {
        if (!page_ref_still_held(start_page + i)) release_page_locked(start_page + i);
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
}

void memory_dump_virtual(const void *addr, uint32_t bytes) {
    if (addr == NULL || bytes == 0) return;
    (void)addr; (void)bytes;
}

void memory_dump_physical(uint64_t phys_addr, uint32_t bytes) {
    if (bytes == 0) return;
    memory_dump_virtual((const void *)(uintptr_t)phys_addr, bytes);
}

uint64_t memory_double_frees(void)
{
    return g_double_frees;
}
