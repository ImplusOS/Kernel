#include "Memory_Main.h"
#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "Debug/serial/Serial.h"
#include "smp/SMP_Main.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PAGE_SIZE 4096
#define MAX_PAGES_HARD_LIMIT 8388608ULL
#define MAX_ALLOC_PAGE_RECURSION_DEPTH 5

static uint8_t  *g_page_bitmap     = NULL;
static uint64_t  g_max_pages       = 0;
/* Sum of the E820 regions the PMM frees -- see init_physical_memory(). */
static uint64_t  g_usable_pages    = 0;
static uint32_t  g_alloc_page_recursion_depth[OS_CONFIG_SMP_MAX_CPUS] = {0};
int paging_swap_reclaim_one_page(void);

/* COW physical-page refcounts (see Memory_Main.h). NULL until
 * memory_init_page_refcounts() runs; one byte per physical frame. */
static uint8_t  *g_page_refcount   = NULL;
static uint64_t  g_page_refcount_pages = 0;
static spinlock_t g_page_refcount_lock;

extern char _kernel_start[];
extern char _kernel_end[];

#define PAGE_BITMAP_STATIC_SIZE 1048576U
#define PAGE_BITMAP_CAPACITY_PAGES ((uint64_t)PAGE_BITMAP_STATIC_SIZE * 8ULL)
static uint8_t g_page_bitmap_static[PAGE_BITMAP_STATIC_SIZE] __attribute__((aligned(8)));

/* Instrumentation: report a frame that goes back on the free list twice.
 * Off by default (one bitmap read per free); enable with
 * EXTRA_KERNEL_CFLAGS=-DPMM_DOUBLE_FREE_CHECK=1 while hunting corruption. */
#ifndef PMM_DOUBLE_FREE_CHECK
#define PMM_DOUBLE_FREE_CHECK 0
#endif

enum {
    EFI_LOADER_CODE        = 1,
    EFI_LOADER_DATA        = 2,
    EFI_BOOT_SERVICES_CODE = 3,
    EFI_BOOT_SERVICES_DATA = 4,
    EFI_CONVENTIONAL_MEMORY = 7
};

#define HEAP_MAGIC      0x1BADB002
#define HEAP_MAGIC_FREE 0x2BADB002
#define HEAP_MAGIC_FENCE 0x3BADB002     /* start of a region; never allocated */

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

/* The kernel heap: one region taken at boot and more added while it runs, so
 * that memory the kernel does not need stays with the programs. It holds the
 * kernel's own structures, small tmpfs files, the AF_UNIX and UDP receive
 * queues and the like -- under 20 MiB on an idle desktop, 100 MiB with Steam
 * running -- but a busy browser once ran a fixed 128 MiB out ("[mem] OOM at
 * malloc" with gigabytes of RAM free). It was then an eighth of the RAM up to
 * 1 GiB from the start, nearly all of it unused; that is the limit it may
 * grow to now (heap_page_limit).
 *
 * It grows when more than half would be in use: the allocator searches its
 * blocks one after another for a free one, which is quick only while there
 * is room. Regions are not given back. */
#define HEAP_PAGE_COUNT_MIN   4096U     /* 16 MiB */
#define HEAP_PAGE_COUNT_MAX   262144U   /* 1 GiB */
#define HEAP_INITIAL_PAGES    16384U    /* 64 MiB, if the limit allows */
#define HEAP_GROW_PAGES       8192U     /* 32 MiB at a time */
#define HEAP_MAX_REGIONS      64U

typedef struct {
    uintptr_t start;
    uintptr_t end;
} heap_region_t;

static heap_region_t     heap_regions[HEAP_MAX_REGIONS];
/* Regions are only ever added; a reader that sees the count sees them. */
static volatile uint32_t heap_region_count = 0;
static volatile uint32_t heap_growing      = 0;
static uint64_t          heap_total_bytes  = 0;
static uint32_t          heap_page_limit   = HEAP_PAGE_COUNT_MIN;

static spinlock_t heap_lock;
static spinlock_t page_lock;
static uint32_t   page_alloc_hint = 0;
static uint32_t   g_oom_malloc    = 0;
static uint32_t   g_oom_pages     = 0;

#define MIN_ALLOC_ALIGN    16u 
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

static inline uint8_t page_bitmap_get(uint64_t page_index)
{
    uint64_t byte_index = page_index >> 3;
    uint8_t bit_mask = (uint8_t)(1u << (page_index & 7u));
    return (uint8_t)((g_page_bitmap[byte_index] & bit_mask) != 0u);
}

static inline void page_bitmap_set(uint64_t page_index, uint8_t used)
{
    uint64_t byte_index = page_index >> 3;
    uint8_t bit_mask = (uint8_t)(1u << (page_index & 7u));
    if (used != 0u) {
        g_page_bitmap[byte_index] |= bit_mask;
    } else {
        g_page_bitmap[byte_index] &= (uint8_t)~bit_mask;
    }
}

/* 1 if the allocator still considers `phys` handed out, 0 if it is on the
 * free list, -1 if the address is outside the managed range. Diagnostic only:
 * a page table whose frame reads back as free has been freed while something
 * still points at it. */
int pmm_page_is_allocated(uint64_t phys)
{
    if (g_page_bitmap == NULL) {
        return -1;
    }
    uint64_t page_index = phys / PAGE_SIZE;
    if (page_index >= g_max_pages) {
        return -1;
    }
    return page_bitmap_get(page_index) ? 1 : 0;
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

/* Physical pages currently free. */
uint64_t memory_free_pages(void)
{
    if (g_page_bitmap == NULL || g_max_pages == 0) return 0;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    uint64_t free_pages = 0;
    uint64_t words = (g_max_pages + 63ULL) >> 6;
    for (uint64_t w = 0; w < words; ++w) {
        /* SWAR popcount: __builtin_popcountll lowers to libgcc's
         * __popcountdi2, which a freestanding kernel does not link. */
        uint64_t v = ~((const uint64_t *)g_page_bitmap)[w];
        v = v - ((v >> 1) & 0x5555555555555555ULL);
        v = (v & 0x3333333333333333ULL) + ((v >> 2) & 0x3333333333333333ULL);
        v = (v + (v >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
        free_pages += (v * 0x0101010101010101ULL) >> 56;
    }
    spinlock_unlock(&page_lock);
    irq_restore(irq_flags);
    return free_pages > g_max_pages ? g_max_pages : free_pages;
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

        /* What realloc() cuts off a shrinking block may lie right before a
         * free one. Two free neighbours are never merged later on. */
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

static uint64_t page_bitmap_find_free_from_hint(uint64_t hint)
{
    if (g_page_bitmap == NULL || g_max_pages == 0) {
        return UINT64_MAX;
    }

    uint64_t total_words = (g_max_pages + 63ULL) >> 6;
    uint64_t start_word = hint >> 6;

    for (uint64_t pass = 0; pass < total_words; ++pass) {
        uint64_t word_index = (start_word + pass) % total_words;
        uint64_t base_page = word_index << 6;
        uint64_t word = ((const uint64_t *)g_page_bitmap)[word_index];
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

static int is_usable_memory_type(uint32_t type)
{
    return (type == EFI_CONVENTIONAL_MEMORY);
}

void init_physical_memory(void *memory_map, size_t map_size, size_t desc_size,
                          uint64_t detected_pages)
{
    uint64_t max_pages = detected_pages;

    if ((max_pages == 0) && memory_map != NULL && desc_size != 0) {
        uint8_t *map = (uint8_t *)memory_map;
        for (size_t offset = 0; offset + desc_size <= map_size; offset += desc_size) {
            typedef struct {
                uint32_t Type; uint32_t Pad;
                uint64_t PhysicalStart;
                uint64_t VirtualStart;
                uint64_t NumberOfPages;
                uint64_t Attribute;
            } EFI_MEM_DESC;
            EFI_MEM_DESC *desc = (EFI_MEM_DESC *)(map + offset);
            uint64_t end_page = (desc->PhysicalStart / PAGE_SIZE) + desc->NumberOfPages;
            if (end_page > max_pages) max_pages = end_page;
        }
    }

    if (max_pages == 0 || max_pages > MAX_PAGES_HARD_LIMIT) {
        max_pages = MAX_PAGES_HARD_LIMIT;
    }
    if (max_pages > PAGE_BITMAP_CAPACITY_PAGES) {
        max_pages = PAGE_BITMAP_CAPACITY_PAGES;
    }

    g_max_pages   = max_pages;
    g_page_bitmap = g_page_bitmap_static;

    memset(g_page_bitmap, 0xFF, PAGE_BITMAP_STATIC_SIZE);

    /* g_max_pages is the *address* limit, not the amount of RAM: it is the
     * highest end address over every descriptor, so on QEMU's pc machine
     * (-m 8192) it lands at 9,216 MiB because the 1,024 MiB PCI hole between
     * the below-4G and above-4G chunks sits inside that range. Every report
     * built on "total = g_max_pages" therefore showed 9,216 MiB of memory and
     * counted the hole as used. g_usable_pages is the sum of the regions the
     * PMM actually frees -- that is what "total" has to mean when it is
     * subtracted from to get "used". g_max_pages stays as it is: page indices
     * still have to be valid up to the top of the map. */
    g_usable_pages = 0;
    if (memory_map != NULL && desc_size != 0) {
        uint8_t *map = (uint8_t *)memory_map;
        for (size_t offset = 0; offset + desc_size <= map_size; offset += desc_size) {
            typedef struct {
                uint32_t Type; uint32_t Pad;
                uint64_t PhysicalStart;
                uint64_t VirtualStart;
                uint64_t NumberOfPages;
                uint64_t Attribute;
            } EFI_MEM_DESC;
            EFI_MEM_DESC *desc = (EFI_MEM_DESC *)(map + offset);
            if (is_usable_memory_type(desc->Type)) {
                uint64_t start_page = desc->PhysicalStart / PAGE_SIZE;
                mark_pages(start_page, desc->NumberOfPages, 0);
                g_usable_pages += desc->NumberOfPages;
            }
        }
    }

    uint64_t kernel_start_page = ((uint64_t)(uintptr_t)_kernel_start) / PAGE_SIZE;
    uint64_t kernel_end_page   = (((uint64_t)(uintptr_t)_kernel_end) + PAGE_SIZE - 1) / PAGE_SIZE;
    mark_pages(kernel_start_page, kernel_end_page - kernel_start_page, 1);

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

/* Append `pages` pages at `base` to the heap. The region's first block is an
 * empty one that is never free: blocks of different regions are neighbours in
 * the list but not in memory, and it keeps free() and realloc() from merging
 * across the gap. Caller holds heap_lock (or is memory_init()). */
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

    /* In front of the older regions: their last block need not be looked
     * for, and the new room is found first. */
    fence->prev = NULL;
    block->next = heap_start;
    if (heap_start != NULL) {
        heap_start->prev = block;
    }
    heap_start       = fence;
    heap_search_hint = block;

    heap_regions[heap_region_count].start = (uintptr_t)base;
    heap_regions[heap_region_count].end   = (uintptr_t)base + bytes;
    __atomic_store_n(&heap_region_count, heap_region_count + 1u, __ATOMIC_RELEASE);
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

/* Another region, big enough for an allocation of `size` bytes. Called
 * without heap_lock: the page allocator has its own. With `must` the caller
 * has found no free block at all; otherwise this is only growing early and
 * gives way to another CPU doing the same. Returns 1 when the heap grew. */
static int heap_grow(uint64_t size, int must)
{
    const uint64_t need = (size + 2u * sizeof(memory_block_t) + PAGE_SIZE - 1u) / PAGE_SIZE;
    const uint64_t have = heap_total_bytes / PAGE_SIZE;
    if (need > heap_page_limit || have + need > heap_page_limit) {
        return 0;
    }
    if (!must && __atomic_load_n(&heap_growing, __ATOMIC_ACQUIRE) != 0u) {
        return 0;
    }
    uint64_t pages = need > HEAP_GROW_PAGES ? need : HEAP_GROW_PAGES;
    if (have + pages > heap_page_limit) {
        pages = heap_page_limit - have;
    }
    __atomic_add_fetch(&heap_growing, 1u, __ATOMIC_ACQ_REL);
    void *region = alloc_contiguous_pages((uint32_t)pages, 1);
    if (region == NULL && must && pages > need) {
        pages  = need;
        region = alloc_contiguous_pages((uint32_t)pages, 1);
    }
    int grown = 0;
    if (region != NULL) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&heap_lock);
        if (heap_region_count < HEAP_MAX_REGIONS) {
            heap_add_region(region, (uint32_t)pages);
            grown = 1;
        }
        spinlock_unlock(&heap_lock);
        irq_restore(irq_flags);
        if (!grown) {
            free_contiguous_pages(region, (uint32_t)pages);
        }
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
        pages /= 2u;                /* no run that long: settle for half */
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
    for (uint32_t i = 0; i < OS_CONFIG_SMP_MAX_CPUS; ++i) {
        g_alloc_page_recursion_depth[i] = 0;
    }
}

void *malloc(uint64_t size)
{
    if (!heap_initialized) return NULL;
    if (size == 0) return NULL;
    size = align_up(size, MIN_ALLOC_ALIGN);
    if (size > (uint64_t)heap_page_limit * PAGE_SIZE) {
        ++g_oom_malloc;
        return NULL;
    }
    if ((used_memory + size) * 2u > heap_total_bytes) {
        (void)heap_grow(size, 0);
    }
    for (int tries = 0; tries < 2; ++tries) {
        uint64_t irq_flags = irq_save_disable();
        spinlock_lock(&heap_lock);
        void *ptr = malloc_locked(size);
        spinlock_unlock(&heap_lock);
        irq_restore(irq_flags);
        if (ptr != NULL) return ptr;
        if (!heap_grow(size, 1)) break;
    }
    ++g_oom_malloc;
    return NULL;
}

void free(void *ptr)
{
    if (ptr == NULL) return;
    if (!heap_initialized || heap_start == NULL) return;
    uintptr_t addr = (uintptr_t)ptr;
    if (!heap_owns(addr)) return;
    memory_block_t *block = (memory_block_t *)(addr - sizeof(memory_block_t));
    if (block->magic != HEAP_MAGIC) return;
    if (block->is_free) return;
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&heap_lock);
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
    spinlock_unlock(&heap_lock);
    irq_restore(irq_flags);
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
        /* A shrink really is a shrink: split_block_if_needed() hands the tail
         * back to the free list, but used_memory was credited with the whole
         * old size at malloc() time and only free() ever debits it. Without
         * the debit below every shrinking realloc() leaves (old - new) bytes
         * counted forever, and Chromium shrinks vectors constantly -- which is
         * how the kernel-heap figure the GUI and PerfProbe print reached
         * 15 GB on an 8 GB machine. */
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
        /* Absorb the free neighbour. Unlinking it means fixing BOTH ends of
         * the splice: leaving the following block's prev pointing at the
         * absorbed header left a pointer into what is now payload, and the
         * first free() that tried to coalesce backwards through it wrote a
         * block address into user data -- or, when the stale pointer was
         * itself read out of payload, into an arbitrary address (a kernel
         * #PF in free()). free() below gets this right; this path did not.
         * A grow-in-place is exactly what a repeatedly extended tmpfs file
         * does, so building a fontconfig cache under /tmp was enough to
         * corrupt the kernel heap. */
        memory_block_t *absorbed = block->next;
        uint64_t added = sizeof(memory_block_t) + absorbed->size;
        block->size += added;
        block->next  = absorbed->next;
        if (block->next != NULL) {
            block->next->prev = block;
        }
        /* The allocator's rotating start point must not be left inside the
         * block that just stopped existing. */
        if (heap_search_hint == absorbed) {
            heap_search_hint = block;
        }
        used_memory += added;
        {
            /* Same debit as the shrink path above: the absorb may leave the
             * block larger than requested, and the tail split off here would
             * otherwise stay counted as in use. */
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

/* Amount of RAM, for reports. Falls back to the address limit when the boot
 * path supplied no memory map (nothing was counted, so the limit is all we
 * have). Use get_physical_address_pages() instead when the question is "how
 * high can a physical address be" -- that one still has to include the PCI
 * hole. */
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

void *alloc_page(void) {
    if (g_page_bitmap == NULL) return NULL;
    uint32_t cpu_id = smp_get_current_cpu_id();
    if (cpu_id >= OS_CONFIG_SMP_MAX_CPUS) cpu_id = 0;
    if (g_alloc_page_recursion_depth[cpu_id] >= MAX_ALLOC_PAGE_RECURSION_DEPTH) {
        ++g_oom_pages;
        return NULL;
    }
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
    ++g_alloc_page_recursion_depth[cpu_id];
    int reclaim_result = paging_swap_reclaim_one_page();
    --g_alloc_page_recursion_depth[cpu_id];
    if (reclaim_result > 0) return alloc_page();
    ++g_oom_pages;
    return NULL;
}

void *alloc_contiguous_pages(uint32_t page_count, uint32_t align_pages) {
    if (g_page_bitmap == NULL || page_count == 0) {
        return NULL;
    }
    if ((uint64_t)page_count > g_max_pages) {
        return NULL;
    }
    uint32_t cpu_id = smp_get_current_cpu_id();
    if (cpu_id >= OS_CONFIG_SMP_MAX_CPUS) cpu_id = 0;
    if (g_alloc_page_recursion_depth[cpu_id] >= MAX_ALLOC_PAGE_RECURSION_DEPTH) {
        ++g_oom_pages;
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
    ++g_alloc_page_recursion_depth[cpu_id];
    int reclaim_result = paging_swap_reclaim_one_page();
    --g_alloc_page_recursion_depth[cpu_id];
    if (reclaim_result > 0) return alloc_contiguous_pages(page_count, align_pages);
    ++g_oom_pages;
    return NULL;
}

void memory_init_page_refcounts(void)
{
    if (g_page_refcount != NULL || g_max_pages == 0) {
        return;
    }
    spinlock_init(&g_page_refcount_lock);
    uint64_t bytes = g_max_pages; /* one uint8 per frame */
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
        g_page_refcount[idx] = 2u; /* 0/1 (single owner) -> 2 (now shared) */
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
        out = 0u;                     /* was single owner already */
    } else if (v == 255u) {
        out = 255u;                   /* saturated: never reclaim */
    } else {
        v = (uint8_t)(v - 1u);
        g_page_refcount[idx] = v;
        if (v == 1u) {
            g_page_refcount[idx] = 0u; /* back to single owner */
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

void free_page(void *addr) {
    if (addr == NULL || g_page_bitmap == NULL) return;
    uint64_t page_num = (uint64_t)(uintptr_t)addr / PAGE_SIZE;
    /* If this frame is COW-shared by more than one address space, just drop a
     * reference and keep it allocated for the remaining owner(s). */
    if (g_page_refcount != NULL && page_num < g_page_refcount_pages) {
        uint64_t rf = irq_save_disable();
        spinlock_lock(&g_page_refcount_lock);
        uint8_t v = g_page_refcount[page_num];
        int keep = 0;
        if (v >= 2u) {
            if (v == 255u) {
                keep = 1;                 /* saturated: leak rather than corrupt */
            } else {
                v = (uint8_t)(v - 1u);
                g_page_refcount[page_num] = (v == 1u) ? 0u : v;
                keep = (v >= 1u);
            }
        }
        spinlock_unlock(&g_page_refcount_lock);
        irq_restore(rf);
        if (keep) {
            return;
        }
    }
    uint64_t irq_flags = irq_save_disable();
    spinlock_lock(&page_lock);
    if (page_num < g_max_pages) {
#if PMM_DOUBLE_FREE_CHECK
        /* A frame that is already free going back on the free list a second
         * time is not a no-op: the next two alloc_page() calls then hand the
         * SAME frame to two different owners and whichever loses the race
         * gets its data overwritten -- which reads as a random heap
         * corruption in whichever process that was.  Catch it at the source
         * rather than three subsystems later. */
        if (page_bitmap_get(page_num) == 0u) {
            serial_write_string("[pmm] double-free page=0x");
            serial_write_uint64(page_num);
            serial_write_string(" pid=0x");
            serial_write_uint64((uint64_t)(uint32_t)current_pid_get());
            serial_write_char('\n');
        }
#endif
        page_bitmap_set(page_num, 0u);
        if (page_num < (uint64_t)page_alloc_hint) page_alloc_hint = (uint32_t)page_num;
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
    for (uint32_t i = 0; i < page_count; ++i) page_bitmap_set(start_page + i, 0u);
    if (start_page < (uint64_t)page_alloc_hint) page_alloc_hint = (uint32_t)start_page;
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
