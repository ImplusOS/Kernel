#include "Compact.h"

#include "Core/Process/Cgroup.h"
#include "Core/Memory/FileMap.h"
#include "Core/Memory/Swap.h"
#include "Core/Timer/Timer.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include <stddef.h>
#include <string.h>

#define COMPACT_HEAP_PAGES 256u
#define COMPACT_MOST_PAGES 16384u
#define COMPACT_SPARE_PAGES 64u
#define COMPACT_TURNS 6u
#define COMPACT_SHARERS_MAX 200u
#define COMPACT_PAUSE_NS (250ull * 1000ull * 1000ull)

typedef struct {
    uint8_t *movable;
    uint8_t *stuck;
    uint64_t first;
    uint64_t count;
    uint64_t missing;
    uint8_t held[COMPACT_MOST_PAGES];
    uint32_t copy[COMPACT_MOST_PAGES];
} compact_job_t;

static uint8_t *g_page_maps;
static uint64_t g_pause_until_ns;
static uint64_t g_succeeded;
static uint64_t g_failed;

static bool in_window(const compact_job_t *job, uint64_t page)
{
    return page >= job->first && page - job->first < job->count;
}

static bool map_has(const uint8_t *map, uint64_t page)
{
    return (map[page / 8u] & (1u << (page % 8u))) != 0u;
}

static void map_add(uint8_t *map, uint64_t page)
{
    map[page / 8u] |= (uint8_t)(1u << (page % 8u));
}

static void hold_page(compact_job_t *job, uint64_t index)
{
    job->held[index] = 1u;
    --job->missing;
}

static uint64_t note_movable(void *context, uint64_t phys)
{
    compact_job_t *job = context;
    const uint64_t page = phys / PAGE_SIZE;
    if (page < get_physical_address_pages() && pmm_page_ref_get(phys) < COMPACT_SHARERS_MAX) {
        map_add(job->movable, page);
    }
    return 0u;
}

static uint64_t copy_page(compact_job_t *job, uint64_t phys)
{
    const bool cached = filemap_frame_is_cached(phys);
    uint64_t target = 0;
    do {
        uint32_t got = 0;
        void *fresh = cached ? alloc_movable_pages(1u, &got) : alloc_user_frame();
        if (fresh == NULL) {
            return 0u;
        }
        target = (uint64_t)(uintptr_t)fresh;
        if (in_window(job, target / PAGE_SIZE)) {
            hold_page(job, target / PAGE_SIZE - job->first);
        }
    } while (in_window(job, target / PAGE_SIZE));
    memcpy(user_page_ptr(target), user_page_ptr(phys), PAGE_SIZE);
    cgroup_move_frame(phys, target);
    return target;
}

static uint64_t move_from_window(void *context, uint64_t phys)
{
    compact_job_t *job = context;
    const uint64_t page = phys / PAGE_SIZE;
    if (!in_window(job, page) || !map_has(job->movable, page) ||
        job->held[page - job->first] != 0u) {
        return 0u;
    }
    const uint64_t index = page - job->first;
    uint64_t target = (uint64_t)job->copy[index] * PAGE_SIZE;
    if (target != 0u) {
        pmm_page_ref_inc(target);
    } else {
        target = copy_page(job, phys);
        if (target == 0u) {
            return 0u;
        }
        job->copy[index] = (uint32_t)(target / PAGE_SIZE);
    }
    if (pmm_page_ref_dec(phys) == 0u) {
        hold_page(job, index);
    }
    return target;
}

static bool page_is_movable(const compact_job_t *job, uint64_t page)
{
    return map_has(job->movable, page) && !map_has(job->stuck, page);
}

static bool choose_window(compact_job_t *job, uint64_t count)
{
    const uint64_t total = get_physical_address_pages();
    uint64_t run = 0;
    uint64_t cost = 0;
    uint64_t best_cost = UINT64_MAX;
    for (uint64_t page = 0; page < total; ++page) {
        const bool used = pmm_page_is_allocated(page * PAGE_SIZE) != 0;
        if (pmm_page_is_user_only(page * PAGE_SIZE) || (used && !page_is_movable(job, page))) {
            run = 0;
            cost = 0;
            continue;
        }
        ++run;
        cost += used ? 1u : 0u;
        if (run > count) {
            cost -= pmm_page_is_allocated((page - count) * PAGE_SIZE) != 0 ? 1u : 0u;
            run = count;
        }
        if (run == count && cost < best_cost) {
            best_cost = cost;
            job->first = page + 1u - count;
        }
    }
    return best_cost != UINT64_MAX;
}

static void *empty_window(compact_job_t *job, uint64_t count)
{
    job->count = count;
    job->missing = count;
    memset(job->held, 0, sizeof(job->held));
    memset(job->copy, 0, sizeof(job->copy));
    for (uint64_t i = 0; i < count; ++i) {
        if (pmm_reserve_free_page((job->first + i) * PAGE_SIZE) == 0) {
            hold_page(job, i);
        }
    }
    if (job->missing != 0u) {
        swap_visit_movable(move_from_window, job);
    }
    if (job->missing == 0u) {
        return (void *)(uintptr_t)(job->first * PAGE_SIZE);
    }
    for (uint64_t i = 0; i < count; ++i) {
        if (job->held[i] != 0u) {
            free_page((void *)(uintptr_t)((job->first + i) * PAGE_SIZE));
        } else {
            map_add(job->stuck, job->first + i);
        }
    }
    return NULL;
}

static uint64_t page_map_bytes(void)
{
    return get_physical_address_pages() / 8u + 1u;
}

void memory_compact_init(void)
{
    g_page_maps = alloc_contiguous_pages((uint32_t)(2u * page_map_bytes() / PAGE_SIZE + 1u), 1u);
}

void memory_compact_get_stats(uint64_t *succeeded, uint64_t *failed)
{
    *succeeded = g_succeeded;
    *failed = g_failed;
}

uint8_t *memory_compact_scratch(void)
{
    if (g_page_maps != NULL) {
        memset(g_page_maps, 0, (size_t)page_map_bytes());
    }
    return g_page_maps;
}

static void *make_region(uint64_t pages)
{
    static compact_job_t job;
    job.movable = g_page_maps;
    job.stuck = g_page_maps + page_map_bytes();
    memset(job.stuck, 0, (size_t)page_map_bytes());
    for (uint32_t turn = 0; turn < COMPACT_TURNS; ++turn) {
        memset(job.movable, 0, (size_t)page_map_bytes());
        swap_visit_movable(note_movable, &job);
        void *region = choose_window(&job, pages) ? empty_window(&job, pages) : NULL;
        if (region != NULL) {
            return region;
        }
    }
    return NULL;
}

void *memory_compact_alloc(uint64_t pages)
{
    if (g_page_maps == NULL || pages == 0u || pages > COMPACT_MOST_PAGES ||
        timer_monotonic_ns() < g_pause_until_ns) {
        return NULL;
    }
    swap_make_room(pages + COMPACT_SPARE_PAGES);
    if (!swap_exclusive_begin()) {
        return NULL;
    }
    void *region = memory_free_pages() >= pages + COMPACT_SPARE_PAGES ? make_region(pages) : NULL;
    ++*(region != NULL ? &g_succeeded : &g_failed);
    if (region == NULL) {
        g_pause_until_ns = timer_monotonic_ns() + COMPACT_PAUSE_NS;
    }
    swap_exclusive_end();
    return region;
}

bool memory_compact_for_heap(uint64_t bytes)
{
    const uint64_t need = bytes / PAGE_SIZE + 2u;
    const uint64_t pages = need > COMPACT_HEAP_PAGES ? need : COMPACT_HEAP_PAGES;
    void *region = memory_compact_alloc(pages);
    if (region == NULL) {
        return false;
    }
    if (memory_heap_add(region, (uint32_t)pages)) {
        return true;
    }
    free_contiguous_pages(region, (uint32_t)pages);
    return false;
}
