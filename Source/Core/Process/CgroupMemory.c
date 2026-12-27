#include "Core/Process/CgroupInternal.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Memory/Swap.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Timer/Timer.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"

#define FRAMES_PER_BLOCK (PAGE_SIZE / sizeof(uint16_t))
#define TAG_SHARED       0x8000u
#define BATCH_PAGES      64u
#define REST_NS          (20ull * 1000ull * 1000ull)

static uint16_t **g_blocks;
static uint64_t g_block_count;

void cgroup_memory_reset(cgroup_memory_t *memory)
{
    memset(memory, 0, sizeof(*memory));
    memory->high = CGROUP_UNLIMITED;
    memory->max = CGROUP_UNLIMITED;
    memory->swap_max = CGROUP_UNLIMITED;
    memory->victim = -1;
    if (__atomic_load_n(&g_blocks, __ATOMIC_ACQUIRE) == NULL) {
        const uint64_t count = get_physical_address_pages() / FRAMES_PER_BLOCK + 1u;
        uint16_t **blocks = malloc(count * sizeof(*blocks));
        if (blocks != NULL) {
            memset(blocks, 0, count * sizeof(*blocks));
            g_block_count = count;
            __atomic_store_n(&g_blocks, blocks, __ATOMIC_RELEASE);
        }
    }
}

static uint16_t *tag_of(uint64_t phys, bool make)
{
    uint16_t **blocks = __atomic_load_n(&g_blocks, __ATOMIC_ACQUIRE);
    const uint64_t frame = phys / PAGE_SIZE;
    if (blocks == NULL || frame / FRAMES_PER_BLOCK >= g_block_count) {
        return NULL;
    }
    uint16_t **place = &blocks[frame / FRAMES_PER_BLOCK];
    uint16_t *block = __atomic_load_n(place, __ATOMIC_ACQUIRE);
    if (block == NULL && make) {
        uint16_t *fresh = alloc_page();
        if (fresh == NULL) {
            return NULL;
        }
        memset(fresh, 0, PAGE_SIZE);
        if (__atomic_compare_exchange_n(place, &block, fresh, false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE)) {
            block = fresh;
        } else {
            free_page(fresh);
        }
    }
    return block != NULL ? &block[frame % FRAMES_PER_BLOCK] : NULL;
}

uint64_t cgroup_memory_used(const cgroup_t *group)
{
    return __atomic_load_n(&group->memory.pages, __ATOMIC_RELAXED) * PAGE_SIZE +
           __atomic_load_n(&group->memory.stored_bytes, __ATOMIC_RELAXED);
}

bool cgroup_memory_is_empty(const cgroup_t *group)
{
    return group->memory.pages == 0u && group->memory.stored_pages == 0u;
}

static void add_pages(uint32_t tag, int64_t pages)
{
    const uint64_t change = (uint64_t)pages;
    for (uint32_t at = tag & ~TAG_SHARED; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        cgroup_t *group = cgroup_at(at);
        __atomic_add_fetch(&group->memory.pages, change, __ATOMIC_RELAXED);
        if ((tag & TAG_SHARED) != 0u) {
            __atomic_add_fetch(&group->memory.shared_pages, change, __ATOMIC_RELAXED);
        }
        const uint64_t used = cgroup_memory_used(group);
        if (pages > 0 && used > group->memory.peak) {
            group->memory.peak = used;
        }
    }
}

static void put_tag(uint64_t phys, uint32_t tag)
{
    uint16_t *place = tag_of(phys, tag != 0u);
    if (place == NULL) {
        return;
    }
    const uint32_t before = __atomic_exchange_n(place, (uint16_t)tag, __ATOMIC_ACQ_REL);
    if (before != 0u) {
        add_pages(before, -1);
    }
    if (tag != 0u) {
        add_pages(tag, 1);
    }
}

void cgroup_charge_frame(uint64_t phys, bool shared)
{
    const uint32_t group = cgroup_current();
    if (group != CGROUP_ROOT) {
        put_tag(phys, group | (shared ? TAG_SHARED : 0u));
    }
}

void cgroup_uncharge_frame(uint64_t phys)
{
    if (__atomic_load_n(&g_blocks, __ATOMIC_ACQUIRE) != NULL) {
        put_tag(phys, 0u);
    }
}

static uint32_t owner_tag(uint64_t phys)
{
    const uint16_t *place = tag_of(phys, false);
    return place != NULL ? __atomic_load_n(place, __ATOMIC_ACQUIRE) : 0u;
}

bool cgroup_owns_frame(uint32_t group, uint64_t phys)
{
    const uint32_t owner = owner_tag(phys) & ~TAG_SHARED;
    return owner != CGROUP_ROOT && cgroup_holds(group, owner);
}

void cgroup_move_frame(uint64_t from, uint64_t to)
{
    put_tag(to, owner_tag(from));
}

bool cgroup_may_store(uint64_t phys)
{
    for (uint32_t at = owner_tag(phys) & ~TAG_SHARED; at != CGROUP_ROOT;
         at = cgroup_at(at)->parent) {
        cgroup_memory_t *memory = &cgroup_at(at)->memory;
        if (memory->swap_max != CGROUP_UNLIMITED &&
            (memory->stored_pages + 1u) * PAGE_SIZE > memory->swap_max) {
            ++memory->stored_max_events;
            return false;
        }
    }
    return true;
}

static void add_stored(uint32_t group, int64_t pages, int64_t bytes)
{
    for (uint32_t at = group; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        cgroup_memory_t *memory = &cgroup_at(at)->memory;
        const uint64_t now = __atomic_add_fetch(&memory->stored_pages, (uint64_t)pages,
                                                __ATOMIC_RELAXED);
        __atomic_add_fetch(&memory->stored_bytes, (uint64_t)bytes, __ATOMIC_RELAXED);
        if (pages > 0 && now * PAGE_SIZE > memory->stored_peak) {
            memory->stored_peak = now * PAGE_SIZE;
        }
    }
}

uint32_t cgroup_charge_stored(uint64_t phys, uint32_t bytes)
{
    const uint32_t group = owner_tag(phys) & ~TAG_SHARED;
    add_stored(group, 1, (int64_t)bytes);
    return group;
}

void cgroup_uncharge_stored(uint32_t group, uint32_t bytes)
{
    add_stored(group, -1, -(int64_t)bytes);
}

bool cgroup_is_protected(uint32_t group, bool urgent)
{
    for (; group != CGROUP_ROOT; group = cgroup_at(group)->parent) {
        const cgroup_t *at = cgroup_at(group);
        const uint64_t used = cgroup_memory_used(at);
        if (used != 0u && (used <= at->memory.min || (!urgent && used <= at->memory.low))) {
            return true;
        }
    }
    return false;
}

uint64_t cgroup_memory_reclaim(uint32_t group, uint64_t pages)
{
    return swap_shrink_group(group, pages);
}

void cgroup_note_memory(uint32_t group, uint64_t *counter)
{
    __atomic_add_fetch(counter, 1u, __ATOMIC_RELAXED);
    for (; group != CGROUP_ROOT; group = cgroup_at(group)->parent) {
        __atomic_add_fetch(&cgroup_at(group)->memory_seq, 1u, __ATOMIC_RELAXED);
    }
}

static uint64_t excess(const cgroup_t *group, uint64_t limit, uint64_t more)
{
    const uint64_t used = cgroup_memory_used(group) + more;
    return used > limit ? (used - limit + PAGE_SIZE - 1u) / PAGE_SIZE : 0u;
}

static uint32_t group_to_end(uint32_t top, uint32_t from)
{
    uint32_t found = CGROUP_ROOT;
    for (uint32_t at = from; at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        if (cgroup_at(at)->memory.kills_all) {
            found = at;
        }
        if (at == top) {
            break;
        }
    }
    return found;
}

static void end_a_process(uint32_t group)
{
    cgroup_memory_t *memory = &cgroup_at(group)->memory;
    const process_group_kill_t kill = {
        .group = group,
        .victim = &memory->victim,
        .space = &memory->victim_space,
        .since_ns = &memory->victim_ns,
    };
    const int32_t from = process_kill_in_cgroup(&kill);
    if (from < 0) {
        return;
    }
    cgroup_note_memory(group, &memory->oom_events);
    cgroup_note_memory((uint32_t)from, &cgroup_at((uint32_t)from)->memory.kill_events);
    const uint32_t whole = group_to_end(group, (uint32_t)from);
    if (whole != CGROUP_ROOT) {
        cgroup_note_memory(whole, &cgroup_at(whole)->memory.group_kill_events);
        cgroup_end_for_memory(whole);
    }
}

void cgroup_memory_enforce(uint32_t group)
{
    cgroup_t *at = cgroup_at(group);
    cgroup_memory_t *memory = &at->memory;
    const uint64_t over_max = excess(at, memory->max, 0u);
    const uint64_t over_high = excess(at, memory->high, 0u);
    const uint64_t now = timer_monotonic_ns();
    if ((over_max == 0u && over_high == 0u) ||
        (over_max == 0u && now < memory->rest_until_ns)) {
        return;
    }
    cgroup_note_memory(group, over_max != 0u ? &memory->max_events : &memory->high_events);
    const uint64_t wanted = over_max > over_high ? over_max : over_high;
    const uint64_t out = swap_shrink_group(group, wanted + BATCH_PAGES);
    if (out < BATCH_PAGES / 8u) {
        memory->rest_until_ns = timer_monotonic_ns() + REST_NS;
    }
    if (excess(at, memory->max, 0u) != 0u) {
        end_a_process(group);
    }
}

void cgroup_memory_balance(void)
{
    for (uint32_t at = cgroup_current(); at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        const cgroup_t *group = cgroup_at(at);
        const uint64_t used = cgroup_memory_used(group);
        if (used > group->memory.max || used > group->memory.high) {
            cgroup_memory_enforce(at);
        }
    }
}

void cgroup_memory_make_room(uint64_t pages)
{
    for (uint32_t at = cgroup_current(); at != CGROUP_ROOT; at = cgroup_at(at)->parent) {
        const cgroup_t *group = cgroup_at(at);
        const uint64_t most = group->memory.max / PAGE_SIZE;
        const uint64_t more = pages < most ? pages : most;
        if (group->memory.max != CGROUP_UNLIMITED) {
            const uint64_t over = excess(group, group->memory.max, more * PAGE_SIZE);
            if (over != 0u) {
                (void)swap_shrink_group(at, over);
            }
            if (excess(group, group->memory.max, more * PAGE_SIZE) != 0u) {
                cgroup_memory_enforce(at);
            }
        }
    }
}
