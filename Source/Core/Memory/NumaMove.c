#include "Core/Memory/NumaMove.h"

#include <stddef.h>
#include <string.h>

#include "Core/Memory/Compact.h"
#include "Core/Memory/FileMap.h"
#include "Core/Memory/Numa.h"
#include "Core/Memory/Swap.h"
#include "Core/Process/Cgroup.h"
#include "Kernel/Bits.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"

#define SHARED_COPIES_MAX 512u

typedef struct {
    uint64_t from;
    uint64_t to;
} copied_t;

typedef struct {
    uint8_t *wanted;
    uint8_t target[NUMA_NODES_MAX];
    bool shared_too;
    uint32_t copied_count;
    uint64_t moved;
    uint64_t left;
    copied_t copied[SHARED_COPIES_MAX];
} move_job_t;

static move_job_t g_job;

static uint64_t find_copy(const move_job_t *job, uint64_t phys)
{
    for (uint32_t i = 0u; i < job->copied_count; ++i) {
        if (job->copied[i].from == phys) {
            return job->copied[i].to;
        }
    }
    return 0u;
}

static uint64_t copy_to_node(move_job_t *job, uint64_t phys, uint8_t node, bool shared)
{
    if (shared && job->copied_count >= SHARED_COPIES_MAX) {
        return 0u;
    }
    void *fresh = numa_take_on(node, !filemap_frame_is_cached(phys));
    if (fresh == NULL) {
        return 0u;
    }
    const uint64_t target = (uint64_t)(uintptr_t)fresh;
    memcpy(user_page_ptr(target), user_page_ptr(phys), PAGE_SIZE);
    cgroup_move_frame(phys, target);
    if (shared) {
        job->copied[job->copied_count++] = (copied_t){ phys, target };
    }
    return target;
}

static uint64_t move_page(void *context, uint64_t phys)
{
    move_job_t *job = context;
    const uint64_t page = phys / PAGE_SIZE;
    const uint8_t here = (uint8_t)memory_node_of(phys);
    const uint8_t node = job->target[here];
    if (page >= get_physical_address_pages() || node == NUMA_NODE_NONE || node == here ||
        (job->wanted != NULL && (job->wanted[page / 8u] & (1u << (page % 8u))) == 0u)) {
        return 0u;
    }
    const bool shared = pmm_page_ref_get(phys) > 1u || filemap_frame_is_cached(phys);
    if (shared && !job->shared_too) {
        ++job->left;
        return 0u;
    }
    uint64_t target = shared ? find_copy(job, phys) : 0u;
    if (target != 0u) {
        pmm_page_ref_inc(target);
    } else {
        target = copy_to_node(job, phys, node, shared);
        if (target == 0u) {
            ++job->left;
            return 0u;
        }
        ++job->moved;
    }
    free_page((void *)(uintptr_t)phys);
    return target;
}

static void run_job(int32_t pid)
{
    if (g_job.shared_too) {
        swap_visit_movable(move_page, &g_job);
    } else {
        (void)swap_visit_process(pid, move_page, &g_job);
    }
}

static void start_job(bool shared_too)
{
    g_job.wanted = NULL;
    g_job.shared_too = shared_too;
    g_job.copied_count = 0u;
    g_job.moved = 0u;
    g_job.left = 0u;
    memset(g_job.target, NUMA_NODE_NONE, sizeof(g_job.target));
}

uint64_t numa_move_frames(int32_t pid, const uint64_t *frames, uint32_t count, uint8_t node,
                          bool shared_too)
{
    swap_make_room(count);
    if (!numa_is_active() || !swap_exclusive_begin()) {
        return 0u;
    }
    uint8_t *map = memory_compact_scratch();
    if (map != NULL) {
        start_job(shared_too);
        memset(g_job.target, node, sizeof(g_job.target));
        for (uint32_t i = 0u; i < count; ++i) {
            const uint64_t page = frames[i] / PAGE_SIZE;
            map[page / 8u] |= (uint8_t)(1u << (page % 8u));
        }
        g_job.wanted = map;
        run_job(pid);
    }
    const uint64_t moved = map != NULL ? g_job.moved : 0u;
    swap_exclusive_end();
    return moved;
}

static uint8_t nth_of(uint8_t mask, uint32_t n)
{
    for (n %= bits_set(mask); n != 0u; --n) {
        mask &= (uint8_t)(mask - 1u);
    }
    return (uint8_t)__builtin_ctz(mask);
}

uint64_t numa_move_process(int32_t pid, uint8_t from, uint8_t to, bool shared_too)
{
    if (to == 0u || !numa_is_active() || !swap_exclusive_begin()) {
        return 0u;
    }
    start_job(shared_too);
    uint32_t place = 0u;
    for (uint32_t i = 0u; i < NUMA_NODES_MAX; ++i) {
        if ((from & (1u << i)) != 0u) {
            g_job.target[i] = nth_of(to, place++);
        }
    }
    run_job(pid);
    const uint64_t left = g_job.left;
    swap_exclusive_end();
    return left;
}
