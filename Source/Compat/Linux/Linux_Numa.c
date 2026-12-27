#include "Compat/Linux/Linux_Numa.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Memory/Numa.h"
#include "Core/Memory/NumaMove.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessTable.h"
#include "Core/Usercopy/Usercopy.h"
#include "Kernel/Bits.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"

#define ERROR_NOT_ALLOWED  (-1)
#define ERROR_NOT_FOUND    (-2)
#define ERROR_NO_PROCESS   (-3)
#define ERROR_INPUT        (-5)
#define ERROR_NO_MEMORY    (-12)
#define ERROR_ACCESS       (-13)
#define ERROR_FAULT        (-14)
#define ERROR_BUSY         (-16)
#define ERROR_NO_DEVICE    (-19)
#define ERROR_INVALID      (-22)
#define ERROR_UNSUPPORTED  (-95)

#define MODE_STATIC    0x8000u
#define MODE_RELATIVE  0x4000u
#define MODE_BALANCING 0x2000u
#define MODE_FLAGS     (MODE_STATIC | MODE_RELATIVE | MODE_BALANCING)

#define BIND_STRICT   1u
#define BIND_MOVE     2u
#define BIND_MOVE_ALL 4u

#define GET_NODE    1u
#define GET_ADDRESS 2u
#define GET_ALLOWED 4u

#define CAPABILITY_NICE 23u

#define MASK_BITS_READ (8u * PAGE_SIZE)
#define NODE_BITS_KNOWN 1024u
#define WORD_BITS 64u
#define BATCH 512u
#define PAGES_MAX (1ull << 32)

typedef struct {
    uint64_t frames[BATCH];
    uint8_t nodes[BATCH];
    int32_t wanted[BATCH];
    int32_t status[BATCH];
    uint64_t addresses[BATCH];
    uint64_t picked[BATCH];
} batch_t;

static int64_t read_nodes(uint64_t mask_at, uint64_t bits, uint8_t *nodes, bool *any)
{
    *nodes = 0u;
    *any = false;
    --bits;
    if (bits == 0u || mask_at == 0u) {
        return 0;
    }
    if (bits > MASK_BITS_READ) {
        return ERROR_INVALID;
    }
    for (uint64_t at = 0u; at < bits; at += WORD_BITS) {
        uint64_t word;
        if (copy_from_user(&word, (const void *)(uintptr_t)(mask_at + at / 8u), sizeof(word)) != 0u) {
            return ERROR_FAULT;
        }
        if (bits - at < WORD_BITS) {
            word &= (1ull << (bits - at)) - 1u;
        }
        if (word != 0u && at >= NODE_BITS_KNOWN) {
            return ERROR_INVALID;
        }
        *any |= word != 0u;
        *nodes |= at == 0u ? (uint8_t)word : 0u;
    }
    return 0;
}

static int64_t make_policy(uint64_t mode_and_flags, uint8_t nodes, bool any, numa_policy_t *out)
{
    const uint32_t given = (uint32_t)mode_and_flags;
    const uint32_t mode = given & ~MODE_FLAGS;
    const bool placed = (given & (MODE_STATIC | MODE_RELATIVE)) != 0u;
    memset(out, 0, sizeof(*out));
    if (mode >= NUMA_MODES || (given & (MODE_STATIC | MODE_RELATIVE)) == (MODE_STATIC | MODE_RELATIVE) ||
        ((given & MODE_BALANCING) != 0u && mode != NUMA_BIND)) {
        return ERROR_INVALID;
    }
    if (mode == NUMA_DEFAULT) {
        return any ? ERROR_INVALID : 0;
    }
    out->mode = (uint8_t)mode;
    out->flags = (uint8_t)(((given & MODE_STATIC) != 0u ? NUMA_STATIC_NODES : 0u) |
                           ((given & MODE_RELATIVE) != 0u ? NUMA_RELATIVE_NODES : 0u) |
                           ((given & MODE_BALANCING) != 0u ? NUMA_BALANCING : 0u));
    if (mode == NUMA_LOCAL || (mode == NUMA_PREFERRED && !any)) {
        out->mode = NUMA_LOCAL;
        return any || placed ? ERROR_INVALID : 0;
    }
    out->nodes = nodes;
    const uint8_t allowed = process_current_numa(false).allowed;
    if (numa_policy_nodes(*out, allowed) == 0u) {
        return ERROR_INVALID;
    }
    if (!placed) {
        out->nodes &= allowed;
    }
    return 0;
}

static bool range_holds(uint64_t from, uint64_t start, uint64_t end, uint64_t *next)
{
    if (from < start || from >= end) {
        return false;
    }
    *next = end;
    return true;
}

static bool is_mapped(int32_t pid, uint64_t start, uint64_t end)
{
    vma_view_t *view = malloc(sizeof(*view));
    uint64_t heap[2];
    uint64_t stack[2];
    uint64_t from = start;
    process_heap_range(pid, &heap[0], &heap[1]);
    process_stack_range(pid, &stack[0], &stack[1]);
    while (view != NULL && from < end) {
        const bool described = vma_describe(pid, from, view) && view->start <= from;
        if (described) {
            from = view->end;
        } else if (!range_holds(from, heap[0], (heap[1] + PAGE_SIZE - 1u) & ~((uint64_t)PAGE_SIZE - 1u),
                                &from) &&
                   !range_holds(from, stack[0], stack[1], &from)) {
            break;
        }
    }
    free(view);
    return from >= end;
}

static uint64_t frame_at(uint64_t space, uint64_t address)
{
    return paging_virt_to_phys(space, address) & ~((uint64_t)PAGE_SIZE - 1u);
}

static uint8_t first_node(numa_policy_t policy, uint8_t allowed, uint64_t index)
{
    const uint8_t nodes = numa_policy_nodes(policy, allowed);
    if (policy.mode == NUMA_INTERLEAVE && nodes != 0u) {
        return numa_next_in_turn(policy, allowed, (uint32_t)(index % bits_set(nodes)));
    }
    const uint8_t here = numa_current_node();
    if (nodes == 0u || (nodes & (1u << here)) != 0u) {
        return here;
    }
    uint8_t best = (uint8_t)__builtin_ctz(nodes);
    for (uint32_t i = 0u; i < NUMA_NODES_MAX && policy.mode != NUMA_PREFERRED; ++i) {
        if ((nodes & (1u << i)) != 0u && numa_distance(here, i) < numa_distance(here, best)) {
            best = (uint8_t)i;
        }
    }
    return best;
}

static uint64_t move_batch(int32_t pid, batch_t *batch, uint32_t count, bool shared_too)
{
    uint64_t moved = 0u;
    for (uint32_t node = 0u; node < numa_node_count(); ++node) {
        uint32_t picked = 0u;
        for (uint32_t i = 0u; i < count; ++i) {
            if (batch->nodes[i] == node && batch->frames[i] != 0u) {
                batch->picked[picked++] = batch->frames[i];
            }
        }
        if (picked != 0u) {
            moved += numa_move_frames(pid, batch->picked, picked, (uint8_t)node, shared_too);
        }
    }
    return moved;
}

static int64_t place_range(int32_t pid, uint64_t start, uint64_t end, numa_policy_t policy,
                           uint32_t flags)
{
    const uint64_t space = process_get_current_cr3();
    const uint8_t allowed = process_current_numa(false).allowed;
    const uint8_t nodes = numa_policy_nodes(policy, allowed);
    batch_t *batch = malloc(sizeof(*batch));
    uint64_t misplaced = 0u;
    uint64_t moved = 0u;
    uint32_t count = 0u;
    if (batch == NULL) {
        return ERROR_NO_MEMORY;
    }
    for (uint64_t at = start; at < end;) {
        const uint64_t phys = frame_at(space, at);
        if (phys == 0u) {
            const uint64_t skip = paging_unmapped_span_end(space, at);
            at = skip > at ? skip : at + PAGE_SIZE;
            continue;
        }
        const uint32_t node = memory_node_of(phys);
        if ((nodes & (1u << node)) == 0u) {
            batch->frames[count] = phys;
            batch->nodes[count] = first_node(policy, allowed, at / PAGE_SIZE);
            misplaced += batch->nodes[count] != node ? 1u : 0u;
            count += batch->nodes[count] != node ? 1u : 0u;
        }
        at += PAGE_SIZE;
        if (count == BATCH || (at >= end && count != 0u)) {
            moved += (flags & (BIND_MOVE | BIND_MOVE_ALL)) != 0u
                         ? move_batch(pid, batch, count, (flags & BIND_MOVE_ALL) != 0u) : 0u;
            count = 0u;
        }
    }
    if (count != 0u && (flags & (BIND_MOVE | BIND_MOVE_ALL)) != 0u) {
        moved += move_batch(pid, batch, count, (flags & BIND_MOVE_ALL) != 0u);
    }
    free(batch);
    return (flags & BIND_STRICT) != 0u && moved < misplaced ? ERROR_INPUT : 0;
}

int64_t linux_mbind(uint64_t start, uint64_t length, uint64_t mode, uint64_t mask_at, uint64_t bits,
                    uint64_t flags)
{
    numa_policy_t policy;
    uint8_t nodes;
    bool any;
    const uint32_t kind = (uint32_t)mode & ~MODE_FLAGS;
    if (kind >= NUMA_MODES) {
        return ERROR_INVALID;
    }
    int64_t rc = read_nodes(mask_at, bits, &nodes, &any);
    if (rc < 0) {
        return rc;
    }
    if ((flags & ~(uint64_t)(BIND_STRICT | BIND_MOVE | BIND_MOVE_ALL)) != 0u) {
        return ERROR_INVALID;
    }
    if ((flags & BIND_MOVE_ALL) != 0u && !process_has_capability(CAPABILITY_NICE)) {
        return ERROR_NOT_ALLOWED;
    }
    const uint64_t end = (start + length + PAGE_SIZE - 1u) & ~((uint64_t)PAGE_SIZE - 1u);
    if ((start & (PAGE_SIZE - 1u)) != 0u || end < start) {
        return ERROR_INVALID;
    }
    if (end == start) {
        return 0;
    }
    rc = make_policy(mode, nodes, any, &policy);
    if (rc < 0) {
        return rc;
    }
    const int32_t pid = process_get_current_pid();
    if (!is_mapped(pid, start, end)) {
        return ERROR_FAULT;
    }
    const uint32_t how = (uint32_t)flags & ~(kind == NUMA_DEFAULT ? BIND_STRICT : 0u);
    if ((how & (BIND_STRICT | BIND_MOVE | BIND_MOVE_ALL)) == BIND_STRICT) {
        rc = place_range(pid, start, end, policy, how);
        if (rc < 0) {
            return rc;
        }
    }
    rc = vma_set_policy(pid, start, end - start, policy);
    return rc < 0 || (how & (BIND_MOVE | BIND_MOVE_ALL)) == 0u
               ? rc : place_range(pid, start, end, policy, how);
}

int64_t linux_set_mempolicy(uint64_t mode, uint64_t mask_at, uint64_t bits)
{
    numa_policy_t policy;
    uint8_t nodes;
    bool any;
    if (((uint32_t)mode & ~MODE_FLAGS) >= NUMA_MODES) {
        return ERROR_INVALID;
    }
    int64_t rc = read_nodes(mask_at, bits, &nodes, &any);
    if (rc == 0) {
        rc = make_policy(mode, nodes, any, &policy);
    }
    if (rc == 0) {
        process_set_current_numa(policy);
    }
    return rc;
}

static int64_t write_nodes(uint64_t mask_at, uint64_t bits, uint8_t nodes)
{
    const uint64_t bytes = (bits - 1u + WORD_BITS - 1u) / WORD_BITS * sizeof(uint64_t);
    if (bytes > PAGE_SIZE) {
        return ERROR_INVALID;
    }
    for (uint64_t at = 0u; at < bytes; at += sizeof(uint64_t)) {
        const uint64_t word = at == 0u ? nodes : 0u;
        if (copy_to_user((void *)(uintptr_t)(mask_at + at), &word, sizeof(word)) != 0u) {
            return ERROR_FAULT;
        }
    }
    return 0;
}

static int32_t shown_mode(numa_policy_t policy)
{
    return (int32_t)(policy.mode | ((policy.flags & NUMA_STATIC_NODES) != 0u ? MODE_STATIC : 0u) |
                     ((policy.flags & NUMA_RELATIVE_NODES) != 0u ? MODE_RELATIVE : 0u) |
                     ((policy.flags & NUMA_BALANCING) != 0u ? MODE_BALANCING : 0u));
}

static int64_t node_holding(int32_t pid, uint64_t address, int32_t *node)
{
    uint8_t byte;
    if (process_memory_read(pid, address, &byte, sizeof(byte)) != sizeof(byte)) {
        return ERROR_FAULT;
    }
    const uint64_t phys = frame_at(process_get_current_cr3(), address);
    if (phys == 0u) {
        return ERROR_FAULT;
    }
    *node = (int32_t)memory_node_of(phys);
    return 0;
}

int64_t linux_get_mempolicy(uint64_t mode_at, uint64_t mask_at, uint64_t bits, uint64_t address,
                            uint64_t flags)
{
    const numa_task_t task = process_current_numa(false);
    const int32_t pid = process_get_current_pid();
    numa_policy_t policy = task.policy;
    uint8_t nodes = 0u;
    int32_t shown = 0;
    if ((mask_at != 0u && bits < numa_node_count()) ||
        (flags & ~(uint64_t)(GET_NODE | GET_ADDRESS | GET_ALLOWED)) != 0u) {
        return ERROR_INVALID;
    }
    if ((flags & GET_ALLOWED) != 0u) {
        if ((flags & (GET_NODE | GET_ADDRESS)) != 0u) {
            return ERROR_INVALID;
        }
        nodes = task.allowed;
    } else {
        if ((flags & GET_ADDRESS) != 0u) {
            uint64_t index;
            numa_policy_t of_area;
            if (!is_mapped(pid, address, address + 1u)) {
                return ERROR_FAULT;
            }
            policy = vma_policy_at(pid, address, &of_area, &index) ? of_area : policy;
        } else if (address != 0u) {
            return ERROR_INVALID;
        }
        shown = shown_mode(policy);
        if ((flags & GET_NODE) != 0u) {
            if ((flags & GET_ADDRESS) != 0u) {
                const int64_t rc = node_holding(pid, address, &shown);
                if (rc < 0) {
                    return rc;
                }
            } else if (policy.mode == NUMA_INTERLEAVE) {
                shown = numa_next_in_turn(policy, task.allowed, task.turn);
            } else {
                return ERROR_INVALID;
            }
        }
        nodes = (policy.flags & (NUMA_STATIC_NODES | NUMA_RELATIVE_NODES)) != 0u
                    ? policy.nodes : numa_policy_nodes(policy, task.allowed);
    }
    if (mode_at != 0u &&
        copy_to_user((void *)(uintptr_t)mode_at, &shown, sizeof(shown)) != 0u) {
        return ERROR_FAULT;
    }
    return mask_at != 0u ? write_nodes(mask_at, bits, nodes) : 0;
}

static int64_t choose_process(uint64_t pid, int32_t *owner)
{
    *owner = pid == 0u ? process_get_current_pid()
                       : process_memory_owner_pid_of(process_pid_from_current_view((int32_t)pid));
    if (*owner < 0) {
        return ERROR_NO_PROCESS;
    }
    return process_may_inspect(*owner) ? 0 : ERROR_NOT_ALLOWED;
}

int64_t linux_migrate_pages(uint64_t pid, uint64_t bits, uint64_t old_at, uint64_t new_at)
{
    uint8_t from, to;
    bool any;
    int32_t owner;
    int64_t rc = read_nodes(old_at, bits, &from, &any);
    rc = rc < 0 ? rc : read_nodes(new_at, bits, &to, &any);
    rc = rc < 0 ? rc : choose_process(pid, &owner);
    if (rc < 0) {
        return rc;
    }
    const bool nice = process_has_capability(CAPABILITY_NICE);
    const uint8_t theirs = process_numa_nodes_of(owner);
    if ((to & ~theirs) != 0u && !nice) {
        return ERROR_NOT_ALLOWED;
    }
    to &= theirs & process_current_numa(false).allowed;
    if (to == 0u) {
        return ERROR_INVALID;
    }
    return (int64_t)numa_move_process(owner, from, to, nice);
}

static void look_up(int32_t pid, batch_t *batch, uint32_t count)
{
    uint64_t space = 0u;
    const bool held = process_space_hold(pid, &space);
    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t address = batch->addresses[i];
        batch->frames[i] = held && paging_addr_is_user(address) ? frame_at(space, address) : 0u;
        batch->status[i] = batch->frames[i] != 0u ? (int32_t)memory_node_of(batch->frames[i])
                                                  : ERROR_NOT_FOUND;
    }
    if (held) {
        process_space_release();
    }
    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t page = batch->addresses[i] & ~((uint64_t)PAGE_SIZE - 1u);
        if (batch->frames[i] == 0u && !is_mapped(pid, page, page + PAGE_SIZE)) {
            batch->status[i] = ERROR_FAULT;
        }
    }
}

static uint64_t move_listed(int32_t pid, batch_t *batch, uint32_t count, bool shared_too)
{
    uint64_t left = 0u;
    look_up(pid, batch, count);
    for (uint32_t i = 0u; i < count; ++i) {
        batch->nodes[i] = (uint8_t)batch->wanted[i];
        if (batch->status[i] == batch->wanted[i]) {
            batch->frames[i] = 0u;
        } else if (batch->frames[i] != 0u && !shared_too && pmm_page_ref_get(batch->frames[i]) > 1u) {
            batch->frames[i] = 0u;
            batch->status[i] = ERROR_ACCESS;
        }
    }
    (void)move_batch(pid, batch, count, shared_too);
    uint64_t space = 0u;
    const bool held = process_space_hold(pid, &space);
    for (uint32_t i = 0u; i < count; ++i) {
        if (batch->frames[i] == 0u) {
            continue;
        }
        const uint64_t now = held ? frame_at(space, batch->addresses[i]) : 0u;
        const bool there = now != 0u && memory_node_of(now) == (uint32_t)batch->wanted[i];
        batch->status[i] = there ? batch->wanted[i] : ERROR_BUSY;
        left += there ? 0u : 1u;
    }
    if (held) {
        process_space_release();
    }
    return left;
}

static int64_t check_targets(const batch_t *batch, uint32_t count, uint8_t allowed)
{
    for (uint32_t i = 0u; i < count; ++i) {
        const int32_t node = batch->wanted[i];
        if (node < 0 || node >= (int32_t)NUMA_NODES_MAX ||
            (numa_nodes_with_memory() & (1u << node)) == 0u) {
            return ERROR_NO_DEVICE;
        }
        if ((allowed & (1u << node)) == 0u) {
            return ERROR_ACCESS;
        }
    }
    return 0;
}

int64_t linux_move_pages(uint64_t pid, uint64_t count, uint64_t pages_at, uint64_t nodes_at,
                         uint64_t status_at, uint64_t flags)
{
    int32_t owner;
    if ((flags & ~(uint64_t)(BIND_MOVE | BIND_MOVE_ALL)) != 0u) {
        return ERROR_INVALID;
    }
    if ((flags & BIND_MOVE_ALL) != 0u && !process_has_capability(CAPABILITY_NICE)) {
        return ERROR_NOT_ALLOWED;
    }
    int64_t rc = choose_process(pid, &owner);
    if (rc < 0) {
        return rc;
    }
    batch_t *batch = count <= PAGES_MAX ? malloc(sizeof(*batch)) : NULL;
    if (batch == NULL) {
        return ERROR_NO_MEMORY;
    }
    uint64_t left = 0u;
    for (uint64_t done = 0u; done < count && rc == 0;) {
        const uint32_t part = count - done < BATCH ? (uint32_t)(count - done) : BATCH;
        if (copy_from_user(batch->addresses, (const void *)(uintptr_t)(pages_at + done * 8u),
                           part * sizeof(uint64_t)) != 0u ||
            (nodes_at != 0u &&
             copy_from_user(batch->wanted, (const void *)(uintptr_t)(nodes_at + done * 4u),
                            part * sizeof(int32_t)) != 0u)) {
            rc = ERROR_FAULT;
            break;
        }
        if (nodes_at == 0u) {
            look_up(owner, batch, part);
        } else {
            rc = check_targets(batch, part, process_numa_nodes_of(owner));
            if (rc < 0) {
                break;
            }
            left += move_listed(owner, batch, part, (flags & BIND_MOVE_ALL) != 0u);
        }
        if (copy_to_user((void *)(uintptr_t)(status_at + done * 4u), batch->status,
                         part * sizeof(int32_t)) != 0u) {
            rc = ERROR_FAULT;
        }
        done += part;
    }
    free(batch);
    return rc < 0 ? rc : (int64_t)left;
}

int64_t linux_set_home_node(uint64_t start, uint64_t length, uint64_t node, uint64_t flags)
{
    const uint64_t end = (start + length + PAGE_SIZE - 1u) & ~((uint64_t)PAGE_SIZE - 1u);
    if ((start & (PAGE_SIZE - 1u)) != 0u || flags != 0u || node >= numa_node_count() || end < start) {
        return ERROR_INVALID;
    }
    const int32_t pid = process_get_current_pid();
    int64_t rc = end == start ? 0 : ERROR_NOT_FOUND;
    vma_t area;
    for (uint64_t from = start; from < end && vma_next(pid, from, &area) && area.start < end;
         from = area.end) {
        if (area.policy.mode != NUMA_BIND && area.policy.mode != NUMA_PREFERRED_MANY) {
            return ERROR_UNSUPPORTED;
        }
        const uint64_t low = area.start > start ? area.start : start;
        const uint64_t high = area.end < end ? area.end : end;
        area.policy.home = (uint8_t)(node + 1u);
        rc = vma_set_policy(pid, low, high - low, area.policy);
        if (rc < 0) {
            return rc;
        }
    }
    return rc;
}
