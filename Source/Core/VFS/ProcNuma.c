#include "Core/VFS/ProcNuma.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Core/Memory/Numa.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Process/ProcessMemory.h"
#include "Core/Process/ProcessTable.h"
#include "Core/VFS/NumberSet.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"

#define LINE_MAX_BYTES (VMA_PATH_MAX + 256u)
#define NAMED_AREAS 2u

typedef struct {
    char *out;
    uint32_t cap;
    uint32_t used;
    int32_t pid;
    uint8_t allowed;
    numa_policy_t fallback;
    uint64_t start[NAMED_AREAS];
    uint64_t end[NAMED_AREAS];
} writer_t;

static void put_policy(writer_t *writer, uint64_t address)
{
    static const char *const names[NUMA_MODES] = { "default", "prefer", "bind", "interleave", "local",
                                                   "prefer (many)" };
    numa_policy_t policy;
    uint64_t index;
    if (!vma_policy_at(writer->pid, address, &policy, &index)) {
        policy = writer->fallback;
    }
    char *out = writer->out;
    uint32_t used = writer->used;
    used += (uint32_t)snprintf(out + used, writer->cap - used, "%08llx %s",
                               (unsigned long long)address, names[policy.mode]);
    if ((policy.flags & (NUMA_STATIC_NODES | NUMA_RELATIVE_NODES)) != 0u) {
        used += (uint32_t)snprintf(out + used, writer->cap - used, "=%s",
                                   (policy.flags & NUMA_STATIC_NODES) != 0u ? "static" : "relative");
    }
    const uint8_t nodes = numa_policy_nodes(policy, writer->allowed);
    if (nodes != 0u) {
        out[used++] = ':';
        used += number_set_text(nodes, out + used, writer->cap - used);
    }
    writer->used = used;
}

static void put_pages(writer_t *writer, uint64_t start, uint64_t end, bool of_file)
{
    uint64_t pages[NUMA_NODES_MAX] = { 0 };
    uint64_t all = 0u;
    uint64_t space;
    if (process_space_hold(writer->pid, &space)) {
        for (uint64_t at = start; at < end;) {
            const uint64_t phys = paging_virt_to_phys(space, at);
            if (phys != 0u) {
                ++pages[memory_node_of(phys)];
                ++all;
            }
            const uint64_t next = phys == 0u ? paging_unmapped_span_end(space, at) : 0u;
            at = next > at ? next : at + PAGE_SIZE;
        }
        process_space_release();
    }
    if (all != 0u) {
        writer->used += (uint32_t)snprintf(writer->out + writer->used, writer->cap - writer->used,
                                           " %s=%llu", of_file ? "mapped" : "anon",
                                           (unsigned long long)all);
    }
    for (uint32_t i = 0u; i < NUMA_NODES_MAX; ++i) {
        if (pages[i] != 0u) {
            writer->used += (uint32_t)snprintf(writer->out + writer->used,
                                               writer->cap - writer->used, " N%u=%llu", i,
                                               (unsigned long long)pages[i]);
        }
    }
    writer->used += (uint32_t)snprintf(writer->out + writer->used, writer->cap - writer->used,
                                       all != 0u ? " kernelpagesize_kB=4\n" : "\n");
}

static void put_area(writer_t *writer, uint64_t start, uint64_t end, const char *path)
{
    static const char *const names[NAMED_AREAS] = { " heap", " stack" };
    if (writer->cap - writer->used < LINE_MAX_BYTES) {
        return;
    }
    put_policy(writer, start);
    if (path != NULL && path[0] != '\0') {
        writer->used += (uint32_t)snprintf(writer->out + writer->used, writer->cap - writer->used,
                                           " file=%s", path);
    } else {
        for (uint32_t i = 0u; i < NAMED_AREAS; ++i) {
            if (start >= writer->start[i] && start < writer->end[i]) {
                writer->used += (uint32_t)snprintf(writer->out + writer->used,
                                                   writer->cap - writer->used, "%s", names[i]);
            }
        }
    }
    put_pages(writer, start, end, path != NULL && path[0] != '\0');
}

static void put_named_between(writer_t *writer, uint64_t from, uint64_t to)
{
    for (uint32_t i = 0u; i < NAMED_AREAS; ++i) {
        const uint64_t start = writer->start[i] > from ? writer->start[i] : from;
        const uint64_t end = writer->end[i] < to ? writer->end[i] : to;
        if (start < end) {
            put_area(writer, start, end, NULL);
        }
    }
}

uint32_t proc_numa_maps(int32_t pid, char *out, uint32_t cap)
{
    writer_t writer = { .out = out, .cap = cap, .pid = pid, .allowed = process_numa_nodes_of(pid),
                        .fallback = process_numa_policy_of(pid) };
    vma_view_t *view = malloc(sizeof(*view));
    if (view == NULL) {
        return 0u;
    }
    process_heap_range(pid, &writer.start[0], &writer.end[0]);
    process_stack_range(pid, &writer.start[1], &writer.end[1]);
    uint64_t from = 0u;
    for (; vma_describe(pid, from, view); from = view->end) {
        put_named_between(&writer, from, view->start);
        put_area(&writer, view->start, view->end, view->path);
    }
    put_named_between(&writer, from, UINT64_MAX);
    free(view);
    return writer.used;
}
