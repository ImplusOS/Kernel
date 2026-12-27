#include "Vma.h"

#include "Core/Memory/SharedMemory.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "Debug/Serial/Serial.h"
#include "Interfaces/HAL_CPU.h"
#include "Kernel/Config.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMA_FIRST_CAPACITY 64u
#define VMA_MAX 65530u
#define VMA_SPARE 2u
#define IMAGE_AREAS_MAX 24u
#define OTHER_POLICIES_MAX 16u

#define FAULT_WRITE (1ULL << 1)
#define FAULT_FETCH (1ULL << 4)

typedef struct {
    vma_t   *items;
    uint32_t count;
    uint32_t capacity;
    uint64_t changes;
} vma_table_t;

typedef struct {
    uint64_t start;
    uint64_t end;
    numa_policy_t policy;
} other_policy_t;

typedef struct {
    uint32_t count;
    vma_t    items[IMAGE_AREAS_MAX];
    uint32_t policy_count;
    other_policy_t policies[OTHER_POLICIES_MAX];
} image_table_t;

static vma_table_t *g_tables[PROCESS_MAX_COUNT_CONFIG];
static image_table_t *g_images[PROCESS_MAX_COUNT_CONFIG];
static spinlock_t g_vma_lock;

static uint64_t table_lock(void)
{
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&g_vma_lock);
    return irq;
}

static void table_unlock(uint64_t irq)
{
    spinlock_unlock(&g_vma_lock);
    irq_restore(irq);
}

static bool pid_in_range(int32_t pid)
{
    return pid >= 0 && pid < (int32_t)PROCESS_MAX_COUNT_CONFIG;
}

static uint32_t first_ending_after(const vma_table_t *table, uint64_t address)
{
    uint32_t low = 0u;
    uint32_t high = table->count;
    while (low < high) {
        const uint32_t middle = low + (high - low) / 2u;
        if (table->items[middle].end <= address) {
            low = middle + 1u;
        } else {
            high = middle;
        }
    }
    return low;
}

static bool page_range(uint64_t start, uint64_t length, uint64_t *first, uint64_t *end)
{
    *first = start & ~((uint64_t)PAGE_SIZE - 1u);
    *end = (start + length + PAGE_SIZE - 1u) & ~((uint64_t)PAGE_SIZE - 1u);
    return length != 0u && *end > *first;
}

static int reserve_room(int32_t pid, bool create, uint64_t *irq_out, vma_table_t **table_out)
{
    vma_table_t *fresh = NULL;
    vma_t *items = NULL;
    uint32_t capacity = 0u;
    for (;;) {
        const uint64_t irq = table_lock();
        vma_table_t *table = g_tables[pid];
        if (table == NULL && fresh != NULL) {
            table = g_tables[pid] = fresh;
            fresh = NULL;
        }
        if (table != NULL && items != NULL && capacity > table->capacity) {
            vma_t *old = table->items;
            if (old != NULL) {
                memcpy(items, old, table->count * sizeof(*items));
            }
            table->items = items;
            table->capacity = capacity;
            items = old;
        }
        if (table != NULL && table->count + VMA_SPARE <= table->capacity) {
            *irq_out = irq;
            *table_out = table;
            if (items != NULL || fresh != NULL) {
                table_unlock(irq);
                free(items);
                free(fresh);
                items = NULL;
                fresh = NULL;
                continue;
            }
            return 0;
        }
        const bool missing = table == NULL;
        const uint32_t wanted = missing ? VMA_FIRST_CAPACITY :
                                table->capacity == 0u ? VMA_FIRST_CAPACITY : table->capacity * 2u;
        const bool full = !missing && table->count + VMA_SPARE > VMA_MAX;
        table_unlock(irq);
        free(items);
        items = NULL;
        if ((missing && !create) || full) {
            free(fresh);
            return missing ? 0 : -12;
        }
        if (missing && fresh == NULL) {
            fresh = (vma_table_t *)malloc(sizeof(*fresh));
            if (fresh == NULL) return -12;
            memset(fresh, 0, sizeof(*fresh));
        }
        capacity = wanted;
        items = (vma_t *)malloc((size_t)capacity * sizeof(*items));
        if (items == NULL) {
            free(fresh);
            return -12;
        }
    }
}

static void open_gap(vma_table_t *table, uint32_t at)
{
    memmove(&table->items[at + 1u], &table->items[at],
            (table->count - at) * sizeof(*table->items));
    ++table->count;
}

static void drop_items(vma_table_t *table, uint32_t at, uint32_t count)
{
    if (count == 0u) return;
    for (uint32_t i = 0u; i < count; ++i) {
        vma_file_drop(table->items[at + i].file);
    }
    memmove(&table->items[at], &table->items[at + count],
            (table->count - at - count) * sizeof(*table->items));
    table->count -= count;
}

static void split_at(vma_table_t *table, uint64_t address)
{
    const uint32_t at = first_ending_after(table, address);
    if (at >= table->count || table->items[at].start >= address) {
        return;
    }
    open_gap(table, at);
    vma_t *upper = &table->items[at + 1u];
    table->items[at].end = address;
    if (upper->file != NULL) {
        vma_file_hold(upper->file);
        upper->offset += address - upper->start;
    }
    upper->start = address;
}

static bool continues(const vma_t *here, const vma_t *next)
{
    return here->end == next->start && here->flags == next->flags && here->file == next->file &&
           numa_same_policy(here->policy, next->policy) &&
           (here->file == NULL || here->offset + (here->end - here->start) == next->offset);
}

static void merge_around(vma_table_t *table, uint32_t first, uint32_t last)
{
    uint32_t at = first != 0u ? first - 1u : 0u;
    uint32_t stop = last + 1u;
    while (at + 1u < table->count && at < stop) {
        vma_t *here = &table->items[at];
        const vma_t *next = here + 1;
        if (continues(here, next)) {
            here->end = next->end;
            drop_items(table, at + 1u, 1u);
            --stop;
        } else {
            ++at;
        }
    }
}

int vma_set(int32_t pid, uint64_t start, uint64_t length, uint32_t flags)
{
    return vma_set_file(pid, start, length, flags, NULL, 0u);
}

int vma_set_file(int32_t pid, uint64_t start, uint64_t length, uint32_t flags,
                 vma_file_t *file, uint64_t offset)
{
    uint64_t first, end, irq = 0u;
    vma_table_t *table = NULL;
    if (!pid_in_range(pid) || !page_range(start, length, &first, &end)) return -22;
    const int rc = reserve_room(pid, true, &irq, &table);
    if (rc < 0) return rc;
    split_at(table, first);
    split_at(table, end);
    const uint32_t at = first_ending_after(table, first);
    uint32_t covered = 0u;
    while (at + covered < table->count && table->items[at + covered].start < end) ++covered;
    if (covered == 0u) {
        open_gap(table, at);
    } else {
        drop_items(table, at + 1u, covered - 1u);
        vma_file_drop(table->items[at].file);
    }
    vma_file_hold(file);
    table->items[at] = (vma_t){first, end, flags, {0}, offset, file};
    ++table->changes;
    merge_around(table, at, at);
    table_unlock(irq);
    vma_file_collect();
    return 0;
}

void vma_clear(int32_t pid, uint64_t start, uint64_t length)
{
    uint64_t first, end, irq = 0u;
    vma_table_t *table = NULL;
    if (!pid_in_range(pid) || !page_range(start, length, &first, &end) ||
        reserve_room(pid, false, &irq, &table) < 0 || table == NULL) {
        return;
    }
    split_at(table, first);
    split_at(table, end);
    const uint32_t at = first_ending_after(table, first);
    uint32_t covered = 0u;
    while (at + covered < table->count && table->items[at + covered].start < end) ++covered;
    drop_items(table, at, covered);
    ++table->changes;
    table_unlock(irq);
    vma_file_collect();
}

static int change_items(int32_t pid, uint64_t start, uint64_t length, uint32_t set, uint32_t drop,
                        const numa_policy_t *policy)
{
    uint64_t first, end, irq = 0u;
    vma_table_t *table = NULL;
    if (!pid_in_range(pid) || !page_range(start, length, &first, &end)) return 0;
    const int rc = reserve_room(pid, false, &irq, &table);
    if (rc < 0 || table == NULL) return rc;
    split_at(table, first);
    split_at(table, end);
    const uint32_t at = first_ending_after(table, first);
    uint32_t last = at;
    uint64_t reached = first;
    bool gap = false;
    for (; last < table->count && table->items[last].start < end; ++last) {
        vma_t *item = &table->items[last];
        gap |= item->start != reached;
        reached = item->end;
        item->flags = (item->flags & ~drop) | set;
        item->policy = policy != NULL ? *policy : item->policy;
    }
    gap |= reached != end;
    ++table->changes;
    merge_around(table, at, last);
    table_unlock(irq);
    return gap ? -12 : 0;
}

int vma_mark(int32_t pid, uint64_t start, uint64_t length, uint32_t set, uint32_t drop)
{
    return change_items(pid, start, length, set, drop, NULL);
}

static bool in_mapped_arena(uint64_t address)
{
    return address >= USER_MMAP_BASE && address < USER_MMAP_FIXED_LIMIT;
}

static int set_other_policy_locked(image_table_t *table, other_policy_t fresh)
{
    other_policy_t kept[2u * OTHER_POLICIES_MAX + 1u];
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < table->policy_count; ++i) {
        const other_policy_t *old = &table->policies[i];
        if (old->start < fresh.start) {
            kept[count++] = (other_policy_t){ old->start, old->end < fresh.start ? old->end : fresh.start,
                                              old->policy };
        }
        if (old->end > fresh.end) {
            kept[count++] = (other_policy_t){ old->start > fresh.end ? old->start : fresh.end, old->end,
                                              old->policy };
        }
    }
    if (fresh.policy.mode != NUMA_DEFAULT) {
        kept[count++] = fresh;
    }
    if (count > OTHER_POLICIES_MAX) {
        return -12;
    }
    memcpy(table->policies, kept, count * sizeof(kept[0]));
    table->policy_count = count;
    return 0;
}

int vma_set_policy(int32_t pid, uint64_t start, uint64_t length, numa_policy_t policy)
{
    if (in_mapped_arena(start)) {
        return change_items(pid, start, length, 0u, 0u, &policy) < 0 ? -14 : 0;
    }
    if (!pid_in_range(pid)) {
        return -14;
    }
    image_table_t *spare = malloc(sizeof(*spare));
    if (spare == NULL) {
        return -12;
    }
    memset(spare, 0, sizeof(*spare));
    const uint64_t irq = table_lock();
    if (g_images[pid] == NULL) {
        g_images[pid] = spare;
        spare = NULL;
    }
    const int rc = set_other_policy_locked(g_images[pid],
                                           (other_policy_t){ start, start + length, policy });
    table_unlock(irq);
    free(spare);
    return rc;
}

bool vma_policy_at(int32_t pid, uint64_t address, numa_policy_t *policy, uint64_t *index)
{
    policy->mode = NUMA_DEFAULT;
    if (!pid_in_range(pid)) {
        return false;
    }
    const uint64_t irq = table_lock();
    if (in_mapped_arena(address)) {
        const vma_table_t *table = g_tables[pid];
        const uint32_t at = table != NULL ? first_ending_after(table, address) : 0u;
        if (table != NULL && at < table->count && table->items[at].start <= address) {
            const vma_t *item = &table->items[at];
            *policy = item->policy;
            *index = item->file != NULL ? (item->offset + (address - item->start)) / PAGE_SIZE
                                        : address / PAGE_SIZE;
        }
    } else {
        const image_table_t *images = g_images[pid];
        for (uint32_t i = 0u; images != NULL && i < images->policy_count; ++i) {
            if (address >= images->policies[i].start && address < images->policies[i].end) {
                *policy = images->policies[i].policy;
            }
        }
    }
    table_unlock(irq);
    return policy->mode != NUMA_DEFAULT;
}

int vma_protect(int32_t pid, uint64_t start, uint64_t length, uint32_t prot)
{
    return vma_mark(pid, start, length, prot & VMA_PROT, VMA_PROT);
}

bool vma_next(int32_t pid, uint64_t from, vma_t *out)
{
    if (!pid_in_range(pid)) return false;
    const uint64_t irq = table_lock();
    const vma_table_t *table = g_tables[pid];
    const uint32_t at = table != NULL ? first_ending_after(table, from) : 0u;
    const bool found = table != NULL && at < table->count;
    if (found) *out = table->items[at];
    table_unlock(irq);
    return found;
}

static bool next_held(int32_t pid, uint64_t from, vma_t *out)
{
    const uint64_t irq = table_lock();
    const vma_table_t *table = g_tables[pid];
    const uint32_t at = table != NULL ? first_ending_after(table, from) : 0u;
    const bool found = table != NULL && at < table->count;
    if (found) {
        *out = table->items[at];
        vma_file_hold(out->file);
    }
    table_unlock(irq);
    return found;
}

int vma_add_image(int32_t pid, uint64_t start, uint64_t end, uint32_t flags,
                  vma_file_t *file, uint64_t offset)
{
    if (!pid_in_range(pid) || start >= end) return -22;
    image_table_t *fresh = g_images[pid] == NULL ? malloc(sizeof(*fresh)) : NULL;
    if (fresh != NULL) memset(fresh, 0, sizeof(*fresh));
    const uint64_t irq = table_lock();
    if (g_images[pid] == NULL) {
        g_images[pid] = fresh;
        fresh = NULL;
    }
    image_table_t *images = g_images[pid];
    const bool room = images != NULL && images->count < IMAGE_AREAS_MAX;
    if (room) {
        uint32_t at = images->count++;
        for (; at != 0u && images->items[at - 1u].start > start; --at) {
            images->items[at] = images->items[at - 1u];
        }
        vma_file_hold(file);
        images->items[at] = (vma_t){start, end, flags, {0}, offset, file};
    }
    table_unlock(irq);
    free(fresh);
    return room ? 0 : -12;
}

static const vma_t *image_after(int32_t pid, uint64_t from)
{
    const image_table_t *images = g_images[pid];
    for (uint32_t i = 0u; images != NULL && i < images->count; ++i) {
        if (images->items[i].end > from) return &images->items[i];
    }
    return NULL;
}

static uint64_t begins(const vma_t *item, uint64_t from)
{
    return item == NULL ? UINT64_MAX : item->start > from ? item->start : from;
}

bool vma_describe(int32_t pid, uint64_t from, vma_view_t *out)
{
    if (!pid_in_range(pid)) return false;
    const uint64_t irq = table_lock();
    const vma_table_t *table = g_tables[pid];
    const uint32_t at = table != NULL ? first_ending_after(table, from) : 0u;
    const vma_t *area = table != NULL && at < table->count ? &table->items[at] : NULL;
    const vma_t *image = image_after(pid, from);
    const uint64_t area_start = begins(area, from);
    const uint64_t image_start = begins(image, from);
    const uint64_t start = area_start < image_start ? area_start : image_start;
    if (start == UINT64_MAX) {
        table_unlock(irq);
        return false;
    }
    const vma_t *shown = area_start == start ? area : image;
    const vma_t *other = shown == area ? image : area;
    const vma_t *source = shown->file == NULL && image_start == start ? image : shown;
    memset(out, 0, sizeof(*out));
    out->start = start;
    out->end = shown->end;
    if (other != NULL) {
        const uint64_t edge = other->start > start ? other->start : other->end;
        out->end = edge < out->end ? edge : out->end;
    }
    out->flags = shown->flags;
    if (source->file != NULL) {
        out->offset = source->offset + (start - source->start);
        out->device = source->file->device;
        out->inode = source->file->inode;
        strncpy(out->path, source->file->path, sizeof(out->path) - 1u);
    }
    table_unlock(irq);
    return true;
}

bool vma_find(int32_t pid, uint64_t address, vma_t *out)
{
    return vma_next(pid, address, out) && out->start <= address;
}

bool vma_covers(int32_t pid, uint64_t start, uint64_t length)
{
    uint64_t first, end;
    if (!page_range(start, length, &first, &end)) return length == 0u;
    vma_t item;
    while (first < end) {
        if (!vma_find(pid, first, &item)) return false;
        first = item.end;
    }
    return true;
}

uint32_t vma_count(int32_t pid)
{
    if (!pid_in_range(pid)) return 0u;
    const uint64_t irq = table_lock();
    const uint32_t count = g_tables[pid] != NULL ? g_tables[pid]->count : 0u;
    table_unlock(irq);
    return count;
}

uint64_t vma_changes(int32_t pid)
{
    if (!pid_in_range(pid)) return 0u;
    const uint64_t irq = table_lock();
    const uint64_t changes = g_tables[pid] != NULL ? g_tables[pid]->changes : 0u;
    table_unlock(irq);
    return changes;
}

uint64_t vma_page_flags(uint32_t flags)
{
    uint64_t page = 0u;
    if ((flags & VMA_PROT) != 0u) page |= PAGE_USER;
    if ((flags & VMA_WRITE) != 0u) page |= PAGE_RW;
    if ((flags & VMA_EXEC) == 0u) page |= PAGE_NX;
    return page;
}

static void report_untracked(int32_t pid, uint64_t address)
{
    static uint32_t reports;
    if (__atomic_fetch_add(&reports, 1u, __ATOMIC_RELAXED) >= 200u) return;
    const char *name = process_get_current_name_str();
    char line[160];
    snprintf(line, sizeof(line), "[vma] no mapping: pid=%d address=0x%llx name=%s\n", (int)pid,
             (unsigned long long)address, name != NULL ? name : "?");
    serial_write_string(line);
}

bool vma_refuses(int32_t pid, uint64_t address, uint64_t error_code)
{
    vma_t item;
    if (!vma_find(pid, address, &item)) {
        if (!in_mapped_arena(address) || vma_count(pid) == 0u) return false;
        if (OS_CONFIG_VMA_STRICT == 0) {
            report_untracked(pid, address);
            return false;
        }
        return true;
    }
    if ((error_code & FAULT_WRITE) != 0u) return (item.flags & VMA_WRITE) == 0u;
    if ((error_code & FAULT_FETCH) != 0u) return (item.flags & VMA_EXEC) == 0u;
    return (item.flags & VMA_PROT) == 0u;
}

int vma_fault_in(int32_t pid, uint64_t space, uint64_t address)
{
    vma_t item;
    int rc = 0;
    if (vma_find(pid, address, &item) && (item.flags & VMA_SHARED) != 0u) {
        rc = shared_memory_fault(pid, space, address);
        if (rc < 0) return 0;
    }
    if (rc == 0) {
        rc = paging_handle_swap_fault(space, address);
    }
    if (rc > 0 && vma_find(pid, address, &item) && (item.flags & VMA_PROT) != VMA_PROT) {
        (void)paging_protect_user_range(space, address & ~((uint64_t)PAGE_SIZE - 1u), PAGE_SIZE,
                                        vma_page_flags(item.flags));
    }
    return rc;
}

int vma_clone(int32_t parent, int32_t child)
{
    if (!pid_in_range(parent) || !pid_in_range(child)) return -1;
    vma_release(child);
    vma_t item;
    uint64_t from = 0u;
    int rc = 0;
    while (rc == 0 && next_held(parent, from, &item)) {
        rc = vma_set_file(child, item.start, item.end - item.start, item.flags & ~VMA_LOCKED,
                          item.file, item.offset);
        if (rc == 0 && item.policy.mode != NUMA_DEFAULT) {
            rc = vma_set_policy(child, item.start, item.end - item.start, item.policy);
        }
        vma_file_drop(item.file);
        from = item.end;
    }
    image_table_t *images = rc == 0 && g_images[parent] != NULL ? malloc(sizeof(*images)) : NULL;
    const uint64_t irq = table_lock();
    if (images != NULL && g_images[parent] != NULL) {
        *images = *g_images[parent];
        for (uint32_t i = 0u; i < images->count; ++i) {
            vma_file_hold(images->items[i].file);
        }
        g_images[child] = images;
        images = NULL;
    }
    table_unlock(irq);
    free(images);
    if (rc < 0) {
        vma_release(child);
        return -1;
    }
    return 0;
}

void vma_release(int32_t pid)
{
    if (!pid_in_range(pid)) return;
    const uint64_t irq = table_lock();
    vma_table_t *table = g_tables[pid];
    image_table_t *images = g_images[pid];
    g_tables[pid] = NULL;
    g_images[pid] = NULL;
    table_unlock(irq);
    for (uint32_t i = 0u; images != NULL && i < images->count; ++i) {
        vma_file_drop(images->items[i].file);
    }
    free(images);
    for (uint32_t i = 0u; table != NULL && i < table->count; ++i) {
        vma_file_drop(table->items[i].file);
    }
    vma_file_collect();
    if (table != NULL) {
        free(table->items);
        free(table);
    }
}
