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

#define FAULT_WRITE (1ULL << 1)
#define FAULT_FETCH (1ULL << 4)

typedef struct {
    vma_t   *items;
    uint32_t count;
    uint32_t capacity;
    uint64_t changes;
} vma_table_t;

static vma_table_t *g_tables[PROCESS_MAX_COUNT_CONFIG];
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
    table->items[at].end = address;
    table->items[at + 1u].start = address;
}

static void merge_around(vma_table_t *table, uint32_t first, uint32_t last)
{
    uint32_t at = first != 0u ? first - 1u : 0u;
    uint32_t stop = last + 1u;
    while (at + 1u < table->count && at < stop) {
        vma_t *here = &table->items[at];
        const vma_t *next = here + 1;
        if (here->end == next->start && here->flags == next->flags) {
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
    }
    table->items[at] = (vma_t){first, end, flags};
    ++table->changes;
    merge_around(table, at, at);
    table_unlock(irq);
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
}

int vma_mark(int32_t pid, uint64_t start, uint64_t length, uint32_t set, uint32_t drop)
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
    }
    gap |= reached != end;
    ++table->changes;
    merge_around(table, at, last);
    table_unlock(irq);
    return gap ? -12 : 0;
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

static bool in_mapped_arena(uint64_t address)
{
    return address >= USER_MMAP_BASE && address < USER_MMAP_FIXED_LIMIT;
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
    while (vma_next(parent, from, &item)) {
        if (vma_set(child, item.start, item.end - item.start, item.flags & ~VMA_LOCKED) < 0) {
            vma_release(child);
            return -1;
        }
        from = item.end;
    }
    return 0;
}

void vma_release(int32_t pid)
{
    if (!pid_in_range(pid)) return;
    const uint64_t irq = table_lock();
    vma_table_t *table = g_tables[pid];
    g_tables[pid] = NULL;
    table_unlock(irq);
    if (table != NULL) {
        free(table->items);
        free(table);
    }
}
