#include "SharedMemory.h"

#include "Core/Process/Cgroup.h"
#include "Core/Memory/Vma.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Sync/Spinlock.h"
#include "MemoryManagement/Memory.h"
#include "Kernel/Status.h"
#include "MMU/Paging.h"
#include "Debug/Serial/Serial.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHARED_MEMORY_OBJECT_MAX 1024u
#define SHARED_MEMORY_MAPPING_FIRST 4u
#define SHARED_MEMORY_MAX_BYTES (64u * 1024u * 1024u)
#define SHARED_MEMORY_ANONYMOUS_MAX 0xFFFFF000ull
#define SHARED_MEMORY_HANDLE_INDEX_BITS 10u
#define SHARED_MEMORY_HANDLE_INDEX_MASK 0x3ffu

typedef struct {
    int32_t pid;
    uint64_t address;

    uint64_t size;

    uint64_t offset;

    void *allocation_base;

    uint32_t map_refs;
} shared_mapping_t;

typedef struct {
    uint8_t used;
    uint32_t generation;
    int32_t owner_pid;
    int32_t granted_pid;
    uint32_t size;
    uint32_t page_count;
    uint32_t page_capacity;
    uint64_t **pages;
    uint32_t references;
    uint32_t mapping_count;
    uint32_t mapping_capacity;

    uint8_t is_public;

    uint8_t is_sparse;

    uint8_t fills_on_touch;

    uint8_t unmapped;

    shared_mapping_t *mappings;
} shared_object_t;

static shared_object_t g_shared_objects[SHARED_MEMORY_OBJECT_MAX];
static spinlock_t g_shared_memory_lock;
static int g_shared_memory_initialized;

static uint32_t g_shared_memory_fixed_mappings;

static void shared_memory_init_once(void)
{
    if (g_shared_memory_initialized) return;
    spinlock_init(&g_shared_memory_lock);
    memset(g_shared_objects, 0, sizeof(g_shared_objects));
    g_shared_memory_initialized = 1;
}

static int32_t shared_memory_make_handle(uint32_t index, uint32_t generation)
{
    return (int32_t)((generation << SHARED_MEMORY_HANDLE_INDEX_BITS) |
                     (index + 1u));
}

static shared_object_t *shared_memory_find_locked(int32_t handle,
                                                  uint32_t *index_out)
{
    if (handle <= 0) return NULL;
    uint32_t raw = (uint32_t)handle;
    uint32_t encoded_index = raw & SHARED_MEMORY_HANDLE_INDEX_MASK;
    uint32_t generation = raw >> SHARED_MEMORY_HANDLE_INDEX_BITS;
    if (encoded_index == 0u || generation == 0u) return NULL;
    uint32_t index = encoded_index - 1u;
    if (index >= SHARED_MEMORY_OBJECT_MAX) return NULL;
    shared_object_t *object = &g_shared_objects[index];
    if (!object->used || object->generation != generation) return NULL;
    if (index_out) *index_out = index;
    return object;
}

static void shared_memory_destroy_locked(shared_object_t *object)
{
    if (!object || !object->used || object->references != 0u) return;
    for (uint32_t i = 0u; i < object->page_count; ++i) {
        if (object->pages[i]) free_page(object->pages[i]);
    }
    free(object->pages);
    free(object->mappings);
    uint32_t generation = object->generation;
    memset(object, 0, sizeof(*object));
    object->generation = generation;
}

static int shared_memory_add_mapping_locked(shared_object_t *object,
                                            const shared_mapping_t *mapping)
{
    if (object->mapping_count == object->mapping_capacity) {
        uint32_t capacity = object->mapping_capacity != 0u ?
            object->mapping_capacity * 2u : SHARED_MEMORY_MAPPING_FIRST;
        shared_mapping_t *grown =
            (shared_mapping_t *)malloc((size_t)capacity * sizeof(*grown));
        if (grown == NULL) return -1;
        if (object->mapping_count != 0u) {
            memcpy(grown, object->mappings,
                   (size_t)object->mapping_count * sizeof(*grown));
        }
        free(object->mappings);
        object->mappings = grown;
        object->mapping_capacity = capacity;
    }
    object->mappings[object->mapping_count++] = *mapping;
    if (mapping->allocation_base == NULL) ++g_shared_memory_fixed_mappings;
    return 0;
}

static void shared_memory_drop_mapping_locked(shared_object_t *object,
                                              uint32_t index)
{
    if (object->mappings[index].allocation_base == NULL) {
        --g_shared_memory_fixed_mappings;
    }
    if (object->is_sparse) object->unmapped = 1u;
    object->mappings[index] = object->mappings[--object->mapping_count];
}

static int32_t shm_asid(int32_t pid)
{
    int32_t owner = process_memory_owner_pid_of(pid);
    return (owner >= 0) ? owner : pid;
}

static int32_t shm_current_asid(void)
{
    return shm_asid(process_get_current_pid());
}

int32_t shared_memory_create(uint32_t size)
{
    if (size == 0u || size > SHARED_MEMORY_MAX_BYTES) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    uint32_t page_count = (size + (uint32_t)PAGE_SIZE - 1u) /
                          (uint32_t)PAGE_SIZE;
    uint64_t **pages =
        (uint64_t **)malloc((size_t)page_count * sizeof(*pages));
    if (!pages) return (int32_t)OS_STATUS_LIMIT_REACHED;
    memset(pages, 0, (size_t)page_count * sizeof(*pages));

    for (uint32_t i = 0u; i < page_count; ++i) {
        pages[i] = (uint64_t *)alloc_page();
        if (!pages[i]) {
            for (uint32_t j = 0u; j < i; ++j) free_page(pages[j]);
            free(pages);
            return (int32_t)OS_STATUS_LIMIT_REACHED;
        }
        cgroup_charge_frame((uint64_t)(uintptr_t)pages[i], true);
        memset(pages[i], 0, PAGE_SIZE);
    }

    int32_t owner_pid = shm_current_asid();
    if (owner_pid < 0) {
        for (uint32_t i = 0u; i < page_count; ++i) free_page(pages[i]);
        free(pages);
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }

    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    for (uint32_t index = 0u; index < SHARED_MEMORY_OBJECT_MAX; ++index) {
        shared_object_t *object = &g_shared_objects[index];
        if (object->used) continue;
        uint32_t generation = object->generation + 1u;
        if (generation == 0u || generation > 0x1fffffu) generation = 1u;
        memset(object, 0, sizeof(*object));
        object->used = 1u;
        object->generation = generation;
        object->owner_pid = owner_pid;
        object->granted_pid = -1;
        object->size = size;
        object->page_count = page_count;
        object->page_capacity = page_count;
        object->pages = pages;
        object->references = 1u;
        int32_t handle = shared_memory_make_handle(index, generation);
        spinlock_unlock(&g_shared_memory_lock);
        return handle;
    }
    spinlock_unlock(&g_shared_memory_lock);

    for (uint32_t i = 0u; i < page_count; ++i) free_page(pages[i]);
    free(pages);

    static uint32_t table_full;
    if (table_full++ % 256u == 0u) {
        char line[120];
        snprintf(line, sizeof(line),
                 "[OS] [SHM] all %u shared-memory objects in use (%u failures)\n",
                 SHARED_MEMORY_OBJECT_MAX, table_full);
        serial_write_string(line);
    }
    return (int32_t)OS_STATUS_LIMIT_REACHED;
}

static uint64_t *shared_memory_frame(int32_t handle, uint64_t page)
{
    spinlock_lock(&g_shared_memory_lock);
    const shared_object_t *object = shared_memory_find_locked(handle, NULL);
    uint64_t *frame = object != NULL && page < object->page_count ? object->pages[page] : NULL;
    spinlock_unlock(&g_shared_memory_lock);
    return frame;
}

static uint32_t take_blank_frames(uint64_t **frames, uint32_t count)
{
    uint32_t have = 0u;
    while (have < count && (frames[have] = (uint64_t *)alloc_page()) != NULL) {
        cgroup_charge_frame((uint64_t)(uintptr_t)frames[have], true);
        memset(frames[have], 0, PAGE_SIZE);
        ++have;
    }
    return have;
}

static int32_t shared_memory_add_frames(int32_t handle, uint32_t have, uint32_t capacity,
                                        uint32_t need)
{
    const uint32_t missing = need - have;
    uint32_t wanted = capacity;
    if (need > capacity) wanted = need > capacity * 2u ? need : capacity * 2u;
    uint64_t **table = need > capacity ? malloc((size_t)wanted * sizeof(*table)) : NULL;
    uint64_t **frames = malloc((size_t)missing * sizeof(*frames));
    const uint32_t taken = frames != NULL && (table != NULL || need <= capacity)
                               ? take_blank_frames(frames, missing) : 0u;
    int32_t rc = taken == missing ? 0 : (int32_t)OS_STATUS_NO_SPACE;
    bool used = false;
    if (rc == 0) {
        spinlock_lock(&g_shared_memory_lock);
        shared_object_t *object = shared_memory_find_locked(handle, NULL);
        if (object == NULL) {
            rc = (int32_t)OS_STATUS_NOT_FOUND;
        } else if (object->page_count == have && object->page_capacity == capacity) {
            if (table != NULL) {
                memcpy(table, object->pages, (size_t)have * sizeof(*table));
                memset(table + have, 0, (size_t)(wanted - have) * sizeof(*table));
                uint64_t **old = object->pages;
                object->pages = table;
                object->page_capacity = wanted;
                table = old;
            }
            memcpy(object->pages + have, frames, (size_t)missing * sizeof(*frames));
            object->page_count = need;
            object->size = need * (uint32_t)PAGE_SIZE;
            used = true;
        }
        spinlock_unlock(&g_shared_memory_lock);
    }
    for (uint32_t i = 0u; !used && i < taken; ++i) free_page(frames[i]);
    free(frames);
    free(table);
    return rc;
}

int32_t shared_memory_grow(int32_t handle, uint64_t size)
{
    const uint64_t need = (size + PAGE_SIZE - 1u) / PAGE_SIZE;
    if (size == 0u || size > SHARED_MEMORY_ANONYMOUS_MAX) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    for (;;) {
        spinlock_lock(&g_shared_memory_lock);
        shared_object_t *object = shared_memory_find_locked(handle, NULL);
        const bool allowed = object != NULL && !object->is_sparse;
        const uint32_t have = allowed ? object->page_count : 0u;
        const uint32_t capacity = allowed ? object->page_capacity : 0u;
        if (allowed && need <= have && size > object->size) object->size = (uint32_t)size;
        spinlock_unlock(&g_shared_memory_lock);
        if (!allowed) return (int32_t)OS_STATUS_INVALID_ARG;
        if (need <= have) return 0;
        const int32_t rc = shared_memory_add_frames(handle, have, capacity, (uint32_t)need);
        if (rc < 0) return rc;
    }
}

int32_t shared_memory_grant(int32_t handle, int32_t pid)
{
    int32_t caller = shm_current_asid();
    if (pid <= 0 || caller < 0) return (int32_t)OS_STATUS_INVALID_ARG;

    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object || object->owner_pid != caller) {
        spinlock_unlock(&g_shared_memory_lock);
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    object->granted_pid = shm_asid(pid);
    spinlock_unlock(&g_shared_memory_lock);
    return 0;
}

static void *shared_memory_map_ex(int32_t handle, int allow_alias)
{
    int32_t caller = shm_current_asid();
    if (caller < 0) return NULL;

    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object ||
        (!object->is_public &&
         object->owner_pid != caller && object->granted_pid != caller)) {
        spinlock_unlock(&g_shared_memory_lock);
        return NULL;
    }
    for (uint32_t i = 0u; allow_alias && i < object->mapping_count; ++i) {
        if (object->mappings[i].pid == caller) {

            ++object->mappings[i].map_refs;
            ++object->references;
            void *address = (void *)(uintptr_t)object->mappings[i].address;
            spinlock_unlock(&g_shared_memory_lock);
            return address;
        }
    }
    ++object->references;
    uint32_t page_count = object->page_count;
    uint32_t generation = object->generation;
    spinlock_unlock(&g_shared_memory_lock);

    uint64_t allocation_size = (uint64_t)page_count * PAGE_SIZE;
    void *allocation_base = process_user_alloc(allocation_size);
    if (!allocation_base) {
        spinlock_lock(&g_shared_memory_lock);
        object = shared_memory_find_locked(handle, NULL);
        if (object && object->generation == generation) {
            --object->references;
            shared_memory_destroy_locked(object);
        }
        spinlock_unlock(&g_shared_memory_lock);
        return NULL;
    }

    uint64_t address = (uint64_t)(uintptr_t)allocation_base;
    uint64_t cr3 = process_get_current_cr3();
    uint32_t mapped_pages = 0u;
    for (; mapped_pages < page_count; ++mapped_pages) {
        if (paging_map_user_page(
                cr3,
                address + (uint64_t)mapped_pages * PAGE_SIZE,
                (uint64_t)(uintptr_t)shared_memory_frame(handle, mapped_pages),
                PAGE_RW | PAGE_USER | PAGE_EXTERNAL) < 0) {
            break;
        }
    }
    if (mapped_pages != page_count) {
        (void)process_user_free(allocation_base);
        spinlock_lock(&g_shared_memory_lock);
        object = shared_memory_find_locked(handle, NULL);
        if (object && object->generation == generation) {
            --object->references;
            shared_memory_destroy_locked(object);
        }
        spinlock_unlock(&g_shared_memory_lock);
        return NULL;
    }

    spinlock_lock(&g_shared_memory_lock);
    object = shared_memory_find_locked(handle, NULL);
    const shared_mapping_t mapping = {
        .pid = caller,
        .address = address,
        .size = allocation_size,
        .offset = 0u,
        .allocation_base = allocation_base,
        .map_refs = 1u,
    };
    if (!object || object->generation != generation ||
        shared_memory_add_mapping_locked(object, &mapping) < 0) {
        spinlock_unlock(&g_shared_memory_lock);
        (void)process_user_free(allocation_base);
        spinlock_lock(&g_shared_memory_lock);
        object = shared_memory_find_locked(handle, NULL);
        if (object && object->generation == generation) {
            --object->references;
            shared_memory_destroy_locked(object);
        }
        spinlock_unlock(&g_shared_memory_lock);
        return NULL;
    }
    spinlock_unlock(&g_shared_memory_lock);
    return (void *)(uintptr_t)address;
}

void *shared_memory_map_fixed(int32_t handle, uint64_t address,
                              uint64_t offset, uint64_t length)
{
    int32_t caller = shm_current_asid();
    if (caller < 0 || length == 0u || (address & (PAGE_SIZE - 1u)) != 0u ||
        (offset & (PAGE_SIZE - 1u)) != 0u) {
        return NULL;
    }
    uint64_t first = offset / PAGE_SIZE;
    uint64_t count = (length + PAGE_SIZE - 1u) / PAGE_SIZE;

    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object ||
        (!object->is_public &&
         object->owner_pid != caller && object->granted_pid != caller) ||
        first + count > (uint64_t)object->page_count) {
        spinlock_unlock(&g_shared_memory_lock);
        return NULL;
    }
    ++object->references;
    uint32_t generation = object->generation;
    const bool fills_on_touch = object->fills_on_touch != 0u;
    spinlock_unlock(&g_shared_memory_lock);

    uint64_t cr3 = process_get_current_cr3();
    uint64_t mapped = 0u;
    for (; mapped < count; ++mapped) {
        uint64_t *const frame = shared_memory_frame(handle, first + mapped);
        if (frame == NULL && fills_on_touch) continue;
        if (frame == NULL ||
            paging_map_user_page(cr3, address + mapped * PAGE_SIZE,
                                 (uint64_t)(uintptr_t)frame,
                                 PAGE_RW | PAGE_USER | PAGE_EXTERNAL) < 0) {
            break;
        }
    }
    spinlock_lock(&g_shared_memory_lock);
    object = shared_memory_find_locked(handle, NULL);
    const shared_mapping_t mapping = {
        .pid = caller,
        .address = address,
        .size = count * PAGE_SIZE,
        .offset = offset,
        .allocation_base = NULL,
        .map_refs = 1u,
    };
    if (mapped != count || !object || object->generation != generation ||
        shared_memory_add_mapping_locked(object, &mapping) < 0) {
        if (object && object->generation == generation) {
            --object->references;
            shared_memory_destroy_locked(object);
        }
        spinlock_unlock(&g_shared_memory_lock);
        if (mapped != 0u) {
            (void)paging_unmap_range(cr3, address, mapped * PAGE_SIZE);
        }
        return NULL;
    }
    spinlock_unlock(&g_shared_memory_lock);
    return (void *)(uintptr_t)address;
}

void *shared_memory_map(int32_t handle)
{
    return shared_memory_map_ex(handle, 1);
}

void *shared_memory_map_new(int32_t handle)
{
    return shared_memory_map_ex(handle, 0);
}

int32_t shared_memory_unmap(int32_t handle, void *address)
{
    int32_t caller = shm_current_asid();
    if (caller < 0 || address == NULL) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }

    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object) {
        spinlock_unlock(&g_shared_memory_lock);
        return (int32_t)OS_STATUS_NOT_FOUND;
    }

    void *allocation_base = NULL;
    int found = 0;
    uint32_t generation = object->generation;
    for (uint32_t i = 0u; i < object->mapping_count; ++i) {
        shared_mapping_t *mapping = &object->mappings[i];
        if (mapping->allocation_base == NULL || mapping->pid != caller ||
            mapping->address != (uint64_t)(uintptr_t)address) {
            continue;
        }
        found = 1;

        if (mapping->map_refs > 1u) {
            --mapping->map_refs;
        } else {
            allocation_base = mapping->allocation_base;
            shared_memory_drop_mapping_locked(object, i);
        }
        break;
    }
    spinlock_unlock(&g_shared_memory_lock);
    if (!found) return (int32_t)OS_STATUS_NOT_FOUND;

    if (allocation_base != NULL) {
        (void)process_user_free(allocation_base);
    }

    spinlock_lock(&g_shared_memory_lock);
    object = shared_memory_find_locked(handle, NULL);
    if (object && object->generation == generation) {
        --object->references;
        shared_memory_destroy_locked(object);
    }
    spinlock_unlock(&g_shared_memory_lock);
    return 0;
}

static void shared_memory_cut_fixed_locked(shared_object_t *object,
                                           uint32_t index, uint64_t start,
                                           uint64_t end, uint64_t *cut_start,
                                           uint64_t *cut_end)
{
    shared_mapping_t *m = &object->mappings[index];
    const uint64_t m_start = m->address;
    const uint64_t m_end = m->address + m->size;
    uint64_t lo = start > m_start ? start : m_start;
    uint64_t hi = end < m_end ? end : m_end;

    if (lo > m_start && hi < m_end) {
        const shared_mapping_t tail = {
            .pid = m->pid,
            .address = hi,
            .size = m_end - hi,
            .offset = m->offset + (hi - m_start),
            .allocation_base = NULL,
            .map_refs = 1u,
        };
        if (shared_memory_add_mapping_locked(object, &tail) == 0) {
            ++object->references;
            object->mappings[index].size = lo - m_start;
            *cut_start = lo;
            *cut_end = hi;
            return;
        }
        lo = m_start;
        hi = m_end;
    }
    if (lo > m_start) {
        m->size = lo - m_start;
    } else if (hi < m_end) {
        m->offset += hi - m_start;
        m->address = hi;
        m->size = m_end - hi;
    } else {
        shared_memory_drop_mapping_locked(object, index);
    }
    *cut_start = lo;
    *cut_end = hi;
}

static int shared_memory_release_range(uint64_t start, uint64_t length,
                                       int fixed_only)
{
    int32_t caller = shm_current_asid();
    if (caller < 0 || start == 0u) {
        return 0;
    }
    uint64_t end = 0u;
    if (length != 0u) {
        end = (start + length + PAGE_SIZE - 1u) & ~(uint64_t)(PAGE_SIZE - 1u);
        if (end <= start) {
            return 0;
        }
    }

    shared_memory_init_once();
    int handled = 0;

    for (;;) {
        shared_object_t *object = NULL;
        shared_mapping_t *mapping = NULL;
        uint32_t mapping_index = 0u;
        uint32_t generation = 0u;

        spinlock_lock(&g_shared_memory_lock);
        for (uint32_t o = 0u;
             o < SHARED_MEMORY_OBJECT_MAX && mapping == NULL; ++o) {
            shared_object_t *candidate = &g_shared_objects[o];
            if (!candidate->used) {
                continue;
            }
            for (uint32_t i = 0u; i < candidate->mapping_count; ++i) {
                shared_mapping_t *m = &candidate->mappings[i];
                if (m->pid != caller ||
                    (fixed_only && m->allocation_base != NULL)) {
                    continue;
                }
                int match;
                if (length == 0u) {
                    match = (m->address == start);
                } else {
                    uint64_t m_end = m->address + m->size;
                    match = (m_end > start) && (m->address < end);
                }
                if (!match) {
                    continue;
                }
                object = candidate;
                mapping = m;
                mapping_index = i;
                generation = candidate->generation;
                break;
            }
        }

        if (mapping == NULL) {
            spinlock_unlock(&g_shared_memory_lock);
            break;
        }

        if (mapping->map_refs > 1u) {

            handled |= SHARED_MEMORY_UNMAPPED_OWN;
            --mapping->map_refs;
            --object->references;
            shared_memory_destroy_locked(object);
            spinlock_unlock(&g_shared_memory_lock);
            break;
        }

        void *allocation_base = mapping->allocation_base;
        if (allocation_base != NULL) {
            handled |= SHARED_MEMORY_UNMAPPED_OWN;
            shared_memory_drop_mapping_locked(object, mapping_index);
            spinlock_unlock(&g_shared_memory_lock);
            (void)process_user_free(allocation_base);
        } else {

            handled |= SHARED_MEMORY_UNMAPPED_FIXED;
            uint64_t cut_start = 0u, cut_end = 0u;
            const uint32_t before = object->mapping_count;
            shared_memory_cut_fixed_locked(
                object, mapping_index, length == 0u ? mapping->address : start,
                length == 0u ? mapping->address + mapping->size : end,
                &cut_start, &cut_end);
            const int gone = object->mapping_count < before;
            if (!gone) ++object->references;
            spinlock_unlock(&g_shared_memory_lock);
            (void)paging_unmap_range(process_get_current_cr3(), cut_start,
                                     cut_end - cut_start);
        }

        spinlock_lock(&g_shared_memory_lock);

        if (object->used && object->generation == generation) {
            --object->references;
            shared_memory_destroy_locked(object);
        }
        spinlock_unlock(&g_shared_memory_lock);

        if (length == 0u) {
            break;
        }
    }

    return handled;
}

int shared_memory_unmap_range(void *address, uint64_t length)
{
    return shared_memory_release_range((uint64_t)(uintptr_t)address, length, 0);
}

int shared_memory_replace_range(uint64_t address, uint64_t length)
{
    if (length == 0u ||
        __atomic_load_n(&g_shared_memory_fixed_mappings, __ATOMIC_RELAXED) == 0u) {
        return 0;
    }
    return shared_memory_release_range(address, length, 1);
}

int shared_memory_unmap_any(void *address)
{
    return shared_memory_unmap_range(address, 0u);
}

int shared_memory_addr_is_mapped(uint64_t addr)
{
    int32_t caller = shm_current_asid();
    if (caller < 0) {
        return 0;
    }
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    int hit = 0;
    for (uint32_t o = 0u; o < SHARED_MEMORY_OBJECT_MAX && !hit; ++o) {
        const shared_object_t *object = &g_shared_objects[o];
        if (!object->used) continue;
        for (uint32_t i = 0u; i < object->mapping_count; ++i) {
            const shared_mapping_t *mapping = &object->mappings[i];
            if (mapping->pid != caller) continue;
            if (addr >= mapping->address &&
                addr < mapping->address + mapping->size) {
                hit = 1;
                break;
            }
        }
    }
    spinlock_unlock(&g_shared_memory_lock);
    return hit;
}

uint64_t shared_memory_addr_key(uint64_t addr)
{
    int32_t caller = shm_current_asid();
    if (caller < 0) {
        return 0u;
    }
    shared_memory_init_once();
    uint64_t irq = irq_save_disable();
    spinlock_lock(&g_shared_memory_lock);
    uint64_t key = 0u;
    for (uint32_t o = 0u; o < SHARED_MEMORY_OBJECT_MAX && key == 0u; ++o) {
        const shared_object_t *object = &g_shared_objects[o];
        if (!object->used) continue;
        for (uint32_t i = 0u; i < object->mapping_count; ++i) {
            const shared_mapping_t *mapping = &object->mappings[i];
            if (mapping->pid != caller) continue;
            if (addr >= mapping->address &&
                addr < mapping->address + mapping->size) {

                key = (1ull << 63) | ((uint64_t)o << 48) |
                      ((uint64_t)(object->generation & 0xFFFFu) << 32) |
                      ((mapping->offset + (addr - mapping->address)) & 0xFFFFFFFFu);
                break;
            }
        }
    }
    spinlock_unlock(&g_shared_memory_lock);
    irq_restore(irq);
    return key;
}

int32_t shared_memory_close(int32_t handle)
{
    int32_t caller = shm_current_asid();
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object || object->owner_pid != caller) {
        spinlock_unlock(&g_shared_memory_lock);
        return (int32_t)OS_STATUS_ACCESS_DENIED;
    }
    object->owner_pid = -1;
    object->granted_pid = -1;
    --object->references;
    shared_memory_destroy_locked(object);
    spinlock_unlock(&g_shared_memory_lock);
    return 0;
}

int32_t shared_memory_addref(int32_t handle)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object) {
        spinlock_unlock(&g_shared_memory_lock);
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    ++object->references;
    spinlock_unlock(&g_shared_memory_lock);
    return 0;
}

int32_t shared_memory_release(int32_t handle)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object) {
        spinlock_unlock(&g_shared_memory_lock);
        return (int32_t)OS_STATUS_NOT_FOUND;
    }
    int32_t caller = shm_current_asid();
    if (object->granted_pid == caller) {
        object->granted_pid = -1;
    }
    if (object->references != 0u) {
        --object->references;
    }
    shared_memory_destroy_locked(object);
    spinlock_unlock(&g_shared_memory_lock);
    return 0;
}

int32_t shared_memory_set_public(int32_t handle)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (object) {
        object->is_public = 1u;
    }
    spinlock_unlock(&g_shared_memory_lock);
    return object ? 0 : (int32_t)OS_STATUS_NOT_FOUND;
}

static int32_t shared_memory_copy(int32_t handle, uint32_t offset,
                                  uint8_t *buffer, uint32_t len, int to_object)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object || (uint64_t)offset + (uint64_t)len > (uint64_t)object->size) {
        spinlock_unlock(&g_shared_memory_lock);
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    uint32_t done = 0u;
    while (done < len) {
        uint32_t pos = offset + done;
        uint32_t page = pos / (uint32_t)PAGE_SIZE;
        uint32_t in_page = pos % (uint32_t)PAGE_SIZE;
        uint32_t n = (uint32_t)PAGE_SIZE - in_page;
        if (n > len - done) n = len - done;
        uint8_t *frame = (uint8_t *)(uintptr_t)object->pages[page];
        if (to_object) {
            memcpy(frame + in_page, buffer + done, n);
        } else {
            memcpy(buffer + done, frame + in_page, n);
        }
        done += n;
    }
    spinlock_unlock(&g_shared_memory_lock);
    return 0;
}

int32_t shared_memory_copy_in(int32_t handle, uint32_t offset,
                              const uint8_t *data, uint32_t len)
{
    return shared_memory_copy(handle, offset, (uint8_t *)(uintptr_t)data, len, 1);
}

int32_t shared_memory_copy_out(int32_t handle, uint32_t offset,
                               uint8_t *out, uint32_t len)
{
    return shared_memory_copy(handle, offset, out, len, 0);
}

int32_t shared_memory_clear(int32_t handle, uint32_t from, uint32_t to)
{
    static const uint8_t zeros[PAGE_SIZE];
    int32_t rc = 0;
    while (from < to && rc == 0) {
        const uint32_t left = to - from;
        const uint32_t n = left < (uint32_t)PAGE_SIZE ? left : (uint32_t)PAGE_SIZE;
        rc = shared_memory_copy_in(handle, from, zeros, n);
        from += n;
    }
    return rc;
}

uint32_t shared_memory_size(int32_t handle)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    uint32_t size = object ? object->size : 0u;
    spinlock_unlock(&g_shared_memory_lock);
    return size;
}

uint64_t shared_memory_debug_pages(void)
{
    uint64_t pages = 0;
    for (uint32_t i = 0u; i < SHARED_MEMORY_OBJECT_MAX; ++i) {
        if (g_shared_objects[i].used) {
            pages += g_shared_objects[i].page_count;
        }
    }
    return pages;
}

uint32_t shared_memory_object_count(void)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    uint32_t used = 0u;
    for (uint32_t i = 0u; i < SHARED_MEMORY_OBJECT_MAX; ++i) {
        if (g_shared_objects[i].used) {
            ++used;
        }
    }
    spinlock_unlock(&g_shared_memory_lock);
    return used;
}

uint32_t shared_memory_mapping_count(int32_t handle)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    uint32_t count = object ? object->mapping_count : 0u;
    spinlock_unlock(&g_shared_memory_lock);
    return count;
}

void shared_memory_cleanup_process(int32_t pid)
{
    if (pid < 0) return;
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    for (uint32_t index = 0u; index < SHARED_MEMORY_OBJECT_MAX; ++index) {
        shared_object_t *object = &g_shared_objects[index];
        if (!object->used) continue;

        for (uint32_t i = 0u; i < object->mapping_count;) {
            if (object->mappings[i].pid == pid) {
                shared_memory_drop_mapping_locked(object, i);
                --object->references;
            } else {
                ++i;
            }
        }
        if (object->owner_pid == pid) {
            object->owner_pid = -1;
            object->granted_pid = -1;

            if (!object->is_public) {
                --object->references;
            }
        } else if (object->granted_pid == pid) {
            object->granted_pid = -1;
        }
        shared_memory_destroy_locked(object);
    }
    spinlock_unlock(&g_shared_memory_lock);
}

int32_t shared_memory_create_sparse(void)
{
    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    for (uint32_t index = 0u; index < SHARED_MEMORY_OBJECT_MAX; ++index) {
        shared_object_t *object = &g_shared_objects[index];
        if (object->used) continue;
        uint32_t generation = object->generation + 1u;
        if (generation == 0u || generation > 0x1fffffu) generation = 1u;
        memset(object, 0, sizeof(*object));
        object->used = 1u;
        object->generation = generation;
        object->owner_pid = -1;
        object->granted_pid = -1;
        object->references = 1u;
        object->is_public = 1u;
        object->is_sparse = 1u;
        int32_t handle = shared_memory_make_handle(index, generation);
        spinlock_unlock(&g_shared_memory_lock);
        return handle;
    }
    spinlock_unlock(&g_shared_memory_lock);
    return (int32_t)OS_STATUS_LIMIT_REACHED;
}

int shared_memory_sparse_extend(int32_t handle, uint32_t page_count)
{
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object || !object->is_sparse) {
        spinlock_unlock(&g_shared_memory_lock);
        return -1;
    }
    if (page_count <= object->page_count) {
        spinlock_unlock(&g_shared_memory_lock);
        return 0;
    }
    uint64_t **grown = (uint64_t **)malloc((size_t)page_count * sizeof(*grown));
    if (!grown) {
        spinlock_unlock(&g_shared_memory_lock);
        return -1;
    }
    memset(grown, 0, (size_t)page_count * sizeof(*grown));
    if (object->page_count != 0u) {
        memcpy(grown, object->pages, (size_t)object->page_count * sizeof(*grown));
    }
    free(object->pages);
    object->pages = grown;
    object->page_count = page_count;
    object->page_capacity = page_count;
    object->size = page_count * (uint32_t)PAGE_SIZE;
    spinlock_unlock(&g_shared_memory_lock);
    return 0;
}

uint8_t *shared_memory_sparse_page(int32_t handle, uint32_t page)
{
    spinlock_lock(&g_shared_memory_lock);
    const shared_object_t *object = shared_memory_find_locked(handle, NULL);
    uint8_t *frame = object && page < object->page_count ?
        (uint8_t *)object->pages[page] : NULL;
    spinlock_unlock(&g_shared_memory_lock);
    return frame;
}

void shared_memory_sparse_set_page(int32_t handle, uint32_t page, void *frame)
{
    spinlock_lock(&g_shared_memory_lock);
    const shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (object && object->is_sparse && page < object->page_count) {
        object->pages[page] = (uint64_t *)frame;
    }
    spinlock_unlock(&g_shared_memory_lock);
}

int shared_memory_take_unmapped(int32_t handle)
{
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    int unmapped = object != NULL && object->unmapped != 0u;
    if (unmapped) object->unmapped = 0u;
    spinlock_unlock(&g_shared_memory_lock);
    return unmapped;
}

int shared_memory_find_mapping(int32_t handle, uint64_t start, uint64_t length,
                               uint64_t *address_out, uint64_t *offset_out)
{
    int32_t caller = shm_current_asid();
    int found = 0;
    spinlock_lock(&g_shared_memory_lock);
    const shared_object_t *object = shared_memory_find_locked(handle, NULL);
    for (uint32_t i = 0u; object && !found && i < object->mapping_count; ++i) {
        const shared_mapping_t *m = &object->mappings[i];
        if (m->pid != caller || m->address + m->size <= start ||
            m->address >= start + length) {
            continue;
        }
        found = 1;
        if (address_out) *address_out = m->address;
        if (offset_out) *offset_out = m->offset;
    }
    spinlock_unlock(&g_shared_memory_lock);
    return found;
}

int32_t shared_memory_at(uint64_t address, uint64_t length, uint64_t *offset_out)
{
    const int32_t caller = shm_current_asid();
    int32_t handle = 0;
    spinlock_lock(&g_shared_memory_lock);
    for (uint32_t o = 0u; handle == 0 && o < SHARED_MEMORY_OBJECT_MAX; ++o) {
        const shared_object_t *object = &g_shared_objects[o];
        for (uint32_t i = 0u; object->used && !object->is_sparse && i < object->mapping_count; ++i) {
            const shared_mapping_t *m = &object->mappings[i];
            if (m->pid == caller && address >= m->address && address - m->address < m->size &&
                length <= m->size - (address - m->address)) {
                handle = shared_memory_make_handle(o, object->generation);
                *offset_out = m->offset + (address - m->address);
                break;
            }
        }
    }
    spinlock_unlock(&g_shared_memory_lock);
    return handle;
}

int32_t shared_memory_create_anonymous(uint64_t length)
{
    const uint64_t pages = (length + PAGE_SIZE - 1u) / PAGE_SIZE;
    if (length == 0u || length > SHARED_MEMORY_ANONYMOUS_MAX) {
        return (int32_t)OS_STATUS_INVALID_ARG;
    }
    const int32_t handle = shared_memory_create_sparse();
    if (handle <= 0) return handle;
    if (shared_memory_sparse_extend(handle, (uint32_t)pages) < 0) {
        (void)shared_memory_release(handle);
        return (int32_t)OS_STATUS_LIMIT_REACHED;
    }
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (object != NULL) object->fills_on_touch = 1u;
    spinlock_unlock(&g_shared_memory_lock);
    return handle;
}

static shared_mapping_t *find_mapping_at_locked(int32_t pid, uint64_t address,
                                                shared_object_t **object_out)
{
    for (uint32_t o = 0u; o < SHARED_MEMORY_OBJECT_MAX; ++o) {
        shared_object_t *object = &g_shared_objects[o];
        for (uint32_t i = 0u; object->used && i < object->mapping_count; ++i) {
            shared_mapping_t *m = &object->mappings[i];
            if (m->pid == pid && address >= m->address && address - m->address < m->size) {
                *object_out = object;
                return m;
            }
        }
    }
    return NULL;
}

int shared_memory_fault(int32_t pid, uint64_t space, uint64_t address)
{
    const uint64_t page = address & ~((uint64_t)PAGE_SIZE - 1u);
    uint64_t *fresh = NULL;
    int rc = 0;
    for (;;) {
        shared_object_t *object = NULL;
        const uint64_t irq = irq_save_disable();
        spinlock_lock(&g_shared_memory_lock);
        const shared_mapping_t *m = find_mapping_at_locked(pid, page, &object);
        const uint64_t index = m != NULL ? (m->offset + (page - m->address)) / PAGE_SIZE : 0u;
        bool wants_page = false;
        if (m != NULL && object->fills_on_touch && index < object->page_count) {
            if (object->pages[index] == NULL && fresh != NULL) {
                object->pages[index] = fresh;
                fresh = NULL;
            }
            wants_page = object->pages[index] == NULL;
            if (!wants_page) {
                rc = paging_map_user_page(space, page, (uint64_t)(uintptr_t)object->pages[index],
                                          PAGE_RW | PAGE_USER | PAGE_EXTERNAL) < 0 ? -1 : 1;
            }
        }
        spinlock_unlock(&g_shared_memory_lock);
        irq_restore(irq);
        if (!wants_page) break;
        fresh = (uint64_t *)alloc_page();
        if (fresh == NULL) return -1;
        cgroup_charge_frame((uint64_t)(uintptr_t)fresh, true);
        memset(fresh, 0, PAGE_SIZE);
    }
    if (fresh != NULL) free_page(fresh);
    return rc;
}

static bool map_for_child(const shared_mapping_t *m, uint64_t **pages, uint32_t page_count,
                          uint64_t child_space)
{
    const uint64_t first = m->offset / PAGE_SIZE;
    for (uint64_t i = 0u; i < m->size / PAGE_SIZE && first + i < page_count; ++i) {
        if (pages[first + i] != NULL &&
            paging_map_user_page(child_space, m->address + i * PAGE_SIZE,
                                 (uint64_t)(uintptr_t)pages[first + i],
                                 PAGE_RW | PAGE_USER | PAGE_EXTERNAL) < 0) {
            return false;
        }
    }
    return true;
}

static void copy_protection(int32_t parent, uint64_t child_space, uint64_t start, uint64_t end)
{
    vma_t area;
    while (start < end && vma_next(parent, start, &area) && area.start < end) {
        const uint64_t from = area.start > start ? area.start : start;
        const uint64_t to = area.end < end ? area.end : end;
        if ((area.flags & VMA_PROT) != VMA_PROT) {
            (void)paging_protect_user_range(child_space, from, to - from,
                                            vma_page_flags(area.flags));
        }
        start = area.end;
    }
}

int shared_memory_clone_mappings(int32_t parent, int32_t child, uint64_t child_space)
{
    shared_memory_init_once();
    for (uint32_t o = 0u; o < SHARED_MEMORY_OBJECT_MAX; ++o) {
        for (uint32_t i = 0u;; ++i) {
            spinlock_lock(&g_shared_memory_lock);
            shared_object_t *object = &g_shared_objects[o];
            while (object->used && i < object->mapping_count && object->mappings[i].pid != parent) {
                ++i;
            }
            if (!object->used || i >= object->mapping_count) {
                spinlock_unlock(&g_shared_memory_lock);
                break;
            }
            shared_mapping_t mapping = object->mappings[i];
            mapping.pid = child;
            const bool ready = map_for_child(&mapping, object->pages, object->page_count,
                                             child_space) &&
                               shared_memory_add_mapping_locked(object, &mapping) == 0;
            if (ready) object->references += mapping.map_refs;
            spinlock_unlock(&g_shared_memory_lock);
            if (!ready) return -1;
            copy_protection(parent, child_space, mapping.address, mapping.address + mapping.size);
        }
    }
    return 0;
}
