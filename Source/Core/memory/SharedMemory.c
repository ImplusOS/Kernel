#include "SharedMemory.h"

#include "Core/process/ProcessManager.h"
#include "Core/sync/Spinlock.h"
#include "MemoryManagement/Memory_Main.h"
#include "kernel/status.h"
#include "mmu/Paging_Main.h"
#include "Debug/serial/Serial.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHARED_MEMORY_OBJECT_MAX 1024u
#define SHARED_MEMORY_MAPPING_MAX 32u
#define SHARED_MEMORY_MAX_BYTES (64u * 1024u * 1024u)
#define SHARED_MEMORY_HANDLE_INDEX_BITS 10u
#define SHARED_MEMORY_HANDLE_INDEX_MASK 0x3ffu

typedef struct {
    int32_t pid;
    uint64_t address;
    /* Byte length of the mapping (the object's page-rounded size). Stored so
     * munmap(2) can match a range instead of only an exact start address. */
    uint64_t size;
    void *allocation_base;
    /* How many times this address space has mapped the object. A second
     * mmap() of the same object aliases the first mapping rather than making
     * a new one, so the range must survive until the last unmap: Chromium
     * holds a writable and a read-only descriptor for one shared-memory
     * region in the same process and maps both, and freeing the range on the
     * first munmap() handed live memory back to the user allocator. */
    uint32_t map_refs;
} shared_mapping_t;

typedef struct {
    uint8_t used;
    uint32_t generation;
    int32_t owner_pid;
    int32_t granted_pid;
    uint32_t size;
    uint32_t page_count;
    uint64_t **pages;
    uint32_t references;
    uint32_t mapping_count;
    /* Any address space may map it (backing store of a file that anyone can
     * open, e.g. under /dev/shm), not just the owner and its grantee. */
    uint8_t is_public;
    shared_mapping_t mappings[SHARED_MEMORY_MAPPING_MAX];
} shared_object_t;

static shared_object_t g_shared_objects[SHARED_MEMORY_OBJECT_MAX];
static spinlock_t g_shared_memory_lock;
static int g_shared_memory_initialized;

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
    uint32_t generation = object->generation;
    memset(object, 0, sizeof(*object));
    object->generation = generation;
}

/* Shared memory belongs to an address space, not to a thread. Every thread
 * has its own pid here, so comparing raw pids refused a handoff the moment a
 * process did it from a worker thread -- which is exactly what GTK3 does:
 * the wl_shm memfd is created on one thread and passed over AF_UNIX from
 * another, and shared_memory_grant() answered ACCESS_DENIED, leaving the
 * compositor with "create_pool without an fd" and the client with no
 * buffers at all. Normalise every identity to the address-space owner. */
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
        object->pages = pages;
        object->references = 1u;
        int32_t handle = shared_memory_make_handle(index, generation);
        spinlock_unlock(&g_shared_memory_lock);
        return handle;
    }
    spinlock_unlock(&g_shared_memory_lock);

    for (uint32_t i = 0u; i < page_count; ++i) free_page(pages[i]);
    free(pages);
    /* A browser turns this into a failed mmap of a /dev/shm file and then
     * into page loads failing with ERR_INSUFFICIENT_RESOURCES, with no
     * message of its own. */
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

/*
 * `allow_alias` decides what a second map of the same object from the same
 * address space gets.
 *
 * The native SYS_SHM_MAP contract is idempotent -- map twice, get the same
 * pointer -- and the compositor relies on it. mmap(2) is not: each call is a
 * separate mapping at its own address, and callers key off that address.
 * Chromium's base::SharedMemoryTracker records every mapping in a map keyed by
 * address and CHECKs the entry back out on unmap, so handing it the same
 * pointer twice takes the process down at
 * shared_memory_tracker.cc:62. The Linux path therefore asks for a fresh
 * mapping of the same physical pages.
 */
static void *shared_memory_map_ex(int32_t handle, int allow_alias)
{
    int32_t caller = shm_current_asid();
    if (caller < 0) return NULL;

    shared_memory_init_once();
    spinlock_lock(&g_shared_memory_lock);
    shared_object_t *object = shared_memory_find_locked(handle, NULL);
    if (!object ||
        (!object->is_public &&
         object->owner_pid != caller && object->granted_pid != caller) ||
        object->mapping_count >= SHARED_MEMORY_MAPPING_MAX) {
        spinlock_unlock(&g_shared_memory_lock);
        return NULL;
    }
    for (uint32_t i = 0u; allow_alias && i < object->mapping_count; ++i) {
        if (object->mappings[i].pid == caller) {
            /* Alias the existing mapping, but count it: every successful
             * shared_memory_map() is matched by one shared_memory_unmap(),
             * and each of those drops an object reference. Returning early
             * without taking one used to let the second unmap destroy an
             * object the first mapping was still using. */
            ++object->mappings[i].map_refs;
            ++object->references;
            void *address = (void *)(uintptr_t)object->mappings[i].address;
            spinlock_unlock(&g_shared_memory_lock);
            return address;
        }
    }
    ++object->references;
    uint32_t page_count = object->page_count;
    uint64_t **pages = object->pages;
    uint32_t generation = object->generation;
    spinlock_unlock(&g_shared_memory_lock);

    /* Reserve exactly the pages this mapping will use. The old size+0xFFF
     * rounded up past the object on non-page-multiple sizes, and the extra
     * tail could land in the next allocation's first page. process_user_alloc()
     * now returns page-aligned, page-sized slots, so the address needs no
     * further rounding either. */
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
                (uint64_t)(uintptr_t)pages[mapped_pages],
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
    if (!object || object->generation != generation ||
        object->mapping_count >= SHARED_MEMORY_MAPPING_MAX) {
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
    shared_mapping_t *mapping = &object->mappings[object->mapping_count++];
    mapping->pid = caller;
    mapping->address = address;
    mapping->size = allocation_size;
    mapping->allocation_base = allocation_base;
    mapping->map_refs = 1u;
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
        object->mapping_count >= SHARED_MEMORY_MAPPING_MAX ||
        first + count > (uint64_t)object->page_count) {
        spinlock_unlock(&g_shared_memory_lock);
        return NULL;
    }
    ++object->references;
    uint64_t **pages = object->pages;
    uint32_t generation = object->generation;
    spinlock_unlock(&g_shared_memory_lock);

    uint64_t cr3 = process_get_current_cr3();
    uint64_t mapped = 0u;
    for (; mapped < count; ++mapped) {
        if (paging_map_user_page(cr3, address + mapped * PAGE_SIZE,
                                 (uint64_t)(uintptr_t)pages[first + mapped],
                                 PAGE_RW | PAGE_USER | PAGE_EXTERNAL) < 0) {
            break;
        }
    }
    spinlock_lock(&g_shared_memory_lock);
    object = shared_memory_find_locked(handle, NULL);
    if (mapped != count || !object || object->generation != generation ||
        object->mapping_count >= SHARED_MEMORY_MAPPING_MAX) {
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
    shared_mapping_t *mapping = &object->mappings[object->mapping_count++];
    mapping->pid = caller;
    mapping->address = address;
    mapping->size = count * PAGE_SIZE;
    mapping->allocation_base = NULL; /* the caller's range, not ours to free */
    mapping->map_refs = 1u;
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
        if (mapping->pid != caller ||
            mapping->address != (uint64_t)(uintptr_t)address) {
            continue;
        }
        found = 1;
        /* Only the last unmap of an aliased mapping releases the range. */
        if (mapping->map_refs > 1u) {
            --mapping->map_refs;
        } else {
            allocation_base = mapping->allocation_base;
            object->mappings[i] = object->mappings[--object->mapping_count];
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

int shared_memory_unmap_range(void *address, uint64_t length)
{
    int32_t caller = shm_current_asid();
    if (caller < 0 || address == NULL) {
        return 0;
    }

    uint64_t start = (uint64_t)(uintptr_t)address;
    uint64_t end = 0u;
    if (length != 0u) {
        end = start + length;
        if (end <= start) {
            return 0;
        }
    }

    shared_memory_init_once();
    int handled = 0;

    /* A single munmap(2) may cover several adjacent shared mappings (some
     * allocators coalesce neighbouring regions before unmapping them), so
     * release every mapping the range touches, not just one whose start
     * happens to equal the requested address. Leftovers kept both the
     * address range and the object's reference alive, and the next
     * allocation at that range then fought over the page tables with a
     * mapping userland had already forgotten. */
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
                if (m->pid != caller) {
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

        handled = 1;
        if (mapping->map_refs > 1u) {
            /* An aliased native SYS_SHM_MAP mapping is released one
             * reference at a time. */
            --mapping->map_refs;
            --object->references;
            shared_memory_destroy_locked(object);
            spinlock_unlock(&g_shared_memory_lock);
            break;
        }

        void *allocation_base = mapping->allocation_base;
        uint64_t fixed_address = mapping->address;
        uint64_t fixed_size = mapping->size;
        object->mappings[mapping_index] =
            object->mappings[--object->mapping_count];
        spinlock_unlock(&g_shared_memory_lock);

        if (allocation_base != NULL) {
            (void)process_user_free(allocation_base);
        } else {
            /* A MAP_FIXED mapping (shared_memory_map_fixed()): the range is
             * the caller's, so only the page-table entries go. They must, or
             * the object's pages stay reachable after it is freed. */
            (void)paging_unmap_range(process_get_current_cr3(),
                                     fixed_address, fixed_size);
        }

        spinlock_lock(&g_shared_memory_lock);
        /* Re-find by generation: the table may have moved under us. */
        if (object->used && object->generation == generation) {
            --object->references;
            shared_memory_destroy_locked(object);
        }
        spinlock_unlock(&g_shared_memory_lock);

        /* shmdt(2) names exactly one mapping; munmap(2) has to release
         * every mapping its range covers. */
        if (length == 0u) {
            break;
        }
    }

    return handled;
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
                addr < mapping->address + (uint64_t)object->size) {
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
                addr < mapping->address + (uint64_t)object->size) {
                /* Object slot + generation + offset: the same for every
                 * process that maps the object, wherever it maps it. */
                key = (1ull << 63) | ((uint64_t)o << 48) |
                      ((uint64_t)(object->generation & 0xFFFFu) << 32) |
                      (addr - mapping->address);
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

/* Copy between a kernel buffer and the object's pages. The pages are
 * identity-reachable physical frames, so this needs no mapping. The object
 * stays alive for the copy because the caller holds a reference. */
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
    uint64_t **pages = object->pages;
    spinlock_unlock(&g_shared_memory_lock);

    uint32_t done = 0u;
    while (done < len) {
        uint32_t pos = offset + done;
        uint32_t page = pos / (uint32_t)PAGE_SIZE;
        uint32_t in_page = pos % (uint32_t)PAGE_SIZE;
        uint32_t n = (uint32_t)PAGE_SIZE - in_page;
        if (n > len - done) n = len - done;
        uint8_t *frame = (uint8_t *)(uintptr_t)pages[page];
        if (to_object) {
            memcpy(frame + in_page, buffer + done, n);
        } else {
            memcpy(buffer + done, frame + in_page, n);
        }
        done += n;
    }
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
                object->mappings[i] =
                    object->mappings[--object->mapping_count];
                --object->references;
            } else {
                ++i;
            }
        }
        if (object->owner_pid == pid) {
            object->owner_pid = -1;
            object->granted_pid = -1;
            /* A public object is kept alive by whatever published it -- a
             * tmpfs slot or a memfd -- not by the process that happened to
             * create it first. That publisher holds its own reference and
             * releases it when the file dies. Dropping the reference here
             * as well freed the pages out from under another process that
             * still had them mapped: Chromium maps a /dev/shm file in the
             * browser and the renderer, the browser exits first, and the
             * renderer's next write lands in a frame the allocator has
             * already handed to someone else. */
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
