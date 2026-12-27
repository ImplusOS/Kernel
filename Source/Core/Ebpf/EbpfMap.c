#include "Core/Ebpf/EbpfMap.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Ebpf/EbpfProgram.h"
#include "Core/Memory/SharedMemory.h"
#include "Core/Random/Random.h"
#include "Core/Timer/Timer.h"
#include "Interfaces/HAL_CPU.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"

#define KEY_BYTES_MAX   512u
#define VALUE_BYTES_MAX (32u * 1024u * 1024u)
#define TOTAL_BYTES_MAX (64ull * 1024ull * 1024ull)
#define PREFIX_LENGTH_BYTES 4u
#define PREFIX_DATA_MAX     256u

static uint64_t map_lock(ebpf_map_t *map)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&map->lock);
    return flags;
}

static void map_unlock(ebpf_map_t *map, uint64_t flags)
{
    spinlock_unlock(&map->lock);
    irq_restore(flags);
}

bool ebpf_map_is_percpu(const ebpf_map_t *map)
{
    return map->shape.type == EBPF_MAP_PERCPU_HASH || map->shape.type == EBPF_MAP_PERCPU_ARRAY ||
           map->shape.type == EBPF_MAP_LRU_PERCPU_HASH;
}

static bool type_is_hash(uint32_t type)
{
    return type == EBPF_MAP_HASH || type == EBPF_MAP_PERCPU_HASH || type == EBPF_MAP_LRU_HASH ||
           type == EBPF_MAP_LRU_PERCPU_HASH;
}

bool ebpf_map_is_hash(const ebpf_map_t *map)
{
    return type_is_hash(map->shape.type);
}

static bool forgets_oldest(const ebpf_map_t *map)
{
    return map->shape.type == EBPF_MAP_LRU_HASH || map->shape.type == EBPF_MAP_LRU_PERCPU_HASH;
}

static bool type_is_queue(uint32_t type)
{
    return type == EBPF_MAP_QUEUE || type == EBPF_MAP_STACK;
}

static bool type_is_indexed(uint32_t type)
{
    return type == EBPF_MAP_ARRAY || type == EBPF_MAP_PERCPU_ARRAY || type == EBPF_MAP_PROGRAMS ||
           type == EBPF_MAP_PERF_EVENTS || type == EBPF_MAP_STACKS;
}

static bool holds_references(uint32_t type)
{
    return type == EBPF_MAP_PROGRAMS || type == EBPF_MAP_PERF_EVENTS;
}

uint32_t ebpf_map_outer_value_size(const ebpf_map_t *map)
{
    return ebpf_map_is_percpu(map) ? map->stride * map->copies : map->shape.value_size;
}

static bool shape_is_valid(const ebpf_map_request_t *shape)
{
    const uint32_t type = shape->type;
    if ((shape->flags & ~EBPF_MAP_FLAGS_KNOWN) != 0u || shape->entries == 0u) return false;
    if ((shape->flags & EBPF_MAP_MAPPABLE) != 0u && type != EBPF_MAP_ARRAY) return false;
    if ((shape->flags & EBPF_MAP_READ_ONLY) != 0u && (shape->flags & EBPF_MAP_WRITE_ONLY) != 0u) {
        return false;
    }
    if (type == EBPF_MAP_RING) {
        return shape->key_size == 0u && shape->value_size == 0u &&
               shape->entries % PAGE_SIZE == 0u && (shape->entries & (shape->entries - 1u)) == 0u;
    }
    if (shape->value_size == 0u || shape->value_size > VALUE_BYTES_MAX) return false;
    if (type_is_queue(type)) return shape->key_size == 0u;
    if (type_is_indexed(type)) {
        return shape->key_size == sizeof(uint32_t) &&
               (!holds_references(type) || shape->value_size == sizeof(uint32_t)) &&
               (type != EBPF_MAP_STACKS || shape->value_size % sizeof(uint64_t) == 0u) &&
               (shape->flags & EBPF_MAP_NO_PREALLOC) == 0u;
    }
    if (type == EBPF_MAP_PREFIXES) {
        return shape->key_size > PREFIX_LENGTH_BYTES &&
               shape->key_size <= PREFIX_LENGTH_BYTES + PREFIX_DATA_MAX &&
               (shape->flags & EBPF_MAP_NO_PREALLOC) != 0u;
    }
    return type_is_hash(type) && shape->key_size != 0u && shape->key_size <= KEY_BYTES_MAX;
}

uint64_t ebpf_map_bytes(const ebpf_map_t *map)
{
    if (map->shape.type == EBPF_MAP_RING) {
        return 3ull * map->shape.entries + 2ull * PAGE_SIZE;
    }
    const uint64_t each = (uint64_t)map->stride * map->copies +
                          (map->keys != NULL ? map->shape.key_size + 16ull : 0ull);
    return each * map->shape.entries;
}

static void map_destroy(ebpf_object_t *object)
{
    ebpf_map_t *map = (ebpf_map_t *)object;
    if (map->memory > 0) {
        (void)shared_memory_release(map->memory);
    } else {
        free(map->values);
    }
    free(map->shadow);
    free(map->keys);
    free(map->buckets);
    free(map->links);
    free(map->touched);
    ebpf_object_drop(map->types, false);
    free(map);
}

static void map_end_use(ebpf_object_t *object)
{
    ebpf_map_t *map = (ebpf_map_t *)object;
    for (uint32_t i = 0u; map->shape.type == EBPF_MAP_PROGRAMS && i < map->shape.entries; ++i) {
        (void)ebpf_map_store_reference(map, i, 0u, EBPF_UPDATE_ANY);
    }
}

uint8_t *ebpf_map_shared_pages(ebpf_map_t *map, uint64_t bytes)
{
    const uint32_t pages = (uint32_t)((bytes + PAGE_SIZE - 1u) / PAGE_SIZE);
    uint8_t *memory = alloc_contiguous_pages(pages, 1u);
    const int32_t handle = memory != NULL ? shared_memory_create_sparse() : 0;
    if (handle <= 0 || shared_memory_sparse_extend(handle, pages) != 0) {
        if (handle > 0) (void)shared_memory_release(handle);
        if (memory != NULL) free_contiguous_pages(memory, pages);
        return NULL;
    }
    memset(memory, 0, (uint64_t)pages * PAGE_SIZE);
    for (uint32_t i = 0u; i < pages; ++i) {
        shared_memory_sparse_set_page(handle, i, memory + (uint64_t)i * PAGE_SIZE);
    }
    map->memory = handle;
    map->memory_pages = pages;
    return memory;
}

static bool prepare_table(ebpf_map_t *map)
{
    const uint32_t entries = map->shape.entries;
    uint32_t buckets = 1u;
    while (buckets < entries && buckets < (1u << 20)) buckets <<= 1;
    map->bucket_mask = buckets - 1u;
    map->keys = calloc(entries, map->shape.key_size);
    map->buckets = malloc(buckets * sizeof(uint32_t));
    map->links = malloc(entries * sizeof(uint32_t));
    map->touched = calloc(entries, sizeof(uint64_t));
    if (map->keys == NULL || map->buckets == NULL || map->links == NULL || map->touched == NULL) {
        return false;
    }
    memset(map->buckets, 0xFF, buckets * sizeof(uint32_t));
    for (uint32_t i = 0u; i < entries; ++i) {
        map->links[i] = i + 1u < entries ? i + 1u : EBPF_NO_ENTRY;
    }
    kernel_random_bytes((uint8_t *)&map->seed, sizeof(map->seed));
    return true;
}

int32_t ebpf_map_create(const ebpf_map_request_t *request, uint32_t owner, ebpf_map_t **out)
{
    if (!shape_is_valid(request)) return EBPF_ERROR_INVALID;
    ebpf_map_t *map = malloc(sizeof(*map));
    if (map == NULL) return EBPF_ERROR_NO_MEMORY;
    memset(map, 0, sizeof(*map));
    spinlock_init(&map->lock);
    map->shape = *request;
    map->copies = 1u;
    if (ebpf_map_is_percpu(map)) map->copies = smp_get_possible_cpu_count();
    map->stride = (request->value_size + 7u) & ~7u;
    if (holds_references(request->type)) map->stride = sizeof(uint64_t);
    map->owner = owner;
    map->load_time_ns = timer_monotonic_ns();
    map->object.destroy = map_destroy;
    map->object.end_use = map_end_use;
    const uint64_t bytes = (uint64_t)map->stride * map->copies * request->entries;
    int32_t rc = 0;
    if (request->type == EBPF_MAP_RING) {
        rc = ebpf_ring_create(map);
    } else if (bytes > TOTAL_BYTES_MAX ||
               (uint64_t)request->key_size * request->entries > TOTAL_BYTES_MAX) {
        rc = EBPF_ERROR_TOO_BIG;
    } else {
        map->values = (request->flags & EBPF_MAP_MAPPABLE) != 0u ? ebpf_map_shared_pages(map, bytes)
                                                                 : calloc(1u, bytes);
        const bool keyed = type_is_hash(request->type) || request->type == EBPF_MAP_PREFIXES;
        if (map->values == NULL || (keyed && !prepare_table(map))) rc = EBPF_ERROR_NO_MEMORY;
    }
    if (rc != 0) {
        map_destroy(&map->object);
        return rc;
    }
    ebpf_object_add(&map->object, EBPF_OBJECT_MAP);
    *out = map;
    return 0;
}

static uint8_t *value_at(const ebpf_map_t *map, uint32_t index, uint32_t cpu)
{
    const uint32_t copy = map->copies > 1u ? cpu : 0u;
    return map->values + (uint64_t)map->stride * ((uint64_t)index * map->copies + copy);
}

static uint8_t *key_at(const ebpf_map_t *map, uint32_t index)
{
    return map->keys + (uint64_t)map->shape.key_size * index;
}

static uint32_t bucket_of(const ebpf_map_t *map, const void *key)
{
    const uint8_t *bytes = key;
    uint64_t hash = map->seed;
    for (uint32_t i = 0u; i < map->shape.key_size; ++i) {
        hash = (hash ^ bytes[i]) * 0x100000001B3ull;
    }
    return (uint32_t)(hash ^ (hash >> 32)) & map->bucket_mask;
}

static uint32_t find_keyed(const ebpf_map_t *map, const void *key)
{
    uint32_t index = map->buckets[bucket_of(map, key)];
    while (index != EBPF_NO_ENTRY && memcmp(key_at(map, index), key, map->shape.key_size) != 0) {
        index = map->links[index];
    }
    return index;
}

static bool prefix_matches(const uint8_t *stored, const uint8_t *asked, uint32_t bits)
{
    const uint32_t whole = bits / 8u;
    const uint32_t rest = bits % 8u;
    if (memcmp(stored, asked, whole) != 0) return false;
    return rest == 0u || ((stored[whole] ^ asked[whole]) & (0xFFu << (8u - rest)) & 0xFFu) == 0u;
}

static uint32_t find_prefix(const ebpf_map_t *map, const uint8_t *key, bool exact)
{
    uint32_t asked;
    uint32_t best = EBPF_NO_ENTRY;
    uint32_t best_bits = 0u;
    memcpy(&asked, key, sizeof(asked));
    for (uint32_t bucket = 0u; bucket <= map->bucket_mask; ++bucket) {
        for (uint32_t i = map->buckets[bucket]; i != EBPF_NO_ENTRY; i = map->links[i]) {
            uint32_t bits;
            memcpy(&bits, key_at(map, i), sizeof(bits));
            if (exact ? bits != asked : bits > asked || (best != EBPF_NO_ENTRY && bits <= best_bits)) {
                continue;
            }
            if (prefix_matches(key_at(map, i) + PREFIX_LENGTH_BYTES, key + PREFIX_LENGTH_BYTES, bits)) {
                best = i;
                best_bits = bits;
            }
        }
    }
    return best;
}

static uint32_t find_locked(ebpf_map_t *map, const void *key, bool exact)
{
    if (type_is_indexed(map->shape.type)) {
        uint32_t index;
        memcpy(&index, key, sizeof(index));
        return index < map->shape.entries ? index : EBPF_NO_ENTRY;
    }
    if (map->shape.type == EBPF_MAP_PREFIXES) return find_prefix(map, key, exact);
    return ebpf_map_is_hash(map) ? find_keyed(map, key) : EBPF_NO_ENTRY;
}

uint8_t *ebpf_map_find(ebpf_map_t *map, const void *key, uint32_t cpu)
{
    const uint64_t flags = map_lock(map);
    const uint32_t index = find_locked(map, key, false);
    if (index != EBPF_NO_ENTRY && map->touched != NULL) map->touched[index] = ++map->clock;
    map_unlock(map, flags);
    return index != EBPF_NO_ENTRY ? value_at(map, index, cpu) : NULL;
}

static void remove_locked(ebpf_map_t *map, uint32_t index)
{
    uint32_t *at = &map->buckets[bucket_of(map, key_at(map, index))];
    while (*at != index) at = &map->links[*at];
    *at = map->links[index];
    map->links[index] = map->free_entry;
    map->free_entry = index;
    map->touched[index] = 0u;
    --map->used;
}

static uint32_t oldest_locked(const ebpf_map_t *map)
{
    uint32_t oldest = 0u;
    for (uint32_t i = 1u; i < map->shape.entries; ++i) {
        if (map->touched[i] < map->touched[oldest]) oldest = i;
    }
    return oldest;
}

static uint32_t add_locked(ebpf_map_t *map, const void *key)
{
    if (map->free_entry == EBPF_NO_ENTRY && forgets_oldest(map)) {
        remove_locked(map, oldest_locked(map));
    }
    const uint32_t index = map->free_entry;
    if (index == EBPF_NO_ENTRY) return index;
    map->free_entry = map->links[index];
    memcpy(key_at(map, index), key, map->shape.key_size);
    uint32_t *bucket = &map->buckets[bucket_of(map, key)];
    map->links[index] = *bucket;
    *bucket = index;
    ++map->used;
    for (uint32_t cpu = 0u; cpu < map->copies; ++cpu) {
        memset(value_at(map, index, cpu), 0, map->stride);
    }
    return index;
}

int32_t ebpf_map_update(ebpf_map_t *map, const void *key, const void *value, uint64_t flags,
                        uint32_t cpu, bool all_cpus)
{
    if (flags > EBPF_UPDATE_EXISTS) return EBPF_ERROR_INVALID;
    if (map->shape.type == EBPF_MAP_PREFIXES) {
        uint32_t bits;
        memcpy(&bits, key, sizeof(bits));
        if (bits > (map->shape.key_size - PREFIX_LENGTH_BYTES) * 8u) return EBPF_ERROR_INVALID;
    }
    const uint64_t irq = map_lock(map);
    const bool indexed = type_is_indexed(map->shape.type);
    uint32_t index = find_locked(map, key, true);
    int32_t rc = 0;
    if (index == EBPF_NO_ENTRY && indexed) {
        rc = EBPF_ERROR_TOO_BIG;
    } else if (index != EBPF_NO_ENTRY && flags == EBPF_UPDATE_NEW) {
        rc = EBPF_ERROR_EXISTS;
    } else if (index == EBPF_NO_ENTRY && flags == EBPF_UPDATE_EXISTS) {
        rc = EBPF_ERROR_NOT_FOUND;
    } else if (index == EBPF_NO_ENTRY) {
        index = add_locked(map, key);
        rc = index == EBPF_NO_ENTRY ? EBPF_ERROR_TOO_BIG : 0;
    }
    if (rc == 0 && all_cpus && map->copies > 1u) {
        for (uint32_t i = 0u; i < map->copies; ++i) {
            memcpy(value_at(map, index, i), (const uint8_t *)value + (uint64_t)map->stride * i,
                   map->shape.value_size);
        }
    } else if (rc == 0) {
        memcpy(value_at(map, index, cpu), value, map->shape.value_size);
    }
    if (rc == 0 && map->touched != NULL) map->touched[index] = ++map->clock;
    map_unlock(map, irq);
    return rc;
}

int32_t ebpf_map_delete(ebpf_map_t *map, const void *key)
{
    if (map->shape.type == EBPF_MAP_PROGRAMS || map->shape.type == EBPF_MAP_PERF_EVENTS) {
        uint32_t index;
        memcpy(&index, key, sizeof(index));
        if (index >= map->shape.entries) return EBPF_ERROR_TOO_BIG;
        const uint64_t before = ebpf_map_reference(map, index);
        if (before == 0u) return EBPF_ERROR_NOT_FOUND;
        if (map->shape.type == EBPF_MAP_PROGRAMS) {
            ebpf_object_drop((ebpf_object_t *)(uintptr_t)before, false);
        }
        return ebpf_map_store_reference(map, index, 0u, EBPF_UPDATE_ANY);
    }
    if (map->shape.type == EBPF_MAP_STACKS) {
        uint8_t *value = ebpf_map_find(map, key, 0u);
        if (value == NULL) return EBPF_ERROR_NOT_FOUND;
        memset(value, 0, map->stride);
        return 0;
    }
    if (map->keys == NULL) return EBPF_ERROR_INVALID;
    const uint64_t flags = map_lock(map);
    const uint32_t index = find_locked(map, key, true);
    if (index != EBPF_NO_ENTRY) remove_locked(map, index);
    map_unlock(map, flags);
    return index != EBPF_NO_ENTRY ? 0 : EBPF_ERROR_NOT_FOUND;
}

static uint32_t following_locked(const ebpf_map_t *map, uint32_t index)
{
    uint32_t bucket = 0u;
    if (index != EBPF_NO_ENTRY) {
        if (map->links[index] != EBPF_NO_ENTRY) return map->links[index];
        bucket = bucket_of(map, key_at(map, index)) + 1u;
    }
    for (; bucket <= map->bucket_mask; ++bucket) {
        if (map->buckets[bucket] != EBPF_NO_ENTRY) return map->buckets[bucket];
    }
    return EBPF_NO_ENTRY;
}

static bool stack_is_empty(const uint8_t *value)
{
    uint64_t first;
    memcpy(&first, value, sizeof(first));
    return first == 0u;
}

int32_t ebpf_map_next_key(ebpf_map_t *map, const void *key, void *next)
{
    if (type_is_indexed(map->shape.type)) {
        uint32_t index = 0u;
        if (key != NULL) memcpy(&index, key, sizeof(index));
        uint32_t following = key == NULL || index >= map->shape.entries ? 0u : index + 1u;
        while (map->shape.type == EBPF_MAP_STACKS && following < map->shape.entries &&
               stack_is_empty(value_at(map, following, 0u))) {
            ++following;
        }
        if (following >= map->shape.entries) return EBPF_ERROR_NOT_FOUND;
        memcpy(next, &following, sizeof(following));
        return 0;
    }
    if (map->keys == NULL) return EBPF_ERROR_INVALID;
    const uint64_t flags = map_lock(map);
    const uint32_t at = key != NULL ? find_locked(map, key, true) : EBPF_NO_ENTRY;
    const uint32_t index = following_locked(map, at);
    if (index != EBPF_NO_ENTRY) memcpy(next, key_at(map, index), map->shape.key_size);
    map_unlock(map, flags);
    return index != EBPF_NO_ENTRY ? 0 : EBPF_ERROR_NOT_FOUND;
}

int32_t ebpf_map_copy_value(ebpf_map_t *map, const void *key, void *out, bool remove)
{
    if (type_is_queue(map->shape.type)) return ebpf_map_pop(map, out, !remove);
    const uint64_t flags = map_lock(map);
    const uint32_t index = find_locked(map, key, false);
    const bool found = index != EBPF_NO_ENTRY &&
                       (map->shape.type != EBPF_MAP_STACKS || !stack_is_empty(value_at(map, index, 0u)));
    if (found && map->copies > 1u) {
        memcpy(out, value_at(map, index, 0u), (uint64_t)map->stride * map->copies);
    } else if (found) {
        memcpy(out, value_at(map, index, 0u), map->shape.value_size);
    }
    if (found && remove && map->keys != NULL) remove_locked(map, index);
    map_unlock(map, flags);
    return found ? 0 : EBPF_ERROR_NOT_FOUND;
}

int32_t ebpf_map_push(ebpf_map_t *map, const void *value, uint64_t flags)
{
    if (!type_is_queue(map->shape.type) || (flags & ~(uint64_t)EBPF_UPDATE_EXISTS) != 0u) {
        return EBPF_ERROR_INVALID;
    }
    const uint64_t irq = map_lock(map);
    int32_t rc = 0;
    if (map->tail - map->head >= map->shape.entries) {
        if ((flags & EBPF_UPDATE_EXISTS) != 0u) {
            ++map->head;
        } else {
            rc = EBPF_ERROR_TOO_BIG;
        }
    }
    if (rc == 0) {
        memcpy(value_at(map, (uint32_t)(map->tail++ % map->shape.entries), 0u), value,
               map->shape.value_size);
    }
    map_unlock(map, irq);
    return rc;
}

int32_t ebpf_map_pop(ebpf_map_t *map, void *value, bool keep)
{
    if (!type_is_queue(map->shape.type)) return EBPF_ERROR_INVALID;
    const uint64_t flags = map_lock(map);
    const bool any = map->tail != map->head;
    const bool newest = map->shape.type == EBPF_MAP_STACK;
    if (any) {
        const uint64_t at = newest ? map->tail - 1u : map->head;
        memcpy(value, value_at(map, (uint32_t)(at % map->shape.entries), 0u), map->shape.value_size);
        if (!keep && newest) --map->tail;
        if (!keep && !newest) ++map->head;
    } else {
        memset(value, 0, map->shape.value_size);
    }
    map_unlock(map, flags);
    return any ? 0 : EBPF_ERROR_NOT_FOUND;
}

uint8_t *ebpf_map_entry(ebpf_map_t *map, uint32_t index, uint32_t cpu, const uint8_t **key)
{
    if (index >= map->shape.entries) return NULL;
    if (map->keys == NULL) return value_at(map, index, cpu);
    *key = key_at(map, index);
    return map->touched[index] != 0u ? value_at(map, index, cpu) : NULL;
}

int32_t ebpf_map_store_reference(ebpf_map_t *map, uint32_t index, uint64_t reference, uint64_t flags)
{
    if (flags != EBPF_UPDATE_ANY) return EBPF_ERROR_INVALID;
    if (index >= map->shape.entries) return EBPF_ERROR_TOO_BIG;
    const uint64_t irq = map_lock(map);
    uint64_t *slot = (uint64_t *)(void *)value_at(map, index, 0u);
    const uint64_t before = *slot;
    *slot = reference;
    map_unlock(map, irq);
    if (map->shape.type == EBPF_MAP_PROGRAMS && before != 0u) {
        ebpf_object_drop((ebpf_object_t *)(uintptr_t)before, false);
    }
    return 0;
}

uint64_t ebpf_map_reference(ebpf_map_t *map, uint32_t index)
{
    if (index >= map->shape.entries) return 0u;
    const uint64_t irq = map_lock(map);
    const uint64_t reference = *(const uint64_t *)(const void *)value_at(map, index, 0u);
    if (map->shape.type == EBPF_MAP_PROGRAMS && reference != 0u) {
        ebpf_object_hold((ebpf_object_t *)(uintptr_t)reference, false);
    }
    map_unlock(map, irq);
    return reference;
}
