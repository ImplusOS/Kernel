#include "Core/Ebpf/EbpfMap.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Memory/SharedMemory.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Poll_Wait.h"
#include "Interfaces/HAL_CPU.h"
#include "MMU/Paging.h"

#define HEADER_BYTES    8u
#define RECORD_BUSY     0x80000000u
#define RECORD_DISCARD  0x40000000u
#define RECORD_MAX      0x3FFFFFFFu
#define DATA_FIRST_PAGE 2u
#define WITHOUT_WAKE    1u
#define ALWAYS_WAKE     2u

#define QUERY_AVAILABLE 0u
#define QUERY_SIZE      1u
#define QUERY_CONSUMER  2u
#define QUERY_PRODUCER  3u

static uint32_t g_wake_due;

static uint64_t *consumer_of(const ebpf_map_t *map)
{
    return (uint64_t *)(void *)map->values;
}

static uint64_t *producer_of(const ebpf_map_t *map)
{
    return (uint64_t *)(void *)(map->values + PAGE_SIZE);
}

int32_t ebpf_ring_create(ebpf_map_t *map)
{
    map->values = ebpf_map_shared_pages(map, 2u * PAGE_SIZE + (uint64_t)map->shape.entries);
    map->shadow = malloc(map->shape.entries);
    if (map->values == NULL || map->shadow == NULL) return EBPF_ERROR_NO_MEMORY;
    map->ring_data = map->values + 2u * PAGE_SIZE;
    return 0;
}

bool ebpf_ring_reserve(ebpf_map_t *map, uint64_t size, ebpf_reserved_t *out)
{
    if (map->shape.type != EBPF_MAP_RING || size + HEADER_BYTES > map->shape.entries ||
        size > RECORD_MAX) {
        return false;
    }
    const uint32_t mask = map->shape.entries - 1u;
    const uint32_t total = ((uint32_t)size + HEADER_BYTES + 7u) & ~7u;
    const uint64_t irq = irq_save_disable();
    spinlock_lock(&map->lock);
    const uint64_t at = map->head;
    const uint64_t consumed = __atomic_load_n(consumer_of(map), __ATOMIC_ACQUIRE);
    const bool fits = at + total - consumed <= mask;
    if (fits) {
        const uint32_t inside = (uint32_t)at & mask;
        const uint32_t header[2] = { (uint32_t)size | RECORD_BUSY,
                                     inside / (uint32_t)PAGE_SIZE + DATA_FIRST_PAGE };
        memcpy(map->ring_data + inside, header, sizeof(header));
        map->head = at + total;
        out->map = map;
        out->size = (uint32_t)size;
        out->inside = inside;
        out->memory = inside + total > map->shape.entries ? map->shadow
                                                          : map->ring_data + inside + HEADER_BYTES;
        __atomic_store_n(producer_of(map), map->head, __ATOMIC_RELEASE);
    }
    spinlock_unlock(&map->lock);
    irq_restore(irq);
    return fits;
}

void ebpf_ring_commit(const ebpf_reserved_t *record, bool discard, uint64_t flags)
{
    const ebpf_map_t *map = record->map;
    const uint32_t mask = map->shape.entries - 1u;
    if (record->memory == map->shadow) {
        const uint32_t room = map->shape.entries - record->inside - HEADER_BYTES;
        const uint32_t first = room < record->size ? room : record->size;
        memcpy(map->ring_data + record->inside + HEADER_BYTES, record->memory, first);
        memcpy(map->ring_data, record->memory + first, record->size - first);
    }
    __atomic_store_n((uint32_t *)(void *)(map->ring_data + record->inside),
                     record->size | (discard ? RECORD_DISCARD : 0u), __ATOMIC_RELEASE);
    const uint64_t consumed = __atomic_load_n(consumer_of(map), __ATOMIC_ACQUIRE);
    if ((flags & ALWAYS_WAKE) != 0u ||
        ((flags & WITHOUT_WAKE) == 0u && ((uint32_t)consumed & mask) == record->inside)) {
        __atomic_store_n(&g_wake_due, 1u, __ATOMIC_RELEASE);
    }
}

void ebpf_rings_deliver(void)
{
    if (__atomic_load_n(&g_wake_due, __ATOMIC_RELAXED) != 0u &&
        __atomic_exchange_n(&g_wake_due, 0u, __ATOMIC_ACQ_REL) != 0u) {
        poll_wait_notify();
    }
}

uint64_t ebpf_ring_query(ebpf_map_t *map, uint64_t what)
{
    const uint64_t consumed = __atomic_load_n(consumer_of(map), __ATOMIC_ACQUIRE);
    const uint64_t produced = __atomic_load_n(producer_of(map), __ATOMIC_ACQUIRE);
    switch (what) {
    case QUERY_AVAILABLE: return produced - consumed;
    case QUERY_SIZE:      return map->shape.entries;
    case QUERY_CONSUMER:  return consumed;
    case QUERY_PRODUCER:  return produced;
    default:              return 0u;
    }
}

bool ebpf_ring_is_readable(ebpf_map_t *map)
{
    return ebpf_ring_query(map, QUERY_AVAILABLE) != 0u;
}

static int64_t map_ring(const ebpf_map_t *map, uint64_t offset, uint64_t length)
{
    const uint64_t once = 2u * PAGE_SIZE + (uint64_t)map->shape.entries - offset;
    if (length > once + map->shape.entries) return EBPF_ERROR_INVALID;
    uint8_t *base = process_user_reserve(length);
    if (base == NULL) return EBPF_ERROR_NO_MEMORY;
    const uint64_t first = length < once ? length : once;
    if (shared_memory_map_fixed(map->memory, (uint64_t)(uintptr_t)base, offset, first) == NULL ||
        (length > first && shared_memory_map_fixed(map->memory, (uint64_t)(uintptr_t)base + first,
                                                   2u * PAGE_SIZE, length - first) == NULL)) {
        (void)process_user_munmap(base, length);
        return EBPF_ERROR_NO_MEMORY;
    }
    return (int64_t)(uintptr_t)base;
}

int64_t ebpf_map_mmap(ebpf_map_t *map, uint64_t offset, uint64_t length, bool writable)
{
    const uint64_t bytes = (length + PAGE_SIZE - 1u) & ~((uint64_t)PAGE_SIZE - 1u);
    if (map->memory <= 0) return EBPF_ERROR_UNSUPPORTED;
    if (map->shape.type == EBPF_MAP_RING) {
        const bool consumer = offset == 0u && bytes == PAGE_SIZE;
        if (writable && !consumer) return EBPF_ERROR_PERMISSION;
        return offset % PAGE_SIZE != 0u ? EBPF_ERROR_INVALID : map_ring(map, offset, bytes);
    }
    if (writable && (map->frozen || (map->shape.flags & EBPF_MAP_READ_ONLY) != 0u)) {
        return EBPF_ERROR_PERMISSION;
    }
    const uint64_t size = (uint64_t)map->memory_pages * PAGE_SIZE;
    if (offset % PAGE_SIZE != 0u || offset > size || bytes > size - offset) return EBPF_ERROR_INVALID;
    uint8_t *base = process_user_reserve(bytes);
    if (base == NULL) return EBPF_ERROR_NO_MEMORY;
    if (shared_memory_map_fixed(map->memory, (uint64_t)(uintptr_t)base, offset, bytes) == NULL) {
        (void)process_user_munmap(base, bytes);
        return EBPF_ERROR_NO_MEMORY;
    }
    if (writable) map->writable_mappings = 1u;
    return (int64_t)(uintptr_t)base;
}
