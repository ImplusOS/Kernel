#pragma once

#include "Core/Ebpf/EbpfTypes.h"
#include "Core/Sync/Spinlock.h"

#define EBPF_NO_ENTRY UINT32_MAX

typedef struct {
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t entries;
    uint32_t flags;
    char     name[EBPF_NAME_BYTES];
} ebpf_map_request_t;

typedef struct ebpf_map {
    ebpf_object_t object;
    ebpf_map_request_t shape;
    spinlock_t lock;
    uint32_t   stride;
    uint32_t   copies;
    uint8_t   *values;
    uint8_t   *keys;
    uint32_t  *buckets;
    uint32_t  *links;
    uint32_t   bucket_mask;
    uint32_t   free_entry;
    uint32_t   used;
    uint64_t  *touched;
    uint64_t   clock;
    uint64_t   seed;
    uint64_t   head;
    uint64_t   tail;
    int32_t    memory;
    uint32_t   memory_pages;
    uint8_t   *shadow;
    uint8_t   *ring_data;
    bool       frozen;
    uint32_t   writable_mappings;
    uint64_t   load_time_ns;
    uint32_t   owner;
    ebpf_object_t *types;
    uint32_t   key_type;
    uint32_t   value_type;
    uint32_t   program_type;
} ebpf_map_t;

typedef struct {
    ebpf_map_t *map;
    uint8_t    *memory;
    uint32_t    size;
    uint32_t    inside;
} ebpf_reserved_t;

int32_t ebpf_map_create(const ebpf_map_request_t *request, uint32_t owner, ebpf_map_t **out);
bool    ebpf_map_is_percpu(const ebpf_map_t *map);
bool    ebpf_map_is_hash(const ebpf_map_t *map);
uint32_t ebpf_map_outer_value_size(const ebpf_map_t *map);

uint8_t *ebpf_map_find(ebpf_map_t *map, const void *key, uint32_t cpu);
int32_t  ebpf_map_update(ebpf_map_t *map, const void *key, const void *value, uint64_t flags,
                         uint32_t cpu, bool all_cpus);
int32_t  ebpf_map_delete(ebpf_map_t *map, const void *key);
int32_t  ebpf_map_next_key(ebpf_map_t *map, const void *key, void *next);
int32_t  ebpf_map_copy_value(ebpf_map_t *map, const void *key, void *out, bool remove);
int32_t  ebpf_map_push(ebpf_map_t *map, const void *value, uint64_t flags);
int32_t  ebpf_map_pop(ebpf_map_t *map, void *value, bool keep);
uint8_t *ebpf_map_entry(ebpf_map_t *map, uint32_t index, uint32_t cpu, const uint8_t **key);
uint64_t ebpf_map_bytes(const ebpf_map_t *map);

uint8_t *ebpf_map_shared_pages(ebpf_map_t *map, uint64_t bytes);
int32_t  ebpf_ring_create(ebpf_map_t *map);
bool     ebpf_ring_reserve(ebpf_map_t *map, uint64_t size, ebpf_reserved_t *out);
void     ebpf_ring_commit(const ebpf_reserved_t *record, bool discard, uint64_t flags);
uint64_t ebpf_ring_query(ebpf_map_t *map, uint64_t what);
bool     ebpf_ring_is_readable(ebpf_map_t *map);
void     ebpf_rings_deliver(void);
int64_t  ebpf_map_mmap(ebpf_map_t *map, uint64_t offset, uint64_t length, bool writable);

int32_t  ebpf_map_store_reference(ebpf_map_t *map, uint32_t index, uint64_t reference, uint64_t flags);
uint64_t ebpf_map_reference(ebpf_map_t *map, uint32_t index);
