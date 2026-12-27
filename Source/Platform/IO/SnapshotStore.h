#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SNAPSHOT_CHUNK_DEFAULT 32u

typedef struct snapshot_store snapshot_store_t;

typedef bool (*snapshot_io_t)(void *context, uint64_t sector, uint8_t *read_buffer,
                              const uint8_t *write_buffer, uint32_t sectors);

typedef struct {
    snapshot_io_t run;
    void *context;
} snapshot_disk_t;

typedef struct {
    uint64_t used_sectors;
    uint64_t store_sectors;
    bool spoiled;
} snapshot_usage_t;

snapshot_store_t *snapshot_store_new(uint64_t origin_sectors, uint64_t store_sectors,
                                     uint32_t chunk);
void snapshot_store_free(snapshot_store_t *store);
bool snapshot_store_format(snapshot_store_t *store, const snapshot_disk_t *disk);
bool snapshot_store_keep(snapshot_store_t *store, const snapshot_disk_t *disk, uint64_t sector,
                         uint32_t sectors);
bool snapshot_store_io(snapshot_store_t *store, const snapshot_disk_t *disk, uint64_t sector,
                       uint8_t *read_buffer, const uint8_t *write_buffer, uint32_t sectors);
bool snapshot_store_usage(snapshot_store_t *store, const snapshot_disk_t *disk,
                          snapshot_usage_t *out);
bool snapshot_store_next(const snapshot_store_t *store, uint32_t *cursor, uint64_t *sector,
                         uint32_t *sectors);
