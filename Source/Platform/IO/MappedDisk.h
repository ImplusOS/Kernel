#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Core/Crypto/DiskCipher.h"
#include "Platform/IO/IO.h"
#include "Platform/IO/SnapshotStore.h"

#define MAPPED_DISKS_MAX 32u
#define MAPPED_LEGS_MAX  8u
#define MAPPED_KEY_BYTES 80u
#define MAPPED_NAME_BYTES 32u

typedef struct {
    uint32_t disk;
    uint64_t first;
} mapped_leg_t;

typedef struct {
    uint64_t start;
    uint64_t count;
    uint32_t chunk;
    uint32_t legs;
    mapped_leg_t leg[MAPPED_LEGS_MAX];
} mapped_piece_t;

typedef struct {
    uint32_t unit_sectors;
    uint32_t writing;
    bool by_place;
    uint64_t place_zero;
    disk_cipher_key_t key;
} mapped_cipher_t;

typedef struct mapped_snapshot mapped_snapshot_t;

typedef struct {
    char key[MAPPED_KEY_BYTES];
    char name[MAPPED_NAME_BYTES];
    const char *model;
    uint64_t sectors;
    uint32_t piece_count;
    bool writable;
    mapped_piece_t *pieces;
    mapped_cipher_t *cipher;
    mapped_snapshot_t *snapshot;
} mapped_plan_t;

typedef bool (*mapped_io_t)(uint32_t disk, uint64_t lba, uint8_t *read_buffer,
                            const uint8_t *write_buffer, uint32_t sectors);

int32_t mapped_disk_put(const mapped_plan_t *plan, bool may_change);
int32_t mapped_disk_find(const char *key);
void mapped_disk_drop(uint32_t slot);
void mapped_cipher_drop(mapped_cipher_t *cipher);
mapped_snapshot_t *mapped_snapshot_new(const char *origin, uint64_t origin_sectors,
                                       uint64_t store_sectors, uint32_t chunk, bool keeps);
void mapped_snapshot_drop(mapped_snapshot_t *snapshot);
bool mapped_snapshot_keeps(const char *key);
bool mapped_disk_is_snapshot(uint32_t slot);
bool mapped_disk_get_key(uint32_t slot, char out[MAPPED_KEY_BYTES]);
int32_t mapped_snapshot_origin(uint32_t slot);
bool mapped_snapshot_usage(uint32_t slot, snapshot_usage_t *out, mapped_io_t io);
bool mapped_snapshot_restore(uint32_t slot, mapped_io_t io);
uint32_t mapped_disk_slots(void);
uint32_t mapped_disk_encrypted(void);
bool mapped_disk_get_info(uint32_t slot, io_disk_info_t *out_info);
bool mapped_disk_get_name(uint32_t slot, char out[MAPPED_NAME_BYTES]);
bool mapped_disk_io(uint32_t slot, uint64_t lba, uint8_t *read_buffer,
                    const uint8_t *write_buffer, uint32_t sectors, mapped_io_t io);
bool mapped_disk_touches(uint32_t slot, uint32_t disk, uint64_t first, uint64_t count);
