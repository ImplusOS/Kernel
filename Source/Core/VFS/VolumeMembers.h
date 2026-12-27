#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Drivers/Module/FS_VFS_Bridge.h"
#include "Kernel/Status.h"
#include "Kernel/VolumeInfo.h"
#include "Platform/IO/MappedDisk.h"

#define VOLUME_TYPE_LVM  "lvm2"
#define VOLUME_TYPE_RAID "linux_raid"
#define VOLUME_TYPE_LUKS "luks"
#define VOLUME_TYPE_BITLOCKER "bitlocker"
#define VOLUME_TYPE_FAT32 "fat32"

typedef struct {
    uint32_t disk;
    uint64_t first_sector;
    uint64_t sector_count;
    bool writable;
} volume_member_t;

typedef bool (*volume_slot_busy_t)(uint32_t slot);

bool raid_probe(const fs_volume_source_t *source, char label[VOLUME_LABEL_MAX],
                bool *whole);
uint32_t raid_assemble(const volume_member_t *members, uint32_t count, volume_slot_busy_t busy);
uint32_t lvm_assemble(const volume_member_t *members, uint32_t count, volume_slot_busy_t busy);
os_status_t lvm_snapshot_add(const volume_member_t *members, uint32_t count, const char *key,
                             const char *name);
os_status_t lvm_snapshot_remove(const volume_member_t *members, uint32_t count, const char *key);
bool lvm_is_volume_key(const char *key);
os_status_t lvm_make_group(const volume_member_t *member, uint32_t kept_percent);
bool encrypted_probe(const fs_volume_source_t *source, char type[VOLUME_TYPE_MAX]);
bool encrypted_type(const char *type);
os_status_t encrypted_plan(const volume_info_t *info, const volume_key_t *key,
                           mapped_plan_t *out);
void encrypted_plan_drop(mapped_plan_t *plan);
