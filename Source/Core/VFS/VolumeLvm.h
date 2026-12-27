#pragma once

#include "Core/VFS/LvmDisk.h"

bool lvm_open_group(const physical_t *physicals, uint32_t count, const physical_t *owner,
                    group_t *group);
bool lvm_place_leg(const group_t *group, const lvm_span_t *name, uint64_t extent,
                   uint64_t sectors, mapped_leg_t *leg, bool *writable);
bool lvm_snapshot_of_store(lvm_span_t volumes, const lvm_span_t *store, lvm_entry_t *out);
bool lvm_volume_key(const lvm_entry_t *volume, char out[MAPPED_KEY_BYTES]);
physical_t *lvm_read_all(const volume_member_t *members, uint32_t count);
void lvm_drop_all(physical_t *physicals, uint32_t count);
const physical_t *lvm_next_group(physical_t *physicals, uint32_t count);
