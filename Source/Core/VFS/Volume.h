#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Kernel/VolumeInfo.h"
#include "Kernel/Status.h"

void volume_enable_scan(void);
void volume_ensure_scanned(void);
os_status_t volume_rescan(bool mount_new);

uint32_t volume_count(void);
void volume_device_path(const volume_info_t *info, char *out, uint32_t cap);
bool volume_get(uint32_t index, volume_info_t *out);
bool volume_get_usage(volume_info_t *info);
bool volume_path_is_read_only(const char *path);
bool volume_find_name(const char *name, volume_info_t *out);

os_status_t volume_mount(uint32_t id, uint32_t mount_flags);
os_status_t volume_unmount(uint32_t id);
os_status_t volume_unlock_encrypted(uint32_t id, const volume_key_t *key);
os_status_t volume_lock_encrypted(uint32_t id);
os_status_t volume_enclosing_encrypted(uint32_t id);
os_status_t volume_make_root(uint32_t id);
os_status_t volume_snapshot_add(uint32_t id, const char *name);
os_status_t volume_snapshot_remove(uint32_t id);
os_status_t volume_snapshot_restore(uint32_t id);
os_status_t volume_snapshot_origin(uint32_t id);
os_status_t volume_make_group(uint32_t id, uint32_t kept_percent);
os_status_t volume_format(uint32_t id, const char *fs_type, const char *label);

bool volume_begin_raw_write(uint32_t disk, uint64_t first_sector, uint64_t sector_count);
void volume_note_written(uint32_t disk, uint64_t first_sector, uint64_t sector_count);
bool volume_disk_in_use(uint32_t disk, uint64_t first_sector, uint64_t sector_count);
