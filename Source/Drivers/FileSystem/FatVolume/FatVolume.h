#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "Kernel/Interfaces/FS_ModuleOps.h"
#include "Kernel/Interfaces/VFS_Dirent.h"
#include "Kernel/Interfaces/VFS_Times.h"

#define FATV_SECTOR          512u
#define FATV_SLOT            32u
#define FATV_MAX_VOLUMES     8u
#define FATV_MAX_DIRS        32u
#define FATV_NAME_UNITS      255u
#define FATV_NAME_BYTES      (FATV_NAME_UNITS * 3u + 1u)
#define FATV_SET_MAX         21u
#define FATV_CACHE_BLOCKS    128u
#define FATV_CACHE_SECTORS   8u
#define FATV_CACHE_BYTES     (FATV_CACHE_SECTORS * FATV_SECTOR)
#define FATV_IDENTS          1024u
#define FATV_NO_CLUSTER      0u
#define FATV_UPCASE_UNITS    65536u

#define FATV_OK           0
#define FATV_ENOENT       (-2)
#define FATV_EIO          (-5)
#define FATV_ENOMEM       (-12)
#define FATV_EBUSY        (-16)
#define FATV_EEXIST       (-17)
#define FATV_EXDEV        (-18)
#define FATV_ENOTDIR      (-20)
#define FATV_EISDIR       (-21)
#define FATV_EINVAL       (-22)
#define FATV_EFBIG        (-27)
#define FATV_ENOSPC       (-28)
#define FATV_EROFS        (-30)
#define FATV_ENAMETOOLONG (-36)
#define FATV_ENOTEMPTY    (-39)
#define FATV_ENOTSUP      (-95)
#define FATV_EUCLEAN      (-117)

#define FATV_ATTR_READ_ONLY 0x01u
#define FATV_ATTR_HIDDEN    0x02u
#define FATV_ATTR_SYSTEM    0x04u
#define FATV_ATTR_VOLUME    0x08u
#define FATV_ATTR_DIRECTORY 0x10u
#define FATV_ATTR_ARCHIVE   0x20u
#define FATV_ATTR_LONG_NAME 0x0Fu

typedef enum {
    FATV_FAT12 = 12,
    FATV_FAT16 = 16,
    FATV_FAT32 = 32,
    FATV_EXFAT = 64,
} fatv_kind_t;

typedef struct {
    uint64_t block;
    uint64_t used_at;
    bool     valid;
    bool     dirty;
    uint8_t  data[FATV_CACHE_BYTES];
} fatv_cache_block_t;

typedef struct {
    vfs_timespec_t created;
    vfs_timespec_t modified;
    vfs_timespec_t accessed;
} fatv_times_t;

typedef struct {
    uint16_t     name[FATV_NAME_UNITS + 1u];
    uint32_t     name_length;
    uint32_t     attributes;
    uint32_t     first_cluster;
    uint64_t     size;
    uint64_t     valid_size;
    bool         contiguous;
    uint32_t     slot;
    uint32_t     slot_count;
    fatv_times_t times;
} fatv_entry_t;

typedef struct fatv_node {
    struct fatv_node *next;
    struct fatv_node *parent;
    uint32_t references;
    uint32_t slot;
    uint32_t slot_count;
    uint32_t attributes;
    uint32_t first_cluster;
    uint32_t cluster_count;
    uint32_t walk_index;
    uint32_t walk_cluster;
    uint64_t size;
    uint64_t valid_size;
    uint64_t id;
    fatv_times_t times;
    bool     contiguous;
    bool     counted;
    bool     deleted;
    bool     dirty;
} fatv_node_t;

typedef struct {
    bool        in_use;
    bool        read_only;
    bool        marked_dirty;
    uint32_t    disk;
    uint64_t    first_sector;
    uint64_t    sector_count;
    char        name[VOLUME_NAME_MAX];
    fatv_kind_t kind;

    uint32_t    fat_start;
    uint32_t    fat_sectors;
    uint32_t    fat_copies;
    uint32_t    data_start;
    uint32_t    cluster_sectors;
    uint32_t    cluster_bytes;
    uint32_t    cluster_total;
    uint32_t    root_start;
    uint32_t    root_sectors;
    uint32_t    info_sector;

    uint32_t    free_clusters;
    bool        free_known;
    uint32_t    next_free;

    fatv_node_t bitmap;
    uint16_t   *upcase;

    fatv_node_t         root;
    fatv_node_t        *nodes;
    uint32_t            open_dirs;
    uint64_t            clock;
    fatv_cache_block_t *cache;
} fatv_volume_t;

void fatv_plat_report(const fatv_volume_t *v);
bool fatv_plat_read(uint32_t disk, uint64_t sector, void *buffer, uint32_t sectors);
bool fatv_plat_write(uint32_t disk, uint64_t sector, const void *buffer, uint32_t sectors);
void *fatv_plat_malloc(size_t size);
void fatv_plat_free(void *memory);
int64_t fatv_plat_time_ns(void);
void fatv_plat_lock(void);
void fatv_plat_unlock(void);

static inline uint16_t fatv_get16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static inline uint32_t fatv_get32(const uint8_t *p)
{
    return (uint32_t)fatv_get16(p) | (uint32_t)fatv_get16(p + 2) << 16;
}

static inline uint64_t fatv_get64(const uint8_t *p)
{
    return (uint64_t)fatv_get32(p) | (uint64_t)fatv_get32(p + 4) << 32;
}

static inline void fatv_put16(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static inline void fatv_put32(uint8_t *p, uint32_t value)
{
    fatv_put16(p, value);
    fatv_put16(p + 2, value >> 16);
}

static inline void fatv_put64(uint8_t *p, uint64_t value)
{
    fatv_put32(p, (uint32_t)value);
    fatv_put32(p + 4, (uint32_t)(value >> 32));
}

static inline uint32_t fatv_min32(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

static inline uint64_t fatv_min64(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

static inline bool fatv_is_dir(const fatv_node_t *node)
{
    return (node->attributes & FATV_ATTR_DIRECTORY) != 0u;
}

uint8_t *fatv_cache_get(fatv_volume_t *v, uint64_t sector, bool will_write);
int fatv_cache_flush(fatv_volume_t *v);
void fatv_cache_drop(fatv_volume_t *v, uint64_t sector, uint64_t count);

int fatv_mark_dirty(fatv_volume_t *v);
int fatv_mark_clean(fatv_volume_t *v);
int fatv_count_free(fatv_volume_t *v);
uint64_t fatv_cluster_sector(const fatv_volume_t *v, uint32_t cluster);
bool fatv_cluster_valid(const fatv_volume_t *v, uint32_t cluster);
int fatv_node_cluster(fatv_volume_t *v, fatv_node_t *node, uint32_t index,
                      uint32_t *cluster_out, uint32_t *run_out);
int fatv_node_count_clusters(fatv_volume_t *v, fatv_node_t *node);
int fatv_node_grow(fatv_volume_t *v, fatv_node_t *node, uint32_t clusters);
int fatv_node_shrink(fatv_volume_t *v, fatv_node_t *node, uint32_t clusters);

uint32_t fatv_utf16_from_utf8(const char *text, size_t length, uint16_t *out, uint32_t cap);
uint32_t fatv_utf16_to_utf8(const uint16_t *text, uint32_t length, char *out, uint32_t cap);
uint16_t fatv_simple_upper(uint16_t unit);
uint16_t fatv_upper(const fatv_volume_t *v, uint16_t unit);

int fatv_dir_next(fatv_volume_t *v, fatv_node_t *dir, uint32_t *slot, fatv_entry_t *out);
int fatv_dir_find(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name, uint32_t length,
                  fatv_entry_t *out);
int fatv_dir_add(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name, uint32_t length,
                 fatv_entry_t *entry);
int fatv_dir_remove(fatv_volume_t *v, fatv_node_t *dir, uint32_t slot, uint32_t count);
int fatv_dir_update(fatv_volume_t *v, fatv_node_t *node);
int fatv_dir_set_dotdot(fatv_volume_t *v, fatv_node_t *dir, uint32_t cluster);
int fatv_dir_start(fatv_volume_t *v, fatv_entry_t *entry, const fatv_node_t *parent);
uint64_t fatv_dir_position(fatv_volume_t *v, fatv_node_t *dir, uint32_t slot);
int fatv_cluster_zero(fatv_volume_t *v, uint32_t cluster);
bool fatv_name_allowed(const uint16_t *name, uint32_t length);
void fatv_time_encode(const vfs_timespec_t *time, uint32_t *stamp, uint8_t *hundredths);
int fatv_label_read(fatv_volume_t *v, char *out, uint32_t cap);

bool fatv_volume_probe(uint32_t disk, uint64_t first, uint64_t count,
                       char type_out[VOLUME_TYPE_MAX], char label_out[VOLUME_LABEL_MAX]);
int fatv_volume_open(fatv_volume_t *v, uint32_t disk, uint64_t first, uint64_t count,
                     bool writable);
void fatv_volume_close(fatv_volume_t *v);
int fatv_format(uint32_t disk, uint64_t first, uint64_t count, const char *fs_type,
                const char *label);

extern const fs_module_ops_t g_fatv_ops;
