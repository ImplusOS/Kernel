#include "FatVolume.h"

#include <string.h>

#define FAT_ENTRY_EXFAT_END 0xFFFFFFFFu
#define EXFAT_FLAG_DIRTY    0x0002u
#define EXFAT_FLAGS_OFFSET  106u

static bool cache_write_back(fatv_volume_t *v, fatv_cache_block_t *b)
{
    const uint64_t sector = b->block * FATV_CACHE_SECTORS;
    const uint32_t count = (uint32_t)fatv_min64(FATV_CACHE_SECTORS, v->sector_count - sector);
    if (!fatv_plat_write(v->disk, v->first_sector + sector, b->data, count)) {
        return false;
    }
    const uint64_t fat_end = (uint64_t)v->fat_start + v->fat_sectors;
    for (uint32_t copy = 1; copy < v->fat_copies; ++copy) {
        const uint64_t from = sector > v->fat_start ? sector : v->fat_start;
        const uint64_t to = sector + count < fat_end ? sector + count : fat_end;
        if (from < to &&
            !fatv_plat_write(v->disk, v->first_sector + from + (uint64_t)copy * v->fat_sectors,
                             b->data + (from - sector) * FATV_SECTOR, (uint32_t)(to - from))) {
            return false;
        }
    }
    b->dirty = false;
    return true;
}

uint8_t *fatv_cache_get(fatv_volume_t *v, uint64_t sector, bool will_write)
{
    if (sector >= v->sector_count) {
        return NULL;
    }
    const uint64_t block = sector / FATV_CACHE_SECTORS;
    fatv_cache_block_t *oldest = &v->cache[0];
    fatv_cache_block_t *found = NULL;
    for (uint32_t i = 0; i < FATV_CACHE_BLOCKS && found == NULL; ++i) {
        fatv_cache_block_t *b = &v->cache[i];
        if (b->valid && b->block == block) {
            found = b;
        } else if (oldest->valid && (!b->valid || b->used_at < oldest->used_at)) {
            oldest = b;
        }
    }
    if (found == NULL) {
        if (oldest->valid && oldest->dirty && !cache_write_back(v, oldest)) {
            return NULL;
        }
        const uint64_t first = block * FATV_CACHE_SECTORS;
        const uint32_t count = (uint32_t)fatv_min64(FATV_CACHE_SECTORS, v->sector_count - first);
        oldest->valid = false;
        if (!fatv_plat_read(v->disk, v->first_sector + first, oldest->data, count)) {
            return NULL;
        }
        oldest->valid = true;
        oldest->dirty = false;
        oldest->block = block;
        found = oldest;
    }
    found->used_at = ++v->clock;
    found->dirty = found->dirty || will_write;
    return found->data + (sector % FATV_CACHE_SECTORS) * FATV_SECTOR;
}

int fatv_cache_flush(fatv_volume_t *v)
{
    int rc = FATV_OK;
    for (;;) {
        fatv_cache_block_t *lowest = NULL;
        for (uint32_t i = 0; i < FATV_CACHE_BLOCKS; ++i) {
            fatv_cache_block_t *b = &v->cache[i];
            if (b->valid && b->dirty && (lowest == NULL || b->block < lowest->block)) {
                lowest = b;
            }
        }
        if (lowest == NULL) {
            return rc;
        }
        if (!cache_write_back(v, lowest)) {
            lowest->dirty = false;
            rc = FATV_EIO;
        }
    }
}

void fatv_cache_drop(fatv_volume_t *v, uint64_t sector, uint64_t count)
{
    for (uint32_t i = 0; i < FATV_CACHE_BLOCKS; ++i) {
        fatv_cache_block_t *b = &v->cache[i];
        const uint64_t first = b->block * FATV_CACHE_SECTORS;
        if (!b->valid || first >= sector + count || sector >= first + FATV_CACHE_SECTORS) {
            continue;
        }
        if (b->dirty) {
            (void)cache_write_back(v, b);
        }
        b->valid = false;
    }
}

uint64_t fatv_cluster_sector(const fatv_volume_t *v, uint32_t cluster)
{
    return v->data_start + (uint64_t)(cluster - 2u) * v->cluster_sectors;
}

bool fatv_cluster_valid(const fatv_volume_t *v, uint32_t cluster)
{
    return cluster >= 2u && cluster - 2u < v->cluster_total;
}

static uint32_t fat_end_mark(const fatv_volume_t *v)
{
    switch (v->kind) {
        case FATV_FAT12: return 0xFFFu;
        case FATV_FAT16: return 0xFFFFu;
        case FATV_FAT32: return 0x0FFFFFFFu;
        default:         return FAT_ENTRY_EXFAT_END;
    }
}

static int fat_byte(fatv_volume_t *v, uint32_t offset, uint8_t **out, bool will_write)
{
    if (offset / FATV_SECTOR >= v->fat_sectors) {
        return FATV_EUCLEAN;
    }
    uint8_t *sector = fatv_cache_get(v, (uint64_t)v->fat_start + offset / FATV_SECTOR,
                                     will_write);
    *out = sector != NULL ? sector + offset % FATV_SECTOR : NULL;
    return sector != NULL ? FATV_OK : FATV_EIO;
}

static int fat_get(fatv_volume_t *v, uint32_t cluster, uint32_t *out)
{
    uint8_t *p;
    int rc;
    if (v->kind == FATV_FAT12) {
        const uint32_t offset = cluster + cluster / 2u;
        rc = fat_byte(v, offset, &p, false);
        if (rc != FATV_OK) {
            return rc;
        }
        uint32_t value = p[0];
        rc = fat_byte(v, offset + 1u, &p, false);
        if (rc != FATV_OK) {
            return rc;
        }
        value |= (uint32_t)p[0] << 8;
        *out = (cluster & 1u) != 0u ? value >> 4 : value & 0xFFFu;
        return FATV_OK;
    }
    const uint32_t width = v->kind == FATV_FAT16 ? 2u : 4u;
    rc = fat_byte(v, cluster * width, &p, false);
    if (rc == FATV_OK) {
        *out = width == 2u ? fatv_get16(p) : fatv_get32(p);
        if (v->kind == FATV_FAT32) {
            *out &= 0x0FFFFFFFu;
        }
    }
    return rc;
}

static int fat_set(fatv_volume_t *v, uint32_t cluster, uint32_t value)
{
    uint8_t *p;
    int rc;
    if (v->kind == FATV_FAT12) {
        const uint32_t offset = cluster + cluster / 2u;
        const bool odd = (cluster & 1u) != 0u;
        rc = fat_byte(v, offset, &p, true);
        if (rc != FATV_OK) {
            return rc;
        }
        p[0] = odd ? (uint8_t)((p[0] & 0x0Fu) | ((value & 0xFu) << 4)) : (uint8_t)value;
        rc = fat_byte(v, offset + 1u, &p, true);
        if (rc != FATV_OK) {
            return rc;
        }
        p[0] = odd ? (uint8_t)(value >> 4)
                   : (uint8_t)((p[0] & 0xF0u) | ((value >> 8) & 0x0Fu));
        return FATV_OK;
    }
    const uint32_t width = v->kind == FATV_FAT16 ? 2u : 4u;
    rc = fat_byte(v, cluster * width, &p, true);
    if (rc != FATV_OK) {
        return rc;
    }
    if (width == 2u) {
        fatv_put16(p, value);
    } else if (v->kind == FATV_FAT32) {
        fatv_put32(p, (fatv_get32(p) & 0xF0000000u) | (value & 0x0FFFFFFFu));
    } else {
        fatv_put32(p, value);
    }
    return FATV_OK;
}

static int bitmap_byte(fatv_volume_t *v, uint32_t cluster, uint8_t **out, bool will_write)
{
    const uint32_t byte = (cluster - 2u) / 8u;
    uint32_t on_disk = 0;
    uint32_t run = 0;
    int rc = fatv_node_cluster(v, &v->bitmap, byte / v->cluster_bytes, &on_disk, &run);
    if (rc != FATV_OK) {
        return rc;
    }
    const uint32_t inside = byte % v->cluster_bytes;
    uint8_t *sector = fatv_cache_get(v, fatv_cluster_sector(v, on_disk) + inside / FATV_SECTOR,
                                     will_write);
    *out = sector != NULL ? sector + inside % FATV_SECTOR : NULL;
    return sector != NULL ? FATV_OK : FATV_EIO;
}

static int cluster_is_free(fatv_volume_t *v, uint32_t cluster, bool *free_out)
{
    if (v->kind == FATV_EXFAT) {
        uint8_t *p;
        const int rc = bitmap_byte(v, cluster, &p, false);
        if (rc == FATV_OK) {
            *free_out = (p[0] >> ((cluster - 2u) % 8u) & 1u) == 0u;
        }
        return rc;
    }
    uint32_t value = 0;
    const int rc = fat_get(v, cluster, &value);
    *free_out = value == 0u;
    return rc;
}

static int cluster_claim(fatv_volume_t *v, uint32_t cluster)
{
    int rc;
    if (v->kind == FATV_EXFAT) {
        uint8_t *p;
        rc = bitmap_byte(v, cluster, &p, true);
        if (rc == FATV_OK) {
            p[0] = (uint8_t)(p[0] | 1u << ((cluster - 2u) % 8u));
        }
    } else {
        rc = fat_set(v, cluster, fat_end_mark(v));
    }
    if (rc == FATV_OK && v->free_known && v->free_clusters != 0u) {
        --v->free_clusters;
    }
    return rc;
}

static int cluster_release(fatv_volume_t *v, uint32_t cluster, bool in_fat)
{
    int rc = FATV_OK;
    if (v->kind == FATV_EXFAT) {
        uint8_t *p;
        rc = bitmap_byte(v, cluster, &p, true);
        if (rc == FATV_OK) {
            p[0] = (uint8_t)(p[0] & ~(1u << ((cluster - 2u) % 8u)));
        }
    }
    if (rc == FATV_OK && in_fat) {
        rc = fat_set(v, cluster, 0u);
    }
    if (rc == FATV_OK && v->free_known) {
        ++v->free_clusters;
    }
    if (cluster < v->next_free) {
        v->next_free = cluster;
    }
    return rc;
}

int fatv_count_free(fatv_volume_t *v)
{
    if (v->free_known) {
        return FATV_OK;
    }
    uint32_t count = 0;
    for (uint32_t cluster = 2; cluster - 2u < v->cluster_total; ++cluster) {
        if (v->kind == FATV_EXFAT && (cluster - 2u) % 8u == 0u &&
            v->cluster_total - (cluster - 2u) >= 8u) {
            uint8_t *p;
            const int rc = bitmap_byte(v, cluster, &p, false);
            if (rc != FATV_OK) {
                return rc;
            }
            for (uint32_t bits = (uint8_t)~p[0]; bits != 0u; bits &= bits - 1u) {
                ++count;
            }
            cluster += 7u;
            continue;
        }
        bool is_free = false;
        const int rc = cluster_is_free(v, cluster, &is_free);
        if (rc != FATV_OK) {
            return rc;
        }
        count += is_free ? 1u : 0u;
    }
    v->free_clusters = count;
    v->free_known = true;
    return FATV_OK;
}

static int cluster_find_free(fatv_volume_t *v, uint32_t near, uint32_t *out)
{
    uint32_t cluster = fatv_cluster_valid(v, near) ? near : v->next_free;
    if (!fatv_cluster_valid(v, cluster)) {
        cluster = 2u;
    }
    for (uint32_t tried = 0; tried < v->cluster_total; ++tried) {
        bool is_free = false;
        const int rc = cluster_is_free(v, cluster, &is_free);
        if (rc != FATV_OK) {
            return rc;
        }
        if (is_free) {
            *out = cluster;
            return FATV_OK;
        }
        if (!fatv_cluster_valid(v, ++cluster)) {
            cluster = 2u;
        }
    }
    return FATV_ENOSPC;
}

static int next_cluster(fatv_volume_t *v, uint32_t cluster, uint32_t *out)
{
    uint32_t value = 0;
    const int rc = fat_get(v, cluster, &value);
    if (rc != FATV_OK) {
        return rc;
    }
    *out = fatv_cluster_valid(v, value) ? value : FATV_NO_CLUSTER;
    return FATV_OK;
}

int fatv_node_count_clusters(fatv_volume_t *v, fatv_node_t *node)
{
    if (node->counted) {
        return FATV_OK;
    }
    uint32_t count = 0;
    if (node->contiguous) {
        count = (uint32_t)((node->size + v->cluster_bytes - 1u) / v->cluster_bytes);
    } else {
        uint32_t cluster = node->first_cluster;
        while (fatv_cluster_valid(v, cluster)) {
            if (++count > v->cluster_total) {
                return FATV_EUCLEAN;
            }
            const int rc = next_cluster(v, cluster, &cluster);
            if (rc != FATV_OK) {
                return rc;
            }
        }
    }
    node->cluster_count = count;
    node->counted = true;
    return FATV_OK;
}

int fatv_node_cluster(fatv_volume_t *v, fatv_node_t *node, uint32_t index,
                      uint32_t *cluster_out, uint32_t *run_out)
{
    if (!fatv_cluster_valid(v, node->first_cluster)) {
        return FATV_EUCLEAN;
    }
    if (node->contiguous) {
        const uint64_t cluster = (uint64_t)node->first_cluster + index;
        if (cluster - 2u >= v->cluster_total) {
            return FATV_EUCLEAN;
        }
        *cluster_out = (uint32_t)cluster;
        *run_out = v->cluster_total - (uint32_t)(cluster - 2u);
        return FATV_OK;
    }
    uint32_t at = 0;
    uint32_t cluster = node->first_cluster;
    if (node->walk_cluster != 0u && node->walk_index <= index) {
        at = node->walk_index;
        cluster = node->walk_cluster;
    }
    for (; at < index; ++at) {
        const int rc = next_cluster(v, cluster, &cluster);
        if (rc != FATV_OK) {
            return rc;
        }
        if (cluster == FATV_NO_CLUSTER) {
            return FATV_EUCLEAN;
        }
    }
    node->walk_index = index;
    node->walk_cluster = cluster;
    *cluster_out = cluster;
    uint32_t run = 1u;
    while (run < 256u) {
        uint32_t next = 0;
        if (next_cluster(v, cluster + run - 1u, &next) != FATV_OK || next != cluster + run) {
            break;
        }
        ++run;
    }
    *run_out = run;
    return FATV_OK;
}

static int contiguous_to_chain(fatv_volume_t *v, fatv_node_t *node)
{
    for (uint32_t i = 0; i < node->cluster_count; ++i) {
        const uint32_t value = i + 1u < node->cluster_count ? node->first_cluster + i + 1u
                                                            : fat_end_mark(v);
        const int rc = fat_set(v, node->first_cluster + i, value);
        if (rc != FATV_OK) {
            return rc;
        }
    }
    node->contiguous = false;
    node->walk_cluster = 0u;
    return FATV_OK;
}

int fatv_node_grow(fatv_volume_t *v, fatv_node_t *node, uint32_t clusters)
{
    int rc = fatv_node_count_clusters(v, node);
    if (rc == FATV_OK) {
        rc = fatv_count_free(v);
    }
    if (rc != FATV_OK || clusters <= node->cluster_count) {
        return rc;
    }
    if (clusters - node->cluster_count > v->free_clusters) {
        return FATV_ENOSPC;
    }
    uint32_t last = 0;
    uint32_t run = 0;
    if (node->cluster_count != 0u) {
        rc = fatv_node_cluster(v, node, node->cluster_count - 1u, &last, &run);
    }
    while (rc == FATV_OK && node->cluster_count < clusters) {
        uint32_t cluster = 0;
        rc = cluster_find_free(v, last != 0u ? last + 1u : 0u, &cluster);
        if (rc != FATV_OK) {
            break;
        }
        if (node->contiguous && last != 0u && cluster != last + 1u) {
            rc = contiguous_to_chain(v, node);
        }
        if (rc == FATV_OK) {
            rc = cluster_claim(v, cluster);
        }
        if (rc == FATV_OK && !node->contiguous) {
            rc = fat_set(v, cluster, fat_end_mark(v));
            if (rc == FATV_OK && last != 0u) {
                rc = fat_set(v, last, cluster);
            }
        }
        if (rc != FATV_OK) {
            break;
        }
        if (last == 0u) {
            node->first_cluster = cluster;
            node->walk_cluster = 0u;
        }
        last = cluster;
        v->next_free = cluster + 1u;
        ++node->cluster_count;
        node->dirty = true;
    }
    return rc;
}

int fatv_node_shrink(fatv_volume_t *v, fatv_node_t *node, uint32_t clusters)
{
    int rc = fatv_node_count_clusters(v, node);
    if (rc != FATV_OK || clusters >= node->cluster_count) {
        return rc;
    }
    uint32_t cluster = node->first_cluster;
    if (clusters != 0u) {
        uint32_t run = 0;
        uint32_t last = 0;
        rc = fatv_node_cluster(v, node, clusters - 1u, &last, &run);
        if (rc != FATV_OK) {
            return rc;
        }
        cluster = last + 1u;
        if (!node->contiguous) {
            rc = next_cluster(v, last, &cluster);
            if (rc == FATV_OK) {
                rc = fat_set(v, last, fat_end_mark(v));
            }
        }
    }
    for (uint32_t i = clusters; rc == FATV_OK && i < node->cluster_count; ++i) {
        uint32_t next = cluster + 1u;
        if (!node->contiguous) {
            rc = next_cluster(v, cluster, &next);
        }
        if (rc == FATV_OK) {
            rc = cluster_release(v, cluster, !node->contiguous);
        }
        cluster = next;
        if (!node->contiguous && cluster == FATV_NO_CLUSTER) {
            break;
        }
    }
    node->cluster_count = clusters;
    node->walk_cluster = 0u;
    node->dirty = true;
    if (clusters == 0u) {
        node->first_cluster = 0u;
        node->contiguous = v->kind == FATV_EXFAT;
    }
    return rc;
}

static int write_dirty_mark(fatv_volume_t *v, bool dirty)
{
    if (v->kind == FATV_EXFAT) {
        uint8_t *boot = fatv_cache_get(v, 0u, true);
        if (boot == NULL) {
            return FATV_EIO;
        }
        const uint32_t flags = fatv_get16(boot + EXFAT_FLAGS_OFFSET);
        fatv_put16(boot + EXFAT_FLAGS_OFFSET,
                   dirty ? flags | EXFAT_FLAG_DIRTY : flags & ~EXFAT_FLAG_DIRTY);
    } else if (v->kind != FATV_FAT12) {
        uint32_t value = 0;
        const uint32_t clean = v->kind == FATV_FAT16 ? 0x8000u : 0x08000000u;
        int rc = fat_get(v, 1u, &value);
        if (rc == FATV_OK) {
            rc = fat_set(v, 1u, dirty ? value & ~clean : value | clean);
        }
        if (rc != FATV_OK) {
            return rc;
        }
    }
    return fatv_cache_flush(v);
}

int fatv_mark_dirty(fatv_volume_t *v)
{
    if (v->read_only) {
        return FATV_EROFS;
    }
    if (v->marked_dirty) {
        return FATV_OK;
    }
    v->marked_dirty = true;
    return write_dirty_mark(v, true);
}

int fatv_mark_clean(fatv_volume_t *v)
{
    if (!v->marked_dirty) {
        return FATV_OK;
    }
    if (v->kind == FATV_FAT32 && v->info_sector != 0u) {
        uint8_t *info = fatv_cache_get(v, v->info_sector, true);
        if (info != NULL && fatv_get32(info) == 0x41615252u &&
            fatv_get32(info + 484) == 0x61417272u) {
            fatv_put32(info + 488, v->free_known ? v->free_clusters : 0xFFFFFFFFu);
            fatv_put32(info + 492, fatv_cluster_valid(v, v->next_free) ? v->next_free : 2u);
        }
    }
    int rc = fatv_cache_flush(v);
    if (rc == FATV_OK) {
        rc = write_dirty_mark(v, false);
    }
    if (rc == FATV_OK) {
        v->marked_dirty = false;
    }
    return rc;
}

static bool power_of_two(uint32_t value)
{
    return value != 0u && (value & (value - 1u)) == 0u;
}

static int parse_exfat(fatv_volume_t *v, const uint8_t *boot)
{
    const uint32_t sector_shift = boot[108];
    const uint32_t cluster_shift = boot[109];
    if (sector_shift < 9u || sector_shift > 12u || cluster_shift > 25u - sector_shift ||
        boot[110] < 1u || boot[110] > 2u) {
        return FATV_EINVAL;
    }
    const uint32_t scale = 1u << (sector_shift - 9u);
    const uint64_t sectors = fatv_get64(boot + 72) * scale;
    v->kind = FATV_EXFAT;
    v->fat_start = fatv_get32(boot + 80) * scale;
    v->fat_sectors = fatv_get32(boot + 84) * scale;
    v->fat_copies = 1u;
    if (boot[110] == 2u && (fatv_get16(boot + EXFAT_FLAGS_OFFSET) & 1u) != 0u) {
        v->fat_start += v->fat_sectors;
    }
    v->data_start = fatv_get32(boot + 88) * scale;
    v->cluster_total = fatv_get32(boot + 92);
    v->cluster_sectors = scale << cluster_shift;
    v->root.first_cluster = fatv_get32(boot + 96);
    if (sectors > v->sector_count || v->cluster_total == 0u || v->data_start == 0u ||
        (uint64_t)v->data_start + (uint64_t)v->cluster_total * v->cluster_sectors > sectors ||
        ((uint64_t)v->cluster_total + 2u) * 4u > (uint64_t)v->fat_sectors * FATV_SECTOR) {
        return FATV_EINVAL;
    }
    return FATV_OK;
}

static int parse_fat(fatv_volume_t *v, const uint8_t *boot)
{
    const uint32_t sector_bytes = fatv_get16(boot + 11);
    const uint32_t per_cluster = boot[13];
    const uint32_t reserved = fatv_get16(boot + 14);
    const uint32_t copies = boot[16];
    const uint32_t root_entries = fatv_get16(boot + 17);
    uint32_t total = fatv_get16(boot + 19);
    uint32_t fat_sectors = fatv_get16(boot + 22);
    if (!power_of_two(sector_bytes) || sector_bytes < 512u || sector_bytes > 4096u ||
        !power_of_two(per_cluster) || reserved == 0u || copies == 0u || copies > 4u ||
        (boot[21] < 0xF8u && boot[21] != 0xF0u) || (boot[0] != 0xEBu && boot[0] != 0xE9u)) {
        return FATV_EINVAL;
    }
    total = total != 0u ? total : fatv_get32(boot + 32);
    const bool long_fat = fat_sectors == 0u;
    fat_sectors = long_fat ? fatv_get32(boot + 36) : fat_sectors;
    const uint32_t root_sectors =
        (root_entries * FATV_SLOT + sector_bytes - 1u) / sector_bytes;
    const uint64_t overhead = (uint64_t)reserved + (uint64_t)copies * fat_sectors + root_sectors;
    if (fat_sectors == 0u || overhead >= total) {
        return FATV_EINVAL;
    }
    const uint32_t scale = sector_bytes / FATV_SECTOR;
    const uint32_t clusters = (uint32_t)((total - overhead) / per_cluster);
    v->kind = long_fat ? FATV_FAT32 : clusters < 4085u ? FATV_FAT12 : FATV_FAT16;
    v->fat_start = reserved * scale;
    v->fat_sectors = fat_sectors * scale;
    v->fat_copies = copies;
    v->root_start = (reserved + copies * fat_sectors) * scale;
    v->root_sectors = root_sectors * scale;
    v->data_start = v->root_start + v->root_sectors;
    v->cluster_total = clusters;
    v->cluster_sectors = per_cluster * scale;
    if (v->kind == FATV_FAT32) {
        v->root.first_cluster = fatv_get32(boot + 44);
        v->info_sector = fatv_get16(boot + 48) != 0xFFFFu ? fatv_get16(boot + 48) * scale : 0u;
        const uint32_t ext = fatv_get16(boot + 40);
        if ((ext & 0x80u) != 0u) {
            v->fat_start += (ext & 0xFu) * v->fat_sectors;
            v->fat_copies = 1u;
        }
    }
    const uint32_t entry_bits = (uint32_t)v->kind;
    if ((uint64_t)total * scale > v->sector_count || clusters == 0u ||
        ((uint64_t)clusters + 2u) * entry_bits > (uint64_t)v->fat_sectors * FATV_SECTOR * 8u) {
        return FATV_EINVAL;
    }
    return FATV_OK;
}

static int parse_boot(fatv_volume_t *v)
{
    uint8_t boot[FATV_SECTOR];
    if (!fatv_plat_read(v->disk, v->first_sector, boot, 1u)) {
        return FATV_EIO;
    }
    if (boot[510] != 0x55u || boot[511] != 0xAAu) {
        return FATV_EINVAL;
    }
    const int rc = memcmp(boot + 3, "EXFAT   ", 8u) == 0 ? parse_exfat(v, boot)
                                                         : parse_fat(v, boot);
    v->cluster_bytes = v->cluster_sectors * FATV_SECTOR;
    v->root.attributes = FATV_ATTR_DIRECTORY;
    v->root.references = 1u;
    return rc;
}

static int exfat_load_tables(fatv_volume_t *v)
{
    uint32_t upcase_cluster = 0;
    uint64_t upcase_bytes = 0;
    uint32_t bitmaps = 0;
    for (uint32_t slot = 0;; ++slot) {
        uint32_t cluster = 0;
        uint32_t run = 0;
        const uint32_t byte = slot * FATV_SLOT;
        if (byte / v->cluster_bytes >= v->root.cluster_count) {
            break;
        }
        int rc = fatv_node_cluster(v, &v->root, byte / v->cluster_bytes, &cluster, &run);
        if (rc != FATV_OK) {
            return rc;
        }
        const uint32_t inside = byte % v->cluster_bytes;
        const uint8_t *p = fatv_cache_get(v, fatv_cluster_sector(v, cluster) +
                                             inside / FATV_SECTOR, false);
        if (p == NULL) {
            return FATV_EIO;
        }
        p += inside % FATV_SECTOR;
        if (p[0] == 0u) {
            break;
        }
        if (p[0] == 0x81u && bitmaps++ == 0u) {
            v->bitmap.first_cluster = fatv_get32(p + 20);
            v->bitmap.size = fatv_get64(p + 24);
        } else if (p[0] == 0x82u) {
            upcase_cluster = fatv_get32(p + 20);
            upcase_bytes = fatv_get64(p + 24);
        }
    }
    if (bitmaps != 1u || v->bitmap.size < ((uint64_t)v->cluster_total + 7u) / 8u ||
        upcase_cluster == 0u || upcase_bytes == 0u || upcase_bytes > FATV_UPCASE_UNITS * 2u) {
        return FATV_EUCLEAN;
    }
    v->upcase = (uint16_t *)fatv_plat_malloc(FATV_UPCASE_UNITS * sizeof(uint16_t));
    if (v->upcase == NULL) {
        return FATV_ENOMEM;
    }
    for (uint32_t i = 0; i < FATV_UPCASE_UNITS; ++i) {
        v->upcase[i] = (uint16_t)i;
    }
    fatv_node_t table = { .first_cluster = upcase_cluster, .size = upcase_bytes };
    uint32_t unit = 0;
    bool skip = false;
    for (uint32_t at = 0; at + 1u < upcase_bytes && unit < FATV_UPCASE_UNITS; at += 2u) {
        uint32_t cluster = 0;
        uint32_t run = 0;
        const int rc = fatv_node_cluster(v, &table, at / v->cluster_bytes, &cluster, &run);
        if (rc != FATV_OK) {
            return rc;
        }
        const uint32_t inside = at % v->cluster_bytes;
        const uint8_t *p = fatv_cache_get(v, fatv_cluster_sector(v, cluster) +
                                             inside / FATV_SECTOR, false);
        if (p == NULL) {
            return FATV_EIO;
        }
        const uint16_t value = fatv_get16(p + inside % FATV_SECTOR);
        if (skip) {
            unit += value;
            skip = false;
        } else if (value == 0xFFFFu) {
            skip = true;
        } else {
            v->upcase[unit++] = value;
        }
    }
    return FATV_OK;
}

static int volume_load(fatv_volume_t *v, uint32_t disk, uint64_t first, uint64_t count)
{
    memset(v, 0, sizeof(*v));
    v->disk = disk;
    v->first_sector = first;
    v->sector_count = count;
    v->next_free = 2u;
    int rc = parse_boot(v);
    if (rc != FATV_OK) {
        return rc;
    }
    v->cache = (fatv_cache_block_t *)fatv_plat_malloc(FATV_CACHE_BLOCKS * sizeof(*v->cache));
    if (v->cache == NULL) {
        return FATV_ENOMEM;
    }
    for (uint32_t i = 0; i < FATV_CACHE_BLOCKS; ++i) {
        v->cache[i].valid = false;
        v->cache[i].dirty = false;
        v->cache[i].used_at = 0u;
    }
    if (v->root_sectors == 0u) {
        rc = fatv_node_count_clusters(v, &v->root);
        v->root.size = (uint64_t)v->root.cluster_count * v->cluster_bytes;
        if (rc == FATV_OK && v->root.cluster_count == 0u) {
            rc = FATV_EUCLEAN;
        }
    }
    return rc;
}

void fatv_volume_close(fatv_volume_t *v)
{
    fatv_plat_free(v->cache);
    fatv_plat_free(v->upcase);
    memset(v, 0, sizeof(*v));
}

bool fatv_volume_probe(uint32_t disk, uint64_t first, uint64_t count,
                       char type_out[VOLUME_TYPE_MAX], char label_out[VOLUME_LABEL_MAX])
{
    fatv_volume_t *v = (fatv_volume_t *)fatv_plat_malloc(sizeof(*v));
    if (v == NULL) {
        return false;
    }
    const bool ok = volume_load(v, disk, first, count) == FATV_OK;
    if (ok) {
        const char *type = v->kind == FATV_EXFAT ? "exfat" : v->kind == FATV_FAT32 ? "fat32"
                           : v->kind == FATV_FAT16 ? "fat16" : "fat12";
        memcpy(type_out, type, strlen(type) + 1u);
        label_out[0] = '\0';
        (void)fatv_label_read(v, label_out, VOLUME_LABEL_MAX);
    }
    fatv_volume_close(v);
    fatv_plat_free(v);
    return ok;
}

int fatv_volume_open(fatv_volume_t *v, uint32_t disk, uint64_t first, uint64_t count,
                     bool writable)
{
    int rc = volume_load(v, disk, first, count);
    v->read_only = !writable;
    if (rc == FATV_OK && v->kind == FATV_EXFAT) {
        rc = exfat_load_tables(v);
    }
    if (rc == FATV_OK && v->kind == FATV_FAT32 && v->info_sector != 0u) {
        const uint8_t *info = fatv_cache_get(v, v->info_sector, false);
        if (info != NULL && fatv_get32(info + 484) == 0x61417272u &&
            fatv_cluster_valid(v, fatv_get32(info + 492))) {
            v->next_free = fatv_get32(info + 492);
        }
    }
    if (rc != FATV_OK) {
        fatv_volume_close(v);
        return rc;
    }
    v->in_use = true;
    return FATV_OK;
}
