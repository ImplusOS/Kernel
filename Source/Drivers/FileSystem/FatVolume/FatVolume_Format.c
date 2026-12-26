#include "FatVolume.h"

#include <string.h>

#define FORMAT_RUN_SECTORS   64u
#define FORMAT_RUN_BYTES     (FORMAT_RUN_SECTORS * FATV_SECTOR)
#define FORMAT_ALIGN         2048u
#define EXFAT_BOOT_SECTORS   12u
#define EXFAT_MIN_SECTORS    8192u
#define FAT32_RESERVED       32u
#define FAT32_MIN_CLUSTERS   65525u
#define FAT16_MAX_CLUSTERS   65524u
#define FAT16_MIN_CLUSTERS   4085u
#define FAT16_ROOT_ENTRIES   512u
#define GIB_SECTORS          2097152ull

typedef struct {
    uint32_t disk;
    uint64_t first;
    uint64_t sectors;
    uint8_t *run;
    uint32_t serial;
    uint16_t label[11];
    uint32_t label_length;
} fatv_target_t;

static bool put(const fatv_target_t *t, uint64_t sector, const void *data, uint32_t sectors)
{
    return fatv_plat_write(t->disk, t->first + sector, data, sectors);
}

static bool put_zeros(const fatv_target_t *t, uint64_t sector, uint64_t sectors)
{
    memset(t->run, 0, FORMAT_RUN_BYTES);
    while (sectors != 0u) {
        const uint32_t part = (uint32_t)fatv_min64(sectors, FORMAT_RUN_SECTORS);
        if (!put(t, sector, t->run, part)) {
            return false;
        }
        sector += part;
        sectors -= part;
    }
    return true;
}

static uint64_t round_up(uint64_t value, uint64_t unit)
{
    return (value + unit - 1u) / unit * unit;
}

static uint32_t boot_checksum(uint32_t sum, const uint8_t *data, uint32_t length, bool main)
{
    for (uint32_t i = 0; i < length; ++i) {
        if (!main || (i != 106u && i != 107u && i != 112u)) {
            sum = ((sum & 1u) << 31 | sum >> 1) + data[i];
        }
    }
    return sum;
}

static uint32_t upcase_build(uint8_t *out, uint32_t *checksum)
{
    uint32_t bytes = 0;
    uint32_t unit = 0;
    while (unit < FATV_UPCASE_UNITS) {
        uint32_t same = 0;
        while (unit + same < FATV_UPCASE_UNITS &&
               fatv_simple_upper((uint16_t)(unit + same)) == unit + same) {
            ++same;
        }
        if (same > 2u && unit >= 128u) {
            same = fatv_min32(same, 0xFFFFu);
            fatv_put16(out + bytes, 0xFFFFu);
            fatv_put16(out + bytes + 2u, same);
            bytes += 4u;
            unit += same;
        } else {
            fatv_put16(out + bytes, fatv_simple_upper((uint16_t)unit));
            bytes += 2u;
            ++unit;
        }
    }
    *checksum = boot_checksum(0u, out, bytes, false);
    return bytes;
}

static bool write_exfat_boot(const fatv_target_t *t, uint64_t at, const uint8_t *boot)
{
    uint8_t *region = t->run;
    memset(region, 0, EXFAT_BOOT_SECTORS * FATV_SECTOR);
    memcpy(region, boot, FATV_SECTOR);
    for (uint32_t i = 1; i <= 8u; ++i) {
        fatv_put32(region + (size_t)i * FATV_SECTOR + 508u, 0xAA550000u);
    }
    uint32_t sum = boot_checksum(0u, region, FATV_SECTOR, true);
    sum = boot_checksum(sum, region + FATV_SECTOR, 10u * FATV_SECTOR, false);
    for (uint32_t i = 0; i < FATV_SECTOR; i += 4u) {
        fatv_put32(region + 11u * FATV_SECTOR + i, sum);
    }
    return put(t, at, region, EXFAT_BOOT_SECTORS);
}

static int format_exfat(const fatv_target_t *t)
{
    if (t->sectors < EXFAT_MIN_SECTORS) {
        return FATV_ENOSPC;
    }
    const uint32_t shift = t->sectors <= GIB_SECTORS / 4u ? 3u
                           : t->sectors <= 32u * GIB_SECTORS ? 6u : 8u;
    const uint32_t per_cluster = 1u << shift;
    const uint32_t align = t->sectors >= 64u * FORMAT_ALIGN ? FORMAT_ALIGN : 128u;
    const uint32_t fat_start = align;
    const uint64_t most = t->sectors / per_cluster;
    const uint32_t fat_sectors = (uint32_t)round_up(((most + 2u) * 4u + 511u) / 512u, 8u);
    const uint32_t heap = (uint32_t)round_up((uint64_t)fat_start + fat_sectors, align);
    if (heap >= t->sectors || most > 0xFFFFFFF0u) {
        return FATV_EFBIG;
    }
    const uint32_t clusters = (uint32_t)((t->sectors - heap) / per_cluster);
    const uint32_t cluster_bytes = per_cluster * FATV_SECTOR;
    uint8_t *upcase = (uint8_t *)fatv_plat_malloc(FATV_UPCASE_UNITS);
    if (upcase == NULL) {
        return FATV_ENOMEM;
    }
    memset(upcase, 0, FATV_UPCASE_UNITS);
    uint32_t upcase_sum = 0;
    const uint32_t upcase_bytes = upcase_build(upcase, &upcase_sum);
    const uint32_t bitmap_bytes = (clusters + 7u) / 8u;
    const uint32_t bitmap_clusters = (bitmap_bytes + cluster_bytes - 1u) / cluster_bytes;
    const uint32_t upcase_clusters = (upcase_bytes + cluster_bytes - 1u) / cluster_bytes;
    const uint32_t used = bitmap_clusters + upcase_clusters + 1u;
    const uint32_t upcase_cluster = 2u + bitmap_clusters;
    const uint32_t root_cluster = upcase_cluster + upcase_clusters;
    bool ok = used < clusters && put_zeros(t, 0u, heap) &&
              put_zeros(t, heap, (uint64_t)used * per_cluster);

    for (uint32_t done = 0; ok && done < used + 2u; done += FORMAT_RUN_BYTES / 4u) {
        memset(t->run, 0, FORMAT_RUN_BYTES);
        for (uint32_t i = 0; i < FORMAT_RUN_BYTES / 4u && done + i < used + 2u; ++i) {
            const uint32_t c = done + i;
            const bool last = c == upcase_cluster - 1u || c == root_cluster - 1u ||
                              c == root_cluster;
            fatv_put32(t->run + (size_t)i * 4u, c == 0u ? 0xFFFFFFF8u
                                                : c == 1u || last ? 0xFFFFFFFFu : c + 1u);
        }
        ok = put(t, fat_start + done / 128u, t->run,
                 (uint32_t)fatv_min64(FORMAT_RUN_SECTORS, fat_sectors - done / 128u));
    }
    for (uint32_t done = 0; ok && done < (used + 7u) / 8u; done += FORMAT_RUN_BYTES) {
        memset(t->run, 0, FORMAT_RUN_BYTES);
        for (uint32_t bit = done * 8u; bit < used && bit < (done + FORMAT_RUN_BYTES) * 8u; ++bit) {
            t->run[bit / 8u - done] |= (uint8_t)(1u << bit % 8u);
        }
        ok = put(t, (uint64_t)heap + done / FATV_SECTOR, t->run,
                 (uint32_t)fatv_min64(FORMAT_RUN_SECTORS,
                                      (uint64_t)bitmap_clusters * per_cluster - done / FATV_SECTOR));
    }
    ok = ok && put(t, heap + (uint64_t)bitmap_clusters * per_cluster, upcase,
                   (upcase_bytes + FATV_SECTOR - 1u) / FATV_SECTOR);
    fatv_plat_free(upcase);

    uint8_t sector[FATV_SECTOR];
    memset(sector, 0, sizeof(sector));
    sector[0] = t->label_length != 0u ? 0x83u : 0x03u;
    sector[1] = (uint8_t)t->label_length;
    for (uint32_t i = 0; i < t->label_length; ++i) {
        fatv_put16(sector + 2u + i * 2u, t->label[i]);
    }
    sector[32] = 0x81u;
    fatv_put32(sector + 32 + 20, 2u);
    fatv_put64(sector + 32 + 24, bitmap_bytes);
    sector[64] = 0x82u;
    fatv_put32(sector + 64 + 4, upcase_sum);
    fatv_put32(sector + 64 + 20, upcase_cluster);
    fatv_put64(sector + 64 + 24, upcase_bytes);
    ok = ok && put(t, heap + (uint64_t)(root_cluster - 2u) * per_cluster, sector, 1u);

    memset(sector, 0, sizeof(sector));
    sector[0] = 0xEBu;
    sector[1] = 0x76u;
    sector[2] = 0x90u;
    memcpy(sector + 3, "EXFAT   ", 8u);
    fatv_put64(sector + 64, t->first);
    fatv_put64(sector + 72, t->sectors);
    fatv_put32(sector + 80, fat_start);
    fatv_put32(sector + 84, fat_sectors);
    fatv_put32(sector + 88, heap);
    fatv_put32(sector + 92, clusters);
    fatv_put32(sector + 96, root_cluster);
    fatv_put32(sector + 100, t->serial);
    fatv_put16(sector + 104, 0x0100u);
    sector[108] = 9u;
    sector[109] = (uint8_t)shift;
    sector[110] = 1u;
    sector[111] = 0x80u;
    sector[112] = 0xFFu;
    memset(sector + 120, 0xF4, 390u);
    sector[510] = 0x55u;
    sector[511] = 0xAAu;
    ok = ok && write_exfat_boot(t, EXFAT_BOOT_SECTORS, sector) && write_exfat_boot(t, 0u, sector);
    return ok ? FATV_OK : FATV_EIO;
}

static int format_fat(const fatv_target_t *t, bool wide)
{
    uint32_t per_cluster = 1u;
    if (wide) {
        per_cluster = t->sectors <= 532480u ? 1u : t->sectors <= 8u * GIB_SECTORS ? 8u
                      : t->sectors <= 16u * GIB_SECTORS ? 16u
                      : t->sectors <= 32u * GIB_SECTORS ? 32u : 64u;
    } else {
        while (per_cluster < 64u && t->sectors / per_cluster > FAT16_MAX_CLUSTERS) {
            per_cluster *= 2u;
        }
    }
    if (t->sectors > 0xFFFFFFFFull) {
        return FATV_EFBIG;
    }
    const uint32_t root_sectors = wide ? 0u : FAT16_ROOT_ENTRIES * FATV_SLOT / FATV_SECTOR;
    const uint32_t width = wide ? 4u : 2u;
    const uint32_t least = wide ? FAT32_RESERVED : 1u;
    uint32_t reserved = least;
    uint32_t fat_sectors = 0;
    uint32_t clusters = 0;
    for (uint32_t pass = 0; pass < 2u; ++pass) {
        const uint64_t most = (t->sectors - reserved - root_sectors) / per_cluster;
        fat_sectors = (uint32_t)(((most + 2u) * width + FATV_SECTOR - 1u) / FATV_SECTOR);
        const uint64_t fixed = 2ull * fat_sectors + root_sectors;
        const uint32_t align = t->sectors >= 64u * FORMAT_ALIGN ? FORMAT_ALIGN : 8u;
        reserved = (uint32_t)(round_up(least + fixed, align) - fixed);
        if (reserved + fixed + per_cluster >= t->sectors) {
            return FATV_ENOSPC;
        }
        clusters = (uint32_t)((t->sectors - reserved - fixed) / per_cluster);
    }
    if (wide ? clusters < FAT32_MIN_CLUSTERS || clusters > 0x0FFFFFF0u
             : clusters < FAT16_MIN_CLUSTERS || clusters > FAT16_MAX_CLUSTERS) {
        return wide ? FATV_ENOTSUP : FATV_EINVAL;
    }
    const uint64_t data = (uint64_t)reserved + 2ull * fat_sectors + root_sectors;
    bool ok = put_zeros(t, 0u, data + (wide ? per_cluster : 0u));

    uint8_t sector[FATV_SECTOR];
    memset(sector, 0, sizeof(sector));
    if (wide) {
        fatv_put32(sector, 0x0FFFFFF8u);
        fatv_put32(sector + 4, 0x0FFFFFFFu);
        fatv_put32(sector + 8, 0x0FFFFFFFu);
    } else {
        fatv_put32(sector, 0xFFFFFFF8u);
    }
    ok = ok && put(t, reserved, sector, 1u) && put(t, (uint64_t)reserved + fat_sectors, sector, 1u);

    uint8_t label[11];
    memcpy(label, "NO NAME    ", 11u);
    if (t->label_length != 0u) {
        memset(label, ' ', 11u);
        for (uint32_t i = 0; i < t->label_length; ++i) {
            const uint16_t c = fatv_simple_upper(t->label[i]);
            label[i] = c < 0x80u && fatv_name_allowed(&c, 1u) ? (uint8_t)c
                       : c == ' ' ? ' ' : '_';
        }
        memset(sector, 0, sizeof(sector));
        memcpy(sector, label, 11u);
        sector[11] = FATV_ATTR_VOLUME;
        const int64_t now = fatv_plat_time_ns();
        const vfs_timespec_t time = { now / 1000000000, 0u };
        uint32_t stamp = 0;
        uint8_t part = 0;
        fatv_time_encode(&time, &stamp, &part);
        fatv_put32(sector + 22, stamp);
        ok = ok && put(t, wide ? data : data - root_sectors, sector, 1u);
    }

    memset(sector, 0, sizeof(sector));
    sector[0] = 0xEBu;
    sector[1] = wide ? 0x58u : 0x3Cu;
    sector[2] = 0x90u;
    memcpy(sector + 3, "MSWIN4.1", 8u);
    fatv_put16(sector + 11, FATV_SECTOR);
    sector[13] = (uint8_t)per_cluster;
    fatv_put16(sector + 14, reserved);
    sector[16] = 2u;
    fatv_put16(sector + 17, wide ? 0u : FAT16_ROOT_ENTRIES);
    if (!wide && t->sectors < 65536u) {
        fatv_put16(sector + 19, (uint32_t)t->sectors);
    } else {
        fatv_put32(sector + 32, (uint32_t)t->sectors);
    }
    sector[21] = 0xF8u;
    fatv_put16(sector + 22, wide ? 0u : fat_sectors);
    fatv_put16(sector + 24, 63u);
    fatv_put16(sector + 26, 255u);
    fatv_put32(sector + 28, (uint32_t)fatv_min64(t->first, 0xFFFFFFFFu));
    if (wide) {
        fatv_put32(sector + 36, fat_sectors);
        fatv_put32(sector + 44, 2u);
        fatv_put16(sector + 48, 1u);
        fatv_put16(sector + 50, 6u);
    }
    uint8_t *tail = sector + (wide ? 64 : 36);
    tail[0] = 0x80u;
    tail[2] = 0x29u;
    fatv_put32(tail + 3, t->serial);
    memcpy(tail + 7, label, 11u);
    memcpy(tail + 18, wide ? "FAT32   " : "FAT16   ", 8u);
    sector[510] = 0x55u;
    sector[511] = 0xAAu;
    if (wide) {
        uint8_t info[FATV_SECTOR];
        memset(info, 0, sizeof(info));
        fatv_put32(info, 0x41615252u);
        fatv_put32(info + 484, 0x61417272u);
        fatv_put32(info + 488, clusters - 1u);
        fatv_put32(info + 492, 3u);
        fatv_put32(info + 508, 0xAA550000u);
        ok = ok && put(t, 1u, info, 1u) && put(t, 7u, info, 1u) && put(t, 6u, sector, 1u);
    }
    ok = ok && put(t, 0u, sector, 1u);
    return ok ? FATV_OK : FATV_EIO;
}

int fatv_format(uint32_t disk, uint64_t first, uint64_t count, const char *fs_type,
                const char *label)
{
    const bool exfat = strcmp(fs_type, "exfat") == 0;
    const bool fat = strcmp(fs_type, "fat32") == 0 || strcmp(fs_type, "vfat") == 0;
    const bool narrow = strcmp(fs_type, "fat16") == 0;
    if (!exfat && !fat && !narrow) {
        return FATV_ENOTSUP;
    }
    const uint64_t now = (uint64_t)fatv_plat_time_ns();
    fatv_target_t t = {
        .disk = disk,
        .first = first,
        .sectors = count,
        .serial = (uint32_t)(now >> 20) ^ (uint32_t)now ^ (uint32_t)first,
    };
    t.label_length = fatv_utf16_from_utf8(label, strlen(label), t.label, 11u);
    if (t.label_length > 11u) {
        return FATV_EINVAL;
    }
    t.run = (uint8_t *)fatv_plat_malloc(FORMAT_RUN_BYTES);
    if (t.run == NULL) {
        return FATV_ENOMEM;
    }
    int rc = exfat ? format_exfat(&t) : format_fat(&t, fat);
    if (rc == FATV_ENOTSUP && fat) {
        rc = format_fat(&t, false);
    }
    fatv_plat_free(t.run);
    return rc;
}
