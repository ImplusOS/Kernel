#include "FatVolume.h"

#include <string.h>

#define EXFAT_TYPE_LABEL  0x83u
#define EXFAT_TYPE_FILE   0x85u
#define EXFAT_TYPE_STREAM 0xC0u
#define EXFAT_TYPE_NAME   0xC1u
#define EXFAT_IN_USE      0x80u
#define EXFAT_ALLOCATED   0x01u
#define EXFAT_NO_CHAIN    0x02u
#define EXFAT_UTC         0x80u
#define EXFAT_NAME_UNITS  15u
#define FAT_DELETED       0xE5u
#define FAT_LFN_LAST      0x40u
#define FAT_LFN_UNITS     13u
#define FAT_SLOT_LIMIT    65536u
#define EXFAT_SLOT_LIMIT  (256u * 1024u * 1024u / FATV_SLOT)
#define FAT_LOWER_BASE    0x08u
#define FAT_LOWER_EXT     0x10u
#define SECONDS_PER_DAY   86400

static const uint8_t g_lfn_offsets[FAT_LFN_UNITS] = {
    1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
};

uint16_t fatv_simple_upper(uint16_t c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 0xE0u && c <= 0xFEu && c != 0xF7u) ||
        (c >= 0x3B1u && c <= 0x3C9u && c != 0x3C2u) || (c >= 0x430u && c <= 0x44Fu)) {
        return (uint16_t)(c - 0x20u);
    }
    if (c >= 0x450u && c <= 0x45Fu) {
        return (uint16_t)(c - 0x50u);
    }
    return c;
}

uint16_t fatv_upper(const fatv_volume_t *v, uint16_t unit)
{
    return v->upcase != NULL ? v->upcase[unit] : fatv_simple_upper(unit);
}

uint32_t fatv_utf16_from_utf8(const char *text, size_t length, uint16_t *out, uint32_t cap)
{
    const uint8_t *p = (const uint8_t *)text;
    uint32_t units = 0;
    for (size_t i = 0; i < length;) {
        uint32_t code = p[i];
        uint32_t extra = 0;
        if (code >= 0xF0u && code < 0xF8u) {
            extra = 3u;
            code &= 0x07u;
        } else if (code >= 0xE0u && code < 0xF0u) {
            extra = 2u;
            code &= 0x0Fu;
        } else if (code >= 0xC0u && code < 0xE0u) {
            extra = 1u;
            code &= 0x1Fu;
        } else if (code >= 0x80u) {
            return UINT32_MAX;
        }
        ++i;
        for (; extra != 0u; --extra, ++i) {
            if (i >= length || (p[i] & 0xC0u) != 0x80u) {
                return UINT32_MAX;
            }
            code = code << 6 | (p[i] & 0x3Fu);
        }
        if (code > 0x10FFFFu || (code >= 0xD800u && code < 0xE000u)) {
            return UINT32_MAX;
        }
        const uint32_t need = code >= 0x10000u ? 2u : 1u;
        if (units + need > cap) {
            return cap + 1u;
        }
        if (need == 2u) {
            code -= 0x10000u;
            out[units++] = (uint16_t)(0xD800u + (code >> 10));
            out[units++] = (uint16_t)(0xDC00u + (code & 0x3FFu));
        } else {
            out[units++] = (uint16_t)code;
        }
    }
    return units;
}

uint32_t fatv_utf16_to_utf8(const uint16_t *text, uint32_t length, char *out, uint32_t cap)
{
    uint32_t pos = 0;
    for (uint32_t i = 0; i < length; ++i) {
        uint32_t code = text[i];
        if (code >= 0xD800u && code < 0xDC00u && i + 1u < length &&
            text[i + 1u] >= 0xDC00u && text[i + 1u] < 0xE000u) {
            code = 0x10000u + ((code - 0xD800u) << 10) + (text[++i] - 0xDC00u);
        } else if (code >= 0xD800u && code < 0xE000u) {
            code = 0xFFFDu;
        }
        const uint32_t need = code < 0x80u ? 1u : code < 0x800u ? 2u : code < 0x10000u ? 3u : 4u;
        if (pos + need >= cap) {
            break;
        }
        if (need == 1u) {
            out[pos++] = (char)code;
            continue;
        }
        static const uint8_t lead[5] = { 0, 0, 0xC0, 0xE0, 0xF0 };
        for (uint32_t k = need; k != 0u; --k) {
            const uint32_t bits = code >> (6u * (k - 1u));
            out[pos++] = (char)(k == need ? lead[need] | bits : 0x80u | (bits & 0x3Fu));
        }
    }
    out[pos] = '\0';
    return pos;
}

bool fatv_name_allowed(const uint16_t *name, uint32_t length)
{
    static const char refused[] = "\"*/:<>?\\|";
    for (uint32_t i = 0; i < length; ++i) {
        if (name[i] < 0x20u) {
            return false;
        }
        for (const char *r = refused; *r != '\0'; ++r) {
            if (name[i] == (uint16_t)*r) {
                return false;
            }
        }
    }
    return length != 0u && name[length - 1u] != ' ' && name[length - 1u] != '.';
}

void fatv_time_encode(const vfs_timespec_t *time, uint32_t *stamp, uint8_t *hundredths)
{
    const int64_t low = vfs_days_from_civil(1980, 1u, 1u) * SECONDS_PER_DAY;
    const int64_t high = vfs_days_from_civil(2108, 1u, 1u) * SECONDS_PER_DAY - 1;
    int64_t sec = time->sec < low ? low : time->sec > high ? high : time->sec;
    int64_t year = 0;
    uint32_t month = 0;
    uint32_t day = 0;
    vfs_civil_from_days(sec / SECONDS_PER_DAY, &year, &month, &day);
    const uint32_t rest = (uint32_t)(sec % SECONDS_PER_DAY);
    *stamp = (uint32_t)(year - 1980) << 25 | month << 21 | day << 16 |
             (rest / 3600u) << 11 | (rest / 60u % 60u) << 5 | rest % 60u / 2u;
    *hundredths = (uint8_t)((rest % 2u) * 100u + time->nsec / 10000000u);
}

static vfs_timespec_t time_decode(uint32_t stamp, uint8_t hundredths, uint8_t offset)
{
    vfs_timespec_t time = { 0, 0 };
    const uint32_t month = stamp >> 21 & 15u;
    const uint32_t day = stamp >> 16 & 31u;
    if (month == 0u || month > 12u || day == 0u) {
        return time;
    }
    time.sec = vfs_days_from_civil((int64_t)(stamp >> 25) + 1980, month, day) * SECONDS_PER_DAY +
               (int64_t)((stamp >> 11 & 31u) * 3600u + (stamp >> 5 & 63u) * 60u +
                         (stamp & 31u) * 2u + hundredths / 100u);
    time.nsec = (uint32_t)(hundredths % 100u) * 10000000u;
    if ((offset & EXFAT_UTC) != 0u) {
        const int32_t quarters = (offset & 0x40u) != 0u ? (int32_t)(offset & 0x7Fu) - 128
                                                        : (int32_t)(offset & 0x7Fu);
        time.sec -= (int64_t)quarters * 900;
    }
    return time;
}

static bool dir_is_fixed(const fatv_volume_t *v, const fatv_node_t *dir)
{
    return dir == &v->root && v->root_sectors != 0u;
}

static int slot_sector(fatv_volume_t *v, fatv_node_t *dir, uint32_t slot, uint64_t *sector)
{
    const uint64_t byte = (uint64_t)slot * FATV_SLOT;
    if (dir_is_fixed(v, dir)) {
        if (byte / FATV_SECTOR >= v->root_sectors) {
            return FATV_ENOENT;
        }
        *sector = v->root_start + byte / FATV_SECTOR;
        return FATV_OK;
    }
    int rc = fatv_node_count_clusters(v, dir);
    if (rc != FATV_OK) {
        return rc;
    }
    const uint64_t index = byte / v->cluster_bytes;
    if (index >= dir->cluster_count ||
        slot >= (v->kind == FATV_EXFAT ? EXFAT_SLOT_LIMIT : FAT_SLOT_LIMIT)) {
        return FATV_ENOENT;
    }
    uint32_t cluster = 0;
    uint32_t run = 0;
    rc = fatv_node_cluster(v, dir, (uint32_t)index, &cluster, &run);
    if (rc == FATV_OK) {
        *sector = fatv_cluster_sector(v, cluster) + byte % v->cluster_bytes / FATV_SECTOR;
    }
    return rc;
}

uint64_t fatv_dir_position(fatv_volume_t *v, fatv_node_t *dir, uint32_t slot)
{
    uint64_t sector = 0;
    return slot_sector(v, dir, slot, &sector) == FATV_OK
               ? sector * FATV_SECTOR + (uint64_t)slot * FATV_SLOT % FATV_SECTOR : 0u;
}

static int slot_get(fatv_volume_t *v, fatv_node_t *dir, uint32_t slot, bool will_write,
                    uint8_t **out)
{
    uint64_t sector = 0;
    const int rc = slot_sector(v, dir, slot, &sector);
    if (rc != FATV_OK) {
        return rc;
    }
    uint8_t *p = fatv_cache_get(v, sector, will_write);
    if (p == NULL) {
        return FATV_EIO;
    }
    *out = p + (uint64_t)slot * FATV_SLOT % FATV_SECTOR;
    return FATV_OK;
}

static int slots_copy(fatv_volume_t *v, fatv_node_t *dir, uint32_t slot, uint32_t count,
                      uint8_t *read_to, const uint8_t *write_from)
{
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t *p;
        const int rc = slot_get(v, dir, slot + i, write_from != NULL, &p);
        if (rc != FATV_OK) {
            return rc == FATV_ENOENT ? FATV_EUCLEAN : rc;
        }
        if (write_from != NULL) {
            memcpy(p, write_from + (size_t)i * FATV_SLOT, FATV_SLOT);
        } else {
            memcpy(read_to + (size_t)i * FATV_SLOT, p, FATV_SLOT);
        }
    }
    return FATV_OK;
}

static uint16_t set_checksum(const uint8_t *set, uint32_t slots)
{
    uint32_t sum = 0;
    for (uint32_t i = 0; i < slots * FATV_SLOT; ++i) {
        if (i != 2u && i != 3u) {
            sum = ((sum & 1u) << 15 | sum >> 1) + set[i];
            sum &= 0xFFFFu;
        }
    }
    return (uint16_t)sum;
}

static uint16_t name_hash(const fatv_volume_t *v, const uint16_t *name, uint32_t length)
{
    uint32_t hash = 0;
    for (uint32_t i = 0; i < length; ++i) {
        const uint16_t c = fatv_upper(v, name[i]);
        hash = (((hash & 1u) << 15 | hash >> 1) + (c & 0xFFu)) & 0xFFFFu;
        hash = (((hash & 1u) << 15 | hash >> 1) + (c >> 8)) & 0xFFFFu;
    }
    return (uint16_t)hash;
}

static int exfat_next(fatv_volume_t *v, fatv_node_t *dir, uint32_t *slot, fatv_entry_t *out)
{
    for (;;) {
        uint8_t *p;
        int rc = slot_get(v, dir, *slot, false, &p);
        if (rc != FATV_OK) {
            return rc == FATV_ENOENT ? 0 : rc;
        }
        if (p[0] == 0u) {
            return 0;
        }
        const uint32_t slots = (uint32_t)p[1] + 1u;
        if (p[0] != EXFAT_TYPE_FILE || slots < 3u || slots > 19u) {
            ++*slot;
            continue;
        }
        uint8_t set[FATV_SET_MAX * FATV_SLOT];
        rc = slots_copy(v, dir, *slot, slots, set, NULL);
        if (rc == FATV_EIO) {
            return rc;
        }
        const uint8_t *stream = set + FATV_SLOT;
        const uint32_t length = stream[3];
        if (rc != FATV_OK || stream[0] != EXFAT_TYPE_STREAM ||
            fatv_get16(set + 2) != set_checksum(set, slots) || length == 0u ||
            (length + EXFAT_NAME_UNITS - 1u) / EXFAT_NAME_UNITS > slots - 2u) {
            ++*slot;
            continue;
        }
        for (uint32_t i = 0; i < length; ++i) {
            out->name[i] = fatv_get16(set + (2u + i / EXFAT_NAME_UNITS) * FATV_SLOT + 2u +
                                      (i % EXFAT_NAME_UNITS) * 2u);
        }
        out->name_length = length;
        out->attributes = fatv_get16(set + 4) & 0x3Fu;
        out->times.created = time_decode(fatv_get32(set + 8), set[20], set[22]);
        out->times.modified = time_decode(fatv_get32(set + 12), set[21], set[23]);
        out->times.accessed = time_decode(fatv_get32(set + 16), 0u, set[24]);
        out->first_cluster = fatv_get32(stream + 20);
        out->size = fatv_get64(stream + 24);
        out->valid_size = fatv_min64(fatv_get64(stream + 8), out->size);
        out->contiguous = out->first_cluster == 0u || (stream[1] & EXFAT_NO_CHAIN) != 0u;
        out->slot = *slot;
        out->slot_count = slots;
        *slot += slots;
        return 1;
    }
}

static uint8_t short_checksum(const uint8_t *name)
{
    uint32_t sum = 0;
    for (uint32_t i = 0; i < 11u; ++i) {
        sum = ((sum & 1u) << 7 | (sum & 0xFFu) >> 1) + name[i];
    }
    return (uint8_t)sum;
}

static uint32_t short_to_units(const uint8_t *entry, uint16_t *out)
{
    uint32_t length = 0;
    for (uint32_t i = 0; i < 11u; ++i) {
        if (i == 8u && entry[8] != ' ') {
            out[length++] = '.';
        }
        uint8_t c = entry[i] == 0x05u && i == 0u ? 0xE5u : entry[i];
        if (c == ' ') {
            continue;
        }
        const uint8_t lower = i < 8u ? FAT_LOWER_BASE : FAT_LOWER_EXT;
        if ((entry[12] & lower) != 0u && c >= 'A' && c <= 'Z') {
            c = (uint8_t)(c + 0x20u);
        }
        out[length++] = c;
    }
    return length;
}

static int fat_next(fatv_volume_t *v, fatv_node_t *dir, uint32_t *slot, fatv_entry_t *out)
{
    uint32_t expected = 0;
    uint32_t parts = 0;
    uint8_t checksum = 0;
    for (;; ++*slot) {
        uint8_t *p;
        const int rc = slot_get(v, dir, *slot, false, &p);
        if (rc != FATV_OK) {
            return rc == FATV_ENOENT ? 0 : rc;
        }
        if (p[0] == 0u) {
            return 0;
        }
        if (p[0] == FAT_DELETED) {
            expected = 0;
            parts = 0;
            continue;
        }
        if ((p[11] & 0x3Fu) == FATV_ATTR_LONG_NAME) {
            const uint32_t order = p[0] & 0x1Fu;
            if ((p[0] & FAT_LFN_LAST) != 0u && order != 0u && order <= 20u) {
                parts = order;
                expected = order;
                checksum = p[13];
                out->name_length = 0;
            }
            if (expected == 0u || order != expected || p[13] != checksum) {
                expected = 0;
                parts = 0;
                continue;
            }
            for (uint32_t i = 0; i < FAT_LFN_UNITS; ++i) {
                const uint32_t at = (order - 1u) * FAT_LFN_UNITS + i;
                const uint16_t unit = fatv_get16(p + g_lfn_offsets[i]);
                if (at < FATV_NAME_UNITS) {
                    out->name[at] = unit;
                }
            }
            --expected;
            continue;
        }
        if ((p[11] & FATV_ATTR_VOLUME) != 0u || p[0] == '.') {
            parts = 0;
            expected = 0;
            continue;
        }
        if (parts != 0u && expected == 0u && checksum == short_checksum(p)) {
            const uint32_t limit = fatv_min32(parts * FAT_LFN_UNITS, FATV_NAME_UNITS);
            uint32_t length = 0;
            while (length < limit && out->name[length] != 0u) {
                ++length;
            }
            out->name_length = length;
        } else {
            parts = 0;
            out->name_length = short_to_units(p, out->name);
        }
        out->attributes = p[11] & 0x3Fu;
        out->first_cluster = fatv_get16(p + 26);
        if (v->kind == FATV_FAT32) {
            out->first_cluster |= (uint32_t)fatv_get16(p + 20) << 16;
        }
        out->size = (out->attributes & FATV_ATTR_DIRECTORY) != 0u ? 0u : fatv_get32(p + 28);
        out->valid_size = out->size;
        out->contiguous = false;
        out->times.created = time_decode(fatv_get32(p + 14), p[13], 0u);
        out->times.modified = time_decode(fatv_get32(p + 22), 0u, 0u);
        out->times.accessed = time_decode((uint32_t)fatv_get16(p + 18) << 16, 0u, 0u);
        out->slot = *slot - parts;
        out->slot_count = parts + 1u;
        ++*slot;
        return 1;
    }
}

int fatv_dir_next(fatv_volume_t *v, fatv_node_t *dir, uint32_t *slot, fatv_entry_t *out)
{
    return v->kind == FATV_EXFAT ? exfat_next(v, dir, slot, out) : fat_next(v, dir, slot, out);
}

int fatv_dir_find(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name, uint32_t length,
                  fatv_entry_t *out)
{
    uint32_t slot = 0;
    int rc;
    while ((rc = fatv_dir_next(v, dir, &slot, out)) > 0) {
        uint32_t i = 0;
        while (out->name_length == length && i < length &&
               fatv_upper(v, out->name[i]) == fatv_upper(v, name[i])) {
            ++i;
        }
        if (i == length && out->name_length == length) {
            return FATV_OK;
        }
    }
    return rc < 0 ? rc : FATV_ENOENT;
}

int fatv_cluster_zero(fatv_volume_t *v, uint32_t cluster)
{
    static const uint8_t zeros[FATV_CACHE_BYTES];
    const uint64_t sector = fatv_cluster_sector(v, cluster);
    fatv_cache_drop(v, sector, v->cluster_sectors);
    for (uint32_t done = 0; done < v->cluster_sectors;) {
        const uint32_t part = fatv_min32(v->cluster_sectors - done, FATV_CACHE_SECTORS);
        if (!fatv_plat_write(v->disk, v->first_sector + sector + done, zeros, part)) {
            return FATV_EIO;
        }
        done += part;
    }
    return FATV_OK;
}

static int dir_extend(fatv_volume_t *v, fatv_node_t *dir)
{
    if (dir_is_fixed(v, dir)) {
        return FATV_ENOSPC;
    }
    int rc = fatv_node_count_clusters(v, dir);
    const uint32_t limit = v->kind == FATV_EXFAT ? EXFAT_SLOT_LIMIT : FAT_SLOT_LIMIT;
    if (rc != FATV_OK) {
        return rc;
    }
    if ((uint64_t)dir->cluster_count * v->cluster_bytes / FATV_SLOT >= limit) {
        return FATV_ENOSPC;
    }
    rc = fatv_node_grow(v, dir, dir->cluster_count + 1u);
    uint32_t cluster = 0;
    uint32_t run = 0;
    if (rc == FATV_OK) {
        rc = fatv_node_cluster(v, dir, dir->cluster_count - 1u, &cluster, &run);
    }
    if (rc == FATV_OK) {
        rc = fatv_cluster_zero(v, cluster);
    }
    if (rc == FATV_OK && v->kind == FATV_EXFAT) {
        dir->size = (uint64_t)dir->cluster_count * v->cluster_bytes;
        dir->valid_size = dir->size;
        rc = dir == &v->root ? FATV_OK : fatv_dir_update(v, dir);
    }
    return rc;
}

static int find_room(fatv_volume_t *v, fatv_node_t *dir, uint32_t count, uint32_t *first)
{
    uint32_t run = 0;
    bool past_end = false;
    for (uint32_t slot = 0;; ++slot) {
        uint8_t *p;
        int rc = slot_get(v, dir, slot, false, &p);
        if (rc == FATV_ENOENT) {
            rc = dir_extend(v, dir);
            if (rc == FATV_OK) {
                rc = slot_get(v, dir, slot, false, &p);
            }
        }
        if (rc != FATV_OK) {
            return rc;
        }
        past_end = past_end || p[0] == 0u;
        const bool spare = past_end || (v->kind == FATV_EXFAT ? (p[0] & EXFAT_IN_USE) == 0u
                                                             : p[0] == FAT_DELETED);
        run = spare ? run + 1u : 0u;
        if (run == count) {
            *first = slot + 1u - count;
            if (past_end && slot_get(v, dir, slot + 1u, true, &p) == FATV_OK) {
                p[0] = 0u;
            }
            return FATV_OK;
        }
    }
}

static void exfat_fill(const fatv_volume_t *v, uint8_t *set, const fatv_entry_t *e)
{
    uint32_t stamp = 0;
    uint8_t part = 0;
    (void)v;
    fatv_put16(set + 4, e->attributes);
    fatv_time_encode(&e->times.created, &stamp, &part);
    fatv_put32(set + 8, stamp);
    set[20] = part;
    fatv_time_encode(&e->times.modified, &stamp, &part);
    fatv_put32(set + 12, stamp);
    set[21] = part;
    fatv_time_encode(&e->times.accessed, &stamp, &part);
    fatv_put32(set + 16, stamp);
    set[22] = EXFAT_UTC;
    set[23] = EXFAT_UTC;
    set[24] = EXFAT_UTC;
    uint8_t *stream = set + FATV_SLOT;
    stream[1] = (uint8_t)(EXFAT_ALLOCATED |
                          (e->first_cluster != 0u && e->contiguous ? EXFAT_NO_CHAIN : 0u));
    fatv_put64(stream + 8, e->valid_size);
    fatv_put32(stream + 20, e->first_cluster);
    fatv_put64(stream + 24, e->size);
    fatv_put16(set + 2, set_checksum(set, (uint32_t)set[1] + 1u));
}

static void fat_fill(const fatv_volume_t *v, uint8_t *p, const fatv_entry_t *e)
{
    uint32_t stamp = 0;
    uint8_t part = 0;
    p[11] = (uint8_t)e->attributes;
    fatv_time_encode(&e->times.created, &stamp, &part);
    p[13] = part;
    fatv_put32(p + 14, stamp);
    fatv_time_encode(&e->times.accessed, &stamp, &part);
    fatv_put16(p + 18, stamp >> 16);
    fatv_time_encode(&e->times.modified, &stamp, &part);
    fatv_put32(p + 22, stamp);
    fatv_put16(p + 26, e->first_cluster);
    fatv_put16(p + 20, v->kind == FATV_FAT32 ? e->first_cluster >> 16 : 0u);
    fatv_put32(p + 28, (e->attributes & FATV_ATTR_DIRECTORY) != 0u ? 0u : (uint32_t)e->size);
}

static bool short_char(uint16_t c)
{
    static const char extra[] = "!#$%&'()-@^_`{}~";
    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
        return true;
    }
    for (const char *p = extra; *p != '\0'; ++p) {
        if (c == (uint16_t)*p) {
            return true;
        }
    }
    return false;
}

static bool short_exact(const uint16_t *name, uint32_t length, uint8_t out[11])
{
    uint32_t dot = length;
    for (uint32_t i = 0; i < length; ++i) {
        if (name[i] == '.') {
            if (dot != length) {
                return false;
            }
            dot = i;
        } else if (!short_char(name[i])) {
            return false;
        }
    }
    const uint32_t ext = dot < length ? length - dot - 1u : 0u;
    if (dot == 0u || dot > 8u || ext > 3u || (dot < length && ext == 0u)) {
        return false;
    }
    memset(out, ' ', 11u);
    for (uint32_t i = 0; i < dot; ++i) {
        out[i] = (uint8_t)name[i];
    }
    for (uint32_t i = 0; i < ext; ++i) {
        out[8u + i] = (uint8_t)name[dot + 1u + i];
    }
    return true;
}

static int short_taken(fatv_volume_t *v, fatv_node_t *dir, const uint8_t name[11], bool *taken)
{
    *taken = false;
    for (uint32_t slot = 0;; ++slot) {
        uint8_t *p;
        const int rc = slot_get(v, dir, slot, false, &p);
        if (rc != FATV_OK) {
            return rc == FATV_ENOENT ? FATV_OK : rc;
        }
        if (p[0] == 0u) {
            return FATV_OK;
        }
        if (p[0] != FAT_DELETED && (p[11] & 0x3Fu) != FATV_ATTR_LONG_NAME &&
            (p[11] & FATV_ATTR_VOLUME) == 0u && memcmp(p, name, 11u) == 0) {
            *taken = true;
            return FATV_OK;
        }
    }
}

static int short_invent(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name,
                        uint32_t length, uint8_t out[11])
{
    uint32_t dot = length;
    for (uint32_t i = 1; i < length; ++i) {
        dot = name[i] == '.' ? i : dot;
    }
    uint8_t base[8];
    uint32_t base_length = 0;
    memset(out, ' ', 11u);
    for (uint32_t i = 0; i < dot && base_length < 6u; ++i) {
        const uint16_t c = fatv_simple_upper(name[i]);
        if (c != ' ' && c != '.') {
            base[base_length++] = short_char(c) ? (uint8_t)c : '_';
        }
    }
    uint32_t ext = 0;
    for (uint32_t i = dot + 1u; i < length && ext < 3u; ++i) {
        const uint16_t c = fatv_simple_upper(name[i]);
        if (c != ' ') {
            out[8u + ext++] = short_char(c) ? (uint8_t)c : '_';
        }
    }
    uint32_t hash = name_hash(v, name, length);
    for (uint32_t attempt = 1; attempt < 4096u; ++attempt) {
        uint32_t number = attempt;
        uint32_t used = base_length;
        if (attempt > 4u) {
            static const char hex[] = "0123456789ABCDEF";
            used = fatv_min32(base_length, 2u);
            for (uint32_t shift = 16u; shift != 0u; shift -= 4u) {
                base[used++] = (uint8_t)hex[hash >> (shift - 4u) & 15u];
            }
            hash = (hash * 31u + attempt) & 0xFFFFu;
            number = 1u;
        }
        memset(out, ' ', 8u);
        memcpy(out, base, used);
        out[used] = '~';
        out[used + 1u] = (uint8_t)('0' + number);
        bool taken = false;
        const int rc = short_taken(v, dir, out, &taken);
        if (rc != FATV_OK || !taken) {
            return rc;
        }
    }
    return FATV_EEXIST;
}

static int exfat_add(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name, uint32_t length,
                     fatv_entry_t *entry)
{
    uint8_t set[FATV_SET_MAX * FATV_SLOT];
    const uint32_t names = (length + EXFAT_NAME_UNITS - 1u) / EXFAT_NAME_UNITS;
    const uint32_t slots = names + 2u;
    memset(set, 0, sizeof(set));
    set[0] = EXFAT_TYPE_FILE;
    set[1] = (uint8_t)(slots - 1u);
    uint8_t *stream = set + FATV_SLOT;
    stream[0] = EXFAT_TYPE_STREAM;
    stream[3] = (uint8_t)length;
    fatv_put16(stream + 4, name_hash(v, name, length));
    for (uint32_t i = 0; i < names; ++i) {
        set[(2u + i) * FATV_SLOT] = EXFAT_TYPE_NAME;
    }
    for (uint32_t i = 0; i < length; ++i) {
        fatv_put16(set + (2u + i / EXFAT_NAME_UNITS) * FATV_SLOT + 2u +
                   (i % EXFAT_NAME_UNITS) * 2u, name[i]);
    }
    exfat_fill(v, set, entry);
    const int rc = find_room(v, dir, slots, &entry->slot);
    entry->slot_count = slots;
    return rc == FATV_OK ? slots_copy(v, dir, entry->slot, slots, NULL, set) : rc;
}

static int fat_add(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name, uint32_t length,
                   fatv_entry_t *entry)
{
    uint8_t set[FATV_SET_MAX * FATV_SLOT];
    uint8_t alias[11];
    uint32_t parts = 0;
    memset(set, 0, sizeof(set));
    if (!short_exact(name, length, alias)) {
        const int rc = short_invent(v, dir, name, length, alias);
        if (rc != FATV_OK) {
            return rc;
        }
        parts = (length + FAT_LFN_UNITS - 1u) / FAT_LFN_UNITS;
    }
    const uint8_t checksum = short_checksum(alias);
    for (uint32_t i = 0; i < parts; ++i) {
        uint8_t *p = set + (size_t)i * FATV_SLOT;
        const uint32_t order = parts - i;
        p[0] = (uint8_t)(order | (i == 0u ? FAT_LFN_LAST : 0u));
        p[11] = FATV_ATTR_LONG_NAME;
        p[13] = checksum;
        for (uint32_t k = 0; k < FAT_LFN_UNITS; ++k) {
            const uint32_t at = (order - 1u) * FAT_LFN_UNITS + k;
            fatv_put16(p + g_lfn_offsets[k], at < length ? name[at] : at == length ? 0u : 0xFFFFu);
        }
    }
    uint8_t *last = set + (size_t)parts * FATV_SLOT;
    memcpy(last, alias, 11u);
    fat_fill(v, last, entry);
    const int rc = find_room(v, dir, parts + 1u, &entry->slot);
    entry->slot_count = parts + 1u;
    return rc == FATV_OK ? slots_copy(v, dir, entry->slot, parts + 1u, NULL, set) : rc;
}

int fatv_dir_add(fatv_volume_t *v, fatv_node_t *dir, const uint16_t *name, uint32_t length,
                 fatv_entry_t *entry)
{
    return v->kind == FATV_EXFAT ? exfat_add(v, dir, name, length, entry)
                                 : fat_add(v, dir, name, length, entry);
}

int fatv_dir_remove(fatv_volume_t *v, fatv_node_t *dir, uint32_t slot, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t *p;
        const int rc = slot_get(v, dir, slot + i, true, &p);
        if (rc != FATV_OK) {
            return rc;
        }
        p[0] = v->kind == FATV_EXFAT ? (uint8_t)(p[0] & ~EXFAT_IN_USE) : (uint8_t)FAT_DELETED;
    }
    return FATV_OK;
}

int fatv_dir_update(fatv_volume_t *v, fatv_node_t *node)
{
    if (node->parent == NULL || node->deleted) {
        node->dirty = false;
        return FATV_OK;
    }
    const fatv_entry_t entry = {
        .attributes = node->attributes,
        .first_cluster = node->first_cluster,
        .size = node->size,
        .valid_size = node->valid_size,
        .contiguous = node->contiguous,
        .times = node->times,
    };
    uint8_t set[FATV_SET_MAX * FATV_SLOT];
    const bool exfat = v->kind == FATV_EXFAT;
    const uint32_t slot = exfat ? node->slot : node->slot + node->slot_count - 1u;
    const uint32_t slots = exfat ? node->slot_count : 1u;
    int rc = slots_copy(v, node->parent, slot, slots, set, NULL);
    if (rc != FATV_OK) {
        return rc;
    }
    if (exfat) {
        exfat_fill(v, set, &entry);
    } else {
        fat_fill(v, set, &entry);
    }
    rc = slots_copy(v, node->parent, slot, slots, NULL, set);
    if (rc == FATV_OK) {
        node->dirty = false;
    }
    return rc;
}

static uint32_t dotdot_cluster(const fatv_volume_t *v, const fatv_node_t *parent)
{
    return parent == &v->root ? 0u : parent->first_cluster;
}

int fatv_dir_set_dotdot(fatv_volume_t *v, fatv_node_t *dir, uint32_t cluster)
{
    if (v->kind == FATV_EXFAT) {
        return FATV_OK;
    }
    uint8_t *p;
    const int rc = slot_get(v, dir, 1u, true, &p);
    if (rc != FATV_OK || p[0] != '.' || p[1] != '.') {
        return rc != FATV_OK ? rc : FATV_EUCLEAN;
    }
    fatv_put16(p + 26, cluster);
    fatv_put16(p + 20, v->kind == FATV_FAT32 ? cluster >> 16 : 0u);
    return FATV_OK;
}

int fatv_dir_start(fatv_volume_t *v, fatv_entry_t *entry, const fatv_node_t *parent)
{
    fatv_node_t dir = {
        .attributes = FATV_ATTR_DIRECTORY,
        .contiguous = v->kind == FATV_EXFAT,
        .counted = true,
    };
    int rc = fatv_node_grow(v, &dir, 1u);
    if (rc != FATV_OK) {
        return rc;
    }
    entry->first_cluster = dir.first_cluster;
    entry->contiguous = dir.contiguous;
    entry->size = v->kind == FATV_EXFAT ? v->cluster_bytes : 0u;
    entry->valid_size = entry->size;
    rc = fatv_cluster_zero(v, dir.first_cluster);
    if (rc != FATV_OK || v->kind == FATV_EXFAT) {
        return rc;
    }
    uint8_t dots[2u * FATV_SLOT];
    memset(dots, 0, sizeof(dots));
    memset(dots, ' ', 11u);
    memset(dots + FATV_SLOT, ' ', 11u);
    dots[0] = '.';
    dots[FATV_SLOT] = '.';
    dots[FATV_SLOT + 1u] = '.';
    fat_fill(v, dots, entry);
    fatv_entry_t up = *entry;
    up.first_cluster = dotdot_cluster(v, parent);
    fat_fill(v, dots + FATV_SLOT, &up);
    return slots_copy(v, &dir, 0u, 2u, NULL, dots);
}

int fatv_label_read(fatv_volume_t *v, char *out, uint32_t cap)
{
    for (uint32_t slot = 0;; ++slot) {
        uint8_t *p;
        const int rc = slot_get(v, &v->root, slot, false, &p);
        if (rc != FATV_OK || p[0] == 0u) {
            return rc == FATV_OK ? FATV_ENOENT : rc;
        }
        uint16_t units[11];
        uint32_t length = 0;
        if (v->kind == FATV_EXFAT) {
            if (p[0] != EXFAT_TYPE_LABEL) {
                continue;
            }
            length = fatv_min32(p[1], 11u);
            for (uint32_t i = 0; i < length; ++i) {
                units[i] = fatv_get16(p + 2u + i * 2u);
            }
        } else {
            if (p[0] == FAT_DELETED || (p[11] & 0x3Fu) == FATV_ATTR_LONG_NAME ||
                (p[11] & FATV_ATTR_VOLUME) == 0u) {
                continue;
            }
            for (uint32_t i = 0; i < 11u; ++i) {
                units[i] = p[i];
                length = p[i] != ' ' ? i + 1u : length;
            }
        }
        (void)fatv_utf16_to_utf8(units, length, out, cap);
        return FATV_OK;
    }
}
