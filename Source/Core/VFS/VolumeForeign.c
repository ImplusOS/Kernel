#include "Core/VFS/VolumeForeign.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "Platform/IO/IO.h"

#define SECTOR             512u
#define NTFS_RECORD_MAX    4096u
#define NTFS_VOLUME_RECORD 3u
#define NTFS_NAME_TYPE     0x60u
#define NTFS_LAST_TYPE     0xFFFFFFFFu

typedef struct {
    const char *type;
    const char *magic;
    uint32_t    length;
    uint32_t    offset;
    uint32_t    label_offset;
    uint32_t    label_length;
    bool        can_mount;
} signature_t;

static const signature_t g_signatures[] = {
    { "ntfs", "NTFS    ", 8u, 3u, 0u, 0u, true },
    { "btrfs", "_BHRfS_M", 8u, 0x10040u, 0x1012Bu, 63u, true },
    { "xfs", "XFSB", 4u, 0u, 108u, 12u, true },
    { "apfs", "NXSB", 4u, 32u, 0u, 0u, true },
    { "hfsplus", "H+", 2u, 1024u, 0u, 0u, true },
    { "hfsplus", "HX", 2u, 1024u, 0u, 0u, true },
    { "f2fs", "\x10\x20\xF5\xF2", 4u, 1024u, 0u, 0u, true },
    { "bitlocker", "-FVE-FS-", 8u, 3u, 0u, 0u, false },
    { "luks", "LUKS\xBA\xBE", 6u, 0u, 24u, 48u, false },
    { "lvm2", "LABELONE", 8u, 512u, 0u, 0u, false },
    { "lvm2", "LABELONE", 8u, 0u, 0u, 0u, false },
};

static uint32_t load(const uint8_t *p, uint32_t bytes)
{
    uint32_t value = 0u;
    for (uint32_t i = bytes; i != 0u; --i) {
        value = value << 8 | p[i - 1u];
    }
    return value;
}

static bool read_sectors(const fs_volume_source_t *source, uint64_t sector, uint8_t *out,
                         uint32_t count)
{
    return sector < source->sector_count && count <= source->sector_count - sector &&
           disk_read_on(source->disk, source->first_sector + sector, out, count);
}

static bool read_bytes(const fs_volume_source_t *source, uint32_t offset, uint8_t *out,
                       uint32_t length)
{
    uint8_t sectors[2u * SECTOR];
    const uint32_t skip = offset % SECTOR;
    if (skip + length > sizeof(sectors) ||
        !read_sectors(source, offset / SECTOR, sectors, (skip + length + SECTOR - 1u) / SECTOR)) {
        return false;
    }
    memcpy(out, sectors + skip, length);
    return true;
}

static uint32_t put_character(char *out, uint32_t room, uint32_t c)
{
    const uint32_t bytes = c < 0x80u ? 1u : c < 0x800u ? 2u : c < 0x10000u ? 3u : 4u;
    static const uint8_t lead[] = { 0u, 0u, 0xC0u, 0xE0u, 0xF0u };
    if (bytes > room) {
        return 0u;
    }
    for (uint32_t i = bytes; i > 1u; --i) {
        out[i - 1u] = (char)(0x80u | (c & 0x3Fu));
        c >>= 6;
    }
    out[0] = (char)(lead[bytes] | c);
    return bytes;
}

static void copy_utf16(char label[VOLUME_LABEL_MAX], const uint8_t *text, uint32_t bytes)
{
    uint32_t used = 0u;
    for (uint32_t i = 0u; i + 1u < bytes; i += 2u) {
        uint32_t c = load(text + i, 2u);
        if (c >= 0xD800u && c < 0xDC00u && i + 3u < bytes) {
            i += 2u;
            c = 0x10000u + ((c - 0xD800u) << 10) + ((load(text + i, 2u) - 0xDC00u) & 0x3FFu);
        }
        const uint32_t added = put_character(label + used, VOLUME_LABEL_MAX - 1u - used, c);
        if (added == 0u) {
            break;
        }
        used += added;
    }
    label[used] = '\0';
}

static void read_ntfs_label(const fs_volume_source_t *source, char label[VOLUME_LABEL_MAX])
{
    uint8_t boot[SECTOR];
    if (!read_sectors(source, 0u, boot, 1u)) {
        return;
    }
    const uint32_t sector_scale = load(boot + 11, 2u) / SECTOR;
    const uint32_t cluster = boot[13] <= 0x80u ? boot[13] : 1u << ((256u - boot[13]) & 31u);
    const uint64_t cluster_sectors = (uint64_t)cluster * sector_scale;
    const int8_t shift = (int8_t)boot[64];
    const uint64_t record = shift > 0 ? (uint64_t)(uint8_t)shift * cluster_sectors * SECTOR
                                      : 1ull << ((uint32_t)-shift & 31u);
    if (cluster_sectors == 0u || record < SECTOR || record > NTFS_RECORD_MAX) {
        return;
    }
    const uint64_t table = (uint64_t)load(boot + 48, 4u) | (uint64_t)load(boot + 52, 4u) << 32;
    if (table > source->sector_count / cluster_sectors) {
        return;
    }
    const uint32_t size = (uint32_t)record;
    uint8_t *entry = (uint8_t *)malloc(size);
    if (entry != NULL &&
        read_sectors(source, table * cluster_sectors + NTFS_VOLUME_RECORD * (record / SECTOR),
                     entry, size / SECTOR) && memcmp(entry, "FILE", 4u) == 0) {
        uint32_t at = load(entry + 20, 2u);
        while (at + 24u <= size && load(entry + at, 4u) != NTFS_LAST_TYPE) {
            const uint32_t length = load(entry + at + 4u, 4u);
            if (length < 24u || length > size - at) {
                break;
            }
            const uint32_t bytes = load(entry + at + 16u, 4u);
            const uint32_t value = load(entry + at + 20u, 2u);
            if (load(entry + at, 4u) == NTFS_NAME_TYPE && entry[at + 8u] == 0u &&
                value <= length && bytes <= length - value) {
                copy_utf16(label, entry + at + value, bytes);
                break;
            }
            at += length;
        }
    }
    free(entry);
}

bool volume_foreign_probe(const fs_volume_source_t *source, char type[VOLUME_TYPE_MAX],
                          char label[VOLUME_LABEL_MAX], bool *can_mount)
{
    for (uint32_t i = 0u; i < sizeof(g_signatures) / sizeof(g_signatures[0]); ++i) {
        const signature_t *s = &g_signatures[i];
        uint8_t found[8];
        if (!read_bytes(source, s->offset, found, s->length) ||
            memcmp(found, s->magic, s->length) != 0) {
            continue;
        }
        strcpy(type, s->type);
        memset(label, 0, VOLUME_LABEL_MAX);
        if (s->label_length != 0u &&
            !read_bytes(source, s->label_offset, (uint8_t *)label, s->label_length)) {
            label[0] = '\0';
        }
        if (i == 0u) {
            read_ntfs_label(source, label);
        }
        *can_mount = s->can_mount;
        return true;
    }
    return false;
}
