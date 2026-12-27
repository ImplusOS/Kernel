#include "Core/VFS/VolumeMembers.h"

#include <stdlib.h>
#include <string.h>

#include "Platform/IO/IO.h"

#define SECTOR              512u
#define NAME_OFFSET         3u
#define NAME_BYTES          8u
#define PLACE_OFFSET        160u
#define PORTABLE_OFFSET     424u
#define PLACE_ID_BYTES      16u
#define RANGES_MAX          (VOLUME_KEY_HIDDEN_MAX + 1u)
#define PIECES_MAX          (2u * RANGES_MAX + 2u)

typedef struct {
    uint64_t first;
    uint64_t count;
} range_t;

static const uint8_t g_place_id[PLACE_ID_BYTES] = {
    0x3Bu, 0xD6u, 0x67u, 0x49u, 0x29u, 0x2Eu, 0xD8u, 0x4Au,
    0x83u, 0x99u, 0xF6u, 0xA3u, 0x39u, 0xE3u, 0xD0u, 0x01u,
};

bool encrypted_probe(const fs_volume_source_t *source, char type[VOLUME_TYPE_MAX])
{
    uint8_t sector[SECTOR];
    if (source->sector_count == 0u ||
        !disk_read_on(source->disk, source->first_sector, sector, 1u)) {
        return false;
    }
    const bool fixed = memcmp(sector + NAME_OFFSET, "-FVE-FS-", NAME_BYTES) == 0;
    const bool portable = memcmp(sector + PORTABLE_OFFSET, g_place_id, PLACE_ID_BYTES) == 0;
    if (!fixed && !portable) {
        return false;
    }
    strcpy(type, VOLUME_TYPE_BITLOCKER);
    return true;
}

bool encrypted_type(const char *type)
{
    return strcmp(type, VOLUME_TYPE_LUKS) == 0 || strcmp(type, VOLUME_TYPE_BITLOCKER) == 0;
}

static bool to_range(uint64_t offset, uint64_t bytes, uint32_t unit, uint64_t sectors,
                     range_t *out)
{
    *out = (range_t){ offset / SECTOR, bytes / SECTOR };
    return offset % unit == 0u && bytes % unit == 0u && out->first <= sectors &&
           out->count <= sectors - out->first;
}

static bool read_key(const volume_info_t *info, const volume_key_t *key, uint64_t *sectors,
                     range_t hidden[RANGES_MAX])
{
    const uint64_t bytes = info->sector_count * SECTOR;
    const uint32_t unit = key->unit_bytes;
    if (unit < SECTOR || unit > DISK_CIPHER_UNIT_MAX || (unit & (unit - 1u)) != 0u ||
        key->offset_bytes % unit != 0u || key->offset_bytes >= bytes ||
        key->length_bytes > bytes - key->offset_bytes) {
        return false;
    }
    const uint64_t length = key->length_bytes != 0u ? key->length_bytes
                                                    : bytes - key->offset_bytes;
    *sectors = length / unit * (unit / SECTOR);
    bool good = *sectors != 0u &&
                to_range(key->start_offset, key->start_bytes, unit, *sectors, &hidden[0]) &&
                (key->start_bytes == 0u || key->start_offset >= key->start_bytes);
    for (uint32_t i = 0u; i < VOLUME_KEY_HIDDEN_MAX; ++i) {
        good = good && to_range(key->hidden_offset[i], key->hidden_bytes, unit, *sectors,
                                &hidden[i + 1u]) &&
               (key->hidden_bytes == 0u || key->hidden_offset[i] >= key->start_bytes);
    }
    return good;
}

static void add_piece(mapped_plan_t *plan, uint64_t *at, uint64_t count, uint32_t legs,
                      uint32_t disk, uint64_t first)
{
    if (count != 0u) {
        plan->pieces[plan->piece_count++] = (mapped_piece_t){
            .start = *at, .count = count, .legs = legs, .leg = { { disk, first } },
        };
        *at += count;
    }
}

static void lay_out(mapped_plan_t *plan, uint32_t disk, uint64_t base,
                    const range_t hidden[RANGES_MAX])
{
    uint64_t at = 0u;
    add_piece(plan, &at, hidden[0].count, 1u, disk, base + hidden[0].first);
    while (at < plan->sectors) {
        uint64_t next = plan->sectors;
        uint64_t end = plan->sectors;
        for (uint32_t i = 0u; i < RANGES_MAX; ++i) {
            const uint64_t stop = hidden[i].first + hidden[i].count;
            const uint64_t from = hidden[i].first > at ? hidden[i].first : at;
            if (stop > at && from < next) {
                next = from;
                end = stop;
            }
        }
        add_piece(plan, &at, next - at, 1u, disk, base + at);
        add_piece(plan, &at, end - at, 0u, disk, 0u);
    }
}

os_status_t encrypted_plan(const volume_info_t *info, const volume_key_t *key,
                           mapped_plan_t *out)
{
    range_t hidden[RANGES_MAX];
    memset(out, 0, sizeof(*out));
    if (!read_key(info, key, &out->sectors, hidden)) {
        return OS_STATUS_INVALID_ARG;
    }
    const uint64_t base = info->first_sector + key->offset_bytes / SECTOR;
    out->model = strcmp(info->fs_type, VOLUME_TYPE_LUKS) == 0 ? "LUKS" : "BitLocker";
    out->writable = (info->flags & VOLUME_FLAG_DISK_WRITABLE) != 0u;
    out->pieces = (mapped_piece_t *)calloc(PIECES_MAX, sizeof(*out->pieces));
    out->cipher = (mapped_cipher_t *)calloc(1u, sizeof(*out->cipher));
    if (out->pieces == NULL || out->cipher == NULL) {
        encrypted_plan_drop(out);
        return OS_STATUS_LIMIT_REACHED;
    }
    lay_out(out, info->disk, base, hidden);
    out->cipher->unit_sectors = key->unit_bytes / SECTOR;
    out->cipher->by_place = (key->flags & VOLUME_KEY_BY_PLACE) != 0u;
    out->cipher->place_zero = info->first_sector;
    if (!disk_cipher_prepare(&out->cipher->key, key->cipher, key->key, key->key_bytes)) {
        encrypted_plan_drop(out);
        return OS_STATUS_NOT_SUPPORTED;
    }
    return OS_STATUS_OK;
}

void encrypted_plan_drop(mapped_plan_t *plan)
{
    mapped_cipher_drop(plan->cipher);
    free(plan->pieces);
    plan->pieces = NULL;
    plan->cipher = NULL;
}
