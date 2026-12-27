#include "Core/VFS/LvmDisk.h"

#include <stdlib.h>
#include <string.h>

#include "Debug/Serial/Serial.h"

#define LABEL_SECTORS     4u
#define READ_SECTORS      8u
#define TEXT_MAX          (4u << 20)
#define AREA_HEADER_BYTES 512u
#define AREA_SLOTS_AT     40u
#define AREA_SLOT_BYTES   24u
#define LOCATION_IGNORED  1u
#define LOCATIONS_MAX     16u

static const char k_area_magic[] = " LVM2 x[5A%r0N*>";

static bool read_range(const volume_member_t *member, uint64_t byte, uint8_t *out, uint32_t sectors)
{
    const uint64_t first = byte / LVM_SECTOR;
    if (byte % LVM_SECTOR != 0u || first > member->sector_count ||
        sectors > member->sector_count - first) {
        return false;
    }
    for (uint32_t done = 0u; done < sectors;) {
        const uint32_t run = sectors - done < READ_SECTORS ? sectors - done : READ_SECTORS;
        if (!disk_read_on(member->disk, member->first_sector + first + done,
                          out + (size_t)done * LVM_SECTOR, run)) {
            return false;
        }
        done += run;
    }
    return true;
}

static bool write_range(const volume_member_t *member, uint64_t byte, const uint8_t *data,
                        uint32_t sectors)
{
    const uint64_t first = byte / LVM_SECTOR;
    if (byte % LVM_SECTOR != 0u || first > member->sector_count ||
        sectors > member->sector_count - first) {
        return false;
    }
    for (uint32_t done = 0u; done < sectors;) {
        const uint32_t run = sectors - done < READ_SECTORS ? sectors - done : READ_SECTORS;
        if (!disk_write_on(member->disk, member->first_sector + first + done,
                           data + (size_t)done * LVM_SECTOR, run)) {
            return false;
        }
        done += run;
    }
    return true;
}

void lvm_plain_id(const lvm_span_t *text, char out[ID_CHARACTERS])
{
    uint32_t used = 0u;
    memset(out, 0, ID_CHARACTERS);
    for (const char *p = text->at; p < text->end && used < ID_CHARACTERS; ++p) {
        if (*p != '-') {
            out[used++] = *p;
        }
    }
}

void lvm_report(const lvm_span_t *name, const char *what)
{
    char text[64] = "[lvm] ";
    size_t length = (size_t)(name->end - name->at);
    length = length < sizeof(text) - 7u ? length : sizeof(text) - 7u;
    memcpy(text + 6, name->at, length);
    text[6u + length] = '\0';
    serial_write_string(text);
    serial_write_string(what);
}

static bool read_text(physical_t *pv, uint64_t area, uint64_t area_bytes, const uint8_t *location)
{
    const uint64_t offset = lvm_load64(location);
    const uint64_t bytes = lvm_load64(location + 8);
    if (offset < AREA_HEADER_BYTES || offset % LVM_SECTOR != 0u || offset >= area_bytes ||
        bytes == 0u || bytes > TEXT_MAX || bytes > area_bytes - AREA_HEADER_BYTES) {
        return false;
    }
    const uint32_t sectors = (uint32_t)((bytes + LVM_SECTOR - 1u) / LVM_SECTOR);
    const uint64_t straight = (area_bytes - offset) / LVM_SECTOR;
    const uint32_t head = sectors < straight ? sectors : (uint32_t)straight;
    char *text = malloc((size_t)sectors * LVM_SECTOR);
    if (text == NULL) {
        return false;
    }
    lvm_entry_t group;
    lvm_span_t all = { text, text + bytes };
    if (!read_range(pv->member, area + offset, (uint8_t *)text, head) ||
        !read_range(pv->member, area + AREA_HEADER_BYTES, (uint8_t *)text + (size_t)head * LVM_SECTOR,
                    sectors - head) ||
        lvm_checksum((const uint8_t *)text, (size_t)bytes) != lvm_load32(location + 16) ||
        !lvm_next_entry(&all, &group) || !group.section ||
        !lvm_find_number(group.body, "seqno", &pv->sequence)) {
        free(text);
        return false;
    }
    pv->text = text;
    pv->text_bytes = (size_t)bytes;
    pv->group_name = group.name;
    pv->group = group.body;
    return true;
}

static bool read_header(const physical_t *pv, const lvm_area_t *area,
                        uint8_t header[AREA_HEADER_BYTES])
{
    return read_range(pv->member, area->offset, header, 1u) &&
           memcmp(header + 4, k_area_magic, 16u) == 0 &&
           lvm_load32(header) == lvm_checksum(header + 4, AREA_HEADER_BYTES - 4u) &&
           lvm_load64(header + 24) == area->offset && lvm_load64(header + 32) <= area->bytes &&
           lvm_load64(header + 32) > 2u * AREA_HEADER_BYTES;
}

static bool read_area(physical_t *pv, const lvm_area_t *area)
{
    uint8_t header[AREA_HEADER_BYTES];
    if (!read_header(pv, area, header)) {
        return false;
    }
    const uint8_t *location = header + AREA_SLOTS_AT;
    return lvm_load64(location) != 0u && (lvm_load32(location + 20) & LOCATION_IGNORED) == 0u &&
           read_text(pv, area->offset, lvm_load64(header + 32), location);
}

void lvm_read_physical(physical_t *pv)
{
    uint8_t sectors[LABEL_SECTORS * LVM_SECTOR];
    if (!read_range(pv->member, 0u, sectors, LABEL_SECTORS)) {
        return;
    }
    const uint8_t *label = NULL;
    for (uint32_t i = 0u; i < LABEL_SECTORS && label == NULL; ++i) {
        const uint8_t *at = sectors + (size_t)i * LVM_SECTOR;
        if (memcmp(at, "LABELONE", 8u) == 0 && lvm_load64(at + 8) == i &&
            memcmp(at + 24, "LVM2 001", 8u) == 0 &&
            lvm_load32(at + 16) == lvm_checksum(at + 20, LVM_SECTOR - 20u)) {
            label = at;
        }
    }
    const uint32_t offset = label != NULL ? lvm_load32(label + 20) : LVM_SECTOR;
    if (offset > LVM_SECTOR - 40u) {
        return;
    }
    memcpy(pv->id, label + offset, sizeof(pv->id));
    pv->valid = true;
    uint32_t at = offset + 40u;
    uint32_t lists = 0u;
    for (uint32_t i = 0u; i < LOCATIONS_MAX && at + 16u <= LVM_SECTOR && lists < 2u; ++i, at += 16u) {
        const uint64_t place = lvm_load64(label + at);
        if (place == 0u) {
            ++lists;
        } else if (lists == 1u && pv->areas < LVM_AREAS_MAX) {
            lvm_area_t *area = &pv->area[pv->areas++];
            *area = (lvm_area_t){ place, lvm_load64(label + at + 8u) };
            if (pv->text == NULL) {
                (void)read_area(pv, area);
            }
        }
    }
}

const physical_t *lvm_find_physical(const group_t *group, const lvm_span_t *name, lvm_span_t *about)
{
    lvm_entry_t list;
    lvm_entry_t entry;
    lvm_span_t id;
    char plain[ID_CHARACTERS];
    if (!lvm_find_entry(group->owner->group, "physical_volumes", &list)) {
        return NULL;
    }
    while (lvm_next_entry(&list.body, &entry)) {
        if (!entry.section || !lvm_same_span(&entry.name, name) || !lvm_find_text(entry.body, "id", &id)) {
            continue;
        }
        lvm_plain_id(&id, plain);
        *about = entry.body;
        for (uint32_t i = 0u; i < group->count; ++i) {
            if (group->physicals[i].valid &&
                memcmp(group->physicals[i].id, plain, sizeof(plain)) == 0) {
                return &group->physicals[i];
            }
        }
    }
    return NULL;
}


static void put32(uint8_t *p, uint32_t value)
{
    for (uint32_t i = 0u; i < 4u; ++i) {
        p[i] = (uint8_t)(value >> (i * 8u));
    }
}

static void put64(uint8_t *p, uint64_t value)
{
    put32(p, (uint32_t)value);
    put32(p + 4, (uint32_t)(value >> 32));
}

static uint64_t whole_sectors(uint64_t bytes)
{
    return (bytes + LVM_SECTOR - 1u) / LVM_SECTOR * LVM_SECTOR;
}

static bool write_area(const physical_t *pv, const lvm_area_t *area, const char *text,
                       size_t bytes)
{
    uint8_t header[AREA_HEADER_BYTES];
    if (!read_header(pv, area, header)) {
        return false;
    }
    uint8_t *slot = header + AREA_SLOTS_AT;
    if ((lvm_load32(slot + 20) & LOCATION_IGNORED) != 0u) {
        return true;
    }
    const uint64_t size = lvm_load64(header + 32) / LVM_SECTOR * LVM_SECTOR;
    const uint64_t ring = size - AREA_HEADER_BYTES;
    const uint64_t old = whole_sectors(lvm_load64(slot + 8));
    const uint64_t padded = whole_sectors(bytes);
    const uint64_t before = lvm_load64(slot) != 0u ? lvm_load64(slot) + old : AREA_HEADER_BYTES;
    const uint64_t at = before >= size ? before - ring : before;
    if (old + padded > ring || at < AREA_HEADER_BYTES || at >= size || at % LVM_SECTOR != 0u) {
        return false;
    }
    uint8_t *copy = calloc(1u, (size_t)padded);
    if (copy == NULL) {
        return false;
    }
    memcpy(copy, text, bytes);
    const uint64_t head = padded < size - at ? padded : size - at;
    const bool written =
        write_range(pv->member, area->offset + at, copy, (uint32_t)(head / LVM_SECTOR)) &&
        write_range(pv->member, area->offset + AREA_HEADER_BYTES, copy + head,
                    (uint32_t)((padded - head) / LVM_SECTOR));
    free(copy);
    memset(slot, 0, (size_t)2u * AREA_SLOT_BYTES);
    put64(slot, at);
    put64(slot + 8, bytes);
    put32(slot + 16, lvm_checksum((const uint8_t *)text, bytes));
    put32(header, lvm_checksum(header + 4, AREA_HEADER_BYTES - 4u));
    return written && write_range(pv->member, area->offset, header, 1u);
}

bool lvm_write_text(const physical_t *pv, const char *text, size_t bytes)
{
    bool written = false;
    for (uint32_t i = 0u; i < pv->areas; ++i) {
        if (!write_area(pv, &pv->area[i], text, bytes)) {
            return false;
        }
        written = true;
    }
    return written;
}

bool lvm_write_label(const volume_member_t *member, const char id[ID_CHARACTERS])
{
    const uint64_t first = LVM_DATA_START * (uint64_t)LVM_SECTOR;
    const uint64_t area_bytes = first - LVM_AREA_START;
    uint8_t *start = calloc(1u, (size_t)first);
    if (start == NULL) {
        return false;
    }
    uint8_t *label = start + LVM_SECTOR;
    memcpy(label, "LABELONE", 8u);
    put64(label + 8, 1u);
    put32(label + 20, 32u);
    memcpy(label + 24, "LVM2 001", 8u);
    memcpy(label + 32, id, ID_CHARACTERS);
    put64(label + 64, member->sector_count * LVM_SECTOR);
    put64(label + 72, first);
    put64(label + 104, LVM_AREA_START);
    put64(label + 112, area_bytes);
    put32(label + 136, 2u);
    put32(label + 140, 1u);
    put32(label + 16, lvm_checksum(label + 20, LVM_SECTOR - 20u));
    uint8_t *header = start + LVM_AREA_START;
    memcpy(header + 4, k_area_magic, 16u);
    put32(header + 20, 1u);
    put64(header + 24, LVM_AREA_START);
    put64(header + 32, area_bytes);
    put32(header, lvm_checksum(header + 4, AREA_HEADER_BYTES - 4u));
    const bool ok = write_range(member, 0u, start, LVM_DATA_START);
    free(start);
    return ok;
}
