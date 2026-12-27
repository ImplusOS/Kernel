#include "Core/VFS/VolumeMembers.h"

#include <stdlib.h>
#include <string.h>

#include "Debug/Serial/Serial.h"
#include "Platform/IO/MappedDisk.h"

#define SECTOR            512u
#define LABEL_SECTORS     4u
#define READ_SECTORS      8u
#define TEXT_MAX          (4u << 20)
#define AREA_HEADER_BYTES 512u
#define CHECKSUM_START    0xF597A6CFu
#define CHECKSUM_POLYNOME 0xEDB88320u
#define ID_CHARACTERS     32u
#define ID_TEXT_BYTES     40u
#define LOCATION_IGNORED  1u
#define LOCATIONS_MAX     16u
#define LV_NAMES_MAX      128u

typedef struct {
    const char *at;
    const char *end;
} span_t;

typedef struct {
    span_t name;
    span_t body;
    bool section;
} entry_t;

typedef struct {
    const volume_member_t *member;
    char id[ID_CHARACTERS];
    bool valid;
    bool done;
    char *text;
    span_t group_name;
    span_t group;
    uint64_t sequence;
} physical_t;

typedef struct {
    const physical_t *physicals;
    uint32_t count;
    const physical_t *owner;
    uint64_t extent;
    bool writable;
} group_t;

static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t load64(const uint8_t *p)
{
    return (uint64_t)load32(p) | (uint64_t)load32(p + 4) << 32;
}

static uint32_t checksum(const uint8_t *data, size_t bytes)
{
    uint32_t value = CHECKSUM_START;
    for (size_t i = 0u; i < bytes; ++i) {
        value ^= data[i];
        for (uint32_t bit = 0u; bit < 8u; ++bit) {
            value = (value >> 1) ^ ((value & 1u) != 0u ? CHECKSUM_POLYNOME : 0u);
        }
    }
    return value;
}

static bool read_range(const volume_member_t *member, uint64_t byte, uint8_t *out, uint32_t sectors)
{
    const uint64_t first = byte / SECTOR;
    if (byte % SECTOR != 0u || first > member->sector_count ||
        sectors > member->sector_count - first) {
        return false;
    }
    for (uint32_t done = 0u; done < sectors;) {
        const uint32_t run = sectors - done < READ_SECTORS ? sectors - done : READ_SECTORS;
        if (!disk_read_on(member->disk, member->first_sector + first + done,
                          out + (size_t)done * SECTOR, run)) {
            return false;
        }
        done += run;
    }
    return true;
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',';
}

static bool is_word(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == '-' || c == '+' || c == '/';
}

static void skip_space(span_t *from)
{
    while (from->at < from->end && (is_space(*from->at) || *from->at == '#')) {
        if (*from->at == '#') {
            while (from->at < from->end && *from->at != '\n') {
                ++from->at;
            }
        } else {
            ++from->at;
        }
    }
}

static bool next_value(span_t *from, span_t *out)
{
    skip_space(from);
    if (from->at >= from->end || *from->at == ']') {
        return false;
    }
    const bool quoted = *from->at == '"';
    from->at += quoted ? 1 : 0;
    out->at = from->at;
    while (from->at < from->end && (quoted ? *from->at != '"' : is_word(*from->at))) {
        from->at += quoted && *from->at == '\\' && from->at + 1 < from->end ? 2 : 1;
    }
    out->end = from->at;
    if (!quoted) {
        return out->end != out->at;
    }
    if (from->at >= from->end) {
        return false;
    }
    ++from->at;
    return true;
}

static bool skip_block(span_t *from, char open, char close)
{
    uint32_t depth = 1u;
    while (from->at < from->end) {
        const char c = *from->at;
        if (c == '"') {
            span_t text;
            if (!next_value(from, &text)) {
                return false;
            }
            continue;
        }
        if (c == '#') {
            skip_space(from);
            continue;
        }
        depth += c == open ? 1u : 0u;
        depth -= c == close ? 1u : 0u;
        if (depth == 0u) {
            return true;
        }
        ++from->at;
    }
    return false;
}

static bool next_entry(span_t *from, entry_t *out)
{
    skip_space(from);
    out->name.at = from->at;
    while (from->at < from->end && is_word(*from->at)) {
        ++from->at;
    }
    out->name.end = from->at;
    skip_space(from);
    if (out->name.at == out->name.end || from->at >= from->end) {
        return false;
    }
    out->section = *from->at == '{';
    if (!out->section && *from->at != '=') {
        return false;
    }
    ++from->at;
    skip_space(from);
    out->body.at = from->at;
    if (out->section || (from->at < from->end && *from->at == '[')) {
        const char open = out->section ? '{' : '[';
        if (!out->section) {
            out->body.at = ++from->at;
        }
        if (!skip_block(from, open, out->section ? '}' : ']')) {
            return false;
        }
        out->body.end = from->at++;
        return true;
    }
    span_t ignored;
    if (!next_value(from, &ignored)) {
        return false;
    }
    out->body.end = from->at;
    return true;
}

static bool is_text(const span_t *span, const char *text)
{
    const size_t length = strlen(text);
    return (size_t)(span->end - span->at) == length && memcmp(span->at, text, length) == 0;
}

static bool same_span(const span_t *a, const span_t *b)
{
    return a->end - a->at == b->end - b->at &&
           memcmp(a->at, b->at, (size_t)(a->end - a->at)) == 0;
}

static bool find_entry(span_t body, const char *name, entry_t *out)
{
    while (next_entry(&body, out)) {
        if (is_text(&out->name, name)) {
            return true;
        }
    }
    return false;
}

static bool find_text(span_t body, const char *name, span_t *out)
{
    entry_t entry;
    return find_entry(body, name, &entry) && !entry.section && next_value(&entry.body, out);
}

static bool to_number(const span_t *text, uint64_t *out)
{
    uint64_t value = 0u;
    for (const char *p = text->at; p < text->end; ++p) {
        if (*p < '0' || *p > '9' || value > (UINT64_MAX >> 10) / 10u) {
            return false;
        }
        value = value * 10u + (uint64_t)(*p - '0');
    }
    *out = value;
    return text->at != text->end;
}

static bool find_number(span_t body, const char *name, uint64_t *out)
{
    span_t text;
    return find_text(body, name, &text) && to_number(&text, out);
}

static bool list_has(span_t body, const char *name, const char *wanted)
{
    entry_t entry;
    span_t text;
    if (!find_entry(body, name, &entry) || entry.section) {
        return false;
    }
    while (next_value(&entry.body, &text)) {
        if (is_text(&text, wanted)) {
            return true;
        }
    }
    return false;
}

static void plain_id(const span_t *text, char out[ID_CHARACTERS])
{
    uint32_t used = 0u;
    memset(out, 0, ID_CHARACTERS);
    for (const char *p = text->at; p < text->end && used < ID_CHARACTERS; ++p) {
        if (*p != '-') {
            out[used++] = *p;
        }
    }
}

static void report(const span_t *name, const char *what)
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
    const uint64_t offset = load64(location);
    const uint64_t bytes = load64(location + 8);
    if (offset < AREA_HEADER_BYTES || offset % SECTOR != 0u || offset >= area_bytes ||
        bytes == 0u || bytes > TEXT_MAX || bytes > area_bytes - AREA_HEADER_BYTES) {
        return false;
    }
    const uint32_t sectors = (uint32_t)((bytes + SECTOR - 1u) / SECTOR);
    const uint64_t straight = (area_bytes - offset) / SECTOR;
    const uint32_t head = sectors < straight ? sectors : (uint32_t)straight;
    char *text = malloc((size_t)sectors * SECTOR);
    if (text == NULL) {
        return false;
    }
    entry_t group;
    span_t all = { text, text + bytes };
    if (!read_range(pv->member, area + offset, (uint8_t *)text, head) ||
        !read_range(pv->member, area + AREA_HEADER_BYTES, (uint8_t *)text + (size_t)head * SECTOR,
                    sectors - head) ||
        checksum((const uint8_t *)text, (size_t)bytes) != load32(location + 16) ||
        !next_entry(&all, &group) || !group.section ||
        !find_number(group.body, "seqno", &pv->sequence)) {
        free(text);
        return false;
    }
    pv->text = text;
    pv->group_name = group.name;
    pv->group = group.body;
    return true;
}

static bool read_area(physical_t *pv, uint64_t area, uint64_t area_bytes)
{
    static const char magic[] = " LVM2 x[5A%r0N*>";
    uint8_t header[AREA_HEADER_BYTES];
    if (!read_range(pv->member, area, header, 1u) || memcmp(header + 4, magic, 16u) != 0 ||
        load32(header) != checksum(header + 4, sizeof(header) - 4u) ||
        load64(header + 24) != area || load64(header + 32) > area_bytes) {
        return false;
    }
    const uint8_t *location = header + 40;
    return load64(location) != 0u && (load32(location + 20) & LOCATION_IGNORED) == 0u &&
           read_text(pv, area, load64(header + 32), location);
}

static void read_physical(physical_t *pv)
{
    uint8_t sectors[LABEL_SECTORS * SECTOR];
    if (!read_range(pv->member, 0u, sectors, LABEL_SECTORS)) {
        return;
    }
    const uint8_t *label = NULL;
    for (uint32_t i = 0u; i < LABEL_SECTORS && label == NULL; ++i) {
        const uint8_t *at = sectors + (size_t)i * SECTOR;
        if (memcmp(at, "LABELONE", 8u) == 0 && load64(at + 8) == i &&
            memcmp(at + 24, "LVM2 001", 8u) == 0 &&
            load32(at + 16) == checksum(at + 20, SECTOR - 20u)) {
            label = at;
        }
    }
    const uint32_t offset = label != NULL ? load32(label + 20) : SECTOR;
    if (offset > SECTOR - 40u) {
        return;
    }
    memcpy(pv->id, label + offset, sizeof(pv->id));
    pv->valid = true;
    uint32_t at = offset + 40u;
    uint32_t lists = 0u;
    for (uint32_t i = 0u; i < LOCATIONS_MAX && at + 16u <= SECTOR && lists < 2u; ++i, at += 16u) {
        const uint64_t place = load64(label + at);
        if (place == 0u) {
            ++lists;
        } else if (lists == 1u && pv->text == NULL) {
            (void)read_area(pv, place, load64(label + at + 8u));
        }
    }
}

static const physical_t *find_physical(const group_t *group, const span_t *name, span_t *about)
{
    entry_t list;
    entry_t entry;
    span_t id;
    char plain[ID_CHARACTERS];
    if (!find_entry(group->owner->group, "physical_volumes", &list)) {
        return NULL;
    }
    while (next_entry(&list.body, &entry)) {
        if (!entry.section || !same_span(&entry.name, name) || !find_text(entry.body, "id", &id)) {
            continue;
        }
        plain_id(&id, plain);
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

static bool place_leg(const group_t *group, const span_t *name, uint64_t extent,
                      uint64_t sectors, mapped_leg_t *leg, bool *writable)
{
    span_t about;
    uint64_t start;
    uint64_t extents;
    const physical_t *pv = find_physical(group, name, &about);
    if (pv == NULL || !find_number(about, "pe_start", &start) ||
        !find_number(about, "pe_count", &extents) || extent > extents ||
        start > pv->member->sector_count) {
        return false;
    }
    const uint64_t room = pv->member->sector_count - start;
    if (extent > room / group->extent || sectors > room - extent * group->extent) {
        return false;
    }
    leg->disk = pv->member->disk;
    leg->first = pv->member->first_sector + start + extent * group->extent;
    *writable = *writable && pv->member->writable;
    return true;
}

static bool lay_segment(const group_t *group, span_t segment, mapped_piece_t *piece, bool *writable)
{
    uint64_t start;
    uint64_t extents;
    uint64_t legs;
    uint64_t chunk = 0u;
    span_t type;
    entry_t stripes;
    if (!find_number(segment, "start_extent", &start) || start > UINT32_MAX ||
        !find_number(segment, "extent_count", &extents) || extents > UINT32_MAX ||
        !find_text(segment, "type", &type) || !is_text(&type, "striped") ||
        !find_number(segment, "stripe_count", &legs) || legs == 0u || legs > MAPPED_LEGS_MAX ||
        extents % legs != 0u || !find_entry(segment, "stripes", &stripes) ||
        (legs > 1u && (!find_number(segment, "stripe_size", &chunk) || chunk == 0u ||
                       chunk > UINT32_MAX))) {
        return false;
    }
    piece->start = start * group->extent;
    piece->count = extents * group->extent;
    piece->legs = (uint32_t)legs;
    piece->chunk = (uint32_t)chunk;
    for (uint32_t i = 0u; i < piece->legs; ++i) {
        span_t name;
        span_t where;
        uint64_t extent;
        if (!next_value(&stripes.body, &name) || !next_value(&stripes.body, &where) ||
            !to_number(&where, &extent) ||
            !place_leg(group, &name, extent, piece->count / legs, &piece->leg[i], writable)) {
            return false;
        }
    }
    return true;
}

static bool is_segment(const entry_t *entry)
{
    return entry->section && entry->name.end - entry->name.at > 7 &&
           memcmp(entry->name.at, "segment", 7u) == 0;
}

static bool lay_out(const group_t *group, span_t volume, mapped_plan_t *plan)
{
    entry_t entry;
    uint32_t segments = 0u;
    for (span_t rest = volume; next_entry(&rest, &entry);) {
        segments += is_segment(&entry) ? 1u : 0u;
    }
    plan->pieces = segments != 0u ? calloc(segments, sizeof(*plan->pieces)) : NULL;
    if (plan->pieces == NULL) {
        return false;
    }
    for (span_t rest = volume; next_entry(&rest, &entry);) {
        if (!is_segment(&entry)) {
            continue;
        }
        mapped_piece_t *piece = &plan->pieces[plan->piece_count++];
        if (!lay_segment(group, entry.body, piece, &plan->writable)) {
            return false;
        }
        plan->sectors += piece->count;
    }
    return true;
}

typedef enum { ROLE_PLAIN, ROLE_ORIGIN, ROLE_HIDDEN } role_t;

static role_t role_of(span_t volumes, const span_t *name)
{
    role_t role = ROLE_PLAIN;
    entry_t volume;
    entry_t segment;
    while (next_entry(&volumes, &volume)) {
        while (volume.section && next_entry(&volume.body, &segment)) {
            span_t type;
            span_t text;
            if (!is_segment(&segment) || !find_text(segment.body, "type", &type) ||
                !is_text(&type, "snapshot")) {
                continue;
            }
            const bool merging = find_text(segment.body, "merging_store", &text);
            if ((merging || find_text(segment.body, "cow_store", &text)) && same_span(&text, name)) {
                return ROLE_HIDDEN;
            }
            if (find_text(segment.body, "origin", &text) && same_span(&text, name)) {
                role = merging ? ROLE_HIDDEN : role == ROLE_HIDDEN ? role : ROLE_ORIGIN;
            }
        }
    }
    return role;
}

static bool is_snapshot(span_t volume)
{
    entry_t segment;
    span_t type;
    return find_entry(volume, "segment1", &segment) && find_text(segment.body, "type", &type) &&
           is_text(&type, "snapshot");
}

static void add_text(char *out, size_t cap, const char *text, size_t length)
{
    size_t used = strlen(out);
    for (size_t i = 0u; i < length && used + 1u < cap; ++i) {
        out[used++] = text[i];
    }
    out[used] = '\0';
}

static int32_t assemble_volume(const group_t *group, const entry_t *volume, span_t volumes,
                               volume_slot_busy_t busy)
{
    mapped_plan_t plan = { .model = "Linux LVM" };
    const role_t role = role_of(volumes, &volume->name);
    span_t id;
    if (!list_has(volume->body, "status", "VISIBLE") || role == ROLE_HIDDEN ||
        is_snapshot(volume->body) || !find_text(volume->body, "id", &id)) {
        return -1;
    }
    plan.writable = group->writable && role == ROLE_PLAIN &&
                    list_has(volume->body, "status", "WRITE");
    add_text(plan.key, sizeof(plan.key), "lvm-", 4u);
    add_text(plan.key, sizeof(plan.key), id.at, (size_t)(id.end - id.at));
    const span_t *group_name = &group->owner->group_name;
    add_text(plan.name, sizeof(plan.name), group_name->at,
             (size_t)(group_name->end - group_name->at));
    add_text(plan.name, sizeof(plan.name), "-", 1u);
    add_text(plan.name, sizeof(plan.name), volume->name.at,
             (size_t)(volume->name.end - volume->name.at));
    if (!lay_out(group, volume->body, &plan)) {
        report(&volume->name, ": not opened (kind not supported, or a disk is missing)\n");
        free(plan.pieces);
        return -1;
    }
    const int32_t known = mapped_disk_find(plan.key);
    const int32_t slot = mapped_disk_put(&plan, known < 0 || !busy((uint32_t)known));
    if (slot < 0) {
        free(plan.pieces);
    }
    return slot;
}

static uint32_t assemble_group(const physical_t *physicals, uint32_t count,
                               const physical_t *owner, volume_slot_busy_t busy)
{
    uint32_t slots = 0u;
    entry_t volumes;
    entry_t volume;
    span_t text;
    group_t group = { .physicals = physicals, .count = count, .owner = owner };
    const bool shared = list_has(owner->group, "status", "CLUSTERED") ||
                        (find_text(owner->group, "lock_type", &text) && !is_text(&text, "none"));
    if (shared || list_has(owner->group, "status", "EXPORTED") ||
        !find_number(owner->group, "extent_size", &group.extent) || group.extent == 0u ||
        group.extent > UINT32_MAX) {
        report(&owner->group_name, ": exported, shared or damaged, not opened\n");
        return 0u;
    }
    group.writable = list_has(owner->group, "status", "WRITE") &&
                     !(find_text(owner->group, "system_id", &text) && text.at != text.end);
    if (!find_entry(owner->group, "logical_volumes", &volumes)) {
        return 0u;
    }
    span_t rest = volumes.body;
    while (next_entry(&rest, &volume)) {
        const int32_t slot = volume.section
                                 ? assemble_volume(&group, &volume, volumes.body, busy) : -1;
        slots |= slot >= 0 ? 1u << (uint32_t)slot : 0u;
    }
    return slots;
}

static bool same_group(const physical_t *a, const physical_t *b)
{
    span_t one;
    span_t other;
    return find_text(a->group, "id", &one) && find_text(b->group, "id", &other) &&
           same_span(&one, &other);
}

uint32_t lvm_assemble(const volume_member_t *members, uint32_t count, volume_slot_busy_t busy)
{
    uint32_t slots = 0u;
    physical_t *physicals = calloc(count, sizeof(*physicals));
    for (uint32_t i = 0u; physicals != NULL && i < count; ++i) {
        physicals[i].member = &members[i];
        read_physical(&physicals[i]);
        for (uint32_t k = 0u; k < i; ++k) {
            if (physicals[i].valid && physicals[k].valid &&
                memcmp(physicals[i].id, physicals[k].id, ID_CHARACTERS) == 0) {
                serial_write_string("[lvm] a copy of another physical volume is ignored\n");
                physicals[i].valid = false;
                physicals[i].done = true;
            }
        }
    }
    for (uint32_t i = 0u; physicals != NULL && i < count; ++i) {
        const physical_t *newest = &physicals[i];
        if (physicals[i].text == NULL || physicals[i].done) {
            continue;
        }
        for (uint32_t k = i; k < count; ++k) {
            if (physicals[k].text != NULL && !physicals[k].done &&
                same_group(&physicals[i], &physicals[k])) {
                physicals[k].done = true;
                newest = physicals[k].sequence > newest->sequence ? &physicals[k] : newest;
            }
        }
        slots |= assemble_group(physicals, count, newest, busy);
    }
    for (uint32_t i = 0u; physicals != NULL && i < count; ++i) {
        free(physicals[i].text);
    }
    free(physicals);
    return slots;
}
