#include "Core/VFS/VolumeLvm.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Random/Random.h"
#include "Core/Syscall/Syscall_Clock.h"
#include "Platform/IO/IO.h"
#include "Platform/IO/SnapshotStore.h"

#define EDITS_MAX          4u
#define RUNS_MAX           16u
#define EXTENT_SECTORS     8192u
#define ID_TEXT_BYTES      39u
#define ID_GROUPS          7u
#define NAME_NUMBERS       10000u
#define STORE_SHARE        5u
#define STORE_OVERHEAD     64u
#define STORE_MIN_SECTORS  32768u
#define STORE_WISH_SECTORS 262144u
#define HOST               "ImplusOS"
#define CLEARED_SECTORS    8u

typedef struct {
    char *text;
    size_t used;
    size_t cap;
    bool failed;
} builder_t;

typedef struct {
    const char *from;
    const char *to;
    const builder_t *with;
} edit_t;

typedef struct {
    lvm_span_t pv;
    uint64_t first;
    uint64_t count;
} run_t;

typedef struct {
    const char *name;
    const char *status;
    uint64_t extents;
    uint64_t time;
} heading_t;

static void put(builder_t *b, const char *text, size_t length)
{
    if (b->failed || b->used + length > b->cap) {
        const size_t cap = (b->used + length) * 2u;
        char *grown = b->failed ? NULL : malloc(cap);
        if (grown == NULL) {
            b->failed = true;
            return;
        }
        if (b->used != 0u) {
            memcpy(grown, b->text, b->used);
        }
        free(b->text);
        b->text = grown;
        b->cap = cap;
    }
    memcpy(b->text + b->used, text, length);
    b->used += length;
}

static void put_text(builder_t *b, const char *text)
{
    put(b, text, strlen(text));
}

static void put_span(builder_t *b, const lvm_span_t *span)
{
    put(b, span->at, (size_t)(span->end - span->at));
}

static void put_number(builder_t *b, uint64_t value)
{
    char digits[20];
    size_t at = sizeof(digits);
    do {
        digits[--at] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    put(b, digits + at, sizeof(digits) - at);
}

static void put_field(builder_t *b, const char *name, uint64_t value)
{
    put_text(b, name);
    put_text(b, " = ");
    put_number(b, value);
    put_text(b, "\n");
}

static void new_id(char out[ID_CHARACTERS])
{
    static const char letters[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    for (uint32_t i = 0u; i < ID_CHARACTERS;) {
        uint8_t byte;
        kernel_random_bytes(&byte, 1u);
        if (byte < 248u) {
            out[i++] = letters[byte % 62u];
        }
    }
}

static void put_id(builder_t *b, const char id[ID_CHARACTERS])
{
    static const uint8_t lengths[ID_GROUPS] = { 6u, 4u, 4u, 4u, 4u, 4u, 6u };
    put_text(b, "id = \"");
    for (uint32_t i = 0u, at = 0u; i < ID_GROUPS; at += lengths[i++]) {
        put(b, "-", i != 0u ? 1u : 0u);
        put(b, id + at, lengths[i]);
    }
    put_text(b, "\"\n");
}

static void put_heading(builder_t *b, const heading_t *heading, uint64_t segments)
{
    char id[ID_CHARACTERS];
    new_id(id);
    put_text(b, "\n");
    put_text(b, heading->name);
    put_text(b, " {\n");
    put_id(b, id);
    put_text(b, "status = [");
    put_text(b, heading->status);
    put_text(b, "]\nflags = []\n");
    put_field(b, "creation_time", heading->time);
    put_text(b, "creation_host = \"" HOST "\"\n");
    put_field(b, "segment_count", segments);
}

static void put_segment(builder_t *b, uint64_t number, uint64_t start, uint64_t extents)
{
    put_text(b, "\nsegment");
    put_number(b, number);
    put_text(b, " {\n");
    put_field(b, "start_extent", start);
    put_field(b, "extent_count", extents);
}

static void put_linear(builder_t *b, const heading_t *heading, const run_t *runs, uint32_t count)
{
    uint64_t start = 0u;
    put_heading(b, heading, count);
    for (uint32_t i = 0u; i < count; ++i) {
        put_segment(b, i + 1u, start, runs[i].count);
        put_text(b, "type = \"striped\"\nstripe_count = 1\n\nstripes = [\n\"");
        put_span(b, &runs[i].pv);
        put_text(b, "\", ");
        put_number(b, runs[i].first);
        put_text(b, "\n]\n}\n");
        start += runs[i].count;
    }
    put_text(b, "}\n");
}

static bool is_segment(const lvm_entry_t *entry)
{
    return entry->section && entry->name.end - entry->name.at > 7 &&
           memcmp(entry->name.at, "segment", 7u) == 0;
}

static bool mark_stripes(lvm_span_t segment, const lvm_span_t *pv, uint8_t *used, uint64_t extents)
{
    lvm_span_t type;
    lvm_entry_t stripes;
    uint64_t length;
    uint64_t legs;
    if (!lvm_find_text(segment, "type", &type)) {
        return false;
    }
    if (lvm_is_text(&type, "snapshot")) {
        return true;
    }
    if (!lvm_is_text(&type, "striped") || !lvm_find_number(segment, "extent_count", &length) ||
        !lvm_find_number(segment, "stripe_count", &legs) || legs == 0u ||
        !lvm_find_entry(segment, "stripes", &stripes)) {
        return false;
    }
    lvm_span_t name;
    lvm_span_t where;
    while (lvm_next_value(&stripes.body, &name)) {
        uint64_t first;
        if (!lvm_next_value(&stripes.body, &where) || !lvm_to_number(&where, &first)) {
            return false;
        }
        if (!lvm_same_span(&name, pv)) {
            continue;
        }
        if (first > extents || length / legs > extents - first) {
            return false;
        }
        memset(used + first, 1, (size_t)(length / legs));
    }
    return true;
}

static bool mark_used(lvm_span_t volumes, const lvm_span_t *pv, uint8_t *used, uint64_t extents)
{
    lvm_entry_t volume;
    lvm_entry_t segment;
    while (lvm_next_entry(&volumes, &volume)) {
        while (volume.section && lvm_next_entry(&volume.body, &segment)) {
            if (is_segment(&segment) && !mark_stripes(segment.body, pv, used, extents)) {
                return false;
            }
        }
    }
    return true;
}

static uint64_t take_runs(const uint8_t *used, uint64_t extents, const lvm_span_t *pv,
                          uint64_t wanted, run_t *runs, uint32_t *count)
{
    uint64_t taken = 0u;
    for (uint64_t at = 0u; at < extents && taken < wanted && *count < RUNS_MAX;) {
        uint64_t length = 0u;
        while (at + length < extents && taken + length < wanted && used[at + length] == 0u) {
            ++length;
        }
        if (length != 0u) {
            runs[(*count)++] = (run_t){ *pv, at, length };
            taken += length;
        }
        at += length + 1u;
    }
    return taken;
}

static bool group_is_whole(const group_t *group)
{
    lvm_entry_t list;
    lvm_entry_t entry;
    lvm_span_t about;
    if (!group->writable || !lvm_find_entry(group->owner->group, "physical_volumes", &list)) {
        return false;
    }
    while (lvm_next_entry(&list.body, &entry)) {
        const physical_t *pv = entry.section ? lvm_find_physical(group, &entry.name, &about) : NULL;
        if (pv == NULL || !pv->member->writable) {
            return false;
        }
    }
    return true;
}

static os_status_t find_free(const group_t *group, lvm_span_t volumes, uint64_t wanted,
                             run_t *runs, uint32_t *count, uint64_t *found)
{
    lvm_entry_t list;
    lvm_entry_t entry;
    os_status_t status = OS_STATUS_OK;
    *found = 0u;
    *count = 0u;
    if (!lvm_find_entry(group->owner->group, "physical_volumes", &list)) {
        return OS_STATUS_IO_ERROR;
    }
    while (status == OS_STATUS_OK && lvm_next_entry(&list.body, &entry)) {
        uint64_t extents;
        if (!entry.section || !lvm_find_number(entry.body, "pe_count", &extents) ||
            extents > UINT32_MAX) {
            return OS_STATUS_NOT_SUPPORTED;
        }
        uint8_t *used = calloc(1u, (size_t)extents + 1u);
        if (used == NULL) {
            return OS_STATUS_LIMIT_REACHED;
        }
        if (!mark_used(volumes, &entry.name, used, extents)) {
            status = OS_STATUS_NOT_SUPPORTED;
        } else if (lvm_list_has(entry.body, "status", "ALLOCATABLE")) {
            *found += take_runs(used, extents, &entry.name, wanted - *found, runs, count);
        }
        free(used);
    }
    return status;
}

static bool name_is_good(const char *name)
{
    const size_t length = strlen(name);
    if (length == 0u || length >= MAPPED_NAME_BYTES || name[0] == '-' || name[0] == '.' ||
        strncmp(name, "snapshot", 8u) == 0 || strncmp(name, "pvmove", 6u) == 0) {
        return false;
    }
    for (const char *p = name; *p != '\0'; ++p) {
        const bool good = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                          (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.';
        if (!good) {
            return false;
        }
    }
    return true;
}

static bool build(const physical_t *owner, const edit_t *edits, uint32_t count, builder_t *out)
{
    const char *at = owner->text;
    for (uint32_t i = 0u; i < count; ++i) {
        put(out, at, (size_t)(edits[i].from - at));
        if (edits[i].with != NULL) {
            put(out, edits[i].with->text, edits[i].with->used);
        }
        at = edits[i].to;
    }
    put(out, at, (size_t)(owner->text + owner->text_bytes - at));
    return !out->failed;
}

static bool write_group(const group_t *group, const builder_t *text)
{
    lvm_entry_t list;
    lvm_entry_t entry;
    lvm_span_t about;
    bool written = false;
    if (!lvm_find_entry(group->owner->group, "physical_volumes", &list)) {
        return false;
    }
    while (lvm_next_entry(&list.body, &entry)) {
        const physical_t *pv = entry.section ? lvm_find_physical(group, &entry.name, &about) : NULL;
        if (pv == NULL || pv->areas == 0u) {
            continue;
        }
        if (!lvm_write_text(pv, text->text, text->used)) {
            return false;
        }
        written = true;
    }
    return written;
}

static os_status_t change(const group_t *group, lvm_entry_t volumes, const builder_t *added,
                          const lvm_entry_t *first, const lvm_entry_t *second)
{
    lvm_span_t sequence;
    builder_t number = { 0 };
    builder_t text = { 0 };
    edit_t edits[EDITS_MAX];
    uint32_t count = 0u;
    if (!lvm_find_text(group->owner->group, "seqno", &sequence)) {
        return OS_STATUS_IO_ERROR;
    }
    put_number(&number, group->owner->sequence + 1u);
    edits[count++] = (edit_t){ sequence.at, sequence.end, &number };
    if (first != NULL) {
        const bool ordered = first->name.at < second->name.at;
        const lvm_entry_t *early = ordered ? first : second;
        const lvm_entry_t *late = ordered ? second : first;
        edits[count++] = (edit_t){ early->name.at, early->body.end + 1, NULL };
        edits[count++] = (edit_t){ late->name.at, late->body.end + 1, NULL };
    }
    if (added != NULL) {
        edits[count++] = (edit_t){ volumes.body.end, volumes.body.end, added };
    }
    const bool good = sequence.end < volumes.body.at && !number.failed &&
                      (added == NULL || !added->failed) &&
                      build(group->owner, edits, count, &text);
    const os_status_t status = !good ? OS_STATUS_LIMIT_REACHED
                               : write_group(group, &text) ? OS_STATUS_OK : OS_STATUS_IO_ERROR;
    free(number.text);
    free(text.text);
    return status;
}

static bool find_key(lvm_span_t volumes, const char *key, lvm_entry_t *out)
{
    char found[MAPPED_KEY_BYTES];
    while (lvm_next_entry(&volumes, out)) {
        if (lvm_volume_key(out, found) && strcmp(found, key) == 0) {
            return true;
        }
    }
    return false;
}

static os_status_t open_volume(physical_t *physicals, uint32_t count, const char *key,
                               group_t *group, lvm_entry_t *volumes, lvm_entry_t *volume)
{
    const physical_t *owner;
    while (physicals != NULL && (owner = lvm_next_group(physicals, count)) != NULL) {
        if (lvm_open_group(physicals, count, owner, group) &&
            lvm_find_entry(owner->group, "logical_volumes", volumes) &&
            find_key(volumes->body, key, volume)) {
            return group_is_whole(group) ? OS_STATUS_OK : OS_STATUS_READ_ONLY;
        }
    }
    return OS_STATUS_NOT_FOUND;
}

static uint64_t volume_extents(lvm_span_t volume)
{
    lvm_entry_t segment;
    uint64_t total = 0u;
    uint64_t extents;
    while (lvm_next_entry(&volume, &segment)) {
        total += is_segment(&segment) && lvm_find_number(segment.body, "extent_count", &extents)
                     ? extents : 0u;
    }
    return total;
}

static bool free_snapshot_name(lvm_span_t volumes, char out[MAPPED_NAME_BYTES])
{
    lvm_entry_t used;
    for (uint32_t n = 0u; n < NAME_NUMBERS; ++n) {
        builder_t name = { 0 };
        put_text(&name, "snapshot");
        put_number(&name, n);
        put(&name, "", 1u);
        const bool good = !name.failed;
        if (good) {
            memcpy(out, name.text, name.used);
        }
        free(name.text);
        if (!good || !lvm_find_entry(volumes, out, &used)) {
            return good;
        }
    }
    return false;
}

static bool clear_start(const group_t *group, const run_t *run)
{
    mapped_leg_t leg;
    bool writable = true;
    uint8_t *zeros = calloc(CLEARED_SECTORS, LVM_SECTOR);
    const bool ok = zeros != NULL &&
                    lvm_place_leg(group, &run->pv, run->first, CLEARED_SECTORS, &leg, &writable) &&
                    writable && disk_write_on(leg.disk, leg.first, zeros, CLEARED_SECTORS);
    free(zeros);
    return ok;
}

static os_status_t add_snapshot(const group_t *group, const lvm_entry_t *volumes,
                                const lvm_entry_t *origin, const char *name)
{
    run_t *runs = calloc(RUNS_MAX, sizeof(*runs));
    char pair[MAPPED_NAME_BYTES];
    lvm_entry_t used;
    uint32_t count;
    uint64_t found;
    if (runs == NULL) {
        return OS_STATUS_LIMIT_REACHED;
    }
    const uint64_t size = volume_extents(origin->body);
    uint64_t wanted = size / STORE_SHARE;
    const uint64_t wish = STORE_WISH_SECTORS / group->extent + 1u;
    const uint64_t most = size + size / STORE_OVERHEAD + 1u;
    wanted = wanted < wish ? wish : wanted;
    wanted = wanted > most ? most : wanted;
    os_status_t status = lvm_find_entry(volumes->body, name, &used)
                             ? OS_STATUS_ALREADY_EXISTS
                             : find_free(group, volumes->body, wanted, runs, &count, &found);
    if (status == OS_STATUS_OK && found * group->extent < STORE_MIN_SECTORS) {
        status = OS_STATUS_NO_SPACE;
    }
    if (status == OS_STATUS_OK && !free_snapshot_name(volumes->body, pair)) {
        status = OS_STATUS_LIMIT_REACHED;
    }
    if (status == OS_STATUS_OK) {
        const uint64_t now = (uint64_t)clock_realtime_ns() / 1000000000u;
        const heading_t store = { name, "\"READ\"", found, now };
        const heading_t link = { pair, "\"READ\", \"WRITE\", \"VISIBLE\"", size, now };
        builder_t added = { 0 };
        put_linear(&added, &store, runs, count);
        put_heading(&added, &link, 1u);
        put_segment(&added, 1u, 0u, size);
        put_text(&added, "type = \"snapshot\"\n");
        put_field(&added, "chunk_size", SNAPSHOT_CHUNK_DEFAULT);
        put_text(&added, "origin = \"");
        put_span(&added, &origin->name);
        put_text(&added, "\"\ncow_store = \"");
        put_text(&added, name);
        put_text(&added, "\"\n}\n}\n");
        status = clear_start(group, &runs[0])
                     ? change(group, *volumes, &added, NULL, NULL) : OS_STATUS_IO_ERROR;
        free(added.text);
    }
    free(runs);
    return status;
}

os_status_t lvm_snapshot_add(const volume_member_t *members, uint32_t count, const char *key,
                             const char *name)
{
    group_t group;
    lvm_entry_t volumes;
    lvm_entry_t origin;
    if (!name_is_good(name)) {
        return OS_STATUS_INVALID_ARG;
    }
    physical_t *physicals = lvm_read_all(members, count);
    os_status_t status = open_volume(physicals, count, key, &group, &volumes, &origin);
    if (status == OS_STATUS_OK) {
        status = add_snapshot(&group, &volumes, &origin, name);
    }
    lvm_drop_all(physicals, count);
    return status;
}

os_status_t lvm_snapshot_remove(const volume_member_t *members, uint32_t count, const char *key)
{
    group_t group;
    lvm_entry_t volumes;
    lvm_entry_t store;
    lvm_entry_t link;
    physical_t *physicals = lvm_read_all(members, count);
    os_status_t status = open_volume(physicals, count, key, &group, &volumes, &store);
    if (status == OS_STATUS_OK) {
        status = lvm_snapshot_of_store(volumes.body, &store.name, &link)
                     ? change(&group, volumes, NULL, &store, &link) : OS_STATUS_INVALID_ARG;
    }
    lvm_drop_all(physicals, count);
    return status;
}

os_status_t lvm_make_group(const volume_member_t *member, uint32_t kept_percent)
{
    const uint64_t extents = member->sector_count > LVM_DATA_START
                                 ? (member->sector_count - LVM_DATA_START) / EXTENT_SECTORS : 0u;
    const uint64_t used = extents * (100u - kept_percent) / 100u;
    const uint64_t now = (uint64_t)clock_realtime_ns() / 1000000000u;
    char id[2][ID_CHARACTERS];
    char name[] = "implus_00000000";
    if (!member->writable) {
        return OS_STATUS_READ_ONLY;
    }
    if (used == 0u || extents > UINT32_MAX) {
        return OS_STATUS_NO_SPACE;
    }
    new_id(id[0]);
    new_id(id[1]);
    memcpy(name + 7, id[0], 8u);
    builder_t text = { 0 };
    put_text(&text, name);
    put_text(&text, " {\n");
    put_id(&text, id[0]);
    put_text(&text, "seqno = 1\nformat = \"lvm2\"\nstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\n"
                    "flags = []\n");
    put_field(&text, "extent_size", EXTENT_SECTORS);
    put_text(&text, "max_lv = 0\nmax_pv = 0\nmetadata_copies = 0\n\nphysical_volumes {\n\npv0 {\n");
    put_id(&text, id[1]);
    put_text(&text, "device = \"/dev/unknown\"\n\nstatus = [\"ALLOCATABLE\"]\nflags = []\n");
    put_field(&text, "dev_size", member->sector_count);
    put_field(&text, "pe_start", LVM_DATA_START);
    put_field(&text, "pe_count", extents);
    put_text(&text, "}\n}\n\nlogical_volumes {\n");
    const char *pv = "pv0";
    const run_t run = { { pv, pv + 3 }, 0u, used };
    const heading_t heading = { "data", "\"READ\", \"WRITE\", \"VISIBLE\"", used, now };
    put_linear(&text, &heading, &run, 1u);
    put_text(&text, "}\n\n}\n# Made by " HOST "\n\ncontents = \"Text Format Volume Group\"\n"
                    "version = 1\n\ndescription = \"\"\n\ncreation_host = \"" HOST "\"\n");
    put_field(&text, "creation_time", now);
    put(&text, "", 1u);
    physical_t pv_disk = { .member = member, .areas = 1u,
                           .area = { { LVM_AREA_START,
                                       LVM_DATA_START * (uint64_t)LVM_SECTOR - LVM_AREA_START } } };
    os_status_t status = OS_STATUS_LIMIT_REACHED;
    if (!text.failed) {
        status = lvm_write_label(member, id[1]) && lvm_write_text(&pv_disk, text.text, text.used)
                     ? OS_STATUS_OK : OS_STATUS_IO_ERROR;
    }
    free(text.text);
    return status;
}
