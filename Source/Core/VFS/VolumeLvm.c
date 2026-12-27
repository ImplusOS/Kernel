#include "Core/VFS/VolumeLvm.h"

#include <stdlib.h>
#include <string.h>

#include "Debug/Serial/Serial.h"
#include "Platform/IO/MappedDisk.h"

#define KEY_START "lvm-"

typedef enum { ROLE_PLAIN, ROLE_UNPROTECTED, ROLE_HIDDEN } role_t;

typedef struct {
    lvm_span_t origin;
    lvm_span_t store;
    uint64_t chunk;
    bool merging;
} snapshot_t;

bool lvm_place_leg(const group_t *group, const lvm_span_t *name, uint64_t extent,
                   uint64_t sectors, mapped_leg_t *leg, bool *writable)
{
    lvm_span_t about;
    uint64_t start;
    uint64_t extents;
    const physical_t *pv = lvm_find_physical(group, name, &about);
    if (pv == NULL || !lvm_find_number(about, "pe_start", &start) ||
        !lvm_find_number(about, "pe_count", &extents) || extent > extents ||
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

static bool lay_segment(const group_t *group, lvm_span_t segment, mapped_piece_t *piece, bool *writable)
{
    uint64_t start;
    uint64_t extents;
    uint64_t legs;
    uint64_t chunk = 0u;
    lvm_span_t type;
    lvm_entry_t stripes;
    if (!lvm_find_number(segment, "start_extent", &start) || start > UINT32_MAX ||
        !lvm_find_number(segment, "extent_count", &extents) || extents > UINT32_MAX ||
        !lvm_find_text(segment, "type", &type) || !lvm_is_text(&type, "striped") ||
        !lvm_find_number(segment, "stripe_count", &legs) || legs == 0u || legs > MAPPED_LEGS_MAX ||
        extents % legs != 0u || !lvm_find_entry(segment, "stripes", &stripes) ||
        (legs > 1u && (!lvm_find_number(segment, "stripe_size", &chunk) || chunk == 0u ||
                       chunk > UINT32_MAX))) {
        return false;
    }
    piece->start = start * group->extent;
    piece->count = extents * group->extent;
    piece->legs = (uint32_t)legs;
    piece->chunk = (uint32_t)chunk;
    for (uint32_t i = 0u; i < piece->legs; ++i) {
        lvm_span_t name;
        lvm_span_t where;
        uint64_t extent;
        if (!lvm_next_value(&stripes.body, &name) || !lvm_next_value(&stripes.body, &where) ||
            !lvm_to_number(&where, &extent) ||
            !lvm_place_leg(group, &name, extent, piece->count / legs, &piece->leg[i], writable)) {
            return false;
        }
    }
    return true;
}

static bool is_segment(const lvm_entry_t *entry)
{
    return entry->section && entry->name.end - entry->name.at > 7 &&
           memcmp(entry->name.at, "segment", 7u) == 0;
}

static bool lay_out(const group_t *group, lvm_span_t volume, mapped_plan_t *plan)
{
    lvm_entry_t entry;
    uint32_t segments = 0u;
    for (lvm_span_t rest = volume; lvm_next_entry(&rest, &entry);) {
        segments += is_segment(&entry) ? 1u : 0u;
    }
    if (segments == 0u) {
        return false;
    }
    mapped_piece_t *pieces = calloc((size_t)plan->piece_count + segments, sizeof(*pieces));
    if (pieces == NULL) {
        return false;
    }
    if (plan->piece_count != 0u) {
        memcpy(pieces, plan->pieces, (size_t)plan->piece_count * sizeof(*pieces));
    }
    free(plan->pieces);
    plan->pieces = pieces;
    const uint64_t base = plan->sectors;
    for (lvm_span_t rest = volume; lvm_next_entry(&rest, &entry);) {
        if (!is_segment(&entry)) {
            continue;
        }
        mapped_piece_t *piece = &plan->pieces[plan->piece_count++];
        if (!lay_segment(group, entry.body, piece, &plan->writable)) {
            return false;
        }
        piece->start += base;
        plan->sectors += piece->count;
    }
    return true;
}

static bool read_snapshot(const lvm_entry_t *volume, snapshot_t *out)
{
    lvm_entry_t segment;
    lvm_span_t type;
    if (!volume->section || !lvm_find_entry(volume->body, "segment1", &segment) ||
        !segment.section || !lvm_find_text(segment.body, "type", &type) ||
        !lvm_is_text(&type, "snapshot") || !lvm_find_text(segment.body, "origin", &out->origin)) {
        return false;
    }
    out->merging = lvm_find_text(segment.body, "merging_store", &out->store);
    if (!lvm_find_number(segment.body, "chunk_size", &out->chunk) || out->chunk > UINT32_MAX) {
        out->chunk = 0u;
    }
    return out->merging || lvm_find_text(segment.body, "cow_store", &out->store);
}

bool lvm_snapshot_of_store(lvm_span_t volumes, const lvm_span_t *store, lvm_entry_t *out)
{
    snapshot_t snapshot;
    while (lvm_next_entry(&volumes, out)) {
        if (read_snapshot(out, &snapshot) && !snapshot.merging &&
            lvm_same_span(&snapshot.store, store)) {
            return true;
        }
    }
    return false;
}

static bool find_volume(lvm_span_t volumes, const lvm_span_t *name, lvm_entry_t *out)
{
    while (lvm_next_entry(&volumes, out)) {
        if (out->section && lvm_same_span(&out->name, name)) {
            return true;
        }
    }
    return false;
}

static void add_text(char *out, size_t cap, const char *text, size_t length)
{
    size_t used = strlen(out);
    for (size_t i = 0u; i < length && used + 1u < cap; ++i) {
        out[used++] = text[i];
    }
    out[used] = '\0';
}

static void add_span(char *out, size_t cap, const lvm_span_t *span)
{
    add_text(out, cap, span->at, (size_t)(span->end - span->at));
}

bool lvm_is_volume_key(const char *key)
{
    return strncmp(key, KEY_START, sizeof(KEY_START) - 1u) == 0;
}

bool lvm_volume_key(const lvm_entry_t *volume, char out[MAPPED_KEY_BYTES])
{
    lvm_span_t id;
    out[0] = '\0';
    if (!volume->section || !lvm_find_text(volume->body, "id", &id)) {
        return false;
    }
    add_text(out, MAPPED_KEY_BYTES, KEY_START, sizeof(KEY_START) - 1u);
    add_span(out, MAPPED_KEY_BYTES, &id);
    return true;
}

static void drop_plan(mapped_plan_t *plan)
{
    free(plan->pieces);
    mapped_snapshot_drop(plan->snapshot);
}

static int32_t put_plan(mapped_plan_t *plan, volume_slot_busy_t busy)
{
    const int32_t known = mapped_disk_find(plan->key);
    const int32_t slot = mapped_disk_put(plan, known < 0 || !busy((uint32_t)known));
    if (slot < 0) {
        drop_plan(plan);
    }
    return slot;
}

static int32_t assemble_snapshot(const group_t *group, const snapshot_t *snapshot,
                                 lvm_span_t volumes, volume_slot_busy_t busy)
{
    mapped_plan_t plan = { .model = "Linux LVM snapshot", .writable = group->writable };
    char origin_key[MAPPED_KEY_BYTES];
    lvm_entry_t origin;
    lvm_entry_t store;
    if (!find_volume(volumes, &snapshot->origin, &origin) || !lvm_volume_key(&origin, origin_key) ||
        !find_volume(volumes, &snapshot->store, &store) || !lvm_volume_key(&store, plan.key)) {
        return -1;
    }
    add_span(plan.name, sizeof(plan.name), &store.name);
    bool laid = lay_out(group, origin.body, &plan);
    const uint64_t origin_sectors = plan.sectors;
    laid = laid && lay_out(group, store.body, &plan);
    if (laid) {
        plan.snapshot = mapped_snapshot_new(origin_key, origin_sectors,
                                            plan.sectors - origin_sectors,
                                            (uint32_t)snapshot->chunk, plan.writable);
    }
    if (plan.snapshot == NULL) {
        lvm_report(&store.name, ": snapshot not opened\n");
        drop_plan(&plan);
        return -1;
    }
    plan.writable = plan.writable && lvm_list_has(store.body, "status", "WRITE");
    return put_plan(&plan, busy);
}

static role_t role_of(lvm_span_t volumes, const lvm_span_t *name)
{
    role_t role = ROLE_PLAIN;
    lvm_entry_t volume;
    lvm_entry_t store;
    snapshot_t snapshot;
    char key[MAPPED_KEY_BYTES];
    for (lvm_span_t rest = volumes; lvm_next_entry(&rest, &volume);) {
        if (!read_snapshot(&volume, &snapshot)) {
            continue;
        }
        if (lvm_same_span(&snapshot.store, name) || lvm_same_span(&volume.name, name)) {
            return ROLE_HIDDEN;
        }
        if (!lvm_same_span(&snapshot.origin, name)) {
            continue;
        }
        if (snapshot.merging) {
            return ROLE_HIDDEN;
        }
        const bool kept = find_volume(volumes, &snapshot.store, &store) &&
                          lvm_volume_key(&store, key) && mapped_snapshot_keeps(key);
        role = kept ? role : ROLE_UNPROTECTED;
    }
    return role;
}

static int32_t assemble_volume(const group_t *group, const lvm_entry_t *volume, lvm_span_t volumes,
                               volume_slot_busy_t busy)
{
    mapped_plan_t plan = { .model = "Linux LVM" };
    const role_t role = role_of(volumes, &volume->name);
    if (!lvm_list_has(volume->body, "status", "VISIBLE") || role == ROLE_HIDDEN ||
        !lvm_volume_key(volume, plan.key)) {
        return -1;
    }
    plan.writable = group->writable && role == ROLE_PLAIN &&
                    lvm_list_has(volume->body, "status", "WRITE");
    add_span(plan.name, sizeof(plan.name), &group->owner->group_name);
    add_text(plan.name, sizeof(plan.name), "-", 1u);
    add_span(plan.name, sizeof(plan.name), &volume->name);
    if (!lay_out(group, volume->body, &plan)) {
        lvm_report(&volume->name, ": not opened (kind not supported, or a disk is missing)\n");
        drop_plan(&plan);
        return -1;
    }
    return put_plan(&plan, busy);
}

bool lvm_open_group(const physical_t *physicals, uint32_t count, const physical_t *owner,
                    group_t *group)
{
    lvm_span_t text;
    *group = (group_t){ .physicals = physicals, .count = count, .owner = owner };
    const bool shared = lvm_list_has(owner->group, "status", "CLUSTERED") ||
                        (lvm_find_text(owner->group, "lock_type", &text) &&
                         !lvm_is_text(&text, "none"));
    if (shared || lvm_list_has(owner->group, "status", "EXPORTED") ||
        !lvm_find_number(owner->group, "extent_size", &group->extent) || group->extent == 0u ||
        group->extent > UINT32_MAX) {
        return false;
    }
    group->writable = lvm_list_has(owner->group, "status", "WRITE") &&
                      !(lvm_find_text(owner->group, "system_id", &text) && text.at != text.end);
    return true;
}

static uint32_t assemble_group(const physical_t *physicals, uint32_t count,
                               const physical_t *owner, volume_slot_busy_t busy)
{
    uint32_t slots = 0u;
    lvm_entry_t volumes;
    lvm_entry_t volume;
    snapshot_t snapshot;
    group_t group;
    if (!lvm_open_group(physicals, count, owner, &group)) {
        lvm_report(&owner->group_name, ": exported, shared or damaged, not opened\n");
        return 0u;
    }
    if (!lvm_find_entry(owner->group, "logical_volumes", &volumes)) {
        return 0u;
    }
    for (lvm_span_t rest = volumes.body; lvm_next_entry(&rest, &volume);) {
        const int32_t slot = read_snapshot(&volume, &snapshot) && !snapshot.merging
                                 ? assemble_snapshot(&group, &snapshot, volumes.body, busy) : -1;
        slots |= slot >= 0 ? 1u << (uint32_t)slot : 0u;
    }
    for (lvm_span_t rest = volumes.body; lvm_next_entry(&rest, &volume);) {
        const int32_t slot = volume.section
                                 ? assemble_volume(&group, &volume, volumes.body, busy) : -1;
        slots |= slot >= 0 ? 1u << (uint32_t)slot : 0u;
    }
    return slots;
}

static bool same_group(const physical_t *a, const physical_t *b)
{
    lvm_span_t one;
    lvm_span_t other;
    return lvm_find_text(a->group, "id", &one) && lvm_find_text(b->group, "id", &other) &&
           lvm_same_span(&one, &other);
}

physical_t *lvm_read_all(const volume_member_t *members, uint32_t count)
{
    physical_t *physicals = calloc(count != 0u ? count : 1u, sizeof(*physicals));
    for (uint32_t i = 0u; physicals != NULL && i < count; ++i) {
        physicals[i].member = &members[i];
        lvm_read_physical(&physicals[i]);
        for (uint32_t k = 0u; k < i; ++k) {
            if (physicals[i].valid && physicals[k].valid &&
                memcmp(physicals[i].id, physicals[k].id, ID_CHARACTERS) == 0) {
                serial_write_string("[lvm] a copy of another physical volume is ignored\n");
                physicals[i].valid = false;
                physicals[i].done = true;
            }
        }
    }
    return physicals;
}

void lvm_drop_all(physical_t *physicals, uint32_t count)
{
    for (uint32_t i = 0u; physicals != NULL && i < count; ++i) {
        free(physicals[i].text);
    }
    free(physicals);
}

const physical_t *lvm_next_group(physical_t *physicals, uint32_t count)
{
    for (uint32_t i = 0u; i < count; ++i) {
        const physical_t *newest = &physicals[i];
        if (physicals[i].text == NULL || physicals[i].done) {
            continue;
        }
        physicals[i].done = true;
        for (uint32_t k = i + 1u; k < count; ++k) {
            if (physicals[k].text != NULL && !physicals[k].done &&
                same_group(&physicals[i], &physicals[k])) {
                physicals[k].done = true;
                newest = physicals[k].sequence > newest->sequence ? &physicals[k] : newest;
            }
        }
        return newest;
    }
    return NULL;
}

uint32_t lvm_assemble(const volume_member_t *members, uint32_t count, volume_slot_busy_t busy)
{
    uint32_t slots = 0u;
    physical_t *physicals = lvm_read_all(members, count);
    const physical_t *owner;
    while (physicals != NULL && (owner = lvm_next_group(physicals, count)) != NULL) {
        slots |= assemble_group(physicals, count, owner, busy);
    }
    lvm_drop_all(physicals, count);
    return slots;
}
