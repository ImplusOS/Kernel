#include "Core/VFS/VolumeMembers.h"

#include <stdlib.h>
#include <string.h>

#include "Debug/Serial/Serial.h"
#include "Platform/IO/MappedDisk.h"

#define SECTOR             512u
#define SUPER_BYTES        4096u
#define SUPER_SECTORS      (SUPER_BYTES / SECTOR)
#define SUPER_HEAD         256u
#define SUPER_MAGIC        0xA92B4EFCu
#define ROLES_MAX          ((SUPER_BYTES - SUPER_HEAD) / 2u)
#define FEATURE_RECOVERING 0x02u
#define FEATURE_RESHAPING  0x04u
#define LEVEL_LINEAR       (-1)
#define LEVEL_STRIPED      0
#define LEVEL_MIRRORED     1
#define HEX_DIGITS         "0123456789abcdef"

typedef struct {
    uint8_t set[16];
    char name[33];
    int32_t level;
    uint32_t chunk;
    uint32_t disks;
    uint32_t features;
    uint32_t role;
    uint64_t data_first;
    uint64_t data_sectors;
    uint64_t size;
    uint64_t events;
    bool usable;
    bool taken;
} super_t;

static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t load64(const uint8_t *p)
{
    return (uint64_t)load32(p) | (uint64_t)load32(p + 4) << 32;
}

static bool checksum_fits(const uint8_t *raw, uint32_t roles)
{
    const uint32_t bytes = SUPER_HEAD + roles * 2u;
    uint64_t sum = 0u;
    uint32_t at = 0u;
    for (; at + 4u <= bytes; at += 4u) {
        sum += at == 216u ? 0u : load32(raw + at);
    }
    if (at + 2u == bytes) {
        sum += (uint32_t)raw[at] | (uint32_t)raw[at + 1u] << 8;
    }
    return (uint32_t)((sum & 0xFFFFFFFFu) + (sum >> 32)) == load32(raw + 216);
}

static bool parse(const uint8_t *raw, uint64_t at, uint64_t sectors, super_t *out)
{
    if (load32(raw) != SUPER_MAGIC) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    const uint32_t roles = load32(raw + 220);
    if (load32(raw + 4) != 1u) {
        return true;
    }
    if (load64(raw + 144) != at || roles > ROLES_MAX || !checksum_fits(raw, roles)) {
        return false;
    }
    const uint32_t number = load32(raw + 160);
    memcpy(out->set, raw + 16, sizeof(out->set));
    memcpy(out->name, raw + 32, sizeof(out->name) - 1u);
    out->features = load32(raw + 8);
    out->level = (int32_t)load32(raw + 72);
    out->size = load64(raw + 80);
    out->chunk = load32(raw + 88);
    out->disks = load32(raw + 92);
    out->data_first = load64(raw + 128);
    out->data_sectors = load64(raw + 136);
    out->events = load64(raw + 200);
    out->role = number < roles ? (uint32_t)raw[SUPER_HEAD + number * 2u] |
                                     (uint32_t)raw[SUPER_HEAD + number * 2u + 1u] << 8
                               : UINT32_MAX;
    out->usable = out->data_first < sectors && out->data_sectors <= sectors - out->data_first;
    return true;
}

static bool read_super(uint32_t disk, uint64_t first, uint64_t sectors, uint8_t *raw,
                       super_t *out)
{
    if (sectors < 256u) {
        return false;
    }
    const uint64_t places[] = {
        8u, 0u, (sectors - 16u) & ~7ull, (sectors & ~127ull) - 128u,
    };
    for (uint32_t i = 0u; i < sizeof(places) / sizeof(places[0]); ++i) {
        if (disk_read_on(disk, first + places[i], raw, SUPER_SECTORS) &&
            parse(raw, places[i], sectors, out)) {
            return true;
        }
    }
    return false;
}

bool raid_probe(const fs_volume_source_t *source, char label[VOLUME_LABEL_MAX],
                bool *whole)
{
    super_t super;
    uint8_t *raw = malloc(SUPER_BYTES);
    const bool found = raw != NULL && read_super(source->disk, source->first_sector,
                                                 source->sector_count, raw, &super);
    free(raw);
    if (found) {
        memset(label, 0, VOLUME_LABEL_MAX);
        memcpy(label, super.name, sizeof(super.name));
        *whole = super.usable;
    }
    return found;
}

static void report(const super_t *super, const char *what)
{
    serial_write_string("[raid] ");
    serial_write_string(super->name);
    serial_write_string(what);
}

static uint32_t collect(const super_t *supers, uint32_t count, const super_t *first,
                        const super_t *legs[MAPPED_LEGS_MAX])
{
    uint32_t found = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const super_t *super = &supers[i];
        if (super->usable && super->role < first->disks &&
            memcmp(super->set, first->set, sizeof(first->set)) == 0) {
            const super_t **leg = &legs[super->role];
            found += *leg == NULL ? 1u : 0u;
            if (*leg == NULL || super->events > (*leg)->events) {
                *leg = super;
            }
        }
    }
    return found;
}

static const super_t *best_mirror(const super_t *const legs[MAPPED_LEGS_MAX], uint32_t disks)
{
    const super_t *best = NULL;
    for (uint32_t i = 0u; i < disks; ++i) {
        if (legs[i] != NULL && (legs[i]->features & FEATURE_RECOVERING) == 0u &&
            (best == NULL || legs[i]->events > best->events)) {
            best = legs[i];
        }
    }
    return best;
}

static bool lay_out(mapped_plan_t *plan, const super_t *supers, const volume_member_t *members,
                    const super_t *first, const super_t *const legs[MAPPED_LEGS_MAX],
                    uint32_t found)
{
    plan->writable = true;
    plan->piece_count = 1u;
    if (first->level == LEVEL_MIRRORED) {
        const super_t *source = best_mirror(legs, first->disks);
        if (source == NULL || source->size == 0u || source->size > source->data_sectors) {
            return false;
        }
        const volume_member_t *member = &members[source - supers];
        plan->writable = false;
        plan->sectors = source->size;
        plan->pieces[0] = (mapped_piece_t){
            .count = source->size, .legs = 1u,
            .leg = { { member->disk, member->first_sector + source->data_first } },
        };
        return true;
    }
    if (found != first->disks || first->chunk == 0u) {
        return false;
    }
    mapped_piece_t *striped = &plan->pieces[0];
    uint64_t at = 0u;
    for (uint32_t i = 0u; i < first->disks; ++i) {
        const volume_member_t *member = &members[legs[i] - supers];
        const uint64_t sectors = legs[i]->data_sectors - legs[i]->data_sectors % first->chunk;
        const mapped_leg_t leg = { member->disk, member->first_sector + legs[i]->data_first };
        plan->writable = plan->writable && member->writable;
        if (first->level == LEVEL_LINEAR) {
            plan->pieces[i] = (mapped_piece_t){
                .start = at, .count = sectors, .legs = 1u, .leg = { leg },
            };
        } else {
            striped->leg[i] = leg;
            if (i != 0u && sectors * i != at) {
                return false;
            }
        }
        at += sectors;
    }
    plan->sectors = at;
    if (first->level == LEVEL_LINEAR) {
        plan->piece_count = first->disks;
        return true;
    }
    striped->count = at;
    striped->chunk = first->chunk;
    striped->legs = first->disks;
    return true;
}

static int32_t assemble_one(const super_t *supers, const volume_member_t *members, uint32_t count,
                            const super_t *first, volume_slot_busy_t busy)
{
    const super_t *legs[MAPPED_LEGS_MAX] = { NULL };
    mapped_plan_t plan = { .model = "Linux RAID" };
    if (first->level < LEVEL_LINEAR || first->level > LEVEL_MIRRORED ||
        (first->features & FEATURE_RESHAPING) != 0u || first->disks == 0u ||
        first->disks > MAPPED_LEGS_MAX) {
        report(first, ": this kind of array is not supported\n");
        return -1;
    }
    const uint32_t found = collect(supers, count, first, legs);
    plan.pieces = calloc(first->disks, sizeof(*plan.pieces));
    if (plan.pieces == NULL) {
        return -1;
    }
    if (!lay_out(&plan, supers, members, first, legs, found)) {
        report(first, ": members are missing or do not fit together\n");
        free(plan.pieces);
        return -1;
    }
    memcpy(plan.key, "raid-", 5u);
    for (uint32_t i = 0u; i < sizeof(first->set); ++i) {
        plan.key[5u + 2u * i] = HEX_DIGITS[first->set[i] >> 4];
        plan.key[6u + 2u * i] = HEX_DIGITS[first->set[i] & 15u];
    }
    const char *colon = strchr(first->name, ':');
    const char *name = colon != NULL && colon[1] != '\0' ? colon + 1 : first->name;
    memcpy(plan.name, "md-", 3u);
    for (uint32_t i = 0u; name[i] != '\0' && i + 4u < sizeof(plan.name); ++i) {
        plan.name[3u + i] = name[i] == '/' ? '_' : name[i];
    }
    const int32_t known = mapped_disk_find(plan.key);
    const int32_t slot = mapped_disk_put(&plan, known < 0 || !busy((uint32_t)known));
    if (slot < 0) {
        free(plan.pieces);
    }
    return slot;
}

uint32_t raid_assemble(const volume_member_t *members, uint32_t count, volume_slot_busy_t busy)
{
    uint32_t slots = 0u;
    uint8_t *raw = malloc(SUPER_BYTES);
    super_t *supers = calloc(count, sizeof(*supers));
    for (uint32_t i = 0u; raw != NULL && supers != NULL && i < count; ++i) {
        if (!read_super(members[i].disk, members[i].first_sector, members[i].sector_count, raw,
                        &supers[i])) {
            supers[i].usable = false;
        }
    }
    for (uint32_t i = 0u; raw != NULL && supers != NULL && i < count; ++i) {
        const super_t *newest = &supers[i];
        if (!supers[i].usable || supers[i].taken) {
            continue;
        }
        for (uint32_t k = i; k < count; ++k) {
            if (supers[k].usable && memcmp(supers[k].set, supers[i].set, sizeof(supers[i].set)) == 0) {
                supers[k].taken = true;
                newest = supers[k].events > newest->events ? &supers[k] : newest;
            }
        }
        const int32_t slot = assemble_one(supers, members, count, newest, busy);
        slots |= slot >= 0 ? 1u << (uint32_t)slot : 0u;
    }
    free(supers);
    free(raw);
    return slots;
}
