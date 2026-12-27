#include "Platform/IO/SnapshotStore.h"

#include <stdlib.h>
#include <string.h>

#define SECTOR            512u
#define MAGIC             0x70416E53u
#define VERSION           1u
#define CHUNK_MIN         8u
#define CHUNK_MAX         1024u
#define ENTRY_BYTES       16u
#define ENTRIES_IN_SECTOR (SECTOR / ENTRY_BYTES)
#define COPY_SECTORS      128u
#define READ_SECTORS      8u
#define FIRST_FREE        2u
#define TABLE_START       256u

typedef struct {
    uint32_t old_chunk;
    uint32_t new_chunk;
} exception_t;

typedef enum { STATE_UNREAD, STATE_GOOD, STATE_SPOILED } state_t;

struct snapshot_store {
    uint64_t origin_sectors;
    uint64_t store_sectors;
    state_t state;
    uint32_t chunk;
    uint32_t per_area;
    uint32_t chunks;
    uint32_t next_free;
    uint32_t area;
    uint32_t committed;
    uint32_t used;
    uint32_t capacity;
    exception_t *table;
    uint8_t *copy;
    uint32_t copy_chunks;
    bool tail_dirty;
    uint8_t tail[SECTOR];
};

static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t load64(const uint8_t *p)
{
    return (uint64_t)load32(p) | (uint64_t)load32(p + 4) << 32;
}

static void store32(uint8_t *p, uint32_t value)
{
    for (uint32_t i = 0u; i < 4u; ++i) {
        p[i] = (uint8_t)(value >> (i * 8u));
    }
}

static bool read_store(const snapshot_store_t *s, const snapshot_disk_t *disk, uint64_t sector,
                       uint8_t *out, uint32_t sectors)
{
    return disk->run(disk->context, s->origin_sectors + sector, out, NULL, sectors);
}

static bool write_store(const snapshot_store_t *s, const snapshot_disk_t *disk, uint64_t sector,
                        const uint8_t *data, uint32_t sectors)
{
    return disk->run(disk->context, s->origin_sectors + sector, NULL, data, sectors);
}

static uint32_t slot_of(const snapshot_store_t *s, uint32_t old_chunk)
{
    uint32_t at = (old_chunk * 0x9E3779B1u) & (s->capacity - 1u);
    while (s->table[at].new_chunk != 0u && s->table[at].old_chunk != old_chunk) {
        at = (at + 1u) & (s->capacity - 1u);
    }
    return at;
}

static uint32_t find(const snapshot_store_t *s, uint32_t old_chunk)
{
    return s->capacity != 0u ? s->table[slot_of(s, old_chunk)].new_chunk : 0u;
}

static bool make_room(snapshot_store_t *s, uint32_t more)
{
    uint32_t capacity = s->capacity != 0u ? s->capacity : TABLE_START;
    while (capacity / 4u * 3u < s->used + more) {
        if (capacity > UINT32_MAX / 2u) {
            return false;
        }
        capacity *= 2u;
    }
    if (capacity == s->capacity) {
        return true;
    }
    exception_t *table = calloc(capacity, sizeof(*table));
    if (table == NULL) {
        return false;
    }
    exception_t *old = s->table;
    const uint32_t count = s->capacity;
    s->table = table;
    s->capacity = capacity;
    for (uint32_t i = 0u; i < count; ++i) {
        if (old[i].new_chunk != 0u) {
            table[slot_of(s, old[i].old_chunk)] = old[i];
        }
    }
    free(old);
    return true;
}

static void insert(snapshot_store_t *s, uint32_t old_chunk, uint32_t new_chunk)
{
    exception_t *entry = &s->table[slot_of(s, old_chunk)];
    s->used += entry->new_chunk == 0u ? 1u : 0u;
    *entry = (exception_t){ old_chunk, new_chunk };
}

static uint64_t area_chunk(const snapshot_store_t *s, uint32_t area)
{
    return 1u + (uint64_t)area * (s->per_area + 1u);
}

static bool is_area(const snapshot_store_t *s, uint64_t chunk)
{
    return (chunk - 1u) % (s->per_area + 1u) == 0u;
}

static bool set_chunk(snapshot_store_t *s, uint32_t chunk)
{
    if (chunk < CHUNK_MIN || chunk > CHUNK_MAX || (chunk & (chunk - 1u)) != 0u) {
        return false;
    }
    const uint64_t chunks = s->store_sectors / chunk;
    if (chunks <= FIRST_FREE || chunks > UINT32_MAX || s->origin_sectors / chunk >= UINT32_MAX) {
        return false;
    }
    s->chunk = chunk;
    s->per_area = chunk * ENTRIES_IN_SECTOR;
    s->chunks = (uint32_t)chunks;
    s->copy_chunks = chunk < COPY_SECTORS ? COPY_SECTORS / chunk : 1u;
    free(s->copy);
    s->copy = malloc((size_t)s->copy_chunks * chunk * SECTOR);
    return s->copy != NULL;
}

static bool write_header(const snapshot_store_t *s, const snapshot_disk_t *disk, bool valid)
{
    uint8_t header[SECTOR] = { 0 };
    store32(header, MAGIC);
    store32(header + 4, valid ? 1u : 0u);
    store32(header + 8, VERSION);
    store32(header + 12, s->chunk);
    return write_store(s, disk, 0u, header, 1u);
}

static bool wipe_area(const snapshot_store_t *s, const snapshot_disk_t *disk, uint32_t area)
{
    static const uint8_t zeros[READ_SECTORS * SECTOR];
    const uint64_t first = area_chunk(s, area) * s->chunk;
    for (uint32_t done = 0u; done < s->chunk; done += READ_SECTORS) {
        if (!write_store(s, disk, first + done, zeros, READ_SECTORS)) {
            return false;
        }
    }
    return true;
}

static void start_empty(snapshot_store_t *s)
{
    free(s->table);
    s->table = NULL;
    s->capacity = 0u;
    s->used = 0u;
    s->next_free = FIRST_FREE;
    s->area = 0u;
    s->committed = 0u;
    s->tail_dirty = false;
    memset(s->tail, 0, sizeof(s->tail));
}

bool snapshot_store_format(snapshot_store_t *s, const snapshot_disk_t *disk)
{
    start_empty(s);
    if (!set_chunk(s, s->chunk) || !wipe_area(s, disk, 0u) || !write_header(s, disk, true)) {
        return false;
    }
    s->state = STATE_GOOD;
    return true;
}

static bool take_entry(snapshot_store_t *s, const uint8_t *entry, bool *last)
{
    const uint64_t old_chunk = load64(entry);
    const uint64_t new_chunk = load64(entry + 8);
    *last = new_chunk == 0u;
    if (*last) {
        return true;
    }
    if (new_chunk >= s->chunks || new_chunk < FIRST_FREE || is_area(s, new_chunk) ||
        old_chunk >= UINT32_MAX || old_chunk * s->chunk >= s->origin_sectors ||
        !make_room(s, 1u)) {
        return false;
    }
    insert(s, (uint32_t)old_chunk, (uint32_t)new_chunk);
    s->next_free = new_chunk >= s->next_free ? (uint32_t)new_chunk + 1u : s->next_free;
    return true;
}

static bool read_areas(snapshot_store_t *s, const snapshot_disk_t *disk)
{
    uint8_t *sectors = s->copy;
    for (s->area = 0u; area_chunk(s, s->area) < s->chunks; ++s->area) {
        const uint64_t first = area_chunk(s, s->area) * s->chunk;
        for (s->committed = 0u; s->committed < s->per_area; ++s->committed) {
            const uint32_t inside = s->committed % (READ_SECTORS * ENTRIES_IN_SECTOR);
            const uint32_t sector = s->committed / ENTRIES_IN_SECTOR;
            bool last = false;
            if (inside == 0u && !read_store(s, disk, first + sector, sectors, READ_SECTORS)) {
                return false;
            }
            if (!take_entry(s, sectors + (size_t)inside * ENTRY_BYTES, &last)) {
                return false;
            }
            if (last) {
                memcpy(s->tail, sectors + (size_t)(sector % READ_SECTORS) * SECTOR, SECTOR);
                s->next_free += is_area(s, s->next_free) ? 1u : 0u;
                return true;
            }
        }
    }
    return false;
}

static bool load(snapshot_store_t *s, const snapshot_disk_t *disk)
{
    uint8_t header[SECTOR];
    if (s->state != STATE_UNREAD) {
        return true;
    }
    if (s->store_sectors < CHUNK_MIN || !read_store(s, disk, 0u, header, 1u)) {
        return false;
    }
    if (load32(header) == 0u) {
        return snapshot_store_format(s, disk);
    }
    if (load32(header) != MAGIC || load32(header + 8) != VERSION ||
        !set_chunk(s, load32(header + 12))) {
        return false;
    }
    if (load32(header + 4) == 0u) {
        s->state = STATE_SPOILED;
        return true;
    }
    start_empty(s);
    if (!read_areas(s, disk)) {
        return false;
    }
    s->state = STATE_GOOD;
    return true;
}

static bool write_tail(snapshot_store_t *s, const snapshot_disk_t *disk)
{
    const uint64_t sector = area_chunk(s, s->area) * s->chunk + s->committed / ENTRIES_IN_SECTOR;
    if (!s->tail_dirty) {
        return true;
    }
    s->tail_dirty = false;
    return write_store(s, disk, sector, s->tail, 1u);
}

static bool commit(snapshot_store_t *s, const snapshot_disk_t *disk, uint32_t old_chunk,
                   uint32_t new_chunk)
{
    uint8_t *entry = s->tail + (size_t)(s->committed % ENTRIES_IN_SECTOR) * ENTRY_BYTES;
    store32(entry, old_chunk);
    store32(entry + 4, 0u);
    store32(entry + 8, new_chunk);
    store32(entry + 12, 0u);
    s->tail_dirty = true;
    const uint32_t next = s->committed + 1u;
    if (next == s->per_area && !wipe_area(s, disk, s->area + 1u)) {
        return false;
    }
    if (next % ENTRIES_IN_SECTOR == 0u) {
        if (!write_tail(s, disk)) {
            return false;
        }
        memset(s->tail, 0, sizeof(s->tail));
    }
    s->committed = next % s->per_area;
    s->area += next / s->per_area;
    return true;
}

static uint32_t free_run(const snapshot_store_t *s, uint32_t wanted)
{
    const uint32_t stride = s->per_area + 1u;
    uint32_t run = stride - (s->next_free - 1u) % stride;
    const uint32_t left = s->next_free < s->chunks ? s->chunks - s->next_free : 0u;
    const uint32_t entries = s->per_area - s->committed;
    if (entries <= wanted && area_chunk(s, s->area + 1u) >= s->chunks) {
        run = run < entries - 1u ? run : entries - 1u;
    }
    run = run < left ? run : left;
    run = run < s->copy_chunks ? run : s->copy_chunks;
    return run < wanted ? run : wanted;
}

static bool copy_old(snapshot_store_t *s, const snapshot_disk_t *disk, uint32_t old_chunk,
                     uint32_t run)
{
    const uint64_t first = (uint64_t)old_chunk * s->chunk;
    const uint64_t wanted = (uint64_t)run * s->chunk;
    const uint64_t left = s->origin_sectors - first;
    if (left < wanted) {
        memset(s->copy, 0, (size_t)wanted * SECTOR);
    }
    return disk->run(disk->context, first, s->copy, NULL,
                     (uint32_t)(left < wanted ? left : wanted)) &&
           write_store(s, disk, (uint64_t)s->next_free * s->chunk, s->copy, (uint32_t)wanted);
}

typedef enum { KEEP_OK, KEEP_FULL, KEEP_BROKEN } keep_t;

static keep_t keep_chunks(snapshot_store_t *s, const snapshot_disk_t *disk, uint32_t first,
                          uint32_t last)
{
    for (uint32_t at = first; at <= last;) {
        uint32_t missing = 0u;
        while (missing <= last - at && find(s, at + missing) == 0u) {
            ++missing;
        }
        if (missing == 0u) {
            ++at;
            continue;
        }
        const uint32_t run = free_run(s, missing);
        if (run == 0u) {
            return write_tail(s, disk) ? KEEP_FULL : KEEP_BROKEN;
        }
        if (!make_room(s, run) || !copy_old(s, disk, at, run)) {
            return KEEP_BROKEN;
        }
        for (uint32_t i = 0u; i < run; ++i) {
            if (!commit(s, disk, at + i, s->next_free)) {
                return KEEP_BROKEN;
            }
            insert(s, at + i, s->next_free);
            ++s->next_free;
        }
        s->next_free += is_area(s, s->next_free) ? 1u : 0u;
        at += run;
    }
    return write_tail(s, disk) ? KEEP_OK : KEEP_BROKEN;
}

bool snapshot_store_keep(snapshot_store_t *s, const snapshot_disk_t *disk, uint64_t sector,
                         uint32_t sectors)
{
    if (!load(s, disk)) {
        return false;
    }
    if (s->state == STATE_SPOILED || sectors == 0u) {
        return true;
    }
    if (keep_chunks(s, disk, (uint32_t)(sector / s->chunk),
                    (uint32_t)((sector + sectors - 1u) / s->chunk)) == KEEP_OK) {
        return true;
    }
    if (!write_header(s, disk, false)) {
        return false;
    }
    s->state = STATE_SPOILED;
    return true;
}

bool snapshot_store_io(snapshot_store_t *s, const snapshot_disk_t *disk, uint64_t sector,
                       uint8_t *read_buffer, const uint8_t *write_buffer, uint32_t sectors)
{
    if (sector >= s->origin_sectors || sectors > s->origin_sectors - sector || !load(s, disk) ||
        s->state != STATE_GOOD) {
        return false;
    }
    if (write_buffer != NULL && sectors != 0u &&
        keep_chunks(s, disk, (uint32_t)(sector / s->chunk),
                    (uint32_t)((sector + sectors - 1u) / s->chunk)) != KEEP_OK) {
        return false;
    }
    for (uint32_t done = 0u; done < sectors;) {
        const uint64_t at = sector + done;
        const uint32_t inside = (uint32_t)(at % s->chunk);
        const uint32_t moved = find(s, (uint32_t)(at / s->chunk));
        uint32_t run = s->chunk - inside;
        while (run < sectors - done) {
            const uint32_t next = find(s, (uint32_t)((at + run) / s->chunk));
            if (moved == 0u ? next != 0u : next != moved + (run + inside) / s->chunk) {
                break;
            }
            run += s->chunk;
        }
        run = run < sectors - done ? run : sectors - done;
        const uint64_t place = moved == 0u
                                   ? at : s->origin_sectors + (uint64_t)moved * s->chunk + inside;
        const size_t skip = (size_t)done * SECTOR;
        if (!disk->run(disk->context, place, read_buffer != NULL ? read_buffer + skip : NULL,
                       write_buffer != NULL ? write_buffer + skip : NULL, run)) {
            return false;
        }
        done += run;
    }
    return true;
}

bool snapshot_store_usage(snapshot_store_t *s, const snapshot_disk_t *disk, snapshot_usage_t *out)
{
    if (!load(s, disk)) {
        return false;
    }
    out->spoiled = s->state == STATE_SPOILED;
    out->store_sectors = s->store_sectors;
    out->used_sectors = out->spoiled ? s->store_sectors : (uint64_t)s->next_free * s->chunk;
    return true;
}

bool snapshot_store_next(const snapshot_store_t *s, uint32_t *cursor, uint64_t *sector,
                         uint32_t *sectors)
{
    while (s->state == STATE_GOOD && *cursor < s->capacity) {
        const exception_t *entry = &s->table[(*cursor)++];
        if (entry->new_chunk != 0u) {
            const uint64_t first = (uint64_t)entry->old_chunk * s->chunk;
            const uint64_t left = s->origin_sectors - first;
            *sector = first;
            *sectors = left < s->chunk ? (uint32_t)left : s->chunk;
            return true;
        }
    }
    return false;
}

snapshot_store_t *snapshot_store_new(uint64_t origin_sectors, uint64_t store_sectors,
                                     uint32_t chunk)
{
    snapshot_store_t *s = calloc(1u, sizeof(*s));
    if (s != NULL) {
        s->origin_sectors = origin_sectors;
        s->store_sectors = store_sectors;
        s->chunk = chunk;
    }
    return s;
}

void snapshot_store_free(snapshot_store_t *s)
{
    if (s != NULL) {
        free(s->table);
        free(s->copy);
        free(s);
    }
}
