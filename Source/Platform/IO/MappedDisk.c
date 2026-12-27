#include "Platform/IO/MappedDisk.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Interfaces/HAL_CPU.h"

#define SECTOR_BYTES   512u
#define BOUNCE_SECTORS 32u

struct mapped_snapshot {
    char origin[MAPPED_KEY_BYTES];
    uint64_t origin_sectors;
    uint64_t store_sectors;
    bool keeps;
    uint32_t busy;
    snapshot_store_t *store;
};

typedef struct {
    uint32_t slot;
    mapped_io_t io;
} snapshot_place_t;

typedef struct {
    mapped_plan_t plan;
    uint32_t readers;
    bool used;
} slot_t;

static slot_t g_slots[MAPPED_DISKS_MAX];
static uint32_t g_slot_count;
static spinlock_t g_lock;

static bool plan_is_sound(const mapped_plan_t *plan)
{
    uint64_t at = 0u;
    if (plan->pieces == NULL || plan->piece_count == 0u) {
        return false;
    }
    for (uint32_t i = 0u; i < plan->piece_count; ++i) {
        const mapped_piece_t *piece = &plan->pieces[i];
        if (piece->start != at || piece->count == 0u || piece->count > UINT64_MAX - at ||
            piece->legs > MAPPED_LEGS_MAX ||
            (piece->legs > 1u && piece->chunk == 0u)) {
            return false;
        }
        at += piece->count;
    }
    return at == plan->sectors;
}

static bool same_snapshot(const mapped_snapshot_t *a, const mapped_snapshot_t *b)
{
    return a == NULL || b == NULL
               ? a == b
               : strcmp(a->origin, b->origin) == 0 && a->keeps == b->keeps &&
                     a->origin_sectors == b->origin_sectors && a->store_sectors == b->store_sectors;
}

static bool same_plan(const mapped_plan_t *a, const mapped_plan_t *b)
{
    if (a->sectors != b->sectors || a->piece_count != b->piece_count ||
        a->writable != b->writable || strcmp(a->name, b->name) != 0 ||
        !same_snapshot(a->snapshot, b->snapshot)) {
        return false;
    }
    for (uint32_t i = 0u; i < a->piece_count; ++i) {
        const mapped_piece_t *x = &a->pieces[i];
        const mapped_piece_t *y = &b->pieces[i];
        if (x->start != y->start || x->count != y->count || x->chunk != y->chunk ||
            x->legs != y->legs) {
            return false;
        }
        for (uint32_t leg = 0u; leg < x->legs; ++leg) {
            if (x->leg[leg].disk != y->leg[leg].disk || x->leg[leg].first != y->leg[leg].first) {
                return false;
            }
        }
    }
    return true;
}

int32_t mapped_disk_find(const char *key)
{
    for (uint32_t i = 0u; i < g_slot_count; ++i) {
        if (g_slots[i].used && strcmp(g_slots[i].plan.key, key) == 0) {
            return (int32_t)i;
        }
    }
    return -1;
}

static int32_t free_slot(void)
{
    for (uint32_t i = 0u; i < MAPPED_DISKS_MAX; ++i) {
        if (!g_slots[i].used) {
            return (int32_t)i;
        }
    }
    return -1;
}

void mapped_cipher_drop(mapped_cipher_t *cipher)
{
    volatile uint8_t *bytes = (volatile uint8_t *)cipher;
    for (size_t i = 0u; cipher != NULL && i < sizeof(*cipher); ++i) {
        bytes[i] = 0u;
    }
    free(cipher);
}

mapped_snapshot_t *mapped_snapshot_new(const char *origin, uint64_t origin_sectors,
                                       uint64_t store_sectors, uint32_t chunk, bool keeps)
{
    mapped_snapshot_t *snapshot = calloc(1u, sizeof(*snapshot));
    if (snapshot == NULL || strlen(origin) >= sizeof(snapshot->origin)) {
        free(snapshot);
        return NULL;
    }
    memcpy(snapshot->origin, origin, strlen(origin) + 1u);
    snapshot->origin_sectors = origin_sectors;
    snapshot->store_sectors = store_sectors;
    snapshot->keeps = keeps;
    snapshot->store = snapshot_store_new(origin_sectors, store_sectors, chunk);
    if (snapshot->store == NULL) {
        free(snapshot);
        return NULL;
    }
    return snapshot;
}

void mapped_snapshot_drop(mapped_snapshot_t *snapshot)
{
    if (snapshot != NULL) {
        snapshot_store_free(snapshot->store);
        free(snapshot);
    }
}

static void pause_spinning(void)
{
    smp_tlb_poll();
    hal_cpu_pause();
}

static mapped_cipher_t *take_cipher(uint32_t slot)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    mapped_cipher_t *cipher = slot < g_slot_count && g_slots[slot].used
                                  ? g_slots[slot].plan.cipher : NULL;
    g_slots[slot].readers += cipher != NULL ? 1u : 0u;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return cipher;
}

static void give_back(uint32_t slot)
{
    __atomic_sub_fetch(&g_slots[slot].readers, 1u, __ATOMIC_ACQ_REL);
}

static mapped_snapshot_t *take_snapshot(uint32_t slot, const char *origin)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    mapped_snapshot_t *snapshot = slot < g_slot_count && g_slots[slot].used
                                      ? g_slots[slot].plan.snapshot : NULL;
    if (snapshot != NULL && origin != NULL && strcmp(snapshot->origin, origin) != 0) {
        snapshot = NULL;
    }
    g_slots[slot].readers += snapshot != NULL ? 1u : 0u;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    while (snapshot != NULL &&
           __atomic_exchange_n(&snapshot->busy, 1u, __ATOMIC_ACQUIRE) != 0u) {
        pause_spinning();
    }
    return snapshot;
}

static void give_snapshot(uint32_t slot, mapped_snapshot_t *snapshot)
{
    __atomic_store_n(&snapshot->busy, 0u, __ATOMIC_RELEASE);
    give_back(slot);
}

static void replace(uint32_t slot, const mapped_plan_t *plan)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    mapped_cipher_t *cipher = g_slots[slot].used ? g_slots[slot].plan.cipher : NULL;
    mapped_piece_t *old = g_slots[slot].used ? g_slots[slot].plan.pieces : NULL;
    mapped_snapshot_t *snapshot = g_slots[slot].used ? g_slots[slot].plan.snapshot : NULL;
    g_slots[slot].used = plan != NULL;
    if (plan != NULL) {
        g_slots[slot].plan = *plan;
        if (slot >= g_slot_count) {
            __atomic_store_n(&g_slot_count, slot + 1u, __ATOMIC_RELEASE);
        }
    }
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    while ((cipher != NULL || snapshot != NULL) &&
           __atomic_load_n(&g_slots[slot].readers, __ATOMIC_ACQUIRE) != 0u) {
        pause_spinning();
    }
    mapped_cipher_drop(cipher);
    mapped_snapshot_drop(snapshot);
    free(old);
}

int32_t mapped_disk_put(const mapped_plan_t *plan, bool may_change)
{
    int32_t slot = mapped_disk_find(plan->key);
    if (!plan_is_sound(plan)) {
        return -1;
    }
    if (slot >= 0 && (!may_change || same_plan(&g_slots[slot].plan, plan))) {
        free(plan->pieces);
        mapped_snapshot_drop(plan->snapshot);
        return slot;
    }
    slot = slot >= 0 ? slot : free_slot();
    if (slot >= 0) {
        replace((uint32_t)slot, plan);
    }
    return slot;
}

void mapped_disk_drop(uint32_t slot)
{
    if (slot < g_slot_count) {
        replace(slot, NULL);
    }
}

uint32_t mapped_disk_encrypted(void)
{
    uint32_t slots = 0u;
    for (uint32_t i = 0u; i < g_slot_count; ++i) {
        slots |= g_slots[i].used && g_slots[i].plan.cipher != NULL ? 1u << i : 0u;
    }
    return slots;
}

uint32_t mapped_disk_slots(void)
{
    return __atomic_load_n(&g_slot_count, __ATOMIC_ACQUIRE);
}

static void copy_text(char *out, size_t cap, const char *text)
{
    size_t length = strlen(text);
    length = length < cap ? length : cap - 1u;
    memcpy(out, text, length);
    out[length] = '\0';
}

bool mapped_disk_get_name(uint32_t slot, char out[MAPPED_NAME_BYTES])
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    const bool used = slot < g_slot_count && g_slots[slot].used;
    if (used) {
        memcpy(out, g_slots[slot].plan.name, MAPPED_NAME_BYTES);
    }
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return used;
}

bool mapped_disk_get_key(uint32_t slot, char out[MAPPED_KEY_BYTES])
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    const bool used = slot < g_slot_count && g_slots[slot].used;
    if (used) {
        memcpy(out, g_slots[slot].plan.key, MAPPED_KEY_BYTES);
    }
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return used;
}

bool mapped_disk_is_snapshot(uint32_t slot)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    const bool snapshot = slot < g_slot_count && g_slots[slot].used &&
                          g_slots[slot].plan.snapshot != NULL;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return snapshot;
}

bool mapped_disk_get_info(uint32_t slot, io_disk_info_t *out_info)
{
    memset(out_info, 0, sizeof(*out_info));
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    const bool used = slot < g_slot_count && g_slots[slot].used;
    if (used) {
        const mapped_plan_t *plan = &g_slots[slot].plan;
        copy_text(out_info->disk_name, sizeof(out_info->disk_name), plan->name);
        copy_text(out_info->model, sizeof(out_info->model), plan->model);
        out_info->protocol = IO_PROTOCOL_TYPE_NONE;
        out_info->total_bytes =
            (plan->snapshot != NULL ? plan->snapshot->origin_sectors : plan->sectors) * SECTOR_BYTES;
        out_info->sector_size =
            SECTOR_BYTES * (plan->cipher != NULL ? plan->cipher->unit_sectors : 1u);
        out_info->flags = plan->writable ? IO_DISK_FLAG_WRITABLE : 0u;
    }
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return used;
}

static bool find_piece(uint32_t slot, uint64_t lba, mapped_piece_t *out)
{
    bool found = false;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    if (slot < g_slot_count && g_slots[slot].used && lba < g_slots[slot].plan.sectors) {
        const mapped_plan_t *plan = &g_slots[slot].plan;
        uint32_t low = 0u;
        uint32_t high = plan->piece_count;
        while (high - low > 1u) {
            const uint32_t middle = low + (high - low) / 2u;
            if (plan->pieces[middle].start <= lba) {
                low = middle;
            } else {
                high = middle;
            }
        }
        *out = plan->pieces[low];
        found = true;
    }
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return found;
}

static bool plain_io(uint32_t slot, uint64_t lba, uint8_t *read_buffer,
                    const uint8_t *write_buffer, uint32_t sectors, mapped_io_t io)
{
    mapped_piece_t piece;
    for (uint32_t done = 0u; done < sectors;) {
        if (!find_piece(slot, lba + done, &piece)) {
            return false;
        }
        const uint64_t at = lba + done - piece.start;
        uint64_t run = piece.count - at;
        if (piece.legs == 0u) {
            run = run < sectors - done ? run : sectors - done;
            if (read_buffer == NULL) {
                return false;
            }
            memset(read_buffer + (size_t)done * SECTOR_BYTES, 0, (size_t)run * SECTOR_BYTES);
            done += (uint32_t)run;
            continue;
        }
        uint64_t inside = at;
        const mapped_leg_t *leg = &piece.leg[0];
        if (piece.legs > 1u) {
            const uint64_t chunk = at / piece.chunk;
            const uint64_t offset = at % piece.chunk;
            leg = &piece.leg[chunk % piece.legs];
            inside = chunk / piece.legs * piece.chunk + offset;
            run = run < piece.chunk - offset ? run : piece.chunk - offset;
        }
        run = run < sectors - done ? run : sectors - done;
        const size_t skip = (size_t)done * SECTOR_BYTES;
        if (!io(leg->disk, leg->first + inside, read_buffer != NULL ? read_buffer + skip : NULL,
                write_buffer != NULL ? write_buffer + skip : NULL, (uint32_t)run)) {
            return false;
        }
        done += (uint32_t)run;
    }
    return true;
}

static void crypt_units(const mapped_cipher_t *cipher, uint64_t place, uint8_t *data,
                        uint32_t sectors, bool encrypt)
{
    const uint32_t bytes = cipher->unit_sectors * SECTOR_BYTES;
    const uint32_t step = cipher->by_place ? cipher->unit_sectors : 1u;
    for (uint32_t done = 0u; done < sectors; done += cipher->unit_sectors) {
        disk_cipher_run(&cipher->key, (place + done) / step, data + (size_t)done * SECTOR_BYTES,
                        bytes, encrypt);
    }
}

static bool crypt_part(uint32_t slot, const mapped_cipher_t *cipher, uint64_t lba, uint64_t shift,
                       uint8_t *read_buffer, const uint8_t *write_buffer, uint32_t sectors,
                       uint8_t *bounce, mapped_io_t io)
{
    const uint32_t unit = cipher->unit_sectors;
    const uint32_t before = (uint32_t)(lba % unit);
    const uint64_t first = lba - before;
    const uint32_t whole = (before + sectors + unit - 1u) / unit * unit;
    uint8_t *inside = bounce + (size_t)before * SECTOR_BYTES;
    const size_t bytes = (size_t)sectors * SECTOR_BYTES;
    if (read_buffer != NULL || whole != sectors) {
        if (!plain_io(slot, first, bounce, NULL, whole, io)) {
            return false;
        }
        crypt_units(cipher, first + shift, bounce, whole, false);
    }
    if (read_buffer != NULL) {
        memcpy(read_buffer, inside, bytes);
        return true;
    }
    memcpy(inside, write_buffer, bytes);
    crypt_units(cipher, first + shift, bounce, whole, true);
    return plain_io(slot, first, NULL, bounce, whole, io);
}

static bool crypt_io(uint32_t slot, mapped_cipher_t *cipher, uint64_t lba, uint64_t shift,
                     uint8_t *read_buffer, const uint8_t *write_buffer, uint32_t sectors,
                     mapped_io_t io)
{
    const uint32_t unit = cipher->unit_sectors;
    if (read_buffer != NULL && lba % unit == 0u && sectors % unit == 0u) {
        if (!plain_io(slot, lba, read_buffer, NULL, sectors, io)) {
            return false;
        }
        crypt_units(cipher, lba + shift, read_buffer, sectors, false);
        return true;
    }
    uint8_t *bounce = malloc(BOUNCE_SECTORS * SECTOR_BYTES);
    const bool alone = write_buffer != NULL && unit != 1u;
    bool ok = bounce != NULL;
    while (alone && __atomic_exchange_n(&cipher->writing, 1u, __ATOMIC_ACQUIRE) != 0u) {
        pause_spinning();
    }
    for (uint32_t done = 0u; done < sectors && ok;) {
        const uint32_t room = BOUNCE_SECTORS - (uint32_t)((lba + done) % unit);
        const uint32_t part = sectors - done < room ? sectors - done : room;
        const size_t skip = (size_t)done * SECTOR_BYTES;
        ok = crypt_part(slot, cipher, lba + done, shift,
                        read_buffer != NULL ? read_buffer + skip : NULL,
                        write_buffer != NULL ? write_buffer + skip : NULL, part, bounce, io);
        done += part;
    }
    if (alone) {
        __atomic_store_n(&cipher->writing, 0u, __ATOMIC_RELEASE);
    }
    free(bounce);
    return ok;
}

static bool crypt_pieces(uint32_t slot, mapped_cipher_t *cipher, uint64_t lba,
                         uint8_t *read_buffer, const uint8_t *write_buffer, uint32_t sectors,
                         mapped_io_t io)
{
    mapped_piece_t piece;
    bool ok = true;
    for (uint32_t done = 0u; done < sectors && ok;) {
        if (!find_piece(slot, lba + done, &piece)) {
            return false;
        }
        const uint64_t room = piece.start + piece.count - (lba + done);
        const uint32_t run = room < sectors - done ? (uint32_t)room : sectors - done;
        const size_t skip = (size_t)done * SECTOR_BYTES;
        uint8_t *to = read_buffer != NULL ? read_buffer + skip : NULL;
        const uint8_t *from = write_buffer != NULL ? write_buffer + skip : NULL;
        ok = piece.legs == 0u
                 ? plain_io(slot, lba + done, to, from, run, io)
                 : crypt_io(slot, cipher, lba + done,
                            piece.leg[0].first - cipher->place_zero - piece.start, to, from, run, io);
        done += run;
    }
    return ok;
}

static bool snapshot_run(void *context, uint64_t sector, uint8_t *read_buffer,
                         const uint8_t *write_buffer, uint32_t sectors)
{
    const snapshot_place_t *place = (const snapshot_place_t *)context;
    return plain_io(place->slot, sector, read_buffer, write_buffer, sectors, place->io);
}

static bool keep_for_snapshots(uint32_t origin, uint64_t lba, uint32_t sectors, mapped_io_t io)
{
    char key[MAPPED_KEY_BYTES];
    bool ok = mapped_disk_get_key(origin, key);
    for (uint32_t slot = 0u; slot < mapped_disk_slots() && ok; ++slot) {
        mapped_snapshot_t *snapshot = take_snapshot(slot, key);
        if (snapshot != NULL) {
            snapshot_place_t place = { slot, io };
            const snapshot_disk_t disk = { snapshot_run, &place };
            ok = snapshot_store_keep(snapshot->store, &disk, lba, sectors);
            give_snapshot(slot, snapshot);
        }
    }
    return ok;
}

static bool is_writable(uint32_t slot)
{
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    const bool writable = slot < g_slot_count && g_slots[slot].used && g_slots[slot].plan.writable;
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return writable;
}

bool mapped_snapshot_keeps(const char *key)
{
    const int32_t slot = mapped_disk_find(key);
    return slot >= 0 && g_slots[slot].plan.snapshot != NULL && g_slots[slot].plan.snapshot->keeps;
}

int32_t mapped_snapshot_origin(uint32_t slot)
{
    mapped_snapshot_t *snapshot = slot < MAPPED_DISKS_MAX ? take_snapshot(slot, NULL) : NULL;
    if (snapshot == NULL) {
        return -1;
    }
    const int32_t origin = mapped_disk_find(snapshot->origin);
    give_snapshot(slot, snapshot);
    return origin;
}

bool mapped_snapshot_usage(uint32_t slot, snapshot_usage_t *out, mapped_io_t io)
{
    snapshot_place_t place = { slot, io };
    const snapshot_disk_t disk = { snapshot_run, &place };
    mapped_snapshot_t *snapshot = slot < MAPPED_DISKS_MAX ? take_snapshot(slot, NULL) : NULL;
    const bool ok = snapshot != NULL && snapshot_store_usage(snapshot->store, &disk, out);
    if (snapshot != NULL) {
        give_snapshot(slot, snapshot);
    }
    return ok;
}

bool mapped_snapshot_restore(uint32_t slot, mapped_io_t io)
{
    snapshot_usage_t usage;
    const int32_t origin = mapped_snapshot_origin(slot);
    if (origin < 0 || !mapped_snapshot_usage(slot, &usage, io) || usage.spoiled) {
        return false;
    }
    const mapped_snapshot_t *snapshot = g_slots[slot].plan.snapshot;
    uint8_t *data = malloc(BOUNCE_SECTORS * SECTOR_BYTES);
    uint32_t cursor = 0u;
    uint64_t sector;
    uint32_t sectors;
    bool ok = data != NULL;
    while (ok && snapshot_store_next(snapshot->store, &cursor, &sector, &sectors)) {
        for (uint32_t done = 0u; ok && done < sectors;) {
            const uint32_t run = sectors - done < BOUNCE_SECTORS ? sectors - done : BOUNCE_SECTORS;
            ok = mapped_disk_io(slot, sector + done, data, NULL, run, io) &&
                 mapped_disk_io((uint32_t)origin, sector + done, NULL, data, run, io);
            done += run;
        }
    }
    free(data);
    return ok;
}

bool mapped_disk_io(uint32_t slot, uint64_t lba, uint8_t *read_buffer,
                    const uint8_t *write_buffer, uint32_t sectors, mapped_io_t io)
{
    if (slot >= MAPPED_DISKS_MAX || (write_buffer != NULL && !is_writable(slot))) {
        return false;
    }
    mapped_snapshot_t *snapshot = take_snapshot(slot, NULL);
    if (snapshot != NULL) {
        snapshot_place_t place = { slot, io };
        const snapshot_disk_t disk = { snapshot_run, &place };
        const bool done = snapshot_store_io(snapshot->store, &disk, lba, read_buffer, write_buffer,
                                            sectors);
        give_snapshot(slot, snapshot);
        return done;
    }
    if (write_buffer != NULL && !keep_for_snapshots(slot, lba, sectors, io)) {
        return false;
    }
    mapped_cipher_t *cipher = take_cipher(slot);
    if (cipher == NULL) {
        return plain_io(slot, lba, read_buffer, write_buffer, sectors, io);
    }
    const bool ok = cipher->by_place
                        ? crypt_pieces(slot, cipher, lba, read_buffer, write_buffer, sectors, io)
                        : crypt_io(slot, cipher, lba, 0u, read_buffer, write_buffer, sectors, io);
    give_back(slot);
    return ok;
}

bool mapped_disk_touches(uint32_t slot, uint32_t disk, uint64_t first, uint64_t count)
{
    bool touches = false;
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_lock);
    const mapped_plan_t *plan = &g_slots[slot].plan;
    const uint32_t pieces = slot < g_slot_count && g_slots[slot].used ? plan->piece_count : 0u;
    for (uint32_t i = 0u; i < pieces && !touches; ++i) {
        const mapped_piece_t *piece = &plan->pieces[i];
        const uint64_t span = piece->legs <= 1u ? piece->count
                                                : piece->count / piece->legs + piece->chunk;
        for (uint32_t leg = 0u; leg < piece->legs && !touches; ++leg) {
            touches = piece->leg[leg].disk == disk && piece->leg[leg].first < first + count &&
                      first < piece->leg[leg].first + span;
        }
    }
    spinlock_unlock(&g_lock);
    irq_restore(flags);
    return touches;
}
