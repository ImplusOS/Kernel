#include "Core/VFS/Volume.h"

#include <stdlib.h>
#include <string.h>

#include "Core/VFS/BlockFS.h"
#include "Core/VFS/MountTable.h"
#include "Core/VFS/SystemRoot.h"
#include "Core/VFS/VFS.h"
#include "Core/VFS/VolumeForeign.h"
#include "Core/VFS/VolumeMembers.h"
#include "Debug/Serial/Serial.h"
#include "Drivers/Module/FS_VFS_Bridge.h"
#include "Interfaces/HAL_CPU.h"
#include "Platform/IO/IO.h"
#include "Platform/IO/MappedDisk.h"

#define VOLUME_MAX          64u
#define VOLUME_SECTOR       512u
#define VOLUME_LOGICAL_MAX  128u
#define VOLUME_GPT_ENTRIES  1024u
#define VOLUME_GPT_ENTRY_MAX 4096u
#define VOLUME_NAME_TRIES   100u
#define VOLUME_LAYERS_MAX   3u

typedef struct {
    volume_info_t          info;
    const fs_volume_ops_t *ops;
    bool                   seen;
    bool                   keep_unmounted;
    bool                   rewritten;
    bool                   restoring;
} volume_entry_t;

typedef struct {
    uint32_t disk;
    uint32_t scale;
    uint64_t sectors;
    bool     writable;
    bool     boot;
} volume_disk_t;

typedef enum {
    VOLUME_SCAN_OFF,
    VOLUME_SCAN_DUE,
    VOLUME_SCAN_DONE,
} volume_scan_state_t;

static volume_entry_t g_volumes[VOLUME_MAX];
static uint32_t       g_volume_count;
static uint32_t       g_volume_next_id = 1u;
static uint32_t       g_volume_lock;
static uint32_t       g_volume_scan_state = VOLUME_SCAN_OFF;

static const uint8_t g_efi_partition_type[16] = {
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
};

static void volume_lock(void)
{
    while (__atomic_exchange_n(&g_volume_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        while (__atomic_load_n(&g_volume_lock, __ATOMIC_RELAXED) != 0u) {
            smp_tlb_poll();
            hal_cpu_pause();
        }
    }
}

static void volume_unlock(void)
{
    __atomic_store_n(&g_volume_lock, 0u, __ATOMIC_RELEASE);
}

static uint32_t load_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static uint64_t load_u64(const uint8_t *p)
{
    return (uint64_t)load_u32(p) | (uint64_t)load_u32(p + 4) << 32;
}

static void append_text(char *out, size_t cap, const char *text)
{
    size_t pos = strlen(out);
    while (*text != '\0' && pos + 1u < cap) {
        out[pos++] = *text++;
    }
    out[pos] = '\0';
}

static void append_number(char *out, size_t cap, uint32_t value)
{
    char digits[11];
    size_t i = sizeof(digits) - 1u;
    digits[i] = '\0';
    do {
        digits[--i] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    append_text(out, cap, digits + i);
}

static bool volume_name_taken(const volume_entry_t *self, const char *name)
{
    for (uint32_t i = 0; i < g_volume_count; ++i) {
        if (&g_volumes[i] != self && strcmp(g_volumes[i].info.name, name) == 0) {
            return true;
        }
    }
    return false;
}

static void volume_device_name(const volume_info_t *info, char out[VOLUME_NAME_MAX])
{
    out[0] = '\0';
    append_text(out, VOLUME_NAME_MAX, "disk");
    append_number(out, VOLUME_NAME_MAX, info->disk);
    if (info->partition != 0u) {
        append_text(out, VOLUME_NAME_MAX, "p");
        append_number(out, VOLUME_NAME_MAX, info->partition);
    }
}

static bool volume_is_snapshot(const volume_info_t *info)
{
    return info->disk >= disk_first_mapped() &&
           mapped_disk_is_snapshot(info->disk - disk_first_mapped());
}

static void volume_choose_name(volume_entry_t *v)
{
    char base[VOLUME_NAME_MAX - 4u];
    char mapped[MAPPED_NAME_BYTES] = "";
    size_t pos = 0;
    bool useful = false;
    const uint32_t first_mapped = disk_first_mapped();
    const bool snapshot = volume_is_snapshot(&v->info);
    const bool labelled = v->info.label[0] != '\0' && !snapshot;
    if (!labelled && v->info.partition == 0u && v->info.disk >= first_mapped) {
        (void)mapped_disk_get_name(v->info.disk - first_mapped, mapped);
    }
    const char *wanted = labelled ? v->info.label : mapped;
    for (const char *s = wanted; *s != '\0' && pos + 1u < sizeof(base); ++s) {
        const uint8_t c = (uint8_t)*s;
        const bool plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '-' || c == '_' || c >= 0x80u;
        useful = useful || plain;
        base[pos++] = plain || c == '.' ? (char)c : '_';
    }
    while (pos != 0u && ((uint8_t)wanted[pos] & 0xC0u) == 0x80u) {
        --pos;
    }
    base[pos] = '\0';
    if (useful && pos != 0u) {
        for (uint32_t n = 1; n < VOLUME_NAME_TRIES; ++n) {
            v->info.name[0] = '\0';
            append_text(v->info.name, VOLUME_NAME_MAX, base);
            if (n > 1u) {
                append_text(v->info.name, VOLUME_NAME_MAX, "-");
                append_number(v->info.name, VOLUME_NAME_MAX, n);
            }
            if (!volume_name_taken(v, v->info.name)) {
                return;
            }
        }
    }
    volume_device_name(&v->info, v->info.name);
}

static fs_volume_source_t volume_source(const volume_entry_t *v)
{
    return (fs_volume_source_t){
        .disk = v->info.disk,
        .first_sector = v->info.first_sector,
        .sector_count = v->info.sector_count,
        .writable = (v->info.flags & VOLUME_FLAG_DISK_WRITABLE) != 0u,
        .name = v->info.name,
    };
}

static void volume_log(const volume_entry_t *v, const char *what)
{
    serial_write_string("[volume] ");
    serial_write_string(v->info.name);
    serial_write_string(": ");
    serial_write_string(v->info.fs_type[0] != '\0' ? v->info.fs_type : "unknown");
    serial_write_string(what);
    serial_write_string("\n");
}

static void volume_identify(volume_entry_t *v)
{
    v->ops = NULL;
    v->rewritten = false;
    v->info.fs_type[0] = '\0';
    v->info.label[0] = '\0';
    v->info.flags &= ~(VOLUME_FLAG_CAN_MOUNT | VOLUME_FLAG_FOREIGN);
    const fs_volume_source_t source = volume_source(v);
    bool whole = false;
    if (raid_probe(&source, v->info.label, &whole)) {
        append_text(v->info.fs_type, VOLUME_TYPE_MAX, VOLUME_TYPE_RAID);
        v->info.flags |= VOLUME_FLAG_FOREIGN;
        return;
    }
    if (encrypted_probe(&source, v->info.fs_type)) {
        v->info.flags |= VOLUME_FLAG_FOREIGN;
        return;
    }
    const fs_volume_ops_t *ops;
    for (uint32_t i = 0; (ops = fs_bridge_volume_ops(i)) != NULL; ++i) {
        if (ops->probe(&source, v->info.fs_type, v->info.label)) {
            v->ops = ops;
            v->info.flags |= VOLUME_FLAG_CAN_MOUNT;
            return;
        }
        v->info.fs_type[0] = '\0';
        v->info.label[0] = '\0';
    }
    bool can_mount = false;
    if (volume_foreign_probe(&source, v->info.fs_type, v->info.label, &can_mount)) {
        v->info.flags |= VOLUME_FLAG_FOREIGN | (can_mount ? VOLUME_FLAG_CAN_MOUNT : 0u);
    }
}

static bool mapped_slot_has_writer(uint32_t slot)
{
    return blockfs_has_writer(disk_first_mapped() + slot, 0u, UINT64_MAX);
}

static bool volume_slot_in_use(uint32_t slot);

static bool volume_slot_is_covered(uint32_t slot)
{
    const uint32_t disk = disk_first_mapped() + slot;
    bool used = mapped_slot_has_writer(slot);
    for (uint32_t i = 0; i < g_volume_count && !used; ++i) {
        used = g_volumes[i].info.disk == disk &&
               (g_volumes[i].restoring ||
                (g_volumes[i].info.flags & (VOLUME_FLAG_MOUNTED | VOLUME_FLAG_SYSTEM)) != 0u);
    }
    for (uint32_t upper = 0; upper < mapped_disk_slots() && !used; ++upper) {
        used = upper != slot && mapped_disk_touches(upper, disk, 0u, INT64_MAX) &&
               volume_slot_in_use(upper);
    }
    return used;
}

static bool volume_slot_in_use(uint32_t slot)
{
    return (mapped_disk_encrypted() & 1u << slot) != 0u || volume_slot_is_covered(slot);
}

static bool volume_range_is_mapped(uint32_t disk, uint64_t first_sector, uint64_t sector_count)
{
    bool used = false;
    for (uint32_t slot = 0; slot < mapped_disk_slots() && !used; ++slot) {
        used = mapped_disk_touches(slot, disk, first_sector, sector_count) &&
               volume_slot_in_use(slot);
    }
    return used;
}

static bool volume_base_has_writer(uint32_t disk)
{
    const uint32_t first_mapped = disk_first_mapped();
    if (disk < first_mapped) {
        return false;
    }
    bool used = false;
    for (uint32_t i = 0; i < g_volume_count && !used; ++i) {
        const volume_info_t *info = &g_volumes[i].info;
        used = info->disk != disk &&
               mapped_disk_touches(disk - first_mapped, info->disk, info->first_sector,
                                   info->sector_count) &&
               (blockfs_has_writer(info->disk, info->first_sector, info->sector_count) ||
                volume_base_has_writer(info->disk));
    }
    return used;
}

static os_status_t volume_mount_locked(volume_entry_t *v, uint32_t mount_flags)
{
    if ((v->info.flags & VOLUME_FLAG_MOUNTED) != 0u) {
        return OS_STATUS_ALREADY_EXISTS;
    }
    if ((v->info.flags & VOLUME_FLAG_SYSTEM) != 0u || v->restoring) {
        return OS_STATUS_BUSY;
    }
    if (blockfs_has_writer(v->info.disk, v->info.first_sector, v->info.sector_count) ||
        volume_base_has_writer(v->info.disk)) {
        return OS_STATUS_BUSY;
    }
    if (v->rewritten || v->ops == NULL) {
        volume_identify(v);
        volume_choose_name(v);
    }
    if (v->ops == NULL) {
        return OS_STATUS_NOT_SUPPORTED;
    }
    fs_volume_source_t source = volume_source(v);
    if ((mount_flags & VOLUME_MOUNT_READ_ONLY) != 0u) {
        source.writable = false;
    }
    bool read_only = !source.writable;
    int32_t rc = v->ops->mount(&source, &read_only);
    if (rc != 0) {
        volume_log(v, ": not mounted");
        return rc < 0 ? (os_status_t)rc : OS_STATUS_IO_ERROR;
    }
    v->keep_unmounted = false;
    v->info.flags |= VOLUME_FLAG_MOUNTED;
    v->info.flags &= ~VOLUME_FLAG_READ_ONLY;
    if (read_only) {
        v->info.flags |= VOLUME_FLAG_READ_ONLY;
    }
    volume_log(v, read_only ? " mounted read-only under /mnt" : " mounted under /mnt");
    return OS_STATUS_OK;
}

static bool volume_holds(const volume_info_t *info, uint64_t sector)
{
    return sector >= info->first_sector &&
           sector - info->first_sector < info->sector_count;
}

static bool volume_is_root(const volume_info_t *info)
{
    uint64_t first = 0u;
    const disk_root_t root = disk_get_root();
    return (!root.moved || root.disk == info->disk) &&
           (!fs_bridge_root_first_sector(&first) || volume_holds(info, first));
}

static uint32_t volume_system_flag(const volume_info_t *info)
{
    const disk_root_t root = disk_get_root();
    if (!root.moved || root.disk < disk_first_mapped()) {
        return info->flags & VOLUME_FLAG_SYSTEM;
    }
    const bool carries = mapped_disk_touches(root.disk - disk_first_mapped(), info->disk,
                                             info->first_sector, info->sector_count);
    return carries || volume_is_root(info) ? VOLUME_FLAG_SYSTEM : 0u;
}

static void volume_found(const volume_disk_t *disk, uint32_t partition, uint64_t first,
                         uint64_t count, bool efi)
{
    if (count == 0u || first >= disk->sectors || count > disk->sectors - first) {
        return;
    }
    for (uint32_t i = 0; i < g_volume_count; ++i) {
        volume_entry_t *v = &g_volumes[i];
        if (v->info.disk == disk->disk && v->info.first_sector == first &&
            v->info.sector_count == count) {
            v->seen = true;
            v->info.partition = partition;
            if ((v->info.flags & (VOLUME_FLAG_MOUNTED | VOLUME_FLAG_SYSTEM)) == 0u) {
                v->info.flags &= ~VOLUME_FLAG_DISK_WRITABLE;
                v->info.flags |= disk->writable ? VOLUME_FLAG_DISK_WRITABLE : 0u;
                volume_identify(v);
                volume_choose_name(v);
            }
            return;
        }
    }
    if (g_volume_count >= VOLUME_MAX) {
        serial_write_string("[volume] no room for another volume\n");
        return;
    }
    volume_entry_t *v = &g_volumes[g_volume_count++];
    memset(v, 0, sizeof(*v));
    v->seen = true;
    v->info.id = g_volume_next_id++;
    v->info.disk = disk->disk;
    v->info.partition = partition;
    v->info.first_sector = first;
    v->info.sector_count = count;
    v->info.total_bytes = count * VOLUME_SECTOR;
    v->info.flags = (disk->writable ? VOLUME_FLAG_DISK_WRITABLE : 0u) |
                    (efi ? VOLUME_FLAG_EFI : 0u) |
                    (partition == 0u ? VOLUME_FLAG_WHOLE_DISK : 0u);
    if ((disk->boot || disk_get_root().moved) &&
        (volume_is_root(&v->info) || (disk->boot && efi))) {
        v->info.flags |= VOLUME_FLAG_SYSTEM;
    }
    volume_identify(v);
    volume_choose_name(v);
}

static void scan_logical(const volume_disk_t *disk, uint8_t *sector, uint64_t base)
{
    uint64_t record = base;
    uint32_t partition = 5u;
    for (uint32_t guard = 0; guard < VOLUME_LOGICAL_MAX; ++guard) {
        if ((record + 1u) * disk->scale > disk->sectors ||
            !disk_read_on(disk->disk, record * disk->scale, sector, 1u) ||
            sector[510] != 0x55u || sector[511] != 0xAAu) {
            return;
        }
        const uint8_t type = sector[446 + 4];
        const uint64_t first = record + load_u32(sector + 446 + 8);
        const uint64_t count = load_u32(sector + 446 + 12);
        const uint8_t next_type = sector[462 + 4];
        const uint64_t next = base + load_u32(sector + 462 + 8);
        if (type != 0u) {
            volume_found(disk, partition, first * disk->scale, count * disk->scale, false);
        }
        ++partition;
        if (!(next_type == 0x05u || next_type == 0x0Fu || next_type == 0x85u) ||
            next <= record) {
            return;
        }
        record = next;
    }
}

static bool scan_gpt(const volume_disk_t *disk, uint8_t *sector)
{
    if (!disk_read_on(disk->disk, disk->scale, sector, 1u) ||
        memcmp(sector, "EFI PART", 8u) != 0) {
        return false;
    }
    const uint64_t entries = load_u64(sector + 72) * disk->scale;
    const uint32_t count = load_u32(sector + 80);
    const uint32_t entry_size = load_u32(sector + 84);
    if (count > VOLUME_GPT_ENTRIES || entry_size < 128u ||
        entry_size > VOLUME_GPT_ENTRY_MAX || entry_size % 128u != 0u) {
        return true;
    }
    static const uint8_t unused[16];
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t byte = (uint64_t)i * entry_size;
        if (!disk_read_on(disk->disk, entries + byte / VOLUME_SECTOR, sector, 1u)) {
            return true;
        }
        const uint8_t *entry = sector + byte % VOLUME_SECTOR;
        const uint64_t first = load_u64(entry + 32);
        const uint64_t last = load_u64(entry + 40);
        if (memcmp(entry, unused, sizeof(unused)) == 0 || last < first ||
            last >= disk->sectors / disk->scale) {
            continue;
        }
        const bool efi = memcmp(entry, g_efi_partition_type, 16u) == 0;
        volume_found(disk, i + 1u, first * disk->scale, (last - first + 1u) * disk->scale,
                     efi);
    }
    return true;
}

static bool scan_mbr(const volume_disk_t *disk, uint8_t *sector)
{
    uint8_t table[64];
    memcpy(table, sector + 446, sizeof(table));
    bool found = false;
    for (uint32_t i = 0; i < 4u; ++i) {
        const uint8_t *entry = table + 16u * i;
        if ((entry[0] & 0x7Fu) != 0u) {
            return false;
        }
        const uint64_t end = (uint64_t)load_u32(entry + 8) + load_u32(entry + 12);
        if (entry[4] != 0u && end * disk->scale > disk->sectors) {
            return false;
        }
        found = found || (entry[4] != 0u && load_u32(entry + 12) != 0u);
    }
    for (uint32_t i = 0; found && i < 4u; ++i) {
        const uint8_t *entry = table + 16u * i;
        const uint64_t first = load_u32(entry + 8);
        const uint64_t count = load_u32(entry + 12);
        if (entry[4] == 0u || count == 0u) {
            continue;
        }
        if (entry[4] == 0x05u || entry[4] == 0x0Fu || entry[4] == 0x85u) {
            scan_logical(disk, sector, first);
        } else {
            volume_found(disk, i + 1u, first * disk->scale, count * disk->scale,
                         entry[4] == 0xEFu);
        }
    }
    return found;
}

static bool whole_disk_is_member(const volume_disk_t *disk)
{
    const fs_volume_source_t source = {
        .disk = disk->disk, .sector_count = disk->sectors, .name = "",
    };
    char label[VOLUME_LABEL_MAX];
    bool whole = false;
    return raid_probe(&source, label, &whole) && whole;
}

static bool whole_disk_has_filesystem(const volume_disk_t *disk)
{
    const fs_volume_source_t source = {
        .disk = disk->disk,
        .first_sector = 0u,
        .sector_count = disk->sectors,
        .writable = false,
        .name = "",
    };
    char type[VOLUME_TYPE_MAX];
    char label[VOLUME_LABEL_MAX];
    const fs_volume_ops_t *ops;
    for (uint32_t i = 0; (ops = fs_bridge_volume_ops(i)) != NULL; ++i) {
        if (ops->probe(&source, type, label)) {
            return true;
        }
    }
    bool can_mount = false;
    return volume_foreign_probe(&source, type, label, &can_mount);
}

static void scan_disk(uint32_t index, uint8_t *sector)
{
    io_disk_info_t info;
    if (!disk_get_info(index, &info) || info.total_bytes < VOLUME_SECTOR) {
        return;
    }
    volume_disk_t disk = {
        .disk = index,
        .scale = info.sector_size >= VOLUME_SECTOR && info.sector_size % VOLUME_SECTOR == 0u
                     ? info.sector_size / VOLUME_SECTOR : 1u,
        .sectors = info.total_bytes / VOLUME_SECTOR,
        .writable = (info.flags & IO_DISK_FLAG_WRITABLE) != 0u,
        .boot = (info.flags & IO_DISK_FLAG_BOOT) != 0u,
    };
    if (!disk_read_on(index, 0u, sector, 1u)) {
        bool spoiled;
        if (disk_snapshot_state(index, &spoiled) && spoiled) {
            volume_found(&disk, 0u, 0u, disk.sectors, false);
        }
        return;
    }
    if (whole_disk_is_member(&disk)) {
        volume_found(&disk, 0u, 0u, disk.sectors, false);
        return;
    }
    const bool marked = sector[510] == 0x55u && sector[511] == 0xAAu;
    bool protective = false;
    for (uint32_t i = 0; i < 4u; ++i) {
        protective = protective || sector[446u + 16u * i + 4u] == 0xEEu;
    }
    uint8_t first[VOLUME_SECTOR];
    memcpy(first, sector, sizeof(first));
    if ((!marked || protective) && scan_gpt(&disk, sector)) {
        return;
    }
    memcpy(sector, first, sizeof(first));
    if (whole_disk_has_filesystem(&disk) || !marked || !scan_mbr(&disk, sector)) {
        volume_found(&disk, 0u, 0u, disk.sectors, false);
    }
}

static void volume_forget_missing(void)
{
    uint32_t kept = 0;
    for (uint32_t i = 0; i < g_volume_count; ++i) {
        volume_entry_t *v = &g_volumes[i];
        if (!v->seen && !v->restoring && (v->info.flags & VOLUME_FLAG_MOUNTED) == 0u) {
            continue;
        }
        if (kept != i) {
            g_volumes[kept] = *v;
        }
        ++kept;
    }
    g_volume_count = kept;
}

static uint32_t collect_members(const char *type, volume_member_t *out)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < g_volume_count; ++i) {
        const volume_info_t *info = &g_volumes[i].info;
        if (g_volumes[i].seen && strcmp(info->fs_type, type) == 0) {
            out[count++] = (volume_member_t){
                .disk = info->disk,
                .first_sector = info->first_sector,
                .sector_count = info->sector_count,
                .writable = (info->flags & VOLUME_FLAG_DISK_WRITABLE) != 0u,
            };
        }
    }
    return count;
}

static void scan_mapped(uint8_t *sector)
{
    volume_member_t *members = (volume_member_t *)malloc(VOLUME_MAX * sizeof(*members));
    uint32_t scanned = mapped_disk_encrypted();
    for (uint32_t slot = 0; slot < MAPPED_DISKS_MAX; ++slot) {
        if ((scanned & 1u << slot) != 0u) {
            scan_disk(disk_first_mapped() + slot, sector);
        }
    }
    for (uint32_t layer = 0; members != NULL && layer < VOLUME_LAYERS_MAX; ++layer) {
        uint32_t slots = raid_assemble(members, collect_members(VOLUME_TYPE_RAID, members),
                                       volume_slot_in_use);
        slots |= lvm_assemble(members, collect_members(VOLUME_TYPE_LVM, members),
                              volume_slot_in_use);
        for (uint32_t slot = 0; slot < MAPPED_DISKS_MAX; ++slot) {
            if ((slots & ~scanned & 1u << slot) != 0u) {
                scan_disk(disk_first_mapped() + slot, sector);
            }
        }
        if ((slots & ~scanned) == 0u) {
            break;
        }
        scanned |= slots;
    }
    free(members);
    for (uint32_t slot = 0; slot < mapped_disk_slots(); ++slot) {
        if ((scanned & 1u << slot) == 0u && !volume_slot_in_use(slot)) {
            mapped_disk_drop(slot);
        }
    }
}

static void volume_scan_locked(bool mount_new)
{
    uint8_t *sector = (uint8_t *)malloc(VOLUME_SECTOR);
    if (sector == NULL) {
        return;
    }
    for (uint32_t i = 0; i < g_volume_count; ++i) {
        g_volumes[i].seen = false;
    }
    const uint32_t disks = disk_first_mapped();
    for (uint32_t d = 0; d < disks; ++d) {
        scan_disk(d, sector);
    }
    scan_mapped(sector);
    free(sector);
    volume_forget_missing();
    for (uint32_t i = 0; mount_new && i < g_volume_count; ++i) {
        volume_entry_t *v = &g_volumes[i];
        const uint32_t skip = VOLUME_FLAG_MOUNTED | VOLUME_FLAG_SYSTEM | VOLUME_FLAG_EFI;
        if ((v->info.flags & skip) == 0u && v->ops != NULL && !v->keep_unmounted &&
            !volume_is_snapshot(&v->info)) {
            (void)volume_mount_locked(v, 0u);
        }
    }
}

void volume_enable_scan(void)
{
    __atomic_store_n(&g_volume_scan_state, (uint32_t)VOLUME_SCAN_DUE, __ATOMIC_RELEASE);
}

void volume_ensure_scanned(void)
{
    if (__atomic_load_n(&g_volume_scan_state, __ATOMIC_ACQUIRE) != VOLUME_SCAN_DUE) {
        return;
    }
    volume_lock();
    if (g_volume_scan_state == VOLUME_SCAN_DUE) {
        volume_scan_locked(true);
        __atomic_store_n(&g_volume_scan_state, (uint32_t)VOLUME_SCAN_DONE, __ATOMIC_RELEASE);
    }
    volume_unlock();
}

os_status_t volume_rescan(bool mount_new)
{
    if (__atomic_load_n(&g_volume_scan_state, __ATOMIC_ACQUIRE) == VOLUME_SCAN_OFF) {
        return OS_STATUS_WOULD_BLOCK;
    }
    volume_lock();
    volume_scan_locked(mount_new);
    __atomic_store_n(&g_volume_scan_state, (uint32_t)VOLUME_SCAN_DONE, __ATOMIC_RELEASE);
    volume_unlock();
    return OS_STATUS_OK;
}

void volume_device_path(const volume_info_t *info, char *out, uint32_t cap)
{
    char name[VOLUME_NAME_MAX];
    volume_device_name(info, name);
    out[0] = '\0';
    append_text(out, cap, "/dev/");
    append_text(out, cap, name);
}

uint32_t volume_count(void)
{
    volume_ensure_scanned();
    return __atomic_load_n(&g_volume_count, __ATOMIC_ACQUIRE);
}

static bool volume_is_covered(const volume_info_t *info, bool *read_only)
{
    char path[sizeof(VOLUME_MOUNT_ROOT) + VOLUME_NAME_MAX];
    path[0] = '\0';
    append_text(path, sizeof(path), VOLUME_MOUNT_ROOT "/");
    append_text(path, sizeof(path), info->name);
    return mount_is_target(path, read_only);
}

static int32_t volume_encrypted_slot(const volume_info_t *info)
{
    const uint32_t slots = encrypted_type(info->fs_type) ? mapped_disk_encrypted() : 0u;
    for (uint32_t slot = 0; slot < mapped_disk_slots(); ++slot) {
        if ((slots & 1u << slot) != 0u &&
            mapped_disk_touches(slot, info->disk, info->first_sector, info->sector_count)) {
            return (int32_t)slot;
        }
    }
    return -1;
}

static int32_t volume_encrypted_below(uint32_t disk)
{
    const uint32_t first_mapped = disk_first_mapped();
    if (disk < first_mapped) {
        return -1;
    }
    const uint32_t slot = disk - first_mapped;
    if ((mapped_disk_encrypted() & 1u << slot) != 0u) {
        return (int32_t)slot;
    }
    int32_t found = -1;
    for (uint32_t i = 0; i < g_volume_count && found < 0; ++i) {
        const volume_info_t *info = &g_volumes[i].info;
        if (info->disk < disk && mapped_disk_touches(slot, info->disk, info->first_sector,
                                                     info->sector_count)) {
            found = volume_encrypted_below(info->disk);
        }
    }
    return found;
}

static bool volume_lvm_key(const volume_info_t *info, char out[MAPPED_KEY_BYTES])
{
    const uint32_t first_mapped = disk_first_mapped();
    return info->disk >= first_mapped && info->partition == 0u &&
           mapped_disk_get_key(info->disk - first_mapped, out) && lvm_is_volume_key(out);
}

static uint32_t volume_snapshot_flags(const volume_info_t *info)
{
    char key[MAPPED_KEY_BYTES];
    bool spoiled = false;
    if (!volume_lvm_key(info, key)) {
        return 0u;
    }
    if (disk_snapshot_state(info->disk, &spoiled)) {
        return VOLUME_FLAG_SNAPSHOT | (spoiled ? VOLUME_FLAG_SPOILED : 0u);
    }
    return (info->flags & VOLUME_FLAG_DISK_WRITABLE) != 0u ? VOLUME_FLAG_CAN_SNAPSHOT : 0u;
}

bool volume_get(uint32_t index, volume_info_t *out)
{
    volume_ensure_scanned();
    volume_lock();
    const bool ok = index < g_volume_count;
    if (ok) {
        volume_entry_t *v = &g_volumes[index];
        if (v->rewritten && (v->info.flags & VOLUME_FLAG_MOUNTED) == 0u &&
            !blockfs_has_writer(v->info.disk, v->info.first_sector, v->info.sector_count)) {
            volume_identify(v);
            volume_choose_name(v);
        }
        *out = g_volumes[index].info;
        out->flags = (out->flags & ~VOLUME_FLAG_SYSTEM) | volume_system_flag(out);
        out->flags |= volume_encrypted_slot(out) >= 0 ? VOLUME_FLAG_UNLOCKED : 0u;
        out->flags |= encrypted_type(out->fs_type) ? VOLUME_FLAG_NEEDS_KEY : 0u;
        out->flags |= volume_encrypted_below(out->disk) >= 0 ? VOLUME_FLAG_ENCRYPTED : 0u;
        out->flags |= volume_snapshot_flags(out);
        bool read_only = false;
        if ((out->flags & VOLUME_FLAG_FOREIGN) != 0u && volume_is_covered(out, &read_only)) {
            out->flags |= VOLUME_FLAG_MOUNTED | (read_only ? VOLUME_FLAG_READ_ONLY : 0u);
        }
    }
    volume_unlock();
    return ok;
}

bool volume_get_usage(volume_info_t *info)
{
    char path[sizeof(VOLUME_MOUNT_ROOT) + VOLUME_NAME_MAX];
    path[0] = '\0';
    if ((info->flags & VOLUME_FLAG_MOUNTED) != 0u) {
        append_text(path, sizeof(path), VOLUME_MOUNT_ROOT "/");
        append_text(path, sizeof(path), info->name);
    } else if ((info->flags & VOLUME_FLAG_SYSTEM) != 0u && volume_is_root(info)) {
        append_text(path, sizeof(path), "/");
    } else {
        return false;
    }
    uint64_t total = 0u;
    uint64_t left = 0u;
    if (!vfs_get_space(path, &total, &left) || total == 0u) {
        return false;
    }
    info->total_bytes = total;
    info->free_bytes = left;
    return true;
}

bool volume_path_is_read_only(const char *path)
{
    const size_t root = sizeof(VOLUME_MOUNT_ROOT) - 1u;
    if (strncmp(path, VOLUME_MOUNT_ROOT "/", root + 1u) != 0) {
        return false;
    }
    const char *name = path + root + 1u;
    bool read_only = false;
    volume_lock();
    for (uint32_t i = 0; i < g_volume_count && !read_only; ++i) {
        const volume_info_t *info = &g_volumes[i].info;
        const size_t length = strlen(info->name);
        read_only = (info->flags & VOLUME_FLAG_MOUNTED) != 0u &&
                    (info->flags & VOLUME_FLAG_READ_ONLY) != 0u &&
                    strncmp(name, info->name, length) == 0 &&
                    (name[length] == '\0' || name[length] == '/');
    }
    volume_unlock();
    return read_only;
}

bool volume_find_name(const char *name, volume_info_t *out)
{
    volume_ensure_scanned();
    volume_lock();
    bool found = false;
    for (uint32_t i = 0; i < g_volume_count && !found; ++i) {
        char device[VOLUME_NAME_MAX];
        volume_device_name(&g_volumes[i].info, device);
        if (strcmp(device, name) == 0 || strcmp(g_volumes[i].info.name, name) == 0) {
            *out = g_volumes[i].info;
            found = true;
        }
    }
    volume_unlock();
    return found;
}

static volume_entry_t *volume_by_id(uint32_t id)
{
    for (uint32_t i = 0; i < g_volume_count; ++i) {
        if (g_volumes[i].info.id == id) {
            return &g_volumes[i];
        }
    }
    return NULL;
}

os_status_t volume_mount(uint32_t id, uint32_t mount_flags)
{
    volume_ensure_scanned();
    volume_lock();
    volume_entry_t *v = volume_by_id(id);
    const os_status_t status = v != NULL ? volume_mount_locked(v, mount_flags)
                                         : OS_STATUS_NOT_FOUND;
    volume_unlock();
    return status;
}

os_status_t volume_unmount(uint32_t id)
{
    volume_ensure_scanned();
    vfs_sync();
    volume_lock();
    volume_entry_t *v = volume_by_id(id);
    os_status_t status = OS_STATUS_NOT_FOUND;
    if (v != NULL && (v->info.flags & VOLUME_FLAG_MOUNTED) == 0u) {
        status = OS_STATUS_INVALID_ARG;
    } else if (v != NULL) {
        const int32_t rc = v->ops->unmount(v->info.name);
        status = rc == 0 ? OS_STATUS_OK : (os_status_t)rc;
        if (rc == 0) {
            v->info.flags &= ~(VOLUME_FLAG_MOUNTED | VOLUME_FLAG_READ_ONLY);
            v->info.total_bytes = v->info.sector_count * VOLUME_SECTOR;
            v->keep_unmounted = true;
            volume_log(v, " unmounted");
        }
    }
    volume_unlock();
    return status;
}

static bool volume_is_free(const volume_entry_t *v)
{
    return (v->info.flags & (VOLUME_FLAG_MOUNTED | VOLUME_FLAG_SYSTEM)) == 0u && !v->restoring &&
           !blockfs_has_writer(v->info.disk, v->info.first_sector, v->info.sector_count) &&
           !volume_range_is_mapped(v->info.disk, v->info.first_sector, v->info.sector_count);
}

os_status_t volume_format(uint32_t id, const char *fs_type, const char *label)
{
    volume_ensure_scanned();
    volume_lock();
    volume_entry_t *v = volume_by_id(id);
    os_status_t status = OS_STATUS_NOT_FOUND;
    if (v != NULL && !volume_is_free(v)) {
        status = OS_STATUS_BUSY;
    } else if (v != NULL && (v->info.flags & VOLUME_FLAG_DISK_WRITABLE) == 0u) {
        status = OS_STATUS_ACCESS_DENIED;
    } else if (v != NULL) {
        const fs_volume_source_t source = volume_source(v);
        const fs_volume_ops_t *ops;
        status = OS_STATUS_NOT_SUPPORTED;
        for (uint32_t i = 0; status == OS_STATUS_NOT_SUPPORTED &&
                             (ops = fs_bridge_volume_ops(i)) != NULL; ++i) {
            if (ops->format != NULL) {
                const int32_t rc = ops->format(&source, fs_type, label);
                status = rc == 0 ? OS_STATUS_OK : (os_status_t)rc;
            }
        }
        if (status != OS_STATUS_NOT_SUPPORTED) {
            volume_identify(v);
            volume_choose_name(v);
        }
    }
    volume_unlock();
    return status;
}

static os_status_t volume_add_encrypted(const volume_entry_t *v, const volume_key_t *key)
{
    mapped_plan_t plan;
    const os_status_t planned = encrypted_plan(&v->info, key, &plan);
    if (planned < 0) {
        return planned;
    }
    append_text(plan.key, sizeof(plan.key), "luks-");
    append_number(plan.key, sizeof(plan.key), v->info.id);
    append_text(plan.name, sizeof(plan.name) - sizeof("-open") + 1u, v->info.name);
    append_text(plan.name, sizeof(plan.name), "-open");
    const int32_t slot = mapped_disk_put(&plan, true);
    if (slot < 0) {
        encrypted_plan_drop(&plan);
        return OS_STATUS_LIMIT_REACHED;
    }
    return (os_status_t)(disk_first_mapped() + (uint32_t)slot);
}

os_status_t volume_unlock_encrypted(uint32_t id, const volume_key_t *key)
{
    volume_ensure_scanned();
    volume_lock();
    volume_entry_t *v = volume_by_id(id);
    os_status_t status = OS_STATUS_NOT_FOUND;
    if (v != NULL && v->rewritten) {
        volume_identify(v);
        volume_choose_name(v);
    }
    if (v != NULL && !encrypted_type(v->info.fs_type)) {
        status = OS_STATUS_INVALID_ARG;
    } else if (v != NULL && volume_encrypted_slot(&v->info) >= 0) {
        status = OS_STATUS_ALREADY_EXISTS;
    } else if (v != NULL && (blockfs_has_writer(v->info.disk, v->info.first_sector,
                                                v->info.sector_count) ||
                             volume_base_has_writer(v->info.disk))) {
        status = OS_STATUS_BUSY;
    } else if (v != NULL) {
        status = volume_add_encrypted(v, key);
        if (status >= 0) {
            volume_scan_locked(true);
        }
    }
    volume_unlock();
    return status;
}

os_status_t volume_enclosing_encrypted(uint32_t id)
{
    volume_ensure_scanned();
    volume_lock();
    const volume_entry_t *v = volume_by_id(id);
    const int32_t slot = v != NULL ? volume_encrypted_below(v->info.disk) : -1;
    os_status_t status = OS_STATUS_NOT_FOUND;
    for (uint32_t i = 0; slot >= 0 && i < g_volume_count; ++i) {
        if (volume_encrypted_slot(&g_volumes[i].info) == slot) {
            status = (os_status_t)g_volumes[i].info.id;
        }
    }
    volume_unlock();
    return status;
}

os_status_t volume_make_root(uint32_t id)
{
    volume_ensure_scanned();
    vfs_sync();
    volume_lock();
    volume_entry_t *v = volume_by_id(id);
    os_status_t status = v != NULL ? OS_STATUS_OK : OS_STATUS_NOT_FOUND;
    if (v != NULL && (strcmp(v->info.fs_type, VOLUME_TYPE_FAT32) != 0 ||
                      (v->info.flags & VOLUME_FLAG_DISK_WRITABLE) == 0u)) {
        status = OS_STATUS_NOT_SUPPORTED;
    } else if (disk_get_root().moved || (v != NULL && (v->info.flags & VOLUME_FLAG_SYSTEM) != 0u)) {
        status = OS_STATUS_BUSY;
    } else if (v != NULL && (v->info.flags & VOLUME_FLAG_MOUNTED) != 0u) {
        status = v->ops->unmount(v->info.name) == 0 ? OS_STATUS_OK : OS_STATUS_BUSY;
    }
    uint32_t disk = 0u;
    uint64_t first = 0u;
    if (status == OS_STATUS_OK) {
        v->info.flags &= ~(VOLUME_FLAG_MOUNTED | VOLUME_FLAG_READ_ONLY);
        v->info.flags |= VOLUME_FLAG_SYSTEM;
        disk = v->info.disk;
        first = v->info.first_sector;
    }
    volume_unlock();
    if (status == OS_STATUS_OK) {
        status = system_root_move(disk, first);
        volume_lock();
        v = volume_by_id(id);
        if (v != NULL && status != OS_STATUS_OK) {
            v->info.flags &= ~VOLUME_FLAG_SYSTEM;
        }
        volume_unlock();
    }
    return status;
}

os_status_t volume_lock_encrypted(uint32_t id)
{
    volume_ensure_scanned();
    vfs_sync();
    volume_lock();
    const volume_entry_t *v = volume_by_id(id);
    int32_t slot = v != NULL ? volume_encrypted_slot(&v->info) : -1;
    if (v != NULL && slot < 0) {
        slot = volume_encrypted_below(v->info.disk);
    }
    os_status_t status = slot < 0 ? OS_STATUS_NOT_FOUND : OS_STATUS_OK;
    if (slot >= 0 && volume_slot_is_covered((uint32_t)slot)) {
        status = OS_STATUS_BUSY;
    } else if (slot >= 0) {
        mapped_disk_drop((uint32_t)slot);
        volume_scan_locked(true);
    }
    volume_unlock();
    return status;
}

static volume_entry_t *volume_snapshot_origin_locked(const volume_entry_t *snapshot)
{
    const uint32_t first_mapped = disk_first_mapped();
    const int32_t slot = snapshot->info.disk >= first_mapped
                             ? mapped_snapshot_origin(snapshot->info.disk - first_mapped) : -1;
    for (uint32_t i = 0; slot >= 0 && i < g_volume_count; ++i) {
        if (g_volumes[i].info.disk == first_mapped + (uint32_t)slot &&
            g_volumes[i].info.partition == 0u) {
            return &g_volumes[i];
        }
    }
    return NULL;
}

os_status_t volume_snapshot_origin(uint32_t id)
{
    volume_ensure_scanned();
    volume_lock();
    const volume_entry_t *v = volume_by_id(id);
    const volume_entry_t *origin = v != NULL ? volume_snapshot_origin_locked(v) : NULL;
    const os_status_t status = origin != NULL ? (os_status_t)origin->info.id
                                              : OS_STATUS_NOT_FOUND;
    volume_unlock();
    return status;
}

static os_status_t volume_change_group(const volume_entry_t *v, const char *name)
{
    char key[MAPPED_KEY_BYTES];
    if (!volume_lvm_key(&v->info, key) || (name != NULL) == volume_is_snapshot(&v->info)) {
        return OS_STATUS_INVALID_ARG;
    }
    if (!volume_is_free(v)) {
        return OS_STATUS_BUSY;
    }
    volume_member_t *members = malloc(VOLUME_MAX * sizeof(*members));
    if (members == NULL) {
        return OS_STATUS_LIMIT_REACHED;
    }
    const uint32_t count = collect_members(VOLUME_TYPE_LVM, members);
    const os_status_t status = name != NULL ? lvm_snapshot_add(members, count, key, name)
                                            : lvm_snapshot_remove(members, count, key);
    free(members);
    volume_scan_locked(false);
    return status;
}

os_status_t volume_snapshot_add(uint32_t id, const char *name)
{
    volume_ensure_scanned();
    volume_lock();
    const volume_entry_t *v = volume_by_id(id);
    const os_status_t status = v != NULL ? volume_change_group(v, name) : OS_STATUS_NOT_FOUND;
    volume_unlock();
    return status;
}

os_status_t volume_snapshot_remove(uint32_t id)
{
    return volume_snapshot_add(id, NULL);
}

os_status_t volume_snapshot_restore(uint32_t id)
{
    volume_ensure_scanned();
    volume_lock();
    volume_entry_t *v = volume_by_id(id);
    volume_entry_t *origin = v != NULL ? volume_snapshot_origin_locked(v) : NULL;
    if (origin == NULL || !volume_is_free(v) || !volume_is_free(origin)) {
        volume_unlock();
        return origin == NULL ? OS_STATUS_NOT_FOUND : OS_STATUS_BUSY;
    }
    const uint32_t disk = v->info.disk;
    const uint32_t origin_id = origin->info.id;
    v->restoring = true;
    origin->restoring = true;
    volume_unlock();
    const bool done = disk_snapshot_restore(disk);
    volume_lock();
    v = volume_by_id(id);
    origin = volume_by_id(origin_id);
    if (v != NULL) {
        v->restoring = false;
    }
    if (origin != NULL) {
        origin->restoring = false;
        origin->rewritten = true;
    }
    volume_unlock();
    return done ? OS_STATUS_OK : OS_STATUS_IO_ERROR;
}

os_status_t volume_make_group(uint32_t id, uint32_t kept_percent)
{
    volume_ensure_scanned();
    volume_lock();
    volume_entry_t *v = volume_by_id(id);
    os_status_t status = OS_STATUS_NOT_FOUND;
    if (v != NULL && (kept_percent >= 100u || v->info.disk >= disk_first_mapped() ||
                      (v->info.flags & VOLUME_FLAG_EFI) != 0u)) {
        status = OS_STATUS_INVALID_ARG;
    } else if (v != NULL && !volume_is_free(v)) {
        status = OS_STATUS_BUSY;
    } else if (v != NULL) {
        const volume_member_t member = {
            .disk = v->info.disk,
            .first_sector = v->info.first_sector,
            .sector_count = v->info.sector_count,
            .writable = (v->info.flags & VOLUME_FLAG_DISK_WRITABLE) != 0u,
        };
        const volume_info_t made = v->info;
        status = lvm_make_group(&member, kept_percent);
        volume_scan_locked(false);
        for (uint32_t slot = 0; status == OS_STATUS_OK && slot < mapped_disk_slots(); ++slot) {
            if (mapped_disk_touches(slot, made.disk, made.first_sector, made.sector_count)) {
                status = (os_status_t)(disk_first_mapped() + slot);
            }
        }
    }
    volume_unlock();
    return status;
}

void volume_note_written(uint32_t disk, uint64_t first_sector, uint64_t sector_count)
{
    volume_lock();
    for (uint32_t i = 0; i < g_volume_count; ++i) {
        volume_entry_t *v = &g_volumes[i];
        if (v->info.disk == disk && v->info.first_sector < first_sector + sector_count &&
            first_sector < v->info.first_sector + v->info.sector_count) {
            v->rewritten = true;
        }
    }
    volume_unlock();
}

static bool volume_range_in_use_locked(uint32_t disk, uint64_t first_sector,
                                       uint64_t sector_count)
{
    bool used = volume_range_is_mapped(disk, first_sector, sector_count);
    for (uint32_t i = 0; i < g_volume_count && !used; ++i) {
        const volume_info_t *info = &g_volumes[i].info;
        used = info->disk == disk &&
               (info->flags & (VOLUME_FLAG_MOUNTED | VOLUME_FLAG_SYSTEM)) != 0u &&
               info->first_sector < first_sector + sector_count &&
               first_sector < info->first_sector + info->sector_count;
    }
    return used;
}

bool volume_disk_in_use(uint32_t disk, uint64_t first_sector, uint64_t sector_count)
{
    volume_ensure_scanned();
    volume_lock();
    const bool used = volume_range_in_use_locked(disk, first_sector, sector_count);
    volume_unlock();
    return used;
}

bool volume_begin_raw_write(uint32_t disk, uint64_t first_sector, uint64_t sector_count)
{
    volume_lock();
    const bool used = volume_range_in_use_locked(disk, first_sector, sector_count);
    volume_unlock();
    if (!used) {
        volume_note_written(disk, first_sector, sector_count);
    }
    return !used;
}
