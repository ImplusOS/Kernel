#include "Core/VFS/BlockFS.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Core/Usercopy/Usercopy.h"
#include "Core/VFS/Volume.h"
#include "Kernel/Status.h"
#include "Platform/IO/IO.h"

#define BLOCKFS_NODES       128u
#define BLOCKFS_SECTOR      512u
#define BLOCKFS_RUN_SECTORS 128u
#define BLOCKFS_WRITABLE    1u
#define BLOCKFS_O_ACCMODE   3u

#define BLKROGET         0x125Eu
#define BLKRRPART        0x125Fu
#define BLKGETSIZE       0x1260u
#define BLKFLSBUF        0x1261u
#define BLKSSZGET        0x1268u
#define BLKIOMIN         0x1278u
#define BLKIOOPT         0x1279u
#define BLKALIGNOFF      0x127Au
#define BLKPBSZGET       0x127Bu
#define BLKDISCARDZEROES 0x127Cu
#define BLKBSZGET        0x80081270u
#define BLKBSZSET        0x40081271u
#define BLOCK_SIZE_MAX   4096u
#define BLKGETSIZE64     0x80081272u
#define BLKGETDISKSEQ    0x80081280u

typedef struct {
    uint32_t disk;
    uint32_t partition;
    uint32_t writers;
    uint32_t used;
    uint32_t block_size;
    uint64_t first_sector;
    uint64_t sector_count;
} blockfs_node_t;

static blockfs_node_t g_nodes[BLOCKFS_NODES];
static spinlock_t     g_nodes_lock;

static bool parse_number(const char **text, uint32_t *out)
{
    const char *p = *text;
    uint32_t value = 0;
    if (*p < '0' || *p > '9') {
        return false;
    }
    while (*p >= '0' && *p <= '9' && value < 100000u) {
        value = value * 10u + (uint32_t)(*p++ - '0');
    }
    *text = p;
    *out = value;
    return true;
}

static bool parse_path(const char *path, uint32_t *disk, uint32_t *partition)
{
    static const char prefix[] = BLOCKFS_PREFIX;
    if (path == NULL || strncmp(path, prefix, sizeof(prefix) - 1u) != 0) {
        return false;
    }
    const char *p = path + sizeof(prefix) - 1u;
    *partition = 0u;
    if (!parse_number(&p, disk)) {
        return false;
    }
    if (*p == 'p') {
        ++p;
        if (!parse_number(&p, partition) || *partition == 0u) {
            return false;
        }
    }
    return *p == '\0';
}

static bool locate(uint32_t disk, uint32_t partition, uint64_t *first, uint64_t *count)
{
    if (partition == 0u) {
        io_disk_info_t info;
        if (!disk_get_info(disk, &info)) {
            return false;
        }
        *first = 0u;
        *count = info.total_bytes / BLOCKFS_SECTOR;
        return *count != 0u;
    }
    volume_info_t volume;
    for (uint32_t i = 0; volume_get(i, &volume); ++i) {
        if (volume.disk == disk && volume.partition == partition) {
            *first = volume.first_sector;
            *count = volume.sector_count;
            return true;
        }
    }
    return false;
}

bool blockfs_locate(const char *path, blockfs_location_t *out)
{
    return parse_path(path, &out->disk, &out->partition) &&
           locate(out->disk, out->partition, &out->first_sector, &out->sector_count);
}

uint32_t blockfs_minor(uint32_t disk, uint32_t partition)
{
    return disk * 128u + partition;
}

static blockfs_node_t *node_intern(uint32_t disk, uint32_t partition, uint64_t first,
                                   uint64_t count)
{
    blockfs_node_t *found = NULL;
    blockfs_node_t *spare = NULL;
    spinlock_lock(&g_nodes_lock);
    for (uint32_t i = 0; i < BLOCKFS_NODES && found == NULL; ++i) {
        blockfs_node_t *node = &g_nodes[i];
        if (node->used == 0u) {
            spare = spare != NULL ? spare : node;
        } else if (node->disk == disk && node->partition == partition &&
                   node->first_sector == first && node->sector_count == count) {
            found = node;
        }
    }
    if (found == NULL && spare != NULL) {
        *spare = (blockfs_node_t){ .disk = disk, .partition = partition, .used = 1u,
                                   .first_sector = first, .sector_count = count };
        found = spare;
    }
    spinlock_unlock(&g_nodes_lock);
    return found;
}

static blockfs_node_t *node_of(const vfs_file_t *file)
{
    return file != NULL ? (blockfs_node_t *)((uintptr_t)file->driver_data &
                                             ~(uintptr_t)BLOCKFS_WRITABLE)
                        : NULL;
}

static bool blockfs_find_file(const char *path, vfs_file_t *out_file)
{
    uint32_t disk = 0;
    uint32_t partition = 0;
    uint64_t first = 0;
    uint64_t count = 0;
    if (!parse_path(path, &disk, &partition) || !locate(disk, partition, &first, &count)) {
        return false;
    }
    blockfs_node_t *node = node_intern(disk, partition, first, count);
    if (node == NULL) {
        return false;
    }
    out_file->internal_id = (uint64_t)(uintptr_t)node;
    out_file->size = count * BLOCKFS_SECTOR;
    out_file->driver_data = node;
    return true;
}

static bool blockfs_open_file(vfs_file_t *file, uint64_t flags)
{
    blockfs_node_t *node = node_of(file);
    if (node == NULL) {
        return false;
    }
    if ((flags & BLOCKFS_O_ACCMODE) == 0u) {
        return true;
    }
    __atomic_add_fetch(&node->writers, 1u, __ATOMIC_ACQ_REL);
    if (volume_disk_in_use(node->disk, node->first_sector, node->sector_count)) {
        __atomic_sub_fetch(&node->writers, 1u, __ATOMIC_ACQ_REL);
        return false;
    }
    file->driver_data = (void *)((uintptr_t)node | BLOCKFS_WRITABLE);
    return true;
}

static bool blockfs_close_file(vfs_file_t *file)
{
    blockfs_node_t *node = node_of(file);
    if (node != NULL && ((uintptr_t)file->driver_data & BLOCKFS_WRITABLE) != 0u) {
        file->driver_data = node;
        volume_note_written(node->disk, node->first_sector, node->sector_count);
        __atomic_sub_fetch(&node->writers, 1u, __ATOMIC_ACQ_REL);
    }
    return true;
}

bool blockfs_has_writer(uint32_t disk, uint64_t first_sector, uint64_t sector_count)
{
    for (uint32_t i = 0; i < BLOCKFS_NODES; ++i) {
        const blockfs_node_t *node = &g_nodes[i];
        if (node->used != 0u && node->disk == disk &&
            __atomic_load_n(&node->writers, __ATOMIC_ACQUIRE) != 0u &&
            node->first_sector < first_sector + sector_count &&
            first_sector < node->first_sector + node->sector_count) {
            return true;
        }
    }
    return false;
}

static bool block_io(const blockfs_node_t *node, uint64_t offset, uint8_t *read_buffer,
                     const uint8_t *write_buffer, uint32_t size)
{
    const uint64_t bytes = node->sector_count * BLOCKFS_SECTOR;
    if (offset > bytes || size > bytes - offset) {
        return false;
    }
    uint8_t *run = (uint8_t *)malloc(BLOCKFS_RUN_SECTORS * BLOCKFS_SECTOR);
    if (run == NULL) {
        return false;
    }
    bool ok = true;
    while (size != 0u && ok) {
        const uint64_t sector = node->first_sector + offset / BLOCKFS_SECTOR;
        const uint32_t skip = (uint32_t)(offset % BLOCKFS_SECTOR);
        const uint32_t room = BLOCKFS_RUN_SECTORS * BLOCKFS_SECTOR - skip;
        const uint32_t part = size < room ? size : room;
        const uint32_t sectors = (skip + part + BLOCKFS_SECTOR - 1u) / BLOCKFS_SECTOR;
        const bool whole = skip == 0u && part % BLOCKFS_SECTOR == 0u;
        if (read_buffer != NULL || !whole) {
            ok = disk_read_on(node->disk, sector, run, sectors);
        }
        if (ok && read_buffer != NULL) {
            memcpy(read_buffer, run + skip, part);
            read_buffer += part;
        } else if (ok) {
            memcpy(run + skip, write_buffer, part);
            ok = disk_write_on(node->disk, sector, run, sectors);
            write_buffer += part;
        }
        offset += part;
        size -= part;
    }
    free(run);
    return ok;
}

static bool blockfs_read_at(vfs_file_t *file, uint64_t offset, uint8_t *buffer, uint32_t size)
{
    const blockfs_node_t *node = node_of(file);
    return node != NULL && buffer != NULL && block_io(node, offset, buffer, NULL, size);
}

static bool blockfs_write_at(vfs_file_t *file, uint64_t offset, const uint8_t *buffer,
                             uint32_t size)
{
    const blockfs_node_t *node = node_of(file);
    return node != NULL && buffer != NULL &&
           ((uintptr_t)file->driver_data & BLOCKFS_WRITABLE) != 0u &&
           block_io(node, offset, NULL, buffer, size);
}

static bool blockfs_truncate(vfs_file_t *file, uint64_t new_size)
{
    (void)new_size;
    return node_of(file) != NULL;
}

static uint64_t blockfs_get_file_size(vfs_file_t *file)
{
    const blockfs_node_t *node = node_of(file);
    return node != NULL ? node->sector_count * BLOCKFS_SECTOR : 0u;
}

static int64_t put_u32(uint64_t arg, uint32_t value)
{
    return copy_to_user((void *)(uintptr_t)arg, &value, sizeof(value)) == 0u
               ? 0 : (int64_t)OS_STATUS_FAULT;
}

static int64_t put_u64(uint64_t arg, uint64_t value)
{
    return copy_to_user((void *)(uintptr_t)arg, &value, sizeof(value)) == 0u
               ? 0 : (int64_t)OS_STATUS_FAULT;
}

static int64_t set_block_size(blockfs_node_t *node, uint64_t arg, uint32_t sector_size)
{
    uint32_t size = 0u;
    if (copy_from_user(&size, (const void *)(uintptr_t)arg, sizeof(size)) != 0u) {
        return (int64_t)OS_STATUS_FAULT;
    }
    if (size < sector_size || size > BLOCK_SIZE_MAX || (size & (size - 1u)) != 0u) {
        return (int64_t)OS_STATUS_INVALID_ARG;
    }
    __atomic_store_n(&node->block_size, size, __ATOMIC_RELEASE);
    return 0;
}

static int64_t blockfs_ioctl(vfs_file_t *file, uint64_t request, uint64_t arg)
{
    blockfs_node_t *node = node_of(file);
    io_disk_info_t info;
    if (node == NULL || !disk_get_info(node->disk, &info)) {
        return (int64_t)OS_STATUS_IO_ERROR;
    }
    const uint32_t sector_size = info.sector_size != 0u ? info.sector_size : BLOCKFS_SECTOR;
    switch (request) {
        case BLKROGET:
            return put_u32(arg, (info.flags & IO_DISK_FLAG_WRITABLE) == 0u ? 1u : 0u);
        case BLKRRPART:
            return node->partition == 0u ? (int64_t)volume_rescan(false)
                                         : (int64_t)OS_STATUS_INVALID_ARG;
        case BLKGETSIZE:
            return put_u64(arg, node->sector_count);
        case BLKGETSIZE64:
            return put_u64(arg, node->sector_count * BLOCKFS_SECTOR);
        case BLKGETDISKSEQ:
            return put_u64(arg, (uint64_t)node->disk + 1u);
        case BLKSSZGET:
        case BLKPBSZGET:
        case BLKIOMIN:
            return put_u32(arg, sector_size);
        case BLKBSZGET:
            return put_u32(arg, node->block_size != 0u ? node->block_size : BLOCK_SIZE_MAX);
        case BLKBSZSET:
            return set_block_size(node, arg, sector_size);
        case BLKIOOPT:
        case BLKALIGNOFF:
        case BLKDISCARDZEROES:
            return put_u32(arg, 0u);
        case BLKFLSBUF:
            return 0;
        default:
            return -25;
    }
}

static int32_t blockfs_get_mode(const char *path, vfs_file_t *file)
{
    uint32_t disk = 0;
    uint32_t partition = 0;
    return file != NULL || parse_path(path, &disk, &partition) ? 0600 : -1;
}

static bool blockfs_get_owner(const char *path, vfs_file_t *file, uint32_t *uid_out,
                              uint32_t *gid_out)
{
    (void)path;
    (void)file;
    *uid_out = 0u;
    *gid_out = 0u;
    return true;
}

static const vfs_driver_t g_blockfs_driver = {
    .fs_type       = "blockfs",
    .media_kind    = VFS_MEDIA_KIND_PSEUDO,
    .block_device  = true,
    .find_file     = blockfs_find_file,
    .open_file     = blockfs_open_file,
    .close_file    = blockfs_close_file,
    .read_at       = blockfs_read_at,
    .write_at      = blockfs_write_at,
    .truncate      = blockfs_truncate,
    .get_file_size = blockfs_get_file_size,
    .dev_ioctl     = blockfs_ioctl,
    .get_mode      = blockfs_get_mode,
    .get_owner     = blockfs_get_owner,
};

const vfs_driver_t *blockfs_get_vfs_driver(void)
{
    return &g_blockfs_driver;
}

static void append_number(char *out, uint32_t cap, uint32_t *pos, uint32_t value)
{
    char digits[10];
    uint32_t count = 0;
    do {
        digits[count++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    while (count != 0u && *pos + 1u < cap) {
        out[(*pos)++] = digits[--count];
    }
    out[*pos] = '\0';
}

bool blockfs_name(uint32_t index, char *out, uint32_t cap)
{
    static const char base[] = "disk";
    const uint32_t disks = disk_get_count();
    io_disk_info_t info;
    uint32_t skip = index;
    uint32_t disk = 0;
    uint32_t partition = 0;
    while (disk < disks && ((disk >= disk_first_mapped() && !disk_get_info(disk, &info)) ||
                            skip-- != 0u)) {
        ++disk;
    }
    if (disk == disks) {
        volume_info_t volume;
        bool found = false;
        for (uint32_t i = 0; !found && volume_get(i, &volume); ++i) {
            found = volume.partition != 0u && skip-- == 0u;
        }
        if (!found) {
            return false;
        }
        disk = volume.disk;
        partition = volume.partition;
    }
    if (cap < sizeof(base)) {
        return false;
    }
    memcpy(out, base, sizeof(base));
    uint32_t pos = sizeof(base) - 1u;
    append_number(out, cap, &pos, disk);
    if (partition != 0u && pos + 1u < cap) {
        out[pos++] = 'p';
        append_number(out, cap, &pos, partition);
    }
    return true;
}

bool blockfs_file_rdev(const vfs_file_t *file, uint64_t *rdev_out)
{
    if (file == NULL || file->fs_driver == NULL || !file->fs_driver->block_device) {
        return false;
    }
    const blockfs_node_t *node = node_of(file);
    const uint64_t minor = blockfs_minor(node->disk, node->partition);
    *rdev_out = (minor & 0xFFu) | ((uint64_t)BLOCKFS_MAJOR << 8) | ((minor & ~0xFFull) << 12);
    return true;
}
