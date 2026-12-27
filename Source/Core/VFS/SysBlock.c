#include "Core/VFS/SysBlock.h"

#include <stdio.h>
#include <string.h>

#include "Core/VFS/BlockFS.h"
#include "Platform/IO/IO.h"

#define BLOCK_ROOT  "/sys/block"
#define CLASS_ROOT  "/sys/class"
#define CLASS_BLOCK "/sys/class/block"
#define NUMBER_ROOT "/sys/dev/block"
#define PART_MAX    64u

typedef struct {
    char               name[32];
    char               parent[32];
    blockfs_location_t at;
    io_disk_info_t     disk;
} device_t;

static const char *const g_disk_files[] = {
    "alignment_offset", "dev", "diskseq", "removable", "ro", "size", "uevent",
};

static const char *const g_partition_files[] = {
    "alignment_offset", "dev", "partition", "ro", "size", "start", "uevent",
};

static const char *const g_queue_files[] = {
    "dax", "discard_max_bytes", "hw_sector_size", "logical_block_size", "minimum_io_size",
    "optimal_io_size", "physical_block_size", "rotational", "zoned",
};

static const char *below(const char *path, const char *root)
{
    const size_t length = strlen(root);
    if (strncmp(path, root, length) != 0 || (path[length] != '/' && path[length] != '\0')) {
        return NULL;
    }
    return path[length] == '/' ? path + length + 1u : path + length;
}

static bool describe(const char *name, device_t *out)
{
    memset(out, 0, sizeof(*out));
    char path[48];
    const int n = snprintf(path, sizeof(path), "/dev/%s", name);
    if (n < 0 || (size_t)n >= sizeof(path) || strlen(name) >= sizeof(out->name) ||
        !blockfs_locate(path, &out->at) || !disk_get_info(out->at.disk, &out->disk)) {
        return false;
    }
    strcpy(out->name, name);
    (void)snprintf(out->parent, sizeof(out->parent), "disk%u", out->at.disk);
    return true;
}

static bool device_by_index(uint32_t index, device_t *out)
{
    char name[32];
    return blockfs_name(index, name, sizeof(name)) && describe(name, out);
}

static bool take_part(const char **path, char *part)
{
    uint32_t length = 0u;
    while ((*path)[length] != '\0' && (*path)[length] != '/') {
        if (length + 1u >= PART_MAX) {
            return false;
        }
        part[length] = (*path)[length];
        ++length;
    }
    part[length] = '\0';
    *path += (*path)[length] == '/' ? length + 1u : length;
    return length != 0u;
}

static bool resolve(const char *path, device_t *device, const char **rest)
{
    const char *at = below(path, BLOCK_ROOT);
    char part[PART_MAX];
    if (at == NULL || !take_part(&at, part) || !describe(part, device) ||
        device->at.partition != 0u) {
        return false;
    }
    const char *next = at;
    device_t child;
    if (take_part(&next, part) && describe(part, &child) && child.at.partition != 0u &&
        child.at.disk == device->at.disk) {
        *device = child;
        at = next;
    }
    *rest = at;
    return true;
}

static uint32_t minor_of(const device_t *device)
{
    return blockfs_minor(device->at.disk, device->at.partition);
}

static int queue_value(const device_t *device, const char *name, char *out, uint32_t cap)
{
    const uint32_t sector = device->disk.sector_size != 0u ? device->disk.sector_size : 512u;
    static const char *const sector_sized[] = {
        "hw_sector_size", "logical_block_size", "minimum_io_size", "physical_block_size",
    };
    for (uint32_t i = 0u; i < sizeof(sector_sized) / sizeof(sector_sized[0]); ++i) {
        if (strcmp(name, sector_sized[i]) == 0) {
            return snprintf(out, cap, "%u\n", sector);
        }
    }
    if (strcmp(name, "zoned") == 0) {
        return snprintf(out, cap, "none\n");
    }
    for (uint32_t i = 0u; i < sizeof(g_queue_files) / sizeof(g_queue_files[0]); ++i) {
        if (strcmp(name, g_queue_files[i]) == 0) {
            return snprintf(out, cap, "0\n");
        }
    }
    return -1;
}

static int device_value(const device_t *device, const char *name, char *out, uint32_t cap)
{
    const bool whole = device->at.partition == 0u;
    if (strcmp(name, "alignment_offset") == 0 || (whole && strcmp(name, "removable") == 0)) {
        return snprintf(out, cap, "0\n");
    }
    if (strcmp(name, "dev") == 0) {
        return snprintf(out, cap, "%u:%u\n", BLOCKFS_MAJOR, minor_of(device));
    }
    if (strcmp(name, "ro") == 0) {
        return snprintf(out, cap, "%u\n",
                        (device->disk.flags & IO_DISK_FLAG_WRITABLE) == 0u ? 1u : 0u);
    }
    if (strcmp(name, "size") == 0) {
        return snprintf(out, cap, "%llu\n", (unsigned long long)device->at.sector_count);
    }
    if (whole && strcmp(name, "diskseq") == 0) {
        return snprintf(out, cap, "%u\n", device->at.disk + 1u);
    }
    if (!whole && strcmp(name, "start") == 0) {
        return snprintf(out, cap, "%llu\n", (unsigned long long)device->at.first_sector);
    }
    if (!whole && strcmp(name, "partition") == 0) {
        return snprintf(out, cap, "%u\n", device->at.partition);
    }
    if (strcmp(name, "uevent") == 0) {
        return snprintf(out, cap, "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nDEVTYPE=%s\nDISKSEQ=%u\n",
                        BLOCKFS_MAJOR, minor_of(device), device->name,
                        whole ? "disk" : "partition", device->at.disk + 1u);
    }
    return -1;
}

bool sys_block_text(const char *path, char *out, uint32_t cap)
{
    device_t device;
    const char *rest = NULL;
    if (!resolve(path, &device, &rest) || *rest == '\0') {
        return false;
    }
    const char *queue = device.at.partition == 0u ? below(rest, "queue") : NULL;
    const int n = queue != NULL ? queue_value(&device, queue, out, cap)
                                : device_value(&device, rest, out, cap);
    return n > 0 && (uint32_t)n < cap;
}

static bool find_by_number(const char *text, device_t *out)
{
    char wanted[24];
    for (uint32_t i = 0u; device_by_index(i, out); ++i) {
        (void)snprintf(wanted, sizeof(wanted), "%u:%u", BLOCKFS_MAJOR, minor_of(out));
        if (strcmp(wanted, text) == 0) {
            return true;
        }
    }
    return false;
}

bool sys_block_link(const char *path, char *out, uint32_t cap)
{
    device_t device;
    const char *name = below(path, CLASS_BLOCK);
    const char *number = below(path, NUMBER_ROOT);
    const bool found = (name != NULL && *name != '\0' && describe(name, &device)) ||
                       (number != NULL && *number != '\0' && find_by_number(number, &device));
    if (!found) {
        return false;
    }
    const bool whole = device.at.partition == 0u;
    const int n = snprintf(out, cap, "../../block/%s%s%s", device.parent, whole ? "" : "/",
                           whole ? "" : device.name);
    return n > 0 && (uint32_t)n < cap;
}

bool sys_block_owns(const char *path)
{
    return below(path, BLOCK_ROOT) != NULL || below(path, CLASS_BLOCK) != NULL ||
           below(path, NUMBER_ROOT) != NULL || strcmp(path, CLASS_ROOT) == 0;
}

bool sys_block_is_directory(const char *path)
{
    if (strcmp(path, BLOCK_ROOT) == 0 || strcmp(path, CLASS_ROOT) == 0 ||
        strcmp(path, CLASS_BLOCK) == 0 || strcmp(path, NUMBER_ROOT) == 0) {
        return true;
    }
    device_t device;
    const char *rest = NULL;
    return resolve(path, &device, &rest) &&
           (*rest == '\0' || (device.at.partition == 0u && strcmp(rest, "queue") == 0));
}

static bool name_entry(vfs_dirent_t *out, const char *name, bool directory)
{
    memset(out, 0, sizeof(*out));
    strncpy(out->name, name, sizeof(out->name) - 1u);
    out->is_directory = directory;
    return true;
}

static bool device_entry(const device_t *device, uint32_t index, vfs_dirent_t *out)
{
    const bool whole = device->at.partition == 0u;
    const char *const *files = whole ? g_disk_files : g_partition_files;
    const uint32_t count = whole ? sizeof(g_disk_files) / sizeof(g_disk_files[0])
                                 : sizeof(g_partition_files) / sizeof(g_partition_files[0]);
    if (index < count) {
        return name_entry(out, files[index], false);
    }
    index -= count;
    if (!whole) {
        return false;
    }
    if (index-- == 0u) {
        return name_entry(out, "queue", true);
    }
    device_t child;
    for (uint32_t i = 0u; device_by_index(i, &child); ++i) {
        if (child.at.partition != 0u && child.at.disk == device->at.disk && index-- == 0u) {
            return name_entry(out, child.name, true);
        }
    }
    return false;
}

bool sys_block_entry(const char *path, uint32_t index, vfs_dirent_t *out)
{
    device_t device;
    if (strcmp(path, CLASS_ROOT) == 0) {
        static const char *const classes[] = { "block", "power_supply", "rtc", "thermal" };
        return index < sizeof(classes) / sizeof(classes[0]) &&
               name_entry(out, classes[index], true);
    }
    if (strcmp(path, BLOCK_ROOT) == 0) {
        return device_by_index(index, &device) && device.at.partition == 0u &&
               name_entry(out, device.name, true);
    }
    if (strcmp(path, CLASS_BLOCK) == 0) {
        return device_by_index(index, &device) && name_entry(out, device.name, false);
    }
    if (strcmp(path, NUMBER_ROOT) == 0) {
        char number[24];
        if (!device_by_index(index, &device)) {
            return false;
        }
        (void)snprintf(number, sizeof(number), "%u:%u", BLOCKFS_MAJOR, minor_of(&device));
        return name_entry(out, number, false);
    }
    const char *rest = NULL;
    if (!resolve(path, &device, &rest)) {
        return false;
    }
    if (*rest == '\0') {
        return device_entry(&device, index, out);
    }
    return device.at.partition == 0u && strcmp(rest, "queue") == 0 &&
           index < sizeof(g_queue_files) / sizeof(g_queue_files[0]) &&
           name_entry(out, g_queue_files[index], false);
}
