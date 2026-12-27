#include "Core/VFS/VFS.h"

#include <string.h>

#include "Core/Sync/Spinlock.h"
#include "Core/VFS/Fuse/FuseFS.h"
#include "Core/VFS/MountTable.h"
#include "Kernel/VolumeInfo.h"

#define DEVICES_MAX     200u
#define DEVICE_ROOT_MAX 48u

static char g_device_roots[DEVICES_MAX][DEVICE_ROOT_MAX];
static uint32_t g_device_count;
static spinlock_t g_devices_lock;

static size_t length_under(const char *path, const char *root)
{
    const size_t length = strlen(root);
    return strncmp(path, root, length) == 0 && (path[length] == '/' || path[length] == '\0')
               ? length : 0u;
}

static size_t root_length(const char *path)
{
    static const char *const one_per_child[] = {
        VOLUME_MOUNT_ROOT, FUSE_FS_PREFIX, MOUNT_TMPFS_ROOT,
    };
    for (uint32_t i = 0u; i < sizeof(one_per_child) / sizeof(one_per_child[0]); ++i) {
        size_t length = length_under(path, one_per_child[i]);
        if (length != 0u && path[length] == '/') {
            do {
                ++length;
            } while (path[length] != '/' && path[length] != '\0');
            return length;
        }
    }
    size_t best = 0u;
    for (int i = 0; i < vfs_driver_count_get(); ++i) {
        const vfs_driver_t *driver = vfs_driver_get_by_index(i);
        const size_t length = driver != NULL && driver->prefix != NULL && driver->prefix[0] != '\0'
                                  ? length_under(path, driver->prefix) : 0u;
        best = length > best ? length : best;
    }
    return best;
}

uint32_t vfs_device_of_source(const char *path)
{
    size_t length = root_length(path);
    if (length == 0u) {
        return 1u;
    }
    if (length >= DEVICE_ROOT_MAX) {
        length = DEVICE_ROOT_MAX - 1u;
    }
    const uint64_t flags = irq_save_disable();
    spinlock_lock(&g_devices_lock);
    uint32_t i = 0u;
    while (i < g_device_count && (strncmp(g_device_roots[i], path, length) != 0 ||
                                  g_device_roots[i][length] != '\0')) {
        ++i;
    }
    if (i == g_device_count && i < DEVICES_MAX) {
        memcpy(g_device_roots[i], path, length);
        g_device_roots[i][length] = '\0';
        ++g_device_count;
    }
    spinlock_unlock(&g_devices_lock);
    irq_restore(flags);
    return i + 2u;
}

uint32_t vfs_device_number(const char *path)
{
    char moved[MOUNT_PATH_MAX];
    bool read_only = false;
    return vfs_device_of_source(mount_translate(path, moved, sizeof(moved), &read_only) ? moved
                                                                                         : path);
}

uint32_t vfs_mount_id(const char *path)
{
    const uint32_t id = mount_id_of(path);
    return id != 0u ? id : vfs_device_of_source(path);
}
