/*
 * ExtFS_Driver.ELF: the fs_module_ops_t the kernel's FS bridge mounts at
 * EXTFS_MOUNT_PREFIX, and the extfs_plat_* functions the rest of the
 * driver runs on, made of the kernel's driver API (DriverBinary.h).
 */

#include "ExtFS.h"
#include "ExtFS_Ops.h"

#include "Drivers/Module/DriverBinary.h"
#include "kernel/interfaces/fs_module_ops.h"

static const driver_binary_t *g_api;

/* ---- what the compiler and the rest of the driver expect of libc ---- */

void *memcpy(void *dst, const void *src, size_t n)
{
    return g_api->mem.memcpy(dst, src, n);
}

void *memset(void *dst, int c, size_t n)
{
    return g_api->mem.memset(dst, c, n);
}

__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0u) {
        return dst;
    }
    if (d < s || d >= s + n) {
        return g_api->mem.memcpy(dst, src, n);
    }
    while (n > 0u) {
        --n;
        d[n] = s[n];
    }
    return dst;
}

__attribute__((optimize("no-tree-loop-distribute-patterns")))
int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    for (size_t i = 0; i < n; ++i) {
        if (x[i] != y[i]) {
            return x[i] < y[i] ? -1 : 1;
        }
    }
    return 0;
}

/* ---- platform ---- */

uint32_t extfs_plat_disk_count(bool scan_all)
{
    (void)scan_all;
    return g_api->disk.count != NULL ? g_api->disk.count() : 0u;
}

bool extfs_plat_disk_info(uint32_t disk, uint32_t *sector_size, uint64_t *sectors,
                          bool *writable)
{
    uint64_t bytes = 0;
    uint32_t flags = 0;
    if (g_api->disk.info == NULL ||
        !g_api->disk.info(disk, sector_size, &bytes, &flags)) {
        return false;
    }
    *sectors = bytes / 512u;
    *writable = (flags & DRIVER_DISK_FLAG_WRITABLE) != 0u;
    return true;
}

bool extfs_plat_disk_read(uint32_t disk, uint64_t lba, void *buffer, uint32_t sectors)
{
    return g_api->disk.read(disk, lba, (uint8_t *)buffer, sectors);
}

bool extfs_plat_disk_write(uint32_t disk, uint64_t lba, const void *buffer,
                           uint32_t sectors)
{
    return g_api->disk.write(disk, lba, (const uint8_t *)buffer, sectors);
}

void *extfs_plat_malloc(size_t size)
{
    return g_api->mem.malloc(size);
}

void extfs_plat_free(void *ptr)
{
    if (ptr != NULL) {
        g_api->mem.free(ptr);
    }
}

int64_t extfs_plat_time_ns(void)
{
    return g_api->timer.realtime_ns != NULL ? g_api->timer.realtime_ns() : 0;
}

void extfs_plat_log(const char *line)
{
    g_api->dbg.write_string(line);
    g_api->dbg.write_string("\n");
}

/* One lock for the whole driver. It is held across disk I/O, which the
 * block layer itself does under a spinlock too; waiters spin. */
static volatile int g_lock;

void extfs_plat_lock(void)
{
    while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE) != 0) {
        while (__atomic_load_n(&g_lock, __ATOMIC_RELAXED) != 0) {
            g_api->hal.cpu_pause();
        }
    }
}

void extfs_plat_unlock(void)
{
    __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE);
}

/* ---- the module ---- */

static const fs_module_ops_t g_extfs_ops = {
    .fs_type        = "ext4",
    .media_kind     = VFS_MEDIA_KIND_DISK,
    .handle_size    = (uint32_t)sizeof(extfs_handle_t),
    .init           = extfs_op_init,
    .find_file      = extfs_op_find_file,
    .creat          = extfs_op_creat,
    .mkdir          = extfs_op_mkdir,
    .unlink         = extfs_op_unlink,
    .read_file      = extfs_op_read_file,
    .write_file     = extfs_op_write_file,
    .read_at        = extfs_op_read_at,
    .write_at       = extfs_op_write_at,
    .truncate       = extfs_op_truncate,
    .get_file_size  = extfs_op_get_file_size,
    .release        = extfs_op_release,
    .opendir        = extfs_op_opendir,
    .readdir        = extfs_op_readdir,
    .closedir       = extfs_op_closedir,
    /* No probe_media: the block layer asks that to pick the boot medium,
     * and an ext volume is never one. */
    .probe_media    = NULL,
    .get_times      = extfs_op_get_times,
    .set_times      = extfs_op_set_times,
    .mount_prefix   = EXTFS_MOUNT_PREFIX,
    .open           = extfs_op_open,
    .symlink        = extfs_op_symlink,
    .readlink       = extfs_op_readlink,
    .set_mode       = extfs_op_set_mode,
    .get_mode       = extfs_op_get_mode,
    .rename         = extfs_op_rename,
    .creat_excl     = extfs_op_creat_excl,
    .sync           = extfs_op_sync,
    .get_space      = extfs_op_get_space,
};

static void extfs_module_shutdown(void)
{
    extfs_op_shutdown();
}

static const driver_module_descriptor_t g_extfs_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_FILESYSTEM,
    .load_priority = 110u,
    .deps = { NULL },
    .driver_api = &g_extfs_ops,
    .shutdown = extfs_module_shutdown,
};

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    if (api == NULL ||
        (api->version_major == DRIVER_API_VERSION_MAJOR &&
         api->version_minor < 7u) ||
        api->mem.malloc == NULL || api->mem.free == NULL ||
        api->mem.memcpy == NULL || api->mem.memset == NULL ||
        api->disk.count == NULL || api->disk.info == NULL ||
        api->disk.read == NULL || api->disk.write == NULL) {
        return NULL;
    }
    g_api = api;
    g_lock = 0;
    return &g_extfs_module;
}
