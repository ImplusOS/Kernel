#include "FatVolume.h"

#include "Drivers/Module/DriverBinary.h"
#include "Kernel/Interfaces/FS_ModuleOps.h"

static const driver_binary_t *g_api;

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

size_t strlen(const char *text)
{
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}

int strncmp(const char *a, const char *b, size_t n)
{
    for (; n != 0u; --n, ++a, ++b) {
        if (*a != *b || *a == '\0') {
            return (int)(uint8_t)*a - (int)(uint8_t)*b;
        }
    }
    return 0;
}

int strcmp(const char *a, const char *b)
{
    return strncmp(a, b, SIZE_MAX);
}

void fatv_plat_report(const fatv_volume_t *v)
{
    const char *kind = v->kind == FATV_EXFAT   ? "exFAT"
                       : v->kind == FATV_FAT32 ? "FAT32"
                       : v->kind == FATV_FAT16 ? "FAT16" : "FAT12";
    driver_log(g_api, "fat-volume", "%s: %s, %u clusters of %u bytes, %s", v->name, kind,
               v->cluster_total, v->cluster_bytes, v->read_only ? "read-only" : "writable");
}

bool fatv_plat_read(uint32_t disk, uint64_t sector, void *buffer, uint32_t sectors)
{
    return g_api->disk.read(disk, sector, (uint8_t *)buffer, sectors);
}

bool fatv_plat_write(uint32_t disk, uint64_t sector, const void *buffer, uint32_t sectors)
{
    return g_api->disk.write(disk, sector, (const uint8_t *)buffer, sectors);
}

void *fatv_plat_malloc(size_t size)
{
    return g_api->mem.malloc(size);
}

void fatv_plat_free(void *memory)
{
    if (memory != NULL) {
        g_api->mem.free(memory);
    }
}

int64_t fatv_plat_time_ns(void)
{
    return g_api->timer.realtime_ns != NULL ? g_api->timer.realtime_ns() : 0;
}

static volatile int g_lock;

void fatv_plat_lock(void)
{
    while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE) != 0) {
        while (__atomic_load_n(&g_lock, __ATOMIC_RELAXED) != 0) {
            g_api->hal.cpu_pause();
        }
    }
}

void fatv_plat_unlock(void)
{
    __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE);
}

static void fatv_module_shutdown(void)
{
    g_fatv_ops.sync();
}

static const driver_module_descriptor_t g_fatv_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_FILESYSTEM,
    .load_priority = 111u,
    .deps = { NULL },
    .driver_api = &g_fatv_ops,
    .shutdown = fatv_module_shutdown,
};

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    if (api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR ||
        api->mem.malloc == NULL || api->mem.free == NULL ||
        api->mem.memcpy == NULL || api->mem.memset == NULL ||
        api->disk.count == NULL || api->disk.info == NULL ||
        api->disk.read == NULL || api->disk.write == NULL) {
        return NULL;
    }
    g_api = api;
    g_lock = 0;
    return &g_fatv_module;
}
