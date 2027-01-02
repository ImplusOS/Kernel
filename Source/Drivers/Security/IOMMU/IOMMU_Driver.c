#include "IOMMU_Port.h"

#define CACHE_LINE 64u

const driver_binary_t *g_api;
static const iommu_port_t *g_port;

uint64_t iommu_load(const uint8_t *at, uint32_t bytes)
{
    uint64_t value = 0u;
    for (uint32_t i = 0u; i < bytes; ++i) {
        value |= (uint64_t)at[i] << (8u * i);
    }
    return value;
}

void *iommu_pages(size_t pages, uint64_t *address)
{
    return g_api->platform.private_pages(pages, address);
}

void *iommu_aligned_pages(size_t pages, uint64_t *address)
{
    const uint64_t bytes = pages * IOMMU_PAGE;
    uint8_t *memory = (uint8_t *)iommu_pages(2u * pages, address);
    if (memory == NULL) {
        return NULL;
    }
    const uint64_t skip = (bytes - (*address & (bytes - 1u))) & (bytes - 1u);
    *address += skip;
    return memory + skip;
}

void iommu_flush(const volatile void *start, size_t bytes)
{
    const uintptr_t end = (uintptr_t)start + bytes;
    for (uintptr_t at = (uintptr_t)start & ~(uintptr_t)(CACHE_LINE - 1u); at < end;
         at += CACHE_LINE) {
#if defined(__x86_64__)
        __asm__ volatile("clflush (%0)" : : "r"(at) : "memory");
#else
        __asm__ volatile("dc civac, %0" : : "r"(at) : "memory");
#endif
    }
    g_api->hal.cpu_memory_barrier();
}

bool iommu_wait32(const volatile uint8_t *address, uint32_t mask, uint32_t wanted)
{
    for (uint32_t i = 0u; i < IOMMU_POLLS; ++i) {
        if ((mmio_read32((const volatile uint32_t *)address) & mask) == wanted) {
            return true;
        }
        g_api->hal.cpu_pause();
    }
    return false;
}

bool iommu_wait64(const volatile uint8_t *address, uint64_t mask, uint64_t wanted)
{
    for (uint32_t i = 0u; i < IOMMU_POLLS; ++i) {
        if ((mmio_read64((const volatile uint64_t *)address) & mask) == wanted) {
            return true;
        }
        g_api->hal.cpu_pause();
    }
    return false;
}

static bool start(void)
{
    if (!g_port->start()) {
        g_api->dbg.write_string("[iommu] this unit cannot be used: ");
        g_api->dbg.write_string(g_port->name);
        g_api->dbg.write_string("\n");
        return false;
    }
    return true;
}

static bool enable(void)
{
    const bool good = g_port->enable();
    g_api->dbg.write_string(good ? "[iommu] on: " : "[iommu] did not start: ");
    g_api->dbg.write_string(g_port->name);
    g_api->dbg.write_string("\n");
    return good;
}

static bool allow(uint64_t address, uint64_t bytes)
{
    const bool good = tables_add(address, bytes);
    if (!good) {
        tables_remove(address, bytes);
    }
    g_port->changed(!good);
    return good;
}

static void deny(uint64_t address, uint64_t bytes)
{
    tables_remove(address, bytes);
    g_port->changed(true);
}

static bool admit(uint8_t bus, uint8_t device, uint8_t function)
{
    return g_port->admit((uint32_t)bus << 8 | (uint32_t)device << 3 | function);
}

static uint32_t take_faults(driver_iommu_fault_t *faults, uint32_t capacity)
{
    return g_port->take_faults(faults, capacity);
}

static const char *name(void)
{
    return g_port->name;
}

static const driver_iommu_t g_iommu = {
    .start = start,
    .enable = enable,
    .allow = allow,
    .deny = deny,
    .admit = admit,
    .take_faults = take_faults,
    .name = name,
};

static const driver_module_descriptor_t g_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_IOMMU,
    .load_priority = 12u,
    .deps = { NULL },
    .driver_api = &g_iommu,
};

const driver_module_descriptor_t *driver_module_init(const driver_binary_t *api)
{
    static const iommu_port_t *const ports[] = { &g_vtd_port, &g_amd_port, &g_smmu_port };
    if (api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR || api->version_minor < 4u) {
        return NULL;
    }
    g_api = api;
    for (uint32_t i = 0u; i < sizeof(ports) / sizeof(ports[0]); ++i) {
        if (ports[i]->find()) {
            g_port = ports[i];
            driver_log(api, "iommu", "%s unit found", g_port->name);
            return &g_module;
        }
    }
    return NULL;
}
