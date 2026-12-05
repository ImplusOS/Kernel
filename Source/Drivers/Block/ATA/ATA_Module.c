/*
 * ATA_Driver.ELF -- legacy IDE (ATA/ATAPI, PIO) as a block provider.
 *
 * The controller lives at the PC's ISA compatibility ports (0x1F0/0x170) or
 * at the I/O BARs of a PCI IDE function in native mode. This code used to be
 * linked into the kernel (Platform/io/Protocol/ATA) and tried as a fallback
 * by IO_Main.c; as a module it registers with BlockManager like AHCI, NVMe
 * and VirtIO-Blk, so the boot-device search and the disk list reach it the
 * same way. It is preloaded at every boot and finds nothing on a machine
 * without IDE (the absent channels read back 0xFF). Port I/O is an x86
 * notion: on arm64 the module loads but reports no controller.
 */
#include "Drivers/Module/DriverBinary.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static const driver_binary_t *g_module_api;

static inline void outb(uint16_t port, uint8_t value)
{
    g_module_api->hal.io_out8(port, value);
}

static inline uint8_t inb(uint16_t port)
{
    return g_module_api->hal.io_in8(port);
}

static inline void outw(uint16_t port, uint16_t value)
{
    g_module_api->hal.io_out16(port, value);
}

static inline uint16_t inw(uint16_t port)
{
    return g_module_api->hal.io_in16(port);
}

static inline void outsw(uint16_t port, const void *addr, int count)
{
    g_module_api->hal.io_outsw(port, addr, (uint32_t)count);
}

static uint32_t ata_module_pci_read(uint8_t bus, uint8_t device,
                                    uint8_t function, uint8_t offset)
{
    return g_module_api->pci.read_config(bus, device, function, offset);
}

static void ata_module_pci_write(uint8_t bus, uint8_t device,
                                 uint8_t function, uint8_t offset,
                                 uint32_t value)
{
    g_module_api->pci.write_config(bus, device, function, offset, value);
}

static void *ata_module_memcpy(void *dst, const void *src, size_t bytes)
{
    return g_module_api->mem.memcpy(dst, src, bytes);
}

#define pci_read_config  ata_module_pci_read
#define pci_write_config ata_module_pci_write
#define memcpy           ata_module_memcpy

#include "ATA_Protocol.c"

#undef pci_read_config
#undef pci_write_config
#undef memcpy

/* The first PCI function of class 01h/01h (IDE), from the kernel's
 * enumerated list rather than a sweep of configuration space (see
 * driver_pci_find_class() for why); any programming interface. */
bool ata_find_ide_controller(uint8_t *bus, uint8_t *dev, uint8_t *func)
{
    if (g_module_api->pci.get_device_count == NULL ||
        g_module_api->pci.get_device == NULL) {
        return false;
    }
    uint32_t count = g_module_api->pci.get_device_count();
    for (uint32_t i = 0u; i < count; ++i) {
        driver_pci_device_t pci;
        if (!g_module_api->pci.get_device(i, &pci)) {
            continue;
        }
        if (pci.class_code == 0x01u && pci.subclass == 0x01u) {
            *bus = pci.bus;
            *dev = pci.device;
            *func = pci.function;
            return true;
        }
    }
    return false;
}

static bool module_init(void)
{
#if defined(PLATFORM_ARM64)
    return false; /* no port I/O space, so no compatibility-mode IDE */
#else
    return ata_init(0u);
#endif
}

static uint32_t module_get_device_count(void)
{
    return ata_get_device_count();
}

static bool module_get_info(uint32_t index, driver_block_info_t *out)
{
    if (out == NULL || index >= g_ata_device_count) {
        return false;
    }
    uint64_t bytes = g_ata_devices[index].total_bytes;
    if (bytes < 512u) {
        return false;
    }
    g_module_api->mem.memset(out, 0, sizeof(*out));
    out->block_count = bytes / 512u;
    out->logical_block_size = 512u;
    out->physical_block_size = g_ata_devices[index].is_atapi ? 2048u : 512u;
    out->flags = g_ata_devices[index].is_atapi ? 0u : DRIVER_BLOCK_FLAG_WRITABLE;
    out->transport = DRIVER_BLOCK_TRANSPORT_ATA;
    const char model[] = "ATA disk";
    g_module_api->mem.memcpy(out->model, model, sizeof(model));
    return true;
}

static bool module_read(uint32_t index, uint64_t lba, void *buffer,
                        uint32_t count)
{
    return ata_select_device(index) &&
           ata_read(lba, (uint8_t *)buffer, count);
}

static bool module_write(uint32_t index, uint64_t lba, const void *buffer,
                         uint32_t count)
{
    return ata_select_device(index) &&
           ata_write(lba, (const uint8_t *)buffer, count);
}

static bool module_flush(uint32_t index)
{
    (void)index;
    return true; /* PIO writes complete before ata_write() returns */
}

static const driver_storage_t g_storage = {
    .name = "ata",
    .priority = 50u,
    .init = module_init,
    .is_ready = ata_is_working,
    .get_device_count = module_get_device_count,
    .get_info = module_get_info,
    .read_blocks = module_read,
    .write_blocks = module_write,
    .flush = module_flush,
    .transport = DRIVER_BLOCK_TRANSPORT_ATA,
};

static void module_shutdown(void)
{
    g_disk_io_working = false;
    g_ata_device_count = 0u;
}

static const driver_module_descriptor_t g_module = {
    .magic = DRIVER_DESCRIPTOR_MAGIC,
    .version = DRIVER_DESCRIPTOR_VERSION,
    .kind = DEVICE_TYPE_BLOCK,
    .load_priority = 43u,
    .deps = { "PCI_Driver.ELF", NULL },
    .driver_api = &g_storage,
    .shutdown = module_shutdown,
};

__attribute__((visibility("default")))
const driver_module_descriptor_t *driver_module_init(
    const driver_binary_t *api)
{
    if (api == NULL || api->version_major != DRIVER_API_VERSION_MAJOR ||
        api->pci.read_config == NULL || api->pci.write_config == NULL ||
        api->hal.io_in8 == NULL || api->hal.io_out8 == NULL ||
        api->hal.io_in16 == NULL || api->hal.io_out16 == NULL ||
        api->hal.io_outsw == NULL) {
        return NULL;
    }
    g_module_api = api;
    return &g_module;
}
