#include "Core/Hardening/Iommu.h"

#include <stdio.h>

#include "Core/Sync/Spinlock.h"
#include "Debug/Serial/Serial.h"
#include "Drivers/Module/DriverBinary.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/PCI.h"
#include "MemoryManagement/DMA_Memory.h"

#define FAULTS_AT_ONCE       8u
#define FAULTS_SHOWN_MAX     32u
#define PCI_BUSES            256u
#define PCI_FUNCTIONS        256u
#define PCI_HEADER           0x0Cu
#define PCI_BUS_NUMBERS      0x18u
#define PCI_CAPABILITY_PCIE  0x10u
#define HEADER_BRIDGE        1u
#define PORT_TO_OLD_BUS      7u

static const driver_iommu_t *g_driver;
static spinlock_t g_lock;
static uint32_t g_faults_shown;

static uint64_t lock(void)
{
    const uint64_t state = irq_save_disable();
    spinlock_lock(&g_lock);
    return state;
}

static void unlock(uint64_t state)
{
    spinlock_unlock(&g_lock);
    irq_restore(state);
}

static const driver_iommu_t *active(void)
{
    return __atomic_load_n(&g_driver, __ATOMIC_ACQUIRE);
}

static bool allow_segment(uint64_t address, uint64_t bytes, void *context)
{
    return ((const driver_iommu_t *)context)->allow(address, bytes);
}

void iommu_start(void)
{
    const device_t *device = driver_manager_find(DEVICE_TYPE_IOMMU, NULL);
    const driver_iommu_t *driver = device != NULL ? (const driver_iommu_t *)device->ops : NULL;
    if (driver == NULL || active() != NULL || !driver->start()) {
        return;
    }
    spinlock_init(&g_lock);
    if (dma_visit_segments(allow_segment, (void *)(uintptr_t)driver) && driver->enable()) {
        __atomic_store_n(&g_driver, driver, __ATOMIC_RELEASE);
    }
}

const char *iommu_name(void)
{
    const driver_iommu_t *driver = active();
    return driver != NULL ? driver->name() : NULL;
}

bool iommu_allow(uint64_t address, uint64_t bytes)
{
    const driver_iommu_t *driver = active();
    if (driver == NULL) {
        return true;
    }
    const uint64_t state = lock();
    const bool good = driver->allow(address, bytes);
    unlock(state);
    return good;
}

void iommu_deny(uint64_t address, uint64_t bytes)
{
    const driver_iommu_t *driver = active();
    if (driver == NULL) {
        return;
    }
    const uint64_t state = lock();
    driver->deny(address, bytes);
    unlock(state);
}

static void admit_one(const driver_iommu_t *driver, uint8_t bus, uint8_t device, uint8_t function)
{
    const uint64_t state = lock();
    const bool good = driver->admit(bus, device, function);
    unlock(state);
    if (!good) {
        serial_write_string("[iommu] a device stays blocked\n");
    }
}

static bool find_bridge(uint8_t bus, uint8_t *above, uint8_t *function)
{
    for (uint32_t number = 0u; number < bus; ++number) {
        for (uint32_t at = 0u; at < PCI_FUNCTIONS; ++at) {
            const uint8_t device = (uint8_t)(at >> 3);
            const uint8_t part = (uint8_t)(at & 7u);
            const uint32_t header = pci_read_config((uint8_t)number, device, part, PCI_HEADER);
            if (header == UINT32_MAX || (header >> 16 & 0x7Fu) != HEADER_BRIDGE) {
                continue;
            }
            const uint32_t buses =
                pci_read_config((uint8_t)number, device, part, PCI_BUS_NUMBERS);
            if ((buses >> 8 & 0xFFu) == bus) {
                *above = (uint8_t)number;
                *function = (uint8_t)at;
                return true;
            }
        }
    }
    return false;
}

static void admit_old_bridges(const driver_iommu_t *driver, uint8_t bus)
{
    uint8_t above = 0u;
    uint8_t at = 0u;
    while (bus != 0u && find_bridge(bus, &above, &at)) {
        const uint8_t device = at >> 3;
        const uint8_t function = at & 7u;
        const int capability = pci_find_capability(above, device, function, PCI_CAPABILITY_PCIE);
        const uint32_t kind =
            capability < 0 ? PORT_TO_OLD_BUS
                           : pci_read_config(above, device, function, (uint8_t)capability) >> 20 &
                                 0xFu;
        if (kind == PORT_TO_OLD_BUS) {
            admit_one(driver, above, device, function);
            admit_one(driver, bus, 0u, 0u);
        }
        bus = above;
    }
}

void iommu_admit(uint8_t bus, uint8_t device, uint8_t function)
{
    const driver_iommu_t *driver = active();
    if (driver != NULL) {
        admit_one(driver, bus, device, function);
        admit_old_bridges(driver, bus);
    }
}

static void show_fault(const driver_iommu_fault_t *fault)
{
    char text[112];
    snprintf(text, sizeof(text), "[iommu] stopped device %02x:%02x.%x %s 0x%llx%s\n",
             (unsigned)fault->requester >> 8, (unsigned)fault->requester >> 3 & 31u,
             (unsigned)fault->requester & 7u, fault->write ? "writing to" : "reading from",
             (unsigned long long)fault->address,
             g_faults_shown == FAULTS_SHOWN_MAX ? " (no more messages)" : "");
    serial_write_string(text);
}

static bool is_repeat(const driver_iommu_fault_t *fault)
{
    static driver_iommu_fault_t last;
    const bool same = g_faults_shown != 0u && last.address == fault->address &&
                      last.requester == fault->requester && last.write == fault->write;
    last = *fault;
    return same;
}

void iommu_on_timer_tick(void)
{
    driver_iommu_fault_t faults[FAULTS_AT_ONCE];
    const driver_iommu_t *driver = active();
    if (driver == NULL || spinlock_try_lock(&g_lock) == 0) {
        return;
    }
    const uint32_t count = driver->take_faults(faults, FAULTS_AT_ONCE);
    spinlock_unlock(&g_lock);
    for (uint32_t i = 0u; i < count && g_faults_shown < FAULTS_SHOWN_MAX; ++i) {
        if (!is_repeat(&faults[i])) {
            g_faults_shown++;
            show_fault(&faults[i]);
        }
    }
}
