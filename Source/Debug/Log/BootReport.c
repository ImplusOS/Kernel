#include "BootReport.h"

#include <stdint.h>
#include <string.h>

#include "Core/SysInfo/SystemInfo.h"
#include "Debug/Log/KernelLog.h"
#include "Drivers/Module/DisplayManager.h"
#include "Interfaces/CPU_Topology.h"
#include "MMU/Paging.h"
#include "MemoryManagement/Memory.h"
#include "SMP/SMP.h"

#define FIRMWARE_PAGE_KIB 4u

static const char *const g_memory_types[] = {
    "reserved", "loader code", "loader data", "boot services code", "boot services data",
    "runtime services code", "runtime services data", "free", "unusable", "ACPI tables",
    "ACPI NVS", "device registers", "device ports", "PAL code", "persistent",
};

#define MEMORY_TYPES (sizeof(g_memory_types) / sizeof(g_memory_types[0]))

static void report_memory_map(const BOOT_INFO *boot_info)
{
    uint64_t pages[MEMORY_TYPES] = { 0 };
    uint32_t ranges[MEMORY_TYPES] = { 0 };
    const uint8_t *at = (const uint8_t *)boot_info->MemoryMap;
    const uint64_t step = boot_info->MemoryMapDescriptorSize;
    if (at == NULL || step < sizeof(EFI_MEMORY_DESCRIPTOR)) {
        klog("memory", "the firmware gave no memory map");
        return;
    }
    const uint64_t count = boot_info->MemoryMapSize / step;
    for (uint64_t i = 0u; i < count; ++i) {
        EFI_MEMORY_DESCRIPTOR range;
        memcpy(&range, at + i * step, sizeof(range));
        if (range.Type < MEMORY_TYPES) {
            pages[range.Type] += range.NumberOfPages;
            ++ranges[range.Type];
        }
    }
    klog("memory", "firmware map with %llu ranges", (unsigned long long)count);
    for (uint32_t i = 0u; i < MEMORY_TYPES; ++i) {
        if (ranges[i] != 0u) {
            klog("memory", "  %s: %llu KiB in %u ranges", g_memory_types[i],
                 (unsigned long long)(pages[i] * FIRMWARE_PAGE_KIB), ranges[i]);
        }
    }
}

void boot_report_firmware(const BOOT_INFO *boot_info)
{
    klog("boot", "ImplusOS kernel, started by %s firmware, secure boot %s, address randomization %s",
         boot_info->Uefi != 0u ? "UEFI" : "BIOS", boot_info->SecureBoot != 0u ? "on" : "off",
         boot_info->KaslrEnabled != 0u ? "on" : "off");
    klog("boot", "framebuffer %ux%u, %u pixels per line, at 0x%llx, %llu KiB",
         boot_info->HorizontalResolution, boot_info->VerticalResolution,
         boot_info->PixelsPerScanLine, (unsigned long long)boot_info->FrameBufferBase,
         (unsigned long long)(boot_info->FrameBufferSize / 1024u));
    klog("boot", "ACPI root at 0x%llx, revision %u",
         (unsigned long long)boot_info->AcpiRsdpAddress, boot_info->AcpiRsdpRevision);
    if ((boot_info->BootStorageIdentityFlags & BOOT_STORAGE_FLAG_PCI_VALID) != 0u) {
        klog("boot", "started from PCI %02x:%02x.%u, port %u, namespace %u, partition at sector %llu",
             boot_info->BootStoragePciBus, boot_info->BootStoragePciDevice,
             boot_info->BootStoragePciFunction, boot_info->BootStoragePort,
             boot_info->BootStorageNamespace, (unsigned long long)boot_info->PartitionStartLBA);
    } else {
        klog("boot", "the boot device is not known, partition at sector %llu",
             (unsigned long long)boot_info->PartitionStartLBA);
    }
    if (boot_info->RamDiskSize != 0u) {
        klog("boot", "memory disk of %llu KiB", (unsigned long long)(boot_info->RamDiskSize / 1024u));
    }
    klog("boot", "%llu files loaded by the boot manager",
         (unsigned long long)boot_info->LoadedFileCount);
    report_memory_map(boot_info);
}

void boot_report_memory(void)
{
    const uint64_t pages_per_mib = (1024u * 1024u) / PAGE_SIZE;
    klog("memory", "%llu MiB managed, %llu MiB free",
         (unsigned long long)(get_total_memory_pages() / pages_per_mib),
         (unsigned long long)(memory_free_pages() / pages_per_mib));
}

void boot_report_processors(void)
{
    system_cpu_info_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    if (sysinfo_get_cpu_info(&cpu) == OS_STATUS_OK) {
        klog("cpu", "%s %s, identification 0x%08llx", cpu.vendor, cpu.brand,
             (unsigned long long)cpu_topology_identification());
    }
    const uint32_t online = smp_get_cpu_count();
    klog("cpu", "%u of %u processors started", online, smp_get_possible_cpu_count());
    for (uint32_t i = 0u; i < online; ++i) {
        cpu_place_t place;
        cpu_topology_place(i, &place);
        klog("cpu", "  processor %u: package %u, core %u, thread %u", i, place.package,
             place.core, place.thread);
    }
}

void boot_report_display(void)
{
    display_topology_t screens;
    const char *driver = display_manager_get_active_driver_name();
    if (driver == NULL || !display_manager_get_topology(&screens)) {
        klog("display", "no display driver is ready");
        return;
    }
    klog("display", "%s drives %u screens, %ux%u in all", driver, screens.monitor_count,
         screens.width, screens.height);
    for (uint32_t i = 0u; i < screens.monitor_count; ++i) {
        display_monitor_info_t screen;
        if (display_manager_get_monitor_info(i, &screen)) {
            klog("display", "  screen %u: %.32s, %ux%u at %d,%d, %u.%03u Hz, %u modes", i,
                 screen.name, screen.width, screen.height, screen.x, screen.y,
                 screen.refresh_millihz / 1000u, screen.refresh_millihz % 1000u,
                 screen.mode_count);
        }
    }
}
