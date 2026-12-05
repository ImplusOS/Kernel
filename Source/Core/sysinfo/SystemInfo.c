#include "SystemInfo.h"
#include "Drivers/Module/PCI_Main.h"
#include "Drivers/Module/DriverManager.h"
#include "Drivers/Module/Display_Main.h"
#include "Platform/io/IO_Main.h"
#include "kernel/config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern uint64_t get_total_memory_pages(void);
extern uint64_t get_used_memory(void);
extern uint64_t get_free_memory(void);
/* Physical free pages, from the PMM bitmap -- the only number here that is
 * comparable with total_pages. See sysinfo_get_memory_info(). */
extern uint64_t memory_free_pages(void);

/* PCI functions come from the bus layer's enumerated list (PCI_Client.c,
 * filled by the PCI driver module's scan) rather than from a sweep of
 * configuration space of our own. Only identities are reported -- vendor and
 * device IDs, class -- and the name fields are left empty: naming hardware is
 * a lookup table, which userland keeps (Userland/API/Source/PciNames.h,
 * applied by the os_get_device_info()/os_get_graphics_info() wrappers). */

static system_device_type_t sysinfo_classify_pci_device(uint8_t class_code, uint8_t subclass)
{
    switch (class_code) {
        case 0x01:
            if (subclass == 0x01) return SYSTEM_DEVICE_ATA_CONTROLLER;
            if (subclass == 0x08) return SYSTEM_DEVICE_STORAGE_CONTROLLER;
            return SYSTEM_DEVICE_STORAGE_CONTROLLER;
        case 0x02:
            return SYSTEM_DEVICE_NETWORK_ADAPTER;
        case 0x03:
            return SYSTEM_DEVICE_GRAPHICS_ADAPTER;
        case 0x04:
            return SYSTEM_DEVICE_AUDIO_DEVICE;
        case 0x0C:
            if (subclass == 0x03) return SYSTEM_DEVICE_USB_CONTROLLER;
            return SYSTEM_DEVICE_UNKNOWN;
        case 0x06:
            return SYSTEM_DEVICE_PCI_BRIDGE;
        default:
            return SYSTEM_DEVICE_UNKNOWN;
    }
}

static void sysinfo_copy_string(char *dst, size_t dst_size, const char *src)
{
    if (dst == NULL || dst_size == 0) {
        return;
    }

    size_t i = 0;
    if (src != NULL) {
        for (; i + 1 < dst_size && src[i]; i++) {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

os_status_t sysinfo_get_cpu_info(system_cpu_info_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
#if defined(__aarch64__)
    uint64_t midr;
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
    out_info->vendor[0] = 'A';
    out_info->vendor[1] = 'R';
    out_info->vendor[2] = 'M';
    out_info->vendor[3] = '\0';
    out_info->stepping = (uint32_t)(midr & 0xFu);
    out_info->model = (uint32_t)((midr >> 4) & 0xFFFu);
    out_info->family = (uint32_t)((midr >> 16) & 0xFu);
    out_info->logical_cores = 1;
    out_info->physical_cores = 1;
    out_info->brand[0] = 'A';
    out_info->brand[1] = 'A';
    out_info->brand[2] = 'r';
    out_info->brand[3] = 'c';
    out_info->brand[4] = 'h';
    out_info->brand[5] = '6';
    out_info->brand[6] = '4';
    out_info->brand[7] = '\0';
#else
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0));
    
    ((uint32_t *)out_info->vendor)[0] = ebx;
    ((uint32_t *)out_info->vendor)[1] = edx;
    ((uint32_t *)out_info->vendor)[2] = ecx;
    ((uint32_t *)out_info->vendor)[3] = 0;
    
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1));
    
    out_info->stepping = eax & 0xF;
    out_info->model = (eax >> 4) & 0xF;
    out_info->family = (eax >> 8) & 0xF;
    
    out_info->logical_cores = (ebx >> 16) & 0xFF;
    if (out_info->logical_cores == 0) out_info->logical_cores = 1;
    
    out_info->physical_cores = out_info->logical_cores / 2;
    if (out_info->physical_cores == 0) out_info->physical_cores = 1;
    
    out_info->brand[0] = '\0';
    eax = 0x80000000;
    __asm__ volatile("cpuid" : "=a"(eax) : "a"(eax) : "ebx", "ecx", "edx");
    
    if (eax >= 0x80000004) {
        uint32_t *brand_ptr = (uint32_t *)out_info->brand;
        for (uint32_t i = 0x80000002; i <= 0x80000004; i++) {
            __asm__ volatile("cpuid" 
                           : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) 
                           : "a"(i));
            *brand_ptr++ = eax;
            *brand_ptr++ = ebx;
            *brand_ptr++ = ecx;
            *brand_ptr++ = edx;
        }
    }
#endif
    
    out_info->frequency_mhz = 2400;
    
    out_info->cache_l1d_kb = 32;
    out_info->cache_l1i_kb = 32;
    out_info->cache_l2_kb = 256;
    out_info->cache_l3_kb = 8192;
    
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_memory_info(system_memory_info_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    out_info->page_size = 4096;
    /* Physical, from the PMM bitmap. The previous values came from the
     * kernel heap's own bookkeeping (get_used_memory()/get_free_memory()),
     * which counts bytes in the malloc arena -- a different quantity that
     * cannot be compared with total_bytes, and that over-counted on top of
     * that until realloc's shrink path was fixed. */
    out_info->total_bytes = get_total_memory_pages() * 4096;
    out_info->free_bytes  = memory_free_pages() * 4096;
    out_info->used_bytes  = out_info->total_bytes - out_info->free_bytes;
    out_info->cached_bytes = 0;
    out_info->buffers_bytes = 0;
    
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_vmem_info(system_vmem_info_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    out_info->page_size = 4096;
    out_info->total_pages = get_total_memory_pages();
    out_info->free_pages  = memory_free_pages();
    out_info->mapped_pages = out_info->total_pages - out_info->free_pages;
    
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_disk_count(uint32_t *out_count)
{
    if (out_count == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    *out_count = disk_get_count();
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_disk_info(uint32_t index, system_disk_info_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    io_disk_info_t disk_info;
    if (!disk_get_info(index, &disk_info)) {
        return OS_STATUS_NOT_FOUND;
    }

    out_info->total_bytes = disk_info.total_bytes;
    out_info->used_bytes = 0;
    out_info->free_bytes = 0;
    out_info->sector_size = disk_info.sector_size;
    out_info->protocol = (uint32_t)disk_info.protocol;
    out_info->flags = disk_info.flags;

    sysinfo_copy_string(out_info->disk_name, sizeof(out_info->disk_name), disk_info.disk_name);
    sysinfo_copy_string(out_info->manufacturer, sizeof(out_info->manufacturer), disk_info.manufacturer);
    sysinfo_copy_string(out_info->model, sizeof(out_info->model), disk_info.model);
    
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_disk_stats(uint32_t index, system_disk_stats_t *out_stats)
{
    if (out_stats == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    if (!disk_get_stats(index, out_stats)) {
        return OS_STATUS_NOT_FOUND;
    }
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_device_count(uint32_t *out_count)
{
    if (out_count == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    *out_count = pci_get_device_count();
    
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_device_info(uint32_t index, system_device_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    const pci_device_t *pdev = pci_get_device(index);
    if (pdev == NULL) {
        return OS_STATUS_NOT_FOUND;
    }
    
    out_info->vendor_id = pdev->vendor_id;
    out_info->device_id = pdev->device_id;
    out_info->bus = pdev->bus;
    out_info->device = pdev->device;
    out_info->func = pdev->func;
    out_info->reserved = 0;
    
    out_info->type = sysinfo_classify_pci_device(pdev->class_code, pdev->subclass);
    out_info->vendor_name[0] = '\0';
    out_info->device_name[0] = '\0';
    
    out_info->irq = 0;
    out_info->flags = 0;
    
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_graphics_info(system_graphics_info_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    uint32_t vram_mb = 16;
    out_info->vendor[0] = '\0';
    out_info->model[0] = '\0';

    const uint32_t pci_count = pci_get_device_count();
    for (uint32_t i = 0; i < pci_count; i++) {
        const pci_device_t *pdev = pci_get_device(i);
        if (pdev != NULL && pdev->class_code == 0x03) {
            out_info->vendor_id = pdev->vendor_id;
            out_info->device_id = pdev->device_id;
            
            if (pdev->bar[0] != 0) {
                vram_mb = 64;
            }
            break;
        }
    }
    
    out_info->vram_mb = vram_mb;
    out_info->display_width = driver_manager_display_width();
    out_info->display_height = driver_manager_display_height();
    out_info->bits_per_pixel = 32;

    /* Render acceleration is a separate role from scanout: the active display
     * driver may be a plain framebuffer while a VirtIO GPU still serves Mesa
     * through /dev/dri/renderD128. Report what that render node actually
     * offers so userland does not have to hardcode a software rasteriser. */
    out_info->acceleration_flags = 0u;
    out_info->render_capset_id = 0u;
    out_info->render_capset_version = 0u;
    memset(out_info->render_api, 0, sizeof(out_info->render_api));
    const driver_display_t *gpu = display_get_3d_driver();
    if (gpu != NULL && gpu->gpu_has_3d != NULL && gpu->gpu_has_3d()) {
        out_info->acceleration_flags |= SYSTEM_GRAPHICS_ACCEL_3D;
        if (gpu->gpu_has_context_init != NULL &&
            gpu->gpu_has_context_init()) {
            out_info->acceleration_flags |= SYSTEM_GRAPHICS_ACCEL_CONTEXT_INIT;
        }
        /* The protocol and capset are the driver's to name; the kernel only
         * passes them on (driver_gpu_render_info_t). */
        driver_gpu_render_info_t render;
        memset(&render, 0, sizeof(render));
        if (gpu->gpu_get_render_info != NULL &&
            gpu->gpu_get_render_info(&render)) {
            out_info->render_capset_id = render.capset_id;
            out_info->render_capset_version = render.capset_version;
            size_t n = strnlen(render.api, sizeof(render.api));
            if (n >= sizeof(out_info->render_api)) {
                n = sizeof(out_info->render_api) - 1u;
            }
            memcpy(out_info->render_api, render.api, n);
        }
    }

    return OS_STATUS_OK;
}

os_status_t sysinfo_get_arch_info(system_arch_info_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    out_info->bits = 64;
    out_info->endianness = 0;
    
    const char *arch_name = "x86_64";
    for (size_t i = 0; i < sizeof(out_info->name) - 1 && arch_name[i]; i++) {
        out_info->name[i] = arch_name[i];
    }
    out_info->name[sizeof(out_info->name) - 1] = '\0';
    
    return OS_STATUS_OK;
}

os_status_t sysinfo_get_system_info(system_info_t *out_info)
{
    if (out_info == NULL) {
        return OS_STATUS_INVALID_ARG;
    }
    
    os_status_t status;
    
    status = sysinfo_get_arch_info(&out_info->arch);
    if (os_status_is_error(status)) return status;
    
    status = sysinfo_get_cpu_info(&out_info->cpu);
    if (os_status_is_error(status)) return status;
    
    status = sysinfo_get_memory_info(&out_info->memory);
    if (os_status_is_error(status)) return status;
    
    status = sysinfo_get_vmem_info(&out_info->vmem);
    if (os_status_is_error(status)) return status;
    
    return OS_STATUS_OK;
}
