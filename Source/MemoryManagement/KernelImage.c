#include "KernelImage.h"

#include <stddef.h>

#include "Debug/Serial/Serial.h"
#include "Interfaces/hal_cpu.h"

extern char _kernel_start[];
extern char _kernel_end[];

static uint64_t g_image_phys_base;

void kernel_image_init(const BOOT_INFO *boot_info)
{
    const uint64_t virt = kernel_image_virt_base();
    if (boot_info == NULL ||
        boot_info->KernelVirtBase != virt ||
        virt < KERNEL_IMAGE_REGION_BASE ||
        ((virt | boot_info->KernelPhysBase) & (KERNEL_IMAGE_ALIGN - 1u)) != 0u ||
        (virt >> 30) != ((virt + kernel_image_size() - 1u) >> 30)) {
        serial_write_string("[OS] kernel image placement not usable; "
                            "boot manager and kernel do not match\n");
        for (;;) {
            hal_cpu_halt();
        }
    }
    g_image_phys_base = boot_info->KernelPhysBase;
}

uint64_t kernel_image_virt_base(void)
{
    return (uint64_t)(uintptr_t)_kernel_start;
}

uint64_t kernel_image_phys_base(void)
{
    return g_image_phys_base;
}

uint64_t kernel_image_size(void)
{
    return (uint64_t)((uintptr_t)_kernel_end - (uintptr_t)_kernel_start);
}

uint64_t kernel_image_slide(void)
{
    return kernel_image_virt_base() - KERNEL_IMAGE_LINK_BASE;
}

int kernel_image_contains(uint64_t virt)
{
    return virt - kernel_image_virt_base() < kernel_image_size();
}

uint64_t kernel_image_to_phys(const void *virt)
{
    const uint64_t addr = (uint64_t)(uintptr_t)virt;
    if (!kernel_image_contains(addr)) {
        return addr;
    }
    return addr - kernel_image_virt_base() + g_image_phys_base;
}

void kernel_image_log_slide(void)
{
    serial_write_string("[OS] [PANIC] kernel base: ");
    serial_write_uint64(kernel_image_virt_base());
    serial_write_string(" (link address = address - base + ");
    serial_write_uint64(KERNEL_IMAGE_LINK_BASE);
    serial_write_string(")\n");
}
