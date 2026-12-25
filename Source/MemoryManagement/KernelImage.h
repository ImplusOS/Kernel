#ifndef KERNEL_IMAGE_H
#define KERNEL_IMAGE_H

#include <stdint.h>

#include "Kernel/boot_info.h"

#define KERNEL_IMAGE_REGION_BASE 0xFFFFFF8000000000ULL
#define KERNEL_IMAGE_ALIGN       0x200000ULL
#define KERNEL_IMAGE_LINK_BASE   0xFFFFFFFF80000000ULL

void kernel_image_init(const BOOT_INFO *boot_info);

uint64_t kernel_image_virt_base(void);
uint64_t kernel_image_phys_base(void);
uint64_t kernel_image_size(void);

uint64_t kernel_image_slide(void);
int kernel_image_contains(uint64_t virt);
uint64_t kernel_image_to_phys(const void *virt);
void kernel_image_log_slide(void);

#endif
