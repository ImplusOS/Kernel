#ifndef KERNEL_IMAGE_H
#define KERNEL_IMAGE_H

#include <stdint.h>

#include "kernel/boot_info.h"

/*
 * Where the kernel image runs and where it lies in RAM.
 *
 * The boot manager picks both at random (KASLR) and independently of each
 * other. The image runs inside the top 512 GiB of the address space; all other
 * RAM is still identity mapped, so heap and page-allocator pointers are
 * physical addresses. The address of a static object is not: convert it with
 * kernel_image_to_phys() before it goes into a page table, a control register
 * or a device.
 */
#define KERNEL_IMAGE_REGION_BASE 0xFFFFFF8000000000ULL
#define KERNEL_IMAGE_ALIGN       0x200000ULL
#define KERNEL_IMAGE_LINK_BASE   0xFFFFFFFF80000000ULL

/* Halts if the boot manager's description does not match the running image. */
void kernel_image_init(const BOOT_INFO *boot_info);

uint64_t kernel_image_virt_base(void);
uint64_t kernel_image_phys_base(void);
uint64_t kernel_image_size(void);

/* Runtime address minus link address, modulo 2^64. */
uint64_t kernel_image_slide(void);

int kernel_image_contains(uint64_t virt);

/* Any kernel pointer: image addresses are translated, others are identity. */
uint64_t kernel_image_to_phys(const void *virt);

/* Writes slide and base to the serial log. For fatal paths only: the values
   defeat KASLR for whoever can read the log. */
void kernel_image_log_slide(void);

#endif
