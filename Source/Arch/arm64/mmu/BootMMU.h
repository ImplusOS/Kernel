#ifndef ARM64_BOOT_MMU_H
#define ARM64_BOOT_MMU_H

/* Translation setup shared by KernelEntry.S and Paging_Main.c. */

/* Attr0 device-nGnRnE, Attr1 normal write-back, Attr2 normal non-cacheable. */
#define ARM64_BOOT_MAIR 0x0044FF00

/* 48-bit TTBR0 and TTBR1, 4 KiB granules, inner shareable, write-back walks,
   48-bit physical addresses. */
#define ARM64_BOOT_TCR  0x5B1103110

#endif
