#ifndef ARM64_BOOT_MMU_H
#define ARM64_BOOT_MMU_H

#define ARM64_BOOT_MAIR 0x0044FF00
/* 48-bit halves, 4 KiB granule; A1: the ASID comes from TTBR1. */
#define ARM64_BOOT_TCR  0x5B1503110

#endif
