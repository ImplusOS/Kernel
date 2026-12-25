#include "Arch/arm64/mmu/BootMMU.h"

/*
 * First code of the kernel: x0 = BOOT_INFO *, EL1, a usable stack, and the MMU
 * either off (after an EL2 firmware) or on with the firmware's identity map.
 *
 * This runs at the image's physical address, while the boot manager relocated
 * the image for its virtual one. So up to the final branch only PC-relative
 * addressing (adrp/adr) is allowed: it yields physical addresses here.
 *
 * It maps RAM 1:1 through TTBR0 and the image through TTBR1, turns the MMU on
 * and continues in kernel_main() at the virtual address. init_paging() later
 * replaces the TTBR0 side and keeps arm64_boot_high_l0 for good.
 */

#define DESC_TABLE        0x3
/* 1 GiB / 2 MiB blocks: AF, inner shareable, EL1 read-write, never EL0-executable */
#define BLOCK_NORMAL_LO   0x0705
#define BLOCK_DEVICE_LO   0x0701
#define BLOCK_NC_LO       0x0709
#define BLOCK_UXN_HI      0x0040
#define BLOCK_UXN_PXN_HI  0x0060

    .macro phys reg, sym
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
    .endm

    /* clean and invalidate [\from, \to) to the point of coherency */
    .macro flush_range from, to
    mrs     x9, ctr_el0
    ubfx    x9, x9, #16, #4
    mov     x10, #4
    lsl     x10, x10, x9
    sub     x11, x10, #1
    bic     x9, \from, x11
91: dc      civac, x9
    add     x9, x9, x10
    cmp     x9, \to
    b.lo    91b
    dsb     sy
    .endm

    .section .text.arm64_kernel_entry, "ax"
    .global arm64_kernel_entry
    .type arm64_kernel_entry, %function
arm64_kernel_entry:
    msr     daifset, #0xf
    mov     x19, x0

    phys    x20, _kernel_start
    phys    x22, _kernel_end
    adrp    x21, boot_virt_base
    ldr     x21, [x21, :lo12:boot_virt_base]

    /* Page walks and the MMU-off stretch below read RAM, not the caches. */
    flush_range x20, x22

    phys    x1, boot_identity_l0
    phys    x2, boot_identity_l1
    phys    x3, boot_identity_l1_fb
    phys    x4, arm64_boot_high_l0
    phys    x5, boot_high_l1
    phys    x6, boot_high_l2

    /* 0..512 GiB: device below 1 GiB, RAM above, as in init_paging() */
    orr     x9, x2, #DESC_TABLE
    str     x9, [x1]
    movz    x10, #BLOCK_DEVICE_LO
    movk    x10, #BLOCK_UXN_PXN_HI, lsl #48
    str     x10, [x2]
    movz    x10, #BLOCK_NORMAL_LO
    movk    x10, #BLOCK_UXN_HI, lsl #48
    mov     x9, #1
1:  orr     x11, x10, x9, lsl #30
    str     x11, [x2, x9, lsl #3]
    add     x9, x9, #1
    cmp     x9, #512
    b.ne    1b

    /* 512..1024 GiB, uncached: a boot framebuffer in a high PCI BAR is drawn
       to before init_paging() maps it */
    orr     x9, x3, #DESC_TABLE
    str     x9, [x1, #8]
    movz    x10, #BLOCK_NC_LO
    movk    x10, #BLOCK_UXN_PXN_HI, lsl #48
    mov     x12, #0x8000000000
    orr     x10, x10, x12
    mov     x9, #0
2:  orr     x11, x10, x9, lsl #30
    str     x11, [x3, x9, lsl #3]
    add     x9, x9, #1
    cmp     x9, #512
    b.ne    2b

    /* The image. It is 2 MiB aligned and lies within one 1 GiB slot. */
    ubfx    x9, x21, #39, #9
    orr     x10, x5, #DESC_TABLE
    str     x10, [x4, x9, lsl #3]
    ubfx    x9, x21, #30, #9
    orr     x10, x6, #DESC_TABLE
    str     x10, [x5, x9, lsl #3]
    ubfx    x9, x21, #21, #9
    movz    x10, #BLOCK_NORMAL_LO
    movk    x10, #BLOCK_UXN_HI, lsl #48
    mov     x12, x20
3:  orr     x11, x10, x12
    str     x11, [x6, x9, lsl #3]
    add     x9, x9, #1
    add     x12, x12, #0x200000
    cmp     x12, x22
    b.lo    3b

    phys    x12, boot_tables_end
    flush_range x1, x12

    mrs     x23, sctlr_el1
    bic     x23, x23, #1
    msr     sctlr_el1, x23
    isb

    ldr     x9, =ARM64_BOOT_MAIR
    ldr     x10, =ARM64_BOOT_TCR
    msr     mair_el1, x9
    msr     tcr_el1, x10
    msr     ttbr0_el1, x1
    msr     ttbr1_el1, x4
    isb
    tlbi    vmalle1
    dsb     nsh
    isb

    /* M, C, I, UCT, UCI on; WXN off */
    mov     x9, #0x9005
    movk    x9, #0x0400, lsl #16
    orr     x23, x23, x9
    bic     x23, x23, #(1 << 19)
    msr     sctlr_el1, x23
    isb
    ic      iallu
    dsb     nsh
    isb

    phys    x9, kernel_main
    sub     x9, x9, x20
    add     x9, x9, x21
    mov     x0, x19
    mov     x29, xzr
    mov     x30, xzr
    br      x9
    .ltorg
    .size arm64_kernel_entry, . - arm64_kernel_entry

    .section .data.arm64_kernel_entry, "aw"
    .balign 8
boot_virt_base:
    .quad   _kernel_start

    .section .bss.arm64_kernel_entry, "aw", %nobits
    .balign 4096
    .global arm64_boot_high_l0
boot_identity_l0:    .skip 4096
boot_identity_l1:    .skip 4096
boot_identity_l1_fb: .skip 4096
arm64_boot_high_l0:  .skip 4096
boot_high_l1:        .skip 4096
boot_high_l2:        .skip 4096
boot_tables_end:
