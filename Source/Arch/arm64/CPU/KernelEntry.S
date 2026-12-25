#include "Arch/arm64/MMU/BootMMU.h"

#define DESC_TABLE        0x3
#define BLOCK_NORMAL_LO   0x0F05
#define BLOCK_DEVICE_LO   0x0F01
#define BLOCK_NC_LO       0x0F09
#define PAGE_RW_LO        0x0F07
#define PAGE_RO_LO        0x0F87
#define BLOCK_UXN_HI      0x0040
#define BLOCK_UXN_PXN_HI  0x0060

    .macro phys reg, sym
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
    .endm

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

    flush_range x20, x22

    phys    x1, boot_identity_l0
    phys    x2, boot_identity_l1
    phys    x3, boot_identity_l1_fb
    phys    x4, arm64_boot_high_l0
    phys    x5, boot_high_l1
    phys    x6, boot_high_l2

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

    ubfx    x9, x21, #39, #9
    orr     x10, x5, #DESC_TABLE
    str     x10, [x4, x9, lsl #3]
    ubfx    x9, x21, #30, #9
    orr     x10, x6, #DESC_TABLE
    str     x10, [x5, x9, lsl #3]
    ubfx    x9, x21, #21, #9
    add     x6, x6, x9, lsl #3

    phys    x7, boot_high_l3
    orr     x10, x7, #DESC_TABLE
    str     x10, [x6], #8
    phys    x13, _text_end
    phys    x14, _data_start
    mov     x12, x20
    mov     x9, #512
3:  movz    x10, #PAGE_RO_LO
    movk    x10, #BLOCK_UXN_HI, lsl #48
    cmp     x12, x13
    b.lo    4f
    movk    x10, #BLOCK_UXN_PXN_HI, lsl #48
    cmp     x12, x14
    b.lo    4f
    movk    x10, #PAGE_RW_LO
4:  orr     x11, x10, x12
    str     x11, [x7], #8
    add     x12, x12, #0x1000
    subs    x9, x9, #1
    b.ne    3b

    movz    x10, #BLOCK_NORMAL_LO
    movk    x10, #BLOCK_UXN_PXN_HI, lsl #48
5:  cmp     x12, x22
    b.hs    6f
    orr     x11, x10, x12
    str     x11, [x6], #8
    add     x12, x12, #0x200000
    b       5b
6:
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
    .global arm64_boot_identity_l0
arm64_boot_identity_l0:
boot_identity_l0:    .skip 4096
boot_identity_l1:    .skip 4096
boot_identity_l1_fb: .skip 4096
arm64_boot_high_l0:  .skip 4096 * 3
boot_high_l1:        .skip 4096
boot_high_l2:        .skip 4096
boot_high_l3:        .skip 4096
boot_tables_end:
