    /* PSCI starts a CPU here with the MMU off: this runs at its physical
       address, and x0 is the physical address of an arm64_ap_boot_t. The
       stack and C entry in it are virtual, valid once TTBR1 is live. */
    .section .text
    .align 12
    .global arm64_secondary_entry
    .type arm64_secondary_entry, %function
arm64_secondary_entry:
    msr     daifset, #0xf
    mov     x19, x0

    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    cmp     x1, #2
    b.ne    1f
    mrs     x2, hcr_el2
    orr     x2, x2, #(1 << 31)
    msr     hcr_el2, x2
    mrs     x2, cptr_el2
    bic     x2, x2, #(1 << 10)
    msr     cptr_el2, x2
    mrs     x2, cnthctl_el2
    orr     x2, x2, #3
    msr     cnthctl_el2, x2
    msr     cntvoff_el2, xzr
    mov     x2, #0x0830
    movk    x2, #0x30C5, lsl #16
    msr     sctlr_el1, x2
    adr     x2, 1f
    msr     elr_el2, x2
    mov     x2, #0x3C5
    msr     spsr_el2, x2
    isb
    eret
1:
    ldr     x2, [x19, #48]
    msr     cpacr_el1, x2
    ldr     x1, [x19, #8]
    ldr     x5, [x19, #64]
    ldr     x2, [x19, #16]
    ldr     x3, [x19, #24]
    ldr     x4, [x19, #32]
    msr     mair_el1, x3
    msr     tcr_el1, x2
    msr     ttbr0_el1, x1
    msr     ttbr1_el1, x5
    isb
    tlbi    vmalle1
    dsb     nsh
    isb
    ic      iallu
    dsb     nsh
    isb
    msr     sctlr_el1, x4
    isb

    ldr     x1, [x19, #0]
    mov     sp, x1
    ldr     x2, [x19, #40]
    mov     x0, x19
    blr     x2
2:
    wfi
    b       2b
    .size arm64_secondary_entry, . - arm64_secondary_entry
