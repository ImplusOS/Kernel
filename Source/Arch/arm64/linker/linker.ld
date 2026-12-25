ENTRY(arm64_kernel_entry)

SECTIONS
{
    /* KERNEL_IMAGE_LINK_BASE. The boot manager relocates the image to a random
       address and enters arm64_kernel_entry at its physical address. */
    . = 0xFFFFFFFF80000000;

    _kernel_start = .;

    .text : ALIGN(4096) {
        *(.text.arm64_vectors)
        *(.text*)
    }
    .rodata : ALIGN(4096) { *(.rodata*) }
    .data : ALIGN(4096) { *(.data*) }
    .bss : ALIGN(4096) {
        *(COMMON)
        *(.bss*)
    }

    _kernel_end = .;

    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.debug*)
        *(.eh_frame*)
        *(.eh_frame_hdr*)
        *(.gcc_except_table*)
        *(.interp)
    }
}
