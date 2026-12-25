OUTPUT_FORMAT(elf64-x86-64)
ENTRY(kernel_main)

SECTIONS
{
    /* KERNEL_IMAGE_LINK_BASE. The boot manager relocates the image to a random
       address in the top 512 GiB and maps it there before the jump. Its place
       in RAM is chosen separately, so the physical addresses in the program
       headers mean nothing. */
    . = 0xFFFFFFFF80000000;

    _kernel_start = .;

    .text :
    {
        *(.text .text.*)
    }

    .rodata ALIGN(4K) : {
        *(.rodata*)
    }

    .data ALIGN(4K) : {
        *(.data*)
    }

    .got ALIGN(4K) : {
        *(.got .got.plt)
    }

    .rela.dyn ALIGN(4K) : {
        *(.rela.text .rela.text.*)
        *(.rela.rodata .rela.rodata.*)
        *(.rela.data .rela.data.*)
        *(.rela.got)
        *(.rela.bss .rela.bss.*)
        *(.rela.dyn)
    }

    .bss ALIGN(4K) : {
        *(COMMON)
        *(.bss*)
    }

    . = ALIGN(16);
    _stack_bottom = .;
    . += 0x8000;
    _stack_top = .;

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
