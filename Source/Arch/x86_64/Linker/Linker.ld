OUTPUT_FORMAT(elf64-x86-64)
ENTRY(kernel_main)

SECTIONS
{
    . = 0xFFFFFFFF80000000;

    _kernel_start = .;

    .text :
    {
        _entry_text_start = .;
        *(.entry.text)
        . = ALIGN(4K);
        _entry_text_end = .;
        *(.text .text.*)
    }

    . = ALIGN(4K);
    _text_end = .;

    .rodata : {
        *(.rodata*)
        *(.smp_trampoline)
    }

    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .hash : { *(.hash) *(.gnu.hash) }

    .rela.dyn ALIGN(8) : {
        *(.rela.text .rela.text.*)
        *(.rela.rodata .rela.rodata.*)
        *(.rela.data .rela.data.*)
        *(.rela.got)
        *(.rela.bss .rela.bss.*)
        *(.rela.dyn)
    }

    .data.rel.ro ALIGN(4K) : {
        *(.data.rel.ro .data.rel.ro.*)
    }

    .dynamic : { *(.dynamic) }

    .got : {
        *(.got .got.plt)
    }

    . = ALIGN(4K);
    _data_start = .;

    .data : {
        *(.data*)
    }

    .bss ALIGN(4K) : {
        _entry_data_start = .;
        *(.bss.entry.page)
        *(.bss.entry)
        . = ALIGN(4K);
        _entry_data_end = .;
        *(COMMON)
        *(.bss*)
    }

    . = ALIGN(4K);
    _kernel_end = .;

    ASSERT(_data_start - _kernel_start <= 0x200000, "read-only part of the image must fit in one page table")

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
