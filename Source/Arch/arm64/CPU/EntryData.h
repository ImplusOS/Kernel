#pragma once
#ifndef ARM64_ENTRY_DATA_H
#define ARM64_ENTRY_DATA_H

/* Offset of syscall_cpu_state_t.entry_ttbr0: the TTBR0 value of the address
   space this CPU runs. Its user half is one page above. */
#define ARM64_PERCPU_TTBR0 72

/* TTBR1 value while user mode runs: ASID 1 in place of the kernel's 0. */
#define ARM64_USER_ASID_BIT 48

#ifndef __ASSEMBLER__
#include <stdint.h>

/* What the exception vectors touch while the user page tables are still loaded.
   With page-table isolation on, this section and .entry.text are the only parts
   of the kernel mapped in user mode, so nothing secret belongs here. */
#define ENTRY_DATA __attribute__((section(".bss.entry")))

extern char _entry_text_start[];
extern char _entry_text_end[];
extern char _entry_data_start[];
extern char _entry_data_end[];

/* Non-zero while user mode runs on its own page tables. */
extern uint32_t g_kpti_on;

void syscall_note_address_space(uint32_t cpu_id, uint64_t ttbr0);
#endif

#endif
