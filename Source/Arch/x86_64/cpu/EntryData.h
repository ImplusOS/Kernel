#pragma once
#ifndef X86_64_ENTRY_DATA_H
#define X86_64_ENTRY_DATA_H

#include <stdint.h>

/* Everything the CPU or the entry stubs touch while the user page tables are
   still loaded: IDT, GDT, TSS, per-CPU entry state and the entry stacks. With
   page-table isolation on, this section and .entry.text are the only parts of
   the kernel a user address space maps, so nothing secret belongs here. */
#define ENTRY_DATA __attribute__((section(".bss.entry")))
#define ENTRY_PAGE_DATA __attribute__((section(".bss.entry.page"), aligned(4096)))

#define ENTRY_STACK_PAGE  4096u
#define ENTRY_STACK_DF    1024u
#define ENTRY_STACK_NMI   2048u
#define ENTRY_STACK_USER  4096u

/* Offset of syscall_cpu_state_t.user_flush. */
#define HAL_PERCPU_USER_FLUSH 72

void hal_cpu_user_tlb_tracking_start(void);

extern char _entry_text_start[];
extern char _entry_text_end[];
extern char _entry_data_start[];
extern char _entry_data_end[];

/* OR-ed into a kernel CR3 to get its user half; 0 while isolation is off. */
extern uint64_t g_kpti_user_bits;
/* CR3 bit 63 (keep this PCID's translations) when PCIDs are in use, else 0. */
extern uint64_t g_kpti_noflush;

uint64_t gdt_entry_stack_top(uint32_t cpu_id);

#endif
