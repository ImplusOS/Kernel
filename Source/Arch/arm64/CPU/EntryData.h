#pragma once
#ifndef ARM64_ENTRY_DATA_H
#define ARM64_ENTRY_DATA_H

#define ARM64_PERCPU_TTBR0 72

#define ARM64_USER_ASID_BIT 48

#ifndef __ASSEMBLER__
#include <stdint.h>

#define ENTRY_DATA __attribute__((section(".bss.entry")))

extern char _entry_text_start[];
extern char _entry_text_end[];
extern char _entry_data_start[];
extern char _entry_data_end[];

extern uint32_t g_kpti_on;

void syscall_note_address_space(uint32_t cpu_id, uint64_t ttbr0);
#endif

#endif
