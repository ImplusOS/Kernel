#pragma once

#include <stdint.h>

struct process;

#define NOTE_PRSTATUS       1u
#define NOTE_PRFPREG        2u
#define NOTE_ARM_TLS        0x401u
#define NOTE_ARM_HW_BREAK   0x402u
#define NOTE_ARM_HW_WATCH   0x403u
#define NOTE_ARM_SYSTEM_CALL 0x404u

#if defined(__x86_64__)
#define LINUX_GENERAL_WORDS 27u
#define LINUX_FP_BYTES      512u
#define LINUX_AUDIT_ARCH    0xC000003Eu
#else
#define LINUX_GENERAL_WORDS 34u
#define LINUX_FP_BYTES      528u
#define LINUX_AUDIT_ARCH    0xC00000B7u
#endif

#define LINUX_REGISTER_BYTES 544u

void linux_registers_read(struct process *proc, uint64_t words[LINUX_GENERAL_WORDS]);
int32_t linux_registers_write(struct process *proc, const uint64_t words[LINUX_GENERAL_WORDS]);
int32_t linux_register_set_read(struct process *proc, uint32_t type, uint8_t *bytes,
                                uint32_t *size);
int32_t linux_register_set_write(struct process *proc, uint32_t type, const uint8_t *bytes,
                                 uint32_t size);
uint64_t linux_registers_place(const struct process *proc);
uint64_t linux_registers_stack(const struct process *proc);
int64_t linux_registers_result(const struct process *proc);
