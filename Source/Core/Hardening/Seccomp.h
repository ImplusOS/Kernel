#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "ClassicBpf.h"

#define SECCOMP_MODE_OFF    0u
#define SECCOMP_MODE_STRICT 1u
#define SECCOMP_MODE_FILTER 2u

#define SECCOMP_RET_KILL_PROCESS 0x80000000u
#define SECCOMP_RET_KILL_THREAD  0x00000000u
#define SECCOMP_RET_TRAP         0x00030000u
#define SECCOMP_RET_ERRNO        0x00050000u
#define SECCOMP_RET_USER_NOTIF   0x7FC00000u
#define SECCOMP_RET_TRACE        0x7FF00000u
#define SECCOMP_RET_LOG          0x7FFC0000u
#define SECCOMP_RET_ALLOW        0x7FFF0000u
#define SECCOMP_RET_ACTION       0xFFFF0000u
#define SECCOMP_RET_DATA         0x0000FFFFu

#define SECCOMP_FILTER_MAX_INSNS BPF_MAX_INSNS
#define SECCOMP_CHAIN_MAX_INSNS  32768u

typedef bpf_insn_t seccomp_insn_t;

typedef struct {
    int32_t  number;
    uint32_t arch;
    uint64_t ip;
    uint64_t args[6];
} seccomp_data_t;

typedef struct seccomp_filter seccomp_filter_t;

bool seccomp_program_is_valid(const seccomp_insn_t *program, uint32_t count);
seccomp_filter_t *seccomp_filter_create(const seccomp_insn_t *program, uint32_t count,
                                        seccomp_filter_t *previous);
void seccomp_filter_hold(seccomp_filter_t *filter);
void seccomp_filter_drop(seccomp_filter_t *filter);
bool seccomp_filter_extends(const seccomp_filter_t *filter, const seccomp_filter_t *ancestor);
uint32_t seccomp_filter_total(const seccomp_filter_t *filter);
uint32_t seccomp_filter_run(const seccomp_filter_t *filter, const seccomp_data_t *data);
