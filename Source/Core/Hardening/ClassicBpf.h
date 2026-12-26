#pragma once

#include <stdbool.h>
#include <stdint.h>

#define BPF_MAX_INSNS 4096u

typedef struct {
    uint16_t code;
    uint8_t  jump_true;
    uint8_t  jump_false;
    uint32_t k;
} bpf_insn_t;

typedef struct {
    const void *context;
    uint32_t    length;
    bool      (*load)(const void *context, uint32_t offset, uint32_t bytes, uint32_t *out);
} bpf_input_t;

bool bpf_program_is_valid(const bpf_insn_t *program, uint32_t count, uint32_t words_only_below);
uint32_t bpf_run(const bpf_insn_t *program, uint32_t count, const bpf_input_t *input);
