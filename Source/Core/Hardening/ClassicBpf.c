#include "ClassicBpf.h"

#include <stddef.h>

#define BPF_CLASS(code) ((code) & 0x07u)
#define BPF_LD   0x00u
#define BPF_LDX  0x01u
#define BPF_ST   0x02u
#define BPF_STX  0x03u
#define BPF_ALU  0x04u
#define BPF_JMP  0x05u
#define BPF_RET  0x06u
#define BPF_MISC 0x07u

#define BPF_IMM 0x00u
#define BPF_ABS 0x20u
#define BPF_IND 0x40u
#define BPF_MEM 0x60u
#define BPF_LEN 0x80u
#define BPF_MSH 0xA0u

#define BPF_H 0x08u
#define BPF_B 0x10u

#define BPF_ADD 0x00u
#define BPF_SUB 0x10u
#define BPF_MUL 0x20u
#define BPF_DIV 0x30u
#define BPF_OR  0x40u
#define BPF_AND 0x50u
#define BPF_LSH 0x60u
#define BPF_RSH 0x70u
#define BPF_NEG 0x80u
#define BPF_MOD 0x90u
#define BPF_XOR 0xA0u

#define BPF_JA   0x00u
#define BPF_JEQ  0x10u
#define BPF_JGT  0x20u
#define BPF_JGE  0x30u
#define BPF_JSET 0x40u

#define BPF_X    0x08u
#define BPF_RET_K 0x06u
#define BPF_RET_A 0x16u
#define BPF_TAX  0x07u
#define BPF_TXA  0x87u

#define BPF_MEMORY_WORDS 16u

static bool alu_is_valid(uint16_t code, uint32_t k)
{
    const uint32_t operation = code & 0xF0u;
    if (operation > BPF_XOR) return false;
    if (operation == BPF_NEG) return (code & BPF_X) == 0u;
    if ((code & BPF_X) != 0u) return true;
    if (operation == BPF_DIV || operation == BPF_MOD) return k != 0u;
    return (operation != BPF_LSH && operation != BPF_RSH) || k < 32u;
}

static bool load_is_valid(const bpf_insn_t *insn, uint32_t words_only_below)
{
    const uint32_t mode = insn->code & 0xE0u;
    const uint32_t size = insn->code & 0x18u;
    if (insn->code == (BPF_LD | BPF_IMM) || insn->code == (BPF_LD | BPF_LEN)) return true;
    if (insn->code == (BPF_LD | BPF_MEM)) return insn->k < BPF_MEMORY_WORDS;
    if (words_only_below != 0u) {
        return insn->code == (BPF_LD | BPF_ABS) && insn->k < words_only_below &&
               (insn->k & 3u) == 0u;
    }
    return insn->code <= 0xFFu && (mode == BPF_ABS || mode == BPF_IND) && size <= BPF_B;
}

static bool insn_is_valid(const bpf_insn_t *insn, uint32_t left, uint32_t words_only_below)
{
    const uint16_t code = insn->code;
    switch (BPF_CLASS(code)) {
    case BPF_LD:
        return load_is_valid(insn, words_only_below);
    case BPF_LDX:
        return code == (BPF_LDX | BPF_IMM) || code == (BPF_LDX | BPF_LEN) ||
               (code == (BPF_LDX | BPF_MSH | BPF_B) && words_only_below == 0u) ||
               (code == (BPF_LDX | BPF_MEM) && insn->k < BPF_MEMORY_WORDS);
    case BPF_ST:
    case BPF_STX:
        return code <= BPF_STX && insn->k < BPF_MEMORY_WORDS;
    case BPF_ALU:
        return code <= 0xFFu && alu_is_valid(code, insn->k) &&
               (words_only_below == 0u || (code & 0xF0u) != BPF_MOD);
    case BPF_JMP:
        if (code == (BPF_JMP | BPF_JA)) return insn->k < left;
        return code <= (BPF_JMP | BPF_JSET | BPF_X) && (code & 0xF0u) >= BPF_JEQ &&
               insn->jump_true < left && insn->jump_false < left;
    case BPF_RET:
        return code == BPF_RET_K || code == BPF_RET_A;
    default:
        return code == BPF_TAX || code == BPF_TXA;
    }
}

bool bpf_program_is_valid(const bpf_insn_t *program, uint32_t count, uint32_t words_only_below)
{
    if (count == 0u || count > BPF_MAX_INSNS ||
        BPF_CLASS(program[count - 1u].code) != BPF_RET) {
        return false;
    }
    for (uint32_t at = 0u; at < count; ++at) {
        if (!insn_is_valid(&program[at], count - at - 1u, words_only_below)) return false;
    }
    return true;
}

static uint32_t alu_result(uint16_t code, uint32_t a, uint32_t b)
{
    switch (code & 0xF0u) {
    case BPF_ADD: return a + b;
    case BPF_SUB: return a - b;
    case BPF_MUL: return a * b;
    case BPF_DIV: return b != 0u ? a / b : 0u;
    case BPF_MOD: return b != 0u ? a % b : 0u;
    case BPF_OR:  return a | b;
    case BPF_AND: return a & b;
    case BPF_LSH: return b < 32u ? a << b : 0u;
    case BPF_RSH: return b < 32u ? a >> b : 0u;
    case BPF_NEG: return 0u - a;
    default:      return a ^ b;
    }
}

static bool jump_is_taken(uint16_t code, uint32_t a, uint32_t b)
{
    switch (code & 0xF0u) {
    case BPF_JEQ: return a == b;
    case BPF_JGT: return a > b;
    case BPF_JGE: return a >= b;
    default:      return (a & b) != 0u;
    }
}

static bool load_value(const bpf_insn_t *insn, const bpf_input_t *input,
                       const uint32_t memory[BPF_MEMORY_WORDS], uint32_t x, uint32_t *out)
{
    switch (insn->code & 0xE0u) {
    case BPF_IMM: *out = insn->k; return true;
    case BPF_MEM: *out = memory[insn->k]; return true;
    case BPF_LEN: *out = input->length; return true;
    case BPF_MSH:
        if (!input->load(input->context, insn->k, 1u, out)) return false;
        *out = (*out & 0x0Fu) * 4u;
        return true;
    default: {
        const uint32_t size = insn->code & 0x18u;
        const uint32_t base = (insn->code & 0xE0u) == BPF_IND ? x : 0u;
        return input->load(input->context, base + insn->k,
                           size == BPF_B ? 1u : size == BPF_H ? 2u : 4u, out);
    }
    }
}

uint32_t bpf_run(const bpf_insn_t *program, uint32_t count, const bpf_input_t *input)
{
    uint32_t memory[BPF_MEMORY_WORDS] = {0};
    uint32_t a = 0u;
    uint32_t x = 0u;
    for (uint32_t at = 0u; at < count; ++at) {
        const bpf_insn_t *insn = &program[at];
        const uint32_t operand = (insn->code & BPF_X) != 0u ? x : insn->k;
        switch (BPF_CLASS(insn->code)) {
        case BPF_LD:
            if (!load_value(insn, input, memory, x, &a)) return 0u;
            break;
        case BPF_LDX:
            if (!load_value(insn, input, memory, x, &x)) return 0u;
            break;
        case BPF_ST:
            memory[insn->k] = a;
            break;
        case BPF_STX:
            memory[insn->k] = x;
            break;
        case BPF_ALU:
            a = alu_result(insn->code, a, operand);
            break;
        case BPF_JMP:
            if (insn->code == (BPF_JMP | BPF_JA)) {
                at += insn->k;
            } else {
                at += jump_is_taken(insn->code, a, operand) ? insn->jump_true : insn->jump_false;
            }
            break;
        case BPF_RET:
            return insn->code == BPF_RET_A ? a : insn->k;
        default:
            if (insn->code == BPF_TAX) x = a;
            else a = x;
            break;
        }
    }
    return 0u;
}
