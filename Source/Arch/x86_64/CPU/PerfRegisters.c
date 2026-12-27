#include "Core/Perf/PerfRegisters.h"

#include <string.h>

#include "Core/Process/ProcessScheduler.h"
#include "Core/Syscall/Syscall.h"

#define USER_CODE_SEGMENT 0x33u
#define USER_DATA_SEGMENT 0x2Bu

enum {
    PERF_AX, PERF_BX, PERF_CX, PERF_DX, PERF_SI, PERF_DI, PERF_BP, PERF_SP, PERF_IP,
    PERF_FLAGS, PERF_CS, PERF_SS, PERF_DS, PERF_ES, PERF_FS, PERF_GS,
    PERF_R8, PERF_R9, PERF_R10, PERF_R11, PERF_R12, PERF_R13, PERF_R14, PERF_R15,
    PERF_COUNT,
};

#define SEGMENT_REGISTERS ((1u << PERF_DS) | (1u << PERF_ES) | (1u << PERF_FS) | (1u << PERF_GS))

uint64_t perf_registers_known(void)
{
    return ((1u << PERF_COUNT) - 1u) & ~SEGMENT_REGISTERS;
}

uint32_t perf_registers_for_program(const perf_registers_t *from, uint64_t *words, uint32_t room)
{
    static const uint8_t order[] = {
        PERF_R15, PERF_R14, PERF_R13, PERF_R12, PERF_BP, PERF_BX, PERF_R11, PERF_R10, PERF_R9,
        PERF_R8, PERF_AX, PERF_CX, PERF_DX, PERF_SI, PERF_DI, PERF_AX, PERF_IP, PERF_CS,
        PERF_FLAGS, PERF_SP, PERF_SS,
    };
    if (room < sizeof(order)) return 0u;
    for (uint32_t i = 0u; i < sizeof(order); ++i) words[i] = from->values[order[i]];
    return sizeof(order);
}

static void finish(perf_registers_t *out)
{
    out->ip = out->values[PERF_IP];
    out->sp = out->values[PERF_SP];
    out->fp = out->values[PERF_BP];
    out->user = (out->values[PERF_CS] & 3u) == 3u;
}

void perf_registers_take(const void *frame, perf_registers_t *out)
{
    static const uint8_t order[] = {
        PERF_R15, PERF_R14, PERF_R13, PERF_R12, PERF_R11, PERF_R10, PERF_R9, PERF_R8,
        PERF_BP, PERF_DI, PERF_SI, PERF_DX, PERF_CX, PERF_BX, PERF_AX,
        PERF_IP, PERF_CS, PERF_FLAGS, PERF_SP, PERF_SS,
    };
    const uint64_t *words = frame;
    memset(out, 0, sizeof(*out));
    for (uint32_t i = 0u; i < sizeof(order); ++i) {
        out->values[order[i]] = words[i];
    }
    finish(out);
}

void perf_registers_of_task(const process_t *proc, perf_registers_t *out)
{
    static const uint8_t order[][2] = {
        { PERF_AX, SYSCALL_FRAME_RAX }, { PERF_BX, SYSCALL_FRAME_RBX },
        { PERF_DX, SYSCALL_FRAME_RDX }, { PERF_SI, SYSCALL_FRAME_RSI },
        { PERF_DI, SYSCALL_FRAME_RDI }, { PERF_BP, SYSCALL_FRAME_RBP },
        { PERF_IP, SYSCALL_FRAME_RCX }, { PERF_CX, SYSCALL_FRAME_RCX },
        { PERF_FLAGS, SYSCALL_FRAME_R11 }, { PERF_R11, SYSCALL_FRAME_R11 },
        { PERF_R8, SYSCALL_FRAME_R8 }, { PERF_R9, SYSCALL_FRAME_R9 },
        { PERF_R10, SYSCALL_FRAME_R10 }, { PERF_R12, SYSCALL_FRAME_R12 },
        { PERF_R13, SYSCALL_FRAME_R13 }, { PERF_R14, SYSCALL_FRAME_R14 },
        { PERF_R15, SYSCALL_FRAME_R15 },
    };
    const uint64_t *words = (const uint64_t *)(uintptr_t)proc->saved_rsp;
    memset(out, 0, sizeof(*out));
    if (words == NULL) {
        return;
    }
    for (uint32_t i = 0u; i < sizeof(order) / sizeof(order[0]); ++i) {
        out->values[order[i][0]] = words[order[i][1]];
    }
    out->values[PERF_SP] = proc->saved_user_rsp;
    out->values[PERF_CS] = USER_CODE_SEGMENT;
    out->values[PERF_SS] = USER_DATA_SEGMENT;
    finish(out);
}
