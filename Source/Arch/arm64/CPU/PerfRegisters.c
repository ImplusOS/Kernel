#include "Core/Perf/PerfRegisters.h"

#include <string.h>

#include "CPU/Exception.h"
#include "Core/Process/ProcessScheduler.h"

#define PERF_FP 29u
#define PERF_SP 31u
#define PERF_PC 32u

uint64_t perf_registers_known(void)
{
    return (UINT64_C(1) << PERF_REGISTER_MAX) - 1u;
}

uint32_t perf_registers_for_program(const perf_registers_t *from, uint64_t *words, uint32_t room)
{
    const uint32_t count = PERF_REGISTER_MAX + 1u;
    if (room < count) return 0u;
    memcpy(words, from->values, sizeof(from->values));
    words[PERF_REGISTER_MAX] = 0u;
    return count;
}

void perf_registers_take(const void *frame, perf_registers_t *out)
{
    const arm64_exception_frame_t *from = frame;
    memcpy(out->values, from->x, PERF_SP * sizeof(uint64_t));
    out->values[PERF_SP] = from->sp_el0;
    out->values[PERF_PC] = from->elr_el1;
    out->ip = from->elr_el1;
    out->sp = from->sp_el0;
    out->fp = from->x[PERF_FP];
    out->user = (from->spsr_el1 & 0xCu) == 0u;
}

void perf_registers_of_task(const process_t *proc, perf_registers_t *out)
{
    if (proc->saved_rsp == 0u) {
        memset(out, 0, sizeof(*out));
        return;
    }
    perf_registers_take((const void *)(uintptr_t)proc->saved_rsp, out);
}
