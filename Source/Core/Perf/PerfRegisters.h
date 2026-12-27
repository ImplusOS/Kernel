#pragma once

#include <stdbool.h>
#include <stdint.h>

#define PERF_REGISTER_MAX 33u

struct process;

typedef struct {
    uint64_t ip;
    uint64_t sp;
    uint64_t fp;
    bool     user;
    uint64_t values[PERF_REGISTER_MAX];
} perf_registers_t;

uint64_t perf_registers_known(void);
uint32_t perf_registers_for_program(const perf_registers_t *from, uint64_t *words, uint32_t room);
void perf_registers_take(const void *frame, perf_registers_t *out);
void perf_registers_of_task(const struct process *proc, perf_registers_t *out);
