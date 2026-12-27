#pragma once

#include <stdint.h>

typedef struct {
    uint32_t package;
    uint32_t core;
    uint32_t thread;
} cpu_place_t;

void cpu_topology_place(uint32_t cpu, cpu_place_t *out);
uint64_t cpu_topology_identification(void);
