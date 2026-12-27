#include "Interfaces/CPU_Topology.h"

#include "Core/Memory/Numa.h"

void cpu_topology_place(uint32_t cpu, cpu_place_t *out)
{
    *out = (cpu_place_t){ .package = numa_node_of_cpu(cpu), .core = cpu };
}

uint64_t cpu_topology_identification(void)
{
    uint64_t value;
    __asm__ volatile("mrs %0, midr_el1" : "=r"(value));
    return value;
}
