#include "Interfaces/CPU_Topology.h"

#include "Interfaces/HAL_CPU.h"
#include "SMP/SMP.h"

#define LEAF_FEATURES 1u
#define LEAF_TOPOLOGY 0x0Bu
#define SHIFT_MASK    0x1Fu

static uint32_t bits_for(uint32_t count)
{
    uint32_t bits = 0u;
    while ((1u << bits) < count) {
        ++bits;
    }
    return bits;
}

static void read_shifts(uint32_t *thread_bits, uint32_t *package_bits)
{
    uint32_t eax = 0u, ebx = 0u, ecx = 0u, edx = 0u;
    hal_cpu_get_id(0u, 0u, &eax, &ebx, &ecx, &edx);
    if (eax >= LEAF_TOPOLOGY) {
        hal_cpu_get_id(LEAF_TOPOLOGY, 0u, &eax, &ebx, &ecx, &edx);
        if ((ebx & 0xFFFFu) != 0u) {
            *thread_bits = eax & SHIFT_MASK;
            hal_cpu_get_id(LEAF_TOPOLOGY, 1u, &eax, &ebx, &ecx, &edx);
            *package_bits = (ebx & 0xFFFFu) != 0u ? eax & SHIFT_MASK : *thread_bits;
            return;
        }
    }
    hal_cpu_get_id(LEAF_FEATURES, 0u, &eax, &ebx, &ecx, &edx);
    const uint32_t together = (edx & (1u << 28)) != 0u ? (ebx >> 16) & 0xFFu : 1u;
    *thread_bits = 0u;
    *package_bits = bits_for(together != 0u ? together : 1u);
}

void cpu_topology_place(uint32_t cpu, cpu_place_t *out)
{
    uint32_t thread_bits;
    uint32_t package_bits;
    read_shifts(&thread_bits, &package_bits);
    const uint32_t identity = smp_get_hardware_id(cpu);
    out->package = identity >> package_bits;
    out->core = (identity & ((1u << package_bits) - 1u)) >> thread_bits;
    out->thread = identity & ((1u << thread_bits) - 1u);
}

uint64_t cpu_topology_identification(void)
{
    return 0u;
}
