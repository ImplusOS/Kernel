#include "Platform/ACPI/NumaTables.h"

#include <stdbool.h>
#include <stddef.h>

#include "Core/Memory/Numa.h"
#include "MemoryManagement/Memory.h"

#define HEADER_BYTES 36u
#define AFFINITY_ENTRIES_AT 48u
#define DISTANCE_ENTRIES_AT 44u
#define ENABLED 1u

#define KIND_LOCAL_APIC 0u
#define KIND_MEMORY     1u
#define KIND_X2APIC     2u
#define KIND_GICC       3u

#define BYTES_LOCAL_APIC 16u
#define BYTES_MEMORY     40u
#define BYTES_X2APIC     24u
#define BYTES_GICC       18u

static uint32_t read32(const uint8_t *at)
{
    return (uint32_t)at[0] | (uint32_t)at[1] << 8 | (uint32_t)at[2] << 16 | (uint32_t)at[3] << 24;
}

static uint64_t read64(const uint8_t *at)
{
    return read32(at) | (uint64_t)read32(at + 4u) << 32;
}

static void place_processor(acpi_info_t *info, const uint32_t *identities, uint32_t identity,
                            uint32_t domain)
{
    const uint8_t node = numa_node_for_domain(domain);
    for (uint32_t i = 0u; i < info->cpu_count && node != NUMA_NODE_NONE; ++i) {
        if (identities[i] == identity) {
            info->cpu_node[i] = node;
        }
    }
}

static void read_entry(acpi_info_t *info, const uint8_t *entry, uint32_t bytes)
{
    if (entry[0] == KIND_MEMORY && bytes >= BYTES_MEMORY && (read32(entry + 28u) & ENABLED) != 0u) {
        const uint8_t node = numa_node_for_domain(read32(entry + 2u));
        if (node != NUMA_NODE_NONE) {
            memory_add_node_range(node, read64(entry + 8u), read64(entry + 16u));
        }
    } else if (entry[0] == KIND_LOCAL_APIC && bytes >= BYTES_LOCAL_APIC &&
               (read32(entry + 4u) & ENABLED) != 0u) {
        const uint32_t domain = entry[2] | (read32(entry + 8u) & 0xFFFFFF00u);
        place_processor(info, info->cpu_uid, entry[3], domain);
    } else if (entry[0] == KIND_X2APIC && bytes >= BYTES_X2APIC &&
               (read32(entry + 12u) & ENABLED) != 0u) {
        place_processor(info, info->cpu_uid, read32(entry + 8u), read32(entry + 4u));
    } else if (entry[0] == KIND_GICC && bytes >= BYTES_GICC &&
               (read32(entry + 10u) & ENABLED) != 0u) {
        place_processor(info, info->cpu_uid, read32(entry + 6u), read32(entry + 2u));
    }
}

static void read_distances(const uint8_t *table, uint32_t bytes)
{
    const uint64_t count = bytes >= DISTANCE_ENTRIES_AT ? read64(table + HEADER_BYTES) : 0u;
    if (count == 0u || count > bytes || count * count > bytes - DISTANCE_ENTRIES_AT) {
        return;
    }
    for (uint32_t from = 0u; from < count; ++from) {
        for (uint32_t to = 0u; to < count; ++to) {
            const uint8_t a = numa_find_domain(from);
            const uint8_t b = numa_find_domain(to);
            if (a != NUMA_NODE_NONE && b != NUMA_NODE_NONE) {
                numa_set_distance(a, b, table[DISTANCE_ENTRIES_AT + from * count + to]);
            }
        }
    }
}

void acpi_read_numa(acpi_info_t *info, const uint8_t *affinity, uint32_t affinity_bytes,
                    const uint8_t *distances, uint32_t distances_bytes)
{
    if (affinity == NULL) {
        return;
    }
    for (uint32_t at = AFFINITY_ENTRIES_AT; at + 2u <= affinity_bytes;) {
        const uint32_t bytes = affinity[at + 1u];
        if (bytes < 2u || bytes > affinity_bytes - at) {
            break;
        }
        read_entry(info, affinity + at, bytes);
        at += bytes;
    }
    if (distances != NULL) {
        read_distances(distances, distances_bytes);
    }
    numa_start();
}
