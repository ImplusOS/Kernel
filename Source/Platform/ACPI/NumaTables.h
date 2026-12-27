#pragma once

#include <stdint.h>

#include "Platform/ACPI/ACPI.h"

void acpi_read_numa(acpi_info_t *info, const uint8_t *affinity, uint32_t affinity_bytes,
                    const uint8_t *distances, uint32_t distances_bytes);
