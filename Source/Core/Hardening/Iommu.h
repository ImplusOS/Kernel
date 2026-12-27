#pragma once

#include <stdbool.h>
#include <stdint.h>

void iommu_start(void);
bool iommu_allow(uint64_t address, uint64_t bytes);
void iommu_deny(uint64_t address, uint64_t bytes);
void iommu_admit(uint8_t bus, uint8_t device, uint8_t function);
void iommu_on_timer_tick(void);
const char *iommu_name(void);
