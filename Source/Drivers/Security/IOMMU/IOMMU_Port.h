#pragma once

#include "Drivers/Module/DriverBinary.h"
#include "Interfaces/MMIO.h"

#define IOMMU_PAGE      4096u
#define IOMMU_ENTRIES   512u
#define IOMMU_UNITS_MAX 16u
#define IOMMU_POLLS     1000000u

typedef struct {
    uint64_t (*table)(uint64_t address, uint32_t level);
    uint64_t (*page)(uint64_t address);
    uint32_t levels;
    bool     coherent;
} table_format_t;

typedef struct {
    const char *name;
    bool     (*find)(void);
    bool     (*start)(void);
    bool     (*enable)(void);
    void     (*changed)(bool removed);
    bool     (*admit)(uint32_t requester);
    uint32_t (*take_faults)(driver_iommu_fault_t *faults, uint32_t capacity);
} iommu_port_t;

extern const driver_binary_t *g_api;
extern const iommu_port_t g_vtd_port;
extern const iommu_port_t g_amd_port;
extern const iommu_port_t g_smmu_port;

uint64_t iommu_load(const uint8_t *at, uint32_t bytes);
void    *iommu_pages(size_t pages, uint64_t *address);
void    *iommu_aligned_pages(size_t pages, uint64_t *address);
void     iommu_flush(const volatile void *start, size_t bytes);
bool     iommu_wait32(const volatile uint8_t *address, uint32_t mask, uint32_t wanted);
bool     iommu_wait64(const volatile uint8_t *address, uint64_t mask, uint64_t wanted);

bool     tables_start(const table_format_t *format);
uint64_t tables_root(void);
bool     tables_add(uint64_t address, uint64_t bytes);
void     tables_remove(uint64_t address, uint64_t bytes);
