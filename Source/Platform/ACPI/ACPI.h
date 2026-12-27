#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "Kernel/BootInfo.h"

#define ACPI_MAX_CPUS 32

#define ACPI_LEGACY_LINES 16

typedef struct {
    uint32_t line;
    bool known;
    bool level;
    bool active_low;
} acpi_legacy_line_t;

typedef struct {
    uint64_t root;
    acpi_legacy_line_t legacy_lines[ACPI_LEGACY_LINES];
    uint64_t lapic_base;
    uint64_t ioapic_base;
    uint32_t ioapic_gsi_base;
    uint8_t  cpu_count;
    uint8_t  cpu_apic_ids[ACPI_MAX_CPUS];
    uint32_t cpu_uid[ACPI_MAX_CPUS];
    uint8_t  cpu_node[ACPI_MAX_CPUS];
    uint32_t pit_gsi;
    uint8_t  pit_level_trigger;
    uint8_t  pit_active_low;
    uint64_t hpet_base;

    uint64_t gicd_base;
    uint64_t gicc_base;
    uint64_t gicr_base;
    uint32_t gicr_length;
    uint8_t  gic_version;
    uint64_t gic_message_base;
    uint32_t gic_message_first;
    uint32_t gic_message_count;

    uint64_t cpu_mpidr[ACPI_MAX_CPUS];
    uint8_t  psci_compliant;
    uint8_t  psci_use_hvc;

    uint32_t pm1a_cnt_blk;
    uint16_t slp_typ_s5;
    bool     has_s5;

    bool     has_bgrt;
    uint64_t bgrt_image_address;
    uint32_t bgrt_image_offset_x;
    uint32_t bgrt_image_offset_y;
    uint16_t bgrt_version;
    uint8_t  bgrt_status;
    uint8_t  bgrt_image_type;
} acpi_info_t;

int  acpi_init(const BOOT_INFO *boot_info);
const acpi_info_t *acpi_get_info(void);
uint64_t acpi_root(void);
const void *acpi_table(const char signature[4], uint32_t *length);
bool acpi_legacy_line(uint32_t number, uint32_t *line, bool *level, bool *active_low);
void acpi_shutdown(void);
void acpi_reboot(void);
