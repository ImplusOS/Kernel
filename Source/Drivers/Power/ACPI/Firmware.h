#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <uacpi/namespace.h>
#include <uacpi/types.h>
#include <uacpi/uacpi.h>

#include "Drivers/Module/DriverBinary.h"

#define SUPPLIES_MAX 6u
#define ZONES_MAX 8u

extern const driver_binary_t *g_api;

void firmware_log(const char *text);
void firmware_log_number(const char *text, uint64_t number);
void host_run_work(void);
bool host_work_waits(void);

bool controller_start(void);
void controller_run_pending(void);
bool controller_has_pending(void);

void event_devices_start(void);
void event_devices_run_pending(void);
bool event_devices_have_pending(void);

void buttons_start(void);
bool buttons_lid(bool *open);

void supplies_start(void);
void supplies_refresh(void);
uint32_t supplies_count(void);
bool supplies_get(uint32_t index, driver_power_supply_t *out);

void zones_start(void);
void zones_refresh(void);
uint32_t zones_count(void);
bool zones_get(uint32_t index, driver_thermal_zone_t *out);

void i2c_devices_start(void);
bool i2c_devices_get(uint32_t index, driver_i2c_hid_t *out);

bool memory_of_node(uacpi_namespace_node *node, uint64_t *base, uint64_t *size);
bool memory_of_device(const char *id, uint64_t *base, uint64_t *size);
bool firmware_number(uacpi_namespace_node *node, const char *name, uint64_t *out);
void firmware_copy_name(uacpi_namespace_node *node, char *out, uint32_t capacity);
