#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Drivers/Module/DriverBinary.h"

void power_manager_start(void);
void power_sleep_in_place(uint32_t ms);
void power_work_ready(void);
void power_event(driver_power_event_t event);

void power_leave(bool restart, bool end_programs);
uint64_t power_request_sleep(void);
bool power_sleep_is_over(uint64_t request);
void power_set_alarm(int64_t realtime_ns);
int64_t power_get_alarm(void);

uint32_t power_supply_count(void);
bool power_get_supply(uint32_t index, driver_power_supply_t *out);
uint32_t power_zone_count(void);
bool power_get_zone(uint32_t index, driver_thermal_zone_t *out);
bool power_get_lid(bool *open);
bool power_device_memory(const char *device_id, uint64_t *base, uint64_t *size);
bool power_i2c_hid_device(uint32_t index, driver_i2c_hid_t *out);
