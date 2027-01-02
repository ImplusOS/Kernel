#pragma once

#include "Drivers/Module/DriverBinary.h"

#include <stdbool.h>
#include <stdint.h>

extern const driver_binary_t *g_api;

uint64_t ps2_now_ms(void);

bool controller_start(const char **reason);
bool controller_take(uint8_t *value, bool *from_pointer);

bool keyboard_port_command(uint8_t command);
void pointer_port_enable(bool enable);
bool pointer_port_command(uint8_t command);
bool pointer_port_answer(uint8_t *out, uint32_t count);
