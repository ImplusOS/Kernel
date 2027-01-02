#pragma once

#include "Drivers/Module/DriverBinary.h"

#include <stdbool.h>
#include <stdint.h>

void keyboard_reset(void);
void keyboard_take(uint8_t value);
bool keyboard_read(driver_keyboard_event_t *out);
