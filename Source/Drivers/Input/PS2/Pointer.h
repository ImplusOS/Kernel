#pragma once

#include "Drivers/Module/DriverBinary.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    POINTER_NONE = 0,
    POINTER_MOUSE,
    POINTER_WHEEL_MOUSE,
    POINTER_SYNAPTICS,
} pointer_kind_t;

void pointer_reset(void);
pointer_kind_t pointer_start(void);
void pointer_take(uint8_t value);
void pointer_tick(void);
bool pointer_wants_start(void);
bool pointer_read(driver_mouse_event_t *out);
