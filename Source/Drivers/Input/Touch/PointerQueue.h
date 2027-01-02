#pragma once

#include "Drivers/Module/DriverBinary.h"

#include <stdbool.h>
#include <stdint.h>

#define POINTER_QUEUE_SIZE 128u

typedef struct {
    const driver_binary_t *api;
    driver_mouse_event_t events[POINTER_QUEUE_SIZE];
    uint32_t first;
    uint32_t count;
    volatile uint32_t locked;
} pointer_queue_t;

void pointer_queue_reset(pointer_queue_t *queue, const driver_binary_t *api);
void pointer_queue_push(pointer_queue_t *queue, const driver_mouse_event_t *event);
bool pointer_queue_pop(pointer_queue_t *queue, driver_mouse_event_t *out);
void pointer_queue_move(pointer_queue_t *queue, int32_t dx, int32_t dy, int32_t wheel,
                        uint8_t buttons, uint8_t flags);
