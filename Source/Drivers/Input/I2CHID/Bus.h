#pragma once

#include "Drivers/Module/DriverBinary.h"

#include <stdbool.h>
#include <stdint.h>

extern const driver_binary_t *g_api;

typedef struct {
    volatile uint8_t *registers;
    uint32_t speed_bits;
    uint32_t high_register;
    uint32_t high;
    uint32_t low;
    uint32_t hold;
    uint32_t send_room;
    uint32_t receive_room;
} i2c_bus_t;

typedef struct {
    const uint8_t *out;
    uint32_t out_bytes;
    uint8_t *in;
    uint32_t in_bytes;
} i2c_message_t;

bool bus_open(i2c_bus_t *bus, const driver_i2c_hid_t *device, const char **reason);
bool bus_transfer(i2c_bus_t *bus, uint16_t address, const i2c_message_t *message);
