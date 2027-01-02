#pragma once

#include "Bus.h"
#include "ReportDescription.h"
#include "../Touch/Touchpad.h"

#include <stdbool.h>
#include <stdint.h>

#define INPUT_BYTES_MAX 1024u

typedef struct {
    bool ready;
    driver_i2c_hid_t place;
    i2c_bus_t bus;
    hid_layout_t layout;
    uint16_t command_register;
    uint16_t data_register;
    uint32_t input_bytes;
    uint8_t input[INPUT_BYTES_MAX];

    pointer_queue_t *queue;
    touchpad_t pad;
    touchpad_finger_t fingers[TOUCHPAD_FINGERS_MAX];
    uint32_t finger_count;
    uint32_t reports_expected;
    uint32_t reports_seen;
    uint8_t pad_buttons;
    uint8_t mouse_buttons;

    uint32_t failures;
} hid_device_t;

typedef enum {
    HID_READ_FAILED = 0,
    HID_READ_NOTHING,
    HID_READ_REPORT,
} hid_read_t;

bool device_start(hid_device_t *device, pointer_queue_t *queue, const char **reason);
hid_read_t device_read(hid_device_t *device, uint64_t now_ms);
