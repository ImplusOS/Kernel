#pragma once

#include <stdbool.h>
#include <stdint.h>

#define HID_FINGERS_MAX 10u
#define HID_BUTTONS_MAX 3u

typedef struct {
    uint16_t bit;
    uint16_t bits;
} hid_field_t;

typedef struct {
    hid_field_t touching;
    hid_field_t confident;
    hid_field_t id;
    hid_field_t x;
    hid_field_t y;
} hid_finger_t;

typedef struct {
    bool found;
    uint8_t report;
    uint32_t bytes;
    hid_finger_t fingers[HID_FINGERS_MAX];
    uint32_t finger_count;
    hid_field_t count;
    hid_field_t buttons[HID_BUTTONS_MAX];
    int32_t x_least;
    int32_t x_most;
    int32_t y_least;
    int32_t y_most;
    int32_t width_um;
    int32_t height_um;
} hid_touchpad_t;

typedef struct {
    bool found;
    uint8_t report;
    uint32_t bytes;
    hid_field_t x;
    hid_field_t y;
    hid_field_t wheel;
    hid_field_t buttons[HID_BUTTONS_MAX];
} hid_mouse_t;

typedef struct {
    bool found;
    uint8_t report;
    uint32_t bytes;
    hid_field_t field;
} hid_setting_t;

typedef struct {
    hid_touchpad_t touchpad;
    hid_mouse_t mouse;
    hid_setting_t input_mode;
    hid_setting_t surface_switch;
    hid_setting_t button_switch;
    hid_setting_t certificate;
} hid_layout_t;

void hid_read_layout(const uint8_t *data, uint32_t length, hid_layout_t *out);
uint32_t hid_bits(const uint8_t *report, hid_field_t field);
int32_t hid_signed_bits(const uint8_t *report, hid_field_t field);
void hid_set_bits(uint8_t *report, hid_field_t field, uint32_t value);
