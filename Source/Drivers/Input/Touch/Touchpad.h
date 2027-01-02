#pragma once

#include "PointerQueue.h"

#include <stdbool.h>
#include <stdint.h>

#define TOUCHPAD_FINGERS_MAX 10u
#define TOUCHPAD_BUTTONS_WAITING_MAX 8u

typedef struct {
    uint32_t id;
    bool palm;
    int32_t x_um;
    int32_t y_um;
} touchpad_finger_t;

typedef struct {
    bool used;
    bool palm;
    bool moving;
    uint32_t id;
    int32_t start_x;
    int32_t start_y;
    int32_t x;
    int32_t y;
    int32_t dx;
    int32_t dy;
} touchpad_track_t;

typedef enum {
    TOUCHPAD_TAP_NONE = 0,
    TOUCHPAD_TAP_HELD,
    TOUCHPAD_TAP_TOUCHED_AGAIN,
    TOUCHPAD_TAP_DRAGGING,
} touchpad_tap_t;

typedef struct {
    pointer_queue_t *queue;
    int32_t width_um;
    int32_t height_um;
    bool one_button;

    touchpad_track_t tracks[TOUCHPAD_FINGERS_MAX];
    uint32_t fingers;
    uint32_t fingers_most;
    uint64_t touched_ms;
    uint64_t frame_ms;
    bool session_moved;
    bool session_clicked;
    bool scrolling;
    int32_t scroll_um;
    int64_t rest_x;
    int64_t rest_y;

    touchpad_tap_t tap;
    uint8_t tap_button;
    uint64_t tap_release_ms;

    uint8_t pressed_raw;
    uint8_t pressed;

    uint8_t waiting[TOUCHPAD_BUTTONS_WAITING_MAX];
    uint32_t waiting_count;
    uint8_t shown_buttons;
    uint64_t shown_ms;
} touchpad_t;

void touchpad_reset(touchpad_t *pad, pointer_queue_t *queue, int32_t width_um, int32_t height_um,
                    bool one_button);
void touchpad_frame(touchpad_t *pad, const touchpad_finger_t *fingers, uint32_t count,
                    uint8_t buttons, uint64_t now_ms);
void touchpad_tick(touchpad_t *pad, uint64_t now_ms);
bool touchpad_is_busy(const touchpad_t *pad);
