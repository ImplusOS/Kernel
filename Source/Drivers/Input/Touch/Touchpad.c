#include "Touchpad.h"

#define BUTTON_LEFT   0x01u
#define BUTTON_RIGHT  0x02u
#define BUTTON_MIDDLE 0x04u

#define MOVE_START_UM     400
#define TAP_SLOP_UM       2000
#define TAP_MAX_MS        220u
#define TAP_HOLD_MS       170u
#define BUTTON_SPACING_MS 32u

#define SCROLL_START_UM 1200
#define SCROLL_NOTCH_UM 5000

#define SLOW_UM_PER_MS 20
#define FAST_UM_PER_MS 220
#define SLOW_GAIN      8
#define FAST_GAIN      24
#define FRAME_MS_MAX   40u

static int32_t magnitude(int32_t value)
{
    return value < 0 ? -value : value;
}

static int32_t larger(int32_t a, int32_t b)
{
    return a > b ? a : b;
}

static void show_buttons(touchpad_t *pad, uint8_t buttons, uint64_t now_ms)
{
    pad->shown_buttons = buttons;
    pad->shown_ms = now_ms;
    pointer_queue_move(pad->queue, 0, 0, 0, buttons, DRIVER_MOUSE_FLAG_TOUCHPAD);
}

static void show_waiting(touchpad_t *pad, uint64_t now_ms)
{
    if (pad->waiting_count == 0u || now_ms - pad->shown_ms < BUTTON_SPACING_MS) {
        return;
    }
    const uint8_t next = pad->waiting[0];
    --pad->waiting_count;
    for (uint32_t i = 0u; i < pad->waiting_count; ++i) {
        pad->waiting[i] = pad->waiting[i + 1u];
    }
    show_buttons(pad, next, now_ms);
}

static void want_buttons(touchpad_t *pad, uint8_t buttons, uint64_t now_ms)
{
    const uint8_t last = pad->waiting_count != 0u ? pad->waiting[pad->waiting_count - 1u]
                                                  : pad->shown_buttons;
    if (buttons == last) {
        return;
    }
    if (pad->waiting_count == TOUCHPAD_BUTTONS_WAITING_MAX) {
        pad->waiting[TOUCHPAD_BUTTONS_WAITING_MAX - 1u] = buttons;
    } else {
        pad->waiting[pad->waiting_count++] = buttons;
    }
    show_waiting(pad, now_ms);
}

static void update_buttons(touchpad_t *pad, uint64_t now_ms)
{
    const uint8_t tapped = pad->tap != TOUCHPAD_TAP_NONE ? pad->tap_button : 0u;
    want_buttons(pad, (uint8_t)(pad->pressed | tapped), now_ms);
}

static touchpad_track_t *track_of(touchpad_t *pad, uint32_t id)
{
    for (uint32_t i = 0u; i < TOUCHPAD_FINGERS_MAX; ++i) {
        if (pad->tracks[i].used && pad->tracks[i].id == id) {
            return &pad->tracks[i];
        }
    }
    return NULL;
}

static touchpad_track_t *free_track(touchpad_t *pad)
{
    for (uint32_t i = 0u; i < TOUCHPAD_FINGERS_MAX; ++i) {
        if (!pad->tracks[i].used) {
            return &pad->tracks[i];
        }
    }
    return NULL;
}

static void follow(touchpad_t *pad, const touchpad_finger_t *finger)
{
    touchpad_track_t *track = track_of(pad, finger->id);
    if (track == NULL) {
        track = free_track(pad);
        if (track == NULL) {
            return;
        }
        *track = (touchpad_track_t){
            .used = true, .id = finger->id,
            .start_x = finger->x_um, .start_y = finger->y_um,
            .x = finger->x_um, .y = finger->y_um,
        };
    }
    track->palm = track->palm || finger->palm;
    const int32_t away = larger(magnitude(finger->x_um - track->start_x),
                                magnitude(finger->y_um - track->start_y));
    if (!track->moving) {
        track->moving = away >= MOVE_START_UM;
    } else {
        track->dx = finger->x_um - track->x;
        track->dy = finger->y_um - track->y;
    }
    if (!track->palm && away >= TAP_SLOP_UM) {
        pad->session_moved = true;
    }
    track->x = finger->x_um;
    track->y = finger->y_um;
}

static void forget_lifted(touchpad_t *pad, const touchpad_finger_t *fingers, uint32_t count)
{
    for (uint32_t i = 0u; i < TOUCHPAD_FINGERS_MAX; ++i) {
        bool present = false;
        for (uint32_t j = 0u; j < count && !present; ++j) {
            present = fingers[j].id == pad->tracks[i].id;
        }
        pad->tracks[i].used = pad->tracks[i].used && present;
        pad->tracks[i].dx = 0;
        pad->tracks[i].dy = 0;
    }
}

static uint32_t fingers_down(const touchpad_t *pad)
{
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < TOUCHPAD_FINGERS_MAX; ++i) {
        count += pad->tracks[i].used && !pad->tracks[i].palm ? 1u : 0u;
    }
    return count;
}

static const touchpad_track_t *fastest(const touchpad_t *pad)
{
    const touchpad_track_t *best = NULL;
    int32_t best_way = -1;
    for (uint32_t i = 0u; i < TOUCHPAD_FINGERS_MAX; ++i) {
        const touchpad_track_t *track = &pad->tracks[i];
        const int32_t way = larger(magnitude(track->dx), magnitude(track->dy));
        if (track->used && !track->palm && way > best_way) {
            best = track;
            best_way = way;
        }
    }
    return best;
}

static uint8_t button_for_press(const touchpad_t *pad)
{
    if (pad->fingers >= 3u) {
        return BUTTON_MIDDLE;
    }
    if (pad->fingers == 2u) {
        return BUTTON_RIGHT;
    }
    const touchpad_track_t *track = fastest(pad);
    const bool corner = track != NULL && track->x > pad->width_um / 2 &&
                        track->y > pad->height_um - pad->height_um / 5;
    return corner ? BUTTON_RIGHT : BUTTON_LEFT;
}

static void take_buttons(touchpad_t *pad, uint8_t buttons)
{
    if (buttons != pad->pressed_raw) {
        if (!pad->one_button) {
            pad->pressed = buttons;
        } else if (buttons == 0u) {
            pad->pressed = 0u;
        } else if (pad->pressed == 0u) {
            pad->pressed = button_for_press(pad);
        }
        pad->pressed_raw = buttons;
    }
    if (buttons != 0u) {
        pad->session_clicked = true;
        pad->tap = TOUCHPAD_TAP_NONE;
    }
}

static int32_t gain_at(int32_t um, uint32_t elapsed_ms)
{
    const int32_t speed = um / (int32_t)elapsed_ms;
    if (speed <= SLOW_UM_PER_MS) {
        return SLOW_GAIN;
    }
    if (speed >= FAST_UM_PER_MS) {
        return FAST_GAIN;
    }
    return SLOW_GAIN + (FAST_GAIN - SLOW_GAIN) * (speed - SLOW_UM_PER_MS) /
                           (FAST_UM_PER_MS - SLOW_UM_PER_MS);
}

static void move_pointer(touchpad_t *pad, const touchpad_track_t *track, uint32_t elapsed_ms)
{
    if (track == NULL || (track->dx == 0 && track->dy == 0)) {
        return;
    }
    const int32_t gain = gain_at(larger(magnitude(track->dx), magnitude(track->dy)), elapsed_ms);
    pad->rest_x += (int64_t)track->dx * gain;
    pad->rest_y += (int64_t)track->dy * gain;
    const int32_t dx = (int32_t)(pad->rest_x / 1000);
    const int32_t dy = (int32_t)(pad->rest_y / 1000);
    pad->rest_x -= (int64_t)dx * 1000;
    pad->rest_y -= (int64_t)dy * 1000;
    if (dx != 0 || dy != 0) {
        pointer_queue_move(pad->queue, dx, dy, 0, pad->shown_buttons, DRIVER_MOUSE_FLAG_TOUCHPAD);
    }
}

static void scroll(touchpad_t *pad)
{
    int32_t sum = 0;
    int32_t count = 0;
    for (uint32_t i = 0u; i < TOUCHPAD_FINGERS_MAX; ++i) {
        if (pad->tracks[i].used && !pad->tracks[i].palm) {
            sum += pad->tracks[i].dy;
            ++count;
        }
    }
    if (count == 0) {
        return;
    }
    pad->scroll_um += sum / count;
    if (!pad->scrolling) {
        if (magnitude(pad->scroll_um) < SCROLL_START_UM) {
            return;
        }
        pad->scrolling = true;
        pad->scroll_um = pad->scroll_um > 0 ? SCROLL_NOTCH_UM : -SCROLL_NOTCH_UM;
    }
    const int32_t notches = pad->scroll_um / SCROLL_NOTCH_UM;
    if (notches != 0) {
        pad->scroll_um -= notches * SCROLL_NOTCH_UM;
        pointer_queue_move(pad->queue, 0, 0, notches, pad->shown_buttons,
                           DRIVER_MOUSE_FLAG_TOUCHPAD);
    }
}

static void begin_session(touchpad_t *pad, uint64_t now_ms)
{
    pad->touched_ms = now_ms;
    pad->fingers_most = 0u;
    pad->session_moved = false;
    pad->session_clicked = false;
    pad->rest_x = 0;
    pad->rest_y = 0;
    if (pad->tap == TOUCHPAD_TAP_HELD && pad->tap_button == BUTTON_LEFT) {
        pad->tap = TOUCHPAD_TAP_TOUCHED_AGAIN;
    }
}

static uint8_t button_for_tap(uint32_t fingers)
{
    return fingers == 1u ? BUTTON_LEFT : (fingers == 2u ? BUTTON_RIGHT
                                                       : (fingers == 3u ? BUTTON_MIDDLE : 0u));
}

static void end_session(touchpad_t *pad, uint64_t now_ms)
{
    const bool again = pad->tap == TOUCHPAD_TAP_TOUCHED_AGAIN;
    const uint8_t button = button_for_tap(pad->fingers_most);
    const bool tapped = !pad->session_moved && !pad->session_clicked && button != 0u &&
                        now_ms - pad->touched_ms <= TAP_MAX_MS;
    if (pad->tap != TOUCHPAD_TAP_NONE && (again || pad->tap == TOUCHPAD_TAP_DRAGGING || tapped)) {
        pad->tap = TOUCHPAD_TAP_NONE;
        update_buttons(pad, now_ms);
    }
    if (tapped) {
        pad->tap = TOUCHPAD_TAP_HELD;
        pad->tap_button = button;
        pad->tap_release_ms = now_ms + (button == BUTTON_LEFT ? TAP_HOLD_MS : BUTTON_SPACING_MS);
    }
}

void touchpad_reset(touchpad_t *pad, pointer_queue_t *queue, int32_t width_um, int32_t height_um,
                    bool one_button)
{
    for (uint32_t i = 0u; i < TOUCHPAD_FINGERS_MAX; ++i) {
        pad->tracks[i].used = false;
    }
    pad->queue = queue;
    pad->width_um = width_um;
    pad->height_um = height_um;
    pad->one_button = one_button;
    pad->fingers = 0u;
    pad->fingers_most = 0u;
    pad->touched_ms = 0u;
    pad->frame_ms = 0u;
    pad->session_moved = false;
    pad->session_clicked = false;
    pad->scrolling = false;
    pad->scroll_um = 0;
    pad->rest_x = 0;
    pad->rest_y = 0;
    pad->tap = TOUCHPAD_TAP_NONE;
    pad->tap_button = 0u;
    pad->tap_release_ms = 0u;
    pad->pressed_raw = 0u;
    pad->pressed = 0u;
    pad->waiting_count = 0u;
    pad->shown_buttons = 0u;
    pad->shown_ms = 0u;
}

void touchpad_frame(touchpad_t *pad, const touchpad_finger_t *fingers, uint32_t count,
                    uint8_t buttons, uint64_t now_ms)
{
    const uint64_t since = now_ms - pad->frame_ms;
    const uint32_t elapsed_ms = since == 0u ? 1u
                                : (since > FRAME_MS_MAX ? FRAME_MS_MAX : (uint32_t)since);
    const uint32_t before = pad->fingers;

    forget_lifted(pad, fingers, count);
    for (uint32_t i = 0u; i < count; ++i) {
        follow(pad, &fingers[i]);
    }
    pad->fingers = fingers_down(pad);
    if (before == 0u && pad->fingers != 0u) {
        begin_session(pad, now_ms);
    }
    pad->fingers_most = pad->fingers > pad->fingers_most ? pad->fingers : pad->fingers_most;
    if (pad->fingers != 2u || before != 2u) {
        pad->scrolling = false;
        pad->scroll_um = 0;
    }

    take_buttons(pad, buttons);
    if (pad->tap == TOUCHPAD_TAP_TOUCHED_AGAIN && pad->fingers > 1u) {
        pad->tap = TOUCHPAD_TAP_NONE;
    }
    if (pad->tap == TOUCHPAD_TAP_TOUCHED_AGAIN &&
        (pad->session_moved || now_ms - pad->touched_ms > TAP_MAX_MS)) {
        pad->tap = TOUCHPAD_TAP_DRAGGING;
    }
    if (before != 0u && pad->fingers == 0u) {
        end_session(pad, now_ms);
    }
    update_buttons(pad, now_ms);

    if (pad->fingers == 1u || (pad->fingers > 1u && pad->pressed != 0u)) {
        move_pointer(pad, fastest(pad), elapsed_ms);
    } else if (pad->fingers == 2u && before == 2u) {
        scroll(pad);
    }
    pad->frame_ms = now_ms;
}

void touchpad_tick(touchpad_t *pad, uint64_t now_ms)
{
    if (pad->queue == NULL) {
        return;
    }
    if (pad->tap == TOUCHPAD_TAP_HELD && now_ms >= pad->tap_release_ms) {
        pad->tap = TOUCHPAD_TAP_NONE;
        update_buttons(pad, now_ms);
    }
    show_waiting(pad, now_ms);
}

bool touchpad_is_busy(const touchpad_t *pad)
{
    return pad->fingers != 0u || pad->tap != TOUCHPAD_TAP_NONE || pad->waiting_count != 0u ||
           pad->pressed_raw != 0u;
}
