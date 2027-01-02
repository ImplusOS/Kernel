#include "Synaptics.h"

#include "Controller.h"
#include "../Touch/Touchpad.h"

#define DEVICE_SCALE_1_1      0xE6u
#define DEVICE_SET_RESOLUTION 0xE8u
#define DEVICE_GET_STATUS     0xE9u
#define DEVICE_SET_RATE       0xF3u
#define DEVICE_START_REPORTING 0xF4u

#define QUERY_IDENTIFY     0x00u
#define QUERY_CAPABILITIES 0x02u
#define QUERY_RESOLUTION   0x08u
#define QUERY_MORE         0x0Cu
#define QUERY_LARGEST      0x0Du
#define IDENTITY           0x47u
#define VERSION_LEAST      4u

#define RATE_SET_MODE 0x14u
#define RATE_TO_STICK 0x28u

#define MODE_ABSOLUTE  0x80u
#define MODE_HIGH_RATE 0x40u
#define MODE_WIDTH     0x01u

#define CAN_EXTENDED    (1u << 23)
#define CAN_STICK       (1u << 7)
#define CAN_FINGERS     (1u << 1)
#define MORE_QUERIES(c) (((c) >> 20) & 7u)
#define MORE_ONE_BUTTON (1u << 20)
#define MORE_TWO_BUTTON (1u << 8)
#define MORE_LARGEST    (1u << 17)
#define RESOLUTION_VALID 0x80u

#define WIDTH_TWO_FINGERS   0u
#define WIDTH_THREE_FINGERS 1u
#define WIDTH_EXTENDED      2u
#define WIDTH_STICK         3u

#define PRESSURE_TOUCH 30u
#define PRESSURE_LIFT  25u

#define X_LEAST 1472
#define Y_LEAST 1408
#define X_MOST  5472
#define Y_MOST  4448
#define X_PER_MM 85
#define Y_PER_MM 94

#define FINGER_APART_UM 20000
#define FINGERS_MAX 3u

typedef struct {
    touchpad_t pad;
    bool one_button;
    bool counts_fingers;
    int32_t x_per_mm;
    int32_t y_per_mm;
    int32_t y_most;
    bool touching;
    uint32_t fingers;
    uint32_t touch_id;
} synaptics_t;

static synaptics_t g_pad;

static bool send_bits(uint8_t value)
{
    for (uint32_t shift = 8u; shift != 0u; shift -= 2u) {
        if (!pointer_port_command(DEVICE_SET_RESOLUTION) ||
            !pointer_port_command((uint8_t)((value >> (shift - 2u)) & 3u))) {
            return false;
        }
    }
    return true;
}

static bool ask(uint8_t query, uint8_t answer[3])
{
    return pointer_port_command(DEVICE_SCALE_1_1) && send_bits(query) &&
           pointer_port_command(DEVICE_GET_STATUS) && pointer_port_answer(answer, 3u);
}

static bool send_with_rate(uint8_t value, uint8_t rate)
{
    return pointer_port_command(DEVICE_SCALE_1_1) && send_bits(value) &&
           pointer_port_command(DEVICE_SET_RATE) && pointer_port_command(rate);
}

static uint32_t joined(const uint8_t answer[3])
{
    return ((uint32_t)answer[0] << 16) | ((uint32_t)answer[1] << 8) | answer[2];
}

static void learn_shape(uint32_t abilities, int32_t *x_most)
{
    uint8_t answer[3];
    *x_most = X_MOST;
    g_pad.y_most = Y_MOST;
    g_pad.x_per_mm = X_PER_MM;
    g_pad.y_per_mm = Y_PER_MM;
    g_pad.one_button = false;
    if (ask(QUERY_RESOLUTION, answer) && (answer[1] & RESOLUTION_VALID) != 0u &&
        answer[0] != 0u && answer[2] != 0u) {
        g_pad.x_per_mm = answer[0];
        g_pad.y_per_mm = answer[2];
    }
    if (MORE_QUERIES(abilities) < 4u || !ask(QUERY_MORE, answer)) {
        return;
    }
    const uint32_t more = joined(answer);
    g_pad.one_button = (more & (MORE_ONE_BUTTON | MORE_TWO_BUTTON)) != 0u;
    if (MORE_QUERIES(abilities) >= 5u && (more & MORE_LARGEST) != 0u &&
        ask(QUERY_LARGEST, answer)) {
        const int32_t x = ((int32_t)answer[0] << 5) | ((answer[1] & 0x0F) << 1);
        const int32_t y = ((int32_t)answer[2] << 5) | ((answer[1] & 0xF0) >> 3);
        if (x > X_LEAST && y > Y_LEAST) {
            *x_most = x;
            g_pad.y_most = y;
        }
    }
}

bool synaptics_start(pointer_queue_t *queue)
{
    uint8_t answer[3];
    int32_t x_most = 0;
    if (!ask(QUERY_IDENTIFY, answer) || answer[1] != IDENTITY ||
        (answer[2] & 0x0Fu) < VERSION_LEAST) {
        return false;
    }
    if (!ask(QUERY_CAPABILITIES, answer)) {
        return false;
    }
    const uint32_t abilities = joined(answer);
    if ((abilities & CAN_EXTENDED) == 0u) {
        return false;
    }
    learn_shape(abilities, &x_most);
    if (!send_with_rate(MODE_ABSOLUTE | MODE_HIGH_RATE | MODE_WIDTH, RATE_SET_MODE)) {
        return false;
    }
    if ((abilities & CAN_STICK) != 0u) {
        (void)send_with_rate(DEVICE_START_REPORTING, RATE_TO_STICK);
    }
    g_pad.counts_fingers = (abilities & CAN_FINGERS) != 0u;
    g_pad.touching = false;
    g_pad.fingers = 0u;
    const int32_t width = (x_most - X_LEAST) * 1000 / g_pad.x_per_mm;
    const int32_t height = (g_pad.y_most - Y_LEAST) * 1000 / g_pad.y_per_mm;
    touchpad_reset(&g_pad.pad, queue, width, height, g_pad.one_button);
    driver_log(g_api, "ps2", "Synaptics touchpad, %u x %u mm, %s", (uint32_t)width / 1000u,
               (uint32_t)height / 1000u,
               g_pad.one_button ? "the whole surface is the button" : "buttons of its own");
    return true;
}

bool synaptics_byte_fits(uint32_t index, uint8_t value)
{
    if (index == 0u) {
        return (value & 0xC8u) == 0x80u;
    }
    return index != 3u || (value & 0xC8u) == 0xC0u;
}

static uint32_t fingers_for(uint32_t width)
{
    if (g_pad.counts_fingers && width == WIDTH_TWO_FINGERS) {
        return 2u;
    }
    return g_pad.counts_fingers && width == WIDTH_THREE_FINGERS ? 3u : 1u;
}

static void take_touch(const uint8_t *packet, uint32_t width, uint64_t now_ms)
{
    const int32_t x = ((packet[3] & 0x10) << 8) | ((packet[1] & 0x0F) << 8) | packet[4];
    const int32_t y = ((packet[3] & 0x20) << 7) | ((packet[1] & 0xF0) << 4) | packet[5];
    uint8_t buttons = packet[0] & 3u;
    if (g_pad.one_button) {
        buttons = (uint8_t)((packet[0] | (packet[0] ^ packet[3])) & 1u);
    }
    g_pad.touching = packet[2] >= (g_pad.touching ? PRESSURE_LIFT : PRESSURE_TOUCH) && x > 1;
    const uint32_t count = g_pad.touching ? fingers_for(width) : 0u;
    if (count != g_pad.fingers) {
        g_pad.fingers = count;
        g_pad.touch_id += FINGERS_MAX;
    }
    touchpad_finger_t fingers[FINGERS_MAX];
    for (uint32_t i = 0u; i < count; ++i) {
        fingers[i] = (touchpad_finger_t){
            .id = g_pad.touch_id + i,
            .x_um = (x - X_LEAST) * 1000 / g_pad.x_per_mm + (int32_t)i * FINGER_APART_UM,
            .y_um = (g_pad.y_most - y) * 1000 / g_pad.y_per_mm,
        };
    }
    touchpad_frame(&g_pad.pad, fingers, count, buttons, now_ms);
}

bool synaptics_take(const uint8_t packet[SYNAPTICS_PACKET], uint64_t now_ms, uint8_t stick[3])
{
    const uint32_t width = ((packet[0] & 0x30u) >> 2) | ((packet[0] & 0x04u) >> 1) |
                           ((packet[3] & 0x04u) >> 2);
    if (width == WIDTH_STICK) {
        stick[0] = packet[1];
        stick[1] = packet[4];
        stick[2] = packet[5];
        return true;
    }
    if (width != WIDTH_EXTENDED) {
        take_touch(packet, width, now_ms);
    }
    return false;
}

void synaptics_tick(uint64_t now_ms)
{
    touchpad_tick(&g_pad.pad, now_ms);
}
