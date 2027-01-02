#include "Pointer.h"

#include "Controller.h"
#include "Synaptics.h"
#include "../Touch/PointerQueue.h"

#define DEVICE_GET_ID          0xF2u
#define DEVICE_SET_RATE        0xF3u
#define DEVICE_START_REPORTING 0xF4u
#define DEVICE_STOP_REPORTING  0xF5u
#define DEVICE_SET_DEFAULTS    0xF6u

#define ID_WHEEL_MOUSE 3u

#define PLUGGED_IN_1 0xAAu
#define PLUGGED_IN_2 0x00u

#define MOUSE_BUTTONS  0x07u
#define MOUSE_ALWAYS   0x08u
#define MOUSE_X_SIGN   0x10u
#define MOUSE_Y_SIGN   0x20u
#define MOUSE_OVERFLOW 0xC0u

#define MOUSE_PACKET 3u
#define WHEEL_PACKET 4u
#define PACKET_GAP_MS 500u

static pointer_queue_t g_queue;
static pointer_kind_t g_kind;
static uint8_t g_packet[SYNAPTICS_PACKET];
static uint32_t g_packet_bytes;
static uint64_t g_packet_ms;
static uint8_t g_buttons;
static uint8_t g_last_value;
static volatile uint32_t g_wants_start;

void pointer_reset(void)
{
    pointer_queue_reset(&g_queue, g_api);
    g_kind = POINTER_NONE;
    g_packet_bytes = 0u;
    g_packet_ms = 0u;
    g_buttons = 0u;
    g_last_value = 0u;
    __atomic_store_n(&g_wants_start, 0u, __ATOMIC_RELEASE);
}

static bool set_rate(uint8_t rate)
{
    return pointer_port_command(DEVICE_SET_RATE) && pointer_port_command(rate);
}

static bool has_wheel(void)
{
    uint8_t id = 0u;
    return set_rate(200u) && set_rate(100u) && set_rate(80u) &&
           pointer_port_command(DEVICE_GET_ID) && pointer_port_answer(&id, 1u) &&
           id == ID_WHEEL_MOUSE;
}

static pointer_kind_t find_kind(void)
{
    pointer_port_enable(true);
    if (!pointer_port_command(DEVICE_STOP_REPORTING)) {
        return POINTER_NONE;
    }
    if (synaptics_start(&g_queue)) {
        return POINTER_SYNAPTICS;
    }
    if (!pointer_port_command(DEVICE_SET_DEFAULTS)) {
        return POINTER_NONE;
    }
    const pointer_kind_t kind = has_wheel() ? POINTER_WHEEL_MOUSE : POINTER_MOUSE;
    return set_rate(100u) ? kind : POINTER_NONE;
}

pointer_kind_t pointer_start(void)
{
    __atomic_store_n(&g_wants_start, 0u, __ATOMIC_RELEASE);
    g_packet_bytes = 0u;
    g_kind = POINTER_NONE;
    const pointer_kind_t kind = find_kind();
    if (kind != POINTER_NONE && pointer_port_command(DEVICE_START_REPORTING)) {
        g_kind = kind;
    }
    if (g_buttons != 0u) {
        g_buttons = 0u;
        pointer_queue_move(&g_queue, 0, 0, 0, 0u, 0u);
    }
    return g_kind;
}

static int32_t mouse_delta(uint8_t low, bool negative)
{
    return negative ? (int32_t)low - 256 : (int32_t)low;
}

static void take_mouse_packet(const uint8_t *packet, int32_t wheel)
{
    const uint8_t buttons = packet[0] & MOUSE_BUTTONS;
    int32_t dx = 0;
    int32_t dy = 0;
    if ((packet[0] & MOUSE_OVERFLOW) == 0u) {
        dx = mouse_delta(packet[1], (packet[0] & MOUSE_X_SIGN) != 0u);
        dy = -mouse_delta(packet[2], (packet[0] & MOUSE_Y_SIGN) != 0u);
    }
    if (dx == 0 && dy == 0 && wheel == 0 && buttons == g_buttons) {
        return;
    }
    g_buttons = buttons;
    pointer_queue_move(&g_queue, dx, dy, wheel, buttons, 0u);
}

static uint32_t packet_size(void)
{
    return g_kind == POINTER_SYNAPTICS ? SYNAPTICS_PACKET
                                       : (g_kind == POINTER_WHEEL_MOUSE ? WHEEL_PACKET
                                                                        : MOUSE_PACKET);
}

static bool fits(uint32_t index, uint8_t value)
{
    if (g_kind == POINTER_SYNAPTICS) {
        return synaptics_byte_fits(index, value);
    }
    return index != 0u || (value & MOUSE_ALWAYS) != 0u;
}

void pointer_take(uint8_t value)
{
    const uint8_t before = g_last_value;
    g_last_value = value;
    if (before == PLUGGED_IN_1 && value == PLUGGED_IN_2 && g_packet_bytes <= 1u) {
        g_packet_bytes = 0u;
        __atomic_store_n(&g_wants_start, 1u, __ATOMIC_RELEASE);
        return;
    }
    if (g_kind == POINTER_NONE) {
        return;
    }
    const uint64_t now = ps2_now_ms();
    if (now - g_packet_ms > PACKET_GAP_MS) {
        g_packet_bytes = 0u;
    }
    g_packet_ms = now;
    if (!fits(g_packet_bytes, value)) {
        g_packet_bytes = 0u;
        if (!fits(0u, value)) {
            return;
        }
    }
    g_packet[g_packet_bytes++] = value;
    if (g_packet_bytes < packet_size()) {
        return;
    }
    g_packet_bytes = 0u;
    if (g_kind == POINTER_SYNAPTICS) {
        uint8_t stick[MOUSE_PACKET];
        if (synaptics_take(g_packet, now, stick)) {
            take_mouse_packet(stick, 0);
        }
        return;
    }
    take_mouse_packet(g_packet, g_kind == POINTER_WHEEL_MOUSE ? -(int32_t)(int8_t)g_packet[3]
                                                              : 0);
}

void pointer_tick(void)
{
    if (g_kind == POINTER_SYNAPTICS) {
        synaptics_tick(ps2_now_ms());
    }
}

bool pointer_wants_start(void)
{
    return __atomic_load_n(&g_wants_start, __ATOMIC_ACQUIRE) != 0u;
}

bool pointer_read(driver_mouse_event_t *out)
{
    return pointer_queue_pop(&g_queue, out);
}
