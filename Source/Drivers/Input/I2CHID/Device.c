#include "Device.h"

#define DESCRIPTION_BYTES   30u
#define DESCRIPTION_VERSION 0x0100u
#define REPORTS_BYTES_MAX   4096u
#define FEATURE_BYTES_MAX   512u

#define AT_LENGTH           0u
#define AT_VERSION          2u
#define AT_REPORTS_BYTES    4u
#define AT_REPORTS_REGISTER 6u
#define AT_INPUT_BYTES      10u
#define AT_COMMAND_REGISTER 16u
#define AT_DATA_REGISTER    18u

#define COMMAND_RESET      0x1u
#define COMMAND_GET_REPORT 0x2u
#define COMMAND_SET_REPORT 0x3u
#define COMMAND_SET_POWER  0x8u
#define POWER_ON           0x0u
#define REPORT_FEATURE     0x30u
#define REPORT_IN_NEXT     0x0Fu

#define INPUT_MODE_TOUCHPAD 3u

#define TRIES         5u
#define TRY_AGAIN_MS  20u
#define POWER_MS      60u
#define RESET_MS      100u
#define RESET_TRIES   50u

static uint8_t g_reports[REPORTS_BYTES_MAX];
static uint8_t g_feature[FEATURE_BYTES_MAX];

static uint16_t number_at(const uint8_t *data, uint32_t at)
{
    return (uint16_t)(data[at] | ((uint32_t)data[at + 1u] << 8));
}

static void put_number(uint8_t *data, uint32_t at, uint32_t value)
{
    data[at] = (uint8_t)value;
    data[at + 1u] = (uint8_t)(value >> 8);
}

static void pause_ms(uint32_t ms)
{
    g_api->platform.sleep_in_place(ms);
}

static bool read_register(hid_device_t *device, uint16_t place, uint8_t *in, uint32_t bytes)
{
    uint8_t out[2];
    put_number(out, 0u, place);
    const i2c_message_t message = { .out = out, .out_bytes = 2u, .in = in, .in_bytes = bytes };
    for (uint32_t i = 0u; i < TRIES; ++i) {
        if (bus_transfer(&device->bus, device->place.address, &message)) {
            return true;
        }
        pause_ms(TRY_AGAIN_MS);
    }
    return false;
}

static uint32_t begin_command(const hid_device_t *device, uint8_t *out, uint8_t command,
                              uint8_t low)
{
    put_number(out, 0u, device->command_register);
    out[2] = low;
    out[3] = command;
    return 4u;
}

static uint32_t begin_feature(const hid_device_t *device, uint8_t *out, uint8_t command,
                              uint8_t report)
{
    const bool next = report >= REPORT_IN_NEXT;
    uint32_t used = begin_command(device, out, command,
                                  (uint8_t)(REPORT_FEATURE | (next ? REPORT_IN_NEXT : report)));
    if (next) {
        out[used++] = report;
    }
    put_number(out, used, device->data_register);
    return used + 2u;
}

static bool send(hid_device_t *device, const uint8_t *out, uint32_t bytes)
{
    const i2c_message_t message = { .out = out, .out_bytes = bytes };
    return bus_transfer(&device->bus, device->place.address, &message);
}

static bool get_feature(hid_device_t *device, const hid_setting_t *setting)
{
    uint8_t out[8];
    const uint32_t used = begin_feature(device, out, COMMAND_GET_REPORT, setting->report);
    const uint32_t head = setting->report != 0u ? 3u : 2u;
    if (setting->bytes + head > FEATURE_BYTES_MAX) {
        return false;
    }
    const i2c_message_t message = { .out = out, .out_bytes = used, .in = g_feature,
                                    .in_bytes = setting->bytes + head };
    return bus_transfer(&device->bus, device->place.address, &message) &&
           number_at(g_feature, 0u) == setting->bytes + head &&
           (setting->report == 0u || g_feature[2] == setting->report);
}

static bool change_setting(hid_device_t *device, const hid_setting_t *setting, uint32_t value)
{
    static uint8_t out[FEATURE_BYTES_MAX + 16u];
    if (!setting->found || setting->bytes + 3u > FEATURE_BYTES_MAX) {
        return false;
    }
    const uint32_t head = setting->report != 0u ? 3u : 2u;
    const bool known = get_feature(device, setting);
    uint32_t used = begin_feature(device, out, COMMAND_SET_REPORT, setting->report);
    put_number(out, used, setting->bytes + head);
    used += 2u;
    if (setting->report != 0u) {
        out[used++] = setting->report;
    }
    for (uint32_t i = 0u; i < setting->bytes; ++i) {
        out[used + i] = known ? g_feature[head + i] : 0u;
    }
    hid_set_bits(&out[used], setting->field, value);
    return send(device, out, used + setting->bytes);
}

static bool read_input(hid_device_t *device)
{
    const i2c_message_t message = { .in = device->input, .in_bytes = device->input_bytes };
    return bus_transfer(&device->bus, device->place.address, &message);
}

static bool reset(hid_device_t *device)
{
    uint8_t out[4];
    uint32_t used = begin_command(device, out, COMMAND_SET_POWER, POWER_ON);
    (void)send(device, out, used);
    pause_ms(POWER_MS);
    used = begin_command(device, out, COMMAND_RESET, 0u);
    if (!send(device, out, used)) {
        return false;
    }
    pause_ms(RESET_MS);
    for (uint32_t i = 0u; i < RESET_TRIES; ++i) {
        if (read_input(device)) {
            return true;
        }
        pause_ms(TRY_AGAIN_MS);
    }
    return false;
}

static bool learn_registers(hid_device_t *device, uint16_t *reports, uint32_t *reports_bytes)
{
    uint8_t text[DESCRIPTION_BYTES];
    if (!read_register(device, device->place.description, text, DESCRIPTION_BYTES) ||
        number_at(text, AT_LENGTH) != DESCRIPTION_BYTES ||
        number_at(text, AT_VERSION) != DESCRIPTION_VERSION) {
        return false;
    }
    *reports = number_at(text, AT_REPORTS_REGISTER);
    *reports_bytes = number_at(text, AT_REPORTS_BYTES);
    device->command_register = number_at(text, AT_COMMAND_REGISTER);
    device->data_register = number_at(text, AT_DATA_REGISTER);
    device->input_bytes = number_at(text, AT_INPUT_BYTES);
    return *reports_bytes != 0u && *reports_bytes <= REPORTS_BYTES_MAX &&
           device->input_bytes >= 2u && device->input_bytes <= INPUT_BYTES_MAX;
}

static void become_touchpad(hid_device_t *device)
{
    const hid_layout_t *layout = &device->layout;
    if (layout->certificate.found) {
        (void)get_feature(device, &layout->certificate);
    }
    const bool changed = change_setting(device, &layout->input_mode, INPUT_MODE_TOUCHPAD);
    (void)change_setting(device, &layout->surface_switch, 1u);
    (void)change_setting(device, &layout->button_switch, 1u);
    driver_log(g_api, "i2c-hid", "%s: touchpad, %u x %u mm, %u fingers, %s", device->place.name,
               (uint32_t)layout->touchpad.width_um / 1000u,
               (uint32_t)layout->touchpad.height_um / 1000u, layout->touchpad.finger_count,
               changed ? "reports fingers" : "stays a mouse");
}

bool device_start(hid_device_t *device, pointer_queue_t *queue, const char **reason)
{
    uint16_t reports = 0u;
    uint32_t reports_bytes = 0u;
    device->ready = false;
    device->failures = 0u;
    device->queue = queue;
    if (!bus_open(&device->bus, &device->place, reason)) {
        return false;
    }
    if (!learn_registers(device, &reports, &reports_bytes)) {
        *reason = "the device does not describe itself";
        return false;
    }
    if (!reset(device)) {
        *reason = "the device does not come back from its reset";
        return false;
    }
    if (!read_register(device, reports, g_reports, reports_bytes)) {
        *reason = "the reports are not described";
        return false;
    }
    hid_read_layout(g_reports, reports_bytes, &device->layout);
    const hid_touchpad_t *pad = &device->layout.touchpad;
    if (!pad->found && !device->layout.mouse.found) {
        *reason = NULL;
        return false;
    }
    touchpad_reset(&device->pad, queue, pad->width_um, pad->height_um,
                   pad->buttons[1].bits == 0u);
    device->finger_count = 0u;
    device->reports_expected = 0u;
    device->reports_seen = 0u;
    device->pad_buttons = 0u;
    device->mouse_buttons = 0u;
    if (pad->found) {
        become_touchpad(device);
    } else {
        driver_log(g_api, "i2c-hid", "%s: mouse", device->place.name);
    }
    device->ready = true;
    return true;
}

static uint8_t pressed_buttons(const uint8_t *report, const hid_field_t *buttons)
{
    uint8_t pressed = 0u;
    for (uint32_t i = 0u; i < HID_BUTTONS_MAX; ++i) {
        pressed |= hid_bits(report, buttons[i]) != 0u ? (uint8_t)(1u << i) : (uint8_t)0u;
    }
    return pressed;
}

static int32_t scaled(uint32_t value, int32_t least, int32_t most, int32_t length_um)
{
    return (int32_t)(((int64_t)value - least) * length_um / (most - least));
}

static void take_finger(hid_device_t *device, const uint8_t *report, const hid_finger_t *finger)
{
    const hid_touchpad_t *pad = &device->layout.touchpad;
    if (hid_bits(report, finger->touching) == 0u ||
        device->finger_count == TOUCHPAD_FINGERS_MAX) {
        return;
    }
    device->fingers[device->finger_count++] = (touchpad_finger_t){
        .id = hid_bits(report, finger->id),
        .palm = finger->confident.bits != 0u && hid_bits(report, finger->confident) == 0u,
        .x_um = scaled(hid_bits(report, finger->x), pad->x_least, pad->x_most, pad->width_um),
        .y_um = scaled(hid_bits(report, finger->y), pad->y_least, pad->y_most, pad->height_um),
    };
}

static void take_touchpad_report(hid_device_t *device, const uint8_t *report, uint64_t now_ms)
{
    const hid_touchpad_t *pad = &device->layout.touchpad;
    const uint32_t count = pad->count.bits != 0u ? hid_bits(report, pad->count)
                                                 : pad->finger_count;
    if (count != 0u || device->reports_seen >= device->reports_expected) {
        device->reports_expected = count;
        device->reports_seen = 0u;
        device->finger_count = 0u;
        device->pad_buttons = pressed_buttons(report, pad->buttons);
    }
    for (uint32_t i = 0u; i < pad->finger_count &&
                          device->reports_seen < device->reports_expected; ++i) {
        take_finger(device, report, &pad->fingers[i]);
        ++device->reports_seen;
    }
    if (device->reports_seen >= device->reports_expected) {
        touchpad_frame(&device->pad, device->fingers, device->finger_count, device->pad_buttons,
                       now_ms);
    }
}

static void take_mouse_report(hid_device_t *device, const uint8_t *report)
{
    const hid_mouse_t *mouse = &device->layout.mouse;
    const int32_t dx = hid_signed_bits(report, mouse->x);
    const int32_t dy = hid_signed_bits(report, mouse->y);
    const int32_t wheel = hid_signed_bits(report, mouse->wheel);
    const uint8_t buttons = pressed_buttons(report, mouse->buttons);
    if (dx != 0 || dy != 0 || wheel != 0 || buttons != device->mouse_buttons) {
        device->mouse_buttons = buttons;
        pointer_queue_move(device->queue, dx, dy, wheel, buttons, DRIVER_MOUSE_FLAG_TOUCHPAD);
    }
}

static bool is_report(const uint8_t *data, uint32_t bytes, uint8_t report, uint32_t needed)
{
    return report == 0u ? bytes >= needed : bytes >= needed + 1u && data[0] == report;
}

hid_read_t device_read(hid_device_t *device, uint64_t now_ms)
{
    if (!read_input(device)) {
        ++device->failures;
        return HID_READ_FAILED;
    }
    device->failures = 0u;
    const uint32_t length = number_at(device->input, 0u);
    if (length <= 2u || length > device->input_bytes) {
        return HID_READ_NOTHING;
    }
    const uint8_t *data = &device->input[2];
    const uint32_t bytes = length - 2u;
    const hid_touchpad_t *pad = &device->layout.touchpad;
    const hid_mouse_t *mouse = &device->layout.mouse;
    if (pad->found && is_report(data, bytes, pad->report, pad->bytes)) {
        take_touchpad_report(device, data + (pad->report != 0u ? 1u : 0u), now_ms);
    } else if (mouse->found && is_report(data, bytes, mouse->report, mouse->bytes)) {
        take_mouse_report(device, data + (mouse->report != 0u ? 1u : 0u));
    }
    return HID_READ_REPORT;
}
