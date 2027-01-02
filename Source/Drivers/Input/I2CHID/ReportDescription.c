#include "ReportDescription.h"

#define ITEM_LONG 0xFEu

#define TYPE_MAIN   0u
#define TYPE_GLOBAL 1u
#define TYPE_LOCAL  2u

#define MAIN_INPUT          0x8u
#define MAIN_COLLECTION     0xAu
#define MAIN_FEATURE        0xBu
#define MAIN_END_COLLECTION 0xCu

#define GLOBAL_PAGE          0x0u
#define GLOBAL_LOGICAL_MIN   0x1u
#define GLOBAL_LOGICAL_MAX   0x2u
#define GLOBAL_PHYSICAL_MIN  0x3u
#define GLOBAL_PHYSICAL_MAX  0x4u
#define GLOBAL_UNIT_EXPONENT 0x5u
#define GLOBAL_UNIT          0x6u
#define GLOBAL_SIZE          0x7u
#define GLOBAL_REPORT        0x8u
#define GLOBAL_COUNT         0x9u
#define GLOBAL_PUSH          0xAu
#define GLOBAL_POP           0xBu

#define LOCAL_USAGE     0x0u
#define LOCAL_USAGE_MIN 0x1u
#define LOCAL_USAGE_MAX 0x2u

#define FLAG_CONSTANT 0x1u
#define FLAG_VARIABLE 0x2u
#define FLAG_RELATIVE 0x4u

#define COLLECTION_APPLICATION 1u

#define USAGE_MOUSE          0x00010002u
#define USAGE_X              0x00010030u
#define USAGE_Y              0x00010031u
#define USAGE_WHEEL          0x00010038u
#define USAGE_BUTTON_1       0x00090001u
#define USAGE_TOUCHPAD       0x000D0005u
#define USAGE_FINGER         0x000D0022u
#define USAGE_TIP            0x000D0042u
#define USAGE_CONFIDENCE     0x000D0047u
#define USAGE_CONTACT_ID     0x000D0051u
#define USAGE_INPUT_MODE     0x000D0052u
#define USAGE_CONTACT_COUNT  0x000D0054u
#define USAGE_SURFACE_SWITCH 0x000D0057u
#define USAGE_BUTTON_SWITCH  0x000D0058u
#define USAGE_CERTIFICATE    0xFF0000C5u

#define UNIT_KIND_MASK   0xFFu
#define UNIT_CENTIMETRES 0x11u
#define UNIT_INCHES      0x13u
#define CENTIMETRE_UM    10000
#define INCH_UM          25400
#define WIDTH_UNKNOWN_UM 100000

#define USAGES_MAX  32u
#define REPORTS_MAX 32u
#define SAVED_MAX   4u
#define FIELD_BITS_MAX 32u
#define REPORT_BITS_MAX 0xFFF0u

typedef struct {
    uint32_t page;
    int32_t logical_min;
    int32_t logical_max;
    int32_t physical_min;
    int32_t physical_max;
    int32_t exponent;
    uint32_t unit;
    uint32_t size;
    uint32_t count;
    uint8_t report;
} globals_t;

typedef struct {
    uint8_t report;
    uint32_t input_bits;
    uint32_t feature_bits;
} report_size_t;

typedef struct {
    hid_layout_t *out;
    globals_t now;
    globals_t saved[SAVED_MAX];
    uint32_t saved_count;
    uint32_t usages[USAGES_MAX];
    uint32_t usage_count;
    uint32_t usage_min;
    uint32_t usage_max;
    bool has_range;
    report_size_t reports[REPORTS_MAX];
    uint32_t report_count;
    uint32_t depth;
    uint32_t application;
    hid_finger_t *finger;
    uint32_t finger_depth;
} reader_t;

static uint32_t item_value(const uint8_t *data, uint32_t size)
{
    uint32_t value = 0u;
    for (uint32_t i = 0u; i < size; ++i) {
        value |= (uint32_t)data[i] << (8u * i);
    }
    return value;
}

static int32_t item_signed(const uint8_t *data, uint32_t size)
{
    const uint32_t value = item_value(data, size);
    if (size == 1u) {
        return (int8_t)value;
    }
    return size == 2u ? (int16_t)value : (int32_t)value;
}

static int32_t most_value(int32_t least, int32_t most, uint32_t raw, uint32_t size)
{
    return least >= 0 && most < 0 && size < 4u ? (int32_t)raw : most;
}

static report_size_t *size_of_report(reader_t *reader, uint8_t report)
{
    for (uint32_t i = 0u; i < reader->report_count; ++i) {
        if (reader->reports[i].report == report) {
            return &reader->reports[i];
        }
    }
    if (reader->report_count == REPORTS_MAX) {
        return 0;
    }
    report_size_t *added = &reader->reports[reader->report_count++];
    added->report = report;
    added->input_bits = 0u;
    added->feature_bits = 0u;
    return added;
}

static uint32_t usage_at(const reader_t *reader, uint32_t index)
{
    if (index < reader->usage_count) {
        return reader->usages[index];
    }
    if (reader->has_range && reader->usage_min + index <= reader->usage_max) {
        return reader->usage_min + index;
    }
    return reader->usage_count != 0u ? reader->usages[reader->usage_count - 1u] : 0u;
}

static int32_t size_um(const globals_t *now)
{
    int64_t length = (int64_t)now->physical_max - now->physical_min;
    const uint32_t kind = now->unit & UNIT_KIND_MASK;
    if (length <= 0 || (kind != UNIT_CENTIMETRES && kind != UNIT_INCHES)) {
        return 0;
    }
    length *= kind == UNIT_INCHES ? INCH_UM : CENTIMETRE_UM;
    for (int32_t i = now->exponent; i < 0; ++i) {
        length /= 10;
    }
    for (int32_t i = 0; i < now->exponent; ++i) {
        length *= 10;
    }
    return length > 1000 && length < 1000000 ? (int32_t)length : 0;
}

static void note_button(hid_field_t *buttons, uint32_t usage, hid_field_t field)
{
    if (usage >= USAGE_BUTTON_1 && usage < USAGE_BUTTON_1 + HID_BUTTONS_MAX) {
        buttons[usage - USAGE_BUTTON_1] = field;
    }
}

static void note_touchpad(reader_t *reader, uint32_t usage, hid_field_t field)
{
    hid_touchpad_t *pad = &reader->out->touchpad;
    const globals_t *now = &reader->now;
    if (pad->finger_count != 0u && pad->report != now->report) {
        return;
    }
    hid_finger_t *finger = reader->finger;
    switch (usage) {
    case USAGE_CONTACT_COUNT:
        pad->count = field;
        return;
    case USAGE_TIP:
        if (finger != 0) {
            finger->touching = field;
        }
        return;
    case USAGE_CONFIDENCE:
        if (finger != 0) {
            finger->confident = field;
        }
        return;
    case USAGE_CONTACT_ID:
        if (finger != 0) {
            finger->id = field;
        }
        return;
    case USAGE_X:
        if (finger != 0) {
            finger->x = field;
            pad->x_least = now->logical_min;
            pad->x_most = now->logical_max;
            pad->width_um = size_um(now);
        }
        return;
    case USAGE_Y:
        if (finger != 0) {
            finger->y = field;
            pad->y_least = now->logical_min;
            pad->y_most = now->logical_max;
            pad->height_um = size_um(now);
        }
        return;
    default:
        note_button(pad->buttons, usage, field);
        return;
    }
}

static void note_mouse(reader_t *reader, uint32_t usage, hid_field_t field, bool relative)
{
    hid_mouse_t *mouse = &reader->out->mouse;
    const bool empty = mouse->x.bits == 0u && mouse->y.bits == 0u && mouse->buttons[0].bits == 0u;
    if (empty) {
        mouse->report = reader->now.report;
    } else if (mouse->report != reader->now.report) {
        return;
    }
    if (usage == USAGE_X && relative) {
        mouse->x = field;
    } else if (usage == USAGE_Y && relative) {
        mouse->y = field;
    } else if (usage == USAGE_WHEEL) {
        mouse->wheel = field;
    } else {
        note_button(mouse->buttons, usage, field);
    }
}

static void note_setting(reader_t *reader, uint32_t usage, hid_field_t field)
{
    hid_layout_t *out = reader->out;
    hid_setting_t *setting = usage == USAGE_INPUT_MODE       ? &out->input_mode
                             : usage == USAGE_SURFACE_SWITCH ? &out->surface_switch
                             : usage == USAGE_BUTTON_SWITCH  ? &out->button_switch
                             : usage == USAGE_CERTIFICATE    ? &out->certificate : 0;
    if (setting != 0 && !setting->found) {
        setting->found = true;
        setting->report = reader->now.report;
        setting->field = field;
    }
}

static void take_fields(reader_t *reader, uint32_t flags, bool feature)
{
    const globals_t *now = &reader->now;
    report_size_t *report = size_of_report(reader, now->report);
    if (report == 0 || now->size > REPORT_BITS_MAX || now->count > REPORT_BITS_MAX) {
        return;
    }
    uint32_t *bits = feature ? &report->feature_bits : &report->input_bits;
    const bool usable = (flags & FLAG_CONSTANT) == 0u && (flags & FLAG_VARIABLE) != 0u &&
                        now->size != 0u && now->size <= FIELD_BITS_MAX;
    for (uint32_t i = 0u; i < now->count && usable; ++i) {
        const uint32_t bit = *bits + i * now->size;
        if (bit > REPORT_BITS_MAX) {
            break;
        }
        const hid_field_t field = { (uint16_t)bit, (uint16_t)now->size };
        const uint32_t usage = usage_at(reader, i);
        if (feature) {
            note_setting(reader, usage, field);
        } else if (reader->application == USAGE_TOUCHPAD) {
            note_touchpad(reader, usage, field);
        } else if (reader->application == USAGE_MOUSE) {
            note_mouse(reader, usage, field, (flags & FLAG_RELATIVE) != 0u);
        }
    }
    *bits += now->size * now->count;
}

static void open_collection(reader_t *reader, uint32_t kind)
{
    const uint32_t usage = usage_at(reader, 0u);
    ++reader->depth;
    if (kind == COLLECTION_APPLICATION) {
        reader->application = usage;
    }
    hid_touchpad_t *pad = &reader->out->touchpad;
    if (usage == USAGE_FINGER && reader->application == USAGE_TOUCHPAD &&
        pad->finger_count < HID_FINGERS_MAX &&
        (pad->finger_count == 0u || pad->report == reader->now.report)) {
        pad->report = reader->now.report;
        reader->finger = &pad->fingers[pad->finger_count++];
        reader->finger_depth = reader->depth;
    }
}

static void close_collection(reader_t *reader)
{
    if (reader->finger != 0 && reader->depth == reader->finger_depth) {
        reader->finger = 0;
    }
    if (reader->depth != 0u) {
        --reader->depth;
    }
    if (reader->depth == 0u) {
        reader->application = 0u;
    }
}

static void take_main(reader_t *reader, uint32_t tag, uint32_t value)
{
    switch (tag) {
    case MAIN_INPUT:
        take_fields(reader, value, false);
        break;
    case MAIN_FEATURE:
        take_fields(reader, value, true);
        break;
    case MAIN_COLLECTION:
        open_collection(reader, value);
        break;
    case MAIN_END_COLLECTION:
        close_collection(reader);
        break;
    default:
        break;
    }
    reader->usage_count = 0u;
    reader->has_range = false;
    reader->usage_min = 0u;
    reader->usage_max = 0u;
}

static void take_global(reader_t *reader, uint32_t tag, const uint8_t *data, uint32_t size)
{
    globals_t *now = &reader->now;
    const uint32_t value = item_value(data, size);
    const int32_t number = item_signed(data, size);
    switch (tag) {
    case GLOBAL_PAGE:
        now->page = value;
        break;
    case GLOBAL_LOGICAL_MIN:
        now->logical_min = number;
        break;
    case GLOBAL_LOGICAL_MAX:
        now->logical_max = most_value(now->logical_min, number, value, size);
        break;
    case GLOBAL_PHYSICAL_MIN:
        now->physical_min = number;
        break;
    case GLOBAL_PHYSICAL_MAX:
        now->physical_max = most_value(now->physical_min, number, value, size);
        break;
    case GLOBAL_UNIT_EXPONENT:
        now->exponent = (int32_t)(value & 0xFu) - ((value & 0x8u) != 0u ? 16 : 0);
        break;
    case GLOBAL_UNIT:
        now->unit = value;
        break;
    case GLOBAL_SIZE:
        now->size = value;
        break;
    case GLOBAL_REPORT:
        now->report = (uint8_t)value;
        break;
    case GLOBAL_COUNT:
        now->count = value;
        break;
    case GLOBAL_PUSH:
        if (reader->saved_count < SAVED_MAX) {
            reader->saved[reader->saved_count++] = *now;
        }
        break;
    case GLOBAL_POP:
        if (reader->saved_count != 0u) {
            *now = reader->saved[--reader->saved_count];
        }
        break;
    default:
        break;
    }
}

static void take_local(reader_t *reader, uint32_t tag, const uint8_t *data, uint32_t size)
{
    uint32_t usage = item_value(data, size);
    if (size < 4u) {
        usage |= reader->now.page << 16;
    }
    if (tag == LOCAL_USAGE && reader->usage_count < USAGES_MAX) {
        reader->usages[reader->usage_count++] = usage;
    } else if (tag == LOCAL_USAGE_MIN) {
        reader->usage_min = usage;
        reader->has_range = true;
    } else if (tag == LOCAL_USAGE_MAX) {
        reader->usage_max = usage;
        reader->has_range = true;
    }
}

static uint32_t bytes_of(reader_t *reader, uint8_t report, bool feature)
{
    const report_size_t *size = size_of_report(reader, report);
    if (size == 0) {
        return 0u;
    }
    return ((feature ? size->feature_bits : size->input_bits) + 7u) / 8u;
}

static void finish_setting(reader_t *reader, hid_setting_t *setting)
{
    if (setting->found) {
        setting->bytes = bytes_of(reader, setting->report, true);
    }
}

static void finish(reader_t *reader)
{
    hid_layout_t *out = reader->out;
    hid_touchpad_t *pad = &out->touchpad;
    const hid_finger_t *first = &pad->fingers[0];
    pad->found = pad->finger_count != 0u && first->touching.bits != 0u && first->x.bits != 0u &&
                 first->y.bits != 0u && pad->x_most > pad->x_least && pad->y_most > pad->y_least;
    pad->bytes = bytes_of(reader, pad->report, false);
    if (pad->found && (pad->width_um == 0 || pad->height_um == 0)) {
        pad->width_um = WIDTH_UNKNOWN_UM;
        pad->height_um = (int32_t)((int64_t)WIDTH_UNKNOWN_UM * (pad->y_most - pad->y_least) /
                                   (pad->x_most - pad->x_least));
    }
    out->mouse.found = out->mouse.x.bits != 0u && out->mouse.y.bits != 0u;
    out->mouse.bytes = bytes_of(reader, out->mouse.report, false);
    finish_setting(reader, &out->input_mode);
    finish_setting(reader, &out->surface_switch);
    finish_setting(reader, &out->button_switch);
    finish_setting(reader, &out->certificate);
}

static void clear(void *memory, uint32_t bytes)
{
    volatile uint8_t *at = memory;
    for (uint32_t i = 0u; i < bytes; ++i) {
        at[i] = 0u;
    }
}

void hid_read_layout(const uint8_t *data, uint32_t length, hid_layout_t *out)
{
    static reader_t reader;
    clear(&reader, (uint32_t)sizeof(reader));
    clear(out, (uint32_t)sizeof(*out));
    reader.out = out;
    for (uint32_t at = 0u; at < length;) {
        const uint8_t prefix = data[at];
        if (prefix == ITEM_LONG) {
            if (at + 2u >= length) {
                break;
            }
            at += 3u + data[at + 1u];
            continue;
        }
        const uint32_t size = (prefix & 3u) == 3u ? 4u : prefix & 3u;
        const uint32_t type = (prefix >> 2) & 3u;
        const uint32_t tag = prefix >> 4;
        if (at + 1u + size > length) {
            break;
        }
        const uint8_t *value = &data[at + 1u];
        if (type == TYPE_MAIN) {
            take_main(&reader, tag, item_value(value, size));
        } else if (type == TYPE_GLOBAL) {
            take_global(&reader, tag, value, size);
        } else if (type == TYPE_LOCAL) {
            take_local(&reader, tag, value, size);
        }
        at += 1u + size;
    }
    finish(&reader);
}

uint32_t hid_bits(const uint8_t *report, hid_field_t field)
{
    uint32_t value = 0u;
    for (uint32_t i = 0u; i < field.bits; ++i) {
        const uint32_t bit = (uint32_t)field.bit + i;
        value |= (uint32_t)((report[bit >> 3] >> (bit & 7u)) & 1u) << i;
    }
    return value;
}

int32_t hid_signed_bits(const uint8_t *report, hid_field_t field)
{
    uint32_t value = hid_bits(report, field);
    if (field.bits != 0u && field.bits < 32u && (value >> (field.bits - 1u)) != 0u) {
        value |= ~((1u << field.bits) - 1u);
    }
    return (int32_t)value;
}

void hid_set_bits(uint8_t *report, hid_field_t field, uint32_t value)
{
    for (uint32_t i = 0u; i < field.bits; ++i) {
        const uint32_t bit = (uint32_t)field.bit + i;
        const uint8_t mask = (uint8_t)(1u << (bit & 7u));
        if (((value >> i) & 1u) != 0u) {
            report[bit >> 3] |= mask;
        } else {
            report[bit >> 3] &= (uint8_t)~mask;
        }
    }
}
