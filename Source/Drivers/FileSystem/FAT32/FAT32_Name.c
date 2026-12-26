#include "FAT32_Name.h"

#include <stddef.h>

#define SURROGATE_FIRST 0xD800u
#define SURROGATE_LOW   0xDC00u
#define SURROGATE_END   0xE000u
#define PLANE_START     0x10000u
#define CODE_POINT_END  0x110000u

static uint32_t sequence_length(uint8_t lead)
{
    if (lead < 0x80u) return 1u;
    if (lead >= 0xC2u && lead < 0xE0u) return 2u;
    if (lead >= 0xE0u && lead < 0xF0u) return 3u;
    if (lead >= 0xF0u && lead < 0xF5u) return 4u;
    return 0u;
}

static bool next_code_point(const char **text, uint32_t *value_out)
{
    static const uint32_t smallest[5] = {0u, 0u, 0x80u, 0x800u, PLANE_START};
    const uint8_t *p = (const uint8_t *)*text;
    const uint32_t length = sequence_length(p[0]);
    if (length == 0u) return false;
    uint32_t value = length == 1u ? p[0] : (uint32_t)p[0] & (0x7Fu >> length);
    for (uint32_t i = 1u; i < length; ++i) {
        if ((p[i] & 0xC0u) != 0x80u) return false;
        value = (value << 6) | (p[i] & 0x3Fu);
    }
    if (value < smallest[length] || value >= CODE_POINT_END) return false;
    *text += length;
    *value_out = value;
    return true;
}

bool fat32_name_to_units(const char *name, uint16_t *units, uint32_t capacity,
                         uint32_t *count_out)
{
    uint32_t count = 0u;
    while (*name != '\0') {
        uint32_t value;
        if (!next_code_point(&name, &value)) return false;
        const uint32_t need = value >= PLANE_START ? 2u : 1u;
        if (count + need > capacity) return false;
        if (need == 2u) {
            value -= PLANE_START;
            units[count++] = (uint16_t)(SURROGATE_FIRST + (value >> 10));
            units[count++] = (uint16_t)(SURROGATE_LOW + (value & 0x3FFu));
        } else {
            units[count++] = (uint16_t)value;
        }
    }
    *count_out = count;
    return true;
}

static bool put_code_point(char *name, uint32_t capacity, uint32_t *used, uint32_t value)
{
    const uint32_t length = value < 0x80u ? 1u : value < 0x800u ? 2u
                          : value < PLANE_START ? 3u : 4u;
    if (*used + length >= capacity) return false;
    if (length == 1u) {
        name[(*used)++] = (char)value;
        return true;
    }
    name[(*used)++] = (char)((0xF00u >> length) | (value >> (6u * (length - 1u))));
    for (uint32_t i = length - 1u; i-- > 0u;) {
        name[(*used)++] = (char)(0x80u | ((value >> (6u * i)) & 0x3Fu));
    }
    return true;
}

static bool stored_as_bytes(const uint16_t *units, uint32_t count, char *name, uint32_t capacity)
{
    bool plain = true;
    if (count >= capacity) return false;
    for (uint32_t i = 0u; i < count; ++i) {
        if (units[i] > 0xFFu) return false;
        if (units[i] >= 0x80u) plain = false;
        name[i] = (char)units[i];
    }
    name[count] = '\0';
    const char *rest = name;
    uint32_t value;
    while (!plain && *rest != '\0') {
        if (!next_code_point(&rest, &value)) return false;
    }
    return true;
}

bool fat32_units_to_name(const uint16_t *units, uint32_t count, char *name,
                         uint32_t capacity)
{
    uint32_t used = 0u;
    if (stored_as_bytes(units, count, name, capacity)) return true;
    for (uint32_t i = 0u; i < count; ++i) {
        uint32_t value = units[i];
        if (value >= SURROGATE_FIRST && value < SURROGATE_LOW && i + 1u < count &&
            units[i + 1u] >= SURROGATE_LOW && units[i + 1u] < SURROGATE_END) {
            value = PLANE_START + ((value - SURROGATE_FIRST) << 10) +
                    (units[++i] - SURROGATE_LOW);
        }
        if (!put_code_point(name, capacity, &used, value)) return false;
    }
    name[used] = '\0';
    return true;
}
