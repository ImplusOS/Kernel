#include "Core/VFS/LvmText.h"

#include <string.h>

#define CHECKSUM_START    0xF597A6CFu
#define CHECKSUM_POLYNOME 0xEDB88320u

uint32_t lvm_load32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

uint64_t lvm_load64(const uint8_t *p)
{
    return (uint64_t)lvm_load32(p) | (uint64_t)lvm_load32(p + 4) << 32;
}

uint32_t lvm_checksum(const uint8_t *data, size_t bytes)
{
    uint32_t value = CHECKSUM_START;
    for (size_t i = 0u; i < bytes; ++i) {
        value ^= data[i];
        for (uint32_t bit = 0u; bit < 8u; ++bit) {
            value = (value >> 1) ^ ((value & 1u) != 0u ? CHECKSUM_POLYNOME : 0u);
        }
    }
    return value;
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',';
}

static bool is_word(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == '-' || c == '+' || c == '/';
}

static void skip_space(lvm_span_t *from)
{
    while (from->at < from->end && (is_space(*from->at) || *from->at == '#')) {
        if (*from->at == '#') {
            while (from->at < from->end && *from->at != '\n') {
                ++from->at;
            }
        } else {
            ++from->at;
        }
    }
}

bool lvm_next_value(lvm_span_t *from, lvm_span_t *out)
{
    skip_space(from);
    if (from->at >= from->end || *from->at == ']') {
        return false;
    }
    const bool quoted = *from->at == '"';
    from->at += quoted ? 1 : 0;
    out->at = from->at;
    while (from->at < from->end && (quoted ? *from->at != '"' : is_word(*from->at))) {
        from->at += quoted && *from->at == '\\' && from->at + 1 < from->end ? 2 : 1;
    }
    out->end = from->at;
    if (!quoted) {
        return out->end != out->at;
    }
    if (from->at >= from->end) {
        return false;
    }
    ++from->at;
    return true;
}

static bool skip_block(lvm_span_t *from, char open, char close)
{
    uint32_t depth = 1u;
    while (from->at < from->end) {
        const char c = *from->at;
        if (c == '"') {
            lvm_span_t text;
            if (!lvm_next_value(from, &text)) {
                return false;
            }
            continue;
        }
        if (c == '#') {
            skip_space(from);
            continue;
        }
        depth += c == open ? 1u : 0u;
        depth -= c == close ? 1u : 0u;
        if (depth == 0u) {
            return true;
        }
        ++from->at;
    }
    return false;
}

bool lvm_next_entry(lvm_span_t *from, lvm_entry_t *out)
{
    skip_space(from);
    out->name.at = from->at;
    while (from->at < from->end && is_word(*from->at)) {
        ++from->at;
    }
    out->name.end = from->at;
    skip_space(from);
    if (out->name.at == out->name.end || from->at >= from->end) {
        return false;
    }
    out->section = *from->at == '{';
    if (!out->section && *from->at != '=') {
        return false;
    }
    ++from->at;
    skip_space(from);
    out->body.at = from->at;
    if (out->section || (from->at < from->end && *from->at == '[')) {
        const char open = out->section ? '{' : '[';
        if (!out->section) {
            out->body.at = ++from->at;
        }
        if (!skip_block(from, open, out->section ? '}' : ']')) {
            return false;
        }
        out->body.end = from->at++;
        return true;
    }
    lvm_span_t ignored;
    if (!lvm_next_value(from, &ignored)) {
        return false;
    }
    out->body.end = from->at;
    return true;
}

bool lvm_is_text(const lvm_span_t *span, const char *text)
{
    const size_t length = strlen(text);
    return (size_t)(span->end - span->at) == length && memcmp(span->at, text, length) == 0;
}

bool lvm_same_span(const lvm_span_t *a, const lvm_span_t *b)
{
    return a->end - a->at == b->end - b->at &&
           memcmp(a->at, b->at, (size_t)(a->end - a->at)) == 0;
}

bool lvm_find_entry(lvm_span_t body, const char *name, lvm_entry_t *out)
{
    while (lvm_next_entry(&body, out)) {
        if (lvm_is_text(&out->name, name)) {
            return true;
        }
    }
    return false;
}

bool lvm_find_text(lvm_span_t body, const char *name, lvm_span_t *out)
{
    lvm_entry_t entry;
    return lvm_find_entry(body, name, &entry) && !entry.section && lvm_next_value(&entry.body, out);
}

bool lvm_to_number(const lvm_span_t *text, uint64_t *out)
{
    uint64_t value = 0u;
    for (const char *p = text->at; p < text->end; ++p) {
        if (*p < '0' || *p > '9' || value > (UINT64_MAX >> 10) / 10u) {
            return false;
        }
        value = value * 10u + (uint64_t)(*p - '0');
    }
    *out = value;
    return text->at != text->end;
}

bool lvm_find_number(lvm_span_t body, const char *name, uint64_t *out)
{
    lvm_span_t text;
    return lvm_find_text(body, name, &text) && lvm_to_number(&text, out);
}

bool lvm_list_has(lvm_span_t body, const char *name, const char *wanted)
{
    lvm_entry_t entry;
    lvm_span_t text;
    if (!lvm_find_entry(body, name, &entry) || entry.section) {
        return false;
    }
    while (lvm_next_value(&entry.body, &text)) {
        if (lvm_is_text(&text, wanted)) {
            return true;
        }
    }
    return false;
}
