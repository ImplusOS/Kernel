#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *at;
    const char *end;
} lvm_span_t;

typedef struct {
    lvm_span_t name;
    lvm_span_t body;
    bool section;
} lvm_entry_t;

uint32_t lvm_load32(const uint8_t *p);
uint64_t lvm_load64(const uint8_t *p);
uint32_t lvm_checksum(const uint8_t *data, size_t bytes);
bool lvm_next_value(lvm_span_t *from, lvm_span_t *out);
bool lvm_next_entry(lvm_span_t *from, lvm_entry_t *out);
bool lvm_is_text(const lvm_span_t *span, const char *text);
bool lvm_same_span(const lvm_span_t *a, const lvm_span_t *b);
bool lvm_find_entry(lvm_span_t body, const char *name, lvm_entry_t *out);
bool lvm_find_text(lvm_span_t body, const char *name, lvm_span_t *out);
bool lvm_to_number(const lvm_span_t *text, uint64_t *out);
bool lvm_find_number(lvm_span_t body, const char *name, uint64_t *out);
bool lvm_list_has(lvm_span_t body, const char *name, const char *wanted);
