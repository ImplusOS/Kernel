#pragma once

#include <stdbool.h>
#include <stdint.h>

#define FAT32_UNITS_MAX 255u

bool fat32_name_to_units(const char *name, uint16_t *units, uint32_t capacity,
                         uint32_t *count_out);
bool fat32_units_to_name(const uint16_t *units, uint32_t count, char *name,
                         uint32_t capacity);
