#pragma once

#include <stdint.h>

#define NUMBER_SET_TEXT_MAX 200u

uint32_t number_set_text(uint64_t mask, char *out, uint32_t cap);
