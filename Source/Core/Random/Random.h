#pragma once

#include <stddef.h>
#include <stdint.h>

void kernel_random_bytes(uint8_t *out, size_t len);

void kernel_random_init(void);

uint64_t kernel_random_slide(uint64_t range, uint64_t step);
