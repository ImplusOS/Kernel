#pragma once

#include <stddef.h>
#include <stdint.h>

/* Kernel-wide byte source for security-sensitive callers.  This is the only
 * path used by getrandom(2), /dev/{u,}random and ELF AT_RANDOM so programs do
 * not accidentally receive independent, predictable pseudo-random streams. */
void kernel_random_bytes(uint8_t *out, size_t len);

/* Optional early initialization after the timer is ready.  Calls are
 * idempotent; kernel_random_bytes() also initializes lazily for early users. */
void kernel_random_init(void);
