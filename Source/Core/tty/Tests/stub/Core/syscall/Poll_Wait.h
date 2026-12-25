#pragma once

#include <stdint.h>

 


static inline uint64_t poll_wait_generation(void) { return 0u; }
static inline int poll_wait_park(uint64_t generation, uint32_t ms)
{
    (void)generation; (void)ms;
    return 0;
}
static inline void poll_wait_notify(void) { }
