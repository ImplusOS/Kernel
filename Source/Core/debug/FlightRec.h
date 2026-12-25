#pragma once

#include <stdint.h>

 












#define FR_TAG_SYSCALL   1u
#define FR_TAG_PF        2u
#define FR_TAG_GP        3u
#define FR_TAG_SWITCH    4u
#define FR_TAG_EXIT      5u
#define FR_TAG_DESTROY   6u
#define FR_TAG_THREAD    7u

#ifndef FLIGHT_REC
#define FLIGHT_REC 0
#endif

#if FLIGHT_REC
 
void flight_rec_init(void);
void flight_rec(uint32_t tag, uint64_t a, uint64_t b);
#else
static inline void flight_rec_init(void) {}
static inline void flight_rec(uint32_t tag, uint64_t a, uint64_t b)
{
    (void)tag; (void)a; (void)b;
}
#endif
