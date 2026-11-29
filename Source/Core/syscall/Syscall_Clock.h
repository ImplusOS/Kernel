#pragma once
#include <stdint.h>

int64_t syscall_clock_gettime(int32_t clk_id, uint64_t tp_ptr);
/* CLOCK_REALTIME in nanoseconds since the Unix epoch: the RTC read once,
 * advanced by the monotonic clock. Use this rather than rtc_read_time()
 * anywhere wall-clock time is handed to a program. */
int64_t clock_realtime_ns(void);
/* Rebase CLOCK_REALTIME on a trusted Unix-epoch timestamp.  This changes
 * wall time only; every MONOTONIC-family clock stays continuous. */
void clock_realtime_set_ns(int64_t realtime_ns);
int64_t syscall_clock_getres(int32_t clk_id, uint64_t res_ptr);
int64_t syscall_clock_settime(int32_t clk_id, uint64_t tp_ptr);
