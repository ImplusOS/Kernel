#pragma once
#include <stdint.h>

int64_t syscall_clock_gettime(int32_t clk_id, uint64_t tp_ptr);
/* CLOCK_REALTIME in nanoseconds since the Unix epoch: an RTC driver's
 * reading (else the firmware clock at boot) taken once, advanced by the
 * monotonic clock. Use this anywhere wall-clock time is handed to a program. */
int64_t clock_realtime_ns(void);

/* CLOCK_REALTIME as a UTC calendar date: SYSCALL_GET_RTC_TIME's result
 * (Userland's rtc_time_t has the same layout). */
typedef struct {
    uint8_t second;
    uint8_t minute;
    uint8_t hour;
    uint8_t day;
    uint8_t month;
    uint16_t year;
} clock_civil_time_t;
void clock_realtime_civil(clock_civil_time_t *out);

/* BOOT_INFO.BootWallClock (Unix seconds, 0 = none), from kernel_main. */
void clock_realtime_set_boot_wall_clock(uint64_t unix_seconds);
/* An RTC driver (DEVICE_TYPE_RTC) attached: unless clock_settime() set the
 * clock, the next reader re-bases CLOCK_REALTIME on it. */
void clock_realtime_rtc_attached(void);
/* Rebase CLOCK_REALTIME on a trusted Unix-epoch timestamp.  This changes
 * wall time only; every MONOTONIC-family clock stays continuous. */
void clock_realtime_set_ns(int64_t realtime_ns);
int64_t syscall_clock_getres(int32_t clk_id, uint64_t res_ptr);
int64_t syscall_clock_settime(int32_t clk_id, uint64_t tp_ptr);
