#pragma once
#include <stdint.h>

int64_t syscall_clock_gettime(int32_t clk_id, uint64_t tp_ptr);
 


int64_t clock_realtime_ns(void);

 

typedef struct {
    uint8_t second;
    uint8_t minute;
    uint8_t hour;
    uint8_t day;
    uint8_t month;
    uint16_t year;
} clock_civil_time_t;
void clock_realtime_civil(clock_civil_time_t *out);

 
void clock_realtime_set_boot_wall_clock(uint64_t unix_seconds);
 

void clock_realtime_rtc_attached(void);
 

void clock_realtime_set_ns(int64_t realtime_ns);
int64_t syscall_clock_getres(int32_t clk_id, uint64_t res_ptr);
int64_t syscall_clock_settime(int32_t clk_id, uint64_t tp_ptr);
