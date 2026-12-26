#pragma once

#include <stdbool.h>
#include <stdint.h>

#define PROCESS_TIMER_REAL     0u
#define PROCESS_TIMER_VIRTUAL  1u
#define PROCESS_TIMER_PROFILE  2u
#define PROCESS_TIMER_INTERVAL_KINDS 3u

typedef enum {
    TIMER_CLOCK_MONOTONIC = 0,
    TIMER_CLOCK_REALTIME,
    TIMER_CLOCK_PROCESS_CPU,
} timer_clock_t;

typedef struct {
    uint64_t left_ns;
    uint64_t interval_ns;
} process_timer_value_t;

typedef struct {
    timer_clock_t clock;
    int32_t       signum;
    int32_t       thread;
    bool          use_id;
    uint64_t      value;
} process_timer_event_t;

int32_t process_interval_timer_set(uint32_t kind, const process_timer_value_t *value,
                                   process_timer_value_t *old);
void process_interval_timer_get(uint32_t kind, process_timer_value_t *out);

int32_t process_timer_create(const process_timer_event_t *event);
int32_t process_timer_set(int32_t id, const process_timer_value_t *value, bool absolute,
                          process_timer_value_t *old);
int32_t process_timer_get(int32_t id, process_timer_value_t *out);
int32_t process_timer_overrun(int32_t id);
int32_t process_timer_delete(int32_t id);

void process_timers_tick(uint64_t now_ns);
void process_timers_release(int32_t pid, bool keep_interval_timers);
