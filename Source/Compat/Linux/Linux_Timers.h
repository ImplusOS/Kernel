#pragma once

#include <stdint.h>

int64_t linux_getitimer(uint64_t which, uint64_t out_ptr);
int64_t linux_setitimer(uint64_t which, uint64_t new_ptr, uint64_t old_ptr);
int64_t linux_alarm(uint64_t seconds);
int64_t linux_timer_create(uint64_t clock_id, uint64_t event_ptr, uint64_t id_ptr);
int64_t linux_timer_settime(uint64_t id, uint64_t flags, uint64_t new_ptr, uint64_t old_ptr);
int64_t linux_timer_gettime(uint64_t id, uint64_t out_ptr);
