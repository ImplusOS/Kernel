#pragma once

#include <stdint.h>

int64_t linux_perf_event_open(uint64_t attributes_at, uint64_t task, uint64_t cpu, uint64_t group,
                              uint64_t flags);
