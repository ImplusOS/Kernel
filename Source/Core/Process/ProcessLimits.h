#pragma once

#include <stdbool.h>
#include <stdint.h>

#define PROCESS_LIMIT_CPU        0u
#define PROCESS_LIMIT_FSIZE      1u
#define PROCESS_LIMIT_DATA       2u
#define PROCESS_LIMIT_STACK      3u
#define PROCESS_LIMIT_CORE       4u
#define PROCESS_LIMIT_RSS        5u
#define PROCESS_LIMIT_NPROC      6u
#define PROCESS_LIMIT_NOFILE     7u
#define PROCESS_LIMIT_MEMLOCK    8u
#define PROCESS_LIMIT_AS         9u
#define PROCESS_LIMIT_LOCKS      10u
#define PROCESS_LIMIT_SIGPENDING 11u
#define PROCESS_LIMIT_MSGQUEUE   12u
#define PROCESS_LIMIT_NICE       13u
#define PROCESS_LIMIT_RTPRIO     14u
#define PROCESS_LIMIT_RTTIME     15u
#define PROCESS_LIMIT_COUNT      16u

#define PROCESS_LIMIT_NONE UINT64_MAX

typedef struct {
    uint64_t soft;
    uint64_t hard;
} process_limit_t;

typedef struct {
    process_limit_t value[PROCESS_LIMIT_COUNT];
    uint32_t        chosen;
} process_limits_t;

process_limit_t process_limit_default(uint32_t resource);
process_limit_t process_get_limit(int32_t pid, uint32_t resource);
void process_set_limit(uint32_t resource, process_limit_t limit);
