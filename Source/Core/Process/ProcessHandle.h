#pragma once

#include <stdbool.h>
#include <stdint.h>

#define PROCESS_HANDLE_NONE 0

typedef enum {
    PROCESS_HANDLE_RUNNING,
    PROCESS_HANDLE_ENDED,
    PROCESS_HANDLE_COLLECTED,
} process_handle_state_t;

typedef struct {
    process_handle_state_t state;
    int32_t  pid;
    uint64_t serial;
    int32_t  wait_status;
} process_handle_info_t;

int32_t process_handle_open(int32_t pid, bool thread);
int32_t process_handle_of_current(bool thread);
void    process_handle_retain(int32_t handle);
void    process_handle_release(int32_t handle);
bool    process_handle_describe(int32_t handle, process_handle_info_t *out);
int32_t process_handle_pid(int32_t handle);
